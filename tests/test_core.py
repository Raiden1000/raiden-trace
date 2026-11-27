import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import trace_core as core  # noqa: E402

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32


class CoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.db = self.tmp / "t.sqlite3"
        self.ev = self.tmp / "evidence"
        self.rp = self.tmp / "reports"
        core.init_db(self.db)
        with core.session(self.db) as con:
            self.uid = core.create_user(con, "jay@example.com", "correct-horse-battery")
            self.other_uid = core.create_user(con, "other@example.com", "correct-horse-battery")

    def case(self, user_id=None):
        with core.session(self.db) as con:
            return core.create_case(con, user_id or self.uid, "Test case", "desc")

    # --- auth ---

    def test_create_user_and_authenticate(self):
        with core.session(self.db) as con:
            row = core.authenticate_user(con, "jay@example.com", "correct-horse-battery")
            self.assertEqual(row["id"], self.uid)
            with self.assertRaises(core.TraceError) as ctx:
                core.authenticate_user(con, "jay@example.com", "wrong-password")
            self.assertEqual(ctx.exception.status, 401)
            with self.assertRaises(core.TraceError):
                core.authenticate_user(con, "nobody@example.com", "whatever12345")

    def test_duplicate_email_rejected(self):
        with self.assertRaises(core.TraceError) as ctx, core.session(self.db) as con:
            core.create_user(con, "jay@example.com", "another-password")
        self.assertEqual(ctx.exception.status, 409)

    def test_password_and_email_validation(self):
        with core.session(self.db) as con:
            with self.assertRaises(core.TraceError):
                core.create_user(con, "bad-email", "longenoughpassword")
            with self.assertRaises(core.TraceError):
                core.create_user(con, "x@example.com", "short")

    def test_session_lifecycle(self):
        with core.session(self.db) as con:
            token = core.create_session(con, self.uid)
            self.assertEqual(core.user_from_session(con, token)["id"], self.uid)
            core.destroy_session(con, token)
            self.assertIsNone(core.user_from_session(con, token))
        self.assertIsNone(core.user_from_session(sqlite3.connect(self.db), "nonexistent-token"))

    # --- per-user isolation ---

    def test_case_isolated_between_users(self):
        cid = self.case()
        with self.assertRaises(core.TraceError) as ctx, core.session(self.db) as con:
            core.get_case(con, cid, self.other_uid)
        self.assertEqual(ctx.exception.status, 404)
        with core.session(self.db) as con:
            self.assertEqual(len(core.list_cases(con, self.uid)), 1)
            self.assertEqual(len(core.list_cases(con, self.other_uid)), 0)

    def test_evidence_download_isolated(self):
        cid = self.case()
        with core.session(self.db) as con:
            core.store_evidence(con, self.ev, cid, self.uid, "a.txt", b"hello")
            ev_id = con.execute("SELECT id FROM evidence").fetchone()[0]
        with self.assertRaises(core.TraceError) as ctx, core.session(self.db) as con:
            core.evidence_for_download(con, self.ev, ev_id, self.other_uid)
        self.assertEqual(ctx.exception.status, 404)
        with core.session(self.db) as con:
            row, path = core.evidence_for_download(con, self.ev, ev_id, self.uid)
            self.assertTrue(path.is_file())

    # --- cases / observations / evidence ---

    def test_upload_hash_and_duplicate(self):
        cid = self.case()
        with core.session(self.db) as con:
            res = core.store_evidence(con, self.ev, cid, self.uid, "shot.png", PNG, "sent by victim", "Receipt, Chat Log")
            self.assertEqual(len(res["sha256"]), 64)
        with self.assertRaises(core.TraceError) as ctx, core.session(self.db) as con:
            core.store_evidence(con, self.ev, cid, self.uid, "copy.png", PNG)
        self.assertEqual(ctx.exception.status, 409)

    def test_rejects_disguised_and_bad_files(self):
        cid = self.case()
        for name, data in (("evil.png", b"MZ\x90\x00"), ("x.exe", b"abc"), ("empty.txt", b""),
                           ("bin.txt", b"MZ\x90\x00binary"), ("n.csv", b"a\x00b")):
            with self.assertRaises(core.TraceError), core.session(self.db) as con:
                core.store_evidence(con, self.ev, cid, self.uid, name, data)

    def test_integrity_detects_tamper_and_missing(self):
        cid = self.case()
        with core.session(self.db) as con:
            core.store_evidence(con, self.ev, cid, self.uid, "a.txt", b"hello")
            core.store_evidence(con, self.ev, cid, self.uid, "b.txt", b"world")
        with core.session(self.db) as con:
            self.assertTrue(core.verify_case_evidence(con, self.ev, cid, self.uid)["ok"])
        files = sorted(self.ev.iterdir())
        files[0].write_bytes(b"tampered")
        files[1].unlink()
        with core.session(self.db) as con:
            res = core.verify_case_evidence(con, self.ev, cid, self.uid)
        self.assertFalse(res["ok"])
        self.assertEqual((res["modified"], res["missing"]), (1, 1))

    def test_audit_chain_detects_edit_and_passes_when_clean(self):
        cid = self.case()
        with core.session(self.db) as con:
            core.add_observation(con, cid, self.uid, "seen on page", "https://example.com/x", "disputed", "A, b")
            self.assertTrue(core.verify_chain(con)["ok"])
        raw = sqlite3.connect(self.db)
        raw.execute("UPDATE audit_log SET detail='{\"forged\":1}' WHERE action='observation_added'")
        raw.commit()
        raw.close()
        with core.session(self.db) as con:
            chain = core.verify_chain(con)
        self.assertFalse(chain["ok"])

    def test_url_and_tag_cleaning(self):
        self.assertEqual(core.clean_url(""), "")
        for bad in ("javascript:alert(1)", "ftp://x.com", "https://user:pw@x.com", "http://", "https://a b.com"):
            with self.assertRaises(core.TraceError):
                core.clean_url(bad)
        self.assertEqual(core.clean_tags(" Receipt, chat log,receipt,,<b>x</b> "), "receipt,chat-log,bxb")
        self.assertEqual(core.safe_filename("..\\..\\evil/../a.png"), "a.png")

    def test_search_and_filters(self):
        cid = self.case()
        with core.session(self.db) as con:
            core.add_observation(con, cid, self.uid, "wire transfer screenshot", tags="payment")
            core.update_case(con, cid, self.uid, "Test case", "desc", "closed")
            self.assertEqual(len(core.list_cases(con, self.uid, "wire")), 1)
            self.assertEqual(len(core.list_cases(con, self.uid, "payment")), 1)
            self.assertEqual(len(core.list_cases(con, self.uid, "nomatch")), 0)
            self.assertEqual(len(core.list_cases(con, self.uid, "", "closed")), 1)
            self.assertEqual(len(core.list_cases(con, self.uid, "100%")), 0)
            self.assertEqual(core.list_cases(con, self.uid)[0]["observations"], 1)

    def test_report_contents_and_digest(self):
        cid = self.case()
        with core.session(self.db) as con:
            core.store_evidence(con, self.ev, cid, self.uid, "a.txt", b"hello")
            out, rep = core.export_report_json(con, self.ev, self.rp, cid, self.uid)
        data = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(data["report_sha256"], rep["report_sha256"])
        self.assertTrue(data["audit_chain"]["ok"])
        self.assertNotIn("stored_name", data["evidence"][0])
        self.assertEqual(data["evidence"][0]["integrity"], "intact")

    def test_upgrade_from_v010_database(self):
        old = self.tmp / "old.sqlite3"
        con = sqlite3.connect(old)
        con.executescript(core.BASE_SCHEMA)
        con.execute("INSERT INTO cases(title, description, created_at) VALUES('Old','x','2026-01-01T00:00:00+00:00')")
        con.execute("INSERT INTO observations(case_id, source_url, note, observed_at) VALUES(1,'','n','2026-01-01T00:00:00+00:00')")
        con.commit()
        con.close()
        core.init_db(old)
        core.init_db(old)  # idempotent
        with core.session(old) as c:
            row = c.execute("SELECT status, user_id FROM cases WHERE id=1").fetchone()
            self.assertEqual(row[0], "open")
            self.assertEqual(c.execute("SELECT status FROM observations").fetchone()[0], "unverified")

    def test_missing_case_is_404(self):
        with self.assertRaises(core.TraceError) as ctx, core.session(self.db) as con:
            core.add_observation(con, 999, self.uid, "x")
        self.assertEqual(ctx.exception.status, 404)


class TemplateTests(unittest.TestCase):
    def test_templates_render(self):
        try:
            from jinja2 import Environment, FileSystemLoader, select_autoescape
        except ImportError:
            self.skipTest("jinja2 not installed")
        tmp = Path(tempfile.mkdtemp())
        db, ev, rp = tmp / "d.sqlite3", tmp / "e", tmp / "r"
        core.init_db(db)
        env = Environment(loader=FileSystemLoader(Path(__file__).resolve().parent.parent / "templates"),
                          autoescape=select_autoescape(["html"]))
        env.filters["stamp"] = lambda v: v or "—"
        env.filters["filesize"] = lambda n: f"{n} B"
        base = {"csrf": "tok", "version": core.VERSION, "notice": "hi", "user": {"display_name": "Jay"}}
        with core.session(db) as con:
            uid = core.create_user(con, "jay@example.com", "correct-horse-battery")
            cid = core.create_case(con, uid, "<script>alert(1)</script>", "d")
            core.add_observation(con, cid, uid, "note <b>", "https://example.com", "disputed", "a,b")
            core.store_evidence(con, ev, cid, uid, "a.txt", b"hello", "from <x>", "t1")
            bundle = core.case_bundle(con, cid, uid)
            html = env.get_template("case.html").render(**base, **bundle,
                                                        case_statuses=core.CASE_STATUSES, obs_statuses=core.OBS_STATUSES)
            self.assertNotIn("<script>alert(1)</script>", html)
            self.assertIn("&lt;script&gt;", html)
            self.assertIn('name="csrf_token" value="tok"', html)
            env.get_template("index.html").render(**base, cases=core.list_cases(con, uid), stats=core.stats(con, uid),
                                                  q="", status="", statuses=core.CASE_STATUSES)
            entries = core.recent_audit_for_user(con, uid)
            env.get_template("audit.html").render(**base, entries=entries, chain=core.verify_entries_self_consistent(entries))
            env.get_template("report.html").render(**base, r=core.build_report(con, ev, cid, uid))
            env.get_template("error.html").render(**base, code=404, message="nope")
            env.get_template("login.html").render(csrf="tok", version=core.VERSION, notice=None, user=None, next="/")
            env.get_template("register.html").render(csrf="tok", version=core.VERSION, notice=None, user=None)


if __name__ == "__main__":
    unittest.main()
