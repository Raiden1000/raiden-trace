"""RAIDEN TRACE core logic.

Standard library only, so it can be unit-tested without the web stack.
The web layer (main.py) stays thin and calls into this module.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

VERSION = "0.3.0"
SCHEMA_VERSION = 3
GENESIS = "GENESIS"

PBKDF2_ITERATIONS = 390_000
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

MAX_UPLOAD = 10 * 1024 * 1024
ALLOWED = {".png", ".jpg", ".jpeg", ".webp", ".pdf", ".txt", ".csv", ".eml"}
TEXT_TYPES = {".txt", ".csv", ".eml"}

CASE_STATUSES = ("open", "on-hold", "closed")
OBS_STATUSES = ("unverified", "corroborated", "disputed", "retracted")

NOTICE = (
    "Unverified allegations are not established facts. Preserve source context "
    "and avoid publishing private personal data."
)


class TraceError(Exception):
    """A user-facing error carrying an HTTP-style status code."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.message = message
        self.status = status


# --------------------------------------------------------------------------
# Database
# --------------------------------------------------------------------------

def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect(db_path) -> sqlite3.Connection:
    con = sqlite3.connect(db_path, timeout=15)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    return con


@contextmanager
def session(db_path):
    """Commit on success, roll back on error, always close."""
    con = connect(db_path)
    try:
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()


USERS_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    disabled INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users(id)
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
"""

BASE_SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS observations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL,
    source_url TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    FOREIGN KEY(case_id) REFERENCES cases(id)
);
CREATE TABLE IF NOT EXISTS evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL,
    original_name TEXT NOT NULL,
    stored_name TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    uploaded_at TEXT NOT NULL,
    FOREIGN KEY(case_id) REFERENCES cases(id)
);
"""

AUDIT_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER,
    action TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_case ON audit_log(case_id);
CREATE INDEX IF NOT EXISTS idx_obs_case ON observations(case_id);
CREATE INDEX IF NOT EXISTS idx_ev_case ON evidence(case_id);
"""


def _columns(con, table: str) -> set:
    return {r["name"] for r in con.execute(f"PRAGMA table_info({table})")}


def _add_column(con, table: str, column: str, ddl: str) -> None:
    if column not in _columns(con, table):
        con.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")


def init_db(db_path) -> None:
    """Create tables and upgrade a v0.1.0 database in place."""
    with session(db_path) as con:
        con.execute("PRAGMA journal_mode=WAL")
        con.executescript(USERS_SCHEMA)
        con.executescript(BASE_SCHEMA)
        _add_column(con, "cases", "status", "TEXT NOT NULL DEFAULT 'open'")
        _add_column(con, "cases", "updated_at", "TEXT NOT NULL DEFAULT ''")
        _add_column(con, "cases", "user_id", "INTEGER NOT NULL DEFAULT 0")
        _add_column(con, "observations", "status", "TEXT NOT NULL DEFAULT 'unverified'")
        _add_column(con, "observations", "tags", "TEXT NOT NULL DEFAULT ''")
        _add_column(con, "evidence", "provenance", "TEXT NOT NULL DEFAULT ''")
        _add_column(con, "evidence", "tags", "TEXT NOT NULL DEFAULT ''")
        _add_column(con, "evidence", "integrity", "TEXT NOT NULL DEFAULT 'unchecked'")
        _add_column(con, "evidence", "checked_at", "TEXT NOT NULL DEFAULT ''")
        con.executescript(AUDIT_SCHEMA)
        con.execute("CREATE INDEX IF NOT EXISTS idx_cases_user ON cases(user_id)")
        con.execute(f"PRAGMA user_version={SCHEMA_VERSION}")


# --------------------------------------------------------------------------
# Users, passwords and sessions
# --------------------------------------------------------------------------

SESSION_LIFETIME_DAYS = 14


def _hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or os.urandom(16)
    derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${derived.hex()}"


def _verify_password(password: str, encoded: str) -> bool:
    try:
        scheme, iterations, salt_hex, _ = encoded.split("$")
        if scheme != "pbkdf2_sha256":
            return False
        salt = bytes.fromhex(salt_hex)
        derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, int(iterations))
        candidate = f"{scheme}${iterations}${salt_hex}${derived.hex()}"
        return secrets.compare_digest(candidate, encoded)
    except (ValueError, AttributeError):
        return False


def validate_password(password: str) -> str:
    if len(password or "") < 10:
        raise TraceError("Password must be at least 10 characters.")
    if len(password) > 256:
        raise TraceError("Password is too long.")
    return password


def validate_email(email: str) -> str:
    email = clean_text(email).lower()[:254]
    if not email or not EMAIL_RE.match(email):
        raise TraceError("Enter a valid email address.")
    return email


def create_user(con, email: str, password: str, display_name: str = "") -> int:
    email = validate_email(email)
    validate_password(password)
    display_name = clean_text(display_name)[:80] or email.split("@")[0]
    if con.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone():
        raise TraceError("An account with that email already exists.", 409)
    cur = con.execute(
        "INSERT INTO users(email, display_name, password_hash, created_at) VALUES(?,?,?,?)",
        (email, display_name, _hash_password(password), now()),
    )
    log_event(con, None, "user_registered", {"user_id": cur.lastrowid})
    return cur.lastrowid


def authenticate_user(con, email: str, password: str):
    email = clean_text(email).lower()[:254]
    row = con.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
    # Always run a hash even on a missing user, so response time doesn't reveal which emails exist.
    dummy = "pbkdf2_sha256$1$00$00"
    ok = _verify_password(password, row["password_hash"] if row else dummy)
    if not row or not ok or row["disabled"]:
        raise TraceError("Incorrect email or password.", 401)
    return row


def create_session(con, user_id: int) -> str:
    token = secrets.token_urlsafe(32)
    ts = now()
    expires = datetime.now(timezone.utc).timestamp() + SESSION_LIFETIME_DAYS * 86400
    expires_iso = datetime.fromtimestamp(expires, tz=timezone.utc).isoformat(timespec="seconds")
    con.execute(
        "INSERT INTO sessions(token, user_id, created_at, expires_at) VALUES(?,?,?,?)",
        (token, user_id, ts, expires_iso),
    )
    return token


def user_from_session(con, token: str):
    if not token:
        return None
    row = con.execute(
        "SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id "
        "WHERE s.token=? AND s.expires_at > ? AND u.disabled=0",
        (token, now()),
    ).fetchone()
    return row


def destroy_session(con, token: str) -> None:
    con.execute("DELETE FROM sessions WHERE token=?", (token,))


def purge_expired_sessions(con) -> None:
    con.execute("DELETE FROM sessions WHERE expires_at <= ?", (now(),))


# --------------------------------------------------------------------------
# Hash-chained audit log
# --------------------------------------------------------------------------

def _canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _chain_hash(prev: str, ts: str, case_id, action: str, detail_json: str) -> str:
    cid = "" if case_id is None else str(case_id)
    raw = "|".join([prev, ts, cid, action, detail_json])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def log_event(con, case_id, action: str, detail: dict | None = None) -> str:
    """Append an entry whose hash covers the previous entry (tamper-evident)."""
    if not con.in_transaction:
        con.execute("BEGIN IMMEDIATE")
    last = con.execute("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    prev = last["entry_hash"] if last else GENESIS
    ts = now()
    detail_json = _canonical(detail or {})
    entry_hash = _chain_hash(prev, ts, case_id, action, detail_json)
    con.execute(
        "INSERT INTO audit_log(case_id, action, detail, created_at, prev_hash, entry_hash) "
        "VALUES(?,?,?,?,?,?)",
        (case_id, action, detail_json, ts, prev, entry_hash),
    )
    return entry_hash


def verify_chain(con) -> dict:
    prev = GENESIS
    checked = 0
    for row in con.execute("SELECT * FROM audit_log ORDER BY id"):
        expected = _chain_hash(prev, row["created_at"], row["case_id"], row["action"], row["detail"])
        if row["prev_hash"] != prev or row["entry_hash"] != expected:
            return {"ok": False, "checked": checked, "broken_at": row["id"], "head": prev}
        prev = row["entry_hash"]
        checked += 1
    return {"ok": True, "checked": checked, "broken_at": None, "head": prev}


def recent_audit(con, case_id=None, limit: int = 200):
    if case_id is None:
        return con.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return con.execute(
        "SELECT * FROM audit_log WHERE case_id=? ORDER BY id DESC LIMIT ?", (case_id, limit)
    ).fetchall()


def verify_entries_self_consistent(rows) -> dict:
    """Per-entry check (hash matches its own stored prev_hash) without requiring
    full-log continuity. Useful for a user's own subset of a shared global chain:
    it still catches tampering with any single entry's content, but can't detect
    deleted entries the way verify_chain's full walk can."""
    bad = []
    for row in rows:
        expected = _chain_hash(row["prev_hash"], row["created_at"], row["case_id"], row["action"], row["detail"])
        if expected != row["entry_hash"]:
            bad.append(row["id"])
    return {"ok": not bad, "checked": len(rows), "bad_ids": bad}


def recent_audit_for_user(con, user_id: int, limit: int = 200):
    """Audit entries for cases owned by this user, plus their own account events."""
    return con.execute(
        "SELECT a.* FROM audit_log a LEFT JOIN cases c ON c.id=a.case_id "
        "WHERE c.user_id=? ORDER BY a.id DESC LIMIT ?", (user_id, limit)
    ).fetchall()


# --------------------------------------------------------------------------
# Validation helpers
# --------------------------------------------------------------------------

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def clean_text(value: str | None) -> str:
    value = (value or "").replace("\r\n", "\n").replace("\r", "\n")
    return _CONTROL.sub("", value).strip()


def clean_url(value: str | None) -> str:
    """Return a safe http(s) reference URL, or '' when blank. URLs are never fetched."""
    url = (value or "").strip()
    if not url:
        return ""
    if len(url) > 2048 or re.search(r"\s", url):
        raise TraceError("That URL is too long or contains spaces.")
    parts = urlparse(url)
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        raise TraceError("Enter a full http:// or https:// URL, or leave it blank.")
    if parts.username or parts.password:
        raise TraceError("URLs containing a username or password are not accepted.")
    return url


def clean_tags(raw: str | None) -> str:
    seen, out = set(), []
    for item in re.split(r"[,\n]", raw or ""):
        tag = re.sub(r"\s+", "-", item.strip().lower())
        tag = re.sub(r"[^a-z0-9_-]", "", tag).strip("-")[:24]
        if tag and tag not in seen:
            seen.add(tag)
            out.append(tag)
    return ",".join(out[:8])


def safe_filename(name: str | None) -> str:
    base = Path((name or "").replace("\\", "/")).name
    base = _CONTROL.sub("", base).strip(". ")
    return (base or "file")[:255]


def choice(value: str | None, allowed: tuple, default: str) -> str:
    value = (value or "").strip().lower()
    return value if value in allowed else default


_BINARY_SIGNATURES = (b"MZ", b"\x7fELF", b"PK\x03\x04", b"%PDF-", b"\x89PNG", b"\xff\xd8\xff", b"GIF8")


def content_matches_type(content: bytes, suffix: str) -> bool:
    """Check the file's leading bytes against its claimed extension."""
    if suffix == ".png":
        return content.startswith(b"\x89PNG\r\n\x1a\n")
    if suffix in (".jpg", ".jpeg"):
        return content.startswith(b"\xff\xd8\xff")
    if suffix == ".webp":
        return content[:4] == b"RIFF" and content[8:12] == b"WEBP"
    if suffix == ".pdf":
        return b"%PDF-" in content[:1024]
    if suffix in TEXT_TYPES:
        return b"\x00" not in content[:8192] and not content.startswith(_BINARY_SIGNATURES)
    return False


# --------------------------------------------------------------------------
# Cases
# --------------------------------------------------------------------------

def get_case(con, case_id: int, user_id: int):
    row = con.execute("SELECT * FROM cases WHERE id=? AND user_id=?", (case_id, user_id)).fetchone()
    if not row:
        raise TraceError("Case not found.", 404)
    return row


def _validate_title(title: str | None) -> str:
    title = clean_text(title)
    if not title or len(title) > 120:
        raise TraceError("Title must be 1–120 characters.")
    return title


def create_case(con, user_id: int, title: str, description: str = "") -> int:
    title = _validate_title(title)
    description = clean_text(description)[:2000]
    ts = now()
    cur = con.execute(
        "INSERT INTO cases(title, description, created_at, status, updated_at, user_id) VALUES(?,?,?,?,?,?)",
        (title, description, ts, "open", ts, user_id),
    )
    log_event(con, cur.lastrowid, "case_created", {"title": title})
    return cur.lastrowid


def update_case(con, case_id: int, user_id: int, title: str, description: str, status: str) -> None:
    case = get_case(con, case_id, user_id)
    title = _validate_title(title)
    description = clean_text(description)[:2000]
    status = choice(status, CASE_STATUSES, case["status"])
    changed = {}
    if title != case["title"]:
        changed["title"] = {"from": case["title"], "to": title}
    if description != case["description"]:
        changed["description"] = "updated"
    if status != case["status"]:
        changed["status"] = {"from": case["status"], "to": status}
    if not changed:
        return
    con.execute(
        "UPDATE cases SET title=?, description=?, status=?, updated_at=? WHERE id=?",
        (title, description, status, now(), case_id),
    )
    log_event(con, case_id, "case_updated", changed)


def _like(q: str) -> str:
    return "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def list_cases(con, user_id: int, q: str = "", status: str = ""):
    sql = (
        "SELECT c.*, "
        "(SELECT COUNT(*) FROM observations o WHERE o.case_id=c.id) AS observations, "
        "(SELECT COUNT(*) FROM evidence e WHERE e.case_id=c.id) AS evidence_count "
        "FROM cases c WHERE c.user_id=?"
    )
    params: list = [user_id]
    if status in CASE_STATUSES:
        sql += " AND c.status=?"
        params.append(status)
    q = clean_text(q)[:100]
    if q:
        like = _like(q)
        sql += (
            " AND (c.title LIKE ? ESCAPE '\\' OR c.description LIKE ? ESCAPE '\\'"
            " OR EXISTS(SELECT 1 FROM observations o WHERE o.case_id=c.id AND"
            "   (o.note LIKE ? ESCAPE '\\' OR o.tags LIKE ? ESCAPE '\\' OR o.source_url LIKE ? ESCAPE '\\'))"
            " OR EXISTS(SELECT 1 FROM evidence e WHERE e.case_id=c.id AND"
            "   (e.original_name LIKE ? ESCAPE '\\' OR e.tags LIKE ? ESCAPE '\\' OR e.sha256 LIKE ? ESCAPE '\\')))"
        )
        params += [like] * 8
    sql += " ORDER BY c.id DESC"
    return con.execute(sql, params).fetchall()


def stats(con, user_id: int) -> dict:
    one = lambda sql: con.execute(sql, (user_id,)).fetchone()[0]  # noqa: E731
    return {
        "cases": one("SELECT COUNT(*) FROM cases WHERE user_id=?"),
        "open": one("SELECT COUNT(*) FROM cases WHERE user_id=? AND status='open'"),
        "observations": one(
            "SELECT COUNT(*) FROM observations o JOIN cases c ON c.id=o.case_id WHERE c.user_id=?"
        ),
        "evidence": one(
            "SELECT COUNT(*) FROM evidence e JOIN cases c ON c.id=e.case_id WHERE c.user_id=?"
        ),
    }


def case_bundle(con, case_id: int, user_id: int) -> dict:
    return {
        "case": get_case(con, case_id, user_id),
        "observations": con.execute(
            "SELECT * FROM observations WHERE case_id=? ORDER BY id DESC", (case_id,)
        ).fetchall(),
        "evidence": con.execute(
            "SELECT * FROM evidence WHERE case_id=? ORDER BY id DESC", (case_id,)
        ).fetchall(),
        "timeline": recent_audit(con, case_id, 50),
    }


# --------------------------------------------------------------------------
# Observations
# --------------------------------------------------------------------------

def add_observation(con, case_id: int, user_id: int, note: str, source_url: str = "",
                    status: str = "unverified", tags: str = "") -> int:
    get_case(con, case_id, user_id)
    note = clean_text(note)
    if not note or len(note) > 5000:
        raise TraceError("Observation must be 1–5000 characters.")
    url = clean_url(source_url)
    status = choice(status, OBS_STATUSES, "unverified")
    tags = clean_tags(tags)
    cur = con.execute(
        "INSERT INTO observations(case_id, source_url, note, observed_at, status, tags) "
        "VALUES(?,?,?,?,?,?)",
        (case_id, url, note, now(), status, tags),
    )
    con.execute("UPDATE cases SET updated_at=? WHERE id=?", (now(), case_id))
    log_event(con, case_id, "observation_added", {
        "observation_id": cur.lastrowid,
        "status": status,
        "source_url": url,
        "note_sha256": hashlib.sha256(note.encode("utf-8")).hexdigest(),
    })
    return cur.lastrowid


def set_observation_status(con, case_id: int, user_id: int, obs_id: int, status: str) -> None:
    get_case(con, case_id, user_id)
    row = con.execute(
        "SELECT * FROM observations WHERE id=? AND case_id=?", (obs_id, case_id)
    ).fetchone()
    if not row:
        raise TraceError("Observation not found.", 404)
    status = choice(status, OBS_STATUSES, row["status"])
    if status == row["status"]:
        return
    con.execute("UPDATE observations SET status=? WHERE id=?", (status, obs_id))
    log_event(con, case_id, "observation_status", {
        "observation_id": obs_id, "from": row["status"], "to": status,
    })


# --------------------------------------------------------------------------
# Evidence
# --------------------------------------------------------------------------

def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def store_evidence(con, evidence_dir: Path, case_id: int, user_id: int, filename: str, content: bytes,
                   provenance: str = "", tags: str = "") -> dict:
    get_case(con, case_id, user_id)
    original = safe_filename(filename)
    suffix = Path(original).suffix.lower()
    if suffix not in ALLOWED:
        raise TraceError("Allowed files: PNG, JPG, WEBP, PDF, TXT, CSV, EML.")
    if not content:
        raise TraceError("That file is empty.")
    if len(content) > MAX_UPLOAD:
        raise TraceError("Maximum upload size is 10 MB.", 413)
    if not content_matches_type(content, suffix):
        raise TraceError(f"The file's contents don't look like a real {suffix} file.")

    digest = hashlib.sha256(content).hexdigest()
    dup = con.execute(
        "SELECT original_name FROM evidence WHERE case_id=? AND sha256=?", (case_id, digest)
    ).fetchone()
    if dup:
        raise TraceError(f"This exact file is already archived in this case as “{dup['original_name']}”.", 409)

    provenance = clean_text(provenance)[:1000]
    tags = clean_tags(tags)
    stored = f"{uuid.uuid4().hex}{suffix}"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    path = evidence_dir / stored
    with open(path, "xb") as fh:
        fh.write(content)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    try:
        ts = now()
        cur = con.execute(
            "INSERT INTO evidence(case_id, original_name, stored_name, sha256, size, uploaded_at,"
            " provenance, tags, integrity, checked_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (case_id, original, stored, digest, len(content), ts, provenance, tags, "intact", ts),
        )
        con.execute("UPDATE cases SET updated_at=? WHERE id=?", (ts, case_id))
        log_event(con, case_id, "evidence_added", {
            "evidence_id": cur.lastrowid, "name": original, "sha256": digest, "size": len(content),
        })
    except Exception:
        path.unlink(missing_ok=True)
        raise
    return {"id": cur.lastrowid, "sha256": digest}


def evidence_for_download(con, evidence_dir: Path, evidence_id: int, user_id: int):
    row = con.execute(
        "SELECT e.* FROM evidence e JOIN cases c ON c.id=e.case_id "
        "WHERE e.id=? AND c.user_id=?", (evidence_id, user_id)
    ).fetchone()
    if not row:
        raise TraceError("Evidence not found.", 404)
    path = evidence_dir / row["stored_name"]
    if not path.is_file():
        raise TraceError("Evidence file is missing from disk.", 404)
    log_event(con, row["case_id"], "evidence_downloaded", {
        "evidence_id": row["id"], "name": row["original_name"],
    })
    return row, path


def verify_case_evidence(con, evidence_dir: Path, case_id: int, user_id: int) -> dict:
    """Re-hash every stored file and compare with the SHA-256 recorded at upload."""
    get_case(con, case_id, user_id)
    counts = {"intact": 0, "modified": 0, "missing": 0}
    problems = []
    ts = now()
    for row in con.execute("SELECT * FROM evidence WHERE case_id=? ORDER BY id", (case_id,)).fetchall():
        path = evidence_dir / row["stored_name"]
        if not path.is_file():
            state = "missing"
        elif sha256_file(path) == row["sha256"]:
            state = "intact"
        else:
            state = "modified"
        counts[state] += 1
        if state != "intact":
            problems.append(row["id"])
        con.execute("UPDATE evidence SET integrity=?, checked_at=? WHERE id=?", (state, ts, row["id"]))
    log_event(con, case_id, "integrity_check", {**counts, "problem_ids": problems})
    return {**counts, "ok": not problems}


# --------------------------------------------------------------------------
# Reports
# --------------------------------------------------------------------------

def build_report(con, evidence_dir: Path, case_id: int, user_id: int) -> dict:
    verify_case_evidence(con, evidence_dir, case_id, user_id)
    bundle = case_bundle(con, case_id, user_id)
    evidence = []
    for row in reversed(bundle["evidence"]):
        item = dict(row)
        item.pop("stored_name", None)
        evidence.append(item)
    timeline = []
    for row in reversed(bundle["timeline"]):
        item = dict(row)
        item["detail"] = json.loads(item["detail"])
        timeline.append(item)
    chain = verify_chain(con)
    body = {
        "project": "RAIDEN TRACE",
        "version": VERSION,
        "notice": NOTICE,
        "exported_at": now(),
        "case": dict(bundle["case"]),
        "observations": [dict(r) for r in reversed(bundle["observations"])],
        "evidence": evidence,
        "audit_log": timeline,
        "audit_chain": {"ok": chain["ok"], "entries_checked": chain["checked"], "head": chain["head"]},
    }
    body["report_sha256"] = hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()
    return body


def export_report_json(con, evidence_dir: Path, reports_dir: Path, case_id: int, user_id: int):
    report = build_report(con, evidence_dir, case_id, user_id)
    reports_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = reports_dir / f"case_{case_id}_report_{stamp}.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    log_event(con, case_id, "report_exported", {"file": out.name, "report_sha256": report["report_sha256"]})
    return out, report
