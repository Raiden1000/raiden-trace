# RAIDEN TRACE v0.3.0

A local-first evidence organisation tool for people gathering a record of a scam or
online abuse, built with FastAPI and SQLite. Accounts keep each user's cases
private to them.

## Run locally
```bash
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn main:app --reload
```
Open http://127.0.0.1:8000, create an account, and you're in.

Data lives next to the app by default; set `TRACE_DATA_DIR=/path/to/data` to
keep it elsewhere. Set `TRACE_COOKIE_SECURE=1` once you're serving over HTTPS
(any real deployment) so session cookies require it.

## Tests
```bash
python -m unittest discover -s tests
```

## Deploying

The app is a standard ASGI app (`main:app`) with no required external services
beyond a writable disk for SQLite and the `evidence/`/`reports/` folders.

**Railway / Render (easiest):** push this repo, connect it, set
`TRACE_COOKIE_SECURE=1`, and let the included `Procfile` / `railway.json`
drive the start command. Attach a persistent volume for `TRACE_DATA_DIR` —
otherwise the SQLite file and evidence folder disappear on redeploy.

**Fly.io:** `fly launch` (it will find `fly.toml`), then `fly deploy`. The
config already sets up a persistent volume at `/data`.

**Docker / your own VPS:**
```bash
docker build -t raiden-trace .
docker run -d -p 8000:8000 -v raiden_data:/data -e TRACE_COOKIE_SECURE=1 raiden-trace
```
Put it behind Nginx + Let's Encrypt (or Caddy, which gets HTTPS automatically)
rather than exposing port 8000 directly.

Whichever host you use: **a persistent volume for the data directory is not
optional.** Most platforms wipe the container's local disk on every deploy;
without a mounted volume, every redeploy deletes every user's cases and
evidence.

## Features
- Accounts: email + password (PBKDF2-SHA256, 390k iterations), sessions, full
  per-user data isolation — one person's cases are invisible to everyone else
- Cases with status (open, on-hold, closed), editing, and search across
  titles, notes, tags, file names and hashes
- Observations with source URL, status (unverified, corroborated, disputed,
  retracted) and tags
- Evidence upload (10 MB max) with SHA-256 hashing, a provenance note ("how
  was this obtained"), tags, duplicate rejection, and file-type content checks
- Integrity verification: re-hash every stored file and flag anything
  modified or missing
- Tamper-evident audit log, hash-chained entry to entry
- Reports: JSON export (saved to `reports/`) and a printable report you can
  save as PDF, both carrying a report digest
- CSRF protection, security headers (CSP, nosniff, no framing), friendly
  error pages

## Safety and limitations
- URLs are stored as references only; the app never fetches, crawls or
  scrapes them. URLs containing embedded credentials are rejected.
- Use public sources and evidence voluntarily provided by affected people.
  Do not use this tool to access private accounts, harvest credentials,
  surveil someone, or publish private personal information — about a scammer
  or anyone else. Evidence you gather here is for reporting to platforms,
  banks, and law enforcement (see below), not for retaliation.
- A SHA-256 hash detects later changes to a file; it does not prove the file
  is authentic or that its contents are true.
- The audit log's hash chain detects edits to past entries. A user's own view
  only self-checks each entry (see `/audit`); a full continuity check across
  the whole chain is included in every JSON report export.
- File-type checks look at leading bytes only. PDFs can still contain active
  content, so open evidence in a sandboxed viewer.
- This remains a small prototype: no email verification, password reset,
  rate limiting on login attempts, or admin tooling yet. Treat it as a
  working demo / portfolio piece, not hardened production infrastructure,
  until those are added.
- Treat allegations as unverified until independently corroborated.

## Reporting a scam (not a substitute for the above, but a next step)
- **Nigeria:** EFCC (efccnigeria.org) accepts cybercrime and fraud reports.
- **US-based scammer / victim:** FBI IC3 (ic3.gov) and the FTC (reportfraud.ftc.gov).
- Your bank or payment platform's fraud department, and the platform the
  scam happened on (most have an abuse/fraud report form).
trigger
