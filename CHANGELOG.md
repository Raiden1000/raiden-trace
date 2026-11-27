# Changelog

## 0.2.0
- Fixed crash on first upload/export: `evidence/` and `reports/` folders are now created automatically
- Added hash-chained audit log, evidence integrity verification, provenance notes, tags
- Added case status and editing, observation status, search and filters, duplicate-file rejection
- Added printable report, report digest, content-type checks on uploads
- Added CSRF protection, security headers, error pages, in-place database upgrade
- Split logic into `trace_core.py` and added unit tests

## 0.1.0
- Initial prototype

## 0.3.0
- Added user accounts: registration, login, logout, PBKDF2 password hashing, sessions
- All cases, observations, evidence and audit entries are now scoped to the owning user
- Added deployment configs (Dockerfile, Procfile, railway.json, fly.toml), MIT license, .gitignore
