import os
import secrets
from pathlib import Path

from fastapi import Cookie, Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.exceptions import HTTPException as StarletteHTTPException

import trace_core as core

BASE = Path(__file__).resolve().parent
DATA = Path(os.environ.get("TRACE_DATA_DIR", BASE)).resolve()
EVIDENCE = DATA / "evidence"
REPORTS = DATA / "reports"
DB = DATA / "database.sqlite3"
COOKIE_SECURE = os.environ.get("TRACE_COOKIE_SECURE", "0") == "1"

for folder in (DATA, EVIDENCE, REPORTS):
    folder.mkdir(parents=True, exist_ok=True)
core.init_db(DB)

app = FastAPI(title="RAIDEN TRACE", version=core.VERSION, docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")
templates = Jinja2Templates(directory=BASE / "templates")


def stamp(value):
    return value.replace("T", " ").replace("+00:00", " UTC") if value else "—"


def filesize(n):
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{int(n)} B" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


templates.env.filters["stamp"] = stamp
templates.env.filters["filesize"] = filesize

NOTICES = {
    "case_created": "Case created.",
    "case_updated": "Case updated.",
    "obs_added": "Observation saved.",
    "obs_updated": "Observation status updated.",
    "evidence_added": "Evidence archived and hashed.",
    "verified_ok": "Integrity check passed: every file matches its recorded SHA-256.",
    "verified_issues": "Integrity check found problems. See the flagged files below.",
    "registered": "Account created. You're signed in.",
    "logged_in": "Welcome back.",
}

CSRF_COOKIE = "rt_csrf"
SESSION_COOKIE = "rt_session"
MAX_BODY = core.MAX_UPLOAD + 1024 * 1024


def render(request: Request, name: str, ctx: dict | None = None, status: int = 200, user=None):
    token = request.cookies.get(CSRF_COOKIE) or secrets.token_urlsafe(32)
    context = {"csrf": token, "version": core.VERSION, "notice": None, "user": user, **(ctx or {})}
    response = templates.TemplateResponse(request, name, context, status_code=status)
    if request.cookies.get(CSRF_COOKIE) != token:
        response.set_cookie(CSRF_COOKIE, token, httponly=True, samesite="strict", secure=COOKIE_SECURE)
    return response


async def csrf_guard(request: Request, csrf_token: str = Form("")):
    cookie = request.cookies.get(CSRF_COOKIE, "")
    if not cookie or not secrets.compare_digest(cookie, csrf_token):
        raise HTTPException(403, "Security token mismatch. Reload the page and try again.")


def current_user(rt_session: str | None = Cookie(default=None)):
    """Optional: the logged-in user, or None. Routes that allow anonymous access use this."""
    if not rt_session:
        return None
    with core.session(DB) as con:
        return core.user_from_session(con, rt_session)


def require_user(rt_session: str | None = Cookie(default=None)):
    """Mandatory: raises 401 (caught below and turned into a redirect to /login)."""
    if not rt_session:
        raise HTTPException(401, "Please sign in.")
    with core.session(DB) as con:
        user = core.user_from_session(con, rt_session)
    if not user:
        raise HTTPException(401, "Your session has expired. Please sign in again.")
    return user


@app.middleware("http")
async def security_headers(request: Request, call_next):
    if request.method == "POST":
        try:
            length = int(request.headers.get("content-length", "0"))
        except ValueError:
            length = 0
        if length > MAX_BODY:
            return render(request, "error.html", {"code": 413, "message": "Maximum upload size is 10 MB."}, 413)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
        "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    )
    return response


@app.exception_handler(StarletteHTTPException)
async def http_error(request: Request, exc: StarletteHTTPException):
    if exc.status_code == 401:
        return RedirectResponse(f"/login?next={request.url.path}", status_code=303)
    return render(request, "error.html", {"code": exc.status_code, "message": exc.detail}, exc.status_code)


@app.exception_handler(core.TraceError)
async def trace_error(request: Request, exc: core.TraceError):
    return render(request, "error.html", {"code": exc.status, "message": exc.message}, exc.status)


@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, exc: RequestValidationError):
    return render(request, "error.html", {"code": 400, "message": "Some required fields are missing or invalid."}, 400)


def back(case_id: int, notice: str) -> RedirectResponse:
    return RedirectResponse(f"/cases/{case_id}?notice={notice}", status_code=303)


# --------------------------------------------------------------------------
# Auth
# --------------------------------------------------------------------------

def _safe_next(path: str) -> str:
    return path if path.startswith("/") and not path.startswith("//") else "/"


@app.get("/register", response_class=HTMLResponse)
def register_form(request: Request, user=Depends(current_user)):
    if user:
        return RedirectResponse("/", status_code=303)
    return render(request, "register.html")


@app.post("/register", dependencies=[Depends(csrf_guard)])
def register(request: Request, email: str = Form(...), password: str = Form(...),
            confirm: str = Form(...), display_name: str = Form("")):
    if password != confirm:
        raise HTTPException(400, "Passwords don't match.")
    with core.session(DB) as con:
        user_id = core.create_user(con, email, password, display_name)
        token = core.create_session(con, user_id)
    response = RedirectResponse("/?notice=registered", status_code=303)
    response.set_cookie(SESSION_COOKIE, token, httponly=True, samesite="strict",
                        secure=COOKIE_SECURE, max_age=core.SESSION_LIFETIME_DAYS * 86400)
    return response


@app.get("/login", response_class=HTMLResponse)
def login_form(request: Request, next: str = "/", user=Depends(current_user)):
    if user:
        return RedirectResponse("/", status_code=303)
    return render(request, "login.html", {"next": _safe_next(next)})


@app.post("/login", dependencies=[Depends(csrf_guard)])
def login(email: str = Form(...), password: str = Form(...), next: str = Form("/")):
    with core.session(DB) as con:
        core.purge_expired_sessions(con)
        user = core.authenticate_user(con, email, password)
        token = core.create_session(con, user["id"])
    response = RedirectResponse(f"{_safe_next(next)}?notice=logged_in", status_code=303)
    response.set_cookie(SESSION_COOKIE, token, httponly=True, samesite="strict",
                        secure=COOKIE_SECURE, max_age=core.SESSION_LIFETIME_DAYS * 86400)
    return response


@app.post("/logout", dependencies=[Depends(csrf_guard)])
def logout(rt_session: str | None = Cookie(default=None)):
    if rt_session:
        with core.session(DB) as con:
            core.destroy_session(con, rt_session)
    response = RedirectResponse("/login", status_code=303)
    response.delete_cookie(SESSION_COOKIE)
    return response


# --------------------------------------------------------------------------
# Cases
# --------------------------------------------------------------------------

@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request, q: str = "", status: str = "", notice: str = "", user=Depends(require_user)):
    with core.session(DB) as con:
        cases = core.list_cases(con, user["id"], q, status)
        case_stats = core.stats(con, user["id"])
    return render(request, "index.html", {
        "cases": cases, "stats": case_stats, "q": q.strip()[:100], "status": status,
        "statuses": core.CASE_STATUSES, "notice": NOTICES.get(notice),
    }, user=user)


@app.post("/cases", dependencies=[Depends(csrf_guard)])
def create_case(title: str = Form(...), description: str = Form(""), user=Depends(require_user)):
    with core.session(DB) as con:
        case_id = core.create_case(con, user["id"], title, description)
    return back(case_id, "case_created")


@app.get("/cases/{case_id}", response_class=HTMLResponse)
def case_detail(request: Request, case_id: int, notice: str = "", user=Depends(require_user)):
    with core.session(DB) as con:
        bundle = core.case_bundle(con, case_id, user["id"])
    return render(request, "case.html", {
        **bundle, "notice": NOTICES.get(notice),
        "case_statuses": core.CASE_STATUSES, "obs_statuses": core.OBS_STATUSES,
    }, user=user)


@app.post("/cases/{case_id}/edit", dependencies=[Depends(csrf_guard)])
def edit_case(case_id: int, title: str = Form(...), description: str = Form(""),
             status: str = Form("open"), user=Depends(require_user)):
    with core.session(DB) as con:
        core.update_case(con, case_id, user["id"], title, description, status)
    return back(case_id, "case_updated")


@app.post("/cases/{case_id}/observations", dependencies=[Depends(csrf_guard)])
def add_observation(case_id: int, note: str = Form(...), source_url: str = Form(""),
                    status: str = Form("unverified"), tags: str = Form(""), user=Depends(require_user)):
    with core.session(DB) as con:
        core.add_observation(con, case_id, user["id"], note, source_url, status, tags)
    return back(case_id, "obs_added")


@app.post("/cases/{case_id}/observations/{obs_id}/status", dependencies=[Depends(csrf_guard)])
def observation_status(case_id: int, obs_id: int, status: str = Form(...), user=Depends(require_user)):
    with core.session(DB) as con:
        core.set_observation_status(con, case_id, user["id"], obs_id, status)
    return back(case_id, "obs_updated")


@app.post("/cases/{case_id}/evidence", dependencies=[Depends(csrf_guard)])
async def upload_evidence(case_id: int, file: UploadFile = File(...), provenance: str = Form(""),
                          tags: str = Form(""), user=Depends(require_user)):
    if not file.filename:
        raise HTTPException(400, "Missing filename.")
    content = await file.read(core.MAX_UPLOAD + 1)
    with core.session(DB) as con:
        core.store_evidence(con, EVIDENCE, case_id, user["id"], file.filename, content, provenance, tags)
    return back(case_id, "evidence_added")


@app.post("/cases/{case_id}/verify", dependencies=[Depends(csrf_guard)])
def verify_evidence(case_id: int, user=Depends(require_user)):
    with core.session(DB) as con:
        result = core.verify_case_evidence(con, EVIDENCE, case_id, user["id"])
    return back(case_id, "verified_ok" if result["ok"] else "verified_issues")


@app.get("/evidence/{evidence_id}")
def download_evidence(evidence_id: int, user=Depends(require_user)):
    with core.session(DB) as con:
        row, path = core.evidence_for_download(con, EVIDENCE, evidence_id, user["id"])
    return FileResponse(path, filename=row["original_name"], media_type="application/octet-stream")


@app.get("/cases/{case_id}/report")
def export_report(case_id: int, user=Depends(require_user)):
    with core.session(DB) as con:
        out, _ = core.export_report_json(con, EVIDENCE, REPORTS, case_id, user["id"])
    return FileResponse(out, filename=out.name, media_type="application/json")


@app.get("/cases/{case_id}/report/print", response_class=HTMLResponse)
def printable_report(request: Request, case_id: int, user=Depends(require_user)):
    with core.session(DB) as con:
        report = core.build_report(con, EVIDENCE, case_id, user["id"])
    return render(request, "report.html", {"r": report}, user=user)


@app.get("/audit", response_class=HTMLResponse)
def audit_log(request: Request, user=Depends(require_user)):
    with core.session(DB) as con:
        entries = core.recent_audit_for_user(con, user["id"], 300)
        chain = core.verify_entries_self_consistent(entries)
    return render(request, "audit.html", {"entries": entries, "chain": chain}, user=user)
