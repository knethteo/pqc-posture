import json
import os
import queue
import threading
import warnings
from typing import Optional

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import FileResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

import posture
from posture import CONTEXT_AS_OF, DEADLINES, FACTS, summarise_asset, summary_counts
from tenable_source import LOOKBACK_DAYS, SnapshotCache

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")

load_dotenv()

app = FastAPI(title="PQC Posture")

# The dashboard has no login of its own and exposes your asset inventory, so
# only answer requests addressed to a trusted host name. This also blocks DNS
# rebinding from a web page in your browser. Set ALLOWED_HOSTS when serving it
# under another name.
ALLOWED_HOSTS = [h.strip() for h in os.getenv("ALLOWED_HOSTS", "localhost,127.0.0.1").split(",") if h.strip()]
app.add_middleware(TrustedHostMiddleware, allowed_hosts=ALLOWED_HOSTS)

TENABLE_ASSET_URL = os.getenv(
    "TENABLE_ASSET_URL",
    "https://cloud.tenable.com/app.html#/workbench/assets/{uuid}/vulnerabilities/all/vulnerabilities/current",
)

# ─── Key management ──────────────────────────────────────────────────────────
KEYS_FILE = os.getenv("TIO_KEYS_FILE", ".tio_keys")
_runtime_keys: dict = {}


def _load_stored_keys() -> None:
    try:
        with open(KEYS_FILE) as f:
            data = json.load(f)
        if isinstance(data, dict):
            _runtime_keys.update(data)
    except FileNotFoundError:
        pass
    except (OSError, ValueError) as e:
        warnings.warn(f"Ignoring unreadable {KEYS_FILE}: {e}")


def _env_keys_set() -> bool:
    return bool(os.getenv("TIO_ACCESS_KEY") and os.getenv("TIO_SECRET_KEY"))


def _get_keys():
    if _env_keys_set():
        return os.getenv("TIO_ACCESS_KEY"), os.getenv("TIO_SECRET_KEY")
    return _runtime_keys.get("access_key"), _runtime_keys.get("secret_key")


def _make_tio(access: str, secret: str):
    from tenable.io import TenableIO
    return TenableIO(access, secret, vendor="pqc-posture", product="pqc-posture", build="2")


def _get_tio():
    access, secret = _get_keys()
    if not access or not secret:
        raise HTTPException(status_code=401, detail="Tenable API keys not configured. Visit /settings to add them.")
    return _make_tio(access, secret)


def _write_keys_file(access: str, secret: str) -> None:
    # Owner-only permissions: the file holds live API credentials.
    fd = os.open(KEYS_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"access_key": access, "secret_key": secret}, f)
    os.chmod(KEYS_FILE, 0o600)


_load_stored_keys()

cache = SnapshotCache()


def _tenable_error(e: Exception) -> HTTPException:
    if isinstance(e, HTTPException):
        return e
    return HTTPException(status_code=502, detail=f"Tenable request failed: {type(e).__name__}: {e}")


def _snapshot(progress=None):
    try:
        return cache.get(_get_tio, progress)
    except Exception as e:  # surface the failure instead of caching a partial fleet
        raise _tenable_error(e)


def _fleet(snap):
    return [summarise_asset(meta, snap.findings.get(uid, [])) for uid, meta in snap.assets.items()]


# ─── Auth endpoints ──────────────────────────────────────────────────────────
class KeysRequest(BaseModel):
    access_key: str
    secret_key: str


@app.get("/api/status")
def api_status():
    access, _ = _get_keys()
    return {"configured": bool(access), "keys_from_env": _env_keys_set()}


@app.post("/api/auth")
def set_keys(req: KeysRequest, request: Request):
    # A cross-site form can send text/plain without a CORS preflight; insist on JSON.
    if not request.headers.get("content-type", "").startswith("application/json"):
        raise HTTPException(status_code=415, detail="Content-Type must be application/json")
    if _env_keys_set():
        raise HTTPException(
            status_code=409,
            detail="Keys are set by TIO_ACCESS_KEY / TIO_SECRET_KEY in the environment; change them there.",
        )
    access, secret = req.access_key.strip(), req.secret_key.strip()
    try:
        _make_tio(access, secret).server.properties()
    except Exception as e:
        raise HTTPException(status_code=401, detail=f"Keys rejected by Tenable: {type(e).__name__}")

    _runtime_keys.update({"access_key": access, "secret_key": secret})
    saved = True
    try:
        _write_keys_file(access, secret)
    except OSError:
        saved = False
    cache.clear()
    return {"ok": True, "saved": saved}


@app.get("/api/server-status")
def get_server_status():
    access, _ = _get_keys()
    if not access:
        return {"configured": False}
    hint = "****" + access[-4:]
    try:
        props = _get_tio().server.properties()
        return {
            "configured": True,
            "keys_from_env": _env_keys_set(),
            "container_id": props.get("container_id") or props.get("server_uuid"),
            "region": props.get("region") or props.get("site_id"),
            "licence": (props.get("license") or {}).get("type"),
            "access_key_hint": hint,
        }
    except Exception as e:
        return {"configured": True, "error": f"{type(e).__name__}: {e}", "access_key_hint": hint}


# ─── Data endpoints ──────────────────────────────────────────────────────────
@app.get("/api/context")
def get_context():
    return {
        "as_of": CONTEXT_AS_OF,
        "deadlines": DEADLINES,
        "facts": FACTS,
        "lookback_days": LOOKBACK_DAYS,
        "verdicts": posture.VERDICTS,
    }


@app.get("/api/pqc-assets")
def get_pqc_assets(
    search: Optional[str] = Query(default=None),
    verdict: Optional[str] = Query(default=None, description="Verdict key, e.g. not_safe"),
    sort: Optional[str] = Query(default=None, description="Field name; prefix with - for descending"),
):
    snap = _snapshot()
    assets = _fleet(snap)
    summary = summary_counts(assets)

    if search:
        s = search.lower()
        assets = [a for a in assets if any(s in (a.get(k) or "").lower() for k in ("name", "ipv4", "os"))]
    if verdict:
        assets = [a for a in assets if a["verdict_key"] == verdict]
    if sort:
        field = sort.lstrip("-")
        if field == "verdict":
            field = "verdict_rank"
        def key(a):
            v = a.get(field)
            return (v is None, v if isinstance(v, (int, float)) else str(v or "").lower())
        assets.sort(key=key, reverse=sort.startswith("-"))

    return {"assets": assets, "total": len(assets), "summary": summary, "fetched_at": snap.fetched_at}


@app.get("/api/pqc-assets/stream")
def stream_pqc_assets():
    """Server-sent events: progress while the export runs, then one event per asset."""
    def sse(obj) -> str:
        return f"data: {json.dumps(obj)}\n\n"

    def generate():
        events: "queue.Queue" = queue.Queue()
        result = {}

        def worker():
            try:
                result["snap"] = _snapshot(progress=lambda n: events.put({"progress": n}))
            except HTTPException as e:
                result["error"] = e.detail
            finally:
                events.put(None)

        threading.Thread(target=worker, daemon=True).start()
        while True:
            ev = events.get()
            if ev is None:
                break
            yield sse(ev)

        if "error" in result:
            yield sse({"error": result["error"]})
            return
        snap = result["snap"]
        assets = _fleet(snap)
        for a in assets:
            yield sse(a)
        yield sse({"done": True, "summary": summary_counts(assets), "fetched_at": snap.fetched_at})

    return StreamingResponse(
        generate(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.get("/api/asset/{uuid}")
def get_asset_detail(uuid: str):
    snap = _snapshot()
    meta = snap.assets.get(uuid)
    if meta is None:
        raise HTTPException(
            status_code=404,
            detail=f"No PQC-relevant findings for asset {uuid} in the last {LOOKBACK_DAYS} days.",
        )
    record = summarise_asset(meta, snap.findings.get(uuid, []), detail=True)
    record["tenable_url"] = TENABLE_ASSET_URL.format(uuid=uuid)
    return record


@app.post("/api/refresh")
def refresh(request: Request):
    if not request.headers.get("content-type", "").startswith("application/json"):
        raise HTTPException(status_code=415, detail="Content-Type must be application/json")
    cache.clear()
    return {"ok": True}


# ─── Static files & page routes ──────────────────────────────────────────────
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/")
def index():
    return FileResponse(os.path.join(STATIC_DIR, "index.html"))


@app.get("/asset")
def asset_page():
    return FileResponse(os.path.join(STATIC_DIR, "asset.html"))


@app.get("/settings")
def settings_page():
    return FileResponse(os.path.join(STATIC_DIR, "settings.html"))


@app.get("/setup")
def setup_page():
    return RedirectResponse(url="/settings", status_code=301)
