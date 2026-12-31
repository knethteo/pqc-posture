import os
import re
import csv
import io
import time
import json
import tempfile
import threading
import warnings
from concurrent.futures import ThreadPoolExecutor
from typing import Optional, Dict, Any, Set, List, Tuple
from fastapi import FastAPI, HTTPException, Query
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, StreamingResponse, Response
from pydantic import BaseModel
from dotenv import load_dotenv

from pqc_parsers import parse_298387, parse_277652

from plugins_registry import (
    PLUGINS,
    CATEGORY_LABELS,
    ALL_PLUGIN_IDS,
    PLUGIN_NAMES,
    PLUGIN_CATEGORY,
    PLUGIN_ROLES,
    PQC_NOT_SAFE,
    PQC_SAFE,
    PQC_CORE,
    NEUTRAL_CATS,
    WEAKNESS_CATS,
    DISCOVERY_KEYWORDS,
    registry_payload,
    matches_pqc_keyword,
    discover_candidates,
)

warnings.filterwarnings("ignore", category=DeprecationWarning)
load_dotenv()

app = FastAPI(title="PQC Posture")

# ─── Plugin Configuration ────────────────────────────────────────────────────
# Plugin/category definitions live in pqc_plugins.json at the repo root and are
# loaded by plugins_registry.py. Edit that file to add / remove plugin IDs.

SEVERITY_NAMES = {0: "Info", 1: "Low", 2: "Medium", 3: "High", 4: "Critical"}

PORT_SERVICES: Dict[int, str] = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 80: "HTTP",
    110: "POP3", 143: "IMAP", 389: "LDAP", 443: "HTTPS",
    465: "SMTPS", 587: "SMTP/TLS", 636: "LDAPS", 993: "IMAPS",
    995: "POP3S", 1433: "MSSQL", 1521: "Oracle DB", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 5985: "WinRM", 5986: "WinRM-HTTPS",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt", 9443: "HTTPS-Alt",
}


def _parse_shors_output(raw_text: str) -> List[dict]:
    """Parse plugin 298387 output into [{service, port, tls_version, display, ciphers}].

    The implementation lives in pqc_parsers.py; this wrapper keeps the historic
    module-level name used by callers and tests.
    """
    return parse_298387(raw_text)


def _fetch_plugin_output(
    tio, uuid: str, plugin_id: int
) -> Tuple[str, bool, Optional[str]]:
    """Fetch a plugin's output text for an asset.

    Returns (raw_text, truncated, error). The workbench helper is tried first;
    on failure we fall back to the raw outputs API. `error` is None when either
    path succeeded, otherwise it describes both failures.
    """
    raw_parts: List[str] = []
    truncated = False

    try:
        outputs = list(tio.workbenches.asset_vuln_output(uuid, plugin_id))
        for record in outputs:
            raw = record.get("plugin_output") or ""
            if not isinstance(raw, str):
                raw = str(raw)
            raw_parts.append(raw)
            if "truncated" in raw.lower():
                truncated = True
        return "\n".join(raw_parts).strip(), truncated, None
    except Exception as primary_err:
        primary_error = str(primary_err)

    try:
        api = getattr(tio, "_api", None)
        if api is None:
            raise RuntimeError("no raw API client available")
        resp = api.get(
            f"workbenches/assets/{uuid}/vulnerabilities/{plugin_id}/outputs"
        ).json()
        for rec in resp.get("outputs", []):
            raw = rec.get("plugin_output") or ""
            if not isinstance(raw, str):
                raw = str(raw)
            raw_parts.append(raw)
            if "truncated" in raw.lower():
                truncated = True
        return "\n".join(raw_parts).strip(), truncated, None
    except Exception as fallback_err:
        return (
            "",
            truncated,
            f"{primary_error}; raw API fallback failed: {fallback_err}",
        )


# ─── Key Management ──────────────────────────────────────────────────────────
_runtime_keys: Dict[str, str] = {}
KEYS_FILE = os.getenv("TIO_KEYS_FILE") or ".tio_keys"


def _save_stored_keys(access_key: str, secret_key: str) -> None:
    """Write API keys to KEYS_FILE with owner-only (0600) permissions.

    The payload is written to a 0600 temp file in the same directory and
    atomically replaced into place, falling back to a direct secure
    create/truncate if the atomic path fails. A final chmod fixes existing
    files that were previously created with wider permissions.
    """
    path = KEYS_FILE
    payload = json.dumps(
        {"access_key": access_key, "secret_key": secret_key}
    ).encode("utf-8")
    directory = os.path.dirname(os.path.abspath(path))
    fd = None
    tmp_path = None
    try:
        try:
            fd, tmp_path = tempfile.mkstemp(prefix=".tio_keys.", dir=directory)
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as f:
                fd = None
                f.write(payload)
            os.replace(tmp_path, path)
            tmp_path = None
        except Exception:
            if fd is not None:
                try:
                    os.close(fd)
                except Exception:
                    pass
                fd = None
            if tmp_path is not None:
                try:
                    os.unlink(tmp_path)
                except Exception:
                    pass
                tmp_path = None
            fd = os.open(
                path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600
            )
            with os.fdopen(fd, "wb") as f:
                fd = None
                f.write(payload)
        try:
            os.chmod(path, 0o600)
        except Exception:
            pass
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except Exception:
                pass
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except Exception:
                pass


def _load_stored_keys() -> None:
    if os.path.exists(KEYS_FILE):
        try:
            os.chmod(KEYS_FILE, 0o600)
        except Exception:
            pass
        try:
            with open(KEYS_FILE) as f:
                _runtime_keys.update(json.load(f))
        except Exception:
            pass


def _get_keys():
    access = os.getenv("TIO_ACCESS_KEY") or _runtime_keys.get("access_key")
    secret = os.getenv("TIO_SECRET_KEY") or _runtime_keys.get("secret_key")
    return access, secret


def _get_tio():
    from tenable.io import TenableIO
    access, secret = _get_keys()
    if not access or not secret:
        raise HTTPException(
            status_code=401,
            detail="Tenable API keys not configured. Visit /setup to add them.",
        )
    return TenableIO(access, secret)


_load_stored_keys()

# ─── Cache ───────────────────────────────────────────────────────────────────
_cache: Dict[str, Any] = {}
_cache_lock = threading.Lock()
CACHE_TTL = 600  # 10 minutes
ESTATE_TTL = 3600  # 1 hour
ESTATE_ERROR_TTL = 600  # 10 minutes
_fleet_lock = threading.Lock()
_estate_lock = threading.Lock()


def _cache_get(key: str, ttl: Optional[int] = None):
    with _cache_lock:
        entry = _cache.get(key)
        if entry is None:
            return None
        data, ts, stored_ttl = entry
        effective_ttl = ttl if ttl is not None else stored_ttl
        if time.time() - ts < effective_ttl:
            return data
        _cache.pop(key, None)
        return None


def _cache_peek(key: str):
    """Return cached data regardless of expiration (or None if absent).

    Unlike _cache_get, this never removes expired entries; it exists for
    stale-while-revalidate callers that need to serve stale data while a
    background refresh runs.
    """
    with _cache_lock:
        entry = _cache.get(key)
        return entry[0] if entry is not None else None


def _cache_is_fresh(key: str, ttl: Optional[int] = None) -> bool:
    with _cache_lock:
        entry = _cache.get(key)
        if entry is None:
            return False
        _, ts, stored_ttl = entry
        effective_ttl = ttl if ttl is not None else stored_ttl
        return time.time() - ts < effective_ttl


def _cache_set(key: str, data: Any, ttl: int = CACHE_TTL) -> None:
    with _cache_lock:
        _cache[key] = (data, time.time(), ttl)


# ─── Error collection for fleet queries ──────────────────────────────────────
# Error contract (shared by /api/pqc-assets and /api/pqc-assets/stream):
#   Each error entry is a JSON-friendly dict:
#     {"stage": "export"|"fleet",
#      "category": <str or None>, "asset": <uuid str or None>,
#      "message": "<exception text>", "count": <int total for this stage>}
#   A stage's "count" is the TOTAL number of errors recorded for that stage
#   across all assets/categories (not the number of samples returned).
#   To keep responses small on large fleets (e.g. 5,000 assets failing), at
#   most MAX_ERROR_SAMPLES_PER_STAGE sample entries are returned per stage;
#   "count" lets the UI report the true total when samples are truncated.
MAX_ERROR_SAMPLES_PER_STAGE = 20
MAX_ERROR_MESSAGE_LEN = 500


class _ErrorCollector:
    """Thread-safe per-stage error collector with sample capping."""

    def __init__(self) -> None:
        import threading
        self._lock = threading.Lock()
        self._samples: Dict[str, List[dict]] = {}  # stage -> sample entries
        self._counts: Dict[str, int] = {}          # stage -> total errors

    def record(
        self,
        stage: str,
        message: Any,
        category: Optional[str] = None,
        asset: Optional[str] = None,
    ) -> None:
        msg = str(message)
        if len(msg) > MAX_ERROR_MESSAGE_LEN:
            msg = msg[:MAX_ERROR_MESSAGE_LEN] + "… (truncated)"
        with self._lock:
            self._counts[stage] = self._counts.get(stage, 0) + 1
            samples = self._samples.setdefault(stage, [])
            if len(samples) < MAX_ERROR_SAMPLES_PER_STAGE:
                samples.append(
                    {
                        "stage": stage,
                        "category": category,
                        "asset": asset,
                        "message": msg,
                    }
                )

    def has_errors(self) -> bool:
        with self._lock:
            return bool(self._counts)

    def total_count(self) -> int:
        with self._lock:
            return sum(self._counts.values())

    def to_list(self) -> List[dict]:
        with self._lock:
            out: List[dict] = []
            for stage, samples in self._samples.items():
                total = self._counts.get(stage, len(samples))
                for entry in samples:
                    e = dict(entry)
                    e["count"] = total
                    out.append(e)
            return out


# ─── Verdict Logic ───────────────────────────────────────────────────────────
def compute_verdict(plugin_ids_present: Set[int], has_non_pqc_findings: bool = False) -> dict:
    has_not_safe = bool(plugin_ids_present & PQC_NOT_SAFE)
    has_safe = bool(plugin_ids_present & PQC_SAFE)
    has_any_core = bool(plugin_ids_present & PQC_CORE)

    if has_not_safe and not has_safe:
        return {"verdict": "Not Quantum-Safe", "verdict_color": "red"}
    if has_safe and not has_not_safe:
        return {"verdict": "Quantum-Safe", "verdict_color": "green"}
    # Has legacy/weak crypto findings but no PQC-specific scan data yet
    if not has_any_core and has_non_pqc_findings:
        return {"verdict": "Review", "verdict_color": "amber"}
    if not has_any_core:
        return {"verdict": "No PQC data", "verdict_color": "grey"}
    return {"verdict": "Review", "verdict_color": "amber"}


# ─── Asset field helpers ──────────────────────────────────────────────────────
# Workbench asset_info() fields are lists; Export API records may deliver the
# same values as strings or lists.

def _as_list(value) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


def _first_nonempty(value):
    for v in _as_list(value):
        if v is None:
            continue
        if isinstance(v, str):
            if v.strip():
                return v
            continue
        return v
    return None


def _asset_name(asset: dict) -> str:
    for field in ("fqdn", "hostname", "netbios_name", "ipv4"):
        val = _first_nonempty(asset.get(field))
        if val is not None:
            return str(val)
    return str(asset.get("id", "Unknown"))


def _first(lst, default=None):
    return lst[0] if lst else default


# ─── Fleet loading via Tenable Export API ────────────────────────────────────
def _coerce_int(value) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _record_plugin_id(rec: dict) -> Optional[int]:
    plugin = rec.get("plugin")
    pid = plugin.get("id") if isinstance(plugin, dict) else None
    if pid is None:
        pid = rec.get("plugin_id")
    return _coerce_int(pid)


def _record_last_seen(asset: dict, rec: dict):
    val = _first_nonempty(asset.get("last_seen"))
    if val is not None:
        return val
    for key in ("last_seen", "last_found"):
        val = _first_nonempty(rec.get(key))
        if val is not None:
            return val
    return None


def _load_fleet_rows(tio, errors: "_ErrorCollector") -> List[dict]:
    """Build fleet rows from the Tenable vulns export API.

    One export job replaces the old per-category workbench queries (which were
    capped at 5,000 assets) and the per-asset enrichment calls.
    """
    store: Dict[str, dict] = {}

    try:
        records = tio.exports.vulns(
            plugin_id=sorted(ALL_PLUGIN_IDS),
            state=["OPEN", "REOPENED"],
            timeout=120,
        )
        for rec in records:
            rec_uid = None
            try:
                if not isinstance(rec, dict):
                    errors.record("export", "export record is not an object")
                    continue
                pid = _record_plugin_id(rec)
                if pid is None:
                    errors.record("export", "export record missing plugin id")
                    continue
                if pid not in ALL_PLUGIN_IDS:
                    continue
                asset = rec.get("asset")
                if not isinstance(asset, dict):
                    errors.record("export", "export record missing asset object")
                    continue
                uid = _first_nonempty(asset.get("uuid")) or _first_nonempty(
                    asset.get("id")
                )
                if uid is None:
                    errors.record("export", "export record missing asset id")
                    continue
                uid = str(uid)
                rec_uid = uid

                entry = store.get(uid)
                if entry is None:
                    entry = {
                        "fqdn": None,
                        "hostname": None,
                        "netbios_name": None,
                        "ipv4": None,
                        "os": None,
                        "last_seen": None,
                        "categories": set(),
                        "plugin_ids": set(),
                    }
                    store[uid] = entry

                for field, key in (
                    ("fqdn", "fqdn"),
                    ("hostname", "hostname"),
                    ("netbios_name", "netbios_name"),
                    ("ipv4", "ipv4"),
                    ("operating_system", "os"),
                ):
                    if entry[key] is None:
                        val = _first_nonempty(asset.get(field))
                        if val is not None:
                            entry[key] = val
                if entry["last_seen"] is None:
                    val = _record_last_seen(asset, rec)
                    if val is not None:
                        entry["last_seen"] = val

                category = PLUGIN_CATEGORY.get(pid)
                if category:
                    entry["categories"].add(category)
                entry["plugin_ids"].add(pid)
            except Exception as e:
                # Record malformed records rather than silently dropping them;
                # partial results are not cached (see _ErrorCollector).
                errors.record("export", e, asset=rec_uid)
                continue
    except Exception as e:
        errors.record("export", e)

    rows: List[dict] = []
    for uid, data in store.items():
        name = (
            data["fqdn"]
            or data["hostname"]
            or data["netbios_name"]
            or data["ipv4"]
            or uid
        )
        categories = data["categories"]
        has_non_pqc = bool(categories & WEAKNESS_CATS)
        rows.append(
            {
                "uuid": uid,
                "name": str(name),
                "ipv4": data["ipv4"],
                "os": data["os"],
                "last_seen": data["last_seen"],
                # Distinct configured plugin IDs present on the asset
                # (not the number of plugin categories that fired).
                "pqc_findings": len(data["plugin_ids"]),
                "plugin_ids": sorted(data["plugin_ids"]),
                # Pass all configured plugin ids so role-based verdicts work
                # regardless of which category a not_safe/safe plugin lives in
                # (compute_verdict intersects with PQC_CORE/PQC_SAFE/etc.).
                **compute_verdict(
                    data["plugin_ids"], has_non_pqc_findings=has_non_pqc
                ),
            }
        )
    return rows


def _get_or_build_fleet_rows(
    tio, errors: "_ErrorCollector"
) -> Tuple[List[dict], bool]:
    """Return (rows, partial), using cache plus a single-flight refresh lock."""
    cached = _cache_get("pqc_assets")
    if cached is not None:
        return cached, False
    with _fleet_lock:
        cached = _cache_get("pqc_assets")
        if cached is not None:
            return cached, False
        rows = _load_fleet_rows(tio, errors)
        partial = errors.has_errors()
        # Partial/errored fleet results are never cached so a retry can recover.
        if not partial:
            _cache_set("pqc_assets", rows)
        return rows, partial


def _get_estate_total(tio) -> Tuple[Optional[int], Optional[str]]:
    """Best-effort count of unique assets in the Tenable estate."""
    try:
        seen: Set[str] = set()
        for rec in tio.exports.assets(timeout=120):
            if not isinstance(rec, dict):
                continue
            aid = _first_nonempty(rec.get("id")) or _first_nonempty(rec.get("uuid"))
            if aid is None:
                continue
            seen.add(str(aid))
        return len(seen), None
    except Exception as e:
        return None, str(e)


_estate_refreshing = False


def _get_estate_total_cached(tio=None) -> dict:
    global _estate_refreshing
    if _cache_is_fresh("estate_total"):
        cached = _cache_get("estate_total")
        if cached is not None:
            return cached
    stale = _cache_peek("estate_total")
    if stale is not None:
        start_refresh = False
        with _estate_lock:
            if not _estate_refreshing:
                _estate_refreshing = True
                start_refresh = True
        if start_refresh:
            try:
                threading.Thread(
                    target=_estate_refresh_worker,
                    args=(tio,),
                    name="estate-refresh",
                    daemon=True,
                ).start()
            except Exception:
                with _estate_lock:
                    _estate_refreshing = False
        return stale
    with _estate_lock:
        cached = _cache_get("estate_total")
        if cached is not None:
            return cached
        if tio is None:
            try:
                tio = _get_tio()
            except Exception as e:
                msg = e.detail if isinstance(e, HTTPException) else str(e)
                return {"total": None, "error": str(msg)}
        total, err = _get_estate_total(tio)
        data = {"total": total, "error": err}
        _cache_set(
            "estate_total",
            data,
            ttl=ESTATE_TTL if err is None else ESTATE_ERROR_TTL,
        )
        return data


def _estate_refresh_worker(tio=None) -> None:
    """Background refresh for a stale estate_total cache entry."""
    global _estate_refreshing
    try:
        if tio is None:
            try:
                tio = _get_tio()
            except Exception as e:
                msg = e.detail if isinstance(e, HTTPException) else str(e)
                if not _cache_is_fresh("estate_total"):
                    _cache_set(
                        "estate_total",
                        {"total": None, "error": str(msg)},
                        ttl=ESTATE_ERROR_TTL,
                    )
                return
        total, err = _get_estate_total(tio)
        if not _cache_is_fresh("estate_total"):
            _cache_set(
                "estate_total",
                {"total": total, "error": err},
                ttl=ESTATE_TTL if err is None else ESTATE_ERROR_TTL,
            )
    except Exception:
        pass
    finally:
        with _estate_lock:
            _estate_refreshing = False


def _coverage_fields(row_count: int, estate: dict) -> dict:
    total = estate.get("total")
    if isinstance(total, int) and total > 0:
        pct = round(min(100.0, 100.0 * row_count / total), 1)
    else:
        pct = None
    return {
        "estate_total": total,
        "coverage_pct": pct,
        "assets_without_findings": (
            max(total - row_count, 0) if isinstance(total, int) else None
        ),
        "coverage_error": estate.get("error"),
    }


def _summarize_rows(rows: List[dict]) -> dict:
    return {
        "total_at_risk": sum(1 for a in rows if a["verdict_color"] == "red"),
        "quantum_safe": sum(1 for a in rows if a["verdict_color"] == "green"),
        "review": sum(1 for a in rows if a["verdict_color"] == "amber"),
        "no_data": sum(1 for a in rows if a["verdict_color"] == "grey"),
    }


def _filter_sort_fleet_rows(
    rows: List[dict],
    search: Optional[str],
    sort: Optional[str],
) -> List[dict]:
    """Apply the fleet list search/sort options shared by JSON and CSV routes."""
    result = list(rows)

    if search:
        s = search.lower()
        result = [
            a for a in result
            if s in (a.get("name") or "").lower()
            or s in (a.get("ipv4") or "").lower()
            or s in (a.get("os") or "").lower()
        ]

    if sort:
        reverse = sort.startswith("-")
        field = sort.lstrip("-")
        result = sorted(result, key=lambda a: (a.get(field) or ""), reverse=reverse)

    return result


# ─── CSV export helpers ──────────────────────────────────────────────────────
FLEET_CSV_COLUMNS = [
    "uuid", "name", "ipv4", "os", "verdict", "verdict_color",
    "pqc_findings", "last_seen",
]
INVENTORY_CSV_COLUMNS = [
    "asset_uuid", "asset_name", "ipv4", "os", "plugin_id", "protocol",
    "port", "protocol_version", "algorithm_role", "algorithm",
    "quantum_classification", "source_field", "notes",
]
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def csv_safe(value) -> str:
    """Stringify a CSV cell and neutralize spreadsheet formula injection."""
    if value is None:
        return ""
    s = str(value)
    if s and s[0] in _CSV_FORMULA_PREFIXES:
        return "'" + s
    return s


def _rows_to_csv(fieldnames: List[str], rows: List[dict]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(
        buf,
        fieldnames=fieldnames,
        extrasaction="ignore",
        lineterminator="\n",
    )
    writer.writeheader()
    for row in rows:
        writer.writerow({col: csv_safe(row.get(col)) for col in fieldnames})
    return buf.getvalue()


def _inventory_csv_row(asset: dict, inv: dict) -> dict:
    """Map one parsed plugin 277652 row to an inventory CSV row."""
    return {
        "asset_uuid": asset.get("uuid"),
        "asset_name": asset.get("name"),
        "ipv4": asset.get("ipv4"),
        "os": asset.get("os"),
        "plugin_id": 277652,
        "protocol": inv.get("protocol"),
        "port": inv.get("port"),
        "protocol_version": inv.get("protocol_version"),
        "algorithm_role": inv.get("algorithm_role"),
        "algorithm": inv.get("algorithm"),
        "quantum_classification": inv.get("quantum_classification"),
        "source_field": inv.get("source_field"),
        "notes": inv.get("notes"),
    }


def _inventory_rows_for_asset(
    tio, uuid: str, asset_name=None, ipv4=None, os=None
) -> Tuple[List[dict], Optional[str]]:
    """Fetch and parse plugin 277652 output for one asset for bulk CSV export.

    Returns (rows, error). An asset with no output (empty text) yields
    ([], None) — treated as "no inventory rows" rather than an error. Fetch
    failures and unparseable JSON yield ([], error_string).
    """
    raw_text, truncated, fetch_err = _fetch_plugin_output(tio, uuid, 277652)
    if fetch_err is not None:
        return [], f"Failed to fetch plugin 277652 output: {fetch_err}"
    if not raw_text.strip():
        return [], None
    try:
        parsed = parse_277652(raw_text)
    except Exception as e:
        msg = f"Could not parse plugin 277652 JSON inventory: {e}"
        if truncated:
            msg += " (plugin output was truncated, so the inventory may be incomplete)"
        return [], msg
    asset = {"uuid": uuid, "name": asset_name, "ipv4": ipv4, "os": os}
    return [_inventory_csv_row(asset, inv) for inv in (parsed or [])], None


# ─── Auth endpoints ──────────────────────────────────────────────────────────
class KeysRequest(BaseModel):
    access_key: str
    secret_key: str


@app.get("/api/status")
def api_status():
    access, _ = _get_keys()
    return {"configured": bool(access)}


@app.post("/api/auth")
def set_keys(req: KeysRequest):
    from tenable.io import TenableIO
    try:
        tio = TenableIO(req.access_key, req.secret_key)
        # Lightweight validation: just iterate one asset
        for _ in tio.workbenches.assets():
            break
    except Exception as e:
        raise HTTPException(status_code=401, detail=f"Keys rejected by Tenable: {e}")

    _runtime_keys["access_key"] = req.access_key
    _runtime_keys["secret_key"] = req.secret_key

    try:
        _save_stored_keys(req.access_key, req.secret_key)
    except Exception:
        pass

    with _cache_lock:
        _cache.clear()
    return {"ok": True}


@app.get("/api/server-status")
def get_server_status():
    access, _ = _get_keys()
    if not access:
        return {"configured": False}
    try:
        tio = _get_tio()
        props = tio.server.properties()

        # The user-facing "container" is the Tenable VM instance
        # (users' container_uuid), not server.properties.server_uuid.
        container_id = None
        try:
            users = tio.users.list()
            if isinstance(users, dict):
                users = users.get("users") or []
            for user in users or []:
                if isinstance(user, dict) and user.get("container_uuid"):
                    container_id = user["container_uuid"]
                    break
        except Exception:
            pass
        if not container_id:
            container_id = props.get("server_uuid")

        licence = props.get("license") or {}
        licence_type = licence.get("type")
        if not licence_type:
            packages = licence.get("packages") or {}
            tenants = packages.get("tenants") or {}
            for key in ("subscription", "evaluation"):
                name = (tenants.get(key) or {}).get("name")
                if name:
                    licence_type = name
                    break
            if not licence_type:
                skus = packages.get("active_skus") or []
                if skus:
                    licence_type = ", ".join(skus)

        return {
            "configured": True,
            "container_id":   container_id,
            "container_name": props.get("nessus_type"),
            "region":         props.get("region") or props.get("site_id"),
            "licence":        licence_type,
            "access_key_hint": access[:8] + "****",
        }
    except Exception as e:
        return {"configured": True, "error": str(e), "access_key_hint": access[:8] + "****"}


# ─── Plugin registry & discovery endpoints ───────────────────────────────────
@app.get("/api/plugins")
def get_plugins():
    return registry_payload()


@app.get("/api/plugins/discover")
def discover_plugins(days: int = Query(default=30, ge=1, le=365)):
    cache_key = f"discover_{days}"
    cached = _cache_get(cache_key)
    if cached is not None:
        return cached

    tio = _get_tio()
    try:
        result = discover_candidates(tio, days=days)
    except Exception as e:
        raise HTTPException(
            status_code=502, detail=f"Plugin discovery failed: {e}"
        )
    _cache_set(cache_key, result, ttl=ESTATE_TTL)
    return result


@app.get("/api/pqc-assets")
def get_pqc_assets(
    search: Optional[str] = Query(default=None),
    sort: Optional[str] = Query(default=None),
):
    cache_key = "pqc_assets"
    errors = _ErrorCollector()
    cached = _cache_get(cache_key)
    partial = False
    tio = None

    if cached is None:
        tio = _get_tio()
        cached, partial = _get_or_build_fleet_rows(tio, errors)

    # Summary counts from full (unfiltered) cached list
    summary = _summarize_rows(cached)
    estate = _get_estate_total_cached(tio)
    coverage = _coverage_fields(len(cached), estate)
    summary["estate_total"] = coverage["estate_total"]
    summary["coverage_pct"] = coverage["coverage_pct"]
    summary["assets_without_findings"] = coverage["assets_without_findings"]

    result = _filter_sort_fleet_rows(cached, search, sort)

    return {
        "assets": result,
        "total": len(result),
        "summary": summary,
        "partial": partial,
        "errors": errors.to_list(),
        "coverage_error": coverage["coverage_error"],
    }


@app.get("/api/pqc-assets.csv")
def get_pqc_assets_csv(
    search: Optional[str] = Query(default=None),
    sort: Optional[str] = Query(default=None),
):
    tio = _get_tio()
    errors = _ErrorCollector()
    rows, partial = _get_or_build_fleet_rows(tio, errors)
    filtered = _filter_sort_fleet_rows(rows, search, sort)
    return Response(
        content=_rows_to_csv(FLEET_CSV_COLUMNS, filtered),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="pqc-posture-assets.csv"',
            "X-Partial": "true" if partial else "false",
            "X-Error-Count": str(errors.total_count()),
        },
    )


# ─── Fleet stream endpoint (SSE) ─────────────────────────────────────────────
@app.get("/api/pqc-assets/stream")
def stream_pqc_assets():
    def generate():
        errors = _ErrorCollector()

        cached = _cache_get("pqc_assets")
        if cached is not None:
            rows = cached
            partial = False
            estate = _get_estate_total_cached()
        else:
            try:
                tio = _get_tio()
            except Exception as e:
                # Surface configuration/auth failures as a final SSE event rather
                # than crashing the stream silently.
                msg = e.detail if isinstance(e, HTTPException) else str(e)
                err = {
                    "stage": "fleet",
                    "category": None,
                    "asset": None,
                    "message": str(msg),
                    "count": 1,
                }
                yield f'data: {json.dumps({"done": True, "error": str(msg), "partial": True, "errors": [err], "coverage_error": None})}\n\n'
                return

            rows, partial = _get_or_build_fleet_rows(tio, errors)
            estate = _get_estate_total_cached(tio)

        for a in rows:
            yield f"data: {json.dumps(a)}\n\n"

        coverage = _coverage_fields(len(rows), estate)
        summary = _summarize_rows(rows)
        summary["estate_total"] = coverage["estate_total"]
        summary["coverage_pct"] = coverage["coverage_pct"]
        summary["assets_without_findings"] = coverage["assets_without_findings"]

        yield f'data: {json.dumps({"done": True, "summary": summary, "partial": partial, "errors": errors.to_list(), "coverage_error": coverage["coverage_error"]})}\n\n'

    return StreamingResponse(
        generate(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )



@app.get("/api/asset/{uuid}")
def get_asset_detail(uuid: str):
    cache_key = f"asset_{uuid}"
    cached = _cache_get(cache_key)
    if cached is not None:
        return cached

    tio = _get_tio()

    # Asset info — fields: id, fqdn, hostname, netbios_name, ipv4,
    #                       operating_system, last_seen
    try:
        asset_info = tio.workbenches.asset_info(uuid)
    except Exception as e:
        raise HTTPException(status_code=404, detail=f"Asset not found: {e}")

    # All vulns for this asset — each record: plugin_id (int), plugin_name,
    #                             severity (int 0-4), count (int)
    try:
        raw_vulns = list(tio.workbenches.asset_vulns(uuid))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error fetching vulnerabilities: {e}")

    # Build plugin presence map
    plugin_ids_present: Set[int] = set()
    plugin_map: Dict[int, dict] = {}
    unregistered_pqc: Dict[int, dict] = {}

    for vuln in raw_vulns:
        pid_raw = vuln.get("plugin_id")
        pid = _coerce_int(pid_raw) if pid_raw is not None else None
        if pid is None:
            continue
        sev_int = vuln.get("severity", 0)
        if pid not in ALL_PLUGIN_IDS:
            plugin_name = vuln.get("plugin_name") or ""
            matched = matches_pqc_keyword(plugin_name)
            if matched:
                existing = unregistered_pqc.get(pid)
                if existing is None:
                    unregistered_pqc[pid] = {
                        "id": pid,
                        "name": plugin_name,
                        "severity": SEVERITY_NAMES.get(sev_int, str(sev_int)),
                        "count": vuln.get("count", 1),
                        "matched_keywords": list(matched),
                    }
                else:
                    for kw in matched:
                        if kw not in existing["matched_keywords"]:
                            existing["matched_keywords"].append(kw)
            continue
        plugin_ids_present.add(pid)
        plugin_map[pid] = {
            "id": pid,
            "name": PLUGIN_NAMES.get(pid) or vuln.get("plugin_name") or "",
            "category": PLUGIN_CATEGORY.get(pid, "other"),
            "severity": SEVERITY_NAMES.get(sev_int, str(sev_int)),
            "count": vuln.get("count", 1),
            "present": True,
        }

    # Mark absent plugins
    for pid in ALL_PLUGIN_IDS:
        if pid not in plugin_map:
            plugin_map[pid] = {
                "id": pid,
                "name": PLUGIN_NAMES.get(pid, ""),
                "category": PLUGIN_CATEGORY.get(pid, "other"),
                "present": False,
            }

    # Shor's cipher list from plugin 298387 — parsed into service groups
    shors_services: List[dict] = []
    shors_truncated = False
    shors_raw_output = ""
    shors_tenable_url = (
        f"https://cloud.tenable.com/app.html#/workbench/assets/{uuid}"
        "/vulnerabilities/all/vulnerabilities/current"
    )

    if 298387 in plugin_ids_present:
        # Historical behavior: 298387 fetch failures are silent (empty output).
        shors_raw_output, shors_truncated, _shors_fetch_err = _fetch_plugin_output(
            tio, uuid, 298387
        )
        shors_services = _parse_shors_output(shors_raw_output)

    # Cipher/protocol inventory from plugin 277652 (JSON output)
    cipher_inventory: List[dict] = []
    cipher_inventory_truncated = False
    cipher_inventory_error: Optional[str] = None

    if 277652 in plugin_ids_present:
        inv_raw_text, inv_truncated, inv_fetch_err = _fetch_plugin_output(
            tio, uuid, 277652
        )
        cipher_inventory_truncated = inv_truncated
        if inv_fetch_err is not None:
            cipher_inventory_error = (
                f"Failed to fetch plugin 277652 output: {inv_fetch_err}"
            )
        elif not inv_raw_text.strip():
            cipher_inventory_error = "Plugin 277652 produced no inventory output"
        else:
            try:
                cipher_inventory = parse_277652(inv_raw_text)
            except Exception as e:
                cipher_inventory = []
                cipher_inventory_error = (
                    f"Could not parse plugin 277652 JSON inventory: {e}"
                )
                if inv_truncated:
                    cipher_inventory_error += (
                        " (plugin output was truncated, so the inventory "
                        "may be incomplete)"
                    )

    # Extract asset fields
    fqdns    = asset_info.get("fqdn")     or []
    hostnames = asset_info.get("hostname") or []
    netbios  = asset_info.get("netbios_name") or []
    ipv4s    = asset_info.get("ipv4")     or []
    os_list  = asset_info.get("operating_system") or []

    NON_PQC_IDS = {pid for cat, grp in PLUGINS.items() if cat in WEAKNESS_CATS for pid in grp}
    has_non_pqc = bool(plugin_ids_present & NON_PQC_IDS)

    result = {
        "uuid": uuid,
        "name": _first(fqdns + hostnames + netbios + ipv4s, "Unknown"),
        "ipv4": _first(ipv4s),
        "os": _first(os_list),
        "last_seen": asset_info.get("last_seen"),
        "fqdns": fqdns,
        "hostnames": hostnames,
        **compute_verdict(plugin_ids_present, has_non_pqc_findings=has_non_pqc),
        "plugins": {str(pid): data for pid, data in plugin_map.items()},
        "shors_services": shors_services,
        "shors_raw_output": shors_raw_output,
        "shors_truncated": shors_truncated,
        "shors_tenable_url": shors_tenable_url,
        "plugin_ids_present": sorted(plugin_ids_present),
        "unregistered_pqc_plugins": sorted(
            unregistered_pqc.values(), key=lambda p: p["id"]
        ),
        "cipher_inventory": cipher_inventory,
        "cipher_inventory_error": cipher_inventory_error,
        "cipher_inventory_truncated": cipher_inventory_truncated,
    }

    _cache_set(cache_key, result)
    return result


@app.get("/api/asset/{uuid}/inventory.csv")
def get_asset_inventory_csv(uuid: str):
    detail = get_asset_detail(uuid)
    inv_rows = detail.get("cipher_inventory") or []
    asset = {
        "uuid": detail.get("uuid", uuid),
        "name": detail.get("name"),
        "ipv4": detail.get("ipv4"),
        "os": detail.get("os"),
    }
    rows = [_inventory_csv_row(asset, inv) for inv in inv_rows]
    has_error = bool(detail.get("cipher_inventory_error"))
    safe_uuid = re.sub(r"[^A-Za-z0-9._-]", "_", uuid)
    return Response(
        content=_rows_to_csv(INVENTORY_CSV_COLUMNS, rows),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": (
                f'attachment; filename="pqc-inventory-{safe_uuid}.csv"'
            ),
            "X-Inventory-Error": "true" if has_error else "false",
            "X-Inventory-Rows": str(len(rows)),
        },
    )


@app.get("/api/inventory.csv")
def get_inventory_csv(
    search: Optional[str] = Query(default=None),
    sort: Optional[str] = Query(default=None),
):
    tio = _get_tio()
    errors = _ErrorCollector()
    fleet_rows, fleet_partial = _get_or_build_fleet_rows(tio, errors)
    filtered = _filter_sort_fleet_rows(fleet_rows, search, sort)
    candidates = [
        row for row in filtered
        if 277652 in (row.get("plugin_ids") or [])
    ]

    def _process(row):
        try:
            return row, _inventory_rows_for_asset(
                tio,
                row.get("uuid") or "",
                row.get("name"),
                row.get("ipv4"),
                row.get("os"),
            )
        except Exception as e:
            return row, ([], str(e))

    if candidates:
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(_process, candidates))
    else:
        results = []

    inv_rows: List[dict] = []
    inv_error_count = 0
    inv_error_samples: List[str] = []
    for row, (rows, err) in results:
        if err:
            inv_error_count += 1
            if len(inv_error_samples) < MAX_ERROR_SAMPLES_PER_STAGE:
                inv_error_samples.append(
                    f"{row.get('uuid') or '?'}: {err}"
                )
        inv_rows.extend(rows)

    partial = fleet_partial or bool(inv_error_count)
    total_errors = errors.total_count() + inv_error_count
    # Bulk inventory is not cached; repeated requests re-fetch plugin output
    # so a partial/transient API failure never sticks as stale data.
    return Response(
        content=_rows_to_csv(INVENTORY_CSV_COLUMNS, inv_rows),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": (
                'attachment; filename="pqc-posture-inventory.csv"'
            ),
            "X-Partial": "true" if partial else "false",
            "X-Error-Count": str(total_errors),
            "X-Inventory-Assets": str(len(candidates)),
        },
    )


# ─── Static files & page routes ──────────────────────────────────────────────
app.mount("/static", StaticFiles(directory="static"), name="static")


@app.get("/")
def index():
    return FileResponse("static/index.html")


@app.get("/asset")
def asset_page():
    return FileResponse("static/asset.html")


@app.get("/settings")
def settings_page():
    return FileResponse("static/settings.html")


@app.get("/scan-guide")
def scan_guide_page():
    return FileResponse("static/scan-guide.html")


@app.get("/setup")
def setup_page():
    from fastapi.responses import RedirectResponse
    return RedirectResponse(url="/settings", status_code=301)
