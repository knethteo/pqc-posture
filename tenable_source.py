"""Fetch PQC-relevant findings from Tenable Vulnerability Management.

Uses one vulnerability export (``tio.exports.vulns``) filtered to the plugin
IDs in ``posture.PLUGINS``. The export returns every severity, the port of
each finding and its plugin output, so the dashboard needs no per-asset calls.
It replaces the Workbench API, which pyTenable has deprecated and which caps
results at 5,000.
"""

from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Optional, Tuple

from posture import ALL_PLUGIN_IDS, AssetMeta, Finding

LOOKBACK_DAYS = int(os.getenv("PQC_LOOKBACK_DAYS", "30"))
CACHE_TTL = int(os.getenv("PQC_CACHE_TTL", "600"))
EXPORT_TIMEOUT = int(os.getenv("PQC_EXPORT_TIMEOUT", "900"))

SEVERITIES = ["info", "low", "medium", "high", "critical"]


@dataclass
class Snapshot:
    assets: Dict[str, AssetMeta] = field(default_factory=dict)
    findings: Dict[str, List[Finding]] = field(default_factory=dict)
    fetched_at: float = 0.0
    finding_count: int = 0

    def fresh(self) -> bool:
        return self.fetched_at > 0 and time.time() - self.fetched_at < CACHE_TTL


def _str_or_first(value) -> Optional[str]:
    if isinstance(value, list):
        return value[0] if value else None
    return value or None


def parse_export_record(rec: dict) -> Tuple[Optional[AssetMeta], Optional[Finding]]:
    """Map one vulnerability-export record to (AssetMeta, Finding).

    Field names follow developer.tenable.com/reference/exports-vulns-download-chunk.
    Empty attributes are omitted from export chunks, so every field is optional.
    """
    asset = rec.get("asset") or {}
    plugin = rec.get("plugin") or {}
    port = rec.get("port") or {}
    uuid = asset.get("uuid")
    pid = plugin.get("id")
    if not uuid or pid is None:
        return None, None
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return None, None

    os_list = asset.get("operating_system") or []
    if isinstance(os_list, str):
        os_list = [os_list]
    meta = AssetMeta(
        uuid=uuid,
        fqdn=_str_or_first(asset.get("fqdn")),
        hostname=_str_or_first(asset.get("hostname")),
        netbios_name=_str_or_first(asset.get("netbios_name")),
        ipv4=_str_or_first(asset.get("ipv4")),
        ipv6=_str_or_first(asset.get("ipv6")),
        operating_system=list(os_list),
    )
    finding = Finding(
        asset_uuid=uuid,
        plugin_id=pid,
        port=port.get("port"),
        protocol=port.get("protocol"),
        service=port.get("service"),
        severity_id=int(rec.get("severity_id") or 0),
        output=rec.get("output") or "",
        last_found=rec.get("last_found"),
        plugin_name=plugin.get("name"),
    )
    return meta, finding


def build_snapshot(records: Iterable[dict], progress: Optional[Callable[[int], None]] = None) -> Snapshot:
    snap = Snapshot()
    for rec in records:
        meta, finding = parse_export_record(rec)
        if finding is None or finding.plugin_id not in ALL_PLUGIN_IDS:
            continue
        snap.assets.setdefault(meta.uuid, meta)
        snap.findings.setdefault(meta.uuid, []).append(finding)
        snap.finding_count += 1
        if progress and snap.finding_count % 250 == 0:
            progress(snap.finding_count)
    snap.fetched_at = time.time()
    return snap


def export_records(tio) -> Iterable[dict]:
    since = int(time.time()) - LOOKBACK_DAYS * 86400
    return tio.exports.vulns(
        plugin_id=sorted(ALL_PLUGIN_IDS),
        severity=SEVERITIES,
        state=["OPEN", "REOPENED"],
        last_found=since,
        include_plugin_output=True,
        timeout=EXPORT_TIMEOUT,
    )


class SnapshotCache:
    """Holds the latest snapshot; one export runs at a time."""

    def __init__(self) -> None:
        self._snap: Optional[Snapshot] = None
        self._lock = threading.Lock()

    def peek(self) -> Optional[Snapshot]:
        snap = self._snap
        return snap if snap is not None and snap.fresh() else None

    def get(self, tio_factory: Callable[[], object],
            progress: Optional[Callable[[int], None]] = None) -> Snapshot:
        snap = self.peek()
        if snap is not None:
            return snap
        with self._lock:
            snap = self.peek()  # another request may have filled it while we waited
            if snap is not None:
                return snap
            snap = build_snapshot(export_records(tio_factory()), progress)
            self._snap = snap
            return snap

    def clear(self) -> None:
        self._snap = None
