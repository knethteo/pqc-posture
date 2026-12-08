import os
import stat

import pytest
from fastapi.testclient import TestClient

import main
from tenable_source import SnapshotCache, build_snapshot, parse_export_record

UUID = "11111111-2222-3333-4444-555555555555"


def record(pid, port=443, output="", **asset):
    return {
        "asset": {"uuid": UUID, "hostname": "web01", "ipv4": "203.0.113.7",
                  "operating_system": ["Ubuntu 24.04"], **asset},
        "plugin": {"id": pid, "name": "x"},
        "port": {"port": port, "protocol": "TCP", "service": "www"},
        "severity": "info", "severity_id": 0, "state": "OPEN",
        "output": output, "last_found": "2026-12-01T10:00:00.000Z",
    }


class FakeExports:
    def __init__(self, records):
        self.records = records
        self.calls = []

    def vulns(self, **kw):
        self.calls.append(kw)
        return iter(self.records)


class FakeTio:
    def __init__(self, records):
        self.exports = FakeExports(records)


@pytest.fixture
def client(monkeypatch, tmp_path):
    records = [record(277653, output="X25519MLKEM768"), record(298387), record(277650, port=22),
               record(99999)]  # unrelated plugin, must be ignored
    tio = FakeTio(records)
    monkeypatch.setattr(main, "cache", SnapshotCache())
    monkeypatch.setattr(main, "_get_tio", lambda: tio)
    monkeypatch.setattr(main, "KEYS_FILE", str(tmp_path / "keys"))
    monkeypatch.delenv("TIO_ACCESS_KEY", raising=False)
    monkeypatch.delenv("TIO_SECRET_KEY", raising=False)
    c = TestClient(main.app, base_url="http://localhost")
    c.tio = tio
    return c


def test_export_requests_all_severities_and_only_catalogue_plugins(client):
    client.get("/api/pqc-assets")
    [kw] = client.tio.exports.calls
    assert kw["severity"] == ["info", "low", "medium", "high", "critical"]
    assert 277653 in kw["plugin_id"] and 99999 not in kw["plugin_id"]


def test_fleet_reports_partial_asset_with_service_counts(client):
    body = client.get("/api/pqc-assets").json()
    [a] = body["assets"]
    assert (a["verdict_key"], a["services_pq"], a["services_total"], a["ipv4"]) == ("partial", 1, 2, "203.0.113.7")
    assert body["summary"]["partial"] == 1


def test_snapshot_is_cached_between_requests(client):
    client.get("/api/pqc-assets")
    client.get(f"/api/asset/{UUID}")
    assert len(client.tio.exports.calls) == 1


def test_asset_detail_and_unknown_asset(client):
    d = client.get(f"/api/asset/{UUID}").json()
    assert d["name"] == "web01" and d["plugins"]["277653"]["ports"] == ["443/tcp"]
    assert client.get("/api/asset/does-not-exist").status_code == 404


def test_stream_ends_with_summary(client):
    lines = [l for l in client.get("/api/pqc-assets/stream").text.splitlines() if l.startswith("data:")]
    assert '"done": true' in lines[-1] and UUID in lines[-2]


def test_tenable_failure_is_reported_not_cached_as_empty(client, monkeypatch):
    def boom():
        raise RuntimeError("429 Too Many Requests")
    monkeypatch.setattr(main, "_get_tio", boom)
    r = client.get("/api/pqc-assets")
    assert r.status_code == 502 and "429" in r.json()["detail"]


def test_untrusted_host_header_is_rejected(client):
    assert client.get("/api/status", headers={"host": "evil.example"}).status_code == 400


def test_auth_requires_json_content_type(client):
    r = client.post("/api/auth", content='{"access_key":"a","secret_key":"b"}', headers={"content-type": "text/plain"})
    assert r.status_code in (415, 422)


def test_auth_refuses_when_keys_come_from_env(client, monkeypatch):
    monkeypatch.setenv("TIO_ACCESS_KEY", "a")
    monkeypatch.setenv("TIO_SECRET_KEY", "b")
    assert client.post("/api/auth", json={"access_key": "c", "secret_key": "d"}).status_code == 409


def test_saved_keys_file_is_owner_only(client, monkeypatch):
    class OkTio:
        class server:
            @staticmethod
            def properties():
                return {}
    monkeypatch.setattr(main, "_make_tio", lambda a, s: OkTio)
    assert client.post("/api/auth", json={"access_key": "a", "secret_key": "b"}).json()["saved"] is True
    assert stat.S_IMODE(os.stat(main.KEYS_FILE).st_mode) == 0o600


def test_export_record_with_missing_fields_is_skipped():
    assert parse_export_record({"plugin": {"id": 1}}) == (None, None)
    snap = build_snapshot([{"asset": {"uuid": UUID}, "plugin": {"id": 277650}}])
    assert snap.finding_count == 1 and snap.findings[UUID][0].port is None
