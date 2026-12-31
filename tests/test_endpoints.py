import asyncio
import json
import unittest
from unittest import mock

from fastapi import HTTPException

import main


def _rec(plugin_id, **asset_fields):
    return {"plugin": {"id": plugin_id}, "asset": asset_fields}


class FakeExports:
    def __init__(
        self,
        vulns_records=None,
        vulns_error=None,
        assets_records=None,
        assets_error=None,
    ):
        self.vulns_records = vulns_records if vulns_records is not None else []
        self.vulns_error = vulns_error
        self.assets_records = assets_records if assets_records is not None else []
        self.assets_error = assets_error
        self.vuln_calls = []
        self.asset_calls = []

    def vulns(self, **kwargs):
        self.vuln_calls.append(kwargs)
        if self.vulns_error is not None:
            raise self.vulns_error
        return self.vulns_records

    def assets(self, **kwargs):
        self.asset_calls.append(kwargs)
        if self.assets_error is not None:
            raise self.assets_error
        return self.assets_records


class FakeTio:
    def __init__(
        self,
        vulns_records=None,
        vulns_error=None,
        assets_records=None,
        assets_error=None,
    ):
        self.exports = FakeExports(
            vulns_records=vulns_records,
            vulns_error=vulns_error,
            assets_records=assets_records,
            assets_error=assets_error,
        )


def collect_sse(response):
    """Drain a StreamingResponse's async body iterator into parsed SSE events."""
    async def _collect():
        chunks = []
        async for chunk in response.body_iterator:
            if isinstance(chunk, bytes):
                chunk = chunk.decode("utf-8")
            chunks.append(chunk)
        return chunks

    chunks = asyncio.run(_collect())
    events = []
    for chunk in chunks:
        for block in chunk.split("\n\n"):
            block = block.strip()
            if not block:
                continue
            for line in block.splitlines():
                if line.startswith("data: "):
                    events.append(json.loads(line[len("data: "):]))
    return events


class EndpointBase(unittest.TestCase):
    def setUp(self):
        with main._cache_lock:
            main._cache.clear()
        self.addCleanup(self._clear_cache)

    def _clear_cache(self):
        with main._cache_lock:
            main._cache.clear()


class PluginsEndpointTests(EndpointBase):
    def test_get_plugins_returns_registry_payload(self):
        payload = main.get_plugins()
        self.assertEqual(payload, main.registry_payload())
        self.assertEqual(set(payload.keys()), {"categories", "plugins", "discovery_keywords"})
        self.assertEqual(len(payload["plugins"]), 46)


class PqcAssetsEndpointTests(EndpointBase):
    def test_get_pqc_assets_success_and_coverage_summary(self):
        fake = FakeTio(
            vulns_records=[_rec(277650, uuid="u1", fqdn="a.com")],
            assets_records=[{"id": "u1"}, {"id": "u2"}, {"id": "u3"}],
        )
        with mock.patch.object(main, "_get_tio", return_value=fake) as get_tio:
            result = main.get_pqc_assets(search=None, sort=None)
        get_tio.assert_called_once_with()

        self.assertEqual(
            set(result.keys()),
            {"assets", "total", "summary", "partial", "errors", "coverage_error"},
        )
        self.assertEqual(result["total"], 1)
        self.assertEqual(len(result["assets"]), 1)
        row = result["assets"][0]
        self.assertEqual(row["uuid"], "u1")
        self.assertEqual(row["name"], "a.com")
        self.assertEqual(row["pqc_findings"], 1)
        self.assertEqual(row["verdict"], "Not Quantum-Safe")
        self.assertEqual(row["verdict_color"], "red")
        self.assertEqual(
            result["summary"],
            {
                "total_at_risk": 1,
                "quantum_safe": 0,
                "review": 0,
                "no_data": 0,
                "estate_total": 3,
                "coverage_pct": 33.3,
                "assets_without_findings": 2,
            },
        )
        self.assertIs(result["partial"], False)
        self.assertEqual(result["errors"], [])
        self.assertIsNone(result["coverage_error"])
        with main._cache_lock:
            self.assertIn("pqc_assets", main._cache)
            self.assertIn("estate_total", main._cache)

    def test_success_cached_second_call_skips_tio(self):
        fake = FakeTio(
            vulns_records=[_rec(277653, uuid="u1", fqdn="safe.com")],
            assets_records=[{"id": "u1"}],
        )
        with mock.patch.object(main, "_get_tio", return_value=fake):
            first = main.get_pqc_assets(search=None, sort=None)

        with mock.patch.object(
            main, "_get_tio", side_effect=AssertionError("should be cached")
        ):
            second = main.get_pqc_assets(search=None, sort=None)

        self.assertEqual(second["assets"], first["assets"])
        self.assertEqual(second["summary"], first["summary"])
        self.assertIs(second["partial"], False)
        self.assertEqual(second["errors"], [])
        self.assertEqual(len(fake.exports.vuln_calls), 1)
        self.assertEqual(len(fake.exports.asset_calls), 1)

    def test_partial_result_is_not_cached(self):
        fake = FakeTio(
            vulns_error=RuntimeError("vulns down"),
            assets_records=[{"id": "u1"}],
        )
        with mock.patch.object(main, "_get_tio", return_value=fake):
            result = main.get_pqc_assets(search=None, sort=None)

        self.assertIs(result["partial"], True)
        self.assertEqual(result["assets"], [])
        self.assertEqual(result["total"], 0)
        self.assertEqual(len(result["errors"]), 1)
        err = result["errors"][0]
        self.assertEqual(err["stage"], "export")
        self.assertEqual(err["message"], "vulns down")
        self.assertEqual(err["count"], 1)
        self.assertEqual(result["summary"]["estate_total"], 1)
        self.assertEqual(result["summary"]["coverage_pct"], 0.0)
        self.assertEqual(result["summary"]["assets_without_findings"], 1)
        with main._cache_lock:
            self.assertNotIn("pqc_assets", main._cache)

    def test_estate_error_surfaced_as_coverage_error(self):
        fake = FakeTio(
            vulns_records=[_rec(277653, uuid="u1", hostname="safe.example")],
            assets_error=RuntimeError("estate down"),
        )
        with mock.patch.object(main, "_get_tio", return_value=fake):
            result = main.get_pqc_assets(search=None, sort=None)

        self.assertEqual(result["coverage_error"], "estate down")
        self.assertIsNone(result["summary"]["estate_total"])
        self.assertIsNone(result["summary"]["coverage_pct"])
        self.assertIsNone(result["summary"]["assets_without_findings"])
        self.assertIs(result["partial"], False)
        self.assertEqual(result["errors"], [])
        self.assertEqual(len(result["assets"]), 1)

    def test_search_and_sort_filters(self):
        fake = FakeTio(
            vulns_records=[
                _rec(277650, uuid="u1", fqdn="alpha.example"),
                _rec(277653, uuid="u2", fqdn="beta.example"),
            ],
            assets_records=[{"id": "u1"}, {"id": "u2"}],
        )
        with mock.patch.object(main, "_get_tio", return_value=fake):
            result = main.get_pqc_assets(search="alpha", sort=None)
        self.assertEqual(result["total"], 1)
        self.assertEqual([a["uuid"] for a in result["assets"]], ["u1"])

        with mock.patch.object(main, "_get_tio", return_value=fake):
            result = main.get_pqc_assets(search=None, sort="-name")
        self.assertEqual([a["uuid"] for a in result["assets"]], ["u2", "u1"])


class StreamEndpointTests(EndpointBase):
    def test_stream_emits_asset_events_and_done_summary(self):
        fake = FakeTio(
            vulns_records=[
                _rec(277650, uuid="u1", fqdn="a.example"),
                _rec(277653, uuid="u2", fqdn="b.example"),
            ],
            assets_records=[{"id": "u1"}, {"id": "u2"}],
        )
        with mock.patch.object(main, "_get_tio", return_value=fake):
            response = main.stream_pqc_assets()
            events = collect_sse(response)

        self.assertEqual(response.media_type, "text/event-stream")
        self.assertEqual(len(events), 3)
        asset_events = events[:-1]
        self.assertEqual({e["uuid"] for e in asset_events}, {"u1", "u2"})
        self.assertTrue(all("done" not in e for e in asset_events))

        done = events[-1]
        self.assertIs(done["done"], True)
        self.assertIs(done["partial"], False)
        self.assertEqual(done["errors"], [])
        self.assertIsNone(done["coverage_error"])
        self.assertEqual(
            done["summary"],
            {
                "total_at_risk": 1,
                "quantum_safe": 1,
                "review": 0,
                "no_data": 0,
                "estate_total": 2,
                "coverage_pct": 100.0,
                "assets_without_findings": 0,
            },
        )

    def test_stream_missing_keys_emits_single_error_done_event(self):
        detail = "Tenable API keys not configured. Visit /setup to add them."
        with mock.patch.object(
            main,
            "_get_tio",
            side_effect=HTTPException(status_code=401, detail=detail),
        ):
            response = main.stream_pqc_assets()
            events = collect_sse(response)

        self.assertEqual(len(events), 1)
        ev = events[0]
        self.assertIs(ev["done"], True)
        self.assertIs(ev["partial"], True)
        self.assertEqual(ev["error"], detail)
        self.assertEqual(
            ev["errors"],
            [
                {
                    "stage": "fleet",
                    "category": None,
                    "asset": None,
                    "message": detail,
                    "count": 1,
                }
            ],
        )
        self.assertIsNone(ev["coverage_error"])
        self.assertNotIn("summary", ev)

    def test_stream_cache_hit_emits_cached_rows_without_tio(self):
        cached_row = {
            "uuid": "u1",
            "name": "cached.example",
            "verdict_color": "green",
        }
        main._cache_set("pqc_assets", [cached_row])
        main._cache_set("estate_total", {"total": 2, "error": None})

        with mock.patch.object(
            main, "_get_tio", side_effect=AssertionError("cached path must not call _get_tio")
        ):
            response = main.stream_pqc_assets()
            events = collect_sse(response)

        self.assertEqual(len(events), 2)
        self.assertEqual(events[0], cached_row)
        done = events[1]
        self.assertIs(done["done"], True)
        self.assertIs(done["partial"], False)
        self.assertEqual(done["errors"], [])
        self.assertIsNone(done["coverage_error"])
        self.assertEqual(
            done["summary"],
            {
                "total_at_risk": 0,
                "quantum_safe": 1,
                "review": 0,
                "no_data": 0,
                "estate_total": 2,
                "coverage_pct": 50.0,
                "assets_without_findings": 1,
            },
        )


class DiscoverEndpointTests(EndpointBase):
    def test_discover_candidates_result_is_cached(self):
        fake_tio = object()
        payload = {
            "since": "2026-12-01",
            "scanned": 1,
            "candidates": [],
            "truncated": False,
        }
        with mock.patch.object(main, "_get_tio", return_value=fake_tio) as get_tio, \
                mock.patch.object(
                    main, "discover_candidates", return_value=payload
                ) as discover:
            result = main.discover_plugins(days=30)
            self.assertEqual(result, payload)
            discover.assert_called_once_with(fake_tio, days=30)
            get_tio.assert_called_once_with()

            # Second call is served from cache.
            result2 = main.discover_plugins(days=30)
            self.assertEqual(result2, payload)
            discover.assert_called_once()
            get_tio.assert_called_once()

        with main._cache_lock:
            self.assertIn("discover_30", main._cache)
            self.assertEqual(main._cache["discover_30"][2], main.ESTATE_TTL)

    def test_discover_failure_raises_502_and_is_not_cached(self):
        with mock.patch.object(main, "_get_tio", return_value=object()), \
                mock.patch.object(
                    main, "discover_candidates", side_effect=RuntimeError("boom")
                ):
            with self.assertRaises(HTTPException) as ctx:
                main.discover_plugins(days=30)

        exc = ctx.exception
        self.assertEqual(exc.status_code, 502)
        self.assertTrue(exc.detail.startswith("Plugin discovery failed:"))
        self.assertIn("boom", exc.detail)
        with main._cache_lock:
            self.assertNotIn("discover_30", main._cache)


class FakeWorkbenches:
    def __init__(
        self,
        info=None,
        vulns=None,
        outputs=None,
        info_error=None,
        vulns_error=None,
        outputs_error=None,
    ):
        self.info_data = info if info is not None else {}
        self.vulns_data = vulns if vulns is not None else []
        self.outputs_data = outputs if outputs is not None else []
        self.info_error = info_error
        self.vulns_error = vulns_error
        self.outputs_error = outputs_error
        self.calls = []

    def asset_info(self, uuid):
        self.calls.append(("asset_info", uuid))
        if self.info_error is not None:
            raise self.info_error
        return self.info_data

    def asset_vulns(self, uuid):
        self.calls.append(("asset_vulns", uuid))
        if self.vulns_error is not None:
            raise self.vulns_error
        return list(self.vulns_data)

    def asset_vuln_output(self, uuid, plugin_id):
        self.calls.append(("asset_vuln_output", uuid, plugin_id))
        if self.outputs_error is not None:
            raise self.outputs_error
        return list(self.outputs_data)


class FakeResponse:
    def __init__(self, data):
        self.data = data

    def json(self):
        return self.data


class FakeApi:
    def __init__(self, data=None, error=None):
        self.data = data
        self.error = error
        self.paths = []

    def get(self, path):
        self.paths.append(path)
        if self.error is not None:
            raise self.error
        return FakeResponse(self.data)


class FakeAssetTio:
    def __init__(self, workbenches, api=None):
        self.workbenches = workbenches
        if api is not None:
            self._api = api


class AssetDetailEndpointTests(EndpointBase):
    def test_detail_with_known_and_unregistered_pqc_plugins(self):
        info = {
            "id": ["u1"],
            "fqdn": ["web.example.com"],
            "hostname": ["web"],
            "netbios_name": ["WEB"],
            "ipv4": ["10.0.0.1"],
            "operating_system": ["Linux"],
            "last_seen": "2026-01-01T00:00:00Z",
        }
        vulns = [
            {
                "plugin_id": 277650,
                "plugin_name": "ignored custom name",
                "severity": 3,
                "count": 2,
            },
            {
                "plugin_id": 999001,
                "plugin_name": "Post-quantum Foo",
                "severity": 2,
                "count": 4,
            },
            {
                "plugin_id": 999002,
                "plugin_name": "Some Random Thing",
                "severity": 1,
                "count": 1,
            },
            {"plugin_name": "Post-quantum without id"},
        ]
        wb = FakeWorkbenches(info=info, vulns=vulns)
        with mock.patch.object(main, "_get_tio", return_value=FakeAssetTio(wb)):
            result = main.get_asset_detail("u1")

        self.assertEqual(
            set(result.keys()),
            {
                "uuid",
                "name",
                "ipv4",
                "os",
                "last_seen",
                "fqdns",
                "hostnames",
                "verdict",
                "verdict_color",
                "plugins",
                "shors_services",
                "shors_raw_output",
                "shors_truncated",
                "shors_tenable_url",
                "plugin_ids_present",
                "unregistered_pqc_plugins",
                "cipher_inventory",
                "cipher_inventory_error",
                "cipher_inventory_truncated",
            },
        )
        self.assertEqual(result["uuid"], "u1")
        self.assertEqual(result["name"], "web.example.com")
        self.assertEqual(result["ipv4"], "10.0.0.1")
        self.assertEqual(result["os"], "Linux")
        self.assertEqual(result["last_seen"], "2026-01-01T00:00:00Z")
        self.assertEqual(result["fqdns"], ["web.example.com"])
        self.assertEqual(result["hostnames"], ["web"])
        self.assertEqual(result["verdict"], "Not Quantum-Safe")
        self.assertEqual(result["verdict_color"], "red")
        self.assertEqual(result["plugin_ids_present"], [277650])

        self.assertEqual(len(result["plugins"]), len(main.ALL_PLUGIN_IDS))
        self.assertEqual(
            set(result["plugins"].keys()),
            {str(pid) for pid in main.ALL_PLUGIN_IDS},
        )
        present = result["plugins"]["277650"]
        self.assertEqual(
            present,
            {
                "id": 277650,
                "name": main.PLUGIN_NAMES[277650],
                "category": "core_pqc",
                "severity": "High",
                "count": 2,
                "present": True,
            },
        )
        absent = result["plugins"]["277652"]
        self.assertEqual(
            absent,
            {
                "id": 277652,
                "name": main.PLUGIN_NAMES[277652],
                "category": "core_pqc",
                "present": False,
            },
        )

        self.assertEqual(
            result["unregistered_pqc_plugins"],
            [
                {
                    "id": 999001,
                    "name": "Post-quantum Foo",
                    "severity": "Medium",
                    "count": 4,
                    "matched_keywords": ["post-quantum", "quantum"],
                }
            ],
        )
        self.assertNotIn("999002", result["plugins"])
        self.assertEqual(result["shors_services"], [])
        self.assertEqual(result["shors_raw_output"], "")
        self.assertIs(result["shors_truncated"], False)
        self.assertEqual(result["cipher_inventory"], [])
        self.assertIsNone(result["cipher_inventory_error"])
        self.assertIs(result["cipher_inventory_truncated"], False)
        self.assertNotIn(
            ("asset_vuln_output", "u1", 277652), wb.calls
        )
        self.assertEqual(
            result["shors_tenable_url"],
            "https://cloud.tenable.com/app.html#/workbench/assets/u1"
            "/vulnerabilities/all/vulnerabilities/current",
        )

        # Result is cached under asset_<uuid>; second call skips workbenches.
        with main._cache_lock:
            self.assertIn("asset_u1", main._cache)
        calls_before = list(wb.calls)
        with mock.patch.object(
            main, "_get_tio", side_effect=AssertionError("should be cached")
        ):
            again = main.get_asset_detail("u1")
        self.assertEqual(again, result)
        self.assertEqual(wb.calls, calls_before)

    def test_known_plugin_verdict_variants(self):
        cases = [
            (
                [{"plugin_id": 277653, "plugin_name": "safe", "severity": 0, "count": 1}],
                "Quantum-Safe",
                "green",
                [277653],
            ),
            (
                [
                    {"plugin_id": 277650, "plugin_name": "a", "severity": 3, "count": 1},
                    {"plugin_id": 277653, "plugin_name": "b", "severity": 0, "count": 1},
                ],
                "Review",
                "amber",
                [277650, 277653],
            ),
            (
                [{"plugin_id": 21643, "plugin_name": "c", "severity": 2, "count": 1}],
                "Review",
                "amber",
                [21643],
            ),
            (
                [{"plugin_id": 277652, "plugin_name": "d", "severity": 0, "count": 1}],
                "Review",
                "amber",
                [277652],
            ),
            (
                [{"plugin_id": 999001, "plugin_name": "Post-quantum Foo"}],
                "No PQC data",
                "grey",
                [],
            ),
        ]
        for idx, (vulns, verdict, color, present_ids) in enumerate(cases):
            uuid = f"verdict-{idx}"
            with self.subTest(uuid=uuid, verdict=verdict):
                wb = FakeWorkbenches(
                    info={"fqdn": [f"h{idx}.example"]},
                    vulns=vulns,
                )
                with mock.patch.object(
                    main, "_get_tio", return_value=FakeAssetTio(wb)
                ):
                    result = main.get_asset_detail(uuid)
                self.assertEqual(result["verdict"], verdict)
                self.assertEqual(result["verdict_color"], color)
                self.assertEqual(result["plugin_ids_present"], present_ids)
                if idx == 4:
                    self.assertEqual(len(result["unregistered_pqc_plugins"]), 1)

    def test_detail_with_298387_parses_output_and_marks_truncated(self):
        raw = (
            "The TLS service on port 443/TLSv1.2 offers these ciphers "
            "vulnerable to Shor's:\n"
            "  TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA\n"
        )
        wb = FakeWorkbenches(
            info={"fqdn": ["shor.example"]},
            vulns=[
                {
                    "plugin_id": 298387,
                    "plugin_name": "Shor's Harvest Now Decrypt Later",
                    "severity": 4,
                    "count": 1,
                }
            ],
            outputs=[{"plugin_output": raw}, {"plugin_output": "output truncated"}],
        )
        with mock.patch.object(main, "_get_tio", return_value=FakeAssetTio(wb)):
            result = main.get_asset_detail("u-shor")

        self.assertEqual(result["verdict"], "Not Quantum-Safe")
        self.assertEqual(result["verdict_color"], "red")
        self.assertIs(result["shors_truncated"], True)
        self.assertEqual(result["shors_raw_output"], raw + "\noutput truncated")
        self.assertEqual(
            result["shors_services"],
            [
                {
                    "service": "HTTPS",
                    "port": 443,
                    "tls_version": "TLSv1.2",
                    "display": "HTTPS — port 443 / TLSv1.2",
                    "ciphers": ["TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"],
                }
            ],
        )
        self.assertIn(
            ("asset_vuln_output", "u-shor", 298387), wb.calls
        )

    def test_detail_with_298387_falls_back_to_raw_api_when_outputs_fail(self):
        raw = "Port 443/tcp :\nTLSv1.2\nTLS_AES_256_GCM_SHA384\n"
        api = FakeApi(data={"outputs": [{"plugin_output": raw}]})
        wb = FakeWorkbenches(
            info={"fqdn": ["fallback.example"]},
            vulns=[{"plugin_id": 298387, "plugin_name": "Shor's", "severity": 4}],
            outputs_error=RuntimeError("outputs endpoint failed"),
        )
        with mock.patch.object(
            main, "_get_tio", return_value=FakeAssetTio(wb, api=api)
        ):
            result = main.get_asset_detail("u-fallback")

        self.assertEqual(
            api.paths,
            ["workbenches/assets/u-fallback/vulnerabilities/298387/outputs"],
        )
        self.assertEqual(result["shors_raw_output"], raw.strip())
        self.assertEqual(len(result["shors_services"]), 1)
        self.assertEqual(result["shors_services"][0]["service"], "HTTPS")
        self.assertEqual(
            result["shors_services"][0]["ciphers"], ["TLS_AES_256_GCM_SHA384"]
        )
        self.assertIs(result["shors_truncated"], False)

    def test_detail_with_298387_both_output_paths_failing_is_safe(self):
        api = FakeApi(error=RuntimeError("raw api failed"))
        wb = FakeWorkbenches(
            info={"fqdn": ["broken.example"]},
            vulns=[{"plugin_id": 298387, "plugin_name": "Shor's", "severity": 4}],
            outputs_error=RuntimeError("outputs endpoint failed"),
        )
        with mock.patch.object(
            main, "_get_tio", return_value=FakeAssetTio(wb, api=api)
        ):
            result = main.get_asset_detail("u-broken")
        self.assertEqual(result["shors_services"], [])
        self.assertEqual(result["shors_raw_output"], "")
        self.assertIs(result["shors_truncated"], False)
        self.assertEqual(result["verdict_color"], "red")

    def test_detail_asset_info_failure_is_404(self):
        wb = FakeWorkbenches(info_error=RuntimeError("not found"))
        with mock.patch.object(main, "_get_tio", return_value=FakeAssetTio(wb)):
            with self.assertRaises(HTTPException) as ctx:
                main.get_asset_detail("u-missing")
        self.assertEqual(ctx.exception.status_code, 404)
        self.assertTrue(ctx.exception.detail.startswith("Asset not found:"))
        with main._cache_lock:
            self.assertNotIn("asset_u-missing", main._cache)

    def test_detail_vulns_failure_is_500(self):
        wb = FakeWorkbenches(
            info={"fqdn": ["x"]}, vulns_error=RuntimeError("vuln fetch failed")
        )
        with mock.patch.object(main, "_get_tio", return_value=FakeAssetTio(wb)):
            with self.assertRaises(HTTPException) as ctx:
                main.get_asset_detail("u-vulns-fail")
        self.assertEqual(ctx.exception.status_code, 500)
        self.assertTrue(
            ctx.exception.detail.startswith("Error fetching vulnerabilities:")
        )
        with main._cache_lock:
            self.assertNotIn("asset_u-vulns-fail", main._cache)


if __name__ == "__main__":
    unittest.main()
