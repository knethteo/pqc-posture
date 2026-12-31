import csv
import io
import json
import threading
import unittest
from unittest import mock

from fastapi import HTTPException

import main


# ─── Local fakes ─────────────────────────────────────────────────────────────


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
        self._lock = threading.Lock()

    def vulns(self, **kwargs):
        with self._lock:
            self.vuln_calls.append(kwargs)
        if self.vulns_error is not None:
            raise self.vulns_error
        return list(self.vulns_records)

    def assets(self, **kwargs):
        with self._lock:
            self.asset_calls.append(kwargs)
        if self.assets_error is not None:
            raise self.assets_error
        return list(self.assets_records)


class FakeWorkbenches:
    """Workbench fake supporting single-asset and per-uuid output lookups."""

    def __init__(
        self,
        info=None,
        vulns=None,
        outputs=None,
        outputs_by_uuid=None,
        errors_by_uuid=None,
        info_error=None,
        vulns_error=None,
        outputs_error=None,
    ):
        self.info_data = info if info is not None else {}
        self.vulns_data = vulns if vulns is not None else []
        self.outputs_data = outputs if outputs is not None else []
        self.outputs_by_uuid = dict(outputs_by_uuid or {})
        self.errors_by_uuid = dict(errors_by_uuid or {})
        self.info_error = info_error
        self.vulns_error = vulns_error
        self.outputs_error = outputs_error
        self.calls = []
        self._lock = threading.Lock()

    def _record(self, entry):
        with self._lock:
            self.calls.append(entry)

    def asset_info(self, uuid):
        self._record(("asset_info", uuid))
        if self.info_error is not None:
            raise self.info_error
        return self.info_data

    def asset_vulns(self, uuid):
        self._record(("asset_vulns", uuid))
        if self.vulns_error is not None:
            raise self.vulns_error
        return list(self.vulns_data)

    def asset_vuln_output(self, uuid, plugin_id):
        self._record(("asset_vuln_output", uuid, plugin_id))
        if self.outputs_error is not None:
            raise self.outputs_error
        if uuid in self.errors_by_uuid:
            raise self.errors_by_uuid[uuid]
        if self.outputs_by_uuid:
            raw = self.outputs_by_uuid.get(uuid, "")
            return [{"plugin_output": raw}]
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


class FakeTio:
    def __init__(
        self,
        vulns_records=None,
        vulns_error=None,
        workbenches=None,
        api=None,
    ):
        self.exports = FakeExports(
            vulns_records=vulns_records,
            vulns_error=vulns_error,
        )
        if workbenches is not None:
            self.workbenches = workbenches
        if api is not None:
            self._api = api


class FakeAssetTio:
    def __init__(self, workbenches, api=None):
        self.workbenches = workbenches
        if api is not None:
            self._api = api


TLS_JSON = json.dumps(
    {
        "tls": [
            {
                "Encaps": "TLSv1.3",
                "Port": 443,
                "Curve Group": "X25519MLKEM768",
                "Ciphersuite": "TLS_AES_256_GCM_SHA384",
            }
        ]
    }
)
SSH_JSON = json.dumps(
    {
        "ssh": [
            {
                "Port": 22,
                "Proto": "SSH-2.0",
                "Name": ["curve25519-sha256"],
            }
        ]
    }
)


def _csv_body(response):
    return response.body.decode("utf-8")


def _parse_csv(text):
    reader = csv.DictReader(io.StringIO(text))
    return reader.fieldnames, list(reader)


class EndpointBase(unittest.TestCase):
    def setUp(self):
        with main._cache_lock:
            main._cache.clear()
        self.addCleanup(self._clear_cache)

    def _clear_cache(self):
        with main._cache_lock:
            main._cache.clear()


# ─── CSV helpers ─────────────────────────────────────────────────────────────


class CsvHelperTests(unittest.TestCase):
    def test_csv_safe(self):
        cases = [
            (None, ""),
            ("", ""),
            ("plain", "plain"),
            ("with spaces", "with spaces"),
            ("mid=sign", "mid=sign"),
            ("'already", "'already"),
            (42, "42"),
            (0, "0"),
            (3.5, "3.5"),
            (True, "True"),
            ("=1+1", "'=1+1"),
            ("+1", "'+1"),
            ("-1", "'-1"),
            ("@cmd", "'@cmd"),
            ("\tx", "'\tx"),
            ("\rx", "'\rx"),
        ]
        for value, expected in cases:
            with self.subTest(value=value):
                self.assertEqual(main.csv_safe(value), expected)

    def test_csv_column_constants_exact(self):
        self.assertEqual(
            main.FLEET_CSV_COLUMNS,
            [
                "uuid",
                "name",
                "ipv4",
                "os",
                "verdict",
                "verdict_color",
                "pqc_findings",
                "last_seen",
            ],
        )
        self.assertEqual(
            main.INVENTORY_CSV_COLUMNS,
            [
                "asset_uuid",
                "asset_name",
                "ipv4",
                "os",
                "plugin_id",
                "protocol",
                "port",
                "protocol_version",
                "algorithm_role",
                "algorithm",
                "quantum_classification",
                "source_field",
                "notes",
            ],
        )

    def test_rows_to_csv_header_only(self):
        self.assertEqual(main._rows_to_csv(["a", "b"], []), "a,b\n")

    def test_rows_to_csv_roundtrip_escaping_and_nulls(self):
        fieldnames = ["name", "note", "count", "missing"]
        rows = [
            {
                "name": 'a,b',
                "note": 'say "hi"\nline2',
                "count": 3,
                "extra": "ignored",
            },
            {"name": "plain", "note": None, "count": 0, "missing": ""},
        ]
        text = main._rows_to_csv(fieldnames, rows)
        self.assertNotIn("\r\n", text)
        self.assertTrue(text.startswith("name,note,count,missing\n"))
        parsed = list(csv.reader(io.StringIO(text)))
        self.assertEqual(
            parsed,
            [
                ["name", "note", "count", "missing"],
                ["a,b", 'say "hi"\nline2', "3", ""],
                ["plain", "", "0", ""],
            ],
        )

    def test_rows_to_csv_neutralizes_formula_injection(self):
        fieldnames = ["name", "note", "count"]
        rows = [
            {"name": "=SUM(A1:A9)", "note": "+cmd", "count": -1},
            {"name": "@evil", "note": "\tx", "count": None},
        ]
        text = main._rows_to_csv(fieldnames, rows)
        parsed = list(csv.reader(io.StringIO(text)))
        self.assertEqual(
            parsed,
            [
                ["name", "note", "count"],
                ["'=SUM(A1:A9)", "'+cmd", "'-1"],
                ["'@evil", "'\tx", ""],
            ],
        )


# ─── Asset detail: plugin 277652 inventory ───────────────────────────────────


class AssetDetailCipherInventoryTests(EndpointBase):
    def _detail(
        self,
        vulns,
        outputs=None,
        outputs_error=None,
        api=None,
        uuid="inv-u1",
    ):
        wb = FakeWorkbenches(
            info={"fqdn": ["inv.example"], "ipv4": ["10.0.0.1"]},
            vulns=vulns,
            outputs=outputs,
            outputs_error=outputs_error,
        )
        tio = FakeAssetTio(wb, api=api)
        with mock.patch.object(main, "_get_tio", return_value=tio):
            result = main.get_asset_detail(uuid)
        return result, wb

    def test_valid_277652_output_produces_inventory_rows(self):
        raw = "Target Cipher Inventory:\n" + TLS_JSON
        result, wb = self._detail(
            vulns=[{"plugin_id": 277652, "plugin_name": "Target", "severity": 0}],
            outputs=[{"plugin_output": raw}],
        )
        self.assertEqual(
            result["cipher_inventory"],
            [
                {
                    "protocol": "TLS",
                    "port": 443,
                    "protocol_version": "TLSv1.3",
                    "algorithm_role": "key_exchange",
                    "algorithm": "X25519MLKEM768",
                    "source_field": "Curve Group",
                    "quantum_classification": "pqc-hybrid",
                    "notes": "Hybrid: includes PQC plus classical fallback",
                },
                {
                    "protocol": "TLS",
                    "port": 443,
                    "protocol_version": "TLSv1.3",
                    "algorithm_role": "cipher",
                    "algorithm": "AES_256_GCM",
                    "source_field": "Ciphersuite",
                    "quantum_classification": "symmetric",
                    "notes": (
                        "Symmetric — not broken by Shor; Grover reduces "
                        "effective strength"
                    ),
                },
                {
                    "protocol": "TLS",
                    "port": 443,
                    "protocol_version": "TLSv1.3",
                    "algorithm_role": "hash",
                    "algorithm": "SHA384",
                    "source_field": "Ciphersuite",
                    "quantum_classification": "hash",
                    "notes": "Hash function",
                },
            ],
        )
        self.assertIsNone(result["cipher_inventory_error"])
        self.assertIs(result["cipher_inventory_truncated"], False)
        self.assertIn(("asset_vuln_output", "inv-u1", 277652), wb.calls)

    def test_invalid_json_sets_parse_error(self):
        result, _ = self._detail(
            vulns=[{"plugin_id": 277652, "plugin_name": "Target", "severity": 0}],
            outputs=[{"plugin_output": "not json at all"}],
        )
        self.assertEqual(result["cipher_inventory"], [])
        self.assertIsNotNone(result["cipher_inventory_error"])
        self.assertIn(
            "Could not parse plugin 277652 JSON inventory",
            result["cipher_inventory_error"],
        )
        self.assertIs(result["cipher_inventory_truncated"], False)

    def test_invalid_json_with_truncated_marker_mentions_truncated(self):
        result, _ = self._detail(
            vulns=[{"plugin_id": 277652, "plugin_name": "Target", "severity": 0}],
            outputs=[
                {"plugin_output": 'output truncated: {"tls": [{"Port": 443'}
            ],
        )
        self.assertEqual(result["cipher_inventory"], [])
        self.assertIsNotNone(result["cipher_inventory_error"])
        self.assertIn("Could not parse", result["cipher_inventory_error"])
        self.assertIn("truncated", result["cipher_inventory_error"])
        self.assertIs(result["cipher_inventory_truncated"], True)

    def test_empty_output_reports_no_inventory_output(self):
        for outputs in ([], [{"plugin_output": ""}], [{"plugin_output": "   "}]):
            with self.subTest(outputs=outputs):
                with main._cache_lock:
                    main._cache.clear()
                result, _ = self._detail(
                    vulns=[
                        {"plugin_id": 277652, "plugin_name": "Target", "severity": 0}
                    ],
                    outputs=outputs,
                )
                self.assertEqual(result["cipher_inventory"], [])
                self.assertEqual(
                    result["cipher_inventory_error"],
                    "Plugin 277652 produced no inventory output",
                )
                self.assertIs(result["cipher_inventory_truncated"], False)

    def test_fetch_failure_on_both_paths_sets_error(self):
        api = FakeApi(error=RuntimeError("raw api failed"))
        result, _ = self._detail(
            vulns=[{"plugin_id": 277652, "plugin_name": "Target", "severity": 0}],
            outputs_error=RuntimeError("workbench failed"),
            api=api,
        )
        self.assertEqual(result["cipher_inventory"], [])
        self.assertEqual(
            result["cipher_inventory_error"],
            "Failed to fetch plugin 277652 output: workbench failed; "
            "raw API fallback failed: raw api failed",
        )
        self.assertIs(result["cipher_inventory_truncated"], False)

    def test_fetch_falls_back_to_raw_api_and_parses(self):
        api = FakeApi(data={"outputs": [{"plugin_output": TLS_JSON}]})
        result, _ = self._detail(
            vulns=[{"plugin_id": 277652, "plugin_name": "Target", "severity": 0}],
            outputs_error=RuntimeError("workbench failed"),
            api=api,
        )
        self.assertIsNone(result["cipher_inventory_error"])
        self.assertIs(result["cipher_inventory_truncated"], False)
        self.assertEqual(len(result["cipher_inventory"]), 3)
        self.assertEqual(
            api.paths,
            ["workbenches/assets/inv-u1/vulnerabilities/277652/outputs"],
        )

    def test_valid_truncated_output_populates_rows_and_marks_truncated(self):
        raw = TLS_JSON + "\noutput truncated"
        result, _ = self._detail(
            vulns=[{"plugin_id": 277652, "plugin_name": "Target", "severity": 0}],
            outputs=[{"plugin_output": raw}],
        )
        self.assertIsNone(result["cipher_inventory_error"])
        self.assertIs(result["cipher_inventory_truncated"], True)
        self.assertEqual(len(result["cipher_inventory"]), 3)

    def test_277652_absent_does_not_fetch_or_surface_inventory(self):
        wb = FakeWorkbenches(
            info={"fqdn": ["no-inv.example"]},
            vulns=[{"plugin_id": 277650, "plugin_name": "weak", "severity": 3}],
            outputs=[{"plugin_output": TLS_JSON}],
        )
        with mock.patch.object(
            main, "_get_tio", return_value=FakeAssetTio(wb)
        ):
            result = main.get_asset_detail("no-inv")
        self.assertEqual(result["cipher_inventory"], [])
        self.assertIsNone(result["cipher_inventory_error"])
        self.assertIs(result["cipher_inventory_truncated"], False)
        self.assertFalse(
            any(call[0] == "asset_vuln_output" for call in wb.calls),
            wb.calls,
        )


# ─── Fleet rows additive plugin_ids field ────────────────────────────────────


class FleetRowsPluginIdsTests(EndpointBase):
    def test_load_fleet_rows_includes_sorted_plugin_ids(self):
        records = [
            _rec(277653, uuid="u1", fqdn="a.example"),
            _rec(277650, uuid="u1"),
            _rec(277653, uuid="u1"),
            _rec(277652, uuid="u2", fqdn="b.example"),
        ]
        errors = main._ErrorCollector()
        rows = main._load_fleet_rows(FakeTio(records), errors)
        self.assertFalse(errors.has_errors())
        by_uuid = {row["uuid"]: row for row in rows}
        self.assertEqual(by_uuid["u1"]["plugin_ids"], [277650, 277653])
        self.assertEqual(by_uuid["u1"]["pqc_findings"], 2)
        self.assertEqual(by_uuid["u2"]["plugin_ids"], [277652])
        self.assertEqual(by_uuid["u2"]["pqc_findings"], 1)
        for row in rows:
            self.assertIsInstance(row["plugin_ids"], list)
            self.assertEqual(row["plugin_ids"], sorted(row["plugin_ids"]))


# ─── /api/pqc-assets.csv ─────────────────────────────────────────────────────


class PqcAssetsCsvEndpointTests(EndpointBase):
    def _rows(self):
        return [
            {
                "uuid": "u1",
                "name": "=SUM(A1)",
                "ipv4": "10.0.0.1",
                "os": "Linux",
                "verdict": "Not Quantum-Safe",
                "verdict_color": "red",
                "pqc_findings": 2,
                "last_seen": "2026-01-01T00:00:00Z",
                "plugin_ids": [277650, 277652],
            },
            {
                "uuid": "u2",
                "name": 'alpha, "quoted"\nline',
                "ipv4": "10.0.0.2",
                "os": "Windows",
                "verdict": "Quantum-Safe",
                "verdict_color": "green",
                "pqc_findings": 1,
                "last_seen": None,
                "plugin_ids": [277653],
            },
            {
                "uuid": "u3",
                "name": "beta.example",
                "ipv4": None,
                "os": None,
                "verdict": "No PQC data",
                "verdict_color": "grey",
                "pqc_findings": 0,
                "last_seen": None,
                "plugin_ids": [],
            },
        ]

    def test_csv_headers_columns_and_escaping(self):
        rows = self._rows()
        fake = FakeTio()
        with mock.patch.object(main, "_get_tio", return_value=fake), \
                mock.patch.object(
                    main, "_get_or_build_fleet_rows", return_value=(rows, False)
                ) as build:
            response = main.get_pqc_assets_csv(search=None, sort=None)

        build.assert_called_once()
        self.assertIs(build.call_args.args[0], fake)
        self.assertEqual(response.media_type, "text/csv; charset=utf-8")
        self.assertEqual(
            response.headers["Content-Disposition"],
            'attachment; filename="pqc-posture-assets.csv"',
        )
        self.assertEqual(response.headers["X-Partial"], "false")
        self.assertEqual(response.headers["X-Error-Count"], "0")

        text = _csv_body(response)
        self.assertNotIn("\r\n", text)
        self.assertTrue(
            text.startswith(",".join(main.FLEET_CSV_COLUMNS) + "\n")
        )
        fieldnames, parsed = _parse_csv(text)
        self.assertEqual(fieldnames, main.FLEET_CSV_COLUMNS)
        self.assertEqual(len(parsed), 3)
        self.assertEqual(parsed[0]["name"], "'=SUM(A1)")
        self.assertEqual(parsed[0]["uuid"], "u1")
        self.assertEqual(parsed[0]["pqc_findings"], "2")
        self.assertEqual(parsed[1]["name"], 'alpha, "quoted"\nline')
        self.assertEqual(parsed[1]["last_seen"], "")
        self.assertEqual(parsed[1]["os"], "Windows")
        self.assertEqual(parsed[2]["ipv4"], "")
        self.assertEqual(parsed[2]["os"], "")
        self.assertEqual(parsed[2]["pqc_findings"], "0")

    def test_csv_applies_search_and_sort(self):
        rows = self._rows()
        with mock.patch.object(main, "_get_tio", return_value=FakeTio()), \
                mock.patch.object(
                    main, "_get_or_build_fleet_rows", return_value=(rows, False)
                ):
            response = main.get_pqc_assets_csv(search="alpha", sort=None)
            _, parsed = _parse_csv(_csv_body(response))
            self.assertEqual([r["uuid"] for r in parsed], ["u2"])

            response = main.get_pqc_assets_csv(search=None, sort="-name")
            _, parsed = _parse_csv(_csv_body(response))
            names = [r["name"] for r in parsed]
            self.assertEqual(
                [r["uuid"] for r in parsed], ["u3", "u2", "u1"]
            )
            self.assertEqual(
                names,
                ["beta.example", 'alpha, "quoted"\nline', "'=SUM(A1)"],
            )

            response = main.get_pqc_assets_csv(search="no-match", sort=None)
            fieldnames, parsed = _parse_csv(_csv_body(response))
            self.assertEqual(fieldnames, main.FLEET_CSV_COLUMNS)
            self.assertEqual(parsed, [])
            self.assertEqual(response.headers["X-Partial"], "false")
            self.assertEqual(response.headers["X-Error-Count"], "0")

    def test_csv_partial_fleet_error_sets_headers_header_only(self):
        fake = FakeTio(vulns_error=RuntimeError("vulns down"))
        with mock.patch.object(main, "_get_tio", return_value=fake):
            response = main.get_pqc_assets_csv(search=None, sort=None)

        self.assertEqual(response.headers["X-Partial"], "true")
        self.assertEqual(response.headers["X-Error-Count"], "1")
        self.assertEqual(
            response.headers["Content-Disposition"],
            'attachment; filename="pqc-posture-assets.csv"',
        )
        self.assertEqual(
            _csv_body(response), ",".join(main.FLEET_CSV_COLUMNS) + "\n"
        )

    def test_csv_partial_keeps_valid_rows_and_counts_errors(self):
        fake = FakeTio(
            vulns_records=[
                "not a dict",
                _rec(277650, uuid="u1", fqdn="ok.example"),
            ]
        )
        with mock.patch.object(main, "_get_tio", return_value=fake):
            response = main.get_pqc_assets_csv(search=None, sort=None)

        self.assertEqual(response.headers["X-Partial"], "true")
        self.assertEqual(response.headers["X-Error-Count"], "1")
        _, parsed = _parse_csv(_csv_body(response))
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]["uuid"], "u1")
        self.assertEqual(parsed[0]["name"], "ok.example")

    def test_csv_missing_keys_raises_401(self):
        detail = "Tenable API keys not configured. Visit /setup to add them."
        with mock.patch.object(
            main,
            "_get_tio",
            side_effect=HTTPException(status_code=401, detail=detail),
        ):
            with self.assertRaises(HTTPException) as ctx:
                main.get_pqc_assets_csv(search=None, sort=None)
        self.assertEqual(ctx.exception.status_code, 401)
        self.assertEqual(ctx.exception.detail, detail)


# ─── /api/asset/{uuid}/inventory.csv ─────────────────────────────────────────


class AssetInventoryCsvEndpointTests(EndpointBase):
    def _detail(self, inventory_rows, error=None):
        return {
            "uuid": "u1",
            "name": "web.example.com",
            "ipv4": "1.2.3.4",
            "os": "Linux",
            "cipher_inventory": inventory_rows,
            "cipher_inventory_error": error,
        }

    def test_asset_inventory_csv_rows_metadata_and_filename(self):
        inv_rows = [
            {
                "protocol": "TLS",
                "port": 443,
                "protocol_version": "TLSv1.3",
                "algorithm_role": "key_exchange",
                "algorithm": "X25519MLKEM768",
                "source_field": "Curve Group",
                "quantum_classification": "pqc-hybrid",
                "notes": "Hybrid: includes PQC plus classical fallback",
            },
            {
                "protocol": "SSH",
                "port": 22,
                "protocol_version": "SSH-2.0",
                "algorithm_role": "ssh_key_exchange",
                "algorithm": "curve25519-sha256",
                "source_field": "Name",
                "quantum_classification": "classical-asymmetric",
                "notes": "Classical public-key — vulnerable to Shor's algorithm",
            },
        ]
        detail = self._detail(inv_rows)
        with mock.patch.object(
            main, "get_asset_detail", return_value=detail
        ) as get_detail:
            response = main.get_asset_inventory_csv("../bad uuid")

        get_detail.assert_called_once_with("../bad uuid")
        self.assertEqual(response.media_type, "text/csv; charset=utf-8")
        self.assertEqual(
            response.headers["Content-Disposition"],
            'attachment; filename="pqc-inventory-.._bad_uuid.csv"',
        )
        self.assertEqual(response.headers["X-Inventory-Error"], "false")
        self.assertEqual(response.headers["X-Inventory-Rows"], "2")

        fieldnames, parsed = _parse_csv(_csv_body(response))
        self.assertEqual(fieldnames, main.INVENTORY_CSV_COLUMNS)
        self.assertEqual(len(parsed), 2)
        self.assertEqual(
            parsed[0],
            {
                "asset_uuid": "u1",
                "asset_name": "web.example.com",
                "ipv4": "1.2.3.4",
                "os": "Linux",
                "plugin_id": "277652",
                "protocol": "TLS",
                "port": "443",
                "protocol_version": "TLSv1.3",
                "algorithm_role": "key_exchange",
                "algorithm": "X25519MLKEM768",
                "quantum_classification": "pqc-hybrid",
                "source_field": "Curve Group",
                "notes": "Hybrid: includes PQC plus classical fallback",
            },
        )
        self.assertEqual(parsed[1]["asset_uuid"], "u1")
        self.assertEqual(parsed[1]["plugin_id"], "277652")
        self.assertEqual(parsed[1]["protocol"], "SSH")
        self.assertEqual(parsed[1]["algorithm"], "curve25519-sha256")

    def test_asset_inventory_csv_header_only_and_error_header(self):
        cases = [
            (self._detail([]), "false"),
            (
                self._detail([], "Plugin 277652 produced no inventory output"),
                "true",
            ),
        ]
        for detail, expected_error_header in cases:
            with self.subTest(error_header=expected_error_header):
                with mock.patch.object(
                    main, "get_asset_detail", return_value=detail
                ):
                    response = main.get_asset_inventory_csv("u1")
                self.assertEqual(
                    response.headers["X-Inventory-Error"],
                    expected_error_header,
                )
                self.assertEqual(response.headers["X-Inventory-Rows"], "0")
                self.assertEqual(
                    _csv_body(response),
                    ",".join(main.INVENTORY_CSV_COLUMNS) + "\n",
                )

    def test_asset_inventory_csv_rows_with_error_sets_both(self):
        detail = self._detail(
            [
                {
                    "protocol": "TLS",
                    "port": 443,
                    "protocol_version": "TLSv1.3",
                    "algorithm_role": "hash",
                    "algorithm": "SHA384",
                    "source_field": "Ciphersuite",
                    "quantum_classification": "hash",
                    "notes": "Hash function",
                }
            ],
            error="plugin output was truncated",
        )
        with mock.patch.object(main, "get_asset_detail", return_value=detail):
            response = main.get_asset_inventory_csv("u1")
        self.assertEqual(response.headers["X-Inventory-Error"], "true")
        self.assertEqual(response.headers["X-Inventory-Rows"], "1")
        _, parsed = _parse_csv(_csv_body(response))
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]["algorithm"], "SHA384")


# ─── /api/inventory.csv ──────────────────────────────────────────────────────


class BulkInventoryCsvEndpointTests(EndpointBase):
    def _records(self, entries):
        records = []
        for uid, name in entries:
            records.append(
                _rec(
                    277652,
                    uuid=uid,
                    fqdn=name,
                    ipv4=f"10.0.0.{len(records) + 1}",
                    operating_system="Linux",
                )
            )
        return records

    def test_only_277652_assets_fetched_and_rows_aggregated(self):
        records = [
            _rec(
                277652,
                uuid="u1",
                fqdn="alpha.example",
                ipv4="10.0.0.1",
                operating_system="Linux",
            ),
            _rec(277650, uuid="u1"),
            _rec(277650, uuid="u2", fqdn="beta.example"),
            _rec(
                277652,
                uuid="u3",
                fqdn="gamma.example",
                ipv4="10.0.0.3",
                operating_system="Windows",
            ),
        ]
        wb = FakeWorkbenches(outputs_by_uuid={"u1": TLS_JSON, "u3": SSH_JSON})
        tio = FakeTio(vulns_records=records, workbenches=wb)
        with mock.patch.object(main, "_get_tio", return_value=tio):
            response = main.get_inventory_csv(search=None, sort=None)

        self.assertEqual(response.media_type, "text/csv; charset=utf-8")
        self.assertEqual(
            response.headers["Content-Disposition"],
            'attachment; filename="pqc-posture-inventory.csv"',
        )
        self.assertEqual(response.headers["X-Partial"], "false")
        self.assertEqual(response.headers["X-Error-Count"], "0")
        self.assertEqual(response.headers["X-Inventory-Assets"], "2")

        calls = {call for call in wb.calls if call[0] == "asset_vuln_output"}
        self.assertEqual(
            calls,
            {
                ("asset_vuln_output", "u1", 277652),
                ("asset_vuln_output", "u3", 277652),
            },
        )
        self.assertFalse(any(call[1] == "u2" for call in calls))

        fieldnames, parsed = _parse_csv(_csv_body(response))
        self.assertEqual(fieldnames, main.INVENTORY_CSV_COLUMNS)
        self.assertEqual(len(parsed), 4)
        self.assertEqual(
            [r["asset_uuid"] for r in parsed], ["u1", "u1", "u1", "u3"]
        )
        self.assertEqual(
            [(r["protocol"], r["algorithm_role"], r["algorithm"])
             for r in parsed],
            [
                ("TLS", "key_exchange", "X25519MLKEM768"),
                ("TLS", "cipher", "AES_256_GCM"),
                ("TLS", "hash", "SHA384"),
                ("SSH", "ssh_key_exchange", "curve25519-sha256"),
            ],
        )
        self.assertEqual(parsed[0]["asset_name"], "alpha.example")
        self.assertEqual(parsed[0]["ipv4"], "10.0.0.1")
        self.assertEqual(parsed[0]["os"], "Linux")
        self.assertEqual(parsed[0]["plugin_id"], "277652")
        self.assertEqual(parsed[0]["port"], "443")
        self.assertEqual(parsed[0]["protocol_version"], "TLSv1.3")
        self.assertEqual(parsed[3]["asset_name"], "gamma.example")
        self.assertEqual(parsed[3]["os"], "Windows")
        self.assertEqual(parsed[3]["port"], "22")
        self.assertEqual(parsed[3]["protocol_version"], "SSH-2.0")
        self.assertEqual(
            parsed[3]["quantum_classification"], "classical-asymmetric"
        )

    def test_inventory_fetch_error_marks_partial_and_keeps_successes(self):
        records = self._records(
            [("u1", "alpha.example"), ("u2", "beta.example")]
        )
        wb = FakeWorkbenches(
            outputs_by_uuid={"u1": TLS_JSON},
            errors_by_uuid={"u2": RuntimeError("workbench failed")},
        )
        tio = FakeTio(vulns_records=records, workbenches=wb)
        with mock.patch.object(main, "_get_tio", return_value=tio):
            response = main.get_inventory_csv(search=None, sort=None)

        self.assertEqual(response.headers["X-Partial"], "true")
        self.assertEqual(response.headers["X-Error-Count"], "1")
        self.assertEqual(response.headers["X-Inventory-Assets"], "2")
        _, parsed = _parse_csv(_csv_body(response))
        self.assertEqual(len(parsed), 3)
        self.assertEqual({r["asset_uuid"] for r in parsed}, {"u1"})

    def test_inventory_parse_error_marks_partial_and_keeps_successes(self):
        records = self._records(
            [("u1", "alpha.example"), ("u2", "beta.example")]
        )
        wb = FakeWorkbenches(
            outputs_by_uuid={"u1": TLS_JSON, "u2": "definitely not json"}
        )
        tio = FakeTio(vulns_records=records, workbenches=wb)
        with mock.patch.object(main, "_get_tio", return_value=tio):
            response = main.get_inventory_csv(search=None, sort=None)

        self.assertEqual(response.headers["X-Partial"], "true")
        self.assertEqual(response.headers["X-Error-Count"], "1")
        self.assertEqual(response.headers["X-Inventory-Assets"], "2")
        _, parsed = _parse_csv(_csv_body(response))
        self.assertEqual(len(parsed), 3)
        self.assertEqual({r["asset_uuid"] for r in parsed}, {"u1"})

    def test_fleet_and_inventory_errors_combine_counts(self):
        records = [
            "not a dict",
            _rec(
                277652,
                uuid="u1",
                fqdn="alpha.example",
                ipv4="10.0.0.1",
                operating_system="Linux",
            ),
        ]
        wb = FakeWorkbenches(outputs_by_uuid={"u1": "not json"})
        tio = FakeTio(vulns_records=records, workbenches=wb)
        with mock.patch.object(main, "_get_tio", return_value=tio):
            response = main.get_inventory_csv(search=None, sort=None)

        self.assertEqual(response.headers["X-Partial"], "true")
        self.assertEqual(response.headers["X-Error-Count"], "2")
        self.assertEqual(response.headers["X-Inventory-Assets"], "1")
        self.assertEqual(
            _csv_body(response),
            ",".join(main.INVENTORY_CSV_COLUMNS) + "\n",
        )

    def test_empty_candidates_returns_header_only(self):
        records = [
            _rec(277650, uuid="u1", fqdn="alpha.example"),
            _rec(277653, uuid="u2", fqdn="beta.example"),
        ]
        wb = FakeWorkbenches(outputs_by_uuid={"u1": TLS_JSON})
        tio = FakeTio(vulns_records=records, workbenches=wb)
        with mock.patch.object(main, "_get_tio", return_value=tio):
            response = main.get_inventory_csv(search=None, sort=None)

        self.assertEqual(response.headers["X-Partial"], "false")
        self.assertEqual(response.headers["X-Error-Count"], "0")
        self.assertEqual(response.headers["X-Inventory-Assets"], "0")
        self.assertEqual(
            response.headers["Content-Disposition"],
            'attachment; filename="pqc-posture-inventory.csv"',
        )
        self.assertEqual(
            _csv_body(response),
            ",".join(main.INVENTORY_CSV_COLUMNS) + "\n",
        )
        self.assertEqual(wb.calls, [])

    def test_fleet_error_with_no_candidates_is_partial(self):
        wb = FakeWorkbenches()
        tio = FakeTio(vulns_error=RuntimeError("vulns down"), workbenches=wb)
        with mock.patch.object(main, "_get_tio", return_value=tio):
            response = main.get_inventory_csv(search=None, sort=None)

        self.assertEqual(response.headers["X-Partial"], "true")
        self.assertEqual(response.headers["X-Error-Count"], "1")
        self.assertEqual(response.headers["X-Inventory-Assets"], "0")
        self.assertEqual(
            _csv_body(response),
            ",".join(main.INVENTORY_CSV_COLUMNS) + "\n",
        )

    def test_inventory_search_filter_applied(self):
        records = self._records(
            [
                ("u1", "alpha.example"),
                ("u2", "beta.example"),
                ("u3", "gamma.example"),
            ]
        )
        wb = FakeWorkbenches(
            outputs_by_uuid={uid: TLS_JSON for uid in ("u1", "u2", "u3")}
        )
        tio = FakeTio(vulns_records=records, workbenches=wb)
        with mock.patch.object(main, "_get_tio", return_value=tio):
            response = main.get_inventory_csv(search="beta", sort=None)

        self.assertEqual(response.headers["X-Inventory-Assets"], "1")
        calls = {call for call in wb.calls if call[0] == "asset_vuln_output"}
        self.assertEqual(
            calls, {("asset_vuln_output", "u2", 277652)}
        )
        _, parsed = _parse_csv(_csv_body(response))
        self.assertEqual({r["asset_uuid"] for r in parsed}, {"u2"})
        self.assertEqual(len(parsed), 3)

    def test_inventory_sort_order_applied(self):
        records = self._records(
            [
                ("u1", "alpha.example"),
                ("u2", "beta.example"),
                ("u3", "gamma.example"),
            ]
        )
        wb = FakeWorkbenches(
            outputs_by_uuid={uid: TLS_JSON for uid in ("u1", "u2", "u3")}
        )
        tio = FakeTio(vulns_records=records, workbenches=wb)
        with mock.patch.object(main, "_get_tio", return_value=tio):
            response = main.get_inventory_csv(search=None, sort="-name")

        self.assertEqual(response.headers["X-Inventory-Assets"], "3")
        _, parsed = _parse_csv(_csv_body(response))
        self.assertEqual(
            [r["asset_uuid"] for r in parsed],
            ["u3", "u3", "u3", "u2", "u2", "u2", "u1", "u1", "u1"],
        )
        self.assertEqual(
            [r["asset_name"] for r in parsed],
            ["gamma.example"] * 3
            + ["beta.example"] * 3
            + ["alpha.example"] * 3,
        )


# ─── _fetch_plugin_output helper ─────────────────────────────────────────────


class FetchPluginOutputHelperTests(unittest.TestCase):
    def test_primary_success_and_truncation_detection(self):
        wb = FakeWorkbenches(
            outputs=[
                {"plugin_output": "part1"},
                {"plugin_output": "part2 output TRUNCATED"},
            ]
        )
        tio = FakeAssetTio(wb)
        self.assertEqual(
            main._fetch_plugin_output(tio, "u1", 277652),
            ("part1\npart2 output TRUNCATED", True, None),
        )
        self.assertIn(("asset_vuln_output", "u1", 277652), wb.calls)

        wb2 = FakeWorkbenches(outputs=[{"plugin_output": "  plain  "}])
        self.assertEqual(
            main._fetch_plugin_output(FakeAssetTio(wb2), "u2", 298387),
            ("plain", False, None),
        )

    def test_primary_success_empty_outputs_returns_empty_text(self):
        wb = FakeWorkbenches(outputs=[])
        self.assertEqual(
            main._fetch_plugin_output(FakeAssetTio(wb), "u1", 277652),
            ("", False, None),
        )

    def test_primary_failure_falls_back_to_raw_api(self):
        for plugin_id in (277652, 298387):
            with self.subTest(plugin_id=plugin_id):
                wb = FakeWorkbenches(
                    outputs_error=RuntimeError("workbench boom")
                )
                api = FakeApi(
                    data={"outputs": [{"plugin_output": "fallback text"}]}
                )
                tio = FakeAssetTio(wb, api=api)
                result = main._fetch_plugin_output(tio, "u1", plugin_id)
                self.assertEqual(result, ("fallback text", False, None))
                self.assertEqual(
                    api.paths,
                    [
                        f"workbenches/assets/u1/vulnerabilities/"
                        f"{plugin_id}/outputs"
                    ],
                )

    def test_fallback_detects_truncation(self):
        wb = FakeWorkbenches(outputs_error=RuntimeError("workbench boom"))
        api = FakeApi(
            data={"outputs": [{"plugin_output": "raw truncated"}]}
        )
        result = main._fetch_plugin_output(
            FakeAssetTio(wb, api=api), "u1", 277652
        )
        self.assertEqual(result, ("raw truncated", True, None))

    def test_fallback_empty_outputs_succeeds_with_empty_text(self):
        wb = FakeWorkbenches(outputs_error=RuntimeError("workbench boom"))
        api = FakeApi(data={"outputs": []})
        result = main._fetch_plugin_output(
            FakeAssetTio(wb, api=api), "u1", 277652
        )
        self.assertEqual(result, ("", False, None))

    def test_both_paths_fail_returns_combined_error(self):
        for plugin_id in (277652, 298387):
            with self.subTest(plugin_id=plugin_id):
                wb = FakeWorkbenches(
                    outputs_error=RuntimeError("primary boom")
                )
                api = FakeApi(error=RuntimeError("fallback boom"))
                tio = FakeAssetTio(wb, api=api)
                raw, truncated, err = main._fetch_plugin_output(
                    tio, "u1", plugin_id
                )
                self.assertEqual(raw, "")
                self.assertIs(truncated, False)
                self.assertIn("primary boom", err)
                self.assertIn("fallback boom", err)
                self.assertIn("raw API fallback failed", err)

    def test_no_api_client_reports_fallback_error(self):
        wb = FakeWorkbenches(outputs_error=RuntimeError("primary boom"))
        raw, truncated, err = main._fetch_plugin_output(
            FakeAssetTio(wb), "u1", 277652
        )
        self.assertEqual(raw, "")
        self.assertIs(truncated, False)
        self.assertIn("no raw API client available", err)


class InventoryRowsForAssetHelperTests(unittest.TestCase):
    def test_valid_output_maps_rows_with_asset_metadata(self):
        wb = FakeWorkbenches(outputs_by_uuid={"u1": TLS_JSON})
        rows, err = main._inventory_rows_for_asset(
            FakeAssetTio(wb),
            "u1",
            asset_name="inv.example",
            ipv4="10.0.0.1",
            os="Linux",
        )
        self.assertIsNone(err)
        self.assertEqual(len(rows), 3)
        self.assertTrue(all(r["plugin_id"] == 277652 for r in rows))
        self.assertTrue(all(r["asset_uuid"] == "u1" for r in rows))
        self.assertTrue(all(r["asset_name"] == "inv.example" for r in rows))
        self.assertTrue(all(r["ipv4"] == "10.0.0.1" for r in rows))
        self.assertTrue(all(r["os"] == "Linux" for r in rows))

    def test_empty_output_is_not_an_error(self):
        wb = FakeWorkbenches(outputs_by_uuid={"u1": ""})
        self.assertEqual(
            main._inventory_rows_for_asset(FakeAssetTio(wb), "u1"),
            ([], None),
        )

    def test_invalid_json_reports_parse_error(self):
        wb = FakeWorkbenches(outputs_by_uuid={"u1": "not json"})
        rows, err = main._inventory_rows_for_asset(FakeAssetTio(wb), "u1")
        self.assertEqual(rows, [])
        self.assertTrue(
            err.startswith("Could not parse plugin 277652 JSON inventory")
        )

    def test_truncated_invalid_json_notes_may_be_incomplete(self):
        wb = FakeWorkbenches(
            outputs_by_uuid={"u1": 'output truncated {"tls": [broken'}
        )
        rows, err = main._inventory_rows_for_asset(FakeAssetTio(wb), "u1")
        self.assertEqual(rows, [])
        self.assertIn(
            "plugin output was truncated, so the inventory may be incomplete",
            err,
        )

    def test_fetch_failure_reports_both_errors(self):
        wb = FakeWorkbenches(outputs_error=RuntimeError("primary boom"))
        api = FakeApi(error=RuntimeError("fallback boom"))
        rows, err = main._inventory_rows_for_asset(
            FakeAssetTio(wb, api=api), "u1"
        )
        self.assertEqual(rows, [])
        self.assertTrue(
            err.startswith("Failed to fetch plugin 277652 output:")
        )
        self.assertIn("primary boom", err)
        self.assertIn("fallback boom", err)


if __name__ == "__main__":
    unittest.main()
