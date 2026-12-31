import unittest

import main


class FakeExports:
    def __init__(self, vulns_records=None, vulns_error=None):
        self.vulns_records = vulns_records if vulns_records is not None else []
        self.vulns_error = vulns_error
        self.vuln_calls = []

    def vulns(self, **kwargs):
        self.vuln_calls.append(kwargs)
        if self.vulns_error is not None:
            raise self.vulns_error
        return self.vulns_records


class FakeTio:
    def __init__(self, vulns_records=None, vulns_error=None):
        self.exports = FakeExports(vulns_records, vulns_error)


def _rec(plugin_id, **asset_fields):
    return {"plugin": {"id": plugin_id}, "asset": asset_fields}


class FleetRowsBase(unittest.TestCase):
    def setUp(self):
        with main._cache_lock:
            main._cache.clear()
        self.addCleanup(self._clear_cache)

    def _clear_cache(self):
        with main._cache_lock:
            main._cache.clear()


class FleetExportKwargsAndRowsTests(FleetRowsBase):
    def test_export_kwargs_and_row_aggregation(self):
        records = [
            # fqdn wins; string asset fields; duplicate same-plugin records
            # must not inflate pqc_findings.
            {
                "plugin": {"id": 277650},
                "asset": {
                    "uuid": "u-fqdn",
                    "fqdn": "web.example.com",
                    "hostname": "web",
                    "netbios_name": "WEB",
                    "ipv4": "10.0.0.1",
                    "operating_system": ["Linux", "Ubuntu"],
                    "last_seen": "2026-01-01T00:00:00Z",
                },
            },
            {"plugin": {"id": 277650}, "asset": {"uuid": "u-fqdn"}},
            {"plugin": {"id": 277653}, "asset": {"uuid": "u-fqdn"}},
            # hostname (list) beats ipv4; plugin_id as string is coerced.
            {
                "plugin_id": "277653",
                "asset": {
                    "uuid": "u-list",
                    "hostname": ["list-host"],
                    "ipv4": ["10.0.0.2"],
                    "operating_system": "Windows 11",
                },
            },
            # netbios_name beats ipv4; core context-only plugin -> Review.
            _rec(277652, uuid="u-netbios", netbios_name=["NETBIOS1"], ipv4=["10.0.0.3"]),
            # weakness-only (non-core) plugin -> Review.
            _rec(21643, uuid="u-weak", ipv4=["10.0.0.4"]),
            # Blank/empty name fields fall back to uuid.
            _rec(
                277650,
                uuid="u-uuid",
                fqdn="",
                hostname="   ",
                netbios_name=None,
                ipv4=[],
            ),
            # last_seen falls back to record.last_found when asset has none.
            {
                "plugin": {"id": 298387},
                "asset": {"uuid": "u-lastfound"},
                "last_found": "2026-02-02T00:00:00Z",
            },
        ]
        tio = FakeTio(records)
        errors = main._ErrorCollector()
        rows = main._load_fleet_rows(tio, errors)

        self.assertEqual(len(tio.exports.vuln_calls), 1)
        kwargs = tio.exports.vuln_calls[0]
        self.assertEqual(kwargs["plugin_id"], sorted(main.ALL_PLUGIN_IDS))
        self.assertEqual(set(kwargs["state"]), {"OPEN", "REOPENED"})
        self.assertIn("timeout", kwargs)
        self.assertIsNotNone(kwargs["timeout"])
        self.assertFalse(errors.has_errors(), errors.to_list())

        by_uuid = {row["uuid"]: row for row in rows}
        self.assertEqual(
            set(by_uuid),
            {"u-fqdn", "u-list", "u-netbios", "u-weak", "u-uuid", "u-lastfound"},
        )

        row = by_uuid["u-fqdn"]
        self.assertEqual(row["name"], "web.example.com")
        self.assertEqual(row["ipv4"], "10.0.0.1")
        self.assertEqual(row["os"], "Linux")
        self.assertEqual(row["last_seen"], "2026-01-01T00:00:00Z")
        self.assertEqual(row["pqc_findings"], 2)
        self.assertEqual(row["verdict"], "Review")
        self.assertEqual(row["verdict_color"], "amber")

        row = by_uuid["u-list"]
        self.assertEqual(row["name"], "list-host")
        self.assertEqual(row["ipv4"], "10.0.0.2")
        self.assertEqual(row["os"], "Windows 11")
        self.assertIsNone(row["last_seen"])
        self.assertEqual(row["pqc_findings"], 1)
        self.assertEqual(row["verdict"], "Quantum-Safe")
        self.assertEqual(row["verdict_color"], "green")

        row = by_uuid["u-netbios"]
        self.assertEqual(row["name"], "NETBIOS1")
        self.assertEqual(row["ipv4"], "10.0.0.3")
        self.assertIsNone(row["os"])
        self.assertEqual(row["pqc_findings"], 1)
        self.assertEqual(row["verdict"], "Review")
        self.assertEqual(row["verdict_color"], "amber")

        row = by_uuid["u-weak"]
        self.assertEqual(row["name"], "10.0.0.4")
        self.assertEqual(row["pqc_findings"], 1)
        self.assertEqual(row["verdict"], "Review")
        self.assertEqual(row["verdict_color"], "amber")

        row = by_uuid["u-uuid"]
        self.assertEqual(row["name"], "u-uuid")
        self.assertIsNone(row["ipv4"])
        self.assertEqual(row["pqc_findings"], 1)
        self.assertEqual(row["verdict"], "Not Quantum-Safe")
        self.assertEqual(row["verdict_color"], "red")

        row = by_uuid["u-lastfound"]
        self.assertEqual(row["name"], "u-lastfound")
        self.assertEqual(row["last_seen"], "2026-02-02T00:00:00Z")
        self.assertEqual(row["pqc_findings"], 1)
        self.assertEqual(row["verdict"], "Not Quantum-Safe")
        self.assertEqual(row["verdict_color"], "red")

    def test_name_priority_fqdn_gt_hostname_gt_netbios_gt_ipv4_gt_uuid(self):
        records = [
            _rec(277650, uuid="id-h", fqdn=["f.example"], hostname=["h"]),
            _rec(277650, uuid="id-n", hostname=["h"], netbios_name=["n"], ipv4=["1.1.1.1"]),
            _rec(277650, uuid="id-i", netbios_name=["n"], ipv4=["1.1.1.2"]),
            _rec(277650, uuid="id-ip", ipv4=["1.1.1.3"]),
        ]
        rows = main._load_fleet_rows(FakeTio(records), main._ErrorCollector())
        names = {row["uuid"]: row["name"] for row in rows}
        self.assertEqual(
            names,
            {
                "id-h": "f.example",
                "id-n": "h",
                "id-i": "n",
                "id-ip": "1.1.1.3",
            },
        )

    def test_not_safe_role_in_non_core_category_still_red(self):
        # 21643 lives in cipher_inventory (non-core) and is normally context.
        # If the registry marks it not_safe, the role must still produce red.
        self.assertNotIn(21643, main.PQC_CORE)
        self.assertEqual(main.PLUGIN_CATEGORY[21643], "cipher_inventory")

        orig_not_safe = main.PQC_NOT_SAFE
        orig_safe = main.PQC_SAFE
        main.PQC_NOT_SAFE = {21643}
        main.PQC_SAFE = set()
        self.addCleanup(setattr, main, "PQC_NOT_SAFE", orig_not_safe)
        self.addCleanup(setattr, main, "PQC_SAFE", orig_safe)

        records = [_rec(21643, uuid="u1", fqdn="weak.example")]
        errors = main._ErrorCollector()
        rows = main._load_fleet_rows(FakeTio(records), errors)

        self.assertFalse(errors.has_errors())
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["verdict"], "Not Quantum-Safe")
        self.assertEqual(rows[0]["verdict_color"], "red")
        self.assertEqual(rows[0]["pqc_findings"], 1)

    def test_out_of_scope_plugin_ids_are_skipped_silently(self):
        self.assertNotIn(999999, main.ALL_PLUGIN_IDS)
        records = [
            _rec(999999, uuid="u1", fqdn="out-of-scope.example"),
        ]
        errors = main._ErrorCollector()
        rows = main._load_fleet_rows(FakeTio(records), errors)
        self.assertEqual(rows, [])
        self.assertFalse(errors.has_errors())
        self.assertEqual(errors.to_list(), [])


class MalformedRecordTests(FleetRowsBase):
    class BadAsset(dict):
        def get(self, key, default=None):
            if key == "uuid":
                raise RuntimeError("boom while reading uuid")
            return super().get(key, default)

    def test_malformed_records_are_recorded_and_valid_records_kept(self):
        records = [
            "not a dict",
            {"asset": {"uuid": "missing-plugin"}},
            {"plugin": {"id": 277650}},
            {"plugin": {"id": 277650}, "asset": {"fqdn": "no-id.example"}},
            {"plugin": {"id": 277650}, "asset": self.BadAsset()},
            _rec(277650, uuid="valid", fqdn="valid.example"),
        ]
        errors = main._ErrorCollector()
        rows = main._load_fleet_rows(FakeTio(records), errors)

        # Valid record still produced a row.
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["uuid"], "valid")
        self.assertEqual(rows[0]["name"], "valid.example")
        self.assertEqual(rows[0]["verdict_color"], "red")

        errs = errors.to_list()
        self.assertEqual(len(errs), 5)
        self.assertTrue(errors.has_errors())
        for entry in errs:
            self.assertEqual(
                set(entry.keys()),
                {"stage", "category", "asset", "message", "count"},
            )
            self.assertEqual(entry["stage"], "export")
            self.assertEqual(entry["count"], 5)

        messages = [e["message"] for e in errs]
        self.assertIn("export record is not an object", messages)
        self.assertIn("export record missing plugin id", messages)
        self.assertIn("export record missing asset object", messages)
        self.assertIn("export record missing asset id", messages)
        self.assertIn("boom while reading uuid", messages)

    def test_weird_object_exception_records_export_stage_error(self):
        # A dict subclass (so it passes isinstance checks) whose field access
        # raises must be recorded as an export-stage error, not dropped.
        errors = main._ErrorCollector()
        rows = main._load_fleet_rows(
            FakeTio([{"plugin": {"id": 277650}, "asset": self.BadAsset()}]),
            errors,
        )
        self.assertEqual(rows, [])
        errs = errors.to_list()
        self.assertEqual(len(errs), 1)
        self.assertEqual(errs[0]["stage"], "export")
        self.assertTrue(errs[0]["message"].startswith("boom"))

    def test_error_samples_are_capped_but_count_is_total(self):
        records = ["bad"] * 25
        errors = main._ErrorCollector()
        rows = main._load_fleet_rows(FakeTio(records), errors)
        self.assertEqual(rows, [])
        errs = errors.to_list()
        self.assertEqual(len(errs), main.MAX_ERROR_SAMPLES_PER_STAGE)
        self.assertEqual(len(errs), 20)
        self.assertTrue(all(e["count"] == 25 for e in errs))
        self.assertTrue(all(e["stage"] == "export" for e in errs))
        self.assertTrue(all(e["message"] == "export record is not an object" for e in errs))

    def test_error_message_truncation(self):
        errors = main._ErrorCollector()
        errors.record("export", "x" * (main.MAX_ERROR_MESSAGE_LEN + 50), asset="a")
        entry = errors.to_list()[0]
        self.assertTrue(entry["message"].startswith("x" * main.MAX_ERROR_MESSAGE_LEN))
        self.assertTrue(entry["message"].endswith("… (truncated)"))
        self.assertEqual(entry["asset"], "a")
        self.assertEqual(entry["count"], 1)


class FleetCachingAndExportErrorTests(FleetRowsBase):
    def test_export_exception_recorded_once_and_partial_not_cached(self):
        tio = FakeTio(vulns_error=RuntimeError("api down"))
        errors = main._ErrorCollector()
        rows, partial = main._get_or_build_fleet_rows(tio, errors)

        self.assertEqual(rows, [])
        self.assertTrue(partial)
        errs = errors.to_list()
        self.assertEqual(len(errs), 1)
        self.assertEqual(errs[0]["stage"], "export")
        self.assertEqual(errs[0]["message"], "api down")
        self.assertEqual(errs[0]["count"], 1)
        self.assertIsNone(main._cache_get("pqc_assets"))
        with main._cache_lock:
            self.assertNotIn("pqc_assets", main._cache)

    def test_success_is_cached_and_cache_hit_skips_export(self):
        tio = FakeTio([_rec(277653, uuid="u1", fqdn="safe.example")])
        errors = main._ErrorCollector()
        rows, partial = main._get_or_build_fleet_rows(tio, errors)

        self.assertFalse(partial)
        self.assertFalse(errors.has_errors())
        self.assertEqual(len(rows), 1)
        self.assertEqual(len(tio.exports.vuln_calls), 1)
        with main._cache_lock:
            self.assertIn("pqc_assets", main._cache)

        # Second call must be served from cache without touching the export API.
        tio2 = FakeTio(vulns_error=AssertionError("export API should not be called"))
        errors2 = main._ErrorCollector()
        rows2, partial2 = main._get_or_build_fleet_rows(tio2, errors2)

        self.assertEqual(rows2, rows)
        self.assertFalse(partial2)
        self.assertFalse(errors2.has_errors())
        self.assertEqual(tio2.exports.vuln_calls, [])

    def test_malformed_records_make_result_partial_and_uncached(self):
        tio = FakeTio(["bad", _rec(277650, uuid="u1", fqdn="ok.example")])
        errors = main._ErrorCollector()
        rows, partial = main._get_or_build_fleet_rows(tio, errors)
        self.assertEqual(len(rows), 1)
        self.assertTrue(partial)
        self.assertIsNone(main._cache_get("pqc_assets"))


if __name__ == "__main__":
    unittest.main()
