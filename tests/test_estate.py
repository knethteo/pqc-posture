import unittest
from unittest import mock

from fastapi import HTTPException

import main


class FakeAssetExports:
    def __init__(self, records=None, error=None):
        self.records = records if records is not None else []
        self.error = error
        self.calls = []

    def assets(self, **kwargs):
        self.calls.append(kwargs)
        if self.error is not None:
            raise self.error
        return self.records


class FakeTio:
    def __init__(self, records=None, error=None):
        self.exports = FakeAssetExports(records, error)


class EstateBase(unittest.TestCase):
    def setUp(self):
        with main._cache_lock:
            main._cache.clear()
        self.addCleanup(self._clear_cache)

    def _clear_cache(self):
        with main._cache_lock:
            main._cache.clear()


class GetEstateTotalTests(EstateBase):
    def test_counts_unique_asset_ids_and_skips_invalid_records(self):
        records = [
            {"id": "a"},
            {"id": "a"},
            {"uuid": "b"},
            {"id": "a", "uuid": "b"},
            {"id": "c"},
            {"id": None},
            {"uuid": None},
            None,
            "junk",
        ]
        tio = FakeTio(records)
        total, err = main._get_estate_total(tio)
        self.assertEqual(total, 3)
        self.assertIsNone(err)
        self.assertEqual(len(tio.exports.calls), 1)
        self.assertIn("timeout", tio.exports.calls[0])

    def test_export_error_returns_none_and_message(self):
        tio = FakeTio(error=RuntimeError("asset export down"))
        total, err = main._get_estate_total(tio)
        self.assertIsNone(total)
        self.assertEqual(err, "asset export down")


class CoverageFieldsTests(unittest.TestCase):
    def test_total_positive_rounds_percentage(self):
        result = main._coverage_fields(5, {"total": 10, "error": None})
        self.assertEqual(
            result,
            {
                "estate_total": 10,
                "coverage_pct": 50.0,
                "assets_without_findings": 5,
                "coverage_error": None,
            },
        )
        self.assertEqual(
            main._coverage_fields(1, {"total": 3, "error": None})["coverage_pct"],
            33.3,
        )
        self.assertEqual(
            main._coverage_fields(0, {"total": 10, "error": None})["coverage_pct"],
            0.0,
        )

    def test_row_count_above_total_clamps_pct_and_without_findings(self):
        result = main._coverage_fields(12, {"total": 10, "error": None})
        self.assertEqual(result["coverage_pct"], 100.0)
        self.assertEqual(result["assets_without_findings"], 0)
        self.assertEqual(result["estate_total"], 10)

    def test_zero_or_missing_total_yields_none_pct(self):
        result = main._coverage_fields(0, {"total": 0, "error": None})
        self.assertIsNone(result["coverage_pct"])
        self.assertEqual(result["estate_total"], 0)
        self.assertEqual(result["assets_without_findings"], 0)

        result = main._coverage_fields(4, {"total": None, "error": "boom"})
        self.assertIsNone(result["coverage_pct"])
        self.assertIsNone(result["estate_total"])
        self.assertIsNone(result["assets_without_findings"])
        self.assertEqual(result["coverage_error"], "boom")

        result = main._coverage_fields(4, {})
        self.assertIsNone(result["coverage_pct"])
        self.assertIsNone(result["estate_total"])
        self.assertIsNone(result["assets_without_findings"])
        self.assertIsNone(result["coverage_error"])


class EstateTotalCachedTests(EstateBase):
    def test_success_is_cached_with_estate_ttl(self):
        tio = FakeTio([{"id": "a"}, {"id": "a"}, {"id": "b"}])
        result = main._get_estate_total_cached(tio)
        self.assertEqual(result, {"total": 2, "error": None})
        self.assertEqual(len(tio.exports.calls), 1)

        with main._cache_lock:
            self.assertIn("estate_total", main._cache)
            _, _, ttl = main._cache["estate_total"]
        self.assertEqual(ttl, main.ESTATE_TTL)

        # Cached success is returned without calling the export API again.
        tio2 = FakeTio(error=AssertionError("should not be called"))
        self.assertEqual(
            main._get_estate_total_cached(tio2), {"total": 2, "error": None}
        )
        self.assertEqual(tio2.exports.calls, [])

    def test_error_is_cached_with_shorter_error_ttl(self):
        tio = FakeTio(error=RuntimeError("estate down"))
        result = main._get_estate_total_cached(tio)
        self.assertEqual(result, {"total": None, "error": "estate down"})

        with main._cache_lock:
            self.assertIn("estate_total", main._cache)
            _, _, ttl = main._cache["estate_total"]
        self.assertEqual(ttl, main.ESTATE_ERROR_TTL)
        self.assertLess(main.ESTATE_ERROR_TTL, main.ESTATE_TTL)

        # Cached error is returned without retrying the export API.
        tio2 = FakeTio([{"id": "a"}])
        self.assertEqual(
            main._get_estate_total_cached(tio2),
            {"total": None, "error": "estate down"},
        )
        self.assertEqual(tio2.exports.calls, [])

    def test_cached_success_ignores_tio_argument(self):
        with main._cache_lock:
            main._cache["estate_total"] = (
                {"total": 7, "error": None},
                main.time.time(),
                main.ESTATE_TTL,
            )
        tio = FakeTio(error=AssertionError("should not be called"))
        self.assertEqual(
            main._get_estate_total_cached(tio), {"total": 7, "error": None}
        )
        self.assertEqual(tio.exports.calls, [])

    def test_get_tio_http_exception_is_returned_uncached(self):
        with mock.patch.object(
            main,
            "_get_tio",
            side_effect=HTTPException(
                status_code=401, detail="Tenable API keys not configured"
            ),
        ):
            result = main._get_estate_total_cached()
        self.assertIsNone(result["total"])
        self.assertIn("Tenable API keys not configured", result["error"])
        with main._cache_lock:
            self.assertNotIn("estate_total", main._cache)

    def test_get_tio_used_when_tio_omitted(self):
        fake_tio = FakeTio([{"id": "a"}])
        with mock.patch.object(main, "_get_tio", return_value=fake_tio) as get_tio:
            result = main._get_estate_total_cached()
        self.assertEqual(result, {"total": 1, "error": None})
        get_tio.assert_called_once_with()
        self.assertEqual(len(fake_tio.exports.calls), 1)


if __name__ == "__main__":
    unittest.main()
