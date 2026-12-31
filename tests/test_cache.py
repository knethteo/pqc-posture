import unittest
from unittest import mock

import main


class CacheHelpersTests(unittest.TestCase):
    def setUp(self):
        with main._cache_lock:
            main._cache.clear()
        self.addCleanup(self._clear_cache)

    def _clear_cache(self):
        with main._cache_lock:
            main._cache.clear()

    def test_missing_key_returns_none(self):
        self.assertIsNone(main._cache_get("missing"))

    def test_set_stores_value_timestamp_and_default_ttl(self):
        with mock.patch.object(main.time, "time", return_value=1000.0):
            main._cache_set("k", {"v": 1})
        with main._cache_lock:
            entry = main._cache["k"]
        self.assertEqual(entry[0], {"v": 1})
        self.assertEqual(entry[1], 1000.0)
        self.assertEqual(entry[2], main.CACHE_TTL)
        self.assertEqual(entry[2], 600)

        with mock.patch.object(main.time, "time", return_value=1000.0):
            self.assertEqual(main._cache_get("k"), {"v": 1})

    def test_custom_ttl_is_stored_and_overwrites(self):
        with mock.patch.object(main.time, "time", return_value=2000.0):
            main._cache_set("k", "a", ttl=42)
            main._cache_set("k", "b", ttl=43)
        with main._cache_lock:
            data, ts, ttl = main._cache["k"]
        self.assertEqual(data, "b")
        self.assertEqual(ts, 2000.0)
        self.assertEqual(ttl, 43)

    def test_expired_entry_returns_none_and_is_removed(self):
        with mock.patch.object(main.time, "time", return_value=1000.0):
            main._cache_set("expired", "value", ttl=10)
        with mock.patch.object(main.time, "time", return_value=1011.0):
            self.assertIsNone(main._cache_get("expired"))
        with main._cache_lock:
            self.assertNotIn("expired", main._cache)

    def test_entry_expiry_boundary(self):
        with mock.patch.object(main.time, "time", return_value=1000.0):
            main._cache_set("boundary", "value", ttl=10)
        # Implementation uses `age < ttl`, so age == ttl is expired.
        with mock.patch.object(main.time, "time", return_value=1010.0):
            self.assertIsNone(main._cache_get("boundary"))
        with mock.patch.object(main.time, "time", return_value=1000.0):
            main._cache_set("boundary2", "value", ttl=10)
        with mock.patch.object(main.time, "time", return_value=1009.9):
            self.assertEqual(main._cache_get("boundary2"), "value")

    def test_ttl_argument_overrides_stored_ttl(self):
        with mock.patch.object(main.time, "time", return_value=1000.0):
            main._cache_set("k", "value", ttl=1000)
        with mock.patch.object(main.time, "time", return_value=1011.0):
            # Override ttl=20 is still valid at age 11.
            self.assertEqual(main._cache_get("k", ttl=20), "value")
            # Override ttl=10 expires the entry (and removes it).
            self.assertIsNone(main._cache_get("k", ttl=10))
        with main._cache_lock:
            self.assertNotIn("k", main._cache)


if __name__ == "__main__":
    unittest.main()
