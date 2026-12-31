"""P3 regression tests: secure key storage, cache peek/fresh helpers,
stale-while-revalidate estate refresh, and packaging smoke checks."""

import json
import os
import re
import stat
import tempfile
import threading
import time
import unittest
from unittest import mock

from fastapi import HTTPException

import main

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _wait_until(predicate, timeout=5.0, interval=0.01):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


class KeysFilePatchMixin:
    """Patch main.KEYS_FILE to a path in a fresh temporary directory."""

    def make_keys_path(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = os.path.join(tmp.name, "keys.json")
        patcher = mock.patch.object(main, "KEYS_FILE", path)
        patcher.start()
        self.addCleanup(patcher.stop)
        return path

    @staticmethod
    def mode_of(path):
        return stat.S_IMODE(os.stat(path).st_mode)


class SaveStoredKeysTests(KeysFilePatchMixin, unittest.TestCase):
    def test_save_creates_json_with_owner_only_mode(self):
        path = self.make_keys_path()

        main._save_stored_keys("a", "b")

        self.assertTrue(os.path.exists(path))
        with open(path) as f:
            self.assertEqual(json.load(f), {"access_key": "a", "secret_key": "b"})
        self.assertEqual(self.mode_of(path), 0o600)

    def test_save_tightens_wider_mode_and_replaces_contents(self):
        path = self.make_keys_path()
        with open(path, "w") as f:
            f.write('{"access_key": "old", "secret_key": "old"}')
        os.chmod(path, 0o644)
        self.assertEqual(self.mode_of(path), 0o644)

        main._save_stored_keys("new-access", "new-secret")

        self.assertEqual(self.mode_of(path), 0o600)
        with open(path) as f:
            self.assertEqual(
                json.load(f),
                {"access_key": "new-access", "secret_key": "new-secret"},
            )

    def test_save_falls_back_to_direct_secure_open_when_mkstemp_fails(self):
        path = self.make_keys_path()
        broken_tempfile = mock.Mock(
            mkstemp=mock.Mock(side_effect=RuntimeError("no temp files"))
        )

        with mock.patch.object(main, "tempfile", broken_tempfile):
            main._save_stored_keys("fallback-a", "fallback-b")

        self.assertTrue(os.path.exists(path))
        with open(path) as f:
            self.assertEqual(
                json.load(f),
                {"access_key": "fallback-a", "secret_key": "fallback-b"},
            )
        self.assertEqual(self.mode_of(path), 0o600)

    def test_save_fallback_tightens_existing_wider_file(self):
        path = self.make_keys_path()
        with open(path, "w") as f:
            f.write("stale")
        os.chmod(path, 0o644)
        broken_tempfile = mock.Mock(
            mkstemp=mock.Mock(side_effect=OSError("mkstemp unavailable"))
        )

        with mock.patch.object(main, "tempfile", broken_tempfile):
            main._save_stored_keys("fa", "fb")

        self.assertEqual(self.mode_of(path), 0o600)
        with open(path) as f:
            self.assertEqual(json.load(f), {"access_key": "fa", "secret_key": "fb"})


class LoadStoredKeysTests(KeysFilePatchMixin, unittest.TestCase):
    def test_load_reads_keys_and_tightens_mode(self):
        path = self.make_keys_path()
        with open(path, "w") as f:
            json.dump({"access_key": "ak", "secret_key": "sk"}, f)
        os.chmod(path, 0o644)

        with mock.patch.dict(main._runtime_keys, {}, clear=True):
            main._load_stored_keys()
            self.assertEqual(
                main._runtime_keys, {"access_key": "ak", "secret_key": "sk"}
            )

        self.assertEqual(self.mode_of(path), 0o600)

    def test_load_missing_file_is_noop(self):
        path = self.make_keys_path()
        self.assertFalse(os.path.exists(path))

        with mock.patch.dict(main._runtime_keys, {"keep": "1"}, clear=True):
            main._load_stored_keys()
            self.assertEqual(main._runtime_keys, {"keep": "1"})

    def test_load_invalid_json_is_swallowed(self):
        path = self.make_keys_path()
        with open(path, "w") as f:
            f.write("{not valid json")
        os.chmod(path, 0o600)

        with mock.patch.dict(main._runtime_keys, {"keep": "1"}, clear=True):
            main._load_stored_keys()
            self.assertEqual(main._runtime_keys, {"keep": "1"})


class KeysFileDefaultTests(unittest.TestCase):
    def test_keys_file_constant_matches_env_or_default(self):
        expected = os.getenv("TIO_KEYS_FILE") or ".tio_keys"
        self.assertEqual(main.KEYS_FILE, expected)


class FakeWorkbenches:
    def __init__(self):
        self.assets_calls = []

    def assets(self, **kwargs):
        self.assets_calls.append(kwargs)
        return iter([{"id": "asset-1"}])


class FakeTenableIO:
    instances = []

    def __init__(self, access_key, secret_key):
        self.access_key = access_key
        self.secret_key = secret_key
        self.workbenches = FakeWorkbenches()
        FakeTenableIO.instances.append(self)


class SetKeysTests(KeysFilePatchMixin, unittest.TestCase):
    def setUp(self):
        FakeTenableIO.instances.clear()

    def _patch_tenable(self):
        patcher = mock.patch("tenable.io.TenableIO", FakeTenableIO)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_set_keys_validates_persists_and_clears_cache(self):
        path = self.make_keys_path()
        self._patch_tenable()

        with main._cache_lock:
            main._cache["sentinel"] = ({"x": 1}, time.time(), 600)

        with mock.patch.dict(main._runtime_keys, {}, clear=True):
            resp = main.set_keys(
                main.KeysRequest(access_key="ak", secret_key="sk")
            )
            self.assertEqual(resp, {"ok": True})
            self.assertEqual(
                main._runtime_keys, {"access_key": "ak", "secret_key": "sk"}
            )

        self.assertEqual(len(FakeTenableIO.instances), 1)
        self.assertEqual(FakeTenableIO.instances[0].access_key, "ak")
        self.assertEqual(FakeTenableIO.instances[0].secret_key, "sk")
        self.assertEqual(len(FakeTenableIO.instances[0].workbenches.assets_calls), 1)

        self.assertTrue(os.path.exists(path))
        self.assertEqual(self.mode_of(path), 0o600)
        with open(path) as f:
            self.assertEqual(
                json.load(f), {"access_key": "ak", "secret_key": "sk"}
            )

        with main._cache_lock:
            self.assertEqual(main._cache, {})

    def test_set_keys_ignores_persistence_failure(self):
        path = self.make_keys_path()
        self._patch_tenable()

        with mock.patch.object(
            main, "_save_stored_keys", side_effect=RuntimeError("disk full")
        ):
            with mock.patch.dict(main._runtime_keys, {}, clear=True):
                resp = main.set_keys(
                    main.KeysRequest(access_key="ak2", secret_key="sk2")
                )
                self.assertEqual(resp, {"ok": True})
                self.assertEqual(
                    main._runtime_keys,
                    {"access_key": "ak2", "secret_key": "sk2"},
                )

        self.assertFalse(os.path.exists(path))


class CacheHelperTests(unittest.TestCase):
    def setUp(self):
        with main._cache_lock:
            main._cache.clear()
        self.addCleanup(self._clear_cache)

    def _clear_cache(self):
        with main._cache_lock:
            main._cache.clear()

    def test_fresh_entry_peek_is_fresh_and_get_return_data(self):
        main._cache_set("fresh", {"v": 1}, ttl=60)

        self.assertTrue(main._cache_is_fresh("fresh"))
        self.assertEqual(main._cache_peek("fresh"), {"v": 1})
        self.assertEqual(main._cache_get("fresh"), {"v": 1})
        with main._cache_lock:
            self.assertIn("fresh", main._cache)

    def test_stale_entry_peek_keeps_entry_but_get_removes_it(self):
        with main._cache_lock:
            main._cache["stale"] = (
                {"v": 2},
                time.time() - 100,
                10,
            )

        self.assertFalse(main._cache_is_fresh("stale"))
        self.assertEqual(main._cache_peek("stale"), {"v": 2})
        with main._cache_lock:
            self.assertIn("stale", main._cache)

        self.assertIsNone(main._cache_get("stale"))
        with main._cache_lock:
            self.assertNotIn("stale", main._cache)

    def test_missing_key_peek_none_and_not_fresh(self):
        self.assertIsNone(main._cache_peek("missing"))
        self.assertFalse(main._cache_is_fresh("missing"))


class BlockingEstateTio:
    """Fake TenableIO whose asset export blocks until `release` is set."""

    def __init__(self, records, called, release):
        self.calls = []
        self._records = records
        self._called = called
        self._release = release

    @property
    def exports(self):
        return self

    def assets(self, **kwargs):
        self.calls.append(kwargs)
        self._called.set()
        self._release.wait(timeout=5)
        return iter(self._records)


class EstateRefreshBase(unittest.TestCase):
    def setUp(self):
        with main._cache_lock:
            main._cache.clear()
        with main._estate_lock:
            main._estate_refreshing = False
        self.addCleanup(self._finish_estate_refresh)

    def _finish_estate_refresh(self):
        # Any release-event cleanup registered by a test runs before this one
        # (addCleanup is LIFO), so a blocked refresh can now complete.
        _wait_until(lambda: not main._estate_refreshing, timeout=5.0)
        with main._estate_lock:
            main._estate_refreshing = False
        with main._cache_lock:
            main._cache.clear()

    def _insert_stale_estate(self, data=None):
        with main._cache_lock:
            main._cache["estate_total"] = (
                data if data is not None else {"total": 5, "error": None},
                time.time() - main.ESTATE_TTL - 100,
                main.ESTATE_TTL,
            )


class StaleWhileRevalidateTests(EstateRefreshBase):
    def test_stale_served_immediately_and_refreshed_once_in_background(self):
        called = threading.Event()
        release = threading.Event()
        self.addCleanup(release.set)
        records = [{"id": f"asset-{i}"} for i in range(9)]
        tio = BlockingEstateTio(records, called, release)
        self._insert_stale_estate({"total": 5, "error": None})

        started = time.monotonic()
        result = main._get_estate_total_cached(tio)
        elapsed = time.monotonic() - started
        self.assertEqual(result, {"total": 5, "error": None})
        self.assertLess(elapsed, 0.5)

        self.assertTrue(called.wait(timeout=5))
        for _ in range(5):
            self.assertEqual(
                main._get_estate_total_cached(tio),
                {"total": 5, "error": None},
            )
        self.assertEqual(len(tio.calls), 1)

        release.set()
        self.assertTrue(
            _wait_until(lambda: not main._estate_refreshing, timeout=5.0)
        )
        with main._cache_lock:
            data, _, ttl = main._cache["estate_total"]
        self.assertEqual(data, {"total": 9, "error": None})
        self.assertEqual(ttl, main.ESTATE_TTL)

    def test_stale_background_refresh_without_tio_records_error(self):
        self._insert_stale_estate({"total": 5, "error": None})

        with mock.patch.object(
            main,
            "_get_tio",
            side_effect=HTTPException(status_code=401, detail="missing keys"),
        ):
            started = time.monotonic()
            result = main._get_estate_total_cached()
            elapsed = time.monotonic() - started
            self.assertEqual(result, {"total": 5, "error": None})
            self.assertLess(elapsed, 0.5)

            self.assertTrue(
                _wait_until(lambda: not main._estate_refreshing, timeout=5.0)
            )

        with main._cache_lock:
            data, _, ttl = main._cache["estate_total"]
        self.assertEqual(data, {"total": None, "error": "missing keys"})
        self.assertEqual(ttl, main.ESTATE_ERROR_TTL)
        self.assertFalse(main._estate_refreshing)

    def test_no_cache_entry_refreshes_synchronously(self):
        class ImmediateTio:
            def __init__(self):
                self.calls = []

            @property
            def exports(self):
                return self

            def assets(self, **kwargs):
                self.calls.append(kwargs)
                return iter([{"id": "a"}, {"id": "b"}, {"id": "c"}])

        tio = ImmediateTio()
        result = main._get_estate_total_cached(tio)

        self.assertEqual(result, {"total": 3, "error": None})
        self.assertEqual(len(tio.calls), 1)
        self.assertFalse(main._estate_refreshing)
        with main._cache_lock:
            data, _, ttl = main._cache["estate_total"]
        self.assertEqual(data, {"total": 3, "error": None})
        self.assertEqual(ttl, main.ESTATE_TTL)


class PackagingSmokeTests(unittest.TestCase):
    def test_check_js_script_exists(self):
        path = os.path.join(REPO_ROOT, "scripts", "check_js.py")
        self.assertTrue(os.path.isfile(path))
        self.assertGreater(os.path.getsize(path), 0)

    def test_requirements_pin_direct_dependencies_exactly(self):
        path = os.path.join(REPO_ROOT, "requirements.txt")
        with open(path) as f:
            text = f.read()
        lines = [
            line.strip()
            for line in text.splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        for dep in ("fastapi", "uvicorn[standard]", "pytenable", "python-dotenv", "pydantic"):
            pattern = re.compile(
                r"^{}=[^\s]+$".format(re.escape(dep)), re.IGNORECASE
            )
            matches = [line for line in lines if pattern.match(line)]
            self.assertEqual(
                len(matches), 1, f"{dep} must be pinned with a single '==' pin"
            )
        self.assertNotIn(">=", text)
        self.assertNotIn("~=", text)


if __name__ == "__main__":
    unittest.main()
