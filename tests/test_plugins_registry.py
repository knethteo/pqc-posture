import copy
import json
import tempfile
import unittest
from datetime import date, timedelta
from pathlib import Path

import plugins_registry as reg


class RegistryConstantsTests(unittest.TestCase):
    def test_configured_plugin_count_and_constants(self):
        self.assertEqual(len(reg.ALL_PLUGIN_IDS), 46)
        self.assertEqual(reg.PQC_NOT_SAFE, {277650, 298387})
        self.assertEqual(reg.PQC_SAFE, {277653})
        self.assertEqual(
            reg.PQC_CORE, {277650, 277651, 277652, 277653, 277654, 298387}
        )

    def test_category_sets(self):
        self.assertEqual(
            reg.WEAKNESS_CATS,
            {
                "cipher_inventory",
                "weak_key_exchange",
                "ssh_hygiene",
                "cert_crypto_agility",
                "legacy_protocols",
                "windows_ad",
            },
        )
        self.assertEqual(reg.NEUTRAL_CATS, {"ssl_inventory", "was_ssl_tls"})
        # All categories are exactly core + weakness + neutral; no overlaps.
        all_cats = set(reg.CATEGORY_LABELS)
        core_cats = {
            cat
            for cat, meta in reg._REGISTRY["categories"].items()
            if meta.get("core")
        }
        self.assertEqual(
            all_cats, core_cats | reg.WEAKNESS_CATS | reg.NEUTRAL_CATS
        )
        self.assertEqual(core_cats, {"core_pqc"})
        self.assertEqual(
            core_cats & reg.WEAKNESS_CATS, set(), "core and weakness overlap"
        )
        self.assertEqual(
            core_cats & reg.NEUTRAL_CATS, set(), "core and neutral overlap"
        )
        self.assertEqual(
            reg.WEAKNESS_CATS & reg.NEUTRAL_CATS, set(), "weakness and neutral overlap"
        )

    def test_registry_payload_shape_and_sorted_ids(self):
        payload = reg.registry_payload()
        self.assertEqual(
            set(payload.keys()),
            {"categories", "plugins", "discovery_keywords"},
        )

        self.assertEqual(set(payload["categories"].keys()), set(reg.CATEGORY_LABELS))
        for cat, meta in payload["categories"].items():
            self.assertEqual(set(meta.keys()), {"label", "core", "weakness"})
            self.assertIsInstance(meta["label"], str)
            self.assertIsInstance(meta["core"], bool)
            self.assertIsInstance(meta["weakness"], bool)

        plugins = payload["plugins"]
        self.assertEqual(len(plugins), 46)
        ids = [p["id"] for p in plugins]
        self.assertEqual(ids, sorted(ids))
        self.assertEqual(set(ids), reg.ALL_PLUGIN_IDS)
        for entry in plugins:
            self.assertEqual(set(entry.keys()), {"id", "name", "category", "role"})
            self.assertIsInstance(entry["id"], int)
            self.assertIsInstance(entry["name"], str)
            self.assertIn(entry["category"], payload["categories"])
            self.assertIn(entry["role"], reg.VALID_ROLES)

        self.assertEqual(payload["discovery_keywords"], list(reg.DISCOVERY_KEYWORDS))
        self.assertTrue(payload["discovery_keywords"])

    def test_registry_payload_returns_fresh_copies(self):
        first = reg.registry_payload()
        first["plugins"].append({"id": -1})
        first["categories"]["core_pqc"]["label"] = "mutated"
        second = reg.registry_payload()
        self.assertNotIn(-1, [p["id"] for p in second["plugins"]])
        self.assertNotEqual(second["categories"]["core_pqc"]["label"], "mutated")


class KeywordMatchingTests(unittest.TestCase):
    def test_shor_does_not_match_short(self):
        matched = reg.matches_pqc_keyword("valid for a short term")
        self.assertNotIn("shor", matched)
        self.assertEqual(matched, [])
        self.assertNotIn("shor", reg.matches_pqc_keyword("short"))
        self.assertNotIn("shor", reg.matches_pqc_keyword("a shortcut"))

    def test_shor_matches_real_plugin_name_and_related_keywords(self):
        matched = reg.matches_pqc_keyword("Shor's Harvest Now Decrypt Later")
        self.assertIn("shor", matched)
        self.assertIn("harvest now decrypt later", matched)
        # Case-insensitive as well.
        self.assertEqual(
            reg.matches_pqc_keyword("shor's harvest now decrypt later"), matched
        )

    def test_post_quantum_matches_post_quantum_and_quantum(self):
        matched = reg.matches_pqc_keyword("Post-quantum X509 Signature Algorithms")
        self.assertIn("post-quantum", matched)
        self.assertIn("quantum", matched)
        # Registry order preserved.
        self.assertEqual(matched, ["post-quantum", "quantum"])

    def test_case_insensitive_and_multi_text(self):
        self.assertEqual(
            reg.matches_pqc_keyword("CRYSTALS-Kyber"),
            ["kyber", "crystals"],
        )
        matched = reg.matches_pqc_keyword("nothing here", "uses ML-KEM", None)
        self.assertEqual(matched, ["ml-kem"])

    def test_order_follows_registry(self):
        matched = reg.matches_pqc_keyword("quantum kyber shor")
        expected = [
            kw for kw in reg.DISCOVERY_KEYWORDS if kw in {"quantum", "kyber", "shor"}
        ]
        self.assertEqual(matched, expected)

    def test_empty_and_none_inputs_are_safe(self):
        self.assertEqual(reg.matches_pqc_keyword(), [])
        self.assertEqual(reg.matches_pqc_keyword(None), [])
        self.assertEqual(reg.matches_pqc_keyword(None, "", "   "), [])
        self.assertEqual(reg.matches_pqc_keyword(None, "  "), [])


class FakePluginIterator:
    def __init__(self, items, total=None, pages_requested=None):
        self._items = list(items)
        if total is not None:
            self.total = total
        if pages_requested is not None:
            self._pages_requested = pages_requested

    def __iter__(self):
        return iter(self._items)


class FakePluginsAPI:
    def __init__(self, iterator, details=None, detail_raises=None):
        self.iterator = iterator
        self.details = details or {}
        self.detail_raises = set(detail_raises or ())
        self.list_calls = []
        self.detail_calls = []

    def list(self, **kwargs):
        self.list_calls.append(kwargs)
        return self.iterator

    def plugin_details(self, pid):
        self.detail_calls.append(pid)
        if pid in self.detail_raises:
            raise RuntimeError(f"detail failed for {pid}")
        return self.details.get(pid)


class FakeTio:
    def __init__(self, iterator, details=None, detail_raises=None):
        self.plugins = FakePluginsAPI(iterator, details=details, detail_raises=detail_raises)


class DiscoverCandidatesTests(unittest.TestCase):
    def test_discovery_filters_enriches_and_merges_keywords(self):
        items = [
            # Configured plugin: matches, but must be excluded (no detail call).
            {"id": 277651, "name": "Post-quantum X509 Signature Algorithms"},
            # Matches in list name only; detail lookup fails -> still kept.
            {"id": 500002, "name": "PQC Thing", "family_name": "Misc"},
            # Matches in list synopsis; detail enriches name/synopsis/dates
            # and adds more keywords.
            {
                "id": 500001,
                "name": "Neutral Plugin Name",
                "synopsis": "Uses quantum-resistant ideas",
                "family_name": "Crypto",
                "plugin_publication_date": "2025-01-01",
                "plugin_modification_date": "2026-01-01",
            },
            # Unrelated plugin: skipped without detail call.
            {"id": 500003, "name": "Unrelated Plugin"},
            # Invalid record (no id): counted as scanned, ignored otherwise.
            {"name": "Quantum without id"},
            # Keyword in the list description (not only name).
            {
                "id": 500004,
                "name": "Some Plugin",
                "description": "Supports cipher inventory collection",
                "modification_date": "2025-06-01",
            },
        ]
        details = {
            500001: {
                "id": 500001,
                "name": "Post-quantum Quantum Thing",
                "family_name": "Crypto Detail",
                "synopsis": "Uses Kyber and harvest now decrypt later",
                "description": "Uses ML-KEM",
                "plugin_publication_date": "2025-02-02",
                "plugin_modification_date": "2026-02-02",
            },
            500002: None,  # detail raising exception scenario below
        }
        iterator = FakePluginIterator(items)
        tio = FakeTio(iterator, details=details, detail_raises={500002})

        result = reg.discover_candidates(tio, days=30)

        self.assertEqual(
            set(result.keys()), {"since", "scanned", "candidates", "truncated"}
        )
        self.assertEqual(
            result["since"],
            (date.today() - timedelta(days=30)).isoformat(),
        )
        self.assertEqual(result["scanned"], len(items))
        self.assertIs(result["truncated"], False)

        # Only matching, unconfigured plugins triggered detail lookups, in
        # iteration order.
        self.assertEqual(tio.plugins.detail_calls, [500002, 500001, 500004])

        list_kwargs = tio.plugins.list_calls[0]
        self.assertEqual(
            list_kwargs["last_updated"], date.today() - timedelta(days=30)
        )
        self.assertNotIn("num_pages", list_kwargs)

        by_id = {c["id"]: c for c in result["candidates"]}
        self.assertEqual(set(by_id.keys()), {500001, 500002, 500004})
        self.assertNotIn(277651, by_id)

        # 500001: detail fields override list fields; merged keywords in
        # registry order.
        c1 = by_id[500001]
        self.assertEqual(
            set(c1.keys()),
            {
                "id",
                "name",
                "family",
                "synopsis",
                "publication_date",
                "modification_date",
                "matched_keywords",
            },
        )
        self.assertEqual(c1["name"], "Post-quantum Quantum Thing")
        self.assertEqual(c1["family"], "Crypto Detail")
        self.assertEqual(c1["synopsis"], "Uses Kyber and harvest now decrypt later")
        self.assertEqual(c1["publication_date"], "2025-02-02")
        self.assertEqual(c1["modification_date"], "2026-02-02")
        self.assertEqual(
            c1["matched_keywords"],
            ["post-quantum", "quantum", "harvest now decrypt later", "ml-kem", "kyber"],
        )

        # 500002: detail raises -> candidate retained with list data/keywords.
        c2 = by_id[500002]
        self.assertEqual(c2["name"], "PQC Thing")
        self.assertEqual(c2["family"], "Misc")
        self.assertEqual(c2["matched_keywords"], ["pqc"])

        # 500004: matched only via list description.
        c4 = by_id[500004]
        self.assertEqual(c4["name"], "Some Plugin")
        self.assertEqual(c4["matched_keywords"], ["cipher inventory"])
        self.assertEqual(c4["modification_date"], "2025-06-01")

        # Candidates sorted by modification_date desc then id desc.
        ordered_ids = [c["id"] for c in result["candidates"]]
        self.assertEqual(ordered_ids, [500001, 500004, 500002])

    def test_discovery_handles_detail_item_without_usable_id(self):
        # Detail lookup returns a malformed/non-dict payload: list candidate
        # must still be returned unchanged.
        items = [{"id": 500010, "name": "Post-quantum Something"}]
        tio = FakeTio(FakePluginIterator(items), details={500010: "not a dict"})
        result = reg.discover_candidates(tio, days=7)
        self.assertEqual(len(result["candidates"]), 1)
        cand = result["candidates"][0]
        self.assertEqual(cand["id"], 500010)
        self.assertEqual(cand["name"], "Post-quantum Something")
        self.assertEqual(cand["matched_keywords"], ["post-quantum", "quantum"])

    def test_truncated_flag_true_when_pages_exhausted_before_total(self):
        iterator = FakePluginIterator([], total=500, pages_requested=2)
        tio = FakeTio(iterator)
        result = reg.discover_candidates(tio, days=30, max_pages=2)
        self.assertEqual(tio.plugins.list_calls[0]["num_pages"], 2)
        self.assertIs(result["truncated"], True)
        self.assertEqual(result["scanned"], 0)

    def test_truncated_flag_false_variants(self):
        cases = [
            # All pages scanned (scanned == total).
            (FakePluginIterator([{"id": 1}, {"id": 2}], total=2, pages_requested=2), 2),
            # Requested fewer pages than allowed.
            (FakePluginIterator([], total=500, pages_requested=1), 5),
            # Iterator does not expose total/pages.
            (FakePluginIterator([]), 2),
            # Zero/negative total.
            (FakePluginIterator([], total=0, pages_requested=2), 2),
        ]
        for iterator, max_pages in cases:
            with self.subTest(max_pages=max_pages, iterator=vars(iterator)):
                result = reg.discover_candidates(FakeTio(iterator), days=30, max_pages=max_pages)
                self.assertIs(result["truncated"], False)

    def test_truncated_flag_false_without_max_pages(self):
        iterator = FakePluginIterator([], total=500, pages_requested=5)
        tio = FakeTio(iterator)
        result = reg.discover_candidates(tio, days=30)
        self.assertIs(result["truncated"], False)
        self.assertNotIn("num_pages", tio.plugins.list_calls[0])


class LoadRegistryValidationTests(unittest.TestCase):
    BASE = {
        "discovery_keywords": ["quantum"],
        "categories": {
            "core_pqc": {"label": "Core PQC signals", "core": True, "weakness": False}
        },
        "plugins": [
            {"id": 1, "name": "Sample", "category": "core_pqc", "role": "context"}
        ],
    }

    def _write(self, data):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "registry.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def test_valid_registry_loads(self):
        path = self._write(self.BASE)
        loaded = reg._load_registry(path)
        self.assertEqual(loaded, self.BASE)

    def test_rejects_duplicate_plugin_id(self):
        data = copy.deepcopy(self.BASE)
        data["plugins"].append(copy.deepcopy(data["plugins"][0]))
        path = self._write(data)
        with self.assertRaisesRegex(ValueError, "Duplicate plugin id"):
            reg._load_registry(path)

    def test_rejects_unknown_category(self):
        data = copy.deepcopy(self.BASE)
        data["plugins"][0]["category"] = "does_not_exist"
        path = self._write(data)
        with self.assertRaisesRegex(ValueError, "unknown category"):
            reg._load_registry(path)

    def test_rejects_invalid_role(self):
        data = copy.deepcopy(self.BASE)
        data["plugins"][0]["role"] = "super_safe"
        path = self._write(data)
        with self.assertRaisesRegex(ValueError, "invalid role"):
            reg._load_registry(path)

    def test_rejects_invalid_json_and_missing_path(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        bad = Path(tmp.name) / "bad.json"
        bad.write_text("{not json", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Failed to load plugin registry"):
            reg._load_registry(bad)
        with self.assertRaisesRegex(ValueError, "Failed to load plugin registry"):
            reg._load_registry(Path(tmp.name) / "missing.json")

    def test_rejects_non_object_and_missing_sections(self):
        path = self._write(["not", "an", "object"])
        with self.assertRaisesRegex(ValueError, "must be a JSON object"):
            reg._load_registry(path)

        data = copy.deepcopy(self.BASE)
        del data["categories"]
        with self.assertRaisesRegex(ValueError, "categories"):
            reg._load_registry(self._write(data))

        data = copy.deepcopy(self.BASE)
        del data["plugins"]
        with self.assertRaisesRegex(ValueError, "plugins"):
            reg._load_registry(self._write(data))

        data = copy.deepcopy(self.BASE)
        del data["discovery_keywords"]
        with self.assertRaisesRegex(ValueError, "discovery_keywords"):
            reg._load_registry(self._write(data))


if __name__ == "__main__":
    unittest.main()
