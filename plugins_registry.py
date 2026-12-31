"""External PQC plugin registry.

Loads ``pqc_plugins.json`` (repo root, next to this module) and exposes the
plugin/category constants used by the dashboard, plus helpers for keyword
matching and discovery of newly published PQC-relevant Tenable plugins.

No module-level caching of API results happens here; callers (main.py) own
endpoint-level caching.
"""

from datetime import date, timedelta
import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple


REGISTRY_PATH = Path(__file__).with_name("pqc_plugins.json")
VALID_ROLES = {"not_safe", "safe", "context"}


def _load_registry(path: Path) -> dict:
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        raise ValueError(f"Failed to load plugin registry {path}: {e}") from e

    if not isinstance(data, dict):
        raise ValueError(f"Plugin registry {path} must be a JSON object")

    categories = data.get("categories")
    plugins = data.get("plugins")
    keywords = data.get("discovery_keywords")

    if not isinstance(categories, dict) or not categories:
        raise ValueError("Plugin registry must define a non-empty 'categories' object")
    for cat, meta in categories.items():
        if not isinstance(meta, dict):
            raise ValueError(f"Category '{cat}' must be an object")
        if not isinstance(meta.get("label"), str):
            raise ValueError(f"Category '{cat}' must define a string 'label'")
        if not isinstance(meta.get("core", False), bool):
            raise ValueError(f"Category '{cat}' 'core' must be a boolean")
        if not isinstance(meta.get("weakness", False), bool):
            raise ValueError(f"Category '{cat}' 'weakness' must be a boolean")

    if not isinstance(plugins, list) or not plugins:
        raise ValueError("Plugin registry must define a non-empty 'plugins' list")

    seen_ids: Set[int] = set()
    for entry in plugins:
        if not isinstance(entry, dict):
            raise ValueError("Every plugin entry must be an object")
        pid = entry.get("id")
        if not isinstance(pid, int) or isinstance(pid, bool):
            raise ValueError(f"Plugin entry has invalid id: {pid!r}")
        if pid in seen_ids:
            raise ValueError(f"Duplicate plugin id in registry: {pid}")
        seen_ids.add(pid)
        if not isinstance(entry.get("name"), str) or not entry["name"]:
            raise ValueError(f"Plugin {pid} must define a non-empty 'name'")
        cat = entry.get("category")
        if cat not in categories:
            raise ValueError(f"Plugin {pid} references unknown category: {cat!r}")
        role = entry.get("role")
        if role not in VALID_ROLES:
            raise ValueError(
                f"Plugin {pid} has invalid role {role!r}; expected one of "
                f"{sorted(VALID_ROLES)}"
            )

    if not isinstance(keywords, list) or not all(isinstance(k, str) for k in keywords):
        raise ValueError("Plugin registry 'discovery_keywords' must be a list of strings")

    return data


_REGISTRY = _load_registry(REGISTRY_PATH)

# ─── Exported constants ──────────────────────────────────────────────────────
PLUGINS: Dict[str, Dict[int, str]] = {
    cat: {
        entry["id"]: entry["name"]
        for entry in _REGISTRY["plugins"]
        if entry["category"] == cat
    }
    for cat in _REGISTRY["categories"]
}

CATEGORY_LABELS: Dict[str, str] = {
    cat: meta["label"] for cat, meta in _REGISTRY["categories"].items()
}

ALL_PLUGIN_IDS: Set[int] = {
    entry["id"] for entry in _REGISTRY["plugins"]
}

PLUGIN_NAMES: Dict[int, str] = {
    entry["id"]: entry["name"] for entry in _REGISTRY["plugins"]
}

PLUGIN_CATEGORY: Dict[int, str] = {
    entry["id"]: entry["category"] for entry in _REGISTRY["plugins"]
}

PLUGIN_ROLES: Dict[int, str] = {
    entry["id"]: entry["role"] for entry in _REGISTRY["plugins"]
}

PQC_NOT_SAFE: Set[int] = {
    pid for pid, role in PLUGIN_ROLES.items() if role == "not_safe"
}
PQC_SAFE: Set[int] = {
    pid for pid, role in PLUGIN_ROLES.items() if role == "safe"
}
PQC_CORE: Set[int] = {
    pid for pid in ALL_PLUGIN_IDS
    if _REGISTRY["categories"][PLUGIN_CATEGORY[pid]].get("core") is True
}

NEUTRAL_CATS: Set[str] = {
    cat for cat, meta in _REGISTRY["categories"].items()
    if not meta.get("core") and not meta.get("weakness")
}
WEAKNESS_CATS: Set[str] = {
    cat for cat, meta in _REGISTRY["categories"].items()
    if meta.get("weakness")
}

DISCOVERY_KEYWORDS: List[str] = list(_REGISTRY["discovery_keywords"])

# Word-boundary patterns prevent short keywords (e.g. "shor") from matching
# unrelated text such as "short".
_KEYWORD_PATTERNS = [
    (
        keyword,
        re.compile(
            r"(?<![a-z0-9])" + re.escape(keyword.lower()) + r"(?![a-z0-9])"
        ),
    )
    for keyword in DISCOVERY_KEYWORDS
]


def registry_payload() -> dict:
    """Return a JSON-friendly view of the active registry."""
    return {
        "categories": {
            cat: {
                "label": meta["label"],
                "core": bool(meta.get("core", False)),
                "weakness": bool(meta.get("weakness", False)),
            }
            for cat, meta in _REGISTRY["categories"].items()
        },
        "plugins": [
            {
                "id": entry["id"],
                "name": entry["name"],
                "category": entry["category"],
                "role": entry["role"],
            }
            for entry in sorted(_REGISTRY["plugins"], key=lambda e: e["id"])
        ],
        "discovery_keywords": list(DISCOVERY_KEYWORDS),
    }


# ─── Keyword matching ────────────────────────────────────────────────────────
def matches_pqc_keyword(*texts: Any) -> List[str]:
    """Return configured discovery keywords that occur in any given text.

    Case-insensitive word-boundary matching (so e.g. ``shor`` does not match
    ``short``). ``None`` and empty strings are skipped.
    Keywords are returned in registry order, each at most once.
    """
    haystacks: List[str] = []
    for text in texts:
        if text is None:
            continue
        if not isinstance(text, str):
            text = str(text)
        if not text.strip():
            continue
        haystacks.append(text.lower())
    if not haystacks:
        return []

    matched: List[str] = []
    for keyword, pattern in _KEYWORD_PATTERNS:
        if any(pattern.search(stack) for stack in haystacks):
            matched.append(keyword)
    return matched


# ─── Discovery helpers ───────────────────────────────────────────────────────
def _normalize_attributes(item: dict) -> Dict[str, Any]:
    attrs: Dict[str, Any] = {}
    raw = item.get("attributes")
    if isinstance(raw, dict):
        attrs.update(raw)
    elif isinstance(raw, list):
        for attr in raw:
            if not isinstance(attr, dict):
                continue
            key = attr.get("attribute_name") or attr.get("name")
            if not key:
                continue
            if "attribute_value" in attr:
                value = attr.get("attribute_value")
            else:
                value = attr.get("value")
            if value is not None:
                attrs[str(key)] = value
    return attrs


def _extract_plugin(item: Any) -> Optional[dict]:
    """Extract id/name/family/synopsis/dates from a list or detail item."""
    if not isinstance(item, dict):
        return None
    attrs = _normalize_attributes(item)

    pid = item.get("id")
    if pid is None:
        pid = item.get("plugin_id")
    if pid is None:
        pid = attrs.get("plugin_id") or attrs.get("id")
    try:
        pid_int = int(pid)
    except (TypeError, ValueError):
        return None

    def _first(*values: Any) -> Any:
        for value in values:
            if value is None:
                continue
            if isinstance(value, str) and not value.strip():
                continue
            return value
        return None

    name = _first(item.get("name"), item.get("plugin_name"), attrs.get("name")) or ""
    family = _first(
        item.get("family_name"),
        item.get("family"),
        attrs.get("family_name"),
        attrs.get("family"),
    )
    if isinstance(family, dict):
        family = _first(family.get("name"), family.get("family_name"))
    family = family if isinstance(family, str) else ("" if family is None else str(family))

    synopsis = _first(
        item.get("synopsis"),
        attrs.get("synopsis"),
    ) or ""
    description = _first(
        item.get("description"),
        attrs.get("description"),
    ) or ""
    if not isinstance(synopsis, str):
        synopsis = str(synopsis)
    if not isinstance(description, str):
        description = str(description)

    publication = _first(
        item.get("plugin_publication_date"),
        item.get("publication_date"),
        attrs.get("plugin_publication_date"),
        attrs.get("publication_date"),
    )
    modification = _first(
        item.get("plugin_modification_date"),
        item.get("modification_date"),
        attrs.get("plugin_modification_date"),
        attrs.get("modification_date"),
    )

    return {
        "id": pid_int,
        "name": name,
        "family": family,
        "synopsis": synopsis,
        "description": description,
        "publication_date": publication,
        "modification_date": modification,
    }


def _merge_keywords(*keyword_lists: Iterable[str]) -> List[str]:
    found: Set[str] = set()
    for lst in keyword_lists:
        for kw in lst:
            found.add(kw)
    return [kw for kw in DISCOVERY_KEYWORDS if kw in found]


def discover_candidates(tio, days: int = 30, max_pages: Optional[int] = None) -> dict:
    """Scan recently updated Tenable plugins for likely PQC-related entries.

    Only plugins whose names (or list metadata) match a discovery keyword are
    enriched with ``plugin_details()`` to avoid one API call per plugin.
    Configured registry IDs are excluded from results.
    """
    since = date.today() - timedelta(days=days)
    list_kwargs: Dict[str, Any] = {"last_updated": since}
    if max_pages is not None:
        list_kwargs["num_pages"] = max_pages

    iterator = tio.plugins.list(**list_kwargs)

    scanned = 0
    candidates_by_id: Dict[int, dict] = {}

    for item in iterator:
        scanned += 1
        parsed = _extract_plugin(item)
        if parsed is None:
            continue
        pid = parsed["id"]
        if pid in ALL_PLUGIN_IDS:
            continue

        list_keywords = matches_pqc_keyword(
            parsed["name"], parsed["synopsis"], parsed["description"]
        )
        if not list_keywords:
            continue

        candidate = {
            "id": pid,
            "name": parsed["name"],
            "family": parsed["family"],
            "synopsis": parsed["synopsis"],
            "publication_date": parsed["publication_date"],
            "modification_date": parsed["modification_date"],
            "matched_keywords": list_keywords,
        }

        # Enrich only matching, unconfigured plugins. A detail lookup failure
        # must not drop the candidate.
        try:
            details = tio.plugins.plugin_details(pid)
        except Exception:
            details = None

        if details is not None:
            detail = _extract_plugin(details)
            if detail is not None:
                if detail["name"]:
                    candidate["name"] = detail["name"]
                if detail["family"]:
                    candidate["family"] = detail["family"]
                if detail["synopsis"]:
                    candidate["synopsis"] = detail["synopsis"]
                if detail["publication_date"] is not None:
                    candidate["publication_date"] = detail["publication_date"]
                if detail["modification_date"] is not None:
                    candidate["modification_date"] = detail["modification_date"]
                enrich_keywords = matches_pqc_keyword(
                    detail["name"], detail["synopsis"], detail["description"]
                )
                candidate["matched_keywords"] = _merge_keywords(
                    list_keywords, enrich_keywords
                )

        candidates_by_id[pid] = candidate

    candidates = sorted(
        candidates_by_id.values(),
        key=lambda c: (str(c.get("modification_date") or ""), c["id"]),
        reverse=True,
    )

    truncated = False
    if max_pages is not None:
        total = getattr(iterator, "total", None)
        pages_requested = getattr(iterator, "_pages_requested", None)
        if (
            isinstance(total, int)
            and total > 0
            and scanned < total
            and isinstance(pages_requested, int)
            and pages_requested >= max_pages
        ):
            truncated = True

    return {
        "since": since.isoformat(),
        "scanned": scanned,
        "candidates": candidates,
        "truncated": truncated,
    }
