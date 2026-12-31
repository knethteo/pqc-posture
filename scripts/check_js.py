#!/usr/bin/env python3
"""Syntax-check the dashboard's JavaScript with Node.

Checks:
  * static/app.js via ``node --check``
  * every inline ``<script>...</script>`` block in the HTML pages

Run from anywhere:

    python scripts/check_js.py

Requires Node.js on PATH. Exits 0 only when every script parses.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
STATIC_DIR = REPO_ROOT / "static"

SCRIPT_FILES = ["app.js"]
HTML_FILES = ["index.html", "asset.html", "settings.html", "scan-guide.html"]

# Inline scripts only: skip tags that load an external file via src="...".
INLINE_SCRIPT_RE = re.compile(
    r"<script(?![^>]*\bsrc\s*=)[^>]*>(.*?)</script\s*>",
    re.IGNORECASE | re.DOTALL,
)


def _check_node_source(source: str, label: str) -> bool:
    """Run ``node --check`` on ``source``; return True on success."""
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".js", delete=False, encoding="utf-8"
        ) as tmp:
            tmp.write(source)
            tmp_path = tmp.name
        proc = subprocess.run(
            ["node", "--check", tmp_path],
            capture_output=True,
            text=True,
        )
    except OSError as exc:
        print(f"FAIL {label}: could not run node: {exc}")
        return False
    finally:
        if tmp_path is not None:
            try:
                Path(tmp_path).unlink(missing_ok=True)
            except OSError:
                pass

    if proc.returncode == 0:
        print(f"OK   {label}")
        return True

    detail = (proc.stderr or proc.stdout or "").strip()
    print(f"FAIL {label}:\n{detail}")
    return False


def main() -> int:
    if shutil.which("node") is None:
        print(
            "ERROR: `node` was not found on PATH. Install Node.js to run the "
            "JavaScript syntax checks.",
            file=sys.stderr,
        )
        return 2

    failures = 0

    for name in SCRIPT_FILES:
        path = STATIC_DIR / name
        if not path.is_file():
            print(f"FAIL {name}: file not found")
            failures += 1
            continue
        if not _check_node_source(path.read_text(encoding="utf-8"), name):
            failures += 1

    for name in HTML_FILES:
        path = STATIC_DIR / name
        if not path.is_file():
            print(f"FAIL {name}: file not found")
            failures += 1
            continue
        html = path.read_text(encoding="utf-8")
        blocks = INLINE_SCRIPT_RE.findall(html)
        if not blocks:
            print(f"OK   {name} (no inline scripts)")
            continue
        for idx, block in enumerate(blocks, start=1):
            label = f"{name} inline script #{idx}"
            if not _check_node_source(block, label):
                failures += 1

    if failures:
        print(f"\n{failures} JavaScript syntax check(s) failed.")
        return 1

    print("\nAll JavaScript syntax checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
