"""Regression test suite for the PQC Posture dashboard.

Run from the repository root with the project venv:

    .venv/bin/python -m unittest discover -s tests -v
"""

import os
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

# main.py mounts StaticFiles(directory="static") at import time and reads
# relative paths for its FileResponse routes; always run from the repo root.
os.chdir(REPO_ROOT)
