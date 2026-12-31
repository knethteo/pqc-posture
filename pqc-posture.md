---
name: "PQC Posture"
author: "knethteo"
github_url: "https://github.com/knethteo/pqc-posture"
description: "Post-Quantum Cryptography readiness skill and dashboard for Tenable Vulnerability Management — type /pqc-posture in Claude Code for an instant fleet posture summary"
license: "MIT"
type: "skill"
tier: "unreviewed"
tags: ["pqc", "post-quantum", "cryptography", "vulnerability-management", "dashboard", "tenable"]
framework: "FastAPI"
integrations: ["Tenable"]
date_added: 2026-06-22
---

PQC Posture is a Claude Code skill (`/pqc-posture`) and web dashboard that gives security teams visibility into Post-Quantum Cryptography readiness across their asset fleet, powered by Tenable Vulnerability Management data. Type `/pqc-posture` in Claude Code to get an instant posture summary — no browser required.

## What it does

- **`/pqc-posture` slash command** — starts the server, fetches the fleet, and prints a live PQC posture summary (not-safe / safe / review counts and top at-risk hosts) directly in Claude Code
- Fleet-level web dashboard of assets with PQC-related vulnerability findings
- Export-API fleet aggregation — no 5,000-asset Workbench cap, all severities included
- Partial/error reporting and estate coverage so failures are not silently shown as "No PQC data"
- Configurable `pqc_plugins.json` registry plus a plugin-discovery endpoint for newly released PQC-related plugins
- Per-asset detail showing specific PQC plugin hits and unregistered PQC-keyword plugin warnings
- Plugin 277652 "Target Cipher Inventory" parsed into a normalized TLS/SSH algorithm inventory with quantum classifications (`pqc`, `pqc-hybrid`, `classical-asymmetric`, `symmetric`, `hash`, `weak`, `unknown`)
- CSV exports: fleet table (`/api/pqc-assets.csv`), fleet-wide 277652 inventory (`/api/inventory.csv`), and per-asset inventory (`/api/asset/{uuid}/inventory.csv`), with formula-injection-safe cells
- Truncated plugin outputs with direct links to the Tenable console
- Local `.env` configuration and an in-app API key setup page

## How it works

PQC Posture aggregates fleet findings through the Tenable Export API (`exports.vulns`, filtered to the configured PQC plugin IDs with open findings), which avoids the Workbench API's 5,000-asset cap. Per-asset plugin detail and outputs use the Workbench API. `pqc_parsers.py` parses the JSON embedded in plugin 277652 output (tolerating prefix/suffix text and key variants) into normalized rows: TLS ciphersuites decomposed into key-exchange/authentication/cipher/hash components plus curve-group rows, and SSH algorithms split into host-key/key-exchange/cipher/mac roles, each tagged with `protocol`, `port`, `protocol_version`, `algorithm_role`, `algorithm`, `source_field`, `quantum_classification`, and `notes`. Fleet rows carry `plugin_ids` so inventory CSVs can target assets with 277652 findings, and asset detail reports `cipher_inventory`, `cipher_inventory_error`, and `cipher_inventory_truncated` rather than failing silently. The plugin set is defined in `pqc_plugins.json` and loaded by `plugins_registry.py`, so new plugin IDs can be added without code changes; `GET /api/plugins/discover` scans recently updated Tenable plugins against configurable keywords to surface candidates. Responses report `partial`/`errors` and optional estate coverage fields (`estate_total`, `coverage_pct`, `assets_without_findings`, `coverage_error`) so incomplete data is visible rather than silent. Results are cached in memory for 10 minutes (estate coverage longer) and served via a FastAPI backend. The skill starts the server automatically and can also be run standalone with `uvicorn` or packaged as a Docker container.
