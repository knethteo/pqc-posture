---
name: pqc-posture
description: "Check Post-Quantum Cryptography readiness across your Tenable VM asset fleet. Starts the PQC Posture dashboard if it isn't running, then surfaces a live fleet summary — total assets, how many are quantum-safe vs not-safe vs under review — and opens the browser to the full dashboard. Use when the user asks about PQC posture, quantum-safe status, or wants to see which assets are vulnerable to harvest-now-decrypt-later attacks."
---

# PQC Posture skill

Surface a live Post-Quantum Cryptography (PQC) posture summary from Tenable Vulnerability Management and open the dashboard.

## What this skill does

1. Ensures the PQC Posture server is running (starts it if not)
2. Calls `/api/pqc-assets` to fetch the current fleet state
3. Prints a concise posture summary in chat
4. Opens the browser to the fleet dashboard

## Step 1 — Ensure the server is running

Check whether the server is already listening on port 8000:

```bash
curl -s -o /dev/null -w "%{http_code}" http://localhost:8000/api/status
```

If the response is `200`, the server is up — skip to Step 2.

If not (connection refused or non-200), start it. This skill lives at `<project-root>/.claude/skills/pqc-posture/SKILL.md`, so resolve the project root by walking up from this file (or use the current working directory if it contains `main.py`). Do not assume a fixed install path. Verify `main.py` exists before starting:

```bash
ROOT=<project-root>   # resolve as described above
test -f "$ROOT/main.py"
cd "$ROOT"
if [ -f .venv/bin/activate ]; then source .venv/bin/activate; fi
uvicorn main:app --port 8000 &
```

Wait up to a few seconds for the server to become ready by polling `/api/status` until it returns `200`.

Then check the `configured` field in the `/api/status` JSON. If it is `false`, tell the user to open http://localhost:8000/settings to add Tenable API keys, or set `TIO_ACCESS_KEY` / `TIO_SECRET_KEY` in `.env`. Never print key values.

## Step 2 — Fetch the fleet data

```bash
curl -s http://localhost:8000/api/pqc-assets
```

The response is a JSON object:

```
{
  "assets":  [ ... ],
  "total":   <int>,
  "summary": {
    "total_at_risk": <int>, "quantum_safe": <int>, "review": <int>, "no_data": <int>,
    "estate_total": <int|null>, "coverage_pct": <float|null>, "assets_without_findings": <int|null>
  },
  "partial": <bool>,
  "errors":  [ ... ],          // entries look like {stage, category, asset, message, count}
  "coverage_error": <str|null> // estate coverage lookup failure; does not imply partial results
}
```

- `total` is the number of assets returned by the configured crypto plugin queries (not necessarily the whole licensed estate). With the optional `?search=` / `?sort=` query params, `assets` and `total` reflect the filtered list while `summary` covers the full cached list — the skill should call the endpoint without filters.
- `errors` stages are `export` (fleet export API) and `fleet` (top-level configuration/auth failure). Samples are capped at 20 per stage; `count` is the true total for that stage.
- `summary.estate_total` is the total asset count known to Tenable; `coverage_pct` is the share of the estate with findings from the configured crypto plugins (**not** guaranteed PQC scan coverage); `assets_without_findings` is the estate count without configured crypto-plugin findings. These may be `null` if the best-effort estate lookup failed.
- Each asset object has:
  - `uuid`, `name` (primary fqdn/hostname/ip fallback), `ipv4` (string or null), `os` (string or null), `last_seen` (ISO timestamp or null)
  - `pqc_findings` — integer; number of distinct configured PQC plugin IDs that fired for this asset (UI header: "# PQC plugin hits")
  - `plugin_ids` — list of configured plugin IDs that have findings on this asset (e.g. `[277650, 277652]`)
  - `verdict` — one of `"Not Quantum-Safe"`, `"Quantum-Safe"`, `"Review"`, `"No PQC data"`
  - `verdict_color` — `red` / `green` / `amber` / `grey`

**Check for partial/incomplete results before presenting counts.** If the response has `"partial": true` or a non-empty `"errors"` list, tell the user the results are partial/incomplete and summarise the errors (stage, category, asset, message) instead of presenting the counts as complete. Treat `partial`, `errors`, `coverage_error`, and the new summary fields as optional so older responses without them still work. A `coverage_error` alone does not make the results partial — mention it separately as "estate coverage unavailable".

## Step 3 — Summarise in chat

Use `total` and `summary` from the response. Rank top at-risk hosts from `assets` where `verdict_color == "red"`, sorted by `pqc_findings` descending. Example format:

```
PQC Posture — <date>
────────────────────────────────
Assets with PQC data:  <total>
Not Quantum-Safe:      <summary.total_at_risk>  (need immediate attention)
Review:                <summary.review>  (partial or unknown coverage)
Quantum-Safe:          <summary.quantum_safe>
No PQC data:           <summary.no_data>
Estate coverage:       <summary.coverage_pct>% of <summary.estate_total> assets

Top at-risk hosts:
  • <name> (<ipv4>) — <pqc_findings> plugin hits
  • ...

Dashboard: http://localhost:8000
```

Only include the Estate coverage line when `coverage_pct` and `estate_total` are present and non-null, with a note that it is share of the estate with configured crypto-plugin findings, not guaranteed PQC scan coverage. If `coverage_error` is set, say estate coverage is unavailable instead.

If zero assets are returned, first confirm `partial`/`errors` are not set (an API failure can look like "No PQC data"). If the response is not partial, note that PQC plugins (277650, 277653, 298387 and related) may not have run yet on this tenant or no crypto-related findings exist. This is expected for new setups.

## Step 4 — Open the browser

```bash
open http://localhost:8000        # macOS
# or: xdg-open http://localhost:8000   (Linux)
# or: start http://localhost:8000      (Windows)
```

Tell the user the dashboard is open and point them to the asset detail page for any high-priority hosts: `http://localhost:8000/asset?uuid=<uuid>`. Settings are at http://localhost:8000/settings.

## Args

The skill accepts an optional `--asset <uuid>` argument. When provided, skip the fleet summary and go straight to fetching and summarising that single asset:

```bash
curl -s http://localhost:8000/api/asset/<uuid>
```

The response contains: `uuid`, `name`, `ipv4`, `os`, `last_seen`, `fqdns`, `hostnames`, `verdict`, `verdict_color`, `plugin_ids_present`, `plugins` (map keyed by plugin id string, each with `id`, `name`, `category`, `present`, `severity`, `count`), and Shor's Harvest-Now-Decrypt-Later output from plugin 298387: `shors_services` (list of parsed entries with `service`, `port`, `tls_version`, `display`, and `ciphers`), `shors_raw_output`, `shors_truncated`, `shors_tenable_url`.

It also includes the plugin 277652 ("Target Cipher Inventory") algorithm inventory:

- `cipher_inventory` — list of normalized rows, each with `protocol` (`TLS`/`SSH`/`unknown`), `port`, `protocol_version`, `algorithm_role`, `algorithm`, `source_field`, `quantum_classification`, `notes`. Classifications are `pqc`, `pqc-hybrid`, `classical-asymmetric`, `symmetric`, `hash`, `weak`, `unknown`. TLS ciphersuites are decomposed into key-exchange/authentication/cipher/hash rows plus curve-group key-exchange rows; SSH algorithms into host-key/key-exchange/cipher/mac rows.
- `cipher_inventory_error` — string or `null`; explains why the inventory is empty (missing output, unparseable JSON, fetch failure, or binary/attachment-only output).
- `cipher_inventory_truncated` — bool; note when true that the inventory may be incomplete.

When summarising inventory, report TLS vs SSH row counts, counts per `quantum_classification` (highlighting `classical-asymmetric`/`weak` and any `pqc`/`pqc-hybrid`), and the distinct `algorithm_role` values present (e.g. key exchange, cipher, host-key). If `cipher_inventory_error` is set, say the inventory is unavailable and quote the reason; if `cipher_inventory_truncated` is true, note that it is truncated. Do not treat an empty inventory as proof of no findings without checking the error.

It also includes `unregistered_pqc_plugins`: a list of `{id, name, severity, count, matched_keywords}` for PQC-keyword-matching plugin IDs found on the asset that are not in the configured registry (`pqc_plugins.json`). When this list is non-empty, warn the user about these unregistered PQC-related plugins and suggest reviewing them for addition to `pqc_plugins.json` (the `role` and category in that file decide verdict impact). `GET /api/plugins` returns the active registry and `GET /api/plugins/discover?days=30` lists recently updated plugins matching the discovery keywords.

Present the asset's verdict, the PQC plugins that are present (with name/severity/count), any vulnerable TLS services and their ciphers from `shors_services`, note if `shors_truncated` is true, summarize any `unregistered_pqc_plugins` warnings, summarize the 277652 `cipher_inventory` as above, and include a link to its detail page: `http://localhost:8000/asset?uuid=<uuid>`.

## Notes

- Server runs in the background. If the user wants to stop it: `kill $(lsof -ti:8000)`.
- CSV downloads are available for spreadsheets: `GET /api/pqc-assets.csv` (fleet table, optional `search`/`sort`), `GET /api/inventory.csv` (plugin 277652 inventory for all assets with 277652 findings, optional `search`/`sort`), and `GET /api/asset/<uuid>/inventory.csv` (one asset's 277652 inventory). CSV cells are formula-injection-safe (leading `=`, `+`, `-`, `@`, tab, or CR is prefixed with `'`). Response headers indicate completeness/errors: `X-Partial`, `X-Error-Count` on fleet/bulk exports; `X-Inventory-Assets` on bulk inventory; `X-Inventory-Error`, `X-Inventory-Rows` on per-asset inventory. Mention these when the user wants a file or asks for inventory export.
- Fleet aggregation uses the Tenable Export API (`tio.exports.vulns` for configured plugin IDs, `state=["OPEN", "REOPENED"]`, all severities, no 5,000-asset Workbench cap); per-asset detail and plugin outputs use the Workbench API (`asset_vulns`, `asset_vuln_output`). The 277652 inventory is parsed from its plugin output by `pqc_parsers.py`; the parser handles Tenable's documented field style and the real `{"proto", "ports", "ciphers": [{"name", "type"}]}` shape verified against a real k8s-lab finding on 2026-12-31 (the observed lab output was SSH). The 298387 parser handles both TLS and SSH output headers.
- Plugin configuration lives in repo-root `pqc_plugins.json` and is loaded by `plugins_registry.py`; new plugin IDs can be added without code changes.
- Cache TTL is 10 minutes for fleet/detail responses; estate coverage uses a longer cache (~1 hour). Partial/errored fleet results are not cached. To force a refresh, restart the server.
- Keys are read from `.env`, `.tio_keys`, or the `/settings` page (all gitignored). Never expose them in chat output.
