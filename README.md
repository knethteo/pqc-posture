# PQC Posture

Post-Quantum Cryptography readiness dashboard for Tenable Vulnerability Management (Tenable.io).

## Screenshots

**Fleet view** — summary tiles (Not Quantum-Safe / Quantum-Safe / Review / Total Assets) with a searchable asset table showing each host's verdict, PQC plugin hit count, and last-seen date.

![Fleet view](docs/screenshots/SCR-20260622-seag-2.png)

**Asset detail** — per-host breakdown showing quantum-resistance status, current encryption method, technical details (OS, IPv6, FQDNs, TLS versions, weak services), and a table of ciphers vulnerable to Shor's algorithm detected by plugin 298387.

![Asset detail](docs/screenshots/SCR-20260622-seuf.png)

## Use as a Claude Code skill

If you use [Claude Code](https://claude.ai/code), you can invoke PQC Posture directly from the chat with `/pqc-posture` — no browser required. Claude will start the server, fetch your fleet, and print a live posture summary (not-safe / safe / review counts and top at-risk hosts) in the conversation.

### Setup

1. Clone this repo — the skill file is already in `.claude/skills/pqc-posture/SKILL.md` and will be picked up automatically by Claude Code.

2. Configure your API keys (see [Step 4](#step-4--configure-your-api-keys) below).

3. In Claude Code, type:

```
/pqc-posture
```

To drill into a specific asset by UUID:

```
/pqc-posture --asset <uuid>
```

---

## Quick start

### Prerequisites

- [Python 3.11+](https://www.python.org/downloads/)
- [Git](https://git-scm.com/downloads) — or just download the ZIP from GitHub

### Step 1 — Get the code

**Option A: Git clone**
```bash
git clone https://github.com/knethteo/pqc-posture.git
cd pqc-posture
```

**Option B: Download ZIP**  
Click **Code → Download ZIP** on GitHub, unzip it, then open a terminal inside the `pqc-posture` folder.

### Step 2 — Create a virtual environment

**Mac / Linux**
```bash
python3 -m venv .venv
source .venv/bin/activate
```

**Windows — Command Prompt**
```bat
python -m venv .venv
.venv\Scripts\activate
```

**Windows — PowerShell**
```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

### Step 3 — Install dependencies

```bash
pip install -r requirements.txt
```

### Step 4 — Configure your API keys

**Mac / Linux**
```bash
cp .env.example .env
```

**Windows**
```bat
copy .env.example .env
```

Open the `.env` file in any text editor and replace the placeholder values with your Tenable API keys:
```
TIO_ACCESS_KEY=your_tenable_access_key_here
TIO_SECRET_KEY=your_tenable_secret_key_here
```

> Don't have keys yet? Skip this step — the app will redirect you to the in-app setup page at http://localhost:8000/setup where you can enter them.

### Step 5 — Run the app

```bash
uvicorn main:app --reload --port 8000
```

Open http://localhost:8000

## Docker (alternative to Quick Start)

If you have [Docker](https://www.docker.com/get-started/) installed, you can skip the Python/venv setup entirely and run the app in a container instead.

The image does not contain any API keys. `.env`, `.env.*` and `.tio_keys` are excluded via `.dockerignore`, and the Dockerfile copies only `main.py`, `plugins_registry.py`, `pqc_plugins.json`, `pqc_parsers.py` and `static/` — the build context is never copied wholesale. Keys are supplied at runtime, either with `--env-file .env` (see Step 4) or by entering them in the in-app Settings page after the container starts.

Build the image (no `.env` file is required at build time):

```bash
docker build -t pqc-posture .
```

Run with keys from a local `.env` file:

```bash
docker run -p 8000:8000 --env-file .env pqc-posture
```

Or, to enter the keys in the Settings page at http://localhost:8000/settings instead, run without an env file:

```bash
docker run -p 8000:8000 pqc-posture
```

Keys entered through the Settings page are per-container: they are written to `.tio_keys` (mode `0600`) inside the container filesystem and last only for that container's lifetime. They are lost if the container is removed/recreated. To persist keys across container replacement, either supply them with `--env-file`/env vars, or set `TIO_KEYS_FILE` to a path on a mounted volume, for example:

```bash
docker run -p 8000:8000 -v pqc-keys:/data -e TIO_KEYS_FILE=/data/.tio_keys pqc-posture
```

The mounted path must be writable by the container's non-root user (UID 10001).

The container runs as a non-root user and exposes a health check at `http://localhost:8000/api/status`.

## API keys

Keys are read from environment variables `TIO_ACCESS_KEY` / `TIO_SECRET_KEY` (via `.env` or Docker `--env-file`).  
You can also enter them via the in-app setup page — they are written to `.tio_keys` (gitignored, mode `0600`) and never sent to the browser. Set `TIO_KEYS_FILE` to override the stored-key path (useful for container volumes).

## Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | `/` | Fleet overview (Page 1) |
| GET | `/asset?uuid=<uuid>` | Asset detail (Page 2) |
| GET | `/setup` | API key setup |
| GET | `/scan-guide` | How to expand PQC coverage with a Cryptographic Inventory scan |
| GET | `/api/pqc-assets` | JSON: fleet PQC summary and assets |
| GET | `/api/pqc-assets.csv` | CSV download of the fleet table (optional `search`/`sort`) |
| GET | `/api/pqc-assets/stream` | SSE stream of fleet assets plus final `done` event |
| GET | `/api/asset/{uuid}` | JSON: full PQC detail for one asset |
| GET | `/api/asset/{uuid}/inventory.csv` | CSV download of plugin 277652 algorithm inventory for one asset |
| GET | `/api/inventory.csv` | CSV download of plugin 277652 algorithm inventory across the fleet |
| GET | `/api/plugins` | JSON: configured plugin registry (categories, plugins, keywords) |
| GET | `/api/plugins/discover?days=30` | JSON: recently updated plugins matching PQC keywords |
| GET | `/api/status` | JSON: whether keys are configured |
| POST | `/api/auth` | Set API keys at runtime |

## PQC plugin set

The plugin registry is externalized from the code:

- `pqc_plugins.json` (repo root) defines `categories` (`label`, `core`, `weakness` flags), `plugins` (`id`, `name`, `category`, `role`), and `discovery_keywords`.
- `plugins_registry.py` loads the JSON and exposes the derived sets used by the app.

Plugin roles drive verdicts: `not_safe` for plugins 277650 and 298387, `safe` for 277653, and `context` for all other configured plugins. To add or remove plugin IDs, edit `pqc_plugins.json` — no code changes are required. `GET /api/plugins` returns the active registry.

To find newly released Tenable plugins that might be PQC-relevant, call the discovery endpoint (default `days=30`, range 1–365):

```bash
curl http://localhost:8000/api/plugins/discover?days=30
```

It scans recently updated Tenable plugins (`tio.plugins.list(last_updated=...)`), matches `discovery_keywords` against plugin name, synopsis, and description, excludes already-configured IDs, and returns enriched candidates (`id`, `name`, `family`, `synopsis`, `publication_date`, `modification_date`, `matched_keywords`). Plugin discovery may require plugin-list API scope; on failure it returns HTTP 502 with a `detail` message.

## Algorithm inventory (plugin 277652) and CSV export

`pqc_parsers.py` parses the output of plugin **277652** ("Target Cipher Inventory") into a normalized algorithm inventory. It locates JSON embedded in the plugin output — tolerating prefix/suffix text, multiple JSON documents, and casing/key-name variants. It supports both Tenable's documented field style (`Encaps`, `Port`, `Curve Group`, `Ciphersuite` for TLS; `Proto`, `Port`, `Name` for SSH) and the observed real-world shape from a 2026-12-31 k8s-lab scan: an array of `{"proto": "...", "ports": [{"port": "...", "ciphers": [{"name": "...", "type": "key exchange" | "host auth" | "encryption" | "message auth"}]}]}`. TLS ciphersuites are decomposed into `key_exchange`, `authentication`, `cipher`, and `hash` component rows plus curve-group `key_exchange` rows; SSH algorithms become `host-key`, `key-exchange`, `cipher`, and `mac` rows using the explicit type when present or inferred roles otherwise. The module also hosts the 298387 (Shor's) parser (TLS and SSH output formats) and the parser registry (`PARSERS`, `get_parser`, `parse_inventory`).

Each normalized inventory row has:

`protocol` (`TLS`/`SSH`/`unknown`), `port`, `protocol_version`, `algorithm_role`, `algorithm`, `source_field`, `quantum_classification`, `notes`.

`quantum_classification` is one of `pqc`, `pqc-hybrid`, `classical-asymmetric`, `symmetric`, `hash`, `weak`, or `unknown`.

**Asset detail fields.** `GET /api/asset/{uuid}` adds `cipher_inventory` (list of normalized rows), `cipher_inventory_error` (string or `null`), and `cipher_inventory_truncated` (bool). When 277652 output is missing or unparseable, or fetching it fails, `cipher_inventory` is empty and `cipher_inventory_error` explains why. Fleet rows also include `plugin_ids` — the list of configured plugin IDs that have findings on that asset.

**CSV endpoints.** All CSV exports protect against spreadsheet formula injection: cells beginning with `=`, `+`, `-`, `@`, tab, or CR are prefixed with `'`.

| Endpoint | Content | Response headers | Filename |
|---|---|---|---|
| `GET /api/pqc-assets.csv` | Fleet CSV: `uuid, name, ipv4, os, verdict, verdict_color, pqc_findings, last_seen`. Optional `search`/`sort`. | `X-Partial`, `X-Error-Count` | `pqc-posture-assets.csv` |
| `GET /api/inventory.csv` | Combined 277652 inventory for fleet rows whose `plugin_ids` include 277652 (optional `search`/`sort`; per-asset fetch is concurrent and errors are aggregated). | `X-Partial`, `X-Error-Count`, `X-Inventory-Assets` | Server-provided attachment filename |
| `GET /api/asset/{uuid}/inventory.csv` | One asset's 277652 inventory with asset metadata (`asset_uuid`, `asset_name`, `ipv4`, `os`) plus the inventory columns. | `X-Inventory-Error`, `X-Inventory-Rows` | Sanitized filename |

Inventory CSV columns: `asset_uuid, asset_name, ipv4, os, plugin_id, protocol, port, protocol_version, algorithm_role, algorithm, quantum_classification, source_field, notes`.

> **Schema note:** verified against a real 277652 finding produced by a Cryptographic Inventory scan in the k8s lab (2026-12-31): the JSON is embedded in `plugin_output` (no separate attachment download was needed for the observed SSH record) and uses the real `proto` / `ports` / `ciphers` (`name`, `type`) shape above. The observed lab output covered SSH; a real TLS-shaped 277652 record was not captured on that tenant, though the parser applies the same real-shape handling to TLS and also supports the documented field style. If a deployment exposes only a binary/attachment reference rather than embedded JSON, `cipher_inventory_error` will report that.

## Verdict logic

Each asset is assigned one of four verdicts based solely on which Nessus plugins fired. The two decisive plugins are **277650** (Remote Services *Not* Using Post-Quantum Ciphers) and **277653** (Remote Services *Using* Post-Quantum Ciphers). Plugin **298387** (Shor's Harvest Now Decrypt Later) is treated as an additional not-safe signal equivalent to 277650.

| Verdict | Color | Condition |
|---|---|---|
| **Not Quantum-Safe** | Red | 277650 or 298387 fired **and** 277653 did not. At least one service confirmed using classical cryptography only. |
| **Quantum-Safe** | Green | 277653 fired **and** neither 277650 nor 298387 fired. All scanned services offer post-quantum ciphers. |
| **Review** | Amber | (1) Both a not-safe signal (277650 or 298387) and 277653 fired — partial PQC adoption, some services still classical. OR (2) No core PQC plugins fired, but crypto-adjacent weakness plugins (weak key exchange, legacy TLS, weak certificates) were found — quantum posture unknown until 277650/277653 scan this asset. |
| **No PQC data** | Grey | No core PQC plugins (277650–277654, 298387) and no crypto-adjacent weakness plugins have fired. Asset appeared in scan results for an unrelated reason. Quantum posture completely unknown. |

### Why "Review" covers two different situations

The first Review trigger (partial PQC) means the asset has mixed coverage — some services are already hardened, but others are still reachable with classical crypto. The second (no PQC scan yet) means the PQC-specific plugins simply haven't run against this asset yet. In both cases a definitive verdict requires either 277650 or 277653 to fire without the other.

## Partial results, errors, and coverage

Fleet queries are best-effort across several API stages. `/api/pqc-assets` always includes:

- `partial` — `true` if any fleet query stage failed. Partial/errored fleet results are **not** cached, so a retry can recover.
- `errors` — entries of `{stage, category, asset, message, count}`. Samples are capped at 20 per stage and `count` is the true total for that stage; stages are `export` (fleet export API) and `fleet` (top-level configuration/auth failure).
- `coverage_error` — error string or `null` when the best-effort estate coverage lookup fails. It does **not** mark the fleet result partial.

`summary` also includes `estate_total` (int or null), `coverage_pct` (float or null), and `assets_without_findings` (int or null). `coverage_pct` is the share of the estate with findings from the configured crypto plugins — it is **not** guaranteed PQC scan coverage. Estate totals are fetched separately via `tio.exports.assets()` and cached longer than fleet data.

`/api/pqc-assets/stream` sends each asset as an SSE event and ends with a `done` event containing `summary`, `partial`, `errors`, and `coverage_error`. If keys or configuration are missing, it emits a single `done` event with an `error` field.

## Caching

Fleet and asset-detail responses are cached in memory for 10 minutes; estate coverage is cached longer (~1 hour) and uses stale-while-revalidate: on expiry, the cached total is returned immediately while a background refresh runs (the first fetch is synchronous). Partial/errored fleet results are never cached. Cache is cleared when new API keys are set. Restart the server to force a full refresh.

## Data source

Fleet aggregation uses the Tenable Export API (`tio.exports.vulns` filtered to all configured plugin IDs with `state=["OPEN", "REOPENED"]`), chunked so it is not bound by the Workbench API's 5,000-asset limit. All severities are included. Per-asset detail and plugin outputs still use the Workbench API (`asset_vulns`, `asset_vuln_output`). Estate coverage is best-effort via `tio.exports.assets()`.

`pqc_findings` on each fleet row is the number of **distinct configured plugin hits** for that asset (shown in the UI as "# PQC plugin hits"). No data is fabricated. Truncated plugin outputs are flagged with a link to the Tenable console.

## Development & tests

- `requirements.txt` pins dependencies to the exact tested versions (`fastapi`, `uvicorn[standard]`, `pytenable`, `python-dotenv`, `pydantic`).
- Run the test suite with the project virtualenv (pytest is not required):

  ```bash
  .venv/bin/python -m unittest discover -s tests -v
  ```

- Check JavaScript syntax with `python scripts/check_js.py` (requires Node.js). It runs `node --check` on `static/app.js` and on every inline `<script>` block in `static/index.html`, `static/asset.html`, `static/settings.html`, and `static/scan-guide.html`.
- The GitHub Actions workflow (`.github/workflows/ci.yml`) runs both the unit tests and the JavaScript syntax check on every push and pull request.
