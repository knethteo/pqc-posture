# PQC Posture

Post-quantum cryptography (PQC) readiness dashboard for Tenable Vulnerability Management (Tenable.io).

It reads Nessus findings from one Tenable vulnerability export. It classifies every scanned service by whether it
offers a post-quantum key exchange, and gives each asset a verdict:

- a fleet view, filterable by verdict;
- an asset view with per-service detail and remediation steps for that asset's findings;
- the migration deadlines that apply.

> Personal project, not affiliated with or endorsed by Tenable. Validate the output before acting on it.

## Screenshots

Both screenshots use synthetic demo data (`scripts/demo_server.py`).

**Fleet view.** Verdict tiles (click to filter), the share of services that offer PQ, the asset table, migration
deadlines and the current state of play.

![Fleet view](docs/screenshots/fleet.png)

**Asset detail.** Per-service status and the PQ algorithms each service offers (hybrid ML-KEM, pure ML-KEM, sntrup761
or obsolete Kyber drafts), its Shor-vulnerable key exchange, every crypto plugin that fired, and remediation steps.

![Asset detail](docs/screenshots/asset.png)

## Quick start

Requirements: Python 3.11+ (pyTenable 26.x needs it).

```bash
git clone https://github.com/knethteo/pqc-posture.git
cd pqc-posture
python3 -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env                                 # then add TIO_ACCESS_KEY / TIO_SECRET_KEY
uvicorn main:app --port 8000
```

Open http://localhost:8000. Without keys, the app sends you to the settings page, where you can enter them.

**No Tenable account?** Run `python scripts/demo_server.py` and open http://localhost:8000 to see the dashboard on
synthetic data.

### Docker

```bash
docker build -t pqc-posture .
docker run --rm -p 127.0.0.1:8000:8000 --env-file .env -v pqc-posture-data:/data pqc-posture
```

The image runs as a non-root user. `.dockerignore` keeps `.env` and `.tio_keys` out of the image. Keys saved from the
settings page go to the `/data` volume.

## Use as a Claude Code skill

The repo ships `.claude/skills/pqc-posture/SKILL.md`. In Claude Code, run `/pqc-posture` from the repo directory for
a posture summary in chat, or `/pqc-posture --asset <uuid>` for one host.

## How verdicts work

All six core PQC plugins are Info severity and report **per port**. TLS and SSH are covered. Names were checked on
tenable.com/plugins on 2026-12-08.

| Plugin | Name | Used for |
|---|---|---|
| 277653 | Remote Services Using Post-Quantum Ciphers | The service offers a PQ key exchange. The output lists the algorithms. |
| 277650 | Remote Services Not Using Post-Quantum Ciphers | The service offers no PQ key exchange. |
| 298387 | Shor's Harvest Now Decrypt Later | The service offers Shor-breakable key establishment (RSA, DH, ECDH). |
| 277651 / 277652 / 277654 | PQ X509 Signature Algorithms / Target Cipher Inventory / TLS Supported Groups | Inventory only. 277652 is off by default; turn it on with the Cryptographic Inventory scan template. |

**Per service.** A port with 277653 is a **PQ** service. A port with 277650, or with 298387 and no 277653, is
**classical**.

A port with both 277653 and 298387 is still **PQ**. It offers ML-KEM to clients that support it and keeps classical
groups as a fallback for older clients. Nearly every hybrid deployment looks like this. The asset page labels such
ports "+ classical fallback".

Some services offer only pre-standard Kyber draft groups (e.g. `X25519Kyber768Draft00`). Clients have dropped those,
so the tool counts these services as classical.

**Per asset.**

| Verdict | Condition |
|---|---|
| **Not Quantum-Safe** (red) | Every service with PQC data is classical. |
| **Partial** (amber) | Some services are PQ, others classical. |
| **PQ Key Exchange** (green) | Every service with PQC data offers a PQ key exchange. |
| **Review** (blue) | No PQC plugin has reported, but classical weaknesses were found: weak DH, export ciphers, RC4/3DES, legacy TLS, weak SSH algorithms, Terrapin, weak certificate keys or hashes, weak Kerberos. Scan it with the PQC plugins. |
| **No PQC data** (grey) | Only inventory plugins fired (cipher lists, TLS versions, certificate info). |

"PQ Key Exchange" means protection against harvest-now-decrypt-later. It does **not** cover authentication:
certificates and signatures stay classical on almost every endpoint. The public WebPKI is expected to move to
Merkle Tree Certificates, not ML-DSA X.509 (Chrome's quantum-resistant root program v1.0, 2026-12-04). So the
dashboard does not score missing PQ certificates as a defect.

Tenable does not document the format of 277653's output. The tool matches known algorithm names: X25519MLKEM768,
SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM512/768/1024, mlkem768x25519-sha256, sntrup761x25519-sha512 and the Kyber
drafts. If none match, the asset page says so and shows the raw output.

The full plugin catalogue, with roles and categories, is `PLUGINS` in `posture.py`.

## Data collection

- One `tio.exports.vulns` job, filtered to the catalogue's plugin IDs, all severities, state OPEN/REOPENED, last found
  within `PQC_LOOKBACK_DAYS` (default 30). Output and ports are included.
- The result is held in memory for `PQC_CACHE_TTL` seconds (default 600). Only one export runs at a time. **Refresh
  from Tenable** clears the cache.
- If Tenable fails (bad keys, 429, timeout), the error is shown. An empty or partial fleet is never cached.

Earlier versions made two Workbench API calls per asset. pyTenable has deprecated its Workbench module, and the
endpoints cap results at 5,000 assets. The export avoids both.

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `TIO_ACCESS_KEY`, `TIO_SECRET_KEY` | none | API keys. When set, they take precedence and the settings page is read-only. |
| `TIO_KEYS_FILE` | `.tio_keys` | Where keys entered on the settings page are stored (mode 0600). |
| `ALLOWED_HOSTS` | `localhost,127.0.0.1` | Host names the app answers to. Add yours when serving it under a name. |
| `PQC_LOOKBACK_DAYS` | `30` | Findings last found within this window. |
| `PQC_CACHE_TTL` | `600` | Seconds an export is reused. |
| `PQC_EXPORT_TIMEOUT` | `900` | Seconds an export may wait in Tenable's queue. |
| `TENABLE_ASSET_URL` | legacy workbench URL | Template for "Open in Tenable", with `{uuid}`. Tenable is retiring the legacy workbench UI, so paste your tenant's Explore URL format here. |

## Security notes

- The dashboard has **no login** and shows your asset inventory. Keep it on localhost: `uvicorn` binds 127.0.0.1 by
  default, and the Docker example publishes on 127.0.0.1. If you expose it, put it behind an authenticating reverse
  proxy and set `ALLOWED_HOSTS`.
- Host-header checking blocks DNS-rebinding reads from web pages in your browser. `POST /api/auth` and
  `POST /api/refresh` require `application/json`, which blocks simple cross-site form posts.
- API keys are never returned to the browser. The status page shows only the last four characters. A Tenable user
  that can run vulnerability exports is enough.

## Endpoints

| Method | Path | Description |
|---|---|---|
| GET | `/` · `/asset?uuid=` · `/settings` | Pages |
| GET | `/api/pqc-assets?search=&verdict=&sort=` | Fleet JSON: `assets`, `total`, `summary`, `fetched_at` |
| GET | `/api/pqc-assets/stream` | Server-sent events: export progress, then one event per asset, then `done` with the summary |
| GET | `/api/asset/{uuid}` | Asset detail: services, notes, recommendations, plugins, raw output |
| GET | `/api/context` | Deadlines and ecosystem facts shown on the fleet page |
| GET | `/api/status` · `/api/server-status` | Configuration and tenant status |
| POST | `/api/auth` | Save API keys (JSON) |
| POST | `/api/refresh` | Clear the cached export (JSON) |

Each asset carries `verdict_key` (`not_safe`, `partial`, `pq_kex`, `unscanned`, `no_data`), plus `verdict`,
`verdict_color`, `services_pq`, `services_total` and `weakness_findings`. The summary keeps the old keys
`total_at_risk`, `quantum_safe` and `review` for older clients.

## PQC context (as of 2026-12-08)

The fleet page shows these deadlines with links. Check the linked source before relying on a date.

- **Standards.**
  - FIPS 203 (ML-KEM), 204 (ML-DSA) and 205 (SLH-DSA) have been final since August 2024.
  - [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) was finalised on 2026-10-27. Quantum-vulnerable
    public-key algorithms are deprecated after 2030 and disallowed after 2035.
  - FIPS 206 (FN-DSA) and the HQC draft are not published yet.
- **Protocols.**
  - [RFC 10024](https://datatracker.ietf.org/doc/rfc10024/) (August 2026) standardises X25519MLKEM768 (0x11EC),
    SecP256r1MLKEM768 and SecP384r1MLKEM1024 for TLS 1.3.
  - RFC 10042 covers `mlkem768x25519-sha256` for SSH.
- **Defaults.**
  - OpenSSL 3.5+ and OpenSSH 10.0+ use hybrid ML-KEM by default. OpenSSH 10.1+ warns on non-PQ key exchange.
  - So do Go 1.24+, Chrome 131+, Firefox 132+ and Apple OS 26.
  - Cloudflare reports [73% of human connections](https://blog.cloudflare.com/project-quantum-leap/) using PQ key
    agreement (2026-12-03).
- **US.**
  - [EO 14412](https://www.govinfo.gov/content/pkg/FR-2026-06-25/pdf/2026-12909.pdf) requires PQC key establishment
    on high-value and high-impact federal systems by 2030-12-31, and PQC signatures by 2031-12-31.
  - Agencies must support TLS 1.3 by 2030-01-02.
  - CNSA 2.0 applies to new National Security System acquisitions from 2027-01-01.
- **EU and UK.**
  - EU: national plans by end of 2026, high-risk systems by 2030, the rest by 2035.
  - UK NCSC: 2028, 2031 and 2035.
- **Threat.**
  - Gidney (2025) estimates RSA-2048 needs under 1M noisy qubits.
  - In December 2026, NSA, CISA and ONCD issued a joint statement on newly disclosed cryptanalytic results. It says
    these "do not present an immediate and widespread threat".

## Tests

```bash
pip install -r requirements-dev.txt
pytest
```

The tests cover verdict logic, the output parsers, the export-to-finding mapping, caching and error handling, and
the security behaviour (host check, content type, env-key precedence, key file permissions). They use synthetic
export records, so no Tenable access is needed.
