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

If not (connection refused or non-200), start it:

```bash
cd /path/to/pqc-posture          # adjust to the actual project root
source .venv/bin/activate
uvicorn main:app --port 8000 &
```

Wait up to 5 seconds for the server to become ready by polling `/api/status`. Once it returns `200`, proceed.

If the server fails to start, check whether API keys are configured by reading `.tio_keys` or the `.env` file. If keys are missing, tell the user to visit http://localhost:8000/setup or set `TIO_ACCESS_KEY` / `TIO_SECRET_KEY` in `.env`.

## Step 2 — Fetch the fleet data

```bash
curl -s http://localhost:8000/api/pqc-assets
```

The response is a JSON array of asset objects. Each asset has:
- `verdict` — one of `"Not Quantum-Safe"`, `"Quantum-Safe"`, `"Review"`, `"No PQC data"`
- `hostname` — primary hostname
- `ipv4` — list of IPs
- `pqc_count` — number of PQC-related plugin hits
- `last_seen` — ISO timestamp

## Step 3 — Summarise in chat

Tally the verdicts and present a brief posture summary. Example format:

```
PQC Posture — <date>
────────────────────────────────
Total assets scanned:  <N>
Not Quantum-Safe:      <N>  (need immediate attention)
Review:                <N>  (partial or unknown coverage)
Quantum-Safe:          <N>
No PQC data:           <N>

Top at-risk hosts:
  • <hostname> (<IP>) — <pqc_count> findings
  • ...

Dashboard: http://localhost:8000
```

If the fleet is empty (zero assets returned), note that PQC plugins (277650, 277653, 298387) may not have run yet on this tenant. This is expected for new setups.

## Step 4 — Open the browser

```bash
open http://localhost:8000        # macOS
# or: xdg-open http://localhost:8000   (Linux)
# or: start http://localhost:8000      (Windows)
```

Tell the user the dashboard is open and point them to the asset detail page for any high-priority hosts: `http://localhost:8000/asset?uuid=<uuid>`.

## Args

The skill accepts an optional `--asset <uuid>` argument. When provided, skip the fleet summary and go straight to fetching and summarising that single asset:

```bash
curl -s http://localhost:8000/api/asset/<uuid>
```

Present the asset's verdict, encryption methods, plugin hits, and a link to its detail page.

## Notes

- Server runs in the background. If the user wants to stop it: `kill $(lsof -ti:8000)`.
- Cache TTL is 10 minutes. To force a refresh, restart the server.
- Keys are read from `.env` or `.tio_keys` (both gitignored). Never expose them in chat output.
