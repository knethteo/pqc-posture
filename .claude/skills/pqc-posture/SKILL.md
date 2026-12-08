---
name: pqc-posture
description: "Check post-quantum cryptography (PQC) readiness across a Tenable VM asset fleet. Starts the PQC Posture dashboard if it isn't running, then summarises the fleet in chat: how many assets offer post-quantum key exchange on every service, on some, or on none, plus the worst hosts. Use when the user asks about PQC posture, quantum-safe status, ML-KEM rollout, or which assets are exposed to harvest-now-decrypt-later."
---

# PQC Posture skill

Summarise PQC posture from Tenable Vulnerability Management using this repo's dashboard API.

## Step 1 — Ensure the server is running

Run commands from the repository root (the directory containing `main.py`).

```bash
curl -s -o /dev/null -w "%{http_code}" http://localhost:8000/api/status
```

If the result is not `200`, start the server in the background and poll `/api/status` for up to 10 seconds:

```bash
test -d .venv || (python3 -m venv .venv && .venv/bin/pip install -q -r requirements.txt)
.venv/bin/uvicorn main:app --port 8000 > /tmp/pqc-posture.log 2>&1 &
```

If `/api/status` returns `{"configured": false}`, stop. Tell the user to set `TIO_ACCESS_KEY` / `TIO_SECRET_KEY`
in `.env`, or to enter keys at http://localhost:8000/settings. Never read, print or echo key values.

## Step 2 — Fetch the fleet

```bash
curl -s --max-time 900 http://localhost:8000/api/pqc-assets
```

The first call runs a Tenable vulnerability export and can take several minutes on large estates. Later calls use a
10-minute cache. The response is a JSON object:

- `summary`: counts keyed by verdict (`not_safe`, `partial`, `pq_kex`, `unscanned`, `no_data`), plus `total`,
  `services_total` and `services_pq`.
- `assets`: a list. Each asset has `uuid`, `name`, `ipv4`, `os`, `verdict` (label), `verdict_key`,
  `services_pq`, `services_total`, `weakness_findings` and `last_seen`.
- `fetched_at`: a Unix timestamp.

An HTTP 502 means Tenable rejected or failed the request. Show the `detail` message.

## Step 3 — Summarise in chat

```
PQC posture — <date of fetched_at>
────────────────────────────────────────
Assets:                     <total>
Not quantum-safe:           <not_safe>   no service offers PQ key exchange
Partial:                    <partial>    some services offer PQ
PQ key exchange:            <pq_kex>     every scanned service offers PQ
Review (not PQC-scanned):   <unscanned>  classical weaknesses, no PQC plugin data
No PQC data:                <no_data>
Services offering PQ:       <services_pq> of <services_total> (<pct>%)

Worst hosts (not_safe first, then partial; most weaknesses first):
  • <name> (<ipv4>) — <verdict>, <services_pq>/<services_total> PQ services, <weakness_findings> weaknesses
  …up to 5

Dashboard: http://localhost:8000
```

Add one line of caveat: "PQ key exchange" covers harvest-now-decrypt-later only. Certificates and signatures remain
classical.

If `total` is 0, say that no PQC-relevant findings exist in the lookback window. Plugins 277650/277653/298387 may not
have run yet, or the scan policy may exclude them.

## Args

`--asset <uuid>`: skip the fleet and run `curl -s http://localhost:8000/api/asset/<uuid>`. Report:

- `verdict`;
- each entry in `services`: `display`, `status`, the names in `pq_algorithms` and whether `classical_fallback` is set;
- the `notes`;
- the `title` of each item in `recommendations`;
- the link `http://localhost:8000/asset?uuid=<uuid>`.

## Notes

- To open the dashboard: `open http://localhost:8000` (macOS) or `xdg-open` (Linux).
- To stop the server: `kill $(lsof -ti:8000)`.
- To force fresh data: `curl -s -X POST -H 'Content-Type: application/json' -d '{}' http://localhost:8000/api/refresh`.
