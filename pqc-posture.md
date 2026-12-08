---
name: "PQC Posture"
author: "knethteo"
github_url: "https://github.com/knethteo/pqc-posture"
description: "Post-quantum cryptography readiness skill and dashboard for Tenable Vulnerability Management. Type /pqc-posture in Claude Code for a per-service PQ key-exchange summary of your fleet."
license: "MIT"
type: "skill"
tier: "unreviewed"
tags: ["pqc", "post-quantum", "ml-kem", "cryptography", "vulnerability-management", "dashboard", "tenable"]
framework: "FastAPI"
integrations: ["Tenable"]
date_added: 2026-06-22
date_updated: 2026-12-08
---

PQC Posture is a Claude Code skill (`/pqc-posture`) and web dashboard for security teams. It shows which services
in a fleet offer post-quantum key exchange, using Tenable Vulnerability Management data.

## What it does

- **Per-service verdicts.**
  - Services are classified from plugins 277650, 277653 and 298387.
  - A hybrid ML-KEM service that still accepts classical groups for old clients is counted as PQ, not as a failure.
  - Assets are rated Not Quantum-Safe, Partial, PQ Key Exchange, Review or No PQC data.
- **Algorithm detail.** Hybrid ML-KEM (X25519MLKEM768, mlkem768x25519-sha256), pure ML-KEM, sntrup761 and obsolete
  Kyber drafts are told apart.
- **Remediation steps per asset.** Each step targets that asset's findings: OpenSSL 3.5+, OpenSSH 10+, TLS 1.3,
  weak DH, legacy TLS, SSH hygiene and certificates.
- **Deadlines.** Migration dates from NIST IR 8547, EO 14412, CNSA 2.0, the EU roadmap, UK NCSC and Chrome are shown
  with source links.
- **`/pqc-posture`** prints the fleet summary in Claude Code. `/pqc-posture --asset <uuid>` covers one host.
- **CSV export, verdict filters and a demo mode** (`scripts/demo_server.py`) for trying it without a Tenable account.

## How it works

1. One Tenable vulnerability export (`tio.exports.vulns`) returns the PQC and crypto-hygiene plugins at every
   severity, with ports and plugin output.
2. The FastAPI backend classifies each service and caches the result for 10 minutes.
3. It runs locally with `uvicorn` or in a non-root Docker container.
