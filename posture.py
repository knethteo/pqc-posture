"""PQC posture logic: plugin catalogue, per-service classification and verdicts.

Everything in this module is pure (no network, no Tenable SDK), so it can be
unit tested with synthetic findings. ``tenable_source.py`` turns a Tenable
vulnerability export into the ``Finding`` records consumed here.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Set, Tuple

# ─── Plugin catalogue ────────────────────────────────────────────────────────
# Names and severities are copied from tenable.com/plugins (checked 2026-12-08).
# Role decides how a plugin affects the verdict:
#   core       - the PQC plugins that decide the verdict
#   weakness   - classical crypto weaknesses; they make an asset worth reviewing
#                when no core PQC plugin has run against it
#   inventory  - informational context, never changes the verdict
PLUGINS: Dict[str, Dict[int, str]] = {
    "core_pqc": {
        277650: "Remote Services Not Using Post-Quantum Ciphers",
        277653: "Remote Services Using Post-Quantum Ciphers",
        298387: "Shor's Harvest Now Decrypt Later",
    },
    "pqc_inventory": {
        277651: "Post-quantum X509 Signature Algorithms",
        277652: "Target Cipher Inventory",
        277654: "TLS Supported Groups",
    },
    "weak_key_exchange": {
        83875:  "SSL/TLS Diffie-Hellman Modulus <= 1024 Bits (Logjam)",
        86328:  "SSH Diffie-Hellman Modulus <= 1024 Bits (Logjam)",
        106459: "Weak DH Key Exchange Supported (PCI DSS)",
        83738:  "SSL/TLS EXPORT_DHE <= 512-bit Export Cipher Suites Supported (Logjam)",
        81606:  "SSL/TLS EXPORT_RSA <= 512-bit Cipher Suites Supported (FREAK)",
        53360:  "SSL Server Accepts Weak Diffie-Hellman Keys",
        153953: "SSH Weak Key Exchange Algorithms Enabled",
    },
    "weak_ciphers": {
        42873:  "SSL Medium Strength Cipher Suites Supported (SWEET32)",
        94437:  "SSL 64-bit Block Size Cipher Suites Supported (SWEET32)",
        65821:  "SSL RC4 Cipher Suites Supported (Bar Mitzvah)",
        31705:  "SSL Anonymous Cipher Suites Supported",
        89058:  "SSL DROWN Attack Vulnerability",
    },
    "ssh_hygiene": {
        70658:  "SSH Server CBC Mode Ciphers Enabled",
        71049:  "SSH Weak MAC Algorithms Enabled",
        90317:  "SSH Weak Algorithms Supported",
        153588: "SSH SHA-1 HMAC Algorithms Enabled",
        153954: "SSH Host Keys < 2048 Bits Considered Weak",
        187315: "SSH Terrapin Prefix Truncation Weakness (CVE-2023-48795)",
    },
    "cert_crypto": {
        35291:  "SSL Certificate Signed Using Weak Hashing Algorithm",
        86067:  "SSL Certificate Signed Using SHA-1 Algorithm",
        60108:  "SSL Certificate Chain Contains Weak RSA Keys",
        69551:  "SSL Certificate Chain Contains RSA Keys Less Than 2048 bits",
        103864: "SSL Certificate Contains Weak RSA Key (Infineon TPM / ROCA)",
    },
    "legacy_protocols": {
        20007:  "SSL Version 2 and 3 Protocol Detection",
        104743: "TLS Version 1.0 Protocol Detection",
        157288: "TLS Version 1.1 Deprecated Protocol",
        121010: "TLS Version 1.1 Protocol Detection",
    },
    "windows_ad": {
        150481: "AD Starter Scan - Weak Kerberos encryption",
    },
    "crypto_inventory": {
        21643:  "SSL Cipher Suites Supported",
        70657:  "SSH Algorithms and Languages Supported",
        10881:  "SSH Protocol Versions Supported",
        156899: "SSL/TLS Recommended Cipher Suites",
        70544:  "SSL Cipher Block Chaining Cipher Suites Supported",
        57041:  "SSL Perfect Forward Secrecy Cipher Suites Supported",
        10863:  "SSL Certificate Information",
        136318: "TLS Version 1.2 Protocol Detection",
        138330: "TLS Version 1.3 Protocol Detection",
    },
}

CATEGORY_LABELS: Dict[str, str] = {
    "core_pqc": "Core PQC signals",
    "pqc_inventory": "PQC inventory",
    "weak_key_exchange": "Weak key exchange",
    "weak_ciphers": "Weak ciphers",
    "ssh_hygiene": "SSH hygiene",
    "cert_crypto": "Certificate cryptography",
    "legacy_protocols": "Legacy protocols",
    "windows_ad": "Windows / Active Directory",
    "crypto_inventory": "Cipher and protocol inventory",
}

INVENTORY_CATS: Set[str] = {"pqc_inventory", "crypto_inventory"}
WEAKNESS_CATS: Set[str] = set(PLUGINS) - {"core_pqc"} - INVENTORY_CATS

ALL_PLUGIN_IDS: Set[int] = {pid for group in PLUGINS.values() for pid in group}
PLUGIN_NAMES: Dict[int, str] = {pid: n for group in PLUGINS.values() for pid, n in group.items()}
PLUGIN_CATEGORY: Dict[int, str] = {pid: cat for cat, group in PLUGINS.items() for pid in group}

PQ_OFFERED = 277653      # service offers at least one PQ key exchange
PQ_NOT_OFFERED = 277650  # service offers no PQ key exchange
SHOR_KEX = 298387        # service offers Shor-breakable key establishment
TLS13 = 138330

# Plugins whose presence is good news; used by the UI to colour rows.
POSITIVE_PLUGINS: Set[int] = {PQ_OFFERED, TLS13}

SEVERITY_NAMES = {0: "Info", 1: "Low", 2: "Medium", 3: "High", 4: "Critical"}

PORT_SERVICES: Dict[int, str] = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 80: "HTTP",
    110: "POP3", 143: "IMAP", 389: "LDAP", 443: "HTTPS",
    465: "SMTPS", 587: "SMTP/TLS", 636: "LDAPS", 993: "IMAPS",
    995: "POP3S", 1433: "MSSQL", 1521: "Oracle DB", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 5985: "WinRM", 5986: "WinRM-HTTPS",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt", 9443: "HTTPS-Alt",
}

# ─── PQ key-exchange algorithm names ─────────────────────────────────────────
# Matched case-insensitively against plugin 277653 output. Tenable does not
# document that output's format, so matching is by known names, not by layout.
# Kinds:
#   hybrid       NIST ML-KEM combined with a classical group (RFC 10024 for TLS,
#                RFC 10042 for SSH). What browsers, OpenSSL 3.5+, OpenSSH 10+,
#                Go 1.24+ and Apple OS 26 negotiate by default.
#   pure         ML-KEM alone (draft-ietf-tls-mlkem).
#   non_nist     post-quantum, but not a NIST-standardised KEM (sntrup761).
#   pre_standard Kyber draft code points that predate FIPS 203; clients have
#                dropped them, so they no longer give protection in practice.
PQ_ALGORITHMS: List[Tuple[str, str]] = [
    ("X25519MLKEM768", "hybrid"),
    ("SecP256r1MLKEM768", "hybrid"),
    ("SecP384r1MLKEM1024", "hybrid"),
    ("curveSM2MLKEM768", "hybrid"),
    ("mlkem768x25519-sha256", "hybrid"),
    ("mlkem768nistp256-sha256", "hybrid"),
    ("mlkem1024nistp384-sha384", "hybrid"),
    ("MLKEM1024", "pure"),
    ("MLKEM768", "pure"),
    ("MLKEM512", "pure"),
    ("sntrup761x25519-sha512@openssh.com", "non_nist"),
    ("sntrup761x25519-sha512", "non_nist"),
    ("X25519Kyber768Draft00", "pre_standard"),
    ("X25519Kyber512Draft00", "pre_standard"),
    ("SecP256r1Kyber768Draft00", "pre_standard"),
    ("P256Kyber768Draft00", "pre_standard"),
]

_PQ_PATTERNS = [
    (name, kind, re.compile(r"(?<![A-Za-z0-9_@.-])" + re.escape(name) + r"(?![A-Za-z0-9_@-])", re.IGNORECASE))
    for name, kind in PQ_ALGORITHMS
]

PQ_KIND_LABELS = {
    "hybrid": "Hybrid ML-KEM",
    "pure": "Pure ML-KEM",
    "non_nist": "PQ, not NIST-standardised",
    "pre_standard": "Pre-standard Kyber (obsolete)",
}


def parse_pq_algorithms(output: str) -> List[dict]:
    """Return the known PQ key-exchange names found in plugin 277653 output."""
    found: List[dict] = []
    seen: Set[str] = set()
    text = output or ""
    for name, kind, pat in _PQ_PATTERNS:
        if name.lower() in seen:
            continue
        if pat.search(text):
            # "mlkem768x25519-sha256" contains "MLKEM768"; skip the shorter
            # pure name when it only appears inside a hybrid name we found.
            if kind == "pure" and _only_inside_hybrid(name, text):
                continue
            seen.add(name.lower())
            found.append({"name": name, "kind": kind})
    return found


def _only_inside_hybrid(name: str, text: str) -> bool:
    stripped = text
    for other, kind, pat in _PQ_PATTERNS:
        if kind == "hybrid":
            stripped = pat.sub(" ", stripped)
    return not re.search(re.escape(name), stripped, re.IGNORECASE)


# ─── Plugin 298387 output parser ─────────────────────────────────────────────
def parse_shors_output(raw_text: str) -> List[dict]:
    """Parse plugin 298387 output into [{service, port, tls_version, display, ciphers}].

    Handles the format seen in Tenable output:
      The TLS service on port 443/TLSv1.2 offers these ciphers vulnerable to Shor's:
              TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
    and an older compact format:
      Port 443/tcp :
        TLSv1.2
        TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
    """
    services: List[dict] = []
    current: Optional[dict] = None

    def new_service(port: Optional[int], tls: Optional[str]) -> dict:
        name = PORT_SERVICES.get(port, f"Port {port}") if port is not None else "Unknown service"
        display = name if port is None else f"{name} — port {port}"
        if tls:
            display += f" / {tls}"
        svc = {"service": name, "port": port, "tls_version": tls, "display": display, "ciphers": []}
        services.append(svc)
        return svc

    for line in (raw_text or "").splitlines():
        stripped = line.strip()
        if not stripped:
            continue

        m = re.match(r"the (?:tls|ssh) service on port (\d+)(?:/(TLSv?[\d.]+))?", stripped, re.IGNORECASE)
        if m:
            current = new_service(int(m.group(1)), m.group(2))
            continue

        m = re.match(r"(?:Port\s+)?(\d+)/(tcp|udp)", stripped, re.IGNORECASE)
        if m:
            tls_inline = re.search(r"TLSv?\s*([\d.]+)", stripped, re.IGNORECASE)
            current = new_service(int(m.group(1)), f"TLSv{tls_inline.group(1)}" if tls_inline else None)
            continue

        m = re.match(r"TLSv?\s*([\d.]+)$", stripped, re.IGNORECASE)
        if m and current is not None and not current["tls_version"]:
            current["tls_version"] = f"TLSv{m.group(1)}"
            current["display"] += f" / TLSv{m.group(1)}"
            continue

        m = re.match(r"((?:TLS|SSL)_[A-Z0-9_]+|[a-z0-9-]+(?:-sha\d+|@[a-z0-9.]+))$", stripped)
        if m:
            if current is None:
                current = new_service(None, None)
            current["ciphers"].append(m.group(1))

    return services


# ─── Findings, services and verdicts ─────────────────────────────────────────
@dataclass
class Finding:
    asset_uuid: str
    plugin_id: int
    port: Optional[int] = None
    protocol: Optional[str] = None
    service: Optional[str] = None
    severity_id: int = 0
    output: str = ""
    last_found: Optional[str] = None
    plugin_name: Optional[str] = None


@dataclass
class AssetMeta:
    uuid: str
    fqdn: Optional[str] = None
    hostname: Optional[str] = None
    netbios_name: Optional[str] = None
    ipv4: Optional[str] = None
    ipv6: Optional[str] = None
    operating_system: List[str] = field(default_factory=list)

    @property
    def name(self) -> str:
        return self.fqdn or self.hostname or self.netbios_name or self.ipv4 or self.ipv6 or self.uuid


VERDICTS = {
    "not_safe":  {"verdict": "Not Quantum-Safe", "verdict_color": "red"},
    "partial":   {"verdict": "Partial",          "verdict_color": "amber"},
    "pq_kex":    {"verdict": "PQ Key Exchange",  "verdict_color": "green"},
    "unscanned": {"verdict": "Review",           "verdict_color": "blue"},
    "no_data":   {"verdict": "No PQC data",      "verdict_color": "grey"},
}

# Order used when sorting by verdict: worst first.
VERDICT_RANK = {"not_safe": 0, "partial": 1, "unscanned": 2, "no_data": 3, "pq_kex": 4}


def _service_key(f: Finding) -> str:
    if f.port is None or f.port == 0:
        return "host"
    return f"{f.port}/{(f.protocol or 'tcp').lower()}"


def classify_services(findings: Iterable[Finding]) -> List[dict]:
    """Group core PQC findings by port and classify each service.

    A service is:
      pq            277653 fired: it offers a PQ key exchange. 298387 on the
                    same port only means classical groups remain as a
                    fallback for old clients, which is the normal hybrid setup.
      classical     277650 fired, or 298387 fired without 277653.
    """
    by_port: Dict[str, dict] = {}
    for f in findings:
        if f.plugin_id not in PLUGINS["core_pqc"]:
            continue
        key = _service_key(f)
        svc = by_port.setdefault(key, {
            "key": key,
            "port": f.port or None,
            "protocol": (f.protocol or "").upper() or None,
            "service": f.service,
            "plugins": set(),
            "pq_algorithms": [],
            "shors_ciphers": [],
        })
        svc["plugins"].add(f.plugin_id)
        if f.service and not svc["service"]:
            svc["service"] = f.service
        if f.plugin_id == PQ_OFFERED:
            for alg in parse_pq_algorithms(f.output):
                if alg not in svc["pq_algorithms"]:
                    svc["pq_algorithms"].append(alg)
        if f.plugin_id == SHOR_KEX:
            for parsed in parse_shors_output(f.output):
                for c in parsed["ciphers"]:
                    if c not in svc["shors_ciphers"]:
                        svc["shors_ciphers"].append(c)

    services = []
    for svc in by_port.values():
        plugins = svc.pop("plugins")
        pq = PQ_OFFERED in plugins
        kinds = {a["kind"] for a in svc["pq_algorithms"]}
        if pq:
            status = "pq"
            if kinds and kinds <= {"pre_standard"}:
                status = "pq_obsolete"
        else:
            status = "classical"
        name = svc["service"] or (PORT_SERVICES.get(svc["port"]) if svc["port"] else None)
        services.append({
            **svc,
            "service": name,
            "display": f"{name or 'Port'} — {svc['key']}" if svc["port"] else (name or "Host-level"),
            "status": status,
            "classical_fallback": pq and SHOR_KEX in plugins,
            "plugin_ids": sorted(plugins),
        })
    services.sort(key=lambda s: (s["port"] is None, s["port"] or 0, s["protocol"] or ""))
    return services


def compute_verdict(services: List[dict], has_weakness: bool) -> str:
    """Return a verdict key from VERDICTS."""
    if not services:
        return "unscanned" if has_weakness else "no_data"
    good = sum(1 for s in services if s["status"] == "pq")
    if good == len(services):
        return "pq_kex"
    if good == 0:
        return "not_safe"
    return "partial"


def build_notes(services: List[dict], present: Set[int]) -> List[str]:
    """Plain-language caveats shown next to the verdict."""
    notes = []
    kinds = {a["kind"] for s in services for a in s["pq_algorithms"]}
    if any(s["status"] == "pq_obsolete" for s in services):
        notes.append("Some services only offer pre-standard Kyber draft groups. Current clients no longer "
                     "negotiate them, so these services are treated as classical.")
    if "non_nist" in kinds:
        notes.append("sntrup761x25519 is post-quantum but not NIST-standardised. Add mlkem768x25519-sha256 "
                     "(OpenSSH 9.9+, default since 10.0) for FIPS 203 alignment.")
    if "pure" in kinds and "hybrid" not in kinds:
        notes.append("Pure ML-KEM groups only: older clients without ML-KEM will fail or fall back.")
    if any(s["status"] == "pq" for s in services) and any(
            s["status"] == "pq" and not s["pq_algorithms"] for s in services):
        notes.append("PQ support reported by plugin 277653, but its output named no algorithm this tool "
                     "recognises; check the raw output.")
    if any(s["classical_fallback"] for s in services):
        notes.append("PQ services still accept classical key exchange for older clients (plugin 298387 on the "
                     "same port). Clients that support ML-KEM are protected; legacy clients are not.")
    if services and any(s["status"] == "pq" for s in services):
        notes.append("Verdict covers key exchange (harvest-now-decrypt-later). Certificates and signatures are "
                     "still classical everywhere in the public WebPKI.")
    if present & {104743, 157288, 121010, 20007} and any(s["status"] != "pq" for s in services):
        notes.append("Legacy TLS/SSL is enabled. Hybrid ML-KEM groups exist only in TLS 1.3.")
    return notes


def build_recommendations(services: List[dict], present: Set[int]) -> List[dict]:
    """Remediation steps that apply to this asset's findings, most important first."""
    recs: List[dict] = []
    classical = [s for s in services if s["status"] != "pq"]
    ssh = [s for s in classical if s["port"] == 22 or (s["service"] or "").lower() == "ssh"]
    tls = [s for s in classical if s not in ssh]

    if tls:
        recs.append({
            "title": "Enable hybrid ML-KEM key exchange on TLS services",
            "detail": "Offer X25519MLKEM768 (RFC 10024, code point 0x11EC) on " +
                      ", ".join(s["display"] for s in tls) + ". It is the default in OpenSSL 3.5+ (so nginx/"
                      "Apache/HAProxy built against it), Go 1.24+, Chrome 131+, Firefox 132+ and Apple OS 26. "
                      "On AWS ALB/NLB choose a '-PQ-' security policy; CloudFront already prefers it. "
                      "Requires TLS 1.3.",
        })
    if ssh:
        recs.append({
            "title": "Enable mlkem768x25519-sha256 on SSH",
            "detail": "Upgrade to OpenSSH 10.0+ (default key exchange) or add mlkem768x25519-sha256 to "
                      "KexAlgorithms on 9.9+. RFC 10042 defines it. OpenSSH 10.1+ clients warn when a "
                      "non-PQ key exchange is negotiated.",
        })
    if any(s["status"] == "pq_obsolete" for s in services):
        recs.append({
            "title": "Replace pre-standard Kyber groups",
            "detail": "Swap X25519Kyber768Draft00 and similar draft code points for X25519MLKEM768.",
        })
    if present & {20007, 104743, 157288, 121010}:
        recs.append({
            "title": "Disable SSLv2/v3, TLS 1.0 and TLS 1.1; enable TLS 1.3",
            "detail": "PQ hybrid groups are only defined for TLS 1.3, so TLS 1.3 is a prerequisite.",
        })
    if present & set(PLUGINS["weak_key_exchange"]):
        recs.append({
            "title": "Remove weak Diffie-Hellman and export-grade key exchange",
            "detail": "Drop DH groups below 2048 bits and EXPORT suites; prefer ECDHE/X25519 as the classical "
                      "half of a hybrid.",
        })
    if present & set(PLUGINS["weak_ciphers"]):
        recs.append({
            "title": "Remove RC4, 3DES/64-bit block and anonymous cipher suites",
            "detail": "Grover's algorithm only halves symmetric strength, so AES-256-GCM and ChaCha20 stay "
                      "appropriate; legacy ciphers do not.",
        })
    if present & set(PLUGINS["ssh_hygiene"]):
        recs.append({
            "title": "Clean up SSH algorithms",
            "detail": "Remove CBC ciphers, SHA-1 MACs and short host keys; patch Terrapin (CVE-2023-48795) "
                      "or disable chacha20-poly1305 / EtM MACs until patched.",
        })
    if present & set(PLUGINS["cert_crypto"]):
        recs.append({
            "title": "Reissue weak certificates",
            "detail": "Replace SHA-1/MD5 signatures and RSA keys under 2048 bits. For public sites, plan "
                      "for Merkle Tree Certificates (Chrome's quantum-resistant root program, Dec 2026) rather "
                      "than ML-DSA X.509; ML-DSA X.509 is for private PKI (Chrome 150+).",
        })
    if 150481 in present:
        recs.append({
            "title": "Enforce AES Kerberos encryption types",
            "detail": "Disable RC4-HMAC and DES; require AES256-CTS-HMAC-SHA1-96 or stronger in Active Directory.",
        })
    if services:
        recs.append({
            "title": "Re-scan to verify",
            "detail": "Expect plugin 277653 on every service and 277650 to clear. 298387 remains while "
                      "classical fallback is offered.",
        })
    return recs


# ─── Asset assembly ──────────────────────────────────────────────────────────
def summarise_asset(meta: AssetMeta, findings: List[Finding], detail: bool = False) -> dict:
    present: Set[int] = {f.plugin_id for f in findings if f.plugin_id in ALL_PLUGIN_IDS}
    categories = {PLUGIN_CATEGORY[p] for p in present}
    services = classify_services(findings)
    verdict_key = compute_verdict(services, has_weakness=bool(categories & WEAKNESS_CATS))
    last_found = max((f.last_found for f in findings if f.last_found), default=None)

    pq_services = sum(1 for s in services if s["status"] == "pq")
    record = {
        "uuid": meta.uuid,
        "name": meta.name,
        "ipv4": meta.ipv4,
        "os": meta.operating_system[0] if meta.operating_system else None,
        "last_seen": last_found,
        "verdict_key": verdict_key,
        "verdict_rank": VERDICT_RANK[verdict_key],
        **VERDICTS[verdict_key],
        "services_total": len(services),
        "services_pq": pq_services,
        "weakness_findings": sum(1 for p in present if PLUGIN_CATEGORY[p] in WEAKNESS_CATS),
        "pqc_findings": len(present),
    }
    if not detail:
        return record

    by_pid: Dict[int, List[Finding]] = {}
    for f in findings:
        by_pid.setdefault(f.plugin_id, []).append(f)

    plugins = {}
    for pid in sorted(ALL_PLUGIN_IDS):
        hits = by_pid.get(pid, [])
        entry = {
            "id": pid,
            "name": PLUGIN_NAMES[pid],
            "category": PLUGIN_CATEGORY[pid],
            "present": bool(hits),
            "positive": pid in POSITIVE_PLUGINS,
        }
        if hits:
            entry["severity"] = SEVERITY_NAMES.get(max(h.severity_id for h in hits), "Info")
            entry["count"] = len(hits)
            entry["ports"] = sorted({_service_key(h) for h in hits})
        plugins[str(pid)] = entry

    shors_raw = "\n".join(f.output for f in by_pid.get(SHOR_KEX, []) if f.output).strip()
    pq_raw = "\n".join(f.output for f in by_pid.get(PQ_OFFERED, []) if f.output).strip()
    tls_versions = [label for pid, label in (
        (20007, "SSLv2/v3"), (104743, "TLS 1.0"), (121010, "TLS 1.1"), (157288, "TLS 1.1"),
        (136318, "TLS 1.2"), (138330, "TLS 1.3"),
    ) if pid in present]

    record.update({
        "fqdn": meta.fqdn,
        "hostname": meta.hostname,
        "netbios_name": meta.netbios_name,
        "ipv6": meta.ipv6,
        "operating_system": meta.operating_system,
        "services": services,
        "notes": build_notes(services, present),
        "recommendations": build_recommendations(services, present),
        "plugins": plugins,
        "categories": CATEGORY_LABELS,
        "plugin_ids_present": sorted(present),
        "tls_versions": list(dict.fromkeys(tls_versions)),
        "shors_raw_output": shors_raw,
        "pq_raw_output": pq_raw,
        "output_truncated": any("truncated" in (f.output or "").lower() for f in findings),
    })
    return record


def summary_counts(assets: Iterable[dict]) -> dict:
    counts = {k: 0 for k in VERDICTS}
    total = 0
    services_total = services_pq = 0
    for a in assets:
        counts[a["verdict_key"]] += 1
        total += 1
        services_total += a.get("services_total", 0)
        services_pq += a.get("services_pq", 0)
    return {
        **counts,
        "total": total,
        "services_total": services_total,
        "services_pq": services_pq,
        # Legacy keys kept for older clients of /api/pqc-assets.
        "total_at_risk": counts["not_safe"],
        "quantum_safe": counts["pq_kex"],
        "review": counts["partial"] + counts["unscanned"],
    }


# ─── Regulatory and ecosystem context (as of 2026-12-08) ─────────────────────
CONTEXT_AS_OF = "2026-12-08"

DEADLINES: List[dict] = [
    {"date": "2026-12-31", "who": "EU", "what": "Member states start PQC migration and publish national plans "
     "(NIS Cooperation Group roadmap).", "url": "https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography"},
    {"date": "2027-01-01", "who": "US NSA", "what": "CNSA 2.0: new National Security System acquisitions must be "
     "CNSA 2.0 compliant.", "url": "https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF"},
    {"date": "2027-03-15", "who": "Chrome", "what": "Chrome 164+ rejects chains with an ECDSA P-256 CA key "
     "(roots and intermediates).", "url": "https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o"},
    {"date": "2028-12-31", "who": "UK NCSC", "what": "Discovery done and migration plan in place.",
     "url": "https://www.ncsc.gov.uk/guidance/pqc-migration-timelines"},
    {"date": "2030-01-02", "who": "US federal", "what": "Agencies must support TLS 1.3 (EO 14306, OMB M-26-15), "
     "the prerequisite for hybrid ML-KEM in TLS.", "url": "https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf"},
    {"date": "2030-12-31", "who": "US EO 14412", "what": "Federal high-value assets and high-impact systems use "
     "PQC key establishment; contractors comply with PQC FIPS.", "url": "https://www.govinfo.gov/content/pkg/FR-2026-06-25/pdf/2026-12909.pdf"},
    {"date": "2030-12-31", "who": "EU", "what": "High-risk and critical-infrastructure systems migrated "
     "(NIS Cooperation Group roadmap).", "url": "https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography"},
    {"date": "2031-12-31", "who": "US EO 14412 / UK", "what": "US: PQC digital signatures on the same systems. "
     "UK: priority migrations complete.", "url": "https://www.govinfo.gov/content/pkg/FR-2026-06-25/pdf/2026-12909.pdf"},
    {"date": "2035-12-31", "who": "NIST IR 8547 / UK / EU", "what": "Quantum-vulnerable public-key algorithms "
     "disallowed under NIST standards (deprecated after 2030); NSM-10 federal migration target.",
     "url": "https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf"},
]

FACTS: List[dict] = [
    {"text": "73% of human connections to Cloudflare use post-quantum key agreement (2026-12-03).",
     "url": "https://blog.cloudflare.com/project-quantum-leap/"},
    {"text": "X25519MLKEM768 is standardised in RFC 10024 (Aug 2026), code point 0x11EC.",
     "url": "https://datatracker.ietf.org/doc/rfc10024/"},
    {"text": "OpenSSH defaults to mlkem768x25519-sha256 since 10.0 and warns on non-PQ key exchange since 10.1.",
     "url": "https://www.openssh.org/releasenotes.html"},
    {"text": "NIST IR 8547 (transition to PQC standards) was finalised on 2026-10-27.",
     "url": "https://csrc.nist.gov/pubs/ir/8547/final"},
    {"text": "Chrome's quantum-resistant root program (v1.0, 2026-12-04) uses Merkle Tree Certificates, not "
             "ML-DSA X.509, for the public WebPKI.",
     "url": "https://googlechrome.github.io/chromerootprogram/cqrp/policy/"},
]
