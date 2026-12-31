"""Parsers for Tenable PQC-related plugin outputs.

Exports:
    PORT_SERVICES
    parse_298387(raw_text)
    classify_algorithm(algorithm, role=None)
    classify_algorithm_with_notes(algorithm, role=None)
    parse_277652(raw)
    PARSERS
    get_parser(plugin_id)
    parse_inventory(plugin_id, raw)

Plugin 298387 parser is a verbatim port of the parser previously embedded in
main.py so callers can keep the same output shape.

Plugin 277652 parser normalises the Target Cipher Inventory (TLS + SSH) into a
flat list of algorithm rows with the exact schema:

    {
        "protocol": "TLS" | "SSH" | "unknown",
        "port": int | None,
        "protocol_version": str | None,
        "algorithm_role": str,
        "algorithm": str,
        "source_field": str,
        "quantum_classification": str,
        "notes": str,
    }

Row ordering (deterministic):
    * Records are visited in source order (dict key order / list order).
    * Within a TLS record, "Curve Group" rows are emitted first, then rows
      derived from the "Ciphersuite" field in logical order:
      key_exchange, authentication, cipher, hash.
    * Within an SSH record, rows are emitted in Name/algorithm list order.
    * Fully identical rows are de-duplicated, keeping the first occurrence.
"""

import json
import re
from typing import Any, Callable, Dict, List, Optional, Tuple


# ─── Plugin 298387 (Shor's vulnerable ciphers) ───────────────────────────────

PORT_SERVICES: Dict[int, str] = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 80: "HTTP",
    110: "POP3", 143: "IMAP", 389: "LDAP", 443: "HTTPS",
    465: "SMTPS", 587: "SMTP/TLS", 636: "LDAPS", 993: "IMAPS",
    995: "POP3S", 1433: "MSSQL", 1521: "Oracle DB", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 5985: "WinRM", 5986: "WinRM-HTTPS",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt", 9443: "HTTPS-Alt",
}


def parse_298387(raw_text: str) -> List[dict]:
    """Parse plugin 298387 output into [{service, port, tls_version, display, ciphers}].

    Handles the real Tenable output format for TLS and SSH:
      The TLS service on port 443/TLSv1.2 offers these ciphers vulnerable to Shor's:
              TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
      The SSH service on port 22 offers these ciphers vulnerable to Shor's:
              diffie-hellman-group-exchange-sha256
    Also handles older compact format:
      Port 443/tcp :
        TLSv1.2
        TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
    """
    services: List[dict] = []
    current: Optional[dict] = None

    for line in raw_text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue

        # Real format: "The TLS/SSH service on port 443/TLSv1.2 offers these ciphers..."
        real_match = re.match(
            r"the (tls|ssh) service on port (\d+)(?:/(TLSv?[\d.]+))?",
            stripped, re.IGNORECASE
        )
        if real_match:
            proto = real_match.group(1).upper()
            port_num = int(real_match.group(2))
            tls_ver = real_match.group(3) if proto == "TLS" else None
            service_name = PORT_SERVICES.get(port_num, f"Port {port_num}")
            display = f"{service_name} — port {port_num}"
            if tls_ver:
                display += f" / {tls_ver}"
            current = {
                "service": service_name,
                "port": port_num,
                "tls_version": tls_ver,
                "display": display,
                "ciphers": [],
            }
            services.append(current)
            continue

        # Compact format: "Port 443/tcp :" or "443/tcp :"
        port_match = re.match(r"(?:Port\s+)?(\d+)/(tcp|udp)", stripped, re.IGNORECASE)
        if port_match:
            port_num = int(port_match.group(1))
            service_name = PORT_SERVICES.get(port_num, f"Port {port_num}")
            tls_inline = re.search(r"TLSv?\s*([\d.]+)", stripped, re.IGNORECASE)
            tls_ver = f"TLSv{tls_inline.group(1)}" if tls_inline else None
            current = {
                "service": service_name,
                "port": port_num,
                "tls_version": tls_ver,
                "display": f"{service_name} — port {port_num}" + (f" / {tls_ver}" if tls_ver else ""),
                "ciphers": [],
            }
            services.append(current)
            continue

        # Standalone TLS version line (compact format follow-up)
        tls_match = re.match(r"TLSv?\s*([\d.]+)", stripped, re.IGNORECASE)
        if tls_match and current is not None and not current["tls_version"]:
            current["tls_version"] = f"TLSv{tls_match.group(1)}"
            current["display"] = current["display"].rstrip() + f" / TLSv{tls_match.group(1)}"
            continue

        # Cipher name: TLS_*/SSL_* or an SSH algorithm token (no spaces).
        cipher_match = re.match(r"((?:TLS|SSL)_[A-Z0-9_]+)", stripped)
        if not cipher_match and current is not None:
            ssh_match = re.match(r"^([A-Za-z0-9][A-Za-z0-9@._+-]*)$", stripped)
            if ssh_match and not stripped.lower().startswith(("tlsv", "sslv")):
                cipher_match = ssh_match
        if cipher_match:
            cipher = cipher_match.group(1)
            if current is None:
                current = {
                    "service": "Unknown service",
                    "port": None,
                    "tls_version": None,
                    "display": "Unknown service",
                    "ciphers": [],
                }
                services.append(current)
            current["ciphers"].append(cipher)

    return services


# ─── Algorithm classification ────────────────────────────────────────────────

_CLASSIFICATION_NOTES: Dict[str, str] = {
    "pqc": "Post-quantum algorithm",
    "pqc-hybrid": "Hybrid: includes PQC plus classical fallback",
    "classical-asymmetric": "Classical public-key — vulnerable to Shor's algorithm",
    "weak": "Weak/deprecated cryptography",
    "symmetric": "Symmetric — not broken by Shor; Grover reduces effective strength",
    "hash": "Hash function",
    "unknown": "Unrecognized algorithm",
}

_CIPHER_ROLES = {"cipher", "ssh_cipher", "ciphersuite"}
_HASH_ROLES = {"hash", "mac", "ssh_mac"}
_ASYM_ROLES = {
    "key_exchange", "authentication", "host_key", "ssh_key_exchange",
    "ssh_host_key", "curve_group", "curve",
}

_PQC_COMPACT_TOKENS = (
    "mlkem", "kyber", "mldsa", "dilithium", "slhdsa", "sphincs", "falcon",
    "xmss", "hqc", "mceliece", "sntrup", "ntruprime", "xwing",
)
_PQC_WORD_TOKENS = ("lms", "bike")
_FIPS_RE = re.compile(r"(?<![a-z0-9])fips[-_ ]?(?:203|204|205|206)(?![0-9])")

_PQC_STRIP_RE = re.compile(
    r"ml[-_ ]?kem|kyber|ml[-_ ]?dsa|dilithium|slh[-_ ]?dsa|sphincs\+?|falcon|"
    r"xmss|hqc|classic[-_ ]?mceliece|mceliece|sntrup\d*|ntruprime|x[-_ ]?wing|"
    r"fips[-_ ]?(?:203|204|205|206)|"
    r"(?<![a-z0-9])lms(?![a-z0-9])|(?<![a-z0-9])bike(?![a-z0-9])"
)

_CLASSICAL_COMPACT_TOKENS = (
    "rsa", "ecdsa", "ecdh", "ed25519", "ed448", "x25519", "x448",
    "curve25519", "secp", "p256", "p384", "p521", "prime256v1", "brainpool",
    "diffiehellman", "dhe", "ecdhe", "dss",
)
_DSA_WORD_RE = re.compile(r"(?<![a-z0-9])dsa(?![a-z0-9])")
_DH_WORD_RE = re.compile(r"(?<![a-z0-9])dh(?![a-z0-9])")

_SYMMETRIC_COMPACT_TOKENS = (
    "aes", "chacha20", "chacha", "camellia", "aria", "seed", "twofish",
    "serpent", "rijndael", "cast128", "cast256", "cast5",
)

_MD5_RE = re.compile(r"md5")
_SHA1_COMPACT_RE = re.compile(r"sha1(?![0-9])")
_STANDALONE_SHA_RE = re.compile(r"(?<![a-z0-9])sha(?![a-z0-9])(?![-_ ]?[0-9])")
_DES3_RE = re.compile(r"3des|tripledes|desede|des[-_]?ede")
_DES_RE = re.compile(r"(?<![a-z0-9])des(?![a-z0-9])")
_EXPORT_RE = re.compile(r"(?<![a-z0-9])export")
_NULL_RE = re.compile(r"(?<![a-z0-9])null(?![a-z0-9])")
_SHA_DIGITS_RE = re.compile(r"sha[-_]?\d")


def _ws(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", text.lower()).strip()


def _compact(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", text.lower())


def _has_pqc_alg(low: str) -> bool:
    compact = _compact(low)
    for token in _PQC_COMPACT_TOKENS:
        if token in compact:
            return True
    words = set(_ws(low).split())
    if any(tok in words for tok in _PQC_WORD_TOKENS):
        return True
    if _FIPS_RE.search(low):
        return True
    return False


def _has_classical_alg(low: str) -> bool:
    compact = _compact(low)
    for token in _CLASSICAL_COMPACT_TOKENS:
        if token in compact:
            return True
    ws = _ws(low)
    if _DSA_WORD_RE.search(ws) or _DH_WORD_RE.search(ws):
        return True
    return False


def _is_symmetric_alg(low: str) -> bool:
    compact = _compact(low)
    return any(token in compact for token in _SYMMETRIC_COMPACT_TOKENS)


def _is_hash_alg(low: str) -> bool:
    if _SHA_DIGITS_RE.search(low):
        return True
    compact = _compact(low)
    return any(
        token in compact
        for token in ("hmac", "umac", "poly1305", "gcm", "ccm", "sha3", "sha2")
    )


def _is_weak_alg(low: str) -> bool:
    compact = _compact(low)
    if _MD5_RE.search(compact):
        return True
    if _SHA1_COMPACT_RE.search(compact):
        return True
    if _STANDALONE_SHA_RE.search(low):
        return True
    if _DES3_RE.search(compact) or _DES_RE.search(low):
        return True
    if "rc4" in compact or "arcfour" in compact:
        return True
    if "blowfish" in compact:
        return True
    if _EXPORT_RE.search(low):
        return True
    if _NULL_RE.search(low):
        return True
    return False


def _norm_role(role: Any) -> Optional[str]:
    if isinstance(role, str):
        value = role.strip().lower()
        if value:
            return value
    return None


def classify_algorithm_with_notes(
    algorithm: str, role: Optional[str] = None
) -> Tuple[str, str]:
    """Classify an algorithm name and return (classification, human note)."""
    if algorithm is None:
        return "unknown", _CLASSIFICATION_NOTES["unknown"]
    alg = str(algorithm).strip()
    if not alg:
        return "unknown", _CLASSIFICATION_NOTES["unknown"]

    low = alg.lower()

    # PQC / hybrid detection always comes first, regardless of role.
    if _has_pqc_alg(low):
        without_pqc = _PQC_STRIP_RE.sub(" ", low)
        if _has_classical_alg(without_pqc):
            cls = "pqc-hybrid"
        else:
            cls = "pqc"
        return cls, _CLASSIFICATION_NOTES[cls]

    # Weak/deprecated cryptography takes precedence for every role.
    if _is_weak_alg(low):
        return "weak", _CLASSIFICATION_NOTES["weak"]

    role_norm = _norm_role(role)

    if role_norm in _CIPHER_ROLES:
        if _is_symmetric_alg(low):
            return "symmetric", _CLASSIFICATION_NOTES["symmetric"]
        return "unknown", _CLASSIFICATION_NOTES["unknown"]

    if role_norm in _HASH_ROLES:
        if _is_hash_alg(low):
            return "hash", _CLASSIFICATION_NOTES["hash"]
        return "unknown", _CLASSIFICATION_NOTES["unknown"]

    if role_norm in _ASYM_ROLES:
        if _has_classical_alg(low):
            return "classical-asymmetric", _CLASSIFICATION_NOTES["classical-asymmetric"]
        return "unknown", _CLASSIFICATION_NOTES["unknown"]

    # Generic (no role): PQC -> weak -> symmetric -> classical -> hash -> unknown.
    if _is_symmetric_alg(low):
        return "symmetric", _CLASSIFICATION_NOTES["symmetric"]
    if _has_classical_alg(low):
        return "classical-asymmetric", _CLASSIFICATION_NOTES["classical-asymmetric"]
    if _is_hash_alg(low):
        return "hash", _CLASSIFICATION_NOTES["hash"]
    return "unknown", _CLASSIFICATION_NOTES["unknown"]


def classify_algorithm(algorithm: str, role: Optional[str] = None) -> str:
    """Classify an algorithm name into a PQC posture category."""
    return classify_algorithm_with_notes(algorithm, role)[0]


# ─── Plugin 277652 (Target Cipher Inventory) ─────────────────────────────────

_ROW_KEYS = (
    "protocol", "port", "protocol_version", "algorithm_role",
    "algorithm", "source_field", "quantum_classification", "notes",
)

_CURVE_ALIASES = ("curvegroup",)
_CIPHERSUITE_ALIASES = ("ciphersuite", "cipher", "ciphers")
_ENCAPS_ALIASES = ("encaps", "encapsulation", "protocolencapsulation")
_TLS_VERSION_FALLBACK = ("tlsversion", "protocolversion", "proto", "protocol", "version")
_SSH_VERSION_ALIASES = ("proto", "protocol", "version", "protocolversion", "sshversion", "sshprotocol")
_NAME_ALIASES = ("name", "algorithm", "algo", "algorithms")
_PORT_ALIASES = ("port", "ports", "portnumber")

_HASH_TOKEN_RE = re.compile(r"^(?:SHA|SHA1|SHA224|SHA256|SHA384|SHA512|MD5|MD5SHA1)$", re.IGNORECASE)
_PORT_STRING_RE = re.compile(r"^\s*(\d+)", re.IGNORECASE)
_KEY_PORT_RE = re.compile(r"^\s*(?:port\s+)?(\d+)(?:\s*/\s*(?:tcp|udp))?\s*$", re.IGNORECASE)

_MAX_WALK_DEPTH = 12
_MAX_WALK_NODES = 50000


def _norm_key(key: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(key).lower())


def _normalize_dict(obj: dict) -> Dict[str, Any]:
    normalized: Dict[str, Any] = {}
    for key, value in obj.items():
        normalized[_norm_key(key)] = value
    return normalized


def _get_field(norm: Dict[str, Any], aliases: Tuple[str, ...]) -> Tuple[bool, Any]:
    for alias in aliases:
        if alias in norm:
            return True, norm[alias]
    return False, None


def _scalar_values(value: Any) -> List[str]:
    out: List[str] = []
    if isinstance(value, str):
        s = value.strip()
        if s:
            out.append(s)
    elif isinstance(value, bool) or value is None:
        return out
    elif isinstance(value, (int, float)):
        out.append(str(value).strip())
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, str):
                s = item.strip()
                if s:
                    out.append(s)
            elif isinstance(item, bool) or item is None:
                continue
            elif isinstance(item, (int, float)):
                out.append(str(item).strip())
    return out


def _first_scalar_text(value: Any) -> Optional[str]:
    values = _scalar_values(value)
    return values[0] if values else None


def _coerce_port(value: Any) -> Optional[int]:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if value.is_integer():
            return int(value)
        return None
    if isinstance(value, str):
        match = _PORT_STRING_RE.match(value)
        if match:
            try:
                return int(match.group(1))
            except ValueError:
                return None
    return None


def _port_from_key(key: Any) -> Optional[int]:
    if isinstance(key, bool):
        return None
    if isinstance(key, int):
        return _coerce_port(key)
    if isinstance(key, str):
        match = _KEY_PORT_RE.match(key)
        if match:
            try:
                return int(match.group(1))
            except ValueError:
                return None
    return None


def _hint_from_key(key: Any) -> Optional[str]:
    if not isinstance(key, str):
        return None
    lower = key.lower()
    if "ssh" in lower:
        return "ssh"
    if "tls" in lower or "ssl" in lower:
        return "tls"
    return None


def _make_row(
    protocol: str,
    port: Optional[int],
    protocol_version: Optional[str],
    role: str,
    algorithm: str,
    source_field: str,
) -> dict:
    classification, notes = classify_algorithm_with_notes(algorithm, role)
    return {
        "protocol": protocol,
        "port": port,
        "protocol_version": protocol_version,
        "algorithm_role": role,
        "algorithm": algorithm,
        "source_field": source_field,
        "quantum_classification": classification,
        "notes": notes,
    }


def _suite_tokens(segment: str) -> List[str]:
    tokens = [tok for tok in segment.split("_") if tok]
    if tokens and tokens[0].upper() in ("TLS", "SSL"):
        tokens = tokens[1:]
    return tokens


def _split_cipher_and_hash(tokens: List[str]) -> Tuple[Optional[str], Optional[str]]:
    if len(tokens) >= 2 and _HASH_TOKEN_RE.match(tokens[-1]):
        return "_".join(tokens[:-1]), tokens[-1]
    if tokens:
        return "_".join(tokens), None
    return None, None


def _tls_suite_rows(
    suite: str,
    port: Optional[int],
    protocol_version: Optional[str],
) -> List[dict]:
    s = suite.strip()
    if not s:
        return []

    upper = s.upper()
    with_idx = upper.find("_WITH_")

    if with_idx != -1:
        prefix_tokens = _suite_tokens(s[:with_idx])
        suffix_tokens = [tok for tok in s[with_idx + len("_WITH_"):].split("_") if tok]
        if prefix_tokens and suffix_tokens:
            rows: List[dict] = []
            key_exchange = prefix_tokens[0]
            rows.append(_make_row(
                "TLS", port, protocol_version, "key_exchange", key_exchange, "Ciphersuite"
            ))
            if len(prefix_tokens) > 1:
                rows.append(_make_row(
                    "TLS", port, protocol_version, "authentication",
                    prefix_tokens[1], "Ciphersuite",
                ))
            cipher, hash_tok = _split_cipher_and_hash(suffix_tokens)
            if cipher:
                rows.append(_make_row(
                    "TLS", port, protocol_version, "cipher", cipher, "Ciphersuite"
                ))
            if hash_tok:
                rows.append(_make_row(
                    "TLS", port, protocol_version, "hash", hash_tok, "Ciphersuite"
                ))
            return rows

    # TLS 1.3 style (no _WITH_): expect cipher tokens followed by a hash token.
    tokens = _suite_tokens(s)
    if len(tokens) >= 2 and _HASH_TOKEN_RE.match(tokens[-1]):
        cipher, hash_tok = _split_cipher_and_hash(tokens)
        if cipher:
            rows = [_make_row(
                "TLS", port, protocol_version, "cipher", cipher, "Ciphersuite"
            )]
            if hash_tok:
                rows.append(_make_row(
                    "TLS", port, protocol_version, "hash", hash_tok, "Ciphersuite"
                ))
            return rows

    # Unrecognized suite format: emit one ciphersuite row.
    return [_make_row(
        "TLS", port, protocol_version, "ciphersuite", s, "Ciphersuite"
    )]


_SSH_HOSTKEY_PATTERNS = (
    "ssh-rsa", "ssh-dss", "ssh-ed25519", "ssh-ed448", "ecdsa-sha2",
    "rsa-sha2", "sk-ssh-", "sk-ecdsa-",
)
_SSH_KEX_PATTERNS = (
    "diffie-hellman", "dh-", "curve25519", "ecdh", "sntrup", "mlkem",
    "ml-kem", "kex", "group", "gss-",
)
_SSH_CIPHER_PREFIXES = (
    "aes", "chacha20", "3des", "des", "arcfour", "blowfish", "cast",
    "twofish", "serpent", "rijndael",
)


def _infer_ssh_role(name: str) -> str:
    lower = name.strip().lower()
    if any(pattern in lower for pattern in _SSH_HOSTKEY_PATTERNS):
        return "ssh_host_key"
    if any(pattern in lower for pattern in _SSH_KEX_PATTERNS):
        return "ssh_key_exchange"
    if lower.startswith(_SSH_CIPHER_PREFIXES) or lower == "none":
        return "ssh_cipher"
    if (
        "hmac" in lower
        or "umac" in lower
        or "poly1305" in lower
        or lower.startswith("mac")
        or "-mac" in lower
    ):
        return "ssh_mac"
    return "ssh_algorithm"


def _extract_record_rows(
    node: dict,
    hint: Optional[str],
    fallback_port: Optional[int],
) -> List[dict]:
    norm = _normalize_dict(node)

    _, curve_raw = _get_field(norm, _CURVE_ALIASES)
    _, cipher_raw = _get_field(norm, _CIPHERSUITE_ALIASES)
    _, name_raw = _get_field(norm, _NAME_ALIASES)
    _, port_raw = _get_field(norm, _PORT_ALIASES)

    curve_vals = _scalar_values(curve_raw)
    cipher_vals = _scalar_values(cipher_raw)
    name_vals = _scalar_values(name_raw)

    if not curve_vals and not cipher_vals and not name_vals:
        return []

    port = _coerce_port(port_raw)
    if port is None:
        port = fallback_port

    if hint == "ssh":
        if not name_vals:
            return []
        protocol = "SSH"
    elif hint == "tls":
        if not curve_vals and not cipher_vals:
            return []
        protocol = "TLS"
    else:
        if curve_vals or cipher_vals:
            protocol = "TLS"
        elif name_vals:
            protocol = "SSH"
        else:
            return []

    rows: List[dict] = []

    if protocol == "TLS":
        protocol_version = _first_scalar_text(_get_field(norm, _ENCAPS_ALIASES)[1])
        if protocol_version is None:
            protocol_version = _first_scalar_text(
                _get_field(norm, _TLS_VERSION_FALLBACK)[1]
            )
        # Curve group rows come first, then ciphersuite components.
        for curve_group in curve_vals:
            rows.append(_make_row(
                "TLS", port, protocol_version, "key_exchange",
                curve_group, "Curve Group",
            ))
        for suite in cipher_vals:
            rows.extend(_tls_suite_rows(suite, port, protocol_version))
    else:
        protocol_version = _first_scalar_text(
            _get_field(norm, _SSH_VERSION_ALIASES)[1]
        )
        for name in name_vals:
            role = _infer_ssh_role(name)
            rows.append(_make_row(
                "SSH", port, protocol_version, role, name, "Name"
            ))

    return rows


def _real_type_role(protocol: str, type_value: Any, name: str, field: str) -> str:
    """Map Tenable 277652's human-readable type strings to normalized roles."""
    tnorm = _ws(str(type_value or ""))
    if protocol == "SSH":
        if "host auth" in tnorm or "host key" in tnorm or "hostkey" in tnorm or "signature" in tnorm:
            return "ssh_host_key"
        if "key exchange" in tnorm or tnorm == "kex" or "keyexchange" in tnorm:
            return "ssh_key_exchange"
        if "message auth" in tnorm or "mac" in tnorm:
            return "ssh_mac"
        if "encryption" in tnorm or "cipher" in tnorm:
            return "ssh_cipher"
        return _infer_ssh_role(name)
    if protocol == "TLS":
        if "key exchange" in tnorm or "curve" in tnorm or "group" in tnorm:
            return "key_exchange"
        if "host auth" in tnorm or "authentication" in tnorm or "signature" in tnorm:
            return "authentication"
        if "message auth" in tnorm or "mac" in tnorm or "hash" in tnorm or "digest" in tnorm:
            return "hash"
        if "encryption" in tnorm or "cipher" in tnorm or "ciphersuite" in tnorm or "cipher suite" in tnorm:
            return "cipher"
        if field in ("curves", "groups", "supportedgroups", "tlsgroups"):
            return "key_exchange"
        if field in ("ciphers", "ciphersuites"):
            return "ciphersuite"
        return "unknown"
    return "unknown"


def _looks_like_tls_suite(name: str) -> bool:
    upper = name.strip().upper()
    if "_WITH_" in upper:
        return True
    return upper.startswith(("TLS_", "SSL_"))


def _extract_real_inventory_rows(node: dict) -> Optional[List[dict]]:
    """Parse Tenable's actual 277652 shape:

        [{"proto": "SSH", "ports": [{"port": "22",
          "ciphers": [{"name": "...", "type": "key exchange"}]}]}]

    Returns None when the node is not this shape.
    """
    norm = _normalize_dict(node)
    if "ports" not in norm:
        return None
    proto_raw = _first_scalar_text(norm.get("proto"))
    ports = norm.get("ports")
    if not proto_raw or not isinstance(ports, list):
        return None

    proto_upper = proto_raw.strip().upper()
    if proto_upper.startswith("SSH"):
        protocol = "SSH"
    elif proto_upper.startswith(("TLS", "SSL")):
        protocol = "TLS"
    else:
        protocol = "unknown"

    proto_version = _first_scalar_text(
        _get_field(norm, ("encaps", "encapsulation", "protocolversion", "tlsversion", "version"))[1]
    )

    rows: List[dict] = []
    for port_entry in ports:
        if not isinstance(port_entry, dict):
            continue
        pnorm = _normalize_dict(port_entry)
        port = _coerce_port(pnorm.get("port"))
        if port is None:
            port = _port_from_key(pnorm.get("port"))
        protocol_version = _first_scalar_text(
            _get_field(
                pnorm,
                ("encaps", "encapsulation", "protocolversion", "tlsversion", "version"),
            )[1]
        )
        if protocol_version is None:
            protocol_version = proto_version

        for field in (
            "ciphers", "ciphersuites", "curves", "groups",
            "supportedgroups", "tlsgroups", "kex", "signatures", "hashes",
        ):
            entries = pnorm.get(field)
            if isinstance(entries, (str, dict)):
                entries = [entries]
            if not isinstance(entries, list):
                continue
            for entry in entries:
                type_value = None
                if isinstance(entry, dict):
                    enorm = _normalize_dict(entry)
                    name = _first_scalar_text(
                        _get_field(enorm, ("name", "algorithm", "algo", "value"))[1]
                    )
                    type_value = _first_scalar_text(
                        _get_field(enorm, ("type", "role", "category", "algorithmtype"))[1]
                    )
                elif isinstance(entry, str):
                    name = entry.strip()
                else:
                    name = None
                if not name:
                    continue

                role = _real_type_role(protocol, type_value, name, field)
                if protocol == "TLS" and role == "cipher" and _looks_like_tls_suite(name):
                    rows.extend(_tls_suite_rows(name, port, protocol_version))
                    continue
                if protocol == "TLS":
                    source_field = (
                        "Curve Group" if field in ("curves", "groups", "supportedgroups", "tlsgroups")
                        else "Ciphersuite"
                    )
                elif protocol == "SSH":
                    source_field = "Name"
                else:
                    source_field = field
                rows.append(_make_row(
                    protocol, port, protocol_version, role, name, source_field
                ))
    return rows


def _collect_records(root: Any) -> List[dict]:
    rows: List[dict] = []
    seen_ids = set()
    node_count = [0]

    def walk(node: Any, hint: Optional[str], fallback_port: Optional[int], depth: int) -> None:
        if depth > _MAX_WALK_DEPTH or node_count[0] > _MAX_WALK_NODES:
            return
        node_count[0] += 1

        if isinstance(node, dict):
            obj_id = id(node)
            if obj_id in seen_ids:
                return
            seen_ids.add(obj_id)
            real_rows = _extract_real_inventory_rows(node)
            if real_rows is not None:
                rows.extend(real_rows)
                return
            rows.extend(_extract_record_rows(node, hint, fallback_port))
            for key, value in node.items():
                if isinstance(value, (dict, list)):
                    child_hint = _hint_from_key(key) or hint
                    child_port = _port_from_key(key)
                    if child_port is None:
                        child_port = fallback_port
                    walk(value, child_hint, child_port, depth + 1)
        elif isinstance(node, list):
            obj_id = id(node)
            if obj_id in seen_ids:
                return
            seen_ids.add(obj_id)
            for item in node:
                if isinstance(item, (dict, list)):
                    walk(item, hint, fallback_port, depth + 1)

    walk(root, None, None, 0)
    return rows


def _extract_json_documents(raw: Any) -> List[Any]:
    if isinstance(raw, (dict, list)):
        return [raw]
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", errors="replace")
    if not isinstance(raw, str):
        raise ValueError("No JSON payload found in plugin 277652 output")

    text = raw.strip()
    if not text:
        raise ValueError("No JSON payload found in plugin 277652 output")

    try:
        direct = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        direct = None
    else:
        if isinstance(direct, (dict, list)):
            return [direct]

    decoder = json.JSONDecoder()
    docs: List[Any] = []
    seen_keys = set()
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in "{[":
            try:
                obj, end = decoder.raw_decode(text, i)
            except (json.JSONDecodeError, ValueError):
                i += 1
                continue
            if isinstance(obj, (dict, list)):
                key = json.dumps(obj, sort_keys=True, default=str)
                if key not in seen_keys:
                    seen_keys.add(key)
                    docs.append(obj)
                i = end
                continue
        i += 1

    if not docs:
        raise ValueError("No JSON payload found in plugin 277652 output")
    return docs


def parse_277652(raw: Any) -> List[dict]:
    """Parse plugin 277652 (Target Cipher Inventory) output into algorithm rows.

    ``raw`` may be a dict/list, or a string containing JSON (possibly wrapped in
    prefix/suffix text or markdown fences, or several concatenated JSON
    documents). Unrecognized/empty payloads raise ValueError.
    """
    docs = _extract_json_documents(raw)

    rows: List[dict] = []
    seen = set()
    for doc in docs:
        for row in _collect_records(doc):
            key = tuple(row[name] for name in _ROW_KEYS)
            if key in seen:
                continue
            seen.add(key)
            rows.append(row)
    return rows


# ─── Parser dispatch ─────────────────────────────────────────────────────────

PARSERS: Dict[int, Callable[..., List[dict]]] = {
    298387: parse_298387,
    277652: parse_277652,
}


def get_parser(plugin_id: Any) -> Optional[Callable[..., List[dict]]]:
    """Return the parser for a plugin id, or None if no parser is registered."""
    try:
        pid = int(plugin_id)
    except (TypeError, ValueError):
        return None
    return PARSERS.get(pid)


def parse_inventory(plugin_id: Any, raw: Any) -> List[dict]:
    """Dispatch to the parser registered for ``plugin_id``.

    Raises ValueError if no parser is registered for the plugin id.
    """
    parser = get_parser(plugin_id)
    if parser is None:
        raise ValueError(f"No parser registered for plugin {plugin_id}")
    return parser(raw)
