import unittest

import pqc_parsers
from pqc_parsers import (
    PARSERS,
    PORT_SERVICES,
    classify_algorithm,
    classify_algorithm_with_notes,
    get_parser,
    parse_277652,
    parse_298387,
    parse_inventory,
)


ROW_KEYS = (
    "protocol", "port", "protocol_version", "algorithm_role",
    "algorithm", "source_field", "quantum_classification", "notes",
)


class Parse298387Tests(unittest.TestCase):
    def test_real_format(self):
        raw = (
            "The TLS service on port 443/TLSv1.2 offers these ciphers "
            "vulnerable to Shor's:\n"
            "        TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA\n"
            "        TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256\n"
            "The TLS service on port 8443/TLSv1.3 offers these ciphers "
            "vulnerable to Shor's:\n"
            "        TLS_AES_256_GCM_SHA384\n"
        )
        services = parse_298387(raw)
        self.assertEqual(len(services), 2)
        self.assertEqual(
            services[0],
            {
                "service": "HTTPS",
                "port": 443,
                "tls_version": "TLSv1.2",
                "display": "HTTPS — port 443 / TLSv1.2",
                "ciphers": [
                    "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
                    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                ],
            },
        )
        self.assertEqual(services[1]["service"], "HTTPS-Alt")
        self.assertEqual(services[1]["port"], 8443)
        self.assertEqual(services[1]["tls_version"], "TLSv1.3")
        self.assertEqual(services[1]["ciphers"], ["TLS_AES_256_GCM_SHA384"])

    def test_compact_format_and_unknown_service(self):
        raw = (
            "Port 22/tcp :\n"
            "  TLSv1.2\n"
            "  TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA\n"
            "Port 12345/tcp TLSv1.2\n"
            "  TLS_AES_128_GCM_SHA256\n"
        )
        services = parse_298387(raw)
        self.assertEqual(len(services), 2)
        self.assertEqual(services[0]["service"], "SSH")
        self.assertEqual(services[0]["port"], 22)
        self.assertEqual(services[0]["tls_version"], "TLSv1.2")
        self.assertEqual(services[0]["display"], "SSH — port 22 / TLSv1.2")
        self.assertEqual(services[1]["service"], "Port 12345")
        self.assertEqual(services[1]["display"], "Port 12345 — port 12345 / TLSv1.2")

        orphan = parse_298387("  TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256\n")
        self.assertEqual(orphan[0]["service"], "Unknown service")
        self.assertIsNone(orphan[0]["port"])
        self.assertEqual(orphan, parse_298387("  TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256\n"))

    def test_empty_and_port_services(self):
        self.assertEqual(parse_298387(""), [])
        self.assertEqual(parse_298387("   \n\n"), [])
        self.assertEqual(PORT_SERVICES[443], "HTTPS")
        self.assertEqual(PORT_SERVICES[22], "SSH")
        self.assertEqual(PORT_SERVICES[8443], "HTTPS-Alt")


class ClassifyAlgorithmTests(unittest.TestCase):
    def test_pqc_only(self):
        for alg in (
            "ML-KEM-768", "MLKEM1024", "Kyber768", "ML-DSA-65", "Dilithium3",
            "SLH-DSA-SHA2-128F", "SPHINCS+-SHA2-256f", "Falcon-512",
            "XMSS-SHA256", "HQC-128", "Classic McEliece 348864", "BIKE-L1",
            "LMS", "FIPS 203", "FIPS 204", "FIPS 205", "FIPS 206",
            "X-Wing",
        ):
            with self.subTest(alg=alg):
                self.assertEqual(classify_algorithm(alg), "pqc")

    def test_pqc_hybrid(self):
        for alg in (
            "X25519MLKEM768",
            "SecP256r1MLKEM768",
            "sntrup761x25519",
            "sntrup761x25519-sha512@openssh.com",
            "mlkem768x25519-sha256",
            "MLKEM768X25519",
        ):
            with self.subTest(alg=alg):
                self.assertEqual(classify_algorithm(alg), "pqc-hybrid")

    def test_classical_asymmetric(self):
        for alg in (
            "RSA", "ECDHE", "ECDSA", "DH", "DHE", "Ed25519", "X25519",
            "ssh-ed25519", "diffie-hellman-group14-sha256", "ssh-rsa",
            "rsa-sha2-512", "ecdsa-sha2-nistp256", "secp256r1", "P-256",
            "brainpoolP256r1", "curve25519-sha256@libssh.org",
        ):
            with self.subTest(alg=alg):
                self.assertEqual(classify_algorithm(alg), "classical-asymmetric")

    def test_symmetric(self):
        for alg in (
            "AES_256_GCM", "ChaCha20", "aes256-gcm@openssh.com",
            "chacha20-poly1305@openssh.com", "AES-128-CBC", "Camellia-256",
            "ARIA-256", "SEED-CBC", "aes256-ctr",
        ):
            with self.subTest(alg=alg):
                self.assertEqual(classify_algorithm(alg), "symmetric")

    def test_hash(self):
        for alg in (
            "SHA384", "SHA-256", "SHA256", "hmac-sha2-256",
            "umac-128-etm@openssh.com", "POLY1305", "HMAC-SHA256",
            "SHA3-256", "SHA-512", "GCM", "CCM",
        ):
            with self.subTest(alg=alg):
                self.assertEqual(classify_algorithm(alg), "hash")

    def test_weak(self):
        for alg in (
            "MD5", "SHA1", "SHA-1", "hmac-md5", "hmac-sha1", "DES",
            "3DES", "DES-CBC", "3DES_EDE_CBC", "RC4", "RC4_128",
            "Blowfish", "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
            "TLS_RSA_WITH_NULL_SHA", "SHA",
        ):
            with self.subTest(alg=alg):
                self.assertEqual(classify_algorithm(alg), "weak")

    def test_unknown(self):
        for alg in ("gibberish", "FOOBAR_123", "", None):
            with self.subTest(alg=alg):
                self.assertEqual(classify_algorithm(alg), "unknown")

    def test_role_context(self):
        cases = [
            ("AES_256_GCM", "cipher", "symmetric"),
            ("ECDHE", "cipher", "unknown"),
            ("3DES", "cipher", "weak"),
            ("X25519MLKEM768", "cipher", "pqc-hybrid"),
            ("aes256-gcm@openssh.com", "ssh_cipher", "symmetric"),
            ("chacha20-poly1305@openssh.com", "ssh_cipher", "symmetric"),
            ("3des-cbc", "ssh_cipher", "weak"),
            ("SHA-256", "hash", "hash"),
            ("SHA1", "hash", "weak"),
            ("MD5", "hash", "weak"),
            ("RSA", "hash", "unknown"),
            ("hmac-sha2-256", "ssh_mac", "hash"),
            ("hmac-sha1", "ssh_mac", "weak"),
            ("GCM", "mac", "hash"),
            ("MD5", "mac", "weak"),
            ("RSA", "key_exchange", "classical-asymmetric"),
            ("ECDHE", "authentication", "classical-asymmetric"),
            ("secp256r1", "curve_group", "classical-asymmetric"),
            ("X25519MLKEM768", "key_exchange", "pqc-hybrid"),
            ("ML-KEM-768", "key_exchange", "pqc"),
            ("ML-KEM-768", "ssh_key_exchange", "pqc"),
            ("AES_256_GCM", "key_exchange", "unknown"),
            ("RSA", "ssh_host_key", "classical-asymmetric"),
            ("sha256", "key_exchange", "unknown"),
            ("AES_256_GCM", "unknown-role", "symmetric"),
        ]
        for alg, role, expected in cases:
            with self.subTest(alg=alg, role=role):
                self.assertEqual(classify_algorithm(alg, role), expected)

    def test_notes(self):
        expected_notes = {
            "pqc": "Post-quantum algorithm",
            "pqc-hybrid": "Hybrid: includes PQC plus classical fallback",
            "classical-asymmetric": "Classical public-key — vulnerable to Shor's algorithm",
            "weak": "Weak/deprecated cryptography",
            "symmetric": "Symmetric — not broken by Shor; Grover reduces effective strength",
            "hash": "Hash function",
            "unknown": "Unrecognized algorithm",
        }
        samples = {
            "pqc": "ML-KEM-768",
            "pqc-hybrid": "X25519MLKEM768",
            "classical-asymmetric": "RSA",
            "weak": "MD5",
            "symmetric": "AES_256_GCM",
            "hash": "SHA384",
            "unknown": "gibberish",
        }
        for category, sample in samples.items():
            cls, note = classify_algorithm_with_notes(sample)
            self.assertEqual(cls, category)
            self.assertEqual(note, expected_notes[category])
            self.assertEqual(classify_algorithm(sample), category)


class Parse277652DocumentedShapeTests(unittest.TestCase):
    def test_documented_tls_and_ssh_shape(self):
        raw = {
            "tls": [{
                "Encaps": "TLSv1.3",
                "Port": 443,
                "Curve Group": "X25519MLKEM768",
                "Ciphersuite": "TLS_AES_256_GCM_SHA384",
            }],
            "ssh": [{
                "Proto": "SSH-2.0",
                "Port": 22,
                "Name": "sntrup761x25519-sha512@openssh.com",
            }],
        }
        rows = parse_277652(raw)
        self.assertEqual(len(rows), 4)
        for row in rows:
            self.assertEqual(tuple(row.keys()), ROW_KEYS)

        self.assertEqual(
            rows[0],
            {
                "protocol": "TLS",
                "port": 443,
                "protocol_version": "TLSv1.3",
                "algorithm_role": "key_exchange",
                "algorithm": "X25519MLKEM768",
                "source_field": "Curve Group",
                "quantum_classification": "pqc-hybrid",
                "notes": "Hybrid: includes PQC plus classical fallback",
            },
        )
        self.assertEqual(rows[1]["algorithm_role"], "cipher")
        self.assertEqual(rows[1]["algorithm"], "AES_256_GCM")
        self.assertEqual(rows[1]["source_field"], "Ciphersuite")
        self.assertEqual(rows[1]["quantum_classification"], "symmetric")
        self.assertEqual(rows[2]["algorithm_role"], "hash")
        self.assertEqual(rows[2]["algorithm"], "SHA384")
        self.assertEqual(rows[2]["quantum_classification"], "hash")
        self.assertEqual(
            rows[3],
            {
                "protocol": "SSH",
                "port": 22,
                "protocol_version": "SSH-2.0",
                "algorithm_role": "ssh_key_exchange",
                "algorithm": "sntrup761x25519-sha512@openssh.com",
                "source_field": "Name",
                "quantum_classification": "pqc-hybrid",
                "notes": "Hybrid: includes PQC plus classical fallback",
            },
        )


class Parse277652InputFormatsTests(unittest.TestCase):
    def test_lowercase_keys_string_ports_fenced_text(self):
        text = (
            "Plugin 277652 output follows:\n"
            "```json\n"
            '{"TLS": [{"encaps": "TLSv1.3", "port": "443/tcp", '
            '"curve_group": "ML-KEM-768", '
            '"cipher_suite": "TLS_AES_128_GCM_SHA256"}], '
            '"SSH": [{"proto": "SSH-2.0", "port": "22/tcp", '
            '"algorithm": "mlkem768x25519-sha256"}]}\n'
            "```\n"
            "end of output\n"
        )
        rows = parse_277652(text)
        self.assertEqual(len(rows), 4)
        self.assertEqual(rows[0]["protocol"], "TLS")
        self.assertEqual(rows[0]["port"], 443)
        self.assertEqual(rows[0]["protocol_version"], "TLSv1.3")
        self.assertEqual(rows[0]["algorithm_role"], "key_exchange")
        self.assertEqual(rows[0]["algorithm"], "ML-KEM-768")
        self.assertEqual(rows[0]["quantum_classification"], "pqc")
        self.assertEqual(rows[1]["algorithm_role"], "cipher")
        self.assertEqual(rows[1]["algorithm"], "AES_128_GCM")
        self.assertEqual(rows[1]["quantum_classification"], "symmetric")
        self.assertEqual(rows[2]["algorithm"], "SHA256")
        self.assertEqual(rows[2]["quantum_classification"], "hash")
        self.assertEqual(rows[3]["protocol"], "SSH")
        self.assertEqual(rows[3]["port"], 22)
        self.assertEqual(rows[3]["protocol_version"], "SSH-2.0")
        self.assertEqual(rows[3]["algorithm_role"], "ssh_key_exchange")
        self.assertEqual(rows[3]["quantum_classification"], "pqc-hybrid")

    def test_multiple_concatenated_json_documents(self):
        text = (
            '{"tls": [{"Port": 443, "Curve Group": "ML-KEM-768"}]}'
            '{"ssh": [{"Port": 22, "Name": "ssh-ed25519"}]}'
        )
        rows = parse_277652(text)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["protocol"], "TLS")
        self.assertEqual(rows[0]["port"], 443)
        self.assertEqual(rows[0]["algorithm"], "ML-KEM-768")
        self.assertEqual(rows[1]["protocol"], "SSH")
        self.assertEqual(rows[1]["algorithm"], "ssh-ed25519")

    def test_top_level_list_and_raw_list_input(self):
        record = {"Encaps": "TLSv1.3", "Port": 443, "Curve Group": "X25519MLKEM768"}
        rows_from_dict = parse_277652({"tls": [record]})
        rows_from_list = parse_277652([record])
        rows_from_text = parse_277652('[{"Encaps": "TLSv1.3", "Port": 443, '
                                      '"Curve Group": "X25519MLKEM768"}]')
        self.assertEqual(rows_from_dict, rows_from_list)
        self.assertEqual(rows_from_list, rows_from_text)
        self.assertEqual(rows_from_list[0]["algorithm_role"], "key_exchange")

    def test_port_mapping_dict_and_nested_keys(self):
        mapping = {
            "443/tcp": {"Encaps": "TLSv1.3", "Curve Group": "X25519MLKEM768"},
            "22/tcp": {"Proto": "SSH-2.0", "Name": "ssh-ed25519"},
        }
        rows = parse_277652(mapping)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["protocol"], "TLS")
        self.assertEqual(rows[0]["port"], 443)
        self.assertEqual(rows[1]["protocol"], "SSH")
        self.assertEqual(rows[1]["port"], 22)

        nested = {"result": {"inventory": {"tls": [{
            "Encaps": "TLSv1.3", "Port": 443, "Curve Group": "ML-KEM-768",
        }]}}}
        rows = parse_277652(nested)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["algorithm"], "ML-KEM-768")


class Parse277652CiphersuiteTests(unittest.TestCase):
    def test_tls12_decomposition(self):
        raw = [{
            "Encaps": "TLSv1.2",
            "Port": 443,
            "Ciphersuite": "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        }]
        rows = parse_277652(raw)
        self.assertEqual(
            [(r["algorithm_role"], r["algorithm"], r["quantum_classification"]) for r in rows],
            [
                ("key_exchange", "ECDHE", "classical-asymmetric"),
                ("authentication", "RSA", "classical-asymmetric"),
                ("cipher", "AES_256_GCM", "symmetric"),
                ("hash", "SHA384", "hash"),
            ],
        )
        for row in rows:
            self.assertEqual(row["protocol"], "TLS")
            self.assertEqual(row["port"], 443)
            self.assertEqual(row["protocol_version"], "TLSv1.2")
            self.assertEqual(row["source_field"], "Ciphersuite")

    def test_tls12_suite_with_sha1_trailing_token(self):
        rows = parse_277652([{
            "Port": 443,
            "Ciphersuite": "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
        }])
        self.assertEqual(
            [(r["algorithm_role"], r["algorithm"], r["quantum_classification"]) for r in rows],
            [
                ("key_exchange", "ECDHE", "classical-asymmetric"),
                ("authentication", "RSA", "classical-asymmetric"),
                ("cipher", "AES_256_CBC", "symmetric"),
                ("hash", "SHA", "weak"),
            ],
        )

    def test_tls12_single_prefix_token_rsa(self):
        rows = parse_277652([{
            "Encaps": "TLSv1.2",
            "Port": 443,
            "Ciphersuite": "TLS_RSA_WITH_AES_128_CBC_SHA256",
        }])
        self.assertEqual(
            [(r["algorithm_role"], r["algorithm"]) for r in rows],
            [
                ("key_exchange", "RSA"),
                ("cipher", "AES_128_CBC"),
                ("hash", "SHA256"),
            ],
        )

    def test_tls13_suite_without_with_clause(self):
        rows = parse_277652([{
            "Encaps": "TLSv1.3",
            "Port": 443,
            "Ciphersuite": "TLS_AES_256_GCM_SHA384",
        }])
        self.assertEqual(
            [(r["algorithm_role"], r["algorithm"], r["quantum_classification"]) for r in rows],
            [
                ("cipher", "AES_256_GCM", "symmetric"),
                ("hash", "SHA384", "hash"),
            ],
        )

    def test_tls13_chacha_suite(self):
        rows = parse_277652([{
            "Encaps": "TLSv1.3",
            "Port": 443,
            "Ciphersuite": "TLS_CHACHA20_POLY1305_SHA256",
        }])
        self.assertEqual(
            [(r["algorithm_role"], r["algorithm"], r["quantum_classification"]) for r in rows],
            [
                ("cipher", "CHACHA20_POLY1305", "symmetric"),
                ("hash", "SHA256", "hash"),
            ],
        )

    def test_unrecognized_ciphersuite_single_row(self):
        rows = parse_277652([{
            "Encaps": "TLSv1.2",
            "Port": 443,
            "Ciphersuite": "TLS_FALLBACK_SCSV",
        }])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["algorithm_role"], "ciphersuite")
        self.assertEqual(rows[0]["algorithm"], "TLS_FALLBACK_SCSV")
        self.assertEqual(rows[0]["source_field"], "Ciphersuite")
        self.assertEqual(rows[0]["quantum_classification"], "unknown")

        rows = parse_277652([{"Port": 443, "Ciphersuite": "CUSTOM_SUITE_XYZ"}])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["algorithm_role"], "ciphersuite")
        self.assertEqual(rows[0]["quantum_classification"], "unknown")

    def test_curve_group_before_ciphersuite_rows(self):
        rows = parse_277652([{
            "Encaps": "TLSv1.3",
            "Port": 443,
            "Curve Group": "X25519MLKEM768",
            "Ciphersuite": "TLS_AES_256_GCM_SHA384",
        }])
        self.assertEqual(
            [(r["algorithm_role"], r["algorithm"], r["source_field"]) for r in rows],
            [
                ("key_exchange", "X25519MLKEM768", "Curve Group"),
                ("cipher", "AES_256_GCM", "Ciphersuite"),
                ("hash", "SHA384", "Ciphersuite"),
            ],
        )


class Parse277652SshTests(unittest.TestCase):
    def test_ssh_role_inference_and_classification(self):
        cases = [
            ("ssh-rsa", "ssh_host_key", "classical-asymmetric"),
            ("rsa-sha2-512", "ssh_host_key", "classical-asymmetric"),
            ("ecdsa-sha2-nistp256", "ssh_host_key", "classical-asymmetric"),
            ("ssh-ed25519", "ssh_host_key", "classical-asymmetric"),
            ("sk-ssh-ed25519@openssh.com", "ssh_host_key", "classical-asymmetric"),
            ("diffie-hellman-group14-sha256", "ssh_key_exchange", "classical-asymmetric"),
            ("curve25519-sha256@libssh.org", "ssh_key_exchange", "classical-asymmetric"),
            ("ecdh-sha2-nistp256", "ssh_key_exchange", "classical-asymmetric"),
            ("sntrup761x25519-sha512@openssh.com", "ssh_key_exchange", "pqc-hybrid"),
            ("mlkem768x25519-sha256", "ssh_key_exchange", "pqc-hybrid"),
            ("mlkem768", "ssh_key_exchange", "pqc"),
            ("aes256-gcm@openssh.com", "ssh_cipher", "symmetric"),
            ("chacha20-poly1305@openssh.com", "ssh_cipher", "symmetric"),
            ("aes128-ctr", "ssh_cipher", "symmetric"),
            ("3des-cbc", "ssh_cipher", "weak"),
            ("hmac-sha2-256", "ssh_mac", "hash"),
            ("umac-64-etm@openssh.com", "ssh_mac", "hash"),
            ("hmac-sha1", "ssh_mac", "weak"),
            ("something-unknown", "ssh_algorithm", "unknown"),
        ]
        raw = [{
            "Proto": "SSH-2.0",
            "Port": 22,
            "Name": [name for name, _, _ in cases],
        }]
        rows = parse_277652(raw)
        self.assertEqual(len(rows), len(cases))
        for row, (name, role, classification) in zip(rows, cases):
            with self.subTest(name=name):
                self.assertEqual(row["protocol"], "SSH")
                self.assertEqual(row["port"], 22)
                self.assertEqual(row["protocol_version"], "SSH-2.0")
                self.assertEqual(row["algorithm"], name)
                self.assertEqual(row["source_field"], "Name")
                self.assertEqual(row["algorithm_role"], role)
                self.assertEqual(row["quantum_classification"], classification)

    def test_ssh_multiple_records_order(self):
        raw = {"ssh": [
            {"Proto": "SSH-2.0", "Port": 22, "Name": "ssh-ed25519"},
            {"Proto": "SSH-2.0", "Port": 2222, "Name": "aes256-ctr"},
        ]}
        rows = parse_277652(raw)
        self.assertEqual([r["algorithm"] for r in rows], ["ssh-ed25519", "aes256-ctr"])
        self.assertEqual([r["port"] for r in rows], [22, 2222])


class Parse277652EdgeCasesTests(unittest.TestCase):
    def test_invalid_json_raises_value_error(self):
        for raw in ("not json at all", "", "   \n", "null"):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError) as ctx:
                    parse_277652(raw)
                self.assertIn("No JSON payload found", str(ctx.exception))

    def test_valid_json_empty_returns_empty_list(self):
        for raw in ("{}", "[]", '{"tls": [], "ssh": []}', {"tls": []}, []):
            with self.subTest(raw=raw):
                self.assertEqual(parse_277652(raw), [])

    def test_records_without_algorithm_fields_skipped(self):
        raw = {"tls": [
            {"Encaps": "TLSv1.3", "Port": 443},
            {"Encaps": "TLSv1.3", "Port": 443, "Curve Group": "", "Ciphersuite": "   "},
            {"Curve Group": "ML-KEM-768"},
        ]}
        rows = parse_277652(raw)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["algorithm"], "ML-KEM-768")

    def test_malformed_entries_skipped(self):
        raw = [
            None, "string", 123, [], {"Port": 443},
            {"Port": 443, "Encaps": "TLSv1.3", "Curve Group": {"nested": "bad"}},
            {"Port": 443, "Encaps": "TLSv1.3", "Curve Group": ["ML-KEM-768", None, ""]},
        ]
        rows = parse_277652(raw)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["algorithm"], "ML-KEM-768")
        self.assertEqual(rows[0]["port"], 443)

    def test_dedupe_preserves_first_occurrence(self):
        raw = [
            {"Port": 443, "Encaps": "TLSv1.3", "Curve Group": "ML-KEM-768"},
            {"Port": 443, "Encaps": "TLSv1.3", "Curve Group": "ML-KEM-768"},
            {"Port": 443, "Encaps": "TLSv1.3", "Curve Group": "X25519MLKEM768"},
        ]
        rows = parse_277652(raw)
        self.assertEqual(
            [r["algorithm"] for r in rows],
            ["ML-KEM-768", "X25519MLKEM768"],
        )

        text = (
            '{"tls": [{"Port": 443, "Curve Group": "ML-KEM-768"}]}'
            '{"tls": [{"Port": 443, "Curve Group": "ML-KEM-768"}]}'
        )
        rows = parse_277652(text)
        self.assertEqual(len(rows), 1)

    def test_port_coercion(self):
        cases = [
            (443, 443),
            ("443", 443),
            ("443/tcp", 443),
            (None, None),
            ("bad", None),
        ]
        for raw_port, expected in cases:
            with self.subTest(raw_port=raw_port):
                rows = parse_277652([{
                    "Port": raw_port,
                    "Curve Group": "ML-KEM-768",
                }])
                self.assertEqual(rows[0]["port"], expected)

    def test_tls_record_name_field_not_treated_as_ssh(self):
        raw = [{
            "Port": 443,
            "Name": "TLS_RSA_WITH_AES_128_GCM_SHA256",
            "Ciphersuite": "TLS_AES_256_GCM_SHA384",
        }]
        rows = parse_277652(raw)
        self.assertTrue(all(r["protocol"] == "TLS" for r in rows))
        self.assertEqual([r["algorithm_role"] for r in rows], ["cipher", "hash"])


class DispatchTests(unittest.TestCase):
    def test_registry_contents(self):
        self.assertEqual(set(PARSERS.keys()), {298387, 277652})
        self.assertIs(get_parser(298387), parse_298387)
        self.assertIs(get_parser(277652), parse_277652)
        self.assertIs(get_parser("277652"), parse_277652)
        self.assertIsNone(get_parser(999999))
        self.assertIsNone(get_parser("not-a-plugin"))

    def test_parse_inventory_dispatch(self):
        shors_raw = (
            "The TLS service on port 443/TLSv1.2 offers these ciphers "
            "vulnerable to Shor's:\n"
            "        TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA\n"
        )
        self.assertEqual(parse_inventory(298387, shors_raw), parse_298387(shors_raw))

        inventory_raw = {
            "tls": [{"Encaps": "TLSv1.3", "Port": 443, "Curve Group": "ML-KEM-768"}],
        }
        self.assertEqual(
            parse_inventory(277652, inventory_raw), parse_277652(inventory_raw)
        )

    def test_parse_inventory_unknown_plugin_raises(self):
        with self.assertRaises(ValueError) as ctx:
            parse_inventory(999999, "anything")
        self.assertEqual(str(ctx.exception), "No parser registered for plugin 999999")


class Parse298387RealSshTests(unittest.TestCase):
    def test_real_ssh_format(self):
        raw = (
            "The SSH service on port 22 offers these ciphers vulnerable to Shor's:\n"
            "\tdiffie-hellman-group-exchange-sha256\n"
            "\tcurve25519-sha256\n"
            "\tecdh-sha2-nistp256\n"
            "\tsntrup761x25519-sha512@openssh.com\n"
        )
        services = parse_298387(raw)
        self.assertEqual(len(services), 1)
        self.assertEqual(services[0]["service"], "SSH")
        self.assertEqual(services[0]["port"], 22)
        self.assertIsNone(services[0]["tls_version"])
        self.assertEqual(services[0]["display"], "SSH — port 22")
        self.assertEqual(
            services[0]["ciphers"],
            [
                "diffie-hellman-group-exchange-sha256",
                "curve25519-sha256",
                "ecdh-sha2-nistp256",
                "sntrup761x25519-sha512@openssh.com",
            ],
        )


class Parse277652RealSchemaTests(unittest.TestCase):
    """Real plugin 277652 output observed in the k8s lab (2026-12-31)."""

    REAL_SSH = [
        {
            "ports": [
                {
                    "ciphers": [
                        {"name": "diffie-hellman-group-exchange-sha256", "type": "key exchange"},
                        {"name": "curve25519-sha256", "type": "key exchange"},
                        {"name": "sntrup761x25519-sha512@openssh.com", "type": "key exchange"},
                        {"name": "ssh-ed25519", "type": "host auth"},
                        {"name": "rsa-sha2-512", "type": "host auth"},
                        {"name": "aes128-gcm@openssh.com", "type": "encryption"},
                        {"name": "chacha20-poly1305@openssh.com", "type": "encryption"},
                        {"name": "hmac-sha2-256", "type": "message auth"},
                        {"name": "hmac-sha1", "type": "message auth"},
                    ],
                    "port": "22",
                }
            ],
            "proto": "SSH",
        }
    ]

    def test_real_ssh_output(self):
        rows = parse_277652(self.REAL_SSH)
        self.assertEqual(len(rows), 9)
        self.assertTrue(all(r["protocol"] == "SSH" and r["port"] == 22 for r in rows))
        by_name = {r["algorithm"]: r for r in rows}
        self.assertEqual(
            by_name["curve25519-sha256"]["algorithm_role"], "ssh_key_exchange"
        )
        self.assertEqual(
            by_name["sntrup761x25519-sha512@openssh.com"]["quantum_classification"],
            "pqc-hybrid",
        )
        self.assertEqual(by_name["ssh-ed25519"]["algorithm_role"], "ssh_host_key")
        self.assertEqual(
            by_name["ssh-ed25519"]["quantum_classification"], "classical-asymmetric"
        )
        self.assertEqual(
            by_name["aes128-gcm@openssh.com"]["algorithm_role"], "ssh_cipher"
        )
        self.assertEqual(
            by_name["aes128-gcm@openssh.com"]["quantum_classification"], "symmetric"
        )
        self.assertEqual(by_name["hmac-sha2-256"]["algorithm_role"], "ssh_mac")
        self.assertEqual(by_name["hmac-sha2-256"]["quantum_classification"], "hash")
        self.assertEqual(by_name["hmac-sha1"]["quantum_classification"], "weak")
        self.assertTrue(all(r["source_field"] == "Name" for r in rows))

    def test_real_ssh_output_as_json_text(self):
        import json
        rows = parse_277652(json.dumps(self.REAL_SSH, indent=2))
        self.assertEqual(len(rows), 9)

    def test_real_tls_like_shape(self):
        # The lab scan did not expose a TLS record; verify the same real
        # proto/ports/ciphers schema handling for a TLS-shaped payload.
        data = [
            {
                "proto": "TLS",
                "ports": [
                    {
                        "port": "443",
                        "encaps": "TLSv1.3",
                        "ciphers": [
                            {"name": "TLS_AES_256_GCM_SHA384", "type": "encryption"},
                        ],
                        "curves": [
                            {"name": "X25519MLKEM768", "type": "key exchange"},
                        ],
                    }
                ],
            }
        ]
        rows = parse_277652(data)
        names = {r["algorithm"]: r for r in rows}
        self.assertIn("AES_256_GCM", names)
        self.assertIn("SHA384", names)
        self.assertEqual(names["AES_256_GCM"]["protocol"], "TLS")
        self.assertEqual(names["AES_256_GCM"]["port"], 443)
        self.assertEqual(names["AES_256_GCM"]["protocol_version"], "TLSv1.3")
        self.assertEqual(names["AES_256_GCM"]["algorithm_role"], "cipher")
        self.assertEqual(names["AES_256_GCM"]["quantum_classification"], "symmetric")
        self.assertEqual(names["SHA384"]["algorithm_role"], "hash")
        self.assertEqual(names["X25519MLKEM768"]["algorithm_role"], "key_exchange")
        self.assertEqual(names["X25519MLKEM768"]["quantum_classification"], "pqc-hybrid")


if __name__ == "__main__":
    unittest.main()
