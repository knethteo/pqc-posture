import unittest

import main


class ParseShorsOutputTests(unittest.TestCase):
    def test_real_format_groups_ciphers_by_service_and_port(self):
        raw = (
            "The TLS service on port 443/TLSv1.2 offers these ciphers "
            "vulnerable to Shor's:\n"
            "        TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA\n"
            "        TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256\n"
            "The TLS service on port 8443/TLSv1.3 offers these ciphers "
            "vulnerable to Shor's:\n"
            "        TLS_AES_256_GCM_SHA384\n"
        )
        services = main._parse_shors_output(raw)
        self.assertEqual(len(services), 2)

        first = services[0]
        self.assertEqual(
            first,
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
        second = services[1]
        self.assertEqual(second["service"], "HTTPS-Alt")
        self.assertEqual(second["port"], 8443)
        self.assertEqual(second["tls_version"], "TLSv1.3")
        self.assertEqual(second["display"], "HTTPS-Alt — port 8443 / TLSv1.3")
        self.assertEqual(second["ciphers"], ["TLS_AES_256_GCM_SHA384"])

    def test_compact_format_with_standalone_tls_version(self):
        raw = (
            "Port 22/tcp :\n"
            "  TLSv1.2\n"
            "  TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA\n"
            "  443/tcp :\n"
            "  SSL_RSA_WITH_RC4_128_SHA\n"
        )
        services = main._parse_shors_output(raw)
        self.assertEqual(len(services), 2)
        self.assertEqual(
            services[0],
            {
                "service": "SSH",
                "port": 22,
                "tls_version": "TLSv1.2",
                "display": "SSH — port 22 / TLSv1.2",
                "ciphers": ["TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"],
            },
        )
        self.assertEqual(services[1]["service"], "HTTPS")
        self.assertEqual(services[1]["port"], 443)
        self.assertIsNone(services[1]["tls_version"])
        self.assertEqual(services[1]["display"], "HTTPS — port 443")
        self.assertEqual(services[1]["ciphers"], ["SSL_RSA_WITH_RC4_128_SHA"])

    def test_inline_port_tls_version_and_unknown_port(self):
        raw = (
            "Port 12345/tcp TLSv1.2\n"
            "  TLS_AES_128_GCM_SHA256\n"
        )
        services = main._parse_shors_output(raw)
        self.assertEqual(len(services), 1)
        self.assertEqual(services[0]["service"], "Port 12345")
        self.assertEqual(services[0]["port"], 12345)
        self.assertEqual(services[0]["tls_version"], "TLSv1.2")
        self.assertEqual(services[0]["display"], "Port 12345 — port 12345 / TLSv1.2")

    def test_cipher_without_header_uses_unknown_service(self):
        services = main._parse_shors_output("  TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256\n")
        self.assertEqual(len(services), 1)
        self.assertEqual(services[0]["service"], "Unknown service")
        self.assertIsNone(services[0]["port"])
        self.assertIsNone(services[0]["tls_version"])
        self.assertEqual(services[0]["display"], "Unknown service")
        self.assertEqual(
            services[0]["ciphers"], ["TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"]
        )

    def test_empty_output(self):
        self.assertEqual(main._parse_shors_output(""), [])
        self.assertEqual(main._parse_shors_output("   \n\n"), [])


if __name__ == "__main__":
    unittest.main()
