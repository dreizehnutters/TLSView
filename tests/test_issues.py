"""Unit tests for testssl.sh 3.3dev quirks and the 25-issue pentest Report Issues aggregator."""

from __future__ import annotations

import datetime as dt
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REAL_FIXTURES = ROOT / "tests" / "fixtures" / "real"
BSI_POLICY = ROOT / "policies" / "bsi-tr-02102-2.json"

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.cli.issues import ISSUE_CATALOG, attach_report_issues
from src.cli.normalizer import normalize_scan_results
from src.cli.parser import parse_inputs
from src.cli.policy import apply_policy, load_policy

REF_TIME = dt.datetime(2026, 12, 22, 12, 0, 0, tzinfo=dt.timezone.utc)


class TestRealWorldQuirksAndReportIssues(unittest.TestCase):
    def test_stray_scanresult_item_and_non_tls_port_handling(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # Simulates testssl.sh 3.3dev stray DNS_HTTPS_rrecord + non-TLS port
            non_tls = Path(td) / "non_tls.json"
            non_tls.write_text(
                json.dumps(
                    {
                        "Invocation": "testssl.sh -E -p -S 10.0.0.99:4000",
                        "startTime": "1792661000",
                        "scanResult": [
                            {
                                "id": "DNS_HTTPS_rrecord",
                                "severity": "INFO",
                                "finding": "no resource record found",
                            },
                            {
                                "targetHost": "10.0.0.99",
                                "ip": "10.0.0.99",
                                "port": "4000",
                                "service": "Couldn't determine service, skipping all HTTP checks",
                                "protocols": [
                                    {"id": "SSLv2", "severity": "OK", "finding": "not offered"},
                                    {"id": "SSLv3", "severity": "OK", "finding": "not offered"},
                                    {"id": "TLS1", "severity": "INFO", "finding": "not offered"},
                                    {"id": "TLS1_1", "severity": "INFO", "finding": "not offered"},
                                    {"id": "TLS1_2", "severity": "MEDIUM", "finding": "not offered"},
                                    {"id": "TLS1_3", "severity": "LOW", "finding": "not offered"},
                                ],
                                "serverDefaults": [
                                    {
                                        "id": "scanProblem",
                                        "severity": "WARN",
                                        "finding": "Client problem: No server certificate could be retrieved.",
                                    }
                                ],
                                "vulnerabilities": [
                                    {
                                        "id": "CRIME_TLS",
                                        "severity": "WARN",
                                        "finding": "Check failed, couldn't connect",
                                    }
                                ],
                            },
                        ],
                        "scanTime": 12,
                    }
                ),
                encoding="utf-8",
            )
            pr = parse_inputs([str(non_tls)])
            self.assertEqual(len(pr.targets), 0)
            # Only 1 rejection (the non-TLS target), NOT an extra [unknown] for DNS_HTTPS_rrecord
            self.assertEqual(len(pr.rejected), 1)
            self.assertEqual(pr.rejected[0].target, "10.0.0.99:4000")
            self.assertIn("No TLS/SSL service detected", pr.rejected[0].reason)

    def test_per_cipher_dedup_and_report_issue_mapping(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "testssl33.json"
            cipher_rows = [
                {
                    "id": "cipher-tls1_x09",
                    "severity": "HIGH",
                    "finding": "TLSv1   x09     TLS_RSA_WITH_DES_CBC_SHA                          RSA        DES         56",
                },
                {
                    "id": "cipher-tls1_2_xc012",
                    "severity": "MEDIUM",
                    "finding": "TLSv1.2 xc012   TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA               ECDH 521   3DES        168",
                },
                {
                    "id": "cipher-tls1_2_x33",
                    "severity": "LOW",
                    "finding": "TLSv1.2 x33     TLS_DHE_RSA_WITH_AES_128_CBC_SHA                  DH 1024    AES         128",
                },
                {
                    "id": "cipher-tls1_3_x1303",
                    "severity": "OK",
                    "finding": "TLSv1.3 x1303   TLS_CHACHA20_POLY1305_SHA256                      ECDH 253   ChaCha20    256",
                },
                {
                    "id": "cipher-tls1_3_x1302",
                    "severity": "OK",
                    "finding": "TLSv1.3 x1302   TLS_AES_256_GCM_SHA384                            ECDH 253   AESGCM      256",
                },
            ]
            p.write_text(
                json.dumps(
                    {
                        "Invocation": "testssl.sh -E -p -h -S -P -U --mapping no-openssl 10.0.0.5:443",
                        "startTime": "1792661621",
                        "scanResult": [
                            {"id": "DNS_HTTPS_rrecord", "severity": "INFO", "finding": "no resource record found"},
                            {
                                "targetHost": "10.0.0.5",
                                "ip": "10.0.0.5",
                                "port": "443",
                                "rDNS": "legacy-app.corp.local.",
                                "service": "HTTP",
                                "protocols": [
                                    {"id": "SSLv2", "severity": "OK", "finding": "not offered"},
                                    {"id": "SSLv3", "severity": "OK", "finding": "not offered"},
                                    {"id": "TLS1", "severity": "LOW", "finding": "offered (deprecated)"},
                                    {"id": "TLS1_1", "severity": "INFO", "finding": "not offered"},
                                    {"id": "TLS1_2", "severity": "OK", "finding": "offered"},
                                    {"id": "TLS1_3", "severity": "OK", "finding": "offered with final"},
                                ],
                                # Duplicate cipher rows across serverPreferences and cipherTests
                                "serverPreferences": cipher_rows,
                                "cipherTests": cipher_rows,
                                "serverDefaults": [
                                    {"id": "cert_commonName", "severity": "OK", "finding": "legacy-app.corp.local"},
                                    {"id": "cert_subjectAltName", "severity": "HIGH", "finding": "No SAN, browsers are complaining"},
                                    {"id": "cert_trust", "severity": "HIGH", "finding": "certificate does not match supplied URI"},
                                    {"id": "cert_chain_of_trust", "severity": "CRITICAL", "finding": "failed (chain incomplete)."},
                                    {"id": "cert_signatureAlgorithm", "severity": "MEDIUM", "finding": "SHA1 with RSA"},
                                    {"id": "cert_keySize", "severity": "INFO", "finding": "RSA 2048 bits"},
                                    {"id": "cert_notBefore", "severity": "INFO", "finding": "2020-01-01 00:00"},
                                    {"id": "cert_notAfter", "severity": "CRITICAL", "finding": "2025-01-01 00:00"},
                                    {"id": "cert_expirationStatus", "severity": "CRITICAL", "finding": "expired"},
                                    {"id": "cert_extlifeSpan", "severity": "HIGH", "finding": "1827 days"},
                                    {"id": "cert_revocation", "severity": "HIGH", "finding": "Neither CRL nor OCSP URI provided"},
                                ],
                                "vulnerabilities": [
                                    {"id": "secure_client_renego", "severity": "HIGH", "finding": "VULNERABLE, DoS threat"},
                                    {"id": "CRIME_TLS", "severity": "WARN", "finding": "Check failed, couldn't connect"},
                                    {"id": "secure_renego", "severity": "WARN", "finding": "OpenSSL handshake didn't succeed"},
                                ],
                            },
                        ],
                        "scanTime": 40,
                    }
                ),
                encoding="utf-8",
            )

            pr = parse_inputs([str(p)])
            norm = normalize_scan_results(pr, reference_time=REF_TIME)
            attach_report_issues(norm.payload)

            self.assertEqual(len(norm.payload["meta"]["issueCatalog"]), 25)
            self.assertEqual(len(ISSUE_CATALOG), 25)

            t = norm.payload["targets"][0]
            self.assertEqual(t["rDNS"], "legacy-app.corp.local")
            # Deduplicated offeredCiphers (5 unique, not 10)
            self.assertEqual(len(t["offeredCiphers"]), 5)

            issue_ids = {i["id"]: i for i in t["reportIssues"]}
            expected_present = {
                "deprecated_protocols_tls",
                "short_key_lengths",
                "rc4_des",
                "triple_des",
                "sha1_md5",
                "short_dh_primes",
                "non_bsi_algorithms",
                "no_pfs",
                "client_initiated_renego",
                "cert_wrong_hostname",
                "cert_incomplete_chain",
                "cert_expired",
                "cert_missing_san",
                "cert_weak_signature",
                "cert_valid_too_long",
                "cert_no_crl_ocsp",
            }
            for eid in expected_present:
                self.assertIn(eid, issue_ids, f"Expected report issue {eid}")

            # Transient connection errors must NOT trigger false positives
            self.assertNotIn("deflate_compression", issue_ids)
            self.assertNotIn("secure_renego_missing", issue_ids)
            # Chain incomplete must NOT also trigger untrusted CA
            self.assertNotIn("cert_untrusted_ca", issue_ids)
            self.assertIn("ChaCha20-Poly1305", issue_ids["non_bsi_algorithms"]["evidence"])
            self.assertIn("DH 1024b", issue_ids["short_dh_primes"]["evidence"])

    @unittest.skipUnless(REAL_FIXTURES.exists(), "Local real-world fixtures directory not present")
    def test_real_fixtures_integration(self) -> None:
        pr = parse_inputs([str(REAL_FIXTURES)])
        norm = normalize_scan_results(pr, reference_time=REF_TIME)
        apply_policy(norm.payload, load_policy(BSI_POLICY))
        attach_report_issues(norm.payload)
        stats = norm.payload["meta"]["stats"]
        self.assertEqual(stats["filesScanned"], 137)
        self.assertEqual(stats["targetsAccepted"], 47)
        self.assertEqual(stats["rejectedCount"], 90)
        # Ensure all 47 accepted targets have structured reportIssues attached
        total_issues = sum(len(t["reportIssues"]) for t in norm.payload["targets"])
        self.assertGreater(total_issues, 150)

        # Verify distinct trust relationships across real-world fixtures
        statuses = {
            c["trustStatus"]
            for t in norm.payload["targets"]
            for c in t.get("certs", [])
        }
        self.assertIn("self_signed", statuses)
        self.assertIn("self_signed_ca_in_chain", statuses)
        self.assertIn("chain_incomplete", statuses)
        # Ensure self_signed_ca_in_chain is never conflated with leaf selfSigned
        for t in norm.payload["targets"]:
            for c in t.get("certs", []):
                if c["trustStatus"] == "self_signed_ca_in_chain":
                    self.assertFalse(c["selfSigned"])
                    self.assertTrue(c["selfSignedCaInChain"])


if __name__ == "__main__":
    unittest.main()
