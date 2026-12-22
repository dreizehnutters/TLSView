"""Unit tests for TLSView compliance policy evaluation (e.g. BSI TR-02102-2)."""

from __future__ import annotations

import datetime as dt
import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"
SYNTHETIC_FIXTURES = sorted(
    str(p) for p in FIXTURES.iterdir() if p.is_file() and p.suffix.lower() in {".json", ".jsonl"}
)
BSI_POLICY = ROOT / "policies" / "bsi-tr-02102-2.json"

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.cli.normalizer import normalize_scan_results
from src.cli.parser import parse_inputs
from src.cli.policy import apply_policy, load_policy
import tlsview

REF_TIME = dt.datetime(2026, 12, 16, 12, 0, 0, tzinfo=dt.timezone.utc)


class TestPolicyEvaluation(unittest.TestCase):
    def test_no_policy_falls_back_to_testssl_evaluation(self) -> None:
        pr = parse_inputs([str(FIXTURES / "pretty_single.json")])
        norm = normalize_scan_results(pr, reference_time=REF_TIME)
        self.assertNotIn("policy", norm.payload["meta"])
        t = norm.payload["targets"][0]
        self.assertNotIn("policyStatus", t)
        tls1 = next(f for f in t["findings"] if f["baseId"] == "TLS1")
        self.assertEqual(tls1["severity"], "LOW")

    def test_bsi_policy_elevates_legacy_protocols_and_passes_modern_target(self) -> None:
        pr = parse_inputs([str(FIXTURES / "pretty_multi.json")])
        norm = normalize_scan_results(pr, reference_time=REF_TIME)
        policy = load_policy(BSI_POLICY)
        apply_policy(norm.payload, policy)

        meta_pol = norm.payload["meta"]["policy"]
        self.assertEqual(meta_pol["name"], "BSI TR-02102-2")
        self.assertEqual(meta_pol["compliantTargets"], 1)
        self.assertEqual(meta_pol["nonCompliantTargets"], 2)

        by_key = {t["key"]: t for t in norm.payload["targets"]}

        # modern.corp.local: TLS 1.2 + TLS 1.3 + EC 256 SHA256 -> PASS
        modern = by_key["modern.corp.local:443"]
        self.assertEqual(modern["policyStatus"], "PASS")
        self.assertEqual(modern["policyViolations"], 0)

        # mail.corp.local:25/smtp offers TLS 1.0 (testssl LOW) -> elevated to HIGH by BSI
        mail = by_key["mail.corp.local:25/smtp"]
        self.assertEqual(mail["policyStatus"], "FAIL")
        tls1 = next(f for f in mail["findings"] if f["baseId"] == "TLS1")
        self.assertEqual(tls1["severity"], "HIGH")
        self.assertEqual(tls1["originalSeverity"], "LOW")
        self.assertEqual(tls1["policyVerdict"], "FAIL")
        # RSA 2048 < 3072 recommended -> emits policy_cert_key_recommended
        rec = next(f for f in mail["findings"] if f["baseId"] == "policy_cert_key_recommended")
        self.assertEqual(rec["severity"], "LOW")

        # legacy-printer: SSLv2, SSLv3, TLS 1.0, missing TLS 1.2/1.3, expired weak RSA 1024 SHA1
        printer = by_key["legacy-printer.corp.local:443"]
        self.assertEqual(printer["policyStatus"], "FAIL")
        req = next(f for f in printer["findings"] if f["baseId"] == "policy_required_protocol")
        self.assertEqual(req["severity"], "HIGH")

    def test_bsi_cipher_and_curve_allowlist_evaluation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            scan = Path(td) / "ciphers.json"
            scan.write_text(
                json.dumps(
                    [
                        {"id": "TLS1_2", "ip": "srv.local/10.0.0.2", "port": "443", "severity": "OK", "finding": "offered"},
                        {"id": "TLS1_3", "ip": "srv.local/10.0.0.2", "port": "443", "severity": "OK", "finding": "offered with final"},
                        {"id": "FS", "ip": "srv.local/10.0.0.2", "port": "443", "severity": "OK", "finding": "offered"},
                        {
                            "id": "FS_ciphers",
                            "ip": "srv.local/10.0.0.2",
                            "port": "443",
                            "severity": "INFO",
                            "finding": "ECDHE-RSA-AES256-GCM-SHA384 ECDHE-RSA-CAMELLIA128-SHA256 ECDHE-RSA-AES128-SHA",
                        },
                        {
                            "id": "FS_ECDHE_curves",
                            "ip": "srv.local/10.0.0.2",
                            "port": "443",
                            "severity": "OK",
                            "finding": "prime256v1 X25519",
                        },
                        {
                            "id": "cipherlist_STRONG_NOFS",
                            "ip": "srv.local/10.0.0.2",
                            "port": "443",
                            "severity": "OK",
                            "finding": "offered",
                        },
                    ]
                ),
                encoding="utf-8",
            )
            pr = parse_inputs([str(scan)])
            norm = normalize_scan_results(pr, reference_time=REF_TIME)
            apply_policy(norm.payload, load_policy(BSI_POLICY))

            t = norm.payload["targets"][0]
            self.assertEqual(t["policyStatus"], "FAIL")
            by_id = {f["baseId"]: f for f in t["findings"]}
            # Non-FS category elevated from testssl OK -> MEDIUM
            self.assertEqual(by_id["cipherlist_STRONG_NOFS"]["severity"], "MEDIUM")
            # Camellia & SHA-1 CBC flagged, while ECDHE-RSA-AES256-GCM-SHA384 is approved
            self.assertIn("policy_unapproved_ciphers", by_id)
            self.assertIn("ECDHE-RSA-CAMELLIA128-SHA256", by_id["policy_unapproved_ciphers"]["finding"])
            self.assertIn("ECDHE-RSA-AES128-SHA", by_id["policy_unapproved_ciphers"]["finding"])
            self.assertNotIn("ECDHE-RSA-AES256-GCM-SHA384", by_id["policy_unapproved_ciphers"]["finding"])
            # X25519 flagged as outside BSI curve list while prime256v1 is allowed
            self.assertIn("policy_unapproved_curves", by_id)
            self.assertIn("X25519", by_id["policy_unapproved_curves"]["finding"])
            self.assertNotIn("prime256v1", by_id["policy_unapproved_curves"]["finding"])

    def test_custom_permissive_policy_overrides_testssl_judgment(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pol_path = Path(td) / "legacy_ot.json"
            pol_path.write_text(
                json.dumps(
                    {
                        "name": "Legacy OT Baseline",
                        "protocols": {
                            "allowed": ["TLS1_1", "TLS1_2", "TLS1_3"],
                            "forbidden": ["SSLv2", "SSLv3", "TLS1"],
                        },
                    }
                ),
                encoding="utf-8",
            )
            pr = parse_inputs([str(FIXTURES / "flat_single.json")])
            norm = normalize_scan_results(pr, reference_time=REF_TIME)
            apply_policy(norm.payload, load_policy(pol_path))

            t = norm.payload["targets"][0]
            by_id = {f["baseId"]: f for f in t["findings"]}
            # Explicitly allowed TLS 1.1 downgraded from testssl LOW -> OK
            self.assertEqual(by_id["TLS1_1"]["severity"], "OK")
            self.assertEqual(by_id["TLS1_1"]["policyVerdict"], "PASS")
            # Forbidden TLS 1.0 elevated to HIGH
            self.assertEqual(by_id["TLS1"]["severity"], "HIGH")
            self.assertEqual(by_id["TLS1"]["policyVerdict"], "FAIL")

    def test_cli_policy_and_missing_policy_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_file = Path(td) / "bsi.html"
            buf = io.StringIO()
            with redirect_stderr(buf):
                rc = tlsview.main(
                    [*SYNTHETIC_FIXTURES, "--policy", str(BSI_POLICY), "-o", str(out_file)]
                )
            self.assertEqual(rc, 0)
            self.assertIn("Policy evaluated:   BSI TR-02102-2", buf.getvalue())
            self.assertIn("BSI TR-02102-2", out_file.read_text(encoding="utf-8"))

            buf_err = io.StringIO()
            with redirect_stderr(buf_err):
                rc_err = tlsview.main([*SYNTHETIC_FIXTURES, "--policy", str(Path(td) / "nope.json")])
            self.assertEqual(rc_err, 2)
            self.assertIn("Policy file does not exist", buf_err.getvalue())

    def test_bundle_supports_policy_flag(self) -> None:
        import build as bundle_builder

        with tempfile.TemporaryDirectory() as td:
            bundle_path = Path(td) / "tlsview_standalone.py"
            out_html = Path(td) / "bsi_bundle.html"
            bundle_builder.build_bundle(bundle_path)
            proc = subprocess.run(
                [
                    sys.executable,
                    str(bundle_path),
                    *SYNTHETIC_FIXTURES,
                    "--policy",
                    str(BSI_POLICY),
                    "-o",
                    str(out_html),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("Policy evaluated:   BSI TR-02102-2", proc.stderr)
            self.assertIn("BSI TR-02102-2", out_html.read_text(encoding="utf-8"))

    def test_all_builtin_policy_presets_load_and_evaluate(self) -> None:
        presets = [
            "bsi-tr-02102-2.json",
            "mozilla-modern.json",
            "mozilla-intermediate.json",
            "pci-dss-4.0.json",
        ]
        for fname in presets:
            pol = load_policy(ROOT / "policies" / fname)
            pr = parse_inputs([str(FIXTURES / "pretty_multi.json")])
            norm = normalize_scan_results(pr, reference_time=REF_TIME)
            apply_policy(norm.payload, pol)
            self.assertEqual(norm.payload["meta"]["policy"]["name"], pol["name"])
            # Mozilla Modern forbids TLS 1.2 -> modern.corp.local (offers TLS 1.2 + 1.3) fails Modern
            by_key = {t["key"]: t for t in norm.payload["targets"]}
            if fname == "mozilla-modern.json":
                self.assertEqual(by_key["modern.corp.local:443"]["policyStatus"], "FAIL")
            else:
                self.assertEqual(by_key["modern.corp.local:443"]["policyStatus"], "PASS")


if __name__ == "__main__":
    unittest.main()
