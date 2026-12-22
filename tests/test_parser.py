"""Unit tests for TLSView parser, normalizer, HTML builder, CLI, and standalone bundle."""

from __future__ import annotations

import datetime as dt
import io
import json
import os
import re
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

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.cli.builder import render_html_report, safe_json_for_script_tag
from src.cli.normalizer import normalize_scan_results
from src.cli.parser import parse_file, parse_inputs
import tlsview


REF_TIME = dt.datetime(2026, 12, 16, 12, 0, 0, tzinfo=dt.timezone.utc)


class TestParserFormats(unittest.TestCase):
    def test_flat_single_json(self) -> None:
        acc, rej = parse_file(FIXTURES / "flat_single.json")
        self.assertEqual(len(rej), 0)
        self.assertEqual(len(acc), 1)
        t = acc[0]
        self.assertEqual(t.target_host, "api.corp.local")
        self.assertEqual(t.ip, "10.0.1.10")
        self.assertEqual(t.port, 443)
        self.assertEqual(t.service, "HTTP")
        self.assertGreater(len(t.findings), 10)

    def test_pretty_single_json_and_dual_certs(self) -> None:
        pr = parse_inputs([str(FIXTURES / "pretty_single.json")])
        self.assertEqual(pr.files_scanned, 1)
        self.assertEqual(len(pr.rejected), 0)
        self.assertEqual(len(pr.targets), 1)

        norm = normalize_scan_results(pr, reference_time=REF_TIME)
        targets = norm.payload["targets"]
        self.assertEqual(len(targets), 1)
        t = targets[0]
        self.assertEqual(t["key"], "app.corp.local:443")
        self.assertEqual(t["grade"], "T")
        self.assertTrue(t["gradeCappedByInternalTrust"])
        self.assertEqual(len(t["certs"]), 2)
        self.assertEqual(t["certs"][0]["keyType"], "RSA")
        self.assertEqual(t["certs"][0]["keyBits"], 2048)
        self.assertEqual(t["certs"][1]["keyType"], "EC")
        self.assertEqual(t["certs"][1]["keyBits"], 256)
        self.assertEqual(t["cert"]["cn"], "*.corp.local")
        self.assertTrue(t["cert"]["wildcard"])
        self.assertTrue(t["protocols"]["TLS1"])
        self.assertTrue(t["protocols"]["TLS1_3"])
        self.assertFalse(t["protocols"]["SSLv2"])

    def test_pretty_multi_json(self) -> None:
        pr = parse_inputs([str(FIXTURES / "pretty_multi.json")])
        self.assertEqual(len(pr.rejected), 0)
        self.assertEqual(len(pr.targets), 3)

        norm = normalize_scan_results(pr, reference_time=REF_TIME)
        by_key = {t["key"]: t for t in norm.payload["targets"]}
        self.assertIn("modern.corp.local:443", by_key)
        self.assertIn("legacy-printer.corp.local:443", by_key)
        self.assertIn("mail.corp.local:25/smtp", by_key)

        printer = by_key["legacy-printer.corp.local:443"]
        self.assertEqual(printer["grade"], "F")
        self.assertEqual(printer["worstSeverity"], "CRITICAL")
        self.assertTrue(printer["protocols"]["SSLv2"])
        self.assertTrue(printer["protocols"]["SSLv3"])
        self.assertTrue(printer["cert"]["expired"])
        self.assertTrue(printer["cert"]["weakKey"])
        self.assertTrue(printer["cert"]["weakSig"])
        self.assertTrue(printer["cert"]["selfSigned"])

        mail = by_key["mail.corp.local:25/smtp"]
        self.assertEqual(mail["service"], "smtp")
        self.assertEqual(mail["port"], 25)

    def test_jsonl_multi_stream_and_expiring_cert(self) -> None:
        pr = parse_inputs([str(FIXTURES / "multi_jsonl.jsonl")])
        self.assertEqual(len(pr.rejected), 0)
        self.assertEqual(len(pr.targets), 1)
        norm = normalize_scan_results(pr, reference_time=REF_TIME)
        t = norm.payload["targets"][0]
        self.assertEqual(t["key"], "dc01.corp.local:389/ldap")
        self.assertEqual(t["service"], "ldap")
        self.assertTrue(t["cert"]["expiringSoon"])
        self.assertFalse(t["cert"]["expired"])
        self.assertEqual(t["cert"]["daysRemaining"], 19)


class TestDeduplicationAndRejection(unittest.TestCase):
    def test_dedup_prefers_newer_start_time(self) -> None:
        pr = parse_inputs(
            [str(FIXTURES / "duplicate_older.json"), str(FIXTURES / "pretty_single.json")]
        )
        norm = normalize_scan_results(pr, reference_time=REF_TIME)
        self.assertEqual(norm.duplicates_skipped, 1)
        self.assertEqual(len(norm.payload["targets"]), 1)
        kept = norm.payload["targets"][0]
        self.assertEqual(kept["sourceFile"], "pretty_single.json")
        self.assertEqual(kept["scanTime"], 1734354000)
        self.assertEqual(len(norm.dedup_notices), 1)
        self.assertIn("[DEDUP] app.corp.local:443", norm.dedup_notices[0])
        self.assertIn("kept pretty_single.json", norm.dedup_notices[0])
        self.assertIn("skipped duplicate_older.json", norm.dedup_notices[0])

    def test_dedup_fallback_to_mtime_then_finding_count(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            f_old = Path(td) / "old.json"
            f_new = Path(td) / "new.json"
            base = [
                {"id": "TLS1_2", "ip": "host.local/10.0.0.1", "port": "443", "severity": "OK", "finding": "offered"}
            ]
            f_old.write_text(json.dumps(base), encoding="utf-8")
            f_new.write_text(json.dumps(base), encoding="utf-8")
            os.utime(f_old, (1700000000, 1700000000))
            os.utime(f_new, (1700005000, 1700005000))

            pr = parse_inputs([td])
            norm = normalize_scan_results(pr, reference_time=REF_TIME)
            self.assertEqual(norm.duplicates_skipped, 1)
            self.assertEqual(norm.payload["targets"][0]["sourceFile"], "new.json")

            # Equal mtime -> higher finding count wins
            f_old.write_text(
                json.dumps(
                    base
                    + [
                        {"id": "TLS1_3", "ip": "host.local/10.0.0.1", "port": "443", "severity": "OK", "finding": "offered"}
                    ]
                ),
                encoding="utf-8",
            )
            os.utime(f_old, (1700005000, 1700005000))
            pr2 = parse_inputs([td])
            norm2 = normalize_scan_results(pr2, reference_time=REF_TIME)
            self.assertEqual(norm2.payload["targets"][0]["sourceFile"], "old.json")

    def test_starttls_service_prevents_collision(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p1 = Path(td) / "smtp.json"
            p2 = Path(td) / "imap.json"
            p1.write_text(
                json.dumps(
                    [
                        {"id": "service", "ip": "mx.corp.local/10.0.0.5", "port": "587", "severity": "INFO", "finding": "SMTP"},
                        {"id": "TLS1_2", "ip": "mx.corp.local/10.0.0.5", "port": "587", "severity": "OK", "finding": "offered"},
                    ]
                ),
                encoding="utf-8",
            )
            p2.write_text(
                json.dumps(
                    [
                        {"id": "service", "ip": "mx.corp.local/10.0.0.5", "port": "587", "severity": "INFO", "finding": "IMAP"},
                        {"id": "TLS1_2", "ip": "mx.corp.local/10.0.0.5", "port": "587", "severity": "OK", "finding": "offered"},
                    ]
                ),
                encoding="utf-8",
            )
            pr = parse_inputs([td])
            norm = normalize_scan_results(pr, reference_time=REF_TIME)
            self.assertEqual(norm.duplicates_skipped, 0)
            self.assertEqual(len(norm.payload["targets"]), 2)

    def test_broken_truncated_rejected(self) -> None:
        acc, rej = parse_file(FIXTURES / "broken_truncated.json")
        self.assertEqual(len(acc), 0)
        self.assertEqual(len(rej), 1)
        self.assertIn("JSONDecodeError", rej[0].reason)

    def test_broken_fatal_timeout_rejected(self) -> None:
        acc, rej = parse_file(FIXTURES / "broken_fatal_timeout.json")
        self.assertEqual(len(acc), 0)
        self.assertEqual(len(rej), 1)
        self.assertEqual(rej[0].target, "10.0.1.22:8443")
        self.assertIn("FATAL", rej[0].reason)

    def test_fatal_preferred_over_scan_interrupted(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "closed.json"
            p.write_text(
                json.dumps(
                    [
                        {
                            "id": "scanProblem",
                            "ip": "127.0.0.1/127.0.0.1",
                            "port": "19499",
                            "severity": "FATAL",
                            "finding": "Can't connect to '127.0.0.1:19499'",
                        },
                        {
                            "id": "scanTime",
                            "ip": "127.0.0.1/127.0.0.1",
                            "port": "19499",
                            "severity": "WARN",
                            "finding": "Scan interrupted",
                        },
                    ]
                ),
                encoding="utf-8",
            )
            acc, rej = parse_file(p)
            self.assertEqual(len(acc), 0)
            self.assertEqual(len(rej), 1)
            self.assertIn("FATAL: Can't connect", rej[0].reason)

    def test_broken_interrupted_rejected(self) -> None:
        acc, rej = parse_file(FIXTURES / "broken_interrupted.json")
        self.assertEqual(len(acc), 0)
        self.assertEqual(len(rej), 1)
        self.assertIn("interrupted", rej[0].reason.lower())

    def test_empty_file_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            empty = Path(td) / "empty.json"
            empty.write_text("   \n", encoding="utf-8")
            acc, rej = parse_file(empty)
            self.assertEqual(len(acc), 0)
            self.assertEqual(len(rej), 1)
            self.assertEqual(rej[0].reason, "Empty file")


class TestHtmlBuilderAndCli(unittest.TestCase):
    def test_safe_json_escaping_blocks_script_breakout(self) -> None:
        blob = safe_json_for_script_tag({"x": "</script><img src=x onerror=alert(1)>"})
        self.assertNotIn("</script>", blob)
        self.assertIn("\\u003c/script\\u003e", blob)

    def test_full_fixtures_directory_html_generation(self) -> None:
        pr = parse_inputs(SYNTHETIC_FIXTURES)
        norm = normalize_scan_results(pr, title="Internal Pentest", reference_time=REF_TIME)
        stats = norm.payload["meta"]["stats"]
        self.assertEqual(stats["filesScanned"], 8)
        self.assertEqual(stats["targetsAccepted"], 6)
        self.assertEqual(stats["duplicatesSkipped"], 1)
        self.assertEqual(stats["rejectedCount"], 3)

        html_out = render_html_report(norm.payload)
        self.assertIn('<script id="tlsview-data" type="application/json">', html_out)
        self.assertIn("Internal Pentest", html_out)
        # Ensure zero external stylesheet/script/font references
        self.assertNotRegex(html_out, r'(?:src|href)=["\']https?://')

        # Embedded JSON must parse cleanly
        m = re.search(
            r'<script id="tlsview-data" type="application/json">(.*?)</script>',
            html_out,
            re.DOTALL,
        )
        self.assertIsNotNone(m)
        embedded = json.loads(m.group(1))
        self.assertEqual(embedded["meta"]["stats"]["targetsAccepted"], 6)

    def test_cli_normal_and_strict_mode(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_file = Path(td) / "report.html"
            buf = io.StringIO()
            with redirect_stderr(buf):
                rc = tlsview.main([*SYNTHETIC_FIXTURES, "-o", str(out_file), "--title", "CLI Test"])
            self.assertEqual(rc, 0)
            self.assertTrue(out_file.exists())
            err_text = buf.getvalue()
            self.assertIn("[DEDUP]", err_text)
            self.assertIn("TLSView Summary:", err_text)
            self.assertIn("Broken/rejected:", err_text)

            # --strict should return exit code 1 because broken fixtures are rejected
            buf_strict = io.StringIO()
            with redirect_stderr(buf_strict):
                rc_strict = tlsview.main([*SYNTHETIC_FIXTURES, "-o", str(out_file), "--strict"])
            self.assertEqual(rc_strict, 1)

    def test_client_mode_and_noise_preset_cli(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_file = Path(td) / "client.html"
            buf = io.StringIO()
            with redirect_stderr(buf):
                rc = tlsview.main(
                    [
                        *SYNTHETIC_FIXTURES,
                        "-o",
                        str(out_file),
                        "--client-mode",
                        "--noise-preset",
                        "external",
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertIn("Client-safe mode:   enabled", buf.getvalue())
            html_text = out_file.read_text(encoding="utf-8")
            m = re.search(
                r'<script id="tlsview-data" type="application/json">(.*?)</script>',
                html_text,
                re.DOTALL,
            )
            self.assertIsNotNone(m)
            embedded = json.loads(m.group(1))
            self.assertTrue(embedded["meta"]["clientMode"])
            self.assertEqual(embedded["meta"]["defaultNoisePreset"], "external")
            self.assertEqual(embedded["meta"]["rejected"], [])
            self.assertEqual(embedded["meta"]["stats"]["rejectedCount"], 0)
            for t in embedded["targets"]:
                self.assertIsNone(t["sourceFile"])
            self.assertNotIn("broken_fatal_timeout.json", html_text)
            self.assertNotIn("pretty_single.json", html_text)

    def test_standalone_bundle_build_and_run(self) -> None:
        import build as bundle_builder

        with tempfile.TemporaryDirectory() as td:
            bundle_path = Path(td) / "tlsview_standalone.py"
            out_html = Path(td) / "bundle_report.html"
            bundle_builder.build_bundle(bundle_path)
            proc = subprocess.run(
                [sys.executable, str(bundle_path), *SYNTHETIC_FIXTURES, "-o", str(out_html)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(out_html.exists())
            self.assertIn("TLSView Summary:", proc.stderr)
            self.assertIn('<script id="tlsview-data" type="application/json">', out_html.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
