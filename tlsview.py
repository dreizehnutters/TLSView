#!/usr/bin/env python3
"""TLSView — Offline-first testssl.sh JSON to single-file interactive HTML report generator."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Optional, Sequence

from src import __version__
from src.cli.builder import write_html_report
from src.cli.issues import attach_report_issues
from src.cli.normalizer import apply_client_safe_mode, normalize_scan_results
from src.cli.parser import parse_inputs
from src.cli.policy import apply_policy, load_policy


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tlsview.py",
        description=(
            "Convert testssl.sh JSON/JSONL scan outputs into a single, portable, "
            "offline interactive HTML dashboard."
        ),
    )
    parser.add_argument(
        "inputs",
        nargs="+",
        metavar="input_path",
        help="One or more .json/.jsonl files or directories (recursively scanned).",
    )
    parser.add_argument(
        "-o",
        "--output",
        default="tlsview-report.html",
        help="Path to the generated single-file HTML report (default: tlsview-report.html).",
    )
    parser.add_argument(
        "--title",
        default="TLSView Report",
        help="Custom report title shown in the header (default: TLSView Report).",
    )
    parser.add_argument(
        "-p",
        "--policy",
        default=None,
        metavar="POLICY_JSON",
        help=(
            "Optional JSON compliance policy file (e.g. policies/bsi-tr-02102-2.json) "
            "to evaluate protocols, ciphers, curves, and certificates instead of relying "
            "solely on testssl.sh's built-in severity ratings."
        ),
    )
    parser.add_argument(
        "--noise-preset",
        choices=("internal", "external", "off"),
        default="internal",
        help="Initial noise filter preset in the generated report (default: internal).",
    )
    parser.add_argument(
        "--client-mode",
        action="store_true",
        help=(
            "Generate a client-safe report: strips local scan filenames, ingestion "
            "notes, and rejected/timeout logs from the HTML output."
        ),
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with a non-zero status code if any broken/partial scans are rejected.",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"TLSView {__version__}",
    )
    return parser


def format_summary(stats: dict, rejected: list[dict], policy: Optional[dict] = None) -> str:
    lines = [
        "TLSView Summary:",
        f"  Files scanned:      {stats['filesScanned']}",
        f"  Targets accepted:   {stats['targetsAccepted']}",
        f"  Duplicates skipped: {stats['duplicatesSkipped']}",
        f"  Broken/rejected:    {stats['rejectedCount']}",
    ]
    if policy:
        lines.append(
            f"  Policy evaluated:   {policy['name']} "
            f"({policy['compliantTargets']} pass / {policy['nonCompliantTargets']} fail)"
        )
    else:
        lines.append("  Policy evaluated:   none (testssl.sh default)")
    for item in rejected:
        target_part = f" [{item['target']}]" if item.get("target") else ""
        lines.append(f"    - {item['file']}{target_part} ({item['reason']})")
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    policy_obj = None
    if args.policy:
        try:
            policy_obj = load_policy(args.policy)
        except (FileNotFoundError, ValueError) as exc:
            print(f"[ERROR] {exc}", file=sys.stderr)
            return 2

    try:
        parse_result = parse_inputs(args.inputs)
    except FileNotFoundError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    if parse_result.files_scanned == 0:
        print("[ERROR] No .json or .jsonl files found in the specified input path(s).", file=sys.stderr)
        return 2

    norm = normalize_scan_results(
        parse_result,
        title=args.title,
        tool_version=__version__,
        noise_preset=args.noise_preset,
    )

    if policy_obj is not None:
        apply_policy(norm.payload, policy_obj)

    attach_report_issues(norm.payload)

    # Capture full operator stats for stderr before any --client-mode redaction
    raw_stats = dict(norm.payload["meta"]["stats"])
    raw_rejected = list(norm.payload["meta"]["rejected"])
    raw_policy = norm.payload["meta"].get("policy")

    if args.client_mode:
        apply_client_safe_mode(norm.payload)

    for notice in norm.dedup_notices:
        print(notice, file=sys.stderr)

    out_path = Path(args.output)
    write_html_report(norm.payload, out_path)

    print(format_summary(raw_stats, raw_rejected, raw_policy), file=sys.stderr)
    if args.client_mode:
        print("  Client-safe mode:   enabled (filenames & ingestion notes redacted)", file=sys.stderr)
    print(f"Report written to: {out_path.resolve()}", file=sys.stderr)

    if args.strict and raw_stats["rejectedCount"] > 0:
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
