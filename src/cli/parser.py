"""Format-agnostic testssl.sh JSON/JSONL parser and validator.

Supports:
- Flat JSON (--json / --jsonfile): top-level array of finding objects
- Pretty/Nested JSON (--json-pretty / --jsonfile-pretty): header + scanResult[] + scanTime
- Multi-target mass scans & JSONL / concatenated JSON streams
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, List, Optional, Tuple


# Metadata keys inside a pretty scanResult object (non-finding lists)
PRETTY_META_KEYS = {
    "targetHost",
    "ip",
    "port",
    "rDNS",
    "service",
    "startTime",
    "scanTime",
    "Invocation",
}

# Finding IDs that represent metadata or fatal/problem markers rather than valid TLS results
NON_TLS_META_IDS = {
    "service",
    "scanTime",
    "startTime",
    "Invocation",
    "version",
    "openssl",
    "at",
    "rDNS",
    "IP",
    "ip",
    "port",
    "targetHost",
    "scanProblem",
    "engine_problem",
    "pretest",
    "banner_application",
}

STARTTLS_RE = re.compile(r"(?:--starttls|-t)\s+([a-zA-Z0-9_-]+)")


@dataclass
class RejectedItem:
    """Represents a file or target rejected during ingestion."""

    file: str
    target: str
    reason: str

    def to_dict(self) -> dict[str, str]:
        return {
            "file": self.file,
            "target": self.target,
            "reason": self.reason,
        }


@dataclass
class RawTargetScan:
    """Intermediate representation of a single parsed target from a scan file."""

    source_file: str
    source_path: str
    file_mtime: float
    start_time: Optional[int] = None
    invocation: str = ""
    tool_version: str = ""
    target_host: str = ""
    ip: str = ""
    port: Optional[int] = None
    rdns: str = ""
    service: str = ""
    findings: List[dict[str, Any]] = field(default_factory=list)


@dataclass
class ParseResult:
    """Result of parsing one or more input paths."""

    files_scanned: int = 0
    targets: List[RawTargetScan] = field(default_factory=list)
    rejected: List[RejectedItem] = field(default_factory=list)


def discover_input_files(input_paths: Iterable[str]) -> List[Path]:
    """Collect .json and .jsonl files from file and directory paths.

    Automatically avoids double-ingesting wrapper directories/globs (such as
    vide.sh's ``testssl/`` output containing per-host ``*.json`` files alongside
    ``all.jsonl`` and ``*.log`` files):
    - Sibling ``all.jsonl`` files are skipped when ``*.json`` files from the
      same directory are already present.
    - Sibling ``.log`` files are skipped when expanded alongside ``.json`` or
      ``.jsonl`` files via a mixed glob (e.g. ``testssl/*``).
    """
    raw_list = list(input_paths)
    discovered: List[Path] = []
    seen: set[Path] = set()

    explicit_files: List[Path] = []
    for raw in raw_list:
        p = Path(raw)
        if not p.exists():
            raise FileNotFoundError(f"Input path does not exist: {raw}")
        if p.is_file():
            explicit_files.append(p)

    has_explicit_json = any(
        f.suffix.lower() in {".json", ".jsonl"} for f in explicit_files
    )

    for raw in raw_list:
        p = Path(raw)
        if p.is_file():
            if has_explicit_json and p.suffix.lower() == ".log":
                continue
            resolved = p.resolve()
            if resolved not in seen:
                seen.add(resolved)
                discovered.append(p)
        elif p.is_dir():
            candidates = sorted(
                (
                    child
                    for child in p.rglob("*")
                    if child.is_file() and child.suffix.lower() in {".json", ".jsonl"}
                ),
                key=lambda x: str(x).lower(),
            )
            for child in candidates:
                resolved = child.resolve()
                if resolved not in seen:
                    seen.add(resolved)
                    discovered.append(child)

    dirs_with_json = {
        f.resolve().parent for f in discovered if f.suffix.lower() == ".json"
    }
    if dirs_with_json:
        discovered = [
            f
            for f in discovered
            if not (
                f.name.lower() == "all.jsonl"
                and f.resolve().parent in dirs_with_json
            )
        ]

    return discovered


def _parse_int(val: Any) -> Optional[int]:
    if val is None:
        return None
    if isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, float):
        return int(val)
    s = str(val).strip()
    if not s:
        return None
    try:
        return int(float(s))
    except ValueError:
        return None


def _is_interrupted_scantime(val: Any) -> bool:
    if val is None:
        return False
    s = str(val).strip().lower()
    return "interrupted" in s or "aborted" in s


def _extract_starttls_from_invocation(invocation: str) -> str:
    if not invocation:
        return ""
    m = STARTTLS_RE.search(invocation)
    if m:
        return m.group(1).strip().lower()
    return ""


def _split_flat_ip_field(raw_ip: str) -> Tuple[str, str]:
    """Split testssl.sh flat JSON 'ip' field like 'app.corp.local/10.0.1.5' -> (host, ip)."""
    s = (raw_ip or "").strip()
    if not s:
        return "", ""
    if "/" in s:
        left, right = s.split("/", 1)
        left = left.strip().rstrip(".")
        right = right.strip()
        if left and right:
            return left, right
        return left or right, right or left
    return "", s


def _decode_json_stream(text: str) -> List[Any]:
    """Decode one or more JSON values (single doc, JSONL, or concatenated JSON)."""
    decoder = json.JSONDecoder()
    idx = 0
    length = len(text)
    docs: List[Any] = []

    while idx < length:
        while idx < length and text[idx].isspace():
            idx += 1
        if idx >= length:
            break
        obj, end = decoder.raw_decode(text, idx)
        docs.append(obj)
        idx = end

    return docs


def _is_valid_finding_dict(item: Any) -> bool:
    return isinstance(item, dict) and "id" in item and (
        "finding" in item or "severity" in item
    )


def _format_target_label(host: str, ip: str, port: Optional[int]) -> str:
    base = host or ip or "unknown"
    if port is not None:
        if ":" in base and not base.startswith("["):
            return f"[{base}]:{port}"
        return f"{base}:{port}"
    return base


PROTOCOL_CHECK_IDS = {"SSLv2", "SSLv3", "TLS1", "TLS1_1", "TLS1_2", "TLS1_3"}


def _validate_target(
    target: RawTargetScan, interrupted: bool = False
) -> Optional[str]:
    """Validate an extracted target; return rejection reason string or None if valid."""
    fatal_messages: List[str] = []
    scan_problems: List[str] = []
    interrupted_msg: Optional[str] = "Scan interrupted" if interrupted else None
    valid_tls_count = 0
    protos_tested = 0
    protos_offered = 0
    has_cert_or_cipher = False

    for f in target.findings:
        fid = str(f.get("id", "")).strip()
        sev = str(f.get("severity", "")).strip().upper()
        msg = str(f.get("finding", "")).strip()
        msg_low = msg.lower()

        if fid == "scanTime" and _is_interrupted_scantime(msg):
            if interrupted_msg is None:
                interrupted_msg = f"Scan interrupted ({msg})"
            continue

        if sev == "FATAL" or fid == "scanProblem":
            label = f"{sev}: {msg}" if sev == "FATAL" else f"scanProblem: {msg}"
            if sev == "FATAL":
                if label not in fatal_messages:
                    fatal_messages.append(label)
            else:
                if label not in scan_problems:
                    scan_problems.append(label)
            continue

        if fid in PROTOCOL_CHECK_IDS:
            protos_tested += 1
            if "offered" in msg_low and "not offered" not in msg_low:
                protos_offered += 1

        if (
            fid.startswith(("cert_commonName", "cert_fingerprint", "cipher-tls", "cipher-ssl"))
            or (fid == "FS_ciphers" and msg and "not offered" not in msg_low)
            or (fid.startswith("cipherlist_") and "offered" in msg_low and "not offered" not in msg_low)
        ):
            has_cert_or_cipher = True

        if fid and fid not in NON_TLS_META_IDS:
            valid_tls_count += 1

    # Prefer specific FATAL/scanProblem reason when no valid TLS findings exist
    if valid_tls_count == 0:
        if fatal_messages:
            return fatal_messages[0]
        if scan_problems:
            return scan_problems[0]
        if interrupted_msg:
            return interrupted_msg
        return "No valid TLS findings in scan output"

    if interrupted_msg:
        return interrupted_msg

    # Reject non-TLS / handshake-failed targets where all tested protocols are
    # 'not offered' and no certificate or offered cipher suite was retrieved.
    if protos_tested >= 2 and protos_offered == 0 and not has_cert_or_cipher:
        if fatal_messages:
            return fatal_messages[0]
        if scan_problems:
            return f"No TLS/SSL service detected ({scan_problems[0]})"
        return "No TLS/SSL service detected (all protocols not offered, no certificate)"

    return None


def _extract_pretty_doc(
    doc: dict[str, Any],
    source_file: str,
    source_path: str,
    file_mtime: float,
) -> Tuple[List[RawTargetScan], List[RejectedItem]]:
    """Extract targets from a pretty/nested testssl.sh JSON document."""
    accepted: List[RawTargetScan] = []
    rejected: List[RejectedItem] = []

    invocation = str(doc.get("Invocation", "") or "")
    tool_version = str(doc.get("version", "") or "")
    doc_start_time = _parse_int(doc.get("startTime"))
    doc_scan_time = doc.get("scanTime")
    doc_interrupted = _is_interrupted_scantime(doc_scan_time)
    inv_service = _extract_starttls_from_invocation(invocation)

    scan_results = doc.get("scanResult")
    if not isinstance(scan_results, list):
        rejected.append(
            RejectedItem(
                file=source_file,
                target="",
                reason="Missing or invalid 'scanResult' array",
            )
        )
        return accepted, rejected

    if len(scan_results) == 0:
        reason = "Scan interrupted" if doc_interrupted else "Empty scanResult array"
        rejected.append(RejectedItem(file=source_file, target="", reason=reason))
        return accepted, rejected

    for entry in scan_results:
        if not isinstance(entry, dict):
            continue

        # testssl.sh 3.3dev can emit stray non-target finding objects (e.g.
        # {"id": "DNS_HTTPS_rrecord", ...}) directly inside scanResult[].
        if "id" in entry and not any(
            k in entry for k in ("targetHost", "ip", "port", "protocols", "serverDefaults", "ciphers")
        ):
            continue

        raw_target_host = str(entry.get("targetHost", "") or "").strip()
        raw_ip = str(entry.get("ip", "") or "").strip()
        host_from_ip, parsed_ip = _split_flat_ip_field(raw_ip)
        host = raw_target_host or host_from_ip
        ip = parsed_ip or raw_ip
        port = _parse_int(entry.get("port"))
        rdns = str(entry.get("rDNS", "") or "").strip()
        service = str(entry.get("service", "") or "").strip() or inv_service
        entry_start_time = _parse_int(entry.get("startTime")) or doc_start_time
        entry_interrupted = doc_interrupted or _is_interrupted_scantime(
            entry.get("scanTime")
        )

        findings: List[dict[str, Any]] = []
        for key, value in entry.items():
            if key in PRETTY_META_KEYS:
                continue
            if isinstance(value, list):
                for item in value:
                    if _is_valid_finding_dict(item):
                        finding_copy = dict(item)
                        finding_copy["_section"] = key
                        findings.append(finding_copy)
                        if not service and str(item.get("id", "")) == "service":
                            service = str(item.get("finding", "") or "").strip()

        raw_target = RawTargetScan(
            source_file=source_file,
            source_path=source_path,
            file_mtime=file_mtime,
            start_time=entry_start_time,
            invocation=invocation,
            tool_version=tool_version,
            target_host=host,
            ip=ip,
            port=port,
            rdns=rdns,
            service=service,
            findings=findings,
        )

        reason = _validate_target(raw_target, interrupted=entry_interrupted)
        if reason is not None:
            rejected.append(
                RejectedItem(
                    file=source_file,
                    target=_format_target_label(host, ip, port),
                    reason=reason,
                )
            )
        else:
            accepted.append(raw_target)

    return accepted, rejected


def _extract_flat_findings(
    items: List[dict[str, Any]],
    source_file: str,
    source_path: str,
    file_mtime: float,
) -> Tuple[List[RawTargetScan], List[RejectedItem]]:
    """Group and extract one or more targets from flat testssl.sh JSON finding objects."""
    accepted: List[RawTargetScan] = []
    rejected: List[RejectedItem] = []

    if not items:
        rejected.append(
            RejectedItem(file=source_file, target="", reason="Empty JSON array")
        )
        return accepted, rejected

    # Track file-level metadata if present in flat streams
    file_start_time: Optional[int] = None
    file_invocation = ""
    file_version = ""
    file_interrupted = False

    # Group findings by (raw_ip, port) preserving insertion order
    groups: dict[Tuple[str, Optional[int]], List[dict[str, Any]]] = {}
    orphan_findings: List[dict[str, Any]] = []

    for item in items:
        if not _is_valid_finding_dict(item):
            continue

        fid = str(item.get("id", "")).strip()
        raw_ip = str(item.get("ip", "") or "").strip()
        port = _parse_int(item.get("port"))
        msg = str(item.get("finding", "") or "").strip()

        if fid == "startTime" and not raw_ip:
            file_start_time = _parse_int(msg)
            continue
        if fid == "Invocation" and not raw_ip:
            file_invocation = msg
            continue
        if fid == "version" and not raw_ip:
            file_version = msg
            continue
        if fid == "scanTime" and not raw_ip:
            if _is_interrupted_scantime(msg):
                file_interrupted = True
            continue

        if raw_ip or port is not None:
            gkey = (raw_ip, port)
            groups.setdefault(gkey, []).append(item)
        else:
            orphan_findings.append(item)

    if not groups:
        if orphan_findings:
            # Handle rare single-target flat files without ip/port on items (e.g., fatal error)
            dummy = RawTargetScan(
                source_file=source_file,
                source_path=source_path,
                file_mtime=file_mtime,
                start_time=file_start_time,
                invocation=file_invocation,
                tool_version=file_version,
                findings=orphan_findings,
            )
            reason = _validate_target(dummy, interrupted=file_interrupted) or (
                "Missing target host/IP information"
            )
            rejected.append(RejectedItem(file=source_file, target="", reason=reason))
        else:
            rejected.append(
                RejectedItem(
                    file=source_file,
                    target="",
                    reason="No valid testssl.sh findings found",
                )
            )
        return accepted, rejected

    inv_service = _extract_starttls_from_invocation(file_invocation)

    for (raw_ip, port), group_items in groups.items():
        host, ip = _split_flat_ip_field(raw_ip)
        service = inv_service
        start_time = file_start_time
        interrupted = file_interrupted
        rdns = ""

        findings: List[dict[str, Any]] = []
        for item in group_items:
            fid = str(item.get("id", "")).strip()
            msg = str(item.get("finding", "") or "").strip()
            if fid == "service" and msg:
                service = msg
            elif fid == "startTime":
                st = _parse_int(msg)
                if st is not None:
                    start_time = st
            elif fid == "rDNS" and msg:
                rdns = msg
            elif fid == "scanTime" and _is_interrupted_scantime(msg):
                interrupted = True
            findings.append(dict(item))

        raw_target = RawTargetScan(
            source_file=source_file,
            source_path=source_path,
            file_mtime=file_mtime,
            start_time=start_time,
            invocation=file_invocation,
            tool_version=file_version,
            target_host=host,
            ip=ip,
            port=port,
            rdns=rdns,
            service=service,
            findings=findings,
        )

        reason = _validate_target(raw_target, interrupted=interrupted)
        if reason is not None:
            rejected.append(
                RejectedItem(
                    file=source_file,
                    target=_format_target_label(host, ip, port),
                    reason=reason,
                )
            )
        else:
            accepted.append(raw_target)

    return accepted, rejected


def parse_file(path: Path) -> Tuple[List[RawTargetScan], List[RejectedItem]]:
    """Parse a single testssl.sh JSON or JSONL file."""
    source_file = path.name
    source_path = str(path)
    try:
        file_mtime = os.path.getmtime(path)
    except OSError:
        file_mtime = 0.0

    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return [], [
            RejectedItem(file=source_file, target="", reason=f"OSError: {exc}")
        ]

    if not text.strip():
        return [], [RejectedItem(file=source_file, target="", reason="Empty file")]

    try:
        docs = _decode_json_stream(text)
    except json.JSONDecodeError as exc:
        return [], [
            RejectedItem(
                file=source_file,
                target="",
                reason=f"JSONDecodeError: {exc.msg} (line {exc.lineno}, col {exc.colno})",
            )
        ]

    if not docs:
        return [], [RejectedItem(file=source_file, target="", reason="Empty file")]

    accepted: List[RawTargetScan] = []
    rejected: List[RejectedItem] = []

    # Collect standalone flat finding objects (e.g. JSONL where each line is one finding)
    flat_stream_items: List[dict[str, Any]] = []

    for doc in docs:
        if isinstance(doc, dict) and "scanResult" in doc:
            acc, rej = _extract_pretty_doc(doc, source_file, source_path, file_mtime)
            accepted.extend(acc)
            rejected.extend(rej)
        elif isinstance(doc, list):
            if all(isinstance(x, dict) and "scanResult" in x for x in doc) and doc:
                for subdoc in doc:
                    acc, rej = _extract_pretty_doc(
                        subdoc, source_file, source_path, file_mtime
                    )
                    accepted.extend(acc)
                    rejected.extend(rej)
            else:
                flat_items = [x for x in doc if _is_valid_finding_dict(x)]
                acc, rej = _extract_flat_findings(
                    flat_items, source_file, source_path, file_mtime
                )
                accepted.extend(acc)
                rejected.extend(rej)
        elif _is_valid_finding_dict(doc):
            flat_stream_items.append(doc)
        else:
            rejected.append(
                RejectedItem(
                    file=source_file,
                    target="",
                    reason="Unrecognized JSON structure (expected testssl.sh flat or pretty JSON)",
                )
            )

    if flat_stream_items:
        acc, rej = _extract_flat_findings(
            flat_stream_items, source_file, source_path, file_mtime
        )
        accepted.extend(acc)
        rejected.extend(rej)

    return accepted, rejected


def parse_inputs(input_paths: Iterable[str]) -> ParseResult:
    """Discover and parse all JSON/JSONL files from the given paths."""
    files = discover_input_files(input_paths)
    result = ParseResult(files_scanned=len(files))

    for file_path in files:
        acc, rej = parse_file(file_path)
        result.targets.extend(acc)
        result.rejected.extend(rej)

    return result
