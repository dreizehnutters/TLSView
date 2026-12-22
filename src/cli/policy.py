"""Policy evaluation engine for TLSView.

Evaluates normalized testssl.sh scan targets against a user-supplied JSON
compliance policy (e.g., BSI TR-02102-2) instead of blindly trusting
testssl.sh's built-in severity ratings. When no policy is supplied, TLSView
falls back to testssl.sh's native evaluation.
"""

from __future__ import annotations

import fnmatch
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .normalizer import PROTOCOL_IDS, SEVERITY_ORDER, normalize_severity


# Regex to match OpenSSL or IANA cipher suite names inside testssl.sh findings
CIPHER_TOKEN_RE = re.compile(
    r"\b(?:TLS_[A-Z0-9_]{6,}|(?:ECDHE|DHE|EDH|ECDH|DH|RSA|ADH|AECDH|PSK|SRP|EXP|NULL)[A-Z0-9_-]*-(?:AES|CHACHA20|CAMELLIA|ARIA|SEED|3DES|DES|RC4|NULL|IDEA|SM4)[A-Z0-9_-]*)\b"
)

# Short standalone cipher names (e.g. AES256-SHA, AES128-GCM-SHA256, CAMELLIA256-SHA)
SHORT_CIPHER_RE = re.compile(
    r"\b(?:AES(?:128|256)|CAMELLIA(?:128|256)|DES-CBC3|SEED|IDEA|ARIA(?:128|256)|RC4)(?:-[A-Z0-9]+)+\b"
)


def load_policy(policy_path: str | Path) -> Dict[str, Any]:
    """Load and validate a JSON compliance policy file."""
    path = Path(policy_path)
    if not path.exists():
        raise FileNotFoundError(f"Policy file does not exist: {policy_path}")
    raw = path.read_text(encoding="utf-8")
    try:
        policy = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid policy JSON in {path.name}: {exc}") from exc

    if not isinstance(policy, dict):
        raise ValueError(f"Policy file {path.name} must contain a JSON object")

    policy = dict(policy)
    policy.setdefault("name", path.stem)
    policy.setdefault("version", "")
    policy.setdefault("description", "")
    policy["_sourceFile"] = path.name
    return policy


def _matches_any_pattern(value: str, patterns: Sequence[str]) -> bool:
    v_up = value.upper()
    for pat in patterns:
        p_up = str(pat).strip().upper()
        if not p_up:
            continue
        if any(ch in p_up for ch in ("*", "?", "[")):
            if fnmatch.fnmatchcase(v_up, p_up):
                return True
        elif v_up == p_up:
            return True
    return False


def _extract_policy_cipher_names(target: Dict[str, Any]) -> List[str]:
    """Extract offered cipher suite names from structured offeredCiphers or findings."""
    ciphers: List[str] = []
    seen: Set[str] = set()

    for c in target.get("offeredCiphers") or []:
        name = str(c.get("name") or "").strip()
        if name and name.upper() not in seen:
            seen.add(name.upper())
            ciphers.append(name)

    def _add_from_text(text: str) -> None:
        for rx in (CIPHER_TOKEN_RE, SHORT_CIPHER_RE):
            for m in rx.finditer(text or ""):
                tok = m.group(0).strip()
                if tok in {"TLS_FALLBACK_SCSV"}:
                    continue
                if tok.upper() not in seen:
                    seen.add(tok.upper())
                    ciphers.append(tok)

    for f in target.get("findings", []):
        bid = f.get("baseId") or f.get("id", "")
        text = str(f.get("finding", "") or "")
        low = text.lower()
        if "not offered" in low or "no connection" in low:
            continue

        if bid in {"FS_ciphers", "BEAST_CBC_TLS1"} or bid.startswith(
            ("cipherorder_", "cipher-tls", "cipher_tls", "cipher-ssl")
        ):
            _add_from_text(text)

    return ciphers


def _extract_offered_curves(target: Dict[str, Any]) -> List[str]:
    curves: List[str] = []
    seen: Set[str] = set()
    for f in target.get("findings", []):
        bid = f.get("baseId") or f.get("id", "")
        if bid == "FS_ECDHE_curves":
            text = str(f.get("finding", "") or "").strip()
            if not text or "not offered" in text.lower() or text == "--":
                continue
            for tok in re.split(r"[\s,]+", text):
                t = tok.strip()
                if t and t.lower() not in seen:
                    seen.add(t.lower())
                    curves.append(t)
    return curves


def _upsert_policy_finding(
    findings: List[Dict[str, Any]],
    finding_id: str,
    section: str,
    severity: str,
    finding_text: str,
    policy_verdict: str,
    policy_note: str,
    cwe: Optional[str] = None,
) -> None:
    """Update an existing finding by baseId or append a new policy finding."""
    for f in findings:
        if (f.get("baseId") or f.get("id")) == finding_id:
            f["originalSeverity"] = f.get("originalSeverity", f["severity"])
            f["severity"] = severity
            f["policyVerdict"] = policy_verdict
            f["policyNote"] = policy_note
            if finding_text and not f.get("finding"):
                f["finding"] = finding_text
            return

    findings.append(
        {
            "id": finding_id,
            "baseId": finding_id,
            "certIndex": None,
            "section": section,
            "severity": severity,
            "originalSeverity": None,
            "finding": finding_text,
            "cve": None,
            "cwe": cwe,
            "policyVerdict": policy_verdict,
            "policyNote": policy_note,
        }
    )


def apply_policy(payload: Dict[str, Any], policy: Dict[str, Any]) -> Dict[str, Any]:
    """Evaluate all targets in a normalized payload against the given policy."""
    policy_name = str(policy.get("name") or "Custom Policy")
    proto_cfg = policy.get("protocols") or {}
    cipher_cfg = policy.get("ciphers") or {}
    cert_cfg = policy.get("certificates") or {}
    curve_cfg = policy.get("curves") or {}

    allowed_protos = {str(p) for p in proto_cfg.get("allowed", [])}
    forbidden_protos = {str(p) for p in proto_cfg.get("forbidden", [])}
    required_any_protos = [str(p) for p in proto_cfg.get("requiredAny", [])]
    proto_sev_map = {
        str(k): normalize_severity(v)
        for k, v in (proto_cfg.get("forbiddenSeverity") or {}).items()
    }
    default_forbidden_proto_sev = normalize_severity(
        proto_cfg.get("defaultForbiddenSeverity", "HIGH")
    )
    missing_req_proto_sev = normalize_severity(
        proto_cfg.get("missingRequiredSeverity", "HIGH")
    )

    allowed_ciphers = [str(c) for c in cipher_cfg.get("allowed", [])]
    forbidden_cipher_pats = [str(c) for c in cipher_cfg.get("forbiddenPatterns", [])]
    forbidden_categories = {
        str(k): normalize_severity(v)
        for k, v in (cipher_cfg.get("forbiddenCategories") or {}).items()
    }
    allowed_categories = {str(k) for k in cipher_cfg.get("allowedCategories", [])}
    require_fs = bool(cipher_cfg.get("requireForwardSecrecy", False))
    non_compliant_cipher_sev = normalize_severity(
        cipher_cfg.get("nonCompliantSeverity", "MEDIUM")
    )

    min_rsa = cert_cfg.get("minRsaBits")
    rec_rsa = cert_cfg.get("recommendedRsaBits")
    min_ec = cert_cfg.get("minEcBits")
    min_dsa = cert_cfg.get("minDsaBits")
    forbidden_sigs = [str(s).lower() for s in cert_cfg.get("forbiddenSignatureAlgorithms", [])]
    allow_expired = bool(cert_cfg.get("allowExpired", False))
    exp_warn_days = cert_cfg.get("expiringWarningDays")
    weak_key_sev = normalize_severity(cert_cfg.get("weakKeySeverity", "HIGH"))
    below_rec_key_sev = normalize_severity(cert_cfg.get("belowRecommendedKeySeverity", "LOW"))
    weak_sig_sev = normalize_severity(cert_cfg.get("weakSignatureSeverity", "HIGH"))
    expired_sev = normalize_severity(cert_cfg.get("expiredSeverity", "CRITICAL"))
    expiring_sev = normalize_severity(cert_cfg.get("expiringSeverity", "MEDIUM"))

    allowed_curves = [str(c) for c in curve_cfg.get("allowed", [])]
    curve_sev = normalize_severity(curve_cfg.get("nonCompliantSeverity", "LOW"))

    compliant_targets = 0
    non_compliant_targets = 0

    for target in payload.get("targets", []):
        findings: List[Dict[str, Any]] = target.get("findings", [])
        protocols: Dict[str, Optional[bool]] = target.get("protocols", {})
        violations = 0

        # 1. Protocol evaluation
        any_proto_tested = any(protocols.get(p) is not None for p in PROTOCOL_IDS)
        for proto in PROTOCOL_IDS:
            offered = protocols.get(proto)
            if offered is not True:
                continue
            if proto in forbidden_protos or (allowed_protos and proto not in allowed_protos):
                sev = proto_sev_map.get(proto, default_forbidden_proto_sev)
                _upsert_policy_finding(
                    findings,
                    finding_id=proto,
                    section="protocols",
                    severity=sev,
                    finding_text="offered (forbidden by policy)",
                    policy_verdict="FAIL",
                    policy_note=f"Forbidden by {policy_name}",
                    cwe="CWE-326",
                )
                violations += 1
            elif proto in allowed_protos:
                _upsert_policy_finding(
                    findings,
                    finding_id=proto,
                    section="protocols",
                    severity="OK",
                    finding_text="offered (allowed by policy)",
                    policy_verdict="PASS",
                    policy_note=f"Allowed by {policy_name}",
                )

        if required_any_protos and any_proto_tested:
            if not any(protocols.get(p) is True for p in required_any_protos):
                _upsert_policy_finding(
                    findings,
                    finding_id="policy_required_protocol",
                    section="protocols",
                    severity=missing_req_proto_sev,
                    finding_text=f"None of the required protocols offered ({', '.join(required_any_protos)})",
                    policy_verdict="FAIL",
                    policy_note=f"Required by {policy_name}",
                    cwe="CWE-326",
                )
                violations += 1

        # 2. Cipher category overrides (cipherlist_*)
        fs_offered: Optional[bool] = None
        for f in findings:
            bid = f.get("baseId") or f.get("id", "")
            text_low = str(f.get("finding", "") or "").lower()

            if bid == "FS":
                if "not offered" in text_low:
                    fs_offered = False
                elif "offered" in text_low:
                    fs_offered = True

            if bid in forbidden_categories and "offered" in text_low and "not offered" not in text_low:
                sev = forbidden_categories[bid]
                f["originalSeverity"] = f.get("originalSeverity", f["severity"])
                f["severity"] = sev
                f["policyVerdict"] = "FAIL"
                f["policyNote"] = f"Disallowed cipher category under {policy_name}"
                violations += 1
            elif bid in allowed_categories and "offered" in text_low and "not offered" not in text_low:
                f["originalSeverity"] = f.get("originalSeverity", f["severity"])
                f["severity"] = "OK"
                f["policyVerdict"] = "PASS"
                f["policyNote"] = f"Allowed cipher category under {policy_name}"

        non_pfs_ciphers = sorted(
            {
                c["name"]
                for c in (target.get("offeredCiphers") or [])
                if not c.get("pfs") and not c.get("anon")
            }
        )
        if require_fs and (fs_offered is False or non_pfs_ciphers):
            if non_pfs_ciphers:
                preview = ", ".join(non_pfs_ciphers[:8])
                more = f" (+{len(non_pfs_ciphers) - 8} more)" if len(non_pfs_ciphers) > 8 else ""
                fs_msg = f"{len(non_pfs_ciphers)} cipher(s) without Forward Secrecy (PFS): {preview}{more}"
            else:
                fs_msg = "Forward Secrecy (PFS) is not offered"
            _upsert_policy_finding(
                findings,
                finding_id="policy_forward_secrecy",
                section="ciphers",
                severity="HIGH" if fs_offered is False else non_compliant_cipher_sev,
                finding_text=fs_msg,
                policy_verdict="FAIL",
                policy_note=f"PFS required by {policy_name}",
                cwe="CWE-326",
            )
            violations += 1

        # 3. Offered cipher suite evaluation against allowed list & forbidden patterns
        offered_ciphers = _extract_policy_cipher_names(target)
        if offered_ciphers and (allowed_ciphers or forbidden_cipher_pats):
            unapproved: List[str] = []
            for c in offered_ciphers:
                is_forbidden = bool(
                    forbidden_cipher_pats and _matches_any_pattern(c, forbidden_cipher_pats)
                )
                is_allowed = (
                    _matches_any_pattern(c, allowed_ciphers) if allowed_ciphers else True
                )
                if is_forbidden or not is_allowed:
                    unapproved.append(c)

            if unapproved:
                preview = ", ".join(unapproved[:10])
                more = f" (+{len(unapproved) - 10} more)" if len(unapproved) > 10 else ""
                _upsert_policy_finding(
                    findings,
                    finding_id="policy_unapproved_ciphers",
                    section="ciphers",
                    severity=non_compliant_cipher_sev,
                    finding_text=f"{len(unapproved)} cipher(s) not compliant with {policy_name}: {preview}{more}",
                    policy_verdict="FAIL",
                    policy_note=f"Cipher suite not in {policy_name} allowlist",
                    cwe="CWE-327",
                )
                violations += 1

        # 4. Elliptic curve evaluation
        if allowed_curves:
            offered_curves = _extract_offered_curves(target)
            bad_curves = [
                cv for cv in offered_curves if not _matches_any_pattern(cv, allowed_curves)
            ]
            if bad_curves:
                _upsert_policy_finding(
                    findings,
                    finding_id="policy_unapproved_curves",
                    section="ciphers",
                    severity=curve_sev,
                    finding_text=f"Elliptic curve(s) outside {policy_name}: {', '.join(bad_curves)}",
                    policy_verdict="FAIL",
                    policy_note=f"Curve not approved by {policy_name}",
                    cwe="CWE-326",
                )
                violations += 1

        # 5. Certificate policy evaluation (all certs on target)
        certs = target.get("certs") or ([target["cert"]] if target.get("cert") else [])
        below_rec_msgs: List[str] = []
        weak_key_msgs: List[str] = []
        weak_sig_msgs: List[str] = []

        for c in certs:
            ktype = str(c.get("keyType") or "").upper()
            kbits = c.get("keyBits")
            if kbits is not None:
                if ktype in {"RSA", ""}:
                    if min_rsa is not None and kbits < int(min_rsa):
                        c["weakKey"] = True
                        weak_key_msgs.append(f"RSA {kbits} bits (< {min_rsa} min)")
                    elif rec_rsa is not None and kbits < int(rec_rsa):
                        below_rec_msgs.append(
                            f"RSA {kbits} bits (< {rec_rsa} recommended by {policy_name})"
                        )
                elif ktype in {"EC", "ECDSA"} and min_ec is not None and kbits < int(min_ec):
                    c["weakKey"] = True
                    weak_key_msgs.append(f"EC {kbits} bits (< {min_ec} min)")
                elif ktype == "DSA" and min_dsa is not None and kbits < int(min_dsa):
                    c["weakKey"] = True
                    weak_key_msgs.append(f"DSA {kbits} bits (< {min_dsa} min)")

            sig_low = str(c.get("sigAlgo") or "").lower()
            if sig_low and any(fs in sig_low for fs in forbidden_sigs):
                c["weakSig"] = True
                weak_sig_msgs.append(str(c.get("sigAlgo")))

            if c.get("expired") and not allow_expired:
                _upsert_policy_finding(
                    findings,
                    finding_id="cert_expirationStatus",
                    section="serverDefaults",
                    severity=expired_sev,
                    finding_text=f"Certificate expired ({c.get('notAfter') or 'unknown'})",
                    policy_verdict="FAIL",
                    policy_note=f"Expired certificate forbidden by {policy_name}",
                    cwe="CWE-298",
                )
                violations += 1
            elif (
                exp_warn_days is not None
                and not c.get("expired")
                and c.get("daysRemaining") is not None
                and int(c["daysRemaining"]) <= int(exp_warn_days)
            ):
                c["expiringSoon"] = True
                _upsert_policy_finding(
                    findings,
                    finding_id="cert_expirationStatus",
                    section="serverDefaults",
                    severity=expiring_sev,
                    finding_text=f"Expires in {c['daysRemaining']} days (<= {exp_warn_days}d policy threshold)",
                    policy_verdict="FAIL",
                    policy_note=f"Expiry threshold ({exp_warn_days}d) in {policy_name}",
                    cwe="CWE-298",
                )
                violations += 1

        if weak_key_msgs:
            _upsert_policy_finding(
                findings,
                finding_id="cert_keySize",
                section="serverDefaults",
                severity=weak_key_sev,
                finding_text="; ".join(weak_key_msgs),
                policy_verdict="FAIL",
                policy_note=f"Below minimum key length in {policy_name}",
                cwe="CWE-326",
            )
            violations += 1

        if below_rec_msgs:
            _upsert_policy_finding(
                findings,
                finding_id="policy_cert_key_recommended",
                section="serverDefaults",
                severity=below_rec_key_sev,
                finding_text="; ".join(below_rec_msgs),
                policy_verdict="FAIL",
                policy_note=f"Below recommended key length in {policy_name}",
                cwe="CWE-326",
            )
            violations += 1

        if weak_sig_msgs:
            _upsert_policy_finding(
                findings,
                finding_id="cert_signatureAlgorithm",
                section="serverDefaults",
                severity=weak_sig_sev,
                finding_text="; ".join(weak_sig_msgs),
                policy_verdict="FAIL",
                policy_note=f"Forbidden signature algorithm in {policy_name}",
                cwe="CWE-328",
            )
            violations += 1

        # Recompute raw worstSeverity after policy overrides
        worst_sev = "OK"
        worst_rank = -1
        for f in findings:
            r = SEVERITY_ORDER.get(f["severity"], 0)
            if r > worst_rank:
                worst_rank = r
                worst_sev = f["severity"]

        target["worstSeverity"] = worst_sev
        target["policyStatus"] = "FAIL" if violations > 0 else "PASS"
        target["policyViolations"] = violations

        if violations > 0:
            non_compliant_targets += 1
        else:
            compliant_targets += 1

    # Re-sort targets with updated policy severities
    payload["targets"].sort(
        key=lambda t: (
            -SEVERITY_ORDER.get(t["worstSeverity"], 0),
            t["host"],
            t["port"],
            t["service"],
        )
    )

    # Embed policy summary in report metadata (strip internal helper keys)
    clean_rules = {k: v for k, v in policy.items() if not k.startswith("_")}
    payload["meta"]["policy"] = {
        "name": policy_name,
        "version": str(policy.get("version") or ""),
        "description": str(policy.get("description") or ""),
        "file": str(policy.get("_sourceFile") or ""),
        "compliantTargets": compliant_targets,
        "nonCompliantTargets": non_compliant_targets,
        "rules": clean_rules,
    }
    return payload
