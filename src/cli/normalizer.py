"""Normalization, canonical target identity, deduplication, and metadata extraction."""

from __future__ import annotations

import datetime as _dt
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .parser import ParseResult, RawTargetScan, RejectedItem


SEVERITY_ORDER: Dict[str, int] = {
    "CRITICAL": 6,
    "HIGH": 5,
    "MEDIUM": 4,
    "LOW": 3,
    "WARN": 2,
    "INFO": 1,
    "OK": 0,
}

SEVERITY_ALIASES: Dict[str, str] = {
    "CRITICAL": "CRITICAL",
    "HIGH": "HIGH",
    "MEDIUM": "MEDIUM",
    "LOW": "LOW",
    "WARN": "WARN",
    "WARNING": "WARN",
    "INFO": "INFO",
    "DEBUG": "INFO",
    "OK": "OK",
    "FATAL": "CRITICAL",
}

STARTTLS_SERVICES = {
    "smtp",
    "smtps",
    "pop3",
    "pop3s",
    "imap",
    "imaps",
    "ftp",
    "ftps",
    "xmpp",
    "xmpps",
    "ldap",
    "ldaps",
    "irc",
    "lmtp",
    "nntp",
    "postgres",
    "postgresql",
    "mysql",
    "mssql",
    "rdp",
    "telnet",
    "sieve",
    "sip",
    "sips",
}

OPPORTUNISTIC_STARTTLS_SERVICES = {
    "smtp",
    "pop3",
    "imap",
    "ftp",
    "xmpp",
    "ldap",
    "irc",
    "lmtp",
    "nntp",
    "postgres",
    "postgresql",
    "mysql",
    "mssql",
    "telnet",
    "sieve",
    "sip",
}

HTTP_PORTS = {443, 8443, 4443, 9443, 8080, 8000, 80}

# Finding IDs that are purely structural/rating metadata (not individual TLS findings)
EXCLUDED_FINDING_IDS = {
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
    "cert",
    "rating_spec",
    "rating_doc",
    "overall_grade",
    "final_score",
    "protocol_support_score",
    "protocol_support_score_pct",
    "protocol_support_score_weighted",
    "key_exchange_score",
    "key_exchange_score_pct",
    "key_exchange_score_weighted",
    "cipher_strength_score",
    "cipher_strength_score_pct",
    "cipher_strength_score_weighted",
}

PROTOCOL_IDS = ("SSLv2", "SSLv3", "TLS1", "TLS1_1", "TLS1_2", "TLS1_3")

VULN_IDS = {
    "heartbleed",
    "CCS",
    "ticketbleed",
    "ROBOT",
    "secure_renego",
    "secure_client_renego",
    "CRIME_TLS",
    "BREACH",
    "POODLE_SSL",
    "TLS_POODLE",
    "fallback_SCSV",
    "SWEET32",
    "FREAK",
    "DROWN",
    "LOGJAM",
    "LOGJAM-common_primes",
    "BEAST",
    "BEAST_CBC_TLS1",
    "LUCKY13",
    "winshock",
    "RC4",
}

CERT_SUFFIX_RE = re.compile(r"^(.*?)\s+<cert#(\d+)>$")
KEY_BITS_RE = re.compile(r"\b(RSA|EC|ECDSA|DSA|Ed25519|Ed448)\s+(\d+)\s*bits?\b", re.IGNORECASE)
BITS_FALLBACK_RE = re.compile(r"\b(\d{3,5})\s*bits?\b", re.IGNORECASE)
DATE_RE = re.compile(r"(\d{4}-\d{2}-\d{2})(?:\s+(\d{2}:\d{2}(?::\d{2})?))?")
EXP_DAYS_RE = re.compile(r"(-?\d+)\s*days?", re.IGNORECASE)
EXT_LIFE_DAYS_RE = re.compile(r"\b(\d+)\s*(?:>\s*\d+\s*)?days?\b", re.IGNORECASE)
GRADE_CAP_RE = re.compile(r"^grade_cap_reason(?:_\d+)?$", re.IGNORECASE)
CIPHER_ROW_RE = re.compile(
    r"^(SSLv[23]|TLSv1(?:\.[123])?)\s+(x[0-9a-fA-F]+)\s+(\S+)\s+(.*)$"
)
KX_BITS_RE = re.compile(r"\b(ECDH|DH|RSA|DSA)\s+(\d+)\b", re.IGNORECASE)
CIPHER_NAME_TOKEN_RE = re.compile(
    r"\b(?:TLS_[A-Z0-9_]{6,}|(?:ECDHE|DHE|EDH|ECDH|DH|RSA|ADH|AECDH|PSK|SRP|EXP|NULL)[A-Z0-9_-]*-(?:AES|CHACHA20|CAMELLIA|ARIA|SEED|3DES|DES|RC4|NULL|IDEA|SM4)[A-Z0-9_-]*)\b"
)


@dataclass
class NormalizationOutput:
    """Complete normalized payload plus operator notices."""

    payload: Dict[str, Any]
    dedup_notices: List[str] = field(default_factory=list)
    duplicates_skipped: int = 0


def normalize_severity(raw: Any) -> str:
    s = str(raw or "INFO").strip().upper()
    return SEVERITY_ALIASES.get(s, "INFO")


def split_cert_suffix(finding_id: str) -> Tuple[str, Optional[int]]:
    """Split 'cert_commonName <cert#1>' into ('cert_commonName', 1)."""
    m = CERT_SUFFIX_RE.match(finding_id.strip())
    if m:
        return m.group(1).strip(), int(m.group(2))
    return finding_id.strip(), None


def normalize_service(raw_service: str, port: Optional[int], findings: List[Dict[str, Any]]) -> Tuple[str, str]:
    """Return (display_service, canonical_starttls_key).

    canonical_starttls_key is empty for standard HTTP/HTTPS/generic TLS so scans
    with 'HTTP' vs '' on 443 deduplicate cleanly, and non-empty for STARTTLS/protocol
    specific scans (smtp, ldap, rdp, imap, etc.).
    """
    s = (raw_service or "").strip().lower()
    # Ignore testssl.sh diagnostic messages like "Couldn't determine service, skipping all HTTP checks"
    if s and (
        "couldn't determine" in s
        or "could not determine" in s
        or "skipping" in s
        or len(s) > 32
    ):
        s = ""

    if s:
        # Handle strings like "STARTTLS SMTP" or "SMTP (STARTTLS)"
        tokens = re.findall(r"[a-z0-9]+", s)
        for tok in tokens:
            if tok in STARTTLS_SERVICES:
                return tok, tok
        if "http" in s:
            return "https", ""
        if s not in {"tls", "ssl", "unknown", "none"}:
            return s, s

    # Infer display service if none specified
    if port in HTTP_PORTS:
        return "https", ""
    for f in findings:
        fid = str(f.get("id", ""))
        if fid.startswith("HTTP_") or fid in {"HSTS", "HPKP", "security_headers"}:
            return "https", ""
    return "tls", ""


def build_canonical_identity(scan: RawTargetScan) -> Tuple[Tuple[str, int, str], str, str, str, int, str]:
    """Return (canonical_tuple, key_str, host, ip, port, display_service)."""
    host_raw = (scan.target_host or "").strip().rstrip(".").lower()
    ip_raw = (scan.ip or "").strip().lower()
    port = scan.port if scan.port is not None else 0

    # Strip surrounding brackets on IPv6 for storage
    host_clean = host_raw.strip("[]")
    ip_clean = ip_raw.strip("[]")

    host = host_clean or ip_clean or "unknown"
    ip = ip_clean or host_clean or ""

    display_service, starttls_key = normalize_service(scan.service, port, scan.findings)

    canonical_tuple = (host, port, starttls_key)

    host_fmt = f"[{host}]" if ":" in host else host
    base_key = f"{host_fmt}:{port}" if port else host_fmt
    key_str = f"{base_key}/{starttls_key}" if starttls_key else base_key

    return canonical_tuple, key_str, host, ip, port, display_service


def infer_section(base_id: str, raw_section: Optional[str]) -> str:
    """Infer logical finding section when not provided (e.g. flat JSON)."""
    if raw_section:
        return raw_section

    if base_id.startswith("pre_"):
        return "pretest"
    if base_id.startswith("clientsimulation-"):
        return "browserSimulations"
    if base_id in PROTOCOL_IDS or base_id in {"NPN", "ALPN", "ALPN_HTTP2"}:
        return "protocols"
    if base_id in VULN_IDS or base_id.startswith(("LOGJAM", "BEAST", "POODLE", "DROWN", "SWEET32", "ROBOT")):
        return "vulnerabilities"
    if base_id.startswith(("cipher", "FS", "PFS", "DH_", "curves", "ecdh", "order")):
        return "ciphers"
    if base_id.startswith(
        (
            "cert_",
            "certs_",
            "certificate_",
            "intermediate_cert",
            "OCSP",
            "DNS_CAA",
            "TLS_",
            "SSL_sessionID",
            "sessionresumption",
            "client_auth",
            "clientAuth",
            "master_key",
        )
    ):
        return "serverDefaults"
    if base_id.startswith(("HSTS", "HPKP", "HTTP_", "cookie", "security_headers", "banner_", "reverseproxy", "X-")):
        return "headerResponse"
    if base_id in EXCLUDED_FINDING_IDS or GRADE_CAP_RE.match(base_id):
        return "rating"
    return "other"


def _parse_protocol_offered(finding_text: str) -> Optional[bool]:
    txt = (finding_text or "").strip().lower()
    if not txt:
        return None
    if "not offered" in txt:
        return False
    if "offered" in txt:
        return True
    return None


def _parse_not_after_date(val: str) -> Optional[_dt.datetime]:
    m = DATE_RE.search(val or "")
    if not m:
        return None
    date_part = m.group(1)
    time_part = m.group(2)
    try:
        if time_part:
            fmt = "%Y-%m-%d %H:%M:%S" if time_part.count(":") == 2 else "%Y-%m-%d %H:%M"
            return _dt.datetime.strptime(f"{date_part} {time_part}", fmt).replace(
                tzinfo=_dt.timezone.utc
            )
        return _dt.datetime.strptime(date_part, "%Y-%m-%d").replace(
            tzinfo=_dt.timezone.utc
        )
    except ValueError:
        return None


def _parse_sans(val: str) -> List[str]:
    if not val:
        return []
    # Filter out non-hostname boilerplate emitted by testssl.sh when a cert has no SANs
    lowered = val.strip().lower()
    if (
        lowered in {"--", "none", "n/a"}
        or "no san" in lowered
        or "no subject" in lowered
        or "not present" in lowered
        or "browsers are complaining" in lowered
        or ("missing" in lowered and ("san" in lowered or "not ok" in lowered))
    ):
        return []
    # Remove testssl.sh helper prefixes like "DNS:" or trailing notes
    cleaned = re.sub(r"\bDNS:", "", val)
    parts = [p.strip().strip(",") for p in re.split(r"[\s,;]+", cleaned) if p.strip()]
    seen: set[str] = set()
    out: List[str] = []
    for p in parts:
        if p and p not in {"--", "(none)"} and p.lower() not in seen:
            seen.add(p.lower())
            out.append(p)
    return out


def _extract_certs(
    raw_findings: List[Dict[str, Any]],
    ref_time: _dt.datetime,
) -> List[Dict[str, Any]]:
    """Extract one or more structured certificate objects (handling <cert#1>, <cert#2>)."""
    buckets: Dict[int, Dict[str, Any]] = {}

    for item in raw_findings:
        fid = str(item.get("id", "")).strip()
        base_id, cert_idx = split_cert_suffix(fid)
        if not base_id.startswith("cert_") and base_id not in {"OCSP_stapling"}:
            continue

        idx = cert_idx if cert_idx is not None else 0
        bucket = buckets.setdefault(
            idx,
            {
                "certIndex": idx if cert_idx is not None else 1,
                "cn": "",
                "sans": [],
                "issuer": "",
                "notBefore": "",
                "notAfter": "",
                "daysRemaining": None,
                "keySize": "",
                "keyBits": None,
                "keyType": "",
                "sigAlgo": "",
                "selfSigned": False,
                "selfSignedCaInChain": False,
                "chainIncomplete": False,
                "untrustedCa": False,
                "chainExpired": False,
                "hostnameMismatch": False,
                "trustStatus": "unknown",
                "trustDetail": "",
                "hostMatchStatus": "unknown",
                "hostMatchDetail": "",
                "weakKey": False,
                "weakSig": False,
                "wildcard": False,
                "expired": False,
                "expiringSoon": False,
                "validityDays": None,
                "longValidity": False,
                "missingSan": False,
                "fingerprint": "",
                "_expStatusText": "",
                "_expStatusSev": "",
                "_extLifeText": "",
                "_extLifeSev": "",
                "_sanSev": "",
                "_sanRaw": "",
                "_keySev": "",
                "_sigSev": "",
                "_chainText": "",
                "_chainSev": "",
                "_hostTrustText": "",
                "_hostTrustSev": "",
            },
        )

        val = str(item.get("finding", "") or "").strip()
        sev = normalize_severity(item.get("severity"))

        if base_id == "cert_commonName" and val:
            bucket["cn"] = val
        elif base_id == "cert_commonName_wo_SNI" and val and not bucket["cn"]:
            bucket["cn"] = val
        elif base_id == "cert_subjectAltName" and val:
            bucket["sans"] = _parse_sans(val)
            bucket["_sanSev"] = sev
            bucket["_sanRaw"] = val
        elif base_id in {"cert_caIssuers", "cert_issuer"} and val:
            if base_id == "cert_issuer" or not bucket["issuer"]:
                bucket["issuer"] = val
        elif base_id == "cert_notBefore" and val:
            m = DATE_RE.search(val)
            bucket["notBefore"] = m.group(1) if m else val
            bucket["_notBeforeRaw"] = val
        elif base_id == "cert_notAfter" and val:
            m = DATE_RE.search(val)
            bucket["notAfter"] = m.group(1) if m else val
            bucket["_notAfterRaw"] = val
        elif base_id == "cert_expirationStatus" and val:
            bucket["_expStatusText"] = val
            bucket["_expStatusSev"] = sev
        elif base_id == "cert_extlifeSpan" and val:
            bucket["_extLifeText"] = val
            bucket["_extLifeSev"] = sev
        elif base_id == "cert_keySize" and val:
            bucket["keySize"] = val
            bucket["_keySev"] = sev
        elif base_id == "cert_signatureAlgorithm" and val:
            bucket["sigAlgo"] = val
            bucket["_sigSev"] = sev
        elif base_id == "cert_fingerprintSHA256" and val:
            fp = val.replace(":", "").replace(" ", "").lower()
            bucket["fingerprint"] = f"sha256:{fp}" if not fp.startswith("sha256:") else fp
        elif base_id == "cert_fingerprintSHA1" and val and not bucket["fingerprint"]:
            fp = val.replace(":", "").replace(" ", "").lower()
            bucket["fingerprint"] = f"sha1:{fp}" if not fp.startswith("sha1:") else fp
        elif base_id == "cert_chain_of_trust" and val:
            bucket["_chainText"] = f"{bucket['_chainText']}; {val}".strip("; ") if bucket["_chainText"] else val
            if SEVERITY_ORDER.get(sev, 0) > SEVERITY_ORDER.get(bucket["_chainSev"], 0):
                bucket["_chainSev"] = sev
        elif base_id == "cert_trust" and val:
            bucket["_hostTrustText"] = f"{bucket['_hostTrustText']}; {val}".strip("; ") if bucket["_hostTrustText"] else val
            if SEVERITY_ORDER.get(sev, 0) > SEVERITY_ORDER.get(bucket["_hostTrustSev"], 0):
                bucket["_hostTrustSev"] = sev

    certs: List[Dict[str, Any]] = []
    for idx in sorted(buckets.keys()):
        b = buckets[idx]
        # Skip empty buckets that only had OCSP_stapling without any cert metadata
        if not any(
            [
                b["cn"],
                b["sans"],
                b["issuer"],
                b["notAfter"],
                b["keySize"],
                b["sigAlgo"],
                b["fingerprint"],
            ]
        ):
            continue

        # Days remaining
        days_remaining: Optional[int] = None
        not_after_raw = b.get("_notAfterRaw", b["notAfter"])
        dt_after = _parse_not_after_date(not_after_raw)
        if dt_after is not None:
            delta = dt_after - ref_time
            days_remaining = int(delta.total_seconds() // 86400)
        elif b["_expStatusText"]:
            m_days = EXP_DAYS_RE.search(b["_expStatusText"])
            if m_days:
                days_remaining = int(m_days.group(1))
            elif "expired" in b["_expStatusText"].lower():
                days_remaining = -1

        b["daysRemaining"] = days_remaining
        exp_text_lower = b["_expStatusText"].lower()
        b["expired"] = (
            (days_remaining is not None and days_remaining < 0)
            or ("expired" in exp_text_lower and "not expired" not in exp_text_lower)
        )
        b["expiringSoon"] = (
            not b["expired"] and days_remaining is not None and days_remaining <= 30
        )

        # Key size / weak key analysis
        key_text = b["keySize"]
        m_key = KEY_BITS_RE.search(key_text)
        if m_key:
            b["keyType"] = m_key.group(1).upper()
            b["keyBits"] = int(m_key.group(2))
        else:
            m_bits = BITS_FALLBACK_RE.search(key_text)
            if m_bits:
                b["keyBits"] = int(m_bits.group(1))
            if "ed25519" in key_text.lower():
                b["keyType"] = "ED25519"
                b["keyBits"] = 256
            elif "ed448" in key_text.lower():
                b["keyType"] = "ED448"
                b["keyBits"] = 448

        weak_key = False
        if b["keyBits"] is not None:
            if b["keyType"] in {"RSA", "DSA", ""}:
                weak_key = b["keyBits"] < 2048
            elif b["keyType"] in {"EC", "ECDSA"}:
                weak_key = b["keyBits"] < 224
        if SEVERITY_ORDER.get(b["_keySev"], 0) >= SEVERITY_ORDER["MEDIUM"]:
            weak_key = True
        b["weakKey"] = weak_key

        # Signature algorithm / weak signature analysis
        sig_lower = b["sigAlgo"].lower()
        weak_sig = any(tok in sig_lower for tok in ("sha1", "sha-1", "md5", "md2", "md4"))
        if SEVERITY_ORDER.get(b["_sigSev"], 0) >= SEVERITY_ORDER["MEDIUM"]:
            weak_sig = True
        b["weakSig"] = weak_sig

        # Certificate chain trust & hostname match classification
        chain_raw = b["_chainText"].strip()
        chain_lower = chain_raw.lower()
        chain_sev = b["_chainSev"]
        host_raw = b["_hostTrustText"].strip()
        host_lower = host_raw.lower()
        host_sev = b["_hostTrustSev"]

        self_signed_ca_in_chain = (
            "self signed ca in chain" in chain_lower
            or "self-signed ca in chain" in chain_lower
            or "self signed ca in chain" in host_lower
            or "self-signed ca in chain" in host_lower
        )
        chain_no_ca_phrase = re.sub(r"self[- ]signed\s+ca\s+in\s+chain", "", chain_lower)
        host_no_ca_phrase = re.sub(r"self[- ]signed\s+ca\s+in\s+chain", "", host_lower)
        self_signed = (
            "self-signed" in chain_no_ca_phrase
            or "self signed" in chain_no_ca_phrase
            or "self-signed" in host_no_ca_phrase
            or "self signed" in host_no_ca_phrase
        )
        if (
            not self_signed
            and not self_signed_ca_in_chain
            and b["cn"]
            and b["issuer"]
            and b["cn"].lower() == b["issuer"].lower()
            and any(tok in f"{chain_lower} {host_lower}" for tok in ("not ok", "failed", "untrusted"))
        ):
            self_signed = True

        chain_incomplete = "chain incomplete" in chain_lower or "incomplete" in chain_lower
        chain_expired = (
            ("expired" in chain_lower and "not expired" not in chain_lower)
            or "not yet valid" in chain_lower
        )
        explicit_untrusted_ca = any(
            tok in chain_lower
            for tok in (
                "untrusted",
                "not trusted",
                "unknown ca",
                "unable to get local issuer",
                "unable to verify",
            )
        )
        chain_actionable = SEVERITY_ORDER.get(chain_sev, 0) >= SEVERITY_ORDER["LOW"] or any(
            tok in chain_lower for tok in ("not ok", "failed")
        )
        untrusted_ca = explicit_untrusted_ca or (
            chain_actionable
            and not self_signed
            and not self_signed_ca_in_chain
            and not chain_incomplete
            and not chain_expired
        )

        if chain_expired:
            trust_status = "chain_expired"
        elif chain_incomplete and (untrusted_ca or self_signed_ca_in_chain):
            trust_status = "incomplete_untrusted"
        elif chain_incomplete:
            trust_status = "chain_incomplete"
        elif self_signed:
            trust_status = "self_signed"
        elif self_signed_ca_in_chain:
            trust_status = "self_signed_ca_in_chain"
        elif untrusted_ca:
            trust_status = "untrusted_ca"
        elif chain_raw and (chain_sev == "OK" or chain_lower.startswith(("ok", "passed"))):
            trust_status = "ok"
        else:
            trust_status = "unknown"

        hostname_mismatch = any(
            tok in host_lower for tok in ("does not match", "mismatch", "wrong host")
        )
        if hostname_mismatch:
            host_match_status = "mismatch"
        elif host_raw and (host_sev == "OK" or host_lower.startswith("ok")):
            host_match_status = "ok"
        else:
            host_match_status = "unknown"

        b["selfSigned"] = self_signed
        b["selfSignedCaInChain"] = self_signed_ca_in_chain
        b["chainIncomplete"] = chain_incomplete
        b["untrustedCa"] = untrusted_ca
        b["chainExpired"] = chain_expired
        b["hostnameMismatch"] = hostname_mismatch
        b["trustStatus"] = trust_status
        b["trustDetail"] = chain_raw or (host_raw if (self_signed or self_signed_ca_in_chain) else "")
        b["hostMatchStatus"] = host_match_status
        b["hostMatchDetail"] = host_raw

        # Wildcard detection
        wildcard = (
            b["cn"] == "*"
            or b["cn"].startswith("*.")
            or any(s == "*" or s.startswith("*.") for s in b["sans"])
        )
        b["wildcard"] = wildcard

        # Validity lifespan (days) & >398-day long-validity detection
        dt_before = _parse_not_after_date(b.get("_notBeforeRaw", b["notBefore"]))
        validity_days: Optional[int] = None
        if dt_before is not None and dt_after is not None:
            validity_days = max(0, int((dt_after - dt_before).total_seconds() // 86400))
        elif b["_extLifeText"]:
            m_life = EXT_LIFE_DAYS_RE.search(b["_extLifeText"])
            if m_life:
                validity_days = int(m_life.group(1))
        b["validityDays"] = validity_days
        b["longValidity"] = (
            SEVERITY_ORDER.get(b["_extLifeSev"], 0) >= SEVERITY_ORDER["MEDIUM"]
            or (validity_days is not None and validity_days > 398)
        )

        # Missing SAN detection
        san_raw_low = b["_sanRaw"].lower()
        b["missingSan"] = (
            "no san" in san_raw_low
            or SEVERITY_ORDER.get(b["_sanSev"], 0) >= SEVERITY_ORDER["MEDIUM"]
            or (bool(b["_sanRaw"]) and len(b["sans"]) == 0)
        )

        # Clean private helper keys
        clean_cert = {k: v for k, v in b.items() if not k.startswith("_")}
        certs.append(clean_cert)

    return certs


def _classify_cipher_properties(
    protocol: str,
    name: str,
    kx: str,
    kx_bits: Optional[int],
    enc: str,
    enc_bits: Optional[int],
    severity: str,
    hex_code: str = "",
) -> Dict[str, Any]:
    """Derive normalized cipher attributes (kx, enc, encBits, mac, pfs)."""
    up = name.upper()

    # Key exchange & PFS
    if not kx:
        if protocol == "TLSv1.3" or up.startswith("TLS_AES_") or up.startswith("TLS_CHACHA20_"):
            kx = "TLS1.3"
        elif "ECDHE" in up:
            kx = "ECDHE"
        elif "DHE" in up or "EDH" in up:
            kx = "DHE"
        elif "ADH" in up or "AECDH" in up or "_ANON_" in up:
            kx = "ANON"
        elif "RSA" in up:
            kx = "RSA"

    is_anon = any(tok in up for tok in ("_ANON_", "ADH-", "AECDH-", "DH_ANON", "ECDH_ANON")) or kx.upper() in {"ANON", "ADH", "AECDH"}
    if protocol == "TLSv1.3" or up.startswith(("TLS_AES_", "TLS_CHACHA20_")):
        pfs = True
    elif is_anon:
        pfs = False
    elif "ECDHE" in up or "DHE" in up or "EDH" in up:
        pfs = True
    elif kx.upper() in {"ECDHE", "DHE", "EDH"}:
        pfs = True
    elif kx.upper() in {"RSA", "STATIC", "PSK"}:
        pfs = False
    else:
        pfs = False

    # Encryption & bit length inference if omitted
    if not enc:
        if "3DES" in up or "DES_EDE" in up or "DES-CBC3" in up:
            enc = "3DES"
        elif "DES" in up:
            enc = "DES"
        elif "RC4" in up:
            enc = "RC4"
        elif "CHACHA20" in up:
            enc = "CHACHA20"
        elif "CAMELLIA" in up:
            enc = "Camellia"
        elif "ARIA" in up:
            enc = "ARIA"
        elif "SEED" in up:
            enc = "SEED"
        elif "IDEA" in up:
            enc = "IDEA"
        elif "NULL" in up:
            enc = "NULL"
        elif "AES" in up:
            if "GCM" in up:
                enc = "AESGCM"
            elif "CCM_8" in up or "CCM8" in up:
                enc = "AESCCM8"
            elif "CCM" in up:
                enc = "AESCCM"
            else:
                enc = "AES"

    if enc_bits is None:
        if enc == "NULL" or "WITH_NULL" in up or "-NULL-" in up:
            enc_bits = 0
        elif enc == "DES" or "DES40" in up or "EXPORT" in up:
            enc_bits = 40 if "40" in up else 56
        elif enc == "3DES":
            enc_bits = 168
        elif "256" in up or "CHACHA20" in up:
            enc_bits = 256
        elif "128" in up:
            enc_bits = 128

    # MAC / PRF
    if any(tok in up for tok in ("GCM", "CCM", "POLY1305")):
        mac = "AEAD"
    elif up.endswith("_SHA384") or up.endswith("-SHA384"):
        mac = "SHA384"
    elif up.endswith("_SHA256") or up.endswith("-SHA256"):
        mac = "SHA256"
    elif up.endswith("_SHA") or up.endswith("-SHA"):
        mac = "SHA1"
    elif up.endswith("_MD5") or up.endswith("-MD5"):
        mac = "MD5"
    else:
        mac = ""

    return {
        "protocol": protocol,
        "hex": hex_code,
        "name": name,
        "kx": kx,
        "kxBits": kx_bits,
        "enc": enc,
        "encBits": enc_bits,
        "mac": mac,
        "pfs": pfs,
        "anon": is_anon,
        "severity": severity,
    }


def _extract_offered_ciphers(raw_findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Extract and deduplicate offered cipher suites from cipher-*, FS_ciphers, and cipherorder_*."""
    ciphers: List[Dict[str, Any]] = []
    seen: set[Tuple[str, str]] = set()

    # Pass 1: Detailed per-protocol cipher rows (from -E / -P in serverPreferences & cipherTests)
    for item in raw_findings:
        fid = str(item.get("id", "")).strip()
        if not fid.startswith(("cipher-tls", "cipher-ssl", "cipher_tls", "cipher_ssl")):
            continue
        text = str(item.get("finding", "") or "").strip()
        sev = normalize_severity(item.get("severity"))
        m = CIPHER_ROW_RE.match(text)
        if not m:
            continue
        proto, hex_code, cname, rest = m.group(1), m.group(2), m.group(3), m.group(4).strip()
        key = (proto, cname.upper())
        if key in seen:
            continue
        seen.add(key)

        # Parse trailing columns e.g. "ECDH 521   3DES   168", "DH 2048    AES    128", "RSA   DES   56"
        kx = ""
        kx_bits: Optional[int] = None
        enc = ""
        enc_bits: Optional[int] = None

        m_kx = KX_BITS_RE.search(rest)
        if m_kx:
            kx = m_kx.group(1).upper()
            kx_bits = int(m_kx.group(2))
            after_kx = rest[m_kx.end():].strip()
        else:
            parts = rest.split()
            if parts:
                kx = parts[0].upper()
                after_kx = " ".join(parts[1:])
            else:
                after_kx = ""

        tail = after_kx.split()
        if len(tail) >= 2 and tail[-1].isdigit():
            enc = tail[0]
            enc_bits = int(tail[-1])
        elif len(tail) == 1:
            if tail[0].isdigit():
                enc_bits = int(tail[0])
            else:
                enc = tail[0]

        ciphers.append(
            _classify_cipher_properties(
                protocol=proto,
                name=cname,
                kx=kx,
                kx_bits=kx_bits,
                enc=enc,
                enc_bits=enc_bits,
                severity=sev,
                hex_code=hex_code,
            )
        )

    # Pass 2: Fallback to FS_ciphers / cipherorder_* / BEAST_CBC_TLS1 if no per-cipher rows present
    if not ciphers:
        for item in raw_findings:
            fid = str(item.get("id", "")).strip()
            text = str(item.get("finding", "") or "").strip()
            if not text or "not offered" in text.lower():
                continue
            if fid in {"FS_ciphers", "BEAST_CBC_TLS1"} or fid.startswith("cipherorder_"):
                proto = ""
                if fid.startswith("cipherorder_"):
                    proto = fid.split("_", 1)[1].replace("_", ".")
                elif fid == "BEAST_CBC_TLS1":
                    proto = "TLSv1"
                sev = normalize_severity(item.get("severity"))
                for m in CIPHER_NAME_TOKEN_RE.finditer(text):
                    cname = m.group(0)
                    key = (proto, cname.upper())
                    if key in seen:
                        continue
                    seen.add(key)
                    ciphers.append(
                        _classify_cipher_properties(
                            protocol=proto,
                            name=cname,
                            kx="",
                            kx_bits=None,
                            enc="",
                            enc_bits=None,
                            severity=sev,
                        )
                    )

    return ciphers


def _dedup_rank(scan: RawTargetScan) -> Tuple[float, int, str]:
    """Higher tuple wins during deduplication.

    Compares startTime epoch if available, falling back to file modification time,
    then higher finding count.
    """
    effective_ts = (
        float(scan.start_time) if scan.start_time is not None else float(scan.file_mtime)
    )
    return (effective_ts, len(scan.findings), scan.source_file)


def apply_client_safe_mode(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Strip operator-internal filenames and rejected/error logs for client sharing."""
    meta = payload.setdefault("meta", {})
    meta["clientMode"] = True
    meta["rejected"] = []
    stats = meta.get("stats")
    if isinstance(stats, dict):
        stats["rejectedCount"] = 0
        stats["duplicatesSkipped"] = 0
        stats["filesScanned"] = 0
    policy = meta.get("policy")
    if isinstance(policy, dict) and "file" in policy:
        policy["file"] = ""
    for target in payload.get("targets", []):
        target["sourceFile"] = None
    return payload


def normalize_scan_results(
    parse_result: ParseResult,
    title: str = "TLSView Report",
    tool_version: str = "0.1.0",
    reference_time: Optional[_dt.datetime] = None,
    noise_preset: str = "internal",
) -> NormalizationOutput:
    """Deduplicate, normalize, and assemble the canonical TLSView data payload."""
    ref_time = reference_time or _dt.datetime.now(_dt.timezone.utc)

    # Group raw scans by canonical target key for deduplication
    grouped: Dict[Tuple[str, int, str], List[Tuple[str, str, str, int, str, RawTargetScan]]] = {}
    for scan in parse_result.targets:
        canon, key_str, host, ip, port, display_service = build_canonical_identity(scan)
        grouped.setdefault(canon, []).append(
            (key_str, host, ip, port, display_service, scan)
        )

    dedup_notices: List[str] = []
    duplicates_skipped = 0
    normalized_targets: List[Dict[str, Any]] = []

    for canon, entries in grouped.items():
        if len(entries) > 1:
            entries_sorted = sorted(
                entries, key=lambda item: _dedup_rank(item[5]), reverse=True
            )
            winner = entries_sorted[0]
            losers = entries_sorted[1:]
            duplicates_skipped += len(losers)
            skipped_names = ", ".join(loser[5].source_file for loser in losers)
            dedup_notices.append(
                f"[DEDUP] {winner[0]} found in {len(entries)} files "
                f"— kept {winner[5].source_file}, skipped {skipped_names}"
            )
        else:
            winner = entries[0]

        key_str, host, ip, port, display_service, scan = winner

        protocols: Dict[str, Optional[bool]] = {p: None for p in PROTOCOL_IDS}
        findings_out: List[Dict[str, Any]] = []
        seen_cipher_findings: set[Tuple[str, str]] = set()
        saw_starttls_hint = "starttls" in (scan.service or "").lower()

        for item in scan.findings:
            fid = str(item.get("id", "")).strip()
            if not fid:
                continue
            base_id, cert_idx = split_cert_suffix(fid)
            sev = normalize_severity(item.get("severity"))
            finding_text = str(item.get("finding", "") or "").strip()
            raw_section = item.get("_section")
            section = infer_section(base_id, raw_section)

            # Extract protocol offer booleans
            if base_id in protocols:
                protocols[base_id] = _parse_protocol_offered(finding_text)

            if "starttls" in finding_text.lower() and (
                base_id == "service" or GRADE_CAP_RE.match(base_id) or base_id.startswith("pre_")
            ):
                saw_starttls_hint = True

            # Strip testssl.sh rating/grade metadata (TLSView relies on severities & policies)
            if base_id == "overall_grade" or GRADE_CAP_RE.match(base_id):
                continue
            if (
                base_id in EXCLUDED_FINDING_IDS
                or base_id.endswith("_score")
                or base_id.endswith("_score_pct")
                or base_id.endswith("_score_weighted")
            ):
                continue

            # Deduplicate identical per-cipher findings emitted in both serverPreferences and cipherTests
            if base_id.startswith(("cipher-tls", "cipher-ssl", "cipher_tls", "cipher_ssl")):
                ckey = (fid, finding_text)
                if ckey in seen_cipher_findings:
                    continue
                seen_cipher_findings.add(ckey)

            cve_val = str(item.get("cve", "") or "").strip() or None
            cwe_val = str(item.get("cwe", "") or "").strip() or None

            findings_out.append(
                {
                    "id": fid,
                    "baseId": base_id,
                    "certIndex": cert_idx,
                    "section": section,
                    "severity": sev,
                    "finding": finding_text,
                    "cve": cve_val,
                    "cwe": cwe_val,
                }
            )

        certs = _extract_certs(scan.findings, ref_time=ref_time)
        primary_cert = certs[0] if certs else None
        offered_ciphers = _extract_offered_ciphers(scan.findings)
        rdns_clean = (scan.rdns or "").strip().rstrip(".")
        if rdns_clean in {"", "--"}:
            rdns_clean = None

        is_starttls = saw_starttls_hint or (display_service in OPPORTUNISTIC_STARTTLS_SERVICES)

        # Compute raw worst severity across all findings on this target
        worst_sev = "OK"
        worst_rank = -1
        for f in findings_out:
            r = SEVERITY_ORDER.get(f["severity"], 0)
            if r > worst_rank:
                worst_rank = r
                worst_sev = f["severity"]

        effective_scan_time = (
            scan.start_time if scan.start_time is not None else int(scan.file_mtime)
        )

        normalized_targets.append(
            {
                "key": key_str,
                "host": host,
                "ip": ip,
                "rDNS": rdns_clean,
                "port": port,
                "service": display_service,
                "starttls": is_starttls,
                "sourceFile": scan.source_file,
                "scanTime": effective_scan_time,
                "worstSeverity": worst_sev,
                "protocols": protocols,
                "offeredCiphers": offered_ciphers,
                "cert": primary_cert,
                "certs": certs,
                "findings": findings_out,
            }
        )

    # Sort targets deterministically: worstSeverity desc, then host/port asc
    normalized_targets.sort(
        key=lambda t: (
            -SEVERITY_ORDER.get(t["worstSeverity"], 0),
            t["host"],
            t["port"],
            t["service"],
        )
    )

    rejected_dicts = [r.to_dict() for r in parse_result.rejected]

    payload: Dict[str, Any] = {
        "meta": {
            "title": title,
            "generatedAt": ref_time.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "toolVersion": tool_version,
            "clientMode": False,
            "defaultNoisePreset": noise_preset,
            "stats": {
                "filesScanned": parse_result.files_scanned,
                "targetsAccepted": len(normalized_targets),
                "duplicatesSkipped": duplicates_skipped,
                "rejectedCount": len(rejected_dicts),
            },
            "rejected": rejected_dicts,
        },
        "targets": normalized_targets,
    }

    return NormalizationOutput(
        payload=payload,
        dedup_notices=dedup_notices,
        duplicates_skipped=duplicates_skipped,
    )
