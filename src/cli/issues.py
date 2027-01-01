"""Pentest Report Issue Aggregator for TLSView.

Maps normalized testssl.sh target data (protocols, structured offeredCiphers,
certificates, and vulnerability checks) onto the 25 standardized pentest
reporting issues so operators can copy paste-ready issue summaries, prose
descriptions, affected endpoint tables, and Issue x Target matrices directly
into assessment reports.
"""

from __future__ import annotations

import fnmatch
from typing import Any, Dict, List, Optional, Sequence, Set

from .normalizer import SEVERITY_ORDER


# BSI TR-02102-2 recommended cipher suites (IANA + OpenSSL names) used to
# identify algorithms outside explicit BSI recommendations.
BSI_RECOMMENDED_CIPHERS: Set[str] = {
    "TLS_AES_128_GCM_SHA256",
    "TLS_AES_256_GCM_SHA384",
    "TLS_AES_128_CCM_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_ECDSA_WITH_AES_128_CCM",
    "TLS_ECDHE_ECDSA_WITH_AES_256_CCM",
    "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
    "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
    "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_DHE_RSA_WITH_AES_128_CCM",
    "TLS_DHE_RSA_WITH_AES_256_CCM",
    "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
    "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
    "TLS_DHE_RSA_WITH_AES_256_CBC_SHA384",
    "ECDHE-ECDSA-AES128-GCM-SHA256",
    "ECDHE-ECDSA-AES256-GCM-SHA384",
    "ECDHE-ECDSA-AES128-CCM",
    "ECDHE-ECDSA-AES256-CCM",
    "ECDHE-ECDSA-AES128-SHA256",
    "ECDHE-ECDSA-AES256-SHA384",
    "ECDHE-RSA-AES128-GCM-SHA256",
    "ECDHE-RSA-AES256-GCM-SHA384",
    "ECDHE-RSA-AES128-SHA256",
    "ECDHE-RSA-AES256-SHA384",
    "DHE-RSA-AES128-GCM-SHA256",
    "DHE-RSA-AES256-GCM-SHA384",
    "DHE-RSA-AES128-CCM",
    "DHE-RSA-AES256-CCM",
    "DHE-RSA-AES128-SHA256",
    "DHE-RSA-AES256-SHA256",
    "DHE-RSA-AES256-SHA384",
}

TRANSIENT_ERROR_MARKERS = (
    "check failed",
    "couldn't connect",
    "could not connect",
    "handshake didn't succeed",
    "unable to connect",
    "timeout",
    "no session data",
)


ISSUE_CATALOG: List[Dict[str, Any]] = [
    {
        "id": "outdated_openssl",
        "title": "Outdated OpenSSL Version",
        "category": "Vulnerabilities",
        "defaultSeverity": "CRITICAL",
        "noiseRule": None,
        "description": (
            "The server is running an outdated version of OpenSSL which is, amongst others, "
            "vulnerable to the heartbleed bug. An attacker might be able to exploit an error "
            "in the heartbeat protocol to obtain information from the memory of the server. "
            "This could also include sensitive information, i.e., cryptographic keys or session information."
        ),
    },
    {
        "id": "outdated_protocols_ssl",
        "title": "Support of Outdated Protocol Versions SSLv2 / SSLv3",
        "category": "Protocols",
        "defaultSeverity": "CRITICAL",
        "noiseRule": None,
        "description": (
            "For the versions SSLv2 and SSLv3, various successful attacks on the confidentiality "
            "of the transmitted information were demonstrated in the past. Especially, the DROWN "
            "and POODLE attacks should be noted in this context because an attacker, who conducts "
            "the attacks, is able to exploit weaknesses in the design of the protocols with regard "
            "to the applied padding mechanism."
        ),
    },
    {
        "id": "deprecated_protocols_tls",
        "title": "Support of Deprecated Protocol Versions",
        "category": "Protocols",
        "defaultSeverity": "MEDIUM",
        "noiseRule": None,
        "description": (
            "The BSI does not recommend enabling support for TLS 1.0 and TLS 1.1. It is known "
            "that TLS 1.0 contains weaknesses in the design of the protocol, which have already "
            "been exploited successfully in the BEAST attack. Additionally, TLS 1.0 and TLS 1.1 "
            "do only support hash algorithms from the SHA-1 family, which should not be used in the future."
        ),
    },
    {
        "id": "short_key_lengths",
        "title": "Support of Short Key Lengths",
        "category": "Ciphers",
        "defaultSeverity": "HIGH",
        "noiseRule": None,
        "description": (
            "If short keys are used to secure the communication, a third party that is able to "
            "obtain the ciphertext might also be able to decrypt it and obtain the communication "
            "in clear text. Key lengths should be chosen to comply with the recommendations of the "
            "BSI, effectively at least 128 bits should be required for AES."
        ),
    },
    {
        "id": "rc4_des",
        "title": "Support of RC4/DES",
        "category": "Ciphers",
        "defaultSeverity": "HIGH",
        "noiseRule": None,
        "description": (
            "The encryption algorithms RC4 and DES have been proven to be weak. Researchers have "
            "already demonstrated successful attacks on these algorithms. The use of RC4 for TLS "
            "has also been banned by the IETF in RFC 7465."
        ),
    },
    {
        "id": "triple_des",
        "title": "Support of Triple DES (3DES)",
        "category": "Ciphers",
        "defaultSeverity": "MEDIUM",
        "noiseRule": None,
        "description": (
            "In 2016, researchers demonstrated the Sweet32 attack which enables an attacker to "
            "obtain plain text from cipher text, given a large amount of cipher text encrypted "
            "with the same key. Though the attack is not considered to be easily executable in a "
            "productive environment, it is no longer recommended to support Triple DES."
        ),
    },
    {
        "id": "sha1_md5",
        "title": "Support of SHA-1/MD5",
        "category": "Ciphers",
        "defaultSeverity": "LOW",
        "noiseRule": None,
        "description": (
            "The hash algorithms MD5 and SHA-1 appear to exhibit an insufficient collision "
            "resistance that an attacker might exploit to modify the transmitted data. Successful "
            "attacks on SHA-1 and MD5 have already been demonstrated. The missing support for "
            "secure hash algorithms is also a reason for the recommendation to no longer support TLS 1.0."
        ),
    },
    {
        "id": "short_dh_primes",
        "title": "Use of Short DH Primes",
        "category": "Key Exchange",
        "defaultSeverity": "MEDIUM",
        "noiseRule": None,
        "description": (
            "For the Diffie-Hellman key exchange, so-called DH groups of primes are required that "
            "have a certain length. Recent research led to the conclusion that DH groups that "
            "contain primes with a length of 2000 bits or less do not sufficiently protect from "
            "man-in-the-middle attacks, which was demonstrated by the Logjam attack."
        ),
    },
    {
        "id": "anonymous_dh",
        "title": "Support of Anonymous DH",
        "category": "Key Exchange",
        "defaultSeverity": "CRITICAL",
        "noiseRule": None,
        "description": (
            "The Diffie-Hellman key exchange allows client and server to agree on a shared secret "
            "an attacker is not able to obtain, even with access to all exchanged messages. However, "
            "in case an attacker is able to intercept the key exchange and replace the transmitted "
            "information, he may perform a TLS handshake with client and server each and effectively "
            "obtain the clear text information transmitted between both communication partners. "
            "By using anonymous Diffie-Hellman key exchange, server authentication is not active."
        ),
    },
    {
        "id": "secure_renego_missing",
        "title": "Secure Renegotiation Missing",
        "category": "Protocol Controls",
        "defaultSeverity": "MEDIUM",
        "noiseRule": None,
        "description": (
            "The analyzed server supports only insecure renegotiation of the TLS channel. Due to "
            "a design flaw in the protocol of older TLS specifications and implementations, an "
            "attacker in a man-in-the-middle position might be able to inject data into the "
            "encrypted channel and therefore undermine the confidentiality and authenticity of the transmitted data."
        ),
    },
    {
        "id": "non_bsi_algorithms",
        "title": "Support of Algorithms Not Explicitly Recommended by BSI",
        "category": "Ciphers",
        "defaultSeverity": "INFO",
        "noiseRule": None,
        "description": (
            "The server supports encryption algorithms which are not explicitly categorized as "
            '"recommended" by the BSI. However, this does not imply that these algorithms are '
            "considered insecure or explicitly discouraged. Instead, they fall outside the scope "
            "of explicit BSI recommendations."
        ),
    },
    {
        "id": "deflate_compression",
        "title": "Support of Deflate Compression",
        "category": "Compression",
        "defaultSeverity": "HIGH",
        "noiseRule": None,
        "description": (
            "If data is compressed on application layer before being encrypted in order to reduce "
            "the transmitted amount of data, parts of the plain text are easier to guess for an "
            "attacker. Hence, he might be able to recover even more plain text by mounting a "
            "known-plaintext attack on the cipher text. This attack has been demonstrated in the "
            "past, especially by the CRIME attack."
        ),
    },
    {
        "id": "gzip_compression",
        "title": "Support of Gzip Compression",
        "category": "Compression",
        "defaultSeverity": "MEDIUM",
        "noiseRule": None,
        "description": (
            "If data is compressed on application layer before being encrypted in order to reduce "
            "the transmitted amount of data, parts of the plain text are easier to guess for an "
            "attacker. Hence, he might be able to recover even more plain text by mounting a "
            "known-plaintext attack on the cipher text. This attack has been demonstrated in the "
            "past, especially by the BREACH attack."
        ),
    },
    {
        "id": "no_pfs",
        "title": "Support of Cipher Suites without Perfect Forward Secrecy",
        "category": "Key Exchange",
        "defaultSeverity": "MEDIUM",
        "noiseRule": None,
        "description": (
            "In case the private key of the server is disclosed, stolen, or otherwise compromised, "
            "connections could be decrypted that have been recorded in the past. If the encryption "
            "is based on PFS, only connections that have been established after the compromise are "
            "affected by the attack. Therefore, only cipher suites that support ephemeral "
            "Diffie-Hellman algorithms (ECDHE or DHE) should be supported."
        ),
    },
    {
        "id": "fallback_scsv_missing",
        "title": "TLS Fallback SCSV not Supported",
        "category": "Protocol Controls",
        "defaultSeverity": "LOW",
        "noiseRule": None,
        "description": (
            "TLS fallback Signaling Cipher Suite Value (SCSV) prevents attackers from performing "
            "downgrade attacks. If the server is able to interpret SCSV, a client can additionally "
            "inform the server that it supports newer protocol versions, which can prevent a downgrade attack."
        ),
    },
    {
        "id": "client_initiated_renego",
        "title": "TLS Client-Initiated Session Renegotiation",
        "category": "Protocol Controls",
        "defaultSeverity": "HIGH",
        "noiseRule": None,
        "description": (
            "The initialization as well as the renegotiation of a TLS secured connection causes "
            "an increased CPU utilization on client and server side for a short amount of time, "
            "due to the fact that new keys need to be generated. An attacker can request many "
            "renegotiations over a single perpetual TCP connection to consume server resources "
            "and cause a denial of service (DoS) condition."
        ),
    },
    {
        "id": "cert_wrong_hostname",
        "title": "Certificate is Issued to a Wrong Host Name",
        "category": "Certificates",
        "defaultSeverity": "MEDIUM",
        "noiseRule": "cert_trust",
        "description": (
            "The certificate is not issued to the hostname of the server. During the TLS handshake, "
            "the client checks whether the host name of the server is included in the certificate "
            "fields Common Name or Subject Alternative Name. If this is not the case, it assumes "
            "that it is not connected to the intended host and the connection therefore is insecure."
        ),
    },
    {
        "id": "cert_untrusted_ca",
        "title": "Certificate is not Signed by a Trusted Third Party",
        "category": "Certificates",
        "defaultSeverity": "MEDIUM",
        "noiseRule": "cert_chain_of_trust",
        "description": (
            "The certificate presented by the server was not signed by a trusted certificate "
            "authority whose public key is built-in into modern clients (like web browsers). "
            "Therefore, the client cannot validate the signature of the certificate."
        ),
    },
    {
        "id": "cert_expired",
        "title": "Certificate is no Longer Valid",
        "category": "Certificates",
        "defaultSeverity": "HIGH",
        "noiseRule": None,
        "description": (
            "The certificate presented by the server was no longer valid at the time of the "
            "analysis. Certificates are always issued with a limited validity period to ensure "
            "a regular re-evaluation of the content of the certification."
        ),
    },
    {
        "id": "cert_short_key",
        "title": "Certificate Key is too Short",
        "category": "Certificates",
        "defaultSeverity": "HIGH",
        "noiseRule": None,
        "description": (
            "The server certificate contains a public server key. In case the key is too short, "
            "an attacker might be able to calculate the server's private key from the public key "
            "and mount a man-in-the-middle attack on client connections."
        ),
    },
    {
        "id": "cert_missing_san",
        "title": "Certificate is Missing or Has a Wrong Subject Alternative Name (SAN)",
        "category": "Certificates",
        "defaultSeverity": "LOW",
        "noiseRule": None,
        "description": (
            "When an SSL certificate is issued without a Subject Alternative Name (SAN), modern "
            "browsers may display warnings or errors due to the absence of a SAN in the certificate. "
            "The same holds true if the SAN does not match the common name or the domain name."
        ),
    },
    {
        "id": "cert_weak_signature",
        "title": "Certificate Signature Based on Weak Hash Algorithm",
        "category": "Certificates",
        "defaultSeverity": "HIGH",
        "noiseRule": None,
        "description": (
            "Researchers provided evidence for successful collision attacks on the hash algorithms "
            "MD5 and SHA-1. An attacker might be able to create forged certificates with colliding "
            "hashes and mount man-in-the-middle attacks."
        ),
    },
    {
        "id": "cert_incomplete_chain",
        "title": "Certificate Chain is Incomplete",
        "category": "Certificates",
        "defaultSeverity": "MEDIUM",
        "noiseRule": "cert_chain_of_trust",
        "description": (
            "Server certificates represent the lowest layer of the web of trust. The complete "
            "certificate chain is required to verify the authenticity of the certificate. If the "
            "server does not provide the complete intermediate chain, clients may be unable to "
            "verify the certificate and mistrust the connection."
        ),
    },
    {
        "id": "cert_valid_too_long",
        "title": "Certificate Valid for too Long",
        "category": "Certificates",
        "defaultSeverity": "LOW",
        "noiseRule": None,
        "description": (
            "SSL certificates with an extended validity period (> 398 days) increase exposure if "
            "the private key is compromised, allowing unauthorized use for a prolonged time before "
            "expiration. Shorter certificate lifespans are recommended."
        ),
    },
    {
        "id": "cert_no_crl_ocsp",
        "title": "Certificate Does not Contain a CRL or OCSP URI",
        "category": "Certificates",
        "defaultSeverity": "LOW",
        "noiseRule": "cert_revocation",
        "description": (
            "A Certificate Revocation List (CRL) or Online Certificate Status Protocol (OCSP) "
            "responder allows clients to verify whether a certificate has been revoked before its "
            "scheduled expiration date. The certificate does not provide either mechanism."
        ),
    },
]

CATALOG_BY_ID: Dict[str, Dict[str, Any]] = {item["id"]: item for item in ISSUE_CATALOG}


def _is_transient_error(text: str) -> bool:
    low = (text or "").lower()
    return any(marker in low for marker in TRANSIENT_ERROR_MARKERS)


def _is_actionable_finding(f: Dict[str, Any]) -> bool:
    return SEVERITY_ORDER.get(f.get("severity", "OK"), 0) >= SEVERITY_ORDER["WARN"]


def _format_cipher_list(names: Sequence[str], max_items: int = 6) -> str:
    uniq = sorted(set(names))
    if not uniq:
        return ""
    head = ", ".join(uniq[:max_items])
    extra = f" (+{len(uniq) - max_items} more)" if len(uniq) > max_items else ""
    return f"{len(uniq)} suite(s): {head}{extra}"


def _non_bsi_algo_family(cipher_name: str, enc: str) -> str:
    up = cipher_name.upper()
    enc_up = (enc or "").upper()
    if "CHACHA20" in up or "CHACHA20" in enc_up:
        return "ChaCha20-Poly1305"
    if "ARIA" in up or "ARIA" in enc_up:
        return "ARIA"
    if "CAMELLIA" in up or "CAMELLIA" in enc_up:
        return "Camellia"
    if "SEED" in up or "SEED" in enc_up:
        return "SEED"
    if "IDEA" in up or "IDEA" in enc_up:
        return "IDEA"
    if "CCM_8" in up or "CCM8" in up or "CCM8" in enc_up:
        return "AES-CCM-8"
    if "SM4" in up:
        return "SM4"
    if "CBC" in up:
        return "AES-CBC" if "AES" in up else "CBC"
    return enc or "Other"


def _matches_allowlist(name: str, allowlist: Sequence[str]) -> bool:
    up = name.upper()
    for pat in allowlist:
        p = pat.upper()
        if any(ch in p for ch in ("*", "?", "[")):
            if fnmatch.fnmatchcase(up, p):
                return True
        elif up == p:
            return True
    return False


def evaluate_target_issues(
    target: Dict[str, Any],
    policy: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    """Evaluate a single normalized target against all 25 standardized report issues."""
    issues: List[Dict[str, Any]] = []
    findings = target.get("findings") or []
    by_base: Dict[str, List[Dict[str, Any]]] = {}
    for f in findings:
        bid = f.get("baseId") or f.get("id", "")
        by_base.setdefault(bid, []).append(f)

    protos = target.get("protocols") or {}
    ciphers = target.get("offeredCiphers") or []
    certs = target.get("certs") or ([target["cert"]] if target.get("cert") else [])
    policy_ciphers_allow = (
        (policy or {}).get("rules", {}).get("ciphers", {}).get("allowed")
        if policy
        else None
    )

    def add_issue(issue_id: str, evidence: str, severity: Optional[str] = None) -> None:
        meta = CATALOG_BY_ID[issue_id]
        issues.append(
            {
                "id": issue_id,
                "severity": severity or meta["defaultSeverity"],
                "evidence": evidence,
            }
        )

    def _vuln_hit(fid: str) -> Optional[Dict[str, Any]]:
        for f in by_base.get(fid, []):
            txt = str(f.get("finding") or "")
            low = txt.lower()
            if _is_transient_error(txt) or "not vulnerable" in low:
                continue
            if _is_actionable_finding(f) and ("vulnerable" in low or f.get("severity") in {"CRITICAL", "HIGH"}):
                return f
        return None

    def _cipherlist_offered(fid: str) -> Optional[Dict[str, Any]]:
        for f in by_base.get(fid, []):
            low = str(f.get("finding") or "").lower()
            if "offered" in low and "not offered" not in low:
                return f
        return None

    # 1. Outdated OpenSSL Version
    openssl_hits = []
    for vid, label in (("heartbleed", "Heartbleed"), ("CCS", "CCS Injection"), ("ticketbleed", "Ticketbleed")):
        hit = _vuln_hit(vid)
        if hit:
            openssl_hits.append(f"{label}: {hit['finding']}")
    if openssl_hits:
        add_issue("outdated_openssl", "; ".join(openssl_hits))

    # 2. Support of Outdated Protocol Versions SSLv2 / SSLv3
    outdated_p = []
    if protos.get("SSLv2") is True:
        outdated_p.append("SSLv2 offered")
    if protos.get("SSLv3") is True:
        outdated_p.append("SSLv3 offered")
    for vid, label in (("POODLE_SSL", "POODLE"), ("DROWN", "DROWN")):
        hit = _vuln_hit(vid)
        if hit:
            outdated_p.append(f"{label}: {hit['finding']}")
    if outdated_p:
        add_issue("outdated_protocols_ssl", "; ".join(outdated_p))

    # 3. Support of Deprecated Protocol Versions (TLS 1.0 / TLS 1.1)
    dep_p = []
    dep_sev = CATALOG_BY_ID["deprecated_protocols_tls"]["defaultSeverity"]
    if protos.get("TLS1") is True:
        dep_p.append("TLS 1.0")
        for f in by_base.get("TLS1", []):
            if SEVERITY_ORDER.get(f["severity"], 0) > SEVERITY_ORDER.get(dep_sev, 0):
                dep_sev = f["severity"]
    if protos.get("TLS1_1") is True:
        dep_p.append("TLS 1.1")
        for f in by_base.get("TLS1_1", []):
            if SEVERITY_ORDER.get(f["severity"], 0) > SEVERITY_ORDER.get(dep_sev, 0):
                dep_sev = f["severity"]
    if dep_p:
        beast = _vuln_hit("BEAST")
        ev = f"Offered: {', '.join(dep_p)}"
        if beast:
            ev += f" (BEAST: {beast['finding']})"
        add_issue("deprecated_protocols_tls", ev, severity=dep_sev)

    # 4. Support of Short Key Lengths (< 128 bits, EXPORT, NULL, LOW)
    short_key_ciphers = [
        f"{c['name']} ({c['encBits']}b)"
        for c in ciphers
        if c.get("encBits") is not None and int(c["encBits"]) < 128
    ]
    short_cats = [
        cat
        for cat in ("cipherlist_NULL", "cipherlist_EXPORT", "cipherlist_LOW")
        if _cipherlist_offered(cat)
    ]
    if short_key_ciphers or short_cats:
        parts = []
        if short_key_ciphers:
            parts.append(_format_cipher_list(short_key_ciphers))
        if short_cats:
            parts.append(", ".join(short_cats))
        add_issue("short_key_lengths", "; ".join(parts))

    # 5. Support of RC4/DES (single DES, not 3DES)
    rc4_des_ciphers = [
        c["name"]
        for c in ciphers
        if (c.get("enc") or "").upper() in {"RC4", "DES"}
        or "RC4" in c["name"].upper()
        or ("DES" in c["name"].upper() and "3DES" not in c["name"].upper() and "DES_EDE" not in c["name"].upper() and "DES-CBC3" not in c["name"].upper())
    ]
    rc4_vuln = _vuln_hit("RC4")
    if rc4_des_ciphers or rc4_vuln:
        ev = _format_cipher_list(rc4_des_ciphers) if rc4_des_ciphers else f"RC4: {rc4_vuln['finding']}"
        add_issue("rc4_des", ev)

    # 6. Support of Triple DES (3DES)
    tdes_ciphers = [
        c["name"]
        for c in ciphers
        if (c.get("enc") or "").upper() == "3DES"
        or "3DES" in c["name"].upper()
        or "DES_EDE" in c["name"].upper()
        or "DES-CBC3" in c["name"].upper()
    ]
    sweet32 = _vuln_hit("SWEET32")
    if not sweet32:
        for f in by_base.get("SWEET32", []):
            low = str(f.get("finding") or "").lower()
            if _is_actionable_finding(f) and "not vulnerable" not in low and not _is_transient_error(low):
                sweet32 = f
                break
    tdes_cat = _cipherlist_offered("cipherlist_3DES_IDEA")
    if tdes_ciphers or sweet32 or tdes_cat:
        parts = []
        if tdes_ciphers:
            parts.append(_format_cipher_list(tdes_ciphers))
        if sweet32:
            parts.append(f"SWEET32: {sweet32['finding']}")
        elif tdes_cat:
            parts.append("3DES/IDEA cipher category offered")
        add_issue("triple_des", "; ".join(parts))

    # 7. Support of SHA-1/MD5 (cipher suite MACs)
    sha1_md5_ciphers = [c["name"] for c in ciphers if c.get("mac") in {"SHA1", "MD5"}]
    if sha1_md5_ciphers:
        add_issue("sha1_md5", _format_cipher_list(sha1_md5_ciphers))

    # 8. Use of Short DH Primes (finite-field DH <= 2000 bits or LOGJAM)
    short_dh_ciphers = [
        f"{c['name']} (DH {c['kxBits']}b)"
        for c in ciphers
        if (c.get("kx") or "").upper() == "DH"
        and c.get("kxBits") is not None
        and int(c["kxBits"]) <= 2000
    ]
    logjam = _vuln_hit("LOGJAM") or _vuln_hit("LOGJAM-common_primes")
    if short_dh_ciphers or logjam:
        ev = _format_cipher_list(short_dh_ciphers) if short_dh_ciphers else f"LOGJAM: {logjam['finding']}"
        add_issue("short_dh_primes", ev)

    # 9. Support of Anonymous DH
    anon_ciphers = [c["name"] for c in ciphers if c.get("anon")]
    anull_cat = _cipherlist_offered("cipherlist_aNULL")
    if anon_ciphers or anull_cat:
        ev = _format_cipher_list(anon_ciphers) if anon_ciphers else "Anonymous NULL / ADH ciphers offered"
        add_issue("anonymous_dh", ev)

    # 10. Secure Renegotiation Missing
    for f in by_base.get("secure_renego", []):
        txt = str(f.get("finding") or "")
        low = txt.lower()
        if _is_transient_error(txt) or ("supported" in low and "not supported" not in low):
            continue
        if _is_actionable_finding(f) and ("not supported" in low or "vulnerable" in low or "insecure" in low):
            add_issue("secure_renego_missing", txt)
            break

    # 11. Support of Algorithms Not Explicitly Recommended by BSI
    # Specifically captures strong/modern or alternative algorithms outside BSI TR-02102-2
    # (e.g., ChaCha20-Poly1305, ARIA, Camellia, SEED, AES-CCM-8) without double-counting
    # broken/legacy suites already reported under RC4/DES, 3DES, SHA-1, Short Key, or No-PFS.
    allowlist = policy_ciphers_allow if policy_ciphers_allow else list(BSI_RECOMMENDED_CIPHERS)
    non_bsi_ciphers: List[str] = []
    non_bsi_families: Set[str] = set()
    for c in ciphers:
        if not c.get("pfs") or c.get("anon"):
            continue
        if c.get("mac") in {"SHA1", "MD5"}:
            continue
        if c.get("encBits") is not None and int(c["encBits"]) < 128:
            continue
        if (c.get("enc") or "").upper() in {"RC4", "DES", "3DES", "NULL"}:
            continue
        if not _matches_allowlist(c["name"], allowlist):
            non_bsi_ciphers.append(c["name"])
            non_bsi_families.add(_non_bsi_algo_family(c["name"], c.get("enc", "")))
    if non_bsi_ciphers:
        fams = ", ".join(sorted(non_bsi_families))
        add_issue("non_bsi_algorithms", f"{fams} — {_format_cipher_list(non_bsi_ciphers, 4)}")

    # 12. Support of Deflate Compression (CRIME)
    crime = _vuln_hit("CRIME_TLS")
    if crime:
        add_issue("deflate_compression", f"CRIME_TLS: {crime['finding']}")

    # 13. Support of Gzip Compression (BREACH)
    breach = _vuln_hit("BREACH")
    if breach:
        add_issue("gzip_compression", f"BREACH: {breach['finding']}")

    # 14. Support of Cipher Suites without Perfect Forward Secrecy
    no_pfs_ciphers = [c["name"] for c in ciphers if not c.get("pfs") and not c.get("anon")]
    no_fs_cat = _cipherlist_offered("cipherlist_STRONG_NOFS")
    fs_missing = any(
        "not offered" in str(f.get("finding") or "").lower() for f in by_base.get("FS", [])
    )
    if no_pfs_ciphers or no_fs_cat or fs_missing:
        if no_pfs_ciphers:
            ev = _format_cipher_list(no_pfs_ciphers)
        elif fs_missing:
            ev = "Forward Secrecy (PFS) not offered"
        else:
            ev = "Non-FS static RSA cipher suites offered"
        add_issue("no_pfs", ev)

    # 15. TLS Fallback SCSV not Supported
    for f in by_base.get("fallback_SCSV", []):
        txt = str(f.get("finding") or "")
        low = txt.lower()
        if _is_transient_error(txt):
            continue
        if _is_actionable_finding(f) and ("not supported" in low or "not ok" in low):
            add_issue("fallback_scsv_missing", txt)
            break

    # 16. TLS Client-Initiated Session Renegotiation
    crenego = _vuln_hit("secure_client_renego")
    if crenego:
        add_issue("client_initiated_renego", crenego["finding"])

    # 17. Certificate is Issued to a Wrong Host Name
    for f in by_base.get("cert_trust", []):
        txt = str(f.get("finding") or "")
        low = txt.lower()
        if _is_actionable_finding(f) and any(
            kw in low for kw in ("does not match", "mismatch", "wrong host")
        ):
            cn = certs[0]["cn"] if certs and certs[0].get("cn") else ""
            ip_note = " (target scanned by IP)" if target.get("host") == target.get("ip") else ""
            cn_note = f" [CN={cn}]" if cn else ""
            add_issue("cert_wrong_hostname", f"{txt}{cn_note}{ip_note}")
            break

    # 18 & 23. Certificate Not Signed by Trusted Third Party vs Incomplete Chain
    untrusted_msgs: List[str] = []
    incomplete_msgs: List[str] = []
    for f in by_base.get("cert_chain_of_trust", []):
        txt = str(f.get("finding") or "")
        low = txt.lower()
        if not _is_actionable_finding(f):
            continue
        is_incomplete = "chain incomplete" in low or "incomplete" in low
        is_explicit_untrusted = any(
            kw in low
            for kw in (
                "self signed",
                "self-signed",
                "untrusted",
                "not trusted",
                "unknown ca",
                "unable to get local issuer",
                "unable to verify",
            )
        )
        is_expired_only = (
            ("expired" in low and "not expired" not in low) or "not yet valid" in low
        )
        if is_incomplete and txt not in incomplete_msgs:
            incomplete_msgs.append(txt)
        if is_explicit_untrusted or (
            not is_incomplete and not is_expired_only and ("failed" in low or "not ok" in low)
        ):
            if txt not in untrusted_msgs:
                untrusted_msgs.append(txt)
    if untrusted_msgs:
        add_issue("cert_untrusted_ca", "; ".join(untrusted_msgs))
    if incomplete_msgs:
        add_issue("cert_incomplete_chain", "; ".join(incomplete_msgs))

    # 19. Certificate is no Longer Valid (expired leaf or expired cert in chain)
    expired_certs = [c for c in certs if c.get("expired") or c.get("chainExpired")]
    if expired_certs:
        parts = []
        for c in expired_certs:
            if c.get("expired"):
                days = f" ({abs(c['daysRemaining'])}d ago)" if c.get("daysRemaining") is not None else ""
                parts.append(f"CN={c.get('cn') or '?'} expired {c.get('notAfter') or ''}{days}".strip())
            else:
                detail = c.get("trustDetail") or "expired certificate in chain"
                parts.append(f"CN={c.get('cn') or '?'}: {detail}")
        add_issue("cert_expired", "; ".join(parts))

    # 20. Certificate Key is too Short
    weak_key_certs = [c for c in certs if c.get("weakKey")]
    if weak_key_certs:
        parts = [f"CN={c.get('cn') or '?'}: {c.get('keySize') or 'weak key'}" for c in weak_key_certs]
        add_issue("cert_short_key", "; ".join(parts))

    # 21. Certificate is Missing or Has a Wrong Subject Alternative Name (SAN)
    missing_san_certs = [c for c in certs if c.get("missingSan")]
    san_findings = [
        f for f in by_base.get("cert_subjectAltName", []) if _is_actionable_finding(f)
    ]
    if missing_san_certs or san_findings:
        if san_findings:
            ev = san_findings[0]["finding"]
        else:
            ev = f"No SAN present (CN={missing_san_certs[0].get('cn') or '?'})"
        add_issue("cert_missing_san", ev)

    # 22. Certificate Signature Based on Weak Hash Algorithm
    weak_sig_certs = [c for c in certs if c.get("weakSig")]
    if weak_sig_certs:
        parts = [f"CN={c.get('cn') or '?'}: {c.get('sigAlgo') or 'weak sig'}" for c in weak_sig_certs]
        add_issue("cert_weak_signature", "; ".join(parts))

    # 24. Certificate Valid for too Long (> 398 days)
    long_certs = [c for c in certs if c.get("longValidity")]
    ext_findings = [
        f for f in by_base.get("cert_extlifeSpan", []) if _is_actionable_finding(f)
    ]
    if long_certs or ext_findings:
        if ext_findings:
            ev = ext_findings[0]["finding"]
        else:
            c0 = long_certs[0]
            ev = f"{c0.get('validityDays')} days ({c0.get('notBefore')} → {c0.get('notAfter')})"
        add_issue("cert_valid_too_long", ev)

    # 25. Certificate Does not Contain a CRL or OCSP URI
    for f in by_base.get("cert_revocation", []):
        txt = str(f.get("finding") or "")
        low = txt.lower()
        if _is_actionable_finding(f) and any(
            kw in low for kw in ("neither crl nor ocsp", "no crl", "missing", "not provided")
        ):
            add_issue("cert_no_crl_ocsp", txt)
            break

    return issues


def attach_report_issues(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Attach standardized reportIssues[] to every target and issueCatalog to meta."""
    policy_meta = payload.get("meta", {}).get("policy")
    for target in payload.get("targets", []):
        target["reportIssues"] = evaluate_target_issues(target, policy=policy_meta)
    payload.setdefault("meta", {})["issueCatalog"] = ISSUE_CATALOG
    return payload
