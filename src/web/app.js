(function () {
  "use strict";

  const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "WARN", "INFO", "OK"];
  const ACTIONABLE_SEVS = new Set(["CRITICAL", "HIGH", "MEDIUM", "LOW", "WARN"]);
  const SEV_RANK = {
    CRITICAL: 6,
    HIGH: 5,
    MEDIUM: 4,
    LOW: 3,
    WARN: 2,
    INFO: 1,
    OK: 0,
  };

  // Configurable Noise Filter rules with Internal / External presets
  const NOISE_RULE_DEFS = [
    { key: "cert_chain_of_trust", group: "Trust & PKI", label: "cert_chain_of_trust", ids: ["cert_chain_of_trust"], presets: ["internal"] },
    { key: "cert_trust", group: "Trust & PKI", label: "cert_trust", ids: ["cert_trust"], presets: ["internal"] },
    { key: "OCSP_stapling", group: "Trust & PKI", label: "OCSP_stapling", ids: ["OCSP_stapling"], presets: ["internal"] },
    { key: "cert_revocation", group: "Trust & PKI", label: "cert_revocation", ids: ["cert_revocation"], presets: ["internal"] },
    { key: "cert_caIssuers", group: "Trust & PKI", label: "cert_caIssuers", ids: ["cert_caIssuers"], presets: ["internal", "external"] },
    { key: "cert_notAfter", group: "Trust & PKI", label: "cert_notAfter (valid only)", ids: ["cert_notAfter"], presets: ["internal", "external"], validOnly: true },
    { key: "HSTS", group: "Web & DNS", label: "HSTS", ids: ["HSTS", "HSTS_time", "HSTS_subdomains", "HSTS_preload"], presets: ["internal"] },
    { key: "HPKP", group: "Web & DNS", label: "HPKP", ids: ["HPKP", "HPKP_multiple"], presets: ["internal", "external"] },
    { key: "DNS_CAA", group: "Web & DNS", label: "DNS_CAA / DNS_CAArecord", ids: ["DNS_CAA", "DNS_CAArecord"], presets: ["internal", "external"] },
    { key: "HTTP_status_code", group: "Web & DNS", label: "HTTP_status_code", ids: ["HTTP_status_code"], presets: ["internal", "external"] },
    { key: "HTTP_clock_skew", group: "Web & DNS", label: "HTTP_clock_skew", ids: ["HTTP_clock_skew"], presets: ["internal", "external"] },
  ];

  const ID_TO_NOISE_RULE = new Map();
  for (const rule of NOISE_RULE_DEFS) {
    for (const id of rule.ids) {
      ID_TO_NOISE_RULE.set(id, rule);
    }
  }

  function rulesForPreset(preset) {
    if (preset === "off") return new Set();
    const s = new Set();
    for (const r of NOISE_RULE_DEFS) {
      if (r.presets.includes(preset)) s.add(r.key);
    }
    return s;
  }

  function detectPresetName(activeSet) {
    for (const p of ["off", "internal", "external"]) {
      const target = rulesForPreset(p);
      if (target.size === activeSet.size && [...target].every((k) => activeSet.has(k))) {
        return p;
      }
    }
    return "custom";
  }

  const FINDING_LABELS = {
    SSLv2: "SSLv2 Offered",
    SSLv3: "SSLv3 Offered",
    TLS1: "TLS 1.0 Offered (Deprecated)",
    TLS1_1: "TLS 1.1 Offered (Deprecated)",
    TLS1_2: "TLS 1.2 Protocol",
    TLS1_3: "TLS 1.3 Protocol",
    heartbleed: "Heartbleed (OpenSSL Memory Leak)",
    CCS: "CCS Injection",
    ticketbleed: "Ticketbleed (F5 Session Ticket Leak)",
    ROBOT: "ROBOT (RSA Oracle)",
    POODLE_SSL: "POODLE (SSLv3 Padding Oracle)",
    TLS_POODLE: "POODLE (TLS)",
    SWEET32: "SWEET32 (64-bit Block Ciphers / 3DES)",
    DROWN: "DROWN (SSLv2 Cross-Protocol Attack)",
    BEAST: "BEAST (TLS 1.0 CBC)",
    BEAST_CBC_TLS1: "BEAST CBC Ciphers (TLS 1.0)",
    LUCKY13: "LUCKY13 (CBC Padding Timing)",
    FREAK: "FREAK (Export RSA Ciphers)",
    LOGJAM: "LOGJAM (Weak DH Parameters)",
    "LOGJAM-common_primes": "LOGJAM (Common DH Primes)",
    CRIME_TLS: "CRIME (TLS Compression)",
    BREACH: "BREACH (HTTP Compression)",
    RC4: "RC4 Stream Cipher Offered",
    winshock: "Winshock (Schannel)",
    secure_renego: "Secure Renegotiation",
    secure_client_renego: "Client-Initiated Renegotiation",
    fallback_SCSV: "TLS Fallback SCSV",
    cipherlist_NULL: "NULL Ciphers Offered",
    cipherlist_aNULL: "Anonymous NULL Ciphers",
    cipherlist_EXPORT: "EXPORT Ciphers Offered",
    cipherlist_LOW: "LOW Strength Ciphers",
    cipherlist_3DES_IDEA: "3DES / IDEA Ciphers Offered",
    cipherlist_OBSOLETED: "Obsoleted Ciphers (CBC/SHA1)",
    cipherlist_AVERAGE: "Average Ciphers",
    cipherlist_STRONG_NOFS: "Strong Ciphers Without Forward Secrecy",
    FS: "Forward Secrecy (PFS)",
    cert_keySize: "Certificate Key Size",
    cert_signatureAlgorithm: "Certificate Signature Algorithm",
    cert_expirationStatus: "Certificate Expiration Status",
    cert_notAfter: "Certificate Expiry Date",
    cert_chain_of_trust: "Certificate Chain of Trust",
    cert_trust: "Certificate Trust / Hostname Match",
    cert_trust_wildcard: "Wildcard Certificate Trust",
    cert_caIssuers: "Certificate CA Issuers",
    cert_revocation: "Certificate Revocation (CRL/OCSP)",
    OCSP_stapling: "OCSP Stapling",
    HSTS: "HTTP Strict Transport Security (HSTS)",
    HPKP: "HTTP Public Key Pinning (HPKP)",
    DNS_CAA: "DNS CAA Record",
    DNS_CAArecord: "DNS CAA Record",
    security_headers: "HTTP Security Headers",
    HTTP_status_code: "HTTP Status Code",
    HTTP_clock_skew: "HTTP Clock Skew",
    policy_required_protocol: "Policy: Missing Required Protocol",
    policy_forward_secrecy: "Policy: Forward Secrecy (PFS) Required",
    policy_unapproved_ciphers: "Policy: Unapproved Cipher Suites Offered",
    policy_unapproved_curves: "Policy: Unapproved Elliptic Curves Offered",
    policy_cert_key_recommended: "Policy: Key Size Below Recommended Minimum",
  };

  const CORE_MATRIX_VULNS = [
    { id: "heartbleed", label: "Heartbleed" },
    { id: "CCS", label: "CCS" },
    { id: "ticketbleed", label: "Ticketbleed" },
    { id: "ROBOT", label: "ROBOT" },
    { id: "POODLE_SSL", label: "POODLE" },
    { id: "SWEET32", label: "SWEET32" },
    { id: "DROWN", label: "DROWN" },
    { id: "BEAST", label: "BEAST" },
    { id: "LUCKY13", label: "LUCKY13" },
  ];

  const EXTRA_MATRIX_VULNS = [
    { id: "FREAK", label: "FREAK" },
    { id: "LOGJAM", label: "LOGJAM" },
    { id: "RC4", label: "RC4" },
    { id: "CRIME_TLS", label: "CRIME" },
    { id: "BREACH", label: "BREACH" },
    { id: "winshock", label: "Winshock" },
    { id: "secure_client_renego", label: "Client Renego" },
  ];

  const PROTO_COLS = [
    { id: "SSLv2", label: "SSLv2", tier: "danger" },
    { id: "SSLv3", label: "SSLv3", tier: "danger" },
    { id: "TLS1", label: "TLS 1.0", tier: "legacy" },
    { id: "TLS1_1", label: "TLS 1.1", tier: "legacy" },
    { id: "TLS1_2", label: "TLS 1.2", tier: "modern" },
    { id: "TLS1_3", label: "TLS 1.3", tier: "modern" },
  ];

  const state = {
    data: null,
    view: "issues",
    issueSubView: "summary", // "summary" | "matrix" | "raw"
    issueCategory: "ALL",
    showZeroHitIssues: false,
    hidePerCipherFindings: true,
    search: "",
    noisePreset: "internal",
    activeNoiseRules: rulesForPreset("internal"),
    kpiFilter: null, // null | "critHigh" | "legacy" | "certIssues" | "policyFail"
    selectedSeverities: new Set(["CRITICAL", "HIGH", "MEDIUM", "LOW", "WARN"]),
    categoryFilter: "ALL",
    findingSort: { col: "severity", dir: "desc" },
    targetSort: { col: "worstSeverity", dir: "desc" },
    certSubView: "inventory", // "inventory" | "matrix"
    certFilter: "ALL",
    matrixIssuesOnly: false,
    expandedIssues: new Set(),
    selectedIssues: new Set(),
    expandedFindings: new Set(),
    expandedCerts: new Set(),
    selectedFindings: new Set(),
    drawerTargetKey: null,
    drawerShowMuted: false,
    drawerShowInfoOk: false,
  };

  function esc(val) {
    if (val === null || val === undefined) return "";
    return String(val)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function stripCertSuffix(id) {
    return String(id || "").replace(/\s+<cert#\d+>$/, "");
  }

  function getBaseId(f) {
    return f.baseId || stripCertSuffix(f.id);
  }

  function friendlyFindingName(baseId) {
    return FINDING_LABELS[baseId] || baseId;
  }

  function getTargetCerts(target) {
    if (Array.isArray(target.certs) && target.certs.length > 0) return target.certs;
    if (target.cert) return [target.cert];
    return [];
  }

  function targetHasCertIssues(target) {
    return getTargetCerts(target).some(
      (c) => c.expired || c.expiringSoon || c.weakKey || c.weakSig || c.longValidity || c.missingSan
    );
  }

  function isPerCipherFindingId(baseId) {
    return /^(?:cipher-tls|cipher-ssl|cipher_tls|cipher_ssl)/i.test(String(baseId || ""));
  }

  function isNoiseFilterActive() {
    return state.activeNoiseRules.size > 0;
  }

  function isNoisyFinding(finding, target) {
    if (state.activeNoiseRules.size === 0) return false;
    const baseId = getBaseId(finding);
    const rule = ID_TO_NOISE_RULE.get(baseId);
    if (!rule || !state.activeNoiseRules.has(rule.key)) return false;

    if (rule.validOnly) {
      const sevRank = SEV_RANK[finding.severity] ?? 0;
      const text = (finding.finding || "").toLowerCase();
      if (text.includes("expired") && !text.includes("not expired")) return false;
      const certs = getTargetCerts(target);
      let cert = certs[0] || null;
      if (finding.certIndex != null) {
        cert = certs.find((c) => c.certIndex === finding.certIndex) || cert;
      }
      if (cert && (cert.expired || cert.expiringSoon)) return false;
      return sevRank <= SEV_RANK.INFO;
    }
    return true;
  }

  function targetMatchesQuery(target, q) {
    if (!q) return { targetHit: true, matchingFindings: null };
    const hay = [
      target.key,
      target.host,
      target.ip,
      target.rDNS || "",
      String(target.port || ""),
      target.service,
      target.starttls ? "starttls" : "",
      target.policyStatus || "",
      state.data.meta && state.data.meta.clientMode ? "" : target.sourceFile || "",
    ];
    for (const c of getTargetCerts(target)) {
      hay.push(c.cn || "", c.issuer || "", (c.sans || []).join(" "), c.fingerprint || "");
    }
    if (hay.join(" ").toLowerCase().includes(q)) {
      return { targetHit: true, matchingFindings: null };
    }
    const catMap = new Map(((state.data.meta && state.data.meta.issueCatalog) || []).map((i) => [i.id, i]));
    const issueHit = (target.reportIssues || []).some((ri) => {
      const cat = catMap.get(ri.id) || {};
      return `${ri.id} ${cat.title || ""} ${cat.category || ""} ${ri.evidence || ""}`
        .toLowerCase()
        .includes(q);
    });
    const matched = target.findings.filter((f) => findingMatchesQuery(f, q));
    if (matched.length > 0 || issueHit) {
      return { targetHit: issueHit && matched.length === 0, matchingFindings: matched.length > 0 ? new Set(matched) : null };
    }
    return null;
  }

  function findingMatchesQuery(f, q) {
    if (!q) return true;
    const baseId = getBaseId(f);
    const str = [
      f.id,
      baseId,
      friendlyFindingName(baseId),
      f.section,
      f.severity,
      f.finding,
      f.cve || "",
      f.cwe || "",
      f.policyNote || "",
    ]
      .join(" ")
      .toLowerCase();
    return str.includes(q);
  }

  function renderStarttlsBadge(target) {
    return target && target.starttls
      ? `<span class="starttls-badge" title="Opportunistic STARTTLS (${esc(target.service || "tls")})">STARTTLS</span>`
      : "";
  }

  function buildTargetView(target, matchRes) {
    const activeFindings = [];
    const searchScopedFindings = [];
    let mutedOnTarget = 0;

    for (const f of target.findings) {
      if (isNoisyFinding(f, target)) {
        mutedOnTarget += 1;
        continue;
      }
      activeFindings.push(f);
      if (matchRes.targetHit || (matchRes.matchingFindings && matchRes.matchingFindings.has(f))) {
        searchScopedFindings.push(f);
      }
    }

    let worstSev = "OK";
    let worstRank = -1;
    let actionableCount = 0;
    let critHighCount = 0;

    for (const f of activeFindings) {
      const r = SEV_RANK[f.severity] ?? 0;
      if (r > worstRank) {
        worstRank = r;
        worstSev = f.severity;
      }
      if (ACTIONABLE_SEVS.has(f.severity)) actionableCount += 1;
      if (f.severity === "CRITICAL" || f.severity === "HIGH") critHighCount += 1;
    }

    const protos = target.protocols || {};
    const hasLegacyProto = Boolean(protos.SSLv2 || protos.SSLv3 || protos.TLS1 || protos.TLS1_1);

    return {
      target,
      activeFindings,
      searchScopedFindings,
      mutedOnTarget,
      worstSeverity: worstSev,
      actionableCount,
      critHighCount,
      hasLegacyProto,
      hasCertIssues: targetHasCertIssues(target),
    };
  }

  function computeFilteredContext() {
    const allTargets = state.data.targets || [];
    const q = state.search.trim().toLowerCase();

    // Base target views (search filter, BEFORE kpiFilter so KPI cards stay clickable)
    const baseTargetViews = [];
    for (const target of allTargets) {
      const matchRes = targetMatchesQuery(target, q);
      if (!matchRes) continue;
      baseTargetViews.push(buildTargetView(target, matchRes));
    }

    // Apply optional KPI quick filter
    const targetViews = baseTargetViews.filter((tv) => {
      if (!state.kpiFilter) return true;
      if (state.kpiFilter === "critHigh") return tv.critHighCount > 0;
      if (state.kpiFilter === "legacy") return tv.hasLegacyProto;
      if (state.kpiFilter === "certIssues") return tv.hasCertIssues;
      if (state.kpiFilter === "policyFail") return tv.target.policyStatus === "FAIL";
      return true;
    });

    let totalMuted = 0;
    for (const tv of targetViews) totalMuted += tv.mutedOnTarget;

    // Group findings separating actionable (CRITICAL..WARN) from INFO and OK
    const groupMap = new Map();
    for (const tv of targetViews) {
      for (const f of tv.searchScopedFindings) {
        const baseId = getBaseId(f);
        const bucket = ACTIONABLE_SEVS.has(f.severity) ? "ACT" : f.severity;
        const groupKey = `${baseId}::${bucket}`;
        let grp = groupMap.get(groupKey);
        if (!grp) {
          grp = {
            groupKey,
            baseId,
            name: friendlyFindingName(baseId),
            section: f.section || "other",
            severity: f.severity,
            severityRank: SEV_RANK[f.severity] ?? 0,
            cves: new Set(),
            cwes: new Set(),
            policyNotes: new Set(),
            occurrences: [],
            targetKeys: new Set(),
          };
          groupMap.set(groupKey, grp);
        }
        const r = SEV_RANK[f.severity] ?? 0;
        if (r > grp.severityRank) {
          grp.severityRank = r;
          grp.severity = f.severity;
        }
        if (f.policyNote) grp.policyNotes.add(f.policyNote);
        if (f.cve) {
          for (const token of f.cve.split(/[\s,]+/)) {
            if (token.trim()) grp.cves.add(token.trim());
          }
        }
        if (f.cwe) {
          for (const token of f.cwe.split(/[\s,]+/)) {
            if (token.trim()) grp.cwes.add(token.trim());
          }
        }
        grp.targetKeys.add(tv.target.key);
        grp.occurrences.push({ target: tv.target, finding: f });
      }
    }

    const allFindingGroups = Array.from(groupMap.values()).map((g) => ({
      ...g,
      cves: Array.from(g.cves),
      cwes: Array.from(g.cwes),
      policyNotes: Array.from(g.policyNotes),
      affectedCount: g.targetKeys.size,
    }));

    const visibleFindingGroups = allFindingGroups.filter((g) => {
      if (state.hidePerCipherFindings && isPerCipherFindingId(g.baseId)) return false;
      if (!state.selectedSeverities.has(g.severity)) return false;
      if (state.categoryFilter !== "ALL" && g.section !== state.categoryFilter) return false;
      return true;
    });

    // Aggregate standardized pentest Report Issues from catalog + target.reportIssues[]
    const catalog = (state.data.meta && state.data.meta.issueCatalog) || [];
    const issueMap = new Map();
    for (const item of catalog) {
      issueMap.set(item.id, {
        ...item,
        severity: item.defaultSeverity,
        severityRank: SEV_RANK[item.defaultSeverity] ?? 0,
        mutedByNoise: Boolean(item.noiseRule && state.activeNoiseRules.has(item.noiseRule)),
        occurrences: [],
        targetKeys: new Set(),
      });
    }
    for (const tv of targetViews) {
      for (const ri of tv.target.reportIssues || []) {
        let grp = issueMap.get(ri.id);
        if (!grp) {
          grp = {
            id: ri.id,
            title: ri.id,
            category: "Other",
            defaultSeverity: ri.severity || "INFO",
            noiseRule: null,
            description: "",
            severity: ri.severity || "INFO",
            severityRank: SEV_RANK[ri.severity] ?? 0,
            mutedByNoise: false,
            occurrences: [],
            targetKeys: new Set(),
          };
          issueMap.set(ri.id, grp);
        }
        const r = SEV_RANK[ri.severity] ?? 0;
        if (grp.occurrences.length === 0 || r > grp.severityRank) {
          grp.severityRank = r;
          grp.severity = ri.severity;
        }
        if (!grp.targetKeys.has(tv.target.key)) {
          grp.targetKeys.add(tv.target.key);
          grp.occurrences.push({
            target: tv.target,
            severity: ri.severity,
            evidence: ri.evidence || "",
          });
        }
      }
    }

    const allReportIssues = Array.from(issueMap.values()).map((g) => ({
      ...g,
      affectedCount: g.targetKeys.size,
    }));
    const mutedReportIssuesCount = allReportIssues.filter(
      (g) => g.mutedByNoise && g.affectedCount > 0
    ).length;

    const visibleReportIssues = allReportIssues
      .filter((g) => {
        if (g.mutedByNoise) return false;
        if (!state.showZeroHitIssues && g.affectedCount === 0) return false;
        if (state.issueCategory !== "ALL" && g.category !== state.issueCategory) return false;
        if (q) {
          const hitMeta = `${g.id} ${g.title} ${g.category} ${g.description}`.toLowerCase().includes(q);
          const hitOcc = g.occurrences.some((o) =>
            `${o.target.key} ${o.target.ip} ${o.target.rDNS || ""} ${o.evidence}`.toLowerCase().includes(q)
          );
          if (!hitMeta && !hitOcc) return false;
        }
        return true;
      })
      .sort(
        (a, b) =>
          (b.affectedCount > 0 ? 1 : 0) - (a.affectedCount > 0 ? 1 : 0) ||
          b.severityRank - a.severityRank ||
          b.affectedCount - a.affectedCount ||
          a.title.localeCompare(b.title)
      );

    const TRUST_STATUS_RANK = {
      chain_expired: 7,
      incomplete_untrusted: 6,
      chain_incomplete: 5,
      self_signed: 4,
      self_signed_ca_in_chain: 3,
      untrusted_ca: 2,
      ok: 1,
      unknown: 0,
    };

    function buildCertEntries(tvs) {
      const certMap = new Map();
      for (const tv of tvs) {
        for (const c of getTargetCerts(tv.target)) {
          const dedupKey = c.fingerprint
            ? c.fingerprint.toLowerCase()
            : `${(c.cn || "").toLowerCase()}|${(c.issuer || "").toLowerCase()}|${c.notAfter || ""}`;
          let entry = certMap.get(dedupKey);
          if (!entry) {
            entry = { key: dedupKey, cert: { ...c }, targets: [], targetKeys: new Set() };
            certMap.set(dedupKey, entry);
          } else {
            const mc = entry.cert;
            mc.selfSigned = Boolean(mc.selfSigned || c.selfSigned);
            mc.selfSignedCaInChain = Boolean(mc.selfSignedCaInChain || c.selfSignedCaInChain);
            mc.chainIncomplete = Boolean(mc.chainIncomplete || c.chainIncomplete);
            mc.untrustedCa = Boolean(mc.untrustedCa || c.untrustedCa);
            mc.chainExpired = Boolean(mc.chainExpired || c.chainExpired);
            mc.hostnameMismatch = Boolean(mc.hostnameMismatch || c.hostnameMismatch);
            if ((TRUST_STATUS_RANK[c.trustStatus] || 0) > (TRUST_STATUS_RANK[mc.trustStatus] || 0)) {
              mc.trustStatus = c.trustStatus;
              if (c.trustDetail) mc.trustDetail = c.trustDetail;
            }
            if (c.hostMatchStatus === "mismatch" || (c.hostMatchStatus === "ok" && mc.hostMatchStatus === "unknown")) {
              mc.hostMatchStatus = c.hostMatchStatus;
              if (c.hostMatchDetail) mc.hostMatchDetail = c.hostMatchDetail;
            }
          }
          if (!entry.targetKeys.has(tv.target.key)) {
            entry.targetKeys.add(tv.target.key);
            entry.targets.push(tv.target);
          }
        }
      }
      return Array.from(certMap.values());
    }

    return {
      allTargetsCount: allTargets.length,
      baseTargetViews,
      baseCertEntries: buildCertEntries(baseTargetViews),
      targetViews,
      totalMuted,
      allFindingGroups,
      visibleFindingGroups,
      allReportIssues,
      visibleReportIssues,
      mutedReportIssuesCount,
      certEntries: buildCertEntries(targetViews),
    };
  }

  function showToast(msg) {
    const container = document.getElementById("toast-container");
    const el = document.createElement("div");
    el.className = "toast";
    el.textContent = msg;
    container.appendChild(el);
    setTimeout(() => el.remove(), 2600);
  }

  async function copyToClipboard(text, successMsg) {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        throw new Error("Fallback copy");
      }
      showToast(successMsg);
    } catch (_) {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      try {
        document.execCommand("copy");
        showToast(successMsg);
      } catch (e) {
        showToast("Copy failed — select manually");
      }
      ta.remove();
    }
  }

  function downloadFile(filename, content, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function csvEscape(val) {
    const s = val === null || val === undefined ? "" : String(val);
    if (/[",\r\n]/.test(s)) return '"' + s.replace(/"/g, '""') + '"';
    return s;
  }

  function mdEscape(val) {
    return String(val === null || val === undefined ? "" : val)
      .replace(/\|/g, "\\|")
      .replace(/\r?\n/g, " ");
  }

  function tsvEscape(val) {
    return String(val === null || val === undefined ? "" : val)
      .replace(/\t/g, " ")
      .replace(/\r?\n/g, " ");
  }

  function formatMarkdownTable(headers, rows) {
    const lines = [
      `| ${headers.map(mdEscape).join(" | ")} |`,
      `| ${headers.map(() => "---").join(" | ")} |`,
      ...rows.map((r) => `| ${r.map(mdEscape).join(" | ")} |`),
    ];
    return lines.join("\n");
  }

  function formatTsvTable(headers, rows) {
    return [headers.map(tsvEscape).join("\t"), ...rows.map((r) => r.map(tsvEscape).join("\t"))].join("\n");
  }

  function buildReportIssueMarkdown(issue) {
    const lines = [];
    lines.push(`### [${issue.severity}] ${issue.title}`);
    lines.push("");
    if (issue.description) {
      lines.push(issue.description);
      lines.push("");
    }
    lines.push(`- **Severity:** ${issue.severity}`);
    lines.push(`- **Category:** ${issue.category}`);
    lines.push(`- **Affected Endpoints:** ${issue.affectedCount}`);
    lines.push("");
    if (issue.occurrences.length > 0) {
      lines.push("| Target | IP | rDNS | Evidence |");
      lines.push("| --- | --- | --- | --- |");
      for (const occ of issue.occurrences) {
        lines.push(
          `| \`${occ.target.key}\` | ${occ.target.ip || "—"} | ${mdEscape(occ.target.rDNS || "—")} | ${mdEscape(occ.evidence)} |`
        );
      }
      lines.push("");
    }
    return lines.join("\n");
  }

  function buildUmbrellaIssuesMarkdown(issues) {
    const sorted = [...issues].sort(
      (a, b) => b.severityRank - a.severityRank || b.affectedCount - a.affectedCount
    );
    const highestSev = sorted[0] ? sorted[0].severity : "INFO";
    const uniqueTargets = new Map();
    for (const iss of sorted) {
      for (const occ of iss.occurrences) uniqueTargets.set(occ.target.key, occ.target);
    }
    const lines = [];
    lines.push(`## [${highestSev}] TLS Assessment Findings (${sorted.length} issues, ${uniqueTargets.size} unique targets)`);
    lines.push("");
    lines.push(
      formatMarkdownTable(
        ["Severity", "Issue", "Category", "Affected Targets"],
        sorted.map((i) => [i.severity, i.title, i.category, String(i.affectedCount)])
      )
    );
    lines.push("");
    for (const iss of sorted) {
      lines.push(buildReportIssueMarkdown(iss));
    }
    return lines.join("\n");
  }

  function buildFindingMarkdown(group) {
    const lines = [];
    lines.push(`### [${group.severity}] ${group.name} (\`${group.baseId}\`)`);
    lines.push("");
    lines.push(`- **Severity:** ${group.severity}`);
    lines.push(`- **Category:** ${group.section}`);
    if (group.cves.length) lines.push(`- **CVE:** ${group.cves.join(", ")}`);
    if (group.cwes.length) lines.push(`- **CWE:** ${group.cwes.join(", ")}`);
    if (group.policyNotes && group.policyNotes.length) {
      lines.push(`- **Policy:** ${group.policyNotes.join("; ")}`);
    }
    lines.push(`- **Affected Targets:** ${group.affectedCount}`);
    lines.push("");
    lines.push("**Affected Endpoints & Evidence:**");
    lines.push("");
    lines.push("| Target | IP | Severity | Evidence |");
    lines.push("| --- | --- | --- | --- |");
    for (const occ of group.occurrences) {
      const certNote = occ.finding.certIndex ? ` (cert#${occ.finding.certIndex})` : "";
      lines.push(
        `| \`${occ.target.key}\`${certNote} | ${occ.target.ip || "—"} | ${occ.finding.severity} | ${mdEscape(occ.finding.finding)} |`
      );
    }
    lines.push("");
    return lines.join("\n");
  }

  function buildUmbrellaMarkdown(groups) {
    const sorted = [...groups].sort(
      (a, b) => b.severityRank - a.severityRank || b.affectedCount - a.affectedCount
    );
    const highestSev = sorted[0] ? sorted[0].severity : "INFO";
    const uniqueTargets = new Map();
    const allCves = new Set();
    const allCwes = new Set();
    for (const g of sorted) {
      for (const c of g.cves) allCves.add(c);
      for (const c of g.cwes) allCwes.add(c);
      for (const occ of g.occurrences) {
        uniqueTargets.set(occ.target.key, occ.target);
      }
    }

    const lines = [];
    lines.push(`## [${highestSev}] Consolidated TLS Findings (${sorted.length} checks, ${uniqueTargets.size} unique targets)`);
    lines.push("");
    lines.push(`- **Overall Severity:** ${highestSev}`);
    if (allCves.size) lines.push(`- **CVEs:** ${Array.from(allCves).join(", ")}`);
    if (allCwes.size) lines.push(`- **CWEs:** ${Array.from(allCwes).join(", ")}`);
    lines.push(`- **Unique Affected Endpoints (${uniqueTargets.size}):**`);
    for (const key of Array.from(uniqueTargets.keys()).sort()) {
      const t = uniqueTargets.get(key);
      lines.push(`  - \`${key}\`${t && t.ip ? ` (${t.ip})` : ""}`);
    }
    lines.push("");
    lines.push("### Included Findings Summary");
    lines.push("");
    lines.push(
      formatMarkdownTable(
        ["Severity", "Finding", "ID", "Affected"],
        sorted.map((g) => [g.severity, g.name, `\`${g.baseId}\``, String(g.affectedCount)])
      )
    );
    lines.push("");
    for (const g of sorted) {
      lines.push(buildFindingMarkdown(g));
    }
    return lines.join("\n");
  }

  function getSortedFindingGroups(ctx) {
    const groups = [...ctx.visibleFindingGroups];
    const { col, dir } = state.findingSort;
    const mult = dir === "asc" ? 1 : -1;
    groups.sort((a, b) => {
      let cmp = 0;
      if (col === "severity") cmp = a.severityRank - b.severityRank || a.affectedCount - b.affectedCount;
      else if (col === "affected") cmp = a.affectedCount - b.affectedCount || a.severityRank - b.severityRank;
      else if (col === "id") cmp = a.name.localeCompare(b.name);
      else if (col === "section") cmp = a.section.localeCompare(b.section) || a.severityRank - b.severityRank;
      return cmp * mult;
    });
    return groups;
  }

  function getSortedTargetViews(ctx) {
    const list = [...ctx.targetViews];
    const { col, dir } = state.targetSort;
    const mult = dir === "asc" ? 1 : -1;
    list.sort((a, b) => {
      let cmp = 0;
      if (col === "key") cmp = a.target.key.localeCompare(b.target.key);
      else if (col === "ip") cmp = (a.target.ip || "").localeCompare(b.target.ip || "");
      else if (col === "service") cmp = (a.target.service || "").localeCompare(b.target.service || "");
      else if (col === "policy") cmp = (a.target.policyViolations || 0) - (b.target.policyViolations || 0);
      else if (col === "worstSeverity") cmp = (SEV_RANK[a.worstSeverity] ?? 0) - (SEV_RANK[b.worstSeverity] ?? 0);
      else if (col === "certExpiry") {
        const ca = getTargetCerts(a.target)[0];
        const cb = getTargetCerts(b.target)[0];
        cmp = (ca && ca.daysRemaining != null ? ca.daysRemaining : 999999) -
              (cb && cb.daysRemaining != null ? cb.daysRemaining : 999999);
      } else if (col === "findings") cmp = a.actionableCount - b.actionableCount;
      return cmp * mult;
    });
    return list;
  }

  function getCertTrustDisplay(c) {
    const status = c.trustStatus || (c.selfSigned ? "self_signed" : "unknown");
    const detail = c.trustDetail || "";
    const issuerSuffix = c.issuer ? ` (Issuer: ${c.issuer})` : "";
    if (status === "chain_expired") {
      return {
        shortLabel: "CHAIN EXP",
        badgeLabel: "CHAIN EXPIRED",
        exportLabel: "CHAIN EXPIRED",
        cellClass: "cell-bad",
        badgeClass: "badge-CRITICAL",
        tooltip: detail || `Expired certificate in chain${issuerSuffix}`,
      };
    }
    if (status === "incomplete_untrusted") {
      return {
        shortLabel: "INCOMP + CA",
        badgeLabel: "INCOMPLETE + UNTRUSTED",
        exportLabel: "INCOMPLETE + UNTRUSTED CA",
        cellClass: "cell-bad",
        badgeClass: "badge-HIGH",
        tooltip: detail || `Incomplete chain and untrusted CA${issuerSuffix}`,
      };
    }
    if (status === "chain_incomplete") {
      return {
        shortLabel: "INCOMPLETE",
        badgeLabel: "CHAIN INCOMPLETE",
        exportLabel: "CHAIN INCOMPLETE",
        cellClass: "cell-warn",
        badgeClass: "badge-HIGH",
        tooltip: detail || `Incomplete certificate chain${issuerSuffix}`,
      };
    }
    if (status === "self_signed") {
      return {
        shortLabel: "SELF",
        badgeLabel: "SELF-SIGNED",
        exportLabel: "SELF-SIGNED",
        cellClass: "cell-warn",
        badgeClass: "badge-MEDIUM",
        tooltip: detail || `Self-signed leaf certificate${issuerSuffix}`,
      };
    }
    if (status === "self_signed_ca_in_chain") {
      return {
        shortLabel: "CA IN CHAIN",
        badgeLabel: "SELF-SIGNED CA",
        exportLabel: "SELF-SIGNED CA IN CHAIN",
        cellClass: "cell-warn",
        badgeClass: "badge-MEDIUM",
        tooltip: detail || `Self-signed root CA in chain${issuerSuffix}`,
      };
    }
    if (status === "untrusted_ca") {
      return {
        shortLabel: "UNTRUSTED",
        badgeLabel: "UNTRUSTED CA",
        exportLabel: "UNTRUSTED CA",
        cellClass: "cell-warn",
        badgeClass: "badge-MEDIUM",
        tooltip: detail || `Untrusted CA / root${issuerSuffix}`,
      };
    }
    if (status === "ok") {
      return {
        shortLabel: "✓",
        badgeLabel: "TRUSTED",
        exportLabel: "OK",
        cellClass: "cell-ok",
        badgeClass: "badge-OK",
        tooltip: detail ? `${detail}${issuerSuffix}` : `Trusted chain${issuerSuffix}`,
      };
    }
    return {
      shortLabel: "—",
      badgeLabel: "",
      exportLabel: "—",
      cellClass: "cell-na",
      badgeClass: "badge-INFO",
      tooltip: detail || "Chain of trust not tested",
    };
  }

  function getCertHostMatchDisplay(c) {
    const status = c.hostMatchStatus || (c.hostnameMismatch ? "mismatch" : "unknown");
    const detail = c.hostMatchDetail || "";
    if (status === "mismatch" || c.hostnameMismatch) {
      return {
        shortLabel: "MISMATCH",
        exportLabel: "MISMATCH",
        cellClass: "cell-warn",
        tooltip: detail || "Certificate does not match supplied host/URI",
      };
    }
    if (status === "ok") {
      return {
        shortLabel: "✓",
        exportLabel: "OK",
        cellClass: "cell-ok",
        tooltip: detail || "Hostname matches certificate",
      };
    }
    return {
      shortLabel: "—",
      exportLabel: "—",
      cellClass: "cell-na",
      tooltip: detail || "Hostname match not tested",
    };
  }

  function getFilteredSortedCerts(ctx) {
    const filtered = ctx.certEntries.filter((ce) => {
      const c = ce.cert;
      if (state.certFilter === "EXPIRED") return c.expired || c.chainExpired;
      if (state.certFilter === "EXPIRING") return c.expiringSoon;
      if (state.certFilter === "LONG_VALIDITY") return c.longValidity;
      if (state.certFilter === "MISSING_SAN") return c.missingSan;
      if (state.certFilter === "SELF_SIGNED") return c.selfSigned;
      if (state.certFilter === "CA_UNTRUSTED") return c.selfSignedCaInChain || c.untrustedCa;
      if (state.certFilter === "CHAIN_INCOMPLETE") return c.chainIncomplete;
      if (state.certFilter === "HOST_MISMATCH") return c.hostnameMismatch;
      if (state.certFilter === "WEAK_KEY") return c.weakKey;
      if (state.certFilter === "WEAK_SIG") return c.weakSig;
      if (state.certFilter === "WILDCARD") return c.wildcard;
      if (state.certFilter === "SHARED") return ce.targets.length > 1;
      return true;
    });
    filtered.sort((a, b) => certFlagScore(b) - certFlagScore(a) || b.targets.length - a.targets.length);
    return filtered;
  }

  function getMatrixData(ctx) {
    const extraCols = EXTRA_MATRIX_VULNS.filter((vc) =>
      ctx.targetViews.some((tv) =>
        tv.target.findings.some((f) => getBaseId(f) === vc.id && ACTIONABLE_SEVS.has(f.severity))
      )
    );
    const vulnCols = [...CORE_MATRIX_VULNS, ...extraCols];
    const rows = ctx.targetViews.filter((tv) => {
      if (!state.matrixIssuesOnly) return true;
      if (tv.hasLegacyProto) return true;
      return vulnCols.some((vc) =>
        tv.target.findings.some((f) => getBaseId(f) === vc.id && ACTIONABLE_SEVS.has(f.severity))
      );
    });
    return { vulnCols, rows };
  }

  function buildViewTableExport(ctx, viewName, fmt) {
    let headers = [];
    let rows = [];
    if (viewName === "issues") {
      headers = ["Severity", "Issue", "Category", "Affected", "Endpoints"];
      rows = ctx.visibleReportIssues.map((iss) => [
        iss.severity,
        iss.title,
        iss.category,
        String(iss.affectedCount),
        Array.from(iss.targetKeys).join(", ") || "—",
      ]);
    } else if (viewName === "issues-matrix") {
      const activeIssues = ctx.visibleReportIssues.filter((i) => i.affectedCount > 0);
      headers = ["Target", "IP", "rDNS", ...activeIssues.map((i) => i.title)];
      rows = ctx.targetViews.map((tv) => {
        const hitSet = new Set(
          (tv.target.reportIssues || []).map((ri) => ri.id)
        );
        return [
          tv.target.key,
          tv.target.ip || "—",
          tv.target.rDNS || "—",
          ...activeIssues.map((i) => (hitSet.has(i.id) ? "YES" : "")),
        ];
      });
    } else if (viewName === "findings") {
      const groups = getSortedFindingGroups(ctx);
      headers = ["Severity", "Finding", "ID", "Category", "CVE / CWE", "Affected Targets"];
      rows = groups.map((g) => [
        g.severity,
        g.name,
        g.baseId,
        g.section,
        [...g.cves, ...g.cwes].join(", ") || "—",
        String(g.affectedCount),
      ]);
    } else if (viewName === "targets") {
      const hasPolicy = Boolean(state.data.meta && state.data.meta.policy);
      const list = getSortedTargetViews(ctx);
      headers = [
        "Host:Port",
        "IP",
        "Service",
        ...(hasPolicy ? ["Policy"] : []),
        "Worst Severity",
        "Protocols",
        "Cert Expiry",
        "Findings",
      ];
      rows = list.map((tv) => {
        const t = tv.target;
        const p = t.protocols || {};
        const protos = PROTO_COLS.filter((pc) => p[pc.id] === true)
          .map((pc) => pc.label)
          .join(", ") || "—";
        const c = getTargetCerts(t)[0];
        const exp = c ? `${c.notAfter || "—"}${c.daysRemaining != null ? ` (${c.daysRemaining}d)` : ""}` : "—";
        const svcLabel = t.starttls ? `${t.service || "tls"} (STARTTLS)` : t.service || "tls";
        return [
          t.key,
          t.ip || "—",
          svcLabel,
          ...(hasPolicy ? [t.policyStatus === "PASS" ? "PASS" : `FAIL (${t.policyViolations || 0})`] : []),
          tv.worstSeverity,
          protos,
          exp,
          String(tv.actionableCount),
        ];
      });
    } else if (viewName === "certs") {
      const list = getFilteredSortedCerts(ctx);
      headers = ["Subject CN", "Issuer", "Key Size", "Signature", "Expiry", "Flags", "Targets"];
      rows = list.map((ce) => {
        const c = ce.cert;
        const flags = [];
        if (c.expired) flags.push("EXPIRED");
        if (c.chainExpired) flags.push("CHAIN EXPIRED");
        if (c.expiringSoon) flags.push("EXPIRING");
        if (c.weakKey) flags.push("WEAK KEY");
        if (c.weakSig) flags.push("WEAK SIG");
        if (c.chainIncomplete) flags.push("CHAIN INCOMPLETE");
        if (c.selfSigned) flags.push("SELF-SIGNED");
        if (c.selfSignedCaInChain) flags.push("SELF-SIGNED CA");
        if (c.untrustedCa) flags.push("UNTRUSTED CA");
        if (c.hostnameMismatch) flags.push("HOST MISMATCH");
        if (c.missingSan) flags.push("NO SAN");
        if (c.longValidity) flags.push(`LONG (${c.validityDays || ">398"}d)`);
        if (c.wildcard) flags.push("WILDCARD");
        if (ce.targets.length > 1) flags.push(`SHARED x${ce.targets.length}`);
        return [
          c.cn || "(no CN)",
          c.issuer || "—",
          c.keySize || "—",
          c.sigAlgo || "—",
          c.notAfter || "—",
          flags.join(", ") || "OK",
          String(ce.targets.length),
        ];
      });
    } else if (viewName === "certs-matrix") {
      const mRows = getFilteredCertMatrixRows(ctx);
      headers = [
        "Target",
        "CN",
        "Expiry",
        "Lifespan",
        "SAN",
        "Chain Trust",
        "Host Match",
        "Key",
        "Signature",
        "Wildcard",
        "Shared",
      ];
      rows = mRows.map(({ target, cert, sharedCount }) => [
        target.key,
        cert.cn || "(no CN)",
        cert.expired
          ? `EXPIRED (${Math.abs(cert.daysRemaining ?? 0)}d ago)`
          : cert.expiringSoon
          ? `EXPIRING (${cert.daysRemaining}d)`
          : cert.daysRemaining != null
          ? `OK (${cert.daysRemaining}d)`
          : cert.notAfter || "—",
        cert.longValidity ? `LONG (${cert.validityDays || ">398"}d)` : cert.validityDays != null ? `OK (${cert.validityDays}d)` : "—",
        cert.missingSan ? "NO SAN" : (cert.sans || []).length ? `OK (${cert.sans.length})` : "—",
        getCertTrustDisplay(cert).exportLabel,
        getCertHostMatchDisplay(cert).exportLabel,
        cert.weakKey ? `WEAK (${cert.keyType || ""} ${cert.keyBits || ""}b)`.trim() : cert.keyBits ? `${cert.keyType || ""} ${cert.keyBits}b`.trim() : "—",
        cert.weakSig ? `WEAK (${cert.sigAlgo || "weak"})` : cert.sigAlgo || "OK",
        cert.wildcard ? "YES" : "—",
        sharedCount > 1 ? `x${sharedCount}` : "—",
      ]);
    } else if (viewName === "matrix") {
      const { vulnCols, rows: mRows } = getMatrixData(ctx);
      headers = ["Target", ...PROTO_COLS.map((p) => p.label), ...vulnCols.map((v) => v.label)];
      rows = mRows.map((tv) => {
        const t = tv.target;
        const p = t.protocols || {};
        const findingByBaseId = new Map();
        for (const f of t.findings) {
          const bid = getBaseId(f);
          const prev = findingByBaseId.get(bid);
          if (!prev || (SEV_RANK[f.severity] ?? 0) > (SEV_RANK[prev.severity] ?? 0)) {
            findingByBaseId.set(bid, f);
          }
        }
        const pCells = PROTO_COLS.map((pc) => {
          const val = p[pc.id];
          if (val === null || val === undefined) return "—";
          if (pc.tier === "modern") return val ? "OK" : "No";
          return val ? "ON" : "OK";
        });
        const vCells = vulnCols.map((vc) => {
          const fObj = findingByBaseId.get(vc.id);
          if (!fObj) return "—";
          if (fObj.severity === "CRITICAL" || fObj.severity === "HIGH") return "VULN";
          if (ACTIONABLE_SEVS.has(fObj.severity)) return fObj.severity;
          if (fObj.severity === "OK") return "OK";
          return "INFO";
        });
        return [t.key, ...pCells, ...vCells];
      });
    }
    return fmt === "tsv" ? formatTsvTable(headers, rows) : formatMarkdownTable(headers, rows);
  }

  function exportMarkdownReport(ctx) {
    const meta = state.data.meta || {};
    const lines = [];
    lines.push(`# ${meta.title || "TLSView Report"}`);
    lines.push("");
    lines.push(`- **Generated:** ${meta.generatedAt || ""}`);
    lines.push(
      `- **Evaluation Policy:** ${
        meta.policy
          ? `${meta.policy.name}${meta.policy.version ? ` (${meta.policy.version})` : ""} — ${
              meta.policy.compliantTargets
            } pass / ${meta.policy.nonCompliantTargets} fail`
          : "Default (testssl.sh)"
      }`
    );
    lines.push(`- **Targets in View:** ${ctx.targetViews.length} / ${ctx.allTargetsCount}`);
    lines.push(`- **Noise Filter Preset:** ${state.noisePreset} (${ctx.totalMuted} muted)`);
    if (state.search.trim()) lines.push(`- **Active Search Filter:** \`${state.search.trim()}\``);
    lines.push("");

    const counts = {};
    for (const s of SEVERITIES) counts[s] = 0;
    for (const g of ctx.visibleFindingGroups) counts[g.severity] = (counts[g.severity] || 0) + 1;

    lines.push("## Finding Summary");
    lines.push("");
    lines.push("| Severity | Unique Findings |");
    lines.push("| --- | ---: |");
    for (const s of SEVERITIES) {
      if (state.selectedSeverities.has(s) && counts[s] > 0) {
        lines.push(`| ${s} | ${counts[s]} |`);
      }
    }
    lines.push("");

    const activeIssues = ctx.visibleReportIssues.filter((i) => i.affectedCount > 0);
    if (activeIssues.length > 0) {
      lines.push("## Executive Issue Summary");
      lines.push("");
      lines.push(
        formatMarkdownTable(
          ["Severity", "Issue", "Category", "Affected Targets"],
          activeIssues.map((i) => [i.severity, i.title, i.category, String(i.affectedCount)])
        )
      );
      lines.push("");
      lines.push("## Detailed Report Issues");
      lines.push("");
      for (const iss of activeIssues) {
        lines.push(buildReportIssueMarkdown(iss));
      }
    } else {
      const sorted = [...ctx.visibleFindingGroups].sort(
        (a, b) => b.severityRank - a.severityRank || b.affectedCount - a.affectedCount
      );
      lines.push("## Detailed Findings");
      lines.push("");
      if (sorted.length === 0) {
        lines.push("_No findings match the current filters._");
      } else {
        for (const g of sorted) lines.push(buildFindingMarkdown(g));
      }
    }

    const slug = (meta.title || "tlsview-report")
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-|-$/g, "");
    downloadFile(`${slug || "tlsview-report"}.md`, lines.join("\n"), "text/markdown;charset=utf-8");
    showToast("Exported Markdown report");
  }

  function exportCsvFindings(ctx) {
    const header = [
      "host_port",
      "host",
      "ip",
      "port",
      "service",
      "starttls",
      "finding_id",
      "base_id",
      "section",
      "severity",
      "cve",
      "cwe",
      "finding",
    ];
    const rows = [header.join(",")];
    for (const g of ctx.visibleFindingGroups) {
      for (const occ of g.occurrences) {
        const t = occ.target;
        const f = occ.finding;
        rows.push(
          [
            t.key, t.host, t.ip, t.port, t.service, t.starttls ? "yes" : "no",
            f.id, getBaseId(f), f.section, f.severity, f.cve || "", f.cwe || "", f.finding,
          ]
            .map(csvEscape)
            .join(",")
        );
      }
    }
    downloadFile("tlsview-findings.csv", rows.join("\r\n"), "text/csv;charset=utf-8");
    showToast("Exported findings CSV");
  }

  function exportCsvTargets(ctx) {
    const hasPolicy = Boolean(state.data.meta && state.data.meta.policy);
    const header = [
      "host_port", "host", "ip", "port", "service", "starttls",
      ...(hasPolicy ? ["policy_status", "policy_violations"] : []),
      "worst_severity", "protocols", "cert_cn", "cert_not_after", "cert_days_remaining", "active_findings",
    ];
    const rows = [header.join(",")];
    for (const tv of ctx.targetViews) {
      const t = tv.target;
      const p = t.protocols || {};
      const offered = Object.entries(p).filter(([, v]) => v === true).map(([k]) => k).join(" ");
      const cert = getTargetCerts(t)[0] || {};
      rows.push(
        [
          t.key, t.host, t.ip, t.port, t.service, t.starttls ? "yes" : "no",
          ...(hasPolicy ? [t.policyStatus || "", t.policyViolations ?? 0] : []),
          tv.worstSeverity, offered, cert.cn || "", cert.notAfter || "",
          cert.daysRemaining != null ? cert.daysRemaining : "", tv.actionableCount,
        ]
          .map(csvEscape)
          .join(",")
      );
    }
    downloadFile("tlsview-targets.csv", rows.join("\r\n"), "text/csv;charset=utf-8");
    showToast("Exported targets CSV");
  }

  function exportJson(ctx) {
    const out = {
      meta: {
        ...(state.data.meta || {}),
        exportFilterState: {
          noisePreset: state.noisePreset,
          activeNoiseRules: Array.from(state.activeNoiseRules),
          search: state.search,
          kpiFilter: state.kpiFilter,
          selectedSeverities: Array.from(state.selectedSeverities),
          categoryFilter: state.categoryFilter,
          mutedFindingsCount: ctx.totalMuted,
        },
      },
      targets: ctx.targetViews.map((tv) => ({
        ...tv.target,
        worstSeverity: tv.worstSeverity,
        findings: tv.searchScopedFindings.filter(
          (f) =>
            state.selectedSeverities.has(f.severity) &&
            (state.categoryFilter === "ALL" || f.section === state.categoryFilter)
        ),
      })),
    };
    downloadFile("tlsview-filtered.json", JSON.stringify(out, null, 2), "application/json;charset=utf-8");
    showToast("Exported normalized JSON");
  }

  function renderHeader() {
    const meta = state.data.meta || {};
    const stats = meta.stats || {};
    const clientMode = Boolean(meta.clientMode);
    document.getElementById("report-title").textContent = meta.title || "TLSView Report";
    document.title = meta.title || "TLSView Report";

    const genDate = meta.generatedAt ? meta.generatedAt.replace("T", " ").replace("Z", " UTC") : "";
    const polText = meta.policy
      ? ` · Policy: ${meta.policy.name}${meta.policy.version ? ` ${meta.policy.version}` : ""}`
      : "";
    const scanMeta = clientMode
      ? `${stats.targetsAccepted ?? 0} targets`
      : `${stats.targetsAccepted ?? 0} targets · ${stats.filesScanned ?? 0} files scanned${
          stats.duplicatesSkipped ? ` · ${stats.duplicatesSkipped} deduped` : ""
        }`;
    document.getElementById("report-subtitle").textContent = `${scanMeta}${polText}${
      genDate ? ` · ${genDate}` : ""
    }`;

    const policyBtn = document.getElementById("btn-policy");
    if (meta.policy && policyBtn) {
      document.getElementById("policy-btn-label").textContent = `Policy: ${meta.policy.name}`;
      policyBtn.classList.remove("hidden");
    } else if (policyBtn) {
      policyBtn.classList.add("hidden");
    }

    const ingBtn = document.getElementById("btn-ingestion");
    if (clientMode && ingBtn) {
      ingBtn.classList.add("hidden");
    } else if (ingBtn) {
      ingBtn.classList.remove("hidden");
      const badge = document.getElementById("rejected-badge");
      const rejCount = stats.rejectedCount || 0;
      if (rejCount > 0) {
        badge.textContent = String(rejCount);
        badge.classList.remove("hidden");
      } else {
        badge.classList.add("hidden");
      }
    }

    document.getElementById("footer-meta").textContent = `TLSView v${meta.toolVersion || "0.1.0"}${
      genDate ? ` · ${genDate}` : ""
    }`;
  }

  function renderKpis(ctx) {
    const baseViews = ctx.baseTargetViews;
    const total = baseViews.length;
    const shownCount = ctx.targetViews.length;
    const uniqueIps = new Set(baseViews.map((tv) => tv.target.ip).filter(Boolean)).size;
    const hasPolicy = Boolean(state.data.meta && state.data.meta.policy);

    let critCount = 0;
    let highCount = 0;
    let legacyTargets = 0;
    let certExpired = 0;
    let certExpiring = 0;
    let certWeak = 0;
    let starttlsCount = 0;
    let policyPass = 0;
    let policyFail = 0;

    for (const tv of baseViews) {
      for (const f of tv.activeFindings) {
        if (f.severity === "CRITICAL") critCount += 1;
        else if (f.severity === "HIGH") highCount += 1;
      }
      if (tv.hasLegacyProto) legacyTargets += 1;
      if (tv.target.starttls) starttlsCount += 1;
      if (hasPolicy) {
        if (tv.target.policyStatus === "PASS") policyPass += 1;
        else if (tv.target.policyStatus === "FAIL") policyFail += 1;
      }
    }

    for (const ce of ctx.baseCertEntries) {
      if (ce.cert.expired) certExpired += 1;
      else if (ce.cert.expiringSoon) certExpiring += 1;
      if (ce.cert.weakKey || ce.cert.weakSig) certWeak += 1;
    }

    const legacyPct = total > 0 ? Math.round((legacyTargets / total) * 100) : 0;
    const critHighTotal = critCount + highCount;
    const certIssueTotal = certExpired + certExpiring;

    const activeTag = (key) => (state.kpiFilter === key ? `<span class="kpi-filter-pill">Filtered</span>` : "");

    const kpiHtml = `
      <div class="kpi-card kpi-card-clickable${state.kpiFilter === "policyFail" ? " kpi-card-active" : ""}" data-kpi-filter="${
        hasPolicy ? "policyFail" : "clear"
      }" title="${hasPolicy ? "Click to filter non-compliant policy targets" : "Click to clear active KPI filter"}">
        <div class="kpi-label"><span>Targets in Scope</span>${activeTag("policyFail")}</div>
        <div class="kpi-value">${shownCount}${
          shownCount !== ctx.allTargetsCount
            ? `<span style="font-size:14px;color:var(--text-muted);font-weight:500"> / ${ctx.allTargetsCount}</span>`
            : ""
        }</div>
        <div class="kpi-sub">
          <span>${uniqueIps} unique IP${uniqueIps === 1 ? "" : "s"}</span>
          <span>·</span>
          ${
            hasPolicy
              ? `<span><strong>${policyPass}</strong> pass · <strong>${policyFail}</strong> fail</span>`
              : `<span>${ctx.baseCertEntries.length} unique cert${ctx.baseCertEntries.length === 1 ? "" : "s"}</span>`
          }
          ${starttlsCount > 0 ? `<span>· <strong>${starttlsCount}</strong> STARTTLS</span>` : ""}
        </div>
      </div>

      <div class="kpi-card kpi-card-clickable${state.kpiFilter === "critHigh" ? " kpi-card-active" : ""}" data-kpi-filter="critHigh" title="Click to filter targets with Critical or High findings">
        <div class="kpi-label"><span>Critical / High Findings</span>${activeTag("critHigh")}</div>
        <div class="kpi-value ${critCount > 0 ? "danger" : highCount > 0 ? "warn" : "ok"}">${critHighTotal}</div>
        <div class="kpi-sub">
          <span><strong>${critCount}</strong> Critical</span>
          <span>·</span>
          <span><strong>${highCount}</strong> High</span>
        </div>
      </div>

      <div class="kpi-card kpi-card-clickable${state.kpiFilter === "legacy" ? " kpi-card-active" : ""}" data-kpi-filter="legacy" title="Click to filter targets offering SSLv2/3 or TLS 1.0/1.1">
        <div class="kpi-label"><span>Legacy Protocol Exposure</span>${activeTag("legacy")}</div>
        <div class="kpi-value ${legacyTargets > 0 ? "warn" : "ok"}">${legacyTargets}</div>
        <div class="kpi-sub">
          <span>${legacyPct}% offering SSLv2/3 or TLS 1.0/1.1</span>
        </div>
      </div>

      <div class="kpi-card kpi-card-clickable${state.kpiFilter === "certIssues" ? " kpi-card-active" : ""}" data-kpi-filter="certIssues" title="Click to filter targets with expired, expiring, or weak certificates">
        <div class="kpi-label"><span>Expiring / Expired Certs</span>${activeTag("certIssues")}</div>
        <div class="kpi-value ${certExpired > 0 ? "danger" : certExpiring > 0 ? "warn" : "ok"}">${certIssueTotal}</div>
        <div class="kpi-sub">
          <span><strong>${certExpired}</strong> expired</span>
          <span>·</span>
          <span><strong>${certExpiring}</strong> &lt;30d</span>
          ${certWeak > 0 ? `<span>· <strong>${certWeak}</strong> weak</span>` : ""}
        </div>
      </div>
    `;

    document.getElementById("kpi-strip").innerHTML = kpiHtml;
  }

  function renderIssuesView(ctx) {
    const clientMode = Boolean(state.data.meta && state.data.meta.clientMode);
    if (clientMode && state.issueSubView === "raw") {
      state.issueSubView = "summary";
    }
    const rawSubToggleHtml = clientMode
      ? ""
      : `<button type="button" class="subview-btn${state.issueSubView === "raw" ? " active" : ""}" data-issue-subview="raw">Raw testssl (${ctx.visibleFindingGroups.length})</button>`;
    const subviewToggleHtml = `
      <div class="subview-toggle">
        <button type="button" class="subview-btn${state.issueSubView === "summary" ? " active" : ""}" data-issue-subview="summary">Summary</button>
        <button type="button" class="subview-btn${state.issueSubView === "matrix" ? " active" : ""}" data-issue-subview="matrix">Issue × Target</button>
        ${rawSubToggleHtml}
      </div>
    `;

    if (state.issueSubView === "raw") {
      return renderFindingsView(ctx, subviewToggleHtml);
    }

    const categories = ["ALL"];
    const catCounts = { ALL: 0 };
    for (const iss of ctx.allReportIssues) {
      if (iss.mutedByNoise) continue;
      if (!state.showZeroHitIssues && iss.affectedCount === 0) continue;
      if (!categories.includes(iss.category)) categories.push(iss.category);
      catCounts[iss.category] = (catCounts[iss.category] || 0) + 1;
      catCounts.ALL += 1;
    }

    const catPillsHtml = categories
      .map(
        (c) =>
          `<button type="button" class="filter-pill${
            state.issueCategory === c ? " active" : ""
          }" data-issue-cat="${esc(c)}">${c === "ALL" ? "All" : esc(c)} <span>(${
            catCounts[c] || 0
          })</span></button>`
      )
      .join("");

    const list = ctx.visibleReportIssues;
    const allExpanded = list.length > 0 && list.every((i) => state.expandedIssues.has(i.id));
    const visibleSelected = list.filter((i) => state.selectedIssues.has(i.id));
    const allSelected = list.length > 0 && visibleSelected.length === list.length;

    let umbrellaHtml = "";
    if (state.issueSubView === "summary" && visibleSelected.length > 0) {
      const uniqHosts = new Set();
      visibleSelected.forEach((i) => i.targetKeys.forEach((k) => uniqHosts.add(k)));
      umbrellaHtml = `
        <div class="umbrella-bar no-print">
          <div>
            <strong>${visibleSelected.length}</strong> report issue${visibleSelected.length === 1 ? "" : "s"} selected
            · <strong>${uniqHosts.size}</strong> unique affected endpoint${uniqHosts.size === 1 ? "" : "s"}
          </div>
          <div class="row-actions">
            <button type="button" class="btn btn-xs" id="btn-issue-umbrella-hosts">Copy Unique Hosts</button>
            <button type="button" class="btn btn-xs btn-primary" id="btn-issue-umbrella-md">Copy Selected Issues (MD)</button>
            <button type="button" class="btn btn-xs btn-ghost" id="btn-issue-umbrella-clear">Clear</button>
          </div>
        </div>
      `;
    }

    const mutedNote =
      ctx.mutedReportIssuesCount > 0
        ? `<span style="font-size:11.5px;color:var(--text-muted)">(${ctx.mutedReportIssuesCount} PKI issue${
            ctx.mutedReportIssuesCount === 1 ? "" : "s"
          } muted by <strong>${esc(state.noisePreset)}</strong> noise preset)</span>`
        : "";

    let bodyContent = "";
    if (state.issueSubView === "matrix") {
      const activeIssues = list.filter((i) => i.affectedCount > 0);
      if (activeIssues.length === 0 || ctx.targetViews.length === 0) {
        bodyContent = `<div class="empty-state"><strong>No active report issues for matrix</strong>Switch Noise preset to External/Off or clear filters.</div>`;
      } else {
        const hdr = [
          `<th class="matrix-sticky">Target (Host:Port)</th>`,
          ...activeIssues.map(
            (i) =>
              `<th class="matrix-col-vertical" title="${esc(i.title)} (${i.affectedCount} affected)">${esc(
                i.title
              )}<div style="color:var(--text-muted);font-weight:500;margin-top:2px">(${i.affectedCount})</div></th>`
          ),
        ].join("");
        const mRows = ctx.targetViews
          .map((tv) => {
            const t = tv.target;
            const byId = new Map((t.reportIssues || []).map((ri) => [ri.id, ri]));
            const cells = activeIssues
              .map((iss) => {
                const hit = byId.get(iss.id);
                if (!hit) return `<td class="cell-na">—</td>`;
                const cls =
                  hit.severity === "CRITICAL" || hit.severity === "HIGH"
                    ? "cell-bad"
                    : hit.severity === "MEDIUM"
                    ? "cell-warn"
                    : hit.severity === "LOW" || hit.severity === "WARN"
                    ? "cell-med"
                    : "cell-na";
                return `<td class="${cls}" title="${esc(iss.title)}: ${esc(hit.evidence)}">●</td>`;
              })
              .join("");
            return `
              <tr>
                <td class="matrix-sticky">
                  <button type="button" class="target-link" data-open-target="${esc(t.key)}">${esc(t.key)}</button>${renderStarttlsBadge(t)}
                  ${t.rDNS ? `<div class="finding-id-sub">${esc(t.rDNS)}</div>` : ""}
                </td>
                ${cells}
              </tr>
            `;
          })
          .join("");
        bodyContent = `
          <div class="matrix-wrap">
            <table class="matrix-table">
              <thead><tr>${hdr}</tr></thead>
              <tbody>${mRows}</tbody>
            </table>
          </div>
        `;
      }
    } else {
      const totalTargets = Math.max(ctx.targetViews.length, 1);
      let rowsHtml = "";
      if (list.length === 0) {
        rowsHtml = `<tr><td colspan="6"><div class="empty-state"><strong>No report issues match your current filters</strong>Switch Noise preset to External/Off or toggle "Show 0-hit catalog".</div></td></tr>`;
      } else {
        for (const iss of list) {
          const isOpen = state.expandedIssues.has(iss.id);
          const isChecked = state.selectedIssues.has(iss.id);
          const pct = Math.round((iss.affectedCount / totalTargets) * 100);
          const sevBadge =
            iss.affectedCount === 0
              ? `<span class="badge badge-OK">0 HITS</span>`
              : `<span class="badge badge-${esc(iss.severity)}">${esc(iss.severity)}</span>`;

          rowsHtml += `
            <tr class="clickable-row" data-issue-toggle="${esc(iss.id)}">
              <td class="chk-cell no-print">
                <input type="checkbox" class="row-chk" data-select-issue="${esc(iss.id)}"${
                  isChecked ? " checked" : ""
                } aria-label="Select ${esc(iss.title)}">
              </td>
              <td>
                <span class="expand-caret${isOpen ? " open" : ""}">▶</span>
                ${sevBadge}
              </td>
              <td>
                <div class="finding-name">${esc(iss.title)}</div>
                <div class="finding-id-sub">${esc(
                  (iss.description || "").slice(0, 125)
                )}${(iss.description || "").length > 125 ? "…" : ""}</div>
              </td>
              <td><span class="tag-cat">${esc(iss.category)}</span></td>
              <td>
                <div class="affected-bar-wrap">
                  <strong>${iss.affectedCount}</strong>
                  <span style="color:var(--text-muted);font-size:11.5px">(${pct}%)</span>
                  <div class="affected-bar"><div class="affected-bar-fill sev-${esc(
                    iss.severity
                  )}" style="width:${pct}%"></div></div>
                </div>
              </td>
              <td class="no-print">
                <div class="row-actions">
                  <button type="button" class="btn btn-xs btn-ghost" data-copy-issue-hosts="${esc(
                    iss.id
                  )}" title="Copy newline-separated affected host:port list">Copy Hosts</button>
                  <button type="button" class="btn btn-xs" data-copy-issue-md="${esc(
                    iss.id
                  )}" title="Copy report-ready Title, Description &amp; Affected Endpoints table">Copy Issue MD</button>
                </div>
              </td>
            </tr>
          `;

          if (isOpen) {
            const evRows =
              iss.occurrences.length === 0
                ? `<tr><td colspan="4" style="text-align:center;color:var(--text-muted);padding:12px">No endpoints affected in the current view.</td></tr>`
                : iss.occurrences
                    .map(
                      (occ) => `
                        <tr>
                          <td>
                            <button type="button" class="target-link" data-open-target="${esc(
                              occ.target.key
                            )}">${esc(occ.target.key)}</button>${renderStarttlsBadge(occ.target)}
                          </td>
                          <td class="mono" style="color:var(--text-muted)">${esc(occ.target.ip || "—")}</td>
                          <td class="mono" style="color:var(--text-muted)">${esc(occ.target.rDNS || "—")}</td>
                          <td class="mono">${esc(occ.evidence)}</td>
                        </tr>
                      `
                    )
                    .join("");

            rowsHtml += `
              <tr class="expanded-row">
                <td colspan="6" style="padding:0">
                  <div class="expanded-box">
                    ${iss.description ? `<div class="issue-desc-box">${esc(iss.description)}</div>` : ""}
                    <table class="evidence-table">
                      <thead>
                        <tr>
                          <th style="width:205px">Endpoint</th>
                          <th style="width:125px">IP</th>
                          <th style="width:210px">rDNS</th>
                          <th>Specific Evidence</th>
                        </tr>
                      </thead>
                      <tbody>${evRows}</tbody>
                    </table>
                  </div>
                </td>
              </tr>
            `;
          }
        }
      }
      bodyContent = `
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th class="chk-cell no-print">
                  <input type="checkbox" class="row-chk" id="chk-select-all-issues"${
                    allSelected ? " checked" : ""
                  } aria-label="Select all visible report issues">
                </th>
                <th style="width:125px">Severity</th>
                <th>Pentest Report Issue</th>
                <th style="width:140px">Category</th>
                <th style="width:180px">Affected Targets</th>
                <th class="no-print" style="width:190px">Actions</th>
              </tr>
            </thead>
            <tbody>${rowsHtml}</tbody>
          </table>
        </div>
      `;
    }

    const copyKey = state.issueSubView === "matrix" ? "issues-matrix" : "issues";
    return `
      <div class="view-toolbar no-print">
        <div class="pill-group">
          ${subviewToggleHtml}
          ${catPillsHtml}
          ${mutedNote}
        </div>
        <div class="pill-group">
          <label style="display:inline-flex;align-items:center;gap:5px;font-size:11.5px;cursor:pointer;color:var(--text-secondary)">
            <input type="checkbox" id="chk-zero-hit-issues"${state.showZeroHitIssues ? " checked" : ""}>
            <span>Show 0-hit catalog</span>
          </label>
          ${
            state.issueSubView === "summary"
              ? `<button type="button" class="btn btn-xs btn-ghost" data-expand-all="issues">${
                  allExpanded ? "Collapse All" : "Expand All"
                }</button>`
              : ""
          }
          <button type="button" class="btn btn-xs btn-ghost" data-copy-table="${copyKey}:md">Copy MD</button>
          <button type="button" class="btn btn-xs btn-ghost" data-copy-table="${copyKey}:tsv">Copy TSV</button>
        </div>
      </div>
      ${umbrellaHtml}
      ${bodyContent}
    `;
  }

  function renderFindingsView(ctx, subviewToggleHtml = "") {
    const sevCounts = {};
    for (const s of SEVERITIES) sevCounts[s] = 0;
    const categories = new Set();
    for (const g of ctx.allFindingGroups) {
      categories.add(g.section);
      if (state.categoryFilter === "ALL" || g.section === state.categoryFilter) {
        sevCounts[g.severity] = (sevCounts[g.severity] || 0) + 1;
      }
    }

    const sevPillsHtml = SEVERITIES.map((s) => {
      const active = state.selectedSeverities.has(s) ? " active" : "";
      return `<button type="button" class="filter-pill sev-${s}${active}" data-sev-pill="${s}">
        ${s} <span>(${sevCounts[s] || 0})</span>
      </button>`;
    }).join("");

    const catOptions = ["ALL", ...Array.from(categories).sort()]
      .map(
        (c) =>
          `<option value="${esc(c)}"${state.categoryFilter === c ? " selected" : ""}>${
            c === "ALL" ? "All categories" : esc(c)
          }</option>`
      )
      .join("");

    const groups = getSortedFindingGroups(ctx);
    const { col, dir } = state.findingSort;
    const sortIcon = (c) =>
      col === c ? `<span class="sort-indicator">${dir === "asc" ? "▲" : "▼"}</span>` : "";

    const allExpanded = groups.length > 0 && groups.every((g) => state.expandedFindings.has(g.groupKey));
    const visibleSelected = groups.filter((g) => state.selectedFindings.has(g.groupKey));
    const allSelected = groups.length > 0 && visibleSelected.length === groups.length;

    let umbrellaBarHtml = "";
    if (visibleSelected.length > 0) {
      const uniqHosts = new Set();
      for (const g of visibleSelected) {
        for (const k of g.targetKeys) uniqHosts.add(k);
      }
      umbrellaBarHtml = `
        <div class="umbrella-bar no-print">
          <div>
            <strong>${visibleSelected.length}</strong> finding${visibleSelected.length === 1 ? "" : "s"} selected
            · <strong>${uniqHosts.size}</strong> unique affected endpoint${uniqHosts.size === 1 ? "" : "s"}
          </div>
          <div class="row-actions">
            <button type="button" class="btn btn-xs" id="btn-umbrella-hosts">Copy Unique Hosts</button>
            <button type="button" class="btn btn-xs btn-primary" id="btn-umbrella-md">Copy Combined MD</button>
            <button type="button" class="btn btn-xs btn-ghost" id="btn-umbrella-clear">Clear</button>
          </div>
        </div>
      `;
    }

    const totalTargets = Math.max(ctx.targetViews.length, 1);

    let rowsHtml = "";
    if (groups.length === 0) {
      rowsHtml = `<tr><td colspan="7"><div class="empty-state"><strong>No findings match your current filters</strong>Try toggling severity pills, switching the Noise Filter preset, or clearing search.</div></td></tr>`;
    } else {
      for (const g of groups) {
        const isOpen = state.expandedFindings.has(g.groupKey);
        const isChecked = state.selectedFindings.has(g.groupKey);
        const pct = Math.round((g.affectedCount / totalTargets) * 100);
        const cveCweHtml =
          [
            ...g.cves.map((c) => `<span class="cve-tag">${esc(c)}</span>`),
            ...g.cwes.map((c) => `<span class="cve-tag">${esc(c)}</span>`),
          ].join("") || `<span style="color:var(--text-muted)">—</span>`;

        rowsHtml += `
          <tr class="clickable-row" data-finding-toggle="${esc(g.groupKey)}">
            <td class="chk-cell no-print">
              <input type="checkbox" class="row-chk" data-select-finding="${esc(g.groupKey)}"${
                isChecked ? " checked" : ""
              } aria-label="Select ${esc(g.baseId)}">
            </td>
            <td>
              <span class="expand-caret${isOpen ? " open" : ""}">▶</span>
              <span class="badge badge-${esc(g.severity)}">${esc(g.severity)}</span>
            </td>
            <td>
              <div class="finding-name">${esc(g.name)}${
                g.policyNotes && g.policyNotes.length
                  ? `<span class="policy-tag" title="${esc(g.policyNotes.join(" | "))}">POLICY</span>`
                  : ""
              }</div>
              <div class="finding-id-sub">${esc(g.baseId)}${
                g.policyNotes && g.policyNotes.length ? ` · ${esc(g.policyNotes[0])}` : ""
              }</div>
            </td>
            <td><span class="tag-cat">${esc(g.section)}</span></td>
            <td>${cveCweHtml}</td>
            <td>
              <div class="affected-bar-wrap">
                <strong>${g.affectedCount}</strong>
                <span style="color:var(--text-muted);font-size:11.5px">(${pct}%)</span>
                <div class="affected-bar"><div class="affected-bar-fill sev-${esc(
                  g.severity
                )}" style="width:${pct}%"></div></div>
              </div>
            </td>
            <td class="no-print">
              <div class="row-actions">
                <button type="button" class="btn btn-xs btn-ghost" data-copy-hosts="${esc(
                  g.groupKey
                )}" title="Copy newline-separated affected host:port list">Copy Hosts</button>
                <button type="button" class="btn btn-xs" data-copy-md="${esc(
                  g.groupKey
                )}" title="Copy Markdown finding block for pentest report">Copy MD</button>
              </div>
            </td>
          </tr>
        `;

        if (isOpen) {
          const evRows = g.occurrences
            .map((occ) => {
              const certBadge = occ.finding.certIndex
                ? ` <span class="tag-cat">cert#${occ.finding.certIndex}</span>`
                : "";
              return `
                <tr>
                  <td>
                    <button type="button" class="target-link" data-open-target="${esc(
                      occ.target.key
                    )}">${esc(occ.target.key)}</button>${certBadge}
                  </td>
                  <td class="mono" style="color:var(--text-muted)">${esc(occ.target.ip || "—")}</td>
                  <td><span class="badge badge-${esc(occ.finding.severity)}">${esc(
                occ.finding.severity
              )}</span></td>
                  <td class="mono">${esc(occ.finding.finding)}</td>
                </tr>
              `;
            })
            .join("");

          rowsHtml += `
            <tr class="expanded-row">
              <td colspan="7" style="padding:0">
                <div class="expanded-box">
                  <table class="evidence-table">
                    <thead>
                      <tr>
                        <th style="width:230px">Endpoint</th>
                        <th style="width:130px">IP</th>
                        <th style="width:95px">Severity</th>
                        <th>Finding Evidence</th>
                      </tr>
                    </thead>
                    <tbody>${evRows}</tbody>
                  </table>
                </div>
              </td>
            </tr>
          `;
        }
      }
    }

    return `
      <div class="view-toolbar no-print">
        <div class="pill-group">
          ${subviewToggleHtml}
          ${sevPillsHtml}
          <button type="button" class="btn btn-xs btn-ghost" id="btn-sev-actionable">Actionable</button>
          <button type="button" class="btn btn-xs btn-ghost" id="btn-sev-all">All</button>
        </div>
        <div class="pill-group">
          <label style="display:inline-flex;align-items:center;gap:5px;font-size:11.5px;cursor:pointer;color:var(--text-secondary)">
            <input type="checkbox" id="chk-hide-cipher-rows"${state.hidePerCipherFindings ? " checked" : ""}>
            <span>Hide per-cipher rows</span>
          </label>
          <select id="category-select" class="select-input" aria-label="Filter by category">
            ${catOptions}
          </select>
          <button type="button" class="btn btn-xs btn-ghost" data-expand-all="findings">${
            allExpanded ? "Collapse All" : "Expand All"
          }</button>
          <button type="button" class="btn btn-xs btn-ghost" data-copy-table="findings:md" title="Copy visible findings table as Markdown">Copy MD</button>
          <button type="button" class="btn btn-xs btn-ghost" data-copy-table="findings:tsv" title="Copy visible findings table as TSV (Excel/Word)">Copy TSV</button>
        </div>
      </div>
      ${umbrellaBarHtml}
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th class="chk-cell no-print">
                <input type="checkbox" class="row-chk" id="chk-select-all-findings"${
                  allSelected ? " checked" : ""
                } aria-label="Select all visible findings">
              </th>
              <th class="sortable" data-fsort="severity" style="width:125px">Severity${sortIcon("severity")}</th>
              <th class="sortable" data-fsort="id">Finding ID / Name${sortIcon("id")}</th>
              <th class="sortable" data-fsort="section" style="width:130px">Category${sortIcon("section")}</th>
              <th style="width:185px">CVE / CWE</th>
              <th class="sortable" data-fsort="affected" style="width:185px">Affected Targets${sortIcon("affected")}</th>
              <th class="no-print" style="width:170px">Actions</th>
            </tr>
          </thead>
          <tbody>${rowsHtml}</tbody>
        </table>
      </div>
    `;
  }

  function renderProtocolPills(protocols) {
    const p = protocols || {};
    const defs = [
      ["SSLv2", "SSL2", "proto-danger"],
      ["SSLv3", "SSL3", "proto-danger"],
      ["TLS1", "1.0", "proto-legacy"],
      ["TLS1_1", "1.1", "proto-legacy"],
      ["TLS1_2", "1.2", "proto-modern"],
      ["TLS1_3", "1.3", "proto-modern"],
    ];
    const pills = defs
      .filter(([k]) => p[k] === true)
      .map(([, label, cls]) => `<span class="proto-pill ${cls}">${label}</span>`);
    return pills.length
      ? `<div class="proto-pills">${pills.join("")}</div>`
      : `<span style="color:var(--text-muted)">—</span>`;
  }

  function renderCertExpiryCell(target) {
    const certs = getTargetCerts(target);
    if (certs.length === 0) return `<span style="color:var(--text-muted)">—</span>`;
    const sorted = [...certs].sort((a, b) => {
      const da = a.daysRemaining == null ? 999999 : a.daysRemaining;
      const db = b.daysRemaining == null ? 999999 : b.daysRemaining;
      return da - db;
    });
    const c = sorted[0];
    let badge = "";
    if (c.expired) badge = `<span class="badge badge-CRITICAL">Expired</span>`;
    else if (c.expiringSoon) badge = `<span class="badge badge-HIGH">${c.daysRemaining}d left</span>`;
    else if (c.daysRemaining != null) {
      badge = `<span style="color:var(--text-muted);font-size:11.5px">${c.daysRemaining}d</span>`;
    }
    const extra =
      certs.length > 1
        ? ` <span class="tag-cat" title="${certs.length} certificates on this socket">+${certs.length - 1}</span>`
        : "";
    return `<span class="mono">${esc(c.notAfter || "—")}</span> ${badge}${extra}`;
  }

  function renderTargetsView(ctx) {
    const list = getSortedTargetViews(ctx);
    const hasPolicy = Boolean(state.data.meta && state.data.meta.policy);
    const { col, dir } = state.targetSort;
    const sortIcon = (c) =>
      col === c ? `<span class="sort-indicator">${dir === "asc" ? "▲" : "▼"}</span>` : "";

    const colSpan = hasPolicy ? 8 : 7;
    let rowsHtml = "";
    if (list.length === 0) {
      rowsHtml = `<tr><td colspan="${colSpan}"><div class="empty-state"><strong>No targets match your current filters</strong></div></td></tr>`;
    } else {
      for (const tv of list) {
        const t = tv.target;

        const policyCell = hasPolicy
          ? `<td>${
              t.policyStatus === "PASS"
                ? `<span class="badge badge-OK">PASS</span>`
                : `<span class="badge badge-CRITICAL">FAIL (${t.policyViolations || 0})</span>`
            }</td>`
          : "";

        rowsHtml += `
          <tr class="clickable-row" data-open-target="${esc(t.key)}">
            <td class="mono"><strong>${esc(t.key)}</strong></td>
            <td class="mono" style="color:var(--text-secondary)">
              <div>${esc(t.ip || "—")}</div>
              ${t.rDNS ? `<div class="finding-id-sub">${esc(t.rDNS)}</div>` : ""}
            </td>
            <td><span class="tag-cat">${esc(t.service || "tls")}</span>${renderStarttlsBadge(t)}</td>
            ${policyCell}
            <td><span class="badge badge-${esc(tv.worstSeverity)}">${esc(tv.worstSeverity)}</span></td>
            <td>${renderProtocolPills(t.protocols)}</td>
            <td>${renderCertExpiryCell(t)}</td>
            <td>
              <strong>${tv.actionableCount}</strong>
              ${
                tv.mutedOnTarget > 0
                  ? `<span style="color:var(--text-muted);font-size:11px"> (+${tv.mutedOnTarget} muted)</span>`
                  : ""
              }
            </td>
          </tr>
        `;
      }
    }

    return `
      <div class="view-toolbar no-print">
        <span style="font-size:12px;color:var(--text-secondary)">
          Showing <strong>${list.length}</strong> endpoint${list.length === 1 ? "" : "s"} — click any row for full certificate &amp; finding details
        </span>
        <div class="pill-group">
          <button type="button" class="btn btn-xs btn-ghost" data-copy-table="targets:md">Copy Table (MD)</button>
          <button type="button" class="btn btn-xs btn-ghost" data-copy-table="targets:tsv">Copy Table (TSV)</button>
        </div>
      </div>
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th class="sortable" data-tsort="key">Host:Port${sortIcon("key")}</th>
              <th class="sortable" data-tsort="ip">IP${sortIcon("ip")}</th>
              <th class="sortable" data-tsort="service">Service${sortIcon("service")}</th>
              ${hasPolicy ? `<th class="sortable" data-tsort="policy">Policy${sortIcon("policy")}</th>` : ""}
              <th class="sortable" data-tsort="worstSeverity">Worst Severity${sortIcon("worstSeverity")}</th>
              <th>Protocols</th>
              <th class="sortable" data-tsort="certExpiry">Cert Expiry${sortIcon("certExpiry")}</th>
              <th class="sortable" data-tsort="findings">Findings${sortIcon("findings")}</th>
            </tr>
          </thead>
          <tbody>${rowsHtml}</tbody>
        </table>
      </div>
    `;
  }

  function certFlagScore(ce) {
    const c = ce.cert;
    let s = 0;
    if (c.expired) s += 100;
    if (c.chainExpired) s += 90;
    if (c.weakKey) s += 50;
    if (c.weakSig) s += 50;
    if (c.expiringSoon) s += 30;
    if (c.chainIncomplete) s += 25;
    if (c.untrustedCa) s += 20;
    if (c.selfSigned) s += 15;
    if (c.selfSignedCaInChain) s += 14;
    if (c.hostnameMismatch) s += 13;
    if (c.missingSan) s += 12;
    if (c.longValidity) s += 10;
    if (c.wildcard) s += 5;
    if (ce.targets.length > 1) s += 3;
    return s;
  }

  function getFilteredCertMatrixRows(ctx) {
    const sharedByCertKey = new Map();
    for (const ce of ctx.certEntries) {
      sharedByCertKey.set(ce.key, ce.targets.length);
    }
    const rows = [];
    for (const tv of ctx.targetViews) {
      const t = tv.target;
      const certs = getTargetCerts(t);
      for (const c of certs) {
        const dedupKey = c.fingerprint
          ? c.fingerprint.toLowerCase()
          : `${(c.cn || "").toLowerCase()}|${(c.issuer || "").toLowerCase()}|${c.notAfter || ""}`;
        const sharedCount = sharedByCertKey.get(dedupKey) || 1;
        if (state.certFilter === "EXPIRED" && !(c.expired || c.chainExpired)) continue;
        if (state.certFilter === "EXPIRING" && !c.expiringSoon) continue;
        if (state.certFilter === "LONG_VALIDITY" && !c.longValidity) continue;
        if (state.certFilter === "MISSING_SAN" && !c.missingSan) continue;
        if (state.certFilter === "SELF_SIGNED" && !c.selfSigned) continue;
        if (state.certFilter === "CA_UNTRUSTED" && !(c.selfSignedCaInChain || c.untrustedCa)) continue;
        if (state.certFilter === "CHAIN_INCOMPLETE" && !c.chainIncomplete) continue;
        if (state.certFilter === "HOST_MISMATCH" && !c.hostnameMismatch) continue;
        if (state.certFilter === "WEAK_KEY" && !c.weakKey) continue;
        if (state.certFilter === "WEAK_SIG" && !c.weakSig) continue;
        if (state.certFilter === "WILDCARD" && !c.wildcard) continue;
        if (state.certFilter === "SHARED" && sharedCount <= 1) continue;
        rows.push({ target: t, cert: c, sharedCount, multiCert: certs.length > 1 });
      }
    }
    rows.sort(
      (a, b) =>
        certFlagScore({ cert: b.cert, targets: { length: b.sharedCount } }) -
          certFlagScore({ cert: a.cert, targets: { length: a.sharedCount } }) ||
        a.target.key.localeCompare(b.target.key)
    );
    return rows;
  }

  function renderCertsView(ctx) {
    const counts = {
      ALL: ctx.certEntries.length,
      EXPIRED: 0,
      EXPIRING: 0,
      LONG_VALIDITY: 0,
      MISSING_SAN: 0,
      SELF_SIGNED: 0,
      CA_UNTRUSTED: 0,
      CHAIN_INCOMPLETE: 0,
      HOST_MISMATCH: 0,
      WEAK_KEY: 0,
      WEAK_SIG: 0,
      WILDCARD: 0,
      SHARED: 0,
    };

    for (const ce of ctx.certEntries) {
      if (ce.cert.expired || ce.cert.chainExpired) counts.EXPIRED += 1;
      if (ce.cert.expiringSoon) counts.EXPIRING += 1;
      if (ce.cert.longValidity) counts.LONG_VALIDITY += 1;
      if (ce.cert.missingSan) counts.MISSING_SAN += 1;
      if (ce.cert.selfSigned) counts.SELF_SIGNED += 1;
      if (ce.cert.selfSignedCaInChain || ce.cert.untrustedCa) counts.CA_UNTRUSTED += 1;
      if (ce.cert.chainIncomplete) counts.CHAIN_INCOMPLETE += 1;
      if (ce.cert.hostnameMismatch) counts.HOST_MISMATCH += 1;
      if (ce.cert.weakKey) counts.WEAK_KEY += 1;
      if (ce.cert.weakSig) counts.WEAK_SIG += 1;
      if (ce.cert.wildcard) counts.WILDCARD += 1;
      if (ce.targets.length > 1) counts.SHARED += 1;
    }

    const filterDefs = [
      ["ALL", "All"],
      ["EXPIRED", "Expired"],
      ["EXPIRING", "Expiring < 30d"],
      ["SELF_SIGNED", "Self-Signed"],
      ["CA_UNTRUSTED", "Private/Untrusted CA"],
      ["CHAIN_INCOMPLETE", "Incomplete Chain"],
      ["HOST_MISMATCH", "Host Mismatch"],
      ["MISSING_SAN", "No SAN"],
      ["LONG_VALIDITY", "Long (>398d)"],
      ["WEAK_KEY", "Weak Key"],
      ["WEAK_SIG", "Weak Sig"],
      ["WILDCARD", "Wildcard"],
      ["SHARED", "Shared (2+)"],
    ];

    const pillsHtml = filterDefs
      .map(
        ([k, label]) =>
          `<button type="button" class="filter-pill${
            state.certFilter === k ? " active" : ""
          }" data-cert-filter="${k}">${label} <span>(${counts[k]})</span></button>`
      )
      .join("");

    const filtered = getFilteredSortedCerts(ctx);
    const allExpanded = filtered.length > 0 && filtered.every((ce) => state.expandedCerts.has(ce.key));

    const certSubToggleHtml = `
      <div class="subview-toggle">
        <button type="button" class="subview-btn${state.certSubView === "inventory" ? " active" : ""}" data-cert-subview="inventory">Inventory</button>
        <button type="button" class="subview-btn${state.certSubView === "matrix" ? " active" : ""}" data-cert-subview="matrix">PKI Matrix</button>
      </div>
    `;

    let bodyContent = "";
    if (state.certSubView === "matrix") {
      const mRows = getFilteredCertMatrixRows(ctx);
      let mBodyHtml = "";
      if (mRows.length === 0) {
        mBodyHtml = `<tr><td colspan="10"><div class="empty-state"><strong>No certificates match this filter</strong></div></td></tr>`;
      } else {
        for (const { target: t, cert: c, sharedCount, multiCert } of mRows) {
          const certTag = multiCert ? ` <span class="tag-cat">cert#${c.certIndex || 1}</span>` : "";

          const expCell = c.expired
            ? `<td class="cell-bad" title="Expired ${esc(c.notAfter || "")} (${Math.abs(c.daysRemaining ?? 0)}d ago)">EXPIRED</td>`
            : c.expiringSoon
            ? `<td class="cell-warn" title="Expires ${esc(c.notAfter || "")} (${c.daysRemaining}d left)">${c.daysRemaining}d</td>`
            : c.daysRemaining != null
            ? `<td class="cell-ok" title="Valid until ${esc(c.notAfter || "")} (${c.daysRemaining}d left)">✓ ${c.daysRemaining}d</td>`
            : `<td class="cell-na">—</td>`;

          const lifeCell = c.longValidity
            ? `<td class="cell-med" title="${esc(c.notBefore || "")} → ${esc(c.notAfter || "")} (${c.validityDays || ">398"}d)">${c.validityDays || ">398"}d</td>`
            : c.validityDays != null
            ? `<td class="cell-ok" title="${esc(c.notBefore || "")} → ${esc(c.notAfter || "")} (${c.validityDays}d)">✓</td>`
            : `<td class="cell-na">—</td>`;

          const sanList = c.sans || [];
          const sanCell = c.missingSan
            ? `<td class="cell-med" title="No Subject Alternative Name (SAN) extension">NO SAN</td>`
            : sanList.length > 0
            ? `<td class="cell-ok" title="SANs: ${esc(sanList.join(", "))}">✓ (${sanList.length})</td>`
            : `<td class="cell-na">—</td>`;

          const trustDisp = getCertTrustDisplay(c);
          const trustCell = `<td class="${trustDisp.cellClass}" title="${esc(trustDisp.tooltip)}">${esc(trustDisp.shortLabel)}</td>`;

          const hostDisp = getCertHostMatchDisplay(c);
          const hostCell = `<td class="${hostDisp.cellClass}" title="${esc(hostDisp.tooltip)}">${esc(hostDisp.shortLabel)}</td>`;

          const keyLabel = c.keyBits ? `${c.keyType ? `${c.keyType} ` : ""}${c.keyBits}` : c.keySize || "—";
          const keyCell = c.weakKey
            ? `<td class="cell-bad" title="Weak key: ${esc(c.keySize || keyLabel)}">${esc(keyLabel)}</td>`
            : c.keyBits
            ? `<td class="cell-ok" title="${esc(c.keySize || keyLabel)}">${esc(keyLabel)}</td>`
            : `<td class="cell-na">—</td>`;

          const sigCell = c.weakSig
            ? `<td class="cell-bad" title="Weak signature algorithm: ${esc(c.sigAlgo || "")}">WEAK</td>`
            : c.sigAlgo
            ? `<td class="cell-ok" title="${esc(c.sigAlgo)}">✓</td>`
            : `<td class="cell-na">—</td>`;

          const wildCell = c.wildcard
            ? `<td class="cell-med" title="Wildcard certificate (${esc(c.cn || "")})">YES</td>`
            : `<td class="cell-na">—</td>`;

          const sharedCell =
            sharedCount > 1
              ? `<td class="cell-med" title="Certificate reused across ${sharedCount} targets">×${sharedCount}</td>`
              : `<td class="cell-na">—</td>`;

          mBodyHtml += `
            <tr>
              <td class="matrix-sticky">
                <button type="button" class="target-link" data-open-target="${esc(t.key)}">${esc(t.key)}</button>${renderStarttlsBadge(t)}${certTag}
                <div class="finding-id-sub">${esc(c.cn || "(no CN)")}</div>
              </td>
              ${expCell}
              ${lifeCell}
              ${sanCell}
              ${trustCell}
              ${hostCell}
              ${keyCell}
              ${sigCell}
              ${wildCell}
              ${sharedCell}
            </tr>
          `;
        }
      }

      bodyContent = `
        <div class="matrix-wrap">
          <table class="matrix-table">
            <thead>
              <tr>
                <th class="matrix-sticky">Target / Subject CN</th>
                <th>Expiry</th>
                <th>Lifespan</th>
                <th>SAN</th>
                <th>Chain Trust</th>
                <th>Host Match</th>
                <th>Key</th>
                <th>Signature</th>
                <th>Wildcard</th>
                <th>Shared</th>
              </tr>
            </thead>
            <tbody>${mBodyHtml}</tbody>
          </table>
        </div>
      `;
    } else {
      let rowsHtml = "";
      if (filtered.length === 0) {
        rowsHtml = `<tr><td colspan="6"><div class="empty-state"><strong>No certificates match this filter</strong></div></td></tr>`;
      } else {
        for (const ce of filtered) {
          const c = ce.cert;
          const isOpen = state.expandedCerts.has(ce.key);
          const flags = [];
          if (c.expired) flags.push(`<span class="badge badge-CRITICAL">EXPIRED</span>`);
          if (c.chainExpired) flags.push(`<span class="badge badge-CRITICAL">CHAIN EXPIRED</span>`);
          if (c.expiringSoon) flags.push(`<span class="badge badge-HIGH">EXPIRING &lt;30d</span>`);
          if (c.weakKey) flags.push(`<span class="badge badge-HIGH">WEAK KEY</span>`);
          if (c.weakSig) flags.push(`<span class="badge badge-HIGH">WEAK SIG</span>`);
          if (c.chainIncomplete) flags.push(`<span class="badge badge-HIGH">CHAIN INCOMPLETE</span>`);
          if (c.selfSigned) flags.push(`<span class="badge badge-MEDIUM">SELF-SIGNED</span>`);
          if (c.selfSignedCaInChain) flags.push(`<span class="badge badge-MEDIUM">SELF-SIGNED CA</span>`);
          if (c.untrustedCa) flags.push(`<span class="badge badge-MEDIUM">UNTRUSTED CA</span>`);
          if (c.hostnameMismatch) flags.push(`<span class="badge badge-MEDIUM">HOST MISMATCH</span>`);
          if (c.longValidity) flags.push(`<span class="badge badge-LOW">LONG (${c.validityDays || ">398"}d)</span>`);
          if (c.missingSan) flags.push(`<span class="badge badge-LOW">NO SAN</span>`);
          if (c.wildcard) flags.push(`<span class="badge badge-LOW">WILDCARD</span>`);
          if (ce.targets.length > 1) flags.push(`<span class="badge badge-INFO">SHARED ×${ce.targets.length}</span>`);

          const sanCount = (c.sans || []).length;
          rowsHtml += `
            <tr class="clickable-row" data-cert-toggle="${esc(ce.key)}">
              <td>
                <span class="expand-caret${isOpen ? " open" : ""}">▶</span>
                <span class="mono"><strong>${esc(c.cn || "(no CN)")}</strong></span>
                ${sanCount > 0 ? `<div class="finding-id-sub" style="padding-left:18px">${sanCount} SAN${sanCount === 1 ? "" : "s"}</div>` : ""}
              </td>
              <td>${esc(c.issuer || "—")}</td>
              <td>
                <div>${esc(c.keySize || "—")}</div>
                <div class="finding-id-sub">${esc(c.sigAlgo || "—")}</div>
              </td>
              <td class="mono">
                ${esc(c.notAfter || "—")}
                ${
                  c.daysRemaining != null
                    ? `<div class="finding-id-sub">${
                        c.daysRemaining < 0 ? `${Math.abs(c.daysRemaining)}d ago` : `${c.daysRemaining}d left`
                      }</div>`
                    : ""
                }
              </td>
              <td><div class="pill-group">${flags.join("") || `<span class="badge badge-OK">OK</span>`}</div></td>
              <td><strong>${ce.targets.length}</strong> target${ce.targets.length === 1 ? "" : "s"}</td>
            </tr>
          `;

          if (isOpen) {
            const targetBtns = ce.targets
              .map(
                (t) =>
                  `<button type="button" class="target-link" data-open-target="${esc(t.key)}">${esc(
                    t.key
                  )}</button>${renderStarttlsBadge(t)}`
              )
              .join(" &nbsp;·&nbsp; ");
            rowsHtml += `
              <tr class="expanded-row">
                <td colspan="6" style="padding:0">
                  <div class="expanded-box">
                    <div class="cert-card" style="margin:0">
                      <div class="cert-grid">
                        <div class="cert-k">SANs</div>
                        <div class="cert-v mono">${(c.sans || []).length ? esc(c.sans.join(", ")) : "—"}</div>
                        <div class="cert-k">Validity</div>
                        <div class="cert-v mono">${esc(c.notBefore || "—")} → ${esc(c.notAfter || "—")}</div>
                        ${c.trustDetail ? `<div class="cert-k">Chain Trust</div><div class="cert-v mono">${esc(c.trustDetail)}</div>` : ""}
                        ${c.hostMatchDetail ? `<div class="cert-k">Host Match</div><div class="cert-v mono">${esc(c.hostMatchDetail)}</div>` : ""}
                        <div class="cert-k">Fingerprint</div>
                        <div class="cert-v mono">${esc(c.fingerprint || "—")}</div>
                        <div class="cert-k">Used By (${ce.targets.length})</div>
                        <div class="cert-v">${targetBtns}</div>
                      </div>
                    </div>
                  </div>
                </td>
              </tr>
            `;
          }
        }
      }

      bodyContent = `
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>Subject CN</th>
                <th>Issuer</th>
                <th>Key / Signature</th>
                <th style="width:130px">Expiry</th>
                <th>Flags</th>
                <th style="width:110px">Used By</th>
              </tr>
            </thead>
            <tbody>${rowsHtml}</tbody>
          </table>
        </div>
      `;
    }

    const certCopyKey = state.certSubView === "matrix" ? "certs-matrix" : "certs";
    return `
      <div class="view-toolbar no-print">
        <div class="pill-group">
          ${certSubToggleHtml}
          ${pillsHtml}
        </div>
        <div class="pill-group">
          ${
            state.certSubView === "inventory"
              ? `<button type="button" class="btn btn-xs btn-ghost" data-expand-all="certs">${
                  allExpanded ? "Collapse All" : "Expand All"
                }</button>`
              : ""
          }
          <button type="button" class="btn btn-xs btn-ghost" data-copy-table="${certCopyKey}:md">Copy MD</button>
          <button type="button" class="btn btn-xs btn-ghost" data-copy-table="${certCopyKey}:tsv">Copy TSV</button>
        </div>
      </div>
      ${bodyContent}
    `;
  }

  function renderMatrixView(ctx) {
    const { vulnCols, rows } = getMatrixData(ctx);

    const headerCells = [
      `<th class="matrix-sticky">Target (Host:Port)</th>`,
      ...PROTO_COLS.map((p) => `<th>${esc(p.label)}</th>`),
      ...vulnCols.map(
        (v, idx) => `<th class="${idx === 0 ? "matrix-group-sep" : ""}">${esc(v.label)}</th>`
      ),
    ].join("");

    let bodyHtml = "";
    if (rows.length === 0) {
      bodyHtml = `<tr><td colspan="${1 + PROTO_COLS.length + vulnCols.length}"><div class="empty-state"><strong>No targets to display in matrix</strong></div></td></tr>`;
    } else {
      for (const tv of rows) {
        const t = tv.target;
        const p = t.protocols || {};
        const findingByBaseId = new Map();
        for (const f of t.findings) {
          const bid = getBaseId(f);
          const prev = findingByBaseId.get(bid);
          if (!prev || (SEV_RANK[f.severity] ?? 0) > (SEV_RANK[prev.severity] ?? 0)) {
            findingByBaseId.set(bid, f);
          }
        }

        const pCells = PROTO_COLS.map((pc) => {
          const val = p[pc.id];
          const fObj = findingByBaseId.get(pc.id);
          const tip = fObj ? `${pc.label}: ${fObj.finding} (${fObj.severity})` : `${pc.label}: not tested`;
          if (val === null || val === undefined) return `<td class="cell-na" title="${esc(tip)}">—</td>`;
          if (pc.tier === "danger") {
            return val ? `<td class="cell-bad" title="${esc(tip)}">ON</td>` : `<td class="cell-ok" title="${esc(tip)}">✓</td>`;
          }
          if (pc.tier === "legacy") {
            return val ? `<td class="cell-warn" title="${esc(tip)}">ON</td>` : `<td class="cell-ok" title="${esc(tip)}">✓</td>`;
          }
          return val ? `<td class="cell-ok" title="${esc(tip)}">✓</td>` : `<td class="cell-na" title="${esc(tip)}">No</td>`;
        }).join("");

        const vCells = vulnCols
          .map((vc, idx) => {
            const sep = idx === 0 ? " matrix-group-sep" : "";
            const fObj = findingByBaseId.get(vc.id);
            if (!fObj) return `<td class="cell-na${sep}" title="${esc(vc.label)}: not tested">—</td>`;
            const tip = `${vc.label} (${fObj.severity}): ${fObj.finding}`;
            const sev = fObj.severity;
            if (sev === "CRITICAL" || sev === "HIGH") return `<td class="cell-bad${sep}" title="${esc(tip)}">VULN</td>`;
            if (sev === "MEDIUM" || sev === "LOW" || sev === "WARN") return `<td class="cell-med${sep}" title="${esc(tip)}">${esc(sev)}</td>`;
            if (sev === "OK") return `<td class="cell-ok${sep}" title="${esc(tip)}">✓</td>`;
            return `<td class="cell-na${sep}" title="${esc(tip)}">INFO</td>`;
          })
          .join("");

        bodyHtml += `
          <tr>
            <td class="matrix-sticky">
              <button type="button" class="target-link" data-open-target="${esc(t.key)}">${esc(t.key)}</button>${renderStarttlsBadge(t)}
            </td>
            ${pCells}
            ${vCells}
          </tr>
        `;
      }
    }

    return `
      <div class="view-toolbar no-print">
        <div class="pill-group" style="font-size:12px;color:var(--text-secondary)">
          <span><strong>Legend:</strong></span>
          <span class="badge badge-CRITICAL">ON / VULN</span>
          <span class="badge badge-HIGH">Legacy ON</span>
          <span class="badge badge-MEDIUM">Med/Low/Warn</span>
          <span class="badge badge-OK">✓ Safe / Offered</span>
          <span class="badge badge-INFO">— N/A</span>
        </div>
        <div class="pill-group">
          <label style="display:inline-flex;align-items:center;gap:6px;font-size:12px;cursor:pointer;margin-right:6px">
            <input type="checkbox" id="chk-matrix-issues"${state.matrixIssuesOnly ? " checked" : ""}>
            <span>Issues only</span>
          </label>
          <button type="button" class="btn btn-xs btn-ghost" data-copy-table="matrix:md">Copy Matrix (MD)</button>
          <button type="button" class="btn btn-xs btn-ghost" data-copy-table="matrix:tsv">Copy Matrix (TSV)</button>
        </div>
      </div>
      <div class="matrix-wrap">
        <table class="matrix-table">
          <thead><tr>${headerCells}</tr></thead>
          <tbody>${bodyHtml}</tbody>
        </table>
      </div>
    `;
  }

  function renderDrawer() {
    const backdrop = document.getElementById("drawer-backdrop");
    const drawer = document.getElementById("target-drawer");
    if (!state.drawerTargetKey) {
      backdrop.classList.add("hidden");
      drawer.classList.add("hidden");
      return;
    }

    const target = (state.data.targets || []).find((t) => t.key === state.drawerTargetKey);
    if (!target) {
      state.drawerTargetKey = null;
      backdrop.classList.add("hidden");
      drawer.classList.add("hidden");
      return;
    }

    backdrop.classList.remove("hidden");
    drawer.classList.remove("hidden");
    const clientMode = Boolean(state.data.meta && state.data.meta.clientMode);

    document.getElementById("drawer-title").textContent = target.key;
    const scanDate = target.scanTime
      ? new Date(target.scanTime * 1000).toISOString().replace("T", " ").replace(".000Z", " UTC")
      : "";
    document.getElementById("drawer-subtitle").innerHTML = `
      <span class="mono">${esc(target.ip || "—")}</span>
      <span>·</span>
      <span class="tag-cat">${esc(target.service || "tls")}</span>${renderStarttlsBadge(target)}
      ${
        target.policyStatus
          ? `<span>·</span><span class="badge ${target.policyStatus === "PASS" ? "badge-OK" : "badge-CRITICAL"}">Policy ${esc(
              target.policyStatus
            )}</span>`
          : ""
      }
      ${scanDate ? `<span>· ${esc(scanDate)}</span>` : ""}
      ${!clientMode && target.sourceFile ? `<span class="mono">· ${esc(target.sourceFile)}</span>` : ""}
    `;

    const certs = getTargetCerts(target);
    const certsHtml =
      certs.length === 0
        ? `<div style="color:var(--text-muted)">No certificate details captured.</div>`
        : certs
            .map((c, idx) => {
              const title = certs.length > 1 ? `Certificate #${c.certIndex || idx + 1}` : "Leaf Certificate";
              const flags = [];
              if (c.expired) flags.push(`<span class="badge badge-CRITICAL">EXPIRED</span>`);
              if (c.chainExpired) flags.push(`<span class="badge badge-CRITICAL">CHAIN EXPIRED</span>`);
              if (c.expiringSoon) flags.push(`<span class="badge badge-HIGH">EXPIRING &lt;30d</span>`);
              if (c.weakKey) flags.push(`<span class="badge badge-HIGH">WEAK KEY</span>`);
              if (c.weakSig) flags.push(`<span class="badge badge-HIGH">WEAK SIG</span>`);
              if (c.chainIncomplete) flags.push(`<span class="badge badge-HIGH">CHAIN INCOMPLETE</span>`);
              if (c.selfSigned) flags.push(`<span class="badge badge-MEDIUM">SELF-SIGNED</span>`);
              if (c.selfSignedCaInChain) flags.push(`<span class="badge badge-MEDIUM">SELF-SIGNED CA</span>`);
              if (c.untrustedCa) flags.push(`<span class="badge badge-MEDIUM">UNTRUSTED CA</span>`);
              if (c.hostnameMismatch) flags.push(`<span class="badge badge-MEDIUM">HOST MISMATCH</span>`);
              if (c.missingSan) flags.push(`<span class="badge badge-LOW">NO SAN</span>`);
              if (c.wildcard) flags.push(`<span class="badge badge-LOW">WILDCARD</span>`);
              return `
                <div class="cert-card">
                  <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;gap:8px;flex-wrap:wrap">
                    <strong>${esc(title)}</strong>
                    <div class="pill-group">${flags.join("")}</div>
                  </div>
                  <div class="cert-grid">
                    <div class="cert-k">Common Name</div><div class="cert-v mono">${esc(c.cn || "—")}</div>
                    <div class="cert-k">SANs</div><div class="cert-v mono">${(c.sans || []).length ? esc(c.sans.join(", ")) : "—"}</div>
                    <div class="cert-k">Issuer</div><div class="cert-v">${esc(c.issuer || "—")}</div>
                    ${c.trustDetail ? `<div class="cert-k">Chain Trust</div><div class="cert-v mono">${esc(c.trustDetail)}</div>` : ""}
                    ${c.hostMatchDetail ? `<div class="cert-k">Host Match</div><div class="cert-v mono">${esc(c.hostMatchDetail)}</div>` : ""}
                    <div class="cert-k">Validity</div><div class="cert-v mono">${esc(c.notBefore || "—")} → ${esc(c.notAfter || "—")}${
                      c.daysRemaining != null ? ` (${c.daysRemaining}d)` : ""
                    }</div>
                    <div class="cert-k">Key Size</div><div class="cert-v mono">${esc(c.keySize || "—")}</div>
                    <div class="cert-k">Signature</div><div class="cert-v mono">${esc(c.sigAlgo || "—")}</div>
                    <div class="cert-k">Fingerprint</div><div class="cert-v mono">${esc(c.fingerprint || "—")}</div>
                  </div>
                </div>
              `;
            })
            .join("");

    const sortedFindings = [...target.findings].sort(
      (a, b) => (SEV_RANK[b.severity] ?? 0) - (SEV_RANK[a.severity] ?? 0)
    );

    const visibleDrawerFindings = sortedFindings.filter((f) => {
      const muted = isNoisyFinding(f, target);
      if (muted && !state.drawerShowMuted) return false;
      if (!ACTIONABLE_SEVS.has(f.severity) && !state.drawerShowInfoOk) return false;
      return true;
    });

    const fRows =
      visibleDrawerFindings.length === 0
        ? `<tr><td colspan="3" style="text-align:center;color:var(--text-muted);padding:16px">No findings match the drawer toggles.</td></tr>`
        : visibleDrawerFindings
            .map((f) => {
              const muted = isNoisyFinding(f, target);
              const overrideSub =
                f.originalSeverity && f.originalSeverity !== f.severity
                  ? `<div class="finding-id-sub">was ${esc(f.originalSeverity)}</div>`
                  : "";
              const policySub = f.policyNote
                ? `<div class="finding-id-sub" style="color:var(--accent)">${esc(f.policyNote)}</div>`
                : "";
              return `
                <tr>
                  <td>
                    <span class="badge badge-${esc(f.severity)}">${esc(f.severity)}</span>
                    ${overrideSub}
                    ${muted ? `<span class="badge badge-MUTED" style="margin-top:3px">MUTED</span>` : ""}
                  </td>
                  <td>
                    <div class="mono"><strong>${esc(f.id)}</strong></div>
                    <div class="finding-id-sub">${esc(f.section)}${f.cve ? ` · ${esc(f.cve)}` : ""}${
                f.cwe ? ` · ${esc(f.cwe)}` : ""
              }</div>
                    ${policySub}
                  </td>
                  <td class="mono">${esc(f.finding)}</td>
                </tr>
              `;
            })
            .join("");

    const catMap = new Map(((state.data.meta && state.data.meta.issueCatalog) || []).map((i) => [i.id, i]));
    const activeTargetIssues = (target.reportIssues || []).filter((ri) => {
      const meta = catMap.get(ri.id);
      return !(meta && meta.noiseRule && state.activeNoiseRules.has(meta.noiseRule));
    });
    const drawerIssuesHtml =
      activeTargetIssues.length === 0
        ? ""
        : `<div>
            <h3 class="drawer-section-title">Report Issues (${activeTargetIssues.length})</h3>
            <div class="pill-group">
              ${activeTargetIssues
                .map((ri) => {
                  const title = (catMap.get(ri.id) || {}).title || ri.id;
                  return `<span class="badge badge-${esc(ri.severity)}" title="${esc(ri.evidence)}">${esc(
                    title
                  )}</span>`;
                })
                .join("")}
            </div>
          </div>`;

    document.getElementById("drawer-body").innerHTML = `
      ${drawerIssuesHtml}
      <div>
        <h3 class="drawer-section-title">Protocols</h3>
        ${renderProtocolPills(target.protocols)}
      </div>
      <div>
        <h3 class="drawer-section-title">Certificates (${certs.length})</h3>
        ${certsHtml}
      </div>
      <div>
        <div class="drawer-section-title">
          <span>Findings (${visibleDrawerFindings.length} / ${target.findings.length})</span>
          <div style="display:flex;gap:12px;text-transform:none;letter-spacing:0;font-weight:500">
            <label style="cursor:pointer;display:inline-flex;align-items:center;gap:4px">
              <input type="checkbox" id="chk-drawer-muted"${state.drawerShowMuted ? " checked" : ""}>
              Show muted noise
            </label>
            <label style="cursor:pointer;display:inline-flex;align-items:center;gap:4px">
              <input type="checkbox" id="chk-drawer-infook"${state.drawerShowInfoOk ? " checked" : ""}>
              Show INFO/OK
            </label>
          </div>
        </div>
        <table class="evidence-table">
          <thead>
            <tr>
              <th style="width:95px">Severity</th>
              <th style="width:190px">Finding ID</th>
              <th>Evidence</th>
            </tr>
          </thead>
          <tbody>${fRows}</tbody>
        </table>
      </div>
    `;
  }

  function openModal(title, bodyHtml) {
    document.getElementById("modal-title").textContent = title;
    document.getElementById("modal-body").innerHTML = bodyHtml;
    document.getElementById("modal-backdrop").classList.remove("hidden");
    document.getElementById("modal-dialog").classList.remove("hidden");
  }

  function closeModal() {
    document.getElementById("modal-backdrop").classList.add("hidden");
    document.getElementById("modal-dialog").classList.add("hidden");
  }

  function showIngestionModal() {
    const meta = state.data.meta || {};
    const stats = meta.stats || {};
    const rejected = meta.rejected || [];
    const rejRows =
      rejected.length === 0
        ? `<div class="empty-state" style="padding:20px"><strong>No broken or rejected scans</strong>All scanned files parsed cleanly.</div>`
        : `<table class="evidence-table">
            <thead><tr><th>File</th><th>Target</th><th>Rejection Reason</th></tr></thead>
            <tbody>${rejected
              .map(
                (r) =>
                  `<tr><td class="mono">${esc(r.file)}</td><td class="mono">${esc(
                    r.target || "—"
                  )}</td><td>${esc(r.reason)}</td></tr>`
              )
              .join("")}</tbody>
          </table>`;
    openModal(
      "Ingestion Notes",
      `
      <div class="stat-grid-mini">
        <div class="stat-mini"><strong>${stats.filesScanned ?? 0}</strong><span>Files Scanned</span></div>
        <div class="stat-mini"><strong>${stats.targetsAccepted ?? 0}</strong><span>Targets Accepted</span></div>
        <div class="stat-mini"><strong>${stats.duplicatesSkipped ?? 0}</strong><span>Duplicates Skipped</span></div>
        <div class="stat-mini"><strong>${stats.rejectedCount ?? 0}</strong><span>Broken / Rejected</span></div>
      </div>
      <p style="margin:0 0 10px;color:var(--text-secondary)">
        Broken, truncated, interrupted, and fatal/unreachable scans are excluded from TLS statistics and listed below for operator review.
      </p>
      ${rejRows}
    `
    );
  }

  function showPolicyModal() {
    const pol = state.data.meta && state.data.meta.policy;
    if (!pol) return;
    const r = pol.rules || {};
    const protos = r.protocols || {};
    const ciphers = r.ciphers || {};
    const certs = r.certificates || {};
    const curves = r.curves || {};
    const tagList = (arr) =>
      arr && arr.length
        ? `<div class="pill-group">${arr.map((x) => `<span class="cve-tag">${esc(x)}</span>`).join("")}</div>`
        : `<span style="color:var(--text-muted)">—</span>`;
    openModal(
      `Compliance Policy: ${pol.name}`,
      `
      <div class="stat-grid-mini">
        <div class="stat-mini"><strong>${esc(pol.name)}</strong><span>Policy Name</span></div>
        <div class="stat-mini"><strong>${esc(pol.version || "custom")}</strong><span>Version</span></div>
        <div class="stat-mini"><strong style="color:var(--sev-ok-fg)">${pol.compliantTargets ?? 0}</strong><span>Compliant Targets</span></div>
        <div class="stat-mini"><strong style="color:var(--sev-critical-fg)">${pol.nonCompliantTargets ?? 0}</strong><span>Non-Compliant</span></div>
      </div>
      ${pol.description ? `<p style="color:var(--text-secondary);margin-top:0">${esc(pol.description)}</p>` : ""}
      <h4 style="margin:12px 0 6px">Allowed Protocols</h4>${tagList(protos.allowed)}
      <h4 style="margin:12px 0 6px">Forbidden Protocols</h4>${tagList(protos.forbidden)}
      <h4 style="margin:12px 0 6px">Cipher Controls</h4>
      <p style="margin:0 0 6px;font-size:12px;color:var(--text-secondary)">
        Require Forward Secrecy (PFS): <strong>${ciphers.requireForwardSecrecy ? "Yes" : "No"}</strong> ·
        Approved allowlist entries: <strong>${(ciphers.allowed || []).length}</strong> ·
        Forbidden patterns: <strong>${(ciphers.forbiddenPatterns || []).length}</strong>
      </p>
      ${tagList(Object.keys(ciphers.forbiddenCategories || {}))}
      <h4 style="margin:12px 0 6px">Certificate Requirements</h4>
      <div class="pill-group">
        ${certs.minRsaBits ? `<span class="cve-tag">RSA min ${certs.minRsaBits}b</span>` : ""}
        ${certs.recommendedRsaBits ? `<span class="cve-tag">RSA rec ${certs.recommendedRsaBits}b</span>` : ""}
        ${certs.minEcBits ? `<span class="cve-tag">EC min ${certs.minEcBits}b</span>` : ""}
        ${(certs.forbiddenSignatureAlgorithms || []).map((s) => `<span class="cve-tag">No ${esc(s)}</span>`).join("")}
      </div>
      ${curves.allowed && curves.allowed.length ? `<h4 style="margin:12px 0 6px">Allowed Curves</h4>${tagList(curves.allowed)}` : ""}
    `
    );
  }

  const VIEW_TITLES = {
    issues: "Issues",
    targets: "Target & Socket Inventory",
    certs: "Certificate & PKI Inventory",
    matrix: "Protocol & Vulnerability Matrix",
  };

  function showAboutModal() {
    const meta = state.data.meta || {};
    const isDark = (document.documentElement.getAttribute("data-theme") || "light") === "dark";
    const isDense = document.body.classList.contains("report-density-dense");
    openModal(
      "TLSView — Settings & About",
      `
      <div class="report-settings-list" style="margin-bottom:1rem">
        <div class="report-setting-item">
          <div class="report-setting-copy">
            <span class="report-setting-name">Dark Mode</span>
            <span class="report-setting-desc">Switch tables, surfaces, and badges to the GitHub-dark palette.</span>
          </div>
          <button type="button" class="btn btn-sm btn-light" data-about-action="toggle-theme">${
            isDark ? "Switch to Light" : "Switch to Dark"
          }</button>
        </div>
        <div class="report-setting-item">
          <div class="report-setting-copy">
            <span class="report-setting-name">Table Density</span>
            <span class="report-setting-desc">Choose comfortable spacing or compact high-density rows.</span>
          </div>
          <div class="btn-group">
            <button type="button" class="btn btn-sm btn-light${!isDense ? " active" : ""}" data-about-density="comfortable">Comfortable</button>
            <button type="button" class="btn btn-sm btn-light${isDense ? " active" : ""}" data-about-density="dense">Dense</button>
          </div>
        </div>
        <div class="report-setting-item">
          <div class="report-setting-copy">
            <span class="report-setting-name">Noise Filter Rules</span>
            <span class="report-setting-desc">Active preset: <strong>${esc(state.noisePreset)}</strong>. Customize muted internal/external rules.</span>
          </div>
          <button type="button" class="btn btn-sm btn-light" data-about-action="open-noise">Customize…</button>
        </div>
      </div>
      <div style="border-top:1px solid var(--report-border);padding-top:0.85rem">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:0.5rem;margin-bottom:0.4rem">
          <strong>TLSView v${esc(meta.toolVersion || "0.1.0")}</strong>
          <span class="report-license-badge">MIT</span>
        </div>
        <p style="margin:0 0 0.45rem;color:var(--text-secondary)">
          Offline-first single-file HTML analysis &amp; reporting dashboard for <code>testssl.sh</code> scans — part of the NmapView pentest reporting ecosystem. All analysis stays local.
        </p>
        <p style="margin:0;color:var(--report-muted);font-size:0.78rem">
          Tip: Press <kbd>/</kbd> to focus global search · Press <kbd>Esc</kbd> to close drawers or dialogs.
        </p>
      </div>
    `
    );
  }

  function showNoiseRulesModal() {
    const groups = ["Trust & PKI", "Web & DNS"];
    const sectionsHtml = groups
      .map((grp) => {
        const items = NOISE_RULE_DEFS.filter((r) => r.group === grp)
          .map(
            (r) => `
              <label class="rule-check-item">
                <input type="checkbox" class="row-chk" data-noise-rule="${esc(r.key)}"${
                  state.activeNoiseRules.has(r.key) ? " checked" : ""
                }>
                <span class="mono">${esc(r.label)}</span>
              </label>
            `
          )
          .join("");
        return `<h4 style="margin:12px 0 6px">${esc(grp)}</h4><div class="rule-check-grid">${items}</div>`;
      })
      .join("");

    openModal(
      "Noise Filter Presets & Custom Rules",
      `
      <p style="margin-top:0;color:var(--text-secondary)">
        Checked rules are muted from KPIs, findings, target severity rollups, and exports without deleting them from the dataset.
      </p>
      <div class="pill-group" style="margin-bottom:10px">
        <button type="button" class="btn btn-xs${state.noisePreset === "internal" ? " btn-primary" : ""}" data-modal-preset="internal">Internal Preset</button>
        <button type="button" class="btn btn-xs${state.noisePreset === "external" ? " btn-primary" : ""}" data-modal-preset="external">External Preset</button>
        <button type="button" class="btn btn-xs${state.noisePreset === "off" ? " btn-primary" : ""}" data-modal-preset="off">Uncheck All (Off)</button>
      </div>
      ${sectionsHtml}
      <p style="margin:8px 0 0;color:var(--text-muted);font-size:12px">
        Active preset: <strong>${esc(state.noisePreset)}</strong>. External preset keeps CA trust, HSTS, OCSP stapling, and revocation visible.
      </p>
    `
    );
  }

  function render() {
    const ctx = computeFilteredContext();

    // Update Noise Filter preset buttons & muted badge
    document.querySelectorAll("[data-noise-preset]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.noisePreset === state.noisePreset);
    });
    const presetSuffix = state.noisePreset === "custom" ? " (custom)" : "";
    document.getElementById("noise-muted-badge").textContent = `${ctx.totalMuted} muted${presetSuffix}`;

    // Update tab badges
    const issTabEl = document.getElementById("tab-count-issues");
    if (issTabEl) {
      issTabEl.textContent = String(ctx.visibleReportIssues.filter((i) => i.affectedCount > 0).length);
    }
    const tgtTabEl = document.getElementById("tab-count-targets");
    if (tgtTabEl) tgtTabEl.textContent = String(ctx.targetViews.length);
    const certTabEl = document.getElementById("tab-count-certs");
    if (certTabEl) certTabEl.textContent = String(ctx.certEntries.length);

    document.querySelectorAll(".tab-btn").forEach((btn) => {
      const isAct = btn.dataset.view === state.view;
      btn.classList.toggle("active", isAct);
      btn.setAttribute("aria-selected", isAct ? "true" : "false");
    });

    const secTitleEl = document.getElementById("active-section-title");
    if (secTitleEl) {
      secTitleEl.textContent =
        state.view === "issues" && state.issueSubView === "raw"
          ? "Raw testssl.sh Findings"
          : VIEW_TITLES[state.view] || "Report";
    }

    renderKpis(ctx);

    const viewEl = document.getElementById("view-container");
    if (state.view === "issues") viewEl.innerHTML = renderIssuesView(ctx);
    else if (state.view === "targets") viewEl.innerHTML = renderTargetsView(ctx);
    else if (state.view === "certs") viewEl.innerHTML = renderCertsView(ctx);
    else if (state.view === "matrix") viewEl.innerHTML = renderMatrixView(ctx);

    renderDrawer();
    window.__tlsviewLastCtx = ctx;
  }

  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    const sun = document.getElementById("icon-sun");
    const moon = document.getElementById("icon-moon");
    if (theme === "dark") {
      sun.classList.remove("hidden");
      moon.classList.add("hidden");
    } else {
      sun.classList.add("hidden");
      moon.classList.remove("hidden");
    }
    try {
      localStorage.setItem("tlsview-theme", theme);
    } catch (_) {}
  }

  function applyDensity(mode) {
    const dense = mode === "dense";
    document.body.classList.toggle("report-density-dense", dense);
    document.body.classList.toggle("report-density-comfortable", !dense);
    document.querySelectorAll("[data-density]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.density === (dense ? "dense" : "comfortable"));
    });
    try {
      localStorage.setItem("tlsview-density", dense ? "dense" : "comfortable");
    } catch (_) {}
  }

  function setNoisePreset(preset) {
    state.noisePreset = preset;
    state.activeNoiseRules = rulesForPreset(preset);
    render();
  }

  function bindEvents() {
    let initialTheme = "light";
    try {
      const saved = localStorage.getItem("tlsview-theme");
      if (saved === "dark" || saved === "light") initialTheme = saved;
    } catch (_) {}
    applyTheme(initialTheme);

    document.getElementById("btn-theme").addEventListener("click", () => {
      const curr = document.documentElement.getAttribute("data-theme") || "light";
      applyTheme(curr === "light" ? "dark" : "light");
    });

    // Density toggle (Comfortable / Dense) matching NmapView
    let initialDensity = "comfortable";
    try {
      const savedDensity = localStorage.getItem("tlsview-density");
      if (savedDensity === "dense" || savedDensity === "comfortable") initialDensity = savedDensity;
    } catch (_) {}
    applyDensity(initialDensity);
    document.querySelectorAll("[data-density]").forEach((btn) => {
      btn.addEventListener("click", () => applyDensity(btn.dataset.density));
    });

    // Floating Back-to-Top button
    const btt = document.getElementById("btn-back-to-top");
    if (btt && typeof window.addEventListener === "function") {
      window.addEventListener(
        "scroll",
        () => {
          btt.classList.toggle("is-visible", (window.scrollY || 0) > 260);
        },
        { passive: true }
      );
      btt.addEventListener("click", () => {
        if (typeof window.scrollTo === "function") {
          window.scrollTo({ top: 0, behavior: "smooth" });
        }
      });
    }

    const searchInput = document.getElementById("global-search");
    const clearBtn = document.getElementById("btn-clear-search");
    searchInput.addEventListener("input", () => {
      state.search = searchInput.value;
      clearBtn.classList.toggle("hidden", !state.search);
      render();
    });
    clearBtn.addEventListener("click", () => {
      state.search = "";
      searchInput.value = "";
      clearBtn.classList.add("hidden");
      searchInput.focus();
      render();
    });

    document.addEventListener("keydown", (e) => {
      if (e.key === "/" && document.activeElement !== searchInput && !e.ctrlKey && !e.metaKey) {
        e.preventDefault();
        searchInput.focus();
      } else if (e.key === "Escape") {
        closeModal();
        if (state.drawerTargetKey) {
          state.drawerTargetKey = null;
          renderDrawer();
        }
        document.getElementById("export-menu").classList.add("hidden");
      }
    });

    // Noise preset segmented control
    const noiseGroup = document.getElementById("noise-preset-group");
    if (noiseGroup) {
      noiseGroup.addEventListener("click", (e) => {
        const btn = e.target.closest("[data-noise-preset]");
        if (btn) setNoisePreset(btn.dataset.noisePreset);
      });
    }

    // Modal interactive events (custom noise rules & presets inside modal)
    const modalBody = document.getElementById("modal-body");
    modalBody.addEventListener("change", (e) => {
      const chk = e.target.closest("[data-noise-rule]");
      if (!chk) return;
      const key = chk.dataset.noiseRule;
      if (chk.checked) state.activeNoiseRules.add(key);
      else state.activeNoiseRules.delete(key);
      state.noisePreset = detectPresetName(state.activeNoiseRules);
      render();
    });
    modalBody.addEventListener("click", (e) => {
      const pbtn = e.target.closest("[data-modal-preset]");
      if (pbtn) {
        setNoisePreset(pbtn.dataset.modalPreset);
        showNoiseRulesModal();
        return;
      }
      const aboutAct = e.target.closest("[data-about-action]");
      if (aboutAct) {
        if (aboutAct.dataset.aboutAction === "toggle-theme") {
          const curr = document.documentElement.getAttribute("data-theme") || "light";
          applyTheme(curr === "light" ? "dark" : "light");
          showAboutModal();
        } else if (aboutAct.dataset.aboutAction === "open-noise") {
          showNoiseRulesModal();
        }
        return;
      }
      const aboutDen = e.target.closest("[data-about-density]");
      if (aboutDen) {
        applyDensity(aboutDen.dataset.aboutDensity);
        showAboutModal();
      }
    });

    const aboutBtn = document.getElementById("btn-about");
    if (aboutBtn) aboutBtn.addEventListener("click", showAboutModal);
    const policyBtn = document.getElementById("btn-policy");
    if (policyBtn) policyBtn.addEventListener("click", showPolicyModal);
    document.getElementById("btn-ingestion").addEventListener("click", showIngestionModal);
    document.getElementById("btn-noise-info").addEventListener("click", showNoiseRulesModal);
    document.getElementById("btn-modal-close").addEventListener("click", closeModal);
    document.getElementById("modal-backdrop").addEventListener("click", closeModal);

    // Export menu
    const exportBtn = document.getElementById("btn-export-menu");
    const exportMenu = document.getElementById("export-menu");
    exportBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      const willOpen = exportMenu.classList.contains("hidden");
      exportMenu.classList.toggle("hidden", !willOpen);
      exportBtn.setAttribute("aria-expanded", willOpen ? "true" : "false");
    });
    document.addEventListener("click", (e) => {
      if (!exportMenu.contains(e.target) && e.target !== exportBtn) {
        exportMenu.classList.add("hidden");
        exportBtn.setAttribute("aria-expanded", "false");
      }
    });
    exportMenu.addEventListener("click", (e) => {
      const btn = e.target.closest("[data-export]");
      if (!btn) return;
      const ctx = window.__tlsviewLastCtx || computeFilteredContext();
      const type = btn.dataset.export;
      exportMenu.classList.add("hidden");
      if (type === "md") exportMarkdownReport(ctx);
      else if (type === "csv-findings") exportCsvFindings(ctx);
      else if (type === "csv-targets") exportCsvTargets(ctx);
      else if (type === "json") exportJson(ctx);
      else if (type === "print") window.print();
    });

    // View tabs
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.view = btn.dataset.view;
        render();
      });
    });

    // Interactive KPI strip clicks
    document.getElementById("kpi-strip").addEventListener("click", (e) => {
      const kpiCard = e.target.closest("[data-kpi-filter]");
      if (kpiCard) {
        const fk = kpiCard.dataset.kpiFilter;
        if (fk === "clear") state.kpiFilter = null;
        else state.kpiFilter = state.kpiFilter === fk ? null : fk;
        render();
      }
    });

    // View container delegated events
    const viewEl = document.getElementById("view-container");
    viewEl.addEventListener("click", (e) => {
      const ctx = window.__tlsviewLastCtx || computeFilteredContext();

      // Report Issues view controls
      const subBtn = e.target.closest("[data-issue-subview]");
      if (subBtn) {
        state.issueSubView = subBtn.dataset.issueSubview;
        render();
        return;
      }
      const issCat = e.target.closest("[data-issue-cat]");
      if (issCat) {
        state.issueCategory = issCat.dataset.issueCat;
        render();
        return;
      }
      const selIssChk = e.target.closest("[data-select-issue]");
      if (selIssChk) {
        e.stopPropagation();
        const iid = selIssChk.dataset.selectIssue;
        if (selIssChk.checked) state.selectedIssues.add(iid);
        else state.selectedIssues.delete(iid);
        render();
        return;
      }
      if (e.target.closest("#chk-select-all-issues")) {
        e.stopPropagation();
        const chk = e.target.closest("#chk-select-all-issues");
        if (chk.checked) ctx.visibleReportIssues.forEach((i) => state.selectedIssues.add(i.id));
        else ctx.visibleReportIssues.forEach((i) => state.selectedIssues.delete(i.id));
        render();
        return;
      }
      if (e.target.closest("#btn-issue-umbrella-hosts")) {
        const selected = ctx.visibleReportIssues.filter((i) => state.selectedIssues.has(i.id));
        const uniq = new Set();
        selected.forEach((i) => i.targetKeys.forEach((k) => uniq.add(k)));
        copyToClipboard(Array.from(uniq).sort().join("\n"), `Copied ${uniq.size} unique host(s)`);
        return;
      }
      if (e.target.closest("#btn-issue-umbrella-md")) {
        const selected = ctx.visibleReportIssues.filter((i) => state.selectedIssues.has(i.id));
        copyToClipboard(
          buildUmbrellaIssuesMarkdown(selected),
          `Copied ${selected.length} report issue(s) as Markdown`
        );
        return;
      }
      if (e.target.closest("#btn-issue-umbrella-clear")) {
        state.selectedIssues.clear();
        render();
        return;
      }
      const copyIssHosts = e.target.closest("[data-copy-issue-hosts]");
      if (copyIssHosts) {
        e.stopPropagation();
        const iss = ctx.visibleReportIssues.find((i) => i.id === copyIssHosts.dataset.copyIssueHosts);
        if (iss) {
          const hosts = Array.from(iss.targetKeys);
          copyToClipboard(hosts.join("\n"), `Copied ${hosts.length} host(s)`);
        }
        return;
      }
      const copyIssMd = e.target.closest("[data-copy-issue-md]");
      if (copyIssMd) {
        e.stopPropagation();
        const iss = ctx.visibleReportIssues.find((i) => i.id === copyIssMd.dataset.copyIssueMd);
        if (iss) {
          copyToClipboard(buildReportIssueMarkdown(iss), `Copied "${iss.title}" (MD)`);
        }
        return;
      }
      const issToggle = e.target.closest("[data-issue-toggle]");
      if (issToggle) {
        const iid = issToggle.dataset.issueToggle;
        if (state.expandedIssues.has(iid)) state.expandedIssues.delete(iid);
        else state.expandedIssues.add(iid);
        render();
        return;
      }

      // Checkbox clicks (stop row expansion)
      const selChk = e.target.closest("[data-select-finding]");
      if (selChk) {
        e.stopPropagation();
        const gkey = selChk.dataset.selectFinding;
        if (selChk.checked) state.selectedFindings.add(gkey);
        else state.selectedFindings.delete(gkey);
        render();
        return;
      }
      if (e.target.closest("#chk-select-all-findings")) {
        e.stopPropagation();
        const chk = e.target.closest("#chk-select-all-findings");
        const groups = getSortedFindingGroups(ctx);
        if (chk.checked) groups.forEach((g) => state.selectedFindings.add(g.groupKey));
        else groups.forEach((g) => state.selectedFindings.delete(g.groupKey));
        render();
        return;
      }

      // Umbrella bulk copy actions
      if (e.target.closest("#btn-umbrella-hosts")) {
        const selected = ctx.visibleFindingGroups.filter((g) => state.selectedFindings.has(g.groupKey));
        const uniq = new Set();
        selected.forEach((g) => g.targetKeys.forEach((k) => uniq.add(k)));
        copyToClipboard(Array.from(uniq).sort().join("\n"), `Copied ${uniq.size} unique host(s)`);
        return;
      }
      if (e.target.closest("#btn-umbrella-md")) {
        const selected = ctx.visibleFindingGroups.filter((g) => state.selectedFindings.has(g.groupKey));
        copyToClipboard(
          buildUmbrellaMarkdown(selected),
          `Copied combined Markdown (${selected.length} findings)`
        );
        return;
      }
      if (e.target.closest("#btn-umbrella-clear")) {
        state.selectedFindings.clear();
        render();
        return;
      }

      // Expand All / Collapse All
      const expAllBtn = e.target.closest("[data-expand-all]");
      if (expAllBtn) {
        const targetView = expAllBtn.dataset.expandAll;
        if (targetView === "issues") {
          const list = ctx.visibleReportIssues;
          const allOpen = list.length > 0 && list.every((i) => state.expandedIssues.has(i.id));
          if (allOpen) list.forEach((i) => state.expandedIssues.delete(i.id));
          else list.forEach((i) => state.expandedIssues.add(i.id));
        } else if (targetView === "findings") {
          const groups = getSortedFindingGroups(ctx);
          const allOpen = groups.length > 0 && groups.every((g) => state.expandedFindings.has(g.groupKey));
          if (allOpen) groups.forEach((g) => state.expandedFindings.delete(g.groupKey));
          else groups.forEach((g) => state.expandedFindings.add(g.groupKey));
        } else if (targetView === "certs") {
          const certs = getFilteredSortedCerts(ctx);
          const allOpen = certs.length > 0 && certs.every((c) => state.expandedCerts.has(c.key));
          if (allOpen) certs.forEach((c) => state.expandedCerts.delete(c.key));
          else certs.forEach((c) => state.expandedCerts.add(c.key));
        }
        render();
        return;
      }

      // Copy visible Table / Matrix as MD or TSV
      const copyTableBtn = e.target.closest("[data-copy-table]");
      if (copyTableBtn) {
        const [vName, fmt] = copyTableBtn.dataset.copyTable.split(":");
        const text = buildViewTableExport(ctx, vName, fmt);
        copyToClipboard(text, `Copied ${vName} as ${fmt.toUpperCase()}`);
        return;
      }

      // Copy single finding hosts
      const copyHostsBtn = e.target.closest("[data-copy-hosts]");
      if (copyHostsBtn) {
        e.stopPropagation();
        const gkey = copyHostsBtn.dataset.copyHosts;
        const grp = ctx.visibleFindingGroups.find((g) => g.groupKey === gkey);
        if (grp) {
          const uniqueHosts = Array.from(grp.targetKeys);
          copyToClipboard(uniqueHosts.join("\n"), `Copied ${uniqueHosts.length} host(s)`);
        }
        return;
      }

      // Copy single finding Markdown
      const copyMdBtn = e.target.closest("[data-copy-md]");
      if (copyMdBtn) {
        e.stopPropagation();
        const gkey = copyMdBtn.dataset.copyMd;
        const grp = ctx.visibleFindingGroups.find((g) => g.groupKey === gkey);
        if (grp) {
          copyToClipboard(buildFindingMarkdown(grp), `Copied Markdown for ${grp.baseId}`);
        }
        return;
      }

      // Open target drawer
      const openTarget = e.target.closest("[data-open-target]");
      if (openTarget) {
        e.stopPropagation();
        state.drawerTargetKey = openTarget.dataset.openTarget;
        renderDrawer();
        return;
      }

      // Severity pills
      const sevPill = e.target.closest("[data-sev-pill]");
      if (sevPill) {
        const s = sevPill.dataset.sevPill;
        if (state.selectedSeverities.has(s)) state.selectedSeverities.delete(s);
        else state.selectedSeverities.add(s);
        render();
        return;
      }
      if (e.target.closest("#btn-sev-actionable")) {
        state.selectedSeverities = new Set(["CRITICAL", "HIGH", "MEDIUM", "LOW", "WARN"]);
        render();
        return;
      }
      if (e.target.closest("#btn-sev-all")) {
        state.selectedSeverities = new Set(SEVERITIES);
        render();
        return;
      }

      // Sorting
      const fsort = e.target.closest("[data-fsort]");
      if (fsort) {
        const c = fsort.dataset.fsort;
        if (state.findingSort.col === c) {
          state.findingSort.dir = state.findingSort.dir === "desc" ? "asc" : "desc";
        } else {
          state.findingSort = { col: c, dir: c === "id" || c === "section" ? "asc" : "desc" };
        }
        render();
        return;
      }

      const tsort = e.target.closest("[data-tsort]");
      if (tsort) {
        const c = tsort.dataset.tsort;
        if (state.targetSort.col === c) {
          state.targetSort.dir = state.targetSort.dir === "desc" ? "asc" : "desc";
        } else {
          state.targetSort = { col: c, dir: c === "worstSeverity" || c === "findings" ? "desc" : "asc" };
        }
        render();
        return;
      }

      // Expand finding row
      const fToggle = e.target.closest("[data-finding-toggle]");
      if (fToggle) {
        const bid = fToggle.dataset.findingToggle;
        if (state.expandedFindings.has(bid)) state.expandedFindings.delete(bid);
        else state.expandedFindings.add(bid);
        render();
        return;
      }

      // Cert subview toggle, filter pills & expand
      const certSubBtn = e.target.closest("[data-cert-subview]");
      if (certSubBtn) {
        state.certSubView = certSubBtn.dataset.certSubview;
        render();
        return;
      }
      const certFilter = e.target.closest("[data-cert-filter]");
      if (certFilter) {
        state.certFilter = certFilter.dataset.certFilter;
        render();
        return;
      }
      const cToggle = e.target.closest("[data-cert-toggle]");
      if (cToggle) {
        const ck = cToggle.dataset.certToggle;
        if (state.expandedCerts.has(ck)) state.expandedCerts.delete(ck);
        else state.expandedCerts.add(ck);
        render();
        return;
      }
    });

    viewEl.addEventListener("change", (e) => {
      if (e.target.id === "category-select") {
        state.categoryFilter = e.target.value;
        render();
      } else if (e.target.id === "chk-matrix-issues") {
        state.matrixIssuesOnly = e.target.checked;
        render();
      } else if (e.target.id === "chk-zero-hit-issues") {
        state.showZeroHitIssues = e.target.checked;
        render();
      } else if (e.target.id === "chk-hide-cipher-rows") {
        state.hidePerCipherFindings = e.target.checked;
        render();
      }
    });

    // Drawer events
    document.getElementById("btn-drawer-close").addEventListener("click", () => {
      state.drawerTargetKey = null;
      renderDrawer();
    });
    document.getElementById("drawer-backdrop").addEventListener("click", () => {
      state.drawerTargetKey = null;
      renderDrawer();
    });
    document.getElementById("drawer-body").addEventListener("change", (e) => {
      if (e.target.id === "chk-drawer-muted") {
        state.drawerShowMuted = e.target.checked;
        renderDrawer();
      } else if (e.target.id === "chk-drawer-infook") {
        state.drawerShowInfoOk = e.target.checked;
        renderDrawer();
      }
    });
    document.getElementById("btn-drawer-copy-md").addEventListener("click", () => {
      const target = (state.data.targets || []).find((t) => t.key === state.drawerTargetKey);
      if (!target) return;
      const active = target.findings.filter(
        (f) => !isNoisyFinding(f, target) && ACTIONABLE_SEVS.has(f.severity)
      );
      const lines = [
        `### Target: \`${target.key}\` (${target.ip || "—"})`,
        "",
        `- **Service:** ${target.service || "tls"}${target.starttls ? " (STARTTLS)" : ""}`,
        ...(target.policyStatus ? [`- **Policy:** ${target.policyStatus}`] : []),
        `- **Actionable Findings:** ${active.length}`,
        "",
      ];
      if (active.length) {
        lines.push("| Severity | ID | Evidence |", "| --- | --- | --- |");
        for (const f of active) {
          lines.push(`| ${f.severity} | \`${f.id}\` | ${mdEscape(f.finding)} |`);
        }
      }
      copyToClipboard(lines.join("\n"), `Copied Markdown for ${target.key}`);
    });
  }

  function initTLSView(payload) {
    state.data = payload;
    const preset = (payload.meta && payload.meta.defaultNoisePreset) || "internal";
    state.noisePreset = ["internal", "external", "off"].includes(preset) ? preset : "internal";
    state.activeNoiseRules = rulesForPreset(state.noisePreset);
    renderHeader();
    render();
  }

  window.TLSView = { init: initTLSView };

  document.addEventListener("DOMContentLoaded", () => {
    bindEvents();
    const dataEl = document.getElementById("tlsview-data");
    if (dataEl && dataEl.textContent.trim()) {
      try {
        initTLSView(JSON.parse(dataEl.textContent));
      } catch (err) {
        document.getElementById("view-container").innerHTML = `<div class="empty-state"><strong>Failed to parse embedded TLSView data</strong>${esc(
          err.message
        )}</div>`;
      }
    }
  });
})();
