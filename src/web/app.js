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

  // Internal Network Noise Filter rule definitions (matched on baseId)
  const NOISE_TRUST_PKI_IDS = new Set([
    "cert_chain_of_trust",
    "cert_trust",
    "cert_caIssuers",
    "OCSP_stapling",
    "cert_revocation",
  ]);
  const NOISE_WEB_DNS_IDS = new Set([
    "HSTS",
    "HSTS_time",
    "HSTS_subdomains",
    "HSTS_preload",
    "HPKP",
    "HPKP_multiple",
    "DNS_CAA",
    "DNS_CAArecord",
    "HTTP_status_code",
    "HTTP_clock_skew",
  ]);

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

  const GRADE_BUCKETS = [
    { key: "A", label: "A+/A", color: "#10b981", match: (g) => g && g.startsWith("A") },
    { key: "B", label: "B", color: "#3b82f6", match: (g) => g && g.startsWith("B") },
    { key: "C", label: "C", color: "#eab308", match: (g) => g && g.startsWith("C") },
    { key: "DE", label: "D/E", color: "#f97316", match: (g) => g && (g.startsWith("D") || g.startsWith("E")) },
    { key: "F", label: "F", color: "#ef4444", match: (g) => g && g.startsWith("F") },
    { key: "T", label: "T/M", color: "#8b5cf6", match: (g) => g && (g.startsWith("T") || g.startsWith("M")) },
    { key: "NA", label: "N/A", color: "#94a3b8", match: (g) => !g },
  ];

  const state = {
    data: null,
    view: "findings",
    search: "",
    noiseFilter: true,
    gradeFilter: null,
    selectedSeverities: new Set(["CRITICAL", "HIGH", "MEDIUM", "LOW", "WARN"]),
    categoryFilter: "ALL",
    findingSort: { col: "severity", dir: "desc" },
    targetSort: { col: "worstSeverity", dir: "desc" },
    certFilter: "ALL",
    certSort: { col: "flags", dir: "desc" },
    matrixIssuesOnly: false,
    expandedFindings: new Set(),
    expandedCerts: new Set(),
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

  function isNoisyFinding(finding, target) {
    const baseId = getBaseId(finding);
    if (NOISE_TRUST_PKI_IDS.has(baseId) || NOISE_WEB_DNS_IDS.has(baseId)) {
      return true;
    }
    if (baseId === "cert_notAfter") {
      // Only mute cert_notAfter when the certificate is valid (not expired / expiring)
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
    return false;
  }

  function targetMatchesQuery(target, q) {
    if (!q) return { targetHit: true, matchingFindings: null };
    const hay = [
      target.key,
      target.host,
      target.ip,
      String(target.port || ""),
      target.service,
      target.grade || "",
      target.sourceFile || "",
    ];
    for (const c of getTargetCerts(target)) {
      hay.push(c.cn || "", c.issuer || "", (c.sans || []).join(" "), c.fingerprint || "");
    }
    if (hay.join(" ").toLowerCase().includes(q)) {
      return { targetHit: true, matchingFindings: null };
    }
    const matched = target.findings.filter((f) => findingMatchesQuery(f, q));
    if (matched.length > 0) {
      return { targetHit: false, matchingFindings: new Set(matched) };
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
    ]
      .join(" ")
      .toLowerCase();
    return str.includes(q);
  }

  function getGradeBucket(grade) {
    for (const b of GRADE_BUCKETS) {
      if (b.match(grade)) return b.key;
    }
    return "NA";
  }

  function getGradeClass(grade) {
    if (!grade) return "grade-NA";
    const c = grade.charAt(0).toUpperCase();
    if ("ABCDEFTM".includes(c)) return "grade-" + c;
    return "grade-NA";
  }

  function computeFilteredContext() {
    const allTargets = state.data.targets || [];
    const q = state.search.trim().toLowerCase();

    let totalMuted = 0;
    const targetViews = [];

    for (const target of allTargets) {
      if (state.gradeFilter && getGradeBucket(target.grade) !== state.gradeFilter) {
        continue;
      }

      const matchRes = targetMatchesQuery(target, q);
      if (!matchRes) continue;

      const activeFindings = [];
      const searchScopedFindings = [];
      let mutedOnTarget = 0;

      for (const f of target.findings) {
        const noisy = isNoisyFinding(f, target);
        if (state.noiseFilter && noisy) {
          mutedOnTarget += 1;
          continue;
        }
        activeFindings.push(f);
        if (matchRes.targetHit || (matchRes.matchingFindings && matchRes.matchingFindings.has(f))) {
          searchScopedFindings.push(f);
        }
      }

      totalMuted += mutedOnTarget;

      // Recalculate worstSeverity & actionable counts dynamically with noise filter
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
        if (ACTIONABLE_SEVS.has(f.severity)) {
          actionableCount += 1;
        }
        if (f.severity === "CRITICAL" || f.severity === "HIGH") {
          critHighCount += 1;
        }
      }

      const protos = target.protocols || {};
      const hasLegacyProto = Boolean(protos.SSLv2 || protos.SSLv3 || protos.TLS1 || protos.TLS1_1);

      targetViews.push({
        target,
        activeFindings,
        searchScopedFindings,
        mutedOnTarget,
        worstSeverity: worstSev,
        actionableCount,
        critHighCount,
        hasLegacyProto,
      });
    }

    // Build finding groups from searchScopedFindings.
    // Separate actionable occurrences (CRITICAL..WARN) from INFO and OK so
    // "not vulnerable (OK)" results never inflate affected target counts.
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
        if (f.policyNote) grp.policyNotes.add(f.policyNote);
        const r = SEV_RANK[f.severity] ?? 0;
        if (r > grp.severityRank) {
          grp.severityRank = r;
          grp.severity = f.severity;
        }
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
        grp.occurrences.push({
          target: tv.target,
          finding: f,
        });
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
      if (!state.selectedSeverities.has(g.severity)) return false;
      if (state.categoryFilter !== "ALL" && g.section !== state.categoryFilter) return false;
      return true;
    });

    // Build deduplicated certificates across matched targets
    const certMap = new Map();
    for (const tv of targetViews) {
      const certs = getTargetCerts(tv.target);
      for (const c of certs) {
        const dedupKey = c.fingerprint
          ? c.fingerprint.toLowerCase()
          : `${(c.cn || "").toLowerCase()}|${(c.issuer || "").toLowerCase()}|${c.notAfter || ""}`;
        let entry = certMap.get(dedupKey);
        if (!entry) {
          entry = {
            key: dedupKey,
            cert: c,
            targets: [],
            targetKeys: new Set(),
          };
          certMap.set(dedupKey, entry);
        }
        if (!entry.targetKeys.has(tv.target.key)) {
          entry.targetKeys.add(tv.target.key);
          entry.targets.push(tv.target);
        }
      }
    }
    const certEntries = Array.from(certMap.values());

    return {
      allTargetsCount: allTargets.length,
      targetViews,
      totalMuted,
      allFindingGroups,
      visibleFindingGroups,
      certEntries,
    };
  }

  function showToast(msg) {
    const container = document.getElementById("toast-container");
    const el = document.createElement("div");
    el.className = "toast";
    el.textContent = msg;
    container.appendChild(el);
    setTimeout(() => {
      el.remove();
    }, 2600);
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
    if (/[",\r\n]/.test(s)) {
      return '"' + s.replace(/"/g, '""') + '"';
    }
    return s;
  }

  function buildFindingMarkdown(group) {
    const lines = [];
    lines.push(`### [${group.severity}] ${group.name} (\`${group.baseId}\`)`);
    lines.push("");
    const meta = [];
    meta.push(`- **Severity:** ${group.severity}`);
    meta.push(`- **Category:** ${group.section}`);
    if (group.cves.length) meta.push(`- **CVE:** ${group.cves.join(", ")}`);
    if (group.cwes.length) meta.push(`- **CWE:** ${group.cwes.join(", ")}`);
    meta.push(`- **Affected Targets:** ${group.affectedCount}`);
    lines.push(...meta);
    lines.push("");
    lines.push("**Affected Endpoints & Evidence:**");
    lines.push("");
    lines.push("| Target | IP | Severity | Evidence |");
    lines.push("| --- | --- | --- | --- |");
    for (const occ of group.occurrences) {
      const certNote = occ.finding.certIndex ? ` (cert#${occ.finding.certIndex})` : "";
      const ev = String(occ.finding.finding || "").replace(/\|/g, "\\|").replace(/\n/g, " ");
      lines.push(
        `| \`${occ.target.key}\`${certNote} | ${occ.target.ip || "—"} | ${occ.finding.severity} | ${ev} |`
      );
    }
    lines.push("");
    return lines.join("\n");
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
    lines.push(`- **Internal Network Noise Filter:** ${state.noiseFilter ? `ON (${ctx.totalMuted} muted)` : "OFF"}`);
    if (state.search.trim()) lines.push(`- **Active Search Filter:** \`${state.search.trim()}\``);
    lines.push("");

    // Summary counts by severity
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

    // Group visible findings by severity
    const sorted = [...ctx.visibleFindingGroups].sort(
      (a, b) => b.severityRank - a.severityRank || b.affectedCount - a.affectedCount
    );

    lines.push("## Detailed Findings");
    lines.push("");
    if (sorted.length === 0) {
      lines.push("_No findings match the current filters._");
    } else {
      for (const g of sorted) {
        lines.push(buildFindingMarkdown(g));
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
      "grade",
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
            t.key,
            t.host,
            t.ip,
            t.port,
            t.service,
            t.grade || "",
            f.id,
            getBaseId(f),
            f.section,
            f.severity,
            f.cve || "",
            f.cwe || "",
            f.finding,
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
      "host_port",
      "host",
      "ip",
      "port",
      "service",
      "grade",
      "ca_trust_cap",
      ...(hasPolicy ? ["policy_status", "policy_violations"] : []),
      "worst_severity",
      "protocols",
      "cert_cn",
      "cert_not_after",
      "cert_days_remaining",
      "active_findings",
    ];
    const rows = [header.join(",")];
    for (const tv of ctx.targetViews) {
      const t = tv.target;
      const p = t.protocols || {};
      const offered = Object.entries(p)
        .filter(([, v]) => v === true)
        .map(([k]) => k)
        .join(" ");
      const cert = getTargetCerts(t)[0] || {};
      rows.push(
        [
          t.key,
          t.host,
          t.ip,
          t.port,
          t.service,
          t.grade || "",
          t.gradeCappedByInternalTrust ? "yes" : "no",
          ...(hasPolicy ? [t.policyStatus || "", t.policyViolations ?? 0] : []),
          tv.worstSeverity,
          offered,
          cert.cn || "",
          cert.notAfter || "",
          cert.daysRemaining != null ? cert.daysRemaining : "",
          tv.actionableCount,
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
          noiseFilter: state.noiseFilter,
          search: state.search,
          gradeFilter: state.gradeFilter,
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
    downloadFile(
      "tlsview-filtered.json",
      JSON.stringify(out, null, 2),
      "application/json;charset=utf-8"
    );
    showToast("Exported normalized JSON");
  }

  function renderHeader() {
    const meta = state.data.meta || {};
    const stats = meta.stats || {};
    const titleEl = document.getElementById("report-title");
    const subEl = document.getElementById("report-subtitle");
    titleEl.textContent = meta.title || "TLSView Report";
    document.title = meta.title || "TLSView Report";

    const genDate = meta.generatedAt ? meta.generatedAt.replace("T", " ").replace("Z", " UTC") : "";
    const polText = meta.policy
      ? ` · Policy: ${meta.policy.name}${meta.policy.version ? ` ${meta.policy.version}` : ""}`
      : "";
    subEl.textContent = `${stats.targetsAccepted ?? 0} targets · ${stats.filesScanned ?? 0} files scanned${
      stats.duplicatesSkipped ? ` · ${stats.duplicatesSkipped} deduped` : ""
    }${polText}${genDate ? ` · ${genDate}` : ""}`;

    const policyBtn = document.getElementById("btn-policy");
    if (meta.policy && policyBtn) {
      document.getElementById("policy-btn-label").textContent = `Policy: ${meta.policy.name}`;
      policyBtn.classList.remove("hidden");
    } else if (policyBtn) {
      policyBtn.classList.add("hidden");
    }

    const badge = document.getElementById("rejected-badge");
    const rejCount = stats.rejectedCount || 0;
    if (rejCount > 0) {
      badge.textContent = String(rejCount);
      badge.classList.remove("hidden");
    } else {
      badge.classList.add("hidden");
    }

    document.getElementById("footer-meta").textContent = `TLSView v${meta.toolVersion || "0.1.0"} · ${
      genDate || ""
    }`;
  }

  function renderKpis(ctx) {
    const total = ctx.targetViews.length;
    const uniqueIps = new Set(ctx.targetViews.map((tv) => tv.target.ip).filter(Boolean)).size;
    const hasPolicy = Boolean(state.data.meta && state.data.meta.policy);
    let policyPass = 0;
    let policyFail = 0;
    if (hasPolicy) {
      for (const tv of ctx.targetViews) {
        if (tv.target.policyStatus === "PASS") policyPass += 1;
        else if (tv.target.policyStatus === "FAIL") policyFail += 1;
      }
    }

    let critCount = 0;
    let highCount = 0;
    let legacyTargets = 0;
    let certExpired = 0;
    let certExpiring = 0;
    let certWeak = 0;
    let caCapCount = 0;

    const gradeCounts = {};
    for (const b of GRADE_BUCKETS) gradeCounts[b.key] = 0;

    for (const tv of ctx.targetViews) {
      for (const f of tv.activeFindings) {
        if (f.severity === "CRITICAL") critCount += 1;
        else if (f.severity === "HIGH") highCount += 1;
      }
      if (tv.hasLegacyProto) legacyTargets += 1;
      if (tv.target.gradeCappedByInternalTrust) caCapCount += 1;
      gradeCounts[getGradeBucket(tv.target.grade)] += 1;
    }

    for (const ce of ctx.certEntries) {
      if (ce.cert.expired) certExpired += 1;
      else if (ce.cert.expiringSoon) certExpiring += 1;
      if (ce.cert.weakKey || ce.cert.weakSig) certWeak += 1;
    }

    const legacyPct = total > 0 ? Math.round((legacyTargets / total) * 100) : 0;
    const critHighTotal = critCount + highCount;
    const certIssueTotal = certExpired + certExpiring;

    // Build inline SVG Grade Distribution Bar
    const svgWidth = 360;
    let cursorX = 0;
    const rects = [];
    if (total > 0) {
      for (const b of GRADE_BUCKETS) {
        const count = gradeCounts[b.key];
        if (!count) continue;
        const w = (count / total) * svgWidth;
        rects.push(
          `<rect x="${cursorX.toFixed(2)}" y="0" width="${Math.max(w, 2).toFixed(2)}" height="16" fill="${
            b.color
          }"><title>${esc(b.label)}: ${count} (${Math.round((count / total) * 100)}%)</title></rect>`
        );
        cursorX += w;
      }
    } else {
      rects.push(`<rect x="0" y="0" width="${svgWidth}" height="16" fill="#cbd5e1"></rect>`);
    }

    const legendHtml = GRADE_BUCKETS.filter((b) => gradeCounts[b.key] > 0 || state.gradeFilter === b.key)
      .map((b) => {
        const active = state.gradeFilter === b.key ? " active" : "";
        return `<span class="grade-legend-item${active}" data-grade-bucket="${esc(b.key)}" title="Click to filter by grade ${esc(b.label)}">
          <span class="swatch" style="background:${b.color}"></span>
          <strong>${esc(b.label)}</strong> ${gradeCounts[b.key]}
        </span>`;
      })
      .join("");

    const kpiHtml = `
      <div class="kpi-card">
        <div class="kpi-label"><span>Targets in Scope</span></div>
        <div class="kpi-value">${total}${
          total !== ctx.allTargetsCount
            ? `<span style="font-size:14px;color:var(--text-muted);font-weight:500"> / ${ctx.allTargetsCount}</span>`
            : ""
        }</div>
        <div class="kpi-sub">
          <span>${uniqueIps} unique IP${uniqueIps === 1 ? "" : "s"}</span>
          <span>·</span>
          ${
            hasPolicy
              ? `<span><strong>${policyPass}</strong> pass · <strong>${policyFail}</strong> fail</span>`
              : `<span>${ctx.certEntries.length} unique cert${ctx.certEntries.length === 1 ? "" : "s"}</span>`
          }
        </div>
      </div>

      <div class="kpi-card">
        <div class="kpi-label"><span>Critical / High Findings</span></div>
        <div class="kpi-value ${critCount > 0 ? "danger" : highCount > 0 ? "warn" : "ok"}">${critHighTotal}</div>
        <div class="kpi-sub">
          <span><strong>${critCount}</strong> Critical</span>
          <span>·</span>
          <span><strong>${highCount}</strong> High</span>
        </div>
      </div>

      <div class="kpi-card">
        <div class="kpi-label"><span>Legacy Protocol Exposure</span></div>
        <div class="kpi-value ${legacyTargets > 0 ? "warn" : "ok"}">${legacyTargets}</div>
        <div class="kpi-sub">
          <span>${legacyPct}% offering SSLv2/3 or TLS 1.0/1.1</span>
        </div>
      </div>

      <div class="kpi-card">
        <div class="kpi-label"><span>Expiring / Expired Certs</span></div>
        <div class="kpi-value ${certExpired > 0 ? "danger" : certExpiring > 0 ? "warn" : "ok"}">${certIssueTotal}</div>
        <div class="kpi-sub">
          <span><strong>${certExpired}</strong> expired</span>
          <span>·</span>
          <span><strong>${certExpiring}</strong> &lt;30d</span>
          ${certWeak > 0 ? `<span>· <strong>${certWeak}</strong> weak</span>` : ""}
        </div>
      </div>

      <div class="kpi-card kpi-card-wide">
        <div class="kpi-label">
          <span>Grade Distribution</span>
          ${
            state.gradeFilter
              ? `<button class="btn btn-xs btn-ghost" id="btn-clear-grade" type="button">Clear filter (${esc(
                  state.gradeFilter
                )})</button>`
              : caCapCount > 0 && state.noiseFilter
              ? `<span style="font-weight:500;text-transform:none;letter-spacing:0">${caCapCount} internal CA trust cap${
                  caCapCount === 1 ? "" : "s"
                }</span>`
              : ""
          }
        </div>
        <svg class="grade-bar-svg" viewBox="0 0 ${svgWidth} 16" preserveAspectRatio="none" role="img" aria-label="Grade distribution bar">
          ${rects.join("")}
        </svg>
        <div class="grade-legend">${legendHtml || '<span class="text-muted">No grades available</span>'}</div>
      </div>
    `;

    document.getElementById("kpi-strip").innerHTML = kpiHtml;
  }

  function renderFindingsView(ctx) {
    // Count finding groups per severity (ignoring severity filter, respecting category)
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

    // Sort visible groups
    const groups = [...ctx.visibleFindingGroups];
    const { col, dir } = state.findingSort;
    const mult = dir === "asc" ? 1 : -1;
    groups.sort((a, b) => {
      let cmp = 0;
      if (col === "severity") {
        cmp = a.severityRank - b.severityRank || a.affectedCount - b.affectedCount;
      } else if (col === "affected") {
        cmp = a.affectedCount - b.affectedCount || a.severityRank - b.severityRank;
      } else if (col === "id") {
        cmp = a.name.localeCompare(b.name);
      } else if (col === "section") {
        cmp = a.section.localeCompare(b.section) || a.severityRank - b.severityRank;
      }
      return cmp * mult;
    });

    const sortIcon = (c) =>
      col === c ? `<span class="sort-indicator">${dir === "asc" ? "▲" : "▼"}</span>` : "";

    const totalTargets = Math.max(ctx.targetViews.length, 1);

    let rowsHtml = "";
    if (groups.length === 0) {
      rowsHtml = `<tr><td colspan="6"><div class="empty-state"><strong>No findings match your current filters</strong>Try toggling severity pills, disabling the Internal Noise Filter, or clearing search.</div></td></tr>`;
    } else {
      for (const g of groups) {
        const isOpen = state.expandedFindings.has(g.groupKey);
        const pct = Math.round((g.affectedCount / totalTargets) * 100);
        const cveCweHtml = [
          ...g.cves.map((c) => `<span class="cve-tag">${esc(c)}</span>`),
          ...g.cwes.map((c) => `<span class="cve-tag">${esc(c)}</span>`),
        ].join("") || `<span style="color:var(--text-muted)">—</span>`;

        rowsHtml += `
          <tr class="clickable-row" data-finding-toggle="${esc(g.groupKey)}">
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
            <td>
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
              <td colspan="6" style="padding:0">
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
          ${sevPillsHtml}
          <button type="button" class="btn btn-xs btn-ghost" id="btn-sev-actionable">Actionable</button>
          <button type="button" class="btn btn-xs btn-ghost" id="btn-sev-all">All</button>
        </div>
        <div class="pill-group">
          <select id="category-select" class="select-input" aria-label="Filter by category">
            ${catOptions}
          </select>
        </div>
      </div>
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th class="sortable" data-fsort="severity" style="width:125px">Severity${sortIcon("severity")}</th>
              <th class="sortable" data-fsort="id">Finding ID / Name${sortIcon("id")}</th>
              <th class="sortable" data-fsort="section" style="width:130px">Category${sortIcon("section")}</th>
              <th style="width:185px">CVE / CWE</th>
              <th class="sortable" data-fsort="affected" style="width:185px">Affected Targets${sortIcon("affected")}</th>
              <th style="width:170px">Actions</th>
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
    // Show worst-expiring cert first
    const sorted = [...certs].sort((a, b) => {
      const da = a.daysRemaining == null ? 999999 : a.daysRemaining;
      const db = b.daysRemaining == null ? 999999 : b.daysRemaining;
      return da - db;
    });
    const c = sorted[0];
    let badge = "";
    if (c.expired) {
      badge = `<span class="badge badge-CRITICAL">Expired</span>`;
    } else if (c.expiringSoon) {
      badge = `<span class="badge badge-HIGH">${c.daysRemaining}d left</span>`;
    } else if (c.daysRemaining != null) {
      badge = `<span style="color:var(--text-muted);font-size:11.5px">${c.daysRemaining}d</span>`;
    }
    const extra =
      certs.length > 1
        ? ` <span class="tag-cat" title="${certs.length} certificates on this socket">+${
            certs.length - 1
          }</span>`
        : "";
    return `<span class="mono">${esc(c.notAfter || "—")}</span> ${badge}${extra}`;
  }

  function renderTargetsView(ctx) {
    const list = [...ctx.targetViews];
    const hasPolicy = Boolean(state.data.meta && state.data.meta.policy);
    const { col, dir } = state.targetSort;
    const mult = dir === "asc" ? 1 : -1;

    const gradeRank = (g) => {
      if (!g) return 99;
      const order = ["A+", "A", "A-", "B", "C", "D", "E", "F", "T", "M"];
      const i = order.indexOf(g);
      return i === -1 ? 50 : i;
    };

    list.sort((a, b) => {
      let cmp = 0;
      if (col === "key") cmp = a.target.key.localeCompare(b.target.key);
      else if (col === "ip") cmp = (a.target.ip || "").localeCompare(b.target.ip || "");
      else if (col === "service") cmp = (a.target.service || "").localeCompare(b.target.service || "");
      else if (col === "grade") cmp = gradeRank(a.target.grade) - gradeRank(b.target.grade);
      else if (col === "policy") cmp = (a.target.policyViolations || 0) - (b.target.policyViolations || 0);
      else if (col === "worstSeverity")
        cmp = (SEV_RANK[a.worstSeverity] ?? 0) - (SEV_RANK[b.worstSeverity] ?? 0);
      else if (col === "certExpiry") {
        const ca = getTargetCerts(a.target)[0];
        const cb = getTargetCerts(b.target)[0];
        const da = ca && ca.daysRemaining != null ? ca.daysRemaining : 999999;
        const db = cb && cb.daysRemaining != null ? cb.daysRemaining : 999999;
        cmp = da - db;
      } else if (col === "findings") cmp = a.actionableCount - b.actionableCount;
      return cmp * mult;
    });

    const sortIcon = (c) =>
      col === c ? `<span class="sort-indicator">${dir === "asc" ? "▲" : "▼"}</span>` : "";

    const colSpan = hasPolicy ? 9 : 8;
    let rowsHtml = "";
    if (list.length === 0) {
      rowsHtml = `<tr><td colspan="${colSpan}"><div class="empty-state"><strong>No targets match your current filters</strong></div></td></tr>`;
    } else {
      for (const tv of list) {
        const t = tv.target;
        const caCapBadge =
          t.gradeCappedByInternalTrust && state.noiseFilter
            ? `<span class="ca-cap-tag" title="${esc(
                (t.gradeCapReasons || ["Capped by internal CA trust"]).join(" | ")
              )}">CA cap</span>`
            : "";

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
            <td class="mono" style="color:var(--text-secondary)">${esc(t.ip || "—")}</td>
            <td><span class="tag-cat">${esc(t.service || "tls")}</span></td>
            <td>
              <span class="grade-pill ${getGradeClass(t.grade)}">${esc(t.grade || "N/A")}</span>${caCapBadge}
            </td>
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
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th class="sortable" data-tsort="key">Host:Port${sortIcon("key")}</th>
              <th class="sortable" data-tsort="ip">IP${sortIcon("ip")}</th>
              <th class="sortable" data-tsort="service">Service${sortIcon("service")}</th>
              <th class="sortable" data-tsort="grade">Grade${sortIcon("grade")}</th>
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
    if (c.weakKey) s += 50;
    if (c.weakSig) s += 50;
    if (c.expiringSoon) s += 30;
    if (c.selfSigned) s += 15;
    if (c.wildcard) s += 5;
    if (ce.targets.length > 1) s += 3;
    return s;
  }

  function renderCertsView(ctx) {
    const counts = {
      ALL: ctx.certEntries.length,
      EXPIRED: 0,
      EXPIRING: 0,
      SELF_SIGNED: 0,
      WEAK_KEY: 0,
      WEAK_SIG: 0,
      WILDCARD: 0,
      SHARED: 0,
    };

    for (const ce of ctx.certEntries) {
      if (ce.cert.expired) counts.EXPIRED += 1;
      if (ce.cert.expiringSoon) counts.EXPIRING += 1;
      if (ce.cert.selfSigned) counts.SELF_SIGNED += 1;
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

    const filtered = ctx.certEntries.filter((ce) => {
      const c = ce.cert;
      if (state.certFilter === "EXPIRED") return c.expired;
      if (state.certFilter === "EXPIRING") return c.expiringSoon;
      if (state.certFilter === "SELF_SIGNED") return c.selfSigned;
      if (state.certFilter === "WEAK_KEY") return c.weakKey;
      if (state.certFilter === "WEAK_SIG") return c.weakSig;
      if (state.certFilter === "WILDCARD") return c.wildcard;
      if (state.certFilter === "SHARED") return ce.targets.length > 1;
      return true;
    });

    filtered.sort((a, b) => certFlagScore(b) - certFlagScore(a) || b.targets.length - a.targets.length);

    let rowsHtml = "";
    if (filtered.length === 0) {
      rowsHtml = `<tr><td colspan="6"><div class="empty-state"><strong>No certificates match this filter</strong></div></td></tr>`;
    } else {
      for (const ce of filtered) {
        const c = ce.cert;
        const isOpen = state.expandedCerts.has(ce.key);
        const flags = [];
        if (c.expired) flags.push(`<span class="badge badge-CRITICAL">EXPIRED</span>`);
        if (c.expiringSoon) flags.push(`<span class="badge badge-HIGH">EXPIRING &lt;30d</span>`);
        if (c.weakKey) flags.push(`<span class="badge badge-HIGH">WEAK KEY</span>`);
        if (c.weakSig) flags.push(`<span class="badge badge-HIGH">WEAK SIG</span>`);
        if (c.selfSigned) flags.push(`<span class="badge badge-MEDIUM">SELF-SIGNED</span>`);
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
                )}</button>`
            )
            .join(" &nbsp;·&nbsp; ");
          rowsHtml += `
            <tr class="expanded-row">
              <td colspan="6" style="padding:0">
                <div class="expanded-box">
                  <div class="cert-card" style="margin:0">
                    <div class="cert-grid">
                      <div class="cert-k">SANs</div>
                      <div class="cert-v mono">${
                        (c.sans || []).length ? esc(c.sans.join(", ")) : "—"
                      }</div>
                      <div class="cert-k">Validity</div>
                      <div class="cert-v mono">${esc(c.notBefore || "—")} → ${esc(c.notAfter || "—")}</div>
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

    return `
      <div class="view-toolbar no-print">
        <div class="pill-group">${pillsHtml}</div>
      </div>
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

  function renderMatrixView(ctx) {
    // Include core vulns plus any extra vulns that have >= 1 actionable hit
    const extraCols = EXTRA_MATRIX_VULNS.filter((vc) =>
      ctx.targetViews.some((tv) =>
        tv.target.findings.some(
          (f) => getBaseId(f) === vc.id && ACTIONABLE_SEVS.has(f.severity)
        )
      )
    );
    const vulnCols = [...CORE_MATRIX_VULNS, ...extraCols];

    const protoCols = [
      { id: "SSLv2", label: "SSLv2", tier: "danger" },
      { id: "SSLv3", label: "SSLv3", tier: "danger" },
      { id: "TLS1", label: "TLS 1.0", tier: "legacy" },
      { id: "TLS1_1", label: "TLS 1.1", tier: "legacy" },
      { id: "TLS1_2", label: "TLS 1.2", tier: "modern" },
      { id: "TLS1_3", label: "TLS 1.3", tier: "modern" },
    ];

    const rows = ctx.targetViews.filter((tv) => {
      if (!state.matrixIssuesOnly) return true;
      if (tv.hasLegacyProto) return true;
      return vulnCols.some((vc) =>
        tv.target.findings.some(
          (f) => getBaseId(f) === vc.id && ACTIONABLE_SEVS.has(f.severity)
        )
      );
    });

    const headerCells = [
      `<th class="matrix-sticky">Target (Host:Port)</th>`,
      ...protoCols.map((p) => `<th>${esc(p.label)}</th>`),
      ...vulnCols.map(
        (v, idx) => `<th class="${idx === 0 ? "matrix-group-sep" : ""}">${esc(v.label)}</th>`
      ),
    ].join("");

    let bodyHtml = "";
    if (rows.length === 0) {
      bodyHtml = `<tr><td colspan="${1 + protoCols.length + vulnCols.length}"><div class="empty-state"><strong>No targets to display in matrix</strong></div></td></tr>`;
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

        const pCells = protoCols
          .map((pc) => {
            const val = p[pc.id];
            const fObj = findingByBaseId.get(pc.id);
            const tip = fObj ? `${pc.label}: ${fObj.finding} (${fObj.severity})` : `${pc.label}: not tested`;
            if (val === null || val === undefined) {
              return `<td class="cell-na" title="${esc(tip)}">—</td>`;
            }
            if (pc.tier === "danger") {
              return val
                ? `<td class="cell-bad" title="${esc(tip)}">ON</td>`
                : `<td class="cell-ok" title="${esc(tip)}">✓</td>`;
            }
            if (pc.tier === "legacy") {
              return val
                ? `<td class="cell-warn" title="${esc(tip)}">ON</td>`
                : `<td class="cell-ok" title="${esc(tip)}">✓</td>`;
            }
            // Modern (TLS 1.2 / 1.3)
            return val
              ? `<td class="cell-ok" title="${esc(tip)}">✓</td>`
              : `<td class="cell-na" title="${esc(tip)}">No</td>`;
          })
          .join("");

        const vCells = vulnCols
          .map((vc, idx) => {
            const sep = idx === 0 ? " matrix-group-sep" : "";
            const fObj = findingByBaseId.get(vc.id);
            if (!fObj) {
              return `<td class="cell-na${sep}" title="${esc(vc.label)}: not tested">—</td>`;
            }
            const tip = `${vc.label} (${fObj.severity}): ${fObj.finding}`;
            const sev = fObj.severity;
            if (sev === "CRITICAL" || sev === "HIGH") {
              return `<td class="cell-bad${sep}" title="${esc(tip)}">VULN</td>`;
            }
            if (sev === "MEDIUM" || sev === "LOW" || sev === "WARN") {
              return `<td class="cell-med${sep}" title="${esc(tip)}">${esc(sev)}</td>`;
            }
            if (sev === "OK") {
              return `<td class="cell-ok${sep}" title="${esc(tip)}">✓</td>`;
            }
            return `<td class="cell-na${sep}" title="${esc(tip)}">INFO</td>`;
          })
          .join("");

        bodyHtml += `
          <tr>
            <td class="matrix-sticky">
              <button type="button" class="target-link" data-open-target="${esc(t.key)}">${esc(t.key)}</button>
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
        <label style="display:inline-flex;align-items:center;gap:6px;font-size:12px;cursor:pointer">
          <input type="checkbox" id="chk-matrix-issues"${state.matrixIssuesOnly ? " checked" : ""}>
          <span>Only show targets with legacy protocols or vulnerabilities</span>
        </label>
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

    document.getElementById("drawer-title").textContent = target.key;
    const scanDate = target.scanTime
      ? new Date(target.scanTime * 1000).toISOString().replace("T", " ").replace(".000Z", " UTC")
      : "";
    document.getElementById("drawer-subtitle").innerHTML = `
      <span class="mono">${esc(target.ip || "—")}</span>
      <span>·</span>
      <span class="tag-cat">${esc(target.service || "tls")}</span>
      <span>·</span>
      <span class="grade-pill ${getGradeClass(target.grade)}">${esc(target.grade || "N/A")}</span>
      ${
        target.gradeCappedByInternalTrust
          ? `<span class="ca-cap-tag">Internal CA cap</span>`
          : ""
      }
      ${scanDate ? `<span>· ${esc(scanDate)}</span>` : ""}
      ${target.sourceFile ? `<span class="mono">· ${esc(target.sourceFile)}</span>` : ""}
    `;

    const capHtml =
      target.gradeCapReasons && target.gradeCapReasons.length
        ? `<div class="cap-note"><strong>Grade Cap Note:</strong> ${target.gradeCapReasons
            .map(esc)
            .join(" · ")}</div>`
        : "";

    const certs = getTargetCerts(target);
    const certsHtml =
      certs.length === 0
        ? `<div style="color:var(--text-muted)">No certificate details captured.</div>`
        : certs
            .map((c, idx) => {
              const title = certs.length > 1 ? `Certificate #${c.certIndex || idx + 1}` : "Leaf Certificate";
              const flags = [];
              if (c.expired) flags.push(`<span class="badge badge-CRITICAL">EXPIRED</span>`);
              if (c.expiringSoon) flags.push(`<span class="badge badge-HIGH">EXPIRING &lt;30d</span>`);
              if (c.weakKey) flags.push(`<span class="badge badge-HIGH">WEAK KEY</span>`);
              if (c.weakSig) flags.push(`<span class="badge badge-HIGH">WEAK SIG</span>`);
              if (c.selfSigned) flags.push(`<span class="badge badge-MEDIUM">SELF-SIGNED</span>`);
              if (c.wildcard) flags.push(`<span class="badge badge-LOW">WILDCARD</span>`);

              return `
                <div class="cert-card">
                  <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;gap:8px;flex-wrap:wrap">
                    <strong>${esc(title)}</strong>
                    <div class="pill-group">${flags.join("")}</div>
                  </div>
                  <div class="cert-grid">
                    <div class="cert-k">Common Name</div>
                    <div class="cert-v mono">${esc(c.cn || "—")}</div>
                    <div class="cert-k">SANs</div>
                    <div class="cert-v mono">${(c.sans || []).length ? esc(c.sans.join(", ")) : "—"}</div>
                    <div class="cert-k">Issuer</div>
                    <div class="cert-v">${esc(c.issuer || "—")}</div>
                    <div class="cert-k">Validity</div>
                    <div class="cert-v mono">${esc(c.notBefore || "—")} → ${esc(c.notAfter || "—")}${
                c.daysRemaining != null ? ` (${c.daysRemaining}d)` : ""
              }</div>
                    <div class="cert-k">Key Size</div>
                    <div class="cert-v mono">${esc(c.keySize || "—")}</div>
                    <div class="cert-k">Signature</div>
                    <div class="cert-v mono">${esc(c.sigAlgo || "—")}</div>
                    <div class="cert-k">Fingerprint</div>
                    <div class="cert-v mono">${esc(c.fingerprint || "—")}</div>
                  </div>
                </div>
              `;
            })
            .join("");

    // Findings list inside drawer
    const sortedFindings = [...target.findings].sort(
      (a, b) => (SEV_RANK[b.severity] ?? 0) - (SEV_RANK[a.severity] ?? 0)
    );

    const visibleDrawerFindings = sortedFindings.filter((f) => {
      const muted = state.noiseFilter && isNoisyFinding(f, target);
      if (muted && !state.drawerShowMuted) return false;
      if (!ACTIONABLE_SEVS.has(f.severity) && !state.drawerShowInfoOk) return false;
      return true;
    });

    const fRows =
      visibleDrawerFindings.length === 0
        ? `<tr><td colspan="3" style="text-align:center;color:var(--text-muted);padding:16px">No findings match the drawer toggles.</td></tr>`
        : visibleDrawerFindings
            .map((f) => {
              const muted = state.noiseFilter && isNoisyFinding(f, target);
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
                    <div class="finding-id-sub">${esc(f.section)}${
                f.cve ? ` · ${esc(f.cve)}` : ""
              }${f.cwe ? ` · ${esc(f.cwe)}` : ""}</div>
                    ${policySub}
                  </td>
                  <td class="mono">${esc(f.finding)}</td>
                </tr>
              `;
            })
            .join("");

    document.getElementById("drawer-body").innerHTML = `
      ${capHtml}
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
            <thead>
              <tr><th>File</th><th>Target</th><th>Rejection Reason</th></tr>
            </thead>
            <tbody>
              ${rejected
                .map(
                  (r) =>
                    `<tr><td class="mono">${esc(r.file)}</td><td class="mono">${esc(
                      r.target || "—"
                    )}</td><td>${esc(r.reason)}</td></tr>`
                )
                .join("")}
            </tbody>
          </table>`;

    const html = `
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
    `;
    openModal("Ingestion Notes", html);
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

    const html = `
      <div class="stat-grid-mini">
        <div class="stat-mini"><strong>${esc(pol.name)}</strong><span>Policy Name</span></div>
        <div class="stat-mini"><strong>${esc(pol.version || "custom")}</strong><span>Version</span></div>
        <div class="stat-mini"><strong style="color:var(--sev-ok-fg)">${pol.compliantTargets ?? 0}</strong><span>Compliant Targets</span></div>
        <div class="stat-mini"><strong style="color:var(--sev-critical-fg)">${pol.nonCompliantTargets ?? 0}</strong><span>Non-Compliant</span></div>
      </div>
      ${pol.description ? `<p style="color:var(--text-secondary);margin-top:0">${esc(pol.description)}</p>` : ""}
      <h4 style="margin:12px 0 6px">Allowed Protocols</h4>
      ${tagList(protos.allowed)}
      <h4 style="margin:12px 0 6px">Forbidden Protocols</h4>
      ${tagList(protos.forbidden)}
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
      ${
        curves.allowed && curves.allowed.length
          ? `<h4 style="margin:12px 0 6px">Allowed Curves</h4>${tagList(curves.allowed)}`
          : ""
      }
    `;
    openModal(`Compliance Policy: ${pol.name}`, html);
  }

  function showNoiseRulesModal() {
    const html = `
      <p style="margin-top:0;color:var(--text-secondary)">
        When the <strong>Internal Network Noise Filter</strong> is enabled, common internal-pentest false positives are hidden from KPIs, findings, target severity rollups, and exports without deleting them from the dataset.
      </p>
      <h4 style="margin:12px 0 6px">Trust &amp; PKI Noise</h4>
      <div class="pill-group">
        ${Array.from(NOISE_TRUST_PKI_IDS)
          .map((id) => `<span class="cve-tag">${esc(id)}</span>`)
          .join("")}
        <span class="cve-tag">cert_notAfter (only when valid)</span>
      </div>
      <h4 style="margin:14px 0 6px">Web &amp; DNS Noise</h4>
      <div class="pill-group">
        ${Array.from(NOISE_WEB_DNS_IDS)
          .map((id) => `<span class="cve-tag">${esc(id)}</span>`)
          .join("")}
      </div>
      <p style="margin:14px 0 0;color:var(--text-muted);font-size:12px">
        Tip: Raw testssl.sh grades are preserved. Grades capped to <code>T</code> due to internal CAs are marked with a subtle <code>CA cap</code> indicator.
      </p>
    `;
    openModal("Internal Network Noise Filter Rules", html);
  }

  function render() {
    const ctx = computeFilteredContext();

    // Update Noise Filter badge & label
    document.getElementById("noise-state-label").textContent = state.noiseFilter ? "ON" : "OFF";
    document.getElementById("noise-muted-badge").textContent = `${ctx.totalMuted} muted`;

    // Update tab badges
    document.getElementById("tab-count-findings").textContent = String(ctx.visibleFindingGroups.length);
    document.getElementById("tab-count-targets").textContent = String(ctx.targetViews.length);
    document.getElementById("tab-count-certs").textContent = String(ctx.certEntries.length);

    document.querySelectorAll(".tab-btn").forEach((btn) => {
      const isAct = btn.dataset.view === state.view;
      btn.classList.toggle("active", isAct);
      btn.setAttribute("aria-selected", isAct ? "true" : "false");
    });

    renderKpis(ctx);

    const viewEl = document.getElementById("view-container");
    if (state.view === "findings") viewEl.innerHTML = renderFindingsView(ctx);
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

  function bindEvents() {
    // Theme toggle (Light default)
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

    // Global search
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

    // Keyboard shortcuts: '/' focuses search, Escape closes drawer/modal/dropdown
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

    // Noise filter toggle
    const noiseChk = document.getElementById("noise-filter-toggle");
    noiseChk.addEventListener("change", () => {
      state.noiseFilter = noiseChk.checked;
      render();
    });

    // Info buttons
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

    // KPI strip delegated clicks (grade filter)
    document.getElementById("kpi-strip").addEventListener("click", (e) => {
      const clearGrade = e.target.closest("#btn-clear-grade");
      if (clearGrade) {
        state.gradeFilter = null;
        render();
        return;
      }
      const item = e.target.closest("[data-grade-bucket]");
      if (item) {
        const b = item.dataset.gradeBucket;
        state.gradeFilter = state.gradeFilter === b ? null : b;
        render();
      }
    });

    // View container delegated events
    const viewEl = document.getElementById("view-container");
    viewEl.addEventListener("click", (e) => {
      const ctx = window.__tlsviewLastCtx || computeFilteredContext();

      // Copy hosts button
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

      // Copy Markdown finding block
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

      // Finding table sort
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

      // Target table sort
      const tsort = e.target.closest("[data-tsort]");
      if (tsort) {
        const c = tsort.dataset.tsort;
        if (state.targetSort.col === c) {
          state.targetSort.dir = state.targetSort.dir === "desc" ? "asc" : "desc";
        } else {
          state.targetSort = {
            col: c,
            dir: c === "worstSeverity" || c === "findings" ? "desc" : "asc",
          };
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

      // Cert filter pills
      const certFilter = e.target.closest("[data-cert-filter]");
      if (certFilter) {
        state.certFilter = certFilter.dataset.certFilter;
        render();
        return;
      }

      // Expand cert row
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
        (f) => !(state.noiseFilter && isNoisyFinding(f, target)) && ACTIONABLE_SEVS.has(f.severity)
      );
      const lines = [
        `### Target: \`${target.key}\` (${target.ip || "—"})`,
        "",
        `- **Service:** ${target.service || "tls"}`,
        `- **Grade:** ${target.grade || "N/A"}${target.gradeCappedByInternalTrust ? " (Internal CA cap)" : ""}`,
        `- **Actionable Findings:** ${active.length}`,
        "",
      ];
      if (active.length) {
        lines.push("| Severity | ID | Evidence |", "| --- | --- | --- |");
        for (const f of active) {
          lines.push(`| ${f.severity} | \`${f.id}\` | ${String(f.finding).replace(/\|/g, "\\|")} |`);
        }
      }
      copyToClipboard(lines.join("\n"), `Copied Markdown for ${target.key}`);
    });
  }

  function initTLSView(payload) {
    state.data = payload;
    renderHeader();
    render();
  }

  window.TLSView = { init: initTLSView };

  document.addEventListener("DOMContentLoaded", () => {
    bindEvents();
    const dataEl = document.getElementById("tlsview-data");
    if (dataEl && dataEl.textContent.trim()) {
      try {
        const parsed = JSON.parse(dataEl.textContent);
        initTLSView(parsed);
      } catch (err) {
        document.getElementById("view-container").innerHTML = `<div class="empty-state"><strong>Failed to parse embedded TLSView data</strong>${esc(
          err.message
        )}</div>`;
      }
    }
  });
})();
