Here is the implementation-ready handoff document for your agent. You can save it as `HANDOFF.md` or `SPEC.md` in a new `TLSView` repository and point your agent directly at it.

---

# TLSView — Implementation Handoff Specification

## 1. Project Overview

**TLSView** is a zero-dependency, offline-first CLI utility and single-file HTML report generator for `testssl.sh` JSON scan outputs. It is the direct sibling to **NmapView** (`dreizehnutters/NmapView`): it takes a folder (or list) of raw `testssl.sh` JSON files—typically 50–200+ TLS-enabled sockets from an internal penetration test—and compiles them into a **single, portable, interactive HTML dashboard** for analysis, reporting, and client communication.

### Core Principles

* **Zero runtime dependencies:** Python 3 standard library only for the CLI; vanilla HTML/CSS/JS with zero external CDNs, fonts, or third-party scripts in the generated report.
* **100% offline & portable:** The output `report.html` must work cleanly via `file://` in any modern browser on an air-gapped machine, and be safe to share or archive as a single file.
* **CLI-first, browser-optional:** Primary workflow is a command-line converter (`tlsview.py ./scans/ -o report.html`). Keep the frontend rendering and normalization logic clean enough that a client-side Web Transformer (drag-and-drop folder in browser, like NmapView's Web Transformer) can be added later as a thin wrapper.
* **Visual lineage:** Match **NmapView's** aesthetic and ergonomics—clean, high-density technical layout, crisp sortable/searchable tables, clear severity badges, inline SVG visualizations, and fast copy/export actions.

---

## 2. CLI Interface & Ingestion Pipeline

### Usage

```bash
python3 tlsview.py <input_path ...> -o report.html [--title "Internal TLS Assessment"] [--strict]

```

* `<input_path ...>`: One or more `.json` / `.jsonl` files, or directories (recursively scanned for `.json` and `.jsonl` files).
* `-o, --output`: Path to the generated single-file HTML report (default: `tlsview-report.html`).
* `--title`: Optional custom report title shown in the header.
* `--strict`: Optional flag to exit with a non-zero status code if any broken/partial scans are rejected.

### Format-Agnostic JSON Parser

Users will mix formats in the same directory. The parser **must** transparently handle all of the following in a single run:

1. **Flat JSON (`--json` / `--jsonfile`):** Top-level JSON array of finding objects (`{ "id", "ip", "port", "severity", "finding", "cve"?, "cwe"? }`).
2. **Pretty / Nested JSON (`--json-pretty` / `--jsonfile-pretty`):** Top-level object containing header metadata (`Invocation`, `version`, `startTime`), a `scanResult` array (one object per scanned target with nested sections like `protocols`, `ciphers`, `serverDefaults`, `headerResponse`, `vulnerabilities`, `rating`), and a `scanTime` footer.
3. **Multi-target mass scans:** Single files containing multiple targets (from `testssl.sh --file` or concatenated/JSONL `.jsonl` files).

### Canonical Target Identity & Deduplication

* **Canonical key:** `(hostname_or_ip, port, starttls_service)`—normalized to lowercase.
* Prefer `hostname:port` (from `targetHost` or the hostname part of `ip`, e.g., `app.corp.local/10.0.1.5` → host `app.corp.local`, ip `10.0.1.5`). Fall back to `ip:port` when no hostname is present.
* Include `service` (e.g., `smtp`, `ldap`, `rdp`) in the key if STARTTLS/protocol-specific scanning is present, so different protocols on the same host don't collide.


* **No duplicates in output:** If the same canonical target appears across multiple files:
* Keep the **most recent valid scan** (compare `startTime` epoch if available; fall back to file modification time, then higher finding count).
* Emit an operator notice to `stderr`:
`[DEDUP] app.corp.local:443 found in 2 files — kept scan_new.json, skipped scan_old.json`



### Broken / Partial Scan Rejection & Operator Feedback

Broken or incomplete scans **must not** enter the report dataset.

* **Reject if:**
* File is empty, truncated, or unparseable JSON (common when `testssl.sh` is interrupted mid-run).
* `scanTime` indicates interruption (e.g., `"Scan interrupted"`).
* Target has no valid TLS findings and only contains `id: "scanProblem"` or `severity: "FATAL"` (e.g., connection refused, timeout, non-TLS port).


* **Operator feedback:**
* Print a clear, structured summary to `stderr` at the end of every run:
```text
TLSView Summary:
  Files scanned:    108
  Targets accepted:  96
  Duplicates skipped: 4
  Broken/rejected:    8
    - bad_timeout.json (FATAL: Can't connect to 10.0.1.22:8443)
    - truncated.json (JSONDecodeError: Unexpected EOF)

```


* Embed the rejected count and list in the report's metadata object (accessible via a subtle "Ingestion Notes" modal/drawer in the header, never polluting the TLS statistics).



---

## 3. Normalized Internal Data Model

The CLI embeds a single normalized JSON payload into the HTML template inside `<script id="tlsview-data" type="application/json">...</script>`.

```json
{
  "meta": {
    "title": "TLSView Report",
    "generatedAt": "2026-12-16T12:00:00Z",
    "toolVersion": "0.1.0",
    "stats": {
      "filesScanned": 108,
      "targetsAccepted": 96,
      "duplicatesSkipped": 4,
      "rejectedCount": 8
    },
    "rejected": [
      { "file": "bad_timeout.json", "target": "10.0.1.22:8443", "reason": "FATAL: Can't connect" }
    ]
  },
  "targets": [
    {
      "key": "app.corp.local:443",
      "host": "app.corp.local",
      "ip": "10.0.1.5",
      "port": 443,
      "service": "https",
      "sourceFile": "app_443.json",
      "scanTime": 1734350400,
      "grade": "B",
      "worstSeverity": "MEDIUM",
      "protocols": {
        "SSLv2": false, "SSLv3": false, "TLS1": true, "TLS1_1": true, "TLS1_2": true, "TLS1_3": false
      },
      "cert": {
        "cn": "*.corp.local",
        "sans": ["*.corp.local", "corp.local"],
        "issuer": "Corp Internal Issuing CA",
        "notAfter": "2027-03-01",
        "daysRemaining": 75,
        "keySize": "RSA 2048 bits",
        "sigAlgo": "SHA256 with RSA",
        "selfSigned": false,
        "fingerprint": "sha256:..."
      },
      "findings": [
        {
          "id": "TLS1",
          "section": "protocols",
          "severity": "LOW",
          "finding": "offered (deprecated)",
          "cve": null,
          "cwe": "CWE-326"
        }
      ]
    }
  ]
}

```

*Note: Normalize severity strings consistently across `testssl.sh` versions to: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `WARN`, `INFO`, `OK`.*

---

## 4. Dashboard Views & Features

Keep the UI focused on **reporting and client communication** rather than heavy manual triage.

### A. Top Summary Bar & Controls

* **KPI Cards:** Total Targets, Critical/High Findings Count, Legacy Protocol Exposure (SSLv2/3, TLS 1.0/1.1), Expiring/Expired Certs, and Grade Distribution bar (inline SVG).
* **Internal Network Noise Filter (One-Click Toggle):**
* Default **ON** or easily toggled in the top bar.
* When enabled, hides/deprioritizes common internal-network false positives without deleting them:
* Trust/PKI noise: `cert_chain_of_trust`, `cert_trust`, `cert_caIssuers`, `OCSP_stapling`, `cert_revocation`, `cert_notAfter` (only if valid)
* Web/DNS noise: `HSTS`, `HPKP`, `DNS_CAA`, `HTTP_status_code`, `HTTP_clock_skew`


* Clearly display a badge showing how many noisy findings are currently hidden (e.g., `Internal Noise Filter: ON (142 muted)`).


* **Global Search:** Instant client-side keyword search across hostnames, IPs, ports, finding IDs, CVEs, and certificate subjects.

### B. Finding-Centric Summary (Default / Primary View)

Flips the data from per-host to **per-finding** for fast pentest reporting:

* Table grouped by finding `id` (e.g., `TLS1`, `SWEET32`, `ROBOT`, `cert_keySize`, `cipherlist_3DES_IDEA`), sorted by **Severity (desc) → Affected Count (desc)**.
* Columns: **Severity**, **Finding ID / Name**, **Category**, **CVE / CWE**, **Affected Targets (count + %)**, **Actions**.
* **Expandable row:** Shows the list of affected `host:port` endpoints with each target's exact `finding` evidence string.
* **One-click Copy:**
* Copy affected `host:port` list (newline-separated).
* Copy **Markdown Finding Block** (title, severity, CVE/CWE, affected targets list, sample evidence) ready to paste into a pentest report.



### C. Target / Socket Inventory

* Searchable, sortable table of all scanned endpoints: `Host:Port`, `IP`, `Service`, `Grade`, `Worst Severity`, `Protocols` (compact pill badges: `1.0`, `1.1`, `1.2`, `1.3`), `Cert Expiry`, `Findings Count`.
* Clicking a row opens a clean **Target Detail Drawer/Accordion** showing full certificate metadata and all findings for that socket.

### D. Certificate & PKI Inventory

* Deduplicates certificates across all targets by `fingerprint` (fallback: `cn` + `issuer` + `notAfter`).
* Highlights: **Expired**, **Expiring < 30 days**, **Self-Signed**, **Weak Key (< 2048-bit RSA)**, **Weak Signature (SHA-1/MD5)**, and **Shared/Wildcard Certs** (with count of targets reusing the same cert).

### E. Protocol & Vulnerability Matrix

* Dense, color-coded grid: rows = `host:port`, columns = `SSLv2`, `SSLv3`, `TLS 1.0`, `TLS 1.1`, `TLS 1.2`, `TLS 1.3`, plus key vulnerabilities (`Heartbleed`, `CCS`, `Ticketbleed`, `ROBOT`, `POODLE_SSL`, `SWEET32`, `DROWN`, `BEAST`, `LUCKY13`).
* Ideal for visual client screenshots and spotting outliers at a glance.

### F. Exports

Respect the active **Internal Noise Filter** and search state when exporting:

* **CSV** (flat target-by-finding table and/or target summary table)
* **JSON** (clean, normalized, LLM-ready JSON)
* **Markdown Report** (all active findings grouped by severity with affected target lists)

---

## 5. Repository Structure & Build Pipeline

Keep the source modular for maintainability, with a simple build script that bundles everything into the standalone CLI / HTML template:

```text
TLSView/
├── src/
│   ├── cli/
│   │   ├── parser.py          # Format-agnostic flat/pretty/JSONL parser + validator
│   │   ├── normalizer.py      # Canonical target key, dedup, cert & protocol extraction
│   │   └── builder.py         # Injects normalized JSON into HTML template
│   └── web/
│       ├── template.html      # HTML shell with inline placeholders
│       ├── styles.css         # NmapView-inspired CSS (zero external fonts/libs)
│       └── app.js             # Views, noise filter, sorting/search, exports
├── tlsview.py                 # Entrypoint (can also be bundled into a single-file script)
├── tests/
│   ├── fixtures/
│   │   ├── flat_single.json
│   │   ├── pretty_single.json
│   │   ├── pretty_multi.json
│   │   ├── duplicate_older.json
│   │   ├── broken_truncated.json
│   │   └── broken_fatal_timeout.json
│   └── test_parser.py         # Unit tests covering all ingestion edge cases
└── README.md

```

---

## 6. Acceptance Criteria

The implementation is complete when:

1. Running `python3 tlsview.py tests/fixtures/ -o out.html` succeeds using **Python 3 stdlib only**, ingests mixed flat + pretty + multi-target JSON files, deduplicates targets, rejects broken/fatal files with clear `stderr` feedback, and writes `out.html`.
2. Opening `out.html` directly from disk (`file://`) with **no internet connection** renders all views (Summary, Finding-Centric, Target Inventory, Certificate Inventory, Protocol/Vuln Matrix) with zero console errors.
3. Toggling the **Internal Network Noise Filter** immediately updates KPI counts, Finding-Centric rows, and exports.
4. Exporting to **CSV**, **JSON**, and **Markdown** works completely offline in the browser.
5. `tests/test_parser.py` passes via `python3 -m unittest` covering flat JSON, pretty JSON, multi-target JSON, deduplication, and broken-scan rejection.

---
