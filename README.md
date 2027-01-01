# TLSView

**TLSView** is a zero-dependency, offline-first CLI utility and single-file HTML report generator for [`testssl.sh`](https://testssl.sh/) JSON/JSONL scan outputs. Built as the sibling to **NmapView**, it turns a directory of raw `testssl.sh` scan files into a single, portable, interactive HTML dashboard designed for penetration testing analysis, compliance evaluation, and client communication.

## Highlights

- **Zero runtime dependencies:** Python 3 standard library only for the CLI; vanilla HTML/CSS/JS with zero external CDNs, fonts, or third-party libraries.
- **100% offline & portable:** Works directly via `file://` in any modern browser on air-gapped machines.
- **Format-agnostic ingestion (`testssl.sh` 3.0–3.3dev):** Transparently mixes flat JSON (`--json` / `--jsonfile`), pretty/nested JSON (`--json-pretty` / `--jsonfile-pretty`), `-E -P --mapping no-openssl` per-cipher tables, multi-target mass scans (`--file`), and `.jsonl` streams in a single run.
- **Deduplication & broken/non-TLS scan rejection:** Deduplicates targets by canonical `(host_or_ip, port, starttls_service)` keeping the most recent valid scan, rejects truncated, interrupted, fatal, and non-TLS/handshake-failed ports with structured `stderr` reporting, and surfaces ingestion notes in a header modal without polluting TLS metrics.
- **Compliance Policy Engine (`--policy`):** Optionally evaluate targets against your own JSON policy instead of blindly trusting `testssl.sh` defaults. Includes 4 built-in presets:
  - [`policies/bsi-tr-02102-2.json`](policies/bsi-tr-02102-2.json) — German BSI TR-02102-2
  - [`policies/mozilla-intermediate.json`](policies/mozilla-intermediate.json) — Mozilla Server Side TLS Intermediate (v5.7)
  - [`policies/mozilla-modern.json`](policies/mozilla-modern.json) — Mozilla Server Side TLS Modern (v5.7, TLS 1.3 only)
  - [`policies/pci-dss-4.0.json`](policies/pci-dss-4.0.json) — PCI-DSS v4.0 Requirement 4.2.1
  - Falls back to `testssl.sh`'s built-in evaluation when no `--policy` is provided.
- **Pentest & Reporting QoL:**
  - **Report Issues (Default View):** Automatically aggregates raw `testssl.sh` protocols, per-cipher `-E -P` tables, certificates, and vulnerability checks into **25 standardized pentest report issues** (e.g., *Support of Deprecated Protocol Versions*, *Support of Short Key Lengths*, *Support of RC4/DES*, *Support of Triple DES (3DES)*, *Support of SHA-1/MD5*, *Use of Short DH Primes*, *Support of Cipher Suites without PFS*, *Support of Algorithms Not Explicitly Recommended by BSI*, *Certificate Chain is Incomplete*, *Certificate Valid for too Long*, *Missing SAN*, etc.) with paste-ready issue descriptions, **Issue × Target Matrix** sub-view, **Umbrella Multi-Select Copy**, and one-click `Copy Issue MD`.
  - **Raw Findings:** Grouped by `testssl.sh` `id` (Severity → Affected Count) with automatic deduplication of `-E -P` per-cipher rows, expandable per-target evidence, **Expand/Collapse All**, single-row `Copy Hosts` / `Copy MD`, and **Multi-Select Umbrella Copy**.
  - **Noise Filter Presets (`Internal` | `External` | `Off` + Custom Rules):** Instant preset switcher plus per-rule checkboxes without deleting underlying data; dynamically recalculates KPIs, target counts, worst severities, and exports while flagging internal-CA `T` grade caps.
  - **Interactive KPI Click-to-Filter:** Click Critical/High, Legacy Protocols, Expiring/Expired Certs, Policy Fail, or Grade Distribution buckets to slice every view instantly.
  - **Copy Tables & Matrix (MD / TSV):** One-click Markdown and TSV table copy across Report Issues, Issue × Target Matrix, Raw Findings, Targets, Certificates, and the Protocol & Vulnerability Matrix for direct paste into Word, Confluence, SysReptor, or Ghostwriter.
  - **Client-Safe Mode (`--client-mode`):** Redacts local scan filenames, ingestion notes, and failed/timeout target logs before handing `report.html` to a client.
- **NmapView-Unified UI & Offline Exports:** Matches [NmapView](https://github.com/dreizehnutters/NmapView)'s design system (Light & GitHub-dark themes, Comfortable/Dense table density switcher, Settings & About dialog, `/` search shortcut, and strict offline CSP) with filter-aware Markdown Report, CSV (Findings & Targets), LLM-ready JSON, and Print/PDF exports.

## Usage

```bash
python3 tlsview.py <input_path ...> -o report.html \
  [--title "Internal TLS Assessment"] \
  [--policy policies/bsi-tr-02102-2.json] \
  [--noise-preset internal|external|off] \
  [--client-mode] \
  [--strict]
```

### Options

| Flag | Description |
| --- | --- |
| `<input_path ...>` | One or more `.json` / `.jsonl` files or directories (recursively scanned) |
| `-o, --output` | Output path for the single-file HTML report (default: `tlsview-report.html`) |
| `--title` | Custom report title shown in the header |
| `-p, --policy` | Optional JSON compliance policy file (falls back to `testssl.sh` evaluation if omitted) |
| `--noise-preset` | Initial noise filter preset in the report: `internal` (default), `external`, or `off` |
| `--client-mode` | Client-safe deliverable: strips local scan filenames, ingestion notes, and rejected/timeout logs |
| `--strict` | Exit with a non-zero status code if any broken/partial scans are rejected |

### Examples

```bash
# Default internal pentest report (testssl.sh native evaluation, internal noise preset)
# Also works directly on vide.sh's testssl/ folder (automatically skips sibling all.jsonl & .log files)
python3 tlsview.py tests/fixtures/ -o out.html --title "Internal TLS Assessment"

# External perimeter audit evaluated against BSI TR-02102-2 in client-safe mode
python3 tlsview.py ./scans/ \
  --policy policies/bsi-tr-02102-2.json \
  --noise-preset external \
  --client-mode \
  -o client-tls-report.html \
  --title "BSI TR-02102-2 TLS Assessment"
```

## Compliance Policies (`--policy`)

Policy files are plain JSON documents (zero extra dependencies) defining acceptable cryptographic baselines. Supported sections:
- `protocols`: `allowed`, `forbidden`, `requiredAny`, `forbiddenSeverity`, `missingRequiredSeverity`
- `ciphers`: `allowed` (exact or glob patterns), `forbiddenPatterns`, `forbiddenCategories` (`cipherlist_*`), `allowedCategories`, `requireForwardSecrecy`, `nonCompliantSeverity`
- `curves`: `allowed`, `nonCompliantSeverity`
- `certificates`: `minRsaBits`, `recommendedRsaBits`, `minEcBits`, `minDsaBits`, `forbiddenSignatureAlgorithms`, `allowExpired`, `expiringWarningDays`, severity overrides

## Standalone Single-File Bundle (for Kali / Jumpboxes)

Build a completely self-contained single-file `dist/tlsview.py` with the HTML/CSS/JS template and policy engine embedded:

```bash
python3 build.py
python3 dist/tlsview.py ./scans/ --policy policies/bsi-tr-02102-2.json -o report.html
```

## Testing

```bash
python3 -m unittest discover -s tests -v
```

## License

Released under the [MIT License](LICENSE).

---

### Part of the Toolkit
* **Upstream:** Standalone `testssl.sh` or [vide](https://github.com/dreizehnutters/vide) (`-el` JSONL output)
* **This tool:** Zero-dependency, offline `testssl.sh` HTML report generator with BSI/Mozilla/PCI compliance policies.
* **Sibling viewers:** [NmapView](https://github.com/dreizehnutters/NmapView) (offline Nmap XML HTML report)
