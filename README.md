# TLSView

**TLSView** is a zero-dependency, offline-first CLI utility and single-file HTML report generator for [`testssl.sh`](https://testssl.sh/) JSON/JSONL scan outputs. Built as the sibling to **NmapView**, it turns a directory of raw `testssl.sh` scan files into a single, portable, interactive HTML dashboard designed for penetration testing analysis, compliance evaluation, and client communication.

## Highlights

- **Zero runtime dependencies:** Python 3 standard library only for the CLI; vanilla HTML/CSS/JS with zero external CDNs, fonts, or third-party libraries.
- **100% offline & portable:** Works directly via `file://` in any modern browser on air-gapped machines.
- **Format-agnostic ingestion:** Transparently mixes flat JSON (`--json` / `--jsonfile`), pretty/nested JSON (`--json-pretty` / `--jsonfile-pretty`), multi-target mass scans (`--file`), and `.jsonl` streams in a single run.
- **Deduplication & broken scan rejection:** Deduplicates targets by canonical `(host_or_ip, port, starttls_service)` keeping the most recent valid scan, rejects truncated/interrupted/fatal scans with structured `stderr` reporting, and surfaces ingestion notes in a subtle header modal without polluting TLS metrics.
- **Custom compliance policy engine (`--policy`):** Optionally evaluate targets against your own JSON policy (e.g., included [`policies/bsi-tr-02102-2.json`](policies/bsi-tr-02102-2.json) for **BSI TR-02102-2**) covering allowed/forbidden protocols, cipher allowlists & patterns, Forward Secrecy requirements, elliptic curves, key lengths, and signature algorithms. Falls back to `testssl.sh`'s built-in evaluation when no policy is provided.
- **Pentest-ready reporting views:**
  - **Findings (Default):** Finding-centric grouping by `id` sorted by Severity → Affected Count, expandable per-target evidence, one-click `Copy Hosts` and `Copy MD` finding blocks.
  - **Internal Network Noise Filter:** One-click toggle (ON by default) that hides internal PKI/DNS/HSTS false positives without deleting them, dynamically recalculating KPIs, target counts, worst severities, and exports while flagging internal-CA `T` grade caps.
  - **Target / Socket Inventory:** Sortable table with compact protocol pills, policy PASS/FAIL status (when `--policy` is used), cert expiry badges, and a slide-over Target Detail Drawer supporting dual-certificate (RSA + ECDSA) servers.
  - **Certificate & PKI Inventory:** Deduplicates certificates across targets by SHA-256 fingerprint and flags expired, expiring (< 30 days), self-signed, weak key, weak signature, wildcard, and shared certificates.
  - **Protocol & Vulnerability Matrix:** Dense color-coded grid for client screenshots and outlier spotting.
- **Offline Exports:** Filter-aware CSV (Findings & Targets), LLM-ready Normalized JSON, Markdown Report, and Print/PDF layout (Light mode default with Dark mode toggle).

## Usage

```bash
python3 tlsview.py <input_path ...> -o report.html [--title "Internal TLS Assessment"] [--policy policies/bsi-tr-02102-2.json] [--strict]
```

### Options

| Flag | Description |
| --- | --- |
| `<input_path ...>` | One or more `.json` / `.jsonl` files or directories (recursively scanned) |
| `-o, --output` | Output path for the single-file HTML report (default: `tlsview-report.html`) |
| `--title` | Custom report title shown in the header |
| `-p, --policy` | Optional JSON compliance policy file (falls back to `testssl.sh` evaluation if omitted) |
| `--strict` | Exit with a non-zero status code if any broken/partial scans are rejected |

### Examples

```bash
# Default evaluation (testssl.sh built-in severities)
python3 tlsview.py tests/fixtures/ -o out.html --title "Internal TLS Assessment"

# Evaluate against BSI TR-02102-2 compliance policy
python3 tlsview.py tests/fixtures/ --policy policies/bsi-tr-02102-2.json -o bsi-report.html --title "BSI TR-02102-2 TLS Audit"
```

## Compliance Policies (`--policy`)

A policy file is a plain JSON document (zero extra dependencies) defining acceptable cryptographic baselines instead of blindly trusting `testssl.sh`'s defaults. See [`policies/bsi-tr-02102-2.json`](policies/bsi-tr-02102-2.json) for a full working example.

Supported sections:
- `protocols`: `allowed`, `forbidden`, `requiredAny`, `forbiddenSeverity`, `missingRequiredSeverity`
- `ciphers`: `allowed` (exact or glob patterns), `forbiddenPatterns`, `forbiddenCategories` (`cipherlist_*`), `allowedCategories`, `requireForwardSecrecy`, `nonCompliantSeverity`
- `curves`: `allowed`, `nonCompliantSeverity`
- `certificates`: `minRsaBits`, `recommendedRsaBits`, `minEcBits`, `minDsaBits`, `forbiddenSignatureAlgorithms`, `allowExpired`, `expiringWarningDays`, severity overrides

When `--policy` is omitted, TLSView uses `testssl.sh`'s native severity evaluation unchanged.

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
