# Hands-On Examples

This walkthrough shows `TLSView` CLI flags against real `testssl.sh` JSON captures from a multi-zone internal lab (`web01:443`, `git:443`, `fw01:8443`, `ilo01:443`, `mail02:8443`, and `mail02:25` via `--starttls smtp`), plus direct ingestion of a `vide.sh -el` output directory.

---

## 1. Evaluate Against Built-In Compliance Policies (`--policy`, `--title`)

Re-evaluate the exact same raw `testssl.sh` JSON files against multiple standards without re-scanning a single host:

### BSI TR-02102-2

```bash
python3 tlsview.py ./raw-testssl/ \
  --policy policies/bsi-tr-02102-2.json \
  --title "Internal TLS Audit (BSI TR-02102-2)" \
  -o tls-bsi.html
```

```text
TLSView Summary:
  Files scanned:      6
  Targets accepted:   6
  Duplicates skipped: 0
  Broken/rejected:    0
  Policy evaluated:   BSI TR-02102-2 (0 pass / 6 fail)
Report written to: /path/to/tls-bsi.html
```

### Mozilla Intermediate & Modern (`--noise-preset`)

Use `--noise-preset external` for internet-facing scopes (flags internal CAs / hostname mismatches strictly) or `--noise-preset internal` / `off` for internal networks:

```bash
python3 tlsview.py ./raw-testssl/ \
  --policy policies/mozilla-intermediate.json \
  --noise-preset external \
  --title "Perimeter TLS Audit (Mozilla Intermediate)" \
  -o tls-mozilla.html
```

```text
TLSView Summary:
  Files scanned:      6
  Targets accepted:   6
  Duplicates skipped: 0
  Broken/rejected:    0
  Policy evaluated:   Mozilla Intermediate (v5.7) (0 pass / 6 fail)
Report written to: /path/to/tls-mozilla.html
```

```bash
# Strict TLS 1.3-only baseline with all noise filters off
python3 tlsview.py ./raw-testssl/ \
  --policy policies/mozilla-modern.json \
  --noise-preset off \
  -o tls-mozilla-modern.html
```

---

## 2. Client-Safe Deliverables (`--client-mode`, `--strict`)

`--client-mode` strips local scan file paths, ingestion notes, and rejected/timeout target logs before sending the HTML file to a stakeholder. Add `--strict` in CI/automation to exit non-zero if any broken or truncated scans were rejected:

```bash
python3 tlsview.py ./raw-testssl/ \
  --policy policies/pci-dss-4.0.json \
  --client-mode \
  --strict \
  --title "PCI-DSS 4.0 TLS Audit (Client Edition)" \
  -o tls-pci-client.html
```

```text
TLSView Summary:
  Files scanned:      6
  Targets accepted:   6
  Duplicates skipped: 0
  Broken/rejected:    0
  Policy evaluated:   PCI-DSS 4.0 (0 pass / 6 fail)
  Client-safe mode:   enabled (filenames & ingestion notes redacted)
Report written to: /path/to/tls-pci-client.html
```

![TLSView BSI TR-02102-2 client-safe compliance dashboard](docs/tlsview-bsi-client.png)

![TLSView Protocol and Vulnerability Matrix view](docs/tlsview-bsi-matrix.png)

---

## 3. Direct Handoff from `nex tls` and `vide.sh -el`

When pointing `TLSView` directly at a `vide.sh -el` `testssl/` directory (which contains per-host `*.json` files alongside a merged `all.jsonl` and `*.log` files), sibling `all.jsonl` and `.log` files are skipped automatically so there are no duplicate targets or ingestion warnings:

```bash
# 1. Extract TLS + STARTTLS targets with nex and scan with vide.sh
nex tls merged.xml | vide.sh -el

# 2. Point TLSView straight at the vide.sh testssl/ folder
python3 tlsview.py ./vide_runs/vide_*/testssl/ \
  --policy policies/bsi-tr-02102-2.json \
  -o tls-dmz-bsi.html
```

```text
TLSView Summary:
  Files scanned:      3
  Targets accepted:   3
  Duplicates skipped: 0
  Broken/rejected:    0
  Policy evaluated:   BSI TR-02102-2 (0 pass / 3 fail)
Report written to: /path/to/tls-dmz-bsi.html
```

---

## 4. Portable Single-File Bundle for Jump Boxes (`build.py`)

Bundle the entire CLI, policy engine, and HTML/JS/CSS template into one zero-dependency `dist/tlsview.py` script:

```bash
python3 build.py
python3 dist/tlsview.py ./raw-testssl/ --policy policies/bsi-tr-02102-2.json --client-mode -o report.html
```
