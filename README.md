# Sherlock - Defensive OSINT & Attack Surface Management Suite

Sherlock is an asynchronous, modular OSINT and external attack surface management (ASM) suite designed for **defensive security auditing** of corporate domains, DNS infrastructure, TLS certificates, and web security posture.

<div align="center">

### Featured: Palexus PromptPack Marketplace

Local-first prompt packs: Ed25519-signed, tested against local Ollama models, no cloud lock-in. Free starter packs are public; paid packs are fulfilled securely.

**[Marketplace app](https://github.com/earnerbaymalay/promptpack-marketplace)** &nbsp;·&nbsp; **[Free starter packs and signed index](https://github.com/earnerbaymalay/promptpack-index)**

</div>

## 🛡️ Authorized Use & Defensive Purpose

**This tool is designed exclusively for authorized security auditing and defensive attack surface management.** 

- Use only on systems you own or have explicit written permission to assess.
- Unauthorized use against targets you do not have permission to test is prohibited and may violate applicable laws and regulations (e.g., Computer Fraud and Abuse Act, GDPR, etc.).
- All scanning activity should be conducted within the bounds of your organization's policies and applicable legal frameworks.
- The results generated are intended for **defensive posture improvement** only — not for offensive, retaliatory, or malicious purposes.

## 📋 Sample Report Output

Sherlock can export investigation results in multiple formats for compliance and reporting purposes:

- **Markdown** (`-o report.md`): Human-readable format with findings, severity, and recommendations
- **JSON** (`-j report.json`): Machine-readable format with structured finding data
- **HTML** (`-H report.html`): Formatted report suitable for stakeholder review

Example Markdown output structure:

```markdown
# Sherlock Investigation Report

## Executive Summary
- **Target:** example.com
- **Risk Score:** 42/100
- **Total Findings:** 5
- **Severity Distribution:** CRITICAL: 1, HIGH: 2, MEDIUM: 1, INFO: 1

## Findings

### Critical: Open Redirect Vulnerability
- **Title:** Open Redirect in Parameter
- **Severity:** CRITICAL
- **Category:** Web Security
- **Module:** http_headers
- **Recommendation:** Implement strict input validation and allow-list routing.

### High: Missing Security Headers
- **Title:** Content-Security-Policy Not Implemented
- **Severity:** HIGH
- **Category:** Web Security
- **Module:** http_headers
- **Recommendation:** Add CSP header with appropriate directives.
```

## Prerequisites

| Tool | Version | Needed for |
| --- | --- | --- |
| Python 3 | 3.10+ | running and installing the suite |
| Git | any | clone / dependencies |

Run `node scripts/prereqs.mjs` for a guided check (needs Node.js 18+): it reports what is missing, shows the exact install command for your OS and asks before running it (`--check` report-only, `--yes` accept all). No sibling repositories or specific folder layout are required.

## Key Features

- **Asynchronous Modular Engine**:
  - **DNS Infrastructure & Mail Hygiene**: Audits DNS records (A, AAAA, MX, NS, TXT, SOA, CAA), SPF email authentication flags, DMARC policies, and active subdomain discovery.
  - **Certificate Transparency Logs (crt.sh)**: Queries public CT logs to map all issued SSL/TLS certificates, historical hostnames, wildcards, and exposed staging/internal subdomains.
  - **Web Security Headers & TLS Audit**: Evaluates HSTS enforcement, Content-Security-Policy (CSP), X-Frame-Options, X-Content-Type-Options, Referrer-Policy, plain HTTP redirection, and server version leakage.
  - **RDAP Domain Lifecycle & Registrar**: Tracks domain registration dates, expiration timelines, registrar lock flags, and issues warnings on impending domain expirations.
  - **Surface Port Auditor**: Safe, non-intrusive TCP connectivity checks on standard web (80, 443) and administrative alternate ports (8080, 8443, 8000, 8888).
  - **Client & Vendor Due Diligence (Person & Business Modes)**: Defensive KYC/KYB identity vetting. Analyzes phone line carrier types (VOIP vs. mobile/landline), disposable burner emails, office CMRA / virtual mail-drops, global sanctions & PEP screening (OpenSanctions), corporate directorships (OpenCorporates), Australian Business Register (ABR) trust & trustee identification, and Australian court hearings & adverse media coverage.
- **Interactive Terminal User Interface (TUI)**:
  - Built with **Textual** featuring a modern terminal interface.
  - Live activity logging stream with colored severity badges.
  - Correlated findings data table with interactive modal inspection of recommendations and raw JSON payloads.
  - Discovered subdomains / hostnames table.
  - Real-time progress bar, risk score gauge (0–100), and quick filters.
  - Export to Markdown and JSON reports directly from the UI.
- **Headless CLI Mode**:
  - Run automated scans in CI/CD or scripting pipelines with `sherlock scan <domain>`.
  - Run client due diligence audits with `sherlock verify --type {business,person}`.
  - Multi-depth scanning: `quick`, `standard`, and `deep`.
  - Export reports to Markdown (`-o report.md`), JSON (`-j report.json`), and HTML (`-H report.html`).

---

## Installation & Setup

1. **Activate Python Environment**:
   ```bash
   cd /home/ebaymlay/.gemini/antigravity/scratch/sherlock_suite
   source .venv/bin/activate
   ```

2. **Install Sherlock**:
   ```bash
   uv pip install -e .
   ```

---

## Usage

### 1. Interactive Terminal User Interface (TUI)

Launch the interactive interface:
```bash
sherlock
# or
sherlock tui
```

**Keyboard Shortcuts**:
- `r`: Run Investigation
- `c`: Cancel Active Scan
- `e`: Export Reports (Markdown & JSON)
- `q`: Quit Sherlock
- `Tab` / `Shift+Tab`: Navigate controls
- `Enter` on a finding row: View finding remediation and raw data modal

### 2. Headless Automated CLI

```bash
# Standard scan
sherlock scan example.com

# Quick scan with report export
sherlock scan example.com -d quick -o report.md -j report.json

# Deep attack surface mapping
sherlock scan example.com -d deep

# Scan specific modules only
sherlock scan example.com -m dns_scanner,http_headers

# List available modules
sherlock modules
```

### 3. Client & Vendor Due Diligence (KYC / KYB)

Audit prospective clients, vendors, and individuals from partial contact information (email, phone, company, or name):

```bash
# Verify a business entity or corporate client
sherlock verify --type business \
  --company "Acme Holdings Pty Ltd" \
  --email "contact@acmeholdings.com.au" \
  --phone "+61298765432" \
  --domain "acmeholdings.com.au" \
  -o reports/acme_vetting.md

# Verify an individual principal / contractor (Person Mode)
sherlock verify --type person \
  --name "Alexander Smith" \
  --email "alex.smith@consultant.com" \
  --phone "+61412345678" \
  --company "Smith Family Trust" \
  -o reports/alex_smith_vetting.md
```

---

## Testing

Run the comprehensive pytest suite:
```bash
pytest -v
```
