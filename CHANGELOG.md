# Changelog

All notable changes to `sherlock-suite` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-04

### Added
- **Defensive OSINT & Attack Surface Management (ASM) Modules** (`sherlock/modules/`):
  - `dns_scanner`: Asynchronous DNS infrastructure audit (`A`, `AAAA`, `MX`, `NS`, `TXT`, `SOA`, `CAA`), SPF/DMARC hygiene checks, and active subdomain discovery.
  - `crtsh_scanner`: Certificate Transparency (`crt.sh`) log queries for wildcard/exact hostnames, SAN entries, issuers, and expired certificate tracking.
  - `http_headers`: Web security header and TLS posture audit (HSTS, CSP, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, HTTP-to-HTTPS redirect, and server header leakage).
  - `rdap_scanner`: RDAP domain registration, expiration countdowns, transfer-lock status, and DNSSEC verification.
  - `port_surface`: Non-intrusive TCP surface connectivity checks across standard web and alternate administrative ports.
- **Client & Vendor Due Diligence Engine** (`due_diligence` / `sherlock verify`):
  - Business and individual (`--type {business,person}`) KYC/KYB vetting covering phone carrier classification, disposable email detection, CMRA/virtual-office checks, brand typosquatting, OpenSanctions/OpenCorporates screening, and ABR trust/adverse-media checks.
- **Interactive Textual TUI & Headless CLI** (`sherlock/tui/`, `sherlock/cli.py`, `sherlock/reports.py`):
  - Live Textual TUI (`sherlock` / `sherlock tui`) with severity-filtered findings table, subdomain table, modal inspection, risk-score gauge, and Markdown/JSON export.
  - Headless CLI (`sherlock scan`, `sherlock verify`, `sherlock modules`) supporting `quick`, `standard`, and `deep` depths and Markdown, JSON, and HTML report output.
- **Authorized-Use Scope & Documentation**:
  - Explicit authorized-use and defensive-purpose notice plus sample report output in `README.md`, MIT `LICENSE`, `CODEOWNERS`, and guided `scripts/prereqs.mjs` check.
- **Python CI & Quality Checks** (`.github/workflows/ci.yml`):
  - GitHub Actions workflow on `main` and `master` (`push`, `pull_request`, `workflow_dispatch`) running `ruff check .` and `pytest -q` across Python 3.11 and 3.12.

### Fixed
- Normalize naive ISO `not_after` timestamps from Certificate Transparency responses to UTC in `crtsh_scanner` before comparing against `datetime.now(timezone.utc)`.
