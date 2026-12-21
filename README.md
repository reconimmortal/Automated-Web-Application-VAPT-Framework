# Automated Web Application Vulnerability Assessment & Penetration Testing Framework

[![Python Version](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.14-blue.svg)](https://www.python.org/)
[![Framework](https://img.shields.io/badge/framework-Flask%203.x-cyan.svg)](https://flask.palletsprojects.com/)
[![Database](https://img.shields.io/badge/database-SQLite3%20WAL-lightgrey.svg)](https://www.sqlite.org/)
[![Standards](https://img.shields.io/badge/standards-OWASP%202021%20%7C%20WSTG%20v4.2%20%7C%20CWE%20%7C%20SARIF%202.1.0-orange.svg)](https://owasp.org/www-project-top-ten/)
[![Tests](https://img.shields.io/badge/tests-174%2F174%20passing-brightgreen.svg)]()
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

An enterprise-grade, defensive web application security assessment, penetration testing, and vulnerability management platform designed for **authorized**, **safe**, and **non-destructive** security auditing. Built for security engineers, DevSecOps pipelines, authorized freelancing, and academic cybersecurity research.

---

## 🛡️ Key System Highlights

- **15 Modular Security Assessment Engines**:
  1. **Target Validation & Scope Guard**: RFC 1123 hostname checks, SSRF boundary guards, multi-part ccTLD resolution.
  2. **Reconnaissance & OSINT**: DNS records (A, AAAA, MX, TXT, NS, CNAME), HTTP/HTTPS protocol auto-negotiation, server banners.
  3. **WAF & Perimeter Detection**: Fingerprints Cloudflare, AWS WAF, Akamai, CloudFront, Imperva, ModSecurity.
  4. **Subdomain Enumeration**: Active DNS wordlist brute-forcing and passive certificate transparency analysis.
  5. **Threat Intelligence & IP Reputation**: Reverse DNS (PTR), Cloud IP prefix heuristics, DNSBL blacklist monitoring.
  6. **Email Security & Anti-Spoofing**: SPF policy validation and DMARC enforcement auditing.
  7. **RFC 9116 Security Policy**: Validates `/.well-known/security.txt` syntax, OpenPGP encryption keys, and policy expiration.
  8. **SSL/TLS Cryptographic Inspection**: Certificate validity, expiration alerts, TLS 1.0/1.1 deprecation checks.
  9. **HTTP Security Headers & Cookies**: CSP, HSTS, X-Frame-Options, X-Content-Type-Options, HttpOnly, Secure, SameSite flags.
  10. **HTTP Method Security**: Evaluates OPTIONS, PUT, DELETE with safe, non-mutating read-back proof-of-state verification.
  11. **Network Port & Service Discovery**: Multi-threaded socket port scanner with banner grabbing and external Nmap fallback.
  12. **Content & Directory Discovery**: Discovers administrative portals, `.env` configurations, exposed `.git` directories, and sensitive endpoints.
  13. **API & GraphQL Security**: Discovers REST APIs, GraphQL endpoints, introspection query exposure, and OpenAPI/Swagger specifications.
  14. **Subresource Integrity (SRI) & JS Analysis**: Audits `<script>` CDN tags for missing integrity hashes, detects inline sensitive keys, API tokens, and source maps.
  15. **Safe Vulnerability Probing & CVE Intelligence**: Safe XSS reflections, SQL error heuristics, technology version-to-CVE matching with EPSS percentiles and CISA KEV tags.

- **Scope & Target Authorization Gate**: Mandatory authorization verification (`core/authorization.py`) preventing scans of unauthorized infrastructure while supporting pre-approved LAB/DEMO targets.
- **Client & Project Governance**: Structured hierarchy (Organization $\rightarrow$ Client $\rightarrow$ Project $\rightarrow$ Target) with immutable security audit logging.
- **Deterministic Risk & Coverage Separation**: Separates **Security Posture Score** ($0 - 100$) from **Assessment Coverage** ($0 - 100\%$), excluding inconclusive network errors from vulnerability penalties.
- **Retest Verification Workflow**: Database-backed retesting lifecycle with side-by-side technical evidence diffing.
- **Scan Profiles**: Tailored profiles for `QUICK`, `STANDARD`, `DEEP`, `API`, `AUTHENTICATED`, and `MONITORING`.
- **CI/CD Quality Gate**: Dedicated CLI `--ci` mode exiting with code 2 on critical vulnerabilities or posture drops.
- **Multi-Format Reporting**: Generates Executive PDF reports (ReportLab), Full JSON, Normalized CSV, and OASIS SARIF v2.1.0 (for GitHub Security tab integration).

---

## 📐 Mathematical Risk & Scoring Model

### Risk Score Formula (Exposure Metric)
$$\text{Risk Score} = \min\left(100.0, \, 10 \cdot C + 7 \cdot H + 4 \cdot M + 1 \cdot L\right)$$

### Security Posture Score Formula (Defensive Health Metric)
$$\text{Posture Score} = \max\left(0.0, \, 100.0 - \left(25 \cdot C + 15 \cdot H + 8 \cdot M + 2 \cdot L\right)\right)$$

*Where $C$, $H$, $M$, $L$ represent the count of Critical, High, Medium, and Low severity findings respectively.*

---

## 🚀 Quick Start & Installation

### Prerequisites
- Python 3.10 or higher
- PowerShell (Windows) or Bash (Linux/macOS)

### 1. Clone Repository & Setup Virtual Environment (Windows PowerShell)
```powershell
# Navigate to workspace
cd "c:\Users\acer\Videos\vapt project"

# Create virtual environment (optional but recommended)
python -m venv venv
.\venv\Scripts\Activate.ps1

# Install required dependencies
pip install -r requirements.txt
```

### 2. Run Comprehensive Test Suite
```powershell
python -m pytest -q
```
*Expected output: `174 passed in ~25s`*

---

## 💻 CLI Usage

### Launch Full Security Assessment
```powershell
python run.py --target https://example.com --full
```

### Export Multi-Format Reports (JSON, CSV, SARIF, PDF)
```powershell
python run.py --target https://example.com --json --csv --sarif --pdf
```

### Compare Two Assessments (Scan-to-Scan Diff)
```powershell
python run.py --compare 4b5eaede-e63a-4809-a811-0052b02f84e0 ea0a6798-6b0d-4c41-94c2-f27e7adffd3c
```

### Launch Interactive Web Dashboard Server
```powershell
python run.py --server
```
*Open your browser and navigate to: `http://127.0.0.1:5000`*

### Launch with HTTPS (SSL/TLS Enabled)
```powershell
python run.py --server --https
```

---

## 🖥️ Web Dashboard Capabilities

| Route | Page / Feature | Description |
| :--- | :--- | :--- |
| `/` | **Quick Scan Launchpad** | Instant syntax validation, quick assessment launcher, system telemetry. |
| `/dashboard` | **Security Posture Center** | High-level risk score gauge, severity distribution, posture trends. |
| `/history` | **Audit History Archive** | Searchable database of past scans with filtering, rerun, and deletion. |
| `/findings` | **Global Findings Catalog** | Centralized index of all discovered vulnerabilities with OWASP/CWE filters. |
| `/attack-surface` | **Attack Surface Topology** | Visual graph of domains, subdomains, IPs, exposed ports, and APIs. |
| `/remediation` | **Remediation Tracker** | Interactive workflow modal to assign owners, update notes, and resolve findings. |
| `/monitoring` | **Continuous Monitoring** | Recurring security schedules with automated execution intervals. |
| `/compare` | **Scan Comparison Diff** | Visual diff showing score delta, new vulnerabilities, and resolved issues. |

---

## 🔄 DevSecOps CI/CD Integration (GitHub Actions)

Include this framework as an automated security quality gate in your `.github/workflows/security-scan.yml`:

```yaml
name: Continuous Security Assessment

on:
  push:
    branches: [ main ]
  pull_request:
    branches: [ main ]

jobs:
  vapt-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: '3.11'
      - run: pip install -r requirements.txt
      - name: Run Defensive VAPT Assessment
        run: python run.py --target https://your-staging-site.com --sarif --json --pdf
      - name: Upload SARIF to GitHub Security Tab
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: reports/
```

---

## 💼 Resume & Academic Engineering Highlights

- **Lead Architect & Python Engineer:** Engineered an asynchronous, modular Web Application Vulnerability Assessment and Penetration Testing platform compliant with OWASP Top 10 (2021), CWE taxonomies, and OASIS SARIF v2.1.0 specifications.
- **Deterministic Risk Engine:** Designed and implemented mathematical risk and security posture equations that dynamically evaluate exposure scores without relying on stale database state.
- **Intelligent Deduplication & Correlation:** Developed a canonical vulnerability normalizer that hashes target-component-vulnerability tuples via SHA-256 and correlates fingerprinted web components with semantic version CVE ranges.
- **Enterprise-Grade Quality:** Authored a 174-test unit and regression test suite achieving 100% pass rate across network edge cases, SSRF boundaries, WAF classification, and PDF reporting metrics.

---

## 📜 Ethical & Defensive Mandate

> **IMPORTANT**: This framework is engineered strictly for **defensive, authorized security evaluations**. Never execute penetration tests or security scans against targets without documented, explicit authorization from the system owners.

---

## 📄 License
This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
