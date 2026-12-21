# Web VAPT Framework Changelog

## [2.1.0] - External Attack Surface Integration & Production Hardening

### Added
- **External Attack Surface Map Data Integration**: Multi-tier aggregation combining Reconnaissance DNS (A, AAAA, CNAME, MX), Subdomain Enumeration, verified TCP socket Port Scanning, Technology Fingerprinting, and Content/API Endpoint discovery.
- **Node Provenance & Technical Evidence**: Every attack surface entity records source module, hostname, IP, port, service, protocol, evidence snippet, and verification status.
- **Graceful Module Execution Statuses**: UI summary cards dynamically display `"No verified data"` when modules fail or are omitted rather than converting missing data to misleading zeros.
- **Synchronized ReportLab PDF Snapshot**: Assessment PDF reports include an "External Attack Surface & Asset Topology" section directly from the shared assessment snapshot.
- **Regression Test Suite**: Added 10 new regression test cases in `tests/test_attack_surface.py` covering DNS records, subdomains, open ports, zero ports, failed scanner handling, deduplication, and scope consistency.

### Changed
- **WAF Absence Finding Classification**: Refined missing WAF findings from `VULNERABILITY` to `SECURITY_CONTROL_GAP` with `OBSERVED` verification status.
- **Scope & Hierarchy Normalization**: Properly segregates apex domain (e.g., `owasp-juice.shop` in `domains`) from target subdomains (e.g., `demo.owasp-juice.shop` in `subdomains`) and handles IP targets cleanly.
- **Total Test Suite**: Expanded test coverage to 157 passing automated unit and integration tests.

---

## [2.0.0] - Evolution to Authorized Industrial Platform

### Added
- **Pre-Scan Authorization Gate**: Formal client target authorization system (`core/authorization.py`) with pre-approved LAB/DEMO mode support.
- **Client & Project Governance Hierarchy**: Organization $\rightarrow$ Client $\rightarrow$ Project $\rightarrow$ Target management (`core/client_manager.py`).
- **OWASP WSTG v4.2 & Defensive Controls**: Direct cross-referencing of every finding to OWASP WSTG test IDs and specific defensive security controls.
- **EPSS & CISA KEV Threat Intelligence**: Integrated Exploit Prediction Scoring System percentiles and CISA Known Exploited Vulnerability detection in `modules/cve_lookup.py`.
- **OpenAPI / Swagger Ingestion**: Automated schema inspection and endpoint extraction in `modules/api_auditor.py`.
- **Safe Authenticated Assessment**: Session cookie, Bearer token, and custom header injection with strict credential masking in `core/auth_context.py`.
- **Retest Verification Workflow**: Database-backed retesting lifecycle (`retests` table) with before/after evidence diffing.
- **Security Audit Logging**: Immutable event ledger (`audit_logs` table) recording scan starts, completions, scope changes, and revocations.
- **Scan Profiles**: Added `QUICK`, `STANDARD`, `DEEP`, `API`, `AUTHENTICATED`, and `MONITORING` scan profiles.
- **CI/CD Quality Gate**: Command-line `--ci` mode with configurable `--min-score` threshold exiting with code 2 on security failures.
- **Module Launcher**: Added `web_vapt` package entrypoint (`python -m web_vapt`).

### Changed
- **Deterministic Posture & Coverage Separation**: Separated **Security Posture Score** ($0 - 100$) from **Assessment Coverage** ($0 - 100\%$).
- **False Positive Elimination**: Network timeouts, 503 errors, and TLS handshake failures are recorded as `INCONCLUSIVE` execution logs rather than false "missing security control" findings.
- **Database Schema Upgrades**: Migrations for `organizations`, `clients`, `projects`, `authorizations`, `retests`, and `audit_logs` with WAL mode.
- **PDF Report Enhancements**: ReportLab generator updated with Scope Authorization, Assessment Methodology, EPSS/KEV indicators, and WSTG mapping.
- **Test Suite**: Expanded test coverage with 147 automated unit and integration tests.
