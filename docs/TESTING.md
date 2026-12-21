# Testing Strategy and Test Suite Documentation

## 1. Testing Philosophy

The Web VAPT Framework employs a test-driven approach using `pytest` and `pytest-mock`. All network, socket, and DNS operations are fully mockable so that unit and integration tests run fast, reliably, deterministically, and completely offline without external network dependency.

---

## 2. Test Suite Structure (24 Test Files, 118 Automated Tests)

```text
tests/
├── conftest.py                # Shared fixtures, temporary SQLite test DBs, mock sessions
├── test_target_validator.py   # Syntax, RFC 1123, IP validation, canonical URL parsing
├── test_common.py             # Schema models, Finding dataclass, logging, safe requests
├── test_database.py           # SQLite transactions, CRUD operations, foreign keys, stats
├── test_app.py                # Flask routes, API endpoints, error handlers, middleware
├── test_recon.py              # DNS queries, technology fingerprinting, robots/sitemap
├── test_waf_detector.py       # Cloudflare, AWS WAF, generic 403 blocks, network failures
├── test_subdomain_enum.py     # DNS enumeration, staging environment discovery
├── test_threat_intel.py       # Reverse DNS (PTR), cloud provider categorization, DNSBL
├── test_email_security.py     # SPF record parsing, +all/?all checks, DMARC missing policies
├── test_vdp_auditor.py        # RFC 9116 security.txt parsing, contact directive, expiry
├── test_ssl_checker.py        # Certificate parsing, expiry, hostname mismatch, protocols
├── test_headers_cookies.py    # Security headers (HSTS, CSP, XFO) and cookie flags
├── test_http_methods.py       # Verb tampering, TRACE/XST checks, dangerous verbs
├── test_port_scanner.py       # TCP socket concurrency, service identification
├── test_content_discovery.py  # Sensitive file paths, binary magic byte & soft-404 filtering
├── test_api_auditor.py        # GraphQL introspection verification, Swagger UI discovery
├── test_cms_auditor.py        # WordPress user enum, Spring Boot actuators, Laravel logs
├── test_sri_auditor.py        # CDN script Subresource Integrity hash checks
├── test_js_analyzer.py        # Front-end JS secret extraction & placeholder suppression
├── test_vuln_prober.py        # CORS reflection and HTML comment disclosures
├── test_risk_engine.py        # Deduplication, posture score and risk score math
├── test_report_generator.py   # ReportLab PDF building, XML escaping, document formatting
└── test_scanner.py            # End-to-end multi-stage pipeline orchestration
```

---

## 3. Running Automated Tests

Run the complete test suite:
```bash
python -m pytest
```

Run tests with short traceback:
```bash
python -m pytest --tb=short
```

Run tests for a specific security module (e.g. content discovery):
```bash
python -m pytest tests/test_content_discovery.py -v
```

---

## 4. Key Verification Guarantees

1. **100% Mocked Isolation**: Tests do not make live outbound network calls, ensuring fast, deterministic, repeatable execution.
2. **False Positive Prevention**: Explicit test coverage for binary file responses returning HTML 200, dummy secret suppression, and soft-404 catch-alls.
3. **Failure vs. Vulnerability Distinction**: Tests verify that connection refused and socket timeout errors are logged as operational errors without generating artificial vulnerability findings.
4. **ReportLab XML Payload Robustness**: Tests verify that raw XSS strings and dynamic payloads (`<script>`, `&`, `"`) render in PDF reports without XML parser crashes.
