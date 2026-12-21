# Web VAPT Framework Configuration Guide

## 1. Environment Configuration (`.env`)
Configuration is managed dynamically via `config.py` and `.env` variables:

```ini
# Flask Web Server
FLASK_HOST=127.0.0.1
FLASK_PORT=5000
FLASK_DEBUG=False
SECRET_KEY=change-to-a-secure-random-secret-key-in-production

# Assessment Defaults
DEFAULT_TIMEOUT=10
DEFAULT_PORT_RANGE=80,443,8080,8443,3000,5000,8000,8888
MAX_PORTS_LIMIT=100
MAX_SUBDOMAINS_LIMIT=50

# Scan Profiles
DEFAULT_SCAN_PROFILE=STANDARD  # QUICK, STANDARD, DEEP, API, AUTHENTICATED
ALLOW_LAB_MODE=True            # Set False in production to require signed authorizations
```

---

## 2. Scan Profiles Matrix

| Profile | Target Use Case | Modules Executed | Estimated Duration |
| :--- | :--- | :--- | :--- |
| `QUICK` | Rapid perimeter check & pre-commit validation. | Recon, Headers/Cookies, SSL, WAF, API docs, Vuln Probe. | ~5–15s |
| `STANDARD` | Default authorized penetration test. | All 15 modules with standard wordlists. | ~30–60s |
| `DEEP` | Comprehensive audit with deep crawls and port scans. | All 15 modules with extended wordlists & ports. | ~1–3 min |
| `API` | Dedicated REST/GraphQL API evaluation. | API documentation, GraphQL introspection, OpenAPI schemas, headers. | ~10–25s |
| `AUTHENTICATED` | In-session assessment with session cookies or bearer tokens. | API, SRI, JS Analysis, headers, and endpoints under session context. | ~20–40s |
| `MONITORING` | Continuous drift detection. | Recon, Threat Intel, SSL, Headers, WAF. | ~10–20s |
