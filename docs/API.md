# Web VAPT Framework REST API Documentation

The Web VAPT Framework exposes a RESTful JSON API for DevSecOps automation, CI/CD pipelines, and web integrations.

---

## 1. System Health & Stats

### `GET /api/health`
Checks framework runtime status and database connectivity.
- **Response 200 OK**:
  ```json
  {
    "status": "healthy",
    "framework": "Web VAPT Framework",
    "version": "2.0.0",
    "database": "connected",
    "timestamp": "2026-09-01T20:00:00Z"
  }
  ```

### `GET /api/stats`
Returns aggregated assessment metrics, active scan counts, average security score, average coverage, and remediation status.
- **Response 200 OK**:
  ```json
  {
    "success": true,
    "stats": {
      "total_scans": 12,
      "completed_scans": 10,
      "running_scans": 0,
      "failed_scans": 2,
      "avg_security_score": 88.5,
      "avg_assessment_coverage": 100.0,
      "open_findings": 4,
      "resolved_findings": 8
    }
  }
  ```

---

## 2. Target Validation & Assessment Execution

### `POST /api/target/validate`
Validates a target syntax and resolves canonical properties.
- **Request JSON**: `{"target": "https://example.com", "check_dns": true}`
- **Response 200 OK**:
  ```json
  {
    "is_valid": true,
    "normalized_url": "https://example.com",
    "hostname": "example.com",
    "scheme": "https",
    "port": 443
  }
  ```

### `POST /scan/start`
Launches an asynchronous security assessment pipeline.
- **Request Form / JSON**:
  ```json
  {
    "target": "https://example.com",
    "profile": "STANDARD",
    "ports": "80,443,8080",
    "timeout": 10
  }
  ```
- **Response 200 / Redirect**: Returns created `assessment_id`.

### `GET /api/assessment/<assessment_id>/status`
Polls live assessment execution status.
- **Response 200 OK**:
  ```json
  {
    "id": "ea0a6798-6b0d-4c41-94c2-f27e7adffd3c",
    "status": "COMPLETED",
    "risk_level": "MEDIUM",
    "security_score": 85.0,
    "total_findings": 3,
    "critical_count": 0,
    "high_count": 0,
    "medium_count": 1,
    "low_count": 2,
    "info_count": 0,
    "report_available": true
  }
  ```

---

## 3. Governance & Retesting APIs

### `GET /api/authorizations` | `POST /api/authorizations`
List all target authorizations or register a new authorized assessment window.

### `POST /api/authorizations/<auth_id>/revoke`
Revokes an existing active authorization.

### `GET /api/clients` | `POST /api/clients`
List all client entities or create a new client record.

### `GET /api/projects` | `POST /api/projects`
List projects (optionally filtered by `?client_id=...`) or create a new project.

### `POST /api/retest`
Records retesting verification results for a remediation finding fingerprint.
- **Request JSON**:
  ```json
  {
    "finding_fingerprint": "a1b2c3d4e5f6",
    "assessment_id": "ea0a6798-6b0d-4c41-94c2-f27e7adffd3c",
    "status": "VERIFIED",
    "previous_evidence": "Vulnerable component detected",
    "new_evidence": "Component patched. HTTP 404 response.",
    "notes": "Verified in staging."
  }
  ```

### `GET /api/audit-logs`
Retrieves recent immutable security audit logs.
