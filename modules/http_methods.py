"""HTTP Methods and Verb Tampering Security Module for Web VAPT Framework.

Audits supported and enabled HTTP methods (OPTIONS, TRACE, PUT, DELETE, etc.)
and detects Cross-Site Tracing (XST) and dangerous verb enablement.
"""

from __future__ import annotations

import concurrent.futures
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from config import config
from modules.common import (
    Category,
    Confidence,
    FindingScope,
    FindingStatus,
    FindingType,
    ModuleResult,
    Severity,
    create_finding,
    create_module_result,
    create_safe_session,
    get_logger,
    safe_request,
)
from modules.target_validator import normalize_target

logger = get_logger("http_methods")

import uuid
from urllib.parse import urljoin

TESTED_METHODS = ["OPTIONS", "GET", "HEAD", "POST", "PUT", "DELETE", "TRACE", "PATCH", "CONNECT"]


def validate_http_put(
    target_url: str,
    session: Any,
    timeout: float = 4.0,
) -> Optional[Dict[str, Any]]:
    """Probe PUT method safely with a test probe file and verify if it permits arbitrary file write.

    Never creates/overwrites real user data. Only uses a randomized disposable probe filename.
    HTTP 200/201/204 alone produces INCONCLUSIVE unless validated by subsequent readback retrieval.
    """
    probe_id = uuid.uuid4().hex[:8]
    test_filename = f"vapt_put_probe_{probe_id}.txt"
    probe_url = urljoin(target_url, test_filename)
    test_content = f"vapt_write_verification_{probe_id}"

    try:
        put_resp = safe_request(
            "PUT",
            probe_url,
            session=session,
            data=test_content,
            headers={"Content-Type": "text/plain"},
            timeout=int(timeout),
        )
        if put_resp is None:
            return None

        # If server returned 200 (OK), 201 (Created), 204 (No Content)
        if put_resp.status_code in (200, 201, 204):
            # Verify if file is genuinely written by sending a GET request
            get_resp = safe_request("GET", probe_url, session=session, timeout=int(timeout))
            if get_resp is not None and get_resp.status_code == 200 and test_content in get_resp.text:
                # Confirmed arbitrary file write vulnerability with non-destructive cleanup
                try:
                    safe_request("DELETE", probe_url, session=session, timeout=int(timeout))
                except Exception:
                    pass

                return create_finding(
                    title="Unauthenticated Arbitrary File Upload via HTTP PUT",
                    severity=Severity.CRITICAL.value,
                    finding_type=FindingType.VULNERABILITY.value,
                    category=Category.HTTP_METHODS.value,
                    description=(
                        f"The web server permits unauthenticated file creation via the HTTP PUT method. "
                        f"A test file uploaded to '{probe_url}' was successfully retrieved and validated."
                    ),
                    evidence=f"PUT {probe_url} returned HTTP {put_resp.status_code}, verified via subsequent GET request containing probe payload.",
                    recommendation="Disable the HTTP PUT method or enforce strict authentication and write permissions.",
                    owasp="A01:2021-Broken Access Control",
                    cwe="CWE-650",
                    cvss=9.1,
                    confidence=Confidence.HIGH.value,
                    status=FindingStatus.CONFIRMED.value,
                    impact="Full system compromise through arbitrary script or web shell upload.",
                    remediation_effort="LOW",
                )
            else:
                # HTTP status returned 200/201/204 without verifiable write evidence
                return create_finding(
                    title="Potentially Permitted HTTP PUT Method",
                    severity=Severity.INFO.value,
                    finding_type=FindingType.INCONCLUSIVE.value,
                    category=Category.HTTP_METHODS.value,
                    description=(
                        f"The HTTP PUT method returned status code {put_resp.status_code} on '{probe_url}', "
                        "but non-destructive readback verification did not confirm unauthorized resource creation or modification."
                    ),
                    evidence=f"HTTP PUT returned status {put_resp.status_code}, but no non-destructive evidence confirmed unauthorized resource modification.",
                    impact="The HTTP PUT method responded with a success status code during automated probing, but non-destructive testing did not confirm arbitrary resource modification or state change.",
                    recommendation="Verify endpoint authentication requirements and restrict HTTP PUT method.",
                    owasp="A01:2021-Broken Access Control",
                    cwe="CWE-650",
                    cvss=0.0,
                    confidence=Confidence.LOW.value,
                    status=FindingStatus.INCONCLUSIVE.value,
                    validated=False,
                    remediation_effort="LOW",
                )
    except Exception as e:
        logger.debug(f"HTTP PUT validation error: {e}")

    return None


def validate_http_delete(
    target_url: str,
    session: Any,
    timeout: float = 4.0,
) -> Optional[Dict[str, Any]]:
    """Probe DELETE method safely to check if unauthenticated deletion is advertised or permitted.

    Never deletes real user data. A status code of 200/202/204 alone is treated as INCONCLUSIVE.
    """
    probe_id = uuid.uuid4().hex[:8]
    test_filename = f"vapt_delete_probe_{probe_id}.txt"
    probe_url = urljoin(target_url, test_filename)

    try:
        del_resp = safe_request("DELETE", probe_url, session=session, timeout=int(timeout))
        if del_resp is None:
            return None

        # Check for successful response codes (200, 202, 204)
        if del_resp.status_code in (200, 202, 204):
            ct = del_resp.headers.get("Content-Type", "").lower()
            if "text/html" in ct and len(del_resp.text) > 500:
                # Single-page application catch-all or error handler
                return None

            return create_finding(
                title="Potentially Permitted HTTP DELETE Method",
                severity=Severity.INFO.value,
                finding_type=FindingType.INCONCLUSIVE.value,
                category=Category.HTTP_METHODS.value,
                description=(
                    f"The HTTP DELETE method responded with status code {del_resp.status_code} on '{probe_url}', "
                    "but no non-destructive evidence confirmed unauthorized resource deletion."
                ),
                evidence=f"HTTP DELETE returned status {del_resp.status_code}, but no non-destructive evidence confirmed unauthorized resource modification.",
                impact="The HTTP DELETE method responded with a success status code during automated probing, but non-destructive testing did not confirm resource deletion.",
                recommendation="Disable the HTTP DELETE method or enforce strict authentication.",
                owasp="A01:2021-Broken Access Control",
                cwe="CWE-650",
                cvss=0.0,
                confidence=Confidence.LOW.value,
                status=FindingStatus.INCONCLUSIVE.value,
                validated=False,
                remediation_effort="LOW",
            )
    except Exception as e:
        logger.debug(f"HTTP DELETE validation error: {e}")

    return None


def audit_http_methods(target_url: str, session: Optional[Any] = None, timeout: float = 5.0) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Test HTTP methods on target URL and return supported verbs and security findings."""
    data: Dict[str, Any] = {"supported_methods": [], "method_statuses": {}}
    findings: List[Dict[str, Any]] = []
    req_session = session or create_safe_session(timeout=int(timeout))

    # 1. Test OPTIONS method
    options_resp = safe_request("OPTIONS", target_url, session=req_session, timeout=int(timeout))
    allowed_from_options = []
    if options_resp is not None:
        data["method_statuses"]["OPTIONS"] = options_resp.status_code
        allow_hdr = options_resp.headers.get("Allow", "") or options_resp.headers.get("Public", "")
        if allow_hdr:
            allowed_from_options = [m.strip().upper() for m in allow_hdr.split(",") if m.strip()]
            data["allowed_header"] = allowed_from_options

    # 2. Test individual methods concurrently
    def probe_method(method: str):
        if method == "OPTIONS" and options_resp is not None:
            return None
        extra_headers = {}
        if method == "TRACE":
            extra_headers["X-VAPT-Trace-Test"] = "VAPTCrossSiteTracingTest"
        method_timeout = min(int(timeout or 3), 4)
        resp = safe_request(
            method,
            target_url,
            session=req_session,
            timeout=method_timeout,
            headers=extra_headers if extra_headers else None,
        )
        return method, resp

    with concurrent.futures.ThreadPoolExecutor(max_workers=len(TESTED_METHODS)) as executor:
        results = executor.map(probe_method, TESTED_METHODS)

    for item in results:
        if not item:
            continue
        method, resp = item
        if resp is not None:
            data["method_statuses"][method] = resp.status_code
            if resp.status_code not in (405, 501, 400, 403, 404):
                data["supported_methods"].append(method)

            # Special Check: TRACE Method (Cross-Site Tracing)
            if method == "TRACE":
                if resp.status_code == 200 and ("VAPTCrossSiteTracingTest" in resp.text or "message/http" in resp.headers.get("Content-Type", "")):
                    findings.append(
                        create_finding(
                            title="HTTP TRACE / TRACK Method Enabled (Cross-Site Tracing)",
                            severity=Severity.MEDIUM.value,
                            category=Category.HTTP_METHODS.value,
                            description=(
                                "The HTTP TRACE or TRACK method is enabled on the web server. Attackers can leverage Cross-Site "
                                "Tracing (XST) in combination with Cross-Site Scripting (XSS) to steal HttpOnly cookies and authentication tokens."
                            ),
                            evidence=f"TRACE request returned status 200 with echoed headers: {resp.text[:120]}...",
                            recommendation="Disable the TRACE and TRACK methods in your web server configuration (e.g. 'TraceEnable off' in Apache).",
                            owasp="A05:2021-Security Misconfiguration",
                            cwe="CWE-693",
                            cvss=5.3,
                            confidence=Confidence.HIGH.value,
                            impact="Enables bypassing HttpOnly cookie protection via XSS.",
                            remediation_effort="LOW",
                        )
                    )

    # 3. Active PUT / DELETE Verification probes
    put_finding = validate_http_put(target_url, session=req_session, timeout=timeout)
    if put_finding:
        findings.append(put_finding)

    delete_finding = validate_http_delete(target_url, session=req_session, timeout=timeout)
    if delete_finding:
        findings.append(delete_finding)

    # Consolidate allowed methods
    all_allowed = list(set(data["supported_methods"] + allowed_from_options))
    data["all_detected_methods"] = all_allowed

    # Check for excessive methods advertised
    dangerous_verbs = [m for m in all_allowed if m in ("PUT", "DELETE", "TRACE", "CONNECT")]
    if dangerous_verbs and not any(f["title"].startswith("Potentially Insecure HTTP") or "PUT" in f["title"] or "TRACE" in f["title"] for f in findings):
        findings.append(
            create_finding(
                title="Potentially Dangerous HTTP Methods Advertised",
                severity=Severity.LOW.value,
                category=Category.HTTP_METHODS.value,
                description=f"The server advertised support for potentially dangerous HTTP methods: {', '.join(dangerous_verbs)}.",
                evidence=f"Allow Header / Options response: {', '.join(all_allowed)}",
                recommendation="Disable unused HTTP verbs at the web server or reverse proxy level.",
                owasp="A05:2021-Security Misconfiguration",
                cwe="CWE-650",
                cvss=3.7,
                confidence=Confidence.HIGH.value,
                impact="Increases attack surface if backend handlers do not enforce authorization.",
                remediation_effort="LOW",
            )
        )

    return data, findings


def run_http_methods_audit(target: str, timeout: Optional[int] = None) -> Dict[str, Any]:
    """Execute HTTP Methods audit against target."""
    start_time = time.time()
    findings: List[Dict[str, Any]] = []
    errors: List[str] = []
    data: Dict[str, Any] = {}

    normalized_url = normalize_target(target)
    session = create_safe_session(timeout=timeout or config.DEFAULT_TIMEOUT)

    try:
        method_data, method_findings = audit_http_methods(
            normalized_url, session=session, timeout=float(timeout or config.DEFAULT_TIMEOUT)
        )
        data = method_data
        findings.extend(method_findings)
    except Exception as e:
        logger.error(f"HTTP methods audit error: {e}")
        errors.append(f"HTTP methods audit exception: {e}")

    duration = time.time() - start_time
    is_success = bool(data and data.get("method_statuses"))
    if not is_success and not errors:
        diag_err = getattr(session, "last_error", None) or f"HTTP requests to {normalized_url} failed or timed out."
        errors.append(diag_err)

    if is_success:
        mod_status = "SUCCESS" if not errors else "WARNING"
    else:
        mod_status = "FAILED" if not data.get("method_statuses") else "INCONCLUSIVE"

    return create_module_result(
        module_name="HTTP Method Security",
        target=target,
        success=is_success,
        status=mod_status,
        data=data,
        findings=findings,
        errors=errors,
        execution_time_seconds=duration,
    )
