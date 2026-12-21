"""Common utilities, data structures, and schemas for Web VAPT Framework.

Provides backward-compatible exports from core models, taxonomies, logging,
and safe HTTP request handlers.
"""

from __future__ import annotations

import logging
import sys
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import requests
from config import config

# Core Re-exports for architectural cleanliness and backwards compatibility
from core.exceptions import (
    DatabaseError,
    ModuleExecutionError,
    ReportGenerationError,
    ScopeViolationError,
    TargetValidationError,
    VAPTError,
)
from core.logging_config import get_logger, setup_logger
from core.models import (
    AuthorizationRecord,
    AuthorizationStatus,
    Category,
    ClientRecord,
    Confidence,
    CVEEntry,
    Finding,
    FindingScope,
    FindingStatus,
    FindingType,
    ModuleResult,
    ModuleStatus,
    ProjectRecord,
    RemediationStatus,
    RetestRecord,
    RiskProfile,
    ScanProfile,
    Severity,
    TargetInfo,
)
from core.normalizer import normalize_and_validate_finding, resolve_finding_impact


def create_finding(
    title: str,
    severity: str,
    category: str,
    description: str,
    evidence: str,
    recommendation: str,
    finding_type: Optional[str] = None,
    classification: Optional[str] = None,
    verification_status: Optional[str] = None,
    owasp: Optional[str] = None,
    wstg_id: Optional[str] = None,
    cwe: Optional[str] = None,
    cve: Optional[str] = None,
    cpe: Optional[str] = None,
    cvss: Optional[float] = None,
    cvss_vector: Optional[str] = None,
    epss_score: Optional[float] = None,
    epss_percentile: Optional[float] = None,
    cisa_kev: bool = False,
    confidence: str = Confidence.HIGH.value,
    impact: Optional[str] = None,
    status: Optional[str] = None,
    scope: Optional[str] = None,
    security_control: Optional[str] = None,
    validated: bool = True,
    remediation_effort: str = "LOW",
    source_module: Optional[str] = None,
    source_modules: Optional[Any] = None,
    target: Optional[str] = None,
    affected_component: Optional[str] = None,
) -> Dict[str, Any]:
    """Helper factory function to create a standardized finding dictionary."""
    norm_severity = str(severity).upper()
    if norm_severity not in Severity.__members__:
        norm_severity = Severity.INFO.value

    norm_confidence = str(confidence).upper()
    if norm_confidence not in Confidence.__members__:
        norm_confidence = Confidence.HIGH.value

    # Determine finding type and classification
    if classification:
        norm_classification = str(classification).upper()
        if norm_classification not in FindingType.__members__:
            norm_classification = FindingType.VULNERABILITY.value
        norm_finding_type = norm_classification
    elif finding_type:
        norm_finding_type = str(finding_type).upper()
        if norm_finding_type not in FindingType.__members__:
            norm_finding_type = FindingType.VULNERABILITY.value
        norm_classification = norm_finding_type
    else:
        if norm_severity == Severity.INFO.value:
            norm_finding_type = FindingType.INFORMATIONAL.value
        elif "misconfiguration" in category.lower() or "headers" in category.lower() or "missing" in title.lower():
            norm_finding_type = FindingType.MISCONFIGURATION.value
        else:
            norm_finding_type = FindingType.VULNERABILITY.value
        norm_classification = norm_finding_type

    # Determine verification status
    if verification_status:
        norm_ver_status = str(verification_status).upper()
        if norm_ver_status in FindingStatus.__members__:
            norm_status = norm_ver_status
        else:
            norm_status = FindingStatus.CONFIRMED.value
    elif status:
        if status.upper() in ("OPEN", "CONFIRMED"):
            norm_status = FindingStatus.CONFIRMED.value
        elif status.upper() in FindingStatus.__members__:
            norm_status = status.upper()
        else:
            norm_status = FindingStatus.CONFIRMED.value
    else:
        norm_status = FindingStatus.CONFIRMED.value

    if not scope or str(scope).upper() not in FindingScope.__members__:
        norm_scope = FindingScope.TARGET_DOMAIN.value
    else:
        norm_scope = str(scope).upper()

    if source_modules:
        if isinstance(source_modules, list):
            sources = list(source_modules)
        else:
            sources = [str(source_modules)]
    elif source_module:
        sources = [source_module]
    else:
        sources = []

    resolved_impact = resolve_finding_impact(
        title=title,
        category=category,
        finding_type=norm_finding_type,
        custom_impact=impact,
    )

    finding = Finding(
        title=title,
        severity=norm_severity,
        category=category,
        description=description,
        evidence=evidence or "",
        recommendation=recommendation,
        finding_type=norm_finding_type,
        classification=norm_classification,
        verification_status=norm_status,
        owasp=owasp,
        wstg_id=wstg_id,
        cwe=cwe,
        cve=cve,
        cpe=cpe,
        cvss=cvss,
        cvss_vector=cvss_vector,
        epss_score=epss_score,
        epss_percentile=epss_percentile,
        cisa_kev=cisa_kev,
        confidence=norm_confidence,
        impact=resolved_impact,
        status=norm_status,
        scope=norm_scope,
        security_control=security_control,
        validated=validated,
        remediation_effort=remediation_effort,
        source_modules=sources,
        target=target,
        affected_component=affected_component,
    )
    return finding.to_dict()


def create_module_result(
    module_name: str,
    target: str,
    success: bool = True,
    status: Optional[str] = None,
    data: Optional[Dict[str, Any]] = None,
    findings: Optional[List[Dict[str, Any]]] = None,
    errors: Optional[List[str]] = None,
    warnings: Optional[List[str]] = None,
    execution_time_seconds: float = 0.0,
) -> Dict[str, Any]:
    """Helper factory function to create a standard module result dictionary."""
    if not status:
        if not success and not data:
            mod_status = ModuleStatus.FAILED.value
        elif errors or not success:
            mod_status = ModuleStatus.WARNING.value
        else:
            mod_status = ModuleStatus.SUCCESS.value
    else:
        mod_status = str(status).upper()
        if mod_status not in ModuleStatus.__members__:
            mod_status = ModuleStatus.SUCCESS.value

    result = ModuleResult(
        success=success,
        module_name=module_name,
        target=target,
        status=mod_status,
        data=data or {},
        findings=findings or [],
        errors=errors or [],
        warnings=warnings or [],
        execution_time_seconds=round(execution_time_seconds, 3),
    )
    return result.to_dict()


def create_safe_session(
    timeout: Optional[int] = None,
    verify_ssl: Optional[bool] = None,
    custom_headers: Optional[Dict[str, str]] = None,
) -> requests.Session:
    """Create a configured requests Session with security headers, timeout, and custom User-Agent."""
    session = requests.Session()
    session.headers.update(
        {
            "User-Agent": config.DEFAULT_USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
            "Connection": "close",
        }
    )

    if custom_headers:
        session.headers.update(custom_headers)

    session.verify = config.VERIFY_SSL if verify_ssl is None else verify_ssl
    session.max_redirects = config.MAX_REDIRECTS

    return session


def diagnose_request_exception(e: Exception, url: str) -> str:
    """Classify connection and request exceptions into clear, human-readable diagnostics."""
    if isinstance(e, requests.exceptions.SSLError):
        return f"TLS/SSL handshake failure for {url}: {e}"
    if isinstance(e, requests.exceptions.ConnectTimeout):
        return f"Connection timed out while connecting to {url}"
    if isinstance(e, requests.exceptions.ReadTimeout):
        return f"Read timed out waiting for server response from {url}"
    if isinstance(e, requests.exceptions.TooManyRedirects):
        return f"Too many redirects encountered while requesting {url}"
    if isinstance(e, requests.exceptions.ConnectionError):
        err_str = str(e).lower()
        if "refused" in err_str or "10061" in err_str:
            return f"Connection refused: No service is listening on port at {url}"
        if any(kw in err_str for kw in ("name or service not known", "getaddrinfo failed", "nodename nor servname")):
            return f"DNS resolution failed for {url}: Hostname cannot be resolved"
        return f"Network connection failed to {url}: {e}"
    if isinstance(e, requests.exceptions.HTTPError):
        return f"HTTP protocol error for {url}: {e}"
    return f"HTTP request failed for {url}: {e}"


def safe_request(
    method: str,
    url: str,
    session: Optional[requests.Session] = None,
    timeout: Optional[Any] = None,
    **kwargs: Any,
) -> Optional[requests.Response]:
    """Execute a safe HTTP request with standardized exception handling, diagnostics, and timeouts."""
    req_session = session or create_safe_session()
    req_timeout = timeout if timeout is not None else (config.CONNECT_TIMEOUT, config.READ_TIMEOUT)

    try:
        response = req_session.request(
            method=method.upper(),
            url=url,
            timeout=req_timeout,
            **kwargs,
        )
        setattr(req_session, "last_error", None)
        setattr(req_session, "last_exception", None)
        return response
    except requests.exceptions.RequestException as e:
        diag = diagnose_request_exception(e, url)
        setattr(req_session, "last_error", diag)
        setattr(req_session, "last_exception", e)
        logger = get_logger("safe_request")
        logger.debug(f"HTTP request to {url} failed: {diag}")
        return None


def safe_request_with_diagnostics(
    method: str,
    url: str,
    session: Optional[requests.Session] = None,
    timeout: Optional[Any] = None,
    **kwargs: Any,
) -> Tuple[Optional[requests.Response], Optional[str]]:
    """Execute safe request and return both (response, diagnostic_error_string)."""
    req_session = session or create_safe_session()
    resp = safe_request(method=method, url=url, session=req_session, timeout=timeout, **kwargs)
    err = getattr(req_session, "last_error", None)
    return resp, err

