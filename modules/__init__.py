"""Web VAPT Framework Modules Package.

Provides modular assessment, reconnaissance, vulnerability analysis,
risk scoring, reporting, database integration, threat intelligence, and pipeline orchestration components.
"""

from __future__ import annotations

from modules.api_auditor import run_api_security_audit
from modules.cms_auditor import run_cms_audit
from modules.common import (
    Category,
    Confidence,
    Finding,
    FindingScope,
    FindingStatus,
    FindingType,
    ModuleResult,
    Severity,
    create_finding,
    create_module_result,
    get_logger,
    normalize_and_validate_finding,
    setup_logger,
)
from modules.content_discovery import run_content_discovery
from modules.database_manager import DatabaseManager, db_manager
from modules.email_security import run_email_security_audit
from modules.headers_cookies import run_headers_and_cookies_audit
from modules.http_methods import run_http_methods_audit
from modules.js_analyzer import run_js_analysis
from modules.port_scanner import run_port_scan
from modules.recon import run_reconnaissance
from modules.report_generator import generate_pdf_report
from modules.risk_engine import calculate_risk_profile, deduplicate_findings
from modules.scanner import execute_pipeline, run_assessment_async
from modules.sri_auditor import run_sri_audit
from modules.ssl_checker import run_ssl_audit
from modules.subdomain_enum import run_subdomain_enumeration
from modules.target_validator import is_valid_target, normalize_target, validate_target
from modules.threat_intel import run_threat_intelligence
from modules.vdp_auditor import run_vdp_audit
from modules.vuln_prober import run_vulnerability_probe
from modules.waf_detector import run_waf_detection

__all__ = [
    "Category",
    "Confidence",
    "Finding",
    "FindingScope",
    "FindingStatus",
    "FindingType",
    "ModuleResult",
    "Severity",
    "create_finding",
    "create_module_result",
    "normalize_and_validate_finding",
    "get_logger",
    "setup_logger",
    "is_valid_target",
    "normalize_target",
    "validate_target",
    "DatabaseManager",
    "db_manager",
    "run_reconnaissance",
    "run_waf_detection",
    "run_subdomain_enumeration",
    "run_threat_intelligence",
    "run_email_security_audit",
    "run_vdp_audit",
    "run_ssl_audit",
    "run_headers_and_cookies_audit",
    "run_http_methods_audit",
    "run_port_scan",
    "run_content_discovery",
    "run_api_security_audit",
    "run_cms_audit",
    "run_sri_audit",
    "run_js_analysis",
    "run_vulnerability_probe",
    "calculate_risk_profile",
    "deduplicate_findings",
    "generate_pdf_report",
    "execute_pipeline",
    "run_assessment_async",
]
