"""Assessment Pipeline Orchestrator and Scanner Engine for Web VAPT Framework.

Coordinates multi-stage vulnerability scans, executes security modules with fault isolation,
correlates CVE intelligence, maps external attack surface, persists records, and generates
executive PDF, JSON, CSV, and SARIF export reports.
"""

from __future__ import annotations

import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from config import config
from core.deduplication import deduplicate_findings
from core.logging_config import get_logger
from core.models import ModuleResult, TargetInfo
from core.normalizer import normalize_and_validate_finding
from core.risk_engine import calculate_risk_profile
from core.validators import normalize_target, validate_target
from exports.csv_exporter import export_assessment_csv
from exports.json_exporter import export_assessment_json
from exports.sarif_exporter import export_assessment_sarif
from modules.api_auditor import run_api_security_audit
from modules.attack_surface import build_attack_surface
from modules.cms_auditor import run_cms_audit
from modules.content_discovery import run_content_discovery
from modules.cve_lookup import correlate_technologies_with_cves
from modules.database_manager import db_manager
from modules.email_security import run_email_security_audit
from modules.headers_cookies import run_headers_and_cookies_audit
from modules.http_methods import run_http_methods_audit
from modules.js_analyzer import run_js_analysis
from modules.port_scanner import run_port_scan
from modules.recon import run_reconnaissance
from modules.report_generator import generate_pdf_report
from modules.sri_auditor import run_sri_audit
from modules.ssl_checker import run_ssl_audit
from modules.subdomain_enum import run_subdomain_enumeration
from modules.threat_intel import run_threat_intelligence
from modules.vdp_auditor import run_vdp_audit
from modules.vuln_prober import run_vulnerability_probe
from modules.waf_detector import run_waf_detection

logger = get_logger("scanner")


def execute_pipeline(
    assessment_id: str,
    target: str,
    options: Optional[Dict[str, Any]] = None,
    progress_callback: Optional[Callable[[str, str], None]] = None,
) -> Dict[str, Any]:
    """Execute the multi-stage security assessment pipeline with full fault isolation and scope governance.

    Args:
        assessment_id: Unique UUID of the assessment
        target: Target URL, hostname, or IP address
        options: Custom scan options (timeouts, port range, scan_profile, auth context, etc.)
        progress_callback: Optional callback receiving (stage_name, message)

    Returns:
        Summary dictionary of the completed assessment.
    """
    opts = options or {}
    timeout = opts.get("timeout", config.DEFAULT_TIMEOUT)
    ports = opts.get("ports", config.DEFAULT_PORT_RANGE)
    profile = str(opts.get("profile", opts.get("scan_profile", "STANDARD"))).upper()

    def notify(stage: str, msg: str):
        logger.info(f"[{assessment_id[:8]}] [{stage}] {msg}")
        if progress_callback:
            try:
                progress_callback(stage, msg)
            except Exception:
                pass

    notify("INIT", f"Beginning assessment against target: {target} (Profile: {profile})")

    # Canonical target normalization
    normalized_url = normalize_target(target)

    # 1. Authorization & Scope Governance Pre-Check
    from core.authorization import verify_target_authorization
    is_auth, auth_reason, auth_record = verify_target_authorization(
        normalized_url,
        allow_lab_mode=opts.get("allow_lab_mode", True),
    )

    if not is_auth:
        logger.warning(f"Scan aborted for target {normalized_url}: {auth_reason}")
        notify("ABORT", f"Authorization check failed: {auth_reason}")
        db_manager.create_assessment(
            target=target,
            normalized_url=normalized_url,
            options=opts,
            assessment_id=assessment_id,
        )
        db_manager.update_assessment(
            assessment_id,
            status="FAILED",
            end_time=datetime.now(timezone.utc).isoformat(),
            assessment_status="UNAUTHORIZED",
            security_score=0.0,
            assessment_coverage=0.0,
        )
        db_manager.log_audit_event(
            event_type="ASSESSMENT_ABORTED_UNAUTHORIZED",
            message=f"Assessment blocked for {normalized_url}: {auth_reason}",
            level="WARNING",
            assessment_id=assessment_id,
            details={"target": target, "reason": auth_reason},
        )
        return {
            "id": assessment_id,
            "target": target,
            "status": "FAILED",
            "error": auth_reason,
            "security_score": 0.0,
            "assessment_coverage": 0.0,
        }

    # Ensure assessment record exists in database
    if not db_manager.get_assessment(assessment_id):
        db_manager.create_assessment(
            target=target,
            normalized_url=normalized_url,
            options=opts,
            assessment_id=assessment_id,
        )

    # Mark assessment as RUNNING
    auth_id = auth_record.get("authorization_id") if auth_record else None
    db_manager.update_assessment(
        assessment_id,
        status="RUNNING",
        authorization_id=auth_id,
        scan_profile=profile,
    )
    db_manager.log_audit_event(
        event_type="ASSESSMENT_STARTED",
        message=f"Started {profile} assessment for {normalized_url}",
        assessment_id=assessment_id,
        details={"profile": profile, "target": normalized_url},
    )

    all_findings: List[Dict[str, Any]] = []
    module_records: List[Dict[str, Any]] = []
    detected_technologies: List[Dict[str, Any]] = []

    # Definition of pipeline stages
    all_stages = [
        (
            "Reconnaissance & OSINT",
            lambda: run_reconnaissance(normalized_url, timeout=timeout),
            ["QUICK", "STANDARD", "DEEP", "API", "AUTHENTICATED", "MONITORING"],
        ),
        (
            "WAF & Perimeter Defense",
            lambda: run_waf_detection(normalized_url, timeout=timeout),
            ["QUICK", "STANDARD", "DEEP", "API", "AUTHENTICATED", "MONITORING"],
        ),
        (
            "Subdomain Enumeration",
            lambda: run_subdomain_enumeration(normalized_url, timeout=timeout),
            ["STANDARD", "DEEP"],
        ),
        (
            "Threat Intelligence & Reputation",
            lambda: run_threat_intelligence(normalized_url, timeout=timeout),
            ["STANDARD", "DEEP", "MONITORING"],
        ),
        (
            "Email Security & Anti-Spoofing",
            lambda: run_email_security_audit(normalized_url, timeout=timeout),
            ["STANDARD", "DEEP"],
        ),
        (
            "RFC 9116 & Security Policy Audit",
            lambda: run_vdp_audit(normalized_url, timeout=timeout),
            ["STANDARD", "DEEP"],
        ),
        (
            "SSL/TLS Configuration",
            lambda: run_ssl_audit(normalized_url, timeout=timeout),
            ["QUICK", "STANDARD", "DEEP", "API", "AUTHENTICATED", "MONITORING"],
        ),
        (
            "Security Headers & Cookies",
            lambda: run_headers_and_cookies_audit(normalized_url, timeout=timeout),
            ["QUICK", "STANDARD", "DEEP", "API", "AUTHENTICATED", "MONITORING"],
        ),
        (
            "HTTP Method Security",
            lambda: run_http_methods_audit(normalized_url, timeout=timeout),
            ["QUICK", "STANDARD", "DEEP", "API", "AUTHENTICATED"],
        ),
        (
            "Port & Service Discovery",
            lambda: run_port_scan(normalized_url, port_range=ports, timeout=timeout),
            ["STANDARD", "DEEP"],
        ),
        (
            "Content & Directory Discovery",
            lambda: run_content_discovery(normalized_url, timeout=timeout),
            ["STANDARD", "DEEP"],
        ),
        (
            "API & GraphQL Security",
            lambda: run_api_security_audit(normalized_url, timeout=timeout),
            ["QUICK", "STANDARD", "DEEP", "API", "AUTHENTICATED"],
        ),
        (
            "CMS & Framework Security",
            lambda: run_cms_audit(normalized_url, timeout=timeout),
            ["STANDARD", "DEEP"],
        ),
        (
            "Subresource Integrity (SRI) Audit",
            lambda: run_sri_audit(normalized_url, timeout=timeout),
            ["STANDARD", "DEEP", "AUTHENTICATED"],
        ),
        (
            "Client-Side JavaScript Analysis",
            lambda: run_js_analysis(normalized_url, timeout=timeout),
            ["STANDARD", "DEEP", "AUTHENTICATED"],
        ),
        (
            "Safe Vulnerability Probing",
            lambda: run_vulnerability_probe(normalized_url, timeout=timeout),
            ["QUICK", "STANDARD", "DEEP", "API", "AUTHENTICATED"],
        ),
    ]

    # Filter applicable stages based on active scan profile
    stages = [(name, func) for name, func, applicable_profiles in all_stages if profile in applicable_profiles or profile == "STANDARD"]

    for stage_name, stage_func in stages:
        notify(stage_name, f"Executing security audit stage: {stage_name}...")
        try:
            mod_result = stage_func()
            errors = mod_result.get("errors", [])
            warnings = mod_result.get("warnings", [])

            status = mod_result.get("status")
            if not status:
                if not mod_result.get("success"):
                    status = "FAILED" if not mod_result.get("data") else "WARNING"
                elif errors:
                    status = "WARNING"
                else:
                    status = "SUCCESS"

            duration = mod_result.get("execution_time_seconds", 0.0)
            data = mod_result.get("data", {})
            raw_findings = mod_result.get("findings", [])

            # Extract detected technologies for CVE correlation
            if "technologies" in data and isinstance(data["technologies"], list):
                for t in data["technologies"]:
                    if isinstance(t, dict):
                        detected_technologies.append(t)
                    elif isinstance(t, str):
                        detected_technologies.append({"name": t, "category": "General"})

            # Central finding normalization and evidence validation
            validated_stage_findings = []
            for f in raw_findings:
                norm_f = normalize_and_validate_finding(
                    f, source_module=stage_name, target_host=normalized_url
                )
                validated_stage_findings.append(norm_f)
                all_findings.append(norm_f)

            module_records.append({
                "module_name": stage_name,
                "status": status,
                "duration_seconds": duration,
                "data": data,
                "errors": errors,
                "warnings": warnings,
            })

            # Persist module execution trace in database
            db_manager.save_module_result(
                assessment_id=assessment_id,
                module_name=stage_name,
                status=status,
                duration_seconds=duration,
                data=data,
                errors=errors,
                warnings=warnings,
            )
            notify(stage_name, f"Stage completed in {duration:.2f}s ({len(validated_stage_findings)} findings)")

        except Exception as e:
            logger.error(f"Module {stage_name} failed with unhandled error: {e}", exc_info=True)
            db_manager.save_module_result(
                assessment_id=assessment_id,
                module_name=stage_name,
                status="FAILED",
                duration_seconds=0.0,
                data={},
                errors=[str(e)],
            )
            module_records.append({
                "module_name": stage_name,
                "status": "FAILED",
                "duration_seconds": 0.0,
                "data": {},
                "errors": [str(e)],
            })
            notify(stage_name, f"Stage failed: {e}")

    # Stage: CVE Correlation & Intelligence
    notify("CVE_CORRELATION", "Correlating detected technologies with CVE database...")
    try:
        cves, cve_findings = correlate_technologies_with_cves(detected_technologies)
        for cf in cve_findings:
            norm_cf = normalize_and_validate_finding(
                cf, source_module="CVE Correlation Engine", target_host=normalized_url
            )
            all_findings.append(norm_cf)
        notify("CVE_CORRELATION", f"CVE correlation complete ({len(cves)} potential matches)")
    except Exception as e:
        logger.debug(f"CVE correlation exception: {e}")

    # Stage: Attack Surface Mapping
    notify("ATTACK_SURFACE", "Synthesizing external attack surface topology...")
    attack_surface_data = build_attack_surface(normalized_url, module_records, all_findings)
    db_manager.save_attack_surface(assessment_id, attack_surface_data)

    # Risk Engine Calculation & Deduplication
    notify("RISK_ENGINE", "Calculating risk posture score, coverage, and aggregating findings...")
    risk_profile = calculate_risk_profile(all_findings, module_results=module_records)
    deduped_findings = risk_profile["deduplicated_findings"]

    # Persist deduplicated findings batch in database
    db_manager.save_findings_batch(assessment_id, deduped_findings)

    # Fetch updated assessment record
    assessment_record = db_manager.get_assessment(assessment_id) or {}
    assessment_record.update({
        "status": "COMPLETED",
        "end_time": datetime.now(timezone.utc).isoformat(),
        "risk_level": risk_profile["risk_level"],
        "risk_score": risk_profile["risk_score"],
        "security_score": risk_profile["security_score"],
        "assessment_coverage": risk_profile["assessment_coverage"],
        "assessment_status": risk_profile["assessment_status"],
        "assessment_confidence": risk_profile.get("assessment_confidence", "HIGH"),
        "assessment_warning": risk_profile.get("assessment_warning"),
        "total_findings": risk_profile["total_findings"],
        "critical_count": risk_profile["critical_count"],
        "high_count": risk_profile["high_count"],
        "medium_count": risk_profile["medium_count"],
        "low_count": risk_profile["low_count"],
        "info_count": risk_profile["info_count"],
    })

    # Generate PDF Report
    pdf_path = None
    try:
        notify("REPORT", "Generating executive PDF vulnerability assessment report...")
        pdf_path = generate_pdf_report(
            assessment=assessment_record,
            findings=deduped_findings,
            modules=module_records,
            attack_surface=attack_surface_data,
        )
        assessment_record["report_path"] = pdf_path
        notify("REPORT", f"Report successfully generated at: {pdf_path}")
    except Exception as e:
        logger.error(f"PDF report generation failed: {e}")
        notify("REPORT", f"PDF generation warning: {e}")

    # Generate JSON, CSV, and SARIF Exports
    try:
        export_assessment_json(assessment_record, deduped_findings, module_records, attack_surface_data)
        export_assessment_csv(assessment_record, deduped_findings)
        export_assessment_sarif(assessment_record, deduped_findings)
    except Exception as e:
        logger.debug(f"Export generation notice: {e}")

    # Update final assessment status in database
    db_manager.update_assessment(
        assessment_id,
        status="COMPLETED",
        end_time=assessment_record["end_time"],
        risk_level=risk_profile["risk_level"],
        risk_score=risk_profile["risk_score"],
        security_score=risk_profile["security_score"],
        assessment_coverage=risk_profile["assessment_coverage"],
        assessment_status=risk_profile["assessment_status"],
        assessment_confidence=risk_profile.get("assessment_confidence", "HIGH"),
        assessment_warning=risk_profile.get("assessment_warning"),
        total_findings=risk_profile["total_findings"],
        critical_count=risk_profile["critical_count"],
        high_count=risk_profile["high_count"],
        medium_count=risk_profile["medium_count"],
        low_count=risk_profile["low_count"],
        info_count=risk_profile["info_count"],
        report_path=pdf_path,
    )

    db_manager.log_audit_event(
        event_type="ASSESSMENT_COMPLETED",
        message=f"Assessment completed: Posture {risk_profile['security_score']}/100, Coverage {risk_profile['assessment_coverage']}%",
        assessment_id=assessment_id,
        details={
            "score": risk_profile["security_score"],
            "coverage": risk_profile["assessment_coverage"],
            "total_findings": risk_profile["total_findings"],
        },
    )

    notify(
        "FINISH",
        f"Assessment complete! Security Posture: {risk_profile['security_score']}/100, Coverage: {risk_profile['assessment_coverage']}%, Risk: {risk_profile['risk_level']}",
    )
    return assessment_record


def run_assessment_async(
    assessment_id: str,
    target: str,
    options: Optional[Dict[str, Any]] = None,
) -> threading.Thread:
    """Launch the assessment pipeline in a background daemon thread."""
    thread = threading.Thread(
        target=execute_pipeline,
        args=(assessment_id, target, options),
        daemon=True,
    )
    thread.start()
    return thread
