"""Web Application Entry Point and Flask API for Web VAPT Framework.

Provides the web dashboard, real-time target validation API, scan launchpad,
findings catalog, attack surface mapping, remediation tracker, continuous monitoring,
comparative diff viewer, and multi-format report exports (PDF, JSON, CSV, SARIF).
"""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from flask import (
    Flask,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)
from werkzeug.exceptions import HTTPException

from config import config
from core.logging_config import get_logger
from exports.csv_exporter import export_assessment_csv
from exports.json_exporter import export_assessment_json
from exports.sarif_exporter import export_assessment_sarif
from modules.attack_surface import build_attack_surface
from modules.database_manager import db_manager
from modules.report_generator import generate_pdf_report
from modules.scanner import run_assessment_async
from modules.security_monitor import compare_assessments
from modules.target_validator import validate_target

logger = get_logger("app")


def create_app(test_config: Optional[Dict[str, Any]] = None) -> Flask:
    """Application factory for Flask."""
    app = Flask(
        __name__,
        template_folder=str(config.TEMPLATES_DIR),
        static_folder=str(config.STATIC_DIR),
    )

    app.config.update(
        SECRET_KEY=config.SECRET_KEY,
        DEBUG=config.FLASK_DEBUG,
    )

    if test_config:
        app.config.update(test_config)

    # Security Headers Middleware
    @app.after_request
    def set_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com https://cdn.jsdelivr.net; "
            "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "img-src 'self' data: https:;"
        )
        return response

    # -------------------------------------------------------------
    # Page Routes
    # -------------------------------------------------------------
    @app.route("/", methods=["GET"])
    def index():
        """Render the home page with quick scan launcher and recent scans."""
        stats = db_manager.get_system_stats()
        recent_scans = db_manager.list_assessments(limit=5)
        return render_template("index.html", stats=stats, recent_scans=recent_scans)

    @app.route("/dashboard", methods=["GET"])
    def dashboard():
        """Render security posture dashboard."""
        stats = db_manager.get_system_stats()
        recent_scans = db_manager.list_assessments(limit=10)
        return render_template("dashboard.html", stats=stats, scans=recent_scans)

    @app.route("/scan", methods=["GET"])
    def scan_page():
        """Render dedicated scan launch page."""
        return render_template("scan.html")

    @app.route("/scan/start", methods=["POST"])
    def start_scan():
        """Initiate target validation and launch asynchronous security assessment."""
        target_raw = request.form.get("target") or ""
        ports_raw = request.form.get("ports") or config.DEFAULT_PORT_RANGE
        timeout_raw = request.form.get("timeout") or config.DEFAULT_TIMEOUT

        if not target_raw and request.is_json:
            json_data = request.json or {}
            target_raw = json_data.get("target", "")
            ports_raw = json_data.get("ports", config.DEFAULT_PORT_RANGE)
            timeout_raw = json_data.get("timeout", config.DEFAULT_TIMEOUT)

        val_result = validate_target(target_raw, check_dns=False)
        if not val_result.get("is_valid"):
            if request.is_json or request.headers.get("Accept") == "application/json":
                return jsonify({"success": False, "error": val_result.get("reason")}), 400
            return render_template(
                "error.html",
                error_title="Target Validation Error",
                error_message=val_result.get("reason", "The specified target format is invalid."),
            ), 400

        try:
            timeout_val = int(timeout_raw)
        except (ValueError, TypeError):
            timeout_val = config.DEFAULT_TIMEOUT

        normalized_url = val_result["normalized_url"]
        options = {
            "ports": str(ports_raw),
            "timeout": timeout_val,
            "port_scan": True,
            "ssl_check": True,
            "headers_check": True,
        }

        assessment_id = db_manager.create_assessment(
            target=target_raw,
            normalized_url=normalized_url,
            options=options,
        )

        run_assessment_async(
            assessment_id=assessment_id,
            target=normalized_url,
            options=options,
        )

        if request.is_json or request.headers.get("Accept") == "application/json":
            return jsonify({
                "success": True,
                "assessment_id": assessment_id,
                "target": normalized_url,
                "status": "RUNNING",
            }), 201

        return redirect(url_for("view_assessment", assessment_id=assessment_id))

    @app.route("/assessment/<assessment_id>", methods=["GET"])
    def view_assessment(assessment_id: str):
        """View specific assessment details, metrics, findings, and module logs."""
        assessment = db_manager.get_assessment(assessment_id)
        if not assessment:
            return render_template(
                "error.html",
                error_title="Assessment Not Found",
                error_message=f"No assessment record found with ID '{assessment_id}'.",
            ), 404

        findings = db_manager.get_findings(assessment_id)
        module_results = db_manager.get_module_results(assessment_id)

        return render_template(
            "result.html",
            assessment=assessment,
            findings=findings,
            modules=module_results,
        )

    @app.route("/findings", methods=["GET"])
    def findings_page():
        """Render global findings catalog across all scans."""
        severity = request.args.get("severity")
        category = request.args.get("category")
        search = request.args.get("search")
        findings = db_manager.list_all_findings(
            limit=100, severity=severity, category=category, search=search
        )
        return render_template(
            "findings.html",
            findings=findings,
            severity_filter=severity,
            category_filter=category,
            search_query=search,
        )

    @app.route("/attack-surface", methods=["GET"])
    @app.route("/attack-surface/<assessment_id>", methods=["GET"])
    def attack_surface_page(assessment_id: Optional[str] = None):
        """Render external attack surface map."""
        surface_data = None
        target_assessment = None
        if assessment_id:
            target_assessment = db_manager.get_assessment(assessment_id)
            surface_data = db_manager.get_attack_surface(assessment_id)
        else:
            latest_scans = db_manager.list_assessments(limit=1, status="COMPLETED")
            if latest_scans:
                target_assessment = latest_scans[0]
                assessment_id = target_assessment["id"]
                surface_data = db_manager.get_attack_surface(assessment_id)

        # Ensure surface data is synthesized and up-to-date with stored module results
        if target_assessment and assessment_id:
            module_results = db_manager.get_module_results(assessment_id)
            if module_results:
                findings = db_manager.get_findings(assessment_id)
                rebuilt_surface = build_attack_surface(
                    target=target_assessment.get("normalized_url") or target_assessment.get("target"),
                    module_records=module_results,
                    findings=findings,
                )
                db_manager.save_attack_surface(assessment_id, rebuilt_surface)
                surface_data = rebuilt_surface
            elif not surface_data:
                surface_data = db_manager.get_attack_surface(assessment_id)

        return render_template(
            "attack_surface.html",
            attack_surface=surface_data,
            assessment_id=assessment_id,
        )

    @app.route("/remediation", methods=["GET"])
    def remediation_page():
        """Render remediation lifecycle tracker."""
        status_filter = request.args.get("status")
        items = db_manager.list_remediation_items(status=status_filter)
        return render_template(
            "remediation.html",
            remediation_items=items,
            status_filter=status_filter,
        )

    @app.route("/remediation/update", methods=["POST"])
    def update_remediation():
        """Update finding remediation status via form submission."""
        fp = request.form.get("finding_fingerprint", "")
        status = request.form.get("status", "OPEN")
        owner = request.form.get("owner")
        notes = request.form.get("notes")

        if fp:
            db_manager.update_remediation_status(
                finding_fingerprint=fp,
                status=status,
                owner=owner,
                notes=notes,
            )
        return redirect(url_for("remediation_page"))

    @app.route("/monitoring", methods=["GET"])
    def monitoring_page():
        """Render continuous security monitoring schedules."""
        schedules = db_manager.list_monitoring_schedules()
        return render_template("monitoring.html", schedules=schedules)

    @app.route("/monitoring/create", methods=["POST"])
    def create_monitoring():
        """Create new continuous monitoring schedule."""
        target = request.form.get("target", "")
        interval = int(request.form.get("interval_minutes", 1440))
        ports = request.form.get("ports", config.DEFAULT_PORT_RANGE)

        if target:
            db_manager.create_monitoring_schedule(
                target=target,
                interval_minutes=interval,
                options={"ports": ports},
            )
        return redirect(url_for("monitoring_page"))

    @app.route("/compare", methods=["GET"])
    def compare_page():
        """Render comparison diff between two assessments."""
        scan_a = request.args.get("scan_a")
        scan_b = request.args.get("scan_b")

        if not scan_a or not scan_b:
            # Pick latest two completed scans if not specified
            recent = db_manager.list_assessments(limit=2, status="COMPLETED")
            if len(recent) >= 2:
                scan_a = recent[1]["id"]
                scan_b = recent[0]["id"]
            else:
                return render_template(
                    "error.html",
                    error_title="Comparison Unavailable",
                    error_message="At least two completed assessment scans are required for comparative diffing.",
                ), 400

        comparison = compare_assessments(scan_a, scan_b)
        return render_template("compare.html", comparison=comparison)

    @app.route("/history", methods=["GET"])
    def history():
        """Render assessment audit history."""
        status_filter = request.args.get("status")
        scans = db_manager.list_assessments(limit=50, status=status_filter)
        return render_template("history.html", scans=scans, status_filter=status_filter)

    # -------------------------------------------------------------
    # Export & Download Endpoints
    # -------------------------------------------------------------
    @app.route("/assessment/<assessment_id>/report", methods=["GET"])
    @app.route("/assessment/<assessment_id>/export/pdf", methods=["GET"])
    def download_report(assessment_id: str):
        """Download or stream generated PDF assessment report."""
        assessment = db_manager.get_assessment(assessment_id)
        if not assessment:
            return render_template(
                "error.html",
                error_title="Report Not Found",
                error_message="Assessment ID does not exist.",
            ), 404

        report_path = assessment.get("report_path")
        if not report_path or not os.path.exists(report_path):
            findings = db_manager.get_findings(assessment_id)
            module_results = db_manager.get_module_results(assessment_id)
            attack_surface = db_manager.get_attack_surface(assessment_id)
            if not attack_surface and module_results:
                attack_surface = build_attack_surface(
                    target=assessment.get("normalized_url") or assessment.get("target"),
                    module_records=module_results,
                    findings=findings,
                )
                db_manager.save_attack_surface(assessment_id, attack_surface)
            try:
                report_path = generate_pdf_report(
                    assessment=assessment,
                    findings=findings,
                    modules=module_results,
                    attack_surface=attack_surface,
                )
                db_manager.update_assessment(assessment_id, report_path=report_path)
            except Exception as e:
                logger.error(f"On-demand PDF generation failed for {assessment_id}: {e}")
                return render_template(
                    "error.html",
                    error_title="Report Generation Error",
                    error_message=f"Could not generate PDF report: {e}",
                ), 500

        download_name = f"VAPT_Report_{assessment_id[:8]}_{datetime.now().strftime('%Y%m%d')}.pdf"
        return send_file(
            report_path,
            mimetype="application/pdf",
            as_attachment=True,
            download_name=download_name,
        )

    @app.route("/assessment/<assessment_id>/export/json", methods=["GET"])
    def download_json_export(assessment_id: str):
        """Download complete machine-readable assessment JSON."""
        assessment = db_manager.get_assessment(assessment_id)
        if not assessment:
            return jsonify({"success": False, "error": "Assessment not found"}), 404

        findings = db_manager.get_findings(assessment_id)
        modules = db_manager.get_module_results(assessment_id)
        attack_surface = db_manager.get_attack_surface(assessment_id)

        json_path = export_assessment_json(assessment, findings, modules, attack_surface)
        download_name = f"assessment_{assessment_id[:8]}.json"
        return send_file(json_path, mimetype="application/json", as_attachment=True, download_name=download_name)

    @app.route("/assessment/<assessment_id>/export/csv", methods=["GET"])
    def download_csv_export(assessment_id: str):
        """Download tabular normalized findings CSV."""
        assessment = db_manager.get_assessment(assessment_id)
        if not assessment:
            return jsonify({"success": False, "error": "Assessment not found"}), 404

        findings = db_manager.get_findings(assessment_id)
        csv_path = export_assessment_csv(assessment, findings)
        download_name = f"findings_{assessment_id[:8]}.csv"
        return send_file(csv_path, mimetype="text/csv", as_attachment=True, download_name=download_name)

    @app.route("/assessment/<assessment_id>/export/sarif", methods=["GET"])
    def download_sarif_export(assessment_id: str):
        """Download OASIS SARIF v2.1.0 standard export."""
        assessment = db_manager.get_assessment(assessment_id)
        if not assessment:
            return jsonify({"success": False, "error": "Assessment not found"}), 404

        findings = db_manager.get_findings(assessment_id)
        sarif_path = export_assessment_sarif(assessment, findings)
        download_name = f"assessment_{assessment_id[:8]}.sarif"
        return send_file(sarif_path, mimetype="application/json", as_attachment=True, download_name=download_name)

    @app.route("/assessment/<assessment_id>/delete", methods=["POST"])
    def delete_assessment(assessment_id: str):
        """Delete an assessment and all associated findings."""
        deleted = db_manager.delete_assessment(assessment_id)
        if request.is_json or request.headers.get("Accept") == "application/json":
            return jsonify({"success": deleted}), 200 if deleted else 404
        return redirect(url_for("history"))

    @app.route("/assessment/<assessment_id>/rerun", methods=["POST"])
    def rerun_assessment(assessment_id: str):
        """Rerun a previously executed assessment with identical options."""
        old_assessment = db_manager.get_assessment(assessment_id)
        if not old_assessment:
            return render_template(
                "error.html",
                error_title="Assessment Not Found",
                error_message=f"Cannot rerun non-existent assessment '{assessment_id}'.",
            ), 404

        target = old_assessment.get("target") or old_assessment.get("normalized_url")
        options = old_assessment.get("options") or {}

        new_id = db_manager.create_assessment(
            target=target,
            normalized_url=old_assessment.get("normalized_url", target),
            options=options,
        )

        run_assessment_async(
            assessment_id=new_id,
            target=old_assessment.get("normalized_url", target),
            options=options,
        )

        if request.is_json or request.headers.get("Accept") == "application/json":
            return jsonify({"success": True, "new_assessment_id": new_id}), 201

        return redirect(url_for("view_assessment", assessment_id=new_id))

    # -------------------------------------------------------------
    # REST API Endpoints
    # -------------------------------------------------------------
    @app.route("/api/health", methods=["GET"])
    def health_check():
        """Health check endpoint providing runtime and database status."""
        db_ok = True
        try:
            db_manager.get_system_stats()
        except Exception:
            db_ok = False

        return jsonify({
            "status": "healthy" if db_ok else "degraded",
            "framework": config.PROJECT_NAME,
            "version": config.VERSION,
            "database": "connected" if db_ok else "disconnected",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }), 200 if db_ok else 503

    @app.route("/api/stats", methods=["GET"])
    def api_get_stats():
        """REST API endpoint returning aggregate framework statistics."""
        stats = db_manager.get_system_stats()
        return jsonify({"success": True, "stats": stats}), 200

    @app.route("/api/target/validate", methods=["POST"])
    def api_validate_target():
        """REST API endpoint to validate a target in real-time."""
        data = request.get_json(silent=True) or {}
        target = data.get("target") or request.form.get("target") or ""
        check_dns = bool(data.get("check_dns", False))

        val = validate_target(target, check_dns=check_dns)
        return jsonify(val), 200 if val.get("is_valid") else 400

    @app.route("/api/assessment/<assessment_id>", methods=["GET"])
    def api_get_assessment(assessment_id: str):
        """REST API endpoint to retrieve full assessment JSON."""
        assessment = db_manager.get_assessment(assessment_id)
        if not assessment:
            return jsonify({"success": False, "error": "Assessment not found"}), 404

        findings = db_manager.get_findings(assessment_id)
        modules = db_manager.get_module_results(assessment_id)
        attack_surface = db_manager.get_attack_surface(assessment_id)

        return jsonify({
            "success": True,
            "assessment": assessment,
            "findings": findings,
            "modules": modules,
            "attack_surface": attack_surface,
        }), 200

    @app.route("/api/assessment/<assessment_id>/status", methods=["GET"])
    def api_get_assessment_status(assessment_id: str):
        """REST API endpoint for polling live scan execution status."""
        assessment = db_manager.get_assessment(assessment_id)
        if not assessment:
            return jsonify({"success": False, "error": "Assessment not found"}), 404

        return jsonify({
            "success": True,
            "id": assessment_id,
            "status": assessment.get("status"),
            "risk_level": assessment.get("risk_level"),
            "security_score": assessment.get("security_score"),
            "assessment_coverage": assessment.get("assessment_coverage", 100.0),
            "assessment_status": assessment.get("assessment_status", "COMPLETE"),
            "assessment_confidence": assessment.get("assessment_confidence", "HIGH"),
            "assessment_warning": assessment.get("assessment_warning"),
            "total_findings": assessment.get("total_findings", 0),
            "critical_count": assessment.get("critical_count", 0),
            "high_count": assessment.get("high_count", 0),
            "info_count": assessment.get("info_count", 0),
            "report_available": bool(assessment.get("report_path")),
        }), 200

    @app.route("/api/authorizations", methods=["GET", "POST"])
    def api_authorizations():
        """List or create target authorizations."""
        if request.method == "POST":
            data = request.get_json(silent=True) or request.form.to_dict()
            target = data.get("target")
            authorized_by = data.get("authorized_by")
            if not target or not authorized_by:
                return jsonify({"success": False, "error": "Target and authorized_by are required."}), 400
            
            auth_id = db_manager.create_authorization(
                target=target,
                authorized_by=authorized_by,
                scope=data.get("scope", "TARGET_DOMAIN"),
                client_id=data.get("client_id"),
                project_id=data.get("project_id"),
                start_date=data.get("start_date"),
                end_date=data.get("end_date"),
                allowed_ports=data.get("allowed_ports"),
                notes=data.get("notes"),
            )
            return jsonify({"success": True, "authorization_id": auth_id}), 201
        
        auths = db_manager.list_authorizations()
        return jsonify({"success": True, "authorizations": auths}), 200

    @app.route("/api/authorizations/<auth_id>/revoke", methods=["POST"])
    def api_revoke_authorization(auth_id: str):
        """Revoke an active target authorization."""
        revoked = db_manager.revoke_authorization(auth_id)
        return jsonify({"success": revoked}), 200 if revoked else 404

    @app.route("/api/clients", methods=["GET", "POST"])
    def api_clients():
        """List or create client records."""
        if request.method == "POST":
            data = request.get_json(silent=True) or request.form.to_dict()
            name = data.get("name")
            org = data.get("organization", name)
            if not name:
                return jsonify({"success": False, "error": "Client name is required."}), 400
            cid = db_manager.create_client(
                name=name,
                organization=org,
                contact_email=data.get("contact_email"),
                notes=data.get("notes"),
            )
            return jsonify({"success": True, "client_id": cid}), 201
        
        clients = db_manager.list_clients()
        return jsonify({"success": True, "clients": clients}), 200

    @app.route("/api/projects", methods=["GET", "POST"])
    def api_projects():
        """List or create project records."""
        if request.method == "POST":
            data = request.get_json(silent=True) or request.form.to_dict()
            client_id = data.get("client_id")
            name = data.get("name")
            if not client_id or not name:
                return jsonify({"success": False, "error": "client_id and name are required."}), 400
            pid = db_manager.create_project(
                client_id=client_id,
                name=name,
                description=data.get("description"),
            )
            return jsonify({"success": True, "project_id": pid}), 201
        
        client_id_filter = request.args.get("client_id")
        projects = db_manager.list_projects(client_id=client_id_filter)
        return jsonify({"success": True, "projects": projects}), 200

    @app.route("/api/retest", methods=["POST"])
    def api_record_retest():
        """Record retesting verification results for a finding."""
        data = request.get_json(silent=True) or request.form.to_dict()
        fp = data.get("finding_fingerprint")
        aid = data.get("assessment_id")
        status = data.get("status", "VERIFIED")
        if not fp or not aid:
            return jsonify({"success": False, "error": "finding_fingerprint and assessment_id required."}), 400
        
        rid = db_manager.create_retest(
            finding_fingerprint=fp,
            assessment_id=aid,
            status=status,
            previous_evidence=data.get("previous_evidence", ""),
            new_evidence=data.get("new_evidence", ""),
            notes=data.get("notes"),
        )
        return jsonify({"success": True, "retest_id": rid}), 201

    @app.route("/api/retests/<finding_fingerprint>", methods=["GET"])
    def api_get_retests(finding_fingerprint: str):
        """Get retesting history for a finding."""
        retests = db_manager.get_retests_for_finding(finding_fingerprint)
        return jsonify({"success": True, "retests": retests}), 200

    @app.route("/api/audit-logs", methods=["GET"])
    def api_list_audit_logs():
        """Retrieve recent security audit logs."""
        logs = db_manager.list_audit_logs(limit=50)
        return jsonify({"success": True, "audit_logs": logs}), 200
    @app.errorhandler(404)
    def handle_404(e):
        if request.path.startswith("/api/"):
            return jsonify({"success": False, "error": "Resource not found"}), 404
        return render_template(
            "error.html",
            error_title="Page Not Found (404)",
            error_message="The requested resource or security endpoint could not be found.",
        ), 404

    @app.errorhandler(500)
    def handle_500(e):
        logger.error(f"Internal Server Error: {e}")
        if request.path.startswith("/api/"):
            return jsonify({"success": False, "error": "Internal server error"}), 500
        return render_template(
            "error.html",
            error_title="Internal Server Error (500)",
            error_message="An unexpected error occurred during security processing.",
        ), 500

    @app.errorhandler(Exception)
    def handle_unhandled_exception(e):
        if isinstance(e, HTTPException):
            return e
        logger.error(f"Unhandled exception: {e}", exc_info=True)
        if request.path.startswith("/api/"):
            return jsonify({"success": False, "error": "Internal processing failure"}), 500
        return render_template(
            "error.html",
            error_title="System Exception",
            error_message="A system exception occurred. Detailed diagnostics logged.",
        ), 500

    return app


# Application singleton
app = create_app()

if __name__ == "__main__":
    app.run(host=config.FLASK_HOST, port=config.FLASK_PORT, debug=config.FLASK_DEBUG)
