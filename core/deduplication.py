"""Deterministic finding fingerprinting and deduplication engine for Web VAPT Framework."""

from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, List, Optional, Tuple
from core.models import Confidence, FindingStatus, Severity


def canonical_vulnerability_key(title: str, category: str = "") -> str:
    """Normalize finding title and category to collapse synonymous phrasing into a stable canonical token."""
    t = title.lower().replace("-", " ").replace("_", " ").strip()
    c = category.lower().replace("-", " ").replace("_", " ").strip()

    # Content Security Policy normalization
    if "content security policy" in t or "csp" in t:
        return "misconfig:csp_missing_or_weak"
    if "strict transport security" in t or "hsts" in t:
        return "misconfig:hsts_missing_or_weak"
    if "x frame options" in t or "clickjacking" in t or "framing" in t:
        return "misconfig:clickjacking_x_frame_options"
    if "x content type options" in t or "nosniff" in t:
        return "misconfig:x_content_type_options_missing"
    if "httponly" in t:
        return "cookie:httponly_missing"
    if "secure flag" in t or "secure attribute" in t:
        return "cookie:secure_flag_missing"
    if "samesite" in t:
        return "cookie:samesite_missing"
    if "cors" in t or "cross origin resource sharing" in t:
        return "misconfig:cors_wildcard"
    if "server banner" in t or "version disclosure" in t or "server header" in t:
        return "info_disc:server_version_banner"
    if "robots.txt" in t or "robots" in t:
        return "recon:robots_txt_analysis"
    if "sitemap" in t:
        return "recon:sitemap_analysis"
    if "git" in t and "exposed" in t:
        return "vuln:exposed_git_repository"
    if "env" in t and "exposed" in t:
        return "vuln:exposed_env_file"
    if "spf" in t and ("missing" in t or "not configured" in t):
        return "email:spf_missing"
    if "dmarc" in t and ("missing" in t or "not configured" in t):
        return "email:dmarc_missing"

    # Default canonical slug
    slug = re.sub(r"[^a-z0-9]+", "_", f"{c}_{t}").strip("_")
    return slug


def generate_finding_fingerprint(finding: Dict[str, Any]) -> str:
    """Calculate a deterministic SHA-256 fingerprint from finding metadata."""
    target = (finding.get("target") or "").strip().lower().rstrip("/")
    title = (finding.get("title") or "").strip().lower()
    category = (finding.get("category") or "").strip().lower()
    component = (finding.get("affected_component") or "").strip().lower()

    canonical_key = canonical_vulnerability_key(title, category)
    raw = f"{target}|{canonical_key}|{component}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def deduplicate_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Deduplicate findings based on stable canonical fingerprints while merging evidence and module origins."""
    seen: Dict[str, Dict[str, Any]] = {}

    for f in findings:
        item = dict(f)
        fingerprint = item.get("fingerprint") or generate_finding_fingerprint(item)
        item["fingerprint"] = fingerprint

        # Ensure source_modules is a list
        if "source_modules" not in item or not isinstance(item["source_modules"], list):
            item["source_modules"] = []

        if fingerprint not in seen:
            seen[fingerprint] = item
        else:
            existing = seen[fingerprint]

            # Merge source modules
            ex_sources = existing.get("source_modules", [])
            new_sources = item.get("source_modules", [])
            existing["source_modules"] = list(dict.fromkeys(ex_sources + new_sources))

            # Keep the richer evidence text
            ex_ev = str(existing.get("evidence", ""))
            new_ev = str(item.get("evidence", ""))
            if len(new_ev) > len(ex_ev):
                existing["evidence"] = new_ev

            # If the new finding has higher severity, upgrade existing
            sev_rank = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}
            cur_rank = sev_rank.get(str(existing.get("severity", "INFO")).upper(), 1)
            new_rank = sev_rank.get(str(item.get("severity", "INFO")).upper(), 1)
            if new_rank > cur_rank:
                existing["severity"] = item.get("severity")
                existing["cvss"] = item.get("cvss", existing.get("cvss"))

            # If the new finding is confirmed and validated, upgrade status
            if item.get("status") == FindingStatus.CONFIRMED.value and existing.get("status") != FindingStatus.CONFIRMED.value:
                existing["status"] = FindingStatus.CONFIRMED.value
                existing["validated"] = True
            # Preserve intelligence attributes if new item has them
            if item.get("cve") and not existing.get("cve"):
                existing["cve"] = item["cve"]
            if item.get("cpe") and not existing.get("cpe"):
                existing["cpe"] = item["cpe"]
            if item.get("epss_score") is not None and existing.get("epss_score") is None:
                existing["epss_score"] = item["epss_score"]
                existing["epss_percentile"] = item.get("epss_percentile")
            if item.get("cisa_kev"):
                existing["cisa_kev"] = True
            if item.get("wstg_id") and not existing.get("wstg_id"):
                existing["wstg_id"] = item["wstg_id"]
            if item.get("security_control") and not existing.get("security_control"):
                existing["security_control"] = item["security_control"]

            # Update last seen timestamp
            existing["last_seen"] = item.get("last_seen", existing.get("last_seen"))

    return list(seen.values())
