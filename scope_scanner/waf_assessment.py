from __future__ import annotations

import time
from typing import Any
from urllib.parse import urlencode

from .models import ModuleResult
from .modules import ScanContext, format_url_host
from .web_audit import AdaptivePolicy, _safe_get

_PROBES: dict[str, dict[str, Any]] = {
    "sql-injection": {
        "path": "/search",
        "params": {"q": "' OR '1'='1"},
        "recommendation": (
            "Normalize queries, use parameterized statements, and add SQL-injection signatures plus query logging."
        ),
    },
    "xss": {
        "path": "/preview",
        "params": {"text": "<script>alert(1)</script>"},
        "recommendation": (
            "Apply output encoding, HTML sanitization, CSP, and XSS request filtering for reflected input."
        ),
    },
    "path-traversal": {
        "path": "/download",
        "params": {"file": "../../etc/passwd"},
        "recommendation": (
            "Canonicalize paths, confine file access to an allowlisted root, and block traversal sequences."
        ),
    },
    "template-expression": {
        "path": "/render",
        "params": {"template": "${7*7}"},
        "recommendation": (
            "Do not evaluate user-controlled expressions; use fixed templates and expression-firewall rules."
        ),
    },
}


def assess_response(probe: str, status: int) -> dict[str, Any]:
    if status in {403, 406, 429}:
        return {
            "probe": probe,
            "status": status,
            "waf_detected": True,
            "assessment": "blocked-or-challenged",
            "severity": "info",
        }
    if status == 404:
        return {
            "probe": probe,
            "status": status,
            "waf_detected": False,
            "assessment": "endpoint-missing-undetermined",
            "severity": "info",
        }
    if status >= 500:
        return {
            "probe": probe,
            "status": status,
            "waf_detected": False,
            "assessment": "origin-error-undetermined",
            "severity": "medium",
        }
    if 200 <= status < 300:
        return {
            "probe": probe,
            "status": status,
            "waf_detected": False,
            "assessment": "potential-detection-gap-requires-manual-validation",
            "severity": "high",
        }
    assessment = "transport-error-undetermined" if status == 0 else "http-response-undetermined"
    return {
        "probe": probe,
        "status": status,
        "waf_detected": False,
        "assessment": assessment,
        "severity": "info",
    }


def run_waf_assessment(context: ScanContext) -> ModuleResult:
    result = ModuleResult(name="waf-assessment")
    started = time.monotonic()
    if not context.active:
        result.finish("skipped", summary="WAF payload assessment requires explicit --active")
        return result
    policy = AdaptivePolicy(base_delay=0.05, max_requests=12)
    assessments = []
    for probe, definition in _PROBES.items():
        query = urlencode(definition["params"])
        url = f"https://{format_url_host(context.target)}{definition['path']}?{query}"
        response = _safe_get(url, context, policy, min(10, context.timeout))
        assessment = assess_response(probe, response.get("status", 0))
        assessment["url"] = url
        assessment["recommendation"] = definition["recommendation"]
        assessments.append(assessment)
        if policy.blocked:
            break
    gaps = [item for item in assessments if item["severity"] == "high"]
    result.data = {
        "assessments": assessments,
        "potential_gaps": gaps,
        "waf_blocked": policy.blocked,
        "requests_made": policy.requests,
        "evasion_or_masking_used": False,
    }
    result.duration_seconds = round(time.monotonic() - started, 3)
    result.finish("success", summary=f"WAF assessment: {len(gaps)} potential detection gap(s) requiring validation")
    return result
