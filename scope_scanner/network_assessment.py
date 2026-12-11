from __future__ import annotations

import json
import shutil
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from .models import ModuleResult
from .modules import ScanContext, format_url_host
from .runner import run_command
from .web_audit import AdaptivePolicy, _safe_get


def _comparison(direct_status: int, onion_status: int) -> dict[str, str]:
    if direct_status == 200 and onion_status in {403, 406, 429}:
        return {"assessment": "anonymity-network-challenged", "severity": "info"}
    if direct_status == 200 and onion_status == 200:
        return {"assessment": "anonymity-network-allowed-review-policy", "severity": "info"}
    if direct_status in {403, 406, 429} and onion_status == 200:
        return {"assessment": "inconsistent-enforcement-potential-gap", "severity": "high"}
    if direct_status in {403, 406, 429} and onion_status in {403, 406, 429}:
        return {"assessment": "consistent-challenge", "severity": "info"}
    if onion_status == 0:
        return {"assessment": "onion-transport-error", "severity": "medium"}
    return {"assessment": "mixed-response-requires-review", "severity": "info"}


def run_network_assessment(context: ScanContext) -> ModuleResult:
    result = ModuleResult(name="network-assessment")
    started = time.monotonic()
    if not context.active:
        result.finish("skipped", summary="Anonymity network assessment requires explicit --active")
        return result
    if context.transport != "direct":
        result.finish("skipped", summary="Direct-versus-oniux comparison requires --transport direct")
        return result
    oniux = shutil.which("oniux")
    if not oniux:
        result.finish("skipped", error="oniux is not installed")
        return result

    query = urlencode({"q": "' OR '1'='1"})
    url = f"https://{format_url_host(context.target)}/search?{query}"
    policy = AdaptivePolicy(base_delay=0.01, max_requests=1)
    direct = _safe_get(url, context, policy, min(15, context.timeout))
    probe_script = Path(__file__).resolve().with_name("network_probe.py")
    command = [oniux, "--no-private-tmp", sys.executable, str(probe_script), url]
    run_command("network-onion-probe", command, context.output_dir, min(60, context.timeout))
    onion_document: dict[str, Any] = {"status": 0, "error": "No probe output"}
    stdout_path = context.output_dir / "network-onion-probe.stdout.txt"
    if stdout_path.is_file():
        try:
            onion_document = json.loads(stdout_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            onion_document = {"status": 0, "error": str(exc)}
    comparison = _comparison(direct.get("status", 0), onion_document.get("status", 0))
    result.data = {
        "direct": {"status": direct.get("status", 0), "headers": direct.get("headers", {})},
        "onion": onion_document,
        "comparison": comparison,
        "purpose": "anonymity-network detection and telemetry validation",
        "identity_spoofing_used": False,
        "proxy_chains_used": False,
        "output_file": "network-onion-probe.stdout.txt",
    }
    result.duration_seconds = round(time.monotonic() - started, 3)
    result.finish("success", summary=f"Network assessment: {comparison['assessment']}")
    return result
