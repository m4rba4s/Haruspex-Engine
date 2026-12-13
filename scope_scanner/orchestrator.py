from __future__ import annotations

import concurrent.futures
import time
from dataclasses import dataclass
from typing import Any

from .apt_simulation import run_apt_simulation
from .checkpoint import CheckpointStore
from .models import ModuleResult
from .modules import ScanContext, ScanModule, available_modules, execute_module, profile_allows
from .network_assessment import run_network_assessment
from .runner import terminate_active_processes


@dataclass(frozen=True, slots=True)
class ExecutionPhase:
    name: str
    modules: tuple[ScanModule, ...]


def build_execution_plan(context: ScanContext) -> list[ExecutionPhase]:
    from .cloud_audit import run_cloud_audit
    from .dns_audit import run_dns_audit
    from .fuzzing import run_fuzzing
    from .tls_audit import run_tls_audit
    from .waf_assessment import run_waf_assessment
    from .waf_variants import run_waf_variants
    from .web_audit import run_web_audit

    existing = {module.name: module for module in available_modules(context)}
    standard = profile_allows(context.profile, "standard")
    phases = [
        ExecutionPhase(
            "discovery",
            tuple(
                module
                for module in (
                    existing.get("dns"),
                    existing.get("nmap"),
                    existing.get("subfinder"),
                    existing.get("dnsx"),
                    ScanModule("dns-audit", "standard", "dig", True, run_dns_audit) if standard else None,
                )
                if module is not None
            ),
        ),
        ExecutionPhase(
            "web-services",
            tuple(
                module
                for module in (
                    existing.get("http"),
                    existing.get("httpx"),
                    existing.get("tls"),
                    existing.get("testssl"),
                    ScanModule("tls-audit", "standard", None, False, run_tls_audit) if standard else None,
                    ScanModule("web-audit", "standard", None, False, run_web_audit) if standard else None,
                )
                if module is not None
            ),
        ),
        ExecutionPhase(
            "waf-assessment",
            (
                ScanModule("waf-assessment", "standard", None, False, run_waf_assessment),
                ScanModule("waf-variants", "standard", None, False, run_waf_variants),
            )
            if standard
            else (),
        ),
        ExecutionPhase(
            "network-assessment",
            (ScanModule("network-assessment", "standard", "oniux", False, run_network_assessment),) if standard else (),
        ),
        ExecutionPhase(
            "apt-simulation",
            (ScanModule("apt-simulation", "standard", None, False, run_apt_simulation),) if standard else (),
        ),
        ExecutionPhase(
            "enrichment",
            (ScanModule("cloud-audit", "standard", None, True, run_cloud_audit),)
            if context.target_kind == "domain" and standard
            else (),
        ),
        ExecutionPhase(
            "fuzzing",
            (ScanModule("fuzzing", "standard", None, False, run_fuzzing),) if standard else (),
        ),
        ExecutionPhase(
            "active",
            tuple(
                module
                for module in (existing.get("nuclei-http"), existing.get("nuclei-https"), existing.get("nikto"))
                if module is not None
            ),
        ),
    ]
    return [phase for phase in phases if phase.modules]


def filter_execution_plan(phases: list[ExecutionPhase], team: str) -> list[ExecutionPhase]:
    if team != "blue":
        return phases
    excluded = {
        "fuzzing",
        "waf-assessment",
        "waf-variants",
        "network-assessment",
        "apt-simulation",
        "nuclei-http",
        "nuclei-https",
        "nikto",
    }
    filtered = [
        ExecutionPhase(phase.name, tuple(module for module in phase.modules if module.name not in excluded))
        for phase in phases
    ]
    return [phase for phase in filtered if phase.modules]


def integrate_result(context: ScanContext, result: ModuleResult) -> None:
    if context.discoveries is None:
        return
    context.discoveries.restore(result.discoveries)
    if result.name == "nmap" and isinstance(result.data, dict):
        _integrate_nmap_services(context, result.data)


def _integrate_nmap_services(context: ScanContext, data: dict[str, Any]) -> None:
    if context.discoveries is None:
        return
    web_ports = {80, 443, 8080, 8443, 8000, 8888, 9200}
    for host in data.get("hosts", []):
        for port in host.get("open_ports", []):
            number = port.get("port")
            if number not in web_ports:
                continue
            service = port.get("service", {})
            service_name = str(service.get("name", "")).lower()
            if service_name and "http" not in service_name:
                continue
            secure = number in {443, 8443} or "https" in service_name or "ssl" in service_name
            scheme = "https" if secure else "http"
            context.discoveries.add("url", f"{scheme}://{context.target}:{number}/", "nmap", service=service)


def execute_phases(
    context: ScanContext,
    phases: list[ExecutionPhase],
    checkpoint: CheckpointStore,
    completed: set[str],
    initial_results: list[dict[str, Any]] | None = None,
    *,
    max_workers: int = 4,
    heartbeat_seconds: float = 30.0,
) -> list[ModuleResult]:
    if context.discoveries is None:
        raise ValueError("execute_phases requires a DiscoveryStore in the scan context")
    results = [ModuleResult(**payload) for payload in (initial_results or [])]
    worker_limit = max(1, min(4, max_workers))
    heartbeat = max(0.01, heartbeat_seconds)
    for phase in phases:
        pending = [module for module in phase.modules if module.name not in completed]
        if not pending:
            continue
        names = ", ".join(module.name for module in pending)
        print(f"Phase: {phase.name} ({len(pending)} module(s): {names})", flush=True)
        executor = concurrent.futures.ThreadPoolExecutor(max_workers=min(worker_limit, len(pending)))
        futures = {}
        try:
            phase_started = time.monotonic()
            futures = {executor.submit(execute_module, module, context): module for module in pending}
            remaining = set(futures)
            while remaining:
                done, remaining = concurrent.futures.wait(
                    remaining,
                    timeout=heartbeat,
                    return_when=concurrent.futures.FIRST_COMPLETED,
                )
                if not done:
                    elapsed = int(time.monotonic() - phase_started)
                    running = ", ".join(sorted(futures[item].name for item in remaining))
                    print(f"[running] {running} ({elapsed}s elapsed)", flush=True)
                    continue
                for future in done:
                    module = futures[future]
                    try:
                        result = future.result()
                    except Exception as exc:
                        print(f"scope-scan: internal module failure in {module.name}: {exc}", flush=True)
                        raise SystemExit(1) from exc
                    integrate_result(context, result)
                    results.append(result)
                    completed.add(module.name)
                    checkpoint.save(completed, [item.to_dict() for item in results], context.discoveries)
                    print(f"[{result.status:7}] {result.name:14} {result.summary or result.error or ''}", flush=True)
        except BaseException:
            terminate_active_processes()
            for future in futures:
                future.cancel()
            executor.shutdown(wait=False, cancel_futures=True)
            raise
        else:
            executor.shutdown(wait=True)
    return results
