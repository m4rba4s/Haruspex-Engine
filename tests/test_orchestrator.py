from __future__ import annotations

import io
import ipaddress
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from scope_scanner.checkpoint import CheckpointStore
from scope_scanner.discovery import DiscoveryStore
from scope_scanner.models import ModuleResult
from scope_scanner.modules import ScanContext, ScanModule
from scope_scanner.orchestrator import (
    ExecutionPhase,
    _module_highlights,
    _progress_bar,
    _status_badge,
    build_execution_plan,
    execute_phases,
    integrate_result,
)
from scope_scanner.scope import Scope


class OrchestratorTests(unittest.TestCase):
    def context(self, root: Path) -> ScanContext:
        scope = Scope(domains={"example.com"}, networks=[ipaddress.ip_network("192.0.2.0/24")])
        return ScanContext(
            "example.com",
            "domain",
            "standard",
            "direct",
            root,
            60,
            scope=scope,
            discoveries=DiscoveryStore(scope),
            approved_addresses=["192.0.2.1"],
        )

    def test_phase_results_feed_later_modules_and_checkpoint_resume(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            context = self.context(root)
            checkpoint = CheckpointStore(root / "checkpoint.json", context.target, context.scope)

            first = ModuleResult(name="first")
            first.finish("success")
            first.discoveries = [{"kind": "domain", "value": "example.com", "source": "test", "metadata": {}}]
            second = ModuleResult(name="second")
            second.finish("success")
            seen = []

            def execute(module, _):
                if module.name == "second":
                    seen.extend(context.discoveries.values("domain"))
                    return second
                return first

            phases = [
                ExecutionPhase("first", (ScanModule("first", "quick", None, False, lambda _: first),)),
                ExecutionPhase("second", (ScanModule("second", "quick", None, False, lambda _: second),)),
            ]
            with patch("scope_scanner.orchestrator.execute_module", side_effect=execute):
                results = execute_phases(context, phases, checkpoint, set())
            self.assertEqual(seen, ["example.com"])
            self.assertEqual(len(results), 2)
            state = checkpoint.load()
            self.assertEqual(state["completed_modules"], ["first", "second"])

            with patch("scope_scanner.orchestrator.execute_module") as execute_again:
                resumed = execute_phases(context, phases, checkpoint, {"first", "second"}, state["results"])
            execute_again.assert_not_called()
            self.assertEqual(len(resumed), 2)

    def test_nmap_services_become_url_discoveries(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            context = self.context(Path(directory))
            result = ModuleResult(name="nmap")
            result.data = {
                "hosts": [
                    {
                        "open_ports": [
                            {"port": 22, "service": {"name": "ssh"}},
                            {"port": 8080, "service": {"name": "http-proxy"}},
                            {"port": 9200, "service": {}},
                            {"port": 8443, "service": {"name": "https"}},
                        ]
                    }
                ]
            }
            integrate_result(context, result)
            self.assertEqual(
                context.discoveries.values("url"),
                ["http://example.com:8080/", "http://example.com:9200/", "https://example.com:8443/"],
            )

    def test_execution_plan_contains_all_universal_phases(self) -> None:
        names = (
            "dns",
            "nmap",
            "subfinder",
            "dnsx",
            "http",
            "httpx",
            "tls",
            "testssl",
            "nuclei-http",
            "nuclei-https",
            "nikto",
        )
        available = [ScanModule(name, "quick", None, False, lambda _: None) for name in names]
        with (
            tempfile.TemporaryDirectory() as directory,
            patch("scope_scanner.orchestrator.available_modules", return_value=available),
        ):
            plan = build_execution_plan(self.context(Path(directory)))
        phase_names = [phase.name for phase in plan]
        self.assertEqual(
            phase_names,
            [
                "discovery",
                "web-services",
                "waf-assessment",
                "network-assessment",
                "apt-simulation",
                "enrichment",
                "fuzzing",
                "active",
            ],
        )
        self.assertEqual([module.name for module in plan[-1].modules], ["nuclei-http", "nuclei-https", "nikto"])

    def test_quick_execution_plan_excludes_standard_builtin_modules(self) -> None:
        available = [ScanModule(name, "quick", None, False, lambda _: None) for name in ("dns", "nmap", "http", "tls")]
        with (
            tempfile.TemporaryDirectory() as directory,
            patch("scope_scanner.orchestrator.available_modules", return_value=available),
        ):
            context = replace(self.context(Path(directory)), profile="quick")
            plan = build_execution_plan(context)
        self.assertEqual([phase.name for phase in plan], ["discovery", "web-services"])
        self.assertEqual(
            [module.name for phase in plan for module in phase.modules],
            ["dns", "nmap", "http", "tls"],
        )

    def test_ip_execution_plan_omits_domain_cloud_enrichment(self) -> None:
        with (
            tempfile.TemporaryDirectory() as directory,
            patch("scope_scanner.orchestrator.available_modules", return_value=[]),
        ):
            context = replace(self.context(Path(directory)), target="192.0.2.1", target_kind="ip")
            plan = build_execution_plan(context)
        self.assertNotIn("enrichment", [phase.name for phase in plan])

    def test_result_without_discovery_store_is_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            context = replace(self.context(Path(directory)), discoveries=None)
            integrate_result(context, ModuleResult(name="nmap", data={"hosts": []}))

    def test_execute_phases_emits_module_names_and_heartbeat(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            context = self.context(root)
            checkpoint = CheckpointStore(root / "checkpoint.json", context.target, context.scope)

            def slow_execute(module: ScanModule, _: ScanContext) -> ModuleResult:
                time.sleep(0.05)
                result = ModuleResult(name=module.name)
                result.finish("success", summary="done")
                return result

            module = ScanModule("cloud-audit", "standard", None, True, lambda _: None)
            phases = [ExecutionPhase("enrichment", (module,))]
            stdout = io.StringIO()
            with (
                patch("scope_scanner.orchestrator.execute_module", side_effect=slow_execute),
                patch("sys.stdout", new=stdout),
            ):
                results = execute_phases(
                    context,
                    phases,
                    checkpoint,
                    set(),
                    max_workers=1,
                    heartbeat_seconds=0.01,
                )
            output = stdout.getvalue()
            self.assertEqual(len(results), 1)
            self.assertIn("Phase: enrichment (1 module(s): cloud-audit)", output)
            self.assertIn("[running] cloud-audit", output)
            self.assertIn("[##########] 1/1 (100%)", output)

    def test_progress_bar_status_badge_and_module_highlights(self) -> None:
        self.assertEqual(_progress_bar(1, 2), "[#####-----] 1/2 (50%)")
        self.assertIn("\x1b[32m", _status_badge("success", use_color=True))
        self.assertEqual(_status_badge("success", use_color=False), "[success]")

        dns_result = ModuleResult(name="dns", status="success", data={"addresses": ["192.0.2.1"]})
        self.assertIn("192.0.2.1", "\n".join(_module_highlights(dns_result)))

        nmap_result = ModuleResult(
            name="nmap",
            status="success",
            data={
                "hosts": [
                    {
                        "open_ports": [
                            {"port": 21, "protocol": "tcp", "service": {"name": "ftp", "product": "Pure-FTPd"}},
                            {"port": 443, "protocol": "tcp", "service": {"name": "https"}},
                        ]
                    }
                ]
            },
        )
        nmap_lines = "\n".join(_module_highlights(nmap_result))
        self.assertIn("21/tcp (ftp Pure-FTPd)", nmap_lines)
        self.assertIn("443/tcp (https)", nmap_lines)

        tls_result = ModuleResult(
            name="tls",
            status="success",
            data={"protocol": "TLSv1.3", "cipher": ["TLS_AES_256_GCM_SHA384", "TLSv1.3", 256]},
        )
        self.assertIn("TLSv1.3 | TLS_AES_256_GCM_SHA384", "\n".join(_module_highlights(tls_result)))

        cloud_result = ModuleResult(
            name="cloud-audit",
            status="success",
            data={
                "targets": [
                    {"url": "https://demo.s3.amazonaws.com/", "classification": "public_listing"},
                ]
            },
        )
        self.assertIn("demo.s3.amazonaws.com", "\n".join(_module_highlights(cloud_result)))


if __name__ == "__main__":
    unittest.main()
