from __future__ import annotations

import ipaddress
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scope_scanner.checkpoint import CheckpointStore
from scope_scanner.discovery import DiscoveryStore
from scope_scanner.models import ModuleResult
from scope_scanner.modules import ScanContext, ScanModule
from scope_scanner.orchestrator import ExecutionPhase, execute_phases, integrate_result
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
            result.data = {"hosts": [{"open_ports": [{"port": 8443, "service": {"name": "https"}}]}]}
            integrate_result(context, result)
            self.assertEqual(context.discoveries.values("url"), ["https://example.com:8443/"])


if __name__ == "__main__":
    unittest.main()
