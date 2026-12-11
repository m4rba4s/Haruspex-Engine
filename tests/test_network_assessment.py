from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scope_scanner.discovery import DiscoveryStore
from scope_scanner.findings import collect_findings
from scope_scanner.models import ModuleResult
from scope_scanner.modules import ScanContext
from scope_scanner.network_assessment import _comparison, run_network_assessment
from scope_scanner.scope import Scope


class NetworkAssessmentTests(unittest.TestCase):
    def test_comparison_matrix(self) -> None:
        self.assertEqual(_comparison(200, 403)["assessment"], "anonymity-network-challenged")
        self.assertEqual(_comparison(403, 200)["assessment"], "inconsistent-enforcement-potential-gap")
        self.assertEqual(_comparison(403, 403)["assessment"], "consistent-challenge")

    def test_active_and_direct_transport_required(self) -> None:
        scope = Scope(domains={"example.com"})
        inactive = ScanContext(
            "example.com",
            "domain",
            "standard",
            "direct",
            Path(tempfile.gettempdir()),
            30,
            scope=scope,
            discoveries=DiscoveryStore(scope),
            active=False,
        )
        self.assertEqual(run_network_assessment(inactive).status, "skipped")
        onion = ScanContext(
            "example.com",
            "domain",
            "standard",
            "oniux",
            Path(tempfile.gettempdir()),
            30,
            scope=scope,
            discoveries=DiscoveryStore(scope),
            active=True,
        )
        self.assertEqual(run_network_assessment(onion).status, "skipped")

    def test_inconsistent_enforcement_is_prioritized(self) -> None:
        scope = Scope(domains={"example.com"})
        context = ScanContext(
            "example.com",
            "domain",
            "standard",
            "direct",
            Path(tempfile.gettempdir()),
            30,
            scope=scope,
            discoveries=DiscoveryStore(scope),
            active=True,
        )

        def fake_run(name, command, output_dir, timeout):
            (output_dir / "network-onion-probe.stdout.txt").write_text(
                json.dumps({"status": 200, "headers": {}, "error": None}), encoding="utf-8"
            )
            result = ModuleResult(name=name, command=command)
            result.finish("success")
            return result

        with (
            patch("scope_scanner.network_assessment.shutil.which", return_value="/usr/bin/oniux"),
            patch(
                "scope_scanner.network_assessment._safe_get", return_value={"status": 403, "headers": {}, "body": b""}
            ),
            patch("scope_scanner.network_assessment.run_command", side_effect=fake_run),
        ):
            result = run_network_assessment(context)
        self.assertEqual(result.data["comparison"]["severity"], "high")
        self.assertFalse(result.data["identity_spoofing_used"])
        self.assertFalse(result.data["proxy_chains_used"])
        findings = collect_findings([{"name": "network-assessment", "status": "success", "data": result.data}])
        self.assertEqual(findings[0]["severity"], "high")


if __name__ == "__main__":
    unittest.main()
