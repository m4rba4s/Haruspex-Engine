from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scope_scanner.apt_simulation import generate_schedule, run_apt_simulation, temporal_metrics
from scope_scanner.discovery import DiscoveryStore
from scope_scanner.findings import collect_findings
from scope_scanner.modules import ScanContext
from scope_scanner.scope import Scope


class AptSimulationTests(unittest.TestCase):
    def test_schedule_is_deterministic_and_bounded(self) -> None:
        first = generate_schedule("low-and-slow", 20, seed=42)
        second = generate_schedule("low-and-slow", 20, seed=42)
        self.assertEqual(first, second)
        self.assertEqual(len(first), 20)
        self.assertTrue(all(0 < value <= 2.0 for value in first))

    def test_periodic_metrics_expose_low_variation(self) -> None:
        metrics = temporal_metrics([0.25, 0.25, 0.25, 0.25])
        self.assertEqual(metrics["cv"], 0)
        self.assertEqual(metrics["p50"], 0.25)
        self.assertEqual(metrics["entropy"], 0)

    def test_active_simulation_produces_all_profiles(self) -> None:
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

        def successful_get(_url, _context, policy, _timeout):
            policy.before_request()
            return {"status": 200, "headers": {}, "body": b""}

        with (
            patch("scope_scanner.apt_simulation.time.sleep", return_value=None),
            patch("scope_scanner.apt_simulation._safe_get", side_effect=successful_get),
        ):
            result = run_apt_simulation(context)
        self.assertEqual(len(result.data["observations"]), 4)
        for observation in result.data["observations"]:
            self.assertEqual(observation["statuses"], [200] * 12)
            self.assertEqual(observation["requests_made"], 12)
        self.assertFalse(result.data["identity_spoofing_used"])
        self.assertFalse(result.data["proxy_rotation_used"])
        findings = collect_findings([{"name": "apt-simulation", "status": "success", "data": result.data}])
        self.assertTrue(any(finding["severity"] == "medium" for finding in findings))

    def test_transport_failures_do_not_create_temporal_detection_gap(self) -> None:
        for statuses in ([0] * 12, [200] * 11 + [0], []):
            with self.subTest(statuses=statuses):
                data = {
                    "observations": [
                        {
                            "profile": "periodic",
                            "blocked": 0,
                            "statuses": statuses,
                            "metrics": {"cv": 0, "lag1": 0, "p95": 0.25},
                        }
                    ]
                }
                findings = collect_findings([{"name": "apt-simulation", "status": "success", "data": data}])
                self.assertFalse(any(finding["category"] == "temporal-detection-gap" for finding in findings))

    def test_active_is_required(self) -> None:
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
            active=False,
        )
        self.assertEqual(run_apt_simulation(context).status, "skipped")


if __name__ == "__main__":
    unittest.main()
