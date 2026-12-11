from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scope_scanner.discovery import DiscoveryStore
from scope_scanner.findings import collect_findings
from scope_scanner.modules import ScanContext
from scope_scanner.scope import Scope
from scope_scanner.waf_assessment import assess_response, run_waf_assessment


class WafAssessmentTests(unittest.TestCase):
    def test_status_classification(self) -> None:
        self.assertTrue(assess_response("xss", 403)["waf_detected"])
        self.assertEqual(
            assess_response("xss", 200)["assessment"], "potential-detection-gap-requires-manual-validation"
        )
        self.assertEqual(assess_response("xss", 404)["assessment"], "endpoint-missing-undetermined")
        for status in (0, 302, 400, 401, 405):
            with self.subTest(status=status):
                assessment = assess_response("xss", status)
                self.assertEqual(assessment["severity"], "info")
                self.assertTrue(assessment["assessment"].endswith("undetermined"))

    def test_active_opt_in_is_required(self) -> None:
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
        result = run_waf_assessment(context)
        self.assertEqual(result.status, "skipped")

    def test_transport_errors_are_not_detection_gaps(self) -> None:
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
        with patch(
            "scope_scanner.waf_assessment._safe_get",
            return_value={"status": 0, "error": "TLS failure", "headers": {}, "body": b""},
        ):
            result = run_waf_assessment(context)
        self.assertEqual(result.data["potential_gaps"], [])
        self.assertTrue(all(item["severity"] == "info" for item in result.data["assessments"]))
        findings = collect_findings([{"name": "waf-assessment", "status": "success", "data": result.data}])
        self.assertFalse(any(finding["category"] == "waf-detection-gap" for finding in findings))

    def test_active_assessment_reports_gaps_without_evasion(self) -> None:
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
        with patch("scope_scanner.waf_assessment._safe_get", return_value={"status": 200, "headers": {}, "body": b""}):
            result = run_waf_assessment(context)
        self.assertEqual(len(result.data["assessments"]), 4)
        self.assertEqual(len(result.data["potential_gaps"]), 4)
        self.assertFalse(result.data["evasion_or_masking_used"])
        findings = collect_findings([{"name": "waf-assessment", "status": "success", "data": result.data}])
        self.assertEqual(findings[0]["severity"], "high")


if __name__ == "__main__":
    unittest.main()
