from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scope_scanner.discovery import DiscoveryStore
from scope_scanner.findings import collect_findings
from scope_scanner.modules import ScanContext
from scope_scanner.scope import Scope
from scope_scanner.waf_variants import generate_variants, run_waf_variants


class WafVariantTests(unittest.TestCase):
    def test_generator_covers_normalization_dimensions(self) -> None:
        variants = generate_variants("xss")
        techniques = {variant.technique for variant in variants}
        self.assertIn("url-encoded", techniques)
        self.assertIn("double-url-encoded", techniques)
        self.assertIn("parameter-pollution", techniques)
        self.assertIn("json-body", techniques)
        self.assertIn("form-body", techniques)
        self.assertEqual(len(variants), 9)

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
        self.assertEqual(run_waf_variants(context).status, "skipped")

    def test_variants_report_detected_and_gap_statuses(self) -> None:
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

        def get(url, _context, _policy, _timeout):
            status = 200 if "double-url-encoded" in url else 403
            return {"status": status, "headers": {}, "body": b""}

        with (
            patch("scope_scanner.waf_variants._safe_get", side_effect=get),
            patch("scope_scanner.waf_variants._request_post", return_value={"status": 200, "headers": {}, "body": b""}),
        ):
            result = run_waf_variants(context)
        self.assertEqual(len(result.data["assessments"]), 36)
        self.assertGreater(len(result.data["potential_gaps"]), 0)
        self.assertFalse(result.data["identity_masking_used"])
        findings = collect_findings([{"name": "waf-variants", "status": "success", "data": result.data}])
        self.assertTrue(any(finding["severity"] == "high" for finding in findings))


if __name__ == "__main__":
    unittest.main()
