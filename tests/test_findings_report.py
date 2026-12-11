from __future__ import annotations

import unittest

from scope_scanner.report import render_html


class FindingsReportTests(unittest.TestCase):
    def test_prioritized_findings_are_colored_and_escaped(self) -> None:
        report = {
            "metadata": {"target": "example.com"},
            "findings": [
                {
                    "severity": "high",
                    "title": "Possible injection <script>alert(1)</script>",
                    "source": "nuclei-http",
                    "evidence": "GET /vulnerable <b>marker</b>",
                    "recommendation": "Validate input",
                    "category": "web",
                }
            ],
            "results": [],
            "summary": {},
        }
        document = render_html(report)
        self.assertIn("Prioritized findings", document)
        self.assertIn("finding-high", document)
        self.assertIn("badge-high", document)
        self.assertNotIn("<script>alert(1)</script>", document)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", document)
        self.assertIn("Validate input", document)

    def test_empty_findings_have_explicit_state(self) -> None:
        document = render_html({"findings": [], "results": []})
        self.assertIn("No prioritized findings", document)


if __name__ == "__main__":
    unittest.main()
