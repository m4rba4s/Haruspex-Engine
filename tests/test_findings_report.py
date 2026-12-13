from __future__ import annotations

import unittest

from scope_scanner.findings import format_live_findings, format_top_findings_spotlight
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

    def test_live_findings_and_spotlight_prioritize_juicy_hits(self) -> None:
        findings = [
            {
                "severity": "low",
                "title": "Missing security header: CSP",
                "source": "http",
                "evidence": "Header missing",
                "recommendation": "Add CSP header",
                "category": "security-header",
            },
            {
                "severity": "low",
                "title": "Potentially risky service exposure: ftp (21/tcp)",
                "source": "nmap",
                "evidence": "Port 21 open",
                "recommendation": "Disable FTP",
                "category": "service-exposure",
            },
            {
                "severity": "high",
                "title": "Exposed admin panel\x1b[31m",
                "source": "nuclei-https",
                "evidence": "HTTP 200 /admin",
                "recommendation": "Require MFA",
                "category": "authentication",
            },
        ]
        live = "\n".join(format_live_findings(findings, use_color=False, max_items=2))
        self.assertIn("[HIGH] Exposed admin panel", live)
        self.assertNotIn("\x1b[31m", live)
        self.assertIn("ftp (21/tcp)", live)
        self.assertIn("(+1 more finding(s) from this module)", live)

        headers_only = "\n".join(format_live_findings([findings[0]], use_color=False))
        self.assertIn("+1 finding(s) (low=1)", headers_only)
        self.assertEqual(format_live_findings([], use_color=False), [])

        spotlight = format_top_findings_spotlight(findings, use_color=True, limit=2)
        self.assertIn("Top 2 juiciest finding(s)", spotlight)
        self.assertIn("Fix:      Require MFA", spotlight)
        self.assertIn("ftp (21/tcp)", spotlight)
        self.assertEqual(format_top_findings_spotlight([], use_color=False), "Top findings: none")


if __name__ == "__main__":
    unittest.main()
