"""Tests for :mod:`scope_scanner.findings`."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

# Allow the test module to be executed directly (``python tests/test_findings.py``)
# as well as through ``python -m unittest`` from the project root.
_PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from scope_scanner.findings import (  # noqa: E402
    SEVERITIES,
    collect_findings,
    format_terminal_findings,
    summarize_findings,
)

FINDING_KEYS = {"severity", "title", "source", "evidence", "recommendation", "category"}


def _nuclei_result(findings: list[dict], name: str = "nuclei-http") -> dict:
    return {"name": name, "status": "success", "data": {"findings": findings}}


def _nikto_result(vulnerabilities: list[dict]) -> dict:
    return {"name": "nikto", "status": "success", "data": {"scans": [{"vulnerabilities": vulnerabilities}]}}


def _nmap_result(open_ports: list[dict]) -> dict:
    return {
        "name": "nmap",
        "status": "success",
        "data": {"hosts": [{"addresses": [{"addr": "203.0.113.10"}], "open_ports": open_ports}]},
    }


def _http_result(probes: list[dict]) -> dict:
    return {"name": "http", "status": "success", "data": {"probes": probes}}


class NucleiExtractionTests(unittest.TestCase):
    def test_severity_mapping_and_matched_at_extraction(self) -> None:
        results = [
            _nuclei_result(
                [
                    {
                        "template-id": "CVE-2021-44228",
                        "template": "http/cves/2021/CVE-2021-44228.yaml",
                        "info": {"name": "Apache Log4j RCE", "severity": "critical"},
                        "type": "http",
                        "host": "https://example.test",
                        "matched-at": "https://example.test/api",
                        "matcher-name": "log4j",
                    }
                ]
            )
        ]

        findings = collect_findings(results)

        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding["severity"], "critical")
        self.assertEqual(finding["title"], "Apache Log4j RCE")
        self.assertEqual(finding["source"], "nuclei-http")
        self.assertIn("https://example.test/api", finding["evidence"])
        self.assertIn("CVE-2021-44228", finding["evidence"])
        self.assertIn("http/cves/2021/CVE-2021-44228.yaml", finding["evidence"])
        self.assertTrue(finding["recommendation"])

    def test_https_module_name_is_preserved_as_source(self) -> None:
        results = [
            _nuclei_result(
                [
                    {
                        "template-id": "ssl-issuer",
                        "info": {"name": "Expired certificate", "severity": "medium"},
                        "matched-at": "https://example.test",
                    }
                ],
                name="nuclei-https",
            )
        ]

        findings = collect_findings(results)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["source"], "nuclei-https")
        self.assertEqual(findings[0]["severity"], "medium")

    def test_unknown_severity_is_treated_as_info(self) -> None:
        results = [
            _nuclei_result(
                [
                    {
                        "template-id": "weird",
                        "info": {"name": "Odd template", "severity": "bogus"},
                        "matched-at": "https://example.test",
                    }
                ]
            )
        ]

        findings = collect_findings(results)

        self.assertEqual(findings[0]["severity"], "info")

    def test_template_fields_are_used_when_info_name_is_missing(self) -> None:
        results = [
            _nuclei_result(
                [
                    {
                        "template": "http/exposures/configs/git-config.yaml",
                        "info": {"severity": "high"},
                        "matched-at": "https://example.test/.git/config",
                    }
                ]
            )
        ]

        findings = collect_findings(results)

        self.assertEqual(findings[0]["severity"], "high")
        self.assertTrue(findings[0]["title"])
        self.assertIn(".git/config", findings[0]["evidence"])

    def test_extracted_results_are_included_in_evidence(self) -> None:
        results = [
            _nuclei_result(
                [
                    {
                        "template-id": "tech-detect",
                        "info": {"name": "Technology detection", "severity": "info"},
                        "matched-at": "https://example.test",
                        "extracted-results": ["nginx/1.24.0"],
                    }
                ]
            )
        ]

        findings = collect_findings(results)

        self.assertIn("nginx/1.24.0", findings[0]["evidence"])

    def test_nuclei_and_nikto_findings_are_not_merged(self) -> None:
        results = [
            _nuclei_result(
                [
                    {
                        "template-id": "same-title",
                        "info": {"name": "Shared title", "severity": "high"},
                        "matched-at": "https://example.test/a",
                    }
                ]
            ),
            _nikto_result([{"id": "1", "method": "GET", "msg": "Shared title", "url": "https://example.test/a"}]),
        ]

        findings = collect_findings(results)

        self.assertEqual(len(findings), 2)
        self.assertEqual({finding["source"] for finding in findings}, {"nuclei-http", "nikto"})


class NiktoHeuristicTests(unittest.TestCase):
    def test_remote_code_execution_is_critical(self) -> None:
        results = [_nikto_result([{"id": "999100", "method": "GET", "msg": "Remote Code Execution in parameter id"}])]

        findings = collect_findings(results)

        self.assertEqual(findings[0]["severity"], "critical")
        self.assertEqual(findings[0]["category"], "remote-code-execution")

    def test_authentication_bypass_is_high(self) -> None:
        results = [_nikto_result([{"id": "999111", "method": "POST", "msg": "Authentication bypass on /admin"}])]

        findings = collect_findings(results)

        self.assertEqual(findings[0]["severity"], "high")
        self.assertEqual(findings[0]["category"], "authentication")

    def test_unrestricted_upload_is_high(self) -> None:
        results = [_nikto_result([{"id": "999102", "method": "POST", "msg": "Unrestricted file upload allowed"}])]

        findings = collect_findings(results)

        self.assertEqual(findings[0]["severity"], "high")
        self.assertEqual(findings[0]["category"], "file-upload")

    def test_outdated_software_is_medium(self) -> None:
        results = [_nikto_result([{"id": "999096", "method": "GET", "msg": "Apache 2.2.3 - outdated version"}])]

        findings = collect_findings(results)

        self.assertEqual(findings[0]["severity"], "medium")
        self.assertEqual(findings[0]["category"], "outdated-software")

    def test_missing_header_is_low(self) -> None:
        results = [
            _nikto_result([{"id": "999117", "method": "GET", "msg": "X-Frame-Options header is missing", "url": "/"}])
        ]

        findings = collect_findings(results)

        self.assertEqual(findings[0]["severity"], "low")
        self.assertEqual(findings[0]["category"], "security-header")
        self.assertIn("X-Frame-Options", findings[0]["title"])

    def test_informational_message_is_info(self) -> None:
        results = [_nikto_result([{"id": "999999", "method": "GET", "msg": "Server banner disclosed"}])]

        findings = collect_findings(results)

        self.assertEqual(findings[0]["severity"], "info")
        self.assertEqual(findings[0]["category"], "information")

    def test_evidence_contains_method_url_and_references(self) -> None:
        results = [
            _nikto_result(
                [
                    {
                        "id": "999100",
                        "method": "POST",
                        "msg": "Remote Code Execution in parameter id",
                        "url": "https://example.test/cgi-bin/x",
                        "references": ["https://example.test/advisory"],
                    }
                ]
            )
        ]

        findings = collect_findings(results)

        evidence = findings[0]["evidence"]
        self.assertIn("POST", evidence)
        self.assertIn("https://example.test/cgi-bin/x", evidence)
        self.assertIn("https://example.test/advisory", evidence)
        self.assertIn("999100", evidence)

    def test_duplicate_nikto_findings_are_deduplicated(self) -> None:
        duplicate = {"id": "999100", "method": "GET", "msg": "Remote Code Execution", "url": "https://example.test/x"}
        results = [_nikto_result([duplicate, dict(duplicate)])]

        findings = collect_findings(results)

        self.assertEqual(len(findings), 1)

    def test_recommendations_are_non_empty_and_actionable(self) -> None:
        results = [
            _nikto_result([{"id": "1", "method": "GET", "msg": "Remote Code Execution in parameter id"}]),
            _nikto_result([{"id": "2", "method": "GET", "msg": "Apache 2.2.3 - outdated version"}]),
        ]

        findings = collect_findings(results)

        for finding in findings:
            self.assertGreater(len(finding["recommendation"]), 20)


class NmapExposureTests(unittest.TestCase):
    def test_risky_service_is_reported_as_exposure(self) -> None:
        results = [
            _nmap_result(
                [
                    {
                        "port": 23,
                        "protocol": "tcp",
                        "service": {"name": "telnet", "product": "OpenBSD telnetd"},
                        "scripts": [],
                    }
                ]
            )
        ]

        findings = collect_findings(results)

        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding["source"], "nmap")
        self.assertEqual(finding["category"], "service-exposure")
        self.assertIn("telnet", finding["title"])
        self.assertIn("23/tcp", finding["evidence"])
        # The wording must not claim a confirmed vulnerability.
        evidence = finding["evidence"].lower()
        self.assertNotIn("confirmed vulnerability", evidence)
        self.assertIn("needs verification", evidence)
        self.assertIn("does not", evidence)

    def test_benign_ports_produce_no_findings(self) -> None:
        results = [
            _nmap_result(
                [
                    {"port": 80, "protocol": "tcp", "service": {"name": "http"}, "scripts": []},
                    {"port": 443, "protocol": "tcp", "service": {"name": "https"}, "scripts": []},
                    {"port": 22, "protocol": "tcp", "service": {"name": "ssh"}, "scripts": []},
                ]
            )
        ]

        self.assertEqual(collect_findings(results), [])

    def test_unidentified_service_uses_port_fallback(self) -> None:
        results = [_nmap_result([{"port": 6379, "protocol": "tcp", "service": {}, "scripts": []}])]

        findings = collect_findings(results)

        self.assertEqual(len(findings), 1)
        self.assertIn("redis", findings[0]["title"])

    def test_scripts_are_referenced_in_evidence(self) -> None:
        results = [
            _nmap_result(
                [
                    {
                        "port": 23,
                        "protocol": "tcp",
                        "service": {"name": "telnet"},
                        "scripts": [{"id": "banner", "output": "SSH-2.0"}],
                    }
                ]
            )
        ]

        findings = collect_findings(results)

        self.assertIn("banner", findings[0]["evidence"])

    def test_duplicate_ports_are_deduplicated(self) -> None:
        port = {"port": 23, "protocol": "tcp", "service": {"name": "telnet"}, "scripts": []}
        results = [_nmap_result([port, dict(port)])]

        findings = collect_findings(results)

        self.assertEqual(len(findings), 1)


class HttpHeaderTests(unittest.TestCase):
    def test_missing_headers_are_reported(self) -> None:
        results = [
            _http_result(
                [
                    {
                        "scheme": "https",
                        "status": 200,
                        "headers": {"server": "nginx"},
                        "title": "Example",
                    }
                ]
            )
        ]

        findings = collect_findings(results)

        titles = {finding["title"] for finding in findings}
        self.assertIn("Missing security header: X-Frame-Options", titles)
        self.assertIn("Missing security header: Content-Security-Policy", titles)
        self.assertIn("Missing security header: Strict-Transport-Security", titles)
        for finding in findings:
            self.assertIn(finding["severity"], {"low", "info"})
            self.assertEqual(finding["source"], "http")
            self.assertEqual(finding["category"], "security-header")

    def test_present_headers_are_not_reported(self) -> None:
        headers = {
            "strict-transport-security": "max-age=31536000",
            "content-security-policy": "default-src 'self'",
            "x-content-type-options": "nosniff",
            "x-frame-options": "DENY",
            "referrer-policy": "no-referrer",
            "permissions-policy": "geolocation=()",
        }
        results = [_http_result([{"scheme": "https", "status": 200, "headers": headers, "title": "Example"}])]

        self.assertEqual(collect_findings(results), [])

    def test_plain_http_does_not_require_hsts(self) -> None:
        results = [_http_result([{"scheme": "http", "status": 200, "headers": {"server": "nginx"}}])]

        titles = {finding["title"] for finding in collect_findings(results)}

        self.assertNotIn("Missing security header: Strict-Transport-Security", titles)

    def test_error_probe_is_ignored(self) -> None:
        results = [_http_result([{"scheme": "https", "error": "ConnectionRefusedError: refused"}])]

        self.assertEqual(collect_findings(results), [])

    def test_http_and_nikto_header_findings_are_deduplicated(self) -> None:
        results = [
            _nikto_result([{"id": "999117", "method": "GET", "msg": "X-Frame-Options header is missing", "url": "/"}]),
            _http_result([{"scheme": "https", "status": 200, "headers": {"server": "nginx"}}]),
        ]

        findings = collect_findings(results)

        frame_options = [finding for finding in findings if "X-Frame-Options" in finding["title"]]
        self.assertEqual(len(frame_options), 1)

    def test_http_findings_are_deduplicated_across_probes(self) -> None:
        results = [
            _http_result(
                [
                    {"scheme": "http", "status": 200, "headers": {}},
                    {"scheme": "https", "status": 200, "headers": {}},
                ]
            )
        ]

        findings = collect_findings(results)

        frame_options = [finding for finding in findings if "X-Frame-Options" in finding["title"]]
        self.assertEqual(len(frame_options), 1)


class DeduplicationAndSortingTests(unittest.TestCase):
    def test_duplicate_nuclei_findings_are_deduplicated(self) -> None:
        record = {
            "template-id": "tech-detect",
            "info": {"name": "Technology detection", "severity": "info"},
            "matched-at": "https://example.test",
        }
        results = [_nuclei_result([record, dict(record)])]

        findings = collect_findings(results)

        self.assertEqual(len(findings), 1)

    def test_findings_are_sorted_by_severity_then_source_and_title(self) -> None:
        results = [
            _nuclei_result(
                [
                    {
                        "template-id": "low-one",
                        "info": {"name": "Low finding", "severity": "low"},
                        "matched-at": "https://example.test/low",
                    },
                    {
                        "template-id": "critical-one",
                        "info": {"name": "Critical finding", "severity": "critical"},
                        "matched-at": "https://example.test/critical",
                    },
                ]
            ),
            _nikto_result([{"id": "1", "method": "GET", "msg": "Remote Code Execution in parameter id"}]),
        ]

        findings = collect_findings(results)

        self.assertEqual(
            [finding["severity"] for finding in findings],
            ["critical", "critical", "low"],
        )
        self.assertEqual(findings[0]["source"], "nikto")
        self.assertEqual(findings[1]["source"], "nuclei-http")

    def test_every_finding_has_exactly_the_expected_keys(self) -> None:
        results = [
            _nikto_result([{"id": "1", "method": "GET", "msg": "Remote Code Execution in parameter id"}]),
            _nmap_result([{"port": 23, "protocol": "tcp", "service": {"name": "telnet"}, "scripts": []}]),
            _http_result([{"scheme": "https", "status": 200, "headers": {}}]),
        ]

        findings = collect_findings(results)

        self.assertTrue(findings)
        for finding in findings:
            self.assertEqual(set(finding), FINDING_KEYS)
            self.assertIn(finding["severity"], SEVERITIES)


class LimitTests(unittest.TestCase):
    def _many_informational_findings(self, count: int) -> list[dict]:
        return [
            _nuclei_result(
                [
                    {
                        "template-id": f"template-{index}",
                        "info": {"name": f"Informational finding {index}", "severity": "info"},
                        "matched-at": f"https://example.test/{index}",
                    }
                    for index in range(count)
                ]
            )
        ]

    def test_default_limit_caps_the_result_list(self) -> None:
        findings = collect_findings(self._many_informational_findings(30))

        self.assertEqual(len(findings), 12)

    def test_explicit_limit_is_honoured(self) -> None:
        findings = collect_findings(self._many_informational_findings(30), limit=3)

        self.assertEqual(len(findings), 3)

    def test_limit_preserves_highest_priority_items(self) -> None:
        results = self._many_informational_findings(30)
        results.append(
            _nuclei_result(
                [
                    {
                        "template-id": "critical-template",
                        "info": {"name": "Critical finding", "severity": "critical"},
                        "matched-at": "https://example.test/critical",
                    }
                ]
            )
        )

        findings = collect_findings(results, limit=5)

        self.assertEqual(len(findings), 5)
        self.assertEqual(findings[0]["severity"], "critical")

    def test_zero_limit_returns_nothing(self) -> None:
        findings = collect_findings(self._many_informational_findings(5), limit=0)

        self.assertEqual(findings, [])


class SummaryTests(unittest.TestCase):
    def test_empty_summary_contains_all_severities_with_zero_counts(self) -> None:
        summary = summarize_findings([])

        self.assertEqual(summary, {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0})
        self.assertEqual(list(summary), list(SEVERITIES))

    def test_summary_counts_each_severity(self) -> None:
        findings = [
            {"severity": "critical"},
            {"severity": "critical"},
            {"severity": "high"},
            {"severity": "info"},
            {"severity": "unknown"},
        ]

        summary = summarize_findings(findings)

        self.assertEqual(summary["critical"], 2)
        self.assertEqual(summary["high"], 1)
        self.assertEqual(summary["medium"], 0)
        self.assertEqual(summary["low"], 0)
        self.assertEqual(summary["info"], 1)
        self.assertEqual(sum(summary.values()), 4)


class TerminalFormattingTests(unittest.TestCase):
    def _finding(self, severity: str = "high") -> dict:
        return {
            "severity": severity,
            "title": "Example finding",
            "source": "nuclei-http",
            "evidence": "matched-at: https://example.test",
            "recommendation": "Patch the affected component.",
            "category": "vulnerability",
        }

    def test_empty_findings_return_clear_message(self) -> None:
        self.assertEqual(format_terminal_findings([]), "No prioritized findings")

    def test_color_output_contains_ansi_sequences(self) -> None:
        output = format_terminal_findings([self._finding("critical")], use_color=True)

        self.assertIn("\x1b[", output)
        self.assertIn("CRITICAL", output)
        self.assertIn("Example finding", output)
        self.assertIn("nuclei-http", output)
        self.assertIn("matched-at", output)

    def test_no_color_output_has_no_ansi_sequences(self) -> None:
        output = format_terminal_findings([self._finding("high")], use_color=False)

        self.assertNotIn("\x1b", output)
        self.assertIn("HIGH", output)

    def test_each_severity_uses_a_distinct_color(self) -> None:
        colors: dict[str, str] = {}
        for severity in SEVERITIES:
            output = format_terminal_findings([self._finding(severity)], use_color=True)
            colors[severity] = output.split("\x1b[")[1].split("m")[0]

        self.assertEqual(len(set(colors.values())), len(SEVERITIES))
        self.assertEqual(colors["critical"], "1;31")
        self.assertEqual(colors["high"], "31")
        self.assertEqual(colors["medium"], "33")
        self.assertEqual(colors["low"], "34")
        self.assertEqual(colors["info"], "36")

    def test_evidence_is_indented(self) -> None:
        output = format_terminal_findings([self._finding()], use_color=False)

        lines = output.splitlines()
        self.assertEqual(len(lines), 3)
        self.assertTrue(lines[1].startswith(" "))
        self.assertTrue(lines[2].startswith("      "))
        self.assertIn("matched-at", lines[2])


class SanitizationTests(unittest.TestCase):
    def test_malicious_strings_are_preserved_without_terminal_escape_injection(self) -> None:
        payload = "\x1b[31mPWNED\x1b[0m \x07"
        results = [
            _nuclei_result(
                [
                    {
                        "template-id": "evil",
                        "info": {"name": f"Finding {payload}", "severity": "high"},
                        "matched-at": f"https://example.test/{payload}",
                    }
                ]
            )
        ]

        findings = collect_findings(results)
        output = format_terminal_findings(findings, use_color=False)

        self.assertNotIn("\x1b", output)
        self.assertNotIn("\x07", output)
        self.assertIn("PWNED", output)

    def test_control_characters_do_not_break_the_terminal_layout(self) -> None:
        finding = {
            "severity": "medium",
            "title": "Title\nwith\rnewlines",
            "source": "http",
            "evidence": "line one\nline two",
            "recommendation": "Do the thing.",
            "category": "exposure",
        }

        output = format_terminal_findings([finding], use_color=False)

        self.assertNotIn("\n\n", output)
        self.assertEqual(len(output.splitlines()), 3)

    def test_unicode_format_characters_are_stripped(self) -> None:
        finding = {
            "severity": "low",
            "title": "Title\u202egnihtto",
            "source": "http",
            "evidence": "evidence\u200b",
            "recommendation": "rec",
            "category": "exposure",
        }

        output = format_terminal_findings([finding], use_color=False)

        self.assertNotIn("\u202e", output)
        self.assertNotIn("\u200b", output)


class RobustnessTests(unittest.TestCase):
    def test_malformed_results_are_ignored(self) -> None:
        results = [
            {"name": "nuclei-http", "data": None},
            {"name": "nikto", "data": {"scans": "not-a-list"}},
            {"name": "nmap", "data": {"hosts": [{"open_ports": [{"port": "not-an-int"}]}]}},
            {"name": "http", "data": {"probes": [{"scheme": "https"}]}},
            {"name": "unknown-module", "data": {"findings": []}},
        ]

        self.assertEqual(collect_findings(results), [])

    def test_skipped_modules_are_ignored(self) -> None:
        results = [
            {
                "name": "nuclei-http",
                "status": "skipped",
                "data": {
                    "findings": [
                        {
                            "template-id": "x",
                            "info": {"name": "Should not appear", "severity": "critical"},
                            "matched-at": "https://example.test",
                        }
                    ]
                },
            }
        ]

        self.assertEqual(collect_findings(results), [])

    def test_active_flag_changes_recommendation_wording_only(self) -> None:
        results = [
            _nuclei_result(
                [
                    {
                        "template-id": "cve",
                        "info": {"name": "Some CVE", "severity": "critical"},
                        "matched-at": "https://example.test",
                    }
                ]
            )
        ]

        passive = collect_findings(results, active=False)
        active = collect_findings(results, active=True)

        self.assertEqual(passive[0]["severity"], active[0]["severity"])
        self.assertEqual(passive[0]["title"], active[0]["title"])
        self.assertNotEqual(passive[0]["recommendation"], active[0]["recommendation"])


class UniversalModuleTests(unittest.TestCase):
    def test_distinct_fuzzing_paths_are_not_collapsed(self) -> None:
        results = [
            {
                "name": "fuzzing",
                "status": "success",
                "data": {
                    "directories": [
                        {"url": "https://example.test/.env", "severity": "critical", "status": 200, "length": 100},
                        {
                            "url": "https://example.test/.git/config",
                            "severity": "critical",
                            "status": 200,
                            "length": 100,
                        },
                    ]
                },
            }
        ]

        findings = collect_findings(results)

        self.assertEqual(len(findings), 2)
        self.assertEqual({finding["severity"] for finding in findings}, {"critical"})

    def test_cloud_public_listing_is_prioritized(self) -> None:
        results = [
            {
                "name": "cloud-audit",
                "status": "success",
                "data": {
                    "public_listing": [
                        {
                            "bucket": "example-backup",
                            "provider": "aws-s3",
                            "host": "example-backup.s3.amazonaws.com",
                        }
                    ]
                },
            }
        ]

        findings = collect_findings(results)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "critical")
        self.assertIn("Public bucket", findings[0]["title"])

    def test_malformed_universal_payloads_are_ignored(self) -> None:
        results = [
            {"name": "dns-audit", "status": "success", "data": {"dangling_cname_candidates": "not-a-list"}},
            {"name": "web-audit", "status": "success", "data": {"js_analysis": [{"secret_candidates": "nope"}]}},
            {"name": "tls-audit", "status": "success", "data": {"findings": [None, "text"]}},
        ]

        self.assertEqual(collect_findings(results), [])

    def test_universal_evidence_is_sanitized(self) -> None:
        results = [
            {
                "name": "fuzzing",
                "status": "success",
                "data": {
                    "directories": [
                        {
                            "url": "https://example.test/\x1b[31mPWNED\x1b[0m",
                            "severity": "high",
                            "status": 200,
                            "length": 10,
                        }
                    ]
                },
            }
        ]

        findings = collect_findings(results)

        self.assertEqual(len(findings), 1)
        self.assertNotIn("\x1b", findings[0]["title"])
        self.assertIn("PWNED", findings[0]["title"])


if __name__ == "__main__":
    unittest.main()
