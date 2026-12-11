"""Tests for :mod:`scope_scanner.regression`."""

from __future__ import annotations

import html
import json
import stat
import sys
import tempfile
import unittest
from pathlib import Path

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from scope_scanner.regression import (  # noqa: E402
    STATUSES,
    compare_reports,
    render_regression_html,
    write_regression_report,
)


def _finding(category: str, title: str, **extra: object) -> dict[str, object]:
    finding: dict[str, object] = {
        "category": category,
        "title": title,
        "severity": "medium",
        "status": "open",
    }
    finding.update(extra)
    return finding


class CompareReportsTests(unittest.TestCase):
    def test_all_regression_statuses_are_detected(self) -> None:
        baseline = {
            "findings": [
                _finding("fixed", "Removed finding"),
                _finding("web", "Explicitly resolved", status="resolved"),
                _finding("dns", "Severity increased", severity="medium"),
                _finding("tls", "Reopened", status="resolved"),
                _finding("cloud", "Stable finding", severity="low"),
            ]
        }
        current = {
            "findings": [
                _finding("web", "Explicitly resolved", status="resolved"),
                _finding("dns", "Severity increased", severity="critical"),
                _finding("tls", "Reopened", status="open"),
                _finding("cloud", "Stable finding", severity="low"),
                _finding("new", "New finding", severity="high"),
            ]
        }

        result = compare_reports(baseline, current)

        self.assertEqual(result["counts"], {"fixed": 2, "new": 1, "regressed": 2, "unchanged": 1})
        self.assertEqual(set(result["entries"]), set(STATUSES))
        self.assertIn("fixed::removed finding", result["entries"]["fixed"])
        self.assertIn("new::new finding", result["entries"]["new"])
        self.assertIn("dns::severity increased", result["entries"]["regressed"])
        self.assertIn("tls::reopened", result["entries"]["regressed"])
        self.assertIn("cloud::stable finding", result["entries"]["unchanged"])

        severity_entry = result["entries"]["regressed"]["dns::severity increased"]
        self.assertEqual(severity_entry["severity_change"], "medium->critical")
        self.assertIn("severity_increased", severity_entry["changes"])

        status_entry = result["entries"]["regressed"]["tls::reopened"]
        self.assertEqual(status_entry["status_change"], "resolved->open")
        self.assertIn("status_changed", status_entry["changes"])

    def test_baseline_only_and_current_only_are_supported(self) -> None:
        baseline = {"findings": [_finding("old", "Only in baseline")]}
        current = {"findings": [_finding("new", "Only in current")]}

        result = compare_reports(baseline, current)

        self.assertEqual(result["counts"]["fixed"], 1)
        self.assertEqual(result["counts"]["new"], 1)
        self.assertIsNone(result["entries"]["fixed"]["old::only in baseline"]["current"])
        self.assertIsNone(result["entries"]["new"]["new::only in current"]["baseline"])

    def test_empty_reports_are_supported(self) -> None:
        result = compare_reports({}, {})
        self.assertEqual(result["counts"], {"fixed": 0, "new": 0, "regressed": 0, "unchanged": 0})
        for status in STATUSES:
            self.assertEqual(result["entries"][status], {})

        result = compare_reports({"findings": []}, {"findings": []})
        self.assertEqual(result["counts"], {"fixed": 0, "new": 0, "regressed": 0, "unchanged": 0})

    def test_duplicate_findings_are_merged_deterministically(self) -> None:
        baseline = {
            "findings": [
                _finding("web", "Duplicate", severity="low", evidence_links=["https://example.test/one"]),
                _finding("web", "Duplicate", severity="high", evidence_links=["https://example.test/two"]),
            ]
        }
        current = {
            "findings": [
                _finding("web", "Duplicate", severity="high", evidence_links=["https://example.test/two"]),
                _finding("web", "Duplicate", severity="high", evidence_links=["https://example.test/three"]),
            ]
        }

        result = compare_reports(baseline, current)

        self.assertEqual(result["counts"]["unchanged"], 1)
        entry = result["entries"]["unchanged"]["web::duplicate"]
        self.assertEqual(entry["baseline_severity"], "high")
        self.assertEqual(
            entry["evidence_links"],
            ["https://example.test/one", "https://example.test/two", "https://example.test/three"],
        )

    def test_keys_are_normalized_and_entries_are_sorted(self) -> None:
        baseline = {
            "findings": [
                _finding("Zulu", " Same  Title "),
                _finding("alpha", "First"),
                _finding("alpha", "Another"),
            ]
        }
        current = {"findings": []}

        result = compare_reports(baseline, current)
        keys = list(result["entries"]["fixed"])

        self.assertEqual(keys, sorted(keys))
        self.assertEqual(keys, ["alpha::another", "alpha::first", "zulu::same title"])

    def test_evidence_links_are_preserved(self) -> None:
        baseline = {
            "findings": [
                _finding(
                    "web",
                    "Linked",
                    evidence_links=["https://baseline.test/evidence"],
                    evidence="matched-at: https://baseline.test/matched",
                )
            ]
        }
        current = {
            "findings": [
                _finding(
                    "web",
                    "Linked",
                    evidence_links=["https://current.test/evidence"],
                )
            ]
        }

        entry = compare_reports(baseline, current)["entries"]["unchanged"]["web::linked"]
        self.assertEqual(
            entry["evidence_links"],
            [
                "https://baseline.test/evidence",
                "https://baseline.test/matched",
                "https://current.test/evidence",
            ],
        )


class RegressionHtmlTests(unittest.TestCase):
    def test_html_escapes_content_and_uses_colored_status_labels(self) -> None:
        data = compare_reports(
            {
                "findings": [
                    _finding(
                        "web",
                        "<script>alert('x')</script>",
                        status="resolved",
                        evidence_links=["https://example.test/evidence"],
                    )
                ]
            },
            {"findings": []},
        )

        document = render_regression_html(data)

        self.assertTrue(document.startswith("<!DOCTYPE html>"))
        self.assertIn("<style>", document)
        self.assertNotIn("<script>alert", document)
        self.assertIn(html.escape("<script>alert('x')</script>"), document)
        self.assertIn("badge-fixed", document)
        self.assertIn("badge-new", document)
        self.assertIn("badge-regressed", document)
        self.assertIn("badge-unchanged", document)
        self.assertIn('href="https://example.test/evidence"', document)

    def test_unsafe_links_are_not_rendered_as_hrefs(self) -> None:
        data = {
            "counts": {"fixed": 0, "new": 1, "regressed": 0, "unchanged": 0},
            "entries": {
                "new": {
                    "web::unsafe": {
                        "title": "Unsafe",
                        "evidence_links": ["javascript:alert(1)"],
                    }
                }
            },
        }
        document = render_regression_html(data)
        self.assertNotIn('href="javascript:', document)
        self.assertIn("javascript:alert(1)", document)


class WriteRegressionReportTests(unittest.TestCase):
    def test_writes_json_and_private_standalone_html(self) -> None:
        data = compare_reports(
            {"findings": [_finding("web", "Finding", evidence_links=["https://example.test/evidence"])]},
            {"findings": []},
        )
        with tempfile.TemporaryDirectory() as temporary:
            output_dir = Path(temporary) / "private" / "regression"
            paths = write_regression_report(data, output_dir)

            self.assertEqual(sorted(paths), ["html", "json"])
            self.assertEqual(paths["json"].name, "regression.json")
            self.assertEqual(paths["html"].name, "regression.html")
            self.assertTrue(paths["json"].is_file())
            self.assertTrue(paths["html"].is_file())

            payload = json.loads(paths["json"].read_text(encoding="utf-8"))
            self.assertEqual(payload["counts"], data["counts"])
            self.assertIn("web::finding", payload["entries"]["fixed"])

            document = paths["html"].read_text(encoding="utf-8")
            self.assertIn("ScopeScan regression report", document)
            self.assertIn("https://example.test/evidence", document)
            self.assertNotIn("<script", document)
            self.assertNotIn("<link", document)

            self.assertEqual(stat.S_IMODE(output_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(paths["json"].stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(paths["html"].stat().st_mode), 0o600)

            leftovers = [path.name for path in output_dir.iterdir() if path.name.endswith(".tmp")]
            self.assertEqual(leftovers, [])

    def test_empty_comparison_can_be_written(self) -> None:
        data = compare_reports({}, {})
        with tempfile.TemporaryDirectory() as temporary:
            paths = write_regression_report(data, Path(temporary))
            payload = json.loads(paths["json"].read_text(encoding="utf-8"))
            self.assertEqual(payload["counts"], {"fixed": 0, "new": 0, "regressed": 0, "unchanged": 0})
            self.assertIn("No entries", paths["html"].read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
