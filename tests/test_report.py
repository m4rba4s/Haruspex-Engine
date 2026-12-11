"""Tests for :mod:`scope_scanner.report`."""

from __future__ import annotations

import html
import json
import sys
import tempfile
import unittest
from pathlib import Path

# Allow the test module to be executed directly (``python tests/test_report.py``)
# as well as through ``python -m unittest`` from the project root.
_PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from scope_scanner.report import render_html, write_reports  # noqa: E402


def _sample_report() -> dict:
    return {
        "metadata": {
            "tool": "scope-scanner",
            "version": "1.0.0",
            "target": "example.test",
            "started_at": "2026-12-10T10:00:00+00:00",
            "finished_at": "2026-12-10T10:00:12+00:00",
            "duration_seconds": 12.5,
            "profile": "default",
            "transport": "local",
            "scope_file": "scope.txt",
        },
        "results": [
            {
                "name": "dns",
                "status": "success",
                "command": ["python", "-m", "scope_scanner.modules.dns", "example.test"],
                "started_at": "2026-12-10T10:00:01+00:00",
                "duration_seconds": 1.25,
                "return_code": 0,
                "stdout_file": "dns.stdout.txt",
                "stderr_file": "dns.stderr.txt",
                "summary": "Resolved 3 records",
                "error": None,
                "data": {"records": ["example.test"]},
            },
            {
                "name": "ports",
                "status": "error",
                "command": ["nmap", "-p", "1-1024", "example.test"],
                "started_at": "2026-12-10T10:00:02+00:00",
                "duration_seconds": 8.75,
                "return_code": 1,
                "stdout_file": "ports.stdout.txt",
                "stderr_file": "ports.stderr.txt",
                "summary": "",
                "error": "Command exited with status 1",
                "data": None,
            },
        ],
        "summary": {
            "success": 1,
            "error": 1,
            "timeout": 0,
            "skipped": 0,
            "running": 0,
        },
        "generated_files": ["dns.stdout.txt", "ports.stdout.txt"],
    }


class WriteReportsTests(unittest.TestCase):
    def test_creates_output_directory_and_files(self) -> None:
        report = _sample_report()
        with tempfile.TemporaryDirectory() as temporary:
            output_dir = Path(temporary) / "nested" / "reports"
            paths = write_reports(report, output_dir)

            self.assertTrue(output_dir.is_dir(), "output_dir (with parents) must be created")
            self.assertEqual(sorted(paths), ["html", "json"])

            json_path = paths["json"]
            html_path = paths["html"]
            self.assertEqual(json_path.name, "report.json")
            self.assertEqual(html_path.name, "report.html")
            self.assertEqual(json_path.parent, output_dir)
            self.assertEqual(html_path.parent, output_dir)
            self.assertTrue(json_path.is_file())
            self.assertTrue(html_path.is_file())

    def test_json_document_is_pretty_utf8_and_complete(self) -> None:
        report = _sample_report()
        with tempfile.TemporaryDirectory() as temporary:
            paths = write_reports(report, Path(temporary))
            raw = paths["json"].read_text(encoding="utf-8")

            self.assertIn('\n  "metadata"', raw, "JSON must be pretty printed")
            payload = json.loads(raw)
            self.assertEqual(payload["metadata"]["target"], "example.test")
            self.assertEqual(payload["summary"]["success"], 1)
            self.assertEqual(len(payload["results"]), 2)
            self.assertEqual(payload["results"][0]["name"], "dns")
            self.assertEqual(payload["results"][1]["error"], "Command exited with status 1")
            self.assertEqual(payload["generated_files"], ["dns.stdout.txt", "ports.stdout.txt"])

    def test_html_document_is_self_contained(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            paths = write_reports(_sample_report(), Path(temporary))
            document = paths["html"].read_text(encoding="utf-8")

            self.assertTrue(document.startswith("<!DOCTYPE html>"))
            self.assertIn("<style>", document)
            self.assertIn("</style>", document)
            self.assertNotIn("<script", document)
            self.assertNotIn("http://", document)
            self.assertNotIn("https://", document)
            self.assertNotIn("<link", document)

    def test_html_contains_metadata_summary_and_modules(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            paths = write_reports(_sample_report(), Path(temporary))
            document = paths["html"].read_text(encoding="utf-8")

            self.assertIn('id="metadata"', document)
            self.assertIn('id="summary"', document)
            self.assertIn('id="modules"', document)
            self.assertIn("Scope-limited authorized scan", document)
            self.assertIn("example.test", document)
            self.assertIn("scope-scanner", document)

            # Metadata fields.
            self.assertIn("Scope file", document)
            self.assertIn("scope.txt", document)
            self.assertIn("12.50 s", document)

            # Summary counts are present.
            self.assertIn("Summary", document)
            self.assertIn("Success", document)
            self.assertIn("Timeout", document)
            self.assertIn("Skipped", document)
            self.assertIn("Running", document)
            self.assertIn("Modules", document)

            # Modules, commands, errors and data.
            self.assertIn("dns", document)
            self.assertIn("ports", document)
            self.assertIn("nmap -p 1-1024 example.test", document)
            self.assertIn("Command exited with status 1", document)
            self.assertIn("example.test", document)
            self.assertIn("records", document)

            # Status badges.
            for status in ("success", "error", "timeout", "skipped", "running"):
                self.assertIn(f"badge-{status}", document)

            # Raw output links.
            self.assertIn('href="dns.stdout.txt"', document)
            self.assertIn('href="ports.stderr.txt"', document)


class PurpleReportTests(unittest.TestCase):
    def test_confidence_attack_path_and_regression_are_rendered(self) -> None:
        report = _sample_report()
        report["findings"] = [
            {
                "severity": "high",
                "title": " Public   Bucket ",
                "category": " CLOUD ",
                "source": "cloud-audit",
                "evidence": "provider confirmed",
                "recommendation": "Make private",
            }
        ]
        report["confidence"] = {
            "cloud::public bucket": {"score": 0.93, "level": "very_high", "rationale": "independent evidence"}
        }
        report["evidence_graph"] = {
            "critical_path_detail": {"steps": [{"label": "example.test"}, {"label": "Public <bucket>"}]},
            "mermaid": "graph TD; target-->bucket",
            "dot": "digraph { target -> bucket }",
        }
        report["regression"] = {"counts": {"fixed": 1, "new": 0, "regressed": 0, "unchanged": 2}}
        document = render_html(report)
        self.assertIn("Confidence: 0.93 (very_high)", document)
        self.assertIn("example.test", document)
        self.assertIn("Public &lt;bucket&gt;", document)
        self.assertIn("fixed: 1", document)
        self.assertNotIn("Public <bucket>", document)


class EscapingTests(unittest.TestCase):
    def test_malicious_values_are_escaped(self) -> None:
        report = _sample_report()
        report["metadata"]["target"] = '<script>alert("xss")</script>'
        report["results"][0]["name"] = "<img src=x onerror=alert(1)>"
        report["results"][0]["summary"] = "<b>bold</b>"
        report["results"][0]["command"] = ["echo", "<script>alert(2)</script>"]
        report["results"][0]["data"] = {"payload": "<iframe src=evil></iframe>"}

        with tempfile.TemporaryDirectory() as temporary:
            paths = write_reports(report, Path(temporary))
            document = paths["html"].read_text(encoding="utf-8")

            self.assertNotIn("<script>", document)
            self.assertNotIn("<img", document)
            self.assertNotIn("<b>bold</b>", document)
            self.assertNotIn("<iframe", document)

            # The payload is still present, but escaped.
            self.assertIn(html.escape('<script>alert("xss")</script>'), document)
            self.assertIn(html.escape("<img src=x onerror=alert(1)>"), document)
            self.assertIn(html.escape("<iframe src=evil></iframe>"), document)

    def test_traversal_and_absolute_paths_are_not_linked(self) -> None:
        report = _sample_report()
        report["results"][0]["stdout_file"] = "../../etc/passwd"
        report["results"][1]["stderr_file"] = "/etc/shadow"

        with tempfile.TemporaryDirectory() as temporary:
            paths = write_reports(report, Path(temporary))
            document = paths["html"].read_text(encoding="utf-8")

            # No traversal or absolute path is turned into a link.
            self.assertNotIn('href="../', document)
            self.assertNotIn('href="/etc/shadow"', document)


class PathHandlingTests(unittest.TestCase):
    def test_paths_are_serialized_as_strings(self) -> None:
        report = _sample_report()
        report["metadata"]["scope_file"] = Path("/tmp/scope.txt")
        report["results"][0]["stdout_file"] = Path("dns.stdout.txt")
        report["results"][0]["data"] = {"path": Path("/tmp/dns.json")}

        with tempfile.TemporaryDirectory() as temporary:
            paths = write_reports(report, Path(temporary))
            payload = json.loads(paths["json"].read_text(encoding="utf-8"))

            self.assertEqual(payload["metadata"]["scope_file"], "/tmp/scope.txt")
            self.assertEqual(payload["results"][0]["stdout_file"], "dns.stdout.txt")
            self.assertEqual(payload["results"][0]["data"]["path"], "/tmp/dns.json")

    def test_render_html_accepts_paths_without_raising(self) -> None:
        report = _sample_report()
        report["metadata"]["scope_file"] = Path("/tmp/scope.txt")
        report["results"][0]["stdout_file"] = Path("dns.stdout.txt")

        document = render_html(report)
        self.assertIn("scope.txt", document)
        self.assertIn('href="dns.stdout.txt"', document)


class RenderHtmlTests(unittest.TestCase):
    def test_render_html_does_not_mutate_report(self) -> None:
        report = _sample_report()
        snapshot = json.dumps(report, sort_keys=True)
        render_html(report)
        self.assertEqual(json.dumps(report, sort_keys=True), snapshot)

    def test_render_html_handles_empty_and_unknown_shapes(self) -> None:
        document = render_html({})
        self.assertIn("No metadata was recorded", document)
        self.assertIn("No modules were executed", document)

        document = render_html(
            {
                "metadata": "not-a-mapping",
                "results": "not-a-list",
                "summary": ["not", "a", "mapping"],
            }
        )
        self.assertIn("No modules were executed", document)

    def test_unknown_status_is_rendered_as_badge(self) -> None:
        report = _sample_report()
        report["results"][0]["status"] = "weird-status"
        document = render_html(report)
        self.assertIn("badge-unknown", document)
        self.assertIn("weird-status", document)


if __name__ == "__main__":
    unittest.main()
