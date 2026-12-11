from __future__ import annotations

import stat
import tempfile
import unittest
from pathlib import Path

import yaml

from scope_scanner.analysis import generate_analysis
from scope_scanner.regression import compare_reports, write_regression_report


class AnalysisIntegrationTests(unittest.TestCase):
    def test_analysis_outputs_detection_graph_and_confidence(self) -> None:
        findings = [
            {
                "severity": "critical",
                "title": "Public bucket listing: example-backup",
                "source": "cloud-audit",
                "evidence": "aws-s3 / example-backup.s3.amazonaws.com",
                "recommendation": "Make the bucket private and review object ACLs.",
                "category": "public-cloud-bucket",
            }
        ]
        discoveries = [{"kind": "bucket", "value": "example-backup", "source": "cloud-audit", "metadata": {}}]
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            analysis = generate_analysis("example.com", findings, discoveries, output)
            manifest = analysis["detection_manifest"]
            self.assertIn("mitre_attack", manifest)
            self.assertTrue(any(path.endswith("sigma.yaml") for path in analysis["detection_files"].values()))
            self.assertIn("evidence_graph", analysis)
            self.assertIn("confidence", analysis)
            for relative in analysis["detection_files"].values():
                self.assertTrue((output / relative).is_file())
            self.assertIsInstance(yaml.safe_load((output / "detection" / "sigma.yaml").read_text()), dict)
            self.assertIn("critical_path", analysis["evidence_graph"])
            self.assertEqual(stat.S_IMODE((output / "evidence_graph.json").stat().st_mode), 0o600)

    def test_red_analysis_keeps_evidence_without_blue_detection_pack(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            analysis = generate_analysis("example.com", [], [], output, team="red")
            self.assertIsNone(analysis["detection_manifest"])
            self.assertEqual(analysis["detection_files"], {})
            self.assertFalse((output / "detection").exists())
            self.assertTrue((output / "evidence_graph.json").is_file())

    def test_regression_write_and_statuses(self) -> None:
        baseline = {"findings": [{"severity": "high", "title": "A", "category": "web"}]}
        current = {
            "findings": [
                {"severity": "low", "title": "A", "category": "web"},
                {"severity": "high", "title": "B", "category": "web"},
            ]
        }
        comparison = compare_reports(baseline, current)
        self.assertIn("fixed", comparison["entries"])
        self.assertIn("new", comparison["entries"])
        with tempfile.TemporaryDirectory() as directory:
            paths = write_regression_report(comparison, Path(directory))
            self.assertTrue(paths["json"].is_file())
            self.assertTrue(paths["html"].is_file())
            self.assertIn("regression", paths["html"].read_text().lower())


if __name__ == "__main__":
    unittest.main()
