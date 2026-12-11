from __future__ import annotations

import concurrent.futures
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from scope_scanner import cli
from scope_scanner.models import ModuleResult
from scope_scanner.modules import ScanContext, ScanModule
from scope_scanner.orchestrator import ExecutionPhase
from scope_scanner.report import render_html, write_reports
from scope_scanner.runner import run_command
from scope_scanner.scope import ScopeError, normalize_target


class ConcurrencyStressTests(unittest.TestCase):
    def test_parallel_commands_complete_without_cross_contamination(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def run(index: int):
                return index, run_command(
                    f"worker-{index}",
                    [sys.executable, "-c", f"print('artifact-{index}')"],
                    root / str(index),
                    10,
                )

            started = time.monotonic()
            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as executor:
                results = list(executor.map(run, range(18)))
            self.assertLess(time.monotonic() - started, 15)
            for index, result in results:
                self.assertEqual(result.status, "success")
                content = (root / str(index) / f"worker-{index}.stdout.txt").read_text().strip()
                self.assertEqual(content, f"artifact-{index}")

    def test_parallel_timeouts_kill_process_groups(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def run(index: int):
                return run_command(
                    f"sleeper-{index}",
                    [sys.executable, "-c", "import os,time; print(os.getpid(), flush=True); time.sleep(30)"],
                    root / str(index),
                    1,
                )

            started = time.monotonic()
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
                results = list(executor.map(run, range(4)))
            self.assertLess(time.monotonic() - started, 8)
            for index, result in enumerate(results):
                self.assertEqual(result.status, "timeout")
                pid = int((root / str(index) / f"sleeper-{index}.stdout.txt").read_text().strip())
                with self.assertRaises(ProcessLookupError):
                    os.kill(pid, 0)

    def test_same_target_scans_use_distinct_report_directories(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            scope = root / "scope.txt"
            scope.write_text("127.0.0.1/32\n", encoding="utf-8")

            def successful(context: ScanContext) -> ModuleResult:
                result = ModuleResult(name="demo")
                result.finish("success")
                return result

            module = ScanModule("demo", "quick", None, False, successful)
            arguments = [
                "127.0.0.1",
                "--transport",
                "direct",
                "--scope",
                str(scope),
                "--output",
                str(root / "reports"),
                "--yes",
            ]
            with patch("scope_scanner.cli.build_execution_plan", return_value=[ExecutionPhase("test", (module,))]):
                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
                    codes = list(executor.map(lambda _: cli.main(arguments), range(2)))
            self.assertEqual(codes, [0, 0])
            report_dirs = list((root / "reports").iterdir())
            self.assertEqual(len(report_dirs), 2)
            for report_dir in report_dirs:
                self.assertTrue((report_dir / "report.json").is_file())
                self.assertTrue((report_dir / "report.html").is_file())

    def test_concurrent_atomic_reports_remain_valid(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def write(index: int):
                report = {
                    "metadata": {"target": f"target-{index}"},
                    "summary": {"success": 1},
                    "results": [],
                }
                return write_reports(report, root)

            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as executor:
                list(executor.map(write, range(12)))
            payload = json.loads((root / "report.json").read_text())
            self.assertTrue(payload["metadata"]["target"].startswith("target-"))
            self.assertIn("<!DOCTYPE html>", (root / "report.html").read_text())
            self.assertEqual(list(root.glob("*.tmp")), [])


class ResourceStressTests(unittest.TestCase):
    def test_large_report_is_bounded_and_complete(self) -> None:
        report = {
            "metadata": {"target": "stress.test"},
            "summary": {"success": 1000},
            "results": [
                {
                    "name": f"module-{index}",
                    "status": "success",
                    "summary": "x" * 128,
                    "data": {"index": index, "values": list(range(10))},
                }
                for index in range(1000)
            ],
        }
        started = time.monotonic()
        document = render_html(report)
        self.assertLess(time.monotonic() - started, 10)
        self.assertIn("module-999", document)
        self.assertGreater(len(document), 100_000)

    def test_target_parser_rejects_malformed_input_at_scale(self) -> None:
        invalid = [f"bad value-{index}.test" for index in range(250)] + [
            f"https://target-{index}.test" for index in range(250)
        ]
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(ScopeError):
                normalize_target(value)


if __name__ == "__main__":
    unittest.main()
