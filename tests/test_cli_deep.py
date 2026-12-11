from __future__ import annotations

import argparse
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from scope_scanner import cli
from scope_scanner.models import ModuleResult
from scope_scanner.modules import ScanContext, ScanModule
from scope_scanner.orchestrator import ExecutionPhase
from scope_scanner.scope import ScopeError


class MainIntegrationTests(unittest.TestCase):
    def _scope_file(self, root: Path) -> Path:
        path = root / "scope.txt"
        path.write_text("127.0.0.1/32\n", encoding="utf-8")
        return path

    def test_main_executes_and_writes_reports(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            scope = self._scope_file(root)

            def successful(context: ScanContext) -> ModuleResult:
                result = ModuleResult(name="demo")
                result.finish("success", summary="complete")
                return result

            module = ScanModule("demo", "quick", None, False, successful)
            with patch("scope_scanner.cli.build_execution_plan", return_value=[ExecutionPhase("test", (module,))]):
                code = cli.main(
                    [
                        "127.0.0.1",
                        "--transport",
                        "direct",
                        "--scope",
                        str(scope),
                        "--output",
                        str(root / "reports"),
                        "--yes",
                    ]
                )
            self.assertEqual(code, 0)
            reports = list((root / "reports").glob("*/report.json"))
            self.assertEqual(len(reports), 1)
            self.assertIn('"target": "127.0.0.1"', reports[0].read_text())

    def test_blue_main_writes_detection_and_regression_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            scope = self._scope_file(root)
            baseline = root / "baseline.json"
            findings = [
                {"severity": "high", "title": "First issue", "category": "web", "source": "demo"},
                {"severity": "low", "title": "Second issue", "category": "web", "source": "demo"},
            ]
            baseline.write_text(json.dumps({"results": [], "findings": findings}), encoding="utf-8")

            def successful(_: ScanContext) -> ModuleResult:
                result = ModuleResult(name="demo")
                result.finish("success")
                return result

            module = ScanModule("demo", "quick", None, False, successful)
            with (
                patch("scope_scanner.cli.build_execution_plan", return_value=[ExecutionPhase("test", (module,))]),
                patch("scope_scanner.cli.collect_findings", return_value=findings),
            ):
                code = cli.main(
                    [
                        "127.0.0.1",
                        "--team",
                        "blue",
                        "--active",
                        "--transport",
                        "direct",
                        "--scope",
                        str(scope),
                        "--output",
                        str(root / "reports"),
                        "--compare",
                        str(baseline),
                        "--findings-limit",
                        "1",
                        "--yes",
                    ]
                )
            self.assertEqual(code, 0)
            report_path = next((root / "reports").glob("*/report.json"))
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["metadata"]["team"], "blue")
            self.assertFalse(report["metadata"]["active"])
            self.assertIn("regression", report)
            self.assertEqual(len(report["findings"]), 2)
            self.assertEqual(report["regression"]["counts"]["unchanged"], 2)
            self.assertEqual(report["regression"]["counts"]["fixed"], 0)
            self.assertEqual(report["generated_files"]["evidence_graph_json"], "evidence_graph.json")
            self.assertEqual(report["generated_files"]["regression_json"], "regression.json")
            self.assertTrue((report_path.parent / "regression.html").is_file())
            self.assertTrue((report_path.parent / "detection" / "sigma.yaml").is_file())

    def test_main_internal_failure_kills_active_processes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            scope = self._scope_file(root)

            def broken(_: ScanContext) -> ModuleResult:
                raise RuntimeError("boom")

            module = ScanModule("broken", "quick", None, False, broken)
            with (
                patch("scope_scanner.cli.build_execution_plan", return_value=[ExecutionPhase("test", (module,))]),
                patch("scope_scanner.orchestrator.execute_module", side_effect=RuntimeError("executor boom")),
                patch("scope_scanner.orchestrator.terminate_active_processes") as terminate,
                self.assertRaises(SystemExit) as raised,
            ):
                cli.main(
                    [
                        "127.0.0.1",
                        "--transport",
                        "direct",
                        "--scope",
                        str(scope),
                        "--output",
                        str(root / "reports"),
                        "--yes",
                    ]
                )
            self.assertEqual(raised.exception.code, 1)
            terminate.assert_called_once()

    def test_interactive_eof_and_confirmation_eof_are_clean_cancellation(self) -> None:
        with patch("builtins.input", side_effect=EOFError):
            self.assertEqual(cli.main([]), 2)
        with tempfile.TemporaryDirectory() as directory:
            scope = self._scope_file(Path(directory))
            with patch("builtins.input", side_effect=EOFError):
                self.assertEqual(cli.main(["127.0.0.1", "--scope", str(scope), "--transport", "direct"]), 2)

    def test_load_json_report_validation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            with self.assertRaises(ScopeError):
                cli._load_json_report(path)
            path.write_text('{"results": []}', encoding="utf-8")
            self.assertEqual(cli._load_json_report(path)["results"], [])
            path.write_text('{"not_results": true}', encoding="utf-8")
            with self.assertRaises(ScopeError):
                cli._load_json_report(path)
            path.write_text("not-json", encoding="utf-8")
            with self.assertRaises(ScopeError):
                cli._load_json_report(path)
            with path.open("wb") as handle:
                handle.truncate(33 * 1024 * 1024)
            with self.assertRaises(ScopeError):
                cli._load_json_report(path)

    def test_tool_status_and_argument_validation(self) -> None:
        with patch("sys.stdout", new=io.StringIO()):
            self.assertEqual(cli.tool_status(), 0)
        for arguments in (["--workers", "0"], ["--timeout", "1"], ["--nuclei-rate", "0"], ["--max-artifact-mb", "0"]):
            with self.subTest(arguments=arguments), self.assertRaises(SystemExit):
                cli._validate_args(
                    argparse.Namespace(
                        **{
                            "workers": 2,
                            "timeout": 600,
                            "nuclei_timeout": 1800,
                            "nuclei_rate": 25,
                            "max_artifact_mb": 64,
                            "findings_limit": 12,
                            "profile": "standard",
                            "transport": "direct",
                            **dict((key.lstrip("-").replace("-", "_"), int(value)) for key, value in [arguments]),
                        }
                    ),
                    cli.build_parser(),
                )


class OniuxSupervisorTests(unittest.TestCase):
    def test_namespace_attestation_returns_nonce(self) -> None:
        read_fd, write_fd = os.pipe()
        environment = {
            "SCOPE_SCAN_PARENT_NETNS": "parent",
            "SCOPE_SCAN_ONIUX_NONCE": "nonce-value",
            "SCOPE_SCAN_READY_FD": str(write_fd),
        }
        with (
            patch.dict(os.environ, environment, clear=False),
            patch("scope_scanner.cli._network_namespace", return_value="child"),
        ):
            cli._attest_oniux_child()
            self.assertEqual(os.environ["SCOPE_SCAN_ONIUX_ACTIVE"], "1")
        self.assertEqual(os.read(read_fd, 11), b"nonce-value")
        os.close(read_fd)

    def test_namespace_attestation_rejects_same_namespace(self) -> None:
        with (
            patch.dict(os.environ, {"SCOPE_SCAN_PARENT_NETNS": "same"}, clear=False),
            patch("scope_scanner.cli._network_namespace", return_value="same"),
            self.assertRaises(ScopeError),
        ):
            cli._attest_oniux_child()

    def _args(self, root: Path) -> argparse.Namespace:
        return argparse.Namespace(
            target="example.com",
            scope=root / "scope.txt",
            profile="deep",
            team="blue",
            transport="oniux",
            output=root / "reports",
            workers=2,
            timeout=600,
            nuclei_timeout=1800,
            nuclei_rate=25,
            nuclei_templates=None,
            max_artifact_mb=64,
            findings_limit=12,
            no_color=False,
            resume=None,
            compare=None,
            active=False,
            allow_private=False,
            yes=True,
        )

    def test_supervisor_validates_nonce_and_waits(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            process = Mock()
            process.poll.return_value = 0
            process.wait.return_value = 0

            def start(command, **kwargs):
                environment = kwargs["env"]
                os.write(int(environment["SCOPE_SCAN_READY_FD"]), environment["SCOPE_SCAN_ONIUX_NONCE"].encode())
                return process

            with (
                patch("scope_scanner.cli.shutil.which", return_value=sys.executable),
                patch("scope_scanner.cli.subprocess.Popen", side_effect=start) as popen,
            ):
                result = cli._exec_oniux(self._args(Path(directory)))
            self.assertEqual(result, 0)
            command = popen.call_args.args[0]
            self.assertEqual(command[1], "--no-private-tmp")
            self.assertIn("--no-private-tmp", command)
            self.assertEqual(command[command.index("--team") + 1], "blue")
            process.wait.assert_called_once()

    def test_supervisor_kills_failed_startup(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            process = Mock()
            process.poll.return_value = None
            process.wait.return_value = 0
            with (
                patch("scope_scanner.cli.shutil.which", return_value=sys.executable),
                patch("scope_scanner.cli.subprocess.Popen", return_value=process),
                patch("scope_scanner.cli.select.select", return_value=([], [], [])),
                patch("scope_scanner.cli.os.killpg") as kill,
                self.assertRaises(ScopeError),
            ):
                cli._exec_oniux(self._args(Path(directory)))
            kill.assert_called_once()


class BinaryFingerprintTests(unittest.TestCase):
    def test_fingerprint_is_stable_and_path_is_pinned(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "demo"
            binary.write_bytes(b"demo-binary")
            module = ScanModule("demo", "quick", "demo", False, lambda _: ModuleResult(name="demo"))
            context = ScanContext("example.com", "domain", "quick", "direct", Path(directory), 60)
            with patch("scope_scanner.cli.shutil.which", return_value=str(binary)):
                result = cli._fingerprint_binaries([module], context)
            self.assertEqual(context.binary_paths["demo"], str(binary))
            self.assertEqual(len(result["demo"]["sha256"]), 64)


if __name__ == "__main__":
    unittest.main()
