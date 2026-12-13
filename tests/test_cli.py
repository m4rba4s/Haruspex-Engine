from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scope_scanner import cli
from scope_scanner.scope import Scope, ScopeError


class CliTests(unittest.TestCase):
    def test_oniux_is_default_transport(self) -> None:
        args = cli.build_parser().parse_args(["example.com"])
        self.assertEqual(args.transport, "oniux")

    def test_oniux_wraps_complete_scanner_process(self) -> None:
        with patch("scope_scanner.cli._exec_oniux", return_value=17) as execute:
            code = cli.main(["example.com", "--scope", "scope.txt", "--active", "--yes"])
        self.assertEqual(code, 17)
        arguments = execute.call_args.args[0]
        self.assertEqual(arguments.target, "example.com")
        self.assertEqual(arguments.transport, "oniux")
        self.assertTrue(arguments.active)
        self.assertTrue(arguments.yes)

    def test_missing_oniux_fails_before_scanning(self) -> None:
        with patch("scope_scanner.cli.shutil.which", return_value=None), self.assertRaises(SystemExit) as raised:
            cli.main(["example.com", "--yes"])
        self.assertEqual(raised.exception.code, 2)

    def test_interactive_direct_selection_bypasses_oniux(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            scope = Path(directory) / "scope.txt"
            scope.write_text("127.0.0.1/32\n", encoding="utf-8")
            answers = iter(["3", "127.0.0.1", "quick", "direct", "n", "n", "NO"])
            with (
                patch("builtins.input", side_effect=lambda _="": next(answers)),
                patch("scope_scanner.cli._exec_oniux") as execute,
            ):
                code = cli.main(["--scope", str(scope), "--output", str(Path(directory) / "reports")])
        self.assertEqual(code, 2)
        execute.assert_not_called()

    def test_out_of_scope_target_never_creates_report(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            scope = Path(directory) / "scope.txt"
            output = Path(directory) / "reports"
            scope.write_text("example.com\n", encoding="utf-8")
            with self.assertRaises(SystemExit) as raised:
                cli.main(
                    [
                        "outside.test",
                        "--scope",
                        str(scope),
                        "--transport",
                        "direct",
                        "--output",
                        str(output),
                        "--yes",
                    ]
                )
            self.assertEqual(raised.exception.code, 2)
            self.assertFalse(output.exists())

    def test_extract_interactive_target_handles_urls_and_rejects_bad_inputs(self) -> None:
        self.assertEqual(cli._extract_interactive_target("https://Example.COM:8443/login"), ("domain", "example.com"))
        self.assertEqual(cli._extract_interactive_target("example.com:443/path"), ("domain", "example.com"))
        self.assertEqual(cli._extract_interactive_target("http://127.0.0.1:8080/api"), ("ip", "127.0.0.1"))
        self.assertEqual(cli._extract_interactive_target("2001:0db8::1"), ("ip", "2001:db8::1"))
        self.assertEqual(cli._extract_interactive_target("https://[2001:db8::1]:8443/"), ("ip", "2001:db8::1"))
        for bad in ("", "https://user:pass@example.com", "https:///", "https://[::1/bad", "[::1/bad", "bad domain"):
            with self.subTest(bad=bad), self.assertRaises(ScopeError):
                cli._extract_interactive_target(bad)

    def test_interactive_retries_typos_and_accepts_numeric_choices(self) -> None:
        args = cli.build_parser().parse_args([])
        answers = iter(["1", "bad domain", "https://example.com/test", "standart", "2", "bogus", "1", "n", "n"])
        with patch("builtins.input", side_effect=lambda _="": next(answers)):
            cli._interactive(args)
        self.assertEqual(args.team, "red")
        self.assertEqual(args.target, "example.com")
        self.assertEqual(args.profile, "standard")
        self.assertEqual(args.transport, "direct")
        self.assertFalse(args.active)
        self.assertFalse(args.allow_private)

    def test_interactive_auto_adds_domain_and_subdomains_to_scope(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            scope_path = Path(directory) / "scope.txt"
            scope_path.write_text("127.0.0.1/32", encoding="utf-8")
            answers = iter(["1", "https://lab.example.com/app", "1", "2", "n", "n", "y", "y"])
            with (
                patch("builtins.input", side_effect=lambda _="": next(answers)),
                patch("scope_scanner.cli._exec_oniux", return_value=0) as execute,
            ):
                code = cli.main(["--scope", str(scope_path), "--output", str(Path(directory) / "reports")])
            self.assertEqual(code, 0)
            execute.assert_called_once()
            loaded = Scope.load(scope_path)
            self.assertTrue(loaded.allows("lab.example.com"))
            self.assertTrue(loaded.allows("api.lab.example.com"))

    def test_interactive_auto_adds_ip_to_missing_scope_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            scope_path = Path(directory) / "nested" / "scope.txt"
            answers = iter(["3", "192.0.2.10", "1", "2", "n", "n", ""])
            with (
                patch("builtins.input", side_effect=lambda _="": next(answers)),
                patch("scope_scanner.cli._exec_oniux", return_value=0) as execute,
            ):
                code = cli.main(["--scope", str(scope_path), "--output", str(Path(directory) / "reports")])
            self.assertEqual(code, 0)
            execute.assert_called_once()
            self.assertTrue(Scope.load(scope_path).allows("192.0.2.10"))

    def test_interactive_declining_scope_addition_cancels_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            scope_path = Path(directory) / "scope.txt"
            scope_path.write_text("127.0.0.1/32\n", encoding="utf-8")
            answers = iter(["3", "outside.test", "1", "1", "n", "n", "n"])
            with patch("builtins.input", side_effect=lambda _="": next(answers)):
                code = cli.main(["--scope", str(scope_path), "--output", str(Path(directory) / "reports")])
            self.assertEqual(code, 2)
            self.assertFalse(Scope.load(scope_path).allows("outside.test"))

    def test_scan_confirmation_prompts_for_wordlists_upfront_without_hanging_later(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            scope_path = root / "scope.txt"
            scope_path.write_text("127.0.0.1/32\n", encoding="utf-8")
            captured: list[bool] = []

            def fake_plan(context):  # noqa: ANN001
                captured.append(context.auto_download)
                return []

            answers = iter(["SCAN", "n"])
            with (
                patch("builtins.input", side_effect=lambda _="": next(answers)),
                patch("scope_scanner.cli.sys.stdin.isatty", return_value=False),
                patch("scope_scanner.cli.WordlistManager.is_cached", return_value=False),
                patch("scope_scanner.cli.build_execution_plan", side_effect=fake_plan),
            ):
                code = cli.main(
                    [
                        "127.0.0.1",
                        "--team",
                        "red",
                        "--profile",
                        "standard",
                        "--transport",
                        "direct",
                        "--scope",
                        str(scope_path),
                        "--output",
                        str(root / "reports"),
                    ]
                )
            self.assertEqual(code, 0)
            self.assertEqual(captured, [False])

    def test_operator_post_scan_menu_and_discovery_summary(self) -> None:
        findings = [
            {
                "severity": "high",
                "title": "Exposed admin console",
                "source": "nuclei-https",
                "evidence": "HTTP 200 /admin",
                "recommendation": "Restrict access",
                "category": "authentication",
            }
        ]
        results = [
            {
                "name": "nmap",
                "data": {
                    "hosts": [
                        {
                            "open_ports": [
                                {
                                    "port": 21,
                                    "protocol": "tcp",
                                    "service": {"name": "ftp", "product": "Pure-FTPd", "version": "1.0"},
                                }
                            ]
                        }
                    ]
                },
            }
        ]
        discoveries = [{"kind": "url", "value": "https://example.com/"}]
        summary = cli._format_ports_and_discoveries(results, discoveries)
        self.assertIn("21/tcp: ftp (Pure-FTPd 1.0)", summary)
        self.assertIn("https://example.com/", summary)

        with tempfile.TemporaryDirectory() as directory:
            html_path = Path(directory) / "report.html"
            html_path.write_text("<html></html>", encoding="utf-8")
            answers = iter(["1", "2", "3", "bogus", "q"])
            with (
                patch("builtins.input", side_effect=lambda _="": next(answers)),
                patch("scope_scanner.cli.webbrowser.open", return_value=True) as open_browser,
            ):
                cli._operator_post_scan_menu(findings, results, discoveries, html_path, use_color=False)
            open_browser.assert_called_once_with(html_path.as_uri())


if __name__ == "__main__":
    unittest.main()
