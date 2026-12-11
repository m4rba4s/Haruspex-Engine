from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scope_scanner import cli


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


if __name__ == "__main__":
    unittest.main()
