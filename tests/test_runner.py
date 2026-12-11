from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

from scope_scanner.runner import run_command


class RunnerTests(unittest.TestCase):
    def test_success_captures_output(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            result = run_command(
                "success", [sys.executable, "-c", "print('captured')"], Path(directory), 10,
            )
            self.assertEqual(result.status, "success")
            self.assertEqual(result.return_code, 0)
            self.assertIn("captured", (Path(directory) / "success.stdout.txt").read_text())

    def test_nonzero_exit_is_error(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            result = run_command("failure", [sys.executable, "-c", "raise SystemExit(7)"], Path(directory), 10)
            self.assertEqual(result.status, "error")
            self.assertEqual(result.return_code, 7)

    def test_timeout_kills_process(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            result = run_command(
                "timeout", [sys.executable, "-c", "import time; time.sleep(30)"], Path(directory), 1,
            )
            self.assertEqual(result.status, "timeout")


if __name__ == "__main__":
    unittest.main()
