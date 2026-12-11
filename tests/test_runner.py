from __future__ import annotations

import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scope_scanner.runner import _register, _unregister, run_command, terminate_active_processes


class RunnerTests(unittest.TestCase):
    def test_success_captures_output(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            result = run_command(
                "success",
                [sys.executable, "-c", "print('captured')"],
                Path(directory),
                10,
            )
            self.assertEqual(result.status, "success")
            self.assertEqual(result.return_code, 0)
            self.assertIn("captured", (Path(directory) / "success.stdout.txt").read_text())

    def test_nonzero_exit_is_error(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            result = run_command("failure", [sys.executable, "-c", "raise SystemExit(7)"], Path(directory), 10)
            self.assertEqual(result.status, "error")
            self.assertEqual(result.return_code, 7)

    def test_output_files_are_private(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "private"
            result = run_command("private", [sys.executable, "-c", "print('ok')"], output, 10)
            self.assertEqual(result.status, "success")
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((output / "private.stdout.txt").stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE((output / "private.stderr.txt").stat().st_mode), 0o600)

    def test_output_limit_is_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            result = run_command(
                "limited",
                [sys.executable, "-c", "print('x' * 1000)"],
                Path(directory),
                10,
                max_output_bytes=32,
            )
            self.assertEqual(result.status, "error")
            self.assertLessEqual(os.path.getsize(Path(directory) / "limited.stdout.txt"), 32)

    def test_popen_failure_becomes_error_result(self) -> None:
        with (
            tempfile.TemporaryDirectory() as directory,
            patch(
                "scope_scanner.runner.subprocess.Popen",
                side_effect=OSError("spawn failed"),
            ),
        ):
            result = run_command("spawn-error", ["ignored"], Path(directory), 10)
        self.assertEqual(result.status, "error")
        self.assertIn("spawn failed", result.error)

    def test_active_process_registry_terminates_group(self) -> None:
        process = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        _register(process)
        try:
            terminate_active_processes()
            self.assertNotEqual(process.wait(timeout=5), 0)
        finally:
            _unregister(process)
            if process.poll() is None:
                process.kill()
                process.wait()

    def test_empty_safe_name_has_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            result = run_command("***", [sys.executable, "-c", "pass"], Path(directory), 10)
            self.assertEqual(result.stdout_file, "module.stdout.txt")

    def test_timeout_kills_process(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            result = run_command(
                "timeout",
                [sys.executable, "-c", "import time; time.sleep(30)"],
                Path(directory),
                1,
            )
            self.assertEqual(result.status, "timeout")


if __name__ == "__main__":
    unittest.main()
