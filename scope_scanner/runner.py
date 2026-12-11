from __future__ import annotations

import os
import signal
import subprocess
import time
from pathlib import Path

from .models import ModuleResult


def run_command(
    name: str,
    command: list[str],
    output_dir: Path,
    timeout: int,
) -> ModuleResult:
    result = ModuleResult(name=name, command=command)
    output_dir.mkdir(parents=True, exist_ok=True)
    safe_name = "".join(character if character.isalnum() or character in "-_" else "-" for character in name)
    stdout_path = output_dir / f"{safe_name}.stdout.txt"
    stderr_path = output_dir / f"{safe_name}.stderr.txt"
    result.stdout_file = stdout_path.name
    result.stderr_file = stderr_path.name
    started = time.monotonic()

    with stdout_path.open("wb") as stdout_file, stderr_path.open("wb") as stderr_file:
        try:
            process = subprocess.Popen(
                command,
                stdin=subprocess.DEVNULL,
                stdout=stdout_file,
                stderr=stderr_file,
                start_new_session=True,
            )
        except OSError as exc:
            result.duration_seconds = round(time.monotonic() - started, 3)
            result.finish("error", error=str(exc))
            return result

        try:
            return_code = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
            result.duration_seconds = round(time.monotonic() - started, 3)
            result.return_code = None
            result.finish("timeout", error=f"Exceeded {timeout}s timeout; process group terminated")
            return result

    result.return_code = return_code
    result.duration_seconds = round(time.monotonic() - started, 3)
    if return_code == 0:
        result.finish("success", summary=f"Command completed in {result.duration_seconds}s")
    else:
        result.finish("error", error=f"Command exited with status {return_code}; inspect stderr output")
    return result
