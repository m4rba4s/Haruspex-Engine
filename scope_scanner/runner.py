from __future__ import annotations

import os
import resource
import signal
import subprocess  # nosec B404
import threading
import time
from pathlib import Path

from .models import ModuleResult

DEFAULT_MAX_OUTPUT_BYTES = 64 * 1024 * 1024
_ACTIVE_LOCK = threading.Lock()
_ACTIVE_PROCESSES: set[subprocess.Popen[bytes]] = set()
_ENVIRONMENT_ALLOWLIST = {
    "PATH",
    "HOME",
    "LANG",
    "TZ",
    "USER",
    "LOGNAME",
    "TMPDIR",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "SCOPE_SCAN_SOCKS_PROXY",
    "NMAP_UNPRIVILEGED",
}


def _open_output(path: Path):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags, 0o600)
    return os.fdopen(descriptor, "wb")


def _apply_limits(process: subprocess.Popen[bytes], max_output_bytes: int) -> None:
    resource.prlimit(process.pid, resource.RLIMIT_CORE, (0, 0))
    resource.prlimit(process.pid, resource.RLIMIT_FSIZE, (max_output_bytes, max_output_bytes))


def _register(process: subprocess.Popen[bytes]) -> None:
    with _ACTIVE_LOCK:
        _ACTIVE_PROCESSES.add(process)


def _unregister(process: subprocess.Popen[bytes]) -> None:
    with _ACTIVE_LOCK:
        _ACTIVE_PROCESSES.discard(process)


def terminate_active_processes() -> None:
    with _ACTIVE_LOCK:
        processes = list(_ACTIVE_PROCESSES)
    for process in processes:
        if process.poll() is not None:
            continue
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            continue


def _clean_environment() -> dict[str, str]:
    environment = {key: value for key, value in os.environ.items() if key in _ENVIRONMENT_ALLOWLIST}
    environment.update({"NO_COLOR": "1", "TERM": "dumb", "LC_ALL": "C.UTF-8"})
    return environment


def run_command(
    name: str,
    command: list[str],
    output_dir: Path,
    timeout: int,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
) -> ModuleResult:
    if not command:
        raise ValueError("Command must contain at least one argument")
    if max_output_bytes < 1:
        raise ValueError("max_output_bytes must be positive")

    result = ModuleResult(name=name, command=command)
    output_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    safe_name = "".join(character if character.isalnum() or character in "-_" else "-" for character in name)
    safe_name = safe_name if any(character.isalnum() for character in safe_name) else "module"
    stdout_path = output_dir / f"{safe_name}.stdout.txt"
    stderr_path = output_dir / f"{safe_name}.stderr.txt"
    result.stdout_file = stdout_path.name
    result.stderr_file = stderr_path.name
    started = time.monotonic()

    with _open_output(stdout_path) as stdout_file, _open_output(stderr_path) as stderr_file:
        process: subprocess.Popen[bytes] | None = None
        try:
            process = subprocess.Popen(  # nosec B603
                command,
                stdin=subprocess.DEVNULL,
                stdout=stdout_file,
                stderr=stderr_file,
                start_new_session=True,
                env=_clean_environment(),
            )
            _apply_limits(process, max_output_bytes)
            _register(process)
        except OSError as exc:
            if process is not None:
                if process.poll() is None:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                process.wait()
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
        finally:
            _unregister(process)

    result.return_code = return_code
    result.duration_seconds = round(time.monotonic() - started, 3)
    if return_code == 0:
        result.finish("success", summary=f"Command completed in {result.duration_seconds}s")
    else:
        result.finish(
            "error",
            error=(
                f"Command exited with status {return_code}; inspect stderr output "
                f"(per-file output limit: {max_output_bytes} bytes)"
            ),
        )
    return result
