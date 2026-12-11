from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import os
import secrets
import select
import shutil
import subprocess  # nosec B404
import sys
import time
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from . import __version__
from .endpoint import require_approved_addresses, resolve_endpoint
from .models import utc_now
from .modules import ScanContext, available_modules, execute_module
from .report import write_reports
from .runner import terminate_active_processes
from .scope import Scope, ScopeError

_PROFILES = ("quick", "standard", "deep")
_TRANSPORTS = ("direct", "oniux")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scope-scan",
        description="Authorized scope-limited TCP/DNS/HTTP/TLS scanner with JSON/HTML reporting",
    )
    parser.add_argument("target", nargs="?", help="In-scope domain or IP address")
    parser.add_argument("--scope", type=Path, default=Path("scope.txt"), help="Scope allowlist file")
    parser.add_argument("--profile", choices=_PROFILES, default="standard")
    parser.add_argument("--transport", choices=_TRANSPORTS, default="oniux")
    parser.add_argument("--output", type=Path, default=Path("reports"), help="Report parent directory")
    parser.add_argument("--workers", type=int, default=2, help="Concurrent modules (1-4)")
    parser.add_argument("--timeout", type=int, default=600, help="Per-module timeout in seconds (30-7200)")
    parser.add_argument("--nuclei-timeout", type=int, default=1800, help="Nuclei timeout in seconds (60-14400)")
    parser.add_argument("--nuclei-rate", type=int, default=25, help="Nuclei request rate limit (1-100)")
    parser.add_argument("--nuclei-templates", type=Path, help="Pinned nuclei-templates directory")
    parser.add_argument("--max-artifact-mb", type=int, default=64, help="Per-file artifact limit in MiB (1-1024)")
    parser.add_argument("--active", action="store_true", help="Enable active Nuclei/Nikto checks in deep profile")
    parser.add_argument(
        "--allow-private", action="store_true", help="Allow domain targets resolving to non-public addresses"
    )
    parser.add_argument("--yes", action="store_true", help="Confirm authorization and non-interactive execution")
    parser.add_argument("--check-tools", action="store_true", help="List optional scanner dependencies and exit")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def tool_status() -> int:
    tools = ("nmap", "oniux", "httpx", "subfinder", "dnsx", "testssl.sh", "nuclei", "nikto")
    for tool in tools:
        location = shutil.which(tool)
        print(f"{tool:12} {'FOUND   ' + location if location else 'MISSING'}")
    return 0


def _interactive(args: argparse.Namespace) -> None:
    print(f"ScopeScan {__version__} — authorized scope-limited assessment")
    args.target = input("Domain or IP: ").strip()
    profile = input(f"Profile [{'/'.join(_PROFILES)}] ({args.profile}): ").strip().lower()
    transport = input(f"Transport [{'/'.join(_TRANSPORTS)}] ({args.transport}): ").strip().lower()
    if profile:
        args.profile = profile
    if transport:
        args.transport = transport
    active = input("Enable active Nuclei/Nikto checks? [y/N]: ").strip().lower()
    args.active = active in {"y", "yes"}
    private = input("Allow private/special resolved addresses? [y/N]: ").strip().lower()
    args.allow_private = private in {"y", "yes"}


def _validate_args(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    if not 1 <= args.workers <= 4:
        parser.error("--workers must be between 1 and 4")
    if not 30 <= args.timeout <= 7200:
        parser.error("--timeout must be between 30 and 7200")
    if not 60 <= args.nuclei_timeout <= 14400:
        parser.error("--nuclei-timeout must be between 60 and 14400")
    if not 1 <= args.nuclei_rate <= 100:
        parser.error("--nuclei-rate must be between 1 and 100")
    if not 1 <= args.max_artifact_mb <= 1024:
        parser.error("--max-artifact-mb must be between 1 and 1024")
    if args.profile not in _PROFILES:
        parser.error(f"profile must be one of: {', '.join(_PROFILES)}")
    if args.transport not in _TRANSPORTS:
        parser.error(f"transport must be one of: {', '.join(_TRANSPORTS)}")


def _network_namespace() -> str:
    status = os.stat("/proc/self/ns/net")
    return f"{status.st_dev}:{status.st_ino}"


def _attest_oniux_child() -> None:
    parent_namespace = os.environ.get("SCOPE_SCAN_PARENT_NETNS")
    nonce = os.environ.get("SCOPE_SCAN_ONIUX_NONCE")
    ready_fd = os.environ.get("SCOPE_SCAN_READY_FD")
    if not parent_namespace or not nonce or not ready_fd or _network_namespace() == parent_namespace:
        raise ScopeError("oniux network namespace attestation failed")
    descriptor = int(ready_fd)
    try:
        os.write(descriptor, nonce.encode("ascii"))
    finally:
        os.close(descriptor)
    os.environ["SCOPE_SCAN_ONIUX_ACTIVE"] = "1"


def _exec_oniux(args: argparse.Namespace) -> int:
    oniux = shutil.which("oniux")
    if oniux is None:
        raise ScopeError("Transport 'oniux' requested but the oniux executable is not in PATH")
    script = Path(__file__).resolve().parent.parent / "scanner.py"
    allowed_environment = {
        "PATH",
        "HOME",
        "LANG",
        "TZ",
        "USER",
        "LOGNAME",
        "TMPDIR",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
    }
    environment = {key: value for key, value in os.environ.items() if key in allowed_environment}
    environment["NMAP_UNPRIVILEGED"] = "1"
    environment["SCOPE_SCAN_PARENT_NETNS"] = _network_namespace()
    nonce = secrets.token_hex(32)
    environment["SCOPE_SCAN_ONIUX_NONCE"] = nonce
    child_arguments = [
        args.target,
        "--scope",
        str(args.scope.resolve()),
        "--profile",
        args.profile,
        "--transport",
        "oniux",
        "--output",
        str(args.output.resolve()),
        "--workers",
        str(args.workers),
        "--timeout",
        str(args.timeout),
        "--nuclei-timeout",
        str(args.nuclei_timeout),
        "--nuclei-rate",
        str(args.nuclei_rate),
        "--max-artifact-mb",
        str(args.max_artifact_mb),
    ]
    if args.nuclei_templates:
        child_arguments.extend(["--nuclei-templates", str(args.nuclei_templates.resolve())])
    if args.active:
        child_arguments.append("--active")
    if args.allow_private:
        child_arguments.append("--allow-private")
    if args.yes:
        child_arguments.append("--yes")
    command = [oniux, "--no-private-tmp", sys.executable, str(script), *child_arguments]
    read_fd, write_fd = os.pipe()
    environment["SCOPE_SCAN_READY_FD"] = str(write_fd)
    process: subprocess.Popen[bytes] | None = None
    try:
        process = subprocess.Popen(  # nosec B603
            command,
            env=environment,
            pass_fds=(write_fd,),
            start_new_session=True,
        )
        os.close(write_fd)
        write_fd = -1
        readable, _, _ = select.select([read_fd], [], [], 60)
        readiness = os.read(read_fd, len(nonce)) if readable else b""
        os.close(read_fd)
        read_fd = -1
        if not secrets.compare_digest(readiness, nonce.encode("ascii")):
            raise ScopeError("oniux startup failed or exceeded the 60s readiness deadline")
        try:
            return process.wait(timeout=max(300, args.nuclei_timeout * 2))
        except subprocess.TimeoutExpired as exc:
            raise ScopeError("oniux scan exceeded the supervised overall deadline") from exc
    finally:
        if read_fd >= 0:
            os.close(read_fd)
        if write_fd >= 0:
            os.close(write_fd)
        if process is not None and process.poll() is None:
            try:
                os.killpg(process.pid, 9)
            except ProcessLookupError:
                pass
            process.wait()


def _safe_target_name(target: str) -> str:
    return "".join(character if character.isalnum() or character in ".-_" else "_" for character in target)


def _fingerprint_binaries(modules: list, context: ScanContext) -> dict[str, dict[str, str]]:
    fingerprints: dict[str, dict[str, str]] = {}
    for module in modules:
        if not module.binary or module.binary in fingerprints:
            continue
        path = shutil.which(module.binary)
        if path is None:
            continue
        context.binary_paths[module.binary] = path
        digest = hashlib.sha256()
        try:
            with open(path, "rb") as handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(chunk)
        except OSError as exc:
            raise ScopeError(f"Cannot fingerprint executable {path}: {exc}") from exc
        fingerprints[module.binary] = {"path": path, "sha256": digest.hexdigest()}
    return fingerprints


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.check_tools:
        return tool_status()

    child_mode = bool(os.environ.get("SCOPE_SCAN_READY_FD") and os.environ.get("SCOPE_SCAN_ONIUX_NONCE"))
    if child_mode:
        try:
            _attest_oniux_child()
        except (ScopeError, OSError, ValueError) as exc:
            parser.exit(2, f"scope-scan: {exc}\n")

    if not args.target and not child_mode:
        try:
            _interactive(args)
        except (EOFError, KeyboardInterrupt):
            print("\nCancelled")
            return 2
    _validate_args(args, parser)

    if args.transport == "oniux" and not child_mode:
        try:
            return _exec_oniux(args)
        except (ScopeError, OSError) as exc:
            parser.exit(2, f"scope-scan: {exc}\n")

    try:
        scope = Scope.load(args.scope.resolve())
        target_kind, target = scope.require(args.target)
        resolved_addresses = resolve_endpoint(target, target_kind, args.transport)
        approved_addresses = require_approved_addresses(
            scope,
            target,
            resolved_addresses,
            args.allow_private,
        )
    except ScopeError as exc:
        parser.exit(2, f"scope-scan: scope error: {exc}\n")

    if not args.yes:
        try:
            confirmation = input(f"Type SCAN to run {args.profile} authorized assessment of {target}: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nCancelled")
            return 2
        if confirmation != "SCAN":
            print("Cancelled")
            return 2

    output_root = args.output.resolve()
    try:
        output_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        # Owner-only report storage is intentional, not world-accessible.
        os.chmod(output_root, 0o700)  # nosemgrep
    except OSError as exc:
        parser.exit(2, f"scope-scan: cannot prepare report root: {exc}\n")
    output_dir: Path | None = None
    for _ in range(5):
        timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S.%fZ")
        candidate = output_root / f"{timestamp}_{_safe_target_name(target)}_{secrets.token_hex(8)}"
        try:
            candidate.mkdir(mode=0o700)
        except FileExistsError:
            continue
        except OSError as exc:
            parser.exit(2, f"scope-scan: cannot create report directory: {exc}\n")
        output_dir = candidate
        break
    if output_dir is None:
        parser.exit(2, "scope-scan: could not allocate a unique report directory\n")
    nuclei_templates = args.nuclei_templates
    default_templates = Path.home() / "tools" / "nuclei-templates"
    if nuclei_templates is None and default_templates.is_dir():
        nuclei_templates = default_templates
    context = ScanContext(
        target=target,
        target_kind=target_kind,
        profile=args.profile,
        transport=args.transport,
        output_dir=output_dir,
        timeout=args.timeout,
        nuclei_timeout=args.nuclei_timeout,
        nuclei_rate=args.nuclei_rate,
        active=args.active,
        max_artifact_bytes=args.max_artifact_mb * 1024 * 1024,
        approved_addresses=approved_addresses,
        scope=scope,
        nuclei_templates=nuclei_templates,
    )
    modules = available_modules(context)
    try:
        binary_fingerprints = _fingerprint_binaries(modules, context)
    except ScopeError as exc:
        parser.exit(2, f"scope-scan: {exc}\n")
    started_at = utc_now()
    started = time.monotonic()
    print(f"Target: {target} | profile: {args.profile} | transport: {args.transport}")
    print(f"Scope: {args.scope.resolve()} | workers: {args.workers}")
    print(f"Artifacts: {output_dir}")

    results = []
    executor = concurrent.futures.ThreadPoolExecutor(max_workers=args.workers)
    futures = {}
    try:
        futures = {executor.submit(execute_module, module, context): module for module in modules}
        for future in concurrent.futures.as_completed(futures):
            module = futures[future]
            try:
                result = future.result()
            except Exception as exc:
                parser.exit(1, f"scope-scan: internal module failure in {module.name}: {exc}\n")
            results.append(result)
            print(f"[{result.status:7}] {result.name:14} {result.summary or result.error or ''}")
    except BaseException:
        terminate_active_processes()
        for future in futures:
            future.cancel()
        executor.shutdown(wait=False, cancel_futures=True)
        raise
    else:
        executor.shutdown(wait=True)

    results.sort(key=lambda item: item.name)
    counts = Counter(result.status for result in results)
    finished_at = utc_now()
    artifact_names = (
        "nmap.xml",
        "subfinder.json",
        "dnsx.json",
        "testssl.json",
        "nuclei-http.jsonl",
        "nuclei-https.jsonl",
        "nikto.json",
    )
    generated_files = {name: name for name in artifact_names if (output_dir / name).is_file()}
    report = {
        "metadata": {
            "tool": "ScopeScan",
            "version": __version__,
            "target": target,
            "target_kind": target_kind,
            "started_at": started_at,
            "finished_at": finished_at,
            "duration_seconds": round(time.monotonic() - started, 3),
            "profile": args.profile,
            "transport": args.transport,
            "scope_file": args.scope.name,
            "workers": args.workers,
            "nuclei_timeout": args.nuclei_timeout,
            "nuclei_rate": args.nuclei_rate,
            "nuclei_templates": str(nuclei_templates) if nuclei_templates else None,
            "active": args.active,
            "max_artifact_mb": args.max_artifact_mb,
            "allow_private": args.allow_private,
            "approved_addresses": approved_addresses,
            "endpoint_resolver": "system" if args.transport == "direct" else "dns.google/resolve over HTTPS",
            "binary_fingerprints": binary_fingerprints,
            "oniux_namespace": os.environ.get("SCOPE_SCAN_ONIUX_ACTIVE") == "1",
        },
        "summary": {status: counts.get(status, 0) for status in ("success", "error", "timeout", "skipped")},
        "results": [result.to_dict() for result in results],
        "generated_files": generated_files,
    }
    paths = write_reports(report, output_dir)
    print(f"JSON report: {paths['json']}")
    print(f"HTML report: {paths['html']}")
    return 1 if counts.get("error") or counts.get("timeout") else 0


if __name__ == "__main__":
    raise SystemExit(main())
