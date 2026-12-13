from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import select
import shutil
import subprocess  # nosec B404
import sys
import time
import webbrowser
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import __version__
from .analysis import generate_analysis
from .checkpoint import CheckpointStore
from .discovery import DiscoveryStore
from .endpoint import require_approved_addresses, resolve_endpoint
from .findings import (
    collect_findings,
    format_terminal_findings,
    format_top_findings_spotlight,
    sanitize_terminal_text,
    summarize_findings,
)
from .models import utc_now
from .modules import ScanContext
from .orchestrator import build_execution_plan, execute_phases, filter_execution_plan
from .regression import compare_reports, write_regression_report
from .report import write_reports
from .scope import Scope, ScopeError, normalize_target
from .wordlists import WordlistManager

_PROFILES = ("quick", "standard", "deep")
_TRANSPORTS = ("direct", "oniux")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scope-scan",
        description="Authorized scope-limited TCP/DNS/HTTP/TLS scanner with JSON/HTML reporting",
    )
    parser.add_argument("target", nargs="?", help="In-scope domain or IP address")
    parser.add_argument("--team", choices=("red", "blue", "purple"), help="Workflow and module selection")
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
    parser.add_argument("--findings-limit", type=int, default=12, help="Maximum prioritized findings displayed (1-100)")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors in terminal findings")
    parser.add_argument("--active", action="store_true", help="Enable active Nuclei/Nikto checks in deep profile")
    parser.add_argument(
        "--allow-private", action="store_true", help="Allow domain targets resolving to non-public addresses"
    )
    parser.add_argument(
        "-y", "--yes", "--auto-download", action="store_true", help="Confirm execution and download required wordlists"
    )
    parser.add_argument("--resume", type=Path, help="Resume from a report directory or checkpoint.json")
    parser.add_argument("--compare", type=Path, help="Compare this scan with a previous report.json")
    parser.add_argument("--check-tools", action="store_true", help="List optional scanner dependencies and exit")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def tool_status() -> int:
    tools = ("nmap", "oniux", "httpx", "subfinder", "dnsx", "testssl.sh", "nuclei", "nikto")
    for tool in tools:
        location = shutil.which(tool)
        print(f"{tool:12} {'FOUND   ' + location if location else 'MISSING'}")
    return 0


def _extract_interactive_target(raw: str) -> tuple[str, str]:
    value = raw.strip()
    if not value:
        raise ScopeError("Target cannot be empty")
    if "://" in value:
        try:
            parsed = urlsplit(value)
            hostname = parsed.hostname
        except ValueError as exc:
            raise ScopeError(f"Invalid URL: {value!r}") from exc
        if parsed.username or parsed.password:
            raise ScopeError("URL credentials are not allowed")
        if not hostname:
            raise ScopeError(f"Could not extract host from URL: {value!r}")
        return normalize_target(hostname)
    try:
        return normalize_target(value)
    except ScopeError:
        if "@" not in value and ("/" in value or ":" in value):
            try:
                hostname = urlsplit(f"http://{value}").hostname
            except ValueError:
                hostname = None
            if hostname:
                return normalize_target(hostname)
        raise


def _prompt_target() -> str:
    while True:
        raw = input("Domain, IP, or URL: ").strip()
        try:
            _, normalized = _extract_interactive_target(raw)
        except ScopeError as exc:
            print(f"Invalid target: {exc}")
            continue
        return normalized


def _prompt_choice(label: str, options: tuple[str, ...], default: str) -> str:
    numbered = ", ".join(f"[{index}] {option}" for index, option in enumerate(options, 1))
    by_number = {str(index): option for index, option in enumerate(options, 1)}
    while True:
        raw = input(f"{label} {numbered} ({default}): ").strip().lower()
        if not raw:
            return default
        if raw in by_number:
            return by_number[raw]
        if raw in options:
            return raw
        print(f"Invalid choice {raw!r}. Enter 1-{len(options)} or one of: {', '.join(options)}.")


def _append_scope_entries(path: Path, entries: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    prefix = ""
    if path.is_file():
        existing = path.read_text(encoding="utf-8")
        if existing and not existing.endswith("\n"):
            prefix = "\n"
    with path.open("a", encoding="utf-8") as handle:
        handle.write(prefix + "\n".join(entries) + "\n")


def _ensure_interactive_scope(args: argparse.Namespace) -> bool:
    scope_path = args.scope.resolve()
    target_kind, normalized = normalize_target(args.target)
    args.target = normalized
    try:
        scope = Scope.load(scope_path)
    except ScopeError:
        scope = None
    if scope is not None and scope.allows(normalized):
        return True
    add = input(f"Target '{normalized}' is not in {args.scope}. Add it? [Y/n]: ").strip().lower()
    if add and add not in {"y", "yes"}:
        return False
    entries = [normalized]
    if target_kind == "domain" and not normalized.endswith(".onion"):
        include_subdomains = input(f"Include subdomains (.{normalized})? [y/N]: ").strip().lower()
        if include_subdomains in {"y", "yes"}:
            entries.append(f".{normalized}")
    _append_scope_entries(scope_path, entries)
    print(f"Added to {args.scope}: {', '.join(entries)}")
    return True


def _interactive(args: argparse.Namespace) -> None:
    print(f"ScopeScan {__version__} — authorized scope-limited assessment")
    if args.team is None:
        print("Team: [1] Red — offensive assessment, [2] Blue — detection/regression, [3] Purple — full pipeline")
        choice = input("Select team (3): ").strip() or "3"
        while choice not in {"1", "2", "3"}:
            choice = input("Select 1, 2, or 3 (3): ").strip() or "3"
        args.team = {"1": "red", "2": "blue", "3": "purple"}[choice]
    descriptions = {
        "red": "Red workflow: discovery and controlled, opt-in active assessment.",
        "blue": "Blue workflow: passive posture, detection pack, evidence graph, and regression.",
        "purple": "Purple workflow: Red assessment plus Blue detection and regression.",
    }
    print(descriptions[args.team])
    default_profile = "standard" if args.team == "blue" else "deep"
    args.active = args.team != "blue"
    args.profile = default_profile
    args.target = _prompt_target()
    args.profile = _prompt_choice("Profile", _PROFILES, args.profile)
    args.transport = _prompt_choice("Transport", _TRANSPORTS, args.transport)
    if args.team == "blue":
        args.active = False
        comparison = input("Previous report.json for regression (optional): ").strip()
        args.compare = Path(comparison) if comparison else None
    else:
        active = input(f"Enable active Nuclei/Nikto checks? [{'Y/n' if args.active else 'y/N'}]: ").strip().lower()
        args.active = args.active if not active else active in {"y", "yes"}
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
    if not 1 <= args.findings_limit <= 100:
        parser.error("--findings-limit must be between 1 and 100")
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
        "SCOPE_SCAN_SOCKS_PROXY",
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
        "--team",
        args.team,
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
        "--findings-limit",
        str(args.findings_limit),
    ]
    if args.no_color:
        child_arguments.append("--no-color")
    if args.nuclei_templates:
        child_arguments.extend(["--nuclei-templates", str(args.nuclei_templates.resolve())])
    if args.active:
        child_arguments.append("--active")
    if args.allow_private:
        child_arguments.append("--allow-private")
    if args.resume:
        child_arguments.extend(["--resume", str(args.resume.resolve())])
    if args.compare:
        child_arguments.extend(["--compare", str(args.compare.resolve())])
    if args.yes:
        child_arguments.append("--yes")
    command = [oniux, "--no-private-tmp", sys.executable, str(script), *child_arguments]
    print("Starting oniux Tor namespace (waiting up to 60s)...", flush=True)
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


def _load_json_report(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise ScopeError(f"Comparison report not found: {path}")
    if path.stat().st_size > 32 * 1024 * 1024:
        raise ScopeError("Comparison report exceeds the 32 MiB safety limit")
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ScopeError(f"Cannot parse comparison report: {exc}") from exc
    if not isinstance(document, dict) or not isinstance(document.get("results"), list):
        raise ScopeError("Comparison report must contain a results list")
    return document


def _format_ports_and_discoveries(
    result_payloads: list[dict[str, Any]],
    discoveries: list[dict[str, Any]],
) -> str:
    lines: list[str] = []
    ports: list[str] = []
    for result in result_payloads:
        if result.get("name") != "nmap" or not isinstance(result.get("data"), dict):
            continue
        for host in result["data"].get("hosts", []):
            if not isinstance(host, dict):
                continue
            for entry in host.get("open_ports", []):
                if not isinstance(entry, dict):
                    continue
                port = entry.get("port")
                protocol = sanitize_terminal_text(entry.get("protocol") or "tcp", 12)
                raw_service = entry.get("service")
                service = raw_service if isinstance(raw_service, dict) else {}
                svc_name = sanitize_terminal_text(service.get("name") or "unknown", 32)
                product = sanitize_terminal_text(service.get("product") or "", 48)
                version = sanitize_terminal_text(service.get("version") or "", 32)
                extra = " ".join(part for part in (product, version) if part)
                ports.append(f"  - {port}/{protocol}: {svc_name}" + (f" ({extra})" if extra else ""))
    if ports:
        lines.append(f"Open TCP ports ({len(ports)}):")
        lines.extend(ports[:40])
    else:
        lines.append("Open TCP ports: none parsed")

    grouped: dict[str, list[str]] = {}
    for item in discoveries:
        if not isinstance(item, dict):
            continue
        kind = sanitize_terminal_text(item.get("kind") or "other", 24)
        value = sanitize_terminal_text(item.get("value") or "", 140)
        if value:
            grouped.setdefault(kind, []).append(value)
    if grouped:
        lines.append("Discoveries:")
        for kind in sorted(grouped):
            values = list(dict.fromkeys(grouped[kind]))
            preview = ", ".join(values[:12])
            suffix = f" (+{len(values) - 12} more)" if len(values) > 12 else ""
            lines.append(f"  - {kind} ({len(values)}): {preview}{suffix}")
    else:
        lines.append("Discoveries: none")
    return "\n".join(lines)


def _operator_post_scan_menu(
    findings: list[dict[str, Any]],
    result_payloads: list[dict[str, Any]],
    discoveries: list[dict[str, Any]],
    html_path: Path,
    *,
    use_color: bool,
) -> None:
    while True:
        try:
            choice = (
                input(
                    "\nOperator menu: [1] Juiciest findings & fixes  "
                    "[2] Open ports & discoveries  [3] Open HTML report  [q] Exit (q): "
                )
                .strip()
                .lower()
            )
        except (EOFError, KeyboardInterrupt):
            print()
            return
        if not choice or choice in {"q", "quit", "exit"}:
            return
        if choice == "1":
            print(format_top_findings_spotlight(findings, use_color=use_color, limit=15), flush=True)
        elif choice == "2":
            print(_format_ports_and_discoveries(result_payloads, discoveries), flush=True)
        elif choice == "3":
            opened = webbrowser.open(html_path.as_uri())
            print(f"Opened {html_path}" if opened else f"Open manually: {html_path}", flush=True)
        else:
            print("Invalid choice. Enter 1, 2, 3, or q.", flush=True)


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

    interactive_mode = not args.target and not child_mode
    if interactive_mode:
        try:
            _interactive(args)
        except (EOFError, KeyboardInterrupt):
            print("\nCancelled")
            return 2
    if args.team is None:
        args.team = "purple"
    if args.team == "blue":
        args.active = False
    _validate_args(args, parser)

    if interactive_mode:
        try:
            if not _ensure_interactive_scope(args):
                print("Cancelled")
                return 2
        except (EOFError, KeyboardInterrupt):
            print("\nCancelled")
            return 2
        except (OSError, ScopeError) as exc:
            parser.exit(2, f"scope-scan: scope error: {exc}\n")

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

    auto_download = args.yes
    if not args.yes:
        try:
            confirmation = input(f"Type SCAN to run {args.profile} authorized assessment of {target}: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nCancelled")
            return 2
        if confirmation != "SCAN":
            print("Cancelled")
            return 2
        if args.team != "blue" and args.profile != "quick":
            required_kinds = (
                ("subdomains", "vhost", "directories") if target_kind == "domain" else ("vhost", "directories")
            )
            manager = WordlistManager()
            if any(not manager.is_cached(kind, args.profile) for kind in required_kinds):
                try:
                    dl_choice = (
                        input(f"Download missing SecLists wordlists for {args.profile} fuzzing? [y/N]: ")
                        .strip()
                        .lower()
                    )
                except (EOFError, KeyboardInterrupt):
                    print("\nCancelled")
                    return 2
                auto_download = dl_choice in {"y", "yes"}
    if auto_download:
        os.environ.pop("SCOPE_SCAN_NO_WORDLIST_PROMPT", None)
    else:
        os.environ["SCOPE_SCAN_NO_WORDLIST_PROMPT"] = "1"

    completed: set[str] = set()
    initial_results: list[dict] = []
    discoveries = DiscoveryStore(scope)
    if args.resume:
        checkpoint_path = args.resume / "checkpoint.json" if args.resume.is_dir() else args.resume
        if not checkpoint_path.is_file():
            parser.exit(2, f"scope-scan: checkpoint not found: {checkpoint_path}\n")
        checkpoint = CheckpointStore(checkpoint_path, target, scope)
        try:
            state = checkpoint.load()
        except ScopeError as exc:
            parser.exit(2, f"scope-scan: {exc}\n")
        completed = set(state["completed_modules"])
        initial_results = state["results"]
        discoveries.restore(state["discoveries"])
        output_dir = checkpoint_path.parent
    else:
        output_root = args.output.resolve()
        try:
            output_root.mkdir(parents=True, exist_ok=True, mode=0o700)
            # Owner-only report storage is intentional, not world-accessible.
            os.chmod(output_root, 0o700)  # nosemgrep
        except OSError as exc:
            parser.exit(2, f"scope-scan: cannot prepare report root: {exc}\n")
        output_dir = None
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
        checkpoint = CheckpointStore(output_dir / "checkpoint.json", target, scope)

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
        discoveries=discoveries,
        auto_download=auto_download,
    )
    execution_plan = filter_execution_plan(build_execution_plan(context), args.team)
    modules = [module for phase in execution_plan for module in phase.modules]
    try:
        binary_fingerprints = _fingerprint_binaries(modules, context)
    except ScopeError as exc:
        parser.exit(2, f"scope-scan: {exc}\n")
    started_at = utc_now()
    started = time.monotonic()
    use_color = not args.no_color and sys.stdout.isatty() and "NO_COLOR" not in os.environ
    transport_label = (
        f"{args.transport} (Tor namespace verified)"
        if os.environ.get("SCOPE_SCAN_ONIUX_ACTIVE") == "1"
        else args.transport
    )
    print(f"Target: {target} | team: {args.team} | profile: {args.profile} | transport: {transport_label}", flush=True)
    print(f"Scope: {args.scope.resolve()} | workers: {args.workers}", flush=True)
    print(f"Artifacts: {output_dir}", flush=True)

    results = execute_phases(
        context,
        execution_plan,
        checkpoint,
        completed,
        initial_results,
        max_workers=args.workers,
        use_color=use_color,
    )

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
    result_payloads = [result.to_dict() for result in results]
    discovery_snapshot = discoveries.snapshot()
    all_findings = collect_findings(result_payloads, active=args.active, limit=None)
    prioritized_findings = all_findings[: args.findings_limit]
    finding_counts = summarize_findings(all_findings)
    duration_seconds = round(time.monotonic() - started, 3)
    report = {
        "metadata": {
            "tool": "ScopeScan",
            "version": __version__,
            "target": target,
            "target_kind": target_kind,
            "started_at": started_at,
            "finished_at": finished_at,
            "duration_seconds": duration_seconds,
            "profile": args.profile,
            "team": args.team,
            "transport": args.transport,
            "scope_file": args.scope.name,
            "workers": args.workers,
            "nuclei_timeout": args.nuclei_timeout,
            "nuclei_rate": args.nuclei_rate,
            "nuclei_templates": str(nuclei_templates) if nuclei_templates else None,
            "active": args.active,
            "resume_from": str(args.resume) if args.resume else None,
            "discoveries_count": len(discoveries),
            "max_artifact_mb": args.max_artifact_mb,
            "allow_private": args.allow_private,
            "approved_addresses": approved_addresses,
            "endpoint_resolver": (
                "system"
                if args.transport == "direct"
                else "SOCKS5h remote .onion resolution"
                if target.endswith(".onion")
                else "dns.google/resolve over HTTPS"
            ),
            "binary_fingerprints": binary_fingerprints,
            "oniux_namespace": os.environ.get("SCOPE_SCAN_ONIUX_ACTIVE") == "1",
        },
        "summary": {status: counts.get(status, 0) for status in ("success", "error", "timeout", "skipped")},
        "findings_summary": finding_counts,
        "findings": all_findings,
        "discoveries": discovery_snapshot[:5000],
        "discoveries_truncated": len(discovery_snapshot) > 5000,
        "results": result_payloads,
        "generated_files": generated_files,
    }
    analysis = generate_analysis(
        target,
        all_findings,
        discovery_snapshot[:5000],
        output_dir,
        team=args.team,
    )
    report.update(analysis)
    generated_files.update(analysis["detection_files"])
    generated_files.update(
        {f"evidence_graph_{name}": relative for name, relative in analysis["evidence_graph_files"].items()}
    )
    if args.compare:
        baseline = _load_json_report(args.compare)
        comparison = compare_reports(baseline, report)
        if not isinstance(comparison, dict):
            raise ScopeError("Regression comparison did not produce a report mapping")
        report["regression"] = comparison
        regression_paths = write_regression_report(comparison, output_dir)
        generated_files.update({f"regression_{key}": path.name for key, path in regression_paths.items()})
    paths = write_reports(report, output_dir)
    print(
        f"\nScan complete in {duration_seconds:.1f}s | "
        f"modules: success={counts.get('success', 0)}, error={counts.get('error', 0)}, "
        f"timeout={counts.get('timeout', 0)}, skipped={counts.get('skipped', 0)} | "
        f"findings: {len(all_findings)}",
        flush=True,
    )
    if all_findings:
        print(
            format_top_findings_spotlight(all_findings, use_color=use_color, limit=min(5, args.findings_limit)),
            flush=True,
        )
    print(format_terminal_findings(prioritized_findings, use_color=use_color), flush=True)
    print(f"JSON report: {paths['json']}", flush=True)
    print(f"HTML report: {paths['html']}", flush=True)
    if not args.yes and sys.stdin.isatty():
        _operator_post_scan_menu(
            all_findings,
            result_payloads,
            discovery_snapshot,
            paths["html"],
            use_color=use_color,
        )
    return 1 if counts.get("error") or counts.get("timeout") else 0


if __name__ == "__main__":
    raise SystemExit(main())
