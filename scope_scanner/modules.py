from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import re
import shutil
import socket
import ssl
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

import defusedxml.ElementTree as ET

from . import __version__
from .discovery import DiscoveryStore
from .endpoint import _resolve_direct
from .models import ModuleResult
from .onion import is_onion_host, open_http_connection, socks5_proxy_from_environment
from .runner import run_command
from .scope import Scope, ScopeError

_PROFILE_RANK = {"quick": 0, "standard": 1, "deep": 2}
_ONION_UNSUPPORTED_MODULES = {
    "dns",
    "tls",
    "nmap",
    "httpx",
    "subfinder",
    "dnsx",
    "testssl",
    "nuclei-http",
    "nuclei-https",
    "nikto",
    "dns-audit",
    "tls-audit",
    "cloud-audit",
    "fuzzing",
    "network-assessment",
}


def format_url_host(target: str) -> str:
    try:
        address = ipaddress.ip_address(target)
    except ValueError:
        return target
    return f"[{address.compressed}]" if address.version == 6 else address.compressed


def _validated_peer(connected_socket: socket.socket, context: ScanContext) -> str | None:
    if context.transport == "oniux":
        return None
    peer_address = str(connected_socket.getpeername()[0])
    if context.approved_addresses and peer_address not in context.approved_addresses:
        raise OSError(f"Connected peer {peer_address} is outside the preflight-approved address set")
    return peer_address


@dataclass(frozen=True, slots=True)
class ScanContext:
    target: str
    target_kind: str
    profile: str
    transport: str
    output_dir: Path
    timeout: int
    nuclei_timeout: int = 1800
    nuclei_rate: int = 25
    active: bool = False
    max_artifact_bytes: int = 64 * 1024 * 1024
    binary_paths: dict[str, str] = field(default_factory=dict)
    approved_addresses: list[str] = field(default_factory=list)
    scope: Scope | None = None
    nuclei_templates: Path | None = None
    discoveries: DiscoveryStore | None = None
    auto_download: bool = False


@dataclass(frozen=True, slots=True)
class ScanModule:
    name: str
    minimum_profile: str
    binary: str | None
    domains_only: bool
    execute: Callable[[ScanContext], ModuleResult]


def profile_allows(profile: str, minimum_profile: str) -> bool:
    return _PROFILE_RANK[profile] >= _PROFILE_RANK[minimum_profile]


def available_modules(context: ScanContext) -> list[ScanModule]:
    modules = [
        ScanModule("dns", "quick", None, False, run_dns),
        ScanModule("http", "quick", None, False, run_http),
        ScanModule("tls", "quick", None, False, run_tls),
        ScanModule("nmap", "quick", "nmap", False, run_nmap),
        ScanModule("httpx", "standard", "httpx", False, run_httpx),
        ScanModule("subfinder", "standard", "subfinder", True, run_subfinder),
        ScanModule("dnsx", "standard", "dnsx", True, run_dnsx),
        ScanModule("testssl", "standard", "testssl.sh", False, run_testssl),
        ScanModule("nuclei-http", "deep", "nuclei", False, run_nuclei_http),
        ScanModule("nuclei-https", "deep", "nuclei", False, run_nuclei_https),
        ScanModule("nikto", "deep", "nikto", False, run_nikto),
    ]
    selected = []
    for module in modules:
        if not profile_allows(context.profile, module.minimum_profile):
            continue
        if module.domains_only and context.target_kind != "domain":
            continue
        selected.append(module)
    return selected


def _binary(context: ScanContext, name: str) -> str:
    return context.binary_paths.get(name, name)


def execute_module(module: ScanModule, context: ScanContext) -> ModuleResult:
    if is_onion_host(context.target) and module.name in _ONION_UNSUPPORTED_MODULES:
        result = ModuleResult(name=module.name)
        result.finish(
            "skipped",
            error=f"{module.name} does not support v3 .onion targets; use the SOCKS5h HTTP modules",
        )
        return result
    if module.name in {"nuclei-http", "nuclei-https", "nikto"} and not context.active:
        result = ModuleResult(name=module.name)
        result.finish("skipped", error="Active vulnerability and credential-capable checks require explicit --active")
        return result
    if module.binary:
        binary_path = context.binary_paths.get(module.binary) or shutil.which(module.binary)
        if binary_path is None:
            result = ModuleResult(name=module.name)
            result.finish("skipped", error=f"Required executable not found in PATH: {module.binary}")
            return result
        context.binary_paths[module.binary] = binary_path
    try:
        return module.execute(context)
    except Exception as exc:
        result = ModuleResult(name=module.name)
        result.finish("error", error=f"Unhandled module error: {type(exc).__name__}: {exc}")
        return result


def run_dns(context: ScanContext) -> ModuleResult:
    result = ModuleResult(name="dns")
    started = time.monotonic()
    try:
        addresses = _resolve_direct(context.target, min(context.timeout, 30))
    except Exception as exc:
        result.duration_seconds = round(time.monotonic() - started, 3)
        result.finish("error", error=f"DNS resolution failed: {exc}")
        return result
    approved = set(context.approved_addresses)
    synthetic_addresses = sorted(
        address for address in addresses if context.transport == "oniux" and address not in approved
    )
    synthetic = bool(synthetic_addresses)
    result.data = {
        "addresses": addresses,
        "synthetic_oniux_addresses": synthetic,
        "synthetic_addresses": synthetic_addresses,
        "note": "Onionmasq returned synthetic A/AAAA addresses; the requested hostname is authoritative"
        if synthetic
        else "Oniux resolver returned the preflight-approved address set"
        if context.transport == "oniux"
        else None,
    }
    result.duration_seconds = round(time.monotonic() - started, 3)
    suffix = " (synthetic onionmasq addresses)" if synthetic else ""
    result.finish("success", summary=f"Resolved {len(addresses)} unique address(es){suffix}")
    return result


def _http_probe(context: ScanContext, scheme: str, port: int, deadline: float) -> dict[str, object]:
    probe: dict[str, object] = {"scheme": scheme, "port": port}
    if scheme == "https":
        probe["tls_verification"] = "not performed; diagnostic probe only"
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        probe["error"] = "HTTP module deadline exceeded"
        return probe
    timeout = min(remaining, 20)
    connection: http.client.HTTPConnection
    tls_context = None
    if scheme == "https":
        tls_context = ssl.create_default_context()
        tls_context.check_hostname = False
        tls_context.verify_mode = ssl.CERT_NONE
    if is_onion_host(context.target):
        try:
            connection = open_http_connection(
                context.target,
                port,
                scheme == "https",
                timeout,
                ssl_context=tls_context,
                proxy=socks5_proxy_from_environment(),
            )
        except (OSError, ssl.SSLError, ValueError) as exc:
            probe["error"] = f"{type(exc).__name__}: {exc}"
            return probe
    elif scheme == "https":
        # Diagnostic TLS probing is explicitly marked as unverified in the result.
        connection = http.client.HTTPSConnection(  # nosemgrep
            context.target,
            port,
            timeout=timeout,
            context=tls_context,
        )
    else:
        connection = http.client.HTTPConnection(context.target, port, timeout=timeout)
    try:
        connection.request(
            "GET",
            "/",
            headers={
                "Host": format_url_host(context.target),
                "User-Agent": f"ScopeScan/{__version__} authorized-assessment",
                "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.1",
                "Connection": "close",
            },
        )
        if connection.sock is None:
            raise OSError("HTTP connection has no connected socket for peer validation")
        probe["peer_address"] = _validated_peer(connection.sock, context)
        probe["peer_validated"] = context.transport == "direct"
        response = connection.getresponse()
        body = response.read(65536)
        probe.update(
            status=response.status,
            reason=response.reason,
            headers={key.lower(): value for key, value in response.getheaders()},
            body_bytes_read=len(body),
        )
        title = re.search(rb"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
        if title:
            probe["title"] = title.group(1).decode("utf-8", errors="replace").strip()
    except (OSError, http.client.HTTPException) as exc:
        probe["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        connection.close()
    return probe


def run_http(context: ScanContext) -> ModuleResult:
    result = ModuleResult(name="http")
    started = time.monotonic()
    deadline = started + context.timeout
    probes = [
        _http_probe(context, "http", 80, deadline),
        _http_probe(context, "https", 443, deadline),
    ]
    result.data = {"redirects_followed": False, "probes": probes}
    result.duration_seconds = round(time.monotonic() - started, 3)
    succeeded = sum("status" in probe for probe in probes)
    summary = f"Completed HTTP(S) probes; {succeeded}/2 returned a response"
    if succeeded == 0:
        result.finish("error", summary=summary, error="Neither HTTP nor HTTPS returned a response")
    else:
        result.finish("success", summary=summary)
    return result


def run_tls(context: ScanContext) -> ModuleResult:
    result = ModuleResult(name="tls")
    started = time.monotonic()
    deadline = started + context.timeout
    timeout = min(context.timeout, 20)
    tls_context = ssl.create_default_context()
    tls_context.check_hostname = False
    tls_context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((context.target, 443), timeout=timeout) as raw_socket:
            peer_address = _validated_peer(raw_socket, context)
            raw_socket.settimeout(max(0.001, deadline - time.monotonic()))
            with tls_context.wrap_socket(raw_socket, server_hostname=context.target) as tls_socket:
                der_certificate = tls_socket.getpeercert(binary_form=True)
                result.data = {
                    "peer_address": peer_address,
                    "peer_validated": context.transport == "direct",
                    "protocol": tls_socket.version(),
                    "cipher": tls_socket.cipher(),
                    "certificate_sha256": hashlib.sha256(der_certificate).hexdigest() if der_certificate else None,
                    "verification": "not performed; diagnostic certificate retrieval",
                }
        result.finish("success", summary="Retrieved TLS session and certificate fingerprint")
    except ConnectionRefusedError:
        result.finish("skipped", summary="TLS endpoint is not listening on TCP 443")
    except (OSError, ssl.SSLError) as exc:
        result.finish("error", error=f"TLS probe failed: {type(exc).__name__}: {exc}")
    result.duration_seconds = round(time.monotonic() - started, 3)
    return result


def nmap_command(context: ScanContext) -> list[str]:
    command = [_binary(context, "nmap"), "-sT", "-Pn", "-T3", "--max-retries", "3"]
    targets = [context.target]
    if context.transport == "direct" and context.target_kind == "domain" and context.approved_addresses:
        targets = context.approved_addresses
        command.append("-n")
    if context.transport == "oniux":
        command.append("-n")
    if context.target_kind == "ip" and ipaddress.ip_address(context.target).version == 6:
        command.append("-6")
    if context.profile == "quick":
        command.extend(["--top-ports", "100", "-sV", "--version-light"])
    elif context.profile == "standard":
        command.extend(
            [
                "--top-ports",
                "1000",
                "-sV",
                "--version-light",
                "--script",
                "default and not external and not broadcast",
            ]
        )
    else:
        command.extend(
            [
                "-p-",
                "-sV",
                "--version-light",
                "--script",
                "default and not external and not broadcast",
            ]
        )
    command.extend(
        [
            "-oX",
            str(context.output_dir / "nmap.xml"),
            "--host-timeout",
            f"{max(1, context.timeout - 10)}s",
            "--script-timeout",
            "45s",
            *targets,
        ]
    )
    return command


def parse_nmap_xml(path: Path) -> dict[str, object]:
    maximum_bytes = 64 * 1024 * 1024
    if path.stat().st_size > maximum_bytes:
        raise ValueError("Nmap XML exceeds the 64 MiB parser limit")
    document = path.read_bytes()
    safe_doctype = re.compile(
        rb"<!DOCTYPE\s+nmaprun(?:\s+SYSTEM\s+[\"']https://nmap\.org/dtd/nmaprun\.dtd[\"'])?\s*>",
        re.IGNORECASE,
    )
    without_safe_doctype = safe_doctype.sub(b"", document)
    upper_document = without_safe_doctype.upper()
    if b"<!DOCTYPE" in upper_document or b"<!ENTITY" in upper_document:
        raise ET.ParseError("Only the standard Nmap doctype is accepted; custom DTD/entity declarations are rejected")
    root = ET.fromstring(document)
    hosts: list[dict[str, object]] = []
    for host in root.findall("host"):
        ports: list[dict[str, object]] = []
        for port in host.findall("./ports/port"):
            state_element = port.find("state")
            if state_element is None or state_element.get("state") != "open":
                continue
            service_element = port.find("service")
            service = dict(service_element.attrib) if service_element is not None else {}
            scripts = [
                {"id": script.get("id"), "output": (script.get("output") or "")[:4000]}
                for script in port.findall("script")
            ]
            ports.append(
                {
                    "port": int(port.get("portid", "0")),
                    "protocol": port.get("protocol"),
                    "service": service,
                    "scripts": scripts,
                }
            )
        hosts.append(
            {
                "addresses": [dict(address.attrib) for address in host.findall("address")],
                "hostnames": [dict(hostname.attrib) for hostname in host.findall("./hostnames/hostname")],
                "open_ports": ports,
            }
        )
    return {"hosts": hosts}


def _run_tool(context: ScanContext, name: str, command: list[str], timeout: int) -> ModuleResult:
    return run_command(name, command, context.output_dir, timeout, context.max_artifact_bytes)


def run_nmap(context: ScanContext) -> ModuleResult:
    result = _run_tool(context, "nmap", nmap_command(context), context.timeout)
    xml_path = context.output_dir / "nmap.xml"
    if result.status == "success" and not xml_path.is_file():
        result.finish("error", error="Nmap exited successfully but did not produce the required nmap.xml artifact")
    elif xml_path.is_file():
        try:
            result.data = parse_nmap_xml(xml_path)
            if context.transport == "oniux":
                result.data["address_note"] = (
                    "Nmap addresses may be synthetic onionmasq mappings; "
                    "use the requested hostname as the authoritative target"
                )
            open_ports = sum(len(host["open_ports"]) for host in result.data["hosts"])
            if result.status == "success":
                result.summary = f"Nmap completed; {open_ports} open TCP port(s) parsed"
        except (ET.ParseError, ValueError, TypeError, OSError) as exc:
            result.data = {"xml_parse_error": str(exc)}
            if result.status == "success":
                result.finish("error", error=f"Nmap XML parsing failed: {exc}")
    return result


def run_httpx(context: ScanContext) -> ModuleResult:
    command = [
        _binary(context, "httpx"),
        "-u",
        context.target,
        "-tech-detect",
        "-status-code",
        "-title",
        "-json",
        "-silent",
        "-no-color",
        "-timeout",
        str(min(context.timeout, 20)),
    ]
    return _run_tool(context, "httpx", command, context.timeout)


def _attach_discovery_data(result: ModuleResult, output: Path, context: ScanContext) -> None:
    records, parse_errors, truncated = parse_json_lines(output)
    allowed_records = []
    dropped = 0
    for record in records:
        host = record.get("host") or record.get("domain") or record.get("name")
        if context.scope is not None and isinstance(host, str):
            try:
                allowed = context.scope.allows(host)
            except ScopeError:
                allowed = False
            if not allowed:
                dropped += 1
                continue
        allowed_records.append(record)
    result.data = {
        "records": allowed_records,
        "out_of_scope_dropped": dropped,
        "parse_errors": parse_errors,
        "truncated": truncated,
    }
    if result.status == "success":
        result.summary = f"Discovery completed; {len(allowed_records)} in-scope record(s), {dropped} dropped"


def run_subfinder(context: ScanContext) -> ModuleResult:
    output = context.output_dir / "subfinder.json"
    command = [
        _binary(context, "subfinder"),
        "-d",
        context.target,
        "-silent",
        "-json",
        "-o",
        str(output),
        "-timeout",
        "20",
    ]
    result = _run_tool(context, "subfinder", command, context.timeout)
    _attach_discovery_data(result, output, context)
    return result


def run_dnsx(context: ScanContext) -> ModuleResult:
    output = context.output_dir / "dnsx.json"
    command = [
        _binary(context, "dnsx"),
        "-d",
        context.target,
        "-a",
        "-aaaa",
        "-cname",
        "-mx",
        "-txt",
        "-json",
        "-o",
        str(output),
        "-silent",
        "-retry",
        "1",
    ]
    result = _run_tool(context, "dnsx", command, context.timeout)
    _attach_discovery_data(result, output, context)
    return result


def run_testssl(context: ScanContext) -> ModuleResult:
    output = context.output_dir / "testssl.json"
    command = [_binary(context, "testssl.sh"), "--jsonfile", str(output), context.target]
    result = _run_tool(context, "testssl", command, context.timeout)
    if result.status == "error":
        stderr_path = context.output_dir / "testssl.stderr.txt"
        stderr = stderr_path.read_text(encoding="utf-8", errors="replace") if stderr_path.is_file() else ""
        if "Can't connect" in stderr:
            result.finish("skipped", summary="TLS endpoint is not reachable on TCP 443")
    return result


def parse_json_lines(
    path: Path,
    max_findings: int = 1000,
    max_bytes: int = 32 * 1024 * 1024,
) -> tuple[list[dict[str, object]], int, bool]:
    findings: list[dict[str, object]] = []
    parse_errors = 0
    if not path.is_file():
        return findings, parse_errors, False
    with path.open("rb") as handle:
        payload = handle.read(max_bytes + 1)
    truncated = len(payload) > max_bytes
    payload = payload[:max_bytes]
    for line in payload.splitlines():
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            parse_errors += 1
            continue
        if isinstance(value, dict):
            findings.append(value)
            if len(findings) >= max_findings:
                truncated = True
                break
        else:
            parse_errors += 1
    return findings, parse_errors, truncated


def _run_nuclei(context: ScanContext, scheme: str) -> ModuleResult:
    name = f"nuclei-{scheme}"
    output = context.output_dir / f"{name}.jsonl"
    command = [
        _binary(context, "nuclei"),
        "-u",
        f"{scheme}://{format_url_host(context.target)}",
        "-jsonl",
        "-o",
        str(output),
        "-severity",
        "low,medium,high,critical",
        "-exclude-tags",
        "dos,fuzz,intrusive",
        "-exclude-type",
        "workflow",
        "-disable-redirects",
        "-no-interactsh",
        "-rate-limit",
        str(context.nuclei_rate),
        "-bulk-size",
        "5",
        "-concurrency",
        "5",
        "-timeout",
        "10",
        "-retries",
        "1",
        "-disable-update-check",
        "-no-color",
        "-stats",
    ]
    if context.nuclei_templates is not None:
        if not context.nuclei_templates.is_dir():
            raise ScopeError(f"Nuclei template directory not found: {context.nuclei_templates}")
        command.extend(["-templates", str(context.nuclei_templates)])
    result = _run_tool(context, name, command, context.nuclei_timeout)
    findings, parse_errors, truncated = parse_json_lines(output)
    result.data = {
        "findings": findings,
        "finding_count": len(findings),
        "parse_errors": parse_errors,
        "truncated": truncated,
        "note": "Full findings remain in the private JSONL artifact when truncated" if truncated else None,
    }
    if result.status == "success":
        result.summary = f"Nuclei completed; {len(findings)} finding(s)"
    elif findings:
        result.summary = f"Partial Nuclei artifacts retained; {len(findings)} finding(s)"
    return result


def run_nuclei_http(context: ScanContext) -> ModuleResult:
    return _run_nuclei(context, "http")


def run_nuclei_https(context: ScanContext) -> ModuleResult:
    return _run_nuclei(context, "https")


def nikto_command(context: ScanContext) -> list[str]:
    return [
        _binary(context, "nikto"),
        "-h",
        context.target,
        "-maxtime",
        f"{max(1, context.timeout - 10)}s",
        "-nointeractive",
        "-nocheck",
        "-timeout",
        "10",
        "-output",
        str(context.output_dir / "nikto.json"),
        "-Format",
        "json",
    ]


def run_nikto(context: ScanContext) -> ModuleResult:
    output = context.output_dir / "nikto.json"
    result = _run_tool(context, "nikto", nikto_command(context), context.timeout)
    if result.status == "success" and not output.is_file():
        result.finish("error", error="Nikto exited successfully but did not produce the required nikto.json artifact")
    elif output.is_file():
        try:
            if output.stat().st_size > 32 * 1024 * 1024:
                raise ValueError("Nikto JSON exceeds the 32 MiB parser limit")
            scans = json.loads(output.read_text(encoding="utf-8", errors="replace"))
            finding_count = sum(len(scan.get("vulnerabilities", [])) for scan in scans)
            result.data = {"scans": scans, "finding_count": finding_count}
            if result.status == "success":
                result.summary = f"Nikto completed; {finding_count} finding(s)"
        except (json.JSONDecodeError, AttributeError, TypeError, ValueError, OSError) as exc:
            result.data = {"json_parse_error": str(exc)}
            if result.status == "success":
                result.finish("error", error=f"Nikto JSON parsing failed: {exc}")
    return result


def result_json(result: ModuleResult) -> str:
    return json.dumps(result.to_dict(), ensure_ascii=False, indent=2)
