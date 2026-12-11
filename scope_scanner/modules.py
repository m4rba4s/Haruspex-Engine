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
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .endpoint import _resolve_direct
from .models import ModuleResult
from .runner import run_command


_PROFILE_RANK = {"quick": 0, "standard": 1, "deep": 2}


def format_url_host(target: str) -> str:
    try:
        address = ipaddress.ip_address(target)
    except ValueError:
        return target
    return f"[{address.compressed}]" if address.version == 6 else address.compressed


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


@dataclass(frozen=True, slots=True)
class ScanModule:
    name: str
    minimum_profile: str
    binary: str | None
    domains_only: bool
    execute: Callable[[ScanContext], ModuleResult]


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
        if _PROFILE_RANK[module.minimum_profile] > _PROFILE_RANK[context.profile]:
            continue
        if module.domains_only and context.target_kind != "domain":
            continue
        selected.append(module)
    return selected


def execute_module(module: ScanModule, context: ScanContext) -> ModuleResult:
    if module.name in {"nuclei-http", "nuclei-https", "nikto"} and not context.active:
        result = ModuleResult(name=module.name)
        result.finish("skipped", error="Active vulnerability and credential-capable checks require explicit --active")
        return result
    if module.binary and shutil.which(module.binary) is None:
        result = ModuleResult(name=module.name)
        result.finish("skipped", error=f"Required executable not found in PATH: {module.binary}")
        return result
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
    synthetic = context.transport == "oniux"
    result.data = {
        "addresses": addresses,
        "synthetic_oniux_addresses": synthetic,
        "note": "Onionmasq returns synthetic A/AAAA addresses; the requested hostname is authoritative" if synthetic else None,
    }
    result.duration_seconds = round(time.monotonic() - started, 3)
    suffix = " (synthetic onionmasq addresses)" if synthetic else ""
    result.finish("success", summary=f"Resolved {len(addresses)} unique address(es){suffix}")
    return result


def _http_probe(context: ScanContext, scheme: str, port: int, deadline: float) -> dict[str, object]:
    probe: dict[str, object] = {"scheme": scheme, "port": port}
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        probe["error"] = "HTTP module deadline exceeded"
        return probe
    timeout = min(remaining, 20)
    connection: http.client.HTTPConnection
    if scheme == "https":
        tls_context = ssl.create_default_context()
        tls_context.check_hostname = False
        tls_context.verify_mode = ssl.CERT_NONE
        connection = http.client.HTTPSConnection(context.target, port, timeout=timeout, context=tls_context)
    else:
        connection = http.client.HTTPConnection(context.target, port, timeout=timeout)
    try:
        connection.request(
            "GET",
            "/",
            headers={
                "Host": format_url_host(context.target),
                "User-Agent": "ScopeScan/1.0 authorized-assessment",
                "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.1",
                "Connection": "close",
            },
        )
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
            raw_socket.settimeout(max(0.001, deadline - time.monotonic()))
            with tls_context.wrap_socket(raw_socket, server_hostname=context.target) as tls_socket:
                der_certificate = tls_socket.getpeercert(binary_form=True)
                result.data = {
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
    command = ["nmap", "-sT", "-Pn", "-T3", "--max-retries", "3"]
    if context.transport == "oniux":
        command.append("-n")
    if context.target_kind == "ip" and ipaddress.ip_address(context.target).version == 6:
        command.append("-6")
    if context.profile == "quick":
        command.extend(["--top-ports", "100", "-sV", "--version-light"])
    elif context.profile == "standard":
        command.extend(["--top-ports", "1000", "-sV", "--version-light", "-sC"])
    else:
        command.extend(["-p-", "-sV", "--version-light", "--script", "default,safe"])
    command.extend([
        "-oX", str(context.output_dir / "nmap.xml"),
        "--host-timeout", f"{max(1, context.timeout - 10)}s", "--script-timeout", "45s", context.target,
    ])
    return command


def parse_nmap_xml(path: Path) -> dict[str, object]:
    root = ET.parse(path).getroot()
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
            ports.append({
                "port": int(port.get("portid", "0")),
                "protocol": port.get("protocol"),
                "service": service,
                "scripts": scripts,
            })
        hosts.append({
            "addresses": [dict(address.attrib) for address in host.findall("address")],
            "hostnames": [dict(hostname.attrib) for hostname in host.findall("./hostnames/hostname")],
            "open_ports": ports,
        })
    return {"hosts": hosts}


def run_nmap(context: ScanContext) -> ModuleResult:
    result = run_command("nmap", nmap_command(context), context.output_dir, context.timeout)
    xml_path = context.output_dir / "nmap.xml"
    if result.status == "success" and not xml_path.is_file():
        result.finish("error", error="Nmap exited successfully but did not produce the required nmap.xml artifact")
    elif xml_path.is_file():
        try:
            result.data = parse_nmap_xml(xml_path)
            if context.transport == "oniux":
                result.data["address_note"] = "Nmap addresses may be synthetic onionmasq mappings; use the requested hostname as the authoritative target"
            open_ports = sum(len(host["open_ports"]) for host in result.data["hosts"])
            if result.status == "success":
                result.summary = f"Nmap completed; {open_ports} open TCP port(s) parsed"
        except (ET.ParseError, ValueError, TypeError) as exc:
            result.data = {"xml_parse_error": str(exc)}
            if result.status == "success":
                result.finish("error", error=f"Nmap XML parsing failed: {exc}")
    return result


def run_httpx(context: ScanContext) -> ModuleResult:
    command = [
        "httpx", "-u", context.target, "-tech-detect", "-status-code", "-title",
        "-json", "-silent", "-no-color", "-timeout", str(min(context.timeout, 20)),
    ]
    return run_command("httpx", command, context.output_dir, context.timeout)


def run_subfinder(context: ScanContext) -> ModuleResult:
    output = context.output_dir / "subfinder.json"
    command = ["subfinder", "-d", context.target, "-silent", "-json", "-o", str(output), "-timeout", "20"]
    return run_command("subfinder", command, context.output_dir, context.timeout)


def run_dnsx(context: ScanContext) -> ModuleResult:
    output = context.output_dir / "dnsx.json"
    command = [
        "dnsx", "-d", context.target, "-a", "-aaaa", "-cname", "-mx", "-txt",
        "-json", "-o", str(output), "-silent", "-retry", "1",
    ]
    return run_command("dnsx", command, context.output_dir, context.timeout)


def run_testssl(context: ScanContext) -> ModuleResult:
    output = context.output_dir / "testssl.json"
    command = ["testssl.sh", "--jsonfile", str(output), context.target]
    result = run_command("testssl", command, context.output_dir, context.timeout)
    if result.status == "error":
        stderr_path = context.output_dir / "testssl.stderr.txt"
        stderr = stderr_path.read_text(encoding="utf-8", errors="replace") if stderr_path.is_file() else ""
        if "Can't connect" in stderr:
            result.finish("skipped", summary="TLS endpoint is not reachable on TCP 443")
    return result


def parse_json_lines(path: Path) -> tuple[list[dict[str, object]], int]:
    findings: list[dict[str, object]] = []
    parse_errors = 0
    if not path.is_file():
        return findings, parse_errors
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            parse_errors += 1
            continue
        if isinstance(value, dict):
            findings.append(value)
        else:
            parse_errors += 1
    return findings, parse_errors


def _run_nuclei(context: ScanContext, scheme: str) -> ModuleResult:
    name = f"nuclei-{scheme}"
    output = context.output_dir / f"{name}.jsonl"
    command = [
        "nuclei", "-u", f"{scheme}://{format_url_host(context.target)}", "-jsonl", "-o", str(output),
        "-severity", "low,medium,high,critical", "-exclude-tags", "dos,fuzz,intrusive",
        "-disable-redirects", "-no-interactsh", "-rate-limit", str(context.nuclei_rate), "-bulk-size", "5", "-concurrency", "5",
        "-timeout", "10", "-retries", "1", "-disable-update-check", "-no-color", "-stats",
    ]
    result = run_command(name, command, context.output_dir, context.nuclei_timeout)
    findings, parse_errors = parse_json_lines(output)
    result.data = {"findings": findings, "finding_count": len(findings), "parse_errors": parse_errors}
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
        "nikto", "-h", context.target, "-maxtime", f"{max(1, context.timeout - 10)}s",
        "-nointeractive", "-nocheck", "-timeout", "10",
        "-output", str(context.output_dir / "nikto.json"), "-Format", "json",
    ]


def run_nikto(context: ScanContext) -> ModuleResult:
    output = context.output_dir / "nikto.json"
    result = run_command("nikto", nikto_command(context), context.output_dir, context.timeout)
    if result.status == "success" and not output.is_file():
        result.finish("error", error="Nikto exited successfully but did not produce the required nikto.json artifact")
    elif output.is_file():
        try:
            scans = json.loads(output.read_text(encoding="utf-8", errors="replace"))
            finding_count = sum(len(scan.get("vulnerabilities", [])) for scan in scans)
            result.data = {"scans": scans, "finding_count": finding_count}
            if result.status == "success":
                result.summary = f"Nikto completed; {finding_count} finding(s)"
        except (json.JSONDecodeError, AttributeError, TypeError) as exc:
            result.data = {"json_parse_error": str(exc)}
            if result.status == "success":
                result.finish("error", error=f"Nikto JSON parsing failed: {exc}")
    return result


def result_json(result: ModuleResult) -> str:
    return json.dumps(result.to_dict(), ensure_ascii=False, indent=2)
