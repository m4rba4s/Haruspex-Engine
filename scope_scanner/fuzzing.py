from __future__ import annotations

import concurrent.futures
import hashlib
import http.client
import re
import secrets
import socket
import ssl
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from .models import ModuleResult
from .modules import ScanContext, format_url_host
from .web_audit import _canonical_url
from .wordlists import WordlistManager


@dataclass(frozen=True, slots=True)
class HttpSignature:
    status: int
    length_bucket: int
    words: int
    lines: int
    structural_hash: str


def _signature(status: int, body: bytes) -> HttpSignature:
    text = body.decode("utf-8", errors="replace")
    normalized = re.sub(r"\d+", "N", re.sub(r"[a-f0-9]{16,}", "H", text, flags=re.I))
    return HttpSignature(
        status,
        len(body) // 128,
        len(text.split()),
        len(text.splitlines()),
        hashlib.sha256(normalized.encode()).hexdigest(),
    )


def _similar(left: HttpSignature, right: HttpSignature) -> bool:
    return (
        left.status == right.status
        and abs(left.length_bucket - right.length_bucket) <= 1
        and left.words == right.words
        and left.lines == right.lines
        and left.structural_hash == right.structural_hash
    )


def _resolve(name: str) -> list[str]:
    try:
        return sorted({str(record[4][0]) for record in socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)})
    except socket.gaierror:
        return []


def _request(url: str, host_header: str | None, timeout: int) -> dict[str, Any]:
    parsed = urlsplit(url)
    host = parsed.hostname or ""
    secure = parsed.scheme == "https"
    port = parsed.port or (443 if secure else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += f"?{parsed.query}"
    connection: http.client.HTTPConnection
    if secure:
        # Default SSL context verifies certificates and hostnames.
        connection = http.client.HTTPSConnection(  # nosemgrep
            host, port, timeout=timeout, context=ssl.create_default_context()
        )
    else:
        connection = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        headers = {
            "User-Agent": "ScopeScan/2.0 calibrated-fuzzer",
            "Accept": "text/html,application/json,text/plain;q=0.8,*/*;q=0.1",
        }
        if host_header:
            headers["Host"] = host_header
        connection.request("GET", path, headers=headers)
        response = connection.getresponse()
        body = response.read(262144)
        return {
            "status": response.status,
            "headers": {key.lower(): value for key, value in response.getheaders()},
            "body": body,
            "signature": _signature(response.status, body),
        }
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        return {
            "status": 0,
            "error": f"{type(exc).__name__}: {exc}",
            "headers": {},
            "body": b"",
            "signature": _signature(0, b""),
        }
    finally:
        connection.close()


def _discovery(url: str, source: str, **metadata: Any) -> dict[str, Any]:
    return {"kind": "url", "value": url, "source": source, "metadata": metadata}


def run_fuzzing(context: ScanContext) -> ModuleResult:
    result = ModuleResult(name="fuzzing")
    started = time.monotonic()
    deadline = started + max(1, context.timeout)
    manager = WordlistManager()
    profile_limits = {"quick": (25, 25), "standard": (200, 250), "deep": (1000, 1500)}
    dns_limit, directory_limit = profile_limits[context.profile]
    discoveries: list[dict[str, Any]] = []
    errors: list[str] = []
    dns_results = []
    vhost_results = []
    directory_results = []
    wildcard_addresses: set[str] = set()

    if context.target_kind == "domain" and time.monotonic() < deadline:
        for _ in range(2):
            wildcard_addresses.update(_resolve(f"scope-scan-{secrets.randbelow(1_000_000_000)}.{context.target}"))
        wordlist = manager.ensure("subdomains", context.profile, context.auto_download)
        candidates = manager.entries(wordlist, dns_limit) if wordlist else []
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as executor:
            futures = {}
            for entry in candidates:
                if time.monotonic() >= deadline:
                    break
                hostname = f"{entry}.{context.target}"
                if context.scope and context.scope.allows(hostname):
                    futures[executor.submit(_resolve, hostname)] = hostname
            for future in concurrent.futures.as_completed(futures):
                hostname = futures[future]
                addresses = future.result()
                if addresses and not set(addresses).issubset(wildcard_addresses):
                    dns_record = {"domain": hostname, "addresses": addresses}
                    dns_results.append(dns_record)
                    discoveries.append(
                        {"kind": "domain", "value": hostname, "source": "dns-fuzz", "metadata": dns_record}
                    )

    vhost_wordlist = (
        manager.ensure("vhost", context.profile, context.auto_download) if time.monotonic() < deadline else None
    )
    vhost_candidates = manager.entries(vhost_wordlist, min(100, dns_limit)) if vhost_wordlist else []
    for address in context.approved_addresses[:3]:
        if not vhost_candidates or time.monotonic() >= deadline:
            break
        base_url = f"http://{format_url_host(address)}/"
        request_timeout = min(10, max(1, int(deadline - time.monotonic())))
        baseline = _request(base_url, None, request_timeout)
        if baseline["status"] == 0:
            errors.append(f"Skipped unreachable vhost target: {base_url}")
            continue
        for entry in vhost_candidates:
            if time.monotonic() >= deadline:
                break
            hostname = f"{entry}.{context.target}" if context.target_kind == "domain" else entry
            if context.scope and not context.scope.allows(hostname):
                continue
            response = _request(base_url, hostname, min(10, max(1, int(deadline - time.monotonic()))))
            if response["status"] and not _similar(response["signature"], baseline["signature"]):
                vhost_record = {
                    "ip": address,
                    "host": hostname,
                    "status": response["status"],
                    "length": len(response["body"]),
                }
                vhost_results.append(vhost_record)
                discoveries.append(_discovery(base_url, "vhost-fuzz", **vhost_record))

    base_urls = {
        _canonical_url(f"https://{format_url_host(context.target)}/"),
        _canonical_url(f"http://{format_url_host(context.target)}/"),
    }
    if context.discoveries:
        base_urls.update(_canonical_url(url) for url in context.discoveries.values("url"))
    directory_wordlist = (
        manager.ensure("directories", context.profile, context.auto_download) if time.monotonic() < deadline else None
    )
    paths = manager.entries(directory_wordlist, directory_limit) if directory_wordlist else []
    sensitive = [
        ".env",
        ".git/HEAD",
        ".svn/entries",
        "swagger.json",
        "actuator",
        "phpinfo",
        "debug",
        "backup.zip",
        "db.sql",
    ]
    paths = list(dict.fromkeys(sensitive + paths))
    for base_url in sorted(base_urls)[:5]:
        if time.monotonic() >= deadline:
            errors.append("Fuzzing deadline reached before probing remaining endpoints")
            break
        calibration_responses = []
        for _ in range(3):
            if time.monotonic() >= deadline:
                break
            impossible = f"scope-scan-{secrets.randbelow(1_000_000_000)}.invalid"
            calibration_responses.append(
                _request(
                    f"{base_url.rstrip('/')}/{impossible}",
                    None,
                    min(10, max(1, int(deadline - time.monotonic()))),
                )
            )
        if not calibration_responses or all(item["status"] == 0 for item in calibration_responses):
            errors.append(f"Skipped unreachable directory target: {base_url}")
            continue
        calibration = [item["signature"] for item in calibration_responses]

        def check(path: str, base_url=base_url, calibration=calibration) -> dict[str, Any] | None:
            if time.monotonic() >= deadline:
                return None
            url = f"{base_url.rstrip('/')}/{path.lstrip('/')}"
            response = _request(url, None, min(10, max(1, int(deadline - time.monotonic()))))
            if response["status"] in {0, 401, 403, 404, 410, 429} or response["status"] >= 400:
                return None
            if any(_similar(response["signature"], baseline) for baseline in calibration):
                return None
            return {"url": url, "status": response["status"], "length": len(response["body"]), "body": response["body"]}

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
            for content_record in executor.map(check, paths):
                if not content_record:
                    continue
                body = content_record.pop("body")
                path = urlsplit(content_record["url"]).path.lower()
                if path.endswith(".env") and not re.search(rb"[A-Za-z_][A-Za-z0-9_]*\s*=", body):
                    continue
                if path.endswith(".git/head") and not (body.startswith(b"ref:") or b"refs/heads" in body):
                    continue
                if path.endswith("swagger.json") and b"swagger" not in body.lower() and b"openapi" not in body.lower():
                    continue
                severity = (
                    "critical"
                    if path.endswith((".env", ".git/head", ".sql", ".zip"))
                    else "medium"
                    if "swagger" in path or "debug" in path or "actuator" in path or "phpinfo" in path
                    else "info"
                )
                content_record["severity"] = severity
                content_record["evidence_sha256"] = hashlib.sha256(body).hexdigest()
                directory_results.append(content_record)
                discoveries.append(
                    _discovery(
                        content_record["url"],
                        "directory-fuzz",
                        severity=severity,
                        status=content_record["status"],
                        evidence_sha256=content_record["evidence_sha256"],
                    )
                )

    result.discoveries = discoveries
    result.data = {
        "wildcard_addresses": sorted(wildcard_addresses),
        "dns": dns_results,
        "vhost": vhost_results,
        "directories": directory_results,
        "errors": errors,
    }
    result.duration_seconds = round(time.monotonic() - started, 3)
    result.finish(
        "success",
        summary=(
            f"Fuzzing: {len(dns_results)} DNS, {len(vhost_results)} VHost, {len(directory_results)} content findings"
        ),
    )
    return result
