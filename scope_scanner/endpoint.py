from __future__ import annotations

import http.client
import ipaddress
import json
import subprocess
import sys
import ssl
from pathlib import Path
from urllib.parse import quote

from .scope import Scope, ScopeError


def _resolve_direct(target: str, timeout: int) -> list[str]:
    try:
        completed = subprocess.run(
            [sys.executable, str(Path(__file__).resolve().with_name("dns_worker.py")), target],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ScopeError(f"Direct DNS resolution exceeded {timeout}s") from exc
    try:
        result = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        detail = completed.stderr.strip() or "empty resolver response"
        raise ScopeError(f"DNS resolver failed: {detail}") from exc
    if completed.returncode != 0 or "error" in result:
        raise ScopeError(f"DNS resolution failed: {result.get('error', completed.stderr.strip())}")
    return list(result["addresses"])


def _doh_query(target: str, query_type: str, timeout: int) -> list[str]:
    connection = http.client.HTTPSConnection(
        "dns.google", 443, timeout=timeout, context=ssl.create_default_context(),
    )
    try:
        connection.request(
            "GET",
            f"/resolve?name={quote(target)}&type={query_type}",
            headers={"Accept": "application/dns-json", "User-Agent": "ScopeScan/1.0 endpoint-preflight"},
        )
        response = connection.getresponse()
        payload = response.read(262144)
        if response.status != 200:
            raise ScopeError(f"DNS-over-HTTPS resolver returned HTTP {response.status}")
        document = json.loads(payload)
        expected_type = 1 if query_type == "A" else 28
        addresses = []
        for answer in document.get("Answer", []):
            if answer.get("type") != expected_type:
                continue
            try:
                addresses.append(ipaddress.ip_address(answer["data"]).compressed)
            except (KeyError, ValueError):
                continue
        return addresses
    except (OSError, http.client.HTTPException, json.JSONDecodeError) as exc:
        raise ScopeError(f"DNS-over-HTTPS {query_type} lookup failed: {type(exc).__name__}: {exc}") from exc
    finally:
        connection.close()


def resolve_endpoint(target: str, target_kind: str, transport: str, timeout: int = 15) -> list[str]:
    if target_kind == "ip":
        return [target]
    if transport == "oniux":
        addresses = set(_doh_query(target, "A", timeout))
        addresses.update(_doh_query(target, "AAAA", timeout))
        return sorted(addresses)
    return _resolve_direct(target, timeout)


def require_approved_addresses(
    scope: Scope,
    target: str,
    addresses: list[str],
    allow_private: bool,
) -> list[str]:
    if not addresses:
        raise ScopeError(f"Target {target!r} resolved to no A/AAAA addresses")
    approved = sorted({ipaddress.ip_address(address).compressed for address in addresses})
    for address in approved:
        parsed = ipaddress.ip_address(address)
        if scope.allows(address):
            continue
        if not allow_private and not parsed.is_global:
            raise ScopeError(
                f"Target {target!r} resolves to non-public address {address}; "
                "cover it with an IP/CIDR scope entry or explicitly use --allow-private"
            )
    return approved
