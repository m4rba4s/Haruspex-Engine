from __future__ import annotations

import http.client
import json
import socket
import ssl
import time
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from .models import ModuleResult
from .modules import ScanContext
from .scope import ScopeError, normalize_domain


def _fetch_ct_names(domain: str, timeout: int, maximum_bytes: int = 8 * 1024 * 1024) -> list[str]:
    # Default SSL context verifies certificates and hostnames for CT retrieval.
    connection = http.client.HTTPSConnection(  # nosemgrep
        "crt.sh", 443, timeout=timeout, context=ssl.create_default_context()
    )
    try:
        connection.request(
            "GET", f"/?q={quote('%.')}{quote(domain)}&output=json", headers={"Accept": "application/json"}
        )
        response = connection.getresponse()
        payload = response.read(maximum_bytes + 1)
        if len(payload) > maximum_bytes:
            raise ScopeError("CT response exceeds the 8 MiB parser limit")
        if response.status != 200:
            raise ScopeError(f"crt.sh returned HTTP {response.status}")
        document = json.loads(payload)
        if not isinstance(document, list):
            raise ScopeError("CT response is not a JSON array")
        names: set[str] = set()
        for entry in document[:20000]:
            if not isinstance(entry, dict):
                continue
            for name in str(entry.get("name_value", "")).splitlines():
                name = name.strip().lstrip("*.").rstrip(".").lower()
                try:
                    names.add(normalize_domain(name))
                except ScopeError:
                    continue
        return sorted(names)
    except (OSError, http.client.HTTPException, json.JSONDecodeError) as exc:
        raise ScopeError(f"CT lookup failed: {type(exc).__name__}: {exc}") from exc
    finally:
        connection.close()


def _fetch_ct_certspotter(domain: str, timeout: int) -> list[str]:
    # Default SSL context verifies certificates and hostnames for CertSpotter.
    connection = http.client.HTTPSConnection(  # nosemgrep
        "api.certspotter.com", 443, timeout=timeout, context=ssl.create_default_context()
    )
    try:
        path = f"/api/v1/issuances?domain={quote(domain)}&include_subdomains=true&expand=dns_names"
        connection.request("GET", path, headers={"Accept": "application/json"})
        response = connection.getresponse()
        payload = response.read(8 * 1024 * 1024 + 1)
        if len(payload) > 8 * 1024 * 1024:
            raise ScopeError("CertSpotter response exceeds the 8 MiB parser limit")
        if response.status != 200:
            raise ScopeError(f"CertSpotter returned HTTP {response.status}")
        document = json.loads(payload)
        if not isinstance(document, list):
            raise ScopeError("CertSpotter response is not a JSON array")
        names = set()
        for entry in document[:20000]:
            if not isinstance(entry, dict):
                continue
            for name in entry.get("dns_names", []):
                try:
                    names.add(normalize_domain(str(name).lstrip("*.").rstrip(".").lower()))
                except ScopeError:
                    continue
        return sorted(names)
    except (OSError, http.client.HTTPException, json.JSONDecodeError) as exc:
        raise ScopeError(f"CertSpotter lookup failed: {type(exc).__name__}: {exc}") from exc
    finally:
        connection.close()


def _certificate_metadata(der: bytes, protocol: str | None, cipher: Any, verification: str) -> dict[str, Any]:
    certificate = x509.load_der_x509_certificate(der)
    san = []
    try:
        san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(
            x509.DNSName
        )
    except x509.ExtensionNotFound:
        pass
    cn = [attribute.value for attribute in certificate.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)]
    not_after = (
        certificate.not_valid_after_utc
        if hasattr(certificate, "not_valid_after_utc")
        else certificate.not_valid_after.replace(tzinfo=UTC)
    )
    not_before = (
        certificate.not_valid_before_utc
        if hasattr(certificate, "not_valid_before_utc")
        else certificate.not_valid_before.replace(tzinfo=UTC)
    )
    return {
        "sha256": certificate.fingerprint(hashes.SHA256()).hex(),
        "subject": certificate.subject.rfc4514_string(),
        "issuer": certificate.issuer.rfc4514_string(),
        "san": sorted(set(san)),
        "cn": cn,
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "expired": not_after < datetime.now(UTC),
        "self_signed_candidate": certificate.subject == certificate.issuer,
        "signature_hash": certificate.signature_hash_algorithm.name if certificate.signature_hash_algorithm else None,
        "protocol": protocol,
        "cipher": cipher,
        "chain_verification": verification,
    }


def _tls_probe(host: str, timeout: int, verify: bool) -> dict[str, Any]:
    context = ssl.create_default_context()
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, 443), timeout=timeout) as raw_socket:
        raw_socket.settimeout(timeout)
        with context.wrap_socket(raw_socket, server_hostname=host) as tls_socket:
            der = tls_socket.getpeercert(binary_form=True)
            if not der:
                raise ScopeError("TLS peer supplied no certificate")
            return _certificate_metadata(
                der, tls_socket.version(), tls_socket.cipher(), "verified" if verify else "not-verified"
            )


def _legacy_protocol_accepted(host: str, version: ssl.TLSVersion, timeout: int) -> bool:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = version
    context.maximum_version = version
    try:
        with socket.create_connection((host, 443), timeout=timeout) as raw_socket:
            raw_socket.settimeout(timeout)
            with context.wrap_socket(raw_socket, server_hostname=host):
                return True
    except (OSError, ssl.SSLError):
        return False


def _discovery(kind: str, value: str, source: str, **metadata: Any) -> dict[str, Any]:
    return {"kind": kind, "value": value, "source": source, "metadata": metadata}


def run_tls_audit(context: ScanContext) -> ModuleResult:
    result = ModuleResult(name="tls-audit")
    started = time.monotonic()
    deadline = started + context.timeout
    discoveries: list[dict[str, Any]] = []
    errors: list[str] = []
    ct_names: list[str] = []
    if context.target_kind == "domain":
        try:
            ct_names = _fetch_ct_names(context.target, min(20, context.timeout))
        except ScopeError as exc:
            errors.append(str(exc))
            try:
                ct_names = _fetch_ct_certspotter(context.target, min(20, context.timeout))
            except ScopeError as fallback_exc:
                errors.append(str(fallback_exc))
        for name in ct_names:
            discoveries.append(_discovery("domain", name, "certificate-transparency"))

    candidates = set(ct_names)
    if context.target_kind == "domain":
        candidates.add(context.target)
    if context.discoveries is not None:
        candidates.update(context.discoveries.values("domain"))
    limit = {"quick": 5, "standard": 20, "deep": 50}[context.profile]
    certificates = []
    for host in sorted(candidates)[:limit]:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            metadata = _tls_probe(host, min(15, max(1, int(remaining))), verify=False)
            try:
                verified = _tls_probe(host, min(15, max(1, int(remaining))), verify=True)
                metadata["chain_verification"] = verified["chain_verification"]
            except (OSError, ssl.SSLError, ScopeError) as exc:
                metadata["chain_verification"] = f"failed: {type(exc).__name__}: {exc}"
            metadata["host"] = host
            metadata["tls10_accepted"] = _legacy_protocol_accepted(
                host, ssl.TLSVersion.TLSv1, min(8, max(1, int(deadline - time.monotonic())))
            )
            metadata["tls11_accepted"] = _legacy_protocol_accepted(
                host, ssl.TLSVersion.TLSv1_1, min(8, max(1, int(deadline - time.monotonic())))
            )
            certificates.append(metadata)
            for name in set(metadata["san"] + metadata["cn"]):
                discoveries.append(_discovery("domain", name, "tls-certificate", sha256=metadata["sha256"]))
        except (OSError, ssl.SSLError, ScopeError, ValueError) as exc:
            errors.append(f"{host}: {type(exc).__name__}: {exc}")

    origin_observations = []
    if certificates and context.target_kind == "domain":
        reference = certificates[0]
        for address in context.approved_addresses[:10]:
            try:
                metadata = _tls_probe(address, 8, verify=False)
                if metadata["sha256"] == reference["sha256"]:
                    observation = {
                        "ip": address,
                        "certificate_sha256": metadata["sha256"],
                        "assessment": "same-certificate-as-target",
                    }
                    origin_observations.append(observation)
                    discoveries.append(_discovery("origin-candidate", address, "tls-correlation", **observation))
            except (OSError, ssl.SSLError, ScopeError, ValueError):
                continue

    findings = []
    for certificate in certificates:
        host = certificate["host"]
        if certificate["expired"]:
            findings.append({"severity": "high", "type": "expired-certificate", "host": host})
        if certificate["self_signed_candidate"]:
            findings.append({"severity": "medium", "type": "self-signed-candidate", "host": host})
        if certificate["chain_verification"] != "verified":
            findings.append({"severity": "medium", "type": "chain-verification-failed", "host": host})
        if certificate["tls10_accepted"] or certificate["tls11_accepted"]:
            findings.append({"severity": "high", "type": "legacy-tls-accepted", "host": host})
    result.discoveries = discoveries
    result.data = {
        "ct_names": ct_names,
        "certificates": certificates,
        "origin_observations": origin_observations,
        "findings": findings,
        "errors": errors,
    }
    result.duration_seconds = round(time.monotonic() - started, 3)
    if not certificates and context.target_kind != "domain":
        result.finish("skipped", summary="No TLS certificates discovered")
    elif not certificates and errors:
        result.finish("error", error="; ".join(errors[:10]), summary=f"TLS audit failed on {len(errors)} endpoint(s)")
    else:
        result.finish("success", summary=f"TLS audit: {len(ct_names)} CT names, {len(certificates)} certificates")
    return result
