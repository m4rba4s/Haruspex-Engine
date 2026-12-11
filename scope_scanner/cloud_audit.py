"""Read-only cloud object-storage exposure checks for ScopeScan.

The module derives a bounded set of bucket names from the in-scope domains and
probes the public endpoints of the five most common object stores (AWS S3,
Google Cloud Storage, Azure Blob Storage, DigitalOcean Spaces and Cloudflare
R2).

Safety rules enforced by this module:

* every request is a read-only ``GET`` or ``HEAD`` -- no write verbs are ever
  constructed;
* bucket ACLs, bucket policies, CORS rules and object metadata are never
  requested, so a probe can never change or assert anything about a bucket;
* request counts, response sizes, candidate names and extracted object names
  are all bounded by the active profile;
* every request honours a monotonic module deadline.

Bucket names are guessed from the in-scope domains only.  The resulting
classification is a *hint* that has to be verified manually by the operator.
"""

from __future__ import annotations

import http.client
import json
import re
import ssl
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlparse

import defusedxml.ElementTree as ET

from . import __version__
from .models import ModuleResult
from .modules import ScanContext
from .scope import ScopeError, normalize_domain

__all__ = [
    "BUCKET_SUFFIXES",
    "CLASSIFICATION_LABELS",
    "CLASSIFICATION_NOT_FOUND",
    "CLASSIFICATION_PRIVATE",
    "CLASSIFICATION_PUBLIC",
    "CLASSIFICATION_REDIRECT",
    "CLASSIFICATION_UNKNOWN",
    "CLASSIFICATION_UNREACHABLE",
    "CloudBudget",
    "BucketTarget",
    "bucket_name_candidates",
    "build_azure_listing_url",
    "build_azure_url",
    "build_gcs_url",
    "build_r2_url",
    "build_s3_url",
    "build_spaces_url",
    "classify_response",
    "cloud_budget",
    "extract_bucket_urls",
    "run_cloud_audit",
]

USER_AGENT = f"ScopeScan/{__version__} cloud-audit (authorized assessment)"

#: Environment suffixes that are commonly appended to a bucket name.
BUCKET_SUFFIXES: tuple[str, ...] = (
    "dev",
    "prod",
    "backup",
    "assets",
    "static",
    "internal",
    "db",
    "logs",
)

CLASSIFICATION_NOT_FOUND = "not_found"
CLASSIFICATION_PRIVATE = "exists_private"
CLASSIFICATION_PUBLIC = "public_listing"
CLASSIFICATION_REDIRECT = "exists_redirect"
CLASSIFICATION_UNREACHABLE = "unreachable"
CLASSIFICATION_UNKNOWN = "unknown"

CLASSIFICATION_LABELS: dict[str, str] = {
    CLASSIFICATION_NOT_FOUND: "Not Found",
    CLASSIFICATION_PRIVATE: "Exists/Private",
    CLASSIFICATION_PUBLIC: "Public Listing Enabled",
    CLASSIFICATION_REDIRECT: "Exists (Redirect)",
    CLASSIFICATION_UNREACHABLE: "Unreachable",
    CLASSIFICATION_UNKNOWN: "Unknown",
}

#: Maximum number of bytes read from any single response.
MAX_RESPONSE_BYTES = 256 * 1024

#: Maximum number of object names kept for a publicly listed bucket.
MAX_OBJECT_NAMES = 100

_SCRIPT_SRC_RE = re.compile(r"""<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_HEX32_RE = re.compile(r"(?<![0-9a-f])([0-9a-f]{32})(?![0-9a-f])", re.IGNORECASE)

_BUCKET_URL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "s3",
        re.compile(
            r"https?://[A-Za-z0-9][A-Za-z0-9._-]{1,61}\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com"
            r"(?:/[^\s\"'<>\\)]*)?"
        ),
    ),
    (
        "gcs",
        re.compile(r"https?://storage\.googleapis\.com/[A-Za-z0-9][A-Za-z0-9._-]{1,61}(?:/[^\s\"'<>\\)]*)?"),
    ),
    (
        "azure",
        re.compile(r"https?://[A-Za-z0-9-]{3,24}\.blob\.core\.windows\.net(?:/[^\s\"'<>\\)]*)?"),
    ),
    (
        "spaces",
        re.compile(
            r"https?://[A-Za-z0-9][A-Za-z0-9._-]{1,61}\.[a-z0-9]{2,12}\.digitaloceanspaces\.com"
            r"(?:/[^\s\"'<>\\)]*)?"
        ),
    ),
    (
        "r2",
        re.compile(r"https?://[A-Za-z0-9][A-Za-z0-9._-]{1,61}\.[A-Za-z0-9]{8,64}\.r2\.dev(?:/[^\s\"'<>\\)]*)?"),
    ),
    (
        "r2",
        re.compile(r"https?://[A-Za-z0-9]{8,64}\.r2\.cloudflarestorage\.com(?:/[^\s\"'<>\\)]*)?"),
    ),
)


@dataclass(frozen=True, slots=True)
class CloudBudget:
    """Bounded work limits for one cloud-audit run."""

    max_names: int
    max_requests: int
    max_targets_per_provider: int
    max_asset_bytes: int
    max_assets: int
    max_object_names: int
    max_azure_accounts: int
    max_azure_containers: int
    max_r2_accounts: int
    spaces_regions: tuple[str, ...]


_BUDGETS: dict[str, CloudBudget] = {
    "quick": CloudBudget(
        max_names=12,
        max_requests=40,
        max_targets_per_provider=12,
        max_asset_bytes=128 * 1024,
        max_assets=3,
        max_object_names=20,
        max_azure_accounts=2,
        max_azure_containers=4,
        max_r2_accounts=1,
        spaces_regions=("nyc3",),
    ),
    "standard": CloudBudget(
        max_names=40,
        max_requests=160,
        max_targets_per_provider=40,
        max_asset_bytes=256 * 1024,
        max_assets=6,
        max_object_names=50,
        max_azure_accounts=3,
        max_azure_containers=8,
        max_r2_accounts=2,
        spaces_regions=("nyc3", "ams3"),
    ),
    "deep": CloudBudget(
        max_names=120,
        max_requests=400,
        max_targets_per_provider=120,
        max_asset_bytes=512 * 1024,
        max_assets=12,
        max_object_names=100,
        max_azure_accounts=4,
        max_azure_containers=16,
        max_r2_accounts=3,
        spaces_regions=("nyc3", "ams3", "sgp1", "fra1", "sfo3"),
    ),
}


def cloud_budget(profile: str) -> CloudBudget:
    """Return the bounded budget for *profile*."""

    return _BUDGETS.get(profile, _BUDGETS["standard"])


@dataclass(frozen=True, slots=True)
class BucketTarget:
    """A single read-only bucket probe."""

    provider: str
    bucket: str
    url: str
    origin: str
    note: str | None = None


# --------------------------------------------------------------------------- #
# URL builders
# --------------------------------------------------------------------------- #


def build_s3_url(bucket: str, region: str | None = None) -> str:
    """Return the AWS S3 virtual-hosted endpoint for *bucket*."""

    host = f"{bucket}.s3.amazonaws.com" if not region else f"{bucket}.s3.{region}.amazonaws.com"
    return f"https://{host}/"


def build_gcs_url(bucket: str) -> str:
    """Return the Google Cloud Storage path-style endpoint for *bucket*."""

    return f"https://storage.googleapis.com/{bucket}/"


def build_azure_url(account: str, container: str) -> str:
    """Return the Azure Blob Storage container endpoint."""

    return f"https://{account}.blob.core.windows.net/{container}"


def build_azure_listing_url(account: str, container: str) -> str:
    """Return the Azure container listing endpoint (read-only listing)."""

    return f"https://{account}.blob.core.windows.net/{container}?restype=container&comp=list"


def build_spaces_url(bucket: str, region: str = "nyc3") -> str:
    """Return the DigitalOcean Spaces endpoint for *bucket* in *region*."""

    return f"https://{bucket}.{region}.digitaloceanspaces.com/"


def build_r2_url(bucket: str, account_id: str) -> str:
    """Return the Cloudflare R2 public endpoint for *bucket*."""

    return f"https://{bucket}.{account_id}.r2.dev/"


# --------------------------------------------------------------------------- #
# Name generation
# --------------------------------------------------------------------------- #


def _sanitize_container(value: str) -> str:
    cleaned = re.sub(r"[^a-z0-9-]+", "-", value.lower())
    cleaned = re.sub(r"-{2,}", "-", cleaned).strip("-")
    return cleaned[:63]


def _sanitize_account(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", value.lower())[:24]


def bucket_name_candidates(
    domain: str,
    suffixes: tuple[str, ...] = BUCKET_SUFFIXES,
    limit: int = 64,
) -> list[str]:
    """Return bounded bucket name guesses derived from *domain*.

    The guesses combine the domain labels (whole domain, registrable part and
    individual subdomains) with the well-known environment suffixes.
    """

    labels = [label for label in domain.lower().strip(".").split(".") if label]
    if not labels:
        return []

    raw_bases = [
        "-".join(labels),
        "-".join(labels[:-1]) if len(labels) > 1 else labels[0],
        labels[-2] if len(labels) > 1 else labels[0],
        labels[0],
    ]
    bases: list[str] = []
    for raw in raw_bases:
        base = _sanitize_container(raw)
        if base and base not in bases:
            bases.append(base)

    names: list[str] = []
    seen: set[str] = set()
    for base in bases:
        variants = [base]
        variants.extend(f"{base}-{suffix}" for suffix in suffixes)
        for variant in variants:
            cleaned = _sanitize_container(variant)
            if len(cleaned) < 3 or cleaned in seen:
                continue
            seen.add(cleaned)
            names.append(cleaned)
            if len(names) >= limit:
                return names
    return names


def _azure_account_candidates(domains: list[str], limit: int) -> list[str]:
    accounts: list[str] = []
    for domain in domains:
        labels = [label for label in domain.lower().strip(".").split(".") if label]
        raw = []
        if len(labels) >= 2:
            raw.append("".join(labels[-2:]))
            raw.append(labels[-2])
        elif labels:
            raw.append(labels[0])
        for candidate in raw:
            account = _sanitize_account(candidate)
            if len(account) < 3 or account in accounts:
                continue
            accounts.append(account)
            if len(accounts) >= limit:
                return accounts
    return accounts


def _r2_account_candidates(domains: list[str], content_accounts: list[str], limit: int) -> list[str]:
    accounts: list[str] = []
    for account in content_accounts:
        lowered = account.lower()
        if re.fullmatch(r"[0-9a-f]{32}", lowered) and lowered not in accounts:
            accounts.append(lowered)
    # Cloudflare account IDs are accepted only when observed in fetched content;
    # deriving zero-padded IDs would create invalid targets and waste the budget.
    return accounts[:limit]


# --------------------------------------------------------------------------- #
# HTTP transport (read-only)
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class _Reply:
    status: int
    headers: dict[str, str]
    body: bytes
    error: str | None = None


def _request(
    url: str,
    *,
    method: str = "GET",
    timeout: float = 10.0,
    max_body_bytes: int = MAX_RESPONSE_BYTES,
) -> _Reply:
    """Perform a single read-only request and return a bounded reply."""

    normalized_method = method.upper()
    if normalized_method not in {"GET", "HEAD"}:
        raise ValueError(f"Cloud audit only performs read-only GET/HEAD requests, refused {normalized_method}")

    parts = urlparse(url)
    if parts.scheme not in {"http", "https"}:
        return _Reply(status=0, headers={}, body=b"", error=f"unsupported scheme {parts.scheme!r}")
    host = parts.hostname or ""
    if not host:
        return _Reply(status=0, headers={}, body=b"", error="URL has no host")

    port = parts.port or (443 if parts.scheme == "https" else 80)
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"

    connection: http.client.HTTPConnection
    if parts.scheme == "https":
        # Default SSL context verifies certificates and hostnames.
        connection = http.client.HTTPSConnection(  # nosemgrep
            host,
            port,
            timeout=timeout,
            context=ssl.create_default_context(),
        )
    else:
        connection = http.client.HTTPConnection(host, port, timeout=timeout)

    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "*/*",
        "Connection": "close",
    }
    try:
        connection.request(normalized_method, path, headers=headers)
        response = connection.getresponse()
        body = response.read(max_body_bytes)
        response_headers = {key.lower(): value for key, value in response.getheaders()}
        return _Reply(status=response.status, headers=response_headers, body=body)
    except (OSError, http.client.HTTPException) as exc:
        return _Reply(status=0, headers={}, body=b"", error=f"{type(exc).__name__}: {exc}")
    finally:
        connection.close()


# --------------------------------------------------------------------------- #
# Classification
# --------------------------------------------------------------------------- #


def classify_response(status: int, headers: dict[str, str] | None = None) -> str:
    """Classify a bucket response into a stable classification key."""

    if status == 404:
        return CLASSIFICATION_NOT_FOUND
    if status in {401, 403}:
        return CLASSIFICATION_PRIVATE
    if status == 200:
        return CLASSIFICATION_PUBLIC
    if status in {301, 302, 307, 308}:
        return CLASSIFICATION_REDIRECT
    if status == 0:
        return CLASSIFICATION_UNREACHABLE
    return CLASSIFICATION_UNKNOWN


def _is_listing_document(body: bytes) -> bool:
    if not body:
        return False
    try:
        root = ET.fromstring(body)
    except (ET.ParseError, ValueError):
        try:
            document = json.loads(body)
            return isinstance(document, dict) and isinstance(document.get("items"), list)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return False
    tag = root.tag.rsplit("}", 1)[-1]
    return tag in {"ListBucketResult", "ListAllMyBucketsResult", "EnumerationResults", "ListBucketResponse"}


def _extract_object_names(body: bytes, limit: int) -> list[str]:
    if not body:
        return []
    try:
        root = ET.fromstring(body)
    except (ET.ParseError, ValueError):
        return []
    names: list[str] = []
    for element in root.iter():
        tag = element.tag.rsplit("}", 1)[-1]
        if tag not in {"Key", "Name"}:
            continue
        text = (element.text or "").strip()
        if not text:
            continue
        names.append(text[:256])
        if len(names) >= limit:
            break
    return names


def _bucket_name_from_url(provider: str, url: str) -> str:
    parts = urlparse(url)
    host = (parts.hostname or "").lower()
    path = parts.path.strip("/")
    if provider == "s3":
        return host.split(".s3", 1)[0]
    if provider == "gcs":
        return path.split("/", 1)[0]
    if provider == "azure":
        return path.split("/", 1)[0]
    if provider == "spaces":
        return host.split(".", 1)[0]
    if provider == "r2":
        if host.endswith(".r2.dev"):
            return host.split(".", 1)[0]
        return path.split("/", 1)[0]
    return ""


def extract_bucket_urls(text: str, limit: int = 50) -> list[dict[str, str]]:
    """Extract bucket URLs from an HTML/JS string.

    Only absolute URLs that match a known public endpoint pattern are returned.
    """

    found: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for provider, pattern in _BUCKET_URL_PATTERNS:
        for match in pattern.finditer(text):
            url = match.group(0).rstrip(".,;'")
            bucket = _bucket_name_from_url(provider, url)
            if not bucket:
                continue
            key = (provider, bucket)
            if key in seen:
                continue
            seen.add(key)
            found.append({"provider": provider, "bucket": bucket, "url": url})
            if len(found) >= limit:
                return found
    return found


# --------------------------------------------------------------------------- #
# Module entry point
# --------------------------------------------------------------------------- #


def _collect_domains(context: ScanContext, limit: int = 8) -> list[str]:
    domains: list[str] = []

    def add(value: str) -> None:
        candidate = value.strip().lower().rstrip(".")
        if not candidate or candidate in domains:
            return
        try:
            normalized = normalize_domain(candidate)
        except ScopeError:
            return
        domains.append(normalized)

    if context.target_kind == "domain":
        add(context.target)
    if context.discoveries is not None:
        for value in context.discoveries.values("domain"):
            add(value)
    if context.scope is not None:
        for value in sorted(context.scope.domains):
            add(value)
    return domains[:limit]


def _host_in_scope(context: ScanContext, host: str) -> bool:
    if context.scope is not None:
        try:
            return context.scope.allows(host)
        except ScopeError:
            return False
    if context.target_kind == "ip":
        return host == context.target
    return host == context.target or host.endswith(f".{context.target}")


def _record_discovery(
    result: ModuleResult,
    context: ScanContext,
    kind: str,
    value: str,
    source: str,
    **metadata: Any,
) -> None:
    if not value:
        return
    record = {"kind": kind, "value": value[:4096], "source": source, "metadata": metadata}
    result.discoveries.append(record)
    if context.discoveries is not None:
        context.discoveries.add(kind, value, source, **metadata)


def _collect_asset_text(
    context: ScanContext,
    deadline: float,
    budget: CloudBudget,
    request_counter: list[int],
) -> tuple[str, list[dict[str, Any]]]:
    """Fetch a bounded set of in-scope HTML/JS documents."""

    assets: list[dict[str, Any]] = []
    collected: list[str] = []

    hosts: list[str] = []
    if context.target_kind == "domain":
        hosts.append(context.target)
    if context.discoveries is not None:
        for value in context.discoveries.values("domain"):
            if value not in hosts:
                hosts.append(value)

    for host in hosts[:2]:
        for scheme in ("https", "http"):
            if time.monotonic() >= deadline:
                return "".join(collected), assets
            if request_counter[0] >= budget.max_requests:
                return "".join(collected), assets
            url = f"{scheme}://{host}/"
            request_counter[0] += 1
            reply = _request(url, timeout=min(10.0, max(1.0, deadline - time.monotonic())))
            if reply.error or reply.status >= 400 or not reply.body:
                continue
            text = reply.body[: budget.max_asset_bytes].decode("utf-8", errors="replace")
            collected.append(text)
            assets.append({"url": url, "status": reply.status, "bytes": len(reply.body)})
            break

        script_urls: list[str] = []
        for text in collected[-1:]:
            for match in _SCRIPT_SRC_RE.finditer(text):
                script_urls.append(match.group(1))
        for script in script_urls[: budget.max_assets]:
            if time.monotonic() >= deadline or request_counter[0] >= budget.max_requests:
                break
            if script.startswith("//"):
                script_url = f"https:{script}"
            elif script.startswith("http://") or script.startswith("https://"):
                script_url = script
            else:
                script_url = f"https://{host}/{script.lstrip('/')}"
            script_host = (urlparse(script_url).hostname or "").lower()
            if not script_host or not _host_in_scope(context, script_host):
                continue
            request_counter[0] += 1
            reply = _request(
                script_url,
                timeout=min(10.0, max(1.0, deadline - time.monotonic())),
                max_body_bytes=budget.max_asset_bytes,
            )
            if reply.error or reply.status >= 400 or not reply.body:
                continue
            collected.append(reply.body.decode("utf-8", errors="replace"))
            assets.append({"url": script_url, "status": reply.status, "bytes": len(reply.body)})
    return "".join(collected), assets


def _build_targets(
    names: list[str],
    domains: list[str],
    budget: CloudBudget,
    r2_accounts: list[str],
    azure_accounts: list[str],
) -> list[BucketTarget]:
    per_provider: list[list[BucketTarget]] = []

    s3_targets = [
        BucketTarget("s3", name, build_s3_url(quote(name, safe="-")), "permutation")
        for name in names[: budget.max_targets_per_provider]
    ]
    per_provider.append(s3_targets)

    gcs_targets = [
        BucketTarget("gcs", name, build_gcs_url(quote(name, safe="-")), "permutation")
        for name in names[: budget.max_targets_per_provider]
    ]
    per_provider.append(gcs_targets)

    spaces_targets = [
        BucketTarget(
            "spaces",
            name,
            build_spaces_url(quote(name, safe="-"), region),
            "permutation",
            note=f"region={region}",
        )
        for name in names[: budget.max_targets_per_provider]
        for region in budget.spaces_regions
    ]
    per_provider.append(spaces_targets)

    azure_targets = [
        BucketTarget(
            "azure",
            container,
            build_azure_listing_url(account, quote(container, safe="-")),
            "permutation",
            note=f"account={account}",
        )
        for account in azure_accounts[: budget.max_azure_accounts]
        for container in names[: budget.max_azure_containers]
    ]
    per_provider.append(azure_targets)

    r2_targets = [
        BucketTarget(
            "r2",
            name,
            build_r2_url(quote(name, safe="-"), account),
            "permutation",
            note=f"account={account}",
        )
        for account in r2_accounts[: budget.max_r2_accounts]
        for name in names[: budget.max_targets_per_provider]
    ]
    per_provider.append(r2_targets)

    targets: list[BucketTarget] = []
    depth = max((len(items) for items in per_provider), default=0)
    for index in range(depth):
        for items in per_provider:
            if index < len(items):
                targets.append(items[index])
    return targets


def run_cloud_audit(context: ScanContext) -> ModuleResult:
    """Run the bounded, read-only cloud object-storage audit."""

    result = ModuleResult(name="cloud-audit")
    started = time.monotonic()
    deadline = started + max(1, context.timeout)
    budget = cloud_budget(context.profile)

    domains = _collect_domains(context)
    if not domains:
        result.duration_seconds = round(time.monotonic() - started, 3)
        result.finish("skipped", summary="No in-scope domain available for bucket name derivation")
        return result

    names: list[str] = []
    seen_names: set[str] = set()
    for domain in domains:
        for candidate in bucket_name_candidates(domain, limit=budget.max_names):
            if candidate in seen_names:
                continue
            seen_names.add(candidate)
            names.append(candidate)
            if len(names) >= budget.max_names:
                break
        if len(names) >= budget.max_names:
            break

    request_counter = [0]
    asset_text, assets = _collect_asset_text(context, deadline, budget, request_counter)
    extracted = extract_bucket_urls(asset_text, limit=budget.max_assets * 4)

    content_accounts = [match.group(1) for match in _HEX32_RE.finditer(asset_text)]
    azure_accounts = _azure_account_candidates(domains, budget.max_azure_accounts)
    r2_accounts = _r2_account_candidates(domains, content_accounts, budget.max_r2_accounts)

    targets = _build_targets(names, domains, budget, r2_accounts, azure_accounts)

    records: list[dict[str, Any]] = []
    counts: dict[str, int] = {key: 0 for key in CLASSIFICATION_LABELS}
    timed_out = False

    for target in targets:
        if request_counter[0] >= budget.max_requests:
            break
        if time.monotonic() >= deadline:
            timed_out = True
            break
        request_counter[0] += 1
        reply = _request(
            target.url,
            method="GET",
            timeout=min(10.0, max(1.0, deadline - time.monotonic())),
        )
        classification = classify_response(reply.status, reply.headers)
        if classification == CLASSIFICATION_PUBLIC and not _is_listing_document(reply.body):
            classification = CLASSIFICATION_UNKNOWN
        counts[classification] = counts.get(classification, 0) + 1
        object_names: list[str] = []
        if classification == CLASSIFICATION_PUBLIC:
            object_names = _extract_object_names(reply.body, budget.max_object_names)
        record = {
            "provider": target.provider,
            "bucket": target.bucket,
            "url": target.url,
            "origin": target.origin,
            "note": target.note,
            "status": reply.status,
            "provider_error": reply.headers.get("x-amz-error-code") or reply.headers.get("x-ms-error-code"),
            "classification": classification,
            "label": CLASSIFICATION_LABELS.get(classification, CLASSIFICATION_UNKNOWN),
            "object_names": object_names,
            "object_count": len(object_names),
            "error": reply.error,
        }
        records.append(record)

        if classification in {CLASSIFICATION_PUBLIC, CLASSIFICATION_PRIVATE}:
            _record_discovery(
                result,
                context,
                "bucket",
                target.url,
                "cloud-audit",
                provider=target.provider,
                bucket=target.bucket,
                classification=classification,
                status=reply.status,
            )
        if object_names:
            for name in object_names[: budget.max_object_names]:
                _record_discovery(
                    result,
                    context,
                    "wordlist-entry",
                    name,
                    "cloud-audit",
                    provider=target.provider,
                    bucket=target.bucket,
                )

    for asset in assets:
        if isinstance(asset.get("url"), str):
            _record_discovery(result, context, "url", asset["url"], "cloud-audit")

    extracted_records: list[dict[str, Any]] = []
    for item in extracted:
        extracted_records.append(
            {
                "provider": item["provider"],
                "bucket": item["bucket"],
                "url": item["url"],
                "scope_derived": _is_scope_derived(item["bucket"], domains),
                "probed": False,
            }
        )
        if _is_scope_derived(item["bucket"], domains):
            _record_discovery(
                result,
                context,
                "bucket",
                item["url"],
                "cloud-audit",
                provider=item["provider"],
                bucket=item["bucket"],
                classification="referenced",
            )

    for domain in domains:
        if _host_in_scope(context, domain):
            _record_discovery(result, context, "domain", domain, "cloud-audit")

    result.data = {
        "profile": context.profile,
        "policy": "read-only GET/HEAD only; no bucket ACL, policy, CORS or write requests",
        "domains": domains,
        "bucket_name_candidates": names,
        "targets": records,
        "extracted_buckets": extracted_records,
        "assets": assets,
        "requests_made": request_counter[0],
        "request_budget": budget.max_requests,
        "counts": counts,
        "timed_out": timed_out,
    }
    result.duration_seconds = round(time.monotonic() - started, 3)

    public = counts.get(CLASSIFICATION_PUBLIC, 0)
    private = counts.get(CLASSIFICATION_PRIVATE, 0)
    summary = (
        f"Probed {len(records)} bucket endpoint(s); {public} public listing(s), "
        f"{private} existing/private, {counts.get(CLASSIFICATION_NOT_FOUND, 0)} not found"
    )
    if timed_out:
        result.finish("timeout", summary=f"{summary}; module deadline reached")
    elif request_counter[0] == 0 or (
        records and all(record["classification"] == CLASSIFICATION_UNREACHABLE for record in records)
    ):
        result.finish("error", summary=summary, error="No cloud storage endpoint responded")
    else:
        result.finish("success", summary=summary)
    return result


def _is_scope_derived(bucket: str, domains: list[str]) -> bool:
    """Return whether *bucket* looks like a name derived from an in-scope domain."""

    lowered = bucket.lower()
    generic = {"com", "net", "org", "io", "www", "gov", "edu"}
    for domain in domains:
        for label in domain.lower().split("."):
            if len(label) >= 3 and label not in generic and label in lowered:
                return True
    return False
