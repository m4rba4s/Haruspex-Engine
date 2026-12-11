from __future__ import annotations

import ipaddress
import threading
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import urlsplit

from .scope import Scope, ScopeError, normalize_domain


@dataclass(frozen=True, slots=True)
class Discovery:
    kind: str
    value: str
    source: str
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class DiscoveryStore:
    """Thread-safe, scope-enforcing deduplicated module knowledge exchange."""

    def __init__(self, scope: Scope) -> None:
        self.scope = scope
        self._items: dict[tuple[str, str], Discovery] = {}
        self._lock = threading.RLock()

    def add(self, kind: str, value: str, source: str, **metadata: Any) -> bool:
        normalized = self._normalize(kind, value)
        if normalized is None:
            return False
        if kind in {"ip", "origin-candidate"}:
            # Record the allowlist decision for downstream evidence consumers.
            metadata["in_scope"] = True
        discovery = Discovery(kind=kind, value=normalized, source=source, metadata=metadata)
        with self._lock:
            key = (kind, normalized)
            if key in self._items:
                return False
            self._items[key] = discovery
            return True

    def _normalize(self, kind: str, value: str) -> str | None:
        value = value.strip()
        if not value:
            return None
        try:
            if kind == "domain":
                domain = normalize_domain(value)
                return domain if self.scope.allows(domain) else None
            if kind in {"ip", "origin-candidate"}:
                address = ipaddress.ip_address(value).compressed
                return address if self.scope.allows(address) else None
            if kind == "url":
                parsed = urlsplit(value)
                if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                    return None
                host = parsed.hostname
                if not self.scope.allows(host):
                    return None
                port = parsed.port or (443 if parsed.scheme == "https" else 80)
                if not 1 <= port <= 65535:
                    return None
                return value
            if kind in {"bucket", "api-route", "wordlist-entry", "waf-signal"}:
                return value[:4096] or None
        except (ScopeError, ValueError):
            return None
        return None

    def values(self, kind: str) -> list[str]:
        with self._lock:
            return sorted(item.value for item in self._items.values() if item.kind == kind)

    def snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            return [item.to_dict() for item in sorted(self._items.values(), key=lambda item: (item.kind, item.value))]

    def restore(self, records: list[dict[str, Any]]) -> None:
        for record in records:
            if not isinstance(record, dict):
                continue
            kind = record.get("kind")
            value = record.get("value")
            source = record.get("source", "checkpoint")
            metadata = record.get("metadata", {})
            if isinstance(kind, str) and isinstance(value, str) and isinstance(metadata, dict):
                self.add(kind, value, source, **metadata)

    def __len__(self) -> int:
        with self._lock:
            return len(self._items)
