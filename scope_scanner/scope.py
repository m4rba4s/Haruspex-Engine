from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path

_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class ScopeError(ValueError):
    pass


@dataclass(slots=True)
class Scope:
    domains: set[str] = field(default_factory=set)
    suffixes: set[str] = field(default_factory=set)
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = field(default_factory=list)

    @classmethod
    def load(cls, path: Path) -> Scope:
        if not path.is_file():
            raise ScopeError(f"Scope file not found: {path}")
        scope = cls()
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeError) as exc:
            raise ScopeError(f"Cannot read scope file {path}: {exc}") from exc
        for line_number, raw_line in enumerate(lines, 1):
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            try:
                scope._add(line)
            except ValueError as exc:
                raise ScopeError(f"Invalid scope entry on line {line_number}: {line!r}") from exc
        if not scope.domains and not scope.suffixes and not scope.networks:
            raise ScopeError("Scope file contains no usable entries")
        return scope

    def _add(self, entry: str) -> None:
        if any(character in entry for character in "/:") and not entry.startswith((".", "*.")):
            self.networks.append(ipaddress.ip_network(entry, strict=False))
            return
        if entry.startswith("*."):
            entry = entry[1:]
        if entry.startswith("."):
            suffix = normalize_domain(entry[1:])
            self.suffixes.add(suffix)
            return
        try:
            address = ipaddress.ip_address(entry)
        except ValueError:
            self.domains.add(normalize_domain(entry))
        else:
            self.networks.append(ipaddress.ip_network(f"{address}/{address.max_prefixlen}"))

    def allows(self, target: str) -> bool:
        kind, normalized = normalize_target(target)
        if kind == "ip":
            address = ipaddress.ip_address(normalized)
            return any(address.version == network.version and address in network for network in self.networks)
        if normalized in self.domains:
            return True
        return any(normalized != suffix and normalized.endswith(f".{suffix}") for suffix in self.suffixes)

    def require(self, target: str) -> tuple[str, str]:
        normalized_target = normalize_target(target)
        if not self.allows(normalized_target[1]):
            raise ScopeError(
                f"Target {normalized_target[1]!r} is outside the declared scope; "
                "add an exact domain, .suffix, IP, or CIDR to the scope file"
            )
        return normalized_target


def normalize_domain(value: str) -> str:
    value = value.strip().rstrip(".").lower()
    if not value or len(value) > 253:
        raise ScopeError("Domain is empty or too long")
    if any(character in value for character in "/:@[]\\") or any(character.isspace() for character in value):
        raise ScopeError(f"Expected a domain or IP, got {value!r}")
    try:
        ascii_value = value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ScopeError(f"Invalid internationalized domain: {value!r}") from exc
    labels = ascii_value.split(".")
    if any(not _LABEL.fullmatch(label) for label in labels):
        raise ScopeError(f"Invalid domain name: {value!r}")
    return ascii_value


def normalize_target(value: str) -> tuple[str, str]:
    value = value.strip()
    if not value:
        raise ScopeError("Target cannot be empty")
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return "domain", normalize_domain(value)
    return "ip", address.compressed
