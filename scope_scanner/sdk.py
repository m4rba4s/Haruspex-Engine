"""Typed plugin SDK for ScopeScan modules.

The SDK describes modules declaratively.  A :class:`ModuleManifest` states
what a module is, which SDK API version it targets, the probes it performs,
the capabilities it needs and the resource budget it is allowed to consume.
:class:`PluginRegistry` validates those declarations and reports
:class:`ModuleHealth` without importing, executing or otherwise trusting the
registered implementation.

The registry is a trust boundary: only manifest data is inspected, arbitrary
module code is never invoked while a module is validated or health checked.
"""

from __future__ import annotations

import math
import re
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from types import MappingProxyType
from typing import Any, TypeVar, cast

__all__ = [
    "SDK_API_VERSION",
    "Evidence",
    "HealthCheck",
    "HealthStatus",
    "ModuleCapabilities",
    "ModuleHealth",
    "ModuleManifest",
    "PluginRegistry",
    "PluginValidationError",
    "Probe",
    "ResourceLimits",
    "default_registry",
    "is_api_compatible",
    "register_plugin",
]

PluginT = TypeVar("PluginT")

SDK_API_VERSION = "1.0.0"

_IDENTIFIER_PATTERN = re.compile(r"^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$")
_SEMVER_PATTERN = re.compile(
    r"^(?P<major>0|[1-9]\d*)\.(?P<minor>0|[1-9]\d*)\.(?P<patch>0|[1-9]\d*)"
    r"(?:-(?P<prerelease>[0-9A-Za-z.-]+))?(?:\+(?P<build>[0-9A-Za-z.-]+))?$"
)

SUPPORTED_PROFILES = ("quick", "standard", "deep")
EVIDENCE_SEVERITIES = ("info", "low", "medium", "high", "critical")

MAX_CONCURRENCY_LIMIT = 64
MAX_DURATION_LIMIT_SECONDS = 24 * 60 * 60
MAX_MEMORY_LIMIT_BYTES = 4 * 1024**3
MAX_OUTPUT_LIMIT_BYTES = 2 * 1024**3
MAX_PROBE_TIMEOUT_SECONDS = 60 * 60
MAX_METADATA_DEPTH = 8


class PluginValidationError(ValueError):
    """Raised when a plugin declaration violates the SDK contract."""


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _parse_semver(value: str, *, field_name: str = "version") -> tuple[int, int, int]:
    """Parse a semantic version string into its numeric components."""

    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a string")
    match = _SEMVER_PATTERN.match(value.strip())
    if match is None:
        raise PluginValidationError(
            f"{field_name} must be a semantic version (MAJOR.MINOR.PATCH), got {value!r}"
        )
    return int(match.group("major")), int(match.group("minor")), int(match.group("patch"))


def is_api_compatible(plugin_version: str, supported_version: str) -> bool:
    """Return whether a plugin API version can run on ``supported_version``.

    A plugin is compatible when it targets the same major version and a minor
    version that is not newer than the supported one.  Patch releases are
    backwards compatible and therefore ignored.
    """

    plugin_major, plugin_minor, _ = _parse_semver(plugin_version, field_name="api_version")
    supported_major, supported_minor, _ = _parse_semver(supported_version, field_name="supported api version")
    if plugin_major != supported_major:
        return False
    return plugin_minor <= supported_minor


def _validate_identifier(value: str, field_name: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a string")
    normalized = value.strip()
    if not normalized:
        raise PluginValidationError(f"{field_name} must not be empty")
    if not _IDENTIFIER_PATTERN.match(normalized):
        raise PluginValidationError(
            f"{field_name} must be a lowercase identifier such as 'web-audit', got {value!r}"
        )
    return normalized


def _validate_json_value(value: object, path: str = "metadata", depth: int = 0) -> None:
    if depth > MAX_METADATA_DEPTH:
        raise PluginValidationError(f"{path} is nested too deeply")
    if value is None or isinstance(value, (str, bool, int)):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise PluginValidationError(f"{path} contains a non-finite number")
        return
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise PluginValidationError(f"{path} keys must be strings")
            _validate_json_value(item, f"{path}.{key}", depth + 1)
        return
    if isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            _validate_json_value(item, f"{path}[{index}]", depth + 1)
        return
    raise PluginValidationError(f"{path} contains a value of unsupported type {type(value).__name__}")


@dataclass(frozen=True, slots=True)
class ModuleCapabilities:
    """Capabilities a module declares that it needs.

    The registry uses the declaration to enforce policy: a module that needs
    active probing or subprocess execution is refused by a registry that does
    not permit it.
    """

    network: bool = False
    active: bool = False
    filesystem: bool = False
    subprocess: bool = False
    evidence_types: tuple[str, ...] = ()
    profiles: tuple[str, ...] = SUPPORTED_PROFILES

    def __post_init__(self) -> None:
        for name in ("network", "active", "filesystem", "subprocess"):
            value = getattr(self, name)
            if not isinstance(value, bool):
                raise PluginValidationError(f"capability '{name}' must be a boolean")

        evidence_types = tuple(self.evidence_types)
        for kind in evidence_types:
            _validate_identifier(kind, "evidence type")
        if len(set(evidence_types)) != len(evidence_types):
            raise PluginValidationError("evidence types must be unique")
        object.__setattr__(self, "evidence_types", evidence_types)

        profiles = tuple(self.profiles)
        if not profiles:
            raise PluginValidationError("at least one profile must be supported")
        for profile in profiles:
            if profile not in SUPPORTED_PROFILES:
                raise PluginValidationError(
                    f"unsupported profile {profile!r}, expected one of {', '.join(SUPPORTED_PROFILES)}"
                )
        if len(set(profiles)) != len(profiles):
            raise PluginValidationError("profiles must be unique")
        object.__setattr__(self, "profiles", profiles)


@dataclass(frozen=True, slots=True)
class Probe:
    """Declarative description of a single check performed by a module."""

    id: str
    summary: str
    technique: str = ""
    severity: str = "info"
    requires_active: bool = False
    timeout_seconds: float = 60.0

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _validate_identifier(self.id, "probe id"))
        if not isinstance(self.summary, str) or not self.summary.strip():
            raise PluginValidationError("probe summary must not be empty")
        if not isinstance(self.technique, str):
            raise PluginValidationError("probe technique must be a string")
        if self.severity not in EVIDENCE_SEVERITIES:
            raise PluginValidationError(
                f"probe severity must be one of {', '.join(EVIDENCE_SEVERITIES)}, got {self.severity!r}"
            )
        if not isinstance(self.requires_active, bool):
            raise PluginValidationError("probe requires_active must be a boolean")
        if isinstance(self.timeout_seconds, bool) or not isinstance(self.timeout_seconds, (int, float)):
            raise PluginValidationError("probe timeout_seconds must be a number")
        timeout = float(self.timeout_seconds)
        if not math.isfinite(timeout) or timeout <= 0:
            raise PluginValidationError("probe timeout_seconds must be a finite positive number")
        if timeout > MAX_PROBE_TIMEOUT_SECONDS:
            raise PluginValidationError(
                f"probe timeout_seconds must not exceed {MAX_PROBE_TIMEOUT_SECONDS} seconds"
            )
        object.__setattr__(self, "timeout_seconds", timeout)


@dataclass(frozen=True, slots=True)
class Evidence:
    """A single observation produced by a module.

    Evidence is intentionally inert data: it carries a normalised kind, the
    observed value, a confidence score and JSON serialisable metadata.
    """

    kind: str
    value: str
    confidence: float = 1.0
    metadata: Mapping[str, object] = field(default_factory=dict)
    observed_at: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "kind", _validate_identifier(self.kind, "evidence kind"))
        if not isinstance(self.value, str) or not self.value.strip():
            raise PluginValidationError("evidence value must not be empty")
        if isinstance(self.confidence, bool) or not isinstance(self.confidence, (int, float)):
            raise PluginValidationError("evidence confidence must be a number")
        confidence = float(self.confidence)
        if not math.isfinite(confidence) or not 0.0 <= confidence <= 1.0:
            raise PluginValidationError("evidence confidence must be between 0.0 and 1.0")
        object.__setattr__(self, "confidence", confidence)

        if not isinstance(self.metadata, Mapping):
            raise PluginValidationError("evidence metadata must be a mapping")
        metadata = dict(self.metadata)
        _validate_json_value(metadata)
        object.__setattr__(self, "metadata", MappingProxyType(metadata))

        observed_at = self.observed_at.strip() if isinstance(self.observed_at, str) else ""
        if not observed_at:
            observed_at = _utc_now()
        else:
            try:
                parsed = datetime.fromisoformat(observed_at)
            except ValueError as exc:
                raise PluginValidationError(
                    f"evidence observed_at must be an ISO-8601 timestamp, got {self.observed_at!r}"
                ) from exc
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=UTC)
            observed_at = parsed.astimezone(UTC).isoformat()
        object.__setattr__(self, "observed_at", observed_at)

    def to_dict(self) -> dict[str, object]:
        """Return a JSON serialisable representation of the evidence."""

        return {
            "kind": self.kind,
            "value": self.value,
            "confidence": self.confidence,
            "metadata": dict(self.metadata),
            "observed_at": self.observed_at,
        }


@dataclass(frozen=True, slots=True)
class ResourceLimits:
    """Resource budget a module is allowed to consume."""

    max_concurrency: int = 4
    max_duration_seconds: float = 300.0
    max_memory_bytes: int = 512 * 1024 * 1024
    max_output_bytes: int = 64 * 1024 * 1024

    def __post_init__(self) -> None:
        _validate_resource_limits(self)

    def exceeds(self, other: ResourceLimits) -> tuple[str, ...]:
        """Return the names of limits that are larger than ``other``."""

        exceeded: list[str] = []
        if self.max_concurrency > other.max_concurrency:
            exceeded.append("max_concurrency")
        if self.max_duration_seconds > other.max_duration_seconds:
            exceeded.append("max_duration_seconds")
        if self.max_memory_bytes > other.max_memory_bytes:
            exceeded.append("max_memory_bytes")
        if self.max_output_bytes > other.max_output_bytes:
            exceeded.append("max_output_bytes")
        return tuple(exceeded)


def _validate_resource_limits(limits: ResourceLimits) -> None:
    if not isinstance(limits, ResourceLimits):
        raise PluginValidationError("resource_limits must be a ResourceLimits instance")
    if isinstance(limits.max_concurrency, bool) or not isinstance(limits.max_concurrency, int):
        raise PluginValidationError("max_concurrency must be an integer")
    if limits.max_concurrency < 1:
        raise PluginValidationError("max_concurrency must be at least 1")
    if limits.max_concurrency > MAX_CONCURRENCY_LIMIT:
        raise PluginValidationError(f"max_concurrency must not exceed {MAX_CONCURRENCY_LIMIT}")
    if isinstance(limits.max_duration_seconds, bool) or not isinstance(limits.max_duration_seconds, (int, float)):
        raise PluginValidationError("max_duration_seconds must be a number")
    duration = float(limits.max_duration_seconds)
    if not math.isfinite(duration) or duration <= 0:
        raise PluginValidationError("max_duration_seconds must be a finite positive number")
    if duration > MAX_DURATION_LIMIT_SECONDS:
        raise PluginValidationError(f"max_duration_seconds must not exceed {MAX_DURATION_LIMIT_SECONDS}")
    if isinstance(limits.max_memory_bytes, bool) or not isinstance(limits.max_memory_bytes, int):
        raise PluginValidationError("max_memory_bytes must be an integer")
    if limits.max_memory_bytes < 1:
        raise PluginValidationError("max_memory_bytes must be at least 1")
    if limits.max_memory_bytes > MAX_MEMORY_LIMIT_BYTES:
        raise PluginValidationError(f"max_memory_bytes must not exceed {MAX_MEMORY_LIMIT_BYTES}")
    if isinstance(limits.max_output_bytes, bool) or not isinstance(limits.max_output_bytes, int):
        raise PluginValidationError("max_output_bytes must be an integer")
    if limits.max_output_bytes < 1:
        raise PluginValidationError("max_output_bytes must be at least 1")
    if limits.max_output_bytes > MAX_OUTPUT_LIMIT_BYTES:
        raise PluginValidationError(f"max_output_bytes must not exceed {MAX_OUTPUT_LIMIT_BYTES}")


@dataclass(frozen=True, slots=True)
class ModuleManifest:
    """Declarative description of a plugin module."""

    module_id: str
    name: str
    version: str
    api_version: str
    capabilities: ModuleCapabilities
    probes: tuple[Probe, ...] = ()
    dependencies: tuple[str, ...] = ()
    resource_limits: ResourceLimits = field(default_factory=ResourceLimits)
    description: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "module_id", _validate_identifier(self.module_id, "module id"))
        if not isinstance(self.name, str) or not self.name.strip():
            raise PluginValidationError("module name must not be empty")
        if not isinstance(self.description, str):
            raise PluginValidationError("module description must be a string")
        _parse_semver(self.version, field_name="module version")
        _parse_semver(self.api_version, field_name="api_version")
        if not isinstance(self.capabilities, ModuleCapabilities):
            raise PluginValidationError("capabilities must be a ModuleCapabilities instance")

        probes = tuple(self.probes)
        probe_ids: list[str] = []
        for probe in probes:
            if not isinstance(probe, Probe):
                raise PluginValidationError("probes must contain Probe instances")
            probe_ids.append(probe.id)
        if len(set(probe_ids)) != len(probe_ids):
            raise PluginValidationError("probe ids must be unique within a module")
        object.__setattr__(self, "probes", probes)

        dependencies = tuple(self.dependencies)
        for dependency in dependencies:
            _validate_identifier(dependency, "dependency")
        if len(set(dependencies)) != len(dependencies):
            raise PluginValidationError("dependencies must be unique")
        if self.module_id in dependencies:
            raise PluginValidationError("a module must not depend on itself")
        object.__setattr__(self, "dependencies", dependencies)

        _validate_resource_limits(self.resource_limits)


class HealthStatus(StrEnum):
    """Overall health of a registered module."""

    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNHEALTHY = "unhealthy"


@dataclass(frozen=True, slots=True)
class HealthCheck:
    """Result of a single health check."""

    name: str
    passed: bool
    detail: str = ""


@dataclass(frozen=True, slots=True)
class ModuleHealth:
    """Health report for a registered module."""

    module_id: str
    status: HealthStatus
    summary: str
    checks: tuple[HealthCheck, ...] = ()
    checked_at: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.status, HealthStatus):
            object.__setattr__(self, "status", HealthStatus(self.status))
        if not self.checked_at:
            object.__setattr__(self, "checked_at", _utc_now())

    @property
    def is_healthy(self) -> bool:
        """Whether the module passed every check."""

        return self.status is HealthStatus.HEALTHY

    @property
    def failed_checks(self) -> tuple[str, ...]:
        """Names of the checks that did not pass."""

        return tuple(check.name for check in self.checks if not check.passed)


class PluginRegistry:
    """Registry that validates and tracks plugin modules.

    Registration fails when a module id is already known, when the module
    targets an incompatible SDK API version, when a declared dependency is
    missing or when the declared resource limits are invalid.  Health checks
    inspect the manifest only; the registered implementation is never called.
    """

    def __init__(
        self,
        *,
        api_version: str = SDK_API_VERSION,
        allow_active: bool = False,
        allow_subprocess: bool = False,
        max_plugins: int = 256,
        max_module_concurrency: int = 8,
        max_module_duration_seconds: float = 3600.0,
    ) -> None:
        _parse_semver(api_version, field_name="api_version")
        if isinstance(max_plugins, bool) or not isinstance(max_plugins, int):
            raise TypeError("max_plugins must be an integer")
        if max_plugins < 1:
            raise ValueError("max_plugins must be at least 1")
        if isinstance(max_module_concurrency, bool) or not isinstance(max_module_concurrency, int):
            raise TypeError("max_module_concurrency must be an integer")
        if max_module_concurrency < 1:
            raise ValueError("max_module_concurrency must be at least 1")
        if isinstance(max_module_duration_seconds, bool) or not isinstance(max_module_duration_seconds, (int, float)):
            raise TypeError("max_module_duration_seconds must be a number")
        duration = float(max_module_duration_seconds)
        if not math.isfinite(duration) or duration <= 0:
            raise ValueError("max_module_duration_seconds must be a finite positive number")

        self._api_version = api_version
        self._allow_active = bool(allow_active)
        self._allow_subprocess = bool(allow_subprocess)
        self._max_plugins = max_plugins
        self._max_module_concurrency = max_module_concurrency
        self._max_module_duration_seconds = duration
        self._manifests: dict[str, ModuleManifest] = {}
        self._implementations: dict[str, object] = {}
        self._order: list[str] = []

    @property
    def api_version(self) -> str:
        """SDK API version supported by this registry."""

        return self._api_version

    @property
    def allow_active(self) -> bool:
        """Whether modules may declare active probing."""

        return self._allow_active

    @property
    def allow_subprocess(self) -> bool:
        """Whether modules may declare subprocess execution."""

        return self._allow_subprocess

    def __len__(self) -> int:
        return len(self._manifests)

    def __contains__(self, module_id: object) -> bool:
        return module_id in self._manifests

    def __iter__(self) -> Iterator[str]:
        return iter(self._order)

    def register(self, manifest: ModuleManifest, implementation: object | None = None) -> ModuleManifest:
        """Validate and store ``manifest``.

        Args:
            manifest: The declaration of the module.
            implementation: Optional callable or class implementing the
                module.  It is stored but never executed by the registry.

        Returns:
            The registered manifest.

        Raises:
            PluginValidationError: The declaration violates the SDK contract.
        """

        if not isinstance(manifest, ModuleManifest):
            raise TypeError("manifest must be a ModuleManifest instance")
        module_id = manifest.module_id
        if module_id in self._manifests:
            raise PluginValidationError(f"duplicate plugin id: {module_id}")
        if len(self._manifests) >= self._max_plugins:
            raise PluginValidationError(f"plugin registry is full ({self._max_plugins} modules)")
        if not is_api_compatible(manifest.api_version, self._api_version):
            raise PluginValidationError(
                f"plugin {module_id} targets API {manifest.api_version}, "
                f"registry supports {self._api_version}"
            )
        missing = [dependency for dependency in manifest.dependencies if dependency not in self._manifests]
        if missing:
            raise PluginValidationError(
                f"plugin {module_id} has missing dependencies: {', '.join(sorted(missing))}"
            )
        _validate_resource_limits(manifest.resource_limits)

        self._manifests[module_id] = manifest
        self._order.append(module_id)
        if implementation is not None:
            self._implementations[module_id] = implementation
        return manifest

    def register_plugin(self, manifest: ModuleManifest, implementation: object | None = None) -> ModuleManifest:
        """Alias of :meth:`register`."""

        return self.register(manifest, implementation=implementation)

    def get(self, module_id: str) -> ModuleManifest:
        """Return the manifest registered for ``module_id``."""

        try:
            return self._manifests[module_id]
        except KeyError:
            raise KeyError(f"unknown plugin id: {module_id}") from None

    def implementation(self, module_id: str) -> object | None:
        """Return the registered implementation without executing it."""

        return self._implementations.get(module_id)

    def ids(self) -> tuple[str, ...]:
        """Registered module ids in registration order."""

        return tuple(self._order)

    def manifests(self) -> tuple[ModuleManifest, ...]:
        """Registered manifests in registration order."""

        return tuple(self._manifests[module_id] for module_id in self._order)

    def validate_dependencies(self) -> None:
        """Verify that every declared dependency is registered.

        Raises:
            PluginValidationError: A dependency is missing or the dependency
                graph contains a cycle.
        """

        missing: list[str] = []
        for module_id in self._order:
            manifest = self._manifests[module_id]
            for dependency in manifest.dependencies:
                if dependency not in self._manifests:
                    missing.append(f"{module_id} -> {dependency}")
        if missing:
            raise PluginValidationError(f"missing dependencies: {', '.join(sorted(missing))}")
        # A cycle would make the execution order undefined.
        self.resolution_order()

    def resolution_order(self) -> tuple[str, ...]:
        """Return module ids ordered so that dependencies come first.

        Raises:
            PluginValidationError: The dependency graph contains a cycle.
        """

        ordered: list[str] = []
        remaining = list(self._order)
        resolved: set[str] = set()
        while remaining:
            progressed = False
            for module_id in list(remaining):
                manifest = self._manifests[module_id]
                if all(dependency in resolved for dependency in manifest.dependencies):
                    ordered.append(module_id)
                    resolved.add(module_id)
                    remaining.remove(module_id)
                    progressed = True
            if not progressed:
                raise PluginValidationError(
                    f"dependency cycle detected between: {', '.join(sorted(remaining))}"
                )
        return tuple(ordered)

    def health(self, module_id: str) -> ModuleHealth:
        """Return the health report for ``module_id``.

        The report is derived from the manifest alone; no module code is
        executed.
        """

        return self._health(module_id, frozenset())

    def health_check(self, module_id: str) -> ModuleHealth:
        """Alias of :meth:`health`."""

        return self.health(module_id)

    def health_all(self) -> dict[str, ModuleHealth]:
        """Return health reports for every registered module."""

        return {module_id: self.health(module_id) for module_id in self._order}

    def _health(self, module_id: str, seen: frozenset[str]) -> ModuleHealth:
        manifest = self._manifests.get(module_id)
        if manifest is None:
            raise KeyError(f"unknown plugin id: {module_id}")

        checks: list[HealthCheck] = []
        status = HealthStatus.HEALTHY

        compatible = is_api_compatible(manifest.api_version, self._api_version)
        checks.append(
            HealthCheck(
                "api_version",
                compatible,
                f"targets {manifest.api_version}, registry supports {self._api_version}",
            )
        )
        if not compatible:
            status = HealthStatus.UNHEALTHY

        missing = [dependency for dependency in manifest.dependencies if dependency not in self._manifests]
        checks.append(
            HealthCheck(
                "dependencies",
                not missing,
                "all dependencies registered" if not missing else f"missing: {', '.join(sorted(missing))}",
            )
        )
        if missing:
            status = HealthStatus.UNHEALTHY
        else:
            dependency_statuses: list[HealthStatus] = []
            for dependency in manifest.dependencies:
                if dependency in seen:
                    dependency_statuses.append(HealthStatus.UNHEALTHY)
                    continue
                dependency_statuses.append(self._health(dependency, seen | {module_id}).status)
            if HealthStatus.UNHEALTHY in dependency_statuses:
                status = HealthStatus.UNHEALTHY
            elif HealthStatus.DEGRADED in dependency_statuses:
                status = HealthStatus.DEGRADED

        policy_problems: list[str] = []
        if manifest.capabilities.active and not self._allow_active:
            policy_problems.append("active probing is not permitted by the registry")
        if manifest.capabilities.subprocess and not self._allow_subprocess:
            policy_problems.append("subprocess execution is not permitted by the registry")
        checks.append(
            HealthCheck(
                "capability_policy",
                not policy_problems,
                "; ".join(policy_problems) if policy_problems else "within registry policy",
            )
        )
        if policy_problems:
            status = HealthStatus.UNHEALTHY

        inconsistent = [
            probe.id for probe in manifest.probes if probe.requires_active and not manifest.capabilities.active
        ]
        checks.append(
            HealthCheck(
                "probes",
                not inconsistent,
                "probe declarations are consistent"
                if not inconsistent
                else f"inconsistent probes: {', '.join(inconsistent)}",
            )
        )
        if inconsistent:
            status = HealthStatus.UNHEALTHY

        try:
            _validate_resource_limits(manifest.resource_limits)
        except PluginValidationError as exc:
            checks.append(HealthCheck("resource_limits_valid", False, str(exc)))
            status = HealthStatus.UNHEALTHY
        else:
            checks.append(HealthCheck("resource_limits_valid", True, "within absolute limits"))

        policy_ceiling = ResourceLimits(
            max_concurrency=min(self._max_module_concurrency, MAX_CONCURRENCY_LIMIT),
            max_duration_seconds=min(self._max_module_duration_seconds, MAX_DURATION_LIMIT_SECONDS),
            max_memory_bytes=MAX_MEMORY_LIMIT_BYTES,
            max_output_bytes=MAX_OUTPUT_LIMIT_BYTES,
        )
        exceeded = manifest.resource_limits.exceeds(policy_ceiling)
        checks.append(
            HealthCheck(
                "resource_limits",
                not exceeded,
                "within registry ceiling" if not exceeded else f"exceeds registry ceiling: {', '.join(exceeded)}",
            )
        )
        if exceeded and status is HealthStatus.HEALTHY:
            status = HealthStatus.DEGRADED

        failed = sum(1 for check in checks if not check.passed)
        summary = f"{module_id} is {status.value}"
        if failed:
            summary = f"{summary} ({failed} of {len(checks)} checks failed)"
        return ModuleHealth(
            module_id=module_id,
            status=status,
            summary=summary,
            checks=tuple(checks),
            checked_at=_utc_now(),
        )


default_registry = PluginRegistry()


def register_plugin(
    manifest: ModuleManifest | None = None,
    *,
    registry: PluginRegistry | None = None,
) -> Callable[[PluginT], PluginT]:
    """Register a plugin implementation together with its manifest.

    The decorator validates the manifest and stores the implementation in the
    registry.  The implementation is never executed by the registry; running
    the module remains the responsibility of the host application.

    Example::

        @register_plugin(ModuleManifest(...))
        async def web_probe(context):
            ...

    The manifest may also be omitted when the decorated object exposes a
    ``module_manifest`` attribute.
    """

    target = registry if registry is not None else default_registry

    def _attach(obj: PluginT, declared: ModuleManifest | None) -> PluginT:
        active = declared
        if active is None:
            candidate = getattr(obj, "module_manifest", None)
            if not isinstance(candidate, ModuleManifest):
                candidate = getattr(obj, "manifest", None)
            if not isinstance(candidate, ModuleManifest):
                raise PluginValidationError(
                    "register_plugin requires a ModuleManifest, either as an argument or as the "
                    "'module_manifest' attribute of the decorated object"
                )
            active = candidate
        target.register(active, implementation=obj)
        try:
            object.__setattr__(obj, "module_manifest", active)
        except (AttributeError, TypeError):
            pass
        return obj

    if manifest is not None and not isinstance(manifest, ModuleManifest):
        # Used as ``@register_plugin`` without parentheses: the argument is
        # the decorated object itself and must carry its manifest.
        direct: Any = manifest
        attached = _attach(direct, None)
        return cast(Callable[[PluginT], PluginT], attached)

    def decorator(obj: PluginT) -> PluginT:
        return _attach(obj, manifest)

    return decorator
