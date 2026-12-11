from __future__ import annotations

import unittest

from scope_scanner.sdk import (
    SDK_API_VERSION,
    Evidence,
    HealthStatus,
    ModuleCapabilities,
    ModuleManifest,
    PluginRegistry,
    PluginValidationError,
    Probe,
    ResourceLimits,
    is_api_compatible,
    register_plugin,
)


def make_manifest(module_id: str = "dns-probe", **overrides: object) -> ModuleManifest:
    values: dict[str, object] = {
        "module_id": module_id,
        "name": "DNS Probe",
        "version": "1.0.0",
        "api_version": SDK_API_VERSION,
        "capabilities": ModuleCapabilities(network=True),
    }
    values.update(overrides)
    return ModuleManifest(**values)  # type: ignore[arg-type]


class ModuleManifestTests(unittest.TestCase):
    def test_valid_manifest_is_accepted(self) -> None:
        manifest = make_manifest(
            probes=(Probe(id="a-record", summary="Resolve A records", technique="T1590"),),
            dependencies=(),
            resource_limits=ResourceLimits(max_concurrency=2, max_duration_seconds=60),
        )
        self.assertEqual(manifest.module_id, "dns-probe")
        self.assertEqual(manifest.probes[0].id, "a-record")
        self.assertEqual(manifest.resource_limits.max_concurrency, 2)

    def test_invalid_identifiers_are_rejected(self) -> None:
        with self.assertRaises(PluginValidationError):
            make_manifest(module_id="DNS Probe")
        with self.assertRaises(PluginValidationError):
            make_manifest(module_id="")
        with self.assertRaises(PluginValidationError):
            make_manifest(version="1.0")
        with self.assertRaises(PluginValidationError):
            make_manifest(api_version="not-a-version")

    def test_duplicate_probe_ids_are_rejected(self) -> None:
        with self.assertRaises(PluginValidationError):
            make_manifest(
                probes=(
                    Probe(id="a-record", summary="first"),
                    Probe(id="a-record", summary="second"),
                )
            )

    def test_self_dependency_is_rejected(self) -> None:
        with self.assertRaises(PluginValidationError):
            make_manifest(dependencies=("dns-probe",))

    def test_invalid_capabilities_are_rejected(self) -> None:
        with self.assertRaises(PluginValidationError):
            ModuleCapabilities(network="yes")  # type: ignore[arg-type]
        with self.assertRaises(PluginValidationError):
            ModuleCapabilities(profiles=("ultra",))
        with self.assertRaises(PluginValidationError):
            ModuleCapabilities(evidence_types=("Bad Kind",))

    def test_invalid_probe_is_rejected(self) -> None:
        with self.assertRaises(PluginValidationError):
            Probe(id="a-record", summary="")
        with self.assertRaises(PluginValidationError):
            Probe(id="a-record", summary="ok", severity="extreme")
        with self.assertRaises(PluginValidationError):
            Probe(id="a-record", summary="ok", timeout_seconds=0)


class ResourceLimitTests(unittest.TestCase):
    def test_invalid_resource_limits_are_rejected(self) -> None:
        with self.assertRaises(PluginValidationError):
            ResourceLimits(max_concurrency=0)
        with self.assertRaises(PluginValidationError):
            ResourceLimits(max_concurrency=10_000)
        with self.assertRaises(PluginValidationError):
            ResourceLimits(max_duration_seconds=0)
        with self.assertRaises(PluginValidationError):
            ResourceLimits(max_duration_seconds=10**9)
        with self.assertRaises(PluginValidationError):
            ResourceLimits(max_memory_bytes=0)
        with self.assertRaises(PluginValidationError):
            ResourceLimits(max_memory_bytes=10**12)
        with self.assertRaises(PluginValidationError):
            ResourceLimits(max_output_bytes=-1)

    def test_manifest_rejects_invalid_resource_limits(self) -> None:
        manifest = make_manifest()
        broken = object.__new__(ResourceLimits)
        object.__setattr__(broken, "max_concurrency", 0)
        object.__setattr__(broken, "max_duration_seconds", 10.0)
        object.__setattr__(broken, "max_memory_bytes", 1024)
        object.__setattr__(broken, "max_output_bytes", 1024)
        with self.assertRaises(PluginValidationError):
            ModuleManifest(
                module_id=manifest.module_id,
                name=manifest.name,
                version=manifest.version,
                api_version=manifest.api_version,
                capabilities=manifest.capabilities,
                resource_limits=broken,
            )


class PluginRegistryTests(unittest.TestCase):
    def test_valid_registration(self) -> None:
        registry = PluginRegistry()
        manifest = make_manifest()
        registered = registry.register(manifest)
        self.assertIs(registered, manifest)
        self.assertIn("dns-probe", registry)
        self.assertEqual(len(registry), 1)
        self.assertEqual(registry.ids(), ("dns-probe",))
        self.assertIs(registry.get("dns-probe"), manifest)
        self.assertEqual(registry.manifests(), (manifest,))
        with self.assertRaises(KeyError):
            registry.get("missing")

    def test_duplicate_ids_are_rejected(self) -> None:
        registry = PluginRegistry()
        registry.register(make_manifest())
        with self.assertRaises(PluginValidationError):
            registry.register(make_manifest(name="Another DNS Probe"))
        self.assertEqual(len(registry), 1)

    def test_missing_dependencies_are_rejected(self) -> None:
        registry = PluginRegistry()
        with self.assertRaises(PluginValidationError):
            registry.register(make_manifest("dependent", dependencies=("base",)))
        registry.register(make_manifest("base"))
        registry.register(make_manifest("dependent", dependencies=("base",)))
        self.assertEqual(registry.resolution_order(), ("base", "dependent"))
        registry.validate_dependencies()

    def test_api_version_mismatch_is_rejected(self) -> None:
        registry = PluginRegistry()
        with self.assertRaises(PluginValidationError):
            registry.register(make_manifest(api_version="2.0.0"))
        with self.assertRaises(PluginValidationError):
            registry.register(make_manifest("minor", api_version="1.7.0"))
        self.assertEqual(len(registry), 0)

    def test_api_version_compatibility_rules(self) -> None:
        self.assertTrue(is_api_compatible("1.0.0", "1.0.0"))
        self.assertTrue(is_api_compatible("1.0.0", "1.4.2"))
        self.assertFalse(is_api_compatible("1.4.2", "1.0.0"))
        self.assertFalse(is_api_compatible("2.0.0", "1.0.0"))
        self.assertFalse(is_api_compatible("0.9.0", "1.0.0"))

    def test_register_plugin_decorator(self) -> None:
        registry = PluginRegistry()
        manifest = make_manifest("decorated")

        @register_plugin(manifest, registry=registry)
        def plugin() -> str:
            return "not executed"

        self.assertIn("decorated", registry)
        self.assertIs(registry.implementation("decorated"), plugin)
        self.assertEqual(registry.get("decorated"), manifest)

    def test_health_check_does_not_execute_module_code(self) -> None:
        registry = PluginRegistry()
        calls: list[str] = []

        @register_plugin(make_manifest("side-effect"), registry=registry)
        def plugin() -> None:
            calls.append("executed")

        health = registry.health("side-effect")
        self.assertIs(health.status, HealthStatus.HEALTHY)
        self.assertTrue(health.is_healthy)
        self.assertEqual(calls, [])
        self.assertEqual(health.failed_checks, ())

    def test_health_status_for_passive_module(self) -> None:
        registry = PluginRegistry()
        registry.register(make_manifest())
        health = registry.health("dns-probe")
        self.assertIs(health.status, HealthStatus.HEALTHY)
        self.assertIn("healthy", health.summary)
        self.assertTrue(health.checks)
        self.assertTrue(health.checked_at)

    def test_health_status_for_active_module(self) -> None:
        restricted = PluginRegistry()
        restricted.register(make_manifest("active", capabilities=ModuleCapabilities(network=True, active=True)))
        health = restricted.health("active")
        self.assertIs(health.status, HealthStatus.UNHEALTHY)
        self.assertIn("capability_policy", health.failed_checks)

        permissive = PluginRegistry(allow_active=True)
        permissive.register(make_manifest("active", capabilities=ModuleCapabilities(network=True, active=True)))
        self.assertIs(permissive.health("active").status, HealthStatus.HEALTHY)

    def test_health_status_is_degraded_when_limits_exceed_the_registry(self) -> None:
        registry = PluginRegistry(max_module_concurrency=2)
        registry.register(make_manifest("greedy", resource_limits=ResourceLimits(max_concurrency=8)))
        health = registry.health("greedy")
        self.assertIs(health.status, HealthStatus.DEGRADED)
        self.assertIn("resource_limits", health.failed_checks)

    def test_unhealthy_dependency_poisons_the_dependent(self) -> None:
        registry = PluginRegistry()
        registry.register(make_manifest("base", capabilities=ModuleCapabilities(network=True, active=True)))
        registry.register(make_manifest("dependent", dependencies=("base",)))
        self.assertIs(registry.health("base").status, HealthStatus.UNHEALTHY)
        self.assertIs(registry.health("dependent").status, HealthStatus.UNHEALTHY)

    def test_health_all_reports_every_module(self) -> None:
        registry = PluginRegistry()
        registry.register(make_manifest("one"))
        registry.register(make_manifest("two"))
        reports = registry.health_all()
        self.assertEqual(set(reports), {"one", "two"})
        self.assertTrue(all(report.is_healthy for report in reports.values()))

    def test_health_of_unknown_module_raises(self) -> None:
        with self.assertRaises(KeyError):
            PluginRegistry().health("missing")


class EvidenceTests(unittest.TestCase):
    def test_valid_evidence_is_accepted(self) -> None:
        evidence = Evidence(
            kind="dns.a",
            value="192.0.2.1",
            confidence=0.9,
            metadata={"resolver": "system"},
            observed_at="2026-01-01T00:00:00+00:00",
        )
        self.assertEqual(evidence.kind, "dns.a")
        self.assertEqual(evidence.metadata["resolver"], "system")
        self.assertEqual(evidence.to_dict()["value"], "192.0.2.1")
        self.assertEqual(evidence.to_dict()["confidence"], 0.9)

    def test_invalid_evidence_is_rejected(self) -> None:
        with self.assertRaises(PluginValidationError):
            Evidence(kind="", value="192.0.2.1")
        with self.assertRaises(PluginValidationError):
            Evidence(kind="DNS.A", value="192.0.2.1")
        with self.assertRaises(PluginValidationError):
            Evidence(kind="dns.a", value="")
        with self.assertRaises(PluginValidationError):
            Evidence(kind="dns.a", value="192.0.2.1", confidence=1.5)
        with self.assertRaises(PluginValidationError):
            Evidence(kind="dns.a", value="192.0.2.1", confidence=-0.1)
        with self.assertRaises(PluginValidationError):
            Evidence(kind="dns.a", value="192.0.2.1", metadata={"bad": object()})
        with self.assertRaises(PluginValidationError):
            Evidence(kind="dns.a", value="192.0.2.1", metadata={1: "non string key"})
        with self.assertRaises(PluginValidationError):
            Evidence(kind="dns.a", value="192.0.2.1", observed_at="not-a-timestamp")


if __name__ == "__main__":
    unittest.main()
