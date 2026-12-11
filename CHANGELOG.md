# Changelog

## 1.1.0 — Production hardening

### Added

- Endpoint preflight with direct and oniux DNS-over-HTTPS resolvers.
- Explicit `--active` gate for Nuclei/Nikto and `--allow-private` endpoint override.
- Per-file artifact quotas, private artifact modes, atomic report writes, and secret redaction.
- Absolute binary pinning and SHA-256 provenance metadata.
- IPv6 URL and Nmap handling, generated artifact links, and discovery scope filtering.
- Nonce-based oniux readiness attestation and supervised overall deadline.
- Concurrency, timeout, malformed-input, large-report, and atomic-write stress tests.
- Ruff, mypy, Bandit, branch coverage, and Python 3.11–3.13 CI verification.
- Architecture, security, and testing documentation.

### Changed

- Oniux updated from the stale 0.5 mirror to upstream 0.15.0.
- Subprocesses now use minimal environments and process-group cancellation.
- Nuclei redirects are disabled; Nuclei/Nikto artifacts are parsed with resource caps.
- Run directories use 64-bit random suffixes and owner-only permissions.
- Closed TLS endpoints are reported as skipped rather than scanner failures.
