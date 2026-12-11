# Validation Record

Validation date: 2026-12-11  
Release: ScopeScan 2.4.0 — Universal assessment pipeline with temporal APT simulation

## Automated quality gate

Command: `make verify`

| Check | Result |
| --- | --- |
| Python compilation | Passed |
| Ruff lint | Passed, zero findings |
| mypy | Passed, zero errors in 20 source files |
| Bandit | Passed, zero findings |
| Custom sink/SAST audit | Zero dangerous sinks; 5 reviewed diagnostic TLS warnings documented in `SECURITY.md` |
| Semgrep | Passed: 205 Python/security/OWASP/CWE rules on 25 files, zero findings |
| pip-audit | Passed: no known vulnerabilities in the installed verification environment |
| Unit/integration/adversarial tests | **396/396 passed** |
| Stress tests | Parallel commands, parallel timeout kills, concurrent same-target scans, atomic report races, 1,000-module report |
| Branch coverage | **87% overall**, 99% DNS audit, 97% web audit and core modules |
| Wheel build | `scope_scan-2.4.0-py3-none-any.whl` built successfully |
| Git whitespace validation | `git diff --check` passed |

Private SAST evidence: `reports/security/`.

## Universal integration validation

Target: isolated `nginx:alpine` container with a local copy of the example.com homepage on `172.17.0.2/32`; container removed after the test.

Profile: `deep --transport direct --active -y --workers 3`
Nuclei corpus: pinned `v10.5.4` at `/home/outspoken/tools/nuclei-templates`.

| Result | Count |
| --- | --- |
| success | 7 |
| skipped (expected closed TLS / IP-only modules) | 2 |
| error | 0 |
| timeout | 0 |

Verified evidence:

- Discovery, web-services, fuzzing, and active phases completed.
- Fuzzing completed with zero false-positive content findings.
- Nmap parsed one open TCP port and emitted valid XML without broadcast/external scripts.
- Nikto produced seven structured findings; prioritized output was deduplicated by severity.
- Nuclei completed both HTTP modules using the pinned corpus and disabled workflows.
- Binary SHA-256 fingerprints were present for all executed engines.
- Run directory mode was `0700`; report file mode was `0600`.
- All expected generated artifact links were present.

Final integration report:

`/tmp/opencode/scope-scan-reports/20261211T101647.772154Z_172.17.0.2_dbd15cdc58843983/report.html`

## WAF exposure assessment validation

Three tests verify active opt-in, blocked/challenge classification, and potential-gap reporting. The payload suite emits four assessments with `evasion_or_masking_used=false`, classifies accepted payloads as potential detection gaps requiring manual validation, and promotes them to high-priority findings. Semgrep and Bandit remain clean after integration.

## WAF normalization variant validation

The variant generator produces nine controlled forms per payload family: raw, mixed-case, URL encoding, double encoding, tab whitespace, inline comments, parameter pollution, JSON, and form bodies. Tests cover 36 total probes, blocked and accepted status classification, high-severity normalization-gap reporting, active opt-in, and `identity_masking_used=false`.

## Anonymity network validation

Tests cover the direct/oniux status matrix: challenged, allowed, consistent challenge, inconsistent enforcement, and transport error. The inconsistent-enforcement case is promoted to high priority. `identity_spoofing_used` and `proxy_chains_used` are explicitly false.

## Temporal APT validation

Deterministic schedules cover exponential low-and-slow, constant periodic, alternating burst, and lognormal jittered profiles. Tests verify bounded intervals, zero-CV metrics, four profile outputs, temporal detection-gap prioritization, and the absence of spoofing/proxy rotation.

## Resume validation

The same target, scope, and checkpoint were executed again with `--resume`. No module phase ran a second time; the report was regenerated from the persisted results and discoveries.

## Read-only TLS/DNS validation

`example.com` was queried only through bounded DoH, CT, and TLS handshakes, without fuzzing or active vulnerability engines:

- DNS audit: 9 records, zero dangling CNAME candidates.
- TLS audit: one certificate retrieved with SAN/CN and chain metadata.
- CT fallback path includes crt.sh and CertSpotter with bounded responses.

## Oniux validation

- Upstream `v0.15.0` built and installed successfully.
- `oniux --help` exposes the expected upstream options.
- Tor Project connectivity returned `IsTor: true`.
- The supervised scanner returned a scope error for an out-of-scope target only after namespace/nonce readiness, with no target scan.

## Reproduce

```bash
make install-dev
make verify
```

See `UNIVERSAL_ARCHITECTURE.md`, `TESTING.md`, and `SUPPLY_CHAIN.md` for module contracts, integration procedure, and exact component revisions.
