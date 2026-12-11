# Validation Record

Validation date: 2026-12-11  
Release candidate: ScopeScan 1.1.0

## Automated quality gate

Command: `make verify`

| Check | Result |
| --- | --- |
| Python compilation | Passed |
| Ruff lint | Passed, zero findings |
| mypy | Passed, zero errors in 10 source files |
| Bandit | Passed, zero findings |
| Custom sink/SAST audit | Passed, zero high-signal sinks or hardcoded secrets |
| Semgrep | Passed: 205 Python/security/OWASP/CWE rules, zero findings |
| pip-audit | Passed: no known vulnerabilities in the installed verification environment |
| Unit/integration/adversarial tests | 172/172 passed |
| Stress tests | Parallel commands, parallel timeout kills, concurrent same-target scans, atomic report races, 1,000-module report |
| Branch coverage | **89% overall**, 97% modules, 86% CLI; configured minimum 85% |
| Wheel build | `scope_scan-1.1.0-py3-none-any.whl` built successfully |
| Git whitespace validation | `git diff --check` passed |

Private SAST evidence: `reports/security/`.

## Disposable-target integration

Target: isolated `nginx:alpine` container on `172.17.0.2/32`; container removed after the test.

Profile: `deep --transport direct --active --workers 3`  
Nuclei corpus: pinned `v10.5.4` at `/home/outspoken/tools/nuclei-templates`  
Test rate: 100 requests/second to keep the local validation bounded.

| Result | Count |
| --- | --- |
| success | 7 |
| skipped (expected closed TLS) | 2 |
| error | 0 |
| timeout | 0 |

Verified evidence:

- Nmap parsed one open TCP port and emitted valid XML.
- Broadcast and external Nmap script categories were absent.
- Nikto produced seven structured findings embedded in the report.
- Both Nuclei modules completed with workflow execution disabled and the pinned corpus path recorded.
- Binary SHA-256 fingerprints were present for all executed engines.
- Run directory mode was `0700`; report file mode was `0600`.
- All expected generated artifact links were present.

Final integration report:

`/tmp/opencode/scope-scan-reports/20261211T073325.214533Z_172.17.0.2_1921e9358fb36ec1/report.html`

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

See `TESTING.md` for the disposable-container procedure and `SUPPLY_CHAIN.md` for exact component revisions and the documented upstream template-validation exception.
