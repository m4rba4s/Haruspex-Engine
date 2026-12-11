# Supply Chain Manifest

Verified lab stack for ScopeScan 1.1.0.

| Component | Version / revision |
| --- | --- |
| oniux | `v0.15.0` — `56628b0e977099dc960f94ac7e54458d0d160308` |
| ProjectDiscovery httpx | `v1.13.1` |
| ProjectDiscovery subfinder | `v2.17.0` |
| ProjectDiscovery dnsx | `v1.3.1` |
| ProjectDiscovery nuclei | `v3.11.1` |
| nuclei-templates | `v10.5.4` — `e7a2f7f0267cc447568b0463bf398a85685e6793` |
| testssl.sh | `4789cf3206c55d3308e69f73b6215ab45f3e02fa` |
| Nikto | `312645d873478a77986627ab1fc8cffe595e85d4` (`2.6.1`) |
| XML::Writer | `0.900` |
| defusedxml | `0.7.1` |
| cryptography | `51.0.1` |
| SecLists | `0d0d3f348bf35f373f50c033c05b1ef18c92e4c3` |
| Python verification tools | Exact versions in `requirements-dev.txt` plus security overrides in `constraints.txt` |

## Verification dependency security overrides

Semgrep 1.189.0 declares `mcp==1.29.0` and `wcmatch~=8.3`, which bring known CVEs into the verification environment. The installer first resolves the normal development requirements, then applies `mcp==1.30.0` and `wcmatch==11.2` with `--no-deps`. Pip is pinned to 26.2.0. These overrides are intentionally outside Semgrep's declared ranges and are accepted only after a complete 205-rule scan returns zero findings. `pip-audit` audits the resulting installed environment rather than resolving Semgrep's vulnerable upstream pins again.

## Provenance

External executables are resolved once, invoked by absolute path, and recorded in report metadata with SHA-256 hashes. Hashes describe the file observed during preflight; they do not sandbox the executable or prove immutability afterward.

## Template compatibility exception

`shiro-deserialization-detection` uses `payload-threads`, which the pinned Nuclei engine rejects when the entire corpus is passed to `-validate`. The template has `severity: unknown` and is outside the configured low/medium/high/critical execution set, so actual filtered scans complete normally. Full-corpus validation is retained as a known upstream compatibility warning rather than hidden; release acceptance uses the real filtered scan plus a disposable target.

## Upgrade policy

Update one component at a time, run `make verify`, validate the Nuclei configuration, execute the disposable-container integration test, and review script scope categories before accepting the new manifest.
