# Changelog

## 2.6.2 — Async cancellation cleanup

- Close never-started coroutines using the version-independent `cr_await` state instead of Python-specific `f_lasti` values.
- Added a GC-backed regression test proving expired deadlines emit no unawaited-coroutine warnings.

## 2.6.1 — Oniux telemetry correction

- Distinguish actual preflight-approved addresses from synthetic onionmasq results per address instead of marking every oniux DNS result synthetic.
- Verified direct/oniux egress, matching service certificates, findings, and reports on the intentionally vulnerable Altoro Mutual test site.

## 2.6.0 — Onion assessment transport

- Added v3 `.onion` support using bounded SOCKS5h remote resolution with loopback-only proxy policy.
- Integrated SOCKS5h HTTP into built-in probes, web audit, WAF variants, APT simulation, and network telemetry.
- Added explicit skipped telemetry for DNS, Nmap, raw TLS, cloud, fuzzing, and external engines that do not apply to onion targets.
- Added endpoint preflight, proxy validation, standalone probe support, and real Red/Blue/Purple oniux reports.

## 2.5.0 — Purple Evidence Engine

- Added separate Red, Blue, and Purple interactive workflows with team-aware execution plans and oniux propagation.
- Added Detection Studio with Sigma, YARA, Suricata, eBPF, MITRE ATT&CK mappings, and validation fixtures.
- Added evidence graph with BFS critical paths and confidence scoring.
- Added fixed/new/regressed/unchanged comparison and typed async/plugin core.
- Fixed generic detection fixture uniqueness/indicator consistency and enforced quick-profile filtering for built-in modules.
- Prevented transport failures from becoming WAF/temporal gaps, isolated APT profile budgets, and made regression use the complete finding set.

## 2.4.0 — Temporal APT simulation

- Added low-and-slow, periodic, burst, and jittered timing profiles with bounded lab schedules.
- Added CV, p50/p95, lag-1 autocorrelation, and Shannon entropy analysis with temporal detection-gap findings and Blue Team thresholds.

## 2.3.0 — Anonymity network assessment

- Added direct-versus-oniux comparison for WAF/reputation enforcement, including inconsistent enforcement findings.
- Added scoped active-only network-layer assessment with no IP spoofing, proxy chains, or source rotation.

## 2.2.0 — WAF normalization coverage

- Added active WAF normalization variants for raw, mixed-case, URL/double encoding, whitespace, inline comments, parameter pollution, JSON, and form bodies.
- Added deduplicated normalization-gap findings with evidence for Blue Team rule normalization and coverage validation.

## 2.1.0 — WAF exposure assessment

- Added opt-in WAF payload assessments for SQL injection, XSS, traversal, and template expressions with evidence and Blue Team remediation.
- Added high-priority potential detection-gap findings without stealth, masking, encoding evasion, or bypass automation.
- Added explicit authorized-use and contributor-responsibility documentation.

## 2.0.0 — Universal assessment pipeline

- Added phased orchestration with a thread-safe scope-enforcing `DiscoveryStore` and inter-module domain/IP/URL exchange.
- Added atomic checkpoints, target/scope fingerprints, and `--resume` continuation without re-running completed modules.
- Added CT/TLS SAN/CN, certificate validity/chain/legacy protocol, scoped origin correlation, deep DNS/SPF/DMARC/AXFR, and dangling-CNAME audits.
- Added non-destructive multi-cloud bucket discovery, public-listing verification, WAF/CDN fingerprinting, adaptive request budgets, multi-port web posture, robots/sitemap, JS API and secret mining.
- Added pinned SecLists downloads with integrity manifests, wildcard-aware DNS fuzzing, VHost discovery, and calibrated directory/backup fuzzing.
- Added critical findings for public buckets, takeover candidates, sensitive files, origin correlations, and JavaScript secrets.

## 1.2.0 — Prioritized findings

- Added normalized CRITICAL/HIGH/MEDIUM/LOW/INFO findings from Nuclei, Nikto, Nmap, and HTTP evidence.
- Added conservative exposure analysis, deduplication, practical remediation, and a configurable `--findings-limit`.
- Added colored terminal output with `--no-color`/`NO_COLOR` support and matching severity badges in standalone HTML reports.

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
