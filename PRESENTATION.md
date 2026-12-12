# ScopeScan — Presentation Brief

## What it demonstrates

ScopeScan turns a set of independent security tools into a controlled assessment pipeline with explicit scope, reproducible execution, resource governance, and presentation-ready evidence.

## Architecture at a glance

```mermaid
flowchart LR
    U[Domain or IP] --> S[Scope and endpoint preflight]
    S --> P{Transport}
    P -->|direct| R[Bounded module runner]
    P -->|oniux| N[Nonce-attested namespace]
    N --> R
    R --> M[Nmap / DNS / HTTP / TLS]
    R --> V[Nuclei / Nikto with active opt-in]
    M --> A[Private bounded artifacts]
    V --> A
    A --> J[Redacted JSON + HTML]
```

## Engineering controls

- **Team workflows:** the first menu separates Red active assessment, Blue passive detection/regression, and the full Purple pipeline instead of exposing one undifferentiated option list.
- **Detection Studio:** Blue and Purple emit validated Sigma, YARA, Suricata, and bpftrace artifacts with ATT&CK mappings and positive/negative fixtures.
- **Evidence and confidence:** a scoped graph exposes deterministic attack paths, while independent-evidence scoring explains why a finding should be trusted.
- **Regression Lab:** `--compare` produces fixed/new/regressed/unchanged JSON and HTML instead of asking reviewers to diff raw scans manually.
- **Universal discovery:** phased TLS/DNS/cloud/web/fuzz modules share scope-filtered domains, IPs, URLs, buckets, and WAF signals.
- **WAF exposure assessment:** active-only payload evidence distinguishes blocked probes from potential detection gaps and gives Blue Teams concrete remediations without stealth or masking.
- **Normalization coverage:** nine controlled variants per payload family expose inconsistent decoding, parameter merging, JSON/form handling, and comment/whitespace filtering.
- **Anonymity assessment:** direct-versus-oniux comparison demonstrates whether reputation controls and WAF telemetry respond consistently to Tor traffic.
- **Onion transport:** v3 services use bounded SOCKS5h remote resolution with loopback-only proxy policy and honest skipped telemetry for unsupported engines.
- **Temporal APT simulation:** low-and-slow, periodic, burst, and jittered schedules expose weak temporal detection through CV, p95, lag-1, and entropy metrics.
- **Resilience:** atomic checkpoints and `--resume` continue interrupted engagements without repeating completed modules.
- **Scope:** exact domains, suffixes, IP/CIDR, real endpoint preflight, discovery filtering.
- **Execution:** absolute binary paths, SHA-256 provenance, no shell, minimal environment.
- **Availability:** bounded workers, exact process-group timeouts, output quotas, cancellation cleanup.
- **Oniux:** upstream 0.15, random nonce readiness, network namespace attestation, supervised deadline.
- **Artifacts:** owner-only modes, unique run directories, atomic reports, traversal-safe links.
- **Presentation:** redacted structured findings, raw private evidence, responsive standalone HTML.
- **Verification:** static analysis, type checks, security lint, unit/integration/stress tests, branch coverage, multi-Python CI.

## Five-minute demo

1. Show `scope-scan --check-tools` and the scope file.
2. Start the interactive CLI and contrast Red, Blue, and Purple prompts.
3. Start a disposable nginx container and put only its `/32` address in scope.
4. Run a Blue direct `quick` scan and open the generated HTML, detection pack, and evidence graph.
5. Show the color-coded prioritized findings, confidence, parsed services, HTTP evidence, binary fingerprints, and artifact links.
6. Run Purple `deep` without `--active` to demonstrate that intrusive modules are skipped, then enable them only in the lab.
7. Compare against the baseline with `--compare` and open `regression.html`.
8. Run `make verify` and finish with the stress/coverage results.

## Talking points

- The product does not confuse tool execution with assessment governance: scope, provenance, timeouts, and evidence are first-class features.
- Active vulnerability checks are an explicit operating mode, not an accidental side effect of selecting a deep profile.
- Partial evidence is preserved on module failure; expected unavailable TLS services are skipped rather than hidden.
- The test suite exercises failure paths and concurrency, not only the happy path.
