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

- **Universal discovery:** phased TLS/DNS/cloud/web/fuzz modules share scope-filtered domains, IPs, URLs, buckets, and WAF signals.
- **WAF exposure assessment:** active-only payload evidence distinguishes blocked probes from potential detection gaps and gives Blue Teams concrete remediations without stealth or masking.
- **Normalization coverage:** nine controlled variants per payload family expose inconsistent decoding, parameter merging, JSON/form handling, and comment/whitespace filtering.
- **Anonymity assessment:** direct-versus-oniux comparison demonstrates whether reputation controls and WAF telemetry respond consistently to Tor traffic.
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
2. Start a disposable nginx container and put only its `/32` address in scope.
3. Run a direct `quick` scan and open the generated HTML.
4. Show the color-coded prioritized findings, parsed services, HTTP evidence, binary fingerprints, and artifact links.
5. Run `deep` without `--active` to demonstrate that intrusive modules are skipped.
6. Enable `--active` in the lab and show Nikto findings embedded in the report.
7. Run `make verify` and finish with the stress/coverage results.

## Talking points

- The product does not confuse tool execution with assessment governance: scope, provenance, timeouts, and evidence are first-class features.
- Active vulnerability checks are an explicit operating mode, not an accidental side effect of selecting a deep profile.
- Partial evidence is preserved on module failure; expected unavailable TLS services are skipped rather than hidden.
- The test suite exercises failure paths and concurrency, not only the happy path.
