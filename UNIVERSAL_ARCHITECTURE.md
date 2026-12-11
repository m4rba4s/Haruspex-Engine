# Universal Pipeline Architecture

## Assessment of the previous design

The production 1.x code already provided strong scope validation, process cleanup, executable provenance, private artifacts, and verification. Its main limitation was the flat module graph: independent modules could not consume one another's discoveries, HTTP probing had limited service context, and interrupted scans had no durable state.

Version 2 replaces that flat execution model with phased execution and a shared knowledge contract while preserving the existing security controls.

## Project structure

```text
scope_scanner/
├── models.py          # ModuleResult and structured discoveries
├── modules.py         # ScanContext, legacy module adapters, execution policy
├── discovery.py       # Thread-safe scope-enforcing DiscoveryStore
├── checkpoint.py      # Atomic resume state and scope/target fingerprints
├── orchestrator.py    # ExecutionPhase and inter-module data flow
├── endpoint.py        # Endpoint preflight and approved address policy
├── dns_audit.py       # DoH records, SPF/DMARC, AXFR, dangling CNAME
├── tls_audit.py       # CT, SAN/CN, chain/legacy TLS, origin correlation
├── cloud_audit.py     # Non-destructive multi-cloud storage audit
├── web_audit.py       # WAF, adaptive transport, web posture, JS mining
├── waf_assessment.py  # Opt-in payload evidence and defensive gap analysis
├── waf_variants.py    # Encoding, case, whitespace, comment, HPP, JSON/form normalization coverage
├── network_assessment.py # Direct-vs-oniux reputation and enforcement analysis
├── network_probe.py   # Bounded oniux HTTP probe
├── apt_simulation.py  # Timing profiles, CV, p95, lag-1, and entropy analysis
├── wordlists.py       # Pinned SecLists cache and integrity manifest
├── fuzzing.py         # Wildcard DNS, VHost, soft-404 calibrated content fuzz
├── findings.py        # Severity normalization, deduplication, prioritization
├── analysis.py        # Team-aware detection, graph, and confidence integration
├── detection_studio.py # Sigma/YARA/Suricata/bpftrace and validated fixtures
├── evidence_graph.py  # Scoped graph, Mermaid/DOT, deterministic BFS paths
├── confidence.py      # Freshness-aware independent evidence combination
├── regression.py      # Fixed/new/regressed/unchanged comparison and HTML
├── async_core.py      # Rate limits, bounded gather, and backpressure queue
├── sdk.py             # Typed manifests, evidence, compatibility, and health
├── report.py          # Redacted JSON and standalone HTML with severity cards
└── runner.py          # Bounded process execution and cancellation registry
```

## Core contracts

### `Discovery`

```python
{
    "kind": "domain | ip | origin-candidate | url | bucket | api-route | wordlist-entry | waf-signal",
    "value": "normalized value",
    "source": "producing module",
    "metadata": {"module": "structured evidence"}
}
```

`DiscoveryStore.add()` normalizes and scope-filters every entry. `values(kind)` returns deterministic sorted values. `snapshot()`/`restore()` provide checkpoint persistence. A duplicate never triggers a second downstream action.

### `ModuleResult`

Every module returns status, timing, command metadata, summary/error, structured `data`, and a `discoveries` list. The orchestrator integrates discoveries after every completed module, so SAN/CN, DNS records, HTTP services, cloud references, and JS routes become inputs to subsequent phases.

### `ExecutionPhase`

```text
discovery -> web-services -> waf-assessment -> network-assessment -> apt-simulation -> enrichment -> fuzzing -> active
```

The runner executes modules concurrently only inside a phase. Knowledge commits happen between phases, avoiding races and implicit module dependencies.

Team selection is an explicit execution-policy boundary. Red retains discovery and explicitly enabled active modules without generating defensive rule packs. Blue removes fuzzing, WAF variants, network/APT simulations, Nuclei, and Nikto, forces `active=false`, and produces detection/regression artifacts. Purple combines both. The supervisor forwards the team to oniux child execution; it cannot silently revert to Purple.

After phased collection, `analysis.py` creates the team-appropriate Detection Studio pack, evidence graph, and confidence assessments. `--compare` adds a normalized regression report. Graph and confidence artifacts are common evidence primitives; defensive Sigma/YARA/Suricata/bpftrace packs belong to Blue and Purple only.

### `CheckpointStore`

The checkpoint contains schema version, target, scope SHA-256, completed module IDs, all module results, and the discovery snapshot. Resume is rejected if target or scope changes. Writes use owner-only temporary files, fsync, and atomic rename.

## Security boundaries

- Origin analysis is limited to approved IP addresses and certificate correlations; no out-of-scope origin connections are attempted.
- Bucket probes use GET/HEAD only. A 200 response is not called a public listing unless a supported listing document is present.
- Cloudflare account IDs are accepted only when observed in fetched content.
- Adaptive transport reduces request rate, applies bounded jitter, handles Retry-After, and stops at request/WAF budgets; it does not implement stealth bypass.
- WAF payload assessments are active-only and label accepted payloads as potential detection gaps requiring manual validation, never as confirmed bypasses.
- Anonymity assessment compares direct and oniux requests for defensive telemetry, without IP spoofing or proxy-chain source hiding.
- APT simulation varies only request timing in bounded lab profiles and reports temporal detection gaps without source masking.
- Sensitive file and JavaScript findings contain hashes and evidence metadata, never inline secrets.
- External categories/broadcast Nmap scripts, Nuclei redirects, multi-step workflows, and out-of-scope discoveries are excluded.
