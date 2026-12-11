# Purple Evidence Engine Design

## Team boundaries

Red runs discovery and explicitly approved active assessment without emitting defensive rule packs. Blue excludes fuzzing, WAF payload probes, network/APT simulations, Nuclei, and Nikto, while generating detection and regression artifacts. Purple combines both workflows. The selected team is preserved by the oniux supervisor and recorded in report metadata. Evidence graphs and confidence scores are shared reporting primitives.

## Detection Studio

Each prioritized finding is compiled into a detection pack containing Sigma YAML, YARA rules, Suricata rules, an eBPF/bpftrace sensor, MITRE ATT&CK mappings, and positive/negative fixtures. Packs are structurally validated before publication and written with owner-only permissions. Fixture generation and syntax/shape checks do not claim that an external Sigma, YARA, Suricata, or bpftrace engine was executed; deployment-specific compilation and fixture execution remain explicit Blue Team validation steps.

## Evidence graph

The graph links the target to domains, IP addresses, certificates, services, cloud objects, WAF signals, and findings. Every node includes source metadata and confidence. BFS returns a deterministic critical/high path instead of an unstructured finding dump, with `O(V + E)` traversal after graph construction. Domain-scoped IP nodes require an explicit `in_scope` decision recorded by `DiscoveryStore`; direct callers cannot inject arbitrary IP evidence.

## Confidence engine

Independent evidence is combined with `1 - Π(1-w_i)`. Source reliability, independent module agreement, provider confirmation, freshness decay, and unverified penalties are explicit. Every adjusted weight is bounded, so the product and resulting score remain in `[0, 1]`; multiplication is commutative, making the result independent of evidence ordering. Repeated observations from one source are not treated as independent proof. Freshness uses `exp(-age_days/30)`, scores are capped at 0.99, and four-decimal output includes a human-readable rationale rather than pretending absolute certainty.

## Regression lab

`--compare previous-report.json` compares normalized findings by category and title. Comparison always consumes the complete deduplicated finding set; `--findings-limit` affects terminal display only and cannot create false `fixed` entries. The report classifies fixed, new, regressed, and unchanged entries, records severity transitions, and links the relevant evidence. Regression artifacts are generated beside the current report with distinct `regression_*` and `evidence_graph_*` artifact keys.

## Async and plugin core

The async core enforces per-host concurrency, token-bucket rate, monotonic deadlines, pending-task cancellation, and bounded queue backpressure. The typed SDK validates manifests, dependencies, API compatibility, resource budgets, and health without executing untrusted module code.
