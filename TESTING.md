# Verification Guide

## One-command gate

```bash
make install-dev
make verify
```

The gate includes compilation, Ruff, mypy, Bandit, Semgrep, pip-audit, unit/integration/stress tests, and branch coverage with an 85% minimum. Private SAST reports are written to `reports/security/`.

## Test layers

| Layer | Coverage |
| --- | --- |
| Target/scope | IDNA, IPv4/IPv6, CIDR, suffix impostors, malformed inputs, private endpoint policy |
| Process runner | argv execution, private modes, output quotas, deterministic environment, timeout process-group cleanup |
| Modules | command construction, active opt-in, missing tools, bounded parsing, artifact requirements, discovery filtering |
| Endpoint | direct subprocess resolver, DoH shape validation, timeouts, malformed results, approved address sets |
| Oniux | namespace attestation, nonce readiness, startup failure cleanup, supervisor arguments, team propagation |
| Team workflows | Red/Blue/Purple prompts, active-check isolation, plan filtering, non-interactive defaults, end-to-end Blue artifacts |
| Detection and evidence | Sigma/YARA/Suricata/fixture validation, ATT&CK IDs, scoped graph filtering, BFS paths, confidence decay, regression states |
| Async and SDK | deadline cancellation, task leaks, queue backpressure/close, semantic compatibility, dependencies, health without module execution |
| Reporting | escaping, traversal-safe links, redaction, atomic concurrent writes, overall status, large reports |
| Stress | parallel commands, parallel timeout kills, 1,000-module report, malformed-input corpus |

## Focused commands

```bash
make test          # complete suite
make stress        # concurrency and resource tests
make check         # static quality and security gates
make coverage      # branch coverage report
```

## Lab integration validation

Use a disposable target rather than a production service:

```bash
docker run --rm -d --name scope-scan-lab nginx:alpine
docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' scope-scan-lab
```

Add only the resulting `/32` address to a temporary scope, run the direct integration profile, and stop the container afterward:

```bash
scope-scan <container-ip> --scope /secure/lab.scope --profile deep --transport direct --active --yes
docker stop scope-scan-lab
```

Expected nginx-only result: HTTP/Nmap/Nikto/Nuclei complete; TLS modules are skipped because port 443 is closed. Any unexpected error or timeout fails validation.

## Oniux validation

```bash
oniux --help
oniux curl -fsS --max-time 60 https://check.torproject.org/api/ip
scope-scan outside.test --scope /secure/lab.scope --yes
```

The last command must prove the namespace and then reject the target without scanning it. It validates the supervisor path without requiring a public scan target.
