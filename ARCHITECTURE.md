# Architecture

## Purpose

ScopeScan orchestrates authorized security assessment modules against explicitly scoped domain and IP targets. It is a runner and reporting system, not a replacement for individual scanner engines.

## Execution model

1. Normalize the target and validate the exact domain, suffix, IP, or CIDR scope.
2. Resolve domain endpoints through a bounded preflight resolver.
3. Reject non-public destinations unless the address is covered by an IP/CIDR scope or `--allow-private` is explicit.
4. Resolve every external executable once, pin its absolute path, and record its SHA-256 fingerprint.
5. Run independent modules with bounded concurrency. Active Nuclei/Nikto modules require `--active`.
6. Enforce process-group timeouts, private output modes, per-file RLIMIT_FSIZE, and minimal subprocess environments.
7. Parse bounded artifacts, filter discovery records through scope, redact report secrets, and atomically publish JSON/HTML.

## Trust boundaries

### Target boundary

All target names, HTTP responses, Nmap XML, Nuclei JSONL, Nikto JSON, and discovery records are untrusted. Target normalization rejects URLs and option injection. HTML values are escaped, XML DTD/entity declarations are rejected, and parser inputs are capped.

### Scope boundary

The scope file is the authorization policy. Domain preflight uses a system resolver in direct mode and DNS-over-HTTPS in oniux mode. Built-in direct TCP probes validate the connected peer against the approved address set. Direct Nmap scans use the approved addresses rather than resolving the hostname again. Onionmasq mappings are labelled synthetic.

External scanner engines retain their own resolver and network behavior. The preflight is a policy check, not a claim of universal anti-rebinding enforcement for third-party code. Deployments requiring hard egress isolation should add network-namespace or firewall rules for approved addresses.

### Process boundary

External tools run without a shell, with absolute executable paths, new process groups, minimal environment allowlists, no core dumps, and output quotas. The active process registry allows cancellation and Ctrl-C cleanup.

### Oniux boundary

The supervisor creates a random 256-bit nonce and an inherited readiness descriptor. The child must prove that its network namespace differs and return the nonce before scanning. Startup and overall execution are supervised with deadlines. Module subprocesses do not inherit readiness descriptors or supervisor secrets.

### Artifact boundary

Run directories use random 64-bit suffixes and mode 0700. Runner and report files use mode 0600 with exclusive/no-follow creation where applicable. Reports are written with fsync and atomic rename. Raw artifacts remain private; presentation reports redact common credential forms.

## Concurrency

The default worker count is two and the maximum is four. External process timeouts are exact. Built-in DNS resolution runs in a bounded subprocess, while HTTP/TLS probes use monotonic socket budgets. Nuclei has an independent timeout because its template corpus can be substantially larger than other modules.

## Reporting

`ModuleResult` is the common result contract. Reports contain:

- target, profile, transport, timestamps, and status counts;
- approved endpoints and resolver transparency;
- executable paths and SHA-256 fingerprints;
- per-module commands, durations, return codes, summaries, and errors;
- bounded structured findings and private raw-output links;
- generated artifact links and overall status.

## Failure semantics

- Configuration/scope/cancellation: exit 2.
- Module error or timeout: exit 1 with partial artifacts retained.
- Successful or skipped modules without errors: exit 0.
- Expected unavailable TLS endpoints: skipped rather than false-positive scanner failure.
