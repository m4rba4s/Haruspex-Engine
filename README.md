# ScopeScan

ScopeScan is a modular, scope-limited TCP/DNS/HTTP/TLS assessment runner for authorized security work. It provides an interactive menu and a non-interactive CLI, runs independent modules concurrently, enforces per-module timeouts, and produces JSON plus self-contained HTML reports.

## Authorized Use and Responsibility

**Use ScopeScan only on systems you own or have explicit written authorization to assess.** The author and contributors are not responsible for misuse, damage, service disruption, data loss, legal consequences, or actions taken by operators. You are solely responsible for target selection, authorization, scope, request rate, active checks, and protection of resulting artifacts.

The WAF assessment module exists for authorized purple-team validation: it documents detection gaps and remediation opportunities through controlled payload-normalization variants. It does not hide the operator's identity, rotate proxies, or provide a stealth attack mode. Active payload probes run only with `--active` and remain constrained by scope, timeouts, request budgets, and adaptive blocking.

## Capabilities

- Phased discovery with inter-module domain/IP/URL exchange and atomic `--resume` checkpoints.
- CT/TLS SAN/CN, validity/chain/legacy protocol, deep DNS/SPF/DMARC/AXFR, and dangling-CNAME audits.
- Non-destructive AWS/GCS/Azure/DigitalOcean/R2 bucket discovery with verified public-listing classification.
- WAF/CDN fingerprinting, adaptive request budgets, multi-port posture, CORS/CSP/HSTS, robots/sitemap, and JS/API/secret mining.
- Opt-in WAF exposure assessment with payload evidence, potential detection-gap prioritization, and concrete Blue Team remediations.
- Pinned SecLists downloads with SHA-256 integrity, wildcard-aware DNS/VHost fuzzing, and calibrated soft-404 directory/backup discovery.
- Exact-domain, subdomain-suffix, IP, and CIDR allowlists.
- Separate Red, Blue, and Purple workflows with team-specific interactive prompts and execution plans.
- Detection Studio with Sigma, YARA, Suricata, bpftrace, MITRE ATT&CK mappings, and positive/negative fixtures.
- Scoped evidence graphs, deterministic critical paths, independent-evidence confidence scoring, and regression reports.
- Typed async backpressure primitives and a validated plugin SDK.
- v3 `.onion` HTTP assessment through bounded SOCKS5h remote resolution with explicit unsupported-module telemetry.
- `quick`, `standard`, and `deep` profiles.
- Direct TCP connect scanning without root-only raw socket modes.
- Default execution of the entire scanner inside an `oniux` network namespace, with an explicit direct-mode option.
- Built-in DNS, HTTP(S), and TLS fingerprint modules.
- Automatic detection of `nmap`, `httpx`, `subfinder`, `dnsx`, `testssl.sh`, `nuclei`, and `nikto`.
- Missing optional tools are reported as `skipped`.
- Prioritized CRITICAL/HIGH/MEDIUM/LOW/INFO findings with colored terminal output, remediation guidance, and matching HTML badges.
- Raw stdout/stderr artifacts, bounded structured findings, redacted JSON, and escaped self-contained HTML reporting.
- Absolute executable pinning with SHA-256 provenance, minimal subprocess environments, output quotas, and process-group cancellation.
- Owner-only artifact permissions, atomic report writes, and unique collision-resistant run directories.
- No shell interpolation or redirect following outside the declared target. Exploit- and credential-capable Nuclei/Nikto checks run only with explicit `--active`.

## Setup

Python 3.11+ is required. The runtime package uses `defusedxml` for hardened XML parsing; install dependencies through the project metadata. The verification environment additionally pins `PyYAML` so tests independently parse generated Sigma with `yaml.safe_load`. `nmap` is the primary external scanner, and other engines are enabled automatically when present.

```bash
cd /home/outspoken/scope-scan
make install-dev
.venv/bin/scope-scan --check-tools
cp scope.example.txt scope.txt
```

Edit `scope.txt` before scanning. Use exact entries or explicit suffixes/networks:

```text
example.com
.example.com
192.0.2.10
198.51.100.0/24
2001:db8::/32
```

An exact domain does not authorize its subdomains. A leading dot authorizes subdomains but excludes the apex. An IP target must fall within an allowed IP/CIDR entry. Before modules start, domain A/AAAA results are checked against the endpoint policy. Non-public addresses require either a matching IP/CIDR scope entry or explicit `--allow-private`. Direct mode uses a bounded system-resolver subprocess; oniux mode uses bounded DNS-over-HTTPS preflight so synthetic onionmasq addresses are not mistaken for real endpoints.

## Interactive use

```bash
python3 scanner.py
```

The first screen selects a dedicated workflow:

| Team | Interface and execution plan |
| --- | --- |
| **Red** | Deep profile by default, discovery and controlled exposure assessment. Active WAF/Nuclei/Nikto/APT checks require explicit confirmation. No Blue detection pack is generated. |
| **Blue** | Standard passive posture assessment, Detection Studio, evidence graph, confidence scoring, and optional comparison with a previous `report.json`. Active modules are excluded and `--active` is ignored. |
| **Purple** | Full Red + Blue pipeline, with the same explicit active-check confirmation. |

After team selection, enter a domain, IP, or URL, pick a profile and transport (by number or name, with retry on typos), and type `SCAN` to confirm. If the entered target is not yet in `scope.txt`, interactive mode offers to add it (and optionally its `.subdomain` suffix) before starting. Blue additionally prompts for an optional baseline report.

## CLI use

```bash
# Blue passive assessment and regression against a previous report
python3 scanner.py example.com --team blue --scope scope.txt --profile standard --transport direct --compare reports/previous/report.json --yes

# Red controlled active assessment in an authorized lab
python3 scanner.py lab.example.com --team red --scope scope.txt --profile deep --transport direct --active --yes

# Purple full pipeline; non-interactive scans default to this team
python3 scanner.py example.com --team purple --scope scope.txt --profile deep --transport direct --yes

# Direct standard scan (bypass oniux explicitly)
python3 scanner.py example.com --scope scope.txt --profile standard --transport direct --yes

# Quick direct scan with one worker
python3 scanner.py 192.0.2.10 --scope scope.txt --profile quick --transport direct --workers 1 --yes

# Deep scan through oniux (the default transport), including active lab checks
python3 scanner.py example.com --scope scope.txt --profile deep --active --yes

# Explicit equivalent with automatic namespace wrapping
python3 scanner.py example.com --scope scope.txt --profile deep --transport oniux --active --yes
```

## Resume and discovery pipeline

Modules run in phases: DNS/discovery, web services, enrichment, calibrated fuzzing, and active checks. `DiscoveryStore` deduplicates and scope-filters module outputs, feeding new domains, URLs, and service evidence into later phases. Every completed module updates `checkpoint.json` with results, discoveries, and target/scope fingerprints.

Resume an interrupted run without repeating completed modules:

```bash
scope-scan example.com --scope scope.txt --profile deep --active -y --resume /path/to/run-directory
```

`-y` confirms execution and allows required SecLists downloads. Without it, missing wordlists trigger an interactive download prompt.

The automatic supervisor preserves CLI arguments and places built-in Python network operations and external tools in the same attested network namespace. Startup has a 60-second readiness deadline, and `--no-private-tmp` keeps scope/report paths visible to both processes. Use `--transport direct` only when direct networking is intended.

`oniux` is experimental and requires Linux user/network namespaces, a TUN device, and a working Tor environment. Its upstream example is:

```bash
git clone --branch v0.15.0 --depth 1 https://gitlab.torproject.org/tpo/core/oniux.git
cd oniux
cargo build
./target/debug/oniux curl https://check.torproject.org
```

Put the built executable on `PATH` under the name `oniux`. The installer pins upstream `v0.15.0`; the original GitHub link is an older mirror. ScopeScan's oniux profile intentionally uses `NMAP_UNPRIVILEGED=1` and `nmap -sT -Pn -n`; it does not attempt UDP, ICMP host discovery, or privileged SYN scans through Tor. Onionmasq returns synthetic A/AAAA addresses, which are explicitly labelled in DNS and Nmap report data. External services can limit or block Tor traffic, and TCP scans may be slower or incomplete. Those conditions appear in module output rather than being hidden.

## Profiles

| Profile | Modules |
| --- | --- |
| `quick` | DNS, HTTP(S), TLS, nmap top 100 TCP ports |
| `standard` | Quick modules, nmap top 1000 with default scripts, plus available `httpx`, `subfinder`, `dnsx`, and `testssl.sh` |
| `deep` | Standard modules and nmap all TCP ports with `default` scripts excluding `external` and `broadcast` categories. Nuclei HTTP/HTTPS and Nikto are skipped unless `--active` is explicitly supplied |

External modules have exact process-group timeouts; built-in modules use bounded resolver subprocesses and monotonic socket budgets. `--workers` is limited to 1–4 and defaults to 2. The default module timeout is 600 seconds. Nuclei has a separate 1800-second budget because thousands of templates can legitimately require a long run; tune it with `--nuclei-timeout` and `--nuclei-rate` (default 25 requests/second). `--max-artifact-mb` limits each output file to 64 MiB by default. Active Nuclei runs low/medium/high/critical templates, excludes `dos`, `fuzz`, and `intrusive` tags plus multi-step workflows, disables template redirects, and disables Interactsh callbacks. Active Nikto uses its full lab-oriented test database and can attempt state-changing or default-credential checks; keep it restricted to the intended test environment.

## WAF exposure assessment

With `--active`, `waf-assessment` runs four bounded payload probes for SQL injection, reflected XSS, path traversal, and template expressions. Each record contains HTTP status, WAF detection state, severity, evidence, and a Blue Team recommendation. A `200` response is labelled as a **potential detection gap requiring manual validation**, not as a confirmed bypass. No stealth, identity masking, proxy rotation, or bypass automation is used.

`waf-variants` adds nine normalization variants per family: raw, mixed case, URL encoding, double URL encoding, tab whitespace, inline comments, parameter pollution, JSON body, and form body. These variants show whether WAF rules normalize input consistently before matching and give Blue Teams direct evidence for normalization fixes.

## Anonymity network assessment

With `--active` and `--transport direct`, `network-assessment` sends the same bounded SQLi probe directly and through oniux. It records whether the WAF challenges Tor exits, allows them, or applies inconsistent enforcement. This validates reputation controls and telemetry without IP spoofing, proxy chains, source rotation, or stealth automation.

## Temporal APT simulation

With `--active`, `apt-simulation` runs bounded low-and-slow, periodic, burst, and jittered timing profiles. It measures coefficient of variation, p50/p95 latency, lag-1 autocorrelation, and Shannon entropy of inter-arrival intervals. Periodic unchallenged traffic becomes a temporal detection-gap finding with concrete Blue Team thresholds. No IP spoofing or proxy rotation is used.

## Onion services

Exact v3 `.onion` targets are supported only with `--transport oniux`. Add the full 56-character onion hostname to `scope.txt`. ScopeScan bypasses ordinary A/AAAA preflight and performs bounded SOCKS5h remote resolution through `127.0.0.1:9050` by default. Override the listener with `SCOPE_SCAN_SOCKS_PROXY=socks5h://127.0.0.1:9050`; only loopback `socks5h` endpoints without credentials are accepted. Direct mode and generic proxy chaining are rejected.

The built-in HTTP probe, web audit, WAF variants, and APT simulation use the SOCKS5h tunnel. DNS, Nmap, raw TLS, CT/cloud, fuzzing, Nuclei, Nikto, and other inapplicable engines return explicit `skipped` telemetry rather than pretending to support onion routing. No redirects are followed outside the declared onion hostname.

```bash
scope-scan <full-v3-address>.onion --team blue --scope scope.txt --profile quick --transport oniux --yes
```

## Prioritized findings

After module execution, ScopeScan prints a short severity-sorted list of the most actionable results. ANSI colors follow severity and can be disabled with `--no-color` or the `NO_COLOR` environment variable. `--findings-limit` defaults to 12, accepts 1–100, and limits only terminal output. JSON and HTML retain the complete deduplicated finding set so detection generation and regression never mistake truncation for remediation. Findings include source, evidence, category, confidence, and remediation. Open ports are labelled as exposure observations rather than confirmed vulnerabilities.

## Reports

Artifacts are written to `reports/<UTC timestamp>_<target>/`:

- `report.json` — machine-readable metadata, module results, and status counts.
- `report.html` — standalone human-readable report with confidence and attack-path sections.
- `detection/` — Blue/Purple Sigma YAML, YARA, Suricata, bpftrace, manifest, and JSONL validation fixtures.
- `evidence_graph.json`, `.mmd`, and `.dot` — scoped graph, critical path, Mermaid, and Graphviz representations.
- `regression.json` and `regression.html` — present with `--compare`; classify fixed, new, regressed, and unchanged findings.
- `<module>.stdout.txt` and `<module>.stderr.txt` — raw external command output.
- `nmap.xml` plus parsed open-port/service data, and tool-specific JSON/JSONL files where supported.

The process returns `0` when modules complete or are skipped, `1` when a module fails or times out, and `2` for configuration, scope, or cancellation errors.

## Reproducible tool installation

On a prepared Linux host with Python, Cargo, Go, Git, curl, and Perl:

```bash
cd /home/outspoken/scope-scan
make install-tools
```

The installer is idempotent, pins scanner releases and the Nuclei template corpus, uses `~/tools`, `~/.local/bin`, and `~/perl5`, and does not require system package installation. Ensure `~/.local/bin` is on `PATH`. Override the template location with `--nuclei-templates` when needed.

## Verification

```bash
make install-dev
make verify
```

The production gate runs compilation, Ruff, mypy, Bandit, Semgrep (Python/security/OWASP/CWE), pip-audit, unit/integration/stress tests, and branch coverage with an 85% minimum. CI repeats verification on Python 3.11, 3.12, and 3.13.

Focused commands: `make test`, `make stress`, `make check`, and `make coverage`.

Release 2.6.2 validation: 632/632 tests, 87% branch coverage, mypy clean on 33 source files, 206 Semgrep rules with zero findings, and a clean pip-audit. Async timeout regression tests also complete without unawaited-coroutine warnings after garbage collection. Direct Red and Purple standard-active runs each completed 12 success plus 2 expected skips; direct Blue quick completed 4 success. Red, Blue, and Purple quick oniux/onion runs each completed HTTP 200 with 1 success and 3 explicit unsupported-module skips, with zero errors or timeouts.

Anonymity telemetry was also compared on the intentionally vulnerable Altoro Mutual `demo.testfire.net`: direct and oniux each completed 4 success with 2/2 HTTP(S) responses and identical service certificate/findings. The egress check proved `direct IsTor=false` and `oniux IsTor=true`. Version 2.6.1 correctly records the returned public address as preflight-approved rather than synthetic; the repeated oniux regression was six unchanged findings with zero fixed/new/regressed entries. The 2.6.2 wheel contains the SOCKS5h transport module and warning-free async cancellation cleanup.

See [PRESENTATION.md](PRESENTATION.md) and [CHANGELOG.md](CHANGELOG.md) for the demo script and release history.
