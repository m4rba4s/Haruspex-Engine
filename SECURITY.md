# Security Policy

## Operating model

Use ScopeScan only within the intended assessment scope. Keep `scope.txt` outside version control and review it before every engagement. The shipped example authorizes only `127.0.0.1/32` for local validation.

## Active checks

Deep profile skips Nuclei and Nikto by default. `--active` enables their lab-oriented vulnerability checks. Nikto's full test database and Nuclei templates can generate state-changing requests, authentication attempts, and large request volumes. Use active mode only where that behavior is expected. Nuclei template redirects, Interactsh callbacks, and multi-step workflows are disabled. WAF payload assessments are restricted to the same active opt-in and use a small fixed probe set to document defensive gaps; stealth identity masking, proxy rotation, and bypass automation are not implemented. Controlled encoding/case/whitespace/comment/HPP/JSON-form variants are supported strictly as WAF normalization coverage evidence. Direct-versus-oniux comparison is used only for reputation and enforcement assessment; IP spoofing and proxy-chain source hiding are not implemented. Temporal APT profiles are bounded to short lab schedules and do not include source masking.

## Secret handling

- Module subprocesses receive a minimal environment allowlist rather than the operator's full environment.
- Proxy credentials, cloud credentials, NVIDIA keys, and supervisor state are not forwarded to scanner engines.
- Reports redact common authorization, cookie, token, password, API-key, JWT, AWS, GitHub, and NVIDIA credential forms.
- Raw output can still contain target-specific secrets. Artifact directories and files are restricted to the owner.
- Treat every generated artifact as sensitive even after report redaction.

## Resource controls

- Worker count: 1–4.
- Exact process-group timeouts and an oniux supervisor deadline.
- Per-file RLIMIT_FSIZE and disabled core dumps.
- Bounded DNS resolver subprocesses and monotonic HTTP/TLS budgets.
- Nmap XML: 64 MiB parser cap, no DTD/entity declarations.
- Nikto JSON: 32 MiB parser cap.
- Nuclei JSONL: 32 MiB and 1,000 inline finding caps; full data remains in the private artifact.

## Accepted analysis exceptions

Diagnostic TLS probes may retrieve a certificate without trusting it so SAN/CN, expiry, fingerprints, and self-signed candidates can be analyzed. This is explicitly marked as `not-verified`; a separate default-context handshake records actual chain verification. Custom SAST warnings for these two diagnostic calls are reviewed and accepted, not silently ignored. Semgrep suppressions are limited to HTTPS clients that use the default verifying SSL context and to the intentional owner-only report directory.

## Remaining trust considerations

Third-party scanners are complex independent network clients. Absolute paths and hashes provide execution provenance, not sandboxing. For high-assurance engagements, run the entire product in a dedicated VM or container and enforce egress firewall rules for approved endpoints. Oniux is experimental upstream software and should be updated and verified independently.

## Reporting a vulnerability

Do not include live credentials or sensitive target artifacts in a public issue. Provide a minimal synthetic reproduction, affected version/commit, impact, and suggested remediation. Rotate any accidentally disclosed credentials before sharing logs.
