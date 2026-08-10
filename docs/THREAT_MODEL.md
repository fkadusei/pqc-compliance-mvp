# MVP Threat Model

Primary assets are source code, cryptographic inventory, paths/snippets, policy integrity, and analyst trust. Adversaries include malicious repository content, compromised rule updates, an over-privileged CI job, and unintended report recipients.

| Threat | MVP control | Follow-up |
|---|---|---|
| Code execution from target | Read-only text scanning; no builds/imports | Sandbox workers |
| Secret/private-key exposure | PEM marker-first scanning; opaque key containers classified without opening; bounded evidence and canary tests | Entropy-aware redaction and centralized secret policy |
| HTML/script injection | `html/template` contextual escaping | CSP for hosted UI |
| Path/symlink escape | Explicit root and skipped dirs | Canonical-root enforcement |
| Resource exhaustion | File/target byte caps, binary rejection, allocation regression test, bounded CI fuzzing | Worker memory/time quotas |
| False assurance | No findings/errors resolve GRAY | Coverage metrics and signed policy |
| Permanent or abusive exception | Strict versioned suppressions require owner, justification, and non-expired date; private-key findings bypass suppression | Authenticated approval workflow and immutable audit log |
| SSRF from TLS scanner | Separate explicit command, exact host allowlist, pinned DNS, prohibited-range rejection, raw TLS with no redirects | Egress firewall and authorized target registry |
| Private key parsed as certificate input | Certificate scanner buffers/parses only `CERTIFICATE` PEM blocks and rejects all ambiguous automatic DER input | Streaming PEM fuzzing, safety suite, and report canaries |
| Rule supply-chain compromise | Rules embedded in binary | Signed bundles and audit trail |
| SQLite history disclosure | Opt-in local database, `0600` database/WAL/shared-memory modes, newly created directories use `0700`, private-key bodies are never stored | OS encryption, managed secrets classification, backup policy, service-layer authorization |
| History silently rewritten | Immutable scan rows include full report and point-in-time owner/platform snapshot; duplicate scan IDs are rejected | Signed reports and append-only centralized audit storage |
| Unbounded history retention | No background collection; explicit `history prune` accepts age and per-asset count controls | Organization retention schedules and automated audited deletion |
| Malicious or misleading manifest | Canonical-root enforcement, 2 MiB cap, no dependency installation/resolution, structured parse errors fail closed; declarations are CBOM-only | Sandboxed lockfile resolver and signed package intelligence |
| Private-key body read by certificate inventory | Bounded streaming PEM collector accumulates and decodes only `CERTIFICATE` blocks; DER fails closed without reads | Dedicated authorized DER certificate command if operationally required |
| Report disclosure or partial replacement | `0700` output directory, `0600` artifacts, temporary-file sync and atomic rename, explicit overwrite permission | Encrypted artifact store and signed report bundles |

Security review is required before enabling network scans or accepting untrusted repositories in a shared service.
