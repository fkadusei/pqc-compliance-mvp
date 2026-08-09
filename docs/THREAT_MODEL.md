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
| Private key parsed as certificate input | Certificate scanner only parses `CERTIFICATE` PEM blocks and rejects marker-bearing DER fallback | PEM/DER safety suite and report canaries |
| Rule supply-chain compromise | Rules embedded in binary | Signed bundles and audit trail |
| SQLite history disclosure | Opt-in local database, `0600` database mode, newly created directories use `0700`, private-key bodies are never stored | OS encryption, managed secrets classification, backup policy, service-layer authorization |
| History silently rewritten | Immutable scan rows include full report and point-in-time owner/platform snapshot; duplicate scan IDs are rejected | Signed reports and append-only centralized audit storage |
| Unbounded history retention | No background collection; explicit `history prune` accepts age and per-asset count controls | Organization retention schedules and automated audited deletion |

Security review is required before enabling network scans or accepting untrusted repositories in a shared service.
