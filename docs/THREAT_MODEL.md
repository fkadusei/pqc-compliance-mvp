# MVP Threat Model

Primary assets are source code, cryptographic inventory, paths/snippets, policy integrity, and analyst trust. Adversaries include malicious repository content, compromised rule updates, an over-privileged CI job, and unintended report recipients.

| Threat | MVP control | Follow-up |
|---|---|---|
| Code execution from target | Read-only text scanning; no builds/imports | Sandbox workers |
| Secret/private-key exposure | Private keys out of scope; bounded evidence | Pre-reader denylist and canary tests |
| HTML/script injection | `html/template` contextual escaping | CSP for hosted UI |
| Path/symlink escape | Explicit root and skipped dirs | Canonical-root enforcement |
| Resource exhaustion | Scanner line cap and context contract | File/count/time budgets |
| False assurance | No findings/errors resolve GRAY | Coverage metrics and signed policy |
| SSRF from TLS scanner | Network scanner disabled | Allowlist, IP classification, egress policy |
| Rule supply-chain compromise | Rules embedded in binary | Signed bundles and audit trail |

Security review is required before enabling network scans or accepting untrusted repositories in a shared service.
