# High-Level Design

## Purpose and scope

The MVP inventories cryptography and produces explainable readiness signals. Repository, public-certificate, and explicit public TLS scanning are the first trustable vertical slices. Containers, CI/CD, cloud, and Kubernetes are later collectors sharing the same normalized model.

## System context and components

```mermaid
flowchart LR
  U["Developer / Security analyst"] --> CLI["pqcscan CLI"]
  A["Asset owner directory (future)"] -. ownership .-> CLI
  CLI --> O["Scan orchestrator"]
  O --> R["Repository scanner"]
  O --> C["Public certificate scanner"]
  O -. explicit command .-> T["TLS endpoint scanner"]
  DB["Versioned CryptoDB"] --> R
  R --> N["Normalized findings + CBOM"]
  C --> N
  T --> N
  N --> P["Deterministic policy engine"]
  P --> J["JSON report"]
  P --> H["Standalone HTML report"]
  P --> S["Optional SQLite history"]
  P -. authorized event .-> NTF["Notification service (future)"]
  NTF -. templated email .-> AO["Verified asset owner"]
```

The orchestrator selects scanners by target capability. Scanners produce observations, never final compliance claims. The policy engine maps normalized facts to status. Reporters are presentation-only.

## Data flow

1. The user explicitly supplies either a local repository path or an authorized TLS `host:port` target.
2. The repository scanner walks supported source files and skips dependencies/build metadata; the certificate scanner separately buffers only public PEM `CERTIFICATE` blocks and rejects ambiguous DER automatically.
3. The scanner records discovered, scanned, deliberately skipped, unsupported, and failed file counts.
4. Versioned CryptoDB rules produce bounded evidence and normalized findings.
5. The manifest collector separately inventories recognized declared cryptographic libraries as CBOM components; declarations never become algorithm-use findings.
6. A marker-only pre-reader reports private-key containers without collecting key bodies.
7. Findings are grouped into a component-level CBOM.
8. The policy engine evaluates RED/YELLOW/GREEN/GRAY with coverage as an input.
9. JSON and offline HTML are written locally. No telemetry occurs; network access exists only for the explicit TLS command.

TLS validates the exact host allowlist, resolves once, rejects any prohibited address, dials the validated address directly, and uses the requested name for SNI and certificate verification. Repository scans never invoke it.

## Trust boundaries

- **Untrusted target content:** file names and content cannot drive execution; HTML uses contextual escaping.
- **Scanner process / host:** the local process inherits user read access and must be run least-privileged.
- **Rules supply chain:** embedded rules are trusted build inputs; future remote bundles require signatures and rollback protection.
- **Network boundary:** no repository scan connects externally. TLS collection is a separate explicit command with exact allowlisting, pinned DNS, address classification, and bounded deadlines.
- **Output boundary:** reports can contain source snippets, paths, and owner data. Local artifacts use private permissions and atomic per-file publication; encrypted centralized storage remains an enterprise concern.
- **Ownership boundary:** owner names, teams, and emails are personal/directory data. The scanner only records them; future synchronization and email delivery require separate authorization and retention controls.

## Deployment assumptions

The MVP is a single static-ish Go CLI on a trusted analyst workstation or ephemeral CI runner. Results stay on local disk. There is no server, identity layer, multi-tenancy, remote database, or background agent. SQLite history is explicit and optional: JSON/HTML remain the default, while `--database` transactionally stores normalized facts and the immutable report snapshot. The comparison component reads two snapshots for the same asset and produces a derived JSON delta without mutating history.

## Security principles

- Inspect only private-key header markers, stop before body processing, and never persist key bodies or fingerprints; certificate collection is public metadata only.
- No execution of scanned code, dynamic imports, or implicit network access.
- Bound file sizes, evidence size, recursion scope, timeouts, and future network destinations.
- Default to GRAY when coverage is absent or incomplete; known vulnerable findings still resolve RED, while mixed classical/PQC inventory resolves YELLOW.
- Keep collection separate from policy and AI. Decisions must be reproducible and auditable.
- Treat suppressions as governed policy inputs with owner, justification, and expiry; preserve suppressed evidence and never suppress private-key findings.
- Minimize stored evidence, escape report content, and make rule versions visible.
- Keep notification delivery outside the scanner. Sending requires an authenticated actor, verified recipient, policy check, rate limit, approved template, delivery status, and immutable audit event.
- Model an assigned owner as a named person with a validated email. Record platform context and generate last-scanned timestamps inside the scanner rather than trusting caller-provided scan dates.

## MVP to enterprise

The CLI packages become reusable workers behind an authenticated control plane. Local orchestration evolves to queued jobs; embedded rules to signed governed bundles; JSON artifacts to SQLite and then a tenant-isolated service database; local outputs to signed attestations and APIs. New scanners remain plugins against the normalized contract. Enterprise capabilities add RBAC/SSO, audit, tenant isolation, KMS, collectors, scheduling, observability, and HA without moving compliance logic into generative AI.

## Current validation boundary

The v0.2 acceptance portfolio covers Python, Go, Java, JavaScript, C/OpenSSL, .NET, TLS configuration, classical/PQC coexistence, a no-crypto negative control, and private-key canaries. Pattern findings remain MEDIUM confidence and may include comments or descriptive strings. Portfolio success establishes regression coverage for these fixtures, not general semantic completeness.
