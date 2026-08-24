# ADR 0032: Worker acquisition, key-custody, and durable outbox boundary

## Status

Accepted

## Context

The control plane can issue immutable repository jobs and atomically accept lease-bound hybrid results, but those contracts alone do not safely execute a scan. A worker must keep browser input, provider credentials, untrusted source content, private signing keys, and the control-plane API in separate trust domains. ML-DSA signatures are randomized, so recreating a signature after an uncertain upload would also violate the exact-object idempotency rule selected in ADR 0031.

## Decision

Add `internal/worker` as an orchestration boundary around the reusable engine. A runner first retries one exact signed object from its durable outbox, then requests a lease using its ordered `ML-DSA-65+Ed25519-v1` public-key references. For a new repository lease it:

1. validates the authoritative job, lease, mode, runner, deadline, and signer pair;
2. passes only the governed integration, repository, ref, and immutable commit to a provider adapter;
3. materializes the source into a worker-owned private ephemeral directory and rejects identity substitution or a symlink root;
4. runs the existing deterministic engine and removes the source workspace before result signing or network upload;
5. applies the job's metadata-only or bounded evidence policy;
6. validates the result envelope against the original job;
7. signs through an injected key-custody interface;
8. durably stores the complete signed submission before upload; and
9. deletes it only after validating the authoritative acceptance receipt.

The HTTP adapter requires HTTPS except for an explicit loopback-development exception, uses a bounded timeout and response size, rejects redirects so bearer credentials cannot be forwarded, and strictly decodes JSON. The local file outbox uses a private directory, `0600` regular files, bounded strict schemas, identity-derived names, file sync, and atomic rename. It stores signatures and reports, never private keys. An outbox directory has one worker-process owner.

Provider credentials remain behind `RepositorySource`; job documents cannot carry a clone URL, credential, or local path. Private keys remain behind `HybridSigner`. `MemoryHybridSigner` is only a development/test adapter; production implementations require non-exportable KMS, HSM, Vault, or platform-keystore custody.

## Consequences

- Target source is deleted before signing and publication, reducing the interval in which credentials, source, and report transport coexist.
- A network failure cannot cause the worker to re-sign randomized ML-DSA claims under an existing idempotency key.
- Managed, customer-connector, and CI runners can share the orchestration contract while supplying different target, identity, key-custody, and storage adapters.
- Corrupt, public, symlinked, oversized, or identity-mismatched outbox entries fail closed instead of being uploaded or deleted indirectly.
- The package is an executable-in-tests foundation, not yet a production process. A deployable runner loop, provider integration resolver, workload identity/mTLS, non-exportable signer, sandbox/resource controls, heartbeat/cancellation/failure reporting, observability, and packaging remain required.

## Subsequent refinement

ADR 0092 requires every issued provider token to be cleaned before scanning begins. ADR 0093 moves provider cleanup into the isolated broker and adds append-only secret-free AUTHORIZED/ISSUED/CLEANUP_CONFIRMED state plus cross-lease repository quarantine. The signed-result outbox remains credential-free. Crash-time active revocation after token loss remains impossible without a separately approved encrypted broker-custody boundary.

## Alternatives rejected

- **Clone a browser-supplied URL:** bypasses asset governance and creates SSRF and credential-confusion risks.
- **Run scanning in the API process:** exposes the control plane to untrusted repository content and scanner resource exhaustion.
- **Re-sign on every retry:** randomized ML-DSA changes the signed object and conflicts with exact idempotency.
- **Store private keys in the outbox or PostgreSQL:** collapses the key-custody boundary and increases compromise impact.
- **Call provider CLIs with long-lived environment credentials from core orchestration:** couples authority to process state and makes least-privilege auditing provider-specific.
