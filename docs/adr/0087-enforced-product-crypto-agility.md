# ADR 0087: Enforced product cryptographic agility

## Status

Accepted as a built governance and code-coverage foundation.

## Context

PQCScan already used algorithm-labelled content digests, a versioned hybrid result profile, custody interfaces, provider-neutral TLS lifecycle contracts, and closed provider adapters. Those seams were not represented by one complete inventory, and a new package could import cryptographic primitives without declaring its authority, compatibility, replacement, or downgrade plan. Some contracts, especially `certificate_sha384`, remain algorithm-specific compatibility schemas.

A universal runtime “crypto provider” would be unsafe: unrelated use cases have different canonicalization, key purpose, protocol, custody, replay, and migration rules. Crypto agility must not become tenant-selected negotiation or silent fallback.

## Decision

Add `internal/cryptoagility` as a versioned governance catalog, not a generic cryptographic execution layer. Each use case records:

- stable identity and purpose;
- product, protocol, deployment, or platform authority;
- server/provider/deployment/platform selection source;
- profile and schema binding;
- algorithms and issuance/compatibility state;
- owning replacement boundary;
- explicit migration plan;
- unknown-algorithm and fallback behavior; and
- production source files importing cryptographic implementations.

Catalog validation rejects missing migration/boundary data, tenant selection, non-closed fallback, unknown authority/state, duplicate algorithms/imports, invalid cryptographic dependencies, and unsafe source paths. A source gate parses non-test Go imports under `cmd`, `internal`, and `deploy`; every file and exact standard-crypto, `x/crypto`, or CIRCL import path must be allowlisted by a registered use case. `make test-governance` runs this gate.

Add `docs/CRYPTO_AGILITY.md` as the human contract and inventory. Strengthen the charter, repository guidance, workflow skill, threat model, traceability, backlog, and current architecture. Track remaining algorithm-specific migrations as `PQC-041` rather than describing the foundation as universal runtime replaceability.

No wire schema, stored record, active algorithm, key, provider adapter, posture decision, or production runtime behavior changes in this slice.

## Consequences

- New direct cryptographic dependencies cannot enter production Go code without an explicit governed inventory entry.
- Every registered use has a replacement and downgrade plan even when an external protocol currently fixes the algorithm.
- Provider-required RSA, HMAC, Git, OCI, and Sigstore profiles remain isolated and visible.
- Existing algorithm-specific schemas remain compatible but are now explicit migration debt.
- Non-Go cryptography in shell, infrastructure, and external tools remains covered by reviewed catalog entries and repository review, not the Go import parser alone.
- Runtime adapter work, schema v2 migrations, live provider qualification, and cryptographic deprecation operations remain separate executable slices.

## Rejected alternatives

- Permit arbitrary tenant- or environment-selected algorithm names.
- Add one generic crypto interface across unrelated trust boundaries.
- Replace algorithms in place without a new profile/schema identity.
- Treat provider-required algorithms as if PQCScan could unilaterally change them.
- Rely on documentation without an executable source-import gate.
