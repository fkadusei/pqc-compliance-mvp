# ADR 0122: Register operational cryptographic sources

## Status

Accepted and implemented with crypto-agility catalog schema 1.1.0.

## Context

The enforced catalog mapped Go source files to exact cryptographic imports, but a protected local launcher now invokes OpenSSL to generate evaluation browser TLS material and a random internal bearer. Treating the shell file as a Go source failed the catalog safely. Leaving operational cryptography outside the catalog would contradict the product-wide crypto-agility invariant.

## Decision

Catalog 1.1.0 adds `OperationalSources` separately from compiled `SourceFiles`/`CryptoImports`. Operational paths are repository-relative, non-traversing, non-symlink regular files, deduplicated, defensively copied and bound to an existing use-case profile, authority, algorithms, replacement boundary and migration plan. The closed path registry permits shell files only under `scripts/` and TypeScript/TSX browser sources only under an application `web/apps/*/src/` tree. It rejects other roots and file types. Operational sources do not widen the Go import allowlist.

`scripts/start-local-web.sh` is registered under `browser-transport` profile `browser-tls13-x509-v1`. Its ECDSA P-384/SHA-384 generation is evaluation-only, non-user-selectable and replaceable only through that deployment profile. The 256-bit OpenSSL random bearer implements the existing static evaluation authority and does not become a new posture or tenant-selected algorithm.

ADR 0174 registers the private provider-administration client's `crypto.randomUUID()` call under the existing `secure-randomness` profile. It creates only non-secret idempotency request IDs. The platform Web Crypto implementation is the fixed authority, absence or a noncanonical result fails closed, and the browser cannot select or fall back to another algorithm.

## Consequences

The source gate now covers reviewed non-Go cryptographic operations without pretending they are compiled imports. New operational tooling must be registered explicitly and pass path/existence/defensive-copy governance. Test-only certificate fixtures remain qualification inputs rather than deployable operational sources. Production packaging still requires approved custody and certificate issuance rather than extending the local generator.
