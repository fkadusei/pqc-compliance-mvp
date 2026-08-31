# ADR 0132: Production-managed local password foundation

## Status

Accepted and implemented for `PQC-043C2A2A` with source 0.63.0. The verifier and screening foundation is built and cloud-free tested. It is not yet connected to production persistence, bootstrap, browser routes, sessions, recovery, account administration or a qualified blocklist distribution process.

## Decision

Production-managed local identity uses the new `internal/identityprovider/localmanaged` package. It does not import, wrap, rename or fall back to the evaluation `localpassword` adapter. Verifier schema 1.0.0 uses algorithm label `argon2id-rfc9106-production-v1`: Argon2id with 64 MiB memory, three iterations, four lanes, a fresh 128-bit OS-CSPRNG salt and a 256-bit verifier. This is RFC 9106's second recommended profile. Parameters are exact; substitution and downgrade fail closed. Expensive operations require an explicit one-to-four-operation concurrency ceiling.

The password policy follows NIST SP 800-63B-4 for a single factor: 15–128 Unicode code points, NFC normalization, at least 64 characters permitted, spaces and symbols accepted, no composition rules, no periodic-rotation behavior in this component and full-value verification. Establishment requires an immutable exact-match blocklist snapshot containing common, expected and compromised values. Snapshot entries are bounded, normalized, unique and content-bound with algorithm-labelled SHA3-384. The verifier record binds the exact policy version and blocklist version/content digest. The username, the service-prefixed username and reviewed snapshot entries are blocked. Screening failure is distinct for safe user guidance; authentication mismatch remains a boolean and must be mapped to a generic public error by the future provider.

Password bodies remain owned redacted memory values and are explicitly destroyed by callers. They never enter configuration, records, blocklist descriptors, errors or formatters. Verifier material is also redacted by formatting. The package has no tenant, role, listener, network, storage, session, bootstrap, recovery or audit authority.

## Consequences

The product now has a separate replaceable production password cryptographic boundary, but no executable production login exists. A future governed blocklist source must provide and qualify an adequate reviewed snapshot; this repository does not ship a small default list and never silently bypasses screening. The next slice, `PQC-043C2A2B`, adds forced-RLS named account lifecycle, throttling, session/revocation, recovery and immutable audit around this service. `PQC-043C2A3` remains responsible for staged proof and atomic production activation.

An optional server-side pepper/keyed post-hash step remains a separate future custody decision. It cannot be added implicitly because it changes cryptographic profile, deployment secret custody and migration behavior.
