# ADR 0016: Parse only public certificates

- Status: superseded in v0.17.0 by ADR 0021; the original DER fallback below is retained as historical context and is no longer implemented
- Date: 2026-08-09

## Decision

Use Go's `crypto/x509` parser for local PEM/DER public-certificate inventory. Only PEM blocks with the exact type `CERTIFICATE` enter the parser. DER fallback is attempted only when the input contains no private-key marker. Raw certificate bytes and private-key data are never persisted in findings.

## Rationale

The standard library is memory-safe, maintained with Go, and avoids executing OpenSSL subprocesses or adding parser dependencies. Separating certificate parsing from repository marker detection makes the private-key trust boundary explicit and testable.

## Consequences

The MVP inventories public-key type and size/curve, signature algorithm, subject, issuer, and validity. Chain position and negotiated TLS behavior are deferred to the explicit endpoint scanner. Unsupported or malformed certificate files produce no cryptographic claim.
