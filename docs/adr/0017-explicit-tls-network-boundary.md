# ADR 0017: Explicit deny-first TLS network boundary

- Status: accepted
- Date: 2026-08-09

## Decision

TLS inventory uses a separate `pqcscan tls` command requiring an explicit `host:port` and exact hostname allowlist. The scanner resolves once, rejects prohibited addresses, attempts validated IPs directly within one shared deadline, enables SNI and certificate verification, and applies a maximum 30-second deadline. Repository scans cannot trigger this scanner.

## Rationale

Network scanning changes the trust boundary and creates SSRF and unauthorized-probing risk. An explicit command and narrow target contract make authorization visible, testable, and suitable for later enforcement by an authenticated control plane.

## Consequences

The local MVP scans public endpoints only. Private infrastructure requires a future controlled collector with separate policy. Application allowlisting must be combined with an egress firewall in service deployments.
