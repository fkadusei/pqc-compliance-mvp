# ADR 0199: Separated web listener foundation

- **Status:** Accepted and built/local
- **Date:** 2026-09-13
- **Slice:** `PQC-043C2B4D1`

## Context

PQCScan serves ordinary users and privileged administrators under different network and identity policies. A path check inside one externally reachable listener would not establish that separation. The production-provider operation boundary from ADR 0198 also must remain mandatory for every provider-management request when it is placed behind a real listener.

The complete B4D outcome additionally needs approved production authentication-intent and external token custody plus deployable composition. Those custody adapters are not available in this sub-slice and must not be implied by listener code.

## Decision

Add a provider-neutral `internal/webdelivery` pair that owns two independently bound direct-TLS HTTP servers:

- the public listener admits the `production_user` identity profile and cannot route `/admin` or legacy private local-auth paths;
- the private listener admits the `production_admin` identity profile and cannot route public `/v1` or user LDAP-login paths;
- the addresses, HTTPS origins, listener identities and leaf certificates must differ;
- each listener requires TLS 1.3, an explicit certificate, bounded header/full-read/write/idle/shutdown timeouts and exact Host authority;
- forwarded identity, tenant, role and proxy headers are rejected because D1 is a direct-listener boundary;
- cookies belonging to the other plane are rejected before downstream code;
- every recognized provider-management route on the private listener is forced through the exact production-class `ProductionProviderBoundary` for the same origin and organization;
- both sockets bind before either begins service, loss of either listener shuts down the pair, and cancellation performs bounded graceful shutdown.

The listener pair consumes already-constructed handlers and TLS configurations. It does not read files, mint sessions, resolve credentials, select providers, infer tenants, terminate a reverse-proxy chain or calculate cryptographic posture.

## Security consequences

Public/private separation is now an executable routing and transport invariant rather than documentation alone. Direct TLS and exact Host checks prevent ambient proxy headers from becoming authority. Distinct certificates reduce accidental plane convergence. Unknown or mixed profiles, sources, routes, cookies and TLS configurations fail closed with generic responses.

TLS private-key custody remains outside the pair and no private material is persisted or logged. The existing registered `browser-tls13-x509-v1` cryptographic-use profile remains authoritative; D1 adds no algorithm selection or fallback.

## Limitations and follow-up

This is **built and locally exercised**, not a released listener process or production qualification. It deliberately does not provide:

- `PQC-043C2B4D2`: durable, one-use production authentication-intent custody;
- `PQC-043C2B4D3`: external provider token/session custody with rotation and revocation;
- `PQC-043C2B4D4`: deployable joined composition, gateway/direct-listener profile selection, operational readiness and live qualification.

Gateway and load-balancer deployments must later terminate into an independently authenticated, explicitly modeled adapter; they cannot send identity or tenant authority through the headers rejected by this direct profile. B4E retains native-browser, HA, load, outage, rollover and live-provider evidence.

## Validation

Race-enabled tests use real loopback TCP listeners and distinct ephemeral ECDSA P-384 test certificates to exercise positive public/private delivery, provider-boundary admission, route/cookie/header/Host isolation, TLS 1.2 rejection, unsafe construction, listener failure and bounded shutdown. The test private keys exist only in process memory and are never written or printed.
