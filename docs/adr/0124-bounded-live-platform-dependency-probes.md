# ADR 0124: Bounded live platform dependency probes

## Status

Accepted and implemented for `PQC-046B2B2A`. Authenticated worker/collector freshness remains `PQC-046B2B2B`; no production qualification is claimed.

## Decision

The platform-operator administration projection uses only the operator-configured control-plane origin and existing bounded HTTP client. It calls public safe `/livez` and `/readyz` without a bearer, forbids redirects, accepts only exact JSON/media/status within 1 KiB, and uses closed health/reason states. Control-plane liveness and PostgreSQL readiness remain separate. If the control plane is unavailable, PostgreSQL is `UNKNOWN` with `DEPENDENCY_CHECK_BLOCKED`, not falsely unavailable.

The serving BFF reports itself healthy. Worker and collector remain `UNKNOWN` because no tenant-free authenticated freshness authority exists. Audit delivery and diagnostic logging remain unbuilt/not applicable. Platform output contains no organization, count, identifier, endpoint, error or customer evidence.

## Consequences

Platform operators receive useful live dependency health without tenant leakage or arbitrary probe authority. A provider endpoint cannot be selected by the browser. B2B2B must introduce a separately authenticated aggregate freshness contract before worker/collector states can change from unknown.
