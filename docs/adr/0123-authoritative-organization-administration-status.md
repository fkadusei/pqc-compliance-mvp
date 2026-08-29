# ADR 0123: Authoritative organization administration status

## Status

Accepted and implemented for `PQC-046B2B1` with administration status schema 1.1.0. Live platform dependency health remains `PQC-046B2B2`; no production qualification is claimed.

## Decision

One organization-admin-only control-plane read constructs status from a repeatable-read forced-RLS transaction. It reports only whether a current enabled non-retired integration exists, a current non-retired schedule exists, any immutable policy profile is registered, and audit persistence is queryable. It returns no counts, identifiers, policy activation claim, target, owner, evidence, secret reference, endpoint or raw error.

Schema 1.1.0 adds `GOVERNED_CONFIGURATION_PRESENT` and `NO_GOVERNED_CONFIGURATION`. Present configuration remains health `UNKNOWN`; absence is `NOT_CONFIGURED`/`NOT_APPLICABLE`. A successful audit-table read may report audit persistence healthy, but does not imply external audit delivery.

The evaluation Go BFF calls the exact control-plane route with its existing organization-bound server credential, refuses redirects and malformed/oversized/substituted responses, revalidates tenant/scope/schema, and overlays only its operator-owned identity-profile configuration version. Platform-operator status remains the B2A static projection until B2B2.

## Consequences

Organization administrators now see real governed presence/absence instead of generic unknown state. PostgreSQL and the control plane remain final tenant authority; the browser cannot select tenant or data source. Registration is not activation, configured is not healthy, and no administrative mutation is introduced.
