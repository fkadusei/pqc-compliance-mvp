# ADR 0121: Role-scoped administration status projection

## Status

Accepted and implemented for `PQC-046B2A`. The strict projection contract, authenticated BFF route and evaluation startup-snapshot adapter are built. PostgreSQL-backed organization inventory and live dependency probes remain `PQC-046B2B`; no production qualification is claimed.

## Decision

Administration status uses schema 1.0.0 with separate `ORGANIZATION_ADMINISTRATION` and `PLATFORM_OPERATIONS` scopes. The BFF derives scope from the current server-governed role; request query/body cannot select it. Organization status binds the current tenant. Platform status contains no organization identifier or customer posture/evidence.

Exactly seven ordered records use closed area, configuration-state, health-state and reason-code vocabularies plus an optional bounded version and UTC observation time. `CONFIGURED` does not imply `HEALTHY`. A configured item without an authoritative live probe is `UNKNOWN`; an unbuilt capability is `NOT_CONFIGURED`/`NOT_APPLICABLE`. Free-form messages, counts, names, endpoints, secret references, credentials, raw errors and configuration JSON are prohibited.

The first adapter is evaluation-only and reports a startup-safe manifest. It marks only the currently serving web BFF healthy. Governed integrations, schedules, policies, workers and collectors remain unknown until B2B connects exact authoritative readers. Production cannot select the evaluation adapter.

## Consequences

The server-rendered `/admin` page and `GET /v1/administration/status` can now show honest bounded status without introducing mutation or secret custody. Reader adapters are replaceable and independently selected. Reader absence, invalid snapshots, tenant/scope substitution or dependency errors fail to a generic unavailable response and never manufacture health.
