# ADR 0125: Authenticated aggregate workload freshness

## Status

Accepted and implemented for `PQC-046B2B2B` with administration status schema 1.2.0 and source 0.61.0. This is built and Docker-PostgreSQL locally qualified; no production qualification is claimed.

## Decision

Successful authenticated runner and repository-collector control-plane operations are the workload heartbeat authority. Authentication derives organization, workload type and workload identity; request bodies cannot select them. Failed, unauthenticated and wrong-role operations do not update freshness. The API rate-limits heartbeat attempts in a bounded 4,096-entry cache, caps each best-effort write at one second and never changes the workload operation result when freshness persistence fails.

Migration 032 stores only organization-scoped component type, authenticated component identity and server receipt time under forced RLS. A fixed `SECURITY DEFINER` function with a pinned `pg_catalog` search path returns only the latest worker and collector receipt times across the deployment. It returns no organization, identity, count, job, target, repository, evidence, secret, credential or raw error. The runtime role receives only table `SELECT`/`INSERT`/`UPDATE` plus function execution and cannot delete or truncate heartbeat state.

A distinct tenant-free `platform-health-reader` bearer credential calls one fixed read-only route. It cannot carry an organization or any other role, and organization credentials cannot call the route. The BFF never accepts a browser-selected endpoint or credential, refuses redirects, caps the exact response at 2 KiB, requires a snapshot no more than 30 seconds old and independently recomputes the fixed ten-minute labels from timestamps. Replayed or substituted `FRESH` labels fail closed. The ordinary local launcher generates the organization and platform credentials independently and never prints either.

Freshness schema 1.0.0 has only `FRESH`, `STALE` and `UNKNOWN`. The current fixed freshness window is ten minutes. Administration schema 1.2.0 maps fresh to healthy, stale to unavailable, never-observed to unknown, and an unavailable authority to dependency-blocked/unknown. A fresh aggregate proves that at least one authenticated workload of that type contacted the control plane recently; it is not a replica-count, desired-capacity or complete-fleet-health claim.

## Consequences

Platform operators can now distinguish recent worker/collector availability from stale or absent evidence without gaining tenant access. API or PostgreSQL loss blocks the freshness read rather than manufacturing an outage or healthy state. PostgreSQL is the shared authority across API/BFF replicas, while the bounded per-process write throttle is only an optimization.

Production profiles still require delegated non-static platform identity, approved workload enrollment/revocation telemetry, HA/outage/load/clock evidence, desired-capacity authority if replica completeness is needed, and independent approval. Audit delivery and diagnostic logging health remain unbuilt.
