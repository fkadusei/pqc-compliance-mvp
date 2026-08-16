# ADR 0061: Scheduled discovery visibility lifecycle

- **Status:** Accepted
- **Date:** 2026-08-15

## Context

Authenticated repository events and governed dispatch now provide an immutable observation-to-job path, but the control plane previously had no deterministic way to say that expected evidence had aged, stopped arriving, or was intentionally retired. Treating silence as healthy would violate the project charter. Treating silence as proof that an asset disappeared would also be unsafe because a provider outage, collector failure, or incomplete scope can produce the same symptom.

The organization administrator must control expected collection frequency and scope without gaining a way to make uncertain evidence GREEN. Retirement must be a distinct authority decision rather than a timer side effect.

## Decision

PQCScan adds an append-only lifecycle configuration per governed repository asset. Each contiguous immutable version binds one exact authenticated integration and operator-owned scope ID to a bounded cadence, stale threshold, and later missing-evidence threshold. The current governed dispatch configuration must already authorize the same integration. Configuration does not grant network, credential, policy, or scan authority.

A pure evaluator uses only server-governed UTC time, the immutable configuration record, the latest verified normalized observation, and the prior verified lifecycle event. It produces the closed visibility states `AWAITING`, `CURRENT`, `STALE`, or `MISSING`. `MISSING` means that expected evidence is missing; it is not a claim that the governed asset no longer exists. Missing, stale, awaiting, failed, or otherwise incomplete visibility cannot produce GREEN and does not erase previous findings.

`RETIRED` is never scheduled or provider-controlled. It requires an authenticated organization administrator, a unique request ID, an effective time no later than server time, and one closed reason code: `DECOMMISSIONED`, `DUPLICATE`, or `REPLACED`. Retirement is terminal in this slice. Exact historical delivery replay remains readable, but new observations, later lifecycle configurations, and dispatch of pending pre-retirement intents fail closed.

Migration 018 stores only validated configuration and lifecycle metadata with SHA3-384 identities, organization-bearing keys, forced row-level security, and INSERT/SELECT-only runtime grants. Transitions are append-only and actor-audited. Provider bodies, signatures, credentials, URLs, source code, findings, raw errors, and private keys have no fields.

The evaluation API reconciles one due tenant asset at a time. It is administrator-authenticated for controlled local evaluation. A production scheduler/controller, authenticated operational telemetry, distributed coordination, and approved collectors remain separate qualification work.

## Consequences

- Administrators can set different bounded schedules for different governed assets while tenant and target authority remain server derived.
- A new observation can restore `CURRENT` after `STALE` or `MISSING`; it cannot reactivate `RETIRED`.
- Silence reduces visibility confidence and remains operationally actionable without changing cryptographic findings or posture.
- Append-only configuration and events retain the history needed for dashboards, future owner notifications, and audit.
- An autonomous production controller and broader collector fleet are not claimed by this decision.

## Rejected alternatives

- Marking an asset safe or deleting its findings when it stops reporting.
- Automatically retiring an asset after a timeout.
- Letting provider payloads choose schedule, scope, tenant, owner, or retirement.
- Storing one mutable current-state row without transition history.
- Accepting arbitrary retirement text or provider error strings.
- Coupling lifecycle state directly to RED, YELLOW, GREEN, or GRAY policy output.
