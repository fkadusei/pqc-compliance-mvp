# ADR 0145: Private production-local recovery handler contract

## Status

Accepted and implemented for `PQC-043C2A2C2B2C1` with source 0.76.0. The handler and coordinator workflow contract are built and cloud-free tested. Durable production adapters, route registration, a private listener and browser/PostgreSQL qualification remain planned.

## Context

The production-managed local provider, recovery state, private file handoff, coordinator and supervisor are built, but exposing them through the evaluation-local BFF would violate no-fallback and private-administration boundaries. A browser must never select organization, actor, target, lifecycle versions, provider, handoff, request identity or route authority. Recovery begin needs an authenticated administrator and current-password step-up, while completion is capability-authenticated and must never return the bearer.

## Decision

Add a separate private-only handler with exactly two fixed POST routes. Construction requires an HTTPS origin, one through four concurrent calls, a production-class one-use form authority and the exact `local-managed` production session authority. Begin accepts only form token and current password. It validates exact same-origin form transport, session and CSRF cookies, session-key/form binding, current administrator role and versions, distinct server-authored target/version and current-password proof before sending a body-free `BeginRequest` into the coordinator workflow.

Completion accepts only form token, private-file bearer, new password and confirmation. Organization, stable recovery and deterministic completion request IDs, account, canonical username and recovery-pending versions come only from the consumed server intent. The opaque bearer and password are JSON-excluded, bounded, cleared/destroyed and never returned. Provider completion must return the exact account in an allowed post-recovery state before the workflow marks RETRIEVED, verifies file deletion and closes SUCCESS. Failures return fixed classifications without raw details.

No route is registered by this decision. The form/session/authority interfaces reject evaluation-class or substituted session providers and remain explicit extension points for the next forced-RLS production adapters.

## Consequences

The browser contract and crash-consistent workflow can be tested without weakening production selection or creating a development fallback. This slice alone is not an executable production login or recovery path. `PQC-043C2A2C2B2C2` must add durable one-use form and recovery-authority persistence, exact managed-local session/current-password authorization, private-profile-only registration, restart/replay qualification and body-free audit before disposable browser qualification.
