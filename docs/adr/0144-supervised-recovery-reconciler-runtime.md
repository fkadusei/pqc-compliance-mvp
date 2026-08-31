# ADR 0144: Supervised recovery reconciler runtime

## Status

Accepted and implemented for `PQC-043C2A2C2B2B2C` with source 0.75.0. The runtime is built and cloud-free tested; it is not yet composed into a private listener or production-qualified deployment.

## Context

ADR 0143 supplies safe one-cycle recovery reconciliation, but a process restart or temporary PostgreSQL, filesystem or provider failure could leave cleanup dependent on an operator manually invoking another cycle. The runtime must make progress automatically without turning operational diagnostics into a recovery-authority side channel or terminating permanently during the very outage it must repair.

## Decision

Add one provider-neutral supervisor around the existing `RunOnce(context.Context, time.Time)` contract. It executes once immediately, permits only one active cycle, polls within reviewed bounds after success and retries failures indefinitely with overflow-safe capped exponential backoff. A configured consecutive-failure threshold closes readiness; only a later successful cycle restores it. Cancellation has separate grace and abort bounds and produces a fixed timeout classification when an adapter ignores cancellation.

Readiness/status and lifecycle events contain only running/ready state, consecutive-failure count, UTC attempt/success times, fixed codes and next delay. They cannot carry organization, actor, account, request, path, capability, provider content or raw error text. The configured reconciler remains the only tenant authority. The supervisor accepts no dynamic authority and adds no network route.

## Consequences

Temporary dependencies can recover without process restart, while persistent failure remains visible and fail closed. A deliberately unresponsive adapter can outlive the supervisor's timeout in its own goroutine; every concrete adapter must therefore remain cancellation-aware and independently bounded. Private handler/listener composition, live dependency-outage qualification and deployable probe wiring remain separate slices.
