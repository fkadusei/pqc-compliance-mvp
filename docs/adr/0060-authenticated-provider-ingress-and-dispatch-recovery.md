# ADR 0060: Authenticated provider ingress and bounded dispatch recovery

- **Status:** Accepted
- **Date:** 2026-08-15

## Context

The durable discovery and governed-dispatch foundations accepted normalized observations but did not expose a provider HTTP boundary or retain a closed recovery history when unexpected dispatch infrastructure failures occurred. A public webhook boundary must not trust tenant, integration, asset, repository, policy, execution, or time authority from the provider body. It must also resist replay, signature downgrade, payload ambiguity, resource exhaustion, tenant quota theft, and secret leakage. Dispatch failures need bounded recovery without mutating immutable intents or persisting raw errors.

## Decision

PQCScan adds a provider-neutral HTTP ingress with a GitHub adapter. The route identifier selects operator-owned configuration. GitHub deliveries require an exact `X-Hub-Signature-256` HMAC-SHA-256 over the received bytes, a bounded delivery identity, the `push` event type, unique JSON keys, and an exact installation/repository mapping. Organization, integration, governed asset, and internal repository identity come only from that mapping. The server receive time is the observation time; provider-controlled timestamps are not accepted.

The ingress limits bodies to 64 KiB, bounds concurrent requests, applies a fixed-window tenant/integration quota only after successful authentication, and emits fixed response codes and aggregate counters. Raw bodies and signatures are memory-only and are zeroed after processing. The development adapter loads secrets only from a strict private non-symlink file; production secret custody and rotation remain a separate qualification requirement.

Unexpected dispatcher failures append only `DISPATCH_INTERNAL_ERROR` attempts. A closed recovery policy uses deterministic capped exponential backoff. Before the next scheduled time an intent is ineligible. The final bounded attempt atomically creates one immutable `DEAD_LETTERED` outcome with `DISPATCH_RETRY_EXHAUSTED`. Attempts and outcomes use forced row-level security and INSERT/SELECT-only runtime grants. Provider data, raw database errors, credentials, source, and private keys have no recovery field.

## Consequences

- Authenticated provider events can reach the existing normalized observation transaction without gaining job authority.
- Invalid signatures cannot consume a tenant's authenticated rate quota.
- Operator-visible recovery history is deterministic, tenant isolated, bounded, immutable, and secret safe.
- Rate state is process local in this slice; distributed quota enforcement and authenticated production metrics remain required.
- GitHub App webhook secret rotation and custody are evaluation-only until backed by an approved KMS/HSM/Vault or secret-management integration.
- Migration 017 and its PostgreSQL integration lifecycle must pass in the disposable host environment before this slice is locally qualified.

## Rejected alternatives

- Trusting tenant or repository identity from webhook JSON.
- Accepting legacy SHA-1 webhook signatures or ambiguous duplicate JSON keys.
- Rate limiting before authentication, which lets invalid traffic spend tenant quota.
- Persisting raw webhook bodies, signatures, secrets, or database error strings.
- Updating intent rows with retry state or retrying forever.
- Randomized backoff that makes audit/recovery assertions non-deterministic.
