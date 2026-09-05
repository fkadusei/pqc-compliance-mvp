# ADR 0172: Exact migration-065 upgrade compatibility

## Status

Accepted for B3D2 prerequisite hardening. Browser mutations remain unfinished.

## Context

Migration 064 permits explicit rollback to managed-local while retaining an external provider as the previous target. Original migration 065 fills every previous-source value with `INSTALLED_MANAGED_LOCAL` and immediately adds a constraint that rejects those existing external targets. A later migration cannot repair an upgrade that fails before reaching it.

## Decision

Amend migration 065 to classify existing non-local previous-provider IDs as `EXTERNAL_CANDIDATE` before adding its constraint. No authority, version, provider selection, receipt or timestamp changes. Normal triggers and tenant protections are not disabled. Migration executes transactionally under the existing migration lock.

Allow only the exact original recorded SHA-256 checksum paired with the exact amended embedded checksum for this exact migration name. Preserve the historical checksum and skip execution on a database where the original succeeded; its final constraint already guarantees correct source classification. Reject all other mismatches, including a future edit to the amended body. This is a bounded compatibility exception, not a general checksum bypass or migration-rewrite mechanism.

Qualification must cover pre-065 rollback data, the original failure, successful amended backfill, already-applied original checksum, repeat execution and unknown checksum rejection. No customer database or migration history is reset to test this.

## Consequences

Fresh and upgraded installations converge on the same schema and constraints. Historical successful installations keep their recorded checksum. Any further migration change requires a new reviewed migration or explicit compatibility decision. The existing registered migration-integrity SHA-256 use is unchanged; no new cryptographic algorithm is introduced.
