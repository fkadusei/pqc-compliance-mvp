# ADR 0143: Recovery issuance coordinator reconciliation

## Status

Accepted and implemented for `PQC-043C2A2C2B2B2` with source 0.74.0. Coordinator, concrete managed-local activation status/cancel, PostgreSQL ledger/open listing and one-cycle reconciliation are built and tested; long-running supervision remains next.

## Decision

The ledger stores only the purpose-labelled capability digest. Coordinator order is ledger authorization, exclusive file publication, FILE_PUBLISHED, provider activation, RECOVERY_ACTIVATED. Activation exposes exact NOT_ACTIVE/EXACT/CONFLICT status and idempotent cancellation. Restart at FILE_PUBLISHED advances when exact activation already succeeded, cleans when not active, and stops on conflict. Expired active recovery is canceled before cleanup/deletion/EXPIRED closure. Retrieved issuance is deleted before SUCCESS closure.

## Consequences

A supervised bounded retry/backoff loop and handler lifecycle integration remain before handlers ship.
