# ADR 0143: Recovery issuance coordinator reconciliation

## Status

Accepted and implemented for `PQC-043C2A2C2B2B2A` with source 0.74.0. Coordinator and activation-status reconciliation contracts are built/cloud-free tested; concrete provider adapter and open-record polling remain next.

## Decision

The ledger stores only the purpose-labelled capability digest. Coordinator order is ledger authorization, exclusive file publication, FILE_PUBLISHED, provider activation, RECOVERY_ACTIVATED. Activation exposes exact NOT_ACTIVE/EXACT/CONFLICT status and idempotent cancellation. Restart at FILE_PUBLISHED advances when exact activation already succeeded, cleans when not active, and stops on conflict. Expired active recovery is canceled before cleanup/deletion/EXPIRED closure. Retrieved issuance is deleted before SUCCESS closure.

## Consequences

The provider adapter must implement exact status/cancel and the PostgreSQL ledger adapter must list open records before handlers ship.
