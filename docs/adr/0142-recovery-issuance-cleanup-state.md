# ADR 0142: Recovery issuance cleanup state

## Status

Accepted and implemented for `PQC-043C2A2C2B2B1` with source 0.73.0.

## Decision

AUTHORIZED, FILE_PUBLISHED or RECOVERY_ACTIVATED may enter `CLEANUP_REQUIRED`; only verified deletion may advance to DELETED and then CLOSED with FAILED or EXPIRED. Direct failure/expiry closure is invalid. Migration 039 adds the state to the ledger. This makes compensation and expiry cleanup explicit before coordinator implementation.

## Consequences

The next coordinator can never declare failed/expired closure while a capability file may remain.
