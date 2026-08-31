# ADR 0141: Recovery issuance ledger

## Status

Accepted and implemented for `PQC-043C2A2C2B2A` with source 0.72.0. The bearer-free state machine and forced-RLS ledger are built and disposable-PostgreSQL exercised. Filesystem/provider coordination and reconciliation remain next.

## Decision

Recovery handoff uses `AUTHORIZED → FILE_PUBLISHED → RECOVERY_ACTIVATED → RETRIEVED → DELETED → CLOSED`. Organization, request and account identity are immutable; versions increase by one; exact replay is safe; skips/backward changes fail. Only CLOSED carries SUCCESS/FAILED/EXPIRED outcome. PostgreSQL stores current authority plus append-only transition events, expiry and no bearer/path. Runtime grants are INSERT/SELECT plus exact state/version/outcome/time columns under forced RLS.

## Consequences

`PQC-043C2A2C2B2B` will coordinate file publication, provider activation, compensation, startup orphan reconciliation, retrieval acknowledgment and deletion through this ledger before handlers are registered.
