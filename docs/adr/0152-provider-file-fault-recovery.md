# ADR 0152: Provider and private-file fault recovery

## Status

Accepted for `PQC-043C2A2C2B2C3B2B2B` with source 0.83.0. Controlled provider/file recovery is locally qualified.

## Decision

Inject the activation-success/ledger-failure crash window, then make exact provider status unavailable. The ledger must remain FILE_PUBLISHED until provider restoration permits exact reconciliation. Next cancel the provider for expiry and fail file deletion; the ledger must remain CLEANUP_REQUIRED/EXPIRED until restored deletion permits DELETED/CLOSED. No failure may become SUCCESS.

## Consequences

Database, provider and file recovery behavior is now directly exercised. A manual disposable private listener/form experience remains separate from these backend qualification claims.
