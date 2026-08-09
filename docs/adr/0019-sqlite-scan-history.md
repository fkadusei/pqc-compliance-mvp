# ADR 0019: Opt-in SQLite scan history

## Status

Accepted for v0.15.0.

## Decision

Use the pure-Go `modernc.org/sqlite` driver behind `internal/storage/sqlite`. Persistence remains opt-in through `--database`; normal scans continue to emit JSON and HTML without creating a database. Versioned embedded migrations create normalized asset, scan, finding, and component tables. Every scan also retains the complete report JSON and an immutable snapshot of its asset owner and platform metadata.

Retention is never implicit. Operators use `history prune` with an age, a maximum scan count per asset, or both. SQLite foreign keys enforce child cleanup. New databases use restrictive file permissions, and callers must place databases in access-controlled directories.

## Consequences

The MVP gains queryable local history without a service dependency or cgo requirement. Owner email and evidence become durable local data, so database access, backups, retention, and disposal require governance. SQLite is appropriate for a single local process; concurrent fleet collection, tenant isolation, remote access, RBAC, and high availability remain enterprise control-plane concerns.
