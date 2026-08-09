# ADR 0003: Local-first MVP and SQLite next

- Status: Accepted
- Date: 2026-08-08

The first slice writes local JSON/HTML and has no service dependency. SQLite is selected for scan history once persistence is needed because it preserves single-process deployment and enables migrations/querying. A storage interface will allow later PostgreSQL/service adoption. We defer SQLite now to avoid storing sensitive source evidence before retention controls exist.
