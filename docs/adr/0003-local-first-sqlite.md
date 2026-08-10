# ADR 0003: Local-first MVP and SQLite next

- Status: Accepted
- Date: 2026-08-08

The first slice writes local JSON/HTML and has no service dependency. SQLite was selected for scan history once persistence was needed because it preserves single-process deployment and enables migrations/querying. Version 0.15 implements the opt-in database with explicit retention controls; ADR 0019 records the implementation and data-governance decision. A storage boundary allows later PostgreSQL/service adoption.
