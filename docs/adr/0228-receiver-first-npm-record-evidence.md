# ADR 0228: Receiver-first npm record evidence contract

Date: 2026-09-29
Status: accepted; PQC-052D2C1 built and locally tested

## Context

ADR 0227's exact npm comparison is a local preview. Copying that JSON into existing report 1.5 would be ambiguous: older receivers reject unknown model fields, current workers emit 1.5, and a lockfile is target-controlled rather than proof of installed packages. A new field must be versioned, signed as part of the whole report, constrained at acceptance and kept separate from policy posture.

## Decision

Add receive-only report schema 1.6 with a required `npm_reconciliation` object for one repository-root `package.json`/`package-lock.json` pair. Schema 1.4/1.5 forbid the object and remain readable. The new object has a fixed 1.0 schema, `NATIVE_REPOSITORY_ROOT_PAIR` mode, `TARGET_CONTROLLED_RECORDS` evidence label, exact source basenames and at most 256 sorted unique safe direct claims. It carries only requested/root/top-level recorded versions, exact top-level slot, a count of other recorded versions and a fixed match/conflict/unknown reason. No registry URL, integrity string, install script, local absolute path, raw source, arbitrary metadata or private-key marker is allowed.

The report validator requires at least two successfully analyzed manifests, checks the claim state/field relationship and corroborates direct requests, recorded versions and distinct-version counts against the same report's minimized root CBOM entries. This cannot independently prove the root name or top-level slot because the CBOM intentionally loses those details. A validly signed runner can still assert a forged but internally consistent target-controlled pair; the signature authenticates the runner statement, not npm installation or runtime use. The field never changes the deterministic PQC/classical/policy assessment.

Only hybrid-signed policy-bound result 1.1 may carry report 1.6, and only a receiver explicitly listing report 1.6 in compatibility may accept it. The organization policy profile must also list 1.6. The hosted evaluator binds its decision to the canonical entire report digest and the receiver recomputes that decision. Legacy result/job paths cannot downgrade into the new evidence. Existing worker/engine emission remains report 1.5, and the dashboard does not project this new field. No database migration or new route is needed: the existing immutable accepted envelope and report-schema-version column can retain a compatible 1.6 result.

## Rollout and remaining work

Deploy receiver and compatibility/policy support before enabling any producer. `PQC-052D2C2` must build a bounded repository-root producer, explicitly advertise and gate report-1.6 capability in the job/lease, and exercise signed PostgreSQL acceptance with real synthetic scans. No worker may silently add the field or fall back to 1.5 when a new job requires it. `PQC-052D2C3` may add an authorized minimized dashboard/UI projection only after accepted-result provenance and role/tenant checks are qualified. Range/workspace/peer resolution, installed-state attestation and customer qualification remain separate.
