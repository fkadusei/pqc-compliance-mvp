# ADR 0026: Reusable scan engine and side-effect boundaries

**Status:** Accepted
**Date:** 2026-08-10

## Context

Repository and TLS orchestration originally lived in `internal/app` beside CLI flags, filesystem output, and SQLite persistence. A future managed worker, outbound connector, or CI adapter must run exactly the same collection, suppression, policy, and report-construction logic without invoking a CLI or inheriting local publication behavior. Duplicating that pipeline would allow readiness semantics to drift between deployment modes.

## Decision

Create `internal/engine` as the shared, publication-independent orchestration layer. It selects and invokes injected scanners, aggregates findings, CBOM components, coverage, and structured collection errors, loads and applies repository suppressions, calls the deterministic policy evaluator, builds summaries and plain-language conclusions, and returns normalized report schema 1.4.0.

Inject the clock, scanner implementations, and suppression loader. The production constructor loads the embedded CryptoDB and installs repository, manifest, public-certificate, and TLS collectors. The explicit constructor supports deterministic tests and future workers using immutable rules/policy inputs.

Keep authority and side effects outside the engine. The CLI remains responsible for flag and owner validation, local path authorization, output replacement, JSON/HTML publication, and optional SQLite history. Future workers remain responsible for job authorization, immutable repository acquisition, isolation, evidence transport policy, result authentication, and envelope submission. The engine never clones, writes reports, opens history, sends email, or accepts browser-supplied credentials.

Context cancellation is terminal. Scanner-reported collection failures remain structured report errors so partial observations are auditable and policy prevents false GREEN. A single injected UTC timestamp populates both report generation and asset last-scanned fields.

## Consequences

CLI and future workers can share one deterministic inventory pipeline, and engine tests can compare complete report values without time or filesystem nondeterminism. Local-first use remains unchanged, report schema and policy semantics remain stable, and transport/persistence concerns cannot silently alter readiness.

The engine currently receives validated worker-local targets and asset metadata rather than `ScanJob` directly. A later adapter must bind `internal/execution` contracts to isolated acquisition and authenticated result submission; extraction does not itself solve leases, replay, tenant authorization, or signed rules.

## Alternatives considered

- **Invoke the CLI from workers:** preserves one path but couples workers to flag parsing, local files, console output, and SQLite concerns.
- **Duplicate orchestration in each deployment mode:** initially simple but makes policy/report drift likely and multiplies security review.
- **Move cloning, persistence, and reporting into the engine:** convenient for one runtime but mixes authority boundaries and prevents portable, testable adapters.
