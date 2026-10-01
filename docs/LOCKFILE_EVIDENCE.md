# Local scanner checks and npm lockfile evidence

## D2B exact request/record preview

D2C1 added receive-only report 1.6; D2C2 lets an organization administrator explicitly request it for a native repository root pair through governed job 1.2. Ordinary CLI/worker jobs still emit 1.5. A compatible runner signs the minimized comparison with the full report, and D2C3 projects at most 100 safe claims into authorized latest asset detail with explicit target-controlled and truncated labels. History is not included. An absent or unsafe pair fails the requested job without a 1.5 fallback. A range, workspace or contradiction is retained as UNKNOWN/CONFLICT with incomplete scan evidence, never silently treated as installed or GREEN. [ADRs 0228](adr/0228-receiver-first-npm-record-evidence.md), [0229](adr/0229-governed-npm-root-pair-producer.md) and [0230](adr/0230-minimized-npm-dashboard-projection.md) define the boundary.

From the project root, build the CLI and compare the paired synthetic files without installing or running their contents:

```bash
make build
./bin/pqcscan npm-reconcile --manifest testdata/repositories/npm-lockfile-evidence/package.json --lock testdata/repositories/npm-lockfile-evidence/package-lock.json
```

Expected: `LOCAL_PAIR_PREVIEW`, `UNVERIFIED_LOCAL_FILES`, and `jose` with `UNKNOWN` / `REQUEST_RANGE_NOT_EVALUATED`. The safe top-level recorded version is `6.0.0`, and one distinct nested version is counted. `^6.0.0` is not an exact pinned request, so even this apparently compatible record is not promoted to a match. An exact pin matching both the lockfile root request and top-level slot can yield `MATCHED_ROOT_RECORD`; contradictions yield `CONFLICT`; absent or unsupported evidence stays `UNKNOWN`. These are comparison states, **not** PQC/classical posture colors or installed-state proof. This local CLI preview is not itself uploaded or shown in the dashboard; only a separately governed accepted job-1.2/report-1.6 comparison can appear there. See [ADR 0227](adr/0227-local-npm-request-lock-reconciliation.md).

Dedicated check: `go test ./internal/scanner/manifest ./internal/app -run NPMReconcile`. The command reads bounded local regular files only and writes JSON to standard output. Do not supply private keys or sensitive manifests; no private key should be ingested.

## D2A direct-manifest hardening

`package.json` now uses the same bounded duplicate-aware JSON discipline as the D1 lockfile parser. Only exact dependency-section keys provide recognized crypto-library declarations. Duplicate/case-confusing keys, wrong types, overlapping recognized scopes and unsafe opaque requested versions fail that manifest with explicit failed coverage; no partial direct records are emitted. This is safer input projection, **not** requested/locked reconciliation. The separate CBOM direct and lock records still do not prove installed state or algorithm use. See [ADR 0226](adr/0226-strict-npm-direct-manifest-projection.md).

Local focused tests: `go test ./internal/scanner/manifest ./internal/supportmatrix`. Native and non-cgo `make test-scanner-quality` retain the same measured answers, with only support matrix 1.7.0 changing. Use a new output directory for each manual scan; a malformed file produces a fixed error and prevents complete coverage rather than yielding a partial crypto declaration.

## Test the previous scanner checkpoint

From the project root:

```bash
make test-scanner-quality
```

This runs the native/fallback corpus plus bounded wrapper and transport checks. Passing means the recorded expectations and known limitations match; it does not establish full language qualification.

For the previous scanner-to-React acceptance, use `make test-real-scan-dashboard` after loading the protected PostgreSQL test environment. See [the C3 checkpoint](SCANNER_ACCEPTANCE_CHECKPOINT.md) for setup links and its evaluation/component-test limits. It does not start a persistent dashboard or provide a login URL.

## Inspect the new D1 fixture manually

The synthetic fixture contains a real source-code pattern plus requested and recorded dependency versions. Do not install its dependencies or run its source; it is intended only for scanning.

```bash
./bin/pqcscan scan --output pqcscan-output/manual-lockfile testdata/repositories/npm-lockfile-evidence
```

Open `pqcscan-output/manual-lockfile/report.html`. Use a different output directory if you want to preserve an earlier report there. No history database is selected by this command.

Expected: one source RSA finding with a 2048-bit key, PQC RED, and separate CBOM entries for requested `jose ^6.0.0` and recorded `jose 5.9.0`/`6.0.0`. The two recorded versions are not collapsed into a chosen version. They do not assert that jose was installed, loaded or used by the source file. Classical/standards results assess the observed RSA call, not those library versions.

## What D1 supports

For privacy, recognized direct-manifest dependencies using opaque URL/path/alias version references or unsafe name/scope forms now fail coverage instead of exposing those values. Registry constraints remain declarations. This intentional compatibility change does not mean every rejected reference is malicious; safe source-reference support is future work.

- package-lock.json v2/v3 package-table records in supported node_modules layouts, including scoped and nested names.
- `crypto-library-lock-entry` distinguishes recorded versions from `crypto-library-dependency` direct declarations.
- `lockfile`, `lockfile:dev`, `lockfile:optional`, and combinations retain recorded flags without claiming an installed runtime scope.
- Download URLs, integrity strings and script fields are omitted; nothing is fetched or executed.
- Unsupported/ambiguous files fail manifest coverage. A workspace/link or old lockfile format can therefore yield incomplete coverage; that is a collector limitation, not proof of a vulnerable application.

The ordinary scanner retains the source file path but not individual installation slots. Its CBOM still does not select an installed version or verify download integrity/origin or build dependency relationships. D2B's separate local preview preserves root/top-level provenance; D2C2 carries that safe comparison only in an explicitly governed signed report. Broader graph semantics remain separate. Full limits and decisions are in [ADR 0216](adr/0216-npm-lockfile-recorded-evidence.md), [ADR 0226](adr/0226-strict-npm-direct-manifest-projection.md), [ADR 0227](adr/0227-local-npm-request-lock-reconciliation.md), [ADR 0228](adr/0228-receiver-first-npm-record-evidence.md) and [ADR 0229](adr/0229-governed-npm-root-pair-producer.md).

Dedicated tests: `go test ./internal/scanner/manifest`. The general 39-case quality corpus is unchanged; its new npm-lock profile remains `not-exercised` there rather than claiming an accuracy measurement from separate parser tests.
