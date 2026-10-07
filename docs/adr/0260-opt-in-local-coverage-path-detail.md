# ADR 0260: Expose bounded skipped-file identities only in a local opt-in companion

Date: 2026-10-06
Status: accepted for PQC-052B2G6C2 local evaluation path

## Context

The independently reviewed restic source selection exposed a decision-grade coverage problem: a report had accurate skipped/ignored counts but no file identities, so its 544/540/4/3 arithmetic required separate checkout and implementation reconstruction. Administrators need to explain which files were deferred or intentionally ignored. However the existing report 1.5/1.6 schemas are signed, persisted, policy-compatible and consumed by hosted workers, imports and dashboards. Target-controlled paths may contain customer structure or secret-looking text. Adding raw paths to those contracts without authorization, disclosure controls and a migration would broaden a trust boundary.

## Decision

Add an explicit `pqcscan scan --coverage-paths` local CLI option. Only this flag sets the repository scanner's bounded path-capture request. The scanner records files already counted as skipped: manifest candidates, intentionally ignored files and public-certificate candidates. It never opens a file for this metadata, does not treat a manifest candidate as successfully analyzed, and never changes existing coverage counts, findings or deterministic posture.

The output is a separate version-1.0.0 `coverage-paths.json` beside local JSON/HTML. It contains only conservative root-relative ASCII paths of at most 192 bytes, closed reason kinds, the total skipped/ignored counts, and a withheld count. Unsafe, secret-looking or beyond-256 names are withheld without disclosing a hash or raw name. The writer revalidates strict schema, sorted unique safe paths, enum reasons, capacity and count conservation; writes atomically with mode `0600`; and refuses an existing sidecar unless the operator explicitly chose overwrite. Ordinary overwrite without the flag refuses a stale sidecar. The offline HTML links to the companion only when this opt-in capture exists and never embeds its paths.

The detail is a non-serialized in-memory field (`json:"-"`) and is discarded by engine routing unless capture was requested. It is absent from signed report JSON, SQLite history, imported evidence, hosted worker results, API projections and TLS reports. The local CLI prints an explicit separation label. The existing report schema, signatures, policy version/logic, database and tenant authority remain unchanged. A later hosted path-disclosure contract needs its own versioned signed schema, tenant/role authorization, retention and compatibility design rather than reusing this local companion.

## Consequences and next gates

For the pinned restic source, the local companion names `LICENSE`, root/nested `README.md` and `go.mod` and reconciles four skipped/three intentionally ignored with zero withheld. It does not claim semantic completeness or decide whether a weak algorithm in a test/debug path is a production action. Withheld names keep aggregate counts visible but the companion's path list incomplete. The caller must avoid uploading or distributing this optional local file as if it were a signed result. The next bounded slice is source-role/purpose evidence and deterministic action-count treatment, with adversarial filename/build-context review; only then consider hosted coverage-path disclosure under a separate contract.
