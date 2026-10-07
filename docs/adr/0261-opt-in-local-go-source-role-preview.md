# ADR 0261: Keep Go test-source roles in an opt-in local preview

Date: 2026-10-07
Status: accepted for PQC-052B2G6C2 local evaluation

## Context

Independent review of the pinned restic v0.19.0 source selection found seven real MD5 calls, three in `*_test.go` files. All seven are valid detections, but a finding in a Go test file is not automatically a production remediation action. Conversely, a production-looking filename does not prove execution or purpose. The current report 1.5/1.6 and its deterministic posture are signed, stored and consumed by hosted services. Adding an unreviewed role or action-count field there would create a compatibility and policy boundary.

Under standard Go tooling, files ending in `_test.go` are used by `go test` and are not part of a normal package build ([Go command documentation](https://pkg.go.dev/cmd/go), [testing documentation](https://pkg.go.dev/testing)). This filename is a useful, narrow source-role fact, not proof of any particular deployed binary, build tags, generated code, vendoring or runtime call path.

## Decision

The local repository CLI accepts explicit `--source-roles`. After the ordinary deterministic scan and any selected-policy evaluation, it emits versioned `source-roles.json` beside the existing reports. Only a repository/code finding from a versioned Go AST detector, with a safe root-relative `*_test.go` location, receives `GO_TEST_SOURCE` with basis `GO_AST_TEST_FILE_SUFFIX`. Every other finding is `UNRESOLVED` with basis `BUILD_CONTEXT_UNPROVEN`, including debug-looking paths. The option never reads target content beyond the existing scan and cannot be enabled by target text.

The companion contains report-version/time metadata (not a cryptographic binding), total and per-role counts, at most 512 sorted finding-ID/path/line entries and a withheld count for unsafe or excess entries. It rejects malformed IDs, unsafe paths, forged role/basis pairs, duplicate or unordered entries and inconsistent counts. The atomic file is private (`0600`). Local HTML shows the role and a link only for opt-in scans, with explicit non-exemption wording. An ordinary overwrite refuses a stale companion; opt-in overwrite is explicit.

Role pointers in the Go model use `json:"-"`. Neither the signed report JSON, SQLite/history, hosted worker, API, import, policy result nor RED/YELLOW/GREEN/GRAY logic changes. Findings and classical RED counts are deliberately preserved. The preview is not an independently approved production action list and must not be uploaded as a signed result.

## Consequences and next gates

The pinned restic CLI scan remains 36 findings and classical RED count 7. Eighteen findings have a Go test-file basis; eighteen remain unresolved. The three reviewed test-only MD5 calls are visibly labeled, while the four cloud-protocol MD5 calls remain detected and unresolved for deployment/purpose adjudication. This is a local, bounded disclosure aid, not a scanner accuracy, runtime or production qualification.

Before action counts can change, define a versioned signed finding-context contract, explicit production/build evidence, non-author review of purpose, deterministic policy semantics and compatibility/migration tests across hosted consumers. Test-only, debug-only and protocol-required are different dimensions. Even an approved non-production role must not silently remove the finding or produce GREEN from incomplete coverage. Hosted path disclosure remains a separate authorization/privacy decision.
