# ADR 0263: Define source context before enabling a signed producer

Date: 2026-10-07
Status: accepted for PQC-052B2G6C3 receiver-first contract; production issuance disabled

## Context

ADR 0261 labels exact Go test-file findings in a private local companion. That
file is not signed, persisted or a production-action decision. Restic review
confirmed three MD5 calls in Go test files and four cloud-protocol MD5 calls;
all seven are real detections. A filename does not prove the deployed build,
execution or cryptographic purpose, and the existing report 1.5/1.6 is shared
by workers, hybrid signatures, PostgreSQL acceptance, policy, imports and
dashboards. Copying local labels into either old version would launder an
unreviewed field through a signed contract.

## Decision

Define receive-first report schema **1.7.0** with a required version-1.0.0
`source_context` object. It is disjoint from the npm-root-pair report 1.6
capability; composition needs a future explicitly reviewed version. Older
report versions forbid `source_context`. Every version rejects ungoverned
per-finding `source_role` and `action_applicability` fields.

The new object contains only report finding IDs, fixed source-role/basis
labels, finding and conservative unresolved/withheld counts, plus fixed
`UNVERIFIED` build-selection and purpose states. It contains no second copy
of a path, source excerpt, key body, purpose claim, deployment identity or
production action count. Only a repository/code finding from a numbered Go
AST detector with a safe root-relative `*_test.go` location and positive line
can receive `GO_TEST_SOURCE`. A report receiver rederives the canonical
lexicographically first at most 512 eligible IDs from the report's own
findings. All other findings and eligible entries beyond the cap remain
unresolved. Duplicate/invalid finding IDs, forged roles, changed counts,
order, basis, build/purpose assertions and wrong asset types fail closed.

The report-1.7 standalone validator additionally rejects duplicate JSON
keys, invalid UTF-8, multiple JSON values, excessive nesting/tokens and
bodies over 16 MiB. The shared local source-role parser uses the same
duplicate-aware algorithm with its smaller existing budget. A bounded fuzz
target for report-1.7 JSON joins local and weekly/manual CI, bringing that
campaign to fifteen targets and nine minutes of requested fuzz time under
its twenty-minute cap. Report assessment,
quantum/classical/standards status, findings and action counts are unchanged.
The engine and CLI continue to emit report 1.5 (and governed npm jobs 1.6).
No existing job, lease, result envelope, policy profile or hosted receiver is
allowed to accept report 1.7 yet; the result validator explicitly rejects it.

## Trust and rollout consequences

This is a schema and validator foundation, **not an operationally signed
result** or proof of a production build. If a future authorized runner signs
1.7 bytes, the signature will authenticate its report assertion, not verify
that the target path accurately represents deployed code. A target or runner
can still misstate source location; such a label cannot suppress a finding,
lower RED, make incomplete coverage GREEN or decide remediation priority.

Before enabling a producer or hosted acceptance, independently review the
exact role/build/purpose answer keys and policy semantics; add an explicit
job/lease capability and compatible policy/result versions; bind all new
bytes into hybrid signing and the policy evidence digest; test old/new runner
and receiver downgrade/refusal, exact retry, tenant/asset/commit isolation,
storage/dashboard disclosure, rollback and migration. Only then can a
separate deterministic production-action proposal be considered. The local
coverage-path companion and hosted path-disclosure contract remain separate.
