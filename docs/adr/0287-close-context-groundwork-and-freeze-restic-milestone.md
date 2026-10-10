# ADR 0287: Close context groundwork and return to a fixed scanner milestone

Date: 2026-10-10
Status: user-approved scope and prioritization; documentation only

## Decision

Close the **source-context / action-authority groundwork development phase**
at PR #258. This is an administrative phase closeout, not completion of C12B,
hosted report-1.7 activation, production-action authority or production qualification.
No more nested slices. Preserve all code, reviewed safeguards, earlier ADRs,
frozen numbered diagrams and restricted reviewer records.

PR #258 final head `92b89353c93bd4bd0e332a36526819a4eabf77ba` passed CI
run `38060480452`: required test, browser and three parser-platform jobs SUCCESS;
fuzz SKIPPED, not passed. Current strict main protection, reviews/conversations
and mergeability were checked. Scoped non-author static approval covers code head
`72e33be7…`; its follow-up is documentation only. Squash merge without overrides:
`b4e64eda69e42d3c259c150d61776e18d7c8faa8`, 2026-10-10.
Main was synchronized and clean before the documentation closeout branch.

## Why stop here

Useful current-path parser/suppression/compatibility/least-privilege hardening
and local signature/receipt/regression/fuzz evidence are retained. Much of the
later work is intentionally dormant and non-issuing. Continuing to subdivide
future authorization would not repair the independently measured scanner misses.
The user explicitly approved ending this chain and returning to scanner outcomes.

## Deferred, not completed or waived

The unchecked C12B parents and remaining C4/C6/C7/C8/C10–C12 activation/rollout
conditions remain unresolved security obligations. One-use creation/selection,
immutable authenticated provenance, active policy/operator approval, deployed-
build/purpose evidence, action receipt/replay/rollback and authorized write
composition require a separately authorized future milestone. They are **not
prerequisites to the cloud-free scanner repair** while those features stay off.
Keep report 1.7/job 1.3 hosted denial, no-product-caller guards, suppression closure,
tenant isolation, signature/receipt validation and current creation-role controls.
No migration, binary, schema, grant or production caller changes in this closeout.

## One next milestone

[RESTIC-SCANNER-1](../RESTIC_SCANNER_MILESTONE.md) is the only immediate scanner
milestone: four fixed source API families (scrypt, Poly1305, SHA-256, OpenPGP)
in the existing licensed pinned restic selection, safe fixtures, repeatable
local JSON/HTML and before/after measurements, proportional regression/parity/
bounded fuzz, one final non-author review and normal CI delivery. No child IDs.
Its acceptance checklist is frozen before implementation. Ledger reconciliation
and review corrections happen inside that milestone; new families, TLS,
authority features and qualifications cannot quietly enter it. Scope expansion
or an infeasible required item requires a user decision, not another nested slice.

## Completion language

Groundwork phase: **closed at built/locally tested, non-issuing scope**.
Production activation: **deferred and incomplete**.
RESTIC-SCANNER-1: **planned**, no detector improvement claimed today.
The eventual milestone closes only when its fixed acceptance checklist passes;
the earlier specimen, static review or skipped PR fuzz cannot qualify new code.
