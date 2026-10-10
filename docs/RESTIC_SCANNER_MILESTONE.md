# RESTIC-SCANNER-1: close the four measured source-detection gaps

Approved scope: 2026-10-10, frozen before implementation. Status: **built and
locally tested and independently accepted; publication requires final CI/protected merge**.
Final acceptance (2026-10-10): complete fixed implementation APPROVED at
`eeca5be…`; code-head CI `38083165881` passed. Documentation-only publication
remains gated on final CI/protected merge. No new development milestone is queued.
One flat milestone under PQC-052. No child slices or additional authority gates.
[Phase closeout](adr/0287-close-context-groundwork-and-freeze-restic-milestone.md).
[Implementation and limits](adr/0288-restic-four-family-source-evidence.md).

## Current result and local acceptance command

23/23 proposed API sites match in native/non-cgo scans; 36 baseline locations
remain, giving 59 findings. Coverage remains 544/540/four skipped, seven MD5 RED
and PQC GRAY. This is source-regression evidence with final scoped non-author
approval, not Go-wide accuracy or production qualification.

From the repository root, with Go, a native Go build toolchain and Node.js installed:

```sh
make restic-acceptance
```

It builds the actual CLI twice and scans the offline pinned selection twice per
build. A fresh private ignored directory contains four JSON/HTML report pairs,
companions and comparison.json/comparison.html. The before table uses the frozen
historical observations (not a rerun old binary); actual pre-tuning reports were
also retained locally. No restic build/dependency install, cloud or source fetch.
Do not upload these local artifacts. The final review verified the clean pinned
implementation head and distinguished interim runs from final evidence.

## User outcome

Run the local scanner against the existing pinned restic selection and obtain
JSON/HTML reports that represent the four missing crypto API families, retain
honest coverage/uncertainty, and explain the measured change from the baseline.
This is source detection, not execution, deployment attestation, exemption,
remediation or a restic security verdict.

## Frozen specimen and baseline

- Repository: restic/restic v0.19.0, commit
  `12875cc48ed34111f71fe94a24a47ad11660f3a4`.
- Existing offline fixture: `testdata/public_repositories/restic-v0.19.0-source/repo/`.
- Snapshot SHA-256:
  `9ef7da09962abf6a0753406df3a2d4018d5bbbda6daedf4db654f47f38d7d298`.
- Scope: the licensed **544-file selected text tree**, not the 1,350-blob upstream
  tree or deployed binary. Baseline: 540 scanned, four skipped, three intentional
  ignores, one manifest; 36 findings, seven classical-RED findings, PQC GRAY.
- Native and non-cgo observations and the eleven selected desired rows already
  exist separately in `internal/scanquality/testdata/restic_source_*.json`.
  Preserve these originals; eleven anchors are not a complete 41-site oracle.
- Frozen reviewer worksheets/decisions, raw local reports and private material
  remain outside GitHub. Only safe approved source-location expectations and
  aggregate comparisons may be published.

## Fixed implementation scope

| Family | Source admission | Required evidence, not inferred assurance |
| --- | --- | --- |
| scrypt | Exact unshadowed `golang.org/x/crypto/scrypt.Key` | Password-KDF request; literal safe numeric cost/length only when directly proved, otherwise unknown. Password/salt/key arguments stay opaque. |
| Poly1305 | Exact unshadowed `golang.org/x/crypto/poly1305.Sum` and `Verify` | Separate MAC-computation and MAC-verification source calls. No claim of runtime success, correct nonce/key handling or authenticated encryption. |
| SHA-256 | Exact unshadowed `crypto/sha256.New` and `Sum256` | Hash-construction versus direct hash-computation calls, not a fabricated stream finalization, runtime purpose or secure-use verdict. |
| OpenPGP | Exact unshadowed `golang.org/x/crypto/openpgp.CheckArmoredDetachedSignature` | Detached-signature verification request; underlying signature/hash/key strength stays unknown unless separately source-proved. No key or signature body inspection. |

Includes import aliases, shadowing/arity/malformed-input denial, safe call
identity and existing detector/rule/matrix interpretation versioning. No
installing restic dependencies, executing restic, fetching targets during tests
or adding target-selected algorithms/providers. Minimal source fixtures may
exercise edge cases of these four APIs only, not add a fifth family.

The four gaps are fixed; the exact location denominator must be frozen **before
detector tuning**. Compare source calls with the retained review ledger and
record disagreements. For example, a literal source sweep exposes more SHA-256
calls (including test/helper construction calls) than the review's eight-site
runtime headline. Do not silently treat eight, eleven, 36 or 41 as interchangeable
denominators. One direct owned API call is one expected source site; constructors
and computations remain distinct, and existing AES/CTR/RNG sites are regression
controls, not new gaps. This reconciliation is part of this milestone, not a
new branch of review gates. Add a separate expected-site ledger; never rewrite
the earlier oracle to match detector output.

## Acceptance checklist — all required, no nested milestones

1. Freeze a source-location ledger for the four API families in the unchanged
   selection before tuning, with explicit supported/unsupported forms and
   counting rules; preserve original expectations/observations and disagreements.
2. Both parser builds detect every supported ledger site with the correct
   algorithm/operation/confidence and no unexplained extra finding. Each unsupported
   form must be explicit; an unsupported required site is **not a completed gap**.
3. Preserve the 36 baseline finding locations/semantics, except any explicitly
   reviewed correction; no silent removal, deduplication or false-positive tuning.
4. Negative fixtures cover aliases/lookalikes/shadowing/comments/strings,
   same-line distinct calls, malformed/oversized inputs and private-material
   canaries. Canary values/raw key/password/salt/signature arguments enter neither
   findings, JSON, HTML nor error output; bounds and cancellation stay enforced.
5. Run the real CLI/engine twice per build. Findings and coverage identities must
   agree across native/non-cgo and repeated runs (document non-semantic time/run
   fields). Preserve the 544-file selection and coverage accounting; no target
   execution/network access. Unexpected coverage changes block completion.
6. Supply a single documented cloud-free acceptance command that builds/runs
   both scanner modes and creates private local JSON, HTML and before/after
   tables. This command is a deliverable, **not an existing command claimed here**.
   Explain observed/detected/missed/extra sites and exclusions, not merely totals.
7. Run affected scanner/detector/rule/policy/CLI/report and safety regressions,
   native/non-cgo quality gates, affected vet/build, governance/whitespace and
   proportional resource tests. Run and record a bounded Go-detector fuzz target
   plus existing private-material fuzz; retain failures and rerun fixes honestly.
   Skipped/partial/cancelled CI or fuzz is not success; historical C11 is not a
   pass for changed detector code. Any campaign claim needs its exact completed run.
8. Keep the seven genuine MD5 observations, including test-file calls, visible.
   Source-role labels provide context only: no automatic production discount,
   suppression, exemption or GREEN. Registered organization policy is not action
   authority. New observations cannot claim runtime use/build selection/purpose
   or make incomplete evidence GREEN.
9. Deliver **one final non-author review package** for the complete fixed diff,
   expected ledger, observed results, disagreements, safety tests and residual
   limits. Disclose prior reviewer exposure and static versus executed evidence;
   this familiar specimen is not a fresh blind holdout. Resolve required findings
   within the same milestone; no serial family-by-family review ceremonies.
10. Final required CI/reviews pass without overrides, docs/matrix/traceability
    agree, and the consolidated milestone is delivered. Stop: no automatic C12
    restart, new detector family, new application or production-qualification claim.

Several commits or fixes are permitted inside one delivery branch. The milestone
is not done until this checklist passes; partial results are partial, not a new
alphabetic child milestone. If a required site is infeasible within the fixed
scope, report that blocker and ask for an explicit scope decision—do not recursively
expand prerequisites or quietly count the family complete.

## Explicitly excluded / separately deferred

TLS configuration and InsecureSkipVerify policy; build-tag/deployed-artifact
attestation; purpose authority/test-file exemptions; generalized MAC/dataflow;
new languages/repositories/cloud adapters; graph/AI work; policy activation;
source-context producer/hosted report 1.7/job 1.3; one-use creation ceremony,
action receipts, authorization writes and remediation; fleet/load/Windows
runtime and enterprise production qualification. Existing deny guards and
all earlier activation conditions remain binding if that work is reopened.

## Closeout artifact

A plain-language summary of what improved, what remains unknown, exact matched
and missing/extra source sites, repeatability/coverage, test/fuzz evidence and
the final review disposition. A passing tuned public specimen does not prove
Go-wide accuracy, whole-repository safety, zero vulnerabilities or production
readiness. The fixed scope remains unchanged; implementation and local validation
do not complete final review, final CI or production qualification.
