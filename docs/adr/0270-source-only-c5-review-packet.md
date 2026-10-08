# ADR 0270: Prepare source-only C5 context adjudication without granting authority

Date: 2026-10-08
Status: accepted for PQC-052B2G6C3 C5A packet preparation; C5 decision pending

## Context

Report 1.7 can record exact Go test-file source evidence, but its
`build_selection` and `purpose` values remain `UNVERIFIED`. A filename,
signed runner assertion or earlier scan cannot prove which binary an
organization deploys or why a cryptographic operation is used. The
independent restic Stage 1/2 review already established real sites,
misses, three test-only MD5 calls and four cloud-protocol MD5 calls, but
was not a separate C5 build-selection/purpose adjudication. Its reviewer
has seen earlier answer keys and observations, so a new restic C5 review
cannot honestly be called blind.

## Decision

Add a test-only source packet for the existing licensed restic v0.19.0
544-file sparse selection. `make scanner-c5-context-packet` first reuses
the catalog's marker-safe per-file byte verification, then writes one
private `0600` JSON inventory under ignored `pqcscan-output/`. The packet
contains only pinned repository/commit/snapshot identity, bounded source
file path/mode/size/hash records, scope, generic review questions and an
explicit prior-exposure disclosure requirement. It has no selected site
answers, scanner findings, purpose/build labels, key body or posture
decision. Ordinary tests validate the source and packet without writing
an output file; the explicit Make target opts into local publication.

The reviewer should inspect this packet and the pinned source tree first,
then freeze a source-only worksheet outside Git. It should distinguish
direct operations, source role, build-tag/test/debug/release context,
source-evidenced purpose, selected-build unknowns and deployment/runtime
unknowns with exact file:line support and stated prior exposure. Only
after freezing should the reviewer compare the original author anchors,
scanner observations and report-1.7 candidate behavior, recording
agreements, disagreements and corrections separately. A reviewer who saw
earlier restic Stage 2 must disclose that exposure; this is an independent
**addendum**, not a fresh blind accuracy holdout.

## Boundaries and follow-up

No scanner, source-context model, report schema, policy, job, lease,
signature, hosted receiver or action count changes. Report 1.7 still
emits no signed operational result and still fixes build/purpose to
`UNVERIFIED`; source-role evidence cannot suppress a finding or lower RED.
The packet is a reproducible review input, not reviewer approval or
production qualification. Its public 544-file selection is not the full
upstream 1,350-blob tree, a customer build or deployed binary. New
independent application/build variants are still needed for general
accuracy and production-action semantics. C5B must receive and adjudicate
the frozen worksheet before C6 hybrid evidence binding or any hosted
activation is considered.

## Independent review disposition

A non-author reviewer supplied an **APPROVE** verdict for PR #242's C5A
packet preparation at exact head
`7da9b77e4d7bb0f802d47b3c700c63d765381048` (2026-10-08), relayed
by the project owner. No separate reviewer-authored PR decision file was
supplied. The restricted local C5 source-only worksheet, SHA-256
`73be3faf7ad2789b38e64339f4e699341635c95194d7b3f0bfc6721e57bfb510`,
records the packet identity, 544-file verification, explicit prior
exposure and executed-versus-inspected source-review scope; it remains
outside Git and is **not** itself the PR verdict record.
The reviewer approved the generator's no-answer/no-observation boundary,
not source-role/build/purpose semantics or production action. Required
PR CI is a separate current-head gate. The frozen worksheet is ready for
a separate C5B comparison; no answer file or scanner report was reopened
for its source-only freeze. No C5 semantic or production approval follows.
