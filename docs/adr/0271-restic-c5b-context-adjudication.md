# ADR 0271: Admit bounded restic C5 context review without action authority

Date: 2026-10-08
Status: accepted for PQC-052B2G6C3 C5B on the pinned restic selection only

## Context and evidence

ADR 0270 prepared a source-only packet for 544 pinned public restic v0.19.0
files. A non-author reviewer with disclosed prior restic Stage 1/2 exposure
froze a C5 source-only worksheet, then a separate C5B Stage 2 comparison.
This is an independent **addendum**, not a fresh blind holdout or a proof
of any customer build. Both restricted records remain outside Git:

- Worksheet SHA-256:
  `73be3faf7ad2789b38e64339f4e699341635c95194d7b3f0bfc6721e57bfb510`.
- C5B decision SHA-256:
  `e4d52de18ae844981f02747ac61b90a483c32d526a59bb98bc560a2f9c14643e`.
- Six **grouped** pre-scan author anchors SHA-256:
  `db68cf61ff34b5b2947d9626ba693127e52978a25cf8041f037b80957f7b2a85`.
- Native/fallback observed report SHA-256:
  `b34f22f8d2cce1b9299df228f773934ca5629381d80364bdac484cc3d8754dec` /
  `6b852be3305917db5f6e4438655eb2abf5b11e5365f0915d4dae9eeaa3fcca0d`.
- Separate C5A PR #242 packet-generator decision SHA-256:
  `82aa917bd2571e986e8faa7560c726413cb816603c6dadecdb615b75fb1593ef`.

The six pre-scan anchors are logical groups, **not** the eleven individual
rows in the repository's selected `restic_source_desired.json`. The C5B
decision explicitly adjudicates the grouped anchors. Do not present that
as an independent row-by-row approval of every JSON row or as a complete
41-site oracle. Different per-region versus per-operation counting units
remain recorded; a future C6/C5 oracle must select one canonical unit
before deriving rates or action counts.

## Decision

Accept the non-author C5B **APPROVE** verdict with no required correction
for this pinned source selection. The six grouped author anchors agree
with the frozen worksheet; the earlier 36/36 true-positive observations
and zero extras remain, alongside known unrepresented scrypt,
Poly1305, SHA-256 and OpenPGP source operations. OpenPGP is an in-cell
gap; TLS configuration still needs a separate support-matrix decision.
Build-tag and debug context is a newly documented context gap, not a
license to delete true findings or alter deterministic posture.

Source build scripts requesting `selfupdate` or omitting `debug` establish
a **build recipe**. They do not attest the bytes or tag set of a particular
published or deployed binary. A custom build may select different tags;
the selected/deployed build and runtime execution remain unknown from
source alone. `_test.go` supports a Go test-file source-role basis only;
neither it nor a debug tag grants suppression, production-action discount,
lower RED, or GREEN. Per-repository scrypt parameters, backend selection,
TLS flags and key lifecycle also remain deployment unknowns.

The unchanged receiver-first report-1.7 candidate still fixes
`build_selection` and `purpose` to `UNVERIFIED` and has no action field.
No scanner rule, finding, classical/PQC/standards result, policy decision,
schema, job, lease, worker, signature, database or hosted ingress changes
with this evidence decision. The review is not Go-wide accuracy,
whole-restic security, release-artifact, customer deployment or production
qualification.

## Next gate

C6 must explicitly bind any authorized report-1.7 source context to the
hybrid signature and complete policy evidence digest, and prove old/new
runner and receiver downgrade refusal before hosted admission. C4B2B2B2
issuance remains disabled until compatible worker/result paths and the
remaining C7–C12 authority, parity, rollback and production-action gates
are reviewed. A fresh version/build-varied application holdout is still
needed for blind generalization; this prior-exposed restic addendum cannot
serve as that holdout.
