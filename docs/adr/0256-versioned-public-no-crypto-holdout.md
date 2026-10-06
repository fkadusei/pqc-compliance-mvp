# ADR 0256: Freeze version-varied public no-crypto holdouts without tuning

Date: 2026-10-05
Status: accepted for PQC-052B2G6C1; narrow Stage 2 decision and corrected-row confirmation recorded below

## Context

The scanner's existing public campaign is crypto-rich and consists mostly of
selected source scopes. A passing synthetic negative wave cannot measure the
behavior of a whole public tree or variation between packaging/build forms.
PQC-052B2G6C requires fresh evidence while preserving a strict distinction
between author-drafted expected answers, scanner observations and a later
non-author reviewer decision.

## Decision

Pin two complete tracked public MarkupSafe trees, 2.1.5 and 3.0.4, at exact
GitHub commit IDs. These are a single library family, not two independent
applications. The releases differ in Python/C source and packaging:
2.1.5 has setup/configuration files; 3.0.4 has `pyproject.toml` and `uv.lock`.
The complete tracked text trees and licenses are retained as non-executable
test specimens. A fixed one-time acquisition script rejects redirects,
submodules, symlinks, path ambiguity, binary content, private-key markers,
unexpected file counts/modes, text over 512 KiB per file and 2 MiB total.
Admission completes both versions in memory before any checkout file is
published. Ordinary tests never access GitHub, import/build/execute target
source, install dependencies or follow target-controlled URLs.

The catalog is a blind manifest: repository/tag/commit, exact file/mode/size,
per-file test-only SHA-256 and a sorted-path/content identity, but no proposed
finding or observed output. The author-drafted desired oracle is a separate
file created before measurement and expects no direct cryptographic primitive
site. It is explicitly unapproved and does not claim the entire library has
been semantically proven crypto-free. The native/non-cgo observed checkpoint
is a separate file; ordinary tests compare it without rewriting the desired
oracle. Replacing a source snapshot requires a new versioned fixture, never
changing an old digest in place.

The scanner reads the public tree through the existing bounded repository
engine. No unsupported extension is silently considered inspected. Status
cannot become GREEN from a zero-finding scan or from failed/partial coverage.
Optional JSON/HTML reports and summaries are unique, ignored local artifacts.
The source catalog, expected oracle and observed checkpoint do not affect
production scanner rules, policy, report schema, tenant authority or network
admission. SHA-256 here is only test-fixture drift identity, not product
cryptographic posture or upstream authenticity proof.

## Consequences and next gate

Both versions currently have zero findings and GRAY status in both parser
modes. Native scans have zero collection errors but 21/16 unsupported files.
The non-cgo fallback has one/two failed Python files, respectively, with a
closed bounded-source-analysis error in addition to the unsupported scope.
These counts are observations, not approved true negatives or a measured
false-positive rate. C extension versus Python fallback runtime selection,
installed dependency state and actual application use remain unknown.

A reviewer independent of the oracle author must inspect both pinned source
trees before the observed checkpoint, decide whether the zero-direct-crypto
oracle and negative regions are correct, adjudicate the fallback failures and
record disagreements in approved restricted evidence. No threshold, broad
Python/C claim or production qualification is approved by this ADR. Fresh
positive application holdouts and representative customer evidence remain
open under B2G6C.

## Independent Stage 2 addendum (2026-10-06)

The non-author reviewer froze a source-first worksheet before seeing the
desired or observed files, then adjudicated those files separately in a local
decision retained outside Git. The reviewer approved the 3.0.4 empty direct
site set, but found the 2.1.5 whole-tree empty set incomplete: its tracked
`.github/workflows/publish.yaml:74` invokes `sha256sum` on release artifacts
for SLSA provenance. This is a direct, unkeyed SHA-256 supply-chain integrity
use, not a weak or quantum-vulnerable algorithm finding. External signing
actions and cache-key `hashFiles` expressions are not direct in-tree sites.

The original pre-measurement oracle remains unchanged for audit history. A
separate author-corrected whole-tree oracle records the reviewed release site
and the unchanged 3.0.4 empty set. The same independent reviewer confirmed
the corrected row in a local addendum on 2026-10-06; the scanner's zero findings in both versions remain
observations, not proof of complete whole-tree detection. The local checkpoint
now records only bounded root-relative failed-file names and a fixed closed
error kind, never raw source, absolute paths or parser error text. In fallback
mode the failed files are `src/markupsafe/__init__.py` in both versions and
`tests/conftest.py` in 3.0.4. The existing 21/16 unsupported counts and GRAY
posture remain. The reviewer also identified unanalyzed 2.1.5
`requirements/*.txt` pins; this is a separate manifest-coverage tuning item.
No production scanner rule, report schema, policy, tenant or network boundary
changes here. Fresh positive whole-application evidence and per-cell review
remain required before any general accuracy or production qualification claim.
