# ADR 0259: Admit a bounded restic application source regression

Date: 2026-10-06
Status: accepted for PQC-052B2G6C2 test-only source admission

## Context

Small public libraries and synthetic fixtures do not exercise a complete application's crypto use, backend purposes, test/debug roles and file-coverage behavior. An independent source-first review of restic v0.19.0 at commit `12875cc48ed34111f71fe94a24a47ad11660f3a4` adjudicated the exact Go/root selection and, in a separate addendum, the extra files accidentally admitted by a sparse checkout. The actual scanner input was 544 files: 536 Go, four root files, three CI workflows and one nested README. Native and non-cgo scans reported the same 36 Go findings and 544/540/4/3 coverage counters. The reviewer verified the 36 Go locations and found unrepresented scrypt, Poly1305, SHA-256 and OpenPGP source operations. Three test-only MD5 sites entered the same classical action group as four cloud-protocol MD5 sites. The restricted worksheets, decisions and reports must remain outside Git.

## Decision

Retain only the exact, licensed, reviewed 544-file text selection under top-level `testdata/`. Do not admit the 806 other upstream blobs, including binary/archived backup repositories, or copy Git metadata. The original BSD-2-Clause `LICENSE` stays unchanged. A fixed, one-time offline script accepts a clean detached checkout at the exact commit, selects all 536 Go files plus eight named non-Go paths, checks regular paths/modes and Git blob identities, rejects symlinks, case collisions, NUL/binary text, non-UTF-8, private-key PEM markers, file/aggregate budget overflow and changed source, then publishes only after complete validation. Git SHA-1 is used solely for byte comparison to the upstream Git-format object IDs; per-file and snapshot SHA-256 are test-only drift identities, not product posture or upstream signature proof.

The offline regression test independently rechecks all 544 catalogued paths, modes, sizes, bytes, marker-first text safety and original license, then runs the existing engine twice in both native and non-cgo test builds. A separately authored selected-site source oracle pins reviewed real operations and negative controls; a distinct observed checkpoint pins current findings, coverage and posture. The test keeps known misses visible rather than deriving desired answers from scanner output. It writes JSON/HTML only to disposable test directories and checks report safety. Ordinary tests never fetch, import, compile, execute or install target source or contact a backup backend. No runtime scanner, rules, policy, report/schema, tenant or network authority changes.

The reviewer addendum's file-level classification of the three workflows is recorded, but several of its physical line counts/citations differ from the admitted pinned bytes. A separate reviewer citation correction is requested and stays outside Git. The regression therefore pins workflow paths and zero direct in-tree findings, not unverified workflow line citations. The frozen review files remain unchanged.

Three original upstream fixture files contain trailing whitespace or conflict-marker-looking text. A fixture-local `.gitattributes` sets `-diff` only for those exact paths so `git diff --check` can pass without modifying reviewed source bytes. The per-file catalog and offline tests still validate every byte. This does not relax whitespace checks on product code or other fixtures.

## Consequences and next gates

This adds about 2.4 MiB of public source and a 544-file exact snapshot to the test corpus. It makes current observation stability, source scope, report safety and the known application misses reproducible without network access. It does not approve the 36 findings as complete inventory, infer runtime build selection, remove test-only findings, change classical RED, establish a Go-wide rate, or qualify the upstream application or PQCScan for production. Next are a citation addendum for workflow locations; versioned source-role/purpose and path-level coverage design; bounded scrypt/Poly1305/SHA-256/OpenPGP evidence; and further representative applications and customer-approved evidence before per-cell thresholds.
