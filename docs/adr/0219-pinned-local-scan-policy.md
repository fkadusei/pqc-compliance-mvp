# ADR 0219: Pin selected policy during normal local repository scanning

Date: 2026-09-22
Status: Accepted; local execution portion of PQC-026A2.

## Decision

`pqcscan scan --policy-profile FILE --policy-digest DIGEST` selects an explicit
operator-reviewed local profile. Neither target content nor automatic file
discovery selects policy. Both flags are required together. Inspect the canonical
digest using `pqcscan policy-digest --profile FILE`; inspection is not approval.
Do not calculate a new digest from untrusted target content on each real run.

`policyeval.Selection` owns a parsed profile copy. Before target access it verifies
the exact expected SHA3-384 content identity, profile dates, all supported kinds,
producer/report compatibility and `local-scan-v1` context. Profiles can constrain
the actual embedded ruleset digest; a mismatch fails. An unconstrained profile
records the actual ruleset but does not imply that it required those exact bytes.

The selection owns the production engine's repository invocation. It cannot accept
a saved report and relabel it fresh. Validity is rechecked before collection and
at the completed report timestamp. Missing, expired, incompatible, substituted or
unsupported policy never falls back to the default scanner-only operation.

## Output and compatibility

The original built-in report remains schema 1.5. A separate `policy-evaluation.json`
uses result schema 1.1, `LOCAL_SCAN`, `LOCAL_SCANNER_OBSERVATION`, explicit-local-
operator selection authority, exact profile and ruleset identities and canonical
report identity. These labels describe local execution, not signatures or tenant
approval. Preview schema 1.0 remains distinct and cannot carry scan provenance.

Empty slices are normalized before hashing so the sidecar binds the report actually
written by the CLI. Sidecar publication uses a private synced temporary file and
atomic non-overwriting hard-link creation; only one concurrent publisher can win.
Files are atomic individually, not an all-files transaction. A filesystem failure
can leave baseline report files without a sidecar; CLI returns failure and does not
claim successful selected-policy completion. The sidecar/report digest association
must be verified before treating copied files as one run.

Selected-policy mode currently rejects `--overwrite` and `--database`. SQLite/hosted
history must not silently store only half the assessment. Re-run into a new directory.
The sidecar is not yet rendered in the main HTML or projected into the dashboard;
the CLI explicitly prints the local policy outcome and sidecar path. PASS/FAIL
describe requirements, not a new quantum posture. FAIL is an evaluated outcome,
not a command execution error.

## Remaining PQC-026A2 work

This completes the local normal-scan path only. Authenticated hosted profile
resolution, activation/assignment authority, worker execution receipts, signed result
acceptance, history/combined-report integration and positive quantum obligations
remain open. TLS policy selection is not added in this slice. Local operator input
must not be promoted to server-derived organization authority. No OPA, database
migration, network service or remediation action is introduced.
