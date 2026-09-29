# Test a policy against recorded scan evidence

## View the policy used by a report

In a new policy-aware report, expand **View evaluated policy — exact snapshot**.
It contains the policy's name, declared issuer, version, effective/expiry dates,
source reference, selectors and requirements. A nested section contains its full
validated JSON. This is the captured policy content—not a link to the latest file.

Local scan results now use policy-result schema 1.2. Snapshot content must match the
recorded digest and decisions. Changing the original policy file does not change
old reports. Older 1.1 results explicitly say the snapshot is unavailable; rescan
to obtain one. Preview 1.0 remains a separate contract.

Source references are displayed as text and are not fetched or authenticated.
Organization example policies are not NIST publications. Policy snapshots can be
confidential: share reports only with intended recipients and never put credentials
or private-key bodies into policy fields. Hosted runner policy-read authorization
is implemented, but that does not grant ordinary dashboard users access to the
full definition. See [ADR 0221](adr/0221-evaluated-policy-snapshot.md) and
[ADR 0223](adr/0223-signed-hosted-policy-execution.md).

## Run a pinned policy during a repository scan

The local portion of PQC-026A2 supports normal `pqcscan scan`. Review
`testdata/policies/rsa-minimum-3072-scan.json`, then inspect its canonical digest
with `pqcscan policy-digest --profile FILE`. Inspection is not approval. Supply
the reviewed value using `--policy-profile FILE --policy-digest DIGEST` and choose
a new output directory. A generic file hash is not the canonical profile digest.

The `*-scan.json` examples permit `local-scan-v1`; preview-only examples deliberately
do not. A profile may also constrain exact embedded ruleset digests. Otherwise the
actual ruleset is recorded without implying it was pinned by the policy. Invalid,
expired, unsupported or changed selection fails before target access, with no
fallback. Validity is rechecked when collection completes.

Output remains `report.json` / `report.html` for built-in assessments, plus
`policy-evaluation.json` for selected requirements. Result 1.2 identifies LOCAL_SCAN and retains the evaluated policy snapshot, with
explicit local operator selection, actual ruleset version/digest and canonical
report digest. It does not imply organizational approval or signatures. The CLI
prints the outcome and sidecar path. Requirement FAIL is a completed evaluation,
not a command execution error.

Selected-policy scans currently reject `--database` and `--overwrite`; history must
not silently retain only half the assessment. The main HTML now displays the bound
selected-policy result, required/observed values and rule explanations (ADR 0220).
The dashboard is not yet connected to this local result. Files are individually
atomic, not a bundle transaction; use a new directory after a failed command.
Hosted jobs use a separate authenticated and signed path; history/dashboard
reads now project a minimized accepted policy decision under ADR 0224. The local
sidecar remains separate and is not imported into hosted history.

See [ADR 0219](adr/0219-pinned-local-scan-policy.md).

PQC-026A1 adds a real local requirement evaluator. It does not activate organization
policy in the hosted product and does not change the original scan's posture.

## Example

Two illustrative profiles are provided in `testdata/policies/`:

- `rsa-minimum-2048.json`: require at least 2048 bits for observed RSA generation/signing.
- `rsa-minimum-3072.json`: require at least 3072 bits for the same operations.

Given a corrected schema-1.5 report containing a known RSA-2048 observation:

```sh
./bin/pqcscan policy-evaluate --profile testdata/policies/rsa-minimum-2048.json --report path/to/report.json
```

Repeat with `rsa-minimum-3072.json`. The first key-size requirement passes and the
second fails; the original quantum RED remains RED. These are illustrative
organization requirements, not a statement that NIST universally requires 3072 bits.
The example profiles expire on 2027-09-01 and bind producer version 0.100.0;
expired/incompatible profiles fail explicitly rather than silently falling back.

The command writes JSON to stdout, reads only the two named files, starts no service
and changes no database. Use a private output location if retaining its output.
An optional `--at RFC3339` makes the evaluation time reproducible; otherwise current
UTC is used. Reports dated after evaluation time are rejected. Evidence time is
recorded explicitly; a preview does not certify the asset's present runtime state.

## Reading the result

| Outcome | Meaning |
|---|---|
| PASS | This selected requirement passes for the recorded observation—not a readiness approval. |
| FAIL | A selected requirement is violated; observed and required values explain why. |
| UNKNOWN | Required evidence/context or coverage is missing. |
| NOT_APPLICABLE | Known selector facts exclude the observation; not an approval. |

Output includes policy ID/version/digest, canonical evidence digest, evaluator
version, evidence/evaluation time and per-rule decisions with policy references.
`LOCAL_PREVIEW` and `LOCAL_REPORT_NOT_SIGNATURE_VERIFIED` distinguish this path from
governed signed-result acceptance. Advisory/enforced mode is reported from the
profile but does not grant enforcement or activation authority.

Searchable source text is never interpreted as a policy instruction. Evaluation
uses typed key size, PBKDF2 iterations, tag size, protocol and operation facts only.
Known failures cannot be cancelled by passing rules. Missing parameters cannot pass.
Suppressed findings are evaluated again; existing suppression is not an exception
under the newly selected policy.

## Developer and operator notes

- Supported kinds and safety limits: [ADR 0218](adr/0218-local-policy-requirement-evaluation.md).
- Use exact `job_schema_versions: ["local-preview-v1"]` for local-only profiles.
  Real-job-only or ruleset-digest-restricted profiles cannot be proven by this input.
- Unsupported certificate requirements reject the entire preview, even when a
  selector happens not to match. There is no partial-success fallback.
- This command does not import results, authorize another tenant, resolve secrets,
  download policy bundles, re-sign scans, update history or produce new HTML.
- `go test ./internal/policyeval ./internal/app` includes two-policy comparison,
  missing/boundary parameters, contextual applicability, tampering, date and
  compatibility rejection, suppression handling and a real scanner CLI test.
- Hosted evaluation for new jobs is separately built under ADR 0223; this local
  command does not exercise it. ADR 0224 supplies minimized authorized dashboard
  projection, and ADR 0225 supplies a local scoped positive-evidence preview.
  Whole-asset approval, signed positive-evidence integration and policy lifecycle
  remain unfinished. Do not mark the full policy workstream complete.

## Hosted scan interpretation

New administrator-created and discovery-dispatched jobs require a compatible,
registered organization profile. The capable worker fetches it under its lease,
evaluates six supported requirement kinds over the actual metadata-safe scan,
and hybrid-signs the report and policy decision together. The receiver reloads
the immutable profile and recomputes the decision before storing an accepted
result. A requirement PASS is not PQC GREEN; the original built-in report stays
separate. Historical schema-1.0 jobs have no such decision and must not be
relabeled or inferred from the current policy. The accepted decision is stored
in the signed envelope, but no public dashboard projection is available yet.
