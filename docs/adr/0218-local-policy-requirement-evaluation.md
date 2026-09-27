# ADR 0218: Execute bounded requirements without manufacturing readiness

Date: 2026-09-22
Status: Accepted; local implementation validation recorded separately.

## Decision — PQC-026A1

Add a pure `internal/policyeval` evaluator and executable `pqcscan policy-evaluate`
command for an explicitly selected profile and saved corrected report. This is a
**local preview**, not hosted activation, signature verification or enforcement.
Original PQC/classical/combined assessments are neither overwritten nor relaxed.

Supported requirements: deny, minimum key bits, minimum PBKDF2 iterations, minimum
authentication tag bits, allowed TLS versions and known operation context. Other
requirements reject the entire preview before any result. Certificate validity and
key-usage requirements remain unsupported. Numeric and protocol requirements use
only normalized typed facts in reviewed rule contexts, not source-text matching.

Each rule/finding pair returns PASS, FAIL, UNKNOWN or NOT_APPLICABLE, with exact rule
ID, reference, observed parameter, requirement and fixed reason code. Selector
dimensions combine with AND; values within each dimension combine with OR. Strings
match exactly. A known mismatch is NOT_APPLICABLE; otherwise missing operation or
selector evidence is UNKNOWN. Operation selectors require HIGH detection confidence;
this does not assert cryptographic security. Empty inventory is UNKNOWN. Known
failure wins; incomplete coverage prevents aggregate PASS. All N/A is N/A, not PASS.
Old suppressions are disclosed, not treated as authorization under a new policy.

Profile dates, exact report producer/schema compatibility and canonical SHA3-384
profile identity are validated. `job_schema_versions` must include the explicit
`local-preview-v1` context. A saved report cannot prove its worker-job or ruleset
binding, so profiles requiring a ruleset digest are rejected. A future governed
execution path must independently supply and verify those authorities.

The result binds canonical normalized report content (SHA3-384), exact selected
profile content/version, evaluator version and explicit UTC evaluation time. Digest
identity does not authenticate a local file. Result trust and mode say so explicitly.
The existing immutable-content digest registry governs algorithm replacement; no
tenant-selected new digest algorithm is introduced.

## Safety and limits

- No network, target execution, policy activation, database mutation or report rewrite.
- CLI accepts bounded regular non-symlink files, checks opened identity and file
  size/time stability. This is not a hostile-filesystem sandbox; use trusted local
  saved artifacts, not files concurrently controlled by a hostile process.
- Profile <=1 MiB, report <=8 MiB, <=100 rules, <=10,000 findings, <=25,000
  rule/finding pairs, JSON depth <=64 and <=200,000 token/key visits.
- Strict unknown-field parsing, duplicate/case-alias/trailing-input rejection,
  bounded output metadata and closed errors. No raw report snippets, ownership,
  paths or provider metadata are copied into results; only bounded finding IDs,
  policy references and reviewed typed values.
- Result FAIL is a successfully completed evaluation, not a command error. Invalid,
  unsupported or incompatible input fails the command and emits no result JSON.

## Remaining work

This is executable local evaluation, not the entire PQC-026A workstream. Governed
worker/control-plane selected-profile execution and authenticated source bindings,
evidence obligations for affirmative quantum readiness, full standards review,
certificate requirements, policy lifecycle/assignments/composition and interactive
dashboard combined/legacy projection remain open. OPA is deferred; an adapter must
obey the same decision contract and independent acceptance cases.
