# ADR 0217: Correct unsupported approval and lead reports with action

Date: 2026-09-22
Status: Accepted; conservative correction built and locally tested. See VALIDATION.md.

## Problem

CryptoDB assigned GREEN to non-quantum-risk names, including MD5, SHA-1, PBKDF2,
HMAC, unsafe randomness, ECB, DES and RC4. Separate classical rejection did not
remove the misleading quantum approval. Aggregation treated unrelated PQC plus
vulnerable observations as a transition. Tests preserved these incorrect answers.

## Decision — PQC-026A0

- CryptoDB 1.7.0 stops pre-approving non-asymmetric detections. The versioned
  `evidence-assessment-v2` policy normalizes native and newly imported findings:
  known quantum vulnerability is RED; otherwise readiness is unestablished/GRAY.
  The current observation contract has no complete positive quantum acceptance
  profile. Consequently this evaluator deliberately issues neither quantum GREEN
  nor quantum YELLOW. This is conservative containment, not completed quantum
  qualification; affirmative profiles require reviewed obligations and evidence.
- Co-occurrence never proves a hybrid composition. A vulnerable certificate
  alongside negotiated hybrid TLS key establishment remains a known RED.
- Classical profile 1.5.0 also changes bare AES-GCM and PQC-name approval to
  REVIEW_REQUIRED. Existing explicit parameter checks remain scoped checks, not
  whole-implementation certifications. Existing standards mappings still need
  independent review; this change is not a complete standards requalification.
- Schema 1.5.0 carries exact evaluator version/status/reason at report and finding
  level. RED wins when an active mandatory failure is known; otherwise unresolved
  quantum evidence keeps combined assessment GRAY. Suppression retains the
  underlying decision but excludes it from the active aggregate; it never means safe.
- JSON validation checks the new decision, summary and quantum-status consistency.
  Existing report 1.4.0 remains readable without rewriting history. Its old GREEN
  values are historical, not upgraded approvals. Signed new submissions must use
  explicitly approved schema-1.5 compatibility; never broaden deployment allowlists
  silently. Re-scan to obtain the corrected result.
- HTML uses the persisted combined decision, action/investigation groups, one main
  explanation, concrete next steps and expandable parameters/evidence/references.
  It does not implement a separate policy. Raw source is escaped by html/template;
  no CDN, telemetry, third-party runtime or target execution is added.
- JSON/CLI/offline HTML expose the combined result. Existing dashboard DTOs retain
  their three dimensions and consume corrected quantum statuses on new scans.
  Projection of the new combined object and historical-version warnings throughout
  the interactive dashboard is explicitly follow-up work, not claimed implemented.

## Policy runtime

Keep deterministic Go now. OPA/Rego is deferred, not rejected. A future restricted
adapter must pass the same reviewed acceptance contract and cannot turn undefined,
failed or incomplete evidence into approval. Uploaded organization profiles remain
registration/job-binding only; this change does not implement their execution.

## Acceptance and follow-up

Regression requirements cover all user-reported cases, every rule's approval
default, failure non-dilution, source immutability, suppression, schema tampering,
real fixture to JSON/HTML, HTML escaping, mobile/theme/print and downstream consumers.
PQC-026A1 owns reviewed positive quantum obligations, applicability, explicit
requirement-level outcomes and exact selected-profile execution. It must not replace
GRAY with GREEN merely to improve the appearance of reports.

References: [policy design](../CRYPTOGRAPHIC_POLICY_DESIGN.md),
[NIST SP 800-132](https://csrc.nist.gov/pubs/sp/800/132/final) (storage applications;
its historical minimum is not a contemporary recommended work factor),
[NIST SHA-1 transition](https://csrc.nist.gov/news/2022/nist-transitioning-away-from-sha-1-for-all-apps).
