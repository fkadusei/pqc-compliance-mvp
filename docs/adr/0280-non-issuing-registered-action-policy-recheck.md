# ADR 0280: Recheck registered policy content before action review

Date: 2026-10-09
Status: proposed C12B2A non-issuing registry recheck; independent review and CI pending

## Context

ADR 0279's C12B1 preflight compares an apparent selected policy
ID/version/digest with an expected scope. Matching strings do not prove
that a policy profile exists, that its bytes match the digest, that the
organization issued it, or that it was effective when selected. A
syntactically valid all-zero digest is not content evidence. The existing
`policy_profiles` registry is immutable, tenant-scoped under forced RLS,
and `Store.GetPolicyProfile` revalidates persisted content and digest.
That registry is a useful independent source, but it does not authenticate
who selected a profile for a particular job or whether that job was
governed. Report 1.7 and job 1.3 remain non-issuing.

## Decision

Add `internal/actionproposal.RegistryPolicyResolver`, which implements the
existing `PolicyEvidenceResolver` behind two separate inputs: a future
governed policy-selection source and a tenant-scoped policy registry
reader. The registry reader interface matches the existing PostgreSQL
`Store.GetPolicyProfile` method without importing the store into the
action-review package. There is no CLI, worker, API, policy-evaluator,
dashboard, storage writer or remediation caller.

Before a selected policy is returned to the non-issuing C12B1 preflight,
the resolver checks the complete scope shape, exact selection-to-scope
binding, fixed safe error behavior and a five-second cooperative context.
It then reloads the policy record under the requested organization and
requires `REGISTERED`, exact ID/version and organization issuer, exact
digest equality, full `policyprofile.VerifyDigest` recomputation over the
validated profile, and `ActiveAt` both when selected and at the
server-owned UTC read time. The registration timestamp must precede
selection; the selection validity window may not outlive the profile.
Any missing, malformed, stale, substituted, cross-tenant or unavailable
input returns only `ErrEvidenceUnavailable`; raw registry/selector errors
are never reflected. No profile body is returned to a caller of the
resolver, and neither RED findings nor C12A review dispositions change.

The project already registers the policy-profile digest algorithms. This
slice uses their existing verification path; it adds no direct primitive,
tenant-selected algorithm, schema, migration or new compatibility mode.
The C12B1 preflight currently admits only its reviewed SHA-256 and
SHA3-384 digest encodings; future activation must select exact policy
profiles and allowed algorithms through governance, not fallback.

## Trust and rollout limits

The resolver's selection source remains an interface with fake test
implementations. A matching `SelectedBy` string is not an authenticated
administrator, and a registered profile is not an activated organization
policy. Advisory/enforced mode is not converted into action approval by
this resolver. The existing runtime role can still directly insert old-schema
jobs; therefore no job policy reference alone is an authenticated action
selection. The caller-supplied review scope remains untrusted until a
server-owned accepted-result/job composition and guarded issuer prove it.
The resolver uses a server-owned clock, but its five-second context bounds
only cooperative dependencies. It has no product caller and cannot issue
an exemption, signed report, result receipt or action decision.

Cloud-free mutation tests exercise content, issuer, state, chronology,
scope, digest and error closure. The existing PostgreSQL control-plane
integration lifecycle now calls the resolver through the real forced-RLS
`Store.GetPolicyProfile`, proving a valid tenant read and denying a
cross-tenant read and a syntactically valid but substituted digest. Its
selection input is deliberately synthetic. This is bounded local
registry evidence, not a deployed-build proof, purpose adjudication,
authenticated selection or production qualification.

Next C12B2B must derive tenant, asset, job, report, policy selection and
clock from authenticated server state; verify distinct current actor
authority; and close direct old-schema job-write assumptions before any
action selection can be trusted. Deployed-artifact attestation, actual
purpose review, immutable receipt, replay/rollback, C4 guarded issuance,
C6 signature conditions, C7 worker sequencing and C8 versioned report-1.7
activation remain separate mandatory gates. No target file or local label
can become policy or action authority.
