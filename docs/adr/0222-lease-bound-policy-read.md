# ADR 0222: Lease-bound policy-profile read

Status: accepted, locally qualified (2026-09-26)

## Context

The local scanner can evaluate an explicitly pinned policy, while hosted jobs store a policy reference but the worker cannot retrieve its selected definition. An unscoped profile lookup would let a compromised runner enumerate organization policies or substitute a newer profile. The PostgreSQL registry identifies a profile with SHA3-384; the existing job contract uses its own SHA-256 digest. These are different encodings of the same canonical profile and must both be checked, not compared as strings.

## Decision

Add `POST /v1/runner/policy`, available only to an authenticated runner. The request carries only job ID, lease ID and attempt; tenant and runner come from the principal. In one serializable, forced-RLS transaction, lock the job and lease, require the current running, unexpired, uncancelled lease for that runner and attempt, verify current hybrid signer-key authority, then load only the immutable registered profile selected by the job. Validate canonical content against both the job digest and registry digest. Cap disclosed authority by lease, job, profile and signer expiry. Audit the first successful disclosure for each lease attempt with safe identity metadata; repeated reads do not create unbounded audit rows. The response and client validation bind organization, runner, job, lease, attempt, policy reference, profile and times. Bodies are bounded; malformed or ambiguous requests fail closed.

The worker HTTP client can now retrieve this exact profile over its existing authenticated TLS transport. The execution loop deliberately does not yet evaluate it: using a fetched profile without binding its result into the signed submission and acceptance contract would create a false assurance claim. The read is not profile activation, approval, positive quantum evidence or dashboard publication.

## Consequences

The full policy definition crosses the control-plane-to-runner boundary and may be confidential. It must not enter logs, generic audit details, public APIs or browser projections. This read does not authorize another target, organization, policy or credential. No fallback to a default policy is allowed on retrieval failure. Migration 086 adds a bounded audit lookup index without broadening grants or RLS. Existing job/result schemas remain unchanged; a later ADR must version the signed policy-result envelope and receiver checks before the worker execution loop consumes this capability.

Local qualification uses a disposable PostgreSQL organization, real TLS test server and worker client, plus wrong tenant/runner/role, stale attempt, cancellation, expiry, revoked signer, malformed request and audit-replay denials. Static test credentials are evaluation-only; production workload identity, retention and exact deployment profile still require independent qualification.
