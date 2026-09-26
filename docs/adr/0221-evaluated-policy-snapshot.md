# ADR 0221: Retain the exact evaluated policy snapshot

Date: 2026-09-22
Status: Accepted; local report traceability portion of PQC-026A2.

## Decision

New local-scan policy results use schema 1.2 and contain a defensive copy of the
complete validated policy profile that was executed. The snapshot is captured from
the immutable selection, never loaded from the current file during report viewing.
Its ID/version/content digest, validity at evaluation time and rule definitions
must agree with the result. Every policy rule must have decisions; requirement,
minimum/allowed values, reference, intent and violation class must match exactly.
Renderer association checks also enforce the snapshot's report/producer/ruleset
compatibility. No evaluation outcome or base report schema changes.

The main HTML exposes **View evaluated policy — exact snapshot**: name/description,
declared issuer, effective/expiry dates, declared source metadata, requirements and
selectors, plus readable canonical-content JSON. Rules are clearly distinguished
from their outcomes and organization examples from published standards. Source URIs
are inert text, not links, downloads or validation of a publisher's authority.

Preview result 1.0 and historical local result 1.1 retain their original contracts.
An older result without a snapshot displays an explicit unavailable/rescan notice;
current policy files are never substituted. Snapshot fields are prohibited on those
older result versions. Full report JSON remains 1.5; the policy sidecar advances to
1.2. Validated associations are not signatures or central approval.

## Disclosure and limits

Full policy definitions may be organization-confidential. This slice exposes them
only in existing private local artifacts. Policies must not contain credentials or
private-key material, including in descriptive fields. Hosted dashboard/export
projection requires a separately reviewed tenant/policy-read disclosure boundary;
ordinary finding-read authority must not automatically expose all policy text.

Snapshots are bounded by the existing 1 MiB policy and 100-rule evaluator limits.
SHA3-384 identity reuses the existing immutable-content registry and migration plan.
Unsigned files can still be rewritten by their owner; content association is not
publisher authenticity. Hosted activation, policy composition, history and positive
quantum qualification remain open.
