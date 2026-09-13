# ADR 0195: Guarded provider-change policy authoring

## Status

Accepted and implemented as `PQC-043C2B4C3B`. Private policy reads, immutable proposals, deterministic impact review, optional exact independent approval, guarded apply, existing-tenant initialization and the React administration controls are built and locally exercised. No production listener, external provider-test adapter or live identity provider is qualified.

## Context

ADR 0194 persisted an explicit policy baseline but intentionally supplied no writer. Direct row insertion would allow a proposed weaker policy to authorize itself, bypass current authentication freshness, or substitute tenant, actor, command or approval authority. Organizations upgraded from a schema predating migration 075 also require a controlled way to add the exact baseline without database editing.

This policy governs authentication-provider configuration changes only. It is separate from CryptoDB, NIST/classical evaluation, organization cryptographic policy profiles and RED/YELLOW/GREEN/GRAY posture. It does not embed OPA/Rego or accept executable policy.

## Decision

Add a strict schema-1.0 authoring contract. A proposal contains only one administration or user plane, the exact current version and SHA3-384 digest, a proposed AAL1/AAL2/AAL3 minimum, a 60-to-86,400-second maximum authentication age and an independent-approval boolean. Tenant and actor come from the current private administrator session. The server derives version plus one, both policy digests, a SHA3-384 command digest, a deterministic `TIGHTENING`, `RELAXING` or `MIXED` impact and an exact 15-minute expiry. No-op proposals fail.

Applying a proposal reloads and serializes the active policy. The current policy controls authentication strength, freshness and any independent approval. The proposed policy cannot authorize its own relaxation. The applying session must also satisfy the proposed strength/freshness so one administrator cannot immediately lock every administrator out. Turning on mandatory independent approval requires one exact five-minute approval from a different currently authorized administrator even when the old policy did not require one. The approver's group authority and custody are independently revalidated again at apply time. Exact retries return immutable receipts; changed IDs/content, stale versions, expired proposals, self-approval and concurrent losing proposals close.

Migrations 077 and 078 make policy versions append-only, retain version-1 as the exact product baseline, add forced-RLS immutable proposal/apply/initialization records, permit guarded approval inserts and require matching audit in the same transaction. Composite foreign keys bind approval and apply receipts to the exact tenant, proposal, plane, actor, command and current policy. Pre-C3B approval rows without proposal identity remain preserved but cannot satisfy production reads. Tenant-scoped transaction advisory locks serialize immutable records without granting application `UPDATE` privilege.

The existing-tenant operation is explicit, idempotent and private. It may insert only a missing exact baseline for either plane, never overwrite or reset policy, and records both the per-plane initialization audit and one immutable initialization receipt. A fully initialized tenant rejects a new no-op initialization request.

Add a separate strict OpenAPI contract and private same-origin Go handler with Secure session/CSRF cookies, exact Origin/Fetch Metadata, no-store responses, bounded body/concurrency/deadlines and no public registration. The React administration panel reads current policy and active proposals, previews impact, supports proposal/approval/apply/initialization and states that this policy cannot set cryptographic posture. The same domain workflow remains reusable by a future separately authenticated automation adapter; browser cookies are not automation authority.

## Consequences and next work

Administrators can safely configure how sensitive identity-provider changes are authorized without SQL access, and older tenants can initialize the exact baseline through governed authority. The default remains one recently authenticated administrator; two-person approval is optional and must be explicitly enabled with a real second administrator.

`PQC-043C2B4C4` must add production provider-test resolver and ceremony adapters behind the already admitted source contract. C5 adds retention, distributed rate limits, deployed deadlines and supported-browser breadth. B4D packages separated listeners and approved external session/intent custody. Live provider and deployment qualification remain separate evidence tracks.
