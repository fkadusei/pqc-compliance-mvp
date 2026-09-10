# PQCScan project charter

**Naming authority:** ADR 0188 approves **CipherPosture** as the future product brand and `cipherposture-platform` as the target repository name, subject to formal clearance and the controlled `PQC-055` compatibility/security migration. Until each gate completes, PQCScan, `pqc-compliance-mvp` and existing runtime/trust/schema identifiers remain authoritative. A display-name decision cannot alter posture, identity, signed-release provenance or compatibility by itself.

## Authority and purpose

This charter is the durable governance entry point for PQCScan. It prevents product, architecture, security, and documentation drift as the executable scanner evolves into a portable enterprise cryptographic posture platform.

The authority order is:

1. This charter and [Product principles](PRODUCT_PRINCIPLES.md) define non-negotiable outcomes and invariants.
2. The [High-Level Design](HLD.md), [Low-Level Design](LLD.md), schemas, and accepted ADRs define the current architecture and contracts.
3. [Status](STATUS.md) states what is built, locally validated, production-qualified, or planned.
4. [TODOs](../TODOS.md) and the [Roadmap](../ROADMAP.md) order future work; they cannot override the invariants above.
5. Code and tests must implement the governing documents. A contradiction is a defect, not an undocumented design change.

When two authoritative documents conflict, stop the affected change, preserve the safer behavior, and resolve the conflict in the same pull request. Material decisions require an ADR.

## Non-negotiable invariants

- Deterministic, versioned policy is the only authority for RED, YELLOW, GREEN, and GRAY. AI may explain or propose but cannot set or override posture.
- Unknown, stale, failed, partial, unauthenticated, or insufficiently covered evidence cannot become GREEN.
- Private-key bodies never enter the platform. Collect only safe markers, bounded metadata, public material, and non-secret provider references.
- Discovery and simulation are read-only. Any future remediation execution remains a separately authorized service and trust boundary.
- Tenant identity, actor identity, policy, rules, execution mode, owner, credentials, and network authority come from authenticated governance state, never untrusted scan targets or provider event bodies.
- The CLI and deterministic engine remain usable without the hosted control plane. SaaS, dedicated, BYOC, on-premises, air-gapped, connector, and CI profiles share versioned contracts.
- Native scans and imported evidence retain distinct acquisition, trust, visibility, and source provenance. Partial external evidence cannot claim an equivalent native GREEN.
- Every cryptographic use by PQCScan is registered and tied to an algorithm-labelled versioned profile, authority source, replacement boundary, and migration plan. Algorithms are never tenant- or target-selected; unknown product algorithms fail closed, and compatibility cannot silently restore old issuance.
- Scanner components remain modular and loosely coupled through strict schemas and interfaces. Collector observations do not directly become compliance decisions.
- PostgreSQL remains the first hosted system of record and job queue. New infrastructure dependencies require demonstrated need and an ADR.
- Administration remains domain-specific and least-privileged: deployment/platform authority is separate from organization authority; the installer governs one temporary bootstrap and stages an organization administrator group rather than retaining personal authority; configured identity providers never fall back; browser mutations are strict, versioned, idempotent and audited; and secret/private-key/password bodies never enter browser configuration or generic settings storage.
- Privileged UI and API administration are clients of the same versioned domain operations. They must converge on identical authenticated organization/actor authority, operation capabilities, expected-version and idempotency controls, forced-RLS persistence, immutable audit and closed errors. Neither UI nor automation receives direct database authority. Privileged APIs remain on the private administration plane; public dashboard/user interfaces cannot register them. Browser sessions use browser-specific CSRF/origin controls, while non-browser automation requires separately governed workload/delegated authority rather than copied human cookies or bearer credentials.
- Production administration reachability is deployment-enforced through a private administration profile, while PQCScan remains final identity/role/scope/operation/audit authority. Public user profiles do not register privileged mutation handlers; network location or browser headers never create trust; local combined access remains explicit loopback evaluation only.
- Exactly one primary production human-identity profile is active per user or administration plane. Production-managed local password is a supported baseline for both planes without external infrastructure, never a shipped default credential or outage fallback. MFA execution belongs to the configured IdP/broker; PQCScan only requests and validates governed assurance/freshness and stores no authenticator material. Managed-local and direct LDAP/AD remain baseline-only. Identity assurance remains separate from cryptographic posture.
- Production bootstrap is installer-owned, narrow, temporary, private-administration-only and managed-local. It requires no OIDC, SAML, LDAP or Active Directory infrastructure. Managed-local activation consumes bootstrap authority and closes setup routes. Break glass is a distinct private, independently authorized, short-lived, capability-bounded and audited emergency principal; it never activates automatically or impersonates an ordinary administrator.
- Production organization-administrator authority is group-first. Exactly one governed group binds either current local memberships or one exact stable external-provider group; display names, wildcards, browser/provider payloads, target content and stored account roles cannot grant authority. Active final-member removal fails, membership changes revoke affected sessions, and the installer is not a permanent member or runtime dependency.
- Managed-local bootstrap proof is short-lived, immutable and server-governed. Configuration, real credential control, administrator group and recovery readiness must all be current; missing, stale, expired, revoked, incomplete or substituted proof cannot complete installation. Credential, password, cookie, recovery-capability and private-material bodies never enter proof storage or audit.
- OIDC, SAML, LDAP and Active Directory are later optional provider configurations created by a current private administrator, never installation prerequisites. One administrator is sufficient by default; organization policy may require fresh assurance or additional approval. One successful exact-subject/group test proves provider behavior but creates no role/session authority. Optional second-subject proof remains policy evidence, not a universal enablement requirement. Email, username, display name, domain and mutable group text never link identity or grant authority; provider outage never selects fallback.
- Managed-local production activation is one atomic, one-time installation transition. It reloads current bootstrap, proof, configuration, group and exact proven accounts; activates all or none; consumes bootstrap permanently; advances authority versions; closes setup route authority; and records an immutable safe receipt. Its private browser accepts only the deliberately supplied installer capability; tenant/profile/proof/group/account/assurance/version/time authority remains server-side. Restart, retry or outage cannot reopen setup or activate an unproven member.
- Later provider enablement/cutover is a separate atomic organization-and-plane transaction authorized by a current private administrator. It revalidates one exact tested candidate, mapping, current provider/version, an exact fresh deployment-owned runtime capability where required, and optional policy approval; changes all provider binding, routes, session revocation and audit state or none; never consumes bootstrap or reopens setup; and permits only deliberate governed rollback, never outage fallback. A credential form is bound to the exact provider/binding/configuration snapshot observed at issuance and closes before provider access if that route changes.
- Ordinary managed-local users are created only by a current private administrator and activate/reset through bounded one-use capabilities. No public self-registration, default password, email/security-question authority or administrator/platform role is accepted. Account/verifier/principal creation is atomic with invitation consumption and immutable safe receipt; reset immediately revokes prior sessions. Stored ordinary roles require ordinary-user activation provenance and cannot become an administrator fallback.
- Public managed-local ordinary-user handlers register no administrator operation, accept only canonical ordinary roles, use distinct host-only user form/session/CSRF cookies and revalidate current tenant/principal/credential/revocation authority on every session request. Private administrator credentials or cookies cannot become public-plane authority, and public sessions cannot grant private administration.
- Non-human and AI administrative actors remain separately identified, human-sponsored and expiry-bound. They use workload identity and exact delegated capabilities rather than human credentials or universal administrator roles; prompts, target content and model output never create authority or deterministic posture.
- Assets retain stable identity, a person owner with an email where governance requires one, platform context, provenance, and immutable historical state.
- Security-relevant errors use closed classifications at trust boundaries; raw provider content, credentials, secrets, local paths, and private evidence do not enter logs or audit records.

## Status vocabulary

Use these terms consistently in documentation, diagrams, release notes, and user-facing claims:

- **Built:** implemented with automated tests in this repository.
- **Locally qualified:** exercised end to end against a controlled local or disposable environment using production contracts.
- **Evaluation only:** executable but uses development identity, custody, isolation, persistence, or deployment adapters that are not approved for production.
- **Production qualified:** exercised against an approved production-representative provider/platform with retained evidence, operational controls, recovery tests, and independent approval.
- **Planned:** no complete executable path exists.

Never use **production ready**, **compliant**, or equivalent language when only a foundation, contract, scaffold, dry run, or local qualification exists.

## Change governance

Before implementation:

1. Identify the user outcome and affected architecture component.
2. Read this charter, `STATUS.md`, relevant HLD/LLD sections, threat boundaries, schemas, and ADRs.
3. State affected trust boundaries, data classes, tenant authority, failure behavior, and deployment profiles.
4. Decide whether an ADR, schema version, migration, compatibility plan, or threat-model update is required.

During implementation:

1. Preserve strict validation, bounded resources, deterministic output, tenant isolation, replay/idempotency rules, and evidence provenance.
2. Add negative and adversarial tests in proportion to the boundary risk.
3. Keep local/cloud-free tests first class even when adding a managed provider adapter.
4. Do not broaden network, filesystem, secret, credential, or remediation authority implicitly.

Before completion:

1. Run the proportional validation gates in `Makefile` and record what was actually run.
2. Update HLD, LLD, status, traceability, TODOs, changelog, validation record, diagrams, and ADRs when affected.
3. Distinguish implementation from local qualification and production qualification.
4. Confirm that no required follow-up is hidden inside a completed checkbox.

## Definition of done

A development slice is done only when its code, schemas, migrations, tests, security boundaries, documentation, status language, TODO state, and architecture representation agree. External deployment or live-provider work is done only when the approved qualification evidence is retained and the status is explicitly updated.
