# PQCScan administration architecture

## Purpose and status

This document is the canonical administration-console blueprint selected by ADR 0113. [Administration UX Task Catalog](ADMIN_UX_TASK_CATALOG.md) is the canonical operation/risk/agent-eligibility inventory, ADR 0117 defines future sponsored non-human administration, and [Production Identity and Privileged Access](PRODUCTION_IDENTITY_AND_PRIVILEGED_ACCESS.md) governs ADRs 0127–0131 and 0154–0164. ADR 0164 makes installation managed-local and moves every external provider to later private administration. Managed-local lifecycles, group-first authority, provider administration, evaluation OIDC/SAML proof and ADRs 0185/0186's provider-routed LDAP login/session plus simple-bind-only wire foundations are built/local; LDAP production sources/listeners/status projection, Samba/Windows AD, IdP step-up, break glass, sponsored-agent runtime and broader configuration mutation remain unbuilt. LDAP forms bind exact provider/binding/configuration state and backend cutover requires an exact fresh deployment runtime capability; the current React activation control remains disabled.

The current React dashboard remains read-only. The Go BFF now serves `/admin` and strict `GET /v1/administration/status`; B2A exposes only startup-safe closed state and explicitly marks unconnected live state unknown. Its `Policies` and `Audit` React navigation entries remain planned labels. Existing administrator APIs do not authorize a generic browser settings proxy.

Mandatory security audit, minimized user activity, configurable diagnostics and future sink/retention governance are separated by [Administrator activity logging](ADMIN_ACTIVITY_LOGGING.md) and ADR 0120. Diagnostic levels never suppress audit.

## Personas and scopes

| Persona | Scope | May manage | Must not gain implicitly |
|---|---|---|---|
| Deployment administrator | One installation | Runtime profile, ingress, database, backup, workload identity, secret custody, upgrades | Customer evidence, policy decisions or tenant roles |
| Organization administrator | One organization | Users/mappings, assets, integrations, schedules, policies, imports, notification governance | Deployment secrets, other organizations or raw worker credentials |
| Security analyst | One organization | Read posture/evidence and later request reviewed scans | Identity-provider, policy-activation or secret authority |
| Auditor | One organization | Read minimized evidence versions and immutable audit | Mutations or relationships beyond granted capability |
| Platform operator | Deployment health | Worker/collector/job health and failure operations | Customer policy/posture or organization administration |
| Asset owner | Assigned assets | Later bounded owner acknowledgement and notification preferences | Portfolio, role mapping or unrelated assets |
| Sponsored administrative agent | One exact delegation | Observe, propose or execute an individually approved catalog task within bounded scope | Human identity/session, universal admin, self-approval, posture or authority derived from prompts/target content |

ADR 0126 makes the platform operator an exact, non-combinable `DEPLOYMENT` role. The local evaluation launcher provisions it as a separate identity and browser persona; sharing the local forced-RLS identity partition does not grant organization scope. Organization-administrator inventory and mutations select exact organization-admin roles and cannot target the platform operator.

Managed support is not a permanent cross-tenant role. Future support access requires a customer-approved, expiry-bound delegation record with purpose and immutable audit.

An administrative agent is not a human role. It is a distinct non-human principal with one accountable sponsor, a registered type/version, a current workload identity and an exact expiry-bound delegation. Human browsers and agents authenticate through separate entry points but converge on the same strict domain operation. The gateway remains an edge control; server governance remains final authority.

## Component and data flow

```text
Installer / deployment operator
        |
        | one-use managed-local administration bootstrap
        v
Managed-local administrator group
        |
        +--------------------------+
        |                          |
        v                          v
Private administrator         Secret custody
later adds OIDC /             Vault / KMS / HSM /
SAML broker / LDAP / AD        platform secret system
        |                             |
        | stage -> test -> enable     | opaque references only
        v                             v
External identity --------> Governance resolver
                                  |
                                  | organization + subject + roles
                                  v
Browser -> TLS/gateway -> Go BFF -> domain administration APIs
                                  |
                                  v
                      forced-RLS PostgreSQL + immutable audit

Sponsored agent -> workload identity -> agent/API ingress -> delegation resolver
                                                        |
                                                        v
                                          same domain administration APIs
```

Authentication proves a subject. Governance grants tenant and capability. Directory ownership verifies a person. Secret custody supplies protected material to server adapters. None of those sources may silently substitute for another.

## Deployment authentication profiles

| Deployment | Ordinary user authentication | First administrator | Local password behavior |
|---|---|---|---|
| Developer workstation | Local evaluation or synthetic OIDC | CLI-created one-use activation | Allowed, evaluation-labelled |
| CI/test | Synthetic provider or local evaluation | Test fixture only | Ephemeral; no production claim |
| Managed SaaS | Managed-local initially; customer OIDC/SAML may be added later | Private managed-local bootstrap | Explicit baseline; no default/fallback |
| Dedicated/BYOC | Managed-local initially; customer OIDC/SAML or direct LDAP/AD may be added later | Private managed-local bootstrap | Explicit baseline; disabled only by deliberate cutover |
| On-premises | Managed-local initially; OIDC/SAML broker or direct LDAPS/AD may be added later | Private managed-local bootstrap | Supported baseline; no MFA claim |
| Air-gapped | Managed-local initially; local federation or direct LDAPS/AD may be added later | Offline/private managed-local bootstrap | Supported baseline; lower assurance |

The selected profile is operator-owned and closed. Provider outage, expired trust, revoked mapping, group ambiguity, directory timeout or secret-custody failure produces unavailable/denied state, never fallback.

## First-launch lifecycle

1. The installer creates the organization and private managed-local administration bootstrap before enabling public browser access.
2. It stages one exact managed-local organization-administrator group. OIDC, SAML, LDAP, Active Directory, external groups and the public user plane are excluded. The installer is not retained as application authority.
3. The setup listener, when used, is isolated, expiry-bound and accepts no browser-selected tenant, role, provider endpoint or secret body.
4. The managed-local administrators prove the current recovery-ready bootstrap profile.
5. Production setup atomically activates the managed-local group and normal private administration authority.
6. Any setup capability is consumed and permanently disabled.
7. Recovery requires a separate operator ceremony and revokes affected sessions.

No unauthenticated `/setup` route may make the requesting browser an administrator.

After first launch, one current private administrator may create an inactive provider candidate for the user or administration plane. The administrator stages metadata and secret references, performs an exact test login and mapping preview, then explicitly enables or cuts over the tested version. One administrator is sufficient by default; organization policy may require fresh assurance or additional approval. Test login creates no normal role/session. Enablement never consumes bootstrap or reopens setup.

## Configuration authority matrix

| Configuration | Organization UI | Deployment tooling | Stored form | Required control |
|---|---:|---:|---|---|
| Organization display name/time zone/approved branding tokens | Yes | Seed/default | Bounded non-secret version | Expected version + audit |
| User identity profile selection | Guarded later-provider operation | Seed managed-local only | Closed profile ID | Current admin + expected version + optional policy step-up/approval + no fallback |
| OIDC issuer/client ID/endpoints/CA reference | Guarded metadata | Yes | Exact metadata + secret/CA references | Connectivity test + rollback-safe activation |
| OIDC client secret | No | Yes | External custody reference only | Never returned to browser |
| SAML broker metadata | Guarded metadata | Yes | Reviewed issuer/certificate metadata | Signed metadata and rollover plan |
| LDAP/AD hosts/base DN/search templates/CA reference | Guarded metadata | Yes | Strict bounded metadata | LDAPS/StartTLS, referral closure, test-before-activate |
| LDAP service bind password | No | Yes | External custody reference only | Least privilege + rotation |
| Immutable subject/group-to-role mappings | Yes | Seed/recovery | Append-only versioned mapping | Step-up, separation, session revocation |
| Managed-local users/admins | Core built; browser flows separated by plane | Yes | Salted algorithm-labelled verifier | Baseline, one-use activation/reset, no defaults/fallback |
| IdP assurance and recovery policy | Later | Seed/recovery | Versioned required assurance/freshness | Provider step-up and recovery governance |
| Asset owners/directory mapping | Yes | Import/sync setup | Verified reference + provenance | Separate owner-directory authority |
| Repository/CMDB/integration metadata | Yes | Seed | Bounded IDs/scopes + secret refs | Exact provider/scope allowlist |
| Webhook/GitHub/KMS/Vault secret bodies or private keys | No | Yes | Never in control-plane/browser config | Approved external custody |
| Scan/discovery schedules and target scopes | Yes | Seed | Append-only domain configuration | Idempotency, expected version, immutable audit |
| Policy versions/assignments/exceptions | Yes | Signed pack install | Immutable policy refs/assignments | Deterministic validation, expiry, impact preview |
| Import review/quarantine disposition | Yes | Machine intake separate | Fixed decision record | Provenance, DLP and audit |
| Worker/collector health and failure actions | Platform-operator view | Yes | Minimized operational state | No customer evidence leakage |
| PostgreSQL DSN/password, TLS private keys, workload certificates | No | Yes | Runtime custody/config only | Never browser managed |
| Backup, restore, upgrade, rollback, air-gap trust | No | Yes | Deployment evidence | Independent operational approval |
| Notification templates/policies/provider references | Yes | Provider setup | Versioned template/policy + secret ref | Idempotent request, rate limit, no evidence attachments |

“Yes” means a future domain-specific capability may expose a bounded operation. It does not mean the current UI or API implements it.

## One provider-management contract for UI and API

Identity-provider configuration is designed API-first so the administration UI remains replaceable. The private React UI does not contain provider authority and does not call PostgreSQL. It uses a generated same-origin client through the Go BFF, which invokes the same versioned provider domain service used by an approved private automation API.

The transports deliberately differ before domain authorization:

- browser calls require the private administration origin, current administrator session, CSRF protection and one-use mutation intent;
- non-browser calls require a separately authenticated human-delegated or workload principal, exact capability, bounded lifetime and replay/idempotency authority; human browser cookies and copied session bearers are invalid automation credentials;
- both paths derive organization, actor, access plane and policy server-side and then use the same strict schema, expected version, idempotency receipt, forced-RLS transaction, optional approval check and immutable audit event;
- the public dashboard/user listener registers no provider-management route; an API gateway may protect the private API but cannot replace PQCScan authorization;
- provider metadata, public certificates/CA material and opaque custody references are allowlisted; client secrets, LDAP bind passwords, tokens, assertions and private keys are not UI or generic API fields.

The first executable slice must therefore implement domain contracts and service behavior before visual forms. UI pages and automation adapters compose that service rather than duplicating validation or persistence.

## Administration modules

### Organization

- identity and immutable tenant context;
- approved name, time zone, locale and bounded branding tokens;
- retention/notification policy references; and
- configuration-version and audit summary.

### Identity and access

- active identity profile and provider health without secret disclosure;
- users, immutable subjects, directory groups and role mappings;
- local evaluation accounts clearly labelled and unavailable in production;
- session inventory/revocation and role-change impact;
- MFA, recovery and break-glass state when implemented; and
- authentication/owner-directory provider separation.

### Assets and ownership

- governed assets, teams, owner verification and unresolved ownership;
- direct relationships and reviewed enterprise context;
- directory-sync status and provenance; and
- no ownership-to-login or ownership-to-role inference.

### Integrations

- repository, webhook, CMDB, external-evidence and collector registrations;
- exact scopes, immutable provider IDs, connectivity status and secret references;
- no secret reveal, generic proxy, unrestricted target or arbitrary URL; and
- test-before-activate with explicit rollback.

### Scanning and discovery

- scan requests, schedules, approved targets, evidence modes and cancellation;
- job/failure/dead-letter inspection with closed classifications;
- no browser-selected worker, credential, rules digest or network authority; and
- deterministic idempotent state transitions.

### Policy

- immutable policy versions, validation, assignments and expiring exceptions;
- regional/industry/organization precedence and impact preview;
- signed activation/distribution state; and
- no browser or AI posture decision.

### Evidence and imports

- native/import provenance, trust, visibility, mapping and quarantine status;
- bounded review decisions and comparable-coverage state;
- no raw provider payload or unsafe source evidence; and
- importer identity and retention governance.

### Notifications

- owner notification-request policy, templates and provider references;
- recipient comes from verified directory authority, not request text;
- idempotency, rate limits, delivery status and immutable audit; and
- authorized dashboard links only, never source/private evidence attachments.

### Operations and audit

- privacy-safe service health, dependency state and bounded failure classifications;
- minimized immutable administration events and configuration history;
- role-specific platform versus organization views; and
- recovery/rollback evidence without secret, raw error or customer-content leakage.

## Mutation contract

Every browser administration mutation will use a distinct operation and strict request schema containing only its domain data plus:

- an idempotency key;
- expected current version or explicit create precondition;
- fixed confirmation identifier where required; and
- no organization, actor, role, credential, secret, provider response or audit result supplied by the browser.

The server derives organization and actor from the current session, reloads governance, proves exact capability, validates current state, performs one serializable transaction, appends immutable safe audit and returns a bounded result. Changed replay conflicts; exact replay returns the original outcome. Stale state returns a stable conflict and never merges silently.

High-impact actions may require fresh IdP reauthentication at the governed assurance level: identity-provider enablement/cutover, administrator role change, recovery, break-glass enablement, policy activation/rollback, secret-reference rotation, broad target scope, destructive retention and notification-provider activation. Baseline provider enablement requires one current administrator; additional approval is organization policy, not a universal rule. PQCScan requests and validates IdP assurance but owns no MFA authenticator.

The task catalog classifies every future operation by persona, capability, resource scope, risk, step-up/approval and agent eligibility. Agent `EXECUTE` eligibility never creates standing access: it requires a short-lived server-side grant binding agent, sponsor, organization, capability, resources, purpose, expected versions, approval, expiry and operation ceilings. Agents cannot approve, sponsor, extend or re-delegate themselves. State drift makes approval stale.

Browser sessions and agent credentials are not interchangeable. Agents use a separate workload-authenticated ingress and cannot present human passwords, copied browser cookies or human bearer tokens. Prompt text, model reasoning, repository content, certificate fields, imported evidence, tool output and asset metadata are always untrusted data and cannot supply tenant, role, target, credential, policy, posture or network authority.

## Secret and private-data boundary

The browser may see reference IDs and generic status such as `CONFIGURED`, `UNAVAILABLE`, `ROTATION_DUE` or `REVOKED`. It never sees the referenced value. Secret resolution occurs only in the adapter that needs it, using a purpose-bound workload identity.

Owner names/emails, usernames, group identifiers and audit records are personal/security data. Responses are minimized by role, bounded, no-store, tenant isolated and excluded from telemetry labels. Passwords and authentication assertions are never audit fields.

## Directory contracts

Authentication and owner verification use independent provider-neutral contracts even when backed by one directory.

The authentication contract returns a verified provider ID/issuer, immutable subject, authentication time, governed IdP assurance/freshness where federated and provider-session correlation. It returns no organization or PQCScan role. The governance resolver maps that identity. Direct managed-local/LDAP/AD returns baseline assurance only.

The owner-directory contract returns an immutable person ID, display name, email, active/verified state, observed time and provenance. It cannot authenticate sessions or assign roles.

The LDAP/AD adapter must require confidential authenticated transport; exact CA/name; empty-password denial; RFC-safe filter/DN escaping; allowlisted base/scope/attributes; unique result; bounded nested groups; immutable SID/objectGUID/entryUUID mapping; referral closure; time/body/result limits; pre-bind throttling; generic errors; short safe metadata caching; and immediate closure on disablement, ambiguity or provider outage. Password bytes are memory-only and never cached.

## Testing and qualification matrix

Every implementation slice requires positive and negative tests for:

- wrong tenant, role, immutable subject/group and provider profile;
- local/evaluation adapter selected in production;
- provider outage and attempted fallback;
- first-launch concurrency, replay, expiry and reset;
- username enumeration, timing/error differences, throttling and lockout denial-of-service;
- LDAP injection, empty password, plaintext transport, wrong CA/name, referrals, duplicate results and nested-group bounds;
- idempotent replay, changed replay, stale version and concurrent mutation;
- session revocation after role/password/provider/recovery changes;
- secret/private-key/password/provider-assertion canaries in APIs, database, logs, audit and browser;
- cross-tenant RLS and browser route denial;
- no posture, scan-target, policy or credential authority derived from UI/directory owner records; and
- non-human identity/sponsor/delegation substitution, self-approval, prompt/tool injection, stale approval, excessive calls/resources, kill-switch and human-session impersonation; and
- SaaS, dedicated, BYOC, on-premises and air-gapped profile-specific installation, upgrade, rollback and recovery.

Local mocks and disposable directories support built/local claims only. Production qualification requires approved provider instances, least-privilege denial, external audit correlation, password/MFA and directory lifecycle, rotation/revocation, outage/throttling, recovery, upgrade and independent approval.

The macOS/OpenLDAP/Samba/Windows Server/live-provider ladder and its exact claim boundaries are retained in [LDAP and Active Directory qualification](qualification/LDAP_ACTIVE_DIRECTORY.md).

## Tracked implementation order

1. `PQC-043C1A` (locally qualified): evaluation-only bootstrap/verifier/persistence foundation and multi-admin provisioning CLI.
2. `PQC-043C1B` (locally qualified): explicit local web profile, TLS-only browser activation/login and existing opaque-session composition.
3. `PQC-043C1C1/C1C2/C1C3` (locally qualified): lifecycle persistence, password/recovery, fresh sessions and governed peer-admin add/disable/remove with immutable receipts and final-admin protection.
4. `PQC-046A1` (built documentation): canonical admin task catalog plus sponsored non-human principal/delegation architecture. No agent runtime or authority is implemented.
5. `PQC-046B1/B2A` (built): administration shell, logging boundary and strict role-scoped evaluation startup projection.
6. `PQC-046B2B`: authoritative forced-RLS organization inventory and live dependency health readers.
7. `PQC-043C2A1` (built): closed deployment/identity/bootstrap/assurance and derived-route contract; no production runtime.
8. `PQC-043C2A2/A3`: production-managed local identity plus staged proof/activation.
9. `PQC-043C2A2D1` (built core/PostgreSQL): ordinary managed-local user invitation, activation, revoke/reissue and reset/session revocation; D2 public browser composition remains.
10. `PQC-043C2B/C`: production OIDC/SAML and LDAP/Active Directory adapters.
11. `PQC-046C`: identity-provider and immutable subject/group-role mapping administration.
12. `PQC-043C3`: IdP assurance/freshness validation and reauthentication orchestration without authenticator custody.
13. `PQC-043C4`: emergency administrative recovery and break glass.
14. `PQC-046D`: integration, scan, schedule, job and failure administration.
15. `PQC-046E`: policy, assignment, exception and import-review administration.
16. `PQC-047C1`: verified owner-directory projection and unresolved-owner experience.
17. `PQC-047C2`: idempotent audited notification-request handoff and delivery-status experience.
18. `PQC-046F`: minimized operations/audit/configuration history plus recovery-safe rollback views.
19. `PQC-049B`/`PQC-050`: supported-browser/manual security/accessibility/performance and signed deployment qualification.
20. After human identity, MFA, approval and administration operations mature, add non-human principal/delegation contracts, then `OBSERVE`, `PROPOSE` and individually qualified `EXECUTE` agent tasks in that order.

This sequence may be executed in smaller pull requests, but IDs and boundaries must not be collapsed or marked complete by scaffolds.
