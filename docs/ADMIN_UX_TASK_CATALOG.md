# PQCScan administration UX task catalog

## Purpose and status

This is the canonical task inventory for the future PQCScan administration experience. It refines the authority model in [Administration Architecture](ADMINISTRATION_ARCHITECTURE.md) and ADRs 0113 and 0117 into individually buildable operations. The catalog is **built documentation only**. A task is not implemented merely because it appears here.

The catalog covers human administrators and future non-human administrative agents. Human and agent entry points may present tasks differently, but both must reach the same domain-specific authorization, validation, transaction and audit boundary. There is no generic settings proxy, arbitrary SQL interface, unrestricted tool endpoint or universal automation role.

## Catalog vocabulary

### Personas

| Code | Persona | Authority boundary |
|---|---|---|
| `DEPLOY` | Deployment administrator | One installation; runtime, ingress, storage, managed-local bootstrap, custody, backup and upgrade |
| `ORG` | Organization administrator | One organization; governed identity, assets, integrations, scans, policies, evidence and notifications |
| `IAM` | Identity administrator | One organization; users, groups, role mappings, sessions, MFA and recovery |
| `SCAN` | Scan administrator | Approved assets, targets, schedules and operational scan actions |
| `POLICY` | Policy administrator | Immutable policy versions, assignments and expiring exceptions |
| `ANALYST` | Security analyst | Read findings and request reviewed work within assigned scope |
| `AUDITOR` | Auditor | Read minimized evidence, configuration history and immutable audit |
| `OPERATOR` | Platform operator | Deployment health and bounded failure recovery without customer policy/evidence authority |
| `OWNER` | Asset owner | Assigned assets, acknowledgement and notification preferences |
| `AGENT` | Non-human administrative agent | Only an exact, sponsored, expiry-bound delegation; never implicit human or universal admin authority |

### Risk and agent eligibility

| Risk | Meaning | Minimum control |
|---|---|---|
| `R0` | Minimized read | Current authenticated authority and bounded response |
| `R1` | Reversible, narrow mutation | Idempotency, expected version, strict scope and immutable audit |
| `R2` | High-impact mutation | Fresh human step-up, impact preview and explicit confirmation |
| `R3` | Critical authority/custody/destructive mutation | Phishing-resistant step-up and optional or required two-person approval by deployment profile |

| Agent code | Meaning |
|---|---|
| `OBSERVE` | Agent may read the minimized projection |
| `PROPOSE` | Agent may create a non-authoritative proposal or approval request |
| `EXECUTE` | Agent may execute only with an exact short-lived capability grant |
| `HUMAN_ONLY` | No autonomous execution; an accountable human must perform or approve the operation |

`EXECUTE` never means standing administrator access. It requires a server-issued grant bound to actor, organization, capability, resources, purpose, expected versions, validity window, operation ceiling and any approval.

## Required task contract

Every implemented task must define:

- stable task ID and user outcome;
- human persona and exact server capability;
- tenant and resource scope;
- prerequisites and current-state version;
- strict read or mutation schema;
- idempotency and changed-replay behavior;
- risk tier, step-up and approval requirements;
- impact preview and confirmation rules;
- immutable safe audit event;
- secret, private-key, password and personal-data exclusions;
- bounded success, denied, conflict, unavailable and retry behavior;
- permitted agent mode and delegation constraints;
- tests for tenant, role, replay, concurrency, stale version and canaries; and
- status using the project charter vocabulary.

## Organization overview

| ID | Task | Persona | Risk | Agent | Delivery |
|---|---|---|---|---|---|
| `ADM-OVW-001` | View organization administration readiness and unresolved actions | ORG, AUDITOR | R0 | OBSERVE | `PQC-046B` |
| `ADM-OVW-002` | View active configuration versions and recent high-impact changes | ORG, AUDITOR | R0 | OBSERVE | `PQC-046B/F` |
| `ADM-OVW-003` | View identity, integration, schedule, evidence and notification health without secrets | ORG, OPERATOR | R0 | OBSERVE | `PQC-046B/F` |
| `ADM-OVW-004` | Update bounded organization display, locale, time-zone and approved branding tokens | ORG | R1 | PROPOSE | `PQC-046F` |

The landing experience prioritizes actions requiring attention: unavailable identity providers, insufficient active administrators, missing MFA, unowned assets, stale discovery, failed integrations, quarantined imports and expiring exceptions. It does not calculate cryptographic posture.

## People, access and local lifecycle

| ID | Task | Persona | Risk | Agent | Delivery |
|---|---|---|---|---|---|
| `ADM-IAM-001` | Change the current local evaluation password and rotate the session | ORG self | R2 | HUMAN_ONLY | `PQC-043C1C2` |
| `ADM-IAM-002` | Initiate one-use local evaluation recovery through operator governance | DEPLOY | R2 | PROPOSE | `PQC-043C1C2` |
| `ADM-IAM-003` | Complete one-use recovery and issue a fresh session | ORG subject | R2 | HUMAN_ONLY | `PQC-043C1C2` |
| `ADM-IAM-004` | Add a governed account to the administrator group or stage an exact external group mapping | IAM | R3 | PROPOSE | `PQC-043C1C3/043C2A3A/046C` |
| `ADM-IAM-005` | View account, role, lifecycle, MFA and session status | IAM, AUDITOR | R0 | OBSERVE | `PQC-043C1C3/046C` |
| `ADM-IAM-006` | Disable an administrator and revoke current sessions | IAM | R3 | PROPOSE | `PQC-043C1C3/046C` |
| `ADM-IAM-007` | Terminally remove a local verifier while retaining safe history | IAM | R3 | PROPOSE | `PQC-043C1C3` |
| `ADM-IAM-008` | Revoke one or all sessions for an exact principal | IAM | R2 | EXECUTE | `PQC-043C1C3/046C` |
| `ADM-IAM-009` | Assign or remove an immutable role mapping | IAM | R3 | PROPOSE | `PQC-046C` |
| `ADM-IAM-010` | Preview effective capability and resource scope before role change | IAM, AUDITOR | R0 | OBSERVE | `PQC-046C` |
| `ADM-IAM-011` | Review dormant, overprivileged or expiring assignments | IAM, AUDITOR | R0 | OBSERVE | `PQC-046C` |
| `ADM-IAM-012` | Perform a periodic access review and record disposition | IAM, AUDITOR | R2 | PROPOSE | future governance |
| `ADM-IAM-013` | Require or revalidate governed IdP assurance for an administrator operation | IAM, subject/session | R3 | HUMAN_ONLY | `PQC-043C3` |
| `ADM-IAM-014` | Activate time-bound privileged authority | eligible human | R3 | HUMAN_ONLY | future governance |

`ADM-IAM-001` through `ADM-IAM-003` are locally qualified in the evaluation-only local identity profile by `PQC-043C1C2`/ADR 0118. Their production status remains unqualified and local password remains production-unselectable.

`ADM-IAM-004` through `ADM-IAM-008` are locally qualified for the evaluation local-account profile by `PQC-043C1C3`/ADR 0119, except production MFA/two-person approval enforcement. External identity mappings remain `PQC-046C`.

The final-active-administrator invariant applies to every disable, removal, mapping and directory synchronization path. An agent cannot approve its own sponsorship, role, delegation or recovery.

## Identity providers and directories

| ID | Task | Persona | Risk | Agent | Delivery |
|---|---|---|---|---|---|
| `ADM-IDP-001` | View the active authentication profile and safe provider health | IAM, ORG | R0 | OBSERVE | `PQC-046B/C` |
| `ADM-IDP-002` | Create a bounded provider-metadata draft with opaque custody references | IAM, DEPLOY | R2 | PROPOSE | `PQC-046C` |
| `ADM-IDP-003` | Test issuer, endpoint, CA, claim or directory mapping without activation | IAM, DEPLOY | R2 | EXECUTE | `PQC-046C` |
| `ADM-IDP-004` | Preview affected subjects, mappings and sessions | IAM | R0 | OBSERVE | `PQC-046C` |
| `ADM-IDP-005` | Atomically enable, cut over or explicitly roll back one tested identity configuration | IAM | R2 | PROPOSE | `PQC-043C2B3/046C` |
| `ADM-IDP-006` | Rotate an opaque provider-secret or CA reference | DEPLOY | R3 | PROPOSE | `PQC-046C` |
| `ADM-IDP-007` | Review group-to-role and directory-owner synchronization state | IAM, ORG | R0 | OBSERVE | `PQC-046C/047C1` |

Configuration progresses through `DRAFT`, `STAGED`, `TESTED`, `ACTIVE`, `DISABLED` or `REVOKED`. One current private administrator is sufficient for `ADM-IDP-002`–`005` by default; organization policy may elevate enablement/cutover to fresh assurance, a change window or additional approval. Test login creates no normal role/session. Provider outage never selects another profile, and rollback is an explicit mutation. Passwords, assertions, bind secrets, tokens and private keys are not browser or agent task fields.

Each `ADM-IDP-*` task is backed by one versioned private provider-management API and domain service. The human UI uses the private BFF; approved automation uses a separately authenticated, capability-bounded adapter. Both execute identical tenant, policy, expected-version, idempotency, RLS and audit rules. No public-user route, direct database mutation or UI-only authority is permitted.

## Assets and ownership

| ID | Task | Persona | Risk | Agent | Delivery |
|---|---|---|---|---|---|
| `ADM-AST-001` | View governed assets, owner state and unresolved ownership | ORG, ANALYST, AUDITOR | R0 | OBSERVE | `PQC-046B/047C1` |
| `ADM-AST-002` | Register or import bounded asset metadata | ORG | R1 | EXECUTE | `PQC-046D` |
| `ADM-AST-003` | Assign a directory-verified person owner and team | ORG | R2 | PROPOSE | `PQC-047C1` |
| `ADM-AST-004` | Add a reviewed typed relationship between existing same-tenant assets | ORG | R1 | EXECUTE | `PQC-046D` |
| `ADM-AST-005` | Review and reconcile duplicate asset identities without rewriting history | ORG | R2 | PROPOSE | future asset governance |
| `ADM-AST-006` | Retire an asset with a closed reason and retained history | ORG | R2 | PROPOSE | `PQC-046D` |

Owner records and asset relationships are descriptive governance. They cannot authenticate, assign a role, authorize a target, trigger recursive traversal or alter posture.

## Integrations, scanning and discovery

| ID | Task | Persona | Risk | Agent | Delivery |
|---|---|---|---|---|---|
| `ADM-INT-001` | View registered integrations, exact scope and safe credential-reference state | ORG, SCAN | R0 | OBSERVE | `PQC-046B/D` |
| `ADM-INT-002` | Register a bounded repository, webhook, collector, CMDB or import integration | ORG | R2 | PROPOSE | `PQC-046D` |
| `ADM-INT-003` | Test connectivity and exact scope before activation | ORG, SCAN | R2 | EXECUTE | `PQC-046D` |
| `ADM-INT-004` | Activate, suspend or revoke an integration | ORG | R3 | PROPOSE | `PQC-046D` |
| `ADM-SCN-001` | View approved targets, schedules and lifecycle status | ORG, SCAN, AUDITOR | R0 | OBSERVE | `PQC-046B/D` |
| `ADM-SCN-002` | Request one scan using current governed target, rules and policy | SCAN | R1 | EXECUTE | `PQC-046D` |
| `ADM-SCN-003` | Create or change a bounded discovery schedule | SCAN | R2 | PROPOSE | `PQC-046D` |
| `ADM-SCN-004` | Pause or resume an existing schedule | SCAN | R1 | EXECUTE | `PQC-046D` |
| `ADM-SCN-005` | Cancel an eligible job | SCAN | R1 | EXECUTE | `PQC-046D` |
| `ADM-SCN-006` | Inspect a classified failure or dead-lettered job | SCAN, OPERATOR | R0 | OBSERVE | `PQC-046D/F` |
| `ADM-SCN-007` | Retry a failed operation after reloading current governance | SCAN, OPERATOR | R1 | EXECUTE | `PQC-046D/F` |

An agent may never choose worker identity, provider credentials, local paths, arbitrary URLs, signing keys, rules digests, execution mode or network authority. Untrusted repository, event, certificate and evidence text cannot become an agent instruction.

## Policy, evidence and exceptions

| ID | Task | Persona | Risk | Agent | Delivery |
|---|---|---|---|---|---|
| `ADM-POL-001` | View immutable policies, assignments and precedence | POLICY, AUDITOR | R0 | OBSERVE | `PQC-046B/E` |
| `ADM-POL-002` | Register and validate a signed immutable policy version | POLICY | R2 | PROPOSE | `PQC-026`–`PQC-031` |
| `ADM-POL-003` | Preview deterministic impact before assignment or activation | POLICY, ANALYST | R0 | OBSERVE | `PQC-029` |
| `ADM-POL-004` | Assign or roll back an approved policy version | POLICY | R3 | PROPOSE | `PQC-027/029` |
| `ADM-POL-005` | Request an expiry-bound exception with owner and justification | ANALYST, OWNER | R2 | PROPOSE | `PQC-028` |
| `ADM-POL-006` | Approve, reject or revoke an exception | POLICY | R3 | HUMAN_ONLY | `PQC-028` |
| `ADM-EVD-001` | View native/imported provenance, visibility and coverage limits | ORG, ANALYST, AUDITOR | R0 | OBSERVE | `PQC-046B/E` |
| `ADM-EVD-002` | Review a quarantined normalized import | ORG, ANALYST | R0 | OBSERVE | `PQC-046E` |
| `ADM-EVD-003` | Accept, reject or request correction of a quarantined import | ORG | R2 | PROPOSE | `PQC-046E` |
| `ADM-EVD-004` | Request an approved bounded export | ORG, AUDITOR | R2 | PROPOSE | `PQC-037`–`PQC-040` |

Only deterministic versioned policy produces cryptographic posture. AI and other agents may explain, compare or propose; they cannot assign, override, suppress or upgrade RED, YELLOW, GREEN or GRAY.

## Notifications, operations and audit

Audit is mandatory and level-independent. User activity is minimized; diagnostic `ERROR`/`WARN`/`INFO` and time-bounded `DEBUG` are separate governed controls. See `ADMIN_ACTIVITY_LOGGING.md`.

| ID | Task | Persona | Risk | Agent | Delivery |
|---|---|---|---|---|---|
| `ADM-NTF-001` | View approved templates, notification policy and provider-reference state | ORG | R0 | OBSERVE | `PQC-047C2` |
| `ADM-NTF-002` | Preview an owner notification with authorized links and no attachments | ORG, OWNER | R0 | OBSERVE | `PQC-047C2` |
| `ADM-NTF-003` | Request idempotent delivery to a directory-verified recipient | ORG | R2 | EXECUTE | `PQC-047C2` |
| `ADM-NTF-004` | View bounded delivery status and fixed failure reason | ORG, OWNER | R0 | OBSERVE | `PQC-047C2` |
| `ADM-OPS-001` | View privacy-safe service and dependency health | OPERATOR, ORG | R0 | OBSERVE | `PQC-046B/F` |
| `ADM-OPS-002` | Perform an approved bounded recovery action | OPERATOR | R2 | EXECUTE | `PQC-046F` |
| `ADM-AUD-001` | Search minimized immutable administrative events | ORG, AUDITOR | R0 | OBSERVE | `PQC-046F` |
| `ADM-AUD-002` | Compare safe configuration versions and rollback eligibility | ORG, AUDITOR | R0 | OBSERVE | `PQC-046F` |
| `ADM-AUD-003` | Export an approved bounded audit interval | AUDITOR | R2 | PROPOSE | `PQC-046F` |

Recipient authority comes from the verified owner directory, never agent-generated text. Audit export remains a distinct governed task and must not become a generic database export.

## Deployment-only operations

The organization browser and agent APIs do not manage:

- PostgreSQL DSNs or passwords;
- TLS, result-signing or GitHub App private keys;
- KMS/HSM/Vault credentials or secret bodies;
- workload certificate private material;
- backup encryption keys;
- Kubernetes service-account or node authority;
- production ingress trust anchors;
- installation, upgrade, rollback or air-gap trust packages; or
- emergency platform recovery credentials.

These are deployment-plane operations with separate identity, tooling, approval and evidence. A future deployment agent requires a separate design and cannot inherit organization-agent grants.

## Agent administration contract

### Principal and sponsorship

The identity model reserves distinct `HUMAN`, `WORKLOAD`, `AUTOMATION` and `AI_AGENT` principal kinds. An administrative agent has an immutable tenant-local identity, registered blueprint/type and version, approved runtime identity, lifecycle state and accountable human sponsor or sponsor group. It does not authenticate with a human password, browser cookie or copied human token.

### Delegation

Every executable agent request must resolve one current server-side delegation containing:

- immutable organization, agent and sponsor identities;
- exact capability and resource identifiers;
- fixed purpose and risk tier;
- expected resource/configuration versions;
- approval identity and approval version when required;
- not-before and expiry times;
- maximum operations, affected resources and concurrency;
- permitted ingress, audience and runtime identity; and
- revocation and consumption state.

The request body cannot broaden or renew the delegation. Delegation expiry, sponsor disablement, agent disablement, approval withdrawal, resource-version drift or dependency uncertainty denies execution. There is no fallback to a human role, static API key or broader service account.

### Separate ingress, shared domain operation

Human browsers use the Go BFF and opaque session. Agents use a separate authenticated API-gateway or direct-service route with workload identity such as mTLS/SPIFFE or federated OAuth. Both invoke the same domain operation after independent authentication and authorization. The gateway is an edge control; the control plane remains final authority.

### Safe action sequence

```text
Observe → Propose → Validate → Preview → Approve → Execute → Verify → Audit
```

Approval binds the exact action, target, versions, impact digest and expiry. Changed state makes approval stale. High-risk actions remain `HUMAN_ONLY` or require a fresh human approval even when an agent prepares the proposal.

### Agent audit

Every attempted privileged action records safe identifiers for the acting agent, human sponsor, human approver when present, delegation, capability, target, expected/current versions, result, time and correlation ID. It may record an allowlisted agent blueprint/tool version and a safe configuration or plan digest. Raw prompts, chain-of-thought, target content, evidence bodies, passwords, tokens, private keys, provider assertions and model credentials are prohibited.

### Agent-specific closure

- Prompt, tool-output and evidence injection cannot create authority.
- Agents receive closed task schemas, not shell, SQL, arbitrary HTTP or generic settings tools.
- Tool manifests and runtime versions are allowlisted and revocable.
- Per-grant time, call, resource, concurrency and cost ceilings prevent runaway execution.
- A global and per-agent kill switch invalidates new operations.
- Agents cannot sponsor, approve, extend or grant themselves authority.
- Agents cannot change deterministic posture or execute remediation through scanner authority.
- Agent output is untrusted input until schema, authorization and current state are revalidated.
- Cross-agent delegation is prohibited until a separate reviewed protocol is approved.

## Implementation sequence

1. Complete `PQC-043C1C2` human browser password change and recovery.
2. Build `PQC-043C1C3` human administrator lifecycle operations and UI using catalog tasks `ADM-IAM-004` through `ADM-IAM-008`.
3. Build `PQC-046B` read-only administration shell and safe status projections.
4. Add production identity, MFA and remaining human administration domains.
5. Add provider-neutral non-human principal, sponsorship, delegation and approval contracts without an executable agent.
6. Add read-only `OBSERVE` agent access first.
7. Add `PROPOSE` workflows and human approvals.
8. Qualify individually approved `EXECUTE` tasks only after adversarial prompt/tool/tenant/replay/runaway tests.

No autonomous administrative agent is built or production qualified by this catalog.
