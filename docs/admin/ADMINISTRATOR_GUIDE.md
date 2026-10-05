# PQCScan administrator guide

**JWT source requests (C9C):** rescans can now show owned JavaScript
jsonwebtoken/jws signing, verification and streaming-factory sites. A source
algorithm request is not proof of a valid token, key strength or installed runtime.
Verification allowlists do not identify the algorithm actually used. Unsigned
none requests fail classical assessment; unknowns remain review/GRAY. Historical
reports stay unchanged and rule-pinned hosted jobs require deliberate compatible
registration. [Measured scope](../SCANNER_QUALITY.md).

**Java generic hash/KDF factories (C9B):** new scans can identify selected
`MessageDigest.getInstance` and `SecretKeyFactory.getInstance` requests. SHA/SHA1
aliases are recognized as the common SHA-1 selector, while dynamic/custom selectors
remain unknown. MD5/SHA-1, ARCFOUR/RC4 and obsolete DES/TDEA/legacy-PBE selections
retain a classical failure; PBKDF2/HMAC-SHA1 is YELLOW for legacy review, and
PBE/PBKDF2 PRFs are not double-counted as standalone hashes. Factory
presence does not prove use, provider, salt, iteration count, generated key or
strength. Existing reports are unchanged and rescans may change findings. See the
[source boundaries and measured sample](../SCANNER_QUALITY.md) and [support
matrix](../SCANNER_SUPPORT_MATRIX.md).

**Go RSA signatures (C9A):** rescans may add separate signing/verification
findings without source changes. Hash/padding are declared source parameters;
actual key size/strength, digest correctness and runtime success remain unknown.
Unknown PSS options are not silently treated as a modern hash. A count increase
is new visibility, not remediation. [Report guidance](../ASSESSMENT_AND_REPORTS.md).

**C8C4C:** nullable and selected readonly field calls can now appear as source
observations. Conditional/declared-field wording is not runtime or key assurance.
Injection, reference escape, reassignment and ambiguous class/state remain unknown;
format/budget failure is failed coverage, not a successful empty scan. No project
execution or key inspection occurs. [Report guidance](../ASSESSMENT_AND_REPORTS.md).

**C8C4B:** selected same-file global/global:: imports and aliases are recognized
without building projects. Imports from sibling namespaces, conditional/ambiguous
declarations and cross-file compilation membership do not establish ownership.
Weak HMAC factory verdicts remain after safe evidence pruning. Findings are source
observations, not approved runtime behavior. [Interpretation](../ASSESSMENT_AND_REPORTS.md).

**Current .NET interpretation (C8C4A):** all nine selected Otp.NET source sites
are now represented, superseding the historical ADR 0240 checkpoint below.
Framework declarations add context, not algorithms or proof that a deployed
system uses that runtime. Conditional/unresolved markers need further evidence;
no SDK, key or import is acquired. Counts alone are not qualified accuracy.
[Report guidance](../ASSESSMENT_AND_REPORTS.md) and [limits](../adr/0247-declared-dotnet-framework-context.md).

**C#/.NET measurement (ADR 0240):** the pinned historical Otp.NET specimen exposes
three HMAC constructors, but six other authored direct API observations are
missing. Constructor output also overstates operation certainty. GRAY readiness
and unknown key size/strength are not approval or evidence that no other crypto
exists; SHA-1 MAC receives classical YELLOW review. No signing file or actual key
is collected. This is source-only evidence, not a dependency recommendation or
current .NET qualification. See [report/check guidance](../SCANNER_QUALITY.md).

**Java configuration interpretation (ADR 0239):** selected constants/helpers can
now reveal a configured algorithm and requested key size. A key-factory label and
“Requested key size (configuration only)” do not prove generation, entropy,
strength or actual use. The public sample's 512-bit request is visible while its
computed size/algorithm getters remain unknown. Known obsolete selections are
flagged; other factory evidence remains GRAY and cannot pass minimum-actual-key
requirements. Counts/rules may change after a rescan; old reports/suppressions
are not rewritten. See [demonstration and limits](../SCANNER_QUALITY.md).

**Java/JCA inventory (ADR 0238):** the pinned Java OTP sample now shows six neutral factory/probe findings in both modes. “Unknown MAC algorithm” and “Unknown symmetric-key algorithm” mean the API is visible but its algorithm, key properties and real operation are not established. Four CBOM records are source files, not invented library dependencies. All-GRAY remains insufficient evidence, not an approved asset. Counts can increase after rescanning with new rules without source changes. Next C7B traces selected local configuration. See [quality evidence and report example](../SCANNER_QUALITY.md).

**JavaScript HMAC scan interpretation:** new repository scans can connect selected local JavaScript imports to HMAC constructors and factories. Findings remain MEDIUM-confidence source observations. The pinned sample now exposes the MD5-backed HMAC call with classical RED under the existing profile, while dynamic wrapper consumers retain unknown hash. Counts can change on a rescan; this does not mean source remediation occurred. Incomplete or unsupported inspection remains GRAY. See [supported forms and limits](../SCANNER_SUPPORT_MATRIX.md) and [manual test guidance](../SCANNER_QUALITY.md).

**Scoped quantum evidence (ADR 0225):** the new `quantum-evidence --report` command is a local analyst preview, not an organization-policy activation or a dashboard permission. A negotiated hybrid group proves only one TLS handshake's key-establishment observation; it does not approve certificate authentication or the asset. Do not upload or use the preview as an accepted scan or a GREEN decision. See the [positive-evidence guide](../QUANTUM_POSITIVE_EVIDENCE.md).

**Organization-policy dashboard view (ADR 0224):** after a new governed native scan is accepted, authorized asset detail and history show a separate organization-policy result, its exact profile identity, coverage and counts. PASS means only the selected policy's recorded requirements passed; it is not PQC GREEN. Historical native records say “not recorded” and imports say “not applicable”; neither is silently re-evaluated. Full profile text and individual rule decisions are intentionally absent from ordinary dashboard reads. Do not publish confidential policy definitions through other channels.

**Hosted policy checkpoint (ADRs 0222/0223):** newly created governed jobs require a registered, compatible profile. A capable runner retrieves it under its active lease, evaluates the final report, signs both report and decision, and the control plane independently recomputes the decision before acceptance. Historical reference-only jobs remain marked by their old schema; do not interpret those as evaluated. Full policy text must not be disclosed through general user views. See [policy design](../CRYPTOGRAPHIC_POLICY_DESIGN.md).

Policy-aware HTML now includes **View evaluated policy — exact snapshot**. New result 1.2 captures the definition used, not the latest file; older results state when it is unavailable. Treat full policy text as internal information. See [policy guide](../POLICY_REQUIREMENT_EVALUATION.md).

Selected local policy checks now appear directly in report.html, with policy version, required/observed values and explanations. See [policy report guide](../POLICY_REQUIREMENT_EVALUATION.md). Built-in assessment stays separate; local sidecars are not imported into hosted history, while accepted hosted decisions have the distinct minimized view above. Multi-policy composition remains open.

Normal repository scans can now use an explicitly digest-pinned local policy; see [selection guide](../POLICY_REQUIREMENT_EVALUATION.md). Local file selection is not organizational approval, and policy sidecars are not yet persisted with scan history.

Local policy requirement testing is now executable: see [policy preview guide](../POLICY_REQUIREMENT_EVALUATION.md). It reads saved artifacts only; PASS is not posture approval, activation or signature verification.

**Assessment update:** See [corrected assessment and reports](../ASSESSMENT_AND_REPORTS.md). New native reports use schema 1.5/evaluator v2; review receiver compatibility before rollout, preserve history and rescan old approvals. Organization-policy registration is still not uploaded-policy execution.

D1 adds recorded npm crypto-library versions to CLI JSON/HTML CBOM output. Requested and recorded versions are separate; neither proves algorithm usage. Multiple versions may be legitimate and are not automatically reconciled. The dashboard algorithm list must not infer algorithms from these dependency names. See [lockfile evidence and testing](../LOCKFILE_EVIDENCE.md).

C3 confirms that actual scanned RSA key sizes reach the dashboard rendering: 2048/3072-bit values came from accepted scan evidence, not invented UI fixture values. This was a controlled evaluation test, not a live production login. Its RED PQC and GRAY classical/standards states are preserved. See [acceptance checkpoint](../SCANNER_ACCEPTANCE_CHECKPOINT.md).

C2B can identify a literal key size passed through a simple local wrapper. This describes one observed call, not every possible use of that function. A displayed 3072-bit size can therefore coexist with classical review/GRAY; a known 1024-bit local call still receives RED. Ambiguous or cross-file callers remain unknown. See ADR 0215 for the supported boundary.

C2A improves native Python imported-function detection. A new finding may reflect better detection, not newly introduced code. Unresolved key sizes—including wrapper-provided values—remain unassessed; a public exponent is not a key size. The lexical fallback has lower coverage and is labelled separately. See [measurement limits](../SCANNER_QUALITY.md).

C1B now distinguishes "AES block created; mode unresolved" from "GCM constructed; block algorithm unresolved." Neither proves safe AES-GCM use. Expect review/GRAY until sufficient evidence exists; known short GCM tags can still be RED on the separate classical-security view. Do not interpret a new GRAY result as a newly introduced vulnerability or an automatic remediation. See ADR 0213.

PQC-052C1A removes two classes of Go false alarms; finding counts and derived posture can change on re-scan without a source change. That is not automatic remediation or full ecosystem qualification. The remaining AES-constructor/GCM issue is explicitly next under C1B. See [scanner quality](../SCANNER_QUALITY.md).

New scans now report Maven's omitted dependency scope as `compile`, not the earlier `runtime`; historical reports are unchanged. Python versions can include constraint operators such as `==` or `>=` and are not installed-version proof. TLS tests confirm hybrid key exchange plus an RSA certificate remains transitional YELLOW rather than fully GREEN. See ADR 0211 for this bounded local evidence.

Dependency manifests show declared libraries and version constraints, not proof that an algorithm is used or that a particular version is installed. B2B measures these declarations separately. A manifest-only inventory remains insufficient for complete source coverage; do not interpret successful dependency detection as GREEN or compliant. See [measurement limits](../SCANNER_QUALITY.md).

The scanner's development quality corpus includes synthetic and licensed public examples. Source-kind labels distinguish them; neither kind proves customer-environment coverage. The new MD5/SHA-1 examples test inventory detection, not whether those uses meet your organization's policy. See [measurement limits](../SCANNER_QUALITY.md).

Scanner quality currently has a 31-case synthetic measurement foundation, not approved enterprise accuracy. [Quality results](../SCANNER_QUALITY.md) expose missed/extra findings and parameter gaps. Capability labels and detector confidence are not measured probabilities; do not interpret a passing regression test as complete inventory or compliance.

Cryptographic policy status: organization-admin APIs can register immutable JSON profiles, but uploading/registering one does not currently enable general custom-rule enforcement. The Auth policy UI governs provider administration, not cryptographic posture. Planned workflow: author/upload structured requirements, validate, preview, authorize and activate an immutable assignment. Named-standard results and underlying violations remain visible when organizational exceptions exist. See [policy design](../CRYPTOGRAPHIC_POLICY_DESIGN.md) for accepted behavior and open choices.

ADR 0204 locally qualifies the joined direct user/admin login service with real TLS and PostgreSQL plus synthetic external providers. ADR 0205 adds a separate mTLS-authenticated gateway profile and matched-image release contract. The public and private sites have distinct external-login cookies and gateway identities; private provider routes remain inaccessible from the public plane. Administrators still cannot choose Vault/database/listener/gateway authority from the UI. `/readyz` becoming unavailable means external login/custody cleanup is not currently trustworthy; it does not select managed-local or another provider. This is not a released production service or live IdP qualification. See [Direct web runtime](../DIRECT_WEB_RUNTIME.md) and [Authenticated gateway and matched web packaging](../AUTHENTICATED_GATEWAY_AND_WEB_PACKAGING.md).

ADR 0203 adds the private service watchdog for the Vault-backed login/session material path. It checks the approved Vault profile and both cleanup ledgers continuously. Administrators should see only READY/UNREADY service health, never token/reference/Vault details. UNREADY means new or affected external login must fail without a weaker fallback; the operator restores the dependency and the watchdog retries automatically. This is built/cloud-free tested but not yet exposed by a deployable administration listener.

ADR 0202 adds the first concrete Vault option for the confidential nonce/PKCE and external provider-token material described below. Organization administrators cannot select paths, keys, algorithms or view/export material from the provider UI. A platform operator must install the exact certificate-authenticated Transit/KV profile and qualify it for the deployment. The current adapter is built/cloud-free tested but not yet packaged with the web listeners or production-qualified. See [Vault web material custody](../VAULT_WEB_MATERIAL_CUSTODY.md).

Provider access and refresh tokens now have a production-class custody workflow that binds them to the exact active session before any browser cookie is issued. Administrators cannot view, export, edit or choose the token store from the provider page. Platform operators must install and qualify the deployment's external custody adapter. If it is unavailable, affected sessions fail and no weaker login method is selected. Rotation may require the user to sign in again after a partial failure, but the previous session is never restored.

OIDC/SAML login-in-progress records can now be made restart-safe without storing their confidential nonce or PKCE verifier in PostgreSQL. This is deployment infrastructure, not an administrator-editable setting: the platform operator must install and qualify a production custody adapter before an external provider can be enabled. The provider page must never display custody contents. If custody or reconciliation is unavailable, new or affected logins fail safely and no weaker provider is selected.

The B4D1 foundation now separates the future user site and administration site at the listening-port boundary. The public listener cannot serve `/admin`; the private listener cannot serve public `/v1` APIs, and cookies from one plane are rejected on the other. This is not yet a deployable administrator site: production authentication-intent custody, external token custody and packaging remain D2-D4. Even after packaging, the platform operator must keep the private address off public networks.

Provider administration is now protected by an outer production operation boundary when deployed. It authenticates your current session, applies a shared per-operation rate limit across replicas and enforces one bounded request deadline. A `429` means the fixed window is temporarily full; wait for `Retry-After` rather than changing request IDs or providers. Retention is not an administrator-page delete function: a database operator runs the bounded `pqcscan-db retain-provider-history` command under the organization’s approved retention/legal-hold policy. Current policies, minimized provider test records and audit remain available.

ADR 0197 makes the production **Test Provider** action server-authoritative. The browser starts the test but cannot choose trust, callback, client mode, credential custody, provider version or proof facts. PQCScan reloads the current candidate and requires one exact deployment-owned OIDC, SAML-brokered or LDAP resolver before contacting the provider. A passed test leaves the provider inactive and creates no login session or role. Missing or changed source authority fails without falling back. The current repository provides this production-class boundary, not a deployed listener or qualified external provider.

Direct LDAP now has locally qualified evaluation login/session foundations, but it is not a deployed production login option. The private page can create/test an LDAP candidate; a successful test records stable `entryUUID` identity/group proof. Backend cutover additionally requires an exact fresh deployment runtime capability. The page now shows `Available` or `Unavailable` for the exact candidate runtime and keeps enablement closed when it cannot verify availability. Never paste a service password or CA/private-key body; only the dedicated login/test forms accept one user password for one request. Samba AD-compatible binary GUID/SID and nested-group behavior is locally qualified, but Active Directory remains disabled until a reviewed channel-protection transport and Windows/customer qualification exist. See [directory identity](../DIRECTORY_IDENTITY.md).

Enablement and rollback now require explicit review and confirmation (ADR 0180). Select a TESTED provider to enable it; select the current ACTIVE provider to roll back within its approved window. The server rechecks test freshness and organization requirements. Administration-plane changes may end your session; sign in through the active approved provider and inspect current state if the outcome is uncertain. The [local lab](../LOCAL_PROVIDER_TEST_LAB.md) demonstrates user-plane changes while preserving administrator access.

ADRs 0190/0191 require the deployment to attest that the exact OIDC, SAML-brokered or LDAP login/session runtime is installed before enablement, and show a minimized result privately. Restoring a previous external provider requires a fresh attestation for that provider too. A passing provider test or displayed `Available` status is not enough: confirmation independently checks again. Do not retry by changing provider IDs, versions or policy evidence, and never treat managed-local as an outage fallback.

ADR 0192 strengthens organization policies that require another approver. The approval is accepted only if the second subject is different and still holds a fresh grant in the exact current administrator group/provider. Evaluation sources cannot enter a production workflow. Concrete production grant, custody, policy and approval adapters are still being built; do not treat this contract as a deployed approval system.

ADR 0193 now makes managed-local grant and credential-custody checks concrete through PostgreSQL. After administration switches to an external provider, local membership is no longer current authority; the exact configured external group and approved token-custody adapter must validate. Missing external integration denies administration rather than falling back. External group/token-custody adapters remain unqualified; durable policy/approval authoring is supplied by ADRs 0194/0195 below.

ADRs 0194-0196 create an explicit provider-change baseline and guarded private editor. Choose **Edit policy** to create a replacement proposal, or **Reset to baseline** to propose AAL1/15 minutes/no mandatory second approver. Use **Activate policy version** only when status is `READY_TO_ACTIVATE`; `AWAITING_APPROVAL` needs a different current administrator. **Withdraw proposal** cancels your own actionable proposal without deleting its audit history. Applied, withdrawn, superseded and expired items appear in collapsed history. Policy versions cannot be deleted. Never edit these tables with SQL.

This authentication-change policy does not evaluate algorithms and cannot set RED, YELLOW, GREEN or GRAY. Cryptographic posture policies remain in the separate policy-profile workflow.

Test Provider is now usable in the [disposable authenticated lab](../LOCAL_PROVIDER_TEST_LAB.md) (ADR 0179). It signs in through a local test IdP and saves the verified result in PostgreSQL. A successful test marks the candidate TESTED and leaves it inactive; MFA follows organization policy. The separate synthetic preview keeps this control disabled. The normal local-web launcher remains unchanged; use the dedicated lab script for this flow.

Provider-test progress now has a persistent start/claim record (ADR 0177). An interrupted claimed test cannot silently rerun an identity-provider code; a new test will be needed. This checkpoint adds no manual Test Provider button. The remaining work is the private browser flow and verified result handoff.

Provider testing is being connected to the UI. The verification component now checks one login against the proposed provider and required group (ADR 0176). Testing does not enable login or assign a role; MFA depends on organization policy. The Test Provider button and browser ceremony are not available in this checkpoint.

B3D3's [provider preview](../PROVIDER_ADMIN_UI.md) now includes guarded Create Candidate. In preview mode it changes only in-memory sample data and always creates DRAFT. Never paste credentials, certificates or keys; the form intentionally has no credential field. Trusted Test Provider, Enable/Rollback and the existing private login environment integration remain unfinished.

The migration-065 upgrade correction preserves existing rollback targets; it requires no change to your login settings. B3D2's guarded API is built, while provider change forms and live UI composition remain unfinished. Database operators should use the [database guide](DATABASE_OPERATIONS.md), not reset migration history.

The guarded provider-change API/workflow and private screens are built and locally tested. Read the [plain-language workflow](../PROVIDER_BROWSER_WORKFLOW.md). One current administrator is sufficient under baseline policy; additional assurance/approval is policy-dependent. The synthetic preview and disposable lab remain evaluation-only, while production source/listener work remains B4.

After an administration-provider switch, the former local administrator cannot authorize new provider changes. Explicit rollback requires the currently selected provider's administrator; an old local account is not an emergency fallback. The browser controls for this workflow are not yet available.

- **Audience:** organization administrators, platform administrators, installers, and security owners
- **Applies to:** source `0.100.0`
- **Status:** Built guide; linked capabilities have individual qualification status
- **Last reviewed:** 2026-09-09

## What an administrator is responsible for

PQCScan separates deployment authority from organization authority. Platform administrators operate infrastructure and service health. Organization administrators govern their organization’s assets, owners, identity mappings, scan configuration, policy selection, and reviewed exceptions. One person may hold both roles in evaluation, but production should grant each authority explicitly.

Administrators do not decide RED, YELLOW, GREEN, or GRAY. The deterministic, versioned policy engine does. Administrative changes can select approved policy or evidence sources, but cannot override posture calculations outside governed exception contracts.

## Start here

1. Read [Current status](../STATUS.md) and confirm that the required capability is built and appropriately qualified.
2. Select a [deployment profile](../DEPLOYMENT_ARCHITECTURE.md): local evaluation, SaaS, dedicated, BYOC, on-premises, or air-gapped.
3. Establish PostgreSQL and migration ownership using [Database operations](DATABASE_OPERATIONS.md).
4. Complete the private managed-local administration bootstrap. External identity is not an installation prerequisite.
5. After activation, optionally add user or administration identity providers using [Authentication configuration](AUTHENTICATION_CONFIGURATION.md).
6. Select workload and signing custody using [Key management and KMS](KEY_MANAGEMENT_AND_KMS.md) and [Workload identity operations](../WORKLOAD_IDENTITY_OPERATIONS.md).
7. Configure assets, owners, relationships, discovery schedules, and approved scan targets through authenticated governance state.
8. Verify service health and recovery procedures using the [Operator guide](../operator/OPERATIONS_GUIDE.md).
9. Before production use, execute the [Production qualification plan](../PRODUCTION_QUALIFICATION_PLAN.md) and applicable runbooks.

## Administration planes

Production uses separate access planes:

| Plane | Intended reachability | Typical work |
|---|---|---|
| User | Customer-configured user ingress | View portfolio, assets, findings, history, relationships, and provenance |
| Administration | Private customer management network | Configure identity, users, assets, scans, policies, integrations, and operations |

The public user process must not register privileged mutation handlers. Private network placement reduces exposure, but PQCScan still verifies exact identity, role, tenant, session, operation, expected version, and idempotency. Network location alone never grants authority. See [Production identity and privileged access](../PRODUCTION_IDENTITY_AND_PRIVILEGED_ACCESS.md).

## Core administrative domains

### Identity and access

- Choose one primary identity profile per user or administration plane.
- Install with the managed-local administration baseline; configure external providers later from the private administration plane.
- Require one current administrator by default for provider changes; apply step-up or additional approval only when organization policy selects it.
- Map immutable provider subjects and stable group identifiers, never email or display name.
- Keep MFA optional unless organization policy requires enhanced assurance; the configured IdP or broker performs MFA.
- Use group-first administrator authority so the installer or one employee is not a permanent dependency.
- Keep emergency break glass separate, private, short-lived, bounded, and audited.

See [Authentication configuration](AUTHENTICATION_CONFIGURATION.md) and the [Administration task catalog](../ADMIN_UX_TASK_CATALOG.md).

#### Provider-management status in source 0.100.0

PQCScan now has the shared security rules and tenant-isolated database storage for future OIDC and SAML 2.0 provider management. It can durably represent an inactive provider, its user or administration access plane, a one-person test result, optional organization-policy evidence, safe retry receipt and audit history. Only a current organization administrator may use these operations. Provider testing grants no login session or role.

The new provider list/detail preview is separate from the existing manual Go web environment. B3D2 provides guarded read and confirm/execute handlers; B3D3 change forms and live composition remain unfinished. See [Current Architecture V138](../CURRENT_ARCHITECTURE_V138.html) and the [UI preview guide](../PROVIDER_ADMIN_UI.md).

### Assets and ownership

Every governed asset should have stable identity, platform context, provenance, and current ownership. Where governance requires a person owner, record a real person and email address. Asset relationships remain descriptive context until a separately governed operation explicitly consumes them; relationship data cannot silently authorize scans or change posture. See [Asset relationships](../ASSET_RELATIONSHIPS.md).

### Scanning and discovery

- Authorize exact repositories, endpoints, integrations, and network scope.
- Use administrator-controlled schedules for continuous discovery.
- Treat imported evidence as distinct from native PQCScan scans.
- Review coverage, collection failures, provenance, and evidence age before acting on posture.
- Retire assets explicitly; do not infer retirement from temporary absence.

See [Continuous discovery](../CONTINUOUS_DISCOVERY.md), [Worker operations](../WORKER_OPERATIONS.md), and [External evidence ingestion](../EXTERNAL_EVIDENCE_INGESTION.md).

### Policy and exceptions

Organization policy profiles are versioned, immutable registrations. General composition, assignment, exception, impact-preview, and regional/industry policy-pack lifecycle remains planned. Until those capabilities are built, do not represent a registered profile as an active enterprise policy program. See the [policy-profile schema](../schema/policy-profile.schema.json), [ADR 0035](../adr/0035-immutable-organization-policy-profiles.md), and [TODOs](../../TODOS.md).

### Operations and audit

Administrative mutations must be authenticated, authorized, version-bound, idempotent, and durably audited with safe metadata. Diagnostic logs are configurable, but mandatory security audit is a separate class and cannot be disabled through ordinary logging controls. See [Administrator activity logging](../ADMIN_ACTIVITY_LOGGING.md) and the [Operator guide](../operator/OPERATIONS_GUIDE.md).

## Evaluation versus production

The protected local launcher is the fastest way to evaluate the browser, API, and PostgreSQL composition:

```bash
./scripts/start-local-web.sh
```

It is loopback-only and evaluation-only. It creates protected local state and does not establish production identity, TLS, HA, custody, gateway, or backup qualification. Follow [Local web dashboard](../LOCAL_WEB_DASHBOARD.md) for activation and cleanup.

For production, administrators must document the selected deployment, identity, database, custody, network, observability, backup, recovery, upgrade, and release profiles. Execute the applicable [qualification runbooks](../qualification/) and retain evidence outside the source repository in an approved restricted system.

## Security checklist

- No default users or passwords.
- No credentials, private keys, recovery capabilities, or secret values in configuration files, reports, logs, screenshots, or tickets.
- No browser or target-controlled tenant, role, policy, owner, provider, or network authority.
- No automatic fallback from a configured provider to local or evaluation identity.
- No public administration listener in production.
- No direct browser or scanner-worker database connections.
- No unknown, stale, partial, failed, or unauthenticated evidence interpreted as GREEN.
- No production claim based only on local tests, mocks, dry runs, or infrastructure scaffolds.

## Related references

- [Administration architecture](../ADMINISTRATION_ARCHITECTURE.md)
- [Administration task catalog](../ADMIN_UX_TASK_CATALOG.md)
- [Configuration reference](../reference/CONFIGURATION_REFERENCE.md)
- [Control-plane API](../CONTROL_PLANE_API.md)
- [Production qualification plan](../PRODUCTION_QUALIFICATION_PLAN.md)
- [Current production architecture](../PQCSCAN_PRODUCTION_ARCHITECTURE_CURRENT.html)
