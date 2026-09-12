# Production identity, privileged access and emergency recovery

ADRs 0181-0186 build the direct-directory contract, generic OpenLDAP wire path, private LDAP candidate/test workflow, provider-routed evaluation login/session foundation and simple-bind-only internal wire dependency with NTLM/MD4 removed. It is baseline-only, requires encrypted server-authenticated transport and stable identity/group governance, separates user/private-admin routes and emits no provider-controlled roles. ADRs 0190/0191 add exact deployment runtime admission plus a non-authoritative private status view. Production sources/listeners, Windows adapters and production qualification remain. See [Directory identity](DIRECTORY_IDENTITY.md).

## Purpose and status

This is the canonical design authority for production human identity and privileged administration. ADRs 0127–0131 and 0154–0164 fix the decisions. Source 0.93.1 makes installation bootstrap administration-only and managed-local; external providers are optional later configurations created by current private administrators. Managed-local administrator/public-user lifecycles, group-first authority and bootstrap activation are built; strict evaluation OIDC/SAML proof paths exist. No durable later-provider configuration/test/enablement, production broker/client custody, approved production listener, protected invitation delivery or break-glass runtime is implemented.

## Independent configuration axes

PQCScan must not collapse deployment exposure, primary identity, MFA and assurance into one boolean.

### Deployment profile

Exactly one closed profile applies at process startup:

| Profile | Reachability and routes |
|---|---|
| `local_evaluation` | Loopback only; evaluation user and administration routes |
| `production_user` | Customer-configured user ingress; posture-viewing routes; privileged mutations absent |
| `production_admin` | Customer private administration ingress; privileged routes only |

Future combined-private deployment requires a separate decision and qualification. Unknown profiles and mixed route authority fail startup.

### Primary identity profile

Exactly one primary profile is active per access plane. Installation establishes managed-local administration first; the public user and private administration planes may later use different explicitly configured profiles. External infrastructure is optional:

| Profile | Purpose |
|---|---|
| `local_managed_v1` | Password-only baseline for users/admins without an IdP; ordinary-user provisioning/browser composition planned |
| `oidc_v1` | Planned production OIDC federation |
| `saml_brokered_v1` | Evaluation broker baseline built; production broker/client custody, sessions and live qualification planned; SAML 1.x unsupported |
| `ldap_v1` | Evaluation contract/wire/candidate/test/route/session foundation locally qualified; production composition planned |
| `active_directory_v1` | Planned strict AD-compatible directory authentication |

The current `local_password_evaluation_v1` is never promoted into production. `local_managed_v1` is the installation baseline and can remain active indefinitely. OIDC/SAML/LDAP/AD are added later without installer authority. Provider outage never selects another profile automatically.

`saml_brokered_v1` means SAML 2.0 federation specifically. SAML 1.x is unsupported. The preferred application boundary is an approved broker that validates SAML 2.0 and emits the pinned OIDC profile; any future native SAML 2.0 adapter requires its own contract and qualification.

### Evaluation and test environments

Evaluation is not limited to the evaluation password adapter. Development, evaluation and CI environments may explicitly select OIDC, SAML 2.0-brokered, LDAP, Active Directory or managed local, including exact production profiles against disposable infrastructure. OIDC/SAML profiles may assert governed IdP MFA or phishing-resistant assurance. The selected provider never changes automatically, and test success is not production qualification.

One primary provider remains bound to each PQCScan access plane. Different providers may serve the user and administration planes. Multiple upstream authentication choices may be offered by the configured broker/IdP; PQCScan does not directly offer a weakest-provider chooser or automatically link subjects across providers.

### MFA profile

MFA is a separate optional IdP-asserted profile:

| Profile | Assurance meaning |
|---|---|
| `none` | Password or primary-provider factor only; baseline/lower assurance |
| `identity_provider_mfa_v1` | Planned validated upstream MFA context |
| `identity_provider_phishing_resistant_v1` | Planned validated upstream phishing-resistant context |

Missing MFA does not make the product unusable. PQCScan stores no MFA authenticator, TOTP seed, recovery code or WebAuthn enrollment. The administration UI reports validated provider assurance separately from cryptographic posture. Customer policy may require stronger assurance for specific operations.

### Assurance policy

| Policy | Minimum intended controls |
|---|---|
| `baseline` | Any approved primary profile; MFA optional; private admin network |
| `enhanced` | IdP MFA evidence required; private admin network |
| `high_assurance` | Phishing-resistant IdP evidence, privileged management environment and dual-control emergency recovery |

Assurance is deployment-governed and audited. It cannot change RED/YELLOW/GREEN/GRAY cryptographic posture.

## Network and application responsibility

Customer infrastructure controls whether the administration plane is reachable: private DNS, internal load balancer, management VLAN, firewall, VPN/ZTNA, private endpoint and Kubernetes NetworkPolicy. PQCScan does not manage customer firewalls or browser-provided IP allowlists.

PQCScan remains final authority for identity, exact role, tenant/resource scope, session, step-up, expected version, idempotency, operation authorization and immutable safe audit. Network location is required by the deployment but never sufficient authorization.

The recommended production shape uses separate listeners or deployments from one signed codebase:

```text
public/user gateway -> production_user BFF -> read routes only
private/admin gateway -> production_admin BFF -> administration routes only
```

The public process does not register privileged mutation handlers. The admin process requires trusted gateway or mTLS transport when implemented. Production uses separate origins/listeners and preferably separate processes/workloads; because cookies are not isolated by port, user/admin cookie names, audiences, keys and revocation domains must also remain separate. Direct service bypass, spoofed proxy headers and insecure fallback fail closed.

## Managed-local installation bootstrap

Bootstrap is a temporary installation lifecycle, not a provider configuration workflow or local fallback:

```text
UNINITIALIZED -> INSTALLER_BOOTSTRAP -> IDENTITY_STAGED -> IDENTITY_PROVEN -> PRODUCTION_ACTIVE
```

An installer creates one short-lived, one-use setup authority through local console or the private management network. Only its digest/public authority persists. The narrow setup session stages the managed-local organization-administrator group and proves the current recovery-ready managed-local profile. It accepts no OIDC, SAML, LDAP, Active Directory, external metadata/group, MFA assertion or public-user configuration. It cannot read customer evidence, create scans, change posture/policy or perform remediation.

Managed-local activation requires exact staged version/digest, real credential-control proof, group mapping and recovery readiness. Activation atomically consumes setup authority, closes setup routes and records immutable audit. Nothing reopens bootstrap after activation.

Administrator authority is group-first. The installer stages one organization-scoped local-membership group. After activation, group membership—not installer identity—controls ordinary administration. The current recovery-ready activation profile proves distinct primary/recovery members; ordinary operations require only one current administrator. Active final-member removal is denied. Break glass is separate and never a hidden group member.

Before activation, a short-lived managed-local proof set contains configuration, authentication, administrator-group, baseline assurance and recovery-readiness facts. Peer recovery proves real credential control for two distinct staged group members; two database rows alone are insufficient. A future alternative recovery profile may support a single-administrator installation. Proof creates no session, expires within ten minutes, is append-only/revocable and contains no password, username, source address digest, cookie or recovery capability.

## Later identity-provider configuration and enablement

After managed-local activation, a current private administrator may add OIDC, SAML-brokered, LDAP or Active Directory for either access plane. The shared provider lifecycle implements `DRAFT`, `STAGED`, `TESTED`, `ACTIVE`, `DISABLED` and `REVOKED` for OIDC/SAML and LDAP candidates. LDAP test/route/session foundations are built; Active Directory remains unavailable. Managed-local remains active while a candidate is configured and tested.

One current administrator is sufficient by default. Organization policy may require fresh IdP assurance, additional approval or a change window, but two administrators are not a universal requirement. One successful exact provider login proves immutable subject, group mapping and configured assurance without creating a normal session or application role. A second subject may be recorded only when policy requires recovery-readiness or dual-control evidence.

Atomic provider enablement or cutover is separate from installation activation. It never accepts installer authority or reopens setup. One organization/plane transaction revalidates current administrator authority, exact tested candidate/version, current provider/version, optional policy evidence and an exact fresh deployment runtime capability where required; activates the candidate; updates the one active provider binding and login route; revokes incompatible sessions; and records immutable audit. Failure changes none of those records. Credential forms bind the exact route snapshot. An explicitly retained prior configuration may be selected only by a later governed rollback operation, never automatically during outage.

## Production-managed local identity

Organizations without external identity infrastructure may select `local_managed_v1` for users and administrators. ADRs 0132–0137 build separate password, named account, throttle, session-version, lifecycle, governed recovery, runtime and audit components. ADRs 0154–0159 add group-first administrator authority, immutable proof, atomic activation, ordinary-user invitation/activation/reset, disposable private-browser continuity and baseline-only assurance. Password and capability bodies never enter configuration, storage, logs or audit. Ordinary users are created by current private administrators with bounded ordinary roles; no account/verifier exists before one-use password completion; invitation revoke/reissue and governed reset/session revocation are built at the core/PostgreSQL boundary. Public-plane browser composition and protected delivery remain next.

Password-only production is allowed under `baseline` and shown as lower assurance/non-phishing-resistant. It ships no default account/password and has no public self-registration. Authorized private administrators create local accounts; one-use protected flows establish/reset passwords without email or security questions. Organizations requiring MFA later select an assurance-capable IdP/broker. Deliberate local-to-external cutover revokes incompatible local sessions and disables the local login route for that plane; no outage fallback exists.

## External identity profiles

OIDC/SAML and LDAP/AD are optional later alternatives. Each provider is created by a current private administrator, tested while inactive and enabled for one exact access plane. Identity providers authenticate immutable subjects and stable group identifiers; PQCScan maps one exact configured provider group into application roles only after atomic enablement. Mutable display names, emails, usernames, wildcard/regex mappings and unvalidated claims cannot create identity, tenant or role authority. Exact-group external JIT is the initial default; SCIM is a separate future option. Direct LDAP/AD is baseline-only because bind success carries no standardized MFA evidence; MFA-required directory deployments use an assurance-capable IdP/broker.

Secrets are deployment-custodied references only. LDAP/AD requires confidential authenticated transport, exact CA/name, escaped bounded lookup, empty-password/referral denial, immutable SID/objectGUID/entryUUID mapping, throttling and generic errors. SAML normally enters through an approved OIDC broker.

## Emergency break glass

Break glass is a separate recovery profile and actor, never an ordinary or standing local administrator:

```text
DISABLED -> PENDING_APPROVAL -> EMERGENCY_ACTIVE -> EXPIRED | CANCELLED | RECOVERY_COMPLETED -> CLOSED
```

The actor type is `EMERGENCY_ADMIN`. Activation requires the private/local management environment plus independent offline recovery authority. Enhanced/high-assurance deployments require two-person control; high assurance should use hardware/offline custodians. Sessions are visibly marked, short-lived, non-renewable without fresh approval and narrowly capability-bound.

Ordinary allowed recovery actions are identity metadata inspection, provider staging/testing/known-good rollback, immutable mapping repair, session revocation, MFA rebind, production identity reactivation, emergency audit inspection and closure. Posture changes, suppressions, evidence export, policy exceptions, arbitrary scans, signing/custody changes and remediation remain prohibited unless a separately approved task-specific emergency capability exists.

Emergency initiation, approvals, login, every operation/denial, identity proof, closure and recovery-material rotation are durably audited. Local audit remains mandatory when an external sink is down and forwards after recovery. Break glass assumes the application database/control plane is available; database or cluster loss uses infrastructure disaster-recovery runbooks.

## Failure and downgrade rules

- No production-to-evaluation fallback.
- No provider-outage fallback.
- No first-browser ownership or default password.
- No browser-selected deployment, identity, MFA, assurance, bootstrap or emergency profile.
- No public listener privileged mutation handlers.
- No network location as sole authorization.
- No mixed platform/customer roles.
- No bootstrap session after production activation.
- No external provider, public user plane or provider test inside installation bootstrap.
- No provider test login creating a role or ordinary session.
- No installer capability accepted by later provider enablement or rollback.
- No automatic emergency activation.
- Unknown, stale, ambiguous or unavailable identity/recovery authority fails closed.

## Development mapping

- `PQC-046A2`: this privileged-access and deployment-profile governance decision.
- `PQC-043C2A1`: built pure closed profile/bootstrap/assurance and derived-route contract; no runtime activation.
- `PQC-043C2A3A`: built group-first administrator authority and persistence seam; installer staging is managed-local only, while external group representation is reserved for the later provider lifecycle.
- `PQC-043C2A3B`: built immutable managed-local staged configuration and five-fact proof receipts used by the managed-local activation path.
- `PQC-043C2A3C`: built atomic managed-local activation, bootstrap consumption and derived setup-route closure.
- `PQC-043C2A3D`: locally qualified disposable private-browser activation/replay, restart closure, administrator rotation and peer recovery.
- `PQC-043C2A1B`: schema-1.1 approved provider/provisioning/migration defaults and IdP-owned assurance contract.
- `PQC-043C2A2D1`: built ordinary-user private-admin invitation, atomic activation, revoke/reissue and governed reset/session revocation.
- `PQC-043C2A2D2`: locally exercised strict public-plane activation/login/session/logout with distinct user cookies and no administrator handlers.
- `PQC-043C2A2D3`: planned protected delivery plus remaining public password-change and governed recovery-completion ceremonies.
- `PQC-043C2B1`: built federated proof contract and locally exercised evaluation-only disposable OIDC baseline.
- `PQC-043C2B2`: built isolated evaluation SAML 2.0 service-provider/broker baseline with one-use broker-code projection into the common proof contract.
- `PQC-043C2B3`: next, durable provider configuration, one-subject test proof, optional policy evidence and atomic later enablement/cutover.
- `PQC-043C2B4`: production broker/client custody/session and live-provider qualification.
- `PQC-043C2A2`: production-managed local identity.
- `PQC-043C2B`: OIDC and SAML-brokered production federation.
- `PQC-043C2C`: LDAP and Active Directory.
- `PQC-043C3`: IdP assurance validation, freshness and step-up orchestration without PQCScan authenticator custody.
- `PQC-043C4`: emergency administrative recovery and break glass.
- `PQC-046C`: staged provider configuration, immutable mappings and atomic later enablement/cutover.
- `PQC-050`: production listener/gateway packaging and qualification.
