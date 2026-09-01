# Production identity, privileged access and emergency recovery

## Purpose and status

This is the canonical design authority for production human identity and privileged administration. ADRs 0127–0131 and 0154–0163 fix the decisions. Sources through 0.93.0 build the schema-1.1 profile/bootstrap vocabulary, managed-local administrator/public-user lifecycles, group-first authority, immutable managed-local proof, a provider-neutral federated five-fact proof, disposable OIDC evidence and an isolated evaluation SAML 2.0 broker baseline under IdP-owned assurance defaults. No durable external proof/activation, production broker/client custody, approved production bootstrap/user listener, protected invitation delivery or break-glass runtime is implemented.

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

Exactly one primary profile is active per access plane. The public user and private administration planes may use different explicitly configured profiles. External infrastructure is optional:

| Profile | Purpose |
|---|---|
| `local_managed_v1` | Password-only baseline for users/admins without an IdP; ordinary-user provisioning/browser composition planned |
| `oidc_v1` | Planned production OIDC federation |
| `saml_brokered_v1` | Evaluation broker baseline built; production broker/client custody, sessions and live qualification planned; SAML 1.x unsupported |
| `ldap_v1` | Planned strict LDAP directory authentication |
| `active_directory_v1` | Planned strict AD-compatible directory authentication |

The current `local_password_evaluation_v1` is never promoted into production. ADR 0132 supplies the separate `local_managed_v1` verifier/screening foundation; account persistence, bootstrap, sessions, recovery, audit, composition and qualification remain separate work. Provider outage never selects another profile automatically.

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

## Bootstrap and production activation

Bootstrap is a temporary lifecycle state, not a permanent deployment profile or local fallback:

```text
UNINITIALIZED -> INSTALLER_BOOTSTRAP -> IDENTITY_STAGED -> IDENTITY_PROVEN -> PRODUCTION_ACTIVE
```

An installer creates one short-lived, one-use setup authority through local console or the private management network. Only its digest/public authority persists. The narrow setup session may stage/test identity metadata, map the first administrators, validate configured MFA/recovery and activate the exact staged version. It cannot read customer evidence, create scans, change posture/policy or perform remediation.

Production activation requires exact staged version/digest, a real login proof, immutable subject mapping, required assurance, recovery readiness and optional second approval. Activation atomically revokes bootstrap sessions, consumes setup authority, closes setup routes and records immutable audit. Provider failure after activation never reopens bootstrap or local identity automatically.

Administrator authority is group-first. The installer stages one organization-scoped application group and one exact local-membership or external-provider-group source. The first administrator is merely the initial local member or a proven member of the mapped external group. After activation, group membership—not installer identity—controls ordinary administration. Baseline permits one member but warns; active final-member removal is denied. High-assurance policy may later require multiple members or approval. Break glass is separate and never a hidden group member.

Before activation, a short-lived proof set must contain provider-configuration, authentication, administrator-group, assurance and recovery-readiness facts. Managed-local peer recovery proves real credential control for two distinct staged group members; two database rows alone are insufficient. Organizations choosing one administrator need a future alternative recovery profile. Proof creates no session, expires within ten minutes, is append-only/revocable and contains no password, username, source address digest, token, assertion, cookie or recovery capability.

## Production-managed local identity

Organizations without external identity infrastructure may select `local_managed_v1` for users and administrators. ADRs 0132–0137 build separate password, named account, throttle, session-version, lifecycle, governed recovery, runtime and audit components. ADRs 0154–0159 add group-first administrator authority, immutable proof, atomic activation, ordinary-user invitation/activation/reset, disposable private-browser continuity and baseline-only assurance. Password and capability bodies never enter configuration, storage, logs or audit. Ordinary users are created by current private administrators with bounded ordinary roles; no account/verifier exists before one-use password completion; invitation revoke/reissue and governed reset/session revocation are built at the core/PostgreSQL boundary. Public-plane browser composition and protected delivery remain next.

Password-only production is allowed under `baseline` and shown as lower assurance/non-phishing-resistant. It ships no default account/password and has no public self-registration. Authorized private administrators create local accounts; one-use protected flows establish/reset passwords without email or security questions in the initial profile. Organizations requiring MFA select an assurance-capable IdP/broker. Local-to-external migration stages/proves/activates the external provider, revokes local sessions and disables local login for that plane; no outage fallback exists.

## External identity profiles

OIDC/SAML and LDAP/AD are optional alternatives. Each provider is staged and qualified independently. Identity providers authenticate immutable subjects and stable group identifiers; PQCScan maps one exact configured provider group into application roles. Mutable display names, emails, usernames, wildcard/regex mappings and unvalidated claims cannot create identity, tenant or role authority. Exact-group external JIT is the initial default; SCIM is a separate future option. Direct LDAP/AD is baseline-only because bind success carries no standardized MFA evidence; MFA-required directory deployments use an assurance-capable IdP/broker. Provider-claim validation and live adapters remain planned.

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
- No automatic emergency activation.
- Unknown, stale, ambiguous or unavailable identity/recovery authority fails closed.

## Development mapping

- `PQC-046A2`: this privileged-access and deployment-profile governance decision.
- `PQC-043C2A1`: built pure closed profile/bootstrap/assurance and derived-route contract; no runtime activation.
- `PQC-043C2A3A`: built group-first administrator authority and persistence seam; groups remain staged.
- `PQC-043C2A3B`: built immutable managed-local staged configuration and five-fact proof receipts; groups remain staged.
- `PQC-043C2A3C`: built atomic managed-local activation, bootstrap consumption and derived setup-route closure.
- `PQC-043C2A3D`: locally qualified disposable private-browser activation/replay, restart closure, administrator rotation and peer recovery.
- `PQC-043C2A1B`: schema-1.1 approved provider/provisioning/migration defaults and IdP-owned assurance contract.
- `PQC-043C2A2D1`: built ordinary-user private-admin invitation, atomic activation, revoke/reissue and governed reset/session revocation.
- `PQC-043C2A2D2`: locally exercised strict public-plane activation/login/session/logout with distinct user cookies and no administrator handlers.
- `PQC-043C2A2D3`: planned protected delivery plus remaining public password-change and governed recovery-completion ceremonies.
- `PQC-043C2B1`: built federated proof contract and locally exercised evaluation-only disposable OIDC baseline.
- `PQC-043C2B2`: built isolated evaluation SAML 2.0 service-provider/broker baseline with one-use broker-code projection into the common proof contract.
- `PQC-043C2B3/B4`: next planned durable proof/activation, production broker/client custody/session and live-provider qualification.
- `PQC-043C2A2`: production-managed local identity.
- `PQC-043C2B`: OIDC and SAML-brokered production federation.
- `PQC-043C2C`: LDAP and Active Directory.
- `PQC-043C3`: IdP assurance validation, freshness and step-up orchestration without PQCScan authenticator custody.
- `PQC-043C4`: emergency administrative recovery and break glass.
- `PQC-046C`: staged provider configuration, immutable mappings and atomic activation.
- `PQC-050`: production listener/gateway packaging and qualification.
