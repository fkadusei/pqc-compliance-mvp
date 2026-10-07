# Configuration reference

Cryptographic profiles currently use the strict `policy-profile.schema.json` registration contract. There is no general production upload-and-activate file or UI workflow. Planned evaluation, lifecycle, assignment, exception and offline-distribution schemas must follow [policy design](../CRYPTOGRAPHIC_POLICY_DESIGN.md); conceptual decision/lifecycle terms there are not existing API enums. Exact approval thresholds, initial rule subset and future Rego support remain open. Do not confuse these profiles with authentication provider-change policies.

D3 production session custody uses the same server-owned organization, `USER`/`ADMINISTRATION` plane, HTTPS browser origin and provider ID as D2. It requires a distinct production ledger descriptor, production material-custody descriptor, server clock and 1-30 second operation/cleanup timeout. PostgreSQL caps unclosed unexpired rows at 4,096 per organization/plane; reconciliation batches are 1-1,000. Token type, sorted scopes and expiry are safe binding metadata, not UI-configurable authority. Token bodies, encryption keys/endpoints and provider credentials remain inside the concrete deployment adapter. Unknown, evaluation, duplicate or mutable adapters fail closed.

The D2 production intent store is constructed from four server-owned values: organization ID, `USER` or `ADMINISTRATION` access plane, exact HTTPS browser origin and exact provider ID. It also requires one production-class ledger descriptor, one different production-class material-custody descriptor, a server clock and a 1-30 second operation/cleanup timeout. The current active-row maximum is 4,096 per organization/plane and reconciliation batches are 1-1,000. None of these values may come from callback, query or provider claims. Custody-specific endpoint, authentication and encryption configuration remains inside the future approved adapter and must never be accepted through generic UI settings.

The D1 direct web-delivery profile is code-configured and not yet exposed as a production file schema. It requires separate public/private IP-literal bind addresses, exact HTTPS origins, distinct listener IDs and leaf certificates, active `production_user`/`production_admin` identity contracts, TLS 1.3, `h2` then `http/1.1`, 1-15 second header timeout, 2-60 second full-read timeout, 2-60 second write timeout, 10-120 second idle timeout, 1-30 second shutdown timeout and 8-64 KiB maximum headers. ADR 0205's separate gateway profile additionally requires TLS client-certificate verification, distinct fixed gateway IDs and SPIFFE URIs, one or two sorted SHA-384 leaf fingerprints per plane and exact forwarded host/HTTPS values. A gateway cannot reuse or fall back to direct mode. Never place TLS keys or session/provider material into future listener metadata. See [Authenticated gateway and matched web packaging](../AUTHENTICATED_GATEWAY_AND_WEB_PACKAGING.md).

Direct-directory schema 1.0.0 is documented in [Direct LDAP and Active Directory identity](../DIRECTORY_IDENTITY.md). The provider candidate uses a nested `directory` object plus common `identity_profile=ldap_v1`, `mfa_profile=none`, `assurance_policy=baseline`, stable group entryUUID, `public_trust_reference` and mandatory `credential_reference`. The object accepts one exact LDAPS or mandatory-StartTLS endpoint, fixed `directory-tls-server-auth-v1`, lowercase server name, conservative base DN, safe attribute/object-class tokens, fixed `entryUUID` identity/group strategy and bounded groups/timeout. Federation fields are forbidden. It contains no bind password, arbitrary filter, referral, endpoint fallback or algorithm selector. Active Directory submission remains unavailable.

Identity-provider public trust identifiers use `trust:<stable-id>:v<positive>`. Credential custody identifiers, when supplied by a future authenticated catalog, use `custody:<stable-id>:v<positive>`. These fields are references only; certificate, token, password, client-secret and key bodies are prohibited. The B3D3 browser Create form exposes public trust reference only and creates an inactive DRAFT.

- **Audience:** administrators, operators, developers, and deployment engineers
- **Applies to:** source `0.100.0`
- **Status:** Built reference index; individual profiles vary in implementation and qualification status
- **Last reviewed:** 2026-09-09

## How to use this reference

PQCScan configuration is deliberately split by component and authority. There is no universal configuration file. Start from a maintained example, validate it with the owning command, and supply secret values through approved runtime custody rather than adding unrecognized fields.

Unknown fields, mixed profiles, relative paths where absolute protected paths are required, and unavailable secure adapters fail closed. Examples are non-secret templates; they are not production defaults.

LDAP login runtime configuration is server/deployment-owned: one organization, one USER or ADMINISTRATION plane, exact route resolver, trust/service-custody/admission/authenticator resolver, stable governance resolver, session store/policy, form-intent store, origin and fixed return route. The login form cannot select these. A `directory-login-session-v1` capability must match the candidate organization, provider/version/configuration digest, plane and profile, identify its deployment source, and expire within five minutes. The default PostgreSQL store has no such authority.

Installation configuration establishes managed-local private administration only. OIDC, SAML, LDAP and Active Directory metadata are later organization/plane provider candidates created by a current private administrator; they are not installer bootstrap fields. Secret bodies remain deployment-custodied references.

## Configuration ownership

| Area | Authority | Primary references |
|---|---|---|
| CLI scan invocation and optional local coverage-path disclosure | Authorized scanner operator | [README](../../README.md), [report schema](../schema/report.schema.json), [local coverage-path schema](../schema/coverage-paths.schema.json) |
| API listener and credentials | Platform/deployment administrator | [Control-plane API](../CONTROL_PLANE_API.md) |
| Web BFF, access plane, and identity | Platform installer plus organization identity governance | [Local web dashboard](../LOCAL_WEB_DASHBOARD.md), [Authentication configuration](../admin/AUTHENTICATION_CONFIGURATION.md) |
| PostgreSQL DSNs and migrations | Database/platform administrator | [Database operations](../admin/DATABASE_OPERATIONS.md), [PostgreSQL development](../POSTGRES_DEVELOPMENT.md) |
| Worker/collector/controller | Platform operator; target scope from authenticated governance | [Worker](../WORKER_OPERATIONS.md), [Collector](../COLLECTOR_OPERATIONS.md), [Controller](../DISCOVERY_CONTROLLER_OPERATIONS.md) |
| Credential brokers | Platform security operator | [Credential broker operations](../CREDENTIAL_BROKER_OPERATIONS.md) |
| KMS/Vault/PKI | Cryptographic custodian and platform operator | [Key management and KMS](../admin/KEY_MANAGEMENT_AND_KMS.md) |
| Organization policy | Organization administrator through versioned policy contracts | [Policy-profile schema](../schema/policy-profile.schema.json), [ADR 0035](../adr/0035-immutable-organization-policy-profiles.md) |

## Secret handling by category

| Value | Allowed configuration form | Prohibited handling |
|---|---|---|
| PostgreSQL password/DSN | Protected process environment or approved runtime secret injection | Repository, browser config, logs, screenshots, command history in production |
| OIDC client secret | Approved server-side custody/reference | Browser bundle, public config, audit, URL/query |
| LDAP/AD service bind credential | Approved deployment secret reference | Generic settings table, browser, logs |
| LDAP candidate-test user password | One private same-origin request and zeroable server memory | Configuration, PostgreSQL, audit, logs, reports, browser storage |
| GitHub App private key | External custodian/KMS import and non-exportable signer | PQCScan configuration, storage, logs, reports |
| Webhook secret | External provider such as Vault; short memory use | Persistent PQCScan config or database value |
| TLS/signing private keys | KMS/HSM/Vault/CSI or protected evaluation file adapter | Reports, evidence, audit, source repository |
| Recovery capability | Bounded one-use protected handoff | Logs, database plaintext, browser URL, support ticket |

PQCScan may store safe digests, public fingerprints, public keys/certificates, immutable provider handles, versions, and bounded metadata where the governing contract permits it.

## Example configuration locations

The repository contains maintained examples under `config/` and `configs/`. Notable examples include:

- `configs/pqcscan-web.evaluation.example.json`
- `configs/pqcscan-web.local-evaluation.example.json`
- `config/controller.example.json`
- `config/controller.mtls.example.json`
- `config/worker.github.example.json`
- `config/worker.github-broker-mtls.example.json`
- `config/worker.aws-kms.example.json`
- `config/worker.google-cloud-kms.example.json`
- `config/credential-broker.worker-mtls.example.json`

Copy an example into a protected location, preserve its schema/profile, replace only documented operator-owned values, and validate before startup. Do not invent fields for secrets or compatibility fallback.

## Environment variables

Environment variables are process-specific. The owning operations guide is authoritative. Common development names include:

| Variable | Purpose | Safety |
|---|---|---|
| `PQC_POSTGRES_ADMIN_DSN` | Migration/administrative database connection | Administrative only; never use in application runtime |
| `PQC_POSTGRES_APP_DSN` or test-specific app DSN | Restricted runtime/test connection | Bind to restricted role and exact environment |
| `PQC_WEB_POSTGRES_DSN` | Web session/identity metadata persistence | Server-side protected environment only |
| `PQC_WEB_OIDC_CLIENT_SECRET` | Evaluation OIDC confidential client secret | Server-side only; unused by local-password profile |
| `PQC_WEB_CONTROL_PLANE_BEARER` | Evaluation organization control-plane authority | Evaluation only; protected and never browser-visible |
| `PQC_WEB_PLATFORM_CONTROL_PLANE_BEARER` | Distinct evaluation tenant-free platform health authority | Must differ from organization bearer; evaluation only |

Names may change as production secret-reference adapters are introduced. Do not treat this table as permission to use evaluation bearer or static-secret patterns in production.

## Network configuration

- Repository scanning is local and makes no implicit network calls.
- TLS scanning requires an explicit endpoint and exact allow-host authorization.
- Provider adapters use exact governed endpoints, redirect refusal where specified, and bounded transport.
- Production user and administration listeners are separate; administration is private.
- Database access is private and application-mediated.
- Kubernetes egress begins default-deny and opens only exact approved provider destinations.

See [TLS network security](../TLS_NETWORK_SECURITY.md), [Deployment architecture](../DEPLOYMENT_ARCHITECTURE.md), and component operations guides.

## Validation and troubleshooting

When startup rejects configuration:

1. identify the owning component and selected profile;
2. compare with the exact example and schema;
3. confirm path permissions, file ownership, TLS trust, immutable handles, and role identity;
4. confirm no evaluation adapter is selected in a production profile;
5. check safe fixed error codes and protected diagnostics;
6. never weaken validation or add fallback to make startup succeed.

For a complete local evaluation environment, use [Local web dashboard](../LOCAL_WEB_DASHBOARD.md). For production, follow the [Operator guide](../operator/OPERATIONS_GUIDE.md) and [Production qualification plan](../PRODUCTION_QUALIFICATION_PLAN.md).
