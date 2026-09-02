# ADR 0164: Separate installation bootstrap from later identity-provider enablement

## Status

Accepted and implemented as a contract/governance correction for source 0.93.1. Installation bootstrap is now administration-only and managed-local. OIDC, SAML 2.0, LDAP and Active Directory remain optional providers configured later by an existing private administrator. No provider persistence, administration handler, production listener, session adapter or live-provider qualification is added.

## Context

Earlier identity documents used one generic staged/proven/active vocabulary for both initial installation and later provider migration. That made OIDC/SAML appear to be part of installation and made the evaluation two-subject federated proof appear mandatory for ordinary provider enablement. This conflicts with the product default: an organization must be able to install and operate with production-managed local credentials, then add or switch authentication methods later without installer involvement.

Bootstrap and provider enablement solve different authority problems. Bootstrap establishes the first application-controlled administrator group when no administrator session exists. Provider enablement is an ordinary privileged mutation performed after trusted administrators already exist.

## Decision

Installation bootstrap is identity-provider-neutral and requires no OIDC, SAML, LDAP, Active Directory, external metadata, external group or external credential. It exists only on the private administration plane and stages the production-managed local baseline. The current managed-local activation/recovery-readiness profile and group-first authority remain unchanged: no default credential ships, installer authority is temporary, the installer is not a group member, and setup closes permanently after managed-local activation.

The executable `identityprofile` schema 1.1 contract is tightened without changing its schema identifier because no production external-provider staged state exists. `UNINITIALIZED`, `INSTALLER_BOOTSTRAP`, `IDENTITY_STAGED` and `IDENTITY_PROVEN` are administration-only; staged/proven identity must be `local_managed_v1` with baseline/no-MFA. The public user plane has no installer-bootstrap state. OIDC, SAML-brokered, LDAP and Active Directory remain valid `PRODUCTION_ACTIVE` provider selections and explicit evaluation profiles, but cannot be selected through the installation transition. `ValidateProductionProviderProfile` validates a later candidate combination without granting bootstrap, route, tenant, session or activation authority.

After installation, a current private administrator may create a provider candidate for either the user or administration plane. The planned provider lifecycle is `DRAFT`, `STAGED`, `TESTED`, `ACTIVE`, `DISABLED` or `REVOKED`. Configuration, trust, immutable subject/group mapping and assurance tests occur while the current provider remains active. One authenticated administrator is sufficient by default. Organization policy may separately require fresh IdP assurance, two-person approval or a change window for selected high-risk environments; those controls are not universal prerequisites.

Atomic provider enablement or cutover is distinct from bootstrap activation. It does not accept or consume installer authority and cannot reopen setup. In one organization/plane-scoped transaction it will revalidate the current administrator, exact tested candidate/version, mapping, expected current provider/version and optional policy approval; activate the candidate; update the one active provider binding; revoke incompatible sessions; disable the replaced login route when switching; and append immutable audit. Failure commits none of those changes. Exact replay returns the prior outcome; changed or stale replay conflicts.

No provider outage selects another provider. A deliberately retained previous configuration may support an explicit administrator-authorized rollback during a governed migration window, but that is not automatic fallback. Managed-local remains active until the organization deliberately cuts over. Candidate providers can coexist inactive, while exactly one primary provider remains active per access plane.

The schema-1.0.0 two-subject federated proof built in `PQC-043C2B1/B2` remains useful evaluation evidence for exact group, assurance and distinct-subject recovery readiness. It is not the default authorization ceremony for adding or enabling a provider. `PQC-043C2B3` must introduce a separately versioned durable model that distinguishes: one current administrator authorizing the mutation; one successful test identity proving provider/mapping behavior; and optional second-subject, step-up or dual-approval evidence selected by organization policy. Test login creates no role or session authority by itself.

## Consequences

Organizations can install PQCScan without external identity infrastructure and add providers later from the private administration portal. Employee turnover does not couple provider operation to the installer. Ordinary provider changes do not require two administrators by default, while high-assurance customers retain an explicit policy extension point.

ADRs 0128 and 0131 are partially superseded where they permitted external identity during installation. ADRs 0155, 0161 and 0163 remain accurate descriptions of their executable proof mechanisms, but their two-subject model is not a universal provider-enablement requirement. `PQC-043C2B3` is renamed to durable federated provider configuration, test proof and atomic enablement; production sessions and live qualification remain `PQC-043C2B4`.
