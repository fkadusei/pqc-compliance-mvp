# ADR 0193: Production administrator-grant and session-custody sources

## Status

Accepted and implemented as `PQC-043C2B4C2`. The managed-local PostgreSQL grant/custody path and provider-neutral external seams are built and locally exercised against disposable PostgreSQL. No external IdP group resolver, external production token-custody adapter, listener or live-provider deployment is qualified.

## Context

ADR 0192 prevents evaluation sources from entering production composition, but supplied no concrete production-class grant or session-custody source. Stored session role text alone cannot prove that an administrator is still in the current group, and a valid PostgreSQL session row does not prove its credential or external token remains valid. Falling back from an unavailable external source to managed-local would violate the charter.

The active administration provider determines which group and custody authority are current. Managed-local can be resolved entirely from tenant-isolated PostgreSQL. OIDC, SAML-brokered and LDAP require a separately approved live group resolver and external token custody, neither of which should be hard-coded into the database package.

## Decision

Pass the server request time into every `AdministratorGrantSource` operation. This removes adapter-clock ambiguity and binds grant freshness to the same canonical time used by the guarded browser operation.

Add `ProductionAdministratorGrantSource` over the restricted PostgreSQL store. For managed-local, it requires the one active built-in local administrator group, active exact subject membership, active account and principal, and absence of an external administration binding. It returns only a maximum-thirty-second grant using the current group version. Stored role text is not grant authority.

For an external administration provider, reload the exact ACTIVE administration candidate and matching binding/version under forced RLS. Derive the required immutable external group only from that candidate's validated configuration. Send a server-authored `ExternalAdministratorGrantRequest` containing organization, provider ID/version, SHA3-384 configuration digest, exact administration plane, identity profile, immutable subject, exact group and canonical request time to one optional production-class `ExternalAdministratorGrantResolver`. Validate its response exactly before returning it. A managed-local-only installation may omit this resolver; external grant requests then fail closed without fallback.

Add `ProductionBrowserSessionCustody`. It requires one production-class managed-session source and at most 32 uniquely named production token-custody adapters. Managed-local records route only to `local-managed`; external records route only by their exact stored custody adapter through `SelectTokenCustody` in production mode. Missing, evaluation, duplicate, typed-nil, wrong-provider, changed-version, expired, cancelled or failed custody returns a closed denial. It never loads token bodies.

Add `PostgresManagedBrowserSessionSource` as the managed-local validator. It delegates to the existing current account-state and credential-version check using only `CustodyAuthority` plus opaque reference metadata. Browser cookie, password and token bodies never cross these interfaces.

The production-mode PostgreSQL workflow is locally exercised with these two concrete sources plus explicit production-class policy, approval and test fixtures. After external administration cutover, local group authority is denied and an exact external resolver is required. No stored or transmitted schema, migration or new cryptographic algorithm is introduced.

## Consequences and next work

Production provider administration can now obtain managed-local administrator grant and credential custody from real tenant-governed state without trusting browser roles. External deployments have strict replaceable group and token-custody seams and cannot fall back to local authority.

`PQC-043C2B4C3` must add durable versioned organization policy and independent approval sources with forced RLS, replay/idempotency and audit. C4 supplies real production provider-test resolver/ceremony adapters. C5 adds retention, distributed ingress limits and supported-browser qualification. B4D packages the separated listeners and approved external token/intent custody implementations.
