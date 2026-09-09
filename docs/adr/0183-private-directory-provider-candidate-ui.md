# ADR 0183: Private directory-provider candidate configuration

## Status

Built and locally exercised for LDAP inactive-candidate creation/read through the shared private administration workflow. This ADR itself added no credential test or enablement. ADR 0184 subsequently adds the separate memory-only test while keeping enablement unavailable. Active Directory is visible but disabled pending its adapter qualification.

## Context

Administrators expect LDAP and Active Directory beside OIDC and SAML 2.0 on the identity-provider page. A label-only dropdown would be misleading: a selected profile must pass the same typed domain validation, guarded confirmation, forced-RLS persistence, immutable digest, exact replay and audit controls as existing candidates. Directory metadata has a different shape and must not force passwords, certificate bodies or arbitrary search filters into the browser or generic database settings.

## Decision

Extend the existing provider-management configuration envelope with an optional, independently versioned `directory` object. Existing OIDC/SAML JSON and SHA3-384 configuration digests remain byte-compatible because the new object and irrelevant fields are omitted. Generic LDAP requires directory schema 1.0.0, `none` MFA, baseline assurance, one exact LDAPS or mandatory-StartTLS endpoint, fixed `directory-tls-server-auth-v1`, matching lowercase DNS name, conservative base DN, fixed safe login/object-class tokens, `entryUUID` person/group identity, bounded groups/timeout, one stable group entryUUID and exact `trust:` plus `custody:` references. Federation-only fields must be absent.

Migrations 071/072 add explicit nullable directory columns and disjoint database constraints. Migration 071 is immutable after its first local application; 072 separately adds the nested directory schema-version column and profile binding. Existing federated rows remain valid. New directory rows cannot contain a password, key, certificate, token, assertion, arbitrary filter or Active Directory profile. Forced RLS, receipts, candidate immutability, current-administrator revalidation and safe audit remain unchanged.

The private React form presents OIDC, SAML 2.0 and LDAP as selectable profiles. LDAP switches to directory-specific public metadata fields and a service-custody reference; there is no password input. Active Directory appears as a disabled option with qualification status. The generated OpenAPI client and runtime validators require the exact profile-specific shape, reject cross-family fields and never start the federated redirect ceremony for LDAP. A new LDAP candidate remains DRAFT and cannot alter a route or session.

## Consequences and next work

Administrators can now model, review, create, list and inspect a real LDAP candidate through the same secured UI/API/database path. This is a configuration foundation, not a usable LDAP login or connection test.

Next, add a private directory-test ceremony that accepts one username/password only in a bounded same-origin form, holds both in memory for one adapter call, derives source throttle authority server-side, verifies the configured stable group, records only a minimized test proof/audit, clears all credential bytes, and leaves the candidate inactive. It must be locally qualified against the disposable OpenLDAP server before LDAP enablement is allowed. Active Directory stays disabled until Samba and Microsoft AD work is complete.
