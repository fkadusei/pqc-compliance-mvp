# ADR 0126: Explicit administration scope and local platform-operator evaluation

## Status

Accepted and implemented for `PQC-046B2A3` with source 0.61.1. This is an evaluation-only local identity and locally qualified administration UX; no production identity qualification is claimed.

## Decision

The administration shell visibly names the active scope and signed-in role. Organization administrators see `Organization administration`, their organization identifier and an explicit explanation that deployment-wide Workers and Collectors are intentionally excluded. Platform operators see `Platform operations`, worker/collector health and an explicit statement that the role has no customer organization, evidence, policy or administrator-management authority.

`webaccess` adds an exact `DEPLOYMENT` resource scope for the existing platform-operator capability. A platform-operator role cannot be combined with any customer role. Existing or future sessions containing such a mixture fail principal validation rather than selecting the stronger role.

The evaluation installer adds `provision-local-platform-operator`, which always provisions exactly one `platform-operator` role and accepts no role argument. A secret-free versioned `local-identity-status` projection lets the launcher reconcile the account without reading verifier or activation material. The account is stored in the configured local RLS partition only because the evaluation local identity provider is organization-partitioned; that identifier is not platform authorization and never enters the platform status read.

The reusable launcher creates a distinct platform account, username, subject and private activation file. `platform-activation` copies only that value to the clipboard and directs activation back to the fixed `administration` return route. Organization and platform identities must remain distinct. Organization administrator listing, peer mutation and installer lifecycle commands select exact `organization-admin` roles and cannot list, disable or remove the platform operator.

The platform operator uses the same reviewed local activation, Argon2id, session, CSRF and TLS contracts; no new cryptographic use or credential format is introduced. Local password remains unavailable in production and no fallback is added.

## Consequences

Manual testing now matches the production authority model closely enough to inspect platform health without granting it to customer administrators. Users must use separate browser profiles or sign out before changing personas. The local platform operator is for controlled evaluation only; production delegated OIDC/SAML/directory identity, MFA, recovery/lifecycle operations for platform accounts and independent qualification remain open.
