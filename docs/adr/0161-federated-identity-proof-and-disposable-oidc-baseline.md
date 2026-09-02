# ADR 0161: Federated identity proof and disposable OIDC baseline

## Status

Accepted and implemented for `PQC-043C2B1` with source 0.92.0. The provider-neutral federated proof contract, evaluation-only bounded recorder, strict OIDC proof extraction and disposable TLS OIDC lifecycle are built and locally exercised. No PostgreSQL proof persistence, production adapter/client-authentication custody, SAML 2.0 broker, production activation, browser listener/session, live enterprise IdP or production qualification is added.

## Decision

Federated production staging uses a separate schema-1.0.0 proof contract until its persistence and activation semantics are deliberately migrated. One configuration binds organization, OIDC or SAML-brokered profile, exact provider and adapter class, immutable SHA3-384 configuration digest/version, HTTPS issuer, client ID, one top-level group-claim name, one stable external administrator-group ID, exact ACR, required canonical AMR values, MFA/assurance policy and maximum authentication age. Enhanced assurance requires the normalized `mfa` method; high assurance requires normalized `mfa` plus `hwk` under the phishing-resistant provider profile. Email, username, display name and domain are absent and cannot link identities.

One proof request carries two independent authorization-code ceremonies but JSON-excludes their state, nonce, PKCE verifier, code and callback bodies. The service reloads the exact configuration and one staged `EXTERNAL_PROVIDER_GROUP` organization-administrator group. It then requires two distinct verified issuer subjects, both present in that exact stable group and both satisfying issuer, provider, client, profile, ACR, required AMR, configured strength and freshness. A single identity cannot prove recovery readiness. Five semantic receipts remain `PROVIDER_CONFIGURATION`, `AUTHENTICATION`, `ADMINISTRATOR_GROUP`, `ASSURANCE` and `RECOVERY_READINESS`; the result stores only safe exact authority and the two immutable subjects.

Adapter selection is closed. Evaluation composition accepts only an evaluation descriptor and production composition accepts only a production descriptor. Provider name, issuer, protocol and client ID must match configuration; unavailability or mismatch never selects another provider or managed-local. The bounded memory recorder is evaluation-only, exact-replay aware and cannot support production activation.

The existing maintained OIDC code/PKCE provider adds `CompleteProof`. It retains its exact discovery/JWKS/token egress, redirect refusal, asymmetric algorithm allowlist, issuer/audience/expiry/nonce/`at_hash` and PKCE verification. Before claims are used, the bounded JWT payload is recursively checked for duplicate JSON keys under a depth-64 ceiling. Only configured group claim, `acr`, `amr`, `auth_time`, issuer and immutable subject survive projection; token, code, client secret, session ID, email, name and unrelated group claims do not enter the proof. Group and AMR arrays are sorted, bounded, duplicate-free and strictly typed. Authentication time cannot follow token issuance/server time.

The disposable TLS OIDC server signs RS256 tokens solely because that algorithm is already an explicit OIDC provider-protocol profile. This decision introduces no new product cryptographic algorithm and does not change PQCScan result signing or posture. A future SAML 2.0-to-OIDC broker must emit the same proof contract through a separately reviewed adapter; there is no direct SAML parser in this slice.

## Consequences

PQCScan can now prove, in a controlled environment, that exact OIDC authentication, immutable subject identity, external group authority and IdP-owned assurance compose into the same five-fact staging vocabulary without retaining provider credentials. ADR 0164 clarifies that this strict two-subject result is optional recovery-readiness/conformance evidence, not a universal installation or provider-enablement requirement. `PQC-043C2B3` must introduce separately versioned durable provider configuration, one-subject test proof, optional policy evidence and atomic later enablement before production sessions or live IdP qualification.
