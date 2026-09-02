# ADR 0155: Immutable staged identity proof receipts

## Status

Accepted and implemented for `PQC-043C2A3B` with source 0.86.0. The common five-proof vocabulary and first executable managed-local profile are built and locally exercised through migrations 047-054. No production activation, bootstrap credential, browser route, external identity adapter, MFA authenticator or production qualification is added.

## Decision

Production activation may later consume only one current proof set containing exactly five facts: `PROVIDER_CONFIGURATION`, `AUTHENTICATION`, `ADMINISTRATOR_GROUP`, `ASSURANCE` and `RECOVERY_READINESS`. A proof set binds the organization, exact immutable staged configuration version/digest, group and membership versions, primary account/subject and versions, authentication strength, MFA/assurance selection, recovery profile, distinct recovery account/subject and versions, issuance time and maximum ten-minute expiry.

Managed-local proof uses a dedicated staged-authentication operation. It runs the real production Argon2 verifier and existing account/source throttles, requires exact staged account versions and writes minimized audit, but issues no session or custody reference and cannot authenticate through the ordinary login path. The primary and recovery administrators are distinct active group members and each must successfully prove control of their own staged credential. Merely creating two accounts is not recovery readiness. The current `LOCAL_PEER_ADMINISTRATOR_V1` profile therefore needs two controlled administrators; a single-administrator organization requires a future separately qualified recovery adapter rather than a false positive receipt.

Append-only monotonic staged configuration versions precede proof issuance, and only the latest may produce a new set. This permits correction without rewriting history and denies rollback or gaps. Each row contains only profile/provider/version/digest/MFA/assurance authority, not endpoints, credentials, secret references, tokens or assertions. The proof store revalidates the configuration, group, memberships, staged accounts and every version under explicit row locks before insertion. Exact concurrent retries produce one set and one replay. Changed reuse conflicts.

Provider configuration uses the existing algorithm-labelled `immutable-content-digest` profile and currently accepts only SHA3-384 issuance. This slice computes no new digest and permits no installer, tenant or provider algorithm selection; successor migration must change staged configuration, proof and activation contracts together.

Proof sets and their five receipts are forced-RLS and INSERT/SELECT-only for the application. Database triggers independently reject unstaged/stale/substituted authority, secret-shaped request fields, insufficient peer recovery and incomplete receipt sets at commit. Revocation is a separate append-only fixed-reason record. Loading fails when revoked, expired, cross-tenant or stale against current group/account state. The activation expectation validator binds every safe field but performs no activation.

## Consequences

The next activation transaction has durable, short-lived evidence rather than installer assertions. Passwords, usernames, source digests, cookies, tokens, assertions, recovery capabilities and private material do not enter proof persistence or audit. Schema 1.0.0 executes only managed-local bootstrap baseline/AAL1. Under ADR 0164, OIDC, SAML 2.0-brokered and LDAP/AD are later provider candidates rather than bootstrap adapters. Their durable model must separately represent one current administrator authorization, one successful mapping test and optional policy-selected recovery/approval evidence; it must not silently reuse this two-credential bootstrap requirement.
