# ADR 0176: Single-subject provider-test verification

## Status

Implemented verification boundary within B3D3. Browser ceremony coordination and durable completion handoff remain unfinished.

## Decision

`providermanagement.VerifyTestCeremony` connects the existing OIDC/SAML broker `federatedproof.Authenticator` to the candidate `TestProof` contract. One person completes the test. No installer, second administrator or group-staging operation is required. MFA remains selected by the candidate's governed assurance policy.

The private coordinator supplies the current authenticated tenant's candidate, exact version/digest, matching configured authenticator, exclusively claimed authentication intent/callback and canonical server test time. Verification checks candidate state, provider name, issuer, protocol, client, deployment class, test/intent identity, callback binding and lifetime before provider completion. It then requires the exact stable group, ACR, required AMR, strength and freshness. Proof expiry is capped by intent expiry, authentication freshness and the domain maximum. Provider failure returns a closed error. The provider call has a 15-second context deadline.

Production rejects evaluation authenticators. The coordinator must resolve public trust, callback configuration and credential custody for the exact candidate under server authority; matching issuer/client alone does not prove that resolution. This verifier is not an HTTP authorization boundary, ceremony store, replay ledger or production resolver.

No new cryptographic algorithm is introduced. Existing OIDC/SAML verification and correlation profiles remain registered. Raw callback material stays within the existing authentication adapter boundary. Returned proof contains minimized identity/group/assurance facts and grants no role or session.

## Remaining integration

Before exposing Test Provider, implement administrator/session-bound start and callback coordination, atomic ceremony claiming, bounded retention and exact retry handoff into B3D2. Never reconstruct proof from browser claims, replay a consumed authorization code or substitute a provider after the candidate changes. Real browser, PostgreSQL, SAML broker and live-provider qualification remain separate gates.
