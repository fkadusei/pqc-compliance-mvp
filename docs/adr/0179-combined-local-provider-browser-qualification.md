# ADR 0179: Combined local provider-browser qualification

## Status

Locally qualified evaluation composition for OIDC in Chrome. Enable/Rollback UI remains next; production deployment and live IdPs remain unqualified.

## Decision

Use an opt-in tagged PostgreSQL test and owned disposable launcher to join the existing private React artifact, managed-local password provider, current-session BFF reads, exact OIDC resolver, test coordinator and PostgreSQL completion workflow. The resolver pins tenant/provider/immutable configuration; the backend independently enforces the current lifecycle version, allowing a legitimate re-test without weakening configuration identity.

The lab IdP serves real discovery/JWKS/authorization/token endpoints and a test-employee sign-in page. It signs ID tokens, binds nonce/client/redirect/PKCE and consumes each code once. Its identities and independent group/custody/policy sources are controlled evaluation fixtures. The administrator signs in through real password verification before session creation. The lab form follows the existing product's same-origin referrer policy and one-use form correlation.

The automated browser checks denied login, valid login, candidate reads, OIDC interaction, one injected save interruption, save-only retry, exact receipt replay, database reload, fresh re-test, expired callback and public-route denial. Two successful tests yield exactly two provider exchanges and two persisted completions; receipt replay and expired callback add neither. Controlled clock expiry is local test evidence, not production clock/HA qualification. The injected completion outage does not claim a physical database restart test.

The launcher refuses remote Docker, binds PostgreSQL only to loopback, uses fresh disposable state and removes its owned container on exit. It reads no real credential file and uses no cloud resources. Manual mode retains the verified environment for at most 15 minutes. Fixture usernames/passwords are test data, not shipped production defaults.

## Consequences

Provider testing can now be exercised through the UI in one repeatable local environment. The standard development launcher remains unchanged. Whole-second strictly increasing provider update times can require a brief save retry for very fast interactions; improved busy-state UX remains tracked. Production requires its own listener/static composition, approved resolver and credential custody, real IdP evidence, retention, SAML/browser breadth, HA/outage and independent approval. Numbered architecture snapshots stay frozen; the maintained production architecture page records current progress.
