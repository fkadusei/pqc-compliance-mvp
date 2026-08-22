# ADR 0086: Authorized no-provider GitHub App signer recovery

## Status

Accepted for local evaluation qualification.

## Context

Focused tests proved that the evaluation GitHub App signer reloads after key loss, restoration, and rotation. An earlier attempted live check used an unauthorized broker request, which is correctly rejected before signer access and therefore could not prove the normal authorization-to-signing path. A live recovery drill must reach signing only after exact tenant, collector, run, broker, and mTLS authorization, while avoiding GitHub access and provider credential issuance.

## Decision

Extend the disposable normal-service harness with two test-only helpers. The governance fixture uses the existing PostgreSQL store contracts to register one unique governed asset, immutable policy, dispatch configuration, and repository-collector lifecycle, then leases one server-selected authority to the exact enrolled collector. Both long-running collectors are stopped before fixture creation so they cannot consume the authority or initiate provider access.

The broker continues using its real TLS 1.3 collector peer authentication, independent broker-to-API mTLS identity, PostgreSQL authorization, `GitHubAppJWTSource`, RSA signature verification, and strict GitHub token-request construction. Its provider endpoint is an explicit loopback-only denial server. That server accepts only the exact RS256 JWT shape, App issuer, one mapped repository ID, and `contents:read`; it increments a fixed integer count and always returns `503` without a credential.

An altered run ID must be denied before the signer and leave the provider count at zero. A valid request must reach the signer and increment the denial-server count. Removing the evaluation key must return the same closed broker error without increasing the count. Restoring the key and atomically rotating to a fresh key must each increment the count on the next exact request without restarting the broker. The fixture run is then closed with fixed failed coverage, collector replicas restart, and the count must remain unchanged.

Provider responses, JWTs, key bodies, database credentials, authority paths, and raw signer errors are absent from logs and broker responses. This adds no provider credential, production endpoint, fallback adapter, schema, migration, or posture authority.

## Consequences

- The evaluation signer recovery behavior is now locally qualified through the real authorized broker path.
- Exact governance and mTLS authorization are proven to precede signer and provider access.
- Signer loss fails closed before provider access, while restoration and rotation recover without process restart.
- The loopback server validates request shape but is not GitHub and never issues a credential.
- The fixture uses direct test-only store contracts rather than administrator HTTP routes. Production administration, non-exportable signer custody, immutable external audit correlation, real provider denial/rotation, and platform qualification remain open.

## Rejected alternatives

- Claim signer recovery from a request rejected before signer access.
- Contact GitHub with an evaluation RSA key merely to prove recovery.
- Return a fake installation token from the loopback server.
- Add a production signer-bypass or test-only branch to the broker executable.
- Restart the broker after every key change and describe that as lifecycle recovery.
