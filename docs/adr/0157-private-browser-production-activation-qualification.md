# ADR 0157: Private-browser production activation qualification

## Status

Accepted and implemented for `PQC-043C2A3D` with source 0.88.0. The private handler/composition, real Chrome transport and disposable-PostgreSQL activation/rotation/recovery lifecycle are locally qualified. This does not provide deployable production listener packaging, approved installer capability custody, trusted gateway/mTLS qualification, external identity, MFA or break glass.

## Decision

The private activation boundary is exactly `POST /setup/production-identity/activate`. Its only form field is `activation_token`, the one-use installer capability from ADR 0156. Tenant, bootstrap ID/version, identity profile, proof, administrator accounts/group, assurance and request time are server-governed. The capability is deliberately supplied rather than ambient cookie authority, is never echoed, logged, audited or persisted, and is dropped promptly after parsing. The serving page must retain exact same-origin `Origin` behavior; the handler requires private HTTPS origin, same-origin fetch metadata when present, exact form media, one field, no query, 4-KiB body and bounded concurrency. Success is empty `204`; replay and authority failures are generic.

`internal/identityactivationruntime` opens no listener. It accepts one validated safe `PrivateBrowserAuthority`, re-resolves the production identity contract immediately before mutation, requires setup as the only route class, binds only the submitted capability and server UTC time, and invokes the existing atomic PostgreSQL transition. A process mutex prevents ordinary double-submit from creating different local idempotency envelopes; PostgreSQL remains cross-process authority. After activation, route re-resolution closes replay and reconstruction refuses to recreate the setup handler.

Qualification is deliberately split but connected. Real Chrome exercises a self-signed disposable private TLS form, exact Origin/media/body behavior, first success, replay denial and a separate public-listener 404. The exact disposable PostgreSQL composition rejects wrong and stale authority, gives one success under concurrent submission, refuses setup reconstruction after restart, proves the installer is not an account/runtime dependency, rotates an administrator while protecting the final member, then reconstructs the existing private recovery graph between begin and completion, deletes the capability file and denies the old password. Secret canaries remain absent from persistence and audit.

No new cryptographic algorithm is introduced. The boundary reuses the registered `opaque-random-sha3-384-v1` local-activation correlation profile; replacement remains governed by the existing crypto-agility seam.

## Consequences

The managed-local baseline now has local evidence that browser delivery does not broaden activation authority and that ordinary administration/recovery survives installer departure. It is not production qualified: a released private listener, approved installer capability creation/delivery/destruction, gateway or mTLS reachability controls, supported-browser breadth, HA/load/clock behavior and independent operational evidence remain required under `PQC-050` and the production qualification plan.
