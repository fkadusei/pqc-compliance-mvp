# ADR 0159: Governed managed-local ordinary-user lifecycle

## Status

Accepted and implemented for `PQC-043C2A2D1` with source 0.90.0 and migration 057. The contracts, forced-RLS persistence, ordinary-role authentication, one-use activation/revocation, administrator reset reuse and disposable-PostgreSQL lifecycle are built and locally exercised. Public user-plane browser handlers, separate production listeners and production qualification remain planned.

## Decision

Ordinary managed-local users have no public self-registration and no administrator-selected/default password. An exact active organization administrator creates a maximum-24-hour invitation containing bounded account ID, normalized username, immutable application subject and one or more canonically ordered ordinary roles. Organization-admin and platform-operator roles are prohibited. The service returns one opaque activation capability once and stores only its purpose-labelled SHA3-384 digest; exact provisioning replay returns no capability body. Expired conflicting invitations close before reissue, and a current administrator may explicitly revoke a lost invitation through a versioned idempotent receipt.

No account or verifier exists before completion. The invited user presents the capability plus their chosen password to the future public-plane handler. One read-committed transaction, serialized by invitation advisory/row locks, revalidates active managed-local organization state, exact invitation/version/expiry/digest and account/username/subject absence; creates the ACTIVE account with a fresh production Argon2id verifier and immutable principal; consumes the invitation; inserts an immutable safe receipt; and appends minimized audit. A deferred trigger rejects invitation consumption without the matching active account, principal and receipt. Concurrent exact activation yields one first result and one replay. Capability/password bodies are excluded from persistence, audit, formatting and response metadata.

Ordinary-user reset reuses the existing governed administrator recovery lifecycle: the active administrator and target versions are revalidated, the account becomes non-authenticating, credential/lifecycle/principal revocation advances immediately, old sessions fail, and a one-use recovery capability establishes a screened fresh verifier. Email, security questions and self-service initiation remain absent.

When production administrator-group authority is active, group membership still exclusively grants organization-admin. A nonmember account retains stored ordinary roles only if it has an immutable ordinary-user activation receipt. This prevents a removed staged administrator from falling back to its pre-activation role text while allowing invited ordinary users to authenticate.

The `local-user-activation` correlation purpose reuses the registered `opaque-random-sha3-384-v1` crypto-agility profile; no new algorithm is introduced.

## Consequences

The production baseline can now create, activate, authenticate, reset and revoke sessions for ordinary users without an IdP at the core/provider/PostgreSQL boundary. `PQC-043C2A2D2` must still add the strict public-plane form/session/logout composition and prove that no administrator routes, cookies or audiences cross planes. Invitation delivery remains an operator/customer process until verified notification handoff exists.
