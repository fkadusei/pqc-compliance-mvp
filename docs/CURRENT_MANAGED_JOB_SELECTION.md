# Current managed-local job selection: developer/reviewer guide

ADR 0285 stages C12B2B2B2A, not the full provenance or action-authority gate.
It is an internal, uncalled read-only check. No CLI flag, HTTP route, job issuer,
worker, dashboard, result envelope or action proposal consumes it.

## What it checks

Opaque session + CSRF possession → current managed-local group/account/
credential/revocation → exact current job/asset/commit/policy → complete policy
digest recomputation, all in one tenant-scoped read-only snapshot and DB clock.
Return only nil/fixed error. It does not renew sessions or save a receipt.

The existing job format binds SHA-256; the registry check additionally binds
SHA3-384 to the same profile. These identities are not interchangeable. Unknown/
substituted algorithms fail closed. No password or verifier is read by the check.

## Local validation

Use the existing loopback PostgreSQL test sources described in
[PostgreSQL development](POSTGRES_DEVELOPMENT.md), without printing their values:

```sh
make postgres-migrate
make postgres-test
```

`TestPostgresCurrentManagedJobSelection` runs uncached. It creates a disposable
tenant, activates the managed-local administrator foundation, authenticates through
the actual password provider and creates an ordinary policy-bound job. Existing
five-minute creator LOGIN fixtures are removed after pool shutdown; their admin
connection must remain alive until test cleanup. No production provisioning.

Expected: wrong proof/tenant/tuple/read role, revoked credential or membership,
stale session, changed owner/profile and oversized/old-schema job fail with the
same error. Positive retry and four concurrent reads leave the complete fixture
unchanged. DBA-side test mutations are restored exactly and remain local.

## What success does not mean

- No original creator or immutable creation/selection event is authenticated.
- No fresh deliberate approval, activated organization policy, deployment,
  purpose, exception, GREEN or production-action decision is proved.
- No guarantee survives later revocation or a separate transaction.
- No defence against compromised session-issuing/identity-writing authority is claimed.
- No accepted-signature/receipt composition, federated/delegated/automatic-dispatch
  authorization or production qualification is completed.

The next reviewed ceremony must bind current authority and immutable creation
provenance before atomic action-scope composition; do not treat nil as permission
to skip it. All existing report-1.7/job-1.3 and suppression denials remain.
