# Creation database authority: developer/operator guide

ADR 0283 / migration 092 removes shared-app job/result/receipt INSERT.
Current writes require independent restricted issuer and receiver identities.
No action decision, report 1.7 or job 1.3 is enabled.

## Local tests without production resources

Use the existing loopback development PostgreSQL and normal admin/app test
sources from POSTGRES_DEVELOPMENT.md:

```sh
make postgres-migrate
make postgres-test
```

The creation-boundary test runs uncached. Fixtures create five-minute LOGINs
inside the test process, use the fixed roles, close pools, revoke CONNECT and
drop exact accounts. Passwords/DSNs are not printed, saved or requested from
a cloud account. Fixtures explicitly require loopback/non-TLS development.
If a process is killed before cleanup, inventory exact accounts/dependencies
before scoped operator cleanup; never bulk-drop roles by prefix. A skipped
test is not a pass.

Expected: app INSERT and SET ROLE fail 42501, cross-purpose and wrong-source
attempts close, membership drift blocks callback, rollback leaves no partial
job/audit, and normal dispatch/acceptance/retry/dashboard regressions pass.

## Normal API startup

| Source | Authority |
| --- | --- |
| PQC_POSTGRES_APP_DSN | Existing pqcscan_app; reads/lifecycle, no creation |
| PQC_POSTGRES_JOB_ISSUER_DSN | Distinct restricted LOGIN, SET-only issuer membership |
| PQC_POSTGRES_RESULT_RECEIVER_DSN | Another restricted LOGIN, SET-only receiver membership |

Both creation pools currently reside in the same API process; this is not
process isolation. Migration creates NOLOGIN roles only. Operators provision LOGINs
through approved password/certificate custody, with NOSUPERUSER/NOCREATEDB/
NOCREATEROLE/NOINHERIT/NOBYPASSRLS, no ownership or extra memberships. After
the independently managed identities exist, a database operator may bind:

```sql
GRANT pqcscan_job_issuer TO pqcscan_issuer_service WITH SET TRUE;
GRANT pqcscan_job_issuer TO pqcscan_issuer_service WITH INHERIT FALSE;
GRANT pqcscan_job_issuer TO pqcscan_issuer_service WITH ADMIN FALSE;
GRANT pqcscan_result_receiver TO pqcscan_receiver_service WITH SET TRUE;
GRANT pqcscan_result_receiver TO pqcscan_receiver_service WITH INHERIT FALSE;
GRANT pqcscan_result_receiver TO pqcscan_receiver_service WITH ADMIN FALSE;
```

These are example names, not auto-created accounts. Grant CONNECT only to the
approved database; never grant a creation role to pqcscan_app. Resolve DSNs
inside approved runtime custody, never paste values into chat, command history,
reports or GitHub. Factories select fixed roles; every transaction rechecks
principal/endpoint/expiry/membership/grants. No production provisioning occurs here.

## Troubleshooting/qualification

- Missing sources: API startup fails before listening, with no app/admin fallback.
- Same/elevated/wrong-role sources: rejected even when DSN strings differ.
- Old app-only binary: creation fails after 092; stored history is retained.
- Expired login or changed membership: next creation check fails closed.
- Extra cloud-IAM memberships or proxy/backend layouts: refused by this v1
  profile; require a reviewed profile, not wildcard relaxation.
- Source outage can stop writes/retries; no privileged fallback is selected.
- Issuer assets.updated_at grant supports FOR SHARE but is a real privilege.

Drain old writers and stage reviewed binaries/sources before migration. Rehearse
upgrade, receipt replay, outage, rotation and rollback on disposable state before
production. Rollback is a new reviewed migration, never editing 092 or silently
restoring app INSERT. Specialized credentials/upstream metadata remain trusted;
old rows gain no provenance. Current actor/policy/action authority and immutable
creation/decision receipts remain future gates.
