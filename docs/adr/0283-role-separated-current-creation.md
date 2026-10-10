# ADR 0283: Separate current creation database authority

Date: 2026-10-10
Status: C12B2B2B1 scoped non-author static approval with conditions; final-head CI remains a separate merge gate

## Decision

Migration 092 removes table INSERT grants on scan_jobs, scan_results and
result_receipts AND the ten scan_jobs column INSERT grants from pqcscan_app.
Two restricted NOLOGIN roles
carry current issuance and acceptance: pqcscan_job_issuer and
pqcscan_result_receiver. No login credentials/memberships for app, schema
changes, row rewrites or dormant-constraint relaxation are created.
This is an active current-path permission change, not dormant groundwork.

Issuer: current job INSERT columns, required dispatch reads, dispatch-outcome
and audit INSERT, audit sequence USAGE. FOR SHARE requires UPDATE permission;
only assets.updated_at is granted, not owner/content fields. That is a real
timestamp-write privilege, not a read-only asset role. Receiver: result/receipt
INSERT columns, required job/lease/key/profile/receipt reads, lease active/version
and job state/version/updated_at UPDATE, audit INSERT/sequence USAGE. Neither
receives cross-purpose creation or destructive result privileges. No
owner-elevated SQL wrapper or app inheritance is introduced.

CreateJob and the complete dispatch transaction use the issuer pool. Both
legacy/hybrid acceptance use the receiver pool for verification and atomic
result/receipt/lease/job/audit persistence. Default New has no creation pools;
it cannot fall back to app/admin. Shared reads/provisioning/lifecycle stay on app.
ADR 0284 separately records the bounded worker completion/heartbeat regression
found while validating this role-separated path.

## Source contract and limits

Profile postgres-creation-role-split-v1 requires three distinct login principals
and pools on one database/backend address/port. Factories select fixed roles,
with pg_catalog/public before explicit pg_temp. DSNs are operator-owned, not
HTTP/target inputs. Constructor and every creation transaction verify session
and effective-role flags, one direct SET-only membership (no ADMIN/INHERIT),
no elevated/expired login or role inheritance/schema CREATE, required INSERT
columns, cross-purpose/destructive denial and no app creation grants/memberships.
Endpoint/principal identity is frozen. Pool reuse cannot swap a principal;
borrowed browser transactions are denied. Source failures close before callback.

The API requires PQC_POSTGRES_JOB_ISSUER_DSN and
PQC_POSTGRES_RESULT_RECEIVER_DSN alongside app. No listener opens without all
three validated sources: startup availability is coupled to them, with no
read-only command fallback. Both pools currently reside in the same API process;
this separates database identities, not processes/containers.
Shared-only library construction remains. Creation
work has a 30s cooperative context, 10s statement and 5s lock timeout; these
are not CPU/load qualification. Additional cloud-IAM memberships, proxy/HA
backend layouts, custody/rotation/TLS and active-connection revocation need
separate reviewed qualification; never loosen the profile silently.

## Local evidence and remaining trust

Local fixtures generate five-minute restricted LOGIN credentials internally on
explicit loopback/non-TLS development PostgreSQL, close pools, revoke CONNECT
and drop exact accounts. Values are not printed/saved; no standing credential
is created by migration/product. Fixtures are not production provisioning.
Tests check actual 42501 table/column INSERT and SET ROLE denial for app,
cross-purpose denial, swapped/app/admin rejection, post-construction membership
drift, and controlled job+audit rollback. Existing dispatch concurrency, leasing,
policy acceptance, exact retry, history and dashboard/browser regressions remain.

This closes direct shared-account INSERT, NOT all fabrication/authorization.
Specialized creation credentials remain trusted and can write directly; shared
metadata/lifecycle writes can still influence trusted service inputs. Actor
strings, registered profiles and database roles do not prove current human
selection, deployed binary or purpose. Pre-092 rows gain no provenance. The
C12B2B2A checkpoint remains uncalled by product code and returns integrity only.

## Rollout

Stage reviewed new binaries and independently provisioned sources, drain all
old writers, then rehearse/apply 092 and start validated new writers. Old app-only
creation/dispatch/acceptance binaries fail INSERT afterward. No automatic
regrant or app/admin fallback is permitted. Enumerate writers and retain
upgrade/outage/replay/rotation/rollback evidence before production. Never edit
released 092: rollback is a new reviewed migration with deliberate grant
widening. Database-owner changes remain audited operational authority.

C12B2B2B remains open. B2B2B2 must establish current authenticated actor/exact
policy selection, immutable creation provenance and atomic action-scope
composition, including indirect metadata and historical-row handling. Build/
purpose proof, distinct operator decision, action receipt, replay/concurrency/
rollback, C4 issuance, C6 conditions, C7 rollout and C8 activation remain.
Report 1.7/job 1.3, exemptions, RED discounts and remediation stay disabled.
This is local current-path hardening, not full parent or production qualification.

## Scoped non-author review and retained conditions

The frozen 2026-10-10 continuing non-author static decision approves PR #256
code head `ad365cf2fb64aaff6c0b1fb626f075c4ad9e7e56` against
`20106c5aba94fef33317282057e0830f8402ddfc` (47-file implementation diff):
**APPROVE WITH CONDITIONS**, no required code correction. The restricted
decision stays outside Git; SHA-256:
`f8122b633befa35499f32e06737da3a04586a8a39f2e8d1c639a554be7b375e0`.
The reviewer authored no patch file and reports no prior author-answer access;
this is the same continuing reviewer, not a second human reviewer. Only static
checks were executed: no tests, migrations, roles or databases were run by the
reviewer. Author-recorded local results are inspected claims; remote CI is
a separate final-head gate, not part of this verdict.

| Condition | Mandatory remaining boundary |
| --- | --- |
| AC1 | Drain/qualify old app-only writers; rehearse upgrade, outage, rotation and rollback; retain deployment evidence. |
| AC2 | Independently provision issuer/receiver principals; never edit released 092 or silently regrant; widening needs a new reviewed migration. |
| AC3 | Protect, rotate and audit both specialized credentials: they remain trusted and can INSERT outside application rules. |
| AC4 | Complete C12B2B2B current-actor/exact-policy authentication, creation provenance and action receipt before action-scope composition. |
| AC5 | Keep indirect app-controlled metadata/lifecycle influence and the issuer timestamp-write privilege explicit; review changes to those inputs. |
| AC6 | Historical pre-092 rows gain no role-separated provenance and cannot be cited as such evidence. |

AC1–AC3 are production rollout/custody gates, not permission to deploy after
a development merge; AC4–AC6 carry the still-open authority boundary forward.
No condition is marked complete by this scoped approval.

Pinned-source annotations preserve the frozen review unchanged: only the two
new issuer/receiver DSN strings have the explicit 4,096-character config cap;
the existing app DSN is required but gains no such cap in this patch. The ten
revoked column grants belong to scan_jobs, not each of the three tables.
Physical-line citations are locators, not authority; use the exact reviewed
commit and named functions. ADR 0284 clarifies the test's timing limits.

References: [grants](https://www.postgresql.org/docs/17/sql-grant.html),
[role membership](https://www.postgresql.org/docs/17/role-membership.html).
