# Local evaluation identity operations

## Current boundary

Source version 0.61.1 retains `PQC-043C1A/B/C1/C2/C3` local administrator provisioning, activation/authentication, password/recovery and governed peer-administrator management. ADR 0126 adds a separate exact-role platform-operator evaluation identity for manual deployment-health testing. Local identity remains evaluation-only and cannot be selected in production mode.

The selected deployment profile owns the routes. `local_password_evaluation_v1` serves `/auth/local/activate` and `/auth/login`; `oidc_authorization_code_pkce_v1` retains the OIDC redirect/callback path. They never fall back to or combine with one another.

## Provisioning prerequisites

- PostgreSQL is running and migrations are current.
- `PQC_POSTGRES_ADMIN_DSN` is available through the protected operator environment.
- The organization already exists.
- The activation output directory is existing, canonical, non-symlink and private (`0700` on Unix-like systems).
- Every administrator has a distinct immutable account ID, username and application subject.

## Provision one administrator

```bash
make build-db

activation_dir="$(mktemp -d)"
chmod 700 "$activation_dir"

./bin/pqcscan-db provision-local-admin \
  --organization-id example-org \
  --account-id local-admin-001 \
  --username admin.one \
  --subject admin-one \
  --activation-output "$activation_dir/admin-one.activation"
```

The activation file is a short-lived bearer secret. Do not print, commit, attach, log, screenshot or send it through chat/tickets. Deliver it only through the approved temporary credential channel for the controlled environment and delete it immediately after successful activation. The database stores only a purpose-labelled digest.

Provision another administrator by repeating the command with distinct account, username, subject and output file values. The initial administrator is not a permanent root account.

For deployment-health testing, provision a separate exact-role platform operator. The command accepts no role argument and cannot combine platform/customer roles:

```bash
./bin/pqcscan-db provision-local-platform-operator \
  --organization-id example-org \
  --account-id local-platform-operator \
  --username platform.operator \
  --subject platform-operator \
  --activation-output "$activation_dir/platform-operator.activation"
```

The organization identifier is only the evaluation identity storage partition. The resulting role has `DEPLOYMENT` scope, is excluded from organization-administrator inventory/mutations and cannot read customer portfolio, policy or evidence. Read its safe exact-role state with `local-identity-status`; existing administrator lifecycle commands intentionally reject it.

If a pending activation expires or its file is lost, repeat the exact same account/username/subject command with a different new output path. This atomically replaces only pending activation authority and invalidates the earlier bearer. An active account or changed identity mapping conflicts rather than being overwritten.

## Operator lifecycle commands

Read safe current state and versions before any mutation:

```bash
./bin/pqcscan-db local-admin-status \
  --organization-id example-org \
  --account-id local-admin-001
```

The JSON contains identifiers, state and credential/lifecycle/revocation versions, never a verifier, token or password. Disable requires the exact returned lifecycle version:

```bash
./bin/pqcscan-db disable-local-admin \
  --organization-id example-org \
  --account-id local-admin-001 \
  --expected-version 2
```

Terminal removal uses the current version after disable:

```bash
./bin/pqcscan-db remove-local-admin \
  --organization-id example-org \
  --account-id local-admin-001 \
  --expected-version 3
```

Disable and removal immediately invalidate sessions through state plus credential/revocation-version changes. Removal erases verifier material and cannot be reversed. Both commands reject stale versions and the final active administrator. Keep at least two active local administrators before exercising either operation.

Begin recovery only after reading the current lifecycle version:

```bash
./bin/pqcscan-db begin-local-admin-recovery \
  --organization-id example-org \
  --account-id local-admin-001 \
  --expected-version 2 \
  --recovery-output "$activation_dir/admin-one.recovery"
```

The command creates a new exclusive `0600` recovery file before atomically placing the account in `RECOVERY_PENDING`. It stores only a purpose-labelled digest, invalidates existing sessions immediately and emits no identifier or bearer. Deliver the file through the approved temporary credential channel and delete it immediately after successful recovery. If it expires or is lost, read the new lifecycle version and reissue to a different new output path; the earlier bearer becomes invalid. Do not edit PostgreSQL to initiate or complete recovery.

## Configure the local web profile

Start from `configs/pqcscan-web.local-evaluation.example.json`. Set the same exact organization in `control_plane.organization_id` and `local_identity.organization_id`; use the built dashboard directory and operator-provisioned TLS files. Keep `oidc` and `governance` empty. Local mode needs `PQC_WEB_POSTGRES_DSN`, the organization-bound `PQC_WEB_CONTROL_PLANE_BEARER` and a different tenant-free `PQC_WEB_PLATFORM_CONTROL_PLANE_BEARER`; it deliberately does not read `PQC_WEB_OIDC_CLIENT_SECRET`.

Run `pqcscan-web` only on the configured loopback TLS origin. Open `/auth/local/activate`, enter the provisioned username, the one-use activation value and a policy-compliant password. Success creates the normal opaque session and consumes activation authority. Future sign-ins use `/auth/login`. Neither form accepts organization, roles, redirect URLs or provider configuration.

For the platform operator, request the fixed `administration` return route during activation/login and use a separate browser profile. `/admin` visibly identifies `Platform operations`, displays worker/collector health and omits the organization identifier. Organization-administrator sessions visibly identify their one-organization scope and explain that deployment services require the separate operator identity.

An authenticated local administrator changes their password at `/auth/local/password`. The form requires the live session and CSRF cookie plus current password, new password and confirmation; account, subject and expected versions come only from server state. Success rotates the opaque session and CSRF identifiers. The previous cookie fails immediately. If session rotation fails after the password commit, sign in again with the new password.

After the operator command above, open `/auth/local/recover`. Enter the username, one-use recovery value and new password/confirmation. Success consumes recovery authority and creates a fresh session. The browser cannot initiate recovery, choose an organization/account ID or infer whether a username exists. Wrong, expired, mismatched and replayed inputs share one generic error.

The server accepts at most 4 KiB of exact form data, requires same-origin submission and consumes one browser-bound form intent. Account/source throttling and bounded Argon2 concurrency remain active. Authentication failures are intentionally generic.

Use a browser that trusts the configured test CA normally; do not use a certificate interstitial, saved `file:` page or opaque/sandboxed context. Credential-form responses use `Referrer-Policy: same-origin` so Chrome/Safari send the exact HTTPS Origin required by the BFF while cross-origin navigation receives no referrer. Version 0.53.0 incorrectly inherited global `no-referrer`, causing real browsers to send `Origin: null`; 0.53.1 fixes and regression-tests this behavior.

## Automated qualification

With the disposable PostgreSQL environment and test DSNs configured:

```bash
make postgres-migrate
make postgres-test
```

The focused lifecycle proves:

- two independently provisioned organization administrators;
- one concurrent winner for one activation bearer;
- activation replay denial;
- Argon2id success/wrong-password behavior;
- account throttling and bounded recovery;
- unknown-user generic errors;
- exact local-account session validation and wrong-version denial;
- forced-RLS direct-read denial; and
- absence of plaintext passwords and activation bearers from identity tables and audit.

`TestPostgresLocalAdminProvisioningCLI` separately proves new private `0600` activation files, canonical token encoding, multiple CLI-provisioned admins and no bearer in command output/database.

`TestPostgresLocalPQCScanWebLifecycle` additionally proves TLS activation, logout, password login, opaque cookies and session survival across a complete `pqcscan-web` composition restart. The opt-in real-Chrome gate submits the server form and asserts exact Origin, same-origin Fetch Metadata, secure binding cookie, exact field names and `303` without logging password values.

`PQC-043C1C2` in source 0.55.0 extends that lifecycle through current-password change, versioned session/CSRF rotation, old-cookie denial, operator recovery initiation, immediate pre-recovery session denial, one-use completion/replay denial and fresh recovered session. `qualify-local-lifecycle.mjs` drives both new forms in actual Chrome using private temporary credential files and reports header/cookie/field/status metadata only.

## Limitations and next step

- Password-change/recovery and governed peer-administrator add/disable/remove UI are built with final-admin protection.
- No MFA, LDAP/AD, OIDC production identity or break-glass path is built.
- Local password cannot be selected in production.
- The initial server-rendered form is functional and security-bounded; final React/design-system styling remains separate work.

After signing in, open `/admin/local/administrators`. Each peer mutation requires the current password. Add shows a one-time evaluation activation credential; deliver it through an approved temporary channel. Self-disable/remove is denied, and concurrent operations preserve one active administrator.

Next, `PQC-046B` adds the broader read-only administration shell and safe provider/configuration health inventory.
