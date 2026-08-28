# Local evaluation identity operations

## Current boundary

Source version 0.52.0 builds `PQC-043C1A`: one-use local administrator provisioning, Argon2id activation/authentication service, forced-RLS persistence and session-validation references. It is evaluation-only.

There is no browser local-password page yet. Do not expect the activation file to work at `/auth/login`; `PQC-043C1B` will add the TLS-only activation/login/session composition. Existing `pqcscan-web` remains OIDC-only.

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

The activation file is a short-lived bearer secret. Do not print, paste, commit, attach, log, screenshot or send it through chat/tickets. Keep it in approved temporary custody and delete it after `PQC-043C1B` consumes it. The database stores only a purpose-labelled digest.

Provision another administrator by repeating the command with distinct account, username, subject and output file values. The initial administrator is not a permanent root account.

If a pending activation expires or its file is lost, repeat the exact same account/username/subject command with a different new output path. This atomically replaces only pending activation authority and invalidates the earlier bearer. An active account or changed identity mapping conflicts rather than being overwritten.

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

## Limitations and next step

- No browser activation/login form or session creation is built.
- No password change, account disable, administrator add/remove UI or last-admin guard is built.
- No MFA, LDAP/AD, OIDC production identity or break-glass path is built.
- Local password cannot be selected in production.

Next, `PQC-043C1B` will add strict TLS-only local activation/login forms, form CSRF, body/concurrency limits, generic presentation, existing session-cookie creation, local-account validation on every request and logout/session-revocation tests without changing OIDC behavior.
