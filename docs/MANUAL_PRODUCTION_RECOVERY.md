# Manual production-profile recovery evaluation

This is an evaluation-only private localhost environment using the exact managed-local PostgreSQL/provider/file recovery composition. It is not production packaging.

Source 0.84.2 and later require exact page routing, exact form media and real account/authentication/session chronology so incidental browser requests cannot rotate bindings and newly issued sessions are immediately valid.

Run one command at a time from the repository root:

1. Start: `./scripts/manual-production-recovery.sh start`
2. Open the reported HTTPS URL in Chrome or Safari and accept the disposable self-signed certificate warning.
3. Copy the acting administrator password: `./scripts/manual-production-recovery.sh credentials`
4. Paste it into **Begin administrator recovery** and continue.
5. Copy the private recovery value: `./scripts/manual-production-recovery.sh recovery`
6. Paste it into **Complete administrator recovery**.
7. Copy the generated replacement password: `./scripts/manual-production-recovery.sh new-password`
8. Paste that value into both new-password fields and continue.
9. Stop and remove disposable state: `./scripts/manual-production-recovery.sh stop`

Use `./scripts/manual-production-recovery.sh status` at any time. Credentials are never printed; supported macOS environments copy them to the clipboard. The recovery command is unavailable until begin succeeds. Stop verifies process ownership before signaling it and removes the protected local state after the helper exits.
