# Local provider-testing lab

This disposable lab remains an **evaluation-only** OIDC/browser/PostgreSQL composition. ADR 0197 adds a separate production-class resolver and ceremony admission contract, but the lab does not supply a production trust/client/callback/custody source, private deployment listener or live-provider qualification. Its fixture credentials and certificates must never be reused as production configuration.

This disposable lab joins the private React UI, real managed-local administrator password verification, the real OIDC adapter and PostgreSQL. A small local IdP issues signed test identities and enforces PKCE and one-use codes. Accounts, employee identity, independent governance sources and certificates are evaluation fixtures. No customer IdP or production qualification is implied.

## Start and inspect

From the repository root, run:

```bash
./scripts/test-local-provider-flow.sh --manual
```

The script builds the private UI, creates an isolated PostgreSQL container, runs the browser checks and prints a URL ending in `/evaluation/login`. Open that exact URL and accept the temporary local certificate warning if your browser asks. No certificate is installed in your trust store.

Use the existing disposable fixture account:

- Username: `admin.104982`
- Password: `managed user primary administrator password 2026`

The automated warm-up changes the **User dashboard** provider-change policy from version 1/15 minutes to version 2/10 minutes through the real private UI/API. In manual mode, inspect **Authentication change policy**, choose **Edit policy**, change the maximum age, select **Review policy change**, inspect its impact and choose **Activate policy version**. You can instead **Withdraw proposal**; it leaves an immutable history entry and cannot later activate. **Reset to baseline** creates another reviewed version rather than deleting policy. The active policy authorizes the change; the proposed settings cannot authorize themselves.

To inspect optional independent approval, propose a policy that checks **Require a different current administrator**. Open a separate private/incognito browser session and sign in with the second disposable fixture account `admin.205781` / `managed user recovery administrator password 2026`. Select the same access plane and approve the pending proposal, then return to the proposing session and apply it within five minutes. These are public disposable fixture credentials only; never use real passwords in this lab.

These publicly documented fixture credentials have authority only in this disposable lab. PQCScan production installations do not contain a default account or password. Do not enter real credentials or customer configuration here.

Set **Access plane** to **User dashboard** and select **Local qualification identity**. Click **Test Provider**, then **Sign in as test employee** on the local IdP page. Success leaves the provider inactive and marks it `TESTED`. After returning, select **User dashboard** again to see the database-backed result. The automatic warm-up already tests the candidate; you may re-test the unchanged configuration.

To try activation, select that TESTED candidate, choose **Review enablement**, read the scope/session warning, then **Confirm enable provider**. The list reloads with the candidate ACTIVE. Select it again, choose **Review rollback**, and **Confirm rollback provider**. The exact managed-local baseline is restored and the candidate becomes DISABLED. Wait briefly between rapid changes if a retry is requested.

The lab exercises user-plane transitions so the administrator remains signed in. A representative user session is revoked and is not revived by rollback. Administrator-plane UI clearing is tested separately; live external-administrator login handoff and normal federated user sign-in remain production-runtime qualification work. Restart the disposable lab for a fresh candidate after rollback.

The lab closes after 15 minutes. Keep its terminal open; Ctrl-C stops it earlier. Its PostgreSQL container and disposable database are removed on exit. It does not reset or modify your normal development database. Your existing `start-local-web.sh` environment is separate and unchanged.

## Automated verification

Run `make test-provider-full-browser` or run the script without `--manual`. The normal gate exercises:

1. Wrong-password denial without creating an administrator session, followed by real successful password verification.
2. The built private UI loading session, candidate, current binding and provider-change policy from PostgreSQL.
3. A reviewed user-plane policy proposal/apply through private CSRF-protected routes, exact version 2/600-second persistence and public policy-route exclusion.
4. OIDC authorization, interactive test-employee sign-in, signed ID-token verification, nonce and PKCE.
5. One injected unavailable completion, followed by save-only retry and exact saved-result replay without another code exchange.
6. Database-backed `TESTED` display and a fresh re-test of the unchanged configuration.
7. User-plane enablement and exact rollback through explicit UI confirmations; user-session revocation and retained administrator access.
8. Callback expiry on a separate expiry-test candidate using the lab's controlled clock; no code exchange or completed proof is allowed for that attempt.
9. Public administration-route exclusion and authentication-material canaries in persistence.

The expiry clock control and automatic enable/rollback are omitted in manual mode, leaving a TESTED candidate for you to inspect and change. The save interruption is injected at the completion boundary; it is not a real PostgreSQL shutdown or failover test.

## Dependencies and limitations

Use local Docker, Go, installed Node 24 dependencies, and Chrome/Chromium. On macOS the script uses the existing Homebrew Node 24 path and installed Chrome. Elsewhere, set `PQC_BROWSER_EXECUTABLE` to the browser executable. Remote Docker contexts are refused; the database port binds only to loopback. The script does not source `.env` or use AWS/GitHub credentials.

Provider updates currently require strictly increasing whole-second timestamps. Very rapid testing can show **Retry saving result**; wait briefly and retry. The test allows one second between relevant operations. Authentication freshness and test expiry are never extended by retry.

The lab uses test-only static serving, login composition, evaluation-class grant/custody/test sources and in-memory test intent custody. Provider policy itself uses the durable PostgreSQL evaluation-class reader and guarded writer. Production CA/custody, SAML browser composition, real organization IdPs, HA/outage/retention and supported-browser qualification remain separate tasks. See [ADR 0179](adr/0179-combined-local-provider-browser-qualification.md) and [ADR 0195](adr/0195-guarded-provider-change-policy-authoring.md).
