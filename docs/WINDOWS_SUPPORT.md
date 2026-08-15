# Windows support plan

## Current status

The complete Go project, including the CLI, API, database utility, worker, and credential-broker commands, cross-compiles for `windows/amd64` and `windows/arm64` with CGO disabled. CI preserves this property through `make test-platform-builds`.

The repository scanner is not made Unix-only by the peer-identity work. What remains unsupported on Windows is the local worker-to-credential-broker runtime transport. The active implementation requires Unix-domain sockets and kernel UID/GID credentials. On Windows it deliberately returns a closed “peer identity unavailable” error; it never falls back to an unauthenticated local connection.

## Planned architecture

Windows will add a separate `windows_named_pipe_token_v1` adapter rather than translating Windows identities into synthetic UIDs. It will reuse the existing seams:

- the named-pipe connection implements `net.Conn`, allowing the bounded HTTP credential contract to remain unchanged;
- the named-pipe listener implements `net.Listener`, allowing the broker handler and pre-HTTP authenticated-listener boundary to remain unchanged;
- a Windows verifier implements `peeridentity.Verifier` using Windows access tokens and binary SIDs;
- Unix and Windows configuration remain explicit closed adapters with no automatic downgrade or transport guessing.

The job, lease, acquisition-capability, repository, provider-token, report, and result-signature contracts do not change. Windows support is a local transport and process-identity adapter, not a second compliance engine.

## Required security behavior

The first Windows runtime implementation must:

1. Use a fixed operator-owned local pipe name such as `\\.\pipe\pqcscan-credential-broker`; jobs and repositories cannot select it.
2. Create the first pipe instance exclusively and reject remote clients, preventing remote SMB named-pipe use and ordinary pipe-name squatting.
3. Apply an explicit SDDL security descriptor granting access only to the dedicated worker and broker service SIDs plus the minimum required system administrator authority. It must not grant `Everyone`, `Authenticated Users`, interactive users, or broad local-user groups.
4. Authenticate the worker at the broker by impersonating the connected pipe client, opening the thread token, reading `TokenUser`, and comparing the binary SID with the configured worker service SID. Reversion to the broker token must occur on every path.
5. Authenticate the broker at the worker through the connected pipe's server process identity and access token, comparing the binary SID with the configured broker service SID before sending HTTP bytes. PID lookup alone is insufficient and must never be treated as identity.
6. Use dedicated non-administrator service identities. `LocalSystem`, administrator, and shared interactive accounts are not acceptable production defaults.
7. Return fixed generic errors and never log SIDs, tokens, pipe handles, lease capabilities, repository authority, provider credentials, or raw Windows errors.
8. Preserve bounded dial, request, response, concurrency, shutdown, and cancellation behavior. Connection rejection must not stop the broker.
9. Keep lease-bound capability redemption as a second authorization layer. A valid Windows peer identity alone cannot request an arbitrary repository credential.
10. Add real Windows CI execution—not only cross-compilation—covering accepted mutual identity, wrong SID, missing SID, low-integrity/unexpected token, remote-client refusal, pipe squatting, reconnect after denial, server restart, cancellation, and secret-redaction cases.

Any implementation library must be pinned, reviewed for named-pipe ACL and impersonation behavior, and isolated behind the local transport/peer verifier contracts. Production enablement requires a Windows runner in CI; cross-compilation alone is not a support claim.

## Configuration evolution

Windows runtime support will require a new configuration schema version. The expected worker and broker identities will be canonical SID strings validated and converted once to binary SIDs. Account display names are not stable identities and will not be accepted. Existing `unix_peer_credentials_v1` configurations remain unchanged and cannot silently select the Windows adapter.

## Local validation now available

Run:

```bash
make test-platform-builds
```

This compiles every package and command for `windows/amd64` and `windows/arm64` without executing Windows binaries. It detects accidental use of Unix-only APIs in shared code. It does not validate named-pipe runtime security; that gate is added when a real Windows adapter and Windows CI runner exist.
