# ADR 0047: Mutual local worker and credential-broker peer identity

## Status

Accepted for the current unreleased development slice.

## Context

The credential broker's private Unix-socket path and file permissions limited who could reach the endpoint, while lease-bound capability redemption limited what a caller could obtain. Neither mechanism proved the operating-system identity at the live connection. A substituted socket could impersonate the broker to the worker, and a process able to reach the broker path was not independently checked before HTTP parsing. The production design must remain portable across managed, customer-cloud, on-premises, and disconnected same-host deployments and must preserve cloud-free local tests.

## Decision

Add a provider-neutral `peeridentity.Verifier` connection contract and a closed `unix_peer_credentials_v1` adapter. Both directions authenticate:

- the broker wraps its Unix listener and compares the connecting worker's kernel-reported effective UID and primary GID before returning the connection to `net/http`;
- the worker compares the broker's kernel-reported UID and primary GID immediately after connecting and before sending repository or lease authority.

Linux reads `SO_PEERCRED`; macOS and FreeBSD read `LOCAL_PEERCRED`. Non-Unix connections, mismatches, extraction failures, missing configuration, unknown adapters, and unsupported platforms fail closed. Returned errors never contain observed UID, GID, PID, socket path, or request authority.

Credential-broker configuration advances to schema 3.0.0 and requires the expected worker UID/GID. GitHub worker configuration requires the expected broker UID/GID. Numeric identity fields are pointers at the decoding boundary so omitted values cannot become an accidental root identity through a zero default.

Same-user local tests may retain a `0700` runtime directory. Production runs worker and broker under different non-root UIDs with one dedicated primary socket group. The parent is group-traverse-only `0710`, and the broker creates the socket `0660`; all “other” permissions remain denied. A successful path lookup is never treated as identity proof: the live connection must still belong to the configured account, so replacement by a different account is rejected. Logical runner/job/lease/attempt/target authorization and the one-time acquisition capability remain separate control-plane checks.

## Consequences

- A different operating-system account cannot impersonate either local endpoint even if it can name or replace a socket path.
- Worker authority is not sent to a broker whose live kernel identity differs from configuration.
- Denial happens before application request parsing, and one denied connection does not terminate the broker.
- Deployment tooling must assign and verify numeric UIDs/GIDs at the actual kernel boundary. Container user namespaces require explicit validation rather than copying host assumptions.
- UID/GID proves an operating-system account, not executable provenance. Sharing a configured UID with unrelated processes enlarges the trusted set; production therefore requires dedicated accounts and isolation.
- Cross-host broker placement must use a future mutually authenticated encrypted service-transport adapter instead of forwarding a Unix socket.

## Rejected alternatives

- **Trust only socket path and mode:** cannot authenticate the connected process and does not close substitution races.
- **Authenticate only the worker to the broker:** leaves the worker able to disclose lease authority to a substituted broker.
- **Pin a PID:** PIDs change on restart, are reused, and are not portably available through the selected peer-credential APIs.
- **Send a static shared secret over the socket:** adds secret distribution and replay risk while duplicating an identity assertion already provided by the local kernel.
- **Require one cloud workload-identity product:** breaks on-premises and disconnected portability.
