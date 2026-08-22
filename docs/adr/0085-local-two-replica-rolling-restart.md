# ADR 0085: Local two-replica rolling restart and identity drift closure

## Status

Accepted for local qualification.

## Context

The discovery workload chart required at least two controller, collector, and collector-broker replicas, but the executable normal-service gate ran one process per role. Rendered replica counts, disruption budgets, and topology spread did not prove that independent workload identities could overlap safely, that a stale replica would lose authority without affecting a current replica, or that concurrent collectors could not obtain duplicate server-selected work.

## Decision

Extend the disposable normal-service harness to run two real processes for every discovery role. Each replica receives an independent ECDSA P-384 certificate for the same exact governed SPIFFE role. The operator-governed enrollment projection publishes at most two fingerprints per role.

For each side of the pair, atomically replace one enrolled fingerprint with a fresh replacement while the old process is still running. The stale controller and collector must remain supervised but become unready with fixed `cycle_failed` events. A direct broker-client certificate check must receive the API's closed unauthenticated response, while the broker itself continues returning only its generic `not_authorized` response. The other controller, collector, and broker remain ready and preserve exact mTLS behavior. Stop the stale processes, restart them with the pre-enrolled replacement identities, and require readiness plus exact closed broker authorization to recover. Repeat for the other side so every role completes a one-at-a-time rolling replacement.

After the rollout, stop and restart PostgreSQL beneath all six workload processes. Both controller and collector replicas must close and recover readiness without process restart. No valid collector run, provider request, provider credential, private-key output, or alternate authority source is introduced.

Change the PostgreSQL collector lifecycle integration test from sequential calls to a simultaneous two-collector lease race. Exactly one collector receives the immutable server-selected authority and the other receives the closed no-work result.

## Consequences

- Independent same-role certificates can overlap within the existing two-fingerprint bound without making certificate content authoritative.
- Enrollment removal immediately closes stale workload authority while a current replica preserves service.
- PostgreSQL remains the duplicate-work and tenant-authority boundary; no leader-election system or secondary queue is added.
- Broker errors remain generic externally, so the harness separately verifies the broker client certificate against the API without exposing provider or secret data.
- This is local process-level qualification with generated certificates, file-governed enrollment, static administrator credentials, and Docker PostgreSQL. It does not qualify Kubernetes Service balancing, Deployments, PDB execution, node loss, released-image rollout, CNI, OpenShift, authorized live signer recovery, provider redemption, database failover, or production operations.

## Rejected alternatives

- Treat two rendered replicas as live HA evidence.
- Share one certificate fingerprint and private key between replicas.
- Keep stale enrollment authorized until every old process exits.
- Add Kubernetes leader-election RBAC, Redis, or another lock service instead of retaining PostgreSQL serialization.
- Exercise a real provider credential while evaluation signing custody is configured.
