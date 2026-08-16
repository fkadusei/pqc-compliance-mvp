# ADR 0080: Local authenticated discovery service traffic

## Status

Accepted for local qualification.

## Context

The API, discovery controller, repository collector, collector credential broker, TLS lifecycle, and exact fingerprint enrollment contracts were independently built and tested. Prior live drills proved CSI issuance, real-binary mount consumption, and public enrollment projection, but did not run the normal supervised service loops together. Process startup or probe success alone would not prove that a workload could authenticate, reach PostgreSQL-backed authority, or survive repeated no-work cycles.

## Decision

Add a disposable cloud-free harness that starts the real `pqcscan-api`, `pqcscan-controller`, `pqcscan-collector`, and `pqcscan-collector-broker` executables. It uses the existing Docker-local PostgreSQL runtime role, an ephemeral ECDSA P-384 evaluation CA, separate client and server leaves, and the real enrollment projector. The projector publishes exact SHA-384 fingerprints for controller, collector, and broker client identities. No private-key body enters enrollment or service output.

Controller and collector failure limits are one. They must remain alive across repeated normal API cycles, so a TLS, enrollment, role, tenant, response, or persistence failure cannot be mistaken for readiness. The broker must accept the enrolled collector far enough to validate request content while rejecting an equally trusted but wrong-role controller before content processing. The harness also checks API/database readiness, secret-safe output, and bounded termination of every process.

This harness is local qualification only. It deliberately does not redeem a GitHub credential: the broker's RSA file signer and static API user credential are evaluation adapters, and provider egress is outside this slice. Its ephemeral certificates exercise the same lifecycle and exact enrollment contracts, but do not replace the separately retained CSI mount/projection evidence. Joint long-running CSI renewal, enrollment removal, CRL or revocation consumption, signer recovery, released-image execution, HA, CNI, and production custody remain separate gates.

## Consequences

- The normal four-service topology now has a repeatable executable local gate.
- Probe-only success is insufficient; real supervised cycles and cross-role behavior are required.
- PostgreSQL remains the authority boundary and workloads receive no database credentials.
- No provider credential is issued and no production qualification is claimed.

## Rejected alternatives

- **Count successful process startup:** does not prove authenticated service traffic.
- **Use bearer workload tokens:** bypasses the exact mTLS enrollment boundary.
- **Create a fake API or broker:** would not qualify the real executable topology.
- **Exercise live GitHub redemption with a file key:** would overstate evaluation custody and add unrelated provider authority.
