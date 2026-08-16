# ADR 0082: Live dual-purpose broker certificate lifecycle

## Status

Accepted for the Docker Desktop evaluation profile on 2026-08-16.

## Context

ADR 0081 qualified controller and collector renewal, but the collector broker has two independent trust directions: a server-only identity for collector ingress and a client-only identity for control-plane egress. A single certificate or authority must not bridge those purposes.

## Decision

Run the real broker inside its non-root CSI holder Pod with separate `/server` and `/client` mounts. A test-only probe runs inside the collector Pod and uses the collector CSI identity without exporting its private key. It submits a structurally valid but unauthorized request. Success is the exact closed `not_authorized` response, which is reachable only after collector-to-broker mTLS and broker-to-API mTLS both succeed.

The drill observes fresh fingerprints for both broker leaves, publishes bounded old/new overlap for the broker client identity, forces fresh connections, removes the old enrollment, and repeats the exact denial. The broker server leaf remains server-only and its client leaf remains client-only. No provider credential is issued.

## Consequences

Dual-purpose broker CSI renewal and fresh-connection continuity are locally qualified with the controller and collector lifecycle. Workload private keys remain inside their Pods, public enrollment alone crosses the Pod boundary, and no Kubernetes Secret is created.

The disposable Vault, file-governed enrollment, local API CA, memory-staged executables, and development GitHub signer remain evaluation-only. Application CRL enforcement, signer/database outage recovery, released-image rollout, HA, OpenShift, authenticated enrollment administration, and production custody remain open.
