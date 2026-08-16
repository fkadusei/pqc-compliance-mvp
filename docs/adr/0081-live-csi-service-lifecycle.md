# ADR 0081: Joint live CSI service lifecycle qualification

## Status

Accepted for the Docker Desktop evaluation profile on 2026-08-16.

## Context

PQCScan had separately qualified live cert-manager CSI mounts, public-certificate enrollment projection, and normal API/controller/collector/broker mTLS traffic. Those results did not prove that running applications consume an automatically renewed CSI identity or continue after the old enrollment is removed.

Private workload keys must remain inside the CSI-mounted Pod boundary. Certificate contents must not choose organization or role, and incomplete renewal evidence must not be described as production qualification.

## Decision

Extend the disposable external-Vault drill with a joint controller/collector lifecycle phase:

- run the real PostgreSQL-backed API and public-only enrollment projector on the disposable host;
- run the real controller and collector inside their existing non-root Pods using the live CSI certificate and key paths;
- request one-hour ECDSA P-384 client leaves with a 59-minute renewal threshold so the bounded local drill observes a fresh key and certificate;
- copy only public certificates to the projector and publish an explicit old/new overlap before removing the old fingerprints;
- restart the API to force fresh TLS connections after renewal and again after old-enrollment removal;
- require controller progress and collector survival without restarting either workload; and
- scan service output for private-key and evaluation-token canaries and require zero Kubernetes Secrets.

The broker is retained in the enrollment registry only through its public certificate. Its independent client/server CSI rotation and provider-signing custody require a later slice.

## Consequences

Controller and collector automatic CSI renewal, bounded enrollment overlap/removal, and fresh-connection continuity are locally qualified together. The drill remains evaluation-only: Vault runs in disposable development mode, the API server uses an ephemeral local CA, the enrollment plan and API credential are files, executables are staged into memory-backed holder Pods, and PostgreSQL is local.

This does not qualify application CRL consumption, broker dual-purpose rotation, signer or database recovery, released-image rollout, HA, OpenShift, authenticated enrollment administration, non-exportable custody, or any production platform.
