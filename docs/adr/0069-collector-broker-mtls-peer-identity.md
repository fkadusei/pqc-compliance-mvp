# ADR 0069: Collector credential-broker mTLS peer identity

- **Status:** Accepted
- **Date:** 2026-08-16

## Context

The repository collector already used mTLS independently with the control plane and a logical exact-run credential contract with the broker, but the broker path had no deployable server and no transport-authenticated collector peer. Trusting the authority document alone would let any caller that obtained it attempt redemption, while reusing the worker's same-host Unix UID/GID boundary would not fit a separately scheduled Kubernetes workload.

## Decision

Add a separate `pqcscan-collector-broker` executable with TLS 1.3 mutual authentication on every request. It consumes the same provider-neutral, atomically refreshed certificate and fingerprint-enrollment contracts as the API. Only a currently enrolled `repository-collector` SPIFFE identity is accepted. The organization and collector ID derived from that certificate must exactly match the server-issued `CollectorAuthority` before control-plane authorization, provider signing, token exchange, or audit.

The broker authenticates to the control plane with its independent enrolled `credential-broker` certificate and accepts no bearer or plaintext fallback. Its server and client certificates, trust bundles, and enrollment registry support bounded renewal, overlap, revoke-all, and last-known-good behavior through the existing lifecycle managers. Request content cannot select identity, tenant, role, provider mapping, or credential scope.

The first executable retains the explicit `development_rsa_file` GitHub App signer and is therefore evaluation only. Production packaging must replace that signer with approved non-exportable custody, mount identity material through the existing CSI handoff, restrict broker egress, sign/admit the broker image, and retain renewal, revocation, cross-role, and failure evidence.

## Consequences

- Collector authority is not disclosed to or redeemed by an unauthenticated, controller, runner, wrong-tenant, or wrong-collector peer.
- The broker remains a separate trust boundary and cannot scan repositories or create run authority.
- File-backed generated certificates keep cloud-free tests possible, but do not constitute approved issuance or non-exportable custody.
- Live Kubernetes CSI enrollment, broker packaging, image release/admission, HA, and production provider qualification remain open.

## Rejected alternatives

- Trust the collector identity fields inside the run-authority request.
- Reuse a bearer token or accept plaintext inside the cluster.
- Reuse the worker-only Unix peer boundary across Kubernetes Pods.
- Accept every certificate signed by the client CA without exact fingerprint enrollment and role binding.
