# Workload PKI and external CA qualification

## Status and scope

This is an executable future runbook, not evidence that an external CA, SPIRE, cert-manager issuer, cloud private CA or enterprise PKI has been qualified. It covers issuance, exact identity/purpose, enrollment, renewal, revocation, trust rotation, outage/recovery and key custody for one workload-PKI profile.

Follow the master [production qualification plan](../PRODUCTION_QUALIFICATION_PLAN.md), the detailed [workload identity operations](../WORKLOAD_IDENTITY_OPERATIONS.md), and the [evidence template](../PRODUCTION_QUALIFICATION_EVIDENCE_TEMPLATE.md).

## Prerequisites

- Approved trust domain, issuer hierarchy, certificate profile, lifetimes, renewal window, revocation objective and ownership.
- Exact SPIFFE identities for API, controller, collector, collector-broker client/server and any worker/broker roles in scope.
- Separate client/server issuer authority and EKU policy; no certificate content may choose tenant or role authority.
- An approved node/workload key-generation and delivery mechanism. No Kubernetes Secret may contain a workload private key.
- Authenticated enrollment administration, immutable audit, bounded overlap, revocation publication and rollback protection.
- Released application images and a production-representative platform profile.

## Qualification procedure

1. Record CA/issuer versions, public trust-anchor digests, profiles, policy identifiers, SPIFFE mappings, EKUs, SANs, lifetimes and exact revocation endpoints/data identities.
2. Run permanent gates:

   ```bash
   make test-workload-identity
   make test-certificate-lifecycle
   ```

3. Issue every exact client and server identity. Verify chain, TLS 1.3, SAN, EKU, lifetime, key policy and server DNS/SPIFFE identity from public material only.
4. Enroll public certificate fingerprints through authenticated governance. Prove each workload can access only its exact routes and tenant.
5. Renew all leaves with fresh keys, add bounded public overlap, force fresh connections, remove old enrollment and confirm old identities are denied without broadening authority.
6. Revoke one exact client and one server certificate. Publish authenticated monotonic revocation state, drain existing connections where required and prove new connections fail while unrelated identities continue.
7. Correlate issuance, enrollment, connection denial, renewal and revocation events across PQCScan, CA/issuer and platform audits without retaining certificate bodies or key material unnecessarily.

## Mandatory denial tests

- wrong trust domain, organization, workload role, SPIFFE path, DNS name, issuer, chain, EKU or SAN set;
- expired, not-yet-valid, nearly expired, revoked, unenrolled and stale-overlap certificate;
- client certificate used as broker server, server certificate used as client and cross-role/tenant substitution;
- unauthorized CSR profile, duration, key algorithm/size, ServiceAccount, namespace or issuer use;
- malformed, wrong-issuer, expired, stale, replayed or rolled-back revocation data;
- partial/non-atomic key/certificate/trust update, public/symlink/over-permissive key file and fallback to bearer/plaintext;
- issuer or certificate content attempting to choose organization, role, policy or provider authority.

## Custody, outage and recovery

- Demonstrate where each leaf key is generated and used. Record attestation/non-exportability where available; never export a key merely to prove custody.
- Rotate intermediate/root trust with an explicit dual-trust interval and old-root removal.
- Exercise issuer, CSI/provider, revocation source and enrollment-administration outage through expiry/staleness bounds; uncertain identity must fail closed.
- Restart nodes and workloads during renewal, revoke a compromised identity, and recover a replacement without reusing its key.
- Rehearse CA/issuer backup/restore and supported upgrade/rollback. Preserve required historical public verification trust.

## Pass criteria

The exact PKI profile passes only when issuance authority is least privilege, all identity and cross-role denials hold, fresh-key renewal and bounded overlap work, revocation reaches every enforcement point within the objective, outage/restore/upgrade procedures succeed, private keys remain in the approved custody boundary, and independent reviewers approve the evidence.
