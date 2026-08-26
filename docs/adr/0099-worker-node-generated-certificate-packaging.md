# ADR 0099: Worker node-generated certificate packaging

## Status

Accepted as built and locally qualified through ADR 0102. Worker chart 0.4.0 first added the closed `certManagerCSI` identity mode. Current chart 0.5.1 retains it, pins the exact v0.41.0 pair and uses strict updateable public-trust directory mounts. Same-image runtime init and no-remount enrollment/CRL updates execute locally under evaluation controls. OpenShift and production qualification remain open.

## Context

ADR 0098 packaged the worker and broker as separate workloads but exposed only three operator-created Secrets Store CSI provider-class references. Docker Desktop already has a locally qualified cert-manager CSI and external-Vault path for discovery workloads. Reusing that provider-neutral pattern lets the next released-pair drill generate short-lived leaf keys in node memory without placing private-key bodies in Helm values, ConfigMaps, Kubernetes Secrets, reports, logs, or retained evidence.

The worker and broker still require different identities and purposes. A single policy, issuer purpose, ServiceAccount, Pod, or certificate could collapse runner and App-signing authority. Certificate content must never select organization or role.

## Decision

Add one mutually exclusive chart identity selector:

- `secretsStore` remains the default and retains three pairwise-distinct external provider classes;
- `certManagerCSI` is Kubernetes-only and requires an exact organization, trust domain, worker subject, broker subject, distinct client and broker-server issuer names, fixed one-hour duration, and twenty-minute renewal threshold;
- the worker receives one ECDSA P-384 PKCS#8 client-auth leaf with the exact `runners` SPIFFE URI;
- the broker receives an independent client-auth leaf and an independent server-auth leaf. The server leaf also contains only the exact internal broker Service DNS name;
- the mounting ServiceAccounts may create namespaced CertificateRequests, but each can use only its exact cluster-scoped CertificateRequestPolicy. Cluster-scoped names include a deterministic namespace hash to avoid same-release cross-namespace collisions. Policy binds authenticated ServiceAccount username, namespace, issuer, SPIFFE URI, purpose, key algorithm/size, and duration;
- fresh renewal keys are required and files remain the existing `tls.crt`, `tls.key`, and `ca.crt` application contract; and
- the chart creates no Issuer, ClusterIssuer, Certificate, Kubernetes Secret, trust bundle, private key, provider credential, cloud role, or broad egress.

This adds no new PQCScan cryptographic profile. It uses the existing registered workload-certificate and TLS profiles and their replacement seams.

## Failure behavior

Missing organization or issuer authority, equal client/server issuers, unknown mode, OpenShift selection, invalid names, role-confused repositories, or schema extensions fail rendering. Missing CSI driver, approver, external issuer, enrollment registry, RuntimeClass, storage, configuration, or image authority prevents scheduling or readiness. Configured cert-manager CSI never falls back to Secrets Store, static files, bearer, or plaintext.

## Consequences

- The released-pair execution harness can use the same node-generated identity design already exercised by the discovery workloads.
- Worker and broker remain separate Pods and ServiceAccounts, and broker client/server purposes remain separate.
- Cluster-scoped policy objects require an independently authorized installer and cleanup discipline.
- Render and contract tests prove the package shape only. The exact released images still need startup, mutual authentication, restart, outage/recovery, cleanup, CNI, storage, and secret-safety evidence.

## Rejected alternatives

- Generate or embed private keys in Helm, ConfigMaps, or Kubernetes Secrets.
- Reuse one certificate, issuer purpose, ServiceAccount, or policy for worker and broker.
- Allow certificate SAN content to choose organization or role.
- Enable the mode on OpenShift before SCC and file-ownership qualification.
- Call rendering or prior discovery CSI evidence worker application execution.
