# ADR 0074: Local external Vault PKI qualification

- **Status:** Accepted for local qualification
- **Date:** 2026-08-16

## Context

The pinned cert-manager CSI provider and approver-policy can authenticate and approve an exact workload request, but they deliberately contain no signing key. A useful local lifecycle test needs an external issuer without placing a CA key, leaf key, static Vault credential, or Kubernetes Secret in the workload namespace. It must not turn a disposable development signer into a production-custody claim.

## Decision

Use a SHA-256 image-digest-pinned Vault 1.21.4 dev server as a disposable Docker process on the Docker Desktop `kind` network. Vault generates its TLS material and an ECDSA P-384 PKI root inside container memory. The CA signing key is non-exportable through the test workflow and disappears with the container. Kubernetes receives only public CA material and a Service/EndpointSlice route.

Authenticate cert-manager to Vault through its mounting-role ServiceAccount TokenRequest with an exact issuer audience. Give Vault a separate short-lived TokenReview credential held only inside its in-memory provider boundary. Bind the Vault auth role to the exact ServiceAccount, namespace, audience, five-minute token lifetime, and an ACL that can only update `pki/sign/pqcscan-workload`. Bind the signing role to the organization SPIFFE URI prefix, ECDSA P-384, client use, no Common Name requirement, and a one-hour maximum.

Qualify the path with public CSRs while directing every generated leaf key to `/dev/null`. Require two successful requests with different public keys and serials, chain and URI validation, public-CRL rejection after revocation, no certificate during signer outage, and no Kubernetes Secret. Diagnostics use fixed classifications and bounded credential/PEM redaction. Cleanup removes the namespace, role binding, Docker signer, and temporary public artifacts.

## Consequences

- External issuance, reissuance freshness, public CRL revocation, signer-outage closure, and absence of Kubernetes Secret persistence are locally qualified.
- The drill proves the issuer path, not CSI-mounted leaf-key delivery, application enrollment, automatic renewal, application-side revocation enforcement, signer recovery, HA, durable audit, backup, unseal, HSM custody, OpenShift, or production deployment.
- Vault dev mode, its generated root token, container entrypoint capabilities, in-memory TokenReview credential, self-signed short-lived CA, Docker bridge route, and test-only public trust distribution are evaluation-only.
- Deterministic posture and scanner authority are unchanged; certificate issuance grants no tenant, job, target, policy, provider, or remediation authority.

## Rejected alternatives

- Store a CA or leaf private key in a Kubernetes Secret.
- Use cert-manager automatic approval or a broad Vault policy.
- Reuse the workload-audience JWT as TokenReview authority.
- Disable Vault TLS verification.
- Call a dev-mode signer production-qualified.
