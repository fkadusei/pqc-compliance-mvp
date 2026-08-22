# Air-gapped deployment qualification

## Status and scope

This is an executable future runbook, not evidence of air-gapped qualification. It covers the offline artifact mirror, trust-root transfer, installation, updates, revocation data, policy/rule distribution, backup/restore and evidence export for one exact disconnected deployment profile.

Follow the master [production qualification plan](../PRODUCTION_QUALIFICATION_PLAN.md) and use the [evidence template](../PRODUCTION_QUALIFICATION_EVIDENCE_TEMPLATE.md).

## Prerequisites

- A documented online build/verification zone, transfer boundary, offline staging zone and disconnected runtime zone.
- Approved removable-media or one-way transfer process with malware scanning, two-person custody and immutable manifests.
- Exact OCI image, chart, binary, SBOM, provenance, signature bundle, public trust root, policy/rules, database migration and dependency digests.
- An offline registry/package mirror and an approved local certificate, signing and secret-custody design.
- Local DNS, time, revocation, audit, backup and recovery services that do not require undeclared internet access.

No private key, secret, token, production scan evidence or unrestricted credential may cross the transfer boundary. Public verification material and sanitized evidence move only through approved workflows.

## Qualification procedure

1. Record every artifact, source commit, version, digest, signature/provenance identity, trust root and transfer manifest.
2. Verify artifacts in the connected zone, after transfer, after import into the offline mirror and before deployment. A digest/signature mismatch stops the process.
3. Install with external network paths physically or logically unavailable. Prove the platform does not silently fetch charts, images, packages, JWKS, CRLs, policies or providers from the internet.
4. Run the full cloud-free release gates and the applicable Kubernetes/OpenShift, PostgreSQL, workload identity and custody runbooks against offline services.
5. Perform one normal scan/discovery lifecycle and export only the approved sanitized result/evidence envelope through the controlled boundary.

## Mandatory denial tests

- missing, altered, unsigned, expired, revoked, wrong-source or wrong-role artifact;
- mutable image tag or unlisted transitive package;
- unavailable external DNS/HTTP/registry endpoint and undeclared proxy;
- stale/rolled-back trust bundle, policy/rules, revocation list, schema or migration;
- unauthorized media/operator, changed transfer manifest and replayed evidence export;
- attempt to export credentials, private-key markers, raw provider bodies or restricted scan evidence.

## Update, revocation and recovery

- Rehearse signed offline update and rollback with forward-only rules for irreversible schema/cryptographic migrations.
- Transfer emergency revocation/trust updates within the approved objective and prove old authority is denied.
- Restore registry, database, trust, configuration and audit state from approved offline backup media.
- Exercise loss of local registry, DNS, time, issuer, revocation, database and audit services; uncertain authority must fail closed.
- Verify media disposal, artifact retention and evidence-chain procedures.

## Pass criteria

The exact air-gapped profile passes only when installation and normal operation require no undeclared network, artifacts remain verifiable at every boundary, stale/substituted material is denied, emergency update and disaster recovery objectives are met, evidence export is sanitized, and independent security/operations reviewers approve the transfer chain.
