# CipherPosture naming and compatibility migration

## Decision and current status

- **Approved future product brand:** CipherPosture
- **Category descriptor:** Enterprise Cryptographic Posture Management
- **Tagline:** Discover. Understand. Govern. Migrate.
- **Target repository:** `fkadusei/cipherposture-platform`
- **Target primary CLI:** `cipherposture`
- **Workstream:** `PQC-055`
- **Status:** planned migration only
- **Current implementation name:** PQCScan
- **Last reviewed:** 2026-09-10

No repository, Go module, executable, environment variable, API/header/cookie, database object, Kubernetes resource, SPIFFE identity, OCI repository/label, cloud resource or documentation namespace is renamed by this planning decision. Current `PQCScan` names remain authoritative until their individual migration gates complete.

CipherPosture is a brand, not a new product fork. The scanner, deterministic policy engine, control plane, workers, dashboard, provider contracts and deployment profiles continue in one codebase. Existing `PQC-###` work-item IDs remain stable historical identifiers.

The selected name requires formal trademark, corporate-name, domain, package/repository and international market clearance before public launch. A preliminary search is not legal clearance. Failure to obtain clearance reopens only the brand choice; it must not silently rewrite security identifiers.

## Why the migration must be controlled

The current GitHub repository identity is part of the release trust model, not cosmetic text. Current Sigstore/Cosign verification and Kubernetes admission bind exact subjects such as:

```text
https://github.com/fkadusei/pqc-compliance-mvp/.github/workflows/<workflow>@refs/tags/<version>
```

Existing signed artifacts permanently retain that issuer/subject and OCI source provenance. A GitHub redirect does not change a signature identity. Renaming the repository before trust migration could make new releases fail admission or tempt operators to accept an unsafe wildcard.

Other current identifiers include:

- `github.com/example/pqcscan` Go module/import path;
- `pqcscan` executable and service names;
- `PQC_*` and `PQCSCAN_*` environment variables;
- `X-PQCScan-*` headers and `__Host-pqcscan-*` cookies;
- `pqcscan.example` SPIFFE examples and workload identities;
- `pqcscan-*` OCI images, Helm charts, labels, ServiceAccounts and file paths;
- PostgreSQL roles, tables, audit actions and migration checksums;
- KMS/Vault/IAM references and infrastructure resource names;
- report/schema/tool names and externally consumed JSON values; and
- documentation, runbooks, package names and support procedures.

These identifiers have different compatibility and security properties and must not be replaced through one global search-and-replace.

## Target naming registry

| Surface | Current | Target | Migration rule |
|---|---|---|---|
| Product display | PQCScan | CipherPosture | UI/docs change only after approved brand assets and terminology review |
| Category | PQC compliance/readiness scanner | Enterprise Cryptographic Posture Management | Broader scope must remain evidence-backed; no capability overclaim |
| GitHub repository | `pqc-compliance-mvp` | `cipherposture-platform` | Exact release-identity migration precedes rename |
| Go module | `github.com/example/pqcscan` | `github.com/fkadusei/cipherposture-platform` or approved organization path | One atomic source migration; avoid transient mixed imports |
| CLI | `pqcscan` | `cipherposture` | Versioned compatibility alias with explicit retirement date |
| Services | `pqcscan-*` | `cipherposture-*` | Per-service rollout; prevent role/name substitution |
| Environment | `PQC_*` / `PQCSCAN_*` | `CIPHERPOSTURE_*` | Bounded dual-read; conflicting old/new values fail closed |
| HTTP headers | `X-PQCScan-*` | `X-CipherPosture-*` | Versioned API transition; duplicate/conflicting headers rejected |
| Browser cookies | `__Host-pqcscan-*` | `__Host-cipherposture-*` | Explicit session rotation/re-authentication; never accept both as fallback |
| OCI images | `pqcscan-*` | `cipherposture-*` | New immutable repositories plus signed provenance/admission qualification |
| Kubernetes/Helm | `pqcscan-*` | `cipherposture-*` | New release/chart generation with upgrade and rollback plan |
| SPIFFE/trust domain | `pqcscan.example` examples | Deployment-approved CipherPosture identity | Certificate/enrollment migration with overlap, revocation and no role confusion |
| Database | current schemas/tables/roles | Rename only when technically necessary | Prefer stable internal names; migration checksums never change |
| Audit/schema identifiers | current versioned values | New values only through versioned schema | Historical records remain readable and unambiguous |
| Work items | `PQC-###` | unchanged | Stable project/audit references |

Final package, domain and organization names remain subject to clearance and deployment ownership. The browser, tenant, target, provider payload or environment cannot choose a naming profile.

## Release identity migration

The repository transition uses explicit issuance and verification states:

1. Inventory every exact old repository/workflow identity in Cosign, admission, OCI provenance, release scripts/tests and cloud workload trust.
2. Define the exact future repository/workflow identities; no organization-wide, branch-wide or repository wildcard is allowed.
3. Publish an admission/verifier version that accepts:
   - old identity for verification of already-issued supported artifacts only; and
   - new identity as not-yet-active or staged authority.
4. Independently test old-artifact verification, wrong-repository/workflow/ref denial and new-identity pre-activation denial.
5. Rename the GitHub repository through an approved maintenance change and update protected environments/rules, OIDC trust and local remotes.
6. Issue one protected tag from the new repository identity and independently verify subject, source, commit, ref, role, SBOM and provenance.
7. Admit the exact new digests and prove old/new role substitution and mutable-reference denial.
8. Stop new issuance under the old identity. Retain old verification only through the documented support lifetime of old artifacts.
9. Remove old verification authority after all supported old artifacts are retired; rollback cannot reactivate it.

GitHub URL redirects may help humans find the renamed repository but are never signature, provenance, IAM or admission authority.

## Application compatibility migration

### Executables

Add `cipherposture` and `cipherposture-*` entry points from the same internal packages. Compatibility aliases must be explicit artifacts or command shims with identical behavior, version output and security profile. An alias cannot select an evaluation adapter, relax validation or persist indefinitely. Announce and test the retirement version before removing it.

### Configuration and environment

Introduce versioned configuration schemas rather than silently accepting arbitrary renamed fields. During a bounded compatibility period, a loader may accept exactly one old or one new name. If both are present, even with equal values, startup fails closed to avoid precedence ambiguity and downgrade. Logs may identify the deprecated field name but never its value.

### HTTP, cookies and sessions

API media/schema versions govern header changes. Duplicate old/new identity, tenant, CSRF or idempotency headers fail. Cookie-name migration requires fresh session issuance or a controlled server-side rotation bound to the same current principal/provider/revocation state. An old cookie can never become fallback when the new session is missing or invalid.

### Workload identity and networking

Kubernetes ServiceAccounts, DNS names, certificates and SPIFFE IDs are security identities. Use pre-enrollment, bounded overlap, exact role/tenant checks, rolling replacement and old-identity revocation. Do not infer equivalence from similar names or certificates.

### Persistence

Do not rename stable PostgreSQL tables, columns, migration files/checksums or audit action values merely for branding. Rename only if required for an external contract or operational isolation, using additive migrations, dual-read only where safe, explicit cutoff and restore/rollback tests. Historical evidence must retain the product/tool/schema identity that actually created it.

### Reports and imports

Existing PQCScan reports remain valid historical artifacts. A future CipherPosture report/tool identifier requires a schema-compatible migration and explicit import mapping; it cannot reinterpret the old identity or upgrade customer-attested evidence to native trust. Report signatures continue to cover the exact original identity and content.

## Documentation and customer communication

- Keep current guides technically accurate while marking CipherPosture as the approved future brand.
- Publish a versioned rename/upgrade guide before changing customer-facing artifacts.
- State which old commands, variables, image names, report identifiers and URLs remain supported and until when.
- Provide SaaS, dedicated, BYOC, on-premises and air-gapped mirror procedures.
- Update screenshots, accessibility labels, package metadata, SBOM names and support/runbook references in one reviewed release.
- Never call a naming migration a security or product capability improvement by itself.

## Security requirements

- No wildcard broadening of GitHub OIDC, Sigstore subject, IAM trust, admission or package authority.
- Old release identity becomes verification-only before eventual retirement; it never regains issuance authority through rollback.
- Conflicting old/new configuration, environment, header, cookie or identity values fail closed.
- Service/role/tenant identity cannot be inferred from renamed text.
- Private keys, credentials, tokens and secret values never enter migration inventories, logs, commits or documentation.
- Existing migration checksums, signed artifacts, audit history and evidence provenance remain immutable.
- Production and evaluation adapter separation is preserved throughout the rename.
- Every cryptographic trust change follows the product crypto-agility migration rules.

## Delivery slices

1. `PQC-055A` — authoritative naming registry, clearance checklist and compatibility inventory.
2. `PQC-055B` — exact GitHub/Sigstore/OCI/admission/cloud-trust dual-verification migration.
3. `PQC-055C` — approved GitHub repository rename and first independently verified new-identity release.
4. `PQC-055D` — Go module/package namespace migration.
5. `PQC-055E` — executable/service names and bounded CLI compatibility aliases.
6. `PQC-055F` — versioned configuration/environment/header/cookie migration and session rotation.
7. `PQC-055G` — Kubernetes, Helm, OCI, SPIFFE, file path and infrastructure identifier migration.
8. `PQC-055H` — UI, documentation, SDK/report/import and customer upgrade communication.
9. `PQC-055I` — cross-profile upgrade/rollback, old-artifact verification, new issuance, air-gap and independent production qualification.

## Validation and rollback

Every slice must test old supported behavior, new behavior, duplicate/conflict denial, downgrade, wrong repository/workflow/role/tenant, replay, partial rollout, service restart, rollback and secret canaries. Repository and release identity changes require retained independent signature/provenance/admission evidence. A failed slice rolls back to the last fully consistent naming state; it cannot leave mixed issuance or ambiguous runtime selection.

The migration is complete only after every supported deployment profile uses the approved CipherPosture names, old issuance has stopped, bounded compatibility commitments are met, historical artifacts remain verifiable, and independent production qualification approves the exact release profile.
