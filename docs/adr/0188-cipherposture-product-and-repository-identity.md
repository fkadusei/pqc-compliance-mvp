# ADR 0188: CipherPosture product and repository identity

## Status

Accepted as the future naming decision and migration plan for `PQC-055`. The current product, repository and implementation identifiers remain PQCScan/`pqc-compliance-mvp` until their explicit compatibility and security gates complete. No rename is executed by this ADR.

## Context

PQCScan has expanded beyond post-quantum compliance scanning into deterministic classical/PQC/standards posture, continuous discovery, cryptographic inventory, ownership, policy, deployment and future contextual graph capabilities. The repository name still includes `mvp`, which understates the intended enterprise product. The chosen brand must describe the broader outcome without creating a product fork or weakening stable security contracts.

Repository and product identifiers are security-relevant. Current keyless release certificates, OCI provenance, verification scripts and Kubernetes admission policies bind the exact `fkadusei/pqc-compliance-mvp` workflow identity. Executables, environment variables, headers/cookies, SPIFFE IDs, Kubernetes objects, paths, audit/schema values and historical signed reports also use PQCScan names. GitHub redirects and cosmetic search-and-replace cannot preserve those authorities safely.

## Decision

Adopt **CipherPosture** as the approved future product brand, **Enterprise Cryptographic Posture Management** as its category descriptor and **Discover. Understand. Govern. Migrate.** as the working tagline. Target `fkadusei/cipherposture-platform` for the repository and `cipherposture` for the primary CLI, subject to formal trademark/domain/package clearance before public launch.

Keep one codebase and stable `PQC-###` work-item history. Do not rename any current runtime or trust identifier in this planning slice. Execute the migration through `PQC-055A`–`I` with a centrally reviewed naming registry, versioned compatibility, exact conflict denial and independent evidence.

Treat the GitHub rename as a release-authority migration. Stage exact new repository/workflow subjects before rename; retain the old subject only for bounded verification of supported already-issued artifacts; issue and independently verify the first new-identity release; then stop old issuance and eventually retire old verification. Wildcards, redirect trust and rollback reactivation are prohibited.

Migrate executables, configuration/environment, headers/cookies/sessions, OCI/Kubernetes/SPIFFE/infrastructure and UI/documentation as separate bounded contracts. Prefer stable internal database and historical schema/audit names unless a technical requirement justifies an additive migration. Conflicting old/new inputs fail closed and no rename may activate evaluation behavior or change deterministic posture.

## Consequences

CipherPosture better represents enterprise-wide cryptographic posture while PQC remains an important dimension. The controlled plan avoids breaking old signed artifacts, admission, air-gapped mirrors, automation and customer upgrades. It also creates temporary compatibility maintenance and requires legal/market clearance, exact release migration, documentation and multi-profile qualification.

See [CipherPosture naming and compatibility migration](../CIPHERPOSTURE_NAMING_MIGRATION.md). This ADR is planning evidence only, not proof that the repository or product has been renamed.
