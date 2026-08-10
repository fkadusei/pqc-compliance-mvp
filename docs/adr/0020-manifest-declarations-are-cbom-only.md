# ADR 0020: Manifest declarations are CBOM-only

## Status

Accepted for v0.17.0.

## Decision

Inspect recognized dependency manifests with a dedicated scanner and record direct cryptographic-library declarations as CBOM components. Store the declared name, version constraint, ecosystem, scope, and manifest path. Do not convert a dependency declaration into a RED, YELLOW, or GREEN algorithm finding.

The scanner never installs packages, executes package-manager commands, contacts registries, or resolves transitive dependencies. Structured parse failures become scan errors. The source scanner skips recognized manifests to prevent package descriptions and dependency names from being mistaken for active cryptographic operations.

## Consequences

The inventory can answer which assets declare cryptographic libraries without overstating how those libraries are used. Readiness remains based on source, certificate, and TLS observations. Results may omit dependencies introduced only through lockfiles, parent builds, generated manifests, dynamic package-manager features, or unrecognized library names. Catalog governance, lockfile parsing, transitive resolution, package provenance, and vulnerability intelligence remain future work.
