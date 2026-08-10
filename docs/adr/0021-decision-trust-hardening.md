# ADR 0021: Decision-trust hardening

## Status

Accepted for v0.17.0.

## Decision

Treat report confidentiality, collector completeness, and historical identity as part of correctness. Public-certificate inventory uses a bounded streaming PEM reader that accumulates only `CERTIFICATE` blocks; ambiguous DER is not automatically read. Manifest content is bounded during the actual read, not only by an earlier file-size check. JSON and HTML artifacts use private permissions and per-artifact atomic replacement, with overwrite requiring explicit authorization.

Coverage exposes source, manifest, and certificate collection separately. History read commands require an existing database. Persisted repository assets require a person owner, plain email address, and platform. Asset IDs cannot differ only by case within a database. Scan comparison requires matching asset ID, asset type, and target, correct chronology, and unique finding IDs.

## Consequences

Some formerly accepted workflows now fail safely: automatic DER inventory, accidental report replacement, ungoverned persisted repositories, typo history paths, and comparisons across targets. Operators can convert verified public DER certificates to PEM, use `--overwrite` deliberately, or select unique output directories. These constraints reduce ambiguous evidence and accidental disclosure at the cost of stricter CLI usage.
