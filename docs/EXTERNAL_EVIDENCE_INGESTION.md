# External evidence ingestion

Some organizations prohibit product agents from cloning repositories or probing networks. PQCScan therefore supports a second acquisition path: an authenticated administrator can import bounded output created by an approved customer scanner. The product normalizes the useful observations and evaluates them under PQCScan policy without pretending that the external tool is a native scanner.

## Source identity is explicit

| Path | Acquisition type | Trust | Typical visibility | Persistence |
|---|---|---|---|---|
| Lease-bound PQCScan worker | `NATIVE_SIGNED_SCAN` | ML-DSA-65 + Ed25519 verified | Determined from native measured coverage | Signed result tables |
| Evidence gateway | `EXTERNAL_EVIDENCE_IMPORT` | `CUSTOMER_ATTESTED` | `PARTIAL` in schema 1.0.0 | Normalized import table |

Every external record also includes `format`, source product name/version, integration ID, target identity/revision, collection time, payload digest, and normalization digest. A future dashboard should render these as “Native signed scan” or “Imported from <source>” badges and allow filtering. Native and imported data must never be silently merged into an unlabeled result.

## Supported first-slice formats

- PQCScan report schema 1.4 JSON (`pqcscan-report-1.4-json`), treated as customer-attested when uploaded through this endpoint. The existing hybrid-signed runner endpoint remains the authoritative native path.
- SARIF 2.1.0 JSON (`sarif-2.1.0-json`). Only exact reviewed PQCScan rule identifiers, optionally prefixed with `pqcscan/`, are mapped. Vendor rule aliases require a reviewed, versioned adapter.
- CycloneDX 1.6 JSON CBOM (`cyclonedx-1.6-json`). Algorithm cryptographic assets are projected from `cryptoProperties`; ordinary software components are not converted into active-use findings.

The gateway uses an `Adapter` contract to keep each parser and mapping independent:

```go
type Adapter interface {
    Format() Format
    Normalize(context.Context, Envelope) (adapterResult, error)
}
```

Adding a vendor adapter requires explicit mappings, bounded fixtures, secret canaries, malformed/oversized input tests, and policy review. A vendor-supplied severity or compliance label is not a mapping.

## Decision semantics

Imported source status is metadata, not authority. For example, a PQCScan-shaped external report may say `GREEN`; the gateway preserves that only as `source_claimed_status` and recomputes the result from recognized observations.

Schema 1.0.0 deliberately uses asymmetric assurance:

- recognized unsafe evidence can produce RED;
- a mix of quantum-vulnerable and post-quantum evidence can produce YELLOW;
- safe-only, unknown-only, or empty imported evidence produces GRAY;
- an external import cannot produce aggregate GREEN.

This prevents a narrow export, unmapped rule set, incomplete scope, or manipulated vendor summary from being interpreted as complete asset coverage. A later `COMPARABLE` tier requires an approved adapter, explicit equivalent-coverage contract, authenticated collector identity, and acceptance tests. It must be a new reviewed version, not a caller-selected flag.

## Security and storage boundary

The envelope is limited to 2 MiB and its payload to 1.5 MiB. It has a strict schema, closed format enum, closed digest registry, authenticated tenant binding, governed asset/type binding, future-time bound, parser/result count limits, and immutable `import_id` replay semantics.

The original payload is processed in memory and is not persisted. PostgreSQL stores only the normalized projection. Raw messages, source excerpts, external owner data, vendor policy decisions, and unrecognized records are omitted. Normalized findings do not contain `evidence` text; only allowlisted structured facts and safe relative locations can survive. Private-key canary tests verify that raw key markers and bodies do not enter normalized JSON.

PostgreSQL forced row-level security, organization-bearing keys, same-tenant asset foreign keys, INSERT/SELECT-only runtime grants, actor audit, SHA3-384 normalization identity, exact idempotent retry, and changed-content conflict rejection apply to every import.

## API contract

`POST /v1/evidence-imports` and `GET /v1/evidence-imports/{import_id}` require an organization administrator. The body cannot contain `organization_id` or actor fields; these come from authentication.

```json
{
  "schema_version": "1.0.0",
  "import_id": "import-2026-08-14-001",
  "asset_id": "payments",
  "format": "sarif-2.1.0-json",
  "source": {
    "name": "Customer Security Scanner",
    "version": "7.2.0",
    "integration_id": "customer-scanner-001"
  },
  "target": {
    "kind": "repository",
    "identifier": "example/payments",
    "revision": "0123456789abcdef"
  },
  "collected_at": "2026-08-14T16:00:00Z",
  "payload_digest": "sha256:<64 lowercase hexadecimal characters>",
  "payload": {
    "version": "2.1.0",
    "runs": []
  }
}
```

The digest covers the exact JSON bytes represented by `payload` before it is embedded in the envelope. The documented schema is `docs/schema/evidence-envelope.schema.json`.

## What is not implemented yet

- vendor-specific mappings beyond reviewed PQCScan rule IDs;
- asynchronous quarantine/malware scanning for larger uploads;
- signed customer-importer identities or webhook ingestion;
- comparable/full external coverage certification;
- merged portfolio query endpoints and dashboard badges;
- retention/deletion workflow and object-storage quarantine;
- STIX, SPDX, cloud-provider, HSM, or vulnerability-scanner adapters.

These are extension points. None is required for native scanning or allowed to weaken native result authentication.
