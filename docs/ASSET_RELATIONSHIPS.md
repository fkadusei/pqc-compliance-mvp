# Asset relationships and extensible asset context

This document is the human-readable index of every built-in relationship available in schema 1.0.0. The authoritative machine-readable catalog is `internal/assetgraph/relationship-types.json`; the authenticated dashboard/API view is `GET /v1/asset-relationship-types`. The endpoint returns each stable ID, category, forward label, inverse label, description, and whether the relationship is symmetric.

Relationships describe organizational context. They do **not** create scanner findings, change PQC readiness, change classical-security decisions, authorize network access, trigger scans, or automatically traverse to other assets.

## Built-in catalog

| ID | Category | Read from source to target | Read from target to source |
|---|---|---|---|
| `authenticates-with` | Security | authenticates with | authenticates |
| `authorized-by` | Security | is authorized by | authorizes |
| `backed-up-to` | Continuity | is backed up to | stores backups for |
| `calls` | Communication | calls | is called by |
| `consumes-api-from` | Communication | consumes an API from | provides an API to |
| `depends-on` | Dependency | depends on | is depended on by |
| `deployed-to` | Deployment | is deployed to | runs a deployment of |
| `exposed-by` | Communication | is exposed by | exposes |
| `fails-over-to` | Continuity | fails over to | is the failover target for |
| `hosted-on` | Deployment | is hosted on | hosts |
| `implements` | Composition | implements | is implemented by |
| `integrates-with` | Business | integrates with | integrates with |
| `mirrors` | Continuity | mirrors | is mirrored by |
| `monitored-by` | Operations | is monitored by | monitors |
| `part-of` | Composition | is part of | contains |
| `protected-by` | Security | is protected by | protects |
| `provides-service-to` | Business | provides service to | receives service from |
| `publishes-events-to` | Communication | publishes events to | receives events from |
| `reads-data-from` | Data | reads data from | provides readable data to |
| `replicates-to` | Data | replicates to | receives replication from |
| `routes-through` | Communication | routes through | routes traffic for |
| `runs-on` | Deployment | runs on | runs |
| `sends-logs-to` | Operations | sends logs to | receives logs from |
| `stores-secrets-in` | Security | stores secrets in | stores secrets for |
| `subscribes-to-events-from` | Communication | subscribes to events from | publishes subscribed events to |
| `supersedes` | Composition | supersedes | is superseded by |
| `synchronizes-with` | Data | synchronizes with | synchronizes with |
| `uses-certificate-from` | Security | uses a certificate from | provides a certificate to |
| `uses-key-from` | Security | uses a key from | provides a key to |
| `writes-data-to` | Data | writes data to | receives written data from |

`integrates-with` and `synchronizes-with` are symmetric. Every other type is directional. For example, `payments-api calls identity-service` is not stored as a second inverse row; the UI can render “identity-service is called by payments-api” from the catalog's inverse label.

## What every relationship records

Each record has an immutable relationship ID and version, source and target governed asset IDs, one catalog type, bounded optional organization attributes, provenance, and a validity window. Both assets must already exist in the same organization. Exact retries are idempotent; changing content under the same ID/version is rejected.

Provenance is either:

- `manual`: the `source_id` must equal the authenticated administrator who registers the record; or
- `import`: records a bounded declared import/integration source; governed importer identities and approval are a follow-up control.

Confidence is `declared` or `verified`. An optional provenance reference must be an HTTPS URL without credentials/query/fragment or a URN. Validity uses server-validated UTC timestamps. Credential-oriented attribute keys and private-key block markers are rejected. Secret values are prohibited by contract and must remain in an approved secret manager; arbitrary metadata cannot reliably prove that an opaque string is not a secret. Scripts, templates, regular expressions, queries, nested objects, and unknown fields are rejected.

Organization-specific metadata is kept separate from the core asset and uses namespaced keys such as:

```json
{
  "organization.business_criticality": "high",
  "organization.data_classification": "restricted",
  "organization.protocol": "HTTPS",
  "organization.regions": ["us-east", "eu-west"]
}
```

Values are bounded strings, booleans, numbers, or short unique string lists. Up to 32 values are allowed per version. This provides a safe extension point without adding loosely typed columns or executable behavior.

## API operations

| Method and path | Purpose |
|---|---|
| `GET /v1/asset-relationship-types` | Show the complete current catalog for documentation, forms, and dashboards |
| `POST /v1/assets/{asset_id}/attribute-sets` | Register an immutable versioned organization attribute set |
| `GET /v1/assets/{asset_id}/attribute-sets/{version}` | Read one exact attribute-set version |
| `POST /v1/asset-relationships` | Register an immutable relationship between two governed assets |
| `GET /v1/asset-relationships/{relationship_id}/versions/{version}` | Read one exact relationship version |

These routes currently require an authenticated organization administrator. The current foundation deliberately has no arbitrary graph-query, traversal, bulk-delete, mutation, scan-trigger, notification, or policy-evaluation endpoint.

## Adding another relationship type

A built-in relationship is a reviewed product vocabulary change, not a database migration. To propose one:

1. Choose a stable lower-case ID and the narrowest existing category.
2. Define unambiguous forward and inverse labels and a precise description.
3. Decide whether it is truly symmetric.
4. Add it to `internal/assetgraph/relationship-types.json`.
5. Add it to the table in this document and add validation/API tests.
6. Review overlap, tenant/security implications, and upgrade compatibility before release.

Existing IDs are never silently renamed or redefined. If semantics must change incompatibly, add a new ID and deprecate the old one through a future catalog-lifecycle field.

Customer-defined relationship types are intentionally not accepted as arbitrary strings in 1.0.0. A future governed custom-type registry can add organization-namespaced IDs, administrator approval, lifecycle state, audit, quotas, and conflict rules without weakening the built-in catalog. Until then, use `integrates-with` plus bounded `organization.*` attributes only when none of the more precise reviewed types applies, and record the missing type as a backlog proposal.

## Schemas

- `docs/schema/asset-relationship.schema.json`
- `docs/schema/asset-attribute-set.schema.json`

Embedded and documented schemas are compared structurally in tests so documentation drift fails CI.
