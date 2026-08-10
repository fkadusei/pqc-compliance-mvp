# ADR 0024: Versioned scan job and result envelopes

## Status

Accepted.

## Context

The CLI currently receives a trusted local path and directly emits a portable report. A future administrator-facing web application must enqueue asynchronous work for managed workers, customer connectors, or CI without accepting arbitrary paths, clone URLs, credentials, mutable repository state, or unqualified runner claims. Tenant context does not belong in the offline report schema, but hosted result ingestion must bind every report to an organization, job, immutable target, ruleset, policy, evidence mode, and runner.

## Decision

Add strict Draft 2020-12 schemas and Go types for `ScanJob` 1.0.0 and `ScanResultEnvelope` 1.0.0 in `internal/execution`.

Repository jobs reference an authorized integration/repository and require a 40- or 64-character hexadecimal commit identifier. They cannot carry a clone URL, credential, or worker-local path. TLS jobs retain explicit endpoint, SNI, exact allowlist, and bounded timeout. Rules and policies are content-addressed with SHA-256 digests. Evidence is either metadata-only or bounded to at most 160 bytes; metadata-only is the hosted default.

Result envelopes wrap the existing validated deterministic report and bind it to job, organization, asset, runner version/mode, target identity, rule/policy digests, evidence mode, and runner chronology. Asset and tool versions must match the embedded report. The control plane records receipt/acceptance time itself. Failed or cancelled jobs are state events, not fake empty reports.

The state machine is `QUEUED -> RUNNING|CANCELLED` and `RUNNING -> COMPLETED|PARTIAL|FAILED|CANCELLED`; terminal states cannot transition.

## Consequences

- The local report remains portable and tenant-neutral.
- Hosted ingestion has an explicit fail-closed boundary before persistence or display.
- Repository scans are reproducible against immutable commits.
- Secrets and execution-specific paths cannot enter the job contract through unrecognized JSON fields.
- A later API, database, signing layer, and runner protocol can use the contracts without changing detector interfaces.
- The current CLI does not yet consume these envelopes; integration is deliberately deferred until scan-engine orchestration is extracted from `internal/app`.

## Rejected alternatives

- **Reuse the report as a job:** reports describe observations, not authority, scheduling, or immutable source selection.
- **Put organization ID in the report:** damages offline portability and couples scanner output to one hosting model.
- **Accept repository URL plus token:** expands credential and SSRF risk and bypasses governed integration inventory.
- **Use branch name as evidence identity:** mutable and not reproducible.
- **Treat failed scans as GRAY reports only:** hides operational failure state and weakens job audit semantics.
