# ADR 0023: Portable enterprise deployment profiles

## Status

Accepted.

## Context

Large organizations require different operating boundaries: multi-tenant SaaS, dedicated managed service, deployment in a customer cloud account, fully self-managed/on-premises, disconnected operation, or a hybrid service whose scanners remain inside the customer network. Building separate product editions would create security and behavior drift. Building a SaaS-only scanner would exclude regulated customers and make later portability expensive.

The original product design also requires that trustworthy discovery and deterministic policy remain the foundation. Enterprise packaging must not trigger an early migration to microservices, a graph database, Kafka, or autonomous agents.

## Decision

Maintain one scanner engine, one control-plane codebase, and versioned execution/report contracts. Separate the control plane from isolated scan workers. Support managed, connector, and CI execution behind the same job/result schemas.

Use organization scoping in all deployments, including initially single-tenant installations. Use PostgreSQL as the first hosted system of record, S3-compatible artifact storage when needed, a PostgreSQL leased-job queue initially, OIDC identity, and provider interfaces for secrets, storage, notification, and observability. Retain the standalone CLI and SQLite for offline history and future connector spooling.

Package stateless services as signed OCI images. Add Docker Compose for evaluation and Helm/OpenShift packaging for production. Design all core paths to operate without public internet access; add signed offline bundles and registry mirroring before claiming air-gap support.

## Consequences

- Managed and self-managed products share scanner semantics and policy behavior.
- Scanner workers can scale and fail independently of the API and cannot expose the control plane directly to untrusted source content.
- Logical tenant isolation exists before multi-tenant SaaS launch, while early commercial deployments may remain physically single tenant.
- Provider-neutral seams add some interface design but avoid cloud-specific lock-in.
- Kubernetes, Redis, Kafka, OpenSearch, and a graph database remain optional until measured demand justifies their operational cost.
- On-premises support still requires a tested installation, upgrade, backup, observability, compatibility, and support matrix; portability is not achieved by publishing a container alone.

## Rejected alternatives

- **SaaS-only architecture:** excludes high-value regulated and disconnected customers.
- **Separate cloud and on-premises forks:** creates policy, security, and release drift.
- **Run scans inside the API process:** crosses trust boundaries and prevents safe resource isolation.
- **Microservices and Kafka from the start:** increases deployment complexity before workload evidence exists.
- **Neo4j as the first inventory store:** premature while relational queries and JSONB can support the initial normalized graph.
