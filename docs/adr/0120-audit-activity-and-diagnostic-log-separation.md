# ADR 0120: Separate mandatory audit from configurable activity and diagnostics

## Status

Accepted architecture and tracked delivery. Existing security-sensitive database audit remains built for implemented mutations. The complete user-activity taxonomy, configurable diagnostic logger, external sinks, retention/legal hold and administration UI are planned.

## Decision

Security audit is mandatory, immutable, tenant-scoped and independent of diagnostic log level. User activity is a minimized versioned event class rather than browser surveillance. Diagnostics use closed `ERROR`/`WARN`/`INFO`/time-bounded `DEBUG`; changing levels or sinks is itself audited. No class accepts secrets, private material, raw bodies/evidence or raw provider errors. Deployment administrators control sinks/credentials; organization administrators read only authorized tenant audit. Provider-neutral export must preserve local and air-gapped operation.

## Consequences

`PQC-046B2A` defines closed read-only status and `PQC-046B2B` adds authoritative readers; `PQC-046F` later governs levels, retention and exports. An unavailable external sink cannot erase or bypass PostgreSQL-first privileged audit. No new runtime logger, sink, schema or production qualification is implemented by this ADR.
