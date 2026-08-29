# Administrator audit, user activity and diagnostic logging

## Governing separation

PQCScan maintains four separate observability classes:

| Class | Purpose | Configuration |
|---|---|---|
| Security audit | Attributable privileged and security-sensitive history | Mandatory; cannot be disabled or filtered by log level |
| User activity | Important authentication, access, export and workflow events | Versioned category policy with privacy minimization |
| Diagnostic logs | Application and dependency troubleshooting | `ERROR`, `WARN`, `INFO`, and time-bounded `DEBUG` |
| Metrics/traces | Availability, latency and request correlation | Provider-neutral sampling/export policy |

Audit is not an application log level. Setting a service to `ERROR` never suppresses authentication, administrator, policy, export, custody or logging-configuration audit events.

## Required safe event fields

Events use UTC time, schema/event version, organization where applicable, safe actor/subject type, action, target type/ID, outcome, fixed reason, request/correlation ID, previous/resulting versions, authentication strength/step-up and approval reference when present. Personal data is minimized by capability.

Passwords, activation/recovery values, cookies, access/refresh/session tokens, private keys, webhook secrets, provider assertions, database credentials, raw bodies, source snippets, evidence bodies and raw errors are prohibited in every class.

## Administrative events

Always-on audit covers administrator lifecycle, role and provider changes, integration/schedule/policy/exception/import/notification actions, evidence export, session revocation, break-glass, retention/legal hold and logging configuration. The ability to administer audit sinks remains separate from permission to read customer audit.

## User activity

Record authentication success/failure, logout/expiry/revocation, password/recovery, sensitive evidence views where policy requires, scan/cancel, import/review/export, report download, exception request and notification request. Ordinary clicks, mouse movement, DOM replay and raw search text are not logged by default.

## Diagnostic policy

- Production default is `INFO`; `TRACE` is not an ordinary selectable level.
- `DEBUG` requires an authorized reason, bounded expiry and automatic reversion.
- Level changes are expected-version-bound and themselves audited.
- Organization administrators cannot reduce platform security logging.
- Log-sink outage never makes a privileged mutation appear successfully audited; durable audit remains PostgreSQL-first until an approved export adapter confirms delivery.

## Deployment and export

Provider-neutral sinks support managed, dedicated, BYOC, on-premises and air-gapped profiles. Future adapters may emit strict JSON, syslog or OTLP and integrate with SIEMs, but credentials remain deployment-custodied. Retention, legal hold, tamper evidence, delivery retry and audit export are governed resources with separate authorization.

## Delivery order

`PQC-046B2A` defines the closed read-only status shape and marks logging controls unbuilt; `PQC-046B2B` connects authoritative audit/activity/log-level/sink-health readers without values or raw details. `PQC-046F` adds governed diagnostic-level windows, retention/legal hold, export and delivery recovery. Each intervening administration slice emits its own mandatory audit events before its mutation can be called complete.
