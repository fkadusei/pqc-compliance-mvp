# ADR 0127: Network-enforced privileged administration profiles

## Status

Accepted. The closed profile and derived-route contract is implemented by `PQC-043C2A1`; no production listener or gateway enforcement is implemented.

## Decision

Customer infrastructure owns private administration reachability; PQCScan owns final identity, role, scope, operation and audit authorization. The closed deployment profiles are `local_evaluation`, `production_user` and `production_admin`. Local evaluation binds loopback and may combine user/admin routes. Production user processes do not register privileged mutation handlers. Production admin processes expose only administration routes through customer-private ingress and, when implemented, trusted gateway or mTLS transport. Network location never grants authority and browser headers cannot assert private access.

Profiles are protected startup/IaC configuration, not browser settings. Unknown/mixed profiles, direct bypass and production-to-evaluation fallback fail closed. One signed codebase may serve separate processes/listeners.

## Consequences

Customers retain firewall/VPN/ZTNA/private-endpoint control and local development remains practical. PQCScan must provide strict route registration, startup validation, packaging and bypass tests before administrative mutations are production-selectable.
