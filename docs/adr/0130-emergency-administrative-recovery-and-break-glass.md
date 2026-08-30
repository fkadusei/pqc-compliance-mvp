# ADR 0130: Emergency administrative recovery and break glass

## Status

Accepted as a planned recovery boundary. No production emergency principal, authority, session or UI exists.

## Decision

Break glass is explicit, independent, private, temporary, capability-bounded and fully audited. `EMERGENCY_ADMIN` is a distinct actor, not an organization/platform administrator and not a standing local account. The state machine is `DISABLED`, `PENDING_APPROVAL`, `EMERGENCY_ACTIVE`, then terminal `EXPIRED`, `CANCELLED` or `RECOVERY_COMPLETED`, followed by `CLOSED`.

Activation requires local/private management access plus offline recovery authority. Enhanced/high assurance requires dual control; high assurance should use hardware/offline custodians. The emergency session is visibly marked, short-lived and limited to identity/MFA/session/audit recovery. It cannot alter posture, suppress findings, export evidence, create policy exceptions, change signing/custody or execute remediation without separately approved task authority. Provider failure never activates it automatically.

Audit remains locally durable if an external sink is down and forwards after recovery. Used recovery material rotates after closure. Database/cluster failure is infrastructure recovery, not application break glass.

## Consequences

High-assurance deployments retain a recoverable path without a permanent weaker login. Custody, dual approval, bounded session/operation contracts, local audit and recovery drills remain implementation and production-qualification work.
