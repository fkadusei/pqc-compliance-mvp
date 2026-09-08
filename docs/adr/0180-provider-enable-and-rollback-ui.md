# ADR 0180: Guarded provider enablement and rollback UI

## Status

Baseline B3D3 provider-administration UI built. User-plane enable/rollback is locally qualified in Chrome with PostgreSQL. Production federation/custody/listeners, approval acquisition and broader browser qualification remain separate.

## Decision

The private UI prepares enablement only for a TESTED candidate and rollback only for the exact active provider with a currently eligible prior binding. Provider IDs, test IDs and all expected versions come from validated server snapshots. Users never type versions, proof facts or confirmation values. The server still revalidates freshness, governance and organization policy.

Each action uses the existing B3D2 confirm/execute endpoints with one immutable command and an in-memory confirmation. Review describes the affected access plane and session revocation. Expired confirmations cannot execute; cancellation drops the bearer; definite denial/conflict ends it. An uncertain 503 permits only exact retry within the original window. Typed result validation checks tenant/plane/provider/configuration identity, lifecycle versions, transition chronology, current/prior binding and optional replaced/restored candidates.

After a user-plane success, the UI reloads current server state. After an administration-plane success, it clears provider metadata and requires approved sign-in. If access is lost while submitting, the UI reports that the operation may have completed, clears its data and does not retry with or fall back to the old login method. Policy denial during review remains a closed informational response; the UI cannot invent approval evidence or bypass requirements.

The disposable lab uses user-plane candidates so administrators remain signed in while verifying enablement and rollback. It asserts the ordinary-user session is revoked, rollback never revives it, and the administrator session remains active. Administrator-plane data clearing/access loss and external-provider replacement/restoration are covered by component/client and existing backend tests. Live administrator federation handoff remains B4.

## Remaining qualification

Policy-driven approval/elevation acquisition, real external administrator sessions, production route consumers, metadata/credential custody and private deployment remain B4 or their specific authority tracks. Rapid whole-second update UX and supported-browser/accessibility breadth remain PQC-049B. This slice does not add a migration, cryptographic algorithm, automatic rollback or production deployment.
