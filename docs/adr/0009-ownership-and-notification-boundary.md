# ADR 0009: Asset ownership metadata and notification boundary

- Status: Accepted
- Date: 2026-08-09

Every scanned asset can carry a stable identity and optional owner name, email, and team. The CLI validates and records this context but never sends email, and ownership never changes readiness.

Future notifications belong to an authenticated control-plane service. It must verify the asset-owner mapping, authorize the initiating actor, evaluate policy/consent, use approved versioned templates, rate-limit delivery, avoid source-evidence attachments, and record immutable audit and delivery events. A syntactically valid CLI email is not proof of identity; production ownership must come from a governed directory or verified workflow.
