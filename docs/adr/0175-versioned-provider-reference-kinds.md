# ADR 0175: Versioned provider trust and custody reference kinds

## Status

Accepted and implemented as a prerequisite to B3D3 Create Provider UI. Production reference resolution remains B4.

## Context

Provider configuration must carry identifiers for already-governed public trust and secret custody, never their bodies. Schema 1.0 initially accepted a broad token grammar. That grammar could not distinguish an intended reference from an accidentally pasted secret-shaped value.

## Decision

Narrow public trust to `trust:<stable-id>:v<positive>` and optional credential custody to `custody:<stable-id>:v<positive>`. Stable IDs contain only ASCII letters, digits, dot, underscore and hyphen and are at most 128 characters. The browser Create form exposes a trust-reference field with that exact grammar and no credential/secret field. Production credential selection will come from a separately authenticated, tenant-scoped custody catalog rather than arbitrary browser text.

Migration 068 adds a generated `VALID`/`QUARANTINED` classification. It never guesses, rewrites, deletes or logs existing reference contents. A `NOT VALID` check preserves immutable legacy history while PostgreSQL enforces strict reference kinds for every new or updated row. Runtime candidate reads include only `VALID`; quarantined rows cannot be tested, enabled or returned through provider APIs. Before production validation, operators must inventory only safe organization/provider IDs, resolve each quarantined record through an independently reviewed backup-protected retirement/re-registration procedure, and validate the constraint. Reference values must never be copied into logs, tickets or chat.

These are non-secret identifiers. Request-id entropy remains the registered platform Web Crypto / Go OS-CSPRNG profile; provider configuration identity remains the registered SHA3-384 content-digest profile. No new algorithm, tenant choice or fallback is introduced.

## Consequences

The Go contract, PostgreSQL schema, OpenAPI and browser validation agree for new and changed records. Candidate creation still grants no provider/session authority. B4 must resolve each reference under the authenticated organization, verify type/version/state, clear any legacy quarantine and validate the constraint before qualification, and use approved custody without returning secret material to the UI or generic configuration storage.
