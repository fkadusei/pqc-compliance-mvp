# ADR 0015: Governed repository suppressions

## Status

Superseded for new default scans by ADR 0273. Retained as historical design.

## Context

Some deterministic matches describe metadata, examples, or reviewed transitional code rather than an active risk requiring the same policy outcome. Deleting these findings would remove audit evidence, while ungoverned ignore patterns could hide real exposure indefinitely.

## Decision

Repositories may contain a versioned `.pqcscan-suppressions.json` file. Every suppression has a unique ID, exact rule and relative path, optional line, owner, justification, and expiry. Invalid or expired documents reject the scan. Findings remain in reports with suppression metadata, and unused suppressions are reported. Private-key and other sensitive-key-material findings cannot be suppressed.

## Consequences

Readiness can reflect reviewed exceptions without losing traceability. Repository owners must maintain expiry and justification. JSON is used for the MVP to avoid an additional parser dependency; a future service may expose an authenticated workflow that emits the same deterministic model.
