# ADR 0014: Deduplicate observations into cryptographic uses

## Status

Accepted

## Context

Multiline calls can produce both a semantic call observation and a pattern match on an argument line. Reporting both inflates finding counts even though they describe one cryptographic use. Removing the second observation outright would lose useful source locations.

## Decision

Deduplicate after repository collection. Merge only observations with the same file, rule, and cryptographic use when normalized line evidence is contained in a semantic call fact. Prefer the semantic finding as primary and retain all unique ordered locations in an optional `locations` field. Keep the existing `location` field for compatibility. Separate semantic calls remain separate findings.

## Consequences

Finding and readiness counts represent distinct uses more closely, while reports retain traceability to every supporting line. The conservative containment rule may leave some duplicates that cannot be associated confidently; that is preferable to collapsing independent operations.
