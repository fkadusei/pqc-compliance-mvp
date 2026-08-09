# ADR 0006: Detector adapter before Tree-sitter integration

- Status: Accepted
- Date: 2026-08-08

## Context

Pattern-only scanning matched Python comments and module docstrings, inflating findings. Tree-sitter is not currently installed and introducing parser-specific types directly into the repository scanner would couple findings and policy to one implementation.

## Decision

Introduce a per-file `detector.Analyzer` boundary that emits searchable text, evidence kind, confidence, and detector ID. Python initially uses a dependency-free lexical analyzer that suppresses comments/docstrings and preserves strings in executable statements. Other languages remain on the pattern fallback. Findings persist detector provenance through schema 1.2.0.

## Consequences

The portfolio loses descriptive-comment matches without changing readiness status, and reports distinguish Python semantic preprocessing from fallback detection. The analyzer is not a Python parser: aliases, multiline expressions, f-strings, and unusual quoting can still evade or confuse it. A Tree-sitter implementation can replace it behind the same interface once the dependency and grammar supply chain are approved.
