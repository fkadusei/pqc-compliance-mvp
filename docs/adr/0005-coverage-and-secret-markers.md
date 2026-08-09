# ADR 0005: Coverage-aware status and marker-only secret detection

- Status: Accepted
- Date: 2026-08-08

## Context

The first external portfolio run produced a false GREEN because recognized AES-GCM findings hid missed Python asymmetric calls. A key-canary repository also required useful exposure reporting without copying secret bodies.

## Decision

GREEN requires at least one scanned file, no unsupported candidate files, no failed files, no scan errors, and only understood non-vulnerable/PQC findings. Known RED risk retains precedence; classical/PQC coexistence remains YELLOW. Reports expose file-level coverage and unsupported extensions.

Private-key container scanning stops at the first PEM private-key header. Findings expose only relative path, line, normalized marker type, and constant evidence. No body or fingerprint is emitted. Generic markers are GRAY; RSA private-key markers are RED because the algorithm is known.

## Consequences

The scanner becomes more conservative and explainable, but coverage is still file-level rather than semantic. Documentation and generated artifacts need an explicit skip taxonomy. Future AST detectors and canonical-root enforcement are required before accepting hostile repositories in a shared service.
