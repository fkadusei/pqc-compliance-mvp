# ADR 0008: Semantic facts and canonical repository containment

- Status: Accepted
- Date: 2026-08-09

## Context

Tree-sitter filtering removed non-code syntax but aliased imports such as `rsa as r` still evaded substring rules. Separately, `filepath.WalkDir` does not follow directory symlinks but opening a file symlink follows its target, which could read beyond the user-authorized repository.

## Decision

The detector contract may emit normalized semantic facts alongside unchanged evidence. Python v1 canonicalizes common cryptographic `as` aliases for matching and persists those facts in report schema 1.3.0. Evidence remains the original sanitized source line.

The repository scanner canonicalizes the root and every candidate before opening it. Candidates resolving outside the root are not opened; they create structured failures, increment failed coverage, and prevent GREEN.

## Consequences

Common Python aliases are detected without misleading evidence, but this is not complete symbol resolution. Node-derived import, call, receiver, and argument facts remain necessary. Canonical containment closes the current file-symlink escape; future archive, container, and network collectors require equivalent target-specific boundaries.
