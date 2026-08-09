# ADR 0007: Tree-sitter Python runtime integration

- Status: Accepted
- Date: 2026-08-09

## Context

The v0.3 adapter used a dependency-free Python lexical classifier. Tree-sitter runtime 0.26.12, CLI 0.26.12, and Python grammar 0.25.0 are now installed through Homebrew on the development host.

## Decision

Use a macOS/cgo implementation behind `detector.Analyzer`. It parses the complete key-safe Python source, blanks comment nodes and standalone string-expression docstrings, preserves newlines and byte offsets, and returns `python-tree-sitter-v1` provenance. The repository scanner performs private-key header pre-reading before assembling source for the parser. Parse failure, disabled cgo, or non-macOS builds select `python-lexical-v1`.

## Consequences

The primary development build uses a real syntax tree and remains deterministic. The current linker paths target Apple Silicon Homebrew and are not yet portable across macOS prefixes or Linux packaging. Version 0.4 filters syntax but does not yet resolve imports/aliases or emit normalized call facts. Those remain the next Python semantic milestone before declaring the Python detector production-ready.
