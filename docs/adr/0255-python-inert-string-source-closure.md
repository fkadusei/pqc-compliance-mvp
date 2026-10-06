# ADR 0255: Mask inert Python strings before source-rule matching

Date: 2026-10-05
Status: accepted for PQC-052B2G6B; bounded source evidence, not ecosystem qualification

## Context

The B2G6A no-crypto application wave found that an ordinary Python quoted
`rsa.generate_private_key(...)` migration note produced an RSA finding and
incorrect RED status in both parser modes. Native Tree-sitter blanked comments
and standalone docstrings but kept string nodes inside statements searchable.
The non-cgo lexical adapter removed comments while retaining quoted text.
This can turn documentation, display data or log arguments into cryptographic
use evidence, including target-controlled text that resembles a weak key size.

## Decision

The native Python adapter now blanks Tree-sitter `string_start`,
`string_content` and `string_end` nodes while preserving line/byte positions.
It continues traversing f-string interpolation expressions, so an actual AST
call inside `{...}` remains a source call. The existing bounded direct-import
and one-hop wrapper facts continue to use parsed call nodes and selected
numeric keyword arguments; no arbitrary string body is reintroduced as a
semantic fact.

The lexical adapter pre-masks comments, single/double strings and multiline
triple strings before alias extraction or rule matching. It preserves real
code on the same line and rejects unterminated strings, more than 2 MiB or
100,000 lines. When a fallback f-string combines interpolation and a call
shape, the file fails inspection coverage rather than silently dropping a
possibly real operation or trusting text as one. The native parser handles
supported interpolation calls normally. This is a deliberately conservative
lexical limit, not a claim to parse arbitrary Python expressions.

Detector provenance advances to `python-tree-sitter-v4` and
`python-lexical-v2`; support matrix advances to 1.28.0. CryptoDB 1.21.0,
classical policy, report 1.5.0, source version 0.100.0, database and API
schemas are unchanged. Existing signed reports are not rewritten; rescans
can remove an old false finding. Incomplete or failed source cannot become
GREEN. No target execution, dependency loading, network access or private-key
body handling is added.

## Validation and limits

Native and non-cgo fixtures require the quoted migration string to yield no
finding and GRAY, while real RSA generation with a selected literal size
remains visible. Tests cover same-line text/call separation, escaped quotes,
comments, multiline strings, f-strings, malformed and oversized input, line
budgets, unique sensitive-text canaries, report JSON/HTML output and fallback
coverage closure. The pinned campaign and quality baselines preserve prior
source observations apart from the exact detector provenance change.

This removes one measured false positive. It does not prove Python package
identity, active build/runtime use, complete wrapper/dataflow behavior or a
language-cell precision/recall threshold. B2G6C still needs a non-author
reviewer and representative version/build-varied applications.
