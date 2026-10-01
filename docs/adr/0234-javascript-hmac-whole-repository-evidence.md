# ADR 0234: Preserve native and lexical HMAC disagreement in a pinned JavaScript repository

Date: 2026-10-01
Status: accepted; bounded PQC-052B2G2A candidate, not independent approval or B2 completion

## Context

The first whole public candidate was a small Go module. JavaScript's native Tree-sitter and non-cgo lexical paths can disagree sharply on local cryptographic wrappers. A tiny licensed whole repository with clear HMAC implementation and test calls is useful for exposing both omissions and spurious lexical findings without changing scanner rules to make a regression test green. Public source is an untrusted, offline test input and must never become a dependency, executable, network authority or secret source.

## Decision

- Admit all ten unchanged tracked text files of `browserify/createHmac` annotated tag `v1.1.7`, resolved commit `f6e01bb8151fb53bfdccc3a6037c68e0b07127e5`, under top-level `testdata/public_repositories/browserify-create-hmac-v1.1.7/repo`. Retain its complete MIT license and keep provenance and a bounded test-only canonical SHA-256 snapshot identity outside the upstream subtree. Neither the tag nor checksum is treated as a trusted signature or product cryptographic profile. Source is never installed, imported, compiled, executed or fetched during measurement.
- Author five desired `hmac` source-use sites before accepting measured output: implementation constructors in `browser.js` lines 56, 59 and 61, and test-only wrapper calls in `test.js` lines 16 and 33. The test-only sites are separate from claims about a deployed application. Exact source line checks prevent a changed upstream implementation from silently inheriting the oracle.
- Retain separate native/non-cgo observed checkpoints. Native parsing currently yields zero findings (five misses). Lexical fallback yields 12 HMAC findings: four desired matches, eight extras and one missed MD5-backed constructor. The test pins every observed file/line and fails on an unreviewed change. The eight extras include local constructor declarations and test labels/iteration, not eight independent cryptographic uses. Neither mode is an accepted accuracy threshold.
- Keep coverage and policy independent from finding counts. One unsupported `.npmignore` file means incomplete source coverage and PQC GRAY in both modes; a large lexical count cannot turn the asset GREEN or prove complete HMAC inventory. CryptoDB, deterministic policy, report schemas, tenant/network authority and historical results remain unchanged.

## Limits and follow-up

An independent reviewer must adjudicate whether the two test-only wrapper calls should be separate findings or linked consumers, whether the `index.js` built-in HMAC export is only a declaration, and whether the line-59 MD5 branch needs explicit HMAC-MD5 parameter and classical-policy evidence. No raw key vector is embedded in the tracked source; upstream README's illustrative `secret key` string is not a credential. The sample is one small library, not representative enterprise JavaScript. `PQC-052C6` is the bounded detector-remediation track for local HMAC call attribution and lexical declaration/text filtering. `PQC-052B2G2B` non-author oracle review and per-cell thresholds remain separate and unapproved.
