# ADR 0235: Bound JavaScript HMAC findings to admitted call evidence

Date: 2026-10-01
Status: accepted for locally tested PQC-052C6A; cross-file resolution and independent review remain open

## Context

The unchanged `browserify/createHmac` v1.1.7 sample exposes two opposite failures: native JavaScript parsing misses HMAC construction and lexical fallback treats declarations, labels and iteration as HMAC uses. The five desired sites are a separately authored, unapproved oracle. A finding must describe an executable candidate call, not a keyword on a line. This does not authorize reading key bodies or inferring runtime use.

## Decision

- For `.js`/`.jsx` only, admit `new Hmac(...)` when a same-file, bounded `function Hmac(...)` body contains both inner/outer pad markers and the standard `0x36`/`0x5c` XOR operations in executable, comment/string-masked text. This is a medium-confidence HMAC candidate, not proof of algorithm, key strength or a valid implementation. Native and non-cgo fallback apply the same boundary.
- Admit `createHmac(...)` only through an exact `node:crypto`/`crypto` ES-module or constant CommonJS binding. Unbound names, other modules, comments, templates, declarations and generic test labels do not satisfy the HMAC rule. This is syntactic binding, not project-wide type, scope or dataflow proof; shadowed bindings need further work.
- Restrict the `hmac` rule to a minimal call fact: `hmac.new(...)` or `crypto.createHmac(...)`, optionally including an allowlisted public hash literal from the first argument. The fact never contains a key argument or private material. On an admitted HMAC line, all rules see only this minimal fact, preventing another rule from copying the key argument into evidence. This deliberately limits distinct same-line call attribution until separately safe structured facts are available. Other lines retain existing matching behavior. Detector labels advance to JavaScript native/lexical v2 and support matrix to 1.9.0; TypeScript behavior stays v1.
- Keep the ruleset, policy, report schema and authored oracle unchanged. Historical reports are immutable; rescans may change findings. Incomplete source coverage remains PQC GRAY. No target code or dependency executes.

## Evidence and limits

Both parser modes now find `browser.js` lines 56 and 61 with no extra HMAC findings in the pinned sample: two desired matches, zero extras and three unresolved desired sites. `browser.js` line 59 constructs the cross-file `Legacy` MD5-backed HMAC; `test.js` lines 16/33 call a cross-file local wrapper. These require `PQC-052C6B` exact cross-file binding and HMAC-MD5 context, not broad keyword inference. The candidate is one small library, not an ecosystem accuracy rate. `PQC-052B2G2B` independent adjudication remains unapproved.
