# ADR 0231: Bounded Java and .NET source-call attribution

Date: 2026-10-01
Status: accepted; PQC-052C4 built and locally tested

## Context

PQC-052B2E reproduced Java `KeyPairGenerator` and C# `RSA` findings for same-named local classes, plus a C# lexical finding from an inert string. These are false positives, not acceptable framework-use evidence. Merely removing a pattern would also hide genuine fully qualified framework calls on the same line. Malformed Java/C# source previously could fall through to unrestricted raw-text matching while still counting as inspected.

## Decision

- For Java, require an exact explicit JCA/JCE type import for a simple crypto-named receiver. Reject wrong or duplicate/conflicting imports; retain exact fully qualified framework calls. Wildcard imports and project-wide resolution are not inferred. Typed aliases are canonicalized only from the exact imported type. For C#, only an exact `System.Security.Cryptography` alias establishes a framework alias; same-file locally declared crypto-named types cannot impersonate it. Fully qualified framework calls remain eligible even beside a local call.
- Both native and lexical analyzers derive same-file local declarations from bounded comment/string-masked source. Only the disproven local callee is removed; valid same-line and nested calls remain available. Java/C# matching uses admitted call facts, not a whole source line, so generic `log(...)`-style calls and substring lookalike receivers cannot launder crypto-looking text into findings. The lexical path finds call starts only in executable text, admits crypto-shaped callees and preserves safe algorithm literals from genuine calls. Direct `Other.RSA.Create` is not an exact .NET framework name. This is bounded syntax attribution, not compilation, dependency loading or whole-program type analysis.
- A multiline Java call now has one admitted lexical call finding, not a second grouped literal-location observation from the argument line. That duplicate was a historical fallback artifact, not an additional cryptographic use.
- If Java/C# native and lexical parsing both fail, the repository collector emits no raw-pattern finding for that file, records a fixed parser error and failed-file coverage, and cannot reach GREEN from that incomplete evidence. Other language fallback behavior is unchanged.
- Label the changed analyzers `java-tree-sitter-v2`, `java-lexical-v2`, `csharp-tree-sitter-v2`, and `csharp-lexical-v2`; publish support matrix 1.8.0. CryptoDB rules, policy algorithms, finding/report schemas, tenant authority, target execution and network access do not change. Existing reports are immutable; rescanning may remove false findings and produce a different deterministic posture.

## Limits and rollout

The same-file declaration and explicit Java-import check cannot prove a project's build, generated sources, classpath, cross-file C# global usings, runtime provider, reflection, overload selection or C# interpolated crypto calls in lexical fallback. Lexical fallback remains lower-confidence; successful synthetic tests do not qualify an ecosystem. Malformed files fail coverage rather than being counted as clean. Unknown or absent evidence is not affirmative quantum readiness. Broader per-cell corpus, approved representative repositories, resource behavior and independent review remain PQC-052B work.

Native/non-cgo regression tests retain desired versus observed results, wrong/import-conflict and local alias denials, exact fully qualified and same-line positive calls, inert-string denial, malformed-source generic error/no-GREEN behavior and unchanged positive cases. No private-key body or target code is parsed beyond the existing read-only bounded source path, executed, stored or transmitted.
