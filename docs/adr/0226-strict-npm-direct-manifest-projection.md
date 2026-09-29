# ADR 0226: Strict direct npm-manifest projection

Date: 2026-09-29
Status: accepted; PQC-052D2A built and locally tested

## Context

The D1 lockfile parser rejects duplicate JSON keys and projects only reviewed scalar metadata. The older direct `package.json` parser decoded into Go struct maps, where case-insensitive field matching and last-wins duplicate keys could hide conflicting dependency declarations. A recognized crypto library could appear in multiple dependency scopes or use an opaque URL/path/alias reference containing private metadata. D2 needs trustworthy claims before it can reconcile a manifest with a lockfile.

## Decision

- `package.json` now has an exact-key, duplicate-aware, bounded JSON pass before projection. It accepts only an object; duplicate keys anywhere, case-confusable dependency-section names, malformed/trailing/invalid-UTF-8 data, wrong/null section or value types, depth/value/entry/byte overflow, and cancellation close the entire file with one fixed error. The scanner emits no partial records from that file and increments failed-manifest coverage.
- Only exact `dependencies`, `devDependencies` and `optionalDependencies` maps supply direct claims. Recognized names must pass the existing conservative npm name check; requested version strings are trimmed, capped and restricted to safe registry-reference characters. Credential-bearing URL, path, alias, template, control and standard private-material marker forms fail rather than being copied. Unknown fields and unrecognized packages provide no crypto record, although malformed dependency-map value types still close the file.
- A recognized package repeated across dependency scopes is rejected instead of applying npm's optional-dependency precedence without a full resolver. Safe unique records retain their original scope and requested version. No lockfile value replaces a request, and no source text or format-parser error reaches the report.
- The shared duplicate-aware JSON walker now serves both npm manifest and lockfile parsing. D1 lockfile semantics and CBOM type remain unchanged. Support matrix 1.7.0 identifies this direct-parser profile. Report schema, signed results, policy, database and dashboard contracts do not change.

## Compatibility, limitations and next gate

Historical reports remain immutable. A previously admitted ambiguous manifest now produces incomplete coverage rather than a declaration; this is an intentional fail-closed behavior change, not proof that the application is vulnerable. The parser supports safe syntax for registry requests but does not resolve npm semver ranges, dist-tags, workspaces, peers, aliases, installation slots or root-lock precedence. D2B must preserve exact root/top-level slot provenance and expose explicit match/conflict/unknown states before claiming requested-versus-recorded reconciliation. A lockfile is a recorded tree, not installed-state or algorithm-use proof; [npm's package-lock format](https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json/) and [package.json dependency rules](https://docs.npmjs.com/cli/v11/configuring-npm/package-json/) are the format references.
