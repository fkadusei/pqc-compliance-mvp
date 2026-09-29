# ADR 0227: Local exact npm request/lock reconciliation preview

Date: 2026-09-29
Status: accepted; PQC-052D2B built, local qualification only

## Context

The scanner inventories direct `package.json` requests and npm v2/v3 lockfile records separately. Its normal CBOM intentionally discards installation-slot paths. A name-only join could choose a nested copy, claim that a range was resolved, or imply that a recorded package is installed. Adding an unreviewed field to signed reports would also change worker, receiver, database and dashboard contracts.

## Decision

Add `pqcscan npm-reconcile --manifest FILE --lock FILE` as an explicit read-only local preview. The two regular files must have the exact names `package.json` and `package-lock.json` in the same resolved directory. Both pass the existing bounded, duplicate-aware, private-material-resistant parsers before comparison. The output is a strict versioned JSON projection with `LOCAL_PAIR_PREVIEW` and `UNVERIFIED_LOCAL_FILES` labels. It contains safe recognized direct library names, requested scope/version, exact root request, top-level `node_modules` record, distinct additional recorded version count, and a fixed match/conflict/unknown reason. It never copies registry URLs, integrity metadata, scripts, arbitrary target paths or raw source.

`MATCHED_ROOT_RECORD` requires matching project names, identical direct request and scope in the lockfile root record, a pinned exact semver request, and an identically versioned top-level package slot. Missing root/identity/request/slot, non-exact requests and workspaces remain `UNKNOWN`; contradictory root identity/request/scope or exact top-level version becomes `CONFLICT`. Nested versions are counted but never selected as the direct version. Lockfile links/aliases and malformed or ambiguous input close the command. No registry lookup, install, execution, policy decision or cryptographic-use inference occurs.

## Compatibility and next gate

The ordinary scan report, CBOM, signed-result schema, posture, database and dashboard are unchanged. This command is not a hosted/signed evidence path and cannot make an asset GREEN. A later D2C can design receiver-first signed schema compatibility and tenant-governed promotion if reconciliation should appear in reports and UI. Range/workspace/peer resolution and installed-state attestation need separate reviewed adapters and tests. The npm [lockfile](https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json/) and [package manifest](https://docs.npmjs.com/cli/v11/configuring-npm/package-json/) documentation define the source formats, not their security trustworthiness.
