# ADR 0147: Production recovery form issuance

## Status

Accepted and implemented for `PQC-043C2A2C2B2C3A` with source 0.78.0. Issuance is built/cloud-free tested; private runtime and browser qualification remain planned.

## Decision

A tenant-bound one-to-ten-minute issuer accepts only already-resolved safe begin or completion authority. It generates fresh opaque form and login-binding values, persists only purpose-labelled digests through `recoveryform.Writer`, derives a random bounded begin request ID and stable completion ID, and returns only fixed action, opaque browser values and expiry. Tenant, session, target/account, username and all versions are server-authored. The issuer has no listener, account lookup, provider selector or secret-body field.

## Consequences

The remaining disposable profile can render forms without inventing authority or using evaluation memory custody. Real private TLS/browser, restart, file and outage qualification remains `PQC-043C2A2C2B2C3B`.
