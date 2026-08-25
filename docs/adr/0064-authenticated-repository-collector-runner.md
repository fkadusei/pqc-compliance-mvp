# ADR 0064: Authenticated repository collector runner

- **Status:** Accepted
- **Date:** 2026-08-16

## Context

The approved collector core in ADR 0063 could validate a supplied target, but it had no authenticated workload, durable run authority, durable coverage history, or independently redeemed credential authority. Reusing or weakening the scan worker lease contract would couple discovery polling to scan execution and could let one trust boundary impersonate another.

## Decision

Add a distinct `repository-collector` principal and SPIFFE path. The control plane selects one due repository from the latest administrator lifecycle and dispatch configurations; the collector lease request is only `{}`. It creates a five-minute immutable `CollectorAuthority` binding organization, collector, run, asset, lifecycle version, integration, scope, repository, and full ref. Migration 020 stores that authority and one immutable closed COMPLETE/FAILED outcome under forced RLS with INSERT/SELECT-only runtime grants.

The `pqcscan-collector` process performs one read-only run at a time. It leases authority through its authenticated control-plane channel, obtains a memory-only GitHub App installation token through a separate collector credential contract, resolves only the exact governed ref, returns the token only to the authenticated broker for fingerprint-preauthorized revocation under ADR 0094, submits one normalized `repository-collector` observation through the authenticated control plane, and closes coverage. The control plane atomically revalidates active run authority inside the existing observation transaction. Completed or expired runs cannot submit observations or obtain credentials. Unconfirmed token cleanup prevents observation acceptance and closes coverage as FAILED.

The credential broker must independently redeem the exact immutable collector authority through its own `credential-broker` identity before issuance. The GitHub issuer adapter requests one mapped repository and `contents:read` only; its collector cache key includes the complete collector/run authority. It does not fabricate or reuse worker lease authority. Tokens, JWTs, provider bodies, clone URLs, source code, raw errors, and private-key bodies have no persistence fields.

The local development profile may use explicit loopback transport and a private rotating bearer file for the control plane. Production requires separate mTLS workload identities and a broker listener/peer-authentication profile appropriate to the collector. The existing worker-only Unix peer boundary is not broadened. The current slice provides the executable, authority, API, persistence, issuer and broker contracts, plus cloud-free and Docker-local tests; it does not claim production broker packaging, live GitHub qualification, telemetry, or HA.

## Consequences

- Administrator governance, not collector or provider content, selects every target and cadence.
- Collector, worker, controller, administrator, and broker roles remain non-interchangeable.
- Coverage history is durable and closed; failure, missing evidence, or expiry cannot become GREEN.
- Local tests can exercise the full control-plane and persistence lifecycle without cloud credentials.
- The exact evaluation bearer/loopback path passes one live imported-KMS GitHub observation through immutable scan-job dispatch, and ADR 0092 continues that job through worker scan and signed acceptance. Production mTLS identity, released packaging, crash uncertainty handling, managed result keys, telemetry, denial/rotation/egress and HA remain required.

## Subsequent refinement

ADR 0094 appends secret-free AUTHORIZED/ISSUED/CLEANUP_CONFIRMED state for this collector authority and moves provider cleanup into the isolated collector broker. A different run for the same tenant/integration/repository is quarantined until cleanup confirmation or provider expiry. Collector parity is locally qualified and exercised against the exact evaluation profile. ADR 0095 keeps secret-free expiry quarantine as the built/default profile and reserves encrypted recovery as unimplemented.

## Rejected alternatives

- Reusing a scan-job lease, runner identity, or acquisition grant for discovery.
- Allowing the collector request or GitHub response to select tenant, asset, repository, ref, policy, or schedule.
- Broadening the existing worker Unix-socket peer identity to admit collector processes.
- Persisting access tokens, App JWTs, provider responses, URLs, source, or raw errors.
