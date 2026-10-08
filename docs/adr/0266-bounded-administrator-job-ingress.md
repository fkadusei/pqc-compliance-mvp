# ADR 0266: Bound administrator job ingress before report-1.7 activation

Date: 2026-10-08
Status: accepted for PQC-052B2G6C3 C4B2A; job 1.3 issuance disabled

## Context

ADRs 0264 and 0265 define a dormant job-1.3 capability, strict persisted-job
and runner-lease JSON parsing, a null-only lease snapshot, and an explicit
1.0–1.2 queue allow-list. The independent C4B1 review approved those
non-issuing boundaries but noted that the administrator create-job route
still used ordinary JSON decoding. If an operator-selected job-1.3 issuer
were added there, duplicate keys and resource-heavy bodies could acquire
different meanings across its admission and persistence layers. Enabling
1.3 queueing now would also strand jobs: current workers and result
acceptance still reject report 1.7.

## Decision

Before any issuer is enabled, change only the administrator `POST
/v1/scan-jobs` JSON admission to the existing duplicate-aware,
UTF-8/byte/depth/token-bounded `decodeUniqueJSON` path. Its fixed limits
are 32 KiB, depth 16 and 5,000 tokens, above the existing bounded request
shape but below the general API body limit. Reject malformed, duplicate,
over-budget or unknown capability fields before loading an asset or writing
a job; use fixed errors without echoing input. The route continues to derive
organization, actor, asset snapshot and request time from authenticated
governance state. It still constructs only job 1.1 or 1.2, and the
PostgreSQL queue allow-list still rejects 1.3. No new API field, actor role,
policy selector, job state, lease or database migration is added.

This is **C4B2A ingress hardening**, not C4B2 positive issuance, signed
report-1.7 delivery or production qualification. Existing 1.1/1.2
requests retain their meaning; ambiguous JSON that previously reached the
typed decoder now fails closed. Report findings, posture and production
actions are unaffected.

## Remaining sequence

C4B2B must be a separately reviewed activation diff. It needs a new
migration that deliberately replaces migration 087's all-NULL constraint;
an explicit operator-controlled job-1.3 issuer under active selected-policy
compatibility, authenticated runner capability and immutable target; and
durable non-NULL lease round-trip with concurrency, replay, tenant,
substitution, downgrade, outage and rollback tests. Queueing without a
qualified worker/receiver would strand work, so no 1.3 issuer may be
activated merely because this parser is present. C5–C12 still gate hybrid
signing, hosted acceptance, build/purpose, suppression authority and any
production-action interpretation.
