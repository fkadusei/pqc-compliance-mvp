# PQCScan project governance

Before changing code, schemas, infrastructure, security boundaries, architecture, or release behavior:

1. Read `docs/PROJECT_CHARTER.md` and `docs/STATUS.md` completely.
2. Read the relevant sections of `docs/HLD.md`, `docs/LLD.md`, `docs/THREAT_MODEL.md`, `docs/TRACEABILITY.md`, and applicable ADRs.
3. Use `.agents/skills/pqc-change-governance` for implementation or architectural changes.
4. Use `.agents/skills/pqc-release-validation` before declaring a slice complete, committing, publishing, or opening a pull request.

## Non-negotiable boundaries

- Only deterministic, versioned policy may produce RED, YELLOW, GREEN, or GRAY. AI may explain or propose but cannot decide posture.
- Unknown, stale, partial, unauthenticated, failed, or insufficiently covered evidence cannot become GREEN.
- Never ingest, decode, fingerprint, store, attach, transmit, or log private-key bodies. Safe markers, public material, and bounded metadata only.
- Keep scanner discovery read-only. Remediation simulation and future execution are separate trust boundaries.
- Derive organization, actor, owner, policy, rules, execution mode, credentials, and network authority from authenticated governance state, never target content or provider event bodies.
- Preserve tenant isolation, forced RLS, organization-bearing keys, strict schemas, bounded inputs, replay/idempotency behavior, provenance, and closed errors.
- Every cryptographic use by PQCScan must be registered, algorithm-labelled, versioned, replacement-bounded, downgrade-resistant, and covered by an explicit migration plan. Algorithms are never tenant- or target-selected, and unknown algorithms fail closed.
- Preserve cloud-free/local validation and provider-neutral contracts when adding managed adapters.
- Do not describe a contract, scaffold, dry run, or local test as production-qualified. Use the status vocabulary in `docs/PROJECT_CHARTER.md`.
- Material changes to trust boundaries, persistence, authority, cryptographic formats, schemas, deployment assumptions, or compatibility require an ADR.
- Update `docs/STATUS.md`, `docs/TRACEABILITY.md`, `TODOS.md`, `CHANGELOG.md`, `docs/VALIDATION.md`, and the current architecture diagram when their claims change.

## Definition of done

A slice is complete only when implementation, schemas, migrations, tests, threat boundaries, documentation, status language, TODO state, and architecture agree. Run `make test-governance` plus the proportional gates selected by the release-validation skill. Record limitations and production qualifications separately from completed implementation.

Production qualification claims must follow `docs/PRODUCTION_QUALIFICATION_PLAN.md`, use `docs/PRODUCTION_QUALIFICATION_EVIDENCE_TEMPLATE.md`, retain the applicable live runbook evidence, and receive independent approval for the exact deployment profile. A prepared runbook is not evidence.

## Delivery workflow

- After a slice is complete and its proportional validation gates pass, commit and push the completed work to its feature branch unless the user asks otherwise. Do not leave tested work local merely to ask whether to push.
- Before publishing, inspect the exact outgoing changes for secrets, credentials, private-key bodies, sensitive configuration and private/customer artifacts. `CHAT.md`, local reports, runtime files and protected evidence must remain local and untracked.
- If publication is unsafe, authority is unclear, or access is blocked, report the specific blocker instead of claiming a push succeeded.
- Pushing does not authorize bypassing CI, repository protections, review or merge approvals.
- The user has granted standing approval to merge completed slices after all required CI checks and reviews pass. Apply that approval to completed feature pull requests, without bypassing protections, using administrator overrides, or merging unresolved conflicts/security issues. Report blockers instead.

# AWS guidance

- Prefer the AWS MCP Server for AWS interactions — it provides sandboxed
  execution, observability, and audit logging. If unavailable, use the
  AWS CLI directly.
- Before starting a task, check whether a relevant AWS skill is available.
  Load the skill with `retrieve_skill` and prefer its guidance over
  general knowledge.
- When uncertain about specific AWS details (API parameters, permissions,
  limits, error codes), verify against documentation rather than guessing.
  State uncertainty explicitly if you cannot confirm.
- When creating infrastructure, prefer infrastructure-as-code (AWS CDK or
  CloudFormation) over direct CLI commands.
- When working with infrastructure, follow AWS Well-Architected Framework
  principles.
- Do not use em dashes in AWS resource names or descriptions. Use
  hyphens instead.

## Secret Safety

- MUST load the `aws-secrets-manager` skill first for any secret,
  credential, API key, token, or password task. MUST NOT call
  `secretsmanager get-secret-value` or `batch-get-secret-value`, and MUST
  NOT hit the Secrets Manager Agent daemon directly. MUST use
  `{{resolve:secretsmanager:secret-id:SecretString:json-key}}` with
  `asm-exec` so the secret resolves at runtime without entering context.
