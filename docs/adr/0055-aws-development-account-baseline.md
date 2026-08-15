# ADR 0055: Review-first AWS development-account baseline

- Status: Accepted
- Date: 2026-08-15

## Context

PQCScan now has AWS KMS qualification resources and is beginning broader cloud integration work. A development AWS account needs basic cost visibility and immutable API-activity evidence before additional services are enabled. Direct console setup would be difficult to reproduce and review, while enabling every AWS security service immediately would mix architecture decisions, cost commitments, and account mutations.

The current AWS identity uses temporary CLI authentication. Security Hub is not enabled in the development region. The project must not introduce long-lived access keys, private-key ingestion, a generic administrator role, or unreviewed paid services as a side effect of local development.

## Decision

Maintain a small CloudFormation account baseline that defines:

- a parameterized monthly cost budget with actual and forecast notifications;
- a multi-region account trail that includes global service and management events;
- log-file validation;
- a private, encrypted, versioned S3 bucket with retained stack semantics, lifecycle expiration, TLS-only access, and an exact CloudTrail source ARN.

The initial development amount is USD 20. The notification email remains a deployment parameter rather than committed project data.

The template is review-first. Local tests inspect mandatory and forbidden properties, CloudFormation validation is non-provisioning, and a change set must be reviewed before execution. No deployment occurs from ordinary CI.

The baseline does not enable Security Hub, GuardDuty, Inspector, Macie, data-event logging, CloudWatch Logs ingestion, or a customer-managed KMS key. It does not create IAM users, access keys, or a broad human/deployment role. Those additions require a separate cost, threat, identity, and least-privilege review based on exact operations and resource ARNs.

## Consequences

- Account activity and cost thresholds become reproducible infrastructure instead of console-only state.
- The retained audit bucket resists stack deletion and replacement, but object lifecycle expiration still applies.
- SSE-S3 avoids introducing a recurring customer-managed-key dependency in the first development baseline.
- Management-event visibility is broad across regions, while potentially high-volume data events remain excluded.
- The notification recipient appears in CloudFormation parameters and AWS Budgets after deployment but not in Git.
- CloudTrail and S3 usage may incur charges and must be reviewed before change-set execution.
- Human MFA, root-account controls, contact recovery, and migration to enterprise identity remain operational checks rather than CloudFormation resources.
- Exact workload and deployment roles remain future, independently reviewed artifacts instead of premature standing privilege.
