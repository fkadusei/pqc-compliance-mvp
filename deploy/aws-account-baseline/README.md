# AWS development-account baseline

This directory defines a small, review-first AWS account baseline for PQCScan development. It does not deploy automatically and ordinary local tests never call AWS.

The template defines:

- one monthly cost budget, defaulting to USD 20;
- actual-spend email notifications at 50 and 80 percent;
- a forecast-spend email notification at 100 percent;
- one account-level, multi-region CloudTrail trail for management events;
- a private, versioned, retained S3 log bucket with TLS-only access, SSE-S3 encryption, bounded lifecycle retention, and exact CloudTrail confused-deputy conditions;
- CloudTrail log-file validation and global service events.

The budget email is a deployment parameter and is not committed to the repository.

## Deliberate boundaries

This baseline does not enable Security Hub, GuardDuty, Inspector, Macie, organization trails, CloudWatch Logs ingestion, data-event logging, or customer-managed KMS keys. Those choices can add cost or require organization-wide policy. They must be evaluated and approved separately.

It also does not create IAM users, access keys, or a generic development administrator role. Human access should move toward an approved identity provider or IAM Identity Center with MFA. Workload and deployment roles will be generated from the exact AWS operations and resource ARNs they require; creating a broad role before those operations are fixed would widen the attack surface.

SSE-S3 is intentional for this cost-bounded development baseline. A customer-managed KMS key can be introduced later when its key policy, rotation, recovery, and recurring cost have been approved.

## Manual account checks

Before deployment, verify outside CloudFormation:

1. Root-user MFA is enabled and root access is not used for development.
2. The current human identity uses MFA and temporary credentials.
3. No unused long-lived access keys exist.
4. The account contact and recovery details are current.
5. Billing access and the notification recipient are approved.

## Local validation

Run the cloud-free guardrail test:

```bash
go test ./deploy/aws-account-baseline -v
```

If `cfn-lint` is installed, run:

```bash
cfn-lint --format json --regions us-east-1 \
  --template deploy/aws-account-baseline/cloudformation.yaml
```

Run the version-controlled project compliance rules:

```bash
cfn-guard validate \
  --rules deploy/aws-account-baseline/account-baseline.guard \
  --data deploy/aws-account-baseline/cloudformation.yaml \
  --type CFNTemplate \
  --output-format json \
  --show-summary all
```

Validate against the authenticated AWS CloudFormation API without creating resources:

```bash
aws cloudformation validate-template \
  --region us-east-1 \
  --template-body file://deploy/aws-account-baseline/cloudformation.yaml
```

## Review a change set

Set deployment parameters without putting the email address into source control:

```bash
export PQC_AWS_REGION="us-east-1"
export PQC_AWS_BASELINE_STACK="pqcscan-development-account-baseline"
export PQC_AWS_BUDGET_AMOUNT="20"
export PQC_AWS_BUDGET_EMAIL="your-approved-email@example.com"
export PQC_AWS_CHANGE_SET="initial-baseline-review"
```

Create a reviewable change set. This creates a CloudFormation stack record in `REVIEW_IN_PROGRESS` but does not provision the budget, bucket, or trail:

```bash
aws cloudformation create-change-set \
  --region "$PQC_AWS_REGION" \
  --stack-name "$PQC_AWS_BASELINE_STACK" \
  --change-set-name "$PQC_AWS_CHANGE_SET" \
  --change-set-type CREATE \
  --template-body file://deploy/aws-account-baseline/cloudformation.yaml \
  --parameters \
    ParameterKey=MonthlyBudgetAmount,ParameterValue="$PQC_AWS_BUDGET_AMOUNT" \
    ParameterKey=BudgetAlertEmail,ParameterValue="$PQC_AWS_BUDGET_EMAIL"

aws cloudformation wait change-set-create-complete \
  --region "$PQC_AWS_REGION" \
  --stack-name "$PQC_AWS_BASELINE_STACK" \
  --change-set-name "$PQC_AWS_CHANGE_SET"

aws cloudformation describe-change-set \
  --region "$PQC_AWS_REGION" \
  --stack-name "$PQC_AWS_BASELINE_STACK" \
  --change-set-name "$PQC_AWS_CHANGE_SET" \
  --query '{Status:Status,ExecutionStatus:ExecutionStatus,Changes:Changes}'
```

Do not execute the change set until the resources, retention, notification recipient, and expected AWS charges have been reviewed. CloudTrail and S3 usage may incur charges. The monitoring-only budget does not define automated shutdown or resource mutation.

## Deployment and recovery notes

The log bucket uses `DeletionPolicy: Retain` and `UpdateReplacePolicy: Retain`. Removing the stack will not remove retained audit logs. Lifecycle expiration still applies to objects in the retained bucket. Cleanup therefore requires a separate, explicitly approved retention and deletion procedure.

The template intentionally omits a bucket name so CloudFormation can generate a globally unique physical name. The trail name is a constrained parameter because the S3 policy must bind CloudTrail to its exact source ARN.
