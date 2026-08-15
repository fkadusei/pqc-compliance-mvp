# AWS KMS qualification resources

This directory provisions two retained, customer-managed signing keys for an explicitly authorized non-production qualification environment:

- `ML_DSA_65` with `SIGN_VERIFY` usage;
- `ECC_NIST_EDWARDS25519` with `SIGN_VERIFY` usage.

The template creates no aliases and grants the exact workload role only `kms:DescribeKey`, `kms:GetPublicKey`, and `kms:Sign`. Account administration remains enabled through the standard account-principal key-policy statement. The application adapter separately rejects aliases, imported material, disabled keys, wrong algorithms, and substituted metadata.

## Prerequisites

- An AWS account and region where both key specifications are available.
- AWS CLI authenticated with temporary administrator credentials authorized to create KMS keys and CloudFormation stacks.
- An existing IAM workload role. Pass its exact ARN as `WorkerRoleArn`; do not use an IAM user or put access keys in this repository.
- Approval for the KMS and CloudFormation cost and retention implications.

## Validate and deploy

Choose an explicitly approved non-production region and stack name:

```bash
export PQC_AWS_REGION="us-east-1"
export PQC_AWS_WORKER_ROLE_ARN="arn:aws:iam::111122223333:role/pqcscan-qualification-worker"

aws cloudformation validate-template \
  --region "$PQC_AWS_REGION" \
  --template-body file://deploy/aws-kms/cloudformation.yaml

aws cloudformation deploy \
  --region "$PQC_AWS_REGION" \
  --stack-name pqcscan-kms-qualification \
  --template-file deploy/aws-kms/cloudformation.yaml \
  --parameter-overrides WorkerRoleArn="$PQC_AWS_WORKER_ROLE_ARN" \
  --no-fail-on-empty-changeset
```

Read the immutable key ARNs from the stack without copying private material:

```bash
export PQC_AWS_KMS_ML_DSA_65_KEY_ARN="$(aws cloudformation describe-stacks \
  --region "$PQC_AWS_REGION" \
  --stack-name pqcscan-kms-qualification \
  --query 'Stacks[0].Outputs[?OutputKey==`MLDSA65KeyArn`].OutputValue' \
  --output text)"

export PQC_AWS_KMS_ED25519_KEY_ARN="$(aws cloudformation describe-stacks \
  --region "$PQC_AWS_REGION" \
  --stack-name pqcscan-kms-qualification \
  --query 'Stacks[0].Outputs[?OutputKey==`Ed25519KeyArn`].OutputValue' \
  --output text)"
```

Assume the configured workload role using the organization's approved identity workflow, then run:

```bash
make test-aws-kms-live
```

The opt-in test fails when any required environment variable is missing. Ordinary `make test-local` and CI never make AWS calls.

## Cleanup warning

Both keys use `DeletionPolicy: Retain` and `UpdateReplacePolicy: Retain` to prevent a stack edit or deletion from silently destroying verification authority. Deleting the CloudFormation stack therefore does not delete the keys. An authorized key administrator must separately disable the qualification keys, preserve required public verification and audit records, observe the organization's recovery period, and then schedule deletion if approved. Retained keys can continue to incur cost until removed.
