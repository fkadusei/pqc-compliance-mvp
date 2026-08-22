# AWS KMS result-signing qualification

## Purpose

The cloud-free conformance suite proves request construction, FIPS 204 external-μ derivation, metadata pinning, failure behavior, and local hybrid verification against a fake three-operation KMS surface. It cannot prove the behavior, permissions, availability, logging, quotas, or lifecycle of a real AWS account. This document defines the additional opt-in gate.

Execute it within the master [production qualification plan](PRODUCTION_QUALIFICATION_PLAN.md) and record sanitized results using the [evidence template](PRODUCTION_QUALIFICATION_EVIDENCE_TEMPLATE.md).

## Gate

`make test-aws-kms-live` requires an explicit build tag and three environment variables:

- `PQC_AWS_REGION`;
- `PQC_AWS_KMS_ML_DSA_65_KEY_ARN`;
- `PQC_AWS_KMS_ED25519_KEY_ARN`.

The test uses the standard AWS SDK workload credential chain, calls `DescribeKey` and `GetPublicKey` for both immutable ARNs, validates every production adapter invariant, signs one canonical hybrid result, and verifies both returned signatures locally outside KMS. It fails rather than skips when explicitly invoked without its configuration. It emits no signature, claims, public-key body, credential, or provider response.

## Required deployment evidence

A production approval record must include:

1. region, account, immutable key ARNs, key specs, origins, enabled states, and registered PQCScan public-key IDs;
2. exact workload identity and effective key/IAM/VPC-endpoint policies;
3. successful live gate output and the corresponding CloudTrail event identifiers;
4. observed timeout, throttling, permission-denial, disabled-key, and wrong-region behavior;
5. rotation and revocation procedure, overlap window, rollback rule, and verification-key retention period;
6. quotas, latency, availability, regional recovery, alerting, cost ownership, and incident contacts;
7. confirmation that GitHub App RSA and workload TLS custody remain separately governed.

## Safety boundaries

- Use a non-production account or isolated qualification environment first.
- Use temporary workload credentials; never add AWS access keys to configuration, shell history, CI variables visible to untrusted jobs, reports, or source control.
- The supplied CloudFormation template accepts one exact role ARN and creates no aliases. Runtime configuration uses only immutable key ARNs.
- The template retains keys on stack deletion. Cleanup is a separate, reviewed key-administrator action so verification authority is not destroyed accidentally.
- A successful live gate qualifies the cryptographic API path, not the whole deployment. Production approval still requires audit correlation, lifecycle exercises, restricted egress, workload identity, and operational review.

See [AWS KMS deployment resources](../deploy/aws-kms/README.md), [Signing custody](SIGNING_CUSTODY.md), and [ADR 0049](adr/0049-aws-kms-hybrid-result-signing-adapter.md).
