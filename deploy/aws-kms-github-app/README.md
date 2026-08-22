# AWS KMS imported GitHub App signer

## Scope and unavoidable provider constraint

GitHub generates each App RSA private key and retains only its public half. GitHub does not document registration of an arbitrary AWS-generated KMS public key. Therefore this profile creates an empty `Origin: EXTERNAL` RSA KMS key into which a separate key custodian imports the GitHub-generated key material. The running PQCScan broker receives only the Region and immutable KMS key ARN and can call `DescribeKey`, `GetPublicKey`, and RS256 `Sign`.

PQCScan never reads, converts, wraps, imports, stores, logs, or receives the private-key body. Do not perform the import from this repository, a PQCScan container, or a PQCScan workload identity. Follow the approved external key-custody process and the official [AWS imported key material procedure](https://docs.aws.amazon.com/kms/latest/developerguide/importing-keys.html).

This removes the key from the running broker filesystem, but it is not equivalent to an AWS-generated private key. AWS requires durable external custody of imported key material so it can be reimported if deleted or unavailable. That escrow boundary, import ceremony, and destruction of temporary working copies require independent approval and retained evidence.

AWS also applies FIPS 186-5 prime-factor checks to imported RSA private keys. If a GitHub-generated key fails AWS import validation, do not transform or regenerate it inside PQCScan and do not weaken the check; select another approved sign-only vault/HSM provider compatible with the exact GitHub key.

## Template boundary

`cloudformation.yaml` creates one retained, single-Region, signing-only RSA KMS key with:

- exact, separate broker and key-importer role ARNs;
- `Origin: EXTERNAL`, `KeyUsage: SIGN_VERIFY`, and a closed RSA key-spec parameter;
- broker metadata access plus `kms:Sign` restricted to `DIGEST` and `RSASSA_PKCS1_V1_5_SHA_256`;
- importer access restricted to strong `RSA_AES_KEY_WRAP_SHA_256` with an RSA-4096 wrapping key plus import operations;
- no alias, IAM role, user, access key, secret, decryption, grant, or data-key authority; and
- retained deletion/replacement policies and a 30-day pending-deletion window.

CloudFormation creates the key in `PendingImport`; it cannot sign until the approved custodian completes a non-expiring import and verifies that the resulting public-key fingerprint matches the key registered by GitHub.

## Local validation

```bash
cfn-lint --format json --regions us-east-1 -t deploy/aws-kms-github-app/cloudformation.yaml
cfn-guard validate \
  --rules deploy/aws-kms-github-app/aws-kms-github-app.guard \
  --data deploy/aws-kms-github-app/cloudformation.yaml \
  --output-format json
go test ./deploy/aws-kms-github-app ./internal/keyprovider/awskmsapp ./internal/appsigning
```

These checks create no AWS resource and use no credential or private key.

## Review-first AWS validation

Use an approved non-production account and temporary administrator identity. Validate the exact template before creating a change set:

```bash
aws cloudformation validate-template \
  --region us-east-1 \
  --template-body file://deploy/aws-kms-github-app/cloudformation.yaml
```

A change set can validate the plan without executing it, but creating a CREATE-type change set leaves a stack in `REVIEW_IN_PROGRESS`. Do not create or execute one without an approved stack name, exact role ARNs, cost/change authorization, cleanup owner, and explicit approval.

## External import ceremony

The independent key custodian must:

1. Generate a new private key from the approved GitHub App settings and record its GitHub fingerprint.
2. Determine whether it is RSA-2048, RSA-3072, or RSA-4096 and create the CloudFormation stack with the matching `RSAKeySpec`.
3. Convert the key to the AWS-required PKCS#8 form only inside the approved custody environment.
4. Obtain import parameters using RSA-4096 and `RSA_AES_KEY_WRAP_SHA_256`, wrap the key, and import it with `KEY_MATERIAL_DOES_NOT_EXPIRE` according to AWS documentation.
5. Destroy temporary unwrapped/wrapped working copies under the approved media policy while preserving the separately approved durable escrow required by AWS.
6. Compare the KMS `GetPublicKey` fingerprint with GitHub, review CloudTrail import/signing events, then hand only the Region and immutable key ARN to the broker operator.

Never paste the private key, wrapping token, wrapped key body, JWT, signature, installation token, or AWS credentials into source control, tickets, chat, shell arguments, screenshots, reports, or qualification evidence.

## Broker configuration and live gate

Use `adapter: aws_kms_imported_rsa` as shown in `config/credential-broker.mtls.example.json` and `config/collector-broker.mtls.example.json`. Configuration also pins GitHub's base64 SHA-256 fingerprint of the DER SPKI public key. The adapter rejects fingerprint mismatch, aliases, AWS-generated origin, expiring imported material, disabled/pending/multi-Region keys, wrong usage/spec/algorithm/Region, substituted public metadata, invalid signatures, and development-key fallback.

After the import ceremony and temporary workload authentication are approved:

```bash
export PQC_AWS_REGION="us-east-1"
export PQC_AWS_KMS_GITHUB_APP_KEY_ARN="arn:aws:kms:us-east-1:111122223333:key/KEY_ID"
export PQC_GITHUB_APP_PUBLIC_KEY_SHA256="BASE64_SHA256_FINGERPRINT_FROM_GITHUB"
make test-aws-kms-app-live
```

The live gate signs one fixed digest and verifies the signature outside KMS. It emits no JWT, digest, signature, public key, provider response, token, credential, or private material and does not contact GitHub. Passing it qualifies only the KMS adapter path.

## Rotation and revocation

GitHub allows multiple App private keys for overlap. Rotate by generating a new GitHub key, creating a separate imported KMS key/stack, completing and qualifying a separate import, deploying the new immutable ARN, proving GitHub acceptance, and only then deleting the old GitHub key and disabling the old KMS key. Never retarget an alias or reuse a prior ARN. Emergency disablement or deletion of imported material must make broker signing fail closed with no file fallback.

Live GitHub token issuance, restricted KMS/GitHub egress, workload identity, CloudTrail correlation, imported-key recovery, rotation/revocation, outage/throttling, HA, cost, and independent approval remain production qualification work.
