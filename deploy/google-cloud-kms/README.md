# Google Cloud KMS qualification resources

This Terraform module provisions two protected asymmetric-signing keys in an explicitly authorized non-production Google Cloud project:

- `PQ_SIGN_ML_DSA_65_EXTERNAL_MU`;
- `EC_SIGN_ED25519`.

Both keys are provider-generated, signing-only, protected against Terraform destruction, and created with a 30-day scheduled-destruction period. The existing worker service account receives a custom role containing exactly `cloudkms.cryptoKeys.get`, `cloudkms.cryptoKeyVersions.get`, `cloudkms.cryptoKeyVersions.viewPublicKey`, and `cloudkms.cryptoKeyVersions.useToSign`, granted separately on the two keys. It receives no create, import, update, destroy, decrypt, or IAM-management authority. This module never creates or exports a service-account key.

## Prerequisites

- Terraform 1.8 or newer.
- A dedicated, approved non-production Google Cloud project with billing enabled.
- An existing worker service account authenticated through an approved workload-identity mechanism.
- Temporary administrator credentials authorized to enable Cloud KMS, create the qualification resources and custom role, and grant the two key-level bindings.
- Approval for Cloud KMS or Cloud HSM cost, region, quota, logging, and retention implications.

## Validate and deploy

From the repository root:

```bash
cd deploy/google-cloud-kms
cp terraform.tfvars.example terraform.tfvars
```

Replace every example value. Use `SOFTWARE` for a lower-cost semantic qualification or `HSM` for an explicitly approved HSM qualification. Then review the exact plan before applying it:

```bash
terraform init
terraform fmt -check
terraform validate
terraform plan -out=pqcscan-kms-qualification.tfplan
terraform apply pqcscan-kms-qualification.tfplan
```

Do not commit `terraform.tfvars`, plan files, state, credentials, or generated provider files. Use a protected remote state backend in a shared environment.

## Run the explicit live gate

Keep the worker on Application Default Credentials backed by workload identity; do not download a service-account key. Export only the immutable public resource names and expected protection level:

```bash
export PQC_GOOGLE_KMS_ML_DSA_65_KEY_VERSION="$(terraform output -raw ml_dsa_65_key_version)"
export PQC_GOOGLE_KMS_ED25519_KEY_VERSION="$(terraform output -raw ed25519_key_version)"
export PQC_GOOGLE_KMS_PROTECTION_LEVEL="$(terraform output -raw protection_level)"

cd ../..
make test-google-cloud-kms-live
```

The opt-in test applies all production metadata and integrity checks, signs one lease-bound result with both key versions, and verifies the hybrid submission locally. Ordinary tests and CI make no Google Cloud calls.

## Cleanup warning

`prevent_destroy` intentionally blocks accidental removal. Key rings cannot be deleted, and removing a CryptoKey from Terraform state is not equivalent to a reviewed cryptographic retirement. An authorized key administrator must preserve registered public keys and audit evidence, revoke the runner registration, disable versions, observe legal and recovery requirements, and separately approve scheduled destruction. Verification authority may need to outlive the worker and the scanned asset.
