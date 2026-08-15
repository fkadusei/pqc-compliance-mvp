output "ml_dsa_65_key_version" {
  description = "Immutable key version for PQC_GOOGLE_KMS_ML_DSA_65_KEY_VERSION"
  value       = "${google_kms_crypto_key.ml_dsa_65.id}/cryptoKeyVersions/1"
}

output "ed25519_key_version" {
  description = "Immutable key version for PQC_GOOGLE_KMS_ED25519_KEY_VERSION"
  value       = "${google_kms_crypto_key.ed25519.id}/cryptoKeyVersions/1"
}

output "protection_level" {
  description = "Expected value for PQC_GOOGLE_KMS_PROTECTION_LEVEL"
  value       = var.protection_level
}
