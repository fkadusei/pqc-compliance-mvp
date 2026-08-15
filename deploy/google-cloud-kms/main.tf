terraform {
  required_version = ">= 1.8.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 7.40"
    }
  }
}

provider "google" {
  project = var.project_id
  region  = var.location
}

resource "google_project_service" "cloud_kms" {
  project            = var.project_id
  service            = "cloudkms.googleapis.com"
  disable_on_destroy = false
}

resource "google_kms_key_ring" "result_signing" {
  project  = var.project_id
  name     = var.key_ring_name
  location = var.location

  depends_on = [google_project_service.cloud_kms]
}

resource "google_kms_crypto_key" "ml_dsa_65" {
  name                       = "pqcscan-result-ml-dsa-65"
  key_ring                   = google_kms_key_ring.result_signing.id
  purpose                    = "ASYMMETRIC_SIGN"
  destroy_scheduled_duration = "2592000s"

  version_template {
    algorithm        = "PQ_SIGN_ML_DSA_65_EXTERNAL_MU"
    protection_level = var.protection_level
  }

  labels = {
    pqcscan_purpose   = "worker-result-signing-qualification"
    pqcscan_algorithm = "ml-dsa-65"
  }

  lifecycle {
    prevent_destroy = true
  }
}

resource "google_kms_crypto_key" "ed25519" {
  name                       = "pqcscan-result-ed25519"
  key_ring                   = google_kms_key_ring.result_signing.id
  purpose                    = "ASYMMETRIC_SIGN"
  destroy_scheduled_duration = "2592000s"

  version_template {
    algorithm        = "EC_SIGN_ED25519"
    protection_level = var.protection_level
  }

  labels = {
    pqcscan_purpose   = "worker-result-signing-qualification"
    pqcscan_algorithm = "ed25519"
  }

  lifecycle {
    prevent_destroy = true
  }
}

# The worker can inspect only the two assigned keys and use them only for
# public-key retrieval and signing. Key administration is intentionally absent.
resource "google_project_iam_custom_role" "worker_result_signer" {
  project     = var.project_id
  role_id     = var.worker_role_id
  title       = "PQCScan Worker Result Signer"
  description = "Minimum Cloud KMS operations required by the PQCScan result-signing adapter"
  stage       = "GA"
  permissions = [
    "cloudkms.cryptoKeys.get",
    "cloudkms.cryptoKeyVersions.get",
    "cloudkms.cryptoKeyVersions.viewPublicKey",
    "cloudkms.cryptoKeyVersions.useToSign",
  ]
}

resource "google_kms_crypto_key_iam_member" "ml_dsa_65_worker" {
  crypto_key_id = google_kms_crypto_key.ml_dsa_65.id
  role          = google_project_iam_custom_role.worker_result_signer.id
  member        = "serviceAccount:${var.worker_service_account_email}"
}

resource "google_kms_crypto_key_iam_member" "ed25519_worker" {
  crypto_key_id = google_kms_crypto_key.ed25519.id
  role          = google_project_iam_custom_role.worker_result_signer.id
  member        = "serviceAccount:${var.worker_service_account_email}"
}
