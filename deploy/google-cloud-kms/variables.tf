variable "project_id" {
  description = "Authorized non-production Google Cloud project for qualification"
  type        = string

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{4,28}[a-z0-9]$", var.project_id))
    error_message = "project_id must be a valid Google Cloud project ID."
  }
}

variable "location" {
  description = "Approved Cloud KMS location"
  type        = string
  default     = "us-east1"

  validation {
    condition     = can(regex("^[a-z0-9-]{2,32}$", var.location))
    error_message = "location must be a bounded Google Cloud location name."
  }
}

variable "key_ring_name" {
  description = "Dedicated result-signing key ring"
  type        = string
  default     = "pqcscan-results-qualification"
}

variable "protection_level" {
  description = "SOFTWARE for low-cost qualification or HSM for HSM-backed qualification"
  type        = string
  default     = "SOFTWARE"

  validation {
    condition     = contains(["SOFTWARE", "HSM"], var.protection_level)
    error_message = "This qualification module supports only SOFTWARE or HSM."
  }
}

variable "worker_service_account_email" {
  description = "Existing workload-identity service account allowed to inspect and sign with both keys"
  type        = string

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{4,28}[a-z0-9]@[a-z][a-z0-9-]{4,28}[a-z0-9]\\.iam\\.gserviceaccount\\.com$", var.worker_service_account_email))
    error_message = "worker_service_account_email must be an exact Google service-account email."
  }
}

variable "worker_role_id" {
  description = "Project custom-role ID used only by the result-signing worker"
  type        = string
  default     = "pqcscanWorkerResultSigner"

  validation {
    condition     = can(regex("^[A-Za-z0-9_.]{3,64}$", var.worker_role_id))
    error_message = "worker_role_id must be a valid bounded custom-role ID."
  }
}
