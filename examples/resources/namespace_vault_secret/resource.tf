terraform {
  required_version = ">= 1.11.0"
  required_providers {
    namespace = {
      source = "bsuv/namespace"
    }
  }
}

variable "db_password" {
  type        = string
  description = "Plaintext Vault secret value supplied via write-only variable"
  sensitive   = true
  ephemeral   = true
}

# Manages a Namespace Vault secret using Terraform 1.11+ write-only attributes.
# Increment value_wo_version to rotate the secret in-place without storing value_wo in state.
resource "namespace_vault_secret" "api_key" {
  value_wo         = var.db_password
  value_wo_version = 1
  description      = "Database password for CI workloads"
  revealable       = true

  labels = {
    env = "production"
  }
}
