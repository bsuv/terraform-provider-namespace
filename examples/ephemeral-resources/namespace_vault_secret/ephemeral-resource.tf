terraform {
  required_version = ">= 1.11.0"
  required_providers {
    namespace = {
      source = "bsuv/namespace"
    }
  }
}

# Reads a revealable Vault secret in-memory only without persisting its plaintext value to state.
ephemeral "namespace_vault_secret" "api_key" {
  object_id = "sec_example123"
}
