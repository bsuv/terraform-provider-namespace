terraform {
  required_version = ">= 1.11.0"
  required_providers {
    namespace = {
      source = "bsuv/namespace"
    }
  }
}

variable "ci_oidc_token" {
  type        = string
  description = "External OIDC JWT used for cross-tenant token exchange"
  sensitive   = true
  ephemeral   = true
}

ephemeral "namespace_oidc_tenant_token" "cross_tenant" {
  tenant_id     = "tenant_example_02"
  oidc_token    = var.ci_oidc_token
  duration_secs = 900
}
