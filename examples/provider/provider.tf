terraform {
  required_version = ">= 1.11.0"
  required_providers {
    namespace = {
      source  = "bsuv/namespace"
      version = "~> 0.1"
    }
  }
}

# Example 1: Direct token authentication via ephemeral sensitive variable
variable "namespace_token" {
  type        = string
  description = "Namespace Cloud Bearer Token"
  sensitive   = true
  ephemeral   = true
}

# Example 2: External CI OIDC JWT for keyless authentication
variable "ci_oidc_token" {
  type        = string
  description = "External OIDC JWT for keyless Namespace tenant token exchange"
  sensitive   = true
  ephemeral   = true
}

# Primary global/default provider instance
provider "namespace" {
  token = var.namespace_token
}

# Aliased provider for keyless OIDC authentication (conflicts with token/token_file)
provider "namespace" {
  alias      = "oidc"
  oidc_token = var.ci_oidc_token
  tenant_id  = "tenant_example_01"
}

# Aliased provider for EU regional compute endpoint
provider "namespace" {
  alias            = "eu"
  token            = var.namespace_token
  compute_endpoint = "https://eu.compute.namespaceapis.com:443"
}

# Aliased provider for US regional compute endpoint
provider "namespace" {
  alias            = "us"
  token            = var.namespace_token
  compute_endpoint = "https://us.compute.namespaceapis.com:443"
}
