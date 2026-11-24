terraform {
  required_version = ">= 1.11.0"
  required_providers {
    namespace = {
      source = "bsuv/namespace"
    }
  }
}

variable "client_public_key_pem" {
  type        = string
  description = "PEM-encoded public key to exchange for a short-lived tenant client certificate"
}

ephemeral "namespace_tenant_client_certificate" "workload_cert" {
  public_key_pem = var.client_public_key_pem

  permissions = [
    {
      resource_type = "vault/object"
      resource_id   = "sec_example123"
      actions       = ["read"]
    }
  ]
}
