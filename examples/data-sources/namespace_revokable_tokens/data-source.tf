terraform {
  required_providers {
    namespace = {
      source = "bsuv/namespace"
    }
  }
}

# Metadata-only audit inventory of revokable tokens (tok_*); never exposes bearer secrets.
data "namespace_revokable_tokens" "active" {
  include_revoked = false
}

output "token_ids" {
  value = [for t in data.namespace_revokable_tokens.active.tokens : t.token_id]
}
