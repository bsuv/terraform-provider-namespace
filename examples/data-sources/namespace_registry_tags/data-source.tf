terraform {
  required_providers {
    namespace = {
      source = "bsuv/namespace"
    }
  }
}

data "namespace_registry_tags" "backend" {
  repository = "my-org/backend"
}

output "tag_names" {
  value = [for t in data.namespace_registry_tags.backend.tags : t.tag]
}
