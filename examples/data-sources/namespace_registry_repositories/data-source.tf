terraform {
  required_providers {
    namespace = {
      source = "bsuv/namespace"
    }
  }
}

data "namespace_registry_repositories" "all" {}

output "repository_names" {
  value = [for r in data.namespace_registry_repositories.all.repositories : r.name]
}
