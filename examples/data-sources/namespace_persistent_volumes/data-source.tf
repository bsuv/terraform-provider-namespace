terraform {
  required_providers {
    namespace = {
      source = "bsuv/namespace"
    }
  }
}

data "namespace_persistent_volumes" "cache" {
  tag  = "ci-cache"
  site = "eu"
}

output "volume_ids" {
  value = [for v in data.namespace_persistent_volumes.cache.volumes : v.id]
}
