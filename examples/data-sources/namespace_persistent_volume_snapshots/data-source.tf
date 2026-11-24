terraform {
  required_providers {
    namespace = {
      source = "bsuv/namespace"
    }
  }
}

data "namespace_persistent_volume_snapshots" "cache" {
  tag  = "ci-cache"
  site = "eu"
}

output "snapshot_ids" {
  value = [for s in data.namespace_persistent_volume_snapshots.cache.snapshots : s.id]
}
