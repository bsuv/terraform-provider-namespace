terraform {
  required_providers {
    namespace = {
      source = "bsuv/namespace"
    }
  }
}

data "namespace_persistent_volume_snapshot" "latest" {
  id   = "snap_example123"
  tag  = "ci-cache"
  site = "eu"
}

output "snapshot_allocated_bytes" {
  value = data.namespace_persistent_volume_snapshot.latest.usage.allocated_bytes
}
