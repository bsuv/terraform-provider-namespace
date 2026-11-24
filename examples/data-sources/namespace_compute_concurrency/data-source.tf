terraform {
  required_providers {
    namespace = {
      source = "bsuv/namespace"
    }
  }
}

# Note: Concurrency pools can overlap across platforms/workloads and should NOT be summed.
data "namespace_compute_concurrency" "workspace" {}

output "concurrency_pools" {
  value = data.namespace_compute_concurrency.workspace.pools
}
