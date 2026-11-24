terraform {
  required_version = ">= 1.11.0"
  required_providers {
    namespace = {
      source = "bsuv/namespace"
    }
  }
}

# Note: Open invokes EnsureCluster, which may create or reuse durable server-side Bazel
# cluster infrastructure during plan/apply. Terraform does not own or destroy that infrastructure.
ephemeral "namespace_bazel_cluster" "ci" {
  key                     = "ci"
  auth_mode               = "BAZEL_EXECUTION_AUTH_MODE_MTLS"
  enable_remote_asset_api = true
}
