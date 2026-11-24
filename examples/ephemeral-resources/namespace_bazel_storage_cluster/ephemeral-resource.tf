terraform {
  required_version = ">= 1.11.0"
  required_providers {
    namespace = {
      source = "bsuv/namespace"
    }
  }
}

# Note: Open invokes EnsureStorageCluster, which may create or reuse durable server-side
# Bazel storage infrastructure during plan/apply. Terraform does not own or destroy that infrastructure.
ephemeral "namespace_bazel_storage_cluster" "ci_storage" {
  key                     = "ci-storage"
  auth_mode               = "BAZEL_EXECUTION_AUTH_MODE_MTLS"
  access_mode             = "BAZEL_STORAGE_ACCESS_MODE_READ_WRITE"
  enable_remote_asset_api = true
}
