terraform {
  required_version = ">= 1.11.0"
  required_providers {
    namespace = {
      source = "bsuv/namespace"
    }
  }
}

# Manages per-queue Buildkite settings. Destroy resets settings to an empty configuration.
resource "namespace_buildkite_queue_settings" "ci" {
  queue_id          = "bkq_example123"
  egress_policy_tag = "restricted-egress"

  permissions = {
    permissions_type = "CUSTOM"
    workload_permissions = [
      {
        resource_type = "vault/object"
        resource_id   = "sec_otel_ingest_key"
        actions       = ["read"]
      }
    ]
  }

  open_telemetry_settings = {
    otlp_endpoint = "https://otel.example.internal:4317"
    otlp_protocol = "OTLP_PROTOCOL_GRPC"
    resource_attributes = {
      "service.name" = "buildkite-ci"
    }
    headers = [
      {
        name = "x-api-key"
        value_from = {
          from_secret_id = "sec_otel_ingest_key"
        }
      }
    ]
  }

  cache_volume_settings = {
    commit = "CACHE_VOLUME_COMMIT_DEFAULT"
  }
}
