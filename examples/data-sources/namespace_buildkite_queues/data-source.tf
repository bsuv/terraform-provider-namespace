terraform {
  required_providers {
    namespace = {
      source = "bsuv/namespace"
    }
  }
}

data "namespace_buildkite_queues" "all" {}

output "queue_ids" {
  value = [for q in data.namespace_buildkite_queues.all.queues : q.queue_id]
}
