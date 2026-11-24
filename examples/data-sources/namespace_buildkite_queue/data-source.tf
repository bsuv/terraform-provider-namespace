terraform {
  required_providers {
    namespace = {
      source = "bsuv/namespace"
    }
  }
}

data "namespace_buildkite_queue" "ci" {
  queue_id = "bkq_example123"
}

output "queue_name" {
  value = data.namespace_buildkite_queue.ci.queue_name
}
