terraform {
  required_providers {
    namespace = {
      source = "bsuv/namespace"
    }
  }
}

data "namespace_egress_policy" "restricted" {
  tag = "restricted-egress"
}

output "egress_mode" {
  value = data.namespace_egress_policy.restricted.spec.mode
}
