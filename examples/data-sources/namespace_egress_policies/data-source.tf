terraform {
  required_providers {
    namespace = {
      source = "bsuv/namespace"
    }
  }
}

data "namespace_egress_policies" "all" {}

output "egress_policy_tags" {
  value = [for p in data.namespace_egress_policies.all.policies : p.tag]
}
