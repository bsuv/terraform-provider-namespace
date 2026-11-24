terraform {
  required_providers {
    namespace = {
      source = "bsuv/namespace"
    }
  }
}

data "namespace_tenant_groups" "all" {}

output "tenant_group_names" {
  value = [for g in data.namespace_tenant_groups.all.tenant_groups : g.name]
}
