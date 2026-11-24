terraform {
  required_providers {
    namespace = {
      source = "bsuv/namespace"
    }
  }
}

data "namespace_cache_volume_summaries" "all" {}

output "cache_volume_tags" {
  value = [for s in data.namespace_cache_volume_summaries.all.summaries : s.tag]
}
