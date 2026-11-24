# Namespace Cloud Terraform Provider

[![Tests & Lint](https://github.com/bsuv/terraform-provider-namespace/actions/workflows/test.yml/badge.svg)](https://github.com/bsuv/terraform-provider-namespace/actions/workflows/test.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

The **Namespace Cloud Terraform Provider** manages Namespace Cloud runner profiles, Buildkite queue settings, IAM tenant groups, registry configuration, shared images, and write-only Vault secrets; it also exposes read-only service metadata/egress/storage/concurrency data sources and short-lived ephemeral credentials and Bazel/cache clusters. Cache and cluster ephemerals may ensure durable server-side infrastructure, but Terraform does not own or delete that infrastructure.

> [!IMPORTANT]
> This is a community-maintained provider published by `bsuv`. It is not an official Namespace Labs product and is not currently affiliated with or endorsed by Namespace Labs.

---

## Requirements

- [Terraform](https://www.terraform.io/downloads.html) `>= 1.11.0` (required for Ephemeral Resources and Write-Only attributes such as `value_wo`)
- [Go](https://go.dev/doc/install) `>= 1.26.11` (for building the provider from source)

---

## Installation

Declare the provider in your Terraform configuration:

```hcl
terraform {
  required_version = ">= 1.11.0"
  required_providers {
    namespace = {
      source  = "bsuv/namespace"
      version = "~> 0.1"
    }
  }
}
```

---

## Authentication & Configuration

The Namespace provider resolves credentials through a deterministic 7-tier precedence chain:

1. **Explicit Token**: `token` provider attribute
2. **Explicit Token File**: `token_file` provider attribute
3. **Explicit OIDC Exchange**: `oidc_token` + `tenant_id` provider attributes (missing half may fall back to `NSC_OIDC_TOKEN` / `NSC_TENANT_ID`; conflicts with `token`/`token_file` and partial pairs fail closed)
4. **Environment Variable**: `NSC_TOKEN`
5. **Environment File**: `NSC_TOKEN_FILE`
6. **Environment OIDC Exchange**: `NSC_OIDC_TOKEN` + `NSC_TENANT_ID` (conflicts with `NSC_TOKEN`/`NSC_TOKEN_FILE` and partial pairs fail closed)
7. **Provider-local Default Discovery**: `/var/run/nsc/token.json` on Unix (or `%NSC_METADATA_DIR%\token.json` / `%ProgramData%\Namespace\GuestAgent\metadata\token.json` on Windows), then `ns/token.json` beneath `os.UserConfigDir()`

Token files are re-read by the provider-local `LocalTokenSource`. Bearer tokens are used directly; session tokens (`st_`) are exchanged against `iam_endpoint` (`UserSessionsService`); keyless OIDC JWTs (`oidc_token` + `tenant_id`) are exchanged via an unauthenticated `TokenService.IssueTenantTokenWithOIDC` call against `iam_endpoint` and cached only in memory by `OIDCTokenSource`.

### Recommended: Terraform 1.11 Ephemeral Sensitive Variable

To pass a token or OIDC JWT directly without recording it in Terraform plan or state JSON, declare the variable as both `sensitive` and `ephemeral`:

```hcl
variable "namespace_token" {
  type        = string
  description = "Namespace Cloud Bearer Token"
  sensitive   = true
  ephemeral   = true
}

provider "namespace" {
  token = var.namespace_token
}
```

### Keyless CI OIDC Authentication

In CI pipelines (such as GitHub Actions or Buildkite) with an external OIDC JWT, configure `oidc_token` and `tenant_id` (or `NSC_OIDC_TOKEN` and `NSC_TENANT_ID`), which conflict with `token` / `token_file`:

```hcl
variable "ci_oidc_token" {
  type        = string
  description = "External CI OIDC JWT"
  sensitive   = true
  ephemeral   = true
}

provider "namespace" {
  oidc_token = var.ci_oidc_token
  tenant_id  = "tenant_example_01"
}
```

### Multi-Region Compute Aliasing

Namespace Cloud separates global services (runner profiles, Buildkite queue settings, Egress policies, Registry, Vault, Bazel clusters, and Caches), IAM services, and regional compute services (compute concurrency, persistent volumes & snapshots, cache volume summaries, network configuration, and builders). Each provider instance binds to a single regional compute endpoint. To query compute services across multiple regions, use provider aliases:

```hcl
# Default provider for global resources
provider "namespace" {
  token = var.namespace_token
}

# European compute region
provider "namespace" {
  alias            = "eu"
  token            = var.namespace_token
  compute_endpoint = "https://eu.compute.namespaceapis.com:443"
}

# US compute region
provider "namespace" {
  alias            = "us"
  token            = var.namespace_token
  compute_endpoint = "https://us.compute.namespaceapis.com:443"
}
```

---

## Supported Provider Surface

### Managed Resources (7)
| Resource | Description |
|---|---|
| [`namespace_github_runner_profile`](docs/resources/github_runner_profile.md) | GitHub Actions self-hosted runner profile with custom vCPU/RAM shapes, OS images, and caching |
| [`namespace_buildkite_queue_settings`](docs/resources/buildkite_queue_settings.md) | Per-queue Buildkite settings (permissions, egress policy tag, OpenTelemetry export, cache commit policy; resets on destroy, supports import) |
| [`namespace_tenant_group`](docs/resources/tenant_group.md) | IAM tenant group for federated access control and membership grouping |
| [`namespace_registry_shared_image`](docs/resources/registry_shared_image.md) | Container registry image sharing across tenant boundaries |
| [`namespace_registry_default_policy`](docs/resources/registry_default_policy.md) | Tenant-wide container image expiration and retention policy |
| [`namespace_registry_repository_policy`](docs/resources/registry_repository_policy.md) | Per-repository container image retention policy override |
| [`namespace_vault_secret`](docs/resources/vault_secret.md) | Write-only (`value_wo` + `value_wo_version`) Vault secret lifecycle using metadata-only `ListObjects` reads and `if_version_matches` concurrency |

### Ephemeral Resources (11, Terraform 1.11+)
| Resource | Description |
|---|---|
| [`namespace_tenant_token`](docs/ephemeral-resources/tenant_token.md) | Short-lived bearer token scoped to specific tenants and policies (partner credentials) |
| [`namespace_oidc_tenant_token`](docs/ephemeral-resources/oidc_tenant_token.md) | Exchange an external OIDC JWT for a short-lived tenant bearer token (cross-tenant CI workflows) |
| [`namespace_id_token`](docs/ephemeral-resources/id_token.md) | OIDC ID token for cloud federation (AWS STS, GCP Workload Identity, HashiCorp Vault) |
| [`namespace_client_certificate`](docs/ephemeral-resources/client_certificate.md) | Short-lived mTLS client certificate and private key (trusted-authority JWT) |
| [`namespace_tenant_client_certificate`](docs/ephemeral-resources/tenant_client_certificate.md) | Exchange standard tenant credentials and a public key for an ephemeral mTLS client certificate |
| [`namespace_vault_secret`](docs/ephemeral-resources/vault_secret.md) | Read a revealable Vault secret value in-memory without persisting plaintext to state |
| [`namespace_bazel_cache`](docs/ephemeral-resources/bazel_cache.md) | Remote Bazel build cache endpoint and mTLS authentication |
| [`namespace_bazel_cluster`](docs/ephemeral-resources/bazel_cluster.md) | Ensure a Bazel RBE & storage cluster and return endpoints and recommended Bazel flags |
| [`namespace_bazel_storage_cluster`](docs/ephemeral-resources/bazel_storage_cluster.md) | Ensure a Bazel remote storage cluster and return storage/BES endpoints and upload flags |
| [`namespace_gradle_cache`](docs/ephemeral-resources/gradle_cache.md) | Remote Gradle build cache endpoint and basic auth credentials |
| [`namespace_http_cache`](docs/ephemeral-resources/http_cache.md) | Generic HTTP remote cache endpoint and basic auth credentials |

### Data Sources (26)
| Data Source | Description |
|---|---|
| [`namespace_github_runner_profile`](docs/data-sources/github_runner_profile.md) | Look up a runner profile by ID or tag |
| [`namespace_github_runner_profiles`](docs/data-sources/github_runner_profiles.md) | List all configured runner profiles |
| [`namespace_github_base_images`](docs/data-sources/github_base_images.md) | Query available base OS images |
| [`namespace_buildkite_queue`](docs/data-sources/buildkite_queue.md) | Look up a Buildkite queue and its settings by `queue_id` |
| [`namespace_buildkite_queues`](docs/data-sources/buildkite_queues.md) | List all Buildkite queues sorted deterministically by ID |
| [`namespace_egress_policy`](docs/data-sources/egress_policy.md) | Look up a network egress policy by `tag` |
| [`namespace_egress_policies`](docs/data-sources/egress_policies.md) | List all network egress policies sorted by `tag` |
| [`namespace_tenant_group`](docs/data-sources/tenant_group.md) | Query IAM tenant group metadata and members |
| [`namespace_tenant_groups`](docs/data-sources/tenant_groups.md) | List all IAM tenant groups (partner credentials) |
| [`namespace_tenant_members`](docs/data-sources/tenant_members.md) | List members of the authenticated tenant |
| [`namespace_revokable_tokens`](docs/data-sources/revokable_tokens.md) | Paginated metadata-only inventory of revokable IAM tokens (`tok_*`, never bearer secrets) |
| [`namespace_compute_concurrency`](docs/data-sources/compute_concurrency.md) | Query workspace concurrency pools, active usage, and limits (note: pools can overlap and should not be summed) |
| [`namespace_cache_volume_summary`](docs/data-sources/cache_volume_summary.md) | Query storage volume utilization and metrics for a tag |
| [`namespace_cache_volume_summaries`](docs/data-sources/cache_volume_summaries.md) | List all cache volume tag summaries |
| [`namespace_persistent_volume`](docs/data-sources/persistent_volume.md) | Describe a persistent volume by ID or tag |
| [`namespace_persistent_volumes`](docs/data-sources/persistent_volumes.md) | Paginated list of persistent volumes with optional `tag` and `site` filters |
| [`namespace_persistent_volume_snapshots`](docs/data-sources/persistent_volume_snapshots.md) | List persistent volume snapshots with optional `id`, `tag`, and `site` filters |
| [`namespace_persistent_volume_snapshot`](docs/data-sources/persistent_volume_snapshot.md) | Describe a persistent volume snapshot and its page/block usage |
| [`namespace_builder_configuration`](docs/data-sources/builder_configuration.md) | Query remote builder cluster capacity and endpoint |
| [`namespace_builder_usage`](docs/data-sources/builder_usage.md) | Query build compute usage statistics over time |
| [`namespace_network_configuration`](docs/data-sources/network_configuration.md) | Query regional network routing and egress CIDRs |
| [`namespace_registry_image`](docs/data-sources/registry_image.md) | Get container image digest and metadata |
| [`namespace_registry_images`](docs/data-sources/registry_images.md) | List container images in a repository |
| [`namespace_registry_repositories`](docs/data-sources/registry_repositories.md) | Paginated list of container registry repositories |
| [`namespace_registry_tags`](docs/data-sources/registry_tags.md) | Paginated list of container registry tags and image metadata for a repository |
| [`namespace_vault_secret_metadata`](docs/data-sources/vault_secret_metadata.md) | Query Vault secret version and metadata (without disclosing secret values) |

---

## Security & State Responsibility

- **Ephemeral Credentials & Write-Only Secrets**: Short-lived tokens, keys, certificates, revealable Vault values, and cache passwords use Terraform Ephemeral Resources, and `namespace_vault_secret` uses Terraform 1.11+ `WriteOnly: true` (`value_wo`), so plaintext values are omitted from Terraform state and saved plan data. Operators must still protect HCL literals, variable files, environment variables, process memory, shell history, external consumers, and CI output.
- **State Backend Encryption**: Managed resource attributes (such as tags, shapes, queue settings, and secret metadata) are stored in Terraform state. Always configure an encrypted remote backend (e.g. S3 + KMS, GCS + CMEK, Terraform Cloud) with strict access controls, audit logging, object versioning, and retention policies.
- **Provider Log Redaction**: Provider diagnostics and configured gRPC debug logs redact recognized authorization headers, bearer tokens, `oidc_token` / `NSC_OIDC_TOKEN`, Vault secret payloads (`CreateObject`, `UpdateObject`, `DescribeObject`), private keys, certificates, and passwords. This does not sanitize output produced outside the provider boundary.

See [SECURITY.md](SECURITY.md) for full security details and vulnerability reporting procedures.

---

## Development & Testing

### Running Unit & Contract Tests

```bash
go test -v -race -count=1 ./...
go vet ./...
```

### Running Acceptance Tests

Acceptance tests execute against live Namespace Cloud APIs. They require a dedicated test tenant and valid credentials:

```bash
export TF_ACC=1
export NSC_TOKEN="nsct_..."
go test -v -count=1 -timeout 120m ./internal/provider/... -run '^TestAcc'
```

The full suite also requires the dedicated-tenant guard, partner/trusted-authority credentials, and deterministic fixture variables documented in [TEST_READY.md](TEST_READY.md) and [docs/release_checklist.md](docs/release_checklist.md). A local run without the protected workflow's immutable provenance is not release evidence.

### Documentation Generation

Documentation is generated using `tfplugindocs`:

```bash
go run github.com/hashicorp/terraform-plugin-docs/cmd/tfplugindocs generate --provider-name namespace --rendered-provider-name "Namespace Cloud"
go run github.com/hashicorp/terraform-plugin-docs/cmd/tfplugindocs validate --provider-name namespace
```

---

## License

This project is licensed under the [Apache License, Version 2.0](LICENSE).
