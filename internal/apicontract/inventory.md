# Namespace Cloud gRPC API Surface Catalog & Terraform Object Inventory

- **Specification Revision:** 2026-11-06
- **Protobuf Package Base:** `buf.build/gen/go/namespace/cloud/protocolbuffers/go@v1.36.12-20261106090801-6db93b78d1d9.2`
- **gRPC Stubs Package Base:** `buf.build/gen/go/namespace/cloud/grpc/go@v1.6.2-20261106090801-6db93b78d1d9.1`
- **Client Auth & Transport:** In-tree `internal/client` (Go stdlib + `google.golang.org/grpc`)
- **Terraform Plugin Framework:** `v1.19.0`
- **Go Baseline:** `1.26.11`

---

## 0. Provider Configuration & OIDC Authentication Contract

- **Schema Attributes (`internal/provider/provider.go`):**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `token` | String | Optional, Sensitive | `NonEmptyString()`, `ConflictsWith("token_file", "oidc_token", "tenant_id")` |
  | `token_file` | String | Optional | `NonEmptyString()`, `ConflictsWith("token", "oidc_token", "tenant_id")` |
  | `oidc_token` | String | Optional, Sensitive | `NonEmptyString()`, `ConflictsWith("token", "token_file")` |
  | `tenant_id` | String | Optional | `NonEmptyString()`, `ConflictsWith("token", "token_file")` |
  | `global_endpoint` | String | Optional | `ValidEndpoint()` |
  | `iam_endpoint` | String | Optional | `ValidEndpoint()` |
  | `compute_endpoint` | String | Optional | `ValidEndpoint()` |
- **Precedence Chain (`internal/client/auth.go` `ResolveTokenSource`):**
  1. HCL `token` (`StaticTokenSource` or `SessionTokenSource` if `st_`).
  2. HCL `token_file` (`LocalTokenSource`).
  3. HCL `oidc_token` / `tenant_id` (missing half may fall back to `NSC_OIDC_TOKEN` / `NSC_TENANT_ID`; partial pair or HCL conflict with `token`/`token_file` fails closed).
  4. `NSC_TOKEN` environment variable.
  5. `NSC_TOKEN_FILE` environment variable.
  6. `NSC_OIDC_TOKEN` + `NSC_TENANT_ID` environment variables (partial pair or env conflict with `NSC_TOKEN`/`NSC_TOKEN_FILE` fails closed).
  7. Provider-local default credential discovery (`/var/run/nsc/token.json` on Unix or `%NSC_METADATA_DIR%\token.json` / `%ProgramData%\Namespace\GuestAgent\metadata\token.json` on Windows, then `os.UserConfigDir()/ns/token.json`).
- **OIDC Exchange RPC:** `namespace.cloud.iam.v1beta.TokenService/IssueTenantTokenWithOIDC` over `UnauthenticatedIAMConn` (`token == nil`, `ExecuteTokenIssuance`: 30s deadline, 1 attempt). `OIDCTokenSource` caches the returned tenant bearer token in memory and refreshes via `now().Add(minDuration).Before(cachedExpiry)`.

---

## 1. Managed Resources

### 1.1 `resource "namespace_github_runner_profile"`
- **Milestone:** Phase 1
- **gRPC Service:** `namespace.cloud.github.v1beta.ProfileService` (`githubv1betagrpc.ProfileServiceClient`)
- **RPC Methods:**
  - Create: `CreateProfile(CreateProfileRequest) returns (CreateProfileResponse)`
  - Read: `ListProfiles(Empty) returns (ListProfilesResponse)` (client-side matching by stable `profile_id`)
  - Update: `UpdateProfile(UpdateProfileRequest) returns (UpdateProfileResponse)`
  - Delete: `DeleteProfile(DeleteProfileRequest) returns (Empty)`
- **Endpoint Class:** Global (`https://global.namespaceapis.com:443`)
- **Credential Class:** Tenant Bearer Token (`nsct_...`, `nsrt_...`)
- **Minimum Permissions:** `{"github/runner-profile", "manage"}`
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `id` | String | Computed | `UseStateForUnknown()`, maps server `profile_id` |
  | `profile_id` | String | Computed | `UseStateForUnknown()`, server stable ID |
  | `version` | Int64 | Computed | Tracks `update_version` |
  | `created_at` | String | Computed | `UseStateForUnknown()`, RFC3339 timestamp |
  | `updated_at` | String | Computed | RFC3339 timestamp |
  | `tag` | String | Required | Non-empty string; unique within workspace |
  | `os` | String | Required | Base image label (e.g. `ubuntu-24.04`, `macos-15`) |
  | `description` | String | Optional, Computed | UTF-8 description string |
  | `emoji` | String | Optional, Computed | Display icon string |
  | `swap_size_mb` | Int64 | Optional, Computed | `AtLeast(0)`, `Between(0, math.MaxInt32)` |
  | `builder_mode` | String | Optional, Computed | `OneOf("BUILDER_MODE_UNSPECIFIED", "USE_REMOTE_BUILDER", "USE_LOCAL_CACHE", "NO_CACHING")` |
  | `access_level` | String | Optional, Computed | `OneOf("ACCESS_LEVEL_UNSPECIFIED", "ACCESS_LEVEL_PERMISSIVE", "ACCESS_LEVEL_LIMITED", "ACCESS_LEVEL_RESTRICTED", "ACCESS_LEVEL_CUSTOM")` |
  | `custom_permissions` | List Nested | Optional | Granular IAM permissions (`iamv1beta.Permission`) |
  | `custom_permissions.*.resource_type` | String | Required | `NonEmptyString()` (e.g. `vault/object`, `cache/bazel`) |
  | `custom_permissions.*.resource_id` | String | Required | Resource identifier scope (empty string or specific resource ID) |
  | `custom_permissions.*.actions` | List(String) | Required | Allowed action verbs for `resource_type` |
  | `experimental_features` | List(String) | Optional, Computed | Preserved in configuration order |
  | `instance_shape` | Single Nested | Optional, Computed | Compute sizing block |
  | `instance_shape.virtual_cpu` | Int64 | Optional, Computed | `Between(1, math.MaxInt32)` |
  | `instance_shape.memory_megabytes` | Int64 | Optional, Computed | `Between(1, math.MaxInt32)` |
  | `instance_shape.machine_arch` | String | Optional, Computed | `OneOf("amd64", "arm64", "")` |
  | `instance_shape.os` | String | Optional, Computed | `OneOf("linux", "macos", "windows", "")` |
  | `instance_shape.selectors` | List Nested | Optional, Computed | Labels preserved in configuration order |
  | `cache_volume_settings` | List Nested | Optional, Computed | Cache volume attachments preserved positionally in configuration order |
  | `cache_volume_settings.*.volume_size_gb` | Int64 | Required | `Between(1, math.MaxInt32)` |
  | `cache_volume_settings.*.volume_reserved_size_gb` | Int64 | Optional, Computed | `Between(0, math.MaxInt32)`, must be `< volume_size_gb` |
  | `cache_volume_settings.*.bundled_container_cache` | Bool | Optional, Computed | Boolean flag |
  | `cache_volume_settings.*.bundled_buildkit_cache` | Bool | Optional, Computed | Boolean flag |
  | `cache_volume_settings.*.bundled_git_mirror` | Bool | Optional, Computed | Boolean flag |
  | `cache_volume_settings.*.bundled_runner_tools_cache` | Bool | Optional, Computed | Boolean flag |
  | `cache_volume_settings.*.bundled_runner_actions_cache` | Bool | Optional, Computed | Boolean flag |
  | `cache_volume_settings.*.allow_commit_from_branch` | List(String) | Optional, Computed | Preserved in configuration order |
  | `custom_runner_image_spec` | Single Nested | Optional | Customization container spec; at least one of ubuntu/docker spec required if block present |
  | `custom_runner_image_spec.ubuntu_spec.apt_package` | List(String) | Required | List of apt packages |
  | `custom_runner_image_spec.docker_spec.dockerfile_content` | String | Required | Inline Dockerfile |
  | `network_policy` | Single Nested | Optional, Computed | Egress rules |
  | `network_policy.egress` | String | Required | `OneOf("EGRESS_POLICY_UNKNOWN", "EGRESS_POLICY_NONE", "EGRESS_POLICY_DOMAIN_ALLOW_LIST", "EGRESS_POLICY_TAG")` |
  | `network_policy.egress_domain_allow_list` | List(String) | Optional, Computed | Allowed domains; only valid with `EGRESS_POLICY_DOMAIN_ALLOW_LIST` |
  | `network_policy.advisory` | Bool | Optional, Computed | Advisory flag; only valid with `EGRESS_POLICY_DOMAIN_ALLOW_LIST` |
  | `network_policy.egress_policy_tag` | String | Optional, Computed | Policy tag; only valid with `EGRESS_POLICY_TAG` |
  | `custom_runner_images` | List Nested | Computed | Flattened status list sorted by `image_ref` |
- **Schema Version:** `1` (`UpgradeState` v0 -> v1 state migration supported)
- **Stable Identity:** `profile_id`.
- **Custom-image product contract:** Omitting `custom_runner_image_spec` models neither customization; a present block requires at least one child and permits Ubuntu-only, Docker-only, or both because the pinned generated fields are independent. `TestAccRunnerProfile_CustomImageCombinations` exercises all four cases against the live service, and the release report fails closed if that protected test is absent, skipped, or rejected.
- **Import Support:** Supported by `profile_id` or unique single-match `tag` (state is rewritten to stable `profile_id`).
- **Replacement Boundaries:** Changing `profile_id` forces replace; spec edits update in-place.
- **Pagination & Ordering:** Unpaginated `ListProfiles`; deterministically sorted.
- **NotFound Semantics:** Read NotFound -> remove from state; Delete NotFound -> success.
- **Concurrency Behavior:** `UpdateProfile` sends `update_version`. On `FailedPrecondition`, returns diagnostic advising `terraform refresh`.
- **Deadline / Retry Class:** Read: 30s deadline, 15s per attempt, at most 4 attempts. Mutating: 60s, 1 attempt (fail-fast).

---

### 1.2 `resource "namespace_tenant_group"`
- **Milestone:** Phase 2
- **gRPC Service:** `namespace.cloud.iam.v1beta.TenantService` (`iamv1betagrpc.TenantServiceClient`)
- **RPC Methods:**
  - Create: `DescribeTenantGroup` (preflight collision check) then `EnsureTenantGroup(EnsureTenantGroupRequest) returns (TenantGroupResponse)`
  - Read: `DescribeTenantGroup(TenantGroupReference) returns (DescribeTenantGroupResponse)`
  - Update: `EnsureTenantGroup(EnsureTenantGroupRequest) returns (TenantGroupResponse)`
  - Delete: `DeleteTenantGroup(TenantGroupReference) returns (Empty)`
- **Endpoint Class:** IAM (`https://iam.namespaceapis.com:443`)
- **Credential Class:** Partner Token
- **Minimum Permissions:** `{"iam/tenant-group", "manage"}`
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `id` | String | Computed | `UseStateForUnknown()`, matches `name` |
  | `name` | String | Required | `RequiresReplace()`, unique partner-scoped group identifier |
  | `policies` | List Nested | Optional, Computed | Key-value policy configuration; preserved in configuration/server order |
  | `policies.*.policy` | String | Required | Policy identifier string |
  | `policies.*.value` | String | Required | JSON/protobuf serialized policy value |
  | `enrolled_tenant_ids` | List(String) | Computed | Sorted deterministically |
- **Stable Identity:** `name` (Partner-scoped).
- **Import Support:** `terraform import namespace_tenant_group.name <group-name>`.
- **Preflight Collision Check:** Create calls `DescribeTenantGroup` first. If group exists, fails with diagnostic instructing `terraform import` (no silent adoption).
- **Active Enrolled Guard:** Deleting group with enrolled tenants returns `FailedPrecondition`; diagnostic instructs user to unenrol tenants.
- **Deadline / Retry Class:** Read: 30s deadline, at most 4 attempts. Mutating: 60s, 1 attempt (fail-fast).

---

### 1.3 `resource "namespace_registry_shared_image"`
- **Milestone:** Phase 2
- **gRPC Service:** `namespace.cloud.registry.v1beta.ContainerRegistryService` (`registryv1betagrpc.ContainerRegistryServiceClient`)
- **RPC Methods:**
  - Create: `ShareImage(ShareImageRequest) returns (SharedImage)`
  - Read: `ListSharedImages(ListSharedImagesRequest) returns (ListSharedImagesResponse)` (client-side matching by stable `id`)
  - Delete: `UnshareImage(UnshareImageRequest) returns (Empty)`
- **Endpoint Class:** Global (`https://global.namespaceapis.com:443`)
- **Credential Class:** Tenant Bearer Token
- **Minimum Permissions:** `{"containerregistry/repository", "share"}` (Create/Delete: `ShareImage`/`UnshareImage`), `{"containerregistry/repository", "list"}` (Read: `ListSharedImages`)
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `id` | String | Computed | `UseStateForUnknown()`, server share ID |
  | `repository` | String | Required | `RequiresReplace()`, source image repository |
  | `digest` | String | Required | `RequiresReplace()`, sha256 image digest |
  | `visibility` | String | Required | `RequiresReplace()`, `OneOf("PUBLIC", "PARTNER")` |
  | `expires_at` | String | Optional, Computed | `RequiresReplace()`, `ValidRFC3339()` |
  | `suffix` | String | Optional, Computed | `RequiresReplace()`, access ref suffix |
  | `image_ref` | String | Computed | Public access URL (e.g. `public.nscr.io/{id}/{suffix}`) |
  | `shared_repository` | String | Computed | Returned shared repository |
  | `shared_digest` | String | Computed | Returned shared digest |
- **Stable Identity:** Server-assigned `id`.
- **Import Support:** Deliberately unsupported (API does not return source repository; import cannot round-trip).
- **Replacement Boundaries:** All inputs are `RequiresReplace()`.
- **NotFound Semantics:** Read NotFound (expired or deleted) -> remove from state. Delete NotFound -> success.
- **Deadline / Retry Class:** Read: 30s, at most 4 attempts. Mutating: 60s, 1 attempt (fail-fast).

---

### 1.4 `resource "namespace_registry_default_policy"`
- **Milestone:** Phase 2
- **gRPC Service:** `namespace.cloud.registry.v1beta.ContainerRegistryService`
- **RPC Methods:**
  - Read: `GetDefaultPolicy(Empty) returns (GetDefaultPolicyResponse)`
  - Create/Update: `UpdateDefaultPolicy(UpdateDefaultPolicyRequest) returns (Empty)`
- **Endpoint Class:** Global
- **Credential Class:** Tenant Bearer Token
- **Minimum Permissions:** `{"containerregistry/repository", "configure"}` (Mutating: `UpdateDefaultPolicy`), `{"containerregistry/repository", "list"}` (Read: `GetDefaultPolicy`)
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `id` | String | Computed | `UseStateForUnknown()`, fixed singleton ID `"default"` |
  | `revision` | Int64 | Computed | Optimistic concurrency revision |
  | `default_expiration` | String | Optional, Computed | Duration string, `DurationAtLeast(4h)` |
  | `expiration_enforcement` | String | Required | `OneOf("EXPIRATION_ENFORCEMENT_ENFORCE", "EXPIRATION_ENFORCEMENT_DO_NOT_ENFORCE")` |
- **Cross-Field Validation:** When `expiration_enforcement == "EXPIRATION_ENFORCEMENT_ENFORCE"`, `default_expiration` is required and must be >= 4h.
- **Destroy Semantics:** Resets policy to neutral configuration (`default_expiration = nil`, `expiration_enforcement = DO_NOT_ENFORCE`) and reads back to verify neutral state before removing state.
- **Import Support:** `terraform import namespace_registry_default_policy.name default`.
- **Deadline / Retry Class:** Read: 30s, at most 4 attempts. Mutating: 60s, 1 attempt (fail-fast).

---

### 1.5 `resource "namespace_registry_repository_policy"`
- **Milestone:** Phase 2
- **gRPC Service:** `namespace.cloud.registry.v1beta.ContainerRegistryService`
- **RPC Methods:**
  - Read: `GetRepositoryPolicy(GetRepositoryPolicyRequest) returns (GetRepositoryPolicyResponse)`
  - Create/Update: `UpdateRepositoryPolicy(UpdateRepositoryPolicyRequest) returns (Empty)`
- **Endpoint Class:** Global
- **Credential Class:** Tenant Bearer Token
- **Minimum Permissions:** `{"containerregistry/repository", "configure"}` (Mutating: `UpdateRepositoryPolicy`), `{"containerregistry/repository", "list"}` (Read: `GetRepositoryPolicy`)
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `id` | String | Computed | `UseStateForUnknown()`, matches `repository` |
  | `repository` | String | Required | `RequiresReplace()`, repository name |
  | `revision` | Int64 | Computed | Optimistic concurrency revision |
  | `expiration` | String | Optional, Computed | Duration string, `DurationAtLeast(4h)` |
  | `expiration_enforcement` | String | Required | `OneOf("EXPIRATION_ENFORCEMENT_ENFORCE", "EXPIRATION_ENFORCEMENT_DO_NOT_ENFORCE")` |
- **Cross-Field Validation:** When `expiration_enforcement == "EXPIRATION_ENFORCEMENT_ENFORCE"`, `expiration` is required and must be >= 4h.
- **Destroy Semantics:** Resets repository override (`expiration = nil`, `expiration_enforcement = EXPIRATION_ENFORCEMENT_UNKNOWN`), reverting repository to default policy, and reads back to verify reset before removing state.
- **Import Support:** `terraform import namespace_registry_repository_policy.name <repository>`.
- **Deadline / Retry Class:** Read: 30s, at most 4 attempts. Mutating: 60s, 1 attempt (fail-fast).

---

### 1.6 `resource "namespace_buildkite_queue_settings"`
- **Milestone:** M2 / M7
- **gRPC Service:** `namespace.cloud.buildkite.QueueService` (`buildkitegrpc.QueueServiceClient`)
- **RPC Methods:**
  - Create / Update: `UpdateQueue(UpdateQueueRequest) returns (UpdateQueueResponse)` (Create pre-checks `GetQueue` to verify queue exists)
  - Read: `GetQueue(GetQueueRequest) returns (GetQueueResponse)`
  - Delete: `GetQueue` (NotFound -> success) then `UpdateQueue` with empty `&buildkite.QueueSettings{}` + post-update `GetQueue` verification
- **Endpoint Class:** Global (`https://global.namespaceapis.com:443`)
- **Credential Class:** Tenant Bearer Token (`{"buildkite/queue", "manage"}` / `{"buildkite/queue", "read"}`)
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `id` | String | Computed | `UseStateForUnknown()`, matches `queue_id` |
  | `queue_id` | String | Required | `RequiresReplace()`, `NonEmptyString()` |
  | `egress_policy_tag` | String | Optional | `NonEmptyString()` |
  | `permissions` | Single Nested | Optional | Workload permissions block |
  | `permissions.permissions_type` | String | Required | `OneOf("DEFAULT", "CUSTOM")` |
  | `permissions.workload_permissions` | List Nested | Optional | Permitted only when `permissions_type == "CUSTOM"` (`resource_type` Required, `resource_id` Optional, `actions` Required List(String)) |
  | `open_telemetry_settings` | Single Nested | Optional | OTel export settings |
  | `open_telemetry_settings.otlp_endpoint` | String | Required | `NonEmptyString()` |
  | `open_telemetry_settings.otlp_protocol` | String | Optional, Computed | Default `"OTLP_PROTOCOL_GRPC"`, `OneOf("OTLP_PROTOCOL_GRPC", "OTLP_PROTOCOL_HTTP_PROTOBUF")` |
  | `open_telemetry_settings.resource_attributes` | Map(String) | Optional | Non-null string map |
  | `open_telemetry_settings.headers` | List Nested | Optional | `name` Required, `value` Optional Sensitive, `value_from` Single Nested (`static` Optional Sensitive, `from_secret_id` Optional); exactly one of `value`/`value_from` (`static`/`from_secret_id`) |
  | `cache_volume_settings` | Single Nested | Optional | Cache volume commit settings |
  | `cache_volume_settings.commit` | String | Required | `OneOf("CACHE_VOLUME_COMMIT_DEFAULT", "CACHE_VOLUME_COMMIT_NEVER")` |
- **Stable Identity & Import:** `queue_id`; `terraform import namespace_buildkite_queue_settings.name <queue_id>`.
- **NotFound Semantics:** Create/Update NotFound -> error; Read NotFound -> remove from state; Delete NotFound -> success.
- **Deadline / Retry Class:** Read: 30s, at most 4 attempts. Mutating: 60s, 1 attempt (fail-fast).

---

### 1.7 `resource "namespace_vault_secret"`
- **Milestone:** M4 / M7
- **gRPC Service:** `namespace.cloud.vault.v1beta.VaultService` (`vaultv1betagrpc.VaultServiceClient` via `SecretLifecycleClient`)
- **RPC Methods:**
  - Create: `CreateObject(CreateObjectRequest) returns (VaultObjectMetadata)`
  - Read: `ListObjects(ListObjectsRequest) returns (ListObjectsResponse)` (metadata-only; NEVER calls `DescribeObject`)
  - Update: `UpdateObject(UpdateObjectRequest) returns (VaultObjectMetadata)` (sends `if_version_matches`)
  - Delete: `DeleteObject(DeleteObjectRequest) returns (Empty)` (sends `if_version_matches`)
- **Endpoint Class:** Global (`https://global.namespaceapis.com:443`)
- **Credential Class:** Tenant Bearer Token (`{"vault/object", "manage"}` / `{"vault/object", "read"}`)
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `id` | String | Computed | `UseStateForUnknown()`, matches `object_id` |
  | `object_id` | String | Computed | `UseStateForUnknown()`, server object ID |
  | `value_wo` | String | Optional, Sensitive, **WriteOnly** | `NonEmptyString()`; read from `req.Config` only, stored as null in plan/state |
  | `value_wo_version` | Int64 | Optional | `Int64AtLeast(1)`; changing triggers in-place rotation |
  | `description` | String | Optional | `RequiresReplace()` |
  | `revealable` | Bool | Optional, Computed | Default `false`, `RequiresReplace()` (`ListObjects` omits `revealable`, so imported state defaults to `false`) |
  | `labels` | Map(String) | Optional | `RequiresReplace()`, key `<=63` bytes (`^[a-z]([a-z0-9-.]*[a-z0-9])?$`), value `<=255` bytes, total `<=4096` bytes |
  | `version` | String | Computed | Opaque server version for optimistic concurrency |
  | `created_at` | String | Computed | `UseStateForUnknown()`, RFC3339 timestamp |
- **Stable Identity & Import:** `object_id`; `terraform import namespace_vault_secret.name <object_id>`.
- **Concurrency & NotFound Semantics:** `UpdateObject`/`DeleteObject` pass `if_version_matches`; `FailedPrecondition` surfaces concurrency conflict diagnostic. Read/Delete NotFound (or soft-deleted) -> remove from state / succeed.
- **Deadline / Retry Class:** Read: 30s, at most 4 attempts. Mutating: 60s, 1 attempt (fail-fast).

---

## 2. Ephemeral Resources

### 2.1 `ephemeral "namespace_tenant_token"`
- **Milestone:** Phase 3
- **gRPC Service:** `namespace.cloud.iam.v1beta.TokenService` (`iamv1betagrpc.TokenServiceClient`)
- **RPC Method:** `IssueTenantToken(IssueTenantTokenRequest) returns (IssueTenantTokenResponse)`
- **Endpoint Class:** IAM (`https://iam.namespaceapis.com:443`)
- **Credential Class:** Partner Token (`{"iam/tenant-token", "issue"}`)
- **Lifecycle / Contract:** `Open` only. Ephemeral credentials exist only in-memory during Terraform runs and are not stored in state. `Renew`, `Close`, state persistence, and `import` are deliberately unsupported.
- **Deadline / Retry Class:** Mutating: 30s deadline, 1 attempt (fail-fast).
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `tenant_id` | String | Required | Non-empty string, target tenant identifier |
  | `actor_id` | String | Required | Non-empty string, requesting actor identity |
  | `duration_secs` | Int64 | Optional | `AtLeast(1)`, token validity duration in seconds |
  | `policies` | List Nested | Optional | Scoped token policies |
  | `policies.*.policy_type` | String | Required | Non-empty string policy type |
  | `policies.*.value` | String | Required | Serialized policy value string |
  | `access` | Single Nested | Optional | Granular access policy configuration |
  | `access.grants` | List Nested | Required | List of permission grants |
  | `access.grants.*.resource_type` | String | Required | Non-empty resource type identifier |
  | `access.grants.*.resource_id` | String | Required | Target resource identifier |
  | `access.grants.*.actions` | List(String) | Required | List of allowed action strings |
  | `bearer_token` | String | Computed, Sensitive | Issued short-lived bearer token |

---

### 2.2 `ephemeral "namespace_id_token"`
- **Milestone:** Phase 3
- **gRPC Service:** `namespace.cloud.iam.v1beta.TokenService` (`iamv1betagrpc.TokenServiceClient`)
- **RPC Method:** `IssueIdToken(IssueIdTokenRequest) returns (IssueIdTokenResponse)`
- **Endpoint Class:** IAM (`https://iam.namespaceapis.com:443`)
- **Credential Class:** Tenant Bearer Token (`{"federation", "issue_federation"}`)
- **Lifecycle / Contract:** `Open` only. Ephemeral credentials exist only in-memory during Terraform runs and are not stored in state. `Renew`, `Close`, state persistence, and `import` are deliberately unsupported.
- **Deadline / Retry Class:** Mutating: 30s deadline, 1 attempt (fail-fast).
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `audience` | String | Required | Non-empty recipient audience URI / identifier |
  | `id_token` | String | Computed, Sensitive | Issued short-lived signed OIDC ID token |

---

### 2.3 `ephemeral "namespace_client_certificate"`
- **Milestone:** Phase 3
- **gRPC Service:** `namespace.cloud.iam.v1beta.TenantService` (`iamv1betagrpc.TenantServiceClient`)
- **RPC Method:** `IssueTenantClientCertificate(IssueTenantClientCertificateRequest) returns (IssueTenantClientCertificateResponse)`
- **Endpoint Class:** IAM (`https://iam.namespaceapis.com:443`)
- **Credential Class:** Trusted Authority Signed JWT (`{"iam/client-certificate", "issue"}`)
- **Lifecycle / Contract:** `Open` only. If `public_key_pem` is provided by caller, server signs it and `private_key_pem` remains null. If omitted, server generates a key pair and returns both certificate and private key.
- **Deadline / Retry Class:** Mutating: 30s deadline, 1 attempt (fail-fast).
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `tenant_id` | String | Required | Non-empty string, target tenant identifier |
  | `actor_id` | String | Required | Non-empty string, requesting actor identity |
  | `duration_secs` | Int64 | Optional | `AtLeast(1)`, certificate validity duration in seconds |
  | `public_key_pem` | String | Optional | PEM-encoded public key |
  | `policies` | List Nested | Optional | Scoped token policies |
  | `policies.*.policy_type` | String | Required | Non-empty string policy type |
  | `policies.*.value` | String | Required | Serialized policy value string |
  | `access` | Single Nested | Optional | Granular access policy configuration |
  | `access.grants` | List Nested | Required | List of permission grants |
  | `access.grants.*.resource_type` | String | Required | Non-empty resource type identifier |
  | `access.grants.*.resource_id` | String | Required | Target resource identifier |
  | `access.grants.*.actions` | List(String) | Required | List of allowed action strings |
  | `client_certificate_pem` | String | Computed, Sensitive | Issued PEM-encoded client certificate |
  | `private_key_pem` | String | Computed, Sensitive | Issued PEM-encoded private key (null if `public_key_pem` provided) |

---

### 2.4 `ephemeral "namespace_bazel_cache"`
- **Milestone:** Phase 3
- **gRPC Service:** `namespace.cloud.integrations.bazel.v1beta.BazelCacheService` (`bazelv1betagrpc.BazelCacheServiceClient`)
- **RPC Method:** `EnsureBazelCache(EnsureBazelCacheRequest) returns (EnsureBazelCacheResponse)`
- **Endpoint Class:** Global (`https://global.namespaceapis.com:443`)
- **Credential Class:** Tenant Bearer Token (`{"cache/bazel", "ensure"}`)
- **Lifecycle / Contract:** `Open` only. Note: Opening invokes an `EnsureBazelCache` RPC that may create or reuse durable server-side cache infrastructure. Terraform does not manage cache persistence or deletion.
- **Deadline / Retry Class:** Mutating: 60s deadline, 1 attempt (fail-fast).
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `key` | String | Required | `OneOf("ci", "workstation")` |
  | `version` | Int64 | Optional | Protocol version |
  | `site` | String | Optional | Site/region placement hint |
  | `enable_remote_asset_api` | Bool | Optional | Remote asset API support flag |
  | `experimental_direct_mtls` | Bool | Optional | Direct mTLS connection mode flag |
  | `experimental_cache_name` | String | Optional | Explicit cache namespace identifier |
  | `cache_endpoint` | String | Computed | Primary Bazel remote cache endpoint (gRPC/mTLS) |
  | `https_mtls_cache_endpoint` | String | Computed | HTTPS mTLS cache endpoint |
  | `https_cache_endpoint` | String | Computed | HTTPS cache endpoint |
  | `server_ca_pem` | String | Computed | PEM-encoded server CA certificate |
  | `client_cert_pem` | String | Computed, Sensitive | PEM-encoded client certificate |
  | `client_key_pem` | String | Computed, Sensitive | PEM-encoded private key |
  | `expires_at` | String | Computed | RFC3339 timestamp when mTLS credentials expire |
  | `credential_helper_domains` | List(String) | Computed | Domains supported by credential helper |
  | `build_event_endpoint` | String | Computed | Build Event Protocol (BES) streaming endpoint |
  | `remote_asset_endpoint` | String | Computed | Remote Asset API endpoint |
  | `use_workload_mtls` | Bool | Computed | Workload identity mTLS flag |

---

### 2.5 `ephemeral "namespace_gradle_cache"`
- **Milestone:** Phase 3
- **gRPC Service:** `namespace.cloud.integrations.gradle.v1beta.GradleCacheService` (`gradlev1betagrpc.GradleCacheServiceClient`)
- **RPC Method:** `EnsureGradleCache(EnsureGradleCacheRequest) returns (EnsureGradleCacheResponse)`
- **Endpoint Class:** Global (`https://global.namespaceapis.com:443`)
- **Credential Class:** Tenant Bearer Token (`{"cache/gradle", "ensure"}`)
- **Lifecycle / Contract:** `Open` only. Note: Opening invokes an `EnsureGradleCache` RPC that may create or reuse durable server-side cache infrastructure.
- **Deadline / Retry Class:** Mutating: 60s deadline, 1 attempt (fail-fast).
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `name` | String | Required | Non-empty cache name identifier |
  | `site` | String | Optional, Computed | Site/region placement hint |
  | `cache_endpoint_url` | String | Computed | HTTP(S) build cache URL |
  | `username` | String | Computed, Sensitive | HTTP Basic Auth username |
  | `password` | String | Computed, Sensitive | HTTP Basic Auth password |
  | `expires_at` | String | Computed | RFC3339 timestamp when credentials expire |

---

### 2.6 `ephemeral "namespace_http_cache"`
- **Milestone:** Phase 3
- **gRPC Service:** `namespace.cloud.integrations.httpcache.v1beta.HttpCacheService` (`httpcachev1betagrpc.HttpCacheServiceClient`)
- **RPC Method:** `EnsureHttpCache(EnsureHttpCacheRequest) returns (EnsureHttpCacheResponse)`
- **Endpoint Class:** Global (`https://global.namespaceapis.com:443`)
- **Credential Class:** Tenant Bearer Token (`{"cache/httpcache", "ensure"}`)
- **Lifecycle / Contract:** `Open` only. Note: Opening invokes an `EnsureHttpCache` RPC that may create or reuse durable server-side cache infrastructure.
- **Deadline / Retry Class:** Mutating: 60s deadline, 1 attempt (fail-fast).
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `name` | String | Required | Non-empty cache name identifier |
  | `site` | String | Optional, Computed | Site/region placement hint |
  | `cache_endpoint_url` | String | Computed | HTTP(S) cache URL |
  | `username` | String | Computed, Sensitive | HTTP Basic Auth username |
  | `password` | String | Computed, Sensitive | HTTP Basic Auth password |
  | `expires_at` | String | Computed | RFC3339 timestamp when credentials expire |

---

### 2.7 `ephemeral "namespace_tenant_client_certificate"`
- **Milestone:** M3 / M7
- **gRPC Service:** `namespace.cloud.iam.v1beta.TenantService` (`iamv1betagrpc.TenantServiceClient`)
- **RPC Method:** `ExchangeTenantTokenForClientCert(ExchangeTenantTokenForClientCertRequest) returns (ExchangeTenantTokenForClientCertResponse)`
- **Endpoint Class:** IAM (`https://iam.namespaceapis.com:443`)
- **Credential Class:** Tenant Bearer Token (`nsct_...`, `nsrt_...`)
- **Lifecycle / Contract:** `Open` only. Exchanges caller's tenant credentials for an ephemeral client certificate for the supplied public key without writing to state.
- **Deadline / Retry Class:** Issuance: 30s deadline, 1 attempt (fail-fast).
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `public_key_pem` | String | Required | `NonEmptyString()`, PEM-encoded public key |
  | `permissions` | List Nested | Optional | Optional narrower permissions (`resource_type` Required `NonEmptyString()`, `resource_id` Required, `actions` Required List(String)) |
  | `client_certificate_pem` | String | Computed, Sensitive | Issued PEM-encoded client certificate |

---

### 2.8 `ephemeral "namespace_oidc_tenant_token"`
- **Milestone:** M3 / M7
- **gRPC Service:** `namespace.cloud.iam.v1beta.TokenService` (`iamv1betagrpc.TokenServiceClient` via `UnauthenticatedTokenClient`)
- **RPC Method:** `IssueTenantTokenWithOIDC(IssueTenantTokenWithOIDCRequest) returns (IssueTenantTokenResponse)`
- **Endpoint Class:** IAM (`https://iam.namespaceapis.com:443`)
- **Credential Class:** Unauthenticated IAM call carrying caller `oidc_token`
- **Lifecycle / Contract:** `Open` only. Enables cross-tenant OIDC exchange without persisting either input JWT or returned bearer token.
- **Deadline / Retry Class:** Issuance: 30s deadline, 1 attempt (fail-fast).
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `tenant_id` | String | Required | `NonEmptyString()` |
  | `oidc_token` | String | Required, Sensitive | `NonEmptyString()` |
  | `duration_secs` | Int64 | Optional | `Int64Between(1, 315576000000)` |
  | `bearer_token` | String | Computed, Sensitive | Exchanged short-lived tenant bearer token |

---

### 2.9 `ephemeral "namespace_vault_secret"`
- **Milestone:** M4 / M7
- **gRPC Service:** `namespace.cloud.vault.v1beta.VaultService` (`vaultv1betagrpc.VaultServiceClient` via `SecretRevealClient`)
- **RPC Method:** `DescribeObject(DescribeObjectRequest) returns (DescribeObjectResponse)`
- **Endpoint Class:** Global (`https://global.namespaceapis.com:443`)
- **Credential Class:** Tenant Bearer Token (`{"vault/object", "read"}` + reveal permission)
- **Lifecycle / Contract:** `Open` only. Reveals plaintext value in-memory only for objects created with `revealable = true`; rejects soft-deleted or non-revealable secrets.
- **Deadline / Retry Class:** Read: 30s deadline, 15s per attempt, at most 4 attempts.
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `object_id` | String | Required | `NonEmptyString()` |
  | `value` | String | Computed, Sensitive | Plaintext secret value (ephemeral only) |
  | `description` | String | Computed | Human-readable description |
  | `version` | String | Computed | Opaque version identifier |
  | `created_at` | String | Computed | RFC3339 creation timestamp |
  | `deleted_at` | String | Computed | RFC3339 deletion timestamp, if present |
  | `labels` | Map(String) | Computed | Key-value labels |

---

### 2.10 `ephemeral "namespace_bazel_cluster"`
- **Milestone:** M5 / M7
- **gRPC Service:** `namespace.cloud.integrations.bazel.v1beta.BazelService` (`bazelv1betagrpc.BazelServiceClient`)
- **RPC Method:** `EnsureCluster(EnsureClusterRequest) returns (EnsureClusterResponse)`
- **Endpoint Class:** Global (`https://global.namespaceapis.com:443`)
- **Credential Class:** Tenant Bearer Token
- **Lifecycle / Contract:** `Open` only (defers if inputs are unknown). `EnsureCluster` may create or reuse durable server-side cluster infrastructure; Terraform does not manage destruction.
- **Deadline / Retry Class:** Mutating: 60s deadline, 1 attempt (fail-fast).
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `key` | String | Optional | RFC 1123 label (`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`) |
  | `auth_mode` | String | Optional | `OneOf("BAZEL_EXECUTION_AUTH_MODE_UNSPECIFIED", "BAZEL_EXECUTION_AUTH_MODE_MTLS", "BAZEL_EXECUTION_AUTH_MODE_STATIC")` |
  | `enable_remote_asset_api` | Bool | Optional | Remote asset API toggle |
  | `scheduler_endpoint` | String | Computed | Remote execution scheduler endpoint |
  | `storage_endpoint` | String | Computed | Remote cache/CAS storage endpoint |
  | `recommended_bazel_jobs` | Int64 | Computed | Recommended `--jobs` value |
  | `recommended_bazel_remote_timeout_seconds` | Int64 | Computed | Recommended `--remote_timeout` in seconds |
  | `recommended_bazel_remote_local_fallback` | Bool | Computed | Recommended `--remote_local_fallback` flag |
  | `recommended_bazel_remote_download_outputs` | String | Computed | Recommended `--remote_download_outputs` mode |
  | `build_event_endpoint` | String | Computed | BES gRPC endpoint |
  | `credential_helper_domains` | List(String) | Computed | Credential helper domains |
  | `remote_asset_endpoint` | String | Computed | Remote asset API endpoint |
  | `build_event_results_url` | String | Computed | Build event results base URL |

---

### 2.11 `ephemeral "namespace_bazel_storage_cluster"`
- **Milestone:** M5 / M7
- **gRPC Service:** `namespace.cloud.integrations.bazel.v1beta.BazelService` (`bazelv1betagrpc.BazelServiceClient`)
- **RPC Method:** `EnsureStorageCluster(EnsureStorageClusterRequest) returns (EnsureStorageClusterResponse)`
- **Endpoint Class:** Global (`https://global.namespaceapis.com:443`)
- **Credential Class:** Tenant Bearer Token
- **Lifecycle / Contract:** `Open` only (defers if inputs are unknown). `EnsureStorageCluster` may create or reuse durable server-side storage infrastructure.
- **Deadline / Retry Class:** Mutating: 60s deadline, 1 attempt (fail-fast).
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `key` | String | Optional | RFC 1123 label (`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`) |
  | `auth_mode` | String | Optional | `OneOf("BAZEL_EXECUTION_AUTH_MODE_UNSPECIFIED", "BAZEL_EXECUTION_AUTH_MODE_MTLS", "BAZEL_EXECUTION_AUTH_MODE_STATIC")` |
  | `access_mode` | String | Optional | `OneOf("BAZEL_STORAGE_ACCESS_MODE_UNSPECIFIED", "BAZEL_STORAGE_ACCESS_MODE_READ_ONLY", "BAZEL_STORAGE_ACCESS_MODE_READ_WRITE")` |
  | `enable_remote_asset_api` | Bool | Optional | Remote asset API toggle |
  | `storage_endpoint` | String | Computed | Storage endpoint |
  | `remote_asset_endpoint` | String | Computed | Remote asset API endpoint |
  | `recommended_bazel_remote_upload_local_results` | Bool | Computed | Recommended `--remote_upload_local_results` flag |
  | `build_event_endpoint` | String | Computed | BES gRPC endpoint |
  | `build_event_results_url` | String | Computed | Build event results base URL |

---

## 3. Data Sources

### 3.1 `data "namespace_github_runner_profile"`
- **Milestone:** Phase 1
- **gRPC Service:** `namespace.cloud.github.v1beta.ProfileService` (`githubv1betagrpc.ProfileServiceClient`)
- **RPC Method:** `ListProfiles(Empty) returns (ListProfilesResponse)`
- **Endpoint Class:** Global (`https://global.namespaceapis.com:443`)
- **Credential Class:** Tenant Bearer Token (`{"github/runner-profile", "read"}`)
- **Lookup Semantics:** Exactly one of `profile_id` or `tag` must be specified. Returns error diagnostic if zero or multiple matches found.
- **Deadline / Retry Class:** Read: 30s deadline, at most 4 attempts with exponential backoff.
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `id` | String | Computed | Stable identifier matching `profile_id` |
  | `profile_id` | String | Optional, Computed | `ExactlyOneOf("profile_id", "tag")` |
  | `tag` | String | Optional, Computed | `ExactlyOneOf("profile_id", "tag")` |
  | `version` | Int64 | Computed | Optimistic concurrency revision number |
  | `created_at` | String | Computed | RFC3339Nano creation timestamp |
  | `updated_at` | String | Computed | RFC3339Nano update timestamp |
  | `os` | String | Computed | Operating system label |
  | `description` | String | Computed | Profile description |
  | `emoji` | String | Computed | Profile emoji |
  | `swap_size_mb` | Int64 | Computed | Swap size in megabytes |
  | `builder_mode` | String | Computed | Builder caching mode |
  | `access_level` | String | Computed | Workload access level (including `ACCESS_LEVEL_CUSTOM`) |
  | `custom_permissions` | List Nested | Computed | Granular IAM permissions (`iamv1beta.Permission`) |
  | `custom_permissions.*.resource_type` | String | Computed | Resource type identifier |
  | `custom_permissions.*.resource_id` | String | Computed | Resource identifier scope |
  | `custom_permissions.*.actions` | List(String) | Computed | Allowed action verbs |
  | `experimental_features` | List(String) | Computed | Experimental feature flags |
  | `instance_shape` | Single Nested | Computed | Instance compute sizing |
  | `instance_shape.virtual_cpu` | Int64 | Computed | Virtual CPU count |
  | `instance_shape.memory_megabytes` | Int64 | Computed | Memory in megabytes |
  | `instance_shape.machine_arch` | String | Computed | Machine architecture (`amd64`, `arm64`) |
  | `instance_shape.os` | String | Computed | OS family (`linux`, `macos`, `windows`) |
  | `instance_shape.selectors` | List Nested | Computed | Node selectors |
  | `cache_volume_settings` | List Nested | Computed | Attached cache volume configurations |
  | `custom_runner_image_spec` | Single Nested | Computed | Custom runner container image spec |
  | `network_policy` | Single Nested | Computed | Egress network policy configuration |
  | `custom_runner_images` | List Nested | Computed | Flattened built custom images |

---

### 3.2 `data "namespace_github_runner_profiles"`
- **Milestone:** Phase 1
- **gRPC Service:** `namespace.cloud.github.v1beta.ProfileService`
- **RPC Method:** `ListProfiles(Empty) returns (ListProfilesResponse)`
- **Endpoint Class:** Global
- **Credential Class:** Tenant Bearer Token (`{"github/runner-profile", "read"}`)
- **Ordering:** Deterministically sorted by `profile_id`.
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `id` | String | Computed | Fixed constant identifier |
  | `profiles` | List Nested | Computed | List of runner profiles in workspace sorted by `profile_id` (includes `access_level` with `ACCESS_LEVEL_CUSTOM`, `custom_permissions`, `instance_shape.os` supporting `linux`/`macos`/`windows`) |

---

### 3.3 `data "namespace_github_base_images"`
- **Milestone:** Phase 1
- **gRPC Service:** `namespace.cloud.github.v1beta.ImageService` (`githubv1betagrpc.ImageServiceClient`)
- **RPC Method:** `ListBaseImages(ListBaseImagesRequest) returns (ListBaseImagesResponse)`
- **Endpoint Class:** Global
- **Credential Class:** Tenant Bearer Token
- **API Mapping:** `labels` filter maps to `stdlib.StringMatcher{Values: labels, Op: stdlib.StringMatcher_IS_ANY_OF}`. `release_stages` maps to protobuf enum `ReleaseStage`.
- **Ordering:** Deterministically sorted by `label`.
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `id` | String | Computed | Data source identifier |
  | `labels` | List(String) | Optional | Filter by runner labels (maps to `IS_ANY_OF`) |
  | `release_stages` | List(String) | Optional | Filter by release stages (`STAGE_UNKNOWN`, `PRODUCTION`, `CANARY`) |
  | `images` | List Nested | Computed | Matching base images sorted by `label` |
  | `images.*.label` | String | Computed | Runs-on label (e.g. `ubuntu-24.04`) |
  | `images.*.image_ref` | String | Computed | Canonical container image reference |
  | `images.*.title` | String | Computed | Human-readable title |
  | `images.*.spec` | Single Nested | Computed | Base image detailed specification |
  | `images.*.spec.id` | String | Computed | Base image unique ID |
  | `images.*.spec.os` | String | Computed | OS family (`linux`, `macos`, `windows`) |
  | `images.*.spec.os_name` | String | Computed | Human-friendly OS name |
  | `images.*.spec.os_version` | String | Computed | OS version string |
  | `images.*.spec.os_build` | String | Computed | OS build identifier |
  | `images.*.spec.description` | String | Computed | Base image description |
  | `images.*.spec.release_stage` | String | Computed | Release stage |
  | `images.*.spec.packages` | List Nested | Computed | Pre-installed package metadata (`name`, `type`, `version`, `build`, `is_default`) sorted by `name`, `version`, `build`, `type` |

---

### 3.4 `data "namespace_tenant_group"`
- **Milestone:** Phase 2
- **gRPC Service:** `namespace.cloud.iam.v1beta.TenantService` (`iamv1betagrpc.TenantServiceClient`)
- **RPC Method:** `DescribeTenantGroup(TenantGroupReference) returns (DescribeTenantGroupResponse)`
- **Endpoint Class:** IAM (`https://iam.namespaceapis.com:443`)
- **Credential Class:** Partner Token (`{"iam/tenant-group", "read"}`)
- **Ordering:** `enrolled_tenant_ids`, `policies`, and `versions` are sorted deterministically.
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `id` | String | Computed | Matches `name` |
  | `name` | String | Required | Non-empty tenant group name |
  | `policies` | List Nested | Computed | Active policies attached to group |
  | `policies.*.policy` | String | Computed | Fully qualified policy identifier type |
  | `policies.*.value` | String | Computed | Policy configuration value |
  | `enrolled_tenant_ids` | List(String) | Computed | Sorted list of enrolled tenant IDs |
  | `versions` | List Nested | Computed | Historical policy versions |
  | `versions.*.policy` | String | Computed | Policy identifier type |
  | `versions.*.value` | String | Computed | Policy configuration value |

---

### 3.5 `data "namespace_tenant_members"`
- **Milestone:** Phase 2
- **gRPC Service:** `namespace.cloud.iam.v1beta.TenantMembershipService` (`iamv1betagrpc.TenantMembershipServiceClient`)
- **RPC Method:** `ListTenantMembers(Empty) returns (ListTenantMembersResponse)`
- **Endpoint Class:** IAM
- **Credential Class:** Tenant Bearer Token (`{"tenant/member", "list"}`)
- **Ordering:** Sorted deterministically by `user_id`.
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `id` | String | Computed | Fixed constant identifier |
  | `members` | List Nested | Computed | List of tenant members sorted by `user_id` |
  | `members.*.user_id` | String | Computed | Opaque user ID |
  | `members.*.first_name` | String | Computed | User's first name |
  | `members.*.last_name` | String | Computed | User's last name |
  | `members.*.email` | String | Computed | User's email address |
  | `members.*.role` | String | Computed | Assigned member role enum string |

---

### 3.6 `data "namespace_vault_secret_metadata"`
- **Milestone:** Phase 4
- **gRPC Service:** `namespace.cloud.vault.v1beta.VaultService` (`vaultv1betagrpc.VaultServiceClient`)
- **RPC Method:** `ListObjects(ListObjectsRequest) returns (ListObjectsResponse)`
- **Endpoint Class:** Global (`https://global.namespaceapis.com:443`)
- **Credential Class:** Tenant Bearer Token (`{"vault/object", "read"}`)
- **Security & Lifecycle:** Queries Vault metadata via `ListObjects` only; never calls value-revealing `DescribeObject`. Matches `object_id` client-side, filters out soft-deleted secrets (`deleted_at != nil`), and omits `updated_at`.
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `id` | String | Computed | Matches `object_id` |
  | `object_id` | String | Required | Unique object identifier of the Vault secret |
  | `description` | String | Computed | Human-readable description |
  | `version` | String | Computed | Opaque version identifier |
  | `created_at` | String | Computed | RFC3339 creation timestamp |
  | `deleted_at` | String | Computed | RFC3339 deletion timestamp, if soft-deleted |
  | `labels` | Map(String) | Computed | Key-value labels attached to secret |

---

### 3.7 `data "namespace_cache_volume_summary"`
- **Milestone:** Phase 4
- **gRPC Service:** `namespace.cloud.compute.v1beta.StorageService` (`computev1betagrpc.StorageServiceClient`)
- **RPC Method:** `GetVolumeTagSummary(GetVolumeTagSummaryRequest) returns (GetVolumeTagSummaryResponse)`
- **Endpoint Class:** Regional Compute (`https://eu.compute.namespaceapis.com:443` or configured `compute_endpoint`)
- **Credential Class:** Tenant Bearer Token (`{"compute/storage", "read"}`)
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `id` | String | Computed | Matches `tag` |
  | `tag` | String | Required | Volume tag to query |
  | `size_mb` | Int64 | Computed | Requested size in megabytes |
  | `created_at` | String | Computed | RFC3339 creation timestamp |
  | `generations` | List Nested | Computed | Cache volume generations sorted by `created_at` ascending, then `id` ascending |
  | `generations.*.id` | String | Computed | Generation unique identifier |
  | `generations.*.tag` | String | Computed | Volume tag name |
  | `generations.*.created_at` | String | Computed | RFC3339 creation timestamp |
  | `generations.*.destroyed_at` | String | Computed | RFC3339 destruction timestamp |
  | `generations.*.size_mb` | Int64 | Computed | Volume size in megabytes |
  | `generations.*.state` | String | Computed | Volume lifecycle state |
  | `generations.*.generation_reason` | String | Computed | Reason for generation creation |
  | `generations.*.attached_to` | String | Computed | Compute instance ID attached to |
  | `generations.*.attached_at` | String | Computed | RFC3339 attachment timestamp |
  | `generations.*.detached_at` | String | Computed | RFC3339 detachment timestamp |
  | `generations.*.used_mb_when_attached` | Int64 | Computed | Used megabytes when attached |
  | `generations.*.used_mb_when_detached` | Int64 | Computed | Used megabytes when detached |

---

### 3.8 `data "namespace_persistent_volume"`
- **Milestone:** Phase 4
- **gRPC Service:** `namespace.cloud.compute.v1beta.StorageService` (`computev1betagrpc.StorageServiceClient`)
- **RPC Method:** `DescribePersistentVolume(DescribePersistentVolumeRequest) returns (DescribePersistentVolumeResponse)`
- **Endpoint Class:** Regional Compute
- **Credential Class:** Tenant Bearer Token (`{"compute/storage", "read"}`)
- **Lookup Semantics:** Exactly one of `id` or `tag` must be specified; optional `site` filter scopes query.
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `id` | String | Optional, Computed | `ExactlyOneOf("id", "tag")`, persistent volume ID |
  | `tag` | String | Optional, Computed | `ExactlyOneOf("id", "tag")`, persistent volume tag |
  | `site` | String | Optional, Computed | Site/region filter (e.g. `zrh`, `ord`, `iad`) |
  | `size_mb` | Int64 | Computed | Volume size in megabytes |
  | `created_at` | String | Computed | RFC3339 creation timestamp |
  | `destroyed_at` | String | Computed | RFC3339 destruction timestamp |
  | `attached_to` | String | Computed | Compute instance ID attached to |
  | `released_at` | String | Computed | RFC3339 release timestamp |
  | `released_reason` | String | Computed | Reason for volume release |

---

### 3.9 `data "namespace_registry_image"`
- **Milestone:** Phase 4
- **gRPC Service:** `namespace.cloud.registry.v1beta.ContainerRegistryService` (`registryv1betagrpc.ContainerRegistryServiceClient`)
- **RPC Method:** `GetImage(GetImageRequest) returns (GetImageResponse)`
- **Endpoint Class:** Global (`https://global.namespaceapis.com:443`)
- **Credential Class:** Tenant Bearer Token (`{"containerregistry/repository", "list"}`)
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `id` | String | Computed | Unique identifier `<repository>@<digest>` |
  | `repository` | String | Required | Container registry repository name |
  | `reference` | String | Required | Tag or sha256 digest reference |
  | `digest` | String | Computed | Authoritative sha256 content digest |
  | `created_at` | String | Computed | RFC3339 creation timestamp |
  | `expires_at` | String | Computed | RFC3339 expiration timestamp |
  | `deleted_at` | String | Computed | RFC3339 deletion timestamp, if soft-deleted |
  | `size_bytes` | Int64 | Computed | Total image size in bytes |
  | `labels` | Map(String) | Computed | Key-value labels attached to image |
  | `tags` | List(String) | Computed | Sorted list of tags pointing to this digest |

---

### 3.10 `data "namespace_registry_images"`
- **Milestone:** Phase 4
- **gRPC Service:** `namespace.cloud.registry.v1beta.ContainerRegistryService`
- **RPC Method:** `ListImages(ListImagesRequest) returns (ListImagesResponse)`
- **Endpoint Class:** Global
- **Credential Class:** Tenant Bearer Token (`{"containerregistry/repository", "list"}`)
- **Pagination & Ordering:** Follows server pagination tokens forwarding `deletion_filter` and `expires_at` identically on every `ListImages` page; returns images deterministically sorted by `created_at` ascending then `digest` ascending (Paginated Read: 2m overall, 15s/page, max 4 attempts/page).
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `id` | String | Computed | Matches `repository` |
  | `repository` | String | Required | Container registry repository name |
  | `deletion_filter` | String | Optional | `OneOf("DELETION_FILTER_UNSPECIFIED", "INCLUDE_DELETED", "EXCLUDE_DELETED")`, unset by default (`DELETION_FILTER_UNSPECIFIED`) |
  | `expires_at` | Single Nested | Optional | Exclusive RFC3339 expiration timestamp range filter |
  | `expires_at.after` | String | Optional | `ValidRFC3339()`, must be earlier than `expires_at.before` |
  | `expires_at.before` | String | Optional | `ValidRFC3339()`, must be later than `expires_at.after` |
  | `images` | List Nested | Computed | List of images in repository |
  | `images.*.repository` | String | Computed | Repository name |
  | `images.*.digest` | String | Computed | Image sha256 digest |
  | `images.*.created_at` | String | Computed | RFC3339 creation timestamp |
  | `images.*.expires_at` | String | Computed | RFC3339 expiration timestamp |
  | `images.*.deleted_at` | String | Computed | RFC3339 deletion timestamp, if soft-deleted |
  | `images.*.size_bytes` | Int64 | Computed | Total image size in bytes |
  | `images.*.labels` | Map(String) | Computed | Key-value labels attached to image |
  | `images.*.tags` | List(String) | Computed | Sorted list of tags pointing to digest |

---

### 3.11 `data "namespace_builder_configuration"`
- **Milestone:** Phase 4
- **gRPC Service:** `namespace.cloud.builder.v1beta.BuilderService` (`builderv1betagrpc.BuilderServiceClient`)
- **RPC Method:** `GetBuilderConfiguration(GetBuilderConfigurationRequest) returns (GetBuilderConfigurationResponse)`
- **Endpoint Class:** Regional Compute
- **Credential Class:** Tenant Bearer Token (`{"builder", "read"}`)
- **Security Suppression:** Always sends `skip_builder_pre_spawn = true` and `return_new_credentials = false` to prevent accidental instance spawns and credential leakage.
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `id` | String | Computed | Identifier for configuration in state |
  | `platform` | String | Optional, Computed | Target architecture platform (`linux/amd64`, `linux/arm64`) |
  | `builder_name` | String | Optional, Computed | Specific remote builder target name |
  | `buildkit_endpoint` | String | Computed | BuildKit connection endpoint (host:port) |
  | `full_buildkit_endpoint` | String | Computed | Full BuildKit connection URI |
  | `server_ca_pem` | String | Computed | PEM-encoded server CA certificates |
  | `cache_size_mb` | Int64 | Computed | Builder cache size in megabytes |
  | `shape` | Single Nested | Computed | Builder instance compute shape |
  | `shape.virtual_cpu` | Int64 | Computed | Number of virtual CPUs |
  | `shape.memory_megabytes` | Int64 | Computed | RAM in megabytes |
  | `shape.machine_arch` | String | Computed | Architecture (`amd64`, `arm64`) |
  | `shape.os` | String | Computed | OS family (`linux`, `macos`, `windows`) |

---

### 3.12 `data "namespace_builder_usage"`
- **Milestone:** Phase 4
- **gRPC Service:** `namespace.cloud.builder.v1beta.BuilderService` (`builderv1betagrpc.BuilderServiceClient`)
- **RPC Method:** `GetBuilderUsage(GetBuilderUsageRequest) returns (GetBuilderUsageResponse)`
- **Endpoint Class:** Regional Compute
- **Credential Class:** Tenant Bearer Token (`{"builder", "read"}`)
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `id` | String | Computed | Usage query identifier in state |
  | `period_start` | String | Required | Start date in `YYYY-MM-DD` format |
  | `period_end` | String | Optional, Computed | End date in `YYYY-MM-DD` format (defaults to current date) |
  | `total` | Single Nested | Computed | Finalized total builder usage |
  | `total.build_count` | Int64 | Computed | Total builds executed |
  | `total.build_wall_minutes` | Int64 | Computed | Total elapsed wall minutes |
  | `total.build_unit_minutes` | Int64 | Computed | Total compute unit minutes |
  | `pending_total` | Single Nested | Computed | Pending builder usage |
  | `pending_total.build_count` | Int64 | Computed | Pending build count |
  | `pending_total.build_wall_minutes` | Int64 | Computed | Pending elapsed wall minutes |
  | `pending_total.build_unit_minutes` | Int64 | Computed | Pending compute unit minutes |
  | `per_day` | List Nested | Computed | Daily breakdown sorted chronologically |
  | `per_day.*.date` | String | Computed | Date string `YYYY-MM-DD` |
  | `per_day.*.build_count` | Int64 | Computed | Builds executed on date |
  | `per_day.*.build_wall_minutes` | Int64 | Computed | Wall minutes on date |
  | `per_day.*.build_unit_minutes` | Int64 | Computed | Compute unit minutes on date |
  | `per_day.*.pending_build_count` | Int64 | Computed | Pending builds on date |
  | `per_day.*.pending_build_wall_minutes` | Int64 | Computed | Pending wall minutes on date |
  | `per_day.*.pending_build_unit_minutes` | Int64 | Computed | Pending compute unit minutes on date |

---

### 3.13 `data "namespace_network_configuration"`
- **Milestone:** Phase 4
- **gRPC Service:** `namespace.cloud.compute.v1beta.ComputeService` (`computev1betagrpc.ComputeServiceClient`)
- **RPC Method:** `GetNetworkConfiguration(GetNetworkConfigurationRequest) returns (GetNetworkConfigurationResponse)`
- **Endpoint Class:** Regional Compute
- **Credential Class:** Tenant Bearer Token (`{"compute/network", "read"}`)
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `id` | String | Computed | Fixed identifier (`network`) |
  | `egress_cidrs` | List Nested | Computed | Effective workspace source CIDR blocks sorted by `cidr` ascending, then `segment` ascending |
  | `egress_cidrs.*.cidr` | String | Computed | Egress IP CIDR block |
  | `egress_cidrs.*.kind` | String | Computed | Allocation kind (`NAMESPACE_MANAGED`, `EXTERNAL_TRANSIT_PROVIDER`, `DEDICATED`, `KIND_UNKNOWN`) |
  | `egress_cidrs.*.segment` | String | Computed | Dedicated network segment identifier |

---

### 3.14 `data "namespace_buildkite_queue"`
- **Milestone:** M2 / M7
- **gRPC Service:** `namespace.cloud.buildkite.QueueService` (`buildkitegrpc.QueueServiceClient`)
- **RPC Method:** `GetQueue(GetQueueRequest) returns (GetQueueResponse)`
- **Endpoint Class:** Global (`https://global.namespaceapis.com:443`)
- **Credential Class:** Tenant Bearer Token (`{"buildkite/queue", "read"}`)
- **Deadline / Retry Class:** Read: 30s deadline, 15s/attempt, max 4 attempts.
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `id` | String | Computed | Matches `queue_id` |
  | `queue_id` | String | Required | `NonEmptyString()` |
  | `queue_name` | String | Computed | Buildkite queue name |
  | `cluster` | String | Computed | Buildkite cluster name |
  | `organization` | Single Nested | Computed | `org_slug` (String), `org_uuid` (String) |
  | `settings` | Single Nested | Computed | `egress_policy_tag`, `permissions` (`permissions_type`, `workload_permissions`), `open_telemetry_settings` (`otlp_endpoint`, `otlp_protocol`, `resource_attributes`, `headers` w/ Sensitive `value`/`value_from.static` & `from_secret_id`), `cache_volume_settings` (`commit`) |

---

### 3.15 `data "namespace_buildkite_queues"`
- **Milestone:** M2 / M7
- **gRPC Service:** `namespace.cloud.buildkite.QueueService`
- **RPC Method:** `ListQueues(Empty) returns (ListQueuesResponse)`
- **Endpoint Class:** Global
- **Credential Class:** Tenant Bearer Token (`{"buildkite/queue", "read"}`)
- **Ordering:** Unpaginated; sorted deterministically by `id`, `cluster`, `queue_name`.
- **Deadline / Retry Class:** Read: 30s deadline, 15s/attempt, max 4 attempts.
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `id` | String | Computed | Fixed identifier (`"queues"`) |
  | `queues` | List Nested | Computed | Elements share the `namespace_buildkite_queue` attribute structure |

---

### 3.16 `data "namespace_egress_policy"`
- **Milestone:** M2 / M7
- **gRPC Service:** `namespace.cloud.network.v1beta.EgressPolicyService` (`networkv1betagrpc.EgressPolicyServiceClient`)
- **RPC Method:** `GetEgressPolicy(GetEgressPolicyRequest) returns (GetEgressPolicyResponse)`
- **Endpoint Class:** Global (`https://global.namespaceapis.com:443`)
- **Credential Class:** Tenant Bearer Token (`{"network/egress-policy", "read"}`)
- **Deadline / Retry Class:** Read: 30s deadline, 15s/attempt, max 4 attempts.
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `id` | String | Computed | Matches `tag` |
  | `tag` | String | Required | `NonEmptyString()` |
  | `description` | String | Computed | Policy description |
  | `revision` | Int64 | Computed | Policy revision number |
  | `spec` | Single Nested | Computed | `mode`, `deep_packet_inspection`, `additional_rulesets`, `rules` (`op`, `matcher.match_domains`, `allow`, `proxy.via_domain`, `inject` w/ Sensitive `value` & `from_endpoint`) |

---

### 3.17 `data "namespace_egress_policies"`
- **Milestone:** M2 / M7
- **gRPC Service:** `namespace.cloud.network.v1beta.EgressPolicyService`
- **RPC Method:** `ListEgressPolicies(ListEgressPoliciesRequest) returns (ListEgressPoliciesResponse)`
- **Endpoint Class:** Global
- **Credential Class:** Tenant Bearer Token (`{"network/egress-policy", "read"}`)
- **Ordering:** Unpaginated; sorted deterministically by `tag`, `revision`.
- **Deadline / Retry Class:** Read: 30s deadline, 15s/attempt, max 4 attempts.
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `id` | String | Computed | Fixed identifier (`"egress_policies"`) |
  | `policies` | List Nested | Computed | List of policies (`tag`, `description`, `revision`, `spec`) |

---

### 3.18 `data "namespace_tenant_groups"`
- **Milestone:** M3 / M7
- **gRPC Service:** `namespace.cloud.iam.v1beta.TenantService` (`iamv1betagrpc.TenantServiceClient`)
- **RPC Method:** `ListTenantGroups(ListTenantGroupsRequest) returns (ListTenantGroupsResponse)`
- **Endpoint Class:** IAM (`https://iam.namespaceapis.com:443`)
- **Credential Class:** Partner Token (`{"iam/tenant-group", "read"}`)
- **Ordering:** Unpaginated; sorted deterministically by `name`.
- **Deadline / Retry Class:** Read: 30s deadline, 15s/attempt, max 4 attempts.
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `id` | String | Computed | Fixed identifier (`"tenant_groups"`) |
  | `tenant_groups` | List Nested | Computed | `name`, `policies` (`policy`, `value`), `versions` (`policy`, `value`) |

---

### 3.19 `data "namespace_revokable_tokens"`
- **Milestone:** M3 / M7
- **gRPC Service:** `namespace.cloud.iam.v1beta.TokenService` (`iamv1betagrpc.TokenServiceClient`)
- **RPC Method:** `ListRevokableTokens(ListRevokableTokensRequest) returns (ListRevokableTokensResponse)`
- **Endpoint Class:** IAM (`https://iam.namespaceapis.com:443`)
- **Credential Class:** Tenant Bearer Token
- **Security & Ordering:** Metadata-only audit/inventory (`tok_*`); never exposes bearer secrets. Paginated via cursor; sorted by `created_at` asc then `token_id` asc.
- **Deadline / Retry Class:** Paginated Read: 2m overall, 15s/page, max 4 attempts/page.
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `id` | String | Computed | Fixed identifier (`"revokable_tokens"`) |
  | `include_revoked` | Bool | Optional | Include revoked tokens when `true` |
  | `tokens` | List Nested | Computed | `token_id`, `tenant_id`, `name`, `description`, `created_at`, `expires_at`, `revoked_at`, `revoked_by_actor_id`, `creator_actor_id`, `scope`, `state`, `permissions` (`resource_type`, `resource_id`, `actions`) |

---

### 3.20 `data "namespace_compute_concurrency"`
- **Milestone:** M6 / M7
- **gRPC Service:** `namespace.cloud.compute.v1beta.UsageService` (`computev1betagrpc.UsageServiceClient`)
- **RPC Method:** `GetConcurrency(GetConcurrencyRequest) returns (GetConcurrencyResponse)`
- **Endpoint Class:** Regional Compute
- **Credential Class:** Tenant Bearer Token
- **Ordering & Notes:** Unpaginated; pools sorted deterministically by `name` and `platforms`. **Note:** concurrency pools can overlap and should not be summed.
- **Deadline / Retry Class:** Read: 30s deadline, 15s/attempt, max 4 attempts.
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `id` | String | Computed | Fixed identifier (`"compute_concurrency"`) |
  | `pools` | List Nested | Computed | `name` (String), `platforms` (List(String)), `limits` (`max_cpu`, `max_memory_mb`, `max_instance_count`), `active_concurrency` (`instance_count`, `cpu`, `memory_mb`) |

---

### 3.21 `data "namespace_registry_repositories"`
- **Milestone:** M5 / M7
- **gRPC Service:** `namespace.cloud.registry.v1beta.ContainerRegistryService`
- **RPC Method:** `ListRepositories(ListRepositoriesRequest) returns (ListRepositoriesResponse)`
- **Endpoint Class:** Global
- **Credential Class:** Tenant Bearer Token (`{"containerregistry/repository", "list"}`)
- **Pagination & Ordering:** Cursor-paginated; sorted by `name` asc, then `last_push` asc.
- **Deadline / Retry Class:** Paginated Read: 2m overall, 15s/page, max 4 attempts/page.
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `id` | String | Computed | Fixed identifier (`"repositories"`) |
  | `repositories` | List Nested | Computed | `name` (String), `last_push` (String, RFC3339) |

---

### 3.22 `data "namespace_registry_tags"`
- **Milestone:** M5 / M7
- **gRPC Service:** `namespace.cloud.registry.v1beta.ContainerRegistryService`
- **RPC Method:** `ListTags(ListTagsRequest) returns (ListTagsResponse)`
- **Endpoint Class:** Global
- **Credential Class:** Tenant Bearer Token (`{"containerregistry/repository", "list"}`)
- **Pagination & Ordering:** Cursor-paginated; sorted by `tag`, `created_at`, `image.digest`.
- **Deadline / Retry Class:** Paginated Read: 2m overall, 15s/page, max 4 attempts/page.
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `id` | String | Computed | Matches `repository` |
  | `repository` | String | Required | `NonEmptyString()` |
  | `tags` | List Nested | Computed | `tag`, `created_at`, `image` (`repository`, `digest`, `created_at`, `expires_at`, `deleted_at`, `size_bytes`, `labels`, `tags`) |

---

### 3.23 `data "namespace_persistent_volumes"`
- **Milestone:** M6 / M7
- **gRPC Service:** `namespace.cloud.compute.v1beta.StorageService`
- **RPC Method:** `ListPersistentVolumes(ListPersistentVolumesRequest) returns (ListPersistentVolumesResponse)`
- **Endpoint Class:** Regional Compute
- **Credential Class:** Tenant Bearer Token (`{"compute/storage", "read"}`)
- **Pagination & Ordering:** Cursor-paginated (maps `site` to `stdlib.StringMatcher`); sorted by `created_at`, `id`.
- **Deadline / Retry Class:** Paginated Read: 2m overall, 15s/page, max 4 attempts/page.
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `id` | String | Computed | Deterministic filter ID |
  | `tag` | String | Optional | `NonEmptyString()` |
  | `site` | String | Optional | `NonEmptyString()` |
  | `volumes` | List Nested | Computed | `id`, `tag`, `site`, `size_mb`, `created_at`, `destroyed_at`, `attached_to`, `released_at`, `released_reason` |

---

### 3.24 `data "namespace_persistent_volume_snapshots"`
- **Milestone:** M6 / M7
- **gRPC Service:** `namespace.cloud.compute.v1beta.StorageService`
- **RPC Method:** `ListPersistentVolumeSnapshots(ListPersistentVolumeSnapshotsRequest) returns (ListPersistentVolumeSnapshotsResponse)`
- **Endpoint Class:** Regional Compute
- **Credential Class:** Tenant Bearer Token (`{"compute/storage", "read"}`)
- **Ordering:** Unpaginated; sorted by `created_at`, `id`.
- **Deadline / Retry Class:** Read: 30s deadline, 15s/attempt, max 4 attempts.
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `id` | String | Optional, Computed | `NonEmptyString()` filter |
  | `tag` | String | Optional | `NonEmptyString()` filter |
  | `site` | String | Optional | `NonEmptyString()` filter |
  | `snapshots` | List Nested | Computed | `id`, `created_at`, `used_bytes`, `snapshot_from`, `completed_snapshot`, `net_new_used_bytes`, `attached_instance_id`, `released_at`, `released_reason`, `abandoned_at`, `metadata_version` |

---

### 3.25 `data "namespace_persistent_volume_snapshot"`
- **Milestone:** M6 / M7
- **gRPC Service:** `namespace.cloud.compute.v1beta.StorageService`
- **RPC Method:** `DescribePersistentVolumeSnapshot(DescribePersistentVolumeSnapshotRequest) returns (DescribePersistentVolumeSnapshotResponse)`
- **Endpoint Class:** Regional Compute
- **Credential Class:** Tenant Bearer Token (`{"compute/storage", "read"}`)
- **Deadline / Retry Class:** Read: 30s deadline, 15s/attempt, max 4 attempts.
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `id` | String | Required | `NonEmptyString()` |
  | `tag` | String | Required | `NonEmptyString()` |
  | `site` | String | Optional | `NonEmptyString()` |
  | `created_at` | String | Computed | RFC3339 creation timestamp |
  | `used_bytes` | Int64 | Computed | Snapshot used bytes |
  | `snapshot_from` | String | Computed | Parent snapshot ID |
  | `completed_snapshot` | String | Computed | Completed snapshot reference |
  | `net_new_used_bytes` | Int64 | Computed | Net new bytes |
  | `attached_instance_id` | String | Computed | Attached compute instance ID |
  | `released_at` | String | Computed | RFC3339 release timestamp |
  | `released_reason` | String | Computed | Release reason |
  | `abandoned_at` | String | Computed | RFC3339 abandonment timestamp |
  | `metadata_version` | String | Computed | Snapshot metadata version |
  | `usage` | Single Nested | Computed | `snapshot_blob_id`, `page_count`, `page_bytes`, `allocated_block_count`, `block_size_bytes`, `allocated_bytes` |

---

### 3.26 `data "namespace_cache_volume_summaries"`
- **Milestone:** M6 / M7
- **gRPC Service:** `namespace.cloud.compute.v1beta.StorageService`
- **RPC Method:** `ListVolumeTagSummaries(ListVolumeTagSummariesRequest) returns (ListVolumeTagSummariesResponse)`
- **Endpoint Class:** Regional Compute
- **Credential Class:** Tenant Bearer Token (`{"compute/storage", "read"}`)
- **Ordering:** Unpaginated; sorted by `tag`, `created_at`, `size_mb`.
- **Deadline / Retry Class:** Read: 30s deadline, 15s/attempt, max 4 attempts.
- **Schema Attributes:**
  | Attribute | Type | Nature | Modifiers / Validators |
  |---|---|---|---|
  | `id` | String | Computed | Fixed identifier (`"cache_volume_summaries"`) |
  | `summaries` | List Nested | Computed | `tag`, `size_mb`, `created_at`, `generations` (sorted by `created_at`, `id`) |

---

## 4. Explicitly Deferred Surfaces (R7)

The following surfaces are explicitly deferred and must **not** be registered or exported by `internal/provider/`:

- `namespace_egress_policy` managed resource (only read-only `namespace_egress_policy` / `namespace_egress_policies` data sources are implemented)
- `namespace_iam_revokable_token` managed resource (only read-only `namespace_revokable_tokens` data source is implemented)
- `namespace_tenant` managed resource
- `image.v1beta.ImageService` blueprints (distinct from `github.v1beta.ImageService.ListBaseImages` used by `namespace_github_base_images`)
- `ManagementService` (`SetKnownImages` / `GetKnownImages`)
- `experimental.*` and `private.*` services
- `AuditService`, `ArtifactsService`, `TestResultsService`, `CommandService`, `ObservabilityService`
- `ComputeService` instance lifecycle (`CreateInstance`, etc.; only `GetNetworkConfiguration` is wrapped)
- Imperative actions (`RebuildProfileImage`, `UpdateImageLifetime`)
