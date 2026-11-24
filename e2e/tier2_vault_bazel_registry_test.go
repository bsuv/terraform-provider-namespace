//go:build e2e

package e2e_test

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	bazelv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/integrations/bazel/v1beta"
	registryv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/registry/v1beta"
	vaultv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/vault/v1beta"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// --- F9 Tier 2: ephemeral "namespace_vault_secret" ---

func TestTier2_F9_EphemeralVaultSecret_NonRevealableRejected(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Vault.DescribeObjectFunc = func(ctx context.Context, req *vaultv1beta.DescribeObjectRequest) (*vaultv1beta.DescribeObjectResponse, error) {
		return &vaultv1beta.DescribeObjectResponse{
			Metadata: &vaultv1beta.VaultObjectMetadata{ObjectId: req.GetObjectId(), Version: "v1"},
			Value:    "",
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
ephemeral "namespace_vault_secret" "s" {
  object_id = "sec_non_revealable"
}
`)

	h.Init()
	stdout, stderr, _ := h.ApplyExpectError(stdTokenEnv())
	if !containsNormalized(stderr, "Vault Secret Value Not Revealable") {
		t.Fatalf("expected 'Vault Secret Value Not Revealable' diagnostic, got: %s", stderr)
	}
	h.AssertRPCCalled("/namespace.cloud.vault.v1beta.VaultService/DescribeObject")
	h.AssertNoSecretsInArtifacts([]string{"nsct_e2e_standard_token_001"}, stdout, stderr)
}

func TestTier2_F9_EphemeralVaultSecret_NotFoundError(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Vault.DescribeObjectFunc = func(ctx context.Context, req *vaultv1beta.DescribeObjectRequest) (*vaultv1beta.DescribeObjectResponse, error) {
		return nil, status.Errorf(codes.NotFound, "object %q not found", req.GetObjectId())
	}

	h.WriteMainTF(h.stdProviderHCL() + `
ephemeral "namespace_vault_secret" "s" {
  object_id = "sec_missing"
}
`)
	h.Init()
	_, stderr, _ := h.ApplyExpectError(stdTokenEnv())
	if !containsNormalized(stderr, "Not Found") && !containsNormalized(stderr, "sec_missing") {
		t.Fatalf("expected NotFound diagnostic, got: %s", stderr)
	}
}

func TestTier2_F9_EphemeralVaultSecret_UnknownObjectIDDeferral(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)
	writeVaultConsumerModule(h)

	const secretVal = "deferred-vault-secret-val"
	h.Vault.DescribeObjectFunc = func(ctx context.Context, req *vaultv1beta.DescribeObjectRequest) (*vaultv1beta.DescribeObjectResponse, error) {
		return &vaultv1beta.DescribeObjectResponse{
			Metadata: &vaultv1beta.VaultObjectMetadata{ObjectId: req.GetObjectId(), Version: "v1"},
			Value:    secretVal,
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
resource "terraform_data" "id_holder" {
  input = "sec_from_upstream"
}

ephemeral "namespace_vault_secret" "s" {
  object_id = terraform_data.id_holder.output
}

module "consumer" {
  source     = "./modules/vault_consumer"
  secret_val = ephemeral.namespace_vault_secret.s.value
}
`)

	h.Init()
	_, planErr, err := h.Plan(stdTokenEnv())
	h.AssertRPCNotCalled("/namespace.cloud.vault.v1beta.VaultService/DescribeObject")
	if err != nil {
		if !containsNormalized(planErr, "Unknown Ephemeral Resource Configuration") {
			t.Fatalf("unexpected plan error: %v\n%s", err, planErr)
		}
		h.Apply(stdTokenEnv(), "-target=terraform_data.id_holder")
	}
	applyOut, applyErr := h.Apply(stdTokenEnv())
	h.AssertRPCCalled("/namespace.cloud.vault.v1beta.VaultService/DescribeObject")
	h.AssertNoSecretsInArtifacts([]string{secretVal}, applyOut, applyErr)
}

func TestTier2_F9_EphemeralVaultSecret_MetadataDataSourceBoundaryRegression(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Vault.ListObjectsFunc = func(ctx context.Context, req *vaultv1beta.ListObjectsRequest) (*vaultv1beta.ListObjectsResponse, error) {
		return &vaultv1beta.ListObjectsResponse{
			Objects: []*vaultv1beta.VaultObjectMetadata{
				{
					ObjectId:    "sec_meta_only_1",
					Description: "Metadata-only boundary check",
					Version:     "v5",
					CreatedAt:   timestamppb.New(time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)),
				},
			},
		}, nil
	}
	h.Vault.DescribeObjectFunc = func(ctx context.Context, req *vaultv1beta.DescribeObjectRequest) (*vaultv1beta.DescribeObjectResponse, error) {
		return nil, status.Error(codes.Internal, "SECURITY VIOLATION: DescribeObject must never be called by namespace_vault_secret_metadata")
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_vault_secret_metadata" "m" {
  object_id = "sec_meta_only_1"
}

output "version" {
  value = data.namespace_vault_secret_metadata.m.version
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	h.AssertRPCCalled("/namespace.cloud.vault.v1beta.VaultService/ListObjects")
	h.AssertRPCNotCalled("/namespace.cloud.vault.v1beta.VaultService/DescribeObject")
	outs := h.OutputJSON(stdTokenEnv())
	if outs["version"].Value != "v5" {
		t.Fatalf("expected v5, got %v", outs["version"].Value)
	}
}

func TestTier2_F9_EphemeralVaultSecret_PermissionDeniedRedacted(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	const leaked = "nsct_f9_secret_leak"
	h.Vault.DescribeObjectFunc = func(ctx context.Context, req *vaultv1beta.DescribeObjectRequest) (*vaultv1beta.DescribeObjectResponse, error) {
		return nil, status.Errorf(codes.PermissionDenied, "denied for token %s", leaked)
	}

	h.WriteMainTF(h.stdProviderHCL() + `
ephemeral "namespace_vault_secret" "s" {
  object_id = "sec_denied"
}
`)
	h.Init()
	out, errOut, _ := h.ApplyExpectError(stdTokenEnv())
	h.AssertNoSecretsInArtifacts([]string{leaked}, out, errOut)
}

// --- F10 Tier 2: resource "namespace_vault_secret" ---

func TestTier2_F10_VaultSecretResource_UpdateVersionMismatchConflict(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)
	st := setupStatefulVaultMock(h)

	hclTmpl := h.stdProviderHCL() + `
variable "secret_input" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "namespace_vault_secret" "s" {
  value_wo         = var.secret_input
  value_wo_version = %d
  description      = "Conflict test"
}
`
	h.WriteMainTF(fmt.Sprintf(hclTmpl, 1))
	env := append(stdTokenEnv(), "TF_VAR_secret_input=secret-v1")
	h.Init()
	h.Apply(env)

	// External modification bumps server version from v1 to v2-external.
	st.mu.Lock()
	st.objects["sec_e2e_1"].Version = "v2-external"
	st.mu.Unlock()

	h.WriteMainTF(fmt.Sprintf(hclTmpl, 2))
	env2 := append(stdTokenEnv(), "TF_VAR_secret_input=secret-v2")
	_, stderr, _ := h.ApplyExpectError(env2, "-refresh=false")
	if !containsNormalized(stderr, "Concurrency Conflict") && !containsNormalized(stderr, "version mismatch") {
		t.Fatalf("expected Concurrency Conflict diagnostic, got: %s", stderr)
	}
	h.AssertRPCNotCalled("/namespace.cloud.vault.v1beta.VaultService/DescribeObject")
	h.AssertNoSecretsInArtifacts([]string{"secret-v1", "secret-v2"}, stderr)
}

func TestTier2_F10_VaultSecretResource_DeleteVersionMismatchAndNotFound(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)
	st := setupStatefulVaultMock(h)

	h.WriteMainTF(h.stdProviderHCL() + `
variable "secret_input" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "namespace_vault_secret" "s" {
  value_wo         = var.secret_input
  value_wo_version = 1
}
`)
	env := append(stdTokenEnv(), "TF_VAR_secret_input=del-conflict-secret")
	h.Init()
	h.Apply(env)

	// External version bump causes DeleteObject FailedPrecondition.
	st.mu.Lock()
	st.objects["sec_e2e_1"].Version = "v99-external"
	st.mu.Unlock()

	_, stderr, err := h.RunTerraform(env, "destroy", "-auto-approve", "-refresh=false")
	if err == nil {
		t.Fatal("expected destroy to fail on version mismatch")
	}
	if !containsNormalized(stderr, "Concurrency Conflict") && !containsNormalized(stderr, "version mismatch") {
		t.Fatalf("expected concurrency conflict on destroy, got: %s", stderr)
	}

	// If deleted externally (NotFound), destroy with -refresh=false calls DeleteObject -> NotFound and succeeds cleanly.
	st.mu.Lock()
	delete(st.objects, "sec_e2e_1")
	st.mu.Unlock()
	h.Destroy(env, "-refresh=false")
	h.AssertRPCCalledCount("/namespace.cloud.vault.v1beta.VaultService/DeleteObject", 2)
	h.AssertRPCNotCalled("/namespace.cloud.vault.v1beta.VaultService/DescribeObject")
}

func TestTier2_F10_VaultSecretResource_ReadNotFoundAndSoftDeleteTriggersRecreate(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)
	st := setupStatefulVaultMock(h)

	h.WriteMainTF(h.stdProviderHCL() + `
variable "secret_input" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "namespace_vault_secret" "s" {
  value_wo         = var.secret_input
  value_wo_version = 1
}
`)
	env := append(stdTokenEnv(), "TF_VAR_secret_input=soft-delete-secret")
	h.Init()
	h.Apply(env)

	// Mark object as soft-deleted remotely: Read must ignore DeletedAt != nil and plan recreate.
	st.mu.Lock()
	st.objects["sec_e2e_1"].DeletedAt = timestamppb.Now()
	st.mu.Unlock()

	plan, _, _, _ := h.PlanJSON(env)
	if len(plan.ResourceChanges) != 1 || plan.ResourceChanges[0].Change.Actions[0] != "create" {
		t.Fatalf("expected create plan after soft delete, got %+v", plan.ResourceChanges)
	}
	h.AssertRPCNotCalled("/namespace.cloud.vault.v1beta.VaultService/DescribeObject")
}

func TestTier2_F10_VaultSecretResource_ImmutableAttrsForceReplace(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)
	setupStatefulVaultMock(h)

	h.WriteMainTF(h.stdProviderHCL() + `
variable "secret_input" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "namespace_vault_secret" "s" {
  value_wo         = var.secret_input
  value_wo_version = 1
  description      = "desc-1"
  revealable       = false
  labels           = { env = "dev" }
}
`)
	env := append(stdTokenEnv(), "TF_VAR_secret_input=immutable-secret")
	h.Init()
	h.Apply(env)

	h.WriteMainTF(h.stdProviderHCL() + `
variable "secret_input" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "namespace_vault_secret" "s" {
  value_wo         = var.secret_input
  value_wo_version = 1
  description      = "desc-2"
  revealable       = true
  labels           = { env = "prod" }
}
`)

	plan, _, _, _ := h.PlanJSON(env)
	if len(plan.ResourceChanges) != 1 {
		t.Fatalf("expected 1 change, got %d", len(plan.ResourceChanges))
	}
	actions := plan.ResourceChanges[0].Change.Actions
	if len(actions) != 2 || actions[0] != "delete" || actions[1] != "create" {
		t.Fatalf("expected replace [delete create] when immutable fields change, got %v", actions)
	}
	h.Apply(env)
	h.AssertRPCNotCalled("/namespace.cloud.vault.v1beta.VaultService/DescribeObject")
	h.AssertNoSecretsInArtifacts([]string{"immutable-secret"})
}

func TestTier2_F10_VaultSecretResource_ImportNotFoundFails(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)
	setupStatefulVaultMock(h)

	h.WriteMainTF(h.stdProviderHCL() + `
variable "secret_input" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "namespace_vault_secret" "s" {
  value_wo         = var.secret_input
  value_wo_version = 1
}
`)
	env := append(stdTokenEnv(), "TF_VAR_secret_input=unused")
	h.Init()
	stdout, stderr, _ := h.ImportExpectError(env, "namespace_vault_secret.s", "sec_does_not_exist")
	if !containsNormalized(stderr, "Cannot import non-existent remote object") && !containsNormalized(stderr, "Not Found") {
		t.Fatalf("expected 'Cannot import non-existent remote object' or 'Not Found' diagnostic on stderr, got: %s", stderr)
	}
	if !containsNormalized(stdout, "sec_does_not_exist") {
		t.Fatalf("expected imported ID sec_does_not_exist in import stdout, got: %s", stdout)
	}
	h.AssertRPCCalled("/namespace.cloud.vault.v1beta.VaultService/ListObjects")
	h.AssertRPCNotCalled("/namespace.cloud.vault.v1beta.VaultService/DescribeObject")
}

// --- F11 Tier 2: ephemeral "namespace_bazel_cluster" ---

func TestTier2_F11_BazelCluster_UnknownInputsDeferral(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)
	writeBazelClusterConsumerModule(h)

	h.Bazel.EnsureClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureClusterRequest) (*bazelv1beta.EnsureClusterResponse, error) {
		return &bazelv1beta.EnsureClusterResponse{
			SchedulerEndpoint:    "rbe-def.ns:443",
			StorageEndpoint:      "cas-def.ns:443",
			RecommendedBazelJobs: 16,
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
resource "terraform_data" "key_holder" {
  input = "deferred-cluster"
}

ephemeral "namespace_bazel_cluster" "rbe" {
  key = terraform_data.key_holder.output
}

module "consumer" {
  source             = "./modules/bazel_consumer"
  scheduler_endpoint = ephemeral.namespace_bazel_cluster.rbe.scheduler_endpoint
  storage_endpoint   = ephemeral.namespace_bazel_cluster.rbe.storage_endpoint
  jobs               = ephemeral.namespace_bazel_cluster.rbe.recommended_bazel_jobs
}
`)
	h.Init()
	_, planErr, err := h.Plan(stdTokenEnv())
	h.AssertRPCNotCalled("/namespace.cloud.integrations.bazel.v1beta.BazelService/EnsureCluster")
	if err != nil {
		if !containsNormalized(planErr, "Unknown Ephemeral Resource Configuration") {
			t.Fatalf("unexpected plan error: %v\n%s", err, planErr)
		}
		h.Apply(stdTokenEnv(), "-target=terraform_data.key_holder")
	}
	h.Apply(stdTokenEnv())
	h.AssertRPCCalled("/namespace.cloud.integrations.bazel.v1beta.BazelService/EnsureCluster")
}

func TestTier2_F11_BazelCluster_InvalidAuthModeRejected(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.WriteMainTF(h.stdProviderHCL() + `
ephemeral "namespace_bazel_cluster" "rbe" {
  key       = "ci"
  auth_mode = "INVALID_AUTH_MODE"
}
`)
	h.Init()
	if _, _, err := h.Validate(); err == nil {
		t.Fatal("expected validate error for invalid auth_mode")
	}
}

func TestTier2_F11_BazelCluster_InvalidKeyDNSFormat(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Bazel.EnsureClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureClusterRequest) (*bazelv1beta.EnsureClusterResponse, error) {
		return nil, status.Errorf(codes.InvalidArgument, "invalid key")
	}

	h.WriteMainTF(h.stdProviderHCL() + `
ephemeral "namespace_bazel_cluster" "rbe" {
  key = "Invalid_Key_With_Underscore!"
}
`)
	h.Init()
	_, stderr, err := h.Validate()
	if err == nil {
		_, stderr, err = h.ApplyExpectError(stdTokenEnv())
		if err == nil {
			t.Fatal("expected error for invalid DNS key")
		}
	}
	_ = stderr
}

func TestTier2_F11_BazelCluster_EmptyOptionalEndpointsNull(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.WriteFile("modules/null_bes/main.tf", `
variable "bes" {
  type      = string
  ephemeral = true
}
variable "domains" {
  type      = list(string)
  ephemeral = true
}
resource "terraform_data" "assert" {
  lifecycle {
    precondition {
      condition     = var.bes == null && var.domains == null
      error_message = "optional empty endpoints and domains must be null"
    }
  }
}
`)

	h.Bazel.EnsureClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureClusterRequest) (*bazelv1beta.EnsureClusterResponse, error) {
		return &bazelv1beta.EnsureClusterResponse{
			SchedulerEndpoint: "rbe.ns:443",
			StorageEndpoint:   "cas.ns:443",
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
ephemeral "namespace_bazel_cluster" "rbe" {}

module "check" {
  source  = "./modules/null_bes"
  bes     = ephemeral.namespace_bazel_cluster.rbe.build_event_endpoint
  domains = ephemeral.namespace_bazel_cluster.rbe.credential_helper_domains
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
}

func TestTier2_F11_BazelCluster_PermissionDeniedRedacted(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	const leaked = "nsct_f11_secret_leak"
	h.Bazel.EnsureClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureClusterRequest) (*bazelv1beta.EnsureClusterResponse, error) {
		return nil, status.Errorf(codes.PermissionDenied, "denied for %s", leaked)
	}

	h.WriteMainTF(h.stdProviderHCL() + `
ephemeral "namespace_bazel_cluster" "rbe" {
  key = "denied"
}
`)
	h.Init()
	out, errOut, _ := h.ApplyExpectError(stdTokenEnv())
	h.AssertNoSecretsInArtifacts([]string{leaked}, out, errOut)
}

// --- F12 Tier 2: ephemeral "namespace_bazel_storage_cluster" ---

func TestTier2_F12_BazelStorageCluster_UnknownInputsDeferral(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)
	writeBazelStorageConsumerModule(h)

	h.Bazel.EnsureStorageClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureStorageClusterRequest) (*bazelv1beta.EnsureStorageClusterResponse, error) {
		return &bazelv1beta.EnsureStorageClusterResponse{
			StorageEndpoint:                          "cas-def.ns:443",
			RecommendedBazelRemoteUploadLocalResults: true,
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
resource "terraform_data" "mode_holder" {
  input = "BAZEL_STORAGE_ACCESS_MODE_READ_ONLY"
}

ephemeral "namespace_bazel_storage_cluster" "cas" {
  access_mode = terraform_data.mode_holder.output
}

module "consumer" {
  source           = "./modules/bazel_storage_consumer"
  storage_endpoint = ephemeral.namespace_bazel_storage_cluster.cas.storage_endpoint
  upload_local     = ephemeral.namespace_bazel_storage_cluster.cas.recommended_bazel_remote_upload_local_results
}
`)
	h.Init()
	_, planErr, err := h.Plan(stdTokenEnv())
	h.AssertRPCNotCalled("/namespace.cloud.integrations.bazel.v1beta.BazelService/EnsureStorageCluster")
	if err != nil {
		if !containsNormalized(planErr, "Unknown Ephemeral Resource Configuration") {
			t.Fatalf("unexpected plan error: %v\n%s", err, planErr)
		}
		h.Apply(stdTokenEnv(), "-target=terraform_data.mode_holder")
	}
	h.Apply(stdTokenEnv())
	h.AssertRPCCalled("/namespace.cloud.integrations.bazel.v1beta.BazelService/EnsureStorageCluster")
}

func TestTier2_F12_BazelStorageCluster_InvalidAccessModeRejected(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.WriteMainTF(h.stdProviderHCL() + `
ephemeral "namespace_bazel_storage_cluster" "cas" {
  access_mode = "INVALID_ACCESS_MODE"
}
`)
	h.Init()
	if _, _, err := h.Validate(); err == nil {
		t.Fatal("expected validate error for invalid access_mode")
	}
}

func TestTier2_F12_BazelStorageCluster_PermissionDeniedReadWrite(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	const leaked = "nsct_f12_rw_leak"
	h.Bazel.EnsureStorageClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureStorageClusterRequest) (*bazelv1beta.EnsureStorageClusterResponse, error) {
		return nil, status.Errorf(codes.PermissionDenied, "READ_WRITE denied for %s", leaked)
	}

	h.WriteMainTF(h.stdProviderHCL() + `
ephemeral "namespace_bazel_storage_cluster" "cas" {
  access_mode = "BAZEL_STORAGE_ACCESS_MODE_READ_WRITE"
}
`)
	h.Init()
	out, errOut, _ := h.ApplyExpectError(stdTokenEnv())
	h.AssertNoSecretsInArtifacts([]string{leaked}, out, errOut)
}

func TestTier2_F12_BazelStorageCluster_InvalidArgument(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Bazel.EnsureStorageClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureStorageClusterRequest) (*bazelv1beta.EnsureStorageClusterResponse, error) {
		return nil, status.Errorf(codes.InvalidArgument, "unsupported cluster key")
	}

	h.WriteMainTF(h.stdProviderHCL() + `
ephemeral "namespace_bazel_storage_cluster" "cas" {
  key = "bad-server-key"
}
`)
	h.Init()
	_, stderr, _ := h.ApplyExpectError(stdTokenEnv())
	if !strings.Contains(stderr, "unsupported cluster key") {
		t.Fatalf("expected InvalidArgument diagnostic, got: %s", stderr)
	}
}

func TestTier2_F12_BazelStorageCluster_SideEffectSchemaWarningPresent(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.WriteMainTF(h.stdProviderHCL())
	h.Init()
	schemas := h.ProvidersSchemaJSON()
	ps := schemas.Schemas[providerRegistryAddr]
	if ps == nil {
		t.Fatalf("provider schema %q missing", providerRegistryAddr)
	}
	for _, typeName := range []string{"namespace_bazel_cluster", "namespace_bazel_storage_cluster"} {
		es, ok := ps.EphemeralResourceSchemas[typeName]
		if !ok {
			t.Fatalf("expected ephemeral resource %q in provider schema", typeName)
		}
		desc := strings.ToLower(es.Block.Description)
		if !strings.Contains(desc, "warning") || !strings.Contains(desc, "ensure") {
			t.Fatalf("expected %s schema description to warn on Ensure side effects, got: %q", typeName, es.Block.Description)
		}
	}
}

// --- F16 Tier 2: data "namespace_registry_repositories" ---

func TestTier2_F16_RegistryRepositories_EmptyList(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Registry.ListRepositoriesFunc = func(ctx context.Context, req *registryv1beta.ListRepositoriesRequest) (*registryv1beta.ListRepositoriesResponse, error) {
		return &registryv1beta.ListRepositoriesResponse{}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_registry_repositories" "all" {}

output "count" {
  value = length(data.namespace_registry_repositories.all.repositories)
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["count"].Value != float64(0) {
		t.Fatalf("expected 0 repositories, got %v", outs["count"].Value)
	}
}

func TestTier2_F16_RegistryRepositories_PaginationCycleAborts(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Registry.ListRepositoriesFunc = func(ctx context.Context, req *registryv1beta.ListRepositoriesRequest) (*registryv1beta.ListRepositoriesResponse, error) {
		return &registryv1beta.ListRepositoriesResponse{
			Repositories:     []*registryv1beta.Repository{{Name: "loop/repo"}},
			PaginationCursor: []byte("same-cursor"),
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_registry_repositories" "all" {}
`)
	h.Init()
	_, stderr, _ := h.ApplyExpectError(stdTokenEnv())
	if !strings.Contains(strings.ToLower(stderr), "cycle") && !strings.Contains(strings.ToLower(stderr), "cursor") {
		t.Fatalf("expected pagination cycle diagnostic, got: %s", stderr)
	}
}

func TestTier2_F16_RegistryRepositories_ThreePagesUnsortedSorted(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Registry.ListRepositoriesFunc = func(ctx context.Context, req *registryv1beta.ListRepositoriesRequest) (*registryv1beta.ListRepositoriesResponse, error) {
		switch string(req.GetPaginationCursor()) {
		case "":
			return &registryv1beta.ListRepositoriesResponse{Repositories: []*registryv1beta.Repository{{Name: "c/repo"}}, PaginationCursor: []byte("p2")}, nil
		case "p2":
			return &registryv1beta.ListRepositoriesResponse{Repositories: []*registryv1beta.Repository{{Name: "a/repo"}}, PaginationCursor: []byte("p3")}, nil
		case "p3":
			return &registryv1beta.ListRepositoriesResponse{Repositories: []*registryv1beta.Repository{{Name: "b/repo"}}}, nil
		default:
			return nil, fmt.Errorf("unexpected cursor")
		}
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_registry_repositories" "all" {}

output "names" {
  value = [for r in data.namespace_registry_repositories.all.repositories : r.name]
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	names := outs["names"].Value.([]any)
	want := []string{"a/repo", "b/repo", "c/repo"}
	for i, w := range want {
		if names[i] != w {
			t.Fatalf("expected sorted %v, got %v", want, names)
		}
	}
}

func TestTier2_F16_RegistryRepositories_PermissionDeniedRedacted(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	const leaked = "nsct_f16_secret_leak"
	h.Registry.ListRepositoriesFunc = func(ctx context.Context, req *registryv1beta.ListRepositoriesRequest) (*registryv1beta.ListRepositoriesResponse, error) {
		return nil, status.Errorf(codes.PermissionDenied, "denied for %s", leaked)
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_registry_repositories" "all" {}
`)
	h.Init()
	out, errOut, _ := h.ApplyExpectError(stdTokenEnv())
	h.AssertNoSecretsInArtifacts([]string{leaked}, out, errOut)
}

func TestTier2_F16_RegistryRepositories_UnavailableRetried(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	var attempts atomic.Int32
	h.Registry.ListRepositoriesFunc = func(ctx context.Context, req *registryv1beta.ListRepositoriesRequest) (*registryv1beta.ListRepositoriesResponse, error) {
		if attempts.Add(1) < 3 {
			return nil, status.Errorf(codes.Unavailable, "retry")
		}
		return &registryv1beta.ListRepositoriesResponse{Repositories: []*registryv1beta.Repository{{Name: "ok/repo"}}}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_registry_repositories" "all" {}

output "name" {
  value = data.namespace_registry_repositories.all.repositories[0].name
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["name"].Value != "ok/repo" {
		t.Fatalf("expected ok/repo, got %v", outs["name"].Value)
	}
}

// --- F17 Tier 2: data "namespace_registry_tags" ---

func TestTier2_F17_RegistryTags_EmptyTagList(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Registry.ListTagsFunc = func(ctx context.Context, req *registryv1beta.ListTagsRequest) (*registryv1beta.ListTagsResponse, error) {
		return &registryv1beta.ListTagsResponse{}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_registry_tags" "t" {
  repository = "app/empty"
}

output "count" {
  value = length(data.namespace_registry_tags.t.tags)
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["count"].Value != float64(0) {
		t.Fatalf("expected 0 tags, got %v", outs["count"].Value)
	}
}

func TestTier2_F17_RegistryTags_NotFoundAndEmptyRepoValidation(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Registry.ListTagsFunc = func(ctx context.Context, req *registryv1beta.ListTagsRequest) (*registryv1beta.ListTagsResponse, error) {
		return nil, status.Errorf(codes.NotFound, "repository %q not found", req.GetRepository())
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_registry_tags" "t" {
  repository = ""
}
`)
	h.Init()
	if _, _, err := h.Validate(); err == nil {
		t.Fatal("expected validate error for empty repository")
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_registry_tags" "t" {
  repository = "app/nonexistent"
}
`)
	_, stderr, _ := h.ApplyExpectError(stdTokenEnv())
	if !containsNormalized(stderr, "Not Found") && !containsNormalized(stderr, "app/nonexistent") {
		t.Fatalf("expected NotFound diagnostic, got: %s", stderr)
	}
}

func TestTier2_F17_RegistryTags_PaginationCycleAborts(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Registry.ListTagsFunc = func(ctx context.Context, req *registryv1beta.ListTagsRequest) (*registryv1beta.ListTagsResponse, error) {
		return &registryv1beta.ListTagsResponse{
			Tags:             []*registryv1beta.Tag{{Tag: "v1"}},
			PaginationCursor: []byte("tag-loop"),
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_registry_tags" "t" {
  repository = "app/loop"
}
`)
	h.Init()
	_, stderr, _ := h.ApplyExpectError(stdTokenEnv())
	if !strings.Contains(strings.ToLower(stderr), "cycle") && !strings.Contains(strings.ToLower(stderr), "cursor") {
		t.Fatalf("expected pagination cycle error, got: %s", stderr)
	}
}

func TestTier2_F17_RegistryTags_UnknownRepositoryDeferral(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Registry.ListTagsFunc = func(ctx context.Context, req *registryv1beta.ListTagsRequest) (*registryv1beta.ListTagsResponse, error) {
		return &registryv1beta.ListTagsResponse{
			Tags: []*registryv1beta.Tag{{Tag: "latest"}},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
resource "terraform_data" "repo_holder" {
  input = "app/deferred"
}

data "namespace_registry_tags" "t" {
  repository = terraform_data.repo_holder.output
}

output "tag" {
  value = data.namespace_registry_tags.t.tags[0].tag
}
`)
	h.Init()
	_, planErr, err := h.Plan(stdTokenEnv())
	h.AssertRPCNotCalled("/namespace.cloud.registry.v1beta.ContainerRegistryService/ListTags")
	if err != nil {
		if !containsNormalized(planErr, "Unknown Data Source Configuration") {
			t.Fatalf("unexpected plan error: %v\n%s", err, planErr)
		}
		h.Apply(stdTokenEnv(), "-target=terraform_data.repo_holder")
	}
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["tag"].Value != "latest" {
		t.Fatalf("expected latest, got %v", outs["tag"].Value)
	}
}

func TestTier2_F17_RegistryTags_PermissionDeniedRedacted(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	const leaked = "nsct_f17_secret_leak"
	h.Registry.ListTagsFunc = func(ctx context.Context, req *registryv1beta.ListTagsRequest) (*registryv1beta.ListTagsResponse, error) {
		return nil, status.Errorf(codes.PermissionDenied, "denied token %s", leaked)
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_registry_tags" "t" {
  repository = "app/denied"
}
`)
	h.Init()
	out, errOut, _ := h.ApplyExpectError(stdTokenEnv())
	h.AssertNoSecretsInArtifacts([]string{leaked}, out, errOut)
}
