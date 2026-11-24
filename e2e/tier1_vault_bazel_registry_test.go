//go:build e2e

package e2e_test

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	bazelv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/integrations/bazel/v1beta"
	registryv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/registry/v1beta"
	vaultv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/vault/v1beta"
	stdlib "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/stdlib"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func writeVaultConsumerModule(h *Harness) {
	h.WriteFile("modules/vault_consumer/main.tf", `
variable "secret_val" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "terraform_data" "assert" {
  lifecycle {
    precondition {
      condition     = length(var.secret_val) > 0
      error_message = "secret_val must be non-empty"
    }
  }
}
`)
}

type vaultStore struct {
	mu      sync.Mutex
	objects map[string]*vaultv1beta.VaultObjectMetadata
	values  map[string]string
	seq     int
}

func setupStatefulVaultMock(h *Harness) *vaultStore {
	st := &vaultStore{
		objects: make(map[string]*vaultv1beta.VaultObjectMetadata),
		values:  make(map[string]string),
	}

	h.Vault.CreateObjectFunc = func(ctx context.Context, req *vaultv1beta.CreateObjectRequest) (*vaultv1beta.VaultObjectMetadata, error) {
		st.mu.Lock()
		defer st.mu.Unlock()
		st.seq++
		id := fmt.Sprintf("sec_e2e_%d", st.seq)
		meta := &vaultv1beta.VaultObjectMetadata{
			ObjectId:    id,
			Description: req.GetDescription(),
			Version:     "v1",
			CreatedAt:   timestamppb.New(time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)),
			Labels:      req.GetLabels(),
		}
		st.objects[id] = proto.Clone(meta).(*vaultv1beta.VaultObjectMetadata)
		st.values[id] = req.GetValue()
		return proto.Clone(meta).(*vaultv1beta.VaultObjectMetadata), nil
	}

	h.Vault.ListObjectsFunc = func(ctx context.Context, req *vaultv1beta.ListObjectsRequest) (*vaultv1beta.ListObjectsResponse, error) {
		st.mu.Lock()
		defer st.mu.Unlock()
		out := make([]*vaultv1beta.VaultObjectMetadata, 0, len(st.objects))
		for _, obj := range st.objects {
			out = append(out, proto.Clone(obj).(*vaultv1beta.VaultObjectMetadata))
		}
		return &vaultv1beta.ListObjectsResponse{Objects: out}, nil
	}

	h.Vault.UpdateObjectFunc = func(ctx context.Context, req *vaultv1beta.UpdateObjectRequest) (*vaultv1beta.VaultObjectMetadata, error) {
		st.mu.Lock()
		defer st.mu.Unlock()
		obj, ok := st.objects[req.GetObjectId()]
		if !ok || obj.GetDeletedAt() != nil {
			return nil, status.Errorf(codes.NotFound, "object %q not found", req.GetObjectId())
		}
		if req.GetIfVersionMatches() != "" && req.GetIfVersionMatches() != obj.GetVersion() {
			return nil, status.Errorf(codes.FailedPrecondition, "version mismatch: got %q, want %q", req.GetIfVersionMatches(), obj.GetVersion())
		}
		obj.Version = obj.GetVersion() + ".next"
		st.values[req.GetObjectId()] = req.GetNewValue()
		return proto.Clone(obj).(*vaultv1beta.VaultObjectMetadata), nil
	}

	h.Vault.DeleteObjectFunc = func(ctx context.Context, req *vaultv1beta.DeleteObjectRequest) (*emptypb.Empty, error) {
		st.mu.Lock()
		defer st.mu.Unlock()
		obj, ok := st.objects[req.GetObjectId()]
		if !ok {
			return nil, status.Errorf(codes.NotFound, "object %q not found", req.GetObjectId())
		}
		if req.GetIfVersionMatches() != "" && req.GetIfVersionMatches() != obj.GetVersion() {
			return nil, status.Errorf(codes.FailedPrecondition, "version mismatch on delete: got %q, want %q", req.GetIfVersionMatches(), obj.GetVersion())
		}
		delete(st.objects, req.GetObjectId())
		delete(st.values, req.GetObjectId())
		return &emptypb.Empty{}, nil
	}

	return st
}

// --- F9: ephemeral "namespace_vault_secret" ---

func TestTier1_F9_EphemeralVaultSecret_RevealableValue(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)
	writeVaultConsumerModule(h)

	const secretVal = "super-secret-vault-value-f9-001"
	h.Vault.DescribeObjectFunc = func(ctx context.Context, req *vaultv1beta.DescribeObjectRequest) (*vaultv1beta.DescribeObjectResponse, error) {
		return &vaultv1beta.DescribeObjectResponse{
			Metadata: &vaultv1beta.VaultObjectMetadata{
				ObjectId:    req.GetObjectId(),
				Description: "API key",
				Version:     "v3",
				CreatedAt:   timestamppb.New(time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)),
				Labels:      []*stdlib.Label{{Name: "env", Value: "prod"}},
			},
			Value: secretVal,
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
ephemeral "namespace_vault_secret" "s" {
  object_id = "sec_rev_1"
}

module "consumer" {
  source     = "./modules/vault_consumer"
  secret_val = ephemeral.namespace_vault_secret.s.value
}
`)

	h.Init()
	_, _, planOut, planErr := h.PlanJSON(stdTokenEnv())
	applyOut, applyErr := h.Apply(stdTokenEnv())
	h.AssertNoSecretsInArtifacts([]string{secretVal}, planOut, planErr, applyOut, applyErr)
	h.AssertRPCCalled("/namespace.cloud.vault.v1beta.VaultService/DescribeObject")
}

func TestTier1_F9_EphemeralVaultSecret_VersionAndTimestamps(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.WriteFile("modules/ver_check/main.tf", `
variable "ver" {
  type      = string
  ephemeral = true
}
variable "created_at" {
  type      = string
  ephemeral = true
}
variable "expected_summary" {
  type = string
}
resource "terraform_data" "assert" {
  lifecycle {
    precondition {
      condition     = "${var.ver}@${var.created_at}" == var.expected_summary
      error_message = "version and created_at mismatch"
    }
  }
}
`)

	const secretVal = "current-secret-val-f9-ver"
	h.Vault.DescribeObjectFunc = func(ctx context.Context, req *vaultv1beta.DescribeObjectRequest) (*vaultv1beta.DescribeObjectResponse, error) {
		return &vaultv1beta.DescribeObjectResponse{
			Metadata: &vaultv1beta.VaultObjectMetadata{
				ObjectId:  req.GetObjectId(),
				Version:   "v2",
				CreatedAt: timestamppb.New(time.Date(2026, 3, 2, 0, 0, 0, 0, time.UTC)),
			},
			Value: secretVal,
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
ephemeral "namespace_vault_secret" "s" {
  object_id = "sec_ver_1"
}

module "check" {
  source           = "./modules/ver_check"
  ver              = ephemeral.namespace_vault_secret.s.version
  created_at       = ephemeral.namespace_vault_secret.s.created_at
  expected_summary = "v2@2026-03-02T00:00:00Z"
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	h.AssertNoSecretsInArtifacts([]string{secretVal})
}

func TestTier1_F9_EphemeralVaultSecret_LabelsAndMetadata(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.WriteFile("modules/meta_check/main.tf", `
variable "desc" {
  type      = string
  ephemeral = true
}
variable "env_label" {
  type      = string
  ephemeral = true
}
variable "expected_summary" {
  type = string
}
resource "terraform_data" "assert" {
  lifecycle {
    precondition {
      condition     = "${var.desc}:${var.env_label}" == var.expected_summary
      error_message = "description and env_label mismatch"
    }
  }
}
`)

	const secretVal = "secret-meta-check-val"
	h.Vault.DescribeObjectFunc = func(ctx context.Context, req *vaultv1beta.DescribeObjectRequest) (*vaultv1beta.DescribeObjectResponse, error) {
		return &vaultv1beta.DescribeObjectResponse{
			Metadata: &vaultv1beta.VaultObjectMetadata{
				ObjectId:    req.GetObjectId(),
				Description: "DB password",
				Version:     "v1",
				CreatedAt:   timestamppb.New(time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)),
				Labels:      []*stdlib.Label{{Name: "env", Value: "staging"}},
			},
			Value: secretVal,
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
ephemeral "namespace_vault_secret" "s" {
  object_id = "sec_lbl_1"
}

module "check" {
  source           = "./modules/meta_check"
  desc             = ephemeral.namespace_vault_secret.s.description
  env_label        = ephemeral.namespace_vault_secret.s.labels["env"]
  expected_summary = "DB password:staging"
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	h.AssertNoSecretsInArtifacts([]string{secretVal})
}

func TestTier1_F9_EphemeralVaultSecret_BinaryPlanAndStateZeroLeak(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)
	writeVaultConsumerModule(h)

	const secretVal = "ultra-sensitive-binary-scan-token-999"
	h.Vault.DescribeObjectFunc = func(ctx context.Context, req *vaultv1beta.DescribeObjectRequest) (*vaultv1beta.DescribeObjectResponse, error) {
		return &vaultv1beta.DescribeObjectResponse{
			Metadata: &vaultv1beta.VaultObjectMetadata{ObjectId: req.GetObjectId(), Version: "v1"},
			Value:    secretVal,
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
ephemeral "namespace_vault_secret" "s" {
  object_id = "sec_scan_1"
}

module "consumer" {
  source     = "./modules/vault_consumer"
  secret_val = ephemeral.namespace_vault_secret.s.value
}
`)

	h.Init()
	plan, _, planOut, planErr := h.PlanJSON(stdTokenEnv())
	h.AssertNoNamespaceResourceChanges(plan)
	applyOut, applyErr := h.Apply(stdTokenEnv())
	h.AssertNoSecretsInArtifacts([]string{secretVal}, planOut, planErr, applyOut, applyErr)

	raw, _ := h.ReadRawState()
	h.AssertNoNamespaceResourcesInState(raw)
}

func TestTier1_F9_EphemeralVaultSecret_GlobalEndpointRouting(t *testing.T) {
	t.Parallel()
	h := NewSplitHarness(t)

	h.Vault.DescribeObjectFunc = func(ctx context.Context, req *vaultv1beta.DescribeObjectRequest) (*vaultv1beta.DescribeObjectResponse, error) {
		return &vaultv1beta.DescribeObjectResponse{
			Metadata: &vaultv1beta.VaultObjectMetadata{ObjectId: req.GetObjectId(), Version: "v1"},
			Value:    "ephemeral-routed-secret",
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
ephemeral "namespace_vault_secret" "s" {
  object_id = "sec_route_1"
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	h.AssertRPCCalledOnEndpoint("global", "/namespace.cloud.vault.v1beta.VaultService/DescribeObject")
}

// --- F10: resource "namespace_vault_secret" (WriteOnly value_wo) ---

func TestTier1_F10_VaultSecretResource_CreateAndMetadataOnlyRead(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)
	setupStatefulVaultMock(h)

	const secretVal = "write-only-secret-initial-v1"
	h.WriteMainTF(h.stdProviderHCL() + `
variable "secret_input" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "namespace_vault_secret" "s" {
  value_wo         = var.secret_input
  value_wo_version = 1
  description      = "Service API token"
  revealable       = true
  labels = {
    env  = "prod"
    team = "core"
  }
}

output "object_id" {
  value = namespace_vault_secret.s.object_id
}

output "version" {
  value = namespace_vault_secret.s.version
}
`)

	env := append(stdTokenEnv(), "TF_VAR_secret_input="+secretVal)
	h.Init()
	_, _, planOut, planErr := h.PlanJSON(env)
	applyOut, applyErr := h.Apply(env)
	refreshOut, refreshErr := h.Refresh(env)
	h.AssertNoSecretsInArtifacts([]string{secretVal}, planOut, planErr, applyOut, applyErr, refreshOut, refreshErr)

	h.AssertRPCCalled("/namespace.cloud.vault.v1beta.VaultService/CreateObject")
	h.AssertRPCCalled("/namespace.cloud.vault.v1beta.VaultService/ListObjects")
	h.AssertRPCNotCalled("/namespace.cloud.vault.v1beta.VaultService/DescribeObject")

	outs := h.OutputJSON(env)
	if outs["object_id"].Value != "sec_e2e_1" || outs["version"].Value != "v1" {
		t.Fatalf("unexpected outputs: %+v", outs)
	}
}

func TestTier1_F10_VaultSecretResource_RotateViaVersionBump(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)
	st := setupStatefulVaultMock(h)

	const val1 = "write-only-val-v1"
	const val2 = "write-only-val-v2"

	hclTemplate := h.stdProviderHCL() + `
variable "secret_input" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "namespace_vault_secret" "s" {
  value_wo         = var.secret_input
  value_wo_version = %d
  description      = "Rotatable secret"
  revealable       = false
}

output "version" {
  value = namespace_vault_secret.s.version
}
`

	h.WriteMainTF(fmt.Sprintf(hclTemplate, 1))
	env1 := append(stdTokenEnv(), "TF_VAR_secret_input="+val1)
	h.Init()
	h.Apply(env1)

	h.WriteMainTF(fmt.Sprintf(hclTemplate, 2))
	env2 := append(stdTokenEnv(), "TF_VAR_secret_input="+val2)
	applyOut, applyErr := h.Apply(env2)

	h.AssertNoSecretsInArtifacts([]string{val1, val2}, applyOut, applyErr)
	h.AssertRPCCalled("/namespace.cloud.vault.v1beta.VaultService/UpdateObject")
	h.AssertRPCNotCalled("/namespace.cloud.vault.v1beta.VaultService/DescribeObject")

	st.mu.Lock()
	gotStored := st.values["sec_e2e_1"]
	st.mu.Unlock()
	if gotStored != val2 {
		t.Fatalf("expected server value %q after rotation, got %q", val2, gotStored)
	}
	outs := h.OutputJSON(env2)
	if outs["version"].Value != "v1.next" {
		t.Fatalf("expected rotated version v1.next, got %v", outs["version"].Value)
	}
}

func TestTier1_F10_VaultSecretResource_UnchangedVersionSkipsUpdate(t *testing.T) {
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
  description      = "Stable secret"
}
`)

	env := append(stdTokenEnv(), "TF_VAR_secret_input=stable-secret-val")
	h.Init()
	h.Apply(env)
	h.ResetRPCCalls()

	stdout, stderr, err := h.Plan(env, "-detailed-exitcode")
	if err != nil {
		t.Fatalf("expected zero-diff plan when value_wo_version unchanged, got err=%v\n%s\n%s", err, stdout, stderr)
	}
	h.AssertRPCNotCalled("/namespace.cloud.vault.v1beta.VaultService/UpdateObject")
	h.AssertRPCNotCalled("/namespace.cloud.vault.v1beta.VaultService/DescribeObject")
}

func TestTier1_F10_VaultSecretResource_ImportByObjectID(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)
	st := setupStatefulVaultMock(h)

	st.mu.Lock()
	st.objects["sec_preexisting_1"] = &vaultv1beta.VaultObjectMetadata{
		ObjectId:    "sec_preexisting_1",
		Description: "Pre-existing secret",
		Version:     "v9",
		CreatedAt:   timestamppb.New(time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)),
		Labels:      []*stdlib.Label{{Name: "origin", Value: "manual"}},
	}
	st.values["sec_preexisting_1"] = "must-never-be-read-or-stored"
	st.mu.Unlock()

	h.WriteMainTF(h.stdProviderHCL() + `
variable "secret_input" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "namespace_vault_secret" "s" {
  value_wo         = var.secret_input
  value_wo_version = 1
  description      = "Pre-existing secret"
  labels = {
    origin = "manual"
  }
}
`)

	env := append(stdTokenEnv(), "TF_VAR_secret_input=replacement-value")
	h.Init()
	h.Import(env, "namespace_vault_secret.s", "sec_preexisting_1")

	h.AssertRPCCalled("/namespace.cloud.vault.v1beta.VaultService/ListObjects")
	h.AssertRPCNotCalled("/namespace.cloud.vault.v1beta.VaultService/DescribeObject")
	h.AssertNoSecretsInArtifacts([]string{"must-never-be-read-or-stored"})
}

func TestTier1_F10_VaultSecretResource_DeleteWithIfVersionMatches(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)
	setupStatefulVaultMock(h)

	var mu sync.Mutex
	var deleteIfVersion string
	origDelete := h.Vault.DeleteObjectFunc
	h.Vault.DeleteObjectFunc = func(ctx context.Context, req *vaultv1beta.DeleteObjectRequest) (*emptypb.Empty, error) {
		mu.Lock()
		deleteIfVersion = req.GetIfVersionMatches()
		mu.Unlock()
		return origDelete(ctx, req)
	}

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

	env := append(stdTokenEnv(), "TF_VAR_secret_input=to-be-deleted-secret")
	h.Init()
	h.Apply(env)
	h.Destroy(env)

	h.AssertRPCCalled("/namespace.cloud.vault.v1beta.VaultService/DeleteObject")
	h.AssertRPCNotCalled("/namespace.cloud.vault.v1beta.VaultService/DescribeObject")
	mu.Lock()
	gotIfVer := deleteIfVersion
	mu.Unlock()
	if gotIfVer != "v1" {
		t.Fatalf("expected DeleteObject if_version_matches=\"v1\", got %q", gotIfVer)
	}
}

// --- F11: ephemeral "namespace_bazel_cluster" ---

func writeBazelClusterConsumerModule(h *Harness) {
	h.WriteFile("modules/bazel_consumer/main.tf", `
variable "scheduler_endpoint" {
  type      = string
  ephemeral = true
}
variable "storage_endpoint" {
  type      = string
  ephemeral = true
}
variable "jobs" {
  type      = number
  ephemeral = true
}
variable "expected_summary" {
  type    = string
  default = ""
}
resource "terraform_data" "assert" {
  lifecycle {
    precondition {
      condition     = length(var.scheduler_endpoint) > 0 && length(var.storage_endpoint) > 0 && var.jobs > 0 && (var.expected_summary == "" || "${var.scheduler_endpoint}|${var.storage_endpoint}|${var.jobs}" == var.expected_summary)
      error_message = "bazel cluster fields invalid or mismatched"
    }
  }
}
`)
}

func TestTier1_F11_BazelCluster_DefaultInputsMTLS(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)
	writeBazelClusterConsumerModule(h)

	h.Bazel.EnsureClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureClusterRequest) (*bazelv1beta.EnsureClusterResponse, error) {
		return &bazelv1beta.EnsureClusterResponse{
			SchedulerEndpoint:                     "rbe.namespaceapis.com:443",
			StorageEndpoint:                       "cas.namespaceapis.com:443",
			RecommendedBazelJobs:                  32,
			RecommendedBazelRemoteTimeoutSeconds:  60,
			RecommendedBazelRemoteLocalFallback:   true,
			RecommendedBazelRemoteDownloadOutputs: "toplevel",
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
ephemeral "namespace_bazel_cluster" "rbe" {}

module "consumer" {
  source             = "./modules/bazel_consumer"
  scheduler_endpoint = ephemeral.namespace_bazel_cluster.rbe.scheduler_endpoint
  storage_endpoint   = ephemeral.namespace_bazel_cluster.rbe.storage_endpoint
  jobs               = ephemeral.namespace_bazel_cluster.rbe.recommended_bazel_jobs
  expected_summary   = "rbe.namespaceapis.com:443|cas.namespaceapis.com:443|32"
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	h.AssertRPCCalled("/namespace.cloud.integrations.bazel.v1beta.BazelService/EnsureCluster")
}

func TestTier1_F11_BazelCluster_StaticAuthWithRemoteAsset(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.WriteFile("modules/asset_consumer/main.tf", `
variable "remote_asset_endpoint" {
  type      = string
  ephemeral = true
}
variable "expected_endpoint" {
  type = string
}
resource "terraform_data" "assert" {
  lifecycle {
    precondition {
      condition     = var.remote_asset_endpoint == var.expected_endpoint
      error_message = "remote_asset_endpoint mismatch"
    }
  }
}
`)

	var mu sync.Mutex
	var gotReq *bazelv1beta.EnsureClusterRequest
	h.Bazel.EnsureClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureClusterRequest) (*bazelv1beta.EnsureClusterResponse, error) {
		cloned := proto.Clone(req).(*bazelv1beta.EnsureClusterRequest)
		mu.Lock()
		gotReq = cloned
		mu.Unlock()
		return &bazelv1beta.EnsureClusterResponse{
			SchedulerEndpoint:   "rbe-static.namespaceapis.com:443",
			StorageEndpoint:     "cas-static.namespaceapis.com:443",
			RemoteAssetEndpoint: "asset-static.namespaceapis.com:443",
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
ephemeral "namespace_bazel_cluster" "rbe" {
  key                     = "ci-rbe"
  auth_mode               = "BAZEL_EXECUTION_AUTH_MODE_STATIC"
  enable_remote_asset_api = true
}

module "consumer" {
  source                = "./modules/asset_consumer"
  remote_asset_endpoint = ephemeral.namespace_bazel_cluster.rbe.remote_asset_endpoint
  expected_endpoint     = "asset-static.namespaceapis.com:443"
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	mu.Lock()
	var reqSnap *bazelv1beta.EnsureClusterRequest
	if gotReq != nil {
		reqSnap = proto.Clone(gotReq).(*bazelv1beta.EnsureClusterRequest)
	}
	mu.Unlock()
	if reqSnap.GetKey() != "ci-rbe" || reqSnap.GetAuthMode() != bazelv1beta.BazelExecutionAuthMode_BAZEL_EXECUTION_AUTH_MODE_STATIC || !reqSnap.GetEnableRemoteAssetApi() {
		t.Fatalf("unexpected EnsureClusterRequest: %+v", reqSnap)
	}
}

func TestTier1_F11_BazelCluster_MTLSAuthExplicit(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.WriteFile("modules/bes_consumer/main.tf", `
variable "bes_url" {
  type      = string
  ephemeral = true
}
variable "domains" {
  type      = list(string)
  ephemeral = true
}
variable "expected_info" {
  type = string
}
resource "terraform_data" "assert" {
  lifecycle {
    precondition {
      condition     = "${var.bes_url}:${join(",", var.domains)}" == var.expected_info
      error_message = "build_event_results_url and credential_helper_domains mismatch"
    }
  }
}
`)

	h.Bazel.EnsureClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureClusterRequest) (*bazelv1beta.EnsureClusterResponse, error) {
		return &bazelv1beta.EnsureClusterResponse{
			SchedulerEndpoint:       "rbe.ns:443",
			StorageEndpoint:         "cas.ns:443",
			BuildEventEndpoint:      "bes.ns:443",
			BuildEventResultsUrl:    "https://cloud.namespace.so/bes",
			CredentialHelperDomains: []string{"namespaceapis.com", "nscr.io"},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
ephemeral "namespace_bazel_cluster" "rbe" {
  key       = "mtls-rbe"
  auth_mode = "BAZEL_EXECUTION_AUTH_MODE_MTLS"
}

module "consumer" {
  source        = "./modules/bes_consumer"
  bes_url       = ephemeral.namespace_bazel_cluster.rbe.build_event_results_url
  domains       = ephemeral.namespace_bazel_cluster.rbe.credential_helper_domains
  expected_info = "https://cloud.namespace.so/bes:namespaceapis.com,nscr.io"
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
}

func TestTier1_F11_BazelCluster_RecommendedFlagsTypes(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.WriteFile("modules/flags_consumer/main.tf", `
variable "jobs" {
  type      = number
  ephemeral = true
}
variable "timeout" {
  type      = number
  ephemeral = true
}
variable "fallback" {
  type      = bool
  ephemeral = true
}
variable "download" {
  type      = string
  ephemeral = true
}
variable "expected_flags" {
  type = string
}
resource "terraform_data" "assert" {
  lifecycle {
    precondition {
      condition     = "${var.jobs}:${var.timeout}:${var.fallback}:${var.download}" == var.expected_flags
      error_message = "recommended bazel flags mismatch"
    }
  }
}
`)

	h.Bazel.EnsureClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureClusterRequest) (*bazelv1beta.EnsureClusterResponse, error) {
		return &bazelv1beta.EnsureClusterResponse{
			SchedulerEndpoint:                     "rbe.ns:443",
			StorageEndpoint:                       "cas.ns:443",
			RecommendedBazelJobs:                  128,
			RecommendedBazelRemoteTimeoutSeconds:  120,
			RecommendedBazelRemoteLocalFallback:   false,
			RecommendedBazelRemoteDownloadOutputs: "minimal",
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
ephemeral "namespace_bazel_cluster" "rbe" {
  key = "flags-rbe"
}

module "consumer" {
  source         = "./modules/flags_consumer"
  jobs           = ephemeral.namespace_bazel_cluster.rbe.recommended_bazel_jobs
  timeout        = ephemeral.namespace_bazel_cluster.rbe.recommended_bazel_remote_timeout_seconds
  fallback       = ephemeral.namespace_bazel_cluster.rbe.recommended_bazel_remote_local_fallback
  download       = ephemeral.namespace_bazel_cluster.rbe.recommended_bazel_remote_download_outputs
  expected_flags = "128:120:false:minimal"
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
}

func TestTier1_F11_BazelCluster_GlobalEndpointRoutingAndNoState(t *testing.T) {
	t.Parallel()
	h := NewSplitHarness(t)

	h.Bazel.EnsureClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureClusterRequest) (*bazelv1beta.EnsureClusterResponse, error) {
		return &bazelv1beta.EnsureClusterResponse{SchedulerEndpoint: "s:443", StorageEndpoint: "c:443"}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
ephemeral "namespace_bazel_cluster" "rbe" {
  key = "routed"
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	h.AssertRPCCalledOnEndpoint("global", "/namespace.cloud.integrations.bazel.v1beta.BazelService/EnsureCluster")
	raw, _ := h.ReadRawState()
	if len(raw.Resources) != 0 {
		t.Fatalf("expected 0 resources in state, got %d", len(raw.Resources))
	}
}

// --- F12: ephemeral "namespace_bazel_storage_cluster" ---

func writeBazelStorageConsumerModule(h *Harness) {
	h.WriteFile("modules/bazel_storage_consumer/main.tf", `
variable "storage_endpoint" {
  type      = string
  ephemeral = true
}
variable "upload_local" {
  type      = bool
  ephemeral = true
}
variable "expected_summary" {
  type    = string
  default = ""
}
resource "terraform_data" "assert" {
  lifecycle {
    precondition {
      condition     = length(var.storage_endpoint) > 0 && var.upload_local != null && (var.expected_summary == "" || "${var.storage_endpoint}|${var.upload_local}" == var.expected_summary)
      error_message = "bazel storage cluster fields invalid or mismatched"
    }
  }
}
`)
}

func TestTier1_F12_BazelStorageCluster_ReadWriteMTLS(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)
	writeBazelStorageConsumerModule(h)

	var mu sync.Mutex
	var gotReq *bazelv1beta.EnsureStorageClusterRequest
	h.Bazel.EnsureStorageClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureStorageClusterRequest) (*bazelv1beta.EnsureStorageClusterResponse, error) {
		cloned := proto.Clone(req).(*bazelv1beta.EnsureStorageClusterRequest)
		mu.Lock()
		gotReq = cloned
		mu.Unlock()
		return &bazelv1beta.EnsureStorageClusterResponse{
			StorageEndpoint:                          "cas-rw.namespaceapis.com:443",
			RemoteAssetEndpoint:                      "asset-rw.namespaceapis.com:443",
			BuildEventEndpoint:                       "bes-rw.namespaceapis.com:443",
			BuildEventResultsUrl:                     "https://cloud.namespace.so/bes",
			RecommendedBazelRemoteUploadLocalResults: true,
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
ephemeral "namespace_bazel_storage_cluster" "cas" {
  key                     = "ci-cas"
  auth_mode               = "BAZEL_EXECUTION_AUTH_MODE_MTLS"
  access_mode             = "BAZEL_STORAGE_ACCESS_MODE_READ_WRITE"
  enable_remote_asset_api = true
}

module "consumer" {
  source           = "./modules/bazel_storage_consumer"
  storage_endpoint = ephemeral.namespace_bazel_storage_cluster.cas.storage_endpoint
  upload_local     = ephemeral.namespace_bazel_storage_cluster.cas.recommended_bazel_remote_upload_local_results
  expected_summary = "cas-rw.namespaceapis.com:443|true"
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	mu.Lock()
	var reqSnap *bazelv1beta.EnsureStorageClusterRequest
	if gotReq != nil {
		reqSnap = proto.Clone(gotReq).(*bazelv1beta.EnsureStorageClusterRequest)
	}
	mu.Unlock()
	if reqSnap.GetAccessMode() != bazelv1beta.BazelStorageAccessMode_BAZEL_STORAGE_ACCESS_MODE_READ_WRITE ||
		reqSnap.GetAuthMode() != bazelv1beta.BazelExecutionAuthMode_BAZEL_EXECUTION_AUTH_MODE_MTLS ||
		!reqSnap.GetEnableRemoteAssetApi() {
		t.Fatalf("unexpected EnsureStorageClusterRequest: %+v", reqSnap)
	}
}

func TestTier1_F12_BazelStorageCluster_ReadOnlyStatic(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)
	writeBazelStorageConsumerModule(h)

	h.Bazel.EnsureStorageClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureStorageClusterRequest) (*bazelv1beta.EnsureStorageClusterResponse, error) {
		return &bazelv1beta.EnsureStorageClusterResponse{
			StorageEndpoint:                          "cas-ro.namespaceapis.com:443",
			RecommendedBazelRemoteUploadLocalResults: false,
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
ephemeral "namespace_bazel_storage_cluster" "cas" {
  key         = "pr-cache"
  auth_mode   = "BAZEL_EXECUTION_AUTH_MODE_STATIC"
  access_mode = "BAZEL_STORAGE_ACCESS_MODE_READ_ONLY"
}

module "consumer" {
  source           = "./modules/bazel_storage_consumer"
  storage_endpoint = ephemeral.namespace_bazel_storage_cluster.cas.storage_endpoint
  upload_local     = ephemeral.namespace_bazel_storage_cluster.cas.recommended_bazel_remote_upload_local_results
  expected_summary = "cas-ro.namespaceapis.com:443|false"
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
}

func TestTier1_F12_BazelStorageCluster_DefaultInputs(t *testing.T) {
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
ephemeral "namespace_bazel_storage_cluster" "cas" {}

module "consumer" {
  source           = "./modules/bazel_storage_consumer"
  storage_endpoint = ephemeral.namespace_bazel_storage_cluster.cas.storage_endpoint
  upload_local     = ephemeral.namespace_bazel_storage_cluster.cas.recommended_bazel_remote_upload_local_results
  expected_summary = "cas-def.ns:443|true"
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
}

func TestTier1_F12_BazelStorageCluster_RemoteAssetDisabled(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.WriteFile("modules/null_asset/main.tf", `
variable "asset_ep" {
  type      = string
  ephemeral = true
}
resource "terraform_data" "assert" {
  lifecycle {
    precondition {
      condition     = var.asset_ep == null
      error_message = "remote_asset_endpoint must be null when empty"
    }
  }
}
`)

	h.Bazel.EnsureStorageClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureStorageClusterRequest) (*bazelv1beta.EnsureStorageClusterResponse, error) {
		return &bazelv1beta.EnsureStorageClusterResponse{
			StorageEndpoint:                          "cas-noasset.ns:443",
			RemoteAssetEndpoint:                      "",
			RecommendedBazelRemoteUploadLocalResults: false,
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
ephemeral "namespace_bazel_storage_cluster" "cas" {
  enable_remote_asset_api = false
}

module "consumer" {
  source   = "./modules/null_asset"
  asset_ep = ephemeral.namespace_bazel_storage_cluster.cas.remote_asset_endpoint
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
}

func TestTier1_F12_BazelStorageCluster_GlobalEndpointRoutingAndNoState(t *testing.T) {
	t.Parallel()
	h := NewSplitHarness(t)

	h.Bazel.EnsureStorageClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureStorageClusterRequest) (*bazelv1beta.EnsureStorageClusterResponse, error) {
		return &bazelv1beta.EnsureStorageClusterResponse{StorageEndpoint: "cas:443"}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
ephemeral "namespace_bazel_storage_cluster" "cas" {
  key = "routed"
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	h.AssertRPCCalledOnEndpoint("global", "/namespace.cloud.integrations.bazel.v1beta.BazelService/EnsureStorageCluster")
	raw, _ := h.ReadRawState()
	if len(raw.Resources) != 0 {
		t.Fatalf("expected 0 resources in state, got %d", len(raw.Resources))
	}
}

// --- F16: data "namespace_registry_repositories" ---

func TestTier1_F16_RegistryRepositories_SinglePage(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Registry.ListRepositoriesFunc = func(ctx context.Context, req *registryv1beta.ListRepositoriesRequest) (*registryv1beta.ListRepositoriesResponse, error) {
		return &registryv1beta.ListRepositoriesResponse{
			Repositories: []*registryv1beta.Repository{
				{Name: "app/api", LastPush: timestamppb.New(time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC))},
				{Name: "app/web", LastPush: timestamppb.New(time.Date(2026, 6, 2, 10, 0, 0, 0, time.UTC))},
			},
		}, nil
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
	if len(names) != 2 || names[0] != "app/api" || names[1] != "app/web" {
		t.Fatalf("unexpected repository names: %v", names)
	}
}

func TestTier1_F16_RegistryRepositories_MultiPagePagination(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Registry.ListRepositoriesFunc = func(ctx context.Context, req *registryv1beta.ListRepositoriesRequest) (*registryv1beta.ListRepositoriesResponse, error) {
		switch string(req.GetPaginationCursor()) {
		case "":
			return &registryv1beta.ListRepositoriesResponse{
				Repositories:     []*registryv1beta.Repository{{Name: "svc/b"}},
				PaginationCursor: []byte("repo-p2"),
			}, nil
		case "repo-p2":
			return &registryv1beta.ListRepositoriesResponse{
				Repositories: []*registryv1beta.Repository{{Name: "svc/a"}},
			}, nil
		default:
			return nil, fmt.Errorf("unexpected cursor %q", string(req.GetPaginationCursor()))
		}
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
	if outs["count"].Value != float64(2) {
		t.Fatalf("expected 2 paginated repositories, got %v", outs["count"].Value)
	}
	h.AssertRPCCalledCount("/namespace.cloud.registry.v1beta.ContainerRegistryService/ListRepositories", 2)
}

func TestTier1_F16_RegistryRepositories_DeterministicSortByName(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Registry.ListRepositoriesFunc = func(ctx context.Context, req *registryv1beta.ListRepositoriesRequest) (*registryv1beta.ListRepositoriesResponse, error) {
		return &registryv1beta.ListRepositoriesResponse{
			Repositories: []*registryv1beta.Repository{
				{Name: "z/repo"},
				{Name: "a/repo"},
				{Name: "m/repo"},
			},
		}, nil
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
	want := []string{"a/repo", "m/repo", "z/repo"}
	for i, w := range want {
		if names[i] != w {
			t.Fatalf("expected sorted repos %v, got %v", want, names)
		}
	}
}

func TestTier1_F16_RegistryRepositories_NilLastPush(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Registry.ListRepositoriesFunc = func(ctx context.Context, req *registryv1beta.ListRepositoriesRequest) (*registryv1beta.ListRepositoriesResponse, error) {
		return &registryv1beta.ListRepositoriesResponse{
			Repositories: []*registryv1beta.Repository{
				{Name: "empty/repo", LastPush: nil},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_registry_repositories" "all" {}

output "last_push" {
  value = data.namespace_registry_repositories.all.repositories[0].last_push
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["last_push"].Value != nil {
		t.Fatalf("expected nil last_push, got %v", outs["last_push"].Value)
	}
}

func TestTier1_F16_RegistryRepositories_GlobalEndpointRouting(t *testing.T) {
	t.Parallel()
	h := NewSplitHarness(t)

	h.Registry.ListRepositoriesFunc = func(ctx context.Context, req *registryv1beta.ListRepositoriesRequest) (*registryv1beta.ListRepositoriesResponse, error) {
		return &registryv1beta.ListRepositoriesResponse{}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_registry_repositories" "all" {}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	h.AssertRPCCalledOnEndpoint("global", "/namespace.cloud.registry.v1beta.ContainerRegistryService/ListRepositories")
}

// --- F17: data "namespace_registry_tags" ---

func TestTier1_F17_RegistryTags_SinglePageWithImageMetadata(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Registry.ListTagsFunc = func(ctx context.Context, req *registryv1beta.ListTagsRequest) (*registryv1beta.ListTagsResponse, error) {
		return &registryv1beta.ListTagsResponse{
			Tags: []*registryv1beta.Tag{
				{
					Tag:       "v1.0.0",
					CreatedAt: timestamppb.New(time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)),
					Image: &registryv1beta.Image{
						Repository: req.GetRepository(),
						Digest:     "sha256:1111aaaa",
						Sizes:      &registryv1beta.Image_Sizes{Total: 4096},
						Labels:     []*stdlib.Label{{Name: "git.sha", Value: "abc123"}},
						Tags:       []string{"v1.0.0", "latest"},
					},
				},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_registry_tags" "t" {
  repository = "app/api"
}

output "digest" {
  value = data.namespace_registry_tags.t.tags[0].image.digest
}

output "size_bytes" {
  value = data.namespace_registry_tags.t.tags[0].image.size_bytes
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["digest"].Value != "sha256:1111aaaa" || outs["size_bytes"].Value != float64(4096) {
		t.Fatalf("unexpected image metadata: %+v", outs)
	}
}

func TestTier1_F17_RegistryTags_MultiPagePagination(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	var mu sync.Mutex
	var seenRepos []string
	h.Registry.ListTagsFunc = func(ctx context.Context, req *registryv1beta.ListTagsRequest) (*registryv1beta.ListTagsResponse, error) {
		mu.Lock()
		seenRepos = append(seenRepos, req.GetRepository())
		mu.Unlock()
		switch string(req.GetPaginationCursor()) {
		case "":
			return &registryv1beta.ListTagsResponse{
				Tags:             []*registryv1beta.Tag{{Tag: "v2", CreatedAt: timestamppb.Now()}},
				PaginationCursor: []byte("tag-p2"),
			}, nil
		case "tag-p2":
			return &registryv1beta.ListTagsResponse{
				Tags: []*registryv1beta.Tag{{Tag: "v1", CreatedAt: timestamppb.Now()}},
			}, nil
		default:
			return nil, fmt.Errorf("unexpected cursor %q", string(req.GetPaginationCursor()))
		}
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_registry_tags" "t" {
  repository = "app/web"
}

output "tags" {
  value = [for t in data.namespace_registry_tags.t.tags : t.tag]
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	mu.Lock()
	gotRepos := append([]string(nil), seenRepos...)
	mu.Unlock()
	if len(gotRepos) != 2 || gotRepos[0] != "app/web" || gotRepos[1] != "app/web" {
		t.Fatalf("expected repository forwarded on all pages, got %v", gotRepos)
	}
	outs := h.OutputJSON(stdTokenEnv())
	tags := outs["tags"].Value.([]any)
	if len(tags) != 2 || tags[0] != "v1" || tags[1] != "v2" {
		t.Fatalf("expected sorted tags [v1 v2], got %v", tags)
	}
}

func TestTier1_F17_RegistryTags_DeterministicSort(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Registry.ListTagsFunc = func(ctx context.Context, req *registryv1beta.ListTagsRequest) (*registryv1beta.ListTagsResponse, error) {
		return &registryv1beta.ListTagsResponse{
			Tags: []*registryv1beta.Tag{
				{Tag: "z-tag"},
				{Tag: "a-tag"},
				{Tag: "m-tag"},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_registry_tags" "t" {
  repository = "app/sort"
}

output "tags" {
  value = [for t in data.namespace_registry_tags.t.tags : t.tag]
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	tags := outs["tags"].Value.([]any)
	want := []string{"a-tag", "m-tag", "z-tag"}
	for i, w := range want {
		if tags[i] != w {
			t.Fatalf("expected sorted tags %v, got %v", want, tags)
		}
	}
}

func TestTier1_F17_RegistryTags_MultipleTagsPerDigest(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Registry.ListTagsFunc = func(ctx context.Context, req *registryv1beta.ListTagsRequest) (*registryv1beta.ListTagsResponse, error) {
		sharedImg := &registryv1beta.Image{
			Repository: "app/multi",
			Digest:     "sha256:shared",
			Tags:       []string{"latest", "v1"},
		}
		return &registryv1beta.ListTagsResponse{
			Tags: []*registryv1beta.Tag{
				{Tag: "latest", Image: sharedImg},
				{Tag: "v1", Image: sharedImg},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_registry_tags" "t" {
  repository = "app/multi"
}

output "digests" {
  value = [for t in data.namespace_registry_tags.t.tags : t.image.digest]
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	digests := outs["digests"].Value.([]any)
	if len(digests) != 2 || digests[0] != "sha256:shared" || digests[1] != "sha256:shared" {
		t.Fatalf("unexpected digests: %v", digests)
	}
}

func TestTier1_F17_RegistryTags_GlobalEndpointRouting(t *testing.T) {
	t.Parallel()
	h := NewSplitHarness(t)

	h.Registry.ListTagsFunc = func(ctx context.Context, req *registryv1beta.ListTagsRequest) (*registryv1beta.ListTagsResponse, error) {
		return &registryv1beta.ListTagsResponse{}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_registry_tags" "t" {
  repository = "app/routed"
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	h.AssertRPCCalledOnEndpoint("global", "/namespace.cloud.registry.v1beta.ContainerRegistryService/ListTags")
}
