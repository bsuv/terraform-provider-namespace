//go:build e2e

package e2e_test

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	buildkite "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/buildkite"
	computev1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/compute/v1beta"
	iamv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/iam/v1beta"
	bazelv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/integrations/bazel/v1beta"
	networkv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/network/v1beta"
	registryv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/registry/v1beta"
	vaultv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/vault/v1beta"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// Scenario 1: End-to-End Buildkite CI Runner Fleet Setup (F1, F2, F3, F7, F8, F10)
func TestTier4_Scenario01_EndToEndBuildkiteFleetSetup(t *testing.T) {
	t.Parallel()
	h := NewSplitHarness(t)
	setupStatefulVaultMock(h)
	mu, current, _ := setupStatefulQueueMock(h, &buildkite.BuildkiteQueue{
		Id:        "bkq_fleet_main",
		QueueName: "linux-x64",
		Cluster:   "ci-prod",
		Organization: &buildkite.Organization{
			OrgSlug: "acme",
			OrgUuid: "org-1",
		},
	})
	h.Queue.ListQueuesFunc = func(ctx context.Context, req *buildkite.ListQueuesRequest) (*buildkite.ListQueuesResponse, error) {
		mu.Lock()
		defer mu.Unlock()
		return &buildkite.ListQueuesResponse{Queues: []*buildkite.BuildkiteQueue{proto.Clone(current).(*buildkite.BuildkiteQueue)}}, nil
	}
	h.EgressPolicy.ListEgressPoliciesFunc = func(ctx context.Context, req *networkv1beta.ListEgressPoliciesRequest) (*networkv1beta.ListEgressPoliciesResponse, error) {
		return &networkv1beta.ListEgressPoliciesResponse{
			Policies: []*networkv1beta.ListEgressPoliciesResponse_EgressPolicyEntry{
				{Revision: 3, Policy: &networkv1beta.EgressPolicy{Tag: "ci-egress", Spec: &networkv1beta.EgressPolicySpec{Mode: networkv1beta.EgressPolicySpec_BLOCK}}},
			},
		}, nil
	}
	h.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
		return &networkv1beta.GetEgressPolicyResponse{
			Revision: 3,
			Policy:   &networkv1beta.EgressPolicy{Tag: "ci-egress", Spec: &networkv1beta.EgressPolicySpec{Mode: networkv1beta.EgressPolicySpec_BLOCK}},
		}, nil
	}

	const otelSecret = "sc1-otel-token-secret"
	h.WriteMainTF(h.stdProviderHCL() + `
variable "otel_token" {
  type      = string
  sensitive = true
  ephemeral = true
}

data "namespace_egress_policies" "available" {}
data "namespace_egress_policy" "ci" {
  tag = data.namespace_egress_policies.available.policies[0].tag
}

resource "namespace_vault_secret" "otel_auth" {
  value_wo         = var.otel_token
  value_wo_version = 1
  description      = "Buildkite OTel bearer"
  labels           = { service = "buildkite" }
}

resource "namespace_buildkite_queue_settings" "fleet" {
  queue_id          = "bkq_fleet_main"
  egress_policy_tag = data.namespace_egress_policy.ci.tag
  permissions = {
    permissions_type = "CUSTOM"
    workload_permissions = [
      {
        resource_type = "vault/object"
        resource_id   = namespace_vault_secret.otel_auth.object_id
        actions       = ["read"]
      }
    ]
  }
  open_telemetry_settings = {
    otlp_endpoint = "https://otel.ci.example.com:4317"
    otlp_protocol = "OTLP_PROTOCOL_GRPC"
    headers = [
      {
        name = "Authorization"
        value_from = {
          from_secret_id = namespace_vault_secret.otel_auth.object_id
        }
      }
    ]
  }
  cache_volume_settings = {
    commit = "CACHE_VOLUME_COMMIT_DEFAULT"
  }
}

data "namespace_buildkite_queue" "verify" {
  queue_id   = namespace_buildkite_queue_settings.fleet.queue_id
  depends_on = [namespace_buildkite_queue_settings.fleet]
}

data "namespace_buildkite_queues" "all" {
  depends_on = [namespace_buildkite_queue_settings.fleet]
}

output "verified_egress" {
  value = data.namespace_buildkite_queue.verify.settings.egress_policy_tag
}

output "fleet_count" {
  value = length(data.namespace_buildkite_queues.all.queues)
}
`)

	env := append(stdTokenEnv(), "TF_VAR_otel_token="+otelSecret)
	h.Init()
	applyOut, applyErr := h.Apply(env)
	h.AssertNoSecretsInArtifacts([]string{otelSecret}, applyOut, applyErr)
	h.AssertRPCNotCalled("/namespace.cloud.vault.v1beta.VaultService/DescribeObject")

	outs := h.OutputJSON(env)
	if outs["verified_egress"].Value != "ci-egress" || outs["fleet_count"].Value != float64(1) {
		t.Fatalf("unexpected scenario 1 outputs: %+v", outs)
	}
}

// Scenario 2: Keyless OIDC CI/CD Pipeline -> Tenant Cert Exchange + Bazel RBE Cluster (F4, F5, F11)
func TestTier4_Scenario02_KeylessOIDCPipelineToCertAndBazelRBE(t *testing.T) {
	t.Parallel()
	h := NewSplitHarness(t)

	h.WriteFile("modules/ci_bootstrap/main.tf", `
variable "client_cert_pem" {
  type      = string
  sensitive = true
  ephemeral = true
}
variable "scheduler_endpoint" {
  type      = string
  ephemeral = true
}
resource "terraform_data" "assert" {
  lifecycle {
    precondition {
      condition     = length(var.client_cert_pem) > 0 && length(var.scheduler_endpoint) > 0
      error_message = "ci_bootstrap ephemeral inputs must be non-empty"
    }
  }
}
`)

	oidcJWT := makeTestJWT("repo:acme/monorepo:ref:refs/heads/main", time.Now().Add(15*time.Minute))
	exchangedBearer := "nsct_sc2_exchanged_oidc"
	pubPEM := generatePublicKeyPEM(t, "ed25519")
	certPEM := generateTestCertPEM(t, "sc2-bazel-worker")

	h.Token.IssueTenantTokenWithOIDCFunc = func(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
		return &iamv1beta.IssueTenantTokenResponse{BearerToken: exchangedBearer}, nil
	}
	h.Tenant.ExchangeTenantTokenForClientCertFunc = func(ctx context.Context, req *iamv1beta.ExchangeTenantTokenForClientCertRequest) (*iamv1beta.ExchangeTenantTokenForClientCertResponse, error) {
		return &iamv1beta.ExchangeTenantTokenForClientCertResponse{ClientCertificatePem: certPEM}, nil
	}
	h.Bazel.EnsureClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureClusterRequest) (*bazelv1beta.EnsureClusterResponse, error) {
		return &bazelv1beta.EnsureClusterResponse{
			SchedulerEndpoint:    "rbe-ci.namespaceapis.com:443",
			StorageEndpoint:      "cas-ci.namespaceapis.com:443",
			RecommendedBazelJobs: 64,
		}, nil
	}

	h.WriteMainTF(tfHeader() + fmt.Sprintf(`
provider "namespace" {
  global_endpoint = %q
  iam_endpoint    = %q
}

ephemeral "namespace_tenant_client_certificate" "bazel_mtls" {
  public_key_pem = %q
  permissions = [
    {
      resource_type = "integrations/bazel"
      resource_id   = "ci"
      actions       = ["execute", "cache"]
    }
  ]
}

ephemeral "namespace_bazel_cluster" "ci" {
  key                     = "ci"
  auth_mode               = "BAZEL_EXECUTION_AUTH_MODE_MTLS"
  enable_remote_asset_api = true
}

module "ci_bootstrap" {
  source             = "./modules/ci_bootstrap"
  client_cert_pem    = ephemeral.namespace_tenant_client_certificate.bazel_mtls.client_certificate_pem
  scheduler_endpoint = ephemeral.namespace_bazel_cluster.ci.scheduler_endpoint
}
`, h.GlobalURL(), h.IAMURL(), pubPEM))

	env := []string{"NSC_OIDC_TOKEN=" + oidcJWT, "NSC_TENANT_ID=t_sc2"}
	h.Init()
	plan, _, planOut, planErr := h.PlanJSON(env)
	h.AssertNoNamespaceResourceChanges(plan)
	applyOut, applyErr := h.Apply(env)
	h.AssertNoSecretsInArtifacts([]string{oidcJWT, exchangedBearer, certPEM}, planOut, planErr, applyOut, applyErr)

	raw, _ := h.ReadRawState()
	h.AssertNoNamespaceResourcesInState(raw)
}

// Scenario 3: Vault Secret Rotation Lifecycle (F9, F10)
func TestTier4_Scenario03_VaultSecretRotationLifecycle(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)
	writeVaultConsumerModule(h)
	st := setupStatefulVaultMock(h)

	h.Vault.DescribeObjectFunc = func(ctx context.Context, req *vaultv1beta.DescribeObjectRequest) (*vaultv1beta.DescribeObjectResponse, error) {
		st.mu.Lock()
		defer st.mu.Unlock()
		obj, ok := st.objects[req.GetObjectId()]
		if !ok {
			return nil, status.Errorf(codes.NotFound, "object %q not found", req.GetObjectId())
		}
		return &vaultv1beta.DescribeObjectResponse{
			Metadata: proto.Clone(obj).(*vaultv1beta.VaultObjectMetadata),
			Value:    st.values[req.GetObjectId()],
		}, nil
	}

	const val1 = "sc3-secret-v1"
	const val2 = "sc3-secret-v2"

	render := func(ver int) string {
		return h.stdProviderHCL() + fmt.Sprintf(`
variable "secret_val" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "namespace_vault_secret" "rot" {
  value_wo         = var.secret_val
  value_wo_version = %d
  description      = "Rotatable service token"
  revealable       = true
}

data "namespace_vault_secret_metadata" "audit" {
  object_id  = namespace_vault_secret.rot.object_id
  depends_on = [namespace_vault_secret.rot]
}

ephemeral "namespace_vault_secret" "reader" {
  object_id = namespace_vault_secret.rot.object_id
}

module "consumer" {
  source     = "./modules/vault_consumer"
  secret_val = ephemeral.namespace_vault_secret.reader.value
}

output "version" {
  value = data.namespace_vault_secret_metadata.audit.version
}
`, ver)
	}

	h.WriteMainTF(render(1))
	env1 := append(stdTokenEnv(), "TF_VAR_secret_val="+val1)
	h.Init()
	if _, _, err := h.Plan(env1); err != nil {
		h.Apply(env1, "-target=namespace_vault_secret.rot")
	}
	h.Apply(env1)

	h.WriteMainTF(render(2))
	env2 := append(stdTokenEnv(), "TF_VAR_secret_val="+val2)
	applyOut, applyErr := h.Apply(env2)
	h.AssertNoSecretsInArtifacts([]string{val1, val2}, applyOut, applyErr)

	outs := h.OutputJSON(env2)
	if outs["version"].Value != "v1.next" {
		t.Fatalf("expected rotated version v1.next, got %v", outs["version"].Value)
	}
}

// Scenario 4: Bazel RBE + Remote Storage Cluster Split-Mode CI Provisioning (F11, F12)
func TestTier4_Scenario04_BazelRBEAndStorageClusterSplitProvisioning(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.WriteFile("modules/bazel_ci_matrix/main.tf", `
variable "rbe_ep" {
  type      = string
  ephemeral = true
}
variable "rw_cas" {
  type      = string
  ephemeral = true
}
variable "ro_cas" {
  type      = string
  ephemeral = true
}
variable "expected_matrix" {
  type = string
}
resource "terraform_data" "assert" {
  lifecycle {
    precondition {
      condition     = "${var.rbe_ep}|${var.rw_cas}|${var.ro_cas}" == var.expected_matrix
      error_message = "bazel_ci_matrix endpoints mismatch"
    }
  }
}
`)

	h.Bazel.EnsureClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureClusterRequest) (*bazelv1beta.EnsureClusterResponse, error) {
		return &bazelv1beta.EnsureClusterResponse{SchedulerEndpoint: "rbe.ns:443", StorageEndpoint: "cas.ns:443"}, nil
	}
	h.Bazel.EnsureStorageClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureStorageClusterRequest) (*bazelv1beta.EnsureStorageClusterResponse, error) {
		if req.GetAccessMode() == bazelv1beta.BazelStorageAccessMode_BAZEL_STORAGE_ACCESS_MODE_READ_WRITE {
			return &bazelv1beta.EnsureStorageClusterResponse{StorageEndpoint: "cas-rw.ns:443", RecommendedBazelRemoteUploadLocalResults: true}, nil
		}
		return &bazelv1beta.EnsureStorageClusterResponse{StorageEndpoint: "cas-ro.ns:443", RecommendedBazelRemoteUploadLocalResults: false}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
ephemeral "namespace_bazel_cluster" "rbe" {
  key       = "main"
  auth_mode = "BAZEL_EXECUTION_AUTH_MODE_MTLS"
}
ephemeral "namespace_bazel_storage_cluster" "rw" {
  key         = "main"
  access_mode = "BAZEL_STORAGE_ACCESS_MODE_READ_WRITE"
}
ephemeral "namespace_bazel_storage_cluster" "ro" {
  key         = "pr"
  access_mode = "BAZEL_STORAGE_ACCESS_MODE_READ_ONLY"
}

module "matrix" {
  source          = "./modules/bazel_ci_matrix"
  rbe_ep          = ephemeral.namespace_bazel_cluster.rbe.scheduler_endpoint
  rw_cas          = ephemeral.namespace_bazel_storage_cluster.rw.storage_endpoint
  ro_cas          = ephemeral.namespace_bazel_storage_cluster.ro.storage_endpoint
  expected_matrix = "rbe.ns:443|cas-rw.ns:443|cas-ro.ns:443"
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	h.AssertRPCCalled("/namespace.cloud.integrations.bazel.v1beta.BazelService/EnsureCluster")
	h.AssertRPCCalled("/namespace.cloud.integrations.bazel.v1beta.BazelService/EnsureStorageCluster")
}

// Scenario 5: Cross-Tenant OIDC Federation & Token Inventory Audit (F5, F6, F13, F14)
func TestTier4_Scenario05_CrossTenantOIDCFederationAndTokenAudit(t *testing.T) {
	t.Parallel()
	h := NewSplitHarness(t)
	writeTokenConsumerModule(h)

	oidcPrimary := makeTestJWT("sc5-primary", time.Now().Add(15*time.Minute))
	oidcCross := makeTestJWT("sc5-cross", time.Now().Add(15*time.Minute))
	primaryBearer := "nsct_sc5_primary_bearer"
	crossBearer := "nsct_sc5_cross_bearer"

	h.Token.IssueTenantTokenWithOIDCFunc = func(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
		if req.GetTenantId() == "tenant_target" {
			return &iamv1beta.IssueTenantTokenResponse{BearerToken: crossBearer}, nil
		}
		return &iamv1beta.IssueTenantTokenResponse{BearerToken: primaryBearer}, nil
	}
	h.Tenant.ListTenantGroupsFunc = func(ctx context.Context, req *iamv1beta.ListTenantGroupsRequest) (*iamv1beta.ListTenantGroupsResponse, error) {
		return &iamv1beta.ListTenantGroupsResponse{
			TenantGroups: []*iamv1beta.ListTenantGroupsResponse_TenantGroup{{Name: "federated-eng"}},
		}, nil
	}
	h.Token.ListRevokableTokensFunc = func(ctx context.Context, req *iamv1beta.ListRevokableTokensRequest) (*iamv1beta.ListRevokableTokensResponse, error) {
		return &iamv1beta.ListRevokableTokensResponse{
			Tokens: []*iamv1beta.RevokableToken{
				{TokenId: "tok_fed_1", Name: "fed-ci", State: iamv1beta.RevokableToken_ACTIVE},
				{TokenId: "tok_fed_2", Name: "fed-old", State: iamv1beta.RevokableToken_REVOKED},
			},
		}, nil
	}

	h.WriteMainTF(tfHeader() + fmt.Sprintf(`
variable "cross_oidc" {
  type      = string
  sensitive = true
  ephemeral = true
}

provider "namespace" {
  global_endpoint = %q
  iam_endpoint    = %q
}

data "namespace_tenant_groups" "groups" {}
data "namespace_revokable_tokens" "tokens" {
  include_revoked = true
}

ephemeral "namespace_oidc_tenant_token" "cross" {
  tenant_id     = "tenant_target"
  oidc_token    = var.cross_oidc
  duration_secs = 600
}

module "consumer" {
  source       = "./modules/tok_consumer"
  bearer_token = ephemeral.namespace_oidc_tenant_token.cross.bearer_token
}

output "audit_summary" {
  value = "${data.namespace_tenant_groups.groups.tenant_groups[0].name}:${length(data.namespace_revokable_tokens.tokens.tokens)}"
}
`, h.GlobalURL(), h.IAMURL()))

	env := []string{
		"NSC_OIDC_TOKEN=" + oidcPrimary,
		"NSC_TENANT_ID=tenant_primary",
		"TF_VAR_cross_oidc=" + oidcCross,
	}
	h.Init()
	applyOut, applyErr := h.Apply(env)
	h.AssertNoSecretsInArtifacts([]string{oidcPrimary, oidcCross, primaryBearer, crossBearer}, applyOut, applyErr)

	outs := h.OutputJSON(env)
	if outs["audit_summary"].Value != "federated-eng:2" {
		t.Fatalf("unexpected audit_summary: %v", outs["audit_summary"].Value)
	}
}

// Scenario 6: Container Registry Release Artifact Promotion & Tag Auditing (F16, F17)
func TestTier4_Scenario06_ContainerRegistryPromotionAndTagAuditing(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Registry.ListRepositoriesFunc = func(ctx context.Context, req *registryv1beta.ListRepositoriesRequest) (*registryv1beta.ListRepositoriesResponse, error) {
		switch string(req.GetPaginationCursor()) {
		case "":
			return &registryv1beta.ListRepositoriesResponse{
				Repositories:     []*registryv1beta.Repository{{Name: "prod/gateway"}},
				PaginationCursor: []byte("r2"),
			}, nil
		case "r2":
			return &registryv1beta.ListRepositoriesResponse{
				Repositories: []*registryv1beta.Repository{{Name: "prod/auth"}},
			}, nil
		default:
			return nil, fmt.Errorf("unexpected repo cursor")
		}
	}
	h.Registry.ListTagsFunc = func(ctx context.Context, req *registryv1beta.ListTagsRequest) (*registryv1beta.ListTagsResponse, error) {
		return &registryv1beta.ListTagsResponse{
			Tags: []*registryv1beta.Tag{
				{Tag: "v1.2.0", Image: &registryv1beta.Image{Repository: req.GetRepository(), Digest: "sha256:release120"}},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_registry_repositories" "repos" {}

data "namespace_registry_tags" "auth_tags" {
  repository = data.namespace_registry_repositories.repos.repositories[0].name
}

output "promoted_digest" {
  value = data.namespace_registry_tags.auth_tags.tags[0].image.digest
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["promoted_digest"].Value != "sha256:release120" {
		t.Fatalf("expected sha256:release120, got %v", outs["promoted_digest"].Value)
	}
}

// Scenario 7: Multi-Region Persistent Volume & Snapshot Forensics + Disk Usage Inspection (F18, F19, F20)
func TestTier4_Scenario07_MultiRegionPersistentVolumeAndSnapshotForensics(t *testing.T) {
	t.Parallel()
	h := NewSplitHarness(t)

	h.Storage.ListPersistentVolumesFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumesRequest) (*computev1beta.ListPersistentVolumesResponse, error) {
		return &computev1beta.ListPersistentVolumesResponse{
			Volumes: []*computev1beta.PersistentVolume{
				{Id: "pv_zrh_1", Tag: "ledger-db", Site: "zrh", SizeMb: 102400},
			},
		}, nil
	}
	h.Storage.ListPersistentVolumeSnapshotsFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumeSnapshotsRequest) (*computev1beta.ListPersistentVolumeSnapshotsResponse, error) {
		return &computev1beta.ListPersistentVolumeSnapshotsResponse{
			Snapshots: []*computev1beta.PersistentVolumeSnapshot{
				{Id: "snap_ledger_final", CompletedSnapshot: "snap_ledger_final", UsedBytes: 5242880},
			},
		}, nil
	}
	h.Storage.DescribePersistentVolumeSnapshotFunc = func(ctx context.Context, req *computev1beta.DescribePersistentVolumeSnapshotRequest) (*computev1beta.DescribePersistentVolumeSnapshotResponse, error) {
		return &computev1beta.DescribePersistentVolumeSnapshotResponse{
			Snapshot: &computev1beta.PersistentVolumeSnapshot{Id: req.GetId(), CompletedSnapshot: req.GetId()},
			Usage: &computev1beta.PersistentVolumeSnapshotUsage{
				SnapshotBlobId:      "blob_ledger",
				PageCount:           64,
				AllocatedBlockCount: 32,
				BlockSizeBytes:      4096,
				AllocatedBytes:      131072,
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_persistent_volumes" "zrh" {
  tag  = "ledger-db"
  site = "zrh"
}

data "namespace_persistent_volume_snapshots" "snaps" {
  tag  = data.namespace_persistent_volumes.zrh.volumes[0].tag
  site = data.namespace_persistent_volumes.zrh.volumes[0].site
}

data "namespace_persistent_volume_snapshot" "forensics" {
  id   = data.namespace_persistent_volume_snapshots.snaps.snapshots[0].id
  tag  = data.namespace_persistent_volumes.zrh.volumes[0].tag
  site = data.namespace_persistent_volumes.zrh.volumes[0].site
}

output "forensics_report" {
  value = "${data.namespace_persistent_volume_snapshot.forensics.usage.snapshot_blob_id}:${data.namespace_persistent_volume_snapshot.forensics.usage.allocated_bytes}"
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["forensics_report"].Value != "blob_ledger:131072" {
		t.Fatalf("unexpected forensics_report: %v", outs["forensics_report"].Value)
	}
	h.AssertRPCCalledOnEndpoint("compute", "/namespace.cloud.compute.v1beta.StorageService/DescribePersistentVolumeSnapshot")
}

// Scenario 8: Compute Capacity & Cache Volume Summary Governance Dashboard (F15, F21)
func TestTier4_Scenario08_ComputeCapacityAndCacheVolumeGovernance(t *testing.T) {
	t.Parallel()
	h := NewSplitHarness(t)

	h.Usage.GetConcurrencyFunc = func(ctx context.Context, req *computev1beta.GetConcurrencyRequest) (*computev1beta.GetConcurrencyResponse, error) {
		return &computev1beta.GetConcurrencyResponse{
			Concurrency: []*computev1beta.PlatformConcurrency{
				{
					Name:              "Linux",
					Platforms:         []string{"linux/amd64"},
					Limits:            &computev1beta.UsagePolicy_ConcurrencyLimits{MaxCpu: 128, MaxInstanceCount: 32},
					ActiveConcurrency: &computev1beta.PlatformConcurrency_ActiveConcurrency{InstanceCount: 8, Cpu: 32},
				},
			},
		}, nil
	}
	h.Storage.ListVolumeTagSummariesFunc = func(ctx context.Context, req *computev1beta.ListVolumeTagSummariesRequest) (*computev1beta.ListVolumeTagSummariesResponse, error) {
		return &computev1beta.ListVolumeTagSummariesResponse{
			Summaries: []*computev1beta.TagSummary{
				{Tag: "bazel", SizeMb: 51200},
				{Tag: "docker", SizeMb: 102400},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_compute_concurrency" "cap" {}
data "namespace_cache_volume_summaries" "cache" {}

output "dashboard" {
  value = "${data.namespace_compute_concurrency.cap.pools[0].active_concurrency.cpu}/${data.namespace_compute_concurrency.cap.pools[0].limits.max_cpu}|${length(data.namespace_cache_volume_summaries.cache.summaries)}"
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["dashboard"].Value != "32/128|2" {
		t.Fatalf("unexpected dashboard output: %v", outs["dashboard"].Value)
	}
}

// Scenario 9: Buildkite Queue Teardown & Settings Reset Workflow (F1, F2, F7, F10)
func TestTier4_Scenario09_BuildkiteQueueTeardownAndSettingsReset(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)
	setupStatefulVaultMock(h)
	mu, current, updates := setupStatefulQueueMock(h, &buildkite.BuildkiteQueue{Id: "bkq_sc9", QueueName: "tear", Cluster: "ci"})

	h.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
		return &networkv1beta.GetEgressPolicyResponse{
			Revision: 1,
			Policy:   &networkv1beta.EgressPolicy{Tag: "sc9-egress", Spec: &networkv1beta.EgressPolicySpec{Mode: networkv1beta.EgressPolicySpec_BLOCK}},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
variable "otel_secret" {
  type      = string
  sensitive = true
  ephemeral = true
}

data "namespace_egress_policy" "p" {
  tag = "sc9-egress"
}

resource "namespace_vault_secret" "otel" {
  value_wo         = var.otel_secret
  value_wo_version = 1
}

resource "namespace_buildkite_queue_settings" "q" {
  queue_id          = "bkq_sc9"
  egress_policy_tag = data.namespace_egress_policy.p.tag
  open_telemetry_settings = {
    otlp_endpoint = "https://otel.example.com:4317"
    headers = [
      {
        name       = "Authorization"
        value_from = { from_secret_id = namespace_vault_secret.otel.object_id }
      }
    ]
  }
}
`)

	env := append(stdTokenEnv(), "TF_VAR_otel_secret=sc9-secret-val")
	h.Init()
	h.Apply(env)

	// Simulate external drift on egress_policy_tag, verify reconcile, then destroy resets settings cleanly.
	mu.Lock()
	if current.Settings == nil {
		current.Settings = &buildkite.QueueSettings{}
	}
	current.Settings.EgressPolicyTag = "drifted"
	mu.Unlock()

	h.Apply(env)
	h.Destroy(env)

	_, updatesCopy := snapshotQueueMock(mu, current, updates)
	if len(updatesCopy) == 0 {
		t.Fatal("expected at least 1 UpdateQueue call")
	}
	last := updatesCopy[len(updatesCopy)-1].GetSettings()
	if last.GetEgressPolicyTag() != "" || last.GetOpenTelemetrySettings() != nil {
		t.Fatalf("expected empty QueueSettings on destroy, got %+v", last)
	}
	h.AssertNoSecretsInArtifacts([]string{"sc9-secret-val"})
}

// Scenario 10: Zero-Secret-Persistence Compliance Audit (F4, F5, F6, F9, F10, F14)
func TestTier4_Scenario10_ZeroSecretPersistenceComplianceAudit(t *testing.T) {
	t.Parallel()
	h := NewSplitHarness(t)

	h.WriteFile("modules/zero_secret_sink/main.tf", `
variable "cert_pem" {
  type      = string
  sensitive = true
  ephemeral = true
}
variable "cross_tok" {
  type      = string
  sensitive = true
  ephemeral = true
}
variable "vault_val" {
  type      = string
  sensitive = true
  ephemeral = true
}
resource "terraform_data" "assert" {
  lifecycle {
    precondition {
      condition     = length(var.cert_pem) > 0 && length(var.cross_tok) > 0 && length(var.vault_val) > 0
      error_message = "zero_secret_sink ephemeral inputs must be non-empty"
    }
  }
}
`)

	oidcPrimary := makeTestJWT("sc10-primary", time.Now().Add(15*time.Minute))
	oidcCross := makeTestJWT("sc10-cross", time.Now().Add(15*time.Minute))
	primaryBearer := "nsct_sc10_primary_secret"
	crossBearer := "nsct_sc10_cross_secret"
	pubPEM := generatePublicKeyPEM(t, "ec")
	certPEM := generateTestCertPEM(t, "sc10-cert")
	const woSecret = "sc10-write-only-vault-secret"

	st := setupStatefulVaultMock(h)
	h.Vault.DescribeObjectFunc = func(ctx context.Context, req *vaultv1beta.DescribeObjectRequest) (*vaultv1beta.DescribeObjectResponse, error) {
		st.mu.Lock()
		defer st.mu.Unlock()
		obj, ok := st.objects[req.GetObjectId()]
		if !ok {
			return nil, status.Errorf(codes.NotFound, "object %q not found", req.GetObjectId())
		}
		return &vaultv1beta.DescribeObjectResponse{
			Metadata: proto.Clone(obj).(*vaultv1beta.VaultObjectMetadata),
			Value:    st.values[req.GetObjectId()],
		}, nil
	}
	h.Token.IssueTenantTokenWithOIDCFunc = func(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
		if req.GetTenantId() == "tenant_cross_10" {
			return &iamv1beta.IssueTenantTokenResponse{BearerToken: crossBearer}, nil
		}
		return &iamv1beta.IssueTenantTokenResponse{BearerToken: primaryBearer}, nil
	}
	h.Tenant.ExchangeTenantTokenForClientCertFunc = func(ctx context.Context, req *iamv1beta.ExchangeTenantTokenForClientCertRequest) (*iamv1beta.ExchangeTenantTokenForClientCertResponse, error) {
		return &iamv1beta.ExchangeTenantTokenForClientCertResponse{ClientCertificatePem: certPEM}, nil
	}
	h.Token.ListRevokableTokensFunc = func(ctx context.Context, req *iamv1beta.ListRevokableTokensRequest) (*iamv1beta.ListRevokableTokensResponse, error) {
		return &iamv1beta.ListRevokableTokensResponse{
			Tokens: []*iamv1beta.RevokableToken{{TokenId: "tok_sc10_1", Name: "audit", State: iamv1beta.RevokableToken_ACTIVE}},
		}, nil
	}

	h.WriteMainTF(tfHeader() + fmt.Sprintf(`
variable "wo_secret" {
  type      = string
  sensitive = true
  ephemeral = true
}
variable "cross_oidc" {
  type      = string
  sensitive = true
  ephemeral = true
}

provider "namespace" {
  global_endpoint = %q
  iam_endpoint    = %q
}

resource "namespace_vault_secret" "s" {
  value_wo         = var.wo_secret
  value_wo_version = 1
  revealable       = true
}

ephemeral "namespace_tenant_client_certificate" "cert" {
  public_key_pem = %q
}

ephemeral "namespace_oidc_tenant_token" "cross" {
  tenant_id  = "tenant_cross_10"
  oidc_token = var.cross_oidc
}

ephemeral "namespace_vault_secret" "read_back" {
  object_id = namespace_vault_secret.s.object_id
}

data "namespace_revokable_tokens" "audit" {}

module "sink" {
  source    = "./modules/zero_secret_sink"
  cert_pem  = ephemeral.namespace_tenant_client_certificate.cert.client_certificate_pem
  cross_tok = ephemeral.namespace_oidc_tenant_token.cross.bearer_token
  vault_val = ephemeral.namespace_vault_secret.read_back.value
}

output "token_id" {
  value = data.namespace_revokable_tokens.audit.tokens[0].token_id
}
`, h.GlobalURL(), h.IAMURL(), pubPEM))

	env := []string{
		"NSC_OIDC_TOKEN=" + oidcPrimary,
		"NSC_TENANT_ID=tenant_primary_10",
		"TF_VAR_wo_secret=" + woSecret,
		"TF_VAR_cross_oidc=" + oidcCross,
	}
	h.Init()
	if _, planErr, err := h.Plan(env); err != nil {
		if !containsNormalized(planErr, "Unknown Ephemeral Resource Configuration") {
			t.Fatalf("unexpected plan error: %v\n%s", err, planErr)
		}
		h.Apply(env, "-target=namespace_vault_secret.s")
	}
	_, _, planOut, planErr := h.PlanJSON(env)
	applyOut, applyErr := h.Apply(env)

	allSecrets := []string{oidcPrimary, oidcCross, primaryBearer, crossBearer, certPEM, woSecret}
	h.AssertNoSecretsInArtifacts(allSecrets, planOut, planErr, applyOut, applyErr)

	_, rawStateBytes := h.ReadRawState()
	if strings.Contains(string(rawStateBytes), "nsrt_") || strings.Contains(string(rawStateBytes), "nsct_") {
		t.Fatal("zero-secret compliance audit failed: bearer token prefix found in state")
	}
}

// Scenario 11: Full-Stack Namespace Platform Bootstrap (F1, F3, F5, F7, F11, F12, F15, F16, F18, F21)
func TestTier4_Scenario11_FullStackNamespacePlatformBootstrap(t *testing.T) {
	t.Parallel()
	h := NewSplitHarness(t)

	h.WriteFile("modules/platform_summary/main.tf", `
variable "rbe_scheduler" {
  type      = string
  ephemeral = true
}
variable "cas_storage" {
  type      = string
  ephemeral = true
}
resource "terraform_data" "assert" {
  lifecycle {
    precondition {
      condition     = length(var.rbe_scheduler) > 0 && length(var.cas_storage) > 0
      error_message = "platform_summary endpoints must be non-empty"
    }
  }
}
`)

	oidcJWT := makeTestJWT("sc11-bootstrap", time.Now().Add(20*time.Minute))
	exchanged := "nsct_sc11_bootstrap_bearer"
	h.Token.IssueTenantTokenWithOIDCFunc = func(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
		return &iamv1beta.IssueTenantTokenResponse{BearerToken: exchanged}, nil
	}

	var mu sync.Mutex
	q := &buildkite.BuildkiteQueue{Id: "bkq_sc11", QueueName: "platform", Cluster: "prod"}
	h.Queue.GetQueueFunc = func(ctx context.Context, req *buildkite.GetQueueRequest) (*buildkite.QueueResponse, error) {
		mu.Lock()
		defer mu.Unlock()
		return &buildkite.QueueResponse{Queue: proto.Clone(q).(*buildkite.BuildkiteQueue)}, nil
	}
	h.Queue.UpdateQueueFunc = func(ctx context.Context, req *buildkite.UpdateQueueRequest) (*buildkite.QueueResponse, error) {
		mu.Lock()
		defer mu.Unlock()
		if req.GetSettings() == nil {
			q.Settings = &buildkite.QueueSettings{}
		} else {
			q.Settings = proto.Clone(req.GetSettings()).(*buildkite.QueueSettings)
		}
		return &buildkite.QueueResponse{Queue: proto.Clone(q).(*buildkite.BuildkiteQueue)}, nil
	}
	h.Queue.ListQueuesFunc = func(ctx context.Context, req *buildkite.ListQueuesRequest) (*buildkite.ListQueuesResponse, error) {
		mu.Lock()
		defer mu.Unlock()
		return &buildkite.ListQueuesResponse{Queues: []*buildkite.BuildkiteQueue{proto.Clone(q).(*buildkite.BuildkiteQueue)}}, nil
	}
	h.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
		return &networkv1beta.GetEgressPolicyResponse{
			Revision: 1,
			Policy:   &networkv1beta.EgressPolicy{Tag: "platform-egress", Spec: &networkv1beta.EgressPolicySpec{Mode: networkv1beta.EgressPolicySpec_BLOCK}},
		}, nil
	}
	h.Bazel.EnsureClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureClusterRequest) (*bazelv1beta.EnsureClusterResponse, error) {
		return &bazelv1beta.EnsureClusterResponse{SchedulerEndpoint: "rbe.plat:443", StorageEndpoint: "cas.plat:443"}, nil
	}
	h.Bazel.EnsureStorageClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureStorageClusterRequest) (*bazelv1beta.EnsureStorageClusterResponse, error) {
		return &bazelv1beta.EnsureStorageClusterResponse{StorageEndpoint: "cas-rw.plat:443"}, nil
	}
	h.Registry.ListRepositoriesFunc = func(ctx context.Context, req *registryv1beta.ListRepositoriesRequest) (*registryv1beta.ListRepositoriesResponse, error) {
		return &registryv1beta.ListRepositoriesResponse{Repositories: []*registryv1beta.Repository{{Name: "platform/base"}}}, nil
	}
	h.Usage.GetConcurrencyFunc = func(ctx context.Context, req *computev1beta.GetConcurrencyRequest) (*computev1beta.GetConcurrencyResponse, error) {
		return &computev1beta.GetConcurrencyResponse{Concurrency: []*computev1beta.PlatformConcurrency{{Name: "Linux"}}}, nil
	}
	h.Storage.ListPersistentVolumesFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumesRequest) (*computev1beta.ListPersistentVolumesResponse, error) {
		return &computev1beta.ListPersistentVolumesResponse{Volumes: []*computev1beta.PersistentVolume{{Id: "pv_plat_1", Tag: "state"}}}, nil
	}
	h.Storage.ListVolumeTagSummariesFunc = func(ctx context.Context, req *computev1beta.ListVolumeTagSummariesRequest) (*computev1beta.ListVolumeTagSummariesResponse, error) {
		return &computev1beta.ListVolumeTagSummariesResponse{Summaries: []*computev1beta.TagSummary{{Tag: "bazel-cache", SizeMb: 40960}}}, nil
	}

	h.WriteMainTF(tfHeader() + fmt.Sprintf(`
provider "namespace" {
  global_endpoint  = %q
  iam_endpoint     = %q
  compute_endpoint = %q
}

data "namespace_egress_policy" "egress" {
  tag = "platform-egress"
}

resource "namespace_buildkite_queue_settings" "ci" {
  queue_id          = "bkq_sc11"
  egress_policy_tag = data.namespace_egress_policy.egress.tag
}

data "namespace_buildkite_queues" "queues" {
  depends_on = [namespace_buildkite_queue_settings.ci]
}

ephemeral "namespace_bazel_cluster" "rbe" {
  key = "platform"
}

ephemeral "namespace_bazel_storage_cluster" "cas" {
  key         = "platform"
  access_mode = "BAZEL_STORAGE_ACCESS_MODE_READ_WRITE"
}

data "namespace_registry_repositories" "repos" {}
data "namespace_compute_concurrency" "conc" {}
data "namespace_persistent_volumes" "pvs" {}
data "namespace_cache_volume_summaries" "caches" {}

module "summary" {
  source        = "./modules/platform_summary"
  rbe_scheduler = ephemeral.namespace_bazel_cluster.rbe.scheduler_endpoint
  cas_storage   = ephemeral.namespace_bazel_storage_cluster.cas.storage_endpoint
}

output "bootstrap_ok" {
  value = length(data.namespace_buildkite_queues.queues.queues) == 1 && length(data.namespace_registry_repositories.repos.repositories) == 1 && length(data.namespace_compute_concurrency.conc.pools) == 1 && length(data.namespace_persistent_volumes.pvs.volumes) == 1 && length(data.namespace_cache_volume_summaries.caches.summaries) == 1
}
`, h.GlobalURL(), h.IAMURL(), h.ComputeURL()))

	env := []string{"NSC_OIDC_TOKEN=" + oidcJWT, "NSC_TENANT_ID=t_sc11"}
	h.Init()
	applyOut, applyErr := h.Apply(env)
	h.AssertNoSecretsInArtifacts([]string{oidcJWT, exchanged}, applyOut, applyErr)

	outs := h.OutputJSON(env)
	if outs["bootstrap_ok"].Value != true {
		t.Fatalf("expected bootstrap_ok=true, got %v", outs["bootstrap_ok"].Value)
	}
	h.AssertRPCCalledOnEndpoint("iam", "/namespace.cloud.iam.v1beta.TokenService/IssueTenantTokenWithOIDC")
	h.AssertRPCCalledOnEndpoint("global", "/namespace.cloud.buildkite.QueueService/UpdateQueue")
	h.AssertRPCCalledOnEndpoint("compute", "/namespace.cloud.compute.v1beta.UsageService/GetConcurrency")
}
