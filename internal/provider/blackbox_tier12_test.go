package provider_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	buildkitepb "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/buildkite"
	iamv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/iam/v1beta"
	vaultv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/vault/v1beta"
	stdlib "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/stdlib"
	"github.com/hashicorp/go-plugin"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6/tf6server"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/bsuv/terraform-provider-namespace/internal/provider"
	"github.com/bsuv/terraform-provider-namespace/internal/testutil"
)

func requireTerraformBinary(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("terraform"); err != nil {
		t.Fatalf("required terraform CLI binary not found in PATH: %v", err)
	}
}

func startCustomBlackBoxHarness(t *testing.T, mockSrv *testutil.MockServer, serverFactory func() tfprotov6.ProviderServer) *blackboxHarness {
	t.Helper()
	requireTerraformBinary(t)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	reattachCh := make(chan *plugin.ReattachConfig, 1)
	closeCh := make(chan struct{})

	go func() {
		_ = tf6server.Serve(
			"provider",
			serverFactory,
			tf6server.WithDebug(ctx, reattachCh, closeCh),
		)
	}()

	var reattachConfig *plugin.ReattachConfig
	select {
	case reattachConfig = <-reattachCh:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for provider tf6server reattach config")
	}

	reattachMap := map[string]any{
		"registry.terraform.io/bsuv/namespace": map[string]any{
			"Protocol":        "grpc",
			"ProtocolVersion": 6,
			"Pid":             reattachConfig.Pid,
			"Test":            true,
			"Addr": map[string]string{
				"Network": reattachConfig.Addr.Network(),
				"String":  reattachConfig.Addr.String(),
			},
		},
	}
	reattachBytes, err := json.Marshal(reattachMap)
	if err != nil {
		t.Fatalf("failed to marshal reattach config: %v", err)
	}

	return &blackboxHarness{
		workDir:     t.TempDir(),
		reattachEnv: string(reattachBytes),
		mockServer:  mockSrv,
	}
}

func clearBlackBoxAuthEnv(t *testing.T) {
	t.Helper()
	t.Setenv("NSC_TOKEN", "")
	t.Setenv("NSC_TOKEN_FILE", "")
	t.Setenv("NSC_OIDC_TOKEN", "")
	t.Setenv("NSC_TENANT_ID", "")
	t.Setenv("NSC_GLOBAL_ENDPOINT", "")
	t.Setenv("NSC_IAM_ENDPOINT", "")
	t.Setenv("NSC_ENDPOINT", "")
}

func writeTFFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
		t.Fatalf("failed to write %s: %v", name, err)
	}
}

func writeEphemeralConsumerModule(t *testing.T, workDir, varName string) {
	t.Helper()
	modDir := filepath.Join(workDir, "modules", "consumer")
	if err := os.MkdirAll(modDir, 0700); err != nil {
		t.Fatalf("failed to create consumer module dir: %v", err)
	}
	modTF := fmt.Sprintf(`
variable %q {
  type      = string
  sensitive = true
  ephemeral = true
}

output "consumed_value" {
  value     = var.%s
  sensitive = true
  ephemeral = true
}
`, varName, varName)
	writeTFFile(t, modDir, "main.tf", modTF)
}

// TestBlackBox_VaultSecret_WriteOnlyAndEphemeralReveal verifies end-to-end via real Terraform CLI:
// 1. Managed namespace_vault_secret Create/Read/Plan/Update(rotate)/Conflict/Delete using WriteOnly value_wo.
// 2. Zero DescribeObject calls across the entire managed lifecycle.
// 3. Plaintext values never appear in .tfplan binary, show -json, terraform.tfstate, or CLI output.
// 4. Ephemeral namespace_vault_secret reveals secret via DescribeObject into ephemeral consumer without state persistence.
func TestBlackBox_VaultSecret_WriteOnlyAndEphemeralReveal(t *testing.T) {
	clearBlackBoxAuthEnv(t)

	const (
		secretV1        = "bb-vault-write-only-secret-v1-xyz"
		secretV2        = "bb-vault-write-only-secret-v2-rotated-abc"
		secretV3        = "bb-vault-write-only-secret-v3-conflict"
		ephemeralSecret = "ephemeral-revealed-vault-secret-999"
	)

	h := setupBlackBoxHarness(t)

	var mu sync.Mutex
	var storedObj *vaultv1beta.VaultObjectMetadata
	var storedValue string
	var updateIfVersions []string
	var updateNewValues []string
	var deleteIfVersions []string
	var describeCalls atomic.Int32
	var allowDescribe atomic.Bool

	h.mockServer.Vault.CreateObjectFunc = func(ctx context.Context, req *vaultv1beta.CreateObjectRequest) (*vaultv1beta.VaultObjectMetadata, error) {
		mu.Lock()
		defer mu.Unlock()
		storedValue = req.GetValue()
		labelsCopy := make([]*stdlib.Label, 0, len(req.GetLabels()))
		for _, l := range req.GetLabels() {
			labelsCopy = append(labelsCopy, proto.Clone(l).(*stdlib.Label))
		}
		storedObj = &vaultv1beta.VaultObjectMetadata{
			ObjectId:    "sec-bb-01",
			Description: req.GetDescription(),
			Version:     "v1",
			CreatedAt:   timestamppb.New(time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC)),
			Labels:      labelsCopy,
		}
		return proto.Clone(storedObj).(*vaultv1beta.VaultObjectMetadata), nil
	}

	h.mockServer.Vault.ListObjectsFunc = func(ctx context.Context, req *vaultv1beta.ListObjectsRequest) (*vaultv1beta.ListObjectsResponse, error) {
		mu.Lock()
		defer mu.Unlock()
		if storedObj == nil {
			return &vaultv1beta.ListObjectsResponse{}, nil
		}
		return &vaultv1beta.ListObjectsResponse{
			Objects: []*vaultv1beta.VaultObjectMetadata{
				proto.Clone(storedObj).(*vaultv1beta.VaultObjectMetadata),
			},
		}, nil
	}

	h.mockServer.Vault.UpdateObjectFunc = func(ctx context.Context, req *vaultv1beta.UpdateObjectRequest) (*vaultv1beta.VaultObjectMetadata, error) {
		mu.Lock()
		defer mu.Unlock()
		updateIfVersions = append(updateIfVersions, req.GetIfVersionMatches())
		updateNewValues = append(updateNewValues, req.GetNewValue())
		if storedObj == nil {
			return nil, status.Error(codes.NotFound, "object not found")
		}
		if req.GetIfVersionMatches() != storedObj.GetVersion() {
			return nil, status.Errorf(codes.FailedPrecondition, "version mismatch: expected %q, got %q", storedObj.GetVersion(), req.GetIfVersionMatches())
		}
		storedValue = req.GetNewValue()
		storedObj.Version = "v2"
		return proto.Clone(storedObj).(*vaultv1beta.VaultObjectMetadata), nil
	}

	h.mockServer.Vault.DeleteObjectFunc = func(ctx context.Context, req *vaultv1beta.DeleteObjectRequest) (*emptypb.Empty, error) {
		mu.Lock()
		defer mu.Unlock()
		deleteIfVersions = append(deleteIfVersions, req.GetIfVersionMatches())
		if storedObj == nil {
			return nil, status.Error(codes.NotFound, "object not found")
		}
		if req.GetIfVersionMatches() != storedObj.GetVersion() {
			return nil, status.Errorf(codes.FailedPrecondition, "version mismatch on delete: expected %q, got %q", storedObj.GetVersion(), req.GetIfVersionMatches())
		}
		storedObj = nil
		storedValue = ""
		return &emptypb.Empty{}, nil
	}

	h.mockServer.Vault.DescribeObjectFunc = func(ctx context.Context, req *vaultv1beta.DescribeObjectRequest) (*vaultv1beta.DescribeObjectResponse, error) {
		describeCalls.Add(1)
		if !allowDescribe.Load() {
			return nil, status.Error(codes.Internal, "SECURITY VIOLATION: DescribeObject called during managed resource lifecycle")
		}
		if req.GetObjectId() != "sec-bb-reveal" {
			return nil, status.Errorf(codes.NotFound, "object %q not found", req.GetObjectId())
		}
		return &vaultv1beta.DescribeObjectResponse{
			Metadata: &vaultv1beta.VaultObjectMetadata{
				ObjectId:    "sec-bb-reveal",
				Description: "revealable secret",
				Version:     "v1",
				CreatedAt:   timestamppb.New(time.Date(2026, 11, 21, 10, 5, 0, 0, time.UTC)),
				Labels:      []*stdlib.Label{{Name: "env", Value: "prod"}},
			},
			Value: ephemeralSecret,
		}, nil
	}

	writeCreateTF := func(woVer int) string {
		return fmt.Sprintf(`
terraform {
  required_version = ">= 1.11.0"
  required_providers {
    namespace = {
      source = "bsuv/namespace"
    }
  }
}

variable "secret_val" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "namespace_vault_secret" "app" {
  value_wo         = var.secret_val
  value_wo_version = %d
  revealable       = true
  description      = "bb secret"
  labels = {
    env = "dev"
  }
}
`, woVer)
	}

	writeTFFile(t, h.workDir, "main.tf", writeCreateTF(1))

	// 1. Plan & Apply Create
	envV1 := []string{"TF_VAR_secret_val=" + secretV1}
	createPlanPath := filepath.Join(h.workDir, "create.tfplan")
	stdout, stderr, err := h.runTerraform(t, envV1, "plan", "-no-color", "-out="+createPlanPath)
	if err != nil {
		t.Fatalf("terraform plan (create) failed: %v\nStdout:\n%s\nStderr:\n%s", err, stdout, stderr)
	}
	assertNoSecretsInCLIOutput(t, stdout+"\n"+stderr, []string{secretV1, blackboxSensitiveProviderToken}, "vault create plan")

	planBytes, err := os.ReadFile(createPlanPath)
	if err != nil {
		t.Fatalf("read create.tfplan: %v", err)
	}
	assertNoSecretsInRawBytes(t, planBytes, []string{secretV1, blackboxSensitiveProviderToken}, "create.tfplan")

	planJSON := h.showPlanJSON(t, createPlanPath, envV1)
	if planJSON.PlannedValues == nil || planJSON.PlannedValues.RootModule == nil || len(planJSON.PlannedValues.RootModule.Resources) != 1 {
		t.Fatalf("expected 1 planned resource in create.tfplan, got: %#v", planJSON.PlannedValues)
	}
	plannedAttrs := planJSON.PlannedValues.RootModule.Resources[0].AttributeValues
	if val, exists := plannedAttrs["value_wo"]; exists && val != nil {
		t.Fatalf("expected planned value_wo to be null in show -json, got: %#v", val)
	}

	stdout, stderr, err = h.runTerraform(t, envV1, "apply", "-no-color", createPlanPath)
	if err != nil {
		t.Fatalf("terraform apply (create) failed: %v\nStdout:\n%s\nStderr:\n%s", err, stdout, stderr)
	}
	assertNoSecretsInCLIOutput(t, stdout+"\n"+stderr, []string{secretV1, blackboxSensitiveProviderToken}, "vault create apply")

	if describeCalls.Load() != 0 {
		t.Fatalf("expected 0 DescribeObject calls after create, got %d", describeCalls.Load())
	}

	state, stateBytes := h.readState(t)
	assertNoSecretsInRawBytes(t, stateBytes, []string{secretV1, blackboxSensitiveProviderToken}, "terraform.tfstate after create")
	if len(state.Resources) != 1 {
		t.Fatalf("expected 1 resource in state, got %d", len(state.Resources))
	}
	if !strings.Contains(string(stateBytes), `"value_wo": null`) {
		t.Fatalf("expected value_wo to be null in terraform.tfstate, got:\n%s", string(stateBytes))
	}

	// 2. Plan with -detailed-exitcode must be 0 diff and 0 DescribeObject calls
	stdout, stderr, err = h.runTerraform(t, envV1, "plan", "-no-color", "-detailed-exitcode")
	if err != nil {
		t.Fatalf("expected 0-diff plan after create, got err=%v\nStdout:\n%s\nStderr:\n%s", err, stdout, stderr)
	}
	if describeCalls.Load() != 0 {
		t.Fatalf("expected 0 DescribeObject calls after refresh/plan, got %d", describeCalls.Load())
	}

	// 3. Rotate secret (value_wo_version = 2)
	writeTFFile(t, h.workDir, "main.tf", writeCreateTF(2))
	envV2 := []string{"TF_VAR_secret_val=" + secretV2}
	stdout, stderr, err = h.runTerraform(t, envV2, "apply", "-no-color", "-auto-approve")
	if err != nil {
		t.Fatalf("terraform apply (rotate) failed: %v\nStdout:\n%s\nStderr:\n%s", err, stdout, stderr)
	}
	assertNoSecretsInCLIOutput(t, stdout+"\n"+stderr, []string{secretV1, secretV2, blackboxSensitiveProviderToken}, "vault rotate apply")

	mu.Lock()
	if len(updateIfVersions) != 1 || updateIfVersions[0] != "v1" || updateNewValues[0] != secretV2 || storedValue != secretV2 {
		mu.Unlock()
		t.Fatalf("unexpected UpdateObject call: ifVersions=%v newValues=%v stored=%q", updateIfVersions, updateNewValues, storedValue)
	}
	mu.Unlock()

	_, stateBytes = h.readState(t)
	assertNoSecretsInRawBytes(t, stateBytes, []string{secretV1, secretV2, blackboxSensitiveProviderToken}, "terraform.tfstate after rotate")
	if !strings.Contains(string(stateBytes), `"version": "v2"`) {
		t.Fatalf("expected updated state version 'v2', got:\n%s", string(stateBytes))
	}
	if describeCalls.Load() != 0 {
		t.Fatalf("expected 0 DescribeObject calls after rotate, got %d", describeCalls.Load())
	}

	// 4. Negative optimistic concurrency check: plan against v2, then mutate remote version to "v99" before apply
	writeTFFile(t, h.workDir, "main.tf", writeCreateTF(3))
	envV3 := []string{"TF_VAR_secret_val=" + secretV3}
	conflictPlanPath := filepath.Join(h.workDir, "conflict.tfplan")
	stdout, stderr, err = h.runTerraform(t, envV3, "plan", "-no-color", "-out="+conflictPlanPath)
	if err != nil {
		t.Fatalf("terraform plan (conflict setup) failed: %v\nStdout:\n%s\nStderr:\n%s", err, stdout, stderr)
	}

	mu.Lock()
	storedObj.Version = "v99"
	mu.Unlock()

	stdout, stderr, err = h.runTerraform(t, envV3, "apply", "-no-color", conflictPlanPath)
	if err == nil {
		t.Fatalf("expected terraform apply to fail on version mismatch, but it succeeded:\n%s", stdout)
	}
	if !strings.Contains(stderr+stdout, "version mismatch") && !strings.Contains(stderr+stdout, "Concurrency Conflict") {
		t.Fatalf("expected concurrency conflict / version mismatch error, got:\nStdout:\n%s\nStderr:\n%s", stdout, stderr)
	}

	// Reset server version to v2 to match state before destroy
	mu.Lock()
	storedObj.Version = "v2"
	expectedDelVer := storedObj.Version
	mu.Unlock()

	stdout, stderr, err = h.runTerraform(t, envV2, "destroy", "-no-color", "-auto-approve")
	if err != nil {
		t.Fatalf("terraform destroy failed: %v\nStdout:\n%s\nStderr:\n%s", err, stdout, stderr)
	}
	mu.Lock()
	if len(deleteIfVersions) != 1 || deleteIfVersions[0] != expectedDelVer {
		mu.Unlock()
		t.Fatalf("expected DeleteObject IfVersionMatches=%q, got %v", expectedDelVer, deleteIfVersions)
	}
	mu.Unlock()
	if describeCalls.Load() != 0 {
		t.Fatalf("expected 0 DescribeObject calls across entire managed lifecycle, got %d", describeCalls.Load())
	}

	// 5. Ephemeral reveal subtest in fresh directory sharing the same tf6server
	allowDescribe.Store(true)
	ephDir := t.TempDir()
	writeEphemeralConsumerModule(t, ephDir, "vault_secret")
	ephMainTF := `
terraform {
  required_version = ">= 1.11.0"
  required_providers {
    namespace = {
      source = "bsuv/namespace"
    }
  }
}

ephemeral "namespace_vault_secret" "reveal" {
  object_id = "sec-bb-reveal"
}

module "consumer" {
  source       = "./modules/consumer"
  vault_secret = ephemeral.namespace_vault_secret.reveal.value
}
`
	writeTFFile(t, ephDir, "main.tf", ephMainTF)

	ephHarness := &blackboxHarness{
		workDir:     ephDir,
		reattachEnv: h.reattachEnv,
		mockServer:  h.mockServer,
	}
	if stdout, stderr, err := ephHarness.runTerraform(t, nil, "init", "-backend=false"); err != nil {
		t.Fatalf("ephemeral vault init failed: %v\nStdout:\n%s\nStderr:\n%s", err, stdout, stderr)
	}
	ephPlanPath := filepath.Join(ephDir, "eph.tfplan")
	stdout, stderr, err = ephHarness.runTerraform(t, nil, "plan", "-no-color", "-out="+ephPlanPath)
	if err != nil {
		t.Fatalf("ephemeral vault plan failed: %v\nStdout:\n%s\nStderr:\n%s", err, stdout, stderr)
	}
	assertNoSecretsInCLIOutput(t, stdout+"\n"+stderr, []string{ephemeralSecret, blackboxSensitiveProviderToken}, "vault ephemeral plan")

	ephPlanBytes, err := os.ReadFile(ephPlanPath)
	if err != nil {
		t.Fatalf("read eph.tfplan: %v", err)
	}
	assertNoSecretsInRawBytes(t, ephPlanBytes, []string{ephemeralSecret, blackboxSensitiveProviderToken}, "eph.tfplan")

	stdout, stderr, err = ephHarness.runTerraform(t, nil, "apply", "-no-color", ephPlanPath)
	if err != nil {
		t.Fatalf("ephemeral vault apply failed: %v\nStdout:\n%s\nStderr:\n%s", err, stdout, stderr)
	}
	assertNoSecretsInCLIOutput(t, stdout+"\n"+stderr, []string{ephemeralSecret, blackboxSensitiveProviderToken}, "vault ephemeral apply")

	if describeCalls.Load() == 0 {
		t.Fatal("expected DescribeObject to be called for ephemeral namespace_vault_secret")
	}
	ephState, ephStateBytes := ephHarness.readState(t)
	if len(ephState.Resources) != 0 {
		t.Fatalf("expected 0 resources in state for ephemeral vault reveal, got %d", len(ephState.Resources))
	}
	assertNoSecretsInRawBytes(t, ephStateBytes, []string{ephemeralSecret, blackboxSensitiveProviderToken}, "ephemeral terraform.tfstate")
}

// TestBlackBox_BuildkiteQueueSettings_LifecycleImportAndResetDestroy verifies:
//  1. Create & 0-diff plan for namespace_buildkite_queue_settings with CUSTOM permissions, egress_policy_tag,
//     open_telemetry_settings using value_from.from_secret_id, and cache_volume_settings.commit.
//  2. terraform import into a fresh workdir with 0-diff plan afterwards.
//  3. terraform destroy sends UpdateQueue with empty Settings and GetQueue confirms reset.
func TestBlackBox_BuildkiteQueueSettings_LifecycleImportAndResetDestroy(t *testing.T) {
	clearBlackBoxAuthEnv(t)

	h := setupBlackBoxHarness(t)

	var mu sync.Mutex
	queues := map[string]*buildkitepb.BuildkiteQueue{
		"bkq_bb_01": {
			Id:        "bkq_bb_01",
			QueueName: "ci-linux-amd64",
			Cluster:   "default",
			Settings:  &buildkitepb.QueueSettings{},
		},
		"bkq_bb_import": {
			Id:        "bkq_bb_import",
			QueueName: "ci-import-test",
			Cluster:   "default",
			Settings: &buildkitepb.QueueSettings{
				EgressPolicyTag: "restricted-egress",
				Permissions: &buildkitepb.Permissions{
					PermissionsType: buildkitepb.PermissionsType_CUSTOM,
					WorkloadPermissions: []*iamv1beta.Permission{
						{
							ResourceType: "vault/object",
							ResourceId:   "sec_otel_key",
							Actions:      []string{"read"},
						},
					},
				},
				OpenTelemetrySettings: &buildkitepb.OpenTelemetrySettings{
					OtlpEndpoint: "https://otel.example.internal:4317",
					OtlpProtocol: buildkitepb.OpenTelemetrySettings_OTLP_PROTOCOL_GRPC,
					ResourceAttributes: map[string]string{
						"service.name": "buildkite-ci",
					},
					Headers: []*stdlib.HttpHeader{
						{
							Name: "x-api-key",
							ValueFrom: &stdlib.ResolvableValue{
								FromSecretId: "sec_otel_key",
							},
						},
					},
				},
				CacheVolumeSettings: &buildkitepb.CacheVolumeSettings{
					Commit: buildkitepb.CacheVolumeSettings_CACHE_VOLUME_COMMIT_DEFAULT,
				},
			},
		},
	}
	var updateRequests []*buildkitepb.UpdateQueueRequest

	h.mockServer.Queue.GetQueueFunc = func(ctx context.Context, req *buildkitepb.GetQueueRequest) (*buildkitepb.QueueResponse, error) {
		mu.Lock()
		defer mu.Unlock()
		q, ok := queues[req.GetQueueId()]
		if !ok {
			return nil, status.Errorf(codes.NotFound, "queue %q not found", req.GetQueueId())
		}
		return &buildkitepb.QueueResponse{
			Queue: proto.Clone(q).(*buildkitepb.BuildkiteQueue),
		}, nil
	}

	h.mockServer.Queue.UpdateQueueFunc = func(ctx context.Context, req *buildkitepb.UpdateQueueRequest) (*buildkitepb.QueueResponse, error) {
		mu.Lock()
		defer mu.Unlock()
		updateRequests = append(updateRequests, proto.Clone(req).(*buildkitepb.UpdateQueueRequest))
		q, ok := queues[req.GetQueueId()]
		if !ok {
			return nil, status.Errorf(codes.NotFound, "queue %q not found", req.GetQueueId())
		}
		if req.GetSettings() == nil {
			q.Settings = &buildkitepb.QueueSettings{}
		} else {
			q.Settings = proto.Clone(req.GetSettings()).(*buildkitepb.QueueSettings)
		}
		return &buildkitepb.QueueResponse{
			Queue: proto.Clone(q).(*buildkitepb.BuildkiteQueue),
		}, nil
	}

	renderQueueHCL := func(resName, queueID string) string {
		return fmt.Sprintf(`
terraform {
  required_version = ">= 1.11.0"
  required_providers {
    namespace = {
      source = "bsuv/namespace"
    }
  }
}

resource "namespace_buildkite_queue_settings" %q {
  queue_id          = %q
  egress_policy_tag = "restricted-egress"

  permissions = {
    permissions_type = "CUSTOM"
    workload_permissions = [
      {
        resource_type = "vault/object"
        resource_id   = "sec_otel_key"
        actions       = ["read"]
      }
    ]
  }

  open_telemetry_settings = {
    otlp_endpoint = "https://otel.example.internal:4317"
    otlp_protocol = "OTLP_PROTOCOL_GRPC"
    resource_attributes = {
      "service.name" = "buildkite-ci"
    }
    headers = [
      {
        name = "x-api-key"
        value_from = {
          from_secret_id = "sec_otel_key"
        }
      }
    ]
  }

  cache_volume_settings = {
    commit = "CACHE_VOLUME_COMMIT_DEFAULT"
  }
}
`, resName, queueID)
	}

	writeTFFile(t, h.workDir, "main.tf", renderQueueHCL("ci", "bkq_bb_01"))

	// 1. Apply and verify 0-diff plan
	stdout, stderr, err := h.runTerraform(t, nil, "apply", "-no-color", "-auto-approve")
	if err != nil {
		t.Fatalf("buildkite queue settings apply failed: %v\nStdout:\n%s\nStderr:\n%s", err, stdout, stderr)
	}
	assertNoSecretsInCLIOutput(t, stdout+"\n"+stderr, []string{blackboxSensitiveProviderToken}, "buildkite apply")

	stdout, stderr, err = h.runTerraform(t, nil, "plan", "-no-color", "-detailed-exitcode")
	if err != nil {
		t.Fatalf("expected 0-diff plan after buildkite apply, got err=%v\nStdout:\n%s\nStderr:\n%s", err, stdout, stderr)
	}

	_, stateBytes := h.readState(t)
	assertNoSecretsInRawBytes(t, stateBytes, []string{blackboxSensitiveProviderToken}, "buildkite terraform.tfstate")
	if !strings.Contains(string(stateBytes), `"id": "bkq_bb_01"`) || !strings.Contains(string(stateBytes), `"from_secret_id": "sec_otel_key"`) {
		t.Fatalf("expected id and from_secret_id in state, got:\n%s", string(stateBytes))
	}

	// 2. Import in fresh workdir and verify 0-diff plan
	importDir := t.TempDir()
	writeTFFile(t, importDir, "main.tf", renderQueueHCL("imported", "bkq_bb_import"))
	importHarness := &blackboxHarness{
		workDir:     importDir,
		reattachEnv: h.reattachEnv,
		mockServer:  h.mockServer,
	}
	stdout, stderr, err = importHarness.runTerraform(t, nil, "import", "-no-color", "namespace_buildkite_queue_settings.imported", "bkq_bb_import")
	if err != nil {
		t.Fatalf("terraform import failed: %v\nStdout:\n%s\nStderr:\n%s", err, stdout, stderr)
	}
	stdout, stderr, err = importHarness.runTerraform(t, nil, "plan", "-no-color", "-detailed-exitcode")
	if err != nil {
		t.Fatalf("expected 0-diff plan after import, got err=%v\nStdout:\n%s\nStderr:\n%s", err, stdout, stderr)
	}

	// 3. Destroy sends UpdateQueue with empty Settings
	stdout, stderr, err = h.runTerraform(t, nil, "destroy", "-no-color", "-auto-approve")
	if err != nil {
		t.Fatalf("terraform destroy failed: %v\nStdout:\n%s\nStderr:\n%s", err, stdout, stderr)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(updateRequests) < 2 {
		t.Fatalf("expected at least 2 UpdateQueue requests (create + destroy), got %d", len(updateRequests))
	}
	lastReq := updateRequests[len(updateRequests)-1]
	if lastReq.GetQueueId() != "bkq_bb_01" {
		t.Fatalf("expected last UpdateQueue for bkq_bb_01, got %q", lastReq.GetQueueId())
	}
	s := lastReq.GetSettings()
	if s != nil && (s.GetEgressPolicyTag() != "" || s.GetPermissions() != nil || s.GetOpenTelemetrySettings() != nil || s.GetCacheVolumeSettings() != nil) {
		t.Fatalf("expected empty QueueSettings on destroy, got: %+v", s)
	}
	resetQueue := queues["bkq_bb_01"]
	if rs := resetQueue.GetSettings(); rs != nil && (rs.GetEgressPolicyTag() != "" || rs.GetPermissions() != nil || rs.GetOpenTelemetrySettings() != nil || rs.GetCacheVolumeSettings() != nil) {
		t.Fatalf("expected stored queue settings to be reset on server, got: %+v", rs)
	}
}

// TestBlackBox_TenantClientCertificate_EphemeralReveal verifies that ephemeral
// namespace_tenant_client_certificate exchanges a public key + permissions and omits
// the returned PEM certificate from plan, state, and CLI output.
func TestBlackBox_TenantClientCertificate_EphemeralReveal(t *testing.T) {
	clearBlackBoxAuthEnv(t)

	h := setupBlackBoxHarness(t)

	const (
		pubKeyPEM = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEbbTestPublicKey123456\n-----END PUBLIC KEY-----"
	)
	issuedCertPEM := testutil.SynthesizePEMBlock("CERTIFICATE", "tenant-client-cert-bb")

	var seenReq *iamv1beta.ExchangeTenantTokenForClientCertRequest
	h.mockServer.Tenant.ExchangeTenantTokenForClientCertFunc = func(ctx context.Context, req *iamv1beta.ExchangeTenantTokenForClientCertRequest) (*iamv1beta.ExchangeTenantTokenForClientCertResponse, error) {
		seenReq = proto.Clone(req).(*iamv1beta.ExchangeTenantTokenForClientCertRequest)
		return &iamv1beta.ExchangeTenantTokenForClientCertResponse{
			ClientCertificatePem: issuedCertPEM,
		}, nil
	}

	writeEphemeralConsumerModule(t, h.workDir, "client_cert")
	mainTF := fmt.Sprintf(`
terraform {
  required_version = ">= 1.11.0"
  required_providers {
    namespace = {
      source = "bsuv/namespace"
    }
  }
}

ephemeral "namespace_tenant_client_certificate" "cert" {
  public_key_pem = %q
  permissions = [
    {
      resource_type = "vault/object"
      resource_id   = "sec_1"
      actions       = ["read"]
    }
  ]
}

module "consumer" {
  source      = "./modules/consumer"
  client_cert = ephemeral.namespace_tenant_client_certificate.cert.client_certificate_pem
}
`, pubKeyPEM)
	writeTFFile(t, h.workDir, "main.tf", mainTF)

	if stdout, stderr, err := h.runTerraform(t, nil, "init", "-backend=false"); err != nil {
		t.Fatalf("terraform init failed: %v\nStdout:\n%s\nStderr:\n%s", err, stdout, stderr)
	}

	planPath := filepath.Join(h.workDir, "cert.tfplan")
	stdout, stderr, err := h.runTerraform(t, nil, "plan", "-no-color", "-out="+planPath)
	if err != nil {
		t.Fatalf("terraform plan failed: %v\nStdout:\n%s\nStderr:\n%s", err, stdout, stderr)
	}
	assertNoSecretsInCLIOutput(t, stdout+"\n"+stderr, []string{issuedCertPEM, blackboxSensitiveProviderToken}, "tenant_client_certificate plan")

	planBytes, err := os.ReadFile(planPath)
	if err != nil {
		t.Fatalf("read cert.tfplan: %v", err)
	}
	assertNoSecretsInRawBytes(t, planBytes, []string{issuedCertPEM, blackboxSensitiveProviderToken}, "cert.tfplan")

	stdout, stderr, err = h.runTerraform(t, nil, "apply", "-no-color", planPath)
	if err != nil {
		t.Fatalf("terraform apply failed: %v\nStdout:\n%s\nStderr:\n%s", err, stdout, stderr)
	}
	assertNoSecretsInCLIOutput(t, stdout+"\n"+stderr, []string{issuedCertPEM, blackboxSensitiveProviderToken}, "tenant_client_certificate apply")

	if seenReq == nil || seenReq.GetPublicKeyPem() != pubKeyPEM || len(seenReq.GetPermissions()) != 1 || seenReq.GetPermissions()[0].GetResourceType() != "vault/object" {
		t.Fatalf("unexpected ExchangeTenantTokenForClientCert request: %+v", seenReq)
	}

	state, stateBytes := h.readState(t)
	if len(state.Resources) != 0 {
		t.Fatalf("expected 0 resources in state, got %d", len(state.Resources))
	}
	assertNoSecretsInRawBytes(t, stateBytes, []string{issuedCertPEM, blackboxSensitiveProviderToken}, "tenant_client_certificate terraform.tfstate")
}

// TestBlackBox_OIDCTenantToken_EphemeralReveal verifies that ephemeral namespace_oidc_tenant_token
// sends an unauthenticated IAM IssueTenantTokenWithOIDC call and persists neither the OIDC JWT
// nor the exchanged bearer token in plan, state, or CLI output.
func TestBlackBox_OIDCTenantToken_EphemeralReveal(t *testing.T) {
	clearBlackBoxAuthEnv(t)

	h := setupBlackBoxHarness(t)

	const (
		ciOIDCJWT       = "oidc-bb-ci-jwt-secret-input-98765"
		exchangedBearer = "nsct_exchanged_cross_tenant_secret_bb"
	)

	var seenAuth []string
	var seenReq *iamv1beta.IssueTenantTokenWithOIDCRequest
	h.mockServer.Token.IssueTenantTokenWithOIDCFunc = func(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
		md, _ := metadata.FromIncomingContext(ctx)
		seenAuth = md.Get("authorization")
		seenReq = proto.Clone(req).(*iamv1beta.IssueTenantTokenWithOIDCRequest)
		return &iamv1beta.IssueTenantTokenResponse{
			BearerToken: exchangedBearer,
		}, nil
	}

	writeEphemeralConsumerModule(t, h.workDir, "bearer_tok")
	mainTF := `
terraform {
  required_version = ">= 1.11.0"
  required_providers {
    namespace = {
      source = "bsuv/namespace"
    }
  }
}

variable "ci_oidc_jwt" {
  type      = string
  sensitive = true
  ephemeral = true
}

ephemeral "namespace_oidc_tenant_token" "cross" {
  tenant_id     = "tenant-target-02"
  oidc_token    = var.ci_oidc_jwt
  duration_secs = 600
}

module "consumer" {
  source     = "./modules/consumer"
  bearer_tok = ephemeral.namespace_oidc_tenant_token.cross.bearer_token
}
`
	writeTFFile(t, h.workDir, "main.tf", mainTF)

	if stdout, stderr, err := h.runTerraform(t, nil, "init", "-backend=false"); err != nil {
		t.Fatalf("terraform init failed: %v\nStdout:\n%s\nStderr:\n%s", err, stdout, stderr)
	}

	env := []string{"TF_VAR_ci_oidc_jwt=" + ciOIDCJWT}
	planPath := filepath.Join(h.workDir, "oidc.tfplan")
	stdout, stderr, err := h.runTerraform(t, env, "plan", "-no-color", "-out="+planPath)
	if err != nil {
		t.Fatalf("terraform plan failed: %v\nStdout:\n%s\nStderr:\n%s", err, stdout, stderr)
	}
	assertNoSecretsInCLIOutput(t, stdout+"\n"+stderr, []string{ciOIDCJWT, exchangedBearer, blackboxSensitiveProviderToken}, "oidc_tenant_token plan")

	planBytes, err := os.ReadFile(planPath)
	if err != nil {
		t.Fatalf("read oidc.tfplan: %v", err)
	}
	assertNoSecretsInRawBytes(t, planBytes, []string{ciOIDCJWT, exchangedBearer, blackboxSensitiveProviderToken}, "oidc.tfplan")

	stdout, stderr, err = h.runTerraform(t, env, "apply", "-no-color", planPath)
	if err != nil {
		t.Fatalf("terraform apply failed: %v\nStdout:\n%s\nStderr:\n%s", err, stdout, stderr)
	}
	assertNoSecretsInCLIOutput(t, stdout+"\n"+stderr, []string{ciOIDCJWT, exchangedBearer, blackboxSensitiveProviderToken}, "oidc_tenant_token apply")

	if len(seenAuth) != 0 {
		t.Fatalf("expected unauthenticated IAM call (zero authorization metadata), got: %v", seenAuth)
	}
	if seenReq == nil || seenReq.GetTenantId() != "tenant-target-02" || seenReq.GetOidcToken() != ciOIDCJWT || seenReq.GetDuration().AsDuration() != 600*time.Second {
		t.Fatalf("unexpected IssueTenantTokenWithOIDC request: %+v", seenReq)
	}

	state, stateBytes := h.readState(t)
	if len(state.Resources) != 0 {
		t.Fatalf("expected 0 resources in state, got %d", len(state.Resources))
	}
	assertNoSecretsInRawBytes(t, stateBytes, []string{ciOIDCJWT, exchangedBearer, blackboxSensitiveProviderToken}, "oidc_tenant_token terraform.tfstate")
}

// TestBlackBox_ProviderAuth_OIDCExchangeAndConflicts verifies:
// A. End-to-end provider-level OIDC token exchange via OIDCTokenSource over tf6server.
// B. Real provider.New validation/conflict/partial-pair checks for HCL attributes and NSC_OIDC_TOKEN/NSC_TENANT_ID.
func TestBlackBox_ProviderAuth_OIDCExchangeAndConflicts(t *testing.T) {
	requireTerraformBinary(t)

	t.Run("EndToEndOIDCExchangeOverTF6Server", func(t *testing.T) {
		clearBlackBoxAuthEnv(t)

		const (
			blackboxOIDCJWT  = "bb-provider-oidc-jwt-secret-55555"
			exchangedSession = "nsct_oidc_session_bearer_bb_999"
		)

		mockSrv := testutil.NewMockServer()
		var oidcAuthSeen []string
		var queueAuthSeen []string

		mockSrv.Token.IssueTenantTokenWithOIDCFunc = func(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
			md, _ := metadata.FromIncomingContext(ctx)
			oidcAuthSeen = md.Get("authorization")
			if req.GetTenantId() != "tenant-bb-oidc" || req.GetOidcToken() != blackboxOIDCJWT {
				return nil, status.Errorf(codes.InvalidArgument, "unexpected OIDC request: tenant=%q", req.GetTenantId())
			}
			return &iamv1beta.IssueTenantTokenResponse{
				BearerToken: exchangedSession,
			}, nil
		}

		mockSrv.Queue.ListQueuesFunc = func(ctx context.Context, req *buildkitepb.ListQueuesRequest) (*buildkitepb.ListQueuesResponse, error) {
			md, _ := metadata.FromIncomingContext(ctx)
			queueAuthSeen = md.Get("authorization")
			return &buildkitepb.ListQueuesResponse{
				Queues: []*buildkitepb.BuildkiteQueue{
					{
						Id:        "bkq_oidc_01",
						QueueName: "oidc-verified-queue",
						Cluster:   "default",
					},
				},
			}, nil
		}

		cl := testutil.NewOIDCTestClient(t, mockSrv, blackboxOIDCJWT, "tenant-bb-oidc")
		h := startCustomBlackBoxHarness(t, mockSrv, providerserver.NewProtocol6(provider.NewWithClient("test-oidc", cl)()))

		mainTF := `
terraform {
  required_version = ">= 1.11.0"
  required_providers {
    namespace = {
      source = "bsuv/namespace"
    }
  }
}

data "namespace_buildkite_queues" "all" {}
`
		writeTFFile(t, h.workDir, "main.tf", mainTF)

		stdout, stderr, err := h.runTerraform(t, nil, "apply", "-no-color", "-auto-approve")
		if err != nil {
			t.Fatalf("terraform apply with OIDC client failed: %v\nStdout:\n%s\nStderr:\n%s", err, stdout, stderr)
		}
		assertNoSecretsInCLIOutput(t, stdout+"\n"+stderr, []string{blackboxOIDCJWT, exchangedSession}, "provider OIDC apply")

		if len(oidcAuthSeen) != 0 {
			t.Fatalf("expected unauthenticated IssueTenantTokenWithOIDC call, got auth header: %v", oidcAuthSeen)
		}
		if len(queueAuthSeen) != 1 || queueAuthSeen[0] != "Bearer "+exchangedSession {
			t.Fatalf("expected ListQueues to receive exchanged Bearer token, got: %v", queueAuthSeen)
		}

		state, stateBytes := h.readState(t)
		if len(state.Resources) != 1 {
			t.Fatalf("expected 1 data source in state, got %d", len(state.Resources))
		}
		if !strings.Contains(string(stateBytes), "oidc-verified-queue") {
			t.Fatalf("expected queue data in state, got:\n%s", string(stateBytes))
		}
		assertNoSecretsInRawBytes(t, stateBytes, []string{blackboxOIDCJWT, exchangedSession}, "OIDC terraform.tfstate")
	})

	t.Run("RealProvider_OIDCConflictsAndEnvResolution", func(t *testing.T) {
		runRealProviderCase := func(t *testing.T, hcl string, extraEnv []string) (string, string, error) {
			t.Helper()
			mockSrv := testutil.NewMockServer()
			h := startCustomBlackBoxHarness(t, mockSrv, providerserver.NewProtocol6(provider.New("test-oidc-real")()))
			writeTFFile(t, h.workDir, "main.tf", hcl)
			return h.runTerraform(t, extraEnv, "plan", "-no-color")
		}

		baseTerraformBlock := `
terraform {
  required_version = ">= 1.11.0"
  required_providers {
    namespace = {
      source = "bsuv/namespace"
    }
  }
}
`
		// Case 1: HCL conflict token + oidc_token
		t.Run("HCL_token_and_oidc_token_conflict", func(t *testing.T) {
			clearBlackBoxAuthEnv(t)
			hcl := baseTerraformBlock + `
provider "namespace" {
  token      = "nsct_static_conflict_val"
  oidc_token = "oidc-jwt-conflict-val"
  tenant_id  = "t_conflict"
}
resource "namespace_vault_secret" "s" {
  value_wo         = "dummy-val"
  value_wo_version = 1
}
`
			_, stderr, err := runRealProviderCase(t, hcl, nil)
			if err == nil {
				t.Fatal("expected terraform plan to reject conflicting token and oidc_token")
			}
			if !strings.Contains(stderr, "Invalid Attribute Combination") && !strings.Contains(stderr, "cannot be specified when") {
				t.Fatalf("expected attribute conflict diagnostic, got:\n%s", stderr)
			}
		})

		// Case 2: HCL conflict token_file + tenant_id
		t.Run("HCL_token_file_and_tenant_id_conflict", func(t *testing.T) {
			clearBlackBoxAuthEnv(t)
			hcl := baseTerraformBlock + `
provider "namespace" {
  token_file = "/tmp/nonexistent-token.json"
  tenant_id  = "t_conflict"
}
resource "namespace_vault_secret" "s" {
  value_wo         = "dummy-val"
  value_wo_version = 1
}
`
			_, stderr, err := runRealProviderCase(t, hcl, nil)
			if err == nil {
				t.Fatal("expected terraform plan to reject conflicting token_file and tenant_id")
			}
			if !strings.Contains(stderr, "Invalid Attribute Combination") && !strings.Contains(stderr, "cannot be specified when") {
				t.Fatalf("expected attribute conflict diagnostic, got:\n%s", stderr)
			}
		})

		// Case 3: Partial HCL oidc_token without tenant_id fails closed and redacts raw oidc_token
		t.Run("Partial_HCL_oidc_token_fails_closed_and_redacts", func(t *testing.T) {
			clearBlackBoxAuthEnv(t)
			rawOIDC := "secret-partial-hcl-oidc-jwt-value"
			hcl := baseTerraformBlock + `
variable "oidc_tok" {
  type      = string
  sensitive = true
  ephemeral = true
}
provider "namespace" {
  oidc_token = var.oidc_tok
}
resource "namespace_vault_secret" "s" {
  value_wo         = "dummy-val"
  value_wo_version = 1
}
`
			_, stderr, err := runRealProviderCase(t, hcl, []string{"TF_VAR_oidc_tok=" + rawOIDC})
			if err == nil {
				t.Fatal("expected terraform plan to fail when oidc_token is set without tenant_id")
			}
			if !strings.Contains(stderr, "tenant_id") {
				t.Fatalf("expected error mentioning missing tenant_id, got:\n%s", stderr)
			}
			assertNoSecretsInCLIOutput(t, stderr, []string{rawOIDC}, "partial HCL oidc_token stderr")
		})

		// Case 4: Partial env NSC_OIDC_TOKEN without NSC_TENANT_ID fails closed and redacts
		t.Run("Partial_env_NSC_OIDC_TOKEN_fails_closed_and_redacts", func(t *testing.T) {
			clearBlackBoxAuthEnv(t)
			rawEnvOIDC := "secret-partial-env-oidc-jwt-value"
			t.Setenv("NSC_OIDC_TOKEN", rawEnvOIDC)

			hcl := baseTerraformBlock + `
provider "namespace" {}
resource "namespace_vault_secret" "s" {
  value_wo         = "dummy-val"
  value_wo_version = 1
}
`
			_, stderr, err := runRealProviderCase(t, hcl, nil)
			if err == nil {
				t.Fatal("expected terraform plan to fail when NSC_OIDC_TOKEN is set without NSC_TENANT_ID")
			}
			if !strings.Contains(stderr, "NSC_TENANT_ID") {
				t.Fatalf("expected error mentioning NSC_TENANT_ID, got:\n%s", stderr)
			}
			assertNoSecretsInCLIOutput(t, stderr, []string{rawEnvOIDC}, "partial env NSC_OIDC_TOKEN stderr")
		})

		// Case 5: Env conflict NSC_TOKEN + NSC_OIDC_TOKEN + NSC_TENANT_ID fails closed
		t.Run("Env_NSC_TOKEN_conflicts_with_NSC_OIDC_TOKEN", func(t *testing.T) {
			clearBlackBoxAuthEnv(t)
			t.Setenv("NSC_TOKEN", "nsct_env_conflict_secret")
			t.Setenv("NSC_OIDC_TOKEN", "env-oidc-conflict-secret")
			t.Setenv("NSC_TENANT_ID", "t_env_conflict")

			hcl := baseTerraformBlock + `
provider "namespace" {}
resource "namespace_vault_secret" "s" {
  value_wo         = "dummy-val"
  value_wo_version = 1
}
`
			_, stderr, err := runRealProviderCase(t, hcl, nil)
			if err == nil {
				t.Fatal("expected terraform plan to fail on conflicting NSC_TOKEN and NSC_OIDC_TOKEN")
			}
			normalized := strings.Join(strings.Fields(stderr), " ")
			if !strings.Contains(normalized, "NSC_TOKEN/NSC_TOKEN_FILE cannot be combined with NSC_OIDC_TOKEN/NSC_TENANT_ID") {
				t.Fatalf("expected conflicting environment auth error, got:\n%s", stderr)
			}
			assertNoSecretsInCLIOutput(t, stderr, []string{"nsct_env_conflict_secret", "env-oidc-conflict-secret"}, "env conflict stderr")
		})

		// Case 6: Valid env NSC_OIDC_TOKEN + NSC_TENANT_ID configures cleanly during plan
		t.Run("Valid_env_NSC_OIDC_TOKEN_and_NSC_TENANT_ID_plans_cleanly", func(t *testing.T) {
			clearBlackBoxAuthEnv(t)
			rawEnvOIDC := "valid-env-oidc-jwt-secret-value"
			t.Setenv("NSC_OIDC_TOKEN", rawEnvOIDC)
			t.Setenv("NSC_TENANT_ID", "t_env_valid")

			hcl := baseTerraformBlock + `
provider "namespace" {}
variable "secret_v" {
  type      = string
  sensitive = true
  ephemeral = true
  default   = "dummy-val"
}
resource "namespace_vault_secret" "s" {
  value_wo         = var.secret_v
  value_wo_version = 1
}
`
			stdout, stderr, err := runRealProviderCase(t, hcl, nil)
			if err != nil {
				t.Fatalf("expected terraform plan to succeed with valid NSC_OIDC_TOKEN + NSC_TENANT_ID, got err=%v\nStdout:\n%s\nStderr:\n%s", err, stdout, stderr)
			}
			assertNoSecretsInCLIOutput(t, stdout+"\n"+stderr, []string{rawEnvOIDC, "dummy-val"}, "valid env OIDC plan")
		})
	})
}
