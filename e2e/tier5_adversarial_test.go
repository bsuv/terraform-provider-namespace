//go:build e2e

package e2e_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	builderv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/builder/v1beta"
	buildkite "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/buildkite"
	computev1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/compute/v1beta"
	githubv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/github/v1beta"
	iamv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/iam/v1beta"
	bazelv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/integrations/bazel/v1beta"
	gradlev1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/integrations/gradle/v1beta"
	httpcachev1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/integrations/httpcache/v1beta"
	networkv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/network/v1beta"
	registryv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/registry/v1beta"
	vaultv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/vault/v1beta"
	stdlib "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/stdlib"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"
)

func TestTier5_VaultSecret_ReadNotFound_RemovesState_And_VersionConflict(t *testing.T) {
	t.Parallel()

	t.Run("ReadNotFound_RemovesState_And_ImportNotFoundFails", func(t *testing.T) {
		t.Parallel()
		h := NewHarness(t)
		setupStatefulVaultMock(h)

		var returnNotFound atomic.Bool
		origListObjects := h.Vault.ListObjectsFunc
		h.Vault.ListObjectsFunc = func(ctx context.Context, req *vaultv1beta.ListObjectsRequest) (*vaultv1beta.ListObjectsResponse, error) {
			if returnNotFound.Load() {
				return nil, status.Error(codes.NotFound, "vault index missing")
			}
			return origListObjects(ctx, req)
		}

		secretV1 := "vault_t5_" + "initial_secret_v1"
		h.WriteMainTF(h.stdProviderHCL() + `
variable "secret_input" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "namespace_vault_secret" "s" {
  value_wo         = var.secret_input
  value_wo_version = 1
  description      = "tier5 secret"
  revealable       = true
}
`)

		env := append(stdTokenEnv(), "TF_VAR_secret_input="+secretV1)
		h.Init()
		applyOut, applyErr := h.Apply(env)
		h.AssertNoSecretsInArtifacts([]string{secretV1, "nsct_e2e_standard_token_001"}, applyOut, applyErr)
		h.AssertRPCNotCalled("/namespace.cloud.vault.v1beta.VaultService/DescribeObject")

		rawBefore, _ := h.ReadRawState()
		if len(rawBefore.Resources) != 1 {
			t.Fatalf("expected 1 resource in state after apply, got %d", len(rawBefore.Resources))
		}

		// Switch ListObjects to return codes.NotFound (simulating missing/purged vault index).
		returnNotFound.Store(true)

		refreshOut, refreshErr := h.Apply(env, "-refresh-only")
		h.AssertNoSecretsInArtifacts([]string{secretV1, "nsct_e2e_standard_token_001"}, refreshOut, refreshErr)
		h.AssertRPCNotCalled("/namespace.cloud.vault.v1beta.VaultService/DescribeObject")

		rawAfter, _ := h.ReadRawState()
		if len(rawAfter.Resources) != 0 {
			t.Fatalf("expected Read NotFound to remove resource from state, still had %+v", rawAfter.Resources)
		}

		// Also verify terraform import fails cleanly when ListObjects returns NotFound.
		impOut, impErr, err := h.ImportExpectError(env, "namespace_vault_secret.s", "sec_missing_import")
		if err == nil {
			t.Fatal("expected import NotFound to fail")
		}
		h.AssertNoSecretsInArtifacts([]string{secretV1, "nsct_e2e_standard_token_001"}, impOut, impErr)
		h.AssertRPCNotCalled("/namespace.cloud.vault.v1beta.VaultService/DescribeObject")
	})

	t.Run("UpdateVersionConflict_FailedPrecondition_FailsCleanlyWithoutSecretLeak", func(t *testing.T) {
		t.Parallel()
		h := NewHarness(t)
		st := setupStatefulVaultMock(h)

		var sawMu sync.Mutex
		var sawIfVersion string
		origUpdate := h.Vault.UpdateObjectFunc
		h.Vault.UpdateObjectFunc = func(ctx context.Context, req *vaultv1beta.UpdateObjectRequest) (*vaultv1beta.VaultObjectMetadata, error) {
			sawMu.Lock()
			sawIfVersion = req.GetIfVersionMatches()
			sawMu.Unlock()
			return origUpdate(ctx, req)
		}

		secretV1 := "vault_t5_" + "conflict_secret_v1"
		secretV2 := "vault_t5_" + "conflict_secret_v2"

		tfConfig := h.stdProviderHCL() + `
variable "secret_input" {
  type      = string
  sensitive = true
  ephemeral = true
}

variable "ver" {
  type = number
}

resource "namespace_vault_secret" "s" {
  value_wo         = var.secret_input
  value_wo_version = var.ver
  description      = "tier5 conflict test"
}
`
		h.WriteMainTF(tfConfig)
		h.Init()

		envV1 := append(stdTokenEnv(), "TF_VAR_secret_input="+secretV1)
		envV1 = append(envV1, "TF_VAR_ver=1")
		h.Apply(envV1)

		envV2 := append(stdTokenEnv(), "TF_VAR_secret_input="+secretV2)
		envV2 = append(envV2, "TF_VAR_ver=2")
		// Plan while remote version is still "v1", then mutate remote version out-of-band before apply.
		_, _, planOut, planErr := h.PlanJSON(envV2)
		h.AssertNoSecretsInArtifacts([]string{secretV1, secretV2, "nsct_e2e_standard_token_001"}, planOut, planErr)

		// Bump remote version out-of-band so if_version_matches="v1" in the saved plan fails with FailedPrecondition.
		st.mu.Lock()
		for _, obj := range st.objects {
			obj.Version = "v99_oob"
		}
		st.mu.Unlock()

		out, errOut, err := h.ApplyExpectError(envV2, "tfplan")
		if err == nil {
			t.Fatal("expected Apply to fail on version conflict")
		}
		sawMu.Lock()
		gotIfVer := sawIfVersion
		sawMu.Unlock()
		if gotIfVer != "v1" {
			t.Fatalf("expected UpdateObject to pass planned if_version_matches=\"v1\", got %q", gotIfVer)
		}
		combined := out + "\n" + errOut
		if !containsNormalized(combined, "Concurrency Conflict") && !containsNormalized(combined, "FailedPrecondition") {
			t.Fatalf("expected Concurrency Conflict diagnostic, got:\n%s", combined)
		}
		h.AssertNoSecretsInArtifacts([]string{secretV1, secretV2, "nsct_e2e_standard_token_001"}, out, errOut)
		h.AssertRPCNotCalled("/namespace.cloud.vault.v1beta.VaultService/DescribeObject")
	})
}

func TestTier5_DataSources_NotFound_FailClosed(t *testing.T) {
	t.Parallel()

	leakTok := "nsct_" + "ds_t5_notfound_leak_8877"

	cases := []struct {
		name  string
		hcl   string
		setup func(h *Harness)
	}{
		{
			name: "namespace_registry_images_page1",
			hcl:  `data "namespace_registry_images" "t" { repository = "app/web" }`,
			setup: func(h *Harness) {
				h.Registry.ListImagesFunc = func(ctx context.Context, req *registryv1beta.ListImagesRequest) (*registryv1beta.ListImagesResponse, error) {
					return nil, status.Errorf(codes.NotFound, "repo missing %s", leakTok)
				}
			},
		},
		{
			name: "namespace_registry_images_page2",
			hcl:  `data "namespace_registry_images" "t" { repository = "app/web" }`,
			setup: func(h *Harness) {
				h.Registry.ListImagesFunc = func(ctx context.Context, req *registryv1beta.ListImagesRequest) (*registryv1beta.ListImagesResponse, error) {
					if len(req.GetPaginationCursor()) == 0 {
						return &registryv1beta.ListImagesResponse{
							Images:           []*registryv1beta.Image{{Repository: "app/web", Digest: "sha256:p1"}},
							PaginationCursor: []byte("page2"),
						}, nil
					}
					return nil, status.Errorf(codes.NotFound, "page 2 missing %s", leakTok)
				}
			},
		},
		{
			name: "namespace_persistent_volumes",
			hcl:  `data "namespace_persistent_volumes" "t" {}`,
			setup: func(h *Harness) {
				h.Storage.ListPersistentVolumesFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumesRequest) (*computev1beta.ListPersistentVolumesResponse, error) {
					return nil, status.Errorf(codes.NotFound, "volumes missing %s", leakTok)
				}
			},
		},
		{
			name: "namespace_builder_configuration",
			hcl:  `data "namespace_builder_configuration" "t" { platform = "linux/amd64" }`,
			setup: func(h *Harness) {
				h.Builder.GetBuilderConfigurationFunc = func(ctx context.Context, req *builderv1beta.GetBuilderConfigurationRequest) (*builderv1beta.GetBuilderConfigurationResponse, error) {
					return nil, status.Errorf(codes.NotFound, "builder missing %s", leakTok)
				}
			},
		},
		{
			name: "namespace_egress_policies",
			hcl:  `data "namespace_egress_policies" "t" {}`,
			setup: func(h *Harness) {
				h.EgressPolicy.ListEgressPoliciesFunc = func(ctx context.Context, req *networkv1beta.ListEgressPoliciesRequest) (*networkv1beta.ListEgressPoliciesResponse, error) {
					return nil, status.Errorf(codes.NotFound, "policies missing %s", leakTok)
				}
			},
		},
		{
			name: "namespace_revokable_tokens",
			hcl:  `data "namespace_revokable_tokens" "t" {}`,
			setup: func(h *Harness) {
				h.Token.ListRevokableTokensFunc = func(ctx context.Context, req *iamv1beta.ListRevokableTokensRequest) (*iamv1beta.ListRevokableTokensResponse, error) {
					return nil, status.Errorf(codes.NotFound, "tokens missing %s", leakTok)
				}
			},
		},
		{
			name: "namespace_buildkite_queues",
			hcl:  `data "namespace_buildkite_queues" "t" {}`,
			setup: func(h *Harness) {
				h.Queue.ListQueuesFunc = func(ctx context.Context, req *buildkite.ListQueuesRequest) (*buildkite.ListQueuesResponse, error) {
					return nil, status.Errorf(codes.NotFound, "queues missing %s", leakTok)
				}
			},
		},
		{
			name: "namespace_cache_volume_summaries",
			hcl:  `data "namespace_cache_volume_summaries" "t" {}`,
			setup: func(h *Harness) {
				h.Storage.ListVolumeTagSummariesFunc = func(ctx context.Context, req *computev1beta.ListVolumeTagSummariesRequest) (*computev1beta.ListVolumeTagSummariesResponse, error) {
					return nil, status.Errorf(codes.NotFound, "summaries missing %s", leakTok)
				}
			},
		},
		{
			name: "namespace_compute_concurrency",
			hcl:  `data "namespace_compute_concurrency" "t" {}`,
			setup: func(h *Harness) {
				h.Usage.GetConcurrencyFunc = func(ctx context.Context, req *computev1beta.GetConcurrencyRequest) (*computev1beta.GetConcurrencyResponse, error) {
					return nil, status.Errorf(codes.NotFound, "concurrency missing %s", leakTok)
				}
			},
		},
		{
			name: "namespace_builder_usage",
			hcl:  `data "namespace_builder_usage" "t" { period_start = "2026-11-01" }`,
			setup: func(h *Harness) {
				h.Builder.GetBuilderUsageFunc = func(ctx context.Context, req *builderv1beta.GetBuilderUsageRequest) (*builderv1beta.GetBuilderUsageResponse, error) {
					return nil, status.Errorf(codes.NotFound, "usage missing %s", leakTok)
				}
			},
		},
		{
			name: "namespace_network_configuration",
			hcl:  `data "namespace_network_configuration" "t" {}`,
			setup: func(h *Harness) {
				h.Compute.GetNetworkConfigurationFunc = func(ctx context.Context, req *computev1beta.GetNetworkConfigurationRequest) (*computev1beta.GetNetworkConfigurationResponse, error) {
					return nil, status.Errorf(codes.NotFound, "network config missing %s", leakTok)
				}
			},
		},
		{
			name: "namespace_tenant_groups",
			hcl:  `data "namespace_tenant_groups" "t" {}`,
			setup: func(h *Harness) {
				h.Tenant.ListTenantGroupsFunc = func(ctx context.Context, req *iamv1beta.ListTenantGroupsRequest) (*iamv1beta.ListTenantGroupsResponse, error) {
					return nil, status.Errorf(codes.NotFound, "groups missing %s", leakTok)
				}
			},
		},
		{
			name: "namespace_tenant_members",
			hcl:  `data "namespace_tenant_members" "t" {}`,
			setup: func(h *Harness) {
				h.Membership.ListTenantMembersFunc = func(ctx context.Context, req *iamv1beta.ListTenantMembersRequest) (*iamv1beta.ListTenantMembersResponse, error) {
					return nil, status.Errorf(codes.NotFound, "members missing %s", leakTok)
				}
			},
		},
		{
			name: "namespace_github_runner_profile",
			hcl:  `data "namespace_github_runner_profile" "t" { profile_id = "prof_missing" }`,
			setup: func(h *Harness) {
				h.Profile.ListProfilesFunc = func(ctx context.Context, req *emptypb.Empty) (*githubv1beta.ListProfilesResponse, error) {
					return nil, status.Errorf(codes.NotFound, "profile missing %s", leakTok)
				}
			},
		},
		{
			name: "namespace_github_runner_profiles",
			hcl:  `data "namespace_github_runner_profiles" "t" {}`,
			setup: func(h *Harness) {
				h.Profile.ListProfilesFunc = func(ctx context.Context, req *emptypb.Empty) (*githubv1beta.ListProfilesResponse, error) {
					return nil, status.Errorf(codes.NotFound, "profiles missing %s", leakTok)
				}
			},
		},
		{
			name: "namespace_github_base_images",
			hcl:  `data "namespace_github_base_images" "t" {}`,
			setup: func(h *Harness) {
				h.Image.ListBaseImagesFunc = func(ctx context.Context, req *githubv1beta.ListBaseImagesRequest) (*githubv1beta.ListBaseImagesResponse, error) {
					return nil, status.Errorf(codes.NotFound, "base images missing %s", leakTok)
				}
			},
		},
		{
			name: "namespace_vault_secret_metadata",
			hcl:  `data "namespace_vault_secret_metadata" "t" { object_id = "sec_missing" }`,
			setup: func(h *Harness) {
				h.Vault.ListObjectsFunc = func(ctx context.Context, req *vaultv1beta.ListObjectsRequest) (*vaultv1beta.ListObjectsResponse, error) {
					return nil, status.Errorf(codes.NotFound, "vault metadata missing %s", leakTok)
				}
			},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := NewHarness(t)
			tc.setup(h)
			h.WriteMainTF(h.stdProviderHCL() + "\n" + tc.hcl + "\n")
			h.Init()

			out, errOut, err := h.ApplyExpectError(stdTokenEnv())
			if err == nil {
				t.Fatalf("%s: expected terraform apply to fail on NotFound", tc.name)
			}
			h.AssertNoSecretsInArtifacts([]string{leakTok, "nsct_e2e_standard_token_001"}, out, errOut)
		})
	}
}

func TestTier5_EphemeralIAM_EmptyResponse_FailsClosed_NoStateLeak(t *testing.T) {
	t.Parallel()

	pubPEM := generatePublicKeyPEM(t, "ec")
	oidcJWT := makeTestJWT("t5-empty-iam", time.Now().Add(10*time.Minute))

	cases := []struct {
		name  string
		hcl   string
		env   []string
		setup func(h *Harness)
	}{
		{
			name: "namespace_tenant_client_certificate",
			hcl: fmt.Sprintf(`
ephemeral "namespace_tenant_client_certificate" "e" {
  public_key_pem = %q
}
`, pubPEM),
			env: stdTokenEnv(),
			setup: func(h *Harness) {
				h.Tenant.ExchangeTenantTokenForClientCertFunc = func(ctx context.Context, req *iamv1beta.ExchangeTenantTokenForClientCertRequest) (*iamv1beta.ExchangeTenantTokenForClientCertResponse, error) {
					return &iamv1beta.ExchangeTenantTokenForClientCertResponse{}, nil
				}
			},
		},
		{
			name: "namespace_oidc_tenant_token",
			hcl: `
variable "t5_oidc" {
  type      = string
  sensitive = true
  ephemeral = true
}

ephemeral "namespace_oidc_tenant_token" "e" {
  tenant_id  = "tnt_t5"
  oidc_token = var.t5_oidc
}
`,
			env: append(stdTokenEnv(), "TF_VAR_t5_oidc="+oidcJWT),
			setup: func(h *Harness) {
				h.Token.IssueTenantTokenWithOIDCFunc = func(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
					return &iamv1beta.IssueTenantTokenResponse{}, nil
				}
			},
		},
		{
			name: "namespace_client_certificate",
			hcl: `
ephemeral "namespace_client_certificate" "e" {
  tenant_id = "tnt_t5"
  actor_id  = "act_t5"
}
`,
			env: stdTokenEnv(),
			setup: func(h *Harness) {
				h.Tenant.IssueTenantClientCertificateFunc = func(ctx context.Context, req *iamv1beta.IssueTenantClientCertificateRequest) (*iamv1beta.IssueTenantClientCertificateResponse, error) {
					return &iamv1beta.IssueTenantClientCertificateResponse{}, nil
				}
			},
		},
		{
			name: "namespace_tenant_token",
			hcl: `
ephemeral "namespace_tenant_token" "e" {
  tenant_id = "tnt_t5"
  actor_id  = "act_t5"
}
`,
			env: stdTokenEnv(),
			setup: func(h *Harness) {
				h.Token.IssueTenantTokenFunc = func(ctx context.Context, req *iamv1beta.IssueTenantTokenRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
					return &iamv1beta.IssueTenantTokenResponse{}, nil
				}
			},
		},
		{
			name: "namespace_id_token",
			hcl: `
ephemeral "namespace_id_token" "e" {
  audience = "https://t5.example.com"
}
`,
			env: stdTokenEnv(),
			setup: func(h *Harness) {
				h.Token.IssueIdTokenFunc = func(ctx context.Context, req *iamv1beta.IssueIdTokenRequest) (*iamv1beta.IssueIdTokenResponse, error) {
					return &iamv1beta.IssueIdTokenResponse{}, nil
				}
			},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := NewHarness(t)
			tc.setup(h)
			h.WriteMainTF(h.stdProviderHCL() + tc.hcl + `
resource "terraform_data" "noop" {}
`)
			h.Init()

			out, errOut, err := h.ApplyExpectError(tc.env)
			if err == nil {
				t.Fatalf("%s: expected terraform apply to fail on empty IAM credential response", tc.name)
			}
			combined := out + "\n" + errOut
			if !containsNormalized(combined, "API Response Error") {
				t.Fatalf("%s: expected API Response Error diagnostic, got:\n%s", tc.name, combined)
			}
			h.AssertNoSecretsInArtifacts([]string{oidcJWT, "nsct_e2e_standard_token_001"}, out, errOut)
		})
	}
}

func TestTier5_BuildkiteQueueSettings_GRPCDebug_OTelHeadersRedacted(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	hdrPlainSecret := "otel_t5_hdr_" + "secret_98765"
	hdrStaticSecret := "otel_t5_static_" + "secret_54321"
	respPlainSecret := "otel_t5_resp_hdr_" + "secret_11111"
	respStaticSecret := "otel_t5_resp_static_" + "secret_22222"

	var mu sync.Mutex
	var current *buildkite.BuildkiteQueue
	current = &buildkite.BuildkiteQueue{
		Id:        "bkq_t5_debug",
		QueueName: "ci-t5",
		Cluster:   "prod",
	}
	h.Queue.GetQueueFunc = func(ctx context.Context, req *buildkite.GetQueueRequest) (*buildkite.QueueResponse, error) {
		mu.Lock()
		defer mu.Unlock()
		return &buildkite.QueueResponse{Queue: proto.Clone(current).(*buildkite.BuildkiteQueue)}, nil
	}
	h.Queue.UpdateQueueFunc = func(ctx context.Context, req *buildkite.UpdateQueueRequest) (*buildkite.QueueResponse, error) {
		mu.Lock()
		defer mu.Unlock()
		updated := proto.Clone(current).(*buildkite.BuildkiteQueue)
		updated.Settings = proto.Clone(req.GetSettings()).(*buildkite.QueueSettings)
		current = updated
		return &buildkite.QueueResponse{Queue: proto.Clone(updated).(*buildkite.BuildkiteQueue)}, nil
	}
	h.Queue.ListQueuesFunc = func(ctx context.Context, req *buildkite.ListQueuesRequest) (*buildkite.ListQueuesResponse, error) {
		return &buildkite.ListQueuesResponse{
			Queues: []*buildkite.BuildkiteQueue{
				{
					Id:        "bkq_t5_list",
					QueueName: "ci-list",
					Cluster:   "prod",
					Settings: &buildkite.QueueSettings{
						OpenTelemetrySettings: &buildkite.OpenTelemetrySettings{
							OtlpEndpoint: "https://otel.example.com:4317",
							Headers: []*stdlib.HttpHeader{
								{Name: "Authorization", Value: respPlainSecret},
								{Name: "X-Api-Key", ValueFrom: &stdlib.ResolvableValue{Static: respStaticSecret}},
							},
						},
					},
				},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
variable "otel_hdr_val" {
  type      = string
  sensitive = true
}

variable "otel_static_val" {
  type      = string
  sensitive = true
}

resource "namespace_buildkite_queue_settings" "q" {
  queue_id = "bkq_t5_debug"
  open_telemetry_settings = {
    otlp_endpoint = "https://otel.example.com:4317"
    otlp_protocol = "OTLP_PROTOCOL_GRPC"
    headers = [
      {
        name  = "Authorization"
        value = var.otel_hdr_val
      },
      {
        name = "X-Api-Key"
        value_from = {
          static = var.otel_static_val
        }
      },
      {
        name = "X-Vault-Ref"
        value_from = {
          from_secret_id = "sec_vault_t5_ref"
        }
      }
    ]
  }
}

data "namespace_buildkite_queues" "all" {}
`)

	env := append(stdTokenEnv(),
		"TF_VAR_otel_hdr_val="+hdrPlainSecret,
		"TF_VAR_otel_static_val="+hdrStaticSecret,
		"NS_GRPC_DEBUG=1",
		"NSC_GRPC_DEBUG_REQUESTS=1",
		"NSC_GRPC_DEBUG_RESPONSES=1",
		"TF_LOG=DEBUG",
		"TF_LOG_PROVIDER=DEBUG",
	)

	h.Init()
	out, errOut := h.Apply(env)
	allLogs := out + "\n" + errOut
	if !strings.Contains(allLogs, "[DEBUG] Payload:") || !strings.Contains(allLogs, "[DEBUG] Response Payload:") || !strings.Contains(allLogs, "[REDACTED SECRET]") {
		t.Fatalf("expected active NS_GRPC_DEBUG payload redaction in logs, got:\n%s", allLogs)
	}
	for _, secret := range []string{hdrPlainSecret, hdrStaticSecret, respPlainSecret, respStaticSecret} {
		if strings.Contains(allLogs, secret) {
			t.Fatalf("SECURITY LEAK: Buildkite OTel secret %q appeared in CLI/debug logs:\n%s", secret, allLogs)
		}
	}
	h.AssertNoSecretsInArtifacts([]string{"nsct_e2e_standard_token_001"}, out, errOut)
}

func TestTier5_NetworkEgress_GRPCDebug_And_DiagnosticRedaction(t *testing.T) {
	t.Parallel()

	t.Run("NetworkEgress_GRPCDebug_InjectSecretsRedacted", func(t *testing.T) {
		t.Parallel()
		h := NewHarness(t)

		injectPlain := "egress_t5_inject_" + "secret_11111"
		epHdrPlain := "egress_t5_ep_hdr_" + "secret_22222"
		epStaticPlain := "egress_t5_ep_static_" + "secret_33333"

		pol := &networkv1beta.EgressPolicy{
			Tag:         "t5-pol",
			Description: "tier5 debug check",
			Spec: &networkv1beta.EgressPolicySpec{
				Mode: networkv1beta.EgressPolicySpec_ADVISORY,
				Rules: []*networkv1beta.EgressPolicySpec_Rule{
					{
						Op: networkv1beta.EgressPolicySpec_Rule_INJECT,
						Inject: &networkv1beta.EgressPolicySpec_InjectOpts{
							HeaderName: "X-Injected",
							Value:      injectPlain,
							FromEndpoint: &networkv1beta.EgressPolicySpec_InjectOpts_FromEndpoint{
								Url: "https://auth.internal.example/token",
								Headers: []*stdlib.HttpHeader{
									{Name: "Authorization", Value: epHdrPlain},
									{Name: "X-Static", ValueFrom: &stdlib.ResolvableValue{Static: epStaticPlain}},
								},
							},
						},
					},
				},
			},
		}

		h.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
			return &networkv1beta.GetEgressPolicyResponse{Revision: 1, Policy: proto.Clone(pol).(*networkv1beta.EgressPolicy)}, nil
		}
		h.EgressPolicy.ListEgressPoliciesFunc = func(ctx context.Context, req *networkv1beta.ListEgressPoliciesRequest) (*networkv1beta.ListEgressPoliciesResponse, error) {
			return &networkv1beta.ListEgressPoliciesResponse{
				Policies: []*networkv1beta.ListEgressPoliciesResponse_EgressPolicyEntry{
					{Revision: 1, Policy: proto.Clone(pol).(*networkv1beta.EgressPolicy)},
				},
			}, nil
		}

		h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policy" "one" {
  tag = "t5-pol"
}
data "namespace_egress_policies" "all" {}
`)

		env := append(stdTokenEnv(),
			"NS_GRPC_DEBUG=1",
			"NSC_GRPC_DEBUG_REQUESTS=1",
			"NSC_GRPC_DEBUG_RESPONSES=1",
			"TF_LOG=DEBUG",
			"TF_LOG_PROVIDER=DEBUG",
		)

		h.Init()
		out, errOut := h.Apply(env)
		allLogs := out + "\n" + errOut
		if !strings.Contains(allLogs, "[DEBUG] Response Payload:") || !strings.Contains(allLogs, "[REDACTED SECRET]") {
			t.Fatalf("expected active NS_GRPC_DEBUG response redaction in logs, got:\n%s", allLogs)
		}
		for _, secret := range []string{injectPlain, epHdrPlain, epStaticPlain} {
			if strings.Contains(allLogs, secret) {
				t.Fatalf("SECURITY LEAK: Network Egress secret %q appeared in CLI/debug logs:\n%s", secret, allLogs)
			}
		}
		h.AssertNoSecretsInArtifacts([]string{"nsct_e2e_standard_token_001"}, out, errOut)
	})

	t.Run("DiagnosticRedaction_QuotedHeaders_TokenCharset_VaultFields_And_OTelJSON", func(t *testing.T) {
		t.Parallel()
		h := NewHarness(t)

		sBearer := "t5_quoted_bearer_" + "leak_123"
		sBasic := "dDVfcXVvdGVk" + "X2Jhc2ljX2xlYWs="
		sNsct := "nsct_" + "t5part1+t5part2/" + "t5part3=="
		sValueWO := "t5_vault_wo_" + "secret_leak"
		sNewValue := "t5_vault_new_" + "secret_leak"
		sSecretKey := "t5_secret_key_" + "leak"
		sOTelJSON := "t5_otel_json_" + "secret_777"
		sOTelStaticJSON := "t5_otel_static_" + "secret_888"

		errMsg := fmt.Sprintf(
			`bad config: {"log":"authorization: Bearer \"%s\" authorization: Basic \"%s\""} token=%s value_wo="%s" new_value="%s" secret_key="%s" {"open_telemetry_settings":{"headers":[{"name":"Authorization","value":"%s"},{"name":"X-Api","value_from":{"static":"%s"}}]}}`,
			sBearer, sBasic, sNsct, sValueWO, sNewValue, sSecretKey, sOTelJSON, sOTelStaticJSON,
		)

		h.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
			return nil, status.Error(codes.InvalidArgument, errMsg)
		}

		h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policy" "bad" {
  tag = "bad"
}
`)
		h.Init()
		out, errOut, err := h.ApplyExpectError(stdTokenEnv())
		if err == nil {
			t.Fatal("expected Apply to fail on InvalidArgument")
		}
		h.AssertNoSecretsInArtifacts([]string{
			sBearer, sBasic, sNsct, "t5part2/t5part3", sValueWO, sNewValue, sSecretKey, sOTelJSON, sOTelStaticJSON, "nsct_e2e_standard_token_001",
		}, out, errOut)
	})

	t.Run("DiagnosticRedaction_MultilineProtoJSON_Prototext_And_UnquotedEscaped", func(t *testing.T) {
		t.Parallel()

		sPlain := "t5_probe_otel_secret_" + "333"
		sStatic := "t5_probe_otel_static_" + "555"
		sBracket := "t5_probe_bracket_" + "444]tail"

		queueReq := &buildkite.UpdateQueueRequest{
			QueueId: "bkq_t5_echo",
			Settings: &buildkite.QueueSettings{
				OpenTelemetrySettings: &buildkite.OpenTelemetrySettings{
					OtlpEndpoint: "https://otel.example.com:4317",
					Headers: []*stdlib.HttpHeader{
						{Name: "X-Custom-Auth", Value: sPlain},
						{Name: "X-Static", ValueFrom: &stdlib.ResolvableValue{Static: sStatic}},
						{Name: "X-Ref", ValueFrom: &stdlib.ResolvableValue{FromSecretId: "sec_t5_preserved_ref"}},
					},
				},
			},
		}

		multiJSON, err := protojson.MarshalOptions{Multiline: true, Indent: "  "}.Marshal(queueReq)
		if err != nil {
			t.Fatalf("marshal queueReq: %v", err)
		}

		echoCases := []struct {
			name   string
			errMsg string
		}{
			{
				name:   "multiline_protojson",
				errMsg: string(multiJSON),
			},
			{
				name:   "multiline_prototext",
				errMsg: prototext.Format(queueReq),
			},
			{
				name:   "singleline_prototext",
				errMsg: queueReq.String(),
			},
			{
				name:   "unquoted_headers_escaped_json_with_bracket",
				errMsg: fmt.Sprintf(`{"err":"headers: [{\"name\":\"X\",\"value\":\"%s\"}]"}`, sBracket),
			},
			{
				name:   "empty_obj_before_escaped_header_with_bracket",
				errMsg: fmt.Sprintf(`{"err":"headers: [{},{\"name\":\"X\",\"value\":\"%s\"}]"}`, sBracket),
			},
			{
				name:   "double_escaped_headers_with_bracket",
				errMsg: fmt.Sprintf(`{"outer":"{\"err\":\"headers: [{\\\"name\\\":\\\"X\\\",\\\"value\\\":\\\"%s\\\"}]\"}"}`, sBracket),
			},
			{
				name:   "truncated_multiline_headers_array",
				errMsg: fmt.Sprintf("headers: [\n  {\"name\": \"X\", \"value\": \"%s\"},\n  {\"name\": \"Y\", \"value\": \"trunc", sPlain),
			},
			{
				name:   "truncated_multiline_prototext_headers_object",
				errMsg: fmt.Sprintf("headers: {\n  name: \"X\"\n  value: \"%s\"\n", sPlain),
			},
			{
				name:   "multiline_json_authorization_array",
				errMsg: "{\n  \"authorization\": [\n    \"Bearer short_tok\",\n    \"Basic dXNlcjpwYXNz\",\n    \"raw_opaque_tok_123\"\n  ]\n}",
			},
			{
				name:   "unquoted_authorization_array",
				errMsg: `authorization: ["Bearer short_tok", "Basic dXNlcjpwYXNz"]`,
			},
			{
				name:   "colonless_prototext_headers_inject_value_from",
				errMsg: fmt.Sprintf("labels {\n  name: \"env\"\n  value: \"production\"\n}\nheaders {\n  name: \"X\"\n  value: \"%s\"\n}\ninject {\n  value: \"%s\"\n}\nvalue_from {\n  static: \"%s\"\n}", sPlain, "t5_probe_egress_inject_777", sStatic),
			},
			{
				name:   "literal_backslash_before_escaped_headers",
				errMsg: fmt.Sprintf(`{"log":"c:\\\"headers\\\": [{\"name\":\"X\",\"value\":\"%s\"}]"}`, sBracket),
			},
			{
				name:   "literal_backslash_before_single_escaped_headers",
				errMsg: fmt.Sprintf(`c:\\\"headers\": [{\"name\":\"X\",\"value\":\"%s\"}]`, sBracket),
			},
			{
				name:   "grpc_metadata_auth_with_bracket_in_token",
				errMsg: `rpc error: metadata=map[authorization:[Bearer tok_abc]def] x-other:[1]]`,
			},
			{
				name:   "unquoted_mixed_quote_authorization_array",
				errMsg: `{'err':'authorization: ["Basic c2VjcmV0_leak1", \"Bearer a]b_leak2\"]'}`,
			},
			{
				name:   "unquoted_mixed_quote_headers_array",
				errMsg: `{'err':'headers: [{"name":"A","value":"hdr_leak_111"}, {\"name\":\"B\",\"value\":\"hdr_leak_222\"}]'}`,
			},
			{
				name:   "unquoted_converse_mixed_quote_authorization_array",
				errMsg: `{'err':'authorization: [\"Bearer a_leak3\", "Basic c2VjcmV0_leak1"]'}`,
			},
			{
				name:   "double_escaped_truncated_pem_in_nested_json",
				errMsg: `{"outer":"{\"err\":\"` + "-----" + `BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG\"}"}`,
			},
			{
				name:   "double_escaped_multiline_truncated_cert_in_nested_json",
				errMsg: `{"outer":"{\"err\":\"` + "-----" + `BEGIN CERTIFICATE-----\\r\\nMIICertLine1\\nMIICertLine2\"}"}`,
			},
			{
				name:   "json_wrapped_1bs_3bs_authorization_array",
				errMsg: `{"err":"authorization: [\"Basic c2VjcmV0_leak1\", \\\"Bearer a]b_leak2\\\"]"}`,
			},
			{
				name:   "json_wrapped_3bs_1bs_authorization_array",
				errMsg: `{"err":"authorization: [\\\"Bearer a_leak3\\\", \"Basic c2VjcmV0_leak1\"]"}`,
			},
			{
				name:   "json_wrapped_3bs_1bs_headers_array",
				errMsg: `{"err":"headers: [{\\\"name\\\":\\\"A\\\",\\\"value\\\":\\\"hdr_leak_111\\\"}, {\"name\":\"B\",\"value\":\"hdr_leak_222\"}]"}`,
			},
			{
				name:   "json_wrapped_1bs_3bs_headers_array_bracket",
				errMsg: `{"err":"headers: [{\"name\":\"A\",\"value\":\"hdr_leak_111\"}, {\\\"name\\\":\\\"B\\\",\\\"value\\\":\\\"hdr}]leak_222\\\"}]"}`,
			},
			{
				name:   "json_wrapped_3bs_1bs_auth_bracket_elem_opaque",
				errMsg: `{"err":"authorization: [\\\"Bearer a_leak3\\\", \"]\", \"` + "opaque_" + `secret_leak1\"]"}`,
			},
			{
				name:   "json_wrapped_3bs_1bs_auth_comma_space_elem_opaque",
				errMsg: `{"err":"authorization: [\\\"Bearer a_leak3\\\", \", \", \"` + "opaque_" + `secret_leak1\"]"}`,
			},
			{
				name:   "json_wrapped_3bs_1bs_headers_brace_key",
				errMsg: `{"err":"headers: [{\\\"name\\\":\\\"A\\\",\\\"value\\\":\\\"hdr_leak_111\\\"}, {\"}name\":\"B\",\"value\":\"hdr_leak_222\"}]"}`,
			},
			{
				name:   "single_quoted_1bs_0bs_auth_bracket_elem_opaque",
				errMsg: `{'err':'authorization: [\"Bearer a_leak1\", "]", "` + "opaque_" + `secret_leak0"]'}`,
			},
			{
				name:   "single_quoted_1bs_0bs_auth_comma_elem_opaque",
				errMsg: `{'err':'authorization: [\"Bearer a_leak1\", ",", "` + "opaque_" + `secret_leak0"]'}`,
			},
			{
				name:   "truncated_2level_json_trailing_literal_bs_headers_with_sibling",
				errMsg: `{"outer":"{\"err\":\"headers: [{\\\"name\\\":\\\"A\\\",\\\"value\\\":\\\"hdr_leak_111\\\\\", \"next\":\"v\"}"}`,
			},
			{
				name:   "truncated_2level_json_trailing_literal_bs_auth_opaque_with_sibling",
				errMsg: `{"outer":"{\"err\":\"authorization: [\\\"` + "opaque_" + `secret_tok_123\\\\\", \"next\":\"v\"}"}`,
			},
			{
				name:   "truncated_2level_json_trailing_literal_bs_headers_no_sibling",
				errMsg: `{"outer":"{\"err\":\"headers: [{\\\"name\\\":\\\"A\\\",\\\"value\\\":\\\"hdr_leak_111\\\\\"}"}`,
			},
		}

		for _, ec := range echoCases {
			ec := ec
			t.Run(ec.name, func(t *testing.T) {
				t.Parallel()
				h := NewHarness(t)
				h.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
					return nil, status.Error(codes.InvalidArgument, ec.errMsg)
				}
				h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policy" "bad" {
  tag = "bad"
}
`)
				h.Init()
				env := append(stdTokenEnv(),
					"NS_GRPC_DEBUG=1",
					"TF_LOG=DEBUG",
					"TF_LOG_PROVIDER=DEBUG",
				)
				out, errOut, applyErr := h.ApplyExpectError(env)
				if applyErr == nil {
					t.Fatalf("%s: expected Apply to fail on InvalidArgument", ec.name)
				}
				h.AssertNoSecretsInArtifacts([]string{
					sPlain, sStatic, sBracket, "444]tail", "t5_probe_egress_inject_777", "short_tok", "dXNlcjpwYXNz", "raw_opaque_tok_123", "tok_abc", "tok_abc]def",
					"c2VjcmV0_leak1", "a]b_leak2", "hdr_leak_111", "hdr_leak_222", "hdr}]leak_222", "a_leak3", "a_leak1",
					"opaque_" + "secret_leak1", "opaque_" + "secret_leak0", "opaque_" + "secret_tok_123",
					"MIIEvQIBADANBgkqhkiG", "MIICertLine1", "MIICertLine2",
					"nsct_e2e_standard_token_001",
				}, out, errOut)
			})
		}
	})

	t.Run("DiagnosticRedaction_MixedDepthOpaque_And_TruncatedLiteralBackslash_ValidJSON", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name         string
			errMsg       string
			forbidden    []string
			required     []string
			checkOuter   bool
			checkInner   bool
			outerJSONKey string
		}{
			{
				name:         "json_wrapped_3bs_1bs_auth_bracket_elem_opaque",
				errMsg:       `{"err":"authorization: [\\\"Bearer a_leak3\\\", \"]\", \"` + "opaque_" + `secret_leak1\"]"}`,
				forbidden:    []string{"a_leak3", "opaque_" + "secret_leak1"},
				checkOuter:   true,
				outerJSONKey: `{"err":`,
			},
			{
				name:         "json_wrapped_3bs_1bs_auth_comma_space_elem_opaque",
				errMsg:       `{"err":"authorization: [\\\"Bearer a_leak3\\\", \", \", \"` + "opaque_" + `secret_leak1\"]"}`,
				forbidden:    []string{"a_leak3", "opaque_" + "secret_leak1"},
				checkOuter:   true,
				outerJSONKey: `{"err":`,
			},
			{
				name:         "json_wrapped_3bs_1bs_headers_brace_key",
				errMsg:       `{"err":"headers: [{\\\"name\\\":\\\"A\\\",\\\"value\\\":\\\"hdr_leak_111\\\"}, {\"}name\":\"B\",\"value\":\"hdr_leak_222\"}]"}`,
				forbidden:    []string{"hdr_leak_111", "hdr_leak_222"},
				checkOuter:   true,
				outerJSONKey: `{"err":`,
			},
			{
				name:         "single_quoted_1bs_0bs_auth_bracket_elem_opaque",
				errMsg:       `{'err':'authorization: [\"Bearer a_leak1\", "]", "` + "opaque_" + `secret_leak0"]'}`,
				forbidden:    []string{"a_leak1", "opaque_" + "secret_leak0"},
				checkOuter:   false,
				outerJSONKey: `{'err':`,
			},
			{
				name:         "single_quoted_1bs_0bs_auth_comma_elem_opaque",
				errMsg:       `{'err':'authorization: [\"Bearer a_leak1\", ",", "` + "opaque_" + `secret_leak0"]'}`,
				forbidden:    []string{"a_leak1", "opaque_" + "secret_leak0"},
				checkOuter:   false,
				outerJSONKey: `{'err':`,
			},
			{
				name:         "truncated_2level_json_trailing_literal_bs_headers_with_sibling",
				errMsg:       `{"outer":"{\"err\":\"headers: [{\\\"name\\\":\\\"A\\\",\\\"value\\\":\\\"hdr_leak_111\\\\\", \"next\":\"v\"}"}`,
				forbidden:    []string{"hdr_leak_111"},
				checkOuter:   true,
				checkInner:   true,
				outerJSONKey: `{"outer":`,
			},
			{
				name:         "truncated_2level_json_trailing_literal_bs_auth_opaque_with_sibling",
				errMsg:       `{"outer":"{\"err\":\"authorization: [\\\"` + "opaque_" + `secret_tok_123\\\\\", \"next\":\"v\"}"}`,
				forbidden:    []string{"opaque_" + "secret_tok_123"},
				checkOuter:   true,
				checkInner:   true,
				outerJSONKey: `{"outer":`,
			},
			{
				name:         "truncated_2level_json_trailing_literal_bs_headers_no_sibling",
				errMsg:       `{"outer":"{\"err\":\"headers: [{\\\"name\\\":\\\"A\\\",\\\"value\\\":\\\"hdr_leak_111\\\\\"}"}`,
				forbidden:    []string{"hdr_leak_111"},
				checkOuter:   true,
				checkInner:   true,
				outerJSONKey: `{"outer":`,
			},
			// Iteration 10: 2-delimiter opaque-token/header leak payloads and truncated outer JSON array sibling payloads
			{
				name:         "iter10_3bs_1bs_auth_rbracket_rbrace_opaque",
				errMsg:       `{"err":"authorization: [\\\"Bearer a_leak3\\\", \"]}\", \"` + "opaque_" + `secret_leak1\"]"}`,
				forbidden:    []string{"a_leak3", "opaque_" + "secret_leak1"},
				checkOuter:   true,
				outerJSONKey: `{"err":`,
			},
			{
				name:         "iter10_3bs_1bs_auth_rbracket_comma_opaque",
				errMsg:       `{"err":"authorization: [\\\"Bearer a_leak3\\\", \"],\", \"` + "opaque_" + `secret_leak1\"]"}`,
				forbidden:    []string{"a_leak3", "opaque_" + "secret_leak1"},
				checkOuter:   true,
				outerJSONKey: `{"err":`,
			},
			{
				name:         "iter10_3bs_1bs_auth_rbracket_rbracket_opaque",
				errMsg:       `{"err":"authorization: [\\\"Bearer a_leak3\\\", \"]]\", \"` + "opaque_" + `secret_leak1\"]"}`,
				forbidden:    []string{"a_leak3", "opaque_" + "secret_leak1"},
				checkOuter:   true,
				outerJSONKey: `{"err":`,
			},
			{
				name:         "iter10_3bs_1bs_auth_comma_rbracket_comma_opaque",
				errMsg:       `{"err":"authorization: [\\\"Bearer a_leak3\\\", \",],\", \"` + "opaque_" + `secret_leak1\"]"}`,
				forbidden:    []string{"a_leak3", "opaque_" + "secret_leak1"},
				checkOuter:   true,
				outerJSONKey: `{"err":`,
			},
			{
				name:         "iter10_3bs_1bs_headers_rbrace_rbracket_key",
				errMsg:       `{"err":"headers: [{\\\"name\\\":\\\"A\\\",\\\"value\\\":\\\"hdr_leak_111\\\"}, {\"}]name\":\"B\",\"value\":\"hdr_leak_222\"}]"}`,
				forbidden:    []string{"hdr_leak_111", "hdr_leak_222"},
				checkOuter:   true,
				outerJSONKey: `{"err":`,
			},
			{
				name:         "iter10_3bs_1bs_headers_rbrace_comma_key",
				errMsg:       `{"err":"headers: [{\\\"name\\\":\\\"A\\\",\\\"value\\\":\\\"hdr_leak_111\\\"}, {\"},name\":\"B\",\"value\":\"hdr_leak_222\"}]"}`,
				forbidden:    []string{"hdr_leak_111", "hdr_leak_222"},
				checkOuter:   true,
				outerJSONKey: `{"err":`,
			},
			{
				name:         "iter10_1bs_0bs_auth_rbracket_rbrace_opaque",
				errMsg:       `{'err':'authorization: [\"Bearer a_leak1\", "]}", "` + "opaque_" + `secret_leak0"]'}`,
				forbidden:    []string{"a_leak1", "opaque_" + "secret_leak0"},
				checkOuter:   false,
				outerJSONKey: `{'err':`,
			},
			{
				name:         "iter10_1bs_0bs_headers_rbrace_comma_key",
				errMsg:       `{'err':'headers: [{\"name\":\"A\",\"value\":\"hdr_leak_111\"}, {"},name":"B","value":"hdr_leak_222"}]'}`,
				forbidden:    []string{"hdr_leak_111", "hdr_leak_222"},
				checkOuter:   false,
				outerJSONKey: `{'err':`,
			},
			{
				name:         "iter10_single_quoted_bslen1_quoted_auth_mixed_basic",
				errMsg:       `{'err':'\"authorization\": [\"Bearer a_leak1\", "Basic b_leak0"]'}`,
				forbidden:    []string{"a_leak1", "b_leak0"},
				checkOuter:   false,
				outerJSONKey: `{'err':`,
			},
			{
				name:         "iter10_3bs_1bs_token_spec_rbracket_rbrace",
				errMsg:       `{"err":"token_spec: {\\\"a\\\":\\\"1\\\", \"]}\", \"file\":\"/run/secrets/leak.json\"}"}`,
				forbidden:    []string{"/run/secrets/leak.json"},
				checkOuter:   true,
				outerJSONKey: `{"err":`,
			},
			{
				name:         "iter10_3bs_1bs_nsc_token_spec_rbracket_rbrace",
				errMsg:       `{"log":"env NSC_TOKEN_SPEC={\\\"a\\\":\\\"1\\\", \"]}\", \"file\":\"/run/secrets/leak.json\"} failed"}`,
				forbidden:    []string{"/run/secrets/leak.json"},
				checkOuter:   true,
				outerJSONKey: `{"log":`,
			},
			{
				name:         "iter10_outer_arr_comma_sibling",
				errMsg:       `["authorization: [\"Bearer a_trunc\"", ",foo"]`,
				forbidden:    []string{"a_trunc"},
				required:     []string{`["authorization: [\"Bearer [REDACTED TOKEN]\"", ",foo"]`},
				checkOuter:   true,
				outerJSONKey: `["authorization:`,
			},
			{
				name:         "iter10_outer_arr_colon_sibling",
				errMsg:       `["authorization: [\"Bearer a_trunc\"", ":foo"]`,
				forbidden:    []string{"a_trunc"},
				required:     []string{`["authorization: [\"Bearer [REDACTED TOKEN]\"", ":foo"]`},
				checkOuter:   true,
				outerJSONKey: `["authorization:`,
			},
			{
				name:         "iter10_outer_arr_rbracket_sibling",
				errMsg:       `["authorization: [\"Bearer a_trunc\"", "]foo"]`,
				forbidden:    []string{"a_trunc"},
				required:     []string{`["authorization: [\"Bearer [REDACTED TOKEN]\"", "]foo"]`},
				checkOuter:   true,
				outerJSONKey: `["authorization:`,
			},
			{
				name:         "iter10_outer_arr_rbrace_sibling",
				errMsg:       `["authorization: [\"Bearer a_trunc\"", "}foo"]`,
				forbidden:    []string{"a_trunc"},
				required:     []string{`["authorization: [\"Bearer [REDACTED TOKEN]\"", "}foo"]`},
				checkOuter:   true,
				outerJSONKey: `["authorization:`,
			},
			{
				name:         "iter10_outer_arr_comma_nonsecret_sibling",
				errMsg:       `["authorization: [\"Bearer a_trunc\"", ",not_a_secret_elem"]`,
				forbidden:    []string{"a_trunc"},
				required:     []string{`["authorization: [\"Bearer [REDACTED TOKEN]\"", ",not_a_secret_elem"]`},
				checkOuter:   true,
				outerJSONKey: `["authorization:`,
			},
			{
				name:         "iter10_nested_outer_arr_comma_sibling",
				errMsg:       `{"outer":"[\"authorization: [\\\"Bearer a_trunc\\\"\", \",foo\"]"}`,
				forbidden:    []string{"a_trunc"},
				required:     []string{`,foo`},
				checkOuter:   true,
				checkInner:   true,
				outerJSONKey: `{"outer":`,
			},
			{
				name:         "iter10_outer_arr_headers_comma_nonsecret_sibling",
				errMsg:       `["headers: [{\"name\":\"A\",\"value\":\"hdr_1\"}", ",\"value\":\"non_secret\""]`,
				forbidden:    []string{"hdr_1"},
				required:     []string{`["headers: [{\"name\":\"A\",\"value\":\"[REDACTED SECRET]\"}", ",\"value\":\"non_secret\""]`},
				checkOuter:   true,
				outerJSONKey: `["headers:`,
			},
			{
				name:         "iter10_outer_arr_obj_err_comma_sibling",
				errMsg:       `[{"err":"authorization: [\"Bearer a_trunc\""}, ","]`,
				forbidden:    []string{"a_trunc"},
				required:     []string{`[{"err":"authorization: [\"Bearer [REDACTED TOKEN]\""}, ","]`},
				checkOuter:   true,
				outerJSONKey: `[{"err":`,
			},
			// Iteration 11: unclosedBraceTracker leak payloads (4/4) & valid-outer-JSON wrapper
			{
				name:         "iter11_unclosed_token_spec_before_json_string_token_spec",
				errMsg:       `token_spec: { {} token_spec: { {} {"err":"{\"token_spec\": {\"file\":\"/run/secrets/leak.json\"}}"}`,
				forbidden:    []string{"/run/secrets/leak.json"},
				required:     []string{`{\"token_spec\": \"[REDACTED TOKEN]\"}`},
				checkOuter:   true,
				outerJSONKey: `{"err":`,
			},
			{
				name:         "iter11_unclosed_nsc_token_spec_before_json_string_nsc_token_spec",
				errMsg:       `NSC_TOKEN_SPEC={ {} NSC_TOKEN_SPEC={ {} {"err":"NSC_TOKEN_SPEC={\"file\":\"/run/secrets/leak.json\"}"}`,
				forbidden:    []string{"/run/secrets/leak.json"},
				required:     []string{`{"err":"NSC_TOKEN_SPEC=[REDACTED]"}`},
				checkOuter:   true,
				outerJSONKey: `{"err":`,
			},
			{
				name:         "iter11_unclosed_token_spec_before_single_quoted_token_spec",
				errMsg:       `token_spec: { {} token_spec: { {} '{"err":"token_spec: {\"file\":\"/run/secrets/leak.json\"}"}'`,
				forbidden:    []string{"/run/secrets/leak.json"},
				required:     []string{`token_spec: \"[REDACTED TOKEN]\"`},
				checkOuter:   false,
				outerJSONKey: `'{"err":`,
			},
			{
				name:         "iter11_unclosed_nsc_token_spec_before_single_quoted_nsc_token_spec",
				errMsg:       `NSC_TOKEN_SPEC={ {} NSC_TOKEN_SPEC={ {} '{"err":"NSC_TOKEN_SPEC={\"file\":\"/run/secrets/leak.json\"}"}'`,
				forbidden:    []string{"/run/secrets/leak.json"},
				required:     []string{`'{"err":"NSC_TOKEN_SPEC=[REDACTED]"}'`},
				checkOuter:   false,
				outerJSONKey: `'{"err":`,
			},
		}

		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				h := NewHarness(t)
				h.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
					return nil, status.Error(codes.InvalidArgument, tc.errMsg)
				}
				h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policy" "bad" {
  tag = "bad"
}
`)
				h.Init()
				out, errOut, applyErr := h.RunTerraform(stdTokenEnv(), "apply", "-auto-approve", "-no-color", "-json")
				if applyErr == nil {
					t.Fatalf("%s: expected Apply to fail on InvalidArgument", tc.name)
				}
				h.AssertNoSecretsInArtifacts(append(append([]string{}, tc.forbidden...), "nsct_e2e_standard_token_001"), out, errOut)

				var detail string
				for _, line := range strings.Split(out, "\n") {
					line = strings.TrimSpace(line)
					if line == "" {
						continue
					}
					var ev struct {
						Type       string `json:"type"`
						Diagnostic *struct {
							Detail string `json:"detail"`
						} `json:"diagnostic"`
					}
					if err := json.Unmarshal([]byte(line), &ev); err == nil && ev.Type == "diagnostic" && ev.Diagnostic != nil && strings.Contains(ev.Diagnostic.Detail, tc.outerJSONKey) {
						detail = ev.Diagnostic.Detail
						break
					}
				}
				if detail == "" {
					t.Fatalf("%s: did not find diagnostic detail containing %q in terraform -json output:\n%s", tc.name, tc.outerJSONKey, out)
				}
				for _, req := range tc.required {
					if !strings.Contains(detail, req) {
						t.Fatalf("%s: expected %q in diagnostic detail:\n%s", tc.name, req, detail)
					}
				}
				if tc.checkOuter {
					idx := strings.Index(detail, tc.outerJSONKey)
					payload := strings.TrimSpace(detail[idx:])
					// Plugin Framework wraps long error details with newlines/indentation; normalize line breaks inside diagnostic detail if any.
					if !json.Valid([]byte(payload)) {
						t.Fatalf("%s: outer JSON in diagnostic detail is invalid:\n%s", tc.name, payload)
					}
					if tc.checkInner {
						var outerMap map[string]string
						if err := json.Unmarshal([]byte(payload), &outerMap); err != nil {
							t.Fatalf("%s: unmarshal outer JSON failed: %v\n%s", tc.name, err, payload)
						}
						inner := outerMap["outer"]
						if !json.Valid([]byte(inner)) {
							t.Fatalf("%s: inner JSON in diagnostic detail is invalid:\n%s", tc.name, inner)
						}
					}
				}
			})
		}
	})

	t.Run("Iter11_UnbalancedQuote_And_DeeplyNestedInvalidJSON_LinearTime_ZeroLeaks", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name      string
			errMsg    string
			forbidden []string
			required  []string
		}{
			{
				name:      "unbalanced_quote_repeated_token_spec_trailing_secret",
				errMsg:    strings.Repeat("token_spec: { {} ", 5000) + `" token_spec: {"file":"/run/secrets/leak.json"}`,
				forbidden: []string{"/run/secrets/leak.json"},
				required:  []string{`token_spec: \"[REDACTED TOKEN]\"`},
			},
			{
				name:      "unbalanced_quote_repeated_nsc_token_spec_trailing_secret",
				errMsg:    strings.Repeat("NSC_TOKEN_SPEC={ {} ", 5000) + `" NSC_TOKEN_SPEC={"file":"/run/secrets/leak.json"}`,
				forbidden: []string{"/run/secrets/leak.json"},
				required:  []string{`NSC_TOKEN_SPEC=[REDACTED]`},
			},
			{
				name:      "deeply_nested_invalid_json_5000x_with_trailing_auth",
				errMsg:    strings.Repeat(`{"a":`, 5000) + `INVALID {"err":"authorization: [\"Bearer secret_123\"]"}`,
				forbidden: []string{"secret_123"},
				required:  []string{`[REDACTED TOKEN]`},
			},
		}

		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				h := NewHarness(t)
				h.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
					return nil, status.Error(codes.InvalidArgument, tc.errMsg)
				}
				h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policy" "bad" {
  tag = "bad"
}
`)
				h.Init()
				start := time.Now()
				out, errOut, applyErr := h.RunTerraform(stdTokenEnv(), "apply", "-auto-approve", "-no-color", "-json")
				elapsed := time.Since(start)
				if applyErr == nil {
					t.Fatalf("%s: expected Apply to fail on InvalidArgument", tc.name)
				}
				if elapsed > 10*time.Second {
					t.Fatalf("%s: compiled-provider apply took %v (expected linear-time sub-second/few-second execution)", tc.name, elapsed)
				}
				h.AssertNoSecretsInArtifacts(append(append([]string{}, tc.forbidden...), "nsct_e2e_standard_token_001"), out, errOut)
				combined := out + "\n" + errOut
				for _, req := range tc.required {
					if !strings.Contains(combined, req) {
						t.Fatalf("%s: expected %q in terraform output", tc.name, req)
					}
				}
			})
		}
	})

	t.Run("DiagnosticRedaction_Iter12_EscapedEnvVars_And_ChildLabels", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name       string
			errMsg     string
			forbidden  []string
			required   []string
			checkOuter bool
			outerKey   string
		}{
			{
				name:       "c1_nsc_token_escaped_dquote",
				errMsg:     `{"err": "env NSC_TOKEN=\"SECRET_ENV_TOK_1\" failed"}`,
				forbidden:  []string{"SECRET_ENV_TOK_1"},
				required:   []string{`NSC_TOKEN=[REDACTED]`},
				checkOuter: true,
				outerKey:   `{"err":`,
			},
			{
				name:       "c1_nsc_token_file_escaped_dquote",
				errMsg:     `{"err": "env NSC_TOKEN_FILE=\"/run/secrets/SECRET_FILE_3\" failed"}`,
				forbidden:  []string{"SECRET_FILE_3"},
				required:   []string{`NSC_TOKEN_FILE=[REDACTED]`},
				checkOuter: true,
				outerKey:   `{"err":`,
			},
			{
				name:       "c1_nsc_partner_token_escaped_dquote",
				errMsg:     `{"err": "env NSC_PARTNER_TOKEN=\"SECRET_PARTNER_4\" failed"}`,
				forbidden:  []string{"SECRET_PARTNER_4"},
				required:   []string{`NSC_PARTNER_TOKEN=[REDACTED]`},
				checkOuter: true,
				outerKey:   `{"err":`,
			},
			{
				name:       "c1_nsc_trusted_jwt_escaped_dquote",
				errMsg:     `{"err": "env NSC_TRUSTED_JWT=\"SECRET_TRUSTED_5\" failed"}`,
				forbidden:  []string{"SECRET_TRUSTED_5"},
				required:   []string{`NSC_TRUSTED_JWT=[REDACTED]`},
				checkOuter: true,
				outerKey:   `{"err":`,
			},
			{
				name:       "c1_cache_password_escaped_dquote",
				errMsg:     `{"err": "env CACHE_PASSWORD=\"SECRET_CACHE_PW_6\" failed"}`,
				forbidden:  []string{"SECRET_CACHE_PW_6"},
				required:   []string{`CACHE_PASSWORD=[REDACTED]`},
				checkOuter: true,
				outerKey:   `{"err":`,
			},
			{
				name:       "c1_gpg_private_key_escaped_dquote",
				errMsg:     `{"err": "env GPG_PRIVATE_KEY=\"SECRET_GPG_KEY_7\" failed"}`,
				forbidden:  []string{"SECRET_GPG_KEY_7"},
				required:   []string{`GPG_PRIVATE_KEY=[REDACTED]`},
				checkOuter: true,
				outerKey:   `{"err":`,
			},
			{
				name:       "c1_tf_var_nsc_escaped_dquote",
				errMsg:     `{"err": "env TF_VAR_nsc_oidc_token=\"SECRET_TFVAR_8\" failed"}`,
				forbidden:  []string{"SECRET_TFVAR_8"},
				required:   []string{`TF_VAR_nsc_oidc_token=[REDACTED]`},
				checkOuter: true,
				outerKey:   `{"err":`,
			},
			{
				name:       "c1_nsc_token_escaped_3bs_dquote",
				errMsg:     `{"err": "env NSC_TOKEN=\\\"SECRET_ESC3_9\\\" failed"}`,
				forbidden:  []string{"SECRET_ESC3_9"},
				required:   []string{`NSC_TOKEN=[REDACTED]`},
				checkOuter: true,
				outerKey:   `{"err":`,
			},
			{
				name:       "c1_nsc_token_escaped_squote",
				errMsg:     `{"err": "env NSC_TOKEN=\'SECRET_ESCSQ_10\' failed"}`,
				forbidden:  []string{"SECRET_ESCSQ_10"},
				required:   []string{`NSC_TOKEN=[REDACTED]`},
				checkOuter: false,
				outerKey:   `{"err":`,
			},
			{
				name:       "c1_nsc_token_unquoted_with_backslash",
				errMsg:     `NSC_TOKEN=foo\barSECRET_BS_UNQUOTED_11 ok`,
				forbidden:  []string{"SECRET_BS_UNQUOTED_11", `foo\bar`},
				required:   []string{`NSC_TOKEN=[REDACTED] ok`},
				checkOuter: false,
				outerKey:   `NSC_TOKEN=`,
			},
			{
				name:       "c1_nsc_token_truncated_escaped_dquote_in_json",
				errMsg:     `{"err": "env NSC_TOKEN=\"SECRET_TRUNC_12", "next": "keep_me"}`,
				forbidden:  []string{"SECRET_TRUNC_12"},
				required:   []string{`NSC_TOKEN=[REDACTED]`, `"next": "keep_me"`},
				checkOuter: true,
				outerKey:   `{"err":`,
			},
			{
				name:       "c2_headers_obj_with_child_labels_before_value",
				errMsg:     `{"headers": {"labels": {"env": "prod", "value": "keep_label_val"}, "value": "SECRET_HDR_AFTER_LABELS"}}`,
				forbidden:  []string{"SECRET_HDR_AFTER_LABELS"},
				required:   []string{`"value": "keep_label_val"`, `"value": "[REDACTED SECRET]"`},
				checkOuter: true,
				outerKey:   `{"headers":`,
			},
			{
				name:       "c2_headers_obj_with_child_resattrs_before_static",
				errMsg:     `{"headers": {"resource_attributes": {"svc": "api"}, "static": "SECRET_STATIC_AFTER_RESATTR"}}`,
				forbidden:  []string{"SECRET_STATIC_AFTER_RESATTR"},
				required:   []string{`"static": "[REDACTED SECRET]"`},
				checkOuter: true,
				outerKey:   `{"headers":`,
			},
			{
				name:       "c2_inject_obj_with_child_labels_before_value",
				errMsg:     `{"inject": {"labels": {"env": "prod"}, "value": "SECRET_INJECT_AFTER_LABELS"}}`,
				forbidden:  []string{"SECRET_INJECT_AFTER_LABELS"},
				required:   []string{`"value": "[REDACTED SECRET]"`},
				checkOuter: true,
				outerKey:   `{"inject":`,
			},
			{
				name:       "c2_headers_arr_with_labels_elem_before_value_elem",
				errMsg:     `{"headers": [{"labels": {"env": "prod"}}, {"name": "X-Auth", "value": "SECRET_ARR_AFTER_LABELS"}]}`,
				forbidden:  []string{"SECRET_ARR_AFTER_LABELS"},
				required:   []string{`"value": "[REDACTED SECRET]"`},
				checkOuter: true,
				outerKey:   `{"headers":`,
			},
			{
				name:       "c2_escaped_headers_obj_with_child_labels",
				errMsg:     `{"err": "{\"headers\":{\"labels\":{\"a\":\"b\"},\"value\":\"SECRET_ESC_AFTER_LABELS\"}}"}`,
				forbidden:  []string{"SECRET_ESC_AFTER_LABELS"},
				required:   []string{`\"value\":\"[REDACTED SECRET]\"`},
				checkOuter: true,
				outerKey:   `{"err":`,
			},
			{
				name:       "value_from_with_child_labels_before_static",
				errMsg:     `{"value_from": {"labels": {"a": "b"}, "static": "SECRET_VF_AFTER_LABELS"}}`,
				forbidden:  []string{"SECRET_VF_AFTER_LABELS"},
				required:   []string{`"static": "[REDACTED SECRET]"`},
				checkOuter: true,
				outerKey:   `{"value_from":`,
			},
			{
				name:       "auth_array_with_labels_before_basic",
				errMsg:     `{"authorization": [{"labels": "x"}, "Basic SECRET_AUTH_ARR_BASIC"]}`,
				forbidden:  []string{"SECRET_AUTH_ARR_BASIC"},
				required:   []string{`{"labels": "x"}`, `"Basic [REDACTED SECRET]"`},
				checkOuter: true,
				outerKey:   `{"authorization":`,
			},
			{
				name:       "auth_array_with_labels_before_short_bearer",
				errMsg:     `{"authorization": [{"labels": "x"}, "Bearer short123"]}`,
				forbidden:  []string{"short123"},
				required:   []string{`{"labels": "x"}`, `"Bearer [REDACTED TOKEN]"`},
				checkOuter: true,
				outerKey:   `{"authorization":`,
			},
		}

		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				h := NewHarness(t)
				h.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
					return nil, status.Error(codes.InvalidArgument, tc.errMsg)
				}
				h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policy" "bad" {
  tag = "bad"
}
`)
				h.Init()
				out, errOut, applyErr := h.RunTerraform(stdTokenEnv(), "apply", "-auto-approve", "-no-color", "-json")
				if applyErr == nil {
					t.Fatalf("%s: expected Apply to fail on InvalidArgument", tc.name)
				}
				h.AssertNoSecretsInArtifacts(append(append([]string{}, tc.forbidden...), "nsct_e2e_standard_token_001"), out, errOut)

				var detail string
				for _, line := range strings.Split(out, "\n") {
					line = strings.TrimSpace(line)
					if line == "" {
						continue
					}
					var ev struct {
						Type       string `json:"type"`
						Diagnostic *struct {
							Detail string `json:"detail"`
						} `json:"diagnostic"`
					}
					if err := json.Unmarshal([]byte(line), &ev); err == nil && ev.Type == "diagnostic" && ev.Diagnostic != nil && strings.Contains(ev.Diagnostic.Detail, tc.outerKey) {
						detail = ev.Diagnostic.Detail
						break
					}
				}
				if detail == "" {
					t.Fatalf("%s: did not find diagnostic detail containing %q in terraform -json output:\n%s", tc.name, tc.outerKey, out)
				}
				for _, req := range tc.required {
					if !strings.Contains(detail, req) {
						t.Fatalf("%s: expected %q in diagnostic detail:\n%s", tc.name, req, detail)
					}
				}
				if tc.checkOuter {
					idx := strings.Index(detail, tc.outerKey)
					payload := strings.TrimSpace(detail[idx:])
					if !json.Valid([]byte(payload)) {
						t.Fatalf("%s: outer JSON in diagnostic detail is invalid:\n%s", tc.name, payload)
					}
				}
			})
		}
	})

	t.Run("DiagnosticRedaction_Iter13_NoteLabels_TruncChildLabels_EscSquote", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name       string
			errMsg     string
			forbidden  []string
			required   []string
			checkOuter bool
			innerKey   string
			outerKey   string
		}{
			{
				name:       "bypass1a_hdr_note_labels_brace",
				errMsg:     `{"headers": {"note": "labels: {", "value": "SECRET_BYPASS_1A"}}`,
				forbidden:  []string{"SECRET_BYPASS_1A"},
				required:   []string{`"note": "labels: {"`, `"value": "[REDACTED SECRET]"`},
				checkOuter: true,
				outerKey:   `{"headers":`,
			},
			{
				name:       "bypass1b_hdr_note_labels_bracket_unclosed",
				errMsg:     `{"headers": {"note": "labels: [ unclosed", "value": "SECRET_BYPASS_1B"}}`,
				forbidden:  []string{"SECRET_BYPASS_1B"},
				required:   []string{`"note": "labels: [ unclosed"`, `"value": "[REDACTED SECRET]"`},
				checkOuter: true,
				outerKey:   `{"headers":`,
			},
			{
				name:       "bypass1c_inject_note_resattr_brace",
				errMsg:     `{"inject": {"note": "resource_attributes: {", "value": "SECRET_BYPASS_1C"}}`,
				forbidden:  []string{"SECRET_BYPASS_1C"},
				required:   []string{`"note": "resource_attributes: {"`, `"value": "[REDACTED SECRET]"`},
				checkOuter: true,
				outerKey:   `{"inject":`,
			},
			{
				name:       "bypass1d_value_from_note_labels_brace",
				errMsg:     `{"value_from": {"note": "labels: {", "static": "SECRET_BYPASS_1D"}}`,
				forbidden:  []string{"SECRET_BYPASS_1D"},
				required:   []string{`"note": "labels: {"`, `"static": "[REDACTED SECRET]"`},
				checkOuter: true,
				outerKey:   `{"value_from":`,
			},
			{
				name:       "escaped_hdr_note_labels_brace",
				errMsg:     `{"err": "{\"headers\":{\"note\":\"labels: {\",\"value\":\"SECRET_ESC_NOTE_LABELS\"}}"}`,
				forbidden:  []string{"SECRET_ESC_NOTE_LABELS"},
				required:   []string{`\"note\":\"labels: {\"`, `\"value\":\"[REDACTED SECRET]\"`},
				checkOuter: true,
				innerKey:   "err",
				outerKey:   `{"err":`,
			},
			{
				name:       "escaped_hdr_note_labels_bracket",
				errMsg:     `{"err": "{\"headers\":{\"note\":\"labels: [\",\"value\":\"SECRET_ESC_NOTE_BRACKET\"}}"}`,
				forbidden:  []string{"SECRET_ESC_NOTE_BRACKET"},
				required:   []string{`\"note\":\"labels: [\"`, `\"value\":\"[REDACTED SECRET]\"`},
				checkOuter: true,
				innerKey:   "err",
				outerKey:   `{"err":`,
			},
			{
				name:      "bypass2a_trunc_hdr_child_labels",
				errMsg:    `{"headers": {"labels": {"env": "prod", "value": "keep_label_val"}, "value": "SECRET_BYPASS_2A"`,
				forbidden: []string{"SECRET_BYPASS_2A"},
				required:  []string{`"value": "keep_label_val"`, `"value": "[REDACTED SECRET]"`},
				outerKey:  `{"headers":`,
			},
			{
				name:      "bypass2b_trunc_inject_child_labels",
				errMsg:    `{"inject": {"labels": {"env": "prod", "value": "keep_label_val"}, "value": "SECRET_BYPASS_2B"`,
				forbidden: []string{"SECRET_BYPASS_2B"},
				required:  []string{`"value": "keep_label_val"`, `"value": "[REDACTED SECRET]"`},
				outerKey:  `{"inject":`,
			},
			{
				name:      "bypass2c_trunc_vf_child_resattr",
				errMsg:    `{"value_from": {"resource_attributes": {"env": "prod", "static": "keep_label_val"}, "static": "SECRET_BYPASS_2C"`,
				forbidden: []string{"SECRET_BYPASS_2C"},
				required:  []string{`"static": "keep_label_val"`, `"static": "[REDACTED SECRET]"`},
				outerKey:  `{"value_from":`,
			},
			{
				name:       "bypass2d_trunc_esc_hdr_child_labels",
				errMsg:     `{"err": "{\"headers\":{\"labels\":{\"env\":\"prod\",\"value\":\"keep_label_val\"},\"value\":\"SECRET_BYPASS_2D\"", "next": "keep"}`,
				forbidden:  []string{"SECRET_BYPASS_2D"},
				required:   []string{`\"value\":\"keep_label_val\"`, `\"value\":\"[REDACTED SECRET]\"`, `"next": "keep"`},
				checkOuter: true,
				outerKey:   `{"err":`,
			},
			{
				name:      "prototext_hdr_child_labels_trunc",
				errMsg:    "\"headers {\n  labels {\n    value: \\\"keep_label\\\"\n  }\n  value: \\\"SECRET_PROTO_TRUNC\\\"\"",
				forbidden: []string{"SECRET_PROTO_TRUNC"},
				required:  []string{`value: \"keep_label\"`, `value: \"[REDACTED SECRET]\"`},
				outerKey:  `headers {`,
			},
			{
				name:      "env_escaped_2bs_squote_plain",
				errMsg:    `env NSC_TOKEN=\\'SECRET_7\\' failed`,
				forbidden: []string{"SECRET_7"},
				required:  []string{`env NSC_TOKEN=[REDACTED] failed`},
				outerKey:  `NSC_TOKEN=`,
			},
			{
				name:      "env_escaped_2bs_squote_broken_json",
				errMsg:    `{"broken": unquoted, "err": "env NSC_TOKEN=\\'SECRET_8\\' failed"}`,
				forbidden: []string{"SECRET_8"},
				required:  []string{`"err": "env NSC_TOKEN=[REDACTED] failed"`},
				outerKey:  `{"broken":`,
			},
			{
				name:       "env_escaped_2bs_squote_mismatched_bare_squote",
				errMsg:     `{"err": "env NSC_TOKEN=\\'SECRET'LEAK", "next": "keep"}`,
				forbidden:  []string{"SECRET", "LEAK"},
				required:   []string{`"err": "env NSC_TOKEN=[REDACTED]"`, `"next": "keep"`},
				checkOuter: true,
				outerKey:   `{"err":`,
			},
			{
				name:       "note_labels_brace_10000x_compiled_provider",
				errMsg:     `{"headers": [` + strings.Repeat(`{"note":"labels: {"}, `, 10000) + `{"value":"SECRET_SCALE_10K"}]}`,
				forbidden:  []string{"SECRET_SCALE_10K"},
				required:   []string{`"value":"[REDACTED SECRET]"`},
				checkOuter: true,
				outerKey:   `{"headers":`,
			},
		}

		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				h := NewHarness(t)
				h.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
					return nil, status.Error(codes.InvalidArgument, tc.errMsg)
				}
				h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policy" "bad" {
  tag = "bad"
}
`)
				h.Init()
				out, errOut, applyErr := h.RunTerraform(stdTokenEnv(), "apply", "-auto-approve", "-no-color", "-json")
				if applyErr == nil {
					t.Fatalf("%s: expected Apply to fail on InvalidArgument", tc.name)
				}
				h.AssertNoSecretsInArtifacts(append(append([]string{}, tc.forbidden...), "nsct_e2e_standard_token_001"), out, errOut)

				var detail string
				for _, line := range strings.Split(out, "\n") {
					line = strings.TrimSpace(line)
					if line == "" {
						continue
					}
					var ev struct {
						Type       string `json:"type"`
						Diagnostic *struct {
							Detail string `json:"detail"`
						} `json:"diagnostic"`
					}
					if err := json.Unmarshal([]byte(line), &ev); err == nil && ev.Type == "diagnostic" && ev.Diagnostic != nil && strings.Contains(ev.Diagnostic.Detail, tc.outerKey) {
						detail = ev.Diagnostic.Detail
						break
					}
				}
				if detail == "" {
					t.Fatalf("%s: did not find diagnostic detail containing %q in terraform -json output:\n%s", tc.name, tc.outerKey, out)
				}
				for _, req := range tc.required {
					if !strings.Contains(detail, req) {
						t.Fatalf("%s: expected %q in diagnostic detail:\n%s", tc.name, req, detail)
					}
				}
				if tc.checkOuter {
					idx := strings.Index(detail, tc.outerKey)
					payload := strings.TrimSpace(detail[idx:])
					if !json.Valid([]byte(payload)) {
						t.Fatalf("%s: outer JSON in diagnostic detail is invalid:\n%s", tc.name, payload)
					}
					if tc.innerKey != "" {
						var m map[string]string
						if err := json.Unmarshal([]byte(payload), &m); err != nil {
							t.Fatalf("%s: outer JSON unmarshal failed: %v", tc.name, err)
						}
						if !json.Valid([]byte(m[tc.innerKey])) {
							t.Fatalf("%s: inner JSON (%s) is invalid:\n%s", tc.name, tc.innerKey, m[tc.innerKey])
						}
					}
				}
			})
		}
	})

	t.Run("DiagnosticRedaction_Iter14_TruncPrototextBrace_EnvAllowOuterClose", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name       string
			errMsg     string
			forbidden  []string
			required   []string
			checkOuter bool
			outerKey   string
		}{
			{
				name:      "atk6a_trunc_prototext_unindented_child_labels",
				errMsg:    "headers {\nlabels {\n  value: \"keep_label\"\n}\nvalue: \"SECRET_ATK6A\"",
				forbidden: []string{"SECRET_ATK6A"},
				required:  []string{`value: "keep_label"`, `value: "[REDACTED SECRET]"`},
				outerKey:  `headers {`,
			},
			{
				name:      "atk6b_trunc_prototext_inline_open_child_labels",
				errMsg:    "error: headers {\nlabels {\n  value: \"keep_label\"\n}\nvalue: \"SECRET_ATK6B\"",
				forbidden: []string{"SECRET_ATK6B"},
				required:  []string{`value: "keep_label"`, `value: "[REDACTED SECRET]"`},
				outerKey:  `error: headers {`,
			},
			{
				name:       "atk6c_trunc_prototext_in_json_unindented_labels",
				errMsg:     `{"err": "headers {\nlabels {\n  value: \"keep_label\"\n}\nvalue: \"SECRET_ATK6C\""}`,
				forbidden:  []string{"SECRET_ATK6C"},
				required:   []string{`value: \"keep_label\"`, `value: \"[REDACTED SECRET]\"`},
				checkOuter: true,
				outerKey:   `{"err":`,
			},
			{
				name:       "atk6d_trunc_prototext_inline_json_settings_headers",
				errMsg:     `{"err": "settings: { headers: {\nlabels: {\nvalue: \"keep_label\"\n}\nvalue: \"SECRET_ATK6D\""}`,
				forbidden:  []string{"SECRET_ATK6D"},
				required:   []string{`value: \"keep_label\"`, `value: \"[REDACTED SECRET]\"`},
				checkOuter: true,
				outerKey:   `{"err":`,
			},
			{
				name:      "adv_trunc_prototext_0indent_child",
				errMsg:    "headers {\nlabels {\n  value: \"keep_proto_0\"\n}\nvalue: \"SECRET_PROTO_0\"",
				forbidden: []string{"SECRET_PROTO_0"},
				required:  []string{`value: "keep_proto_0"`, `value: "[REDACTED SECRET]"`},
				outerKey:  `headers {`,
			},
			{
				name:      "nsc_2bs_squote_leak_malformed_json",
				errMsg:    `{"broken": unquoted, "err": "env NSC_TOKEN=\\'SECRET_MJ'LEAK_MJ"}`,
				forbidden: []string{"SECRET_MJ", "LEAK_MJ"},
				required:  []string{`"err": "env NSC_TOKEN=[REDACTED]`},
				outerKey:  `{"broken":`,
			},
			{
				name:      "nsc_2bs_squote_leak_plain_trunc",
				errMsg:    `env NSC_TOKEN=\\'SECRET_PL'LEAK_PL`,
				forbidden: []string{"SECRET_PL", "LEAK_PL"},
				required:  []string{`env NSC_TOKEN=[REDACTED]`},
				outerKey:  `NSC_TOKEN=`,
			},
			{
				name:      "nsc_2bs_squote_leak_plain_closed",
				errMsg:    `env NSC_TOKEN=\\'SECRET_PC'LEAK_PC\\' failed`,
				forbidden: []string{"SECRET_PC", "LEAK_PC"},
				required:  []string{`env NSC_TOKEN=[REDACTED] failed`},
				outerKey:  `NSC_TOKEN=`,
			},
			{
				name:      "extra_1bs_squote_plain_mismatched_squote",
				errMsg:    `env NSC_TOKEN=\'SECRET_1SP'LEAK_1SP`,
				forbidden: []string{"SECRET_1SP", "LEAK_1SP"},
				required:  []string{`env NSC_TOKEN=[REDACTED]`},
				outerKey:  `NSC_TOKEN=`,
			},
			{
				name:      "extra_squote_dict_dquote_leak",
				errMsg:    `{'err': 'env NSC_TOKEN=\"SECRET_SD"LEAK_SD', 'next': 'keep'}`,
				forbidden: []string{"SECRET_SD", "LEAK_SD"},
				required:  []string{`'err': 'env NSC_TOKEN=[REDACTED]'`, `'next': 'keep'`},
				outerKey:  `{'err':`,
			},
			{
				name:      "atk7a_plain_2bs_squote_bare_squote",
				errMsg:    `env NSC_TOKEN=\\'SECRET_7A'LEAK_7A\\' failed`,
				forbidden: []string{"SECRET_7A", "LEAK_7A"},
				required:  []string{`env NSC_TOKEN=[REDACTED] failed`},
				outerKey:  `NSC_TOKEN=`,
			},
			{
				name:      "atk7b_broken_json_2bs_squote_bare_squote",
				errMsg:    `{"broken": unquoted, "err": "env NSC_TOKEN=\\'SECRET_7B'LEAK_7B\\' failed"}`,
				forbidden: []string{"SECRET_7B", "LEAK_7B"},
				required:  []string{`"err": "env NSC_TOKEN=[REDACTED] failed"`},
				outerKey:  `{"broken":`,
			},
			{
				name:      "atk7c_plain_1bs_squote_bare_squote",
				errMsg:    `env NSC_TOKEN=\'SECRET_7C'LEAK_7C\' failed`,
				forbidden: []string{"SECRET_7C", "LEAK_7C"},
				required:  []string{`env NSC_TOKEN=[REDACTED] failed`},
				outerKey:  `NSC_TOKEN=`,
			},
			{
				name:      "atk7d_broken_json_1bs_squote_bare_squote",
				errMsg:    `{"broken": unquoted, "err": "env NSC_TOKEN=\'SECRET_7D'LEAK_7D\' failed"}`,
				forbidden: []string{"SECRET_7D", "LEAK_7D"},
				required:  []string{`"err": "env NSC_TOKEN=[REDACTED] failed"`},
				outerKey:  `{"broken":`,
			},
			{
				name:      "headers_brace_with_labels_10000x_compiled_provider",
				errMsg:    strings.Repeat("headers: { a\nlabels: { b\n", 10000),
				forbidden: []string{},
				required:  []string{"headers: { a\nlabels: { b"},
				outerKey:  "headers: { a",
			},
			{
				name:      "headers_brace_with_labels_20000x_compiled_provider",
				errMsg:    strings.Repeat("headers: { a\nlabels: { b\n", 20000),
				forbidden: []string{},
				required:  []string{"headers: { a\nlabels: { b"},
				outerKey:  "headers: { a",
			},
		}

		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				h := NewHarness(t)
				h.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
					return nil, status.Error(codes.InvalidArgument, tc.errMsg)
				}
				h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policy" "bad" {
  tag = "bad"
}
`)
				h.Init()
				out, errOut, applyErr := h.RunTerraform(stdTokenEnv(), "apply", "-auto-approve", "-no-color", "-json")
				if applyErr == nil {
					t.Fatalf("%s: expected Apply to fail on InvalidArgument", tc.name)
				}
				h.AssertNoSecretsInArtifacts(append(append([]string{}, tc.forbidden...), "nsct_e2e_standard_token_001"), out, errOut)

				var detail string
				for _, line := range strings.Split(out, "\n") {
					line = strings.TrimSpace(line)
					if line == "" {
						continue
					}
					var ev struct {
						Type       string `json:"type"`
						Diagnostic *struct {
							Detail string `json:"detail"`
						} `json:"diagnostic"`
					}
					if err := json.Unmarshal([]byte(line), &ev); err == nil && ev.Type == "diagnostic" && ev.Diagnostic != nil && strings.Contains(ev.Diagnostic.Detail, tc.outerKey) {
						detail = ev.Diagnostic.Detail
						break
					}
				}
				if detail == "" {
					t.Fatalf("%s: did not find diagnostic detail containing %q in terraform -json output:\n%s", tc.name, tc.outerKey, out)
				}
				for _, req := range tc.required {
					if !strings.Contains(detail, req) {
						t.Fatalf("%s: expected %q in diagnostic detail:\n%s", tc.name, req, detail)
					}
				}
				if tc.checkOuter {
					idx := strings.Index(detail, tc.outerKey)
					payload := strings.TrimSpace(detail[idx:])
					if !json.Valid([]byte(payload)) {
						t.Fatalf("%s: outer JSON in diagnostic detail is invalid:\n%s", tc.name, payload)
					}
				}
			})
		}
	})

	t.Run("DiagnosticRedaction_Iter15_EnvEscQuoteSpanBounds", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name       string
			errMsg     string
			forbidden  []string
			required   []string
			checkOuter bool
			outerKey   string
			innerKey   string
		}{
			{
				name:       "adv_A1_valid_json_3bs_1bs_leak",
				errMsg:     `{"err": "env NSC_TOKEN=\\\"SECRET_A1\"LEAK_A1\\\"", "next": "keep"}`,
				forbidden:  []string{"SECRET_A1", "LEAK_A1"},
				required:   []string{`"err": "env NSC_TOKEN=[REDACTED]"`, `"next": "keep"`},
				checkOuter: true,
				outerKey:   `{"err":`,
			},
			{
				name:      "adv_A2_squote_dict_3bs_1bs_leak",
				errMsg:    `{'err': 'env NSC_TOKEN=\\\'SECRET_A2\'LEAK_A2\\\'', 'next': 'keep'}`,
				forbidden: []string{"SECRET_A2", "LEAK_A2"},
				required:  []string{`'err': 'env NSC_TOKEN=[REDACTED]'`, `'next': 'keep'`},
				outerKey:  `{'err':`,
			},
			{
				name:       "adv_A3_valid_2lvl_7bs_3bs_leak",
				errMsg:     `{"outer": "{\"err\": \"env NSC_TOKEN=\\\\\\\"SECRET_A3\\\"LEAK_A3\\\\\\\"\", \"next\": \"keep\"}"}`,
				forbidden:  []string{"SECRET_A3", "LEAK_A3"},
				required:   []string{`\"err\": \"env NSC_TOKEN=[REDACTED]\"`, `\"next\": \"keep\"`},
				checkOuter: true,
				outerKey:   `{"outer":`,
				innerKey:   "outer",
			},
			{
				name:       "adv_B1_valid_json_3bs_trunc_1bs",
				errMsg:     `{"err": "env NSC_TOKEN=\\\"SECRET_B1\"LEAK_B1", "next": "keep"}`,
				forbidden:  []string{"SECRET_B1", "LEAK_B1"},
				required:   []string{`"err": "env NSC_TOKEN=[REDACTED]"`, `"next": "keep"`},
				checkOuter: true,
				outerKey:   `{"err":`,
			},
			{
				name:      "squote_span_2bs_dq_closed",
				errMsg:    `{'err': 'env NSC_TOKEN=\\"SECRET_SQ4\\"', 'next': 'keep'}`,
				forbidden: []string{"SECRET_SQ4"},
				required:  []string{`'err': 'env NSC_TOKEN=[REDACTED]'`, `'next': 'keep'`},
				outerKey:  `{'err':`,
			},
			{
				name:      "squote_span_2bs_dq_leak",
				errMsg:    `{'err': 'env NSC_TOKEN=\\"SECRET_SQ3"LEAK_SQ3\\"', 'next': 'keep'}`,
				forbidden: []string{"SECRET_SQ3", "LEAK_SQ3"},
				required:  []string{`'err': 'env NSC_TOKEN=[REDACTED]'`, `'next': 'keep'`},
				outerKey:  `{'err':`,
			},
			{
				name:      "adv_plain_2bs_dq",
				errMsg:    `env NSC_TOKEN=\\"SECRET_P2D\\" next=keep`,
				forbidden: []string{"SECRET_P2D"},
				required:  []string{`env NSC_TOKEN=[REDACTED] next=keep`},
				outerKey:  `NSC_TOKEN=`,
			},
			{
				name:      "broken_json_env_2bs_dq",
				errMsg:    `{"broken": unquoted, "err": "env NSC_TOKEN=\\"SECRET_BJ2D\\" next"}`,
				forbidden: []string{"SECRET_BJ2D"},
				required:  []string{`"err": "env NSC_TOKEN=[REDACTED] next"`},
				outerKey:  `{"broken":`,
			},
			{
				name:       "preserve_json_trailing_2bs",
				errMsg:     `{"err": "env NSC_TOKEN=\\", "next": "keep"}`,
				forbidden:  []string{},
				required:   []string{`"err": "env NSC_TOKEN=[REDACTED]"`, `"next": "keep"`},
				checkOuter: true,
				outerKey:   `{"err":`,
			},
		}

		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				h := NewHarness(t)
				h.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
					return nil, status.Error(codes.InvalidArgument, tc.errMsg)
				}
				h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policy" "bad" {
  tag = "bad"
}
`)
				h.Init()
				out, errOut, applyErr := h.RunTerraform(stdTokenEnv(), "apply", "-auto-approve", "-no-color", "-json")
				if applyErr == nil {
					t.Fatalf("%s: expected Apply to fail on InvalidArgument", tc.name)
				}
				h.AssertNoSecretsInArtifacts(append(append([]string{}, tc.forbidden...), "nsct_e2e_standard_token_001"), out, errOut)

				var detail string
				for _, line := range strings.Split(out, "\n") {
					line = strings.TrimSpace(line)
					if line == "" {
						continue
					}
					var ev struct {
						Type       string `json:"type"`
						Diagnostic *struct {
							Detail string `json:"detail"`
						} `json:"diagnostic"`
					}
					if err := json.Unmarshal([]byte(line), &ev); err == nil && ev.Type == "diagnostic" && ev.Diagnostic != nil && strings.Contains(ev.Diagnostic.Detail, tc.outerKey) {
						detail = ev.Diagnostic.Detail
						break
					}
				}
				if detail == "" {
					t.Fatalf("%s: did not find diagnostic detail containing %q in terraform -json output:\n%s", tc.name, tc.outerKey, out)
				}
				for _, req := range tc.required {
					if !strings.Contains(detail, req) {
						t.Fatalf("%s: expected %q in diagnostic detail:\n%s", tc.name, req, detail)
					}
				}
				if tc.checkOuter {
					idx := strings.Index(detail, tc.outerKey)
					payload := strings.TrimSpace(detail[idx:])
					if !json.Valid([]byte(payload)) {
						t.Fatalf("%s: outer JSON in diagnostic detail is invalid:\n%s", tc.name, payload)
					}
					if tc.innerKey != "" {
						var m map[string]string
						if err := json.Unmarshal([]byte(payload), &m); err != nil {
							t.Fatalf("%s: outer JSON unmarshal failed: %v", tc.name, err)
						}
						if !json.Valid([]byte(m[tc.innerKey])) {
							t.Fatalf("%s: inner JSON (%s) is invalid:\n%s", tc.name, tc.innerKey, m[tc.innerKey])
						}
					}
				}
			})
		}
	})

	t.Run("DiagnosticRedaction_Iter16_EmptyEnvVarAtSpanEnd", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name       string
			errMsg     string
			wantExact  string
			forbidden  []string
			required   []string
			checkOuter bool
			outerKey   string
			innerKey   string
		}{
			{
				name:       "json_1lvl_empty_nsc_token_then_authorization",
				errMsg:     `{"empty": "env NSC_TOKEN=", "authorization": "SECRET_AUTH_LEAK"}`,
				wantExact:  `{"empty": "env NSC_TOKEN=", "authorization": "[REDACTED TOKEN]"}`,
				forbidden:  []string{"SECRET_AUTH_LEAK"},
				required:   []string{`"empty": "env NSC_TOKEN="`, `"authorization": "[REDACTED TOKEN]"`},
				checkOuter: true,
				outerKey:   `{"empty":`,
			},
			{
				name:       "json_1lvl_empty_nsc_token_then_headers",
				errMsg:     `{"empty": "env NSC_TOKEN=", "headers": [{"value": "SECRET_HEADER_LEAK"}]}`,
				wantExact:  `{"empty": "env NSC_TOKEN=", "headers": [{"value": "[REDACTED SECRET]"}]}`,
				forbidden:  []string{"SECRET_HEADER_LEAK"},
				required:   []string{`"empty": "env NSC_TOKEN="`, `"value": "[REDACTED SECRET]"`},
				checkOuter: true,
				outerKey:   `{"empty":`,
			},
			{
				name:       "json_1lvl_empty_nsc_token_then_value_from",
				errMsg:     `{"empty": "env NSC_TOKEN=", "value_from": {"static": "SECRET_STATIC_LEAK"}}`,
				wantExact:  `{"empty": "env NSC_TOKEN=", "value_from": {"static": "[REDACTED SECRET]"}}`,
				forbidden:  []string{"SECRET_STATIC_LEAK"},
				required:   []string{`"empty": "env NSC_TOKEN="`, `"static": "[REDACTED SECRET]"`},
				checkOuter: true,
				outerKey:   `{"empty":`,
			},
			{
				name:       "json_2lvl_empty_nsc_token_then_headers",
				errMsg:     `{"outer": "{\"empty\": \"env NSC_TOKEN=\", \"headers\": [{\"value\": \"SECRET_2L_LEAK\"}]}"}`,
				wantExact:  `{"outer": "{\"empty\": \"env NSC_TOKEN=\", \"headers\": [{\"value\": \"[REDACTED SECRET]\"}]}"}`,
				forbidden:  []string{"SECRET_2L_LEAK"},
				required:   []string{`\"empty\": \"env NSC_TOKEN=\"`, `\"value\": \"[REDACTED SECRET]\"`},
				checkOuter: true,
				outerKey:   `{"outer":`,
				innerKey:   "outer",
			},
			{
				name:       "json_1lvl_empty_env_nsc_token_then_next_keep",
				errMsg:     `{"empty": "env NSC_TOKEN=", "next": "keep"}`,
				wantExact:  `{"empty": "env NSC_TOKEN=", "next": "keep"}`,
				forbidden:  []string{},
				required:   []string{`"empty": "env NSC_TOKEN="`, `"next": "keep"`},
				checkOuter: true,
				outerKey:   `{"empty":`,
			},
			{
				name:       "json_1lvl_empty_bare_nsc_token_then_next_keep",
				errMsg:     `{"err": "NSC_TOKEN=", "next": "keep"}`,
				wantExact:  `{"err": "NSC_TOKEN=", "next": "keep"}`,
				forbidden:  []string{},
				required:   []string{`"err": "NSC_TOKEN="`, `"next": "keep"`},
				checkOuter: true,
				outerKey:   `{"err":`,
			},
			{
				name:      "squote_dict_empty_nsc_token_then_next_keep",
				errMsg:    `{'empty': 'env NSC_TOKEN=', 'next': 'keep'}`,
				wantExact: `{'empty': 'env NSC_TOKEN=', 'next': 'keep'}`,
				forbidden: []string{},
				required:  []string{`'empty': 'env NSC_TOKEN='`, `'next': 'keep'`},
				outerKey:  `{'empty':`,
			},
			{
				name:       "json_1lvl_empty_nsc_token_then_env2_oidc_token_and_next_keep",
				errMsg:     `{"empty": "env NSC_TOKEN=", "env2": "NSC_OIDC_TOKEN=SECRET_ENV2", "next": "keep"}`,
				wantExact:  `{"empty": "env NSC_TOKEN=", "env2": "NSC_OIDC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden:  []string{"SECRET_ENV2"},
				required:   []string{`"empty": "env NSC_TOKEN="`, `"env2": "NSC_OIDC_TOKEN=[REDACTED]"`, `"next": "keep"`},
				checkOuter: true,
				outerKey:   `{"empty":`,
			},
			{
				name:      "squote_dict_empty_nsc_token_then_authorization_bearer",
				errMsg:    `{'empty': 'env NSC_TOKEN=', 'authorization': 'Bearer SECRET_SQ'}`,
				wantExact: `{'empty': 'env NSC_TOKEN=', 'authorization': 'Bearer [REDACTED TOKEN]'}`,
				forbidden: []string{"SECRET_SQ"},
				required:  []string{`'empty': 'env NSC_TOKEN='`, `'authorization': 'Bearer [REDACTED TOKEN]'`},
				outerKey:  `{'empty':`,
			},
			{
				name:       "json_1lvl_empty_nsc_token_only_field",
				errMsg:     `{"empty": "env NSC_TOKEN="}`,
				wantExact:  `{"empty": "env NSC_TOKEN="}`,
				forbidden:  []string{},
				required:   []string{`"empty": "env NSC_TOKEN="`},
				checkOuter: true,
				outerKey:   `{"empty":`,
			},
			{
				name:       "json_2lvl_empty_nsc_token_then_auth_and_next_keep",
				errMsg:     `{"outer": "{\"empty\": \"env NSC_TOKEN=\", \"authorization\": \"Bearer SECRET_2L_AUTH\", \"next\": \"keep\"}"}`,
				wantExact:  `{"outer": "{\"empty\": \"env NSC_TOKEN=\", \"authorization\": \"Bearer [REDACTED TOKEN]\", \"next\": \"keep\"}"}`,
				forbidden:  []string{"SECRET_2L_AUTH"},
				required:   []string{`\"empty\": \"env NSC_TOKEN=\"`, `\"authorization\": \"Bearer [REDACTED TOKEN]\"`, `\"next\": \"keep\"`},
				checkOuter: true,
				outerKey:   `{"outer":`,
				innerKey:   "outer",
			},
			{
				name:       "json_1lvl_multiple_empty_env_vars",
				errMsg:     `{"empty": "env NSC_TOKEN=", "next": "keep", "empty2": "NSC_OIDC_TOKEN="}`,
				wantExact:  `{"empty": "env NSC_TOKEN=", "next": "keep", "empty2": "NSC_OIDC_TOKEN="}`,
				forbidden:  []string{},
				required:   []string{`"empty": "env NSC_TOKEN="`, `"next": "keep"`, `"empty2": "NSC_OIDC_TOKEN="`},
				checkOuter: true,
				outerKey:   `{"empty":`,
			},
		}

		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				h := NewHarness(t)
				h.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
					return nil, status.Error(codes.InvalidArgument, tc.errMsg)
				}
				h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policy" "bad" {
  tag = "bad"
}
`)
				h.Init()
				out, errOut, applyErr := h.RunTerraform(stdTokenEnv(), "apply", "-auto-approve", "-no-color", "-json")
				if applyErr == nil {
					t.Fatalf("%s: expected Apply to fail on InvalidArgument", tc.name)
				}
				h.AssertNoSecretsInArtifacts(append(append([]string{}, tc.forbidden...), "nsct_e2e_standard_token_001"), out, errOut)

				var detail string
				for _, line := range strings.Split(out, "\n") {
					line = strings.TrimSpace(line)
					if line == "" {
						continue
					}
					var ev struct {
						Type       string `json:"type"`
						Diagnostic *struct {
							Detail string `json:"detail"`
						} `json:"diagnostic"`
					}
					if err := json.Unmarshal([]byte(line), &ev); err == nil && ev.Type == "diagnostic" && ev.Diagnostic != nil && strings.Contains(ev.Diagnostic.Detail, tc.outerKey) {
						detail = ev.Diagnostic.Detail
						break
					}
				}
				if detail == "" {
					t.Fatalf("%s: did not find diagnostic detail containing %q in terraform -json output:\n%s", tc.name, tc.outerKey, out)
				}
				for _, req := range tc.required {
					if !strings.Contains(detail, req) {
						t.Fatalf("%s: expected %q in diagnostic detail:\n%s", tc.name, req, detail)
					}
				}
				idx := strings.Index(detail, tc.outerKey)
				payload := strings.TrimSpace(detail[idx:])
				if tc.wantExact != "" && payload != tc.wantExact {
					t.Fatalf("%s: diagnostic payload mismatch (checks 2-pass idempotency in HandleGRPCError):\ngot:  %q\nwant: %q", tc.name, payload, tc.wantExact)
				}
				if tc.checkOuter {
					if !json.Valid([]byte(payload)) {
						t.Fatalf("%s: outer JSON in diagnostic detail is invalid:\n%s", tc.name, payload)
					}
					if tc.innerKey != "" {
						var m map[string]string
						if err := json.Unmarshal([]byte(payload), &m); err != nil {
							t.Fatalf("%s: outer JSON unmarshal failed: %v", tc.name, err)
						}
						if !json.Valid([]byte(m[tc.innerKey])) {
							t.Fatalf("%s: inner JSON (%s) is invalid:\n%s", tc.name, tc.innerKey, m[tc.innerKey])
						}
					}
				}
			})
		}
	})

	t.Run("DiagnosticRedaction_Iter17_BrokenJSON_QuotedFields_TokenSpec_MDAuth", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name       string
			errMsg     string
			wantExact  string
			forbidden  []string
			required   []string
			checkOuter bool
			outerKey   string
			innerKey   string
		}{
			{
				name:      "f1_broken_json_empty_nsc_token_then_headers",
				errMsg:    `{"broken": unquoted, "empty": "env NSC_TOKEN=", "headers": [{"value": "SECRET_BJ_HDR"}]}`,
				wantExact: `{"broken": unquoted, "empty": "env NSC_TOKEN=", "headers": [{"value": "[REDACTED SECRET]"}]}`,
				forbidden: []string{"SECRET_BJ_HDR"},
				required:  []string{`"empty": "env NSC_TOKEN="`, `"value": "[REDACTED SECRET]"`},
				outerKey:  `{"broken":`,
			},
			{
				name:      "f1_broken_json_empty_nsc_token_then_authorization",
				errMsg:    `{"broken": unquoted, "empty": "env NSC_TOKEN=", "authorization": "SECRET_BJ_AUTH"}`,
				wantExact: `{"broken": unquoted, "empty": "env NSC_TOKEN=", "authorization": "[REDACTED TOKEN]"}`,
				forbidden: []string{"SECRET_BJ_AUTH"},
				required:  []string{`"empty": "env NSC_TOKEN="`, `"authorization": "[REDACTED TOKEN]"`},
				outerKey:  `{"broken":`,
			},
			{
				name:      "f1_broken_json_empty_nsc_token_then_value_from",
				errMsg:    `{"broken": unquoted, "empty": "env NSC_TOKEN=", "value_from": {"static": "SECRET_BJ_VF"}}`,
				wantExact: `{"broken": unquoted, "empty": "env NSC_TOKEN=", "value_from": {"static": "[REDACTED SECRET]"}}`,
				forbidden: []string{"SECRET_BJ_VF"},
				required:  []string{`"empty": "env NSC_TOKEN="`, `"static": "[REDACTED SECRET]"`},
				outerKey:  `{"broken":`,
			},
			{
				name:      "f1_broken_json_empty_nsc_token_then_next_keep",
				errMsg:    `{"broken": unquoted, "empty": "env NSC_TOKEN=", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "empty": "env NSC_TOKEN=", "next": "keep"}`,
				forbidden: []string{},
				required:  []string{`"empty": "env NSC_TOKEN="`, `"next": "keep"`},
				outerKey:  `{"broken":`,
			},
			{
				name:       "f2_json_1lvl_empty_token_then_headers",
				errMsg:     `{"err": "token=", "headers": [{"value": "SECRET_TK_HDR"}]}`,
				wantExact:  `{"err": "token=", "headers": [{"value": "[REDACTED SECRET]"}]}`,
				forbidden:  []string{"SECRET_TK_HDR"},
				required:   []string{`"err": "token="`, `"value": "[REDACTED SECRET]"`},
				checkOuter: true,
				outerKey:   `{"err":`,
			},
			{
				name:       "f2_json_2lvl_empty_token_then_headers",
				errMsg:     `{"outer": "{\"err\": \"token=\", \"headers\": [{\"value\": \"SECRET_2L_TK\"}]}"}`,
				wantExact:  `{"outer": "{\"err\": \"token=\", \"headers\": [{\"value\": \"[REDACTED SECRET]\"}]}"}`,
				forbidden:  []string{"SECRET_2L_TK"},
				required:   []string{`\"err\": \"token=\"`, `\"value\": \"[REDACTED SECRET]\"`},
				checkOuter: true,
				outerKey:   `{"outer":`,
				innerKey:   "outer",
			},
			{
				name:       "f2_json_1lvl_empty_auth_bearer_then_headers",
				errMsg:     `{"err": "authorization: Bearer ", "headers": [{"value": "SECRET_BR_HDR"}]}`,
				wantExact:  `{"err": "authorization: Bearer ", "headers": [{"value": "[REDACTED SECRET]"}]}`,
				forbidden:  []string{"SECRET_BR_HDR"},
				required:   []string{`"err": "authorization: Bearer "`, `"value": "[REDACTED SECRET]"`},
				checkOuter: true,
				outerKey:   `{"err":`,
			},
			{
				name:       "f2_json_1lvl_empty_fields_preserve_next",
				errMsg:     `{"b": "authorization: Basic ", "p": "password=", "s": "secret=", "k": "api_key=", "c": "cert=", "next": "keep"}`,
				wantExact:  `{"b": "authorization: Basic ", "p": "password=", "s": "secret=", "k": "api_key=", "c": "cert=", "next": "keep"}`,
				forbidden:  []string{},
				required:   []string{`"next": "keep"`},
				checkOuter: true,
				outerKey:   `{"b":`,
			},
			{
				name:       "f2_json_1lvl_token_squote_then_next_apostrophe",
				errMsg:     `{"err": "token='", "next": "it's ok"}`,
				wantExact:  `{"err": "token='", "next": "it's ok"}`,
				forbidden:  []string{},
				required:   []string{`"err": "token='"`, `"next": "it's ok"`},
				checkOuter: true,
				outerKey:   `{"err":`,
			},
			{
				name:       "f3_json_1lvl_empty_token_spec_then_headers",
				errMsg:     `{"empty": "token_spec: {}", "headers": [{"value": "SECRET_TS_HDR"}]}`,
				wantExact:  `{"empty": "token_spec: \"[REDACTED TOKEN]\"", "headers": [{"value": "[REDACTED SECRET]"}]}`,
				forbidden:  []string{"SECRET_TS_HDR"},
				required:   []string{`"empty": "token_spec: \"[REDACTED TOKEN]\""`, `"value": "[REDACTED SECRET]"`},
				checkOuter: true,
				outerKey:   `{"empty":`,
			},
			{
				name:       "f3_json_2lvl_empty_token_spec_then_headers",
				errMsg:     `{"outer": "{\"empty\": \"token_spec: {}\", \"headers\": [{\"value\": \"SECRET_2L_TS\"}]}"}`,
				wantExact:  `{"outer": "{\"empty\": \"token_spec: \\\"[REDACTED TOKEN]\\\"\", \"headers\": [{\"value\": \"[REDACTED SECRET]\"}]}"}`,
				forbidden:  []string{"SECRET_2L_TS"},
				required:   []string{`\"empty\": \"token_spec: \\\"[REDACTED TOKEN]\\\"\"`, `\"value\": \"[REDACTED SECRET]\"`},
				checkOuter: true,
				outerKey:   `{"outer":`,
				innerKey:   "outer",
			},
			{
				name:       "f4_json_1lvl_empty_md_bearer_preserves_tags_and_next",
				errMsg:     `{"err": "authorization: [Bearer ", "tags": ["keep"], "next": "ok"}`,
				wantExact:  `{"err": "authorization: [Bearer ", "tags": ["keep"], "next": "ok"}`,
				forbidden:  []string{},
				required:   []string{`"tags": ["keep"]`, `"next": "ok"`},
				checkOuter: true,
				outerKey:   `{"err":`,
			},
			{
				name:       "f4_json_1lvl_empty_md_bearer_preserves_tags_and_redacts_headers",
				errMsg:     `{"err": "authorization: [Bearer ", "tags": [1], "headers": [{"value": "SECRET_MD_HDR"}]}`,
				wantExact:  `{"err": "authorization: [Bearer ", "tags": [1], "headers": [{"value": "[REDACTED SECRET]"}]}`,
				forbidden:  []string{"SECRET_MD_HDR"},
				required:   []string{`"tags": [1]`, `"value": "[REDACTED SECRET]"`},
				checkOuter: true,
				outerKey:   `{"err":`,
			},
			{
				name:      "f4_broken_json_empty_md_bearer_preserves_tags",
				errMsg:    `{"broken": unquoted, "err": "authorization: [Bearer ", "tags": ["keep"], "next": "ok"}`,
				wantExact: `{"broken": unquoted, "err": "authorization: [Bearer ", "tags": ["keep"], "next": "ok"}`,
				forbidden: []string{},
				required:  []string{`"tags": ["keep"]`, `"next": "ok"`},
				outerKey:  `{"broken":`,
			},
			{
				name:      "f2_broken_json_empty_token_then_headers",
				errMsg:    `{"broken": unquoted, "err": "token=", "headers": [{"value": "SECRET_BJ_TK"}]}`,
				wantExact: `{"broken": unquoted, "err": "token=", "headers": [{"value": "[REDACTED SECRET]"}]}`,
				forbidden: []string{"SECRET_BJ_TK"},
				required:  []string{`"err": "token="`, `"value": "[REDACTED SECRET]"`},
				outerKey:  `{"broken":`,
			},
			{
				name:      "f2_broken_json_token_squote_then_next_apostrophe",
				errMsg:    `{"broken": unquoted, "err": "token='", "next": "it's ok"}`,
				wantExact: `{"broken": unquoted, "err": "token='", "next": "it's ok"}`,
				forbidden: []string{},
				required:  []string{`"err": "token='"`, `"next": "it's ok"`},
				outerKey:  `{"broken":`,
			},
			{
				name:       "f2_json_1lvl_unclosed_squote_secret_redacted_and_next_preserved",
				errMsg:     `{"err": "token='SECRET_SQ_UNCLOSED", "next": "it's ok"}`,
				wantExact:  `{"err": "token='[REDACTED TOKEN]", "next": "it's ok"}`,
				forbidden:  []string{"SECRET_SQ_UNCLOSED"},
				required:   []string{`"err": "token='[REDACTED TOKEN]"`, `"next": "it's ok"`},
				checkOuter: true,
				outerKey:   `{"err":`,
			},
		}

		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				h := NewHarness(t)
				h.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
					return nil, status.Error(codes.InvalidArgument, tc.errMsg)
				}
				h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policy" "bad" {
  tag = "bad"
}
`)
				h.Init()
				out, errOut, applyErr := h.RunTerraform(stdTokenEnv(), "apply", "-auto-approve", "-no-color", "-json")
				if applyErr == nil {
					t.Fatalf("%s: expected Apply to fail on InvalidArgument", tc.name)
				}
				h.AssertNoSecretsInArtifacts(append(append([]string{}, tc.forbidden...), "nsct_e2e_standard_token_001"), out, errOut)

				var detail string
				for _, line := range strings.Split(out, "\n") {
					line = strings.TrimSpace(line)
					if line == "" {
						continue
					}
					var ev struct {
						Type       string `json:"type"`
						Diagnostic *struct {
							Detail string `json:"detail"`
						} `json:"diagnostic"`
					}
					if err := json.Unmarshal([]byte(line), &ev); err == nil && ev.Type == "diagnostic" && ev.Diagnostic != nil && strings.Contains(ev.Diagnostic.Detail, tc.outerKey) {
						detail = ev.Diagnostic.Detail
						break
					}
				}
				if detail == "" {
					t.Fatalf("%s: did not find diagnostic detail containing %q in terraform -json output:\n%s", tc.name, tc.outerKey, out)
				}
				for _, req := range tc.required {
					if !strings.Contains(detail, req) {
						t.Fatalf("%s: expected %q in diagnostic detail:\n%s", tc.name, req, detail)
					}
				}
				idx := strings.Index(detail, tc.outerKey)
				payload := strings.TrimSpace(detail[idx:])
				if tc.wantExact != "" && payload != tc.wantExact {
					t.Fatalf("%s: diagnostic payload mismatch (checks 2-pass idempotency in HandleGRPCError):\ngot:  %q\nwant: %q", tc.name, payload, tc.wantExact)
				}
				if tc.checkOuter {
					if !json.Valid([]byte(payload)) {
						t.Fatalf("%s: outer JSON in diagnostic detail is invalid:\n%s", tc.name, payload)
					}
					if tc.innerKey != "" {
						var m map[string]string
						if err := json.Unmarshal([]byte(payload), &m); err != nil {
							t.Fatalf("%s: outer JSON unmarshal failed: %v", tc.name, err)
						}
						if !json.Valid([]byte(m[tc.innerKey])) {
							t.Fatalf("%s: inner JSON (%s) is invalid:\n%s", tc.name, tc.innerKey, m[tc.innerKey])
						}
					}
				}
			})
		}
	})

	t.Run("DiagnosticRedaction_Iter18_Parity_QuotedFields_TokenSpec_MDAuth_Containers", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name      string
			errMsg    string
			wantExact string
			forbidden []string
			required  []string
			outerKey  string
		}{
			{
				name:      "A1_broken_json_md_bearer_lt20",
				errMsg:    `{"broken": unquoted, "err": "authorization: [Bearer SECRET_MD_UNCLOSED", "tags": ["keep"]}`,
				wantExact: `{"broken": unquoted, "err": "authorization: [Bearer [REDACTED TOKEN]", "tags": ["keep"]}`,
				forbidden: []string{"SECRET_MD_UNCLOSED"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "A2_broken_json_md_basic",
				errMsg:    `{"broken": unquoted, "err": "authorization: [Basic dXNlcjpwYXNzMTIzNDU2Nzg5MA==", "tags": ["keep"]}`,
				wantExact: `{"broken": unquoted, "err": "authorization: [Basic [REDACTED SECRET]", "tags": ["keep"]}`,
				forbidden: []string{"dXNlcjpwYXNzMTIzNDU2Nzg5MA=="},
				outerKey:  `{"broken":`,
			},
			{
				name:      "A1_2L_broken_json_md_bearer",
				errMsg:    `{"broken": unquoted, "outer": "{\"err\": \"authorization: [Bearer SECRET_MD_2L\", \"tags\": [\"keep\"]}"}`,
				wantExact: `{"broken": unquoted, "outer": "{\"err\": \"authorization: [Bearer [REDACTED TOKEN]\", \"tags\": [\"keep\"]}"}`,
				forbidden: []string{"SECRET_MD_2L"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "A3_2L_empty_md_bearer",
				errMsg:    `{"broken": unquoted, "outer": "{\"err\": \"authorization: [Bearer \", \"tags\": [\"keep\"]}"}`,
				wantExact: `{"broken": unquoted, "outer": "{\"err\": \"authorization: [Bearer \", \"tags\": [\"keep\"]}"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "B1_quote_sq_inside_dq_then_nsc_token_sq",
				errMsg:    `{"broken": unquoted, "msg": "quote: '", "empty": "env NSC_TOKEN='SECRET_LEAK_SQ'"}`,
				wantExact: `{"broken": unquoted, "msg": "quote: '", "empty": "env NSC_TOKEN=[REDACTED]"}`,
				forbidden: []string{"SECRET_LEAK_SQ"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "B2_users_plural_possessive_then_nsc_token_sq",
				errMsg:    `{"broken": unquoted, "msg": "users' error", "empty": "env NSC_TOKEN='SECRET_LEAK_PLURAL'"}`,
				wantExact: `{"broken": unquoted, "msg": "users' error", "empty": "env NSC_TOKEN=[REDACTED]"}`,
				forbidden: []string{"SECRET_LEAK_PLURAL"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "B3_quote_dq_inside_sq_then_nsc_token_dq",
				errMsg:    `{'broken': unquoted, 'msg': 'say "', 'empty': 'env NSC_TOKEN="SECRET_LEAK_DQ"'}`,
				wantExact: `{'broken': unquoted, 'msg': 'say "', 'empty': 'env NSC_TOKEN=[REDACTED]'}`,
				forbidden: []string{"SECRET_LEAK_DQ"},
				outerKey:  `{'broken':`,
			},
			{
				name:      "B4_quote_sq_inside_dq_then_token_sq",
				errMsg:    `{"broken": unquoted, "msg": "quote: '", "err": "token='SECRET_LEAK_TK'"}`,
				wantExact: `{"broken": unquoted, "msg": "quote: '", "err": "token='[REDACTED TOKEN]'"}`,
				forbidden: []string{"SECRET_LEAK_TK"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "B5_quote_sq_inside_dq_then_password_sq",
				errMsg:    `{"broken": unquoted, "msg": "quote: '", "err": "password='SECRET_LEAK_PW'"}`,
				wantExact: `{"broken": unquoted, "msg": "quote: '", "err": "password='[REDACTED PASSWORD]'"}`,
				forbidden: []string{"SECRET_LEAK_PW"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "B6_quote_sq_inside_dq_then_bearer_sq",
				errMsg:    `{"broken": unquoted, "msg": "quote: '", "err": "authorization: Bearer 'SECRET_LEAK_BR'"}`,
				wantExact: `{"broken": unquoted, "msg": "quote: '", "err": "authorization: Bearer '[REDACTED TOKEN]'"}`,
				forbidden: []string{"SECRET_LEAK_BR"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "C1_raw_dq_sq_key_before_sibling_auth",
				errMsg:    `{"broken": unquoted, "err": "'authorization': ", "authorization": "SECRET_C1_RAW"}`,
				wantExact: `{"broken": unquoted, "err": "'authorization': ", "authorization": "[REDACTED TOKEN]"}`,
				forbidden: []string{"SECRET_C1_RAW"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "C1_raw_sq_dq_key_before_sibling_auth",
				errMsg:    `{'broken': unquoted, 'err': '"authorization': ', 'authorization': 'SECRET_C1_SQ'}`,
				wantExact: `{'broken': unquoted, 'err': '"authorization': ', 'authorization': '[REDACTED TOKEN]'}`,
				forbidden: []string{"SECRET_C1_SQ"},
				outerKey:  `{'broken':`,
			},
			{
				name:      "C2_sq_key_sq_tail_preserves_next_apostrophe",
				errMsg:    `{"broken": unquoted, "err": "'token': '", "next": "it's ok"}`,
				wantExact: `{"broken": unquoted, "err": "'token': '", "next": "it's ok"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "C3_trailing_2bs_token_preserves_headers",
				errMsg:    `{"broken": unquoted, "err": "token=\\", "headers": [{"value": "SECRET_TK_2BS"}]}`,
				wantExact: `{"broken": unquoted, "err": "token=\\", "headers": [{"value": "[REDACTED SECRET]"}]}`,
				forbidden: []string{"SECRET_TK_2BS"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "D1_inner_sq_does_not_displace_outer_dq_in_md_auth",
				errMsg:    `{"broken": unquoted, "err": "x ' authorization: [Bearer ", "tags": ["keep"], "next": "ok"}`,
				wantExact: `{"broken": unquoted, "err": "x ' authorization: [Bearer ", "tags": ["keep"], "next": "ok"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "D1_secret_users_possessive_md_bearer_sq",
				errMsg:    `{"broken": unquoted, "err": "users' authorization: [Bearer 'SECRET_U'", "tags": ["keep"]}`,
				wantExact: `{"broken": unquoted, "err": "users' authorization: [Bearer [REDACTED TOKEN]", "tags": ["keep"]}`,
				forbidden: []string{"SECRET_U"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "D1_secret_x_sq_md_bearer_sq",
				errMsg:    `{"broken": unquoted, "err": "x ' authorization: [Bearer 'SECRET_U'", "tags": ["keep"]}`,
				wantExact: `{"broken": unquoted, "err": "x ' authorization: [Bearer [REDACTED TOKEN]", "tags": ["keep"]}`,
				forbidden: []string{"SECRET_U"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "D1_broken_nested_sq_dict_inside_dq_nsc_token",
				errMsg:    `{"broken": unquoted, "err": "{broken_inner, 'empty': 'env NSC_TOKEN=', 'authorization': 'SECRET_SQ_DICT_BR'}"}`,
				wantExact: `{"broken": unquoted, "err": "{broken_inner, 'empty': 'env NSC_TOKEN=', 'authorization': '[REDACTED TOKEN]'}"}`,
				forbidden: []string{"SECRET_SQ_DICT_BR"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "E1_1L_broken_json_token_spec_empty",
				errMsg:    `{"broken": unquoted, "empty": "token_spec: {}", "headers": [{"value": "SECRET_BJ_TS"}]}`,
				wantExact: `{"broken": unquoted, "empty": "token_spec: \"[REDACTED TOKEN]\"", "headers": [{"value": "[REDACTED SECRET]"}]}`,
				forbidden: []string{"SECRET_BJ_TS"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "E1_2L_broken_json_token_spec_empty",
				errMsg:    `{"broken": unquoted, "outer": "{\"empty\": \"token_spec: {}\", \"headers\": [{\"value\": \"SECRET_BJ_2L_TS\"}]}"}`,
				wantExact: `{"broken": unquoted, "outer": "{\"empty\": \"token_spec: \\\"[REDACTED TOKEN]\\\"\", \"headers\": [{\"value\": \"[REDACTED SECRET]\"}]}"}`,
				forbidden: []string{"SECRET_BJ_2L_TS"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "E1_unclosed_brace_swallow_guard",
				errMsg:    `{"broken": unquoted, "empty": "token_spec: {", "err": "x", "y": "}"}`,
				wantExact: `{"broken": unquoted, "empty": "token_spec: {", "err": "x", "y": "}"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "G1_2L_empty_nsc_token_headers",
				errMsg:    `{"broken": unquoted, "outer": "{\"empty\": \"env NSC_TOKEN=\", \"headers\": [{\"value\": \"SECRET_BJ_2L_HDR\"}]}"}`,
				wantExact: `{"broken": unquoted, "outer": "{\"empty\": \"env NSC_TOKEN=\", \"headers\": [{\"value\": \"[REDACTED SECRET]\"}]}"}`,
				forbidden: []string{"SECRET_BJ_2L_HDR"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "G2_2L_empty_nsc_token_auth",
				errMsg:    `{"broken": unquoted, "outer": "{\"empty\": \"env NSC_TOKEN=\", \"authorization\": \"SECRET_BJ_2L_AUTH\"}"}`,
				wantExact: `{"broken": unquoted, "outer": "{\"empty\": \"env NSC_TOKEN=\", \"authorization\": \"[REDACTED TOKEN]\"}"}`,
				forbidden: []string{"SECRET_BJ_2L_AUTH"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "G3_2L_empty_nsc_token_vf",
				errMsg:    `{"broken": unquoted, "outer": "{\"empty\": \"env NSC_TOKEN=\", \"value_from\": {\"static\": \"SECRET_BJ_2L_VF\"}}"}`,
				wantExact: `{"broken": unquoted, "outer": "{\"empty\": \"env NSC_TOKEN=\", \"value_from\": {\"static\": \"[REDACTED SECRET]\"}}"}`,
				forbidden: []string{"SECRET_BJ_2L_VF"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "G4_2L_empty_nsc_token_next",
				errMsg:    `{"broken": unquoted, "outer": "{\"empty\": \"env NSC_TOKEN=\", \"next\": \"keep\"}"}`,
				wantExact: `{"broken": unquoted, "outer": "{\"empty\": \"env NSC_TOKEN=\", \"next\": \"keep\"}"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "G5_3L_empty_nsc_token_headers",
				errMsg:    `{"broken": unquoted, "outer": "{\"inner\": \"{\\\"empty\\\": \\\"env NSC_TOKEN=\\\", \\\"headers\\\": [{\\\"value\\\": \\\"SECRET_BJ_3L_HDR\\\"}]}\"}"}`,
				wantExact: `{"broken": unquoted, "outer": "{\"inner\": \"{\\\"empty\\\": \\\"env NSC_TOKEN=\\\", \\\"headers\\\": [{\\\"value\\\": \\\"[REDACTED SECRET]\\\"}]}\"}"}`,
				forbidden: []string{"SECRET_BJ_3L_HDR"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "G6_2L_2bs_nsc_token_headers_b4",
				errMsg:    `{"broken": unquoted, "outer": "{\"empty\": \"env NSC_TOKEN=\\\\\", \"headers\": [{\"value\": \"SECRET_ENV_2L_B4\"}]}"}`,
				wantExact: `{"broken": unquoted, "outer": "{\"empty\": \"env NSC_TOKEN=[REDACTED]\", \"headers\": [{\"value\": \"[REDACTED SECRET]\"}]}"}`,
				forbidden: []string{"SECRET_ENV_2L_B4"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "G7_2L_esc_dq_nsc_token_next",
				errMsg:    `{"broken": unquoted, "outer": "{\"empty\": \"env NSC_TOKEN=\\\"\", \"next\": \"keep\"}"}`,
				wantExact: `{"broken": unquoted, "outer": "{\"empty\": \"env NSC_TOKEN=[REDACTED]\", \"next\": \"keep\"}"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "H1_headers_unclosed_does_not_leak_sibling_headers",
				errMsg:    `{"broken": unquoted, "err": "headers: [", "msg": "value=", "headers": [{"value": "SECRET_REAL"}]}`,
				wantExact: `{"broken": unquoted, "err": "headers: [", "msg": "value=", "headers": [{"value": "[REDACTED SECRET]"}]}`,
				forbidden: []string{"SECRET_REAL"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "H2_value_from_unclosed_does_not_leak_sibling_vf",
				errMsg:    `{"broken": unquoted, "err": "value_from: {", "msg": "static=", "value_from": {"static": "SECRET_VF_LEAK"}}}`,
				wantExact: `{"broken": unquoted, "err": "value_from: {", "msg": "static=", "value_from": {"static": "[REDACTED SECRET]"}}}`,
				forbidden: []string{"SECRET_VF_LEAK"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "X2_users_possessive_before_broken_json_sq_in_dq",
				errMsg:    `users' error: {"broken": unquoted, "token": "a ' b"}`,
				wantExact: `users' error: {"broken": unquoted, "token": "[REDACTED TOKEN]"}`,
				forbidden: []string{"a ' b"},
				outerKey:  `users' error:`,
			},
			{
				name:      "L2_logfmt_empty_nsc_token_before_headers",
				errMsg:    `log msg="env NSC_TOKEN=" headers: [{"value": "SECRET_L2"}]`,
				wantExact: `log msg="env NSC_TOKEN=" headers: [{"value": "[REDACTED SECRET]"}]`,
				forbidden: []string{"SECRET_L2"},
				outerKey:  `log msg=`,
			},
		}

		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				h := NewHarness(t)
				h.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
					return nil, status.Error(codes.InvalidArgument, tc.errMsg)
				}
				h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policy" "bad" {
  tag = "bad"
}
`)
				h.Init()
				out, errOut, applyErr := h.RunTerraform(stdTokenEnv(), "apply", "-auto-approve", "-no-color", "-json")
				if applyErr == nil {
					t.Fatalf("%s: expected Apply to fail on InvalidArgument", tc.name)
				}
				h.AssertNoSecretsInArtifacts(append(append([]string{}, tc.forbidden...), "nsct_e2e_standard_token_001"), out, errOut)

				var detail string
				for _, line := range strings.Split(out, "\n") {
					line = strings.TrimSpace(line)
					if line == "" {
						continue
					}
					var ev struct {
						Type       string `json:"type"`
						Diagnostic *struct {
							Detail string `json:"detail"`
						} `json:"diagnostic"`
					}
					if err := json.Unmarshal([]byte(line), &ev); err == nil && ev.Type == "diagnostic" && ev.Diagnostic != nil && strings.Contains(ev.Diagnostic.Detail, tc.outerKey) {
						detail = ev.Diagnostic.Detail
						break
					}
				}
				if detail == "" {
					t.Fatalf("%s: did not find diagnostic detail containing %q in terraform -json output:\n%s", tc.name, tc.outerKey, out)
				}
				for _, req := range tc.required {
					if !strings.Contains(detail, req) {
						t.Fatalf("%s: expected %q in diagnostic detail:\n%s", tc.name, req, detail)
					}
				}
				idx := strings.Index(detail, tc.outerKey)
				payload := strings.TrimSpace(detail[idx:])
				if tc.wantExact != "" && payload != tc.wantExact {
					t.Fatalf("%s: diagnostic payload mismatch (checks 2-pass idempotency in HandleGRPCError):\ngot:  %q\nwant: %q", tc.name, payload, tc.wantExact)
				}
			})
		}
	})

	t.Run("DiagnosticRedaction_Iter19_Parity_Colon_EnclosingFallback_NestedBrackets", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name      string
			errMsg    string
			wantExact string
			forbidden []string
			required  []string
			outerKey  string
		}{
			// P7_colon_*
			{
				name:      "P7_colon_0day_secret",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':0day_secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"0day_secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P7_colon_brace_secret",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':{secret}'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"{secret}", "secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P7_colon_brace_comma_secret",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':{a},b'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"{a},b"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P7_colon_brace_word_secret",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':{a}secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"{a}secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P7_colon_true",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':true'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{":true"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P7_colon_false",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':false'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{":false"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P7_colon_null",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':null'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{`':null'`},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P7_colon_neg_num",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':-123'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"-123"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P7_colon_bracket",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':[x]'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"[x]"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P7_colon_dq_x_raw",
				errMsg:    `quote: ' env NSC_TOKEN=':"x"' next=keep`,
				wantExact: `quote: ' env NSC_TOKEN=[REDACTED] next=keep`,
				forbidden: []string{`:"x"`},
				outerKey:  `quote: ' env`,
			},
			{
				name:      "P7_colon_dq_x_2lvl",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':\"x\"'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{`\"x\"`},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P7_colon_esc_sq_in_sq",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':\'abc\''", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"abc"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P7_colon_ip",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':127.0.0.1'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"127.0.0.1"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P7_colon_trunc",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':0day_secret", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"0day_secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P7_colon_2L_esc_dq",
				errMsg:    `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, \"err\": \"env NSC_TOKEN=\\\":0day_secret\\\"\", \"next\": \"keep\"}"}`,
				wantExact: `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, \"err\": \"env NSC_TOKEN=[REDACTED]\", \"next\": \"keep\"}"}`,
				forbidden: []string{"0day_secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P7_colon_3L_esc_dq",
				errMsg:    `{"broken": unquoted, "outer": "{\"inner\": \"{\\\"msg\\\": \\\"unclosed, env NSC_TOKEN=\\\\\\\":0day_secret\\\\\\\"\\\"}\"}"}`,
				wantExact: `{"broken": unquoted, "outer": "{\"inner\": \"{\\\"msg\\\": \\\"unclosed, env NSC_TOKEN=[REDACTED]\\\"}\"}"}`,
				forbidden: []string{"0day_secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P7_token_colon_0day_secret",
				errMsg:    `{"broken": unquoted, "err": "quote: ' token=':0day_secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' token='[REDACTED TOKEN]'", "next": "keep"}`,
				forbidden: []string{"0day_secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P7_colon_dq_in_sq_sym",
				errMsg:    `{'broken': unquoted, 'err': 'say " env NSC_TOKEN=":0day_secret"', 'next': 'keep'}`,
				wantExact: `{'broken': unquoted, 'err': 'say " env NSC_TOKEN=[REDACTED]', 'next': 'keep'}`,
				forbidden: []string{"0day_secret"},
				outerKey:  `{'broken':`,
			},

			// P7_delim_*
			{
				name:      "P7_delim_brace_comma",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN='},secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P7_delim_double_brace",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN='}}secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P7_delim_bracket_comma",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN='],secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P7_delim_double_bracket",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=']]secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P7_delim_comma_brace",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=',}secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P7_delim_comma_bracket",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=',]secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P7_delim_trunc_brace",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN='}secret", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P7_delim_trunc_comma",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=',secret", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P7_delim_trunc_semi",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=';secret", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},

			// P7 negative / dict preservation
			{
				name:      "P7_neg_sq_dict_nsc_token_keep",
				errMsg:    `{'env NSC_TOKEN=': 'keep', 'next': 'ok'}`,
				wantExact: `{'env NSC_TOKEN=': 'keep', 'next': 'ok'}`,
				outerKey:  `{'env NSC_TOKEN=':`,
			},
			{
				name:      "P7_neg_sq_dict_nsc_token_123",
				errMsg:    `{'env NSC_TOKEN=': 123, 'next': 'ok'}`,
				wantExact: `{'env NSC_TOKEN=': 123, 'next': 'ok'}`,
				outerKey:  `{'env NSC_TOKEN=':`,
			},
			{
				name:      "P7_neg_sq_dict_nsc_token_true",
				errMsg:    `{'env NSC_TOKEN=': true, 'next': 'ok'}`,
				wantExact: `{'env NSC_TOKEN=': true, 'next': 'ok'}`,
				outerKey:  `{'env NSC_TOKEN=':`,
			},
			{
				name:      "P7_neg_broken_sq_nsc_token_123",
				errMsg:    `{'broken': unquoted, 'env NSC_TOKEN=': 123, 'next': 'ok'}`,
				wantExact: `{'broken': unquoted, 'env NSC_TOKEN=': 123, 'next': 'ok'}`,
				outerKey:  `{'broken':`,
			},
			{
				name:      "P7_neg_json_valid_nsc_token_123",
				errMsg:    `{"env NSC_TOKEN=": 123, "next": "ok"}`,
				wantExact: `{"env NSC_TOKEN=": 123, "next": "ok"}`,
				outerKey:  `{"env NSC_TOKEN=":`,
			},
			{
				name:      "P7_neg_json_valid_nsc_token_true",
				errMsg:    `{"env NSC_TOKEN=": true, "next": "ok"}`,
				wantExact: `{"env NSC_TOKEN=": true, "next": "ok"}`,
				outerKey:  `{"env NSC_TOKEN=":`,
			},
			{
				name:      "P7_neg_broken_sq_trailing_its",
				errMsg:    `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 123} it's ok"}`,
				wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 123} it's ok"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "P7_neg_broken_sq_nested_obj",
				errMsg:    `{"broken": unquoted, "err": "{'env NSC_TOKEN=': {'a': 1}}"}`,
				wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=': {'a': 1}}"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "P7_neg_broken_sq_nested_arr",
				errMsg:    `{"broken": unquoted, "err": "{'env NSC_TOKEN=': ['a', 'b']}"}`,
				wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=': ['a', 'b']}"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "P7_neg_prose_colon_after_sq",
				errMsg:    `{"broken": unquoted, "err": "'authorization: [Bearer ': invalid header", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "'authorization: [Bearer ': invalid header", "next": "keep"}`,
				outerKey:  `{"broken":`,
			},

			// F2 / P7_D1_dq_in_sq
			{
				name:      "F2_dq_in_sq_md",
				errMsg:    `{'broken': unquoted, 'err': 'say " authorization: [Bearer "SECRET_DQ"', 'tags': ['keep']}`,
				wantExact: `{'broken': unquoted, 'err': 'say " authorization: [Bearer [REDACTED TOKEN]', 'tags': ['keep']}`,
				forbidden: []string{"SECRET_DQ"},
				outerKey:  `{'broken':`,
			},
			{
				name:      "F2_dq_space_in_sq_md",
				errMsg:    `{'broken': unquoted, 'err': 'say " authorization: [Bearer " SECRET_DQ"', 'tags': ['keep']}`,
				wantExact: `{'broken': unquoted, 'err': 'say " authorization: [Bearer [REDACTED TOKEN]', 'tags': ['keep']}`,
				forbidden: []string{"SECRET_DQ"},
				outerKey:  `{'broken':`,
			},
			{
				name:      "F2_dq_in_sq_auth_arr",
				errMsg:    `{'broken': unquoted, 'err': 'say " authorization: ["SECRET_DQ"', 'tags': ['keep']}`,
				wantExact: `{'broken': unquoted, 'err': 'say " authorization: ["[REDACTED TOKEN]"', 'tags': ['keep']}`,
				forbidden: []string{"SECRET_DQ"},
				outerKey:  `{'broken':`,
			},
			{
				name:      "F2_2L_3bs_dq_in_1bs",
				errMsg:    `{"broken": unquoted, "outer": "{\"err\": \"say \\\" authorization: [Bearer \\\"SECRET_3BS\\\"\", \"tags\": [\"keep\"]}"}`,
				wantExact: `{"broken": unquoted, "outer": "{\"err\": \"say \\\" authorization: [Bearer [REDACTED TOKEN]\", \"tags\": [\"keep\"]}"}`,
				forbidden: []string{"SECRET_3BS"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "F2_2L_3bs_sq_in_1bs",
				errMsg:    `{"broken": unquoted, "outer": "{\"err\": \"say \\\' authorization: [Bearer \\\'SECRET_3SQ\\\'\", \"tags\": [\"keep\"]}"}`,
				wantExact: `{"broken": unquoted, "outer": "{\"err\": \"say \\\' authorization: [Bearer [REDACTED TOKEN]\", \"tags\": [\"keep\"]}"}`,
				forbidden: []string{"SECRET_3SQ"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P7_D1_secret_dq_in_sq_2L_outer_sq",
				errMsg:    `{'broken': unquoted, 'outer': '{"broken": unquoted, "err": "say \' authorization: [Bearer \'SECRET_SQ_2L\'", "tags": ["keep"]}'}`,
				wantExact: `{'broken': unquoted, 'outer': '{"broken": unquoted, "err": "say \' authorization: [Bearer [REDACTED TOKEN]", "tags": ["keep"]}'}`,
				forbidden: []string{"SECRET_SQ_2L"},
				outerKey:  `{'broken':`,
			},
			{
				name:      "P7_D1_secret_dq_in_sq_2L_outer_dq",
				errMsg:    `{"broken": unquoted, "outer": "{\'broken\': unquoted, \'err\': \'say \" authorization: [Bearer \"SECRET_DQ_2L\"\', \'tags\': [\'keep\']}"}`,
				wantExact: `{"broken": unquoted, "outer": "{\'broken\': unquoted, \'err\': \'say \" authorization: [Bearer [REDACTED TOKEN]\', \'tags\': [\'keep\']}"}`,
				forbidden: []string{"SECRET_DQ_2L"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P7_D1_token_sq_after_dq_in_sq",
				errMsg:    `{'broken': unquoted, 'err': 'say " token=\'SECRET_SQ_IN\'', 'tags': ['keep']}`,
				wantExact: `{'broken': unquoted, 'err': 'say " token=\'[REDACTED TOKEN]\'', 'tags': ['keep']}`,
				forbidden: []string{"SECRET_SQ_IN"},
				outerKey:  `{'broken':`,
			},
			{
				name:      "P7_D1_empty_md_dq_in_sq_guard",
				errMsg:    `{'broken': unquoted, 'err': 'say " authorization: [Bearer ', 'tags': ['keep']}`,
				wantExact: `{'broken': unquoted, 'err': 'say " authorization: [Bearer ', 'tags': ['keep']}`,
				outerKey:  `{'broken':`,
			},

			// F3 / P1_broken_sq_*
			{
				name:      "F3_broken_sq_ts_swallow",
				errMsg:    `{"broken": unquoted, "err": "{broken_inner, 'a': 'x token_spec: {'} text", "other": "a'b", "y": "}"}`,
				wantExact: `{"broken": unquoted, "err": "{broken_inner, 'a': 'x token_spec: {'} text", "other": "a'b", "y": "}"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "F3_broken_sq_headers_leak",
				errMsg:    `{"broken": unquoted, "err": "{broken_inner, 'a': 'x headers: ['} text", "other": "a'b", "value": "public_keep", "b": "]"}`,
				wantExact: `{"broken": unquoted, "err": "{broken_inner, 'a': 'x headers: ['} text", "other": "a'b", "value": "public_keep", "b": "]"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "F3_broken_sq_headers_secret",
				errMsg:    `{"broken": unquoted, "err": "{broken_inner, 'a': 'x headers: ['} text", "other": "a'b", "msg": "value=", "headers": [{"value": "SECRET_P1_UNQ"}]}`,
				wantExact: `{"broken": unquoted, "err": "{broken_inner, 'a': 'x headers: ['} text", "other": "a'b", "msg": "value=", "headers": [{"value": "[REDACTED SECRET]"}]}`,
				forbidden: []string{"SECRET_P1_UNQ"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "F3_broken_sq_auth_arr",
				errMsg:    `{"broken": unquoted, "err": "{broken_inner, 'a': 'x authorization: ['} text", "other": "a'b", "b": "]"}`,
				wantExact: `{"broken": unquoted, "err": "{broken_inner, 'a': 'x authorization: ['} text", "other": "a'b", "b": "]"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "F3_broken_sq_env_obj",
				errMsg:    `{"broken": unquoted, "err": "{broken_inner, 'a': 'x NSC_TOKEN={'} text", "other": "a'b", "y": "}"}`,
				wantExact: `{"broken": unquoted, "err": "{broken_inner, 'a': 'x NSC_TOKEN={'} text", "other": "a'b", "y": "}"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "F3_broken_sq_value_from",
				errMsg:    `{"broken": unquoted, "err": "{broken_inner, 'a': 'x value_from: {'} text", "other": "a'b", "static": "public_keep", "b": "}"}`,
				wantExact: `{"broken": unquoted, "err": "{broken_inner, 'a': 'x value_from: {'} text", "other": "a'b", "static": "public_keep", "b": "}"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "F3_broken_sq_ts_closed_before_other_apos",
				errMsg:    `{"broken": unquoted, "err": "{broken_inner, 'a': 'x token_spec: {}'} text", "other": "a'b", "y": "}"}`,
				wantExact: `{"broken": unquoted, "err": "{broken_inner, 'a': 'x token_spec: \"[REDACTED TOKEN]\"'} text", "other": "a'b", "y": "}"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "F3_broken_sq_headers_closed_before_other_apos",
				errMsg:    `{"broken": unquoted, "err": "{broken_inner, 'a': 'x headers: [{\"value\": \"SECRET_P1_IN\"}]'} text", "other": "a'b", "value": "public_keep"}`,
				wantExact: `{"broken": unquoted, "err": "{broken_inner, 'a': 'x headers: [{\"value\": \"[REDACTED SECRET]\"}]'} text", "other": "a'b", "value": "public_keep"}`,
				forbidden: []string{"SECRET_P1_IN"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "F3_fallback_inner_sq_to_dq",
				errMsg:    `{"broken": unquoted, "err": "say ' token_spec: {'foo' text", "other": "a'b", "y": "}"}`,
				wantExact: `{"broken": unquoted, "err": "say ' token_spec: {'foo' text", "other": "a'b", "y": "}"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "F3_2L_fallback_3bs_to_1bs",
				errMsg:    `{"broken": unquoted, "outer": "{\"err\": \"say \\\" token_spec: {\\\"k\\\": \\\"v\\\"\", \"other\": \"a\\\"b\", \"y\": \"}\"}"}`,
				wantExact: `{"broken": unquoted, "outer": "{\"err\": \"say \\\" token_spec: {\\\"k\\\": \\\"v\\\"\", \"other\": \"a\\\"b\", \"y\": \"}\"}"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "F3_stray_dq_in_sq_ts",
				errMsg:    `{'broken': unquoted, 'err': 'say " token_spec: {}', 'other': 'a"b'}`,
				wantExact: `{'broken': unquoted, 'err': 'say " token_spec: "[REDACTED TOKEN]"', 'other': 'a"b'}`,
				outerKey:  `{'broken':`,
			},

			// P5_md_brackets
			{
				name:      "P5_md_nested_brk_json",
				errMsg:    `{"broken": unquoted, "err": "authorization: [Bearer a[0] SECRET_P5_BRK", "tags": ["keep"]}`,
				wantExact: `{"broken": unquoted, "err": "authorization: [Bearer [REDACTED TOKEN]", "tags": ["keep"]}`,
				forbidden: []string{"SECRET_P5_BRK"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P5_md_nested_brk_basic",
				errMsg:    `{"broken": unquoted, "err": "authorization: [Basic a[0] SECRET_P5_BASIC", "tags": ["keep"]}`,
				wantExact: `{"broken": unquoted, "err": "authorization: [Basic [REDACTED SECRET]", "tags": ["keep"]}`,
				forbidden: []string{"SECRET_P5_BASIC"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P5_md_nested_brk_closed",
				errMsg:    `authorization: [Bearer a[0] SECRET_P5_BRK] next=keep`,
				wantExact: `authorization: [Bearer [REDACTED TOKEN]] next=keep`,
				forbidden: []string{"SECRET_P5_BRK"},
				outerKey:  `authorization: [Bearer`,
			},
			{
				name:      "P5_md_nested_brk_map",
				errMsg:    `rpc error: metadata=map[authorization:[Bearer a[0] SECRET_P5_BRK] x-other:[1]]`,
				wantExact: `metadata=map[authorization:[Bearer [REDACTED TOKEN]] x-other:[1]]`,
				forbidden: []string{"SECRET_P5_BRK"},
				outerKey:  `metadata=map[authorization:`,
			},
			{
				name:      "P5_md_tail_valid_after_nested",
				errMsg:    `authorization: [Bearer a[0] authorization: [Bearer SECRET_TAIL]`,
				wantExact: `authorization: [Bearer a[0] authorization: [Bearer [REDACTED TOKEN]]`,
				forbidden: []string{"SECRET_TAIL"},
				outerKey:  `authorization: [Bearer`,
			},
			{
				name:      "P5_md_valid_tok_keep",
				errMsg:    `authorization: [Bearer tok] keep`,
				wantExact: `authorization: [Bearer [REDACTED TOKEN]] keep`,
				outerKey:  `authorization: [Bearer`,
			},
			{
				name:      "P5_md_valid_adj_bracket",
				errMsg:    `authorization: [Bearer a] [other]`,
				wantExact: `authorization: [Bearer [REDACTED TOKEN]] [other]`,
				outerKey:  `authorization: [Bearer`,
			},
			{
				name:      "P5_md_valid_redacted_sq",
				errMsg:    `authorization: [Bearer '[REDACTED TOKEN]']`,
				wantExact: `authorization: [Bearer [REDACTED TOKEN]]`,
				outerKey:  `authorization: [Bearer`,
			},
		}

		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				h := NewHarness(t)
				h.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
					return nil, status.Error(codes.InvalidArgument, tc.errMsg)
				}
				h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policy" "bad" {
  tag = "bad"
}
`)
				h.Init()
				out, errOut, applyErr := h.RunTerraform(stdTokenEnv(), "apply", "-auto-approve", "-no-color", "-json")
				if applyErr == nil {
					t.Fatalf("%s: expected Apply to fail on InvalidArgument", tc.name)
				}
				h.AssertNoSecretsInArtifacts(append(append([]string{}, tc.forbidden...), "nsct_e2e_standard_token_001"), out, errOut)

				var detail string
				for _, line := range strings.Split(out, "\n") {
					line = strings.TrimSpace(line)
					if line == "" {
						continue
					}
					var ev struct {
						Type       string `json:"type"`
						Diagnostic *struct {
							Detail string `json:"detail"`
						} `json:"diagnostic"`
					}
					if err := json.Unmarshal([]byte(line), &ev); err == nil && ev.Type == "diagnostic" && ev.Diagnostic != nil && strings.Contains(ev.Diagnostic.Detail, tc.outerKey) {
						detail = ev.Diagnostic.Detail
						break
					}
				}
				if detail == "" {
					t.Fatalf("%s: did not find diagnostic detail containing %q in terraform -json output:\n%s", tc.name, tc.outerKey, out)
				}
				for _, req := range tc.required {
					if !strings.Contains(detail, req) {
						t.Fatalf("%s: expected %q in diagnostic detail:\n%s", tc.name, req, detail)
					}
				}
				idx := strings.Index(detail, tc.outerKey)
				payload := strings.TrimSpace(detail[idx:])
				if tc.wantExact != "" && payload != tc.wantExact {
					t.Fatalf("%s: diagnostic payload mismatch (checks 2-pass idempotency in HandleGRPCError):\ngot:  %q\nwant: %q", tc.name, payload, tc.wantExact)
				}
			})
		}
	})

	t.Run("DiagnosticRedaction_Iter20_Colon_Delim_Enclosing_N4_N6_N10", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name      string
			errMsg    string
			wantExact string
			forbidden []string
			required  []string
			outerKey  string
			isJSON    bool
			innerKey  string
			check     func(t *testing.T, payload string)
		}{
			// F1: closeIdx+1 -> nextAfterCloseQuote
			{
				name:      "ADV2_1bs_colon_comma_secret",
				errMsg:    `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, env NSC_TOKEN=\\\":secret,\\\", \"next\": \"keep\"}"}`,
				wantExact: `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, env NSC_TOKEN=[REDACTED], \"next\": \"keep\"}"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "ADV2_1bs_comma_secret_comma",
				errMsg:    `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, env NSC_TOKEN=\\\",secret,\\\", \"next\": \"keep\"}"}`,
				wantExact: `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, env NSC_TOKEN=[REDACTED], \"next\": \"keep\"}"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "ADV2_1bs_sq_colon_comma_secret",
				errMsg:    `{'broken': unquoted, 'outer': '{\'msg\': \'unclosed, env NSC_TOKEN=\\\':secret,\\\', \'next\': \'keep\'}'}`,
				wantExact: `{'broken': unquoted, 'outer': '{\'msg\': \'unclosed, env NSC_TOKEN=[REDACTED], \'next\': \'keep\'}'}`,
				forbidden: []string{"secret"},
				outerKey:  `{'broken':`,
			},
			{
				name:      "ADV2_1bs_sq_comma_secret_comma",
				errMsg:    `{'broken': unquoted, 'outer': '{\'msg\': \'unclosed, env NSC_TOKEN=\\\',secret,\\\', \'next\': \'keep\'}'}`,
				wantExact: `{'broken': unquoted, 'outer': '{\'msg\': \'unclosed, env NSC_TOKEN=[REDACTED], \'next\': \'keep\'}'}`,
				forbidden: []string{"secret"},
				outerKey:  `{'broken':`,
			},
			{
				name:      "ADV2_3bs_colon_comma_secret",
				errMsg:    `{"broken": unquoted, "outer": "{\"inner\": \"{\\\"msg\\\": \\\"unclosed, env NSC_TOKEN=\\\\\\\":secret,\\\\\\\", \\\"next\\\": \\\"keep\\\"}\"}"}`,
				wantExact: `{"broken": unquoted, "outer": "{\"inner\": \"{\\\"msg\\\": \\\"unclosed, env NSC_TOKEN=[REDACTED], \\\"next\\\": \\\"keep\\\"}\"}"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "ADV2_3bs_comma_secret_comma",
				errMsg:    `{"broken": unquoted, "outer": "{\"inner\": \"{\\\"msg\\\": \\\"unclosed, env NSC_TOKEN=\\\\\\\",secret,\\\\\\\", \\\"next\\\": \\\"keep\\\"}\"}"}`,
				wantExact: `{"broken": unquoted, "outer": "{\"inner\": \"{\\\"msg\\\": \\\"unclosed, env NSC_TOKEN=[REDACTED], \\\"next\\\": \\\"keep\\\"}\"}"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "ADV2_1bs_brace_comma_secret",
				errMsg:    `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, env NSC_TOKEN=\\\"},secret,\\\", \"next\": \"keep\"}"}`,
				wantExact: `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, env NSC_TOKEN=[REDACTED], \"next\": \"keep\"}"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "ADV2_1bs_part3_space_comma_secret",
				errMsg:    `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, env NSC_TOKEN=\\\" secret,\\\", \"next\": \"keep\"}"}`,
				wantExact: `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, env NSC_TOKEN=[REDACTED], \"next\": \"keep\"}"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},

			// F2: isLikelyClosingColonAt
			{
				name:      "ADV_colon_num_brace_space_secret",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':123} secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{":123}", "secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "ADV_colon_num_brace_bang_secret",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':123}!secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{":123}", "secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "ADV_colon_double_brace_bang_secret",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':{a}}!secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"{a}", "secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "ADV_colon_num_comma_colon_foo",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':123,foo:secret_val_foo'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{":123,", ",foo:", "secret_val_foo"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "ADV_colon_brace_comma_colon_foo",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':{a},foo:1'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"{a}", ",foo:"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "ADV_colon_trunc_num_comma_secret",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':123,secret", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{":123,", "secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "ADV_colon_trunc_num_brace_secret",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':123}secret", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{":123}", "secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "ADV_colon_trunc_space_secret",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=': secret_with_space", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret_with_space"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "ADV_colon_same_quote_secret",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':'secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},

			// N4
			{
				name:      "N4_colon_brace_sq_set_secret",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':{'secret'}'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "N4_colon_bracket_sq_list_secret",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':['secret']'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "N4_comma_brace_sq_set_secret",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=',{'secret'}'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "N4_adv_brace_prefix_brace_sq_set_secret",
				errMsg:    `{"broken": unquoted, "err": "{' env NSC_TOKEN=':{'secret'}'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},

			// N6
			{
				name:      "N6_colon_dict_nested_dq_in_sq",
				errMsg:    `{"broken": unquoted, "err": "{'env NSC_TOKEN=': {\"a\": \"it's ok\"}}"}`,
				wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=': {\"a\": \"it's ok\"}}"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "N6_colon_dict_nested_dq_in_sq_trailing_its_ok",
				errMsg:    `{"broken": unquoted, "err": "{'env NSC_TOKEN=': {\"a\": \"it's ok\"}} it's ok"}`,
				wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=': {\"a\": \"it's ok\"}} it's ok"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "N6_colon_dict_nested_arr_dq_in_sq",
				errMsg:    `{"broken": unquoted, "err": "{'env NSC_TOKEN=': [\"it's ok\", \"keep\"]}"}`,
				wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=': [\"it's ok\", \"keep\"]}"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "N6_colon_dict_valid_json_outer_dq",
				errMsg:    `{"outer": "{\"err\": \"{'env NSC_TOKEN=': {\\\"a\\\": \\\"it's ok\\\"}}\"}"}`,
				wantExact: `{"outer": "{\"err\": \"{'env NSC_TOKEN=': {\\\"a\\\": \\\"it's ok\\\"}}\"}"}`,
				outerKey:  `{"outer":`,
				isJSON:    true,
				innerKey:  "outer",
			},
			{
				name:      "N6_colon_dict_nested_sq_esc_apos",
				errMsg:    `{"broken": unquoted, "err": "{'env NSC_TOKEN=': {'a': 'say \"it\'s ok\"'}}"}`,
				wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=': {'a': 'say \"it\'s ok\"'}}"}`,
				outerKey:  `{"broken":`,
			},

			// F3
			{
				name:      "ADV_delim_comma_secret_comma_other",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=',secret,'other'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret", "other"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "ADV_delim_comma_space_secret_comma_other",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=', secret, 'other'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret", "other"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "ADV_delim_brace_comma_secret_comma_other",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN='},secret,'other'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret", "other"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "ADV_delim_part3_space_secret_comma_other",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=' secret,'other'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret", "other"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "ADV_delim_trunc_brace_bang",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN='}!secret", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "ADV_delim_trunc_comma_bang",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=',!secret", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "ADV_delim_trunc_semi_bang",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=';!secret", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "ADV_delim_comma_num_comma_other",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=',123,'other'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{",123,", "'other'"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "ADV_delim_comma_colon_secret",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=',secret:'other'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret", "'other'"},
				outerKey:  `{"broken":`,
			},

			// F3 Negative Preservation
			{
				name:      "F3_neg_sq_list_ab",
				errMsg:    `{"broken": unquoted, "err": "['env NSC_TOKEN=', 'b']", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "['env NSC_TOKEN=', 'b']", "next": "keep"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "F3_neg_sq_list_num_b",
				errMsg:    `{"broken": unquoted, "err": "['env NSC_TOKEN=', 123, 'b']", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "['env NSC_TOKEN=', 123, 'b']", "next": "keep"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "F3_neg_sq_list_compact_num_b",
				errMsg:    `{"broken": unquoted, "err": "['env NSC_TOKEN=',123,'b']", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "['env NSC_TOKEN=',123,'b']", "next": "keep"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "F3_neg_sq_list_obj_b",
				errMsg:    `{"broken": unquoted, "err": "['env NSC_TOKEN=', {'a': \"it's ok\"}, 'b']", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "['env NSC_TOKEN=', {'a': \"it's ok\"}, 'b']", "next": "keep"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "F3_neg_sq_brace_comma_obj",
				errMsg:    `{"broken": unquoted, "err": "{'a': 'env NSC_TOKEN='}, {'b': 'other'}", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'a': 'env NSC_TOKEN='}, {'b': 'other'}", "next": "keep"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "F3_neg_logfmt_comma_headers",
				errMsg:    `log msg="env NSC_TOKEN=", headers: [{"value": "SECRET_LOG_COMMA"}]`,
				wantExact: `log msg="env NSC_TOKEN=", headers: [{"value": "[REDACTED SECRET]"}]`,
				forbidden: []string{"SECRET_LOG_COMMA"},
				outerKey:  `log msg="env NSC_TOKEN="`,
			},

			// F4 + N10
			{
				name:      "ADV_encl_same_close_1bs_dq_ts",
				errMsg:    `{"broken": unquoted, "err": "say \" token_spec: {}", "other": "a"}`,
				wantExact: `{"broken": unquoted, "err": "say \" token_spec: \"[REDACTED TOKEN]\"", "other": "a"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "N10_token_spec_stray_dq_2L_1bs",
				errMsg:    `{"broken": unquoted, "outer": "{\"err\": \"say \\\" token_spec: {}\", \"other\": \"a\\\"b\"}"}`,
				wantExact: `{"broken": unquoted, "outer": "{\"err\": \"say \\\" token_spec: \\\"[REDACTED TOKEN]\\\"\", \"other\": \"a\\\"b\"}"}`,
				outerKey:  `{"broken":`,
				check: func(t *testing.T, payload string) {
					t.Helper()
					fixed := strings.Replace(payload, `"broken": unquoted,`, `"broken": "ok",`, 1)
					var m map[string]string
					if err := json.Unmarshal([]byte(fixed), &m); err != nil {
						t.Fatalf("outer unmarshal failed: %v\nfixed: %s", err, fixed)
					}
					if !json.Valid([]byte(m["outer"])) {
						t.Fatalf("inner outer JSON is invalid: %s", m["outer"])
					}
				},
			},
			{
				name:      "N10_token_spec_valid_outer_json_nested_stray_dq",
				errMsg:    `{"outer": "{\"broken\": unquoted, \"err\": \"say \\\" token_spec: {}\", \"other\": \"a\\\"b\"}"}`,
				wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"say \\\" token_spec: \\\"[REDACTED TOKEN]\\\"\", \"other\": \"a\\\"b\"}"}`,
				outerKey:  `{"outer":`,
				isJSON:    true,
			},
			{
				name:      "N10_token_spec_bcount2_literal_bs_before_close_dq",
				errMsg:    `{"broken": unquoted, "err": "say \" token_spec: {}\\", "other": "a"}`,
				wantExact: `{"broken": unquoted, "err": "say \" token_spec: \"[REDACTED TOKEN]\"\\", "other": "a"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "N10_token_spec_2L_truncated_at_eof",
				errMsg:    `{"broken": unquoted, "outer": "{\"err\": \"token_spec: {}`,
				wantExact: `{"broken": unquoted, "outer": "{\"err\": \"token_spec: \\\"[REDACTED TOKEN]\\\"`,
				outerKey:  `{"broken":`,
			},
		}

		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				h := NewHarness(t)
				h.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
					return nil, status.Error(codes.InvalidArgument, tc.errMsg)
				}
				h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policy" "bad" {
  tag = "bad"
}
`)
				h.Init()
				out, errOut, applyErr := h.RunTerraform(stdTokenEnv(), "apply", "-auto-approve", "-no-color", "-json")
				if applyErr == nil {
					t.Fatalf("%s: expected Apply to fail on InvalidArgument", tc.name)
				}
				h.AssertNoSecretsInArtifacts(append(append([]string{}, tc.forbidden...), "nsct_e2e_standard_token_001"), out, errOut)

				var detail string
				for _, line := range strings.Split(out, "\n") {
					line = strings.TrimSpace(line)
					if line == "" {
						continue
					}
					var ev struct {
						Type       string `json:"type"`
						Diagnostic *struct {
							Detail string `json:"detail"`
						} `json:"diagnostic"`
					}
					if err := json.Unmarshal([]byte(line), &ev); err == nil && ev.Type == "diagnostic" && ev.Diagnostic != nil && strings.Contains(ev.Diagnostic.Detail, tc.outerKey) {
						detail = ev.Diagnostic.Detail
						break
					}
				}
				if detail == "" {
					t.Fatalf("%s: did not find diagnostic detail containing %q in terraform -json output:\n%s", tc.name, tc.outerKey, out)
				}
				for _, req := range tc.required {
					if !strings.Contains(detail, req) {
						t.Fatalf("%s: expected %q in diagnostic detail:\n%s", tc.name, req, detail)
					}
				}
				idx := strings.Index(detail, tc.outerKey)
				payload := strings.TrimSpace(detail[idx:])
				if tc.wantExact != "" && payload != tc.wantExact {
					t.Fatalf("%s: diagnostic payload mismatch (checks 2-pass idempotency in HandleGRPCError):\ngot:  %q\nwant: %q", tc.name, payload, tc.wantExact)
				}
				if tc.isJSON {
					if !json.Valid([]byte(payload)) {
						t.Fatalf("%s: invalid outer JSON: %s", tc.name, payload)
					}
					if tc.innerKey != "" {
						var m map[string]string
						if err := json.Unmarshal([]byte(payload), &m); err != nil {
							t.Fatalf("%s: outer unmarshal failed: %v", tc.name, err)
						}
						if !json.Valid([]byte(m[tc.innerKey])) {
							t.Fatalf("%s: invalid inner JSON (%s): %s", tc.name, tc.innerKey, m[tc.innerKey])
						}
					}
				}
				if tc.check != nil {
					tc.check(t, payload)
				}
			})
		}
	})

	t.Run("DiagnosticRedaction_Iter21_ContextAnchored_QuotedFields_BoundTightening", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name      string
			errMsg    string
			wantExact string
			forbidden []string
			required  []string
			outerKey  string
			isJSON    bool
			innerKey  string
			check     func(t *testing.T, payload string)
		}{
			// Group A: Context-anchored isLikelyClosingQuoteAt
			{
				name:      "A1_comma_num_brace_comma_secret",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=',987654321},secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"987654321", "secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "A2_comma_num_brk_comma_secret",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=',987654321],secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"987654321", "secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "A3_comma_dict_double_brace_secret",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=',{'a':1}},secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "A4_comma_num_other_secret",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=',987654321,'other',secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"987654321", "other", "secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "B1_comma_sq_secret",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=','secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "B2_comma_space_sq_secret_sq_other",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=', 'secret', 'other'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret", "other"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "B3_brace_comma_sq_secret",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN='},'secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "D1_double_brace_sq_secret",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN='}}'secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "E1_space_sq_secret",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=' 'secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "E2_adjacent_sq_secret",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=''secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "E3_space_foo_eq_sq_secret",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=' foo='secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "EDGE_delim_comma_sq_secret_comma",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=','secret','other'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret", "other"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "EDGE2_delim_brace_comma_space_sq_secret",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN='}, 'secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "EDGE2_delim_comma_sq_secret_trunc",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=','secret", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "EDGE2_hadOpenSameQuote_inner_list_then_secret",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=' + ['a', 'b'] + 'SECRET_TAIL'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"SECRET_TAIL"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "F1_neg_list_three_elems",
				errMsg:    `{"broken": unquoted, "err": "['env NSC_TOKEN=', 'b', 'c']", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "['env NSC_TOKEN=', 'b', 'c']", "next": "keep"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "F1_neg_dict_ab_keep",
				errMsg:    `{"broken": unquoted, "err": "{'a': 'env NSC_TOKEN=', 'b': 2}", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'a': 'env NSC_TOKEN=', 'b': 2}", "next": "keep"}`,
				outerKey:  `{"broken":`,
			},

			// Group B: redactQuotedFields + colonKeyProseStart
			{
				name:      "B5_2L_token_eq_comma_quoted_secret",
				errMsg:    `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, token=\\\",\\\"secret\\\"\", \"next\": \"keep\"}"}`,
				wantExact: `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, token=\\\"[REDACTED TOKEN]\\\"\", \"next\": \"keep\"}"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
				check: func(t *testing.T, payload string) {
					t.Helper()
					fixed := strings.Replace(payload, `"broken": unquoted,`, `"broken": "ok",`, 1)
					var m map[string]string
					if err := json.Unmarshal([]byte(fixed), &m); err != nil {
						t.Fatalf("outer unmarshal failed: %v\nfixed: %s", err, fixed)
					}
					if !json.Valid([]byte(m["outer"])) {
						t.Fatalf("inner outer JSON is invalid: %s", m["outer"])
					}
				},
			},
			{
				name:      "B5_1L_token_eq_comma_quoted_secret",
				errMsg:    `{"broken": unquoted, "msg": "unclosed, token=\",\"secret\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "msg": "unclosed, token=\"[REDACTED TOKEN]\"", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "B5_valid_outer_broken_inner",
				errMsg:    `{"outer": "{\"broken\": unquoted, \"msg\": \"unclosed, token=\\\",\\\"secret\\\"\", \"next\": \"keep\"}"}`,
				wantExact: `{"outer": "{\"broken\": unquoted, \"msg\": \"unclosed, token=\\\"[REDACTED TOKEN]\\\"\", \"next\": \"keep\"}"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"outer":`,
				isJSON:    true,
			},
			{
				name:      "F1_prose_start_colon_secret_quoted",
				errMsg:    `{"broken": unquoted, "err": "' env NSC_TOKEN=': secret 'other'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret", "other"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "F1_prose_start_neg_apos_preserved",
				errMsg:    `{"broken": unquoted, "err": "'env NSC_TOKEN=': it's invalid header"}`,
				wantExact: `{"broken": unquoted, "err": "'env NSC_TOKEN=': it's invalid header"}`,
				outerKey:  `{"broken":`,
			},

			// Group C: All 7 sibling paths + spanCloseEnd clamping + m.quote != "" + 2L/3L + N6
			{
				name:      "W1_headers_arr_valid_outer_broken_inner",
				errMsg:    `{"outer": "{\"broken\": unquoted, \"err\": \"headers: [\", \"value\": \"keep\"}"}`,
				wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"headers: [\", \"value\": \"keep\"}"}`,
				outerKey:  `{"outer":`,
				isJSON:    true,
			},
			{
				name:      "CAVEAT_headers_obj_valid_outer_broken_inner",
				errMsg:    `{"outer": "{\"broken\": unquoted, \"err\": \"headers: {\", \"value\": \"keep\"}"}`,
				wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"headers: {\", \"value\": \"keep\"}"}`,
				outerKey:  `{"outer":`,
				isJSON:    true,
			},
			{
				name:      "CAVEAT_inject_obj_valid_outer_broken_inner",
				errMsg:    `{"outer": "{\"broken\": unquoted, \"err\": \"inject: {\", \"value\": \"keep\"}"}`,
				wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"inject: {\", \"value\": \"keep\"}"}`,
				outerKey:  `{"outer":`,
				isJSON:    true,
			},
			{
				name:      "W3_value_from_valid_outer_broken_inner",
				errMsg:    `{"outer": "{\"broken\": unquoted, \"err\": \"value_from: {\", \"static\": \"keep\", \"other\": \"}\"}"}`,
				wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"value_from: {\", \"static\": \"keep\", \"other\": \"}\"}"}`,
				outerKey:  `{"outer":`,
				isJSON:    true,
			},
			{
				name:      "EDGE2_2L_headers_unclosed_with_labels_sibling",
				errMsg:    `{"outer": "{\"broken\": unquoted, \"err\": \"headers: [{\\\"value\\\": \\\"SECRET_HDR\\\"}\", \"labels\": {\"a\": \"b\"}, \"value\": \"keep\"}"}`,
				wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"headers: [{\\\"value\\\": \\\"[REDACTED SECRET]\\\"}\", \"labels\": {\"a\": \"b\"}, \"value\": \"keep\"}"}`,
				forbidden: []string{"SECRET_HDR"},
				outerKey:  `{"outer":`,
				isJSON:    true,
			},
			{
				name:      "EDGE2_2L_headers_unclosed_val_and_arr_with_sibling",
				errMsg:    `{"outer": "{\"broken\": unquoted, \"err\": \"headers: [{\\\"value\\\": \\\"SECRET_HDR\", \"labels\": {\"a\": \"b\"}, \"value\": \"keep\"}"}`,
				wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"headers: [{\\\"value\\\": \\\"[REDACTED SECRET]\", \"labels\": {\"a\": \"b\"}, \"value\": \"keep\"}"}`,
				forbidden: []string{"SECRET_HDR"},
				outerKey:  `{"outer":`,
				isJSON:    true,
			},
			{
				name:      "W4_auth_array_valid_outer_broken_inner",
				errMsg:    `{"outer": "{\"broken\": unquoted, \"err\": \"authorization: [\", \"other\": \"Bearer keep]\"}"}`,
				wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"authorization: [\", \"other\": \"Bearer keep]\"}"}`,
				outerKey:  `{"outer":`,
				isJSON:    true,
			},
			{
				name:      "CAVEAT_auth_array_bearer_valid_outer_broken_inner",
				errMsg:    `{"outer": "{\"broken\": unquoted, \"err\": \"authorization: [\\\"Bearer SECRET_BEARER\\\"\", \"next\": \"keep\"}"}`,
				wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"authorization: [\\\"Bearer [REDACTED TOKEN]\\\"\", \"next\": \"keep\"}"}`,
				forbidden: []string{"SECRET_BEARER"},
				outerKey:  `{"outer":`,
				isJSON:    true,
			},
			{
				name:      "CAVEAT_auth_array_bearer_unclosed_valid_outer",
				errMsg:    `{"outer": "{\"broken\": unquoted, \"err\": \"authorization: [\\\"Bearer SECRET_BEARER\", \"next\": \"keep\"}"}`,
				wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"authorization: [\\\"Bearer [REDACTED TOKEN]\", \"next\": \"keep\"}"}`,
				forbidden: []string{"SECRET_BEARER"},
				outerKey:  `{"outer":`,
				isJSON:    true,
			},
			{
				name:      "W5_env_obj_unclosed_valid_outer_broken_inner",
				errMsg:    `{"outer": "{\"broken\": unquoted, \"err\": \"NSC_TOKEN={\", \"other\": \"keep}\"}"}`,
				wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"NSC_TOKEN={\", \"other\": \"keep}\"}"}`,
				outerKey:  `{"outer":`,
				isJSON:    true,
			},
			{
				name:      "CAVEAT_env_obj_closed_valid_outer_broken_inner",
				errMsg:    `{"outer": "{\"broken\": unquoted, \"err\": \"NSC_TOKEN={\\\"a\\\": \\\"SECRET_IN_ENV_OBJ\\\"}\", \"value\": \"keep\"}"}`,
				wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"NSC_TOKEN=[REDACTED]\", \"value\": \"keep\"}"}`,
				forbidden: []string{"SECRET_IN_ENV_OBJ"},
				outerKey:  `{"outer":`,
				isJSON:    true,
			},
			{
				name:      "CAVEAT_env_obj_token_key_valid_outer_broken_inner",
				errMsg:    `{"outer": "{\"broken\": unquoted, \"err\": \"NSC_TOKEN={\\\"token\\\": \\\"SECRET_IN_ENV_OBJ\\\"\", \"value\": \"keep\"}"}`,
				wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"NSC_TOKEN={\\\"token\\\": \\\"[REDACTED TOKEN]\\\"\", \"value\": \"keep\"}"}`,
				forbidden: []string{"SECRET_IN_ENV_OBJ"},
				outerKey:  `{"outer":`,
				isJSON:    true,
			},
			{
				name:      "W6_env_val_sq_valid_outer_broken_inner",
				errMsg:    `{"outer": "{\"broken\": unquoted, \"err\": \"env NSC_TOKEN='secret\", \"other\": \"keep'\"}"}`,
				wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"env NSC_TOKEN=[REDACTED]\", \"other\": \"keep'\"}"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"outer":`,
				isJSON:    true,
			},
			{
				name:      "W7_env_val_3bs_valid_outer_broken_inner",
				errMsg:    `{"outer": "{\"broken\": unquoted, \"err\": \"env NSC_TOKEN=\\\\\\\"secret\", \"other\": \"keep\"}"}`,
				wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"env NSC_TOKEN=[REDACTED]\", \"other\": \"keep\"}"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"outer":`,
				isJSON:    true,
			},
			{
				name:      "W8_quoted_field_sq_valid_outer_broken_inner",
				errMsg:    `{"outer": "{\"broken\": unquoted, \"err\": \"token='secret\", \"other\": \"keep'\"}"}`,
				wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"token='[REDACTED TOKEN]\", \"other\": \"keep'\"}"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"outer":`,
				isJSON:    true,
			},
			{
				name:      "W9_md_bearer_valid_outer_broken_inner",
				errMsg:    `{"outer": "{\"broken\": unquoted, \"err\": \"authorization: [Bearer secret\", \"other\": \"keep]\"}"}`,
				wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"authorization: [Bearer [REDACTED TOKEN]\", \"other\": \"keep]\"}"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"outer":`,
				isJSON:    true,
			},
			{
				name:      "SQ_key_token_spec_valid_outer_broken_inner",
				errMsg:    `{"outer": "{\"broken\": unquoted, \"err\": \"'token_spec': {\", \"value\": \"keep\"}"}`,
				wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"'token_spec': {\", \"value\": \"keep\"}"}`,
				outerKey:  `{"outer":`,
				isJSON:    true,
			},
			{
				name:      "SQ_key_headers_valid_outer_broken_inner",
				errMsg:    `{"outer": "{\"broken\": unquoted, \"err\": \"'headers': [\", \"value\": \"keep\"}"}`,
				wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"'headers': [\", \"value\": \"keep\"}"}`,
				outerKey:  `{"outer":`,
				isJSON:    true,
			},
			{
				name:      "SQ_key_auth_array_valid_outer_broken_inner",
				errMsg:    `{"outer": "{\"broken\": unquoted, \"err\": \"'authorization': [\", \"value\": \"keep\"}"}`,
				wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"'authorization': [\", \"value\": \"keep\"}"}`,
				outerKey:  `{"outer":`,
				isJSON:    true,
			},
			{
				name:      "N6_valid_dict_quoted_field_preserved",
				errMsg:    `{"outer": "{\"err\": \"{'a': 'token=', 'b': 'keep'}\"}"}`,
				wantExact: `{"outer": "{\"err\": \"{'a': 'token=', 'b': 'keep'}\"}"}`,
				outerKey:  `{"outer":`,
				isJSON:    true,
				innerKey:  "outer",
			},
			{
				name:      "L3_headers_arr_valid_outer_broken_inner",
				errMsg:    `{"outer": "{\"inner\": \"{\\\"broken\\\": unquoted, \\\"err\\\": \\\"headers: [{\\\\\\\"value\\\\\\\": \\\\\\\"SECRET_3L_HDR\\\\\\\"}\\\", \\\"value\\\": \\\"keep\\\"}\"}"}`,
				wantExact: `{"outer": "{\"inner\": \"{\\\"broken\\\": unquoted, \\\"err\\\": \\\"headers: [{\\\\\\\"value\\\\\\\": \\\\\\\"[REDACTED SECRET]\\\\\\\"}\\\", \\\"value\\\": \\\"keep\\\"}\"}"}`,
				forbidden: []string{"SECRET_3L_HDR"},
				outerKey:  `{"outer":`,
				isJSON:    true,
				innerKey:  "outer",
			},
			{
				name:      "L3_auth_array_valid_outer_broken_inner",
				errMsg:    `{"outer": "{\"inner\": \"{\\\"broken\\\": unquoted, \\\"err\\\": \\\"authorization: [\\\\\\\"Bearer SECRET_3L\\\", \\\"next\\\": \\\"keep\\\"}\"}"}`,
				wantExact: `{"outer": "{\"inner\": \"{\\\"broken\\\": unquoted, \\\"err\\\": \\\"authorization: [\\\\\\\"Bearer [REDACTED TOKEN]\\\", \\\"next\\\": \\\"keep\\\"}\"}"}`,
				forbidden: []string{"SECRET_3L"},
				outerKey:  `{"outer":`,
				isJSON:    true,
				innerKey:  "outer",
			},
			{
				name:      "L3_env_val_7bs_valid_outer_broken_inner",
				errMsg:    `{"outer": "{\"inner\": \"{\\\"broken\\\": unquoted, \\\"err\\\": \\\"env NSC_TOKEN=\\\\\\\\\\\\\\\"secret\\\", \\\"other\\\": \\\"keep\\\"}\"}"}`,
				wantExact: `{"outer": "{\"inner\": \"{\\\"broken\\\": unquoted, \\\"err\\\": \\\"env NSC_TOKEN=[REDACTED]\\\", \\\"other\\\": \\\"keep\\\"}\"}"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"outer":`,
				isJSON:    true,
				innerKey:  "outer",
			},
			{
				name:      "L3_quoted_field_sq_valid_outer_broken_inner",
				errMsg:    `{"outer": "{\"inner\": \"{\\\"broken\\\": unquoted, \\\"err\\\": \\\"token='secret\\\", \\\"other\\\": \\\"keep'\\\"}\"}"}`,
				wantExact: `{"outer": "{\"inner\": \"{\\\"broken\\\": unquoted, \\\"err\\\": \\\"token='[REDACTED TOKEN]\\\", \\\"other\\\": \\\"keep'\\\"}\"}"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"outer":`,
				isJSON:    true,
				innerKey:  "outer",
			},
			{
				name:      "L3_md_bearer_valid_outer_broken_inner",
				errMsg:    `{"outer": "{\"inner\": \"{\\\"broken\\\": unquoted, \\\"err\\\": \\\"authorization: [Bearer secret\\\", \\\"other\\\": \\\"keep]\\\"}\"}"}`,
				wantExact: `{"outer": "{\"inner\": \"{\\\"broken\\\": unquoted, \\\"err\\\": \\\"authorization: [Bearer [REDACTED TOKEN]\\\", \\\"other\\\": \\\"keep]\\\"}\"}"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"outer":`,
				isJSON:    true,
				innerKey:  "outer",
			},
		}

		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				h := NewHarness(t)
				h.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
					return nil, status.Error(codes.InvalidArgument, tc.errMsg)
				}
				h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policy" "bad" {
  tag = "bad"
}
`)
				h.Init()
				out, errOut, applyErr := h.RunTerraform(stdTokenEnv(), "apply", "-auto-approve", "-no-color", "-json")
				if applyErr == nil {
					t.Fatalf("%s: expected Apply to fail on InvalidArgument", tc.name)
				}
				h.AssertNoSecretsInArtifacts(append(append([]string{}, tc.forbidden...), "nsct_e2e_standard_token_001"), out, errOut)

				var detail string
				for _, line := range strings.Split(out, "\n") {
					line = strings.TrimSpace(line)
					if line == "" {
						continue
					}
					var ev struct {
						Type       string `json:"type"`
						Diagnostic *struct {
							Detail string `json:"detail"`
						} `json:"diagnostic"`
					}
					if err := json.Unmarshal([]byte(line), &ev); err == nil && ev.Type == "diagnostic" && ev.Diagnostic != nil && strings.Contains(ev.Diagnostic.Detail, tc.outerKey) {
						detail = ev.Diagnostic.Detail
						break
					}
				}
				if detail == "" {
					t.Fatalf("%s: did not find diagnostic detail containing %q in terraform -json output:\n%s", tc.name, tc.outerKey, out)
				}
				for _, req := range tc.required {
					if !strings.Contains(detail, req) {
						t.Fatalf("%s: expected %q in diagnostic detail:\n%s", tc.name, req, detail)
					}
				}
				idx := strings.Index(detail, tc.outerKey)
				payload := strings.TrimSpace(detail[idx:])
				if tc.wantExact != "" && payload != tc.wantExact {
					t.Fatalf("%s: diagnostic payload mismatch (checks 2-pass idempotency in HandleGRPCError):\ngot:  %q\nwant: %q", tc.name, payload, tc.wantExact)
				}
				if tc.isJSON {
					if !json.Valid([]byte(payload)) {
						t.Fatalf("%s: invalid outer JSON: %s", tc.name, payload)
					}
					if tc.innerKey != "" {
						var m map[string]string
						if err := json.Unmarshal([]byte(payload), &m); err != nil {
							t.Fatalf("%s: outer unmarshal failed: %v", tc.name, err)
						}
						if !json.Valid([]byte(m[tc.innerKey])) {
							t.Fatalf("%s: invalid inner JSON (%s): %s", tc.name, tc.innerKey, m[tc.innerKey])
						}
					}
				}
				if tc.check != nil {
					tc.check(t, payload)
				}
			})
		}
	})

	t.Run("DiagnosticRedaction_Iter22_ConsolidatedReviewerFixes", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name      string
			errMsg    string
			wantExact string
			forbidden []string
			required  []string
			outerKey  string
			isJSON    bool
			innerKey  string
			check     func(t *testing.T, payload string)
		}{
			{
				name:      "H1_colon_dict_brace_space_sq_secret",
				errMsg:    `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} 'secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "H1_colon_dict_brace_comma_sq_secret",
				errMsg:    `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1}, 'secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "H1_colon_dict_brace_comma_nospace_sq_secret",
				errMsg:    `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1},'secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "E_colon_dict_semi_sq_secret",
				errMsg:    `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1}; 'secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "E_colon_dict_nested_comma_secret",
				errMsg:    `{"broken": unquoted, "err": "{'env NSC_TOKEN=': {'a': 1}}, 'secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "H1_colon_dict_2L_brace_space_dq_secret",
				errMsg:    `{"broken": unquoted, "err": "{\"env NSC_TOKEN=\": 1} \"secret\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{\"env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "E_colon_dict_2L_comma_dq_secret",
				errMsg:    `{"broken": unquoted, "err": "{\"env NSC_TOKEN=\": 1}, \"secret\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{\"env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "H1_colon_dict_comma_pair_then_sq_secret",
				errMsg:    `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1, 'a': 2, 'secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "H1_colon_dict_comma_pair_close_space_sq_secret",
				errMsg:    `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1, 'a': 2} 'secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "E_colon_dict_comma_pair_bad_tail_brace",
				errMsg:    `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1, 'a': 'b', 'secret'}", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "H1_colon_dict_quoted_field_brace_space_sq_secret",
				errMsg:    `{"broken": unquoted, "err": "{'token=': 1} 'secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'token='[REDACTED TOKEN]'", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P5_colonKeyDict_comma_secret",
				errMsg:    `{"broken": unquoted, "err": "{' env NSC_TOKEN=': 123, 'b': secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P6_colonKeyDict_brace_2sq_secret",
				errMsg:    `{"broken": unquoted, "err": "{' env NSC_TOKEN=': 123},'secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P7_colonKeyDict_brace_space_2sq_secret",
				errMsg:    `{"broken": unquoted, "err": "{' env NSC_TOKEN=': 123} 'secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P18_colonKeyDict_no_brace_comma_secret",
				errMsg:    `{"broken": unquoted, "err": "foo, ' env NSC_TOKEN=': 123, 'b': secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "foo, ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "H1_neg_colon_dict_brace_space_its_ok",
				errMsg:    `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} it's ok", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} it's ok", "next": "keep"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "H1_neg_colon_dict_brace_comma_obj",
				errMsg:    `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1}, {'b': 'other'}", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1}, {'b': 'other'}", "next": "keep"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "H2_quoted_key_no_brace_space_pair",
				errMsg:    `{"broken": unquoted, "err": "\"k\": ' env NSC_TOKEN=' 'a': 'secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "\"k\": ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "H2_quoted_key_in_brace_no_comma_pair",
				errMsg:    `{"broken": unquoted, "err": "{'k': ' env NSC_TOKEN=' 'a': 'secret'}", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'k': ' env NSC_TOKEN=[REDACTED]}", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "H2_quoted_key_no_brace_comma_trunc_dq",
				errMsg:    `{"broken": unquoted, "err": "\"k\": ' env NSC_TOKEN=', 'b': \"SECRET_IN_VAL", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "\"k\": ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"SECRET_IN_VAL"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "H2_adjacent_dq_plain_string_secret",
				errMsg:    `{"broken": unquoted, "a": "env NSC_TOKEN=" "x": "secret"}`,
				wantExact: `{"broken": unquoted, "a": "env NSC_TOKEN=[REDACTED]}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "L3_neg_adjacent_dq_empty_nsc_token_before_headers",
				errMsg:    `{"broken": unquoted, "a": "env NSC_TOKEN=" "headers": [{"value": "SECRET_L3"}]}`,
				wantExact: `{"broken": unquoted, "a": "env NSC_TOKEN=" "headers": [{"value": "[REDACTED SECRET]"}]}`,
				forbidden: []string{"SECRET_L3"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P1_dictval_trunc_123_secret",
				errMsg:    `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=', 'b': 123_secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"123_secret", "secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P2_dictval_trunc_bracket_secret",
				errMsg:    `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=', 'b': [123, secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P3_dictval_trunc_no_brace_secret",
				errMsg:    `{"broken": unquoted, "err": "foo, 'a': ' env NSC_TOKEN=', 'b': 123_secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "foo, 'a': ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"123_secret", "secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P4_dictval_trunc_neg_secret",
				errMsg:    `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=', 'b': -secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P8_B5_comma_space_after_q_secret",
				errMsg:    `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, token=\\\",\\\" secret\\\"\", \"next\": \"keep\"}"}`,
				wantExact: `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, token=\\\"[REDACTED TOKEN]\\\"\", \"next\": \"keep\"}"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
				check: func(t *testing.T, payload string) {
					t.Helper()
					fixed := strings.Replace(payload, `"broken": unquoted,`, `"broken": "ok",`, 1)
					var m map[string]string
					if err := json.Unmarshal([]byte(fixed), &m); err != nil {
						t.Fatalf("outer unmarshal failed: %v\nfixed: %s", err, fixed)
					}
					if !json.Valid([]byte(m["outer"])) {
						t.Fatalf("inner outer JSON is invalid: %s", m["outer"])
					}
				},
			},
			{
				name:      "P9_B5_1L_comma_space_after_q_secret",
				errMsg:    `{"broken": unquoted, "msg": "unclosed, token=\",\" secret\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "msg": "unclosed, token=\"[REDACTED TOKEN]\"", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P10_B5_val_before_comma_secret",
				errMsg:    `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, token=\\\"a\\\",\\\"secret\\\"\", \"next\": \"keep\"}"}`,
				wantExact: `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, token=\\\"[REDACTED TOKEN]\\\"\", \"next\": \"keep\"}"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P11_envval_1L_comma_space_after_q_secret",
				errMsg:    `{"broken": unquoted, "msg": "unclosed, env NSC_TOKEN=\",\" secret\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "msg": "unclosed, env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P19_B5_valid_outer_broken_inner_space_after_q",
				errMsg:    `{"outer": "{\"broken\": unquoted, \"msg\": \"unclosed, token=\\\",\\\" secret\\\"\", \"next\": \"keep\"}"}`,
				wantExact: `{"outer": "{\"broken\": unquoted, \"msg\": \"unclosed, token=\\\"[REDACTED TOKEN]\\\"\", \"next\": \"keep\"}"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"outer":`,
				isJSON:    true,
			},
			{
				name:      "B5_neg_prose_unclosed_not_eaten_r22",
				errMsg:    `{"broken": unquoted, "err": "token=\"SECRET1\" prose \"keep_unclosed"}`,
				wantExact: `{"broken": unquoted, "err": "token=\"[REDACTED TOKEN]\" prose \"keep_unclosed"}`,
				forbidden: []string{"SECRET1"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "C_broken_2bs_token_value_redacted_r22",
				errMsg:    `{"broken": unquoted, "err": "token=\\"SECRET_TK_2BS_VAL\\" next"}`,
				wantExact: `{"broken": unquoted, "err": "token=\\"[REDACTED TOKEN]\\" next"}`,
				forbidden: []string{"SECRET_TK_2BS_VAL"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P12_logfmt_2L_effBS1_sq_secret",
				errMsg:    `{"broken": unquoted, "err": "log msg=\\\"env NSC_TOKEN=\\\" 'secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "log msg=\\\"env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P13_part3_openCtxOther_foo_eq_dq_secret",
				errMsg:    `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=' foo=\"SECRET_DQ\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"SECRET_DQ"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P7_neg_colon_dq_x_raw_r22",
				errMsg:    `quote: ' env NSC_TOKEN=':"x"' next=keep`,
				wantExact: `quote: ' env NSC_TOKEN=[REDACTED] next=keep`,
				forbidden: []string{`:"x"`},
				outerKey:  `quote:`,
			},
			{
				name:      "P14_noCloseLoopEnd_containerIdx_alias_top_level",
				errMsg:    `{'a': 'token=' 'x', bad}, {'b': 'token=', 'c': 'ok'}`,
				wantExact: `{'a': 'token=' 'x', bad}, {'b': 'token=', 'c': 'ok'}`,
				outerKey:  `{'a':`,
			},
			{
				name:      "P14_noCloseLoopEnd_distinct_dq_containers_in_err",
				errMsg:    `{"broken": unquoted, "err": "{\"a\": \"token=\\\"x\", \"bad\": 1}, {\"b\": \"token=\\\"SECRET_B\\\"\", \"c\": \"ok\"}"}`,
				wantExact: `{"broken": unquoted, "err": "{\"a\": \"token=\\\"[REDACTED TOKEN]\", \"bad\": 1}, {\"b\": \"token=\\\"[REDACTED TOKEN]\\\"\", \"c\": \"ok\"}"}`,
				forbidden: []string{"SECRET_B"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P16_cEnd_le_p1_fallthrough_leak",
				errMsg:    `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=', bad}, {'b': 'ok', 'c': 'secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "S12_H2_adv_double_brace_2sq",
				errMsg:    `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN='}} 'secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
		}

		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				h := NewHarness(t)
				h.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
					return nil, status.Error(codes.InvalidArgument, tc.errMsg)
				}
				h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policy" "bad" {
  tag = "bad"
}
`)
				h.Init()
				out, errOut, applyErr := h.RunTerraform(stdTokenEnv(), "apply", "-auto-approve", "-no-color", "-json")
				if applyErr == nil {
					t.Fatalf("%s: expected Apply to fail on InvalidArgument", tc.name)
				}
				h.AssertNoSecretsInArtifacts(append(append([]string{}, tc.forbidden...), "nsct_e2e_standard_token_001"), out, errOut)

				var detail string
				for _, line := range strings.Split(out, "\n") {
					line = strings.TrimSpace(line)
					if line == "" {
						continue
					}
					var ev struct {
						Type       string `json:"type"`
						Diagnostic *struct {
							Detail string `json:"detail"`
						} `json:"diagnostic"`
					}
					if err := json.Unmarshal([]byte(line), &ev); err == nil && ev.Type == "diagnostic" && ev.Diagnostic != nil && strings.Contains(ev.Diagnostic.Detail, tc.outerKey) {
						detail = ev.Diagnostic.Detail
						break
					}
				}
				if detail == "" {
					t.Fatalf("%s: did not find diagnostic detail containing %q in terraform -json output:\n%s", tc.name, tc.outerKey, out)
				}
				for _, req := range tc.required {
					if !strings.Contains(detail, req) {
						t.Fatalf("%s: expected %q in diagnostic detail:\n%s", tc.name, req, detail)
					}
				}
				idx := strings.Index(detail, tc.outerKey)
				payload := strings.TrimSpace(detail[idx:])
				if tc.wantExact != "" && payload != tc.wantExact {
					t.Fatalf("%s: diagnostic payload mismatch (checks 2-pass idempotency in HandleGRPCError):\ngot:  %q\nwant: %q", tc.name, payload, tc.wantExact)
				}
				if tc.isJSON {
					if !json.Valid([]byte(payload)) {
						t.Fatalf("%s: invalid outer JSON: %s", tc.name, payload)
					}
					if tc.innerKey != "" {
						var m map[string]string
						if err := json.Unmarshal([]byte(payload), &m); err != nil {
							t.Fatalf("%s: outer unmarshal failed: %v", tc.name, err)
						}
						if !json.Valid([]byte(m[tc.innerKey])) {
							t.Fatalf("%s: invalid inner JSON (%s): %s", tc.name, tc.innerKey, m[tc.innerKey])
						}
					}
				}
				if tc.check != nil {
					tc.check(t, payload)
				}
			})
		}
	})

	t.Run("DiagnosticRedaction_Iter23_ConsolidatedFixes", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name      string
			errMsg    string
			wantExact string
			forbidden []string
			required  []string
			outerKey  string
			isJSON    bool
			innerKey  string
			check     func(t *testing.T, payload string)
		}{
			// Reviewer 1 F1–F2
			{
				name:      "R1_F1_tail_sq_dict_comma_key_colon_secret",
				errMsg:    `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1}, 'a': 'secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "R1_F1_tail_sq_dict_comma_obj_unclosed",
				errMsg:    `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1}, {'b': 'secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "R1_F1_tail_sq_dict_comma_obj_then_sq",
				errMsg:    `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1}, {'b': 'ok'} 'secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "R1_F1_tail_sq_dict_comma_obj_2",
				errMsg:    `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1}, {'b': 'ok'}, 'secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "R1_F1_tail_sq_dict_token_key_comma_obj_sq",
				errMsg:    `{"broken": unquoted, "err": "{'token=': 1}, {'b': 'ok'} 'secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'token='[REDACTED TOKEN]'", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "R1_F1_tail_sq_dict_3bs_dq",
				errMsg:    `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} \\\"secret\\\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "R1_F1_tail_sq_dict_7bs_dq",
				errMsg:    `{"outer": "{\"broken\": unquoted, \"err\": \"{'env NSC_TOKEN=': 1} \\\\\\\"secret\\\\\\\"\", \"next\": \"keep\"}"}`,
				wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"{'env NSC_TOKEN=[REDACTED]\", \"next\": \"keep\"}"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"outer":`,
				isJSON:    true,
			},
			{
				name:      "R1_F2_skip_space_comma_dq_secret",
				errMsg:    `{"broken": unquoted, "msg": "unclosed, token=\"\" ,\"secret\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "msg": "unclosed, token=\"[REDACTED TOKEN]\"", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "R1_F2_skip_space_eq_then_dq_secret",
				errMsg:    `{"broken": unquoted, "msg": "unclosed, token=\"\" foo=bar \"secret\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "msg": "unclosed, token=\"[REDACTED TOKEN]\"", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "R1_F2_skip_space_paren_dq_secret",
				errMsg:    `{"broken": unquoted, "msg": "unclosed, token=\"\" (\"secret\")", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "msg": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "R1_F2_skip_env_space_comma_dq_secret",
				errMsg:    `{"broken": unquoted, "msg": "unclosed, env NSC_TOKEN=\"\" ,\"secret\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "msg": "unclosed, env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "R1_F2_skip_2L_space_comma_3bs_secret",
				errMsg:    `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, token=\\\"\\\" ,\\\"secret\\\"\", \"next\": \"keep\"}"}`,
				wantExact: `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, token=\\\"[REDACTED TOKEN]\\\"\", \"next\": \"keep\"}"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
				check: func(t *testing.T, payload string) {
					t.Helper()
					fixed := strings.Replace(payload, `"broken": unquoted,`, `"broken": "ok",`, 1)
					var m map[string]string
					if err := json.Unmarshal([]byte(fixed), &m); err != nil {
						t.Fatalf("outer unmarshal failed: %v\nfixed: %s", err, fixed)
					}
					if !json.Valid([]byte(m["outer"])) {
						t.Fatalf("inner outer JSON is invalid: %s", m["outer"])
					}
				},
			},
			{
				name:      "R1_F2_skip_comma_actual_colon_pair_no_brace",
				errMsg:    `{"broken": unquoted, "msg": "unclosed, token=\"a\",\"b\":\"secret\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "msg": "unclosed, token=\"[REDACTED TOKEN]\"", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "R1_F2_skip_comma_actual_colon_pair_2L",
				errMsg:    `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, token=\\\"a\\\",\\\"b\\\":\\\"secret\\\"\", \"next\": \"keep\"}"}`,
				wantExact: `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, token=\\\"[REDACTED TOKEN]\\\"\", \"next\": \"keep\"}"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
				check: func(t *testing.T, payload string) {
					t.Helper()
					fixed := strings.Replace(payload, `"broken": unquoted,`, `"broken": "ok",`, 1)
					var m map[string]string
					if err := json.Unmarshal([]byte(fixed), &m); err != nil {
						t.Fatalf("outer unmarshal failed: %v\nfixed: %s", err, fixed)
					}
					if !json.Valid([]byte(m["outer"])) {
						t.Fatalf("inner outer JSON is invalid: %s", m["outer"])
					}
				},
			},
			{
				name:      "R1_F2_skip_env_comma_actual_colon_pair_no_brace",
				errMsg:    `{"broken": unquoted, "msg": "unclosed, env NSC_TOKEN=\"a\",\"b\":\"secret\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "msg": "unclosed, env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "R1_F2_skip_comma_open_brace_secret",
				errMsg:    `{"broken": unquoted, "msg": "unclosed, token=\",\" {\"a\": \"secret\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "msg": "unclosed, token=\"[REDACTED TOKEN]\"", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "R1_F2_skip_space_trailing_ws_in_quote",
				errMsg:    `{"broken": unquoted, "msg": "unclosed, token=\",\" \"secret \"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "msg": "unclosed, token=\"[REDACTED TOKEN]\"", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "R1_F2_skip_brace_trailing_ws_in_quote",
				errMsg:    `{"broken": unquoted, "msg": "unclosed, token=\"}\" \"secret \"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "msg": "unclosed, token=\"[REDACTED TOKEN]\"", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "R1_F2_skip_space_eq_then_sq_secret",
				errMsg:    `{"broken": unquoted, "msg": "unclosed, token=\"\" foo=bar 'secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "msg": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},

			// Reviewer 2 F1–F4 + 2 Edge Cases
			{
				name:      "R2_F1_C1_comma_quote_colon_bad_tail",
				errMsg:    `{"broken": unquoted, "err": "unclosed, token=\"x\", \"a\": 1, \"secret\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]\"", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "R2_F1_C2_comma_quote_colon_unquoted_secret",
				errMsg:    `{"broken": unquoted, "err": "unclosed, token=\"x\", \"a\": secret\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]\"", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "R2_F1_C3_comma_brace_secret",
				errMsg:    `{"broken": unquoted, "err": "unclosed, token=\"x\", {secret\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]\"", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "R2_F1_C4_comma_bracket_secret",
				errMsg:    `{"broken": unquoted, "err": "unclosed, token=\"x\", [secret\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]\"", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "R2_F1_C5_comma_word_space_quoted_secret",
				errMsg:    `{"broken": unquoted, "err": "unclosed, token=\"x\", foo \"secret\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]\"", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "R2_F1_C6_comma_envvar_word_space_quoted_secret",
				errMsg:    `{"broken": unquoted, "err": "unclosed, env NSC_TOKEN=\"x\", foo \"secret\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "R2_F1_C8_semi_quoted_with_space_secret",
				errMsg:    `{"broken": unquoted, "err": "unclosed, token=\"x\"; \"secret \"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]\"", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "R2_F1_C9_2L_comma_quote_colon_bad_tail",
				errMsg:    `{"outer": "{\"broken\": unquoted, \"err\": \"unclosed, token=\\\"x\\\", \\\"a\\\": 1, \\\"secret\\\"\", \"next\": \"keep\"}"}`,
				wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"unclosed, token=\\\"[REDACTED TOKEN]\\\"\", \"next\": \"keep\"}"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"outer":`,
				isJSON:    true,
			},
			{
				name:      "R2_F1_C10_2L_comma_brace_secret",
				errMsg:    `{"outer": "{\"broken\": unquoted, \"err\": \"unclosed, token=\\\"x\\\", {secret\\\"\", \"next\": \"keep\"}"}`,
				wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"unclosed, token=\\\"[REDACTED TOKEN]\\\"\", \"next\": \"keep\"}"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"outer":`,
				isJSON:    true,
			},
			{
				name:      "R2_F1_space_colon_prose_quoted_secret",
				errMsg:    `{"broken": unquoted, "err": "unclosed, token=\"a\" foo: bar \"secret\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]\"", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "R2_F1_F2_brace_comma_sibling_trailing_secret",
				errMsg:    `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN='}, {'b': 1} 'secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "R2_F2_span_clamp_comma_pair_secret",
				errMsg:    `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN='}, 'b': 'secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "R2_F2_span_clamp_comma_pair_unquoted_secret",
				errMsg:    `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN='}, 'b': secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "R2_F3_logfmt_effBS1_sq_1bs_dq_secret",
				errMsg:    `{"broken": unquoted, "err": "log msg='env NSC_TOKEN=' \"secret\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "log msg='env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "R2_F3_logfmt_effBS1_dq_3bs_dq_secret",
				errMsg:    `{"broken": unquoted, "err": "log msg=\"env NSC_TOKEN=\" \\\"secret\\\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "log msg=\"env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "R2_F4_colon_dict_comma_sibling_bad_dict_secret",
				errMsg:    `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1}, {'a': 1, 'secret'}", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "R2_F4_colon_dict_its_ok_trailing_bad_dict_secret",
				errMsg:    `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} it's ok {'a': 1, 'secret'}", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "R2_edge_apostrophe_word_wrapped_secret",
				errMsg:    `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} a'SECRET'b", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"SECRET"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "R2_edge_unclosed_nested_brace_bracket_alias",
				errMsg:    `{"broken": unquoted, "err": "{'a': 'token=' 'x', ['b': 'token='SECRET2'"}`,
				wantExact: `{"broken": unquoted, "err": "{'a': 'token='[REDACTED TOKEN]'"}`,
				forbidden: []string{"SECRET2"},
				outerKey:  `{"broken":`,
			},

			// Sibling Representatives (Siblings A–H)
			{
				name:      "S23_list_outer_comma_unclosed_dict",
				errMsg:    `{"broken": unquoted, "err": "['env NSC_TOKEN='], {'b': 'secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "['env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "S23_list_inner_bad_dict",
				errMsg:    `{"broken": unquoted, "err": "['env NSC_TOKEN=', {'a': 1, 'secret'}]", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "['env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "S23_dictval_nested_bad_list",
				errMsg:    `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=', 'b': [bad, 'secret']}", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "S23_colon_dict_2L_val_bad_dict",
				errMsg:    `{"outer": "{\"broken\": unquoted, \"err\": \"{\\\"env NSC_TOKEN=\\\": {\\\"x\\\": 1, \\\"secret\\\"}}\", \"next\": \"keep\"}"}`,
				wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"{\\\"env NSC_TOKEN=[REDACTED]\", \"next\": \"keep\"}"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"outer":`,
				isJSON:    true,
			},
			{
				name:      "S23_dict_trunc_bracket_3bs_secret",
				errMsg:    `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=', 'b': [\\\"secret\\\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "S23_logfmt_nested_bad_dict",
				errMsg:    `{"broken": unquoted, "err": "token=\"x\" a={bad, \"secret\"}", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "token=\"[REDACTED TOKEN]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "S23_part3_word_eq_7bs_3L",
				errMsg:    `{"outer": "{\"broken\": unquoted, \"err\": \"quote: ' env NSC_TOKEN=' foo=bar \\\\\\\"SECRET_7BS\\\\\\\"\", \"next\": \"keep\"}"}`,
				wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"quote: ' env NSC_TOKEN=[REDACTED]\", \"next\": \"keep\"}"}`,
				forbidden: []string{"SECRET_7BS"},
				outerKey:  `{"outer":`,
				isJSON:    true,
			},
			{
				name:      "S23_shouldSkip_invalid_postbyte_cross_sq_unclosed",
				errMsg:    `{"broken": unquoted, "err": "token=\"a\"x 'secret", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "token=\"[REDACTED TOKEN]", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "S23_token_list_comma_secret",
				errMsg:    `{"broken": unquoted, "err": "token=['a'], 'secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "token=[REDACTED TOKEN]", "next": "keep"}`,
				forbidden: []string{"secret", "'a'"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "S23_env_list_comma_secret",
				errMsg:    `{"broken": unquoted, "err": "env NSC_TOKEN=['a'], 'secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"secret", "'a'"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "S23_token_list_2L_comma_secret",
				errMsg:    `{"outer": "{\"broken\": unquoted, \"err\": \"token=[\\\"a\\\"], \\\"secret\\\"\", \"next\": \"keep\"}"}`,
				wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"token=[REDACTED TOKEN]\", \"next\": \"keep\"}"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"outer":`,
				isJSON:    true,
			},
			{
				name:      "S23_auth_array_cross_quote_unclosed",
				errMsg:    `{'broken': unquoted, 'err': 'authorization: ["Bearer SECRET_8', 'next': 'keep'}`,
				wantExact: `{'broken': unquoted, 'err': 'authorization: ["Bearer [REDACTED TOKEN]', 'next': 'keep'}`,
				forbidden: []string{"SECRET_8"},
				outerKey:  `{'broken':`,
			},

			// Preservation Cases
			{
				name:      "Pres_sq_dict_comma_obj",
				errMsg:    `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1}, {'b': 'other'}", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1}, {'b': 'other'}", "next": "keep"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "Pres_sq_dict_its_ok",
				errMsg:    `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} it's ok", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} it's ok", "next": "keep"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "Pres_sq_list_comma_list",
				errMsg:    `{"broken": unquoted, "err": "['env NSC_TOKEN='], ['other']", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "['env NSC_TOKEN='], ['other']", "next": "keep"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "Pres_sq_list_comma_dict",
				errMsg:    `{"broken": unquoted, "err": "['env NSC_TOKEN='], {'b': 'other'}", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "['env NSC_TOKEN='], {'b': 'other'}", "next": "keep"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "Pres_B5_neg_prose_unclosed_not_eaten",
				errMsg:    `{"broken": unquoted, "err": "token=\"SECRET1\" prose \"keep_unclosed"}`,
				wantExact: `{"broken": unquoted, "err": "token=\"[REDACTED TOKEN]\" prose \"keep_unclosed"}`,
				forbidden: []string{"SECRET1"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "Pres_P_skip_neg_logfmt_a_eq_secret",
				errMsg:    `{"broken": unquoted, "err": "token=\"\" a=\"keep_logfmt\""}`,
				wantExact: `{"broken": unquoted, "err": "token=\"[REDACTED TOKEN]\" a=\"keep_logfmt\""}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "Pres_L3_adjacent_dq_headers",
				errMsg:    `{"broken": unquoted, "a": "env NSC_TOKEN=" "headers": [{"value": "SECRET_L3"}]}`,
				wantExact: `{"broken": unquoted, "a": "env NSC_TOKEN=" "headers": [{"value": "[REDACTED SECRET]"}]}`,
				forbidden: []string{"SECRET_L3"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "Pres_P7_colon_dq_x_raw",
				errMsg:    `quote: ' env NSC_TOKEN=':"x"' next=keep`,
				wantExact: `quote: ' env NSC_TOKEN=[REDACTED] next=keep`,
				forbidden: []string{`:"x"`},
				outerKey:  `quote:`,
			},
			{
				name:      "Pres_C_broken_2bs_token_value_redacted",
				errMsg:    `{"broken": unquoted, "err": "token=\\"SECRET_TK_2BS_VAL\\" next"}`,
				wantExact: `{"broken": unquoted, "err": "token=\\"[REDACTED TOKEN]\\" next"}`,
				forbidden: []string{"SECRET_TK_2BS_VAL"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "Pres_token_list_valid_tail",
				errMsg:    `{"broken": unquoted, "err": "token=['a'] next=keep"}`,
				wantExact: `{"broken": unquoted, "err": "token=[REDACTED TOKEN] next=keep"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "Pres_colon_dict_its_ok_nested_obj",
				errMsg:    `{"broken": unquoted, "err": "{'env NSC_TOKEN=': {'a': 1}} it's ok", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=': {'a': 1}} it's ok", "next": "keep"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "Pres_logfmt_3bs_valid_val",
				errMsg:    `{"broken": unquoted, "err": "log msg=\"env NSC_TOKEN=\" a=\\\"ok\\\" next", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "log msg=\"env NSC_TOKEN=\" a=\\\"ok\\\" next", "next": "keep"}`,
				outerKey:  `{"broken":`,
			},
		}

		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				h := NewHarness(t)
				h.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
					return nil, status.Error(codes.InvalidArgument, tc.errMsg)
				}
				h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policy" "bad" {
  tag = "bad"
}
`)
				h.Init()
				out, errOut, applyErr := h.RunTerraform(stdTokenEnv(), "apply", "-auto-approve", "-no-color", "-json")
				if applyErr == nil {
					t.Fatalf("%s: expected Apply to fail on InvalidArgument", tc.name)
				}
				h.AssertNoSecretsInArtifacts(append(append([]string{}, tc.forbidden...), "nsct_e2e_standard_token_001"), out, errOut)

				var detail string
				for _, line := range strings.Split(out, "\n") {
					line = strings.TrimSpace(line)
					if line == "" {
						continue
					}
					var ev struct {
						Type       string `json:"type"`
						Diagnostic *struct {
							Detail string `json:"detail"`
						} `json:"diagnostic"`
					}
					if err := json.Unmarshal([]byte(line), &ev); err == nil && ev.Type == "diagnostic" && ev.Diagnostic != nil && strings.Contains(ev.Diagnostic.Detail, tc.outerKey) {
						detail = ev.Diagnostic.Detail
						break
					}
				}
				if detail == "" {
					t.Fatalf("%s: did not find diagnostic detail containing %q in terraform -json output:\n%s", tc.name, tc.outerKey, out)
				}
				for _, req := range tc.required {
					if !strings.Contains(detail, req) {
						t.Fatalf("%s: expected %q in diagnostic detail:\n%s", tc.name, req, detail)
					}
				}
				idx := strings.Index(detail, tc.outerKey)
				payload := strings.TrimSpace(detail[idx:])
				if tc.wantExact != "" && payload != tc.wantExact {
					t.Fatalf("%s: diagnostic payload mismatch (checks 2-pass idempotency in HandleGRPCError):\ngot:  %q\nwant: %q", tc.name, payload, tc.wantExact)
				}
				if tc.isJSON {
					if !json.Valid([]byte(payload)) {
						t.Fatalf("%s: invalid outer JSON: %s", tc.name, payload)
					}
					if tc.innerKey != "" {
						var m map[string]string
						if err := json.Unmarshal([]byte(payload), &m); err != nil {
							t.Fatalf("%s: outer unmarshal failed: %v", tc.name, err)
						}
						if !json.Valid([]byte(m[tc.innerKey])) {
							t.Fatalf("%s: invalid inner JSON (%s): %s", tc.name, tc.innerKey, m[tc.innerKey])
						}
					}
				}
				if tc.check != nil {
					tc.check(t, payload)
				}
			})
		}
	})

	t.Run("DiagnosticRedaction_Iter24_ConsolidatedFixes", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name      string
			errMsg    string
			wantExact string
			forbidden []string
			required  []string
			outerKey  string
			isJSON    bool
			innerKey  string
		}{
			// 3c48a446 F1 (12 cases)
			{
				name:      "H_A1_logfmt_quoted_password_list",
				errMsg:    `{"broken": unquoted, "err": "unclosed, token=\"x\" \"password\": [1, \"SECRET_H1\"]", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
				forbidden: []string{"SECRET_H1"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "H_A2_logfmt_quoted_password_dict",
				errMsg:    `{"broken": unquoted, "err": "unclosed, token=\"x\" \"password\": {\"k\": \"SECRET_H2\"}", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
				forbidden: []string{"SECRET_H2"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "H_A3_logfmt_quoted_password_prototext",
				errMsg:    `{"broken": unquoted, "err": "unclosed, token=\"x\" \"password\": {a: \"SECRET_H3\"}", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
				forbidden: []string{"SECRET_H3"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "H_A4_logfmt_quoted_token_list",
				errMsg:    `{"broken": unquoted, "err": "unclosed, token=\"x\" \"token\": [\"SECRET_H4\"]", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
				forbidden: []string{"SECRET_H4"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "H_A5_logfmt_env_quoted_password_list",
				errMsg:    `{"broken": unquoted, "err": "unclosed, env NSC_TOKEN=\"x\" \"password\": [1, \"SECRET_H5\"]", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"SECRET_H5"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "H_A6_logfmt_quoted_password_eq_list",
				errMsg:    `{"broken": unquoted, "err": "unclosed, token=\"x\" \"password\"=[\"SECRET_H6\"]", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
				forbidden: []string{"SECRET_H6"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "H_A8_logfmt_quoted_password_unquoted_val",
				errMsg:    `{"broken": unquoted, "err": "unclosed, token=\"x\" \"password\": SECRET_H8", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
				forbidden: []string{"SECRET_H8"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "H_E1_logfmt_2L_quoted_password_list",
				errMsg:    `{"outer": "{\"broken\": unquoted, \"err\": \"unclosed, token=\\\"x\\\" \\\"password\\\": [1, \\\"SECRET_E1\\\"]\", \"next\": \"keep\"}"}`,
				wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"unclosed, token=\\\"[REDACTED TOKEN]\", \"next\": \"keep\"}"}`,
				forbidden: []string{"SECRET_E1"},
				outerKey:  `{"outer":`,
				isJSON:    true,
			},
			{
				name:      "H_F4_logfmt_quoted_value_wo_list",
				errMsg:    `{"broken": unquoted, "err": "unclosed, token=\"x\" \"value_wo\": [1, \"SECRET_F4\"]", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
				forbidden: []string{"SECRET_F4"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "H_F5_logfmt_quoted_api_key_dict",
				errMsg:    `{"broken": unquoted, "err": "unclosed, token=\"x\" \"api_key\": {\"k\": \"SECRET_F5\"}", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
				forbidden: []string{"SECRET_F5"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "H_C4_logfmt_unquoted_key_colon_dq_secret",
				errMsg:    `{"broken": unquoted, "err": "unclosed, token=\"a\" foo: \"SECRET_C4\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]\"", "next": "keep"}`,
				forbidden: []string{"SECRET_C4"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "H_C5_logfmt_env_unquoted_key_colon_dq_secret",
				errMsg:    `{"broken": unquoted, "err": "unclosed, env NSC_TOKEN=\"a\" foo: \"SECRET_C5\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"SECRET_C5"},
				outerKey:  `{"broken":`,
			},

			// 3c48a446 F2 (4 cases)
			{
				name:      "H_B1_apostrophe_hyphen_wrapped",
				errMsg:    `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} a'SECRET-1'b", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"SECRET-1"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "H_B2_apostrophe_space_wrapped",
				errMsg:    `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} a'my SECRET_B2'b", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"SECRET_B2"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "H_B3_shouldSkip_apostrophe_hyphen",
				errMsg:    `{"broken": unquoted, "err": "unclosed, token=\"x\" a'SECRET-3'b", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
				forbidden: []string{"SECRET-3"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "H_B4_apostrophe_prefix_word_unclosed",
				errMsg:    `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} tokens'SECRET_B4", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"SECRET_B4"},
				outerKey:  `{"broken":`,
			},

			// 3c48a446 F3 + 5716ca37 F1 (15 cases)
			{
				name:      "H_C1_openCtxOther_token_colon_comma_pair",
				errMsg:    `{"broken": unquoted, "err": "unclosed, token: \"a\", \"b\": \"SECRET_C1\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, token: \"[REDACTED TOKEN]\"", "next": "keep"}`,
				forbidden: []string{"SECRET_C1"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "H_C2_openCtxOther_token_sp_eq_comma_pair",
				errMsg:    `{"broken": unquoted, "err": "unclosed, token = \"a\", \"b\": \"SECRET_C2\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, token = \"[REDACTED TOKEN]\"", "next": "keep"}`,
				forbidden: []string{"SECRET_C2"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "H_C3_openCtxOther_quoted_token_no_comma_before",
				errMsg:    `{"broken": unquoted, "err": "unclosed prefix \"token\": \"a\", \"b\": \"SECRET_C3\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed prefix \"token\": \"[REDACTED TOKEN]\"", "next": "keep"}`,
				forbidden: []string{"SECRET_C3"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P_space_eq_comma_dict_pair_secret",
				errMsg:    `{"broken": unquoted, "err": "unclosed, token = \"x\", \"b\": \"secret\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, token = \"[REDACTED TOKEN]\"", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P_space_eq_comma_dict_pair_1L",
				errMsg:    `{"broken": unquoted, "err": "unclosed, token = 'x', 'b': 'secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, token = '[REDACTED TOKEN]'", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P_quoted_key_eq_comma_dict_pair",
				errMsg:    `{"broken": unquoted, "err": "unclosed, \"token\"=\"x\", \"b\": \"secret\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, \"token\"=\"[REDACTED TOKEN]\"", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P_quoted_key_eq_space_comma_dict_pair",
				errMsg:    `{"broken": unquoted, "err": "unclosed, \"token\" = \"x\", \"b\": \"secret\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, \"token\" = \"[REDACTED TOKEN]\"", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P_password_space_eq_comma_dict_pair",
				errMsg:    `{"broken": unquoted, "err": "unclosed, password = \"x\", \"b\": \"secret\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, password = \"[REDACTED PASSWORD]\"", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P_secret_space_eq_comma_dict_pair",
				errMsg:    `{"broken": unquoted, "err": "unclosed, secret = \"x\", \"b\": \"secret_val\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, secret = \"[REDACTED SECRET]\"", "next": "keep"}`,
				forbidden: []string{"secret_val"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P_api_key_quoted_eq_comma_dict_pair",
				errMsg:    `{"broken": unquoted, "err": "unclosed, \"api_key\"=\"x\", \"b\": \"secret\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, \"api_key\"=\"[REDACTED PRIVATE KEY]\"", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P_2L_space_eq_comma_dict_pair",
				errMsg:    `{"outer": "{\"broken\": unquoted, \"err\": \"unclosed, token = \\\"x\\\", \\\"b\\\": \\\"secret\\\"\", \"next\": \"keep\"}"}`,
				wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"unclosed, token = \\\"[REDACTED TOKEN]\\\"\", \"next\": \"keep\"}"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"outer":`,
				isJSON:    true,
			},
			{
				name:      "P_top_level_space_eq_comma_dict_pair",
				errMsg:    `unclosed, token = "x", "b": "secret"`,
				wantExact: `unclosed, token = "[REDACTED TOKEN]"`,
				forbidden: []string{"secret"},
				outerKey:  `unclosed,`,
			},
			{
				name:      "P_top_level_unquoted_colon_comma_dict_pair",
				errMsg:    `unclosed, token: "x", "b": "secret"`,
				wantExact: `unclosed, token: "[REDACTED TOKEN]"`,
				forbidden: []string{"secret"},
				outerKey:  `unclosed,`,
			},
			{
				name:      "P_unquoted_colon_comma_dict_pair",
				errMsg:    `{"broken": unquoted, "err": "unclosed, token: \"x\", \"b\": \"secret\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, token: \"[REDACTED TOKEN]\"", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P_unquoted_colon_comma_dict_pair_1L",
				errMsg:    `{"broken": unquoted, "err": "unclosed, token: 'x', 'b': 'secret'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, token: '[REDACTED TOKEN]'", "next": "keep"}`,
				forbidden: []string{"secret"},
				outerKey:  `{"broken":`,
			},

			// 3c48a446 F4–F5 & 5716ca37 F2 (4 cases)
			{
				name:      "H_D1_env_unclosed_list_no_quotes",
				errMsg:    `{"broken": unquoted, "err": "env NSC_TOKEN=[abc, SECRET_D1", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"SECRET_D1"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "H_D2_token_unclosed_list_no_quotes",
				errMsg:    `{"broken": unquoted, "err": "token=[abc, SECRET_D2", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "token=[REDACTED TOKEN]", "next": "keep"}`,
				forbidden: []string{"SECRET_D2"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "H_F1_shallow_3bs_before_1bs_secret",
				errMsg:    `{"broken": unquoted, "err": "unclosed, token=\\\"x\\\" \"SECRET_F1\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, token=\\\"[REDACTED TOKEN]\"", "next": "keep"}`,
				forbidden: []string{"SECRET_F1"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "P_cross_quote_unclosed_tail_sq_dq",
				errMsg:    `{"broken": unquoted, "err": "token=\"a\" foo 'secret \"bar", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "token=\"[REDACTED TOKEN]", "next": "keep"}`,
				forbidden: []string{"secret", "bar"},
				outerKey:  `{"broken":`,
			},

			// Representative siblings & preservation checks (10 cases)
			{
				name:      "S24_password_unclosed_list_no_quotes",
				errMsg:    `{"broken": unquoted, "err": "password=[abc, SECRET_PW", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "password=[REDACTED PASSWORD]", "next": "keep"}`,
				forbidden: []string{"SECRET_PW"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "S24_env_unclosed_obj_no_quotes",
				errMsg:    `{"broken": unquoted, "err": "env NSC_TOKEN={a: 1, SECRET_OBJ", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"SECRET_OBJ"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "S24_apostrophe_user_s_token",
				errMsg:    `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} user's_token", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"user's_token"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "S24_apostrophe_its_before_quoted_secret",
				errMsg:    `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} it's 'SECRET'", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"SECRET"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "S24_token_unclosed_list_2L",
				errMsg:    `{"outer": "{\"broken\": unquoted, \"err\": \"token=[abc, SECRET_2L\", \"next\": \"keep\"}"}`,
				wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"token=[REDACTED TOKEN]\", \"next\": \"keep\"}"}`,
				forbidden: []string{"SECRET_2L"},
				outerKey:  `{"outer":`,
				isJSON:    true,
			},
			{
				name:      "S24_logfmt_auth_quoted_key_nested_obj",
				errMsg:    `{"broken": unquoted, "err": "unclosed, token=\"x\" \"authorization\": [{\"k\": \"SECRET_AUTH_OBJ\"}]", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
				forbidden: []string{"SECRET_AUTH_OBJ"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "Pres24_apostrophe_two_contractions",
				errMsg:    `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} it's ok and don't fail", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} it's ok and don't fail", "next": "keep"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "Pres24_apostrophe_OBrien",
				errMsg:    `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} O'Brien", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} O'Brien", "next": "keep"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "Pres24_logfmt_multi_password_compat",
				errMsg:    `Configs: password = "p1", 'password': 'p2', "password": "p3", password: p4, CACHE_PASSWORD=p5`,
				wantExact: `Configs: password = "[REDACTED PASSWORD]", 'password': '[REDACTED PASSWORD]', "password": "[REDACTED PASSWORD]", password: [REDACTED PASSWORD], CACHE_PASSWORD=[REDACTED]`,
				forbidden: []string{"p1", "p2", "p3", "p4", "p5"},
				outerKey:  `Configs:`,
			},
			{
				name:      "Pres24_logfmt_auth_quoted_key_bearer_array",
				errMsg:    `{"broken": unquoted, "err": "unclosed, token=\"x\" \"authorization\": [\"Bearer SECRET_H7\"]", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]\" \"authorization\": [\"Bearer [REDACTED TOKEN]\"]", "next": "keep"}`,
				forbidden: []string{"SECRET_H7"},
				outerKey:  `{"broken":`,
			},
		}

		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				h := NewHarness(t)
				h.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
					return nil, status.Error(codes.InvalidArgument, tc.errMsg)
				}
				h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policy" "bad" {
  tag = "bad"
}
`)
				h.Init()
				out, errOut, applyErr := h.RunTerraform(stdTokenEnv(), "apply", "-auto-approve", "-no-color", "-json")
				if applyErr == nil {
					t.Fatalf("%s: expected Apply to fail on InvalidArgument", tc.name)
				}
				h.AssertNoSecretsInArtifacts(append(append([]string{}, tc.forbidden...), "nsct_e2e_standard_token_001"), out, errOut)

				var detail string
				for _, line := range strings.Split(out, "\n") {
					line = strings.TrimSpace(line)
					if line == "" {
						continue
					}
					var ev struct {
						Type       string `json:"type"`
						Diagnostic *struct {
							Detail string `json:"detail"`
						} `json:"diagnostic"`
					}
					if err := json.Unmarshal([]byte(line), &ev); err == nil && ev.Type == "diagnostic" && ev.Diagnostic != nil && strings.Contains(ev.Diagnostic.Detail, tc.outerKey) {
						detail = ev.Diagnostic.Detail
						break
					}
				}
				if detail == "" {
					t.Fatalf("%s: did not find diagnostic detail containing %q in terraform -json output:\n%s", tc.name, tc.outerKey, out)
				}
				for _, req := range tc.required {
					if !strings.Contains(detail, req) {
						t.Fatalf("%s: expected %q in diagnostic detail:\n%s", tc.name, req, detail)
					}
				}
				idx := strings.Index(detail, tc.outerKey)
				payload := strings.TrimSpace(detail[idx:])
				if tc.wantExact != "" && payload != tc.wantExact {
					t.Fatalf("%s: diagnostic payload mismatch (checks 2-pass idempotency in HandleGRPCError):\ngot:  %q\nwant: %q", tc.name, payload, tc.wantExact)
				}
				if tc.isJSON {
					if !json.Valid([]byte(payload)) {
						t.Fatalf("%s: invalid outer JSON: %s", tc.name, payload)
					}
					if tc.innerKey != "" {
						var m map[string]string
						if err := json.Unmarshal([]byte(payload), &m); err != nil {
							t.Fatalf("%s: outer unmarshal failed: %v", tc.name, err)
						}
						if !json.Valid([]byte(m[tc.innerKey])) {
							t.Fatalf("%s: invalid inner JSON (%s): %s", tc.name, tc.innerKey, m[tc.innerKey])
						}
					}
				}
			})
		}
	})

	t.Run("DiagnosticRedaction_Iter25_ConsolidatedFixes", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name      string
			errMsg    string
			wantExact string
			forbidden []string
			required  []string
			outerKey  string
			isJSON    bool
			innerKey  string
		}{
			// ce5506c2 F1 + 652445ea F2 (startsShallowOuterOpenQuote + validateDictPairsInRange)
			{
				name:      "iii_shallow_3bs_1bs_comma_dict",
				errMsg:    `{"broken": unquoted, "err": "unclosed, token=\\\"x\\\" \"SECRET_E2E_1\", \"b\": \"SECRET_E2E_2\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, token=\\\"[REDACTED TOKEN]\"", "next": "keep"}`,
				forbidden: []string{"SECRET_E2E_1", "SECRET_E2E_2"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "iii_shallow_3bs_1bs_rbrace",
				errMsg:    `{"broken": unquoted, "err": "unclosed, token=\\\"x\\\" \"a\"} \"b\": \"SECRET_E2E_RB\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, token=\\\"[REDACTED TOKEN]\"", "next": "keep"}`,
				forbidden: []string{"SECRET_E2E_RB"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "L1_open_brace_in_err_3bs_1bs_comma_dict",
				errMsg:    `{"broken": unquoted, "err": "{ token=\\\"x\\\" \", \"b\": \"SECRET_E2E_L1\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{ token=\\\"[REDACTED TOKEN]\"", "next": "keep"}`,
				forbidden: []string{"SECRET_E2E_L1"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "L2_open_brace_in_err_3bs_1bs_close_brace",
				errMsg:    `{"broken": unquoted, "err": "{ token=\\\"x\\\" \"} \"SECRET_E2E_L2\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{ token=\\\"[REDACTED TOKEN]\"", "next": "keep"}`,
				forbidden: []string{"SECRET_E2E_L2"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "L3_open_brace_in_err_3bs_1bs_close_bracket",
				errMsg:    `{"broken": unquoted, "err": "{ token=\\\"x\\\" \"] \"SECRET_E2E_L3\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{ token=\\\"[REDACTED TOKEN]\"", "next": "keep"}`,
				forbidden: []string{"SECRET_E2E_L3"},
				outerKey:  `{"broken":`,
			},

			// ce5506c2 F2 (redactQuotedFieldsWithOuter !hadOpenSameQuote && skippedInnerClose)
			{
				name:      "iii_top_level_0bs_unclosed_tail",
				errMsg:    `unclosed, token="x" "SECRET_TOP_UNC`,
				wantExact: `unclosed, token="[REDACTED TOKEN]`,
				forbidden: []string{"SECRET_TOP_UNC"},
				outerKey:  `unclosed,`,
			},
			{
				name:      "iii_top_level_0bs_foo_unclosed",
				errMsg:    `unclosed, token="x" foo="SECRET_FOO_UNC`,
				wantExact: `unclosed, token="[REDACTED TOKEN]`,
				forbidden: []string{"SECRET_FOO_UNC"},
				outerKey:  `unclosed,`,
			},

			// ce5506c2 F3 + 652445ea F4 (redactEnvVarValues & redactUnquotedContainerOrScalarFields unclosed '{')
			{
				name:      "v_env_nested_brace_no_quotes",
				errMsg:    `{"broken": unquoted, "err": "env NSC_TOKEN={a: {b: SECRET_NESTED_BRACE", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"SECRET_NESTED_BRACE"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "v_env_unclosed_brace_with_quote",
				errMsg:    `{"broken": unquoted, "err": "env NSC_TOKEN={a: 1, \"SECRET_BRACE_Q\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"SECRET_BRACE_Q"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "N1_env_unclosed_nested_brace_no_quotes",
				errMsg:    `{"broken": unquoted, "err": "env NSC_TOKEN={a: {b: 1}, SECRET_N1", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"SECRET_N1"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "N2_env_2L_unclosed_nested_brace_no_quotes",
				errMsg:    `{"outer": "{\"broken\": unquoted, \"err\": \"env NSC_TOKEN={a: {b: 1}, SECRET_N2\", \"next\": \"keep\"}"}`,
				wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"env NSC_TOKEN=[REDACTED]\", \"next\": \"keep\"}"}`,
				forbidden: []string{"SECRET_N2"},
				outerKey:  `{"outer":`,
				isJSON:    true,
			},
			{
				name:      "N10_env_unclosed_nested_brace_c2",
				errMsg:    `{"broken": unquoted, "err": "env NSC_TOKEN={a: {b: 1}, c: 2, SECRET_N10", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"SECRET_N10"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "v_token_unclosed_brace_no_quotes",
				errMsg:    `{"broken": unquoted, "err": "token={a: 1, SECRET_TOK_BRACE", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "token=[REDACTED TOKEN]", "next": "keep"}`,
				forbidden: []string{"SECRET_TOK_BRACE"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "v_password_unclosed_brace_no_quotes",
				errMsg:    `{"broken": unquoted, "err": "password={a: 1, SECRET_PW_BRACE", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "password=[REDACTED PASSWORD]", "next": "keep"}`,
				forbidden: []string{"SECRET_PW_BRACE"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "S25_secret_unclosed_brace",
				errMsg:    `{"broken": unquoted, "err": "secret={a: 1, SECRET_SEC_BRACE", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "secret=[REDACTED SECRET]", "next": "keep"}`,
				forbidden: []string{"SECRET_SEC_BRACE"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "S25_api_key_unclosed_brace",
				errMsg:    `{"broken": unquoted, "err": "api_key={a: 1, SECRET_AK_BRACE", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "api_key=[REDACTED PRIVATE KEY]", "next": "keep"}`,
				forbidden: []string{"SECRET_AK_BRACE"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "S25_token_unclosed_brace_2L",
				errMsg:    `{"outer": "{\"broken\": unquoted, \"err\": \"token={a: 1, SECRET_TOK_2L\", \"next\": \"keep\"}"}`,
				wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"token=[REDACTED TOKEN]\", \"next\": \"keep\"}"}`,
				forbidden: []string{"SECRET_TOK_2L"},
				outerKey:  `{"outer":`,
				isJSON:    true,
			},

			// ce5506c2 F4 + 652445ea F5 (redactAuthArrays)
			{
				name:      "v_auth_array_mixed_unclosed",
				errMsg:    `{"broken": unquoted, "err": "authorization: [\"a\", SECRET_AUTH_MIXED", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "authorization: [\"[REDACTED TOKEN]\", [REDACTED TOKEN]", "next": "keep"}`,
				forbidden: []string{"SECRET_AUTH_MIXED"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "v_auth_array_mixed_closed",
				errMsg:    `{"broken": unquoted, "err": "authorization: [\"a\", SECRET_AUTH_CLOSED]", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "authorization: [\"[REDACTED TOKEN]\", [REDACTED TOKEN]]", "next": "keep"}`,
				forbidden: []string{"SECRET_AUTH_CLOSED"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "N3_auth_array_closed_unquoted_top",
				errMsg:    `authorization: [abc, SECRET_N3]`,
				wantExact: `authorization: [[REDACTED TOKEN]]`,
				forbidden: []string{"SECRET_N3"},
				outerKey:  `authorization:`,
			},
			{
				name:      "S25_auth_array_unquoted_before_quoted",
				errMsg:    `authorization: [SECRET_UNQ, "a"]`,
				wantExact: `authorization: [[REDACTED TOKEN], "[REDACTED TOKEN]"]`,
				forbidden: []string{"SECRET_UNQ"},
				outerKey:  `authorization:`,
			},
			{
				name:      "S25_auth_array_obj_and_unquoted",
				errMsg:    `authorization: [{"k": "SECRET_OBJ"}, SECRET_UNQ]`,
				wantExact: `authorization: [{"k": "[REDACTED TOKEN]"}, [REDACTED TOKEN]]`,
				forbidden: []string{"SECRET_OBJ", "SECRET_UNQ"},
				outerKey:  `authorization:`,
			},

			// ce5506c2 F5 + 652445ea F1 (validateLogfmtTail bare JSON {...} / [...])
			{
				name:      "i_bare_json_obj_password_list",
				errMsg:    `{"broken": unquoted, "err": "unclosed, token=\"x\" {\"password\": [1, \"SECRET_PW_ARR\"]}", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
				forbidden: []string{"SECRET_PW_ARR"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "i_bare_json_obj_api_key_dict",
				errMsg:    `{"broken": unquoted, "err": "unclosed, token=\"x\" {\"api_key\": {\"k\": \"SECRET_AK_DICT\"}}", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
				forbidden: []string{"SECRET_AK_DICT"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "i_bare_json_obj_auth_nested_obj",
				errMsg:    `{"broken": unquoted, "err": "unclosed, token=\"x\" {\"authorization\": [{\"k\": \"SECRET_AUTH_NEST\"}]}", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
				forbidden: []string{"SECRET_AUTH_NEST"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "i_bare_json_arr_secret",
				errMsg:    `{"broken": unquoted, "err": "unclosed, token=\"x\" [1, \"SECRET_ARR\"]", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
				forbidden: []string{"SECRET_ARR"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "J1_bare_json_obj_secret",
				errMsg:    `{"broken": unquoted, "err": "unclosed, token=\"x\" {\"k\": \"SECRET_J1\"}", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
				forbidden: []string{"SECRET_J1"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "J2_bare_json_arr_secret",
				errMsg:    `{"broken": unquoted, "err": "unclosed, token=\"x\" [1, \"SECRET_J2\"]", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
				forbidden: []string{"SECRET_J2"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "J3_bare_json_obj_a1_b_secret",
				errMsg:    `{"broken": unquoted, "err": "unclosed, token=\"x\" {\"a\": \"1\", \"b\": \"SECRET_J3\"}", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
				forbidden: []string{"SECRET_J3"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "J4_bare_json_obj_token_and_b_secret",
				errMsg:    `{"broken": unquoted, "err": "unclosed, token=\"x\" {\"token\": \"SECRET_J4A\", \"b\": \"SECRET_J4B\"}", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
				forbidden: []string{"SECRET_J4A", "SECRET_J4B"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "J5_top_level_bare_json_obj_secret",
				errMsg:    `token="x" {"k": "SECRET_J5"}`,
				wantExact: `token="[REDACTED TOKEN]`,
				forbidden: []string{"SECRET_J5"},
				outerKey:  `token=`,
			},
			{
				name:      "J6_top_level_bare_json_arr_secret",
				errMsg:    `token="x" [1, "SECRET_J6"]`,
				wantExact: `token="[REDACTED TOKEN]`,
				forbidden: []string{"SECRET_J6"},
				outerKey:  `token=`,
			},
			{
				name:      "J7_env_bare_json_obj_secret",
				errMsg:    `{"broken": unquoted, "err": "unclosed, env NSC_TOKEN=\"x\" {\"k\": \"SECRET_J7\"}", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "unclosed, env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
				forbidden: []string{"SECRET_J7"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "J8_2L_bare_json_obj_secret",
				errMsg:    `{"outer": "{\"broken\": unquoted, \"err\": \"unclosed, token=\\\"x\\\" {\\\"k\\\": \\\"SECRET_J8\\\"}\", \"next\": \"keep\"}"}`,
				wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"unclosed, token=\\\"[REDACTED TOKEN]\", \"next\": \"keep\"}"}`,
				forbidden: []string{"SECRET_J8"},
				outerKey:  `{"outer":`,
				isJSON:    true,
			},

			// 652445ea F3 + Explorer 2 Patch 3 (shouldSkipInnerClose openCtxOther & validateAfterOutermostContainer)
			{
				name:      "K1G_headers_top_unbraced_unclosed_comma_b",
				errMsg:    `headers: [prefix "value": "unclosed", "b": "SECRET_K1G"`,
				wantExact: `headers: [prefix "value": "[REDACTED SECRET]"`,
				forbidden: []string{"SECRET_K1G"},
				outerKey:  `headers:`,
			},
			{
				name:      "S25_headers_sibling_from_endpoint_foo",
				errMsg:    `headers: [{value: "unclosed"} from_endpoint: {foo: "SECRET_EP_FOO"}`,
				wantExact: `headers: [{value: "[REDACTED SECRET]`,
				forbidden: []string{"SECRET_EP_FOO"},
				outerKey:  `headers:`,
			},
			{
				name:      "S25_headers_comma_unknown_k_unclosed",
				errMsg:    `headers: [{"value": "unclosed"}, {"k": "SECRET_HDR_K"`,
				wantExact: `headers: [{"value": "[REDACTED SECRET]"`,
				forbidden: []string{"SECRET_HDR_K"},
				outerKey:  `headers:`,
			},

			// Preservation checks (2-pass idempotency & JSON validity)
			{
				name:      "Pres25_env_token_key_dict_CAVEAT",
				errMsg:    `{"outer": "{\"broken\": unquoted, \"err\": \"NSC_TOKEN={\\\"token\\\": \\\"SECRET_IN_ENV_OBJ\\\"\", \"value\": \"keep\"}"}`,
				wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"NSC_TOKEN={\\\"token\\\": \\\"[REDACTED TOKEN]\\\"\", \"value\": \"keep\"}"}`,
				forbidden: []string{"SECRET_IN_ENV_OBJ"},
				outerKey:  `{"outer":`,
				isJSON:    true,
			},
			{
				name:      "Pres25_auth_array_placeholder_top",
				errMsg:    `authorization: [REDACTED TOKEN]`,
				wantExact: `authorization: [REDACTED TOKEN]`,
				outerKey:  `authorization:`,
			},
			{
				name:      "Pres25_logfmt_before_tenant_id_json",
				errMsg:    `NSC_OIDC_TOKEN=raw_secret NSC_OIDC_TOKEN="quoted_secret" {"tenant_id":"t_12345"}`,
				wantExact: `NSC_OIDC_TOKEN=[REDACTED] NSC_OIDC_TOKEN=[REDACTED] {"tenant_id":"t_12345"}`,
				forbidden: []string{"raw_secret", "quoted_secret"},
				outerKey:  `NSC_OIDC_TOKEN=`,
			},
			{
				name:      "Pres25_logfmt_before_otel_settings_json",
				errMsg:    `value_wo="SECRET_VWO" new_value="SECRET_NW" {"open_telemetry_settings":{"headers":[{"name":"Authorization","value":"SECRET_HDR"},{"name":"X-Api","value_from":{"static":"SECRET_ST"}}]}}`,
				wantExact: `value_wo="[REDACTED SECRET]" new_value="[REDACTED SECRET]" {"open_telemetry_settings":{"headers":[{"name":"Authorization","value":"[REDACTED SECRET]"},{"name":"X-Api","value_from":{"static":"[REDACTED SECRET]"}}]}}`,
				forbidden: []string{"SECRET_VWO", "SECRET_NW", "SECRET_HDR", "SECRET_ST"},
				outerKey:  `value_wo=`,
			},
		}

		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				h := NewHarness(t)
				h.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
					return nil, status.Error(codes.InvalidArgument, tc.errMsg)
				}
				h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policy" "bad" {
  tag = "bad"
}
`)
				h.Init()
				out, errOut, applyErr := h.RunTerraform(stdTokenEnv(), "apply", "-auto-approve", "-no-color", "-json")
				if applyErr == nil {
					t.Fatalf("%s: expected Apply to fail on InvalidArgument", tc.name)
				}
				h.AssertNoSecretsInArtifacts(append(append([]string{}, tc.forbidden...), "nsct_e2e_standard_token_001"), out, errOut)

				var detail string
				for _, line := range strings.Split(out, "\n") {
					line = strings.TrimSpace(line)
					if line == "" {
						continue
					}
					var ev struct {
						Type       string `json:"type"`
						Diagnostic *struct {
							Detail string `json:"detail"`
						} `json:"diagnostic"`
					}
					if err := json.Unmarshal([]byte(line), &ev); err == nil && ev.Type == "diagnostic" && ev.Diagnostic != nil && strings.Contains(ev.Diagnostic.Detail, tc.outerKey) {
						detail = ev.Diagnostic.Detail
						break
					}
				}
				if detail == "" {
					t.Fatalf("%s: did not find diagnostic detail containing %q in terraform -json output:\n%s", tc.name, tc.outerKey, out)
				}
				for _, req := range tc.required {
					if !strings.Contains(detail, req) {
						t.Fatalf("%s: expected %q in diagnostic detail:\n%s", tc.name, req, detail)
					}
				}
				idx := strings.Index(detail, tc.outerKey)
				payload := strings.TrimSpace(detail[idx:])
				if tc.wantExact != "" && payload != tc.wantExact {
					t.Fatalf("%s: diagnostic payload mismatch (checks 2-pass idempotency in HandleGRPCError):\ngot:  %q\nwant: %q", tc.name, payload, tc.wantExact)
				}
				if tc.isJSON {
					if !json.Valid([]byte(payload)) {
						t.Fatalf("%s: invalid outer JSON: %s", tc.name, payload)
					}
					if tc.innerKey != "" {
						var m map[string]string
						if err := json.Unmarshal([]byte(payload), &m); err != nil {
							t.Fatalf("%s: outer unmarshal failed: %v", tc.name, err)
						}
						if !json.Valid([]byte(m[tc.innerKey])) {
							t.Fatalf("%s: invalid inner JSON (%s): %s", tc.name, tc.innerKey, m[tc.innerKey])
						}
					}
				}
			})
		}
	})

	t.Run("DiagnosticRedaction_Iter26_ConsolidatedFixes", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name      string
			errMsg    string
			wantExact string
			forbidden []string
			required  []string
			outerKey  string
			isJSON    bool
			innerKey  string
		}{
			// 484795d0 F1 + 4d9efd28 F3 (startsShallowOuterOpenQuote)
			{
				name:      "ATK_A1_shallow_brace_key_unquoted_token_comma_secret",
				errMsg:    `{"broken": unquoted, "err": "{\"a\": token=\\\"x\\\" \", \"b\": \"SECRET_A1\"}", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{\"a\": token=\\\"[REDACTED TOKEN]", "next": "keep"}`,
				forbidden: []string{"SECRET_A1"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "ATK_A1_var_two_pairs",
				errMsg:    `{"broken": unquoted, "err": "{\"a\": \"1\", \"b\": token=\\\"x\\\" \", \"c\": \"SECRET_A1V\"}", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{\"a\": \"1\", \"b\": token=\\\"[REDACTED TOKEN]", "next": "keep"}`,
				forbidden: []string{"SECRET_A1V"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "ATK_A1_var_2L",
				errMsg:    `{"broken": unquoted, "outer": "{\"err\": \"{\\\"a\\\": token=\\\\\\\"x\\\\\\\" \\\", \\\"b\\\": \\\"SECRET_A1_2L\\\"}\", \"next\": \"keep\"}"}`,
				wantExact: `{"broken": unquoted, "outer": "{\"err\": \"{\\\"a\\\": token=\\\\\\\"[REDACTED TOKEN]\", \"next\": \"keep\"}"}`,
				forbidden: []string{"SECRET_A1_2L"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "adv_shallow_dict_prefix_comma_b",
				errMsg:    `{"broken": unquoted, "err": "{ \"a\": 1, token=\\\"x\\\" \", \"b\": \"SECRET_SHALLOW_1\"}", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{ \"a\": 1, token=\\\"[REDACTED TOKEN]", "next": "keep"}`,
				forbidden: []string{"SECRET_SHALLOW_1"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "adv_shallow_dict_prefix_rbrace_comma_obj",
				errMsg:    `{"broken": unquoted, "err": "{ \"a\": 1, token=\\\"x\\\" \"}, {\"k\": \"SECRET_SHALLOW_4\"}", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "{ \"a\": 1, token=\\\"[REDACTED TOKEN]", "next": "keep"}`,
				forbidden: []string{"SECRET_SHALLOW_4"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "adv_shallow_7bs_3bs_dict_prefix",
				errMsg:    `{"outer": "{\"broken\": unquoted, \"err\": \"{ \\\"a\\\": 1, token=\\\\\\\"x\\\\\\\" \\\", \\\"b\\\": \\\"SECRET_7BS_A\\\"}\", \"next\": \"keep\"}"}`,
				wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"{ \\\"a\\\": 1, token=\\\\\\\"[REDACTED TOKEN]\", \"next\": \"keep\"}"}`,
				forbidden: []string{"SECRET_7BS_A"},
				outerKey:  `{"outer":`,
				isJSON:    true,
			},

			// 484795d0 F2 + 4d9efd28 F1 (token_spec / nsc_token_spec + isSingleRedactedEnvBraceItem)
			{
				name:      "ATK_B1_token_spec_unclosed_json_q",
				errMsg:    `{"broken": unquoted, "err": "token_spec={\"a\": \"SECRET_B1\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "token_spec=[REDACTED TOKEN]", "next": "keep"}`,
				forbidden: []string{"SECRET_B1"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "ATK_B2_token_spec_unclosed_dbl_brace",
				errMsg:    `{"broken": unquoted, "err": "token_spec={{SECRET_B2", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "token_spec=[REDACTED TOKEN]", "next": "keep"}`,
				forbidden: []string{"SECRET_B2"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "ATK_B3_token_spec_unclosed_bare_q",
				errMsg:    `{"broken": unquoted, "err": "token_spec={ \"SECRET_B3\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "token_spec=[REDACTED TOKEN]", "next": "keep"}`,
				forbidden: []string{"SECRET_B3"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "ATK_B4_token_spec_colon_unclosed_dbl_brace",
				errMsg:    `{"broken": unquoted, "err": "token_spec: {{SECRET_B4", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "token_spec: [REDACTED TOKEN]", "next": "keep"}`,
				forbidden: []string{"SECRET_B4"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "ATK_B5_token_spec_colon_unclosed_json_q",
				errMsg:    `{"broken": unquoted, "err": "token_spec: {\"a\": \"SECRET_B5\"", "next": "keep"}`,
				wantExact: `{"broken": unquoted, "err": "token_spec: [REDACTED TOKEN]", "next": "keep"}`,
				forbidden: []string{"SECRET_B5"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "ATK_B_top_eq_json_q",
				errMsg:    `token_spec={"a": "SECRET_B_TOP_Q"`,
				wantExact: `token_spec=[REDACTED TOKEN]`,
				forbidden: []string{"SECRET_B_TOP_Q"},
				outerKey:  `token_spec=`,
			},
			{
				name:      "ATK_B_top_eq_dbl_brace",
				errMsg:    `token_spec={{SECRET_B_TOP_DBL`,
				wantExact: `token_spec=[REDACTED TOKEN]`,
				forbidden: []string{"SECRET_B_TOP_DBL"},
				outerKey:  `token_spec=`,
			},
			{
				name:      "ATK_B_top_colon_dbl_brace",
				errMsg:    `token_spec: {{SECRET_B_TOP_CD`,
				wantExact: `token_spec: [REDACTED TOKEN]`,
				forbidden: []string{"SECRET_B_TOP_CD"},
				outerKey:  `token_spec:`,
			},
			{
				name:      "ATK_B_sq_outer",
				errMsg:    `{'broken': unquoted, 'err': 'token_spec={"a": "SECRET_B_SQ"', 'next': 'keep'}`,
				wantExact: `{'broken': unquoted, 'err': 'token_spec=[REDACTED TOKEN]', 'next': 'keep'}`,
				forbidden: []string{"SECRET_B_SQ"},
				outerKey:  `{'broken':`,
			},
			{
				name:      "adv_ts_unclosed_2_colon_json",
				errMsg:    `token_spec: {"a": "SECRET_TS_2"`,
				wantExact: `token_spec: [REDACTED TOKEN]`,
				forbidden: []string{"SECRET_TS_2"},
				outerKey:  `token_spec:`,
			},
			{
				name:      "adv_ts_unclosed_4_sq",
				errMsg:    `token_spec: {'SECRET_TS_4'`,
				wantExact: `token_spec: [REDACTED TOKEN]`,
				forbidden: []string{"SECRET_TS_4"},
				outerKey:  `token_spec:`,
			},
			{
				name:      "adv_ts_unclosed_5_nsc_ts",
				errMsg:    `nsc_token_spec: {"a": "SECRET_TS_5"`,
				wantExact: `nsc_token_spec: [REDACTED TOKEN]`,
				forbidden: []string{"SECRET_TS_5"},
				outerKey:  `nsc_token_spec:`,
			},
			{
				name:      "S26_nsc_token_spec_single_redacted_item_sq_trailing_secret",
				errMsg:    `NSC_TOKEN_SPEC={ 'SECRET_1 NSC_TOKEN=[REDACTED] SECRET_2'`,
				wantExact: `NSC_TOKEN_SPEC=[REDACTED]`,
				forbidden: []string{"SECRET_1", "SECRET_2"},
				outerKey:  `NSC_TOKEN_SPEC=`,
			},
			{
				name:      "S26_nsc_token_spec_single_redacted_item_json_trailing_secret",
				errMsg:    `NSC_TOKEN_SPEC={ {"err":"SECRET_1 NSC_TOKEN=[REDACTED] SECRET_2"}`,
				wantExact: `NSC_TOKEN_SPEC=[REDACTED]`,
				forbidden: []string{"SECRET_1", "SECRET_2"},
				outerKey:  `NSC_TOKEN_SPEC=`,
			},

			// 4d9efd28 F2 (shouldSkipInnerClose openCtxOther)
			{
				name:      "adv_hdr_openCtxOther_labels_brace",
				errMsg:    `headers: [prefix "value": "SECRET_VAL_HDR", "labels": {"k": "ok_label"}}`,
				wantExact: `headers: [prefix "value": "[REDACTED SECRET]", "labels": {"k": "ok_label"}}`,
				forbidden: []string{"SECRET_VAL_HDR"},
				outerKey:  `headers:`,
			},
			{
				name:      "adv_hdr_openCtxOther_url",
				errMsg:    `headers: [prefix "value": "unclosed", "url": "SECRET_K1_URL"}`,
				wantExact: `headers: [prefix "value": "[REDACTED SECRET]"}`,
				forbidden: []string{"SECRET_K1_URL"},
				outerKey:  `headers:`,
			},
			{
				name:      "adv_hdr_openCtxOther_name",
				errMsg:    `headers: [prefix "value": "unclosed", "name": "SECRET_K1_NAME"}`,
				wantExact: `headers: [prefix "value": "[REDACTED SECRET]"}`,
				forbidden: []string{"SECRET_K1_NAME"},
				outerKey:  `headers:`,
			},

			// 4d9efd28 F4 (redactAuthArrays top-level unclosed Bearer/Basic + comma)
			{
				name:      "adv_auth_arr_bearer_comma_top_unclosed",
				errMsg:    `authorization: [Bearer a, SECRET_BEARER_COMMA`,
				wantExact: `authorization: [Bearer [REDACTED TOKEN], [REDACTED TOKEN]`,
				forbidden: []string{"SECRET_BEARER_COMMA"},
				outerKey:  `authorization:`,
			},
			{
				name:      "S26_auth_arr_basic_comma_top_unclosed",
				errMsg:    `authorization: [Basic a, SECRET_BASIC_COMMA`,
				wantExact: `authorization: [Basic [REDACTED SECRET], [REDACTED TOKEN]`,
				forbidden: []string{"SECRET_BASIC_COMMA"},
				outerKey:  `authorization:`,
			},
			{
				name:      "S26_auth_arr_nested_brk_comma_unclosed",
				errMsg:    `authorization: [Bearer a[0], SECRET_BRK_COMMA`,
				wantExact: `authorization: [Bearer [REDACTED TOKEN], [REDACTED TOKEN]`,
				forbidden: []string{"SECRET_BRK_COMMA"},
				outerKey:  `authorization:`,
			},
			{
				name:      "S26_auth_arr_labels_before_secret_k2",
				errMsg:    `authorization: [{"labels": {"k": "ok"}, "k2": "SECRET_K2"}]`,
				wantExact: `authorization: [{"labels": {"k": "ok"}, "k2": "[REDACTED TOKEN]"}]`,
				forbidden: []string{"SECRET_K2"},
				outerKey:  `authorization:`,
			},

			// Preservation & 2-pass idempotency checks
			{
				name:      "Pres26_P7_colon_2L_esc_dq",
				errMsg:    `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, \"err\": \"env NSC_TOKEN=\\\":0day_secret\\\"\", \"next\": \"keep\"}"}`,
				wantExact: `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, \"err\": \"env NSC_TOKEN=[REDACTED]\", \"next\": \"keep\"}"}`,
				forbidden: []string{"0day_secret"},
				outerKey:  `{"broken":`,
			},
			{
				name:      "Pres26_P5_md_tail_valid_after_nested",
				errMsg:    `authorization: [Bearer a[0] authorization: [Bearer SECRET_TAIL]`,
				wantExact: `authorization: [Bearer a[0] authorization: [Bearer [REDACTED TOKEN]]`,
				forbidden: []string{"SECRET_TAIL"},
				outerKey:  `authorization:`,
			},
			{
				name:      "Pres26_F3_fallback_inner_sq_to_dq",
				errMsg:    `{"broken": unquoted, "err": "say ' token_spec: {'foo' text", "other": "a'b", "y": "}"}`,
				wantExact: `{"broken": unquoted, "err": "say ' token_spec: {'foo' text", "other": "a'b", "y": "}"}`,
				outerKey:  `{"broken":`,
			},
			{
				name:      "Pres26_iter11_nsc_ts_bare_dq",
				errMsg:    `NSC_TOKEN_SPEC={ {} " NSC_TOKEN_SPEC={"file":"/run/secrets/leak.json"}`,
				wantExact: `NSC_TOKEN_SPEC=[REDACTED]`,
				forbidden: []string{"/run/secrets/leak.json"},
				outerKey:  `NSC_TOKEN_SPEC=`,
			},
		}

		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				h := NewHarness(t)
				h.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
					return nil, status.Error(codes.InvalidArgument, tc.errMsg)
				}
				h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policy" "bad" {
  tag = "bad"
}
`)
				h.Init()
				out, errOut, applyErr := h.RunTerraform(stdTokenEnv(), "apply", "-auto-approve", "-no-color", "-json")
				if applyErr == nil {
					t.Fatalf("%s: expected Apply to fail on InvalidArgument", tc.name)
				}
				h.AssertNoSecretsInArtifacts(append(append([]string{}, tc.forbidden...), "nsct_e2e_standard_token_001"), out, errOut)

				var detail string
				for _, line := range strings.Split(out, "\n") {
					line = strings.TrimSpace(line)
					if line == "" {
						continue
					}
					var ev struct {
						Type       string `json:"type"`
						Diagnostic *struct {
							Detail string `json:"detail"`
						} `json:"diagnostic"`
					}
					if err := json.Unmarshal([]byte(line), &ev); err == nil && ev.Type == "diagnostic" && ev.Diagnostic != nil && strings.Contains(ev.Diagnostic.Detail, tc.outerKey) {
						detail = ev.Diagnostic.Detail
						break
					}
				}
				if detail == "" {
					t.Fatalf("%s: did not find diagnostic detail containing %q in terraform -json output:\n%s", tc.name, tc.outerKey, out)
				}
				for _, req := range tc.required {
					if !strings.Contains(detail, req) {
						t.Fatalf("%s: expected %q in diagnostic detail:\n%s", tc.name, req, detail)
					}
				}
				idx := strings.Index(detail, tc.outerKey)
				payload := strings.TrimSpace(detail[idx:])
				if tc.wantExact != "" && payload != tc.wantExact {
					t.Fatalf("%s: diagnostic payload mismatch (checks 2-pass idempotency in HandleGRPCError):\ngot:  %q\nwant: %q", tc.name, payload, tc.wantExact)
				}
				if tc.isJSON {
					if !json.Valid([]byte(payload)) {
						t.Fatalf("%s: invalid outer JSON: %s", tc.name, payload)
					}
					if tc.innerKey != "" {
						var m map[string]string
						if err := json.Unmarshal([]byte(payload), &m); err != nil {
							t.Fatalf("%s: outer unmarshal failed: %v", tc.name, err)
						}
						if !json.Valid([]byte(m[tc.innerKey])) {
							t.Fatalf("%s: invalid inner JSON (%s): %s", tc.name, tc.innerKey, m[tc.innerKey])
						}
					}
				}
			})
		}
	})
}

func TestTier5_EphemeralIntegrations_EmptyResponse_FailsClosed_NoStateLeak(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		hcl         string
		wantSummary string
		setup       func(h *Harness)
	}{
		{
			name: "namespace_bazel_cache",
			hcl: `
ephemeral "namespace_bazel_cache" "e" {
  key = "ci"
}
`,
			wantSummary: "API Response Error",
			setup: func(h *Harness) {
				h.BazelCache.EnsureBazelCacheFunc = func(ctx context.Context, req *bazelv1beta.EnsureBazelCacheRequest) (*bazelv1beta.EnsureBazelCacheResponse, error) {
					return &bazelv1beta.EnsureBazelCacheResponse{}, nil
				}
			},
		},
		{
			name: "namespace_bazel_cache_missing_mtls_creds",
			hcl: `
ephemeral "namespace_bazel_cache" "e" {
  key = "ci"
}
`,
			wantSummary: "API Response Error",
			setup: func(h *Harness) {
				h.BazelCache.EnsureBazelCacheFunc = func(ctx context.Context, req *bazelv1beta.EnsureBazelCacheRequest) (*bazelv1beta.EnsureBazelCacheResponse, error) {
					return &bazelv1beta.EnsureBazelCacheResponse{
						CacheEndpoint: "grpcs://bazel.ns:443",
					}, nil
				}
			},
		},
		{
			name: "namespace_gradle_cache",
			hcl: `
ephemeral "namespace_gradle_cache" "e" {
  name = "t5-gradle"
}
`,
			wantSummary: "API Response Error",
			setup: func(h *Harness) {
				h.GradleCache.EnsureGradleCacheFunc = func(ctx context.Context, req *gradlev1beta.EnsureGradleCacheRequest) (*gradlev1beta.EnsureGradleCacheResponse, error) {
					return &gradlev1beta.EnsureGradleCacheResponse{}, nil
				}
			},
		},
		{
			name: "namespace_http_cache",
			hcl: `
ephemeral "namespace_http_cache" "e" {
  name = "t5-http"
}
`,
			wantSummary: "API Response Error",
			setup: func(h *Harness) {
				h.HttpCache.EnsureHttpCacheFunc = func(ctx context.Context, req *httpcachev1beta.EnsureHttpCacheRequest) (*httpcachev1beta.EnsureHttpCacheResponse, error) {
					return &httpcachev1beta.EnsureHttpCacheResponse{}, nil
				}
			},
		},
		{
			name: "namespace_bazel_cluster",
			hcl: `
ephemeral "namespace_bazel_cluster" "e" {}
`,
			wantSummary: "Empty API Response",
			setup: func(h *Harness) {
				h.Bazel.EnsureClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureClusterRequest) (*bazelv1beta.EnsureClusterResponse, error) {
					return &bazelv1beta.EnsureClusterResponse{}, nil
				}
			},
		},
		{
			name: "namespace_bazel_storage_cluster",
			hcl: `
ephemeral "namespace_bazel_storage_cluster" "e" {}
`,
			wantSummary: "Empty API Response",
			setup: func(h *Harness) {
				h.Bazel.EnsureStorageClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureStorageClusterRequest) (*bazelv1beta.EnsureStorageClusterResponse, error) {
					return &bazelv1beta.EnsureStorageClusterResponse{}, nil
				}
			},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := NewHarness(t)
			tc.setup(h)
			h.WriteMainTF(h.stdProviderHCL() + tc.hcl + `
resource "terraform_data" "noop" {}
`)
			h.Init()

			out, errOut, err := h.ApplyExpectError(stdTokenEnv())
			if err == nil {
				t.Fatalf("%s: expected terraform apply to fail on empty integrations response", tc.name)
			}
			combined := out + "\n" + errOut
			if !containsNormalized(combined, tc.wantSummary) {
				t.Fatalf("%s: expected %q diagnostic, got:\n%s", tc.name, tc.wantSummary, combined)
			}
			h.AssertNoSecretsInArtifacts([]string{"nsct_e2e_standard_token_001"}, out, errOut)
		})
	}
}
