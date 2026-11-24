//go:build e2e

package e2e_test

import (
	"context"
	"fmt"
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
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/emptypb"
)

func TestTier3_VaultSecret_And_BuildkiteQueueSettings_FromSecretID(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)
	setupStatefulVaultMock(h)
	mu, current, updates := setupStatefulQueueMock(h, &buildkite.BuildkiteQueue{Id: "bkq_t3_1", QueueName: "otel", Cluster: "ci"})

	const otelSecret = "otel-bearer-secret-t3-001"
	h.WriteMainTF(h.stdProviderHCL() + `
variable "otel_secret" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "namespace_vault_secret" "otel_auth" {
  value_wo         = var.otel_secret
  value_wo_version = 1
  description      = "OTel collector auth"
}

resource "namespace_buildkite_queue_settings" "q" {
  queue_id = "bkq_t3_1"
  open_telemetry_settings = {
    otlp_endpoint = "https://otel.example.com:4317"
    headers = [
      {
        name = "Authorization"
        value_from = {
          from_secret_id = namespace_vault_secret.otel_auth.object_id
        }
      }
    ]
  }
}
`)

	env := append(stdTokenEnv(), "TF_VAR_otel_secret="+otelSecret)
	h.Init()
	applyOut, applyErr := h.Apply(env)
	h.AssertNoSecretsInArtifacts([]string{otelSecret}, applyOut, applyErr)
	h.AssertRPCNotCalled("/namespace.cloud.vault.v1beta.VaultService/DescribeObject")

	_, gotUpdates := snapshotQueueMock(mu, current, updates)
	if len(gotUpdates) != 1 || len(gotUpdates[0].GetSettings().GetOpenTelemetrySettings().GetHeaders()) == 0 || gotUpdates[0].GetSettings().GetOpenTelemetrySettings().GetHeaders()[0].GetValueFrom().GetFromSecretId() != "sec_e2e_1" {
		t.Fatalf("expected from_secret_id sec_e2e_1 in UpdateQueue, got %+v", gotUpdates)
	}
}

func TestTier3_EgressPolicy_And_BuildkiteQueueSettings_Tag(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)
	setupStatefulQueueMock(h, &buildkite.BuildkiteQueue{Id: "bkq_t3_2", QueueName: "egress-q", Cluster: "ci"})

	h.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
		return &networkv1beta.GetEgressPolicyResponse{
			Revision: 2,
			Policy: &networkv1beta.EgressPolicy{
				Tag:  "ci-strict",
				Spec: &networkv1beta.EgressPolicySpec{Mode: networkv1beta.EgressPolicySpec_BLOCK},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policy" "strict" {
  tag = "ci-strict"
}

resource "namespace_buildkite_queue_settings" "q" {
  queue_id          = "bkq_t3_2"
  egress_policy_tag = data.namespace_egress_policy.strict.tag
}

output "applied_tag" {
  value = namespace_buildkite_queue_settings.q.egress_policy_tag
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["applied_tag"].Value != "ci-strict" {
		t.Fatalf("expected ci-strict, got %v", outs["applied_tag"].Value)
	}
}

func TestTier3_EgressPolicies_And_BuildkiteQueue_Inventory(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.EgressPolicy.ListEgressPoliciesFunc = func(ctx context.Context, req *networkv1beta.ListEgressPoliciesRequest) (*networkv1beta.ListEgressPoliciesResponse, error) {
		return &networkv1beta.ListEgressPoliciesResponse{
			Policies: []*networkv1beta.ListEgressPoliciesResponse_EgressPolicyEntry{
				{Revision: 1, Policy: &networkv1beta.EgressPolicy{Tag: "locked", Spec: &networkv1beta.EgressPolicySpec{Mode: networkv1beta.EgressPolicySpec_BLOCK}}},
			},
		}, nil
	}
	h.Queue.GetQueueFunc = func(ctx context.Context, req *buildkite.GetQueueRequest) (*buildkite.QueueResponse, error) {
		return &buildkite.QueueResponse{
			Queue: &buildkite.BuildkiteQueue{
				Id:       req.GetQueueId(),
				Settings: &buildkite.QueueSettings{EgressPolicyTag: "locked"},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policies" "all" {}
data "namespace_buildkite_queue" "q" {
  queue_id = "bkq_inv_1"
}

output "matches" {
  value = contains([for p in data.namespace_egress_policies.all.policies : p.tag], data.namespace_buildkite_queue.q.settings.egress_policy_tag)
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["matches"].Value != true {
		t.Fatalf("expected queue egress policy tag to match policy list, got %v", outs["matches"].Value)
	}
}

func TestTier3_BuildkiteQueueSettings_And_QueueDataSource_RoundTrip(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)
	setupStatefulQueueMock(h, &buildkite.BuildkiteQueue{Id: "bkq_rt_1", QueueName: "rt", Cluster: "prod"})

	h.WriteMainTF(h.stdProviderHCL() + `
resource "namespace_buildkite_queue_settings" "q" {
  queue_id          = "bkq_rt_1"
  egress_policy_tag = "rt-policy"
}

data "namespace_buildkite_queue" "verify" {
  queue_id   = namespace_buildkite_queue_settings.q.queue_id
  depends_on = [namespace_buildkite_queue_settings.q]
}

output "verified_tag" {
  value = data.namespace_buildkite_queue.verify.settings.egress_policy_tag
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["verified_tag"].Value != "rt-policy" {
		t.Fatalf("expected rt-policy, got %v", outs["verified_tag"].Value)
	}
}

func TestTier3_BuildkiteQueueSettings_And_QueuesDataSource_FleetView(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)
	mu, current, _ := setupStatefulQueueMock(h, &buildkite.BuildkiteQueue{Id: "bkq_fleet_1", QueueName: "fleet-1", Cluster: "ci"})

	h.Queue.ListQueuesFunc = func(ctx context.Context, req *buildkite.ListQueuesRequest) (*buildkite.ListQueuesResponse, error) {
		mu.Lock()
		defer mu.Unlock()
		return &buildkite.ListQueuesResponse{Queues: []*buildkite.BuildkiteQueue{proto.Clone(current).(*buildkite.BuildkiteQueue)}}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
resource "namespace_buildkite_queue_settings" "q" {
  queue_id          = "bkq_fleet_1"
  egress_policy_tag = "fleet-policy"
}

data "namespace_buildkite_queues" "all" {
  depends_on = [namespace_buildkite_queue_settings.q]
}

output "fleet_tag" {
  value = data.namespace_buildkite_queues.all.queues[0].settings.egress_policy_tag
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["fleet_tag"].Value != "fleet-policy" {
		t.Fatalf("expected fleet-policy, got %v", outs["fleet_tag"].Value)
	}
}

func TestTier3_ProviderOIDCAuth_And_TenantClientCertificate(t *testing.T) {
	t.Parallel()
	h := NewSplitHarness(t)
	writeCertConsumerModule(h)

	oidcJWT := makeTestJWT("t3-oidc-cert", time.Now().Add(10*time.Minute))
	exchanged := "nsct_t3_oidc_for_cert"
	pubPEM := generatePublicKeyPEM(t, "ec")
	certPEM := generateTestCertPEM(t, "t3-oidc-cert")

	h.Token.IssueTenantTokenWithOIDCFunc = func(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
		return &iamv1beta.IssueTenantTokenResponse{BearerToken: exchanged}, nil
	}
	h.Tenant.ExchangeTenantTokenForClientCertFunc = func(ctx context.Context, req *iamv1beta.ExchangeTenantTokenForClientCertRequest) (*iamv1beta.ExchangeTenantTokenForClientCertResponse, error) {
		return &iamv1beta.ExchangeTenantTokenForClientCertResponse{ClientCertificatePem: certPEM}, nil
	}

	h.WriteMainTF(tfHeader() + fmt.Sprintf(`
provider "namespace" {
  global_endpoint  = %q
  iam_endpoint     = %q
  compute_endpoint = %q
}

ephemeral "namespace_tenant_client_certificate" "c" {
  public_key_pem = %q
}

module "consumer" {
  source   = "./modules/cert_consumer"
  cert_pem = ephemeral.namespace_tenant_client_certificate.c.client_certificate_pem
}
`, h.GlobalURL(), h.IAMURL(), h.ComputeURL(), pubPEM))

	env := []string{"NSC_OIDC_TOKEN=" + oidcJWT, "NSC_TENANT_ID=t_oidc_cert"}
	h.Init()
	applyOut, applyErr := h.Apply(env)
	h.AssertNoSecretsInArtifacts([]string{oidcJWT, exchanged, certPEM}, applyOut, applyErr)
	h.AssertRPCCalledOnEndpoint("iam", "/namespace.cloud.iam.v1beta.TokenService/IssueTenantTokenWithOIDC")
	h.AssertRPCCalledOnEndpoint("iam", "/namespace.cloud.iam.v1beta.TenantService/ExchangeTenantTokenForClientCert")
}

func TestTier3_ProviderOIDCAuth_And_VaultSecretResource(t *testing.T) {
	t.Parallel()
	h := NewSplitHarness(t)
	setupStatefulVaultMock(h)

	oidcJWT := makeTestJWT("t3-oidc-vault", time.Now().Add(10*time.Minute))
	exchanged := "nsct_t3_oidc_vault"
	secretVal := fmt.Sprintf("t3-vault-wo-%s", "secret")

	h.Token.IssueTenantTokenWithOIDCFunc = func(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
		return &iamv1beta.IssueTenantTokenResponse{BearerToken: exchanged}, nil
	}

	h.WriteMainTF(tfHeader() + fmt.Sprintf(`
variable "secret_val" {
  type      = string
  sensitive = true
  ephemeral = true
}

provider "namespace" {
  global_endpoint = %q
  iam_endpoint    = %q
}

resource "namespace_vault_secret" "s" {
  value_wo         = var.secret_val
  value_wo_version = 1
}
`, h.GlobalURL(), h.IAMURL()))

	env := []string{"NSC_OIDC_TOKEN=" + oidcJWT, "NSC_TENANT_ID=t_oidc_vault", "TF_VAR_secret_val=" + secretVal}
	h.Init()
	applyOut, applyErr := h.Apply(env)
	h.AssertNoSecretsInArtifacts([]string{oidcJWT, exchanged, secretVal}, applyOut, applyErr)
	h.AssertRPCNotCalled("/namespace.cloud.vault.v1beta.VaultService/DescribeObject")
	h.AssertRPCCalledOnEndpoint("iam", "/namespace.cloud.iam.v1beta.TokenService/IssueTenantTokenWithOIDC")
	h.AssertRPCCalledOnEndpoint("global", "/namespace.cloud.vault.v1beta.VaultService/CreateObject")
}

func TestTier3_ProviderOIDCAuth_And_EgressPolicies(t *testing.T) {
	t.Parallel()
	h := NewSplitHarness(t)

	oidcJWT := makeTestJWT("t3-oidc-egress", time.Now().Add(10*time.Minute))
	exchanged := "nsct_t3_oidc_egress"

	h.Token.IssueTenantTokenWithOIDCFunc = func(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
		return &iamv1beta.IssueTenantTokenResponse{BearerToken: exchanged}, nil
	}
	h.EgressPolicy.ListEgressPoliciesFunc = func(ctx context.Context, req *networkv1beta.ListEgressPoliciesRequest) (*networkv1beta.ListEgressPoliciesResponse, error) {
		return &networkv1beta.ListEgressPoliciesResponse{
			Policies: []*networkv1beta.ListEgressPoliciesResponse_EgressPolicyEntry{
				{Revision: 1, Policy: &networkv1beta.EgressPolicy{Tag: "default", Spec: &networkv1beta.EgressPolicySpec{Mode: networkv1beta.EgressPolicySpec_ALLOW_ALL}}},
			},
		}, nil
	}

	h.WriteMainTF(tfHeader() + fmt.Sprintf(`
provider "namespace" {
  global_endpoint = %q
  iam_endpoint    = %q
}

data "namespace_egress_policies" "all" {}

output "count" {
  value = length(data.namespace_egress_policies.all.policies)
}
`, h.GlobalURL(), h.IAMURL()))

	env := []string{"NSC_OIDC_TOKEN=" + oidcJWT, "NSC_TENANT_ID=t_oidc_egress"}
	h.Init()
	h.Apply(env)
	h.AssertNoSecretsInArtifacts([]string{oidcJWT, exchanged})
	h.AssertRPCCalledOnEndpoint("global", "/namespace.cloud.network.v1beta.EgressPolicyService/ListEgressPolicies")
}

func TestTier3_ProviderOIDCAuth_And_ComputeConcurrency(t *testing.T) {
	t.Parallel()
	h := NewSplitHarness(t)

	oidcJWT := makeTestJWT("t3-oidc-compute", time.Now().Add(10*time.Minute))
	exchanged := "nsct_t3_oidc_compute"

	h.Token.IssueTenantTokenWithOIDCFunc = func(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
		return &iamv1beta.IssueTenantTokenResponse{BearerToken: exchanged}, nil
	}
	h.Usage.GetConcurrencyFunc = func(ctx context.Context, req *computev1beta.GetConcurrencyRequest) (*computev1beta.GetConcurrencyResponse, error) {
		return &computev1beta.GetConcurrencyResponse{
			Concurrency: []*computev1beta.PlatformConcurrency{{Name: "Linux"}},
		}, nil
	}

	h.WriteMainTF(tfHeader() + fmt.Sprintf(`
provider "namespace" {
  global_endpoint  = %q
  iam_endpoint     = %q
  compute_endpoint = %q
}

data "namespace_compute_concurrency" "c" {}

output "pool" {
  value = data.namespace_compute_concurrency.c.pools[0].name
}
`, h.GlobalURL(), h.IAMURL(), h.ComputeURL()))

	env := []string{"NSC_OIDC_TOKEN=" + oidcJWT, "NSC_TENANT_ID=t_oidc_comp"}
	h.Init()
	h.Apply(env)
	h.AssertNoSecretsInArtifacts([]string{oidcJWT, exchanged})
	h.AssertRPCCalledOnEndpoint("compute", "/namespace.cloud.compute.v1beta.UsageService/GetConcurrency")
}

func TestTier3_OIDCTenantToken_And_TenantGroups(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)
	writeTokenConsumerModule(h)

	const crossJWT = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ0MyJ9.sig"
	const issued = "nsct_t3_cross_tenant"

	h.Token.IssueTenantTokenWithOIDCFunc = func(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
		return &iamv1beta.IssueTenantTokenResponse{BearerToken: issued}, nil
	}
	h.Tenant.ListTenantGroupsFunc = func(ctx context.Context, req *iamv1beta.ListTenantGroupsRequest) (*iamv1beta.ListTenantGroupsResponse, error) {
		return &iamv1beta.ListTenantGroupsResponse{
			TenantGroups: []*iamv1beta.ListTenantGroupsResponse_TenantGroup{{Name: "partner-grp"}},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
variable "cross_oidc" {
  type      = string
  sensitive = true
  ephemeral = true
}

data "namespace_tenant_groups" "groups" {}

ephemeral "namespace_oidc_tenant_token" "tok" {
  tenant_id  = "tenant_b"
  oidc_token = var.cross_oidc
}

module "consumer" {
  source       = "./modules/tok_consumer"
  bearer_token = ephemeral.namespace_oidc_tenant_token.tok.bearer_token
}

output "group_name" {
  value = data.namespace_tenant_groups.groups.tenant_groups[0].name
}
`)

	env := append(stdTokenEnv(), "TF_VAR_cross_oidc="+crossJWT)
	h.Init()
	h.Apply(env)
	h.AssertNoSecretsInArtifacts([]string{crossJWT, issued})
	outs := h.OutputJSON(env)
	if outs["group_name"].Value != "partner-grp" {
		t.Fatalf("expected partner-grp, got %v", outs["group_name"].Value)
	}
}

func TestTier3_TenantClientCert_And_RevokableTokens(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)
	writeCertConsumerModule(h)

	pubPEM := generatePublicKeyPEM(t, "ec")
	certPEM := generateTestCertPEM(t, "t3-cert-tok")

	h.Tenant.ExchangeTenantTokenForClientCertFunc = func(ctx context.Context, req *iamv1beta.ExchangeTenantTokenForClientCertRequest) (*iamv1beta.ExchangeTenantTokenForClientCertResponse, error) {
		return &iamv1beta.ExchangeTenantTokenForClientCertResponse{ClientCertificatePem: certPEM}, nil
	}
	h.Token.ListRevokableTokensFunc = func(ctx context.Context, req *iamv1beta.ListRevokableTokensRequest) (*iamv1beta.ListRevokableTokensResponse, error) {
		return &iamv1beta.ListRevokableTokensResponse{
			Tokens: []*iamv1beta.RevokableToken{{TokenId: "tok_audit_1", Name: "audit", State: iamv1beta.RevokableToken_ACTIVE}},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + fmt.Sprintf(`
data "namespace_revokable_tokens" "audit" {}

ephemeral "namespace_tenant_client_certificate" "c" {
  public_key_pem = %q
}

module "consumer" {
  source   = "./modules/cert_consumer"
  cert_pem = ephemeral.namespace_tenant_client_certificate.c.client_certificate_pem
}

output "token_id" {
  value = data.namespace_revokable_tokens.audit.tokens[0].token_id
}
`, pubPEM))

	h.Init()
	h.Apply(stdTokenEnv())
	h.AssertNoSecretsInArtifacts([]string{certPEM})
	outs := h.OutputJSON(stdTokenEnv())
	if outs["token_id"].Value != "tok_audit_1" {
		t.Fatalf("expected tok_audit_1, got %v", outs["token_id"].Value)
	}
}

func TestTier3_EphemeralVaultSecret_And_VaultSecretResource(t *testing.T) {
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

	const secretVal = "t3-created-and-revealed-secret"
	h.WriteMainTF(h.stdProviderHCL() + `
variable "secret_val" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "namespace_vault_secret" "managed" {
  value_wo         = var.secret_val
  value_wo_version = 1
  revealable       = true
}

ephemeral "namespace_vault_secret" "revealed" {
  object_id = namespace_vault_secret.managed.object_id
}

module "consumer" {
  source     = "./modules/vault_consumer"
  secret_val = ephemeral.namespace_vault_secret.revealed.value
}
`)

	env := append(stdTokenEnv(), "TF_VAR_secret_val="+secretVal)
	h.Init()
	_, planErr, err := h.Plan(env)
	if err != nil {
		if !containsNormalized(planErr, "Unknown Ephemeral Resource Configuration") {
			t.Fatalf("unexpected plan error: %v\n%s", err, planErr)
		}
		h.Apply(env, "-target=namespace_vault_secret.managed")
	}
	applyOut, applyErr := h.Apply(env)
	h.AssertNoSecretsInArtifacts([]string{secretVal}, applyOut, applyErr)
	h.AssertRPCCalled("/namespace.cloud.vault.v1beta.VaultService/DescribeObject")
}

func TestTier3_VaultSecretResource_And_VaultSecretMetadata(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)
	setupStatefulVaultMock(h)

	const secretVal = "t3-metadata-boundary-secret"
	h.WriteMainTF(h.stdProviderHCL() + `
variable "secret_val" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "namespace_vault_secret" "s" {
  value_wo         = var.secret_val
  value_wo_version = 1
  description      = "Boundary check"
}

data "namespace_vault_secret_metadata" "m" {
  object_id  = namespace_vault_secret.s.object_id
  depends_on = [namespace_vault_secret.s]
}

output "meta_version" {
  value = data.namespace_vault_secret_metadata.m.version
}
`)

	env := append(stdTokenEnv(), "TF_VAR_secret_val="+secretVal)
	h.Init()
	_, planErr, err := h.Plan(env)
	if err != nil {
		if !containsNormalized(planErr, "Unknown Data Source Configuration") {
			t.Fatalf("unexpected plan error: %v\n%s", err, planErr)
		}
		h.Apply(env, "-target=namespace_vault_secret.s")
	}
	h.Apply(env)
	h.AssertRPCNotCalled("/namespace.cloud.vault.v1beta.VaultService/DescribeObject")
	h.AssertNoSecretsInArtifacts([]string{secretVal})
	outs := h.OutputJSON(env)
	if outs["meta_version"].Value != "v1" {
		t.Fatalf("expected v1, got %v", outs["meta_version"].Value)
	}
}

func TestTier3_VaultSecret_And_EgressPolicy_InjectFromSecretID(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)
	setupStatefulVaultMock(h)

	h.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
		return &networkv1beta.GetEgressPolicyResponse{
			Revision: 1,
			Policy: &networkv1beta.EgressPolicy{
				Tag: "api-inject",
				Spec: &networkv1beta.EgressPolicySpec{
					Mode:                 networkv1beta.EgressPolicySpec_BLOCK,
					DeepPacketInspection: true,
					Rules: []*networkv1beta.EgressPolicySpec_Rule{
						{
							Op:     networkv1beta.EgressPolicySpec_Rule_INJECT,
							Inject: &networkv1beta.EgressPolicySpec_InjectOpts{HeaderName: "Authorization", FromSecretId: "sec_e2e_1"},
						},
					},
				},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
variable "api_key" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "namespace_vault_secret" "api_key" {
  value_wo         = var.api_key
  value_wo_version = 1
}

data "namespace_egress_policy" "p" {
  tag = "api-inject"
}

output "linked" {
  value = data.namespace_egress_policy.p.spec.rules[0].inject.from_secret_id == namespace_vault_secret.api_key.object_id
}
`)

	env := append(stdTokenEnv(), "TF_VAR_api_key=t3-egress-inject-secret")
	h.Init()
	h.Apply(env)
	h.AssertRPCNotCalled("/namespace.cloud.vault.v1beta.VaultService/DescribeObject")
	h.AssertNoSecretsInArtifacts([]string{"t3-egress-inject-secret"})
	outs := h.OutputJSON(env)
	if outs["linked"].Value != true {
		t.Fatalf("expected linked=true, got %v", outs["linked"].Value)
	}
}

func TestTier3_BazelCluster_And_BazelStorageCluster(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.WriteFile("modules/bazel_pair/main.tf", `
variable "rbe_scheduler" {
  type      = string
  ephemeral = true
}
variable "cas_storage" {
  type      = string
  ephemeral = true
}
variable "expected_pair" {
  type = string
}
resource "terraform_data" "assert" {
  lifecycle {
    precondition {
      condition     = "${var.rbe_scheduler}+${var.cas_storage}" == var.expected_pair
      error_message = "bazel pair endpoints mismatch"
    }
  }
}
`)

	h.Bazel.EnsureClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureClusterRequest) (*bazelv1beta.EnsureClusterResponse, error) {
		return &bazelv1beta.EnsureClusterResponse{SchedulerEndpoint: "rbe.ns:443", StorageEndpoint: "cas.ns:443"}, nil
	}
	h.Bazel.EnsureStorageClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureStorageClusterRequest) (*bazelv1beta.EnsureStorageClusterResponse, error) {
		return &bazelv1beta.EnsureStorageClusterResponse{StorageEndpoint: "ro-cas.ns:443"}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
ephemeral "namespace_bazel_cluster" "rbe" {
  key = "ci"
}

ephemeral "namespace_bazel_storage_cluster" "ro_cas" {
  key         = "ci"
  access_mode = "BAZEL_STORAGE_ACCESS_MODE_READ_ONLY"
}

module "pair" {
  source        = "./modules/bazel_pair"
  rbe_scheduler = ephemeral.namespace_bazel_cluster.rbe.scheduler_endpoint
  cas_storage   = ephemeral.namespace_bazel_storage_cluster.ro_cas.storage_endpoint
  expected_pair = "rbe.ns:443+ro-cas.ns:443"
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	h.AssertRPCCalled("/namespace.cloud.integrations.bazel.v1beta.BazelService/EnsureCluster")
	h.AssertRPCCalled("/namespace.cloud.integrations.bazel.v1beta.BazelService/EnsureStorageCluster")
}

func TestTier3_BazelCluster_And_ProviderOIDCAuth(t *testing.T) {
	t.Parallel()
	h := NewSplitHarness(t)
	writeBazelClusterConsumerModule(h)

	oidcJWT := makeTestJWT("t3-oidc-bazel", time.Now().Add(10*time.Minute))
	exchanged := "nsct_t3_oidc_bazel"

	h.Token.IssueTenantTokenWithOIDCFunc = func(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
		return &iamv1beta.IssueTenantTokenResponse{BearerToken: exchanged}, nil
	}
	h.Bazel.EnsureClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureClusterRequest) (*bazelv1beta.EnsureClusterResponse, error) {
		return &bazelv1beta.EnsureClusterResponse{SchedulerEndpoint: "rbe-oidc.ns:443", StorageEndpoint: "cas-oidc.ns:443", RecommendedBazelJobs: 24}, nil
	}

	h.WriteMainTF(tfHeader() + fmt.Sprintf(`
provider "namespace" {
  global_endpoint = %q
  iam_endpoint    = %q
}

ephemeral "namespace_bazel_cluster" "rbe" {
  key = "oidc-rbe"
}

module "consumer" {
  source             = "./modules/bazel_consumer"
  scheduler_endpoint = ephemeral.namespace_bazel_cluster.rbe.scheduler_endpoint
  storage_endpoint   = ephemeral.namespace_bazel_cluster.rbe.storage_endpoint
  jobs               = ephemeral.namespace_bazel_cluster.rbe.recommended_bazel_jobs
  expected_summary   = "rbe-oidc.ns:443|cas-oidc.ns:443|24"
}
`, h.GlobalURL(), h.IAMURL()))

	env := []string{"NSC_OIDC_TOKEN=" + oidcJWT, "NSC_TENANT_ID=t_oidc_bazel"}
	h.Init()
	h.Apply(env)
	h.AssertNoSecretsInArtifacts([]string{oidcJWT, exchanged})
	h.AssertRPCCalledOnEndpoint("global", "/namespace.cloud.integrations.bazel.v1beta.BazelService/EnsureCluster")
}

func TestTier3_BazelStorageCluster_And_CacheVolumeSummaries(t *testing.T) {
	t.Parallel()
	h := NewSplitHarness(t)
	writeBazelStorageConsumerModule(h)

	h.Bazel.EnsureStorageClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureStorageClusterRequest) (*bazelv1beta.EnsureStorageClusterResponse, error) {
		return &bazelv1beta.EnsureStorageClusterResponse{StorageEndpoint: "cas.ns:443", RecommendedBazelRemoteUploadLocalResults: true}, nil
	}
	h.Storage.ListVolumeTagSummariesFunc = func(ctx context.Context, req *computev1beta.ListVolumeTagSummariesRequest) (*computev1beta.ListVolumeTagSummariesResponse, error) {
		return &computev1beta.ListVolumeTagSummariesResponse{
			Summaries: []*computev1beta.TagSummary{{Tag: "bazel-disk", SizeMb: 20480}},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
ephemeral "namespace_bazel_storage_cluster" "cas" {
  access_mode = "BAZEL_STORAGE_ACCESS_MODE_READ_WRITE"
}

data "namespace_cache_volume_summaries" "vols" {}

module "consumer" {
  source           = "./modules/bazel_storage_consumer"
  storage_endpoint = ephemeral.namespace_bazel_storage_cluster.cas.storage_endpoint
  upload_local     = ephemeral.namespace_bazel_storage_cluster.cas.recommended_bazel_remote_upload_local_results
}

output "tag" {
  value = data.namespace_cache_volume_summaries.vols.summaries[0].tag
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	h.AssertRPCCalledOnEndpoint("global", "/namespace.cloud.integrations.bazel.v1beta.BazelService/EnsureStorageCluster")
	h.AssertRPCCalledOnEndpoint("compute", "/namespace.cloud.compute.v1beta.StorageService/ListVolumeTagSummaries")
}

func TestTier3_RegistryRepositories_And_RegistryTags(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Registry.ListRepositoriesFunc = func(ctx context.Context, req *registryv1beta.ListRepositoriesRequest) (*registryv1beta.ListRepositoriesResponse, error) {
		return &registryv1beta.ListRepositoriesResponse{
			Repositories: []*registryv1beta.Repository{{Name: "svc/checkout"}},
		}, nil
	}
	h.Registry.ListTagsFunc = func(ctx context.Context, req *registryv1beta.ListTagsRequest) (*registryv1beta.ListTagsResponse, error) {
		return &registryv1beta.ListTagsResponse{
			Tags: []*registryv1beta.Tag{{Tag: "v2.1.0", Image: &registryv1beta.Image{Repository: req.GetRepository(), Digest: "sha256:chk"}}},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_registry_repositories" "repos" {}

data "namespace_registry_tags" "tags" {
  repository = data.namespace_registry_repositories.repos.repositories[0].name
}

output "digest" {
  value = data.namespace_registry_tags.tags.tags[0].image.digest
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["digest"].Value != "sha256:chk" {
		t.Fatalf("expected sha256:chk, got %v", outs["digest"].Value)
	}
}

func TestTier3_RegistryTags_And_RegistryRepositoryPolicy(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Registry.GetRepositoryPolicyFunc = func(ctx context.Context, req *registryv1beta.GetRepositoryPolicyRequest) (*registryv1beta.GetRepositoryPolicyResponse, error) {
		return &registryv1beta.GetRepositoryPolicyResponse{
			Revision:              1,
			Expiration:            durationpb.New(720 * time.Hour),
			ExpirationEnforcement: registryv1beta.ExpirationEnforcement_EXPIRATION_ENFORCEMENT_ENFORCE,
		}, nil
	}
	h.Registry.UpdateRepositoryPolicyFunc = func(ctx context.Context, req *registryv1beta.UpdateRepositoryPolicyRequest) (*emptypb.Empty, error) {
		return &emptypb.Empty{}, nil
	}
	h.Registry.ListTagsFunc = func(ctx context.Context, req *registryv1beta.ListTagsRequest) (*registryv1beta.ListTagsResponse, error) {
		return &registryv1beta.ListTagsResponse{
			Tags: []*registryv1beta.Tag{{Tag: "v1.0.0"}},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
resource "namespace_registry_repository_policy" "pol" {
  repository             = "svc/worker"
  expiration             = "720h"
  expiration_enforcement = "EXPIRATION_ENFORCEMENT_ENFORCE"
}

data "namespace_registry_tags" "tags" {
  repository = namespace_registry_repository_policy.pol.repository
}

output "first_tag" {
  value = data.namespace_registry_tags.tags.tags[0].tag
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["first_tag"].Value != "v1.0.0" {
		t.Fatalf("expected v1.0.0, got %v", outs["first_tag"].Value)
	}
}

func TestTier3_PersistentVolumes_And_Snapshots_And_SnapshotDescribe(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Storage.ListPersistentVolumesFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumesRequest) (*computev1beta.ListPersistentVolumesResponse, error) {
		return &computev1beta.ListPersistentVolumesResponse{
			Volumes: []*computev1beta.PersistentVolume{{Id: "pv_db_1", Tag: "pg-data", Site: "zrh", SizeMb: 10240}},
		}, nil
	}
	h.Storage.ListPersistentVolumeSnapshotsFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumeSnapshotsRequest) (*computev1beta.ListPersistentVolumeSnapshotsResponse, error) {
		return &computev1beta.ListPersistentVolumeSnapshotsResponse{
			Snapshots: []*computev1beta.PersistentVolumeSnapshot{{Id: "snap_pg_1", CompletedSnapshot: "snap_pg_1"}},
		}, nil
	}
	h.Storage.DescribePersistentVolumeSnapshotFunc = func(ctx context.Context, req *computev1beta.DescribePersistentVolumeSnapshotRequest) (*computev1beta.DescribePersistentVolumeSnapshotResponse, error) {
		return &computev1beta.DescribePersistentVolumeSnapshotResponse{
			Snapshot: &computev1beta.PersistentVolumeSnapshot{Id: req.GetId(), CompletedSnapshot: req.GetId()},
			Usage:    &computev1beta.PersistentVolumeSnapshotUsage{AllocatedBytes: 16384},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_persistent_volumes" "vols" {
  tag = "pg-data"
}

data "namespace_persistent_volume_snapshots" "snaps" {
  tag  = data.namespace_persistent_volumes.vols.volumes[0].tag
  site = data.namespace_persistent_volumes.vols.volumes[0].site
}

data "namespace_persistent_volume_snapshot" "detail" {
  id   = data.namespace_persistent_volume_snapshots.snaps.snapshots[0].id
  tag  = data.namespace_persistent_volumes.vols.volumes[0].tag
  site = data.namespace_persistent_volumes.vols.volumes[0].site
}

output "allocated" {
  value = data.namespace_persistent_volume_snapshot.detail.usage.allocated_bytes
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["allocated"].Value != float64(16384) {
		t.Fatalf("expected allocated=16384, got %v", outs["allocated"].Value)
	}
}

func TestTier3_ComputeConcurrency_And_PersistentVolumes(t *testing.T) {
	t.Parallel()
	h := NewSplitHarness(t)

	h.Usage.GetConcurrencyFunc = func(ctx context.Context, req *computev1beta.GetConcurrencyRequest) (*computev1beta.GetConcurrencyResponse, error) {
		return &computev1beta.GetConcurrencyResponse{
			Concurrency: []*computev1beta.PlatformConcurrency{
				{Name: "Linux", ActiveConcurrency: &computev1beta.PlatformConcurrency_ActiveConcurrency{InstanceCount: 2}},
			},
		}, nil
	}
	h.Storage.ListPersistentVolumesFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumesRequest) (*computev1beta.ListPersistentVolumesResponse, error) {
		return &computev1beta.ListPersistentVolumesResponse{
			Volumes: []*computev1beta.PersistentVolume{{Id: "pv_1", Tag: "data", AttachedTo: "inst_1"}},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_compute_concurrency" "c" {}
data "namespace_persistent_volumes" "v" {}

output "active_and_vols" {
  value = "${data.namespace_compute_concurrency.c.pools[0].active_concurrency.instance_count}:${length(data.namespace_persistent_volumes.v.volumes)}"
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["active_and_vols"].Value != "2:1" {
		t.Fatalf("expected 2:1, got %v", outs["active_and_vols"].Value)
	}
	h.AssertRPCCalledOnEndpoint("compute", "/namespace.cloud.compute.v1beta.UsageService/GetConcurrency")
	h.AssertRPCCalledOnEndpoint("compute", "/namespace.cloud.compute.v1beta.StorageService/ListPersistentVolumes")
}

func TestTier3_SplitEndpoints_Global_IAM_Compute_Simultaneous(t *testing.T) {
	t.Parallel()
	h := NewSplitHarness(t)

	h.EgressPolicy.ListEgressPoliciesFunc = func(ctx context.Context, req *networkv1beta.ListEgressPoliciesRequest) (*networkv1beta.ListEgressPoliciesResponse, error) {
		return &networkv1beta.ListEgressPoliciesResponse{}, nil
	}
	h.Token.ListRevokableTokensFunc = func(ctx context.Context, req *iamv1beta.ListRevokableTokensRequest) (*iamv1beta.ListRevokableTokensResponse, error) {
		return &iamv1beta.ListRevokableTokensResponse{}, nil
	}
	h.Usage.GetConcurrencyFunc = func(ctx context.Context, req *computev1beta.GetConcurrencyRequest) (*computev1beta.GetConcurrencyResponse, error) {
		return &computev1beta.GetConcurrencyResponse{}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policies" "g" {}
data "namespace_revokable_tokens" "i" {}
data "namespace_compute_concurrency" "c" {}
`)
	h.Init()
	h.Apply(stdTokenEnv())

	h.AssertRPCCalledOnEndpoint("global", "/namespace.cloud.network.v1beta.EgressPolicyService/ListEgressPolicies")
	h.AssertRPCCalledOnEndpoint("iam", "/namespace.cloud.iam.v1beta.TokenService/ListRevokableTokens")
	h.AssertRPCCalledOnEndpoint("compute", "/namespace.cloud.compute.v1beta.UsageService/GetConcurrency")
}
