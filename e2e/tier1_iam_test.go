//go:build e2e

package e2e_test

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	githubv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/github/v1beta"
	iamv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/iam/v1beta"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// --- F4: ephemeral "namespace_tenant_client_certificate" ---

func writeCertConsumerModule(h *Harness) {
	h.WriteFile("modules/cert_consumer/main.tf", `
variable "cert_pem" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "terraform_data" "assert" {
  lifecycle {
    precondition {
      condition     = length(var.cert_pem) > 0
      error_message = "cert_pem must be non-empty"
    }
  }
}
`)
}

func TestTier1_F4_TenantClientCert_ECPublicKey(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)
	writeCertConsumerModule(h)

	pubPEM := generatePublicKeyPEM(t, "ec")
	certPEM := generateTestCertPEM(t, "ec-tenant")

	h.Tenant.ExchangeTenantTokenForClientCertFunc = func(ctx context.Context, req *iamv1beta.ExchangeTenantTokenForClientCertRequest) (*iamv1beta.ExchangeTenantTokenForClientCertResponse, error) {
		if req.GetPublicKeyPem() != pubPEM {
			return nil, fmt.Errorf("unexpected public_key_pem")
		}
		return &iamv1beta.ExchangeTenantTokenForClientCertResponse{
			ClientCertificatePem: certPEM,
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + fmt.Sprintf(`
ephemeral "namespace_tenant_client_certificate" "c" {
  public_key_pem = %q
}

module "consumer" {
  source   = "./modules/cert_consumer"
  cert_pem = ephemeral.namespace_tenant_client_certificate.c.client_certificate_pem
}
`, pubPEM))

	h.Init()
	plan, _, planOut, planErr := h.PlanJSON(stdTokenEnv())
	h.AssertNoNamespaceResourceChanges(plan)
	applyOut, applyErr := h.Apply(stdTokenEnv())
	h.AssertNoSecretsInArtifacts([]string{certPEM, "nsct_e2e_standard_token_001"}, planOut, planErr, applyOut, applyErr)
	rawState, _ := h.ReadRawState()
	h.AssertNoNamespaceResourcesInState(rawState)
	h.AssertRPCCalled("/namespace.cloud.iam.v1beta.TenantService/ExchangeTenantTokenForClientCert")
}

func TestTier1_F4_TenantClientCert_RSAPublicKey(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)
	writeCertConsumerModule(h)

	pubPEM := generatePublicKeyPEM(t, "rsa")
	certPEM := generateTestCertPEM(t, "rsa-tenant")

	h.Tenant.ExchangeTenantTokenForClientCertFunc = func(ctx context.Context, req *iamv1beta.ExchangeTenantTokenForClientCertRequest) (*iamv1beta.ExchangeTenantTokenForClientCertResponse, error) {
		return &iamv1beta.ExchangeTenantTokenForClientCertResponse{ClientCertificatePem: certPEM}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + fmt.Sprintf(`
ephemeral "namespace_tenant_client_certificate" "c" {
  public_key_pem = %q
}

module "consumer" {
  source   = "./modules/cert_consumer"
  cert_pem = ephemeral.namespace_tenant_client_certificate.c.client_certificate_pem
}
`, pubPEM))

	h.Init()
	applyOut, applyErr := h.Apply(stdTokenEnv())
	h.AssertNoSecretsInArtifacts([]string{certPEM}, applyOut, applyErr)
	h.AssertRPCCalled("/namespace.cloud.iam.v1beta.TenantService/ExchangeTenantTokenForClientCert")
}

func TestTier1_F4_TenantClientCert_Ed25519PublicKey(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)
	writeCertConsumerModule(h)

	pubPEM := generatePublicKeyPEM(t, "ed25519")
	certPEM := generateTestCertPEM(t, "ed25519-tenant")

	h.Tenant.ExchangeTenantTokenForClientCertFunc = func(ctx context.Context, req *iamv1beta.ExchangeTenantTokenForClientCertRequest) (*iamv1beta.ExchangeTenantTokenForClientCertResponse, error) {
		return &iamv1beta.ExchangeTenantTokenForClientCertResponse{ClientCertificatePem: certPEM}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + fmt.Sprintf(`
ephemeral "namespace_tenant_client_certificate" "c" {
  public_key_pem = %q
}

module "consumer" {
  source   = "./modules/cert_consumer"
  cert_pem = ephemeral.namespace_tenant_client_certificate.c.client_certificate_pem
}
`, pubPEM))

	h.Init()
	applyOut, applyErr := h.Apply(stdTokenEnv())
	h.AssertNoSecretsInArtifacts([]string{certPEM}, applyOut, applyErr)
	h.AssertRPCCalled("/namespace.cloud.iam.v1beta.TenantService/ExchangeTenantTokenForClientCert")
}

func TestTier1_F4_TenantClientCert_NarrowedPermissions(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)
	writeCertConsumerModule(h)

	pubPEM := generatePublicKeyPEM(t, "ec")
	certPEM := generateTestCertPEM(t, "narrowed-tenant")
	var mu sync.Mutex
	var gotPerms []*iamv1beta.Permission

	h.Tenant.ExchangeTenantTokenForClientCertFunc = func(ctx context.Context, req *iamv1beta.ExchangeTenantTokenForClientCertRequest) (*iamv1beta.ExchangeTenantTokenForClientCertResponse, error) {
		cloned := make([]*iamv1beta.Permission, len(req.GetPermissions()))
		for i, p := range req.GetPermissions() {
			cloned[i] = proto.Clone(p).(*iamv1beta.Permission)
		}
		mu.Lock()
		gotPerms = cloned
		mu.Unlock()
		return &iamv1beta.ExchangeTenantTokenForClientCertResponse{ClientCertificatePem: certPEM}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + fmt.Sprintf(`
ephemeral "namespace_tenant_client_certificate" "c" {
  public_key_pem = %q
  permissions = [
    {
      resource_type = "vault/object"
      resource_id   = "sec_scoped_1"
      actions       = ["read"]
    }
  ]
}

module "consumer" {
  source   = "./modules/cert_consumer"
  cert_pem = ephemeral.namespace_tenant_client_certificate.c.client_certificate_pem
}
`, pubPEM))

	h.Init()
	applyOut, applyErr := h.Apply(stdTokenEnv())

	mu.Lock()
	perms := append([]*iamv1beta.Permission(nil), gotPerms...)
	mu.Unlock()
	if len(perms) != 1 || perms[0].GetResourceType() != "vault/object" || perms[0].GetResourceId() != "sec_scoped_1" {
		t.Fatalf("unexpected narrowed permissions sent to server: %+v", perms)
	}
	h.AssertNoSecretsInArtifacts([]string{certPEM, "nsct_e2e_standard_token_001"}, applyOut, applyErr)
	rawState, _ := h.ReadRawState()
	h.AssertNoNamespaceResourcesInState(rawState)
}

func TestTier1_F4_TenantClientCert_IAMEndpointRouting(t *testing.T) {
	t.Parallel()
	h := NewSplitHarness(t)

	pubPEM := generatePublicKeyPEM(t, "ec")
	certPEM := generateTestCertPEM(t, "routed-cert")

	h.Tenant.ExchangeTenantTokenForClientCertFunc = func(ctx context.Context, req *iamv1beta.ExchangeTenantTokenForClientCertRequest) (*iamv1beta.ExchangeTenantTokenForClientCertResponse, error) {
		return &iamv1beta.ExchangeTenantTokenForClientCertResponse{ClientCertificatePem: certPEM}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + fmt.Sprintf(`
ephemeral "namespace_tenant_client_certificate" "c" {
  public_key_pem = %q
}
`, pubPEM))

	h.Init()
	h.Apply(stdTokenEnv())
	h.AssertRPCCalledOnEndpoint("iam", "/namespace.cloud.iam.v1beta.TenantService/ExchangeTenantTokenForClientCert")
	for _, c := range h.RPCCalls() {
		if c.FullMethod == "/namespace.cloud.iam.v1beta.TenantService/ExchangeTenantTokenForClientCert" {
			if c.Authorization != "Bearer nsct_e2e_standard_token_001" {
				t.Fatalf("expected Bearer token header, got %q", c.Authorization)
			}
		}
	}
}

// --- F5: Provider keyless OIDC auth (already registered in M1) ---

func TestTier1_F5_ProviderOIDC_HCLAttributes(t *testing.T) {
	t.Parallel()
	h := NewSplitHarness(t)

	oidcJWT := makeTestJWT("repo:acme/app:ref:refs/heads/main", time.Now().Add(10*time.Minute))
	exchangedBearer := "nsct_exchanged_hcl_" + makeTestJWT("tenant-1", time.Now().Add(30*time.Minute))

	h.Token.IssueTenantTokenWithOIDCFunc = func(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
		if req.GetTenantId() != "tenant_oidc_hcl" || req.GetOidcToken() != oidcJWT {
			return nil, fmt.Errorf("unexpected oidc exchange params: tenant=%q", req.GetTenantId())
		}
		return &iamv1beta.IssueTenantTokenResponse{BearerToken: exchangedBearer}, nil
	}
	h.Profile.ListProfilesFunc = func(ctx context.Context, req *emptypb.Empty) (*githubv1beta.ListProfilesResponse, error) {
		return &githubv1beta.ListProfilesResponse{
			Profiles: []*githubv1beta.RunnerProfileWithStatus{
				{ProfileId: "prof_oidc_1", Spec: &githubv1beta.RunnerProfileSpec{Tag: "ci", Os: "ubuntu-24.04"}},
			},
		}, nil
	}

	h.WriteMainTF(tfHeader() + fmt.Sprintf(`
variable "oidc_jwt" {
  type      = string
  sensitive = true
  ephemeral = true
}

provider "namespace" {
  oidc_token       = var.oidc_jwt
  tenant_id        = "tenant_oidc_hcl"
  global_endpoint  = %q
  iam_endpoint     = %q
  compute_endpoint = %q
}

data "namespace_github_runner_profiles" "all" {}

output "profile_ids" {
  value = [for p in data.namespace_github_runner_profiles.all.profiles : p.profile_id]
}
`, h.GlobalURL(), h.IAMURL(), h.ComputeURL()))

	env := []string{"TF_VAR_oidc_jwt=" + oidcJWT}
	h.Init()
	plan, _, planOut, planErr := h.PlanJSON(env)
	_ = plan
	applyOut, applyErr := h.Apply(env)
	h.AssertNoSecretsInArtifacts([]string{oidcJWT, exchangedBearer}, planOut, planErr, applyOut, applyErr)

	outs := h.OutputJSON(env)
	ids := outs["profile_ids"].Value.([]any)
	if len(ids) != 1 || ids[0] != "prof_oidc_1" {
		t.Fatalf("unexpected profile_ids: %v", ids)
	}

	h.AssertRPCCalledOnEndpoint("iam", "/namespace.cloud.iam.v1beta.TokenService/IssueTenantTokenWithOIDC")
	h.AssertRPCCalledOnEndpoint("global", "/namespace.cloud.github.v1beta.ProfileService/ListProfiles")
	for _, c := range h.RPCCalls() {
		if c.FullMethod == "/namespace.cloud.iam.v1beta.TokenService/IssueTenantTokenWithOIDC" && c.Authorization != "" {
			t.Fatalf("IssueTenantTokenWithOIDC must NOT send Authorization header, got %q", c.Authorization)
		}
		if c.FullMethod == "/namespace.cloud.github.v1beta.ProfileService/ListProfiles" && c.Authorization != "Bearer "+exchangedBearer {
			t.Fatalf("expected exchanged Bearer token on downstream call, got %q", c.Authorization)
		}
	}
}

func TestTier1_F5_ProviderOIDC_EnvVarsOnly(t *testing.T) {
	t.Parallel()
	h := NewSplitHarness(t)

	oidcJWT := makeTestJWT("env-only-sub", time.Now().Add(10*time.Minute))
	exchangedBearer := "nsct_exchanged_env_" + makeTestJWT("tenant-env", time.Now().Add(30*time.Minute))

	h.Token.IssueTenantTokenWithOIDCFunc = func(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
		if req.GetTenantId() != "tenant_oidc_env" || req.GetOidcToken() != oidcJWT {
			return nil, fmt.Errorf("unexpected env oidc exchange params: tenant=%q", req.GetTenantId())
		}
		return &iamv1beta.IssueTenantTokenResponse{BearerToken: exchangedBearer}, nil
	}
	h.Profile.ListProfilesFunc = func(ctx context.Context, req *emptypb.Empty) (*githubv1beta.ListProfilesResponse, error) {
		return &githubv1beta.ListProfilesResponse{}, nil
	}

	h.WriteMainTF(tfHeader() + fmt.Sprintf(`
provider "namespace" {
  global_endpoint  = %q
  iam_endpoint     = %q
  compute_endpoint = %q
}

data "namespace_github_runner_profiles" "all" {}
`, h.GlobalURL(), h.IAMURL(), h.ComputeURL()))

	env := []string{
		"NSC_OIDC_TOKEN=" + oidcJWT,
		"NSC_TENANT_ID=tenant_oidc_env",
	}
	h.Init()
	applyOut, applyErr := h.Apply(env)
	h.AssertNoSecretsInArtifacts([]string{oidcJWT, exchangedBearer}, applyOut, applyErr)
	h.AssertRPCCalledOnEndpoint("iam", "/namespace.cloud.iam.v1beta.TokenService/IssueTenantTokenWithOIDC")
}

func TestTier1_F5_ProviderOIDC_MixedHCLTokenEnvTenant(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	oidcJWT := makeTestJWT("mixed-hcl-tok", time.Now().Add(10*time.Minute))
	exchangedBearer := "nsct_exchanged_mixed1"

	h.Token.IssueTenantTokenWithOIDCFunc = func(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
		if req.GetTenantId() != "tenant_from_env" || req.GetOidcToken() != oidcJWT {
			return nil, fmt.Errorf("unexpected mixed oidc params: tenant=%q", req.GetTenantId())
		}
		return &iamv1beta.IssueTenantTokenResponse{BearerToken: exchangedBearer}, nil
	}
	h.Profile.ListProfilesFunc = func(ctx context.Context, req *emptypb.Empty) (*githubv1beta.ListProfilesResponse, error) {
		return &githubv1beta.ListProfilesResponse{}, nil
	}

	h.WriteMainTF(tfHeader() + fmt.Sprintf(`
variable "oidc_jwt" {
  type      = string
  sensitive = true
  ephemeral = true
}

provider "namespace" {
  oidc_token      = var.oidc_jwt
  global_endpoint = %q
  iam_endpoint    = %q
}

data "namespace_github_runner_profiles" "all" {}
`, h.GlobalURL(), h.IAMURL()))

	env := []string{
		"TF_VAR_oidc_jwt=" + oidcJWT,
		"NSC_TENANT_ID=tenant_from_env",
	}
	h.Init()
	applyOut, applyErr := h.Apply(env)
	h.AssertNoSecretsInArtifacts([]string{oidcJWT, exchangedBearer}, applyOut, applyErr)
	h.AssertRPCCalled("/namespace.cloud.iam.v1beta.TokenService/IssueTenantTokenWithOIDC")
}

func TestTier1_F5_ProviderOIDC_MixedEnvTokenHCLTenant(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	oidcJWT := makeTestJWT("mixed-env-tok", time.Now().Add(10*time.Minute))
	exchangedBearer := "nsct_exchanged_mixed2"

	h.Token.IssueTenantTokenWithOIDCFunc = func(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
		if req.GetTenantId() != "tenant_from_hcl" || req.GetOidcToken() != oidcJWT {
			return nil, fmt.Errorf("unexpected mixed oidc params: tenant=%q", req.GetTenantId())
		}
		return &iamv1beta.IssueTenantTokenResponse{BearerToken: exchangedBearer}, nil
	}
	h.Profile.ListProfilesFunc = func(ctx context.Context, req *emptypb.Empty) (*githubv1beta.ListProfilesResponse, error) {
		return &githubv1beta.ListProfilesResponse{}, nil
	}

	h.WriteMainTF(tfHeader() + fmt.Sprintf(`
provider "namespace" {
  tenant_id       = "tenant_from_hcl"
  global_endpoint = %q
  iam_endpoint    = %q
}

data "namespace_github_runner_profiles" "all" {}
`, h.GlobalURL(), h.IAMURL()))

	env := []string{"NSC_OIDC_TOKEN=" + oidcJWT}
	h.Init()
	applyOut, applyErr := h.Apply(env)
	h.AssertNoSecretsInArtifacts([]string{oidcJWT, exchangedBearer}, applyOut, applyErr)
	h.AssertRPCCalled("/namespace.cloud.iam.v1beta.TokenService/IssueTenantTokenWithOIDC")
}

func TestTier1_F5_ProviderOIDC_InMemoryCachingAcrossRPCs(t *testing.T) {
	t.Parallel()
	h := NewSplitHarness(t)

	oidcJWT := makeTestJWT("cached-sub", time.Now().Add(15*time.Minute))
	exchangedBearer := "nsct_cached_" + makeTestJWT("tenant-cached", time.Now().Add(45*time.Minute))
	var exchanges atomic.Int32

	h.Token.IssueTenantTokenWithOIDCFunc = func(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
		exchanges.Add(1)
		return &iamv1beta.IssueTenantTokenResponse{BearerToken: exchangedBearer}, nil
	}
	h.Profile.ListProfilesFunc = func(ctx context.Context, req *emptypb.Empty) (*githubv1beta.ListProfilesResponse, error) {
		return &githubv1beta.ListProfilesResponse{}, nil
	}
	h.Tenant.DescribeTenantGroupFunc = func(ctx context.Context, req *iamv1beta.TenantGroupReference) (*iamv1beta.DescribeTenantGroupResponse, error) {
		return &iamv1beta.DescribeTenantGroupResponse{Name: req.GetName()}, nil
	}

	h.WriteMainTF(tfHeader() + fmt.Sprintf(`
provider "namespace" {
  global_endpoint = %q
  iam_endpoint    = %q
}

data "namespace_github_runner_profiles" "p1" {}
data "namespace_tenant_group" "tg" {
  name = "grp-cached"
}
`, h.GlobalURL(), h.IAMURL()))

	env := []string{
		"NSC_OIDC_TOKEN=" + oidcJWT,
		"NSC_TENANT_ID=tenant_cached",
	}
	h.Init()
	h.Apply(env)

	if got := exchanges.Load(); got != 1 {
		t.Fatalf("expected OIDC token exchange to be cached (1 exchange across 2 RPCs in apply), got %d", got)
	}
	h.AssertRPCCalledOnEndpoint("global", "/namespace.cloud.github.v1beta.ProfileService/ListProfiles")
	h.AssertRPCCalledOnEndpoint("iam", "/namespace.cloud.iam.v1beta.TenantService/DescribeTenantGroup")
}

// --- F6: ephemeral "namespace_oidc_tenant_token" ---

func writeTokenConsumerModule(h *Harness) {
	h.WriteFile("modules/tok_consumer/main.tf", `
variable "bearer_token" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "terraform_data" "assert" {
  lifecycle {
    precondition {
      condition     = length(var.bearer_token) > 0
      error_message = "bearer_token must be non-empty"
    }
  }
}
`)
}

func TestTier1_F6_OIDCTenantToken_WithDuration(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)
	writeTokenConsumerModule(h)

	oidcJWT := makeTestJWT("cross-tenant-1", time.Now().Add(10*time.Minute))
	issuedToken := "nsct_cross_tenant_dur_900"
	var gotDur atomic.Int64
	gotDur.Store(-1)

	h.Token.IssueTenantTokenWithOIDCFunc = func(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
		if req.GetDuration() != nil {
			gotDur.Store(int64(req.GetDuration().AsDuration()))
		}
		return &iamv1beta.IssueTenantTokenResponse{BearerToken: issuedToken}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
variable "cross_oidc" {
  type      = string
  sensitive = true
  ephemeral = true
}

ephemeral "namespace_oidc_tenant_token" "tok" {
  tenant_id     = "tenant_target_1"
  oidc_token    = var.cross_oidc
  duration_secs = 900
}

module "consumer" {
  source       = "./modules/tok_consumer"
  bearer_token = ephemeral.namespace_oidc_tenant_token.tok.bearer_token
}
`)

	env := append(stdTokenEnv(), "TF_VAR_cross_oidc="+oidcJWT)
	h.Init()
	planOut, planErr, err := h.Plan(env, "-out=tfplan")
	if err != nil {
		t.Fatalf("plan failed: %v\n%s\n%s", err, planOut, planErr)
	}
	applyOut, applyErr := h.Apply(env)
	h.AssertNoSecretsInArtifacts([]string{oidcJWT, issuedToken}, planOut, planErr, applyOut, applyErr)

	if d := time.Duration(gotDur.Load()); d != 900*time.Second {
		t.Fatalf("expected duration 900s, got %v", d)
	}
}

func TestTier1_F6_OIDCTenantToken_OmittedDuration(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)
	writeTokenConsumerModule(h)

	oidcJWT := makeTestJWT("cross-tenant-nil-dur", time.Now().Add(10*time.Minute))
	issuedToken := "nsct_cross_tenant_default_dur"
	var hadDuration atomic.Bool

	h.Token.IssueTenantTokenWithOIDCFunc = func(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
		hadDuration.Store(req.GetDuration() != nil)
		return &iamv1beta.IssueTenantTokenResponse{BearerToken: issuedToken}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
variable "cross_oidc" {
  type      = string
  sensitive = true
  ephemeral = true
}

ephemeral "namespace_oidc_tenant_token" "tok" {
  tenant_id  = "tenant_target_2"
  oidc_token = var.cross_oidc
}

module "consumer" {
  source       = "./modules/tok_consumer"
  bearer_token = ephemeral.namespace_oidc_tenant_token.tok.bearer_token
}
`)

	env := append(stdTokenEnv(), "TF_VAR_cross_oidc="+oidcJWT)
	h.Init()
	h.Apply(env)

	if hadDuration.Load() {
		t.Fatal("expected nil Duration when duration_secs omitted")
	}
}

func TestTier1_F6_OIDCTenantToken_UnauthenticatedIAMCall(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	oidcJWT := makeTestJWT("unauth-check", time.Now().Add(10*time.Minute))
	issuedToken := "nsct_cross_unauth_ok"

	h.Token.IssueTenantTokenWithOIDCFunc = func(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
		return &iamv1beta.IssueTenantTokenResponse{BearerToken: issuedToken}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
variable "cross_oidc" {
  type      = string
  sensitive = true
  ephemeral = true
}

ephemeral "namespace_oidc_tenant_token" "tok" {
  tenant_id  = "tenant_target_3"
  oidc_token = var.cross_oidc
}
`)

	env := append(stdTokenEnv(), "TF_VAR_cross_oidc="+oidcJWT)
	h.Init()
	h.Apply(env)

	h.AssertRPCCalled("/namespace.cloud.iam.v1beta.TokenService/IssueTenantTokenWithOIDC")
	for _, c := range h.RPCCalls() {
		if c.FullMethod == "/namespace.cloud.iam.v1beta.TokenService/IssueTenantTokenWithOIDC" && c.Authorization != "" {
			t.Fatalf("expected unauthenticated IAM call (empty authorization header), got %q", c.Authorization)
		}
	}
}

func TestTier1_F6_OIDCTenantToken_DownstreamEphemeralConsumer(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)
	writeTokenConsumerModule(h)

	oidcJWT := makeTestJWT("consumer-check", time.Now().Add(10*time.Minute))
	issuedToken := "nsct_cross_consumer_secret"

	h.Token.IssueTenantTokenWithOIDCFunc = func(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
		return &iamv1beta.IssueTenantTokenResponse{BearerToken: issuedToken}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
variable "cross_oidc" {
  type      = string
  sensitive = true
  ephemeral = true
}

ephemeral "namespace_oidc_tenant_token" "tok" {
  tenant_id     = "tenant_target_4"
  oidc_token    = var.cross_oidc
  duration_secs = 60
}

module "consumer" {
  source       = "./modules/tok_consumer"
  bearer_token = ephemeral.namespace_oidc_tenant_token.tok.bearer_token
}
`)

	env := append(stdTokenEnv(), "TF_VAR_cross_oidc="+oidcJWT)
	h.Init()
	plan, _, planOut, planErr := h.PlanJSON(env)
	if plan.PlannedValues != nil && plan.PlannedValues.RootModule != nil && len(plan.PlannedValues.RootModule.Resources) != 0 {
		t.Fatalf("expected 0 planned resources, got %d", len(plan.PlannedValues.RootModule.Resources))
	}
	h.AssertNoNamespaceResourceChanges(plan)
	applyOut, applyErr := h.Apply(env)
	h.AssertNoSecretsInArtifacts([]string{oidcJWT, issuedToken}, planOut, planErr, applyOut, applyErr)
	rawState, _ := h.ReadRawState()
	h.AssertNoNamespaceResourcesInState(rawState)
}

func TestTier1_F6_OIDCTenantToken_IAMEndpointRouting(t *testing.T) {
	t.Parallel()
	h := NewSplitHarness(t)

	oidcJWT := makeTestJWT("iam-route-check", time.Now().Add(10*time.Minute))
	h.Token.IssueTenantTokenWithOIDCFunc = func(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
		return &iamv1beta.IssueTenantTokenResponse{BearerToken: "nsct_routed"}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
variable "cross_oidc" {
  type      = string
  sensitive = true
  ephemeral = true
}

ephemeral "namespace_oidc_tenant_token" "tok" {
  tenant_id  = "tenant_target_5"
  oidc_token = var.cross_oidc
}
`)

	env := append(stdTokenEnv(), "TF_VAR_cross_oidc="+oidcJWT)
	h.Init()
	h.Apply(env)
	h.AssertRPCCalledOnEndpoint("iam", "/namespace.cloud.iam.v1beta.TokenService/IssueTenantTokenWithOIDC")
}

// --- F13: data "namespace_tenant_groups" ---

func TestTier1_F13_TenantGroups_MultipleGroups(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Tenant.ListTenantGroupsFunc = func(ctx context.Context, req *iamv1beta.ListTenantGroupsRequest) (*iamv1beta.ListTenantGroupsResponse, error) {
		return &iamv1beta.ListTenantGroupsResponse{
			TenantGroups: []*iamv1beta.ListTenantGroupsResponse_TenantGroup{
				{
					Name:     "eng-a",
					Policies: []*iamv1beta.TenantGroupPolicy{{Policy: "compute.UsagePolicy", Value: "{}"}},
					Versions: []*iamv1beta.TenantGroupPolicy{{Policy: "compute.UsagePolicy", Value: "v1"}},
				},
				{
					Name:     "eng-b",
					Policies: []*iamv1beta.TenantGroupPolicy{{Policy: "iam.TokenPolicy", Value: "{}"}},
				},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_tenant_groups" "all" {}

output "count" {
  value = length(data.namespace_tenant_groups.all.tenant_groups)
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["count"].Value != float64(2) {
		t.Fatalf("expected 2 tenant groups, got %v", outs["count"].Value)
	}
}

func TestTier1_F13_TenantGroups_DeterministicSortByName(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Tenant.ListTenantGroupsFunc = func(ctx context.Context, req *iamv1beta.ListTenantGroupsRequest) (*iamv1beta.ListTenantGroupsResponse, error) {
		return &iamv1beta.ListTenantGroupsResponse{
			TenantGroups: []*iamv1beta.ListTenantGroupsResponse_TenantGroup{
				{Name: "zeta"},
				{Name: "alpha"},
				{Name: "mid"},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_tenant_groups" "all" {}

output "names" {
  value = [for g in data.namespace_tenant_groups.all.tenant_groups : g.name]
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	names := outs["names"].Value.([]any)
	want := []string{"alpha", "mid", "zeta"}
	for i, w := range want {
		if names[i] != w {
			t.Fatalf("expected sorted names %v, got %v", want, names)
		}
	}
}

func TestTier1_F13_TenantGroups_PolicyAndVersionSorting(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Tenant.ListTenantGroupsFunc = func(ctx context.Context, req *iamv1beta.ListTenantGroupsRequest) (*iamv1beta.ListTenantGroupsResponse, error) {
		return &iamv1beta.ListTenantGroupsResponse{
			TenantGroups: []*iamv1beta.ListTenantGroupsResponse_TenantGroup{
				{
					Name: "grp",
					Policies: []*iamv1beta.TenantGroupPolicy{
						{Policy: "z.Policy", Value: "2"},
						{Policy: "a.Policy", Value: "1"},
					},
					Versions: []*iamv1beta.TenantGroupPolicy{
						{Policy: "z.Policy", Value: "v2"},
						{Policy: "a.Policy", Value: "v1"},
					},
				},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_tenant_groups" "all" {}

output "policies" {
  value = [for p in data.namespace_tenant_groups.all.tenant_groups[0].policies : p.policy]
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	pols := outs["policies"].Value.([]any)
	if len(pols) != 2 || pols[0] != "a.Policy" || pols[1] != "z.Policy" {
		t.Fatalf("unexpected sorted policies: %v", pols)
	}
}

func TestTier1_F13_TenantGroups_GroupWithoutVersions(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Tenant.ListTenantGroupsFunc = func(ctx context.Context, req *iamv1beta.ListTenantGroupsRequest) (*iamv1beta.ListTenantGroupsResponse, error) {
		return &iamv1beta.ListTenantGroupsResponse{
			TenantGroups: []*iamv1beta.ListTenantGroupsResponse_TenantGroup{
				{Name: "bare-group"},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_tenant_groups" "all" {}

output "versions_len" {
  value = length(data.namespace_tenant_groups.all.tenant_groups[0].versions)
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["versions_len"].Value != float64(0) {
		t.Fatalf("expected 0 versions, got %v", outs["versions_len"].Value)
	}
}

func TestTier1_F13_TenantGroups_IAMEndpointRouting(t *testing.T) {
	t.Parallel()
	h := NewSplitHarness(t)

	h.Tenant.ListTenantGroupsFunc = func(ctx context.Context, req *iamv1beta.ListTenantGroupsRequest) (*iamv1beta.ListTenantGroupsResponse, error) {
		return &iamv1beta.ListTenantGroupsResponse{}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_tenant_groups" "all" {}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	h.AssertRPCCalledOnEndpoint("iam", "/namespace.cloud.iam.v1beta.TenantService/ListTenantGroups")
}

// --- F14: data "namespace_revokable_tokens" ---

func TestTier1_F14_RevokableTokens_ActiveTokensDefault(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	var gotIncludeRevoked atomic.Bool
	h.Token.ListRevokableTokensFunc = func(ctx context.Context, req *iamv1beta.ListRevokableTokensRequest) (*iamv1beta.ListRevokableTokensResponse, error) {
		gotIncludeRevoked.Store(req.GetIncludeRevoked())
		return &iamv1beta.ListRevokableTokensResponse{
			Tokens: []*iamv1beta.RevokableToken{
				{
					TokenId:        "tok_active_1",
					TenantId:       "t_1",
					Name:           "deploy-bot",
					Description:    "Prod deploy token",
					CreatedAt:      timestamppb.New(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)),
					CreatorActorId: "actor_1",
					Scope:          iamv1beta.RevokableToken_TENANT_SCOPE,
					State:          iamv1beta.RevokableToken_ACTIVE,
				},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_revokable_tokens" "all" {}

output "token_ids" {
  value = [for t in data.namespace_revokable_tokens.all.tokens : t.token_id]
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	if gotIncludeRevoked.Load() {
		t.Fatal("expected include_revoked=false by default")
	}
	outs := h.OutputJSON(stdTokenEnv())
	ids := outs["token_ids"].Value.([]any)
	if len(ids) != 1 || ids[0] != "tok_active_1" {
		t.Fatalf("unexpected token_ids: %v", ids)
	}
}

func TestTier1_F14_RevokableTokens_IncludeRevokedTrue(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Token.ListRevokableTokensFunc = func(ctx context.Context, req *iamv1beta.ListRevokableTokensRequest) (*iamv1beta.ListRevokableTokensResponse, error) {
		if !req.GetIncludeRevoked() {
			return nil, fmt.Errorf("expected include_revoked=true")
		}
		return &iamv1beta.ListRevokableTokensResponse{
			Tokens: []*iamv1beta.RevokableToken{
				{
					TokenId:          "tok_rev_1",
					TenantId:         "t_1",
					Name:             "old-ci",
					CreatedAt:        timestamppb.New(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)),
					RevokedAt:        timestamppb.New(time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)),
					RevokedByActorId: "admin_1",
					Scope:            iamv1beta.RevokableToken_TENANT_SCOPE,
					State:            iamv1beta.RevokableToken_REVOKED,
				},
				{
					TokenId:   "tok_exp_1",
					TenantId:  "t_1",
					Name:      "expired-ci",
					CreatedAt: timestamppb.New(time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)),
					ExpiresAt: timestamppb.New(time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC)),
					Scope:     iamv1beta.RevokableToken_TENANT_SCOPE,
					State:     iamv1beta.RevokableToken_EXPIRED,
				},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_revokable_tokens" "all" {
  include_revoked = true
}

output "states" {
  value = [for t in data.namespace_revokable_tokens.all.tokens : t.state]
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	states := outs["states"].Value.([]any)
	if len(states) != 2 || states[0] != "REVOKED" || states[1] != "EXPIRED" {
		t.Fatalf("unexpected states: %v", states)
	}
}

func TestTier1_F14_RevokableTokens_MultiPagePagination(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	var mu sync.Mutex
	var seenIncludeRevoked []bool
	h.Token.ListRevokableTokensFunc = func(ctx context.Context, req *iamv1beta.ListRevokableTokensRequest) (*iamv1beta.ListRevokableTokensResponse, error) {
		mu.Lock()
		seenIncludeRevoked = append(seenIncludeRevoked, req.GetIncludeRevoked())
		mu.Unlock()
		cur := string(req.GetPaginationCursor())
		switch cur {
		case "":
			return &iamv1beta.ListRevokableTokensResponse{
				Tokens: []*iamv1beta.RevokableToken{
					{TokenId: "tok_2", TenantId: "t_1", Name: "b", CreatedAt: timestamppb.New(time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)), State: iamv1beta.RevokableToken_ACTIVE},
				},
				PaginationCursor: []byte("page2"),
			}, nil
		case "page2":
			return &iamv1beta.ListRevokableTokensResponse{
				Tokens: []*iamv1beta.RevokableToken{
					{TokenId: "tok_1", TenantId: "t_1", Name: "a", CreatedAt: timestamppb.New(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)), State: iamv1beta.RevokableToken_ACTIVE},
				},
			}, nil
		default:
			return nil, fmt.Errorf("unexpected cursor %q", cur)
		}
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_revokable_tokens" "all" {
  include_revoked = true
}

output "ids" {
  value = [for t in data.namespace_revokable_tokens.all.tokens : t.token_id]
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	mu.Lock()
	seen := append([]bool(nil), seenIncludeRevoked...)
	mu.Unlock()
	if len(seen) != 2 || !seen[0] || !seen[1] {
		t.Fatalf("expected include_revoked=true forwarded on all pages, got %v", seen)
	}
	outs := h.OutputJSON(stdTokenEnv())
	ids := outs["ids"].Value.([]any)
	if len(ids) != 2 || ids[0] != "tok_1" || ids[1] != "tok_2" {
		t.Fatalf("expected sorted paginated token IDs [tok_1 tok_2], got %v", ids)
	}
}

func TestTier1_F14_RevokableTokens_ScopesAndPermissions(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Token.ListRevokableTokensFunc = func(ctx context.Context, req *iamv1beta.ListRevokableTokensRequest) (*iamv1beta.ListRevokableTokensResponse, error) {
		return &iamv1beta.ListRevokableTokensResponse{
			Tokens: []*iamv1beta.RevokableToken{
				{
					TokenId:   "tok_mem_1",
					TenantId:  "t_1",
					Name:      "member-tok",
					CreatedAt: timestamppb.New(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)),
					Scope:     iamv1beta.RevokableToken_TENANT_MEMBERSHIP_SCOPE,
					State:     iamv1beta.RevokableToken_ACTIVE,
					Permissions: []*iamv1beta.Permission{
						{ResourceType: "vault/object", ResourceId: "sec_1", Actions: []string{"describe", "create"}},
					},
				},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_revokable_tokens" "all" {}

output "scope" {
  value = data.namespace_revokable_tokens.all.tokens[0].scope
}

output "actions" {
  value = data.namespace_revokable_tokens.all.tokens[0].permissions[0].actions
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["scope"].Value != "TENANT_MEMBERSHIP_SCOPE" {
		t.Fatalf("expected TENANT_MEMBERSHIP_SCOPE, got %v", outs["scope"].Value)
	}
	acts := outs["actions"].Value.([]any)
	if len(acts) != 2 || acts[0] != "create" || acts[1] != "describe" {
		t.Fatalf("expected alphabetically sorted actions [create describe], got %v", acts)
	}
	_, rawBytes := h.ReadRawState()
	if strings.Contains(string(rawBytes), "nsrt_") {
		t.Fatal("revokable_tokens state must never contain bearer token secrets")
	}
}

func TestTier1_F14_RevokableTokens_IAMEndpointRouting(t *testing.T) {
	t.Parallel()
	h := NewSplitHarness(t)

	h.Token.ListRevokableTokensFunc = func(ctx context.Context, req *iamv1beta.ListRevokableTokensRequest) (*iamv1beta.ListRevokableTokensResponse, error) {
		return &iamv1beta.ListRevokableTokensResponse{}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_revokable_tokens" "all" {}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	h.AssertRPCCalledOnEndpoint("iam", "/namespace.cloud.iam.v1beta.TokenService/ListRevokableTokens")
}
