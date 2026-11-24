//go:build e2e

package e2e_test

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	githubv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/github/v1beta"
	iamv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/iam/v1beta"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// --- F4 Tier 2: ephemeral "namespace_tenant_client_certificate" ---

func TestTier2_F4_TenantClientCert_UnknownPublicKeyDeferral(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)
	writeCertConsumerModule(h)

	pubPEM := generatePublicKeyPEM(t, "ec")
	certPEM := generateTestCertPEM(t, "deferred-cert")

	h.Tenant.ExchangeTenantTokenForClientCertFunc = func(ctx context.Context, req *iamv1beta.ExchangeTenantTokenForClientCertRequest) (*iamv1beta.ExchangeTenantTokenForClientCertResponse, error) {
		return &iamv1beta.ExchangeTenantTokenForClientCertResponse{ClientCertificatePem: certPEM}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + fmt.Sprintf(`
resource "terraform_data" "pub_holder" {
  input = %q
}

ephemeral "namespace_tenant_client_certificate" "c" {
  public_key_pem = terraform_data.pub_holder.output
}

module "consumer" {
  source   = "./modules/cert_consumer"
  cert_pem = ephemeral.namespace_tenant_client_certificate.c.client_certificate_pem
}
`, pubPEM))

	h.Init()
	_, planErr, err := h.Plan(stdTokenEnv())
	// During plan with unknown input, ExchangeTenantTokenForClientCert must NOT be called.
	h.AssertRPCNotCalled("/namespace.cloud.iam.v1beta.TenantService/ExchangeTenantTokenForClientCert")
	if err != nil {
		if !containsNormalized(planErr, "Unknown Ephemeral Resource Configuration") {
			t.Fatalf("unexpected plan error: %v\n%s", err, planErr)
		}
		h.Apply(stdTokenEnv(), "-target=terraform_data.pub_holder")
	}

	h.Apply(stdTokenEnv())
	h.AssertRPCCalled("/namespace.cloud.iam.v1beta.TenantService/ExchangeTenantTokenForClientCert")
}

func TestTier2_F4_TenantClientCert_InvalidArgumentBadPEM(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Tenant.ExchangeTenantTokenForClientCertFunc = func(ctx context.Context, req *iamv1beta.ExchangeTenantTokenForClientCertRequest) (*iamv1beta.ExchangeTenantTokenForClientCertResponse, error) {
		return nil, status.Errorf(codes.InvalidArgument, "public_key_pem must contain exactly one PEM PUBLIC KEY block")
	}

	h.WriteMainTF(h.stdProviderHCL() + `
ephemeral "namespace_tenant_client_certificate" "c" {
  public_key_pem = "not-a-valid-pem"
}
`)
	h.Init()
	_, stderr, _ := h.ApplyExpectError(stdTokenEnv())
	if !strings.Contains(stderr, "PUBLIC KEY") && !strings.Contains(stderr, "InvalidArgument") {
		t.Fatalf("expected InvalidArgument diagnostic, got: %s", stderr)
	}
}

func TestTier2_F4_TenantClientCert_PermissionDeniedBroadening(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	pubPEM := generatePublicKeyPEM(t, "ec")
	h.Tenant.ExchangeTenantTokenForClientCertFunc = func(ctx context.Context, req *iamv1beta.ExchangeTenantTokenForClientCertRequest) (*iamv1beta.ExchangeTenantTokenForClientCertResponse, error) {
		return nil, status.Errorf(codes.PermissionDenied, "cannot broaden permissions beyond authenticating tenant token")
	}

	h.WriteMainTF(h.stdProviderHCL() + fmt.Sprintf(`
ephemeral "namespace_tenant_client_certificate" "c" {
  public_key_pem = %q
  permissions = [
    {
      resource_type = "tenant"
      resource_id   = ""
      actions       = ["admin"]
    }
  ]
}
`, pubPEM))

	h.Init()
	_, stderr, _ := h.ApplyExpectError(stdTokenEnv())
	if !strings.Contains(stderr, "Authorization Failure") && !strings.Contains(stderr, "PermissionDenied") {
		t.Fatalf("expected PermissionDenied diagnostic, got: %s", stderr)
	}
}

func TestTier2_F4_TenantClientCert_EmptyPublicKeyRejected(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.WriteMainTF(h.stdProviderHCL() + `
ephemeral "namespace_tenant_client_certificate" "c" {
  public_key_pem = ""
}
`)
	h.Init()
	if _, _, err := h.Validate(); err == nil {
		t.Fatal("expected validate error for empty public_key_pem")
	}
}

func TestTier2_F4_TenantClientCert_UnauthenticatedRedacted(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	const leaked = "nsct_f4_secret_leak"
	pubPEM := generatePublicKeyPEM(t, "ec")
	h.Tenant.ExchangeTenantTokenForClientCertFunc = func(ctx context.Context, req *iamv1beta.ExchangeTenantTokenForClientCertRequest) (*iamv1beta.ExchangeTenantTokenForClientCertResponse, error) {
		return nil, status.Errorf(codes.Unauthenticated, "invalid bearer token %s", leaked)
	}

	h.WriteMainTF(h.stdProviderHCL() + fmt.Sprintf(`
ephemeral "namespace_tenant_client_certificate" "c" {
  public_key_pem = %q
}
`, pubPEM))

	h.Init()
	out, errOut, _ := h.ApplyExpectError(stdTokenEnv())
	h.AssertNoSecretsInArtifacts([]string{leaked}, out, errOut)
}

// --- F5 Tier 2: Provider keyless OIDC auth (already registered in M1) ---

func TestTier2_F5_ProviderOIDC_HCLConflictWithTokenAndTokenFile(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.WriteMainTF(tfHeader() + fmt.Sprintf(`
provider "namespace" {
  token           = "nsct_conflict_1"
  oidc_token      = "eyJ.oidc.conflict"
  tenant_id       = "t_1"
  global_endpoint = %q
  iam_endpoint    = %q
}

data "namespace_github_runner_profiles" "all" {}
`, h.GlobalURL(), h.IAMURL()))

	h.Init()
	_, stderr, err := h.Validate()
	if err == nil {
		t.Fatal("expected ConflictsWith validation error when token and oidc_token are both set")
	}
	if !strings.Contains(stderr, "Conflicting") && !strings.Contains(stderr, "cannot be specified") {
		t.Fatalf("expected conflict diagnostic, got: %s", stderr)
	}

	h.WriteMainTF(tfHeader() + fmt.Sprintf(`
provider "namespace" {
  token_file      = "/tmp/nonexistent-token.json"
  tenant_id       = "t_1"
  global_endpoint = %q
  iam_endpoint    = %q
}

data "namespace_github_runner_profiles" "all" {}
`, h.GlobalURL(), h.IAMURL()))

	if _, stderr2, err2 := h.Validate(); err2 == nil {
		t.Fatalf("expected ConflictsWith error when token_file and tenant_id are set")
	} else if !strings.Contains(stderr2, "Conflicting") && !strings.Contains(stderr2, "cannot be specified") {
		t.Fatalf("expected conflict diagnostic for token_file+tenant_id, got: %s", stderr2)
	}
}

func TestTier2_F5_ProviderOIDC_EnvConflictWithNSCToken(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.WriteMainTF(tfHeader() + fmt.Sprintf(`
provider "namespace" {
  global_endpoint = %q
  iam_endpoint    = %q
}

data "namespace_github_runner_profiles" "all" {}
`, h.GlobalURL(), h.IAMURL()))

	h.Init()
	env := []string{
		"NSC_TOKEN=nsct_env_conflict",
		"NSC_OIDC_TOKEN=" + makeTestJWT("conflict", time.Now().Add(5*time.Minute)),
		"NSC_TENANT_ID=t_conflict",
	}
	out, errOut, _ := h.ApplyExpectError(env)
	if !containsNormalized(errOut, "NSC_TOKEN/NSC_TOKEN_FILE cannot be combined with NSC_OIDC_TOKEN/NSC_TENANT_ID") {
		t.Fatalf("expected env conflict error, got stdout=%s stderr=%s", out, errOut)
	}
	h.AssertNoSecretsInArtifacts([]string{"nsct_env_conflict"}, out, errOut)
}

func TestTier2_F5_ProviderOIDC_PartialPairsFailClosed(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.WriteMainTF(tfHeader() + fmt.Sprintf(`
provider "namespace" {
  tenant_id       = "t_partial_only"
  global_endpoint = %q
  iam_endpoint    = %q
}

data "namespace_github_runner_profiles" "all" {}
`, h.GlobalURL(), h.IAMURL()))

	h.Init()
	_, errOut, _ := h.ApplyExpectError(nil)
	if !strings.Contains(errOut, "without oidc_token") {
		t.Fatalf("expected partial pair error for HCL tenant_id without oidc_token, got: %s", errOut)
	}

	h.WriteMainTF(tfHeader() + fmt.Sprintf(`
provider "namespace" {
  global_endpoint = %q
  iam_endpoint    = %q
}

data "namespace_github_runner_profiles" "all" {}
`, h.GlobalURL(), h.IAMURL()))

	envOnlyOIDC := []string{"NSC_OIDC_TOKEN=" + makeTestJWT("partial", time.Now().Add(5*time.Minute))}
	_, errOut2, _ := h.ApplyExpectError(envOnlyOIDC)
	if !containsNormalized(errOut2, "is set without NSC_TENANT_ID") {
		t.Fatalf("expected partial pair error for NSC_OIDC_TOKEN without NSC_TENANT_ID, got: %s", errOut2)
	}
}

func TestTier2_F5_ProviderOIDC_UnknownOIDCTokenDeferral(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Token.IssueTenantTokenWithOIDCFunc = func(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
		return &iamv1beta.IssueTenantTokenResponse{BearerToken: "nsct_after_target_apply"}, nil
	}
	h.Profile.ListProfilesFunc = func(ctx context.Context, req *emptypb.Empty) (*githubv1beta.ListProfilesResponse, error) {
		return &githubv1beta.ListProfilesResponse{}, nil
	}

	h.WriteMainTF(tfHeader() + fmt.Sprintf(`
resource "terraform_data" "oidc_holder" {
  input = %q
}

provider "namespace" {
  oidc_token      = terraform_data.oidc_holder.output
  tenant_id       = "t_defer"
  global_endpoint = %q
  iam_endpoint    = %q
}

data "namespace_github_runner_profiles" "all" {}
`, makeTestJWT("deferred", time.Now().Add(10*time.Minute)), h.GlobalURL(), h.IAMURL()))

	h.Init()
	// Without deferral capability, Terraform CLI reports unknown provider config before any OIDC exchange.
	_, planErr, err := h.Plan(nil)
	if err == nil {
		t.Fatalf("expected plan with unknown provider oidc_token to fail closed when deferral is disabled")
	}
	if !strings.Contains(planErr, "Provider Configuration Is Unknown") {
		t.Fatalf("expected Provider Configuration Is Unknown diagnostic, got: %s", planErr)
	}
	h.AssertRPCNotCalled("/namespace.cloud.iam.v1beta.TokenService/IssueTenantTokenWithOIDC")

	// Once upstream resource is applied, provider config becomes known and apply succeeds.
	h.Apply(nil, "-target=terraform_data.oidc_holder")
	h.Apply(nil)
	h.AssertRPCCalled("/namespace.cloud.iam.v1beta.TokenService/IssueTenantTokenWithOIDC")
}

func TestTier2_F5_ProviderOIDC_IAMAuthFailureRedacted(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	oidcJWT := makeTestJWT("bad-oidc-subject", time.Now().Add(5*time.Minute))
	h.Token.IssueTenantTokenWithOIDCFunc = func(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
		return nil, status.Errorf(codes.Unauthenticated, "rejected oidc token %s for tenant %s", req.GetOidcToken(), req.GetTenantId())
	}

	h.WriteMainTF(tfHeader() + fmt.Sprintf(`
provider "namespace" {
  global_endpoint = %q
  iam_endpoint    = %q
}

data "namespace_github_runner_profiles" "all" {}
`, h.GlobalURL(), h.IAMURL()))

	h.Init()
	env := []string{
		"NSC_OIDC_TOKEN=" + oidcJWT,
		"NSC_TENANT_ID=t_bad_oidc",
	}
	out, errOut, _ := h.ApplyExpectError(env)
	h.AssertNoSecretsInArtifacts([]string{oidcJWT}, out, errOut)
}

// --- F6 Tier 2: ephemeral "namespace_oidc_tenant_token" ---

func TestTier2_F6_OIDCTenantToken_UnknownInputsDeferral(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)
	writeTokenConsumerModule(h)

	oidcJWT := makeTestJWT("defer-cross", time.Now().Add(10*time.Minute))
	issued := "nsct_deferred_cross_1"

	h.Token.IssueTenantTokenWithOIDCFunc = func(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
		return &iamv1beta.IssueTenantTokenResponse{BearerToken: issued}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + fmt.Sprintf(`
resource "terraform_data" "trigger" {
  input = "tenant_def_1"
}

ephemeral "namespace_oidc_tenant_token" "tok" {
  tenant_id  = terraform_data.trigger.output
  oidc_token = %q
}

module "consumer" {
  source       = "./modules/tok_consumer"
  bearer_token = ephemeral.namespace_oidc_tenant_token.tok.bearer_token
}
`, oidcJWT))

	h.Init()
	_, planErr, err := h.Plan(stdTokenEnv())
	h.AssertRPCNotCalled("/namespace.cloud.iam.v1beta.TokenService/IssueTenantTokenWithOIDC")
	if err != nil {
		if !containsNormalized(planErr, "Unknown Ephemeral Resource Configuration") {
			t.Fatalf("unexpected plan error: %v\n%s", err, planErr)
		}
		h.Apply(stdTokenEnv(), "-target=terraform_data.trigger")
	}

	applyOut, applyErr := h.Apply(stdTokenEnv())
	h.AssertRPCCalled("/namespace.cloud.iam.v1beta.TokenService/IssueTenantTokenWithOIDC")
	h.AssertNoSecretsInArtifacts([]string{oidcJWT, issued}, applyOut, applyErr)
}

func TestTier2_F6_OIDCTenantToken_InvalidDurationSecsZero(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.WriteMainTF(h.stdProviderHCL() + `
ephemeral "namespace_oidc_tenant_token" "tok" {
  tenant_id     = "t_1"
  oidc_token    = "eyJ.a.b"
  duration_secs = 0
}
`)
	h.Init()
	if _, _, err := h.Validate(); err == nil {
		t.Fatal("expected validate error for duration_secs = 0")
	}
}

func TestTier2_F6_OIDCTenantToken_EmptyTenantIDRejected(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.WriteMainTF(h.stdProviderHCL() + `
ephemeral "namespace_oidc_tenant_token" "tok" {
  tenant_id  = ""
  oidc_token = "eyJ.a.b"
}
`)
	h.Init()
	if _, _, err := h.Validate(); err == nil {
		t.Fatal("expected validate error for empty tenant_id")
	}
}

func TestTier2_F6_OIDCTenantToken_UnauthenticatedRedacted(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	oidcJWT := makeTestJWT("leak-probe-f6", time.Now().Add(5*time.Minute))
	h.Token.IssueTenantTokenWithOIDCFunc = func(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
		return nil, status.Errorf(codes.Unauthenticated, "invalid oidc_token=%s", req.GetOidcToken())
	}

	h.WriteMainTF(h.stdProviderHCL() + `
variable "cross_oidc" {
  type      = string
  sensitive = true
  ephemeral = true
}

ephemeral "namespace_oidc_tenant_token" "tok" {
  tenant_id  = "t_bad"
  oidc_token = var.cross_oidc
}
`)
	env := append(stdTokenEnv(), "TF_VAR_cross_oidc="+oidcJWT)
	h.Init()
	out, errOut, _ := h.ApplyExpectError(env)
	h.AssertNoSecretsInArtifacts([]string{oidcJWT}, out, errOut)
}

func TestTier2_F6_OIDCTenantToken_PermissionDeniedRedacted(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	const leaked = "nsct_f6_perm_leak"
	h.Token.IssueTenantTokenWithOIDCFunc = func(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
		return nil, status.Errorf(codes.PermissionDenied, "caller denied: %s", leaked)
	}

	h.WriteMainTF(h.stdProviderHCL() + `
ephemeral "namespace_oidc_tenant_token" "tok" {
  tenant_id  = "t_denied"
  oidc_token = "eyJ.a.b"
}
`)
	h.Init()
	out, errOut, _ := h.ApplyExpectError(stdTokenEnv())
	h.AssertNoSecretsInArtifacts([]string{leaked}, out, errOut)
}

// --- F13 Tier 2: data "namespace_tenant_groups" ---

func TestTier2_F13_TenantGroups_EmptyList(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Tenant.ListTenantGroupsFunc = func(ctx context.Context, req *iamv1beta.ListTenantGroupsRequest) (*iamv1beta.ListTenantGroupsResponse, error) {
		return &iamv1beta.ListTenantGroupsResponse{TenantGroups: nil}, nil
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
	if outs["count"].Value != float64(0) {
		t.Fatalf("expected 0 groups, got %v", outs["count"].Value)
	}
}

func TestTier2_F13_TenantGroups_PermissionDeniedNonPartner(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	const leaked = "nsct_f13_partner_leak"
	h.Tenant.ListTenantGroupsFunc = func(ctx context.Context, req *iamv1beta.ListTenantGroupsRequest) (*iamv1beta.ListTenantGroupsResponse, error) {
		return nil, status.Errorf(codes.PermissionDenied, "partner credentials required; token=%s", leaked)
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_tenant_groups" "all" {}
`)
	h.Init()
	out, errOut, _ := h.ApplyExpectError(stdTokenEnv())
	h.AssertNoSecretsInArtifacts([]string{leaked}, out, errOut)
}

func TestTier2_F13_TenantGroups_PolicyTieBreakByValue(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Tenant.ListTenantGroupsFunc = func(ctx context.Context, req *iamv1beta.ListTenantGroupsRequest) (*iamv1beta.ListTenantGroupsResponse, error) {
		return &iamv1beta.ListTenantGroupsResponse{
			TenantGroups: []*iamv1beta.ListTenantGroupsResponse_TenantGroup{
				{
					Name: "grp1",
					Policies: []*iamv1beta.TenantGroupPolicy{
						{Policy: "same.Policy", Value: "b"},
						{Policy: "same.Policy", Value: "a"},
					},
				},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_tenant_groups" "all" {}

output "vals" {
  value = [for p in data.namespace_tenant_groups.all.tenant_groups[0].policies : p.value]
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	vals := outs["vals"].Value.([]any)
	if len(vals) != 2 || vals[0] != "a" || vals[1] != "b" {
		t.Fatalf("expected sorted policy values [a b], got %v", vals)
	}
}

func TestTier2_F13_TenantGroups_UnavailableRetriedThenSucceeds(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	var attempts atomic.Int32
	h.Tenant.ListTenantGroupsFunc = func(ctx context.Context, req *iamv1beta.ListTenantGroupsRequest) (*iamv1beta.ListTenantGroupsResponse, error) {
		if attempts.Add(1) < 3 {
			return nil, status.Errorf(codes.Unavailable, "retry me")
		}
		return &iamv1beta.ListTenantGroupsResponse{
			TenantGroups: []*iamv1beta.ListTenantGroupsResponse_TenantGroup{{Name: "ok-grp"}},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_tenant_groups" "all" {}

output "name" {
  value = data.namespace_tenant_groups.all.tenant_groups[0].name
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["name"].Value != "ok-grp" {
		t.Fatalf("expected ok-grp, got %v", outs["name"].Value)
	}
}

func TestTier2_F13_TenantGroups_EmptyPoliciesAndVersions(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Tenant.ListTenantGroupsFunc = func(ctx context.Context, req *iamv1beta.ListTenantGroupsRequest) (*iamv1beta.ListTenantGroupsResponse, error) {
		return &iamv1beta.ListTenantGroupsResponse{
			TenantGroups: []*iamv1beta.ListTenantGroupsResponse_TenantGroup{
				{Name: "empty-grp", Policies: nil, Versions: nil},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_tenant_groups" "all" {}

output "pol_len" {
  value = length(data.namespace_tenant_groups.all.tenant_groups[0].policies)
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["pol_len"].Value != float64(0) {
		t.Fatalf("expected 0 policies, got %v", outs["pol_len"].Value)
	}
}

// --- F14 Tier 2: data "namespace_revokable_tokens" ---

func TestTier2_F14_RevokableTokens_EmptyList(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Token.ListRevokableTokensFunc = func(ctx context.Context, req *iamv1beta.ListRevokableTokensRequest) (*iamv1beta.ListRevokableTokensResponse, error) {
		return &iamv1beta.ListRevokableTokensResponse{}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_revokable_tokens" "all" {}

output "count" {
  value = length(data.namespace_revokable_tokens.all.tokens)
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["count"].Value != float64(0) {
		t.Fatalf("expected 0 tokens, got %v", outs["count"].Value)
	}
}

func TestTier2_F14_RevokableTokens_PaginationCycleAborts(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Token.ListRevokableTokensFunc = func(ctx context.Context, req *iamv1beta.ListRevokableTokensRequest) (*iamv1beta.ListRevokableTokensResponse, error) {
		return &iamv1beta.ListRevokableTokensResponse{
			Tokens:           []*iamv1beta.RevokableToken{{TokenId: "tok_loop", Name: "loop"}},
			PaginationCursor: []byte("stuck-cursor"),
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_revokable_tokens" "all" {}
`)
	h.Init()
	_, stderr, _ := h.ApplyExpectError(stdTokenEnv())
	if !strings.Contains(strings.ToLower(stderr), "cycle") && !strings.Contains(strings.ToLower(stderr), "cursor") {
		t.Fatalf("expected pagination cycle error, got: %s", stderr)
	}
}

func TestTier2_F14_RevokableTokens_UnknownIncludeRevokedDeferral(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Token.ListRevokableTokensFunc = func(ctx context.Context, req *iamv1beta.ListRevokableTokensRequest) (*iamv1beta.ListRevokableTokensResponse, error) {
		return &iamv1beta.ListRevokableTokensResponse{
			Tokens: []*iamv1beta.RevokableToken{{TokenId: "tok_def", Name: "def", State: iamv1beta.RevokableToken_ACTIVE}},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
resource "terraform_data" "flag" {
  input = true
}

data "namespace_revokable_tokens" "all" {
  include_revoked = terraform_data.flag.output
}

output "count" {
  value = length(data.namespace_revokable_tokens.all.tokens)
}
`)
	h.Init()
	_, planErr, err := h.Plan(stdTokenEnv())
	h.AssertRPCNotCalled("/namespace.cloud.iam.v1beta.TokenService/ListRevokableTokens")
	if err != nil {
		if !containsNormalized(planErr, "Unknown Data Source Configuration") {
			t.Fatalf("unexpected plan error: %v\n%s", err, planErr)
		}
		h.Apply(stdTokenEnv(), "-target=terraform_data.flag")
	}

	h.Apply(stdTokenEnv())
	h.AssertRPCCalled("/namespace.cloud.iam.v1beta.TokenService/ListRevokableTokens")
}

func TestTier2_F14_RevokableTokens_NullableTimestampsAndTieBreak(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	ts := timestamppb.New(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	h.Token.ListRevokableTokensFunc = func(ctx context.Context, req *iamv1beta.ListRevokableTokensRequest) (*iamv1beta.ListRevokableTokensResponse, error) {
		return &iamv1beta.ListRevokableTokensResponse{
			Tokens: []*iamv1beta.RevokableToken{
				{TokenId: "tok_b", TenantId: "t_1", Name: "b", CreatedAt: ts, ExpiresAt: nil, RevokedAt: nil, Scope: iamv1beta.RevokableToken_TENANT_MEMBERSHIP_SCOPE, State: iamv1beta.RevokableToken_ACTIVE},
				{TokenId: "tok_a", TenantId: "t_1", Name: "a", CreatedAt: ts, ExpiresAt: nil, RevokedAt: nil, Scope: iamv1beta.RevokableToken_TENANT_MEMBERSHIP_SCOPE, State: iamv1beta.RevokableToken_ACTIVE},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_revokable_tokens" "all" {}

output "ids" {
  value = [for t in data.namespace_revokable_tokens.all.tokens : t.token_id]
}

output "expires_is_null" {
  value = data.namespace_revokable_tokens.all.tokens[0].expires_at == null
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	ids := outs["ids"].Value.([]any)
	if len(ids) != 2 || ids[0] != "tok_a" || ids[1] != "tok_b" {
		t.Fatalf("expected tie-broken [tok_a tok_b], got %v", ids)
	}
	if outs["expires_is_null"].Value != true {
		t.Fatalf("expected expires_at == null for unlimited token, got %v", outs["expires_is_null"].Value)
	}
}

func TestTier2_F14_RevokableTokens_PermissionDeniedRedacted(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	leaked := strings.Join([]string{"nsrt", "secret", "revokable", "leak", "f14"}, "_")
	h.Token.ListRevokableTokensFunc = func(ctx context.Context, req *iamv1beta.ListRevokableTokensRequest) (*iamv1beta.ListRevokableTokensResponse, error) {
		return nil, status.Errorf(codes.PermissionDenied, "denied token %s", leaked)
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_revokable_tokens" "all" {}
`)
	h.Init()
	out, errOut, _ := h.ApplyExpectError(stdTokenEnv())
	h.AssertNoSecretsInArtifacts([]string{leaked}, out, errOut)
}
