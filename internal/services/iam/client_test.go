package iam_test

import (
	"context"
	"sync/atomic"
	"testing"

	iamv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/iam/v1beta"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/bsuv/terraform-provider-namespace/internal/services/iam"
	"github.com/bsuv/terraform-provider-namespace/internal/testutil"
)

func TestDomainClient_M3AuthHeaderIsolation(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	var oidcAuthHeaders []string
	var certAuthHeaders []string
	var groupsAuthHeaders []string
	var tokensAuthHeaders []string

	srv.Token.IssueTenantTokenWithOIDCFunc = func(callCtx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
		if md, ok := metadata.FromIncomingContext(callCtx); ok {
			oidcAuthHeaders = append([]string(nil), md.Get("authorization")...)
		}
		return &iamv1beta.IssueTenantTokenResponse{BearerToken: "nsct_issued"}, nil
	}
	srv.Tenant.ExchangeTenantTokenForClientCertFunc = func(callCtx context.Context, req *iamv1beta.ExchangeTenantTokenForClientCertRequest) (*iamv1beta.ExchangeTenantTokenForClientCertResponse, error) {
		if md, ok := metadata.FromIncomingContext(callCtx); ok {
			certAuthHeaders = append([]string(nil), md.Get("authorization")...)
		}
		return &iamv1beta.ExchangeTenantTokenForClientCertResponse{ClientCertificatePem: "CERT"}, nil
	}
	srv.Tenant.ListTenantGroupsFunc = func(callCtx context.Context, req *iamv1beta.ListTenantGroupsRequest) (*iamv1beta.ListTenantGroupsResponse, error) {
		if md, ok := metadata.FromIncomingContext(callCtx); ok {
			groupsAuthHeaders = append([]string(nil), md.Get("authorization")...)
		}
		return &iamv1beta.ListTenantGroupsResponse{}, nil
	}
	srv.Token.ListRevokableTokensFunc = func(callCtx context.Context, req *iamv1beta.ListRevokableTokensRequest) (*iamv1beta.ListRevokableTokensResponse, error) {
		if md, ok := metadata.FromIncomingContext(callCtx); ok {
			tokensAuthHeaders = append([]string(nil), md.Get("authorization")...)
		}
		return &iamv1beta.ListRevokableTokensResponse{}, nil
	}

	// testutil.NewTestClient configures StaticTokenSource("test-token-nsct-12345")
	cl := testutil.NewTestClient(t, srv)
	dc := iam.NewDomainClient(cl)

	if _, err := dc.IssueTenantTokenWithOIDC(ctx, &iamv1beta.IssueTenantTokenWithOIDCRequest{
		TenantId:  "tnt_1",
		OidcToken: "oidc.jwt.value",
	}); err != nil {
		t.Fatalf("IssueTenantTokenWithOIDC failed: %v", err)
	}
	if len(oidcAuthHeaders) != 0 {
		t.Fatalf("SECURITY VIOLATION: IssueTenantTokenWithOIDC must NOT send authorization header, got %v", oidcAuthHeaders)
	}

	if _, err := dc.ExchangeTenantTokenForClientCert(ctx, &iamv1beta.ExchangeTenantTokenForClientCertRequest{
		PublicKeyPem: "PUB",
	}); err != nil {
		t.Fatalf("ExchangeTenantTokenForClientCert failed: %v", err)
	}
	if len(certAuthHeaders) != 1 || certAuthHeaders[0] != "Bearer test-token-nsct-12345" {
		t.Fatalf("expected authorization header on ExchangeTenantTokenForClientCert, got %v", certAuthHeaders)
	}

	if _, err := dc.ListTenantGroups(ctx, &iamv1beta.ListTenantGroupsRequest{}); err != nil {
		t.Fatalf("ListTenantGroups failed: %v", err)
	}
	if len(groupsAuthHeaders) != 1 || groupsAuthHeaders[0] != "Bearer test-token-nsct-12345" {
		t.Fatalf("expected authorization header on ListTenantGroups, got %v", groupsAuthHeaders)
	}

	if _, err := dc.ListRevokableTokens(ctx, &iamv1beta.ListRevokableTokensRequest{}); err != nil {
		t.Fatalf("ListRevokableTokens failed: %v", err)
	}
	if len(tokensAuthHeaders) != 1 || tokensAuthHeaders[0] != "Bearer test-token-nsct-12345" {
		t.Fatalf("expected authorization header on ListRevokableTokens, got %v", tokensAuthHeaders)
	}
}

func TestDomainClient_M3RetryAndFailFastPolicies(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	var certAttempts atomic.Int32
	srv.Tenant.ExchangeTenantTokenForClientCertFunc = func(ctx context.Context, req *iamv1beta.ExchangeTenantTokenForClientCertRequest) (*iamv1beta.ExchangeTenantTokenForClientCertResponse, error) {
		certAttempts.Add(1)
		return nil, status.Error(codes.Unavailable, "transient error")
	}

	var oidcAttempts atomic.Int32
	srv.Token.IssueTenantTokenWithOIDCFunc = func(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
		oidcAttempts.Add(1)
		return nil, status.Error(codes.Unavailable, "transient error")
	}

	var listGroupsAttempts atomic.Int32
	srv.Tenant.ListTenantGroupsFunc = func(ctx context.Context, req *iamv1beta.ListTenantGroupsRequest) (*iamv1beta.ListTenantGroupsResponse, error) {
		if listGroupsAttempts.Add(1) == 1 {
			return nil, status.Error(codes.Unavailable, "transient error")
		}
		return &iamv1beta.ListTenantGroupsResponse{}, nil
	}

	var listTokensAttempts atomic.Int32
	srv.Token.ListRevokableTokensFunc = func(ctx context.Context, req *iamv1beta.ListRevokableTokensRequest) (*iamv1beta.ListRevokableTokensResponse, error) {
		if listTokensAttempts.Add(1) == 1 {
			return nil, status.Error(codes.Unavailable, "transient error")
		}
		return &iamv1beta.ListRevokableTokensResponse{}, nil
	}

	cl := testutil.NewTestClient(t, srv)
	dc := iam.NewDomainClient(cl)

	// Token issuance RPCs must be fail-fast (1 attempt, no retry)
	if _, err := dc.ExchangeTenantTokenForClientCert(ctx, &iamv1beta.ExchangeTenantTokenForClientCertRequest{PublicKeyPem: "PUB"}); err == nil {
		t.Fatal("expected error from ExchangeTenantTokenForClientCert on Unavailable")
	}
	if got := certAttempts.Load(); got != 1 {
		t.Fatalf("expected ExchangeTenantTokenForClientCert fail-fast 1 attempt, got %d", got)
	}

	if _, err := dc.IssueTenantTokenWithOIDC(ctx, &iamv1beta.IssueTenantTokenWithOIDCRequest{TenantId: "t1", OidcToken: "tok"}); err == nil {
		t.Fatal("expected error from IssueTenantTokenWithOIDC on Unavailable")
	}
	if got := oidcAttempts.Load(); got != 1 {
		t.Fatalf("expected IssueTenantTokenWithOIDC fail-fast 1 attempt, got %d", got)
	}

	// Read RPCs must retry transient Unavailable errors
	if _, err := dc.ListTenantGroups(ctx, &iamv1beta.ListTenantGroupsRequest{}); err != nil {
		t.Fatalf("expected ListTenantGroups to recover on retry, got %v", err)
	}
	if got := listGroupsAttempts.Load(); got != 2 {
		t.Fatalf("expected 2 attempts for ListTenantGroups, got %d", got)
	}

	if _, err := dc.ListRevokableTokens(ctx, &iamv1beta.ListRevokableTokensRequest{}); err != nil {
		t.Fatalf("expected ListRevokableTokens to recover on retry, got %v", err)
	}
	if got := listTokensAttempts.Load(); got != 2 {
		t.Fatalf("expected 2 attempts for ListRevokableTokens, got %d", got)
	}
}
