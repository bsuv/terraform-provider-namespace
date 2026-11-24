package iam

import (
	"context"

	iamv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/iam/v1beta"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/bsuv/terraform-provider-namespace/internal/client"
)

// ServiceClient defines the gRPC client operations required by IAM services.
type ServiceClient interface {
	EnsureTenantGroup(ctx context.Context, req *iamv1beta.EnsureTenantGroupRequest) (*iamv1beta.TenantGroupResponse, error)
	DescribeTenantGroup(ctx context.Context, req *iamv1beta.TenantGroupReference) (*iamv1beta.DescribeTenantGroupResponse, error)
	DeleteTenantGroup(ctx context.Context, req *iamv1beta.TenantGroupReference) (*emptypb.Empty, error)
	ListTenantGroups(ctx context.Context, req *iamv1beta.ListTenantGroupsRequest) (*iamv1beta.ListTenantGroupsResponse, error)
	ListTenantMembers(ctx context.Context, req *iamv1beta.ListTenantMembersRequest) (*iamv1beta.ListTenantMembersResponse, error)
	IssueTenantToken(ctx context.Context, req *iamv1beta.IssueTenantTokenRequest) (*iamv1beta.IssueTenantTokenResponse, error)
	IssueTenantTokenWithOIDC(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error)
	IssueIdToken(ctx context.Context, req *iamv1beta.IssueIdTokenRequest) (*iamv1beta.IssueIdTokenResponse, error)
	IssueTenantClientCertificate(ctx context.Context, req *iamv1beta.IssueTenantClientCertificateRequest) (*iamv1beta.IssueTenantClientCertificateResponse, error)
	ExchangeTenantTokenForClientCert(ctx context.Context, req *iamv1beta.ExchangeTenantTokenForClientCertRequest) (*iamv1beta.ExchangeTenantTokenForClientCertResponse, error)
	ListRevokableTokens(ctx context.Context, req *iamv1beta.ListRevokableTokensRequest) (*iamv1beta.ListRevokableTokensResponse, error)
}

// DomainClient adapts *client.Client to ServiceClient applying RPC policies.
type DomainClient struct {
	client *client.Client
}

// NewDomainClient creates a new DomainClient wrapping the provider Client bundle.
func NewDomainClient(c *client.Client) *DomainClient {
	return &DomainClient{client: c}
}

// EnsureTenantGroup creates or updates a tenant group with fail-fast mutating deadline policy.
func (d *DomainClient) EnsureTenantGroup(ctx context.Context, req *iamv1beta.EnsureTenantGroupRequest) (*iamv1beta.TenantGroupResponse, error) {
	cli, err := d.client.TenantClient(ctx)
	if err != nil {
		return nil, err
	}
	return client.ExecuteMutating(ctx, func(callCtx context.Context) (*iamv1beta.TenantGroupResponse, error) {
		return cli.EnsureTenantGroup(callCtx, req)
	})
}

// DescribeTenantGroup fetches tenant group details by name with idempotent read retry policy.
func (d *DomainClient) DescribeTenantGroup(ctx context.Context, req *iamv1beta.TenantGroupReference) (*iamv1beta.DescribeTenantGroupResponse, error) {
	cli, err := d.client.TenantClient(ctx)
	if err != nil {
		return nil, err
	}
	return client.ExecuteIdempotentRead(ctx, func(callCtx context.Context) (*iamv1beta.DescribeTenantGroupResponse, error) {
		return cli.DescribeTenantGroup(callCtx, req)
	})
}

// DeleteTenantGroup deletes a tenant group by name with fail-fast mutating deadline policy.
func (d *DomainClient) DeleteTenantGroup(ctx context.Context, req *iamv1beta.TenantGroupReference) (*emptypb.Empty, error) {
	cli, err := d.client.TenantClient(ctx)
	if err != nil {
		return nil, err
	}
	return client.ExecuteMutating(ctx, func(callCtx context.Context) (*emptypb.Empty, error) {
		return cli.DeleteTenantGroup(callCtx, req)
	})
}

// ListTenantMembers lists all members in the current workspace/tenant with idempotent read retry policy.
func (d *DomainClient) ListTenantMembers(ctx context.Context, req *iamv1beta.ListTenantMembersRequest) (*iamv1beta.ListTenantMembersResponse, error) {
	cli, err := d.client.TenantMembershipClient(ctx)
	if err != nil {
		return nil, err
	}
	return client.ExecuteIdempotentRead(ctx, func(callCtx context.Context) (*iamv1beta.ListTenantMembersResponse, error) {
		return cli.ListTenantMembers(callCtx, req)
	})
}

// IssueTenantToken issues a short-lived tenant bearer token using partner credentials (30s deadline).
func (d *DomainClient) IssueTenantToken(ctx context.Context, req *iamv1beta.IssueTenantTokenRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
	cli, err := d.client.TokenClient(ctx)
	if err != nil {
		return nil, err
	}
	return client.ExecuteTokenIssuance(ctx, func(callCtx context.Context) (*iamv1beta.IssueTenantTokenResponse, error) {
		return cli.IssueTenantToken(callCtx, req)
	})
}

// IssueIdToken issues a short-lived OIDC ID token using tenant federation credentials (30s deadline).
func (d *DomainClient) IssueIdToken(ctx context.Context, req *iamv1beta.IssueIdTokenRequest) (*iamv1beta.IssueIdTokenResponse, error) {
	cli, err := d.client.TokenClient(ctx)
	if err != nil {
		return nil, err
	}
	return client.ExecuteTokenIssuance(ctx, func(callCtx context.Context) (*iamv1beta.IssueIdTokenResponse, error) {
		return cli.IssueIdToken(callCtx, req)
	})
}

// IssueTenantClientCertificate issues an X.509 client certificate using trusted authority JWT (30s deadline).
func (d *DomainClient) IssueTenantClientCertificate(ctx context.Context, req *iamv1beta.IssueTenantClientCertificateRequest) (*iamv1beta.IssueTenantClientCertificateResponse, error) {
	cli, err := d.client.TenantClient(ctx)
	if err != nil {
		return nil, err
	}
	return client.ExecuteTokenIssuance(ctx, func(callCtx context.Context) (*iamv1beta.IssueTenantClientCertificateResponse, error) {
		return cli.IssueTenantClientCertificate(callCtx, req)
	})
}

// ExchangeTenantTokenForClientCert exchanges tenant Bearer credentials for an X.509 client certificate (30s deadline, fail-fast).
func (d *DomainClient) ExchangeTenantTokenForClientCert(ctx context.Context, req *iamv1beta.ExchangeTenantTokenForClientCertRequest) (*iamv1beta.ExchangeTenantTokenForClientCertResponse, error) {
	cli, err := d.client.TenantClient(ctx)
	if err != nil {
		return nil, err
	}
	return client.ExecuteTokenIssuance(ctx, func(callCtx context.Context) (*iamv1beta.ExchangeTenantTokenForClientCertResponse, error) {
		return cli.ExchangeTenantTokenForClientCert(callCtx, req)
	})
}

// IssueTenantTokenWithOIDC exchanges an external OIDC token for a tenant Bearer token without sending provider Bearer credentials (30s deadline, fail-fast).
func (d *DomainClient) IssueTenantTokenWithOIDC(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
	cli, err := d.client.UnauthenticatedTokenClient(ctx)
	if err != nil {
		return nil, err
	}
	return client.ExecuteTokenIssuance(ctx, func(callCtx context.Context) (*iamv1beta.IssueTenantTokenResponse, error) {
		return cli.IssueTenantTokenWithOIDC(callCtx, req)
	})
}

// ListTenantGroups lists all tenant groups owned by the partner account with idempotent read retry policy.
func (d *DomainClient) ListTenantGroups(ctx context.Context, req *iamv1beta.ListTenantGroupsRequest) (*iamv1beta.ListTenantGroupsResponse, error) {
	cli, err := d.client.TenantClient(ctx)
	if err != nil {
		return nil, err
	}
	return client.ExecuteIdempotentRead(ctx, func(callCtx context.Context) (*iamv1beta.ListTenantGroupsResponse, error) {
		return cli.ListTenantGroups(callCtx, req)
	})
}

// ListRevokableTokens lists revokable tokens for the authenticated tenant with paginated read retry policy.
func (d *DomainClient) ListRevokableTokens(ctx context.Context, req *iamv1beta.ListRevokableTokensRequest) (*iamv1beta.ListRevokableTokensResponse, error) {
	cli, err := d.client.TokenClient(ctx)
	if err != nil {
		return nil, err
	}
	return client.ExecutePaginatedRead(ctx, func(callCtx context.Context) (*iamv1beta.ListRevokableTokensResponse, error) {
		return cli.ListRevokableTokens(callCtx, req)
	})
}
