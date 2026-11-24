package network

import (
	"context"

	networkv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/network/v1beta"

	"github.com/bsuv/terraform-provider-namespace/internal/client"
)

// ServiceClient defines the read-only gRPC client operations required by Network Egress services.
// Mutating RPCs (CreateEgressPolicy, UpdateEgressPolicy) are intentionally omitted (deferred per R7).
type ServiceClient interface {
	GetEgressPolicy(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error)
	ListEgressPolicies(ctx context.Context, req *networkv1beta.ListEgressPoliciesRequest) (*networkv1beta.ListEgressPoliciesResponse, error)
}

var _ ServiceClient = (*DomainClient)(nil)

// DomainClient adapts *client.Client to ServiceClient applying RPC policies.
type DomainClient struct {
	client *client.Client
}

// NewDomainClient creates a new DomainClient wrapping the provider Client bundle.
func NewDomainClient(c *client.Client) *DomainClient {
	return &DomainClient{client: c}
}

// GetEgressPolicy fetches a single egress policy by tag using the Global endpoint with idempotent read retry policy.
func (d *DomainClient) GetEgressPolicy(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
	cli, err := d.client.EgressPolicyClient(ctx)
	if err != nil {
		return nil, err
	}
	return client.ExecuteIdempotentRead(ctx, func(callCtx context.Context) (*networkv1beta.GetEgressPolicyResponse, error) {
		return cli.GetEgressPolicy(callCtx, req)
	})
}

// ListEgressPolicies lists all workspace egress policies using the Global endpoint with idempotent read retry policy.
func (d *DomainClient) ListEgressPolicies(ctx context.Context, req *networkv1beta.ListEgressPoliciesRequest) (*networkv1beta.ListEgressPoliciesResponse, error) {
	cli, err := d.client.EgressPolicyClient(ctx)
	if err != nil {
		return nil, err
	}
	return client.ExecuteIdempotentRead(ctx, func(callCtx context.Context) (*networkv1beta.ListEgressPoliciesResponse, error) {
		return cli.ListEgressPolicies(callCtx, req)
	})
}
