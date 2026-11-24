package buildkite

import (
	"context"

	buildkitepb "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/buildkite"

	"github.com/bsuv/terraform-provider-namespace/internal/client"
)

// ServiceClient defines the gRPC client operations required by Buildkite queue services.
type ServiceClient interface {
	GetQueue(ctx context.Context, req *buildkitepb.GetQueueRequest) (*buildkitepb.QueueResponse, error)
	ListQueues(ctx context.Context, req *buildkitepb.ListQueuesRequest) (*buildkitepb.ListQueuesResponse, error)
	UpdateQueue(ctx context.Context, req *buildkitepb.UpdateQueueRequest) (*buildkitepb.QueueResponse, error)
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

// GetQueue fetches a single Buildkite queue by ID using the Global endpoint with idempotent read retry policy.
func (d *DomainClient) GetQueue(ctx context.Context, req *buildkitepb.GetQueueRequest) (*buildkitepb.QueueResponse, error) {
	cli, err := d.client.QueueClient(ctx)
	if err != nil {
		return nil, err
	}
	return client.ExecuteIdempotentRead(ctx, func(callCtx context.Context) (*buildkitepb.QueueResponse, error) {
		return cli.GetQueue(callCtx, req)
	})
}

// ListQueues lists all Buildkite queues in the workspace using the Global endpoint with idempotent read retry policy.
func (d *DomainClient) ListQueues(ctx context.Context, req *buildkitepb.ListQueuesRequest) (*buildkitepb.ListQueuesResponse, error) {
	cli, err := d.client.QueueClient(ctx)
	if err != nil {
		return nil, err
	}
	return client.ExecuteIdempotentRead(ctx, func(callCtx context.Context) (*buildkitepb.ListQueuesResponse, error) {
		return cli.ListQueues(callCtx, req)
	})
}

// UpdateQueue replaces a Buildkite queue's settings using the Global endpoint with fail-fast mutating policy.
func (d *DomainClient) UpdateQueue(ctx context.Context, req *buildkitepb.UpdateQueueRequest) (*buildkitepb.QueueResponse, error) {
	cli, err := d.client.QueueClient(ctx)
	if err != nil {
		return nil, err
	}
	return client.ExecuteMutating(ctx, func(callCtx context.Context) (*buildkitepb.QueueResponse, error) {
		return cli.UpdateQueue(callCtx, req)
	})
}
