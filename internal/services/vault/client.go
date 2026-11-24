package vault

import (
	"context"

	vaultv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/vault/v1beta"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/bsuv/terraform-provider-namespace/internal/client"
)

// ServiceClient defines the metadata-only gRPC client operations required by Vault metadata consumers.
// Note: DescribeObject and mutating RPCs are intentionally omitted from this interface to enforce
// metadata-only security at compile time.
type ServiceClient interface {
	ListObjects(ctx context.Context, req *vaultv1beta.ListObjectsRequest) (*vaultv1beta.ListObjectsResponse, error)
}

// MetadataServiceClient is an explicit alias for ServiceClient emphasizing metadata-only access.
type MetadataServiceClient = ServiceClient

// SecretLifecycleClient defines the Vault RPCs needed by the managed secret resource.
// DescribeObject is intentionally omitted so the managed resource cannot read plaintext secret values.
type SecretLifecycleClient interface {
	MetadataServiceClient
	CreateObject(ctx context.Context, req *vaultv1beta.CreateObjectRequest) (*vaultv1beta.VaultObjectMetadata, error)
	UpdateObject(ctx context.Context, req *vaultv1beta.UpdateObjectRequest) (*vaultv1beta.VaultObjectMetadata, error)
	DeleteObject(ctx context.Context, req *vaultv1beta.DeleteObjectRequest) (*emptypb.Empty, error)
}

// SecretRevealClient defines the Vault RPC needed by the ephemeral secret resource.
type SecretRevealClient interface {
	DescribeObject(ctx context.Context, req *vaultv1beta.DescribeObjectRequest) (*vaultv1beta.DescribeObjectResponse, error)
}

// SecretServiceClient combines lifecycle and reveal operations for Vault secrets.
type SecretServiceClient interface {
	SecretLifecycleClient
	SecretRevealClient
}

var (
	_ ServiceClient         = (*MetadataClient)(nil)
	_ MetadataServiceClient = (*MetadataClient)(nil)
	_ ServiceClient         = (*DomainClient)(nil)
	_ MetadataServiceClient = (*DomainClient)(nil)
	_ SecretLifecycleClient = (*DomainClient)(nil)
	_ SecretRevealClient    = (*DomainClient)(nil)
	_ SecretServiceClient   = (*DomainClient)(nil)
)

// MetadataClient adapts *client.Client strictly to MetadataServiceClient (ListObjects only).
// Because it does not implement DescribeObject or mutating methods, even runtime type assertions
// against a MetadataClient cannot bypass the metadata-only security boundary.
type MetadataClient struct {
	client *client.Client
}

// NewMetadataClient creates a metadata-only Vault client wrapping the provider Client bundle.
func NewMetadataClient(c *client.Client) *MetadataClient {
	return &MetadataClient{client: c}
}

// ListObjects retrieves secret metadata list with idempotent read retry policy.
func (m *MetadataClient) ListObjects(ctx context.Context, req *vaultv1beta.ListObjectsRequest) (*vaultv1beta.ListObjectsResponse, error) {
	cli, err := m.client.VaultClient(ctx)
	if err != nil {
		return nil, err
	}
	return client.ExecuteIdempotentRead(ctx, func(callCtx context.Context) (*vaultv1beta.ListObjectsResponse, error) {
		return cli.ListObjects(callCtx, req)
	})
}

// DomainClient adapts *client.Client to SecretServiceClient applying RPC policies.
type DomainClient struct {
	client *client.Client
}

// NewDomainClient creates a new DomainClient wrapping the provider Client bundle.
func NewDomainClient(c *client.Client) *DomainClient {
	return &DomainClient{client: c}
}

// ListObjects retrieves secret metadata list with idempotent read retry policy.
func (d *DomainClient) ListObjects(ctx context.Context, req *vaultv1beta.ListObjectsRequest) (*vaultv1beta.ListObjectsResponse, error) {
	cli, err := d.client.VaultClient(ctx)
	if err != nil {
		return nil, err
	}
	return client.ExecuteIdempotentRead(ctx, func(callCtx context.Context) (*vaultv1beta.ListObjectsResponse, error) {
		return cli.ListObjects(callCtx, req)
	})
}

// DescribeObject retrieves a secret's metadata and revealable value with idempotent read retry policy.
func (d *DomainClient) DescribeObject(ctx context.Context, req *vaultv1beta.DescribeObjectRequest) (*vaultv1beta.DescribeObjectResponse, error) {
	cli, err := d.client.VaultClient(ctx)
	if err != nil {
		return nil, err
	}
	return client.ExecuteIdempotentRead(ctx, func(callCtx context.Context) (*vaultv1beta.DescribeObjectResponse, error) {
		return cli.DescribeObject(callCtx, req)
	})
}

// CreateObject creates a new Vault secret with mutating (fail-fast, no retry) policy.
func (d *DomainClient) CreateObject(ctx context.Context, req *vaultv1beta.CreateObjectRequest) (*vaultv1beta.VaultObjectMetadata, error) {
	cli, err := d.client.VaultClient(ctx)
	if err != nil {
		return nil, err
	}
	return client.ExecuteMutating(ctx, func(callCtx context.Context) (*vaultv1beta.VaultObjectMetadata, error) {
		return cli.CreateObject(callCtx, req)
	})
}

// UpdateObject rotates a Vault secret's value with mutating (fail-fast, no retry) policy.
func (d *DomainClient) UpdateObject(ctx context.Context, req *vaultv1beta.UpdateObjectRequest) (*vaultv1beta.VaultObjectMetadata, error) {
	cli, err := d.client.VaultClient(ctx)
	if err != nil {
		return nil, err
	}
	return client.ExecuteMutating(ctx, func(callCtx context.Context) (*vaultv1beta.VaultObjectMetadata, error) {
		return cli.UpdateObject(callCtx, req)
	})
}

// DeleteObject deletes a Vault secret with mutating (fail-fast, no retry) policy.
func (d *DomainClient) DeleteObject(ctx context.Context, req *vaultv1beta.DeleteObjectRequest) (*emptypb.Empty, error) {
	cli, err := d.client.VaultClient(ctx)
	if err != nil {
		return nil, err
	}
	return client.ExecuteMutating(ctx, func(callCtx context.Context) (*emptypb.Empty, error) {
		return cli.DeleteObject(callCtx, req)
	})
}
