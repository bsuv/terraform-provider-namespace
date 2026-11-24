package integrations_test

import (
	"context"
	"sync/atomic"
	"testing"

	bazelv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/integrations/bazel/v1beta"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/bsuv/terraform-provider-namespace/internal/client"
	"github.com/bsuv/terraform-provider-namespace/internal/services/integrations"
	"github.com/bsuv/terraform-provider-namespace/internal/testutil"
)

func newGlobalOnlyIntegrationsClient(t *testing.T, srv *testutil.MockServer) *client.Client {
	t.Helper()
	t.Setenv("NSC_ENDPOINT", "")

	client.RequireTransportSecurity = false
	srv.Start()
	t.Cleanup(srv.Stop)

	cfg := testutil.NewTestClientConfig(srv)
	cfg.ComputeEndpoint = ""
	cfg.TokenSource = client.StaticTokenSource{Token: "test-token-nsct-12345"}

	cl, err := client.New(context.Background(), cfg)
	if err != nil {
		t.Fatalf("failed to create global-only client: %v", err)
	}
	t.Cleanup(func() {
		_ = cl.Close()
	})
	return cl
}

func TestDomainClient_EnsureCluster_MutatingAndGlobalEndpoint(t *testing.T) {
	ctx := context.Background()

	t.Run("routes to Global endpoint with empty ComputeEndpoint", func(t *testing.T) {
		srv := testutil.NewMockServer()
		srv.Bazel.EnsureClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureClusterRequest) (*bazelv1beta.EnsureClusterResponse, error) {
			return &bazelv1beta.EnsureClusterResponse{
				SchedulerEndpoint: "grpcs://scheduler.namespaceapis.com:443",
				StorageEndpoint:   "grpcs://storage.namespaceapis.com:443",
			}, nil
		}

		cl := newGlobalOnlyIntegrationsClient(t, srv)
		if cl.ComputeEndpoint() != "" {
			t.Fatalf("expected empty ComputeEndpoint, got %q", cl.ComputeEndpoint())
		}

		dc := integrations.NewDomainClient(cl)
		resp, err := dc.EnsureCluster(ctx, &bazelv1beta.EnsureClusterRequest{Key: "ci"})
		if err != nil {
			t.Fatalf("unexpected EnsureCluster error: %v", err)
		}
		if resp.GetSchedulerEndpoint() != "grpcs://scheduler.namespaceapis.com:443" {
			t.Errorf("unexpected SchedulerEndpoint: %q", resp.GetSchedulerEndpoint())
		}
	})

	t.Run("ExecuteMutating fail-fast single attempt on Unavailable", func(t *testing.T) {
		srv := testutil.NewMockServer()
		var calls atomic.Int32
		srv.Bazel.EnsureClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureClusterRequest) (*bazelv1beta.EnsureClusterResponse, error) {
			calls.Add(1)
			return nil, status.Error(codes.Unavailable, "transient cluster error")
		}

		cl := newGlobalOnlyIntegrationsClient(t, srv)
		dc := integrations.NewDomainClient(cl)
		_, err := dc.EnsureCluster(ctx, &bazelv1beta.EnsureClusterRequest{Key: "ci"})
		if status.Code(err) != codes.Unavailable {
			t.Fatalf("expected Unavailable error, got: %v", err)
		}
		if calls.Load() != 1 {
			t.Fatalf("expected exactly 1 RPC attempt (fail-fast mutating), got %d", calls.Load())
		}
	})
}

func TestDomainClient_EnsureStorageCluster_MutatingAndGlobalEndpoint(t *testing.T) {
	ctx := context.Background()

	t.Run("routes to Global endpoint with empty ComputeEndpoint", func(t *testing.T) {
		srv := testutil.NewMockServer()
		srv.Bazel.EnsureStorageClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureStorageClusterRequest) (*bazelv1beta.EnsureStorageClusterResponse, error) {
			return &bazelv1beta.EnsureStorageClusterResponse{
				StorageEndpoint: "grpcs://storage.namespaceapis.com:443",
			}, nil
		}

		cl := newGlobalOnlyIntegrationsClient(t, srv)
		if cl.ComputeEndpoint() != "" {
			t.Fatalf("expected empty ComputeEndpoint, got %q", cl.ComputeEndpoint())
		}

		dc := integrations.NewDomainClient(cl)
		resp, err := dc.EnsureStorageCluster(ctx, &bazelv1beta.EnsureStorageClusterRequest{Key: "cache"})
		if err != nil {
			t.Fatalf("unexpected EnsureStorageCluster error: %v", err)
		}
		if resp.GetStorageEndpoint() != "grpcs://storage.namespaceapis.com:443" {
			t.Errorf("unexpected StorageEndpoint: %q", resp.GetStorageEndpoint())
		}
	})

	t.Run("ExecuteMutating fail-fast single attempt on Unavailable", func(t *testing.T) {
		srv := testutil.NewMockServer()
		var calls atomic.Int32
		srv.Bazel.EnsureStorageClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureStorageClusterRequest) (*bazelv1beta.EnsureStorageClusterResponse, error) {
			calls.Add(1)
			return nil, status.Error(codes.Unavailable, "transient storage cluster error")
		}

		cl := newGlobalOnlyIntegrationsClient(t, srv)
		dc := integrations.NewDomainClient(cl)
		_, err := dc.EnsureStorageCluster(ctx, &bazelv1beta.EnsureStorageClusterRequest{Key: "cache"})
		if status.Code(err) != codes.Unavailable {
			t.Fatalf("expected Unavailable error, got: %v", err)
		}
		if calls.Load() != 1 {
			t.Fatalf("expected exactly 1 RPC attempt (fail-fast mutating), got %d", calls.Load())
		}
	})
}
