package integrations_test

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	bazelv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/integrations/bazel/v1beta"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/bsuv/terraform-provider-namespace/internal/testutil"
)

func TestBazelClusters_Adversarial_ConcurrentOpenStress(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	srv.Bazel.EnsureClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureClusterRequest) (*bazelv1beta.EnsureClusterResponse, error) {
		return &bazelv1beta.EnsureClusterResponse{
			SchedulerEndpoint:       fmt.Sprintf("grpcs://%s.scheduler.namespaceapis.com:443", req.GetKey()),
			StorageEndpoint:         fmt.Sprintf("grpcs://%s.storage.namespaceapis.com:443", req.GetKey()),
			RecommendedBazelJobs:    16,
			CredentialHelperDomains: []string{"storage.namespaceapis.com"},
		}, nil
	}

	srv.Bazel.EnsureStorageClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureStorageClusterRequest) (*bazelv1beta.EnsureStorageClusterResponse, error) {
		return &bazelv1beta.EnsureStorageClusterResponse{
			StorageEndpoint:                          fmt.Sprintf("grpcs://%s.storage.namespaceapis.com:443", req.GetKey()),
			RecommendedBazelRemoteUploadLocalResults: true,
		}, nil
	}

	clusterRes, clusterSchema := setupTestBazelClusterEphemeralResource(t, srv)
	storageRes, storageSchema := setupTestBazelStorageClusterEphemeralResource(t, srv)

	const numWorkers = 50
	var wg sync.WaitGroup
	var successCount atomic.Int64

	for i := 0; i < numWorkers; i++ {
		wg.Add(2)

		go func(idx int) {
			defer wg.Done()
			m := nullBazelClusterModel()
			m.Key = types.StringValue(fmt.Sprintf("cluster-%d", idx))
			st := tfsdk.State{Schema: clusterSchema.Schema}
			if diags := st.Set(ctx, &m); diags.HasError() {
				t.Errorf("cluster %d config set failed: %v", idx, diags)
				return
			}
			resp := ephemeral.OpenResponse{
				Result: tfsdk.EphemeralResultData{Schema: clusterSchema.Schema},
			}
			clusterRes.Open(ctx, ephemeral.OpenRequest{
				Config: tfsdk.Config{Schema: clusterSchema.Schema, Raw: st.Raw},
			}, &resp)
			if !resp.Diagnostics.HasError() {
				successCount.Add(1)
			}
		}(i)

		go func(idx int) {
			defer wg.Done()
			m := nullBazelStorageClusterModel()
			m.Key = types.StringValue(fmt.Sprintf("storage-%d", idx))
			st := tfsdk.State{Schema: storageSchema.Schema}
			if diags := st.Set(ctx, &m); diags.HasError() {
				t.Errorf("storage %d config set failed: %v", idx, diags)
				return
			}
			resp := ephemeral.OpenResponse{
				Result: tfsdk.EphemeralResultData{Schema: storageSchema.Schema},
			}
			storageRes.Open(ctx, ephemeral.OpenRequest{
				Config: tfsdk.Config{Schema: storageSchema.Schema, Raw: st.Raw},
			}, &resp)
			if !resp.Diagnostics.HasError() {
				successCount.Add(1)
			}
		}(i)
	}

	wg.Wait()

	if successCount.Load() != int64(numWorkers*2) {
		t.Fatalf("expected %d successful concurrent Open calls, got %d", numWorkers*2, successCount.Load())
	}
}
