package compute_test

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	builderv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/builder/v1beta"
	computev1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/compute/v1beta"
	stdtime "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/stdlib/time"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/bsuv/terraform-provider-namespace/internal/services/compute"
	"github.com/bsuv/terraform-provider-namespace/internal/testutil"
)

// TestCompute_Adversarial_ConcurrentStress tests parallel reads across all 10 compute data sources concurrently.
func TestCompute_Adversarial_ConcurrentStress(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	createdTime := time.Date(2026, 8, 20, 10, 0, 0, 0, time.UTC)

	srv.Storage.GetVolumeTagSummaryFunc = func(ctx context.Context, req *computev1beta.GetVolumeTagSummaryRequest) (*computev1beta.GetVolumeTagSummaryResponse, error) {
		return &computev1beta.GetVolumeTagSummaryResponse{
			Summary: &computev1beta.TagSummary{
				Tag:       req.GetTag(),
				SizeMb:    10240,
				CreatedAt: timestamppb.New(createdTime),
			},
		}, nil
	}

	srv.Storage.ListVolumeTagSummariesFunc = func(ctx context.Context, req *computev1beta.ListVolumeTagSummariesRequest) (*computev1beta.ListVolumeTagSummariesResponse, error) {
		return &computev1beta.ListVolumeTagSummariesResponse{
			Summaries: []*computev1beta.TagSummary{
				{
					Tag:       "cache-1",
					SizeMb:    10240,
					CreatedAt: timestamppb.New(createdTime),
				},
			},
		}, nil
	}

	srv.Storage.DescribePersistentVolumeFunc = func(ctx context.Context, req *computev1beta.DescribePersistentVolumeRequest) (*computev1beta.DescribePersistentVolumeResponse, error) {
		return &computev1beta.DescribePersistentVolumeResponse{
			Volume: &computev1beta.PersistentVolume{
				Id:        req.GetId(),
				Tag:       req.GetTag(),
				SizeMb:    20480,
				CreatedAt: timestamppb.New(createdTime),
			},
		}, nil
	}

	srv.Storage.ListPersistentVolumesFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumesRequest) (*computev1beta.ListPersistentVolumesResponse, error) {
		return &computev1beta.ListPersistentVolumesResponse{
			Volumes: []*computev1beta.PersistentVolume{
				{
					Id:        "vol-list-1",
					Tag:       req.GetTag(),
					SizeMb:    20480,
					CreatedAt: timestamppb.New(createdTime),
				},
			},
		}, nil
	}

	srv.Storage.ListPersistentVolumeSnapshotsFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumeSnapshotsRequest) (*computev1beta.ListPersistentVolumeSnapshotsResponse, error) {
		return &computev1beta.ListPersistentVolumeSnapshotsResponse{
			Snapshots: []*computev1beta.PersistentVolumeSnapshot{
				{
					Id:        "snap-list-1",
					CreatedAt: timestamppb.New(createdTime),
					UsedBytes: 1024,
				},
			},
		}, nil
	}

	srv.Storage.DescribePersistentVolumeSnapshotFunc = func(ctx context.Context, req *computev1beta.DescribePersistentVolumeSnapshotRequest) (*computev1beta.DescribePersistentVolumeSnapshotResponse, error) {
		return &computev1beta.DescribePersistentVolumeSnapshotResponse{
			Snapshot: &computev1beta.PersistentVolumeSnapshot{
				Id:        req.GetId(),
				CreatedAt: timestamppb.New(createdTime),
				UsedBytes: 1024,
			},
			Usage: &computev1beta.PersistentVolumeSnapshotUsage{
				SnapshotBlobId: "blob-1",
				PageCount:      2,
				PageBytes:      1024,
			},
		}, nil
	}

	srv.Usage.GetConcurrencyFunc = func(ctx context.Context, req *computev1beta.GetConcurrencyRequest) (*computev1beta.GetConcurrencyResponse, error) {
		return &computev1beta.GetConcurrencyResponse{
			Concurrency: []*computev1beta.PlatformConcurrency{
				{
					Name:      "Linux",
					Platforms: []string{"linux/amd64"},
					Limits: &computev1beta.UsagePolicy_ConcurrencyLimits{
						MaxCpu:           64,
						MaxMemoryMb:      131072,
						MaxInstanceCount: 8,
					},
					ActiveConcurrency: &computev1beta.PlatformConcurrency_ActiveConcurrency{
						InstanceCount: 1,
						Cpu:           4,
						MemoryMb:      8192,
					},
				},
			},
		}, nil
	}

	srv.Builder.GetBuilderConfigurationFunc = func(ctx context.Context, req *builderv1beta.GetBuilderConfigurationRequest) (*builderv1beta.GetBuilderConfigurationResponse, error) {
		return &builderv1beta.GetBuilderConfigurationResponse{
			BuildkitEndpoint: "builder.namespace.so:443",
			CacheSizeMb:      51200,
		}, nil
	}

	srv.Builder.GetBuilderUsageFunc = func(ctx context.Context, req *builderv1beta.GetBuilderUsageRequest) (*builderv1beta.GetBuilderUsageResponse, error) {
		return &builderv1beta.GetBuilderUsageResponse{
			Total: &builderv1beta.GetBuilderUsageResponse_Usage{
				BuildCount: 100,
			},
		}, nil
	}

	srv.Compute.GetNetworkConfigurationFunc = func(ctx context.Context, req *computev1beta.GetNetworkConfigurationRequest) (*computev1beta.GetNetworkConfigurationResponse, error) {
		return &computev1beta.GetNetworkConfigurationResponse{
			Egress: &computev1beta.GetNetworkConfigurationResponse_Egress{
				EgressCidrs: []*computev1beta.GetNetworkConfigurationResponse_CIDR{
					{Cidr: "192.0.2.0/24", Kind: computev1beta.GetNetworkConfigurationResponse_CIDR_NAMESPACE_MANAGED},
				},
			},
		}, nil
	}

	dsCacheVol, schemaCacheVol := setupTestDataSourceCacheVolumeSummary(t, srv)
	dsCacheVols, schemaCacheVols := setupTestDataSourceCacheVolumeSummaries(t, srv)
	dsPersistVol, schemaPersistVol := setupTestDataSourcePersistentVolume(t, srv)
	dsPersistVols, schemaPersistVols := setupTestDataSourcePersistentVolumes(t, srv)
	dsSnapList, schemaSnapList := setupTestDataSourcePersistentVolumeSnapshots(t, srv)
	dsSnapDesc, schemaSnapDesc := setupTestDataSourcePersistentVolumeSnapshot(t, srv)
	dsConcurrency, schemaConcurrency := setupTestDataSourceComputeConcurrency(t, srv)
	dsBuilderCfg, schemaBuilderCfg := setupTestDataSourceBuilderConfiguration(t, srv)
	dsBuilderUsage, schemaBuilderUsage := setupTestDataSourceBuilderUsage(t, srv)
	dsNetworkCfg, schemaNetworkCfg := setupTestDataSourceNetworkConfiguration(t, srv)

	var wg sync.WaitGroup
	workers := 50
	var successCount atomic.Int64

	for i := 0; i < workers; i++ {
		wg.Add(10)

		// 1. Cache Volume Summary
		go func(idx int) {
			defer wg.Done()
			cfg := compute.CacheVolumeSummaryDataSourceModel{
				ID:          types.StringNull(),
				Tag:         types.StringValue(fmt.Sprintf("tag-%d", idx)),
				SizeMb:      types.Int64Null(),
				CreatedAt:   types.StringNull(),
				Generations: nil,
			}
			st := tfsdk.State{Schema: schemaCacheVol.Schema}
			_ = st.Set(ctx, &cfg)
			req := datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaCacheVol.Schema, Raw: st.Raw}}
			resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaCacheVol.Schema}}
			dsCacheVol.Read(ctx, req, resp)
			if !resp.Diagnostics.HasError() {
				successCount.Add(1)
			}
		}(i)

		// 2. Persistent Volume
		go func(idx int) {
			defer wg.Done()
			cfg := compute.PersistentVolumeDataSourceModel{
				ID:             types.StringValue(fmt.Sprintf("vol-%d", idx)),
				Tag:            types.StringNull(),
				Site:           types.StringNull(),
				SizeMb:         types.Int64Null(),
				CreatedAt:      types.StringNull(),
				DestroyedAt:    types.StringNull(),
				AttachedTo:     types.StringNull(),
				ReleasedAt:     types.StringNull(),
				ReleasedReason: types.StringNull(),
			}
			st := tfsdk.State{Schema: schemaPersistVol.Schema}
			_ = st.Set(ctx, &cfg)
			req := datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaPersistVol.Schema, Raw: st.Raw}}
			resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaPersistVol.Schema}}
			dsPersistVol.Read(ctx, req, resp)
			if !resp.Diagnostics.HasError() {
				successCount.Add(1)
			}
		}(i)

		// 3. Builder Configuration
		go func(idx int) {
			defer wg.Done()
			cfg := compute.BuilderConfigurationDataSourceModel{
				ID:                   types.StringNull(),
				Platform:             types.StringValue("linux/amd64"),
				BuilderName:          types.StringValue(fmt.Sprintf("builder-%d", idx)),
				BuildkitEndpoint:     types.StringNull(),
				FullBuildkitEndpoint: types.StringNull(),
				ServerCaPem:          types.StringNull(),
				CacheSizeMb:          types.Int64Null(),
				Shape:                nil,
			}
			st := tfsdk.State{Schema: schemaBuilderCfg.Schema}
			_ = st.Set(ctx, &cfg)
			req := datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaBuilderCfg.Schema, Raw: st.Raw}}
			resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaBuilderCfg.Schema}}
			dsBuilderCfg.Read(ctx, req, resp)
			if !resp.Diagnostics.HasError() {
				successCount.Add(1)
			}
		}(i)

		// 4. Builder Usage
		go func(idx int) {
			defer wg.Done()
			cfg := compute.BuilderUsageDataSourceModel{
				ID:           types.StringNull(),
				PeriodStart:  types.StringValue("2026-08-01"),
				PeriodEnd:    types.StringValue("2026-08-21"),
				Total:        nil,
				PendingTotal: nil,
				PerDay:       nil,
			}
			st := tfsdk.State{Schema: schemaBuilderUsage.Schema}
			_ = st.Set(ctx, &cfg)
			req := datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaBuilderUsage.Schema, Raw: st.Raw}}
			resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaBuilderUsage.Schema}}
			dsBuilderUsage.Read(ctx, req, resp)
			if !resp.Diagnostics.HasError() {
				successCount.Add(1)
			}
		}(i)

		// 5. Network Configuration
		go func(idx int) {
			defer wg.Done()
			cfg := compute.NetworkConfigurationDataSourceModel{
				ID:          types.StringNull(),
				EgressCidrs: nil,
			}
			st := tfsdk.State{Schema: schemaNetworkCfg.Schema}
			_ = st.Set(ctx, &cfg)
			req := datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaNetworkCfg.Schema, Raw: st.Raw}}
			resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaNetworkCfg.Schema}}
			dsNetworkCfg.Read(ctx, req, resp)
			if !resp.Diagnostics.HasError() {
				successCount.Add(1)
			}
		}(i)

		// 6. Compute Concurrency
		go func(idx int) {
			defer wg.Done()
			cfg := compute.ComputeConcurrencyDataSourceModel{
				ID:    types.StringNull(),
				Pools: nil,
			}
			st := tfsdk.State{Schema: schemaConcurrency.Schema}
			_ = st.Set(ctx, &cfg)
			req := datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaConcurrency.Schema, Raw: st.Raw}}
			resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaConcurrency.Schema}}
			dsConcurrency.Read(ctx, req, resp)
			if !resp.Diagnostics.HasError() {
				successCount.Add(1)
			}
		}(i)

		// 7. Persistent Volumes
		go func(idx int) {
			defer wg.Done()
			cfg := compute.PersistentVolumesDataSourceModel{
				ID:      types.StringNull(),
				Tag:     types.StringValue(fmt.Sprintf("tag-%d", idx)),
				Site:    types.StringValue("zrh"),
				Volumes: nil,
			}
			st := tfsdk.State{Schema: schemaPersistVols.Schema}
			_ = st.Set(ctx, &cfg)
			req := datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaPersistVols.Schema, Raw: st.Raw}}
			resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaPersistVols.Schema}}
			dsPersistVols.Read(ctx, req, resp)
			if !resp.Diagnostics.HasError() {
				successCount.Add(1)
			}
		}(i)

		// 8. Persistent Volume Snapshots
		go func(idx int) {
			defer wg.Done()
			cfg := compute.PersistentVolumeSnapshotsDataSourceModel{
				ID:        types.StringNull(),
				Tag:       types.StringValue(fmt.Sprintf("tag-%d", idx)),
				Site:      types.StringNull(),
				Snapshots: nil,
			}
			st := tfsdk.State{Schema: schemaSnapList.Schema}
			_ = st.Set(ctx, &cfg)
			req := datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaSnapList.Schema, Raw: st.Raw}}
			resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaSnapList.Schema}}
			dsSnapList.Read(ctx, req, resp)
			if !resp.Diagnostics.HasError() {
				successCount.Add(1)
			}
		}(i)

		// 9. Persistent Volume Snapshot
		go func(idx int) {
			defer wg.Done()
			cfg := compute.PersistentVolumeSnapshotDataSourceModel{
				ID:   types.StringValue(fmt.Sprintf("snap-%d", idx)),
				Tag:  types.StringValue(fmt.Sprintf("tag-%d", idx)),
				Site: types.StringNull(),
			}
			st := tfsdk.State{Schema: schemaSnapDesc.Schema}
			_ = st.Set(ctx, &cfg)
			req := datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaSnapDesc.Schema, Raw: st.Raw}}
			resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaSnapDesc.Schema}}
			dsSnapDesc.Read(ctx, req, resp)
			if !resp.Diagnostics.HasError() {
				successCount.Add(1)
			}
		}(i)

		// 10. Cache Volume Summaries
		go func(idx int) {
			defer wg.Done()
			cfg := compute.CacheVolumeSummariesDataSourceModel{
				ID:        types.StringNull(),
				Summaries: nil,
			}
			st := tfsdk.State{Schema: schemaCacheVols.Schema}
			_ = st.Set(ctx, &cfg)
			req := datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaCacheVols.Schema, Raw: st.Raw}}
			resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaCacheVols.Schema}}
			dsCacheVols.Read(ctx, req, resp)
			if !resp.Diagnostics.HasError() {
				successCount.Add(1)
			}
		}(i)
	}

	wg.Wait()

	expectedSuccesses := int64(workers * 10)
	if successCount.Load() != expectedSuccesses {
		t.Errorf("expected %d successes, got %d", expectedSuccesses, successCount.Load())
	}
}

// TestCompute_Adversarial_TransientRetryResilience verifies that idempotent read retry policy
// recovers from transient Unavailable errors.
func TestCompute_Adversarial_TransientRetryResilience(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	var attempts atomic.Int32
	srv.Storage.GetVolumeTagSummaryFunc = func(ctx context.Context, req *computev1beta.GetVolumeTagSummaryRequest) (*computev1beta.GetVolumeTagSummaryResponse, error) {
		count := attempts.Add(1)
		if count < 3 {
			return nil, status.Errorf(codes.Unavailable, "transient network glitch attempt %d", count)
		}
		return &computev1beta.GetVolumeTagSummaryResponse{
			Summary: &computev1beta.TagSummary{
				Tag:    "retry-tag",
				SizeMb: 512,
			},
		}, nil
	}

	ds, schemaResp := setupTestDataSourceCacheVolumeSummary(t, srv)

	cfg := compute.CacheVolumeSummaryDataSourceModel{
		ID:          types.StringNull(),
		Tag:         types.StringValue("retry-tag"),
		SizeMb:      types.Int64Null(),
		CreatedAt:   types.StringNull(),
		Generations: nil,
	}

	configState := tfsdk.State{Schema: schemaResp.Schema}
	if diags := configState.Set(ctx, &cfg); diags.HasError() {
		t.Fatalf("failed to set config state: %v", diags)
	}

	req := datasource.ReadRequest{
		Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw},
	}
	resp := &datasource.ReadResponse{
		State: tfsdk.State{Schema: schemaResp.Schema},
	}

	ds.Read(ctx, req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected read errors after transient retry: %v", resp.Diagnostics)
	}

	if attempts.Load() != 3 {
		t.Errorf("expected exactly 3 attempts, got %d", attempts.Load())
	}
}

// TestCompute_Adversarial_BuilderUsage_ExtremeDates tests leap years and boundary dates.
func TestCompute_Adversarial_BuilderUsage_ExtremeDates(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	var capturedStart, capturedEnd *stdtime.Date
	srv.Builder.GetBuilderUsageFunc = func(ctx context.Context, req *builderv1beta.GetBuilderUsageRequest) (*builderv1beta.GetBuilderUsageResponse, error) {
		capturedStart = req.GetPeriodStart()
		capturedEnd = req.GetPeriodEnd()
		return &builderv1beta.GetBuilderUsageResponse{
			Total: &builderv1beta.GetBuilderUsageResponse_Usage{
				BuildCount: 42,
			},
		}, nil
	}

	ds, schemaResp := setupTestDataSourceBuilderUsage(t, srv)

	// Leap year test: 2028-02-29
	cfg := compute.BuilderUsageDataSourceModel{
		ID:           types.StringNull(),
		PeriodStart:  types.StringValue("2028-02-01"),
		PeriodEnd:    types.StringValue("2028-02-29"),
		Total:        nil,
		PendingTotal: nil,
		PerDay:       nil,
	}

	configState := tfsdk.State{Schema: schemaResp.Schema}
	if diags := configState.Set(ctx, &cfg); diags.HasError() {
		t.Fatalf("failed to set config state: %v", diags)
	}

	req := datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw}}
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}

	ds.Read(ctx, req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error for valid leap year date: %v", resp.Diagnostics)
	}

	if capturedStart.GetDay() != 1 || capturedEnd.GetDay() != 29 {
		t.Errorf("unexpected dates: start=%v, end=%v", capturedStart, capturedEnd)
	}
}

// TestCompute_Adversarial_ConcurrencyAndPaginatedRetryResilience verifies transient codes.Unavailable
// retry resilience on UsageService.GetConcurrency and paginated StorageService.ListPersistentVolumes.
func TestCompute_Adversarial_ConcurrencyAndPaginatedRetryResilience(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	// 1. UsageService.GetConcurrency fails twice with Unavailable, succeeds on 3rd attempt
	var concurrencyAttempts atomic.Int32
	srv.Usage.GetConcurrencyFunc = func(ctx context.Context, req *computev1beta.GetConcurrencyRequest) (*computev1beta.GetConcurrencyResponse, error) {
		count := concurrencyAttempts.Add(1)
		if count < 3 {
			return nil, status.Errorf(codes.Unavailable, "transient concurrency glitch %d", count)
		}
		return &computev1beta.GetConcurrencyResponse{
			Concurrency: []*computev1beta.PlatformConcurrency{
				{Name: "Linux", Platforms: []string{"linux/amd64"}},
			},
		}, nil
	}

	dsConc, schemaConc := setupTestDataSourceComputeConcurrency(t, srv)
	cfgConc := compute.ComputeConcurrencyDataSourceModel{ID: types.StringNull(), Pools: nil}
	stConc := tfsdk.State{Schema: schemaConc.Schema}
	_ = stConc.Set(ctx, &cfgConc)
	respConc := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaConc.Schema}}
	dsConc.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaConc.Schema, Raw: stConc.Raw}}, respConc)
	if respConc.Diagnostics.HasError() {
		t.Fatalf("unexpected GetConcurrency errors after transient retry: %v", respConc.Diagnostics)
	}
	if concurrencyAttempts.Load() != 3 {
		t.Errorf("expected 3 GetConcurrency attempts, got %d", concurrencyAttempts.Load())
	}

	// 2. StorageService.ListPersistentVolumes page 1 succeeds, page 2 fails twice with Unavailable, succeeds on 3rd attempt
	var page2Attempts atomic.Int32
	srv.Storage.ListPersistentVolumesFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumesRequest) (*computev1beta.ListPersistentVolumesResponse, error) {
		if len(req.GetPaginationCursor()) == 0 {
			return &computev1beta.ListPersistentVolumesResponse{
				Volumes:          []*computev1beta.PersistentVolume{{Id: "vol-1", Tag: "t"}},
				PaginationCursor: []byte("p2"),
			}, nil
		}
		attempt := page2Attempts.Add(1)
		if attempt < 3 {
			return nil, status.Errorf(codes.Unavailable, "transient page 2 glitch %d", attempt)
		}
		return &computev1beta.ListPersistentVolumesResponse{
			Volumes: []*computev1beta.PersistentVolume{{Id: "vol-2", Tag: "t"}},
		}, nil
	}

	dsVols, schemaVols := setupTestDataSourcePersistentVolumes(t, srv)
	cfgVols := compute.PersistentVolumesDataSourceModel{ID: types.StringNull(), Tag: types.StringNull(), Site: types.StringNull()}
	stVols := tfsdk.State{Schema: schemaVols.Schema}
	_ = stVols.Set(ctx, &cfgVols)
	respVols := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaVols.Schema}}
	dsVols.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaVols.Schema, Raw: stVols.Raw}}, respVols)
	if respVols.Diagnostics.HasError() {
		t.Fatalf("unexpected ListPersistentVolumes errors after page 2 transient retry: %v", respVols.Diagnostics)
	}
	if page2Attempts.Load() != 3 {
		t.Errorf("expected 3 page 2 attempts, got %d", page2Attempts.Load())
	}
	var stateVols compute.PersistentVolumesDataSourceModel
	_ = respVols.State.Get(ctx, &stateVols)
	if len(stateVols.Volumes) != 2 {
		t.Fatalf("expected 2 volumes after paginated retry recovery, got %d", len(stateVols.Volumes))
	}
}
