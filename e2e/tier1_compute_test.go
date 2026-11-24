//go:build e2e

package e2e_test

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	computev1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/compute/v1beta"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// --- F15: data "namespace_compute_concurrency" ---

func TestTier1_F15_ComputeConcurrency_MultiplePools(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Usage.GetConcurrencyFunc = func(ctx context.Context, req *computev1beta.GetConcurrencyRequest) (*computev1beta.GetConcurrencyResponse, error) {
		return &computev1beta.GetConcurrencyResponse{
			Concurrency: []*computev1beta.PlatformConcurrency{
				{
					Name:      "Linux",
					Platforms: []string{"linux/amd64", "linux/arm64"},
					Limits: &computev1beta.UsagePolicy_ConcurrencyLimits{
						MaxCpu:           64,
						MaxMemoryMb:      131072,
						MaxInstanceCount: 16,
					},
					ActiveConcurrency: &computev1beta.PlatformConcurrency_ActiveConcurrency{
						InstanceCount: 3,
						Cpu:           12,
						MemoryMb:      24576,
					},
				},
				{
					Name:      "macOS",
					Platforms: []string{"macos/arm64"},
					Limits: &computev1beta.UsagePolicy_ConcurrencyLimits{
						MaxCpu:           12,
						MaxMemoryMb:      24576,
						MaxInstanceCount: 2,
					},
					ActiveConcurrency: &computev1beta.PlatformConcurrency_ActiveConcurrency{
						InstanceCount: 1,
						Cpu:           6,
						MemoryMb:      12288,
					},
				},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_compute_concurrency" "c" {}

output "pools" {
  value = data.namespace_compute_concurrency.c.pools
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	pools := outs["pools"].Value.([]any)
	if len(pools) != 2 {
		t.Fatalf("expected 2 concurrency pools, got %d", len(pools))
	}
	p0 := pools[0].(map[string]any)
	if p0["name"] != "Linux" {
		t.Fatalf("expected first pool Linux, got %v", p0["name"])
	}
	limits := p0["limits"].(map[string]any)
	if limits["max_cpu"] != float64(64) {
		t.Fatalf("expected max_cpu=64, got %v", limits["max_cpu"])
	}
}

func TestTier1_F15_ComputeConcurrency_DeterministicSortByName(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Usage.GetConcurrencyFunc = func(ctx context.Context, req *computev1beta.GetConcurrencyRequest) (*computev1beta.GetConcurrencyResponse, error) {
		return &computev1beta.GetConcurrencyResponse{
			Concurrency: []*computev1beta.PlatformConcurrency{
				{Name: "Zebra", Platforms: []string{"linux/amd64"}},
				{Name: "Alpha", Platforms: []string{"linux/arm64"}},
				{Name: "Middle", Platforms: []string{"macos/arm64"}},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_compute_concurrency" "c" {}

output "names" {
  value = [for p in data.namespace_compute_concurrency.c.pools : p.name]
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	names := outs["names"].Value.([]any)
	want := []string{"Alpha", "Middle", "Zebra"}
	for i, w := range want {
		if names[i] != w {
			t.Fatalf("expected sorted pool names %v, got %v", want, names)
		}
	}
}

func TestTier1_F15_ComputeConcurrency_OverlappingPoolsPreserved(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Usage.GetConcurrencyFunc = func(ctx context.Context, req *computev1beta.GetConcurrencyRequest) (*computev1beta.GetConcurrencyResponse, error) {
		return &computev1beta.GetConcurrencyResponse{
			Concurrency: []*computev1beta.PlatformConcurrency{
				{
					Name:              "All",
					Platforms:         nil,
					ActiveConcurrency: &computev1beta.PlatformConcurrency_ActiveConcurrency{InstanceCount: 5, Cpu: 20, MemoryMb: 40960},
				},
				{
					Name:              "Linux",
					Platforms:         []string{"linux/amd64"},
					ActiveConcurrency: &computev1beta.PlatformConcurrency_ActiveConcurrency{InstanceCount: 4, Cpu: 16, MemoryMb: 32768},
				},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_compute_concurrency" "c" {}

output "counts" {
  value = [for p in data.namespace_compute_concurrency.c.pools : p.active_concurrency.instance_count]
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	counts := outs["counts"].Value.([]any)
	if len(counts) != 2 || counts[0] != float64(5) || counts[1] != float64(4) {
		t.Fatalf("expected overlapping pool counts [5 4], got %v", counts)
	}
}

func TestTier1_F15_ComputeConcurrency_ZeroActiveUsage(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Usage.GetConcurrencyFunc = func(ctx context.Context, req *computev1beta.GetConcurrencyRequest) (*computev1beta.GetConcurrencyResponse, error) {
		return &computev1beta.GetConcurrencyResponse{
			Concurrency: []*computev1beta.PlatformConcurrency{
				{
					Name:              "Idle",
					Platforms:         []string{"linux/amd64"},
					Limits:            &computev1beta.UsagePolicy_ConcurrencyLimits{MaxCpu: 16, MaxMemoryMb: 32768, MaxInstanceCount: 4},
					ActiveConcurrency: &computev1beta.PlatformConcurrency_ActiveConcurrency{InstanceCount: 0, Cpu: 0, MemoryMb: 0},
				},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_compute_concurrency" "c" {}

output "active_cpu" {
  value = data.namespace_compute_concurrency.c.pools[0].active_concurrency.cpu
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["active_cpu"].Value != float64(0) {
		t.Fatalf("expected active_cpu=0, got %v", outs["active_cpu"].Value)
	}
}

func TestTier1_F15_ComputeConcurrency_ComputeEndpointRouting(t *testing.T) {
	t.Parallel()
	h := NewSplitHarness(t)

	h.Usage.GetConcurrencyFunc = func(ctx context.Context, req *computev1beta.GetConcurrencyRequest) (*computev1beta.GetConcurrencyResponse, error) {
		return &computev1beta.GetConcurrencyResponse{}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_compute_concurrency" "c" {}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	h.AssertRPCCalledOnEndpoint("compute", "/namespace.cloud.compute.v1beta.UsageService/GetConcurrency")
}

// --- F18: data "namespace_persistent_volumes" ---

func TestTier1_F18_PersistentVolumes_ListAll(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Storage.ListPersistentVolumesFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumesRequest) (*computev1beta.ListPersistentVolumesResponse, error) {
		return &computev1beta.ListPersistentVolumesResponse{
			Volumes: []*computev1beta.PersistentVolume{
				{Id: "pv_1", Tag: "db-data", Site: "zrh", SizeMb: 10240, CreatedAt: timestamppb.New(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)), AttachedTo: "inst_1"},
				{Id: "pv_2", Tag: "cache-data", Site: "ord", SizeMb: 20480, CreatedAt: timestamppb.New(time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC))},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_persistent_volumes" "all" {}

output "count" {
  value = length(data.namespace_persistent_volumes.all.volumes)
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["count"].Value != float64(2) {
		t.Fatalf("expected 2 persistent volumes, got %v", outs["count"].Value)
	}
}

func TestTier1_F18_PersistentVolumes_FilterByTag(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	var mu sync.Mutex
	var gotTag string
	h.Storage.ListPersistentVolumesFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumesRequest) (*computev1beta.ListPersistentVolumesResponse, error) {
		mu.Lock()
		gotTag = req.GetTag()
		mu.Unlock()
		return &computev1beta.ListPersistentVolumesResponse{
			Volumes: []*computev1beta.PersistentVolume{
				{Id: "pv_tag_1", Tag: req.GetTag(), Site: "iad", SizeMb: 4096, CreatedAt: timestamppb.Now()},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_persistent_volumes" "filtered" {
  tag = "postgres-vol"
}

output "id" {
  value = data.namespace_persistent_volumes.filtered.volumes[0].id
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	mu.Lock()
	tag := gotTag
	mu.Unlock()
	if tag != "postgres-vol" {
		t.Fatalf("expected tag filter postgres-vol, got %q", tag)
	}
	outs := h.OutputJSON(stdTokenEnv())
	if outs["id"].Value != "pv_tag_1" {
		t.Fatalf("unexpected volume id: %v", outs["id"].Value)
	}
}

func TestTier1_F18_PersistentVolumes_FilterBySite(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	var mu sync.Mutex
	var gotSiteVals []string
	h.Storage.ListPersistentVolumesFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumesRequest) (*computev1beta.ListPersistentVolumesResponse, error) {
		if req.GetSite() != nil {
			mu.Lock()
			gotSiteVals = append([]string(nil), req.GetSite().GetValues()...)
			mu.Unlock()
		}
		return &computev1beta.ListPersistentVolumesResponse{
			Volumes: []*computev1beta.PersistentVolume{
				{Id: "pv_zrh_1", Tag: "t1", Site: "zrh", SizeMb: 8192, CreatedAt: timestamppb.Now()},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_persistent_volumes" "zrh" {
  site = "zrh"
}

output "site" {
  value = data.namespace_persistent_volumes.zrh.volumes[0].site
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	mu.Lock()
	siteVals := append([]string(nil), gotSiteVals...)
	mu.Unlock()
	if len(siteVals) != 1 || siteVals[0] != "zrh" {
		t.Fatalf("expected StringMatcher values [zrh], got %v", siteVals)
	}
	outs := h.OutputJSON(stdTokenEnv())
	if outs["site"].Value != "zrh" {
		t.Fatalf("unexpected site: %v", outs["site"].Value)
	}
}

func TestTier1_F18_PersistentVolumes_MultiPagePagination(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	var mu sync.Mutex
	var tags []string
	h.Storage.ListPersistentVolumesFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumesRequest) (*computev1beta.ListPersistentVolumesResponse, error) {
		mu.Lock()
		tags = append(tags, req.GetTag())
		mu.Unlock()
		switch string(req.GetPaginationCursor()) {
		case "":
			return &computev1beta.ListPersistentVolumesResponse{
				Volumes:          []*computev1beta.PersistentVolume{{Id: "pv_1", Tag: "app", Site: "zrh", CreatedAt: timestamppb.New(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))}},
				PaginationCursor: []byte("pv-p2"),
			}, nil
		case "pv-p2":
			return &computev1beta.ListPersistentVolumesResponse{
				Volumes: []*computev1beta.PersistentVolume{{Id: "pv_2", Tag: "app", Site: "zrh", CreatedAt: timestamppb.New(time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC))}},
			}, nil
		default:
			return nil, fmt.Errorf("unexpected cursor %q", string(req.GetPaginationCursor()))
		}
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_persistent_volumes" "all" {
  tag  = "app"
  site = "zrh"
}

output "ids" {
  value = [for v in data.namespace_persistent_volumes.all.volumes : v.id]
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	mu.Lock()
	gotTags := append([]string(nil), tags...)
	mu.Unlock()
	if len(gotTags) != 2 || gotTags[0] != "app" || gotTags[1] != "app" {
		t.Fatalf("expected tag forwarded across pages, got %v", gotTags)
	}
	outs := h.OutputJSON(stdTokenEnv())
	ids := outs["ids"].Value.([]any)
	if len(ids) != 2 || ids[0] != "pv_1" || ids[1] != "pv_2" {
		t.Fatalf("unexpected volume ids: %v", ids)
	}
}

func TestTier1_F18_PersistentVolumes_ComputeEndpointRouting(t *testing.T) {
	t.Parallel()
	h := NewSplitHarness(t)

	h.Storage.ListPersistentVolumesFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumesRequest) (*computev1beta.ListPersistentVolumesResponse, error) {
		return &computev1beta.ListPersistentVolumesResponse{}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_persistent_volumes" "all" {}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	h.AssertRPCCalledOnEndpoint("compute", "/namespace.cloud.compute.v1beta.StorageService/ListPersistentVolumes")
}

// --- F19: data "namespace_persistent_volume_snapshots" ---

func TestTier1_F19_PersistentVolumeSnapshots_ByTagAndSite(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Storage.ListPersistentVolumeSnapshotsFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumeSnapshotsRequest) (*computev1beta.ListPersistentVolumeSnapshotsResponse, error) {
		return &computev1beta.ListPersistentVolumeSnapshotsResponse{
			Snapshots: []*computev1beta.PersistentVolumeSnapshot{
				{
					Id:                "snap_1",
					CreatedAt:         timestamppb.New(time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)),
					UsedBytes:         2048,
					CompletedSnapshot: "snap_1",
					NetNewUsedBytes:   2048,
					MetadataVersion:   "v2",
				},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_persistent_volume_snapshots" "snaps" {
  tag  = "db-vol"
  site = "zrh"
}

output "snap_id" {
  value = data.namespace_persistent_volume_snapshots.snaps.snapshots[0].id
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["snap_id"].Value != "snap_1" {
		t.Fatalf("expected snap_1, got %v", outs["snap_id"].Value)
	}
}

func TestTier1_F19_PersistentVolumeSnapshots_ByVolumeID(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	var mu sync.Mutex
	var gotID string
	h.Storage.ListPersistentVolumeSnapshotsFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumeSnapshotsRequest) (*computev1beta.ListPersistentVolumeSnapshotsResponse, error) {
		mu.Lock()
		gotID = req.GetId()
		mu.Unlock()
		return &computev1beta.ListPersistentVolumeSnapshotsResponse{
			Snapshots: []*computev1beta.PersistentVolumeSnapshot{
				{Id: "snap_by_id", CreatedAt: timestamppb.Now(), UsedBytes: 1024},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_persistent_volume_snapshots" "snaps" {
  id = "pv_123"
}

output "count" {
  value = length(data.namespace_persistent_volume_snapshots.snaps.snapshots)
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	mu.Lock()
	id := gotID
	mu.Unlock()
	if id != "pv_123" {
		t.Fatalf("expected id pv_123 sent to RPC, got %q", id)
	}
	outs := h.OutputJSON(stdTokenEnv())
	if outs["count"].Value != float64(1) {
		t.Fatalf("expected 1 snapshot, got %v", outs["count"].Value)
	}
}

func TestTier1_F19_PersistentVolumeSnapshots_ParentChainAndMetrics(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Storage.ListPersistentVolumeSnapshotsFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumeSnapshotsRequest) (*computev1beta.ListPersistentVolumeSnapshotsResponse, error) {
		return &computev1beta.ListPersistentVolumeSnapshotsResponse{
			Snapshots: []*computev1beta.PersistentVolumeSnapshot{
				{
					Id:                "snap_child",
					CreatedAt:         timestamppb.New(time.Date(2026, 2, 2, 0, 0, 0, 0, time.UTC)),
					UsedBytes:         8192,
					SnapshotFrom:      "snap_parent",
					CompletedSnapshot: "snap_child",
					NetNewUsedBytes:   1024,
					MetadataVersion:   "v2",
				},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_persistent_volume_snapshots" "snaps" {
  tag = "chain"
}

output "from" {
  value = data.namespace_persistent_volume_snapshots.snaps.snapshots[0].snapshot_from
}

output "net_new" {
  value = data.namespace_persistent_volume_snapshots.snaps.snapshots[0].net_new_used_bytes
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["from"].Value != "snap_parent" || outs["net_new"].Value != float64(1024) {
		t.Fatalf("unexpected parent chain outputs: %+v", outs)
	}
}

func TestTier1_F19_PersistentVolumeSnapshots_DeterministicSort(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Storage.ListPersistentVolumeSnapshotsFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumeSnapshotsRequest) (*computev1beta.ListPersistentVolumeSnapshotsResponse, error) {
		t1 := timestamppb.New(time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC))
		t2 := timestamppb.New(time.Date(2026, 2, 2, 0, 0, 0, 0, time.UTC))
		return &computev1beta.ListPersistentVolumeSnapshotsResponse{
			Snapshots: []*computev1beta.PersistentVolumeSnapshot{
				{Id: "snap_2", CreatedAt: t2},
				{Id: "snap_1b", CreatedAt: t1},
				{Id: "snap_1a", CreatedAt: t1},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_persistent_volume_snapshots" "snaps" {
  tag = "sorted"
}

output "ids" {
  value = [for s in data.namespace_persistent_volume_snapshots.snaps.snapshots : s.id]
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	ids := outs["ids"].Value.([]any)
	want := []string{"snap_1a", "snap_1b", "snap_2"}
	for i, w := range want {
		if ids[i] != w {
			t.Fatalf("expected sorted snapshots %v, got %v", want, ids)
		}
	}
}

func TestTier1_F19_PersistentVolumeSnapshots_ComputeEndpointRouting(t *testing.T) {
	t.Parallel()
	h := NewSplitHarness(t)

	h.Storage.ListPersistentVolumeSnapshotsFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumeSnapshotsRequest) (*computev1beta.ListPersistentVolumeSnapshotsResponse, error) {
		return &computev1beta.ListPersistentVolumeSnapshotsResponse{}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_persistent_volume_snapshots" "snaps" {
  tag = "routed"
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	h.AssertRPCCalledOnEndpoint("compute", "/namespace.cloud.compute.v1beta.StorageService/ListPersistentVolumeSnapshots")
}

// --- F20: data "namespace_persistent_volume_snapshot" ---

func TestTier1_F20_PersistentVolumeSnapshot_DescribeWithUsage(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Storage.DescribePersistentVolumeSnapshotFunc = func(ctx context.Context, req *computev1beta.DescribePersistentVolumeSnapshotRequest) (*computev1beta.DescribePersistentVolumeSnapshotResponse, error) {
		return &computev1beta.DescribePersistentVolumeSnapshotResponse{
			Snapshot: &computev1beta.PersistentVolumeSnapshot{
				Id:                req.GetId(),
				CreatedAt:         timestamppb.New(time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)),
				UsedBytes:         65536,
				CompletedSnapshot: req.GetId(),
				NetNewUsedBytes:   32768,
				MetadataVersion:   "v2",
			},
			Usage: &computev1beta.PersistentVolumeSnapshotUsage{
				SnapshotBlobId:      "blob_abc",
				PageCount:           16,
				PageBytes:           65536,
				AllocatedBlockCount: 8,
				BlockSizeBytes:      4096,
				AllocatedBytes:      32768,
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_persistent_volume_snapshot" "snap" {
  id   = "snap_desc_1"
  tag  = "db-vol"
  site = "zrh"
}

output "allocated_bytes" {
  value = data.namespace_persistent_volume_snapshot.snap.usage.allocated_bytes
}

output "blob_id" {
  value = data.namespace_persistent_volume_snapshot.snap.usage.snapshot_blob_id
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["allocated_bytes"].Value != float64(32768) || outs["blob_id"].Value != "blob_abc" {
		t.Fatalf("unexpected snapshot usage outputs: %+v", outs)
	}
}

func TestTier1_F20_PersistentVolumeSnapshot_WithoutSite(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Storage.DescribePersistentVolumeSnapshotFunc = func(ctx context.Context, req *computev1beta.DescribePersistentVolumeSnapshotRequest) (*computev1beta.DescribePersistentVolumeSnapshotResponse, error) {
		return &computev1beta.DescribePersistentVolumeSnapshotResponse{
			Snapshot: &computev1beta.PersistentVolumeSnapshot{
				Id:                req.GetId(),
				CompletedSnapshot: req.GetId(),
				UsedBytes:         4096,
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_persistent_volume_snapshot" "snap" {
  id  = "snap_nosite_1"
  tag = "db-vol"
}

output "used_bytes" {
  value = data.namespace_persistent_volume_snapshot.snap.used_bytes
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["used_bytes"].Value != float64(4096) {
		t.Fatalf("expected used_bytes=4096, got %v", outs["used_bytes"].Value)
	}
}

func TestTier1_F20_PersistentVolumeSnapshot_AttachedSnapshot(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Storage.DescribePersistentVolumeSnapshotFunc = func(ctx context.Context, req *computev1beta.DescribePersistentVolumeSnapshotRequest) (*computev1beta.DescribePersistentVolumeSnapshotResponse, error) {
		return &computev1beta.DescribePersistentVolumeSnapshotResponse{
			Snapshot: &computev1beta.PersistentVolumeSnapshot{
				Id:                 req.GetId(),
				CompletedSnapshot:  req.GetId(),
				AttachedInstanceId: "inst_live_9",
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_persistent_volume_snapshot" "snap" {
  id  = "snap_att_1"
  tag = "db-vol"
}

output "attached" {
  value = data.namespace_persistent_volume_snapshot.snap.attached_instance_id
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["attached"].Value != "inst_live_9" {
		t.Fatalf("expected inst_live_9, got %v", outs["attached"].Value)
	}
}

func TestTier1_F20_PersistentVolumeSnapshot_ReleasedSnapshot(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Storage.DescribePersistentVolumeSnapshotFunc = func(ctx context.Context, req *computev1beta.DescribePersistentVolumeSnapshotRequest) (*computev1beta.DescribePersistentVolumeSnapshotResponse, error) {
		return &computev1beta.DescribePersistentVolumeSnapshotResponse{
			Snapshot: &computev1beta.PersistentVolumeSnapshot{
				Id:                req.GetId(),
				CompletedSnapshot: req.GetId(),
				ReleasedAt:        timestamppb.New(time.Date(2026, 3, 2, 0, 0, 0, 0, time.UTC)),
				ReleasedReason:    "instance_terminated",
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_persistent_volume_snapshot" "snap" {
  id  = "snap_rel_1"
  tag = "db-vol"
}

output "reason" {
  value = data.namespace_persistent_volume_snapshot.snap.released_reason
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["reason"].Value != "instance_terminated" {
		t.Fatalf("expected instance_terminated, got %v", outs["reason"].Value)
	}
}

func TestTier1_F20_PersistentVolumeSnapshot_ComputeEndpointRouting(t *testing.T) {
	t.Parallel()
	h := NewSplitHarness(t)

	h.Storage.DescribePersistentVolumeSnapshotFunc = func(ctx context.Context, req *computev1beta.DescribePersistentVolumeSnapshotRequest) (*computev1beta.DescribePersistentVolumeSnapshotResponse, error) {
		return &computev1beta.DescribePersistentVolumeSnapshotResponse{
			Snapshot: &computev1beta.PersistentVolumeSnapshot{Id: req.GetId(), CompletedSnapshot: req.GetId()},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_persistent_volume_snapshot" "snap" {
  id  = "snap_route_1"
  tag = "db-vol"
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	h.AssertRPCCalledOnEndpoint("compute", "/namespace.cloud.compute.v1beta.StorageService/DescribePersistentVolumeSnapshot")
}

// --- F21: data "namespace_cache_volume_summaries" ---

func TestTier1_F21_CacheVolumeSummaries_MultipleTags(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Storage.ListVolumeTagSummariesFunc = func(ctx context.Context, req *computev1beta.ListVolumeTagSummariesRequest) (*computev1beta.ListVolumeTagSummariesResponse, error) {
		return &computev1beta.ListVolumeTagSummariesResponse{
			Summaries: []*computev1beta.TagSummary{
				{Tag: "bazel-cache", SizeMb: 51200, CreatedAt: timestamppb.New(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))},
				{Tag: "cargo-cache", SizeMb: 10240, CreatedAt: timestamppb.New(time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC))},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_cache_volume_summaries" "all" {}

output "tags" {
  value = [for s in data.namespace_cache_volume_summaries.all.summaries : s.tag]
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	tags := outs["tags"].Value.([]any)
	if len(tags) != 2 || tags[0] != "bazel-cache" || tags[1] != "cargo-cache" {
		t.Fatalf("unexpected tags: %v", tags)
	}
}

func TestTier1_F21_CacheVolumeSummaries_GenerationMetadataAndAttachment(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Storage.ListVolumeTagSummariesFunc = func(ctx context.Context, req *computev1beta.ListVolumeTagSummariesRequest) (*computev1beta.ListVolumeTagSummariesResponse, error) {
		return &computev1beta.ListVolumeTagSummariesResponse{
			Summaries: []*computev1beta.TagSummary{
				{
					Tag:    "go-mod",
					SizeMb: 4096,
					Generations: []*computev1beta.CacheVolume{
						{
							Id:  "gen_1",
							Tag: "go-mod",
							Metadata: &computev1beta.VolumeMetadata{
								CreatedAt:        timestamppb.New(time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)),
								SizeMb:           4096,
								State:            computev1beta.VolumeMetadata_STATE_AT_REST,
								GenerationReason: computev1beta.VolumeMetadata_RESERVATION_NOT_MET,
							},
							Attachment: &computev1beta.VolumeAttachment{
								AttachedTo:         "inst_99",
								AttachedAt:         timestamppb.New(time.Date(2026, 4, 1, 1, 0, 0, 0, time.UTC)),
								DetachedAt:         timestamppb.New(time.Date(2026, 4, 1, 2, 0, 0, 0, time.UTC)),
								UsedMbWhenAttached: 100,
								UsedMbWhenDetached: 350,
							},
						},
					},
				},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_cache_volume_summaries" "all" {}

output "gen_state" {
  value = data.namespace_cache_volume_summaries.all.summaries[0].generations[0].state
}

output "used_detached" {
  value = data.namespace_cache_volume_summaries.all.summaries[0].generations[0].used_mb_when_detached
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["gen_state"].Value != "STATE_AT_REST" || outs["used_detached"].Value != float64(350) {
		t.Fatalf("unexpected generation outputs: %+v", outs)
	}
}

func TestTier1_F21_CacheVolumeSummaries_DeterministicSort(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Storage.ListVolumeTagSummariesFunc = func(ctx context.Context, req *computev1beta.ListVolumeTagSummariesRequest) (*computev1beta.ListVolumeTagSummariesResponse, error) {
		t1 := timestamppb.New(time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC))
		t2 := timestamppb.New(time.Date(2026, 4, 2, 0, 0, 0, 0, time.UTC))
		return &computev1beta.ListVolumeTagSummariesResponse{
			Summaries: []*computev1beta.TagSummary{
				{Tag: "z-cache", SizeMb: 1024},
				{
					Tag:    "a-cache",
					SizeMb: 2048,
					Generations: []*computev1beta.CacheVolume{
						{Id: "gen_2", Tag: "a-cache", Metadata: &computev1beta.VolumeMetadata{CreatedAt: t2}},
						{Id: "gen_1", Tag: "a-cache", Metadata: &computev1beta.VolumeMetadata{CreatedAt: t1}},
					},
				},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_cache_volume_summaries" "all" {}

output "tags" {
  value = [for s in data.namespace_cache_volume_summaries.all.summaries : s.tag]
}

output "gen_ids" {
  value = [for g in data.namespace_cache_volume_summaries.all.summaries[0].generations : g.id]
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	tags := outs["tags"].Value.([]any)
	gens := outs["gen_ids"].Value.([]any)
	if len(tags) != 2 || tags[0] != "a-cache" || tags[1] != "z-cache" {
		t.Fatalf("expected sorted tags [a-cache z-cache], got %v", tags)
	}
	if len(gens) != 2 || gens[0] != "gen_1" || gens[1] != "gen_2" {
		t.Fatalf("expected sorted generations [gen_1 gen_2], got %v", gens)
	}
}

func TestTier1_F21_CacheVolumeSummaries_TagWithoutGenerations(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Storage.ListVolumeTagSummariesFunc = func(ctx context.Context, req *computev1beta.ListVolumeTagSummariesRequest) (*computev1beta.ListVolumeTagSummariesResponse, error) {
		return &computev1beta.ListVolumeTagSummariesResponse{
			Summaries: []*computev1beta.TagSummary{
				{Tag: "fresh-cache", SizeMb: 512, Generations: nil},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_cache_volume_summaries" "all" {}

output "gen_count" {
  value = length(data.namespace_cache_volume_summaries.all.summaries[0].generations)
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["gen_count"].Value != float64(0) {
		t.Fatalf("expected 0 generations, got %v", outs["gen_count"].Value)
	}
}

func TestTier1_F21_CacheVolumeSummaries_ComputeEndpointRouting(t *testing.T) {
	t.Parallel()
	h := NewSplitHarness(t)

	h.Storage.ListVolumeTagSummariesFunc = func(ctx context.Context, req *computev1beta.ListVolumeTagSummariesRequest) (*computev1beta.ListVolumeTagSummariesResponse, error) {
		return &computev1beta.ListVolumeTagSummariesResponse{}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_cache_volume_summaries" "all" {}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	h.AssertRPCCalledOnEndpoint("compute", "/namespace.cloud.compute.v1beta.StorageService/ListVolumeTagSummaries")
}
