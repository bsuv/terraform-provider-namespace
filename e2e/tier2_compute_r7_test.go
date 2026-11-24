//go:build e2e

package e2e_test

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	computev1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/compute/v1beta"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func (h *Harness) noComputeEndpointProviderHCL() string {
	return tfHeader() + fmt.Sprintf(`
variable "nsc_token" {
  type      = string
  sensitive = true
  ephemeral = true
}

provider "namespace" {
  token           = var.nsc_token
  global_endpoint = %q
  iam_endpoint    = %q
}
`, h.GlobalURL(), h.IAMURL())
}

// --- F15 Tier 2: data "namespace_compute_concurrency" ---

func TestTier2_F15_ComputeConcurrency_MissingComputeEndpointErrors(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.WriteMainTF(h.noComputeEndpointProviderHCL() + `
data "namespace_compute_concurrency" "c" {}
`)
	h.Init()
	_, stderr, _ := h.ApplyExpectError(stdTokenEnv())
	if !strings.Contains(strings.ToLower(stderr), "compute") {
		t.Fatalf("expected missing compute_endpoint error, got: %s", stderr)
	}
}

func TestTier2_F15_ComputeConcurrency_EmptyPoolsList(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Usage.GetConcurrencyFunc = func(ctx context.Context, req *computev1beta.GetConcurrencyRequest) (*computev1beta.GetConcurrencyResponse, error) {
		return &computev1beta.GetConcurrencyResponse{Concurrency: nil}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_compute_concurrency" "c" {}

output "count" {
  value = length(data.namespace_compute_concurrency.c.pools)
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["count"].Value != float64(0) {
		t.Fatalf("expected 0 pools, got %v", outs["count"].Value)
	}
}

func TestTier2_F15_ComputeConcurrency_NilLimitsAndNilActive(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Usage.GetConcurrencyFunc = func(ctx context.Context, req *computev1beta.GetConcurrencyRequest) (*computev1beta.GetConcurrencyResponse, error) {
		return &computev1beta.GetConcurrencyResponse{
			Concurrency: []*computev1beta.PlatformConcurrency{
				{Name: "Minimal", Platforms: []string{"linux/amd64"}, Limits: nil, ActiveConcurrency: nil},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_compute_concurrency" "c" {}

output "limits_is_null" {
  value = data.namespace_compute_concurrency.c.pools[0].limits == null
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["limits_is_null"].Value != true {
		t.Fatalf("expected null limits when nil, got %v", outs["limits_is_null"].Value)
	}
}

func TestTier2_F15_ComputeConcurrency_EmptyPlatformsMeansAll(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Usage.GetConcurrencyFunc = func(ctx context.Context, req *computev1beta.GetConcurrencyRequest) (*computev1beta.GetConcurrencyResponse, error) {
		return &computev1beta.GetConcurrencyResponse{
			Concurrency: []*computev1beta.PlatformConcurrency{
				{Name: "GlobalPool", Platforms: nil},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_compute_concurrency" "c" {}

output "plat_count" {
  value = length(data.namespace_compute_concurrency.c.pools[0].platforms)
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["plat_count"].Value != float64(0) {
		t.Fatalf("expected 0 platforms for all-platforms pool, got %v", outs["plat_count"].Value)
	}
}

func TestTier2_F15_ComputeConcurrency_NonSummingDocAndPermissionDeniedRedacted(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	const leaked = "nsct_f15_secret_leak"
	h.Usage.GetConcurrencyFunc = func(ctx context.Context, req *computev1beta.GetConcurrencyRequest) (*computev1beta.GetConcurrencyResponse, error) {
		return nil, status.Errorf(codes.PermissionDenied, "denied for %s", leaked)
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_compute_concurrency" "c" {}
`)
	h.Init()

	schemas := h.ProvidersSchemaJSON()
	ps := schemas.Schemas[providerRegistryAddr]
	if ps == nil {
		t.Fatalf("provider schema missing")
	}
	ds, ok := ps.DataSourceSchemas["namespace_compute_concurrency"]
	if !ok {
		t.Fatalf("expected namespace_compute_concurrency in schema")
	}
	if !strings.Contains(strings.ToLower(ds.Block.Description), "overlap") || !strings.Contains(strings.ToLower(ds.Block.Description), "sum") {
		t.Fatalf("expected non-summing overlap note in schema description, got: %q", ds.Block.Description)
	}

	out, errOut, _ := h.ApplyExpectError(stdTokenEnv())
	h.AssertNoSecretsInArtifacts([]string{leaked}, out, errOut)
}

// --- F18 Tier 2: data "namespace_persistent_volumes" ---

func TestTier2_F18_PersistentVolumes_MissingComputeEndpointErrors(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.WriteMainTF(h.noComputeEndpointProviderHCL() + `
data "namespace_persistent_volumes" "all" {}
`)
	h.Init()
	_, stderr, _ := h.ApplyExpectError(stdTokenEnv())
	if !strings.Contains(strings.ToLower(stderr), "compute") {
		t.Fatalf("expected compute_endpoint error, got: %s", stderr)
	}
}

func TestTier2_F18_PersistentVolumes_EmptyList(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Storage.ListPersistentVolumesFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumesRequest) (*computev1beta.ListPersistentVolumesResponse, error) {
		return &computev1beta.ListPersistentVolumesResponse{}, nil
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
	if outs["count"].Value != float64(0) {
		t.Fatalf("expected 0 volumes, got %v", outs["count"].Value)
	}
}

func TestTier2_F18_PersistentVolumes_PaginationCycleAborts(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Storage.ListPersistentVolumesFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumesRequest) (*computev1beta.ListPersistentVolumesResponse, error) {
		return &computev1beta.ListPersistentVolumesResponse{
			Volumes:          []*computev1beta.PersistentVolume{{Id: "pv_loop"}},
			PaginationCursor: []byte("pv-stuck"),
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_persistent_volumes" "all" {}
`)
	h.Init()
	_, stderr, _ := h.ApplyExpectError(stdTokenEnv())
	if !strings.Contains(strings.ToLower(stderr), "cycle") && !strings.Contains(strings.ToLower(stderr), "cursor") {
		t.Fatalf("expected pagination cycle error, got: %s", stderr)
	}
}

func TestTier2_F18_PersistentVolumes_UnknownFilterDeferral(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Storage.ListPersistentVolumesFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumesRequest) (*computev1beta.ListPersistentVolumesResponse, error) {
		return &computev1beta.ListPersistentVolumesResponse{
			Volumes: []*computev1beta.PersistentVolume{{Id: "pv_def", Tag: req.GetTag(), Site: "zrh"}},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
resource "terraform_data" "tag_holder" {
  input = "deferred-vol-tag"
}

data "namespace_persistent_volumes" "all" {
  tag = terraform_data.tag_holder.output
}

output "id" {
  value = data.namespace_persistent_volumes.all.volumes[0].id
}
`)
	h.Init()
	_, planErr, err := h.Plan(stdTokenEnv())
	h.AssertRPCNotCalled("/namespace.cloud.compute.v1beta.StorageService/ListPersistentVolumes")
	if err != nil {
		if !containsNormalized(planErr, "Unknown Data Source Configuration") {
			t.Fatalf("unexpected plan error: %v\n%s", err, planErr)
		}
		h.Apply(stdTokenEnv(), "-target=terraform_data.tag_holder")
	}
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["id"].Value != "pv_def" {
		t.Fatalf("expected pv_def, got %v", outs["id"].Value)
	}
}

func TestTier2_F18_PersistentVolumes_DestroyedAndReleasedTimestamps(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Storage.ListPersistentVolumesFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumesRequest) (*computev1beta.ListPersistentVolumesResponse, error) {
		return &computev1beta.ListPersistentVolumesResponse{
			Volumes: []*computev1beta.PersistentVolume{
				{
					Id:             "pv_old",
					Tag:            "old",
					Site:           "ord",
					SizeMb:         1024,
					CreatedAt:      timestamppb.New(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)),
					ReleasedAt:     timestamppb.New(time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)),
					ReleasedReason: "manual_detach",
					DestroyedAt:    timestamppb.New(time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC)),
				},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_persistent_volumes" "all" {}

output "reason" {
  value = data.namespace_persistent_volumes.all.volumes[0].released_reason
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["reason"].Value != "manual_detach" {
		t.Fatalf("expected manual_detach, got %v", outs["reason"].Value)
	}
}

// --- F19 Tier 2: data "namespace_persistent_volume_snapshots" ---

func TestTier2_F19_PersistentVolumeSnapshots_MissingComputeEndpointErrors(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.WriteMainTF(h.noComputeEndpointProviderHCL() + `
data "namespace_persistent_volume_snapshots" "snaps" {
  tag = "db"
}
`)
	h.Init()
	_, stderr, _ := h.ApplyExpectError(stdTokenEnv())
	if !strings.Contains(strings.ToLower(stderr), "compute") {
		t.Fatalf("expected compute_endpoint error, got: %s", stderr)
	}
}

func TestTier2_F19_PersistentVolumeSnapshots_EmptyListAndInProgress(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Storage.ListPersistentVolumeSnapshotsFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumeSnapshotsRequest) (*computev1beta.ListPersistentVolumeSnapshotsResponse, error) {
		if req.GetTag() == "empty-db" {
			return &computev1beta.ListPersistentVolumeSnapshotsResponse{Snapshots: nil}, nil
		}
		return &computev1beta.ListPersistentVolumeSnapshotsResponse{
			Snapshots: []*computev1beta.PersistentVolumeSnapshot{
				{
					Id:                "snap_in_progress",
					CreatedAt:         timestamppb.New(time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)),
					CompletedSnapshot: "",
					AbandonedAt:       timestamppb.New(time.Date(2026, 2, 1, 1, 0, 0, 0, time.UTC)),
				},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_persistent_volume_snapshots" "empty" {
  tag = "empty-db"
}

data "namespace_persistent_volume_snapshots" "snaps" {
  tag = "db"
}

output "empty_count" {
  value = length(data.namespace_persistent_volume_snapshots.empty.snapshots)
}

output "completed_is_null" {
  value = data.namespace_persistent_volume_snapshots.snaps.snapshots[0].completed_snapshot == null
}

output "abandoned_set" {
  value = data.namespace_persistent_volume_snapshots.snaps.snapshots[0].abandoned_at != null
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["empty_count"].Value != float64(0) {
		t.Fatalf("expected 0 snapshots for empty-db, got %v", outs["empty_count"].Value)
	}
	if outs["completed_is_null"].Value != true || outs["abandoned_set"].Value != true {
		t.Fatalf("unexpected in-progress/abandoned snapshot fields: %+v", outs)
	}
}

func TestTier2_F19_PersistentVolumeSnapshots_NotFoundAndInvalidArgument(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	var returnInvalidArg atomic.Bool
	h.Storage.ListPersistentVolumeSnapshotsFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumeSnapshotsRequest) (*computev1beta.ListPersistentVolumeSnapshotsResponse, error) {
		if returnInvalidArg.Load() {
			return nil, status.Errorf(codes.InvalidArgument, "invalid snapshot tag %q", req.GetTag())
		}
		return nil, status.Errorf(codes.NotFound, "volume tag %q not found", req.GetTag())
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_persistent_volume_snapshots" "snaps" {
  tag = "missing-tag"
}
`)
	h.Init()
	_, stderr, _ := h.ApplyExpectError(stdTokenEnv())
	if !containsNormalized(stderr, "Not Found") && !containsNormalized(stderr, "missing-tag") {
		t.Fatalf("expected NotFound diagnostic, got: %s", stderr)
	}

	returnInvalidArg.Store(true)
	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_persistent_volume_snapshots" "snaps" {
  tag = "invalid!tag"
}
`)
	_, stderr, _ = h.ApplyExpectError(stdTokenEnv())
	if !containsNormalized(stderr, "InvalidArgument") && !containsNormalized(stderr, "invalid snapshot tag") {
		t.Fatalf("expected InvalidArgument diagnostic, got: %s", stderr)
	}
}

func TestTier2_F19_PersistentVolumeSnapshots_UnknownInputsDeferral(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Storage.ListPersistentVolumeSnapshotsFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumeSnapshotsRequest) (*computev1beta.ListPersistentVolumeSnapshotsResponse, error) {
		return &computev1beta.ListPersistentVolumeSnapshotsResponse{
			Snapshots: []*computev1beta.PersistentVolumeSnapshot{{Id: "snap_def"}},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
resource "terraform_data" "tag_holder" {
  input = "deferred-snap-tag"
}

data "namespace_persistent_volume_snapshots" "snaps" {
  tag = terraform_data.tag_holder.output
}

output "count" {
  value = length(data.namespace_persistent_volume_snapshots.snaps.snapshots)
}
`)
	h.Init()
	_, planErr, err := h.Plan(stdTokenEnv())
	h.AssertRPCNotCalled("/namespace.cloud.compute.v1beta.StorageService/ListPersistentVolumeSnapshots")
	if err != nil {
		if !containsNormalized(planErr, "Unknown Data Source Configuration") {
			t.Fatalf("unexpected plan error: %v\n%s", err, planErr)
		}
		h.Apply(stdTokenEnv(), "-target=terraform_data.tag_holder")
	}
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["count"].Value != float64(1) {
		t.Fatalf("expected 1 snapshot, got %v", outs["count"].Value)
	}
}

func TestTier2_F19_PersistentVolumeSnapshots_PermissionDeniedRedacted(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	const leaked = "nsct_f19_secret_leak"
	h.Storage.ListPersistentVolumeSnapshotsFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumeSnapshotsRequest) (*computev1beta.ListPersistentVolumeSnapshotsResponse, error) {
		return nil, status.Errorf(codes.PermissionDenied, "denied token %s", leaked)
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_persistent_volume_snapshots" "snaps" {
  tag = "denied"
}
`)
	h.Init()
	out, errOut, _ := h.ApplyExpectError(stdTokenEnv())
	h.AssertNoSecretsInArtifacts([]string{leaked}, out, errOut)
}

// --- F20 Tier 2: data "namespace_persistent_volume_snapshot" ---

func TestTier2_F20_PersistentVolumeSnapshot_MissingComputeEndpointErrors(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.WriteMainTF(h.noComputeEndpointProviderHCL() + `
data "namespace_persistent_volume_snapshot" "snap" {
  id  = "snap_1"
  tag = "db"
}
`)
	h.Init()
	_, stderr, _ := h.ApplyExpectError(stdTokenEnv())
	if !strings.Contains(strings.ToLower(stderr), "compute") {
		t.Fatalf("expected compute_endpoint error, got: %s", stderr)
	}
}

func TestTier2_F20_PersistentVolumeSnapshot_NotFoundError(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Storage.DescribePersistentVolumeSnapshotFunc = func(ctx context.Context, req *computev1beta.DescribePersistentVolumeSnapshotRequest) (*computev1beta.DescribePersistentVolumeSnapshotResponse, error) {
		return nil, status.Errorf(codes.NotFound, "snapshot %q under tag %q not found", req.GetId(), req.GetTag())
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_persistent_volume_snapshot" "snap" {
  id  = "snap_missing"
  tag = "wrong-tag"
}
`)
	h.Init()
	_, stderr, _ := h.ApplyExpectError(stdTokenEnv())
	if !containsNormalized(stderr, "Not Found") && !containsNormalized(stderr, "snap_missing") {
		t.Fatalf("expected NotFound diagnostic, got: %s", stderr)
	}
}

func TestTier2_F20_PersistentVolumeSnapshot_FailedPreconditionIncomplete(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Storage.DescribePersistentVolumeSnapshotFunc = func(ctx context.Context, req *computev1beta.DescribePersistentVolumeSnapshotRequest) (*computev1beta.DescribePersistentVolumeSnapshotResponse, error) {
		return nil, status.Errorf(codes.FailedPrecondition, "snapshot %q has not completed yet", req.GetId())
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_persistent_volume_snapshot" "snap" {
  id  = "snap_pending"
  tag = "db"
}
`)
	h.Init()
	_, stderr, _ := h.ApplyExpectError(stdTokenEnv())
	if !containsNormalized(stderr, "FailedPrecondition") && !containsNormalized(stderr, "not completed") {
		t.Fatalf("expected FailedPrecondition diagnostic, got: %s", stderr)
	}
}

func TestTier2_F20_PersistentVolumeSnapshot_EmptyIDOrTagValidation(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_persistent_volume_snapshot" "snap" {
  id  = ""
  tag = "db"
}
`)
	h.Init()
	if _, _, err := h.Validate(); err == nil {
		t.Fatal("expected validate error for empty id")
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_persistent_volume_snapshot" "snap" {
  id  = "snap_1"
  tag = ""
}
`)
	if _, _, err := h.Validate(); err == nil {
		t.Fatal("expected validate error for empty tag")
	}
}

func TestTier2_F20_PersistentVolumeSnapshot_UnknownInputsDeferral(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Storage.DescribePersistentVolumeSnapshotFunc = func(ctx context.Context, req *computev1beta.DescribePersistentVolumeSnapshotRequest) (*computev1beta.DescribePersistentVolumeSnapshotResponse, error) {
		return &computev1beta.DescribePersistentVolumeSnapshotResponse{
			Snapshot: &computev1beta.PersistentVolumeSnapshot{Id: req.GetId(), UsedBytes: 512},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
resource "terraform_data" "snap_id" {
  input = "snap_def_1"
}

data "namespace_persistent_volume_snapshot" "snap" {
  id  = terraform_data.snap_id.output
  tag = "db"
}

output "used" {
  value = data.namespace_persistent_volume_snapshot.snap.used_bytes
}
`)
	h.Init()
	_, planErr, err := h.Plan(stdTokenEnv())
	h.AssertRPCNotCalled("/namespace.cloud.compute.v1beta.StorageService/DescribePersistentVolumeSnapshot")
	if err != nil {
		if !containsNormalized(planErr, "Unknown Data Source Configuration") {
			t.Fatalf("unexpected plan error: %v\n%s", err, planErr)
		}
		h.Apply(stdTokenEnv(), "-target=terraform_data.snap_id")
	}
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["used"].Value != float64(512) {
		t.Fatalf("expected used=512, got %v", outs["used"].Value)
	}
}

// --- F21 Tier 2: data "namespace_cache_volume_summaries" ---

func TestTier2_F21_CacheVolumeSummaries_MissingComputeEndpointErrors(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.WriteMainTF(h.noComputeEndpointProviderHCL() + `
data "namespace_cache_volume_summaries" "all" {}
`)
	h.Init()
	_, stderr, _ := h.ApplyExpectError(stdTokenEnv())
	if !strings.Contains(strings.ToLower(stderr), "compute") {
		t.Fatalf("expected compute_endpoint error, got: %s", stderr)
	}
}

func TestTier2_F21_CacheVolumeSummaries_EmptyList(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Storage.ListVolumeTagSummariesFunc = func(ctx context.Context, req *computev1beta.ListVolumeTagSummariesRequest) (*computev1beta.ListVolumeTagSummariesResponse, error) {
		return &computev1beta.ListVolumeTagSummariesResponse{}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_cache_volume_summaries" "all" {}

output "count" {
  value = length(data.namespace_cache_volume_summaries.all.summaries)
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["count"].Value != float64(0) {
		t.Fatalf("expected 0 summaries, got %v", outs["count"].Value)
	}
}

func TestTier2_F21_CacheVolumeSummaries_ExpiredAndAbandonedGenerations(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Storage.ListVolumeTagSummariesFunc = func(ctx context.Context, req *computev1beta.ListVolumeTagSummariesRequest) (*computev1beta.ListVolumeTagSummariesResponse, error) {
		return &computev1beta.ListVolumeTagSummariesResponse{
			Summaries: []*computev1beta.TagSummary{
				{
					Tag:    "exp-tag",
					SizeMb: 2048,
					Generations: []*computev1beta.CacheVolume{
						{
							Id:  "gen_exp",
							Tag: "exp-tag",
							Metadata: &computev1beta.VolumeMetadata{
								CreatedAt:   timestamppb.New(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)),
								DestroyedAt: timestamppb.New(time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC)),
								State:       computev1beta.VolumeMetadata_STATE_EXPIRED,
							},
							Attachment: nil,
						},
					},
				},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_cache_volume_summaries" "all" {}

output "state" {
  value = data.namespace_cache_volume_summaries.all.summaries[0].generations[0].state
}

output "attached_is_null" {
  value = data.namespace_cache_volume_summaries.all.summaries[0].generations[0].attached_to == null
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["state"].Value != "STATE_EXPIRED" || outs["attached_is_null"].Value != true {
		t.Fatalf("unexpected expired generation outputs: %+v", outs)
	}
}

func TestTier2_F21_CacheVolumeSummaries_TieBreakSorting(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	ts := timestamppb.New(time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC))
	h.Storage.ListVolumeTagSummariesFunc = func(ctx context.Context, req *computev1beta.ListVolumeTagSummariesRequest) (*computev1beta.ListVolumeTagSummariesResponse, error) {
		return &computev1beta.ListVolumeTagSummariesResponse{
			Summaries: []*computev1beta.TagSummary{
				{
					Tag:    "tie-tag",
					SizeMb: 1024,
					Generations: []*computev1beta.CacheVolume{
						{Id: "gen_b", Tag: "tie-tag", Metadata: &computev1beta.VolumeMetadata{CreatedAt: ts}},
						{Id: "gen_a", Tag: "tie-tag", Metadata: &computev1beta.VolumeMetadata{CreatedAt: ts}},
					},
				},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_cache_volume_summaries" "all" {}

output "gen_ids" {
  value = [for g in data.namespace_cache_volume_summaries.all.summaries[0].generations : g.id]
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	ids := outs["gen_ids"].Value.([]any)
	if len(ids) != 2 || ids[0] != "gen_a" || ids[1] != "gen_b" {
		t.Fatalf("expected tie-broken [gen_a gen_b], got %v", ids)
	}
}

func TestTier2_F21_CacheVolumeSummaries_PermissionDeniedRedacted(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	const leaked = "nsct_f21_secret_leak"
	h.Storage.ListVolumeTagSummariesFunc = func(ctx context.Context, req *computev1beta.ListVolumeTagSummariesRequest) (*computev1beta.ListVolumeTagSummariesResponse, error) {
		return nil, status.Errorf(codes.PermissionDenied, "denied for %s", leaked)
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_cache_volume_summaries" "all" {}
`)
	h.Init()
	out, errOut, _ := h.ApplyExpectError(stdTokenEnv())
	h.AssertNoSecretsInArtifacts([]string{leaked}, out, errOut)
}

// --- R7: Scope Exclusions & Provider OIDC Schema Verification (M1 ready!) ---

func TestTier2_R7_DeferredSurfacesExcludedFromSchema(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.WriteMainTF(h.stdProviderHCL())
	h.Init()
	schemas := h.ProvidersSchemaJSON()

	ps := schemas.Schemas[providerRegistryAddr]
	if ps == nil {
		t.Fatalf("provider schema %q not found in terraform providers schema -json", providerRegistryAddr)
	}

	// Verify M1 OIDC provider attributes ARE present.
	if ps.ConfigSchema == nil || ps.ConfigSchema.Block == nil {
		t.Fatalf("provider config schema missing")
	}
	for _, attr := range []string{"token", "token_file", "oidc_token", "tenant_id", "global_endpoint", "iam_endpoint", "compute_endpoint"} {
		if _, ok := ps.ConfigSchema.Block.Attributes[attr]; !ok {
			t.Errorf("expected provider config attribute %q to be registered", attr)
		}
	}

	// Verify R7 deferred/out-of-scope surfaces are strictly ABSENT across resources, data sources, ephemerals.
	deferredResources := []string{
		"namespace_egress_policy",
		"namespace_egress_policies",
		"namespace_iam_revokable_token",
		"namespace_revokable_token",
		"namespace_revokable_tokens",
		"namespace_tenant",
		"namespace_tenant_groups",
		"namespace_buildkite_queue",
		"namespace_buildkite_queues",
		"namespace_image_blueprint",
		"namespace_image_blueprints",
		"namespace_known_images",
		"namespace_compute_instance",
		"namespace_compute_instances",
		"namespace_audit_log",
		"namespace_audit_logs",
		"namespace_artifact",
		"namespace_artifacts",
		"namespace_test_results",
		"namespace_command",
		"namespace_commands",
		"namespace_observability",
		"namespace_rebuild_profile_image",
		"namespace_update_image_lifetime",
		"namespace_get_bazel_cache",
	}
	for _, name := range deferredResources {
		if _, ok := ps.ResourceSchemas[name]; ok {
			t.Errorf("R7 VIOLATION: deferred resource %q must NOT be registered", name)
		}
	}

	deferredDataSources := []string{
		"namespace_iam_revokable_token",
		"namespace_revokable_token",
		"namespace_tenant",
		"namespace_image_blueprint",
		"namespace_image_blueprints",
		"namespace_known_images",
		"namespace_compute_instance",
		"namespace_compute_instances",
		"namespace_audit_log",
		"namespace_audit_logs",
		"namespace_artifact",
		"namespace_artifacts",
		"namespace_test_results",
		"namespace_command",
		"namespace_commands",
		"namespace_observability",
		"namespace_rebuild_profile_image",
		"namespace_update_image_lifetime",
		"namespace_get_bazel_cache",
	}
	for _, name := range deferredDataSources {
		if _, ok := ps.DataSourceSchemas[name]; ok {
			t.Errorf("R7 VIOLATION: deferred data source %q must NOT be registered", name)
		}
	}

	deferredEphemerals := []string{
		"namespace_egress_policy",
		"namespace_egress_policies",
		"namespace_iam_revokable_token",
		"namespace_revokable_token",
		"namespace_revokable_tokens",
		"namespace_tenant",
		"namespace_tenant_groups",
		"namespace_buildkite_queue",
		"namespace_buildkite_queues",
		"namespace_buildkite_queue_settings",
		"namespace_image_blueprint",
		"namespace_image_blueprints",
		"namespace_known_images",
		"namespace_compute_instance",
		"namespace_compute_instances",
		"namespace_audit_log",
		"namespace_audit_logs",
		"namespace_artifact",
		"namespace_artifacts",
		"namespace_test_results",
		"namespace_command",
		"namespace_commands",
		"namespace_observability",
		"namespace_rebuild_profile_image",
		"namespace_update_image_lifetime",
		"namespace_get_bazel_cache",
	}
	for _, name := range deferredEphemerals {
		if _, ok := ps.EphemeralResourceSchemas[name]; ok {
			t.Errorf("R7 VIOLATION: deferred ephemeral resource %q must NOT be registered", name)
		}
	}
}
