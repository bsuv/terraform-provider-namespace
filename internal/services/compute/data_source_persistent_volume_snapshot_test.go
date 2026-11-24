package compute_test

import (
	"context"
	"math"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	computev1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/compute/v1beta"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/bsuv/terraform-provider-namespace/internal/services/compute"
	"github.com/bsuv/terraform-provider-namespace/internal/testutil"
)

func setupTestDataSourcePersistentVolumeSnapshot(t *testing.T, srv *testutil.MockServer) (datasource.DataSource, datasource.SchemaResponse) {
	t.Helper()
	cl := testutil.NewTestClient(t, srv)
	d := compute.NewPersistentVolumeSnapshotDataSource()

	ctx := context.Background()
	var schemaResp datasource.SchemaResponse
	d.Schema(ctx, datasource.SchemaRequest{}, &schemaResp)

	var confResp datasource.ConfigureResponse
	if confD, ok := d.(datasource.DataSourceWithConfigure); ok {
		confD.Configure(ctx, datasource.ConfigureRequest{
			ProviderData: cl,
		}, &confResp)
		if confResp.Diagnostics.HasError() {
			t.Fatalf("unexpected configure diagnostics: %v", confResp.Diagnostics)
		}
	}

	return d, schemaResp
}

func TestPersistentVolumeSnapshotDataSource_Schema(t *testing.T) {
	ctx := context.Background()
	d := compute.NewPersistentVolumeSnapshotDataSource()

	var metaResp datasource.MetadataResponse
	d.Metadata(ctx, datasource.MetadataRequest{}, &metaResp)
	if metaResp.TypeName != "namespace_persistent_volume_snapshot" {
		t.Fatalf("expected type name 'namespace_persistent_volume_snapshot', got %q", metaResp.TypeName)
	}

	var schemaResp datasource.SchemaResponse
	d.Schema(ctx, datasource.SchemaRequest{}, &schemaResp)
	if schemaResp.Diagnostics.HasError() {
		t.Fatalf("unexpected schema errors: %v", schemaResp.Diagnostics)
	}

	attrs := schemaResp.Schema.Attributes
	for _, attrName := range []string{
		"id", "tag", "site", "created_at", "used_bytes", "snapshot_from",
		"completed_snapshot", "net_new_used_bytes", "attached_instance_id",
		"released_at", "released_reason", "abandoned_at", "metadata_version", "usage",
	} {
		if _, ok := attrs[attrName]; !ok {
			t.Errorf("missing expected attribute %q", attrName)
		}
	}

	usageAttr, ok := attrs["usage"].(schema.SingleNestedAttribute)
	if !ok {
		t.Fatal("usage is not schema.SingleNestedAttribute")
	}
	for _, attrName := range []string{
		"snapshot_blob_id", "page_count", "page_bytes",
		"allocated_block_count", "block_size_bytes", "allocated_bytes",
	} {
		if _, ok := usageAttr.Attributes[attrName]; !ok {
			t.Errorf("missing expected usage attribute %q", attrName)
		}
	}
}

func TestPersistentVolumeSnapshotDataSource_Configure_InvalidType(t *testing.T) {
	ctx := context.Background()
	d := compute.NewPersistentVolumeSnapshotDataSource()

	var confResp datasource.ConfigureResponse
	if confD, ok := d.(datasource.DataSourceWithConfigure); ok {
		confD.Configure(ctx, datasource.ConfigureRequest{
			ProviderData: "invalid-type",
		}, &confResp)
		if !confResp.Diagnostics.HasError() {
			t.Fatal("expected error diagnostic for invalid configure provider data")
		}
	}
}

func TestPersistentVolumeSnapshotDataSource_Read_Success(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	createdTime := time.Date(2026, 8, 20, 10, 0, 0, 0, time.UTC)

	srv.Storage.DescribePersistentVolumeSnapshotFunc = func(ctx context.Context, req *computev1beta.DescribePersistentVolumeSnapshotRequest) (*computev1beta.DescribePersistentVolumeSnapshotResponse, error) {
		if req.GetId() != "snap-123" || req.GetTag() != "db-vol" || req.GetSite() != "zrh" {
			return nil, status.Errorf(codes.NotFound, "snapshot not found")
		}
		return &computev1beta.DescribePersistentVolumeSnapshotResponse{
			Snapshot: &computev1beta.PersistentVolumeSnapshot{
				Id:                 "snap-123",
				CreatedAt:          timestamppb.New(createdTime),
				UsedBytes:          1048576,
				SnapshotFrom:       "snap-100",
				CompletedSnapshot:  "snap-123",
				NetNewUsedBytes:    65536,
				AttachedInstanceId: "inst-789",
				ReleasedAt:         timestamppb.New(createdTime),
				ReleasedReason:     "completed",
				MetadataVersion:    "v2",
			},
			Usage: &computev1beta.PersistentVolumeSnapshotUsage{
				SnapshotBlobId:      "blob-abc",
				PageCount:           16,
				PageBytes:           1048576,
				AllocatedBlockCount: 256,
				BlockSizeBytes:      4096,
				AllocatedBytes:      1048576,
			},
		}, nil
	}

	d, schemaResp := setupTestDataSourcePersistentVolumeSnapshot(t, srv)

	cfg := compute.PersistentVolumeSnapshotDataSourceModel{
		ID:   types.StringValue("snap-123"),
		Tag:  types.StringValue("db-vol"),
		Site: types.StringValue("zrh"),
	}
	configState := tfsdk.State{Schema: schemaResp.Schema}
	_ = configState.Set(ctx, &cfg)

	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw}}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected read diagnostics: %v", resp.Diagnostics)
	}

	var state compute.PersistentVolumeSnapshotDataSourceModel
	_ = resp.State.Get(ctx, &state)

	if state.ID.ValueString() != "snap-123" || state.Tag.ValueString() != "db-vol" || state.Site.ValueString() != "zrh" {
		t.Errorf("unexpected root identifiers: id=%q tag=%q site=%q", state.ID.ValueString(), state.Tag.ValueString(), state.Site.ValueString())
	}
	if state.UsedBytes.ValueInt64() != 1048576 || state.NetNewUsedBytes.ValueInt64() != 65536 {
		t.Errorf("unexpected byte counters: used=%d net_new=%d", state.UsedBytes.ValueInt64(), state.NetNewUsedBytes.ValueInt64())
	}
	if state.Usage == nil || state.Usage.SnapshotBlobID.ValueString() != "blob-abc" ||
		state.Usage.PageCount.ValueInt64() != 16 || state.Usage.PageBytes.ValueInt64() != 1048576 ||
		state.Usage.AllocatedBlockCount.ValueInt64() != 256 || state.Usage.BlockSizeBytes.ValueInt64() != 4096 ||
		state.Usage.AllocatedBytes.ValueInt64() != 1048576 {
		t.Errorf("unexpected usage: %+v", state.Usage)
	}
}

func TestPersistentVolumeSnapshotDataSource_Read_NilUsage(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	srv.Storage.DescribePersistentVolumeSnapshotFunc = func(ctx context.Context, req *computev1beta.DescribePersistentVolumeSnapshotRequest) (*computev1beta.DescribePersistentVolumeSnapshotResponse, error) {
		return &computev1beta.DescribePersistentVolumeSnapshotResponse{
			Snapshot: &computev1beta.PersistentVolumeSnapshot{
				Id:        "snap-nousage",
				UsedBytes: math.MaxInt64,
			},
			Usage: nil,
		}, nil
	}

	d, schemaResp := setupTestDataSourcePersistentVolumeSnapshot(t, srv)

	cfg := compute.PersistentVolumeSnapshotDataSourceModel{
		ID:   types.StringValue("snap-nousage"),
		Tag:  types.StringValue("db-vol"),
		Site: types.StringNull(),
	}
	configState := tfsdk.State{Schema: schemaResp.Schema}
	_ = configState.Set(ctx, &cfg)

	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw}}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected read diagnostics: %v", resp.Diagnostics)
	}

	var state compute.PersistentVolumeSnapshotDataSourceModel
	_ = resp.State.Get(ctx, &state)

	if state.Usage != nil {
		t.Errorf("expected nil Usage, got %+v", state.Usage)
	}
	if !state.Site.IsNull() {
		t.Errorf("expected null Site, got %q", state.Site.ValueString())
	}
	if state.UsedBytes.ValueInt64() != math.MaxInt64 {
		t.Errorf("expected UsedBytes=%d, got %d", int64(math.MaxInt64), state.UsedBytes.ValueInt64())
	}
}

func TestPersistentVolumeSnapshotDataSource_Read_UsedBytesOverflow(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	srv.Storage.DescribePersistentVolumeSnapshotFunc = func(ctx context.Context, req *computev1beta.DescribePersistentVolumeSnapshotRequest) (*computev1beta.DescribePersistentVolumeSnapshotResponse, error) {
		return &computev1beta.DescribePersistentVolumeSnapshotResponse{
			Snapshot: &computev1beta.PersistentVolumeSnapshot{
				Id:        "snap-overflow",
				UsedBytes: uint64(math.MaxInt64) + 1,
			},
		}, nil
	}

	d, schemaResp := setupTestDataSourcePersistentVolumeSnapshot(t, srv)
	cfg := compute.PersistentVolumeSnapshotDataSourceModel{
		ID:   types.StringValue("snap-overflow"),
		Tag:  types.StringValue("db-vol"),
		Site: types.StringNull(),
	}
	configState := tfsdk.State{Schema: schemaResp.Schema}
	_ = configState.Set(ctx, &cfg)

	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw}}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic for UsedBytes overflow")
	}
	if !strings.Contains(resp.Diagnostics.Errors()[0].Summary(), "Overflow") {
		t.Errorf("expected overflow summary, got %q", resp.Diagnostics.Errors()[0].Summary())
	}
}

func TestPersistentVolumeSnapshotDataSource_Read_NotFound_FailedPrecondition_NilSnapshot(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name        string
		fn          func(context.Context, *computev1beta.DescribePersistentVolumeSnapshotRequest) (*computev1beta.DescribePersistentVolumeSnapshotResponse, error)
		wantSummary string
	}{
		{
			name: "NotFound",
			fn: func(ctx context.Context, req *computev1beta.DescribePersistentVolumeSnapshotRequest) (*computev1beta.DescribePersistentVolumeSnapshotResponse, error) {
				return nil, status.Errorf(codes.NotFound, "snapshot does not belong to tenant and tag")
			},
			wantSummary: "Persistent Volume Snapshot Not Found",
		},
		{
			name: "NilSnapshot",
			fn: func(ctx context.Context, req *computev1beta.DescribePersistentVolumeSnapshotRequest) (*computev1beta.DescribePersistentVolumeSnapshotResponse, error) {
				return &computev1beta.DescribePersistentVolumeSnapshotResponse{Snapshot: nil}, nil
			},
			wantSummary: "Persistent Volume Snapshot Not Found",
		},
		{
			name: "FailedPrecondition_NotCompleted",
			fn: func(ctx context.Context, req *computev1beta.DescribePersistentVolumeSnapshotRequest) (*computev1beta.DescribePersistentVolumeSnapshotResponse, error) {
				return nil, status.Errorf(codes.FailedPrecondition, "snapshot has not completed yet")
			},
			wantSummary: "Persistent Volume Snapshot Not Completed",
		},
		{
			name: "FailedPrecondition_MentionsVersionNotMisclassifiedAsConflict",
			fn: func(ctx context.Context, req *computev1beta.DescribePersistentVolumeSnapshotRequest) (*computev1beta.DescribePersistentVolumeSnapshotResponse, error) {
				return nil, status.Errorf(codes.FailedPrecondition, "snapshot metadata version v2 has not completed")
			},
			wantSummary: "Persistent Volume Snapshot Not Completed",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := testutil.NewMockServer()
			srv.Storage.DescribePersistentVolumeSnapshotFunc = tc.fn
			d, schemaResp := setupTestDataSourcePersistentVolumeSnapshot(t, srv)

			cfg := compute.PersistentVolumeSnapshotDataSourceModel{
				ID:   types.StringValue("snap-1"),
				Tag:  types.StringValue("db-vol"),
				Site: types.StringNull(),
			}
			configState := tfsdk.State{Schema: schemaResp.Schema}
			_ = configState.Set(ctx, &cfg)

			resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
			d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw}}, resp)
			if !resp.Diagnostics.HasError() {
				t.Fatal("expected error diagnostic")
			}
			gotSummary := resp.Diagnostics.Errors()[0].Summary()
			if gotSummary != tc.wantSummary {
				t.Errorf("got summary %q, want %q", gotSummary, tc.wantSummary)
			}
		})
	}
}

func TestPersistentVolumeSnapshotDataSource_Read_RedactsSecrets(t *testing.T) {
	ctx := context.Background()
	bearerTok := "nsct_" + "snap_secret_12345"
	jwtTok := "ey" + "JhbGciOiJIUzI1NiJ9." + "ey" + "JzdWIiOiJzbmFwIn0." + "c2lnbmF0dXJl"
	pemKey := testutil.SynthesizePEMBlock("PRIVATE KEY", "snap-mock-key-body")

	for _, code := range []codes.Code{codes.NotFound, codes.FailedPrecondition} {
		t.Run(code.String(), func(t *testing.T) {
			srv := testutil.NewMockServer()
			srv.Storage.DescribePersistentVolumeSnapshotFunc = func(ctx context.Context, req *computev1beta.DescribePersistentVolumeSnapshotRequest) (*computev1beta.DescribePersistentVolumeSnapshotResponse, error) {
				return nil, status.Errorf(code, "error with token %s jwt %s key %s", bearerTok, jwtTok, pemKey)
			}

			d, schemaResp := setupTestDataSourcePersistentVolumeSnapshot(t, srv)
			cfg := compute.PersistentVolumeSnapshotDataSourceModel{
				ID:   types.StringValue("snap-secret"),
				Tag:  types.StringValue("db-vol"),
				Site: types.StringNull(),
			}
			configState := tfsdk.State{Schema: schemaResp.Schema}
			_ = configState.Set(ctx, &cfg)

			resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
			d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw}}, resp)
			if !resp.Diagnostics.HasError() {
				t.Fatal("expected error diagnostic")
			}

			detail := resp.Diagnostics.Errors()[0].Detail()
			for _, secret := range []string{bearerTok, jwtTok, "snap-mock-key-body", "BEGIN PRIVATE KEY"} {
				if strings.Contains(detail, secret) {
					t.Fatalf("secret %q leaked in diagnostic detail: %s", secret, detail)
				}
			}
			for _, marker := range []string{"[REDACTED TOKEN]", "[REDACTED JWT]", "[REDACTED PRIVATE KEY]"} {
				if !strings.Contains(detail, marker) {
					t.Errorf("expected redaction marker %q in detail: %s", marker, detail)
				}
			}
		})
	}
}

func TestPersistentVolumeSnapshotDataSource_Read_ValidationAndUnknownDeferral(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	var rpcCalled atomic.Bool
	srv.Storage.DescribePersistentVolumeSnapshotFunc = func(ctx context.Context, req *computev1beta.DescribePersistentVolumeSnapshotRequest) (*computev1beta.DescribePersistentVolumeSnapshotResponse, error) {
		rpcCalled.Store(true)
		return &computev1beta.DescribePersistentVolumeSnapshotResponse{}, nil
	}

	d, schemaResp := setupTestDataSourcePersistentVolumeSnapshot(t, srv)

	// Empty id
	{
		cfg := compute.PersistentVolumeSnapshotDataSourceModel{
			ID:   types.StringValue(""),
			Tag:  types.StringValue("db-vol"),
			Site: types.StringNull(),
		}
		configState := tfsdk.State{Schema: schemaResp.Schema}
		_ = configState.Set(ctx, &cfg)

		resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
		d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw}}, resp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("expected error diagnostic for empty id")
		}
	}

	// Empty tag
	{
		cfg := compute.PersistentVolumeSnapshotDataSourceModel{
			ID:   types.StringValue("snap-1"),
			Tag:  types.StringValue(""),
			Site: types.StringNull(),
		}
		configState := tfsdk.State{Schema: schemaResp.Schema}
		_ = configState.Set(ctx, &cfg)

		resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
		d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw}}, resp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("expected error diagnostic for empty tag")
		}
	}

	// Unknown deferral
	{
		cfg := compute.PersistentVolumeSnapshotDataSourceModel{
			ID:   types.StringUnknown(),
			Tag:  types.StringUnknown(),
			Site: types.StringUnknown(),
		}
		configState := tfsdk.State{Schema: schemaResp.Schema}
		_ = configState.Set(ctx, &cfg)

		respDeferred := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
		d.Read(ctx, datasource.ReadRequest{
			Config:             tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw},
			ClientCapabilities: datasource.ReadClientCapabilities{DeferralAllowed: true},
		}, respDeferred)
		if respDeferred.Diagnostics.HasError() || respDeferred.Deferred == nil {
			t.Fatalf("expected deferred read, got deferred=%v diags=%v", respDeferred.Deferred, respDeferred.Diagnostics)
		}

		respErr := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
		d.Read(ctx, datasource.ReadRequest{
			Config:             tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw},
			ClientCapabilities: datasource.ReadClientCapabilities{DeferralAllowed: false},
		}, respErr)
		if !respErr.Diagnostics.HasError() {
			t.Fatal("expected error diagnostic when DeferralAllowed=false")
		}
	}

	if rpcCalled.Load() {
		t.Fatal("RPC must not be called on empty validation or unknown inputs")
	}
}

func TestPersistentVolumeSnapshotDataSource_Read_Error(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	srv.Storage.DescribePersistentVolumeSnapshotFunc = func(ctx context.Context, req *computev1beta.DescribePersistentVolumeSnapshotRequest) (*computev1beta.DescribePersistentVolumeSnapshotResponse, error) {
		return nil, status.Errorf(codes.Internal, "snapshot describe error")
	}

	d, schemaResp := setupTestDataSourcePersistentVolumeSnapshot(t, srv)
	cfg := compute.PersistentVolumeSnapshotDataSourceModel{
		ID:   types.StringValue("snap-1"),
		Tag:  types.StringValue("db-vol"),
		Site: types.StringNull(),
	}
	configState := tfsdk.State{Schema: schemaResp.Schema}
	_ = configState.Set(ctx, &cfg)

	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw}}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic on internal error")
	}
}
