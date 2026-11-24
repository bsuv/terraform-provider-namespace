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

func setupTestDataSourcePersistentVolumeSnapshots(t *testing.T, srv *testutil.MockServer) (datasource.DataSource, datasource.SchemaResponse) {
	t.Helper()
	cl := testutil.NewTestClient(t, srv)
	d := compute.NewPersistentVolumeSnapshotsDataSource()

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

func TestPersistentVolumeSnapshotsDataSource_Schema(t *testing.T) {
	ctx := context.Background()
	d := compute.NewPersistentVolumeSnapshotsDataSource()

	var metaResp datasource.MetadataResponse
	d.Metadata(ctx, datasource.MetadataRequest{}, &metaResp)
	if metaResp.TypeName != "namespace_persistent_volume_snapshots" {
		t.Fatalf("expected type name 'namespace_persistent_volume_snapshots', got %q", metaResp.TypeName)
	}

	var schemaResp datasource.SchemaResponse
	d.Schema(ctx, datasource.SchemaRequest{}, &schemaResp)
	if schemaResp.Diagnostics.HasError() {
		t.Fatalf("unexpected schema errors: %v", schemaResp.Diagnostics)
	}

	attrs := schemaResp.Schema.Attributes
	for _, attrName := range []string{"id", "tag", "site", "snapshots"} {
		if _, ok := attrs[attrName]; !ok {
			t.Errorf("missing expected attribute %q", attrName)
		}
	}

	snapsAttr, ok := attrs["snapshots"].(schema.ListNestedAttribute)
	if !ok {
		t.Fatal("snapshots is not schema.ListNestedAttribute")
	}
	for _, attrName := range []string{
		"id", "created_at", "used_bytes", "snapshot_from", "completed_snapshot",
		"net_new_used_bytes", "attached_instance_id", "released_at", "released_reason",
		"abandoned_at", "metadata_version",
	} {
		if _, ok := snapsAttr.NestedObject.Attributes[attrName]; !ok {
			t.Errorf("missing expected snapshots nested attribute %q", attrName)
		}
	}
}

func TestPersistentVolumeSnapshotsDataSource_Configure_InvalidType(t *testing.T) {
	ctx := context.Background()
	d := compute.NewPersistentVolumeSnapshotsDataSource()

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

func TestPersistentVolumeSnapshotsDataSource_Read_SuccessAndDeterministicSorting(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	t1 := time.Date(2026, 8, 20, 10, 0, 0, 0, time.UTC)
	t1Nano := time.Date(2026, 8, 20, 10, 0, 0, 250, time.UTC)
	t2 := time.Date(2026, 8, 21, 10, 0, 0, 0, time.UTC)

	srv.Storage.ListPersistentVolumeSnapshotsFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumeSnapshotsRequest) (*computev1beta.ListPersistentVolumeSnapshotsResponse, error) {
		if req.GetId() != "vol-123" || req.GetTag() != "db-vol" || req.GetSite() != "iad" {
			return nil, status.Errorf(codes.InvalidArgument, "unexpected filters: id=%q tag=%q site=%q", req.GetId(), req.GetTag(), req.GetSite())
		}
		return &computev1beta.ListPersistentVolumeSnapshotsResponse{
			Snapshots: []*computev1beta.PersistentVolumeSnapshot{
				{
					Id:                 "snap-c",
					CreatedAt:          timestamppb.New(t2),
					UsedBytes:          4096,
					SnapshotFrom:       "snap-b",
					CompletedSnapshot:  "snap-c-done",
					NetNewUsedBytes:    1024,
					AttachedInstanceId: "inst-99",
					ReleasedAt:         timestamppb.New(t2),
					ReleasedReason:     "detached",
					AbandonedAt:        timestamppb.New(t2),
					MetadataVersion:    "v2",
				},
				{
					Id:        "snap-b",
					CreatedAt: timestamppb.New(t1),
					UsedBytes: 2048,
				},
				{
					Id:        "snap-nano",
					CreatedAt: timestamppb.New(t1Nano),
					UsedBytes: 3072,
				},
				{
					Id:        "snap-a",
					CreatedAt: timestamppb.New(t1),
					UsedBytes: 1024,
				},
			},
		}, nil
	}

	d, schemaResp := setupTestDataSourcePersistentVolumeSnapshots(t, srv)

	cfg := compute.PersistentVolumeSnapshotsDataSourceModel{
		ID:   types.StringValue("vol-123"),
		Tag:  types.StringValue("db-vol"),
		Site: types.StringValue("iad"),
	}
	configState := tfsdk.State{Schema: schemaResp.Schema}
	_ = configState.Set(ctx, &cfg)

	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw}}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected read diagnostics: %v", resp.Diagnostics)
	}

	var state compute.PersistentVolumeSnapshotsDataSourceModel
	_ = resp.State.Get(ctx, &state)

	if state.ID.ValueString() != "vol-123" {
		t.Errorf("expected ID preserved as 'vol-123', got %q", state.ID.ValueString())
	}
	if len(state.Snapshots) != 4 {
		t.Fatalf("expected 4 snapshots, got %d", len(state.Snapshots))
	}

	expectedIDs := []string{"snap-a", "snap-b", "snap-nano", "snap-c"}
	for idx, wantID := range expectedIDs {
		if state.Snapshots[idx].ID.ValueString() != wantID {
			t.Errorf("snapshots[%d].ID = %q, want %q", idx, state.Snapshots[idx].ID.ValueString(), wantID)
		}
	}

	// Verify null optional fields on snap-a
	if !state.Snapshots[0].SnapshotFrom.IsNull() || !state.Snapshots[0].CompletedSnapshot.IsNull() ||
		!state.Snapshots[0].AttachedInstanceID.IsNull() || !state.Snapshots[0].ReleasedReason.IsNull() ||
		!state.Snapshots[0].MetadataVersion.IsNull() {
		t.Errorf("expected unset optional strings to be null on snap-a: %+v", state.Snapshots[0])
	}

	// Verify all populated fields on snap-c
	c := state.Snapshots[3]
	if c.UsedBytes.ValueInt64() != 4096 || c.SnapshotFrom.ValueString() != "snap-b" ||
		c.CompletedSnapshot.ValueString() != "snap-c-done" || c.NetNewUsedBytes.ValueInt64() != 1024 ||
		c.AttachedInstanceID.ValueString() != "inst-99" || c.ReleasedReason.ValueString() != "detached" ||
		c.MetadataVersion.ValueString() != "v2" || c.ReleasedAt.IsNull() || c.AbandonedAt.IsNull() {
		t.Errorf("unexpected snap-c fields: %+v", c)
	}
}

func TestPersistentVolumeSnapshotsDataSource_Read_EmptyAndGeneratedID(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	srv.Storage.ListPersistentVolumeSnapshotsFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumeSnapshotsRequest) (*computev1beta.ListPersistentVolumeSnapshotsResponse, error) {
		return &computev1beta.ListPersistentVolumeSnapshotsResponse{Snapshots: nil}, nil
	}

	d, schemaResp := setupTestDataSourcePersistentVolumeSnapshots(t, srv)

	cfg := compute.PersistentVolumeSnapshotsDataSourceModel{
		ID:   types.StringNull(),
		Tag:  types.StringValue("t"),
		Site: types.StringNull(),
	}
	configState := tfsdk.State{Schema: schemaResp.Schema}
	_ = configState.Set(ctx, &cfg)

	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw}}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected read diagnostics: %v", resp.Diagnostics)
	}

	var state compute.PersistentVolumeSnapshotsDataSourceModel
	_ = resp.State.Get(ctx, &state)

	if state.ID.ValueString() != "persistent_volume_snapshots:tag=t:site=" {
		t.Errorf("unexpected synthesized query ID %q", state.ID.ValueString())
	}
	if state.Snapshots == nil || len(state.Snapshots) != 0 {
		t.Errorf("expected non-nil empty Snapshots slice, got %#v", state.Snapshots)
	}
}

func TestPersistentVolumeSnapshotsDataSource_Read_UsedBytesBoundaryAndOverflow(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	// Exact math.MaxInt64 succeeds
	srv.Storage.ListPersistentVolumeSnapshotsFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumeSnapshotsRequest) (*computev1beta.ListPersistentVolumeSnapshotsResponse, error) {
		return &computev1beta.ListPersistentVolumeSnapshotsResponse{
			Snapshots: []*computev1beta.PersistentVolumeSnapshot{
				{Id: "snap-max", UsedBytes: math.MaxInt64},
			},
		}, nil
	}

	d, schemaResp := setupTestDataSourcePersistentVolumeSnapshots(t, srv)
	cfg := compute.PersistentVolumeSnapshotsDataSourceModel{ID: types.StringNull(), Tag: types.StringNull(), Site: types.StringNull()}
	configState := tfsdk.State{Schema: schemaResp.Schema}
	_ = configState.Set(ctx, &cfg)

	respOK := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw}}, respOK)
	if respOK.Diagnostics.HasError() {
		t.Fatalf("expected math.MaxInt64 UsedBytes to succeed, got %v", respOK.Diagnostics)
	}
	var state compute.PersistentVolumeSnapshotsDataSourceModel
	_ = respOK.State.Get(ctx, &state)
	if state.Snapshots[0].UsedBytes.ValueInt64() != math.MaxInt64 {
		t.Errorf("expected UsedBytes=%d, got %d", int64(math.MaxInt64), state.Snapshots[0].UsedBytes.ValueInt64())
	}

	// uint64(math.MaxInt64) + 1 fails with overflow diagnostic
	srv.Storage.ListPersistentVolumeSnapshotsFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumeSnapshotsRequest) (*computev1beta.ListPersistentVolumeSnapshotsResponse, error) {
		return &computev1beta.ListPersistentVolumeSnapshotsResponse{
			Snapshots: []*computev1beta.PersistentVolumeSnapshot{
				{Id: "snap-overflow", UsedBytes: uint64(math.MaxInt64) + 1},
			},
		}, nil
	}

	respErr := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw}}, respErr)
	if !respErr.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic when UsedBytes exceeds math.MaxInt64")
	}
	if !strings.Contains(respErr.Diagnostics.Errors()[0].Summary(), "Overflow") {
		t.Errorf("expected overflow summary, got %q", respErr.Diagnostics.Errors()[0].Summary())
	}
}

func TestPersistentVolumeSnapshotsDataSource_Read_UnknownDeferral(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	var rpcCalled atomic.Bool
	srv.Storage.ListPersistentVolumeSnapshotsFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumeSnapshotsRequest) (*computev1beta.ListPersistentVolumeSnapshotsResponse, error) {
		rpcCalled.Store(true)
		return &computev1beta.ListPersistentVolumeSnapshotsResponse{}, nil
	}

	d, schemaResp := setupTestDataSourcePersistentVolumeSnapshots(t, srv)
	cfg := compute.PersistentVolumeSnapshotsDataSourceModel{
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
		t.Fatalf("expected deferred read without error, got deferred=%v diags=%v", respDeferred.Deferred, respDeferred.Diagnostics)
	}

	respErr := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	d.Read(ctx, datasource.ReadRequest{
		Config:             tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw},
		ClientCapabilities: datasource.ReadClientCapabilities{DeferralAllowed: false},
	}, respErr)
	if !respErr.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic when DeferralAllowed=false")
	}
	if rpcCalled.Load() {
		t.Fatal("RPC must not be called when inputs are unknown")
	}
}

func TestPersistentVolumeSnapshotsDataSource_Read_Error(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	srv.Storage.ListPersistentVolumeSnapshotsFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumeSnapshotsRequest) (*computev1beta.ListPersistentVolumeSnapshotsResponse, error) {
		return nil, status.Errorf(codes.Internal, "snapshot list error")
	}

	d, schemaResp := setupTestDataSourcePersistentVolumeSnapshots(t, srv)
	cfg := compute.PersistentVolumeSnapshotsDataSourceModel{ID: types.StringNull(), Tag: types.StringNull(), Site: types.StringNull()}
	configState := tfsdk.State{Schema: schemaResp.Schema}
	_ = configState.Set(ctx, &cfg)

	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw}}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic on gRPC error")
	}
}

func TestPersistentVolumeSnapshotsDataSource_Read_NotFoundAndInvalidArgument(t *testing.T) {
	ctx := context.Background()

	t.Run("NotFound", func(t *testing.T) {
		srv := testutil.NewMockServer()
		srv.Storage.ListPersistentVolumeSnapshotsFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumeSnapshotsRequest) (*computev1beta.ListPersistentVolumeSnapshotsResponse, error) {
			return nil, status.Errorf(codes.NotFound, "volume tag %q not found", req.GetTag())
		}

		d, schemaResp := setupTestDataSourcePersistentVolumeSnapshots(t, srv)
		cfg := compute.PersistentVolumeSnapshotsDataSourceModel{
			ID:   types.StringNull(),
			Tag:  types.StringValue("missing-tag"),
			Site: types.StringNull(),
		}
		configState := tfsdk.State{Schema: schemaResp.Schema}
		_ = configState.Set(ctx, &cfg)

		resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
		d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw}}, resp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("expected error diagnostic on codes.NotFound")
		}
		if got := resp.Diagnostics.Errors()[0].Summary(); got != "Persistent Volume Snapshots Not Found" {
			t.Errorf("got summary %q, want %q", got, "Persistent Volume Snapshots Not Found")
		}
		if detail := resp.Diagnostics.Errors()[0].Detail(); !strings.Contains(detail, "missing-tag") {
			t.Errorf("expected detail to contain %q, got %q", "missing-tag", detail)
		}
	})

	t.Run("InvalidArgument", func(t *testing.T) {
		srv := testutil.NewMockServer()
		srv.Storage.ListPersistentVolumeSnapshotsFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumeSnapshotsRequest) (*computev1beta.ListPersistentVolumeSnapshotsResponse, error) {
			return nil, status.Errorf(codes.InvalidArgument, "invalid snapshot tag %q", req.GetTag())
		}

		d, schemaResp := setupTestDataSourcePersistentVolumeSnapshots(t, srv)
		cfg := compute.PersistentVolumeSnapshotsDataSourceModel{
			ID:   types.StringNull(),
			Tag:  types.StringValue("invalid!tag"),
			Site: types.StringNull(),
		}
		configState := tfsdk.State{Schema: schemaResp.Schema}
		_ = configState.Set(ctx, &cfg)

		resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
		d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw}}, resp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("expected error diagnostic on codes.InvalidArgument")
		}
		if got := resp.Diagnostics.Errors()[0].Summary(); !strings.Contains(got, "InvalidArgument") {
			t.Errorf("expected summary containing %q, got %q", "InvalidArgument", got)
		}
		if detail := resp.Diagnostics.Errors()[0].Detail(); !strings.Contains(detail, "invalid snapshot tag") {
			t.Errorf("expected detail containing %q, got %q", "invalid snapshot tag", detail)
		}
	})
}

func TestPersistentVolumeSnapshotsDataSource_Read_NotFound_RedactsSecrets(t *testing.T) {
	ctx := context.Background()
	bearerTok := "nsct_" + "snaps_secret_12345"
	jwtTok := "ey" + "JhbGciOiJIUzI1NiJ9." + "ey" + "JzdWIiOiJzbmFwcyJ9." + "c2lnbmF0dXJl"
	pemKey := testutil.SynthesizePEMBlock("PRIVATE KEY", "snaps-mock-key-body")

	srv := testutil.NewMockServer()
	srv.Storage.ListPersistentVolumeSnapshotsFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumeSnapshotsRequest) (*computev1beta.ListPersistentVolumeSnapshotsResponse, error) {
		return nil, status.Errorf(codes.NotFound, "not found token %s jwt %s key %s", bearerTok, jwtTok, pemKey)
	}

	d, schemaResp := setupTestDataSourcePersistentVolumeSnapshots(t, srv)
	cfg := compute.PersistentVolumeSnapshotsDataSourceModel{
		ID:   types.StringNull(),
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
	for _, secret := range []string{bearerTok, jwtTok, "snaps-mock-key-body", "BEGIN PRIVATE KEY"} {
		if strings.Contains(detail, secret) {
			t.Fatalf("secret %q leaked in diagnostic detail: %s", secret, detail)
		}
	}
	for _, marker := range []string{"[REDACTED TOKEN]", "[REDACTED JWT]", "[REDACTED PRIVATE KEY]"} {
		if !strings.Contains(detail, marker) {
			t.Errorf("expected redaction marker %q in detail: %s", marker, detail)
		}
	}
}
