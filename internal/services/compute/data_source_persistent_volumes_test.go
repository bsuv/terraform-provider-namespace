package compute_test

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	computev1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/compute/v1beta"
	stdlib "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/stdlib"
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

func setupTestDataSourcePersistentVolumes(t *testing.T, srv *testutil.MockServer) (datasource.DataSource, datasource.SchemaResponse) {
	t.Helper()
	cl := testutil.NewTestClient(t, srv)
	d := compute.NewPersistentVolumesDataSource()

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

func TestPersistentVolumesDataSource_Schema(t *testing.T) {
	ctx := context.Background()
	d := compute.NewPersistentVolumesDataSource()

	var metaResp datasource.MetadataResponse
	d.Metadata(ctx, datasource.MetadataRequest{}, &metaResp)
	if metaResp.TypeName != "namespace_persistent_volumes" {
		t.Fatalf("expected type name 'namespace_persistent_volumes', got %q", metaResp.TypeName)
	}

	var schemaResp datasource.SchemaResponse
	d.Schema(ctx, datasource.SchemaRequest{}, &schemaResp)
	if schemaResp.Diagnostics.HasError() {
		t.Fatalf("unexpected schema errors: %v", schemaResp.Diagnostics)
	}

	attrs := schemaResp.Schema.Attributes
	for _, attrName := range []string{"id", "tag", "site", "volumes"} {
		if _, ok := attrs[attrName]; !ok {
			t.Errorf("missing expected attribute %q", attrName)
		}
	}

	volsAttr, ok := attrs["volumes"].(schema.ListNestedAttribute)
	if !ok {
		t.Fatal("volumes is not schema.ListNestedAttribute")
	}
	nested := volsAttr.NestedObject.Attributes
	for _, attrName := range []string{"id", "tag", "site", "size_mb", "created_at", "destroyed_at", "attached_to", "released_at", "released_reason"} {
		if _, ok := nested[attrName]; !ok {
			t.Errorf("missing expected volumes nested attribute %q", attrName)
		}
	}
}

func TestPersistentVolumesDataSource_Configure_InvalidType(t *testing.T) {
	ctx := context.Background()
	d := compute.NewPersistentVolumesDataSource()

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

func TestPersistentVolumesDataSource_Read_PaginationFilterForwardingAndSorting(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	t1 := time.Date(2026, 8, 20, 10, 0, 0, 0, time.UTC)
	t1Nano := time.Date(2026, 8, 20, 10, 0, 0, 500, time.UTC)
	t2 := time.Date(2026, 8, 21, 10, 0, 0, 0, time.UTC)

	var pageCalls atomic.Int32
	srv.Storage.ListPersistentVolumesFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumesRequest) (*computev1beta.ListPersistentVolumesResponse, error) {
		call := pageCalls.Add(1)
		if req.GetTag() != "cache-tag" {
			return nil, status.Errorf(codes.InvalidArgument, "page %d missing tag filter: got %q", call, req.GetTag())
		}
		if req.GetSite() == nil || req.GetSite().GetOp() != stdlib.StringMatcher_IS_ANY_OF || len(req.GetSite().GetValues()) != 1 || req.GetSite().GetValues()[0] != "zrh" {
			return nil, status.Errorf(codes.InvalidArgument, "page %d missing/invalid site matcher: %+v", call, req.GetSite())
		}

		switch string(req.GetPaginationCursor()) {
		case "":
			return &computev1beta.ListPersistentVolumesResponse{
				Volumes: []*computev1beta.PersistentVolume{
					{
						Id:             "vol-late",
						Tag:            "cache-tag",
						Site:           "zrh",
						SizeMb:         20480,
						CreatedAt:      timestamppb.New(t2),
						AttachedTo:     "inst-1",
						ReleasedAt:     timestamppb.New(t2),
						ReleasedReason: "done",
					},
					{
						Id:        "vol-b",
						Tag:       "cache-tag",
						Site:      "zrh",
						SizeMb:    10240,
						CreatedAt: timestamppb.New(t1),
					},
				},
				PaginationCursor: []byte("page-2"),
			}, nil
		case "page-2":
			return &computev1beta.ListPersistentVolumesResponse{
				Volumes: []*computev1beta.PersistentVolume{
					{
						Id:        "vol-nano",
						Tag:       "cache-tag",
						Site:      "",
						SizeMb:    5120,
						CreatedAt: timestamppb.New(t1Nano),
					},
					{
						Id:          "vol-a",
						Tag:         "cache-tag",
						Site:        "zrh",
						SizeMb:      10240,
						CreatedAt:   timestamppb.New(t1),
						DestroyedAt: timestamppb.New(t2),
					},
				},
				PaginationCursor: nil,
			}, nil
		default:
			return nil, status.Errorf(codes.InvalidArgument, "unexpected cursor %q", string(req.GetPaginationCursor()))
		}
	}

	d, schemaResp := setupTestDataSourcePersistentVolumes(t, srv)

	cfg := compute.PersistentVolumesDataSourceModel{
		ID:      types.StringNull(),
		Tag:     types.StringValue("cache-tag"),
		Site:    types.StringValue("zrh"),
		Volumes: nil,
	}
	configState := tfsdk.State{Schema: schemaResp.Schema}
	_ = configState.Set(ctx, &cfg)

	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw}}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected read diagnostics: %v", resp.Diagnostics)
	}

	if pageCalls.Load() != 2 {
		t.Errorf("expected 2 paginated RPC calls, got %d", pageCalls.Load())
	}

	var state compute.PersistentVolumesDataSourceModel
	if diags := resp.State.Get(ctx, &state); diags.HasError() {
		t.Fatalf("unexpected state get diagnostics: %v", diags)
	}

	if state.ID.ValueString() != "persistent_volumes:tag=cache-tag:site=zrh" {
		t.Errorf("unexpected query ID %q", state.ID.ValueString())
	}
	if state.Tag.ValueString() != "cache-tag" || state.Site.ValueString() != "zrh" {
		t.Errorf("expected tag/site preserved, got tag=%q site=%q", state.Tag.ValueString(), state.Site.ValueString())
	}

	if len(state.Volumes) != 4 {
		t.Fatalf("expected 4 volumes across pages, got %d", len(state.Volumes))
	}

	// Expected order: vol-a (t1), vol-b (t1), vol-nano (t1+500ns), vol-late (t2)
	expectedIDs := []string{"vol-a", "vol-b", "vol-nano", "vol-late"}
	for idx, wantID := range expectedIDs {
		if state.Volumes[idx].ID.ValueString() != wantID {
			t.Errorf("volumes[%d].ID = %q, want %q", idx, state.Volumes[idx].ID.ValueString(), wantID)
		}
	}

	if !state.Volumes[2].Site.IsNull() {
		t.Errorf("expected empty site to map to null, got %q", state.Volumes[2].Site.ValueString())
	}
	if !state.Volumes[1].AttachedTo.IsNull() || !state.Volumes[1].ReleasedReason.IsNull() || !state.Volumes[1].DestroyedAt.IsNull() {
		t.Errorf("expected unset fields to map to null on vol-b: %+v", state.Volumes[1])
	}
	if state.Volumes[3].AttachedTo.ValueString() != "inst-1" || state.Volumes[3].ReleasedReason.ValueString() != "done" || state.Volumes[3].SizeMb.ValueInt64() != 20480 {
		t.Errorf("unexpected vol-late fields: %+v", state.Volumes[3])
	}
}

func TestPersistentVolumesDataSource_Read_UnfilteredAndEmpty(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	srv.Storage.ListPersistentVolumesFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumesRequest) (*computev1beta.ListPersistentVolumesResponse, error) {
		if req.GetSite() != nil {
			t.Errorf("expected Site matcher nil when site unset, got %+v", req.GetSite())
		}
		if req.GetTag() != "" {
			t.Errorf("expected empty Tag when unset, got %q", req.GetTag())
		}
		return &computev1beta.ListPersistentVolumesResponse{Volumes: nil}, nil
	}

	d, schemaResp := setupTestDataSourcePersistentVolumes(t, srv)

	cfg := compute.PersistentVolumesDataSourceModel{
		ID:      types.StringNull(),
		Tag:     types.StringNull(),
		Site:    types.StringNull(),
		Volumes: nil,
	}
	configState := tfsdk.State{Schema: schemaResp.Schema}
	_ = configState.Set(ctx, &cfg)

	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw}}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected read diagnostics: %v", resp.Diagnostics)
	}

	var state compute.PersistentVolumesDataSourceModel
	_ = resp.State.Get(ctx, &state)

	if state.ID.ValueString() != "persistent_volumes" {
		t.Errorf("expected ID 'persistent_volumes', got %q", state.ID.ValueString())
	}
	if state.Volumes == nil || len(state.Volumes) != 0 {
		t.Errorf("expected non-nil empty Volumes slice, got %#v", state.Volumes)
	}
}

func TestPersistentVolumesDataSource_Read_PaginationCycleDetected(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	srv.Storage.ListPersistentVolumesFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumesRequest) (*computev1beta.ListPersistentVolumesResponse, error) {
		return &computev1beta.ListPersistentVolumesResponse{
			Volumes:          []*computev1beta.PersistentVolume{{Id: "vol-1", Tag: "t"}},
			PaginationCursor: []byte("stuck-cursor"),
		}, nil
	}

	d, schemaResp := setupTestDataSourcePersistentVolumes(t, srv)

	cfg := compute.PersistentVolumesDataSourceModel{ID: types.StringNull(), Tag: types.StringNull(), Site: types.StringNull()}
	configState := tfsdk.State{Schema: schemaResp.Schema}
	_ = configState.Set(ctx, &cfg)

	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw}}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic on pagination cycle")
	}
	detail := resp.Diagnostics.Errors()[0].Detail()
	if !strings.Contains(strings.ToLower(detail), "cycle") {
		t.Errorf("expected pagination cycle detail, got %q", detail)
	}
}

func TestPersistentVolumesDataSource_Read_UnknownDeferral(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	var rpcCalled atomic.Bool
	srv.Storage.ListPersistentVolumesFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumesRequest) (*computev1beta.ListPersistentVolumesResponse, error) {
		rpcCalled.Store(true)
		return &computev1beta.ListPersistentVolumesResponse{}, nil
	}

	d, schemaResp := setupTestDataSourcePersistentVolumes(t, srv)

	cfg := compute.PersistentVolumesDataSourceModel{
		ID:   types.StringNull(),
		Tag:  types.StringUnknown(),
		Site: types.StringUnknown(),
	}
	configState := tfsdk.State{Schema: schemaResp.Schema}
	_ = configState.Set(ctx, &cfg)

	// DeferralAllowed = true
	respDeferred := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	d.Read(ctx, datasource.ReadRequest{
		Config:             tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw},
		ClientCapabilities: datasource.ReadClientCapabilities{DeferralAllowed: true},
	}, respDeferred)
	if respDeferred.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics on deferred read: %v", respDeferred.Diagnostics)
	}
	if respDeferred.Deferred == nil {
		t.Fatal("expected resp.Deferred to be set when DeferralAllowed=true")
	}

	// DeferralAllowed = false
	respErr := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	d.Read(ctx, datasource.ReadRequest{
		Config:             tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw},
		ClientCapabilities: datasource.ReadClientCapabilities{DeferralAllowed: false},
	}, respErr)
	if !respErr.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic when DeferralAllowed=false and inputs are unknown")
	}
	if rpcCalled.Load() {
		t.Fatal("RPC must not be called when inputs are unknown")
	}
}

func TestPersistentVolumesDataSource_Read_Error(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	srv.Storage.ListPersistentVolumesFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumesRequest) (*computev1beta.ListPersistentVolumesResponse, error) {
		return nil, status.Errorf(codes.Internal, "storage backend failed")
	}

	d, schemaResp := setupTestDataSourcePersistentVolumes(t, srv)

	cfg := compute.PersistentVolumesDataSourceModel{ID: types.StringNull(), Tag: types.StringNull(), Site: types.StringNull()}
	configState := tfsdk.State{Schema: schemaResp.Schema}
	_ = configState.Set(ctx, &cfg)

	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw}}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic on gRPC error")
	}
}

func TestPersistentVolumesDataSource_Read_NotFoundReturnsError(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name  string
		page2 bool
	}{
		{"page1_not_found", false},
		{"page2_not_found", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := testutil.NewMockServer()
			srv.Storage.ListPersistentVolumesFunc = func(ctx context.Context, req *computev1beta.ListPersistentVolumesRequest) (*computev1beta.ListPersistentVolumesResponse, error) {
				if !tc.page2 {
					return nil, status.Error(codes.NotFound, "volumes missing")
				}
				if len(req.GetPaginationCursor()) == 0 {
					return &computev1beta.ListPersistentVolumesResponse{
						Volumes:          []*computev1beta.PersistentVolume{{Id: "pv_1"}},
						PaginationCursor: []byte("page2"),
					}, nil
				}
				return nil, status.Error(codes.NotFound, "page 2 missing")
			}

			d, schemaResp := setupTestDataSourcePersistentVolumes(t, srv)
			cfg := compute.PersistentVolumesDataSourceModel{ID: types.StringNull(), Tag: types.StringNull(), Site: types.StringNull()}
			configState := tfsdk.State{Schema: schemaResp.Schema}
			_ = configState.Set(ctx, &cfg)

			resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
			d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw}}, resp)
			if !resp.Diagnostics.HasError() {
				t.Fatal("expected error diagnostic on NotFound")
			}
			if !resp.State.Raw.IsNull() {
				t.Fatal("expected no partial state committed on NotFound")
			}
		})
	}
}
