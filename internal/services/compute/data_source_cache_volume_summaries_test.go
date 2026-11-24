package compute_test

import (
	"context"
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

func setupTestDataSourceCacheVolumeSummaries(t *testing.T, srv *testutil.MockServer) (datasource.DataSource, datasource.SchemaResponse) {
	t.Helper()
	cl := testutil.NewTestClient(t, srv)
	d := compute.NewCacheVolumeSummariesDataSource()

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

func TestCacheVolumeSummariesDataSource_Schema(t *testing.T) {
	ctx := context.Background()
	d := compute.NewCacheVolumeSummariesDataSource()

	var metaResp datasource.MetadataResponse
	d.Metadata(ctx, datasource.MetadataRequest{}, &metaResp)
	if metaResp.TypeName != "namespace_cache_volume_summaries" {
		t.Fatalf("expected type name 'namespace_cache_volume_summaries', got %q", metaResp.TypeName)
	}

	var schemaResp datasource.SchemaResponse
	d.Schema(ctx, datasource.SchemaRequest{}, &schemaResp)
	if schemaResp.Diagnostics.HasError() {
		t.Fatalf("unexpected schema errors: %v", schemaResp.Diagnostics)
	}

	attrs := schemaResp.Schema.Attributes
	for _, attrName := range []string{"id", "summaries"} {
		if _, ok := attrs[attrName]; !ok {
			t.Errorf("missing expected attribute %q", attrName)
		}
	}

	sumsAttr, ok := attrs["summaries"].(schema.ListNestedAttribute)
	if !ok {
		t.Fatal("summaries is not schema.ListNestedAttribute")
	}
	sumAttrs := sumsAttr.NestedObject.Attributes
	for _, attrName := range []string{"tag", "size_mb", "created_at", "generations"} {
		if _, ok := sumAttrs[attrName]; !ok {
			t.Errorf("missing expected summary attribute %q", attrName)
		}
	}
	for _, deprecated := range []string{"at_rest", "in_use"} {
		if _, ok := sumAttrs[deprecated]; ok {
			t.Errorf("deprecated field %q must not be exposed", deprecated)
		}
	}

	gensAttr, ok := sumAttrs["generations"].(schema.ListNestedAttribute)
	if !ok {
		t.Fatal("generations is not schema.ListNestedAttribute")
	}
	for _, attrName := range []string{
		"id", "tag", "created_at", "destroyed_at", "size_mb", "state",
		"generation_reason", "attached_to", "attached_at", "detached_at",
		"used_mb_when_attached", "used_mb_when_detached",
	} {
		if _, ok := gensAttr.NestedObject.Attributes[attrName]; !ok {
			t.Errorf("missing expected generation attribute %q", attrName)
		}
	}
}

func TestCacheVolumeSummariesDataSource_Configure_InvalidType(t *testing.T) {
	ctx := context.Background()
	d := compute.NewCacheVolumeSummariesDataSource()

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

func TestCacheVolumeSummariesDataSource_Read_SuccessAndDeterministicSorting(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	t1 := time.Date(2026, 8, 1, 10, 0, 0, 0, time.UTC)
	t1Nano := time.Date(2026, 8, 1, 10, 0, 0, 500, time.UTC)
	t2 := time.Date(2026, 8, 2, 10, 0, 0, 0, time.UTC)

	srv.Storage.ListVolumeTagSummariesFunc = func(ctx context.Context, req *computev1beta.ListVolumeTagSummariesRequest) (*computev1beta.ListVolumeTagSummariesResponse, error) {
		return &computev1beta.ListVolumeTagSummariesResponse{
			Summaries: []*computev1beta.TagSummary{
				{
					Tag:       "zebra",
					SizeMb:    20480,
					CreatedAt: timestamppb.New(t2),
					Generations: []*computev1beta.CacheVolume{
						{
							Id:       "gen-b",
							Tag:      "zebra",
							Metadata: &computev1beta.VolumeMetadata{CreatedAt: timestamppb.New(t1), SizeMb: 20480, State: computev1beta.VolumeMetadata_STATE_AT_REST},
						},
						{
							Id:  "gen-nil-nested",
							Tag: "zebra",
						},
						{
							Id:         "gen-a",
							Tag:        "zebra",
							Metadata:   &computev1beta.VolumeMetadata{CreatedAt: timestamppb.New(t1), SizeMb: 20480, State: computev1beta.VolumeMetadata_STATE_IN_USE},
							Attachment: &computev1beta.VolumeAttachment{AttachedTo: "inst-1", UsedMbWhenAttached: 100},
						},
					},
				},
				{
					Tag:       "alpha",
					SizeMb:    4096,
					CreatedAt: timestamppb.New(t1Nano),
				},
				{
					// Same tag tie-break: earlier CreatedAt
					Tag:       "alpha",
					SizeMb:    8192,
					CreatedAt: timestamppb.New(t1),
				},
				{
					// Same tag + same CreatedAt tie-break: smaller SizeMb
					Tag:       "alpha",
					SizeMb:    1024,
					CreatedAt: timestamppb.New(t1),
				},
			},
		}, nil
	}

	d, schemaResp := setupTestDataSourceCacheVolumeSummaries(t, srv)

	cfg := compute.CacheVolumeSummariesDataSourceModel{ID: types.StringNull(), Summaries: nil}
	configState := tfsdk.State{Schema: schemaResp.Schema}
	_ = configState.Set(ctx, &cfg)

	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw}}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected read diagnostics: %v", resp.Diagnostics)
	}

	var state compute.CacheVolumeSummariesDataSourceModel
	_ = resp.State.Get(ctx, &state)

	if state.ID.ValueString() != "cache_volume_summaries" {
		t.Errorf("expected ID 'cache_volume_summaries', got %q", state.ID.ValueString())
	}
	if len(state.Summaries) != 4 {
		t.Fatalf("expected 4 summaries, got %d", len(state.Summaries))
	}

	// Expected summary order:
	// 0: alpha (t1, 1024)
	// 1: alpha (t1, 8192)
	// 2: alpha (t1Nano, 4096)
	// 3: zebra (t2, 20480)
	if state.Summaries[0].Tag.ValueString() != "alpha" || state.Summaries[0].SizeMb.ValueInt64() != 1024 {
		t.Errorf("unexpected summary[0]: %+v", state.Summaries[0])
	}
	if state.Summaries[1].Tag.ValueString() != "alpha" || state.Summaries[1].SizeMb.ValueInt64() != 8192 {
		t.Errorf("unexpected summary[1]: %+v", state.Summaries[1])
	}
	if state.Summaries[2].Tag.ValueString() != "alpha" || state.Summaries[2].SizeMb.ValueInt64() != 4096 {
		t.Errorf("unexpected summary[2]: %+v", state.Summaries[2])
	}
	if state.Summaries[3].Tag.ValueString() != "zebra" {
		t.Errorf("unexpected summary[3]: %+v", state.Summaries[3])
	}

	// Check zebra generations order: gen-nil-nested (nil CreatedAt -> 0,0), gen-a (t1), gen-b (t1)
	zGens := state.Summaries[3].Generations
	if len(zGens) != 3 {
		t.Fatalf("expected 3 generations for zebra, got %d", len(zGens))
	}
	expectedGenIDs := []string{"gen-nil-nested", "gen-a", "gen-b"}
	for idx, wantID := range expectedGenIDs {
		if zGens[idx].ID.ValueString() != wantID {
			t.Errorf("zebra generations[%d].ID = %q, want %q", idx, zGens[idx].ID.ValueString(), wantID)
		}
	}
	if !zGens[0].State.IsNull() || !zGens[0].SizeMb.IsNull() || !zGens[0].AttachedTo.IsNull() {
		t.Errorf("expected nil Metadata/Attachment fields to be null on gen-nil-nested: %+v", zGens[0])
	}
	if zGens[1].AttachedTo.ValueString() != "inst-1" || zGens[1].UsedMbWhenAttached.ValueInt64() != 100 {
		t.Errorf("unexpected gen-a attachment fields: %+v", zGens[1])
	}
}

func TestCacheVolumeSummariesDataSource_Read_Empty(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	srv.Storage.ListVolumeTagSummariesFunc = func(ctx context.Context, req *computev1beta.ListVolumeTagSummariesRequest) (*computev1beta.ListVolumeTagSummariesResponse, error) {
		return &computev1beta.ListVolumeTagSummariesResponse{Summaries: nil}, nil
	}

	d, schemaResp := setupTestDataSourceCacheVolumeSummaries(t, srv)
	cfg := compute.CacheVolumeSummariesDataSourceModel{ID: types.StringNull(), Summaries: nil}
	configState := tfsdk.State{Schema: schemaResp.Schema}
	_ = configState.Set(ctx, &cfg)

	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw}}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected read diagnostics: %v", resp.Diagnostics)
	}

	var state compute.CacheVolumeSummariesDataSourceModel
	_ = resp.State.Get(ctx, &state)

	if state.Summaries == nil || len(state.Summaries) != 0 {
		t.Errorf("expected non-nil empty Summaries slice, got %#v", state.Summaries)
	}
}

func TestCacheVolumeSummariesDataSource_Read_Error(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	srv.Storage.ListVolumeTagSummariesFunc = func(ctx context.Context, req *computev1beta.ListVolumeTagSummariesRequest) (*computev1beta.ListVolumeTagSummariesResponse, error) {
		return nil, status.Errorf(codes.Internal, "cache summaries error")
	}

	d, schemaResp := setupTestDataSourceCacheVolumeSummaries(t, srv)
	cfg := compute.CacheVolumeSummariesDataSourceModel{ID: types.StringNull(), Summaries: nil}
	configState := tfsdk.State{Schema: schemaResp.Schema}
	_ = configState.Set(ctx, &cfg)

	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw}}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic on internal error")
	}
}

func TestCacheVolumeSummariesDataSource_Read_NotFoundReturnsError(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()
	srv.Storage.ListVolumeTagSummariesFunc = func(ctx context.Context, req *computev1beta.ListVolumeTagSummariesRequest) (*computev1beta.ListVolumeTagSummariesResponse, error) {
		return nil, status.Errorf(codes.NotFound, "cache summaries missing")
	}

	d, schemaResp := setupTestDataSourceCacheVolumeSummaries(t, srv)
	cfg := compute.CacheVolumeSummariesDataSourceModel{ID: types.StringNull(), Summaries: nil}
	configState := tfsdk.State{Schema: schemaResp.Schema}
	_ = configState.Set(ctx, &cfg)

	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw}}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic on NotFound")
	}
}
