package buildkite_test

import (
	"context"
	"testing"

	buildkitepb "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/buildkite"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	dsschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/bsuv/terraform-provider-namespace/internal/services/buildkite"
	"github.com/bsuv/terraform-provider-namespace/internal/testutil"
)

func setupTestQueuesDataSource(t *testing.T, srv *testutil.MockServer) (datasource.DataSource, datasource.SchemaResponse) {
	t.Helper()
	cl := testutil.NewTestClient(t, srv)
	d := buildkite.NewQueuesDataSource()

	ctx := context.Background()
	var schemaResp datasource.SchemaResponse
	d.Schema(ctx, datasource.SchemaRequest{}, &schemaResp)
	if schemaResp.Diagnostics.HasError() {
		t.Fatalf("unexpected schema diagnostics: %v", schemaResp.Diagnostics)
	}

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

func TestQueuesDataSource_Schema(t *testing.T) {
	ctx := context.Background()
	d := buildkite.NewQueuesDataSource()

	var metaResp datasource.MetadataResponse
	d.Metadata(ctx, datasource.MetadataRequest{}, &metaResp)
	if metaResp.TypeName != "namespace_buildkite_queues" {
		t.Fatalf("expected type name 'namespace_buildkite_queues', got %q", metaResp.TypeName)
	}

	var schemaResp datasource.SchemaResponse
	d.Schema(ctx, datasource.SchemaRequest{}, &schemaResp)
	if schemaResp.Diagnostics.HasError() {
		t.Fatalf("unexpected schema errors: %v", schemaResp.Diagnostics)
	}

	attrs := schemaResp.Schema.Attributes
	for _, name := range []string{"id", "queues"} {
		if _, ok := attrs[name]; !ok {
			t.Errorf("missing expected attribute %q", name)
		}
	}

	queuesAttr := attrs["queues"].(dsschema.ListNestedAttribute)
	for _, nested := range []string{"id", "queue_id", "queue_name", "cluster", "organization", "settings"} {
		if _, ok := queuesAttr.NestedObject.Attributes[nested]; !ok {
			t.Errorf("missing expected nested attribute %q on queues", nested)
		}
	}

	settingsAttr := queuesAttr.NestedObject.Attributes["settings"].(dsschema.SingleNestedAttribute)
	otelAttr := settingsAttr.Attributes["open_telemetry_settings"].(dsschema.SingleNestedAttribute)
	headersAttr := otelAttr.Attributes["headers"].(dsschema.ListNestedAttribute)
	if !headersAttr.NestedObject.Attributes["value"].(dsschema.StringAttribute).IsSensitive() {
		t.Errorf("expected headers.value to be Sensitive")
	}
	vfAttr := headersAttr.NestedObject.Attributes["value_from"].(dsschema.SingleNestedAttribute)
	if !vfAttr.Attributes["static"].(dsschema.StringAttribute).IsSensitive() {
		t.Errorf("expected headers.value_from.static to be Sensitive")
	}
	if vfAttr.Attributes["from_secret_id"].(dsschema.StringAttribute).IsSensitive() {
		t.Errorf("expected headers.value_from.from_secret_id NOT to be Sensitive")
	}
}

func TestQueuesDataSource_Configure_InvalidType(t *testing.T) {
	ctx := context.Background()
	d := buildkite.NewQueuesDataSource()

	var confResp datasource.ConfigureResponse
	d.(datasource.DataSourceWithConfigure).Configure(ctx, datasource.ConfigureRequest{
		ProviderData: "invalid-type",
	}, &confResp)
	if !confResp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic for invalid configure provider data")
	}
}

func TestQueuesDataSource_UnconfiguredClient(t *testing.T) {
	ctx := context.Background()
	d := buildkite.NewQueuesDataSource()

	var schemaResp datasource.SchemaResponse
	d.Schema(ctx, datasource.SchemaRequest{}, &schemaResp)

	cfg := buildkite.QueuesDataSourceModel{
		ID:     types.StringNull(),
		Queues: nil,
	}
	cfgState := tfsdk.State{Schema: schemaResp.Schema}
	if diags := cfgState.Set(ctx, &cfg); diags.HasError() {
		t.Fatalf("failed to set config state: %v", diags)
	}

	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	d.Read(ctx, datasource.ReadRequest{
		Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: cfgState.Raw},
	}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic when reading unconfigured data source")
	}
}

func TestQueuesDataSource_Read_Success_SortedDeterministically(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	srv.Queue.ListQueuesFunc = func(ctx context.Context, req *buildkitepb.ListQueuesRequest) (*buildkitepb.ListQueuesResponse, error) {
		return &buildkitepb.ListQueuesResponse{
			Queues: []*buildkitepb.BuildkiteQueue{
				{Id: "bkq_z", QueueName: "z-queue", Cluster: "prod"},
				{Id: "bkq_a", QueueName: "a-queue", Cluster: "staging", Settings: &buildkitepb.QueueSettings{EgressPolicyTag: "restricted"}},
				{Id: "bkq_m", QueueName: "m-queue", Cluster: "dev"},
			},
		}, nil
	}

	d, schemaResp := setupTestQueuesDataSource(t, srv)

	cfg := buildkite.QueuesDataSourceModel{ID: types.StringNull(), Queues: nil}
	cfgState := tfsdk.State{Schema: schemaResp.Schema}
	if diags := cfgState.Set(ctx, &cfg); diags.HasError() {
		t.Fatalf("failed to set config state: %v", diags)
	}

	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	d.Read(ctx, datasource.ReadRequest{
		Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: cfgState.Raw},
	}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected read diagnostics: %v", resp.Diagnostics)
	}

	var state buildkite.QueuesDataSourceModel
	if diags := resp.State.Get(ctx, &state); diags.HasError() {
		t.Fatalf("unexpected state get diagnostics: %v", diags)
	}

	if state.ID.ValueString() != "queues" {
		t.Errorf("expected ID 'queues', got %q", state.ID.ValueString())
	}
	if len(state.Queues) != 3 {
		t.Fatalf("expected 3 queues, got %d", len(state.Queues))
	}

	expectedOrder := []string{"bkq_a", "bkq_m", "bkq_z"}
	for i, expID := range expectedOrder {
		if state.Queues[i].ID.ValueString() != expID || state.Queues[i].QueueID.ValueString() != expID {
			t.Errorf("index %d: expected %q, got id=%q queue_id=%q", i, expID, state.Queues[i].ID.ValueString(), state.Queues[i].QueueID.ValueString())
		}
	}
	if state.Queues[0].Settings.IsNull() {
		t.Errorf("expected bkq_a to have non-null settings")
	}
	if !state.Queues[1].Settings.IsNull() {
		t.Errorf("expected bkq_m to have null settings")
	}
}

func TestQueuesDataSource_Read_Empty(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	srv.Queue.ListQueuesFunc = func(ctx context.Context, req *buildkitepb.ListQueuesRequest) (*buildkitepb.ListQueuesResponse, error) {
		return &buildkitepb.ListQueuesResponse{
			Queues: []*buildkitepb.BuildkiteQueue{},
		}, nil
	}

	d, schemaResp := setupTestQueuesDataSource(t, srv)

	cfg := buildkite.QueuesDataSourceModel{ID: types.StringNull(), Queues: nil}
	cfgState := tfsdk.State{Schema: schemaResp.Schema}
	if diags := cfgState.Set(ctx, &cfg); diags.HasError() {
		t.Fatalf("failed to set config state: %v", diags)
	}

	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	d.Read(ctx, datasource.ReadRequest{
		Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: cfgState.Raw},
	}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected read diagnostics: %v", resp.Diagnostics)
	}

	var state buildkite.QueuesDataSourceModel
	if diags := resp.State.Get(ctx, &state); diags.HasError() {
		t.Fatalf("unexpected state get diagnostics: %v", diags)
	}

	if state.ID.ValueString() != "queues" {
		t.Errorf("expected ID 'queues', got %q", state.ID.ValueString())
	}
	if state.Queues == nil || len(state.Queues) != 0 {
		t.Errorf("expected non-nil empty slice, got %#v", state.Queues)
	}
}

func TestQueuesDataSource_Read_GRPCError(t *testing.T) {
	for _, code := range []codes.Code{codes.Internal, codes.Unauthenticated} {
		t.Run(code.String(), func(t *testing.T) {
			ctx := context.Background()
			srv := testutil.NewMockServer()
			srv.Queue.ListQueuesFunc = func(ctx context.Context, req *buildkitepb.ListQueuesRequest) (*buildkitepb.ListQueuesResponse, error) {
				return nil, status.Error(code, "rpc failure")
			}

			d, schemaResp := setupTestQueuesDataSource(t, srv)

			cfg := buildkite.QueuesDataSourceModel{ID: types.StringNull(), Queues: nil}
			cfgState := tfsdk.State{Schema: schemaResp.Schema}
			if diags := cfgState.Set(ctx, &cfg); diags.HasError() {
				t.Fatalf("failed to set config state: %v", diags)
			}

			resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
			d.Read(ctx, datasource.ReadRequest{
				Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: cfgState.Raw},
			}, resp)
			if !resp.Diagnostics.HasError() {
				t.Fatalf("expected error diagnostic for code %v", code)
			}
		})
	}
}

func TestQueuesDataSource_Read_NotFoundReturnsError(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()
	srv.Queue.ListQueuesFunc = func(ctx context.Context, req *buildkitepb.ListQueuesRequest) (*buildkitepb.ListQueuesResponse, error) {
		return nil, status.Error(codes.NotFound, "queues not found")
	}

	d, schemaResp := setupTestQueuesDataSource(t, srv)
	cfg := buildkite.QueuesDataSourceModel{ID: types.StringNull(), Queues: nil}
	cfgState := tfsdk.State{Schema: schemaResp.Schema}
	_ = cfgState.Set(ctx, &cfg)

	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: cfgState.Raw}}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic on NotFound")
	}
}
