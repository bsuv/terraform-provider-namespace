package compute_test

import (
	"context"
	"strings"
	"testing"

	computev1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/compute/v1beta"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/bsuv/terraform-provider-namespace/internal/services/compute"
	"github.com/bsuv/terraform-provider-namespace/internal/testutil"
)

func setupTestDataSourceComputeConcurrency(t *testing.T, srv *testutil.MockServer) (datasource.DataSource, datasource.SchemaResponse) {
	t.Helper()
	cl := testutil.NewTestClient(t, srv)
	d := compute.NewComputeConcurrencyDataSource()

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

func TestComputeConcurrencyDataSource_Schema(t *testing.T) {
	ctx := context.Background()
	d := compute.NewComputeConcurrencyDataSource()

	var metaResp datasource.MetadataResponse
	d.Metadata(ctx, datasource.MetadataRequest{}, &metaResp)
	if metaResp.TypeName != "namespace_compute_concurrency" {
		t.Fatalf("expected type name 'namespace_compute_concurrency', got %q", metaResp.TypeName)
	}

	var schemaResp datasource.SchemaResponse
	d.Schema(ctx, datasource.SchemaRequest{}, &schemaResp)
	if schemaResp.Diagnostics.HasError() {
		t.Fatalf("unexpected schema errors: %v", schemaResp.Diagnostics)
	}

	// Verify overlap / non-summing warning in Schema Description, MarkdownDescription, and pools description
	for _, desc := range []struct {
		name string
		text string
	}{
		{"Schema.Description", schemaResp.Schema.Description},
		{"Schema.MarkdownDescription", schemaResp.Schema.MarkdownDescription},
	} {
		lower := strings.ToLower(desc.text)
		if !strings.Contains(lower, "overlap") || !strings.Contains(lower, "sum") {
			t.Errorf("%s must explicitly state concurrency pools can overlap and should not be summed, got %q", desc.name, desc.text)
		}
	}

	attrs := schemaResp.Schema.Attributes
	for _, attrName := range []string{"id", "pools"} {
		if _, ok := attrs[attrName]; !ok {
			t.Errorf("missing expected attribute %q", attrName)
		}
	}

	poolsAttr, ok := attrs["pools"].(schema.ListNestedAttribute)
	if !ok {
		t.Fatal("pools is not schema.ListNestedAttribute")
	}
	poolsLower := strings.ToLower(poolsAttr.Description)
	if !strings.Contains(poolsLower, "overlap") || !strings.Contains(poolsLower, "sum") {
		t.Errorf("pools description must explicitly state concurrency pools can overlap and should not be summed, got %q", poolsAttr.Description)
	}

	nested := poolsAttr.NestedObject.Attributes
	for _, attrName := range []string{"name", "platforms", "limits", "active_concurrency"} {
		if _, ok := nested[attrName]; !ok {
			t.Errorf("missing expected pools nested attribute %q", attrName)
		}
	}
}

func TestComputeConcurrencyDataSource_Configure_InvalidType(t *testing.T) {
	ctx := context.Background()
	d := compute.NewComputeConcurrencyDataSource()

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

func TestComputeConcurrencyDataSource_Read_SuccessAndDeterministicSorting(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	srv.Usage.GetConcurrencyFunc = func(ctx context.Context, req *computev1beta.GetConcurrencyRequest) (*computev1beta.GetConcurrencyResponse, error) {
		return &computev1beta.GetConcurrencyResponse{
			Concurrency: []*computev1beta.PlatformConcurrency{
				{
					Name:      "Linux",
					Platforms: []string{"linux/arm64", "linux/amd64"},
					Limits: &computev1beta.UsagePolicy_ConcurrencyLimits{
						MaxCpu:           128,
						MaxMemoryMb:      262144,
						MaxInstanceCount: 16,
					},
					ActiveConcurrency: &computev1beta.PlatformConcurrency_ActiveConcurrency{
						InstanceCount: 4,
						Cpu:           32,
						MemoryMb:      65536,
					},
				},
				{
					Name:      "ARM",
					Platforms: []string{"linux/arm64"},
					Limits: &computev1beta.UsagePolicy_ConcurrencyLimits{
						MaxCpu:           64,
						MaxMemoryMb:      131072,
						MaxInstanceCount: 8,
					},
					ActiveConcurrency: &computev1beta.PlatformConcurrency_ActiveConcurrency{
						InstanceCount: 1,
						Cpu:           8,
						MemoryMb:      16384,
					},
				},
				{
					// Same name tie-break: "linux/amd64" < "linux/amd64,linux/arm64"
					Name:      "Linux",
					Platforms: []string{"linux/amd64"},
				},
			},
		}, nil
	}

	d, schemaResp := setupTestDataSourceComputeConcurrency(t, srv)

	cfg := compute.ComputeConcurrencyDataSourceModel{
		ID:    types.StringNull(),
		Pools: nil,
	}
	configState := tfsdk.State{Schema: schemaResp.Schema}
	if diags := configState.Set(ctx, &cfg); diags.HasError() {
		t.Fatalf("failed to set config state: %v", diags)
	}

	req := datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw}}
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}

	d.Read(ctx, req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected read diagnostics: %v", resp.Diagnostics)
	}

	var state compute.ComputeConcurrencyDataSourceModel
	if diags := resp.State.Get(ctx, &state); diags.HasError() {
		t.Fatalf("unexpected state get diagnostics: %v", diags)
	}

	if state.ID.ValueString() != "compute_concurrency" {
		t.Errorf("expected ID 'compute_concurrency', got %q", state.ID.ValueString())
	}
	if len(state.Pools) != 3 {
		t.Fatalf("expected 3 pools, got %d", len(state.Pools))
	}

	// Pool 0: ARM
	if state.Pools[0].Name.ValueString() != "ARM" {
		t.Errorf("expected pool[0].Name 'ARM', got %q", state.Pools[0].Name.ValueString())
	}
	if state.Pools[0].Limits == nil || state.Pools[0].Limits.MaxCPU.ValueInt64() != 64 || state.Pools[0].Limits.MaxMemoryMb.ValueInt64() != 131072 || state.Pools[0].Limits.MaxInstanceCount.ValueInt64() != 8 {
		t.Errorf("unexpected pool[0].Limits: %+v", state.Pools[0].Limits)
	}
	if state.Pools[0].ActiveConcurrency == nil || state.Pools[0].ActiveConcurrency.InstanceCount.ValueInt64() != 1 || state.Pools[0].ActiveConcurrency.CPU.ValueInt64() != 8 || state.Pools[0].ActiveConcurrency.MemoryMb.ValueInt64() != 16384 {
		t.Errorf("unexpected pool[0].ActiveConcurrency: %+v", state.Pools[0].ActiveConcurrency)
	}

	// Pool 1: Linux (platforms: ["linux/amd64"], nil Limits & nil ActiveConcurrency)
	if state.Pools[1].Name.ValueString() != "Linux" {
		t.Errorf("expected pool[1].Name 'Linux', got %q", state.Pools[1].Name.ValueString())
	}
	if len(state.Pools[1].Platforms) != 1 || state.Pools[1].Platforms[0].ValueString() != "linux/amd64" {
		t.Errorf("expected pool[1].Platforms [linux/amd64], got %+v", state.Pools[1].Platforms)
	}
	if state.Pools[1].Limits != nil {
		t.Errorf("expected pool[1].Limits nil, got %+v", state.Pools[1].Limits)
	}
	if state.Pools[1].ActiveConcurrency != nil {
		t.Errorf("expected pool[1].ActiveConcurrency nil, got %+v", state.Pools[1].ActiveConcurrency)
	}

	// Pool 2: Linux (platforms sorted: ["linux/amd64", "linux/arm64"])
	if state.Pools[2].Name.ValueString() != "Linux" {
		t.Errorf("expected pool[2].Name 'Linux', got %q", state.Pools[2].Name.ValueString())
	}
	if len(state.Pools[2].Platforms) != 2 || state.Pools[2].Platforms[0].ValueString() != "linux/amd64" || state.Pools[2].Platforms[1].ValueString() != "linux/arm64" {
		t.Errorf("expected pool[2].Platforms sorted [linux/amd64, linux/arm64], got %+v", state.Pools[2].Platforms)
	}
}

func TestComputeConcurrencyDataSource_Read_Empty(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	srv.Usage.GetConcurrencyFunc = func(ctx context.Context, req *computev1beta.GetConcurrencyRequest) (*computev1beta.GetConcurrencyResponse, error) {
		return &computev1beta.GetConcurrencyResponse{Concurrency: nil}, nil
	}

	d, schemaResp := setupTestDataSourceComputeConcurrency(t, srv)

	cfg := compute.ComputeConcurrencyDataSourceModel{ID: types.StringNull(), Pools: nil}
	configState := tfsdk.State{Schema: schemaResp.Schema}
	_ = configState.Set(ctx, &cfg)

	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw}}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected read diagnostics: %v", resp.Diagnostics)
	}

	var state compute.ComputeConcurrencyDataSourceModel
	_ = resp.State.Get(ctx, &state)

	if state.Pools == nil || len(state.Pools) != 0 {
		t.Errorf("expected non-nil empty Pools slice, got %#v", state.Pools)
	}

	// Pool with nil Platforms, nil Limits, nil ActiveConcurrency -> non-nil empty Platforms [] and nil nested structs
	srv.Usage.GetConcurrencyFunc = func(ctx context.Context, req *computev1beta.GetConcurrencyRequest) (*computev1beta.GetConcurrencyResponse, error) {
		return &computev1beta.GetConcurrencyResponse{
			Concurrency: []*computev1beta.PlatformConcurrency{
				{Name: "All", Platforms: nil, Limits: nil, ActiveConcurrency: nil},
			},
		}, nil
	}

	respPool := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw}}, respPool)
	if respPool.Diagnostics.HasError() {
		t.Fatalf("unexpected read diagnostics: %v", respPool.Diagnostics)
	}

	var statePool compute.ComputeConcurrencyDataSourceModel
	_ = respPool.State.Get(ctx, &statePool)
	if len(statePool.Pools) != 1 {
		t.Fatalf("expected 1 pool, got %d", len(statePool.Pools))
	}
	if statePool.Pools[0].Platforms == nil || len(statePool.Pools[0].Platforms) != 0 {
		t.Errorf("expected non-nil empty Platforms slice, got %#v", statePool.Pools[0].Platforms)
	}
	if statePool.Pools[0].Limits != nil || statePool.Pools[0].ActiveConcurrency != nil {
		t.Errorf("expected nil Limits and ActiveConcurrency, got limits=%+v active=%+v", statePool.Pools[0].Limits, statePool.Pools[0].ActiveConcurrency)
	}
}

func TestComputeConcurrencyDataSource_Read_Error(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	srv.Usage.GetConcurrencyFunc = func(ctx context.Context, req *computev1beta.GetConcurrencyRequest) (*computev1beta.GetConcurrencyResponse, error) {
		return nil, status.Errorf(codes.PermissionDenied, "usage access denied")
	}

	d, schemaResp := setupTestDataSourceComputeConcurrency(t, srv)

	cfg := compute.ComputeConcurrencyDataSourceModel{ID: types.StringNull(), Pools: nil}
	configState := tfsdk.State{Schema: schemaResp.Schema}
	_ = configState.Set(ctx, &cfg)

	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw}}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic on gRPC error")
	}
}

func TestComputeConcurrencyDataSource_Read_NotFoundReturnsError(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()
	srv.Usage.GetConcurrencyFunc = func(ctx context.Context, req *computev1beta.GetConcurrencyRequest) (*computev1beta.GetConcurrencyResponse, error) {
		return nil, status.Errorf(codes.NotFound, "concurrency not found")
	}

	d, schemaResp := setupTestDataSourceComputeConcurrency(t, srv)
	cfg := compute.ComputeConcurrencyDataSourceModel{ID: types.StringNull(), Pools: nil}
	configState := tfsdk.State{Schema: schemaResp.Schema}
	_ = configState.Set(ctx, &cfg)

	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw}}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic on NotFound")
	}
}

func TestComputeConcurrencyDataSource_Read_PlatformWithCommaNoCollision(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()
	srv.Usage.GetConcurrencyFunc = func(ctx context.Context, req *computev1beta.GetConcurrencyRequest) (*computev1beta.GetConcurrencyResponse, error) {
		return &computev1beta.GetConcurrencyResponse{
			Concurrency: []*computev1beta.PlatformConcurrency{
				{Name: "same", Platforms: []string{"a", "b,c"}},
				{Name: "same", Platforms: []string{"a,b", "c"}},
			},
		}, nil
	}

	d, schemaResp := setupTestDataSourceComputeConcurrency(t, srv)
	cfg := compute.ComputeConcurrencyDataSourceModel{ID: types.StringNull(), Pools: nil}
	configState := tfsdk.State{Schema: schemaResp.Schema}
	_ = configState.Set(ctx, &cfg)

	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw}}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", resp.Diagnostics)
	}
	var out compute.ComputeConcurrencyDataSourceModel
	_ = resp.State.Get(ctx, &out)
	if len(out.Pools) != 2 {
		t.Fatalf("expected 2 pools, got %d", len(out.Pools))
	}
	// With "\x00" separator: "a\x00b,c" < "a,b\x00c" because '\x00' (0) < ',' (44)
	if out.Pools[0].Platforms[0].ValueString() != "a" || out.Pools[1].Platforms[0].ValueString() != "a,b" {
		t.Fatalf("expected [a, b,c] before [a,b, c] with NUL separator, got %+v", out.Pools)
	}
}
