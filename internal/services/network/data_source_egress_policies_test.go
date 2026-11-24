package network_test

import (
	"context"
	"testing"

	networkv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/network/v1beta"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	dsschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/bsuv/terraform-provider-namespace/internal/services/network"
	"github.com/bsuv/terraform-provider-namespace/internal/testutil"
)

func setupTestEgressPoliciesDataSource(t *testing.T, srv *testutil.MockServer) (datasource.DataSource, datasource.SchemaResponse) {
	t.Helper()
	cl := testutil.NewTestClient(t, srv)
	d := network.NewEgressPoliciesDataSource()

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

func TestEgressPoliciesDataSource_Schema(t *testing.T) {
	ctx := context.Background()
	d := network.NewEgressPoliciesDataSource()

	var metaResp datasource.MetadataResponse
	d.Metadata(ctx, datasource.MetadataRequest{}, &metaResp)
	if metaResp.TypeName != "namespace_egress_policies" {
		t.Fatalf("expected type name 'namespace_egress_policies', got %q", metaResp.TypeName)
	}

	var schemaResp datasource.SchemaResponse
	d.Schema(ctx, datasource.SchemaRequest{}, &schemaResp)
	if schemaResp.Diagnostics.HasError() {
		t.Fatalf("unexpected schema errors: %v", schemaResp.Diagnostics)
	}

	attrs := schemaResp.Schema.Attributes
	for _, name := range []string{"id", "policies"} {
		if _, ok := attrs[name]; !ok {
			t.Errorf("missing expected attribute %q", name)
		}
	}

	policiesAttr := attrs["policies"].(dsschema.ListNestedAttribute)
	for _, name := range []string{"tag", "description", "revision", "spec"} {
		if _, ok := policiesAttr.NestedObject.Attributes[name]; !ok {
			t.Errorf("missing expected nested attribute %q on policies", name)
		}
	}

	specAttr := policiesAttr.NestedObject.Attributes["spec"].(dsschema.SingleNestedAttribute)
	if _, deprecatedPresent := specAttr.Attributes["allowed_egress_domains"]; deprecatedPresent {
		t.Errorf("deprecated allowed_egress_domains must NOT be present in spec schema")
	}

	rulesAttr := specAttr.Attributes["rules"].(dsschema.ListNestedAttribute)
	injectAttr := rulesAttr.NestedObject.Attributes["inject"].(dsschema.SingleNestedAttribute)
	if !injectAttr.Attributes["value"].(dsschema.StringAttribute).IsSensitive() {
		t.Errorf("expected inject.value to be Sensitive")
	}
	hdrsAttr := injectAttr.Attributes["from_endpoint"].(dsschema.SingleNestedAttribute).Attributes["headers"].(dsschema.ListNestedAttribute)
	if !hdrsAttr.NestedObject.Attributes["value"].(dsschema.StringAttribute).IsSensitive() {
		t.Errorf("expected headers.value to be Sensitive")
	}
	if !hdrsAttr.NestedObject.Attributes["value_from"].(dsschema.SingleNestedAttribute).Attributes["static"].(dsschema.StringAttribute).IsSensitive() {
		t.Errorf("expected headers.value_from.static to be Sensitive")
	}
}

func TestEgressPoliciesDataSource_Configure_InvalidType(t *testing.T) {
	ctx := context.Background()
	d := network.NewEgressPoliciesDataSource()

	var confResp datasource.ConfigureResponse
	d.(datasource.DataSourceWithConfigure).Configure(ctx, datasource.ConfigureRequest{
		ProviderData: "invalid-type",
	}, &confResp)
	if !confResp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic for invalid configure provider data")
	}
}

func TestEgressPoliciesDataSource_UnconfiguredClient(t *testing.T) {
	ctx := context.Background()
	d := network.NewEgressPoliciesDataSource()
	var schemaResp datasource.SchemaResponse
	d.Schema(ctx, datasource.SchemaRequest{}, &schemaResp)

	cfg := network.EgressPoliciesDataSourceModel{}
	cfgState := tfsdk.State{Schema: schemaResp.Schema}
	if diags := cfgState.Set(ctx, &cfg); diags.HasError() {
		t.Fatalf("set config failed: %v", diags)
	}

	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: cfgState.Raw}}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic when unconfigured")
	}
}

func TestEgressPoliciesDataSource_Read_SuccessAndDeterministicSorting(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	srv.EgressPolicy.ListEgressPoliciesFunc = func(ctx context.Context, req *networkv1beta.ListEgressPoliciesRequest) (*networkv1beta.ListEgressPoliciesResponse, error) {
		return &networkv1beta.ListEgressPoliciesResponse{
			Policies: []*networkv1beta.ListEgressPoliciesResponse_EgressPolicyEntry{
				{
					Revision: 9,
					Policy: &networkv1beta.EgressPolicy{
						Tag: "zeta",
						Spec: &networkv1beta.EgressPolicySpec{
							Mode: networkv1beta.EgressPolicySpec_BLOCK,
							Rules: []*networkv1beta.EgressPolicySpec_Rule{
								{Op: networkv1beta.EgressPolicySpec_Rule_PROXY, Proxy: &networkv1beta.EgressPolicySpec_ProxyOpts{ViaDomain: "z-proxy"}},
								{Op: networkv1beta.EgressPolicySpec_Rule_ALLOW, Allow: &networkv1beta.EgressPolicySpec_AllowOpts{}},
							},
						},
					},
				},
				{
					Revision: 2,
					Policy: &networkv1beta.EgressPolicy{
						Tag:         "alpha",
						Description: "Alpha policy",
						Spec: &networkv1beta.EgressPolicySpec{
							Mode: networkv1beta.EgressPolicySpec_ALLOW_ALL,
						},
					},
				},
				{
					Revision: 5,
					Policy: &networkv1beta.EgressPolicy{
						Tag: "mu",
						Spec: &networkv1beta.EgressPolicySpec{
							Mode: networkv1beta.EgressPolicySpec_ADVISORY,
							Rules: []*networkv1beta.EgressPolicySpec_Rule{
								{Op: networkv1beta.EgressPolicySpec_Rule_INJECT, Inject: &networkv1beta.EgressPolicySpec_InjectOpts{HeaderName: "X-Auth", FromSecretId: "sec_1"}},
							},
						},
					},
				},
			},
		}, nil
	}

	d, schemaResp := setupTestEgressPoliciesDataSource(t, srv)
	cfg := network.EgressPoliciesDataSourceModel{}
	cfgState := tfsdk.State{Schema: schemaResp.Schema}
	if diags := cfgState.Set(ctx, &cfg); diags.HasError() {
		t.Fatalf("set config failed: %v", diags)
	}

	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: cfgState.Raw}}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected read diagnostics: %v", resp.Diagnostics)
	}

	var state network.EgressPoliciesDataSourceModel
	if diags := resp.State.Get(ctx, &state); diags.HasError() {
		t.Fatalf("state get failed: %v", diags)
	}

	if state.ID.ValueString() != "egress_policies" {
		t.Errorf("expected ID 'egress_policies', got %q", state.ID.ValueString())
	}
	if len(state.Policies) != 3 {
		t.Fatalf("expected 3 policies, got %d", len(state.Policies))
	}

	expectedTags := []string{"alpha", "mu", "zeta"}
	for i, exp := range expectedTags {
		if state.Policies[i].Tag.ValueString() != exp {
			t.Errorf("index %d: expected tag %q, got %q", i, exp, state.Policies[i].Tag.ValueString())
		}
	}

	// Verify rule order within zeta was preserved (PROXY then ALLOW, not sorted).
	zetaRules := state.Policies[2].Spec.Rules
	if len(zetaRules) != 2 || zetaRules[0].Op.ValueString() != "PROXY" || zetaRules[1].Op.ValueString() != "ALLOW" {
		t.Errorf("expected zeta rule order [PROXY, ALLOW] preserved, got %+v", zetaRules)
	}
}

func TestEgressPoliciesDataSource_Read_Empty(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()
	srv.EgressPolicy.ListEgressPoliciesFunc = func(ctx context.Context, req *networkv1beta.ListEgressPoliciesRequest) (*networkv1beta.ListEgressPoliciesResponse, error) {
		return &networkv1beta.ListEgressPoliciesResponse{
			Policies: []*networkv1beta.ListEgressPoliciesResponse_EgressPolicyEntry{},
		}, nil
	}

	d, schemaResp := setupTestEgressPoliciesDataSource(t, srv)
	cfg := network.EgressPoliciesDataSourceModel{}
	cfgState := tfsdk.State{Schema: schemaResp.Schema}
	if diags := cfgState.Set(ctx, &cfg); diags.HasError() {
		t.Fatalf("set config failed: %v", diags)
	}

	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: cfgState.Raw}}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected read diagnostics: %v", resp.Diagnostics)
	}

	var state network.EgressPoliciesDataSourceModel
	if diags := resp.State.Get(ctx, &state); diags.HasError() {
		t.Fatalf("state get failed: %v", diags)
	}
	if state.ID.ValueString() != "egress_policies" {
		t.Errorf("expected ID 'egress_policies', got %q", state.ID.ValueString())
	}
	if state.Policies == nil || len(state.Policies) != 0 {
		t.Errorf("expected non-nil empty slice, got %#v", state.Policies)
	}
}

func TestEgressPoliciesDataSource_Read_Error(t *testing.T) {
	for _, code := range []codes.Code{codes.PermissionDenied, codes.Internal} {
		t.Run(code.String(), func(t *testing.T) {
			ctx := context.Background()
			srv := testutil.NewMockServer()
			srv.EgressPolicy.ListEgressPoliciesFunc = func(ctx context.Context, req *networkv1beta.ListEgressPoliciesRequest) (*networkv1beta.ListEgressPoliciesResponse, error) {
				return nil, status.Error(code, "rpc failure")
			}

			d, schemaResp := setupTestEgressPoliciesDataSource(t, srv)
			cfg := network.EgressPoliciesDataSourceModel{}
			cfgState := tfsdk.State{Schema: schemaResp.Schema}
			if diags := cfgState.Set(ctx, &cfg); diags.HasError() {
				t.Fatalf("set config failed: %v", diags)
			}

			resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
			d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: cfgState.Raw}}, resp)
			if !resp.Diagnostics.HasError() {
				t.Fatalf("expected error diagnostic for %v", code)
			}
		})
	}
}

func TestEgressPoliciesDataSource_Read_NotFoundReturnsError(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()
	srv.EgressPolicy.ListEgressPoliciesFunc = func(ctx context.Context, req *networkv1beta.ListEgressPoliciesRequest) (*networkv1beta.ListEgressPoliciesResponse, error) {
		return nil, status.Error(codes.NotFound, "egress policies not found")
	}

	d, schemaResp := setupTestEgressPoliciesDataSource(t, srv)
	cfg := network.EgressPoliciesDataSourceModel{}
	cfgState := tfsdk.State{Schema: schemaResp.Schema}
	_ = cfgState.Set(ctx, &cfg)

	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: cfgState.Raw}}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic on NotFound")
	}
}
