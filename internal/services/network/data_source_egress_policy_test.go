package network_test

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	networkv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/network/v1beta"
	stdlib "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/stdlib"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	dsschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/bsuv/terraform-provider-namespace/internal/services/network"
	"github.com/bsuv/terraform-provider-namespace/internal/testutil"
)

func setupTestEgressPolicyDataSource(t *testing.T, srv *testutil.MockServer) (datasource.DataSource, datasource.SchemaResponse) {
	t.Helper()
	cl := testutil.NewTestClient(t, srv)
	d := network.NewEgressPolicyDataSource()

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

func TestEgressPolicyDataSource_Schema(t *testing.T) {
	ctx := context.Background()
	d := network.NewEgressPolicyDataSource()

	var metaResp datasource.MetadataResponse
	d.Metadata(ctx, datasource.MetadataRequest{}, &metaResp)
	if metaResp.TypeName != "namespace_egress_policy" {
		t.Fatalf("expected type name 'namespace_egress_policy', got %q", metaResp.TypeName)
	}

	var schemaResp datasource.SchemaResponse
	d.Schema(ctx, datasource.SchemaRequest{}, &schemaResp)
	if schemaResp.Diagnostics.HasError() {
		t.Fatalf("unexpected schema errors: %v", schemaResp.Diagnostics)
	}

	attrs := schemaResp.Schema.Attributes
	for _, name := range []string{"id", "tag", "description", "revision", "spec"} {
		if _, ok := attrs[name]; !ok {
			t.Errorf("missing expected attribute %q", name)
		}
	}

	tagAttr := attrs["tag"].(dsschema.StringAttribute)
	if !tagAttr.IsRequired() || len(tagAttr.Validators) == 0 {
		t.Errorf("expected tag to be Required with NonEmptyString validator")
	}

	specAttr := attrs["spec"].(dsschema.SingleNestedAttribute)
	if _, deprecatedPresent := specAttr.Attributes["allowed_egress_domains"]; deprecatedPresent {
		t.Errorf("deprecated allowed_egress_domains must NOT be present in spec schema")
	}
	for _, name := range []string{"mode", "deep_packet_inspection", "additional_rulesets", "rules"} {
		if _, ok := specAttr.Attributes[name]; !ok {
			t.Errorf("missing expected spec attribute %q", name)
		}
	}

	rulesAttr := specAttr.Attributes["rules"].(dsschema.ListNestedAttribute)
	for _, name := range []string{"op", "matcher", "allow", "proxy", "inject"} {
		if _, ok := rulesAttr.NestedObject.Attributes[name]; !ok {
			t.Errorf("missing expected rule attribute %q", name)
		}
	}

	if _, ok := rulesAttr.NestedObject.Attributes["allow"].(dsschema.BoolAttribute); !ok {
		t.Errorf("expected rules.allow to be BoolAttribute")
	}

	injectAttr := rulesAttr.NestedObject.Attributes["inject"].(dsschema.SingleNestedAttribute)
	if !injectAttr.Attributes["value"].(dsschema.StringAttribute).IsSensitive() {
		t.Errorf("expected inject.value to be Sensitive")
	}
	if injectAttr.Attributes["from_secret_id"].(dsschema.StringAttribute).IsSensitive() {
		t.Errorf("expected inject.from_secret_id NOT to be Sensitive")
	}

	fromEP := injectAttr.Attributes["from_endpoint"].(dsschema.SingleNestedAttribute)
	hdrs := fromEP.Attributes["headers"].(dsschema.ListNestedAttribute)
	if !hdrs.NestedObject.Attributes["value"].(dsschema.StringAttribute).IsSensitive() {
		t.Errorf("expected inject.from_endpoint.headers.value to be Sensitive")
	}
	vfAttr := hdrs.NestedObject.Attributes["value_from"].(dsschema.SingleNestedAttribute)
	if !vfAttr.Attributes["static"].(dsschema.StringAttribute).IsSensitive() {
		t.Errorf("expected inject.from_endpoint.headers.value_from.static to be Sensitive")
	}
	if vfAttr.Attributes["from_secret_id"].(dsschema.StringAttribute).IsSensitive() {
		t.Errorf("expected inject.from_endpoint.headers.value_from.from_secret_id NOT to be Sensitive")
	}
}

func TestEgressPolicyDataSource_Configure_InvalidType(t *testing.T) {
	ctx := context.Background()
	d := network.NewEgressPolicyDataSource()

	var confResp datasource.ConfigureResponse
	d.(datasource.DataSourceWithConfigure).Configure(ctx, datasource.ConfigureRequest{
		ProviderData: "invalid-type",
	}, &confResp)
	if !confResp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic for invalid configure provider data")
	}
}

func TestEgressPolicyDataSource_Read_UnknownTag_Deferral(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	var called atomic.Int32
	srv.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
		called.Add(1)
		return nil, status.Error(codes.Internal, "should not be called")
	}

	d, schemaResp := setupTestEgressPolicyDataSource(t, srv)

	cfg := network.EgressPolicyDataSourceModel{
		Tag: types.StringUnknown(),
	}
	cfgState := tfsdk.State{Schema: schemaResp.Schema}
	if diags := cfgState.Set(ctx, &cfg); diags.HasError() {
		t.Fatalf("failed to set config state: %v", diags)
	}

	respDeferred := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	d.Read(ctx, datasource.ReadRequest{
		Config:             tfsdk.Config{Schema: schemaResp.Schema, Raw: cfgState.Raw},
		ClientCapabilities: datasource.ReadClientCapabilities{DeferralAllowed: true},
	}, respDeferred)
	if respDeferred.Diagnostics.HasError() {
		t.Fatalf("expected no error when deferred, got: %v", respDeferred.Diagnostics)
	}
	if respDeferred.Deferred == nil || respDeferred.Deferred.Reason != datasource.DeferredReasonDataSourceConfigUnknown {
		t.Fatalf("expected DeferredReasonDataSourceConfigUnknown, got: %+v", respDeferred.Deferred)
	}

	respErr := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	d.Read(ctx, datasource.ReadRequest{
		Config:             tfsdk.Config{Schema: schemaResp.Schema, Raw: cfgState.Raw},
		ClientCapabilities: datasource.ReadClientCapabilities{DeferralAllowed: false},
	}, respErr)
	if !respErr.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic when DeferralAllowed is false")
	}
	if respErr.Diagnostics.Errors()[0].Summary() != "Unknown Data Source Configuration" {
		t.Errorf("expected 'Unknown Data Source Configuration', got %q", respErr.Diagnostics.Errors()[0].Summary())
	}
	if called.Load() != 0 {
		t.Errorf("expected 0 gRPC calls, got %d", called.Load())
	}
}

func TestEgressPolicyDataSource_Read_FullNestedRules(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	srv.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
		return &networkv1beta.GetEgressPolicyResponse{
			Revision: 7,
			Policy: &networkv1beta.EgressPolicy{
				Tag:         "prod-egress",
				Description: "Production egress rules",
				Spec: &networkv1beta.EgressPolicySpec{
					Mode:                 networkv1beta.EgressPolicySpec_BLOCK,
					DeepPacketInspection: true,
					AdditionalRulesets:   []string{"github", "npm"},
					Rules: []*networkv1beta.EgressPolicySpec_Rule{
						{
							Op:      networkv1beta.EgressPolicySpec_Rule_ALLOW,
							Matcher: &networkv1beta.EgressPolicySpec_Matcher{MatchDomains: []string{"github.com", "*.githubusercontent.com"}},
							Allow:   &networkv1beta.EgressPolicySpec_AllowOpts{},
						},
						{
							Op:      networkv1beta.EgressPolicySpec_Rule_PROXY,
							Matcher: &networkv1beta.EgressPolicySpec_Matcher{MatchDomains: []string{"registry.npmjs.org"}},
							Proxy:   &networkv1beta.EgressPolicySpec_ProxyOpts{ViaDomain: "proxy.internal:8443"},
						},
						{
							Op:      networkv1beta.EgressPolicySpec_Rule_INJECT,
							Matcher: &networkv1beta.EgressPolicySpec_Matcher{MatchDomains: []string{"api.partner.com"}},
							Inject: &networkv1beta.EgressPolicySpec_InjectOpts{
								HeaderName:       "Authorization",
								FromSecretId:     "sec_123",
								Value:            "plaintext-secret",
								ResolutionPolicy: networkv1beta.EgressPolicySpec_InjectOpts_RESOLUTION_POLICY_WHEN_STALE,
								FromEndpoint: &networkv1beta.EgressPolicySpec_InjectOpts_FromEndpoint{
									Url: "https://auth.internal/token",
									Headers: []*stdlib.HttpHeader{
										{Name: "X-Static", Value: "hdr-secret"},
										{
											Name:      "X-Ref",
											ValueFrom: &stdlib.ResolvableValue{Static: "vf-secret", FromSecretId: "sec_456"},
										},
									},
								},
							},
						},
					},
				},
			},
		}, nil
	}

	d, schemaResp := setupTestEgressPolicyDataSource(t, srv)

	cfg := network.EgressPolicyDataSourceModel{Tag: types.StringValue("prod-egress")}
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

	var state network.EgressPolicyDataSourceModel
	if diags := resp.State.Get(ctx, &state); diags.HasError() {
		t.Fatalf("unexpected state get diagnostics: %v", diags)
	}

	if state.ID.ValueString() != "prod-egress" || state.Tag.ValueString() != "prod-egress" {
		t.Errorf("expected ID/Tag 'prod-egress', got ID=%q Tag=%q", state.ID.ValueString(), state.Tag.ValueString())
	}
	if state.Description.ValueString() != "Production egress rules" {
		t.Errorf("unexpected description: %q", state.Description.ValueString())
	}
	if state.Revision.ValueInt64() != 7 {
		t.Errorf("expected revision 7, got %d", state.Revision.ValueInt64())
	}
	if state.Spec == nil {
		t.Fatal("expected non-nil Spec")
	}
	if state.Spec.Mode.ValueString() != "BLOCK" {
		t.Errorf("expected mode 'BLOCK', got %q", state.Spec.Mode.ValueString())
	}
	if !state.Spec.DeepPacketInspection.ValueBool() {
		t.Errorf("expected deep_packet_inspection=true")
	}
	if len(state.Spec.AdditionalRulesets) != 2 ||
		state.Spec.AdditionalRulesets[0].ValueString() != "github" ||
		state.Spec.AdditionalRulesets[1].ValueString() != "npm" {
		t.Errorf("expected additional_rulesets order [github, npm], got %+v", state.Spec.AdditionalRulesets)
	}

	if len(state.Spec.Rules) != 3 {
		t.Fatalf("expected 3 rules, got %d", len(state.Spec.Rules))
	}

	// Rule 0: ALLOW
	r0 := state.Spec.Rules[0]
	if r0.Op.ValueString() != "ALLOW" || !r0.Allow.ValueBool() || r0.Proxy != nil || r0.Inject != nil {
		t.Errorf("unexpected rule 0: %+v", r0)
	}
	if r0.Matcher == nil || len(r0.Matcher.MatchDomains) != 2 {
		t.Errorf("unexpected rule 0 matcher: %+v", r0.Matcher)
	}

	// Rule 1: PROXY
	r1 := state.Spec.Rules[1]
	if r1.Op.ValueString() != "PROXY" || r1.Allow.ValueBool() || r1.Proxy == nil || r1.Inject != nil {
		t.Errorf("unexpected rule 1: %+v", r1)
	}
	if r1.Proxy.ViaDomain.ValueString() != "proxy.internal:8443" {
		t.Errorf("unexpected proxy via_domain: %q", r1.Proxy.ViaDomain.ValueString())
	}

	// Rule 2: INJECT
	r2 := state.Spec.Rules[2]
	if r2.Op.ValueString() != "INJECT" || r2.Allow.ValueBool() || r2.Proxy != nil || r2.Inject == nil {
		t.Errorf("unexpected rule 2: %+v", r2)
	}
	inj := r2.Inject
	if inj.HeaderName.ValueString() != "Authorization" ||
		inj.FromSecretID.ValueString() != "sec_123" ||
		inj.Value.ValueString() != "plaintext-secret" ||
		inj.ResolutionPolicy.ValueString() != "RESOLUTION_POLICY_WHEN_STALE" {
		t.Errorf("unexpected inject opts: %+v", inj)
	}
	if inj.FromEndpoint == nil || inj.FromEndpoint.URL.ValueString() != "https://auth.internal/token" || len(inj.FromEndpoint.Headers) != 2 {
		t.Fatalf("unexpected from_endpoint: %+v", inj.FromEndpoint)
	}
	if inj.FromEndpoint.Headers[0].Value.ValueString() != "hdr-secret" || inj.FromEndpoint.Headers[0].ValueFrom != nil {
		t.Errorf("unexpected header 0: %+v", inj.FromEndpoint.Headers[0])
	}
	if inj.FromEndpoint.Headers[1].ValueFrom == nil ||
		inj.FromEndpoint.Headers[1].ValueFrom.Static.ValueString() != "vf-secret" ||
		inj.FromEndpoint.Headers[1].ValueFrom.FromSecretID.ValueString() != "sec_456" {
		t.Errorf("unexpected header 1 value_from: %+v", inj.FromEndpoint.Headers[1].ValueFrom)
	}
}

func TestEgressPolicyDataSource_Read_InjectVariantsNullUnused(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	srv.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
		return &networkv1beta.GetEgressPolicyResponse{
			Revision: 1,
			Policy: &networkv1beta.EgressPolicy{
				Tag: "variants",
				Spec: &networkv1beta.EgressPolicySpec{
					Mode: networkv1beta.EgressPolicySpec_BLOCK,
					Rules: []*networkv1beta.EgressPolicySpec_Rule{
						{
							Op: networkv1beta.EgressPolicySpec_Rule_INJECT,
							Inject: &networkv1beta.EgressPolicySpec_InjectOpts{
								HeaderName:   "X-Secret",
								FromSecretId: "sec_only",
							},
						},
						{
							Op: networkv1beta.EgressPolicySpec_Rule_INJECT,
							Inject: &networkv1beta.EgressPolicySpec_InjectOpts{
								HeaderName: "X-Value",
								Value:      "val_only",
							},
						},
						{
							Op: networkv1beta.EgressPolicySpec_Rule_INJECT,
							Inject: &networkv1beta.EgressPolicySpec_InjectOpts{
								HeaderName:       "X-Endpoint",
								ResolutionPolicy: networkv1beta.EgressPolicySpec_InjectOpts_RESOLUTION_POLICY_ONCE,
								FromEndpoint:     &networkv1beta.EgressPolicySpec_InjectOpts_FromEndpoint{Url: "https://ep.example.com"},
							},
						},
					},
				},
			},
		}, nil
	}

	d, schemaResp := setupTestEgressPolicyDataSource(t, srv)
	cfg := network.EgressPolicyDataSourceModel{Tag: types.StringValue("variants")}
	cfgState := tfsdk.State{Schema: schemaResp.Schema}
	if diags := cfgState.Set(ctx, &cfg); diags.HasError() {
		t.Fatalf("failed to set config state: %v", diags)
	}

	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: cfgState.Raw}}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected read diagnostics: %v", resp.Diagnostics)
	}

	var state network.EgressPolicyDataSourceModel
	if diags := resp.State.Get(ctx, &state); diags.HasError() {
		t.Fatalf("state get failed: %v", diags)
	}

	r0 := state.Spec.Rules[0].Inject
	if r0.FromSecretID.ValueString() != "sec_only" || !r0.Value.IsNull() || r0.FromEndpoint != nil {
		t.Errorf("expected unused inject fields to be null/nil in variant 0: %+v", r0)
	}
	r1 := state.Spec.Rules[1].Inject
	if r1.Value.ValueString() != "val_only" || !r1.FromSecretID.IsNull() || r1.FromEndpoint != nil {
		t.Errorf("expected unused inject fields to be null/nil in variant 1: %+v", r1)
	}
	r2 := state.Spec.Rules[2].Inject
	if r2.ResolutionPolicy.ValueString() != "RESOLUTION_POLICY_ONCE" || !r2.FromSecretID.IsNull() || !r2.Value.IsNull() || len(r2.FromEndpoint.Headers) != 0 || r2.FromEndpoint.Headers == nil {
		t.Errorf("expected unused inject fields null and non-nil empty headers in variant 2: %+v", r2)
	}
}

func TestEgressPolicyDataSource_Read_EmptySpecAndNilFields(t *testing.T) {
	t.Run("EmptySpecLists", func(t *testing.T) {
		ctx := context.Background()
		srv := testutil.NewMockServer()
		srv.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
			return &networkv1beta.GetEgressPolicyResponse{
				Revision: 1,
				Policy: &networkv1beta.EgressPolicy{
					Tag:         "disabled-policy",
					Description: "",
					Spec: &networkv1beta.EgressPolicySpec{
						Mode:               networkv1beta.EgressPolicySpec_DISABLED,
						Rules:              nil,
						AdditionalRulesets: nil,
					},
				},
			}, nil
		}

		d, schemaResp := setupTestEgressPolicyDataSource(t, srv)
		cfg := network.EgressPolicyDataSourceModel{Tag: types.StringValue("disabled-policy")}
		cfgState := tfsdk.State{Schema: schemaResp.Schema}
		if diags := cfgState.Set(ctx, &cfg); diags.HasError() {
			t.Fatalf("set config failed: %v", diags)
		}

		resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
		d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: cfgState.Raw}}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("unexpected diagnostics: %v", resp.Diagnostics)
		}

		var state network.EgressPolicyDataSourceModel
		if diags := resp.State.Get(ctx, &state); diags.HasError() {
			t.Fatalf("state get failed: %v", diags)
		}
		if !state.Description.IsNull() {
			t.Errorf("expected empty Description to be StringNull")
		}
		if state.Spec.AdditionalRulesets == nil || len(state.Spec.AdditionalRulesets) != 0 {
			t.Errorf("expected non-nil empty AdditionalRulesets, got %#v", state.Spec.AdditionalRulesets)
		}
		if state.Spec.Rules == nil || len(state.Spec.Rules) != 0 {
			t.Errorf("expected non-nil empty Rules, got %#v", state.Spec.Rules)
		}
	})

	t.Run("NilSpec", func(t *testing.T) {
		ctx := context.Background()
		srv := testutil.NewMockServer()
		srv.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
			return &networkv1beta.GetEgressPolicyResponse{
				Revision: 1,
				Policy: &networkv1beta.EgressPolicy{
					Tag:  "no-spec",
					Spec: nil,
				},
			}, nil
		}

		d, schemaResp := setupTestEgressPolicyDataSource(t, srv)
		cfg := network.EgressPolicyDataSourceModel{Tag: types.StringValue("no-spec")}
		cfgState := tfsdk.State{Schema: schemaResp.Schema}
		if diags := cfgState.Set(ctx, &cfg); diags.HasError() {
			t.Fatalf("set config failed: %v", diags)
		}

		resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
		d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: cfgState.Raw}}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("unexpected diagnostics: %v", resp.Diagnostics)
		}

		var state network.EgressPolicyDataSourceModel
		if diags := resp.State.Get(ctx, &state); diags.HasError() {
			t.Fatalf("state get failed: %v", diags)
		}
		if state.Spec != nil {
			t.Errorf("expected nil Spec when proto Spec is nil")
		}
	})
}

func TestEgressPolicyDataSource_Read_NotFound(t *testing.T) {
	t.Run("GRPCNotFound", func(t *testing.T) {
		ctx := context.Background()
		srv := testutil.NewMockServer()
		srv.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
			return nil, status.Error(codes.NotFound, "policy not found")
		}

		d, schemaResp := setupTestEgressPolicyDataSource(t, srv)
		cfg := network.EgressPolicyDataSourceModel{Tag: types.StringValue("missing")}
		cfgState := tfsdk.State{Schema: schemaResp.Schema}
		if diags := cfgState.Set(ctx, &cfg); diags.HasError() {
			t.Fatalf("set config failed: %v", diags)
		}

		resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
		d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: cfgState.Raw}}, resp)
		if !resp.Diagnostics.HasError() || resp.Diagnostics.Errors()[0].Summary() != "Egress Policy Not Found" {
			t.Fatalf("expected 'Egress Policy Not Found' diagnostic, got: %v", resp.Diagnostics)
		}
	})

	t.Run("NilPolicyInResponse", func(t *testing.T) {
		ctx := context.Background()
		srv := testutil.NewMockServer()
		srv.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
			return &networkv1beta.GetEgressPolicyResponse{Policy: nil}, nil
		}

		d, schemaResp := setupTestEgressPolicyDataSource(t, srv)
		cfg := network.EgressPolicyDataSourceModel{Tag: types.StringValue("missing")}
		cfgState := tfsdk.State{Schema: schemaResp.Schema}
		if diags := cfgState.Set(ctx, &cfg); diags.HasError() {
			t.Fatalf("set config failed: %v", diags)
		}

		resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
		d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: cfgState.Raw}}, resp)
		if !resp.Diagnostics.HasError() || resp.Diagnostics.Errors()[0].Summary() != "Egress Policy Not Found" {
			t.Fatalf("expected 'Egress Policy Not Found' diagnostic, got: %v", resp.Diagnostics)
		}
	})
}

func TestEgressPolicyDataSource_Read_GRPCErrors_And_Unconfigured(t *testing.T) {
	t.Run("Unconfigured", func(t *testing.T) {
		ctx := context.Background()
		d := network.NewEgressPolicyDataSource()
		var schemaResp datasource.SchemaResponse
		d.Schema(ctx, datasource.SchemaRequest{}, &schemaResp)

		cfg := network.EgressPolicyDataSourceModel{Tag: types.StringValue("prod")}
		cfgState := tfsdk.State{Schema: schemaResp.Schema}
		if diags := cfgState.Set(ctx, &cfg); diags.HasError() {
			t.Fatalf("set config failed: %v", diags)
		}

		resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
		d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: cfgState.Raw}}, resp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("expected error diagnostic when unconfigured")
		}
	})

	for _, code := range []codes.Code{codes.PermissionDenied, codes.Internal} {
		t.Run(code.String(), func(t *testing.T) {
			ctx := context.Background()
			srv := testutil.NewMockServer()
			srv.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
				return nil, status.Error(code, "failed with nsct_test_secret_123456")
			}

			d, schemaResp := setupTestEgressPolicyDataSource(t, srv)
			cfg := network.EgressPolicyDataSourceModel{Tag: types.StringValue("prod")}
			cfgState := tfsdk.State{Schema: schemaResp.Schema}
			if diags := cfgState.Set(ctx, &cfg); diags.HasError() {
				t.Fatalf("set config failed: %v", diags)
			}

			resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
			d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: cfgState.Raw}}, resp)
			if !resp.Diagnostics.HasError() {
				t.Fatalf("expected error diagnostic for %v", code)
			}
			if strings.Contains(resp.Diagnostics.Errors()[0].Detail(), "nsct_test_secret_123456") {
				t.Errorf("expected secret token to be redacted from diagnostic detail")
			}
		})
	}
}
