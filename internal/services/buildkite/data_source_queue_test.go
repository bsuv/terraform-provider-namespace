package buildkite_test

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	buildkitepb "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/buildkite"
	iamv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/iam/v1beta"
	stdlib "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/stdlib"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	dsschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/bsuv/terraform-provider-namespace/internal/services/buildkite"
	"github.com/bsuv/terraform-provider-namespace/internal/testutil"
)

func setupTestQueueDataSource(t *testing.T, srv *testutil.MockServer) (datasource.DataSource, datasource.SchemaResponse) {
	t.Helper()
	cl := testutil.NewTestClient(t, srv)
	d := buildkite.NewQueueDataSource()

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

func TestQueueDataSource_Schema(t *testing.T) {
	ctx := context.Background()
	d := buildkite.NewQueueDataSource()

	var metaResp datasource.MetadataResponse
	d.Metadata(ctx, datasource.MetadataRequest{}, &metaResp)
	if metaResp.TypeName != "namespace_buildkite_queue" {
		t.Fatalf("expected type name 'namespace_buildkite_queue', got %q", metaResp.TypeName)
	}

	var schemaResp datasource.SchemaResponse
	d.Schema(ctx, datasource.SchemaRequest{}, &schemaResp)
	if schemaResp.Diagnostics.HasError() {
		t.Fatalf("unexpected schema errors: %v", schemaResp.Diagnostics)
	}

	attrs := schemaResp.Schema.Attributes
	for _, name := range []string{"id", "queue_id", "queue_name", "cluster", "organization", "settings"} {
		if _, ok := attrs[name]; !ok {
			t.Errorf("missing expected attribute %q", name)
		}
	}

	qIDAttr, ok := attrs["queue_id"].(dsschema.StringAttribute)
	if !ok || !qIDAttr.IsRequired() {
		t.Errorf("expected queue_id to be Required StringAttribute")
	}

	settingsAttr := attrs["settings"].(dsschema.SingleNestedAttribute)
	otelAttr := settingsAttr.Attributes["open_telemetry_settings"].(dsschema.SingleNestedAttribute)
	headersAttr := otelAttr.Attributes["headers"].(dsschema.ListNestedAttribute)

	hdrVal := headersAttr.NestedObject.Attributes["value"].(dsschema.StringAttribute)
	if !hdrVal.IsSensitive() {
		t.Errorf("expected open_telemetry_settings.headers.value to be Sensitive")
	}

	vfAttr := headersAttr.NestedObject.Attributes["value_from"].(dsschema.SingleNestedAttribute)
	vfStatic := vfAttr.Attributes["static"].(dsschema.StringAttribute)
	if !vfStatic.IsSensitive() {
		t.Errorf("expected open_telemetry_settings.headers.value_from.static to be Sensitive")
	}
	vfSecret := vfAttr.Attributes["from_secret_id"].(dsschema.StringAttribute)
	if vfSecret.IsSensitive() {
		t.Errorf("expected open_telemetry_settings.headers.value_from.from_secret_id NOT to be Sensitive")
	}
}

func TestQueueDataSource_Configure_InvalidType(t *testing.T) {
	ctx := context.Background()
	d := buildkite.NewQueueDataSource()

	var confResp datasource.ConfigureResponse
	d.(datasource.DataSourceWithConfigure).Configure(ctx, datasource.ConfigureRequest{
		ProviderData: "invalid-type",
	}, &confResp)
	if !confResp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic for invalid configure provider data")
	}
}

func TestQueueDataSource_UnconfiguredClient(t *testing.T) {
	ctx := context.Background()
	d := buildkite.NewQueueDataSource()

	var schemaResp datasource.SchemaResponse
	d.Schema(ctx, datasource.SchemaRequest{}, &schemaResp)

	cfg := buildkite.QueueDataSourceModel{
		ID:           types.StringNull(),
		QueueID:      types.StringValue("bkq_123"),
		QueueName:    types.StringNull(),
		Cluster:      types.StringNull(),
		Organization: types.ObjectNull(buildkite.OrganizationAttrTypes),
		Settings:     types.ObjectNull(buildkite.QueueSettingsDataAttrTypes),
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

func TestQueueDataSource_Read_Success(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	srv.Queue.GetQueueFunc = func(ctx context.Context, req *buildkitepb.GetQueueRequest) (*buildkitepb.QueueResponse, error) {
		if req.GetQueueId() != "bkq_123" {
			return nil, status.Errorf(codes.NotFound, "queue %q not found", req.GetQueueId())
		}
		return &buildkitepb.QueueResponse{
			Queue: &buildkitepb.BuildkiteQueue{
				Id:        "bkq_123",
				QueueName: "default",
				Cluster:   "prod-cluster",
				Organization: &buildkitepb.Organization{
					OrgSlug: "acme-org",
					OrgUuid: "uuid-acme-1",
				},
				Settings: &buildkitepb.QueueSettings{
					EgressPolicyTag: "restricted",
					Permissions: &buildkitepb.Permissions{
						PermissionsType: buildkitepb.PermissionsType_CUSTOM,
						WorkloadPermissions: []*iamv1beta.Permission{
							{
								ResourceType: "vault/object",
								ResourceId:   "sec_1",
								Actions:      []string{"describe"},
							},
						},
					},
					OpenTelemetrySettings: &buildkitepb.OpenTelemetrySettings{
						OtlpEndpoint:       "https://otel.example.com:4317",
						OtlpProtocol:       buildkitepb.OpenTelemetrySettings_OTLP_PROTOCOL_HTTP_PROTOBUF,
						ResourceAttributes: map[string]string{"env": "prod"},
						Headers: []*stdlib.HttpHeader{
							{Name: "X-Plain", Value: "plain-header-secret"},
							{
								Name:      "Authorization",
								ValueFrom: &stdlib.ResolvableValue{FromSecretId: "sec_auth"},
							},
							{
								Name:      "X-Static",
								ValueFrom: &stdlib.ResolvableValue{Static: "static-header-secret"},
							},
						},
					},
					CacheVolumeSettings: &buildkitepb.CacheVolumeSettings{
						Commit: buildkitepb.CacheVolumeSettings_CACHE_VOLUME_COMMIT_NEVER,
					},
				},
			},
		}, nil
	}

	d, schemaResp := setupTestQueueDataSource(t, srv)

	cfg := buildkite.QueueDataSourceModel{
		ID:           types.StringNull(),
		QueueID:      types.StringValue("bkq_123"),
		QueueName:    types.StringNull(),
		Cluster:      types.StringNull(),
		Organization: types.ObjectNull(buildkite.OrganizationAttrTypes),
		Settings:     types.ObjectNull(buildkite.QueueSettingsDataAttrTypes),
	}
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

	var state buildkite.QueueDataSourceModel
	if diags := resp.State.Get(ctx, &state); diags.HasError() {
		t.Fatalf("unexpected state get diagnostics: %v", diags)
	}

	if state.ID.ValueString() != "bkq_123" || state.QueueID.ValueString() != "bkq_123" {
		t.Errorf("expected ID and QueueID 'bkq_123', got ID=%q QueueID=%q", state.ID.ValueString(), state.QueueID.ValueString())
	}
	if state.QueueName.ValueString() != "default" {
		t.Errorf("expected QueueName 'default', got %q", state.QueueName.ValueString())
	}
	if state.Cluster.ValueString() != "prod-cluster" {
		t.Errorf("expected Cluster 'prod-cluster', got %q", state.Cluster.ValueString())
	}

	var org buildkite.OrganizationModel
	if diags := state.Organization.As(ctx, &org, struct{ UnhandledNullAsEmpty, UnhandledUnknownAsEmpty bool }{}); diags.HasError() {
		t.Fatalf("failed to decode organization: %v", diags)
	}
	if org.OrgSlug.ValueString() != "acme-org" || org.OrgUUID.ValueString() != "uuid-acme-1" {
		t.Errorf("unexpected org: %+v", org)
	}

	var settings buildkite.QueueSettingsModel
	if diags := state.Settings.As(ctx, &settings, struct{ UnhandledNullAsEmpty, UnhandledUnknownAsEmpty bool }{}); diags.HasError() {
		t.Fatalf("failed to decode settings: %v", diags)
	}
	if settings.EgressPolicyTag.ValueString() != "restricted" {
		t.Errorf("expected egress_policy_tag 'restricted', got %q", settings.EgressPolicyTag.ValueString())
	}

	var otel buildkite.OpenTelemetrySettingsModel
	if diags := settings.OpenTelemetrySettings.As(ctx, &otel, struct{ UnhandledNullAsEmpty, UnhandledUnknownAsEmpty bool }{}); diags.HasError() {
		t.Fatalf("failed to decode otel: %v", diags)
	}
	if otel.OtlpProtocol.ValueString() != "OTLP_PROTOCOL_HTTP_PROTOBUF" {
		t.Errorf("expected OTLP_PROTOCOL_HTTP_PROTOBUF, got %q", otel.OtlpProtocol.ValueString())
	}
	var hdrs []buildkite.HttpHeaderModel
	if diags := otel.Headers.ElementsAs(ctx, &hdrs, false); diags.HasError() {
		t.Fatalf("failed to decode headers: %v", diags)
	}
	if len(hdrs) != 3 {
		t.Fatalf("expected 3 headers, got %d", len(hdrs))
	}
	if hdrs[0].Value.ValueString() != "plain-header-secret" || !hdrs[0].ValueFrom.IsNull() {
		t.Errorf("unexpected header 0: %+v", hdrs[0])
	}
	var rv1 buildkite.ResolvableValueModel
	if diags := hdrs[1].ValueFrom.As(ctx, &rv1, struct{ UnhandledNullAsEmpty, UnhandledUnknownAsEmpty bool }{}); diags.HasError() {
		t.Fatalf("failed to decode header 1 value_from: %v", diags)
	}
	if rv1.FromSecretId.ValueString() != "sec_auth" || !rv1.Static.IsNull() {
		t.Errorf("unexpected header 1 value_from: %+v", rv1)
	}
}

func TestQueueDataSource_Read_NilOrganizationAndNilSettings(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	srv.Queue.GetQueueFunc = func(ctx context.Context, req *buildkitepb.GetQueueRequest) (*buildkitepb.QueueResponse, error) {
		return &buildkitepb.QueueResponse{
			Queue: &buildkitepb.BuildkiteQueue{
				Id:        "bkq_empty",
				QueueName: "minimal",
				Cluster:   "",
			},
		}, nil
	}

	d, schemaResp := setupTestQueueDataSource(t, srv)

	cfg := buildkite.QueueDataSourceModel{
		ID:           types.StringNull(),
		QueueID:      types.StringValue("bkq_empty"),
		QueueName:    types.StringNull(),
		Cluster:      types.StringNull(),
		Organization: types.ObjectNull(buildkite.OrganizationAttrTypes),
		Settings:     types.ObjectNull(buildkite.QueueSettingsDataAttrTypes),
	}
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

	var state buildkite.QueueDataSourceModel
	if diags := resp.State.Get(ctx, &state); diags.HasError() {
		t.Fatalf("unexpected state get diagnostics: %v", diags)
	}

	if !state.Organization.IsNull() {
		t.Errorf("expected Organization to be null when nil in proto")
	}
	if !state.Settings.IsNull() {
		t.Errorf("expected Settings to be null when nil in proto")
	}
	if !state.Cluster.IsNull() {
		t.Errorf("expected empty Cluster to be StringNull")
	}
}

func TestQueueDataSource_Read_DeferralUnknownQueueID(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	var called atomic.Int32
	srv.Queue.GetQueueFunc = func(ctx context.Context, req *buildkitepb.GetQueueRequest) (*buildkitepb.QueueResponse, error) {
		called.Add(1)
		return nil, status.Error(codes.Internal, "should not be called")
	}

	d, schemaResp := setupTestQueueDataSource(t, srv)

	cfg := buildkite.QueueDataSourceModel{
		ID:           types.StringNull(),
		QueueID:      types.StringUnknown(),
		QueueName:    types.StringNull(),
		Cluster:      types.StringNull(),
		Organization: types.ObjectNull(buildkite.OrganizationAttrTypes),
		Settings:     types.ObjectNull(buildkite.QueueSettingsDataAttrTypes),
	}
	cfgState := tfsdk.State{Schema: schemaResp.Schema}
	if diags := cfgState.Set(ctx, &cfg); diags.HasError() {
		t.Fatalf("failed to set config state: %v", diags)
	}

	// 1. DeferralAllowed: true -> resp.Deferred set, 0 RPC calls.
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

	// 2. DeferralAllowed: false -> error diagnostic, 0 RPC calls.
	respErr := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	d.Read(ctx, datasource.ReadRequest{
		Config:             tfsdk.Config{Schema: schemaResp.Schema, Raw: cfgState.Raw},
		ClientCapabilities: datasource.ReadClientCapabilities{DeferralAllowed: false},
	}, respErr)
	if !respErr.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic when DeferralAllowed is false")
	}
	if respErr.Diagnostics.Errors()[0].Summary() != "Unknown Data Source Configuration" {
		t.Errorf("expected 'Unknown Data Source Configuration' summary, got %q", respErr.Diagnostics.Errors()[0].Summary())
	}
	if called.Load() != 0 {
		t.Errorf("expected 0 RPC calls when queue_id is unknown, got %d", called.Load())
	}
}

func TestQueueDataSource_Read_NotFound(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	srv.Queue.GetQueueFunc = func(ctx context.Context, req *buildkitepb.GetQueueRequest) (*buildkitepb.QueueResponse, error) {
		return nil, status.Error(codes.NotFound, "queue does not exist")
	}

	d, schemaResp := setupTestQueueDataSource(t, srv)

	cfg := buildkite.QueueDataSourceModel{
		ID:           types.StringNull(),
		QueueID:      types.StringValue("bkq_missing"),
		QueueName:    types.StringNull(),
		Cluster:      types.StringNull(),
		Organization: types.ObjectNull(buildkite.OrganizationAttrTypes),
		Settings:     types.ObjectNull(buildkite.QueueSettingsDataAttrTypes),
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
		t.Fatal("expected error diagnostic on NotFound")
	}
	if resp.Diagnostics.Errors()[0].Summary() != "Buildkite Queue Not Found" {
		t.Errorf("expected 'Buildkite Queue Not Found', got %q", resp.Diagnostics.Errors()[0].Summary())
	}
}

func TestQueueDataSource_Read_Errors(t *testing.T) {
	testCases := []struct {
		name string
		fn   func(ctx context.Context, req *buildkitepb.GetQueueRequest) (*buildkitepb.QueueResponse, error)
	}{
		{
			name: "NilQueueInResponse",
			fn: func(ctx context.Context, req *buildkitepb.GetQueueRequest) (*buildkitepb.QueueResponse, error) {
				return &buildkitepb.QueueResponse{Queue: nil}, nil
			},
		},
		{
			name: "PermissionDenied",
			fn: func(ctx context.Context, req *buildkitepb.GetQueueRequest) (*buildkitepb.QueueResponse, error) {
				return nil, status.Error(codes.PermissionDenied, "denied with nsct_test_secret_123456")
			},
		},
		{
			name: "Internal",
			fn: func(ctx context.Context, req *buildkitepb.GetQueueRequest) (*buildkitepb.QueueResponse, error) {
				return nil, status.Error(codes.Internal, "internal failure")
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			srv := testutil.NewMockServer()
			srv.Queue.GetQueueFunc = tc.fn

			d, schemaResp := setupTestQueueDataSource(t, srv)

			raw := tftypes.NewValue(schemaResp.Schema.Type().TerraformType(ctx), map[string]tftypes.Value{
				"id":           tftypes.NewValue(tftypes.String, nil),
				"queue_id":     tftypes.NewValue(tftypes.String, "bkq_err"),
				"queue_name":   tftypes.NewValue(tftypes.String, nil),
				"cluster":      tftypes.NewValue(tftypes.String, nil),
				"organization": tftypes.NewValue(buildkite.OrganizationObjectType.TerraformType(ctx), nil),
				"settings":     tftypes.NewValue(buildkite.QueueSettingsDataObjectType.TerraformType(ctx), nil),
			})

			resp := &datasource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
			d.Read(ctx, datasource.ReadRequest{
				Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: raw},
			}, resp)
			if !resp.Diagnostics.HasError() {
				t.Fatalf("expected error diagnostic for %s", tc.name)
			}
			for _, dErr := range resp.Diagnostics.Errors() {
				if strings.Contains(dErr.Detail(), "nsct_test_secret_123456") {
					t.Errorf("secret token was not redacted from error detail: %s", dErr.Detail())
				}
			}
		})
	}
}
