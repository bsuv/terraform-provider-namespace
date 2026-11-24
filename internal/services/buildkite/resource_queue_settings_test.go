package buildkite_test

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	buildkitepb "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/buildkite"
	iamv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/iam/v1beta"
	stdlib "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/stdlib"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	resSchema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/bsuv/terraform-provider-namespace/internal/services/buildkite"
	"github.com/bsuv/terraform-provider-namespace/internal/testutil"
)

func setupTestQueueSettingsResource(t *testing.T, srv *testutil.MockServer) (resource.Resource, resource.SchemaResponse) {
	t.Helper()
	cl := testutil.NewTestClient(t, srv)
	r := buildkite.NewQueueSettingsResource()

	ctx := context.Background()
	var schemaResp resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &schemaResp)
	if schemaResp.Diagnostics.HasError() {
		t.Fatalf("unexpected schema diagnostics: %v", schemaResp.Diagnostics)
	}

	var confResp resource.ConfigureResponse
	if confR, ok := r.(resource.ResourceWithConfigure); ok {
		confR.Configure(ctx, resource.ConfigureRequest{
			ProviderData: cl,
		}, &confResp)
		if confResp.Diagnostics.HasError() {
			t.Fatalf("unexpected configure diagnostics: %v", confResp.Diagnostics)
		}
	}

	return r, schemaResp
}

func modelToState(t *testing.T, ctx context.Context, sch resSchema.Schema, m *buildkite.QueueSettingsResourceModel) tfsdk.State {
	t.Helper()
	st := tfsdk.State{Schema: sch}
	if diags := st.Set(ctx, m); diags.HasError() {
		t.Fatalf("failed to set state: %v", diags)
	}
	return st
}

func emptyQueueSettingsModel(queueID string) buildkite.QueueSettingsResourceModel {
	return buildkite.QueueSettingsResourceModel{
		ID:                    types.StringValue(queueID),
		QueueID:               types.StringValue(queueID),
		Permissions:           types.ObjectNull(buildkite.PermissionsAttrTypes),
		EgressPolicyTag:       types.StringNull(),
		OpenTelemetrySettings: types.ObjectNull(buildkite.OpenTelemetrySettingsAttrTypes),
		CacheVolumeSettings:   types.ObjectNull(buildkite.CacheVolumeSettingsAttrTypes),
	}
}

func mustObj(t *testing.T, attrTypes map[string]attr.Type, vals map[string]attr.Value) types.Object {
	t.Helper()
	obj, diags := types.ObjectValue(attrTypes, vals)
	if diags.HasError() {
		t.Fatalf("ObjectValue failed: %v", diags)
	}
	return obj
}

func mustList(t *testing.T, elemType attr.Type, elems []attr.Value) types.List {
	t.Helper()
	l, diags := types.ListValue(elemType, elems)
	if diags.HasError() {
		t.Fatalf("ListValue failed: %v", diags)
	}
	return l
}

func mustMap(t *testing.T, elemType attr.Type, elems map[string]attr.Value) types.Map {
	t.Helper()
	m, diags := types.MapValue(elemType, elems)
	if diags.HasError() {
		t.Fatalf("MapValue failed: %v", diags)
	}
	return m
}

func TestQueueSettingsResource_Schema(t *testing.T) {
	ctx := context.Background()
	r := buildkite.NewQueueSettingsResource()

	var metaResp resource.MetadataResponse
	r.Metadata(ctx, resource.MetadataRequest{}, &metaResp)
	if metaResp.TypeName != "namespace_buildkite_queue_settings" {
		t.Fatalf("expected type name 'namespace_buildkite_queue_settings', got %q", metaResp.TypeName)
	}

	var schemaResp resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &schemaResp)
	if schemaResp.Diagnostics.HasError() {
		t.Fatalf("unexpected schema errors: %v", schemaResp.Diagnostics)
	}

	if !strings.Contains(strings.ToLower(schemaResp.Schema.Description), "reset") {
		t.Errorf("expected schema description to mention settings reset on destroy, got %q", schemaResp.Schema.Description)
	}

	attrs := schemaResp.Schema.Attributes
	for _, name := range []string{"id", "queue_id", "egress_policy_tag", "permissions", "open_telemetry_settings", "cache_volume_settings"} {
		if _, ok := attrs[name]; !ok {
			t.Errorf("missing expected attribute %q", name)
		}
	}

	idAttr := attrs["id"].(resSchema.StringAttribute)
	if !idAttr.IsComputed() || len(idAttr.PlanModifiers) == 0 {
		t.Errorf("expected id to be Computed with UseStateForUnknown plan modifier")
	}

	qidAttr := attrs["queue_id"].(resSchema.StringAttribute)
	if !qidAttr.IsRequired() || len(qidAttr.PlanModifiers) == 0 || len(qidAttr.Validators) == 0 {
		t.Errorf("expected queue_id to be Required with RequiresReplace and NonEmptyString validator")
	}

	permsAttr := attrs["permissions"].(resSchema.SingleNestedAttribute)
	permTypeAttr := permsAttr.Attributes["permissions_type"].(resSchema.StringAttribute)
	if !permTypeAttr.IsRequired() || len(permTypeAttr.Validators) == 0 {
		t.Errorf("expected permissions.permissions_type to be Required with OneOf validator")
	}
	wpAttr := permsAttr.Attributes["workload_permissions"].(resSchema.ListNestedAttribute)
	actionsAttr := wpAttr.NestedObject.Attributes["actions"].(resSchema.ListAttribute)
	if !actionsAttr.IsRequired() || len(actionsAttr.Validators) == 0 {
		t.Errorf("expected permissions.workload_permissions.actions to be Required with element validator")
	} else {
		for _, tc := range []struct {
			name    string
			elems   []attr.Value
			wantErr bool
		}{
			{"empty_string", []attr.Value{types.StringValue("")}, true},
			{"whitespace_string", []attr.Value{types.StringValue("   ")}, true},
			{"valid_and_unknown", []attr.Value{types.StringValue("read"), types.StringUnknown()}, false},
			{"empty_list", []attr.Value{}, false},
		} {
			var vResp validator.ListResponse
			actionsAttr.Validators[0].ValidateList(ctx, validator.ListRequest{
				Path:        path.Root("permissions").AtName("workload_permissions").AtListIndex(0).AtName("actions"),
				ConfigValue: mustList(t, types.StringType, tc.elems),
			}, &vResp)
			if vResp.Diagnostics.HasError() != tc.wantErr {
				t.Errorf("actions schema validator %s: wantErr=%v, got diags=%v", tc.name, tc.wantErr, vResp.Diagnostics)
			}
		}
	}

	otelAttr := attrs["open_telemetry_settings"].(resSchema.SingleNestedAttribute)
	protoAttr := otelAttr.Attributes["otlp_protocol"].(resSchema.StringAttribute)
	if !protoAttr.IsOptional() || !protoAttr.IsComputed() || protoAttr.Default == nil || len(protoAttr.Validators) == 0 {
		t.Errorf("expected otlp_protocol to be Optional+Computed with Default and OneOf validator")
	}

	headersAttr := otelAttr.Attributes["headers"].(resSchema.ListNestedAttribute)
	valAttr := headersAttr.NestedObject.Attributes["value"].(resSchema.StringAttribute)
	if !valAttr.IsSensitive() {
		t.Errorf("expected headers.value to be Sensitive")
	}
	vfAttr := headersAttr.NestedObject.Attributes["value_from"].(resSchema.SingleNestedAttribute)
	if !vfAttr.Attributes["static"].(resSchema.StringAttribute).IsSensitive() {
		t.Errorf("expected headers.value_from.static to be Sensitive")
	}
	if vfAttr.Attributes["from_secret_id"].(resSchema.StringAttribute).IsSensitive() {
		t.Errorf("expected headers.value_from.from_secret_id NOT to be Sensitive")
	}

	cvAttr := attrs["cache_volume_settings"].(resSchema.SingleNestedAttribute)
	commitAttr := cvAttr.Attributes["commit"].(resSchema.StringAttribute)
	if !commitAttr.IsRequired() || len(commitAttr.Validators) == 0 {
		t.Errorf("expected cache_volume_settings.commit to be Required with OneOf validator")
	}
}

func TestQueueSettingsResource_Configure_InvalidType(t *testing.T) {
	ctx := context.Background()
	r := buildkite.NewQueueSettingsResource()

	var confResp resource.ConfigureResponse
	r.(resource.ResourceWithConfigure).Configure(ctx, resource.ConfigureRequest{
		ProviderData: "invalid-type",
	}, &confResp)
	if !confResp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic for invalid configure provider data")
	}
}

func TestQueueSettingsResource_UnconfiguredClient(t *testing.T) {
	ctx := context.Background()
	r := buildkite.NewQueueSettingsResource()
	var schemaResp resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &schemaResp)

	m := emptyQueueSettingsModel("bkq_123")
	st := modelToState(t, ctx, schemaResp.Schema, &m)

	var createResp resource.CreateResponse
	r.Create(ctx, resource.CreateRequest{Plan: tfsdk.Plan{Schema: schemaResp.Schema, Raw: st.Raw}}, &createResp)
	if !createResp.Diagnostics.HasError() {
		t.Errorf("expected error diagnostic on unconfigured Create")
	}

	var readResp resource.ReadResponse
	r.Read(ctx, resource.ReadRequest{State: st}, &readResp)
	if !readResp.Diagnostics.HasError() {
		t.Errorf("expected error diagnostic on unconfigured Read")
	}

	var updateResp resource.UpdateResponse
	r.Update(ctx, resource.UpdateRequest{Plan: tfsdk.Plan{Schema: schemaResp.Schema, Raw: st.Raw}, State: st}, &updateResp)
	if !updateResp.Diagnostics.HasError() {
		t.Errorf("expected error diagnostic on unconfigured Update")
	}

	var delResp resource.DeleteResponse
	r.Delete(ctx, resource.DeleteRequest{State: st}, &delResp)
	if !delResp.Diagnostics.HasError() {
		t.Errorf("expected error diagnostic on unconfigured Delete")
	}

	var impResp resource.ImportStateResponse
	r.(resource.ResourceWithImportState).ImportState(ctx, resource.ImportStateRequest{ID: "bkq_123"}, &impResp)
	if !impResp.Diagnostics.HasError() {
		t.Errorf("expected error diagnostic on unconfigured ImportState")
	}
}

func TestQueueSettingsResource_ConfigValidators(t *testing.T) {
	ctx := context.Background()
	r := buildkite.NewQueueSettingsResource()
	var schemaResp resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &schemaResp)

	valR := r.(resource.ResourceWithConfigValidators)
	validators := valR.ConfigValidators(ctx)
	if len(validators) == 0 {
		t.Fatal("expected at least one config validator")
	}
	v := validators[0]

	validate := func(m buildkite.QueueSettingsResourceModel) resource.ValidateConfigResponse {
		st := modelToState(t, ctx, schemaResp.Schema, &m)
		var resp resource.ValidateConfigResponse
		v.ValidateResource(ctx, resource.ValidateConfigRequest{
			Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: st.Raw},
		}, &resp)
		return resp
	}

	wpElem := mustObj(t, buildkite.WorkloadPermissionAttrTypes, map[string]attr.Value{
		"resource_type": types.StringValue("vault/object"),
		"resource_id":   types.StringValue("sec_1"),
		"actions":       mustList(t, types.StringType, []attr.Value{types.StringValue("describe")}),
	})

	// 1. DEFAULT + non-empty workload_permissions -> error
	m1 := emptyQueueSettingsModel("bkq_1")
	m1.Permissions = mustObj(t, buildkite.PermissionsAttrTypes, map[string]attr.Value{
		"permissions_type":     types.StringValue("DEFAULT"),
		"workload_permissions": mustList(t, buildkite.WorkloadPermissionObjectType, []attr.Value{wpElem}),
	})
	if resp := validate(m1); !resp.Diagnostics.HasError() {
		t.Errorf("expected error for DEFAULT with non-empty workload_permissions")
	}

	// 2. DEFAULT + empty or null workload_permissions -> valid
	for _, wpVal := range []types.List{
		types.ListNull(buildkite.WorkloadPermissionObjectType),
		mustList(t, buildkite.WorkloadPermissionObjectType, []attr.Value{}),
	} {
		m := emptyQueueSettingsModel("bkq_1")
		m.Permissions = mustObj(t, buildkite.PermissionsAttrTypes, map[string]attr.Value{
			"permissions_type":     types.StringValue("DEFAULT"),
			"workload_permissions": wpVal,
		})
		if resp := validate(m); resp.Diagnostics.HasError() {
			t.Errorf("expected valid for DEFAULT with empty/null workload_permissions, got: %v", resp.Diagnostics)
		}
	}

	// 3. CUSTOM + workload_permissions (sec_1, "", null) and empty -> valid
	wpEmptyID := mustObj(t, buildkite.WorkloadPermissionAttrTypes, map[string]attr.Value{
		"resource_type": types.StringValue("instance"),
		"resource_id":   types.StringValue(""),
		"actions":       mustList(t, types.StringType, []attr.Value{types.StringValue("create")}),
	})
	wpNullID := mustObj(t, buildkite.WorkloadPermissionAttrTypes, map[string]attr.Value{
		"resource_type": types.StringValue("instance"),
		"resource_id":   types.StringNull(),
		"actions":       mustList(t, types.StringType, []attr.Value{types.StringValue("list")}),
	})
	m3 := emptyQueueSettingsModel("bkq_1")
	m3.Permissions = mustObj(t, buildkite.PermissionsAttrTypes, map[string]attr.Value{
		"permissions_type":     types.StringValue("CUSTOM"),
		"workload_permissions": mustList(t, buildkite.WorkloadPermissionObjectType, []attr.Value{wpElem, wpEmptyID, wpNullID}),
	})
	if resp := validate(m3); resp.Diagnostics.HasError() {
		t.Errorf("expected valid for CUSTOM with workload_permissions, got: %v", resp.Diagnostics)
	}

	// 4. Unknown permissions / permissions_type / workload_permissions -> valid
	for _, p := range []types.Object{
		types.ObjectUnknown(buildkite.PermissionsAttrTypes),
		mustObj(t, buildkite.PermissionsAttrTypes, map[string]attr.Value{
			"permissions_type":     types.StringUnknown(),
			"workload_permissions": mustList(t, buildkite.WorkloadPermissionObjectType, []attr.Value{wpElem}),
		}),
		mustObj(t, buildkite.PermissionsAttrTypes, map[string]attr.Value{
			"permissions_type":     types.StringValue("DEFAULT"),
			"workload_permissions": types.ListUnknown(buildkite.WorkloadPermissionObjectType),
		}),
	} {
		m := emptyQueueSettingsModel("bkq_1")
		m.Permissions = p
		if resp := validate(m); resp.Diagnostics.HasError() {
			t.Errorf("expected valid when permissions fields are unknown, got: %v", resp.Diagnostics)
		}
	}

	makeOTelWithHeader := func(hdr types.Object) types.Object {
		return mustObj(t, buildkite.OpenTelemetrySettingsAttrTypes, map[string]attr.Value{
			"otlp_endpoint":       types.StringValue("https://otel.example.com"),
			"otlp_protocol":       types.StringValue("OTLP_PROTOCOL_GRPC"),
			"resource_attributes": types.MapNull(types.StringType),
			"headers":             mustList(t, buildkite.HttpHeaderObjectType, []attr.Value{hdr}),
		})
	}

	// 5. Header with both value and value_from -> error
	m5 := emptyQueueSettingsModel("bkq_1")
	m5.OpenTelemetrySettings = makeOTelWithHeader(mustObj(t, buildkite.HttpHeaderAttrTypes, map[string]attr.Value{
		"name":  types.StringValue("Authorization"),
		"value": types.StringValue("abc"),
		"value_from": mustObj(t, buildkite.ResolvableValueAttrTypes, map[string]attr.Value{
			"static":         types.StringNull(),
			"from_secret_id": types.StringValue("sec_1"),
		}),
	}))
	if resp := validate(m5); !resp.Diagnostics.HasError() {
		t.Errorf("expected error when header sets both value and value_from")
	}

	// 6. Header with neither value nor value_from -> error
	m6 := emptyQueueSettingsModel("bkq_1")
	m6.OpenTelemetrySettings = makeOTelWithHeader(mustObj(t, buildkite.HttpHeaderAttrTypes, map[string]attr.Value{
		"name":       types.StringValue("Authorization"),
		"value":      types.StringNull(),
		"value_from": types.ObjectNull(buildkite.ResolvableValueAttrTypes),
	}))
	if resp := validate(m6); !resp.Diagnostics.HasError() {
		t.Errorf("expected error when header sets neither value nor value_from")
	}

	// 7. Header value_from with both static and from_secret_id -> error
	m7 := emptyQueueSettingsModel("bkq_1")
	m7.OpenTelemetrySettings = makeOTelWithHeader(mustObj(t, buildkite.HttpHeaderAttrTypes, map[string]attr.Value{
		"name":  types.StringValue("Authorization"),
		"value": types.StringNull(),
		"value_from": mustObj(t, buildkite.ResolvableValueAttrTypes, map[string]attr.Value{
			"static":         types.StringValue("abc"),
			"from_secret_id": types.StringValue("sec_1"),
		}),
	}))
	if resp := validate(m7); !resp.Diagnostics.HasError() {
		t.Errorf("expected error when value_from sets both static and from_secret_id")
	}

	// 8. Header value_from with neither static nor from_secret_id -> error
	m8 := emptyQueueSettingsModel("bkq_1")
	m8.OpenTelemetrySettings = makeOTelWithHeader(mustObj(t, buildkite.HttpHeaderAttrTypes, map[string]attr.Value{
		"name":  types.StringValue("Authorization"),
		"value": types.StringNull(),
		"value_from": mustObj(t, buildkite.ResolvableValueAttrTypes, map[string]attr.Value{
			"static":         types.StringNull(),
			"from_secret_id": types.StringNull(),
		}),
	}))
	if resp := validate(m8); !resp.Diagnostics.HasError() {
		t.Errorf("expected error when value_from sets neither static nor from_secret_id")
	}

	// 9. Unknown header values -> valid
	for _, hdr := range []types.Object{
		mustObj(t, buildkite.HttpHeaderAttrTypes, map[string]attr.Value{
			"name":       types.StringValue("Authorization"),
			"value":      types.StringUnknown(),
			"value_from": types.ObjectNull(buildkite.ResolvableValueAttrTypes),
		}),
		mustObj(t, buildkite.HttpHeaderAttrTypes, map[string]attr.Value{
			"name":       types.StringValue("Authorization"),
			"value":      types.StringNull(),
			"value_from": types.ObjectUnknown(buildkite.ResolvableValueAttrTypes),
		}),
		mustObj(t, buildkite.HttpHeaderAttrTypes, map[string]attr.Value{
			"name":  types.StringValue("Authorization"),
			"value": types.StringNull(),
			"value_from": mustObj(t, buildkite.ResolvableValueAttrTypes, map[string]attr.Value{
				"static":         types.StringNull(),
				"from_secret_id": types.StringUnknown(),
			}),
		}),
	} {
		m := emptyQueueSettingsModel("bkq_1")
		m.OpenTelemetrySettings = makeOTelWithHeader(hdr)
		if resp := validate(m); resp.Diagnostics.HasError() {
			t.Errorf("expected valid when header fields are unknown, got: %v", resp.Diagnostics)
		}
	}

	// 10. Header with value="abc" and value_from={from_secret_id=Unknown} -> error (both specified)
	m10 := emptyQueueSettingsModel("bkq_1")
	m10.OpenTelemetrySettings = makeOTelWithHeader(mustObj(t, buildkite.HttpHeaderAttrTypes, map[string]attr.Value{
		"name":  types.StringValue("Authorization"),
		"value": types.StringValue("abc"),
		"value_from": mustObj(t, buildkite.ResolvableValueAttrTypes, map[string]attr.Value{
			"static":         types.StringNull(),
			"from_secret_id": types.StringUnknown(),
		}),
	}))
	if resp := validate(m10); !resp.Diagnostics.HasError() {
		t.Errorf("expected error when both value and value_from object (even with unknown field) are set")
	}

	// 11. resource_attributes with null map value -> error
	m11 := emptyQueueSettingsModel("bkq_1")
	m11.OpenTelemetrySettings = mustObj(t, buildkite.OpenTelemetrySettingsAttrTypes, map[string]attr.Value{
		"otlp_endpoint": types.StringValue("https://otel.example.com"),
		"otlp_protocol": types.StringValue("OTLP_PROTOCOL_GRPC"),
		"resource_attributes": mustMap(t, types.StringType, map[string]attr.Value{
			"env":  types.StringValue("ci"),
			"team": types.StringNull(),
		}),
		"headers": types.ListNull(buildkite.HttpHeaderObjectType),
	})
	if resp := validate(m11); !resp.Diagnostics.HasError() {
		t.Errorf("expected error when resource_attributes contains a null map value")
	}

	// 12. resource_attributes with unknown map value -> valid
	m12 := emptyQueueSettingsModel("bkq_1")
	m12.OpenTelemetrySettings = mustObj(t, buildkite.OpenTelemetrySettingsAttrTypes, map[string]attr.Value{
		"otlp_endpoint": types.StringValue("https://otel.example.com"),
		"otlp_protocol": types.StringValue("OTLP_PROTOCOL_GRPC"),
		"resource_attributes": mustMap(t, types.StringType, map[string]attr.Value{
			"env":  types.StringValue("ci"),
			"team": types.StringUnknown(),
		}),
		"headers": types.ListNull(buildkite.HttpHeaderObjectType),
	})
	if resp := validate(m12); resp.Diagnostics.HasError() {
		t.Errorf("expected valid when resource_attributes contains an unknown map value, got: %v", resp.Diagnostics)
	}

	// 13. workload_permissions[*].actions with null list element -> error
	m13 := emptyQueueSettingsModel("bkq_1")
	m13.Permissions = mustObj(t, buildkite.PermissionsAttrTypes, map[string]attr.Value{
		"permissions_type": types.StringValue("CUSTOM"),
		"workload_permissions": mustList(t, buildkite.WorkloadPermissionObjectType, []attr.Value{
			mustObj(t, buildkite.WorkloadPermissionAttrTypes, map[string]attr.Value{
				"resource_type": types.StringValue("instance"),
				"resource_id":   types.StringNull(),
				"actions":       mustList(t, types.StringType, []attr.Value{types.StringValue("read"), types.StringNull()}),
			}),
		}),
	})
	if resp := validate(m13); !resp.Diagnostics.HasError() {
		t.Errorf("expected error when workload_permissions[*].actions contains a null element")
	}

	// 14. workload_permissions[*].actions with unknown list element -> valid
	m14 := emptyQueueSettingsModel("bkq_1")
	m14.Permissions = mustObj(t, buildkite.PermissionsAttrTypes, map[string]attr.Value{
		"permissions_type": types.StringValue("CUSTOM"),
		"workload_permissions": mustList(t, buildkite.WorkloadPermissionObjectType, []attr.Value{
			mustObj(t, buildkite.WorkloadPermissionAttrTypes, map[string]attr.Value{
				"resource_type": types.StringValue("instance"),
				"resource_id":   types.StringNull(),
				"actions":       mustList(t, types.StringType, []attr.Value{types.StringValue("read"), types.StringUnknown()}),
			}),
		}),
	})
	if resp := validate(m14); resp.Diagnostics.HasError() {
		t.Errorf("expected valid when workload_permissions[*].actions contains an unknown element, got: %v", resp.Diagnostics)
	}

	// 15. Null object entry inside workload_permissions or headers -> error
	m15a := emptyQueueSettingsModel("bkq_1")
	m15a.Permissions = mustObj(t, buildkite.PermissionsAttrTypes, map[string]attr.Value{
		"permissions_type":     types.StringValue("CUSTOM"),
		"workload_permissions": mustList(t, buildkite.WorkloadPermissionObjectType, []attr.Value{types.ObjectNull(buildkite.WorkloadPermissionAttrTypes)}),
	})
	if resp := validate(m15a); !resp.Diagnostics.HasError() {
		t.Errorf("expected error when workload_permissions contains a null entry")
	}

	m15b := emptyQueueSettingsModel("bkq_1")
	m15b.OpenTelemetrySettings = makeOTelWithHeader(types.ObjectNull(buildkite.HttpHeaderAttrTypes))
	if resp := validate(m15b); !resp.Diagnostics.HasError() {
		t.Errorf("expected error when headers contains a null entry")
	}
}

func TestQueueSettingsResource_Create_FullSettings(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	var currentSettings *buildkitepb.QueueSettings
	var getCalls, updateCalls atomic.Int32

	srv.Queue.GetQueueFunc = func(ctx context.Context, req *buildkitepb.GetQueueRequest) (*buildkitepb.QueueResponse, error) {
		getCalls.Add(1)
		return &buildkitepb.QueueResponse{
			Queue: &buildkitepb.BuildkiteQueue{
				Id:        req.GetQueueId(),
				QueueName: "default",
				Cluster:   "prod",
				Settings:  proto.Clone(currentSettings).(*buildkitepb.QueueSettings),
			},
		}, nil
	}

	var capturedUpdate *buildkitepb.UpdateQueueRequest
	srv.Queue.UpdateQueueFunc = func(ctx context.Context, req *buildkitepb.UpdateQueueRequest) (*buildkitepb.QueueResponse, error) {
		updateCalls.Add(1)
		capturedUpdate = proto.Clone(req).(*buildkitepb.UpdateQueueRequest)
		currentSettings = proto.Clone(req.GetSettings()).(*buildkitepb.QueueSettings)
		return &buildkitepb.QueueResponse{
			Queue: &buildkitepb.BuildkiteQueue{
				Id:       req.GetQueueId(),
				Settings: proto.Clone(currentSettings).(*buildkitepb.QueueSettings),
			},
		}, nil
	}

	r, schemaResp := setupTestQueueSettingsResource(t, srv)

	planModel := buildkite.QueueSettingsResourceModel{
		ID:              types.StringUnknown(),
		QueueID:         types.StringValue("bkq_123"),
		EgressPolicyTag: types.StringValue("restricted"),
		Permissions: mustObj(t, buildkite.PermissionsAttrTypes, map[string]attr.Value{
			"permissions_type": types.StringValue("CUSTOM"),
			"workload_permissions": mustList(t, buildkite.WorkloadPermissionObjectType, []attr.Value{
				mustObj(t, buildkite.WorkloadPermissionAttrTypes, map[string]attr.Value{
					"resource_type": types.StringValue("vault/object"),
					"resource_id":   types.StringValue("sec_1"),
					"actions":       mustList(t, types.StringType, []attr.Value{types.StringValue("describe")}),
				}),
			}),
		}),
		OpenTelemetrySettings: mustObj(t, buildkite.OpenTelemetrySettingsAttrTypes, map[string]attr.Value{
			"otlp_endpoint":       types.StringValue("https://otel.example.com:4318"),
			"otlp_protocol":       types.StringValue("OTLP_PROTOCOL_HTTP_PROTOBUF"),
			"resource_attributes": mustMap(t, types.StringType, map[string]attr.Value{"env": types.StringValue("ci")}),
			"headers": mustList(t, buildkite.HttpHeaderObjectType, []attr.Value{
				mustObj(t, buildkite.HttpHeaderAttrTypes, map[string]attr.Value{
					"name":  types.StringValue("Authorization"),
					"value": types.StringNull(),
					"value_from": mustObj(t, buildkite.ResolvableValueAttrTypes, map[string]attr.Value{
						"static":         types.StringNull(),
						"from_secret_id": types.StringValue("sec_otel"),
					}),
				}),
				mustObj(t, buildkite.HttpHeaderAttrTypes, map[string]attr.Value{
					"name":       types.StringValue("X-Plain"),
					"value":      types.StringValue("plain-val"),
					"value_from": types.ObjectNull(buildkite.ResolvableValueAttrTypes),
				}),
				mustObj(t, buildkite.HttpHeaderAttrTypes, map[string]attr.Value{
					"name":  types.StringValue("X-Static"),
					"value": types.StringNull(),
					"value_from": mustObj(t, buildkite.ResolvableValueAttrTypes, map[string]attr.Value{
						"static":         types.StringValue("static-val"),
						"from_secret_id": types.StringNull(),
					}),
				}),
			}),
		}),
		CacheVolumeSettings: mustObj(t, buildkite.CacheVolumeSettingsAttrTypes, map[string]attr.Value{
			"commit": types.StringValue("CACHE_VOLUME_COMMIT_NEVER"),
		}),
	}

	planState := modelToState(t, ctx, schemaResp.Schema, &planModel)
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	r.Create(ctx, resource.CreateRequest{
		Plan: tfsdk.Plan{Schema: schemaResp.Schema, Raw: planState.Raw},
	}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected create diagnostics: %v", resp.Diagnostics)
	}

	if getCalls.Load() != 2 || updateCalls.Load() != 1 {
		t.Errorf("expected 2 GetQueue calls (pre-check + read-back) and 1 UpdateQueue call, got get=%d update=%d", getCalls.Load(), updateCalls.Load())
	}

	if capturedUpdate.GetSettings().GetEgressPolicyTag() != "restricted" {
		t.Errorf("expected egress_policy_tag 'restricted' in UpdateQueue, got %q", capturedUpdate.GetSettings().GetEgressPolicyTag())
	}
	if capturedUpdate.GetSettings().GetOpenTelemetrySettings().GetOtlpProtocol() != buildkitepb.OpenTelemetrySettings_OTLP_PROTOCOL_HTTP_PROTOBUF {
		t.Errorf("expected HTTP_PROTOBUF protocol in UpdateQueue")
	}
	if capturedUpdate.GetSettings().GetCacheVolumeSettings().GetCommit() != buildkitepb.CacheVolumeSettings_CACHE_VOLUME_COMMIT_NEVER {
		t.Errorf("expected CACHE_VOLUME_COMMIT_NEVER in UpdateQueue")
	}

	var gotState buildkite.QueueSettingsResourceModel
	if diags := resp.State.Get(ctx, &gotState); diags.HasError() {
		t.Fatalf("state get failed: %v", diags)
	}
	if gotState.ID.ValueString() != "bkq_123" || gotState.QueueID.ValueString() != "bkq_123" {
		t.Errorf("expected ID/QueueID 'bkq_123', got ID=%q QueueID=%q", gotState.ID.ValueString(), gotState.QueueID.ValueString())
	}
	if gotState.EgressPolicyTag.ValueString() != "restricted" {
		t.Errorf("expected EgressPolicyTag 'restricted', got %q", gotState.EgressPolicyTag.ValueString())
	}
}

func TestQueueSettingsResource_Create_MinimalAndEmptyCollections(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	var currentSettings *buildkitepb.QueueSettings
	srv.Queue.GetQueueFunc = func(ctx context.Context, req *buildkitepb.GetQueueRequest) (*buildkitepb.QueueResponse, error) {
		return &buildkitepb.QueueResponse{
			Queue: &buildkitepb.BuildkiteQueue{
				Id:       req.GetQueueId(),
				Settings: proto.Clone(currentSettings).(*buildkitepb.QueueSettings),
			},
		}, nil
	}
	srv.Queue.UpdateQueueFunc = func(ctx context.Context, req *buildkitepb.UpdateQueueRequest) (*buildkitepb.QueueResponse, error) {
		currentSettings = proto.Clone(req.GetSettings()).(*buildkitepb.QueueSettings)
		// Simulate server normalizing unspecified protocol to GRPC
		if currentSettings.GetOpenTelemetrySettings() != nil && currentSettings.GetOpenTelemetrySettings().GetOtlpProtocol() == buildkitepb.OpenTelemetrySettings_OTLP_PROTOCOL_UNSPECIFIED {
			currentSettings.OpenTelemetrySettings.OtlpProtocol = buildkitepb.OpenTelemetrySettings_OTLP_PROTOCOL_GRPC
		}
		return &buildkitepb.QueueResponse{Queue: &buildkitepb.BuildkiteQueue{Id: req.GetQueueId(), Settings: currentSettings}}, nil
	}

	r, schemaResp := setupTestQueueSettingsResource(t, srv)

	planModel := buildkite.QueueSettingsResourceModel{
		ID:              types.StringUnknown(),
		QueueID:         types.StringValue("bkq_empty_cols"),
		EgressPolicyTag: types.StringNull(),
		Permissions: mustObj(t, buildkite.PermissionsAttrTypes, map[string]attr.Value{
			"permissions_type":     types.StringValue("CUSTOM"),
			"workload_permissions": mustList(t, buildkite.WorkloadPermissionObjectType, []attr.Value{}),
		}),
		OpenTelemetrySettings: mustObj(t, buildkite.OpenTelemetrySettingsAttrTypes, map[string]attr.Value{
			"otlp_endpoint":       types.StringValue("https://otel.example.com:4317"),
			"otlp_protocol":       types.StringValue("OTLP_PROTOCOL_GRPC"),
			"resource_attributes": mustMap(t, types.StringType, map[string]attr.Value{}),
			"headers":             mustList(t, buildkite.HttpHeaderObjectType, []attr.Value{}),
		}),
		CacheVolumeSettings: types.ObjectNull(buildkite.CacheVolumeSettingsAttrTypes),
	}

	planState := modelToState(t, ctx, schemaResp.Schema, &planModel)
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	r.Create(ctx, resource.CreateRequest{
		Plan: tfsdk.Plan{Schema: schemaResp.Schema, Raw: planState.Raw},
	}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected create diagnostics: %v", resp.Diagnostics)
	}

	var got buildkite.QueueSettingsResourceModel
	if diags := resp.State.Get(ctx, &got); diags.HasError() {
		t.Fatalf("state get failed: %v", diags)
	}

	var perms buildkite.PermissionsModel
	if diags := got.Permissions.As(ctx, &perms, basetypes.ObjectAsOptions{}); diags.HasError() {
		t.Fatalf("decode perms failed: %v", diags)
	}
	if perms.WorkloadPermissions.IsNull() || len(perms.WorkloadPermissions.Elements()) != 0 {
		t.Errorf("expected explicit empty workload_permissions to be preserved as non-null empty list")
	}

	var otel buildkite.OpenTelemetrySettingsModel
	if diags := got.OpenTelemetrySettings.As(ctx, &otel, basetypes.ObjectAsOptions{}); diags.HasError() {
		t.Fatalf("decode otel failed: %v", diags)
	}
	if otel.ResourceAttributes.IsNull() || len(otel.ResourceAttributes.Elements()) != 0 {
		t.Errorf("expected explicit empty resource_attributes to be preserved as non-null empty map")
	}
	if otel.Headers.IsNull() || len(otel.Headers.Elements()) != 0 {
		t.Errorf("expected explicit empty headers to be preserved as non-null empty list")
	}
	if otel.OtlpProtocol.ValueString() != "OTLP_PROTOCOL_GRPC" {
		t.Errorf("expected OTLP_PROTOCOL_GRPC, got %q", otel.OtlpProtocol.ValueString())
	}
}

func TestQueueSettingsResource_Create_Errors(t *testing.T) {
	t.Run("InitialGetQueueNotFound_DoesNotUpdate", func(t *testing.T) {
		ctx := context.Background()
		srv := testutil.NewMockServer()
		var updateCalled atomic.Int32

		srv.Queue.GetQueueFunc = func(ctx context.Context, req *buildkitepb.GetQueueRequest) (*buildkitepb.QueueResponse, error) {
			return nil, status.Error(codes.NotFound, "queue not found")
		}
		srv.Queue.UpdateQueueFunc = func(ctx context.Context, req *buildkitepb.UpdateQueueRequest) (*buildkitepb.QueueResponse, error) {
			updateCalled.Add(1)
			return nil, nil
		}

		r, schemaResp := setupTestQueueSettingsResource(t, srv)
		m := emptyQueueSettingsModel("bkq_missing")
		planState := modelToState(t, ctx, schemaResp.Schema, &m)

		resp := &resource.CreateResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
		r.Create(ctx, resource.CreateRequest{Plan: tfsdk.Plan{Schema: schemaResp.Schema, Raw: planState.Raw}}, resp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("expected error diagnostic when queue does not exist on Create")
		}
		if updateCalled.Load() != 0 {
			t.Errorf("UpdateQueue must NOT be called when initial GetQueue fails")
		}
	})

	t.Run("InitialGetQueuePermissionDenied_Redacted", func(t *testing.T) {
		ctx := context.Background()
		srv := testutil.NewMockServer()
		srv.Queue.GetQueueFunc = func(ctx context.Context, req *buildkitepb.GetQueueRequest) (*buildkitepb.QueueResponse, error) {
			return nil, status.Error(codes.PermissionDenied, "denied nsct_test_secret_123456")
		}

		r, schemaResp := setupTestQueueSettingsResource(t, srv)
		m := emptyQueueSettingsModel("bkq_1")
		planState := modelToState(t, ctx, schemaResp.Schema, &m)

		resp := &resource.CreateResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
		r.Create(ctx, resource.CreateRequest{Plan: tfsdk.Plan{Schema: schemaResp.Schema, Raw: planState.Raw}}, resp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("expected error diagnostic")
		}
		if strings.Contains(resp.Diagnostics.Errors()[0].Detail(), "nsct_test_secret_123456") {
			t.Errorf("expected secret to be redacted")
		}
	})

	t.Run("UpdateQueueFailure", func(t *testing.T) {
		ctx := context.Background()
		srv := testutil.NewMockServer()
		srv.Queue.GetQueueFunc = func(ctx context.Context, req *buildkitepb.GetQueueRequest) (*buildkitepb.QueueResponse, error) {
			return &buildkitepb.QueueResponse{Queue: &buildkitepb.BuildkiteQueue{Id: req.GetQueueId()}}, nil
		}
		srv.Queue.UpdateQueueFunc = func(ctx context.Context, req *buildkitepb.UpdateQueueRequest) (*buildkitepb.QueueResponse, error) {
			return nil, status.Error(codes.InvalidArgument, "bad settings")
		}

		r, schemaResp := setupTestQueueSettingsResource(t, srv)
		m := emptyQueueSettingsModel("bkq_1")
		planState := modelToState(t, ctx, schemaResp.Schema, &m)

		resp := &resource.CreateResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
		r.Create(ctx, resource.CreateRequest{Plan: tfsdk.Plan{Schema: schemaResp.Schema, Raw: planState.Raw}}, resp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("expected error diagnostic on UpdateQueue failure")
		}
	})

	t.Run("ReadBackNilQueue", func(t *testing.T) {
		ctx := context.Background()
		srv := testutil.NewMockServer()
		var getCount atomic.Int32
		srv.Queue.GetQueueFunc = func(ctx context.Context, req *buildkitepb.GetQueueRequest) (*buildkitepb.QueueResponse, error) {
			if getCount.Add(1) == 1 {
				return &buildkitepb.QueueResponse{Queue: &buildkitepb.BuildkiteQueue{Id: req.GetQueueId()}}, nil
			}
			return &buildkitepb.QueueResponse{Queue: nil}, nil
		}
		srv.Queue.UpdateQueueFunc = func(ctx context.Context, req *buildkitepb.UpdateQueueRequest) (*buildkitepb.QueueResponse, error) {
			return &buildkitepb.QueueResponse{Queue: &buildkitepb.BuildkiteQueue{Id: req.GetQueueId()}}, nil
		}

		r, schemaResp := setupTestQueueSettingsResource(t, srv)
		m := emptyQueueSettingsModel("bkq_1")
		planState := modelToState(t, ctx, schemaResp.Schema, &m)

		resp := &resource.CreateResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
		r.Create(ctx, resource.CreateRequest{Plan: tfsdk.Plan{Schema: schemaResp.Schema, Raw: planState.Raw}}, resp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("expected error diagnostic when read-back returns nil queue")
		}
	})
}

func TestQueueSettingsResource_Read_SuccessAndDrift(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	// 1. Server normalizes unset permissions to DEFAULT when state.Permissions is null -> stays null (no perpetual diff)
	srv.Queue.GetQueueFunc = func(ctx context.Context, req *buildkitepb.GetQueueRequest) (*buildkitepb.QueueResponse, error) {
		return &buildkitepb.QueueResponse{
			Queue: &buildkitepb.BuildkiteQueue{
				Id: req.GetQueueId(),
				Settings: &buildkitepb.QueueSettings{
					EgressPolicyTag: "restricted",
					Permissions: &buildkitepb.Permissions{
						PermissionsType: buildkitepb.PermissionsType_DEFAULT,
					},
				},
			},
		}, nil
	}

	r, schemaResp := setupTestQueueSettingsResource(t, srv)
	m := emptyQueueSettingsModel("bkq_1")
	m.EgressPolicyTag = types.StringValue("restricted")
	st := modelToState(t, ctx, schemaResp.Schema, &m)

	readResp := &resource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	r.Read(ctx, resource.ReadRequest{State: st}, readResp)
	if readResp.Diagnostics.HasError() {
		t.Fatalf("unexpected read diagnostics: %v", readResp.Diagnostics)
	}
	var got buildkite.QueueSettingsResourceModel
	if diags := readResp.State.Get(ctx, &got); diags.HasError() {
		t.Fatalf("state get failed: %v", diags)
	}
	if !got.Permissions.IsNull() {
		t.Errorf("expected Permissions to remain null to avoid perpetual diff on server DEFAULT normalization")
	}

	// 2. External settings clear sets attributes to null without removing resource
	srv.Queue.GetQueueFunc = func(ctx context.Context, req *buildkitepb.GetQueueRequest) (*buildkitepb.QueueResponse, error) {
		return &buildkitepb.QueueResponse{
			Queue: &buildkitepb.BuildkiteQueue{
				Id:       req.GetQueueId(),
				Settings: nil,
			},
		}, nil
	}
	readResp2 := &resource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	r.Read(ctx, resource.ReadRequest{State: readResp.State}, readResp2)
	if readResp2.Diagnostics.HasError() {
		t.Fatalf("unexpected read diagnostics: %v", readResp2.Diagnostics)
	}
	if readResp2.State.Raw.IsNull() {
		t.Fatalf("expected resource to remain in state with null settings on drift, not removed")
	}
	var got2 buildkite.QueueSettingsResourceModel
	if diags := readResp2.State.Get(ctx, &got2); diags.HasError() {
		t.Fatalf("state get failed: %v", diags)
	}
	if !got2.EgressPolicyTag.IsNull() {
		t.Errorf("expected EgressPolicyTag to be null after remote clear, got %q", got2.EgressPolicyTag.ValueString())
	}
}

func TestQueueSettingsResource_Read_NotFoundRemovesState(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()
	srv.Queue.GetQueueFunc = func(ctx context.Context, req *buildkitepb.GetQueueRequest) (*buildkitepb.QueueResponse, error) {
		return nil, status.Error(codes.NotFound, "queue removed")
	}

	r, schemaResp := setupTestQueueSettingsResource(t, srv)
	m := emptyQueueSettingsModel("bkq_gone")
	st := modelToState(t, ctx, schemaResp.Schema, &m)

	readResp := &resource.ReadResponse{State: st}
	r.Read(ctx, resource.ReadRequest{State: st}, readResp)
	if readResp.Diagnostics.HasError() {
		t.Fatalf("expected no error on NotFound during Read, got: %v", readResp.Diagnostics)
	}
	if !readResp.State.Raw.IsNull() {
		t.Errorf("expected state to be removed on NotFound")
	}
}

func TestQueueSettingsResource_Read_Error(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()
	srv.Queue.GetQueueFunc = func(ctx context.Context, req *buildkitepb.GetQueueRequest) (*buildkitepb.QueueResponse, error) {
		return nil, status.Error(codes.PermissionDenied, "permission denied")
	}

	r, schemaResp := setupTestQueueSettingsResource(t, srv)
	m := emptyQueueSettingsModel("bkq_1")
	st := modelToState(t, ctx, schemaResp.Schema, &m)

	readResp := &resource.ReadResponse{State: st}
	r.Read(ctx, resource.ReadRequest{State: st}, readResp)
	if !readResp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic on PermissionDenied during Read")
	}
}

func TestQueueSettingsResource_Update_SuccessAndClearOptional(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	currentSettings := &buildkitepb.QueueSettings{
		EgressPolicyTag: "old-policy",
		CacheVolumeSettings: &buildkitepb.CacheVolumeSettings{
			Commit: buildkitepb.CacheVolumeSettings_CACHE_VOLUME_COMMIT_NEVER,
		},
	}

	srv.Queue.UpdateQueueFunc = func(ctx context.Context, req *buildkitepb.UpdateQueueRequest) (*buildkitepb.QueueResponse, error) {
		currentSettings = proto.Clone(req.GetSettings()).(*buildkitepb.QueueSettings)
		return &buildkitepb.QueueResponse{
			Queue: &buildkitepb.BuildkiteQueue{Id: req.GetQueueId(), Settings: currentSettings},
		}, nil
	}
	srv.Queue.GetQueueFunc = func(ctx context.Context, req *buildkitepb.GetQueueRequest) (*buildkitepb.QueueResponse, error) {
		return &buildkitepb.QueueResponse{
			Queue: &buildkitepb.BuildkiteQueue{Id: req.GetQueueId(), Settings: currentSettings},
		}, nil
	}

	r, schemaResp := setupTestQueueSettingsResource(t, srv)

	oldModel := emptyQueueSettingsModel("bkq_1")
	oldModel.EgressPolicyTag = types.StringValue("old-policy")
	oldModel.CacheVolumeSettings = mustObj(t, buildkite.CacheVolumeSettingsAttrTypes, map[string]attr.Value{
		"commit": types.StringValue("CACHE_VOLUME_COMMIT_NEVER"),
	})

	newModel := emptyQueueSettingsModel("bkq_1")
	newModel.EgressPolicyTag = types.StringNull()
	newModel.CacheVolumeSettings = types.ObjectNull(buildkite.CacheVolumeSettingsAttrTypes)

	oldState := modelToState(t, ctx, schemaResp.Schema, &oldModel)
	newPlan := modelToState(t, ctx, schemaResp.Schema, &newModel)

	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	r.Update(ctx, resource.UpdateRequest{
		State: oldState,
		Plan:  tfsdk.Plan{Schema: schemaResp.Schema, Raw: newPlan.Raw},
	}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected update diagnostics: %v", resp.Diagnostics)
	}

	if currentSettings.GetEgressPolicyTag() != "" || currentSettings.GetCacheVolumeSettings() != nil {
		t.Errorf("expected cleared optional settings in UpdateQueue request, got %+v", currentSettings)
	}

	var got buildkite.QueueSettingsResourceModel
	if diags := resp.State.Get(ctx, &got); diags.HasError() {
		t.Fatalf("state get failed: %v", diags)
	}
	if !got.EgressPolicyTag.IsNull() || !got.CacheVolumeSettings.IsNull() {
		t.Errorf("expected cleared attributes to be null in state")
	}
}

func TestQueueSettingsResource_Update_Errors(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"NotFound", status.Error(codes.NotFound, "not found")},
		{"InvalidArgument", status.Error(codes.InvalidArgument, "invalid")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			srv := testutil.NewMockServer()
			srv.Queue.UpdateQueueFunc = func(ctx context.Context, req *buildkitepb.UpdateQueueRequest) (*buildkitepb.QueueResponse, error) {
				return nil, tc.err
			}

			r, schemaResp := setupTestQueueSettingsResource(t, srv)
			m := emptyQueueSettingsModel("bkq_1")
			st := modelToState(t, ctx, schemaResp.Schema, &m)

			resp := &resource.UpdateResponse{State: st}
			r.Update(ctx, resource.UpdateRequest{
				State: st,
				Plan:  tfsdk.Plan{Schema: schemaResp.Schema, Raw: st.Raw},
			}, resp)
			if !resp.Diagnostics.HasError() {
				t.Fatalf("expected error diagnostic on Update %s", tc.name)
			}
		})
	}
}

func TestQueueSettingsResource_ApplyTimeValidation_RejectsBeforeUpdateQueue(t *testing.T) {
	makeOTelHeaderModel := func(hdr types.Object) buildkite.QueueSettingsResourceModel {
		m := emptyQueueSettingsModel("bkq_1")
		m.OpenTelemetrySettings = mustObj(t, buildkite.OpenTelemetrySettingsAttrTypes, map[string]attr.Value{
			"otlp_endpoint":       types.StringValue("https://otel.example.com"),
			"otlp_protocol":       types.StringValue("OTLP_PROTOCOL_GRPC"),
			"resource_attributes": types.MapNull(types.StringType),
			"headers":             mustList(t, buildkite.HttpHeaderObjectType, []attr.Value{hdr}),
		})
		return m
	}

	testCases := []struct {
		name  string
		model func(t *testing.T) buildkite.QueueSettingsResourceModel
	}{
		{
			name: "NullResourceAttributeValue",
			model: func(t *testing.T) buildkite.QueueSettingsResourceModel {
				m := emptyQueueSettingsModel("bkq_1")
				m.OpenTelemetrySettings = mustObj(t, buildkite.OpenTelemetrySettingsAttrTypes, map[string]attr.Value{
					"otlp_endpoint": types.StringValue("https://otel.example.com"),
					"otlp_protocol": types.StringValue("OTLP_PROTOCOL_GRPC"),
					"resource_attributes": mustMap(t, types.StringType, map[string]attr.Value{
						"env":  types.StringValue("ci"),
						"team": types.StringNull(),
					}),
					"headers": types.ListNull(buildkite.HttpHeaderObjectType),
				})
				return m
			},
		},
		{
			name: "NullActionElement",
			model: func(t *testing.T) buildkite.QueueSettingsResourceModel {
				m := emptyQueueSettingsModel("bkq_1")
				m.Permissions = mustObj(t, buildkite.PermissionsAttrTypes, map[string]attr.Value{
					"permissions_type": types.StringValue("CUSTOM"),
					"workload_permissions": mustList(t, buildkite.WorkloadPermissionObjectType, []attr.Value{
						mustObj(t, buildkite.WorkloadPermissionAttrTypes, map[string]attr.Value{
							"resource_type": types.StringValue("instance"),
							"resource_id":   types.StringNull(),
							"actions":       mustList(t, types.StringType, []attr.Value{types.StringValue("read"), types.StringNull()}),
						}),
					}),
				})
				return m
			},
		},
		{
			name: "ConflictingHeaderValueAndValueFrom",
			model: func(t *testing.T) buildkite.QueueSettingsResourceModel {
				return makeOTelHeaderModel(mustObj(t, buildkite.HttpHeaderAttrTypes, map[string]attr.Value{
					"name":  types.StringValue("Authorization"),
					"value": types.StringValue("abc"),
					"value_from": mustObj(t, buildkite.ResolvableValueAttrTypes, map[string]attr.Value{
						"static":         types.StringNull(),
						"from_secret_id": types.StringValue("sec_1"),
					}),
				}))
			},
		},
		{
			name: "MissingHeaderValueAndValueFrom",
			model: func(t *testing.T) buildkite.QueueSettingsResourceModel {
				return makeOTelHeaderModel(mustObj(t, buildkite.HttpHeaderAttrTypes, map[string]attr.Value{
					"name":       types.StringValue("Authorization"),
					"value":      types.StringNull(),
					"value_from": types.ObjectNull(buildkite.ResolvableValueAttrTypes),
				}))
			},
		},
		{
			name: "ConflictingValueFromStaticAndSecret",
			model: func(t *testing.T) buildkite.QueueSettingsResourceModel {
				return makeOTelHeaderModel(mustObj(t, buildkite.HttpHeaderAttrTypes, map[string]attr.Value{
					"name":  types.StringValue("Authorization"),
					"value": types.StringNull(),
					"value_from": mustObj(t, buildkite.ResolvableValueAttrTypes, map[string]attr.Value{
						"static":         types.StringValue("abc"),
						"from_secret_id": types.StringValue("sec_1"),
					}),
				}))
			},
		},
		{
			name: "MissingValueFromSource",
			model: func(t *testing.T) buildkite.QueueSettingsResourceModel {
				return makeOTelHeaderModel(mustObj(t, buildkite.HttpHeaderAttrTypes, map[string]attr.Value{
					"name":  types.StringValue("Authorization"),
					"value": types.StringNull(),
					"value_from": mustObj(t, buildkite.ResolvableValueAttrTypes, map[string]attr.Value{
						"static":         types.StringNull(),
						"from_secret_id": types.StringNull(),
					}),
				}))
			},
		},
		{
			name: "NullWorkloadPermissionEntry",
			model: func(t *testing.T) buildkite.QueueSettingsResourceModel {
				m := emptyQueueSettingsModel("bkq_1")
				m.Permissions = mustObj(t, buildkite.PermissionsAttrTypes, map[string]attr.Value{
					"permissions_type":     types.StringValue("CUSTOM"),
					"workload_permissions": mustList(t, buildkite.WorkloadPermissionObjectType, []attr.Value{types.ObjectNull(buildkite.WorkloadPermissionAttrTypes)}),
				})
				return m
			},
		},
		{
			name: "NullHeaderEntry",
			model: func(t *testing.T) buildkite.QueueSettingsResourceModel {
				return makeOTelHeaderModel(types.ObjectNull(buildkite.HttpHeaderAttrTypes))
			},
		},
	}

	for _, tc := range testCases {
		t.Run("Create_"+tc.name, func(t *testing.T) {
			ctx := context.Background()
			srv := testutil.NewMockServer()
			var updateCalled atomic.Int32
			srv.Queue.GetQueueFunc = func(ctx context.Context, req *buildkitepb.GetQueueRequest) (*buildkitepb.QueueResponse, error) {
				return &buildkitepb.QueueResponse{Queue: &buildkitepb.BuildkiteQueue{Id: req.GetQueueId()}}, nil
			}
			srv.Queue.UpdateQueueFunc = func(ctx context.Context, req *buildkitepb.UpdateQueueRequest) (*buildkitepb.QueueResponse, error) {
				updateCalled.Add(1)
				return nil, nil
			}

			r, schemaResp := setupTestQueueSettingsResource(t, srv)
			m := tc.model(t)
			planState := modelToState(t, ctx, schemaResp.Schema, &m)

			resp := &resource.CreateResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
			r.Create(ctx, resource.CreateRequest{
				Plan: tfsdk.Plan{Schema: schemaResp.Schema, Raw: planState.Raw},
			}, resp)
			if !resp.Diagnostics.HasError() {
				t.Fatalf("expected error diagnostic on Create for %s", tc.name)
			}
			if updateCalled.Load() != 0 {
				t.Fatalf("UpdateQueue must NOT be called on Create for %s", tc.name)
			}
		})

		t.Run("Update_"+tc.name, func(t *testing.T) {
			ctx := context.Background()
			srv := testutil.NewMockServer()
			var updateCalled atomic.Int32
			srv.Queue.UpdateQueueFunc = func(ctx context.Context, req *buildkitepb.UpdateQueueRequest) (*buildkitepb.QueueResponse, error) {
				updateCalled.Add(1)
				return nil, nil
			}

			r, schemaResp := setupTestQueueSettingsResource(t, srv)
			cur := emptyQueueSettingsModel("bkq_1")
			curState := modelToState(t, ctx, schemaResp.Schema, &cur)
			m := tc.model(t)
			planState := modelToState(t, ctx, schemaResp.Schema, &m)

			resp := &resource.UpdateResponse{State: curState}
			r.Update(ctx, resource.UpdateRequest{
				State: curState,
				Plan:  tfsdk.Plan{Schema: schemaResp.Schema, Raw: planState.Raw},
			}, resp)
			if !resp.Diagnostics.HasError() {
				t.Fatalf("expected error diagnostic on Update for %s", tc.name)
			}
			if updateCalled.Load() != 0 {
				t.Fatalf("UpdateQueue must NOT be called on Update for %s", tc.name)
			}
		})
	}
}

func TestQueueSettingsResource_Delete_Success(t *testing.T) {
	for _, postSettings := range []*buildkitepb.QueueSettings{nil, {}} {
		ctx := context.Background()
		srv := testutil.NewMockServer()

		var getCalls, updateCalls atomic.Int32
		var capturedResetReq *buildkitepb.UpdateQueueRequest

		srv.Queue.GetQueueFunc = func(ctx context.Context, req *buildkitepb.GetQueueRequest) (*buildkitepb.QueueResponse, error) {
			n := getCalls.Add(1)
			if n == 1 {
				return &buildkitepb.QueueResponse{
					Queue: &buildkitepb.BuildkiteQueue{
						Id:       req.GetQueueId(),
						Settings: &buildkitepb.QueueSettings{EgressPolicyTag: "restricted"},
					},
				}, nil
			}
			return &buildkitepb.QueueResponse{
				Queue: &buildkitepb.BuildkiteQueue{
					Id:       req.GetQueueId(),
					Settings: postSettings,
				},
			}, nil
		}
		srv.Queue.UpdateQueueFunc = func(ctx context.Context, req *buildkitepb.UpdateQueueRequest) (*buildkitepb.QueueResponse, error) {
			updateCalls.Add(1)
			capturedResetReq = proto.Clone(req).(*buildkitepb.UpdateQueueRequest)
			return &buildkitepb.QueueResponse{
				Queue: &buildkitepb.BuildkiteQueue{Id: req.GetQueueId(), Settings: postSettings},
			}, nil
		}

		r, schemaResp := setupTestQueueSettingsResource(t, srv)
		m := emptyQueueSettingsModel("bkq_1")
		st := modelToState(t, ctx, schemaResp.Schema, &m)

		delResp := &resource.DeleteResponse{}
		r.Delete(ctx, resource.DeleteRequest{State: st}, delResp)
		if delResp.Diagnostics.HasError() {
			t.Fatalf("unexpected delete diagnostics: %v", delResp.Diagnostics)
		}

		if getCalls.Load() != 2 || updateCalls.Load() != 1 {
			t.Errorf("expected 2 GetQueue calls and 1 UpdateQueue call, got get=%d update=%d", getCalls.Load(), updateCalls.Load())
		}
		if capturedResetReq.GetSettings() == nil || !proto.Equal(capturedResetReq.GetSettings(), &buildkitepb.QueueSettings{}) {
			t.Errorf("expected non-nil empty &QueueSettings{} in reset request, got %+v", capturedResetReq.GetSettings())
		}
	}
}

func TestQueueSettingsResource_Delete_NotFound(t *testing.T) {
	t.Run("PreCheckNotFound", func(t *testing.T) {
		ctx := context.Background()
		srv := testutil.NewMockServer()
		var updateCalled atomic.Int32
		srv.Queue.GetQueueFunc = func(ctx context.Context, req *buildkitepb.GetQueueRequest) (*buildkitepb.QueueResponse, error) {
			return nil, status.Error(codes.NotFound, "gone")
		}
		srv.Queue.UpdateQueueFunc = func(ctx context.Context, req *buildkitepb.UpdateQueueRequest) (*buildkitepb.QueueResponse, error) {
			updateCalled.Add(1)
			return nil, nil
		}

		r, schemaResp := setupTestQueueSettingsResource(t, srv)
		m := emptyQueueSettingsModel("bkq_gone")
		st := modelToState(t, ctx, schemaResp.Schema, &m)

		delResp := &resource.DeleteResponse{}
		r.Delete(ctx, resource.DeleteRequest{State: st}, delResp)
		if delResp.Diagnostics.HasError() {
			t.Fatalf("expected no error on Delete pre-check NotFound, got: %v", delResp.Diagnostics)
		}
		if updateCalled.Load() != 0 {
			t.Errorf("expected UpdateQueue not to be called when pre-check returns NotFound")
		}
	})

	t.Run("UpdateNotFound", func(t *testing.T) {
		ctx := context.Background()
		srv := testutil.NewMockServer()
		srv.Queue.GetQueueFunc = func(ctx context.Context, req *buildkitepb.GetQueueRequest) (*buildkitepb.QueueResponse, error) {
			return &buildkitepb.QueueResponse{Queue: &buildkitepb.BuildkiteQueue{Id: req.GetQueueId()}}, nil
		}
		srv.Queue.UpdateQueueFunc = func(ctx context.Context, req *buildkitepb.UpdateQueueRequest) (*buildkitepb.QueueResponse, error) {
			return nil, status.Error(codes.NotFound, "gone concurrently")
		}

		r, schemaResp := setupTestQueueSettingsResource(t, srv)
		m := emptyQueueSettingsModel("bkq_gone")
		st := modelToState(t, ctx, schemaResp.Schema, &m)

		delResp := &resource.DeleteResponse{}
		r.Delete(ctx, resource.DeleteRequest{State: st}, delResp)
		if delResp.Diagnostics.HasError() {
			t.Fatalf("expected no error on UpdateQueue NotFound during Delete, got: %v", delResp.Diagnostics)
		}
	})
}

func TestQueueSettingsResource_Delete_ResetVerificationFailure(t *testing.T) {
	testCases := []struct {
		name     string
		residual *buildkitepb.QueueSettings
	}{
		{
			name:     "ResidualEgressPolicyTag",
			residual: &buildkitepb.QueueSettings{EgressPolicyTag: "still-here"},
		},
		{
			name: "ResidualCustomPermissions",
			residual: &buildkitepb.QueueSettings{
				Permissions: &buildkitepb.Permissions{PermissionsType: buildkitepb.PermissionsType_CUSTOM},
			},
		},
		{
			name: "ResidualDefaultPermissionsWithWorkloadPerms",
			residual: &buildkitepb.QueueSettings{
				Permissions: &buildkitepb.Permissions{
					PermissionsType:     buildkitepb.PermissionsType_DEFAULT,
					WorkloadPermissions: []*iamv1beta.Permission{{ResourceType: "instance", Actions: []string{"create"}}},
				},
			},
		},
		{
			name: "ResidualOtelProtocol",
			residual: &buildkitepb.QueueSettings{
				OpenTelemetrySettings: &buildkitepb.OpenTelemetrySettings{
					OtlpProtocol: buildkitepb.OpenTelemetrySettings_OTLP_PROTOCOL_GRPC,
				},
			},
		},
		{
			name: "ResidualCacheVolumeCommit",
			residual: &buildkitepb.QueueSettings{
				CacheVolumeSettings: &buildkitepb.CacheVolumeSettings{
					Commit: buildkitepb.CacheVolumeSettings_CACHE_VOLUME_COMMIT_DEFAULT,
				},
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			srv := testutil.NewMockServer()
			var getCount atomic.Int32

			srv.Queue.GetQueueFunc = func(ctx context.Context, req *buildkitepb.GetQueueRequest) (*buildkitepb.QueueResponse, error) {
				if getCount.Add(1) == 1 {
					return &buildkitepb.QueueResponse{Queue: &buildkitepb.BuildkiteQueue{Id: req.GetQueueId()}}, nil
				}
				return &buildkitepb.QueueResponse{
					Queue: &buildkitepb.BuildkiteQueue{Id: req.GetQueueId(), Settings: tc.residual},
				}, nil
			}
			srv.Queue.UpdateQueueFunc = func(ctx context.Context, req *buildkitepb.UpdateQueueRequest) (*buildkitepb.QueueResponse, error) {
				return &buildkitepb.QueueResponse{Queue: &buildkitepb.BuildkiteQueue{Id: req.GetQueueId()}}, nil
			}

			r, schemaResp := setupTestQueueSettingsResource(t, srv)
			m := emptyQueueSettingsModel("bkq_1")
			st := modelToState(t, ctx, schemaResp.Schema, &m)

			delResp := &resource.DeleteResponse{}
			r.Delete(ctx, resource.DeleteRequest{State: st}, delResp)
			if !delResp.Diagnostics.HasError() {
				t.Fatalf("expected reset verification failure diagnostic for %s", tc.name)
			}
			if delResp.Diagnostics.Errors()[0].Summary() != "Buildkite Queue Settings Reset Verification Failed" {
				t.Errorf("unexpected summary: %q", delResp.Diagnostics.Errors()[0].Summary())
			}
		})
	}
}

func TestQueueSettingsResource_ImportState_Success(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	srv.Queue.GetQueueFunc = func(ctx context.Context, req *buildkitepb.GetQueueRequest) (*buildkitepb.QueueResponse, error) {
		return &buildkitepb.QueueResponse{
			Queue: &buildkitepb.BuildkiteQueue{
				Id: req.GetQueueId(),
				Settings: &buildkitepb.QueueSettings{
					EgressPolicyTag: "restricted",
					Permissions: &buildkitepb.Permissions{
						PermissionsType: buildkitepb.PermissionsType_DEFAULT,
					},
					OpenTelemetrySettings: &buildkitepb.OpenTelemetrySettings{
						OtlpEndpoint: "https://otel.example.com",
						OtlpProtocol: buildkitepb.OpenTelemetrySettings_OTLP_PROTOCOL_UNSPECIFIED,
						Headers: []*stdlib.HttpHeader{
							{Name: "Authorization", ValueFrom: &stdlib.ResolvableValue{FromSecretId: "sec_1"}},
						},
					},
					CacheVolumeSettings: &buildkitepb.CacheVolumeSettings{
						Commit: buildkitepb.CacheVolumeSettings_CACHE_VOLUME_COMMIT_DEFAULT,
					},
				},
			},
		}, nil
	}

	r, schemaResp := setupTestQueueSettingsResource(t, srv)
	impResp := &resource.ImportStateResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	r.(resource.ResourceWithImportState).ImportState(ctx, resource.ImportStateRequest{ID: "bkq_import"}, impResp)
	if impResp.Diagnostics.HasError() {
		t.Fatalf("unexpected import diagnostics: %v", impResp.Diagnostics)
	}

	var got buildkite.QueueSettingsResourceModel
	if diags := impResp.State.Get(ctx, &got); diags.HasError() {
		t.Fatalf("state get failed: %v", diags)
	}
	if got.ID.ValueString() != "bkq_import" || got.QueueID.ValueString() != "bkq_import" {
		t.Errorf("expected ID/QueueID 'bkq_import', got ID=%q QueueID=%q", got.ID.ValueString(), got.QueueID.ValueString())
	}
	if got.Permissions.IsNull() {
		t.Errorf("expected imported DEFAULT permissions not to be null")
	}
	var otel buildkite.OpenTelemetrySettingsModel
	if diags := got.OpenTelemetrySettings.As(ctx, &otel, basetypes.ObjectAsOptions{}); diags.HasError() {
		t.Fatalf("decode otel failed: %v", diags)
	}
	if otel.OtlpProtocol.ValueString() != "OTLP_PROTOCOL_GRPC" {
		t.Errorf("expected OTLP_PROTOCOL_UNSPECIFIED to normalize to 'OTLP_PROTOCOL_GRPC' on import, got %q", otel.OtlpProtocol.ValueString())
	}
}

func TestQueueSettingsResource_ImportState_Errors(t *testing.T) {
	t.Run("EmptyID", func(t *testing.T) {
		ctx := context.Background()
		srv := testutil.NewMockServer()
		r, schemaResp := setupTestQueueSettingsResource(t, srv)

		impResp := &resource.ImportStateResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
		r.(resource.ResourceWithImportState).ImportState(ctx, resource.ImportStateRequest{ID: ""}, impResp)
		if !impResp.Diagnostics.HasError() || impResp.Diagnostics.Errors()[0].Summary() != "Invalid Import ID" {
			t.Fatalf("expected 'Invalid Import ID' diagnostic, got: %v", impResp.Diagnostics)
		}
	})

	t.Run("WhitespaceID", func(t *testing.T) {
		ctx := context.Background()
		srv := testutil.NewMockServer()
		var getCalled atomic.Int32
		srv.Queue.GetQueueFunc = func(ctx context.Context, req *buildkitepb.GetQueueRequest) (*buildkitepb.QueueResponse, error) {
			getCalled.Add(1)
			return nil, nil
		}
		r, schemaResp := setupTestQueueSettingsResource(t, srv)

		impResp := &resource.ImportStateResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
		r.(resource.ResourceWithImportState).ImportState(ctx, resource.ImportStateRequest{ID: "   "}, impResp)
		if !impResp.Diagnostics.HasError() || impResp.Diagnostics.Errors()[0].Summary() != "Invalid Import ID" {
			t.Fatalf("expected 'Invalid Import ID' diagnostic for whitespace ID, got: %v", impResp.Diagnostics)
		}
		if getCalled.Load() != 0 {
			t.Errorf("expected GetQueue not to be called for whitespace-only import ID")
		}
	})

	t.Run("NotFound", func(t *testing.T) {
		ctx := context.Background()
		srv := testutil.NewMockServer()
		srv.Queue.GetQueueFunc = func(ctx context.Context, req *buildkitepb.GetQueueRequest) (*buildkitepb.QueueResponse, error) {
			return nil, status.Error(codes.NotFound, "missing")
		}
		r, schemaResp := setupTestQueueSettingsResource(t, srv)

		impResp := &resource.ImportStateResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
		r.(resource.ResourceWithImportState).ImportState(ctx, resource.ImportStateRequest{ID: "bkq_missing"}, impResp)
		if !impResp.Diagnostics.HasError() || impResp.Diagnostics.Errors()[0].Summary() != "Resource Not Found" {
			t.Fatalf("expected 'Resource Not Found' diagnostic, got: %v", impResp.Diagnostics)
		}
	})

	t.Run("Unauthenticated_Redacted", func(t *testing.T) {
		ctx := context.Background()
		srv := testutil.NewMockServer()
		srv.Queue.GetQueueFunc = func(ctx context.Context, req *buildkitepb.GetQueueRequest) (*buildkitepb.QueueResponse, error) {
			return nil, status.Error(codes.Unauthenticated, "invalid Bearer abcdefghijklmnopqrstuvwxyz")
		}
		r, schemaResp := setupTestQueueSettingsResource(t, srv)

		impResp := &resource.ImportStateResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
		r.(resource.ResourceWithImportState).ImportState(ctx, resource.ImportStateRequest{ID: "bkq_1"}, impResp)
		if !impResp.Diagnostics.HasError() {
			t.Fatal("expected error diagnostic on Unauthenticated")
		}
		if strings.Contains(impResp.Diagnostics.Errors()[0].Detail(), "abcdefghijklmnopqrstuvwxyz") {
			t.Errorf("expected bearer token to be redacted in diagnostic detail")
		}
	})
}

func TestQueueSettingsResource_SecretRedactionInErrors(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()
	srv.Queue.GetQueueFunc = func(ctx context.Context, req *buildkitepb.GetQueueRequest) (*buildkitepb.QueueResponse, error) {
		return nil, status.Error(codes.Internal, "upstream failed with token nsct_test_secret_123456 and Bearer abcdefghijklmnopqrstuvwxyz")
	}

	r, schemaResp := setupTestQueueSettingsResource(t, srv)
	m := emptyQueueSettingsModel("bkq_1")
	st := modelToState(t, ctx, schemaResp.Schema, &m)

	resp := &resource.ReadResponse{State: st}
	r.Read(ctx, resource.ReadRequest{State: st}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic")
	}
	detail := resp.Diagnostics.Errors()[0].Detail()
	if strings.Contains(detail, "nsct_test_secret_123456") || strings.Contains(detail, "abcdefghijklmnopqrstuvwxyz") {
		t.Errorf("expected secrets to be redacted, got detail: %s", detail)
	}
}
