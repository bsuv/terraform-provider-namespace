package vault_test

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	vaultv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/vault/v1beta"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/bsuv/terraform-provider-namespace/internal/services/vault"
	"github.com/bsuv/terraform-provider-namespace/internal/testutil"
)

func setupTestSecretResource(t *testing.T, srv *testutil.MockServer) (resource.Resource, resource.SchemaResponse) {
	t.Helper()
	cl := testutil.NewTestClient(t, srv)
	r := vault.NewSecretResource()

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

func secretStateFromModel(t *testing.T, ctx context.Context, sch rschema.Schema, model vault.SecretResourceModel) tfsdk.State {
	t.Helper()
	st := tfsdk.State{Schema: sch}
	if diags := st.Set(ctx, &model); diags.HasError() {
		t.Fatalf("failed to set model into tfsdk.State: %v", diags)
	}
	return st
}

func TestSecretResource_Schema(t *testing.T) {
	ctx := context.Background()
	r := vault.NewSecretResource()

	var metaResp resource.MetadataResponse
	r.Metadata(ctx, resource.MetadataRequest{}, &metaResp)
	if metaResp.TypeName != "namespace_vault_secret" {
		t.Fatalf("expected type name 'namespace_vault_secret', got %q", metaResp.TypeName)
	}

	var schemaResp resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &schemaResp)
	if schemaResp.Diagnostics.HasError() {
		t.Fatalf("unexpected schema diagnostics: %v", schemaResp.Diagnostics)
	}

	attrs := schemaResp.Schema.Attributes
	for _, name := range []string{"id", "object_id", "value_wo", "value_wo_version", "description", "revealable", "labels", "version", "created_at"} {
		if _, ok := attrs[name]; !ok {
			t.Fatalf("missing expected attribute %q", name)
		}
	}

	valWO, ok := attrs["value_wo"].(rschema.StringAttribute)
	if !ok {
		t.Fatalf("expected value_wo to be StringAttribute, got %T", attrs["value_wo"])
	}
	if !valWO.IsWriteOnly() || !valWO.IsSensitive() || !valWO.IsOptional() || valWO.IsComputed() {
		t.Fatalf("unexpected value_wo flags: writeOnly=%v sensitive=%v optional=%v computed=%v",
			valWO.IsWriteOnly(), valWO.IsSensitive(), valWO.IsOptional(), valWO.IsComputed())
	}

	valWOVer, ok := attrs["value_wo_version"].(rschema.Int64Attribute)
	if !ok {
		t.Fatalf("expected value_wo_version to be Int64Attribute, got %T", attrs["value_wo_version"])
	}
	if !valWOVer.IsOptional() || valWOVer.IsComputed() || len(valWOVer.PlanModifiers) != 0 {
		t.Fatalf("value_wo_version must be Optional, non-Computed, and have NO RequiresReplace plan modifiers")
	}

	descAttr := attrs["description"].(rschema.StringAttribute)
	if len(descAttr.PlanModifiers) != 1 {
		t.Errorf("expected description to have RequiresReplace plan modifier")
	}
	revAttr := attrs["revealable"].(rschema.BoolAttribute)
	if len(revAttr.PlanModifiers) != 1 || !revAttr.IsOptional() || !revAttr.IsComputed() {
		t.Errorf("expected revealable to be Optional+Computed with RequiresReplace plan modifier")
	}
	lblAttr := attrs["labels"].(rschema.MapAttribute)
	if len(lblAttr.PlanModifiers) != 1 {
		t.Errorf("expected labels to have RequiresReplace plan modifier")
	}

	verAttr := attrs["version"].(rschema.StringAttribute)
	if !verAttr.IsComputed() || verAttr.IsOptional() || len(verAttr.PlanModifiers) != 0 {
		t.Errorf("expected version to be Computed-only without UseStateForUnknown plan modifiers")
	}
}

func TestSecretResource_Configure_InvalidType(t *testing.T) {
	ctx := context.Background()
	r := vault.NewSecretResource()
	confR := r.(resource.ResourceWithConfigure)
	var confResp resource.ConfigureResponse
	confR.Configure(ctx, resource.ConfigureRequest{ProviderData: 42}, &confResp)
	if !confResp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic for invalid provider data type")
	}
}

func TestSecretResource_ValidateConfig_LabelsAndWriteOnly(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()
	r, schemaResp := setupTestSecretResource(t, srv)
	validatorR := r.(resource.ResourceWithValidateConfig)

	baseModel := func() vault.SecretResourceModel {
		return vault.SecretResourceModel{
			ID:             types.StringNull(),
			ObjectID:       types.StringNull(),
			ValueWO:        types.StringNull(),
			ValueWOVersion: types.Int64Null(),
			Description:    types.StringNull(),
			Revealable:     types.BoolNull(),
			Labels:         types.MapNull(types.StringType),
			Version:        types.StringNull(),
			CreatedAt:      types.StringNull(),
		}
	}

	// Null value_wo + null value_wo_version must be allowed (e.g. import workflow)
	t.Run("null_value_wo_allowed", func(t *testing.T) {
		m := baseModel()
		st := secretStateFromModel(t, ctx, schemaResp.Schema, m)
		resp := &resource.ValidateConfigResponse{}
		validatorR.ValidateConfig(ctx, resource.ValidateConfigRequest{
			Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: st.Raw},
		}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("expected null value_wo to pass ValidateConfig, got %v", resp.Diagnostics)
		}
	})

	// Null value_wo + non-null value_wo_version allowed in ValidateConfig (Create/Update enforces)
	t.Run("null_value_wo_with_version_allowed_in_validate", func(t *testing.T) {
		m := baseModel()
		m.ValueWOVersion = types.Int64Value(1)
		st := secretStateFromModel(t, ctx, schemaResp.Schema, m)
		resp := &resource.ValidateConfigResponse{}
		validatorR.ValidateConfig(ctx, resource.ValidateConfigRequest{
			Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: st.Raw},
		}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("expected null value_wo with version to pass ValidateConfig, got %v", resp.Diagnostics)
		}
	})

	// Valid labels pass
	t.Run("valid_labels", func(t *testing.T) {
		m := baseModel()
		labelsVal, _ := types.MapValueFrom(ctx, types.StringType, map[string]string{
			"a":                "1",
			"env.prod-tier.v1": "production",
		})
		m.Labels = labelsVal
		st := secretStateFromModel(t, ctx, schemaResp.Schema, m)
		resp := &resource.ValidateConfigResponse{}
		validatorR.ValidateConfig(ctx, resource.ValidateConfigRequest{
			Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: st.Raw},
		}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("expected valid labels to pass, got %v", resp.Diagnostics)
		}
	})

	invalidLabelCases := []struct {
		name   string
		labels map[string]string
		want   string
	}{
		{"empty_key", map[string]string{"": "v"}, "Invalid Label Name"},
		{"uppercase_key", map[string]string{"Env": "prod"}, "Invalid Label Name"},
		{"underscore_key", map[string]string{"my_key": "prod"}, "Invalid Label Name"},
		{"trailing_hyphen", map[string]string{"abc-": "prod"}, "Invalid Label Name"},
		{"key_over_63_bytes", map[string]string{strings.Repeat("a", 64): "v"}, "Invalid Label Name"},
		{"value_over_255_bytes", map[string]string{"env": strings.Repeat("v", 256)}, "Label Value Too Long"},
	}

	for _, tc := range invalidLabelCases {
		t.Run(tc.name, func(t *testing.T) {
			m := baseModel()
			labelsVal, _ := types.MapValueFrom(ctx, types.StringType, tc.labels)
			m.Labels = labelsVal
			st := secretStateFromModel(t, ctx, schemaResp.Schema, m)
			resp := &resource.ValidateConfigResponse{}
			validatorR.ValidateConfig(ctx, resource.ValidateConfigRequest{
				Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: st.Raw},
			}, resp)
			if !resp.Diagnostics.HasError() {
				t.Fatalf("expected error diagnostic for %s", tc.name)
			}
			if !strings.Contains(resp.Diagnostics.Errors()[0].Summary(), tc.want) {
				t.Errorf("expected summary containing %q, got %q", tc.want, resp.Diagnostics.Errors()[0].Summary())
			}
		})
	}

	t.Run("combined_size_over_4096_bytes", func(t *testing.T) {
		m := baseModel()
		// 20 labels * (10-byte key + 200-byte value) = 4200 > 4096
		bigLabels := make(map[string]string)
		for i := 0; i < 20; i++ {
			k := fmt.Sprintf("keylabel%02d", i)
			bigLabels[k] = strings.Repeat("x", 200)
		}
		labelsVal, _ := types.MapValueFrom(ctx, types.StringType, bigLabels)
		m.Labels = labelsVal
		st := secretStateFromModel(t, ctx, schemaResp.Schema, m)
		resp := &resource.ValidateConfigResponse{}
		validatorR.ValidateConfig(ctx, resource.ValidateConfigRequest{
			Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: st.Raw},
		}, resp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("expected error diagnostic when combined label bytes exceed 4096")
		}
		if !strings.Contains(resp.Diagnostics.Errors()[0].Summary(), "Labels Exceed Maximum Combined Size") {
			t.Errorf("unexpected summary: %q", resp.Diagnostics.Errors()[0].Summary())
		}
	})
}

func TestSecretResource_Create_ReadsConfigAndNullifiesState(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()
	createdTime := time.Date(2026, 9, 10, 8, 0, 0, 0, time.UTC)
	secretVal := "super-secret-write-only-value-123"

	srv.Vault.DescribeObjectFunc = func(ctx context.Context, req *vaultv1beta.DescribeObjectRequest) (*vaultv1beta.DescribeObjectResponse, error) {
		t.Fatalf("SECURITY VIOLATION: DescribeObject must NEVER be called during Create")
		return nil, status.Error(codes.PermissionDenied, "forbidden")
	}

	srv.Vault.CreateObjectFunc = func(ctx context.Context, req *vaultv1beta.CreateObjectRequest) (*vaultv1beta.VaultObjectMetadata, error) {
		if req.GetValue() != secretVal {
			t.Errorf("expected CreateObject Value %q, got %q", secretVal, req.GetValue())
		}
		if !req.GetRevealable() {
			t.Error("expected Revealable=true")
		}
		if req.GetDescription() != "prod api key" {
			t.Errorf("expected Description 'prod api key', got %q", req.GetDescription())
		}
		if len(req.GetLabels()) != 2 || req.GetLabels()[0].GetName() != "app" || req.GetLabels()[1].GetName() != "env" {
			t.Errorf("expected deterministically sorted labels [app, env], got %+v", req.GetLabels())
		}
		return &vaultv1beta.VaultObjectMetadata{
			ObjectId:    "sec-created-1",
			Description: req.GetDescription(),
			Version:     "v1",
			CreatedAt:   timestamppb.New(createdTime),
			Labels:      req.GetLabels(),
		}, nil
	}

	r, schemaResp := setupTestSecretResource(t, srv)
	labelsVal, _ := types.MapValueFrom(ctx, types.StringType, map[string]string{
		"env": "prod",
		"app": "billing",
	})

	configModel := vault.SecretResourceModel{
		ID:             types.StringNull(),
		ObjectID:       types.StringNull(),
		ValueWO:        types.StringValue(secretVal),
		ValueWOVersion: types.Int64Value(1),
		Description:    types.StringValue("prod api key"),
		Revealable:     types.BoolValue(true),
		Labels:         labelsVal,
		Version:        types.StringNull(),
		CreatedAt:      types.StringNull(),
	}
	// Simulate framework nullifying WriteOnly attribute in req.Plan
	planModel := configModel
	planModel.ValueWO = types.StringNull()

	configState := secretStateFromModel(t, ctx, schemaResp.Schema, configModel)
	planState := secretStateFromModel(t, ctx, schemaResp.Schema, planModel)

	resp := &resource.CreateResponse{
		State: tfsdk.State{Schema: schemaResp.Schema},
	}
	r.Create(ctx, resource.CreateRequest{
		Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw},
		Plan:   tfsdk.Plan{Schema: schemaResp.Schema, Raw: planState.Raw},
	}, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected create diagnostics: %v", resp.Diagnostics)
	}

	var out vault.SecretResourceModel
	if diags := resp.State.Get(ctx, &out); diags.HasError() {
		t.Fatalf("failed to read state: %v", diags)
	}
	if out.ID.ValueString() != "sec-created-1" || out.ObjectID.ValueString() != "sec-created-1" {
		t.Errorf("expected ID/ObjectID 'sec-created-1', got %q / %q", out.ID.ValueString(), out.ObjectID.ValueString())
	}
	if !out.ValueWO.IsNull() {
		t.Fatalf("SECURITY VIOLATION: value_wo must be null in state, got %v", out.ValueWO)
	}
	if out.ValueWOVersion.ValueInt64() != 1 {
		t.Errorf("expected value_wo_version=1, got %v", out.ValueWOVersion)
	}
	if !out.Revealable.ValueBool() {
		t.Error("expected revealable=true in state")
	}
	if out.Version.ValueString() != "v1" {
		t.Errorf("expected version 'v1', got %q", out.Version.ValueString())
	}
}

func TestSecretResource_Create_MissingWriteOnlyValue(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()
	var createCalls atomic.Int32
	srv.Vault.CreateObjectFunc = func(ctx context.Context, req *vaultv1beta.CreateObjectRequest) (*vaultv1beta.VaultObjectMetadata, error) {
		createCalls.Add(1)
		return nil, status.Error(codes.Internal, "should not be called")
	}

	r, schemaResp := setupTestSecretResource(t, srv)

	for _, tc := range []struct {
		name    string
		valueWO types.String
	}{
		{"null", types.StringNull()},
		{"unknown", types.StringUnknown()},
		{"whitespace", types.StringValue("   ")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgModel := vault.SecretResourceModel{
				ID:             types.StringNull(),
				ObjectID:       types.StringNull(),
				ValueWO:        tc.valueWO,
				ValueWOVersion: types.Int64Value(1),
				Description:    types.StringNull(),
				Revealable:     types.BoolValue(false),
				Labels:         types.MapNull(types.StringType),
				Version:        types.StringNull(),
				CreatedAt:      types.StringNull(),
			}
			planModel := cfgModel
			planModel.ValueWO = types.StringNull()

			configState := secretStateFromModel(t, ctx, schemaResp.Schema, cfgModel)
			planState := secretStateFromModel(t, ctx, schemaResp.Schema, planModel)

			resp := &resource.CreateResponse{
				State: tfsdk.State{Schema: schemaResp.Schema},
			}
			r.Create(ctx, resource.CreateRequest{
				Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw},
				Plan:   tfsdk.Plan{Schema: schemaResp.Schema, Raw: planState.Raw},
			}, resp)

			if !resp.Diagnostics.HasError() {
				t.Fatalf("expected error diagnostic for %s value_wo", tc.name)
			}
			if !strings.Contains(resp.Diagnostics.Errors()[0].Summary(), "Missing Write-Only Secret Value") {
				t.Errorf("unexpected diagnostic summary: %q", resp.Diagnostics.Errors()[0].Summary())
			}
		})
	}

	if createCalls.Load() != 0 {
		t.Fatalf("expected 0 CreateObject RPC calls, got %d", createCalls.Load())
	}
}

func TestSecretResource_Read_ListObjectsOnlyAndStateHandling(t *testing.T) {
	ctx := context.Background()
	createdTime := time.Date(2026, 9, 10, 8, 0, 0, 0, time.UTC)

	t.Run("active_object_preserves_revealable_and_null_fields", func(t *testing.T) {
		srv := testutil.NewMockServer()
		srv.Vault.DescribeObjectFunc = func(ctx context.Context, req *vaultv1beta.DescribeObjectRequest) (*vaultv1beta.DescribeObjectResponse, error) {
			t.Fatalf("SECURITY VIOLATION: DescribeObject must NEVER be called during Read")
			return nil, status.Error(codes.PermissionDenied, "forbidden")
		}
		srv.Vault.ListObjectsFunc = func(ctx context.Context, req *vaultv1beta.ListObjectsRequest) (*vaultv1beta.ListObjectsResponse, error) {
			return &vaultv1beta.ListObjectsResponse{
				Objects: []*vaultv1beta.VaultObjectMetadata{
					{
						ObjectId:  "sec-1",
						Version:   "v2",
						CreatedAt: timestamppb.New(createdTime),
					},
				},
			}, nil
		}

		r, schemaResp := setupTestSecretResource(t, srv)
		prior := secretStateFromModel(t, ctx, schemaResp.Schema, vault.SecretResourceModel{
			ID:             types.StringValue("sec-1"),
			ObjectID:       types.StringValue("sec-1"),
			ValueWO:        types.StringNull(),
			ValueWOVersion: types.Int64Value(1),
			Description:    types.StringNull(),
			Revealable:     types.BoolValue(true),
			Labels:         types.MapNull(types.StringType),
			Version:        types.StringValue("v1"),
			CreatedAt:      types.StringValue(createdTime.Format(time.RFC3339Nano)),
		})
		resp := &resource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
		r.Read(ctx, resource.ReadRequest{State: prior}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("unexpected read diagnostics: %v", resp.Diagnostics)
		}
		var out vault.SecretResourceModel
		if diags := resp.State.Get(ctx, &out); diags.HasError() {
			t.Fatalf("failed to get read state: %v", diags)
		}
		if out.Version.ValueString() != "v2" {
			t.Errorf("expected refreshed version 'v2', got %q", out.Version.ValueString())
		}
		if !out.Revealable.ValueBool() {
			t.Error("expected Read to preserve prior state Revealable=true")
		}
		if out.ValueWOVersion.ValueInt64() != 1 || !out.ValueWO.IsNull() {
			t.Errorf("expected ValueWOVersion=1 and ValueWO=null, got %v / %v", out.ValueWOVersion, out.ValueWO)
		}
		if !out.Labels.IsNull() || !out.Description.IsNull() {
			t.Errorf("expected null labels and null description preserved, got %v / %v", out.Labels, out.Description)
		}
	})

	t.Run("post_import_null_revealable_defaults_to_false", func(t *testing.T) {
		srv := testutil.NewMockServer()
		srv.Vault.DescribeObjectFunc = func(ctx context.Context, req *vaultv1beta.DescribeObjectRequest) (*vaultv1beta.DescribeObjectResponse, error) {
			t.Fatalf("SECURITY VIOLATION: DescribeObject must NEVER be called during post-import Read")
			return nil, status.Error(codes.PermissionDenied, "forbidden")
		}
		srv.Vault.ListObjectsFunc = func(ctx context.Context, req *vaultv1beta.ListObjectsRequest) (*vaultv1beta.ListObjectsResponse, error) {
			return &vaultv1beta.ListObjectsResponse{
				Objects: []*vaultv1beta.VaultObjectMetadata{
					{
						ObjectId:    "sec-imported",
						Description: "imported secret",
						Version:     "v5",
						CreatedAt:   timestamppb.New(createdTime),
					},
				},
			}, nil
		}

		r, schemaResp := setupTestSecretResource(t, srv)
		prior := secretStateFromModel(t, ctx, schemaResp.Schema, vault.SecretResourceModel{
			ID:             types.StringValue("sec-imported"),
			ObjectID:       types.StringValue("sec-imported"),
			ValueWO:        types.StringNull(),
			ValueWOVersion: types.Int64Null(),
			Description:    types.StringNull(),
			Revealable:     types.BoolNull(),
			Labels:         types.MapNull(types.StringType),
			Version:        types.StringNull(),
			CreatedAt:      types.StringNull(),
		})
		resp := &resource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
		r.Read(ctx, resource.ReadRequest{State: prior}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("unexpected read diagnostics: %v", resp.Diagnostics)
		}
		var out vault.SecretResourceModel
		if diags := resp.State.Get(ctx, &out); diags.HasError() {
			t.Fatalf("failed to get read state: %v", diags)
		}
		if out.Revealable.IsNull() || out.Revealable.ValueBool() {
			t.Fatalf("expected post-import Read to default revealable=false, got %v", out.Revealable)
		}
		if out.Version.ValueString() != "v5" {
			t.Errorf("expected version 'v5', got %q", out.Version.ValueString())
		}
	})

	t.Run("missing_or_soft_deleted_removes_state", func(t *testing.T) {
		srv := testutil.NewMockServer()
		srv.Vault.ListObjectsFunc = func(ctx context.Context, req *vaultv1beta.ListObjectsRequest) (*vaultv1beta.ListObjectsResponse, error) {
			return &vaultv1beta.ListObjectsResponse{
				Objects: []*vaultv1beta.VaultObjectMetadata{
					{
						ObjectId:  "sec-deleted",
						Version:   "v1",
						CreatedAt: timestamppb.New(createdTime),
						DeletedAt: timestamppb.Now(),
					},
				},
			}, nil
		}

		r, schemaResp := setupTestSecretResource(t, srv)
		prior := secretStateFromModel(t, ctx, schemaResp.Schema, vault.SecretResourceModel{
			ID:             types.StringValue("sec-deleted"),
			ObjectID:       types.StringValue("sec-deleted"),
			ValueWO:        types.StringNull(),
			ValueWOVersion: types.Int64Null(),
			Description:    types.StringNull(),
			Revealable:     types.BoolValue(false),
			Labels:         types.MapNull(types.StringType),
			Version:        types.StringValue("v1"),
			CreatedAt:      types.StringNull(),
		})
		resp := &resource.ReadResponse{State: prior}
		r.Read(ctx, resource.ReadRequest{State: prior}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("unexpected read diagnostics: %v", resp.Diagnostics)
		}
		if !resp.State.Raw.IsNull() {
			t.Fatalf("expected state to be removed for soft-deleted/missing object, got %v", resp.State.Raw)
		}
	})
}

func TestSecretResource_Update_RotationAndConcurrencyConflict(t *testing.T) {
	ctx := context.Background()
	createdTime := time.Date(2026, 9, 10, 8, 0, 0, 0, time.UTC)

	t.Run("rotate_in_place_with_if_version_matches", func(t *testing.T) {
		srv := testutil.NewMockServer()
		srv.Vault.DescribeObjectFunc = func(ctx context.Context, req *vaultv1beta.DescribeObjectRequest) (*vaultv1beta.DescribeObjectResponse, error) {
			t.Fatalf("SECURITY VIOLATION: DescribeObject must NEVER be called during Update")
			return nil, status.Error(codes.PermissionDenied, "forbidden")
		}
		srv.Vault.UpdateObjectFunc = func(ctx context.Context, req *vaultv1beta.UpdateObjectRequest) (*vaultv1beta.VaultObjectMetadata, error) {
			if req.GetObjectId() != "sec-1" {
				t.Errorf("expected ObjectId 'sec-1', got %q", req.GetObjectId())
			}
			if req.GetNewValue() != "rotated-secret-value" {
				t.Errorf("expected NewValue 'rotated-secret-value', got %q", req.GetNewValue())
			}
			if req.GetIfVersionMatches() != "v1" {
				t.Errorf("expected IfVersionMatches 'v1', got %q", req.GetIfVersionMatches())
			}
			return &vaultv1beta.VaultObjectMetadata{
				ObjectId:  "sec-1",
				Version:   "v2",
				CreatedAt: timestamppb.New(createdTime),
			}, nil
		}

		r, schemaResp := setupTestSecretResource(t, srv)
		priorModel := vault.SecretResourceModel{
			ID:             types.StringValue("sec-1"),
			ObjectID:       types.StringValue("sec-1"),
			ValueWO:        types.StringNull(),
			ValueWOVersion: types.Int64Value(1),
			Description:    types.StringValue("desc"),
			Revealable:     types.BoolValue(false),
			Labels:         types.MapNull(types.StringType),
			Version:        types.StringValue("v1"),
			CreatedAt:      types.StringValue(createdTime.Format(time.RFC3339Nano)),
		}
		cfgModel := priorModel
		cfgModel.ValueWO = types.StringValue("rotated-secret-value")
		cfgModel.ValueWOVersion = types.Int64Value(2)
		planModel := cfgModel
		planModel.ValueWO = types.StringNull()

		resp := &resource.UpdateResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
		r.Update(ctx, resource.UpdateRequest{
			Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: secretStateFromModel(t, ctx, schemaResp.Schema, cfgModel).Raw},
			Plan:   tfsdk.Plan{Schema: schemaResp.Schema, Raw: secretStateFromModel(t, ctx, schemaResp.Schema, planModel).Raw},
			State:  secretStateFromModel(t, ctx, schemaResp.Schema, priorModel),
		}, resp)

		if resp.Diagnostics.HasError() {
			t.Fatalf("unexpected update diagnostics: %v", resp.Diagnostics)
		}
		var out vault.SecretResourceModel
		if diags := resp.State.Get(ctx, &out); diags.HasError() {
			t.Fatalf("failed to read updated state: %v", diags)
		}
		if out.Version.ValueString() != "v2" {
			t.Errorf("expected updated version 'v2', got %q", out.Version.ValueString())
		}
		if !out.ValueWO.IsNull() || out.ValueWOVersion.ValueInt64() != 2 {
			t.Errorf("expected ValueWO=null and ValueWOVersion=2, got %v / %v", out.ValueWO, out.ValueWOVersion)
		}
	})

	t.Run("bump_version_without_value_wo_errors", func(t *testing.T) {
		srv := testutil.NewMockServer()
		var updateCalls atomic.Int32
		srv.Vault.UpdateObjectFunc = func(ctx context.Context, req *vaultv1beta.UpdateObjectRequest) (*vaultv1beta.VaultObjectMetadata, error) {
			updateCalls.Add(1)
			return nil, status.Error(codes.Internal, "should not be called")
		}

		r, schemaResp := setupTestSecretResource(t, srv)
		priorModel := vault.SecretResourceModel{
			ID:             types.StringValue("sec-1"),
			ObjectID:       types.StringValue("sec-1"),
			ValueWO:        types.StringNull(),
			ValueWOVersion: types.Int64Value(1),
			Description:    types.StringNull(),
			Revealable:     types.BoolValue(false),
			Labels:         types.MapNull(types.StringType),
			Version:        types.StringValue("v1"),
			CreatedAt:      types.StringNull(),
		}
		cfgModel := priorModel
		cfgModel.ValueWOVersion = types.Int64Value(2)
		planModel := cfgModel

		resp := &resource.UpdateResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
		r.Update(ctx, resource.UpdateRequest{
			Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: secretStateFromModel(t, ctx, schemaResp.Schema, cfgModel).Raw},
			Plan:   tfsdk.Plan{Schema: schemaResp.Schema, Raw: secretStateFromModel(t, ctx, schemaResp.Schema, planModel).Raw},
			State:  secretStateFromModel(t, ctx, schemaResp.Schema, priorModel),
		}, resp)

		if !resp.Diagnostics.HasError() || !strings.Contains(resp.Diagnostics.Errors()[0].Summary(), "Missing Write-Only Secret Value") {
			t.Fatalf("expected Missing Write-Only Secret Value error, got %v", resp.Diagnostics)
		}
		if updateCalls.Load() != 0 {
			t.Fatalf("expected 0 UpdateObject RPC calls, got %d", updateCalls.Load())
		}
	})

	t.Run("failed_precondition_without_version_word_emits_concurrency_conflict", func(t *testing.T) {
		srv := testutil.NewMockServer()
		srv.Vault.UpdateObjectFunc = func(ctx context.Context, req *vaultv1beta.UpdateObjectRequest) (*vaultv1beta.VaultObjectMetadata, error) {
			return nil, status.Error(codes.FailedPrecondition, "precondition check failed")
		}

		r, schemaResp := setupTestSecretResource(t, srv)
		priorModel := vault.SecretResourceModel{
			ID:             types.StringValue("sec-1"),
			ObjectID:       types.StringValue("sec-1"),
			ValueWO:        types.StringNull(),
			ValueWOVersion: types.Int64Value(1),
			Description:    types.StringNull(),
			Revealable:     types.BoolValue(false),
			Labels:         types.MapNull(types.StringType),
			Version:        types.StringValue("v1"),
			CreatedAt:      types.StringNull(),
		}
		cfgModel := priorModel
		cfgModel.ValueWO = types.StringValue("new-val")
		cfgModel.ValueWOVersion = types.Int64Value(2)
		planModel := cfgModel
		planModel.ValueWO = types.StringNull()

		resp := &resource.UpdateResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
		r.Update(ctx, resource.UpdateRequest{
			Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: secretStateFromModel(t, ctx, schemaResp.Schema, cfgModel).Raw},
			Plan:   tfsdk.Plan{Schema: schemaResp.Schema, Raw: secretStateFromModel(t, ctx, schemaResp.Schema, planModel).Raw},
			State:  secretStateFromModel(t, ctx, schemaResp.Schema, priorModel),
		}, resp)

		if !resp.Diagnostics.HasError() {
			t.Fatal("expected error diagnostic on FailedPrecondition")
		}
		if !strings.Contains(resp.Diagnostics.Errors()[0].Summary(), "Concurrency Conflict") {
			t.Errorf("expected Concurrency Conflict summary, got %q", resp.Diagnostics.Errors()[0].Summary())
		}
	})

	t.Run("not_found_on_update_errors", func(t *testing.T) {
		srv := testutil.NewMockServer()
		srv.Vault.UpdateObjectFunc = func(ctx context.Context, req *vaultv1beta.UpdateObjectRequest) (*vaultv1beta.VaultObjectMetadata, error) {
			return nil, status.Error(codes.NotFound, "object missing")
		}

		r, schemaResp := setupTestSecretResource(t, srv)
		priorModel := vault.SecretResourceModel{
			ID:             types.StringValue("sec-1"),
			ObjectID:       types.StringValue("sec-1"),
			ValueWO:        types.StringNull(),
			ValueWOVersion: types.Int64Value(1),
			Description:    types.StringNull(),
			Revealable:     types.BoolValue(false),
			Labels:         types.MapNull(types.StringType),
			Version:        types.StringValue("v1"),
			CreatedAt:      types.StringNull(),
		}
		cfgModel := priorModel
		cfgModel.ValueWO = types.StringValue("new-val")
		cfgModel.ValueWOVersion = types.Int64Value(2)
		planModel := cfgModel
		planModel.ValueWO = types.StringNull()

		resp := &resource.UpdateResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
		r.Update(ctx, resource.UpdateRequest{
			Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: secretStateFromModel(t, ctx, schemaResp.Schema, cfgModel).Raw},
			Plan:   tfsdk.Plan{Schema: schemaResp.Schema, Raw: secretStateFromModel(t, ctx, schemaResp.Schema, planModel).Raw},
			State:  secretStateFromModel(t, ctx, schemaResp.Schema, priorModel),
		}, resp)

		if !resp.Diagnostics.HasError() || !strings.Contains(resp.Diagnostics.Errors()[0].Summary(), "Not Found") {
			t.Fatalf("expected Not Found error on Update, got %v", resp.Diagnostics)
		}
	})

	t.Run("clearing_value_wo_version_without_value_updates_state_only", func(t *testing.T) {
		srv := testutil.NewMockServer()
		var updateCalls atomic.Int32
		srv.Vault.UpdateObjectFunc = func(ctx context.Context, req *vaultv1beta.UpdateObjectRequest) (*vaultv1beta.VaultObjectMetadata, error) {
			updateCalls.Add(1)
			return nil, status.Error(codes.Internal, "should not be called")
		}

		r, schemaResp := setupTestSecretResource(t, srv)
		priorModel := vault.SecretResourceModel{
			ID:             types.StringValue("sec-1"),
			ObjectID:       types.StringValue("sec-1"),
			ValueWO:        types.StringNull(),
			ValueWOVersion: types.Int64Value(1),
			Description:    types.StringNull(),
			Revealable:     types.BoolValue(false),
			Labels:         types.MapNull(types.StringType),
			Version:        types.StringValue("v1"),
			CreatedAt:      types.StringNull(),
		}
		cfgModel := priorModel
		cfgModel.ValueWO = types.StringNull()
		cfgModel.ValueWOVersion = types.Int64Null()
		planModel := cfgModel

		resp := &resource.UpdateResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
		r.Update(ctx, resource.UpdateRequest{
			Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: secretStateFromModel(t, ctx, schemaResp.Schema, cfgModel).Raw},
			Plan:   tfsdk.Plan{Schema: schemaResp.Schema, Raw: secretStateFromModel(t, ctx, schemaResp.Schema, planModel).Raw},
			State:  secretStateFromModel(t, ctx, schemaResp.Schema, priorModel),
		}, resp)

		if resp.Diagnostics.HasError() {
			t.Fatalf("unexpected error clearing value_wo_version: %v", resp.Diagnostics)
		}
		if updateCalls.Load() != 0 {
			t.Fatalf("expected 0 UpdateObject calls, got %d", updateCalls.Load())
		}
		var out vault.SecretResourceModel
		if diags := resp.State.Get(ctx, &out); diags.HasError() {
			t.Fatalf("failed to get state: %v", diags)
		}
		if !out.ValueWOVersion.IsNull() || out.Version.ValueString() != "v1" {
			t.Errorf("expected ValueWOVersion=null and Version='v1', got %v / %q", out.ValueWOVersion, out.Version.ValueString())
		}
	})
}

func TestSecretResource_Delete_IfVersionMatchesAndNotFoundIdempotent(t *testing.T) {
	ctx := context.Background()

	t.Run("delete_sends_if_version_matches", func(t *testing.T) {
		srv := testutil.NewMockServer()
		var gotReq *vaultv1beta.DeleteObjectRequest
		srv.Vault.DeleteObjectFunc = func(ctx context.Context, req *vaultv1beta.DeleteObjectRequest) (*emptypb.Empty, error) {
			gotReq = req
			return &emptypb.Empty{}, nil
		}

		r, schemaResp := setupTestSecretResource(t, srv)
		st := secretStateFromModel(t, ctx, schemaResp.Schema, vault.SecretResourceModel{
			ID:             types.StringValue("sec-del"),
			ObjectID:       types.StringValue("sec-del"),
			ValueWO:        types.StringNull(),
			ValueWOVersion: types.Int64Null(),
			Description:    types.StringNull(),
			Revealable:     types.BoolValue(false),
			Labels:         types.MapNull(types.StringType),
			Version:        types.StringValue("v9"),
			CreatedAt:      types.StringNull(),
		})
		resp := &resource.DeleteResponse{}
		r.Delete(ctx, resource.DeleteRequest{State: st}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("unexpected delete diagnostics: %v", resp.Diagnostics)
		}
		if gotReq == nil || gotReq.GetObjectId() != "sec-del" || gotReq.GetIfVersionMatches() != "v9" {
			t.Fatalf("unexpected DeleteObjectRequest: %+v", gotReq)
		}
	})

	t.Run("not_found_is_idempotent_success", func(t *testing.T) {
		srv := testutil.NewMockServer()
		srv.Vault.DeleteObjectFunc = func(ctx context.Context, req *vaultv1beta.DeleteObjectRequest) (*emptypb.Empty, error) {
			return nil, status.Error(codes.NotFound, "already deleted")
		}

		r, schemaResp := setupTestSecretResource(t, srv)
		st := secretStateFromModel(t, ctx, schemaResp.Schema, vault.SecretResourceModel{
			ID:             types.StringValue("sec-gone"),
			ObjectID:       types.StringValue("sec-gone"),
			ValueWO:        types.StringNull(),
			ValueWOVersion: types.Int64Null(),
			Description:    types.StringNull(),
			Revealable:     types.BoolValue(false),
			Labels:         types.MapNull(types.StringType),
			Version:        types.StringValue("v1"),
			CreatedAt:      types.StringNull(),
		})
		resp := &resource.DeleteResponse{}
		r.Delete(ctx, resource.DeleteRequest{State: st}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("expected NotFound on Delete to succeed idempotently, got %v", resp.Diagnostics)
		}
	})

	t.Run("failed_precondition_on_delete_emits_concurrency_conflict", func(t *testing.T) {
		srv := testutil.NewMockServer()
		srv.Vault.DeleteObjectFunc = func(ctx context.Context, req *vaultv1beta.DeleteObjectRequest) (*emptypb.Empty, error) {
			return nil, status.Error(codes.FailedPrecondition, "stale precondition")
		}

		r, schemaResp := setupTestSecretResource(t, srv)
		st := secretStateFromModel(t, ctx, schemaResp.Schema, vault.SecretResourceModel{
			ID:             types.StringValue("sec-conflict"),
			ObjectID:       types.StringValue("sec-conflict"),
			ValueWO:        types.StringNull(),
			ValueWOVersion: types.Int64Null(),
			Description:    types.StringNull(),
			Revealable:     types.BoolValue(false),
			Labels:         types.MapNull(types.StringType),
			Version:        types.StringValue("v1"),
			CreatedAt:      types.StringNull(),
		})
		resp := &resource.DeleteResponse{}
		r.Delete(ctx, resource.DeleteRequest{State: st}, resp)
		if !resp.Diagnostics.HasError() || !strings.Contains(resp.Diagnostics.Errors()[0].Summary(), "Concurrency Conflict") {
			t.Fatalf("expected Concurrency Conflict error on Delete, got %v", resp.Diagnostics)
		}
	})
}

func TestSecretResource_ImportState(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()
	srv.Vault.DescribeObjectFunc = func(ctx context.Context, req *vaultv1beta.DescribeObjectRequest) (*vaultv1beta.DescribeObjectResponse, error) {
		t.Fatalf("SECURITY VIOLATION: DescribeObject must NEVER be called during ImportState")
		return nil, status.Error(codes.PermissionDenied, "forbidden")
	}

	r, schemaResp := setupTestSecretResource(t, srv)
	impR := r.(resource.ResourceWithImportState)

	emptyState := tfsdk.State{
		Schema: schemaResp.Schema,
		Raw:    tftypes.NewValue(schemaResp.Schema.Type().TerraformType(ctx), nil),
	}

	t.Run("empty_id_errors", func(t *testing.T) {
		resp := &resource.ImportStateResponse{State: emptyState}
		impR.ImportState(ctx, resource.ImportStateRequest{ID: ""}, resp)
		if !resp.Diagnostics.HasError() || !strings.Contains(resp.Diagnostics.Errors()[0].Summary(), "Invalid Import ID") {
			t.Fatalf("expected Invalid Import ID error, got %v", resp.Diagnostics)
		}
	})

	t.Run("valid_id_sets_id_and_object_id", func(t *testing.T) {
		resp := &resource.ImportStateResponse{State: emptyState}
		impR.ImportState(ctx, resource.ImportStateRequest{ID: "sec-imp-123"}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("unexpected import diagnostics: %v", resp.Diagnostics)
		}
		var out vault.SecretResourceModel
		if diags := resp.State.Get(ctx, &out); diags.HasError() {
			t.Fatalf("failed to get imported state: %v", diags)
		}
		if out.ID.ValueString() != "sec-imp-123" || out.ObjectID.ValueString() != "sec-imp-123" {
			t.Errorf("expected ID/ObjectID 'sec-imp-123', got %q / %q", out.ID.ValueString(), out.ObjectID.ValueString())
		}
	})
}

func TestSecretResource_ConcurrentStress(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	srv.Vault.DescribeObjectFunc = func(ctx context.Context, req *vaultv1beta.DescribeObjectRequest) (*vaultv1beta.DescribeObjectResponse, error) {
		t.Fatalf("SECURITY VIOLATION: DescribeObject must NEVER be called by managed resource")
		return nil, status.Error(codes.PermissionDenied, "forbidden")
	}

	var mu sync.Mutex
	store := make(map[string]*vaultv1beta.VaultObjectMetadata)

	srv.Vault.CreateObjectFunc = func(ctx context.Context, req *vaultv1beta.CreateObjectRequest) (*vaultv1beta.VaultObjectMetadata, error) {
		mu.Lock()
		defer mu.Unlock()
		id := fmt.Sprintf("sec-stress-%d", len(store))
		meta := &vaultv1beta.VaultObjectMetadata{
			ObjectId:    id,
			Description: req.GetDescription(),
			Version:     "v1",
			CreatedAt:   timestamppb.Now(),
		}
		store[id] = meta
		return meta, nil
	}
	srv.Vault.ListObjectsFunc = func(ctx context.Context, req *vaultv1beta.ListObjectsRequest) (*vaultv1beta.ListObjectsResponse, error) {
		mu.Lock()
		defer mu.Unlock()
		objs := make([]*vaultv1beta.VaultObjectMetadata, 0, len(store))
		for _, m := range store {
			objs = append(objs, m)
		}
		return &vaultv1beta.ListObjectsResponse{Objects: objs}, nil
	}

	r, schemaResp := setupTestSecretResource(t, srv)

	const total = 40
	var wg sync.WaitGroup
	var okCount atomic.Int32

	for i := 0; i < total; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			cfgModel := vault.SecretResourceModel{
				ID:             types.StringNull(),
				ObjectID:       types.StringNull(),
				ValueWO:        types.StringValue(fmt.Sprintf("secret-%d", idx)),
				ValueWOVersion: types.Int64Value(1),
				Description:    types.StringValue(fmt.Sprintf("desc-%d", idx)),
				Revealable:     types.BoolValue(false),
				Labels:         types.MapNull(types.StringType),
				Version:        types.StringNull(),
				CreatedAt:      types.StringNull(),
			}
			planModel := cfgModel
			planModel.ValueWO = types.StringNull()

			createResp := &resource.CreateResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
			r.Create(ctx, resource.CreateRequest{
				Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: secretStateFromModel(t, ctx, schemaResp.Schema, cfgModel).Raw},
				Plan:   tfsdk.Plan{Schema: schemaResp.Schema, Raw: secretStateFromModel(t, ctx, schemaResp.Schema, planModel).Raw},
			}, createResp)
			if createResp.Diagnostics.HasError() {
				return
			}

			readResp := &resource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
			r.Read(ctx, resource.ReadRequest{State: createResp.State}, readResp)
			if readResp.Diagnostics.HasError() {
				return
			}
			var out vault.SecretResourceModel
			if diags := readResp.State.Get(ctx, &out); !diags.HasError() && out.ValueWO.IsNull() && out.Version.ValueString() == "v1" {
				okCount.Add(1)
			}
		}(i)
	}
	wg.Wait()

	if okCount.Load() != total {
		t.Fatalf("expected %d successful concurrent Create+Read lifecycles, got %d", total, okCount.Load())
	}
}

func TestSecretResource_Read_ListObjectsNotFoundRemovesState(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()
	srv.Vault.DescribeObjectFunc = func(ctx context.Context, req *vaultv1beta.DescribeObjectRequest) (*vaultv1beta.DescribeObjectResponse, error) {
		t.Fatalf("SECURITY VIOLATION: DescribeObject must NEVER be called during Read")
		return nil, status.Error(codes.PermissionDenied, "forbidden")
	}
	srv.Vault.ListObjectsFunc = func(ctx context.Context, req *vaultv1beta.ListObjectsRequest) (*vaultv1beta.ListObjectsResponse, error) {
		return nil, status.Error(codes.NotFound, "vault index missing")
	}

	r, schemaResp := setupTestSecretResource(t, srv)
	priorState := secretStateFromModel(t, ctx, schemaResp.Schema, vault.SecretResourceModel{
		ID:             types.StringValue("sec-nf-1"),
		ObjectID:       types.StringValue("sec-nf-1"),
		ValueWO:        types.StringNull(),
		ValueWOVersion: types.Int64Value(1),
		Description:    types.StringValue("desc"),
		Revealable:     types.BoolValue(false),
		Labels:         types.MapNull(types.StringType),
		Version:        types.StringValue("v1"),
		CreatedAt:      types.StringNull(),
	})

	resp := &resource.ReadResponse{State: priorState}
	r.Read(ctx, resource.ReadRequest{State: priorState}, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("expected no error diagnostics on Read NotFound, got: %v", resp.Diagnostics)
	}
	if !resp.State.Raw.IsNull() {
		t.Fatalf("expected Read on NotFound to remove resource from state, got %v", resp.State.Raw)
	}
}
