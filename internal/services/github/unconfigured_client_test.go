package github_test

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/bsuv/terraform-provider-namespace/internal/services/github"
)

func nullConfigForGithubDataSource(ctx context.Context, t *testing.T, d datasource.DataSource) tfsdk.Config {
	t.Helper()
	var schemaResp datasource.SchemaResponse
	d.Schema(ctx, datasource.SchemaRequest{}, &schemaResp)
	if schemaResp.Diagnostics.HasError() {
		t.Fatalf("schema error: %v", schemaResp.Diagnostics)
	}
	objType := schemaResp.Schema.Type().TerraformType(ctx).(tftypes.Object)
	vals := make(map[string]tftypes.Value, len(objType.AttributeTypes))
	for k, attrType := range objType.AttributeTypes {
		vals[k] = tftypes.NewValue(attrType, nil)
	}
	return tfsdk.Config{
		Schema: schemaResp.Schema,
		Raw:    tftypes.NewValue(objType, vals),
	}
}

func nullStateForGithubResource(ctx context.Context, t *testing.T, r resource.Resource) (tfsdk.Plan, tfsdk.State) {
	t.Helper()
	var schemaResp resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &schemaResp)
	if schemaResp.Diagnostics.HasError() {
		t.Fatalf("schema error: %v", schemaResp.Diagnostics)
	}
	objType := schemaResp.Schema.Type().TerraformType(ctx).(tftypes.Object)
	vals := make(map[string]tftypes.Value, len(objType.AttributeTypes))
	for k, attrType := range objType.AttributeTypes {
		vals[k] = tftypes.NewValue(attrType, nil)
	}
	raw := tftypes.NewValue(objType, vals)
	return tfsdk.Plan{Schema: schemaResp.Schema, Raw: raw}, tfsdk.State{Schema: schemaResp.Schema, Raw: raw}
}

func TestGithubServices_UnconfiguredClient_ReturnsErrorDiagnostic(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	dsCases := []struct {
		name string
		ds   func() datasource.DataSource
	}{
		{"runner_profile", github.NewRunnerProfileDataSource},
		{"runner_profiles", github.NewRunnerProfilesDataSource},
		{"base_images", github.NewBaseImagesDataSource},
	}

	for _, tc := range dsCases {
		tc := tc
		t.Run("data_source_"+tc.name, func(t *testing.T) {
			t.Parallel()
			d := tc.ds()
			cfg := nullConfigForGithubDataSource(ctx, t, d)
			var resp datasource.ReadResponse
			resp.State = tfsdk.State{Schema: cfg.Schema}
			d.Read(ctx, datasource.ReadRequest{Config: cfg}, &resp)
			if !resp.Diagnostics.HasError() {
				t.Fatalf("%s: expected error diagnostic when client is nil", tc.name)
			}
			if !strings.Contains(resp.Diagnostics.Errors()[0].Summary(), "Unconfigured Client") {
				t.Fatalf("%s: unexpected diagnostic: %v", tc.name, resp.Diagnostics.Errors())
			}
		})
	}

	t.Run("resource_runner_profile", func(t *testing.T) {
		t.Parallel()
		r := github.NewRunnerProfileResource()
		plan, state := nullStateForGithubResource(ctx, t, r)

		var createResp resource.CreateResponse
		createResp.State = tfsdk.State{Schema: plan.Schema}
		r.Create(ctx, resource.CreateRequest{Plan: plan}, &createResp)
		if !createResp.Diagnostics.HasError() || !strings.Contains(createResp.Diagnostics.Errors()[0].Summary(), "Unconfigured Client") {
			t.Fatalf("Create: expected Unconfigured Client diagnostic, got %v", createResp.Diagnostics.Errors())
		}

		var readResp resource.ReadResponse
		readResp.State = tfsdk.State{Schema: state.Schema}
		r.Read(ctx, resource.ReadRequest{State: state}, &readResp)
		if !readResp.Diagnostics.HasError() || !strings.Contains(readResp.Diagnostics.Errors()[0].Summary(), "Unconfigured Client") {
			t.Fatalf("Read: expected Unconfigured Client diagnostic, got %v", readResp.Diagnostics.Errors())
		}

		var updateResp resource.UpdateResponse
		updateResp.State = tfsdk.State{Schema: plan.Schema}
		r.Update(ctx, resource.UpdateRequest{Plan: plan, State: state}, &updateResp)
		if !updateResp.Diagnostics.HasError() || !strings.Contains(updateResp.Diagnostics.Errors()[0].Summary(), "Unconfigured Client") {
			t.Fatalf("Update: expected Unconfigured Client diagnostic, got %v", updateResp.Diagnostics.Errors())
		}

		var deleteResp resource.DeleteResponse
		deleteResp.State = tfsdk.State{Schema: state.Schema}
		r.Delete(ctx, resource.DeleteRequest{State: state}, &deleteResp)
		if !deleteResp.Diagnostics.HasError() || !strings.Contains(deleteResp.Diagnostics.Errors()[0].Summary(), "Unconfigured Client") {
			t.Fatalf("Delete: expected Unconfigured Client diagnostic, got %v", deleteResp.Diagnostics.Errors())
		}

		impR := r.(resource.ResourceWithImportState)
		var impResp resource.ImportStateResponse
		impResp.State = tfsdk.State{Schema: state.Schema}
		impR.ImportState(ctx, resource.ImportStateRequest{ID: "prof_123"}, &impResp)
		if !impResp.Diagnostics.HasError() || !strings.Contains(impResp.Diagnostics.Errors()[0].Summary(), "Unconfigured Client") {
			t.Fatalf("ImportState: expected Unconfigured Client diagnostic, got %v", impResp.Diagnostics.Errors())
		}
	})
}
