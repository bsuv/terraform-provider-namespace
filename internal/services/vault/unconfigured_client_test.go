package vault_test

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/bsuv/terraform-provider-namespace/internal/services/vault"
)

func nullConfigForVaultDataSource(ctx context.Context, t *testing.T, d datasource.DataSource) tfsdk.Config {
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

func nullStateForVaultResource(ctx context.Context, t *testing.T, r resource.Resource) (tfsdk.Config, tfsdk.Plan, tfsdk.State) {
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
	return tfsdk.Config{Schema: schemaResp.Schema, Raw: raw},
		tfsdk.Plan{Schema: schemaResp.Schema, Raw: raw},
		tfsdk.State{Schema: schemaResp.Schema, Raw: raw}
}

func nullConfigForVaultEphemeral(ctx context.Context, t *testing.T, e ephemeral.EphemeralResource) tfsdk.Config {
	t.Helper()
	var schemaResp ephemeral.SchemaResponse
	e.Schema(ctx, ephemeral.SchemaRequest{}, &schemaResp)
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

func TestVaultServices_UnconfiguredClient_ReturnsErrorDiagnostic(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("data_source_vault_secret_metadata", func(t *testing.T) {
		t.Parallel()
		d := vault.NewSecretMetadataDataSource()
		cfg := nullConfigForVaultDataSource(ctx, t, d)
		var resp datasource.ReadResponse
		resp.State = tfsdk.State{Schema: cfg.Schema}
		d.Read(ctx, datasource.ReadRequest{Config: cfg}, &resp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("expected error diagnostic when client is nil")
		}
		if !strings.Contains(resp.Diagnostics.Errors()[0].Summary(), "Unconfigured Client") {
			t.Fatalf("unexpected diagnostic: %v", resp.Diagnostics.Errors())
		}
	})

	t.Run("resource_vault_secret", func(t *testing.T) {
		t.Parallel()
		r := vault.NewSecretResource()
		cfg, plan, state := nullStateForVaultResource(ctx, t, r)

		var createResp resource.CreateResponse
		createResp.State = tfsdk.State{Schema: plan.Schema}
		r.Create(ctx, resource.CreateRequest{Config: cfg, Plan: plan}, &createResp)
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
		r.Update(ctx, resource.UpdateRequest{Config: cfg, Plan: plan, State: state}, &updateResp)
		if !updateResp.Diagnostics.HasError() || !strings.Contains(updateResp.Diagnostics.Errors()[0].Summary(), "Unconfigured Client") {
			t.Fatalf("Update: expected Unconfigured Client diagnostic, got %v", updateResp.Diagnostics.Errors())
		}

		var deleteResp resource.DeleteResponse
		deleteResp.State = tfsdk.State{Schema: state.Schema}
		r.Delete(ctx, resource.DeleteRequest{State: state}, &deleteResp)
		if !deleteResp.Diagnostics.HasError() || !strings.Contains(deleteResp.Diagnostics.Errors()[0].Summary(), "Unconfigured Client") {
			t.Fatalf("Delete: expected Unconfigured Client diagnostic, got %v", deleteResp.Diagnostics.Errors())
		}
	})

	t.Run("ephemeral_vault_secret", func(t *testing.T) {
		t.Parallel()
		e := vault.NewSecretEphemeralResource()
		cfg := nullConfigForVaultEphemeral(ctx, t, e)
		var openResp ephemeral.OpenResponse
		openResp.Result = tfsdk.EphemeralResultData{Schema: cfg.Schema}
		e.Open(ctx, ephemeral.OpenRequest{Config: cfg}, &openResp)
		if !openResp.Diagnostics.HasError() || !strings.Contains(openResp.Diagnostics.Errors()[0].Summary(), "Unconfigured Client") {
			t.Fatalf("Open: expected Unconfigured Client diagnostic, got %v", openResp.Diagnostics.Errors())
		}
	})
}
