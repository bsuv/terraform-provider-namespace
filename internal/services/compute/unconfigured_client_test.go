package compute_test

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/bsuv/terraform-provider-namespace/internal/services/compute"
)

func nullConfigForDataSource(ctx context.Context, t *testing.T, d datasource.DataSource) tfsdk.Config {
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

func TestComputeDataSources_UnconfiguredClient_ReturnsErrorDiagnostic(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	cases := []struct {
		name string
		ds   func() datasource.DataSource
	}{
		{"builder_configuration", compute.NewBuilderConfigurationDataSource},
		{"builder_usage", compute.NewBuilderUsageDataSource},
		{"cache_volume_summaries", compute.NewCacheVolumeSummariesDataSource},
		{"cache_volume_summary", compute.NewCacheVolumeSummaryDataSource},
		{"compute_concurrency", compute.NewComputeConcurrencyDataSource},
		{"network_configuration", compute.NewNetworkConfigurationDataSource},
		{"persistent_volume", compute.NewPersistentVolumeDataSource},
		{"persistent_volume_snapshot", compute.NewPersistentVolumeSnapshotDataSource},
		{"persistent_volume_snapshots", compute.NewPersistentVolumeSnapshotsDataSource},
		{"persistent_volumes", compute.NewPersistentVolumesDataSource},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := tc.ds()
			cfg := nullConfigForDataSource(ctx, t, d)
			var resp datasource.ReadResponse
			resp.State = tfsdk.State{Schema: cfg.Schema}
			d.Read(ctx, datasource.ReadRequest{Config: cfg}, &resp)
			if !resp.Diagnostics.HasError() {
				t.Fatalf("%s: expected error diagnostic when client is nil", tc.name)
			}
			summary := resp.Diagnostics.Errors()[0].Summary()
			if !strings.Contains(summary, "Unconfigured Client") {
				t.Fatalf("%s: expected Unconfigured Client diagnostic, got %q: %s", tc.name, summary, resp.Diagnostics.Errors()[0].Detail())
			}
		})
	}
}
