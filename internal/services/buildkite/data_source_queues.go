package buildkite

import (
	"context"
	"fmt"
	"sort"

	buildkitepb "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/buildkite"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/bsuv/terraform-provider-namespace/internal/client"
	"github.com/bsuv/terraform-provider-namespace/internal/tfutil"
)

var (
	_ datasource.DataSource              = &queuesDataSource{}
	_ datasource.DataSourceWithConfigure = &queuesDataSource{}
)

// NewQueuesDataSource creates a new Buildkite queues collection data source instance.
func NewQueuesDataSource() datasource.DataSource {
	return &queuesDataSource{}
}

type queuesDataSource struct {
	client ServiceClient
}

// QueuesDataSourceModel defines the Terraform state model for namespace_buildkite_queues.
type QueuesDataSourceModel struct {
	ID     types.String           `tfsdk:"id"`
	Queues []QueueDataSourceModel `tfsdk:"queues"`
}

func (d *queuesDataSource) Metadata(ctx context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = "namespace_buildkite_queues"
}

func (d *queuesDataSource) Schema(ctx context.Context, req datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Lists all Namespace-managed Buildkite queues in the workspace, sorted deterministically by queue ID.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description: "Fixed identifier for the Buildkite queues data source in Terraform state (`queues`).",
				Computed:    true,
			},
			"queues": schema.ListNestedAttribute{
				Description: "List of Buildkite queues in the workspace sorted deterministically by `id`.",
				Computed:    true,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"id": schema.StringAttribute{
							Description: "Namespace-generated Buildkite queue ID.",
							Computed:    true,
						},
						"queue_id": schema.StringAttribute{
							Description: "Namespace-generated Buildkite queue ID (alias of `id`).",
							Computed:    true,
						},
						"queue_name": schema.StringAttribute{
							Description: "Queue name in Buildkite.",
							Computed:    true,
						},
						"cluster": schema.StringAttribute{
							Description: "Buildkite cluster to which this queue belongs.",
							Computed:    true,
						},
						"organization": queueOrganizationDataSourceAttribute(),
						"settings":     queueSettingsDataSourceAttribute(),
					},
				},
			},
		},
	}
}

func (d *queuesDataSource) Configure(ctx context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	cli, ok := req.ProviderData.(*client.Client)
	if !ok {
		resp.Diagnostics.AddError(
			"Unexpected Data Source Configure Type",
			fmt.Sprintf("Expected *client.Client, got: %T. Please report this issue to the provider developers.", req.ProviderData),
		)
		return
	}
	d.client = NewDomainClient(cli)
}

func (d *queuesDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	if d.client == nil {
		resp.Diagnostics.AddError("Unconfigured Data Source", "The Buildkite queues data source has not been configured with a Namespace API client.")
		return
	}

	rpcResp, err := d.client.ListQueues(ctx, &buildkitepb.ListQueuesRequest{})
	if err != nil {
		if client.IsNotFound(err) {
			tfutil.AddErrorf(&resp.Diagnostics, "Buildkite Queues Not Found", "Failed to list Buildkite queues: %s", err.Error())
			return
		}
		if client.HandleGRPCError(ctx, err, &resp.Diagnostics, "read", "namespace_buildkite_queues") {
			tfutil.AddErrorf(&resp.Diagnostics, "Buildkite Queues Not Found", "Failed to list Buildkite queues: %s", err.Error())
		}
		return
	}

	raw := rpcResp.GetQueues()
	sorted := make([]*buildkitepb.BuildkiteQueue, 0, len(raw))
	for _, q := range raw {
		if q != nil {
			sorted = append(sorted, q)
		}
	}

	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].GetId() != sorted[j].GetId() {
			return sorted[i].GetId() < sorted[j].GetId()
		}
		if sorted[i].GetCluster() != sorted[j].GetCluster() {
			return sorted[i].GetCluster() < sorted[j].GetCluster()
		}
		return sorted[i].GetQueueName() < sorted[j].GetQueueName()
	})

	items := make([]QueueDataSourceModel, 0, len(sorted))
	for _, q := range sorted {
		item, diags := flattenQueueToDataModel(ctx, q)
		resp.Diagnostics.Append(diags...)
		if resp.Diagnostics.HasError() {
			return
		}
		items = append(items, item)
	}

	state := QueuesDataSourceModel{
		ID:     types.StringValue("queues"),
		Queues: items,
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}
