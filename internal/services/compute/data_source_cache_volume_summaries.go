package compute

import (
	"context"
	"fmt"
	"sort"

	computev1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/compute/v1beta"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/bsuv/terraform-provider-namespace/internal/client"
	"github.com/bsuv/terraform-provider-namespace/internal/tfutil"
)

var (
	_ datasource.DataSource              = &cacheVolumeSummariesDataSource{}
	_ datasource.DataSourceWithConfigure = &cacheVolumeSummariesDataSource{}
)

// NewCacheVolumeSummariesDataSource creates a new cache volume summaries list data source.
func NewCacheVolumeSummariesDataSource() datasource.DataSource {
	return &cacheVolumeSummariesDataSource{}
}

type cacheVolumeSummariesDataSource struct {
	client ServiceClient
}

// CacheVolumeSummariesDataSourceModel defines the data source state model.
type CacheVolumeSummariesDataSourceModel struct {
	ID        types.String                  `tfsdk:"id"`
	Summaries []CacheVolumeSummaryItemModel `tfsdk:"summaries"`
}

// CacheVolumeSummaryItemModel defines a single cache volume tag summary item.
type CacheVolumeSummaryItemModel struct {
	Tag         types.String                 `tfsdk:"tag"`
	SizeMb      types.Int64                  `tfsdk:"size_mb"`
	CreatedAt   types.String                 `tfsdk:"created_at"`
	Generations []CacheVolumeGenerationModel `tfsdk:"generations"`
}

func (d *cacheVolumeSummariesDataSource) Metadata(ctx context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = "namespace_cache_volume_summaries"
}

func (d *cacheVolumeSummariesDataSource) Schema(ctx context.Context, req datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Lists tag-level summaries and generation metadata for all Namespace cache volumes in the workspace.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description: "Fixed identifier for cache volume summaries in Terraform state (`cache_volume_summaries`).",
				Computed:    true,
			},
			"summaries": schema.ListNestedAttribute{
				Description: "List of cache volume tag summaries, sorted deterministically by tag.",
				Computed:    true,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"tag": schema.StringAttribute{
							Description: "Volume tag name.",
							Computed:    true,
						},
						"size_mb": schema.Int64Attribute{
							Description: "Requested size of the volume tag in megabytes.",
							Computed:    true,
						},
						"created_at": schema.StringAttribute{
							Description: "RFC3339 timestamp of when the volume tag was first created, if populated.",
							Computed:    true,
						},
						"generations": schema.ListNestedAttribute{
							Description: "List of cache volume generations associated with this tag, sorted deterministically by creation timestamp and ID.",
							Computed:    true,
							NestedObject: schema.NestedAttributeObject{
								Attributes: cacheVolumeGenerationAttributes(),
							},
						},
					},
				},
			},
		},
	}
}

func (d *cacheVolumeSummariesDataSource) Configure(ctx context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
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

func (d *cacheVolumeSummariesDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	if d.client == nil {
		resp.Diagnostics.AddError("Unconfigured Client", "The provider client was not configured before reading the data source.")
		return
	}

	rpcResp, err := d.client.ListVolumeTagSummaries(ctx, &computev1beta.ListVolumeTagSummariesRequest{})
	if err != nil {
		if client.IsNotFound(err) {
			tfutil.AddErrorf(&resp.Diagnostics, "Cache Volume Summaries Not Found", "Failed to list cache volume summaries: %s", err.Error())
			return
		}
		if client.HandleGRPCError(ctx, err, &resp.Diagnostics, "read", "namespace_cache_volume_summaries") {
			tfutil.AddErrorf(&resp.Diagnostics, "Cache Volume Summaries Not Found", "Failed to list cache volume summaries: %s", err.Error())
		}
		return
	}

	rawSummaries := rpcResp.GetSummaries()
	nonNilSummaries := make([]*computev1beta.TagSummary, 0, len(rawSummaries))
	for _, s := range rawSummaries {
		if s != nil {
			nonNilSummaries = append(nonNilSummaries, s)
		}
	}

	sort.Slice(nonNilSummaries, func(i, j int) bool {
		if nonNilSummaries[i].GetTag() != nonNilSummaries[j].GetTag() {
			return nonNilSummaries[i].GetTag() < nonNilSummaries[j].GetTag()
		}
		ci := nonNilSummaries[i].GetCreatedAt()
		cj := nonNilSummaries[j].GetCreatedAt()
		if ci.GetSeconds() != cj.GetSeconds() {
			return ci.GetSeconds() < cj.GetSeconds()
		}
		if ci.GetNanos() != cj.GetNanos() {
			return ci.GetNanos() < cj.GetNanos()
		}
		return nonNilSummaries[i].GetSizeMb() < nonNilSummaries[j].GetSizeMb()
	})

	summaries := make([]CacheVolumeSummaryItemModel, 0, len(nonNilSummaries))
	for _, s := range nonNilSummaries {
		summaries = append(summaries, CacheVolumeSummaryItemModel{
			Tag:         types.StringValue(s.GetTag()),
			SizeMb:      types.Int64Value(int64(s.GetSizeMb())),
			CreatedAt:   tfutil.TimestampToTFString(s.GetCreatedAt()),
			Generations: mapAndSortCacheVolumeGenerations(s.GetGenerations()),
		})
	}

	state := CacheVolumeSummariesDataSourceModel{
		ID:        types.StringValue("cache_volume_summaries"),
		Summaries: summaries,
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}
