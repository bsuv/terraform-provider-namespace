package compute

import (
	"context"
	"fmt"
	"sort"
	"strings"

	computev1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/compute/v1beta"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/bsuv/terraform-provider-namespace/internal/client"
	"github.com/bsuv/terraform-provider-namespace/internal/tfutil"
)

var (
	_ datasource.DataSource              = &computeConcurrencyDataSource{}
	_ datasource.DataSourceWithConfigure = &computeConcurrencyDataSource{}
)

// NewComputeConcurrencyDataSource creates a new compute concurrency data source.
func NewComputeConcurrencyDataSource() datasource.DataSource {
	return &computeConcurrencyDataSource{}
}

type computeConcurrencyDataSource struct {
	client ServiceClient
}

// ComputeConcurrencyDataSourceModel defines the data source state model.
type ComputeConcurrencyDataSourceModel struct {
	ID    types.String                  `tfsdk:"id"`
	Pools []ComputeConcurrencyPoolModel `tfsdk:"pools"`
}

// ComputeConcurrencyPoolModel defines a single concurrency pool with limits and active usage.
type ComputeConcurrencyPoolModel struct {
	Name              types.String                   `tfsdk:"name"`
	Platforms         []types.String                 `tfsdk:"platforms"`
	Limits            *ComputeConcurrencyLimitsModel `tfsdk:"limits"`
	ActiveConcurrency *ComputeConcurrencyActiveModel `tfsdk:"active_concurrency"`
}

// ComputeConcurrencyLimitsModel defines the maximum concurrency limits for a pool.
type ComputeConcurrencyLimitsModel struct {
	MaxCPU           types.Int64 `tfsdk:"max_cpu"`
	MaxMemoryMb      types.Int64 `tfsdk:"max_memory_mb"`
	MaxInstanceCount types.Int64 `tfsdk:"max_instance_count"`
}

// ComputeConcurrencyActiveModel defines the active resource consumption for a pool.
type ComputeConcurrencyActiveModel struct {
	InstanceCount types.Int64 `tfsdk:"instance_count"`
	CPU           types.Int64 `tfsdk:"cpu"`
	MemoryMb      types.Int64 `tfsdk:"memory_mb"`
}

func (d *computeConcurrencyDataSource) Metadata(ctx context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = "namespace_compute_concurrency"
}

func (d *computeConcurrencyDataSource) Schema(ctx context.Context, req datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	const concurrencyDescription = "Reads workspace compute concurrency pools, active usage, and limits. Note: concurrency pools can overlap, so usage across pools should not be summed."
	const poolsDescription = "Point-in-time concurrency pools, limits, and active resource usage. Note: concurrency pools can overlap and should not be summed."

	resp.Schema = schema.Schema{
		Description:         concurrencyDescription,
		MarkdownDescription: concurrencyDescription,
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description: "Fixed identifier for workspace compute concurrency in Terraform state (`compute_concurrency`).",
				Computed:    true,
			},
			"pools": schema.ListNestedAttribute{
				Description:         poolsDescription,
				MarkdownDescription: poolsDescription,
				Computed:            true,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"name": schema.StringAttribute{
							Description: "Name of the concurrency pool (e.g. `Linux`).",
							Computed:    true,
						},
						"platforms": schema.ListAttribute{
							Description: "Target platforms covered by this pool (e.g. `linux/amd64`), sorted alphabetically. Empty means all enabled platforms.",
							ElementType: types.StringType,
							Computed:    true,
						},
						"limits": schema.SingleNestedAttribute{
							Description: "Configured concurrency limits for this pool, or null if not reported.",
							Computed:    true,
							Attributes: map[string]schema.Attribute{
								"max_cpu": schema.Int64Attribute{
									Description: "Maximum concurrent virtual CPUs permitted in this pool.",
									Computed:    true,
								},
								"max_memory_mb": schema.Int64Attribute{
									Description: "Maximum concurrent memory in megabytes permitted in this pool.",
									Computed:    true,
								},
								"max_instance_count": schema.Int64Attribute{
									Description: "Maximum concurrent instances permitted in this pool.",
									Computed:    true,
								},
							},
						},
						"active_concurrency": schema.SingleNestedAttribute{
							Description: "Currently active concurrency consumption in this pool, or null if not reported.",
							Computed:    true,
							Attributes: map[string]schema.Attribute{
								"instance_count": schema.Int64Attribute{
									Description: "Number of currently active instances in this pool.",
									Computed:    true,
								},
								"cpu": schema.Int64Attribute{
									Description: "Currently active virtual CPUs in this pool.",
									Computed:    true,
								},
								"memory_mb": schema.Int64Attribute{
									Description: "Currently active memory in megabytes in this pool.",
									Computed:    true,
								},
							},
						},
					},
				},
			},
		},
	}
}

func (d *computeConcurrencyDataSource) Configure(ctx context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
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

func (d *computeConcurrencyDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	if d.client == nil {
		resp.Diagnostics.AddError("Unconfigured Client", "The provider client was not configured before reading the data source.")
		return
	}

	rpcResp, err := d.client.GetConcurrency(ctx, &computev1beta.GetConcurrencyRequest{})
	if err != nil {
		if client.IsNotFound(err) {
			tfutil.AddErrorf(&resp.Diagnostics, "Compute Concurrency Not Found", "Failed to get compute concurrency: %s", err.Error())
			return
		}
		if client.HandleGRPCError(ctx, err, &resp.Diagnostics, "read", "namespace_compute_concurrency") {
			tfutil.AddErrorf(&resp.Diagnostics, "Compute Concurrency Not Found", "Failed to get compute concurrency: %s", err.Error())
		}
		return
	}

	rawPools := rpcResp.GetConcurrency()
	pools := make([]ComputeConcurrencyPoolModel, 0, len(rawPools))
	type poolSortEntry struct {
		model       ComputeConcurrencyPoolModel
		platformKey string
	}
	entries := make([]poolSortEntry, 0, len(rawPools))

	for _, p := range rawPools {
		if p == nil {
			continue
		}

		rawPlatforms := make([]string, len(p.GetPlatforms()))
		copy(rawPlatforms, p.GetPlatforms())
		sort.Strings(rawPlatforms)

		tfPlatforms := make([]types.String, 0, len(rawPlatforms))
		for _, plat := range rawPlatforms {
			tfPlatforms = append(tfPlatforms, types.StringValue(plat))
		}

		var limits *ComputeConcurrencyLimitsModel
		if lim := p.GetLimits(); lim != nil {
			limits = &ComputeConcurrencyLimitsModel{
				MaxCPU:           types.Int64Value(lim.GetMaxCpu()),
				MaxMemoryMb:      types.Int64Value(lim.GetMaxMemoryMb()),
				MaxInstanceCount: types.Int64Value(lim.GetMaxInstanceCount()),
			}
		}

		var active *ComputeConcurrencyActiveModel
		if act := p.GetActiveConcurrency(); act != nil {
			active = &ComputeConcurrencyActiveModel{
				InstanceCount: types.Int64Value(act.GetInstanceCount()),
				CPU:           types.Int64Value(act.GetCpu()),
				MemoryMb:      types.Int64Value(act.GetMemoryMb()),
			}
		}

		entries = append(entries, poolSortEntry{
			model: ComputeConcurrencyPoolModel{
				Name:              types.StringValue(p.GetName()),
				Platforms:         tfPlatforms,
				Limits:            limits,
				ActiveConcurrency: active,
			},
			platformKey: strings.Join(rawPlatforms, "\x00"),
		})
	}

	sort.Slice(entries, func(i, j int) bool {
		ni := entries[i].model.Name.ValueString()
		nj := entries[j].model.Name.ValueString()
		if ni != nj {
			return ni < nj
		}
		return entries[i].platformKey < entries[j].platformKey
	})

	for _, e := range entries {
		pools = append(pools, e.model)
	}

	state := ComputeConcurrencyDataSourceModel{
		ID:    types.StringValue("compute_concurrency"),
		Pools: pools,
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}
