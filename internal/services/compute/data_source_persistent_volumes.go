package compute

import (
	"context"
	"fmt"
	"sort"

	computev1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/compute/v1beta"
	stdlib "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/stdlib"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/bsuv/terraform-provider-namespace/internal/client"
	"github.com/bsuv/terraform-provider-namespace/internal/tfutil"
)

var (
	_ datasource.DataSource              = &persistentVolumesDataSource{}
	_ datasource.DataSourceWithConfigure = &persistentVolumesDataSource{}
)

// NewPersistentVolumesDataSource creates a new persistent volumes list data source.
func NewPersistentVolumesDataSource() datasource.DataSource {
	return &persistentVolumesDataSource{}
}

type persistentVolumesDataSource struct {
	client ServiceClient
}

// PersistentVolumesDataSourceModel defines the data source state model.
type PersistentVolumesDataSourceModel struct {
	ID      types.String                      `tfsdk:"id"`
	Tag     types.String                      `tfsdk:"tag"`
	Site    types.String                      `tfsdk:"site"`
	Volumes []PersistentVolumeDataSourceModel `tfsdk:"volumes"`
}

func (d *persistentVolumesDataSource) Metadata(ctx context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = "namespace_persistent_volumes"
}

func (d *persistentVolumesDataSource) Schema(ctx context.Context, req datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Lists Namespace persistent volumes, optionally filtered by tag and/or site.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description: "Deterministic identifier for the persistent volumes query in Terraform state.",
				Computed:    true,
			},
			"tag": schema.StringAttribute{
				Description: "Optional persistent volume tag filter.",
				Optional:    true,
				Validators: []validator.String{
					tfutil.NonEmptyString(),
				},
			},
			"site": schema.StringAttribute{
				Description: "Optional site/region filter (e.g. `zrh`, `ord`, `iad`).",
				Optional:    true,
				Validators: []validator.String{
					tfutil.NonEmptyString(),
				},
			},
			"volumes": schema.ListNestedAttribute{
				Description: "List of persistent volumes matching the filters, sorted deterministically by creation timestamp and ID.",
				Computed:    true,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"id": schema.StringAttribute{
							Description: "Unique persistent volume ID.",
							Computed:    true,
						},
						"tag": schema.StringAttribute{
							Description: "Persistent volume tag.",
							Computed:    true,
						},
						"site": schema.StringAttribute{
							Description: "Site/region where the volume is located, if reported.",
							Computed:    true,
						},
						"size_mb": schema.Int64Attribute{
							Description: "Volume size in megabytes.",
							Computed:    true,
						},
						"created_at": schema.StringAttribute{
							Description: "RFC3339 creation timestamp.",
							Computed:    true,
						},
						"destroyed_at": schema.StringAttribute{
							Description: "RFC3339 destruction timestamp, if destroyed.",
							Computed:    true,
						},
						"attached_to": schema.StringAttribute{
							Description: "Compute instance ID the volume is currently attached to, or null if detached.",
							Computed:    true,
						},
						"released_at": schema.StringAttribute{
							Description: "RFC3339 timestamp when the volume was released/detached.",
							Computed:    true,
						},
						"released_reason": schema.StringAttribute{
							Description: "Reason why the volume was released.",
							Computed:    true,
						},
					},
				},
			},
		},
	}
}

func (d *persistentVolumesDataSource) Configure(ctx context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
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

func (d *persistentVolumesDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config PersistentVolumesDataSourceModel
	diags := req.Config.Get(ctx, &config)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	var unknownAttributes []string
	if config.Tag.IsUnknown() {
		unknownAttributes = append(unknownAttributes, "tag")
	}
	if config.Site.IsUnknown() {
		unknownAttributes = append(unknownAttributes, "site")
	}
	if tfutil.DeferDataSourceReadIfUnknown(req, resp, unknownAttributes...) {
		return
	}

	if d.client == nil {
		resp.Diagnostics.AddError("Unconfigured Client", "The provider client was not configured before reading the data source.")
		return
	}

	tag := config.Tag.ValueString()
	site := config.Site.ValueString()

	fetcher := func(fetchCtx context.Context, pageToken string) ([]*computev1beta.PersistentVolume, string, error) {
		rpcReq := &computev1beta.ListPersistentVolumesRequest{
			Tag: tag,
		}
		if site != "" {
			rpcReq.Site = &stdlib.StringMatcher{
				Values: []string{site},
				Op:     stdlib.StringMatcher_IS_ANY_OF,
			}
		}
		if pageToken != "" {
			rpcReq.PaginationCursor = []byte(pageToken)
		}

		rpcResp, err := d.client.ListPersistentVolumes(fetchCtx, rpcReq)
		if err != nil {
			return nil, "", err
		}

		var nextCursor string
		if len(rpcResp.GetPaginationCursor()) > 0 {
			nextCursor = string(rpcResp.GetPaginationCursor())
		}

		return rpcResp.GetVolumes(), nextCursor, nil
	}

	rawVolumes, err := tfutil.PaginateAll(ctx, fetcher)
	if err != nil {
		if client.IsNotFound(err) {
			tfutil.AddErrorf(&resp.Diagnostics, "Persistent Volumes Not Found", "Failed to list persistent volumes: %s", err.Error())
			return
		}
		if client.HandleGRPCError(ctx, err, &resp.Diagnostics, "read", "namespace_persistent_volumes") {
			tfutil.AddErrorf(&resp.Diagnostics, "Persistent Volumes Not Found", "Failed to list persistent volumes: %s", err.Error())
		}
		return
	}

	nonNilVolumes := make([]*computev1beta.PersistentVolume, 0, len(rawVolumes))
	for _, v := range rawVolumes {
		if v != nil {
			nonNilVolumes = append(nonNilVolumes, v)
		}
	}

	sort.Slice(nonNilVolumes, func(i, j int) bool {
		ci := nonNilVolumes[i].GetCreatedAt()
		cj := nonNilVolumes[j].GetCreatedAt()
		if ci.GetSeconds() != cj.GetSeconds() {
			return ci.GetSeconds() < cj.GetSeconds()
		}
		if ci.GetNanos() != cj.GetNanos() {
			return ci.GetNanos() < cj.GetNanos()
		}
		return nonNilVolumes[i].GetId() < nonNilVolumes[j].GetId()
	})

	volumes := make([]PersistentVolumeDataSourceModel, 0, len(nonNilVolumes))
	for _, v := range nonNilVolumes {
		siteVal := types.StringNull()
		if v.GetSite() != "" {
			siteVal = types.StringValue(v.GetSite())
		}

		attachedToVal := types.StringNull()
		if v.GetAttachedTo() != "" {
			attachedToVal = types.StringValue(v.GetAttachedTo())
		}

		releasedReasonVal := types.StringNull()
		if v.GetReleasedReason() != "" {
			releasedReasonVal = types.StringValue(v.GetReleasedReason())
		}

		volumes = append(volumes, PersistentVolumeDataSourceModel{
			ID:             types.StringValue(v.GetId()),
			Tag:            types.StringValue(v.GetTag()),
			Site:           siteVal,
			SizeMb:         types.Int64Value(int64(v.GetSizeMb())),
			CreatedAt:      tfutil.TimestampToTFString(v.GetCreatedAt()),
			DestroyedAt:    tfutil.TimestampToTFString(v.GetDestroyedAt()),
			AttachedTo:     attachedToVal,
			ReleasedAt:     tfutil.TimestampToTFString(v.GetReleasedAt()),
			ReleasedReason: releasedReasonVal,
		})
	}

	queryID := "persistent_volumes"
	if tag != "" || site != "" {
		queryID = fmt.Sprintf("persistent_volumes:tag=%s:site=%s", tag, site)
	}

	state := PersistentVolumesDataSourceModel{
		ID:      types.StringValue(queryID),
		Tag:     config.Tag,
		Site:    config.Site,
		Volumes: volumes,
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}
