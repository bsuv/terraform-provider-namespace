package registry

import (
	"context"
	"fmt"
	"sort"

	registryv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/registry/v1beta"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/bsuv/terraform-provider-namespace/internal/client"
	"github.com/bsuv/terraform-provider-namespace/internal/tfutil"
)

var (
	_ datasource.DataSource              = &registryTagsDataSource{}
	_ datasource.DataSourceWithConfigure = &registryTagsDataSource{}
)

// NewRegistryTagsDataSource creates a new registry tags data source.
func NewRegistryTagsDataSource() datasource.DataSource {
	return &registryTagsDataSource{}
}

// NewRegistryTagsDataSourceWithClient creates a new registry tags data source with a specified ServiceClient (for testing).
func NewRegistryTagsDataSourceWithClient(cli ServiceClient) datasource.DataSource {
	return &registryTagsDataSource{client: cli}
}

type registryTagsDataSource struct {
	client ServiceClient
}

// RegistryTagsDataSourceModel defines the state model for namespace_registry_tags.
type RegistryTagsDataSourceModel struct {
	ID         types.String            `tfsdk:"id"`
	Repository types.String            `tfsdk:"repository"`
	Tags       []RegistryTagEntryModel `tfsdk:"tags"`
}

// RegistryTagEntryModel defines an individual tag entry returned by ListTags.
type RegistryTagEntryModel struct {
	Tag       types.String             `tfsdk:"tag"`
	CreatedAt types.String             `tfsdk:"created_at"`
	Image     *RegistryImageEntryModel `tfsdk:"image"`
}

func (d *registryTagsDataSource) Metadata(ctx context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = "namespace_registry_tags"
}

func (d *registryTagsDataSource) Schema(ctx context.Context, req datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Lists and paginates all tags within a container registry repository.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description: "Identifier for this tag list query, matching the repository name.",
				Computed:    true,
			},
			"repository": schema.StringAttribute{
				Description: "Name of the container registry repository to list tags from.",
				Required:    true,
				Validators: []validator.String{
					tfutil.NonEmptyString(),
				},
			},
			"tags": schema.ListNestedAttribute{
				Description: "List of tags in the repository, sorted deterministically by tag name.",
				Computed:    true,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"tag": schema.StringAttribute{
							Description: "Tag name.",
							Computed:    true,
						},
						"created_at": schema.StringAttribute{
							Description: "RFC3339 timestamp when the tag was created.",
							Computed:    true,
						},
						"image": schema.SingleNestedAttribute{
							Description: "Container image referenced by this tag, if present.",
							Computed:    true,
							Attributes:  imageEntrySchemaAttributes(),
						},
					},
				},
			},
		},
	}
}

func (d *registryTagsDataSource) Configure(ctx context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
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

func (d *registryTagsDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config RegistryTagsDataSourceModel
	diags := req.Config.Get(ctx, &config)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	var unknownAttributes []string
	if config.Repository.IsUnknown() {
		unknownAttributes = append(unknownAttributes, "repository")
	}
	if tfutil.DeferDataSourceReadIfUnknown(req, resp, unknownAttributes...) {
		return
	}

	if d.client == nil {
		resp.Diagnostics.AddError(
			"Unconfigured Client",
			"The provider client was not configured before reading the data source.",
		)
		return
	}

	repo := config.Repository.ValueString()
	if repo == "" {
		resp.Diagnostics.AddError(
			"Missing Required Attribute",
			"`repository` must be specified for namespace_registry_tags.",
		)
		return
	}

	fetcher := func(fetchCtx context.Context, pageToken string) ([]*registryv1beta.Tag, string, error) {
		rpcReq := &registryv1beta.ListTagsRequest{
			Repository: repo,
		}
		if pageToken != "" {
			rpcReq.PaginationCursor = []byte(pageToken)
		}

		rpcResp, err := d.client.ListTags(fetchCtx, rpcReq)
		if err != nil {
			return nil, "", err
		}

		var nextCursor string
		if len(rpcResp.GetPaginationCursor()) > 0 {
			nextCursor = string(rpcResp.GetPaginationCursor())
		}

		return rpcResp.GetTags(), nextCursor, nil
	}

	rawTags, err := tfutil.PaginateAll(ctx, fetcher)
	if err != nil {
		if st, ok := status.FromError(err); ok && st.Code() == codes.NotFound {
			tfutil.AddErrorf(
				&resp.Diagnostics,
				"Registry Repository Not Found",
				"No registry repository found for %q: %s",
				repo,
				client.RedactSecrets(st.Message()),
			)
			return
		}
		if client.HandleGRPCError(ctx, err, &resp.Diagnostics, "read", "namespace_registry_tags") {
			tfutil.AddErrorf(
				&resp.Diagnostics,
				"Registry Repository Not Found",
				"No registry repository found for %q: %s",
				repo,
				client.RedactSecrets(err.Error()),
			)
		}
		return
	}

	tags := make([]*registryv1beta.Tag, 0, len(rawTags))
	for _, t := range rawTags {
		if t == nil {
			continue
		}
		tags = append(tags, t)
	}

	// Deterministic sorting: Tag ascending, tie-break by CreatedAt (seconds, nanos) ascending, then Image.Digest ascending
	sort.Slice(tags, func(i, j int) bool {
		tagI := tags[i].GetTag()
		tagJ := tags[j].GetTag()
		if tagI != tagJ {
			return tagI < tagJ
		}
		secI := tags[i].GetCreatedAt().GetSeconds()
		secJ := tags[j].GetCreatedAt().GetSeconds()
		if secI != secJ {
			return secI < secJ
		}
		nanosI := tags[i].GetCreatedAt().GetNanos()
		nanosJ := tags[j].GetCreatedAt().GetNanos()
		if nanosI != nanosJ {
			return nanosI < nanosJ
		}
		return tags[i].GetImage().GetDigest() < tags[j].GetImage().GetDigest()
	})

	tagList := make([]RegistryTagEntryModel, 0, len(tags))
	for _, t := range tags {
		var imageModel *RegistryImageEntryModel
		if img := t.GetImage(); img != nil {
			flattened, entryDiags := flattenImageEntry(ctx, img)
			resp.Diagnostics.Append(entryDiags...)
			if resp.Diagnostics.HasError() {
				return
			}
			imageModel = &flattened
		}

		tagList = append(tagList, RegistryTagEntryModel{
			Tag:       types.StringValue(t.GetTag()),
			CreatedAt: tfutil.TimestampToTFString(t.GetCreatedAt()),
			Image:     imageModel,
		})
	}

	state := RegistryTagsDataSourceModel{
		ID:         types.StringValue(repo),
		Repository: types.StringValue(repo),
		Tags:       tagList,
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}
