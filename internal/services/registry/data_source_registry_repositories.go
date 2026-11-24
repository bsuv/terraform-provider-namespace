package registry

import (
	"context"
	"fmt"
	"sort"

	registryv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/registry/v1beta"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/bsuv/terraform-provider-namespace/internal/client"
	"github.com/bsuv/terraform-provider-namespace/internal/tfutil"
)

var (
	_ datasource.DataSource              = &registryRepositoriesDataSource{}
	_ datasource.DataSourceWithConfigure = &registryRepositoriesDataSource{}
)

// NewRegistryRepositoriesDataSource creates a new registry repositories data source.
func NewRegistryRepositoriesDataSource() datasource.DataSource {
	return &registryRepositoriesDataSource{}
}

// NewRegistryRepositoriesDataSourceWithClient creates a new registry repositories data source with a specified ServiceClient (for testing).
func NewRegistryRepositoriesDataSourceWithClient(cli ServiceClient) datasource.DataSource {
	return &registryRepositoriesDataSource{client: cli}
}

type registryRepositoriesDataSource struct {
	client ServiceClient
}

// RegistryRepositoriesDataSourceModel defines the state model for namespace_registry_repositories.
type RegistryRepositoriesDataSourceModel struct {
	ID           types.String              `tfsdk:"id"`
	Repositories []RegistryRepositoryModel `tfsdk:"repositories"`
}

// RegistryRepositoryModel defines an individual container registry repository entry.
type RegistryRepositoryModel struct {
	Name     types.String `tfsdk:"name"`
	LastPush types.String `tfsdk:"last_push"`
}

func (d *registryRepositoriesDataSource) Metadata(ctx context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = "namespace_registry_repositories"
}

func (d *registryRepositoriesDataSource) Schema(ctx context.Context, req datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Lists and paginates all container registry repositories in the Namespace tenant.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description: "Static identifier for this repository list query (`repositories`).",
				Computed:    true,
			},
			"repositories": schema.ListNestedAttribute{
				Description: "List of container registry repositories sorted deterministically by name.",
				Computed:    true,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"name": schema.StringAttribute{
							Description: "Repository name.",
							Computed:    true,
						},
						"last_push": schema.StringAttribute{
							Description: "RFC3339 timestamp of the last push to this repository, if available.",
							Computed:    true,
						},
					},
				},
			},
		},
	}
}

func (d *registryRepositoriesDataSource) Configure(ctx context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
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

func (d *registryRepositoriesDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	if d.client == nil {
		resp.Diagnostics.AddError(
			"Unconfigured Client",
			"The provider client was not configured before reading the data source.",
		)
		return
	}

	fetcher := func(fetchCtx context.Context, pageToken string) ([]*registryv1beta.Repository, string, error) {
		rpcReq := &registryv1beta.ListRepositoriesRequest{}
		if pageToken != "" {
			rpcReq.PaginationCursor = []byte(pageToken)
		}

		rpcResp, err := d.client.ListRepositories(fetchCtx, rpcReq)
		if err != nil {
			return nil, "", err
		}

		var nextCursor string
		if len(rpcResp.GetPaginationCursor()) > 0 {
			nextCursor = string(rpcResp.GetPaginationCursor())
		}

		return rpcResp.GetRepositories(), nextCursor, nil
	}

	rawRepos, err := tfutil.PaginateAll(ctx, fetcher)
	if err != nil {
		if client.HandleGRPCError(ctx, err, &resp.Diagnostics, "read", "namespace_registry_repositories") {
			tfutil.AddErrorf(
				&resp.Diagnostics,
				"Registry Repositories Not Found",
				"Failed to list registry repositories: %s",
				client.RedactSecrets(err.Error()),
			)
		}
		return
	}

	repos := make([]*registryv1beta.Repository, 0, len(rawRepos))
	for _, r := range rawRepos {
		if r == nil {
			continue
		}
		repos = append(repos, r)
	}

	// Deterministic sorting: Name ascending, tie-break by LastPush (seconds, nanos) ascending
	sort.Slice(repos, func(i, j int) bool {
		nameI := repos[i].GetName()
		nameJ := repos[j].GetName()
		if nameI != nameJ {
			return nameI < nameJ
		}
		secI := repos[i].GetLastPush().GetSeconds()
		secJ := repos[j].GetLastPush().GetSeconds()
		if secI != secJ {
			return secI < secJ
		}
		return repos[i].GetLastPush().GetNanos() < repos[j].GetLastPush().GetNanos()
	})

	repoList := make([]RegistryRepositoryModel, 0, len(repos))
	for _, r := range repos {
		repoList = append(repoList, RegistryRepositoryModel{
			Name:     types.StringValue(r.GetName()),
			LastPush: tfutil.TimestampToTFString(r.GetLastPush()),
		})
	}

	state := RegistryRepositoriesDataSourceModel{
		ID:           types.StringValue("repositories"),
		Repositories: repoList,
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}
