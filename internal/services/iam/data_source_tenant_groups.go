package iam

import (
	"context"
	"fmt"
	"sort"

	iamv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/iam/v1beta"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/bsuv/terraform-provider-namespace/internal/client"
	"github.com/bsuv/terraform-provider-namespace/internal/tfutil"
)

var (
	_ datasource.DataSource              = &tenantGroupsDataSource{}
	_ datasource.DataSourceWithConfigure = &tenantGroupsDataSource{}
)

// NewTenantGroupsDataSource creates a new tenant groups data source instance.
func NewTenantGroupsDataSource() datasource.DataSource {
	return &tenantGroupsDataSource{}
}

// NewTenantGroupsDataSourceWithClient creates a new tenant groups data source with a specified ServiceClient (for testing).
func NewTenantGroupsDataSourceWithClient(cli ServiceClient) datasource.DataSource {
	return &tenantGroupsDataSource{client: cli}
}

type tenantGroupsDataSource struct {
	client ServiceClient
}

type TenantGroupsDataSourceModel struct {
	ID           types.String            `tfsdk:"id"`
	TenantGroups []TenantGroupEntryModel `tfsdk:"tenant_groups"`
}

type TenantGroupEntryModel struct {
	Name     types.String             `tfsdk:"name"`
	Policies []TenantGroupPolicyModel `tfsdk:"policies"`
	Versions []TenantGroupPolicyModel `tfsdk:"versions"`
}

func (d *tenantGroupsDataSource) Metadata(ctx context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = "namespace_tenant_groups"
}

func (d *tenantGroupsDataSource) Schema(ctx context.Context, req datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Lists all Namespace Cloud IAM tenant groups owned by the Partner Account.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description: "Constant identifier for the tenant groups data source.",
				Computed:    true,
			},
			"tenant_groups": schema.ListNestedAttribute{
				Description: "List of tenant groups sorted deterministically by name ascending.",
				Computed:    true,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"name": schema.StringAttribute{
							Description: "Unique name of the tenant group.",
							Computed:    true,
						},
						"policies": schema.ListNestedAttribute{
							Description: "Active policies attached to the tenant group, sorted deterministically by (policy, value) ascending.",
							Computed:    true,
							NestedObject: schema.NestedAttributeObject{
								Attributes: map[string]schema.Attribute{
									"policy": schema.StringAttribute{
										Description: "Fully qualified policy identifier type.",
										Computed:    true,
									},
									"value": schema.StringAttribute{
										Description: "Policy configuration value.",
										Computed:    true,
									},
								},
							},
						},
						"versions": schema.ListNestedAttribute{
							Description: "Historical policy versions configured for this tenant group, sorted deterministically by (policy, value) ascending.",
							Computed:    true,
							NestedObject: schema.NestedAttributeObject{
								Attributes: map[string]schema.Attribute{
									"policy": schema.StringAttribute{
										Description: "Policy identifier type.",
										Computed:    true,
									},
									"value": schema.StringAttribute{
										Description: "Policy configuration value.",
										Computed:    true,
									},
								},
							},
						},
					},
				},
			},
		},
	}
}

func (d *tenantGroupsDataSource) Configure(ctx context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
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

func (d *tenantGroupsDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	if d.client == nil {
		resp.Diagnostics.AddError(
			"Unconfigured Client",
			"The provider client was not configured before reading the data source.",
		)
		return
	}

	listResp, err := d.client.ListTenantGroups(ctx, &iamv1beta.ListTenantGroupsRequest{})
	if err != nil {
		if client.IsNotFound(err) {
			tfutil.AddErrorf(&resp.Diagnostics, "Tenant Groups Not Found", "Failed to list tenant groups: %s", err.Error())
			return
		}
		if client.HandleGRPCError(ctx, err, &resp.Diagnostics, "read", "namespace_tenant_groups") {
			tfutil.AddErrorf(&resp.Diagnostics, "Tenant Groups Not Found", "Failed to list tenant groups: %s", err.Error())
		}
		return
	}

	rawGroups := make([]*iamv1beta.ListTenantGroupsResponse_TenantGroup, 0, len(listResp.GetTenantGroups()))
	for _, g := range listResp.GetTenantGroups() {
		if g != nil {
			rawGroups = append(rawGroups, g)
		}
	}

	sort.SliceStable(rawGroups, func(i, j int) bool {
		return rawGroups[i].GetName() < rawGroups[j].GetName()
	})

	groups := make([]TenantGroupEntryModel, 0, len(rawGroups))
	for _, g := range rawGroups {
		groups = append(groups, TenantGroupEntryModel{
			Name:     types.StringValue(g.GetName()),
			Policies: sortAndMapTenantGroupPolicies(g.GetPolicies()),
			Versions: sortAndMapTenantGroupPolicies(g.GetVersions()),
		})
	}

	state := TenantGroupsDataSourceModel{
		ID:           types.StringValue("tenant_groups"),
		TenantGroups: groups,
	}

	diags := resp.State.Set(ctx, &state)
	resp.Diagnostics.Append(diags...)
}

func sortAndMapTenantGroupPolicies(raw []*iamv1beta.TenantGroupPolicy) []TenantGroupPolicyModel {
	filtered := make([]*iamv1beta.TenantGroupPolicy, 0, len(raw))
	for _, p := range raw {
		if p != nil {
			filtered = append(filtered, p)
		}
	}
	sort.SliceStable(filtered, func(i, j int) bool {
		if filtered[i].GetPolicy() != filtered[j].GetPolicy() {
			return filtered[i].GetPolicy() < filtered[j].GetPolicy()
		}
		return filtered[i].GetValue() < filtered[j].GetValue()
	})
	out := make([]TenantGroupPolicyModel, 0, len(filtered))
	for _, p := range filtered {
		out = append(out, TenantGroupPolicyModel{
			Policy: types.StringValue(p.GetPolicy()),
			Value:  types.StringValue(p.GetValue()),
		})
	}
	return out
}
