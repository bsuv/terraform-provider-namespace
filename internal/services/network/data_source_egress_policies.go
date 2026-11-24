package network

import (
	"context"
	"fmt"
	"sort"

	networkv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/network/v1beta"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/bsuv/terraform-provider-namespace/internal/client"
	"github.com/bsuv/terraform-provider-namespace/internal/tfutil"
)

var (
	_ datasource.DataSource              = &egressPoliciesDataSource{}
	_ datasource.DataSourceWithConfigure = &egressPoliciesDataSource{}
)

// NewEgressPoliciesDataSource creates a new egress policies collection data source instance.
func NewEgressPoliciesDataSource() datasource.DataSource {
	return &egressPoliciesDataSource{}
}

type egressPoliciesDataSource struct {
	client ServiceClient
}

// EgressPoliciesDataSourceModel defines the Terraform state model for namespace_egress_policies.
type EgressPoliciesDataSourceModel struct {
	ID       types.String             `tfsdk:"id"`
	Policies []EgressPolicyEntryModel `tfsdk:"policies"`
}

// EgressPolicyEntryModel represents a single egress policy entry in namespace_egress_policies.
type EgressPolicyEntryModel struct {
	Tag         types.String           `tfsdk:"tag"`
	Description types.String           `tfsdk:"description"`
	Revision    types.Int64            `tfsdk:"revision"`
	Spec        *EgressPolicySpecModel `tfsdk:"spec"`
}

func (d *egressPoliciesDataSource) Metadata(ctx context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = "namespace_egress_policies"
}

func (d *egressPoliciesDataSource) Schema(ctx context.Context, req datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Lists all Namespace Cloud workspace network egress policies, sorted deterministically by tag.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description: "Fixed identifier for the egress policies data source in Terraform state (`egress_policies`).",
				Computed:    true,
			},
			"policies": schema.ListNestedAttribute{
				Description: "List of workspace egress policies sorted deterministically by `tag`.",
				Computed:    true,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"tag": schema.StringAttribute{
							Description: "Workspace-unique tag of the egress policy.",
							Computed:    true,
						},
						"description": schema.StringAttribute{
							Description: "Human-readable description of the egress policy.",
							Computed:    true,
						},
						"revision": schema.Int64Attribute{
							Description: "Current server-assigned revision number of the egress policy.",
							Computed:    true,
						},
						"spec": egressPolicySpecSchema(),
					},
				},
			},
		},
	}
}

func (d *egressPoliciesDataSource) Configure(ctx context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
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

func (d *egressPoliciesDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	if d.client == nil {
		resp.Diagnostics.AddError("Unconfigured Data Source", "The egress policies data source has not been configured with a Namespace API client.")
		return
	}

	rpcResp, err := d.client.ListEgressPolicies(ctx, &networkv1beta.ListEgressPoliciesRequest{})
	if err != nil {
		if client.IsNotFound(err) {
			tfutil.AddErrorf(&resp.Diagnostics, "Egress Policies Not Found", "Failed to list egress policies: %s", err.Error())
			return
		}
		if client.HandleGRPCError(ctx, err, &resp.Diagnostics, "read", "namespace_egress_policies") {
			tfutil.AddErrorf(&resp.Diagnostics, "Egress Policies Not Found", "Failed to list egress policies: %s", err.Error())
		}
		return
	}

	entries := make([]EgressPolicyEntryModel, 0, len(rpcResp.GetPolicies()))
	for _, entry := range rpcResp.GetPolicies() {
		if entry == nil || entry.GetPolicy() == nil {
			continue
		}
		p := entry.GetPolicy()
		entries = append(entries, EgressPolicyEntryModel{
			Tag:         types.StringValue(p.GetTag()),
			Description: stringOrNull(p.GetDescription()),
			Revision:    types.Int64Value(entry.GetRevision()),
			Spec:        flattenEgressPolicySpec(p.GetSpec()),
		})
	}

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Tag.ValueString() != entries[j].Tag.ValueString() {
			return entries[i].Tag.ValueString() < entries[j].Tag.ValueString()
		}
		return entries[i].Revision.ValueInt64() < entries[j].Revision.ValueInt64()
	})

	state := EgressPoliciesDataSourceModel{
		ID:       types.StringValue("egress_policies"),
		Policies: entries,
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}
