package iam

import (
	"context"
	"fmt"
	"sort"
	"strings"

	iamv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/iam/v1beta"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/bsuv/terraform-provider-namespace/internal/client"
	"github.com/bsuv/terraform-provider-namespace/internal/tfutil"
)

var (
	_ datasource.DataSource              = &revokableTokensDataSource{}
	_ datasource.DataSourceWithConfigure = &revokableTokensDataSource{}
)

// NewRevokableTokensDataSource creates a new revokable tokens data source instance.
func NewRevokableTokensDataSource() datasource.DataSource {
	return &revokableTokensDataSource{}
}

// NewRevokableTokensDataSourceWithClient creates a new revokable tokens data source with a specified ServiceClient (for testing).
func NewRevokableTokensDataSourceWithClient(cli ServiceClient) datasource.DataSource {
	return &revokableTokensDataSource{client: cli}
}

type revokableTokensDataSource struct {
	client ServiceClient
}

type RevokableTokensDataSourceModel struct {
	ID             types.String          `tfsdk:"id"`
	IncludeRevoked types.Bool            `tfsdk:"include_revoked"`
	Tokens         []RevokableTokenModel `tfsdk:"tokens"`
}

type RevokableTokenModel struct {
	TokenID          types.String                    `tfsdk:"token_id"`
	TenantID         types.String                    `tfsdk:"tenant_id"`
	Name             types.String                    `tfsdk:"name"`
	Description      types.String                    `tfsdk:"description"`
	CreatedAt        types.String                    `tfsdk:"created_at"`
	ExpiresAt        types.String                    `tfsdk:"expires_at"`
	RevokedAt        types.String                    `tfsdk:"revoked_at"`
	RevokedByActorID types.String                    `tfsdk:"revoked_by_actor_id"`
	CreatorActorID   types.String                    `tfsdk:"creator_actor_id"`
	Scope            types.String                    `tfsdk:"scope"`
	State            types.String                    `tfsdk:"state"`
	Permissions      []RevokableTokenPermissionModel `tfsdk:"permissions"`
}

type RevokableTokenPermissionModel struct {
	ResourceType types.String   `tfsdk:"resource_type"`
	ResourceID   types.String   `tfsdk:"resource_id"`
	Actions      []types.String `tfsdk:"actions"`
}

func (d *revokableTokensDataSource) Metadata(ctx context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = "namespace_revokable_tokens"
}

func (d *revokableTokensDataSource) Schema(ctx context.Context, req datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Lists metadata-only audit and inventory records (`tok_*`) for revokable tokens belonging to the authenticated tenant. Bearer secrets are never returned.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description: "Constant identifier for the revokable tokens data source.",
				Computed:    true,
			},
			"include_revoked": schema.BoolAttribute{
				Description: "Whether to include revoked tokens in the returned inventory. Defaults to false when omitted.",
				Optional:    true,
			},
			"tokens": schema.ListNestedAttribute{
				Description: "Metadata-only list of revokable tokens, sorted deterministically by created_at then token_id ascending.",
				Computed:    true,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"token_id": schema.StringAttribute{
							Description: "Unique identifier of the revokable token (`tok_*`).",
							Computed:    true,
						},
						"tenant_id": schema.StringAttribute{
							Description: "Tenant identifier owning the revokable token.",
							Computed:    true,
						},
						"name": schema.StringAttribute{
							Description: "Human-readable token name.",
							Computed:    true,
						},
						"description": schema.StringAttribute{
							Description: "Optional token description. Null when unset.",
							Computed:    true,
						},
						"created_at": schema.StringAttribute{
							Description: "RFC3339 creation timestamp.",
							Computed:    true,
						},
						"expires_at": schema.StringAttribute{
							Description: "RFC3339 expiration timestamp. Null for tokens with unlimited lifetime (such as membership-scoped tokens).",
							Computed:    true,
						},
						"revoked_at": schema.StringAttribute{
							Description: "RFC3339 revocation timestamp. Null if the token has not been revoked.",
							Computed:    true,
						},
						"revoked_by_actor_id": schema.StringAttribute{
							Description: "Actor identifier that revoked the token. Null if the token has not been revoked.",
							Computed:    true,
						},
						"creator_actor_id": schema.StringAttribute{
							Description: "Actor identifier that created the token. Null when unset.",
							Computed:    true,
						},
						"scope": schema.StringAttribute{
							Description: "Token scope (`SCOPE_UNKNOWN`, `TENANT_SCOPE`, `TENANT_MEMBERSHIP_SCOPE`).",
							Computed:    true,
						},
						"state": schema.StringAttribute{
							Description: "Token lifecycle state (`STATE_UNKNOWN`, `ACTIVE`, `REVOKED`, `EXPIRED`).",
							Computed:    true,
						},
						"permissions": schema.ListNestedAttribute{
							Description: "Permissions granted to the token, sorted deterministically.",
							Computed:    true,
							NestedObject: schema.NestedAttributeObject{
								Attributes: map[string]schema.Attribute{
									"resource_type": schema.StringAttribute{
										Description: "Resource type identifier.",
										Computed:    true,
									},
									"resource_id": schema.StringAttribute{
										Description: "Target resource identifier. Empty string (`\"\"`) represents wildcard access to all resources of resource_type.",
										Computed:    true,
									},
									"actions": schema.ListAttribute{
										Description: "Allowed action strings, sorted alphabetically.",
										ElementType: types.StringType,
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

func (d *revokableTokensDataSource) Configure(ctx context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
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

func (d *revokableTokensDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config RevokableTokensDataSourceModel
	diags := req.Config.Get(ctx, &config)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	var unknownAttributes []string
	if config.IncludeRevoked.IsUnknown() {
		unknownAttributes = append(unknownAttributes, "include_revoked")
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

	includeRevoked := !config.IncludeRevoked.IsNull() && config.IncludeRevoked.ValueBool()

	fetcher := func(fetchCtx context.Context, pageToken string) ([]*iamv1beta.RevokableToken, string, error) {
		rpcReq := &iamv1beta.ListRevokableTokensRequest{
			IncludeRevoked: includeRevoked,
		}
		if pageToken != "" {
			rpcReq.PaginationCursor = []byte(pageToken)
		}

		rpcResp, err := d.client.ListRevokableTokens(fetchCtx, rpcReq)
		if err != nil {
			return nil, "", err
		}

		var nextCursor string
		if len(rpcResp.GetPaginationCursor()) > 0 {
			nextCursor = string(rpcResp.GetPaginationCursor())
		}

		return rpcResp.GetTokens(), nextCursor, nil
	}

	rawTokens, err := tfutil.PaginateAll(ctx, fetcher)
	if err != nil {
		if client.IsNotFound(err) {
			tfutil.AddErrorf(&resp.Diagnostics, "Revokable Tokens Not Found", "Failed to list revokable tokens: %s", err.Error())
			return
		}
		if client.HandleGRPCError(ctx, err, &resp.Diagnostics, "read", "namespace_revokable_tokens") {
			tfutil.AddErrorf(&resp.Diagnostics, "Revokable Tokens Not Found", "Failed to list revokable tokens: %s", err.Error())
		}
		return
	}

	tokens := make([]*iamv1beta.RevokableToken, 0, len(rawTokens))
	for _, tok := range rawTokens {
		if tok != nil {
			tokens = append(tokens, tok)
		}
	}

	sort.SliceStable(tokens, func(i, j int) bool {
		secI := tokens[i].GetCreatedAt().GetSeconds()
		secJ := tokens[j].GetCreatedAt().GetSeconds()
		if secI != secJ {
			return secI < secJ
		}
		nanosI := tokens[i].GetCreatedAt().GetNanos()
		nanosJ := tokens[j].GetCreatedAt().GetNanos()
		if nanosI != nanosJ {
			return nanosI < nanosJ
		}
		return tokens[i].GetTokenId() < tokens[j].GetTokenId()
	})

	tokenModels := make([]RevokableTokenModel, 0, len(tokens))
	for _, tok := range tokens {
		tokenModels = append(tokenModels, RevokableTokenModel{
			TokenID:          types.StringValue(tok.GetTokenId()),
			TenantID:         types.StringValue(tok.GetTenantId()),
			Name:             types.StringValue(tok.GetName()),
			Description:      optionalStringOrNull(tok.GetDescription()),
			CreatedAt:        tfutil.TimestampToTFString(tok.GetCreatedAt()),
			ExpiresAt:        tfutil.TimestampToTFString(tok.GetExpiresAt()),
			RevokedAt:        tfutil.TimestampToTFString(tok.GetRevokedAt()),
			RevokedByActorID: optionalStringOrNull(tok.GetRevokedByActorId()),
			CreatorActorID:   optionalStringOrNull(tok.GetCreatorActorId()),
			Scope:            types.StringValue(tok.GetScope().String()),
			State:            types.StringValue(tok.GetState().String()),
			Permissions:      sortAndMapRevokableTokenPermissions(tok.GetPermissions()),
		})
	}

	state := RevokableTokensDataSourceModel{
		ID:             types.StringValue("revokable_tokens"),
		IncludeRevoked: config.IncludeRevoked,
		Tokens:         tokenModels,
	}

	diags = resp.State.Set(ctx, &state)
	resp.Diagnostics.Append(diags...)
}

func optionalStringOrNull(s string) types.String {
	if s == "" {
		return types.StringNull()
	}
	return types.StringValue(s)
}

func sortAndMapRevokableTokenPermissions(raw []*iamv1beta.Permission) []RevokableTokenPermissionModel {
	type sortedPerm struct {
		resourceType string
		resourceID   string
		actions      []string
		actionsKey   string
	}

	items := make([]sortedPerm, 0, len(raw))
	for _, p := range raw {
		if p == nil {
			continue
		}
		acts := make([]string, len(p.GetActions()))
		copy(acts, p.GetActions())
		sort.Strings(acts)
		items = append(items, sortedPerm{
			resourceType: p.GetResourceType(),
			resourceID:   p.GetResourceId(),
			actions:      acts,
			actionsKey:   strings.Join(acts, "\x00"),
		})
	}

	sort.SliceStable(items, func(i, j int) bool {
		if items[i].resourceType != items[j].resourceType {
			return items[i].resourceType < items[j].resourceType
		}
		if items[i].resourceID != items[j].resourceID {
			return items[i].resourceID < items[j].resourceID
		}
		return items[i].actionsKey < items[j].actionsKey
	})

	out := make([]RevokableTokenPermissionModel, 0, len(items))
	for _, item := range items {
		actionVals := make([]types.String, 0, len(item.actions))
		for _, a := range item.actions {
			actionVals = append(actionVals, types.StringValue(a))
		}
		out = append(out, RevokableTokenPermissionModel{
			ResourceType: types.StringValue(item.resourceType),
			ResourceID:   types.StringValue(item.resourceID),
			Actions:      actionVals,
		})
	}
	return out
}
