package iam

import (
	"context"
	"fmt"
	"strings"

	iamv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/iam/v1beta"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/bsuv/terraform-provider-namespace/internal/client"
	"github.com/bsuv/terraform-provider-namespace/internal/tfutil"
)

var (
	_ ephemeral.EphemeralResource              = &oidcTenantTokenEphemeralResource{}
	_ ephemeral.EphemeralResourceWithConfigure = &oidcTenantTokenEphemeralResource{}
)

// NewOIDCTenantTokenEphemeralResource creates an ephemeral resource for namespace_oidc_tenant_token.
func NewOIDCTenantTokenEphemeralResource() ephemeral.EphemeralResource {
	return &oidcTenantTokenEphemeralResource{}
}

// NewOIDCTenantTokenEphemeralResourceWithClient creates an ephemeral resource with a specified ServiceClient (for testing).
func NewOIDCTenantTokenEphemeralResourceWithClient(cli ServiceClient) ephemeral.EphemeralResource {
	return &oidcTenantTokenEphemeralResource{client: cli}
}

type oidcTenantTokenEphemeralResource struct {
	client ServiceClient
}

type OIDCTenantTokenEphemeralModel struct {
	TenantID     types.String `tfsdk:"tenant_id"`
	OIDCToken    types.String `tfsdk:"oidc_token"`
	DurationSecs types.Int64  `tfsdk:"duration_secs"`
	BearerToken  types.String `tfsdk:"bearer_token"`
}

func (e *oidcTenantTokenEphemeralResource) Metadata(ctx context.Context, req ephemeral.MetadataRequest, resp *ephemeral.MetadataResponse) {
	resp.TypeName = "namespace_oidc_tenant_token"
}

func (e *oidcTenantTokenEphemeralResource) Schema(ctx context.Context, req ephemeral.SchemaRequest, resp *ephemeral.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Exchanges an external OIDC token from a trusted issuer for a short-lived Namespace Cloud tenant bearer token using an unauthenticated IAM call. Ideal for cross-tenant CI workflows. The issued token is available only in-memory during Terraform operations and is not persisted to state.",
		Attributes: map[string]schema.Attribute{
			"tenant_id": schema.StringAttribute{
				Description: "Namespace tenant identifier for which the bearer token is issued.",
				Required:    true,
				Validators: []validator.String{
					tfutil.NonEmptyString(),
				},
			},
			"oidc_token": schema.StringAttribute{
				Description: "External OIDC JWT token from a trusted issuer used to authenticate the exchange.",
				Required:    true,
				Sensitive:   true,
				Validators: []validator.String{
					tfutil.NonEmptyString(),
				},
			},
			"duration_secs": schema.Int64Attribute{
				Description: "Requested validity duration of the issued tenant token in seconds. If omitted, the Namespace API default is used.",
				Optional:    true,
				Validators: []validator.Int64{
					tfutil.Int64Between(1, 315576000000),
				},
			},
			"bearer_token": schema.StringAttribute{
				Description: "Issued short-lived tenant bearer token.",
				Computed:    true,
				Sensitive:   true,
			},
		},
	}
}

func (e *oidcTenantTokenEphemeralResource) Configure(ctx context.Context, req ephemeral.ConfigureRequest, resp *ephemeral.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	cl, ok := req.ProviderData.(*client.Client)
	if !ok {
		resp.Diagnostics.AddError(
			"Unexpected Ephemeral Resource Configure Type",
			fmt.Sprintf("Expected *client.Client, got: %T. Please report this issue to the provider developers.", req.ProviderData),
		)
		return
	}
	e.client = NewDomainClient(cl)
}

func (e *oidcTenantTokenEphemeralResource) Open(ctx context.Context, req ephemeral.OpenRequest, resp *ephemeral.OpenResponse) {
	var data OIDCTenantTokenEphemeralModel
	diags := req.Config.Get(ctx, &data)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	if data.TenantID.IsUnknown() || data.OIDCToken.IsUnknown() || data.DurationSecs.IsUnknown() {
		if req.ClientCapabilities.DeferralAllowed {
			resp.Deferred = &ephemeral.Deferred{
				Reason: ephemeral.DeferredReasonEphemeralResourceConfigUnknown,
			}
			return
		}
		resp.Diagnostics.AddError("Unknown Ephemeral Resource Configuration", "Configuration contains unknown values and cannot be resolved.")
		return
	}

	if e.client == nil {
		resp.Diagnostics.AddError(
			"Unconfigured Client",
			"The provider client was not configured before opening the ephemeral resource.",
		)
		return
	}

	pbReq := &iamv1beta.IssueTenantTokenWithOIDCRequest{
		TenantId:  data.TenantID.ValueString(),
		OidcToken: data.OIDCToken.ValueString(),
	}

	if !data.DurationSecs.IsNull() && !data.DurationSecs.IsUnknown() {
		pbReq.Duration = &durationpb.Duration{Seconds: data.DurationSecs.ValueInt64()}
	}

	tokenResp, err := e.client.IssueTenantTokenWithOIDC(ctx, pbReq)
	if err != nil {
		client.HandleGRPCError(ctx, err, &resp.Diagnostics, "open", "namespace_oidc_tenant_token")
		return
	}
	if tokenResp == nil || strings.TrimSpace(tokenResp.GetBearerToken()) == "" {
		resp.Diagnostics.AddError("API Response Error", "IssueTenantTokenWithOIDC returned an empty bearer token.")
		return
	}

	data.BearerToken = types.StringValue(tokenResp.GetBearerToken())

	diags = resp.Result.Set(ctx, &data)
	resp.Diagnostics.Append(diags...)
}
