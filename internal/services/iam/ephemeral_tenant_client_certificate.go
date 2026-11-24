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
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	"github.com/bsuv/terraform-provider-namespace/internal/client"
	"github.com/bsuv/terraform-provider-namespace/internal/tfutil"
)

var (
	_ ephemeral.EphemeralResource              = &tenantClientCertificateEphemeralResource{}
	_ ephemeral.EphemeralResourceWithConfigure = &tenantClientCertificateEphemeralResource{}
)

// NewTenantClientCertificateEphemeralResource creates an ephemeral resource for namespace_tenant_client_certificate.
func NewTenantClientCertificateEphemeralResource() ephemeral.EphemeralResource {
	return &tenantClientCertificateEphemeralResource{}
}

// NewTenantClientCertificateEphemeralResourceWithClient creates an ephemeral resource with a specified ServiceClient (for testing).
func NewTenantClientCertificateEphemeralResourceWithClient(cli ServiceClient) ephemeral.EphemeralResource {
	return &tenantClientCertificateEphemeralResource{client: cli}
}

type tenantClientCertificateEphemeralResource struct {
	client ServiceClient
}

type TenantClientCertificateEphemeralModel struct {
	PublicKeyPEM         types.String `tfsdk:"public_key_pem"`
	Permissions          types.List   `tfsdk:"permissions"`
	ClientCertificatePEM types.String `tfsdk:"client_certificate_pem"`
}

func (e *tenantClientCertificateEphemeralResource) Metadata(ctx context.Context, req ephemeral.MetadataRequest, resp *ephemeral.MetadataResponse) {
	resp.TypeName = "namespace_tenant_client_certificate"
}

func (e *tenantClientCertificateEphemeralResource) Schema(ctx context.Context, req ephemeral.SchemaRequest, resp *ephemeral.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Exchanges tenant Bearer credentials for an X.509 client certificate chain matching the supplied public key, optionally narrowed to a subset of permissions. The issued certificate is available only in-memory during Terraform operations and is not persisted to state.",
		Attributes: map[string]schema.Attribute{
			"public_key_pem": schema.StringAttribute{
				Description: "PEM-encoded public key (must contain a single PUBLIC KEY PEM block) for which the client certificate is issued.",
				Required:    true,
				Validators: []validator.String{
					tfutil.NonEmptyString(),
				},
			},
			"permissions": schema.ListNestedAttribute{
				Description: "Optional list of permissions narrowing the certificate's access. If omitted, the issued certificate inherits the permissions of the authenticating tenant token.",
				Optional:    true,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"resource_type": schema.StringAttribute{
							Description: "Resource type identifier.",
							Required:    true,
							Validators: []validator.String{
								tfutil.NonEmptyString(),
							},
						},
						"resource_id": schema.StringAttribute{
							Description: "Target resource identifier. An empty string (`\"\"`) grants access to all resources of the specified resource_type.",
							Required:    true,
						},
						"actions": schema.ListAttribute{
							Description: "List of allowed action strings.",
							ElementType: types.StringType,
							Required:    true,
						},
					},
				},
			},
			"client_certificate_pem": schema.StringAttribute{
				Description: "Issued PEM-encoded X.509 client certificate chain.",
				Computed:    true,
				Sensitive:   true,
			},
		},
	}
}

func (e *tenantClientCertificateEphemeralResource) Configure(ctx context.Context, req ephemeral.ConfigureRequest, resp *ephemeral.ConfigureResponse) {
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

func (e *tenantClientCertificateEphemeralResource) Open(ctx context.Context, req ephemeral.OpenRequest, resp *ephemeral.OpenResponse) {
	var data TenantClientCertificateEphemeralModel
	diags := req.Config.Get(ctx, &data)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	if data.PublicKeyPEM.IsUnknown() || data.Permissions.IsUnknown() {
		if req.ClientCapabilities.DeferralAllowed {
			resp.Deferred = &ephemeral.Deferred{
				Reason: ephemeral.DeferredReasonEphemeralResourceConfigUnknown,
			}
			return
		}
		resp.Diagnostics.AddError("Unknown Ephemeral Resource Configuration", "Configuration contains unknown values and cannot be resolved.")
		return
	}

	var pbPermissions []*iamv1beta.Permission
	if !data.Permissions.IsNull() && !data.Permissions.IsUnknown() {
		var permObjs []types.Object
		d := data.Permissions.ElementsAs(ctx, &permObjs, false)
		resp.Diagnostics.Append(d...)
		if resp.Diagnostics.HasError() {
			return
		}
		for _, pObj := range permObjs {
			if pObj.IsNull() {
				continue
			}
			if pObj.IsUnknown() {
				if req.ClientCapabilities.DeferralAllowed {
					resp.Deferred = &ephemeral.Deferred{
						Reason: ephemeral.DeferredReasonEphemeralResourceConfigUnknown,
					}
					return
				}
				resp.Diagnostics.AddError("Unknown Permission Configuration", "Permission configuration contains unknown values and cannot be resolved.")
				return
			}
			var p PermissionModel
			d := pObj.As(ctx, &p, basetypes.ObjectAsOptions{})
			resp.Diagnostics.Append(d...)
			if resp.Diagnostics.HasError() {
				return
			}
			if p.ResourceType.IsUnknown() || p.ResourceID.IsUnknown() || p.Actions.IsUnknown() {
				if req.ClientCapabilities.DeferralAllowed {
					resp.Deferred = &ephemeral.Deferred{
						Reason: ephemeral.DeferredReasonEphemeralResourceConfigUnknown,
					}
					return
				}
				resp.Diagnostics.AddError("Unknown Permission Configuration", "Permission configuration contains unknown values and cannot be resolved.")
				return
			}

			var actions []string
			if !p.Actions.IsNull() {
				var actionVals []types.String
				d := p.Actions.ElementsAs(ctx, &actionVals, false)
				resp.Diagnostics.Append(d...)
				if resp.Diagnostics.HasError() {
					return
				}
				for _, act := range actionVals {
					if act.IsNull() {
						continue
					}
					if act.IsUnknown() {
						if req.ClientCapabilities.DeferralAllowed {
							resp.Deferred = &ephemeral.Deferred{
								Reason: ephemeral.DeferredReasonEphemeralResourceConfigUnknown,
							}
							return
						}
						resp.Diagnostics.AddError("Unknown Permission Configuration", "Permission configuration contains unknown values and cannot be resolved.")
						return
					}
					actions = append(actions, act.ValueString())
				}
			}

			pbPermissions = append(pbPermissions, &iamv1beta.Permission{
				ResourceType: p.ResourceType.ValueString(),
				ResourceId:   p.ResourceID.ValueString(),
				Actions:      actions,
			})
		}
	}

	if e.client == nil {
		resp.Diagnostics.AddError(
			"Unconfigured Client",
			"The provider client was not configured before opening the ephemeral resource.",
		)
		return
	}

	pbReq := &iamv1beta.ExchangeTenantTokenForClientCertRequest{
		PublicKeyPem: data.PublicKeyPEM.ValueString(),
		Permissions:  pbPermissions,
	}

	certResp, err := e.client.ExchangeTenantTokenForClientCert(ctx, pbReq)
	if err != nil {
		client.HandleGRPCError(ctx, err, &resp.Diagnostics, "open", "namespace_tenant_client_certificate")
		return
	}
	if certResp == nil || strings.TrimSpace(certResp.GetClientCertificatePem()) == "" {
		resp.Diagnostics.AddError("API Response Error", "ExchangeTenantTokenForClientCert returned an empty client certificate.")
		return
	}

	data.ClientCertificatePEM = types.StringValue(certResp.GetClientCertificatePem())

	diags = resp.Result.Set(ctx, &data)
	resp.Diagnostics.Append(diags...)
}
