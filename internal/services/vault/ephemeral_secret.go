package vault

import (
	"context"
	"fmt"
	"strings"

	vaultv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/vault/v1beta"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/bsuv/terraform-provider-namespace/internal/client"
	"github.com/bsuv/terraform-provider-namespace/internal/tfutil"
)

var (
	_ ephemeral.EphemeralResource              = &secretEphemeralResource{}
	_ ephemeral.EphemeralResourceWithConfigure = &secretEphemeralResource{}
)

// NewSecretEphemeralResource creates an ephemeral resource for namespace_vault_secret.
func NewSecretEphemeralResource() ephemeral.EphemeralResource {
	return &secretEphemeralResource{}
}

// NewSecretEphemeralResourceWithClient creates an ephemeral resource with a specified SecretRevealClient (for testing).
func NewSecretEphemeralResourceWithClient(cli SecretRevealClient) ephemeral.EphemeralResource {
	return &secretEphemeralResource{client: cli}
}

type secretEphemeralResource struct {
	client SecretRevealClient
}

// SecretEphemeralModel defines the ephemeral result data model for namespace_vault_secret.
type SecretEphemeralModel struct {
	ObjectID    types.String `tfsdk:"object_id"`
	Value       types.String `tfsdk:"value"`
	Description types.String `tfsdk:"description"`
	Version     types.String `tfsdk:"version"`
	CreatedAt   types.String `tfsdk:"created_at"`
	DeletedAt   types.String `tfsdk:"deleted_at"`
	Labels      types.Map    `tfsdk:"labels"`
}

func (e *secretEphemeralResource) Metadata(ctx context.Context, req ephemeral.MetadataRequest, resp *ephemeral.MetadataResponse) {
	resp.TypeName = "namespace_vault_secret"
}

func (e *secretEphemeralResource) Schema(ctx context.Context, req ephemeral.SchemaRequest, resp *ephemeral.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Reads a revealable Namespace Vault secret in-memory during Terraform operations without persisting its plaintext value to Terraform state.",
		Attributes: map[string]schema.Attribute{
			"object_id": schema.StringAttribute{
				Description: "Unique object identifier of the Vault secret to read.",
				Required:    true,
				Validators: []validator.String{
					tfutil.NonEmptyString(),
				},
			},
			"value": schema.StringAttribute{
				Description: "Plaintext value of the Vault secret. Only populated for secrets created with `revealable = true`. Available only in-memory and never persisted to state.",
				Computed:    true,
				Sensitive:   true,
			},
			"description": schema.StringAttribute{
				Description: "Human-readable description of the secret object.",
				Computed:    true,
			},
			"version": schema.StringAttribute{
				Description: "Opaque version identifier of the retrieved secret.",
				Computed:    true,
			},
			"created_at": schema.StringAttribute{
				Description: "RFC3339 creation timestamp.",
				Computed:    true,
			},
			"deleted_at": schema.StringAttribute{
				Description: "RFC3339 deletion timestamp, if present.",
				Computed:    true,
			},
			"labels": schema.MapAttribute{
				Description: "Immutable key-value labels attached to the secret object.",
				ElementType: types.StringType,
				Computed:    true,
			},
		},
	}
}

func (e *secretEphemeralResource) Configure(ctx context.Context, req ephemeral.ConfigureRequest, resp *ephemeral.ConfigureResponse) {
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

func (e *secretEphemeralResource) Open(ctx context.Context, req ephemeral.OpenRequest, resp *ephemeral.OpenResponse) {
	var data SecretEphemeralModel
	diags := req.Config.Get(ctx, &data)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	if data.ObjectID.IsUnknown() {
		if req.ClientCapabilities.DeferralAllowed {
			resp.Deferred = &ephemeral.Deferred{
				Reason: ephemeral.DeferredReasonEphemeralResourceConfigUnknown,
			}
			return
		}
		resp.Diagnostics.AddError(
			"Unknown Ephemeral Resource Configuration",
			"Configuration contains unknown values (`object_id`) and cannot be resolved.",
		)
		return
	}

	if e.client == nil {
		resp.Diagnostics.AddError(
			"Unconfigured Client",
			"The provider client was not configured before opening the ephemeral resource.",
		)
		return
	}

	objectID := data.ObjectID.ValueString()
	if data.ObjectID.IsNull() || strings.TrimSpace(objectID) == "" {
		resp.Diagnostics.AddError(
			"Missing Required Attribute",
			"`object_id` must be specified and non-empty for ephemeral `namespace_vault_secret`.",
		)
		return
	}

	rpcResp, err := e.client.DescribeObject(ctx, &vaultv1beta.DescribeObjectRequest{
		ObjectId: objectID,
	})
	if err != nil {
		// Pass "open" (never "read") so codes.NotFound emits an error diagnostic.
		client.HandleGRPCError(ctx, err, &resp.Diagnostics, "open", "namespace_vault_secret")
		return
	}

	if rpcResp == nil || rpcResp.GetMetadata() == nil {
		tfutil.AddErrorf(
			&resp.Diagnostics,
			"Vault Secret Not Found",
			"No secret metadata returned for object_id %q.",
			objectID,
		)
		return
	}

	meta := rpcResp.GetMetadata()
	if meta.GetDeletedAt() != nil {
		tfutil.AddErrorf(
			&resp.Diagnostics,
			"Vault Secret Deleted",
			"Vault secret %q has been soft-deleted and cannot be opened.",
			objectID,
		)
		return
	}

	if rpcResp.GetValue() == "" {
		tfutil.AddErrorf(
			&resp.Diagnostics,
			"Vault Secret Value Not Revealable",
			"Vault secret %q does not have a revealable value. Ensure the secret was created with `revealable = true`.",
			objectID,
		)
		return
	}

	if meta.GetObjectId() != "" {
		data.ObjectID = types.StringValue(meta.GetObjectId())
	}
	data.Value = types.StringValue(rpcResp.GetValue())

	if meta.GetDescription() != "" {
		data.Description = types.StringValue(meta.GetDescription())
	} else {
		data.Description = types.StringNull()
	}

	if meta.GetVersion() != "" {
		data.Version = types.StringValue(meta.GetVersion())
	} else {
		data.Version = types.StringNull()
	}

	data.CreatedAt = tfutil.TimestampToTFString(meta.GetCreatedAt())
	data.DeletedAt = tfutil.TimestampToTFString(meta.GetDeletedAt())

	labelsMap := make(map[string]string)
	for _, lbl := range meta.GetLabels() {
		if lbl == nil || lbl.GetName() == "" {
			continue
		}
		labelsMap[lbl.GetName()] = lbl.GetValue()
	}

	mapVal, mapDiags := types.MapValueFrom(ctx, types.StringType, labelsMap)
	resp.Diagnostics.Append(mapDiags...)
	if resp.Diagnostics.HasError() {
		return
	}
	data.Labels = mapVal

	resp.Diagnostics.Append(resp.Result.Set(ctx, &data)...)
}
