package vault

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"

	vaultv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/vault/v1beta"
	stdlib "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/stdlib"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/mapplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/bsuv/terraform-provider-namespace/internal/client"
	"github.com/bsuv/terraform-provider-namespace/internal/tfutil"
)

const (
	vaultLabelMaxNameBytes     = 63
	vaultLabelMaxValueBytes    = 255
	vaultLabelMaxCombinedBytes = 4096
)

var vaultLabelNamePattern = regexp.MustCompile(`^[a-z]([a-z0-9-.]*[a-z0-9])?$`)

var (
	_ resource.Resource                   = &secretResource{}
	_ resource.ResourceWithConfigure      = &secretResource{}
	_ resource.ResourceWithImportState    = &secretResource{}
	_ resource.ResourceWithValidateConfig = &secretResource{}
)

// NewSecretResource creates a managed resource for namespace_vault_secret.
func NewSecretResource() resource.Resource {
	return &secretResource{}
}

// NewSecretResourceWithClient creates a managed secret resource with a specified SecretLifecycleClient (for testing).
func NewSecretResourceWithClient(cli SecretLifecycleClient) resource.Resource {
	return &secretResource{client: cli}
}

type secretResource struct {
	client SecretLifecycleClient
}

// SecretResourceModel defines the resource state and config model for namespace_vault_secret.
type SecretResourceModel struct {
	ID             types.String `tfsdk:"id"`
	ObjectID       types.String `tfsdk:"object_id"`
	ValueWO        types.String `tfsdk:"value_wo"`
	ValueWOVersion types.Int64  `tfsdk:"value_wo_version"`
	Description    types.String `tfsdk:"description"`
	Revealable     types.Bool   `tfsdk:"revealable"`
	Labels         types.Map    `tfsdk:"labels"`
	Version        types.String `tfsdk:"version"`
	CreatedAt      types.String `tfsdk:"created_at"`
}

func (r *secretResource) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = "namespace_vault_secret"
}

func (r *secretResource) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages a Namespace Vault secret using Terraform 1.11+ write-only attributes (`value_wo`) so plaintext secret values are never persisted to Terraform plan or state artifacts. Reads use `ListObjects` metadata only and never call `DescribeObject`.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description: "Identifier for the Vault secret in Terraform state, matching `object_id`.",
				Computed:    true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"object_id": schema.StringAttribute{
				Description: "Unique server-assigned object identifier of the Vault secret.",
				Computed:    true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"value_wo": schema.StringAttribute{
				MarkdownDescription: "**Write-only** plaintext secret value. Requires Terraform 1.11 or later. The value is never persisted to Terraform state or plan artifacts. Required on creation and whenever `value_wo_version` is incremented to rotate the secret.",
				Optional:            true,
				Sensitive:           true,
				WriteOnly:           true,
				Validators: []validator.String{
					tfutil.NonEmptyString(),
				},
			},
			"value_wo_version": schema.Int64Attribute{
				MarkdownDescription: "Integer version trigger used to rotate `value_wo`. Incrementing or changing this value triggers an in-place secret rotation using `value_wo`.",
				Optional:            true,
				Validators: []validator.Int64{
					tfutil.Int64AtLeast(1),
				},
			},
			"description": schema.StringAttribute{
				Description: "Human-readable description of the secret object. Changing this forces replacement.",
				Optional:    true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"revealable": schema.BoolAttribute{
				MarkdownDescription: "If `true`, the secret value can be retrieved later via `ephemeral \"namespace_vault_secret\"` (`DescribeObject`). Defaults to `false` and cannot be changed after creation (changing this forces replacement). Note: Namespace Vault metadata (`ListObjects`) omits `revealable`, so imported resources default `revealable` to `false`.",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(false),
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.RequiresReplace(),
				},
			},
			"labels": schema.MapAttribute{
				Description: "Immutable key-value labels attached to the secret object. Changing this forces replacement.",
				ElementType: types.StringType,
				Optional:    true,
				PlanModifiers: []planmodifier.Map{
					mapplanmodifier.RequiresReplace(),
				},
			},
			"version": schema.StringAttribute{
				Description: "Opaque server-assigned version identifier used for optimistic concurrency (`if_version_matches`). Updates on rotation.",
				Computed:    true,
			},
			"created_at": schema.StringAttribute{
				Description: "RFC3339 creation timestamp.",
				Computed:    true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
		},
	}
}

func (r *secretResource) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	cli, ok := req.ProviderData.(*client.Client)
	if !ok {
		resp.Diagnostics.AddError(
			"Unexpected Resource Configure Type",
			fmt.Sprintf("Expected *client.Client, got: %T. Please report this issue to the provider developers.", req.ProviderData),
		)
		return
	}
	r.client = NewDomainClient(cli)
}

func (r *secretResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var config SecretResourceModel
	diags := req.Config.Get(ctx, &config)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	if config.Labels.IsNull() || config.Labels.IsUnknown() {
		return
	}

	var labelVals map[string]types.String
	diags = config.Labels.ElementsAs(ctx, &labelVals, false)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	keys := make([]string, 0, len(labelVals))
	for k := range labelVals {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	totalBytes := 0
	for _, k := range keys {
		if len(k) == 0 || len(k) > vaultLabelMaxNameBytes || !vaultLabelNamePattern.MatchString(k) {
			tfutil.AddAttributeErrorf(
				&resp.Diagnostics,
				path.Root("labels").AtMapKey(k),
				"Invalid Label Name",
				"Label name %q must be 1 to %d bytes and match ^[a-z]([a-z0-9-.]*[a-z0-9])?$.",
				k, vaultLabelMaxNameBytes,
			)
		}
		totalBytes += len(k)

		v := labelVals[k]
		if v.IsNull() {
			tfutil.AddAttributeErrorf(
				&resp.Diagnostics,
				path.Root("labels").AtMapKey(k),
				"Invalid Label Value",
				"Label %q value cannot be null.",
				k,
			)
			continue
		}
		if !v.IsUnknown() {
			valStr := v.ValueString()
			if len(valStr) > vaultLabelMaxValueBytes {
				tfutil.AddAttributeErrorf(
					&resp.Diagnostics,
					path.Root("labels").AtMapKey(k),
					"Label Value Too Long",
					"Label %q value length (%d bytes) exceeds maximum of %d bytes.",
					k, len(valStr), vaultLabelMaxValueBytes,
				)
			}
			totalBytes += len(valStr)
		}
	}

	if totalBytes > vaultLabelMaxCombinedBytes {
		tfutil.AddAttributeErrorf(
			&resp.Diagnostics,
			path.Root("labels"),
			"Labels Exceed Maximum Combined Size",
			"Combined size of all label names and values (%d bytes) exceeds maximum of %d bytes.",
			totalBytes, vaultLabelMaxCombinedBytes,
		)
	}
}

func (r *secretResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if r.client == nil {
		resp.Diagnostics.AddError("Unconfigured Client", "The provider client was not configured before creating the resource.")
		return
	}

	var config SecretResourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	var plan SecretResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// WriteOnly attributes are nullified in req.Plan; always read value_wo from req.Config.
	if config.ValueWO.IsNull() || config.ValueWO.IsUnknown() || strings.TrimSpace(config.ValueWO.ValueString()) == "" {
		resp.Diagnostics.AddAttributeError(
			path.Root("value_wo"),
			"Missing Write-Only Secret Value",
			"The `value_wo` attribute must be set to a known, non-empty value when creating a `namespace_vault_secret`.",
		)
		return
	}

	pbLabels, labelDiags := buildProtoLabelsFromMap(ctx, plan.Labels)
	resp.Diagnostics.Append(labelDiags...)
	if resp.Diagnostics.HasError() {
		return
	}

	revealable := false
	if !plan.Revealable.IsNull() && !plan.Revealable.IsUnknown() {
		revealable = plan.Revealable.ValueBool()
	}

	createReq := &vaultv1beta.CreateObjectRequest{
		Value:      config.ValueWO.ValueString(),
		Revealable: revealable,
		Labels:     pbLabels,
	}
	if !plan.Description.IsNull() && !plan.Description.IsUnknown() {
		createReq.Description = plan.Description.ValueString()
	}

	meta, err := r.client.CreateObject(ctx, createReq)
	if err != nil {
		client.HandleGRPCError(ctx, err, &resp.Diagnostics, "create", "namespace_vault_secret")
		return
	}

	if meta == nil || meta.GetObjectId() == "" {
		resp.Diagnostics.AddError(
			"Invalid Create Response",
			"Vault service returned empty object metadata without an object_id.",
		)
		return
	}

	labelsVal, mapDiags := mapProtoLabelsToTF(ctx, meta.GetLabels(), plan.Labels)
	resp.Diagnostics.Append(mapDiags...)
	if resp.Diagnostics.HasError() {
		return
	}

	newState := SecretResourceModel{
		ID:             types.StringValue(meta.GetObjectId()),
		ObjectID:       types.StringValue(meta.GetObjectId()),
		ValueWO:        types.StringNull(),
		ValueWOVersion: plan.ValueWOVersion,
		Description:    mapDescription(meta.GetDescription(), plan.Description),
		Revealable:     types.BoolValue(revealable),
		Labels:         labelsVal,
		Version:        stringOrNull(meta.GetVersion()),
		CreatedAt:      tfutil.TimestampToTFString(meta.GetCreatedAt()),
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &newState)...)
}

func (r *secretResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if r.client == nil {
		resp.Diagnostics.AddError("Unconfigured Client", "The provider client was not configured before reading the resource.")
		return
	}

	var state SecretResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	objectID := state.ObjectID.ValueString()
	if objectID == "" {
		objectID = state.ID.ValueString()
	}
	if objectID == "" {
		resp.State.RemoveResource(ctx)
		return
	}

	// CRITICAL SECURITY MANDATE:
	// Call ListObjects only. NEVER call DescribeObject.
	rpcResp, err := r.client.ListObjects(ctx, &vaultv1beta.ListObjectsRequest{})
	if err != nil {
		if client.HandleGRPCError(ctx, err, &resp.Diagnostics, "read", "namespace_vault_secret") {
			resp.State.RemoveResource(ctx)
		}
		return
	}

	var matches []*vaultv1beta.VaultObjectMetadata
	for _, obj := range rpcResp.GetObjects() {
		if obj.GetObjectId() == objectID && obj.GetDeletedAt() == nil {
			matches = append(matches, obj)
		}
	}

	if len(matches) == 0 {
		resp.State.RemoveResource(ctx)
		return
	}
	if len(matches) > 1 {
		tfutil.AddErrorf(
			&resp.Diagnostics,
			"Multiple Vault Secret Objects Found",
			"Multiple active secret objects found with object_id %q.",
			objectID,
		)
		return
	}

	match := matches[0]

	labelsVal, mapDiags := mapProtoLabelsToTF(ctx, match.GetLabels(), state.Labels)
	resp.Diagnostics.Append(mapDiags...)
	if resp.Diagnostics.HasError() {
		return
	}

	revealable := state.Revealable
	if revealable.IsNull() || revealable.IsUnknown() {
		// VaultObjectMetadata omits revealable; default imported state to false to match schema default.
		revealable = types.BoolValue(false)
	}

	newState := SecretResourceModel{
		ID:             types.StringValue(match.GetObjectId()),
		ObjectID:       types.StringValue(match.GetObjectId()),
		ValueWO:        types.StringNull(),
		ValueWOVersion: state.ValueWOVersion,
		Description:    mapDescription(match.GetDescription(), state.Description),
		Revealable:     revealable,
		Labels:         labelsVal,
		Version:        stringOrNull(match.GetVersion()),
		CreatedAt:      tfutil.TimestampToTFStringPreserve(match.GetCreatedAt(), state.CreatedAt),
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &newState)...)
}

func (r *secretResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	if r.client == nil {
		resp.Diagnostics.AddError("Unconfigured Client", "The provider client was not configured before updating the resource.")
		return
	}

	var config SecretResourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	var plan SecretResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	var state SecretResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if plan.ValueWOVersion.IsNull() && config.ValueWO.IsNull() {
		// Clearing value_wo_version without supplying a new secret only updates state metadata.
		newState := state
		newState.ValueWO = types.StringNull()
		newState.ValueWOVersion = plan.ValueWOVersion
		resp.Diagnostics.Append(resp.State.Set(ctx, &newState)...)
		return
	}

	versionChangedToNonNull := !plan.ValueWOVersion.IsNull() && !plan.ValueWOVersion.Equal(state.ValueWOVersion)
	hasConfigValue := !config.ValueWO.IsNull() && !config.ValueWO.IsUnknown()

	if versionChangedToNonNull || !config.ValueWO.IsNull() {
		if !hasConfigValue || strings.TrimSpace(config.ValueWO.ValueString()) == "" {
			resp.Diagnostics.AddAttributeError(
				path.Root("value_wo"),
				"Missing Write-Only Secret Value",
				"The `value_wo` attribute must be set to a known, non-empty value when updating or rotating a `namespace_vault_secret`.",
			)
			return
		}

		objectID := state.ObjectID.ValueString()
		if objectID == "" {
			objectID = state.ID.ValueString()
		}

		meta, err := r.client.UpdateObject(ctx, &vaultv1beta.UpdateObjectRequest{
			ObjectId:         objectID,
			NewValue:         config.ValueWO.ValueString(),
			IfVersionMatches: state.Version.ValueString(),
		})
		if err != nil {
			handleVaultMutateError(ctx, err, &resp.Diagnostics, "update", objectID, state.Version.ValueString())
			return
		}

		if meta == nil {
			resp.Diagnostics.AddError(
				"Invalid Update Response",
				"Vault service returned nil metadata after secret update.",
			)
			return
		}

		newState := state
		if meta.GetObjectId() != "" {
			newState.ID = types.StringValue(meta.GetObjectId())
			newState.ObjectID = types.StringValue(meta.GetObjectId())
		}
		newState.Version = stringOrNull(meta.GetVersion())
		if meta.GetCreatedAt() != nil {
			newState.CreatedAt = tfutil.TimestampToTFStringPreserve(meta.GetCreatedAt(), state.CreatedAt)
		}
		newState.Description = state.Description
		newState.Revealable = state.Revealable
		newState.Labels = state.Labels
		newState.ValueWOVersion = plan.ValueWOVersion
		newState.ValueWO = types.StringNull()

		resp.Diagnostics.Append(resp.State.Set(ctx, &newState)...)
		return
	}

	newState := state
	newState.ValueWO = types.StringNull()
	newState.ValueWOVersion = plan.ValueWOVersion
	resp.Diagnostics.Append(resp.State.Set(ctx, &newState)...)
}

func (r *secretResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	if r.client == nil {
		resp.Diagnostics.AddError("Unconfigured Client", "The provider client was not configured before deleting the resource.")
		return
	}

	var state SecretResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	objectID := state.ObjectID.ValueString()
	if objectID == "" {
		objectID = state.ID.ValueString()
	}
	if objectID == "" {
		return
	}

	_, err := r.client.DeleteObject(ctx, &vaultv1beta.DeleteObjectRequest{
		ObjectId:         objectID,
		IfVersionMatches: state.Version.ValueString(),
	})
	if err != nil {
		// HandleGRPCError treats codes.NotFound as success for action "delete".
		handleVaultMutateError(ctx, err, &resp.Diagnostics, "delete", objectID, state.Version.ValueString())
	}
}

func (r *secretResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if req.ID == "" {
		resp.Diagnostics.AddError(
			"Invalid Import ID",
			"A non-empty Vault secret `object_id` must be provided to import `namespace_vault_secret`.",
		)
		return
	}

	resource.ImportStatePassthroughID(ctx, path.Root("object_id"), req, resp)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), req.ID)...)
}

func buildProtoLabelsFromMap(ctx context.Context, labels types.Map) ([]*stdlib.Label, diag.Diagnostics) {
	if labels.IsNull() || labels.IsUnknown() {
		return nil, nil
	}

	var labelVals map[string]types.String
	diags := labels.ElementsAs(ctx, &labelVals, false)
	if diags.HasError() {
		return nil, diags
	}

	keys := make([]string, 0, len(labelVals))
	for k := range labelVals {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	pbLabels := make([]*stdlib.Label, 0, len(keys))
	for _, k := range keys {
		v := labelVals[k]
		if v.IsNull() || v.IsUnknown() {
			diags.AddAttributeError(
				path.Root("labels").AtMapKey(k),
				"Invalid Label Value",
				fmt.Sprintf("Label %q must have a known, non-null string value.", k),
			)
			return nil, diags
		}
		pbLabels = append(pbLabels, &stdlib.Label{
			Name:  k,
			Value: v.ValueString(),
		})
	}
	return pbLabels, nil
}

func mapProtoLabelsToTF(ctx context.Context, pbLabels []*stdlib.Label, current types.Map) (types.Map, diag.Diagnostics) {
	labelsMap := make(map[string]string)
	for _, lbl := range pbLabels {
		if lbl == nil || lbl.GetName() == "" {
			continue
		}
		labelsMap[lbl.GetName()] = lbl.GetValue()
	}

	if len(labelsMap) == 0 {
		if !current.IsNull() && !current.IsUnknown() {
			return types.MapValueFrom(ctx, types.StringType, map[string]string{})
		}
		return types.MapNull(types.StringType), nil
	}

	return types.MapValueFrom(ctx, types.StringType, labelsMap)
}

func mapDescription(remote string, current types.String) types.String {
	if remote != "" {
		return types.StringValue(remote)
	}
	if !current.IsNull() && !current.IsUnknown() && current.ValueString() == "" {
		return current
	}
	return types.StringNull()
}

func stringOrNull(v string) types.String {
	if v == "" {
		return types.StringNull()
	}
	return types.StringValue(v)
}

func handleVaultMutateError(ctx context.Context, err error, diags *diag.Diagnostics, action, objectID, expectedVersion string) {
	var tmpDiags diag.Diagnostics
	if client.HandleGRPCError(ctx, err, &tmpDiags, action, "namespace_vault_secret") {
		return
	}

	if client.IsFailedPrecondition(err) && !hasDiagnosticSummary(tmpDiags, "Concurrency Conflict") {
		tfutil.AddErrorf(
			diags,
			fmt.Sprintf("Concurrency Conflict on namespace_vault_secret during %s", action),
			"The Vault secret %q was modified outside of Terraform (expected version %q). Run `terraform refresh` and re-plan.",
			objectID, expectedVersion,
		)
		return
	}

	diags.Append(tmpDiags...)
}

func hasDiagnosticSummary(diags diag.Diagnostics, substr string) bool {
	for _, d := range diags {
		if strings.Contains(d.Summary(), substr) {
			return true
		}
	}
	return false
}
