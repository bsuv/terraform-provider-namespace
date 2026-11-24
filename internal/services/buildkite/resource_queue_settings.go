package buildkite

import (
	"context"
	"fmt"
	"sort"
	"strings"

	buildkitepb "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/buildkite"
	iamv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/iam/v1beta"
	stdlib "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/stdlib"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	"github.com/bsuv/terraform-provider-namespace/internal/client"
	"github.com/bsuv/terraform-provider-namespace/internal/tfutil"
)

var (
	_ resource.Resource                     = &queueSettingsResource{}
	_ resource.ResourceWithConfigure        = &queueSettingsResource{}
	_ resource.ResourceWithImportState      = &queueSettingsResource{}
	_ resource.ResourceWithConfigValidators = &queueSettingsResource{}
)

// Attribute type maps and object types shared across Buildkite queue resource and data sources.
var (
	WorkloadPermissionAttrTypes = map[string]attr.Type{
		"resource_type": types.StringType,
		"resource_id":   types.StringType,
		"actions":       types.ListType{ElemType: types.StringType},
	}
	WorkloadPermissionObjectType = types.ObjectType{AttrTypes: WorkloadPermissionAttrTypes}

	PermissionsAttrTypes = map[string]attr.Type{
		"permissions_type":     types.StringType,
		"workload_permissions": types.ListType{ElemType: WorkloadPermissionObjectType},
	}
	PermissionsObjectType = types.ObjectType{AttrTypes: PermissionsAttrTypes}

	ResolvableValueAttrTypes = map[string]attr.Type{
		"static":         types.StringType,
		"from_secret_id": types.StringType,
	}
	ResolvableValueObjectType = types.ObjectType{AttrTypes: ResolvableValueAttrTypes}

	HttpHeaderAttrTypes = map[string]attr.Type{
		"name":       types.StringType,
		"value":      types.StringType,
		"value_from": ResolvableValueObjectType,
	}
	HttpHeaderObjectType = types.ObjectType{AttrTypes: HttpHeaderAttrTypes}

	OpenTelemetrySettingsAttrTypes = map[string]attr.Type{
		"otlp_endpoint":       types.StringType,
		"otlp_protocol":       types.StringType,
		"resource_attributes": types.MapType{ElemType: types.StringType},
		"headers":             types.ListType{ElemType: HttpHeaderObjectType},
	}
	OpenTelemetrySettingsObjectType = types.ObjectType{AttrTypes: OpenTelemetrySettingsAttrTypes}

	CacheVolumeSettingsAttrTypes = map[string]attr.Type{
		"commit": types.StringType,
	}
	CacheVolumeSettingsObjectType = types.ObjectType{AttrTypes: CacheVolumeSettingsAttrTypes}
)

// NewQueueSettingsResource creates a new Buildkite queue settings resource instance.
func NewQueueSettingsResource() resource.Resource {
	return &queueSettingsResource{}
}

type queueSettingsResource struct {
	client ServiceClient
}

// QueueSettingsResourceModel defines the Terraform state model for namespace_buildkite_queue_settings.
type QueueSettingsResourceModel struct {
	ID                    types.String `tfsdk:"id"`
	QueueID               types.String `tfsdk:"queue_id"`
	Permissions           types.Object `tfsdk:"permissions"`
	EgressPolicyTag       types.String `tfsdk:"egress_policy_tag"`
	OpenTelemetrySettings types.Object `tfsdk:"open_telemetry_settings"`
	CacheVolumeSettings   types.Object `tfsdk:"cache_volume_settings"`
}

// PermissionsModel represents the nested permissions configuration block.
type PermissionsModel struct {
	PermissionsType     types.String `tfsdk:"permissions_type"`
	WorkloadPermissions types.List   `tfsdk:"workload_permissions"`
}

// WorkloadPermissionModel represents a single IAM permission entry in workload_permissions.
type WorkloadPermissionModel struct {
	ResourceType types.String `tfsdk:"resource_type"`
	ResourceID   types.String `tfsdk:"resource_id"`
	Actions      types.List   `tfsdk:"actions"`
}

// OpenTelemetrySettingsModel represents the nested open_telemetry_settings block.
type OpenTelemetrySettingsModel struct {
	OtlpEndpoint       types.String `tfsdk:"otlp_endpoint"`
	OtlpProtocol       types.String `tfsdk:"otlp_protocol"`
	ResourceAttributes types.Map    `tfsdk:"resource_attributes"`
	Headers            types.List   `tfsdk:"headers"`
}

// HttpHeaderModel represents an HTTP header entry in OpenTelemetry collector settings.
type HttpHeaderModel struct {
	Name      types.String `tfsdk:"name"`
	Value     types.String `tfsdk:"value"`
	ValueFrom types.Object `tfsdk:"value_from"`
}

// ResolvableValueModel represents a static or Vault secret-backed header value source.
type ResolvableValueModel struct {
	Static       types.String `tfsdk:"static"`
	FromSecretId types.String `tfsdk:"from_secret_id"`
}

// CacheVolumeSettingsModel represents the nested cache_volume_settings block.
type CacheVolumeSettingsModel struct {
	Commit types.String `tfsdk:"commit"`
}

func (r *queueSettingsResource) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = "namespace_buildkite_queue_settings"
}

func (r *queueSettingsResource) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Manages settings for a Namespace-managed Buildkite queue. Exclusive queue-settings ownership semantics apply: `UpdateQueue` performs a full replacement of all `QueueSettings` on the queue. Destroying this resource does not delete the Buildkite queue itself; instead, it resets the queue's settings on the server by sending `UpdateQueue` with empty `QueueSettings{}` and verifying via `GetQueue` that the settings were cleared.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description: "Identifier for this resource in Terraform state, matching `queue_id`.",
				Computed:    true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"queue_id": schema.StringAttribute{
				Description: "Namespace-generated Buildkite queue ID to configure.",
				Required:    true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					tfutil.NonEmptyString(),
				},
			},
			"egress_policy_tag": schema.StringAttribute{
				Description: "Tag of the workspace egress policy to apply to jobs running for this queue.",
				Optional:    true,
				Validators: []validator.String{
					tfutil.NonEmptyString(),
				},
			},
			"permissions": schema.SingleNestedAttribute{
				Description: "Workload permissions configuration for instances running jobs on this queue.",
				Optional:    true,
				Attributes: map[string]schema.Attribute{
					"permissions_type": schema.StringAttribute{
						Description: "Permissions mode (`DEFAULT` or `CUSTOM`).",
						Required:    true,
						Validators: []validator.String{
							stringvalidator.OneOf("DEFAULT", "CUSTOM"),
						},
					},
					"workload_permissions": schema.ListNestedAttribute{
						Description: "Explicit workload IAM permissions applied when `permissions_type` is `CUSTOM`.",
						Optional:    true,
						NestedObject: schema.NestedAttributeObject{
							Attributes: map[string]schema.Attribute{
								"resource_type": schema.StringAttribute{
									Description: "Resource type this permission applies to (e.g. `instance`, `vault/object`, `token/revokable`).",
									Required:    true,
									Validators: []validator.String{
										tfutil.NonEmptyString(),
									},
								},
								"resource_id": schema.StringAttribute{
									Description: "Specific resource ID, or omitted/`\"\"` for all resources of `resource_type`.",
									Optional:    true,
								},
								"actions": schema.ListAttribute{
									Description: "Set of actions allowed on the resource (e.g. `create`, `list`, `describe`).",
									ElementType: types.StringType,
									Required:    true,
									Validators: []validator.List{
										listvalidator.ValueStringsAre(tfutil.NonEmptyString()),
									},
								},
							},
						},
					},
				},
			},
			"open_telemetry_settings": schema.SingleNestedAttribute{
				Description: "OpenTelemetry collector export settings for Buildkite jobs on this queue.",
				Optional:    true,
				Attributes: map[string]schema.Attribute{
					"otlp_endpoint": schema.StringAttribute{
						Description: "OTLP collector endpoint URL.",
						Required:    true,
						Validators: []validator.String{
							tfutil.NonEmptyString(),
						},
					},
					"otlp_protocol": schema.StringAttribute{
						Description: "OTLP transport protocol (`OTLP_PROTOCOL_GRPC` or `OTLP_PROTOCOL_HTTP_PROTOBUF`). Defaults to `OTLP_PROTOCOL_GRPC`.",
						Optional:    true,
						Computed:    true,
						Default:     stringdefault.StaticString("OTLP_PROTOCOL_GRPC"),
						Validators: []validator.String{
							stringvalidator.OneOf("OTLP_PROTOCOL_GRPC", "OTLP_PROTOCOL_HTTP_PROTOBUF"),
						},
					},
					"resource_attributes": schema.MapAttribute{
						Description: "Additional key-value pairs attached as OpenTelemetry resource attributes.",
						ElementType: types.StringType,
						Optional:    true,
					},
					"headers": schema.ListNestedAttribute{
						Description: "HTTP headers passed to the OpenTelemetry collector.",
						Optional:    true,
						NestedObject: schema.NestedAttributeObject{
							Attributes: map[string]schema.Attribute{
								"name": schema.StringAttribute{
									Description: "HTTP header name.",
									Required:    true,
									Validators: []validator.String{
										tfutil.NonEmptyString(),
									},
								},
								"value": schema.StringAttribute{
									Description: "Plaintext HTTP header value. Mutually exclusive with `value_from`.",
									Optional:    true,
									Sensitive:   true,
									Validators: []validator.String{
										tfutil.NonEmptyString(),
									},
								},
								"value_from": schema.SingleNestedAttribute{
									Description: "Resolvable HTTP header value source. Mutually exclusive with `value`.",
									Optional:    true,
									Attributes: map[string]schema.Attribute{
										"static": schema.StringAttribute{
											Description: "Static plaintext header value. Mutually exclusive with `from_secret_id`.",
											Optional:    true,
											Sensitive:   true,
											Validators: []validator.String{
												tfutil.NonEmptyString(),
											},
										},
										"from_secret_id": schema.StringAttribute{
											Description: "Namespace Vault secret ID supplying the header value (e.g. `sec_...`). Mutually exclusive with `static`.",
											Optional:    true,
											Sensitive:   false,
											Validators: []validator.String{
												tfutil.NonEmptyString(),
											},
										},
									},
								},
							},
						},
					},
				},
			},
			"cache_volume_settings": schema.SingleNestedAttribute{
				Description: "Cache volume commit settings for jobs running on this queue.",
				Optional:    true,
				Attributes: map[string]schema.Attribute{
					"commit": schema.StringAttribute{
						Description: "Cache volume commit policy (`CACHE_VOLUME_COMMIT_DEFAULT` or `CACHE_VOLUME_COMMIT_NEVER`).",
						Required:    true,
						Validators: []validator.String{
							stringvalidator.OneOf("CACHE_VOLUME_COMMIT_DEFAULT", "CACHE_VOLUME_COMMIT_NEVER"),
						},
					},
				},
			},
		},
	}
}

func (r *queueSettingsResource) ConfigValidators(ctx context.Context) []resource.ConfigValidator {
	return []resource.ConfigValidator{
		queueSettingsConfigValidator{},
	}
}

type queueSettingsConfigValidator struct{}

func (v queueSettingsConfigValidator) Description(ctx context.Context) string {
	return "validates cross-field rules for Buildkite queue settings"
}

func (v queueSettingsConfigValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v queueSettingsConfigValidator) ValidateResource(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var config QueueSettingsResourceModel
	diags := req.Config.Get(ctx, &config)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	// 1. Validate permissions: workload_permissions only allowed when permissions_type == "CUSTOM" and actions contain no null elements.
	if !config.Permissions.IsNull() && !config.Permissions.IsUnknown() {
		var perms PermissionsModel
		diags = config.Permissions.As(ctx, &perms, basetypes.ObjectAsOptions{})
		resp.Diagnostics.Append(diags...)
		if resp.Diagnostics.HasError() {
			return
		}
		if !perms.PermissionsType.IsNull() && !perms.PermissionsType.IsUnknown() {
			if perms.PermissionsType.ValueString() != "CUSTOM" {
				if !perms.WorkloadPermissions.IsNull() && !perms.WorkloadPermissions.IsUnknown() && len(perms.WorkloadPermissions.Elements()) > 0 {
					resp.Diagnostics.AddAttributeError(
						path.Root("permissions").AtName("workload_permissions"),
						"Invalid Workload Permissions Configuration",
						"Attribute 'workload_permissions' is only permitted when 'permissions_type' is 'CUSTOM'.",
					)
				}
			}
		}
		if !perms.WorkloadPermissions.IsNull() && !perms.WorkloadPermissions.IsUnknown() {
			var wpObjs []types.Object
			diags = perms.WorkloadPermissions.ElementsAs(ctx, &wpObjs, false)
			resp.Diagnostics.Append(diags...)
			if resp.Diagnostics.HasError() {
				return
			}
			for i, wpObj := range wpObjs {
				wpPath := path.Root("permissions").AtName("workload_permissions").AtListIndex(i)
				if wpObj.IsNull() {
					tfutil.AddAttributeErrorf(
						&resp.Diagnostics,
						wpPath,
						"Invalid Workload Permission Entry",
						"Workload permission entry at index %d cannot be null.",
						i,
					)
					continue
				}
				if wpObj.IsUnknown() {
					continue
				}
				var wp WorkloadPermissionModel
				diags = wpObj.As(ctx, &wp, basetypes.ObjectAsOptions{})
				resp.Diagnostics.Append(diags...)
				if resp.Diagnostics.HasError() {
					return
				}
				if wp.Actions.IsNull() || wp.Actions.IsUnknown() {
					continue
				}
				var actionVals []types.String
				diags = wp.Actions.ElementsAs(ctx, &actionVals, false)
				resp.Diagnostics.Append(diags...)
				if resp.Diagnostics.HasError() {
					return
				}
				for j, el := range actionVals {
					if el.IsNull() {
						tfutil.AddAttributeErrorf(
							&resp.Diagnostics,
							wpPath.AtName("actions").AtListIndex(j),
							"Invalid Action Value",
							"Action at index %d cannot be null.",
							j,
						)
					}
				}
			}
		}
	}

	// 2. Validate open_telemetry_settings: non-null resource_attributes values and header value / value_from rules.
	if !config.OpenTelemetrySettings.IsNull() && !config.OpenTelemetrySettings.IsUnknown() {
		var otel OpenTelemetrySettingsModel
		diags = config.OpenTelemetrySettings.As(ctx, &otel, basetypes.ObjectAsOptions{})
		resp.Diagnostics.Append(diags...)
		if resp.Diagnostics.HasError() {
			return
		}
		if !otel.ResourceAttributes.IsNull() && !otel.ResourceAttributes.IsUnknown() {
			var attrVals map[string]types.String
			diags = otel.ResourceAttributes.ElementsAs(ctx, &attrVals, false)
			resp.Diagnostics.Append(diags...)
			if resp.Diagnostics.HasError() {
				return
			}
			keys := make([]string, 0, len(attrVals))
			for k := range attrVals {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				if attrVals[k].IsNull() {
					tfutil.AddAttributeErrorf(
						&resp.Diagnostics,
						path.Root("open_telemetry_settings").AtName("resource_attributes").AtMapKey(k),
						"Invalid Resource Attribute Value",
						"Resource attribute %q value cannot be null.",
						k,
					)
				}
			}
		}
		if !otel.Headers.IsNull() && !otel.Headers.IsUnknown() {
			var hdrObjs []types.Object
			diags = otel.Headers.ElementsAs(ctx, &hdrObjs, false)
			resp.Diagnostics.Append(diags...)
			if resp.Diagnostics.HasError() {
				return
			}
			for i, hdrObj := range hdrObjs {
				hdrPath := path.Root("open_telemetry_settings").AtName("headers").AtListIndex(i)
				if hdrObj.IsNull() {
					tfutil.AddAttributeErrorf(
						&resp.Diagnostics,
						hdrPath,
						"Invalid HTTP Header",
						"HTTP header entry at index %d cannot be null.",
						i,
					)
					continue
				}
				if hdrObj.IsUnknown() {
					continue
				}
				var hdr HttpHeaderModel
				diags = hdrObj.As(ctx, &hdr, basetypes.ObjectAsOptions{})
				resp.Diagnostics.Append(diags...)
				if resp.Diagnostics.HasError() {
					return
				}

				valueSet := !hdr.Value.IsNull() && !hdr.Value.IsUnknown()
				valueFromSet := !hdr.ValueFrom.IsNull() && !hdr.ValueFrom.IsUnknown()

				if valueSet && valueFromSet {
					resp.Diagnostics.AddAttributeError(
						hdrPath,
						"Conflicting HTTP Header Value Attributes",
						"Exactly one of 'value' or 'value_from' must be specified on an HTTP header, not both.",
					)
				} else if hdr.Value.IsNull() && hdr.ValueFrom.IsNull() {
					resp.Diagnostics.AddAttributeError(
						hdrPath,
						"Missing HTTP Header Value",
						"One of 'value' or 'value_from' must be specified on an HTTP header.",
					)
				}

				if valueFromSet {
					var rv ResolvableValueModel
					diags = hdr.ValueFrom.As(ctx, &rv, basetypes.ObjectAsOptions{})
					resp.Diagnostics.Append(diags...)
					if resp.Diagnostics.HasError() {
						return
					}
					staticSet := !rv.Static.IsNull() && !rv.Static.IsUnknown()
					secretSet := !rv.FromSecretId.IsNull() && !rv.FromSecretId.IsUnknown()

					if staticSet && secretSet {
						resp.Diagnostics.AddAttributeError(
							hdrPath.AtName("value_from"),
							"Conflicting Resolvable Value Attributes",
							"Exactly one of 'static' or 'from_secret_id' must be specified in 'value_from', not both.",
						)
					} else if rv.Static.IsNull() && rv.FromSecretId.IsNull() {
						resp.Diagnostics.AddAttributeError(
							hdrPath.AtName("value_from"),
							"Missing Resolvable Value Source",
							"One of 'static' or 'from_secret_id' must be specified in 'value_from'.",
						)
					}
				}
			}
		}
	}
}

func (r *queueSettingsResource) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

func (r *queueSettingsResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if r.client == nil {
		resp.Diagnostics.AddError("Unconfigured Client", "The Buildkite queue settings resource has not been configured with a Namespace API client.")
		return
	}

	var plan QueueSettingsResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	queueID := plan.QueueID.ValueString()

	settingsPb, diags := buildQueueSettings(ctx, plan)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Pre-check that the queue exists before mutating settings.
	if _, err := r.client.GetQueue(ctx, &buildkitepb.GetQueueRequest{QueueId: queueID}); err != nil {
		client.HandleGRPCError(ctx, err, &resp.Diagnostics, "create", "namespace_buildkite_queue_settings")
		return
	}

	if _, err := r.client.UpdateQueue(ctx, &buildkitepb.UpdateQueueRequest{
		QueueId:  queueID,
		Settings: settingsPb,
	}); err != nil {
		client.HandleGRPCError(ctx, err, &resp.Diagnostics, "create", "namespace_buildkite_queue_settings")
		return
	}

	getResp, err := r.client.GetQueue(ctx, &buildkitepb.GetQueueRequest{QueueId: queueID})
	if err != nil {
		client.HandleGRPCError(ctx, err, &resp.Diagnostics, "create", "namespace_buildkite_queue_settings")
		return
	}
	if getResp.GetQueue() == nil {
		tfutil.AddErrorf(&resp.Diagnostics, "API Response Error", "GetQueue returned nil queue for queue_id %q after create.", queueID)
		return
	}

	state, mapDiags := mapQueueToSettingsModel(ctx, getResp.GetQueue(), plan, false)
	resp.Diagnostics.Append(mapDiags...)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *queueSettingsResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if r.client == nil {
		resp.Diagnostics.AddError("Unconfigured Client", "The Buildkite queue settings resource has not been configured with a Namespace API client.")
		return
	}

	var state QueueSettingsResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	queueID := state.QueueID.ValueString()
	if queueID == "" {
		queueID = state.ID.ValueString()
	}

	getResp, err := r.client.GetQueue(ctx, &buildkitepb.GetQueueRequest{QueueId: queueID})
	if err != nil {
		if client.HandleGRPCError(ctx, err, &resp.Diagnostics, "read", "namespace_buildkite_queue_settings") {
			resp.State.RemoveResource(ctx)
			return
		}
		return
	}
	if getResp.GetQueue() == nil {
		tfutil.AddErrorf(&resp.Diagnostics, "API Response Error", "GetQueue returned nil queue for queue_id %q during read.", queueID)
		return
	}

	newState, mapDiags := mapQueueToSettingsModel(ctx, getResp.GetQueue(), state, false)
	resp.Diagnostics.Append(mapDiags...)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &newState)...)
}

func (r *queueSettingsResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	if r.client == nil {
		resp.Diagnostics.AddError("Unconfigured Client", "The Buildkite queue settings resource has not been configured with a Namespace API client.")
		return
	}

	var plan QueueSettingsResourceModel
	var state QueueSettingsResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	queueID := state.QueueID.ValueString()
	if queueID == "" {
		queueID = state.ID.ValueString()
	}
	if queueID == "" {
		queueID = plan.QueueID.ValueString()
	}

	settingsPb, diags := buildQueueSettings(ctx, plan)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	if _, err := r.client.UpdateQueue(ctx, &buildkitepb.UpdateQueueRequest{
		QueueId:  queueID,
		Settings: settingsPb,
	}); err != nil {
		client.HandleGRPCError(ctx, err, &resp.Diagnostics, "update", "namespace_buildkite_queue_settings")
		return
	}

	getResp, err := r.client.GetQueue(ctx, &buildkitepb.GetQueueRequest{QueueId: queueID})
	if err != nil {
		client.HandleGRPCError(ctx, err, &resp.Diagnostics, "update", "namespace_buildkite_queue_settings")
		return
	}
	if getResp.GetQueue() == nil {
		tfutil.AddErrorf(&resp.Diagnostics, "API Response Error", "GetQueue returned nil queue for queue_id %q after update.", queueID)
		return
	}

	newState, mapDiags := mapQueueToSettingsModel(ctx, getResp.GetQueue(), plan, false)
	resp.Diagnostics.Append(mapDiags...)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &newState)...)
}

func (r *queueSettingsResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	if r.client == nil {
		resp.Diagnostics.AddError("Unconfigured Client", "The Buildkite queue settings resource has not been configured with a Namespace API client.")
		return
	}

	var state QueueSettingsResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	queueID := state.QueueID.ValueString()
	if queueID == "" {
		queueID = state.ID.ValueString()
	}

	if _, err := r.client.GetQueue(ctx, &buildkitepb.GetQueueRequest{QueueId: queueID}); err != nil {
		if client.IsNotFound(err) {
			return
		}
		client.HandleGRPCError(ctx, err, &resp.Diagnostics, "delete", "namespace_buildkite_queue_settings")
		return
	}

	if _, err := r.client.UpdateQueue(ctx, &buildkitepb.UpdateQueueRequest{
		QueueId:  queueID,
		Settings: &buildkitepb.QueueSettings{},
	}); err != nil {
		if client.HandleGRPCError(ctx, err, &resp.Diagnostics, "delete", "namespace_buildkite_queue_settings") {
			return
		}
		return
	}

	// Post-update verification read: confirm settings were actually reset on the queue.
	postResp, err := r.client.GetQueue(ctx, &buildkitepb.GetQueueRequest{QueueId: queueID})
	if err != nil {
		if client.HandleGRPCError(ctx, err, &resp.Diagnostics, "delete", "namespace_buildkite_queue_settings") {
			return
		}
		return
	}
	if postResp.GetQueue() != nil && !isQueueSettingsEmpty(postResp.GetQueue().GetSettings()) {
		tfutil.AddErrorf(
			&resp.Diagnostics,
			"Buildkite Queue Settings Reset Verification Failed",
			"Expected queue settings for queue_id %q to be cleared after empty UpdateQueue reset, but non-empty settings remain.",
			queueID,
		)
		return
	}
}

func (r *queueSettingsResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if r.client == nil {
		resp.Diagnostics.AddError("Unconfigured Client", "The Buildkite queue settings resource has not been configured with a Namespace API client.")
		return
	}

	importID := req.ID
	if strings.TrimSpace(importID) == "" {
		resp.Diagnostics.AddError("Invalid Import ID", "Queue ID must be provided to import Buildkite queue settings")
		return
	}

	getResp, err := r.client.GetQueue(ctx, &buildkitepb.GetQueueRequest{QueueId: importID})
	if err != nil {
		if client.IsNotFound(err) {
			tfutil.AddErrorf(&resp.Diagnostics, "Resource Not Found", "No Buildkite queue found with queue_id %q", importID)
			return
		}
		client.HandleGRPCError(ctx, err, &resp.Diagnostics, "read", "namespace_buildkite_queue_settings")
		return
	}
	if getResp.GetQueue() == nil {
		tfutil.AddErrorf(&resp.Diagnostics, "API Response Error", "GetQueue returned nil queue for queue_id %q during import.", importID)
		return
	}

	state, mapDiags := mapQueueToSettingsModel(ctx, getResp.GetQueue(), QueueSettingsResourceModel{
		QueueID: types.StringValue(importID),
	}, true)
	resp.Diagnostics.Append(mapDiags...)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func buildQueueSettings(ctx context.Context, plan QueueSettingsResourceModel) (*buildkitepb.QueueSettings, diag.Diagnostics) {
	var diags diag.Diagnostics
	settings := &buildkitepb.QueueSettings{}

	if !plan.EgressPolicyTag.IsNull() && !plan.EgressPolicyTag.IsUnknown() {
		settings.EgressPolicyTag = plan.EgressPolicyTag.ValueString()
	}

	if !plan.Permissions.IsNull() && !plan.Permissions.IsUnknown() {
		var permsModel PermissionsModel
		diags.Append(plan.Permissions.As(ctx, &permsModel, basetypes.ObjectAsOptions{})...)
		if diags.HasError() {
			return nil, diags
		}

		pbPerms := &buildkitepb.Permissions{}
		if !permsModel.PermissionsType.IsNull() && !permsModel.PermissionsType.IsUnknown() {
			if enumVal, ok := buildkitepb.PermissionsType_value[permsModel.PermissionsType.ValueString()]; ok {
				pbPerms.PermissionsType = buildkitepb.PermissionsType(enumVal)
			} else {
				diags.AddError("Invalid Permissions Type", fmt.Sprintf("Unsupported permissions_type %q.", permsModel.PermissionsType.ValueString()))
				return nil, diags
			}
		}

		if !permsModel.WorkloadPermissions.IsNull() && !permsModel.WorkloadPermissions.IsUnknown() {
			var wpObjs []types.Object
			diags.Append(permsModel.WorkloadPermissions.ElementsAs(ctx, &wpObjs, false)...)
			if diags.HasError() {
				return nil, diags
			}
			pbWPs := make([]*iamv1beta.Permission, 0, len(wpObjs))
			for i, wpObj := range wpObjs {
				wpPath := path.Root("permissions").AtName("workload_permissions").AtListIndex(i)
				if wpObj.IsNull() || wpObj.IsUnknown() {
					tfutil.AddAttributeErrorf(
						&diags,
						wpPath,
						"Invalid Workload Permission Entry",
						"Workload permission entry at index %d must be a known, non-null object.",
						i,
					)
					return nil, diags
				}
				var wp WorkloadPermissionModel
				diags.Append(wpObj.As(ctx, &wp, basetypes.ObjectAsOptions{})...)
				if diags.HasError() {
					return nil, diags
				}
				actions, aDiags := tfToStringSlice(ctx, wp.Actions, wpPath.AtName("actions"))
				diags.Append(aDiags...)
				if diags.HasError() {
					return nil, diags
				}
				var resID string
				if !wp.ResourceID.IsNull() && !wp.ResourceID.IsUnknown() {
					resID = wp.ResourceID.ValueString()
				}
				pbWPs = append(pbWPs, &iamv1beta.Permission{
					ResourceType: wp.ResourceType.ValueString(),
					ResourceId:   resID,
					Actions:      actions,
				})
			}
			pbPerms.WorkloadPermissions = pbWPs
		}
		settings.Permissions = pbPerms
	}

	if !plan.OpenTelemetrySettings.IsNull() && !plan.OpenTelemetrySettings.IsUnknown() {
		var otelModel OpenTelemetrySettingsModel
		diags.Append(plan.OpenTelemetrySettings.As(ctx, &otelModel, basetypes.ObjectAsOptions{})...)
		if diags.HasError() {
			return nil, diags
		}

		pbOtel := &buildkitepb.OpenTelemetrySettings{
			OtlpEndpoint: otelModel.OtlpEndpoint.ValueString(),
			OtlpProtocol: buildkitepb.OpenTelemetrySettings_OTLP_PROTOCOL_GRPC,
		}
		if !otelModel.OtlpProtocol.IsNull() && !otelModel.OtlpProtocol.IsUnknown() {
			if enumVal, ok := buildkitepb.OpenTelemetrySettings_OTLPProtocol_value[otelModel.OtlpProtocol.ValueString()]; ok {
				pbOtel.OtlpProtocol = buildkitepb.OpenTelemetrySettings_OTLPProtocol(enumVal)
			} else {
				diags.AddError("Invalid OTLP Protocol", fmt.Sprintf("Unsupported otlp_protocol %q.", otelModel.OtlpProtocol.ValueString()))
				return nil, diags
			}
		}

		if !otelModel.ResourceAttributes.IsNull() && !otelModel.ResourceAttributes.IsUnknown() {
			var attrMap map[string]types.String
			diags.Append(otelModel.ResourceAttributes.ElementsAs(ctx, &attrMap, false)...)
			if diags.HasError() {
				return nil, diags
			}
			keys := make([]string, 0, len(attrMap))
			for k := range attrMap {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			resAttrs := make(map[string]string, len(attrMap))
			for _, k := range keys {
				v := attrMap[k]
				if v.IsNull() {
					tfutil.AddAttributeErrorf(
						&diags,
						path.Root("open_telemetry_settings").AtName("resource_attributes").AtMapKey(k),
						"Invalid Resource Attribute Value",
						"Resource attribute %q must have a non-null string value.",
						k,
					)
					return nil, diags
				}
				if v.IsUnknown() {
					tfutil.AddAttributeErrorf(
						&diags,
						path.Root("open_telemetry_settings").AtName("resource_attributes").AtMapKey(k),
						"Unexpected Unknown Resource Attribute",
						"Resource attribute %q has an unknown value.",
						k,
					)
					return nil, diags
				}
				resAttrs[k] = v.ValueString()
			}
			pbOtel.ResourceAttributes = resAttrs
		}

		if !otelModel.Headers.IsNull() && !otelModel.Headers.IsUnknown() {
			var hdrObjs []types.Object
			diags.Append(otelModel.Headers.ElementsAs(ctx, &hdrObjs, false)...)
			if diags.HasError() {
				return nil, diags
			}
			pbHeaders := make([]*stdlib.HttpHeader, 0, len(hdrObjs))
			for i, hdrObj := range hdrObjs {
				hdrPath := path.Root("open_telemetry_settings").AtName("headers").AtListIndex(i)
				if hdrObj.IsNull() || hdrObj.IsUnknown() {
					tfutil.AddAttributeErrorf(
						&diags,
						hdrPath,
						"Invalid HTTP Header",
						"HTTP header entry at index %d must be a known, non-null object.",
						i,
					)
					return nil, diags
				}
				var h HttpHeaderModel
				diags.Append(hdrObj.As(ctx, &h, basetypes.ObjectAsOptions{})...)
				if diags.HasError() {
					return nil, diags
				}

				hasValue := !h.Value.IsNull() && !h.Value.IsUnknown()
				hasValueFrom := !h.ValueFrom.IsNull() && !h.ValueFrom.IsUnknown()
				if hasValue && hasValueFrom {
					diags.AddAttributeError(
						hdrPath,
						"Conflicting HTTP Header Value Attributes",
						"Exactly one of 'value' or 'value_from' must be specified on an HTTP header, not both.",
					)
					return nil, diags
				}
				if h.Value.IsNull() && h.ValueFrom.IsNull() {
					diags.AddAttributeError(
						hdrPath,
						"Missing HTTP Header Value",
						"One of 'value' or 'value_from' must be specified on an HTTP header.",
					)
					return nil, diags
				}

				pbHdr := &stdlib.HttpHeader{
					Name: h.Name.ValueString(),
				}
				if hasValue {
					pbHdr.Value = h.Value.ValueString()
				}
				if hasValueFrom {
					var rv ResolvableValueModel
					diags.Append(h.ValueFrom.As(ctx, &rv, basetypes.ObjectAsOptions{})...)
					if diags.HasError() {
						return nil, diags
					}
					hasStatic := !rv.Static.IsNull() && !rv.Static.IsUnknown()
					hasSecret := !rv.FromSecretId.IsNull() && !rv.FromSecretId.IsUnknown()
					if hasStatic && hasSecret {
						diags.AddAttributeError(
							hdrPath.AtName("value_from"),
							"Conflicting Resolvable Value Attributes",
							"Exactly one of 'static' or 'from_secret_id' must be specified in 'value_from', not both.",
						)
						return nil, diags
					}
					if rv.Static.IsNull() && rv.FromSecretId.IsNull() {
						diags.AddAttributeError(
							hdrPath.AtName("value_from"),
							"Missing Resolvable Value Source",
							"One of 'static' or 'from_secret_id' must be specified in 'value_from'.",
						)
						return nil, diags
					}
					pbRV := &stdlib.ResolvableValue{}
					if hasStatic {
						pbRV.Static = rv.Static.ValueString()
					}
					if hasSecret {
						pbRV.FromSecretId = rv.FromSecretId.ValueString()
					}
					pbHdr.ValueFrom = pbRV
				}
				pbHeaders = append(pbHeaders, pbHdr)
			}
			pbOtel.Headers = pbHeaders
		}

		settings.OpenTelemetrySettings = pbOtel
	}

	if !plan.CacheVolumeSettings.IsNull() && !plan.CacheVolumeSettings.IsUnknown() {
		var cvModel CacheVolumeSettingsModel
		diags.Append(plan.CacheVolumeSettings.As(ctx, &cvModel, basetypes.ObjectAsOptions{})...)
		if diags.HasError() {
			return nil, diags
		}
		enumVal, ok := buildkitepb.CacheVolumeSettings_CacheVolumeCommit_value[cvModel.Commit.ValueString()]
		if !ok {
			diags.AddError("Invalid Cache Volume Commit Policy", fmt.Sprintf("Unsupported cache_volume_settings.commit %q.", cvModel.Commit.ValueString()))
			return nil, diags
		}
		settings.CacheVolumeSettings = &buildkitepb.CacheVolumeSettings{
			Commit: buildkitepb.CacheVolumeSettings_CacheVolumeCommit(enumVal),
		}
	}

	return settings, diags
}

func mapQueueToSettingsModel(ctx context.Context, queue *buildkitepb.BuildkiteQueue, current QueueSettingsResourceModel, isImport bool) (QueueSettingsResourceModel, diag.Diagnostics) {
	var diags diag.Diagnostics

	queueID := queue.GetId()
	if queueID == "" {
		queueID = current.QueueID.ValueString()
	}
	if queueID == "" {
		queueID = current.ID.ValueString()
	}

	result := QueueSettingsResourceModel{
		ID:                    types.StringValue(queueID),
		QueueID:               types.StringValue(queueID),
		Permissions:           types.ObjectNull(PermissionsAttrTypes),
		EgressPolicyTag:       types.StringNull(),
		OpenTelemetrySettings: types.ObjectNull(OpenTelemetrySettingsAttrTypes),
		CacheVolumeSettings:   types.ObjectNull(CacheVolumeSettingsAttrTypes),
	}

	s := queue.GetSettings()
	if s == nil {
		return result, diags
	}

	if s.GetEgressPolicyTag() != "" {
		result.EgressPolicyTag = types.StringValue(s.GetEgressPolicyTag())
	}

	// Decode current/planned sub-models to preserve empty-vs-null semantics on collections and defaults.
	var plannedPerms PermissionsModel
	hasPlannedPerms := !current.Permissions.IsNull() && !current.Permissions.IsUnknown()
	if hasPlannedPerms {
		diags.Append(current.Permissions.As(ctx, &plannedPerms, basetypes.ObjectAsOptions{})...)
		if diags.HasError() {
			return result, diags
		}
	}
	var plannedWPModels []WorkloadPermissionModel
	if hasPlannedPerms && !plannedPerms.WorkloadPermissions.IsNull() && !plannedPerms.WorkloadPermissions.IsUnknown() {
		diags.Append(plannedPerms.WorkloadPermissions.ElementsAs(ctx, &plannedWPModels, false)...)
		if diags.HasError() {
			return result, diags
		}
	}

	// Permissions
	p := s.GetPermissions()
	if !isPermissionsEmpty(p) {
		// Perpetual-diff guard: if the server normalizes unset permissions to DEFAULT when the user omitted permissions,
		// keep permissions as ObjectNull unless importing or permissions is already managed in state.
		if !isImport && current.Permissions.IsNull() && p.GetPermissionsType() == buildkitepb.PermissionsType_DEFAULT && len(p.GetWorkloadPermissions()) == 0 {
			result.Permissions = types.ObjectNull(PermissionsAttrTypes)
		} else {
			var wpList types.List
			if len(p.GetWorkloadPermissions()) > 0 {
				wpObjects := make([]attr.Value, 0, len(p.GetWorkloadPermissions()))
				for i, wp := range p.GetWorkloadPermissions() {
					if wp == nil {
						continue
					}
					var resIDVal types.String
					if wp.GetResourceId() != "" {
						resIDVal = types.StringValue(wp.GetResourceId())
					} else if i < len(plannedWPModels) && !plannedWPModels[i].ResourceID.IsNull() && !plannedWPModels[i].ResourceID.IsUnknown() && plannedWPModels[i].ResourceID.ValueString() == "" {
						resIDVal = types.StringValue("")
					} else {
						resIDVal = types.StringNull()
					}

					var actionsVal types.List
					if len(wp.GetActions()) > 0 {
						aList, aDiags := stringSliceToTF(ctx, wp.GetActions())
						diags.Append(aDiags...)
						actionsVal = aList
					} else {
						aList, aDiags := types.ListValue(types.StringType, []attr.Value{})
						diags.Append(aDiags...)
						actionsVal = aList
					}

					wpObj, wpDiags := types.ObjectValue(WorkloadPermissionAttrTypes, map[string]attr.Value{
						"resource_type": types.StringValue(wp.GetResourceType()),
						"resource_id":   resIDVal,
						"actions":       actionsVal,
					})
					diags.Append(wpDiags...)
					wpObjects = append(wpObjects, wpObj)
				}
				l, lDiags := types.ListValue(WorkloadPermissionObjectType, wpObjects)
				diags.Append(lDiags...)
				wpList = l
			} else if hasPlannedPerms && isExplicitEmptyList(plannedPerms.WorkloadPermissions) {
				l, lDiags := types.ListValue(WorkloadPermissionObjectType, []attr.Value{})
				diags.Append(lDiags...)
				wpList = l
			} else {
				wpList = types.ListNull(WorkloadPermissionObjectType)
			}

			permObj, pDiags := types.ObjectValue(PermissionsAttrTypes, map[string]attr.Value{
				"permissions_type":     types.StringValue(p.GetPermissionsType().String()),
				"workload_permissions": wpList,
			})
			diags.Append(pDiags...)
			result.Permissions = permObj
		}
	}

	// OpenTelemetrySettings
	var plannedOtel OpenTelemetrySettingsModel
	hasPlannedOtel := !current.OpenTelemetrySettings.IsNull() && !current.OpenTelemetrySettings.IsUnknown()
	if hasPlannedOtel {
		diags.Append(current.OpenTelemetrySettings.As(ctx, &plannedOtel, basetypes.ObjectAsOptions{})...)
		if diags.HasError() {
			return result, diags
		}
	}

	otel := s.GetOpenTelemetrySettings()
	if !isOpenTelemetrySettingsEmpty(otel) {

		var endpointVal types.String
		if otel.GetOtlpEndpoint() != "" {
			endpointVal = types.StringValue(otel.GetOtlpEndpoint())
		} else {
			endpointVal = types.StringNull()
		}

		var protocolVal types.String
		switch otel.GetOtlpProtocol() {
		case buildkitepb.OpenTelemetrySettings_OTLP_PROTOCOL_GRPC:
			protocolVal = types.StringValue("OTLP_PROTOCOL_GRPC")
		case buildkitepb.OpenTelemetrySettings_OTLP_PROTOCOL_HTTP_PROTOBUF:
			protocolVal = types.StringValue("OTLP_PROTOCOL_HTTP_PROTOBUF")
		default:
			if isImport || (hasPlannedOtel && !plannedOtel.OtlpProtocol.IsNull()) {
				protocolVal = types.StringValue("OTLP_PROTOCOL_GRPC")
			} else {
				protocolVal = types.StringNull()
			}
		}

		var attrsVal types.Map
		if len(otel.GetResourceAttributes()) > 0 {
			attrElems := make(map[string]attr.Value, len(otel.GetResourceAttributes()))
			for k, v := range otel.GetResourceAttributes() {
				attrElems[k] = types.StringValue(v)
			}
			mVal, mDiags := types.MapValue(types.StringType, attrElems)
			diags.Append(mDiags...)
			attrsVal = mVal
		} else if hasPlannedOtel && !plannedOtel.ResourceAttributes.IsNull() && !plannedOtel.ResourceAttributes.IsUnknown() && len(plannedOtel.ResourceAttributes.Elements()) == 0 {
			mVal, mDiags := types.MapValue(types.StringType, map[string]attr.Value{})
			diags.Append(mDiags...)
			attrsVal = mVal
		} else {
			attrsVal = types.MapNull(types.StringType)
		}

		var headersVal types.List
		if len(otel.GetHeaders()) > 0 {
			hdrObjects := make([]attr.Value, 0, len(otel.GetHeaders()))
			for _, h := range otel.GetHeaders() {
				if h == nil {
					continue
				}
				vfVal := types.ObjectNull(ResolvableValueAttrTypes)
				if vf := h.GetValueFrom(); vf != nil && (vf.GetStatic() != "" || vf.GetFromSecretId() != "") {
					vfObj, vfDiags := types.ObjectValue(ResolvableValueAttrTypes, map[string]attr.Value{
						"static":         stringOrNull(vf.GetStatic()),
						"from_secret_id": stringOrNull(vf.GetFromSecretId()),
					})
					diags.Append(vfDiags...)
					vfVal = vfObj
				}
				hdrObj, hdrDiags := types.ObjectValue(HttpHeaderAttrTypes, map[string]attr.Value{
					"name":       types.StringValue(h.GetName()),
					"value":      stringOrNull(h.GetValue()),
					"value_from": vfVal,
				})
				diags.Append(hdrDiags...)
				hdrObjects = append(hdrObjects, hdrObj)
			}
			hList, hDiags := types.ListValue(HttpHeaderObjectType, hdrObjects)
			diags.Append(hDiags...)
			headersVal = hList
		} else if hasPlannedOtel && isExplicitEmptyList(plannedOtel.Headers) {
			hList, hDiags := types.ListValue(HttpHeaderObjectType, []attr.Value{})
			diags.Append(hDiags...)
			headersVal = hList
		} else {
			headersVal = types.ListNull(HttpHeaderObjectType)
		}

		otelObj, otelDiags := types.ObjectValue(OpenTelemetrySettingsAttrTypes, map[string]attr.Value{
			"otlp_endpoint":       endpointVal,
			"otlp_protocol":       protocolVal,
			"resource_attributes": attrsVal,
			"headers":             headersVal,
		})
		diags.Append(otelDiags...)
		result.OpenTelemetrySettings = otelObj
	}

	// CacheVolumeSettings
	cv := s.GetCacheVolumeSettings()
	if cv != nil && cv.GetCommit() != buildkitepb.CacheVolumeSettings_CACHE_VOLUME_COMMIT_UNSPECIFIED {
		cvObj, cvDiags := types.ObjectValue(CacheVolumeSettingsAttrTypes, map[string]attr.Value{
			"commit": types.StringValue(cv.GetCommit().String()),
		})
		diags.Append(cvDiags...)
		result.CacheVolumeSettings = cvObj
	}

	return result, diags
}

func isPermissionsEmpty(p *buildkitepb.Permissions) bool {
	if p == nil {
		return true
	}
	return p.GetPermissionsType() == buildkitepb.PermissionsType_PERMISSIONS_TYPE_UNKNOWN && len(p.GetWorkloadPermissions()) == 0
}

func isOpenTelemetrySettingsEmpty(otel *buildkitepb.OpenTelemetrySettings) bool {
	if otel == nil {
		return true
	}
	return otel.GetOtlpEndpoint() == "" &&
		len(otel.GetHeaders()) == 0 &&
		otel.GetOtlpProtocol() == buildkitepb.OpenTelemetrySettings_OTLP_PROTOCOL_UNSPECIFIED &&
		len(otel.GetResourceAttributes()) == 0
}

func isQueueSettingsEmpty(s *buildkitepb.QueueSettings) bool {
	if s == nil {
		return true
	}
	if s.GetEgressPolicyTag() != "" {
		return false
	}
	if !isPermissionsEmpty(s.GetPermissions()) {
		return false
	}
	if !isOpenTelemetrySettingsEmpty(s.GetOpenTelemetrySettings()) {
		return false
	}
	if cv := s.GetCacheVolumeSettings(); cv != nil {
		if cv.GetCommit() != buildkitepb.CacheVolumeSettings_CACHE_VOLUME_COMMIT_UNSPECIFIED {
			return false
		}
	}
	return true
}

func stringOrNull(s string) types.String {
	if s == "" {
		return types.StringNull()
	}
	return types.StringValue(s)
}

func stringSliceToTF(ctx context.Context, slice []string) (types.List, diag.Diagnostics) {
	if slice == nil {
		return types.ListNull(types.StringType), nil
	}
	elems := make([]attr.Value, len(slice))
	for i, v := range slice {
		elems[i] = types.StringValue(v)
	}
	return types.ListValue(types.StringType, elems)
}

func tfToStringSlice(ctx context.Context, list types.List, attrPath path.Path) ([]string, diag.Diagnostics) {
	if list.IsNull() || list.IsUnknown() {
		return nil, nil
	}
	var elems []types.String
	diags := list.ElementsAs(ctx, &elems, false)
	if diags.HasError() {
		return nil, diags
	}
	res := make([]string, 0, len(elems))
	for j, el := range elems {
		if el.IsNull() {
			tfutil.AddAttributeErrorf(
				&diags,
				attrPath.AtListIndex(j),
				"Invalid List Element",
				"Element at index %d must have a non-null string value.",
				j,
			)
			return nil, diags
		}
		if el.IsUnknown() {
			tfutil.AddAttributeErrorf(
				&diags,
				attrPath.AtListIndex(j),
				"Unexpected Unknown List Element",
				"Element at index %d has an unknown string value that cannot be converted.",
				j,
			)
			return nil, diags
		}
		res = append(res, el.ValueString())
	}
	return res, diags
}

func isExplicitEmptyList(val types.List) bool {
	return !val.IsNull() && !val.IsUnknown() && len(val.Elements()) == 0
}
