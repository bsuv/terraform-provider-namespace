package buildkite

import (
	"context"
	"fmt"
	"strings"

	buildkitepb "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/buildkite"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/bsuv/terraform-provider-namespace/internal/client"
	"github.com/bsuv/terraform-provider-namespace/internal/tfutil"
)

var (
	_ datasource.DataSource              = &queueDataSource{}
	_ datasource.DataSourceWithConfigure = &queueDataSource{}
)

// Attribute types shared by Buildkite queue data sources.
var (
	OrganizationAttrTypes = map[string]attr.Type{
		"org_slug": types.StringType,
		"org_uuid": types.StringType,
	}
	OrganizationObjectType = types.ObjectType{AttrTypes: OrganizationAttrTypes}

	QueueSettingsDataAttrTypes = map[string]attr.Type{
		"permissions":             PermissionsObjectType,
		"egress_policy_tag":       types.StringType,
		"open_telemetry_settings": OpenTelemetrySettingsObjectType,
		"cache_volume_settings":   CacheVolumeSettingsObjectType,
	}
	QueueSettingsDataObjectType = types.ObjectType{AttrTypes: QueueSettingsDataAttrTypes}
)

// NewQueueDataSource creates a new Buildkite queue singular data source instance.
func NewQueueDataSource() datasource.DataSource {
	return &queueDataSource{}
}

type queueDataSource struct {
	client ServiceClient
}

// QueueDataSourceModel defines the Terraform state model for a Buildkite queue data source entry.
type QueueDataSourceModel struct {
	ID           types.String `tfsdk:"id"`
	QueueID      types.String `tfsdk:"queue_id"`
	QueueName    types.String `tfsdk:"queue_name"`
	Cluster      types.String `tfsdk:"cluster"`
	Organization types.Object `tfsdk:"organization"`
	Settings     types.Object `tfsdk:"settings"`
}

// OrganizationModel represents the Buildkite organization block on a queue.
type OrganizationModel struct {
	OrgSlug types.String `tfsdk:"org_slug"`
	OrgUUID types.String `tfsdk:"org_uuid"`
}

// QueueSettingsModel represents the read-only queue settings object in data sources.
type QueueSettingsModel struct {
	Permissions           types.Object `tfsdk:"permissions"`
	EgressPolicyTag       types.String `tfsdk:"egress_policy_tag"`
	OpenTelemetrySettings types.Object `tfsdk:"open_telemetry_settings"`
	CacheVolumeSettings   types.Object `tfsdk:"cache_volume_settings"`
}

func (d *queueDataSource) Metadata(ctx context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = "namespace_buildkite_queue"
}

func (d *queueDataSource) Schema(ctx context.Context, req datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Reads details and settings of a single Namespace-managed Buildkite queue by queue ID.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description: "Identifier for the Buildkite queue in Terraform state, matching `queue_id`.",
				Computed:    true,
			},
			"queue_id": schema.StringAttribute{
				Description: "Namespace-generated Buildkite queue ID.",
				Required:    true,
				Validators: []validator.String{
					tfutil.NonEmptyString(),
				},
			},
			"queue_name": schema.StringAttribute{
				Description: "Queue name in Buildkite.",
				Computed:    true,
			},
			"cluster": schema.StringAttribute{
				Description: "Buildkite cluster to which this queue belongs.",
				Computed:    true,
			},
			"organization": queueOrganizationDataSourceAttribute(),
			"settings":     queueSettingsDataSourceAttribute(),
		},
	}
}

func queueOrganizationDataSourceAttribute() schema.SingleNestedAttribute {
	return schema.SingleNestedAttribute{
		Description: "Buildkite organization associated with this queue.",
		Computed:    true,
		Attributes: map[string]schema.Attribute{
			"org_slug": schema.StringAttribute{
				Description: "Buildkite organization slug.",
				Computed:    true,
			},
			"org_uuid": schema.StringAttribute{
				Description: "Buildkite organization UUID.",
				Computed:    true,
			},
		},
	}
}

func queueSettingsDataSourceAttribute() schema.SingleNestedAttribute {
	return schema.SingleNestedAttribute{
		Description: "Configured settings for this Buildkite queue.",
		Computed:    true,
		Attributes: map[string]schema.Attribute{
			"egress_policy_tag": schema.StringAttribute{
				Description: "Tag of the workspace egress policy applied to jobs running on this queue.",
				Computed:    true,
			},
			"permissions": schema.SingleNestedAttribute{
				Description: "Workload permissions configuration for instances running jobs on this queue.",
				Computed:    true,
				Attributes: map[string]schema.Attribute{
					"permissions_type": schema.StringAttribute{
						Description: "Permissions mode (`DEFAULT`, `CUSTOM`, or `PERMISSIONS_TYPE_UNKNOWN`).",
						Computed:    true,
					},
					"workload_permissions": schema.ListNestedAttribute{
						Description: "Explicit workload IAM permissions applied when `permissions_type` is `CUSTOM`.",
						Computed:    true,
						NestedObject: schema.NestedAttributeObject{
							Attributes: map[string]schema.Attribute{
								"resource_type": schema.StringAttribute{
									Description: "Resource type this permission applies to.",
									Computed:    true,
								},
								"resource_id": schema.StringAttribute{
									Description: "Specific resource ID, if scoped to a single resource.",
									Computed:    true,
								},
								"actions": schema.ListAttribute{
									Description: "Set of allowed actions on the resource.",
									ElementType: types.StringType,
									Computed:    true,
								},
							},
						},
					},
				},
			},
			"open_telemetry_settings": schema.SingleNestedAttribute{
				Description: "OpenTelemetry collector export settings for Buildkite jobs on this queue.",
				Computed:    true,
				Attributes: map[string]schema.Attribute{
					"otlp_endpoint": schema.StringAttribute{
						Description: "OTLP collector endpoint URL.",
						Computed:    true,
					},
					"otlp_protocol": schema.StringAttribute{
						Description: "OTLP transport protocol (`OTLP_PROTOCOL_GRPC`, `OTLP_PROTOCOL_HTTP_PROTOBUF`, or `OTLP_PROTOCOL_UNSPECIFIED`).",
						Computed:    true,
					},
					"resource_attributes": schema.MapAttribute{
						Description: "Additional key-value pairs attached as OpenTelemetry resource attributes.",
						ElementType: types.StringType,
						Computed:    true,
					},
					"headers": schema.ListNestedAttribute{
						Description: "HTTP headers passed to the OpenTelemetry collector.",
						Computed:    true,
						NestedObject: schema.NestedAttributeObject{
							Attributes: map[string]schema.Attribute{
								"name": schema.StringAttribute{
									Description: "HTTP header name.",
									Computed:    true,
								},
								"value": schema.StringAttribute{
									Description: "Plaintext HTTP header value, if configured directly.",
									Computed:    true,
									Sensitive:   true,
								},
								"value_from": schema.SingleNestedAttribute{
									Description: "Resolvable HTTP header value source.",
									Computed:    true,
									Attributes: map[string]schema.Attribute{
										"static": schema.StringAttribute{
											Description: "Static plaintext header value.",
											Computed:    true,
											Sensitive:   true,
										},
										"from_secret_id": schema.StringAttribute{
											Description: "Namespace Vault secret ID supplying the header value.",
											Computed:    true,
											Sensitive:   false,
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
				Computed:    true,
				Attributes: map[string]schema.Attribute{
					"commit": schema.StringAttribute{
						Description: "Cache volume commit policy (`CACHE_VOLUME_COMMIT_DEFAULT`, `CACHE_VOLUME_COMMIT_NEVER`, or `CACHE_VOLUME_COMMIT_UNSPECIFIED`).",
						Computed:    true,
					},
				},
			},
		},
	}
}

func (d *queueDataSource) Configure(ctx context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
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

func (d *queueDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config QueueDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if config.QueueID.IsUnknown() {
		if tfutil.DeferDataSourceReadIfUnknown(req, resp, "queue_id") {
			return
		}
	}

	if d.client == nil {
		resp.Diagnostics.AddError("Unconfigured Data Source", "The Buildkite queue data source has not been configured with a Namespace API client.")
		return
	}

	queueID := config.QueueID.ValueString()
	if strings.TrimSpace(queueID) == "" {
		resp.Diagnostics.AddError("Missing Required Attribute", "Attribute 'queue_id' must be a non-empty string.")
		return
	}

	rpcResp, err := d.client.GetQueue(ctx, &buildkitepb.GetQueueRequest{QueueId: queueID})
	if err != nil {
		if client.IsNotFound(err) {
			tfutil.AddErrorf(&resp.Diagnostics, "Buildkite Queue Not Found", "No Buildkite queue found with queue_id %q", queueID)
			return
		}
		client.HandleGRPCError(ctx, err, &resp.Diagnostics, "read", "namespace_buildkite_queue")
		return
	}

	queue := rpcResp.GetQueue()
	if queue == nil {
		tfutil.AddErrorf(&resp.Diagnostics, "Buildkite Queue Not Found", "No Buildkite queue returned for queue_id %q", queueID)
		return
	}

	state, diags := flattenQueueToDataModel(ctx, queue)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func flattenQueueToDataModel(ctx context.Context, queue *buildkitepb.BuildkiteQueue) (QueueDataSourceModel, diag.Diagnostics) {
	var diags diag.Diagnostics

	orgObj := types.ObjectNull(OrganizationAttrTypes)
	if org := queue.GetOrganization(); org != nil {
		oVal, oDiags := types.ObjectValue(OrganizationAttrTypes, map[string]attr.Value{
			"org_slug": stringOrNull(org.GetOrgSlug()),
			"org_uuid": stringOrNull(org.GetOrgUuid()),
		})
		diags.Append(oDiags...)
		orgObj = oVal
	}

	settingsObj := types.ObjectNull(QueueSettingsDataAttrTypes)
	if s := queue.GetSettings(); !isQueueSettingsEmpty(s) {
		permsObj := types.ObjectNull(PermissionsAttrTypes)
		if p := s.GetPermissions(); !isPermissionsEmpty(p) {
			wpList := types.ListNull(WorkloadPermissionObjectType)
			if len(p.GetWorkloadPermissions()) > 0 {
				wpObjects := make([]attr.Value, 0, len(p.GetWorkloadPermissions()))
				for _, wp := range p.GetWorkloadPermissions() {
					if wp == nil {
						continue
					}
					var actionsList types.List
					if len(wp.GetActions()) > 0 {
						aList, aDiags := stringSliceToTF(ctx, wp.GetActions())
						diags.Append(aDiags...)
						actionsList = aList
					} else {
						aList, aDiags := types.ListValue(types.StringType, []attr.Value{})
						diags.Append(aDiags...)
						actionsList = aList
					}

					wpObj, wpDiags := types.ObjectValue(WorkloadPermissionAttrTypes, map[string]attr.Value{
						"resource_type": stringOrNull(wp.GetResourceType()),
						"resource_id":   stringOrNull(wp.GetResourceId()),
						"actions":       actionsList,
					})
					diags.Append(wpDiags...)
					wpObjects = append(wpObjects, wpObj)
				}
				lVal, lDiags := types.ListValue(WorkloadPermissionObjectType, wpObjects)
				diags.Append(lDiags...)
				wpList = lVal
			}
			pVal, pDiags := types.ObjectValue(PermissionsAttrTypes, map[string]attr.Value{
				"permissions_type":     types.StringValue(p.GetPermissionsType().String()),
				"workload_permissions": wpList,
			})
			diags.Append(pDiags...)
			permsObj = pVal
		}

		otelObj := types.ObjectNull(OpenTelemetrySettingsAttrTypes)
		if otel := s.GetOpenTelemetrySettings(); !isOpenTelemetrySettingsEmpty(otel) {

			attrsMap := types.MapNull(types.StringType)
			if len(otel.GetResourceAttributes()) > 0 {
				attrElems := make(map[string]attr.Value, len(otel.GetResourceAttributes()))
				for k, v := range otel.GetResourceAttributes() {
					attrElems[k] = types.StringValue(v)
				}
				mVal, mDiags := types.MapValue(types.StringType, attrElems)
				diags.Append(mDiags...)
				attrsMap = mVal
			}

			headersList := types.ListNull(HttpHeaderObjectType)
			if len(otel.GetHeaders()) > 0 {
				hdrObjects := make([]attr.Value, 0, len(otel.GetHeaders()))
				for _, h := range otel.GetHeaders() {
					if h == nil {
						continue
					}
					vfObj := types.ObjectNull(ResolvableValueAttrTypes)
					if vf := h.GetValueFrom(); vf != nil && (vf.GetStatic() != "" || vf.GetFromSecretId() != "") {
						vfVal, vfDiags := types.ObjectValue(ResolvableValueAttrTypes, map[string]attr.Value{
							"static":         stringOrNull(vf.GetStatic()),
							"from_secret_id": stringOrNull(vf.GetFromSecretId()),
						})
						diags.Append(vfDiags...)
						vfObj = vfVal
					}
					hdrVal, hdrDiags := types.ObjectValue(HttpHeaderAttrTypes, map[string]attr.Value{
						"name":       stringOrNull(h.GetName()),
						"value":      stringOrNull(h.GetValue()),
						"value_from": vfObj,
					})
					diags.Append(hdrDiags...)
					hdrObjects = append(hdrObjects, hdrVal)
				}
				hList, hDiags := types.ListValue(HttpHeaderObjectType, hdrObjects)
				diags.Append(hDiags...)
				headersList = hList
			}

			oVal, oDiags := types.ObjectValue(OpenTelemetrySettingsAttrTypes, map[string]attr.Value{
				"otlp_endpoint":       stringOrNull(otel.GetOtlpEndpoint()),
				"otlp_protocol":       types.StringValue(otel.GetOtlpProtocol().String()),
				"resource_attributes": attrsMap,
				"headers":             headersList,
			})
			diags.Append(oDiags...)
			otelObj = oVal
		}

		cvObj := types.ObjectNull(CacheVolumeSettingsAttrTypes)
		if cv := s.GetCacheVolumeSettings(); cv != nil && cv.GetCommit() != buildkitepb.CacheVolumeSettings_CACHE_VOLUME_COMMIT_UNSPECIFIED {
			cVal, cDiags := types.ObjectValue(CacheVolumeSettingsAttrTypes, map[string]attr.Value{
				"commit": types.StringValue(cv.GetCommit().String()),
			})
			diags.Append(cDiags...)
			cvObj = cVal
		}

		sVal, sDiags := types.ObjectValue(QueueSettingsDataAttrTypes, map[string]attr.Value{
			"permissions":             permsObj,
			"egress_policy_tag":       stringOrNull(s.GetEgressPolicyTag()),
			"open_telemetry_settings": otelObj,
			"cache_volume_settings":   cvObj,
		})
		diags.Append(sDiags...)
		settingsObj = sVal
	}

	return QueueDataSourceModel{
		ID:           types.StringValue(queue.GetId()),
		QueueID:      types.StringValue(queue.GetId()),
		QueueName:    stringOrNull(queue.GetQueueName()),
		Cluster:      stringOrNull(queue.GetCluster()),
		Organization: orgObj,
		Settings:     settingsObj,
	}, diags
}
