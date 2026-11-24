package integrations

import (
	"context"
	"fmt"
	"strings"

	bazelv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/integrations/bazel/v1beta"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral/schema"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/bsuv/terraform-provider-namespace/internal/client"
	"github.com/bsuv/terraform-provider-namespace/internal/tfutil"
)

var (
	_ ephemeral.EphemeralResource              = &bazelStorageClusterEphemeralResource{}
	_ ephemeral.EphemeralResourceWithConfigure = &bazelStorageClusterEphemeralResource{}
)

// NewBazelStorageClusterEphemeralResource creates an ephemeral resource for namespace_bazel_storage_cluster.
func NewBazelStorageClusterEphemeralResource() ephemeral.EphemeralResource {
	return &bazelStorageClusterEphemeralResource{}
}

// NewBazelStorageClusterEphemeralResourceWithClient creates an ephemeral resource with a specified ServiceClient (for testing).
func NewBazelStorageClusterEphemeralResourceWithClient(cli ServiceClient) ephemeral.EphemeralResource {
	return &bazelStorageClusterEphemeralResource{client: cli}
}

type bazelStorageClusterEphemeralResource struct {
	client ServiceClient
}

// BazelStorageClusterEphemeralModel defines the configuration and result attributes for namespace_bazel_storage_cluster.
type BazelStorageClusterEphemeralModel struct {
	Key                                     types.String `tfsdk:"key"`
	AuthMode                                types.String `tfsdk:"auth_mode"`
	AccessMode                              types.String `tfsdk:"access_mode"`
	EnableRemoteAssetAPI                    types.Bool   `tfsdk:"enable_remote_asset_api"`
	StorageEndpoint                         types.String `tfsdk:"storage_endpoint"`
	RemoteAssetEndpoint                     types.String `tfsdk:"remote_asset_endpoint"`
	RecommendedBazelRemoteUploadLocalResult types.Bool   `tfsdk:"recommended_bazel_remote_upload_local_results"`
	BuildEventEndpoint                      types.String `tfsdk:"build_event_endpoint"`
	BuildEventResultsURL                    types.String `tfsdk:"build_event_results_url"`
}

func (e *bazelStorageClusterEphemeralResource) Metadata(ctx context.Context, req ephemeral.MetadataRequest, resp *ephemeral.MetadataResponse) {
	resp.TypeName = "namespace_bazel_storage_cluster"
}

func (e *bazelStorageClusterEphemeralResource) Schema(ctx context.Context, req ephemeral.SchemaRequest, resp *ephemeral.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Ensures a Bazel remote storage cluster and obtains endpoints and recommended Bazel flags. Warning: Opening this ephemeral resource invokes an Ensure RPC that may create or reuse durable server-side storage cluster infrastructure. Terraform does not manage the lifecycle of the underlying storage cluster and will not delete it when destroyed.",
		Attributes: map[string]schema.Attribute{
			"key": schema.StringAttribute{
				Description: "Optional storage cluster key (RFC 1123 DNS subdomain segment). Defaults to 'default' on the server when omitted.",
				Optional:    true,
				Validators:  bazelKeyValidators(),
			},
			"auth_mode": schema.StringAttribute{
				Description: "Authentication mode expected by the storage cluster endpoints (`BAZEL_EXECUTION_AUTH_MODE_UNSPECIFIED`, `BAZEL_EXECUTION_AUTH_MODE_MTLS`, `BAZEL_EXECUTION_AUTH_MODE_STATIC`). Defaults to mTLS when unset.",
				Optional:    true,
				Validators: []validator.String{
					bazelExecutionAuthModeValidator(),
				},
			},
			"access_mode": schema.StringAttribute{
				Description: "Access mode requested for the storage cluster (`BAZEL_STORAGE_ACCESS_MODE_UNSPECIFIED`, `BAZEL_STORAGE_ACCESS_MODE_READ_ONLY`, `BAZEL_STORAGE_ACCESS_MODE_READ_WRITE`). Derived from caller permissions when unset.",
				Optional:    true,
				Validators: []validator.String{
					stringvalidator.OneOf(
						"BAZEL_STORAGE_ACCESS_MODE_UNSPECIFIED",
						"BAZEL_STORAGE_ACCESS_MODE_READ_ONLY",
						"BAZEL_STORAGE_ACCESS_MODE_READ_WRITE",
					),
				},
			},
			"enable_remote_asset_api": schema.BoolAttribute{
				Description: "Enable Remote Asset API support and return `remote_asset_endpoint` for read-write access.",
				Optional:    true,
			},
			"storage_endpoint": schema.StringAttribute{
				Description: "Remote storage instance gRPC endpoint.",
				Computed:    true,
			},
			"remote_asset_endpoint": schema.StringAttribute{
				Description: "Remote Asset API endpoint. Only set for read-write access when `enable_remote_asset_api` is true; otherwise null.",
				Computed:    true,
			},
			"recommended_bazel_remote_upload_local_results": schema.BoolAttribute{
				Description: "Recommended value for Bazel `--remote_upload_local_results`.",
				Computed:    true,
			},
			"build_event_endpoint": schema.StringAttribute{
				Description: "Build Event Protocol (BES) streaming endpoint. Null when build event ingestion is not enabled for the tenant.",
				Computed:    true,
			},
			"build_event_results_url": schema.StringAttribute{
				Description: "Build Event Service results base URL. Null when build event ingestion is not enabled for the tenant.",
				Computed:    true,
			},
		},
	}
}

func (e *bazelStorageClusterEphemeralResource) Configure(ctx context.Context, req ephemeral.ConfigureRequest, resp *ephemeral.ConfigureResponse) {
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

func (e *bazelStorageClusterEphemeralResource) Open(ctx context.Context, req ephemeral.OpenRequest, resp *ephemeral.OpenResponse) {
	var data BazelStorageClusterEphemeralModel
	diags := req.Config.Get(ctx, &data)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Deferral check: if any input is unknown, defer if allowed or return an error before any RPC.
	if data.Key.IsUnknown() || data.AuthMode.IsUnknown() || data.AccessMode.IsUnknown() || data.EnableRemoteAssetAPI.IsUnknown() {
		if req.ClientCapabilities.DeferralAllowed {
			resp.Deferred = &ephemeral.Deferred{
				Reason: ephemeral.DeferredReasonEphemeralResourceConfigUnknown,
			}
			return
		}
		resp.Diagnostics.AddError(
			"Unknown Ephemeral Resource Configuration",
			"Configuration contains unknown values and cannot be resolved.",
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

	pbReq := &bazelv1beta.EnsureStorageClusterRequest{}
	if !data.Key.IsNull() && !data.Key.IsUnknown() {
		pbReq.Key = data.Key.ValueString()
	}
	if !data.AuthMode.IsNull() && !data.AuthMode.IsUnknown() {
		rawAuthMode := data.AuthMode.ValueString()
		val, ok := bazelv1beta.BazelExecutionAuthMode_value[rawAuthMode]
		if !ok {
			tfutil.AddAttributeErrorf(
				&resp.Diagnostics,
				path.Root("auth_mode"),
				"Invalid Execution Auth Mode",
				"Attribute auth_mode %q is not a supported BazelExecutionAuthMode.",
				rawAuthMode,
			)
			return
		}
		pbReq.AuthMode = bazelv1beta.BazelExecutionAuthMode(val)
	}
	if !data.AccessMode.IsNull() && !data.AccessMode.IsUnknown() {
		rawAccessMode := data.AccessMode.ValueString()
		val, ok := bazelv1beta.BazelStorageAccessMode_value[rawAccessMode]
		if !ok {
			tfutil.AddAttributeErrorf(
				&resp.Diagnostics,
				path.Root("access_mode"),
				"Invalid Storage Access Mode",
				"Attribute access_mode %q is not a supported BazelStorageAccessMode.",
				rawAccessMode,
			)
			return
		}
		pbReq.AccessMode = bazelv1beta.BazelStorageAccessMode(val)
	}
	if !data.EnableRemoteAssetAPI.IsNull() && !data.EnableRemoteAssetAPI.IsUnknown() {
		pbReq.EnableRemoteAssetApi = data.EnableRemoteAssetAPI.ValueBool()
	}

	storageResp, err := e.client.EnsureStorageCluster(ctx, pbReq)
	if err != nil {
		client.HandleGRPCError(ctx, err, &resp.Diagnostics, "open", "namespace_bazel_storage_cluster")
		return
	}
	if storageResp == nil || strings.TrimSpace(storageResp.GetStorageEndpoint()) == "" {
		resp.Diagnostics.AddError(
			"Empty API Response",
			"EnsureStorageCluster returned an empty response without a storage endpoint.",
		)
		return
	}

	data.StorageEndpoint = stringOrNull(storageResp.GetStorageEndpoint())
	data.RemoteAssetEndpoint = stringOrNull(storageResp.GetRemoteAssetEndpoint())
	data.RecommendedBazelRemoteUploadLocalResult = types.BoolValue(storageResp.GetRecommendedBazelRemoteUploadLocalResults())
	data.BuildEventEndpoint = stringOrNull(storageResp.GetBuildEventEndpoint())
	data.BuildEventResultsURL = stringOrNull(storageResp.GetBuildEventResultsUrl())

	diags = resp.Result.Set(ctx, &data)
	resp.Diagnostics.Append(diags...)
}
