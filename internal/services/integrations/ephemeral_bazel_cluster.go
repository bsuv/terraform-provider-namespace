package integrations

import (
	"context"
	"fmt"
	"strings"

	bazelv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/integrations/bazel/v1beta"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral/schema"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/bsuv/terraform-provider-namespace/internal/client"
	"github.com/bsuv/terraform-provider-namespace/internal/tfutil"
)

var (
	_ ephemeral.EphemeralResource              = &bazelClusterEphemeralResource{}
	_ ephemeral.EphemeralResourceWithConfigure = &bazelClusterEphemeralResource{}
)

// NewBazelClusterEphemeralResource creates an ephemeral resource for namespace_bazel_cluster.
func NewBazelClusterEphemeralResource() ephemeral.EphemeralResource {
	return &bazelClusterEphemeralResource{}
}

// NewBazelClusterEphemeralResourceWithClient creates an ephemeral resource with a specified ServiceClient (for testing).
func NewBazelClusterEphemeralResourceWithClient(cli ServiceClient) ephemeral.EphemeralResource {
	return &bazelClusterEphemeralResource{client: cli}
}

type bazelClusterEphemeralResource struct {
	client ServiceClient
}

// BazelClusterEphemeralModel defines the configuration and result attributes for namespace_bazel_cluster.
type BazelClusterEphemeralModel struct {
	Key                                   types.String `tfsdk:"key"`
	AuthMode                              types.String `tfsdk:"auth_mode"`
	EnableRemoteAssetAPI                  types.Bool   `tfsdk:"enable_remote_asset_api"`
	SchedulerEndpoint                     types.String `tfsdk:"scheduler_endpoint"`
	StorageEndpoint                       types.String `tfsdk:"storage_endpoint"`
	RecommendedBazelJobs                  types.Int64  `tfsdk:"recommended_bazel_jobs"`
	RecommendedBazelRemoteTimeoutSeconds  types.Int64  `tfsdk:"recommended_bazel_remote_timeout_seconds"`
	RecommendedBazelRemoteLocalFallback   types.Bool   `tfsdk:"recommended_bazel_remote_local_fallback"`
	RecommendedBazelRemoteDownloadOutputs types.String `tfsdk:"recommended_bazel_remote_download_outputs"`
	BuildEventEndpoint                    types.String `tfsdk:"build_event_endpoint"`
	CredentialHelperDomains               types.List   `tfsdk:"credential_helper_domains"`
	RemoteAssetEndpoint                   types.String `tfsdk:"remote_asset_endpoint"`
	BuildEventResultsURL                  types.String `tfsdk:"build_event_results_url"`
}

func (e *bazelClusterEphemeralResource) Metadata(ctx context.Context, req ephemeral.MetadataRequest, resp *ephemeral.MetadataResponse) {
	resp.TypeName = "namespace_bazel_cluster"
}

func (e *bazelClusterEphemeralResource) Schema(ctx context.Context, req ephemeral.SchemaRequest, resp *ephemeral.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Ensures a Bazel remote execution and storage cluster and obtains endpoints and recommended Bazel flags. Warning: Opening this ephemeral resource invokes an Ensure RPC that may create or reuse durable server-side cluster infrastructure. Terraform does not manage the lifecycle of the underlying cluster and will not delete it when destroyed.",
		Attributes: map[string]schema.Attribute{
			"key": schema.StringAttribute{
				Description: "Optional cluster key (RFC 1123 DNS subdomain segment). Defaults to 'default' on the server when omitted.",
				Optional:    true,
				Validators:  bazelKeyValidators(),
			},
			"auth_mode": schema.StringAttribute{
				Description: "Authentication mode expected by the cluster endpoints (`BAZEL_EXECUTION_AUTH_MODE_UNSPECIFIED`, `BAZEL_EXECUTION_AUTH_MODE_MTLS`, `BAZEL_EXECUTION_AUTH_MODE_STATIC`). Defaults to mTLS when unset.",
				Optional:    true,
				Validators: []validator.String{
					bazelExecutionAuthModeValidator(),
				},
			},
			"enable_remote_asset_api": schema.BoolAttribute{
				Description: "Enable Remote Asset API support and return `remote_asset_endpoint`.",
				Optional:    true,
			},
			"scheduler_endpoint": schema.StringAttribute{
				Description: "Remote execution scheduler gRPC endpoint. Null for storage-only access.",
				Computed:    true,
			},
			"storage_endpoint": schema.StringAttribute{
				Description: "Remote storage instance gRPC endpoint.",
				Computed:    true,
			},
			"recommended_bazel_jobs": schema.Int64Attribute{
				Description: "Recommended value for Bazel `--jobs`.",
				Computed:    true,
			},
			"recommended_bazel_remote_timeout_seconds": schema.Int64Attribute{
				Description: "Recommended value for Bazel `--remote_timeout` in seconds.",
				Computed:    true,
			},
			"recommended_bazel_remote_local_fallback": schema.BoolAttribute{
				Description: "Recommended value for Bazel `--remote_local_fallback`.",
				Computed:    true,
			},
			"recommended_bazel_remote_download_outputs": schema.StringAttribute{
				Description: "Recommended value for Bazel `--remote_download_outputs`.",
				Computed:    true,
			},
			"build_event_endpoint": schema.StringAttribute{
				Description: "Build Event Protocol (BES) streaming endpoint. Null when build event ingestion is not enabled for the tenant.",
				Computed:    true,
			},
			"credential_helper_domains": schema.ListAttribute{
				Description: "Domains supported by the credential helper. Null when empty (for example, when build event ingestion is not enabled for the tenant).",
				ElementType: types.StringType,
				Computed:    true,
			},
			"remote_asset_endpoint": schema.StringAttribute{
				Description: "Remote Asset API endpoint. Only set when `enable_remote_asset_api` is true; otherwise null.",
				Computed:    true,
			},
			"build_event_results_url": schema.StringAttribute{
				Description: "Build Event Service results base URL. Null when build event ingestion is not enabled for the tenant.",
				Computed:    true,
			},
		},
	}
}

func (e *bazelClusterEphemeralResource) Configure(ctx context.Context, req ephemeral.ConfigureRequest, resp *ephemeral.ConfigureResponse) {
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

func (e *bazelClusterEphemeralResource) Open(ctx context.Context, req ephemeral.OpenRequest, resp *ephemeral.OpenResponse) {
	var data BazelClusterEphemeralModel
	diags := req.Config.Get(ctx, &data)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Deferral check: if any input is unknown, defer if allowed or return an error before any RPC.
	if data.Key.IsUnknown() || data.AuthMode.IsUnknown() || data.EnableRemoteAssetAPI.IsUnknown() {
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

	pbReq := &bazelv1beta.EnsureClusterRequest{}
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
	if !data.EnableRemoteAssetAPI.IsNull() && !data.EnableRemoteAssetAPI.IsUnknown() {
		pbReq.EnableRemoteAssetApi = data.EnableRemoteAssetAPI.ValueBool()
	}

	clusterResp, err := e.client.EnsureCluster(ctx, pbReq)
	if err != nil {
		client.HandleGRPCError(ctx, err, &resp.Diagnostics, "open", "namespace_bazel_cluster")
		return
	}
	if clusterResp == nil || strings.TrimSpace(clusterResp.GetStorageEndpoint()) == "" {
		resp.Diagnostics.AddError(
			"Empty API Response",
			"EnsureCluster returned an empty response without a storage endpoint.",
		)
		return
	}

	data.SchedulerEndpoint = stringOrNull(clusterResp.GetSchedulerEndpoint())
	data.StorageEndpoint = stringOrNull(clusterResp.GetStorageEndpoint())
	data.RecommendedBazelJobs = types.Int64Value(int64(clusterResp.GetRecommendedBazelJobs()))
	data.RecommendedBazelRemoteTimeoutSeconds = types.Int64Value(int64(clusterResp.GetRecommendedBazelRemoteTimeoutSeconds()))
	data.RecommendedBazelRemoteLocalFallback = types.BoolValue(clusterResp.GetRecommendedBazelRemoteLocalFallback())
	data.RecommendedBazelRemoteDownloadOutputs = stringOrNull(clusterResp.GetRecommendedBazelRemoteDownloadOutputs())
	data.BuildEventEndpoint = stringOrNull(clusterResp.GetBuildEventEndpoint())
	data.RemoteAssetEndpoint = stringOrNull(clusterResp.GetRemoteAssetEndpoint())
	data.BuildEventResultsURL = stringOrNull(clusterResp.GetBuildEventResultsUrl())

	if domains := clusterResp.GetCredentialHelperDomains(); len(domains) > 0 {
		domainsList, d := types.ListValueFrom(ctx, types.StringType, domains)
		resp.Diagnostics.Append(d...)
		if resp.Diagnostics.HasError() {
			return
		}
		data.CredentialHelperDomains = domainsList
	} else {
		data.CredentialHelperDomains = types.ListNull(types.StringType)
	}

	diags = resp.Result.Set(ctx, &data)
	resp.Diagnostics.Append(diags...)
}
