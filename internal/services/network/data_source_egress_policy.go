package network

import (
	"context"
	"fmt"
	"strings"

	networkv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/network/v1beta"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/bsuv/terraform-provider-namespace/internal/client"
	"github.com/bsuv/terraform-provider-namespace/internal/tfutil"
)

var (
	_ datasource.DataSource              = &egressPolicyDataSource{}
	_ datasource.DataSourceWithConfigure = &egressPolicyDataSource{}
)

// NewEgressPolicyDataSource creates a new singular egress policy data source instance.
func NewEgressPolicyDataSource() datasource.DataSource {
	return &egressPolicyDataSource{}
}

type egressPolicyDataSource struct {
	client ServiceClient
}

// EgressPolicyDataSourceModel defines the Terraform state model for namespace_egress_policy.
type EgressPolicyDataSourceModel struct {
	ID          types.String           `tfsdk:"id"`
	Tag         types.String           `tfsdk:"tag"`
	Description types.String           `tfsdk:"description"`
	Revision    types.Int64            `tfsdk:"revision"`
	Spec        *EgressPolicySpecModel `tfsdk:"spec"`
}

// EgressPolicySpecModel represents the specification of an egress policy.
type EgressPolicySpecModel struct {
	Mode                 types.String            `tfsdk:"mode"`
	DeepPacketInspection types.Bool              `tfsdk:"deep_packet_inspection"`
	AdditionalRulesets   []types.String          `tfsdk:"additional_rulesets"`
	Rules                []EgressPolicyRuleModel `tfsdk:"rules"`
}

// EgressPolicyRuleModel represents a single ordered rule in an egress policy spec.
type EgressPolicyRuleModel struct {
	Op      types.String                 `tfsdk:"op"`
	Matcher *EgressPolicyMatcherModel    `tfsdk:"matcher"`
	Allow   types.Bool                   `tfsdk:"allow"`
	Proxy   *EgressPolicyProxyOptsModel  `tfsdk:"proxy"`
	Inject  *EgressPolicyInjectOptsModel `tfsdk:"inject"`
}

// EgressPolicyMatcherModel represents connection matching criteria on an egress rule.
type EgressPolicyMatcherModel struct {
	MatchDomains []types.String `tfsdk:"match_domains"`
}

// EgressPolicyProxyOptsModel represents upstream proxy routing options on a PROXY rule.
type EgressPolicyProxyOptsModel struct {
	ViaDomain types.String `tfsdk:"via_domain"`
}

// EgressPolicyInjectOptsModel represents HTTP header injection options on an INJECT rule.
type EgressPolicyInjectOptsModel struct {
	HeaderName       types.String                         `tfsdk:"header_name"`
	FromSecretID     types.String                         `tfsdk:"from_secret_id"`
	Value            types.String                         `tfsdk:"value"`
	FromEndpoint     *EgressPolicyInjectFromEndpointModel `tfsdk:"from_endpoint"`
	ResolutionPolicy types.String                         `tfsdk:"resolution_policy"`
}

// EgressPolicyInjectFromEndpointModel represents HTTP GET endpoint configuration for header injection.
type EgressPolicyInjectFromEndpointModel struct {
	URL     types.String                  `tfsdk:"url"`
	Headers []EgressPolicyHTTPHeaderModel `tfsdk:"headers"`
}

// EgressPolicyHTTPHeaderModel represents an HTTP header sent when querying an injection endpoint.
type EgressPolicyHTTPHeaderModel struct {
	Name      types.String                      `tfsdk:"name"`
	Value     types.String                      `tfsdk:"value"`
	ValueFrom *EgressPolicyResolvableValueModel `tfsdk:"value_from"`
}

// EgressPolicyResolvableValueModel represents a static or Vault secret-backed header value source.
type EgressPolicyResolvableValueModel struct {
	Static       types.String `tfsdk:"static"`
	FromSecretID types.String `tfsdk:"from_secret_id"`
}

func (d *egressPolicyDataSource) Metadata(ctx context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = "namespace_egress_policy"
}

func (d *egressPolicyDataSource) Schema(ctx context.Context, req datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Reads a single Namespace Cloud workspace network egress policy by tag.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description: "Identifier for the egress policy in Terraform state, matching `tag`.",
				Computed:    true,
			},
			"tag": schema.StringAttribute{
				Description: "Workspace-unique tag of the egress policy to query.",
				Required:    true,
				Validators: []validator.String{
					tfutil.NonEmptyString(),
				},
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
	}
}

func egressPolicySpecSchema() schema.SingleNestedAttribute {
	return schema.SingleNestedAttribute{
		Description: "Egress policy enforcement mode, rulesets, and ordered rules.",
		Computed:    true,
		Attributes: map[string]schema.Attribute{
			"mode": schema.StringAttribute{
				Description: "Policy enforcement mode (`MODE_UNKNOWN`, `DISABLED`, `ALLOW_ALL`, `ADVISORY`, `BLOCK`).",
				Computed:    true,
			},
			"deep_packet_inspection": schema.BoolAttribute{
				Description: "Whether HTTP and HTTPS interception is enabled for `PROXY` and `INJECT` rules.",
				Computed:    true,
			},
			"additional_rulesets": schema.ListAttribute{
				Description: "Tags of Namespace-managed egress rulesets appended to `rules`.",
				ElementType: types.StringType,
				Computed:    true,
			},
			"rules": schema.ListNestedAttribute{
				Description: "Ordered list of egress rules applied to outbound connections.",
				Computed:    true,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"op": schema.StringAttribute{
							Description: "Rule operation (`RULE_OP_UNKNOWN`, `ALLOW`, `PROXY`, `INJECT`).",
							Computed:    true,
						},
						"matcher": schema.SingleNestedAttribute{
							Description: "Connection matching criteria for this rule.",
							Computed:    true,
							Attributes: map[string]schema.Attribute{
								"match_domains": schema.ListAttribute{
									Description: "Domain patterns matched by this rule.",
									ElementType: types.StringType,
									Computed:    true,
								},
							},
						},
						"allow": schema.BoolAttribute{
							Description: "Whether allow rule options (`AllowOpts`) are set on this rule.",
							Computed:    true,
						},
						"proxy": schema.SingleNestedAttribute{
							Description: "Proxy routing options when `op` is `PROXY`.",
							Computed:    true,
							Attributes: map[string]schema.Attribute{
								"via_domain": schema.StringAttribute{
									Description: "Upstream proxy domain to route matching connections through.",
									Computed:    true,
								},
							},
						},
						"inject": schema.SingleNestedAttribute{
							Description: "HTTP header injection options when `op` is `INJECT`.",
							Computed:    true,
							Attributes: map[string]schema.Attribute{
								"header_name": schema.StringAttribute{
									Description: "Name of the HTTP header to inject.",
									Computed:    true,
								},
								"from_secret_id": schema.StringAttribute{
									Description: "Namespace Vault secret ID supplying the header value.",
									Computed:    true,
									Sensitive:   false,
								},
								"value": schema.StringAttribute{
									Description: "Plaintext header value, if configured directly.",
									Computed:    true,
									Sensitive:   true,
								},
								"from_endpoint": schema.SingleNestedAttribute{
									Description: "HTTP GET endpoint configuration for fetching the injected header value.",
									Computed:    true,
									Attributes: map[string]schema.Attribute{
										"url": schema.StringAttribute{
											Description: "HTTP endpoint URL queried with GET to resolve the injected value.",
											Computed:    true,
										},
										"headers": schema.ListNestedAttribute{
											Description: "Additional HTTP headers sent when querying `url`.",
											Computed:    true,
											NestedObject: schema.NestedAttributeObject{
												Attributes: map[string]schema.Attribute{
													"name": schema.StringAttribute{
														Description: "Header name.",
														Computed:    true,
													},
													"value": schema.StringAttribute{
														Description: "Plaintext header value, if configured directly.",
														Computed:    true,
														Sensitive:   true,
													},
													"value_from": schema.SingleNestedAttribute{
														Description: "Resolvable header value source.",
														Computed:    true,
														Attributes: map[string]schema.Attribute{
															"static": schema.StringAttribute{
																Description: "Static literal header value.",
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
								"resolution_policy": schema.StringAttribute{
									Description: "Value caching/refresh policy (`RESOLUTION_POLICY_UNKNOWN`, `RESOLUTION_POLICY_ONCE`, `RESOLUTION_POLICY_WHEN_STALE`).",
									Computed:    true,
								},
							},
						},
					},
				},
			},
		},
	}
}

func (d *egressPolicyDataSource) Configure(ctx context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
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

func (d *egressPolicyDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config EgressPolicyDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if config.Tag.IsUnknown() {
		if tfutil.DeferDataSourceReadIfUnknown(req, resp, "tag") {
			return
		}
	}

	if d.client == nil {
		resp.Diagnostics.AddError("Unconfigured Data Source", "The egress policy data source has not been configured with a Namespace API client.")
		return
	}

	tag := config.Tag.ValueString()
	if strings.TrimSpace(tag) == "" {
		resp.Diagnostics.AddError("Missing Required Attribute", "Attribute 'tag' must be a non-empty string.")
		return
	}

	rpcResp, err := d.client.GetEgressPolicy(ctx, &networkv1beta.GetEgressPolicyRequest{Tag: tag})
	if err != nil {
		if client.IsNotFound(err) {
			tfutil.AddErrorf(&resp.Diagnostics, "Egress Policy Not Found", "No egress policy found with tag %q.", tag)
			return
		}
		client.HandleGRPCError(ctx, err, &resp.Diagnostics, "read", "namespace_egress_policy")
		return
	}

	policy := rpcResp.GetPolicy()
	if policy == nil {
		tfutil.AddErrorf(&resp.Diagnostics, "Egress Policy Not Found", "No egress policy returned for tag %q.", tag)
		return
	}

	resolvedTag := policy.GetTag()
	if resolvedTag == "" {
		resolvedTag = tag
	}

	state := EgressPolicyDataSourceModel{
		ID:          types.StringValue(resolvedTag),
		Tag:         types.StringValue(resolvedTag),
		Description: stringOrNull(policy.GetDescription()),
		Revision:    types.Int64Value(rpcResp.GetRevision()),
		Spec:        flattenEgressPolicySpec(policy.GetSpec()),
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func flattenEgressPolicySpec(spec *networkv1beta.EgressPolicySpec) *EgressPolicySpecModel {
	if spec == nil {
		return nil
	}

	rawRules := spec.GetRules()
	rules := make([]EgressPolicyRuleModel, 0, len(rawRules))
	for _, r := range rawRules {
		if r == nil {
			continue
		}

		var matcher *EgressPolicyMatcherModel
		if m := r.GetMatcher(); m != nil {
			matcher = &EgressPolicyMatcherModel{
				MatchDomains: stringSliceToTF(m.GetMatchDomains()),
			}
		}

		var proxy *EgressPolicyProxyOptsModel
		if p := r.GetProxy(); p != nil {
			proxy = &EgressPolicyProxyOptsModel{
				ViaDomain: stringOrNull(p.GetViaDomain()),
			}
		}

		var inject *EgressPolicyInjectOptsModel
		if inj := r.GetInject(); inj != nil {
			var fromEP *EgressPolicyInjectFromEndpointModel
			if ep := inj.GetFromEndpoint(); ep != nil {
				rawHdrs := ep.GetHeaders()
				hdrs := make([]EgressPolicyHTTPHeaderModel, 0, len(rawHdrs))
				for _, h := range rawHdrs {
					if h == nil {
						continue
					}
					var vf *EgressPolicyResolvableValueModel
					if pbVF := h.GetValueFrom(); pbVF != nil {
						vf = &EgressPolicyResolvableValueModel{
							Static:       stringOrNull(pbVF.GetStatic()),
							FromSecretID: stringOrNull(pbVF.GetFromSecretId()),
						}
					}
					hdrs = append(hdrs, EgressPolicyHTTPHeaderModel{
						Name:      types.StringValue(h.GetName()),
						Value:     stringOrNull(h.GetValue()),
						ValueFrom: vf,
					})
				}
				fromEP = &EgressPolicyInjectFromEndpointModel{
					URL:     types.StringValue(ep.GetUrl()),
					Headers: hdrs,
				}
			}
			inject = &EgressPolicyInjectOptsModel{
				HeaderName:       types.StringValue(inj.GetHeaderName()),
				FromSecretID:     stringOrNull(inj.GetFromSecretId()),
				Value:            stringOrNull(inj.GetValue()),
				FromEndpoint:     fromEP,
				ResolutionPolicy: types.StringValue(inj.GetResolutionPolicy().String()),
			}
		}

		rules = append(rules, EgressPolicyRuleModel{
			Op:      types.StringValue(r.GetOp().String()),
			Matcher: matcher,
			Allow:   types.BoolValue(r.GetAllow() != nil),
			Proxy:   proxy,
			Inject:  inject,
		})
	}

	return &EgressPolicySpecModel{
		Mode:                 types.StringValue(spec.GetMode().String()),
		DeepPacketInspection: types.BoolValue(spec.GetDeepPacketInspection()),
		AdditionalRulesets:   stringSliceToTF(spec.GetAdditionalRulesets()),
		Rules:                rules,
	}
}

func stringOrNull(s string) types.String {
	if s == "" {
		return types.StringNull()
	}
	return types.StringValue(s)
}

func stringSliceToTF(vals []string) []types.String {
	out := make([]types.String, 0, len(vals))
	for _, v := range vals {
		out = append(out, types.StringValue(v))
	}
	return out
}
