package integrations_test

import (
	"context"
	"math"
	"strings"
	"sync/atomic"
	"testing"

	bazelv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/integrations/bazel/v1beta"
	gradlev1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/integrations/gradle/v1beta"
	httpcachev1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/integrations/httpcache/v1beta"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral/schema"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/bsuv/terraform-provider-namespace/internal/services/integrations"
	"github.com/bsuv/terraform-provider-namespace/internal/testutil"
)

type stubBazelServiceClient struct {
	ensureBazelCacheFunc     func(ctx context.Context, req *bazelv1beta.EnsureBazelCacheRequest) (*bazelv1beta.EnsureBazelCacheResponse, error)
	ensureClusterFunc        func(ctx context.Context, req *bazelv1beta.EnsureClusterRequest) (*bazelv1beta.EnsureClusterResponse, error)
	ensureStorageClusterFunc func(ctx context.Context, req *bazelv1beta.EnsureStorageClusterRequest) (*bazelv1beta.EnsureStorageClusterResponse, error)
	ensureGradleCacheFunc    func(ctx context.Context, req *gradlev1beta.EnsureGradleCacheRequest) (*gradlev1beta.EnsureGradleCacheResponse, error)
	ensureHttpCacheFunc      func(ctx context.Context, req *httpcachev1beta.EnsureHttpCacheRequest) (*httpcachev1beta.EnsureHttpCacheResponse, error)
}

func (s *stubBazelServiceClient) EnsureBazelCache(ctx context.Context, req *bazelv1beta.EnsureBazelCacheRequest) (*bazelv1beta.EnsureBazelCacheResponse, error) {
	if s.ensureBazelCacheFunc == nil {
		return nil, status.Error(codes.Unimplemented, "not implemented")
	}
	return s.ensureBazelCacheFunc(ctx, req)
}

func (s *stubBazelServiceClient) EnsureCluster(ctx context.Context, req *bazelv1beta.EnsureClusterRequest) (*bazelv1beta.EnsureClusterResponse, error) {
	if s.ensureClusterFunc == nil {
		return nil, status.Error(codes.Unimplemented, "not implemented")
	}
	return s.ensureClusterFunc(ctx, req)
}

func (s *stubBazelServiceClient) EnsureStorageCluster(ctx context.Context, req *bazelv1beta.EnsureStorageClusterRequest) (*bazelv1beta.EnsureStorageClusterResponse, error) {
	if s.ensureStorageClusterFunc == nil {
		return nil, status.Error(codes.Unimplemented, "not implemented")
	}
	return s.ensureStorageClusterFunc(ctx, req)
}

func (s *stubBazelServiceClient) EnsureGradleCache(ctx context.Context, req *gradlev1beta.EnsureGradleCacheRequest) (*gradlev1beta.EnsureGradleCacheResponse, error) {
	if s.ensureGradleCacheFunc == nil {
		return nil, status.Error(codes.Unimplemented, "not implemented")
	}
	return s.ensureGradleCacheFunc(ctx, req)
}

func (s *stubBazelServiceClient) EnsureHttpCache(ctx context.Context, req *httpcachev1beta.EnsureHttpCacheRequest) (*httpcachev1beta.EnsureHttpCacheResponse, error) {
	if s.ensureHttpCacheFunc == nil {
		return nil, status.Error(codes.Unimplemented, "not implemented")
	}
	return s.ensureHttpCacheFunc(ctx, req)
}

func setupTestBazelClusterEphemeralResource(t *testing.T, srv *testutil.MockServer) (ephemeral.EphemeralResource, ephemeral.SchemaResponse) {
	t.Helper()
	cl := testutil.NewTestClient(t, srv)
	r := integrations.NewBazelClusterEphemeralResource()

	ctx := context.Background()
	var schemaResp ephemeral.SchemaResponse
	r.Schema(ctx, ephemeral.SchemaRequest{}, &schemaResp)
	if schemaResp.Diagnostics.HasError() {
		t.Fatalf("unexpected schema diagnostics: %v", schemaResp.Diagnostics)
	}

	var confResp ephemeral.ConfigureResponse
	if confR, ok := r.(ephemeral.EphemeralResourceWithConfigure); ok {
		confR.Configure(ctx, ephemeral.ConfigureRequest{
			ProviderData: cl,
		}, &confResp)
		if confResp.Diagnostics.HasError() {
			t.Fatalf("unexpected configure diagnostics: %v", confResp.Diagnostics)
		}
	}

	return r, schemaResp
}

func nullBazelClusterModel() integrations.BazelClusterEphemeralModel {
	return integrations.BazelClusterEphemeralModel{
		Key:                                   types.StringNull(),
		AuthMode:                              types.StringNull(),
		EnableRemoteAssetAPI:                  types.BoolNull(),
		SchedulerEndpoint:                     types.StringNull(),
		StorageEndpoint:                       types.StringNull(),
		RecommendedBazelJobs:                  types.Int64Null(),
		RecommendedBazelRemoteTimeoutSeconds:  types.Int64Null(),
		RecommendedBazelRemoteLocalFallback:   types.BoolNull(),
		RecommendedBazelRemoteDownloadOutputs: types.StringNull(),
		BuildEventEndpoint:                    types.StringNull(),
		CredentialHelperDomains:               types.ListNull(types.StringType),
		RemoteAssetEndpoint:                   types.StringNull(),
		BuildEventResultsURL:                  types.StringNull(),
	}
}

func openBazelCluster(t *testing.T, ctx context.Context, r ephemeral.EphemeralResource, s schema.Schema, model integrations.BazelClusterEphemeralModel, deferralAllowed bool) ephemeral.OpenResponse {
	t.Helper()
	stateVal := tfsdk.State{Schema: s}
	if diags := stateVal.Set(ctx, &model); diags.HasError() {
		t.Fatalf("failed to prepare config: %v", diags)
	}

	openReq := ephemeral.OpenRequest{
		Config: tfsdk.Config{
			Schema: s,
			Raw:    stateVal.Raw,
		},
		ClientCapabilities: ephemeral.OpenClientCapabilities{
			DeferralAllowed: deferralAllowed,
		},
	}
	openResp := ephemeral.OpenResponse{
		Result: tfsdk.EphemeralResultData{
			Schema: s,
		},
	}
	r.Open(ctx, openReq, &openResp)
	return openResp
}

func TestBazelClusterEphemeralResource_SchemaAndValidators(t *testing.T) {
	ctx := context.Background()
	r := integrations.NewBazelClusterEphemeralResource()

	var metaResp ephemeral.MetadataResponse
	r.Metadata(ctx, ephemeral.MetadataRequest{}, &metaResp)
	if metaResp.TypeName != "namespace_bazel_cluster" {
		t.Fatalf("expected type name 'namespace_bazel_cluster', got %q", metaResp.TypeName)
	}

	var schemaResp ephemeral.SchemaResponse
	r.Schema(ctx, ephemeral.SchemaRequest{}, &schemaResp)
	if schemaResp.Diagnostics.HasError() {
		t.Fatalf("unexpected schema errors: %v", schemaResp.Diagnostics)
	}

	if !strings.Contains(schemaResp.Schema.Description, "Warning: Opening this ephemeral resource invokes an Ensure RPC") {
		t.Errorf("expected Schema.Description to contain mutating ensure side-effect warning")
	}

	attrs := schemaResp.Schema.Attributes
	expectedAttrs := []string{
		"key", "auth_mode", "enable_remote_asset_api",
		"scheduler_endpoint", "storage_endpoint", "recommended_bazel_jobs",
		"recommended_bazel_remote_timeout_seconds", "recommended_bazel_remote_local_fallback",
		"recommended_bazel_remote_download_outputs", "build_event_endpoint",
		"credential_helper_domains", "remote_asset_endpoint", "build_event_results_url",
	}
	if len(attrs) != len(expectedAttrs) {
		t.Errorf("expected %d attributes, got %d", len(expectedAttrs), len(attrs))
	}
	for _, name := range expectedAttrs {
		a, ok := attrs[name]
		if !ok {
			t.Errorf("missing expected attribute %q", name)
			continue
		}
		if a.IsSensitive() {
			t.Errorf("expected attribute %q not to be Sensitive", name)
		}
	}

	for _, inputName := range []string{"key", "auth_mode", "enable_remote_asset_api"} {
		if !attrs[inputName].IsOptional() || attrs[inputName].IsRequired() {
			t.Errorf("expected input attribute %q to be Optional and not Required", inputName)
		}
	}
	for _, outputName := range expectedAttrs[3:] {
		if !attrs[outputName].IsComputed() || attrs[outputName].IsOptional() || attrs[outputName].IsRequired() {
			t.Errorf("expected output attribute %q to be Computed-only", outputName)
		}
	}

	// Validate key DNS subdomain segment boundaries
	keyAttr := attrs["key"].(schema.StringAttribute)
	keyCases := []struct {
		name  string
		val   types.String
		valid bool
	}{
		{"null", types.StringNull(), true},
		{"unknown", types.StringUnknown(), true},
		{"single_char_a", types.StringValue("a"), true},
		{"single_digit_0", types.StringValue("0"), true},
		{"ci_1", types.StringValue("ci-1"), true},
		{"63_chars", types.StringValue(strings.Repeat("a", 63)), true},
		{"empty_string", types.StringValue(""), false},
		{"whitespace", types.StringValue("   "), false},
		{"leading_hyphen", types.StringValue("-a"), false},
		{"trailing_hyphen", types.StringValue("a-"), false},
		{"uppercase", types.StringValue("A"), false},
		{"dot_segment", types.StringValue("a.b"), false},
		{"underscore", types.StringValue("a_b"), false},
		{"64_chars", types.StringValue(strings.Repeat("a", 64)), false},
	}
	for _, tc := range keyCases {
		t.Run("key_"+tc.name, func(t *testing.T) {
			req := validator.StringRequest{
				Path:        path.Root("key"),
				ConfigValue: tc.val,
			}
			var resp validator.StringResponse
			for _, v := range keyAttr.Validators {
				v.ValidateString(ctx, req, &resp)
			}
			if tc.valid && resp.Diagnostics.HasError() {
				t.Errorf("expected key %v to be valid, got: %v", tc.val, resp.Diagnostics)
			}
			if !tc.valid && !resp.Diagnostics.HasError() {
				t.Errorf("expected key %v to be rejected", tc.val)
			}
		})
	}

	// Validate auth_mode OneOf
	authAttr := attrs["auth_mode"].(schema.StringAttribute)
	authCases := []struct {
		name  string
		val   types.String
		valid bool
	}{
		{"null", types.StringNull(), true},
		{"unknown", types.StringUnknown(), true},
		{"unspecified", types.StringValue("BAZEL_EXECUTION_AUTH_MODE_UNSPECIFIED"), true},
		{"mtls", types.StringValue("BAZEL_EXECUTION_AUTH_MODE_MTLS"), true},
		{"static", types.StringValue("BAZEL_EXECUTION_AUTH_MODE_STATIC"), true},
		{"invalid", types.StringValue("MTLS"), false},
		{"empty", types.StringValue(""), false},
	}
	for _, tc := range authCases {
		t.Run("auth_mode_"+tc.name, func(t *testing.T) {
			req := validator.StringRequest{
				Path:        path.Root("auth_mode"),
				ConfigValue: tc.val,
			}
			var resp validator.StringResponse
			for _, v := range authAttr.Validators {
				v.ValidateString(ctx, req, &resp)
			}
			if tc.valid && resp.Diagnostics.HasError() {
				t.Errorf("expected auth_mode %v to be valid, got: %v", tc.val, resp.Diagnostics)
			}
			if !tc.valid && !resp.Diagnostics.HasError() {
				t.Errorf("expected auth_mode %v to be rejected", tc.val)
			}
		})
	}
}

func TestBazelClusterEphemeralResource_Configure_InvalidType(t *testing.T) {
	ctx := context.Background()
	r := integrations.NewBazelClusterEphemeralResource()

	confR, ok := r.(ephemeral.EphemeralResourceWithConfigure)
	if !ok {
		t.Fatalf("expected EphemeralResourceWithConfigure")
	}

	var confResp ephemeral.ConfigureResponse
	confR.Configure(ctx, ephemeral.ConfigureRequest{
		ProviderData: "invalid-type",
	}, &confResp)

	if !confResp.Diagnostics.HasError() {
		t.Fatalf("expected error on invalid configure provider data")
	}
}

func TestBazelClusterEphemeralResource_Open_UnconfiguredClient(t *testing.T) {
	ctx := context.Background()
	r := integrations.NewBazelClusterEphemeralResource()
	var schemaResp ephemeral.SchemaResponse
	r.Schema(ctx, ephemeral.SchemaRequest{}, &schemaResp)

	input := nullBazelClusterModel()
	input.Key = types.StringValue("ci")

	openResp := openBazelCluster(t, ctx, r, schemaResp.Schema, input, false)
	if !openResp.Diagnostics.HasError() {
		t.Fatalf("expected error for unconfigured client")
	}
}

func TestBazelClusterEphemeralResource_Open_Success_AllFieldsAndMaxUint32(t *testing.T) {
	srv := testutil.NewMockServer()
	srv.Bazel.EnsureClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureClusterRequest) (*bazelv1beta.EnsureClusterResponse, error) {
		if req.GetKey() != "ci-cluster-1" {
			t.Errorf("expected Key 'ci-cluster-1', got %q", req.GetKey())
		}
		if req.GetAuthMode() != bazelv1beta.BazelExecutionAuthMode_BAZEL_EXECUTION_AUTH_MODE_STATIC {
			t.Errorf("expected AuthMode STATIC, got %v", req.GetAuthMode())
		}
		if !req.GetEnableRemoteAssetApi() {
			t.Errorf("expected EnableRemoteAssetApi true")
		}
		return &bazelv1beta.EnsureClusterResponse{
			SchedulerEndpoint:                     "grpcs://scheduler.namespaceapis.com:443",
			StorageEndpoint:                       "grpcs://storage.namespaceapis.com:443",
			RecommendedBazelJobs:                  math.MaxUint32,
			RecommendedBazelRemoteTimeoutSeconds:  math.MaxUint32,
			RecommendedBazelRemoteLocalFallback:   true,
			RecommendedBazelRemoteDownloadOutputs: "minimal",
			BuildEventEndpoint:                    "grpcs://bes.namespaceapis.com:443",
			CredentialHelperDomains:               []string{"storage.namespaceapis.com", "bes.namespaceapis.com"},
			RemoteAssetEndpoint:                   "grpcs://assets.namespaceapis.com:443",
			BuildEventResultsUrl:                  "https://cloud.namespace.so/bes/invocations",
		}, nil
	}

	r, schemaResp := setupTestBazelClusterEphemeralResource(t, srv)
	ctx := context.Background()

	input := nullBazelClusterModel()
	input.Key = types.StringValue("ci-cluster-1")
	input.AuthMode = types.StringValue("BAZEL_EXECUTION_AUTH_MODE_STATIC")
	input.EnableRemoteAssetAPI = types.BoolValue(true)

	openResp := openBazelCluster(t, ctx, r, schemaResp.Schema, input, true)
	if openResp.Diagnostics.HasError() {
		t.Fatalf("unexpected Open error: %v", openResp.Diagnostics)
	}
	if openResp.Deferred != nil {
		t.Fatalf("expected not to be deferred")
	}

	var out integrations.BazelClusterEphemeralModel
	if diags := openResp.Result.Get(ctx, &out); diags.HasError() {
		t.Fatalf("failed to read result: %v", diags)
	}

	if out.SchedulerEndpoint.ValueString() != "grpcs://scheduler.namespaceapis.com:443" {
		t.Errorf("unexpected SchedulerEndpoint: %q", out.SchedulerEndpoint.ValueString())
	}
	if out.StorageEndpoint.ValueString() != "grpcs://storage.namespaceapis.com:443" {
		t.Errorf("unexpected StorageEndpoint: %q", out.StorageEndpoint.ValueString())
	}
	if out.RecommendedBazelJobs.ValueInt64() != int64(math.MaxUint32) {
		t.Errorf("expected MaxUint32 (%d), got %d", int64(math.MaxUint32), out.RecommendedBazelJobs.ValueInt64())
	}
	if out.RecommendedBazelRemoteTimeoutSeconds.ValueInt64() != int64(math.MaxUint32) {
		t.Errorf("expected MaxUint32 (%d), got %d", int64(math.MaxUint32), out.RecommendedBazelRemoteTimeoutSeconds.ValueInt64())
	}
	if !out.RecommendedBazelRemoteLocalFallback.ValueBool() {
		t.Errorf("expected RecommendedBazelRemoteLocalFallback true")
	}
	if out.RecommendedBazelRemoteDownloadOutputs.ValueString() != "minimal" {
		t.Errorf("unexpected RecommendedBazelRemoteDownloadOutputs: %q", out.RecommendedBazelRemoteDownloadOutputs.ValueString())
	}
	if out.BuildEventEndpoint.ValueString() != "grpcs://bes.namespaceapis.com:443" {
		t.Errorf("unexpected BuildEventEndpoint: %q", out.BuildEventEndpoint.ValueString())
	}
	if out.RemoteAssetEndpoint.ValueString() != "grpcs://assets.namespaceapis.com:443" {
		t.Errorf("unexpected RemoteAssetEndpoint: %q", out.RemoteAssetEndpoint.ValueString())
	}
	if out.BuildEventResultsURL.ValueString() != "https://cloud.namespace.so/bes/invocations" {
		t.Errorf("unexpected BuildEventResultsURL: %q", out.BuildEventResultsURL.ValueString())
	}

	var domains []string
	if diags := out.CredentialHelperDomains.ElementsAs(ctx, &domains, false); diags.HasError() {
		t.Fatalf("failed to unpack CredentialHelperDomains: %v", diags)
	}
	if len(domains) != 2 || domains[0] != "storage.namespaceapis.com" || domains[1] != "bes.namespaceapis.com" {
		t.Errorf("unexpected CredentialHelperDomains: %v", domains)
	}
}

func TestBazelClusterEphemeralResource_Open_Success_OmittedInputsAndEmptyOutputs(t *testing.T) {
	srv := testutil.NewMockServer()
	srv.Bazel.EnsureClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureClusterRequest) (*bazelv1beta.EnsureClusterResponse, error) {
		if req.GetKey() != "" {
			t.Errorf("expected empty Key when omitted, got %q", req.GetKey())
		}
		if req.GetAuthMode() != bazelv1beta.BazelExecutionAuthMode_BAZEL_EXECUTION_AUTH_MODE_UNSPECIFIED {
			t.Errorf("expected UNSPECIFIED AuthMode when omitted, got %v", req.GetAuthMode())
		}
		if req.GetEnableRemoteAssetApi() {
			t.Errorf("expected EnableRemoteAssetApi false when omitted")
		}
		return &bazelv1beta.EnsureClusterResponse{
			StorageEndpoint: "grpcs://storage.namespaceapis.com:443",
		}, nil
	}

	r, schemaResp := setupTestBazelClusterEphemeralResource(t, srv)
	ctx := context.Background()

	openResp := openBazelCluster(t, ctx, r, schemaResp.Schema, nullBazelClusterModel(), false)
	if openResp.Diagnostics.HasError() {
		t.Fatalf("unexpected Open error: %v", openResp.Diagnostics)
	}

	var out integrations.BazelClusterEphemeralModel
	if diags := openResp.Result.Get(ctx, &out); diags.HasError() {
		t.Fatalf("failed to read result: %v", diags)
	}

	if out.StorageEndpoint.ValueString() != "grpcs://storage.namespaceapis.com:443" {
		t.Errorf("unexpected StorageEndpoint: %q", out.StorageEndpoint.ValueString())
	}
	if !out.SchedulerEndpoint.IsNull() {
		t.Errorf("expected null SchedulerEndpoint when empty, got %v", out.SchedulerEndpoint)
	}
	if !out.RecommendedBazelRemoteDownloadOutputs.IsNull() {
		t.Errorf("expected null RecommendedBazelRemoteDownloadOutputs when empty, got %v", out.RecommendedBazelRemoteDownloadOutputs)
	}
	if !out.BuildEventEndpoint.IsNull() {
		t.Errorf("expected null BuildEventEndpoint when empty, got %v", out.BuildEventEndpoint)
	}
	if !out.RemoteAssetEndpoint.IsNull() {
		t.Errorf("expected null RemoteAssetEndpoint when empty, got %v", out.RemoteAssetEndpoint)
	}
	if !out.BuildEventResultsURL.IsNull() {
		t.Errorf("expected null BuildEventResultsURL when empty, got %v", out.BuildEventResultsURL)
	}
	if !out.CredentialHelperDomains.IsNull() {
		t.Errorf("expected null CredentialHelperDomains when empty, got %v", out.CredentialHelperDomains)
	}
}

func TestBazelClusterEphemeralResource_Open_UnknownInputs_DeferralAndDisabled(t *testing.T) {
	cases := []struct {
		name  string
		build func() integrations.BazelClusterEphemeralModel
	}{
		{
			name: "unknown_key",
			build: func() integrations.BazelClusterEphemeralModel {
				m := nullBazelClusterModel()
				m.Key = types.StringUnknown()
				return m
			},
		},
		{
			name: "unknown_auth_mode",
			build: func() integrations.BazelClusterEphemeralModel {
				m := nullBazelClusterModel()
				m.AuthMode = types.StringUnknown()
				return m
			},
		},
		{
			name: "unknown_enable_remote_asset_api",
			build: func() integrations.BazelClusterEphemeralModel {
				m := nullBazelClusterModel()
				m.EnableRemoteAssetAPI = types.BoolUnknown()
				return m
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var rpcCalls atomic.Int32
			srv := testutil.NewMockServer()
			srv.Bazel.EnsureClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureClusterRequest) (*bazelv1beta.EnsureClusterResponse, error) {
				rpcCalls.Add(1)
				return &bazelv1beta.EnsureClusterResponse{}, nil
			}
			r, schemaResp := setupTestBazelClusterEphemeralResource(t, srv)
			ctx := context.Background()

			// DeferralAllowed = true
			respAllowed := openBazelCluster(t, ctx, r, schemaResp.Schema, tc.build(), true)
			if respAllowed.Diagnostics.HasError() {
				t.Fatalf("unexpected diagnostics when DeferralAllowed=true: %v", respAllowed.Diagnostics)
			}
			if respAllowed.Deferred == nil || respAllowed.Deferred.Reason != ephemeral.DeferredReasonEphemeralResourceConfigUnknown {
				t.Fatalf("expected DeferredReasonEphemeralResourceConfigUnknown, got %#v", respAllowed.Deferred)
			}

			// DeferralAllowed = false
			respDisallowed := openBazelCluster(t, ctx, r, schemaResp.Schema, tc.build(), false)
			if !respDisallowed.Diagnostics.HasError() {
				t.Fatalf("expected error diagnostic when DeferralAllowed=false")
			}
			if respDisallowed.Diagnostics.Errors()[0].Summary() != "Unknown Ephemeral Resource Configuration" {
				t.Errorf("unexpected error summary: %q", respDisallowed.Diagnostics.Errors()[0].Summary())
			}

			// Also verify unknown check fires BEFORE e.client == nil check
			unconfigured := integrations.NewBazelClusterEphemeralResource()
			respUnconfigured := openBazelCluster(t, ctx, unconfigured, schemaResp.Schema, tc.build(), true)
			if respUnconfigured.Diagnostics.HasError() || respUnconfigured.Deferred == nil {
				t.Fatalf("expected deferral before unconfigured client check, got deferred=%v diags=%v", respUnconfigured.Deferred, respUnconfigured.Diagnostics)
			}

			if rpcCalls.Load() != 0 {
				t.Fatalf("expected 0 RPC calls for unknown inputs, got %d", rpcCalls.Load())
			}
		})
	}
}

func TestBazelClusterEphemeralResource_Open_InvalidEnumBypassingValidator(t *testing.T) {
	var rpcCalls atomic.Int32
	stub := &stubBazelServiceClient{
		ensureClusterFunc: func(ctx context.Context, req *bazelv1beta.EnsureClusterRequest) (*bazelv1beta.EnsureClusterResponse, error) {
			rpcCalls.Add(1)
			return &bazelv1beta.EnsureClusterResponse{}, nil
		},
	}

	r := integrations.NewBazelClusterEphemeralResourceWithClient(stub)
	ctx := context.Background()
	var schemaResp ephemeral.SchemaResponse
	r.Schema(ctx, ephemeral.SchemaRequest{}, &schemaResp)

	input := nullBazelClusterModel()
	input.AuthMode = types.StringValue("BAD_MODE")

	openResp := openBazelCluster(t, ctx, r, schemaResp.Schema, input, false)
	if !openResp.Diagnostics.HasError() {
		t.Fatalf("expected attribute error for invalid auth_mode")
	}
	if rpcCalls.Load() != 0 {
		t.Fatalf("expected 0 RPC calls on invalid enum, got %d", rpcCalls.Load())
	}
}

func TestBazelClusterEphemeralResource_Open_NilResponseAndErrors(t *testing.T) {
	t.Run("nil_response", func(t *testing.T) {
		stub := &stubBazelServiceClient{
			ensureClusterFunc: func(ctx context.Context, req *bazelv1beta.EnsureClusterRequest) (*bazelv1beta.EnsureClusterResponse, error) {
				return nil, nil
			},
		}
		r := integrations.NewBazelClusterEphemeralResourceWithClient(stub)
		ctx := context.Background()
		var schemaResp ephemeral.SchemaResponse
		r.Schema(ctx, ephemeral.SchemaRequest{}, &schemaResp)

		openResp := openBazelCluster(t, ctx, r, schemaResp.Schema, nullBazelClusterModel(), false)
		if !openResp.Diagnostics.HasError() {
			t.Fatalf("expected error diagnostic on nil response")
		}
	})

	errCases := []struct {
		name        string
		grpcErr     error
		wantSummary string
	}{
		{
			name:        "Unavailable",
			grpcErr:     status.Error(codes.Unavailable, "cluster unavailable"),
			wantSummary: "gRPC Error (Unavailable)",
		},
		{
			name:        "InvalidArgument",
			grpcErr:     status.Error(codes.InvalidArgument, "invalid key"),
			wantSummary: "gRPC Error (InvalidArgument)",
		},
		{
			name:        "Unauthenticated",
			grpcErr:     status.Error(codes.Unauthenticated, "bearer nsct_supersecret_token123456 rejected"),
			wantSummary: "Authorization Failure",
		},
		{
			name:        "PermissionDenied",
			grpcErr:     status.Error(codes.PermissionDenied, "missing bazel permission "+testutil.SynthesizePEMBlock("PRIVATE KEY", "SECRET")),
			wantSummary: "Authorization Failure",
		},
	}

	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			srv := testutil.NewMockServer()
			srv.Bazel.EnsureClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureClusterRequest) (*bazelv1beta.EnsureClusterResponse, error) {
				return nil, tc.grpcErr
			}
			r, schemaResp := setupTestBazelClusterEphemeralResource(t, srv)
			openResp := openBazelCluster(t, context.Background(), r, schemaResp.Schema, nullBazelClusterModel(), false)
			if !openResp.Diagnostics.HasError() {
				t.Fatalf("expected error diagnostics for %s", tc.name)
			}
			errDiag := openResp.Diagnostics.Errors()[0]
			if !strings.Contains(errDiag.Summary(), tc.wantSummary) {
				t.Errorf("expected summary to contain %q, got %q", tc.wantSummary, errDiag.Summary())
			}
			if strings.Contains(errDiag.Detail(), "nsct_supersecret_token123456") || strings.Contains(errDiag.Detail(), "BEGIN PRIVATE KEY") {
				t.Errorf("expected sensitive data to be redacted in detail, got: %s", errDiag.Detail())
			}
		})
	}
}

func TestBazelClusterEphemeralResource_Open_NilAndEmptyResponseErrors(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		resp *bazelv1beta.EnsureClusterResponse
	}{
		{name: "nil_response", resp: nil},
		{name: "empty_response", resp: &bazelv1beta.EnsureClusterResponse{}},
		{name: "whitespace_storage_endpoint", resp: &bazelv1beta.EnsureClusterResponse{SchedulerEndpoint: "rbe.ns:443", StorageEndpoint: "   \t\n "}},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			stub := &stubBazelServiceClient{
				ensureClusterFunc: func(ctx context.Context, req *bazelv1beta.EnsureClusterRequest) (*bazelv1beta.EnsureClusterResponse, error) {
					return tc.resp, nil
				},
			}
			r := integrations.NewBazelClusterEphemeralResourceWithClient(stub)
			ctx := context.Background()
			var schemaResp ephemeral.SchemaResponse
			r.Schema(ctx, ephemeral.SchemaRequest{}, &schemaResp)

			openResp := openBazelCluster(t, ctx, r, schemaResp.Schema, nullBazelClusterModel(), false)
			if !openResp.Diagnostics.HasError() {
				t.Fatalf("expected error diagnostic for %s", tc.name)
			}
			if got := openResp.Diagnostics.Errors()[0].Summary(); got != "Empty API Response" {
				t.Fatalf("expected Empty API Response summary, got %q", got)
			}
		})
	}
}
