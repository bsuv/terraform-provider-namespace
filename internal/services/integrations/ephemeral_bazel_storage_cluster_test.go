package integrations_test

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	bazelv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/integrations/bazel/v1beta"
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

func setupTestBazelStorageClusterEphemeralResource(t *testing.T, srv *testutil.MockServer) (ephemeral.EphemeralResource, ephemeral.SchemaResponse) {
	t.Helper()
	cl := testutil.NewTestClient(t, srv)
	r := integrations.NewBazelStorageClusterEphemeralResource()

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

func nullBazelStorageClusterModel() integrations.BazelStorageClusterEphemeralModel {
	return integrations.BazelStorageClusterEphemeralModel{
		Key:                                     types.StringNull(),
		AuthMode:                                types.StringNull(),
		AccessMode:                              types.StringNull(),
		EnableRemoteAssetAPI:                    types.BoolNull(),
		StorageEndpoint:                         types.StringNull(),
		RemoteAssetEndpoint:                     types.StringNull(),
		RecommendedBazelRemoteUploadLocalResult: types.BoolNull(),
		BuildEventEndpoint:                      types.StringNull(),
		BuildEventResultsURL:                    types.StringNull(),
	}
}

func openBazelStorageCluster(t *testing.T, ctx context.Context, r ephemeral.EphemeralResource, s schema.Schema, model integrations.BazelStorageClusterEphemeralModel, deferralAllowed bool) ephemeral.OpenResponse {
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

func TestBazelStorageClusterEphemeralResource_SchemaAndValidators(t *testing.T) {
	ctx := context.Background()
	r := integrations.NewBazelStorageClusterEphemeralResource()

	var metaResp ephemeral.MetadataResponse
	r.Metadata(ctx, ephemeral.MetadataRequest{}, &metaResp)
	if metaResp.TypeName != "namespace_bazel_storage_cluster" {
		t.Fatalf("expected type name 'namespace_bazel_storage_cluster', got %q", metaResp.TypeName)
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
		"key", "auth_mode", "access_mode", "enable_remote_asset_api",
		"storage_endpoint", "remote_asset_endpoint", "recommended_bazel_remote_upload_local_results",
		"build_event_endpoint", "build_event_results_url",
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

	for _, inputName := range []string{"key", "auth_mode", "access_mode", "enable_remote_asset_api"} {
		if !attrs[inputName].IsOptional() || attrs[inputName].IsRequired() {
			t.Errorf("expected input attribute %q to be Optional and not Required", inputName)
		}
	}
	for _, outputName := range expectedAttrs[4:] {
		if !attrs[outputName].IsComputed() || attrs[outputName].IsOptional() || attrs[outputName].IsRequired() {
			t.Errorf("expected output attribute %q to be Computed-only", outputName)
		}
	}

	// Validate access_mode OneOf
	accessAttr := attrs["access_mode"].(schema.StringAttribute)
	accessCases := []struct {
		name  string
		val   types.String
		valid bool
	}{
		{"null", types.StringNull(), true},
		{"unknown", types.StringUnknown(), true},
		{"unspecified", types.StringValue("BAZEL_STORAGE_ACCESS_MODE_UNSPECIFIED"), true},
		{"read_only", types.StringValue("BAZEL_STORAGE_ACCESS_MODE_READ_ONLY"), true},
		{"read_write", types.StringValue("BAZEL_STORAGE_ACCESS_MODE_READ_WRITE"), true},
		{"invalid", types.StringValue("READ_WRITE"), false},
		{"empty", types.StringValue(""), false},
	}
	for _, tc := range accessCases {
		t.Run("access_mode_"+tc.name, func(t *testing.T) {
			req := validator.StringRequest{
				Path:        path.Root("access_mode"),
				ConfigValue: tc.val,
			}
			var resp validator.StringResponse
			for _, v := range accessAttr.Validators {
				v.ValidateString(ctx, req, &resp)
			}
			if tc.valid && resp.Diagnostics.HasError() {
				t.Errorf("expected access_mode %v to be valid, got: %v", tc.val, resp.Diagnostics)
			}
			if !tc.valid && !resp.Diagnostics.HasError() {
				t.Errorf("expected access_mode %v to be rejected", tc.val)
			}
		})
	}

	// Validate key boundary on storage cluster as well
	keyAttr := attrs["key"].(schema.StringAttribute)
	for _, bad := range []string{"", "   ", "-a", "a-", "A", "a.b", "a_b", strings.Repeat("a", 64)} {
		var resp validator.StringResponse
		for _, v := range keyAttr.Validators {
			v.ValidateString(ctx, validator.StringRequest{Path: path.Root("key"), ConfigValue: types.StringValue(bad)}, &resp)
		}
		if !resp.Diagnostics.HasError() {
			t.Errorf("expected key %q to be rejected", bad)
		}
	}
	for _, good := range []string{"a", "cache-1", strings.Repeat("z", 63)} {
		var resp validator.StringResponse
		for _, v := range keyAttr.Validators {
			v.ValidateString(ctx, validator.StringRequest{Path: path.Root("key"), ConfigValue: types.StringValue(good)}, &resp)
		}
		if resp.Diagnostics.HasError() {
			t.Errorf("expected key %q to be valid, got: %v", good, resp.Diagnostics)
		}
	}
}

func TestBazelStorageClusterEphemeralResource_Configure_InvalidType(t *testing.T) {
	ctx := context.Background()
	r := integrations.NewBazelStorageClusterEphemeralResource()

	confR, ok := r.(ephemeral.EphemeralResourceWithConfigure)
	if !ok {
		t.Fatalf("expected EphemeralResourceWithConfigure")
	}

	var confResp ephemeral.ConfigureResponse
	confR.Configure(ctx, ephemeral.ConfigureRequest{
		ProviderData: 42,
	}, &confResp)

	if !confResp.Diagnostics.HasError() {
		t.Fatalf("expected error on invalid configure provider data")
	}
}

func TestBazelStorageClusterEphemeralResource_Open_UnconfiguredClient(t *testing.T) {
	ctx := context.Background()
	r := integrations.NewBazelStorageClusterEphemeralResource()
	var schemaResp ephemeral.SchemaResponse
	r.Schema(ctx, ephemeral.SchemaRequest{}, &schemaResp)

	openResp := openBazelStorageCluster(t, ctx, r, schemaResp.Schema, nullBazelStorageClusterModel(), false)
	if !openResp.Diagnostics.HasError() {
		t.Fatalf("expected error for unconfigured client")
	}
}

func TestBazelStorageClusterEphemeralResource_Open_Success_AllFields(t *testing.T) {
	srv := testutil.NewMockServer()
	srv.Bazel.EnsureStorageClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureStorageClusterRequest) (*bazelv1beta.EnsureStorageClusterResponse, error) {
		if req.GetKey() != "cache-rw" {
			t.Errorf("expected Key 'cache-rw', got %q", req.GetKey())
		}
		if req.GetAuthMode() != bazelv1beta.BazelExecutionAuthMode_BAZEL_EXECUTION_AUTH_MODE_STATIC {
			t.Errorf("expected AuthMode STATIC, got %v", req.GetAuthMode())
		}
		if req.GetAccessMode() != bazelv1beta.BazelStorageAccessMode_BAZEL_STORAGE_ACCESS_MODE_READ_WRITE {
			t.Errorf("expected AccessMode READ_WRITE, got %v", req.GetAccessMode())
		}
		if !req.GetEnableRemoteAssetApi() {
			t.Errorf("expected EnableRemoteAssetApi true")
		}
		return &bazelv1beta.EnsureStorageClusterResponse{
			StorageEndpoint:                          "grpcs://storage.namespaceapis.com:443",
			RemoteAssetEndpoint:                      "grpcs://assets.namespaceapis.com:443",
			RecommendedBazelRemoteUploadLocalResults: true,
			BuildEventEndpoint:                       "grpcs://bes.namespaceapis.com:443",
			BuildEventResultsUrl:                     "https://cloud.namespace.so/bes/results",
		}, nil
	}

	r, schemaResp := setupTestBazelStorageClusterEphemeralResource(t, srv)
	ctx := context.Background()

	input := nullBazelStorageClusterModel()
	input.Key = types.StringValue("cache-rw")
	input.AuthMode = types.StringValue("BAZEL_EXECUTION_AUTH_MODE_STATIC")
	input.AccessMode = types.StringValue("BAZEL_STORAGE_ACCESS_MODE_READ_WRITE")
	input.EnableRemoteAssetAPI = types.BoolValue(true)

	openResp := openBazelStorageCluster(t, ctx, r, schemaResp.Schema, input, true)
	if openResp.Diagnostics.HasError() {
		t.Fatalf("unexpected Open error: %v", openResp.Diagnostics)
	}

	var out integrations.BazelStorageClusterEphemeralModel
	if diags := openResp.Result.Get(ctx, &out); diags.HasError() {
		t.Fatalf("failed to read result: %v", diags)
	}

	if out.StorageEndpoint.ValueString() != "grpcs://storage.namespaceapis.com:443" {
		t.Errorf("unexpected StorageEndpoint: %q", out.StorageEndpoint.ValueString())
	}
	if out.RemoteAssetEndpoint.ValueString() != "grpcs://assets.namespaceapis.com:443" {
		t.Errorf("unexpected RemoteAssetEndpoint: %q", out.RemoteAssetEndpoint.ValueString())
	}
	if !out.RecommendedBazelRemoteUploadLocalResult.ValueBool() {
		t.Errorf("expected RecommendedBazelRemoteUploadLocalResult true")
	}
	if out.BuildEventEndpoint.ValueString() != "grpcs://bes.namespaceapis.com:443" {
		t.Errorf("unexpected BuildEventEndpoint: %q", out.BuildEventEndpoint.ValueString())
	}
	if out.BuildEventResultsURL.ValueString() != "https://cloud.namespace.so/bes/results" {
		t.Errorf("unexpected BuildEventResultsURL: %q", out.BuildEventResultsURL.ValueString())
	}
}

func TestBazelStorageClusterEphemeralResource_Open_Success_OmittedInputsAndEmptyOutputs(t *testing.T) {
	srv := testutil.NewMockServer()
	srv.Bazel.EnsureStorageClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureStorageClusterRequest) (*bazelv1beta.EnsureStorageClusterResponse, error) {
		if req.GetKey() != "" {
			t.Errorf("expected empty Key, got %q", req.GetKey())
		}
		if req.GetAuthMode() != bazelv1beta.BazelExecutionAuthMode_BAZEL_EXECUTION_AUTH_MODE_UNSPECIFIED {
			t.Errorf("expected UNSPECIFIED AuthMode, got %v", req.GetAuthMode())
		}
		if req.GetAccessMode() != bazelv1beta.BazelStorageAccessMode_BAZEL_STORAGE_ACCESS_MODE_UNSPECIFIED {
			t.Errorf("expected UNSPECIFIED AccessMode, got %v", req.GetAccessMode())
		}
		if req.GetEnableRemoteAssetApi() {
			t.Errorf("expected EnableRemoteAssetApi false")
		}
		return &bazelv1beta.EnsureStorageClusterResponse{
			StorageEndpoint:                          "grpcs://storage.namespaceapis.com:443",
			RecommendedBazelRemoteUploadLocalResults: false,
		}, nil
	}

	r, schemaResp := setupTestBazelStorageClusterEphemeralResource(t, srv)
	ctx := context.Background()

	openResp := openBazelStorageCluster(t, ctx, r, schemaResp.Schema, nullBazelStorageClusterModel(), false)
	if openResp.Diagnostics.HasError() {
		t.Fatalf("unexpected Open error: %v", openResp.Diagnostics)
	}

	var out integrations.BazelStorageClusterEphemeralModel
	if diags := openResp.Result.Get(ctx, &out); diags.HasError() {
		t.Fatalf("failed to read result: %v", diags)
	}

	if out.StorageEndpoint.ValueString() != "grpcs://storage.namespaceapis.com:443" {
		t.Errorf("unexpected StorageEndpoint: %q", out.StorageEndpoint.ValueString())
	}
	if !out.RemoteAssetEndpoint.IsNull() {
		t.Errorf("expected null RemoteAssetEndpoint, got %v", out.RemoteAssetEndpoint)
	}
	if !out.BuildEventEndpoint.IsNull() {
		t.Errorf("expected null BuildEventEndpoint, got %v", out.BuildEventEndpoint)
	}
	if !out.BuildEventResultsURL.IsNull() {
		t.Errorf("expected null BuildEventResultsURL, got %v", out.BuildEventResultsURL)
	}
	if out.RecommendedBazelRemoteUploadLocalResult.ValueBool() {
		t.Errorf("expected RecommendedBazelRemoteUploadLocalResult false")
	}
}

func TestBazelStorageClusterEphemeralResource_Open_UnknownInputs_DeferralAndDisabled(t *testing.T) {
	cases := []struct {
		name  string
		build func() integrations.BazelStorageClusterEphemeralModel
	}{
		{
			name: "unknown_key",
			build: func() integrations.BazelStorageClusterEphemeralModel {
				m := nullBazelStorageClusterModel()
				m.Key = types.StringUnknown()
				return m
			},
		},
		{
			name: "unknown_auth_mode",
			build: func() integrations.BazelStorageClusterEphemeralModel {
				m := nullBazelStorageClusterModel()
				m.AuthMode = types.StringUnknown()
				return m
			},
		},
		{
			name: "unknown_access_mode",
			build: func() integrations.BazelStorageClusterEphemeralModel {
				m := nullBazelStorageClusterModel()
				m.AccessMode = types.StringUnknown()
				return m
			},
		},
		{
			name: "unknown_enable_remote_asset_api",
			build: func() integrations.BazelStorageClusterEphemeralModel {
				m := nullBazelStorageClusterModel()
				m.EnableRemoteAssetAPI = types.BoolUnknown()
				return m
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var rpcCalls atomic.Int32
			srv := testutil.NewMockServer()
			srv.Bazel.EnsureStorageClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureStorageClusterRequest) (*bazelv1beta.EnsureStorageClusterResponse, error) {
				rpcCalls.Add(1)
				return &bazelv1beta.EnsureStorageClusterResponse{}, nil
			}
			r, schemaResp := setupTestBazelStorageClusterEphemeralResource(t, srv)
			ctx := context.Background()

			respAllowed := openBazelStorageCluster(t, ctx, r, schemaResp.Schema, tc.build(), true)
			if respAllowed.Diagnostics.HasError() {
				t.Fatalf("unexpected diagnostics when DeferralAllowed=true: %v", respAllowed.Diagnostics)
			}
			if respAllowed.Deferred == nil || respAllowed.Deferred.Reason != ephemeral.DeferredReasonEphemeralResourceConfigUnknown {
				t.Fatalf("expected DeferredReasonEphemeralResourceConfigUnknown, got %#v", respAllowed.Deferred)
			}

			respDisallowed := openBazelStorageCluster(t, ctx, r, schemaResp.Schema, tc.build(), false)
			if !respDisallowed.Diagnostics.HasError() {
				t.Fatalf("expected error diagnostic when DeferralAllowed=false")
			}
			if respDisallowed.Diagnostics.Errors()[0].Summary() != "Unknown Ephemeral Resource Configuration" {
				t.Errorf("unexpected error summary: %q", respDisallowed.Diagnostics.Errors()[0].Summary())
			}

			unconfigured := integrations.NewBazelStorageClusterEphemeralResource()
			respUnconfigured := openBazelStorageCluster(t, ctx, unconfigured, schemaResp.Schema, tc.build(), true)
			if respUnconfigured.Diagnostics.HasError() || respUnconfigured.Deferred == nil {
				t.Fatalf("expected deferral before unconfigured client check")
			}

			if rpcCalls.Load() != 0 {
				t.Fatalf("expected 0 RPC calls for unknown inputs, got %d", rpcCalls.Load())
			}
		})
	}
}

func TestBazelStorageClusterEphemeralResource_Open_InvalidEnumsBypassingValidator(t *testing.T) {
	for _, field := range []string{"auth_mode", "access_mode"} {
		t.Run(field, func(t *testing.T) {
			var rpcCalls atomic.Int32
			stub := &stubBazelServiceClient{
				ensureStorageClusterFunc: func(ctx context.Context, req *bazelv1beta.EnsureStorageClusterRequest) (*bazelv1beta.EnsureStorageClusterResponse, error) {
					rpcCalls.Add(1)
					return &bazelv1beta.EnsureStorageClusterResponse{}, nil
				},
			}
			r := integrations.NewBazelStorageClusterEphemeralResourceWithClient(stub)
			ctx := context.Background()
			var schemaResp ephemeral.SchemaResponse
			r.Schema(ctx, ephemeral.SchemaRequest{}, &schemaResp)

			input := nullBazelStorageClusterModel()
			if field == "auth_mode" {
				input.AuthMode = types.StringValue("BAD_AUTH_MODE")
			} else {
				input.AccessMode = types.StringValue("BAD_ACCESS_MODE")
			}

			openResp := openBazelStorageCluster(t, ctx, r, schemaResp.Schema, input, false)
			if !openResp.Diagnostics.HasError() {
				t.Fatalf("expected attribute error for invalid %s", field)
			}
			if rpcCalls.Load() != 0 {
				t.Fatalf("expected 0 RPC calls on invalid enum, got %d", rpcCalls.Load())
			}
		})
	}
}

func TestBazelStorageClusterEphemeralResource_Open_NilResponseAndErrors(t *testing.T) {
	t.Run("nil_response", func(t *testing.T) {
		stub := &stubBazelServiceClient{
			ensureStorageClusterFunc: func(ctx context.Context, req *bazelv1beta.EnsureStorageClusterRequest) (*bazelv1beta.EnsureStorageClusterResponse, error) {
				return nil, nil
			},
		}
		r := integrations.NewBazelStorageClusterEphemeralResourceWithClient(stub)
		ctx := context.Background()
		var schemaResp ephemeral.SchemaResponse
		r.Schema(ctx, ephemeral.SchemaRequest{}, &schemaResp)

		openResp := openBazelStorageCluster(t, ctx, r, schemaResp.Schema, nullBazelStorageClusterModel(), false)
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
			grpcErr:     status.Error(codes.Unavailable, "storage cluster unavailable"),
			wantSummary: "gRPC Error (Unavailable)",
		},
		{
			name:        "InvalidArgument",
			grpcErr:     status.Error(codes.InvalidArgument, "invalid access mode"),
			wantSummary: "gRPC Error (InvalidArgument)",
		},
		{
			name:        "Unauthenticated",
			grpcErr:     status.Error(codes.Unauthenticated, "bearer nsct_supersecret_storage_12345 rejected"),
			wantSummary: "Authorization Failure",
		},
		{
			name:        "PermissionDenied",
			grpcErr:     status.Error(codes.PermissionDenied, "denied "+testutil.SynthesizePEMBlock("PRIVATE KEY", "SECRET")),
			wantSummary: "Authorization Failure",
		},
	}

	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			srv := testutil.NewMockServer()
			srv.Bazel.EnsureStorageClusterFunc = func(ctx context.Context, req *bazelv1beta.EnsureStorageClusterRequest) (*bazelv1beta.EnsureStorageClusterResponse, error) {
				return nil, tc.grpcErr
			}
			r, schemaResp := setupTestBazelStorageClusterEphemeralResource(t, srv)
			openResp := openBazelStorageCluster(t, context.Background(), r, schemaResp.Schema, nullBazelStorageClusterModel(), false)
			if !openResp.Diagnostics.HasError() {
				t.Fatalf("expected error diagnostics for %s", tc.name)
			}
			errDiag := openResp.Diagnostics.Errors()[0]
			if !strings.Contains(errDiag.Summary(), tc.wantSummary) {
				t.Errorf("expected summary to contain %q, got %q", tc.wantSummary, errDiag.Summary())
			}
			if strings.Contains(errDiag.Detail(), "nsct_supersecret_storage_12345") || strings.Contains(errDiag.Detail(), "BEGIN PRIVATE KEY") {
				t.Errorf("expected sensitive data to be redacted in detail, got: %s", errDiag.Detail())
			}
		})
	}
}

func TestBazelStorageClusterEphemeralResource_Open_NilAndEmptyResponseErrors(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		resp *bazelv1beta.EnsureStorageClusterResponse
	}{
		{name: "nil_response", resp: nil},
		{name: "empty_response", resp: &bazelv1beta.EnsureStorageClusterResponse{}},
		{name: "whitespace_storage_endpoint", resp: &bazelv1beta.EnsureStorageClusterResponse{StorageEndpoint: "   \t\n "}},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			stub := &stubBazelServiceClient{
				ensureStorageClusterFunc: func(ctx context.Context, req *bazelv1beta.EnsureStorageClusterRequest) (*bazelv1beta.EnsureStorageClusterResponse, error) {
					return tc.resp, nil
				},
			}
			r := integrations.NewBazelStorageClusterEphemeralResourceWithClient(stub)
			ctx := context.Background()
			var schemaResp ephemeral.SchemaResponse
			r.Schema(ctx, ephemeral.SchemaRequest{}, &schemaResp)

			openResp := openBazelStorageCluster(t, ctx, r, schemaResp.Schema, nullBazelStorageClusterModel(), false)
			if !openResp.Diagnostics.HasError() {
				t.Fatalf("expected error diagnostic for %s", tc.name)
			}
			if got := openResp.Diagnostics.Errors()[0].Summary(); got != "Empty API Response" {
				t.Fatalf("expected Empty API Response summary, got %q", got)
			}
		})
	}
}
