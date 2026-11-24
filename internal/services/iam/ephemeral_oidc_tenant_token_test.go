package iam_test

import (
	"context"
	"fmt"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	iamv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/iam/v1beta"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral/schema"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/bsuv/terraform-provider-namespace/internal/services/iam"
	"github.com/bsuv/terraform-provider-namespace/internal/testutil"
)

func setupTestOIDCTenantTokenEphemeralResource(t *testing.T, srv *testutil.MockServer) (ephemeral.EphemeralResource, ephemeral.SchemaResponse) {
	t.Helper()
	cl := testutil.NewTestClient(t, srv)
	r := iam.NewOIDCTenantTokenEphemeralResource()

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

func TestOIDCTenantTokenEphemeralResource_Schema(t *testing.T) {
	ctx := context.Background()
	r := iam.NewOIDCTenantTokenEphemeralResource()

	var metaResp ephemeral.MetadataResponse
	r.Metadata(ctx, ephemeral.MetadataRequest{}, &metaResp)
	if metaResp.TypeName != "namespace_oidc_tenant_token" {
		t.Fatalf("expected type name 'namespace_oidc_tenant_token', got %q", metaResp.TypeName)
	}

	var schemaResp ephemeral.SchemaResponse
	r.Schema(ctx, ephemeral.SchemaRequest{}, &schemaResp)
	if schemaResp.Diagnostics.HasError() {
		t.Fatalf("unexpected schema errors: %v", schemaResp.Diagnostics)
	}

	attrs := schemaResp.Schema.Attributes
	for _, name := range []string{"tenant_id", "oidc_token", "duration_secs", "bearer_token"} {
		if _, ok := attrs[name]; !ok {
			t.Errorf("missing expected attribute %q", name)
		}
	}

	tenantAttr := attrs["tenant_id"].(schema.StringAttribute)
	if !tenantAttr.IsRequired() || tenantAttr.IsSensitive() {
		t.Errorf("expected tenant_id to be Required and not Sensitive")
	}

	oidcAttr := attrs["oidc_token"].(schema.StringAttribute)
	if !oidcAttr.IsRequired() || !oidcAttr.IsSensitive() {
		t.Errorf("expected oidc_token to be Required and Sensitive")
	}

	durAttr := attrs["duration_secs"].(schema.Int64Attribute)
	if !durAttr.IsOptional() {
		t.Errorf("expected duration_secs to be Optional")
	}

	bearerAttr := attrs["bearer_token"].(schema.StringAttribute)
	if !bearerAttr.IsComputed() || !bearerAttr.IsSensitive() {
		t.Errorf("expected bearer_token to be Computed and Sensitive")
	}

	// Verify validators
	for _, v := range tenantAttr.Validators {
		var vResp validator.StringResponse
		v.ValidateString(ctx, validator.StringRequest{
			Path:        path.Root("tenant_id"),
			ConfigValue: types.StringValue("  "),
		}, &vResp)
		if !vResp.Diagnostics.HasError() {
			t.Errorf("expected NonEmptyString validator on tenant_id to reject whitespace")
		}
	}
	for _, v := range oidcAttr.Validators {
		var vResp validator.StringResponse
		v.ValidateString(ctx, validator.StringRequest{
			Path:        path.Root("oidc_token"),
			ConfigValue: types.StringValue(""),
		}, &vResp)
		if !vResp.Diagnostics.HasError() {
			t.Errorf("expected NonEmptyString validator on oidc_token to reject empty string")
		}
	}
	if len(durAttr.Validators) == 0 {
		t.Fatalf("expected validators on duration_secs")
	}
	for _, v := range durAttr.Validators {
		var vResp validator.Int64Response
		v.ValidateInt64(ctx, validator.Int64Request{
			Path:        path.Root("duration_secs"),
			ConfigValue: types.Int64Value(0),
		}, &vResp)
		if !vResp.Diagnostics.HasError() {
			t.Errorf("expected Int64Between validator on duration_secs to reject 0")
		}
	}
}

func TestOIDCTenantTokenEphemeralResource_Configure_NilAndInvalidType(t *testing.T) {
	ctx := context.Background()
	r := iam.NewOIDCTenantTokenEphemeralResource()

	confR, ok := r.(ephemeral.EphemeralResourceWithConfigure)
	if !ok {
		t.Fatalf("expected EphemeralResourceWithConfigure")
	}

	var nilResp ephemeral.ConfigureResponse
	confR.Configure(ctx, ephemeral.ConfigureRequest{ProviderData: nil}, &nilResp)
	if nilResp.Diagnostics.HasError() {
		t.Fatalf("expected no diagnostics on nil ProviderData, got %v", nilResp.Diagnostics)
	}

	var badResp ephemeral.ConfigureResponse
	confR.Configure(ctx, ephemeral.ConfigureRequest{ProviderData: 12345}, &badResp)
	if !badResp.Diagnostics.HasError() {
		t.Fatalf("expected error on invalid configure provider data")
	}
}

func TestOIDCTenantTokenEphemeralResource_Open_UnconfiguredClient(t *testing.T) {
	ctx := context.Background()
	r := iam.NewOIDCTenantTokenEphemeralResource()

	var schemaResp ephemeral.SchemaResponse
	r.Schema(ctx, ephemeral.SchemaRequest{}, &schemaResp)

	inputModel := iam.OIDCTenantTokenEphemeralModel{
		TenantID:     types.StringValue("tnt_123"),
		OIDCToken:    types.StringValue("oidc.jwt.payload"),
		DurationSecs: types.Int64Null(),
		BearerToken:  types.StringNull(),
	}

	stateVal := tfsdk.State{Schema: schemaResp.Schema}
	_ = stateVal.Set(ctx, &inputModel)

	var openResp ephemeral.OpenResponse
	openResp.Result = tfsdk.EphemeralResultData{Schema: schemaResp.Schema}
	r.Open(ctx, ephemeral.OpenRequest{
		Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: stateVal.Raw},
	}, &openResp)
	if !openResp.Diagnostics.HasError() {
		t.Fatalf("expected error for unconfigured client")
	}
}

func TestOIDCTenantTokenEphemeralResource_Open_Success_And_NoAuthHeader(t *testing.T) {
	ctx := context.Background()
	expectedBearer := "nsct_cross_tenant_token_abc"

	cases := []struct {
		name         string
		durationSecs types.Int64
		wantDuration *time.Duration
	}{
		{
			name:         "without_duration",
			durationSecs: types.Int64Null(),
			wantDuration: nil,
		},
		{
			name:         "with_duration",
			durationSecs: types.Int64Value(900),
			wantDuration: func() *time.Duration { d := 900 * time.Second; return &d }(),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := testutil.NewMockServer()
			var capturedReq *iamv1beta.IssueTenantTokenWithOIDCRequest
			var authHeaders []string

			srv.Token.IssueTenantTokenWithOIDCFunc = func(callCtx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
				capturedReq = req
				if md, ok := metadata.FromIncomingContext(callCtx); ok {
					authHeaders = append([]string(nil), md.Get("authorization")...)
				}
				return &iamv1beta.IssueTenantTokenResponse{
					BearerToken: expectedBearer,
				}, nil
			}

			r, schemaResp := setupTestOIDCTenantTokenEphemeralResource(t, srv)

			inputModel := iam.OIDCTenantTokenEphemeralModel{
				TenantID:     types.StringValue("tnt_target"),
				OIDCToken:    types.StringValue("eyJhbGciOiJSUzI1NiJ9.payload.sig"),
				DurationSecs: tc.durationSecs,
				BearerToken:  types.StringNull(),
			}

			stateVal := tfsdk.State{Schema: schemaResp.Schema}
			if diags := stateVal.Set(ctx, &inputModel); diags.HasError() {
				t.Fatalf("failed to set config: %v", diags)
			}

			var openResp ephemeral.OpenResponse
			openResp.Result = tfsdk.EphemeralResultData{Schema: schemaResp.Schema}
			r.Open(ctx, ephemeral.OpenRequest{
				Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: stateVal.Raw},
				ClientCapabilities: ephemeral.OpenClientCapabilities{
					DeferralAllowed: true,
				},
			}, &openResp)

			if openResp.Diagnostics.HasError() {
				t.Fatalf("unexpected Open error: %v", openResp.Diagnostics)
			}
			if openResp.Deferred != nil {
				t.Fatalf("unexpected deferral")
			}

			// Prove UnauthenticatedTokenClient was used even when provider client has StaticTokenSource
			if len(authHeaders) != 0 {
				t.Fatalf("SECURITY VIOLATION: IssueTenantTokenWithOIDC sent authorization header: %v", authHeaders)
			}

			if capturedReq.GetTenantId() != "tnt_target" {
				t.Errorf("expected tenant_id 'tnt_target', got %q", capturedReq.GetTenantId())
			}
			if capturedReq.GetOidcToken() != "eyJhbGciOiJSUzI1NiJ9.payload.sig" {
				t.Errorf("oidc_token mismatch")
			}
			if tc.wantDuration == nil {
				if capturedReq.GetDuration() != nil {
					t.Errorf("expected nil Duration, got %v", capturedReq.GetDuration())
				}
			} else {
				if capturedReq.GetDuration() == nil || capturedReq.GetDuration().AsDuration() != *tc.wantDuration {
					t.Errorf("expected Duration %v, got %v", *tc.wantDuration, capturedReq.GetDuration())
				}
			}

			var out iam.OIDCTenantTokenEphemeralModel
			if diags := openResp.Result.Get(ctx, &out); diags.HasError() {
				t.Fatalf("failed to get result: %v", diags)
			}
			if out.BearerToken.ValueString() != expectedBearer {
				t.Errorf("expected bearer_token %q, got %q", expectedBearer, out.BearerToken.ValueString())
			}
		})
	}
}

func TestOIDCTenantTokenEphemeralResource_Open_UnknownDeferralMatrix(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name  string
		model iam.OIDCTenantTokenEphemeralModel
	}{
		{
			name: "unknown_tenant_id",
			model: iam.OIDCTenantTokenEphemeralModel{
				TenantID:     types.StringUnknown(),
				OIDCToken:    types.StringValue("oidc.tok"),
				DurationSecs: types.Int64Value(60),
				BearerToken:  types.StringNull(),
			},
		},
		{
			name: "unknown_oidc_token",
			model: iam.OIDCTenantTokenEphemeralModel{
				TenantID:     types.StringValue("tnt_1"),
				OIDCToken:    types.StringUnknown(),
				DurationSecs: types.Int64Value(60),
				BearerToken:  types.StringNull(),
			},
		},
		{
			name: "unknown_duration_secs",
			model: iam.OIDCTenantTokenEphemeralModel{
				TenantID:     types.StringValue("tnt_1"),
				OIDCToken:    types.StringValue("oidc.tok"),
				DurationSecs: types.Int64Unknown(),
				BearerToken:  types.StringNull(),
			},
		},
	}

	for _, tc := range cases {
		for _, deferralAllowed := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s_defer_%v", tc.name, deferralAllowed), func(t *testing.T) {
				srv := testutil.NewMockServer()
				var calls atomic.Int32
				srv.Token.IssueTenantTokenWithOIDCFunc = func(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
					calls.Add(1)
					return &iamv1beta.IssueTenantTokenResponse{BearerToken: "nsct_x"}, nil
				}

				r, schemaResp := setupTestOIDCTenantTokenEphemeralResource(t, srv)

				stateVal := tfsdk.State{Schema: schemaResp.Schema}
				if diags := stateVal.Set(ctx, &tc.model); diags.HasError() {
					t.Fatalf("failed to set config: %v", diags)
				}

				var openResp ephemeral.OpenResponse
				openResp.Result = tfsdk.EphemeralResultData{Schema: schemaResp.Schema}
				r.Open(ctx, ephemeral.OpenRequest{
					Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: stateVal.Raw},
					ClientCapabilities: ephemeral.OpenClientCapabilities{
						DeferralAllowed: deferralAllowed,
					},
				}, &openResp)

				if calls.Load() != 0 {
					t.Fatalf("expected 0 API calls when unknown inputs present, got %d", calls.Load())
				}
				if deferralAllowed {
					if openResp.Diagnostics.HasError() {
						t.Fatalf("unexpected error when deferral allowed: %v", openResp.Diagnostics)
					}
					if openResp.Deferred == nil || openResp.Deferred.Reason != ephemeral.DeferredReasonEphemeralResourceConfigUnknown {
						t.Fatalf("expected deferral reason, got %+v", openResp.Deferred)
					}
				} else {
					if openResp.Deferred != nil {
						t.Fatalf("expected no deferral when DeferralAllowed=false")
					}
					if !openResp.Diagnostics.HasError() {
						t.Fatalf("expected error diagnostic when DeferralAllowed=false")
					}
				}
			})
		}
	}
}

func TestOIDCTenantTokenEphemeralResource_Open_ErrorsAndOIDCRedaction(t *testing.T) {
	ctx := context.Background()
	rawOIDC := strings.Join([]string{
		"ey" + "JhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9",
		"ey" + "JzdWIiOiJzZWNyZXQifQ",
		"sigvalue",
	}, ".")

	cases := []struct {
		name       string
		grpcErr    error
		errSummary string
	}{
		{"Unauthenticated", status.Errorf(codes.Unauthenticated, "invalid oidc_token=%s", rawOIDC), "Authorization Failure"},
		{"PermissionDenied", status.Error(codes.PermissionDenied, "issuer not trusted"), "Authorization Failure"},
		{"InvalidArgument", status.Error(codes.InvalidArgument, "invalid duration"), "gRPC Error (InvalidArgument)"},
		{"Unavailable", status.Error(codes.Unavailable, "service unavailable"), "gRPC Error (Unavailable)"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := testutil.NewMockServer()
			srv.Token.IssueTenantTokenWithOIDCFunc = func(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
				return nil, tc.grpcErr
			}

			r, schemaResp := setupTestOIDCTenantTokenEphemeralResource(t, srv)
			inputModel := iam.OIDCTenantTokenEphemeralModel{
				TenantID:     types.StringValue("tnt_1"),
				OIDCToken:    types.StringValue(rawOIDC),
				DurationSecs: types.Int64Null(),
				BearerToken:  types.StringNull(),
			}
			stateVal := tfsdk.State{Schema: schemaResp.Schema}
			_ = stateVal.Set(ctx, &inputModel)

			var openResp ephemeral.OpenResponse
			openResp.Result = tfsdk.EphemeralResultData{Schema: schemaResp.Schema}
			r.Open(ctx, ephemeral.OpenRequest{
				Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: stateVal.Raw},
			}, &openResp)

			if !openResp.Diagnostics.HasError() {
				t.Fatalf("expected error diagnostics for %s", tc.name)
			}
			found := false
			for _, d := range openResp.Diagnostics.Errors() {
				if strings.Contains(d.Summary(), tc.errSummary) {
					found = true
				}
				if strings.Contains(d.Detail(), rawOIDC) || strings.Contains(d.Summary(), rawOIDC) {
					t.Fatalf("OIDC token leaked unredacted in diagnostics: %s / %s", d.Summary(), d.Detail())
				}
			}
			if !found {
				t.Fatalf("expected summary containing %q, got %v", tc.errSummary, openResp.Diagnostics.Errors())
			}
		})
	}
}

func TestOIDCTenantTokenEphemeralResource_ConcurrentRace(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()
	srv.Token.IssueTenantTokenWithOIDCFunc = func(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
		return &iamv1beta.IssueTenantTokenResponse{
			BearerToken: "nsct_" + req.GetTenantId(),
		}, nil
	}

	r, schemaResp := setupTestOIDCTenantTokenEphemeralResource(t, srv)

	const workers = 12
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func(idx int) {
			defer wg.Done()
			tid := fmt.Sprintf("tnt_%d", idx)
			model := iam.OIDCTenantTokenEphemeralModel{
				TenantID:     types.StringValue(tid),
				OIDCToken:    types.StringValue("oidc.jwt.tok"),
				DurationSecs: types.Int64Value(300),
				BearerToken:  types.StringNull(),
			}
			st := tfsdk.State{Schema: schemaResp.Schema}
			if diags := st.Set(ctx, &model); diags.HasError() {
				t.Errorf("worker %d set error: %v", idx, diags)
				return
			}
			var resp ephemeral.OpenResponse
			resp.Result = tfsdk.EphemeralResultData{Schema: schemaResp.Schema}
			r.Open(ctx, ephemeral.OpenRequest{
				Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: st.Raw},
			}, &resp)
			if resp.Diagnostics.HasError() {
				t.Errorf("worker %d open error: %v", idx, resp.Diagnostics)
				return
			}
			var out iam.OIDCTenantTokenEphemeralModel
			if diags := resp.Result.Get(ctx, &out); diags.HasError() {
				t.Errorf("worker %d get error: %v", idx, diags)
				return
			}
			if out.BearerToken.ValueString() != "nsct_"+tid {
				t.Errorf("worker %d bearer mismatch: %q", idx, out.BearerToken.ValueString())
			}
		}(i)
	}
	wg.Wait()
}

func TestOIDCTenantTokenEphemeralResource_DurationSecsValidator(t *testing.T) {
	ctx := context.Background()
	r := iam.NewOIDCTenantTokenEphemeralResource()

	var schemaResp ephemeral.SchemaResponse
	r.Schema(ctx, ephemeral.SchemaRequest{}, &schemaResp)
	if schemaResp.Diagnostics.HasError() {
		t.Fatalf("unexpected schema errors: %v", schemaResp.Diagnostics)
	}

	durAttr := schemaResp.Schema.Attributes["duration_secs"].(schema.Int64Attribute)
	if len(durAttr.Validators) == 0 {
		t.Fatalf("expected at least one validator on duration_secs")
	}

	cases := []struct {
		name      string
		val       types.Int64
		wantValid bool
	}{
		{name: "min_1", val: types.Int64Value(1), wantValid: true},
		{name: "one_day_86400", val: types.Int64Value(86400), wantValid: true},
		{name: "max_protobuf_duration_315576000000", val: types.Int64Value(315576000000), wantValid: true},
		{name: "null", val: types.Int64Null(), wantValid: true},
		{name: "unknown", val: types.Int64Unknown(), wantValid: true},
		{name: "zero", val: types.Int64Value(0), wantValid: false},
		{name: "negative_5", val: types.Int64Value(-5), wantValid: false},
		{name: "above_max_315576000001", val: types.Int64Value(315576000001), wantValid: false},
		{name: "math_max_int64", val: types.Int64Value(math.MaxInt64), wantValid: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var allDiags validator.Int64Response
			for _, v := range durAttr.Validators {
				var vResp validator.Int64Response
				v.ValidateInt64(ctx, validator.Int64Request{
					Path:        path.Root("duration_secs"),
					ConfigValue: tc.val,
				}, &vResp)
				allDiags.Diagnostics.Append(vResp.Diagnostics...)
			}
			hasErr := allDiags.Diagnostics.HasError()
			if tc.wantValid && hasErr {
				t.Errorf("expected value %v to be valid, got error: %v", tc.val, allDiags.Diagnostics)
			}
			if !tc.wantValid && !hasErr {
				t.Errorf("expected value %v to be rejected, but validation succeeded", tc.val)
			}
		})
	}
}

func TestOIDCTenantTokenEphemeralResource_Open_LargeDurationNoOverflow(t *testing.T) {
	ctx := context.Background()
	cases := []int64{
		9223372037,
		10000000000,
		315576000000,
	}

	for _, secs := range cases {
		t.Run(fmt.Sprintf("secs_%d", secs), func(t *testing.T) {
			srv := testutil.NewMockServer()
			var capturedReq *iamv1beta.IssueTenantTokenWithOIDCRequest

			srv.Token.IssueTenantTokenWithOIDCFunc = func(callCtx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
				capturedReq = req
				return &iamv1beta.IssueTenantTokenResponse{
					BearerToken: "nsct_large_duration",
				}, nil
			}

			r, schemaResp := setupTestOIDCTenantTokenEphemeralResource(t, srv)

			inputModel := iam.OIDCTenantTokenEphemeralModel{
				TenantID:     types.StringValue("tnt_target"),
				OIDCToken:    types.StringValue("eyJhbGciOiJSUzI1NiJ9.payload.sig"),
				DurationSecs: types.Int64Value(secs),
				BearerToken:  types.StringNull(),
			}

			stateVal := tfsdk.State{Schema: schemaResp.Schema}
			if diags := stateVal.Set(ctx, &inputModel); diags.HasError() {
				t.Fatalf("failed to set config: %v", diags)
			}

			var openResp ephemeral.OpenResponse
			openResp.Result = tfsdk.EphemeralResultData{Schema: schemaResp.Schema}
			r.Open(ctx, ephemeral.OpenRequest{
				Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: stateVal.Raw},
			}, &openResp)

			if openResp.Diagnostics.HasError() {
				t.Fatalf("unexpected Open error: %v", openResp.Diagnostics)
			}
			dur := capturedReq.GetDuration()
			if dur == nil {
				t.Fatalf("expected non-nil Duration")
			}
			if !dur.IsValid() {
				t.Fatalf("expected valid protobuf Duration, got %v", dur)
			}
			if dur.GetSeconds() != secs || dur.GetNanos() != 0 {
				t.Fatalf("overflow/mismatch: want {Seconds: %d, Nanos: 0}, got {Seconds: %d, Nanos: %d}", secs, dur.GetSeconds(), dur.GetNanos())
			}
		})
	}
}

func TestOIDCTenantTokenEphemeralResource_Open_NilAndEmptyResponseErrors(t *testing.T) {
	ctx := context.Background()

	run := func(t *testing.T, r ephemeral.EphemeralResource) {
		t.Helper()
		var schemaResp ephemeral.SchemaResponse
		r.Schema(ctx, ephemeral.SchemaRequest{}, &schemaResp)
		inputModel := iam.OIDCTenantTokenEphemeralModel{
			TenantID:     types.StringValue("tnt_target"),
			OIDCToken:    types.StringValue("eyJ.oidc.tok"),
			DurationSecs: types.Int64Null(),
			BearerToken:  types.StringNull(),
		}
		st := tfsdk.State{Schema: schemaResp.Schema}
		if diags := st.Set(ctx, &inputModel); diags.HasError() {
			t.Fatalf("set config: %v", diags)
		}
		var openResp ephemeral.OpenResponse
		openResp.Result = tfsdk.EphemeralResultData{Schema: schemaResp.Schema}
		r.Open(ctx, ephemeral.OpenRequest{Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: st.Raw}}, &openResp)
		if !openResp.Diagnostics.HasError() {
			t.Fatal("expected error diagnostic on nil/empty response, got none")
		}
		if !openResp.Result.Raw.IsNull() {
			t.Fatalf("expected unset Result on error, got %v", openResp.Result.Raw)
		}
	}

	t.Run("nil_response_in_process", func(t *testing.T) {
		run(t, iam.NewOIDCTenantTokenEphemeralResourceWithClient(&nilIAMResponseStub{}))
	})

	for _, tc := range []struct {
		name string
		tok  string
	}{
		{"empty_response", ""},
		{"whitespace_response", "  \t "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := testutil.NewMockServer()
			srv.Token.IssueTenantTokenWithOIDCFunc = func(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
				return &iamv1beta.IssueTenantTokenResponse{BearerToken: tc.tok}, nil
			}
			r, _ := setupTestOIDCTenantTokenEphemeralResource(t, srv)
			run(t, r)
		})
	}
}
