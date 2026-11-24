package iam_test

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	iamv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/iam/v1beta"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral/schema"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/bsuv/terraform-provider-namespace/internal/services/iam"
	"github.com/bsuv/terraform-provider-namespace/internal/testutil"
)

func setupTestTenantClientCertificateEphemeralResource(t *testing.T, srv *testutil.MockServer) (ephemeral.EphemeralResource, ephemeral.SchemaResponse) {
	t.Helper()
	cl := testutil.NewTestClient(t, srv)
	r := iam.NewTenantClientCertificateEphemeralResource()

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

func TestTenantClientCertificateEphemeralResource_Schema(t *testing.T) {
	ctx := context.Background()
	r := iam.NewTenantClientCertificateEphemeralResource()

	var metaResp ephemeral.MetadataResponse
	r.Metadata(ctx, ephemeral.MetadataRequest{}, &metaResp)
	if metaResp.TypeName != "namespace_tenant_client_certificate" {
		t.Fatalf("expected type name 'namespace_tenant_client_certificate', got %q", metaResp.TypeName)
	}

	var schemaResp ephemeral.SchemaResponse
	r.Schema(ctx, ephemeral.SchemaRequest{}, &schemaResp)
	if schemaResp.Diagnostics.HasError() {
		t.Fatalf("unexpected schema errors: %v", schemaResp.Diagnostics)
	}

	attrs := schemaResp.Schema.Attributes
	for _, name := range []string{"public_key_pem", "permissions", "client_certificate_pem"} {
		if _, ok := attrs[name]; !ok {
			t.Errorf("missing expected attribute %q", name)
		}
	}
	if _, ok := attrs["private_key_pem"]; ok {
		t.Errorf("unexpected private_key_pem attribute on namespace_tenant_client_certificate")
	}

	pubAttr, ok := attrs["public_key_pem"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("expected public_key_pem to be StringAttribute")
	}
	if !pubAttr.IsRequired() {
		t.Errorf("expected public_key_pem to be Required")
	}
	if pubAttr.IsSensitive() {
		t.Errorf("expected public_key_pem NOT to be Sensitive")
	}

	permAttr, ok := attrs["permissions"].(schema.ListNestedAttribute)
	if !ok {
		t.Fatalf("expected permissions to be ListNestedAttribute")
	}
	if !permAttr.IsOptional() {
		t.Errorf("expected permissions to be Optional")
	}
	nested := permAttr.NestedObject.Attributes
	if _, ok := nested["resource_type"]; !ok || !nested["resource_type"].IsRequired() {
		t.Errorf("expected permissions.resource_type to be Required")
	}
	if _, ok := nested["resource_id"]; !ok || !nested["resource_id"].IsRequired() {
		t.Errorf("expected permissions.resource_id to be Required")
	}
	if _, ok := nested["actions"]; !ok || !nested["actions"].IsRequired() {
		t.Errorf("expected permissions.actions to be Required")
	}

	certAttr := attrs["client_certificate_pem"]
	if !certAttr.IsComputed() || !certAttr.IsSensitive() {
		t.Errorf("expected client_certificate_pem to be Computed and Sensitive")
	}

	// Verify NonEmptyString validator on public_key_pem and resource_type, and NO NonEmptyString on resource_id
	for _, v := range pubAttr.Validators {
		var vResp validator.StringResponse
		v.ValidateString(ctx, validator.StringRequest{
			Path:        path.Root("public_key_pem"),
			ConfigValue: types.StringValue("   "),
		}, &vResp)
		if !vResp.Diagnostics.HasError() {
			t.Errorf("expected NonEmptyString validator on public_key_pem to reject whitespace")
		}
	}

	resTypeAttr := nested["resource_type"].(schema.StringAttribute)
	for _, v := range resTypeAttr.Validators {
		var vResp validator.StringResponse
		v.ValidateString(ctx, validator.StringRequest{
			Path:        path.Root("permissions").AtListIndex(0).AtName("resource_type"),
			ConfigValue: types.StringValue(""),
		}, &vResp)
		if !vResp.Diagnostics.HasError() {
			t.Errorf("expected NonEmptyString validator on permissions.resource_type to reject empty string")
		}
	}

	resIDAttr := nested["resource_id"].(schema.StringAttribute)
	for _, v := range resIDAttr.Validators {
		var vResp validator.StringResponse
		v.ValidateString(ctx, validator.StringRequest{
			Path:        path.Root("permissions").AtListIndex(0).AtName("resource_id"),
			ConfigValue: types.StringValue(""),
		}, &vResp)
		if vResp.Diagnostics.HasError() {
			t.Errorf("expected permissions.resource_id to allow empty wildcard string, got %v", vResp.Diagnostics)
		}
	}
}

func TestTenantClientCertificateEphemeralResource_Configure_NilAndInvalidType(t *testing.T) {
	ctx := context.Background()
	r := iam.NewTenantClientCertificateEphemeralResource()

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
	confR.Configure(ctx, ephemeral.ConfigureRequest{ProviderData: "wrong-type"}, &badResp)
	if !badResp.Diagnostics.HasError() {
		t.Fatalf("expected error on invalid ProviderData type")
	}
}

func TestTenantClientCertificateEphemeralResource_Open_UnconfiguredClient(t *testing.T) {
	ctx := context.Background()
	r := iam.NewTenantClientCertificateEphemeralResource()

	var schemaResp ephemeral.SchemaResponse
	r.Schema(ctx, ephemeral.SchemaRequest{}, &schemaResp)

	_, pubPEM := testutil.GenerateTestECDSAPrivateKey(t)
	inputModel := iam.TenantClientCertificateEphemeralModel{
		PublicKeyPEM:         types.StringValue(pubPEM),
		Permissions:          types.ListNull(iam.AccessGrantPermissionObjectType),
		ClientCertificatePEM: types.StringNull(),
	}

	stateVal := tfsdk.State{Schema: schemaResp.Schema}
	if diags := stateVal.Set(ctx, &inputModel); diags.HasError() {
		t.Fatalf("failed to prepare config: %v", diags)
	}

	var openResp ephemeral.OpenResponse
	openResp.Result = tfsdk.EphemeralResultData{Schema: schemaResp.Schema}

	r.Open(ctx, ephemeral.OpenRequest{
		Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: stateVal.Raw},
	}, &openResp)
	if !openResp.Diagnostics.HasError() {
		t.Fatalf("expected error for unconfigured client")
	}
}

func TestTenantClientCertificateEphemeralResource_Open_Success_DefaultPermissions(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()
	_, pubPEM := testutil.GenerateTestECDSAPrivateKey(t)
	certPEM, _ := testutil.GenerateTestCertificate(t, "tenant-cert")

	var capturedReq *iamv1beta.ExchangeTenantTokenForClientCertRequest
	srv.Tenant.ExchangeTenantTokenForClientCertFunc = func(ctx context.Context, req *iamv1beta.ExchangeTenantTokenForClientCertRequest) (*iamv1beta.ExchangeTenantTokenForClientCertResponse, error) {
		capturedReq = req
		return &iamv1beta.ExchangeTenantTokenForClientCertResponse{
			ClientCertificatePem: certPEM,
		}, nil
	}

	r, schemaResp := setupTestTenantClientCertificateEphemeralResource(t, srv)

	inputModel := iam.TenantClientCertificateEphemeralModel{
		PublicKeyPEM:         types.StringValue(pubPEM),
		Permissions:          types.ListNull(iam.AccessGrantPermissionObjectType),
		ClientCertificatePEM: types.StringNull(),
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
	if capturedReq == nil {
		t.Fatal("expected ExchangeTenantTokenForClientCert to be called")
	}
	if capturedReq.GetPublicKeyPem() != pubPEM {
		t.Errorf("public_key_pem mismatch: got %q", capturedReq.GetPublicKeyPem())
	}
	if len(capturedReq.GetPermissions()) != 0 {
		t.Errorf("expected 0 permissions, got %d", len(capturedReq.GetPermissions()))
	}

	var out iam.TenantClientCertificateEphemeralModel
	if diags := openResp.Result.Get(ctx, &out); diags.HasError() {
		t.Fatalf("failed to get result: %v", diags)
	}
	if out.ClientCertificatePEM.ValueString() != certPEM {
		t.Errorf("client_certificate_pem mismatch")
	}
}

func TestTenantClientCertificateEphemeralResource_Open_Success_WithNarrowedPermissionsAndWildcard(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()
	_, pubPEM := testutil.GenerateTestECDSAPrivateKey(t)
	certPEM, _ := testutil.GenerateTestCertificate(t, "narrowed-cert")

	var capturedReq *iamv1beta.ExchangeTenantTokenForClientCertRequest
	srv.Tenant.ExchangeTenantTokenForClientCertFunc = func(ctx context.Context, req *iamv1beta.ExchangeTenantTokenForClientCertRequest) (*iamv1beta.ExchangeTenantTokenForClientCertResponse, error) {
		capturedReq = req
		return &iamv1beta.ExchangeTenantTokenForClientCertResponse{
			ClientCertificatePem: certPEM,
		}, nil
	}

	r, schemaResp := setupTestTenantClientCertificateEphemeralResource(t, srv)

	perm1, _ := types.ObjectValue(iam.AccessGrantPermissionAttrTypes, map[string]attr.Value{
		"resource_type": types.StringValue("compute/instance"),
		"resource_id":   types.StringValue(""), // wildcard
		"actions":       types.ListValueMust(types.StringType, []attr.Value{types.StringValue("read"), types.StringValue("create")}),
	})
	perm2, _ := types.ObjectValue(iam.AccessGrantPermissionAttrTypes, map[string]attr.Value{
		"resource_type": types.StringValue("vault/object"),
		"resource_id":   types.StringValue("obj_123"),
		"actions":       types.ListValueMust(types.StringType, []attr.Value{types.StringValue("describe")}),
	})

	inputModel := iam.TenantClientCertificateEphemeralModel{
		PublicKeyPEM:         types.StringValue(pubPEM),
		Permissions:          types.ListValueMust(iam.AccessGrantPermissionObjectType, []attr.Value{perm1, perm2}),
		ClientCertificatePEM: types.StringNull(),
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
	if len(capturedReq.GetPermissions()) != 2 {
		t.Fatalf("expected 2 permissions, got %d", len(capturedReq.GetPermissions()))
	}
	if capturedReq.Permissions[0].GetResourceType() != "compute/instance" ||
		capturedReq.Permissions[0].GetResourceId() != "" ||
		len(capturedReq.Permissions[0].GetActions()) != 2 {
		t.Errorf("unexpected permission[0]: %+v", capturedReq.Permissions[0])
	}
	if capturedReq.Permissions[1].GetResourceType() != "vault/object" ||
		capturedReq.Permissions[1].GetResourceId() != "obj_123" ||
		len(capturedReq.Permissions[1].GetActions()) != 1 {
		t.Errorf("unexpected permission[1]: %+v", capturedReq.Permissions[1])
	}
}

func TestTenantClientCertificateEphemeralResource_Open_UnknownDeferralMatrix(t *testing.T) {
	ctx := context.Background()

	knownActions := types.ListValueMust(types.StringType, []attr.Value{types.StringValue("read")})
	knownPerm, _ := types.ObjectValue(iam.AccessGrantPermissionAttrTypes, map[string]attr.Value{
		"resource_type": types.StringValue("compute/instance"),
		"resource_id":   types.StringValue("inst_1"),
		"actions":       knownActions,
	})
	_ = knownPerm

	unknownResourceTypePerm, _ := types.ObjectValue(iam.AccessGrantPermissionAttrTypes, map[string]attr.Value{
		"resource_type": types.StringUnknown(),
		"resource_id":   types.StringValue("inst_1"),
		"actions":       knownActions,
	})
	unknownResourceIDPerm, _ := types.ObjectValue(iam.AccessGrantPermissionAttrTypes, map[string]attr.Value{
		"resource_type": types.StringValue("compute/instance"),
		"resource_id":   types.StringUnknown(),
		"actions":       knownActions,
	})
	unknownActionsListPerm, _ := types.ObjectValue(iam.AccessGrantPermissionAttrTypes, map[string]attr.Value{
		"resource_type": types.StringValue("compute/instance"),
		"resource_id":   types.StringValue("inst_1"),
		"actions":       types.ListUnknown(types.StringType),
	})
	unknownActionElemPerm, _ := types.ObjectValue(iam.AccessGrantPermissionAttrTypes, map[string]attr.Value{
		"resource_type": types.StringValue("compute/instance"),
		"resource_id":   types.StringValue("inst_1"),
		"actions":       types.ListValueMust(types.StringType, []attr.Value{types.StringValue("read"), types.StringUnknown()}),
	})

	cases := []struct {
		name  string
		model iam.TenantClientCertificateEphemeralModel
	}{
		{
			name: "unknown_public_key_pem",
			model: iam.TenantClientCertificateEphemeralModel{
				PublicKeyPEM:         types.StringUnknown(),
				Permissions:          types.ListNull(iam.AccessGrantPermissionObjectType),
				ClientCertificatePEM: types.StringNull(),
			},
		},
		{
			name: "unknown_permissions_list",
			model: iam.TenantClientCertificateEphemeralModel{
				PublicKeyPEM:         types.StringValue("PUB"),
				Permissions:          types.ListUnknown(iam.AccessGrantPermissionObjectType),
				ClientCertificatePEM: types.StringNull(),
			},
		},
		{
			name: "unknown_permission_object_element",
			model: iam.TenantClientCertificateEphemeralModel{
				PublicKeyPEM:         types.StringValue("PUB"),
				Permissions:          types.ListValueMust(iam.AccessGrantPermissionObjectType, []attr.Value{types.ObjectUnknown(iam.AccessGrantPermissionAttrTypes)}),
				ClientCertificatePEM: types.StringNull(),
			},
		},
		{
			name: "unknown_resource_type",
			model: iam.TenantClientCertificateEphemeralModel{
				PublicKeyPEM:         types.StringValue("PUB"),
				Permissions:          types.ListValueMust(iam.AccessGrantPermissionObjectType, []attr.Value{unknownResourceTypePerm}),
				ClientCertificatePEM: types.StringNull(),
			},
		},
		{
			name: "unknown_resource_id",
			model: iam.TenantClientCertificateEphemeralModel{
				PublicKeyPEM:         types.StringValue("PUB"),
				Permissions:          types.ListValueMust(iam.AccessGrantPermissionObjectType, []attr.Value{unknownResourceIDPerm}),
				ClientCertificatePEM: types.StringNull(),
			},
		},
		{
			name: "unknown_actions_list",
			model: iam.TenantClientCertificateEphemeralModel{
				PublicKeyPEM:         types.StringValue("PUB"),
				Permissions:          types.ListValueMust(iam.AccessGrantPermissionObjectType, []attr.Value{unknownActionsListPerm}),
				ClientCertificatePEM: types.StringNull(),
			},
		},
		{
			name: "unknown_action_element",
			model: iam.TenantClientCertificateEphemeralModel{
				PublicKeyPEM:         types.StringValue("PUB"),
				Permissions:          types.ListValueMust(iam.AccessGrantPermissionObjectType, []attr.Value{unknownActionElemPerm}),
				ClientCertificatePEM: types.StringNull(),
			},
		},
	}

	for _, tc := range cases {
		for _, deferralAllowed := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s_defer_%v", tc.name, deferralAllowed), func(t *testing.T) {
				srv := testutil.NewMockServer()
				var calls atomic.Int32
				srv.Tenant.ExchangeTenantTokenForClientCertFunc = func(ctx context.Context, req *iamv1beta.ExchangeTenantTokenForClientCertRequest) (*iamv1beta.ExchangeTenantTokenForClientCertResponse, error) {
					calls.Add(1)
					return &iamv1beta.ExchangeTenantTokenForClientCertResponse{ClientCertificatePem: "CERT"}, nil
				}

				r, schemaResp := setupTestTenantClientCertificateEphemeralResource(t, srv)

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
					t.Fatalf("expected 0 API calls when unknown values present, got %d", calls.Load())
				}

				if deferralAllowed {
					if openResp.Diagnostics.HasError() {
						t.Fatalf("unexpected diagnostics when deferral allowed: %v", openResp.Diagnostics)
					}
					if openResp.Deferred == nil || openResp.Deferred.Reason != ephemeral.DeferredReasonEphemeralResourceConfigUnknown {
						t.Fatalf("expected DeferredReasonEphemeralResourceConfigUnknown, got %+v", openResp.Deferred)
					}
				} else {
					if openResp.Deferred != nil {
						t.Fatalf("expected no deferral when DeferralAllowed=false")
					}
					if !openResp.Diagnostics.HasError() {
						t.Fatalf("expected error diagnostic when DeferralAllowed=false")
					}
					for _, d := range openResp.Diagnostics.Errors() {
						if strings.Contains(d.Summary(), "Value Conversion Error") {
							t.Fatalf("unexpected Value Conversion Error: %s - %s", d.Summary(), d.Detail())
						}
					}
				}
			})
		}
	}
}

func TestTenantClientCertificateEphemeralResource_Open_NullElementsSkipped(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	var capturedReq *iamv1beta.ExchangeTenantTokenForClientCertRequest
	srv.Tenant.ExchangeTenantTokenForClientCertFunc = func(ctx context.Context, req *iamv1beta.ExchangeTenantTokenForClientCertRequest) (*iamv1beta.ExchangeTenantTokenForClientCertResponse, error) {
		capturedReq = req
		return &iamv1beta.ExchangeTenantTokenForClientCertResponse{ClientCertificatePem: "CERT"}, nil
	}

	r, schemaResp := setupTestTenantClientCertificateEphemeralResource(t, srv)

	permWithNullAction, _ := types.ObjectValue(iam.AccessGrantPermissionAttrTypes, map[string]attr.Value{
		"resource_type": types.StringValue("compute/instance"),
		"resource_id":   types.StringValue("inst_1"),
		"actions":       types.ListValueMust(types.StringType, []attr.Value{types.StringNull(), types.StringValue("read")}),
	})

	inputModel := iam.TenantClientCertificateEphemeralModel{
		PublicKeyPEM: types.StringValue("PUB"),
		Permissions: types.ListValueMust(iam.AccessGrantPermissionObjectType, []attr.Value{
			types.ObjectNull(iam.AccessGrantPermissionAttrTypes),
			permWithNullAction,
		}),
		ClientCertificatePEM: types.StringNull(),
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
		t.Fatalf("unexpected error when skipping null elements: %v", openResp.Diagnostics)
	}
	if len(capturedReq.GetPermissions()) != 1 {
		t.Fatalf("expected 1 permission after skipping null element, got %d", len(capturedReq.GetPermissions()))
	}
	if len(capturedReq.Permissions[0].GetActions()) != 1 || capturedReq.Permissions[0].Actions[0] != "read" {
		t.Fatalf("expected [read] after skipping null action, got %v", capturedReq.Permissions[0].GetActions())
	}
}

func TestTenantClientCertificateEphemeralResource_Open_ErrorsAndRedaction(t *testing.T) {
	ctx := context.Background()
	leakedSecret := "nsct_super_secret_token_999"

	cases := []struct {
		name       string
		grpcErr    error
		errSummary string
	}{
		{"Unauthenticated", status.Error(codes.Unauthenticated, "bad token "+leakedSecret), "Authorization Failure"},
		{"PermissionDenied", status.Error(codes.PermissionDenied, "permission broader than caller"), "Authorization Failure"},
		{"InvalidArgument", status.Error(codes.InvalidArgument, "invalid PUBLIC KEY pem"), "gRPC Error (InvalidArgument)"},
		{"Unavailable", status.Error(codes.Unavailable, "backend unavailable"), "gRPC Error (Unavailable)"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := testutil.NewMockServer()
			srv.Tenant.ExchangeTenantTokenForClientCertFunc = func(ctx context.Context, req *iamv1beta.ExchangeTenantTokenForClientCertRequest) (*iamv1beta.ExchangeTenantTokenForClientCertResponse, error) {
				return nil, tc.grpcErr
			}

			r, schemaResp := setupTestTenantClientCertificateEphemeralResource(t, srv)
			inputModel := iam.TenantClientCertificateEphemeralModel{
				PublicKeyPEM:         types.StringValue("PUB"),
				Permissions:          types.ListNull(iam.AccessGrantPermissionObjectType),
				ClientCertificatePEM: types.StringNull(),
			}
			stateVal := tfsdk.State{Schema: schemaResp.Schema}
			_ = stateVal.Set(ctx, &inputModel)

			var openResp ephemeral.OpenResponse
			openResp.Result = tfsdk.EphemeralResultData{Schema: schemaResp.Schema}
			r.Open(ctx, ephemeral.OpenRequest{
				Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: stateVal.Raw},
			}, &openResp)

			if !openResp.Diagnostics.HasError() {
				t.Fatalf("expected error diagnostic for %s", tc.name)
			}
			found := false
			for _, d := range openResp.Diagnostics.Errors() {
				if strings.Contains(d.Summary(), tc.errSummary) {
					found = true
				}
				if strings.Contains(d.Detail(), leakedSecret) || strings.Contains(d.Summary(), leakedSecret) {
					t.Fatalf("secret leaked in diagnostics: %s / %s", d.Summary(), d.Detail())
				}
			}
			if !found {
				t.Fatalf("expected summary containing %q, got %v", tc.errSummary, openResp.Diagnostics.Errors())
			}
		})
	}
}

func TestTenantClientCertificateEphemeralResource_ConcurrentRace(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()
	srv.Tenant.ExchangeTenantTokenForClientCertFunc = func(ctx context.Context, req *iamv1beta.ExchangeTenantTokenForClientCertRequest) (*iamv1beta.ExchangeTenantTokenForClientCertResponse, error) {
		return &iamv1beta.ExchangeTenantTokenForClientCertResponse{
			ClientCertificatePem: "CERT-" + req.GetPublicKeyPem(),
		}, nil
	}

	r, schemaResp := setupTestTenantClientCertificateEphemeralResource(t, srv)

	const workers = 12
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func(idx int) {
			defer wg.Done()
			pub := fmt.Sprintf("PUB-%d", idx)
			model := iam.TenantClientCertificateEphemeralModel{
				PublicKeyPEM:         types.StringValue(pub),
				Permissions:          types.ListNull(iam.AccessGrantPermissionObjectType),
				ClientCertificatePEM: types.StringNull(),
			}
			st := tfsdk.State{Schema: schemaResp.Schema}
			if diags := st.Set(ctx, &model); diags.HasError() {
				t.Errorf("worker %d state set error: %v", idx, diags)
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
			var out iam.TenantClientCertificateEphemeralModel
			if diags := resp.Result.Get(ctx, &out); diags.HasError() {
				t.Errorf("worker %d get result error: %v", idx, diags)
				return
			}
			if out.ClientCertificatePEM.ValueString() != "CERT-"+pub {
				t.Errorf("worker %d cert mismatch: %q", idx, out.ClientCertificatePEM.ValueString())
			}
		}(i)
	}
	wg.Wait()
}

type nilIAMResponseStub struct {
	iam.ServiceClient
}

func (s *nilIAMResponseStub) ExchangeTenantTokenForClientCert(context.Context, *iamv1beta.ExchangeTenantTokenForClientCertRequest) (*iamv1beta.ExchangeTenantTokenForClientCertResponse, error) {
	return nil, nil
}
func (s *nilIAMResponseStub) IssueTenantTokenWithOIDC(context.Context, *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
	return nil, nil
}
func (s *nilIAMResponseStub) IssueTenantClientCertificate(context.Context, *iamv1beta.IssueTenantClientCertificateRequest) (*iamv1beta.IssueTenantClientCertificateResponse, error) {
	return nil, nil
}
func (s *nilIAMResponseStub) IssueTenantToken(context.Context, *iamv1beta.IssueTenantTokenRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
	return nil, nil
}
func (s *nilIAMResponseStub) IssueIdToken(context.Context, *iamv1beta.IssueIdTokenRequest) (*iamv1beta.IssueIdTokenResponse, error) {
	return nil, nil
}

func TestTenantClientCertificateEphemeralResource_Open_NilAndEmptyResponseErrors(t *testing.T) {
	ctx := context.Background()

	run := func(t *testing.T, r ephemeral.EphemeralResource) {
		t.Helper()
		var schemaResp ephemeral.SchemaResponse
		r.Schema(ctx, ephemeral.SchemaRequest{}, &schemaResp)
		inputModel := iam.TenantClientCertificateEphemeralModel{
			PublicKeyPEM:         types.StringValue("PUB"),
			Permissions:          types.ListNull(iam.AccessGrantPermissionObjectType),
			ClientCertificatePEM: types.StringNull(),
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
		run(t, iam.NewTenantClientCertificateEphemeralResourceWithClient(&nilIAMResponseStub{}))
	})

	for _, tc := range []struct {
		name string
		pem  string
	}{
		{"empty_response", ""},
		{"whitespace_response", "   \n\t "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := testutil.NewMockServer()
			srv.Tenant.ExchangeTenantTokenForClientCertFunc = func(ctx context.Context, req *iamv1beta.ExchangeTenantTokenForClientCertRequest) (*iamv1beta.ExchangeTenantTokenForClientCertResponse, error) {
				return &iamv1beta.ExchangeTenantTokenForClientCertResponse{ClientCertificatePem: tc.pem}, nil
			}
			r, _ := setupTestTenantClientCertificateEphemeralResource(t, srv)
			run(t, r)
		})
	}
}
