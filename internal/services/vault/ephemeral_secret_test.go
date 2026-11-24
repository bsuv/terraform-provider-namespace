package vault_test

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	vaultv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/vault/v1beta"
	stdlib "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/stdlib"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/bsuv/terraform-provider-namespace/internal/services/vault"
	"github.com/bsuv/terraform-provider-namespace/internal/testutil"
)

func setupTestSecretEphemeralResource(t *testing.T, srv *testutil.MockServer) (ephemeral.EphemeralResource, ephemeral.SchemaResponse) {
	t.Helper()
	cl := testutil.NewTestClient(t, srv)
	r := vault.NewSecretEphemeralResource()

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

func makeSecretEphemeralOpenReq(t *testing.T, ctx context.Context, schemaResp ephemeral.SchemaResponse, model vault.SecretEphemeralModel, deferralAllowed bool) ephemeral.OpenRequest {
	t.Helper()
	st := tfsdk.State{Schema: schemaResp.Schema}
	if diags := st.Set(ctx, &model); diags.HasError() {
		t.Fatalf("failed to prepare config state: %v", diags)
	}
	return ephemeral.OpenRequest{
		Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: st.Raw},
		ClientCapabilities: ephemeral.OpenClientCapabilities{
			DeferralAllowed: deferralAllowed,
		},
	}
}

func TestSecretEphemeralResource_Schema(t *testing.T) {
	ctx := context.Background()
	r := vault.NewSecretEphemeralResource()

	if _, ok := r.(ephemeral.EphemeralResourceWithRenew); ok {
		t.Fatal("ephemeral namespace_vault_secret must be Open-only (must not implement Renew)")
	}
	if _, ok := r.(ephemeral.EphemeralResourceWithClose); ok {
		t.Fatal("ephemeral namespace_vault_secret must be Open-only (must not implement Close)")
	}

	var metaResp ephemeral.MetadataResponse
	r.Metadata(ctx, ephemeral.MetadataRequest{}, &metaResp)
	if metaResp.TypeName != "namespace_vault_secret" {
		t.Fatalf("expected type name 'namespace_vault_secret', got %q", metaResp.TypeName)
	}

	var schemaResp ephemeral.SchemaResponse
	r.Schema(ctx, ephemeral.SchemaRequest{}, &schemaResp)
	if schemaResp.Diagnostics.HasError() {
		t.Fatalf("unexpected schema diagnostics: %v", schemaResp.Diagnostics)
	}

	attrs := schemaResp.Schema.Attributes
	for _, name := range []string{"object_id", "value", "description", "version", "created_at", "deleted_at", "labels"} {
		if _, ok := attrs[name]; !ok {
			t.Errorf("missing expected attribute %q", name)
		}
	}

	if !attrs["object_id"].IsRequired() {
		t.Error("expected object_id to be Required")
	}
	if !attrs["value"].IsComputed() || !attrs["value"].IsSensitive() {
		t.Error("expected value to be Computed and Sensitive")
	}
	for _, computedName := range []string{"description", "version", "created_at", "deleted_at", "labels"} {
		if !attrs[computedName].IsComputed() {
			t.Errorf("expected %q to be Computed", computedName)
		}
	}
}

func TestSecretEphemeralResource_Configure_InvalidType(t *testing.T) {
	ctx := context.Background()
	r := vault.NewSecretEphemeralResource()

	confR, ok := r.(ephemeral.EphemeralResourceWithConfigure)
	if !ok {
		t.Fatal("expected EphemeralResourceWithConfigure")
	}

	var confResp ephemeral.ConfigureResponse
	confR.Configure(ctx, ephemeral.ConfigureRequest{
		ProviderData: "invalid-client",
	}, &confResp)
	if !confResp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic for invalid configure provider data")
	}
}

func TestSecretEphemeralResource_Open_Unconfigured(t *testing.T) {
	ctx := context.Background()
	r := vault.NewSecretEphemeralResource()
	var schemaResp ephemeral.SchemaResponse
	r.Schema(ctx, ephemeral.SchemaRequest{}, &schemaResp)

	req := makeSecretEphemeralOpenReq(t, ctx, schemaResp, vault.SecretEphemeralModel{
		ObjectID:    types.StringValue("sec-123"),
		Value:       types.StringNull(),
		Description: types.StringNull(),
		Version:     types.StringNull(),
		CreatedAt:   types.StringNull(),
		DeletedAt:   types.StringNull(),
		Labels:      types.MapNull(types.StringType),
	}, false)

	resp := &ephemeral.OpenResponse{
		Result: tfsdk.EphemeralResultData{Schema: schemaResp.Schema},
	}
	r.Open(ctx, req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic when opening unconfigured ephemeral resource")
	}
	if !strings.Contains(resp.Diagnostics.Errors()[0].Summary(), "Unconfigured Client") {
		t.Errorf("expected Unconfigured Client diagnostic, got %q", resp.Diagnostics.Errors()[0].Summary())
	}
}

func TestSecretEphemeralResource_Open_Success(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()
	createdTime := time.Date(2026, 9, 1, 12, 30, 0, 0, time.UTC)
	expectedSecret := "ephemeral_plaintext_secret_98765"

	srv.Vault.DescribeObjectFunc = func(ctx context.Context, req *vaultv1beta.DescribeObjectRequest) (*vaultv1beta.DescribeObjectResponse, error) {
		if req.GetObjectId() != "sec-revealable" {
			t.Errorf("expected ObjectId 'sec-revealable', got %q", req.GetObjectId())
		}
		return &vaultv1beta.DescribeObjectResponse{
			Metadata: &vaultv1beta.VaultObjectMetadata{
				ObjectId:    "sec-revealable",
				Description: "DB password",
				Version:     "v42",
				CreatedAt:   timestamppb.New(createdTime),
				Labels: []*stdlib.Label{
					{Name: "env", Value: "prod"},
					nil,
					{Name: "", Value: "ignored"},
					{Name: "team", Value: "core"},
				},
			},
			Value: expectedSecret,
		}, nil
	}

	r, schemaResp := setupTestSecretEphemeralResource(t, srv)
	req := makeSecretEphemeralOpenReq(t, ctx, schemaResp, vault.SecretEphemeralModel{
		ObjectID:    types.StringValue("sec-revealable"),
		Value:       types.StringNull(),
		Description: types.StringNull(),
		Version:     types.StringNull(),
		CreatedAt:   types.StringNull(),
		DeletedAt:   types.StringNull(),
		Labels:      types.MapNull(types.StringType),
	}, false)
	resp := &ephemeral.OpenResponse{
		Result: tfsdk.EphemeralResultData{Schema: schemaResp.Schema},
	}

	r.Open(ctx, req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected open diagnostics: %v", resp.Diagnostics)
	}

	var out vault.SecretEphemeralModel
	if diags := resp.Result.Get(ctx, &out); diags.HasError() {
		t.Fatalf("failed to read result: %v", diags)
	}

	if out.ObjectID.ValueString() != "sec-revealable" {
		t.Errorf("expected ObjectID 'sec-revealable', got %q", out.ObjectID.ValueString())
	}
	if out.Value.ValueString() != expectedSecret {
		t.Errorf("expected Value %q, got %q", expectedSecret, out.Value.ValueString())
	}
	if out.Description.ValueString() != "DB password" {
		t.Errorf("expected Description 'DB password', got %q", out.Description.ValueString())
	}
	if out.Version.ValueString() != "v42" {
		t.Errorf("expected Version 'v42', got %q", out.Version.ValueString())
	}
	if out.CreatedAt.ValueString() != createdTime.Format(time.RFC3339Nano) {
		t.Errorf("expected CreatedAt %q, got %q", createdTime.Format(time.RFC3339Nano), out.CreatedAt.ValueString())
	}
	if !out.DeletedAt.IsNull() {
		t.Errorf("expected DeletedAt null, got %v", out.DeletedAt)
	}

	var labelsMap map[string]string
	if diags := out.Labels.ElementsAs(ctx, &labelsMap, false); diags.HasError() {
		t.Fatalf("failed to extract labels: %v", diags)
	}
	if len(labelsMap) != 2 || labelsMap["env"] != "prod" || labelsMap["team"] != "core" {
		t.Errorf("unexpected labels map: %v", labelsMap)
	}
}

func TestSecretEphemeralResource_Open_NonRevealable_Rejected(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	srv.Vault.DescribeObjectFunc = func(ctx context.Context, req *vaultv1beta.DescribeObjectRequest) (*vaultv1beta.DescribeObjectResponse, error) {
		return &vaultv1beta.DescribeObjectResponse{
			Metadata: &vaultv1beta.VaultObjectMetadata{
				ObjectId:  "sec-non-revealable",
				Version:   "v1",
				CreatedAt: timestamppb.Now(),
			},
			Value: "", // Proto behavior when revealable == false
		}, nil
	}

	r, schemaResp := setupTestSecretEphemeralResource(t, srv)
	req := makeSecretEphemeralOpenReq(t, ctx, schemaResp, vault.SecretEphemeralModel{
		ObjectID:    types.StringValue("sec-non-revealable"),
		Value:       types.StringNull(),
		Description: types.StringNull(),
		Version:     types.StringNull(),
		CreatedAt:   types.StringNull(),
		DeletedAt:   types.StringNull(),
		Labels:      types.MapNull(types.StringType),
	}, false)
	resp := &ephemeral.OpenResponse{
		Result: tfsdk.EphemeralResultData{Schema: schemaResp.Schema},
	}

	r.Open(ctx, req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic for non-revealable secret")
	}
	if !strings.Contains(resp.Diagnostics.Errors()[0].Summary(), "Vault Secret Value Not Revealable") {
		t.Errorf("expected 'Vault Secret Value Not Revealable' summary, got %q", resp.Diagnostics.Errors()[0].Summary())
	}
}

func TestSecretEphemeralResource_Open_SoftDeleted_Rejected(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()
	leakedValue := "do-not-expose-soft-deleted-secret"

	srv.Vault.DescribeObjectFunc = func(ctx context.Context, req *vaultv1beta.DescribeObjectRequest) (*vaultv1beta.DescribeObjectResponse, error) {
		return &vaultv1beta.DescribeObjectResponse{
			Metadata: &vaultv1beta.VaultObjectMetadata{
				ObjectId:  "sec-deleted",
				Version:   "v1",
				CreatedAt: timestamppb.Now(),
				DeletedAt: timestamppb.Now(),
			},
			Value: leakedValue,
		}, nil
	}

	r, schemaResp := setupTestSecretEphemeralResource(t, srv)
	req := makeSecretEphemeralOpenReq(t, ctx, schemaResp, vault.SecretEphemeralModel{
		ObjectID:    types.StringValue("sec-deleted"),
		Value:       types.StringNull(),
		Description: types.StringNull(),
		Version:     types.StringNull(),
		CreatedAt:   types.StringNull(),
		DeletedAt:   types.StringNull(),
		Labels:      types.MapNull(types.StringType),
	}, false)
	resp := &ephemeral.OpenResponse{
		Result: tfsdk.EphemeralResultData{Schema: schemaResp.Schema},
	}

	r.Open(ctx, req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic for soft-deleted secret")
	}
	if !strings.Contains(resp.Diagnostics.Errors()[0].Summary(), "Vault Secret Deleted") {
		t.Errorf("expected 'Vault Secret Deleted' summary, got %q", resp.Diagnostics.Errors()[0].Summary())
	}
	for _, d := range resp.Diagnostics {
		if strings.Contains(d.Summary()+d.Detail(), leakedValue) {
			t.Fatal("SECURITY VIOLATION: secret value leaked into diagnostics")
		}
	}
}

func TestSecretEphemeralResource_Open_NotFound_Error(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	srv.Vault.DescribeObjectFunc = func(ctx context.Context, req *vaultv1beta.DescribeObjectRequest) (*vaultv1beta.DescribeObjectResponse, error) {
		return nil, status.Error(codes.NotFound, "object does not exist")
	}

	r, schemaResp := setupTestSecretEphemeralResource(t, srv)
	req := makeSecretEphemeralOpenReq(t, ctx, schemaResp, vault.SecretEphemeralModel{
		ObjectID:    types.StringValue("sec-missing"),
		Value:       types.StringNull(),
		Description: types.StringNull(),
		Version:     types.StringNull(),
		CreatedAt:   types.StringNull(),
		DeletedAt:   types.StringNull(),
		Labels:      types.MapNull(types.StringType),
	}, false)
	resp := &ephemeral.OpenResponse{
		Result: tfsdk.EphemeralResultData{Schema: schemaResp.Schema},
	}

	r.Open(ctx, req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic on codes.NotFound (must not pass silently)")
	}
	if !strings.Contains(resp.Diagnostics.Errors()[0].Summary(), "Not Found") {
		t.Errorf("expected Not Found summary, got %q", resp.Diagnostics.Errors()[0].Summary())
	}
}

func TestSecretEphemeralResource_Open_UnknownObjectID_DeferralMatrix(t *testing.T) {
	ctx := context.Background()

	for _, deferralAllowed := range []bool{true, false} {
		name := "DeferralAllowed_false"
		if deferralAllowed {
			name = "DeferralAllowed_true"
		}
		t.Run(name, func(t *testing.T) {
			srv := testutil.NewMockServer()
			var rpcCalls atomic.Int32
			srv.Vault.DescribeObjectFunc = func(ctx context.Context, req *vaultv1beta.DescribeObjectRequest) (*vaultv1beta.DescribeObjectResponse, error) {
				rpcCalls.Add(1)
				return nil, status.Error(codes.Internal, "should not be called")
			}

			r, schemaResp := setupTestSecretEphemeralResource(t, srv)
			rawObj := tftypes.NewValue(schemaResp.Schema.Type().TerraformType(ctx), map[string]tftypes.Value{
				"object_id":   tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
				"value":       tftypes.NewValue(tftypes.String, nil),
				"description": tftypes.NewValue(tftypes.String, nil),
				"version":     tftypes.NewValue(tftypes.String, nil),
				"created_at":  tftypes.NewValue(tftypes.String, nil),
				"deleted_at":  tftypes.NewValue(tftypes.String, nil),
				"labels":      tftypes.NewValue(tftypes.Map{ElementType: tftypes.String}, nil),
			})

			req := ephemeral.OpenRequest{
				Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: rawObj},
				ClientCapabilities: ephemeral.OpenClientCapabilities{
					DeferralAllowed: deferralAllowed,
				},
			}
			resp := &ephemeral.OpenResponse{
				Result: tfsdk.EphemeralResultData{Schema: schemaResp.Schema},
			}

			r.Open(ctx, req, resp)

			if rpcCalls.Load() != 0 {
				t.Fatalf("expected 0 RPC calls for unknown object_id, got %d", rpcCalls.Load())
			}

			if deferralAllowed {
				if resp.Diagnostics.HasError() {
					t.Fatalf("expected no error diagnostics when deferral allowed, got %v", resp.Diagnostics)
				}
				if resp.Deferred == nil || resp.Deferred.Reason != ephemeral.DeferredReasonEphemeralResourceConfigUnknown {
					t.Fatalf("expected DeferredReasonEphemeralResourceConfigUnknown, got %+v", resp.Deferred)
				}
			} else {
				if resp.Deferred != nil {
					t.Fatalf("expected Deferred == nil when deferral not allowed, got %+v", resp.Deferred)
				}
				if !resp.Diagnostics.HasError() {
					t.Fatal("expected error diagnostic when deferral is not allowed")
				}
				if !strings.Contains(resp.Diagnostics.Errors()[0].Summary(), "Unknown Ephemeral Resource Configuration") {
					t.Errorf("expected Unknown Ephemeral Resource Configuration summary, got %q", resp.Diagnostics.Errors()[0].Summary())
				}
			}
		})
	}
}

func TestSecretEphemeralResource_Open_ConcurrentStress(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	srv.Vault.DescribeObjectFunc = func(ctx context.Context, req *vaultv1beta.DescribeObjectRequest) (*vaultv1beta.DescribeObjectResponse, error) {
		return &vaultv1beta.DescribeObjectResponse{
			Metadata: &vaultv1beta.VaultObjectMetadata{
				ObjectId:  req.GetObjectId(),
				Version:   "v1",
				CreatedAt: timestamppb.Now(),
			},
			Value: "secret-for-" + req.GetObjectId(),
		}, nil
	}

	r, schemaResp := setupTestSecretEphemeralResource(t, srv)

	const total = 50
	var wg sync.WaitGroup
	var okCount atomic.Int32
	for i := 0; i < total; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			id := fmt.Sprintf("sec-%02d", idx)
			req := makeSecretEphemeralOpenReq(t, ctx, schemaResp, vault.SecretEphemeralModel{
				ObjectID:    types.StringValue(id),
				Value:       types.StringNull(),
				Description: types.StringNull(),
				Version:     types.StringNull(),
				CreatedAt:   types.StringNull(),
				DeletedAt:   types.StringNull(),
				Labels:      types.MapNull(types.StringType),
			}, false)
			resp := &ephemeral.OpenResponse{
				Result: tfsdk.EphemeralResultData{Schema: schemaResp.Schema},
			}
			r.Open(ctx, req, resp)
			if resp.Diagnostics.HasError() {
				return
			}
			var out vault.SecretEphemeralModel
			if diags := resp.Result.Get(ctx, &out); !diags.HasError() && out.Value.ValueString() == "secret-for-"+id {
				okCount.Add(1)
			}
		}(i)
	}
	wg.Wait()

	if okCount.Load() != total {
		t.Fatalf("expected %d successful concurrent ephemeral opens, got %d", total, okCount.Load())
	}
}
