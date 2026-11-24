package iam_test

import (
	"context"
	"math/rand"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	iamv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/iam/v1beta"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/bsuv/terraform-provider-namespace/internal/services/iam"
	"github.com/bsuv/terraform-provider-namespace/internal/testutil"
)

func setupTestDataSourceRevokableTokens(t *testing.T, srv *testutil.MockServer) (datasource.DataSource, datasource.SchemaResponse) {
	t.Helper()
	cl := testutil.NewTestClient(t, srv)
	d := iam.NewRevokableTokensDataSource()

	ctx := context.Background()
	var schemaResp datasource.SchemaResponse
	d.Schema(ctx, datasource.SchemaRequest{}, &schemaResp)
	if schemaResp.Diagnostics.HasError() {
		t.Fatalf("unexpected schema diagnostics: %v", schemaResp.Diagnostics)
	}

	var confResp datasource.ConfigureResponse
	if confD, ok := d.(datasource.DataSourceWithConfigure); ok {
		confD.Configure(ctx, datasource.ConfigureRequest{
			ProviderData: cl,
		}, &confResp)
		if confResp.Diagnostics.HasError() {
			t.Fatalf("unexpected configure diagnostics: %v", confResp.Diagnostics)
		}
	}

	return d, schemaResp
}

func readRevokableTokens(t *testing.T, ctx context.Context, d datasource.DataSource, schemaResp datasource.SchemaResponse, includeRevoked types.Bool, deferralAllowed bool) (iam.RevokableTokensDataSourceModel, datasource.ReadResponse) {
	t.Helper()
	configModel := iam.RevokableTokensDataSourceModel{
		ID:             types.StringNull(),
		IncludeRevoked: includeRevoked,
		Tokens:         nil,
	}
	configState := tfsdk.State{Schema: schemaResp.Schema}
	if diags := configState.Set(ctx, &configModel); diags.HasError() {
		t.Fatalf("failed to set config: %v", diags)
	}

	req := datasource.ReadRequest{
		Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw},
		ClientCapabilities: datasource.ReadClientCapabilities{
			DeferralAllowed: deferralAllowed,
		},
	}
	resp := datasource.ReadResponse{
		State: tfsdk.State{Schema: schemaResp.Schema},
	}
	d.Read(ctx, req, &resp)

	var state iam.RevokableTokensDataSourceModel
	if !resp.Diagnostics.HasError() && resp.Deferred == nil && !resp.State.Raw.IsNull() {
		if diags := resp.State.Get(ctx, &state); diags.HasError() {
			t.Fatalf("failed to get state: %v", diags)
		}
	}
	return state, resp
}

func TestRevokableTokensDataSource_Schema_MetadataOnly(t *testing.T) {
	ctx := context.Background()
	d := iam.NewRevokableTokensDataSource()

	var metaResp datasource.MetadataResponse
	d.Metadata(ctx, datasource.MetadataRequest{}, &metaResp)
	if metaResp.TypeName != "namespace_revokable_tokens" {
		t.Fatalf("expected type name 'namespace_revokable_tokens', got %q", metaResp.TypeName)
	}

	var schemaResp datasource.SchemaResponse
	d.Schema(ctx, datasource.SchemaRequest{}, &schemaResp)
	if schemaResp.Diagnostics.HasError() {
		t.Fatalf("unexpected schema errors: %v", schemaResp.Diagnostics)
	}

	attrs := schemaResp.Schema.Attributes
	if _, ok := attrs["id"]; !ok || !attrs["id"].IsComputed() {
		t.Errorf("expected Computed id attribute")
	}
	if _, ok := attrs["include_revoked"]; !ok || !attrs["include_revoked"].IsOptional() {
		t.Errorf("expected Optional include_revoked attribute")
	}

	tokensAttr, ok := attrs["tokens"].(schema.ListNestedAttribute)
	if !ok || !tokensAttr.IsComputed() {
		t.Fatalf("expected Computed tokens ListNestedAttribute")
	}

	tokenNested := tokensAttr.NestedObject.Attributes
	expectedTokenAttrs := []string{
		"token_id", "tenant_id", "name", "description",
		"created_at", "expires_at", "revoked_at",
		"revoked_by_actor_id", "creator_actor_id",
		"scope", "state", "permissions",
	}
	for _, name := range expectedTokenAttrs {
		if _, exists := tokenNested[name]; !exists {
			t.Errorf("missing expected token attribute %q", name)
		}
	}

	// Metadata-only security invariant: must NEVER expose bearer/secret attributes
	for _, forbidden := range []string{"bearer_token", "secret", "token_value", "private_key", "private_key_pem", "token"} {
		if _, exists := tokenNested[forbidden]; exists {
			t.Fatalf("SECURITY VIOLATION: forbidden secret attribute %q found in tokens schema", forbidden)
		}
		if _, exists := attrs[forbidden]; exists {
			t.Fatalf("SECURITY VIOLATION: forbidden secret attribute %q found in top-level schema", forbidden)
		}
	}

	permAttr, ok := tokenNested["permissions"].(schema.ListNestedAttribute)
	if !ok || !permAttr.IsComputed() {
		t.Fatalf("expected Computed permissions ListNestedAttribute")
	}
	for _, name := range []string{"resource_type", "resource_id", "actions"} {
		if _, exists := permAttr.NestedObject.Attributes[name]; !exists {
			t.Errorf("missing expected permissions attribute %q", name)
		}
	}
}

func TestRevokableTokensDataSource_Configure_And_UnconfiguredClient(t *testing.T) {
	ctx := context.Background()
	d := iam.NewRevokableTokensDataSource()
	confD := d.(datasource.DataSourceWithConfigure)

	var nilResp datasource.ConfigureResponse
	confD.Configure(ctx, datasource.ConfigureRequest{ProviderData: nil}, &nilResp)
	if nilResp.Diagnostics.HasError() {
		t.Fatalf("expected no diagnostics on nil ProviderData, got %v", nilResp.Diagnostics)
	}

	var badResp datasource.ConfigureResponse
	confD.Configure(ctx, datasource.ConfigureRequest{ProviderData: 999}, &badResp)
	if !badResp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic for invalid configure provider data")
	}

	var schemaResp datasource.SchemaResponse
	d.Schema(ctx, datasource.SchemaRequest{}, &schemaResp)
	_, readResp := readRevokableTokens(t, ctx, d, schemaResp, types.BoolNull(), false)
	if !readResp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic when reading with unconfigured client")
	}
}

func TestRevokableTokensDataSource_Read_DeferralUnknownIncludeRevoked(t *testing.T) {
	ctx := context.Background()

	for _, deferralAllowed := range []bool{true, false} {
		srv := testutil.NewMockServer()
		var calls atomic.Int32
		srv.Token.ListRevokableTokensFunc = func(ctx context.Context, req *iamv1beta.ListRevokableTokensRequest) (*iamv1beta.ListRevokableTokensResponse, error) {
			calls.Add(1)
			return &iamv1beta.ListRevokableTokensResponse{}, nil
		}

		d, schemaResp := setupTestDataSourceRevokableTokens(t, srv)
		_, resp := readRevokableTokens(t, ctx, d, schemaResp, types.BoolUnknown(), deferralAllowed)

		if calls.Load() != 0 {
			t.Fatalf("expected 0 API calls on unknown include_revoked (defer=%v), got %d", deferralAllowed, calls.Load())
		}
		if deferralAllowed {
			if resp.Diagnostics.HasError() {
				t.Fatalf("unexpected diagnostics when deferral allowed: %v", resp.Diagnostics)
			}
			if resp.Deferred == nil || resp.Deferred.Reason != datasource.DeferredReasonDataSourceConfigUnknown {
				t.Fatalf("expected DeferredReasonDataSourceConfigUnknown, got %+v", resp.Deferred)
			}
		} else {
			if resp.Deferred != nil {
				t.Fatalf("expected no deferral when DeferralAllowed=false")
			}
			if !resp.Diagnostics.HasError() {
				t.Fatalf("expected error diagnostic when DeferralAllowed=false")
			}
		}
	}
}

func TestRevokableTokensDataSource_Read_MultiPage_IncludeRevoked_And_DeterministicSort(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	cursorPage2 := []byte{0x00, 0xff, 0x01, 'p', '2'}
	cursorPage3 := []byte{0x00, 0xfe, 0x02, 'p', '3'}

	t1 := time.Date(2026, 11, 20, 10, 0, 0, 100, time.UTC)
	t2 := time.Date(2026, 11, 20, 11, 0, 0, 0, time.UTC)

	var seenRequests []*iamv1beta.ListRevokableTokensRequest
	var mu sync.Mutex

	srv.Token.ListRevokableTokensFunc = func(ctx context.Context, req *iamv1beta.ListRevokableTokensRequest) (*iamv1beta.ListRevokableTokensResponse, error) {
		mu.Lock()
		seenRequests = append(seenRequests, req)
		mu.Unlock()

		switch string(req.GetPaginationCursor()) {
		case "":
			return &iamv1beta.ListRevokableTokensResponse{
				Tokens: []*iamv1beta.RevokableToken{
					{
						TokenId:        "tok_z_same_ts",
						TenantId:       "tnt_1",
						Name:           "token-z",
						Description:    "deploy token",
						CreatedAt:      timestamppb.New(t1),
						ExpiresAt:      timestamppb.New(t2),
						CreatorActorId: "act_1",
						Scope:          iamv1beta.RevokableToken_TENANT_SCOPE,
						State:          iamv1beta.RevokableToken_ACTIVE,
						Permissions: []*iamv1beta.Permission{
							{ResourceType: "vault/object", ResourceId: "obj_1", Actions: []string{"write", "read"}},
							{ResourceType: "compute/instance", ResourceId: "", Actions: []string{"create"}},
						},
					},
				},
				PaginationCursor: cursorPage2,
			}, nil
		case string(cursorPage2):
			return &iamv1beta.ListRevokableTokensResponse{
				Tokens: []*iamv1beta.RevokableToken{
					{
						TokenId:          "tok_revoked",
						TenantId:         "tnt_1",
						Name:             "revoked-token",
						CreatedAt:        timestamppb.New(t2),
						RevokedAt:        timestamppb.New(t2.Add(time.Minute)),
						RevokedByActorId: "act_admin",
						CreatorActorId:   "act_2",
						Scope:            iamv1beta.RevokableToken_TENANT_MEMBERSHIP_SCOPE,
						State:            iamv1beta.RevokableToken_REVOKED,
					},
				},
				PaginationCursor: cursorPage3,
			}, nil
		case string(cursorPage3):
			return &iamv1beta.ListRevokableTokensResponse{
				Tokens: []*iamv1beta.RevokableToken{
					{
						TokenId:   "tok_a_same_ts",
						TenantId:  "tnt_1",
						Name:      "token-a",
						CreatedAt: timestamppb.New(t1),
						Scope:     iamv1beta.RevokableToken_TENANT_SCOPE,
						State:     iamv1beta.RevokableToken_EXPIRED,
					},
				},
				PaginationCursor: nil,
			}, nil
		default:
			t.Fatalf("unexpected cursor: %x", req.GetPaginationCursor())
			return nil, nil
		}
	}

	d, schemaResp := setupTestDataSourceRevokableTokens(t, srv)
	state, resp := readRevokableTokens(t, ctx, d, schemaResp, types.BoolValue(true), false)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected read errors: %v", resp.Diagnostics)
	}

	if len(seenRequests) != 3 {
		t.Fatalf("expected 3 paginated requests, got %d", len(seenRequests))
	}
	for i, req := range seenRequests {
		if !req.GetIncludeRevoked() {
			t.Errorf("page %d did not forward include_revoked=true", i+1)
		}
	}
	if string(seenRequests[1].GetPaginationCursor()) != string(cursorPage2) {
		t.Errorf("page 2 binary cursor mismatch: got %x", seenRequests[1].GetPaginationCursor())
	}
	if string(seenRequests[2].GetPaginationCursor()) != string(cursorPage3) {
		t.Errorf("page 3 binary cursor mismatch: got %x", seenRequests[2].GetPaginationCursor())
	}

	if state.ID.ValueString() != "revokable_tokens" {
		t.Errorf("expected ID 'revokable_tokens', got %q", state.ID.ValueString())
	}
	if !state.IncludeRevoked.ValueBool() {
		t.Errorf("expected state IncludeRevoked=true")
	}
	if len(state.Tokens) != 3 {
		t.Fatalf("expected 3 tokens, got %d", len(state.Tokens))
	}

	// Sorted order: tok_a_same_ts (t1), tok_z_same_ts (t1), tok_revoked (t2)
	if state.Tokens[0].TokenID.ValueString() != "tok_a_same_ts" ||
		state.Tokens[1].TokenID.ValueString() != "tok_z_same_ts" ||
		state.Tokens[2].TokenID.ValueString() != "tok_revoked" {
		t.Fatalf("unexpected token sort order: %s, %s, %s",
			state.Tokens[0].TokenID.ValueString(),
			state.Tokens[1].TokenID.ValueString(),
			state.Tokens[2].TokenID.ValueString())
	}

	// Verify tok_z_same_ts permissions sorted deterministically and wildcard resource_id preserved
	zPerms := state.Tokens[1].Permissions
	if len(zPerms) != 2 {
		t.Fatalf("expected 2 permissions, got %d", len(zPerms))
	}
	if zPerms[0].ResourceType.ValueString() != "compute/instance" ||
		zPerms[0].ResourceID.IsNull() || zPerms[0].ResourceID.ValueString() != "" {
		t.Errorf("expected wildcard resource_id=\"\" (not null), got %+v", zPerms[0])
	}
	if zPerms[1].ResourceType.ValueString() != "vault/object" ||
		len(zPerms[1].Actions) != 2 ||
		zPerms[1].Actions[0].ValueString() != "read" ||
		zPerms[1].Actions[1].ValueString() != "write" {
		t.Errorf("expected sorted actions [read, write], got %+v", zPerms[1])
	}

	// Verify tok_revoked unlimited lifetime (ExpiresAt null) + revoked fields
	rev := state.Tokens[2]
	if !rev.ExpiresAt.IsNull() {
		t.Errorf("expected ExpiresAt to be null for membership-scoped token, got %q", rev.ExpiresAt.ValueString())
	}
	if rev.RevokedAt.IsNull() || rev.RevokedByActorID.ValueString() != "act_admin" {
		t.Errorf("expected revoked fields populated, got revoked_at=%v revoked_by=%v", rev.RevokedAt, rev.RevokedByActorID)
	}
	if rev.Scope.ValueString() != "TENANT_MEMBERSHIP_SCOPE" || rev.State.ValueString() != "REVOKED" {
		t.Errorf("unexpected scope/state: %q / %q", rev.Scope.ValueString(), rev.State.ValueString())
	}
}

func TestRevokableTokensDataSource_Read_IncludeRevokedOmittedDefaultsFalse(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()
	var seenIncludeRevoked []bool

	srv.Token.ListRevokableTokensFunc = func(ctx context.Context, req *iamv1beta.ListRevokableTokensRequest) (*iamv1beta.ListRevokableTokensResponse, error) {
		seenIncludeRevoked = append(seenIncludeRevoked, req.GetIncludeRevoked())
		if len(seenIncludeRevoked) == 1 {
			return &iamv1beta.ListRevokableTokensResponse{PaginationCursor: []byte("p2")}, nil
		}
		return &iamv1beta.ListRevokableTokensResponse{}, nil
	}

	d, schemaResp := setupTestDataSourceRevokableTokens(t, srv)
	state, resp := readRevokableTokens(t, ctx, d, schemaResp, types.BoolNull(), false)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", resp.Diagnostics)
	}
	if len(seenIncludeRevoked) != 2 || seenIncludeRevoked[0] || seenIncludeRevoked[1] {
		t.Fatalf("expected include_revoked=false on all pages, got %v", seenIncludeRevoked)
	}
	if state.Tokens == nil || len(state.Tokens) != 0 {
		t.Fatalf("expected non-nil empty slice for empty response")
	}
}

type stubRevokableTokensClient struct {
	iam.ServiceClient
	resp *iamv1beta.ListRevokableTokensResponse
}

func (s *stubRevokableTokensClient) ListRevokableTokens(ctx context.Context, req *iamv1beta.ListRevokableTokensRequest) (*iamv1beta.ListRevokableTokensResponse, error) {
	return s.resp, nil
}

func TestRevokableTokensDataSource_Read_Nullability_NilSafety_And_UnknownEnums(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	srv.Token.ListRevokableTokensFunc = func(ctx context.Context, req *iamv1beta.ListRevokableTokensRequest) (*iamv1beta.ListRevokableTokensResponse, error) {
		return &iamv1beta.ListRevokableTokensResponse{
			Tokens: []*iamv1beta.RevokableToken{
				{
					TokenId:          "tok_with_ts",
					TenantId:         "tnt_1",
					Name:             "normal",
					CreatedAt:        timestamppb.New(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)),
					Description:      "",
					RevokedByActorId: "",
					CreatorActorId:   "",
					Scope:            iamv1beta.RevokableToken_Scope(99),
					State:            iamv1beta.RevokableToken_State(99),
					Permissions: []*iamv1beta.Permission{
						{ResourceType: "registry/repo", ResourceId: "", Actions: nil},
					},
				},
				{
					TokenId:   "tok_nil_created",
					TenantId:  "tnt_1",
					Name:      "no-ts",
					CreatedAt: nil,
					Scope:     iamv1beta.RevokableToken_SCOPE_UNKNOWN,
					State:     iamv1beta.RevokableToken_STATE_UNKNOWN,
				},
			},
		}, nil
	}

	d, schemaResp := setupTestDataSourceRevokableTokens(t, srv)
	state, resp := readRevokableTokens(t, ctx, d, schemaResp, types.BoolValue(false), false)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", resp.Diagnostics)
	}
	if len(state.Tokens) != 2 {
		t.Fatalf("expected 2 tokens, got %d", len(state.Tokens))
	}

	// nil created_at sorts before positive timestamp
	first := state.Tokens[0]
	if first.TokenID.ValueString() != "tok_nil_created" {
		t.Fatalf("expected nil created_at token first, got %q", first.TokenID.ValueString())
	}
	if !first.CreatedAt.IsNull() || !first.ExpiresAt.IsNull() || !first.RevokedAt.IsNull() {
		t.Errorf("expected nil timestamps to map to StringNull")
	}
	if first.Scope.ValueString() != "SCOPE_UNKNOWN" || first.State.ValueString() != "STATE_UNKNOWN" {
		t.Errorf("unexpected unknown enum mapping: %q / %q", first.Scope.ValueString(), first.State.ValueString())
	}
	if first.Permissions == nil || len(first.Permissions) != 0 {
		t.Errorf("expected non-nil empty permissions slice")
	}

	second := state.Tokens[1]
	if !second.Description.IsNull() || !second.RevokedByActorID.IsNull() || !second.CreatorActorID.IsNull() {
		t.Errorf("expected empty optional strings to map to StringNull")
	}
	if second.Scope.ValueString() != "99" || second.State.ValueString() != "99" {
		t.Errorf("expected unknown numeric enum fallback string '99', got %q / %q", second.Scope.ValueString(), second.State.ValueString())
	}
	if len(second.Permissions) != 1 || second.Permissions[0].Actions == nil || len(second.Permissions[0].Actions) != 0 {
		t.Errorf("expected non-nil empty actions slice, got %+v", second.Permissions)
	}
	if second.Permissions[0].ResourceID.IsNull() || second.Permissions[0].ResourceID.ValueString() != "" {
		t.Errorf("expected wildcard resource_id=\"\" (not null)")
	}

	// Direct in-process nil-element resilience (bypassing gRPC protobuf wire marshaling)
	dNil := iam.NewRevokableTokensDataSourceWithClient(&stubRevokableTokensClient{
		resp: &iamv1beta.ListRevokableTokensResponse{
			Tokens: []*iamv1beta.RevokableToken{
				nil,
				{
					TokenId:     "tok_valid",
					TenantId:    "tnt_1",
					Name:        "valid",
					Permissions: []*iamv1beta.Permission{nil, {ResourceType: "compute/vm", ResourceId: ""}},
				},
			},
		},
	})
	nilState, nilResp := readRevokableTokens(t, ctx, dNil, schemaResp, types.BoolNull(), false)
	if nilResp.Diagnostics.HasError() {
		t.Fatalf("unexpected error on nil proto entries: %v", nilResp.Diagnostics)
	}
	if len(nilState.Tokens) != 1 || nilState.Tokens[0].TokenID.ValueString() != "tok_valid" || len(nilState.Tokens[0].Permissions) != 1 {
		t.Fatalf("unexpected nil-filtered state: %+v", nilState)
	}
}

func TestRevokableTokensDataSource_Read_PaginationCycleDetection(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()
	var calls atomic.Int32

	srv.Token.ListRevokableTokensFunc = func(ctx context.Context, req *iamv1beta.ListRevokableTokensRequest) (*iamv1beta.ListRevokableTokensResponse, error) {
		calls.Add(1)
		return &iamv1beta.ListRevokableTokensResponse{
			Tokens:           []*iamv1beta.RevokableToken{{TokenId: "tok_1"}},
			PaginationCursor: []byte("stuck-cursor"),
		}, nil
	}

	d, schemaResp := setupTestDataSourceRevokableTokens(t, srv)
	_, resp := readRevokableTokens(t, ctx, d, schemaResp, types.BoolNull(), false)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected pagination cycle error diagnostic")
	}
	if calls.Load() != 2 {
		t.Fatalf("expected cycle detection to abort after 2 calls, got %d", calls.Load())
	}
	if !resp.State.Raw.IsNull() {
		t.Fatalf("expected no partial state committed on pagination cycle error")
	}
}

func TestRevokableTokensDataSource_Read_MidPaginationError_NoPartialState(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()
	leakedSecret := "nsct_leaked_mid_page_secret_777"

	srv.Token.ListRevokableTokensFunc = func(ctx context.Context, req *iamv1beta.ListRevokableTokensRequest) (*iamv1beta.ListRevokableTokensResponse, error) {
		if len(req.GetPaginationCursor()) == 0 {
			return &iamv1beta.ListRevokableTokensResponse{
				Tokens:           []*iamv1beta.RevokableToken{{TokenId: "tok_page1"}},
				PaginationCursor: []byte("page2"),
			}, nil
		}
		return nil, status.Errorf(codes.PermissionDenied, "mid-page error with %s", leakedSecret)
	}

	d, schemaResp := setupTestDataSourceRevokableTokens(t, srv)
	_, resp := readRevokableTokens(t, ctx, d, schemaResp, types.BoolNull(), false)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic on page 2 failure")
	}
	if !resp.State.Raw.IsNull() {
		t.Fatalf("expected no partial state committed when page 2 fails")
	}
	for _, errDiag := range resp.Diagnostics.Errors() {
		if strings.Contains(errDiag.Detail(), leakedSecret) || strings.Contains(errDiag.Summary(), leakedSecret) {
			t.Fatalf("secret leaked in mid-pagination error diagnostic: %s / %s", errDiag.Summary(), errDiag.Detail())
		}
	}
}

func TestRevokableTokensDataSource_PermutationAndConcurrentRaceStress(t *testing.T) {
	ctx := context.Background()
	baseTime := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)

	baseTokens := []*iamv1beta.RevokableToken{
		{TokenId: "tok_nil_b", CreatedAt: nil},
		{TokenId: "tok_nil_a", CreatedAt: nil},
		{
			TokenId:   "tok_t1_b",
			CreatedAt: timestamppb.New(baseTime),
			Permissions: []*iamv1beta.Permission{
				{ResourceType: "z/type", ResourceId: "2", Actions: []string{"z", "a"}},
				{ResourceType: "a/type", ResourceId: "1", Actions: []string{"b", "a"}},
				{ResourceType: "a/type", ResourceId: "", Actions: []string{"read"}},
			},
		},
		{TokenId: "tok_t1_a", CreatedAt: timestamppb.New(baseTime)},
		{TokenId: "tok_t2", CreatedAt: timestamppb.New(baseTime.Add(time.Nanosecond))},
	}

	rng := rand.New(rand.NewSource(99))
	var baseline []iam.RevokableTokenModel

	for iter := 0; iter < 50; iter++ {
		shuffled := make([]*iamv1beta.RevokableToken, len(baseTokens))
		for i, tok := range baseTokens {
			cp := &iamv1beta.RevokableToken{
				TokenId:   tok.TokenId,
				CreatedAt: tok.CreatedAt,
			}
			for _, p := range tok.Permissions {
				acts := append([]string(nil), p.Actions...)
				rng.Shuffle(len(acts), func(a, b int) { acts[a], acts[b] = acts[b], acts[a] })
				cp.Permissions = append(cp.Permissions, &iamv1beta.Permission{
					ResourceType: p.ResourceType,
					ResourceId:   p.ResourceId,
					Actions:      acts,
				})
			}
			rng.Shuffle(len(cp.Permissions), func(a, b int) { cp.Permissions[a], cp.Permissions[b] = cp.Permissions[b], cp.Permissions[a] })
			shuffled[i] = cp
		}
		rng.Shuffle(len(shuffled), func(a, b int) { shuffled[a], shuffled[b] = shuffled[b], shuffled[a] })

		srv := testutil.NewMockServer()
		srv.Token.ListRevokableTokensFunc = func(ctx context.Context, req *iamv1beta.ListRevokableTokensRequest) (*iamv1beta.ListRevokableTokensResponse, error) {
			if len(req.GetPaginationCursor()) == 0 {
				return &iamv1beta.ListRevokableTokensResponse{
					Tokens:           shuffled[:2],
					PaginationCursor: []byte("next"),
				}, nil
			}
			return &iamv1beta.ListRevokableTokensResponse{
				Tokens: shuffled[2:],
			}, nil
		}

		d, schemaResp := setupTestDataSourceRevokableTokens(t, srv)
		state, resp := readRevokableTokens(t, ctx, d, schemaResp, types.BoolValue(true), false)
		if resp.Diagnostics.HasError() {
			t.Fatalf("iter %d failed: %v", iter, resp.Diagnostics)
		}
		if iter == 0 {
			baseline = state.Tokens
		} else if !reflect.DeepEqual(baseline, state.Tokens) {
			t.Fatalf("iter %d sort non-deterministic: got %+v, want %+v", iter, state.Tokens, baseline)
		}
	}

	// Concurrent -race stress test
	srv := testutil.NewMockServer()
	srv.Token.ListRevokableTokensFunc = func(ctx context.Context, req *iamv1beta.ListRevokableTokensRequest) (*iamv1beta.ListRevokableTokensResponse, error) {
		return &iamv1beta.ListRevokableTokensResponse{Tokens: baseTokens}, nil
	}
	d, schemaResp := setupTestDataSourceRevokableTokens(t, srv)

	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			state, resp := readRevokableTokens(t, ctx, d, schemaResp, types.BoolValue(true), false)
			if resp.Diagnostics.HasError() {
				t.Errorf("concurrent read failed: %v", resp.Diagnostics)
				return
			}
			if !reflect.DeepEqual(baseline, state.Tokens) {
				t.Errorf("concurrent read mismatch: %+v", state.Tokens)
			}
		}()
	}
	wg.Wait()
}

func TestRevokableTokensDataSource_Read_Page1AndPage2NotFoundReturnsError(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name  string
		page2 bool
	}{
		{"page1_not_found", false},
		{"page2_not_found", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := testutil.NewMockServer()
			srv.Token.ListRevokableTokensFunc = func(ctx context.Context, req *iamv1beta.ListRevokableTokensRequest) (*iamv1beta.ListRevokableTokensResponse, error) {
				if !tc.page2 {
					return nil, status.Error(codes.NotFound, "tokens missing")
				}
				if len(req.GetPaginationCursor()) == 0 {
					return &iamv1beta.ListRevokableTokensResponse{
						Tokens:           []*iamv1beta.RevokableToken{{TokenId: "tok_1"}},
						PaginationCursor: []byte("page2"),
					}, nil
				}
				return nil, status.Error(codes.NotFound, "page 2 missing")
			}

			d, schemaResp := setupTestDataSourceRevokableTokens(t, srv)
			_, resp := readRevokableTokens(t, ctx, d, schemaResp, types.BoolNull(), false)
			if !resp.Diagnostics.HasError() {
				t.Fatal("expected error diagnostic on NotFound")
			}
			if !resp.State.Raw.IsNull() {
				t.Fatal("expected no partial state committed on NotFound")
			}
		})
	}
}
