package registry_test

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	registryv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/registry/v1beta"
	stdlib "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/stdlib"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/bsuv/terraform-provider-namespace/internal/services/registry"
	"github.com/bsuv/terraform-provider-namespace/internal/testutil"
	"github.com/bsuv/terraform-provider-namespace/internal/tfutil"
)

func setupTestDataSourceRegistryTags(t *testing.T, srv *testutil.MockServer) (datasource.DataSource, datasource.SchemaResponse) {
	t.Helper()
	cl := testutil.NewTestClient(t, srv)
	d := registry.NewRegistryTagsDataSource()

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

func readRegistryTags(t *testing.T, ctx context.Context, d datasource.DataSource, s schema.Schema, repo types.String, deferralAllowed bool) *datasource.ReadResponse {
	t.Helper()
	cfg := registry.RegistryTagsDataSourceModel{
		ID:         types.StringNull(),
		Repository: repo,
		Tags:       nil,
	}
	st := tfsdk.State{Schema: s}
	if diags := st.Set(ctx, &cfg); diags.HasError() {
		t.Fatalf("failed to set config state: %v", diags)
	}
	req := datasource.ReadRequest{
		Config:             tfsdk.Config{Schema: s, Raw: st.Raw},
		ClientCapabilities: datasource.ReadClientCapabilities{DeferralAllowed: deferralAllowed},
	}
	resp := &datasource.ReadResponse{
		State: tfsdk.State{Schema: s},
	}
	d.Read(ctx, req, resp)
	return resp
}

func TestRegistryTagsDataSource_SchemaAndValidators(t *testing.T) {
	ctx := context.Background()
	d := registry.NewRegistryTagsDataSource()

	var metaResp datasource.MetadataResponse
	d.Metadata(ctx, datasource.MetadataRequest{}, &metaResp)
	if metaResp.TypeName != "namespace_registry_tags" {
		t.Fatalf("expected type name 'namespace_registry_tags', got %q", metaResp.TypeName)
	}

	var schemaResp datasource.SchemaResponse
	d.Schema(ctx, datasource.SchemaRequest{}, &schemaResp)
	if schemaResp.Diagnostics.HasError() {
		t.Fatalf("unexpected schema errors: %v", schemaResp.Diagnostics)
	}

	attrs := schemaResp.Schema.Attributes
	repoAttr, ok := attrs["repository"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("expected repository to be StringAttribute, got %T", attrs["repository"])
	}
	if !repoAttr.Required {
		t.Errorf("expected repository to be Required")
	}

	// NonEmptyString validator checks
	for _, tc := range []struct {
		val   string
		valid bool
	}{
		{"app/web", true},
		{"", false},
		{"   ", false},
	} {
		var vResp validator.StringResponse
		for _, v := range repoAttr.Validators {
			v.ValidateString(ctx, validator.StringRequest{
				Path:        path.Root("repository"),
				ConfigValue: types.StringValue(tc.val),
			}, &vResp)
		}
		if tc.valid && vResp.Diagnostics.HasError() {
			t.Errorf("expected repository %q to be valid, got: %v", tc.val, vResp.Diagnostics)
		}
		if !tc.valid && !vResp.Diagnostics.HasError() {
			t.Errorf("expected repository %q to be rejected", tc.val)
		}
	}

	tagsAttr, ok := attrs["tags"].(schema.ListNestedAttribute)
	if !ok {
		t.Fatalf("expected tags to be ListNestedAttribute, got %T", attrs["tags"])
	}
	for _, sub := range []string{"tag", "created_at", "image"} {
		if _, ok := tagsAttr.NestedObject.Attributes[sub]; !ok {
			t.Errorf("missing tags.%s attribute", sub)
		}
	}
	imgAttr, ok := tagsAttr.NestedObject.Attributes["image"].(schema.SingleNestedAttribute)
	if !ok {
		t.Fatalf("expected tags.image to be SingleNestedAttribute, got %T", tagsAttr.NestedObject.Attributes["image"])
	}
	for _, sub := range []string{"repository", "digest", "created_at", "expires_at", "deleted_at", "size_bytes", "labels", "tags"} {
		if _, ok := imgAttr.Attributes[sub]; !ok {
			t.Errorf("missing tags.image.%s attribute", sub)
		}
	}
}

func TestRegistryTagsDataSource_Configure_InvalidType(t *testing.T) {
	ctx := context.Background()
	d := registry.NewRegistryTagsDataSource()

	var confResp datasource.ConfigureResponse
	if confD, ok := d.(datasource.DataSourceWithConfigure); ok {
		confD.Configure(ctx, datasource.ConfigureRequest{
			ProviderData: "invalid-type",
		}, &confResp)
		if !confResp.Diagnostics.HasError() {
			t.Fatal("expected error diagnostic for invalid configure provider data")
		}
	}
}

func TestRegistryTagsDataSource_Read_UnconfiguredAndEmptyRepository(t *testing.T) {
	ctx := context.Background()
	d := registry.NewRegistryTagsDataSource()
	var schemaResp datasource.SchemaResponse
	d.Schema(ctx, datasource.SchemaRequest{}, &schemaResp)

	respUnconf := readRegistryTags(t, ctx, d, schemaResp.Schema, types.StringValue("app/web"), false)
	if !respUnconf.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic for unconfigured client")
	}

	var calls atomic.Int32
	srv := testutil.NewMockServer()
	srv.Registry.ListTagsFunc = func(ctx context.Context, req *registryv1beta.ListTagsRequest) (*registryv1beta.ListTagsResponse, error) {
		calls.Add(1)
		return &registryv1beta.ListTagsResponse{}, nil
	}
	dCfg, sCfg := setupTestDataSourceRegistryTags(t, srv)
	respEmptyRepo := readRegistryTags(t, ctx, dCfg, sCfg.Schema, types.StringValue(""), false)
	if !respEmptyRepo.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic for empty repository")
	}
	if calls.Load() != 0 {
		t.Fatalf("expected 0 RPC calls on empty repository, got %d", calls.Load())
	}
}

func TestRegistryTagsDataSource_Read_UnknownDeferral(t *testing.T) {
	ctx := context.Background()
	var calls atomic.Int32
	srv := testutil.NewMockServer()
	srv.Registry.ListTagsFunc = func(ctx context.Context, req *registryv1beta.ListTagsRequest) (*registryv1beta.ListTagsResponse, error) {
		calls.Add(1)
		return &registryv1beta.ListTagsResponse{}, nil
	}
	d, schemaResp := setupTestDataSourceRegistryTags(t, srv)

	respAllowed := readRegistryTags(t, ctx, d, schemaResp.Schema, types.StringUnknown(), true)
	if respAllowed.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics with DeferralAllowed=true: %v", respAllowed.Diagnostics)
	}
	if respAllowed.Deferred == nil || respAllowed.Deferred.Reason != datasource.DeferredReasonDataSourceConfigUnknown {
		t.Fatalf("expected DeferredReasonDataSourceConfigUnknown, got %#v", respAllowed.Deferred)
	}

	respDisallowed := readRegistryTags(t, ctx, d, schemaResp.Schema, types.StringUnknown(), false)
	if !respDisallowed.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic with DeferralAllowed=false")
	}
	if respDisallowed.Diagnostics.Errors()[0].Summary() != "Unknown Data Source Configuration" {
		t.Errorf("unexpected error summary: %q", respDisallowed.Diagnostics.Errors()[0].Summary())
	}

	// Verify deferral triggers before unconfigured client check
	unconf := registry.NewRegistryTagsDataSource()
	respUnconf := readRegistryTags(t, ctx, unconf, schemaResp.Schema, types.StringUnknown(), true)
	if respUnconf.Diagnostics.HasError() || respUnconf.Deferred == nil {
		t.Fatalf("expected deferral before unconfigured client check")
	}

	if calls.Load() != 0 {
		t.Fatalf("expected 0 RPC calls on unknown repository, got %d", calls.Load())
	}
}

func TestRegistryTagsDataSource_Read_MultiPageForwardingNilSafetyAndSorting(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	t1 := time.Date(2026, 8, 10, 10, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 8, 12, 10, 0, 0, 0, time.UTC)
	binaryCursor := []byte{0x00, 0xff, 't', '2'}

	var seenRepos []string
	srv.Registry.ListTagsFunc = func(ctx context.Context, req *registryv1beta.ListTagsRequest) (*registryv1beta.ListTagsResponse, error) {
		seenRepos = append(seenRepos, req.GetRepository())
		cur := req.GetPaginationCursor()
		switch {
		case len(cur) == 0:
			return &registryv1beta.ListTagsResponse{
				Tags: []*registryv1beta.Tag{
					{
						Tag:       "v2.0",
						CreatedAt: timestamppb.New(t2),
						Image: &registryv1beta.Image{
							Repository: "app/web",
							Digest:     "sha256:bbbb",
							CreatedAt:  timestamppb.New(t2),
							Sizes:      &registryv1beta.Image_Sizes{Total: 2048},
							Labels: []*stdlib.Label{
								nil,
								{Name: "", Value: "ignored"},
								{Name: "env", Value: "prod"},
							},
							Tags: []string{"z-tag", "a-tag"},
						},
					},
					{
						Tag:       "dup",
						CreatedAt: timestamppb.New(t1),
						Image: &registryv1beta.Image{
							Repository: "app/web",
							Digest:     "sha256:2222",
							Sizes:      nil, // nil Sizes -> 0
						},
					},
				},
				PaginationCursor: binaryCursor,
			}, nil
		case string(cur) == string(binaryCursor):
			// Empty intermediate page with cursor
			return &registryv1beta.ListTagsResponse{
				Tags:             []*registryv1beta.Tag{},
				PaginationCursor: []byte("page-3"),
			}, nil
		case string(cur) == "page-3":
			return &registryv1beta.ListTagsResponse{
				Tags: []*registryv1beta.Tag{
					{
						Tag:       "dup",
						CreatedAt: timestamppb.New(t1),
						Image: &registryv1beta.Image{
							Repository: "app/web",
							Digest:     "sha256:1111",
						},
					},
					{
						Tag:       "dangling",
						CreatedAt: nil,
						Image:     nil, // nil Image -> null SingleNestedAttribute
					},
				},
				PaginationCursor: nil,
			}, nil
		default:
			return nil, status.Errorf(codes.InvalidArgument, "unexpected cursor %x", cur)
		}
	}

	d, schemaResp := setupTestDataSourceRegistryTags(t, srv)
	resp := readRegistryTags(t, ctx, d, schemaResp.Schema, types.StringValue("app/web"), false)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected read diagnostics: %v", resp.Diagnostics)
	}

	if len(seenRepos) != 3 {
		t.Fatalf("expected 3 page requests, got %d", len(seenRepos))
	}
	for i, r := range seenRepos {
		if r != "app/web" {
			t.Errorf("page %d forwarded repository %q, want 'app/web'", i, r)
		}
	}

	var state registry.RegistryTagsDataSourceModel
	if diags := resp.State.Get(ctx, &state); diags.HasError() {
		t.Fatalf("unexpected state get diagnostics: %v", diags)
	}

	if state.ID.ValueString() != "app/web" {
		t.Errorf("expected ID 'app/web', got %q", state.ID.ValueString())
	}
	if len(state.Tags) != 4 {
		t.Fatalf("expected 4 tags, got %d", len(state.Tags))
	}

	// Expected order: "dangling", "dup" (sha256:1111), "dup" (sha256:2222), "v2.0"
	if state.Tags[0].Tag.ValueString() != "dangling" || !state.Tags[0].CreatedAt.IsNull() || state.Tags[0].Image != nil {
		t.Errorf("unexpected tags[0] (nil image/created_at): %+v", state.Tags[0])
	}
	if state.Tags[1].Tag.ValueString() != "dup" || state.Tags[1].Image == nil || state.Tags[1].Image.Digest.ValueString() != "sha256:1111" {
		t.Errorf("unexpected tags[1] (digest tie-break 1): %+v", state.Tags[1])
	}
	if state.Tags[2].Tag.ValueString() != "dup" || state.Tags[2].Image == nil || state.Tags[2].Image.Digest.ValueString() != "sha256:2222" || state.Tags[2].Image.SizeBytes.ValueInt64() != 0 {
		t.Errorf("unexpected tags[2] (digest tie-break 2 / nil Sizes): %+v", state.Tags[2])
	}

	v2 := state.Tags[3]
	if v2.Tag.ValueString() != "v2.0" || v2.CreatedAt.ValueString() != t2.Format(time.RFC3339Nano) {
		t.Fatalf("unexpected tags[3]: %+v", v2)
	}
	if v2.Image == nil || v2.Image.SizeBytes.ValueInt64() != 2048 {
		t.Fatalf("unexpected tags[3].Image: %+v", v2.Image)
	}
	if len(v2.Image.Tags) != 2 || v2.Image.Tags[0].ValueString() != "a-tag" || v2.Image.Tags[1].ValueString() != "z-tag" {
		t.Errorf("expected sorted image.tags [a-tag, z-tag], got %v", v2.Image.Tags)
	}
	var lbls map[string]string
	if diags := v2.Image.Labels.ElementsAs(ctx, &lbls, false); diags.HasError() {
		t.Fatalf("failed to unpack image labels: %v", diags)
	}
	if len(lbls) != 1 || lbls["env"] != "prod" {
		t.Errorf("unexpected image labels: %#v", lbls)
	}
}

func TestRegistryTagsDataSource_Read_Empty(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()
	srv.Registry.ListTagsFunc = func(ctx context.Context, req *registryv1beta.ListTagsRequest) (*registryv1beta.ListTagsResponse, error) {
		return &registryv1beta.ListTagsResponse{}, nil
	}

	d, schemaResp := setupTestDataSourceRegistryTags(t, srv)
	resp := readRegistryTags(t, ctx, d, schemaResp.Schema, types.StringValue("empty/repo"), false)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected read diagnostics: %v", resp.Diagnostics)
	}

	var state registry.RegistryTagsDataSourceModel
	if diags := resp.State.Get(ctx, &state); diags.HasError() {
		t.Fatalf("unexpected state get diagnostics: %v", diags)
	}

	if state.Tags == nil || len(state.Tags) != 0 {
		t.Errorf("expected non-nil empty slice for tags, got %#v", state.Tags)
	}
}

func TestRegistryTagsDataSource_Read_CycleAndMaxPages(t *testing.T) {
	t.Run("cycle_detection", func(t *testing.T) {
		ctx := context.Background()
		srv := testutil.NewMockServer()
		srv.Registry.ListTagsFunc = func(ctx context.Context, req *registryv1beta.ListTagsRequest) (*registryv1beta.ListTagsResponse, error) {
			return &registryv1beta.ListTagsResponse{
				Tags:             []*registryv1beta.Tag{{Tag: "loop"}},
				PaginationCursor: []byte("same-cursor"),
			}, nil
		}

		d, schemaResp := setupTestDataSourceRegistryTags(t, srv)
		resp := readRegistryTags(t, ctx, d, schemaResp.Schema, types.StringValue("app/loop"), false)
		if !resp.Diagnostics.HasError() {
			t.Fatal("expected error diagnostic on pagination cycle")
		}
	})

	t.Run("max_pages_exceeded", func(t *testing.T) {
		ctx := context.Background()
		srv := testutil.NewMockServer()
		var page atomic.Int64
		srv.Registry.ListTagsFunc = func(ctx context.Context, req *registryv1beta.ListTagsRequest) (*registryv1beta.ListTagsResponse, error) {
			n := page.Add(1)
			return &registryv1beta.ListTagsResponse{
				Tags:             []*registryv1beta.Tag{{Tag: fmt.Sprintf("v%03d", n)}},
				PaginationCursor: []byte(fmt.Sprintf("cursor-%d", n)),
			}, nil
		}

		d, schemaResp := setupTestDataSourceRegistryTags(t, srv)
		resp := readRegistryTags(t, ctx, d, schemaResp.Schema, types.StringValue("app/many"), false)
		if !resp.Diagnostics.HasError() {
			t.Fatal("expected error diagnostic when exceeding DefaultMaxPages")
		}
		if page.Load() != int64(tfutil.DefaultMaxPages) {
			t.Errorf("expected %d page calls before DefaultMaxPages stop, got %d", tfutil.DefaultMaxPages, page.Load())
		}
	})
}

func TestRegistryTagsDataSource_Read_NotFoundRetryAndRedaction(t *testing.T) {
	t.Run("not_found_emits_error", func(t *testing.T) {
		ctx := context.Background()
		srv := testutil.NewMockServer()
		srv.Registry.ListTagsFunc = func(ctx context.Context, req *registryv1beta.ListTagsRequest) (*registryv1beta.ListTagsResponse, error) {
			return nil, status.Error(codes.NotFound, "repository not found with nsct_secret_12345")
		}

		d, schemaResp := setupTestDataSourceRegistryTags(t, srv)
		resp := readRegistryTags(t, ctx, d, schemaResp.Schema, types.StringValue("missing/repo"), false)
		if !resp.Diagnostics.HasError() {
			t.Fatal("expected NotFound to emit explicit error diagnostic, not be swallowed")
		}
		errDiag := resp.Diagnostics.Errors()[0]
		if errDiag.Summary() != "Registry Repository Not Found" {
			t.Errorf("unexpected summary: %q", errDiag.Summary())
		}
		if strings.Contains(errDiag.Detail(), "nsct_secret_12345") {
			t.Errorf("expected secret to be redacted in NotFound detail, got: %s", errDiag.Detail())
		}
	})

	t.Run("transient_unavailable_retried", func(t *testing.T) {
		ctx := context.Background()
		srv := testutil.NewMockServer()
		var attempts atomic.Int32
		srv.Registry.ListTagsFunc = func(ctx context.Context, req *registryv1beta.ListTagsRequest) (*registryv1beta.ListTagsResponse, error) {
			if attempts.Add(1) == 1 {
				return nil, status.Error(codes.Unavailable, "temporary error")
			}
			return &registryv1beta.ListTagsResponse{
				Tags: []*registryv1beta.Tag{{Tag: "latest"}},
			}, nil
		}

		d, schemaResp := setupTestDataSourceRegistryTags(t, srv)
		resp := readRegistryTags(t, ctx, d, schemaResp.Schema, types.StringValue("app/web"), false)
		if resp.Diagnostics.HasError() {
			t.Fatalf("expected transient Unavailable to retry and succeed, got: %v", resp.Diagnostics)
		}
		if attempts.Load() != 2 {
			t.Errorf("expected 2 attempts, got %d", attempts.Load())
		}
	})

	t.Run("permission_denied_redacted", func(t *testing.T) {
		ctx := context.Background()
		srv := testutil.NewMockServer()
		srv.Registry.ListTagsFunc = func(ctx context.Context, req *registryv1beta.ListTagsRequest) (*registryv1beta.ListTagsResponse, error) {
			return nil, status.Error(codes.PermissionDenied, "token nsct_secret_abcde "+testutil.SynthesizePEMBlock("PRIVATE KEY", "SECRET"))
		}

		d, schemaResp := setupTestDataSourceRegistryTags(t, srv)
		resp := readRegistryTags(t, ctx, d, schemaResp.Schema, types.StringValue("app/web"), false)
		if !resp.Diagnostics.HasError() {
			t.Fatal("expected error diagnostic")
		}
		detail := resp.Diagnostics.Errors()[0].Detail()
		if strings.Contains(detail, "nsct_secret_abcde") || strings.Contains(detail, "BEGIN PRIVATE KEY") {
			t.Errorf("expected secrets to be redacted, got: %s", detail)
		}
	})
}

func TestRegistryTagsDataSource_Read_NilElementsFiltered(t *testing.T) {
	ctx := context.Background()
	stub := &stubRegistryServiceClient{
		listTagsFunc: func(ctx context.Context, req *registryv1beta.ListTagsRequest) (*registryv1beta.ListTagsResponse, error) {
			return &registryv1beta.ListTagsResponse{
				Tags: []*registryv1beta.Tag{
					nil,
					{Tag: "v1.0", Image: nil},
					nil,
				},
			}, nil
		},
	}

	d := registry.NewRegistryTagsDataSourceWithClient(stub)
	var schemaResp datasource.SchemaResponse
	d.Schema(ctx, datasource.SchemaRequest{}, &schemaResp)

	resp := readRegistryTags(t, ctx, d, schemaResp.Schema, types.StringValue("app/web"), false)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", resp.Diagnostics)
	}

	var state registry.RegistryTagsDataSourceModel
	if diags := resp.State.Get(ctx, &state); diags.HasError() {
		t.Fatalf("failed to get state: %v", diags)
	}
	if len(state.Tags) != 1 || state.Tags[0].Tag.ValueString() != "v1.0" || state.Tags[0].Image != nil {
		t.Fatalf("expected 1 filtered tag 'v1.0', got %+v", state.Tags)
	}
}
