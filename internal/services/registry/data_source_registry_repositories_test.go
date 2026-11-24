package registry_test

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	registryv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/registry/v1beta"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/bsuv/terraform-provider-namespace/internal/services/registry"
	"github.com/bsuv/terraform-provider-namespace/internal/testutil"
	"github.com/bsuv/terraform-provider-namespace/internal/tfutil"
)

func setupTestDataSourceRegistryRepositories(t *testing.T, srv *testutil.MockServer) (datasource.DataSource, datasource.SchemaResponse) {
	t.Helper()
	cl := testutil.NewTestClient(t, srv)
	d := registry.NewRegistryRepositoriesDataSource()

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

func readRegistryRepositories(t *testing.T, ctx context.Context, d datasource.DataSource, s schema.Schema) *datasource.ReadResponse {
	t.Helper()
	cfg := registry.RegistryRepositoriesDataSourceModel{
		ID:           types.StringNull(),
		Repositories: nil,
	}
	st := tfsdk.State{Schema: s}
	if diags := st.Set(ctx, &cfg); diags.HasError() {
		t.Fatalf("failed to set config state: %v", diags)
	}
	req := datasource.ReadRequest{
		Config: tfsdk.Config{Schema: s, Raw: st.Raw},
	}
	resp := &datasource.ReadResponse{
		State: tfsdk.State{Schema: s},
	}
	d.Read(ctx, req, resp)
	return resp
}

func TestRegistryRepositoriesDataSource_Schema(t *testing.T) {
	ctx := context.Background()
	d := registry.NewRegistryRepositoriesDataSource()

	var metaResp datasource.MetadataResponse
	d.Metadata(ctx, datasource.MetadataRequest{}, &metaResp)
	if metaResp.TypeName != "namespace_registry_repositories" {
		t.Fatalf("expected type name 'namespace_registry_repositories', got %q", metaResp.TypeName)
	}

	var schemaResp datasource.SchemaResponse
	d.Schema(ctx, datasource.SchemaRequest{}, &schemaResp)
	if schemaResp.Diagnostics.HasError() {
		t.Fatalf("unexpected schema errors: %v", schemaResp.Diagnostics)
	}

	attrs := schemaResp.Schema.Attributes
	if _, ok := attrs["id"]; !ok {
		t.Errorf("missing expected attribute 'id'")
	}
	reposAttr, ok := attrs["repositories"].(schema.ListNestedAttribute)
	if !ok {
		t.Fatalf("expected repositories to be ListNestedAttribute, got %T", attrs["repositories"])
	}
	for _, sub := range []string{"name", "last_push"} {
		if _, ok := reposAttr.NestedObject.Attributes[sub]; !ok {
			t.Errorf("missing repositories.%s attribute", sub)
		}
	}
}

func TestRegistryRepositoriesDataSource_Configure_InvalidType(t *testing.T) {
	ctx := context.Background()
	d := registry.NewRegistryRepositoriesDataSource()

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

func TestRegistryRepositoriesDataSource_Read_UnconfiguredClient(t *testing.T) {
	ctx := context.Background()
	d := registry.NewRegistryRepositoriesDataSource()
	var schemaResp datasource.SchemaResponse
	d.Schema(ctx, datasource.SchemaRequest{}, &schemaResp)

	resp := readRegistryRepositories(t, ctx, d, schemaResp.Schema)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic for unconfigured client")
	}
}

func TestRegistryRepositoriesDataSource_Read_MultiPageBinaryCursorAndDeterministicSorting(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	t1 := time.Date(2026, 8, 10, 10, 0, 0, 123, time.UTC)
	t2 := time.Date(2026, 8, 11, 10, 0, 0, 0, time.UTC)
	binaryCursor := []byte{0x00, 0xff, 'p', '2'}

	var pageCalls int
	srv.Registry.ListRepositoriesFunc = func(ctx context.Context, req *registryv1beta.ListRepositoriesRequest) (*registryv1beta.ListRepositoriesResponse, error) {
		pageCalls++
		cur := req.GetPaginationCursor()
		switch {
		case len(cur) == 0:
			return &registryv1beta.ListRepositoriesResponse{
				Repositories: []*registryv1beta.Repository{
					{Name: "z-repo", LastPush: timestamppb.New(t2)},
					{Name: "m-repo", LastPush: timestamppb.New(t2)},
				},
				PaginationCursor: binaryCursor,
			}, nil
		case string(cur) == string(binaryCursor):
			// Empty intermediate page with non-empty cursor
			return &registryv1beta.ListRepositoriesResponse{
				Repositories:     []*registryv1beta.Repository{},
				PaginationCursor: []byte("page-3"),
			}, nil
		case string(cur) == "page-3":
			return &registryv1beta.ListRepositoriesResponse{
				Repositories: []*registryv1beta.Repository{
					{Name: "m-repo", LastPush: timestamppb.New(t1)},
					{Name: "a-repo", LastPush: nil},
				},
				PaginationCursor: nil,
			}, nil
		default:
			return nil, status.Errorf(codes.InvalidArgument, "unexpected cursor %x", cur)
		}
	}

	d, schemaResp := setupTestDataSourceRegistryRepositories(t, srv)
	resp := readRegistryRepositories(t, ctx, d, schemaResp.Schema)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected read diagnostics: %v", resp.Diagnostics)
	}
	if pageCalls != 3 {
		t.Fatalf("expected 3 page calls, got %d", pageCalls)
	}

	var state registry.RegistryRepositoriesDataSourceModel
	if diags := resp.State.Get(ctx, &state); diags.HasError() {
		t.Fatalf("unexpected state get diagnostics: %v", diags)
	}

	if state.ID.ValueString() != "repositories" {
		t.Errorf("expected ID 'repositories', got %q", state.ID.ValueString())
	}
	if len(state.Repositories) != 4 {
		t.Fatalf("expected 4 repositories, got %d", len(state.Repositories))
	}

	if state.Repositories[0].Name.ValueString() != "a-repo" || !state.Repositories[0].LastPush.IsNull() {
		t.Errorf("unexpected repositories[0]: %+v", state.Repositories[0])
	}
	if state.Repositories[1].Name.ValueString() != "m-repo" || state.Repositories[1].LastPush.ValueString() != t1.Format(time.RFC3339Nano) {
		t.Errorf("unexpected repositories[1] (tie-break earlier): %+v", state.Repositories[1])
	}
	if state.Repositories[2].Name.ValueString() != "m-repo" || state.Repositories[2].LastPush.ValueString() != t2.Format(time.RFC3339Nano) {
		t.Errorf("unexpected repositories[2] (tie-break later): %+v", state.Repositories[2])
	}
	if state.Repositories[3].Name.ValueString() != "z-repo" {
		t.Errorf("unexpected repositories[3]: %+v", state.Repositories[3])
	}
}

func TestRegistryRepositoriesDataSource_Read_Empty(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()
	srv.Registry.ListRepositoriesFunc = func(ctx context.Context, req *registryv1beta.ListRepositoriesRequest) (*registryv1beta.ListRepositoriesResponse, error) {
		return &registryv1beta.ListRepositoriesResponse{}, nil
	}

	d, schemaResp := setupTestDataSourceRegistryRepositories(t, srv)
	resp := readRegistryRepositories(t, ctx, d, schemaResp.Schema)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected read diagnostics: %v", resp.Diagnostics)
	}

	var state registry.RegistryRepositoriesDataSourceModel
	if diags := resp.State.Get(ctx, &state); diags.HasError() {
		t.Fatalf("unexpected state get diagnostics: %v", diags)
	}

	if state.Repositories == nil || len(state.Repositories) != 0 {
		t.Errorf("expected non-nil empty slice for repositories, got %#v", state.Repositories)
	}
}

func TestRegistryRepositoriesDataSource_Read_CycleAndMaxPages(t *testing.T) {
	t.Run("cycle_detection", func(t *testing.T) {
		ctx := context.Background()
		srv := testutil.NewMockServer()
		srv.Registry.ListRepositoriesFunc = func(ctx context.Context, req *registryv1beta.ListRepositoriesRequest) (*registryv1beta.ListRepositoriesResponse, error) {
			return &registryv1beta.ListRepositoriesResponse{
				Repositories:     []*registryv1beta.Repository{{Name: "loop"}},
				PaginationCursor: []byte("same-cursor"),
			}, nil
		}

		d, schemaResp := setupTestDataSourceRegistryRepositories(t, srv)
		resp := readRegistryRepositories(t, ctx, d, schemaResp.Schema)
		if !resp.Diagnostics.HasError() {
			t.Fatal("expected error diagnostic on pagination cycle")
		}
	})

	t.Run("max_pages_exceeded", func(t *testing.T) {
		ctx := context.Background()
		srv := testutil.NewMockServer()
		var page atomic.Int64
		srv.Registry.ListRepositoriesFunc = func(ctx context.Context, req *registryv1beta.ListRepositoriesRequest) (*registryv1beta.ListRepositoriesResponse, error) {
			n := page.Add(1)
			return &registryv1beta.ListRepositoriesResponse{
				Repositories:     []*registryv1beta.Repository{{Name: fmt.Sprintf("repo-%03d", n)}},
				PaginationCursor: []byte(fmt.Sprintf("cursor-%d", n)),
			}, nil
		}

		d, schemaResp := setupTestDataSourceRegistryRepositories(t, srv)
		resp := readRegistryRepositories(t, ctx, d, schemaResp.Schema)
		if !resp.Diagnostics.HasError() {
			t.Fatal("expected error diagnostic when exceeding DefaultMaxPages")
		}
		if page.Load() != int64(tfutil.DefaultMaxPages) {
			t.Errorf("expected %d page calls before DefaultMaxPages stop, got %d", tfutil.DefaultMaxPages, page.Load())
		}
	})
}

func TestRegistryRepositoriesDataSource_Read_RetryAndErrors(t *testing.T) {
	t.Run("transient_unavailable_retried", func(t *testing.T) {
		ctx := context.Background()
		srv := testutil.NewMockServer()
		var attempts atomic.Int32
		srv.Registry.ListRepositoriesFunc = func(ctx context.Context, req *registryv1beta.ListRepositoriesRequest) (*registryv1beta.ListRepositoriesResponse, error) {
			if attempts.Add(1) == 1 {
				return nil, status.Error(codes.Unavailable, "transient blip")
			}
			return &registryv1beta.ListRepositoriesResponse{
				Repositories: []*registryv1beta.Repository{{Name: "recovered-repo"}},
			}, nil
		}

		d, schemaResp := setupTestDataSourceRegistryRepositories(t, srv)
		resp := readRegistryRepositories(t, ctx, d, schemaResp.Schema)
		if resp.Diagnostics.HasError() {
			t.Fatalf("expected transient Unavailable to retry and succeed, got: %v", resp.Diagnostics)
		}
		if attempts.Load() != 2 {
			t.Errorf("expected 2 attempts, got %d", attempts.Load())
		}
	})

	for _, tc := range []struct {
		name string
		err  error
	}{
		{"NotFound_emits_error", status.Error(codes.NotFound, "not found nsct_secret_token_999")},
		{"PermissionDenied_redacted", status.Error(codes.PermissionDenied, "denied bearer nsct_secret_token_999 "+testutil.SynthesizePEMBlock("PRIVATE KEY", "SECRET"))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			srv := testutil.NewMockServer()
			srv.Registry.ListRepositoriesFunc = func(ctx context.Context, req *registryv1beta.ListRepositoriesRequest) (*registryv1beta.ListRepositoriesResponse, error) {
				return nil, tc.err
			}

			d, schemaResp := setupTestDataSourceRegistryRepositories(t, srv)
			resp := readRegistryRepositories(t, ctx, d, schemaResp.Schema)
			if !resp.Diagnostics.HasError() {
				t.Fatalf("expected error diagnostic for %s", tc.name)
			}
			detail := resp.Diagnostics.Errors()[0].Detail()
			if strings.Contains(detail, "nsct_secret_token_999") || strings.Contains(detail, "BEGIN PRIVATE KEY") {
				t.Errorf("expected sensitive token/key to be redacted, got: %s", detail)
			}
		})
	}
}

type stubRegistryServiceClient struct {
	listRepositoriesFunc func(ctx context.Context, req *registryv1beta.ListRepositoriesRequest) (*registryv1beta.ListRepositoriesResponse, error)
	listTagsFunc         func(ctx context.Context, req *registryv1beta.ListTagsRequest) (*registryv1beta.ListTagsResponse, error)
}

func (s *stubRegistryServiceClient) ShareImage(context.Context, *registryv1beta.ShareImageRequest) (*registryv1beta.SharedImage, error) {
	return nil, status.Error(codes.Unimplemented, "not implemented")
}
func (s *stubRegistryServiceClient) UnshareImage(context.Context, *registryv1beta.UnshareImageRequest) (*emptypb.Empty, error) {
	return nil, status.Error(codes.Unimplemented, "not implemented")
}
func (s *stubRegistryServiceClient) ListSharedImages(context.Context, *registryv1beta.ListSharedImagesRequest) (*registryv1beta.ListSharedImagesResponse, error) {
	return nil, status.Error(codes.Unimplemented, "not implemented")
}
func (s *stubRegistryServiceClient) GetDefaultPolicy(context.Context, *emptypb.Empty) (*registryv1beta.GetDefaultPolicyResponse, error) {
	return nil, status.Error(codes.Unimplemented, "not implemented")
}
func (s *stubRegistryServiceClient) UpdateDefaultPolicy(context.Context, *registryv1beta.UpdateDefaultPolicyRequest) (*emptypb.Empty, error) {
	return nil, status.Error(codes.Unimplemented, "not implemented")
}
func (s *stubRegistryServiceClient) GetRepositoryPolicy(context.Context, *registryv1beta.GetRepositoryPolicyRequest) (*registryv1beta.GetRepositoryPolicyResponse, error) {
	return nil, status.Error(codes.Unimplemented, "not implemented")
}
func (s *stubRegistryServiceClient) UpdateRepositoryPolicy(context.Context, *registryv1beta.UpdateRepositoryPolicyRequest) (*emptypb.Empty, error) {
	return nil, status.Error(codes.Unimplemented, "not implemented")
}
func (s *stubRegistryServiceClient) GetImage(context.Context, *registryv1beta.GetImageRequest) (*registryv1beta.GetImageResponse, error) {
	return nil, status.Error(codes.Unimplemented, "not implemented")
}
func (s *stubRegistryServiceClient) ListImages(context.Context, *registryv1beta.ListImagesRequest) (*registryv1beta.ListImagesResponse, error) {
	return nil, status.Error(codes.Unimplemented, "not implemented")
}
func (s *stubRegistryServiceClient) ListRepositories(ctx context.Context, req *registryv1beta.ListRepositoriesRequest) (*registryv1beta.ListRepositoriesResponse, error) {
	if s.listRepositoriesFunc == nil {
		return nil, status.Error(codes.Unimplemented, "not implemented")
	}
	return s.listRepositoriesFunc(ctx, req)
}
func (s *stubRegistryServiceClient) ListTags(ctx context.Context, req *registryv1beta.ListTagsRequest) (*registryv1beta.ListTagsResponse, error) {
	if s.listTagsFunc == nil {
		return nil, status.Error(codes.Unimplemented, "not implemented")
	}
	return s.listTagsFunc(ctx, req)
}

func TestRegistryRepositoriesDataSource_Read_NilElementsFiltered(t *testing.T) {
	ctx := context.Background()
	stub := &stubRegistryServiceClient{
		listRepositoriesFunc: func(ctx context.Context, req *registryv1beta.ListRepositoriesRequest) (*registryv1beta.ListRepositoriesResponse, error) {
			return &registryv1beta.ListRepositoriesResponse{
				Repositories: []*registryv1beta.Repository{
					nil,
					{Name: "valid-repo"},
					nil,
				},
			}, nil
		},
	}

	d := registry.NewRegistryRepositoriesDataSourceWithClient(stub)
	var schemaResp datasource.SchemaResponse
	d.Schema(ctx, datasource.SchemaRequest{}, &schemaResp)

	resp := readRegistryRepositories(t, ctx, d, schemaResp.Schema)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", resp.Diagnostics)
	}

	var state registry.RegistryRepositoriesDataSourceModel
	if diags := resp.State.Get(ctx, &state); diags.HasError() {
		t.Fatalf("failed to get state: %v", diags)
	}
	if len(state.Repositories) != 1 || state.Repositories[0].Name.ValueString() != "valid-repo" {
		t.Fatalf("expected 1 filtered repository 'valid-repo', got %+v", state.Repositories)
	}
}
