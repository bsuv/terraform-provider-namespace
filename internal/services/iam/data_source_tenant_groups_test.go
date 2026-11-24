package iam_test

import (
	"context"
	"math/rand"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	iamv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/iam/v1beta"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/bsuv/terraform-provider-namespace/internal/services/iam"
	"github.com/bsuv/terraform-provider-namespace/internal/testutil"
)

func setupTestDataSourceTenantGroups(t *testing.T, srv *testutil.MockServer) (datasource.DataSource, datasource.SchemaResponse) {
	t.Helper()
	cl := testutil.NewTestClient(t, srv)
	d := iam.NewTenantGroupsDataSource()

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

func readTenantGroups(t *testing.T, ctx context.Context, d datasource.DataSource, schemaResp datasource.SchemaResponse) (iam.TenantGroupsDataSourceModel, datasource.ReadResponse) {
	t.Helper()
	configModel := iam.TenantGroupsDataSourceModel{
		ID:           types.StringNull(),
		TenantGroups: nil,
	}
	configState := tfsdk.State{Schema: schemaResp.Schema}
	if diags := configState.Set(ctx, &configModel); diags.HasError() {
		t.Fatalf("failed to set config: %v", diags)
	}

	req := datasource.ReadRequest{
		Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: configState.Raw},
	}
	resp := datasource.ReadResponse{
		State: tfsdk.State{Schema: schemaResp.Schema},
	}
	d.Read(ctx, req, &resp)

	var state iam.TenantGroupsDataSourceModel
	if !resp.Diagnostics.HasError() && !resp.State.Raw.IsNull() {
		if diags := resp.State.Get(ctx, &state); diags.HasError() {
			t.Fatalf("failed to get state: %v", diags)
		}
	}
	return state, resp
}

func TestTenantGroupsDataSource_Schema(t *testing.T) {
	ctx := context.Background()
	d := iam.NewTenantGroupsDataSource()

	var metaResp datasource.MetadataResponse
	d.Metadata(ctx, datasource.MetadataRequest{}, &metaResp)
	if metaResp.TypeName != "namespace_tenant_groups" {
		t.Fatalf("expected type name 'namespace_tenant_groups', got %q", metaResp.TypeName)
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

	tgAttr, ok := attrs["tenant_groups"].(schema.ListNestedAttribute)
	if !ok {
		t.Fatalf("expected tenant_groups to be ListNestedAttribute")
	}
	if !tgAttr.IsComputed() {
		t.Errorf("expected tenant_groups to be Computed")
	}

	nested := tgAttr.NestedObject.Attributes
	for _, name := range []string{"name", "policies", "versions"} {
		if _, exists := nested[name]; !exists {
			t.Errorf("missing expected nested attribute %q", name)
		}
	}
	// ListTenantGroupsResponse_TenantGroup omits enrolled_tenant_ids
	if _, exists := nested["enrolled_tenant_ids"]; exists {
		t.Fatalf("unexpected attribute enrolled_tenant_ids in namespace_tenant_groups schema")
	}
}

func TestTenantGroupsDataSource_Configure_And_UnconfiguredClient(t *testing.T) {
	ctx := context.Background()
	d := iam.NewTenantGroupsDataSource()
	confD := d.(datasource.DataSourceWithConfigure)

	var nilResp datasource.ConfigureResponse
	confD.Configure(ctx, datasource.ConfigureRequest{ProviderData: nil}, &nilResp)
	if nilResp.Diagnostics.HasError() {
		t.Fatalf("expected no diagnostics on nil ProviderData, got %v", nilResp.Diagnostics)
	}

	var badResp datasource.ConfigureResponse
	confD.Configure(ctx, datasource.ConfigureRequest{ProviderData: "bad-type"}, &badResp)
	if !badResp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic for invalid configure provider data")
	}

	var schemaResp datasource.SchemaResponse
	d.Schema(ctx, datasource.SchemaRequest{}, &schemaResp)
	_, readResp := readTenantGroups(t, ctx, d, schemaResp)
	if !readResp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic when reading with unconfigured client")
	}
}

type stubTenantGroupsClient struct {
	iam.ServiceClient
	resp *iamv1beta.ListTenantGroupsResponse
}

func (s *stubTenantGroupsClient) ListTenantGroups(ctx context.Context, req *iamv1beta.ListTenantGroupsRequest) (*iamv1beta.ListTenantGroupsResponse, error) {
	return s.resp, nil
}

func TestTenantGroupsDataSource_Read_Success_Sorted_And_NilResilience(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	srv.Tenant.ListTenantGroupsFunc = func(ctx context.Context, req *iamv1beta.ListTenantGroupsRequest) (*iamv1beta.ListTenantGroupsResponse, error) {
		return &iamv1beta.ListTenantGroupsResponse{
			TenantGroups: []*iamv1beta.ListTenantGroupsResponse_TenantGroup{
				{
					Name: "zebra",
					Policies: []*iamv1beta.TenantGroupPolicy{
						{Policy: "b.policy", Value: "2"},
						{Policy: "a.policy", Value: "2"},
						{Policy: "a.policy", Value: "1"},
					},
					Versions: []*iamv1beta.TenantGroupPolicy{
						{Policy: "v.policy", Value: "v2"},
						{Policy: "v.policy", Value: "v1"},
					},
				},
				{
					Name:     "alpha",
					Policies: nil,
					Versions: nil,
				},
				{
					Name: "middle",
					Policies: []*iamv1beta.TenantGroupPolicy{
						{Policy: "p", Value: "x"},
					},
				},
			},
		}, nil
	}

	d, schemaResp := setupTestDataSourceTenantGroups(t, srv)
	state, resp := readTenantGroups(t, ctx, d, schemaResp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected read errors: %v", resp.Diagnostics)
	}

	if state.ID.ValueString() != "tenant_groups" {
		t.Errorf("expected ID 'tenant_groups', got %q", state.ID.ValueString())
	}
	if len(state.TenantGroups) != 3 {
		t.Fatalf("expected 3 tenant groups, got %d", len(state.TenantGroups))
	}

	if state.TenantGroups[0].Name.ValueString() != "alpha" ||
		state.TenantGroups[1].Name.ValueString() != "middle" ||
		state.TenantGroups[2].Name.ValueString() != "zebra" {
		t.Fatalf("unexpected group order: %+v", state.TenantGroups)
	}

	// Non-nil empty slices for alpha
	if state.TenantGroups[0].Policies == nil || len(state.TenantGroups[0].Policies) != 0 {
		t.Errorf("expected non-nil empty policies slice for alpha")
	}
	if state.TenantGroups[0].Versions == nil || len(state.TenantGroups[0].Versions) != 0 {
		t.Errorf("expected non-nil empty versions slice for alpha")
	}

	// Zebra policies sorted by (policy, value)
	zp := state.TenantGroups[2].Policies
	if len(zp) != 3 ||
		zp[0].Policy.ValueString() != "a.policy" || zp[0].Value.ValueString() != "1" ||
		zp[1].Policy.ValueString() != "a.policy" || zp[1].Value.ValueString() != "2" ||
		zp[2].Policy.ValueString() != "b.policy" || zp[2].Value.ValueString() != "2" {
		t.Errorf("unexpected sorted policies for zebra: %+v", zp)
	}

	// Zebra versions sorted by (policy, value)
	zv := state.TenantGroups[2].Versions
	if len(zv) != 2 ||
		zv[0].Policy.ValueString() != "v.policy" || zv[0].Value.ValueString() != "v1" ||
		zv[1].Policy.ValueString() != "v.policy" || zv[1].Value.ValueString() != "v2" {
		t.Errorf("unexpected sorted versions for zebra: %+v", zv)
	}

	// Direct in-process nil-element resilience (bypassing gRPC protobuf wire marshaling)
	dNil := iam.NewTenantGroupsDataSourceWithClient(&stubTenantGroupsClient{
		resp: &iamv1beta.ListTenantGroupsResponse{
			TenantGroups: []*iamv1beta.ListTenantGroupsResponse_TenantGroup{
				nil,
				{
					Name:     "only-valid",
					Policies: []*iamv1beta.TenantGroupPolicy{nil, {Policy: "p", Value: "v"}},
					Versions: []*iamv1beta.TenantGroupPolicy{nil},
				},
			},
		},
	})
	nilState, nilResp := readTenantGroups(t, ctx, dNil, schemaResp)
	if nilResp.Diagnostics.HasError() {
		t.Fatalf("unexpected error on nil proto entries: %v", nilResp.Diagnostics)
	}
	if len(nilState.TenantGroups) != 1 || nilState.TenantGroups[0].Name.ValueString() != "only-valid" ||
		len(nilState.TenantGroups[0].Policies) != 1 || len(nilState.TenantGroups[0].Versions) != 0 {
		t.Fatalf("unexpected nil-filtered state: %+v", nilState)
	}
}

func TestTenantGroupsDataSource_Read_Empty(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()
	srv.Tenant.ListTenantGroupsFunc = func(ctx context.Context, req *iamv1beta.ListTenantGroupsRequest) (*iamv1beta.ListTenantGroupsResponse, error) {
		return &iamv1beta.ListTenantGroupsResponse{}, nil
	}

	d, schemaResp := setupTestDataSourceTenantGroups(t, srv)
	state, resp := readTenantGroups(t, ctx, d, schemaResp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected read errors: %v", resp.Diagnostics)
	}
	if state.TenantGroups == nil || len(state.TenantGroups) != 0 {
		t.Fatalf("expected non-nil empty tenant_groups slice, got %+v", state.TenantGroups)
	}
}

func TestTenantGroupsDataSource_Read_ErrorsAndRetryRecovery(t *testing.T) {
	ctx := context.Background()

	t.Run("PermissionDenied", func(t *testing.T) {
		srv := testutil.NewMockServer()
		srv.Tenant.ListTenantGroupsFunc = func(ctx context.Context, req *iamv1beta.ListTenantGroupsRequest) (*iamv1beta.ListTenantGroupsResponse, error) {
			return nil, status.Error(codes.PermissionDenied, "partner credentials required")
		}
		d, schemaResp := setupTestDataSourceTenantGroups(t, srv)
		_, resp := readTenantGroups(t, ctx, d, schemaResp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("expected error diagnostic")
		}
		if !strings.Contains(resp.Diagnostics.Errors()[0].Summary(), "Authorization Failure") {
			t.Fatalf("unexpected summary: %v", resp.Diagnostics.Errors())
		}
	})

	t.Run("TransientUnavailableRetryRecovery", func(t *testing.T) {
		srv := testutil.NewMockServer()
		var attempts atomic.Int32
		srv.Tenant.ListTenantGroupsFunc = func(ctx context.Context, req *iamv1beta.ListTenantGroupsRequest) (*iamv1beta.ListTenantGroupsResponse, error) {
			if attempts.Add(1) == 1 {
				return nil, status.Error(codes.Unavailable, "temporary error")
			}
			return &iamv1beta.ListTenantGroupsResponse{
				TenantGroups: []*iamv1beta.ListTenantGroupsResponse_TenantGroup{
					{Name: "recovered-group"},
				},
			}, nil
		}
		d, schemaResp := setupTestDataSourceTenantGroups(t, srv)
		state, resp := readTenantGroups(t, ctx, d, schemaResp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("expected retry recovery, got errors: %v", resp.Diagnostics)
		}
		if attempts.Load() != 2 {
			t.Fatalf("expected 2 attempts, got %d", attempts.Load())
		}
		if len(state.TenantGroups) != 1 || state.TenantGroups[0].Name.ValueString() != "recovered-group" {
			t.Fatalf("unexpected state: %+v", state)
		}
	})
}

func TestTenantGroupsDataSource_PermutationAndConcurrentRaceStress(t *testing.T) {
	ctx := context.Background()
	baseGroups := []*iamv1beta.ListTenantGroupsResponse_TenantGroup{
		{
			Name: "grp-a",
			Policies: []*iamv1beta.TenantGroupPolicy{
				{Policy: "p2", Value: "b"},
				{Policy: "p1", Value: "b"},
				{Policy: "p1", Value: "a"},
			},
			Versions: []*iamv1beta.TenantGroupPolicy{
				{Policy: "p1", Value: "2"},
				{Policy: "p1", Value: "1"},
			},
		},
		{Name: "grp-b"},
		{Name: "grp-c-unicode-α"},
		{Name: "grp-c-unicode-β"},
	}

	rng := rand.New(rand.NewSource(42))
	var baseline []iam.TenantGroupEntryModel

	for iter := 0; iter < 50; iter++ {
		shuffled := make([]*iamv1beta.ListTenantGroupsResponse_TenantGroup, len(baseGroups))
		for i, g := range baseGroups {
			cp := &iamv1beta.ListTenantGroupsResponse_TenantGroup{
				Name:     g.Name,
				Policies: append([]*iamv1beta.TenantGroupPolicy(nil), g.Policies...),
				Versions: append([]*iamv1beta.TenantGroupPolicy(nil), g.Versions...),
			}
			rng.Shuffle(len(cp.Policies), func(a, b int) { cp.Policies[a], cp.Policies[b] = cp.Policies[b], cp.Policies[a] })
			rng.Shuffle(len(cp.Versions), func(a, b int) { cp.Versions[a], cp.Versions[b] = cp.Versions[b], cp.Versions[a] })
			shuffled[i] = cp
		}
		rng.Shuffle(len(shuffled), func(a, b int) { shuffled[a], shuffled[b] = shuffled[b], shuffled[a] })

		srv := testutil.NewMockServer()
		srv.Tenant.ListTenantGroupsFunc = func(ctx context.Context, req *iamv1beta.ListTenantGroupsRequest) (*iamv1beta.ListTenantGroupsResponse, error) {
			return &iamv1beta.ListTenantGroupsResponse{TenantGroups: shuffled}, nil
		}
		d, schemaResp := setupTestDataSourceTenantGroups(t, srv)
		state, resp := readTenantGroups(t, ctx, d, schemaResp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("iter %d failed: %v", iter, resp.Diagnostics)
		}
		if iter == 0 {
			baseline = state.TenantGroups
		} else if !reflect.DeepEqual(baseline, state.TenantGroups) {
			t.Fatalf("iter %d sort non-deterministic: got %+v, want %+v", iter, state.TenantGroups, baseline)
		}
	}

	// Concurrent -race stress test
	srv := testutil.NewMockServer()
	srv.Tenant.ListTenantGroupsFunc = func(ctx context.Context, req *iamv1beta.ListTenantGroupsRequest) (*iamv1beta.ListTenantGroupsResponse, error) {
		return &iamv1beta.ListTenantGroupsResponse{TenantGroups: baseGroups}, nil
	}
	d, schemaResp := setupTestDataSourceTenantGroups(t, srv)

	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			state, resp := readTenantGroups(t, ctx, d, schemaResp)
			if resp.Diagnostics.HasError() {
				t.Errorf("concurrent read failed: %v", resp.Diagnostics)
				return
			}
			if !reflect.DeepEqual(baseline, state.TenantGroups) {
				t.Errorf("concurrent read mismatch: %+v", state.TenantGroups)
			}
		}()
	}
	wg.Wait()
}

func TestTenantGroupsDataSource_Read_NotFoundReturnsError(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()
	srv.Tenant.ListTenantGroupsFunc = func(ctx context.Context, req *iamv1beta.ListTenantGroupsRequest) (*iamv1beta.ListTenantGroupsResponse, error) {
		return nil, status.Error(codes.NotFound, "tenant groups missing")
	}

	d, schemaResp := setupTestDataSourceTenantGroups(t, srv)
	_, resp := readTenantGroups(t, ctx, d, schemaResp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic on NotFound")
	}
}
