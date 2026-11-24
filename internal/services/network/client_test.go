package network_test

import (
	"context"
	"reflect"
	"sync/atomic"
	"testing"

	networkv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/network/v1beta"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/bsuv/terraform-provider-namespace/internal/services/network"
	"github.com/bsuv/terraform-provider-namespace/internal/testutil"
)

func TestDomainClient_ReadOnlySurface(t *testing.T) {
	var _ network.ServiceClient = (*network.DomainClient)(nil)

	typ := reflect.TypeOf((*network.DomainClient)(nil))
	if _, ok := typ.MethodByName("CreateEgressPolicy"); ok {
		t.Errorf("DomainClient must NOT expose CreateEgressPolicy (deferred per R7)")
	}
	if _, ok := typ.MethodByName("UpdateEgressPolicy"); ok {
		t.Errorf("DomainClient must NOT expose UpdateEgressPolicy (deferred per R7)")
	}
}

func TestDomainClient_GetEgressPolicy_Success(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	srv.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
		return &networkv1beta.GetEgressPolicyResponse{
			Policy: &networkv1beta.EgressPolicy{
				Tag:         req.GetTag(),
				Description: "Restricted egress",
			},
			Revision: 3,
		}, nil
	}

	cl := testutil.NewTestClient(t, srv)
	dc := network.NewDomainClient(cl)

	resp, err := dc.GetEgressPolicy(ctx, &networkv1beta.GetEgressPolicyRequest{Tag: "restricted"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.GetPolicy().GetTag() != "restricted" || resp.GetRevision() != 3 {
		t.Errorf("unexpected response: %+v", resp)
	}
}

func TestDomainClient_ListEgressPolicies_Success(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	srv.EgressPolicy.ListEgressPoliciesFunc = func(ctx context.Context, req *networkv1beta.ListEgressPoliciesRequest) (*networkv1beta.ListEgressPoliciesResponse, error) {
		return &networkv1beta.ListEgressPoliciesResponse{
			Policies: []*networkv1beta.ListEgressPoliciesResponse_EgressPolicyEntry{
				{Policy: &networkv1beta.EgressPolicy{Tag: "restricted"}, Revision: 2},
			},
		}, nil
	}

	cl := testutil.NewTestClient(t, srv)
	dc := network.NewDomainClient(cl)

	resp, err := dc.ListEgressPolicies(ctx, &networkv1beta.ListEgressPoliciesRequest{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(resp.GetPolicies()) != 1 || resp.GetPolicies()[0].GetPolicy().GetTag() != "restricted" {
		t.Errorf("unexpected policies response: %+v", resp.GetPolicies())
	}
}

func TestDomainClient_IdempotentRead_RetriesTransientUnavailable(t *testing.T) {
	t.Run("GetEgressPolicy", func(t *testing.T) {
		ctx := context.Background()
		srv := testutil.NewMockServer()

		var attempts atomic.Int32
		srv.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
			if attempts.Add(1) < 3 {
				return nil, status.Error(codes.Unavailable, "transient unavailable")
			}
			return &networkv1beta.GetEgressPolicyResponse{
				Policy:   &networkv1beta.EgressPolicy{Tag: req.GetTag()},
				Revision: 1,
			}, nil
		}

		cl := testutil.NewTestClient(t, srv)
		dc := network.NewDomainClient(cl)

		resp, err := dc.GetEgressPolicy(ctx, &networkv1beta.GetEgressPolicyRequest{Tag: "prod"})
		if err != nil {
			t.Fatalf("expected retry success, got: %v", err)
		}
		if resp.GetPolicy().GetTag() != "prod" {
			t.Errorf("expected tag 'prod', got %q", resp.GetPolicy().GetTag())
		}
		if attempts.Load() != 3 {
			t.Errorf("expected 3 attempts, got %d", attempts.Load())
		}
	})

	t.Run("ListEgressPolicies", func(t *testing.T) {
		ctx := context.Background()
		srv := testutil.NewMockServer()

		var attempts atomic.Int32
		srv.EgressPolicy.ListEgressPoliciesFunc = func(ctx context.Context, req *networkv1beta.ListEgressPoliciesRequest) (*networkv1beta.ListEgressPoliciesResponse, error) {
			if attempts.Add(1) < 3 {
				return nil, status.Error(codes.Unavailable, "transient unavailable")
			}
			return &networkv1beta.ListEgressPoliciesResponse{}, nil
		}

		cl := testutil.NewTestClient(t, srv)
		dc := network.NewDomainClient(cl)

		_, err := dc.ListEgressPolicies(ctx, &networkv1beta.ListEgressPoliciesRequest{})
		if err != nil {
			t.Fatalf("expected retry success, got: %v", err)
		}
		if attempts.Load() != 3 {
			t.Errorf("expected 3 attempts, got %d", attempts.Load())
		}
	})
}

func TestDomainClient_IdempotentRead_DoesNotRetryNonRetryable(t *testing.T) {
	for _, code := range []codes.Code{codes.NotFound, codes.InvalidArgument} {
		t.Run(code.String(), func(t *testing.T) {
			ctx := context.Background()
			srv := testutil.NewMockServer()

			var attempts atomic.Int32
			srv.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
				attempts.Add(1)
				return nil, status.Error(code, "non-retryable")
			}

			cl := testutil.NewTestClient(t, srv)
			dc := network.NewDomainClient(cl)

			_, err := dc.GetEgressPolicy(ctx, &networkv1beta.GetEgressPolicyRequest{Tag: "missing"})
			if err == nil {
				t.Fatalf("expected error for code %v", code)
			}
			if st, ok := status.FromError(err); !ok || st.Code() != code {
				t.Fatalf("expected code %v, got %v", code, err)
			}
			if attempts.Load() != 1 {
				t.Errorf("expected 1 attempt for non-retryable code %v, got %d", code, attempts.Load())
			}
		})
	}
}
