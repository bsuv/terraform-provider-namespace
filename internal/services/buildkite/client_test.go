package buildkite_test

import (
	"context"
	"sync/atomic"
	"testing"

	buildkitepb "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/buildkite"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/bsuv/terraform-provider-namespace/internal/services/buildkite"
	"github.com/bsuv/terraform-provider-namespace/internal/testutil"
)

func TestDomainClient_Interface(t *testing.T) {
	var _ buildkite.ServiceClient = (*buildkite.DomainClient)(nil)
}

func TestDomainClient_GetQueue_SuccessAndRetry(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	var attempts atomic.Int32
	srv.Queue.GetQueueFunc = func(ctx context.Context, req *buildkitepb.GetQueueRequest) (*buildkitepb.QueueResponse, error) {
		n := attempts.Add(1)
		if n < 2 {
			return nil, status.Error(codes.Unavailable, "transient unavailable")
		}
		return &buildkitepb.QueueResponse{
			Queue: &buildkitepb.BuildkiteQueue{
				Id:        req.GetQueueId(),
				QueueName: "default",
				Cluster:   "prod",
			},
		}, nil
	}

	cl := testutil.NewTestClient(t, srv)
	dc := buildkite.NewDomainClient(cl)

	resp, err := dc.GetQueue(ctx, &buildkitepb.GetQueueRequest{QueueId: "bkq_123"})
	if err != nil {
		t.Fatalf("expected GetQueue to succeed after retry, got err: %v", err)
	}
	if resp.GetQueue().GetId() != "bkq_123" {
		t.Errorf("expected queue id 'bkq_123', got %q", resp.GetQueue().GetId())
	}
	if attempts.Load() != 2 {
		t.Errorf("expected 2 attempts (1 transient failure + 1 success), got %d", attempts.Load())
	}
}

func TestDomainClient_ListQueues_SuccessAndRetry(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	var attempts atomic.Int32
	srv.Queue.ListQueuesFunc = func(ctx context.Context, req *buildkitepb.ListQueuesRequest) (*buildkitepb.ListQueuesResponse, error) {
		n := attempts.Add(1)
		if n < 3 {
			return nil, status.Error(codes.Unavailable, "transient unavailable")
		}
		return &buildkitepb.ListQueuesResponse{
			Queues: []*buildkitepb.BuildkiteQueue{
				{Id: "bkq_1", QueueName: "ci"},
			},
		}, nil
	}

	cl := testutil.NewTestClient(t, srv)
	dc := buildkite.NewDomainClient(cl)

	resp, err := dc.ListQueues(ctx, &buildkitepb.ListQueuesRequest{})
	if err != nil {
		t.Fatalf("expected ListQueues to succeed after retries, got err: %v", err)
	}
	if len(resp.GetQueues()) != 1 || resp.GetQueues()[0].GetId() != "bkq_1" {
		t.Errorf("unexpected queues response: %+v", resp.GetQueues())
	}
	if attempts.Load() != 3 {
		t.Errorf("expected 3 attempts, got %d", attempts.Load())
	}
}

func TestDomainClient_UpdateQueue_NoRetryOnUnavailable(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	var attempts atomic.Int32
	srv.Queue.UpdateQueueFunc = func(ctx context.Context, req *buildkitepb.UpdateQueueRequest) (*buildkitepb.QueueResponse, error) {
		attempts.Add(1)
		return nil, status.Error(codes.Unavailable, "backend unavailable")
	}

	cl := testutil.NewTestClient(t, srv)
	dc := buildkite.NewDomainClient(cl)

	_, err := dc.UpdateQueue(ctx, &buildkitepb.UpdateQueueRequest{
		QueueId:  "bkq_123",
		Settings: &buildkitepb.QueueSettings{EgressPolicyTag: "restricted"},
	})
	if err == nil {
		t.Fatal("expected error from UpdateQueue")
	}
	if st, ok := status.FromError(err); !ok || st.Code() != codes.Unavailable {
		t.Fatalf("expected codes.Unavailable, got %v", err)
	}
	if attempts.Load() != 1 {
		t.Errorf("expected UpdateQueue (mutating) to invoke exactly once without retry, got %d attempts", attempts.Load())
	}
}

func TestDomainClient_ErrorPropagation_NoRetry(t *testing.T) {
	testCases := []struct {
		name string
		code codes.Code
	}{
		{name: "PermissionDenied", code: codes.PermissionDenied},
		{name: "NotFound", code: codes.NotFound},
		{name: "InvalidArgument", code: codes.InvalidArgument},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			srv := testutil.NewMockServer()

			var attempts atomic.Int32
			srv.Queue.GetQueueFunc = func(ctx context.Context, req *buildkitepb.GetQueueRequest) (*buildkitepb.QueueResponse, error) {
				attempts.Add(1)
				return nil, status.Error(tc.code, "non-retryable error")
			}

			cl := testutil.NewTestClient(t, srv)
			dc := buildkite.NewDomainClient(cl)

			_, err := dc.GetQueue(ctx, &buildkitepb.GetQueueRequest{QueueId: "bkq_123"})
			if err == nil {
				t.Fatalf("expected error for code %v", tc.code)
			}
			st, ok := status.FromError(err)
			if !ok || st.Code() != tc.code {
				t.Fatalf("expected status code %v, got %v", tc.code, err)
			}
			if attempts.Load() != 1 {
				t.Errorf("expected 1 attempt for non-retryable code %v, got %d", tc.code, attempts.Load())
			}
		})
	}
}
