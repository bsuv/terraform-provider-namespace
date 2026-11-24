package client

import (
	"context"
	"errors"
	"math"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestExecuteIdempotentRead_And_ExecuteMutating_And_DefaultSleep(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	// 1. ExecuteIdempotentRead retries transient Unavailable and succeeds.
	var readAttempts atomic.Int32
	got, err := ExecuteIdempotentRead(ctx, func(callCtx context.Context) (string, error) {
		if _, ok := callCtx.Deadline(); !ok {
			t.Fatal("expected ExecuteIdempotentRead to set deadline on callCtx")
		}
		if readAttempts.Add(1) == 1 {
			return "", status.Error(codes.Unavailable, "transient")
		}
		return "ok-read", nil
	})
	if err != nil || got != "ok-read" || readAttempts.Load() != 2 {
		t.Fatalf("ExecuteIdempotentRead got (%q, %v) attempts=%d", got, err, readAttempts.Load())
	}

	// 2. ExecuteMutating does not retry Unavailable (fail-fast single attempt).
	var mutAttempts atomic.Int32
	_, err = ExecuteMutating(ctx, func(callCtx context.Context) (string, error) {
		if _, ok := callCtx.Deadline(); !ok {
			t.Fatal("expected ExecuteMutating to set deadline on callCtx")
		}
		mutAttempts.Add(1)
		return "", status.Error(codes.Unavailable, "fail-fast")
	})
	if status.Code(err) != codes.Unavailable || mutAttempts.Load() != 1 {
		t.Fatalf("ExecuteMutating expected 1 attempt Unavailable, got err=%v attempts=%d", err, mutAttempts.Load())
	}

	// 3. defaultSleep completes normally and aborts on context cancellation.
	if err := defaultSleep(ctx, time.Millisecond); err != nil {
		t.Fatalf("expected defaultSleep(1ms) to succeed, got %v", err)
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	if err := defaultSleep(cancelCtx, time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from defaultSleep, got %v", err)
	}
}

func TestExecuteWithRetry_DurationOverflowCap(t *testing.T) {
	t.Parallel()

	var recorded []time.Duration
	policy := RetryPolicy{
		MaxAttempts:      5,
		InitialInterval:  time.Duration(math.MaxInt64/2 + 1),
		MaxInterval:      time.Duration(math.MaxInt64),
		AttemptTimeout:   time.Second,
		OperationTimeout: 5 * time.Second,
		IsIdempotent:     true,
		Sleep: func(ctx context.Context, d time.Duration) error {
			recorded = append(recorded, d)
			return nil
		},
	}

	_, err := ExecuteWithRetry(context.Background(), policy, func(callCtx context.Context) (string, error) {
		return "", status.Error(codes.Unavailable, "transient")
	})
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("expected Unavailable error, got %v", err)
	}
	if len(recorded) != 4 {
		t.Fatalf("expected 4 sleep delays, got %d", len(recorded))
	}
	for i, d := range recorded {
		if d < 0 {
			t.Fatalf("backoff delay[%d] overflowed to negative duration: %v", i, d)
		}
	}
}

func TestExecuteWithRetry_NonRetryableErrorAtAttemptDeadlineNotRetried(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	sleepCalled := false
	policy := RetryPolicy{
		MaxAttempts:      4,
		InitialInterval:  time.Millisecond,
		MaxInterval:      10 * time.Millisecond,
		AttemptTimeout:   15 * time.Millisecond,
		OperationTimeout: 2 * time.Second,
		IsIdempotent:     true,
		Sleep: func(ctx context.Context, d time.Duration) error {
			sleepCalled = true
			return nil
		},
	}

	_, err := ExecuteWithRetry(context.Background(), policy, func(attemptCtx context.Context) (string, error) {
		attempts.Add(1)
		// Wait until attemptCtx expires, then return a definitive non-retryable gRPC status.
		<-attemptCtx.Done()
		return "", status.Error(codes.InvalidArgument, "definitive bad input")
	})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("expected InvalidArgument error, got %v", err)
	}
	if attempts.Load() != 1 {
		t.Fatalf("expected 1 attempt (non-retryable error must not be retried even at attempt deadline), got %d", attempts.Load())
	}
	if sleepCalled {
		t.Fatal("expected Sleep not to be called for non-retryable InvalidArgument error")
	}
}
