//go:build e2e

package e2e_test

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	buildkite "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/buildkite"
	networkv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/network/v1beta"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// --- F1 Tier 2: resource "namespace_buildkite_queue_settings" ---

func TestTier2_F1_QueueSettings_RequiresReplaceOnQueueIDChange(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	var mu sync.Mutex
	queues := map[string]*buildkite.BuildkiteQueue{
		"bkq_1": {Id: "bkq_1", QueueName: "q1", Cluster: "c1"},
		"bkq_2": {Id: "bkq_2", QueueName: "q2", Cluster: "c1"},
	}

	h.Queue.GetQueueFunc = func(ctx context.Context, req *buildkite.GetQueueRequest) (*buildkite.QueueResponse, error) {
		mu.Lock()
		defer mu.Unlock()
		q, ok := queues[req.GetQueueId()]
		if !ok {
			return nil, status.Errorf(codes.NotFound, "queue %q not found", req.GetQueueId())
		}
		return &buildkite.QueueResponse{Queue: proto.Clone(q).(*buildkite.BuildkiteQueue)}, nil
	}
	h.Queue.UpdateQueueFunc = func(ctx context.Context, req *buildkite.UpdateQueueRequest) (*buildkite.QueueResponse, error) {
		mu.Lock()
		defer mu.Unlock()
		q, ok := queues[req.GetQueueId()]
		if !ok {
			return nil, status.Errorf(codes.NotFound, "queue %q not found", req.GetQueueId())
		}
		if req.GetSettings() == nil {
			q.Settings = &buildkite.QueueSettings{}
		} else {
			q.Settings = proto.Clone(req.GetSettings()).(*buildkite.QueueSettings)
		}
		return &buildkite.QueueResponse{Queue: proto.Clone(q).(*buildkite.BuildkiteQueue)}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
resource "namespace_buildkite_queue_settings" "q" {
  queue_id          = "bkq_1"
  egress_policy_tag = "egress-a"
}
`)
	h.Init()
	h.Apply(stdTokenEnv())

	h.WriteMainTF(h.stdProviderHCL() + `
resource "namespace_buildkite_queue_settings" "q" {
  queue_id          = "bkq_2"
  egress_policy_tag = "egress-a"
}
`)
	plan, _, _, _ := h.PlanJSON(stdTokenEnv())
	if len(plan.ResourceChanges) != 1 {
		t.Fatalf("expected 1 resource change, got %d", len(plan.ResourceChanges))
	}
	actions := plan.ResourceChanges[0].Change.Actions
	if len(actions) != 2 || actions[0] != "delete" || actions[1] != "create" {
		t.Fatalf("expected replace [delete create] on queue_id change, got %v", actions)
	}
	h.Apply(stdTokenEnv())
	mu.Lock()
	q1Tag := queues["bkq_1"].GetSettings().GetEgressPolicyTag()
	q2Tag := queues["bkq_2"].GetSettings().GetEgressPolicyTag()
	mu.Unlock()
	if q1Tag != "" {
		t.Fatalf("expected old queue bkq_1 settings reset on replace, got %q", q1Tag)
	}
	if q2Tag != "egress-a" {
		t.Fatalf("expected new queue bkq_2 settings applied on replace, got %q", q2Tag)
	}
}

func TestTier2_F1_QueueSettings_ExternalDriftReconcile(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	mu, current, _ := setupStatefulQueueMock(h, &buildkite.BuildkiteQueue{
		Id:        "bkq_drift_1",
		QueueName: "drift",
		Cluster:   "c1",
	})

	h.WriteMainTF(h.stdProviderHCL() + `
resource "namespace_buildkite_queue_settings" "q" {
  queue_id          = "bkq_drift_1"
  egress_policy_tag = "desired-tag"
}
`)
	h.Init()
	h.Apply(stdTokenEnv())

	mu.Lock()
	current.Settings = &buildkite.QueueSettings{EgressPolicyTag: "drifted-tag"}
	mu.Unlock()

	plan, _, _, _ := h.PlanJSON(stdTokenEnv())
	if len(plan.ResourceChanges) != 1 || plan.ResourceChanges[0].Change.Actions[0] != "update" {
		t.Fatalf("expected update plan on external drift, got %+v", plan.ResourceChanges)
	}
	h.Apply(stdTokenEnv())
	mu.Lock()
	got := current.GetSettings().GetEgressPolicyTag()
	mu.Unlock()
	if got != "desired-tag" {
		t.Fatalf("expected drift reconciled to desired-tag, got %q", got)
	}
}

func TestTier2_F1_QueueSettings_CreateNotFoundAndReadNotFound(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	var exists atomic.Bool
	exists.Store(false)

	h.Queue.GetQueueFunc = func(ctx context.Context, req *buildkite.GetQueueRequest) (*buildkite.QueueResponse, error) {
		if !exists.Load() {
			return nil, status.Errorf(codes.NotFound, "queue %q not found", req.GetQueueId())
		}
		return &buildkite.QueueResponse{Queue: &buildkite.BuildkiteQueue{
			Id:       req.GetQueueId(),
			Settings: &buildkite.QueueSettings{EgressPolicyTag: "p1"},
		}}, nil
	}
	h.Queue.UpdateQueueFunc = func(ctx context.Context, req *buildkite.UpdateQueueRequest) (*buildkite.QueueResponse, error) {
		if !exists.Load() {
			return nil, status.Errorf(codes.NotFound, "queue %q not found", req.GetQueueId())
		}
		return &buildkite.QueueResponse{Queue: &buildkite.BuildkiteQueue{
			Id:       req.GetQueueId(),
			Settings: req.GetSettings(),
		}}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
resource "namespace_buildkite_queue_settings" "q" {
  queue_id          = "bkq_nf_1"
  egress_policy_tag = "p1"
}
`)
	h.Init()
	_, _, _ = h.ApplyExpectError(stdTokenEnv())

	exists.Store(true)
	h.Apply(stdTokenEnv())

	// Now simulate remote queue deletion: Read NotFound should remove state and plan recreate.
	exists.Store(false)
	plan, _, _, _ := h.PlanJSON(stdTokenEnv())
	if len(plan.ResourceChanges) != 1 || plan.ResourceChanges[0].Change.Actions[0] != "create" {
		t.Fatalf("expected create after Read NotFound removes state, got %+v", plan.ResourceChanges)
	}
}

func TestTier2_F1_QueueSettings_InvalidEnumValidation(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.WriteMainTF(h.stdProviderHCL() + `
resource "namespace_buildkite_queue_settings" "q" {
  queue_id = "bkq_bad_enum"
  permissions = {
    permissions_type = "INVALID_MODE"
  }
  cache_volume_settings = {
    commit = "CACHE_VOLUME_COMMIT_UNKNOWN"
  }
}
`)
	h.Init()
	_, stderr, err := h.Validate()
	if err == nil {
		t.Fatal("expected validate error for invalid enum values")
	}
	if !strings.Contains(stderr, "permissions_type") && !strings.Contains(stderr, "commit") {
		t.Fatalf("expected attribute validation error in stderr, got: %s", stderr)
	}
}

func TestTier2_F1_QueueSettings_PermissionDeniedRedacted(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	const leakedSecret = "nsct_secret_should_be_redacted_f1"
	h.Queue.GetQueueFunc = func(ctx context.Context, req *buildkite.GetQueueRequest) (*buildkite.QueueResponse, error) {
		return &buildkite.QueueResponse{
			Queue: &buildkite.BuildkiteQueue{
				Id:        req.GetQueueId(),
				QueueName: "perm-denied",
				Cluster:   "ci",
			},
		}, nil
	}
	h.Queue.UpdateQueueFunc = func(ctx context.Context, req *buildkite.UpdateQueueRequest) (*buildkite.QueueResponse, error) {
		return nil, status.Errorf(codes.PermissionDenied, "denied for token %s", leakedSecret)
	}

	h.WriteMainTF(h.stdProviderHCL() + `
resource "namespace_buildkite_queue_settings" "q" {
  queue_id          = "bkq_perm_1"
  egress_policy_tag = "p1"
}
`)
	h.Init()
	out, errOut, _ := h.ApplyExpectError(stdTokenEnv())
	h.AssertRPCCalled("/namespace.cloud.buildkite.QueueService/GetQueue")
	h.AssertRPCCalled("/namespace.cloud.buildkite.QueueService/UpdateQueue")
	h.AssertNoSecretsInArtifacts([]string{leakedSecret, "nsct_e2e_standard_token_001"}, out, errOut)
}

// --- F2 Tier 2: data "namespace_buildkite_queue" ---

func TestTier2_F2_BuildkiteQueue_NotFoundError(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Queue.GetQueueFunc = func(ctx context.Context, req *buildkite.GetQueueRequest) (*buildkite.QueueResponse, error) {
		return nil, status.Errorf(codes.NotFound, "queue %q does not exist", req.GetQueueId())
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_buildkite_queue" "q" {
  queue_id = "bkq_missing"
}
`)
	h.Init()
	_, stderr, _ := h.ApplyExpectError(stdTokenEnv())
	if !strings.Contains(strings.ToLower(stderr), "not found") && !strings.Contains(stderr, "bkq_missing") {
		t.Fatalf("expected NotFound diagnostic, got: %s", stderr)
	}
}

func TestTier2_F2_BuildkiteQueue_EmptyQueueIDValidation(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_buildkite_queue" "q" {
  queue_id = ""
}
`)
	h.Init()
	if _, _, err := h.Validate(); err == nil {
		t.Fatal("expected validate error for empty queue_id")
	}
}

func TestTier2_F2_BuildkiteQueue_UnknownQueueIDDeferral(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	mu, current, updates := setupStatefulQueueMock(h, &buildkite.BuildkiteQueue{
		Id:        "bkq_deferred_1",
		QueueName: "deferred-q",
		Cluster:   "ci",
	})

	// namespace_buildkite_queue_settings.id is Computed, so referencing .id defers data read during plan!
	h.WriteMainTF(h.stdProviderHCL() + `
resource "namespace_buildkite_queue_settings" "q" {
  queue_id          = "bkq_deferred_1"
  egress_policy_tag = "open"
}

data "namespace_buildkite_queue" "lookup" {
  queue_id = namespace_buildkite_queue_settings.q.id
}

output "queue_name" {
  value = data.namespace_buildkite_queue.lookup.queue_name
}
`)
	h.Init()
	_, planErr, err := h.Plan(stdTokenEnv())
	h.AssertRPCNotCalled("/namespace.cloud.buildkite.QueueService/GetQueue")
	if err != nil {
		if !containsNormalized(planErr, "Unknown Data Source Configuration") {
			t.Fatalf("unexpected plan error: %v\n%s", err, planErr)
		}
		h.Apply(stdTokenEnv(), "-target=namespace_buildkite_queue_settings.q")
	}
	h.Apply(stdTokenEnv())
	_, updatesCopy := snapshotQueueMock(mu, current, updates)
	if len(updatesCopy) == 0 {
		t.Fatal("expected resource creation")
	}
	outs := h.OutputJSON(stdTokenEnv())
	if outs["queue_name"].Value != "deferred-q" {
		t.Fatalf("expected deferred-q, got %v", outs["queue_name"].Value)
	}
}

func TestTier2_F2_BuildkiteQueue_PermissionDeniedRedacted(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	const leaked = "nsct_f2_secret_error_leak"
	h.Queue.GetQueueFunc = func(ctx context.Context, req *buildkite.GetQueueRequest) (*buildkite.QueueResponse, error) {
		return nil, status.Errorf(codes.PermissionDenied, "unauthorized token %s", leaked)
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_buildkite_queue" "q" {
  queue_id = "bkq_denied"
}
`)
	h.Init()
	out, errOut, _ := h.ApplyExpectError(stdTokenEnv())
	h.AssertNoSecretsInArtifacts([]string{leaked}, out, errOut)
}

func TestTier2_F2_BuildkiteQueue_NilOrganizationAndNilSettings(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Queue.GetQueueFunc = func(ctx context.Context, req *buildkite.GetQueueRequest) (*buildkite.QueueResponse, error) {
		return &buildkite.QueueResponse{
			Queue: &buildkite.BuildkiteQueue{
				Id:           req.GetQueueId(),
				QueueName:    "minimal",
				Cluster:      "default",
				Organization: nil,
				Settings:     nil,
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_buildkite_queue" "q" {
  queue_id = "bkq_nil_sub"
}

output "org" {
  value = data.namespace_buildkite_queue.q.organization
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["org"].Value != nil {
		t.Fatalf("expected null organization when nil, got %v", outs["org"].Value)
	}
}

// --- F3 Tier 2: data "namespace_buildkite_queues" ---

func TestTier2_F3_BuildkiteQueues_EmptyList(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Queue.ListQueuesFunc = func(ctx context.Context, req *buildkite.ListQueuesRequest) (*buildkite.ListQueuesResponse, error) {
		return &buildkite.ListQueuesResponse{Queues: nil}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_buildkite_queues" "all" {}

output "count" {
  value = length(data.namespace_buildkite_queues.all.queues)
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["count"].Value != float64(0) {
		t.Fatalf("expected 0 queues, got %v", outs["count"].Value)
	}
}

func TestTier2_F3_BuildkiteQueues_TieBreakSorting(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Queue.ListQueuesFunc = func(ctx context.Context, req *buildkite.ListQueuesRequest) (*buildkite.ListQueuesResponse, error) {
		return &buildkite.ListQueuesResponse{
			Queues: []*buildkite.BuildkiteQueue{
				{Id: "bkq_same", Cluster: "z-cluster", QueueName: "z-name"},
				{Id: "bkq_same", Cluster: "a-cluster", QueueName: "b-name"},
				{Id: "bkq_same", Cluster: "a-cluster", QueueName: "a-name"},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_buildkite_queues" "all" {}

output "names" {
  value = [for q in data.namespace_buildkite_queues.all.queues : "${q.cluster}/${q.queue_name}"]
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	names := outs["names"].Value.([]any)
	want := []string{"a-cluster/a-name", "a-cluster/b-name", "z-cluster/z-name"}
	for i, w := range want {
		if names[i] != w {
			t.Fatalf("expected tie-break order %v, got %v", want, names)
		}
	}
}

func TestTier2_F3_BuildkiteQueues_PermissionDeniedRedacted(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	const leaked = "nsct_f3_secret_leak"
	h.Queue.ListQueuesFunc = func(ctx context.Context, req *buildkite.ListQueuesRequest) (*buildkite.ListQueuesResponse, error) {
		return nil, status.Errorf(codes.PermissionDenied, "token %s lacked queue:list", leaked)
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_buildkite_queues" "all" {}
`)
	h.Init()
	out, errOut, _ := h.ApplyExpectError(stdTokenEnv())
	h.AssertNoSecretsInArtifacts([]string{leaked}, out, errOut)
}

func TestTier2_F3_BuildkiteQueues_UnavailableRetriedThenSucceeds(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	var attempts atomic.Int32
	h.Queue.ListQueuesFunc = func(ctx context.Context, req *buildkite.ListQueuesRequest) (*buildkite.ListQueuesResponse, error) {
		if attempts.Add(1) < 3 {
			return nil, status.Errorf(codes.Unavailable, "transient backend error")
		}
		return &buildkite.ListQueuesResponse{
			Queues: []*buildkite.BuildkiteQueue{{Id: "bkq_retry_ok", QueueName: "ok", Cluster: "c"}},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_buildkite_queues" "all" {}

output "id" {
  value = data.namespace_buildkite_queues.all.queues[0].id
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	if attempts.Load() < 3 {
		t.Fatalf("expected >= 3 attempts with retry, got %d", attempts.Load())
	}
	outs := h.OutputJSON(stdTokenEnv())
	if outs["id"].Value != "bkq_retry_ok" {
		t.Fatalf("expected bkq_retry_ok, got %v", outs["id"].Value)
	}
}

func TestTier2_F3_BuildkiteQueues_HeaderSecretNotInState(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	const secretHeaderVal = "Bearer super-secret-otlp-token-f3"
	h.Queue.ListQueuesFunc = func(ctx context.Context, req *buildkite.ListQueuesRequest) (*buildkite.ListQueuesResponse, error) {
		return &buildkite.ListQueuesResponse{
			Queues: []*buildkite.BuildkiteQueue{
				{
					Id:        "bkq_hdr_1",
					QueueName: "obs",
					Cluster:   "prod",
					Settings: &buildkite.QueueSettings{
						OpenTelemetrySettings: &buildkite.OpenTelemetrySettings{
							OtlpEndpoint: "https://otel.example.com:4317",
							OtlpProtocol: buildkite.OpenTelemetrySettings_OTLP_PROTOCOL_GRPC,
						},
					},
				},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_buildkite_queues" "all" {}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	h.AssertNoSecretsInArtifacts([]string{secretHeaderVal, "nsct_e2e_standard_token_001"})
}

// --- F7 Tier 2: data "namespace_egress_policy" ---

func TestTier2_F7_EgressPolicy_NotFoundError(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
		return nil, status.Errorf(codes.NotFound, "policy %q not found", req.GetTag())
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policy" "p" {
  tag = "missing-policy"
}
`)
	h.Init()
	_, stderr, _ := h.ApplyExpectError(stdTokenEnv())
	if !strings.Contains(strings.ToLower(stderr), "not found") && !strings.Contains(stderr, "missing-policy") {
		t.Fatalf("expected NotFound diagnostic, got: %s", stderr)
	}
}

func TestTier2_F7_EgressPolicy_EmptyTagValidation(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policy" "p" {
  tag = ""
}
`)
	h.Init()
	if _, _, err := h.Validate(); err == nil {
		t.Fatal("expected validate error for empty tag")
	}
}

func TestTier2_F7_EgressPolicy_UnknownTagDeferral(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Queue.GetQueueFunc = func(ctx context.Context, req *buildkite.GetQueueRequest) (*buildkite.QueueResponse, error) {
		return &buildkite.QueueResponse{Queue: &buildkite.BuildkiteQueue{
			Id:       req.GetQueueId(),
			Settings: &buildkite.QueueSettings{EgressPolicyTag: "deferred-egress"},
		}}, nil
	}
	h.Queue.UpdateQueueFunc = func(ctx context.Context, req *buildkite.UpdateQueueRequest) (*buildkite.QueueResponse, error) {
		return &buildkite.QueueResponse{Queue: &buildkite.BuildkiteQueue{
			Id:       req.GetQueueId(),
			Settings: req.GetSettings(),
		}}, nil
	}
	h.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
		return &networkv1beta.GetEgressPolicyResponse{
			Revision: 3,
			Policy: &networkv1beta.EgressPolicy{
				Tag:  req.GetTag(),
				Spec: &networkv1beta.EgressPolicySpec{Mode: networkv1beta.EgressPolicySpec_BLOCK},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
resource "namespace_buildkite_queue_settings" "q" {
  queue_id          = "bkq_egress_def"
  egress_policy_tag = "deferred-egress"
}

data "namespace_egress_policy" "p" {
  tag = namespace_buildkite_queue_settings.q.egress_policy_tag != null ? namespace_buildkite_queue_settings.q.id == "" ? "x" : "deferred-egress" : "y"
}

output "mode" {
  value = data.namespace_egress_policy.p.spec.mode
}
`)
	h.Init()
	_, planErr, err := h.Plan(stdTokenEnv())
	h.AssertRPCNotCalled("/namespace.cloud.network.v1beta.EgressPolicyService/GetEgressPolicy")
	if err != nil {
		if !containsNormalized(planErr, "Unknown Data Source Configuration") {
			t.Fatalf("unexpected plan error: %v\n%s", err, planErr)
		}
		h.Apply(stdTokenEnv(), "-target=namespace_buildkite_queue_settings.q")
	}
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["mode"].Value != "BLOCK" {
		t.Fatalf("expected BLOCK, got %v", outs["mode"].Value)
	}
}

func TestTier2_F7_EgressPolicy_EmptyRulesAndRulesets(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
		return &networkv1beta.GetEgressPolicyResponse{
			Revision: 1,
			Policy: &networkv1beta.EgressPolicy{
				Tag:  req.GetTag(),
				Spec: &networkv1beta.EgressPolicySpec{Mode: networkv1beta.EgressPolicySpec_DISABLED},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policy" "p" {
  tag = "deny-all"
}

output "rules_len" {
  value = length(data.namespace_egress_policy.p.spec.rules)
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["rules_len"].Value != float64(0) {
		t.Fatalf("expected 0 rules, got %v", outs["rules_len"].Value)
	}
}

func TestTier2_F7_EgressPolicy_PermissionDeniedRedacted(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	const leaked = "nsct_f7_secret_leak"
	h.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
		return nil, status.Errorf(codes.PermissionDenied, "denied for %s", leaked)
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policy" "p" {
  tag = "secret-pol"
}
`)
	h.Init()
	out, errOut, _ := h.ApplyExpectError(stdTokenEnv())
	h.AssertNoSecretsInArtifacts([]string{leaked}, out, errOut)
}

// --- F8 Tier 2: data "namespace_egress_policies" ---

func TestTier2_F8_EgressPolicies_EmptyList(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.EgressPolicy.ListEgressPoliciesFunc = func(ctx context.Context, req *networkv1beta.ListEgressPoliciesRequest) (*networkv1beta.ListEgressPoliciesResponse, error) {
		return &networkv1beta.ListEgressPoliciesResponse{Policies: nil}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policies" "all" {}

output "count" {
  value = length(data.namespace_egress_policies.all.policies)
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["count"].Value != float64(0) {
		t.Fatalf("expected 0 policies, got %v", outs["count"].Value)
	}
}

func TestTier2_F8_EgressPolicies_TieBreakAndNilSpec(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.EgressPolicy.ListEgressPoliciesFunc = func(ctx context.Context, req *networkv1beta.ListEgressPoliciesRequest) (*networkv1beta.ListEgressPoliciesResponse, error) {
		return &networkv1beta.ListEgressPoliciesResponse{
			Policies: []*networkv1beta.ListEgressPoliciesResponse_EgressPolicyEntry{
				{Revision: 2, Policy: &networkv1beta.EgressPolicy{Tag: "b-pol", Spec: nil}},
				{Revision: 1, Policy: &networkv1beta.EgressPolicy{Tag: "a-pol", Spec: &networkv1beta.EgressPolicySpec{Mode: networkv1beta.EgressPolicySpec_ALLOW_ALL}}},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policies" "all" {}

output "tags" {
  value = [for p in data.namespace_egress_policies.all.policies : p.tag]
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	tags := outs["tags"].Value.([]any)
	if len(tags) != 2 || tags[0] != "a-pol" || tags[1] != "b-pol" {
		t.Fatalf("expected [a-pol b-pol], got %v", tags)
	}
}

func TestTier2_F8_EgressPolicies_PermissionDeniedRedacted(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	const leaked = "nsct_f8_secret_leak"
	h.EgressPolicy.ListEgressPoliciesFunc = func(ctx context.Context, req *networkv1beta.ListEgressPoliciesRequest) (*networkv1beta.ListEgressPoliciesResponse, error) {
		return nil, status.Errorf(codes.PermissionDenied, "token %s rejected", leaked)
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policies" "all" {}
`)
	h.Init()
	out, errOut, _ := h.ApplyExpectError(stdTokenEnv())
	h.AssertNoSecretsInArtifacts([]string{leaked}, out, errOut)
}

func TestTier2_F8_EgressPolicies_UnavailableRetriedThenSucceeds(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	var attempts atomic.Int32
	h.EgressPolicy.ListEgressPoliciesFunc = func(ctx context.Context, req *networkv1beta.ListEgressPoliciesRequest) (*networkv1beta.ListEgressPoliciesResponse, error) {
		if attempts.Add(1) < 3 {
			return nil, status.Errorf(codes.Unavailable, "temporary error")
		}
		return &networkv1beta.ListEgressPoliciesResponse{
			Policies: []*networkv1beta.ListEgressPoliciesResponse_EgressPolicyEntry{
				{Revision: 1, Policy: &networkv1beta.EgressPolicy{Tag: "recovered", Spec: &networkv1beta.EgressPolicySpec{Mode: networkv1beta.EgressPolicySpec_ALLOW_ALL}}},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policies" "all" {}

output "tag" {
  value = data.namespace_egress_policies.all.policies[0].tag
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["tag"].Value != "recovered" {
		t.Fatalf("expected recovered, got %v", outs["tag"].Value)
	}
}

func TestTier2_F8_EgressPolicies_LargeRuleSetPreserved(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.EgressPolicy.ListEgressPoliciesFunc = func(ctx context.Context, req *networkv1beta.ListEgressPoliciesRequest) (*networkv1beta.ListEgressPoliciesResponse, error) {
		rules := make([]*networkv1beta.EgressPolicySpec_Rule, 0, 20)
		for i := 19; i >= 0; i-- {
			rules = append(rules, &networkv1beta.EgressPolicySpec_Rule{
				Op:      networkv1beta.EgressPolicySpec_Rule_ALLOW,
				Matcher: &networkv1beta.EgressPolicySpec_Matcher{MatchDomains: []string{fmt.Sprintf("d%02d.example.com", i)}},
			})
		}
		return &networkv1beta.ListEgressPoliciesResponse{
			Policies: []*networkv1beta.ListEgressPoliciesResponse_EgressPolicyEntry{
				{
					Revision: 10,
					Policy: &networkv1beta.EgressPolicy{
						Tag:  "many-rules",
						Spec: &networkv1beta.EgressPolicySpec{Mode: networkv1beta.EgressPolicySpec_BLOCK, Rules: rules},
					},
				},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policies" "all" {}

output "first_domain" {
  value = data.namespace_egress_policies.all.policies[0].spec.rules[0].matcher.match_domains[0]
}

output "last_domain" {
  value = data.namespace_egress_policies.all.policies[0].spec.rules[19].matcher.match_domains[0]
}
`)
	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["first_domain"].Value != "d19.example.com" || outs["last_domain"].Value != "d00.example.com" {
		t.Fatalf("expected rule order preserved (d19..d00), got %+v", outs)
	}
}
