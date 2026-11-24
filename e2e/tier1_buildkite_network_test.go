//go:build e2e

package e2e_test

import (
	"context"
	"sync"
	"testing"

	buildkite "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/buildkite"
	iamv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/iam/v1beta"
	networkv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/network/v1beta"
	stdlib "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/stdlib"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func setupStatefulQueueMock(h *Harness, initial *buildkite.BuildkiteQueue) (*sync.Mutex, *buildkite.BuildkiteQueue, *[]*buildkite.UpdateQueueRequest) {
	var mu sync.Mutex
	current := proto.Clone(initial).(*buildkite.BuildkiteQueue)
	var updates []*buildkite.UpdateQueueRequest

	h.Queue.GetQueueFunc = func(ctx context.Context, req *buildkite.GetQueueRequest) (*buildkite.QueueResponse, error) {
		mu.Lock()
		defer mu.Unlock()
		if req.GetQueueId() != current.GetId() {
			return nil, status.Errorf(codes.NotFound, "queue %q not found", req.GetQueueId())
		}
		return &buildkite.QueueResponse{Queue: proto.Clone(current).(*buildkite.BuildkiteQueue)}, nil
	}

	h.Queue.UpdateQueueFunc = func(ctx context.Context, req *buildkite.UpdateQueueRequest) (*buildkite.QueueResponse, error) {
		mu.Lock()
		defer mu.Unlock()
		if req.GetQueueId() != current.GetId() {
			return nil, status.Errorf(codes.NotFound, "queue %q not found", req.GetQueueId())
		}
		updates = append(updates, proto.Clone(req).(*buildkite.UpdateQueueRequest))
		if req.GetSettings() == nil {
			current.Settings = &buildkite.QueueSettings{}
		} else {
			current.Settings = proto.Clone(req.GetSettings()).(*buildkite.QueueSettings)
		}
		return &buildkite.QueueResponse{Queue: proto.Clone(current).(*buildkite.BuildkiteQueue)}, nil
	}

	return &mu, current, &updates
}

func snapshotQueueMock(mu *sync.Mutex, current *buildkite.BuildkiteQueue, updates *[]*buildkite.UpdateQueueRequest) (*buildkite.BuildkiteQueue, []*buildkite.UpdateQueueRequest) {
	mu.Lock()
	defer mu.Unlock()
	var curCopy *buildkite.BuildkiteQueue
	if current != nil {
		curCopy = proto.Clone(current).(*buildkite.BuildkiteQueue)
	}
	var updCopy []*buildkite.UpdateQueueRequest
	if updates != nil {
		updCopy = make([]*buildkite.UpdateQueueRequest, len(*updates))
		for i, u := range *updates {
			if u != nil {
				updCopy[i] = proto.Clone(u).(*buildkite.UpdateQueueRequest)
			}
		}
	}
	return curCopy, updCopy
}

// --- F1: resource "namespace_buildkite_queue_settings" ---

func TestTier1_F1_QueueSettings_MinimalDefaults(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	setupStatefulQueueMock(h, &buildkite.BuildkiteQueue{
		Id:        "bkq_min_1",
		QueueName: "default",
		Cluster:   "ci",
		Organization: &buildkite.Organization{
			OrgSlug: "acme",
			OrgUuid: "org-uuid-1",
		},
	})

	h.WriteMainTF(h.stdProviderHCL() + `
resource "namespace_buildkite_queue_settings" "q" {
  queue_id = "bkq_min_1"
  permissions = {
    permissions_type = "DEFAULT"
  }
  cache_volume_settings = {
    commit = "CACHE_VOLUME_COMMIT_DEFAULT"
  }
}

output "queue_id" {
  value = namespace_buildkite_queue_settings.q.id
}
`)

	h.Init()
	h.Apply(stdTokenEnv())

	outs := h.OutputJSON(stdTokenEnv())
	if got := outs["queue_id"].Value; got != "bkq_min_1" {
		t.Fatalf("expected id bkq_min_1, got %v", got)
	}
	h.AssertRPCCalled("/namespace.cloud.buildkite.QueueService/UpdateQueue")
	h.AssertRPCCalled("/namespace.cloud.buildkite.QueueService/GetQueue")
}

func TestTier1_F1_QueueSettings_FullConfiguration(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	mu, current, updates := setupStatefulQueueMock(h, &buildkite.BuildkiteQueue{
		Id:        "bkq_full_1",
		QueueName: "build-linux",
		Cluster:   "prod",
	})

	h.WriteMainTF(h.stdProviderHCL() + `
resource "namespace_buildkite_queue_settings" "q" {
  queue_id          = "bkq_full_1"
  egress_policy_tag = "restricted-ci"
  permissions = {
    permissions_type = "CUSTOM"
    workload_permissions = [
      {
        resource_type = "vault/object"
        resource_id   = "sec_otel_1"
        actions       = ["read"]
      }
    ]
  }
  open_telemetry_settings = {
    otlp_endpoint = "https://otel.example.com:4317"
    otlp_protocol = "OTLP_PROTOCOL_GRPC"
    resource_attributes = {
      env  = "prod"
      team = "platform"
    }
    headers = [
      {
        name = "Authorization"
        value_from = {
          from_secret_id = "sec_otel_1"
        }
      }
    ]
  }
  cache_volume_settings = {
    commit = "CACHE_VOLUME_COMMIT_NEVER"
  }
}
`)

	h.Init()
	h.Apply(stdTokenEnv())

	_, gotUpdates := snapshotQueueMock(mu, current, updates)
	if len(gotUpdates) != 1 {
		t.Fatalf("expected 1 UpdateQueue call, got %d", len(gotUpdates))
	}
	sent := gotUpdates[0].GetSettings()
	if sent.GetEgressPolicyTag() != "restricted-ci" {
		t.Fatalf("expected egress_policy_tag restricted-ci, got %q", sent.GetEgressPolicyTag())
	}
	if sent.GetPermissions().GetPermissionsType() != buildkite.PermissionsType_CUSTOM {
		t.Fatalf("expected CUSTOM permissions, got %v", sent.GetPermissions().GetPermissionsType())
	}
	headers := sent.GetOpenTelemetrySettings().GetHeaders()
	if len(headers) == 0 || headers[0].GetValueFrom().GetFromSecretId() != "sec_otel_1" {
		t.Fatalf("expected from_secret_id sec_otel_1, got %+v", headers)
	}
}

func TestTier1_F1_QueueSettings_UpdateInPlace(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	mu, current, updates := setupStatefulQueueMock(h, &buildkite.BuildkiteQueue{
		Id:        "bkq_upd_1",
		QueueName: "upd-queue",
		Cluster:   "prod",
	})

	h.WriteMainTF(h.stdProviderHCL() + `
resource "namespace_buildkite_queue_settings" "q" {
  queue_id          = "bkq_upd_1"
  egress_policy_tag = "policy-v1"
  cache_volume_settings = {
    commit = "CACHE_VOLUME_COMMIT_DEFAULT"
  }
}
`)
	h.Init()
	h.Apply(stdTokenEnv())

	h.WriteMainTF(h.stdProviderHCL() + `
resource "namespace_buildkite_queue_settings" "q" {
  queue_id          = "bkq_upd_1"
  egress_policy_tag = "policy-v2"
  open_telemetry_settings = {
    otlp_endpoint = "https://otel.example.com:4318"
    otlp_protocol = "OTLP_PROTOCOL_HTTP_PROTOBUF"
  }
  cache_volume_settings = {
    commit = "CACHE_VOLUME_COMMIT_NEVER"
  }
}
`)

	plan, _, _, _ := h.PlanJSON(stdTokenEnv())
	if len(plan.ResourceChanges) != 1 || len(plan.ResourceChanges[0].Change.Actions) != 1 || plan.ResourceChanges[0].Change.Actions[0] != "update" {
		t.Fatalf("expected in-place update action, got %+v", plan.ResourceChanges)
	}

	h.Apply(stdTokenEnv())
	_, gotUpdates := snapshotQueueMock(mu, current, updates)
	if len(gotUpdates) != 2 {
		t.Fatalf("expected 2 UpdateQueue calls, got %d", len(gotUpdates))
	}
	if gotUpdates[1].GetSettings().GetEgressPolicyTag() != "policy-v2" {
		t.Fatalf("expected updated egress_policy_tag policy-v2, got %q", gotUpdates[1].GetSettings().GetEgressPolicyTag())
	}
}

func TestTier1_F1_QueueSettings_ImportRoundTrip(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	setupStatefulQueueMock(h, &buildkite.BuildkiteQueue{
		Id:        "bkq_imp_1",
		QueueName: "imported",
		Cluster:   "prod",
		Settings: &buildkite.QueueSettings{
			EgressPolicyTag: "strict",
			Permissions: &buildkite.Permissions{
				PermissionsType: buildkite.PermissionsType_DEFAULT,
			},
			CacheVolumeSettings: &buildkite.CacheVolumeSettings{
				Commit: buildkite.CacheVolumeSettings_CACHE_VOLUME_COMMIT_DEFAULT,
			},
		},
	})

	h.WriteMainTF(h.stdProviderHCL() + `
resource "namespace_buildkite_queue_settings" "q" {
  queue_id          = "bkq_imp_1"
  egress_policy_tag = "strict"
  permissions = {
    permissions_type = "DEFAULT"
  }
  cache_volume_settings = {
    commit = "CACHE_VOLUME_COMMIT_DEFAULT"
  }
}
`)

	h.Init()
	h.Import(stdTokenEnv(), "namespace_buildkite_queue_settings.q", "bkq_imp_1")

	stdout, stderr, err := h.Plan(stdTokenEnv(), "-detailed-exitcode")
	if err != nil {
		t.Fatalf("expected no-diff plan after import, got err=%v\nStdout:\n%s\nStderr:\n%s", err, stdout, stderr)
	}
}

func TestTier1_F1_QueueSettings_DestroyResetsSettings(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	mu, current, updates := setupStatefulQueueMock(h, &buildkite.BuildkiteQueue{
		Id:        "bkq_del_1",
		QueueName: "ephemeral-q",
		Cluster:   "ci",
	})

	h.WriteMainTF(h.stdProviderHCL() + `
resource "namespace_buildkite_queue_settings" "q" {
  queue_id          = "bkq_del_1"
  egress_policy_tag = "egress-1"
  cache_volume_settings = {
    commit = "CACHE_VOLUME_COMMIT_NEVER"
  }
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	h.Destroy(stdTokenEnv())

	gotCurrent, gotUpdates := snapshotQueueMock(mu, current, updates)
	if len(gotUpdates) < 2 {
		t.Fatalf("expected at least 2 UpdateQueue calls (create + destroy reset), got %d", len(gotUpdates))
	}
	last := gotUpdates[len(gotUpdates)-1].GetSettings()
	if last.GetEgressPolicyTag() != "" || last.GetPermissions() != nil || last.GetOpenTelemetrySettings() != nil || last.GetCacheVolumeSettings() != nil {
		t.Fatalf("expected destroy to send empty QueueSettings, got %+v", last)
	}
	if gotCurrent.GetSettings().GetEgressPolicyTag() != "" {
		t.Fatalf("expected server settings to be reset, got %+v", gotCurrent.GetSettings())
	}
}

// --- F2: data "namespace_buildkite_queue" ---

func TestTier1_F2_BuildkiteQueue_FullMetadataAndSettings(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Queue.GetQueueFunc = func(ctx context.Context, req *buildkite.GetQueueRequest) (*buildkite.QueueResponse, error) {
		return &buildkite.QueueResponse{
			Queue: &buildkite.BuildkiteQueue{
				Id:        req.GetQueueId(),
				QueueName: "linux-amd64",
				Cluster:   "prod-cluster",
				Organization: &buildkite.Organization{
					OrgSlug: "acme-corp",
					OrgUuid: "11111111-2222-3333-4444-555555555555",
				},
				Settings: &buildkite.QueueSettings{
					EgressPolicyTag: "allow-github",
					Permissions: &buildkite.Permissions{
						PermissionsType: buildkite.PermissionsType_CUSTOM,
						WorkloadPermissions: []*iamv1beta.Permission{
							{ResourceType: "vault/object", ResourceId: "sec_1", Actions: []string{"describe"}},
						},
					},
					CacheVolumeSettings: &buildkite.CacheVolumeSettings{
						Commit: buildkite.CacheVolumeSettings_CACHE_VOLUME_COMMIT_DEFAULT,
					},
				},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_buildkite_queue" "q" {
  queue_id = "bkq_ds_1"
}

output "queue" {
  value = data.namespace_buildkite_queue.q
}
`)

	h.Init()
	h.Apply(stdTokenEnv())

	outs := h.OutputJSON(stdTokenEnv())
	q := outs["queue"].Value.(map[string]any)
	if q["queue_name"] != "linux-amd64" || q["cluster"] != "prod-cluster" {
		t.Fatalf("unexpected queue output: %+v", q)
	}
	org := q["organization"].(map[string]any)
	if org["org_slug"] != "acme-corp" || org["org_uuid"] != "11111111-2222-3333-4444-555555555555" {
		t.Fatalf("unexpected organization: %+v", org)
	}
}

func TestTier1_F2_BuildkiteQueue_DefaultPermissions(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Queue.GetQueueFunc = func(ctx context.Context, req *buildkite.GetQueueRequest) (*buildkite.QueueResponse, error) {
		return &buildkite.QueueResponse{
			Queue: &buildkite.BuildkiteQueue{
				Id:        "bkq_def_1",
				QueueName: "default",
				Cluster:   "dev",
				Settings: &buildkite.QueueSettings{
					Permissions: &buildkite.Permissions{
						PermissionsType: buildkite.PermissionsType_DEFAULT,
					},
				},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_buildkite_queue" "q" {
  queue_id = "bkq_def_1"
}

output "perm_type" {
  value = data.namespace_buildkite_queue.q.settings.permissions.permissions_type
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["perm_type"].Value != "DEFAULT" {
		t.Fatalf("expected DEFAULT, got %v", outs["perm_type"].Value)
	}
}

func TestTier1_F2_BuildkiteQueue_OtelHTTPProtobufAndHeaders(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Queue.GetQueueFunc = func(ctx context.Context, req *buildkite.GetQueueRequest) (*buildkite.QueueResponse, error) {
		return &buildkite.QueueResponse{
			Queue: &buildkite.BuildkiteQueue{
				Id:        "bkq_otel_1",
				QueueName: "otel-q",
				Cluster:   "obs",
				Settings: &buildkite.QueueSettings{
					OpenTelemetrySettings: &buildkite.OpenTelemetrySettings{
						OtlpEndpoint:       "https://otlp.example.com/v1/traces",
						OtlpProtocol:       buildkite.OpenTelemetrySettings_OTLP_PROTOCOL_HTTP_PROTOBUF,
						ResourceAttributes: map[string]string{"service": "bk-runner"},
						Headers: []*stdlib.HttpHeader{
							{
								Name:      "X-API-Key",
								ValueFrom: &stdlib.ResolvableValue{FromSecretId: "sec_otlp_key"},
							},
						},
					},
				},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_buildkite_queue" "q" {
  queue_id = "bkq_otel_1"
}

output "protocol" {
  value = data.namespace_buildkite_queue.q.settings.open_telemetry_settings.otlp_protocol
}

output "secret_ref" {
  value = data.namespace_buildkite_queue.q.settings.open_telemetry_settings.headers[0].value_from.from_secret_id
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["protocol"].Value != "OTLP_PROTOCOL_HTTP_PROTOBUF" {
		t.Fatalf("unexpected protocol: %v", outs["protocol"].Value)
	}
	if outs["secret_ref"].Value != "sec_otlp_key" {
		t.Fatalf("unexpected secret_ref: %v", outs["secret_ref"].Value)
	}
}

func TestTier1_F2_BuildkiteQueue_EmptySettings(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Queue.GetQueueFunc = func(ctx context.Context, req *buildkite.GetQueueRequest) (*buildkite.QueueResponse, error) {
		return &buildkite.QueueResponse{
			Queue: &buildkite.BuildkiteQueue{
				Id:        "bkq_empty_1",
				QueueName: "plain",
				Cluster:   "dev",
				Settings:  nil,
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_buildkite_queue" "q" {
  queue_id = "bkq_empty_1"
}

output "queue_name" {
  value = data.namespace_buildkite_queue.q.queue_name
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["queue_name"].Value != "plain" {
		t.Fatalf("expected plain, got %v", outs["queue_name"].Value)
	}
}

func TestTier1_F2_BuildkiteQueue_GlobalEndpointRouting(t *testing.T) {
	t.Parallel()
	h := NewSplitHarness(t)

	h.Queue.GetQueueFunc = func(ctx context.Context, req *buildkite.GetQueueRequest) (*buildkite.QueueResponse, error) {
		return &buildkite.QueueResponse{
			Queue: &buildkite.BuildkiteQueue{Id: req.GetQueueId(), QueueName: "routed", Cluster: "c1"},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_buildkite_queue" "q" {
  queue_id = "bkq_route_1"
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	h.AssertRPCCalledOnEndpoint("global", "/namespace.cloud.buildkite.QueueService/GetQueue")
}

// --- F3: data "namespace_buildkite_queues" ---

func TestTier1_F3_BuildkiteQueues_MultipleQueues(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Queue.ListQueuesFunc = func(ctx context.Context, req *buildkite.ListQueuesRequest) (*buildkite.ListQueuesResponse, error) {
		return &buildkite.ListQueuesResponse{
			Queues: []*buildkite.BuildkiteQueue{
				{Id: "bkq_1", QueueName: "arm64", Cluster: "ci", Organization: &buildkite.Organization{OrgSlug: "org1", OrgUuid: "u1"}},
				{Id: "bkq_2", QueueName: "amd64", Cluster: "ci", Organization: &buildkite.Organization{OrgSlug: "org1", OrgUuid: "u1"}},
			},
		}, nil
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
	if outs["count"].Value != float64(2) {
		t.Fatalf("expected 2 queues, got %v", outs["count"].Value)
	}
}

func TestTier1_F3_BuildkiteQueues_SingleQueue(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Queue.ListQueuesFunc = func(ctx context.Context, req *buildkite.ListQueuesRequest) (*buildkite.ListQueuesResponse, error) {
		return &buildkite.ListQueuesResponse{
			Queues: []*buildkite.BuildkiteQueue{
				{
					Id:        "bkq_only",
					QueueName: "default",
					Cluster:   "main",
					Settings: &buildkite.QueueSettings{
						EgressPolicyTag: "locked",
					},
				},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_buildkite_queues" "all" {}

output "egress" {
  value = data.namespace_buildkite_queues.all.queues[0].settings.egress_policy_tag
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["egress"].Value != "locked" {
		t.Fatalf("expected locked, got %v", outs["egress"].Value)
	}
}

func TestTier1_F3_BuildkiteQueues_DeterministicOrderByID(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Queue.ListQueuesFunc = func(ctx context.Context, req *buildkite.ListQueuesRequest) (*buildkite.ListQueuesResponse, error) {
		return &buildkite.ListQueuesResponse{
			Queues: []*buildkite.BuildkiteQueue{
				{Id: "bkq_c", QueueName: "q3", Cluster: "c"},
				{Id: "bkq_a", QueueName: "q1", Cluster: "c"},
				{Id: "bkq_b", QueueName: "q2", Cluster: "c"},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_buildkite_queues" "all" {}

output "ids" {
  value = [for q in data.namespace_buildkite_queues.all.queues : q.id]
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	ids := outs["ids"].Value.([]any)
	want := []string{"bkq_a", "bkq_b", "bkq_c"}
	for i, w := range want {
		if ids[i] != w {
			t.Fatalf("expected sorted ids %v, got %v", want, ids)
		}
	}
}

func TestTier1_F3_BuildkiteQueues_MixedSettingsAndNilSettings(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.Queue.ListQueuesFunc = func(ctx context.Context, req *buildkite.ListQueuesRequest) (*buildkite.ListQueuesResponse, error) {
		return &buildkite.ListQueuesResponse{
			Queues: []*buildkite.BuildkiteQueue{
				{Id: "bkq_1", QueueName: "q1", Cluster: "c", Settings: nil},
				{Id: "bkq_2", QueueName: "q2", Cluster: "c", Settings: &buildkite.QueueSettings{
					CacheVolumeSettings: &buildkite.CacheVolumeSettings{Commit: buildkite.CacheVolumeSettings_CACHE_VOLUME_COMMIT_NEVER},
				}},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_buildkite_queues" "all" {}

output "names" {
  value = [for q in data.namespace_buildkite_queues.all.queues : q.queue_name]
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	names := outs["names"].Value.([]any)
	if len(names) != 2 || names[0] != "q1" || names[1] != "q2" {
		t.Fatalf("unexpected names: %v", names)
	}
}

func TestTier1_F3_BuildkiteQueues_GlobalEndpointRouting(t *testing.T) {
	t.Parallel()
	h := NewSplitHarness(t)

	h.Queue.ListQueuesFunc = func(ctx context.Context, req *buildkite.ListQueuesRequest) (*buildkite.ListQueuesResponse, error) {
		return &buildkite.ListQueuesResponse{}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_buildkite_queues" "all" {}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	h.AssertRPCCalledOnEndpoint("global", "/namespace.cloud.buildkite.QueueService/ListQueues")
}

// --- F7: data "namespace_egress_policy" ---

func TestTier1_F7_EgressPolicy_AllowModeAndRules(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
		return &networkv1beta.GetEgressPolicyResponse{
			Revision: 7,
			Policy: &networkv1beta.EgressPolicy{
				Tag:         req.GetTag(),
				Description: "Allow GitHub only",
				Spec: &networkv1beta.EgressPolicySpec{
					Mode: networkv1beta.EgressPolicySpec_BLOCK,
					Rules: []*networkv1beta.EgressPolicySpec_Rule{
						{
							Op:      networkv1beta.EgressPolicySpec_Rule_ALLOW,
							Matcher: &networkv1beta.EgressPolicySpec_Matcher{MatchDomains: []string{"github.com", "*.githubusercontent.com"}},
							Allow:   &networkv1beta.EgressPolicySpec_AllowOpts{},
						},
					},
				},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policy" "p" {
  tag = "github-only"
}

output "mode" {
  value = data.namespace_egress_policy.p.spec.mode
}

output "revision" {
  value = data.namespace_egress_policy.p.revision
}

output "domains" {
  value = data.namespace_egress_policy.p.spec.rules[0].matcher.match_domains
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["mode"].Value != "BLOCK" || outs["revision"].Value != float64(7) {
		t.Fatalf("unexpected policy outputs: mode=%v rev=%v", outs["mode"].Value, outs["revision"].Value)
	}
	doms := outs["domains"].Value.([]any)
	if len(doms) != 2 || doms[0] != "github.com" {
		t.Fatalf("unexpected match_domains: %v", doms)
	}
}

func TestTier1_F7_EgressPolicy_ProxyAndDPI(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
		return &networkv1beta.GetEgressPolicyResponse{
			Revision: 2,
			Policy: &networkv1beta.EgressPolicy{
				Tag:         "proxy-egress",
				Description: "Route through corporate proxy",
				Spec: &networkv1beta.EgressPolicySpec{
					Mode:                 networkv1beta.EgressPolicySpec_BLOCK,
					DeepPacketInspection: true,
					Rules: []*networkv1beta.EgressPolicySpec_Rule{
						{
							Op:      networkv1beta.EgressPolicySpec_Rule_PROXY,
							Matcher: &networkv1beta.EgressPolicySpec_Matcher{MatchDomains: []string{"api.partner.internal"}},
							Proxy:   &networkv1beta.EgressPolicySpec_ProxyOpts{ViaDomain: "egress-proxy.corp.example"},
						},
					},
				},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policy" "p" {
  tag = "proxy-egress"
}

output "dpi" {
  value = data.namespace_egress_policy.p.spec.deep_packet_inspection
}

output "via" {
  value = data.namespace_egress_policy.p.spec.rules[0].proxy.via_domain
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["dpi"].Value != true || outs["via"].Value != "egress-proxy.corp.example" {
		t.Fatalf("unexpected proxy/dpi outputs: %+v", outs)
	}
}

func TestTier1_F7_EgressPolicy_InjectWithSecretIDAndEndpoint(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
		return &networkv1beta.GetEgressPolicyResponse{
			Revision: 4,
			Policy: &networkv1beta.EgressPolicy{
				Tag:         "inject-auth",
				Description: "Injects credentials dynamically",
				Spec: &networkv1beta.EgressPolicySpec{
					Mode:                 networkv1beta.EgressPolicySpec_BLOCK,
					DeepPacketInspection: true,
					Rules: []*networkv1beta.EgressPolicySpec_Rule{
						{
							Op:      networkv1beta.EgressPolicySpec_Rule_INJECT,
							Matcher: &networkv1beta.EgressPolicySpec_Matcher{MatchDomains: []string{"npm.pkg.github.com"}},
							Inject: &networkv1beta.EgressPolicySpec_InjectOpts{
								HeaderName:       "Authorization",
								FromSecretId:     "sec_npm_token",
								ResolutionPolicy: networkv1beta.EgressPolicySpec_InjectOpts_RESOLUTION_POLICY_ONCE,
							},
						},
						{
							Op:      networkv1beta.EgressPolicySpec_Rule_INJECT,
							Matcher: &networkv1beta.EgressPolicySpec_Matcher{MatchDomains: []string{"registry.internal"}},
							Inject: &networkv1beta.EgressPolicySpec_InjectOpts{
								HeaderName: "X-Broker-Token",
								FromEndpoint: &networkv1beta.EgressPolicySpec_InjectOpts_FromEndpoint{
									Url: "https://token-broker.internal/token",
									Headers: []*stdlib.HttpHeader{
										{Name: "X-Client", ValueFrom: &stdlib.ResolvableValue{FromSecretId: "sec_broker_client"}},
									},
								},
								ResolutionPolicy: networkv1beta.EgressPolicySpec_InjectOpts_RESOLUTION_POLICY_WHEN_STALE,
							},
						},
					},
				},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policy" "p" {
  tag = "inject-auth"
}

output "rule0_secret" {
  value = data.namespace_egress_policy.p.spec.rules[0].inject.from_secret_id
}

output "rule1_url" {
  value = data.namespace_egress_policy.p.spec.rules[1].inject.from_endpoint.url
}

output "rule1_res" {
  value = data.namespace_egress_policy.p.spec.rules[1].inject.resolution_policy
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["rule0_secret"].Value != "sec_npm_token" ||
		outs["rule1_url"].Value != "https://token-broker.internal/token" ||
		outs["rule1_res"].Value != "RESOLUTION_POLICY_WHEN_STALE" {
		t.Fatalf("unexpected inject outputs: %+v", outs)
	}
}

func TestTier1_F7_EgressPolicy_AdditionalRulesetsAndRevision(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
		return &networkv1beta.GetEgressPolicyResponse{
			Revision: 11,
			Policy: &networkv1beta.EgressPolicy{
				Tag:         "advisory-base",
				Description: "Advisory with standard rulesets",
				Spec: &networkv1beta.EgressPolicySpec{
					Mode:               networkv1beta.EgressPolicySpec_ADVISORY,
					AdditionalRulesets: []string{"github", "docker-hub"},
				},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policy" "p" {
  tag = "advisory-base"
}

output "rulesets" {
  value = data.namespace_egress_policy.p.spec.additional_rulesets
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	rs := outs["rulesets"].Value.([]any)
	if len(rs) != 2 || rs[0] != "github" || rs[1] != "docker-hub" {
		t.Fatalf("unexpected additional_rulesets: %v", rs)
	}
}

func TestTier1_F7_EgressPolicy_GlobalEndpointRouting(t *testing.T) {
	t.Parallel()
	h := NewSplitHarness(t)

	h.EgressPolicy.GetEgressPolicyFunc = func(ctx context.Context, req *networkv1beta.GetEgressPolicyRequest) (*networkv1beta.GetEgressPolicyResponse, error) {
		return &networkv1beta.GetEgressPolicyResponse{
			Revision: 1,
			Policy:   &networkv1beta.EgressPolicy{Tag: req.GetTag(), Spec: &networkv1beta.EgressPolicySpec{Mode: networkv1beta.EgressPolicySpec_ALLOW_ALL}},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policy" "p" {
  tag = "open"
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	h.AssertRPCCalledOnEndpoint("global", "/namespace.cloud.network.v1beta.EgressPolicyService/GetEgressPolicy")
}

// --- F8: data "namespace_egress_policies" ---

func TestTier1_F8_EgressPolicies_MultipleModes(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.EgressPolicy.ListEgressPoliciesFunc = func(ctx context.Context, req *networkv1beta.ListEgressPoliciesRequest) (*networkv1beta.ListEgressPoliciesResponse, error) {
		return &networkv1beta.ListEgressPoliciesResponse{
			Policies: []*networkv1beta.ListEgressPoliciesResponse_EgressPolicyEntry{
				{Revision: 1, Policy: &networkv1beta.EgressPolicy{Tag: "allow-all", Spec: &networkv1beta.EgressPolicySpec{Mode: networkv1beta.EgressPolicySpec_ALLOW_ALL}}},
				{Revision: 2, Policy: &networkv1beta.EgressPolicy{Tag: "block-most", Spec: &networkv1beta.EgressPolicySpec{Mode: networkv1beta.EgressPolicySpec_BLOCK}}},
				{Revision: 3, Policy: &networkv1beta.EgressPolicy{Tag: "disabled", Spec: &networkv1beta.EgressPolicySpec{Mode: networkv1beta.EgressPolicySpec_DISABLED}}},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policies" "all" {}

output "modes" {
  value = [for p in data.namespace_egress_policies.all.policies : p.spec.mode]
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	modes := outs["modes"].Value.([]any)
	if len(modes) != 3 || modes[0] != "ALLOW_ALL" || modes[1] != "BLOCK" || modes[2] != "DISABLED" {
		t.Fatalf("unexpected modes: %v", modes)
	}
}

func TestTier1_F8_EgressPolicies_DeterministicSortByTag(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.EgressPolicy.ListEgressPoliciesFunc = func(ctx context.Context, req *networkv1beta.ListEgressPoliciesRequest) (*networkv1beta.ListEgressPoliciesResponse, error) {
		return &networkv1beta.ListEgressPoliciesResponse{
			Policies: []*networkv1beta.ListEgressPoliciesResponse_EgressPolicyEntry{
				{Revision: 3, Policy: &networkv1beta.EgressPolicy{Tag: "z-policy", Spec: &networkv1beta.EgressPolicySpec{Mode: networkv1beta.EgressPolicySpec_BLOCK}}},
				{Revision: 1, Policy: &networkv1beta.EgressPolicy{Tag: "a-policy", Spec: &networkv1beta.EgressPolicySpec{Mode: networkv1beta.EgressPolicySpec_ALLOW_ALL}}},
				{Revision: 2, Policy: &networkv1beta.EgressPolicy{Tag: "m-policy", Spec: &networkv1beta.EgressPolicySpec{Mode: networkv1beta.EgressPolicySpec_ADVISORY}}},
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
	want := []string{"a-policy", "m-policy", "z-policy"}
	for i, w := range want {
		if tags[i] != w {
			t.Fatalf("expected sorted tags %v, got %v", want, tags)
		}
	}
}

func TestTier1_F8_EgressPolicies_PreservesRuleOrder(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.EgressPolicy.ListEgressPoliciesFunc = func(ctx context.Context, req *networkv1beta.ListEgressPoliciesRequest) (*networkv1beta.ListEgressPoliciesResponse, error) {
		return &networkv1beta.ListEgressPoliciesResponse{
			Policies: []*networkv1beta.ListEgressPoliciesResponse_EgressPolicyEntry{
				{
					Revision: 5,
					Policy: &networkv1beta.EgressPolicy{
						Tag: "ordered",
						Spec: &networkv1beta.EgressPolicySpec{
							Mode: networkv1beta.EgressPolicySpec_BLOCK,
							Rules: []*networkv1beta.EgressPolicySpec_Rule{
								{Op: networkv1beta.EgressPolicySpec_Rule_INJECT, Matcher: &networkv1beta.EgressPolicySpec_Matcher{MatchDomains: []string{"z-first.example"}}, Inject: &networkv1beta.EgressPolicySpec_InjectOpts{HeaderName: "H1", FromSecretId: "s1"}},
								{Op: networkv1beta.EgressPolicySpec_Rule_ALLOW, Matcher: &networkv1beta.EgressPolicySpec_Matcher{MatchDomains: []string{"a-second.example"}}},
							},
						},
					},
				},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policies" "all" {}

output "rule_ops" {
  value = [for r in data.namespace_egress_policies.all.policies[0].spec.rules : r.op]
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	ops := outs["rule_ops"].Value.([]any)
	if len(ops) != 2 || ops[0] != "INJECT" || ops[1] != "ALLOW" {
		t.Fatalf("expected rule order [INJECT ALLOW], got %v", ops)
	}
}

func TestTier1_F8_EgressPolicies_InjectAndProxyDetails(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	h.EgressPolicy.ListEgressPoliciesFunc = func(ctx context.Context, req *networkv1beta.ListEgressPoliciesRequest) (*networkv1beta.ListEgressPoliciesResponse, error) {
		return &networkv1beta.ListEgressPoliciesResponse{
			Policies: []*networkv1beta.ListEgressPoliciesResponse_EgressPolicyEntry{
				{
					Revision: 9,
					Policy: &networkv1beta.EgressPolicy{
						Tag:         "complex",
						Description: "Proxy and inject",
						Spec: &networkv1beta.EgressPolicySpec{
							Mode:                 networkv1beta.EgressPolicySpec_BLOCK,
							DeepPacketInspection: true,
							Rules: []*networkv1beta.EgressPolicySpec_Rule{
								{
									Op:      networkv1beta.EgressPolicySpec_Rule_PROXY,
									Matcher: &networkv1beta.EgressPolicySpec_Matcher{MatchDomains: []string{"internal.corp"}},
									Proxy:   &networkv1beta.EgressPolicySpec_ProxyOpts{ViaDomain: "gw.corp"},
								},
							},
						},
					},
				},
			},
		}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policies" "all" {}

output "via" {
  value = data.namespace_egress_policies.all.policies[0].spec.rules[0].proxy.via_domain
}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	outs := h.OutputJSON(stdTokenEnv())
	if outs["via"].Value != "gw.corp" {
		t.Fatalf("expected gw.corp, got %v", outs["via"].Value)
	}
}

func TestTier1_F8_EgressPolicies_GlobalEndpointRouting(t *testing.T) {
	t.Parallel()
	h := NewSplitHarness(t)

	h.EgressPolicy.ListEgressPoliciesFunc = func(ctx context.Context, req *networkv1beta.ListEgressPoliciesRequest) (*networkv1beta.ListEgressPoliciesResponse, error) {
		return &networkv1beta.ListEgressPoliciesResponse{}, nil
	}

	h.WriteMainTF(h.stdProviderHCL() + `
data "namespace_egress_policies" "all" {}
`)

	h.Init()
	h.Apply(stdTokenEnv())
	h.AssertRPCCalledOnEndpoint("global", "/namespace.cloud.network.v1beta.EgressPolicyService/ListEgressPolicies")
}
