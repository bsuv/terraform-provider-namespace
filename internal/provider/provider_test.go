package provider_test

import (
	"context"
	"testing"

	"github.com/bsuv/terraform-provider-namespace/internal/client"
	nsProvider "github.com/bsuv/terraform-provider-namespace/internal/provider"
	"github.com/bsuv/terraform-provider-namespace/internal/testutil"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func TestProvider_Schema(t *testing.T) {
	ctx := context.Background()
	p := nsProvider.New("test-version")()

	req := provider.SchemaRequest{}
	resp := &provider.SchemaResponse{}
	p.Schema(ctx, req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected schema diagnostics: %v", resp.Diagnostics)
	}

	attrs := resp.Schema.Attributes
	expectedAttrs := []string{"token", "token_file", "oidc_token", "tenant_id", "global_endpoint", "iam_endpoint", "compute_endpoint"}

	for _, name := range expectedAttrs {
		attr, exists := attrs[name]
		if !exists {
			t.Errorf("expected provider attribute %q not found in schema", name)
			continue
		}
		if (name == "token" || name == "oidc_token") && !attr.IsSensitive() {
			t.Errorf("attribute %q should be marked sensitive", name)
		}
		if name == "tenant_id" && attr.IsSensitive() {
			t.Errorf("attribute %q should not be marked sensitive", name)
		}
	}
}

func TestProvider_Configure_WithMockServer(t *testing.T) {
	client.RequireTransportSecurity = false

	srv := testutil.NewMockServer()
	srv.Start()
	t.Cleanup(func() {
		srv.Stop()
	})

	ctx := context.Background()

	// Configure provider client directly with mock server client
	cl, err := client.New(ctx, client.Config{
		TokenSource:     client.StaticTokenSource{Token: "test-token"},
		GlobalEndpoint:  "https://global.namespaceapis.com:443",
		IAMEndpoint:     "https://iam.namespaceapis.com:443",
		ComputeEndpoint: "https://eu.compute.namespaceapis.com:443",
		Creds:           insecure.NewCredentials(),
		DialOptions: []grpc.DialOption{
			grpc.WithContextDialer(srv.Dialer()),
		},
	})
	if err != nil {
		t.Fatalf("failed to initialize test client: %v", err)
	}
	t.Cleanup(func() {
		_ = cl.Close()
	})

	if cl.Pool() == nil {
		t.Fatal("expected endpoint pool to be initialized")
	}
}

func TestProviderServer_Protocol6(t *testing.T) {
	// Verify provider server factory satisfies framework requirements
	serverFactory := nsProvider.New("1.0.0")
	if serverFactory == nil {
		t.Fatal("expected non-nil provider factory")
	}

	p := serverFactory()

	// Test Metadata
	var metaResp provider.MetadataResponse
	p.Metadata(context.Background(), provider.MetadataRequest{}, &metaResp)
	if metaResp.TypeName != "namespace" {
		t.Errorf("expected TypeName 'namespace', got %q", metaResp.TypeName)
	}
	if metaResp.Version != "1.0.0" {
		t.Errorf("expected Version '1.0.0', got %q", metaResp.Version)
	}

	// Test Registration
	resources := p.Resources(context.Background())
	if len(resources) != 7 {
		t.Errorf("expected 7 resources, got %d", len(resources))
	}
	dataSources := p.DataSources(context.Background())
	if len(dataSources) != 26 {
		t.Errorf("expected 26 data sources, got %d", len(dataSources))
	}
	pWithEph, ok := p.(provider.ProviderWithEphemeralResources)
	if !ok {
		t.Fatal("provider should implement ProviderWithEphemeralResources")
	}
	ephemerals := pWithEph.EphemeralResources(context.Background())
	if len(ephemerals) != 11 {
		t.Errorf("expected 11 ephemeral resources, got %d", len(ephemerals))
	}

	// Verify exact registered TypeName sets and zero R7 deferred leakage
	wantResources := map[string]bool{
		"namespace_github_runner_profile":      true,
		"namespace_tenant_group":               true,
		"namespace_registry_shared_image":      true,
		"namespace_registry_default_policy":    true,
		"namespace_registry_repository_policy": true,
		"namespace_buildkite_queue_settings":   true,
		"namespace_vault_secret":               true,
	}
	gotResources := make(map[string]bool, len(resources))
	for _, fn := range resources {
		var meta resource.MetadataResponse
		fn().Metadata(context.Background(), resource.MetadataRequest{ProviderTypeName: "namespace"}, &meta)
		if !wantResources[meta.TypeName] {
			t.Errorf("unexpected managed resource registered: %q", meta.TypeName)
		}
		if gotResources[meta.TypeName] {
			t.Errorf("duplicate managed resource registered: %q", meta.TypeName)
		}
		gotResources[meta.TypeName] = true
	}
	for name := range wantResources {
		if !gotResources[name] {
			t.Errorf("missing expected managed resource: %q", name)
		}
	}

	// Explicit R7 deferred managed resource non-registration checks
	for _, forbidden := range []string{
		"namespace_egress_policy",
		"namespace_iam_revokable_token",
		"namespace_tenant",
		"namespace_compute_instance",
		"namespace_image",
	} {
		if gotResources[forbidden] {
			t.Errorf("R7 deferred managed resource %q must not be registered", forbidden)
		}
	}

	wantEphemerals := map[string]bool{
		"namespace_tenant_token":              true,
		"namespace_id_token":                  true,
		"namespace_client_certificate":        true,
		"namespace_bazel_cache":               true,
		"namespace_gradle_cache":              true,
		"namespace_http_cache":                true,
		"namespace_tenant_client_certificate": true,
		"namespace_oidc_tenant_token":         true,
		"namespace_vault_secret":              true,
		"namespace_bazel_cluster":             true,
		"namespace_bazel_storage_cluster":     true,
	}
	gotEphemerals := make(map[string]bool, len(ephemerals))
	for _, fn := range ephemerals {
		var meta ephemeral.MetadataResponse
		fn().Metadata(context.Background(), ephemeral.MetadataRequest{ProviderTypeName: "namespace"}, &meta)
		if !wantEphemerals[meta.TypeName] {
			t.Errorf("unexpected ephemeral resource registered: %q", meta.TypeName)
		}
		if gotEphemerals[meta.TypeName] {
			t.Errorf("duplicate ephemeral resource registered: %q", meta.TypeName)
		}
		gotEphemerals[meta.TypeName] = true
	}
	for name := range wantEphemerals {
		if !gotEphemerals[name] {
			t.Errorf("missing expected ephemeral resource: %q", name)
		}
	}

	wantDataSources := map[string]bool{
		"namespace_github_runner_profile":       true,
		"namespace_github_runner_profiles":      true,
		"namespace_github_base_images":          true,
		"namespace_tenant_group":                true,
		"namespace_tenant_members":              true,
		"namespace_cache_volume_summary":        true,
		"namespace_persistent_volume":           true,
		"namespace_builder_configuration":       true,
		"namespace_builder_usage":               true,
		"namespace_network_configuration":       true,
		"namespace_registry_image":              true,
		"namespace_registry_images":             true,
		"namespace_vault_secret_metadata":       true,
		"namespace_buildkite_queue":             true,
		"namespace_buildkite_queues":            true,
		"namespace_egress_policy":               true,
		"namespace_egress_policies":             true,
		"namespace_tenant_groups":               true,
		"namespace_revokable_tokens":            true,
		"namespace_compute_concurrency":         true,
		"namespace_registry_repositories":       true,
		"namespace_registry_tags":               true,
		"namespace_persistent_volumes":          true,
		"namespace_persistent_volume_snapshots": true,
		"namespace_persistent_volume_snapshot":  true,
		"namespace_cache_volume_summaries":      true,
	}
	gotDataSources := make(map[string]bool, len(dataSources))
	for _, fn := range dataSources {
		var meta datasource.MetadataResponse
		fn().Metadata(context.Background(), datasource.MetadataRequest{ProviderTypeName: "namespace"}, &meta)
		if !wantDataSources[meta.TypeName] {
			t.Errorf("unexpected data source registered: %q", meta.TypeName)
		}
		if gotDataSources[meta.TypeName] {
			t.Errorf("duplicate data source registered: %q", meta.TypeName)
		}
		gotDataSources[meta.TypeName] = true
	}
	for name := range wantDataSources {
		if !gotDataSources[name] {
			t.Errorf("missing expected data source: %q", name)
		}
	}

	_ = providerserver.NewProtocol6(serverFactory())
}
