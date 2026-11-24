package testutil

import (
	"context"
	"testing"

	"github.com/bsuv/terraform-provider-namespace/internal/client"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// NewTestClient creates an initialized *client.Client configured to connect to
// the in-process MockServer over bufconn with insecure transport credentials.
func NewTestClient(t *testing.T, srv *MockServer) *client.Client {
	t.Helper()

	return NewTestClientWithConfig(t, srv, client.Config{
		TokenSource: client.StaticTokenSource{Token: "test-token-nsct-12345"},
	})
}

// NewTestClientConfig returns a baseline client.Config targeting srv over bufconn
// with insecure transport credentials and nil TokenSource (suitable for testing
// ResolveTokenSource, OIDC auth, or negative client.New validation cases).
func NewTestClientConfig(srv *MockServer) client.Config {
	return client.Config{
		GlobalEndpoint:  "https://global.namespaceapis.com:443",
		IAMEndpoint:     "https://iam.namespaceapis.com:443",
		ComputeEndpoint: "https://eu.compute.namespaceapis.com:443",
		Version:         "test",
		Creds:           insecure.NewCredentials(),
		DialOptions: []grpc.DialOption{
			srv.DialOption(),
		},
	}
}

// NewTestClientWithConfig starts srv, fills any zero-valued transport/endpoint
// defaults from NewTestClientConfig(srv), prepends srv.DialOption(), creates a
// *client.Client via client.New, and registers test cleanup for both server and client.
func NewTestClientWithConfig(t *testing.T, srv *MockServer, cfg client.Config) *client.Client {
	t.Helper()

	// Disable mandatory transport security enforcement for bufconn in-memory tests
	client.RequireTransportSecurity = false

	srv.Start()
	t.Cleanup(func() {
		srv.Stop()
	})

	defaults := NewTestClientConfig(srv)
	if cfg.GlobalEndpoint == "" {
		cfg.GlobalEndpoint = defaults.GlobalEndpoint
	}
	if cfg.IAMEndpoint == "" {
		cfg.IAMEndpoint = defaults.IAMEndpoint
	}
	if cfg.ComputeEndpoint == "" {
		cfg.ComputeEndpoint = defaults.ComputeEndpoint
	}
	if cfg.Version == "" {
		cfg.Version = defaults.Version
	}
	if cfg.Creds == nil {
		cfg.Creds = defaults.Creds
	}
	dialOpts := make([]grpc.DialOption, 0, 1+len(cfg.DialOptions))
	dialOpts = append(dialOpts, srv.DialOption())
	dialOpts = append(dialOpts, cfg.DialOptions...)
	cfg.DialOptions = dialOpts

	cl, err := client.New(context.Background(), cfg)
	if err != nil {
		t.Fatalf("failed to create test client: %v", err)
	}

	t.Cleanup(func() {
		_ = cl.Close()
	})

	return cl
}

// NewOIDCTestClient creates an initialized *client.Client configured with
// OIDC token exchange credentials targeting srv over bufconn.
func NewOIDCTestClient(t *testing.T, srv *MockServer, oidcToken, tenantID string) *client.Client {
	t.Helper()

	return NewTestClientWithConfig(t, srv, client.Config{
		OIDCToken: oidcToken,
		TenantID:  tenantID,
	})
}
