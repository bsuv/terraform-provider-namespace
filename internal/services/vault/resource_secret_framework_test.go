package vault_test

import (
	"context"
	"fmt"
	"regexp"
	"sync"
	"sync/atomic"
	"testing"

	vaultv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/vault/v1beta"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	tfprovider "github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/echoprovider"
	tfresource "github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/bsuv/terraform-provider-namespace/internal/client"
	"github.com/bsuv/terraform-provider-namespace/internal/services/vault"
	"github.com/bsuv/terraform-provider-namespace/internal/testutil"
)

var (
	_ tfprovider.Provider                       = &testVaultProvider{}
	_ tfprovider.ProviderWithEphemeralResources = &testVaultProvider{}
)

type testVaultProvider struct {
	client *client.Client
}

func (p *testVaultProvider) Metadata(_ context.Context, _ tfprovider.MetadataRequest, resp *tfprovider.MetadataResponse) {
	resp.TypeName = "namespace"
	resp.Version = "test"
}

func (p *testVaultProvider) Schema(_ context.Context, _ tfprovider.SchemaRequest, resp *tfprovider.SchemaResponse) {
	resp.Schema = schema.Schema{}
}

func (p *testVaultProvider) Configure(_ context.Context, _ tfprovider.ConfigureRequest, resp *tfprovider.ConfigureResponse) {
	resp.ResourceData = p.client
	resp.DataSourceData = p.client
	resp.EphemeralResourceData = p.client
}

func (p *testVaultProvider) Resources(_ context.Context) []func() resource.Resource {
	return []func() resource.Resource{vault.NewSecretResource}
}

func (p *testVaultProvider) DataSources(_ context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{vault.NewSecretMetadataDataSource}
}

func (p *testVaultProvider) EphemeralResources(_ context.Context) []func() ephemeral.EphemeralResource {
	return []func() ephemeral.EphemeralResource{vault.NewSecretEphemeralResource}
}

func testVaultFactories(cl *client.Client) map[string]func() (tfprotov6.ProviderServer, error) {
	return map[string]func() (tfprotov6.ProviderServer, error){
		"namespace": providerserver.NewProtocol6WithError(&testVaultProvider{client: cl}),
		"echo":      echoprovider.NewProviderServer(),
	}
}

func TestSecretResource_Framework_WriteOnlyLifecycleAndImport(t *testing.T) {
	srv := testutil.NewMockServer()
	cl := testutil.NewTestClient(t, srv)

	type storedSecret struct {
		meta       *vaultv1beta.VaultObjectMetadata
		value      string
		revealable bool
		verNum     int
	}

	var mu sync.Mutex
	secrets := make(map[string]*storedSecret)
	var nextID int
	var describeCalls atomic.Int32

	// DescribeObject MUST NOT be invoked by managed resource Create/Read/Update/ImportState/Delete.
	srv.Vault.DescribeObjectFunc = func(ctx context.Context, req *vaultv1beta.DescribeObjectRequest) (*vaultv1beta.DescribeObjectResponse, error) {
		describeCalls.Add(1)
		return nil, status.Error(codes.PermissionDenied, "DescribeObject forbidden during managed resource lifecycle")
	}

	srv.Vault.CreateObjectFunc = func(ctx context.Context, req *vaultv1beta.CreateObjectRequest) (*vaultv1beta.VaultObjectMetadata, error) {
		mu.Lock()
		defer mu.Unlock()
		nextID++
		id := fmt.Sprintf("sec-fw-%d", nextID)
		meta := &vaultv1beta.VaultObjectMetadata{
			ObjectId:    id,
			Description: req.GetDescription(),
			Version:     "v1",
			CreatedAt:   timestamppb.Now(),
			Labels:      req.GetLabels(),
		}
		secrets[id] = &storedSecret{
			meta:       meta,
			value:      req.GetValue(),
			revealable: req.GetRevealable(),
			verNum:     1,
		}
		return meta, nil
	}

	srv.Vault.ListObjectsFunc = func(ctx context.Context, req *vaultv1beta.ListObjectsRequest) (*vaultv1beta.ListObjectsResponse, error) {
		mu.Lock()
		defer mu.Unlock()
		objs := make([]*vaultv1beta.VaultObjectMetadata, 0, len(secrets))
		for _, s := range secrets {
			objs = append(objs, s.meta)
		}
		return &vaultv1beta.ListObjectsResponse{Objects: objs}, nil
	}

	srv.Vault.UpdateObjectFunc = func(ctx context.Context, req *vaultv1beta.UpdateObjectRequest) (*vaultv1beta.VaultObjectMetadata, error) {
		mu.Lock()
		defer mu.Unlock()
		s, ok := secrets[req.GetObjectId()]
		if !ok {
			return nil, status.Error(codes.NotFound, "not found")
		}
		if req.GetIfVersionMatches() != "" && req.GetIfVersionMatches() != s.meta.GetVersion() {
			return nil, status.Errorf(codes.FailedPrecondition, "version mismatch: expected %s", s.meta.GetVersion())
		}
		s.verNum++
		s.value = req.GetNewValue()
		s.meta.Version = fmt.Sprintf("v%d", s.verNum)
		return s.meta, nil
	}

	srv.Vault.DeleteObjectFunc = func(ctx context.Context, req *vaultv1beta.DeleteObjectRequest) (*emptypb.Empty, error) {
		mu.Lock()
		defer mu.Unlock()
		s, ok := secrets[req.GetObjectId()]
		if !ok {
			return nil, status.Error(codes.NotFound, "not found")
		}
		if req.GetIfVersionMatches() != "" && req.GetIfVersionMatches() != s.meta.GetVersion() {
			return nil, status.Errorf(codes.FailedPrecondition, "version mismatch: expected %s", s.meta.GetVersion())
		}
		delete(secrets, req.GetObjectId())
		return &emptypb.Empty{}, nil
	}

	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testVaultFactories(cl),
		Steps: []tfresource.TestStep{
			{
				Config: `
provider "namespace" {}

resource "namespace_vault_secret" "test" {
  value_wo         = "initial-secret-1"
  value_wo_version = 1
  description      = "my secret"
  revealable       = true
  labels = {
    env = "dev"
  }
}
`,
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("namespace_vault_secret.test", plancheck.ResourceActionCreate),
						plancheck.ExpectKnownValue("namespace_vault_secret.test", tfjsonpath.New("value_wo"), knownvalue.Null()),
					},
				},
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("namespace_vault_secret.test", tfjsonpath.New("value_wo"), knownvalue.Null()),
					statecheck.ExpectKnownValue("namespace_vault_secret.test", tfjsonpath.New("value_wo_version"), knownvalue.Int64Exact(1)),
					statecheck.ExpectKnownValue("namespace_vault_secret.test", tfjsonpath.New("version"), knownvalue.StringExact("v1")),
					statecheck.ExpectKnownValue("namespace_vault_secret.test", tfjsonpath.New("revealable"), knownvalue.Bool(true)),
				},
			},
			{
				Config: `
provider "namespace" {}

resource "namespace_vault_secret" "test" {
  value_wo         = "rotated-secret-2"
  value_wo_version = 2
  description      = "my secret"
  revealable       = true
  labels = {
    env = "dev"
  }
}
`,
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("namespace_vault_secret.test", plancheck.ResourceActionUpdate),
						plancheck.ExpectKnownValue("namespace_vault_secret.test", tfjsonpath.New("value_wo"), knownvalue.Null()),
					},
				},
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("namespace_vault_secret.test", tfjsonpath.New("value_wo"), knownvalue.Null()),
					statecheck.ExpectKnownValue("namespace_vault_secret.test", tfjsonpath.New("value_wo_version"), knownvalue.Int64Exact(2)),
					statecheck.ExpectKnownValue("namespace_vault_secret.test", tfjsonpath.New("version"), knownvalue.StringExact("v2")),
				},
			},
			{
				Config: `
provider "namespace" {}

resource "namespace_vault_secret" "test" {
  value_wo         = "replaced-secret-3"
  value_wo_version = 1
  description      = "updated desc forces replace"
  revealable       = true
  labels = {
    env = "dev"
  }
}
`,
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("namespace_vault_secret.test", plancheck.ResourceActionReplace),
						plancheck.ExpectKnownValue("namespace_vault_secret.test", tfjsonpath.New("value_wo"), knownvalue.Null()),
					},
				},
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("namespace_vault_secret.test", tfjsonpath.New("value_wo"), knownvalue.Null()),
					statecheck.ExpectKnownValue("namespace_vault_secret.test", tfjsonpath.New("version"), knownvalue.StringExact("v1")),
					statecheck.ExpectKnownValue("namespace_vault_secret.test", tfjsonpath.New("object_id"), knownvalue.StringExact("sec-fw-2")),
				},
			},
			{
				Config: `
provider "namespace" {}

resource "namespace_vault_secret" "test" {
  value_wo         = "replaced-secret-4"
  value_wo_version = 1
  description      = "updated desc forces replace"
  revealable       = false
  labels = {
    env = "prod"
  }
}
`,
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("namespace_vault_secret.test", plancheck.ResourceActionReplace),
						plancheck.ExpectKnownValue("namespace_vault_secret.test", tfjsonpath.New("value_wo"), knownvalue.Null()),
					},
				},
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("namespace_vault_secret.test", tfjsonpath.New("value_wo"), knownvalue.Null()),
					statecheck.ExpectKnownValue("namespace_vault_secret.test", tfjsonpath.New("object_id"), knownvalue.StringExact("sec-fw-3")),
					statecheck.ExpectKnownValue("namespace_vault_secret.test", tfjsonpath.New("revealable"), knownvalue.Bool(false)),
				},
			},
			{
				ResourceName:            "namespace_vault_secret.test",
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"value_wo_version", "revealable"},
			},
		},
	})

	if describeCalls.Load() != 0 {
		t.Fatalf("SECURITY VIOLATION: DescribeObject was called %d times during managed resource framework lifecycle", describeCalls.Load())
	}
}

func TestSecretEphemeralResource_Framework_Echo(t *testing.T) {
	srv := testutil.NewMockServer()
	cl := testutil.NewTestClient(t, srv)

	srv.Vault.DescribeObjectFunc = func(ctx context.Context, req *vaultv1beta.DescribeObjectRequest) (*vaultv1beta.DescribeObjectResponse, error) {
		return &vaultv1beta.DescribeObjectResponse{
			Metadata: &vaultv1beta.VaultObjectMetadata{
				ObjectId:    req.GetObjectId(),
				Description: "ephemeral test secret",
				Version:     "v7",
				CreatedAt:   timestamppb.Now(),
			},
			Value: "ephemeral-secret-payload-xyz",
		}, nil
	}

	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testVaultFactories(cl),
		Steps: []tfresource.TestStep{
			{
				Config: `
provider "namespace" {}

ephemeral "namespace_vault_secret" "this" {
  object_id = "sec-echo-1"
}

provider "echo" {
  data = ephemeral.namespace_vault_secret.this
}

resource "echo" "test" {}
`,
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("echo.test", tfjsonpath.New("data").AtMapKey("object_id"), knownvalue.StringExact("sec-echo-1")),
					statecheck.ExpectKnownValue("echo.test", tfjsonpath.New("data").AtMapKey("value"), knownvalue.StringExact("ephemeral-secret-payload-xyz")),
					statecheck.ExpectKnownValue("echo.test", tfjsonpath.New("data").AtMapKey("version"), knownvalue.StringExact("v7")),
					statecheck.ExpectKnownValue("echo.test", tfjsonpath.New("data").AtMapKey("description"), knownvalue.StringExact("ephemeral test secret")),
				},
			},
		},
	})
}

func TestSecretResource_Framework_ImportNotFoundFails(t *testing.T) {
	srv := testutil.NewMockServer()
	cl := testutil.NewTestClient(t, srv)

	srv.Vault.DescribeObjectFunc = func(ctx context.Context, req *vaultv1beta.DescribeObjectRequest) (*vaultv1beta.DescribeObjectResponse, error) {
		t.Fatalf("SECURITY VIOLATION: DescribeObject must NEVER be called during import")
		return nil, status.Error(codes.PermissionDenied, "forbidden")
	}
	srv.Vault.ListObjectsFunc = func(ctx context.Context, req *vaultv1beta.ListObjectsRequest) (*vaultv1beta.ListObjectsResponse, error) {
		return nil, status.Error(codes.NotFound, "vault index missing")
	}

	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testVaultFactories(cl),
		Steps: []tfresource.TestStep{
			{
				Config: `
provider "namespace" {}

resource "namespace_vault_secret" "test" {
  value_wo         = "dummy-val"
  value_wo_version = 1
}
`,
				ResourceName:  "namespace_vault_secret.test",
				ImportState:   true,
				ImportStateId: "sec-missing",
				ExpectError:   regexp.MustCompile(`(?i)non-existent|not found|cannot import`),
			},
		},
	})
}
