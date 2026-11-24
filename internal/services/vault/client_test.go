package vault_test

import (
	"context"
	"reflect"
	"testing"

	vaultv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/vault/v1beta"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/bsuv/terraform-provider-namespace/internal/services/vault"
	"github.com/bsuv/terraform-provider-namespace/internal/testutil"
)

func TestVaultClients_InterfaceIsolation(t *testing.T) {
	srv := testutil.NewMockServer()
	cl := testutil.NewTestClient(t, srv)

	metaClient := vault.NewMetadataClient(cl)
	domainClient := vault.NewDomainClient(cl)

	// Runtime type assertions on MetadataClient must NOT satisfy lifecycle, reveal, or full service interfaces.
	var metaAsAny any = metaClient
	if _, ok := metaAsAny.(vault.ServiceClient); !ok {
		t.Fatal("expected *vault.MetadataClient to implement vault.ServiceClient")
	}
	if _, ok := metaAsAny.(vault.MetadataServiceClient); !ok {
		t.Fatal("expected *vault.MetadataClient to implement vault.MetadataServiceClient")
	}
	if _, ok := metaAsAny.(vault.SecretLifecycleClient); ok {
		t.Fatal("SECURITY VIOLATION: *vault.MetadataClient must NOT implement vault.SecretLifecycleClient")
	}
	if _, ok := metaAsAny.(vault.SecretRevealClient); ok {
		t.Fatal("SECURITY VIOLATION: *vault.MetadataClient must NOT implement vault.SecretRevealClient")
	}
	if _, ok := metaAsAny.(vault.SecretServiceClient); ok {
		t.Fatal("SECURITY VIOLATION: *vault.MetadataClient must NOT implement vault.SecretServiceClient")
	}

	// Verify via reflection that MetadataClient exports ONLY ListObjects.
	metaType := reflect.TypeOf(metaClient)
	if metaType.NumMethod() != 1 {
		t.Fatalf("expected *vault.MetadataClient to expose exactly 1 exported method (ListObjects), got %d", metaType.NumMethod())
	}
	if _, ok := metaType.MethodByName("ListObjects"); !ok {
		t.Fatal("expected *vault.MetadataClient to expose ListObjects")
	}
	for _, forbidden := range []string{"DescribeObject", "CreateObject", "UpdateObject", "DeleteObject"} {
		if _, ok := metaType.MethodByName(forbidden); ok {
			t.Fatalf("SECURITY VIOLATION: *vault.MetadataClient must NOT expose method %s", forbidden)
		}
	}

	// DomainClient must satisfy all Vault service interfaces.
	var domainAsAny any = domainClient
	if _, ok := domainAsAny.(vault.ServiceClient); !ok {
		t.Fatal("expected *vault.DomainClient to implement vault.ServiceClient")
	}
	if _, ok := domainAsAny.(vault.MetadataServiceClient); !ok {
		t.Fatal("expected *vault.DomainClient to implement vault.MetadataServiceClient")
	}
	if _, ok := domainAsAny.(vault.SecretLifecycleClient); !ok {
		t.Fatal("expected *vault.DomainClient to implement vault.SecretLifecycleClient")
	}
	if _, ok := domainAsAny.(vault.SecretRevealClient); !ok {
		t.Fatal("expected *vault.DomainClient to implement vault.SecretRevealClient")
	}
	if _, ok := domainAsAny.(vault.SecretServiceClient); !ok {
		t.Fatal("expected *vault.DomainClient to implement vault.SecretServiceClient")
	}
}

func TestVaultClients_MethodDelegation(t *testing.T) {
	ctx := context.Background()
	srv := testutil.NewMockServer()

	var listCalled, describeCalled, createCalled, updateCalled, deleteCalled bool

	srv.Vault.ListObjectsFunc = func(ctx context.Context, req *vaultv1beta.ListObjectsRequest) (*vaultv1beta.ListObjectsResponse, error) {
		listCalled = true
		return &vaultv1beta.ListObjectsResponse{}, nil
	}
	srv.Vault.DescribeObjectFunc = func(ctx context.Context, req *vaultv1beta.DescribeObjectRequest) (*vaultv1beta.DescribeObjectResponse, error) {
		describeCalled = true
		return &vaultv1beta.DescribeObjectResponse{Value: "secret"}, nil
	}
	srv.Vault.CreateObjectFunc = func(ctx context.Context, req *vaultv1beta.CreateObjectRequest) (*vaultv1beta.VaultObjectMetadata, error) {
		createCalled = true
		return &vaultv1beta.VaultObjectMetadata{ObjectId: "sec-1", Version: "v1"}, nil
	}
	srv.Vault.UpdateObjectFunc = func(ctx context.Context, req *vaultv1beta.UpdateObjectRequest) (*vaultv1beta.VaultObjectMetadata, error) {
		updateCalled = true
		return &vaultv1beta.VaultObjectMetadata{ObjectId: "sec-1", Version: "v2"}, nil
	}
	srv.Vault.DeleteObjectFunc = func(ctx context.Context, req *vaultv1beta.DeleteObjectRequest) (*emptypb.Empty, error) {
		deleteCalled = true
		return &emptypb.Empty{}, nil
	}

	cl := testutil.NewTestClient(t, srv)
	metaClient := vault.NewMetadataClient(cl)
	if _, err := metaClient.ListObjects(ctx, &vaultv1beta.ListObjectsRequest{}); err != nil {
		t.Fatalf("MetadataClient.ListObjects failed: %v", err)
	}
	if !listCalled {
		t.Fatal("expected MetadataClient.ListObjects to invoke ListObjects RPC")
	}

	listCalled = false
	domainClient := vault.NewDomainClient(cl)
	if _, err := domainClient.ListObjects(ctx, &vaultv1beta.ListObjectsRequest{}); err != nil {
		t.Fatalf("DomainClient.ListObjects failed: %v", err)
	}
	if _, err := domainClient.DescribeObject(ctx, &vaultv1beta.DescribeObjectRequest{ObjectId: "sec-1"}); err != nil {
		t.Fatalf("DomainClient.DescribeObject failed: %v", err)
	}
	if _, err := domainClient.CreateObject(ctx, &vaultv1beta.CreateObjectRequest{Value: "v"}); err != nil {
		t.Fatalf("DomainClient.CreateObject failed: %v", err)
	}
	if _, err := domainClient.UpdateObject(ctx, &vaultv1beta.UpdateObjectRequest{ObjectId: "sec-1", NewValue: "v2"}); err != nil {
		t.Fatalf("DomainClient.UpdateObject failed: %v", err)
	}
	if _, err := domainClient.DeleteObject(ctx, &vaultv1beta.DeleteObjectRequest{ObjectId: "sec-1"}); err != nil {
		t.Fatalf("DomainClient.DeleteObject failed: %v", err)
	}

	if !listCalled || !describeCalled || !createCalled || !updateCalled || !deleteCalled {
		t.Fatalf("expected all 5 DomainClient RPCs to be called, got list=%v describe=%v create=%v update=%v delete=%v",
			listCalled, describeCalled, createCalled, updateCalled, deleteCalled)
	}
}
