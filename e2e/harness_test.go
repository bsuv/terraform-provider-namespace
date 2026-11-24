//go:build e2e

package e2e_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	builderv1betagrpc "buf.build/gen/go/namespace/cloud/grpc/go/proto/namespace/cloud/builder/v1beta/builderv1betagrpc"
	buildkitegrpc "buf.build/gen/go/namespace/cloud/grpc/go/proto/namespace/cloud/buildkite/buildkitegrpc"
	computev1betagrpc "buf.build/gen/go/namespace/cloud/grpc/go/proto/namespace/cloud/compute/v1beta/computev1betagrpc"
	githubv1betagrpc "buf.build/gen/go/namespace/cloud/grpc/go/proto/namespace/cloud/github/v1beta/githubv1betagrpc"
	iamv1betagrpc "buf.build/gen/go/namespace/cloud/grpc/go/proto/namespace/cloud/iam/v1beta/iamv1betagrpc"
	bazelv1betagrpc "buf.build/gen/go/namespace/cloud/grpc/go/proto/namespace/cloud/integrations/bazel/v1beta/bazelv1betagrpc"
	gradlev1betagrpc "buf.build/gen/go/namespace/cloud/grpc/go/proto/namespace/cloud/integrations/gradle/v1beta/gradlev1betagrpc"
	httpcachev1betagrpc "buf.build/gen/go/namespace/cloud/grpc/go/proto/namespace/cloud/integrations/httpcache/v1beta/httpcachev1betagrpc"
	networkv1betagrpc "buf.build/gen/go/namespace/cloud/grpc/go/proto/namespace/cloud/network/v1beta/networkv1betagrpc"
	registryv1betagrpc "buf.build/gen/go/namespace/cloud/grpc/go/proto/namespace/cloud/registry/v1beta/registryv1betagrpc"
	vaultv1betagrpc "buf.build/gen/go/namespace/cloud/grpc/go/proto/namespace/cloud/vault/v1beta/vaultv1betagrpc"

	"github.com/bsuv/terraform-provider-namespace/internal/testutil"
	tfjson "github.com/hashicorp/terraform-json"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const providerRegistryAddr = "registry.terraform.io/bsuv/namespace"

// RPCCall captures metadata for each gRPC invocation observed by the harness interceptor.
type RPCCall struct {
	EndpointRole  string
	FullMethod    string
	Authorization string
	Code          codes.Code
}

// RawTerraformState represents the on-disk terraform.tfstate JSON structure.
type RawTerraformState struct {
	Version          int            `json:"version"`
	TerraformVersion string         `json:"terraform_version"`
	Serial           int            `json:"serial"`
	Lineage          string         `json:"lineage"`
	Outputs          map[string]any `json:"outputs"`
	Resources        []struct {
		Mode      string           `json:"mode"`
		Type      string           `json:"type"`
		Name      string           `json:"name"`
		Provider  string           `json:"provider"`
		Instances []map[string]any `json:"instances"`
	} `json:"resources"`
}

// Harness runs isolated Terraform CLI commands against a compiled provider binary
// and dedicated per-test TLS 1.2+ gRPC mock servers.
type Harness struct {
	t       *testing.T
	WorkDir string
	HomeDir string

	globalURL  string
	iamURL     string
	computeURL string

	Profile      *testutil.MockProfileServiceServer
	Image        *testutil.MockImageServiceServer
	Tenant       *testutil.MockTenantServiceServer
	Membership   *testutil.MockTenantMembershipServiceServer
	Registry     *testutil.MockContainerRegistryServiceServer
	Token        *testutil.MockTokenServiceServer
	BazelCache   *testutil.MockBazelCacheServiceServer
	GradleCache  *testutil.MockGradleCacheServiceServer
	HttpCache    *testutil.MockHttpCacheServiceServer
	Storage      *testutil.MockStorageServiceServer
	Builder      *testutil.MockBuilderServiceServer
	Compute      *testutil.MockComputeServiceServer
	Vault        *testutil.MockVaultServiceServer
	Queue        *testutil.MockQueueServiceServer
	EgressPolicy *testutil.MockEgressPolicyServiceServer
	Bazel        *testutil.MockBazelServiceServer
	Usage        *testutil.MockUsageServiceServer

	mu                sync.Mutex
	calls             []RPCCall
	registeredMethods map[string]bool
}

// NewHarness creates an E2E harness with a single unified TLS gRPC mock server
// shared across Global, IAM, and Compute endpoints.
func NewHarness(t *testing.T) *Harness {
	t.Helper()
	h := newBaseHarness(t)
	url := h.startTLSListener("unified")
	h.globalURL = url
	h.iamURL = url
	h.computeURL = url
	return h
}

// NewSplitHarness creates an E2E harness with three distinct TLS gRPC listeners
// for Global, IAM, and Compute endpoints so tests can assert strict endpoint routing.
func NewSplitHarness(t *testing.T) *Harness {
	t.Helper()
	h := newBaseHarness(t)
	h.globalURL = h.startTLSListener("global")
	h.iamURL = h.startTLSListener("iam")
	h.computeURL = h.startTLSListener("compute")
	return h
}

func newBaseHarness(t *testing.T) *Harness {
	t.Helper()
	homeDir := t.TempDir()
	for _, sub := range []string{"xdg", "nsc-meta", "programdata"} {
		if err := os.MkdirAll(filepath.Join(homeDir, sub), 0700); err != nil {
			t.Fatalf("create isolated home subdir %s: %v", sub, err)
		}
	}
	return &Harness{
		t:                 t,
		WorkDir:           t.TempDir(),
		HomeDir:           homeDir,
		Profile:           &testutil.MockProfileServiceServer{},
		Image:             &testutil.MockImageServiceServer{},
		Tenant:            &testutil.MockTenantServiceServer{},
		Membership:        &testutil.MockTenantMembershipServiceServer{},
		Registry:          &testutil.MockContainerRegistryServiceServer{},
		Token:             &testutil.MockTokenServiceServer{},
		BazelCache:        &testutil.MockBazelCacheServiceServer{},
		GradleCache:       &testutil.MockGradleCacheServiceServer{},
		HttpCache:         &testutil.MockHttpCacheServiceServer{},
		Storage:           &testutil.MockStorageServiceServer{},
		Builder:           &testutil.MockBuilderServiceServer{},
		Compute:           &testutil.MockComputeServiceServer{},
		Vault:             &testutil.MockVaultServiceServer{},
		Queue:             &testutil.MockQueueServiceServer{},
		EgressPolicy:      &testutil.MockEgressPolicyServiceServer{},
		Bazel:             &testutil.MockBazelServiceServer{},
		Usage:             &testutil.MockUsageServiceServer{},
		registeredMethods: make(map[string]bool),
	}
}

func (h *Harness) startTLSListener(endpointRole string) string {
	h.t.Helper()

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		h.t.Fatalf("listen tcp 127.0.0.1:0 for %s: %v", endpointRole, err)
	}

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{e2eServerCert},
		MinVersion:   tls.VersionTLS12,
	}

	srv := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(tlsCfg)),
		grpc.UnaryInterceptor(h.unaryInterceptor(endpointRole)),
	)

	githubv1betagrpc.RegisterProfileServiceServer(srv, h.Profile)
	githubv1betagrpc.RegisterImageServiceServer(srv, h.Image)
	iamv1betagrpc.RegisterTenantServiceServer(srv, h.Tenant)
	iamv1betagrpc.RegisterTenantMembershipServiceServer(srv, h.Membership)
	registryv1betagrpc.RegisterContainerRegistryServiceServer(srv, h.Registry)
	iamv1betagrpc.RegisterTokenServiceServer(srv, h.Token)
	bazelv1betagrpc.RegisterBazelCacheServiceServer(srv, h.BazelCache)
	gradlev1betagrpc.RegisterGradleCacheServiceServer(srv, h.GradleCache)
	httpcachev1betagrpc.RegisterHttpCacheServiceServer(srv, h.HttpCache)
	computev1betagrpc.RegisterStorageServiceServer(srv, h.Storage)
	builderv1betagrpc.RegisterBuilderServiceServer(srv, h.Builder)
	computev1betagrpc.RegisterComputeServiceServer(srv, h.Compute)
	vaultv1betagrpc.RegisterVaultServiceServer(srv, h.Vault)
	buildkitegrpc.RegisterQueueServiceServer(srv, h.Queue)
	networkv1betagrpc.RegisterEgressPolicyServiceServer(srv, h.EgressPolicy)
	bazelv1betagrpc.RegisterBazelServiceServer(srv, h.Bazel)
	computev1betagrpc.RegisterUsageServiceServer(srv, h.Usage)

	h.mu.Lock()
	for svcName, svcInfo := range srv.GetServiceInfo() {
		for _, m := range svcInfo.Methods {
			h.registeredMethods["/"+svcName+"/"+m.Name] = true
		}
	}
	h.mu.Unlock()

	go func() {
		_ = srv.Serve(lis)
	}()

	h.t.Cleanup(func() {
		srv.Stop()
		_ = lis.Close()
	})

	return "https://" + lis.Addr().String()
}

func (h *Harness) unaryInterceptor(endpointRole string) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		var authHeader string
		if md, ok := metadata.FromIncomingContext(ctx); ok {
			if vals := md.Get("authorization"); len(vals) > 0 {
				authHeader = vals[0]
			}
		}

		resp, err := handler(ctx, req)
		code := codes.OK
		if err != nil {
			code = status.Code(err)
		}

		h.mu.Lock()
		h.calls = append(h.calls, RPCCall{
			EndpointRole:  endpointRole,
			FullMethod:    info.FullMethod,
			Authorization: authHeader,
			Code:          code,
		})
		h.mu.Unlock()

		return resp, err
	}
}

// EndpointURL returns the unified endpoint URL (or Global URL in split mode).
func (h *Harness) EndpointURL() string {
	return h.globalURL
}

// GlobalURL returns the Global gRPC endpoint URL.
func (h *Harness) GlobalURL() string {
	return h.globalURL
}

// IAMURL returns the IAM gRPC endpoint URL.
func (h *Harness) IAMURL() string {
	return h.iamURL
}

// ComputeURL returns the Compute gRPC endpoint URL.
func (h *Harness) ComputeURL() string {
	return h.computeURL
}

// WriteMainTF writes main.tf in the isolated Terraform workspace.
func (h *Harness) WriteMainTF(content string) {
	h.t.Helper()
	h.WriteFile("main.tf", content)
}

// WriteFile writes a relative path inside the isolated Terraform workspace.
func (h *Harness) WriteFile(relPath, content string) {
	h.t.Helper()
	fullPath := filepath.Join(h.WorkDir, relPath)
	if err := os.MkdirAll(filepath.Dir(fullPath), 0700); err != nil {
		h.t.Fatalf("mkdir %s: %v", filepath.Dir(fullPath), err)
	}
	if err := os.WriteFile(fullPath, []byte(content), 0600); err != nil {
		h.t.Fatalf("write %s: %v", fullPath, err)
	}
}

func (h *Harness) cleanEnv(extraEnv []string) []string {
	stripPrefixes := []string{
		"NSC_",
		"TF_",
	}
	stripExact := map[string]bool{
		"HOME":            true,
		"XDG_CONFIG_HOME": true,
		"ProgramData":     true,
		"SSL_CERT_FILE":   true,
		"GODEBUG":         true,
	}

	envMap := make(map[string]string, len(os.Environ())+len(extraEnv)+10)
	envOrder := make([]string, 0, len(os.Environ())+len(extraEnv)+10)
	setEnv := func(key, val string) {
		if _, exists := envMap[key]; !exists {
			envOrder = append(envOrder, key)
		}
		envMap[key] = val
	}

	for _, entry := range os.Environ() {
		key, val, found := strings.Cut(entry, "=")
		if !found {
			continue
		}
		if stripExact[key] {
			continue
		}
		skip := false
		for _, pfx := range stripPrefixes {
			if strings.HasPrefix(key, pfx) {
				skip = true
				break
			}
		}
		if !skip {
			setEnv(key, val)
		}
	}

	setEnv("HOME", h.HomeDir)
	setEnv("XDG_CONFIG_HOME", filepath.Join(h.HomeDir, "xdg"))
	setEnv("NSC_METADATA_DIR", filepath.Join(h.HomeDir, "nsc-meta"))
	setEnv("ProgramData", filepath.Join(h.HomeDir, "programdata"))
	setEnv("TF_CLI_CONFIG_FILE", e2eMirrorTFRCPath)
	setEnv("TF_IN_AUTOMATION", "1")
	setEnv("TF_INPUT", "false")
	setEnv("SSL_CERT_FILE", e2eCAPEMPath)
	setEnv("GODEBUG", e2eBaseGODEBUG)

	for _, entry := range extraEnv {
		key, val, found := strings.Cut(entry, "=")
		if !found {
			continue
		}
		if key == "GODEBUG" {
			setEnv(key, buildGODEBUG(val))
			continue
		}
		setEnv(key, val)
	}

	env := make([]string, 0, len(envOrder))
	for _, key := range envOrder {
		env = append(env, key+"="+envMap[key])
	}
	return env
}

// RunTerraform executes a terraform CLI command in the isolated workspace with a clean environment.
func (h *Harness) RunTerraform(extraEnv []string, args ...string) (string, string, error) {
	h.t.Helper()
	cmd := exec.Command(e2eTerraformBin, args...)
	cmd.Dir = h.WorkDir
	cmd.Env = h.cleanEnv(extraEnv)

	var stdoutBuf, stderrBuf strings.Builder
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	err := cmd.Run()
	return stdoutBuf.String(), stderrBuf.String(), err
}

// InitCmd runs `terraform init -backend=false` and returns stdout, stderr, err.
func (h *Harness) InitCmd() (string, string, error) {
	h.t.Helper()
	return h.RunTerraform(nil, "init", "-backend=false")
}

// Init runs `terraform init -backend=false` and fails the test on error.
func (h *Harness) Init() (string, string) {
	h.t.Helper()
	stdout, stderr, err := h.InitCmd()
	if err != nil {
		h.t.Fatalf("terraform init failed: %v\nStdout:\n%s\nStderr:\n%s", err, stdout, stderr)
	}
	return stdout, stderr
}

// Validate runs `terraform validate` and returns stdout, stderr, err.
func (h *Harness) Validate(extraEnv ...string) (string, string, error) {
	h.t.Helper()
	return h.RunTerraform(extraEnv, "validate")
}

// MustValidate runs `terraform validate` and fails the test on error.
func (h *Harness) MustValidate(extraEnv ...string) (string, string) {
	h.t.Helper()
	stdout, stderr, err := h.Validate(extraEnv...)
	if err != nil {
		h.t.Fatalf("terraform validate failed: %v\nStdout:\n%s\nStderr:\n%s", err, stdout, stderr)
	}
	return stdout, stderr
}

// Plan runs `terraform plan` with optional extra args and returns stdout, stderr, err.
func (h *Harness) Plan(extraEnv []string, args ...string) (string, string, error) {
	h.t.Helper()
	fullArgs := append([]string{"plan"}, args...)
	return h.RunTerraform(extraEnv, fullArgs...)
}

// PlanJSON runs `terraform plan -out=tfplan` followed by `terraform show -json tfplan`
// and returns the parsed plan, raw binary plan bytes, plan stdout, and plan stderr.
func (h *Harness) PlanJSON(extraEnv []string, args ...string) (*tfjson.Plan, []byte, string, string) {
	h.t.Helper()
	planFile := "tfplan"
	planArgs := append([]string{"plan", "-out=" + planFile}, args...)
	stdout, stderr, err := h.RunTerraform(extraEnv, planArgs...)
	if err != nil {
		h.t.Fatalf("terraform plan failed: %v\nStdout:\n%s\nStderr:\n%s", err, stdout, stderr)
	}

	rawPlan, err := os.ReadFile(filepath.Join(h.WorkDir, planFile))
	if err != nil {
		h.t.Fatalf("read binary %s: %v", planFile, err)
	}

	showOut, showErr, err := h.RunTerraform(extraEnv, "show", "-json", planFile)
	if err != nil {
		h.t.Fatalf("terraform show -json %s failed: %v\nStdout:\n%s\nStderr:\n%s", planFile, err, showOut, showErr)
	}

	var plan tfjson.Plan
	if err := json.Unmarshal([]byte(showOut), &plan); err != nil {
		h.t.Fatalf("unmarshal terraform show -json plan: %v\nRaw:\n%s", err, showOut)
	}
	return &plan, rawPlan, stdout, stderr
}

// Apply runs `terraform apply -auto-approve` and fails the test on error.
func (h *Harness) Apply(extraEnv []string, args ...string) (string, string) {
	h.t.Helper()
	fullArgs := append([]string{"apply", "-auto-approve"}, args...)
	stdout, stderr, err := h.RunTerraform(extraEnv, fullArgs...)
	if err != nil {
		h.t.Fatalf("terraform apply failed: %v\nStdout:\n%s\nStderr:\n%s", err, stdout, stderr)
	}
	return stdout, stderr
}

// ApplyExpectError runs `terraform apply -auto-approve` and fails the test if it succeeds.
func (h *Harness) ApplyExpectError(extraEnv []string, args ...string) (string, string, error) {
	h.t.Helper()
	fullArgs := append([]string{"apply", "-auto-approve"}, args...)
	stdout, stderr, err := h.RunTerraform(extraEnv, fullArgs...)
	if err == nil {
		h.t.Fatalf("expected terraform apply to fail, but it succeeded.\nStdout:\n%s\nStderr:\n%s", stdout, stderr)
	}
	return stdout, stderr, err
}

// Import runs `terraform import` and fails the test on error.
func (h *Harness) Import(extraEnv []string, addr, id string) (string, string) {
	h.t.Helper()
	stdout, stderr, err := h.RunTerraform(extraEnv, "import", addr, id)
	if err != nil {
		h.t.Fatalf("terraform import %s %s failed: %v\nStdout:\n%s\nStderr:\n%s", addr, id, err, stdout, stderr)
	}
	return stdout, stderr
}

// ImportExpectError runs `terraform import` and fails the test if it succeeds.
func (h *Harness) ImportExpectError(extraEnv []string, addr, id string) (string, string, error) {
	h.t.Helper()
	stdout, stderr, err := h.RunTerraform(extraEnv, "import", addr, id)
	if err == nil {
		h.t.Fatalf("expected terraform import %s %s to fail, but it succeeded.\nStdout:\n%s\nStderr:\n%s", addr, id, stdout, stderr)
	}
	return stdout, stderr, err
}

// Destroy runs `terraform destroy -auto-approve` and fails the test on error.
func (h *Harness) Destroy(extraEnv []string, args ...string) (string, string) {
	h.t.Helper()
	fullArgs := append([]string{"destroy", "-auto-approve"}, args...)
	stdout, stderr, err := h.RunTerraform(extraEnv, fullArgs...)
	if err != nil {
		h.t.Fatalf("terraform destroy failed: %v\nStdout:\n%s\nStderr:\n%s", err, stdout, stderr)
	}
	return stdout, stderr
}

// Refresh runs `terraform refresh` and fails the test on error.
func (h *Harness) Refresh(extraEnv []string, args ...string) (string, string) {
	h.t.Helper()
	fullArgs := append([]string{"refresh"}, args...)
	stdout, stderr, err := h.RunTerraform(extraEnv, fullArgs...)
	if err != nil {
		h.t.Fatalf("terraform refresh failed: %v\nStdout:\n%s\nStderr:\n%s", err, stdout, stderr)
	}
	return stdout, stderr
}

// ShowStateJSON runs `terraform show -json` and returns the parsed state.
func (h *Harness) ShowStateJSON(extraEnv []string) *tfjson.State {
	h.t.Helper()
	stdout, stderr, err := h.RunTerraform(extraEnv, "show", "-json")
	if err != nil {
		h.t.Fatalf("terraform show -json failed: %v\nStdout:\n%s\nStderr:\n%s", err, stdout, stderr)
	}
	var st tfjson.State
	if err := json.Unmarshal([]byte(stdout), &st); err != nil {
		h.t.Fatalf("unmarshal terraform show -json state: %v\nRaw:\n%s", err, stdout)
	}
	return &st
}

// ReadRawState reads and parses terraform.tfstate directly from disk.
func (h *Harness) ReadRawState() (*RawTerraformState, []byte) {
	h.t.Helper()
	statePath := filepath.Join(h.WorkDir, "terraform.tfstate")
	data, err := os.ReadFile(statePath)
	if err != nil {
		h.t.Fatalf("read %s: %v", statePath, err)
	}
	var st RawTerraformState
	if err := json.Unmarshal(data, &st); err != nil {
		h.t.Fatalf("unmarshal terraform.tfstate: %v\nRaw:\n%s", err, string(data))
	}
	return &st, data
}

// OutputJSON runs `terraform output -json` and parses the output values.
func (h *Harness) OutputJSON(extraEnv []string) map[string]tfjson.StateOutput {
	h.t.Helper()
	stdout, stderr, err := h.RunTerraform(extraEnv, "output", "-json")
	if err != nil {
		h.t.Fatalf("terraform output -json failed: %v\nStdout:\n%s\nStderr:\n%s", err, stdout, stderr)
	}
	var outs map[string]tfjson.StateOutput
	if err := json.Unmarshal([]byte(stdout), &outs); err != nil {
		h.t.Fatalf("unmarshal terraform output -json: %v\nRaw:\n%s", err, stdout)
	}
	return outs
}

// ProvidersSchemaJSON runs `terraform providers schema -json` and returns the parsed schemas.
func (h *Harness) ProvidersSchemaJSON() *tfjson.ProviderSchemas {
	h.t.Helper()
	stdout, stderr, err := h.RunTerraform(nil, "providers", "schema", "-json")
	if err != nil {
		h.t.Fatalf("terraform providers schema -json failed: %v\nStdout:\n%s\nStderr:\n%s", err, stdout, stderr)
	}
	var schemas tfjson.ProviderSchemas
	if err := json.Unmarshal([]byte(stdout), &schemas); err != nil {
		h.t.Fatalf("unmarshal terraform providers schema -json: %v\nRaw:\n%s", err, stdout)
	}
	return &schemas
}

func secretVariants(secret string) []string {
	if secret == "" {
		return nil
	}
	seen := make(map[string]struct{}, 3)
	variants := make([]string, 0, 3)
	add := func(v string) {
		if v == "" {
			return
		}
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			variants = append(variants, v)
		}
	}

	add(secret)

	if b, err := json.Marshal(secret); err == nil && len(b) >= 2 {
		add(string(b[1 : len(b)-1]))
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(secret); err == nil {
		s := strings.TrimSuffix(buf.String(), "\n")
		if len(s) >= 2 {
			add(s[1 : len(s)-1])
		}
	}

	return variants
}

func (h *Harness) findSecretLeaksInArtifacts(secrets []string, extraOutputs ...string) []string {
	h.t.Helper()

	var leaks []string
	scan := func(label, haystack string) {
		for _, secret := range secrets {
			for _, variant := range secretVariants(secret) {
				if strings.Contains(haystack, variant) {
					leaks = append(leaks, fmt.Sprintf("SECRET LEAK in %s: found %q", label, secret))
					break
				}
			}
		}
	}

	scanNormalized := func(label, haystack string) {
		normHaystack := normalizeDiagnosticText(haystack)
		for _, secret := range secrets {
			for _, variant := range secretVariants(secret) {
				normVariant := normalizeDiagnosticText(variant)
				if normVariant == "" {
					continue
				}
				if strings.Contains(normHaystack, normVariant) {
					leaks = append(leaks, fmt.Sprintf("SECRET LEAK in %s (normalized): found %q", label, secret))
					break
				}
			}
		}
	}

	planPath := filepath.Join(h.WorkDir, "tfplan")
	if planBytes, err := os.ReadFile(planPath); err == nil {
		scan("binary tfplan", string(planBytes))
		if zr, err := zip.NewReader(bytes.NewReader(planBytes), int64(len(planBytes))); err == nil {
			for _, f := range zr.File {
				rc, openErr := f.Open()
				if openErr != nil {
					leaks = append(leaks, fmt.Sprintf("failed to open tfplan zip entry %s: %v", f.Name, openErr))
					continue
				}
				entryBytes, readErr := io.ReadAll(rc)
				_ = rc.Close()
				if readErr != nil {
					leaks = append(leaks, fmt.Sprintf("failed to read tfplan zip entry %s: %v", f.Name, readErr))
					continue
				}
				scan("tfplan/"+f.Name, string(entryBytes))
			}
		}
		if showOut, _, err := h.RunTerraform(nil, "show", "-json", "tfplan"); err == nil {
			scan("terraform show -json tfplan", showOut)
		}
	}

	statePath := filepath.Join(h.WorkDir, "terraform.tfstate")
	if stateBytes, err := os.ReadFile(statePath); err == nil {
		scan("raw terraform.tfstate", string(stateBytes))
		if showState, _, err := h.RunTerraform(nil, "show", "-json"); err == nil {
			scan("terraform show -json state", showState)
		}
	}

	for i, out := range extraOutputs {
		label := fmt.Sprintf("CLI output[%d]", i)
		scan(label, out)
		scanNormalized(label, out)
	}

	return leaks
}

// AssertNoSecretsInArtifacts scans binary tfplan (raw and uncompressed ZIP entries),
// terraform show -json (plan and state), raw terraform.tfstate bytes, and any supplied
// CLI stdout/stderr strings (raw and normalized) for leaked secrets in raw or JSON-encoded forms.
func (h *Harness) AssertNoSecretsInArtifacts(secrets []string, extraOutputs ...string) {
	h.t.Helper()
	for _, leak := range h.findSecretLeaksInArtifacts(secrets, extraOutputs...) {
		h.t.Errorf("%s", leak)
	}
}

// RPCCalls returns a snapshot copy of all recorded gRPC calls.
func (h *Harness) RPCCalls() []RPCCall {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]RPCCall, len(h.calls))
	copy(out, h.calls)
	return out
}

// ResetRPCCalls clears the recorded gRPC call log.
func (h *Harness) ResetRPCCalls() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls = nil
}

// AssertRPCCalled fails the test if fullMethod was not recorded at least once.
func (h *Harness) AssertRPCCalled(fullMethod string) {
	h.t.Helper()
	for _, c := range h.RPCCalls() {
		if c.FullMethod == fullMethod {
			return
		}
	}
	h.t.Fatalf("expected RPC %s to be called, but it was not. Calls: %+v", fullMethod, h.RPCCalls())
}

// AssertRPCCalledMinTimes fails the test if fullMethod was called fewer than min times.
func (h *Harness) AssertRPCCalledMinTimes(fullMethod string, min int) {
	h.t.Helper()
	count := 0
	for _, c := range h.RPCCalls() {
		if c.FullMethod == fullMethod {
			count++
		}
	}
	if count < min {
		h.t.Fatalf("expected RPC %s to be called >= %d times, got %d. Calls: %+v", fullMethod, min, count, h.RPCCalls())
	}
}

// AssertRPCCalledCount fails the test if fullMethod was not called exactly want times.
func (h *Harness) AssertRPCCalledCount(fullMethod string, want int) {
	h.t.Helper()
	count := 0
	for _, c := range h.RPCCalls() {
		if c.FullMethod == fullMethod {
			count++
		}
	}
	if count != want {
		h.t.Fatalf("expected RPC %s to be called %d times, got %d. Calls: %+v", fullMethod, want, count, h.RPCCalls())
	}
}

// AssertRPCCalledOnEndpoint fails if fullMethod was not invoked on the specified endpoint role.
func (h *Harness) AssertRPCCalledOnEndpoint(role, fullMethod string) {
	h.t.Helper()
	calls := h.RPCCalls()
	for _, c := range calls {
		if c.FullMethod == fullMethod && c.EndpointRole == role {
			return
		}
	}
	h.t.Fatalf("expected RPC %s on endpoint %q, calls: %+v", fullMethod, role, calls)
}

func (h *Harness) isRegisteredMethod(fullMethod string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.registeredMethods[fullMethod]
}

// AssertRPCNotCalled fails the test if fullMethod is unknown/unregistered or if it was called at all.
func (h *Harness) AssertRPCNotCalled(fullMethod string) {
	h.t.Helper()
	if !h.isRegisteredMethod(fullMethod) {
		h.t.Fatalf("AssertRPCNotCalled called with unknown gRPC method %q", fullMethod)
	}
	for _, c := range h.RPCCalls() {
		if c.FullMethod == fullMethod {
			h.t.Fatalf("expected RPC %s NOT to be called, but it was called (%+v)", fullMethod, c)
		}
	}
}

// AssertNoNamespaceResourceChanges verifies that no namespace_* (or non-terraform_data)
// managed resource changes or output changes appear in the Terraform plan.
func (h *Harness) AssertNoNamespaceResourceChanges(plan *tfjson.Plan) {
	h.t.Helper()
	if len(plan.OutputChanges) != 0 {
		h.t.Fatalf("expected 0 output changes in plan, got %d: %+v", len(plan.OutputChanges), plan.OutputChanges)
	}
	for _, rc := range plan.ResourceChanges {
		if rc.Type != "terraform_data" {
			h.t.Fatalf("expected 0 namespace resource changes, got %s (%s)", rc.Address, rc.Type)
		}
	}
}

// AssertNoNamespaceResourcesInState verifies that no namespace_* (or non-terraform_data)
// resources or outputs are persisted in terraform.tfstate, and any terraform_data
// verification helper instances have nil input, output, and triggers_replace attributes.
func (h *Harness) AssertNoNamespaceResourcesInState(raw *RawTerraformState) {
	h.t.Helper()
	if len(raw.Outputs) != 0 {
		h.t.Fatalf("expected 0 outputs in state, got %d: %+v", len(raw.Outputs), raw.Outputs)
	}
	for _, r := range raw.Resources {
		if r.Type != "terraform_data" {
			h.t.Fatalf("expected 0 namespace resources in state, got %s.%s (%s)", r.Type, r.Name, r.Mode)
		}
		for i, inst := range r.Instances {
			attrs, ok := inst["attributes"].(map[string]any)
			if !ok {
				h.t.Fatalf("expected attributes map on terraform_data %s.%s instance[%d], got %T", r.Type, r.Name, i, inst["attributes"])
			}
			for _, field := range []string{"input", "output", "triggers_replace"} {
				if val := attrs[field]; val != nil {
					h.t.Fatalf("expected terraform_data %s.%s instance[%d] %s to be nil, got %#v", r.Type, r.Name, i, field, val)
				}
			}
		}
	}
}

// --- Shared HCL & Crypto Fixture Helpers ---

var (
	ansiEscapeRE       = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`)
	boxDrawingReplacer = strings.NewReplacer(
		"│", " ",
		"╷", " ",
		"╵", " ",
		"─", " ",
		"├", " ",
	)
)

func normalizeDiagnosticText(s string) string {
	noANSI := ansiEscapeRE.ReplaceAllString(s, "")
	cleaned := boxDrawingReplacer.Replace(noANSI)
	return strings.Join(strings.Fields(cleaned), " ")
}

// containsNormalized checks whether needle appears in haystack after removing ANSI escapes,
// Terraform box-drawing characters, and collapsing whitespace. Empty/whitespace-only needles return false.
func containsNormalized(haystack, needle string) bool {
	normNeedle := normalizeDiagnosticText(needle)
	if normNeedle == "" {
		return false
	}
	normHaystack := normalizeDiagnosticText(haystack)
	return strings.Contains(normHaystack, normNeedle)
}

func tfHeader() string {
	return `terraform {
  required_version = ">= 1.11.0"
  required_providers {
    namespace = {
      source  = "bsuv/namespace"
      version = "0.1.0"
    }
  }
}
`
}

func (h *Harness) stdProviderHCL() string {
	return tfHeader() + fmt.Sprintf(`
variable "nsc_token" {
  type      = string
  sensitive = true
  ephemeral = true
}

provider "namespace" {
  token            = var.nsc_token
  global_endpoint  = %q
  iam_endpoint     = %q
  compute_endpoint = %q
}
`, h.GlobalURL(), h.IAMURL(), h.ComputeURL())
}

func stdTokenEnv() []string {
	return []string{"TF_VAR_nsc_token=nsct_e2e_standard_token_001"}
}

func makeTestJWT(sub string, exp time.Time) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	payloadBytes, _ := json.Marshal(map[string]any{
		"sub": sub,
		"iss": "https://token.actions.githubusercontent.com",
		"exp": exp.Unix(),
	})
	payload := base64.RawURLEncoding.EncodeToString(payloadBytes)
	sig := base64.RawURLEncoding.EncodeToString([]byte("e2e-test-signature-" + sub))
	return header + "." + payload + "." + sig
}

func generatePublicKeyPEM(t *testing.T, kind string) string {
	t.Helper()
	var pub any
	switch kind {
	case "ec":
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate ecdsa key: %v", err)
		}
		pub = &k.PublicKey
	case "ed25519":
		pubKey, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("generate ed25519 key: %v", err)
		}
		pub = pubKey
	case "rsa":
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("generate rsa key: %v", err)
		}
		pub = &k.PublicKey
	default:
		t.Fatalf("unsupported key kind %q", kind)
	}

	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: der,
	}))
}

func generateTestCertPEM(t *testing.T, cn string) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate cert key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(100),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatalf("create test cert: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: der,
	}))
}

func TestHarness_AssertNoSecrets_CatchesEncodedAndCompressedLeaks(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)

	certPEM := generateTestCertPEM(t, "leak-probe")
	tagSecret := "nsct_secret_<tag>_12345"

	h.WriteMainTF(fmt.Sprintf(`
resource "terraform_data" "leak" {
  input = {
    pem = %q
    tok = %q
  }
}
`, certPEM, tagSecret))

	h.Init()
	if stdout, stderr, err := h.RunTerraform(nil, "plan", "-out=tfplan"); err != nil {
		t.Fatalf("terraform plan failed: %v\nStdout:\n%s\nStderr:\n%s", err, stdout, stderr)
	}
	h.Apply(nil)

	wrappedCLI := "\x1b[31m╷\n│ Error: leaked\n├─ " +
		strings.ReplaceAll(strings.TrimSpace(certPEM), "\n", "\n│ ") +
		"\n│ token=" + tagSecret + "\n╵\x1b[0m"

	leaks := h.findSecretLeaksInArtifacts([]string{certPEM, tagSecret}, wrappedCLI)
	joined := strings.Join(leaks, "\n")

	for _, wantSubstr := range []string{
		"SECRET LEAK in tfplan/",
		"SECRET LEAK in terraform show -json tfplan:",
		"SECRET LEAK in raw terraform.tfstate:",
		"SECRET LEAK in terraform show -json state:",
		"SECRET LEAK in CLI output[0] (normalized):",
	} {
		if !strings.Contains(joined, wantSubstr) {
			t.Errorf("expected %q in leaks, got:\n%s", wantSubstr, joined)
		}
	}

	// Verify both certPEM and tagSecret were flagged.
	pemLeakCount := 0
	tagLeakCount := 0
	for _, l := range leaks {
		if strings.Contains(l, "BEGIN CERTIFICATE") {
			pemLeakCount++
		}
		if strings.Contains(l, tagSecret) {
			tagLeakCount++
		}
	}
	if pemLeakCount < 5 || tagLeakCount < 5 {
		t.Errorf("expected >=5 leak detections for both PEM (%d) and <tag> secret (%d), got:\n%s", pemLeakCount, tagLeakCount, joined)
	}

	// Also verify hardened containsNormalized, cleanEnv, and AssertRPCNotCalled method validation.
	if containsNormalized("any diagnostic message", "   \n│\t ") {
		t.Error("expected containsNormalized to return false for whitespace/box-drawing-only needle")
	}
	if !containsNormalized("╷\n│ Error: ── line\n├─ wrapped\n╵", "Error: line wrapped") {
		t.Error("expected containsNormalized to normalize box-drawing characters")
	}

	env := h.cleanEnv([]string{"HOME=/override/home", "GODEBUG=http2debug=1"})
	homeCount, godebugCount := 0, 0
	var gotHome, gotGodebug string
	for _, entry := range env {
		if k, v, ok := strings.Cut(entry, "="); ok {
			if k == "HOME" {
				homeCount++
				gotHome = v
			}
			if k == "GODEBUG" {
				godebugCount++
				gotGodebug = v
			}
		}
	}
	if homeCount != 1 || gotHome != "/override/home" {
		t.Errorf("expected deduplicated HOME=/override/home (count=%d, got=%q)", homeCount, gotHome)
	}
	if godebugCount != 1 || !strings.Contains(gotGodebug, "http2debug=1") || !strings.Contains(gotGodebug, "x509sslcertoverrideplatform=1") {
		t.Errorf("expected deduplicated GODEBUG with both flags (count=%d, got=%q)", godebugCount, gotGodebug)
	}

	if h.isRegisteredMethod("/namespace.cloud.vault.v1beta.VaultService/NotARealRPC") {
		t.Error("expected isRegisteredMethod to reject unknown RPC")
	}
	if !h.isRegisteredMethod("/namespace.cloud.vault.v1beta.VaultService/DescribeObject") {
		t.Error("expected isRegisteredMethod to accept registered VaultService/DescribeObject RPC")
	}
}
