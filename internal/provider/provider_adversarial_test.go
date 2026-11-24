package provider_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bsuv/terraform-provider-namespace/internal/client"
	nsProvider "github.com/bsuv/terraform-provider-namespace/internal/provider"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

func init() {
	client.RequireTransportSecurity = false
}

func makeProviderConfig(ctx context.Context, p provider.Provider, values map[string]interface{}) tfsdk.Config {
	schemaResp := &provider.SchemaResponse{}
	p.Schema(ctx, provider.SchemaRequest{}, schemaResp)

	attrTypes := map[string]tftypes.Type{
		"token":            tftypes.String,
		"token_file":       tftypes.String,
		"oidc_token":       tftypes.String,
		"tenant_id":        tftypes.String,
		"global_endpoint":  tftypes.String,
		"iam_endpoint":     tftypes.String,
		"compute_endpoint": tftypes.String,
	}

	attrVals := make(map[string]tftypes.Value)
	for k, t := range attrTypes {
		v, exists := values[k]
		if !exists || v == nil {
			attrVals[k] = tftypes.NewValue(t, nil)
		} else if s, ok := v.(string); ok {
			attrVals[k] = tftypes.NewValue(t, s)
		} else {
			attrVals[k] = tftypes.NewValue(t, v)
		}
	}

	val := tftypes.NewValue(tftypes.Object{AttributeTypes: attrTypes}, attrVals)
	return tfsdk.Config{
		Schema: schemaResp.Schema,
		Raw:    val,
	}
}

func TestProvider_Configure_DefersUnknownConfiguration(t *testing.T) {
	t.Setenv("NSC_TOKEN", "")
	t.Setenv("NSC_TOKEN_FILE", "")
	t.Setenv("NSC_OIDC_TOKEN", "")
	t.Setenv("NSC_TENANT_ID", "")

	ctx := context.Background()
	for _, attribute := range []string{"token", "token_file", "oidc_token", "tenant_id", "global_endpoint", "iam_endpoint", "compute_endpoint"} {
		t.Run(attribute, func(t *testing.T) {
			p := nsProvider.New("dev")()
			req := provider.ConfigureRequest{
				Config: makeProviderConfig(ctx, p, map[string]interface{}{
					attribute: tftypes.UnknownValue,
				}),
				ClientCapabilities: provider.ConfigureProviderClientCapabilities{DeferralAllowed: true},
			}
			resp := &provider.ConfigureResponse{}
			p.Configure(ctx, req, resp)

			if resp.Diagnostics.HasError() {
				t.Fatalf("unknown %s must defer configuration, got errors: %v", attribute, resp.Diagnostics)
			}
			if len(resp.Diagnostics) != 0 {
				t.Fatalf("unknown %s must defer without diagnostics, got: %v", attribute, resp.Diagnostics)
			}
			if resp.Deferred == nil || resp.Deferred.Reason != provider.DeferredReasonProviderConfigUnknown {
				t.Fatalf("unknown %s must return provider-config deferral, got: %#v", attribute, resp.Deferred)
			}
			if resp.ResourceData != nil || resp.DataSourceData != nil || resp.EphemeralResourceData != nil {
				t.Fatalf("unknown %s must not publish a partially configured client", attribute)
			}
		})
	}
}

func TestProvider_Configure_RejectsUnknownConfigurationWithoutDeferral(t *testing.T) {
	t.Setenv("NSC_TOKEN", "")
	t.Setenv("NSC_TOKEN_FILE", "")
	t.Setenv("NSC_OIDC_TOKEN", "")
	t.Setenv("NSC_TENANT_ID", "")

	ctx := context.Background()
	for _, attribute := range []string{"token", "oidc_token", "tenant_id"} {
		t.Run(attribute, func(t *testing.T) {
			p := nsProvider.New("dev")()
			req := provider.ConfigureRequest{
				Config: makeProviderConfig(ctx, p, map[string]interface{}{
					attribute: tftypes.UnknownValue,
				}),
			}
			resp := &provider.ConfigureResponse{}
			p.Configure(ctx, req, resp)

			if !resp.Diagnostics.HasError() {
				t.Fatalf("unknown provider %s without deferral support must fail closed", attribute)
			}
			if resp.Deferred != nil || resp.ResourceData != nil || resp.DataSourceData != nil || resp.EphemeralResourceData != nil {
				t.Fatalf("failed provider configuration (%s) must not defer or publish a partial client", attribute)
			}
		})
	}
}

// TestProvider_SchemaValidation_ConflictsWith tests credential conflict and non-empty validators
// across token, token_file, oidc_token, and tenant_id.
func TestProvider_SchemaValidation_ConflictsWith(t *testing.T) {
	ctx := context.Background()
	p := nsProvider.New("dev")()

	schemaResp := &provider.SchemaResponse{}
	p.Schema(ctx, provider.SchemaRequest{}, schemaResp)

	runValidators := func(attrName string, val string, cfgMap map[string]interface{}) validator.StringResponse {
		attr, exists := schemaResp.Schema.Attributes[attrName]
		if !exists {
			t.Fatalf("expected %q attribute in schema", attrName)
		}
		strAttr, ok := attr.(schema.StringAttribute)
		if !ok {
			t.Fatalf("expected %q attribute to be schema.StringAttribute, got %T", attrName, attr)
		}
		req := validator.StringRequest{
			Path:           path.Root(attrName),
			PathExpression: path.MatchRoot(attrName),
			ConfigValue:    types.StringValue(val),
			Config:         makeProviderConfig(ctx, p, cfgMap),
		}
		resp := validator.StringResponse{}
		for _, v := range strAttr.Validators {
			v.ValidateString(ctx, req, &resp)
		}
		return resp
	}

	conflictCases := []struct {
		name     string
		attrName string
		val      string
		cfgMap   map[string]interface{}
	}{
		{
			name:     "token conflicts with token_file",
			attrName: "token",
			val:      "nsct_token",
			cfgMap:   map[string]interface{}{"token": "nsct_token", "token_file": "/tmp/token.json"},
		},
		{
			name:     "token conflicts with oidc_token",
			attrName: "token",
			val:      "nsct_token",
			cfgMap:   map[string]interface{}{"token": "nsct_token", "oidc_token": "eyJ.oidc.tok"},
		},
		{
			name:     "token conflicts with tenant_id",
			attrName: "token",
			val:      "nsct_token",
			cfgMap:   map[string]interface{}{"token": "nsct_token", "tenant_id": "t_123"},
		},
		{
			name:     "token_file conflicts with token",
			attrName: "token_file",
			val:      "/tmp/token.json",
			cfgMap:   map[string]interface{}{"token": "nsct_token", "token_file": "/tmp/token.json"},
		},
		{
			name:     "token_file conflicts with oidc_token",
			attrName: "token_file",
			val:      "/tmp/token.json",
			cfgMap:   map[string]interface{}{"token_file": "/tmp/token.json", "oidc_token": "eyJ.oidc.tok"},
		},
		{
			name:     "token_file conflicts with tenant_id",
			attrName: "token_file",
			val:      "/tmp/token.json",
			cfgMap:   map[string]interface{}{"token_file": "/tmp/token.json", "tenant_id": "t_123"},
		},
		{
			name:     "oidc_token conflicts with token",
			attrName: "oidc_token",
			val:      "eyJ.oidc.tok",
			cfgMap:   map[string]interface{}{"oidc_token": "eyJ.oidc.tok", "token": "nsct_token"},
		},
		{
			name:     "oidc_token conflicts with token_file",
			attrName: "oidc_token",
			val:      "eyJ.oidc.tok",
			cfgMap:   map[string]interface{}{"oidc_token": "eyJ.oidc.tok", "token_file": "/tmp/token.json"},
		},
		{
			name:     "tenant_id conflicts with token",
			attrName: "tenant_id",
			val:      "t_123",
			cfgMap:   map[string]interface{}{"tenant_id": "t_123", "token": "nsct_token"},
		},
		{
			name:     "tenant_id conflicts with token_file",
			attrName: "tenant_id",
			val:      "t_123",
			cfgMap:   map[string]interface{}{"tenant_id": "t_123", "token_file": "/tmp/token.json"},
		},
	}

	for _, tc := range conflictCases {
		t.Run(tc.name, func(t *testing.T) {
			resp := runValidators(tc.attrName, tc.val, tc.cfgMap)
			if !resp.Diagnostics.HasError() {
				t.Fatalf("expected ConflictsWith error for %s", tc.name)
			}
		})
	}

	t.Run("oidc_token and tenant_id do not conflict with each other", func(t *testing.T) {
		cfg := map[string]interface{}{"oidc_token": "eyJ.oidc.tok", "tenant_id": "t_123"}
		if resp := runValidators("oidc_token", "eyJ.oidc.tok", cfg); resp.Diagnostics.HasError() {
			t.Fatalf("unexpected conflict on oidc_token with tenant_id: %v", resp.Diagnostics)
		}
		if resp := runValidators("tenant_id", "t_123", cfg); resp.Diagnostics.HasError() {
			t.Fatalf("unexpected conflict on tenant_id with oidc_token: %v", resp.Diagnostics)
		}
	})

	t.Run("empty and whitespace oidc_token and tenant_id fail NonEmptyString", func(t *testing.T) {
		for _, attrName := range []string{"oidc_token", "tenant_id"} {
			for _, badVal := range []string{"", "   \t\n"} {
				resp := runValidators(attrName, badVal, map[string]interface{}{attrName: badVal})
				if !resp.Diagnostics.HasError() {
					t.Fatalf("expected NonEmptyString error for %s=%q", attrName, badVal)
				}
			}
		}
	})
}

// TestProvider_Configure_MissingCredentials verifies that Configure returns an actionable
// error diagnostic when no credentials are provided.
func TestProvider_Configure_MissingCredentials(t *testing.T) {
	if _, err := os.Stat("/var/run/nsc/token.json"); err == nil {
		t.Skip("skipping missing-credentials check when host workload credential /var/run/nsc/token.json exists")
	}
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("NSC_METADATA_DIR", t.TempDir())
	t.Setenv("ProgramData", t.TempDir())
	t.Setenv("NSC_TOKEN", "")
	t.Setenv("NSC_TOKEN_FILE", "")
	t.Setenv("NSC_OIDC_TOKEN", "")
	t.Setenv("NSC_TENANT_ID", "")

	ctx := context.Background()
	p := nsProvider.New("dev")()

	req := provider.ConfigureRequest{
		Config: makeProviderConfig(ctx, p, map[string]interface{}{}),
	}
	resp := &provider.ConfigureResponse{}
	p.Configure(ctx, req, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected Configure to fail with missing credentials, but got no errors")
	}

	errDiag := resp.Diagnostics[0]
	if errDiag.Summary() != "Failed to Initialize Namespace Client" {
		t.Errorf("expected summary 'Failed to Initialize Namespace Client', got %q", errDiag.Summary())
	}
	if !strings.Contains(errDiag.Detail(), "no Namespace credentials found") && !strings.Contains(errDiag.Detail(), "Provide provider token") {
		t.Errorf("expected actionable detail in diagnostic, got: %s", errDiag.Detail())
	}
}

// TestProvider_Configure_UnreadableTokenFile verifies that Configure reports unreadable token_file.
func TestProvider_Configure_UnreadableTokenFile(t *testing.T) {
	t.Setenv("NSC_TOKEN", "")
	t.Setenv("NSC_TOKEN_FILE", "")
	t.Setenv("NSC_OIDC_TOKEN", "")
	t.Setenv("NSC_TENANT_ID", "")

	ctx := context.Background()
	p := nsProvider.New("dev")()

	req := provider.ConfigureRequest{
		Config: makeProviderConfig(ctx, p, map[string]interface{}{
			"token_file": "/nonexistent/path/to/token.json",
		}),
	}
	resp := &provider.ConfigureResponse{}
	p.Configure(ctx, req, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected Configure to fail for nonexistent token_file")
	}
	if !strings.Contains(resp.Diagnostics[0].Detail(), "unreadable") {
		t.Errorf("expected 'unreadable' in error detail, got: %s", resp.Diagnostics[0].Detail())
	}
}

// TestProvider_Configure_InvalidEndpoints verifies that Configure validates endpoints.
func TestProvider_Configure_InvalidEndpoints(t *testing.T) {
	ctx := context.Background()
	p := nsProvider.New("dev")()

	cases := []struct {
		name   string
		config map[string]interface{}
		expSub string
	}{
		{
			name: "HTTP Global Endpoint Rejected",
			config: map[string]interface{}{
				"token":           "nsct_token",
				"global_endpoint": "http://global.namespaceapis.com",
			},
			expSub: "http scheme is not supported",
		},
		{
			name: "Path in IAM Endpoint Rejected",
			config: map[string]interface{}{
				"token":        "nsct_token",
				"iam_endpoint": "https://iam.namespaceapis.com/path",
			},
			expSub: "endpoint must not contain path segments",
		},
		{
			name: "Path in Compute Endpoint Rejected",
			config: map[string]interface{}{
				"token":            "nsct_token",
				"compute_endpoint": "eu.compute.namespaceapis.com/segment",
			},
			expSub: "endpoint must not contain path segments",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := provider.ConfigureRequest{
				Config: makeProviderConfig(ctx, p, tc.config),
			}
			resp := &provider.ConfigureResponse{}
			p.Configure(ctx, req, resp)

			if !resp.Diagnostics.HasError() {
				t.Fatalf("expected error for invalid endpoint in %s", tc.name)
			}
			if !strings.Contains(resp.Diagnostics[0].Detail(), tc.expSub) {
				t.Errorf("expected detail containing %q, got %q", tc.expSub, resp.Diagnostics[0].Detail())
			}
		})
	}
}

// TestProvider_Configure_SuccessWithToken verifies successful Configure with token.
func TestProvider_Configure_SuccessWithToken(t *testing.T) {
	ctx := context.Background()
	p := nsProvider.New("v1.2.3")()

	req := provider.ConfigureRequest{
		Config: makeProviderConfig(ctx, p, map[string]interface{}{
			"token": "nsct_valid_test_token_12345",
		}),
	}
	resp := &provider.ConfigureResponse{}
	p.Configure(ctx, req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error in Configure: %v", resp.Diagnostics)
	}

	if resp.ResourceData == nil {
		t.Fatal("expected ResourceData to be populated with client")
	}
	if resp.DataSourceData == nil {
		t.Fatal("expected DataSourceData to be populated with client")
	}

	cli, ok := resp.ResourceData.(*client.Client)
	if !ok || cli == nil {
		t.Fatalf("expected ResourceData to be *client.Client, got %T", resp.ResourceData)
	}
	if cli.Pool() == nil {
		t.Fatal("expected EndpointPool to be non-nil")
	}
}

// TestProvider_Configure_SuccessWithTokenFile verifies successful Configure with token_file.
func TestProvider_Configure_SuccessWithTokenFile(t *testing.T) {
	tmpDir := t.TempDir()
	tokenPath := filepath.Join(tmpDir, "token.json")
	if err := os.WriteFile(tokenPath, []byte(`{"bearer_token":"nsct_from_file"}`), 0600); err != nil {
		t.Fatalf("failed to write token file: %v", err)
	}

	ctx := context.Background()
	p := nsProvider.New("v1.2.3")()

	req := provider.ConfigureRequest{
		Config: makeProviderConfig(ctx, p, map[string]interface{}{
			"token_file": tokenPath,
		}),
	}
	resp := &provider.ConfigureResponse{}
	p.Configure(ctx, req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error in Configure: %v", resp.Diagnostics)
	}

	cli, ok := resp.ResourceData.(*client.Client)
	if !ok || cli == nil {
		t.Fatalf("expected ResourceData to be *client.Client, got %T", resp.ResourceData)
	}
}

// TestProvider_SecretAttributes_AreSensitive verifies display-redaction metadata
// across the provider schema and all ephemeral resources. Sensitive alone does
// not prevent persistence; black-box tests separately prove ephemeral omission.
func TestProvider_SecretAttributes_AreSensitive(t *testing.T) {
	ctx := context.Background()
	p := nsProvider.New("v1.0.0")()

	// 1. Provider schema
	pSchemaResp := &provider.SchemaResponse{}
	p.Schema(ctx, provider.SchemaRequest{}, pSchemaResp)
	if tokAttr, ok := pSchemaResp.Schema.Attributes["token"]; !ok || !tokAttr.IsSensitive() {
		t.Errorf("provider 'token' attribute must be marked Sensitive")
	}
	if oidcAttr, ok := pSchemaResp.Schema.Attributes["oidc_token"]; !ok || !oidcAttr.IsSensitive() {
		t.Errorf("provider 'oidc_token' attribute must be marked Sensitive")
	}
	if tenantAttr, ok := pSchemaResp.Schema.Attributes["tenant_id"]; !ok || tenantAttr.IsSensitive() {
		t.Errorf("provider 'tenant_id' attribute must exist and not be marked Sensitive")
	}

	// 2. Ephemeral resources schemas
	pWithEph, ok := p.(provider.ProviderWithEphemeralResources)
	if !ok {
		t.Fatalf("provider does not implement ProviderWithEphemeralResources")
	}

	expectedSensitives := map[string][]string{
		"namespace_tenant_token":              {"bearer_token"},
		"namespace_id_token":                  {"id_token"},
		"namespace_client_certificate":        {"client_certificate_pem", "private_key_pem"},
		"namespace_tenant_client_certificate": {"client_certificate_pem"},
		"namespace_oidc_tenant_token":         {"oidc_token", "bearer_token"},
		"namespace_vault_secret":              {"value"},
		"namespace_bazel_cache":               {"client_cert_pem", "client_key_pem"},
		"namespace_gradle_cache":              {"username", "password"},
		"namespace_http_cache":                {"username", "password"},
	}

	for _, ephFunc := range pWithEph.EphemeralResources(ctx) {
		eph := ephFunc()
		var metaResp ephemeral.MetadataResponse
		eph.Metadata(ctx, ephemeral.MetadataRequest{ProviderTypeName: "namespace"}, &metaResp)

		var schemaResp ephemeral.SchemaResponse
		eph.Schema(ctx, ephemeral.SchemaRequest{}, &schemaResp)

		expected, exists := expectedSensitives[metaResp.TypeName]
		if !exists {
			continue
		}

		for _, attrName := range expected {
			attr, hasAttr := schemaResp.Schema.Attributes[attrName]
			if !hasAttr {
				t.Errorf("resource %q missing expected attribute %q", metaResp.TypeName, attrName)
				continue
			}
			if !attr.IsSensitive() {
				t.Errorf("resource %q attribute %q must be marked Sensitive", metaResp.TypeName, attrName)
			}
		}
	}

	// 3. Managed resource write-only & sensitive checks (namespace_vault_secret.value_wo)
	var foundVaultResource bool
	for _, resFunc := range p.Resources(ctx) {
		res := resFunc()
		var metaResp resource.MetadataResponse
		res.Metadata(ctx, resource.MetadataRequest{ProviderTypeName: "namespace"}, &metaResp)
		if metaResp.TypeName != "namespace_vault_secret" {
			continue
		}
		foundVaultResource = true
		var schemaResp resource.SchemaResponse
		res.Schema(ctx, resource.SchemaRequest{}, &schemaResp)
		attr, hasAttr := schemaResp.Schema.Attributes["value_wo"]
		if !hasAttr {
			t.Fatalf("namespace_vault_secret missing expected attribute 'value_wo'")
		}
		if !attr.IsSensitive() {
			t.Errorf("namespace_vault_secret.value_wo must be marked Sensitive")
		}
		strAttr, ok := attr.(rschema.StringAttribute)
		if !ok {
			t.Fatalf("expected namespace_vault_secret.value_wo to be schema.StringAttribute, got %T", attr)
		}
		if !strAttr.IsWriteOnly() {
			t.Errorf("namespace_vault_secret.value_wo must have WriteOnly: true")
		}
	}
	if !foundVaultResource {
		t.Fatalf("expected namespace_vault_secret managed resource to be registered")
	}
}

func TestProvider_Configure_OIDC_Success(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name         string
		envOIDCToken string
		envTenantID  string
		cfg          map[string]interface{}
	}{
		{
			name: "HCL oidc_token and tenant_id",
			cfg:  map[string]interface{}{"oidc_token": "eyJ.hcl.oidc", "tenant_id": "t_hcl"},
		},
		{
			name:        "HCL oidc_token with NSC_TENANT_ID",
			envTenantID: "t_env",
			cfg:         map[string]interface{}{"oidc_token": "eyJ.hcl.oidc"},
		},
		{
			name:         "HCL tenant_id with NSC_OIDC_TOKEN",
			envOIDCToken: "eyJ.env.oidc",
			cfg:          map[string]interface{}{"tenant_id": "t_hcl"},
		},
		{
			name:         "Env NSC_OIDC_TOKEN and NSC_TENANT_ID",
			envOIDCToken: "eyJ.env.oidc",
			envTenantID:  "t_env",
			cfg:          map[string]interface{}{},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("NSC_TOKEN", "")
			t.Setenv("NSC_TOKEN_FILE", "")
			t.Setenv("NSC_OIDC_TOKEN", tc.envOIDCToken)
			t.Setenv("NSC_TENANT_ID", tc.envTenantID)
			t.Setenv("NSC_GLOBAL_ENDPOINT", "")
			t.Setenv("NSC_IAM_ENDPOINT", "")
			t.Setenv("NSC_ENDPOINT", "")

			p := nsProvider.New("v1.2.3")()
			resp := &provider.ConfigureResponse{}
			p.Configure(ctx, provider.ConfigureRequest{Config: makeProviderConfig(ctx, p, tc.cfg)}, resp)

			if resp.Diagnostics.HasError() {
				t.Fatalf("unexpected error in Configure for %s: %v", tc.name, resp.Diagnostics)
			}
			cli, ok := resp.ResourceData.(*client.Client)
			if !ok || cli == nil {
				t.Fatalf("expected *client.Client in ResourceData, got %T", resp.ResourceData)
			}
			_ = cli.Close()
		})
	}
}

func TestProvider_Configure_OIDC_PartialFailsClosed(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name         string
		envToken     string
		envOIDCToken string
		envTenantID  string
		cfg          map[string]interface{}
		wantSubstr   string
	}{
		{
			name:       "HCL oidc_token without tenant_id fails closed even with NSC_TOKEN",
			envToken:   "nsct_should_not_be_used",
			cfg:        map[string]interface{}{"oidc_token": "eyJ.hcl.oidc"},
			wantSubstr: "tenant_id",
		},
		{
			name:       "HCL tenant_id without oidc_token fails closed even with NSC_TOKEN",
			envToken:   "nsct_should_not_be_used",
			cfg:        map[string]interface{}{"tenant_id": "t_hcl"},
			wantSubstr: "oidc_token",
		},
		{
			name:         "Env NSC_OIDC_TOKEN without NSC_TENANT_ID fails closed",
			envOIDCToken: "eyJ.env.oidc",
			cfg:          map[string]interface{}{},
			wantSubstr:   "NSC_TENANT_ID",
		},
		{
			name:        "Env NSC_TENANT_ID without NSC_OIDC_TOKEN fails closed",
			envTenantID: "t_env",
			cfg:         map[string]interface{}{},
			wantSubstr:  "NSC_OIDC_TOKEN",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("NSC_TOKEN", tc.envToken)
			t.Setenv("NSC_TOKEN_FILE", "")
			t.Setenv("NSC_OIDC_TOKEN", tc.envOIDCToken)
			t.Setenv("NSC_TENANT_ID", tc.envTenantID)

			p := nsProvider.New("dev")()
			resp := &provider.ConfigureResponse{}
			p.Configure(ctx, provider.ConfigureRequest{Config: makeProviderConfig(ctx, p, tc.cfg)}, resp)

			if !resp.Diagnostics.HasError() {
				t.Fatalf("expected error for partial OIDC config %s, got none", tc.name)
			}
			if !strings.Contains(resp.Diagnostics[0].Detail(), tc.wantSubstr) {
				t.Fatalf("expected detail containing %q, got: %s", tc.wantSubstr, resp.Diagnostics[0].Detail())
			}
			// Also verify raw secret value is redacted from error diagnostics if oidc_token was provided
			if tc.envOIDCToken != "" && strings.Contains(resp.Diagnostics[0].Detail(), tc.envOIDCToken) {
				t.Fatalf("error diagnostic leaked raw OIDC token")
			}
		})
	}
}

func TestProvider_Configure_OIDC_ConflictFailsClosed(t *testing.T) {
	ctx := context.Background()
	t.Setenv("NSC_TOKEN", "")
	t.Setenv("NSC_TOKEN_FILE", "")
	t.Setenv("NSC_OIDC_TOKEN", "")
	t.Setenv("NSC_TENANT_ID", "")

	p := nsProvider.New("dev")()
	resp := &provider.ConfigureResponse{}
	p.Configure(ctx, provider.ConfigureRequest{
		Config: makeProviderConfig(ctx, p, map[string]interface{}{
			"token":      "nsct_secret",
			"oidc_token": "eyJ.secret.oidc",
			"tenant_id":  "t_123",
		}),
	}, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected Configure to reject conflicting token and oidc_token/tenant_id")
	}
	if !strings.Contains(resp.Diagnostics[0].Detail(), "token/token_file cannot be combined with oidc_token/tenant_id") {
		t.Fatalf("expected conflicting auth error detail, got: %s", resp.Diagnostics[0].Detail())
	}
}
