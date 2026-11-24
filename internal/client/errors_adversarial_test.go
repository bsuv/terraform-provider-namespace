package client_test

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"

	buildkite "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/buildkite"
	iamv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/iam/v1beta"
	networkv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/network/v1beta"
	stdlib "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/stdlib"
	"github.com/bsuv/terraform-provider-namespace/internal/client"
	"github.com/bsuv/terraform-provider-namespace/internal/testutil"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/encoding/prototext"
)

// =============================================================================
// ADVERSARIAL TEST SUITE: SECRET REDACTION & ERROR HANDLING
// =============================================================================

// TestAdversarial_PrivateKeyRedaction covers all PEM private key formats,
// CRLF endings, embedded keys, multiple keys, and edge cases.
func TestAdversarial_PrivateKeyRedaction(t *testing.T) {
	testCases := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name: "PKCS#8 Unencrypted Private Key (LF)",
			input: "Failed to configure TLS:\n" +
				testutil.SynthesizePEMBlock("PRIVATE KEY", "test-pkcs8-key-body") + "\n" +
				"Connection terminated",
			expected: "Failed to configure TLS:\n" +
				"[REDACTED PRIVATE KEY]\n" +
				"Connection terminated",
		},
		{
			name: "PKCS#8 Unencrypted Private Key (CRLF)",
			input: "Failed to configure TLS:\r\n" +
				testutil.PEMBeginHeader("PRIVATE KEY") + "\r\n" +
				"test-pkcs8-key-body\r\n" +
				testutil.PEMEndHeader("PRIVATE KEY") + "\r\n" +
				"Connection terminated",
			expected: "Failed to configure TLS:\r\n" +
				"[REDACTED PRIVATE KEY]\r\n" +
				"Connection terminated",
		},
		{
			name: "PKCS#1 RSA Private Key",
			input: "Error loading client cert:\n" +
				testutil.SynthesizePEMBlock("RSA PRIVATE KEY", "test-rsa-key-body") + "\n" +
				"Handshake failed",
			expected: "Error loading client cert:\n" +
				"[REDACTED PRIVATE KEY]\n" +
				"Handshake failed",
		},
		{
			name: "SEC1 EC Private Key",
			input: "EC Key error: " +
				testutil.SynthesizePEMBlock("EC PRIVATE KEY", "test-ec-key-body") +
				" (invalid curve)",
			expected: "EC Key error: [REDACTED PRIVATE KEY] (invalid curve)",
		},
		{
			name: "OpenSSH Private Key",
			input: "SSH Auth failure:\n" +
				testutil.SynthesizePEMBlock("OPENSSH PRIVATE KEY", "test-openssh-key-body") + "\n" +
				"Permission denied (publickey)",
			expected: "SSH Auth failure:\n" +
				"[REDACTED PRIVATE KEY]\n" +
				"Permission denied (publickey)",
		},
		{
			name:     "PKCS#8 Encrypted Private Key",
			input:    testutil.SynthesizePEMBlock("ENCRYPTED PRIVATE KEY", "test-encrypted-key-body"),
			expected: "[REDACTED PRIVATE KEY]",
		},
		{
			name:     "DSA Private Key",
			input:    "DSA key: " + testutil.SynthesizePEMBlock("DSA PRIVATE KEY", "test-dsa-key-body"),
			expected: "DSA key: [REDACTED PRIVATE KEY]",
		},
		{
			name:     "ECDSA Private Key",
			input:    "ECDSA key: " + testutil.SynthesizePEMBlock("ECDSA PRIVATE KEY", "test-ecdsa-key-body"),
			expected: "ECDSA key: [REDACTED PRIVATE KEY]",
		},
		{
			name: "Multiple Distinct Private Keys in Single Message",
			input: "Cert1: " + testutil.SynthesizePEMBlock("RSA PRIVATE KEY", "test-rsa-body-1") + "\n" +
				"Cert2: " + testutil.SynthesizePEMBlock("EC PRIVATE KEY", "test-ec-body-2") + "\n" +
				"Cert3: " + testutil.SynthesizePEMBlock("OPENSSH PRIVATE KEY", "test-ssh-body-3"),
			expected: "Cert1: [REDACTED PRIVATE KEY]\n" +
				"Cert2: [REDACTED PRIVATE KEY]\n" +
				"Cert3: [REDACTED PRIVATE KEY]",
		},
		{
			name:     "Key inside JSON string payload",
			input:    `{"status":"error","detail":"Key rejected: ` + strings.ReplaceAll(testutil.SynthesizePEMBlock("PRIVATE KEY", "mock-json-payload"), "\n", `\n`) + `"}`,
			expected: `{"status":"error","detail":"Key rejected: [REDACTED PRIVATE KEY]"}`,
		},
		{
			name:     "Key with hyphenated type",
			input:    testutil.SynthesizePEMBlock("X942-DH PRIVATE KEY", "mock-x942-payload"),
			expected: "[REDACTED PRIVATE KEY]",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual := client.RedactSecrets(tc.input)
			if actual != tc.expected {
				t.Errorf("RedactSecrets mismatch\nInput:    %q\nExpected: %q\nActual:   %q", tc.input, tc.expected, actual)
			}
		})
	}
}

// TestAdversarial_AuthorizationHeaderAndJSONPayloads tests various auth headers,
// case sensitivity, extra spacing, and JSON encodings.
func TestAdversarial_AuthorizationHeaderAndJSONPayloads(t *testing.T) {
	testCases := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "Standard Authorization: Bearer <alphanumeric-token>",
			input:    "request failed: Authorization: Bearer secrettoken1234567890abcdef",
			expected: "request failed: Authorization: Bearer [REDACTED TOKEN]",
		},
		{
			name:     "Lowercase authorization: bearer <token>",
			input:    "header authorization: bearer secrettoken1234567890abcdef",
			expected: "header authorization: bearer [REDACTED TOKEN]",
		},
		{
			name:     "Uppercase AUTHORIZATION: BEARER <token>",
			input:    "AUTHORIZATION: BEARER SECRETTOKEN1234567890ABCDEF",
			expected: "AUTHORIZATION: BEARER [REDACTED TOKEN]",
		},
		{
			name:     "Mixed case and variable whitespace",
			input:    "AuThOrIzAtIoN:   BeArEr   very-long-secret-jwt-token-9876543210",
			expected: "AuThOrIzAtIoN:   BeArEr   [REDACTED TOKEN]",
		},
		{
			name:     "Authorization header in string map format",
			input:    "Headers: {Authorization: Bearer mySecretTokenLongString12345}",
			expected: "Headers: {Authorization: Bearer [REDACTED TOKEN]}",
		},
		{
			name:     "Authorization header in JSON key-value format",
			input:    `{"Authorization": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0"}`,
			expected: `{"Authorization": "Bearer [REDACTED TOKEN]"}`,
		},
		{
			name:     "Authorization header with nsct token in JSON",
			input:    `{"request": {"headers": {"authorization": "Bearer nsct_live_user_123456789"}}}`,
			expected: `{"request": {"headers": {"authorization": "Bearer [REDACTED TOKEN]"}}}`,
		},
		{
			name:     "Bearer with JWT token containing dots and dashes",
			input:    "Bearer " + "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" + "." + "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0" + "." + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
			expected: "Bearer [REDACTED TOKEN]",
		},
		{
			name:     "Already redacted token is idempotent",
			input:    "Authorization: Bearer [REDACTED TOKEN]",
			expected: "Authorization: Bearer [REDACTED TOKEN]",
		},
		{
			name:     "Bearer already redacted is idempotent",
			input:    "Bearer [REDACTED TOKEN]",
			expected: "Bearer [REDACTED TOKEN]",
		},
		{
			name:     "gRPC metadata string representation",
			input:    "rpc error: code = Unauthenticated desc = metadata map[authorization:[Bearer nsct_cluster_tok_123456789]]",
			expected: "rpc error: code = Unauthenticated desc = metadata map[authorization:[Bearer [REDACTED TOKEN]]]",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual := client.RedactSecrets(tc.input)
			if actual != tc.expected {
				t.Errorf("RedactSecrets mismatch\nInput:    %q\nExpected: %q\nActual:   %q", tc.input, tc.expected, actual)
			}
		})
	}
}

// TestAdversarial_StandaloneTokens tests raw tokens without 'Bearer' or 'Authorization'.
func TestAdversarial_StandaloneTokens(t *testing.T) {
	testCases := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "Standalone nsct_ token in plain text",
			input:    "Failed to authenticate with cluster token nsct_live_user_998877665544",
			expected: "Failed to authenticate with cluster token [REDACTED TOKEN]",
		},
		{
			name:     "Standalone nscw_ token in plain text",
			input:    "Workspace authentication token nscw_workspace_tok_aabbccddeeff expired",
			expected: "Workspace authentication token [REDACTED TOKEN] expired",
		},
		{
			name:     "Standalone st_ token in plain text",
			input:    "Session st_session_tok_1122334455 is invalid",
			expected: "Session [REDACTED TOKEN] is invalid",
		},
		{
			name:     "Standalone nsct_ token in double quotes",
			input:    `Invalid token "nsct_1234567890abcdef" provided`,
			expected: `Invalid token "[REDACTED TOKEN]" provided`,
		},
		{
			name:     "Standalone nscw_ token in single quotes",
			input:    "Invalid token 'nscw_1234567890abcdef' provided",
			expected: "Invalid token '[REDACTED TOKEN]' provided",
		},
		{
			name:     "Standalone st_ token in parentheses",
			input:    "(token: st_1234567890abcdef) failed",
			expected: "(token: [REDACTED TOKEN]) failed",
		},
		{
			name:     "Standalone nsct_ token with dots and dashes",
			input:    "Token nsct_cluster.region-1_zone.alpha_999 is revoked",
			expected: "Token [REDACTED TOKEN] is revoked",
		},
		{
			name:     "Standalone token in URL query parameter",
			input:    "HTTP 401: GET https://api.namespace.so/v1/clusters?token=nsct_cluster_secret_123&env=prod",
			expected: "HTTP 401: GET https://api.namespace.so/v1/clusters?token=[REDACTED TOKEN]&env=prod",
		},
		{
			name:     "Standalone token in JSON field",
			input:    `{"error": "bad_token", "provided_token": "nscw_workspace_token_secret_123"}`,
			expected: `{"error": "bad_token", "provided_token": "[REDACTED TOKEN]"}`,
		},
		{
			name:     "Multiple standalone tokens of different types in one message",
			input:    "Cluster token nsct_tok1 and workspace token nscw_tok2 and session token st_tok3 all failed",
			expected: "Cluster token [REDACTED TOKEN] and workspace token [REDACTED TOKEN] and session token [REDACTED TOKEN] all failed",
		},
		{
			name:     "Standalone nscu_ user token in plain text",
			input:    "User session authentication token nscu_user_tok_998877665544 expired",
			expected: "User session authentication token [REDACTED TOKEN] expired",
		},
		{
			name:     "Standalone tok_ generic token in plain text",
			input:    "API key tok_generic_tok_abcdef123456 rejected by gateway",
			expected: "API key [REDACTED TOKEN] rejected by gateway",
		},
		{
			name:     "Standalone JWT token (3-part base64url)",
			input:    "Raw JWT rejected: " + "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" + "." + "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0" + "." + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c" + " expired",
			expected: "Raw JWT rejected: [REDACTED JWT] expired",
		},
		{
			name:     "Environment variable NSC_TOKEN in error output",
			input:    "Failed reading NSC_TOKEN=nsct_secret_value_123456789 from environment",
			expected: "Failed reading NSC_TOKEN=[REDACTED] from environment",
		},
		{
			name:     "Environment variable NSC_PARTNER_TOKEN in error output",
			input:    "Auth error: NSC_PARTNER_TOKEN=eyJhbGciOi... is invalid",
			expected: "Auth error: NSC_PARTNER_TOKEN=[REDACTED] is invalid",
		},
		{
			name:     "Environment variable NSC_TRUSTED_JWT in error output",
			input:    "Config dump: NSC_TRUSTED_JWT=eyJhbGciOiJIUzI1Ni... NSC_ENDPOINT=https://iam.namespaceapis.com",
			expected: "Config dump: NSC_TRUSTED_JWT=[REDACTED] NSC_ENDPOINT=https://iam.namespaceapis.com",
		},
		{
			name:     "Environment variable NSC_TOKEN_FILE in error output",
			input:    "File read failed: NSC_TOKEN_FILE=/secrets/token.jwt permission denied",
			expected: "File read failed: NSC_TOKEN_FILE=[REDACTED] permission denied",
		},
		{
			name:     "Environment variable CACHE_PASSWORD in error output",
			input:    "Connection string CACHE_PASSWORD=secret_redis_pass_9988 rejected",
			expected: "Connection string CACHE_PASSWORD=[REDACTED] rejected",
		},
		{
			name:     "Normal non-token strings with underscores not falsely redacted",
			input:    "Resource name runner_profile_linux_x86_64 or tenant_group_engineering is valid",
			expected: "Resource name runner_profile_linux_x86_64 or tenant_group_engineering is valid",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual := client.RedactSecrets(tc.input)
			if actual != tc.expected {
				t.Errorf("RedactSecrets mismatch\nInput:    %q\nExpected: %q\nActual:   %q", tc.input, tc.expected, actual)
			}
		})
	}
}

// TestAdversarial_HandleGRPCError_Comprehensive checks secret redaction across
// all gRPC status codes, error details, and edge cases.
func TestAdversarial_HandleGRPCError_Comprehensive(t *testing.T) {
	ctx := context.Background()

	t.Run("Redacts secrets across ErrorInfo, BadRequest, and status message", func(t *testing.T) {
		st, _ := status.New(codes.InvalidArgument, "Validation failed with key "+testutil.SynthesizePEMBlock("RSA PRIVATE KEY", "MIIE...")).WithDetails(
			&errdetails.ErrorInfo{
				Reason: "TOKEN_EXPIRED",
				Domain: "namespaceapis.com",
				Metadata: map[string]string{
					"token": "nsct_" + "secret_cluster_token_123",
				},
			},
			&errdetails.BadRequest{
				FieldViolations: []*errdetails.BadRequest_FieldViolation{
					{
						Field:       "spec.auth_token",
						Description: "Bearer " + "nscw_" + "workspace_token_9988 is invalid",
					},
					{
						Field:       "spec.ssh_key",
						Description: "Key " + testutil.SynthesizePEMBlock("OPENSSH PRIVATE KEY", "b3B...") + " is unsupported",
					},
				},
			},
		)

		var diags diag.Diagnostics
		notFound := client.HandleGRPCError(ctx, st.Err(), &diags, "create", "runner profile")

		if notFound {
			t.Fatal("expected notFound=false")
		}
		if !diags.HasError() {
			t.Fatal("expected error diagnostic")
		}

		detail := diags[0].Detail()

		// Verify no secret leak
		forbiddenSubstrings := []string{
			testutil.PEMBeginHeader("RSA PRIVATE KEY"),
			testutil.PEMBeginHeader("OPENSSH PRIVATE KEY"),
			"nsct_" + "secret_cluster_token_123",
			"nscw_" + "workspace_token_9988",
		}
		for _, sub := range forbiddenSubstrings {
			if strings.Contains(detail, sub) {
				t.Errorf("secret leaked in diagnostic detail: found %q in:\n%s", sub, detail)
			}
		}

		// Verify redacted placeholders present
		if !strings.Contains(detail, "[REDACTED PRIVATE KEY]") {
			t.Errorf("expected [REDACTED PRIVATE KEY] in detail: %s", detail)
		}
		if !strings.Contains(detail, "[REDACTED TOKEN]") {
			t.Errorf("expected [REDACTED TOKEN] in detail: %s", detail)
		}
	})

	t.Run("Non-gRPC standard error is also redacted", func(t *testing.T) {
		plainErr := fmt.Errorf("network error sending token Bearer nsct_cluster_token_abc123 to backend")

		var diags diag.Diagnostics
		notFound := client.HandleGRPCError(ctx, plainErr, &diags, "read", "runner profile")

		if notFound {
			t.Fatal("expected notFound=false")
		}
		if !diags.HasError() {
			t.Fatal("expected error diagnostic")
		}

		detail := diags[0].Detail()
		if strings.Contains(detail, "nsct_cluster_token_abc123") {
			t.Errorf("secret leaked in plain error diagnostic: %s", detail)
		}
		if !strings.Contains(detail, "Bearer [REDACTED TOKEN]") {
			t.Errorf("expected redacted bearer token in plain error diagnostic: %s", detail)
		}
	})

	t.Run("Nil error produces no diagnostics and returns false", func(t *testing.T) {
		var diags diag.Diagnostics
		notFound := client.HandleGRPCError(ctx, nil, &diags, "create", "runner profile")
		if notFound {
			t.Error("expected false for nil error")
		}
		if diags.HasError() {
			t.Error("expected no diagnostics for nil error")
		}
	})
}

// TestAdversarial_RedactSecrets_ConcurrencyStress ensures RedactSecrets is
// entirely thread-safe and free of data races when invoked concurrently.
func TestAdversarial_RedactSecrets_ConcurrencyStress(t *testing.T) {
	inputs := []string{
		"Error loading key: " + testutil.SynthesizePEMBlock("PRIVATE KEY", "fixture"),
		"Header Authorization: Bearer " + "nsct_" + "live_token_1234567890",
		"Raw token " + "nscw_" + "workspace_9876543210 in log",
		"Session " + "st_" + "session_abc123 failed",
		"No secret here: normal error message",
		testutil.SynthesizePEMBlock("RSA PRIVATE KEY", "test-rsa-body"),
		"Bearer " + "ey" + "JhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" + "." + "ey" + "JzdWIiOiIxMjM0NTY3ODkwIn0",
	}

	const numWorkers = 50
	const iterations = 100

	var wg sync.WaitGroup
	for i := 0; i < numWorkers; i++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				idx := (workerID + j) % len(inputs)
				res := client.RedactSecrets(inputs[idx])
				if strings.Contains(res, "nsct_") || strings.Contains(res, "nscw_") || strings.Contains(res, "st_") || strings.Contains(res, "BEGIN") {
					t.Errorf("worker %d iteration %d failed redaction: %s", workerID, j, res)
				}
			}
		}(i)
	}

	wg.Wait()
}

func TestAdversarial_RedactSecrets_OpaqueStructuredFields(t *testing.T) {
	t.Parallel()

	secrets := []string{
		"opaque-bearer-value-without-known-prefix",
		"opaque-session-value",
		"opaque-client-secret",
		"opaque-api-key",
		"opaque-private-key-value",
		"opaque-basic-authorization",
		"opaque-query-token",
		"opaque-auth-token",
		"opaque-credentials-value",
		"opaque-signing-key-value",
		"opaque-certificate-value",
		"opaque-passphrase-value",
	}
	input := strings.Join([]string{
		`{"bearerToken":"` + secrets[0] + `"}`,
		`{\"bearerToken\":\"` + secrets[0] + `\"}`,
		`session_token='` + secrets[1] + `'`,
		`client-secret=` + secrets[2],
		`{\"client-secret\":\"` + secrets[2] + `\"}`,
		`api_key: ` + secrets[3],
		`privateKeyPem="` + secrets[4] + `"`,
		`{\"privateKeyPem\":\"` + secrets[4] + `\"}`,
		`Authorization: Basic ` + secrets[5],
		`{\"Authorization\":\"Basic ` + secrets[5] + `\"}`,
		`https://example.invalid/path?token=` + secrets[6] + `&safe=value`,
		`{\"authToken\":\"` + secrets[7] + `\"}`,
		`credentials='` + secrets[8] + `'`,
		`{\"signingKey\":\"` + secrets[9] + `\"}`,
		`certificate=` + secrets[10],
		`{\"passphrase\":\"` + secrets[11] + `\"}`,
	}, "\n")

	redacted := client.RedactSecrets(input)
	for _, secret := range secrets {
		if strings.Contains(redacted, secret) {
			t.Fatalf("opaque structured secret leaked after redaction: %q in %q", secret, redacted)
		}
	}
	if !strings.Contains(redacted, "&safe=value") {
		t.Fatalf("query-field redaction consumed unrelated data: %q", redacted)
	}
}

func TestAdversarial_RedactSecrets_BypassHardening(t *testing.T) {
	t.Parallel()

	sampleJWT := strings.Join([]string{
		"eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9",
		"eyJzdWIiOiIxMjM0NTY3ODkwIiwidGVuYW50X2lkIjoidGVzdCJ9",
		"signature_value_here",
	}, ".")

	secrets := []string{
		"single-quote-tail-val-99",
		"escaped-quote-tail-val-88",
		"json-escaped-tail-val-77",
		"double-esc-tok-val-42",
		"opaque-trailing-tail-66",
		"short-tok-val-123",
		"dXNlcjpwYXNzMTIz",
		"short-sec-val-123",
		"YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY3ODkw" + "+abc/def==",
		"url-pass-val-42",
		"mock-pgp-body-material",
		"mock-truncated-rsa-material",
		"partner-tfvar-val-55",
		"opaque token val 999",
		"opaque-tenant-tok-11",
		"opaque-workload-tok-22",
		"opaque-oidc-tok-33",
	}

	input := strings.Join([]string{
		`{"password":"my'` + secrets[0] + `"}`,
		`{"password":"my\"` + secrets[1] + `"}`,
		`{\"password\":\"abc\\\"` + secrets[2] + `\"}`,
		`{\\\"bearer_token\\\":\\\"` + secrets[3] + `\\\"}`,
		`{"token":"` + sampleJWT + ` ` + secrets[4] + `"}`,
		`{"authorization":["Bearer ` + secrets[5] + `","Basic ` + secrets[6] + `"]}`,
		`map[authorization:[Bearer ` + secrets[5] + `]]`,
		`map[authorization:[Basic ` + secrets[6] + `]]`,
		`authorization=Bearer ` + secrets[7],
		`Bearer ` + secrets[8],
		`https://user:` + secrets[9] + `@global.namespaceapis.com:443`,
		`https://example.invalid/path?email=user@example.com`,
		testutil.SynthesizePEMBlock("PGP PRIVATE KEY BLOCK", secrets[10]),
		testutil.PEMBeginHeader("RSA PRIVATE KEY") + "\n" + secrets[11],
		`TF_VAR_nsc_partner_token=` + secrets[12],
		`NSC_TOKEN="` + secrets[13] + `" safe_after=1`,
		`tenant_token=` + secrets[14] + ` workload_token=` + secrets[15] + ` oidc_token=` + secrets[16],
	}, "\n")

	redacted := client.RedactSecrets(input)
	for _, secret := range secrets {
		if strings.Contains(redacted, secret) {
			t.Errorf("SECURITY LEAK: secret %q survived RedactSecrets:\n%s", secret, redacted)
		}
	}
	if !strings.Contains(redacted, "https://example.invalid/path?email=user@example.com") {
		t.Errorf("non-userinfo query email was falsely redacted: %s", redacted)
	}
	if !strings.Contains(redacted, "safe_after=1") {
		t.Errorf("quoted env var redaction consumed trailing text: %s", redacted)
	}
}

func TestHandleGRPCError_PermissionDeniedErrorAndPreservedDetails(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	t.Run("PermissionDenied decodes iamv1beta.PermissionDeniedError and preserves detailsStr", func(t *testing.T) {
		t.Parallel()

		st := status.New(codes.PermissionDenied, "access denied by IAM")
		stWithDetails, err := st.WithDetails(&iamv1beta.PermissionDeniedError{
			MissingAccessPermissions: []*iamv1beta.Access{
				nil,
				{
					ResourceType: "github/runner-profile",
					ResourceId:   "prof-123",
					Action:       "update",
				},
				{
					ResourceType: "tenant/member",
					Action:       "list",
				},
			},
		})
		if err != nil {
			t.Fatalf("failed to attach PermissionDeniedError details: %v", err)
		}

		var diags diag.Diagnostics
		isNF := client.HandleGRPCError(ctx, stWithDetails.Err(), &diags, "update", "namespace_github_runner_profile")
		if isNF || !diags.HasError() {
			t.Fatalf("expected error diagnostic, got isNF=%v hasError=%v", isNF, diags.HasError())
		}
		summary := diags[0].Summary()
		detail := diags[0].Detail()
		if !strings.Contains(summary, "Authorization Failure") {
			t.Fatalf("unexpected summary: %q", summary)
		}
		for _, want := range []string{
			"Verify provider credentials and IAM permissions.",
			`Missing permission: resource_type="github/runner-profile", resource_id="prof-123", action="update"`,
			`Missing permission: resource_type="tenant/member", action="list"`,
		} {
			if !strings.Contains(detail, want) {
				t.Errorf("expected detail to contain %q, got:\n%s", want, detail)
			}
		}
	})

	t.Run("PermissionDeniedError secrets inside ResourceId are redacted", func(t *testing.T) {
		t.Parallel()

		leakTok := "nsrt_" + "perm_denied_secret_123456"
		st := status.New(codes.PermissionDenied, "denied")
		stWithDetails, err := st.WithDetails(&iamv1beta.PermissionDeniedError{
			MissingAccessPermissions: []*iamv1beta.Access{
				{
					ResourceType: "vault/object",
					ResourceId:   leakTok,
					Action:       "read",
				},
			},
		})
		if err != nil {
			t.Fatalf("failed to attach details: %v", err)
		}

		var diags diag.Diagnostics
		client.HandleGRPCError(ctx, stWithDetails.Err(), &diags, "read", "namespace_vault_secret")
		detail := diags[0].Detail()
		if strings.Contains(detail, leakTok) {
			t.Fatalf("PermissionDeniedError leaked secret in diagnostic detail: %s", detail)
		}
		if !strings.Contains(detail, "[REDACTED TOKEN]") {
			t.Fatalf("expected [REDACTED TOKEN] in detail, got: %s", detail)
		}
	})

	t.Run("Unauthenticated preserves ErrorInfo detailsStr", func(t *testing.T) {
		t.Parallel()

		st := status.New(codes.Unauthenticated, "invalid token")
		stWithDetails, err := st.WithDetails(&errdetails.ErrorInfo{
			Reason:   "TOKEN_EXPIRED",
			Domain:   "iam.namespaceapis.com",
			Metadata: map[string]string{"hint": "reauthenticate"},
		})
		if err != nil {
			t.Fatalf("failed to attach details: %v", err)
		}

		var diags diag.Diagnostics
		client.HandleGRPCError(ctx, stWithDetails.Err(), &diags, "read", "namespace_github_runner_profile")
		detail := diags[0].Detail()
		if !strings.Contains(detail, "Verify provider credentials and IAM permissions.") || !strings.Contains(detail, "TOKEN_EXPIRED") {
			t.Fatalf("expected preserved ErrorInfo details in Unauthenticated detail, got:\n%s", detail)
		}
	})

	t.Run("Revision conflict FailedPrecondition and Aborted preserve detailsStr", func(t *testing.T) {
		t.Parallel()

		for _, code := range []codes.Code{codes.FailedPrecondition, codes.Aborted} {
			st := status.New(code, "version mismatch")
			stWithDetails, err := st.WithDetails(&errdetails.ErrorInfo{
				Reason: "REVISION_MISMATCH",
				Domain: "github.namespaceapis.com",
			})
			if err != nil {
				t.Fatalf("failed to attach details: %v", err)
			}
			var diags diag.Diagnostics
			client.HandleGRPCError(ctx, stWithDetails.Err(), &diags, "update", "namespace_github_runner_profile")
			detail := diags[0].Detail()
			if !strings.Contains(detail, "Run `terraform refresh` and re-plan.") || !strings.Contains(detail, "REVISION_MISMATCH") {
				t.Fatalf("expected preserved details in %s revision conflict detail, got:\n%s", code, detail)
			}
		}
	})

	t.Run("AlreadyExists preserves detailsStr for generic and shared image resources", func(t *testing.T) {
		t.Parallel()

		for _, tc := range []struct {
			resourceName string
			wantSubstr   string
		}{
			{"namespace_tenant_group", "Use `terraform import` to manage it."},
			{"namespace_registry_shared_image", "choose a distinct suffix or unshare the existing image."},
		} {
			st := status.New(codes.AlreadyExists, "duplicate entity")
			stWithDetails, err := st.WithDetails(&errdetails.ErrorInfo{
				Reason: "ALREADY_EXISTS",
				Domain: "registry.namespaceapis.com",
			})
			if err != nil {
				t.Fatalf("failed to attach details: %v", err)
			}
			var diags diag.Diagnostics
			client.HandleGRPCError(ctx, stWithDetails.Err(), &diags, "create", tc.resourceName)
			detail := diags[0].Detail()
			if !strings.Contains(detail, tc.wantSubstr) || !strings.Contains(detail, "Reason: ALREADY_EXISTS") {
				t.Fatalf("expected preserved details in AlreadyExists (%s), got:\n%s", tc.resourceName, detail)
			}
		}
	})

	t.Run("Truncated PEM in PermissionDenied and Unauthenticated status messages is redacted before suffix concatenation", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name      string
			code      codes.Code
			msg       string
			forbidden []string
		}{
			{
				name:      "PermissionDenied truncated RSA PEM body",
				code:      codes.PermissionDenied,
				msg:       "invalid key:\n" + testutil.PEMBeginHeader("RSA PRIVATE KEY") + "\nMIIEowIBAAKCAQEA",
				forbidden: []string{"MIIEowIBAAKCAQEA", "BEGIN"},
			},
			{
				name:      "Unauthenticated short truncated PEM body",
				code:      codes.Unauthenticated,
				msg:       testutil.PEMBeginHeader("PRIVATE KEY") + "\nSECRET",
				forbidden: []string{"SECRET", "BEGIN"},
			},
		}

		for _, tc := range cases {
			st := status.New(tc.code, tc.msg)
			var diags diag.Diagnostics
			client.HandleGRPCError(ctx, st.Err(), &diags, "read", "namespace_vault_secret")
			if !diags.HasError() {
				t.Fatalf("%s: expected error diagnostic", tc.name)
			}
			detail := diags[0].Detail()
			for _, f := range tc.forbidden {
				if strings.Contains(detail, f) {
					t.Errorf("%s: secret material %q leaked in diagnostic detail:\n%s", tc.name, f, detail)
				}
			}
			if !strings.Contains(detail, "[REDACTED PRIVATE KEY]") {
				t.Errorf("%s: expected [REDACTED PRIVATE KEY] in detail:\n%s", tc.name, detail)
			}
			if !strings.Contains(detail, "Verify provider credentials and IAM permissions.") {
				t.Errorf("%s: expected credential verification guidance preserved in detail:\n%s", tc.name, detail)
			}
		}
	})

	t.Run("Truncated PEM in BadRequest FieldViolation.Description with short body and consecutive punctuation is redacted", func(t *testing.T) {
		t.Parallel()

		st := status.New(codes.InvalidArgument, "bad request")
		stWithDetails, err := st.WithDetails(&errdetails.BadRequest{
			FieldViolations: []*errdetails.BadRequest_FieldViolation{
				{
					Field:       "key",
					Description: testutil.PEMBeginHeader("RSA PRIVATE KEY") + "\nSECRET. Verify provider credentials and IAM permissions.",
				},
				{
					Field:       "wrapped_key",
					Description: "(" + testutil.PEMBeginHeader("RSA PRIVATE KEY") + "\nMIIEowIBAAKCAQEA); failed",
				},
			},
		})
		if err != nil {
			t.Fatalf("failed to attach BadRequest details: %v", err)
		}

		var diags diag.Diagnostics
		client.HandleGRPCError(ctx, stWithDetails.Err(), &diags, "create", "namespace_vault_secret")
		if !diags.HasError() {
			t.Fatal("expected error diagnostic")
		}
		detail := diags[0].Detail()
		for _, forbidden := range []string{"SECRET", "MIIEowIBAAKCAQEA", "BEGIN"} {
			if strings.Contains(detail, forbidden) {
				t.Errorf("secret material %q leaked in BadRequest diagnostic detail:\n%s", forbidden, detail)
			}
		}
		for _, want := range []string{
			"[REDACTED PRIVATE KEY]. Verify provider credentials and IAM permissions.",
			"([REDACTED PRIVATE KEY]); failed",
		} {
			if !strings.Contains(detail, want) {
				t.Errorf("expected %q in BadRequest diagnostic detail:\n%s", want, detail)
			}
		}
	})

	t.Run("Quoted auth headers, base64 nsct_ charset, Vault fields, and Buildkite OTel JSON echoes are redacted in HandleGRPCError", func(t *testing.T) {
		t.Parallel()

		sBearer := "quoted_bearer_" + "leak_123"
		sBasic := "dXNlcjpxdW90" + "ZWRfbGVhaw=="
		sNsct := "nsct_" + "part1+part2/" + "part3=="
		sValueWO := "vault_writeonly_" + "secret_leak"
		sNewValue := "vault_update_" + "secret_leak"
		sSecretKey := "generic_secret_" + "key_leak"
		sOTelVal := "otel_hdr_" + "plain_98765"
		sOTelStatic := "otel_static_" + "plain_54321"

		msg := fmt.Sprintf(
			`invalid payload: {"log":"authorization: Bearer \"%s\" authorization: Basic \"%s\""} token=%s value_wo="%s" new_value="%s" secret_key="%s" {"settings":{"open_telemetry_settings":{"headers":[{"name":"Authorization","value":"%s"},{"name":"X-Api-Key","value_from":{"static":"%s"}}]}}}`,
			sBearer, sBasic, sNsct, sValueWO, sNewValue, sSecretKey, sOTelVal, sOTelStatic,
		)

		var diags diag.Diagnostics
		client.HandleGRPCError(ctx, status.Error(codes.InvalidArgument, msg), &diags, "update", "namespace_buildkite_queue_settings")
		if !diags.HasError() {
			t.Fatal("expected error diagnostic")
		}
		detail := diags[0].Detail()
		for _, secret := range []string{sBearer, sBasic, sNsct, "part2/part3", sValueWO, sNewValue, sSecretKey, sOTelVal, sOTelStatic} {
			if strings.Contains(detail, secret) {
				t.Fatalf("SECURITY LEAK: %q survived HandleGRPCError:\n%s", secret, detail)
			}
		}
		for _, marker := range []string{"[REDACTED TOKEN]", "[REDACTED SECRET]", "[REDACTED PRIVATE KEY]"} {
			if !strings.Contains(detail, marker) {
				t.Fatalf("expected %q in HandleGRPCError detail:\n%s", marker, detail)
			}
		}
	})

	t.Run("Multiline protojson, prototext, and unquoted escaped containers are redacted in HandleGRPCError", func(t *testing.T) {
		t.Parallel()

		sOTelPlain := "probe_otel_secret_" + "333"
		sOTelStatic := "probe_otel_static_" + "555"
		sEgressInject := "probe_egress_inject_" + "777"
		sEgressHdr := "probe_egress_hdr_" + "888"

		queueReq := &buildkite.UpdateQueueRequest{
			QueueId: "bkq_err_probe",
			Settings: &buildkite.QueueSettings{
				OpenTelemetrySettings: &buildkite.OpenTelemetrySettings{
					OtlpEndpoint: "https://otel.example.com:4317",
					Headers: []*stdlib.HttpHeader{
						{Name: "X-Custom-Auth", Value: sOTelPlain},
						{Name: "X-Static", ValueFrom: &stdlib.ResolvableValue{Static: sOTelStatic}},
						{Name: "X-Vault-Ref", ValueFrom: &stdlib.ResolvableValue{FromSecretId: "sec_ref_keep_1"}},
					},
				},
			},
		}
		egressResp := &networkv1beta.GetEgressPolicyResponse{
			Revision: 1,
			Policy: &networkv1beta.EgressPolicy{
				Tag: "t-err",
				Spec: &networkv1beta.EgressPolicySpec{
					Rules: []*networkv1beta.EgressPolicySpec_Rule{
						{
							Op: networkv1beta.EgressPolicySpec_Rule_INJECT,
							Inject: &networkv1beta.EgressPolicySpec_InjectOpts{
								HeaderName: "X-Inj",
								Value:      sEgressInject,
								FromEndpoint: &networkv1beta.EgressPolicySpec_InjectOpts_FromEndpoint{
									Url:     "https://auth.internal.example/tok",
									Headers: []*stdlib.HttpHeader{{Name: "Authorization", Value: sEgressHdr}},
								},
							},
						},
					},
				},
			},
		}

		multiJSON, err := protojson.MarshalOptions{Multiline: true, Indent: "  "}.Marshal(queueReq)
		if err != nil {
			t.Fatalf("marshal queueReq: %v", err)
		}
		egressMultiJSON, err := protojson.MarshalOptions{Multiline: true, Indent: "  "}.Marshal(egressResp)
		if err != nil {
			t.Fatalf("marshal egressResp: %v", err)
		}

		payloads := []struct {
			name      string
			msg       string
			forbidden []string
			required  []string
		}{
			{
				name:      "multiline protojson UpdateQueueRequest",
				msg:       string(multiJSON),
				forbidden: []string{sOTelPlain, sOTelStatic},
				required:  []string{`"fromSecretId"`, `"sec_ref_keep_1"`, `"[REDACTED SECRET]"`},
			},
			{
				name:      "multiline protojson GetEgressPolicyResponse",
				msg:       string(egressMultiJSON),
				forbidden: []string{sEgressInject, sEgressHdr},
				required:  []string{`"[REDACTED SECRET]"`},
			},
			{
				name:      "multiline prototext UpdateQueueRequest",
				msg:       prototext.Format(queueReq),
				forbidden: []string{sOTelPlain, sOTelStatic},
				required:  []string{`from_secret_id`, `"sec_ref_keep_1"`, `"[REDACTED SECRET]"`},
			},
			{
				name:      "singleline prototext UpdateQueueRequest",
				msg:       queueReq.String(),
				forbidden: []string{sOTelPlain, sOTelStatic},
				required:  []string{`from_secret_id`, `"sec_ref_keep_1"`, `"[REDACTED SECRET]"`},
			},
			{
				name:      "unquoted escaped headers array with bracket in secret",
				msg:       `{"err":"headers: [{\"name\":\"X\",\"value\":\"` + sOTelPlain + `]tail\"}]","labels":[{"name":"env","value":"production"}]}`,
				forbidden: []string{sOTelPlain, "]tail"},
				required:  []string{`"value":"production"`, `[REDACTED SECRET]`},
			},
			{
				name:      "empty object before escaped header with bracket in secret",
				msg:       `{"err":"headers: [{},{\"name\":\"X\",\"value\":\"` + sOTelPlain + `]tail\"}]","labels":[{"name":"env","value":"production"}]}`,
				forbidden: []string{sOTelPlain, "]tail"},
				required:  []string{`"value":"production"`, `[REDACTED SECRET]`},
			},
			{
				name:      "double-escaped JSON headers with bracket in secret",
				msg:       `{"outer":"{\"err\":\"headers: [{\\\"name\\\":\\\"X\\\",\\\"value\\\":\\\"` + sOTelPlain + `]tail\\\"}]\"}"}`,
				forbidden: []string{sOTelPlain, "]tail"},
				required:  []string{`\\\"value\\\":\\\"[REDACTED SECRET]\\\"`},
			},
			{
				name:      "truncated multiline JSON headers array",
				msg:       "headers: [\n  {\"name\": \"X\", \"value\": \"" + sOTelPlain + "\"},\n  {\"name\": \"Y\", \"value\": \"trunc",
				forbidden: []string{sOTelPlain},
				required:  []string{`[REDACTED SECRET]`, `"value": "trunc`},
			},
			{
				name:      "truncated multiline prototext headers object",
				msg:       "headers: {\n  name: \"X\"\n  value: \"" + sOTelPlain + "\"\n",
				forbidden: []string{sOTelPlain},
				required:  []string{`[REDACTED SECRET]`},
			},
			{
				name:      "multiline JSON authorization array",
				msg:       "{\n  \"authorization\": [\n    \"Bearer short_tok\",\n    \"Basic dXNlcjpwYXNz\",\n    \"raw_opaque_tok_123\"\n  ]\n}",
				forbidden: []string{"short_tok", "dXNlcjpwYXNz", "raw_opaque_tok_123"},
				required:  []string{`"Bearer [REDACTED TOKEN]"`, `"Basic [REDACTED SECRET]"`, `"[REDACTED TOKEN]"`},
			},
			{
				name:      "unquoted authorization array",
				msg:       `authorization: ["Bearer short_tok", "Basic dXNlcjpwYXNz"]`,
				forbidden: []string{"short_tok", "dXNlcjpwYXNz"},
				required:  []string{`"Bearer [REDACTED TOKEN]"`, `"Basic [REDACTED SECRET]"`},
			},
			{
				name:      "colonless TextProto headers inject and value_from",
				msg:       "labels {\n  name: \"env\"\n  value: \"production\"\n}\nheaders {\n  name: \"X\"\n  value: \"" + sOTelPlain + "\"\n}\ninject {\n  value: \"" + sEgressInject + "\"\n}\nvalue_from {\n  static: \"" + sOTelStatic + "\"\n  from_secret_id: \"sec_ref_keep_1\"\n}",
				forbidden: []string{sOTelPlain, sEgressInject, sOTelStatic},
				required:  []string{`value: "production"`, `from_secret_id: "sec_ref_keep_1"`, `value: "[REDACTED SECRET]"`, `static: "[REDACTED SECRET]"`},
			},
			{
				name:      "literal backslash before escaped headers key in JSON log",
				msg:       `{"log":"c:\\\"headers\\\": [{\"name\":\"X\",\"value\":\"` + sOTelPlain + `]tail\"}]"}`,
				forbidden: []string{sOTelPlain, "]tail"},
				required:  []string{`\"value\":\"[REDACTED SECRET]\"`},
			},
			{
				name:      "literal backslash before single-escaped closing quote headers key",
				msg:       `c:\\\"headers\": [{\"name\":\"X\",\"value\":\"` + sOTelPlain + `]tail\"}]`,
				forbidden: []string{sOTelPlain, "]tail"},
				required:  []string{`\"value\":\"[REDACTED SECRET]\"`},
			},
			{
				name:      "gRPC metadata authorization with closing bracket inside token",
				msg:       `rpc error: metadata=map[authorization:[Bearer tok_abc]def] x-other:[1]]`,
				forbidden: []string{"tok_abc", "def"},
				required:  []string{`metadata=map[authorization:[Bearer [REDACTED TOKEN]] x-other:[1]]`},
			},
			{
				name:      "NSC_TOKEN_SPEC unclosed stops at EOL",
				msg:       "NSC_TOKEN_SPEC={\"file\":\"/tmp/x\",\"token\":\"" + "nsrt_" + "eol_secret_123\"\nsafe_key=safe_val",
				forbidden: []string{"nsrt_", "eol_secret_123"},
				required:  []string{"[REDACTED TOKEN]", "safe_key=safe_val"},
			},
		}

		for _, tc := range payloads {
			var diags diag.Diagnostics
			client.HandleGRPCError(ctx, status.Error(codes.InvalidArgument, tc.msg), &diags, "update", "namespace_buildkite_queue_settings")
			if !diags.HasError() {
				t.Fatalf("%s: expected error diagnostic", tc.name)
			}
			detail := diags[0].Detail()
			for _, f := range tc.forbidden {
				if strings.Contains(detail, f) {
					t.Fatalf("%s: SECURITY LEAK: %q survived HandleGRPCError:\n%s", tc.name, f, detail)
				}
			}
			for _, r := range tc.required {
				if !strings.Contains(detail, r) {
					t.Fatalf("%s: expected %q in HandleGRPCError detail:\n%s", tc.name, r, detail)
				}
			}
		}
	})
}
