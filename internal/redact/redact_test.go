package redact_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	buildkite "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/buildkite"
	networkv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/network/v1beta"
	stdlib "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/stdlib"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/encoding/prototext"

	"github.com/bsuv/terraform-provider-namespace/internal/redact"
)

func synthPEM(headerType, body string) string {
	return fmt.Sprintf("%s\n%s\n%s",
		"-----"+"BEGIN "+headerType+"-----",
		body,
		"-----"+"END "+headerType+"-----",
	)
}

func TestSecrets_Comprehensive(t *testing.T) {
	t.Parallel()

	sampleJWT := "ey" + "JhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." +
		"ey" + "JzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0." +
		"SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"

	cases := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "PKCS8 private key",
			input:    "TLS failure:\n" + synthPEM("PRIVATE KEY", "mock-pkcs8-key-data") + "\ndone",
			expected: "TLS failure:\n[REDACTED PRIVATE KEY]\ndone",
		},
		{
			name:     "RSA private key with CRLF",
			input:    "Key:\r\n" + "-----" + "BEGIN RSA PRIVATE KEY-----\r\nmock-rsa\r\n" + "-----" + "END RSA PRIVATE KEY-----\r\n",
			expected: "Key:\r\n[REDACTED PRIVATE KEY]\r\n",
		},
		{
			name:     "X509 certificate",
			input:    "Cert:\n" + synthPEM("CERTIFICATE", "mock-cert-data"),
			expected: "Cert:\n[REDACTED CERTIFICATE]",
		},
		{
			name:     "Authorization Bearer header",
			input:    "request failed: Authorization: Bearer secrettoken1234567890abcdef",
			expected: "request failed: Authorization: Bearer [REDACTED TOKEN]",
		},
		{
			name:     "Authorization Bearer header inside JSON string preserves closing quote",
			input:    `{"log":"authorization: Bearer secret_token_12345"}`,
			expected: `{"log":"authorization: Bearer [REDACTED TOKEN]"}`,
		},
		{
			name:     "Authorization Basic header inside JSON string preserves closing quote",
			input:    `{"log":"authorization: Basic dXNlcjpwYXNz"}`,
			expected: `{"log":"authorization: Basic [REDACTED SECRET]"}`,
		},
		{
			name:     "Authorization Basic JSON",
			input:    `{"Authorization":"Basic bXl1c2VyOm15cGFzcw=="}`,
			expected: `{"Authorization":"Basic [REDACTED SECRET]"}`,
		},
		{
			name:     "Unquoted authorization key with quoted short Bearer",
			input:    `authorization="Bearer short_tok"`,
			expected: `authorization="Bearer [REDACTED TOKEN]"`,
		},
		{
			name:     "Unquoted authorization key with quoted Basic",
			input:    `authorization="Basic dXNlcjpwYXNzd29yZF9sb25nX3NlY3JldF8xMjM0NTY3ODkwYWJjZGVm"`,
			expected: `authorization="Basic [REDACTED SECRET]"`,
		},
		{
			name:     "Unquoted authorization key with JSON-escaped quoted short Bearer",
			input:    `{"log":"authorization: \"Bearer short_tok\"","ok":1}`,
			expected: `{"log":"authorization: \"Bearer [REDACTED TOKEN]\"","ok":1}`,
		},
		{
			name:     "Unquoted authorization key with JSON-escaped quoted Basic",
			input:    `{"log":"authorization: \"Basic dXNlcjpwYXNz\"","ok":1}`,
			expected: `{"log":"authorization: \"Basic [REDACTED SECRET]\"","ok":1}`,
		},
		{
			name:     "Unquoted authorization key with non-scheme quoted prose stays untouched",
			input:    `authorization: "granted" {"log":"authorization: \"granted\"","ok":1}`,
			expected: `authorization: "granted" {"log":"authorization: \"granted\"","ok":1}`,
		},
		{
			name:     "Quoted authorization key with non-scheme value still redacted",
			input:    `{"authorization":"granted"}`,
			expected: `{"authorization":"[REDACTED TOKEN]"}`,
		},
		{
			name:     "Unquoted token before JSON escaped newline preserves next field",
			input:    `{"log":"token: my_secret_tok\nnext_field: ok","ok":1}`,
			expected: `{"log":"token: [REDACTED TOKEN]\nnext_field: ok","ok":1}`,
		},
		{
			name:     "Unquoted password before JSON escaped quote preserves valid JSON",
			input:    `{"log":"got password=my_pass\"}"}`,
			expected: `{"log":"got password=[REDACTED PASSWORD]\"}"}`,
		},
		{
			name:     "Unquoted env NSC_TOKEN before JSON escaped quote preserves valid JSON",
			input:    `{"log":"env NSC_TOKEN=my_secret_val\"}"}`,
			expected: `{"log":"env NSC_TOKEN=[REDACTED]\"}"}`,
		},
		{
			name:     "Unquoted api_key, cert, and secret before JSON escaped quotes preserve valid JSON",
			input:    `{"log":"api_key=my_key\" cert=my_cert\" secret=my_sec\"}"}`,
			expected: `{"log":"api_key=[REDACTED PRIVATE KEY]\" cert=[REDACTED CERTIFICATE]\" secret=[REDACTED SECRET]\"}"}`,
		},
		{
			name:     "Namespace tokens",
			input:    "tokens nsct_abc123 nscw_def456 nscu_ghi789 " + "nsrt_" + "revokable_1234567890" + " tok_jkl012 st_mno345 failed",
			expected: "tokens [REDACTED TOKEN] [REDACTED TOKEN] [REDACTED TOKEN] [REDACTED TOKEN] [REDACTED TOKEN] [REDACTED TOKEN] failed",
		},
		{
			name:     "JWT-bearing nsrt_ token preserves REDACTED TOKEN priority",
			input:    "revokable jwt: " + "nsrt_" + sampleJWT + " done",
			expected: "revokable jwt: [REDACTED TOKEN] done",
		},
		{
			name:     "JWT-bearing Namespace prefixes all yield REDACTED TOKEN",
			input:    "nsct_" + sampleJWT + " " + "nscw_" + sampleJWT + " " + "nscu_" + sampleJWT + " " + "nsrt_" + sampleJWT + " " + "tok_" + sampleJWT + " " + "st_" + sampleJWT,
			expected: "[REDACTED TOKEN] [REDACTED TOKEN] [REDACTED TOKEN] [REDACTED TOKEN] [REDACTED TOKEN] [REDACTED TOKEN]",
		},
		{
			name:     "Standalone 3-part JWT",
			input:    "Raw JWT rejected: " + sampleJWT + " expired",
			expected: "Raw JWT rejected: [REDACTED JWT] expired",
		},
		{
			name:     "Prefixed OIDC and Cognito JWTs",
			input:    "oidc=" + "oidc_" + sampleJWT + " cognito=" + "cognito_" + sampleJWT + " aws=" + "aws-cognito_" + sampleJWT,
			expected: "oidc=[REDACTED JWT] cognito=[REDACTED JWT] aws=[REDACTED JWT]",
		},
		{
			name:     "Prefixed JWT in structured JSON and URL query",
			input:    `{"oidc_token":"` + "oidc_" + sampleJWT + `"} url=https://example.invalid/cb?id_token=` + "cognito_" + sampleJWT + `&safe=1`,
			expected: `{"oidc_token":"[REDACTED JWT]"} url=https://example.invalid/cb?id_token=[REDACTED JWT]&safe=1`,
		},
		{
			name:     "Prefixed JWT in Authorization Bearer header",
			input:    "request failed: Authorization: Bearer " + "oidc_" + sampleJWT,
			expected: "request failed: Authorization: Bearer [REDACTED TOKEN]",
		},
		{
			name:     "JWT label with Bearer",
			input:    "JWT: Bearer " + sampleJWT,
			expected: "JWT: Bearer [REDACTED TOKEN]",
		},
		{
			name:     "Environment variables including NSC_TOKEN_SPEC and NSC_TOKEN_SPEC_FILE",
			input:    "NSC_TOKEN=nsct_secret NSC_TOKEN_SPEC=" + "nsrt_" + "spec_secret_123456" + " NSC_TOKEN_SPEC_FILE=/run/secrets/spec.json CACHE_PASSWORD=pw123 NSC_ENDPOINT=https://iam.namespaceapis.com",
			expected: "NSC_TOKEN=[REDACTED] NSC_TOKEN_SPEC=[REDACTED] NSC_TOKEN_SPEC_FILE=[REDACTED] CACHE_PASSWORD=[REDACTED] NSC_ENDPOINT=https://iam.namespaceapis.com",
		},
		{
			name:     "Quoted JSON NSC_TOKEN_SPEC env var",
			input:    `NSC_TOKEN_SPEC='{"inline":"` + "nsrt_" + "spec_json_123456" + `"}' ok=1`,
			expected: `NSC_TOKEN_SPEC=[REDACTED] ok=1`,
		},
		{
			name:     "Unquoted single-line JSON NSC_TOKEN_SPEC env var",
			input:    `NSC_TOKEN_SPEC={"file":"/run/secrets/private.json"} ok=1`,
			expected: `NSC_TOKEN_SPEC=[REDACTED] ok=1`,
		},
		{
			name:     "Unquoted nested JSON NSC_TOKEN_SPEC env var",
			input:    `NSC_TOKEN_SPEC={"auth":{"file":"/run/secrets/private.json"}} ok=1`,
			expected: `NSC_TOKEN_SPEC=[REDACTED] ok=1`,
		},
		{
			name:     "Colon-delimited JSON NSC_TOKEN_SPEC and NSC_TOKEN_SPEC_FILE",
			input:    `{"NSC_TOKEN_SPEC_FILE":"/run/secrets/spec.json","NSC_TOKEN_SPEC":"` + "nsrt_" + `secret_123456"}`,
			expected: `{"NSC_TOKEN_SPEC_FILE":"[REDACTED TOKEN]","NSC_TOKEN_SPEC":"[REDACTED TOKEN]"}`,
		},
		{
			name:     "Colon-delimited JSON object NSC_TOKEN_SPEC",
			input:    `{"NSC_TOKEN_SPEC":{"file":"/run/secrets/colon_obj_secret.json"}}`,
			expected: `{"NSC_TOKEN_SPEC":"[REDACTED TOKEN]"}`,
		},
		{
			name:     "Colon-delimited JSON object token_spec with escaped quotes and backslashes",
			input:    `{"NSC_TOKEN_SPEC":{"payload":"a\"b}c\\","nested":{"k":"v\\\\\"}"}},"ok":1}`,
			expected: `{"NSC_TOKEN_SPEC":"[REDACTED TOKEN]","ok":1}`,
		},
		{
			name:     "Escaped JSON-in-JSON object NSC_TOKEN_SPEC",
			input:    `{"outer":"{\"NSC_TOKEN_SPEC\":{\"file\":\"/run/secrets/in_json.json\"}}"}`,
			expected: `{"outer":"{\"NSC_TOKEN_SPEC\":\"[REDACTED TOKEN]\"}"}`,
		},
		{
			name:     "Equals-delimited JSON-escaped NSC_TOKEN_SPEC inside JSON log string",
			input:    `{"log":"env NSC_TOKEN_SPEC={\"a\":\"x}y\",\"file\":\"/run/secrets/in_log.json\"} failed"}`,
			expected: `{"log":"env NSC_TOKEN_SPEC=[REDACTED] failed"}`,
		},
		{
			name:     "Two-level JSON-escaped equals-delimited NSC_TOKEN_SPEC inside nested JSON log",
			input:    `{"outer":"{\"log\":\"env NSC_TOKEN_SPEC={\\\"a\\\":\\\"x}y\\\",\\\"file\\\":\\\"/run/secrets/in_log2.json\\\"} failed\"}"}`,
			expected: `{"outer":"{\"log\":\"env NSC_TOKEN_SPEC=[REDACTED] failed\"}"}`,
		},
		{
			name:     "JSON-escaped equals-delimited NSC_TOKEN_SPEC with escaped newline after brace",
			input:    `{"log":"env NSC_TOKEN_SPEC={\n  \"a\":\"x}y\",\n  \"file\":\"/run/secrets/multiline_in_log.json\"\n} failed"}`,
			expected: `{"log":"env NSC_TOKEN_SPEC=[REDACTED] failed"}`,
		},
		{
			name:     "JSON-escaped equals-delimited NSC_TOKEN_SPEC with escaped tab after brace",
			input:    `{"log":"env NSC_TOKEN_SPEC={\t\"a\":\"x}y\",\"file\":\"/run/secrets/tab_in_log.json\"} failed"}`,
			expected: `{"log":"env NSC_TOKEN_SPEC=[REDACTED] failed"}`,
		},
		{
			name:     "JSON-escaped equals-delimited NSC_TOKEN_SPEC with escaped carriage return after brace",
			input:    `{"log":"env NSC_TOKEN_SPEC={\r  \"a\":\"x}y\",\r  \"file\":\"/run/secrets/cr_in_log.json\"\r} failed"}`,
			expected: `{"log":"env NSC_TOKEN_SPEC=[REDACTED] failed"}`,
		},
		{
			name:     "Two-level JSON-escaped equals-delimited NSC_TOKEN_SPEC with escaped newline after brace",
			input:    `{"outer":"{\"log\":\"env NSC_TOKEN_SPEC={\\n  \\\"a\\\":\\\"x}y\\\",\\n  \\\"file\\\":\\\"/run/secrets/multiline_in_log2.json\\\"\\n} failed\"}"}`,
			expected: `{"outer":"{\"log\":\"env NSC_TOKEN_SPEC=[REDACTED] failed\"}"}`,
		},
		{
			name:     "Unclosed equals-delimited JSON-escaped NSC_TOKEN_SPEC inside JSON log string falls back safely",
			input:    `{"log":"env NSC_TOKEN_SPEC={\"a\":\"1\",\"tok\":\"` + "nsrt_" + `unclosed_in_log_123\"","ok":1}`,
			expected: `{"log":"env NSC_TOKEN_SPEC={\"a\":\"1\",\"tok\":\"[REDACTED TOKEN]\"","ok":1}`,
		},
		{
			name:     "Two-level nested unquoted JSON NSC_TOKEN_SPEC env var with sibling fields",
			input:    `NSC_TOKEN_SPEC={"auth":{"nested":{"file":"/run/secrets/deep_1.json"}},"path":"/run/secrets/deep_2.json"} ok=1`,
			expected: `NSC_TOKEN_SPEC=[REDACTED] ok=1`,
		},
		{
			name:     "Unbalanced unclosed JSON object NSC_TOKEN_SPEC falls back safely",
			input:    "NSC_TOKEN_SPEC={\"file\":\"/run/secrets/unclosed\",\"token\":\"" + "nsrt_" + "fallback_tok_123\"\nsafe=1",
			expected: "NSC_TOKEN_SPEC={\"file\":\"/run/secrets/unclosed\",\"token\":\"[REDACTED TOKEN]\"\nsafe=1",
		},
		{
			name:     "PASSPHRASE and other env keys 2-pass idempotency",
			input:    "PASSPHRASE=my_secret_123 TOKEN=tok_val_1 SECRET=sec_val_2 PASSWORD=pw_val_3 API_KEY=ak_val_4 NSC_TOKEN=nsct_val_5 CACHE_PASSWORD=cpw_val_6 GPG_PRIVATE_KEY=gpg_val_7 TF_VAR_nsc_secret=tf_val_8",
			expected: "PASSPHRASE=[REDACTED PASSWORD] TOKEN=[REDACTED TOKEN] SECRET=[REDACTED SECRET] PASSWORD=[REDACTED PASSWORD] API_KEY=[REDACTED PRIVATE KEY] NSC_TOKEN=[REDACTED] CACHE_PASSWORD=[REDACTED] GPG_PRIVATE_KEY=[REDACTED] TF_VAR_nsc_secret=[REDACTED]",
		},
		{
			name:     "Already redacted markers and token-prefixed passwords are not split",
			input:    "PASSPHRASE=[REDACTED PASSWORD] NSC_TOKEN=[REDACTED TOKEN] (token: st_1234567890abcdef) failed password=" + "nsct_" + "pw_123 api_key=" + "nsct_" + "ak_456",
			expected: "PASSPHRASE=[REDACTED PASSWORD] NSC_TOKEN=[REDACTED TOKEN] (token: [REDACTED TOKEN]) failed password=[REDACTED PASSWORD] api_key=[REDACTED PRIVATE KEY]",
		},
		{
			name:     "Padded base64url JWTs (bare, prefixed, and nsrt_)",
			input:    "bare=" + "ey" + "JhbGciOiJIUzI1NiJ9" + "." + "ey" + "JzdWIiOiIxMjMifQ==" + "." + "c2ln==" + " oidc=" + "oidc_" + "ey" + "JhbGciOiJIUzI1NiJ9" + "." + "ey" + "JzdWIiOiIxMjMifQ==" + "." + "c2ln==" + " nsrt=" + "nsrt_" + "ey" + "JhbGciOiJIUzI1NiJ9" + "." + "ey" + "JzdWIiOiIxMjMifQ==" + "." + "c2ln==",
			expected: "bare=[REDACTED JWT] oidc=[REDACTED JWT] nsrt=[REDACTED TOKEN]",
		},
		{
			name:     "Opaque structured fields",
			input:    `{"bearerToken":"opaque1","client_secret":"opaque2","password":"opaque3","privateKeyPem":"opaque4","cert":"opaque5"}`,
			expected: `{"bearerToken":"[REDACTED TOKEN]","client_secret":"[REDACTED SECRET]","password":"[REDACTED PASSWORD]","privateKeyPem":"[REDACTED PRIVATE KEY]","cert":"[REDACTED CERTIFICATE]"}`,
		},
		{
			name:     "Query token and password preserve unrelated query params",
			input:    "url=https://example.invalid/auth?token=opaque_query_tok&password=pw123&safe=1",
			expected: "url=https://example.invalid/auth?token=[REDACTED TOKEN]&password=[REDACTED PASSWORD]&safe=1",
		},
		{
			name:     "Normal resource names untouched",
			input:    "runner_profile_linux_x86_64 and tenant_group_engineering",
			expected: "runner_profile_linux_x86_64 and tenant_group_engineering",
		},
		{
			name:     "NSC_OIDC_TOKEN raw, quoted, and JWT forms redacted while NSC_TENANT_ID and tenant_id untouched",
			input:    `NSC_OIDC_TOKEN=raw_opaque_val NSC_OIDC_TOKEN="quoted_val" NSC_OIDC_TOKEN=` + sampleJWT + ` NSC_TENANT_ID=t_12345 {"tenant_id":"t_12345"}`,
			expected: `NSC_OIDC_TOKEN=[REDACTED] NSC_OIDC_TOKEN=[REDACTED] NSC_OIDC_TOKEN=[REDACTED] NSC_TENANT_ID=t_12345 {"tenant_id":"t_12345"}`,
		},
		{
			name:     "JSON and KV NSC_OIDC_TOKEN and oidc_token redacted",
			input:    `{"NSC_OIDC_TOKEN":"opaque_val","oidc_token":"opaque_val2","tenant_id":"t_12345"} oidc_token=opaque_val3`,
			expected: `{"NSC_OIDC_TOKEN":"[REDACTED TOKEN]","oidc_token":"[REDACTED TOKEN]","tenant_id":"t_12345"} oidc_token=[REDACTED TOKEN]`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			actual := redact.Secrets(tc.input)
			if actual != tc.expected {
				t.Errorf("Secrets mismatch\nInput:    %q\nExpected: %q\nActual:   %q", tc.input, tc.expected, actual)
			}
			// Verify idempotency on second pass
			if second := redact.Secrets(actual); second != actual {
				t.Errorf("Secrets is not idempotent\nFirst:  %q\nSecond: %q", actual, second)
			}
		})
	}
}

func TestSecrets_Concurrency(t *testing.T) {
	t.Parallel()

	sampleJWT := "ey" + "JhbGciOiJIUzI1NiJ9." + "ey" + "JzdWIiOiIxMjMifQ." + "c2lnbmF0dXJl"
	inputs := []string{
		"key: " + synthPEM("EC PRIVATE KEY", "ec-body"),
		"bearer " + "nsct_" + "live_secret_123456",
		"revokable " + "nsrt_" + "revokable_secret_123456",
		"prefixed " + "oidc_" + sampleJWT,
		"jwt " + sampleJWT,
		`{"password":"secret-password"}`,
		"benign status message",
	}

	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				in := inputs[(id+j)%len(inputs)]
				out := redact.Secrets(in)
				if strings.Contains(out, "nsct_") || strings.Contains(out, "nsrt_") || strings.Contains(out, "oidc_") || strings.Contains(out, "secret-password") || strings.Contains(out, "BEGIN") || strings.Contains(out, "eyJ") {
					t.Errorf("unredacted secret in worker %d iter %d: %q", id, j, out)
				}
			}
		}(i)
	}
	wg.Wait()
}

func TestSecrets_TruncatedPEM_MetadataHeaders_AuthArrays_And_EscapedQuotes(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "Truncated private key with literal newlines preserves following key=val",
			input:    "err=" + "-----" + "BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nMIIEowIBAAKCAQEA\nNSC_ENDPOINT=https://global.namespaceapis.com",
			expected: "err=[REDACTED PRIVATE KEY]\nNSC_ENDPOINT=https://global.namespaceapis.com",
		},
		{
			name:     "Truncated certificate with escaped newlines in JSON preserves closing JSON",
			input:    `{"cert_err":"` + "-----" + `BEGIN CERTIFICATE-----\nMIIDXTCCAkWgAwIBAgIJ\nVersion: 1","ok":true}`,
			expected: `{"cert_err":"[REDACTED CERTIFICATE]","ok":true}`,
		},
		{
			name:     "Truncated private key followed by sentence suffix on same line redacts PEM body and preserves suffix",
			input:    "Namespace API returned PermissionDenied: -----" + "BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA. Verify provider credentials and IAM permissions.",
			expected: "Namespace API returned PermissionDenied: [REDACTED PRIVATE KEY]. Verify provider credentials and IAM permissions.",
		},
		{
			name:     "Truncated padded certificate followed by sentence suffix preserves suffix",
			input:    "-----" + "BEGIN CERTIFICATE-----\nMIIDXTCCAkWgAwIBAgIJ==. Verify provider credentials and IAM permissions.",
			expected: "[REDACTED CERTIFICATE]. Verify provider credentials and IAM permissions.",
		},
		{
			name:     "Truncated EC private key followed by numbered list preserves numbered line",
			input:    "-----" + "BEGIN EC PRIVATE KEY-----\nMHcCAQEEIPSecretBody\n1. Check permissions.",
			expected: "[REDACTED PRIVATE KEY]\n1. Check permissions.",
		},
		{
			name:     "gRPC metadata authorization headers Bearer and Basic",
			input:    "rpc error: metadata=map[authorization:[Bearer " + "nsct_" + "md_secret_12345] x-other:[1]] basic=map[authorization:[Basic dXNlcjpwYXNz]] already=map[authorization:[[REDACTED TOKEN]]]",
			expected: "rpc error: metadata=map[authorization:[Bearer [REDACTED TOKEN]] x-other:[1]] basic=map[authorization:[Basic [REDACTED SECRET]]] already=map[authorization:[[REDACTED TOKEN]]]",
		},
		{
			name:     "JSON authorization arrays raw and escaped",
			input:    `{"authorization":["Bearer ` + "nsct_" + `arr_secret_1","Basic dXNlcjpwYXNz"]} {"outer":"{\"authorization\":[\"Bearer ` + "nsrt_" + `nested_arr_2\"]}"}`,
			expected: `{"authorization":["Bearer [REDACTED TOKEN]","Basic [REDACTED SECRET]"]} {"outer":"{\"authorization\":[\"Bearer [REDACTED TOKEN]\"]}"}`,
		},
		{
			name:     "Nested escaped quotes inside quoted token and outer quote boundary",
			input:    `{"token":"abc\"def\\\"ghi","safe":"ok"} {"wrap":"{\"token\":\"inner_secret` + `","outer":"keep"}`,
			expected: `{"token":"[REDACTED TOKEN]","safe":"ok"} {"wrap":"{\"token\":\"[REDACTED TOKEN]","outer":"keep"}`,
		},
		{
			name:     "Unterminated quoted token terminated by newline falls back safely",
			input:    "token=\"unterminated_line\nsafe=1",
			expected: "token=\"unterminated_line\nsafe=1",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := redact.Secrets(tc.input)
			if got != tc.expected {
				t.Errorf("Secrets mismatch\nInput:    %q\nExpected: %q\nActual:   %q", tc.input, tc.expected, got)
			}
		})
	}
}

func TestCredentialUsernames(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "JSON quoted username",
			input:    `{"username":"cache_user_123","url":"https://cache.namespaceapis.com"}`,
			expected: `{"username":"[REDACTED SECRET]","url":"https://cache.namespaceapis.com"}`,
		},
		{
			name:     "Escaped JSON-in-JSON username",
			input:    `{"body":"{\"username\":\"nested_cache_user\"}"}`,
			expected: `{"body":"{\"username\":\"[REDACTED SECRET]\"}"}`,
		},
		{
			name:     "Unquoted username assignment",
			input:    "cache response username=plain_user_456 status=ok",
			expected: "cache response username=[REDACTED SECRET] status=ok",
		},
		{
			name:     "Unquoted username before JSON escaped quote preserves valid JSON",
			input:    `{"log":"username=u\"}"}`,
			expected: `{"log":"username=[REDACTED SECRET]\"}"}`,
		},
		{
			name:     "Normal text without username untouched",
			input:    "runner_profile_linux_x86_64",
			expected: "runner_profile_linux_x86_64",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := redact.CredentialUsernames(tc.input)
			if got != tc.expected {
				t.Errorf("CredentialUsernames(%q) = %q, want %q", tc.input, got, tc.expected)
			}
			if strings.HasPrefix(tc.input, "{") && !json.Valid([]byte(got)) {
				t.Errorf("CredentialUsernames(%q) produced invalid JSON: %q", tc.input, got)
			}
			if second := redact.CredentialUsernames(got); second != got {
				t.Errorf("CredentialUsernames is not idempotent\nFirst:  %q\nSecond: %q", got, second)
			}
		})
	}
}

func TestSecrets_JSONValidity_OnEscapeBoundaries(t *testing.T) {
	t.Parallel()

	jsonInputs := []string{
		`{"log":"authorization: \"Bearer short_tok\"","ok":1}`,
		`{"log":"authorization: \"Basic dXNlcjpwYXNz\"","ok":1}`,
		`{"log":"authorization: \"granted\"","ok":1}`,
		`{"log":"token: my_secret_tok\nnext_field: ok","ok":1}`,
		`{"log":"got password=my_pass\"}"}`,
		`{"log":"env NSC_TOKEN=my_secret_val\"}"}`,
		`{"log":"api_key=my_key\" cert=my_cert\" secret=my_sec\"}"}`,
		`{"log":"got password=\"my_pass\"}"}`,
	}

	for _, input := range jsonInputs {
		got := redact.Secrets(input)
		if !json.Valid([]byte(got)) {
			t.Fatalf("redact.Secrets(%q) produced invalid JSON: %q", input, got)
		}
		if second := redact.Secrets(got); second != got {
			t.Fatalf("redact.Secrets(%q) is not 2-pass idempotent:\nfirst:  %q\nsecond: %q", input, got, second)
		}
	}
}

func TestSecrets_JSONEscapePrefixedSecrets_And_Boundaries(t *testing.T) {
	t.Parallel()

	sampleJWT := "ey" + "JhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." +
		"ey" + "JzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0." +
		"SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"

	cases := []struct {
		name     string
		input    string
		expected string
		isJSON   bool
	}{
		{
			name:     "nsrt_ after JSON newline escape",
			input:    `{"log":"line1\n` + "nsrt_" + `live_secret_1234567890"}`,
			expected: `{"log":"line1\n[REDACTED TOKEN]"}`,
			isJSON:   true,
		},
		{
			name:     "nsct_ after JSON newline escape",
			input:    `{"log":"line1\n` + "nsct_" + `live_secret_123456"}`,
			expected: `{"log":"line1\n[REDACTED TOKEN]"}`,
			isJSON:   true,
		},
		{
			name:     "bare JWT after JSON tab escape",
			input:    `{"log":"jwt:\t` + sampleJWT + `"}`,
			expected: `{"log":"jwt:\t[REDACTED JWT]"}`,
			isJSON:   true,
		},
		{
			name:     "prefixed OIDC JWT after JSON newline escape preserves backslash-n and valid JSON",
			input:    `{"log":"jwt:\n` + "oidc_" + sampleJWT + `"}`,
			expected: `{"log":"jwt:\n[REDACTED JWT]"}`,
			isJSON:   true,
		},
		{
			name:     "NSC_TOKEN_SPEC_FILE after JSON newline escape",
			input:    `{"log":"env:\nNSC_TOKEN_SPEC_FILE=/run/secrets/private_spec.json"}`,
			expected: `{"log":"env:\nNSC_TOKEN_SPEC_FILE=[REDACTED]"}`,
			isJSON:   true,
		},
		{
			name:     "NSC_TOKEN after JSON newline escape",
			input:    `{"log":"env:\nNSC_TOKEN=opaque_secret_value"}`,
			expected: `{"log":"env:\nNSC_TOKEN=[REDACTED]"}`,
			isJSON:   true,
		},
		{
			name:     "NSC_TOKEN_SPEC object after JSON newline escape",
			input:    `{"log":"env:\nNSC_TOKEN_SPEC={\"file\":\"/run/secrets/obj1.json\"}"}`,
			expected: `{"log":"env:\nNSC_TOKEN_SPEC=[REDACTED]"}`,
			isJSON:   true,
		},
		{
			name:     "NSC_TOKEN object after JSON newline escape",
			input:    `{"log":"env:\nNSC_TOKEN={\"file\":\"/run/secrets/obj2.json\"}"}`,
			expected: `{"log":"env:\nNSC_TOKEN=[REDACTED]"}`,
			isJSON:   true,
		},
		{
			name:     "authorization Bearer after JSON newline escape",
			input:    `{"log":"hdr:\nauthorization: Bearer short_tok"}`,
			expected: `{"log":"hdr:\nauthorization: Bearer [REDACTED TOKEN]"}`,
			isJSON:   true,
		},
		{
			name:     "authorization Basic after JSON newline escape",
			input:    `{"log":"hdr:\nauthorization: Basic dXNlcjpwYXNz"}`,
			expected: `{"log":"hdr:\nauthorization: Basic [REDACTED SECRET]"}`,
			isJSON:   true,
		},
		{
			name:     "quoted authorization Bearer after JSON newline escape",
			input:    `{"log":"hdr:\nauthorization=\"Bearer short_tok\""}`,
			expected: `{"log":"hdr:\nauthorization=\"Bearer [REDACTED TOKEN]\""}`,
			isJSON:   true,
		},
		{
			name:     "password after JSON newline escape",
			input:    `{"log":"err:\npassword=my_secret_pass"}`,
			expected: `{"log":"err:\npassword=[REDACTED PASSWORD]"}`,
			isJSON:   true,
		},
		{
			name:     "quoted password after JSON newline escape",
			input:    `{"log":"err:\npassword=\"quoted_secret\""}`,
			expected: `{"log":"err:\npassword=\"[REDACTED PASSWORD]\""}`,
			isJSON:   true,
		},
		{
			name:     "secret after JSON tab escape",
			input:    `{"log":"err:\tsecret=my_secret_val"}`,
			expected: `{"log":"err:\tsecret=[REDACTED SECRET]"}`,
			isJSON:   true,
		},
		{
			name:     "standalone bearer after JSON newline escape",
			input:    `{"log":"hdr:\nbearer 1234567890abcdefghij"}`,
			expected: `{"log":"hdr:\nbearer [REDACTED TOKEN]"}`,
			isJSON:   true,
		},
		{
			name:     "nsrt_ after carriage return escape",
			input:    `{"log":"a\r` + "nsrt_" + `cr_secret_123456"}`,
			expected: `{"log":"a\r[REDACTED TOKEN]"}`,
			isJSON:   true,
		},
		{
			name:     "prefixed JWT after backspace escape",
			input:    `{"log":"a\b` + "oidc_" + sampleJWT + `"}`,
			expected: `{"log":"a\b[REDACTED JWT]"}`,
			isJSON:   true,
		},
		{
			name:     "password after formfeed escape",
			input:    `{"log":"a\fpassword=ff_secret_val"}`,
			expected: `{"log":"a\fpassword=[REDACTED PASSWORD]"}`,
			isJSON:   true,
		},
		{
			name:     "prefixed JWT after unicode newline escape u000a",
			input:    `{"log":"a\u000a` + "oidc_" + sampleJWT + `"}`,
			expected: `{"log":"a\u000a[REDACTED JWT]"}`,
			isJSON:   true,
		},
		{
			name:     "query password after unicode ampersand escape u0026 preserves safe param",
			input:    `{"log":"https://example.invalid/?a=1\u0026password=u26_secret\u0026safe=1"}`,
			expected: `{"log":"https://example.invalid/?a=1\u0026password=[REDACTED PASSWORD]\u0026safe=1"}`,
			isJSON:   true,
		},
		{
			name:     "metadata map auth header and key/cert/token fields after newline escape",
			input:    `{"log":"rpc:\nmap[authorization:[Bearer short_tok]]\napi_key=my_api_key\ncert=my_cert\ntoken=my_tok"}`,
			expected: `{"log":"rpc:\nmap[authorization:[Bearer [REDACTED TOKEN]]]\napi_key=[REDACTED PRIVATE KEY]\ncert=[REDACTED CERTIFICATE]\ntoken=[REDACTED TOKEN]"}`,
			isJSON:   true,
		},
		{
			name:     "odd triple backslash newline escape acts as boundary",
			input:    `{"log":"esc:\\\npassword=secret_val"}`,
			expected: `{"log":"esc:\\\npassword=[REDACTED PASSWORD]"}`,
			isJSON:   true,
		},
		{
			name:     "even double backslash n does not split literal npassword or nNSC_TOKEN or nnsrt_ or nauthorization",
			input:    `{"log":"literal:\\npassword=keep1 \\nNSC_TOKEN=keep2 \\n` + "nsrt_" + `keep3_123456 \\nauthorization: Bearer short_tok","my_token":"safe"}`,
			expected: `{"log":"literal:\\npassword=keep1 \\nNSC_TOKEN=keep2 \\n` + "nsrt_" + `keep3_123456 \\nauthorization: Bearer short_tok","my_token":"safe"}`,
			isJSON:   true,
		},
		{
			name:     "even double backslash before noidc_eyJ redacts literal noidc_eyJ while preserving valid JSON",
			input:    `{"log":"literal:\\` + "noidc_" + sampleJWT + `"}`,
			expected: `{"log":"literal:\\[REDACTED JWT]"}`,
			isJSON:   true,
		},
		{
			name:     "URL query string token and password preserve trailing ampersand safe parameter",
			input:    "url=https://example.invalid/auth?token=tok123&password=pw123&safe=1",
			expected: "url=https://example.invalid/auth?token=[REDACTED TOKEN]&password=[REDACTED PASSWORD]&safe=1",
		},
		{
			name:     "lowercase u003b before nsrt_ token acts as boundary",
			input:    `{"msg":"a\u003b` + "nsrt_" + `semi_secret_123456"}`,
			expected: `{"msg":"a\u003b[REDACTED TOKEN]"}`,
			isJSON:   true,
		},
		{
			name:     "lowercase u002f before prefixed oidc JWT acts as boundary",
			input:    `{"msg":"a\u002f` + "oidc_" + sampleJWT + `"}`,
			expected: `{"msg":"a\u002f[REDACTED JWT]"}`,
			isJSON:   true,
		},
		{
			name:     "lowercase u003f before password= acts as boundary",
			input:    `{"msg":"a\u003fpassword=u3f_pw_123"}`,
			expected: `{"msg":"a\u003fpassword=[REDACTED PASSWORD]"}`,
			isJSON:   true,
		},
		{
			name:     "lowercase u003b before secret= acts as boundary",
			input:    `{"msg":"a\u003bsecret=u3b_sec_123"}`,
			expected: `{"msg":"a\u003bsecret=[REDACTED SECRET]"}`,
			isJSON:   true,
		},
		{
			name:     "lowercase u003d and u002b before NSC_TOKEN= and authorization Bearer act as boundaries",
			input:    `{"msg":"a\u003dNSC_TOKEN=u3d_tok_123\u002bauthorization: Bearer short_u2b_tok"}`,
			expected: `{"msg":"a\u003dNSC_TOKEN=[REDACTED]\u002bauthorization: Bearer [REDACTED TOKEN]"}`,
			isJSON:   true,
		},
		{
			name:     "even double backslash u003b preserves literal non-escape boundary",
			input:    `{"msg":"literal:\\u003bpassword=keep_literal"}`,
			expected: `{"msg":"literal:\\u003bpassword=keep_literal"}`,
			isJSON:   true,
		},
		{
			name:     "non-boundary word hex escapes u0062 and u0066 preserve literal word prefix",
			input:    `{"msg":"a\u0062password=keep_bpass \u0066password=keep_fpass"}`,
			expected: `{"msg":"a\u0062password=keep_bpass \u0066password=keep_fpass"}`,
			isJSON:   true,
		},
		{
			name:     "URL query string passphrase and password stop at ampersand and preserve bar=2",
			input:    "https://example.invalid/cb?foo=1&passphrase=pp_999&password=pw_888&bar=2",
			expected: "https://example.invalid/cb?foo=1&passphrase=[REDACTED PASSWORD]&password=[REDACTED PASSWORD]&bar=2",
		},
		{
			name:     "JSON-wrapped URL query passphrase and password preserve trailing bar=2 and valid JSON",
			input:    `{"cb":"https://example.invalid/cb?foo=1&passphrase=pp_999&password=pw_888&bar=2"}`,
			expected: `{"cb":"https://example.invalid/cb?foo=1&passphrase=[REDACTED PASSWORD]&password=[REDACTED PASSWORD]&bar=2"}`,
			isJSON:   true,
		},
		{
			name:     "NSC_OIDC_TOKEN after JSON newline escape preserves valid JSON",
			input:    `{"log":"env:\nNSC_OIDC_TOKEN=opaque_secret"}`,
			expected: `{"log":"env:\nNSC_OIDC_TOKEN=[REDACTED]"}`,
			isJSON:   true,
		},
		{
			name:     "Unquoted env NSC_OIDC_TOKEN before JSON escaped quote preserves valid JSON",
			input:    `{"log":"env NSC_OIDC_TOKEN=my_secret\"}"}`,
			expected: `{"log":"env NSC_OIDC_TOKEN=[REDACTED]\"}"}`,
			isJSON:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := redact.Secrets(tc.input)
			if got != tc.expected {
				t.Fatalf("Secrets mismatch\nInput:    %q\nExpected: %q\nActual:   %q", tc.input, tc.expected, got)
			}
			if tc.isJSON && !json.Valid([]byte(got)) {
				t.Fatalf("Secrets produced invalid JSON: %q", got)
			}
			if second := redact.Secrets(got); second != got {
				t.Fatalf("Secrets is not 2-pass idempotent:\nfirst:  %q\nsecond: %q", got, second)
			}
		})
	}

	t.Run("CredentialUsernames after JSON escape and boundary preservation", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			input    string
			expected string
		}{
			{`{"log":"line1\nusername=plain_user_456"}`, `{"log":"line1\nusername=[REDACTED SECRET]"}`},
			{`{"log":"line1\nusername=\"quoted_user_456\""}`, `{"log":"line1\nusername=\"[REDACTED SECRET]\""}`},
			{`{"log":"line1\\nusername=keep_literal"}`, `{"log":"line1\\nusername=keep_literal"}`},
		} {
			got := redact.CredentialUsernames(tc.input)
			if got != tc.expected {
				t.Fatalf("CredentialUsernames(%q) = %q, want %q", tc.input, got, tc.expected)
			}
			if !json.Valid([]byte(got)) {
				t.Fatalf("CredentialUsernames produced invalid JSON: %q", got)
			}
			if second := redact.CredentialUsernames(got); second != got {
				t.Fatalf("CredentialUsernames not idempotent: %q vs %q", got, second)
			}
		}
	})
}

func TestSecrets_TruncatedPEM_ShortBodies_ConsecutivePunct_And_Invariants(t *testing.T) {
	t.Parallel()

	pemBegin := func(headerType string) string {
		return "-----" + "BEGIN " + headerType + "-----"
	}

	cases := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "Short SECRET with period and Verify suffix (RSA PRIVATE KEY)",
			input:    pemBegin("RSA PRIVATE KEY") + "\nSECRET. Verify provider credentials and IAM permissions.",
			expected: "[REDACTED PRIVATE KEY]. Verify provider credentials and IAM permissions.",
		},
		{
			name:     "Short SECRET with semicolon suffix (EC PRIVATE KEY)",
			input:    pemBegin("EC PRIVATE KEY") + "\nSECRET; retry",
			expected: "[REDACTED PRIVATE KEY]; retry",
		},
		{
			name:     "Short SECRET wrapped in parentheses (OPENSSH PRIVATE KEY)",
			input:    "(" + pemBegin("OPENSSH PRIVATE KEY") + "\nSECRET)",
			expected: "([REDACTED PRIVATE KEY])",
		},
		{
			name:     "Short SECRET with ellipsis suffix (PRIVATE KEY)",
			input:    pemBegin("PRIVATE KEY") + "\nSECRET...",
			expected: "[REDACTED PRIVATE KEY]...",
		},
		{
			name:     "Short SECRET with period and Verify suffix (CERTIFICATE)",
			input:    pemBegin("CERTIFICATE") + "\nSECRET. Verify provider credentials and IAM permissions.",
			expected: "[REDACTED CERTIFICATE]. Verify provider credentials and IAM permissions.",
		},
		{
			name:     "Short SECRET with CRLF and leading indentation",
			input:    pemBegin("RSA PRIVATE KEY") + "\r\n  SECRET. Verify provider credentials and IAM permissions.",
			expected: "[REDACTED PRIVATE KEY]. Verify provider credentials and IAM permissions.",
		},
		{
			name:     "Very short padded and 3-char truncated bodies",
			input:    pemBegin("PRIVATE KEY") + "\nab==. Verify\n" + pemBegin("OPENSSH PRIVATE KEY") + "\nb3B...",
			expected: "[REDACTED PRIVATE KEY]. Verify\n[REDACTED PRIVATE KEY]...",
		},
		{
			name:     "False-positive resistance: single-digit numbered list item after PEM body",
			input:    pemBegin("EC PRIVATE KEY") + "\nMHcCAQEEIPSecretBody\n1. Check permissions.",
			expected: "[REDACTED PRIVATE KEY]\n1. Check permissions.",
		},
		{
			name:     "False-positive resistance: multi-digit numbered list items after PEM body",
			input:    pemBegin("EC PRIVATE KEY") + "\nMHcCAQEEIPSecretBody\n10. Check permissions.\n2) Retry.",
			expected: "[REDACTED PRIVATE KEY]\n10. Check permissions.\n2) Retry.",
		},
		{
			name:     "False-positive resistance: KEY=value env assignment after PEM body",
			input:    pemBegin("RSA PRIVATE KEY") + "\nMIIEowIBAAKCAQEA\nNSC_ENDPOINT=https://global.namespaceapis.com",
			expected: "[REDACTED PRIVATE KEY]\nNSC_ENDPOINT=https://global.namespaceapis.com",
		},
		{
			name:     "False-positive resistance: multi-line prose after PEM body",
			input:    pemBegin("RSA PRIVATE KEY") + "\nMIIEowIBAAKCAQEA\nVerify provider credentials and IAM permissions.\nPlease retry.",
			expected: "[REDACTED PRIVATE KEY]\nVerify provider credentials and IAM permissions.\nPlease retry.",
		},
	}

	pemHeaders := []struct {
		headerType string
		marker     string
	}{
		{"RSA PRIVATE KEY", "[REDACTED PRIVATE KEY]"},
		{"EC PRIVATE KEY", "[REDACTED PRIVATE KEY]"},
		{"OPENSSH PRIVATE KEY", "[REDACTED PRIVATE KEY]"},
		{"PRIVATE KEY", "[REDACTED PRIVATE KEY]"},
		{"CERTIFICATE", "[REDACTED CERTIFICATE]"},
	}

	for _, h := range pemHeaders {
		cases = append(cases,
			struct {
				name     string
				input    string
				expected string
			}{
				name:     fmt.Sprintf("Consecutive punctuation ); after %s", h.headerType),
				input:    "(" + pemBegin(h.headerType) + "\nMIIEowIBAAKCAQEA); failed",
				expected: "(" + h.marker + "); failed",
			},
			struct {
				name     string
				input    string
				expected string
			}{
				name:     fmt.Sprintf("Consecutive punctuation ). after %s", h.headerType),
				input:    "(" + pemBegin(h.headerType) + "\nMIIEowIBAAKCAQEA). Verify provider credentials and IAM permissions.",
				expected: "(" + h.marker + "). Verify provider credentials and IAM permissions.",
			},
			struct {
				name     string
				input    string
				expected string
			}{
				name:     fmt.Sprintf("Consecutive punctuation ], with short body after %s", h.headerType),
				input:    "[" + pemBegin(h.headerType) + "\nSECRET], retry",
				expected: "[" + h.marker + "], retry",
			},
		)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := redact.Secrets(tc.input)
			if got != tc.expected {
				t.Fatalf("Secrets mismatch\nInput:    %q\nExpected: %q\nActual:   %q", tc.input, tc.expected, got)
			}
			if second := redact.Secrets(got); second != got {
				t.Fatalf("Secrets is not 2-pass idempotent:\nfirst:  %q\nsecond: %q", got, second)
			}
		})
	}
}

func TestSecrets_QuotedAuthHeadersAndTokenCharsetAndVaultFields(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		input     string
		forbidden []string
		required  []string
		isJSON    bool
	}{
		{
			name:      "JSON-escaped quoted Bearer authorization header",
			input:     `{"log":"authorization: Bearer \"quoted_bearer_` + `leak_123\""}`,
			forbidden: []string{"quoted_bearer_" + "leak_123"},
			required:  []string{"[REDACTED TOKEN]"},
			isJSON:    true,
		},
		{
			name:      "JSON-escaped quoted Basic authorization header",
			input:     `{"log":"authorization: Basic \"dXNlcjpxdW90` + `ZWRfbGVhaw==\""}`,
			forbidden: []string{"dXNlcjpxdW90" + "ZWRfbGVhaw=="},
			required:  []string{"[REDACTED SECRET]"},
			isJSON:    true,
		},
		{
			name:      "unquoted raw quoted Bearer and Basic authorization headers",
			input:     `authorization: Bearer "raw_quoted_` + `tok_456" authorization: Basic "cmF3X2Jhc` + `2ljXzc4OQ=="`,
			forbidden: []string{"raw_quoted_" + "tok_456", "cmF3X2Jhc" + "2ljXzc4OQ=="},
			required:  []string{"[REDACTED TOKEN]", "[REDACTED SECRET]"},
		},
		{
			name:      "nsct token with + and / base64 characters",
			input:     "token is nsct_" + "part1+part2/" + "part3== failed",
			forbidden: []string{"nsct_", "part1", "part2", "part3"},
			required:  []string{"[REDACTED TOKEN]"},
		},
		{
			name:      "Vault write-only value_wo field",
			input:     `field value_wo="vault_writeonly_` + `secret_leak" invalid`,
			forbidden: []string{"vault_writeonly_" + "secret_leak"},
			required:  []string{"value_wo=\"[REDACTED SECRET]\""},
		},
		{
			name:      "Vault UpdateObject new_value field",
			input:     `field new_value="vault_update_` + `secret_leak" invalid`,
			forbidden: []string{"vault_update_" + "secret_leak"},
			required:  []string{"new_value=\"[REDACTED SECRET]\""},
		},
		{
			name:      "generic secret_key and access_key fields",
			input:     `field secret_key="generic_secret_` + `key_leak" access_key="access_` + `key_leak" invalid`,
			forbidden: []string{"generic_secret_" + "key_leak", "access_" + "key_leak"},
			required:  []string{"secret_key=\"[REDACTED PRIVATE KEY]\"", "access_key=\"[REDACTED PRIVATE KEY]\""},
		},
		{
			name:      "JSON-echoed Buildkite OTel headers and Network Egress inject secrets preserve labels and secret refs",
			input:     `{"labels":[{"name":"env","value":"production"}],"settings":{"open_telemetry_settings":{"headers":[{"name":"Authorization","value":"otel_hdr_` + `secret_98765"},{"name":"X-Api-Key","value_from":{"static":"otel_static_` + `secret_54321"}},{"name":"X-Ref","value_from":{"from_secret_id":"sec_ref_123"}}]}},"rules":[{"inject":{"value":"egress_inject_` + `secret_11111","from_endpoint":{"headers":[{"name":"X-Ep","value_from":{"static":"egress_ep_` + `secret_22222"}}]}}}]}`,
			forbidden: []string{"otel_hdr_" + "secret_98765", "otel_static_" + "secret_54321", "egress_inject_" + "secret_11111", "egress_ep_" + "secret_22222"},
			required:  []string{`"value":"production"`, `"from_secret_id":"sec_ref_123"`, `"[REDACTED SECRET]"`},
			isJSON:    true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := redact.Secrets(tc.input)
			for _, f := range tc.forbidden {
				if strings.Contains(got, f) {
					t.Fatalf("SECURITY LEAK: %q survived redact.Secrets:\n%s", f, got)
				}
			}
			for _, req := range tc.required {
				if !strings.Contains(got, req) {
					t.Fatalf("expected %q in redacted output:\n%s", req, got)
				}
			}
			if tc.isJSON && !json.Valid([]byte(got)) {
				t.Fatalf("Secrets produced invalid JSON: %q", got)
			}
			if second := redact.Secrets(got); second != got {
				t.Fatalf("Secrets is not 2-pass idempotent:\nfirst:  %q\nsecond: %q", got, second)
			}
		})
	}

	t.Run("Non-secret Bearer prose is not corrupted", func(t *testing.T) {
		t.Parallel()
		benign := "Bearer tokens must be rotated regularly by administrators."
		if got := redact.Secrets(benign); got != benign {
			t.Fatalf("expected benign Bearer prose unchanged, got %q", got)
		}
	})
}

func TestSecrets_MultilineJSON_Prototext_And_UnquotedEscapedContainers(t *testing.T) {
	t.Parallel()

	otelPlain := "probe_otel_secret_" + "333"
	otelStatic := "probe_otel_static_" + "555"
	egressInject := "probe_egress_inject_" + "777"
	egressHdr := "probe_egress_hdr_" + "888"
	egressStatic := "probe_egress_static_" + "999"

	updateQueueReq := &buildkite.UpdateQueueRequest{
		QueueId: "bkq_test_multiline",
		Settings: &buildkite.QueueSettings{
			OpenTelemetrySettings: &buildkite.OpenTelemetrySettings{
				OtlpEndpoint: "https://otel.example.com:4317",
				ResourceAttributes: map[string]string{
					"env": "production",
				},
				Headers: []*stdlib.HttpHeader{
					{
						Name:  "X-Custom-Auth",
						Value: otelPlain,
					},
					{
						Name: "X-Static-Auth",
						ValueFrom: &stdlib.ResolvableValue{
							Static: otelStatic,
						},
					},
					{
						Name: "X-Vault-Ref",
						ValueFrom: &stdlib.ResolvableValue{
							FromSecretId: "sec_ref_111",
						},
					},
				},
			},
		},
	}

	egressResp := &networkv1beta.GetEgressPolicyResponse{
		Revision: 3,
		Policy: &networkv1beta.EgressPolicy{
			Tag:         "prod-egress",
			Description: "multiline redaction check",
			Spec: &networkv1beta.EgressPolicySpec{
				Mode: networkv1beta.EgressPolicySpec_ADVISORY,
				Rules: []*networkv1beta.EgressPolicySpec_Rule{
					{
						Op: networkv1beta.EgressPolicySpec_Rule_INJECT,
						Inject: &networkv1beta.EgressPolicySpec_InjectOpts{
							HeaderName: "X-Injected",
							Value:      egressInject,
							FromEndpoint: &networkv1beta.EgressPolicySpec_InjectOpts_FromEndpoint{
								Url: "https://auth.internal.example/token",
								Headers: []*stdlib.HttpHeader{
									{Name: "Authorization", Value: egressHdr},
									{Name: "X-Static", ValueFrom: &stdlib.ResolvableValue{Static: egressStatic}},
									{Name: "X-Ref", ValueFrom: &stdlib.ResolvableValue{FromSecretId: "sec_egress_ref_456"}},
								},
							},
						},
					},
				},
			},
		},
	}

	multilineProtoJSON := protojson.MarshalOptions{Multiline: true, Indent: "  "}
	queueMultiJSONBytes, err := multilineProtoJSON.Marshal(updateQueueReq)
	if err != nil {
		t.Fatalf("protojson marshal UpdateQueueRequest: %v", err)
	}
	egressMultiJSONBytes, err := multilineProtoJSON.Marshal(egressResp)
	if err != nil {
		t.Fatalf("protojson marshal GetEgressPolicyResponse: %v", err)
	}

	// Also build json.MarshalIndent payload with labels + open_telemetry_settings
	indentObj := map[string]any{
		"labels": []map[string]string{
			{"name": "env", "value": "production"},
		},
		"open_telemetry_settings": map[string]any{
			"headers": []map[string]any{
				{"name": "X-Custom-Auth", "value": otelPlain},
				{"name": "X-Static-Auth", "value_from": map[string]any{"static": otelStatic}},
				{"name": "X-Vault-Ref", "value_from": map[string]any{"from_secret_id": "sec_ref_111"}},
			},
		},
	}
	jsonIndentBytes, err := json.MarshalIndent(indentObj, "", "  ")
	if err != nil {
		t.Fatalf("json.MarshalIndent: %v", err)
	}

	queueMultiPrototext := prototext.Format(updateQueueReq)
	egressMultiPrototext := prototext.Format(egressResp)
	queueSinglePrototext := updateQueueReq.String()
	egressSinglePrototext := egressResp.String()

	cases := []struct {
		name      string
		input     string
		forbidden []string
		required  []string
		isJSON    bool
	}{
		{
			name:      "multiline protojson UpdateQueueRequest",
			input:     "echoed payload:\n" + string(queueMultiJSONBytes),
			forbidden: []string{otelPlain, otelStatic},
			required:  []string{`"fromSecretId"`, `"sec_ref_111"`, `"[REDACTED SECRET]"`, `"env"`, `"production"`},
		},
		{
			name:      "multiline protojson GetEgressPolicyResponse",
			input:     string(egressMultiJSONBytes),
			forbidden: []string{egressInject, egressHdr, egressStatic},
			required:  []string{`"fromSecretId"`, `"sec_egress_ref_456"`, `"[REDACTED SECRET]"`},
			isJSON:    true,
		},
		{
			name:      "json.MarshalIndent preserves labels and redacts headers",
			input:     string(jsonIndentBytes),
			forbidden: []string{otelPlain, otelStatic},
			required:  []string{`"value": "production"`, `"from_secret_id": "sec_ref_111"`, `"[REDACTED SECRET]"`},
			isJSON:    true,
		},
		{
			name:      "multiline prototext UpdateQueueRequest with non-secret labels",
			input:     "labels: {\n  name: \"env\"\n  value: \"production\"\n}\n" + queueMultiPrototext,
			forbidden: []string{otelPlain, otelStatic},
			required:  []string{`value: "production"`, `from_secret_id`, `"sec_ref_111"`, `"[REDACTED SECRET]"`},
		},
		{
			name:      "multiline prototext GetEgressPolicyResponse",
			input:     egressMultiPrototext,
			forbidden: []string{egressInject, egressHdr, egressStatic},
			required:  []string{`from_secret_id`, `"sec_egress_ref_456"`, `"[REDACTED SECRET]"`},
		},
		{
			name:      "singleline prototext UpdateQueueRequest.String() with labels",
			input:     `labels:{name:"env" value:"production"} ` + queueSinglePrototext,
			forbidden: []string{otelPlain, otelStatic},
			required:  []string{`labels:{name:"env" value:"production"}`, `from_secret_id:"sec_ref_111"`, `"[REDACTED SECRET]"`},
		},
		{
			name:      "singleline prototext GetEgressPolicyResponse.String()",
			input:     egressSinglePrototext,
			forbidden: []string{egressInject, egressHdr, egressStatic},
			required:  []string{`from_secret_id:"sec_egress_ref_456"`, `"[REDACTED SECRET]"`},
		},
		{
			name:      "unquoted headers prefix with JSON-escaped array and closing bracket in secret",
			input:     `{"err":"headers: [{\"name\":\"X\",\"value\":\"` + otelPlain + `]tail\"}]","labels":[{"name":"env","value":"production"}]}`,
			forbidden: []string{otelPlain, "]tail"},
			required:  []string{`\"value\":\"[REDACTED SECRET]\"`, `"value":"production"`},
			isJSON:    true,
		},
		{
			name:      "unquoted headers prefix with JSON-escaped prototext object and closing brace in secret",
			input:     `{"err":"headers:{name:\"X\" value:\"` + otelPlain + `}tail\"}","labels":[{"name":"env","value":"production"}]}`,
			forbidden: []string{otelPlain, "}tail"},
			required:  []string{`value:\"[REDACTED SECRET]\"`, `"value":"production"`},
			isJSON:    true,
		},
		{
			name:      "unclosed NSC_TOKEN_SPEC still stops at EOL and preserves next line",
			input:     "NSC_TOKEN_SPEC={\"file\":\"/run/secrets/unclosed\",\"token\":\"" + "nsrt_" + "fallback_tok_123\"\nsafe=1",
			forbidden: []string{"nsrt_"},
			required:  []string{"safe=1", "[REDACTED TOKEN]"},
		},
		{
			name:      "unclosed multiline headers array terminates safely",
			input:     "headers: [\n  {\"name\": \"X\", \"value\": \"unclosed",
			forbidden: nil,
			required:  []string{"headers: ["},
		},
		{
			name:      "empty object before escaped header with closing bracket in secret",
			input:     `{"err":"headers: [{},{\"name\":\"X\",\"value\":\"` + otelPlain + `]tail\"}]","labels":[{"name":"env","value":"production"}]}`,
			forbidden: []string{otelPlain, "]tail"},
			required:  []string{`\"value\":\"[REDACTED SECRET]\"`, `"value":"production"`},
			isJSON:    true,
		},
		{
			name:      "double-escaped JSON headers with closing bracket in secret and symmetric quotes",
			input:     `{"outer":"{\"err\":\"headers: [{\\\"name\\\":\\\"X\\\",\\\"value\\\":\\\"` + otelPlain + `]tail\\\"}]\"}"}`,
			forbidden: []string{otelPlain, "]tail"},
			required:  []string{`\\\"value\\\":\\\"[REDACTED SECRET]\\\"`},
			isJSON:    true,
		},
		{
			name:      "double-escaped JSON headers with empty object, labels, and from_secret_id preserved",
			input:     `{"outer":"{\"labels\":[{\"name\":\"env\",\"value\":\"production\"}],\"err\":\"headers: [{},{\\\"name\\\":\\\"X\\\",\\\"value\\\":\\\"` + otelPlain + `]tail\\\"},{\\\"name\\\":\\\"Ref\\\",\\\"value_from\\\":{\\\"from_secret_id\\\":\\\"sec_ref_double_1\\\"}}]\"}"}`,
			forbidden: []string{otelPlain, "]tail"},
			required:  []string{`\\\"value\\\":\\\"[REDACTED SECRET]\\\"`, `\"value\":\"production\"`, `\\\"from_secret_id\\\":\\\"sec_ref_double_1\\\"`},
			isJSON:    true,
		},
		{
			name:      "truncated multiline JSON headers array redacts complete entries",
			input:     "headers: [\n  {\"name\": \"X\", \"value\": \"" + otelPlain + "\"},\n  {\"name\": \"Y\", \"value\": \"trunc",
			forbidden: []string{otelPlain},
			required:  []string{`"value": "[REDACTED SECRET]"`, `"value": "trunc`},
		},
		{
			name:      "truncated multiline prototext headers object redacts complete entries",
			input:     "headers: {\n  name: \"X\"\n  value: \"" + otelPlain + "\"\n",
			forbidden: []string{otelPlain},
			required:  []string{`value: "[REDACTED SECRET]"`},
		},
		{
			name:      "truncated multiline prototext inject and value_from redact complete entries",
			input:     "inject: {\n  value: \"" + egressInject + "\"\n  from_endpoint: {\n    url: \"https://auth.internal\"\nvalue_from: {\n  static: \"" + otelStatic + "\"\n",
			forbidden: []string{egressInject, otelStatic},
			required:  []string{`value: "[REDACTED SECRET]"`, `static: "[REDACTED SECRET]"`},
		},
		{
			name:      "truncated JSON-escaped headers inside outer JSON preserves sibling labels and valid JSON",
			input:     `{"err":"headers: [{\"name\":\"X\",\"value\":\"` + otelPlain + `\"}","labels":[{"name":"env","value":"production"}]}`,
			forbidden: []string{otelPlain},
			required:  []string{`\"value\":\"[REDACTED SECRET]\"`, `"value":"production"`},
			isJSON:    true,
		},
		{
			name:      "truncated unquoted headers stops before non-secret labels sibling",
			input:     "headers: [\n  {\"name\": \"X\", \"value\": \"" + otelPlain + "\"},\nlabels: [\n  {\"name\": \"env\", \"value\": \"production\"}\n]",
			forbidden: []string{otelPlain},
			required:  []string{`"value": "[REDACTED SECRET]"`, `"value": "production"`},
		},
		{
			name:      "truncated headers inside raw JSON string before labels preserves labels and valid JSON",
			input:     `{"err":"headers: [unclosed", "labels":[{"name":"env","value":"production"}]}`,
			forbidden: nil,
			required:  []string{`"value":"production"`},
			isJSON:    true,
		},
		{
			name:      "closed empty headers array stops lookahead before sibling quoted JSON",
			input:     `headers: [] "other": "{\"x\":\"keep\"}"`,
			forbidden: nil,
			required:  []string{`headers: [] "other": "{\"x\":\"keep\"}"`},
		},
		{
			name:      "asymmetric quote before headers does not break redaction",
			input:     `{"err":"\"headers: [{\"name\":\"X\",\"value\":\"` + otelPlain + `]tail\"}]"}`,
			forbidden: []string{otelPlain, "]tail"},
			required:  []string{`\"value\":\"[REDACTED SECRET]\"`},
			isJSON:    true,
		},
		{
			name:      "unquoted token_spec with colon inside JSON-escaped string preserves valid JSON",
			input:     `{"err":"token_spec: {\"token\":\"` + "nsrt_" + `tok_secret_123\"}"}`,
			forbidden: []string{"nsrt_", "tok_secret_123"},
			required:  []string{`\"[REDACTED TOKEN]\"`},
			isJSON:    true,
		},
		{
			name:      "multiline JSON authorization array redacts bearer basic and opaque entries",
			input:     "{\n  \"authorization\": [\n    \"Bearer short_tok\",\n    \"Basic dXNlcjpwYXNz\",\n    \"raw_opaque_tok_123\"\n  ],\n  \"labels\": [{\"name\": \"env\", \"value\": \"production\"}]\n}",
			forbidden: []string{"short_tok", "dXNlcjpwYXNz", "raw_opaque_tok_123"},
			required:  []string{`"Bearer [REDACTED TOKEN]"`, `"Basic [REDACTED SECRET]"`, `"[REDACTED TOKEN]"`, `"value": "production"`},
			isJSON:    true,
		},
		{
			name:      "unquoted authorization array redacts bearer and basic entries",
			input:     `authorization: ["Bearer short_tok", "Basic dXNlcjpwYXNz", "raw_opaque_tok_123"] labels: [{"name":"env","value":"production"}]`,
			forbidden: []string{"short_tok", "dXNlcjpwYXNz", "raw_opaque_tok_123"},
			required:  []string{`"Bearer [REDACTED TOKEN]"`, `"Basic [REDACTED SECRET]"`, `"[REDACTED TOKEN]"`, `"value":"production"`},
		},
		{
			name:      "JSON-escaped multiline authorization array preserves outer JSON and sibling fields",
			input:     `{"err":"\"authorization\": [\n  \"Bearer short_tok\",\n  \"Basic dXNlcjpwYXNz\",\n  \"raw_opaque_tok_123\"\n]","labels":[{"name":"env","value":"production"}]}`,
			forbidden: []string{"short_tok", "dXNlcjpwYXNz", "raw_opaque_tok_123"},
			required:  []string{`\"Bearer [REDACTED TOKEN]\"`, `\"Basic [REDACTED SECRET]\"`, `\"[REDACTED TOKEN]\"`, `"value":"production"`},
			isJSON:    true,
		},
		{
			name:      "colonless TextProto headers inject and value_from redact secrets and preserve labels and from_secret_id",
			input:     "labels {\n  name: \"env\"\n  value: \"production\"\n}\nresource_attributes {\n  key: \"env\"\n  value: \"production\"\n}\nheaders {\n  name: \"X\"\n  value: \"" + otelPlain + "\"\n}\nheaders {\n  name: \"X-Ref\"\n  value_from {\n    from_secret_id: \"sec_ref_colonless\"\n  }\n}\ninject {\n  value: \"" + egressInject + "\"\n}\nvalue_from {\n  static: \"" + otelStatic + "\"\n}",
			forbidden: []string{otelPlain, egressInject, otelStatic},
			required:  []string{`value: "production"`, `from_secret_id: "sec_ref_colonless"`, `value: "[REDACTED SECRET]"`, `static: "[REDACTED SECRET]"`},
		},
		{
			name:      "literal backslash before escaped headers key in JSON log redacts bracketed secret",
			input:     `{"log":"c:\\\"headers\\\": [{\"name\":\"X\",\"value\":\"` + otelPlain + `]tail\"}]","labels":[{"name":"env","value":"production"}]}`,
			forbidden: []string{otelPlain, "]tail"},
			required:  []string{`\"value\":\"[REDACTED SECRET]\"`, `"value":"production"`},
			isJSON:    true,
		},
		{
			name:      "literal backslash before single-escaped closing quote headers key redacts bracketed secret",
			input:     `{"log":"c:\\\"headers\": [{\"name\":\"X\",\"value\":\"` + otelPlain + `]tail\"}]","labels":[{"name":"env","value":"production"}]}`,
			forbidden: []string{otelPlain, "]tail"},
			required:  []string{`\"value\":\"[REDACTED SECRET]\"`, `"value":"production"`},
			isJSON:    true,
		},
		{
			name:      "raw literal backslash before single-escaped headers key redacts bracketed secret",
			input:     `c:\\\"headers\": [{\"name\":\"X\",\"value\":\"` + otelPlain + `]tail\"}]`,
			forbidden: []string{otelPlain, "]tail"},
			required:  []string{`\"value\":\"[REDACTED SECRET]\"`},
		},
		{
			name:      "gRPC metadata authorization with closing bracket inside token redacts full token and preserves subsequent keys",
			input:     `rpc error: metadata=map[authorization:[Bearer tok_abc]def] x-other:[1]]`,
			forbidden: []string{"tok_abc", "def"},
			required:  []string{`metadata=map[authorization:[Bearer [REDACTED TOKEN]] x-other:[1]]`},
		},
		{
			name:      "gRPC metadata Basic authorization with closing bracket inside token at end of map",
			input:     `rpc error: metadata=map[authorization:[Basic dXNlcj]pwYXNz]]`,
			forbidden: []string{"dXNlcj", "pwYXNz"},
			required:  []string{`metadata=map[authorization:[Basic [REDACTED SECRET]]]`},
		},
		{
			name:      "single-quoted elements inside JSON-escaped authorization array",
			input:     `{"err":"\"authorization\": ['Bearer short_tok', 'Basic dXNlcjpwYXNz', 'raw_opaque_tok']"}`,
			forbidden: []string{"short_tok", "dXNlcjpwYXNz", "raw_opaque_tok"},
			required:  []string{`'Bearer [REDACTED TOKEN]'`, `'Basic [REDACTED SECRET]'`, `'[REDACTED TOKEN]'`},
			isJSON:    true,
		},
		{
			name:      "mixed double and single-quoted elements inside JSON-escaped authorization array",
			input:     `{"err":"\"authorization\": [\"Bearer ok_tok\", 'Basic dXNlcjpwYXNz', 'raw_mixed_tok']"}`,
			forbidden: []string{"ok_tok", "dXNlcjpwYXNz", "raw_mixed_tok"},
			required:  []string{`\"Bearer [REDACTED TOKEN]\"`, `'Basic [REDACTED SECRET]'`, `'[REDACTED TOKEN]'`},
			isJSON:    true,
		},
		{
			name:      "single-quoted element containing closing bracket inside JSON-escaped authorization array",
			input:     `{"err":"\"authorization\": ['Bearer short]tok', 'Basic dXNlcjpwYXNz']"}`,
			forbidden: []string{"short]tok", "dXNlcjpwYXNz"},
			required:  []string{`'Bearer [REDACTED TOKEN]'`, `'Basic [REDACTED SECRET]'`},
			isJSON:    true,
		},
		{
			name:      "symmetric outer single-quoted authorization array with mixed quotes",
			input:     `{'err':'\'authorization\': ["Bearer short_tok", \'Basic dXNlcjpwYXNz\', "raw_sym_tok"]'}`,
			forbidden: []string{"short_tok", "dXNlcjpwYXNz", "raw_sym_tok"},
			required:  []string{`"Bearer [REDACTED TOKEN]"`, `\'Basic [REDACTED SECRET]\'`, `"[REDACTED TOKEN]"`},
		},
		{
			name:      "single-quoted elements with odd-backslash escapes inside JSON-escaped authorization array",
			input:     `{"err":"\"authorization\": [\'Bearer bs_tok\', \'Basic dXNlcjpwYXNz\']"}`,
			forbidden: []string{"bs_tok", "dXNlcjpwYXNz"},
			required:  []string{`\'Bearer [REDACTED TOKEN]\'`, `\'Basic [REDACTED SECRET]\'`},
		},
		{
			name:      "single-quoted elements with literal backslashes inside JSON-escaped authorization array",
			input:     `{"err":"\"authorization\": [\\'Bearer bs_tok\\', \\'Basic dXNlcjpwYXNz\\']"}`,
			forbidden: []string{"bs_tok", "dXNlcjpwYXNz"},
			required:  []string{`\\'Bearer [REDACTED TOKEN]'`, `\\'Basic [REDACTED SECRET]'`},
			isJSON:    true,
		},
		{
			name:      "empty gRPC metadata Bearer authorization preserves adjacent metadata keys",
			input:     `rpc error: metadata=map[authorization:[Bearer ] x-other:[1]]`,
			forbidden: []string{"[REDACTED"},
			required:  []string{`rpc error: metadata=map[authorization:[Bearer ] x-other:[1]]`},
		},
		{
			name:      "empty gRPC metadata Basic authorization preserves adjacent metadata keys",
			input:     `rpc error: metadata=map[authorization:[Basic ] x-other:[1]]`,
			forbidden: []string{"[REDACTED"},
			required:  []string{`rpc error: metadata=map[authorization:[Basic ] x-other:[1]]`},
		},
		{
			name:      "empty gRPC metadata Bearer authorization in nested map preserves outer keys",
			input:     `outer=[map[authorization:[Bearer ]] x-other:[1]]`,
			forbidden: []string{"[REDACTED"},
			required:  []string{`outer=[map[authorization:[Bearer ]] x-other:[1]]`},
		},
		{
			name:      "empty gRPC metadata Bearer authorization inside JSON string preserves JSON",
			input:     `{"err":"metadata=map[authorization:[Bearer ]]"}`,
			forbidden: []string{"[REDACTED"},
			required:  []string{`{"err":"metadata=map[authorization:[Bearer ]]"}`},
			isJSON:    true,
		},
		{
			name:      "gRPC metadata Bearer token starting with closing bracket still redacts completely",
			input:     `rpc error: metadata=map[authorization:[Bearer ]abc] x-other:[1]]`,
			forbidden: []string{"abc"},
			required:  []string{`metadata=map[authorization:[Bearer [REDACTED TOKEN]] x-other:[1]]`},
		},
		{
			name:      "unquoted-key single-quoted wrapper mixed-quote authorization array",
			input:     `{'err':'authorization: [\'Bearer a\', "Basic b"]'}`,
			forbidden: []string{"Bearer a", "Basic b"},
			required:  []string{`\'Bearer [REDACTED TOKEN]\'`, `"Basic [REDACTED SECRET]"`},
		},
		{
			name:      "unquoted-key JSON mixed-quote authorization array with unescaped single quote first and closing bracket in escaped double quote",
			input:     `{"err":"authorization: ['Basic dXNlcjpwYXNz', \"Bearer short]tok\"]"}`,
			forbidden: []string{"dXNlcjpwYXNz", "short]tok"},
			required:  []string{`'Basic [REDACTED SECRET]'`, `\"Bearer [REDACTED TOKEN]\"`},
			isJSON:    true,
		},
		{
			name:      "unquoted-key JSON mixed-quote headers array with unescaped single quote first preserves sibling labels",
			input:     `{"err":"headers: ['skip', {\"name\":\"Y\",\"value\":\"secret}]tail\"}]","labels":[{"name":"env","value":"production"}]}`,
			forbidden: []string{"secret}]tail"},
			required:  []string{`\"value\":\"[REDACTED SECRET]\"`, `"labels":[{"name":"env","value":"production"}]`},
			isJSON:    true,
		},
		{
			name:      "detectDelimitedBackslashDepth stops at container close bracket before sibling escaped quotes",
			input:     `{"err":"authorization: ['ok']", "other":"\"x\""}`,
			forbidden: []string{"'ok'"},
			required:  []string{`{"err":"authorization: ['[REDACTED TOKEN]']", "other":"\"x\""}`},
			isJSON:    true,
		},
		{
			name:      "detectDelimitedBackslashDepth stops at headers close bracket without false escaping on sibling",
			input:     `{"err":"headers: ['ok']", "other":"\"x\""}`,
			forbidden: []string{"[REDACTED"},
			required:  []string{`{"err":"headers: ['ok']", "other":"\"x\""}`},
			isJSON:    true,
		},
		{
			name:      "3-backslash non-outer single-quoted elements with closing bracket inside JSON-escaped authorization array",
			input:     `{"err":"\"authorization\": [\\\'Bearer a]b\\\', \\\'Basic dXNlcjpwYXNz\\\']"}`,
			forbidden: []string{"a]b", "dXNlcjpwYXNz"},
			required:  []string{`\\\'Bearer [REDACTED TOKEN]\\\'`, `\\\'Basic [REDACTED SECRET]\\\'`},
		},
		{
			name:      "2-backslash literal backslash single-quoted element with closing bracket preserves valid JSON",
			input:     `{"err":"\"authorization\": [\\'Bearer a]b\\', \\'Basic dXNlcjpwYXNz\\']"}`,
			forbidden: []string{"a]b", "dXNlcjpwYXNz"},
			required:  []string{`\\'Bearer [REDACTED TOKEN]'`, `\\'Basic [REDACTED SECRET]'`},
			isJSON:    true,
		},
		{
			name:      "cross-line empty metadata Bearer authorization preserves next-line metadata key",
			input:     "rpc error: metadata=map[authorization:[Bearer \n x-other:[1]]",
			forbidden: []string{"[REDACTED"},
			required:  []string{"rpc error: metadata=map[authorization:[Bearer \n x-other:[1]]"},
		},
		{
			name:      "cross-line empty metadata Basic authorization with CRLF preserves next-line metadata key",
			input:     "rpc error: metadata=map[authorization:[Basic \r\n x-other:[1]]",
			forbidden: []string{"[REDACTED"},
			required:  []string{"rpc error: metadata=map[authorization:[Basic \r\n x-other:[1]]"},
		},
		{
			name:      "single-quoted wrapper with unescaped double-quoted authorization key and mixed elements",
			input:     `{'err':'"authorization": [\'Bearer a\', "Basic b"]'}`,
			forbidden: []string{"Bearer a", "Basic b"},
			required:  []string{`\'Bearer [REDACTED TOKEN]\'`, `"Basic [REDACTED SECRET]"`},
		},
		{
			name:      "single-quoted wrapper with unquoted token_spec and mixed quotes",
			input:     `{'err':'token_spec: {\'token\':\'nsrt_mixed_tok_123\', "k":"v"}'}`,
			forbidden: []string{"nsrt_mixed_tok_123"},
			required:  []string{`token_spec: \'[REDACTED TOKEN]\'`},
		},
		{
			name:      "unquoted-key mixed unescaped then escaped double-quote authorization array",
			input:     `{'err':'authorization: ["Basic c2VjcmV0_leak1", \"Bearer a]b_leak2\"]'}`,
			forbidden: []string{"c2VjcmV0_leak1", "a]b_leak2"},
			required:  []string{`"Basic [REDACTED SECRET]"`, `\"Bearer [REDACTED TOKEN]\"`},
		},
		{
			name:      "unquoted-key mixed unescaped then escaped double-quote headers array",
			input:     `{'err':'headers: [{"name":"A","value":"hdr_leak_111"}, {\"name\":\"B\",\"value\":\"hdr_leak_222\"}]'}`,
			forbidden: []string{"hdr_leak_111", "hdr_leak_222"},
			required:  []string{`"value":"[REDACTED SECRET]"`, `\"value\":\"[REDACTED SECRET]\"`},
		},
		{
			name:      "unquoted-key mixed escaped then unescaped double-quote authorization array",
			input:     `{'err':'authorization: [\"Bearer a\", "Basic c2VjcmV0_leak1"]'}`,
			forbidden: []string{"Bearer a", "c2VjcmV0_leak1"},
			required:  []string{`\"Bearer [REDACTED TOKEN]\"`, `"Basic [REDACTED SECRET]"`},
		},
		{
			name:      "unquoted-key mixed escaped then unescaped double-quote headers array",
			input:     `{'err':'headers: [{\"name\":\"A\",\"value\":\"hdr_leak_111\"}, {"name":"B","value":"hdr_leak_222"}]'}`,
			forbidden: []string{"hdr_leak_111", "hdr_leak_222"},
			required:  []string{`\"value\":\"[REDACTED SECRET]\"`, `"value":"[REDACTED SECRET]"`},
		},
		{
			name:      "truncated outer JSON escaped authorization array does not cross closing quote into sibling bracket",
			input:     `{"err":"authorization: [\"Bearer a\"", "next":"x]"}`,
			forbidden: []string{"Bearer a"},
			required:  []string{`\"Bearer [REDACTED TOKEN]\"`, `"next":"x]"`},
			isJSON:    true,
		},
		{
			name:      "truncated outer JSON inside unclosed escaped authorization element preserves sibling",
			input:     `{"err":"authorization: [\"Bearer a", "next":"v"}`,
			forbidden: []string{"Bearer a"},
			required:  []string{`\"Bearer [REDACTED TOKEN]`, `"next":"v"`},
			isJSON:    true,
		},
		{
			name:      "double-escaped truncated private key PEM in nested JSON preserves valid JSON",
			input:     `{"outer":"{\"err\":\"` + "-----" + `BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG\"}"}`,
			forbidden: []string{"BEGIN PRIVATE KEY", "MIIEvQIBADANBgkqhkiG"},
			required:  []string{`{"outer":"{\"err\":\"[REDACTED PRIVATE KEY]\"}"}`},
			isJSON:    true,
		},
		{
			name:      "double-escaped multi-line truncated certificate PEM in nested JSON preserves valid JSON",
			input:     `{"outer":"{\"err\":\"` + "-----" + `BEGIN CERTIFICATE-----\\r\\nMIICertLine1\\nMIICertLine2\"}"}`,
			forbidden: []string{"BEGIN CERTIFICATE", "MIICertLine1", "MIICertLine2"},
			required:  []string{`{"outer":"{\"err\":\"[REDACTED CERTIFICATE]\"}"}`},
			isJSON:    true,
		},
		{
			name:      "double-escaped truncated private key PEM preserves trailing sentence and non-PEM env line",
			input:     `{"outer":"{\"err\":\"` + "-----" + `BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG\\nNSC_ENDPOINT=https://global.namespaceapis.com\"}"}`,
			forbidden: []string{"BEGIN PRIVATE KEY", "MIIEvQIBADANBgkqhkiG"},
			required:  []string{`[REDACTED PRIVATE KEY]\\nNSC_ENDPOINT=https://global.namespaceapis.com\"`},
			isJSON:    true,
		},
		{
			name:      "JSON-wrapped mixed 1-vs-3 backslash authorization array (1 before 3 with bracket)",
			input:     `{"err":"authorization: [\"Basic c2VjcmV0_leak1\", \\\"Bearer a]b_leak2\\\"]"}`,
			forbidden: []string{"c2VjcmV0_leak1", "a]b_leak2"},
			required:  []string{`\"Basic [REDACTED SECRET]\"`, `\\\"Bearer [REDACTED TOKEN]\\\"`},
			isJSON:    true,
		},
		{
			name:      "JSON-wrapped mixed 3-vs-1 backslash authorization array (3 before 1)",
			input:     `{"err":"authorization: [\\\"Bearer a_leak3\\\", \"Basic c2VjcmV0_leak1\"]"}`,
			forbidden: []string{"a_leak3", "c2VjcmV0_leak1"},
			required:  []string{`\\\"Bearer [REDACTED TOKEN]\\\"`, `\"Basic [REDACTED SECRET]\"`},
			isJSON:    true,
		},
		{
			name:      "JSON-wrapped mixed 3-vs-1 backslash headers array (3 before 1)",
			input:     `{"err":"headers: [{\\\"name\\\":\\\"A\\\",\\\"value\\\":\\\"hdr_leak_111\\\"}, {\"name\":\"B\",\"value\":\"hdr_leak_222\"}]"}`,
			forbidden: []string{"hdr_leak_111", "hdr_leak_222"},
			required:  []string{`\\\"value\\\":\\\"[REDACTED SECRET]\\\"`, `\"value\":\"[REDACTED SECRET]\"`},
			isJSON:    true,
		},
		{
			name:      "JSON-wrapped mixed 1-vs-3 backslash headers array (1 before 3 with brace-bracket)",
			input:     `{"err":"headers: [{\"name\":\"A\",\"value\":\"hdr_leak_111\"}, {\\\"name\\\":\\\"B\\\",\\\"value\\\":\\\"hdr}]leak_222\\\"}]"}`,
			forbidden: []string{"hdr_leak_111", "hdr}]leak_222"},
			required:  []string{`\"value\":\"[REDACTED SECRET]\"`, `\\\"value\\\":\\\"[REDACTED SECRET]\\\"`},
			isJSON:    true,
		},
		{
			name:      "JSON-wrapped quoted-key mixed 3-vs-1 authorization and double-escaped 3-vs-7",
			input:     `{"err":"\"authorization\": [\\\"Bearer a_leak3\\\", \"Basic c2VjcmV0_leak1\"]"} {"outer":"{\"err\":\"\\\"authorization\\\": [\\\"Bearer a_leak4\\\", \\\\\\\"Basic c2VjcmV0_leak2\\\\\\\"]\"}"}`,
			forbidden: []string{"a_leak3", "c2VjcmV0_leak1", "a_leak4", "c2VjcmV0_leak2"},
			required:  []string{`\\\"Bearer [REDACTED TOKEN]\\\"`, `\"Basic [REDACTED SECRET]\"`, `\\\\\\\"Basic [REDACTED SECRET]\\\\\\\"`},
		},
		{
			name:      "truncated JSON-wrapped 1-vs-3 authorization array closed elements preserves sibling",
			input:     `{"err":"authorization: [\"Basic c2VjcmV0_leak1\", \\\"Bearer a]b_leak2\\\"", "next":"x]"}`,
			forbidden: []string{"c2VjcmV0_leak1", "a]b_leak2"},
			required:  []string{`\"Basic [REDACTED SECRET]\"`, `\\\"Bearer [REDACTED TOKEN]\\\"`, `"next":"x]"`},
			isJSON:    true,
		},
		{
			name:      "truncated JSON-wrapped 3-vs-1 authorization array inside unclosed 1-bs element preserves sibling",
			input:     `{"err":"authorization: [\\\"Bearer a_leak3\\\", \"Basic c2VjcmV0_leak1", "next":"v"}`,
			forbidden: []string{"a_leak3", "c2VjcmV0_leak1"},
			required:  []string{`\\\"Bearer [REDACTED TOKEN]\\\"`, `\"Basic [REDACTED SECRET]`, `"next":"v"`},
			isJSON:    true,
		},
		{
			name:      "truncated JSON-wrapped 1-vs-3 authorization array inside unclosed 3-bs element preserves sibling",
			input:     `{"err":"authorization: [\"Basic c2VjcmV0_leak1\", \\\"Bearer a]b_leak2", "next":"x]"}`,
			forbidden: []string{"c2VjcmV0_leak1", "a]b_leak2"},
			required:  []string{`\"Basic [REDACTED SECRET]\"`, `\\\"Bearer [REDACTED TOKEN]`, `"next":"x]"`},
			isJSON:    true,
		},
		{
			name:      "truncated JSON-wrapped 3-vs-1 headers array preserves sibling labels and valid JSON",
			input:     `{"err":"headers: [{\\\"name\\\":\\\"A\\\",\\\"value\\\":\\\"hdr_leak_111\\\"}, {\"name\":\"B\",\"value\":\"hdr_leak_222\"}", "labels":[{"name":"env","value":"production"}]}`,
			forbidden: []string{"hdr_leak_111", "hdr_leak_222"},
			required:  []string{`\\\"value\\\":\\\"[REDACTED SECRET]\\\"`, `\"value\":\"[REDACTED SECRET]\"`, `"value":"production"`},
			isJSON:    true,
		},
		{
			name:      "truncated JSON-wrapped 1-vs-3 headers array with unclosed value preserves sibling labels and valid JSON",
			input:     `{"err":"headers: [{\"name\":\"A\",\"value\":\"hdr_leak_111\"}, {\\\"name\\\":\\\"B\\\",\\\"value\\\":\\\"hdr}]leak_222", "labels":[{"name":"env","value":"production"}]}`,
			forbidden: []string{"hdr_leak_111", "hdr}]leak_222"},
			required:  []string{`\"value\":\"[REDACTED SECRET]\"`, `\\\"value\\\":\\\"[REDACTED SECRET]`, `"value":"production"`},
			isJSON:    true,
		},
		{
			name:      "multiline pretty-printed LF JSON truncated authorization preserves sibling bracket",
			input:     "{\n  \"err\": \"authorization: [\\\"Bearer a_leak3\\\"\"\n,\n  \"next\": \"x]\"\n}",
			forbidden: []string{"a_leak3"},
			required:  []string{`\"Bearer [REDACTED TOKEN]\"`, `"next": "x]"`},
			isJSON:    true,
		},
		{
			name:      "multiline pretty-printed CRLF JSON truncated 3-vs-1 authorization preserves sibling bracket",
			input:     "{\r\n  \"err\": \"authorization: [\\\\\\\"Bearer a_leak3\\\\\\\", \\\"Basic c2VjcmV0_leak1\\\"\"\r\n,\r\n  \"next\": \"x]\"\r\n}",
			forbidden: []string{"a_leak3", "c2VjcmV0_leak1"},
			required:  []string{`\\\"Bearer [REDACTED TOKEN]\\\"`, `\"Basic [REDACTED SECRET]\"`, `"next": "x]"`},
			isJSON:    true,
		},
		{
			name:      "multiline pretty-printed CRLF JSON truncated 3-vs-1 headers preserves labels",
			input:     "{\r\n  \"err\": \"headers: [{\\\\\\\"name\\\\\\\":\\\\\\\"A\\\\\\\",\\\\\\\"value\\\\\\\":\\\\\\\"hdr_leak_111\\\\\\\"}, {\\\"name\\\":\\\"B\\\",\\\"value\\\":\\\"hdr_leak_222\\\"}\"\r\n,\r\n  \"labels\": [{\"name\": \"env\", \"value\": \"production\"}]\r\n}",
			forbidden: []string{"hdr_leak_111", "hdr_leak_222"},
			required:  []string{`\\\"value\\\":\\\"[REDACTED SECRET]\\\"`, `\"value\":\"[REDACTED SECRET]\"`, `"value": "production"`},
			isJSON:    true,
		},
		{
			name:      "JSON-wrapped 3-before-1 authorization with bracket literal before opaque token",
			input:     `{"err":"authorization: [\\\"Bearer a_leak3\\\", \"]\", \"opaque_secret_leak1\"]"}`,
			forbidden: []string{"a_leak3", "opaque_secret_leak1"},
			required:  []string{`\\\"Bearer [REDACTED TOKEN]\\\"`, `\"[REDACTED TOKEN]\"`},
			isJSON:    true,
		},
		{
			name:      "JSON-wrapped 3-before-1 authorization with comma-space literal before opaque token",
			input:     `{"err":"authorization: [\\\"Bearer a_leak3\\\", \", \", \"opaque_secret_leak1\"]"}`,
			forbidden: []string{"a_leak3", "opaque_secret_leak1"},
			required:  []string{`\\\"Bearer [REDACTED TOKEN]\\\"`, `\"[REDACTED TOKEN]\"`},
			isJSON:    true,
		},
		{
			name:      "JSON-wrapped 3-before-1 headers with brace-prefixed key",
			input:     `{"err":"headers: [{\\\"name\\\":\\\"A\\\",\\\"value\\\":\\\"hdr_leak_111\\\"}, {\"}name\":\"B\",\"value\":\"hdr_leak_222\"}]"}`,
			forbidden: []string{"hdr_leak_111", "hdr_leak_222"},
			required:  []string{`\\\"value\\\":\\\"[REDACTED SECRET]\\\"`, `\"value\":\"[REDACTED SECRET]\"`},
			isJSON:    true,
		},
		{
			name:      "single-quoted 1-before-0 headers with brace-prefixed key",
			input:     `{'err':'headers: [{\"name\":\"A\",\"value\":\"hdr_leak_111\"}, {"}name":"B","value":"hdr_leak_222"}]'}`,
			forbidden: []string{"hdr_leak_111", "hdr_leak_222"},
			required:  []string{`\"value\":\"[REDACTED SECRET]\"`, `"value":"[REDACTED SECRET]"`},
		},
		{
			name:      "single-quoted 1-before-0 authorization with bracket literal before opaque token",
			input:     `{'err':'authorization: [\"Bearer a_leak1\", "]", "opaque_secret_leak0"]'}`,
			forbidden: []string{"a_leak1", "opaque_secret_leak0"},
			required:  []string{`\"Bearer [REDACTED TOKEN]\"`, `"[REDACTED TOKEN]"`},
		},
		{
			name:      "single-quoted 1-before-0 authorization with comma literal before opaque token",
			input:     `{'err':'authorization: [\"Bearer a_leak1\", ",", "opaque_secret_leak0"]'}`,
			forbidden: []string{"a_leak1", "opaque_secret_leak0"},
			required:  []string{`\"Bearer [REDACTED TOKEN]\"`, `"[REDACTED TOKEN]"`},
		},
		{
			name:      "JSON-wrapped 3-before-1 authorization with brace comma-bracket and multiple opaque tokens",
			input:     `{"err":"authorization: [\\\"Bearer a_leak3\\\", \"}\", \", ]\", \",\", \"opaque_secret_leak2\"]"}`,
			forbidden: []string{"a_leak3", "opaque_secret_leak2"},
			required:  []string{`\\\"Bearer [REDACTED TOKEN]\\\"`, `\"[REDACTED TOKEN]\"`},
			isJSON:    true,
		},
		{
			name:      "truncated outer JSON array preserves sibling element",
			input:     `["authorization: [\"Bearer a_trunc\"", "next_elem"]`,
			forbidden: []string{"a_trunc"},
			required:  []string{`\"Bearer [REDACTED TOKEN]\"`, `"next_elem"`},
			isJSON:    true,
		},
		{
			name:      "truncated outer JSON object with comma-prefixed sibling key",
			input:     `{"err":"authorization: [\"Bearer a_trunc\"", ",foo":"bar]"}`,
			forbidden: []string{"a_trunc"},
			required:  []string{`\"Bearer [REDACTED TOKEN]\"`, `",foo":"bar]"`},
			isJSON:    true,
		},
		{
			name:      "truncated outer JSON object followed by second JSON object",
			input:     `{"err":"authorization: [\"Bearer a_trunc\""} {"other":"\"x\""}`,
			forbidden: []string{"a_trunc"},
			required:  []string{`\"Bearer [REDACTED TOKEN]\"`, `{"other":"\"x\""}`},
		},
		// Iteration 10 regression matrix: 2+ delimiter inner literals, truncated outer arrays, cross-path, prose, and unframed cases
		{
			name:      "JSON-wrapped 3-before-1 authorization with bracket-brace literal before opaque token",
			input:     `{"err":"authorization: [\\\"Bearer a_leak3\\\", \"]}\", \"opaque_secret_leak1\"]"}`,
			forbidden: []string{"a_leak3", "opaque_secret_leak1"},
			required:  []string{`\\\"Bearer [REDACTED TOKEN]\\\"`, `\"[REDACTED TOKEN]\"`},
			isJSON:    true,
		},
		{
			name:      "JSON-wrapped 3-before-1 authorization with bracket-comma literal before opaque token",
			input:     `{"err":"authorization: [\\\"Bearer a_leak3\\\", \"],\", \"opaque_secret_leak1\"]"}`,
			forbidden: []string{"a_leak3", "opaque_secret_leak1"},
			required:  []string{`\\\"Bearer [REDACTED TOKEN]\\\"`, `\"[REDACTED TOKEN]\"`},
			isJSON:    true,
		},
		{
			name:      "JSON-wrapped 3-before-1 authorization with double-bracket literal before opaque token",
			input:     `{"err":"authorization: [\\\"Bearer a_leak3\\\", \"]]\", \"opaque_secret_leak1\"]"}`,
			forbidden: []string{"a_leak3", "opaque_secret_leak1"},
			required:  []string{`\\\"Bearer [REDACTED TOKEN]\\\"`, `\"[REDACTED TOKEN]\"`},
			isJSON:    true,
		},
		{
			name:      "JSON-wrapped 3-before-1 authorization with comma-bracket-comma literal before opaque token",
			input:     `{"err":"authorization: [\\\"Bearer a_leak3\\\", \",],\", \"opaque_secret_leak1\"]"}`,
			forbidden: []string{"a_leak3", "opaque_secret_leak1"},
			required:  []string{`\\\"Bearer [REDACTED TOKEN]\\\"`, `\"[REDACTED TOKEN]\"`},
			isJSON:    true,
		},
		{
			name:      "JSON-wrapped 3-before-1 headers with brace-comma-prefixed key",
			input:     `{"err":"headers: [{\\\"name\\\":\\\"A\\\",\\\"value\\\":\\\"hdr_leak_111\\\"}, {\"},name\":\"B\",\"value\":\"hdr_leak_222\"}]"}`,
			forbidden: []string{"hdr_leak_111", "hdr_leak_222"},
			required:  []string{`\\\"value\\\":\\\"[REDACTED SECRET]\\\"`, `\"value\":\"[REDACTED SECRET]\"`},
			isJSON:    true,
		},
		{
			name:      "JSON-wrapped 3-before-1 headers with brace-bracket-prefixed key",
			input:     `{"err":"headers: [{\\\"name\\\":\\\"A\\\",\\\"value\\\":\\\"hdr_leak_111\\\"}, {\"}]name\":\"B\",\"value\":\"hdr_leak_222\"}]"}`,
			forbidden: []string{"hdr_leak_111", "hdr_leak_222"},
			required:  []string{`\\\"value\\\":\\\"[REDACTED SECRET]\\\"`, `\"value\":\"[REDACTED SECRET]\"`},
			isJSON:    true,
		},
		{
			name:      "single-quoted 1-before-0 authorization with bracket-brace literal before opaque token",
			input:     `{'err':'authorization: [\"Bearer a_leak1\", "]}", "opaque_secret_leak0"]'}`,
			forbidden: []string{"a_leak1", "opaque_secret_leak0"},
			required:  []string{`\"Bearer [REDACTED TOKEN]\"`, `"[REDACTED TOKEN]"`},
		},
		{
			name:      "single-quoted 1-before-0 authorization with bracket-comma literal before opaque token",
			input:     `{'err':'authorization: [\"Bearer a_leak1\", "],", "opaque_secret_leak0"]'}`,
			forbidden: []string{"a_leak1", "opaque_secret_leak0"},
			required:  []string{`\"Bearer [REDACTED TOKEN]\"`, `"[REDACTED TOKEN]"`},
		},
		{
			name:      "single-quoted 1-before-0 headers with brace-comma-prefixed key",
			input:     `{'err':'headers: [{\"name\":\"A\",\"value\":\"hdr_leak_111\"}, {"},name":"B","value":"hdr_leak_222"}]'}`,
			forbidden: []string{"hdr_leak_111", "hdr_leak_222"},
			required:  []string{`\"value\":\"[REDACTED SECRET]\"`, `"value":"[REDACTED SECRET]"`},
		},
		{
			name:      "single-quoted 1-before-0 headers with brace-bracket-prefixed key",
			input:     `{'err':'headers: [{\"name\":\"A\",\"value\":\"hdr_leak_111\"}, {"}]name":"B","value":"hdr_leak_222"}]'}`,
			forbidden: []string{"hdr_leak_111", "hdr_leak_222"},
			required:  []string{`\"value\":\"[REDACTED SECRET]\"`, `"value":"[REDACTED SECRET]"`},
		},
		{
			name:      "single-quoted m.bsLen=1 quoted authorization with shallower 0-bs Basic element",
			input:     `{'err':'\"authorization\": [\"Bearer a_leak1\", "Basic b_leak0"]'}`,
			forbidden: []string{"a_leak1", "b_leak0"},
			required:  []string{`\"Bearer [REDACTED TOKEN]\"`, `"Basic [REDACTED SECRET]"`},
		},
		{
			name:      "double-escaped 7-before-3 authorization with bracket-brace literal before opaque token",
			input:     `{"outer":"{\"err\":\"authorization: [\\\\\\\"Bearer a_leak7\\\\\\\", \\\"]}\\\", \\\"opaque_secret_leak3\\\"]\"}"}`,
			forbidden: []string{"a_leak7", "opaque_secret_leak3"},
			required:  []string{`\\\\\\\"Bearer [REDACTED TOKEN]\\\\\\\"`, `\\\"[REDACTED TOKEN]\\\"`},
			isJSON:    true,
		},
		{
			name:      "double-escaped 7-before-3 headers with brace-bracket-prefixed key",
			input:     `{"outer":"{\"err\":\"headers: [{\\\\\\\"name\\\\\\\":\\\\\\\"A\\\\\\\",\\\\\\\"value\\\\\\\":\\\\\\\"hdr_leak_111\\\\\\\"}, {\\\"}]name\\\":\\\"B\\\",\\\"value\\\":\\\"hdr_leak_222\\\"}]\"}"}`,
			forbidden: []string{"hdr_leak_111", "hdr_leak_222"},
			required:  []string{`\\\\\\\"value\\\\\\\":\\\\\\\"[REDACTED SECRET]\\\\\\\"`, `\\\"value\\\":\\\"[REDACTED SECRET]\\\"`},
			isJSON:    true,
		},
		{
			name:      "JSON-wrapped 3-before-1 token_spec with bracket-brace literal",
			input:     `{"err":"token_spec: {\\\"a\\\":\\\"1\\\", \"]}\", \"file\":\"/run/secrets/leak.json\"}"}`,
			forbidden: []string{"/run/secrets/leak.json"},
			required:  []string{`token_spec: \"[REDACTED TOKEN]\"`},
			isJSON:    true,
		},
		{
			name:      "JSON-wrapped 3-before-1 NSC_TOKEN_SPEC with bracket-brace literal",
			input:     `{"log":"env NSC_TOKEN_SPEC={\\\"a\\\":\\\"1\\\", \"]}\", \"file\":\"/run/secrets/leak.json\"} failed"}`,
			forbidden: []string{"/run/secrets/leak.json"},
			required:  []string{`NSC_TOKEN_SPEC=[REDACTED] failed`},
			isJSON:    true,
		},
		{
			name:      "truncated outer JSON array with comma-prefixed sibling",
			input:     `["authorization: [\"Bearer a_trunc\"", ",foo"]`,
			forbidden: []string{"a_trunc"},
			required:  []string{`["authorization: [\"Bearer [REDACTED TOKEN]\"", ",foo"]`},
			isJSON:    true,
		},
		{
			name:      "truncated outer JSON array with colon-prefixed sibling",
			input:     `["authorization: [\"Bearer a_trunc\"", ":foo"]`,
			forbidden: []string{"a_trunc"},
			required:  []string{`["authorization: [\"Bearer [REDACTED TOKEN]\"", ":foo"]`},
			isJSON:    true,
		},
		{
			name:      "truncated outer JSON array with rbracket-prefixed sibling",
			input:     `["authorization: [\"Bearer a_trunc\"", "]foo"]`,
			forbidden: []string{"a_trunc"},
			required:  []string{`["authorization: [\"Bearer [REDACTED TOKEN]\"", "]foo"]`},
			isJSON:    true,
		},
		{
			name:      "truncated outer JSON array with rbrace-prefixed sibling",
			input:     `["authorization: [\"Bearer a_trunc\"", "}foo"]`,
			forbidden: []string{"a_trunc"},
			required:  []string{`["authorization: [\"Bearer [REDACTED TOKEN]\"", "}foo"]`},
			isJSON:    true,
		},
		{
			name:      "truncated outer JSON array with comma-prefixed non-secret sibling",
			input:     `["authorization: [\"Bearer a_trunc\"", ",not_a_secret_elem"]`,
			forbidden: []string{"a_trunc"},
			required:  []string{`["authorization: [\"Bearer [REDACTED TOKEN]\"", ",not_a_secret_elem"]`},
			isJSON:    true,
		},
		{
			name:      "truncated nested JSON array with comma-prefixed sibling",
			input:     `{"outer":"[\"authorization: [\\\"Bearer a_trunc\\\"\", \",foo\"]"}`,
			forbidden: []string{"a_trunc"},
			required:  []string{`{"outer":"[\"authorization: [\\\"Bearer [REDACTED TOKEN]\\\"\", \",foo\"]"}`},
			isJSON:    true,
		},
		{
			name:      "truncated outer JSON array headers does not over-redact comma-prefixed sibling value",
			input:     `["headers: [{\"name\":\"A\",\"value\":\"hdr_1\"}", ",\"value\":\"non_secret\""]`,
			forbidden: []string{"hdr_1"},
			required:  []string{`["headers: [{\"name\":\"A\",\"value\":\"[REDACTED SECRET]\"}", ",\"value\":\"non_secret\""]`},
			isJSON:    true,
		},
		{
			name:      "truncated outer JSON array token_spec preserves comma-prefixed sibling",
			input:     `["token_spec: {\"token\":\"` + "nsrt_" + `tok_trunc\"", ",foo"]`,
			forbidden: []string{"tok_trunc"},
			required:  []string{`\"token\":\"[REDACTED TOKEN]\"`, `",foo"]`},
			isJSON:    true,
		},
		{
			name:      "truncated outer JSON object inside array with comma-only sibling",
			input:     `[{"err":"authorization: [\"Bearer a_trunc\""}, ","]`,
			forbidden: []string{"a_trunc"},
			required:  []string{`[{"err":"authorization: [\"Bearer [REDACTED TOKEN]\""}, ","]`},
			isJSON:    true,
		},
		{
			name:      "truncated outer JSON array with comma-space and opaque sibling",
			input:     `["authorization: [\"Bearer a_trunc\"", ", ", "opaque"]`,
			forbidden: []string{"a_trunc"},
			required:  []string{`["authorization: [\"Bearer [REDACTED TOKEN]\"", ", ", "opaque"]`},
			isJSON:    true,
		},
		{
			name:      "unframed mixed-depth authorization with comma-space element before opaque token",
			input:     `authorization: [\"Bearer a_leak1\", ", ", "opaque"]`,
			forbidden: []string{"a_leak1", "opaque"},
			required:  []string{`authorization: [\"Bearer [REDACTED TOKEN]\", "[REDACTED TOKEN]", "[REDACTED TOKEN]"]`},
		},
		{
			name:      "unframed mixed-depth authorization with bracket-brace element before opaque token",
			input:     `authorization: [\"Bearer a_leak1\", "]}", "opaque_secret_leak0"]`,
			forbidden: []string{"a_leak1", "opaque_secret_leak0"},
			required:  []string{`authorization: [\"Bearer [REDACTED TOKEN]\", "[REDACTED TOKEN]", "[REDACTED TOKEN]"]`},
		},
		{
			name:      "prose-prefixed JSON 3-before-1 authorization with bracket-brace literal",
			input:     `rpc error: code = InvalidArgument desc = {"err":"authorization: [\\\"Bearer a_leak3\\\", \"]}\", \"opaque_secret_leak1\"]"}`,
			forbidden: []string{"a_leak3", "opaque_secret_leak1"},
			required:  []string{`\\\"Bearer [REDACTED TOKEN]\\\"`, `\"[REDACTED TOKEN]\"`},
		},
		{
			name:      "apostrophe-prose-prefixed truncated JSON array preserves sibling",
			input:     `server's err: ["authorization: [\"Bearer a_trunc\"", ",foo"]`,
			forbidden: []string{"a_trunc"},
			required:  []string{`server's err: ["authorization: [\"Bearer [REDACTED TOKEN]\"", ",foo"]`},
		},
		{
			name:      "unclosed outer brace with stray quote before unframed authorization redacts all tokens",
			input:     `{"a":"unclosed; authorization: ["Bearer tok1", "Bearer tok2"]`,
			forbidden: []string{"tok1", "tok2"},
			required:  []string{`"Bearer [REDACTED TOKEN]"`, `"Bearer [REDACTED TOKEN]"`},
		},
		// Iteration 11 regression matrix: unclosedBraceTracker leak & nested failed-frame retention cases
		{
			name:      "iter11: unclosed token_spec prefixes before JSON-string-wrapped token_spec",
			input:     `token_spec: { {} token_spec: { {} {"err":"{\"token_spec\": {\"file\":\"/run/secrets/leak.json\"}}"}`,
			forbidden: []string{"/run/secrets/leak.json"},
			required:  []string{`{\"token_spec\": \"[REDACTED TOKEN]\"}`},
		},
		{
			name:      "iter11: unclosed NSC_TOKEN_SPEC prefixes before JSON-string-wrapped NSC_TOKEN_SPEC",
			input:     `NSC_TOKEN_SPEC={ {} NSC_TOKEN_SPEC={ {} {"err":"NSC_TOKEN_SPEC={\"file\":\"/run/secrets/leak.json\"}"}`,
			forbidden: []string{"/run/secrets/leak.json"},
			required:  []string{`{"err":"NSC_TOKEN_SPEC=[REDACTED]"}`},
		},
		{
			name:      "iter11: unclosed token_spec prefixes before single-quoted JSON token_spec",
			input:     `token_spec: { {} token_spec: { {} '{"err":"token_spec: {\"file\":\"/run/secrets/leak.json\"}"}'`,
			forbidden: []string{"/run/secrets/leak.json"},
			required:  []string{`token_spec: \"[REDACTED TOKEN]\"`},
		},
		{
			name:      "iter11: unclosed NSC_TOKEN_SPEC prefixes before single-quoted JSON NSC_TOKEN_SPEC",
			input:     `NSC_TOKEN_SPEC={ {} NSC_TOKEN_SPEC={ {} '{"err":"NSC_TOKEN_SPEC={\"file\":\"/run/secrets/leak.json\"}"}'`,
			forbidden: []string{"/run/secrets/leak.json"},
			required:  []string{`'{"err":"NSC_TOKEN_SPEC=[REDACTED]"}'`},
		},
		{
			name:      "iter11: unclosed token_spec prefixes before unframed single-quoted token_spec",
			input:     `token_spec: { {} token_spec: { {} 'token_spec: {"file":"/run/secrets/leak.json"}'`,
			forbidden: []string{"/run/secrets/leak.json"},
			required:  []string{`'token_spec: "[REDACTED TOKEN]"'`},
		},
		{
			name:      "iter11: unclosed NSC_TOKEN_SPEC prefixes before unframed single-quoted NSC_TOKEN_SPEC",
			input:     `NSC_TOKEN_SPEC={ {} NSC_TOKEN_SPEC={ {} 'NSC_TOKEN_SPEC={"file":"/run/secrets/leak.json"}'`,
			forbidden: []string{"/run/secrets/leak.json"},
			required:  []string{`'NSC_TOKEN_SPEC=[REDACTED]'`},
		},
		{
			name:      "iter11: unclosed token_spec prefixes before unframed double-quoted token_spec",
			input:     `token_spec: { {} token_spec: { {} "token_spec: {\"file\":\"/run/secrets/leak.json\"}"`,
			forbidden: []string{"/run/secrets/leak.json"},
			required:  []string{`"token_spec: \"[REDACTED TOKEN]\""`},
		},
		{
			name:      "iter11: unclosed token_spec with alternating quotes before valid quoted token_spec",
			input:     `token_spec: { token_spec: { " token_spec: {"file":"/run/secrets/leak.json"} "`,
			forbidden: []string{"/run/secrets/leak.json"},
			required:  []string{`token_spec: "[REDACTED TOKEN]"`},
		},
		{
			name:      "iter11: early quote abort does not skip inner unescaped token_spec",
			input:     `token_spec: { \"a token_spec: { "file": "/run/secrets/leak.json" }`,
			forbidden: []string{"/run/secrets/leak.json"},
			required:  []string{`token_spec: "[REDACTED TOKEN]"`},
		},
		{
			name:      "iter11: unclosed token_spec with ok string before escaped token_spec",
			input:     `token_spec: { "ok" token_spec: { \"file\":\"/run/secrets/leak.json\"}"`,
			forbidden: []string{"/run/secrets/leak.json"},
			required:  []string{`token_spec: \"[REDACTED TOKEN]\"`},
		},
		{
			name:      "iter11: valid inner JSON container inside failed outer JSON container still redacts",
			input:     `{"a": {"b": {"c": "authorization: [\"Bearer secret_123\"]"} INVALID}}`,
			forbidden: []string{"secret_123"},
			required:  []string{`"authorization: [\"Bearer [REDACTED TOKEN]\"]"`},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := redact.Secrets(tc.input)
			for _, f := range tc.forbidden {
				if strings.Contains(got, f) {
					t.Fatalf("SECURITY LEAK: %q survived redact.Secrets:\n%s", f, got)
				}
			}
			for _, req := range tc.required {
				if !strings.Contains(got, req) {
					t.Fatalf("expected %q in redacted output:\n%s", req, got)
				}
			}
			if tc.isJSON && !json.Valid([]byte(got)) {
				t.Fatalf("Secrets produced invalid JSON: %q", got)
			}
			if second := redact.Secrets(got); second != got {
				t.Fatalf("Secrets is not 2-pass idempotent:\nfirst:  %q\nsecond: %q", got, second)
			}
		})
	}

	t.Run("bounded linear performance on repeated unclosed headers", func(t *testing.T) {
		t.Parallel()
		n5k, n10k, n20k := 5000, 10000, 20000
		if raceEnabled {
			n5k, n10k, n20k = 1250, 2500, 5000
		}
		repeated := strings.Repeat("headers: [ ", n5k) + `{"name":"X","value":"` + otelPlain + `"`
		got := redact.Secrets(repeated)
		if !strings.HasPrefix(got, "headers: [ ") {
			t.Fatalf("unexpected output prefix: %q", got[:min(len(got), 40)])
		}
		repeatedWithLabels := strings.Repeat("headers: [ a\nlabels: [ b\n", n5k)
		got2 := redact.Secrets(repeatedWithLabels)
		if got2 != repeatedWithLabels {
			t.Fatalf("expected benign repeated headers/labels unchanged")
		}
		repeatedTokenSpec := strings.Repeat("token_spec: { ", n5k)
		if got3 := redact.Secrets(repeatedTokenSpec); got3 != repeatedTokenSpec {
			t.Fatalf("expected repeated unclosed token_spec unchanged")
		}
		repeatedTokenSpecClosedChild := strings.Repeat("token_spec: { {} ", n5k) + `token_spec: {"file":"/run/secrets/leak.json"}`
		got4 := redact.Secrets(repeatedTokenSpecClosedChild)
		if strings.Contains(got4, "/run/secrets/leak.json") || !strings.Contains(got4, "[REDACTED TOKEN]") {
			t.Fatalf("expected trailing closed token_spec redacted in linear pass: %q", got4[max(0, len(got4)-80):])
		}
		repeatedEnvSpec := strings.Repeat("NSC_TOKEN_SPEC={ ", n5k)
		if got5 := redact.Secrets(repeatedEnvSpec); got5 != repeatedEnvSpec {
			t.Fatalf("expected repeated unclosed NSC_TOKEN_SPEC unchanged")
		}
		repeatedEnvSpecClosedChild := strings.Repeat("NSC_TOKEN_SPEC={ {} ", n5k) + `NSC_TOKEN_SPEC={"file":"/run/secrets/leak.json"}`
		got6 := redact.Secrets(repeatedEnvSpecClosedChild)
		if strings.Contains(got6, "/run/secrets/leak.json") || !strings.Contains(got6, "NSC_TOKEN_SPEC=[REDACTED]") {
			t.Fatalf("expected trailing closed NSC_TOKEN_SPEC redacted in linear pass: %q", got6[max(0, len(got6)-80):])
		}
		repeatedUnclosedJSON := strings.Repeat(`{"a":"`, n5k)
		if got7 := redact.Secrets(repeatedUnclosedJSON); got7 != repeatedUnclosedJSON {
			t.Fatalf("expected repeated unclosed JSON unchanged")
		}

		// Iter 11 linear-time stress regressions: unbalanced quotes & deeply nested invalid JSON
		stressCases := []struct {
			name      string
			input     string
			forbidden []string
			required  []string
		}{
			{
				name:  "unbalanced_quote_token_spec_10000x",
				input: strings.Repeat("token_spec: { {} ", n10k) + `"`,
			},
			{
				name:  "unbalanced_single_quote_token_spec_10000x",
				input: strings.Repeat("token_spec: { {} ", n10k) + `'`,
			},
			{
				name:  "unbalanced_quote_nsc_token_spec_10000x",
				input: strings.Repeat("NSC_TOKEN_SPEC={ {} ", n10k) + `"`,
			},
			{
				name:  "alternating_quotes_token_spec_10000x",
				input: strings.Repeat("token_spec: { \" ", n10k),
			},
			{
				name:      "unbalanced_quote_token_spec_10000x_trailing_secret",
				input:     strings.Repeat("token_spec: { {} ", n10k) + `" token_spec: {"file":"/run/secrets/leak.json"}`,
				forbidden: []string{"/run/secrets/leak.json"},
				required:  []string{`token_spec: "[REDACTED TOKEN]"`},
			},
			{
				name:      "unbalanced_quote_nsc_token_spec_10000x_trailing_secret",
				input:     strings.Repeat("NSC_TOKEN_SPEC={ {} ", n10k) + `" NSC_TOKEN_SPEC={"file":"/run/secrets/leak.json"}`,
				forbidden: []string{"/run/secrets/leak.json"},
				required:  []string{`NSC_TOKEN_SPEC=[REDACTED]`},
			},
			{
				name:      "nested_invalid_json_10000x_with_trailing_auth",
				input:     strings.Repeat(`{"a":`, n10k) + `INVALID {"err":"authorization: [\"Bearer secret_123\"]"}`,
				forbidden: []string{"secret_123"},
				required:  []string{`authorization: [\"Bearer [REDACTED TOKEN]\"]`},
			},
			{
				name:  "nested_invalid_json_20000x_bang",
				input: strings.Repeat(`{"a":`, n20k) + `!`,
			},
		}
		for _, sc := range stressCases {
			start := time.Now()
			out := redact.Secrets(sc.input)
			elapsed := time.Since(start)
			if elapsed > 30*time.Second {
				t.Fatalf("%s took %v (expected linear-time execution, not quadratic)", sc.name, elapsed)
			}
			for _, f := range sc.forbidden {
				if strings.Contains(out, f) {
					t.Fatalf("%s: SECURITY LEAK %q survived redact.Secrets", sc.name, f)
				}
			}
			for _, req := range sc.required {
				if !strings.Contains(out, req) {
					t.Fatalf("%s: expected %q in redacted output tail %q", sc.name, req, out[max(0, len(out)-120):])
				}
			}
			if len(sc.forbidden) == 0 && len(sc.required) == 0 && out != sc.input {
				t.Fatalf("%s: expected benign unclosed input unchanged", sc.name)
			}
		}
	})
}

func TestSecrets_NestedJSON_TruncatedLiteralBackslash_InnerOuterJSONValid(t *testing.T) {
	t.Parallel()

	// Helper to construct N-level nested JSON objects deterministically via json.Marshal
	// so every test input is guaranteed valid JSON at all nesting depths.
	wrapJSON := func(key string, val string) string {
		b, err := json.Marshal(map[string]string{key: val})
		if err != nil {
			t.Fatalf("marshal %s: %v", key, err)
		}
		return string(b)
	}
	wrapJSONWithSibling := func(key string, val string, sibKey string, sibVal string) string {
		// Deterministic key order using struct
		b, err := json.Marshal(struct {
			Err  string `json:"err,omitempty"`
			L2   string `json:"l2,omitempty"`
			Next string `json:"next"`
		}{})
		_ = b
		if err != nil {
			t.Fatal(err)
		}
		if key == "err" {
			b, err = json.Marshal(struct {
				Err  string `json:"err"`
				Next string `json:"next"`
			}{Err: val, Next: sibVal})
		} else {
			b, err = json.Marshal(struct {
				L2   string `json:"l2"`
				Next string `json:"next"`
			}{L2: val, Next: sibVal})
		}
		if err != nil {
			t.Fatalf("marshal %s+%s: %v", key, sibKey, err)
		}
		return string(b)
	}

	// Build 3-level nested JSON (bsLen = 7) cases cleanly:
	// Level 2 (inside l2) has truncated depth-1 (\" -> in l1 becomes \\\" -> in l0 becomes \\\\\\\"):
	// - bCount=11 (outerBS=3): l2 ends in "\\" (2 backslashes in l2 -> 4 in l1 -> 8 in l0) before l2 closing \" (1 in l1 -> 3 in l0) => 8+3 = 11.
	l2TruncHeaders := `headers: [{\"name\":\"A\",\"value\":\"hdr_leak_333\`
	l2TruncAuth := `authorization: [\"opaque_secret_tok_777\`
	// In l2 (err string inside l2 object):
	l1WithL2Headers11 := wrapJSON("l2", wrapJSONWithSibling("err", l2TruncHeaders, "next", "v"))
	l0Headers11 := wrapJSON("l1", l1WithL2Headers11)
	l1WithL2Auth11 := wrapJSON("l2", wrapJSONWithSibling("err", l2TruncAuth, "next", "v"))
	l0Auth11 := wrapJSON("l1", l1WithL2Auth11)

	// - bCount=9 (outerBS=1) and bCount=13 (outerBS=1) under bsLen=7:
	// l1 ("l2" inside l1 object) ends in "\\" (2 literal backslashes in l1 -> 4 in l0? No: 1 literal backslash in l1 is "\\" in l1 -> "\\\\" in l0 = 4; 2 literal backslashes in l1 is "\\\\" in l1 -> "\\\\\\\\" in l0 = 8, plus \" closing l1 = 9! 3 literal backslashes in l1 = 12 + 1 = 13!).
	// Wait: inside l1 JSON, l2 is already marshaled once: `{"l2":"{\"err\":\"headers: [{\\\"name\\\":\\\"A\\\",\\\"value\\\":\\\"hdr_leak_333\\\\`
	// If l1's "l2" value itself is truncated with 2 trailing backslashes `\\` (i.e. `\\\\` in l1 JSON) before `"l2"`'s closing `"` in l1, then marshaling l1 inside l0 gives 8+1 = 9 backslashes!
	// Even simpler: use wrapJSON("l1", wrapJSONWithSibling("l2", `{"err":"headers: [{\"name\":\"A\",\"value\":\"hdr_leak_333\\`, "next", "v")) ->
	// Wait: inside wrapJSONWithSibling("l2", ...), json.Marshal adds 2*2=4 backslashes for `\\` (plus `\"`? No, raw string ends in `\\`, so marshaled in l1 it ends in `\\\\"` -> in l0 `\\\\\\\\\"` = 9 backslashes!).
	l0Headers9 := wrapJSON("l1", wrapJSONWithSibling("l2", `{"err":"headers: [{\"name\":\"A\",\"value\":\"hdr_leak_333\\`, "next", "v"))
	l0Headers13 := wrapJSON("l1", wrapJSONWithSibling("l2", `{"err":"headers: [{\"name\":\"A\",\"value\":\"hdr_leak_333\\\`, "next", "v"))
	l0Auth9 := wrapJSON("l1", wrapJSONWithSibling("l2", `{"err":"authorization: [\"opaque_secret_tok_777\\`, "next", "v"))

	cases := []struct {
		name         string
		input        string
		forbidden    []string
		required     []string
		nestedLevels int // number of nested JSON string fields to unwrap and validate
	}{
		{
			name:         "Finding2: 2-level truncated headers bCount=5 with sibling",
			input:        `{"outer":"{\"err\":\"headers: [{\\\"name\\\":\\\"A\\\",\\\"value\\\":\\\"hdr_leak_111\\\\\", \"next\":\"v\"}"}`,
			forbidden:    []string{"hdr_leak_111"},
			required:     []string{`\\\"value\\\":\\\"[REDACTED SECRET]\", \"next\":\"v\"`},
			nestedLevels: 1,
		},
		{
			name:         "Finding2: 2-level truncated opaque authorization bCount=5 with sibling",
			input:        `{"outer":"{\"err\":\"authorization: [\\\"opaque_secret_tok_123\\\\\", \"next\":\"v\"}"}`,
			forbidden:    []string{"opaque_secret_tok_123"},
			required:     []string{`authorization: [\\\"[REDACTED TOKEN]\", \"next\":\"v\"`},
			nestedLevels: 1,
		},
		{
			name:         "Finding2: 2-level truncated headers bCount=5 without sibling",
			input:        `{"outer":"{\"err\":\"headers: [{\\\"name\\\":\\\"A\\\",\\\"value\\\":\\\"hdr_leak_111\\\\\"}"}`,
			forbidden:    []string{"hdr_leak_111"},
			required:     []string{`{\"err\":\"headers: [{\\\"name\\\":\\\"A\\\",\\\"value\\\":\\\"[REDACTED SECRET]\"}"`},
			nestedLevels: 1,
		},
		{
			name:         "Finding2: 2-level truncated headers bCount=9 (2 literal backslashes) with sibling",
			input:        `{"outer":"{\"err\":\"headers: [{\\\"name\\\":\\\"A\\\",\\\"value\\\":\\\"hdr_leak_111\\\\\\\\\", \"next\":\"v\"}"}`,
			forbidden:    []string{"hdr_leak_111"},
			required:     []string{`\\\"value\\\":\\\"[REDACTED SECRET]\", \"next\":\"v\"`},
			nestedLevels: 1,
		},
		{
			name:         "Finding2: mixed 1-before-3 truncated headers bCount=5 with sibling",
			input:        `{"outer":"{\"err\":\"headers: [{\\\"name\\\":\\\"A\\\",\\\"value\\\":\\\"hdr_1\\\"}, {\\\"name\\\":\\\"B\\\",\\\"value\\\":\\\"hdr_2\\\\\", \"next\":\"v\"}"}`,
			forbidden:    []string{"hdr_1", "hdr_2"},
			required:     []string{`\\\"value\\\":\\\"[REDACTED SECRET]\", \"next\":\"v\"`},
			nestedLevels: 1,
		},
		{
			name:         "Finding2: 3-level standalone token field bCount=5 with sibling",
			input:        wrapJSON("l1", wrapJSONWithSibling("l2", `{"token":"opaque_secret_tok_123\`, "next", "v")),
			forbidden:    []string{"opaque_secret_tok_123"},
			required:     []string{`{\\\"token\\\":\\\"[REDACTED TOKEN]\"`, `\"next\":\"v\"`},
			nestedLevels: 1,
		},
		{
			name:         "Finding2: 3-level bsLen=7 truncated headers bCount=11 (outerBS=3)",
			input:        l0Headers11,
			forbidden:    []string{"hdr_leak_333"},
			required:     []string{`[REDACTED SECRET]`, `\\\"next\\\"`},
			nestedLevels: 2,
		},
		{
			name:         "Finding2: 3-level bsLen=7 truncated authorization bCount=11 (outerBS=3)",
			input:        l0Auth11,
			forbidden:    []string{"opaque_secret_tok_777"},
			required:     []string{`[REDACTED TOKEN]`, `\\\"next\\\"`},
			nestedLevels: 2,
		},
		{
			name:         "Finding2: 3-level bsLen=7 truncated headers bCount=9 (outerBS=1)",
			input:        l0Headers9,
			forbidden:    []string{"hdr_leak_333"},
			required:     []string{`[REDACTED SECRET]`, `\"next\"`},
			nestedLevels: 1,
		},
		{
			name:         "Finding2: 3-level bsLen=7 truncated headers bCount=13 (outerBS=1)",
			input:        l0Headers13,
			forbidden:    []string{"hdr_leak_333"},
			required:     []string{`[REDACTED SECRET]`, `\"next\"`},
			nestedLevels: 1,
		},
		{
			name:         "Finding2: 3-level bsLen=7 truncated authorization bCount=9 (outerBS=1)",
			input:        l0Auth9,
			forbidden:    []string{"opaque_secret_tok_777"},
			required:     []string{`[REDACTED TOKEN]`, `\"next\"`},
			nestedLevels: 1,
		},
		{
			name:         "Non-truncated depth-2 literal backslash bCount=11 and embedded quote bCount=7 still close cleanly",
			input:        `{"outer":"{\"err\":\"headers: [{\\\"name\\\":\\\"A\\\",\\\"value\\\":\\\"hdr_bs_11\\\\\\\\\\\\\\\"}, {\\\"name\\\":\\\"B\\\",\\\"value\\\":\\\"hdr_q_7\\\\\\\"tail\\\"}]\"}"}`,
			forbidden:    []string{"hdr_bs_11", "hdr_q_7", "tail"},
			required:     []string{`\\\"value\\\":\\\"[REDACTED SECRET]\\\"`},
			nestedLevels: 1,
		},
		{
			name:         "Iter10: nested truncated JSON array preserves comma-prefixed sibling and inner/outer valid JSON",
			input:        `{"outer":"[\"authorization: [\\\"Bearer a_trunc\\\"\", \",foo\"]"}`,
			forbidden:    []string{"a_trunc"},
			required:     []string{`\\\"Bearer [REDACTED TOKEN]\\\"`, `\",foo\"`},
			nestedLevels: 1,
		},
		{
			name:         "Iter10: nested truncated JSON array headers preserves non_secret sibling and inner/outer valid JSON",
			input:        wrapJSON("outer", `["headers: [{\"name\":\"A\",\"value\":\"hdr_1\"}", ",\"value\":\"non_secret\""]`),
			forbidden:    []string{"hdr_1"},
			required:     []string{`\\\"value\\\":\\\"[REDACTED SECRET]\\\"`, `non_secret`},
			nestedLevels: 1,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if !json.Valid([]byte(tc.input)) {
				t.Fatalf("test setup error: input is not valid JSON: %s", tc.input)
			}
			got := redact.Secrets(tc.input)
			for _, f := range tc.forbidden {
				if strings.Contains(got, f) {
					t.Fatalf("SECURITY LEAK: %q survived redact.Secrets:\n%s", f, got)
				}
			}
			for _, req := range tc.required {
				if !strings.Contains(got, req) {
					t.Fatalf("expected %q in redacted output:\n%s", req, got)
				}
			}
			if !json.Valid([]byte(got)) {
				t.Fatalf("Secrets produced invalid outer JSON: %s", got)
			}
			// Unwrap and verify inner JSON levels.
			cur := got
			for lvl := 1; lvl <= tc.nestedLevels; lvl++ {
				var m map[string]string
				if err := json.Unmarshal([]byte(cur), &m); err != nil {
					t.Fatalf("level %d JSON unmarshal failed: %v\npayload: %s", lvl, err, cur)
				}
				var next string
				for _, k := range []string{"outer", "l1", "l2"} {
					if v, ok := m[k]; ok {
						next = v
						break
					}
				}
				if next == "" {
					t.Fatalf("level %d missing wrapped key in %+v", lvl, m)
				}
				if !json.Valid([]byte(next)) {
					t.Fatalf("Secrets produced invalid inner JSON at level %d: %s", lvl, next)
				}
				cur = next
			}
			if second := redact.Secrets(got); second != got {
				t.Fatalf("Secrets is not 2-pass idempotent:\nfirst:  %q\nsecond: %q", got, second)
			}
		})
	}
}

func TestSecrets_Iter12_EscapedEnvVars_And_ChildLabels(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		input     string
		forbidden []string
		required  []string
		isJSON    bool
		nested    bool
	}{
		// Finding 1: Escaped-quote env vars & unquoted backslash handling
		{
			name:      "c1_nsc_token_escaped_dquote",
			input:     `{"err": "env NSC_TOKEN=\"SECRET_ENV_TOK_1\" failed"}`,
			forbidden: []string{"SECRET_ENV_TOK_1"},
			required:  []string{`NSC_TOKEN=[REDACTED]`},
			isJSON:    true,
		},
		{
			name:      "c1_nsc_token_file_escaped_dquote",
			input:     `{"err": "env NSC_TOKEN_FILE=\"/run/secrets/SECRET_FILE_3\" failed"}`,
			forbidden: []string{"SECRET_FILE_3", "/run/secrets/"},
			required:  []string{`NSC_TOKEN_FILE=[REDACTED]`},
			isJSON:    true,
		},
		{
			name:      "c1_nsc_partner_token_escaped_dquote",
			input:     `{"err": "env NSC_PARTNER_TOKEN=\"SECRET_PARTNER_4\" failed"}`,
			forbidden: []string{"SECRET_PARTNER_4"},
			required:  []string{`NSC_PARTNER_TOKEN=[REDACTED]`},
			isJSON:    true,
		},
		{
			name:      "c1_nsc_trusted_jwt_escaped_dquote",
			input:     `{"err": "env NSC_TRUSTED_JWT=\"SECRET_TRUSTED_5\" failed"}`,
			forbidden: []string{"SECRET_TRUSTED_5"},
			required:  []string{`NSC_TRUSTED_JWT=[REDACTED]`},
			isJSON:    true,
		},
		{
			name:      "c1_cache_password_escaped_dquote",
			input:     `{"err": "env CACHE_PASSWORD=\"SECRET_CACHE_PW_6\" failed"}`,
			forbidden: []string{"SECRET_CACHE_PW_6"},
			required:  []string{`CACHE_PASSWORD=[REDACTED]`},
			isJSON:    true,
		},
		{
			name:      "c1_gpg_private_key_escaped_dquote",
			input:     `{"err": "env GPG_PRIVATE_KEY=\"SECRET_GPG_KEY_7\" failed"}`,
			forbidden: []string{"SECRET_GPG_KEY_7"},
			required:  []string{`GPG_PRIVATE_KEY=[REDACTED]`},
			isJSON:    true,
		},
		{
			name:      "c1_tf_var_nsc_escaped_dquote",
			input:     `{"err": "env TF_VAR_nsc_oidc_token=\"SECRET_TFVAR_8\" failed"}`,
			forbidden: []string{"SECRET_TFVAR_8"},
			required:  []string{`TF_VAR_nsc_oidc_token=[REDACTED]`},
			isJSON:    true,
		},
		{
			name:      "c1_nsc_token_escaped_3bs_dquote",
			input:     `{"err": "env NSC_TOKEN=\\\"SECRET_ESC3_9\\\" failed"}`,
			forbidden: []string{"SECRET_ESC3_9"},
			required:  []string{`NSC_TOKEN=[REDACTED]`},
			isJSON:    true,
		},
		{
			name:      "c1_nsc_token_escaped_squote",
			input:     `{"err": "env NSC_TOKEN=\'SECRET_ESCSQ_10\' failed"}`,
			forbidden: []string{"SECRET_ESCSQ_10"},
			required:  []string{`NSC_TOKEN=[REDACTED]`},
			isJSON:    false,
		},
		{
			name:      "c1_nsc_token_unquoted_with_backslash",
			input:     `NSC_TOKEN=foo\barSECRET_BS_UNQUOTED_11 ok`,
			forbidden: []string{"SECRET_BS_UNQUOTED_11", `foo\bar`},
			required:  []string{`NSC_TOKEN=[REDACTED] ok`},
		},
		{
			name:      "c1_nsc_token_truncated_escaped_dquote_in_json",
			input:     `{"err": "env NSC_TOKEN=\"SECRET_TRUNC_12", "next": "keep_me"}`,
			forbidden: []string{"SECRET_TRUNC_12"},
			required:  []string{`NSC_TOKEN=[REDACTED]`, `"next": "keep_me"`},
			isJSON:    true,
		},
		{
			name:      "c1_nsc_token_truncated_escaped_squote_in_json",
			input:     `{"err": "env NSC_TOKEN=\\'SECRET_TRUNC_SQ_13", "next": "keep_me"}`,
			forbidden: []string{"SECRET_TRUNC_SQ_13"},
			required:  []string{`NSC_TOKEN=[REDACTED]`, `"next": "keep_me"`},
			isJSON:    true,
		},
		{
			name:      "c1_nsc_token_truncated_3bs_in_nested_json",
			input:     `{"outer":"{\"err\":\"env NSC_TOKEN=\\\"SECRET_TRUNC_NESTED_14\\\\\", \"next\":\"keep_me\"}"}`,
			forbidden: []string{"SECRET_TRUNC_NESTED_14"},
			required:  []string{`NSC_TOKEN=[REDACTED]`, `\"next\":\"keep_me\"`},
			isJSON:    true,
			nested:    true,
		},
		{
			name:      "c1_nsc_token_unquoted_before_escaped_quote_preserved",
			input:     `{"log":"env NSC_TOKEN=my_secret\"}"}`,
			forbidden: []string{"my_secret"},
			required:  []string{`{"log":"env NSC_TOKEN=[REDACTED]\"}"}`},
			isJSON:    true,
		},
		// Finding 2: Child labels / resource_attributes inside closed containers
		{
			name:      "c2_headers_obj_with_child_labels_before_value",
			input:     `{"headers": {"labels": {"env": "prod", "value": "keep_label_val"}, "value": "SECRET_HDR_AFTER_LABELS"}}`,
			forbidden: []string{"SECRET_HDR_AFTER_LABELS"},
			required:  []string{`"value": "keep_label_val"`, `"value": "[REDACTED SECRET]"`},
			isJSON:    true,
		},
		{
			name:      "c2_headers_obj_with_child_resattrs_before_static",
			input:     `{"headers": {"resource_attributes": {"svc": "api", "static": "keep_ra_static"}, "static": "SECRET_STATIC_AFTER_RESATTR"}}`,
			forbidden: []string{"SECRET_STATIC_AFTER_RESATTR"},
			required:  []string{`"static": "keep_ra_static"`, `"static": "[REDACTED SECRET]"`},
			isJSON:    true,
		},
		{
			name:      "c2_inject_obj_with_child_labels_before_value",
			input:     `{"inject": {"labels": {"env": "prod", "value": "keep_label_val"}, "value": "SECRET_INJECT_AFTER_LABELS"}}`,
			forbidden: []string{"SECRET_INJECT_AFTER_LABELS"},
			required:  []string{`"value": "keep_label_val"`, `"value": "[REDACTED SECRET]"`},
			isJSON:    true,
		},
		{
			name:      "c2_headers_arr_with_labels_elem_before_value_elem",
			input:     `{"headers": [{"labels": {"env": "prod", "value": "keep_label_val"}}, {"name": "X-Auth", "value": "SECRET_ARR_AFTER_LABELS"}]}`,
			forbidden: []string{"SECRET_ARR_AFTER_LABELS"},
			required:  []string{`"value": "keep_label_val"`, `"value": "[REDACTED SECRET]"`},
			isJSON:    true,
		},
		{
			name:      "c2_escaped_headers_obj_with_child_labels",
			input:     `{"err": "{\"headers\":{\"labels\":{\"a\":\"b\",\"value\":\"keep_label_val\"},\"value\":\"SECRET_ESC_AFTER_LABELS\"}}"}`,
			forbidden: []string{"SECRET_ESC_AFTER_LABELS"},
			required:  []string{`\"value\":\"keep_label_val\"`, `\"value\":\"[REDACTED SECRET]\"`},
			isJSON:    true,
		},
		{
			name:      "value_from_with_child_labels_before_static",
			input:     `{"value_from": {"labels": {"a": "b", "static": "keep_label_val"}, "static": "SECRET_VF_AFTER_LABELS"}}`,
			forbidden: []string{"SECRET_VF_AFTER_LABELS"},
			required:  []string{`"static": "keep_label_val"`, `"static": "[REDACTED SECRET]"`},
			isJSON:    true,
		},
		{
			name:      "auth_array_with_labels_before_basic",
			input:     `{"authorization": [{"labels": "x"}, "Basic SECRET_AUTH_ARR_BASIC"]}`,
			forbidden: []string{"SECRET_AUTH_ARR_BASIC"},
			required:  []string{`{"labels": "x"}`, `"Basic [REDACTED SECRET]"`},
			isJSON:    true,
		},
		{
			name:      "auth_array_with_labels_before_short_bearer",
			input:     `{"authorization": [{"labels": "x"}, "Bearer short123"]}`,
			forbidden: []string{"short123"},
			required:  []string{`{"labels": "x"}`, `"Bearer [REDACTED TOKEN]"`},
			isJSON:    true,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := redact.Secrets(tc.input)
			for _, f := range tc.forbidden {
				if strings.Contains(got, f) {
					t.Fatalf("SECURITY LEAK: %q survived redact.Secrets:\n%s", f, got)
				}
			}
			for _, req := range tc.required {
				if !strings.Contains(got, req) {
					t.Fatalf("expected %q in redacted output:\n%s", req, got)
				}
			}
			if tc.isJSON {
				if !json.Valid([]byte(got)) {
					t.Fatalf("Secrets produced invalid outer JSON: %s", got)
				}
				if tc.nested {
					var m map[string]string
					if err := json.Unmarshal([]byte(got), &m); err != nil {
						t.Fatalf("outer unmarshal failed: %v", err)
					}
					if !json.Valid([]byte(m["outer"])) {
						t.Fatalf("Secrets produced invalid inner JSON: %s", m["outer"])
					}
				}
			}
			if second := redact.Secrets(got); second != got {
				t.Fatalf("Secrets is not 2-pass idempotent:\nfirst:  %q\nsecond: %q", got, second)
			}
		})
	}

	t.Run("linear scaling on repeated unclosed headers and authorization with labels", func(t *testing.T) {
		t.Parallel()
		n5k, n10k := 5000, 10000
		if raceEnabled {
			n5k, n10k = 1250, 2500
		}
		for _, tc := range []struct {
			name   string
			input  string
			secret string
		}{
			{
				name:  "headers_with_labels_10000x",
				input: strings.Repeat("headers: [ a\nlabels: [ b\n", n10k),
			},
			{
				name:  "authorization_with_labels_5000x",
				input: strings.Repeat("authorization: [ a\nlabels: [ b\n", n5k),
			},
			{
				name:   "closed_labels_elems_in_headers_5000x",
				input:  `{"headers": [` + strings.Repeat(`{"labels": {"env": "prod", "value": "keep_label_val"}}, `, n5k) + `{"name":"X","value":"SECRET_HDR_SCALE"}]}`,
				secret: "SECRET_HDR_SCALE",
			},
			{
				name:  "nested_unclosed_labels_in_headers_5000x",
				input: "headers: [ " + strings.Repeat("labels: [ ", n5k) + `{"name":"X","value":"keep_label_val"} ]`,
			},
		} {
			start := time.Now()
			got := redact.Secrets(tc.input)
			elapsed := time.Since(start)
			t.Logf("%s took %v (len=%d)", tc.name, elapsed, len(tc.input))
			if elapsed > 30*time.Second {
				t.Fatalf("%s took %v (expected linear-time execution)", tc.name, elapsed)
			}
			if tc.secret != "" && strings.Contains(got, tc.secret) {
				t.Fatalf("%s: leaked secret", tc.name)
			}
			if strings.Contains(tc.input, "keep_label_val") && !strings.Contains(got, "keep_label_val") {
				t.Fatalf("%s: redacted keep_label_val", tc.name)
			}
		}
	})
}

func TestSecrets_Iter13_NoteLabels_TruncChildLabels_EscSquote(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		input     string
		forbidden []string
		required  []string
		isJSON    bool
		innerKey  string
	}{
		// Finding 1: string-embedded labels / resource_attributes inside containers
		{
			name:      "bypass1a_hdr_note_labels_brace",
			input:     `{"headers": {"note": "labels: {", "value": "SECRET_BYPASS_1A"}}`,
			forbidden: []string{"SECRET_BYPASS_1A"},
			required:  []string{`"note": "labels: {"`, `"value": "[REDACTED SECRET]"`},
			isJSON:    true,
		},
		{
			name:      "bypass1b_hdr_note_labels_bracket_unclosed",
			input:     `{"headers": {"note": "labels: [ unclosed", "value": "SECRET_BYPASS_1B"}}`,
			forbidden: []string{"SECRET_BYPASS_1B"},
			required:  []string{`"note": "labels: [ unclosed"`, `"value": "[REDACTED SECRET]"`},
			isJSON:    true,
		},
		{
			name:      "bypass1c_inject_note_resattr_brace",
			input:     `{"inject": {"note": "resource_attributes: {", "value": "SECRET_BYPASS_1C"}}`,
			forbidden: []string{"SECRET_BYPASS_1C"},
			required:  []string{`"note": "resource_attributes: {"`, `"value": "[REDACTED SECRET]"`},
			isJSON:    true,
		},
		{
			name:      "bypass1d_value_from_note_labels_brace",
			input:     `{"value_from": {"note": "labels: {", "static": "SECRET_BYPASS_1D"}}`,
			forbidden: []string{"SECRET_BYPASS_1D"},
			required:  []string{`"note": "labels: {"`, `"static": "[REDACTED SECRET]"`},
			isJSON:    true,
		},
		{
			name:      "escaped_hdr_note_labels_brace",
			input:     `{"err": "{\"headers\":{\"note\":\"labels: {\",\"value\":\"SECRET_ESC_NOTE_LABELS\"}}"}`,
			forbidden: []string{"SECRET_ESC_NOTE_LABELS"},
			required:  []string{`\"note\":\"labels: {\"`, `\"value\":\"[REDACTED SECRET]\"`},
			isJSON:    true,
			innerKey:  "err",
		},
		{
			name:      "escaped_hdr_note_labels_bracket",
			input:     `{"err": "{\"headers\":{\"note\":\"labels: [\",\"value\":\"SECRET_ESC_NOTE_BRACKET\"}}"}`,
			forbidden: []string{"SECRET_ESC_NOTE_BRACKET"},
			required:  []string{`\"note\":\"labels: [\"`, `\"value\":\"[REDACTED SECRET]\"`},
			isJSON:    true,
			innerKey:  "err",
		},
		{
			name:      "hdr_note_labels_and_real_child_labels_preserved",
			input:     `{"headers": {"note": "labels: {", "labels": {"env": "prod", "value": "keep_label_val"}, "value": "SECRET_MIXED_1"}}`,
			forbidden: []string{"SECRET_MIXED_1"},
			required:  []string{`"note": "labels: {"`, `"value": "keep_label_val"`, `"value": "[REDACTED SECRET]"`},
			isJSON:    true,
		},
		// Finding 2: truncated/unclosed {...} containers with child labels / resource_attributes
		{
			name:      "bypass2a_trunc_hdr_child_labels",
			input:     `{"headers": {"labels": {"env": "prod", "value": "keep_label_val"}, "value": "SECRET_BYPASS_2A"`,
			forbidden: []string{"SECRET_BYPASS_2A"},
			required:  []string{`"value": "keep_label_val"`, `"value": "[REDACTED SECRET]"`},
		},
		{
			name:      "bypass2b_trunc_inject_child_labels",
			input:     `{"inject": {"labels": {"env": "prod", "value": "keep_label_val"}, "value": "SECRET_BYPASS_2B"`,
			forbidden: []string{"SECRET_BYPASS_2B"},
			required:  []string{`"value": "keep_label_val"`, `"value": "[REDACTED SECRET]"`},
		},
		{
			name:      "bypass2c_trunc_vf_child_resattr",
			input:     `{"value_from": {"resource_attributes": {"env": "prod", "static": "keep_label_val"}, "static": "SECRET_BYPASS_2C"`,
			forbidden: []string{"SECRET_BYPASS_2C"},
			required:  []string{`"static": "keep_label_val"`, `"static": "[REDACTED SECRET]"`},
		},
		{
			name:      "bypass2d_trunc_esc_hdr_child_labels",
			input:     `{"err": "{\"headers\":{\"labels\":{\"env\":\"prod\",\"value\":\"keep_label_val\"},\"value\":\"SECRET_BYPASS_2D\"", "next": "keep"}`,
			forbidden: []string{"SECRET_BYPASS_2D"},
			required:  []string{`\"value\":\"keep_label_val\"`, `\"value\":\"[REDACTED SECRET]\"`, `"next": "keep"`},
			isJSON:    true,
		},
		{
			name:      "prototext_hdr_child_labels_trunc_quoted",
			input:     "\"headers {\n  labels {\n    value: \\\"keep_label\\\"\n  }\n  value: \\\"SECRET_PROTO_TRUNC\\\"\"",
			forbidden: []string{"SECRET_PROTO_TRUNC"},
			required:  []string{`value: \"keep_label\"`, `value: \"[REDACTED SECRET]\"`},
		},
		{
			name:      "prototext_hdr_child_labels_trunc_raw",
			input:     "settings {\n  headers {\n    labels {\n      value: \"keep_label\"\n    }\n    value: \"SECRET_PROTO_TRUNC_RAW\"",
			forbidden: []string{"SECRET_PROTO_TRUNC_RAW"},
			required:  []string{`value: "keep_label"`, `value: "[REDACTED SECRET]"`},
		},
		{
			name:      "prototext_hdr_outer_sibling_labels_preserved",
			input:     "headers {\n  value: \"SECRET_PROTO_SIB\"\nlabels {\n  value: \"keep_label\"\n}",
			forbidden: []string{"SECRET_PROTO_SIB"},
			required:  []string{`value: "[REDACTED SECRET]"`, `value: "keep_label"`},
		},
		// Finding 3: even-backslash escaped single quote outside valid JSON span
		{
			name:      "env_escaped_2bs_squote_plain",
			input:     `env NSC_TOKEN=\\'SECRET_7\\' failed`,
			forbidden: []string{"SECRET_7"},
			required:  []string{`env NSC_TOKEN=[REDACTED] failed`},
		},
		{
			name:      "env_escaped_2bs_squote_broken_json",
			input:     `{"broken": unquoted, "err": "env NSC_TOKEN=\\'SECRET_8\\' failed"}`,
			forbidden: []string{"SECRET_8"},
			required:  []string{`"err": "env NSC_TOKEN=[REDACTED] failed"`},
		},
		// 16391c41 Caveat: mismatched bare single quote inside JSON "..." span
		{
			name:      "env_escaped_2bs_squote_mismatched_bare_squote_closed",
			input:     `{"err": "env NSC_TOKEN=\\'SECRET'LEAK\\'", "next": "keep"}`,
			forbidden: []string{"SECRET", "LEAK"},
			required:  []string{`"err": "env NSC_TOKEN=[REDACTED]"`, `"next": "keep"`},
			isJSON:    true,
		},
		{
			name:      "env_escaped_2bs_squote_mismatched_bare_squote_trunc",
			input:     `{"err": "env NSC_TOKEN=\\'SECRET'LEAK", "next": "keep"}`,
			forbidden: []string{"SECRET", "LEAK"},
			required:  []string{`"err": "env NSC_TOKEN=[REDACTED]"`, `"next": "keep"`},
			isJSON:    true,
		},
		{
			name:      "env_escaped_4bs_squote_mismatched_bare_squote_nested",
			input:     `{"outer": "{\"err\": \"env NSC_TOKEN=\\\\'SECRET'LEAK\", \"next\": \"keep\"}"}`,
			forbidden: []string{"SECRET", "LEAK"},
			required:  []string{`\"err\": \"env NSC_TOKEN=[REDACTED]\"`, `\"next\": \"keep\"`},
			isJSON:    true,
			innerKey:  "outer",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := redact.Secrets(tc.input)
			for _, f := range tc.forbidden {
				if strings.Contains(got, f) {
					t.Fatalf("SECURITY LEAK: %q survived redact.Secrets:\n%s", f, got)
				}
			}
			for _, req := range tc.required {
				if !strings.Contains(got, req) {
					t.Fatalf("expected %q in redacted output:\n%s", req, got)
				}
			}
			if tc.isJSON {
				if !json.Valid([]byte(got)) {
					t.Fatalf("Secrets produced invalid outer JSON: %s", got)
				}
				if tc.innerKey != "" {
					var m map[string]string
					if err := json.Unmarshal([]byte(got), &m); err != nil {
						t.Fatalf("outer unmarshal failed: %v", err)
					}
					if !json.Valid([]byte(m[tc.innerKey])) {
						t.Fatalf("Secrets produced invalid inner JSON (%s): %s", tc.innerKey, m[tc.innerKey])
					}
				}
			}
			if second := redact.Secrets(got); second != got {
				t.Fatalf("Secrets is not 2-pass idempotent:\nfirst:  %q\nsecond: %q", got, second)
			}
		})
	}

	t.Run("linear scaling on 10k note labels repeats", func(t *testing.T) {
		t.Parallel()
		n10k := 10000
		if raceEnabled {
			n10k = 2500
		}
		for _, tc := range []struct {
			name   string
			input  string
			secret string
		}{
			{
				name:   "note_labels_brace_10000x",
				input:  `{"headers": [` + strings.Repeat(`{"note":"labels: {"}, `, n10k) + `{"value":"SECRET_SCALE_1"}]}`,
				secret: "SECRET_SCALE_1",
			},
			{
				name:   "note_labels_bracket_10000x",
				input:  `{"headers": [` + strings.Repeat(`{"note":"labels: ["}, `, n10k) + `{"value":"SECRET_SCALE_2"}]}`,
				secret: "SECRET_SCALE_2",
			},
			{
				name:  "headers_brace_with_labels_10000x",
				input: strings.Repeat("headers: { a\nlabels: { b\n", n10k),
			},
		} {
			start := time.Now()
			got := redact.Secrets(tc.input)
			elapsed := time.Since(start)
			t.Logf("%s took %v (len=%d)", tc.name, elapsed, len(tc.input))
			if elapsed > 30*time.Second {
				t.Fatalf("%s took %v (expected linear-time execution)", tc.name, elapsed)
			}
			if tc.secret != "" && strings.Contains(got, tc.secret) {
				t.Fatalf("%s: leaked secret", tc.name)
			}
		}
	})
}

func TestSecrets_Iter14_TruncPrototextBrace_EnvAllowOuterClose(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		input     string
		forbidden []string
		required  []string
		isJSON    bool
	}{
		// Finding 1: truncated prototext {...} containers with unindented / inline child labels
		{
			name:      "atk6a_trunc_prototext_unindented_child_labels",
			input:     "headers {\nlabels {\n  value: \"keep_label\"\n}\nvalue: \"SECRET_ATK6A\"",
			forbidden: []string{"SECRET_ATK6A"},
			required:  []string{`value: "keep_label"`, `value: "[REDACTED SECRET]"`},
		},
		{
			name:      "atk6b_trunc_prototext_inline_open_child_labels",
			input:     "error: headers {\nlabels {\n  value: \"keep_label\"\n}\nvalue: \"SECRET_ATK6B\"",
			forbidden: []string{"SECRET_ATK6B"},
			required:  []string{`value: "keep_label"`, `value: "[REDACTED SECRET]"`},
		},
		{
			name:      "atk6c_trunc_prototext_in_json_unindented_labels",
			input:     `{"err": "headers {\nlabels {\n  value: \"keep_label\"\n}\nvalue: \"SECRET_ATK6C\""}`,
			forbidden: []string{"SECRET_ATK6C"},
			required:  []string{`value: \"keep_label\"`, `value: \"[REDACTED SECRET]\"`},
			isJSON:    true,
		},
		{
			name:      "atk6d_trunc_prototext_inline_json_settings_headers",
			input:     `{"err": "settings: { headers: {\nlabels: {\nvalue: \"keep_label\"\n}\nvalue: \"SECRET_ATK6D\""}`,
			forbidden: []string{"SECRET_ATK6D"},
			required:  []string{`value: \"keep_label\"`, `value: \"[REDACTED SECRET]\"`},
			isJSON:    true,
		},
		{
			name:      "adv_trunc_prototext_0indent_child",
			input:     "headers {\nlabels {\n  value: \"keep_proto_0\"\n}\nvalue: \"SECRET_PROTO_0\"",
			forbidden: []string{"SECRET_PROTO_0"},
			required:  []string{`value: "keep_proto_0"`, `value: "[REDACTED SECRET]"`},
		},
		// Finding 2 (930f829c Finding 1 + 5cbf6667 atk7a..d): redactEnvVarValues allowOuterClose
		{
			name:      "nsc_2bs_squote_leak_malformed_json",
			input:     `{"broken": unquoted, "err": "env NSC_TOKEN=\\'SECRET_MJ'LEAK_MJ"}`,
			forbidden: []string{"SECRET_MJ", "LEAK_MJ"},
			required:  []string{`"err": "env NSC_TOKEN=[REDACTED]`},
		},
		{
			name:      "nsc_2bs_squote_leak_plain_trunc",
			input:     `env NSC_TOKEN=\\'SECRET_PL'LEAK_PL`,
			forbidden: []string{"SECRET_PL", "LEAK_PL"},
			required:  []string{`env NSC_TOKEN=[REDACTED]`},
		},
		{
			name:      "nsc_2bs_squote_leak_plain_closed",
			input:     `env NSC_TOKEN=\\'SECRET_PC'LEAK_PC\\' failed`,
			forbidden: []string{"SECRET_PC", "LEAK_PC"},
			required:  []string{`env NSC_TOKEN=[REDACTED] failed`},
		},
		{
			name:      "extra_1bs_squote_plain_mismatched_squote",
			input:     `env NSC_TOKEN=\'SECRET_1SP'LEAK_1SP`,
			forbidden: []string{"SECRET_1SP", "LEAK_1SP"},
			required:  []string{`env NSC_TOKEN=[REDACTED]`},
		},
		{
			name:      "extra_squote_dict_dquote_leak",
			input:     `{'err': 'env NSC_TOKEN=\"SECRET_SD"LEAK_SD', 'next': 'keep'}`,
			forbidden: []string{"SECRET_SD", "LEAK_SD"},
			required:  []string{`'err': 'env NSC_TOKEN=[REDACTED]'`, `'next': 'keep'`},
		},
		{
			name:      "atk7a_plain_2bs_squote_bare_squote",
			input:     `env NSC_TOKEN=\\'SECRET_7A'LEAK_7A\\' failed`,
			forbidden: []string{"SECRET_7A", "LEAK_7A"},
			required:  []string{`env NSC_TOKEN=[REDACTED] failed`},
		},
		{
			name:      "atk7b_broken_json_2bs_squote_bare_squote",
			input:     `{"broken": unquoted, "err": "env NSC_TOKEN=\\'SECRET_7B'LEAK_7B\\' failed"}`,
			forbidden: []string{"SECRET_7B", "LEAK_7B"},
			required:  []string{`"err": "env NSC_TOKEN=[REDACTED] failed"`},
		},
		{
			name:      "atk7c_plain_1bs_squote_bare_squote",
			input:     `env NSC_TOKEN=\'SECRET_7C'LEAK_7C\' failed`,
			forbidden: []string{"SECRET_7C", "LEAK_7C"},
			required:  []string{`env NSC_TOKEN=[REDACTED] failed`},
		},
		{
			name:      "atk7d_broken_json_1bs_squote_bare_squote",
			input:     `{"broken": unquoted, "err": "env NSC_TOKEN=\'SECRET_7D'LEAK_7D\' failed"}`,
			forbidden: []string{"SECRET_7D", "LEAK_7D"},
			required:  []string{`"err": "env NSC_TOKEN=[REDACTED] failed"`},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := redact.Secrets(tc.input)
			for _, f := range tc.forbidden {
				if strings.Contains(got, f) {
					t.Fatalf("SECURITY LEAK: %q survived redact.Secrets:\n%s", f, got)
				}
			}
			for _, req := range tc.required {
				if !strings.Contains(got, req) {
					t.Fatalf("expected %q in redacted output:\n%s", req, got)
				}
			}
			if tc.isJSON && !json.Valid([]byte(got)) {
				t.Fatalf("Secrets produced invalid outer JSON: %s", got)
			}
			if second := redact.Secrets(got); second != got {
				t.Fatalf("Secrets is not 2-pass idempotent:\nfirst:  %q\nsecond: %q", got, second)
			}
		})
	}

	t.Run("linear scaling 10k vs 20k headers brace with labels", func(t *testing.T) {
		t.Parallel()
		n10k, n20k := 10000, 20000
		if raceEnabled {
			n10k, n20k = 2500, 5000
		}
		in10k := strings.Repeat("headers: { a\nlabels: { b\n", n10k)
		in20k := strings.Repeat("headers: { a\nlabels: { b\n", n20k)

		s1 := time.Now()
		out10k := redact.Secrets(in10k)
		d10k := time.Since(s1)

		s2 := time.Now()
		out20k := redact.Secrets(in20k)
		d20k := time.Since(s2)

		t.Logf("headers_brace_with_labels 10k=%v (len=%d) 20k=%v (len=%d)", d10k, len(in10k), d20k, len(in20k))
		if out10k != in10k || out20k != in20k {
			t.Fatalf("expected non-secret headers/labels repeats to be preserved")
		}
		if d10k > 30*time.Second || d20k > 60*time.Second {
			t.Fatalf("expected linear-time execution, got 10k=%v 20k=%v", d10k, d20k)
		}
		if d10k > 100*time.Millisecond && d20k > 4*d10k {
			t.Fatalf("expected linear scaling (20k <= 4*10k), got 10k=%v 20k=%v", d10k, d20k)
		}
	})
}

func TestSecrets_Iter15_EnvEscQuoteSpanBounds(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		input     string
		forbidden []string
		required  []string
		isJSON    bool
		innerKey  string
	}{
		{
			name:      "adv_A1_valid_json_3bs_1bs_leak",
			input:     `{"err": "env NSC_TOKEN=\\\"SECRET_A1\"LEAK_A1\\\"", "next": "keep"}`,
			forbidden: []string{"SECRET_A1", "LEAK_A1"},
			required:  []string{`"err": "env NSC_TOKEN=[REDACTED]"`, `"next": "keep"`},
			isJSON:    true,
		},
		{
			name:      "adv_A2_squote_dict_3bs_1bs_leak",
			input:     `{'err': 'env NSC_TOKEN=\\\'SECRET_A2\'LEAK_A2\\\'', 'next': 'keep'}`,
			forbidden: []string{"SECRET_A2", "LEAK_A2"},
			required:  []string{`'err': 'env NSC_TOKEN=[REDACTED]'`, `'next': 'keep'`},
		},
		{
			name:      "adv_A3_valid_2lvl_7bs_3bs_leak",
			input:     `{"outer": "{\"err\": \"env NSC_TOKEN=\\\\\\\"SECRET_A3\\\"LEAK_A3\\\\\\\"\", \"next\": \"keep\"}"}`,
			forbidden: []string{"SECRET_A3", "LEAK_A3"},
			required:  []string{`\"err\": \"env NSC_TOKEN=[REDACTED]\"`, `\"next\": \"keep\"`},
			isJSON:    true,
			innerKey:  "outer",
		},
		{
			name:      "adv_B1_valid_json_3bs_trunc_1bs",
			input:     `{"err": "env NSC_TOKEN=\\\"SECRET_B1\"LEAK_B1", "next": "keep"}`,
			forbidden: []string{"SECRET_B1", "LEAK_B1"},
			required:  []string{`"err": "env NSC_TOKEN=[REDACTED]"`, `"next": "keep"`},
			isJSON:    true,
		},
		{
			name:      "adv_B2_valid_2lvl_7bs_trunc_3bs",
			input:     `{"outer": "{\"err\": \"env NSC_TOKEN=\\\\\\\"SECRET_B2\\\"LEAK_B2\", \"next\": \"keep\"}"}`,
			forbidden: []string{"SECRET_B2", "LEAK_B2"},
			required:  []string{`\"err\": \"env NSC_TOKEN=[REDACTED]\"`, `\"next\": \"keep\"`},
			isJSON:    true,
			innerKey:  "outer",
		},
		{
			name:      "squote_span_2bs_dq_closed",
			input:     `{'err': 'env NSC_TOKEN=\\"SECRET_SQ4\\"', 'next': 'keep'}`,
			forbidden: []string{"SECRET_SQ4"},
			required:  []string{`'err': 'env NSC_TOKEN=[REDACTED]'`, `'next': 'keep'`},
		},
		{
			name:      "squote_span_2bs_dq_leak",
			input:     `{'err': 'env NSC_TOKEN=\\"SECRET_SQ3"LEAK_SQ3\\"', 'next': 'keep'}`,
			forbidden: []string{"SECRET_SQ3", "LEAK_SQ3"},
			required:  []string{`'err': 'env NSC_TOKEN=[REDACTED]'`, `'next': 'keep'`},
		},
		{
			name:      "squote_span_2bs_dq_trunc",
			input:     `{'err': 'env NSC_TOKEN=\\"SECRET_SQ5"LEAK_SQ5', 'next': 'keep'}`,
			forbidden: []string{"SECRET_SQ5", "LEAK_SQ5"},
			required:  []string{`'err': 'env NSC_TOKEN=[REDACTED]'`, `'next': 'keep'`},
		},
		{
			name:      "adv_plain_2bs_dq",
			input:     `env NSC_TOKEN=\\"SECRET_P2D\\" next=keep`,
			forbidden: []string{"SECRET_P2D"},
			required:  []string{`env NSC_TOKEN=[REDACTED] next=keep`},
		},
		{
			name:      "adv_plain_2bs_dq_bare_dq",
			input:     `env NSC_TOKEN=\\"SECRET_P2DB"LEAK_P2DB\\" next=keep`,
			forbidden: []string{"SECRET_P2DB", "LEAK_P2DB"},
			required:  []string{`env NSC_TOKEN=[REDACTED] next=keep`},
		},
		{
			name:      "broken_json_env_2bs_dq",
			input:     `{"broken": unquoted, "err": "env NSC_TOKEN=\\"SECRET_BJ2D\\" next"}`,
			forbidden: []string{"SECRET_BJ2D"},
			required:  []string{`"err": "env NSC_TOKEN=[REDACTED] next"`},
		},
		{
			name:     "preserve_json_trailing_2bs",
			input:    `{"err": "env NSC_TOKEN=\\", "next": "keep"}`,
			required: []string{`"err": "env NSC_TOKEN=[REDACTED]"`, `"next": "keep"`},
			isJSON:   true,
		},
		{
			name:     "preserve_squote_trailing_2bs",
			input:    `{'err': 'env NSC_TOKEN=\\', 'next': 'keep'}`,
			required: []string{`'err': 'env NSC_TOKEN=[REDACTED]'`, `'next': 'keep'`},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := redact.Secrets(tc.input)
			for _, f := range tc.forbidden {
				if strings.Contains(got, f) {
					t.Fatalf("SECURITY LEAK: %q survived redact.Secrets:\n%s", f, got)
				}
			}
			for _, req := range tc.required {
				if !strings.Contains(got, req) {
					t.Fatalf("expected %q in redacted output:\n%s", req, got)
				}
			}
			if tc.isJSON {
				if !json.Valid([]byte(got)) {
					t.Fatalf("Secrets produced invalid outer JSON: %s", got)
				}
				if tc.innerKey != "" {
					var m map[string]string
					if err := json.Unmarshal([]byte(got), &m); err != nil {
						t.Fatalf("outer unmarshal failed: %v", err)
					}
					if !json.Valid([]byte(m[tc.innerKey])) {
						t.Fatalf("Secrets produced invalid inner JSON (%s): %s", tc.innerKey, m[tc.innerKey])
					}
				}
			}
			if second := redact.Secrets(got); second != got {
				t.Fatalf("Secrets is not 2-pass idempotent:\nfirst:  %q\nsecond: %q", got, second)
			}
		})
	}
}

func TestSecrets_Iter16_EmptyEnvVarAtSpanEnd(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		input     string
		wantExact string
		forbidden []string
		required  []string
		isJSON    bool
		innerKey  string
	}{
		{
			name:      "json_1lvl_empty_nsc_token_then_authorization",
			input:     `{"empty": "env NSC_TOKEN=", "authorization": "SECRET_AUTH_LEAK"}`,
			wantExact: `{"empty": "env NSC_TOKEN=", "authorization": "[REDACTED TOKEN]"}`,
			forbidden: []string{"SECRET_AUTH_LEAK"},
			required:  []string{`"empty": "env NSC_TOKEN="`, `"authorization": "[REDACTED TOKEN]"`},
			isJSON:    true,
		},
		{
			name:      "json_1lvl_empty_nsc_token_then_headers",
			input:     `{"empty": "env NSC_TOKEN=", "headers": [{"value": "SECRET_HEADER_LEAK"}]}`,
			wantExact: `{"empty": "env NSC_TOKEN=", "headers": [{"value": "[REDACTED SECRET]"}]}`,
			forbidden: []string{"SECRET_HEADER_LEAK"},
			required:  []string{`"empty": "env NSC_TOKEN="`, `"value": "[REDACTED SECRET]"`},
			isJSON:    true,
		},
		{
			name:      "json_1lvl_empty_nsc_token_then_value_from",
			input:     `{"empty": "env NSC_TOKEN=", "value_from": {"static": "SECRET_STATIC_LEAK"}}`,
			wantExact: `{"empty": "env NSC_TOKEN=", "value_from": {"static": "[REDACTED SECRET]"}}`,
			forbidden: []string{"SECRET_STATIC_LEAK"},
			required:  []string{`"empty": "env NSC_TOKEN="`, `"static": "[REDACTED SECRET]"`},
			isJSON:    true,
		},
		{
			name:      "json_2lvl_empty_nsc_token_then_headers",
			input:     `{"outer": "{\"empty\": \"env NSC_TOKEN=\", \"headers\": [{\"value\": \"SECRET_2L_LEAK\"}]}"}`,
			wantExact: `{"outer": "{\"empty\": \"env NSC_TOKEN=\", \"headers\": [{\"value\": \"[REDACTED SECRET]\"}]}"}`,
			forbidden: []string{"SECRET_2L_LEAK"},
			required:  []string{`\"empty\": \"env NSC_TOKEN=\"`, `\"value\": \"[REDACTED SECRET]\"`},
			isJSON:    true,
			innerKey:  "outer",
		},
		{
			name:      "json_1lvl_empty_env_nsc_token_then_next_keep",
			input:     `{"empty": "env NSC_TOKEN=", "next": "keep"}`,
			wantExact: `{"empty": "env NSC_TOKEN=", "next": "keep"}`,
			required:  []string{`"empty": "env NSC_TOKEN="`, `"next": "keep"`},
			isJSON:    true,
		},
		{
			name:      "json_1lvl_empty_bare_nsc_token_then_next_keep",
			input:     `{"err": "NSC_TOKEN=", "next": "keep"}`,
			wantExact: `{"err": "NSC_TOKEN=", "next": "keep"}`,
			required:  []string{`"err": "NSC_TOKEN="`, `"next": "keep"`},
			isJSON:    true,
		},
		{
			name:      "squote_dict_empty_nsc_token_then_next_keep",
			input:     `{'empty': 'env NSC_TOKEN=', 'next': 'keep'}`,
			wantExact: `{'empty': 'env NSC_TOKEN=', 'next': 'keep'}`,
			required:  []string{`'empty': 'env NSC_TOKEN='`, `'next': 'keep'`},
		},
		{
			name:      "json_1lvl_empty_nsc_token_then_env2_oidc_token_and_next_keep",
			input:     `{"empty": "env NSC_TOKEN=", "env2": "NSC_OIDC_TOKEN=SECRET_ENV2", "next": "keep"}`,
			wantExact: `{"empty": "env NSC_TOKEN=", "env2": "NSC_OIDC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"SECRET_ENV2"},
			required:  []string{`"empty": "env NSC_TOKEN="`, `"env2": "NSC_OIDC_TOKEN=[REDACTED]"`, `"next": "keep"`},
			isJSON:    true,
		},
		{
			name:      "squote_dict_empty_nsc_token_then_authorization_bearer",
			input:     `{'empty': 'env NSC_TOKEN=', 'authorization': 'Bearer SECRET_SQ'}`,
			wantExact: `{'empty': 'env NSC_TOKEN=', 'authorization': 'Bearer [REDACTED TOKEN]'}`,
			forbidden: []string{"SECRET_SQ"},
			required:  []string{`'empty': 'env NSC_TOKEN='`, `'authorization': 'Bearer [REDACTED TOKEN]'`},
		},
		{
			name:      "json_1lvl_empty_nsc_token_only_field",
			input:     `{"empty": "env NSC_TOKEN="}`,
			wantExact: `{"empty": "env NSC_TOKEN="}`,
			required:  []string{`"empty": "env NSC_TOKEN="`},
			isJSON:    true,
		},
		{
			name:      "json_2lvl_empty_nsc_token_then_auth_and_next_keep",
			input:     `{"outer": "{\"empty\": \"env NSC_TOKEN=\", \"authorization\": \"Bearer SECRET_2L_AUTH\", \"next\": \"keep\"}"}`,
			wantExact: `{"outer": "{\"empty\": \"env NSC_TOKEN=\", \"authorization\": \"Bearer [REDACTED TOKEN]\", \"next\": \"keep\"}"}`,
			forbidden: []string{"SECRET_2L_AUTH"},
			required:  []string{`\"empty\": \"env NSC_TOKEN=\"`, `\"authorization\": \"Bearer [REDACTED TOKEN]\"`, `\"next\": \"keep\"`},
			isJSON:    true,
			innerKey:  "outer",
		},
		{
			name:      "json_1lvl_multiple_empty_env_vars",
			input:     `{"empty": "env NSC_TOKEN=", "next": "keep", "empty2": "NSC_OIDC_TOKEN="}`,
			wantExact: `{"empty": "env NSC_TOKEN=", "next": "keep", "empty2": "NSC_OIDC_TOKEN="}`,
			required:  []string{`"empty": "env NSC_TOKEN="`, `"next": "keep"`, `"empty2": "NSC_OIDC_TOKEN="`},
			isJSON:    true,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := redact.Secrets(tc.input)
			for _, f := range tc.forbidden {
				if strings.Contains(got, f) {
					t.Fatalf("SECURITY LEAK: %q survived redact.Secrets:\n%s", f, got)
				}
			}
			for _, req := range tc.required {
				if !strings.Contains(got, req) {
					t.Fatalf("expected %q in redacted output:\n%s", req, got)
				}
			}
			if tc.wantExact != "" && got != tc.wantExact {
				t.Fatalf("exact output mismatch:\ngot:  %q\nwant: %q", got, tc.wantExact)
			}
			if tc.isJSON {
				if !json.Valid([]byte(got)) {
					t.Fatalf("Secrets produced invalid outer JSON: %s", got)
				}
				if tc.innerKey != "" {
					var m map[string]string
					if err := json.Unmarshal([]byte(got), &m); err != nil {
						t.Fatalf("outer unmarshal failed: %v", err)
					}
					if !json.Valid([]byte(m[tc.innerKey])) {
						t.Fatalf("Secrets produced invalid inner JSON (%s): %s", tc.innerKey, m[tc.innerKey])
					}
				}
			}
			if second := redact.Secrets(got); second != got {
				t.Fatalf("Secrets is not 2-pass idempotent:\nfirst:  %q\nsecond: %q", got, second)
			}
		})
	}
}

func TestSecrets_Iter17_BrokenJSON_QuotedFields_TokenSpec_MDAuth(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		input     string
		wantExact string
		forbidden []string
		required  []string
		isJSON    bool
		innerKey  string
	}{
		// Finding 1: redactEnvVarValues when hasSpan == false (broken JSON / unframed strings)
		{
			name:      "f1_broken_json_empty_nsc_token_then_headers",
			input:     `{"broken": unquoted, "empty": "env NSC_TOKEN=", "headers": [{"value": "SECRET_BJ_HDR"}]}`,
			wantExact: `{"broken": unquoted, "empty": "env NSC_TOKEN=", "headers": [{"value": "[REDACTED SECRET]"}]}`,
			forbidden: []string{"SECRET_BJ_HDR"},
			required:  []string{`"empty": "env NSC_TOKEN="`, `"value": "[REDACTED SECRET]"`},
		},
		{
			name:      "f1_broken_json_empty_nsc_token_then_authorization",
			input:     `{"broken": unquoted, "empty": "env NSC_TOKEN=", "authorization": "SECRET_BJ_AUTH"}`,
			wantExact: `{"broken": unquoted, "empty": "env NSC_TOKEN=", "authorization": "[REDACTED TOKEN]"}`,
			forbidden: []string{"SECRET_BJ_AUTH"},
			required:  []string{`"empty": "env NSC_TOKEN="`, `"authorization": "[REDACTED TOKEN]"`},
		},
		{
			name:      "f1_broken_json_empty_nsc_token_then_value_from",
			input:     `{"broken": unquoted, "empty": "env NSC_TOKEN=", "value_from": {"static": "SECRET_BJ_VF"}}`,
			wantExact: `{"broken": unquoted, "empty": "env NSC_TOKEN=", "value_from": {"static": "[REDACTED SECRET]"}}`,
			forbidden: []string{"SECRET_BJ_VF"},
			required:  []string{`"empty": "env NSC_TOKEN="`, `"static": "[REDACTED SECRET]"`},
		},
		{
			name:      "f1_broken_json_empty_nsc_token_then_next_keep",
			input:     `{"broken": unquoted, "empty": "env NSC_TOKEN=", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "empty": "env NSC_TOKEN=", "next": "keep"}`,
			required:  []string{`"empty": "env NSC_TOKEN="`, `"next": "keep"`},
		},
		{
			name:      "f1_broken_json_squote_empty_nsc_token_then_next_it_s_ok",
			input:     `{"broken": unquoted, "empty": "env NSC_TOKEN='", "next": "it's ok"}`,
			wantExact: `{"broken": unquoted, "empty": "env NSC_TOKEN=[REDACTED]", "next": "it's ok"}`,
			required:  []string{`"empty": "env NSC_TOKEN=[REDACTED]"`, `"next": "it's ok"`},
		},
		{
			name:      "f1_broken_json_trailing_2bs_nsc_token_then_headers",
			input:     `{"broken": unquoted, "empty": "env NSC_TOKEN=\\", "headers": [{"value": "SECRET_BJ_BS"}]}`,
			wantExact: `{"broken": unquoted, "empty": "env NSC_TOKEN=[REDACTED]", "headers": [{"value": "[REDACTED SECRET]"}]}`,
			forbidden: []string{"SECRET_BJ_BS"},
			required:  []string{`"empty": "env NSC_TOKEN=[REDACTED]"`, `"value": "[REDACTED SECRET]"`},
		},
		{
			name:      "f1_apostrophe_in_prose_does_not_block_squote_env_var",
			input:     `can't connect: env NSC_TOKEN='SECRET_APOS' next=keep`,
			wantExact: `can't connect: env NSC_TOKEN=[REDACTED] next=keep`,
			forbidden: []string{"SECRET_APOS"},
			required:  []string{`can't connect: env NSC_TOKEN=[REDACTED] next=keep`},
		},
		{
			name:      "f1_plain_unquoted_env_var_quoted_and_empty_still_work",
			input:     `env NSC_TOKEN="SECRET_PLAIN_DQ" env NSC_OIDC_TOKEN="" next=keep`,
			wantExact: `env NSC_TOKEN=[REDACTED] env NSC_OIDC_TOKEN=[REDACTED] next=keep`,
			forbidden: []string{"SECRET_PLAIN_DQ"},
			required:  []string{`env NSC_TOKEN=[REDACTED]`, `env NSC_OIDC_TOKEN=[REDACTED]`, `next=keep`},
		},
		// Finding 2: redactQuotedFields (requireQuotedKey=false) inside JSON/dict strings
		{
			name:      "f2_json_1lvl_empty_token_then_headers",
			input:     `{"err": "token=", "headers": [{"value": "SECRET_TK_HDR"}]}`,
			wantExact: `{"err": "token=", "headers": [{"value": "[REDACTED SECRET]"}]}`,
			forbidden: []string{"SECRET_TK_HDR"},
			required:  []string{`"err": "token="`, `"value": "[REDACTED SECRET]"`},
			isJSON:    true,
		},
		{
			name:      "f2_json_2lvl_empty_token_then_headers",
			input:     `{"outer": "{\"err\": \"token=\", \"headers\": [{\"value\": \"SECRET_2L_TK\"}]}"}`,
			wantExact: `{"outer": "{\"err\": \"token=\", \"headers\": [{\"value\": \"[REDACTED SECRET]\"}]}"}`,
			forbidden: []string{"SECRET_2L_TK"},
			required:  []string{`\"err\": \"token=\"`, `\"value\": \"[REDACTED SECRET]\"`},
			isJSON:    true,
			innerKey:  "outer",
		},
		{
			name:      "f2_json_1lvl_empty_auth_bearer_then_headers",
			input:     `{"err": "authorization: Bearer ", "headers": [{"value": "SECRET_BR_HDR"}]}`,
			wantExact: `{"err": "authorization: Bearer ", "headers": [{"value": "[REDACTED SECRET]"}]}`,
			forbidden: []string{"SECRET_BR_HDR"},
			required:  []string{`"err": "authorization: Bearer "`, `"value": "[REDACTED SECRET]"`},
			isJSON:    true,
		},
		{
			name:      "f2_json_2lvl_empty_auth_bearer_then_headers",
			input:     `{"outer": "{\"err\": \"authorization: Bearer \", \"headers\": [{\"value\": \"SECRET_2L_BR\"}]}"}`,
			wantExact: `{"outer": "{\"err\": \"authorization: Bearer \", \"headers\": [{\"value\": \"[REDACTED SECRET]\"}]}"}`,
			forbidden: []string{"SECRET_2L_BR"},
			required:  []string{`\"err\": \"authorization: Bearer \"`, `\"value\": \"[REDACTED SECRET]\"`},
			isJSON:    true,
			innerKey:  "outer",
		},
		{
			name:      "f2_json_1lvl_empty_auth_basic_then_next",
			input:     `{"err": "authorization: Basic ", "next": "keep"}`,
			wantExact: `{"err": "authorization: Basic ", "next": "keep"}`,
			isJSON:    true,
		},
		{
			name:      "f2_json_1lvl_empty_auth_scheme_then_next",
			input:     `{"err": "authorization: ", "next": "keep"}`,
			wantExact: `{"err": "authorization: ", "next": "keep"}`,
			isJSON:    true,
		},
		{
			name:      "f2_json_1lvl_empty_password_secret_apikey_cert_then_next",
			input:     `{"p": "password=", "s": "secret=", "k": "api_key=", "c": "cert=", "next": "keep"}`,
			wantExact: `{"p": "password=", "s": "secret=", "k": "api_key=", "c": "cert=", "next": "keep"}`,
			isJSON:    true,
		},
		{
			name:      "f2_json_1lvl_token_squote_then_next_apostrophe",
			input:     `{"err": "token='", "next": "it's ok"}`,
			wantExact: `{"err": "token='", "next": "it's ok"}`,
			isJSON:    true,
		},
		{
			name:      "f2_json_2lvl_token_squote_then_next_apostrophe",
			input:     `{"outer": "{\"err\": \"token='\", \"next\": \"it's ok\"}"}`,
			wantExact: `{"outer": "{\"err\": \"token='\", \"next\": \"it's ok\"}"}`,
			isJSON:    true,
			innerKey:  "outer",
		},
		{
			name:      "f2_json_1lvl_unclosed_squote_secret_redacted_and_next_preserved",
			input:     `{"err": "token='SECRET_SQ_UNCLOSED", "next": "it's ok"}`,
			wantExact: `{"err": "token='[REDACTED TOKEN]", "next": "it's ok"}`,
			forbidden: []string{"SECRET_SQ_UNCLOSED"},
			required:  []string{`"err": "token='[REDACTED TOKEN]"`, `"next": "it's ok"`},
			isJSON:    true,
		},
		{
			name:      "f2_broken_json_empty_token_then_headers",
			input:     `{"broken": unquoted, "err": "token=", "headers": [{"value": "SECRET_BJ_TK"}]}`,
			wantExact: `{"broken": unquoted, "err": "token=", "headers": [{"value": "[REDACTED SECRET]"}]}`,
			forbidden: []string{"SECRET_BJ_TK"},
			required:  []string{`"err": "token="`, `"value": "[REDACTED SECRET]"`},
		},
		{
			name:      "f2_broken_json_token_squote_then_next_apostrophe",
			input:     `{"broken": unquoted, "err": "token='", "next": "it's ok"}`,
			wantExact: `{"broken": unquoted, "err": "token='", "next": "it's ok"}`,
		},
		{
			name:      "f2_escaped_headers_note_empty_value_then_secret_value",
			input:     `{"err": "{\"headers\": [{\"note\": \"value=\", \"value\": \"SECRET_INNER_HDR\"}]}"}`,
			wantExact: `{"err": "{\"headers\": [{\"note\": \"value=\", \"value\": \"[REDACTED SECRET]\"}]}"}`,
			forbidden: []string{"SECRET_INNER_HDR"},
			required:  []string{`\"note\": \"value=\"`, `\"value\": \"[REDACTED SECRET]\"`},
			isJSON:    true,
			innerKey:  "err",
		},
		{
			name:      "f2_genuine_json_quoted_token_still_redacted",
			input:     `{"token": "SECRET_GENUINE", "next": "keep"}`,
			wantExact: `{"token": "[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_GENUINE"},
			isJSON:    true,
		},
		// Finding 3: redactTokenSpecObjects empty braces inside JSON / single-quoted dicts
		{
			name:      "f3_json_1lvl_empty_token_spec_then_headers",
			input:     `{"empty": "token_spec: {}", "headers": [{"value": "SECRET_TS_HDR"}]}`,
			wantExact: `{"empty": "token_spec: \"[REDACTED TOKEN]\"", "headers": [{"value": "[REDACTED SECRET]"}]}`,
			forbidden: []string{"SECRET_TS_HDR"},
			required:  []string{`"empty": "token_spec: \"[REDACTED TOKEN]\""`, `"value": "[REDACTED SECRET]"`},
			isJSON:    true,
		},
		{
			name:      "f3_json_2lvl_empty_token_spec_then_headers",
			input:     `{"outer": "{\"empty\": \"token_spec: {}\", \"headers\": [{\"value\": \"SECRET_2L_TS\"}]}"}`,
			wantExact: `{"outer": "{\"empty\": \"token_spec: \\\"[REDACTED TOKEN]\\\"\", \"headers\": [{\"value\": \"[REDACTED SECRET]\"}]}"}`,
			forbidden: []string{"SECRET_2L_TS"},
			required:  []string{`\"empty\": \"token_spec: \\\"[REDACTED TOKEN]\\\"\"`, `\"value\": \"[REDACTED SECRET]\"`},
			isJSON:    true,
			innerKey:  "outer",
		},
		{
			name:      "f3_squote_dict_empty_token_spec_then_next",
			input:     `{'empty': 'token_spec: {}', 'next': 'keep'}`,
			wantExact: `{'empty': 'token_spec: "[REDACTED TOKEN]"', 'next': 'keep'}`,
		},
		// Finding 4: redactMDAuthHeaders span bounding
		{
			name:      "f4_json_1lvl_empty_md_bearer_preserves_tags_and_next",
			input:     `{"err": "authorization: [Bearer ", "tags": ["keep"], "next": "ok"}`,
			wantExact: `{"err": "authorization: [Bearer ", "tags": ["keep"], "next": "ok"}`,
			isJSON:    true,
		},
		{
			name:      "f4_json_1lvl_empty_md_bearer_preserves_tags_and_redacts_headers",
			input:     `{"err": "authorization: [Bearer ", "tags": [1], "headers": [{"value": "SECRET_MD_HDR"}]}`,
			wantExact: `{"err": "authorization: [Bearer ", "tags": [1], "headers": [{"value": "[REDACTED SECRET]"}]}`,
			forbidden: []string{"SECRET_MD_HDR"},
			required:  []string{`"tags": [1]`, `"value": "[REDACTED SECRET]"`},
			isJSON:    true,
		},
		{
			name:      "f4_json_1lvl_unclosed_md_bearer_secret_redacted_preserves_tags",
			input:     `{"err": "authorization: [Bearer SECRET_MD_UNCLOSED", "tags": ["keep"], "next": "ok"}`,
			wantExact: `{"err": "authorization: [Bearer [REDACTED TOKEN]", "tags": ["keep"], "next": "ok"}`,
			forbidden: []string{"SECRET_MD_UNCLOSED"},
			required:  []string{`"tags": ["keep"]`, `"next": "ok"`},
			isJSON:    true,
		},
		{
			name:      "f4_json_2lvl_empty_md_bearer_preserves_tags",
			input:     `{"outer": "{\"err\": \"authorization: [Bearer \", \"tags\": [\"keep\"], \"next\": \"ok\"}"}`,
			wantExact: `{"outer": "{\"err\": \"authorization: [Bearer \", \"tags\": [\"keep\"], \"next\": \"ok\"}"}`,
			isJSON:    true,
			innerKey:  "outer",
		},
		{
			name:      "f4_broken_json_empty_md_bearer_preserves_tags",
			input:     `{"broken": unquoted, "err": "authorization: [Bearer ", "tags": ["keep"], "next": "ok"}`,
			wantExact: `{"broken": unquoted, "err": "authorization: [Bearer ", "tags": ["keep"], "next": "ok"}`,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := redact.Secrets(tc.input)
			for _, f := range tc.forbidden {
				if strings.Contains(got, f) {
					t.Fatalf("SECURITY LEAK: %q survived redact.Secrets:\n%s", f, got)
				}
			}
			for _, req := range tc.required {
				if !strings.Contains(got, req) {
					t.Fatalf("expected %q in redacted output:\n%s", req, got)
				}
			}
			if tc.wantExact != "" && got != tc.wantExact {
				t.Fatalf("exact output mismatch:\ngot:  %q\nwant: %q", got, tc.wantExact)
			}
			if tc.isJSON {
				if !json.Valid([]byte(got)) {
					t.Fatalf("Secrets produced invalid outer JSON: %s", got)
				}
				if tc.innerKey != "" {
					var m map[string]string
					if err := json.Unmarshal([]byte(got), &m); err != nil {
						t.Fatalf("outer unmarshal failed: %v", err)
					}
					if !json.Valid([]byte(m[tc.innerKey])) {
						t.Fatalf("Secrets produced invalid inner JSON (%s): %s", tc.innerKey, m[tc.innerKey])
					}
				}
			}
			if second := redact.Secrets(got); second != got {
				t.Fatalf("Secrets is not 2-pass idempotent:\nfirst:  %q\nsecond: %q", got, second)
			}
		})
	}

	t.Run("linear scaling 10k vs 20k single-line broken JSON and unclosed quotes", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name string
			unit string
		}{
			{
				name: "broken_json_empty_nsc_token",
				unit: `{"broken":unquoted,"e":"env NSC_TOKEN="},`,
			},
			{
				name: "valid_json_empty_token_eq",
				unit: `{"err":"token="},`,
			},
			{
				name: "broken_json_empty_token_squote",
				unit: `{"broken":unquoted,"err":"token='"},`,
			},
			{
				name: "plain_unclosed_md_bearer",
				unit: `authorization: [Bearer unclosed `,
			},
		} {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				n1, n2 := 10000, 20000
				if raceEnabled {
					n1, n2 = 1250, 2500
				}
				in1 := strings.Repeat(tc.unit, n1)
				in2 := strings.Repeat(tc.unit, n2)

				s1 := time.Now()
				_ = redact.Secrets(in1)
				d1 := time.Since(s1)

				s2 := time.Now()
				_ = redact.Secrets(in2)
				d2 := time.Since(s2)

				t.Logf("%s n1=%d (%v, len=%d) n2=%d (%v, len=%d)", tc.name, n1, d1, len(in1), n2, d2, len(in2))
				if d1 > 30*time.Second || d2 > 60*time.Second {
					t.Fatalf("%s: expected linear-time execution, got d1=%v d2=%v", tc.name, d1, d2)
				}
				if d1 > 100*time.Millisecond && d2 > 4*d1 {
					t.Fatalf("%s: expected linear scaling (d2 <= 4*d1), got d1=%v d2=%v", tc.name, d1, d2)
				}
			})
		}
	})
}

func TestSecrets_Iter18_Parity_QuotedFields_TokenSpec_MDAuth_Containers(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		input     string
		wantExact string
		forbidden []string
		required  []string
		isJSON    bool
		innerKey  string
	}{
		// A1..A4: redactMDAuthHeaders broken-JSON unclosed [Bearer / [Basic (1L/2L/3L)
		{
			name:      "A1_broken_json_md_bearer_lt20",
			input:     `{"broken": unquoted, "err": "authorization: [Bearer SECRET_MD_UNCLOSED", "tags": ["keep"]}`,
			wantExact: `{"broken": unquoted, "err": "authorization: [Bearer [REDACTED TOKEN]", "tags": ["keep"]}`,
			forbidden: []string{"SECRET_MD_UNCLOSED"},
		},
		{
			name:      "A2_broken_json_md_basic",
			input:     `{"broken": unquoted, "err": "authorization: [Basic dXNlcjpwYXNzMTIzNDU2Nzg5MA==", "tags": ["keep"]}`,
			wantExact: `{"broken": unquoted, "err": "authorization: [Basic [REDACTED SECRET]", "tags": ["keep"]}`,
			forbidden: []string{"dXNlcjpwYXNzMTIzNDU2Nzg5MA=="},
		},
		{
			name:      "A1_2L_broken_json_md_bearer",
			input:     `{"broken": unquoted, "outer": "{\"err\": \"authorization: [Bearer SECRET_MD_2L\", \"tags\": [\"keep\"]}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"err\": \"authorization: [Bearer [REDACTED TOKEN]\", \"tags\": [\"keep\"]}"}`,
			forbidden: []string{"SECRET_MD_2L"},
		},
		{
			name:      "A2_2L_broken_json_md_basic",
			input:     `{"broken": unquoted, "outer": "{\"err\": \"authorization: [Basic dXNlcjpwYXNzMTIzNDU2Nzg5MA==\", \"tags\": [\"keep\"]}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"err\": \"authorization: [Basic [REDACTED SECRET]\", \"tags\": [\"keep\"]}"}`,
			forbidden: []string{"dXNlcjpwYXNzMTIzNDU2Nzg5MA=="},
		},
		{
			name:      "A1_3L_broken_json_md_bearer",
			input:     `{"broken": unquoted, "outer": "{\"inner\": \"{\\\"err\\\": \\\"authorization: [Bearer SECRET_MD_3L\\\", \\\"tags\\\": [\\\"keep\\\"]}\"}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"inner\": \"{\\\"err\\\": \\\"authorization: [Bearer [REDACTED TOKEN]\\\", \\\"tags\\\": [\\\"keep\\\"]}\"}"}`,
			forbidden: []string{"SECRET_MD_3L"},
		},
		{
			name:      "A3_2L_empty_md_bearer",
			input:     `{"broken": unquoted, "outer": "{\"err\": \"authorization: [Bearer \", \"tags\": [\"keep\"]}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"err\": \"authorization: [Bearer \", \"tags\": [\"keep\"]}"}`,
		},
		{
			name:      "A4_bracket_only_md_bearer",
			input:     `{"broken": unquoted, "err": "authorization: [Bearer ]", "tags": ["keep"]}`,
			wantExact: `{"broken": unquoted, "err": "authorization: [Bearer ]", "tags": ["keep"]}`,
		},

		// B1..B19: Unified quote parity tracker (cross-quote, plural possessives, stray quotes)
		{
			name:      "B1_quote_sq_inside_dq_then_nsc_token_sq",
			input:     `{"broken": unquoted, "msg": "quote: '", "empty": "env NSC_TOKEN='SECRET_LEAK_SQ'"}`,
			wantExact: `{"broken": unquoted, "msg": "quote: '", "empty": "env NSC_TOKEN=[REDACTED]"}`,
			forbidden: []string{"SECRET_LEAK_SQ"},
		},
		{
			name:      "B2_users_plural_possessive_then_nsc_token_sq",
			input:     `{"broken": unquoted, "msg": "users' error", "empty": "env NSC_TOKEN='SECRET_LEAK_PLURAL'"}`,
			wantExact: `{"broken": unquoted, "msg": "users' error", "empty": "env NSC_TOKEN=[REDACTED]"}`,
			forbidden: []string{"SECRET_LEAK_PLURAL"},
		},
		{
			name:      "B3_quote_dq_inside_sq_then_nsc_token_dq",
			input:     `{'broken': unquoted, 'msg': 'say "', 'empty': 'env NSC_TOKEN="SECRET_LEAK_DQ"'}`,
			wantExact: `{'broken': unquoted, 'msg': 'say "', 'empty': 'env NSC_TOKEN=[REDACTED]'}`,
			forbidden: []string{"SECRET_LEAK_DQ"},
		},
		{
			name:      "B4_quote_sq_inside_dq_then_token_sq",
			input:     `{"broken": unquoted, "msg": "quote: '", "err": "token='SECRET_LEAK_TK'"}`,
			wantExact: `{"broken": unquoted, "msg": "quote: '", "err": "token='[REDACTED TOKEN]'"}`,
			forbidden: []string{"SECRET_LEAK_TK"},
		},
		{
			name:      "B5_quote_sq_inside_dq_then_password_sq",
			input:     `{"broken": unquoted, "msg": "quote: '", "err": "password='SECRET_LEAK_PW'"}`,
			wantExact: `{"broken": unquoted, "msg": "quote: '", "err": "password='[REDACTED PASSWORD]'"}`,
			forbidden: []string{"SECRET_LEAK_PW"},
		},
		{
			name:      "B6_quote_sq_inside_dq_then_bearer_sq",
			input:     `{"broken": unquoted, "msg": "quote: '", "err": "authorization: Bearer 'SECRET_LEAK_BR'"}`,
			wantExact: `{"broken": unquoted, "msg": "quote: '", "err": "authorization: Bearer '[REDACTED TOKEN]'"}`,
			forbidden: []string{"SECRET_LEAK_BR"},
		},
		{
			name:      "B7_same_string_users_possessive_token_sq",
			input:     `{"broken": unquoted, "err": "users' token='SECRET_SAME_STR'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "users' token='[REDACTED TOKEN]'", "next": "keep"}`,
			forbidden: []string{"SECRET_SAME_STR"},
		},
		{
			name:      "B7_same_string_users_possessive_env_sq",
			input:     `{"broken": unquoted, "err": "users' error: env NSC_TOKEN='SECRET_SAME_ENV'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "users' error: env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"SECRET_SAME_ENV"},
		},
		{
			name:      "B8_plain_text_users_possessive_env_sq",
			input:     `users' error: env NSC_TOKEN='SECRET_PLAIN_PLURAL' next=keep`,
			wantExact: `users' error: env NSC_TOKEN=[REDACTED] next=keep`,
			forbidden: []string{"SECRET_PLAIN_PLURAL"},
		},
		{
			name:      "B9_plain_text_users_possessive_token_sq",
			input:     `users' error: token='SECRET_PLAIN_TK' next=keep`,
			wantExact: `users' error: token='[REDACTED TOKEN]' next=keep`,
			forbidden: []string{"SECRET_PLAIN_TK"},
		},
		{
			name:      "B13_stray_dq_before_broken_json_token",
			input:     `say "hi: {"broken": unquoted, "token": "SECRET_B13"}`,
			wantExact: `say "hi: {"broken": unquoted, "token": "[REDACTED TOKEN]"}`,
			forbidden: []string{"SECRET_B13"},
		},
		{
			name:      "B16_stray_sq_comma_prefixed_secret",
			input:     `quote: ' env NSC_TOKEN=',SECRET_B16'`,
			wantExact: `quote: ' env NSC_TOKEN=[REDACTED]`,
			forbidden: []string{"SECRET_B16"},
		},
		{
			name:      "B19_stray_sq_truncated_secret",
			input:     `quote: ' env NSC_TOKEN='SECRET_TRUNC`,
			wantExact: `quote: ' env NSC_TOKEN=[REDACTED]`,
			forbidden: []string{"SECRET_TRUNC"},
		},

		// C1..C3: redactQuotedFields hasQuotedKey & bsLen%2==0 & sameKeyAndValDelim
		{
			name:      "C1_raw_dq_sq_key_before_sibling_auth",
			input:     `{"broken": unquoted, "err": "'authorization': ", "authorization": "SECRET_C1_RAW"}`,
			wantExact: `{"broken": unquoted, "err": "'authorization': ", "authorization": "[REDACTED TOKEN]"}`,
			forbidden: []string{"SECRET_C1_RAW"},
		},
		{
			name:      "C1_raw_sq_dq_key_before_sibling_auth",
			input:     `{'broken': unquoted, 'err': '"authorization': ', 'authorization': 'SECRET_C1_SQ'}`,
			wantExact: `{'broken': unquoted, 'err': '"authorization': ', 'authorization': '[REDACTED TOKEN]'}`,
			forbidden: []string{"SECRET_C1_SQ"},
		},
		{
			name:      "C1_2L_dq_sq_key_before_sibling_auth",
			input:     `{"broken": unquoted, "outer": "{\"err\": \"'authorization': \", \"authorization\": \"SECRET_C1_2L\"}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"err\": \"'authorization': \", \"authorization\": \"[REDACTED TOKEN]\"}"}`,
			forbidden: []string{"SECRET_C1_2L"},
		},
		{
			name:      "C1_esc_dq_key_before_sibling_auth",
			input:     `{"broken": unquoted, "err": "\"authorization\": ", "authorization": "SECRET_C1_ESC"}`,
			wantExact: `{"broken": unquoted, "err": "\"authorization\": ", "authorization": "[REDACTED TOKEN]"}`,
			forbidden: []string{"SECRET_C1_ESC"},
		},
		{
			name:      "C2_sq_key_sq_tail_preserves_next_apostrophe",
			input:     `{"broken": unquoted, "err": "'token': '", "next": "it's ok"}`,
			wantExact: `{"broken": unquoted, "err": "'token': '", "next": "it's ok"}`,
		},
		{
			name:      "C2_inner_secret_redacted_preserves_next",
			input:     `{"broken": unquoted, "err": "'token': 'SECRET_C2_IN'", "next": "it's ok"}`,
			wantExact: `{"broken": unquoted, "err": "'token': '[REDACTED TOKEN]'", "next": "it's ok"}`,
			forbidden: []string{"SECRET_C2_IN"},
		},
		{
			name:      "C2_esc_dq_key_preserves_next",
			input:     `{"broken": unquoted, "err": "x \"token\": \"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "x \"token\": \"", "next": "keep"}`,
		},
		{
			name:      "C3_trailing_2bs_token_preserves_headers",
			input:     `{"broken": unquoted, "err": "token=\\", "headers": [{"value": "SECRET_TK_2BS"}]}`,
			wantExact: `{"broken": unquoted, "err": "token=\\", "headers": [{"value": "[REDACTED SECRET]"}]}`,
			forbidden: []string{"SECRET_TK_2BS"},
		},
		{
			name:      "C3_trailing_4bs_token_preserves_headers",
			input:     `{"broken": unquoted, "err": "token=\\\\", "headers": [{"value": "SECRET_TK_4BS"}]}`,
			wantExact: `{"broken": unquoted, "err": "token=\\\\", "headers": [{"value": "[REDACTED SECRET]"}]}`,
			forbidden: []string{"SECRET_TK_4BS"},
		},
		{
			name:      "C_same_delim_unclosed_msg_then_token_secret",
			input:     `{"broken": unquoted, "msg": "unclosed, "token": "SECRET_SAME_DELIM"}`,
			wantExact: `{"broken": unquoted, "msg": "unclosed, "token": "[REDACTED TOKEN]"}`,
			forbidden: []string{"SECRET_SAME_DELIM"},
		},
		{
			name:      "C_same_delim_unclosed_msg_then_token_leading_space_secret",
			input:     `{"broken": unquoted, "msg": "unclosed, "token": " SECRET_SAME_SP"}`,
			wantExact: `{"broken": unquoted, "msg": "unclosed, "token": "[REDACTED TOKEN]"}`,
			forbidden: []string{"SECRET_SAME_SP"},
		},
		{
			name:      "C_broken_outer_2L_token_secret",
			input:     `{"broken": unquoted, "outer": "{\"token\": \"SECRET_2L_TK\"}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"token\": \"[REDACTED TOKEN]\"}"}`,
			forbidden: []string{"SECRET_2L_TK"},
		},
		{
			name:      "C_broken_2bs_token_value_redacted",
			input:     `{"broken": unquoted, "err": "token=\\"SECRET_TK_2BS_VAL\\" next"}`,
			wantExact: `{"broken": unquoted, "err": "token=\\"[REDACTED TOKEN]\\" next"}`,
			forbidden: []string{"SECRET_TK_2BS_VAL"},
		},
		{
			name:      "C_valid_json_C1_C3",
			input:     `{"err": "'authorization': ", "authorization": "VAL_AUTH_C1", "t2": "token=\\", "headers": [{"value": "VAL_HDR_C3"}]}`,
			wantExact: `{"err": "'authorization': ", "authorization": "[REDACTED TOKEN]", "t2": "token=\\", "headers": [{"value": "[REDACTED SECRET]"}]}`,
			forbidden: []string{"VAL_AUTH_C1", "VAL_HDR_C3"},
			isJSON:    true,
		},

		// D1, D1_secret & nested single-quoted dict inside double-quoted broken JSON
		{
			name:      "D1_inner_sq_does_not_displace_outer_dq_in_md_auth",
			input:     `{"broken": unquoted, "err": "x ' authorization: [Bearer ", "tags": ["keep"], "next": "ok"}`,
			wantExact: `{"broken": unquoted, "err": "x ' authorization: [Bearer ", "tags": ["keep"], "next": "ok"}`,
		},
		{
			name:      "D1_secret_users_possessive_md_bearer_sq",
			input:     `{"broken": unquoted, "err": "users' authorization: [Bearer 'SECRET_U'", "tags": ["keep"]}`,
			wantExact: `{"broken": unquoted, "err": "users' authorization: [Bearer [REDACTED TOKEN]", "tags": ["keep"]}`,
			forbidden: []string{"SECRET_U"},
		},
		{
			name:      "D1_secret_x_sq_md_bearer_sq",
			input:     `{"broken": unquoted, "err": "x ' authorization: [Bearer 'SECRET_U'", "tags": ["keep"]}`,
			wantExact: `{"broken": unquoted, "err": "x ' authorization: [Bearer [REDACTED TOKEN]", "tags": ["keep"]}`,
			forbidden: []string{"SECRET_U"},
		},
		{
			name:      "D1_2L_inner_sq_does_not_displace_outer",
			input:     `{"broken": unquoted, "outer": "{\"err\": \"x ' authorization: [Bearer \", \"tags\": [\"keep\"], \"next\": \"ok\"}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"err\": \"x ' authorization: [Bearer \", \"tags\": [\"keep\"], \"next\": \"ok\"}"}`,
		},
		{
			name:      "D1_nested_sq_dict_inside_dq_nsc_token",
			input:     `{"broken": unquoted, "err": "{'empty': 'env NSC_TOKEN=', 'authorization': 'SECRET_SQ_DICT'}"}`,
			wantExact: `{"broken": unquoted, "err": "{'empty': 'env NSC_TOKEN=', 'authorization': '[REDACTED TOKEN]'}"}`,
			forbidden: []string{"SECRET_SQ_DICT"},
		},
		{
			name:      "D1_broken_nested_sq_dict_inside_dq_nsc_token",
			input:     `{"broken": unquoted, "err": "{broken_inner, 'empty': 'env NSC_TOKEN=', 'authorization': 'SECRET_SQ_DICT_BR'}"}`,
			wantExact: `{"broken": unquoted, "err": "{broken_inner, 'empty': 'env NSC_TOKEN=', 'authorization': '[REDACTED TOKEN]'}"}`,
			forbidden: []string{"SECRET_SQ_DICT_BR"},
		},
		{
			name:      "D1_nested_sq_dict_inside_dq_md_auth",
			input:     `{"broken": unquoted, "err": "{'a': 'authorization: [Bearer SECRET_SQ_MD', 'b': 'keep'}"}`,
			wantExact: `{"broken": unquoted, "err": "{'a': 'authorization: [Bearer [REDACTED TOKEN]', 'b': 'keep'}"}`,
			forbidden: []string{"SECRET_SQ_MD"},
		},

		// E1*: redactTokenSpecObjects broken JSON & unclosed-brace swallow guard
		{
			name:      "E1_1L_broken_json_token_spec_empty",
			input:     `{"broken": unquoted, "empty": "token_spec: {}", "headers": [{"value": "SECRET_BJ_TS"}]}`,
			wantExact: `{"broken": unquoted, "empty": "token_spec: \"[REDACTED TOKEN]\"", "headers": [{"value": "[REDACTED SECRET]"}]}`,
			forbidden: []string{"SECRET_BJ_TS"},
		},
		{
			name:      "E1_2L_broken_json_token_spec_empty",
			input:     `{"broken": unquoted, "outer": "{\"empty\": \"token_spec: {}\", \"headers\": [{\"value\": \"SECRET_BJ_2L_TS\"}]}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"empty\": \"token_spec: \\\"[REDACTED TOKEN]\\\"\", \"headers\": [{\"value\": \"[REDACTED SECRET]\"}]}"}`,
			forbidden: []string{"SECRET_BJ_2L_TS"},
		},
		{
			name:      "E1_3L_broken_json_token_spec_empty",
			input:     `{"broken": unquoted, "outer": "{\"inner\": \"{\\\"empty\\\": \\\"token_spec: {}\\\", \\\"headers\\\": [{\\\"value\\\": \\\"SECRET_BJ_3L_TS\\\"}]}\"}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"inner\": \"{\\\"empty\\\": \\\"token_spec: \\\\\\\"[REDACTED TOKEN]\\\\\\\"\\\", \\\"headers\\\": [{\\\"value\\\": \\\"[REDACTED SECRET]\\\"}]}\"}"}`,
			forbidden: []string{"SECRET_BJ_3L_TS"},
		},
		{
			name:      "E1_sq_broken_json_token_spec_empty",
			input:     `{'broken': unquoted, 'empty': 'token_spec: {}', 'next': 'keep'}`,
			wantExact: `{'broken': unquoted, 'empty': 'token_spec: "[REDACTED TOKEN]"', 'next': 'keep'}`,
		},
		{
			name:      "E1_trunc_eof_token_spec_empty",
			input:     `{"broken": unquoted, "empty": "token_spec: {}`,
			wantExact: `{"broken": unquoted, "empty": "token_spec: \"[REDACTED TOKEN]\"`,
		},
		{
			name:      "E1_unclosed_brace_swallow_guard",
			input:     `{"broken": unquoted, "empty": "token_spec: {", "err": "x", "y": "}"}`,
			wantExact: `{"broken": unquoted, "empty": "token_spec: {", "err": "x", "y": "}"}`,
		},
		{
			name:      "E1_nested_sq_inside_broken_dq_escapes_dq",
			input:     `{"broken": unquoted, "err": "{broken, 'a': 'token_spec: {}', 'b': 'keep'}"}`,
			wantExact: `{"broken": unquoted, "err": "{broken, 'a': 'token_spec: \"[REDACTED TOKEN]\"', 'b': 'keep'}"}`,
		},

		// G1..G9: 39d2e68f Finding 1 (redactEnvVarValues Section 2, 2L/3L broken JSON)
		{
			name:      "G1_2L_empty_nsc_token_headers",
			input:     `{"broken": unquoted, "outer": "{\"empty\": \"env NSC_TOKEN=\", \"headers\": [{\"value\": \"SECRET_BJ_2L_HDR\"}]}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"empty\": \"env NSC_TOKEN=\", \"headers\": [{\"value\": \"[REDACTED SECRET]\"}]}"}`,
			forbidden: []string{"SECRET_BJ_2L_HDR"},
		},
		{
			name:      "G2_2L_empty_nsc_token_auth",
			input:     `{"broken": unquoted, "outer": "{\"empty\": \"env NSC_TOKEN=\", \"authorization\": \"SECRET_BJ_2L_AUTH\"}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"empty\": \"env NSC_TOKEN=\", \"authorization\": \"[REDACTED TOKEN]\"}"}`,
			forbidden: []string{"SECRET_BJ_2L_AUTH"},
		},
		{
			name:      "G3_2L_empty_nsc_token_vf",
			input:     `{"broken": unquoted, "outer": "{\"empty\": \"env NSC_TOKEN=\", \"value_from\": {\"static\": \"SECRET_BJ_2L_VF\"}}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"empty\": \"env NSC_TOKEN=\", \"value_from\": {\"static\": \"[REDACTED SECRET]\"}}"}`,
			forbidden: []string{"SECRET_BJ_2L_VF"},
		},
		{
			name:      "G4_2L_empty_nsc_token_next",
			input:     `{"broken": unquoted, "outer": "{\"empty\": \"env NSC_TOKEN=\", \"next\": \"keep\"}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"empty\": \"env NSC_TOKEN=\", \"next\": \"keep\"}"}`,
		},
		{
			name:      "G5_3L_empty_nsc_token_headers",
			input:     `{"broken": unquoted, "outer": "{\"inner\": \"{\\\"empty\\\": \\\"env NSC_TOKEN=\\\", \\\"headers\\\": [{\\\"value\\\": \\\"SECRET_BJ_3L_HDR\\\"}]}\"}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"inner\": \"{\\\"empty\\\": \\\"env NSC_TOKEN=\\\", \\\"headers\\\": [{\\\"value\\\": \\\"[REDACTED SECRET]\\\"}]}\"}"}`,
			forbidden: []string{"SECRET_BJ_3L_HDR"},
		},
		{
			name:      "G6_2L_2bs_nsc_token_headers_b4",
			input:     `{"broken": unquoted, "outer": "{\"empty\": \"env NSC_TOKEN=\\\\\", \"headers\": [{\"value\": \"SECRET_ENV_2L_B4\"}]}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"empty\": \"env NSC_TOKEN=[REDACTED]\", \"headers\": [{\"value\": \"[REDACTED SECRET]\"}]}"}`,
			forbidden: []string{"SECRET_ENV_2L_B4"},
		},
		{
			name:      "G6_2L_2bs_nsc_token_headers_b5",
			input:     `{"broken": unquoted, "outer": "{\"empty\": \"env NSC_TOKEN=\\\\\"\", \"headers\": [{\"value\": \"SECRET_ENV_2L_B5\"}]}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"empty\": \"env NSC_TOKEN=[REDACTED]\"\", \"headers\": [{\"value\": \"[REDACTED SECRET]\"}]}"}`,
			forbidden: []string{"SECRET_ENV_2L_B5"},
		},
		{
			name:      "G7_2L_esc_dq_nsc_token_next",
			input:     `{"broken": unquoted, "outer": "{\"empty\": \"env NSC_TOKEN=\\\"\", \"next\": \"keep\"}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"empty\": \"env NSC_TOKEN=[REDACTED]\", \"next\": \"keep\"}"}`,
		},
		{
			name:      "G8_2L_2bs_nsc_token_secret_redacted",
			input:     `{"broken": unquoted, "outer": "{\"err\": \"env NSC_TOKEN=\\\\\"SECRET_2L_2BS\\\\\" next\"}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"err\": \"env NSC_TOKEN=[REDACTED] next\"}"}`,
			forbidden: []string{"SECRET_2L_2BS"},
		},
		{
			name:      "G9_1L_e1_e2_trailing_2bs_headers",
			input:     `{"broken": unquoted, "e1": "env NSC_TOKEN=\\", "e2": "foo=\\", "headers": [{"value": "SECRET_E1E2"}]}`,
			wantExact: `{"broken": unquoted, "e1": "env NSC_TOKEN=[REDACTED]", "e2": "foo=\\", "headers": [{"value": "[REDACTED SECRET]"}]}`,
			forbidden: []string{"SECRET_E1E2"},
		},

		// H1..H6: Sibling !hasSpan containers (redactContainerSpan, redactEnvVarObjects, redactAuthArrays)
		{
			name:      "H1_headers_unclosed_does_not_leak_sibling_headers",
			input:     `{"broken": unquoted, "err": "headers: [", "msg": "value=", "headers": [{"value": "SECRET_REAL"}]}`,
			wantExact: `{"broken": unquoted, "err": "headers: [", "msg": "value=", "headers": [{"value": "[REDACTED SECRET]"}]}`,
			forbidden: []string{"SECRET_REAL"},
		},
		{
			name:      "H2_value_from_unclosed_does_not_leak_sibling_vf",
			input:     `{"broken": unquoted, "err": "value_from: {", "msg": "static=", "value_from": {"static": "SECRET_VF_LEAK"}}}`,
			wantExact: `{"broken": unquoted, "err": "value_from: {", "msg": "static=", "value_from": {"static": "[REDACTED SECRET]"}}}`,
			forbidden: []string{"SECRET_VF_LEAK"},
		},
		{
			name:      "H3_headers_unclosed_preserves_public_value",
			input:     `{"broken": unquoted, "err": "headers: [", "value": "public_keep", "b": "]"}`,
			wantExact: `{"broken": unquoted, "err": "headers: [", "value": "public_keep", "b": "]"}`,
		},
		{
			name:      "H4_nsc_token_obj_unclosed_preserves_siblings",
			input:     `{"broken": unquoted, "empty": "NSC_TOKEN={", "a": "1", "b": "}", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "empty": "NSC_TOKEN={", "a": "1", "b": "}", "next": "keep"}`,
		},
		{
			name:      "H5_auth_array_unclosed_preserves_siblings",
			input:     `{"broken": unquoted, "err": "authorization: [", "a": "1", "b": "]"}`,
			wantExact: `{"broken": unquoted, "err": "authorization: [", "a": "1", "b": "]"}`,
		},
		{
			name:      "H6_multiline_prototext_headers_after_stray_dq",
			input:     "prefix \"stray headers: [\n  value: \"SECRET_ML\"\n]",
			wantExact: "prefix \"stray headers: [\n  value: \"[REDACTED SECRET]\"\n]",
			forbidden: []string{"SECRET_ML"},
		},

		// X2 & L2..L4: Case X2 stray sq & logfmt whitespace/adjacent-quote continuations
		{
			name:      "X2_users_possessive_before_broken_json_sq_in_dq",
			input:     `users' error: {"broken": unquoted, "token": "a ' b"}`,
			wantExact: `users' error: {"broken": unquoted, "token": "[REDACTED TOKEN]"}`,
			forbidden: []string{"a ' b"},
		},
		{
			name:      "X2_stray_sq_before_broken_json_sq_in_dq",
			input:     `quote: ' {"broken": unquoted, "token": "a ' b"}`,
			wantExact: `quote: ' {"broken": unquoted, "token": "[REDACTED TOKEN]"}`,
			forbidden: []string{"a ' b"},
		},
		{
			name:      "L2_logfmt_empty_nsc_token_before_headers",
			input:     `log msg="env NSC_TOKEN=" headers: [{"value": "SECRET_L2"}]`,
			wantExact: `log msg="env NSC_TOKEN=" headers: [{"value": "[REDACTED SECRET]"}]`,
			forbidden: []string{"SECRET_L2"},
		},
		{
			name:      "L3_adjacent_dq_empty_nsc_token_before_headers",
			input:     `{"broken": unquoted, "a": "env NSC_TOKEN=" "headers": [{"value": "SECRET_L3"}]}`,
			wantExact: `{"broken": unquoted, "a": "env NSC_TOKEN=" "headers": [{"value": "[REDACTED SECRET]"}]}`,
			forbidden: []string{"SECRET_L3"},
		},
		{
			name:      "L4_logfmt_empty_nsc_token_before_auth",
			input:     `log msg="env NSC_TOKEN=" authorization="Bearer SECRET_L4"`,
			wantExact: `log msg="env NSC_TOKEN=" authorization="Bearer [REDACTED TOKEN]"`,
			forbidden: []string{"SECRET_L4"},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := redact.Secrets(tc.input)
			for _, f := range tc.forbidden {
				if strings.Contains(got, f) {
					t.Fatalf("SECURITY LEAK: %q survived redact.Secrets:\n%s", f, got)
				}
			}
			for _, req := range tc.required {
				if !strings.Contains(got, req) {
					t.Fatalf("expected %q in redacted output:\n%s", req, got)
				}
			}
			if tc.wantExact != "" && got != tc.wantExact {
				t.Fatalf("exact output mismatch:\ngot:  %q\nwant: %q", got, tc.wantExact)
			}
			if tc.isJSON {
				if !json.Valid([]byte(got)) {
					t.Fatalf("Secrets produced invalid outer JSON: %s", got)
				}
				if tc.innerKey != "" {
					var m map[string]string
					if err := json.Unmarshal([]byte(got), &m); err != nil {
						t.Fatalf("outer unmarshal failed: %v", err)
					}
					if !json.Valid([]byte(m[tc.innerKey])) {
						t.Fatalf("Secrets produced invalid inner JSON (%s): %s", tc.innerKey, m[tc.innerKey])
					}
				}
			}
			if second := redact.Secrets(got); second != got {
				t.Fatalf("Secrets is not 2-pass idempotent:\nfirst:  %q\nsecond: %q", got, second)
			}
		})
	}
}

func TestSecrets_Iter18_LinearScaling(t *testing.T) {
	// Intentionally sequential at batch level and race-aware in repeat count so
	// -race scaling checks verify O(N) behavior without CPU-contention timeouts.
	batches := [][]struct {
		name   string
		unit   string
		suffix string
		check  func(t *testing.T, out string)
	}{
		{
			{
				name: "broken_json_empty_nsc_token",
				unit: `{"broken":unquoted,"e":"env NSC_TOKEN="},`,
			},
			{
				name: "stray_sq_md_bearer_sq",
				unit: `" 'x' authorization: [Bearer 'x' `,
			},
			{
				name: "users_possessive_env_sq_secret",
				unit: `users' error: env NSC_TOKEN='SECRET' `,
			},
			{
				name: "alternating_quote_bs_depths",
				unit: `\" " \" "`,
			},
		},
		{
			{
				name: "broken_json_2lvl_empty_nsc_token",
				unit: `{"broken":unquoted,"outer":"{\"e\":\"env NSC_TOKEN=\"}"},`,
			},
			{
				name: "broken_json_trailing_2bs_token",
				unit: `{"broken":unquoted,"err":"token=\\"},`,
			},
			{
				name: "broken_json_sq_auth_key",
				unit: `{"broken":unquoted,"err":"'authorization': "},`,
			},
			{
				name: "broken_json_unclosed_token_spec",
				unit: `{"broken":unquoted,"err":"token_spec: { "},`,
			},
		},
		{
			{
				name: "broken_json_unclosed_headers_arr",
				unit: `{"broken":unquoted,"err":"headers: [ "},`,
			},
			{
				name: "broken_json_unclosed_nsc_token_obj",
				unit: `{"broken":unquoted,"err":"NSC_TOKEN={ "},`,
			},
			{
				name: "broken_json_unclosed_md_bearer",
				unit: `{"broken":unquoted,"err":"authorization: [Bearer x"},`,
			},
		},
		{
			{
				name: "p7_colon_brace_secret_lookahead",
				unit: `quote: ' env NSC_TOKEN=':{secret}' `,
				check: func(t *testing.T, out string) {
					t.Helper()
					if strings.Contains(out, "{secret}") || strings.Contains(out, "secret") {
						t.Fatalf("p7_colon_brace_secret_lookahead leaked secret")
					}
				},
			},
			{
				name: "p7_colon_unclosed_brace_lookahead",
				unit: `quote: ' env NSC_TOKEN=':{ `,
			},
			{
				name:   "p5_md_nested_brackets_with_tail",
				unit:   `authorization: [Bearer a[0] `,
				suffix: `authorization: [Bearer SECRET_TAIL]`,
				check: func(t *testing.T, out string) {
					t.Helper()
					if strings.Contains(out, "SECRET_TAIL") {
						t.Fatalf("p5_md_nested_brackets_with_tail leaked SECRET_TAIL")
					}
					if !strings.Contains(out, "authorization: [Bearer [REDACTED TOKEN]]") {
						t.Fatalf("p5_md_nested_brackets_with_tail did not redact trailing valid header")
					}
				},
			},
		},
	}

	n1, n2 := 10000, 20000
	if raceEnabled {
		n1, n2 = 1250, 2500
	}

	for idx, batch := range batches {
		batch := batch
		t.Run(fmt.Sprintf("batch_%d", idx+1), func(t *testing.T) {
			for _, tc := range batch {
				tc := tc
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()
					in1 := strings.Repeat(tc.unit, n1) + tc.suffix
					in2 := strings.Repeat(tc.unit, n2) + tc.suffix

					s1 := time.Now()
					out1 := redact.Secrets(in1)
					d1 := time.Since(s1)

					s2 := time.Now()
					out2 := redact.Secrets(in2)
					d2 := time.Since(s2)

					if tc.check != nil {
						tc.check(t, out1)
						tc.check(t, out2)
					}

					t.Logf("%s n1=%d (%v, len=%d) n2=%d (%v, len=%d)", tc.name, n1, d1, len(in1), n2, d2, len(in2))
					if d1 > 30*time.Second || d2 > 60*time.Second {
						t.Fatalf("%s: expected linear-time execution, got d1=%v d2=%v", tc.name, d1, d2)
					}
					if d1 > 100*time.Millisecond && d2 > 4*d1 {
						t.Fatalf("%s: expected linear scaling (d2 <= 4*d1), got d1=%v d2=%v", tc.name, d1, d2)
					}
				})
			}
		})
	}
}

func TestSecrets_Iter19_Parity_Colon_EnclosingFallback_NestedBrackets(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		input     string
		wantExact string
		forbidden []string
		required  []string
		isJSON    bool
		innerKey  string
	}{
		// P7_colon_* (Finding 1: colon-prefixed secrets after stray quotes, 1L/2L/3L/truncated)
		{
			name:      "P7_colon_0day_secret",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':0day_secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"0day_secret"},
		},
		{
			name:      "P7_colon_brace_secret",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':{secret}'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"{secret}", "secret"},
		},
		{
			name:      "P7_colon_brace_comma_secret",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':{a},b'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"{a},b"},
		},
		{
			name:      "P7_colon_brace_word_secret",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':{a}secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"{a}secret"},
		},
		{
			name:      "P7_colon_true",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':true'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{":true"},
		},
		{
			name:      "P7_colon_false",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':false'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{":false"},
		},
		{
			name:      "P7_colon_null",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':null'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{":null"},
		},
		{
			name:      "P7_colon_neg_num",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':-123'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"-123"},
		},
		{
			name:      "P7_colon_bracket",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':[x]'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"[x]"},
		},
		{
			name:      "P7_colon_dq_x_raw",
			input:     `quote: ' env NSC_TOKEN=':"x"' next=keep`,
			wantExact: `quote: ' env NSC_TOKEN=[REDACTED] next=keep`,
			forbidden: []string{`:"x"`},
		},
		{
			name:      "P7_colon_dq_x_2lvl",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':\"x\"'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{`\"x\"`},
		},
		{
			name:      "P7_colon_esc_sq_in_sq",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':\'abc\''", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"abc"},
		},
		{
			name:      "P7_colon_ip",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':127.0.0.1'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"127.0.0.1"},
		},
		{
			name:      "P7_colon_trunc",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':0day_secret", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"0day_secret"},
		},
		{
			name:      "P7_colon_2L_esc_dq",
			input:     `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, \"err\": \"env NSC_TOKEN=\\\":0day_secret\\\"\", \"next\": \"keep\"}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, \"err\": \"env NSC_TOKEN=[REDACTED]\", \"next\": \"keep\"}"}`,
			forbidden: []string{"0day_secret"},
		},
		{
			name:      "P7_colon_3L_esc_dq",
			input:     `{"broken": unquoted, "outer": "{\"inner\": \"{\\\"msg\\\": \\\"unclosed, env NSC_TOKEN=\\\\\\\":0day_secret\\\\\\\"\\\"}\"}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"inner\": \"{\\\"msg\\\": \\\"unclosed, env NSC_TOKEN=[REDACTED]\\\"}\"}"}`,
			forbidden: []string{"0day_secret"},
		},
		{
			name:      "P7_token_colon_0day_secret",
			input:     `{"broken": unquoted, "err": "quote: ' token=':0day_secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' token='[REDACTED TOKEN]'", "next": "keep"}`,
			forbidden: []string{"0day_secret"},
		},
		{
			name:      "P7_colon_dq_in_sq_sym",
			input:     `{'broken': unquoted, 'err': 'say " env NSC_TOKEN=":0day_secret"', 'next': 'keep'}`,
			wantExact: `{'broken': unquoted, 'err': 'say " env NSC_TOKEN=[REDACTED]', 'next': 'keep'}`,
			forbidden: []string{"0day_secret"},
		},

		// P7_delim_* (adjacent/truncated closing-delimiter prefix secrets)
		{
			name:      "P7_delim_brace_comma",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN='},secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "P7_delim_double_brace",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN='}}secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "P7_delim_bracket_comma",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN='],secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "P7_delim_double_bracket",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=']]secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "P7_delim_comma_brace",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=',}secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "P7_delim_comma_bracket",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=',]secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "P7_delim_trunc_brace",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN='}secret", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "P7_delim_trunc_comma",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=',secret", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "P7_delim_trunc_semi",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=';secret", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},

		// P7 negative / dict preservation cases
		{
			name:      "P7_neg_sq_dict_nsc_token_keep",
			input:     `{'env NSC_TOKEN=': 'keep', 'next': 'ok'}`,
			wantExact: `{'env NSC_TOKEN=': 'keep', 'next': 'ok'}`,
		},
		{
			name:      "P7_neg_sq_dict_nsc_token_123",
			input:     `{'env NSC_TOKEN=': 123, 'next': 'ok'}`,
			wantExact: `{'env NSC_TOKEN=': 123, 'next': 'ok'}`,
		},
		{
			name:      "P7_neg_sq_dict_nsc_token_true",
			input:     `{'env NSC_TOKEN=': true, 'next': 'ok'}`,
			wantExact: `{'env NSC_TOKEN=': true, 'next': 'ok'}`,
		},
		{
			name:      "P7_neg_broken_sq_nsc_token_123",
			input:     `{'broken': unquoted, 'env NSC_TOKEN=': 123, 'next': 'ok'}`,
			wantExact: `{'broken': unquoted, 'env NSC_TOKEN=': 123, 'next': 'ok'}`,
		},
		{
			name:      "P7_neg_json_valid_nsc_token_123",
			input:     `{"env NSC_TOKEN=": 123, "next": "ok"}`,
			wantExact: `{"env NSC_TOKEN=": 123, "next": "ok"}`,
			isJSON:    true,
		},
		{
			name:      "P7_neg_json_valid_nsc_token_true",
			input:     `{"env NSC_TOKEN=": true, "next": "ok"}`,
			wantExact: `{"env NSC_TOKEN=": true, "next": "ok"}`,
			isJSON:    true,
		},
		{
			name:      "P7_neg_broken_sq_nested_obj",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': {'a': 1}}"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=': {'a': 1}}"}`,
		},
		{
			name:      "P7_neg_broken_sq_nested_arr",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': ['a', 'b']}"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=': ['a', 'b']}"}`,
		},
		{
			name:      "P7_neg_broken_sq_trailing_its",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 123} it's ok"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 123} it's ok"}`,
		},
		{
			name:      "P7_neg_prose_colon_after_sq",
			input:     `{"broken": unquoted, "err": "'authorization: [Bearer ': invalid header", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "'authorization: [Bearer ': invalid header", "next": "keep"}`,
		},

		// F2 / P7_D1_dq_in_sq (Finding 2: symmetric inner-" vs minSQClose & bsLen > 0)
		{
			name:      "F2_dq_in_sq_md",
			input:     `{'broken': unquoted, 'err': 'say " authorization: [Bearer "SECRET_DQ"', 'tags': ['keep']}`,
			wantExact: `{'broken': unquoted, 'err': 'say " authorization: [Bearer [REDACTED TOKEN]', 'tags': ['keep']}`,
			forbidden: []string{"SECRET_DQ"},
		},
		{
			name:      "F2_dq_space_in_sq_md",
			input:     `{'broken': unquoted, 'err': 'say " authorization: [Bearer " SECRET_DQ"', 'tags': ['keep']}`,
			wantExact: `{'broken': unquoted, 'err': 'say " authorization: [Bearer [REDACTED TOKEN]', 'tags': ['keep']}`,
			forbidden: []string{"SECRET_DQ"},
		},
		{
			name:      "F2_dq_in_sq_auth_arr",
			input:     `{'broken': unquoted, 'err': 'say " authorization: ["SECRET_DQ"', 'tags': ['keep']}`,
			wantExact: `{'broken': unquoted, 'err': 'say " authorization: ["[REDACTED TOKEN]"', 'tags': ['keep']}`,
			forbidden: []string{"SECRET_DQ"},
		},
		{
			name:      "F2_2L_3bs_dq_in_1bs",
			input:     `{"broken": unquoted, "outer": "{\"err\": \"say \\\" authorization: [Bearer \\\"SECRET_3BS\\\"\", \"tags\": [\"keep\"]}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"err\": \"say \\\" authorization: [Bearer [REDACTED TOKEN]\", \"tags\": [\"keep\"]}"}`,
			forbidden: []string{"SECRET_3BS"},
		},
		{
			name:      "F2_2L_3bs_sq_in_1bs",
			input:     `{"broken": unquoted, "outer": "{\"err\": \"say \\\' authorization: [Bearer \\\'SECRET_3SQ\\\'\", \"tags\": [\"keep\"]}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"err\": \"say \\\' authorization: [Bearer [REDACTED TOKEN]\", \"tags\": [\"keep\"]}"}`,
			forbidden: []string{"SECRET_3SQ"},
		},
		{
			name:      "P7_D1_secret_dq_in_sq_2L_outer_sq",
			input:     `{'broken': unquoted, 'outer': '{"broken": unquoted, "err": "say \' authorization: [Bearer \'SECRET_SQ_2L\'", "tags": ["keep"]}'}`,
			wantExact: `{'broken': unquoted, 'outer': '{"broken": unquoted, "err": "say \' authorization: [Bearer [REDACTED TOKEN]", "tags": ["keep"]}'}`,
			forbidden: []string{"SECRET_SQ_2L"},
		},
		{
			name:      "P7_D1_secret_dq_in_sq_2L_outer_dq",
			input:     `{"broken": unquoted, "outer": "{\'broken\': unquoted, \'err\': \'say \" authorization: [Bearer \"SECRET_DQ_2L\"\', \'tags\': [\'keep\']}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\'broken\': unquoted, \'err\': \'say \" authorization: [Bearer [REDACTED TOKEN]\', \'tags\': [\'keep\']}"}`,
			forbidden: []string{"SECRET_DQ_2L"},
		},
		{
			name:      "P7_D1_token_sq_after_dq_in_sq",
			input:     `{'broken': unquoted, 'err': 'say " token=\'SECRET_SQ_IN\'', 'tags': ['keep']}`,
			wantExact: `{'broken': unquoted, 'err': 'say " token=\'[REDACTED TOKEN]\'', 'tags': ['keep']}`,
			forbidden: []string{"SECRET_SQ_IN"},
		},
		{
			name:      "P7_D1_empty_md_dq_in_sq_guard",
			input:     `{'broken': unquoted, 'err': 'say " authorization: [Bearer ', 'tags': ['keep']}`,
			wantExact: `{'broken': unquoted, 'err': 'say " authorization: [Bearer ', 'tags': ['keep']}`,
		},

		// F3 / P1_broken_sq_* (Finding 3: bounded isClosingEnclEndWithBound, outer-frame fallback, deepestDoubleQuoteFrameBefore)
		{
			name:      "F3_broken_sq_ts_swallow",
			input:     `{"broken": unquoted, "err": "{broken_inner, 'a': 'x token_spec: {'} text", "other": "a'b", "y": "}"}`,
			wantExact: `{"broken": unquoted, "err": "{broken_inner, 'a': 'x token_spec: {'} text", "other": "a'b", "y": "}"}`,
		},
		{
			name:      "F3_broken_sq_headers_leak",
			input:     `{"broken": unquoted, "err": "{broken_inner, 'a': 'x headers: ['} text", "other": "a'b", "value": "public_keep", "b": "]"}`,
			wantExact: `{"broken": unquoted, "err": "{broken_inner, 'a': 'x headers: ['} text", "other": "a'b", "value": "public_keep", "b": "]"}`,
		},
		{
			name:      "F3_broken_sq_headers_secret",
			input:     `{"broken": unquoted, "err": "{broken_inner, 'a': 'x headers: ['} text", "other": "a'b", "msg": "value=", "headers": [{"value": "SECRET_P1_UNQ"}]}`,
			wantExact: `{"broken": unquoted, "err": "{broken_inner, 'a': 'x headers: ['} text", "other": "a'b", "msg": "value=", "headers": [{"value": "[REDACTED SECRET]"}]}`,
			forbidden: []string{"SECRET_P1_UNQ"},
		},
		{
			name:      "F3_broken_sq_auth_arr",
			input:     `{"broken": unquoted, "err": "{broken_inner, 'a': 'x authorization: ['} text", "other": "a'b", "b": "]"}`,
			wantExact: `{"broken": unquoted, "err": "{broken_inner, 'a': 'x authorization: ['} text", "other": "a'b", "b": "]"}`,
		},
		{
			name:      "F3_broken_sq_env_obj",
			input:     `{"broken": unquoted, "err": "{broken_inner, 'a': 'x NSC_TOKEN={'} text", "other": "a'b", "y": "}"}`,
			wantExact: `{"broken": unquoted, "err": "{broken_inner, 'a': 'x NSC_TOKEN={'} text", "other": "a'b", "y": "}"}`,
		},
		{
			name:      "F3_broken_sq_value_from",
			input:     `{"broken": unquoted, "err": "{broken_inner, 'a': 'x value_from: {'} text", "other": "a'b", "static": "public_keep", "b": "}"}`,
			wantExact: `{"broken": unquoted, "err": "{broken_inner, 'a': 'x value_from: {'} text", "other": "a'b", "static": "public_keep", "b": "}"}`,
		},
		{
			name:      "F3_broken_sq_ts_closed_before_other_apos",
			input:     `{"broken": unquoted, "err": "{broken_inner, 'a': 'x token_spec: {}'} text", "other": "a'b", "y": "}"}`,
			wantExact: `{"broken": unquoted, "err": "{broken_inner, 'a': 'x token_spec: \"[REDACTED TOKEN]\"'} text", "other": "a'b", "y": "}"}`,
		},
		{
			name:      "F3_broken_sq_headers_closed_before_other_apos",
			input:     `{"broken": unquoted, "err": "{broken_inner, 'a': 'x headers: [{\"value\": \"SECRET_P1_IN\"}]'} text", "other": "a'b", "value": "public_keep"}`,
			wantExact: `{"broken": unquoted, "err": "{broken_inner, 'a': 'x headers: [{\"value\": \"[REDACTED SECRET]\"}]'} text", "other": "a'b", "value": "public_keep"}`,
			forbidden: []string{"SECRET_P1_IN"},
		},
		{
			name:      "F3_fallback_inner_sq_to_dq",
			input:     `{"broken": unquoted, "err": "say ' token_spec: {'foo' text", "other": "a'b", "y": "}"}`,
			wantExact: `{"broken": unquoted, "err": "say ' token_spec: {'foo' text", "other": "a'b", "y": "}"}`,
		},
		{
			name:      "F3_2L_fallback_3bs_to_1bs",
			input:     `{"broken": unquoted, "outer": "{\"err\": \"say \\\" token_spec: {\\\"k\\\": \\\"v\\\"\", \"other\": \"a\\\"b\", \"y\": \"}\"}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"err\": \"say \\\" token_spec: {\\\"k\\\": \\\"v\\\"\", \"other\": \"a\\\"b\", \"y\": \"}\"}"}`,
		},
		{
			name:      "F3_stray_dq_in_sq_ts",
			input:     `{'broken': unquoted, 'err': 'say " token_spec: {}', 'other': 'a"b'}`,
			wantExact: `{'broken': unquoted, 'err': 'say " token_spec: "[REDACTED TOKEN]"', 'other': 'a"b'}`,
		},

		// P5_md_brackets (findMDAuthHeaderEnd nested brackets & activeCanClose)
		{
			name:      "P5_md_nested_brk_json",
			input:     `{"broken": unquoted, "err": "authorization: [Bearer a[0] SECRET_P5_BRK", "tags": ["keep"]}`,
			wantExact: `{"broken": unquoted, "err": "authorization: [Bearer [REDACTED TOKEN]", "tags": ["keep"]}`,
			forbidden: []string{"SECRET_P5_BRK"},
		},
		{
			name:      "P5_md_nested_brk_basic",
			input:     `{"broken": unquoted, "err": "authorization: [Basic a[0] SECRET_P5_BASIC", "tags": ["keep"]}`,
			wantExact: `{"broken": unquoted, "err": "authorization: [Basic [REDACTED SECRET]", "tags": ["keep"]}`,
			forbidden: []string{"SECRET_P5_BASIC"},
		},
		{
			name:      "P5_md_nested_brk_closed",
			input:     `authorization: [Bearer a[0] SECRET_P5_BRK] next=keep`,
			wantExact: `authorization: [Bearer [REDACTED TOKEN]] next=keep`,
			forbidden: []string{"SECRET_P5_BRK"},
		},
		{
			name:      "P5_md_nested_brk_map",
			input:     `rpc error: metadata=map[authorization:[Bearer a[0] SECRET_P5_BRK] x-other:[1]]`,
			wantExact: `rpc error: metadata=map[authorization:[Bearer [REDACTED TOKEN]] x-other:[1]]`,
			forbidden: []string{"SECRET_P5_BRK"},
		},
		{
			name:      "P5_md_valid_tok_keep",
			input:     `authorization: [Bearer tok] keep`,
			wantExact: `authorization: [Bearer [REDACTED TOKEN]] keep`,
		},
		{
			name:      "P5_md_valid_adj_bracket",
			input:     `authorization: [Bearer a] [other]`,
			wantExact: `authorization: [Bearer [REDACTED TOKEN]] [other]`,
		},
		{
			name:      "P5_md_valid_redacted_sq",
			input:     `authorization: [Bearer '[REDACTED TOKEN]']`,
			wantExact: `authorization: [Bearer [REDACTED TOKEN]]`,
		},
		{
			name:      "P5_md_tail_valid_after_nested",
			input:     `authorization: [Bearer a[0] authorization: [Bearer SECRET_TAIL]`,
			wantExact: `authorization: [Bearer a[0] authorization: [Bearer [REDACTED TOKEN]]`,
			forbidden: []string{"SECRET_TAIL"},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := redact.Secrets(tc.input)
			for _, f := range tc.forbidden {
				if strings.Contains(got, f) {
					t.Fatalf("SECURITY LEAK: %q survived redact.Secrets:\n%s", f, got)
				}
			}
			for _, req := range tc.required {
				if !strings.Contains(got, req) {
					t.Fatalf("expected %q in redacted output:\n%s", req, got)
				}
			}
			if tc.wantExact != "" && got != tc.wantExact {
				t.Fatalf("exact output mismatch:\ngot:  %q\nwant: %q", got, tc.wantExact)
			}
			if tc.isJSON {
				if !json.Valid([]byte(got)) {
					t.Fatalf("Secrets produced invalid outer JSON: %s", got)
				}
				if tc.innerKey != "" {
					var m map[string]string
					if err := json.Unmarshal([]byte(got), &m); err != nil {
						t.Fatalf("outer unmarshal failed: %v", err)
					}
					if !json.Valid([]byte(m[tc.innerKey])) {
						t.Fatalf("Secrets produced invalid inner JSON (%s): %s", tc.innerKey, m[tc.innerKey])
					}
				}
			}
			if second := redact.Secrets(got); second != got {
				t.Fatalf("Secrets is not 2-pass idempotent:\nfirst:  %q\nsecond: %q", got, second)
			}
		})
	}
}

func TestSecrets_Iter20_Colon_Delim_Enclosing_N4_N6_N10(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		input     string
		wantExact string
		forbidden []string
		required  []string
		isJSON    bool
		innerKey  string
		check     func(t *testing.T, got string)
	}{
		// F1: closeIdx+1 -> nextAfterCloseQuote (2L/3L escaped colon- and comma-delimited secrets)
		{
			name:      "ADV2_1bs_colon_comma_secret",
			input:     `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, env NSC_TOKEN=\\\":secret,\\\", \"next\": \"keep\"}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, env NSC_TOKEN=[REDACTED], \"next\": \"keep\"}"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "ADV2_1bs_comma_secret_comma",
			input:     `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, env NSC_TOKEN=\\\",secret,\\\", \"next\": \"keep\"}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, env NSC_TOKEN=[REDACTED], \"next\": \"keep\"}"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "ADV2_1bs_sq_colon_comma_secret",
			input:     `{'broken': unquoted, 'outer': '{\'msg\': \'unclosed, env NSC_TOKEN=\\\':secret,\\\', \'next\': \'keep\'}'}`,
			wantExact: `{'broken': unquoted, 'outer': '{\'msg\': \'unclosed, env NSC_TOKEN=[REDACTED], \'next\': \'keep\'}'}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "ADV2_1bs_sq_comma_secret_comma",
			input:     `{'broken': unquoted, 'outer': '{\'msg\': \'unclosed, env NSC_TOKEN=\\\',secret,\\\', \'next\': \'keep\'}'}`,
			wantExact: `{'broken': unquoted, 'outer': '{\'msg\': \'unclosed, env NSC_TOKEN=[REDACTED], \'next\': \'keep\'}'}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "ADV2_3bs_colon_comma_secret",
			input:     `{"broken": unquoted, "outer": "{\"inner\": \"{\\\"msg\\\": \\\"unclosed, env NSC_TOKEN=\\\\\\\":secret,\\\\\\\", \\\"next\\\": \\\"keep\\\"}\"}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"inner\": \"{\\\"msg\\\": \\\"unclosed, env NSC_TOKEN=[REDACTED], \\\"next\\\": \\\"keep\\\"}\"}"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "ADV2_3bs_comma_secret_comma",
			input:     `{"broken": unquoted, "outer": "{\"inner\": \"{\\\"msg\\\": \\\"unclosed, env NSC_TOKEN=\\\\\\\",secret,\\\\\\\", \\\"next\\\": \\\"keep\\\"}\"}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"inner\": \"{\\\"msg\\\": \\\"unclosed, env NSC_TOKEN=[REDACTED], \\\"next\\\": \\\"keep\\\"}\"}"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "ADV2_1bs_brace_comma_secret",
			input:     `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, env NSC_TOKEN=\\\"},secret,\\\", \"next\": \"keep\"}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, env NSC_TOKEN=[REDACTED], \"next\": \"keep\"}"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "ADV2_1bs_part3_space_comma_secret",
			input:     `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, env NSC_TOKEN=\\\" secret,\\\", \"next\": \"keep\"}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, env NSC_TOKEN=[REDACTED], \"next\": \"keep\"}"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "ADV2_1bs_token_eq_colon_comma_secret",
			input:     `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, token=\\\":secret,\\\", \"next\": \"keep\"}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, token=\\\"[REDACTED TOKEN]\\\", \"next\": \"keep\"}"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "ADV2_1bs_token_eq_comma_secret_comma",
			input:     `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, token=\\\",secret,\\\", \"next\": \"keep\"}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, token=\\\"[REDACTED TOKEN]\\\", \"next\": \"keep\"}"}`,
			forbidden: []string{"secret"},
		},

		// F2: isLikelyClosingColonAt closed & truncated colon-prefixed secret variants + same-quote
		{
			name:      "ADV_colon_num_brace_space_secret",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':123} secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"123", "secret"},
		},
		{
			name:      "ADV_colon_num_brace_bang_secret",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':123}!secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"123", "secret"},
		},
		{
			name:      "ADV_colon_double_brace_bang_secret",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':{a}}!secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"{a}", "secret"},
		},
		{
			name:      "ADV_colon_num_comma_colon_foo",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':123,foo:secret_val_foo'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"123", "foo", "secret_val_foo"},
		},
		{
			name:      "ADV_colon_brace_comma_colon_foo",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':{a},foo:1'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"{a}", "foo"},
		},
		{
			name:      "ADV_colon_trunc_num_comma_secret",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':123,secret", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"123", "secret"},
		},
		{
			name:      "ADV_colon_trunc_num_brace_secret",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':123}secret", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"123", "secret"},
		},
		{
			name:      "ADV_colon_trunc_space_secret",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=': secret_with_space", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret_with_space"},
		},
		{
			name:      "ADV_colon_same_quote_secret",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':'secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},

		// N4: ':{'secret'}', ':['secret']', and comma/brace variants
		{
			name:      "N4_colon_brace_sq_set_secret",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':{'secret'}'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "N4_colon_bracket_sq_list_secret",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':['secret']'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "N4_colon_brace_sq_multi_set_secret",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=':{'a', 'b'}'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"'a'", "'b'"},
		},
		{
			name:      "N4_comma_brace_sq_set_secret",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=',{'secret'}'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "N4_adv_comma_prefix_brace_sq_set_secret",
			input:     `{"broken": unquoted, "err": "unclosed, ' env NSC_TOKEN=':{'secret'}'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "N4_adv_brace_prefix_brace_sq_set_secret",
			input:     `{"broken": unquoted, "err": "{' env NSC_TOKEN=':{'secret'}'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "N4_adv_brace_prefix_multi_set_secret",
			input:     `{"broken": unquoted, "err": "{' env NSC_TOKEN=':{'a', 'b'}'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"'a'", "'b'"},
		},

		// N6: genuine single-quoted dicts whose nested {...}/[...] contain apostrophes (it's ok)
		{
			name:      "N6_colon_dict_nested_dq_in_sq",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': {\"a\": \"it's ok\"}}"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=': {\"a\": \"it's ok\"}}"}`,
		},
		{
			name:      "N6_colon_dict_nested_dq_in_sq_trailing_its_ok",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': {\"a\": \"it's ok\"}} it's ok"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=': {\"a\": \"it's ok\"}} it's ok"}`,
		},
		{
			name:      "N6_colon_dict_nested_arr_dq_in_sq",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': [\"it's ok\", \"keep\"]}"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=': [\"it's ok\", \"keep\"]}"}`,
		},
		{
			name:      "N6_colon_dict_valid_json_outer_dq",
			input:     `{"outer": "{\"err\": \"{'env NSC_TOKEN=': {\\\"a\\\": \\\"it's ok\\\"}}\"}"}`,
			wantExact: `{"outer": "{\"err\": \"{'env NSC_TOKEN=': {\\\"a\\\": \\\"it's ok\\\"}}\"}"}`,
			isJSON:    true,
			innerKey:  "outer",
		},
		{
			name:      "N6_colon_dict_3L_nested_dq_in_sq",
			input:     `{"outer": "{\"inner\": \"{\\\"err\\\": \\\"{'env NSC_TOKEN=': {\\\\\\\"a\\\\\\\": \\\\\\\"it's ok\\\\\\\"}}\\\"}\"}"}`,
			wantExact: `{"outer": "{\"inner\": \"{\\\"err\\\": \\\"{'env NSC_TOKEN=': {\\\\\\\"a\\\\\\\": \\\\\\\"it's ok\\\\\\\"}}\\\"}\"}"}`,
			isJSON:    true,
			innerKey:  "outer",
		},
		{
			name:      "N6_colon_dict_nested_sq_esc_apos",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': {'a': 'say \"it\'s ok\"'}}"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=': {'a': 'say \"it\'s ok\"'}}"}`,
		},
		{
			name:      "N6_neg_dict_keep_and_prose_preservation",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 'keep'}", "p": "'env NSC_TOKEN=': invalid header"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 'keep'}", "p": "'env NSC_TOKEN=': invalid header"}`,
		},
		{
			name:      "N6_neg_dict_trailing_its_ok_and_nested",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': {'a': 1}} it's ok", "p": "'authorization: [Bearer ': invalid header"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=': {'a': 1}} it's ok", "p": "'authorization: [Bearer ': invalid header"}`,
		},

		// F3: case ',','}',']',';' + Part 3 comma-sandwich and non-word truncation leaks
		{
			name:      "ADV_delim_comma_secret_comma_other",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=',secret,'other'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret", "other"},
		},
		{
			name:      "ADV_delim_comma_space_secret_comma_other",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=', secret, 'other'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret", "other"},
		},
		{
			name:      "ADV_delim_brace_comma_secret_comma_other",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN='},secret,'other'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret", "other"},
		},
		{
			name:      "ADV_delim_brace_comma_space_secret_comma_other",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN='}, secret, 'other'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret", "other"},
		},
		{
			name:      "ADV_delim_part3_space_secret_comma_other",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=' secret,'other'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret", "other"},
		},
		{
			name:      "ADV_delim_trunc_brace_bang",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN='}!secret", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "ADV_delim_trunc_double_brace_bang",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN='}}!secret", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "ADV_delim_trunc_brace_comma_bang",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN='},!secret", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "ADV_delim_trunc_comma_bang",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=',!secret", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "ADV_delim_trunc_comma_brace_bang",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=',}!secret", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "ADV_delim_trunc_semi_bang",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=';!secret", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "ADV_delim_trunc_comma_nonword_symbols",
			input:     `{"a": "quote: ' env NSC_TOKEN=',/secret", "b": "quote: ' env NSC_TOKEN=',$secret", "c": "quote: ' env NSC_TOKEN=',@secret", "d": "quote: ' env NSC_TOKEN=',-secret"}`,
			wantExact: `{"a": "quote: ' env NSC_TOKEN=[REDACTED]", "b": "quote: ' env NSC_TOKEN=[REDACTED]", "c": "quote: ' env NSC_TOKEN=[REDACTED]", "d": "quote: ' env NSC_TOKEN=[REDACTED]"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "ADV_delim_comma_num_comma_other",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=',123,'other'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"123", "other"},
		},
		{
			name:      "ADV_delim_comma_num_comma_trunc",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=',123,secret", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"123", "secret"},
		},
		{
			name:      "ADV_delim_comma_colon_secret",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=',secret:'other'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret", "other"},
		},

		// F3 Negative Preservation (valid lists/dicts/prose/logfmt)
		{
			name:      "F3_neg_sq_list_ab",
			input:     `{"broken": unquoted, "err": "['env NSC_TOKEN=', 'b']", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "['env NSC_TOKEN=', 'b']", "next": "keep"}`,
		},
		{
			name:      "F3_neg_sq_list_num_b",
			input:     `{"broken": unquoted, "err": "['env NSC_TOKEN=', 123, 'b']", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "['env NSC_TOKEN=', 123, 'b']", "next": "keep"}`,
		},
		{
			name:      "F3_neg_sq_list_compact_num_b",
			input:     `{"broken": unquoted, "err": "['env NSC_TOKEN=',123,'b']", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "['env NSC_TOKEN=',123,'b']", "next": "keep"}`,
		},
		{
			name:      "F3_neg_sq_list_obj_b",
			input:     `{"broken": unquoted, "err": "['env NSC_TOKEN=', {'a': \"it's ok\"}, 'b']", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "['env NSC_TOKEN=', {'a': \"it's ok\"}, 'b']", "next": "keep"}`,
		},
		{
			name:      "F3_neg_sq_dict_ab",
			input:     `{"broken": unquoted, "err": "{'a': 'env NSC_TOKEN=', 'b': 2}", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'a': 'env NSC_TOKEN=', 'b': 2}", "next": "keep"}`,
		},
		{
			name:      "F3_neg_sq_brace_comma_obj",
			input:     `{"broken": unquoted, "err": "{'a': 'env NSC_TOKEN='}, {'b': 'other'}", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'a': 'env NSC_TOKEN='}, {'b': 'other'}", "next": "keep"}`,
		},
		{
			name:      "F3_neg_sq_brace_prose",
			input:     `{"broken": unquoted, "err": "{'a': 'env NSC_TOKEN='} prose", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'a': 'env NSC_TOKEN='} prose", "next": "keep"}`,
		},
		{
			name:      "F3_neg_sq_comma_prose",
			input:     `{"broken": unquoted, "err": "{'a': 'env NSC_TOKEN='}, prose", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'a': 'env NSC_TOKEN='}, prose", "next": "keep"}`,
		},
		{
			name:      "F3_neg_sq_semi_prose",
			input:     `{"broken": unquoted, "err": "{'a': 'env NSC_TOKEN='}; prose", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'a': 'env NSC_TOKEN='}; prose", "next": "keep"}`,
		},
		{
			name:      "F3_neg_logfmt_comma_headers",
			input:     `log msg="env NSC_TOKEN=", headers: [{"value": "SECRET_LOG_COMMA"}]`,
			wantExact: `log msg="env NSC_TOKEN=", headers: [{"value": "[REDACTED SECRET]"}]`,
			forbidden: []string{"SECRET_LOG_COMMA"},
		},

		// F4 + N10 + fb2d5f93: enclosingAnyQuoteExt tie-breaker, eff != enclBsLen, bCount==2, EOF truncation
		{
			name:      "ADV_encl_same_close_1bs_dq_ts",
			input:     `{"broken": unquoted, "err": "say \" token_spec: {}", "other": "a"}`,
			wantExact: `{"broken": unquoted, "err": "say \" token_spec: \"[REDACTED TOKEN]\"", "other": "a"}`,
		},
		{
			name:      "N10_token_spec_stray_dq_2L_1bs",
			input:     `{"broken": unquoted, "outer": "{\"err\": \"say \\\" token_spec: {}\", \"other\": \"a\\\"b\"}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"err\": \"say \\\" token_spec: \\\"[REDACTED TOKEN]\\\"\", \"other\": \"a\\\"b\"}"}`,
			check: func(t *testing.T, got string) {
				t.Helper()
				fixed := strings.Replace(got, `"broken": unquoted,`, `"broken": "ok",`, 1)
				var m map[string]string
				if err := json.Unmarshal([]byte(fixed), &m); err != nil {
					t.Fatalf("outer unmarshal failed: %v\nfixed: %s", err, fixed)
				}
				if !json.Valid([]byte(m["outer"])) {
					t.Fatalf("inner outer JSON is invalid: %s", m["outer"])
				}
			},
		},
		{
			name:      "N10_token_spec_stray_sq_2L_1bs",
			input:     `{'broken': unquoted, 'outer': '{\'err\': \'say \\\' token_spec: {}\', \'other\': \'a\\\'b\'}'}`,
			wantExact: `{'broken': unquoted, 'outer': '{\'err\': \'say \\\' token_spec: "[REDACTED TOKEN]"\', \'other\': \'a\\\'b\'}'}`,
		},
		{
			name:      "N10_token_spec_valid_outer_json_nested_stray_dq",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"say \\\" token_spec: {}\", \"other\": \"a\\\"b\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"say \\\" token_spec: \\\"[REDACTED TOKEN]\\\"\", \"other\": \"a\\\"b\"}"}`,
			isJSON:    true,
		},
		{
			name:      "N10_token_spec_bcount2_literal_bs_before_close_dq",
			input:     `{"broken": unquoted, "err": "say \" token_spec: {}\\", "other": "a"}`,
			wantExact: `{"broken": unquoted, "err": "say \" token_spec: \"[REDACTED TOKEN]\"\\", "other": "a"}`,
		},
		{
			name:      "N10_token_spec_2L_truncated_at_eof",
			input:     `{"broken": unquoted, "outer": "{\"err\": \"token_spec: {}`,
			wantExact: `{"broken": unquoted, "outer": "{\"err\": \"token_spec: \\\"[REDACTED TOKEN]\\\"`,
		},
		{
			name:      "N10_token_spec_3L_truncated_at_eof",
			input:     `{"broken": unquoted, "outer": "{\"inner\": \"{\\\"err\\\": \\\"token_spec: {}`,
			wantExact: `{"broken": unquoted, "outer": "{\"inner\": \"{\\\"err\\\": \\\"token_spec: \\\\\\\"[REDACTED TOKEN]\\\\\\\"`,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := redact.Secrets(tc.input)
			for _, f := range tc.forbidden {
				if strings.Contains(got, f) {
					t.Fatalf("SECURITY LEAK: %q survived redact.Secrets:\n%s", f, got)
				}
			}
			for _, req := range tc.required {
				if !strings.Contains(got, req) {
					t.Fatalf("expected %q in redacted output:\n%s", req, got)
				}
			}
			if tc.wantExact != "" && got != tc.wantExact {
				t.Fatalf("exact output mismatch:\ngot:  %q\nwant: %q", got, tc.wantExact)
			}
			if tc.isJSON {
				if !json.Valid([]byte(got)) {
					t.Fatalf("Secrets produced invalid outer JSON: %s", got)
				}
				if tc.innerKey != "" {
					var m map[string]string
					if err := json.Unmarshal([]byte(got), &m); err != nil {
						t.Fatalf("outer unmarshal failed: %v", err)
					}
					if !json.Valid([]byte(m[tc.innerKey])) {
						t.Fatalf("Secrets produced invalid inner JSON (%s): %s", tc.innerKey, m[tc.innerKey])
					}
				}
			}
			if tc.check != nil {
				tc.check(t, got)
			}
			if second := redact.Secrets(got); second != got {
				t.Fatalf("Secrets is not 2-pass idempotent:\nfirst:  %q\nsecond: %q", got, second)
			}
		})
	}
}

func TestSecrets_Iter20_LinearScaling(t *testing.T) {
	// Intentionally sequential at batch level and race-aware in repeat count so
	// -race scaling checks verify O(N) behavior without CPU-contention timeouts.
	type scalingCase struct {
		name  string
		build func(n int) string
		check func(t *testing.T, out, in string)
	}

	batches := [][]scalingCase{
		{
			{
				name: "n6_colon_dict_nested_dq_in_sq",
				build: func(n int) string {
					return `{"broken": unquoted, "err": "` + strings.Repeat(`{'env NSC_TOKEN=': {\"a\": \"it's ok\"}}, `, n) + `"}`
				},
				check: func(t *testing.T, out, in string) {
					t.Helper()
					if out != in {
						t.Fatalf("n6_colon_dict_nested_dq_in_sq corrupted dict")
					}
				},
			},
			{
				name: "n6_colon_unclosed_brace_in_dq",
				build: func(n int) string {
					return `{"broken": unquoted, "err": "` + strings.Repeat(`quote: ' env NSC_TOKEN=':{ `, n) + `"}`
				},
			},
			{
				name: "n6_colon_unclosed_dq_in_brace",
				build: func(n int) string {
					return `{"broken": unquoted, "err": "` + strings.Repeat(`quote: ' env NSC_TOKEN=':{\"a\": `, n) + `"}`
				},
			},
			{
				name: "n6_nested_colon_dict_braces",
				build: func(n int) string {
					return `{"broken": unquoted, "err": "` + strings.Repeat(`{'env NSC_TOKEN=': `, n) + `1` + strings.Repeat(`}`, n) + `"}`
				},
				check: func(t *testing.T, out, in string) {
					t.Helper()
					if out != in {
						t.Fatalf("n6_nested_colon_dict_braces corrupted nested dict")
					}
				},
			},
		},
		{
			{
				name: "n6_colon_dict_trailing_its_ok",
				build: func(n int) string {
					return `{"broken": unquoted, "err": "` + strings.Repeat(`{'env NSC_TOKEN=': 123} it's ok `, n) + `"}`
				},
				check: func(t *testing.T, out, in string) {
					t.Helper()
					if out != in {
						t.Fatalf("n6_colon_dict_trailing_its_ok corrupted dict")
					}
				},
			},
			{
				name: "n6_repeated_unclosed_quotes",
				build: func(n int) string {
					return `{"broken": unquoted, "err": "` + strings.Repeat(`{'env NSC_TOKEN=': \"unclosed `, n) + `"}`
				},
			},
			{
				name: "adv2_1bs_colon_comma",
				build: func(n int) string {
					return strings.Repeat(`{"broken": unquoted, "outer": "{\"msg\": \"unclosed, env NSC_TOKEN=\\\":secret,\\\", \"next\": \"keep\"}"},`, n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "secret") {
						t.Fatalf("adv2_1bs_colon_comma leaked secret")
					}
				},
			},
			{
				name: "adv2_1bs_comma_secret_comma",
				build: func(n int) string {
					return strings.Repeat(`{"broken": unquoted, "outer": "{\"msg\": \"unclosed, env NSC_TOKEN=\\\",secret,\\\", \"next\": \"keep\"}"},`, n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "secret") {
						t.Fatalf("adv2_1bs_comma_secret_comma leaked secret")
					}
				},
			},
		},
		{
			{
				name: "adv_delim_comma_secret_comma",
				build: func(n int) string {
					return strings.Repeat(`{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=',secret,'other'"},`, n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "secret") {
						t.Fatalf("adv_delim_comma_secret_comma leaked secret")
					}
				},
			},
			{
				name: "n10_token_spec_stray_dq_2L_1bs",
				build: func(n int) string {
					return strings.Repeat(`{"broken": unquoted, "outer": "{\"err\": \"say \\\" token_spec: {}\", \"other\": \"a\\\"b\"}"},`, n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, `\\\\\\\"[REDACTED TOKEN]`) {
						t.Fatalf("n10_token_spec_stray_dq_2L_1bs produced 7-backslash corruption")
					}
				},
			},
			{
				name: "ts_many_backslashes_token_spec_open",
				build: func(n int) string {
					return `{"broken": unquoted, "err": "say \" ` + strings.Repeat(`token_spec: { `, n) + strings.Repeat(`\`, n) + `"`
				},
			},
		},
	}

	n1, n2 := 10000, 20000
	if raceEnabled {
		n1, n2 = 1250, 2500
	}

	for idx, batch := range batches {
		batch := batch
		t.Run(fmt.Sprintf("batch_%d", idx+1), func(t *testing.T) {
			for _, tc := range batch {
				tc := tc
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()
					in1 := tc.build(n1)
					in2 := tc.build(n2)

					s1 := time.Now()
					out1 := redact.Secrets(in1)
					d1 := time.Since(s1)

					s2 := time.Now()
					out2 := redact.Secrets(in2)
					d2 := time.Since(s2)

					if tc.check != nil {
						tc.check(t, out1, in1)
						tc.check(t, out2, in2)
					}

					t.Logf("%s n1=%d (%v, len=%d) n2=%d (%v, len=%d)", tc.name, n1, d1, len(in1), n2, d2, len(in2))
					if d1 > 30*time.Second || d2 > 60*time.Second {
						t.Fatalf("%s: expected linear-time execution, got d1=%v d2=%v", tc.name, d1, d2)
					}
					if d1 > 100*time.Millisecond && d2 > 4*d1 {
						t.Fatalf("%s: expected linear scaling (d2 <= 4*d1), got d1=%v d2=%v", tc.name, d1, d2)
					}
				})
			}
		})
	}
}

func TestSecrets_Iter21_ContextAnchored_QuotedFields_BoundTightening(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		input     string
		wantExact string
		forbidden []string
		required  []string
		isJSON    bool
		innerKey  string
		check     func(t *testing.T, got string)
	}{
		// Group A: Context-anchored isLikelyClosingQuoteAt (A1-A4, B1-B4, D1, E1-E3, EDGE2, preservation)
		{
			name:      "A1_comma_num_brace_comma_secret",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=',123},secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"123", "secret"},
		},
		{
			name:      "A2_comma_num_brk_comma_secret",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=',123],secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"123", "secret"},
		},
		{
			name:      "A3_comma_dict_double_brace_secret",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=',{'a':1}},secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "A4_comma_num_other_secret",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=',123,'other',secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"123", "other", "secret"},
		},
		{
			name:      "B1_comma_sq_secret",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=','secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "B2_comma_space_sq_secret_sq_other",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=', 'secret', 'other'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret", "other"},
		},
		{
			name:      "B3_brace_comma_sq_secret",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN='},'secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "B3b_broken_dict_brace_comma_sq_secret",
			input:     `{"broken": unquoted, "err": "{'a': unquoted, 'b': ' env NSC_TOKEN='},'secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'a': unquoted, 'b': ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "B4_trunc_comma_sq_secret",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=','secret", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "D1_double_brace_sq_secret",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN='}}'secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "E1_space_sq_secret",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=' 'secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "E2_adjacent_sq_secret",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=''secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "E3_space_foo_eq_sq_secret",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=' foo='secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "EDGE_delim_comma_sq_secret_comma",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=','secret','other'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret", "other"},
		},
		{
			name:      "EDGE2_delim_brace_comma_space_sq_secret",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN='}, 'secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "EDGE2_hadOpenSameQuote_inner_list_then_secret",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=' + ['a', 'b'] + 'SECRET_TAIL'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"SECRET_TAIL"},
		},
		{
			name:      "F1_logfmt_comma_sq_secret",
			input:     `log msg="env NSC_TOKEN=", 'secret'`,
			wantExact: `log msg="env NSC_TOKEN=[REDACTED]`,
			forbidden: []string{"secret"},
		},
		{
			name:      "F1_logfmt_space_sq_secret",
			input:     `log msg="env NSC_TOKEN=" 'secret'`,
			wantExact: `log msg="env NSC_TOKEN=[REDACTED]`,
			forbidden: []string{"secret"},
		},
		{
			name:      "F1_neg_list_three_elems",
			input:     `{"broken": unquoted, "err": "['env NSC_TOKEN=', 'b', 'c']", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "['env NSC_TOKEN=', 'b', 'c']", "next": "keep"}`,
		},
		{
			name:      "F1_neg_dict_ab_keep",
			input:     `{"broken": unquoted, "err": "{'a': 'env NSC_TOKEN=', 'b': 2}", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'a': 'env NSC_TOKEN=', 'b': 2}", "next": "keep"}`,
		},

		// Group B: redactQuotedFields (B5, hadOpenSameQuote, key variants) & colonKeyProseStart (F1_prose_start)
		{
			name:      "B5_2L_token_eq_comma_quoted_secret",
			input:     `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, token=\\\",\\\"secret\\\"\", \"next\": \"keep\"}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, token=\\\"[REDACTED TOKEN]\\\"\", \"next\": \"keep\"}"}`,
			forbidden: []string{"secret"},
			check: func(t *testing.T, got string) {
				t.Helper()
				fixed := strings.Replace(got, `"broken": unquoted,`, `"broken": "ok",`, 1)
				var m map[string]string
				if err := json.Unmarshal([]byte(fixed), &m); err != nil {
					t.Fatalf("outer unmarshal failed: %v\nfixed: %s", err, fixed)
				}
				if !json.Valid([]byte(m["outer"])) {
					t.Fatalf("inner outer JSON is invalid: %s", m["outer"])
				}
			},
		},
		{
			name:      "B5_1L_token_eq_comma_quoted_secret",
			input:     `{"broken": unquoted, "msg": "unclosed, token=\",\"secret\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "msg": "unclosed, token=\"[REDACTED TOKEN]\"", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "B5_2L_space_comma_quoted_secret",
			input:     `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, token=\\\", \\\"secret\\\"\", \"next\": \"keep\"}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, token=\\\"[REDACTED TOKEN]\\\"\", \"next\": \"keep\"}"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "B5_valid_outer_broken_inner",
			input:     `{"outer": "{\"broken\": unquoted, \"msg\": \"unclosed, token=\\\",\\\"secret\\\"\", \"next\": \"keep\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"msg\": \"unclosed, token=\\\"[REDACTED TOKEN]\\\"\", \"next\": \"keep\"}"}`,
			forbidden: []string{"secret"},
			isJSON:    true,
		},
		{
			name:      "B5_password_eq_comma_quoted_secret",
			input:     `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, password=\\\",\\\"secret_pw\\\"\", \"next\": \"keep\"}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, password=\\\"[REDACTED PASSWORD]\\\"\", \"next\": \"keep\"}"}`,
			forbidden: []string{"secret_pw"},
		},
		{
			name:      "B5_secret_eq_comma_quoted_secret",
			input:     `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, secret=\\\",\\\"secret_val\\\"\", \"next\": \"keep\"}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, secret=\\\"[REDACTED SECRET]\\\"\", \"next\": \"keep\"}"}`,
			forbidden: []string{"secret_val"},
		},
		{
			name:      "B5_api_key_eq_comma_quoted_secret",
			input:     `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, api_key=\\\",\\\"secret_ak\\\"\", \"next\": \"keep\"}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, api_key=\\\"[REDACTED PRIVATE KEY]\\\"\", \"next\": \"keep\"}"}`,
			forbidden: []string{"secret_ak"},
		},
		{
			name:      "B5_auth_eq_comma_quoted_secret",
			input:     `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, \\\"authorization\\\": \\\",\\\"Bearer SECRET_AUTH\\\"\", \"next\": \"keep\"}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, \\\"authorization\\\": \\\"[REDACTED TOKEN]\\\"\", \"next\": \"keep\"}"}`,
			forbidden: []string{"SECRET_AUTH"},
		},
		{
			name:      "B5_adjacent_dq_tokens_1L",
			input:     `{"broken": unquoted, "err": "token=\"SECRET1\"\"SECRET2\""}`,
			wantExact: `{"broken": unquoted, "err": "token=\"[REDACTED TOKEN]\""}`,
			forbidden: []string{"SECRET1", "SECRET2"},
		},
		{
			name:      "B5_quoted_field_sq_comma_list",
			input:     `{"broken": unquoted, "err": "quote: ' token=','secret','other'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' token='[REDACTED TOKEN]'", "next": "keep"}`,
			forbidden: []string{"secret", "other"},
		},
		{
			name:      "B5_quoted_field_colon_123_secret",
			input:     `{"broken": unquoted, "err": "quote: ' token=':123'secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' token='[REDACTED TOKEN]'", "next": "keep"}`,
			forbidden: []string{"123", "secret"},
		},
		{
			name:      "B5_neg_prose_unclosed_not_eaten",
			input:     `{"broken": unquoted, "err": "token=\"SECRET1\" prose \"keep_unclosed"}`,
			wantExact: `{"broken": unquoted, "err": "token=\"[REDACTED TOKEN]\" prose \"keep_unclosed"}`,
			forbidden: []string{"SECRET1"},
		},
		{
			name:      "B5_neg_token_next_preserved",
			input:     `{"broken": unquoted, "err": "token=\"SECRET1\" next"}`,
			wantExact: `{"broken": unquoted, "err": "token=\"[REDACTED TOKEN]\" next"}`,
			forbidden: []string{"SECRET1"},
		},
		{
			name:      "B5_neg_valid_json_token_preserved",
			input:     `{"token": "SECRET_VALID_JSON", "next": "keep"}`,
			wantExact: `{"token": "[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_VALID_JSON"},
			isJSON:    true,
		},
		{
			name:      "F1_prose_start_colon_secret_quoted",
			input:     `{"broken": unquoted, "err": "' env NSC_TOKEN=': secret 'other'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret", "other"},
		},
		{
			name:      "F1_prose_start_neg_apos_preserved",
			input:     `{"broken": unquoted, "err": "'env NSC_TOKEN=': it's invalid header"}`,
			wantExact: `{"broken": unquoted, "err": "'env NSC_TOKEN=': it's invalid header"}`,
		},
		{
			name:      "F1_prose_start_neg_dont_preserved",
			input:     `{"broken": unquoted, "err": "'env NSC_TOKEN=': don't use this header"}`,
			wantExact: `{"broken": unquoted, "err": "'env NSC_TOKEN=': don't use this header"}`,
		},

		// Group C: All 7 sibling paths, spanCloseEnd clamping, m.quote != "", 2L/3L valid-outer-broken-inner, N6
		{
			name:      "W1_headers_arr_valid_outer_broken_inner",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"headers: [\", \"value\": \"keep\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"headers: [\", \"value\": \"keep\"}"}`,
			isJSON:    true,
		},
		{
			name:      "CAVEAT_headers_obj_valid_outer_broken_inner",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"headers: {\", \"value\": \"keep\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"headers: {\", \"value\": \"keep\"}"}`,
			isJSON:    true,
		},
		{
			name:      "CAVEAT_inject_obj_valid_outer_broken_inner",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"inject: {\", \"value\": \"keep\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"inject: {\", \"value\": \"keep\"}"}`,
			isJSON:    true,
		},
		{
			name:      "W3_value_from_valid_outer_broken_inner",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"value_from: {\", \"static\": \"keep\", \"other\": \"}\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"value_from: {\", \"static\": \"keep\", \"other\": \"}\"}"}`,
			isJSON:    true,
		},
		{
			name:      "EDGE2_2L_headers_unclosed_with_labels_sibling",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"headers: [{\\\"value\\\": \\\"SECRET_HDR\\\"}\", \"labels\": {\"a\": \"b\"}, \"value\": \"keep\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"headers: [{\\\"value\\\": \\\"[REDACTED SECRET]\\\"}\", \"labels\": {\"a\": \"b\"}, \"value\": \"keep\"}"}`,
			forbidden: []string{"SECRET_HDR"},
			isJSON:    true,
		},
		{
			name:      "EDGE2_2L_headers_unclosed_val_and_arr_with_sibling",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"headers: [{\\\"value\\\": \\\"SECRET_HDR\", \"labels\": {\"a\": \"b\"}, \"value\": \"keep\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"headers: [{\\\"value\\\": \\\"[REDACTED SECRET]\", \"labels\": {\"a\": \"b\"}, \"value\": \"keep\"}"}`,
			forbidden: []string{"SECRET_HDR"},
			isJSON:    true,
		},
		{
			name:      "W4_auth_array_valid_outer_broken_inner",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"authorization: [\", \"other\": \"Bearer keep]\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"authorization: [\", \"other\": \"Bearer keep]\"}"}`,
			isJSON:    true,
		},
		{
			name:      "CAVEAT_auth_array_bearer_valid_outer_broken_inner",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"authorization: [\\\"Bearer SECRET_BEARER\\\"\", \"next\": \"keep\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"authorization: [\\\"Bearer [REDACTED TOKEN]\\\"\", \"next\": \"keep\"}"}`,
			forbidden: []string{"SECRET_BEARER"},
			isJSON:    true,
		},
		{
			name:      "CAVEAT_auth_array_bearer_unclosed_valid_outer",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"authorization: [\\\"Bearer SECRET_BEARER\", \"next\": \"keep\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"authorization: [\\\"Bearer [REDACTED TOKEN]\", \"next\": \"keep\"}"}`,
			forbidden: []string{"SECRET_BEARER"},
			isJSON:    true,
		},
		{
			name:      "W5_env_obj_unclosed_valid_outer_broken_inner",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"NSC_TOKEN={\", \"other\": \"keep}\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"NSC_TOKEN={\", \"other\": \"keep}\"}"}`,
			isJSON:    true,
		},
		{
			name:      "CAVEAT_env_obj_closed_valid_outer_broken_inner",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"NSC_TOKEN={\\\"a\\\": \\\"SECRET_IN_ENV_OBJ\\\"}\", \"value\": \"keep\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"NSC_TOKEN=[REDACTED]\", \"value\": \"keep\"}"}`,
			forbidden: []string{"SECRET_IN_ENV_OBJ"},
			isJSON:    true,
		},
		{
			name:      "CAVEAT_env_obj_token_key_valid_outer_broken_inner",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"NSC_TOKEN={\\\"token\\\": \\\"SECRET_IN_ENV_OBJ\\\"\", \"value\": \"keep\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"NSC_TOKEN={\\\"token\\\": \\\"[REDACTED TOKEN]\\\"\", \"value\": \"keep\"}"}`,
			forbidden: []string{"SECRET_IN_ENV_OBJ"},
			isJSON:    true,
		},
		{
			name:      "W6_env_val_sq_valid_outer_broken_inner",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"env NSC_TOKEN='secret\", \"other\": \"keep'\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"env NSC_TOKEN=[REDACTED]\", \"other\": \"keep'\"}"}`,
			forbidden: []string{"secret"},
			isJSON:    true,
		},
		{
			name:      "W7_env_val_3bs_valid_outer_broken_inner",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"env NSC_TOKEN=\\\\\\\"secret\", \"other\": \"keep\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"env NSC_TOKEN=[REDACTED]\", \"other\": \"keep\"}"}`,
			forbidden: []string{"secret"},
			isJSON:    true,
		},
		{
			name:      "W7b_env_val_2bs_sq_valid_outer_broken_inner",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"say ' env NSC_TOKEN=\\\\'\", \"other\": \"keep'\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"say ' env NSC_TOKEN=[REDACTED]'\", \"other\": \"keep'\"}"}`,
			isJSON:    true,
		},
		{
			name:      "W8_quoted_field_sq_valid_outer_broken_inner",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"token='secret\", \"other\": \"keep'\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"token='[REDACTED TOKEN]\", \"other\": \"keep'\"}"}`,
			forbidden: []string{"secret"},
			isJSON:    true,
		},
		{
			name:      "W9_md_bearer_valid_outer_broken_inner",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"authorization: [Bearer secret\", \"other\": \"keep]\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"authorization: [Bearer [REDACTED TOKEN]\", \"other\": \"keep]\"}"}`,
			forbidden: []string{"secret"},
			isJSON:    true,
		},
		{
			name:      "SQ_key_token_spec_valid_outer_broken_inner",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"'token_spec': {\", \"value\": \"keep\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"'token_spec': {\", \"value\": \"keep\"}"}`,
			isJSON:    true,
		},
		{
			name:      "SQ_key_token_spec_closed_valid_outer_broken_inner",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"'token_spec': {'k': 'v'}\", \"value\": \"keep\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"'token_spec': '[REDACTED TOKEN]'\", \"value\": \"keep\"}"}`,
			forbidden: []string{"'v'"},
			isJSON:    true,
		},
		{
			name:      "SQ_key_headers_valid_outer_broken_inner",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"'headers': [\", \"value\": \"keep\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"'headers': [\", \"value\": \"keep\"}"}`,
			isJSON:    true,
		},
		{
			name:      "SQ_key_auth_array_valid_outer_broken_inner",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"'authorization': [\", \"value\": \"keep\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"'authorization': [\", \"value\": \"keep\"}"}`,
			isJSON:    true,
		},
		{
			name:      "N6_valid_dict_quoted_field_preserved",
			input:     `{"outer": "{\"err\": \"{'a': 'token=', 'b': 'keep'}\"}"}`,
			wantExact: `{"outer": "{\"err\": \"{'a': 'token=', 'b': 'keep'}\"}"}`,
			isJSON:    true,
			innerKey:  "outer",
		},
		{
			name:      "N6_valid_dict_brace_comma_quoted_field",
			input:     `{"outer": "{\"err\": \"{'a': 'token='}, {'b': 'keep'}\"}"}`,
			wantExact: `{"outer": "{\"err\": \"{'a': 'token='}, {'b': 'keep'}\"}"}`,
			isJSON:    true,
			innerKey:  "outer",
		},
		{
			name:      "L3_headers_arr_valid_outer_broken_inner",
			input:     `{"outer": "{\"inner\": \"{\\\"broken\\\": unquoted, \\\"err\\\": \\\"headers: [{\\\\\\\"value\\\\\\\": \\\\\\\"SECRET_3L_HDR\\\\\\\"}\\\", \\\"value\\\": \\\"keep\\\"}\"}"}`,
			wantExact: `{"outer": "{\"inner\": \"{\\\"broken\\\": unquoted, \\\"err\\\": \\\"headers: [{\\\\\\\"value\\\\\\\": \\\\\\\"[REDACTED SECRET]\\\\\\\"}\\\", \\\"value\\\": \\\"keep\\\"}\"}"}`,
			forbidden: []string{"SECRET_3L_HDR"},
			isJSON:    true,
			innerKey:  "outer",
		},
		{
			name:      "L3_auth_array_valid_outer_broken_inner",
			input:     `{"outer": "{\"inner\": \"{\\\"broken\\\": unquoted, \\\"err\\\": \\\"authorization: [\\\\\\\"Bearer SECRET_3L\\\", \\\"next\\\": \\\"keep\\\"}\"}"}`,
			wantExact: `{"outer": "{\"inner\": \"{\\\"broken\\\": unquoted, \\\"err\\\": \\\"authorization: [\\\\\\\"Bearer [REDACTED TOKEN]\\\", \\\"next\\\": \\\"keep\\\"}\"}"}`,
			forbidden: []string{"SECRET_3L"},
			isJSON:    true,
			innerKey:  "outer",
		},
		{
			name:      "L3_env_val_7bs_valid_outer_broken_inner",
			input:     `{"outer": "{\"inner\": \"{\\\"broken\\\": unquoted, \\\"err\\\": \\\"env NSC_TOKEN=\\\\\\\\\\\\\\\"secret\\\", \\\"other\\\": \\\"keep\\\"}\"}"}`,
			wantExact: `{"outer": "{\"inner\": \"{\\\"broken\\\": unquoted, \\\"err\\\": \\\"env NSC_TOKEN=[REDACTED]\\\", \\\"other\\\": \\\"keep\\\"}\"}"}`,
			forbidden: []string{"secret"},
			isJSON:    true,
			innerKey:  "outer",
		},
		{
			name:      "L3_quoted_field_sq_valid_outer_broken_inner",
			input:     `{"outer": "{\"inner\": \"{\\\"broken\\\": unquoted, \\\"err\\\": \\\"token='secret\\\", \\\"other\\\": \\\"keep'\\\"}\"}"}`,
			wantExact: `{"outer": "{\"inner\": \"{\\\"broken\\\": unquoted, \\\"err\\\": \\\"token='[REDACTED TOKEN]\\\", \\\"other\\\": \\\"keep'\\\"}\"}"}`,
			forbidden: []string{"secret"},
			isJSON:    true,
			innerKey:  "outer",
		},
		{
			name:      "L3_md_bearer_valid_outer_broken_inner",
			input:     `{"outer": "{\"inner\": \"{\\\"broken\\\": unquoted, \\\"err\\\": \\\"authorization: [Bearer secret\\\", \\\"other\\\": \\\"keep]\\\"}\"}"}`,
			wantExact: `{"outer": "{\"inner\": \"{\\\"broken\\\": unquoted, \\\"err\\\": \\\"authorization: [Bearer [REDACTED TOKEN]\\\", \\\"other\\\": \\\"keep]\\\"}\"}"}`,
			forbidden: []string{"secret"},
			isJSON:    true,
			innerKey:  "outer",
		},
		{
			name:      "L3_env_obj_valid_outer_broken_inner",
			input:     `{"outer": "{\"inner\": \"{\\\"broken\\\": unquoted, \\\"err\\\": \\\"NSC_TOKEN={\\\", \\\"other\\\": \\\"keep}\\\"}\"}"}`,
			wantExact: `{"outer": "{\"inner\": \"{\\\"broken\\\": unquoted, \\\"err\\\": \\\"NSC_TOKEN={\\\", \\\"other\\\": \\\"keep}\\\"}\"}"}`,
			isJSON:    true,
			innerKey:  "outer",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := redact.Secrets(tc.input)
			for _, f := range tc.forbidden {
				if strings.Contains(got, f) {
					t.Fatalf("SECURITY LEAK: %q survived redact.Secrets:\n%s", f, got)
				}
			}
			for _, req := range tc.required {
				if !strings.Contains(got, req) {
					t.Fatalf("expected %q in redacted output:\n%s", req, got)
				}
			}
			if tc.wantExact != "" && got != tc.wantExact {
				t.Fatalf("exact output mismatch:\ngot:  %q\nwant: %q", got, tc.wantExact)
			}
			if tc.isJSON {
				if !json.Valid([]byte(got)) {
					t.Fatalf("Secrets produced invalid outer JSON: %s", got)
				}
				if tc.innerKey != "" {
					var m map[string]string
					if err := json.Unmarshal([]byte(got), &m); err != nil {
						t.Fatalf("outer unmarshal failed: %v", err)
					}
					if !json.Valid([]byte(m[tc.innerKey])) {
						t.Fatalf("Secrets produced invalid inner JSON (%s): %s", tc.innerKey, m[tc.innerKey])
					}
				}
			}
			if tc.check != nil {
				tc.check(t, got)
			}
			if second := redact.Secrets(got); second != got {
				t.Fatalf("Secrets is not 2-pass idempotent:\nfirst:  %q\nsecond: %q", got, second)
			}
		})
	}
}

func TestSecrets_Iter21_LinearScaling(t *testing.T) {
	type scalingCase struct {
		name  string
		build func(n int) string
		check func(t *testing.T, out, in string)
	}

	batches := [][]scalingCase{
		{
			{
				name: "quoted_field_hadOpenSameQuote_unclosed_2L",
				build: func(n int) string {
					return `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, ` + strings.Repeat(`token=\\\" `, n) + `\"}"}`
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if out == "" {
						t.Fatalf("unexpected empty output")
					}
				},
			},
			{
				name: "quoted_field_hadOpenSameQuote_plain_sq_unclosed",
				build: func(n int) string {
					return `quote: ' ` + strings.Repeat(`token='a'x `, n)
				},
			},
			{
				name: "quoted_field_useSpanBound_unclosed_sq",
				build: func(n int) string {
					return `{"outer": "{\"broken\": unquoted, \"err\": \"` + strings.Repeat(`token=' `, n) + `\"}"}`
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if !json.Valid([]byte(out)) {
						t.Fatalf("invalid outer JSON")
					}
				},
			},
			{
				name: "quoted_field_b5_comma_quoted_secret",
				build: func(n int) string {
					return strings.Repeat(`{"broken": unquoted, "outer": "{\"msg\": \"unclosed, token=\\\",\\\"secret\\\"\", \"next\": \"keep\"}"},`, n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "secret") {
						t.Fatalf("quoted_field_b5_comma_quoted_secret leaked secret")
					}
				},
			},
		},
		{
			{
				name: "valid_outer_broken_inner_headers_labels_sibling",
				build: func(n int) string {
					return strings.Repeat(`{"outer": "{\"broken\": unquoted, \"err\": \"headers: [{\\\"value\\\": \\\"SECRET_HDR\\\"}\", \"labels\": {\"a\": \"b\"}, \"value\": \"keep\"}"},`, n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "SECRET_HDR") || !strings.Contains(out, `\"value\": \"keep\"`) {
						t.Fatalf("headers_labels_sibling failed")
					}
				},
			},
			{
				name: "valid_outer_broken_inner_auth_array_bearer",
				build: func(n int) string {
					return strings.Repeat(`{"outer": "{\"broken\": unquoted, \"err\": \"authorization: [\\\"Bearer SECRET_TOK\", \"next\": \"keep\"}"},`, n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "SECRET_TOK") || !strings.Contains(out, `\"next\": \"keep\"`) {
						t.Fatalf("auth_array_bearer failed")
					}
				},
			},
			{
				name: "valid_outer_broken_inner_env_val_3bs",
				build: func(n int) string {
					return strings.Repeat(`{"outer": "{\"broken\": unquoted, \"err\": \"env NSC_TOKEN=\\\\\\\"secret\", \"other\": \"keep\"}"},`, n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "secret") || !strings.Contains(out, `\"other\": \"keep\"`) {
						t.Fatalf("env_val_3bs failed")
					}
				},
			},
			{
				name: "valid_outer_broken_inner_md_bearer",
				build: func(n int) string {
					return strings.Repeat(`{"outer": "{\"broken\": unquoted, \"err\": \"authorization: [Bearer secret\", \"other\": \"keep]\"}"},`, n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "secret") || !strings.Contains(out, `\"other\": \"keep]\"`) {
						t.Fatalf("md_bearer failed")
					}
				},
			},
		},
		{
			{
				name: "delim_comma_sq_secret_a1_b1",
				build: func(n int) string {
					return strings.Repeat(`{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=',123},secret'"},`, n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "secret") {
						t.Fatalf("delim_comma_sq_secret_a1_b1 leaked secret")
					}
				},
			},
			{
				name: "prose_start_colon_secret_quoted",
				build: func(n int) string {
					return strings.Repeat(`{"broken": unquoted, "err": "' env NSC_TOKEN=': secret 'other'"},`, n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "secret") {
						t.Fatalf("prose_start_colon_secret_quoted leaked secret")
					}
				},
			},
			{
				name: "colon_prose_start_10k",
				build: func(n int) string {
					return strings.Repeat(`' env NSC_TOKEN=': a 'b' `, n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if out == "" {
						t.Fatalf("unexpected empty output")
					}
				},
			},
			{
				name: "n6_valid_dict_quoted_field_token_eq",
				build: func(n int) string {
					return `{"outer": "{\"err\": \"` + strings.Repeat(`{'a': 'token=', 'b': 'keep'}, `, n) + `\"}"}`
				},
				check: func(t *testing.T, out, in string) {
					t.Helper()
					if out != in {
						t.Fatalf("n6_valid_dict_quoted_field_token_eq corrupted dict")
					}
				},
			},
		},
		{
			{
				name: "logfmt_10k_repeated",
				build: func(n int) string {
					return `log ` + strings.Repeat(`msg="env NSC_TOKEN=" `, n) + `headers: [{"value": "SECRET_LOGFMT"}]`
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "SECRET_LOGFMT") || !strings.Contains(out, `msg="env NSC_TOKEN="`) {
						t.Fatalf("logfmt_10k_repeated failed")
					}
				},
			},
			{
				name: "nested_list_10k",
				build: func(n int) string {
					return `{"broken": unquoted, "err": "` + strings.Repeat(`['env NSC_TOKEN=', `, n) + `1` + strings.Repeat(`]`, n) + `"}`
				},
				check: func(t *testing.T, out, in string) {
					t.Helper()
					if out != in {
						t.Fatalf("nested_list_10k corrupted nested list")
					}
				},
			},
			{
				name: "repeated_brace_comma_obj_10k",
				build: func(n int) string {
					return `{"broken": unquoted, "err": "` + strings.Repeat(`{'a': 'env NSC_TOKEN='}, `, n) + `{'b': 'other'}"}`
				},
				check: func(t *testing.T, out, in string) {
					t.Helper()
					if out != in {
						t.Fatalf("repeated_brace_comma_obj_10k corrupted dict list")
					}
				},
			},
		},
	}

	n1, n2 := 10000, 20000
	if raceEnabled {
		n1, n2 = 1250, 2500
	}

	for idx, batch := range batches {
		batch := batch
		t.Run(fmt.Sprintf("batch_%d", idx+1), func(t *testing.T) {
			for _, tc := range batch {
				tc := tc
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()
					in1 := tc.build(n1)
					in2 := tc.build(n2)

					s1 := time.Now()
					out1 := redact.Secrets(in1)
					d1 := time.Since(s1)

					s2 := time.Now()
					out2 := redact.Secrets(in2)
					d2 := time.Since(s2)

					if tc.check != nil {
						tc.check(t, out1, in1)
						tc.check(t, out2, in2)
					}

					t.Logf("%s n1=%d (%v, len=%d) n2=%d (%v, len=%d)", tc.name, n1, d1, len(in1), n2, d2, len(in2))
					if d1 > 30*time.Second || d2 > 60*time.Second {
						t.Fatalf("%s: expected linear-time execution, got d1=%v d2=%v", tc.name, d1, d2)
					}
					if d1 > 100*time.Millisecond && d2 > 4*d1 {
						t.Fatalf("%s: expected linear scaling (d2 <= 4*d1), got d1=%v d2=%v", tc.name, d1, d2)
					}
				})
			}
		})
	}
}

func TestSecrets_Iter22_ReviewerConsolidatedFixes(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		input     string
		wantExact string
		forbidden []string
		required  []string
		isJSON    bool
		innerKey  string
		check     func(t *testing.T, got string)
	}{
		// Fix 1: isLikelyClosingColonAt colonKeyDict (Reviewer 1 F1 & Reviewer 2 F2)
		{
			name:      "H1_colon_dict_brace_space_sq_secret",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} 'secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "H1_colon_dict_brace_comma_sq_secret",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1}, 'secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "H1_colon_dict_brace_comma_nospace_sq_secret",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1},'secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "E_colon_dict_semi_sq_secret",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1}; 'secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "E_colon_dict_nested_comma_secret",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': {'a': 1}}, 'secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "H1_colon_dict_2L_brace_space_dq_secret",
			input:     `{"broken": unquoted, "err": "{\"env NSC_TOKEN=\": 1} \"secret\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{\"env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "E_colon_dict_2L_comma_dq_secret",
			input:     `{"broken": unquoted, "err": "{\"env NSC_TOKEN=\": 1}, \"secret\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{\"env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "H1_colon_dict_comma_pair_then_sq_secret",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1, 'a': 2, 'secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "H1_colon_dict_comma_pair_close_space_sq_secret",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1, 'a': 2} 'secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "E_colon_dict_comma_pair_bad_tail_brace",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1, 'a': 'b', 'secret'}", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "H1_colon_dict_quoted_field_brace_space_sq_secret",
			input:     `{"broken": unquoted, "err": "{'token=': 1} 'secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'token='[REDACTED TOKEN]'", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "P5_colonKeyDict_comma_secret",
			input:     `{"broken": unquoted, "err": "{' env NSC_TOKEN=': 123, 'b': secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "P6_colonKeyDict_brace_2sq_secret",
			input:     `{"broken": unquoted, "err": "{' env NSC_TOKEN=': 123},'secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "P7_colonKeyDict_brace_space_2sq_secret",
			input:     `{"broken": unquoted, "err": "{' env NSC_TOKEN=': 123} 'secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "P18_colonKeyDict_no_brace_comma_secret",
			input:     `{"broken": unquoted, "err": "foo, ' env NSC_TOKEN=': 123, 'b': secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "foo, ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "CrossQuote_colonKeyDict_brace_space_dq_secret",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} \"secret\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "H1_neg_colon_dict_brace_space_its_ok",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} it's ok", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} it's ok", "next": "keep"}`,
		},
		{
			name:      "H1_neg_colon_dict_brace_comma_obj",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1}, {'b': 'other'}", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1}, {'b': 'other'}", "next": "keep"}`,
		},
		{
			name:      "H1_neg_colon_dict_nested_its_ok",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': {'a': 1}} it's ok", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=': {'a': 1}} it's ok", "next": "keep"}`,
		},
		{
			name:      "H1_neg_colon_dict_nested_dq_its_ok",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': {\"a\": \"it's ok\"}} it's ok", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=': {\"a\": \"it's ok\"}} it's ok", "next": "keep"}`,
		},

		// Fix 2 & Fix 3: classifyNewFrameContext, Part 3, cEnd<=p+1, validateDictPairsInRange (Reviewer 1 F2 & Reviewer 2 F1, F5)
		{
			name:      "H2_quoted_key_no_brace_space_pair",
			input:     `{"broken": unquoted, "err": "\"k\": ' env NSC_TOKEN=' 'a': 'secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "\"k\": ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "H2_quoted_key_in_brace_no_comma_pair",
			input:     `{"broken": unquoted, "err": "{'k': ' env NSC_TOKEN=' 'a': 'secret'}", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'k': ' env NSC_TOKEN=[REDACTED]}", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "H2_quoted_key_no_brace_comma_trunc_dq",
			input:     `{"broken": unquoted, "err": "\"k\": ' env NSC_TOKEN=', 'b': \"SECRET_IN_VAL", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "\"k\": ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"SECRET_IN_VAL"},
		},
		{
			name:      "H2_adjacent_dq_plain_string_secret",
			input:     `{"broken": unquoted, "a": "env NSC_TOKEN=" "x": "secret"}`,
			wantExact: `{"broken": unquoted, "a": "env NSC_TOKEN=[REDACTED]}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "L3_neg_adjacent_dq_empty_nsc_token_before_headers",
			input:     `{"broken": unquoted, "a": "env NSC_TOKEN=" "headers": [{"value": "SECRET_L3"}]}`,
			wantExact: `{"broken": unquoted, "a": "env NSC_TOKEN=" "headers": [{"value": "[REDACTED SECRET]"}]}`,
			forbidden: []string{"SECRET_L3"},
		},
		{
			name:      "P1_dictval_trunc_123_secret",
			input:     `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=', 'b': 123_secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"123_secret", "secret"},
		},
		{
			name:      "P2_dictval_trunc_bracket_secret",
			input:     `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=', 'b': [123, secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "P3_dictval_trunc_no_brace_secret",
			input:     `{"broken": unquoted, "err": "foo, 'a': ' env NSC_TOKEN=', 'b': 123_secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "foo, 'a': ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"123_secret", "secret"},
		},
		{
			name:      "P4_dictval_trunc_neg_secret",
			input:     `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=', 'b': -secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "P16_cEnd_le_p1_fallthrough_leak",
			input:     `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=', bad}, {'b': 'ok', 'c': 'secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "DictVal_neg_trunc_bracket_no_quote_preserved",
			input:     `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=', 'b': [123", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=', 'b': [123", "next": "keep"}`,
		},

		// Fix 4: !hadOpenSameQuote shouldSkipInnerClose (Reviewer 2 F3)
		{
			name:      "P8_B5_comma_space_after_q_secret",
			input:     `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, token=\\\",\\\" secret\\\"\", \"next\": \"keep\"}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, token=\\\"[REDACTED TOKEN]\\\"\", \"next\": \"keep\"}"}`,
			forbidden: []string{"secret"},
			check: func(t *testing.T, got string) {
				t.Helper()
				fixed := strings.Replace(got, `"broken": unquoted,`, `"broken": "ok",`, 1)
				var m map[string]string
				if err := json.Unmarshal([]byte(fixed), &m); err != nil {
					t.Fatalf("outer unmarshal failed: %v\nfixed: %s", err, fixed)
				}
				if !json.Valid([]byte(m["outer"])) {
					t.Fatalf("inner outer JSON is invalid: %s", m["outer"])
				}
			},
		},
		{
			name:      "P9_B5_1L_comma_space_after_q_secret",
			input:     `{"broken": unquoted, "msg": "unclosed, token=\",\" secret\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "msg": "unclosed, token=\"[REDACTED TOKEN]\"", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "P10_B5_val_before_comma_secret",
			input:     `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, token=\\\"a\\\",\\\"secret\\\"\", \"next\": \"keep\"}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, token=\\\"[REDACTED TOKEN]\\\"\", \"next\": \"keep\"}"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "P11_envval_1L_comma_space_after_q_secret",
			input:     `{"broken": unquoted, "msg": "unclosed, env NSC_TOKEN=\",\" secret\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "msg": "unclosed, env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "P19_B5_valid_outer_broken_inner_space_after_q",
			input:     `{"outer": "{\"broken\": unquoted, \"msg\": \"unclosed, token=\\\",\\\" secret\\\"\", \"next\": \"keep\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"msg\": \"unclosed, token=\\\"[REDACTED TOKEN]\\\"\", \"next\": \"keep\"}"}`,
			forbidden: []string{"secret"},
			isJSON:    true,
		},
		{
			name:      "B5_1L_token_eq_comma_space_quoted_secret",
			input:     `{"broken": unquoted, "msg": "unclosed, token=\",\" \"secret\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "msg": "unclosed, token=\"[REDACTED TOKEN]\"", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "B5_1L_token_eq_colon_123_secret_no_open",
			input:     `{"broken": unquoted, "err": "token=':123'secret'"}`,
			wantExact: `{"broken": unquoted, "err": "token='[REDACTED TOKEN]'"}`,
			forbidden: []string{"123", "secret"},
		},
		{
			name:      "B5_neg_prose_unclosed_not_eaten_r22",
			input:     `{"broken": unquoted, "err": "token=\"SECRET1\" prose \"keep_unclosed"}`,
			wantExact: `{"broken": unquoted, "err": "token=\"[REDACTED TOKEN]\" prose \"keep_unclosed"}`,
			forbidden: []string{"SECRET1"},
		},
		{
			name:      "C_broken_2bs_token_value_redacted_r22",
			input:     `{"broken": unquoted, "err": "token=\\"SECRET_TK_2BS_VAL\\" next"}`,
			wantExact: `{"broken": unquoted, "err": "token=\\"[REDACTED TOKEN]\\" next"}`,
			forbidden: []string{"SECRET_TK_2BS_VAL"},
		},

		// Fix 5: validateLogfmtTail effBS!=0, Part 3 word=, }} 'secret', noCloseLoopEnd containerOpenIdx (Reviewer 2 F4, F5)
		{
			name:      "P12_logfmt_2L_effBS1_sq_secret",
			input:     `{"broken": unquoted, "err": "log msg=\\\"env NSC_TOKEN=\\\" 'secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "log msg=\\\"env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "P13_part3_openCtxOther_foo_eq_dq_secret",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=' foo=\"SECRET_DQ\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"SECRET_DQ"},
		},
		{
			name:      "P13_part3_openCtxOther_2L_foo_eq_3bs_secret",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"quote: ' env NSC_TOKEN=' foo=\\\\\\\"SECRET_3BS\\\\\\\"\", \"next\": \"keep\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"quote: ' env NSC_TOKEN=[REDACTED]\", \"next\": \"keep\"}"}`,
			forbidden: []string{"SECRET_3BS"},
			isJSON:    true,
		},
		{
			name:      "P7_neg_colon_dq_x_raw_r22",
			input:     `quote: ' env NSC_TOKEN=':"x"' next=keep`,
			wantExact: `quote: ' env NSC_TOKEN=[REDACTED] next=keep`,
			forbidden: []string{`:"x"`},
		},
		{
			name:      "S12_H2_adv_double_brace_2sq",
			input:     `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN='}} 'secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "P14_noCloseLoopEnd_containerIdx_alias_top_level",
			input:     `{'a': 'token=' 'x', bad}, {'b': 'token=', 'c': 'ok'}`,
			wantExact: `{'a': 'token=' 'x', bad}, {'b': 'token=', 'c': 'ok'}`,
		},
		{
			name:      "P14_noCloseLoopEnd_containerIdx_alias_in_err",
			input:     `{"broken": unquoted, "err": "{'a': 'token=' 'x', bad}, {'b': 'token=', 'c': 'ok'}"}`,
			wantExact: `{"broken": unquoted, "err": "{'a': 'token='[REDACTED TOKEN]"}`,
		},
		{
			name:      "P14_noCloseLoopEnd_containerIdx_alias_second_secret_in_err",
			input:     `{"broken": unquoted, "err": "{'a': 'token=' 'x', bad}, {'b': 'token='SECRET2', 'c': 'ok'}"}`,
			wantExact: `{"broken": unquoted, "err": "{'a': 'token='[REDACTED TOKEN]"}`,
			forbidden: []string{"SECRET2"},
		},
		{
			name:      "P14_noCloseLoopEnd_distinct_dq_containers_in_err",
			input:     `{"broken": unquoted, "err": "{\"a\": \"token=\\\"x\", \"bad\": 1}, {\"b\": \"token=\\\"SECRET_B\\\"\", \"c\": \"ok\"}"}`,
			wantExact: `{"broken": unquoted, "err": "{\"a\": \"token=\\\"[REDACTED TOKEN]\", \"bad\": 1}, {\"b\": \"token=\\\"[REDACTED TOKEN]\\\"\", \"c\": \"ok\"}"}`,
			forbidden: []string{"SECRET_B"},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := redact.Secrets(tc.input)
			for _, f := range tc.forbidden {
				if strings.Contains(got, f) {
					t.Fatalf("SECURITY LEAK: %q survived redact.Secrets:\n%s", f, got)
				}
			}
			for _, req := range tc.required {
				if !strings.Contains(got, req) {
					t.Fatalf("expected %q in redacted output:\n%s", req, got)
				}
			}
			if tc.wantExact != "" && got != tc.wantExact {
				t.Fatalf("exact output mismatch:\ngot:  %q\nwant: %q", got, tc.wantExact)
			}
			if tc.isJSON {
				if !json.Valid([]byte(got)) {
					t.Fatalf("Secrets produced invalid outer JSON: %s", got)
				}
				if tc.innerKey != "" {
					var m map[string]string
					if err := json.Unmarshal([]byte(got), &m); err != nil {
						t.Fatalf("outer unmarshal failed: %v", err)
					}
					if !json.Valid([]byte(m[tc.innerKey])) {
						t.Fatalf("Secrets produced invalid inner JSON (%s): %s", tc.innerKey, m[tc.innerKey])
					}
				}
			}
			if tc.check != nil {
				tc.check(t, got)
			}
			if second := redact.Secrets(got); second != got {
				t.Fatalf("Secrets is not 2-pass idempotent:\nfirst:  %q\nsecond: %q", got, second)
			}
		})
	}
}

func TestSecrets_Iter22_LinearScaling(t *testing.T) {
	type scalingCase struct {
		name  string
		build func(n int) string
		check func(t *testing.T, out, in string)
	}

	batches := [][]scalingCase{
		{
			{
				name: "colon_key_dict_brace_space_sq_secret",
				build: func(n int) string {
					return strings.Repeat(`{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} 'secret'"},`, n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "secret") {
						t.Fatalf("colon_key_dict_brace_space_sq_secret leaked secret")
					}
				},
			},
			{
				name: "colon_key_dict_nested_its_ok_preserve",
				build: func(n int) string {
					return `{"broken": unquoted, "err": "` + strings.Repeat(`{'env NSC_TOKEN=': {'a': 1}} it's ok `, n) + `"}`
				},
				check: func(t *testing.T, out, in string) {
					t.Helper()
					if out != in {
						t.Fatalf("colon_key_dict_nested_its_ok_preserve corrupted input")
					}
				},
			},
			{
				name: "b5_comma_space_after_q_2L",
				build: func(n int) string {
					return strings.Repeat(`{"broken": unquoted, "outer": "{\"msg\": \"unclosed, token=\\\",\\\" secret\\\"\", \"next\": \"keep\"}"},`, n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "secret") {
						t.Fatalf("b5_comma_space_after_q_2L leaked secret")
					}
				},
			},
			{
				name: "env_val_hadOpenSameQuote_plain_sq_unclosed",
				build: func(n int) string {
					return `quote: ' ` + strings.Repeat(`env NSC_TOKEN='a'x `, n)
				},
			},
		},
		{
			{
				name: "env_val_b5_comma_space_1L",
				build: func(n int) string {
					return strings.Repeat(`{"broken": unquoted, "msg": "unclosed, env NSC_TOKEN=\",\" secret\""},`, n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "secret") {
						t.Fatalf("env_val_b5_comma_space_1L leaked secret")
					}
				},
			},
			{
				name: "p14_distinct_braces_noCloseLoopEnd",
				build: func(n int) string {
					return strings.Repeat(`{'a': 'token=' 'x', bad}, {'b': 'token=', 'c': 'ok'}, `, n)
				},
				check: func(t *testing.T, out, in string) {
					t.Helper()
					if out != in {
						t.Fatalf("p14_distinct_braces_noCloseLoopEnd corrupted input")
					}
				},
			},
			{
				name: "dictval_trunc_123_secret",
				build: func(n int) string {
					return strings.Repeat(`{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=', 'b': 123_secret'"},`, n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "secret") {
						t.Fatalf("dictval_trunc_123_secret leaked secret")
					}
				},
			},
			{
				name: "logfmt_2L_effBS1_sq_secret",
				build: func(n int) string {
					return strings.Repeat(`{"broken": unquoted, "err": "log msg=\\\"env NSC_TOKEN=\\\" 'secret'"},`, n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "secret") {
						t.Fatalf("logfmt_2L_effBS1_sq_secret leaked secret")
					}
				},
			},
		},
	}

	n1, n2 := 10000, 20000
	if raceEnabled {
		n1, n2 = 1250, 2500
	}

	for idx, batch := range batches {
		batch := batch
		t.Run(fmt.Sprintf("batch_%d", idx+1), func(t *testing.T) {
			for _, tc := range batch {
				tc := tc
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()
					in1 := tc.build(n1)
					in2 := tc.build(n2)

					s1 := time.Now()
					out1 := redact.Secrets(in1)
					d1 := time.Since(s1)

					s2 := time.Now()
					out2 := redact.Secrets(in2)
					d2 := time.Since(s2)

					if tc.check != nil {
						tc.check(t, out1, in1)
						tc.check(t, out2, in2)
					}

					t.Logf("%s n1=%d (%v, len=%d) n2=%d (%v, len=%d)", tc.name, n1, d1, len(in1), n2, d2, len(in2))
					if d1 > 30*time.Second || d2 > 60*time.Second {
						t.Fatalf("%s: expected linear-time execution, got d1=%v d2=%v", tc.name, d1, d2)
					}
					if d1 > 100*time.Millisecond && d2 > 4*d1 {
						t.Fatalf("%s: expected linear scaling (d2 <= 4*d1), got d1=%v d2=%v", tc.name, d1, d2)
					}
				})
			}
		})
	}
}

func TestSecrets_Iter23_ComprehensiveFixes(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		input     string
		wantExact string
		forbidden []string
		required  []string
		isJSON    bool
		innerKey  string
		check     func(t *testing.T, got string)
	}{
		// Reviewer 1 (021c5959) F1–F2 (19 cases)
		{
			name:      "R1_F1_tail_sq_dict_comma_key_colon_secret",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1}, 'a': 'secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "R1_F1_tail_sq_dict_comma_obj_unclosed",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1}, {'b': 'secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "R1_F1_tail_sq_dict_comma_obj_then_sq",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1}, {'b': 'ok'} 'secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "R1_F1_tail_sq_dict_comma_obj_2",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1}, {'b': 'ok'}, 'secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "R1_F1_tail_sq_dict_token_key_comma_obj_sq",
			input:     `{"broken": unquoted, "err": "{'token=': 1}, {'b': 'ok'} 'secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'token='[REDACTED TOKEN]'", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "R1_F1_tail_sq_dict_3bs_dq",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} \\\"secret\\\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "R1_F1_tail_sq_dict_7bs_dq",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"{'env NSC_TOKEN=': 1} \\\\\\\"secret\\\\\\\"\", \"next\": \"keep\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"{'env NSC_TOKEN=[REDACTED]\", \"next\": \"keep\"}"}`,
			forbidden: []string{"secret"},
			isJSON:    true,
		},
		{
			name:      "R1_F2_skip_space_comma_dq_secret",
			input:     `{"broken": unquoted, "msg": "unclosed, token=\"\" ,\"secret\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "msg": "unclosed, token=\"[REDACTED TOKEN]\"", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "R1_F2_skip_space_eq_then_dq_secret",
			input:     `{"broken": unquoted, "msg": "unclosed, token=\"\" foo=bar \"secret\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "msg": "unclosed, token=\"[REDACTED TOKEN]\"", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "R1_F2_skip_space_paren_dq_secret",
			input:     `{"broken": unquoted, "msg": "unclosed, token=\"\" (\"secret\")", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "msg": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "R1_F2_skip_env_space_comma_dq_secret",
			input:     `{"broken": unquoted, "msg": "unclosed, env NSC_TOKEN=\"\" ,\"secret\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "msg": "unclosed, env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "R1_F2_skip_2L_space_comma_3bs_secret",
			input:     `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, token=\\\"\\\" ,\\\"secret\\\"\", \"next\": \"keep\"}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, token=\\\"[REDACTED TOKEN]\\\"\", \"next\": \"keep\"}"}`,
			forbidden: []string{"secret"},
			check: func(t *testing.T, got string) {
				t.Helper()
				fixed := strings.Replace(got, `"broken": unquoted,`, `"broken": "ok",`, 1)
				var m map[string]string
				if err := json.Unmarshal([]byte(fixed), &m); err != nil {
					t.Fatalf("outer unmarshal failed: %v\nfixed: %s", err, fixed)
				}
				if !json.Valid([]byte(m["outer"])) {
					t.Fatalf("inner outer JSON is invalid: %s", m["outer"])
				}
			},
		},
		{
			name:      "R1_F2_skip_comma_actual_colon_pair_no_brace",
			input:     `{"broken": unquoted, "msg": "unclosed, token=\"a\",\"b\":\"secret\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "msg": "unclosed, token=\"[REDACTED TOKEN]\"", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "R1_F2_skip_comma_actual_colon_pair_2L",
			input:     `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, token=\\\"a\\\",\\\"b\\\":\\\"secret\\\"\", \"next\": \"keep\"}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, token=\\\"[REDACTED TOKEN]\\\"\", \"next\": \"keep\"}"}`,
			forbidden: []string{"secret"},
			check: func(t *testing.T, got string) {
				t.Helper()
				fixed := strings.Replace(got, `"broken": unquoted,`, `"broken": "ok",`, 1)
				var m map[string]string
				if err := json.Unmarshal([]byte(fixed), &m); err != nil {
					t.Fatalf("outer unmarshal failed: %v\nfixed: %s", err, fixed)
				}
				if !json.Valid([]byte(m["outer"])) {
					t.Fatalf("inner outer JSON is invalid: %s", m["outer"])
				}
			},
		},
		{
			name:      "R1_F2_skip_env_comma_actual_colon_pair_no_brace",
			input:     `{"broken": unquoted, "msg": "unclosed, env NSC_TOKEN=\"a\",\"b\":\"secret\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "msg": "unclosed, env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "R1_F2_skip_comma_open_brace_secret",
			input:     `{"broken": unquoted, "msg": "unclosed, token=\",\" {\"a\": \"secret\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "msg": "unclosed, token=\"[REDACTED TOKEN]\"", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "R1_F2_skip_space_trailing_ws_in_quote",
			input:     `{"broken": unquoted, "msg": "unclosed, token=\",\" \"secret \"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "msg": "unclosed, token=\"[REDACTED TOKEN]\"", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "R1_F2_skip_brace_trailing_ws_in_quote",
			input:     `{"broken": unquoted, "msg": "unclosed, token=\"}\" \"secret \"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "msg": "unclosed, token=\"[REDACTED TOKEN]\"", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "R1_F2_skip_space_eq_then_sq_secret",
			input:     `{"broken": unquoted, "msg": "unclosed, token=\"\" foo=bar 'secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "msg": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},

		// Reviewer 2 (7090acae) F1–F4 + 2 Edge Cases (19 cases)
		{
			name:      "R2_F1_C1_comma_quote_colon_bad_tail",
			input:     `{"broken": unquoted, "err": "unclosed, token=\"x\", \"a\": 1, \"secret\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]\"", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "R2_F1_C2_comma_quote_colon_unquoted_secret",
			input:     `{"broken": unquoted, "err": "unclosed, token=\"x\", \"a\": secret\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]\"", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "R2_F1_C3_comma_brace_secret",
			input:     `{"broken": unquoted, "err": "unclosed, token=\"x\", {secret\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]\"", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "R2_F1_C4_comma_bracket_secret",
			input:     `{"broken": unquoted, "err": "unclosed, token=\"x\", [secret\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]\"", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "R2_F1_C5_comma_word_space_quoted_secret",
			input:     `{"broken": unquoted, "err": "unclosed, token=\"x\", foo \"secret\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]\"", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "R2_F1_C6_comma_envvar_word_space_quoted_secret",
			input:     `{"broken": unquoted, "err": "unclosed, env NSC_TOKEN=\"x\", foo \"secret\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "R2_F1_C8_semi_quoted_with_space_secret",
			input:     `{"broken": unquoted, "err": "unclosed, token=\"x\"; \"secret \"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]\"", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "R2_F1_C9_2L_comma_quote_colon_bad_tail",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"unclosed, token=\\\"x\\\", \\\"a\\\": 1, \\\"secret\\\"\", \"next\": \"keep\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"unclosed, token=\\\"[REDACTED TOKEN]\\\"\", \"next\": \"keep\"}"}`,
			forbidden: []string{"secret"},
			isJSON:    true,
		},
		{
			name:      "R2_F1_C10_2L_comma_brace_secret",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"unclosed, token=\\\"x\\\", {secret\\\"\", \"next\": \"keep\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"unclosed, token=\\\"[REDACTED TOKEN]\\\"\", \"next\": \"keep\"}"}`,
			forbidden: []string{"secret"},
			isJSON:    true,
		},
		{
			name:      "R2_F1_space_colon_prose_quoted_secret",
			input:     `{"broken": unquoted, "err": "unclosed, token=\"a\" foo: bar \"secret\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]\"", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "R2_F1_F2_brace_comma_sibling_trailing_secret",
			input:     `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN='}, {'b': 1} 'secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "R2_F2_span_clamp_comma_pair_secret",
			input:     `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN='}, 'b': 'secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "R2_F2_span_clamp_comma_pair_unquoted_secret",
			input:     `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN='}, 'b': secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "R2_F3_logfmt_effBS1_sq_1bs_dq_secret",
			input:     `{"broken": unquoted, "err": "log msg='env NSC_TOKEN=' \"secret\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "log msg='env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "R2_F3_logfmt_effBS1_dq_3bs_dq_secret",
			input:     `{"broken": unquoted, "err": "log msg=\"env NSC_TOKEN=\" \\\"secret\\\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "log msg=\"env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "R2_F4_colon_dict_comma_sibling_bad_dict_secret",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1}, {'a': 1, 'secret'}", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "R2_F4_colon_dict_its_ok_trailing_bad_dict_secret",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} it's ok {'a': 1, 'secret'}", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "R2_edge_apostrophe_word_wrapped_secret",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} a'SECRET'b", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"SECRET"},
		},
		{
			name:      "R2_edge_unclosed_nested_brace_bracket_alias",
			input:     `{"broken": unquoted, "err": "{'a': 'token=' 'x', ['b': 'token='SECRET2'"}`,
			wantExact: `{"broken": unquoted, "err": "{'a': 'token='[REDACTED TOKEN]'"}`,
			forbidden: []string{"SECRET2"},
		},

		// Siblings A–H (29 cases)
		{
			name:      "S23_list_outer_comma_unclosed_list",
			input:     `{"broken": unquoted, "err": "['env NSC_TOKEN='], ['secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "['env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "S23_list_outer_comma_unclosed_dict",
			input:     `{"broken": unquoted, "err": "['env NSC_TOKEN='], {'b': 'secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "['env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "S23_list_outer_comma_pair_secret",
			input:     `{"broken": unquoted, "err": "['env NSC_TOKEN='], 'b': 'secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "['env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "S23_list_outer_comma_bad_list",
			input:     `{"broken": unquoted, "err": "['env NSC_TOKEN='], [bad, 'secret']", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "['env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "S23_list_outer_comma_bad_dict",
			input:     `{"broken": unquoted, "err": "['env NSC_TOKEN='], {'b': 1, 'secret'}", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "['env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "S23_list_outer_3bs_dq",
			input:     `{"broken": unquoted, "err": "['env NSC_TOKEN='] \\\"secret\\\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "['env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "S23_list_inner_bad_dict",
			input:     `{"broken": unquoted, "err": "['env NSC_TOKEN=', {'a': 1, 'secret'}]", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "['env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "S23_list_inner_bad_list",
			input:     `{"broken": unquoted, "err": "['env NSC_TOKEN=', [bad, 'secret']]", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "['env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "S23_dictval_nested_bad_dict",
			input:     `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=', 'b': {'x': 1, 'secret'}}", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "S23_dictval_nested_bad_list",
			input:     `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=', 'b': [bad, 'secret']}", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "S23_colon_dict_val_bad_dict",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': {'x': 1, 'secret'}}", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "S23_colon_dict_val_bad_list",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': [bad, 'secret']}", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "S23_colon_dict_2L_val_bad_dict",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"{\\\"env NSC_TOKEN=\\\": {\\\"x\\\": 1, \\\"secret\\\"}}\", \"next\": \"keep\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"{\\\"env NSC_TOKEN=[REDACTED]\", \"next\": \"keep\"}"}`,
			forbidden: []string{"secret"},
			isJSON:    true,
		},
		{
			name:      "S23_dict_trunc_bracket_1bs_secret",
			input:     `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=', 'b': [\"secret\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "S23_dict_trunc_bracket_3bs_secret",
			input:     `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=', 'b': [\\\"secret\\\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'a': ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "S23_logfmt_nested_bad_dict",
			input:     `{"broken": unquoted, "err": "token=\"x\" a={bad, \"secret\"}", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "token=\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "S23_logfmt_nested_bad_list",
			input:     `{"broken": unquoted, "err": "token=\"x\" a=[bad, \"secret\"]", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "token=\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "S23_colon_prose_start_cross_dq",
			input:     `quote: ' env NSC_TOKEN=': failed with "secret" ok`,
			wantExact: `quote: ' env NSC_TOKEN=[REDACTED]`,
			forbidden: []string{"secret"},
		},
		{
			name:      "S23_colon_prose_start_3bs_dq",
			input:     `{"broken": unquoted, "err": "' env NSC_TOKEN=': failed with \\\"secret\\\" ok", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "S23_semi_hadOpen_cross_sq",
			input:     `{"broken": unquoted, "err": "unclosed \" token=\"x\"; 'secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed \" token=\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "S23_semi_3bs_dq",
			input:     `{"broken": unquoted, "err": "token=\"x\"; \\\"secret\\\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "token=\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "S23_part3_word_eq_3bs_dq",
			input:     `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=' foo=bar \\\"SECRET_3BS\\\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "quote: ' env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"SECRET_3BS"},
		},
		{
			name:      "S23_part3_word_eq_7bs_3L",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"quote: ' env NSC_TOKEN=' foo=bar \\\\\\\"SECRET_7BS\\\\\\\"\", \"next\": \"keep\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"quote: ' env NSC_TOKEN=[REDACTED]\", \"next\": \"keep\"}"}`,
			forbidden: []string{"SECRET_7BS"},
			isJSON:    true,
		},
		{
			name:      "S23_shouldSkip_invalid_postbyte_cross_sq",
			input:     `{"broken": unquoted, "err": "token=\"a\"x 'secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "token=\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "S23_shouldSkip_invalid_postbyte_cross_sq_unclosed",
			input:     `{"broken": unquoted, "err": "token=\"a\"x 'secret", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "token=\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "S23_token_list_comma_secret",
			input:     `{"broken": unquoted, "err": "token=['a'], 'secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "token=[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"secret", "'a'"},
		},
		{
			name:      "S23_env_list_comma_secret",
			input:     `{"broken": unquoted, "err": "env NSC_TOKEN=['a'], 'secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret", "'a'"},
		},
		{
			name:      "S23_token_list_2L_comma_secret",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"token=[\\\"a\\\"], \\\"secret\\\"\", \"next\": \"keep\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"token=[REDACTED TOKEN]\", \"next\": \"keep\"}"}`,
			forbidden: []string{"secret"},
			isJSON:    true,
		},
		{
			name:      "S23_auth_array_cross_quote_unclosed",
			input:     `{'broken': unquoted, 'err': 'authorization: ["Bearer SECRET_8', 'next': 'keep'}`,
			wantExact: `{'broken': unquoted, 'err': 'authorization: ["Bearer [REDACTED TOKEN]', 'next': 'keep'}`,
			forbidden: []string{"SECRET_8"},
		},

		// Preservation & Negative Cases (12 cases)
		{
			name:      "Pres_sq_dict_comma_obj",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1}, {'b': 'other'}", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1}, {'b': 'other'}", "next": "keep"}`,
		},
		{
			name:      "Pres_sq_dict_its_ok",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} it's ok", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} it's ok", "next": "keep"}`,
		},
		{
			name:      "Pres_sq_list_comma_list",
			input:     `{"broken": unquoted, "err": "['env NSC_TOKEN='], ['other']", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "['env NSC_TOKEN='], ['other']", "next": "keep"}`,
		},
		{
			name:      "Pres_sq_list_comma_dict",
			input:     `{"broken": unquoted, "err": "['env NSC_TOKEN='], {'b': 'other'}", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "['env NSC_TOKEN='], {'b': 'other'}", "next": "keep"}`,
		},
		{
			name:      "Pres_B5_neg_prose_unclosed_not_eaten",
			input:     `{"broken": unquoted, "err": "token=\"SECRET1\" prose \"keep_unclosed"}`,
			wantExact: `{"broken": unquoted, "err": "token=\"[REDACTED TOKEN]\" prose \"keep_unclosed"}`,
			forbidden: []string{"SECRET1"},
		},
		{
			name:      "Pres_P_skip_neg_logfmt_a_eq_secret",
			input:     `{"broken": unquoted, "err": "token=\"\" a=\"keep_logfmt\""}`,
			wantExact: `{"broken": unquoted, "err": "token=\"[REDACTED TOKEN]\" a=\"keep_logfmt\""}`,
		},
		{
			name:      "Pres_L3_adjacent_dq_headers",
			input:     `{"broken": unquoted, "a": "env NSC_TOKEN=" "headers": [{"value": "SECRET_L3"}]}`,
			wantExact: `{"broken": unquoted, "a": "env NSC_TOKEN=" "headers": [{"value": "[REDACTED SECRET]"}]}`,
			forbidden: []string{"SECRET_L3"},
		},
		{
			name:      "Pres_P7_colon_dq_x_raw",
			input:     `quote: ' env NSC_TOKEN=':"x"' next=keep`,
			wantExact: `quote: ' env NSC_TOKEN=[REDACTED] next=keep`,
			forbidden: []string{`:"x"`},
		},
		{
			name:      "Pres_C_broken_2bs_token_value_redacted",
			input:     `{"broken": unquoted, "err": "token=\\"SECRET_TK_2BS_VAL\\" next"}`,
			wantExact: `{"broken": unquoted, "err": "token=\\"[REDACTED TOKEN]\\" next"}`,
			forbidden: []string{"SECRET_TK_2BS_VAL"},
		},
		{
			name:      "Pres_token_list_valid_tail",
			input:     `{"broken": unquoted, "err": "token=['a'] next=keep"}`,
			wantExact: `{"broken": unquoted, "err": "token=[REDACTED TOKEN] next=keep"}`,
		},
		{
			name:      "Pres_colon_dict_its_ok_nested_obj",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': {'a': 1}} it's ok", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=': {'a': 1}} it's ok", "next": "keep"}`,
		},
		{
			name:      "Pres_logfmt_3bs_valid_val",
			input:     `{"broken": unquoted, "err": "log msg=\"env NSC_TOKEN=\" a=\\\"ok\\\" next", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "log msg=\"env NSC_TOKEN=\" a=\\\"ok\\\" next", "next": "keep"}`,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := redact.Secrets(tc.input)
			for _, f := range tc.forbidden {
				if strings.Contains(got, f) {
					t.Fatalf("SECURITY LEAK: %q survived redact.Secrets:\n%s", f, got)
				}
			}
			for _, req := range tc.required {
				if !strings.Contains(got, req) {
					t.Fatalf("expected %q in redacted output:\n%s", req, got)
				}
			}
			if tc.wantExact != "" && got != tc.wantExact {
				t.Fatalf("exact output mismatch:\ngot:  %q\nwant: %q", got, tc.wantExact)
			}
			if tc.isJSON {
				if !json.Valid([]byte(got)) {
					t.Fatalf("Secrets produced invalid outer JSON: %s", got)
				}
				if tc.innerKey != "" {
					var m map[string]string
					if err := json.Unmarshal([]byte(got), &m); err != nil {
						t.Fatalf("outer unmarshal failed: %v", err)
					}
					if !json.Valid([]byte(m[tc.innerKey])) {
						t.Fatalf("Secrets produced invalid inner JSON (%s): %s", tc.innerKey, m[tc.innerKey])
					}
				}
			}
			if tc.check != nil {
				tc.check(t, got)
			}
			if second := redact.Secrets(got); second != got {
				t.Fatalf("Secrets is not 2-pass idempotent:\nfirst:  %q\nsecond: %q", got, second)
			}
		})
	}
}

func TestSecrets_Iter23_LinearScaling(t *testing.T) {
	type scalingCase struct {
		name  string
		build func(n int) string
		check func(t *testing.T, out, in string)
	}

	batches := [][]scalingCase{
		{
			{
				name: "chained_sq_dict_preserve",
				build: func(n int) string {
					return strings.Repeat("{'a': 'env NSC_TOKEN='}, ", n) + "{'b': 'other'}"
				},
				check: func(t *testing.T, out, in string) {
					t.Helper()
					if out != in {
						t.Fatalf("chained_sq_dict_preserve corrupted input")
					}
				},
			},
			{
				name: "chained_sq_dict_fail_at_end",
				build: func(n int) string {
					return strings.Repeat("{'a': 'env NSC_TOKEN='}, {'b': 'other'}, ", n) + "{'b': 'secret'"
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "secret") {
						t.Fatalf("chained_sq_dict_fail_at_end leaked secret")
					}
				},
			},
			{
				name: "chained_sq_list_preserve",
				build: func(n int) string {
					return strings.Repeat("['env NSC_TOKEN='], ", n) + "['other']"
				},
				check: func(t *testing.T, out, in string) {
					t.Helper()
					if out != in {
						t.Fatalf("chained_sq_list_preserve corrupted input")
					}
				},
			},
			{
				name: "repeated_token_colon_pair_leak",
				build: func(n int) string {
					return strings.Repeat(`token="x", "a": 1, `, n) + `"secret"`
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "secret") {
						t.Fatalf("repeated_token_colon_pair_leak leaked secret")
					}
				},
			},
		},
		{
			{
				name: "repeated_token_prose_unclosed_tail",
				build: func(n int) string {
					return strings.Repeat(`token="a" prose `, n) + `"keep_unclosed`
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if !strings.Contains(out, `"keep_unclosed`) {
						t.Fatalf("repeated_token_prose_unclosed_tail ate unclosed prose")
					}
				},
			},
			{
				name: "repeated_token_eq_space_comma_dq_secret",
				build: func(n int) string {
					return strings.Repeat(`{"broken": unquoted, "msg": "unclosed, token=\"\" ,\"secret\""},`, n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "secret") {
						t.Fatalf("repeated_token_eq_space_comma_dq_secret leaked secret")
					}
				},
			},
			{
				name: "repeated_unclosed_braces_brackets_mixed",
				build: func(n int) string {
					return strings.Repeat("{'a': 'token=' 'x', ['b': 'token=' ", n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "'x'") {
						t.Fatalf("repeated_unclosed_braces_brackets_mixed leaked 'x'")
					}
				},
			},
			{
				name: "repeated_logfmt_3bs_secret",
				build: func(n int) string {
					return strings.Repeat(`{"broken": unquoted, "err": "log msg=\"env NSC_TOKEN=\" \\\"secret\\\""},`, n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "secret") {
						t.Fatalf("repeated_logfmt_3bs_secret leaked secret")
					}
				},
			},
		},
	}

	n1, n2 := 10000, 20000
	if raceEnabled {
		n1, n2 = 1250, 2500
	}

	for idx, batch := range batches {
		batch := batch
		t.Run(fmt.Sprintf("batch_%d", idx+1), func(t *testing.T) {
			for _, tc := range batch {
				tc := tc
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()
					in1 := tc.build(n1)
					in2 := tc.build(n2)

					s1 := time.Now()
					out1 := redact.Secrets(in1)
					d1 := time.Since(s1)

					s2 := time.Now()
					out2 := redact.Secrets(in2)
					d2 := time.Since(s2)

					if tc.check != nil {
						tc.check(t, out1, in1)
						tc.check(t, out2, in2)
					}

					t.Logf("%s n1=%d (%v, len=%d) n2=%d (%v, len=%d)", tc.name, n1, d1, len(in1), n2, d2, len(in2))
					if d1 > 30*time.Second || d2 > 60*time.Second {
						t.Fatalf("%s: expected linear-time execution, got d1=%v d2=%v", tc.name, d1, d2)
					}
					if d1 > 100*time.Millisecond && d2 > 4*d1 {
						t.Fatalf("%s: expected linear scaling (d2 <= 4*d1), got d1=%v d2=%v", tc.name, d1, d2)
					}
				})
			}
		})
	}
}

func TestSecrets_Iter24_ComprehensiveFixes(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		input     string
		wantExact string
		forbidden []string
		required  []string
		isJSON    bool
		innerKey  string
		check     func(t *testing.T, got string)
	}{
		// Group A: 3c48a446 Finding 1 — validateLogfmtTail quoted secret key & colon pair fixes (12 cases)
		{
			name:      "H_A1_logfmt_quoted_password_list",
			input:     `{"broken": unquoted, "err": "unclosed, token=\"x\" \"password\": [1, \"SECRET_H1\"]", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_H1"},
		},
		{
			name:      "H_A2_logfmt_quoted_password_dict",
			input:     `{"broken": unquoted, "err": "unclosed, token=\"x\" \"password\": {\"k\": \"SECRET_H2\"}", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_H2"},
		},
		{
			name:      "H_A3_logfmt_quoted_password_prototext",
			input:     `{"broken": unquoted, "err": "unclosed, token=\"x\" \"password\": {a: \"SECRET_H3\"}", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_H3"},
		},
		{
			name:      "H_A4_logfmt_quoted_token_list",
			input:     `{"broken": unquoted, "err": "unclosed, token=\"x\" \"token\": [\"SECRET_H4\"]", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_H4"},
		},
		{
			name:      "H_A5_logfmt_env_quoted_password_list",
			input:     `{"broken": unquoted, "err": "unclosed, env NSC_TOKEN=\"x\" \"password\": [1, \"SECRET_H5\"]", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"SECRET_H5"},
		},
		{
			name:      "H_A6_logfmt_quoted_password_eq_list",
			input:     `{"broken": unquoted, "err": "unclosed, token=\"x\" \"password\"=[\"SECRET_H6\"]", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_H6"},
		},
		{
			name:      "H_A8_logfmt_quoted_password_unquoted_val",
			input:     `{"broken": unquoted, "err": "unclosed, token=\"x\" \"password\": SECRET_H8", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_H8"},
		},
		{
			name:      "H_E1_logfmt_2L_quoted_password_list",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"unclosed, token=\\\"x\\\" \\\"password\\\": [1, \\\"SECRET_E1\\\"]\", \"next\": \"keep\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"unclosed, token=\\\"[REDACTED TOKEN]\", \"next\": \"keep\"}"}`,
			forbidden: []string{"SECRET_E1"},
			isJSON:    true,
		},
		{
			name:      "H_F4_logfmt_quoted_value_wo_list",
			input:     `{"broken": unquoted, "err": "unclosed, token=\"x\" \"value_wo\": [1, \"SECRET_F4\"]", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_F4"},
		},
		{
			name:      "H_F5_logfmt_quoted_api_key_dict",
			input:     `{"broken": unquoted, "err": "unclosed, token=\"x\" \"api_key\": {\"k\": \"SECRET_F5\"}", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_F5"},
		},
		{
			name:      "H_C4_logfmt_unquoted_key_colon_dq_secret",
			input:     `{"broken": unquoted, "err": "unclosed, token=\"a\" foo: \"SECRET_C4\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]\"", "next": "keep"}`,
			forbidden: []string{"SECRET_C4"},
		},
		{
			name:      "H_C5_logfmt_env_unquoted_key_colon_dq_secret",
			input:     `{"broken": unquoted, "err": "unclosed, env NSC_TOKEN=\"a\" foo: \"SECRET_C5\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"SECRET_C5"},
		},

		// Group B: 3c48a446 Finding 2 — isIntraWordApostrophe + advanceTo (4 cases)
		{
			name:      "H_B1_apostrophe_hyphen_wrapped",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} a'SECRET-1'b", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"SECRET-1"},
		},
		{
			name:      "H_B2_apostrophe_space_wrapped",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} a'my SECRET_B2'b", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"SECRET_B2"},
		},
		{
			name:      "H_B3_shouldSkip_apostrophe_hyphen",
			input:     `{"broken": unquoted, "err": "unclosed, token=\"x\" a'SECRET-3'b", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET-3"},
		},
		{
			name:      "H_B4_apostrophe_prefix_word_unclosed",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} tokens'SECRET_B4", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"SECRET_B4"},
		},

		// Group C: 3c48a446 Finding 3 + 5716ca37 Finding 1 — openCtxOther & case '=' (15 cases)
		{
			name:      "H_C1_openCtxOther_token_colon_comma_pair",
			input:     `{"broken": unquoted, "err": "unclosed, token: \"a\", \"b\": \"SECRET_C1\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token: \"[REDACTED TOKEN]\"", "next": "keep"}`,
			forbidden: []string{"SECRET_C1"},
		},
		{
			name:      "H_C2_openCtxOther_token_sp_eq_comma_pair",
			input:     `{"broken": unquoted, "err": "unclosed, token = \"a\", \"b\": \"SECRET_C2\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token = \"[REDACTED TOKEN]\"", "next": "keep"}`,
			forbidden: []string{"SECRET_C2"},
		},
		{
			name:      "H_C3_openCtxOther_quoted_token_no_comma_before",
			input:     `{"broken": unquoted, "err": "unclosed prefix \"token\": \"a\", \"b\": \"SECRET_C3\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed prefix \"token\": \"[REDACTED TOKEN]\"", "next": "keep"}`,
			forbidden: []string{"SECRET_C3"},
		},
		{
			name:      "P_space_eq_comma_dict_pair_secret",
			input:     `{"broken": unquoted, "err": "unclosed, token = \"x\", \"b\": \"secret\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token = \"[REDACTED TOKEN]\"", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "P_space_eq_comma_dict_pair_1L",
			input:     `{"broken": unquoted, "err": "unclosed, token = 'x', 'b': 'secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token = '[REDACTED TOKEN]'", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "P_quoted_key_eq_comma_dict_pair",
			input:     `{"broken": unquoted, "err": "unclosed, \"token\"=\"x\", \"b\": \"secret\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, \"token\"=\"[REDACTED TOKEN]\"", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "P_quoted_key_eq_space_comma_dict_pair",
			input:     `{"broken": unquoted, "err": "unclosed, \"token\" = \"x\", \"b\": \"secret\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, \"token\" = \"[REDACTED TOKEN]\"", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "P_password_space_eq_comma_dict_pair",
			input:     `{"broken": unquoted, "err": "unclosed, password = \"x\", \"b\": \"secret\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, password = \"[REDACTED PASSWORD]\"", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "P_secret_space_eq_comma_dict_pair",
			input:     `{"broken": unquoted, "err": "unclosed, secret = \"x\", \"b\": \"secret_val\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, secret = \"[REDACTED SECRET]\"", "next": "keep"}`,
			forbidden: []string{"secret_val"},
		},
		{
			name:      "P_api_key_quoted_eq_comma_dict_pair",
			input:     `{"broken": unquoted, "err": "unclosed, \"api_key\"=\"x\", \"b\": \"secret\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, \"api_key\"=\"[REDACTED PRIVATE KEY]\"", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "P_2L_space_eq_comma_dict_pair",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"unclosed, token = \\\"x\\\", \\\"b\\\": \\\"secret\\\"\", \"next\": \"keep\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"unclosed, token = \\\"[REDACTED TOKEN]\\\"\", \"next\": \"keep\"}"}`,
			forbidden: []string{"secret"},
			isJSON:    true,
		},
		{
			name:      "P_top_level_space_eq_comma_dict_pair",
			input:     `unclosed, token = "x", "b": "secret"`,
			wantExact: `unclosed, token = "[REDACTED TOKEN]"`,
			forbidden: []string{"secret"},
		},
		{
			name:      "P_top_level_unquoted_colon_comma_dict_pair",
			input:     `unclosed, token: "x", "b": "secret"`,
			wantExact: `unclosed, token: "[REDACTED TOKEN]"`,
			forbidden: []string{"secret"},
		},
		{
			name:      "P_unquoted_colon_comma_dict_pair",
			input:     `{"broken": unquoted, "err": "unclosed, token: \"x\", \"b\": \"secret\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token: \"[REDACTED TOKEN]\"", "next": "keep"}`,
			forbidden: []string{"secret"},
		},
		{
			name:      "P_unquoted_colon_comma_dict_pair_1L",
			input:     `{"broken": unquoted, "err": "unclosed, token: 'x', 'b': 'secret'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token: '[REDACTED TOKEN]'", "next": "keep"}`,
			forbidden: []string{"secret"},
		},

		// Group D: 3c48a446 Finding 4 — unclosed '[' lists without quotes (2 cases)
		{
			name:      "H_D1_env_unclosed_list_no_quotes",
			input:     `{"broken": unquoted, "err": "env NSC_TOKEN=[abc, SECRET_D1", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"SECRET_D1"},
		},
		{
			name:      "H_D2_token_unclosed_list_no_quotes",
			input:     `{"broken": unquoted, "err": "token=[abc, SECRET_D2", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "token=[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_D2"},
		},

		// Group E: 3c48a446 Finding 5 & 5716ca37 Finding 2 (2 cases)
		{
			name:      "H_F1_shallow_3bs_before_1bs_secret",
			input:     `{"broken": unquoted, "err": "unclosed, token=\\\"x\\\" \"SECRET_F1\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\\\"[REDACTED TOKEN]\"", "next": "keep"}`,
			forbidden: []string{"SECRET_F1"},
		},
		{
			name:      "P_cross_quote_unclosed_tail_sq_dq",
			input:     `{"broken": unquoted, "err": "token=\"a\" foo 'secret \"bar", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "token=\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"secret", "bar"},
		},

		// Group F: New apostrophe adversarial & preservation cases (14 cases)
		{
			name:      "S24_apostrophe_multi_in_token",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} a'b'c", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"a'b'c"},
		},
		{
			name:      "S24_apostrophe_underscore_wrapped",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} a'SECRET_1'b", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"SECRET_1"},
		},
		{
			name:      "S24_apostrophe_digits_hyphen_wrapped",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} a'123-456'b", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"123-456"},
		},
		{
			name:      "S24_apostrophe_spaces_wrapped",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} a'secret with spaces'b", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"secret with spaces"},
		},
		{
			name:      "S24_apostrophe_user_s_token",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} user's_token", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"user's_token"},
		},
		{
			name:      "S24_apostrophe_word_ALLCAPS",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} word'ALLCAPS", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"ALLCAPS"},
		},
		{
			name:      "S24_apostrophe_tokens_before_env",
			input:     `tokens'SECRET_B4 env NSC_TOKEN='REAL'`,
			wantExact: `tokens'SECRET_B4 env NSC_TOKEN=[REDACTED]`,
			forbidden: []string{"REAL"},
		},
		{
			name:      "S24_apostrophe_its_before_quoted_secret",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} it's 'SECRET'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"SECRET"},
		},
		{
			name:      "Pres24_apostrophe_two_contractions",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} it's ok and don't fail", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} it's ok and don't fail", "next": "keep"}`,
		},
		{
			name:      "Pres24_apostrophe_Im_were_youve_foos",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} I'm ok, we're fine, you've got foo's 1990's", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} I'm ok, we're fine, you've got foo's 1990's", "next": "keep"}`,
		},
		{
			name:      "Pres24_apostrophe_OBrien",
			input:     `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} O'Brien", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} O'Brien", "next": "keep"}`,
		},
		{
			name:      "Pres24_apostrophe_users_plural",
			input:     `users' error: env NSC_TOKEN='SECRET'`,
			wantExact: `users' error: env NSC_TOKEN=[REDACTED]`,
			forbidden: []string{"SECRET"},
		},
		{
			name:      "Pres24_apostrophe_users_cross_quote_tail",
			input:     `{"broken": unquoted, "err": "token=\"a\" users' \"keep_unclosed", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "token=\"[REDACTED TOKEN]\" users' \"keep_unclosed", "next": "keep"}`,
		},
		{
			name:      "Pres24_apostrophe_its_cross_quote_tail",
			input:     `{"broken": unquoted, "err": "token=\"a\" it's \"keep_unclosed", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "token=\"[REDACTED TOKEN]\" it's \"keep_unclosed", "next": "keep"}`,
		},

		// Group G: Sibling container/object/list & idempotency fixes (15 cases)
		{
			name:      "S24_env_unclosed_list_empty",
			input:     `{"broken": unquoted, "err": "env NSC_TOKEN=[", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
		},
		{
			name:      "S24_env_unclosed_list_redacted_prefix",
			input:     `{"broken": unquoted, "err": "env NSC_TOKEN=[REDACTED, SECRET", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"SECRET"},
		},
		{
			name:      "S24_token_unclosed_list_redacted_prefix",
			input:     `{"broken": unquoted, "err": "token=[REDACTED, SECRET", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "token=[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET"},
		},
		{
			name:      "S24_token_unclosed_list_2L",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"token=[abc, SECRET_2L\", \"next\": \"keep\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"token=[REDACTED TOKEN]\", \"next\": \"keep\"}"}`,
			forbidden: []string{"SECRET_2L"},
			isJSON:    true,
		},
		{
			name:      "S24_password_unclosed_list_no_quotes",
			input:     `{"broken": unquoted, "err": "password=[abc, SECRET_PW", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "password=[REDACTED PASSWORD]", "next": "keep"}`,
			forbidden: []string{"SECRET_PW"},
		},
		{
			name:      "S24_password_closed_list_comma_secret",
			input:     `{"broken": unquoted, "err": "password=['a'], 'SECRET_PW'", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "password=[REDACTED PASSWORD]", "next": "keep"}`,
			forbidden: []string{"SECRET_PW"},
		},
		{
			name:      "S24_secret_unclosed_list_no_quotes",
			input:     `{"broken": unquoted, "err": "secret=[abc, SECRET_SC", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "secret=[REDACTED SECRET]", "next": "keep"}`,
			forbidden: []string{"SECRET_SC"},
		},
		{
			name:      "S24_api_key_unclosed_list_no_quotes",
			input:     `{"broken": unquoted, "err": "api_key=[abc, SECRET_AK", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "api_key=[REDACTED PRIVATE KEY]", "next": "keep"}`,
			forbidden: []string{"SECRET_AK"},
		},
		{
			name:      "S24_cert_unclosed_list_no_quotes",
			input:     `{"broken": unquoted, "err": "cert=[abc, SECRET_CT", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "cert=[REDACTED CERTIFICATE]", "next": "keep"}`,
			forbidden: []string{"SECRET_CT"},
		},
		{
			name:      "S24_value_wo_unclosed_list_no_quotes",
			input:     `{"broken": unquoted, "err": "value_wo=[abc, SECRET_WO", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "value_wo=[REDACTED SECRET]", "next": "keep"}`,
			forbidden: []string{"SECRET_WO"},
		},
		{
			name:      "S24_env_unclosed_obj_no_quotes",
			input:     `{"broken": unquoted, "err": "env NSC_TOKEN={a: 1, SECRET_OBJ", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"SECRET_OBJ"},
		},
		{
			name:      "S24_auth_array_unclosed_no_quotes",
			input:     `{"broken": unquoted, "err": "authorization: [abc, SECRET_AUTH", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "authorization: [[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_AUTH"},
		},
		{
			name:      "Pres24_env_already_redacted_list_idempotent",
			input:     `{"broken": unquoted, "err": "env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
		},
		{
			name:      "Pres24_token_already_redacted_list_idempotent",
			input:     `{"broken": unquoted, "err": "token=[REDACTED TOKEN]", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "token=[REDACTED TOKEN]", "next": "keep"}`,
		},
		{
			name:      "Pres24_password_already_redacted_idempotent",
			input:     `{"broken": unquoted, "err": "password=[REDACTED PASSWORD]", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "password=[REDACTED PASSWORD]", "next": "keep"}`,
		},

		// Group H: Logfmt/auth/shallow/cross-quote siblings & preservation (16 cases)
		{
			name:      "S24_logfmt_auth_quoted_key_nested_obj",
			input:     `{"broken": unquoted, "err": "unclosed, token=\"x\" \"authorization\": [{\"k\": \"SECRET_AUTH_OBJ\"}]", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_AUTH_OBJ"},
		},
		{
			name:      "S24_logfmt_quoted_cert_list",
			input:     `{"broken": unquoted, "err": "unclosed, token=\"x\" \"cert\": [\"SECRET_CERT\"]", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_CERT"},
		},
		{
			name:      "S24_logfmt_unquoted_password_list",
			input:     `{"broken": unquoted, "err": "unclosed, token=\"x\" password: [1, \"SECRET_UPW\"]", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]\" password: [REDACTED PASSWORD]", "next": "keep"}`,
			forbidden: []string{"SECRET_UPW"},
		},
		{
			name:      "S24_oidc_token_sp_eq_comma_pair",
			input:     `{"broken": unquoted, "err": "unclosed, NSC_OIDC_TOKEN = \"x\", \"b\": \"SECRET_OIDC\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, NSC_OIDC_TOKEN = \"[REDACTED TOKEN]\"", "next": "keep"}`,
			forbidden: []string{"SECRET_OIDC"},
		},
		{
			name:      "Pres24_logfmt_multi_password_compat",
			input:     `Configs: password = "p1", 'password': 'p2', "password": "p3", password: p4, CACHE_PASSWORD=p5`,
			wantExact: `Configs: password = "[REDACTED PASSWORD]", 'password': '[REDACTED PASSWORD]', "password": "[REDACTED PASSWORD]", password: [REDACTED PASSWORD], CACHE_PASSWORD=[REDACTED]`,
			forbidden: []string{"p1", "p2", "p3", "p4", "p5"},
		},
		{
			name:      "Pres24_logfmt_auth_quoted_key_bearer_array",
			input:     `{"broken": unquoted, "err": "unclosed, token=\"x\" \"authorization\": [\"Bearer SECRET_H7\"]", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]\" \"authorization\": [\"Bearer [REDACTED TOKEN]\"]", "next": "keep"}`,
			forbidden: []string{"SECRET_H7"},
		},
		{
			name:      "S24_logfmt_nsc_token_sp_eq_secret",
			input:     `{"broken": unquoted, "err": "unclosed, token=\"x\" NSC_TOKEN = \"SECRET_NSCT\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]\"", "next": "keep"}`,
			forbidden: []string{"SECRET_NSCT"},
		},
		{
			name:      "S24_logfmt_auth_colon_unquoted_secret",
			input:     `{"broken": unquoted, "err": "unclosed, token=\"x\" authorization: \"SECRET_AUTH_Q\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]\"", "next": "keep"}`,
			forbidden: []string{"SECRET_AUTH_Q"},
		},
		{
			name:      "S24_logfmt_nonsecret_colon_prototext",
			input:     `{"broken": unquoted, "err": "unclosed, token=\"x\" foo: {a: \"SECRET_PROTO\"}", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_PROTO"},
		},
		{
			name:      "S24_logfmt_password_bs_unquoted",
			input:     `{"broken": unquoted, "err": "unclosed, token=\"x\" password=abc\\SECRET_BS a=\"keep\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]\"", "next": "keep"}`,
			forbidden: []string{"SECRET_BS"},
		},
		{
			name:      "S24_logfmt_nonsecret_a_list",
			input:     `{"broken": unquoted, "err": "unclosed, token=\"x\" a=[1, \"SECRET_ALIST\"]", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_ALIST"},
		},
		{
			name:      "S24_shallow_7bs_before_3bs_secret",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"unclosed, token=\\\\\\\"x\\\\\\\" \\\"SECRET_73\\\"\", \"next\": \"keep\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"unclosed, token=\\\\\\\"[REDACTED TOKEN]\\\"\", \"next\": \"keep\"}"}`,
			forbidden: []string{"SECRET_73"},
			isJSON:    true,
		},
		{
			name:      "S24_top_level_1bs_before_0bs_secret",
			input:     `unclosed, token=\"x\" "SECRET_TOP"`,
			wantExact: `unclosed, token=\"[REDACTED TOKEN]"`,
			forbidden: []string{"SECRET_TOP"},
		},
		{
			name:      "S24_cross_quote_unclosed_tail_users_possessive",
			input:     `{"broken": unquoted, "err": "token=\"a\" users' 'secret \"bar", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "token=\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"secret", "bar"},
		},
		{
			name:      "Pres24_valid_json_token_dict",
			input:     `{"token": "SECRET_T", "b": "keep"}`,
			wantExact: `{"token": "[REDACTED TOKEN]", "b": "keep"}`,
			forbidden: []string{"SECRET_T"},
			isJSON:    true,
		},
		{
			name:      "Pres24_logfmt_colon_before_quoted_password",
			input:     `{"broken": unquoted, "err": "token: \"SECRET_T\", \"password\": \"SECRET_P\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "token: \"[REDACTED TOKEN]\", \"password\": \"[REDACTED PASSWORD]\"", "next": "keep"}`,
			forbidden: []string{"SECRET_T", "SECRET_P"},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := redact.Secrets(tc.input)
			for _, f := range tc.forbidden {
				if strings.Contains(got, f) {
					t.Fatalf("SECURITY LEAK: %q survived redact.Secrets:\n%s", f, got)
				}
			}
			for _, req := range tc.required {
				if !strings.Contains(got, req) {
					t.Fatalf("expected %q in redacted output:\n%s", req, got)
				}
			}
			if tc.wantExact != "" && got != tc.wantExact {
				t.Fatalf("exact output mismatch:\ngot:  %q\nwant: %q", got, tc.wantExact)
			}
			if tc.isJSON {
				if !json.Valid([]byte(got)) {
					t.Fatalf("Secrets produced invalid outer JSON: %s", got)
				}
				if tc.innerKey != "" {
					var m map[string]string
					if err := json.Unmarshal([]byte(got), &m); err != nil {
						t.Fatalf("outer unmarshal failed: %v", err)
					}
					if !json.Valid([]byte(m[tc.innerKey])) {
						t.Fatalf("Secrets produced invalid inner JSON (%s): %s", tc.innerKey, m[tc.innerKey])
					}
				}
			}
			if tc.check != nil {
				tc.check(t, got)
			}
			if second := redact.Secrets(got); second != got {
				t.Fatalf("Secrets is not 2-pass idempotent:\nfirst:  %q\nsecond: %q", got, second)
			}
		})
	}
}

func TestSecrets_Iter24_LinearScaling(t *testing.T) {
	type scalingCase struct {
		name  string
		build func(n int) string
		check func(t *testing.T, out, in string)
	}

	batches := [][]scalingCase{
		{
			{
				name: "apostrophe_hyphen_wrapped_single_line",
				build: func(n int) string {
					return `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} ` + strings.Repeat("a'SECRET-1'b ", n) + `"}`
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "SECRET-1") {
						t.Fatalf("apostrophe_hyphen_wrapped_single_line leaked secret")
					}
				},
			},
			{
				name: "apostrophe_long_single_token",
				build: func(n int) string {
					return `{"broken": unquoted, "err": "{'env NSC_TOKEN=': 1} ` + strings.Repeat("a'", n) + `b"}`
				},
			},
			{
				name: "apostrophe_contractions_preserve_single_line",
				build: func(n int) string {
					return `{"broken": unquoted, "err": "` + strings.Repeat("{'env NSC_TOKEN=': 1} it's ok and don't fail ", n) + `"}`
				},
				check: func(t *testing.T, out, in string) {
					t.Helper()
					if out != in {
						t.Fatalf("apostrophe_contractions_preserve_single_line corrupted input")
					}
				},
			},
			{
				name: "logfmt_quoted_password_list_repeated",
				build: func(n int) string {
					return strings.Repeat(`{"broken": unquoted, "err": "unclosed, token=\"x\" \"password\": [1, \"SECRET\"]"},`, n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "SECRET") {
						t.Fatalf("logfmt_quoted_password_list_repeated leaked secret")
					}
				},
			},
		},
		{
			{
				name: "space_eq_comma_dict_pair_repeated",
				build: func(n int) string {
					return strings.Repeat(`{"broken": unquoted, "err": "unclosed, token = \"x\", \"b\": \"secret\""},`, n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "secret") {
						t.Fatalf("space_eq_comma_dict_pair_repeated leaked secret")
					}
				},
			},
			{
				name: "unclosed_env_token_list_no_quotes",
				build: func(n int) string {
					return strings.Repeat(`{"broken": unquoted, "err": "env NSC_TOKEN=[abc, SECRET"},`, n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "SECRET") {
						t.Fatalf("unclosed_env_token_list_no_quotes leaked secret")
					}
				},
			},
			{
				name: "unclosed_password_list_no_quotes",
				build: func(n int) string {
					return strings.Repeat(`{"broken": unquoted, "err": "password=[abc, SECRET"},`, n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "SECRET") {
						t.Fatalf("unclosed_password_list_no_quotes leaked secret")
					}
				},
			},
			{
				name: "cross_quote_unclosed_tail_sq_dq",
				build: func(n int) string {
					return strings.Repeat(`{"broken": unquoted, "err": "token=\"a\" foo 'secret \"bar"},`, n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "secret") {
						t.Fatalf("cross_quote_unclosed_tail_sq_dq leaked secret")
					}
				},
			},
		},
	}

	n1, n2 := 10000, 20000
	if raceEnabled {
		n1, n2 = 1250, 2500
	}

	for idx, batch := range batches {
		batch := batch
		t.Run(fmt.Sprintf("batch_%d", idx+1), func(t *testing.T) {
			for _, tc := range batch {
				tc := tc
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()
					in1 := tc.build(n1)
					in2 := tc.build(n2)

					s1 := time.Now()
					out1 := redact.Secrets(in1)
					d1 := time.Since(s1)

					s2 := time.Now()
					out2 := redact.Secrets(in2)
					d2 := time.Since(s2)

					if tc.check != nil {
						tc.check(t, out1, in1)
						tc.check(t, out2, in2)
					}

					t.Logf("%s n1=%d (%v, len=%d) n2=%d (%v, len=%d)", tc.name, n1, d1, len(in1), n2, d2, len(in2))
					if d1 > 30*time.Second || d2 > 60*time.Second {
						t.Fatalf("%s: expected linear-time execution, got d1=%v d2=%v", tc.name, d1, d2)
					}
					if d1 > 100*time.Millisecond && d2 > 4*d1 {
						t.Fatalf("%s: expected linear scaling (d2 <= 4*d1), got d1=%v d2=%v", tc.name, d1, d2)
					}
				})
			}
		})
	}
}

func TestSecrets_Iter25_ComprehensiveFixes(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		input     string
		wantExact string
		forbidden []string
		required  []string
		isJSON    bool
		innerKey  string
	}{
		// 1. ce5506c2 F1 + 652445ea F2 (startsShallowOuterOpenQuote + validateDictPairsInRange)
		{
			name:      "iii_shallow_3bs_1bs_comma_dict",
			input:     `{"broken": unquoted, "err": "unclosed, token=\\\"x\\\" \"SECRET_1\", \"b\": \"SECRET_2\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\\\"[REDACTED TOKEN]\"", "next": "keep"}`,
			forbidden: []string{"SECRET_1", "SECRET_2"},
		},
		{
			name:      "iii_shallow_3bs_1bs_rbrace",
			input:     `{"broken": unquoted, "err": "unclosed, token=\\\"x\\\" \"a\"} \"b\": \"SECRET_RBRACE\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\\\"[REDACTED TOKEN]\"", "next": "keep"}`,
			forbidden: []string{"SECRET_RBRACE"},
		},
		{
			name:      "L1_open_brace_in_err_3bs_1bs_comma_dict",
			input:     `{"broken": unquoted, "err": "{ token=\\\"x\\\" \", \"b\": \"SECRET_L1\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{ token=\\\"[REDACTED TOKEN]\"", "next": "keep"}`,
			forbidden: []string{"SECRET_L1"},
		},
		{
			name:      "L2_open_brace_in_err_3bs_1bs_close_brace",
			input:     `{"broken": unquoted, "err": "{ token=\\\"x\\\" \"} \"SECRET_L2\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{ token=\\\"[REDACTED TOKEN]\"", "next": "keep"}`,
			forbidden: []string{"SECRET_L2"},
		},
		{
			name:      "L3_open_brace_in_err_3bs_1bs_close_bracket",
			input:     `{"broken": unquoted, "err": "{ token=\\\"x\\\" \"] \"SECRET_L3\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{ token=\\\"[REDACTED TOKEN]\"", "next": "keep"}`,
			forbidden: []string{"SECRET_L3"},
		},
		{
			name:      "L4_open_brace_in_err_3bs_1bs_close_dict_literal",
			input:     `{"broken": unquoted, "err": "{ token=\\\"x\\\" \", \"b\": \"SECRET_L4\"}", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{ token=\\\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_L4"},
		},
		{
			name:      "S25_open_bracket_in_err_3bs_1bs_comma_dict",
			input:     `{"broken": unquoted, "err": "[ token=\\\"x\\\" \", \"b\": \"SECRET_BRK\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "[ token=\\\"[REDACTED TOKEN]\"", "next": "keep"}`,
			forbidden: []string{"SECRET_BRK"},
		},
		{
			name:      "S25_shallow_7bs_3bs_open_brace_in_2L",
			input:     `{"broken": unquoted, "outer": "{\"err\": \"{ token=\\\\\\\"x\\\\\\\" \\\", \\\"b\\\": \\\"SECRET_7BS\\\"\", \"next\": \"keep\"}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"err\": \"{ token=\\\\\\\"[REDACTED TOKEN]\\\"\", \"next\": \"keep\"}"}`,
			forbidden: []string{"SECRET_7BS"},
		},
		{
			name:      "Pres25_2L_valid_outer_3bs_1bs_json_dict",
			input:     `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, \"err\": \"env NSC_TOKEN=\\\":0day_secret\\\"\", \"next\": \"keep\"}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, \"err\": \"env NSC_TOKEN=[REDACTED]\", \"next\": \"keep\"}"}`,
			forbidden: []string{"0day_secret"},
		},

		// 2. ce5506c2 F2 (redactQuotedFieldsWithOuter !hadOpenSameQuote && skippedInnerClose)
		{
			name:      "iii_top_level_0bs_unclosed_tail",
			input:     `unclosed, token="x" "SECRET_TOP_UNC`,
			wantExact: `unclosed, token="[REDACTED TOKEN]`,
			forbidden: []string{"SECRET_TOP_UNC"},
		},
		{
			name:      "iii_top_level_0bs_foo_unclosed",
			input:     `unclosed, token="x" foo="SECRET_FOO_UNC`,
			wantExact: `unclosed, token="[REDACTED TOKEN]`,
			forbidden: []string{"SECRET_FOO_UNC"},
		},
		{
			name:      "S25_top_level_0bs_sq_unclosed_tail",
			input:     `unclosed, token='x' 'SECRET_SQ_UNC`,
			wantExact: `unclosed, token='[REDACTED TOKEN]`,
			forbidden: []string{"SECRET_SQ_UNC"},
		},
		{
			name:      "S25_top_level_0bs_mixed_quote_tail",
			input:     `unclosed, token="x" 'SECRET_MIX_UNC`,
			wantExact: `unclosed, token="[REDACTED TOKEN]`,
			forbidden: []string{"SECRET_MIX_UNC"},
		},
		{
			name:      "S25_top_level_0bs_password_foo_unclosed",
			input:     `unclosed, password="x" foo="SECRET_PW_UNC`,
			wantExact: `unclosed, password="[REDACTED PASSWORD]`,
			forbidden: []string{"SECRET_PW_UNC"},
		},
		{
			name:      "Pres25_top_level_0bs_its_unclosed_quote",
			input:     `token="x" it's fine "tail`,
			wantExact: `token="[REDACTED TOKEN]" it's fine "tail`,
		},
		{
			name:      "Pres25_top_level_0bs_its_no_other_quote",
			input:     `token="x" it's ok`,
			wantExact: `token="[REDACTED TOKEN]" it's ok`,
		},
		{
			name:      "Pres25_top_level_0bs_users_no_other_quote",
			input:     `token="x" users' ok`,
			wantExact: `token="[REDACTED TOKEN]" users' ok`,
		},

		// 3. ce5506c2 F3 + 652445ea F4 (redactEnvVarValues & redactUnquotedContainerOrScalarFields unclosed '{')
		{
			name:      "v_env_nested_brace_no_quotes",
			input:     `{"broken": unquoted, "err": "env NSC_TOKEN={a: {b: SECRET_NESTED_BRACE", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"SECRET_NESTED_BRACE"},
		},
		{
			name:      "v_env_unclosed_brace_with_quote",
			input:     `{"broken": unquoted, "err": "env NSC_TOKEN={a: 1, \"SECRET_BRACE_Q\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"SECRET_BRACE_Q"},
		},
		{
			name:      "N1_env_unclosed_nested_brace_no_quotes",
			input:     `{"broken": unquoted, "err": "env NSC_TOKEN={a: {b: 1}, SECRET_N1", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"SECRET_N1"},
		},
		{
			name:      "N2_env_2L_unclosed_nested_brace_no_quotes",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"env NSC_TOKEN={a: {b: 1}, SECRET_N2\", \"next\": \"keep\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"env NSC_TOKEN=[REDACTED]\", \"next\": \"keep\"}"}`,
			forbidden: []string{"SECRET_N2"},
			isJSON:    true,
		},
		{
			name:      "N10_env_unclosed_nested_brace_c2",
			input:     `{"broken": unquoted, "err": "env NSC_TOKEN={a: {b: 1}, c: 2, SECRET_N10", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"SECRET_N10"},
		},
		{
			name:      "S25_env_unclosed_json_nonsecret_key",
			input:     `{"broken": unquoted, "err": "env NSC_TOKEN={\"a\": \"SECRET_JSON_NS\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"SECRET_JSON_NS"},
		},
		{
			name:      "S25_env_unclosed_mixed_secret_and_nonsecret",
			input:     `{"broken": unquoted, "err": "env NSC_TOKEN={\"token\": \"S1\", \"b\": \"SECRET_MIX\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"S1", "SECRET_MIX"},
		},
		{
			name:      "S25_env_double_open_brace",
			input:     `{"broken": unquoted, "err": "env NSC_TOKEN={{SECRET_DBL_BRACE", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"SECRET_DBL_BRACE"},
		},
		{
			name:      "S25_cache_password_nested_brace",
			input:     `{"broken": unquoted, "err": "CACHE_PASSWORD={a: {b: 1}, SECRET_CPW", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "CACHE_PASSWORD=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"SECRET_CPW"},
		},
		{
			name:      "v_token_unclosed_brace_no_quotes",
			input:     `{"broken": unquoted, "err": "token={a: 1, SECRET_TOK_BRACE", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "token=[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_TOK_BRACE"},
		},
		{
			name:      "v_password_unclosed_brace_no_quotes",
			input:     `{"broken": unquoted, "err": "password={a: 1, SECRET_PW_BRACE", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "password=[REDACTED PASSWORD]", "next": "keep"}`,
			forbidden: []string{"SECRET_PW_BRACE"},
		},
		{
			name:      "S25_secret_unclosed_brace",
			input:     `{"broken": unquoted, "err": "secret={a: 1, SECRET_SEC_BRACE", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "secret=[REDACTED SECRET]", "next": "keep"}`,
			forbidden: []string{"SECRET_SEC_BRACE"},
		},
		{
			name:      "S25_api_key_unclosed_brace",
			input:     `{"broken": unquoted, "err": "api_key={a: 1, SECRET_AK_BRACE", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "api_key=[REDACTED PRIVATE KEY]", "next": "keep"}`,
			forbidden: []string{"SECRET_AK_BRACE"},
		},
		{
			name:      "S25_cert_unclosed_brace",
			input:     `{"broken": unquoted, "err": "cert={a: 1, SECRET_CERT_BRACE", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "cert=[REDACTED CERTIFICATE]", "next": "keep"}`,
			forbidden: []string{"SECRET_CERT_BRACE"},
		},
		{
			name:      "S25_value_wo_unclosed_brace",
			input:     `{"broken": unquoted, "err": "value_wo={a: 1, SECRET_VWO_BRACE", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "value_wo=[REDACTED SECRET]", "next": "keep"}`,
			forbidden: []string{"SECRET_VWO_BRACE"},
		},
		{
			name:      "S25_token_nested_brace",
			input:     `{"broken": unquoted, "err": "token={a: {b: 1}, SECRET_TOK_NEST", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "token=[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_TOK_NEST"},
		},
		{
			name:      "S25_token_unclosed_brace_with_quote",
			input:     `{"broken": unquoted, "err": "token={a: 1, \"SECRET_TOK_Q\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "token=[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_TOK_Q"},
		},
		{
			name:      "S25_token_closed_brace_no_quotes",
			input:     `{"broken": unquoted, "err": "token={a: 1, SECRET_TOK_CLOSED} tail", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "token=[REDACTED TOKEN] tail", "next": "keep"}`,
			forbidden: []string{"SECRET_TOK_CLOSED"},
		},
		{
			name:      "S25_token_closed_json_brace",
			input:     `{"broken": unquoted, "err": "token={\"a\": \"SECRET_TOK_JSON\"} tail", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "token=[REDACTED TOKEN] tail", "next": "keep"}`,
			forbidden: []string{"SECRET_TOK_JSON"},
		},
		{
			name:      "S25_token_unclosed_brace_2L",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"token={a: 1, SECRET_TOK_2L\", \"next\": \"keep\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"token=[REDACTED TOKEN]\", \"next\": \"keep\"}"}`,
			forbidden: []string{"SECRET_TOK_2L"},
			isJSON:    true,
		},
		{
			name:      "S25_password_unclosed_brace_1L_sq",
			input:     `{'broken': unquoted, 'err': 'password={a: 1, SECRET_PW_SQ', 'next': 'keep'}`,
			wantExact: `{'broken': unquoted, 'err': 'password=[REDACTED PASSWORD]', 'next': 'keep'}`,
			forbidden: []string{"SECRET_PW_SQ"},
		},
		{
			name:      "S25_token_spec_unclosed_brace_secret",
			input:     `{"broken": unquoted, "err": "token_spec={a: 1, SECRET_TS_BRACE", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "token_spec=[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_TS_BRACE"},
		},
		{
			name:      "Pres25_env_empty_brace_W5",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"NSC_TOKEN={\", \"other\": \"keep}\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"NSC_TOKEN={\", \"other\": \"keep}\"}"}`,
			isJSON:    true,
		},
		{
			name:      "Pres25_env_empty_brace_sq_F3",
			input:     `{"broken": unquoted, "err": "{broken_inner, 'a': 'x NSC_TOKEN={'} text", "other": "a'b", "y": "}"}`,
			wantExact: `{"broken": unquoted, "err": "{broken_inner, 'a': 'x NSC_TOKEN={'} text", "other": "a'b", "y": "}"}`,
		},
		{
			name:      "Pres25_env_token_key_dict_CAVEAT",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"NSC_TOKEN={\\\"token\\\": \\\"SECRET_IN_ENV_OBJ\\\"\", \"value\": \"keep\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"NSC_TOKEN={\\\"token\\\": \\\"[REDACTED TOKEN]\\\"\", \"value\": \"keep\"}"}`,
			forbidden: []string{"SECRET_IN_ENV_OBJ"},
			isJSON:    true,
		},
		{
			name:      "Pres25_env_spec_file_unclosed_247",
			input:     "NSC_TOKEN_SPEC={\"file\":\"/run/secrets/unclosed\",\"token\":\"" + "nsrt_" + "fallback_tok_123\"\nsafe=1",
			wantExact: "NSC_TOKEN_SPEC={\"file\":\"/run/secrets/unclosed\",\"token\":\"[REDACTED TOKEN]\"\nsafe=1",
			forbidden: []string{"nsrt_" + "fallback_tok_123"},
		},
		{
			name:      "Pres25_token_empty_brace",
			input:     `{"broken": unquoted, "empty": "token={", "err": "x", "y": "}"}`,
			wantExact: `{"broken": unquoted, "empty": "token={", "err": "x", "y": "}"}`,
		},
		{
			name:      "Pres25_token_spec_2L_fallback_4404",
			input:     `{"broken": unquoted, "outer": "{\"err\": \"say \\\" token_spec: {\\\"k\\\": \\\"v\\\"\", \"other\": \"a\\\"b\", \"y\": \"}\"}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"err\": \"say \\\" token_spec: {\\\"k\\\": \\\"v\\\"\", \"other\": \"a\\\"b\", \"y\": \"}\"}"}`,
		},
		{
			name:      "Pres25_token_spec_sq_fallback_4399",
			input:     `{"broken": unquoted, "err": "say ' token_spec: {'foo' text", "other": "a'b", "y": "}"}`,
			wantExact: `{"broken": unquoted, "err": "say ' token_spec: {'foo' text", "other": "a'b", "y": "}"}`,
		},

		// 4. ce5506c2 F4 + 652445ea F5 (redactAuthArrays mixed & top-level closed unquoted)
		{
			name:      "v_auth_array_mixed_unclosed",
			input:     `{"broken": unquoted, "err": "authorization: [\"a\", SECRET_AUTH_MIXED", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "authorization: [\"[REDACTED TOKEN]\", [REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_AUTH_MIXED"},
		},
		{
			name:      "v_auth_array_mixed_closed",
			input:     `{"broken": unquoted, "err": "authorization: [\"a\", SECRET_AUTH_CLOSED]", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "authorization: [\"[REDACTED TOKEN]\", [REDACTED TOKEN]]", "next": "keep"}`,
			forbidden: []string{"SECRET_AUTH_CLOSED"},
		},
		{
			name:      "N3_auth_array_closed_unquoted_top",
			input:     `authorization: [abc, SECRET_N3]`,
			wantExact: `authorization: [[REDACTED TOKEN]]`,
			forbidden: []string{"SECRET_N3"},
		},
		{
			name:      "S25_auth_array_unquoted_before_quoted",
			input:     `authorization: [SECRET_UNQ, "a"]`,
			wantExact: `authorization: [[REDACTED TOKEN], "[REDACTED TOKEN]"]`,
			forbidden: []string{"SECRET_UNQ"},
		},
		{
			name:      "S25_auth_array_multi_quoted_and_unquoted",
			input:     `authorization: ["a", SECRET_1, "b", SECRET_2]`,
			wantExact: `authorization: ["[REDACTED TOKEN]", [REDACTED TOKEN], "[REDACTED TOKEN]", [REDACTED TOKEN]]`,
			forbidden: []string{"SECRET_1", "SECRET_2"},
		},
		{
			name:      "S25_auth_array_quoted_then_bearer_unquoted",
			input:     `authorization: ["a", Bearer SECRET_B]`,
			wantExact: `authorization: ["[REDACTED TOKEN]", Bearer [REDACTED TOKEN]]`,
			forbidden: []string{"SECRET_B"},
		},
		{
			name:      "S25_auth_array_obj_and_unquoted",
			input:     `authorization: [{"k": "SECRET_OBJ"}, SECRET_UNQ]`,
			wantExact: `authorization: [{"k": "[REDACTED TOKEN]"}, [REDACTED TOKEN]]`,
			forbidden: []string{"SECRET_OBJ", "SECRET_UNQ"},
		},
		{
			name:      "S25_auth_array_mixed_2L",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"authorization: [\\\"a\\\", SECRET_2L]\", \"next\": \"keep\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"authorization: [\\\"[REDACTED TOKEN]\\\", [REDACTED TOKEN]]\", \"next\": \"keep\"}"}`,
			forbidden: []string{"SECRET_2L"},
			isJSON:    true,
		},
		{
			name:      "Pres25_auth_array_quoted_redacted_idempotent",
			input:     `authorization: ["[REDACTED TOKEN]"]`,
			wantExact: `authorization: ["[REDACTED TOKEN]"]`,
		},
		{
			name:      "Pres25_auth_array_bearer_redacted_idempotent",
			input:     `authorization: [Bearer [REDACTED TOKEN]]`,
			wantExact: `authorization: [Bearer [REDACTED TOKEN]]`,
		},
		{
			name:      "Pres25_auth_array_empty",
			input:     `authorization: []`,
			wantExact: `authorization: []`,
		},
		{
			name:      "Pres25_auth_array_unclosed_empty",
			input:     `authorization: [`,
			wantExact: `authorization: [`,
		},
		{
			name:      "Pres25_auth_array_placeholder_top",
			input:     `authorization: [REDACTED TOKEN]`,
			wantExact: `authorization: [REDACTED TOKEN]`,
		},
		{
			name:      "Pres25_auth_array_placeholder_in_span",
			input:     `{"err": "authorization: [REDACTED TOKEN]"}`,
			wantExact: `{"err": "authorization: [REDACTED TOKEN]"}`,
			isJSON:    true,
		},
		{
			name:      "Pres25_auth_array_bearer_quoted_placeholder",
			input:     `authorization: [Bearer '[REDACTED TOKEN]']`,
			wantExact: `authorization: [Bearer [REDACTED TOKEN]]`,
		},

		// 5. ce5506c2 F5 + 652445ea F1 (validateLogfmtTail bare JSON {...} / [...])
		{
			name:      "i_bare_json_obj_password_list",
			input:     `{"broken": unquoted, "err": "unclosed, token=\"x\" {\"password\": [1, \"SECRET_PW_ARR\"]}", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_PW_ARR"},
		},
		{
			name:      "i_bare_json_obj_api_key_dict",
			input:     `{"broken": unquoted, "err": "unclosed, token=\"x\" {\"api_key\": {\"k\": \"SECRET_AK_DICT\"}}", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_AK_DICT"},
		},
		{
			name:      "i_bare_json_obj_auth_nested_obj",
			input:     `{"broken": unquoted, "err": "unclosed, token=\"x\" {\"authorization\": [{\"k\": \"SECRET_AUTH_NEST\"}]}", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_AUTH_NEST"},
		},
		{
			name:      "i_bare_json_arr_secret",
			input:     `{"broken": unquoted, "err": "unclosed, token=\"x\" [1, \"SECRET_ARR\"]", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_ARR"},
		},
		{
			name:      "J1_bare_json_obj_secret",
			input:     `{"broken": unquoted, "err": "unclosed, token=\"x\" {\"k\": \"SECRET_J1\"}", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_J1"},
		},
		{
			name:      "J2_bare_json_arr_secret",
			input:     `{"broken": unquoted, "err": "unclosed, token=\"x\" [1, \"SECRET_J2\"]", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_J2"},
		},
		{
			name:      "J3_bare_json_obj_a1_b_secret",
			input:     `{"broken": unquoted, "err": "unclosed, token=\"x\" {\"a\": \"1\", \"b\": \"SECRET_J3\"}", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_J3"},
		},
		{
			name:      "J4_bare_json_obj_token_and_b_secret",
			input:     `{"broken": unquoted, "err": "unclosed, token=\"x\" {\"token\": \"SECRET_J4A\", \"b\": \"SECRET_J4B\"}", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_J4A", "SECRET_J4B"},
		},
		{
			name:      "J5_top_level_bare_json_obj_secret",
			input:     `token="x" {"k": "SECRET_J5"}`,
			wantExact: `token="[REDACTED TOKEN]`,
			forbidden: []string{"SECRET_J5"},
		},
		{
			name:      "J6_top_level_bare_json_arr_secret",
			input:     `token="x" [1, "SECRET_J6"]`,
			wantExact: `token="[REDACTED TOKEN]`,
			forbidden: []string{"SECRET_J6"},
		},
		{
			name:      "J7_env_bare_json_obj_secret",
			input:     `{"broken": unquoted, "err": "unclosed, env NSC_TOKEN=\"x\" {\"k\": \"SECRET_J7\"}", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"SECRET_J7"},
		},
		{
			name:      "J8_2L_bare_json_obj_secret",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"unclosed, token=\\\"x\\\" {\\\"k\\\": \\\"SECRET_J8\\\"}\", \"next\": \"keep\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"unclosed, token=\\\"[REDACTED TOKEN]\", \"next\": \"keep\"}"}`,
			forbidden: []string{"SECRET_J8"},
			isJSON:    true,
		},
		{
			name:      "S25_logfmt_comma_bare_json_obj",
			input:     `{"broken": unquoted, "err": "unclosed, token=\"x\", {\"k\": \"SECRET_COMMA_J\"}", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_COMMA_J"},
		},
		{
			name:      "S25_logfmt_comma_bare_json_arr",
			input:     `{"broken": unquoted, "err": "unclosed, token=\"x\", [1, \"SECRET_COMMA_A\"]", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_COMMA_A"},
		},
		{
			name:      "Pres25_logfmt_before_tenant_id_json",
			input:     `NSC_OIDC_TOKEN=raw NSC_OIDC_TOKEN="q" {"tenant_id":"t_12345"}`,
			wantExact: `NSC_OIDC_TOKEN=[REDACTED] NSC_OIDC_TOKEN=[REDACTED] {"tenant_id":"t_12345"}`,
			forbidden: []string{"raw"},
		},
		{
			name:      "Pres25_logfmt_before_otel_settings_json",
			input:     `value_wo="v1" new_value="v2" {"open_telemetry_settings":{"headers":[{"name":"Authorization","value":"s1"},{"name":"X-Api","value_from":{"static":"s2"}}]}}`,
			wantExact: `value_wo="[REDACTED SECRET]" new_value="[REDACTED SECRET]" {"open_telemetry_settings":{"headers":[{"name":"Authorization","value":"[REDACTED SECRET]"},{"name":"X-Api","value_from":{"static":"[REDACTED SECRET]"}}]}}`,
			forbidden: []string{"v1", "v2", "s1", "s2"},
		},

		// 6. 652445ea F3 + Explorer 2 Patch 3 (shouldSkipInnerClose openCtxOther & validateAfterOutermostContainer)
		{
			name:      "K1G_headers_top_unbraced_unclosed_comma_b",
			input:     `headers: [prefix "value": "unclosed", "b": "SECRET_K1G"`,
			wantExact: `headers: [prefix "value": "[REDACTED SECRET]"`,
			forbidden: []string{"SECRET_K1G"},
		},
		{
			name:      "S25_headers_top_unbraced_unclosed_comma_secret_obj",
			input:     `headers: [prefix "value": "unclosed", {"k": "SECRET_K1G_OBJ"}`,
			wantExact: `headers: [prefix "value": "[REDACTED SECRET]"}`,
			forbidden: []string{"SECRET_K1G_OBJ"},
		},
		{
			name:      "S25_headers_sibling_from_endpoint_foo",
			input:     `headers: [{value: "unclosed"} from_endpoint: {foo: "SECRET_EP_FOO"}`,
			wantExact: `headers: [{value: "[REDACTED SECRET]`,
			forbidden: []string{"SECRET_EP_FOO"},
		},
		{
			name:      "S25_inject_sibling_from_endpoint_foo",
			input:     `inject: {value: "unclosed" from_endpoint: {foo: "SECRET_INJ_FOO"}}`,
			wantExact: `inject: {value: "[REDACTED SECRET]"}}`,
			forbidden: []string{"SECRET_INJ_FOO"},
		},
		{
			name:      "S25_inject_sibling_headers_foo",
			input:     `inject: {headers: {value: "unclosed"} headers: {foo: "SECRET_HDR_FOO"}`,
			wantExact: `inject: {headers: {value: "[REDACTED SECRET]`,
			forbidden: []string{"SECRET_HDR_FOO"},
		},
		{
			name:      "S25_headers_comma_unknown_k_unclosed",
			input:     `headers: [{"value": "unclosed"}, {"k": "SECRET_HDR_K"`,
			wantExact: `headers: [{"value": "[REDACTED SECRET]"`,
			forbidden: []string{"SECRET_HDR_K"},
		},
		{
			name:      "S25_headers_comma_unknown_k_closed_in_err",
			input:     `{"broken": unquoted, "err": "headers: [{\"value\": \"unclosed\"}, {\"k\": \"SECRET_HDR_KC\"}", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "headers: [{\"value\": \"[REDACTED SECRET]", "next": "keep"}`,
			forbidden: []string{"SECRET_HDR_KC"},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := redact.Secrets(tc.input)
			for _, f := range tc.forbidden {
				if strings.Contains(got, f) {
					t.Fatalf("SECURITY LEAK: %q survived redact.Secrets:\n%s", f, got)
				}
			}
			for _, req := range tc.required {
				if !strings.Contains(got, req) {
					t.Fatalf("expected %q in redacted output:\n%s", req, got)
				}
			}
			if tc.wantExact != "" && got != tc.wantExact {
				t.Fatalf("exact output mismatch:\ngot:  %q\nwant: %q", got, tc.wantExact)
			}
			if tc.isJSON {
				if !json.Valid([]byte(got)) {
					t.Fatalf("Secrets produced invalid outer JSON: %s", got)
				}
				if tc.innerKey != "" {
					var m map[string]string
					if err := json.Unmarshal([]byte(got), &m); err != nil {
						t.Fatalf("outer unmarshal failed: %v", err)
					}
					if !json.Valid([]byte(m[tc.innerKey])) {
						t.Fatalf("Secrets produced invalid inner JSON (%s): %s", tc.innerKey, m[tc.innerKey])
					}
				}
			}
			if second := redact.Secrets(got); second != got {
				t.Fatalf("Secrets is not 2-pass idempotent:\nfirst:  %q\nsecond: %q", got, second)
			}
		})
	}
}

func TestSecrets_Iter25_LinearScaling(t *testing.T) {
	type scalingCase struct {
		name  string
		build func(n int) string
		check func(t *testing.T, out, in string)
	}

	batches := [][]scalingCase{
		{
			{
				name: "env_unclosed_nested_brace_repeated",
				build: func(n int) string {
					return strings.Repeat(`{"broken": unquoted, "err": "env NSC_TOKEN={a: {b: 1}, SECRET"},`, n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "SECRET") {
						t.Fatalf("env_unclosed_nested_brace_repeated leaked secret")
					}
				},
			},
			{
				name: "env_unclosed_spec_brace_preserve_repeated",
				build: func(n int) string {
					return strings.Repeat("NSC_TOKEN_SPEC={ ", n)
				},
				check: func(t *testing.T, out, in string) {
					t.Helper()
					if out != in {
						t.Fatalf("env_unclosed_spec_brace_preserve_repeated corrupted input")
					}
				},
			},
			{
				name: "token_unclosed_brace_repeated",
				build: func(n int) string {
					return strings.Repeat(`{"broken": unquoted, "err": "token={a: 1, SECRET"},`, n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "SECRET") {
						t.Fatalf("token_unclosed_brace_repeated leaked secret")
					}
				},
			},
			{
				name: "password_unclosed_brace_repeated",
				build: func(n int) string {
					return strings.Repeat(`{"broken": unquoted, "err": "password={a: 1, SECRET"},`, n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "SECRET") {
						t.Fatalf("password_unclosed_brace_repeated leaked secret")
					}
				},
			},
			{
				name: "auth_array_mixed_unclosed_repeated",
				build: func(n int) string {
					return strings.Repeat(`{"broken": unquoted, "err": "authorization: [\"a\", SECRET"},`, n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "SECRET") {
						t.Fatalf("auth_array_mixed_unclosed_repeated leaked secret")
					}
				},
			},
		},
		{
			{
				name: "auth_array_closed_unquoted_repeated",
				build: func(n int) string {
					return strings.Repeat(`authorization: [abc, SECRET] `, n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "SECRET") {
						t.Fatalf("auth_array_closed_unquoted_repeated leaked secret")
					}
				},
			},
			{
				name: "bare_json_obj_after_logfmt_repeated",
				build: func(n int) string {
					return strings.Repeat(`{"broken": unquoted, "err": "unclosed, token=\"x\" {\"k\": \"SECRET\"}"},`, n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "SECRET") {
						t.Fatalf("bare_json_obj_after_logfmt_repeated leaked secret")
					}
				},
			},
			{
				name: "shallow_3bs_1bs_open_brace_repeated",
				build: func(n int) string {
					return strings.Repeat(`{"broken": unquoted, "err": "{ token=\\\"x\\\" \", \"b\": \"SECRET\""},`, n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "SECRET") {
						t.Fatalf("shallow_3bs_1bs_open_brace_repeated leaked secret")
					}
				},
			},
			{
				name: "logfmt_before_tenant_id_repeated",
				build: func(n int) string {
					return strings.Repeat(`NSC_OIDC_TOKEN="q" {"tenant_id":"t_12345"} `, n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if !strings.Contains(out, `{"tenant_id":"t_12345"}`) {
						t.Fatalf("logfmt_before_tenant_id_repeated lost tenant_id JSON")
					}
				},
			},
			{
				name: "logfmt_before_huge_headers_array_fail",
				build: func(n int) string {
					hdr := `{"name":"Authorization","value":"SECRET_H"}`
					return `token="x" {"open_telemetry_settings":{"headers":[` + strings.Repeat(hdr+",", n) + `{"k":"SECRET_END"}]}}`
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "SECRET_END") {
						t.Fatalf("logfmt_before_huge_headers_array_fail leaked trailing secret")
					}
				},
			},
		},
	}

	n1, n2 := 10000, 20000
	if raceEnabled {
		n1, n2 = 1250, 2500
	}

	for idx, batch := range batches {
		batch := batch
		t.Run(fmt.Sprintf("batch_%d", idx+1), func(t *testing.T) {
			for _, tc := range batch {
				tc := tc
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()
					in1 := tc.build(n1)
					in2 := tc.build(n2)

					s1 := time.Now()
					out1 := redact.Secrets(in1)
					d1 := time.Since(s1)

					s2 := time.Now()
					out2 := redact.Secrets(in2)
					d2 := time.Since(s2)

					if tc.check != nil {
						tc.check(t, out1, in1)
						tc.check(t, out2, in2)
					}

					t.Logf("%s n1=%d (%v, len=%d) n2=%d (%v, len=%d)", tc.name, n1, d1, len(in1), n2, d2, len(in2))
					if d1 > 30*time.Second || d2 > 60*time.Second {
						t.Fatalf("%s: expected linear-time execution, got d1=%v d2=%v", tc.name, d1, d2)
					}
					if d1 > 100*time.Millisecond && d2 > 4*d1 {
						t.Fatalf("%s: expected linear scaling (d2 <= 4*d1), got d1=%v d2=%v", tc.name, d1, d2)
					}
				})
			}
		})
	}
}

func TestSecrets_Iter26_ComprehensiveFixes(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		input     string
		wantExact string
		forbidden []string
		required  []string
		isJSON    bool
		innerKey  string
	}{
		// 1. startsShallowOuterOpenQuote + containerStackEntry inQuotedVal (484795d0 F1 + 4d9efd28 F3)
		{
			name:      "ATK_A1_shallow_brace_key_unquoted_token_comma_secret",
			input:     `{"broken": unquoted, "err": "{\"a\": token=\\\"x\\\" \", \"b\": \"SECRET_A1\"}", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{\"a\": token=\\\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_A1"},
		},
		{
			name:      "ATK_A1_var_two_pairs",
			input:     `{"broken": unquoted, "err": "{\"a\": \"1\", \"b\": token=\\\"x\\\" \", \"c\": \"SECRET_A1V\"}", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{\"a\": \"1\", \"b\": token=\\\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_A1V"},
		},
		{
			name:      "ATK_A1_var_2L",
			input:     `{"broken": unquoted, "outer": "{\"err\": \"{\\\"a\\\": token=\\\\\\\"x\\\\\\\" \\\", \\\"b\\\": \\\"SECRET_A1_2L\\\"}\", \"next\": \"keep\"}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"err\": \"{\\\"a\\\": token=\\\\\\\"[REDACTED TOKEN]\", \"next\": \"keep\"}"}`,
			forbidden: []string{"SECRET_A1_2L"},
		},
		{
			name:      "adv_shallow_dict_prefix_comma_b",
			input:     `{"broken": unquoted, "err": "{ \"a\": 1, token=\\\"x\\\" \", \"b\": \"SECRET_SHALLOW_1\"}", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{ \"a\": 1, token=\\\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_SHALLOW_1"},
		},
		{
			name:      "adv_shallow_dict_prefix_rbrace_comma_obj",
			input:     `{"broken": unquoted, "err": "{ \"a\": 1, token=\\\"x\\\" \"}, {\"k\": \"SECRET_SHALLOW_4\"}", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{ \"a\": 1, token=\\\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_SHALLOW_4"},
		},
		{
			name:      "adv_shallow_7bs_3bs_dict_prefix",
			input:     `{"outer": "{\"broken\": unquoted, \"err\": \"{ \\\"a\\\": 1, token=\\\\\\\"x\\\\\\\" \\\", \\\"b\\\": \\\"SECRET_7BS_A\\\"}\", \"next\": \"keep\"}"}`,
			wantExact: `{"outer": "{\"broken\": unquoted, \"err\": \"{ \\\"a\\\": 1, token=\\\\\\\"[REDACTED TOKEN]\", \"next\": \"keep\"}"}`,
			forbidden: []string{"SECRET_7BS_A"},
			isJSON:    true,
		},
		{
			name:      "S26_shallow_unclosed_prev_then_unquoted_token",
			input:     `{"broken": unquoted, "err": "{\"msg\": \"unclosed\", \"b\": token=\\\"x\\\" \", \"c\": \"SECRET_SIB\"}", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "{\"msg\": \"unclosed\", \"b\": token=\\\"[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_SIB"},
		},
		{
			name:      "S26_shallow_nested_brace_inside_val_then_unquoted_token",
			input:     `{"broken": unquoted, "err": "{\"a\": \"hello { world\", token=\\\"x\\\" \", \"c\": \"SECRET_NESTED_BRACE\"}"}`,
			wantExact: `{"broken": unquoted, "err": "{\"a\": \"hello { world\", token=\\\"[REDACTED TOKEN]"}`,
			forbidden: []string{"SECRET_NESTED_BRACE"},
		},
		{
			name:      "Pres26_P7_colon_2L_esc_dq",
			input:     `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, \"err\": \"env NSC_TOKEN=\\\":0day_secret\\\"\", \"next\": \"keep\"}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, \"err\": \"env NSC_TOKEN=[REDACTED]\", \"next\": \"keep\"}"}`,
			forbidden: []string{"0day_secret"},
		},
		{
			name:      "Pres26_2L_valid_outer_3bs_1bs_json_dict",
			input:     `{"outer": "{\"msg\": \"unclosed, \"err\": \"env NSC_TOKEN=\\\":0day_secret\\\"\", \"next\": \"keep\"}"}`,
			wantExact: `{"outer": "{\"msg\": \"unclosed, \"err\": \"env NSC_TOKEN=[REDACTED]\", \"next\": \"keep\"}"}`,
			forbidden: []string{"0day_secret"},
			isJSON:    true,
		},

		// 2. token_spec / nsc_token_spec unclosed '{' + isSingleRedactedEnvBraceItem (484795d0 F2 + 4d9efd28 F1 + 30c3f2c5 cousins)
		{
			name:      "ATK_B1_token_spec_unclosed_json_q",
			input:     `{"broken": unquoted, "err": "token_spec={\"a\": \"SECRET_B1\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "token_spec=[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_B1"},
		},
		{
			name:      "ATK_B2_token_spec_unclosed_dbl_brace",
			input:     `{"broken": unquoted, "err": "token_spec={{SECRET_B2", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "token_spec=[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_B2"},
		},
		{
			name:      "ATK_B3_token_spec_unclosed_bare_q",
			input:     `{"broken": unquoted, "err": "token_spec={ \"SECRET_B3\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "token_spec=[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_B3"},
		},
		{
			name:      "ATK_B4_token_spec_colon_unclosed_dbl_brace",
			input:     `{"broken": unquoted, "err": "token_spec: {{SECRET_B4", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "token_spec: [REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_B4"},
		},
		{
			name:      "ATK_B5_token_spec_colon_unclosed_json_q",
			input:     `{"broken": unquoted, "err": "token_spec: {\"a\": \"SECRET_B5\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "token_spec: [REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_B5"},
		},
		{
			name:      "ATK_B_top_eq_json_q",
			input:     `token_spec={"a": "SECRET_B_TOP_Q"`,
			wantExact: `token_spec=[REDACTED TOKEN]`,
			forbidden: []string{"SECRET_B_TOP_Q"},
		},
		{
			name:      "ATK_B_top_eq_dbl_brace",
			input:     `token_spec={{SECRET_B_TOP_DBL`,
			wantExact: `token_spec=[REDACTED TOKEN]`,
			forbidden: []string{"SECRET_B_TOP_DBL"},
		},
		{
			name:      "ATK_B_top_colon_dbl_brace",
			input:     `token_spec: {{SECRET_B_TOP_CD`,
			wantExact: `token_spec: [REDACTED TOKEN]`,
			forbidden: []string{"SECRET_B_TOP_CD"},
		},
		{
			name:      "ATK_B_sq_outer",
			input:     `{'broken': unquoted, 'err': 'token_spec={"a": "SECRET_B_SQ"', 'next': 'keep'}`,
			wantExact: `{'broken': unquoted, 'err': 'token_spec=[REDACTED TOKEN]', 'next': 'keep'}`,
			forbidden: []string{"SECRET_B_SQ"},
		},
		{
			name:      "adv_ts_unclosed_1_json_in_err",
			input:     `{"broken": unquoted, "err": "token_spec={\"a\": \"SECRET_TS_1\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "token_spec=[REDACTED TOKEN]", "next": "keep"}`,
			forbidden: []string{"SECRET_TS_1"},
		},
		{
			name:      "adv_ts_unclosed_2_colon_json",
			input:     `token_spec: {"a": "SECRET_TS_2"`,
			wantExact: `token_spec: [REDACTED TOKEN]`,
			forbidden: []string{"SECRET_TS_2"},
		},
		{
			name:      "adv_ts_unclosed_3_dbl_brace",
			input:     `token_spec={{SECRET_TS_3`,
			wantExact: `token_spec=[REDACTED TOKEN]`,
			forbidden: []string{"SECRET_TS_3"},
		},
		{
			name:      "adv_ts_unclosed_4_sq",
			input:     `token_spec: {'SECRET_TS_4'`,
			wantExact: `token_spec: [REDACTED TOKEN]`,
			forbidden: []string{"SECRET_TS_4"},
		},
		{
			name:      "adv_ts_unclosed_5_nsc_ts",
			input:     `nsc_token_spec: {"a": "SECRET_TS_5"`,
			wantExact: `nsc_token_spec: [REDACTED TOKEN]`,
			forbidden: []string{"SECRET_TS_5"},
		},
		{
			name:      "S26_ts_mixed_secret_and_redacted",
			input:     `token_spec: {"a": "SECRET_MIX", "b": "[REDACTED TOKEN]"`,
			wantExact: `token_spec: [REDACTED TOKEN]`,
			forbidden: []string{"SECRET_MIX"},
		},
		{
			name:      "S26_ts_nested_closed_then_unclosed_secret",
			input:     `token_spec: { {"a":"1"} {"b":"SECRET_TS_NEST_MIX"`,
			wantExact: `token_spec: [REDACTED TOKEN]`,
			forbidden: []string{"SECRET_TS_NEST_MIX"},
		},
		{
			name:      "S26_ts_unclosed_trailing_comma",
			input:     `token_spec: {"k":"SECRET_TS_COMMA",`,
			wantExact: `token_spec: [REDACTED TOKEN]`,
			forbidden: []string{"SECRET_TS_COMMA"},
		},
		{
			name:      "S26_ts_2L_valid_outer_json",
			input:     `{"outer":"{\"err\":\"token_spec: {\\\"k\\\": \\\"SECRET_TS_2L\\\"\"}"}`,
			wantExact: `{"outer":"{\"err\":\"token_spec: [REDACTED TOKEN]\"}"}`,
			forbidden: []string{"SECRET_TS_2L"},
			isJSON:    true,
		},
		{
			name:      "S26_nsc_token_spec_single_redacted_item_sq_trailing_secret",
			input:     `NSC_TOKEN_SPEC={ 'SECRET_1 NSC_TOKEN=[REDACTED] SECRET_2'`,
			wantExact: `NSC_TOKEN_SPEC=[REDACTED]`,
			forbidden: []string{"SECRET_1", "SECRET_2"},
		},
		{
			name:      "S26_nsc_token_spec_single_redacted_item_json_trailing_secret",
			input:     `NSC_TOKEN_SPEC={ {"err":"SECRET_1 NSC_TOKEN=[REDACTED] SECRET_2"}`,
			wantExact: `NSC_TOKEN_SPEC=[REDACTED]`,
			forbidden: []string{"SECRET_1", "SECRET_2"},
		},
		{
			name:      "S26_nsc_token_spec_eq_cousins",
			input:     `NSC_TOKEN_SPEC={"a": "SECRET_NSC_A"` + "\n" + `NSC_TOKEN_SPEC={{SECRET_NSC_DBL` + "\n" + `NSC_TOKEN_SPEC={ "SECRET_NSC_Q"` + "\n" + `NSC_TOKEN_SPEC={ 'SECRET_NSC_SQ'` + "\n" + `NSC_TOKEN_SPEC={ {} "SECRET_NSC_EMP"`,
			wantExact: "NSC_TOKEN_SPEC=[REDACTED]\nNSC_TOKEN_SPEC=[REDACTED]\nNSC_TOKEN_SPEC=[REDACTED]\nNSC_TOKEN_SPEC=[REDACTED]\nNSC_TOKEN_SPEC=[REDACTED]",
			forbidden: []string{"SECRET_NSC_A", "SECRET_NSC_DBL", "SECRET_NSC_Q", "SECRET_NSC_SQ", "SECRET_NSC_EMP"},
		},
		{
			name:      "Pres26_iter11_ts_redacted_json_wrap",
			input:     `token_spec: { {} {"err":"{\"token_spec\": {\"file\":\"/run/secrets/leak.json\"}}"}`,
			forbidden: []string{"/run/secrets/leak.json"},
			required:  []string{`{\"token_spec\": \"[REDACTED TOKEN]\"}`},
		},
		{
			name:      "Pres26_iter11_nsc_ts_bare_dq",
			input:     `NSC_TOKEN_SPEC={ {} " NSC_TOKEN_SPEC={"file":"/run/secrets/leak.json"}`,
			wantExact: `NSC_TOKEN_SPEC=[REDACTED]`,
			forbidden: []string{"/run/secrets/leak.json"},
		},
		{
			name:      "Pres26_iter11_nsc_ts_json_wrap_1852",
			input:     `NSC_TOKEN_SPEC={ {} {"err":"NSC_TOKEN_SPEC={\"file\":\"/run/secrets/leak.json\"}"}`,
			wantExact: `NSC_TOKEN_SPEC={ {} {"err":"NSC_TOKEN_SPEC=[REDACTED]"}`,
			forbidden: []string{"/run/secrets/leak.json"},
		},
		{
			name:      "Pres26_iter11_nsc_ts_sq_json_wrap_1864",
			input:     `NSC_TOKEN_SPEC={ {} '{"err":"NSC_TOKEN_SPEC={\"file\":\"/run/secrets/leak.json\"}"}'`,
			wantExact: `NSC_TOKEN_SPEC={ {} '{"err":"NSC_TOKEN_SPEC=[REDACTED]"}'`,
			forbidden: []string{"/run/secrets/leak.json"},
		},
		{
			name:      "Pres26_iter11_nsc_ts_sq_1876",
			input:     `NSC_TOKEN_SPEC={ {} 'NSC_TOKEN_SPEC={"file":"/run/secrets/leak.json"}'`,
			wantExact: `NSC_TOKEN_SPEC={ {} 'NSC_TOKEN_SPEC=[REDACTED]'`,
			forbidden: []string{"/run/secrets/leak.json"},
		},
		{
			name:      "Pres26_F3_fallback_sq",
			input:     `{"broken": unquoted, "err": "say ' token_spec: {'foo' text", "other": "a'b", "y": "}"}`,
			wantExact: `{"broken": unquoted, "err": "say ' token_spec: {'foo' text", "other": "a'b", "y": "}"}`,
		},
		{
			name:      "Pres26_F3_fallback_2L",
			input:     `{"broken": unquoted, "outer": "{\"err\": \"say \\\" token_spec: {\\\"k\\\": \\\"v\\\"\", \"other\": \"a\\\"b\", \"y\": \"}\"}"}`,
			wantExact: `{"broken": unquoted, "outer": "{\"err\": \"say \\\" token_spec: {\\\"k\\\": \\\"v\\\"\", \"other\": \"a\\\"b\", \"y\": \"}\"}"}`,
		},

		// 3. shouldSkipInnerClose openCtx == openCtxOther (4d9efd28 F2)
		{
			name:      "adv_hdr_openCtxOther_labels_brace",
			input:     `headers: [prefix "value": "SECRET_VAL_HDR", "labels": {"k": "ok_label"}}`,
			wantExact: `headers: [prefix "value": "[REDACTED SECRET]", "labels": {"k": "ok_label"}}`,
			forbidden: []string{"SECRET_VAL_HDR"},
		},
		{
			name:      "adv_hdr_openCtxOther_url",
			input:     `headers: [prefix "value": "unclosed", "url": "SECRET_K1_URL"}`,
			wantExact: `headers: [prefix "value": "[REDACTED SECRET]"}`,
			forbidden: []string{"SECRET_K1_URL"},
		},
		{
			name:      "adv_hdr_openCtxOther_name",
			input:     `headers: [prefix "value": "unclosed", "name": "SECRET_K1_NAME"}`,
			wantExact: `headers: [prefix "value": "[REDACTED SECRET]"}`,
			forbidden: []string{"SECRET_K1_NAME"},
		},
		{
			name:      "S26_inject_prefix_openCtxOther_url",
			input:     `inject: {prefix "value": "unclosed", "url": "SECRET_INJ_URL"}`,
			wantExact: `inject: {prefix "value": "[REDACTED SECRET]"}`,
			forbidden: []string{"SECRET_INJ_URL"},
		},
		{
			name:      "Pres26_hdr_braced_with_labels",
			input:     `headers: [{"value": "unclosed", "labels": {"k": "ok"}}]`,
			wantExact: `headers: [{"value": "[REDACTED SECRET]", "labels": {"k": "ok"}}]`,
		},
		{
			name:      "Pres26_hdr_labels_before_value_from_endpoint",
			input:     `headers: [{"labels": {"k": "ok"}, "value": "SECRET_HDR_1", "from_endpoint": {"headers": [{"value": "SECRET_HDR_2"}]}}]`,
			wantExact: `headers: [{"labels": {"k": "ok"}, "value": "[REDACTED SECRET]", "from_endpoint": {"headers": [{"value": "[REDACTED SECRET]"}]}}]`,
			forbidden: []string{"SECRET_HDR_1", "SECRET_HDR_2"},
		},

		// 4. redactAuthArrays top-level unclosed Bearer/Basic + comma (4d9efd28 F4)
		{
			name:      "adv_auth_arr_bearer_comma_top_unclosed",
			input:     `authorization: [Bearer a, SECRET_BEARER_COMMA`,
			wantExact: `authorization: [Bearer [REDACTED TOKEN], [REDACTED TOKEN]`,
			forbidden: []string{"SECRET_BEARER_COMMA"},
		},
		{
			name:      "S26_auth_arr_basic_comma_top_unclosed",
			input:     `authorization: [Basic a, SECRET_BASIC_COMMA`,
			wantExact: `authorization: [Basic [REDACTED SECRET], [REDACTED TOKEN]`,
			forbidden: []string{"SECRET_BASIC_COMMA"},
		},
		{
			name:      "S26_auth_arr_multi_bearer_comma_unclosed",
			input:     `authorization: [Bearer a, Bearer b, SECRET_MULTI`,
			wantExact: `authorization: [Bearer [REDACTED TOKEN], Bearer [REDACTED TOKEN], [REDACTED TOKEN]`,
			forbidden: []string{"SECRET_MULTI"},
		},
		{
			name:      "S26_auth_arr_nested_brk_comma_unclosed",
			input:     `authorization: [Bearer a[0], SECRET_BRK_COMMA`,
			wantExact: `authorization: [Bearer [REDACTED TOKEN], [REDACTED TOKEN]`,
			forbidden: []string{"SECRET_BRK_COMMA"},
		},
		{
			name:      "S26_auth_arr_bearer_quoted_closed",
			input:     `authorization: [Bearer a, "SECRET_Q_CLS"]`,
			wantExact: `authorization: [Bearer [REDACTED TOKEN]]`,
			forbidden: []string{"SECRET_Q_CLS"},
		},
		{
			name:      "S26_auth_arr_bearer_quoted_unclosed",
			input:     `authorization: [Bearer a, "SECRET_Q_UNC`,
			wantExact: `authorization: [Bearer [REDACTED TOKEN], "[REDACTED TOKEN]`,
			forbidden: []string{"SECRET_Q_UNC"},
		},
		{
			name:      "S26_auth_arr_bearer_top_unclosed_no_comma",
			input:     `authorization: [Bearer SECRET_TOP_UNC`,
			wantExact: `authorization: [Bearer [REDACTED TOKEN]`,
			forbidden: []string{"SECRET_TOP_UNC"},
		},
		{
			name:      "S26_auth_arr_bearer_comma_closed",
			input:     `authorization: [Bearer a, SECRET_CLOSED]`,
			wantExact: `authorization: [Bearer [REDACTED TOKEN]]`,
			forbidden: []string{"SECRET_CLOSED"},
		},
		{
			name:      "S26_auth_arr_labels_before_secret_k2",
			input:     `authorization: [{"labels": {"k": "ok"}, "k2": "SECRET_K2"}]`,
			wantExact: `authorization: [{"labels": {"k": "ok"}, "k2": "[REDACTED TOKEN]"}]`,
			forbidden: []string{"SECRET_K2"},
		},
		{
			name:      "Pres26_auth_arr_labels_nested_secret",
			input:     `authorization: [{"labels": {"k": "ok_meta"}}]`,
			wantExact: `authorization: [{"labels": {"k": "ok_meta"}}]`,
		},
		{
			name:      "Pres26_P5_md_tail_valid_after_nested",
			input:     `authorization: [Bearer a[0] authorization: [Bearer SECRET_TAIL]`,
			wantExact: `authorization: [Bearer a[0] authorization: [Bearer [REDACTED TOKEN]]`,
			forbidden: []string{"SECRET_TAIL"},
		},
		{
			name:      "Pres26_auth_arr_placeholder_bearer_sq",
			input:     `authorization: [Bearer '[REDACTED TOKEN]']`,
			wantExact: `authorization: [Bearer [REDACTED TOKEN]]`,
		},
		{
			name:      "Pres26_auth_arr_placeholder_bearer",
			input:     `authorization: [Bearer [REDACTED TOKEN]]`,
			wantExact: `authorization: [Bearer [REDACTED TOKEN]]`,
		},
		{
			name:      "Pres26_auth_arr_placeholder_bare",
			input:     `authorization: [REDACTED TOKEN]`,
			wantExact: `authorization: [REDACTED TOKEN]`,
		},

		// 5. Holistic sweep cases
		{
			name:      "S26_env_nsc_token_unclosed_mixed_secret",
			input:     `{"broken": unquoted, "err": "env NSC_TOKEN={\"token\": \"SECRET_1\", \"other\": \"SECRET_2\"", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "env NSC_TOKEN=[REDACTED]", "next": "keep"}`,
			forbidden: []string{"SECRET_1", "SECRET_2"},
		},
		{
			name:      "S26_bare_json_auth_raw_after_logfmt",
			input:     `{"broken": unquoted, "err": "unclosed, token=\"x\" {\"authorization\": \"RAW_OPAQUE_SECRET\"}", "next": "keep"}`,
			wantExact: `{"broken": unquoted, "err": "unclosed, token=\"[REDACTED TOKEN]\" {\"authorization\": \"[REDACTED TOKEN]\"}", "next": "keep"}`,
			forbidden: []string{"RAW_OPAQUE_SECRET"},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := redact.Secrets(tc.input)
			for _, f := range tc.forbidden {
				if strings.Contains(got, f) {
					t.Fatalf("SECURITY LEAK: %q survived redact.Secrets:\n%s", f, got)
				}
			}
			for _, req := range tc.required {
				if !strings.Contains(got, req) {
					t.Fatalf("expected %q in redacted output:\n%s", req, got)
				}
			}
			if tc.wantExact != "" && got != tc.wantExact {
				t.Fatalf("exact output mismatch:\ngot:  %q\nwant: %q", got, tc.wantExact)
			}
			if tc.isJSON && !json.Valid([]byte(got)) {
				t.Fatalf("Secrets produced invalid JSON: %q", got)
			}
			if second := redact.Secrets(got); second != got {
				t.Fatalf("Secrets is not 2-pass idempotent:\nfirst:  %q\nsecond: %q", got, second)
			}
		})
	}
}

func TestSecrets_Iter26_LinearScaling(t *testing.T) {
	type scalingCase struct {
		name  string
		build func(n int) string
		check func(t *testing.T, out, in string)
	}

	batches := [][]scalingCase{
		{
			{
				name: "shallow_dict_prefix_unquoted_token_repeated",
				build: func(n int) string {
					return strings.Repeat(`{"broken": unquoted, "err": "{ \"a\": 1, token=\\\"x\\\" \", \"b\": \"SECRET\""},`, n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "SECRET") {
						t.Fatalf("shallow_dict_prefix_unquoted_token_repeated leaked secret")
					}
				},
			},
			{
				name: "shallow_2L_valid_quoted_prefix_repeated",
				build: func(n int) string {
					return `{"broken": unquoted, "outer": "{\"msg\": \"unclosed, \"err\": \"` + strings.Repeat(`token=\\\"x\\\" `, n) + `env NSC_TOKEN=\\\":0day\\\"\"}", "next": "keep"}`
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "0day") || !strings.Contains(out, `"next": "keep"`) {
						t.Fatalf("shallow_2L_valid_quoted_prefix_repeated failed")
					}
				},
			},
			{
				name: "shallow_valid_many_pairs_single_dict",
				build: func(n int) string {
					return `{"broken": unquoted, "outer": "{` + strings.Repeat(`\"k\": \"v\", `, n) + `\"err\": \"env NSC_TOKEN=\\\":0day\\\"\"}"}`
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "0day") || !strings.Contains(out, `\"k\": \"v\"`) {
						t.Fatalf("shallow_valid_many_pairs_single_dict failed")
					}
				},
			},
			{
				name: "token_spec_unclosed_json_repeated",
				build: func(n int) string {
					return strings.Repeat(`{"broken": unquoted, "err": "token_spec={\"a\": \"SECRET\""},`, n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "SECRET") {
						t.Fatalf("token_spec_unclosed_json_repeated leaked secret")
					}
				},
			},
			{
				name: "token_spec_unclosed_dbl_brace_repeated",
				build: func(n int) string {
					return strings.Repeat("token_spec: {{SECRET\n", n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "SECRET") {
						t.Fatalf("token_spec_unclosed_dbl_brace_repeated leaked secret")
					}
				},
			},
			{
				name: "token_spec_unclosed_mixed_repeated",
				build: func(n int) string {
					return strings.Repeat(`token_spec: { {"a": "SECRET",`, n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "SECRET") {
						t.Fatalf("token_spec_unclosed_mixed_repeated leaked secret")
					}
				},
			},
		},
		{
			{
				name: "token_spec_unclosed_quoted_repeated",
				build: func(n int) string {
					return strings.Repeat(`token_spec: { "foo" `, n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "foo") {
						t.Fatalf("token_spec_unclosed_quoted_repeated leaked unredacted value")
					}
				},
			},
			{
				name: "token_spec_iter11_redacted_tail_repeated",
				build: func(n int) string {
					return strings.Repeat("token_spec: { {} ", n) + `" token_spec: "[REDACTED TOKEN]"`
				},
				check: func(t *testing.T, out, in string) {
					t.Helper()
					if out != in {
						t.Fatalf("token_spec_iter11_redacted_tail_repeated altered preserved input")
					}
				},
			},
			{
				name: "headers_openCtxOther_url_repeated",
				build: func(n int) string {
					return strings.Repeat("headers: [prefix \"value\": \"unclosed\", \"url\": \"SECRET_K1_URL\"}\n", n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "SECRET_K1_URL") {
						t.Fatalf("headers_openCtxOther_url_repeated leaked secret")
					}
				},
			},
			{
				name: "auth_array_bearer_comma_top_unclosed_repeated",
				build: func(n int) string {
					return strings.Repeat(`{"broken": unquoted, "err": "authorization: [Bearer a, SECRET"},`, n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "SECRET") {
						t.Fatalf("auth_array_bearer_comma_top_unclosed_repeated leaked secret")
					}
				},
			},
			{
				name: "auth_array_bearer_nested_comma_unclosed_repeated",
				build: func(n int) string {
					return strings.Repeat(`{"broken": unquoted, "err": "authorization: [Bearer a[0], SECRET"},`, n)
				},
				check: func(t *testing.T, out, _ string) {
					t.Helper()
					if strings.Contains(out, "SECRET") {
						t.Fatalf("auth_array_bearer_nested_comma_unclosed_repeated leaked secret")
					}
				},
			},
		},
	}

	n1, n2 := 10000, 20000
	if raceEnabled {
		n1, n2 = 1250, 2500
	}

	for idx, batch := range batches {
		batch := batch
		t.Run(fmt.Sprintf("batch_%d", idx+1), func(t *testing.T) {
			for _, tc := range batch {
				tc := tc
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()
					in1 := tc.build(n1)
					in2 := tc.build(n2)

					s1 := time.Now()
					out1 := redact.Secrets(in1)
					d1 := time.Since(s1)

					s2 := time.Now()
					out2 := redact.Secrets(in2)
					d2 := time.Since(s2)

					if tc.check != nil {
						tc.check(t, out1, in1)
						tc.check(t, out2, in2)
					}

					t.Logf("%s n1=%d (%v, len=%d) n2=%d (%v, len=%d)", tc.name, n1, d1, len(in1), n2, d2, len(in2))
					if d1 > 30*time.Second || d2 > 60*time.Second {
						t.Fatalf("%s: expected linear-time execution, got d1=%v d2=%v", tc.name, d1, d2)
					}
					if d1 > 100*time.Millisecond && d2 > 4*d1 {
						t.Fatalf("%s: expected linear scaling (d2 <= 4*d1), got d1=%v d2=%v", tc.name, d1, d2)
					}
				})
			}
		})
	}
}
