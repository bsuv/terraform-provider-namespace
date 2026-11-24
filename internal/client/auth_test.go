package client_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	iamv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/iam/v1beta"
	"github.com/bsuv/terraform-provider-namespace/internal/client"
	"github.com/bsuv/terraform-provider-namespace/internal/testutil"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func createTestJWT(claims map[string]interface{}) string {
	header := `{"alg":"none","typ":"JWT"}`
	headerB64 := base64.RawURLEncoding.EncodeToString([]byte(header))
	claimsBytes, _ := json.Marshal(claims)
	claimsB64 := base64.RawURLEncoding.EncodeToString(claimsBytes)
	sigB64 := base64.RawURLEncoding.EncodeToString([]byte("sig"))
	return fmt.Sprintf("%s.%s.%s", headerB64, claimsB64, sigB64)
}

func clearAuthEnv(t *testing.T) {
	t.Helper()
	t.Setenv("NSC_TOKEN", "")
	t.Setenv("NSC_TOKEN_FILE", "")
	t.Setenv("NSC_OIDC_TOKEN", "")
	t.Setenv("NSC_TENANT_ID", "")
}

func TestResolveTokenSource(t *testing.T) {
	ctx := context.Background()

	t.Run("Provider Config Token takes precedence", func(t *testing.T) {
		clearAuthEnv(t)
		t.Setenv("NSC_TOKEN", "env-token")
		t.Setenv("NSC_TOKEN_FILE", "/nonexistent")
		cfg := client.AuthConfig{Token: "explicit-token"}
		ts, err := client.ResolveTokenSource(ctx, cfg)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		tok, err := ts.IssueToken(ctx, 0, false)
		if err != nil {
			t.Fatalf("unexpected IssueToken error: %v", err)
		}
		if tok != "explicit-token" {
			t.Fatalf("expected explicit-token, got %q", tok)
		}
	})

	t.Run("Provider Config TokenFile takes precedence over env vars", func(t *testing.T) {
		tmpDir := t.TempDir()
		tokenFile := filepath.Join(tmpDir, "token.json")
		_ = os.WriteFile(tokenFile, []byte(`{"bearer_token": "file-token-123"}`), 0600)

		clearAuthEnv(t)
		t.Setenv("NSC_TOKEN", "env-token")
		cfg := client.AuthConfig{TokenFile: tokenFile}
		ts, err := client.ResolveTokenSource(ctx, cfg)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		tok, err := ts.IssueToken(ctx, 0, false)
		if err != nil {
			t.Fatalf("unexpected IssueToken error: %v", err)
		}
		if tok != "file-token-123" {
			t.Fatalf("expected file-token-123, got %q", tok)
		}
	})

	t.Run("NSC_TOKEN env var takes precedence over NSC_TOKEN_FILE", func(t *testing.T) {
		clearAuthEnv(t)
		t.Setenv("NSC_TOKEN", "env-token-456")
		t.Setenv("NSC_TOKEN_FILE", "/nonexistent")
		cfg := client.AuthConfig{}
		ts, err := client.ResolveTokenSource(ctx, cfg)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		tok, err := ts.IssueToken(ctx, 0, false)
		if err != nil {
			t.Fatalf("unexpected IssueToken error: %v", err)
		}
		if tok != "env-token-456" {
			t.Fatalf("expected env-token-456, got %q", tok)
		}
	})

	t.Run("NSC_TOKEN_FILE env var is loaded", func(t *testing.T) {
		tmpDir := t.TempDir()
		tokenFile := filepath.Join(tmpDir, "env_token.json")
		_ = os.WriteFile(tokenFile, []byte(`{"bearer_token": "bearer-token-789"}`), 0600)

		clearAuthEnv(t)
		t.Setenv("NSC_TOKEN_FILE", tokenFile)
		cfg := client.AuthConfig{}
		ts, err := client.ResolveTokenSource(ctx, cfg)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		tok, err := ts.IssueToken(ctx, 0, false)
		if err != nil {
			t.Fatalf("unexpected IssueToken error: %v", err)
		}
		if tok != "bearer-token-789" {
			t.Fatalf("expected bearer-token-789, got %q", tok)
		}
	})

	t.Run("Empty or malformed token file errors cleanly", func(t *testing.T) {
		tmpDir := t.TempDir()
		emptyFile := filepath.Join(tmpDir, "empty.json")
		_ = os.WriteFile(emptyFile, []byte(""), 0600)

		cfg := client.AuthConfig{TokenFile: emptyFile}
		_, err := client.ResolveTokenSource(ctx, cfg)
		if err == nil || !strings.Contains(err.Error(), "is empty") {
			t.Fatalf("expected empty file error, got: %v", err)
		}

		malformedFile := filepath.Join(tmpDir, "malformed.json")
		_ = os.WriteFile(malformedFile, []byte("not-json"), 0600)

		cfg2 := client.AuthConfig{TokenFile: malformedFile}
		_, err = client.ResolveTokenSource(ctx, cfg2)
		if err == nil || !strings.Contains(err.Error(), "contains malformed JSON") {
			t.Fatalf("expected malformed JSON error, got: %v", err)
		}
	})

	t.Run("Malformed default credential fails eagerly without falling through", func(t *testing.T) {
		if _, err := os.Stat("/var/run/nsc/token.json"); err == nil {
			t.Skip("cannot isolate the provider-local user credential while a workload credential is mounted")
		}

		t.Setenv("NSC_TOKEN", "")
		t.Setenv("NSC_TOKEN_FILE", "")
		t.Setenv("NSC_OIDC_TOKEN", "")
		t.Setenv("NSC_TENANT_ID", "")
		configRoot := t.TempDir()
		t.Setenv("HOME", configRoot)
		t.Setenv("XDG_CONFIG_HOME", configRoot)

		userConfigDir, err := os.UserConfigDir()
		if err != nil {
			t.Fatalf("failed to resolve isolated user config directory: %v", err)
		}
		credentialDir := filepath.Join(userConfigDir, "ns")
		if err := os.MkdirAll(credentialDir, 0700); err != nil {
			t.Fatalf("failed to create isolated credential directory: %v", err)
		}
		credentialPath := filepath.Join(credentialDir, "token.json")
		if err := os.WriteFile(credentialPath, []byte("not-json"), 0600); err != nil {
			t.Fatalf("failed to write malformed default credential: %v", err)
		}

		_, err = client.ResolveTokenSource(ctx, client.AuthConfig{})
		if err == nil {
			t.Fatal("expected malformed default credential to fail during token-source resolution")
		}
		if !strings.Contains(err.Error(), "default user credential") || !strings.Contains(err.Error(), "malformed JSON") {
			t.Fatalf("expected an actionable malformed default credential error, got: %v", err)
		}
	})
}

func TestResolveTenantFromToken(t *testing.T) {
	t.Run("Valid JWT claims decoding", func(t *testing.T) {
		testCases := []struct {
			name           string
			claims         map[string]interface{}
			expectedTenant string
		}{
			{
				name:           "https://namespace.so/claims/tenant custom claim",
				claims:         map[string]interface{}{"https://namespace.so/claims/tenant": "test-tenant-1"},
				expectedTenant: "test-tenant-1",
			},
			{
				name:           "tenant_id standard claim",
				claims:         map[string]interface{}{"tenant_id": "test-tenant-2"},
				expectedTenant: "test-tenant-2",
			},
			{
				name:           "tid claim",
				claims:         map[string]interface{}{"tid": "test-tenant-3"},
				expectedTenant: "test-tenant-3",
			},
			{
				name:           "tenant string claim",
				claims:         map[string]interface{}{"tenant": "test-tenant-4"},
				expectedTenant: "test-tenant-4",
			},
			{
				name:           "tenant object with id",
				claims:         map[string]interface{}{"tenant": map[string]interface{}{"id": "test-tenant-5"}},
				expectedTenant: "test-tenant-5",
			},
			{
				name:           "tenant object with name",
				claims:         map[string]interface{}{"tenant": map[string]interface{}{"name": "test-tenant-6"}},
				expectedTenant: "test-tenant-6",
			},
			{
				name:           "sub claim with tenant: prefix",
				claims:         map[string]interface{}{"sub": "tenant:test-tenant-7"},
				expectedTenant: "test-tenant-7",
			},
			{
				name:           "sub claim with t_ prefix",
				claims:         map[string]interface{}{"sub": "t_test-tenant-8"},
				expectedTenant: "t_test-tenant-8",
			},
			{
				name:           "sub claim without prefix",
				claims:         map[string]interface{}{"sub": "test-tenant-9"},
				expectedTenant: "test-tenant-9",
			},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				jwt := createTestJWT(tc.claims)
				resolved, err := client.ResolveTenantFromToken(jwt)
				if err != nil {
					t.Fatalf("unexpected error resolving tenant: %v", err)
				}
				if resolved != tc.expectedTenant {
					t.Fatalf("expected tenant %q, got %q", tc.expectedTenant, resolved)
				}
			})
		}
	})

	t.Run("Valid Namespace tenant tokens (nsct_...)", func(t *testing.T) {
		testCases := []struct {
			name           string
			token          string
			expectedTenant string
		}{
			{
				name:           "nsct_ with valid JWT",
				token:          "nsct_" + createTestJWT(map[string]interface{}{"tenant_id": "my-org"}),
				expectedTenant: "my-org",
			},
			{
				name:           "st_ with valid JWT",
				token:          "st_" + createTestJWT(map[string]interface{}{"tenant_id": "isolated-tenant"}),
				expectedTenant: "isolated-tenant",
			},
			{
				name:           "nscw_ with valid JWT",
				token:          "nscw_" + createTestJWT(map[string]interface{}{"tenant_id": "tenant1"}),
				expectedTenant: "tenant1",
			},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				resolved, err := client.ResolveTenantFromToken(tc.token)
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if resolved != tc.expectedTenant {
					t.Fatalf("expected %q, got %q", tc.expectedTenant, resolved)
				}
			})
		}
	})

	t.Run("Token files resolution", func(t *testing.T) {
		tmpDir := t.TempDir()

		// Bearer token file
		bearerFile := filepath.Join(tmpDir, "bearer.json")
		jwt := createTestJWT(map[string]interface{}{"tenant_id": "file-tenant"})
		_ = os.WriteFile(bearerFile, []byte(fmt.Sprintf(`{"bearer_token": %q}`, jwt)), 0600)

		resolved, err := client.ResolveTenantFromToken(bearerFile)
		if err != nil || resolved != "file-tenant" {
			t.Fatalf("expected file-tenant from bearer file, got %q, err: %v", resolved, err)
		}

		// Session token file with nsct_ token
		sessionFile := filepath.Join(tmpDir, "session.json")
		_ = os.WriteFile(sessionFile, []byte(fmt.Sprintf(`{"session_token": "nsct_%s"}`, createTestJWT(map[string]interface{}{"tenant_id": "session-tenant"}))), 0600)

		resolved, err = client.ResolveTenantFromToken(sessionFile)
		if err != nil || resolved != "session-tenant" {
			t.Fatalf("expected session-tenant from session file, got %q, err: %v", resolved, err)
		}

		// Raw token file
		rawFile := filepath.Join(tmpDir, "raw.txt")
		_ = os.WriteFile(rawFile, []byte("nsct_"+createTestJWT(map[string]interface{}{"tenant_id": "raw-tenant"})), 0600)

		resolved, err = client.ResolveTenantFromToken(rawFile)
		if err != nil || resolved != "raw-tenant" {
			t.Fatalf("expected raw-tenant from raw file, got %q, err: %v", resolved, err)
		}
	})

	t.Run("Invalid, empty, and opaque tokens fail closed", func(t *testing.T) {
		testCases := []struct {
			name        string
			token       string
			errContains string
		}{
			{
				name:        "Empty string",
				token:       "",
				errContains: "token cannot be empty",
			},
			{
				name:        "Whitespace string",
				token:       "   \t\n  ",
				errContains: "token cannot be empty",
			},
			{
				name:        "Opaque mock token",
				token:       "mock-token",
				errContains: "unsupported or opaque token format",
			},
			{
				name:        "Opaque nsct_ token",
				token:       "nsct_my-org_1234567890abcdef",
				errContains: "unsupported or opaque token format",
			},
			{
				name:        "Opaque st_ token",
				token:       "st_session-token-opaque",
				errContains: "unsupported or opaque token format",
			},
			{
				name:        "Opaque nscw_ token",
				token:       "nscw_workspace-token-opaque",
				errContains: "unsupported or opaque token format",
			},
			{
				name:        "2-part token",
				token:       "part1.part2",
				errContains: "unsupported or opaque token format",
			},
			{
				name:        "Corrupted base64 payload",
				token:       "header.!!!not-base64!!!.sig",
				errContains: "malformed JWT payload",
			},
			{
				name:        "Corrupted JSON payload",
				token:       fmt.Sprintf("header.%s.sig", base64.RawURLEncoding.EncodeToString([]byte("not json"))),
				errContains: "malformed JWT claims JSON",
			},
			{
				name:        "JWT missing tenant claim",
				token:       createTestJWT(map[string]interface{}{"aud": "api", "exp": 123456}),
				errContains: "does not contain a supported tenant identity claim",
			},
			{
				name:        "nsct_ with empty remainder",
				token:       "nsct_",
				errContains: "unsupported or opaque token format",
			},
			{
				name:        "nsct_ with empty identifier before underscore",
				token:       "nsct__suffix",
				errContains: "unsupported or opaque token format",
			},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := client.ResolveTenantFromToken(tc.token)
				if err == nil {
					t.Fatalf("expected error for case %s, got nil", tc.name)
				}
				if !strings.Contains(err.Error(), tc.errContains) {
					t.Fatalf("expected error containing %q, got: %v", tc.errContains, err)
				}
			})
		}
	})
}

func TestVerifyTenantTokenMatch(t *testing.T) {
	const expected = "test-tenant"

	t.Run("Matching JWT passes", func(t *testing.T) {
		jwt := createTestJWT(map[string]interface{}{"tenant_id": expected})
		if err := client.VerifyTenantTokenMatch(jwt, expected); err != nil {
			t.Fatalf("expected matching JWT to pass, got: %v", err)
		}
	})

	t.Run("Matching nsct_ token passes", func(t *testing.T) {
		tok := "nsct_" + createTestJWT(map[string]interface{}{"tenant_id": expected})
		if err := client.VerifyTenantTokenMatch(tok, expected); err != nil {
			t.Fatalf("expected matching nsct_ token to pass, got: %v", err)
		}
	})

	t.Run("Mismatched JWT fails with descriptive error", func(t *testing.T) {
		jwt := createTestJWT(map[string]interface{}{"tenant_id": "other-tenant"})
		err := client.VerifyTenantTokenMatch(jwt, expected)
		if err == nil || !strings.Contains(err.Error(), "does not match NSC_TEST_TENANT") {
			t.Fatalf("expected mismatch error, got: %v", err)
		}
	})

	t.Run("Mismatched nsct_ token fails", func(t *testing.T) {
		tok := "nsct_" + createTestJWT(map[string]interface{}{"tenant_id": "other-tenant"})
		err := client.VerifyTenantTokenMatch(tok, expected)
		if err == nil || !strings.Contains(err.Error(), "does not match NSC_TEST_TENANT") {
			t.Fatalf("expected mismatch error for nsct_, got: %v", err)
		}
	})

	t.Run("Empty expectedTenant returns error", func(t *testing.T) {
		jwt := createTestJWT(map[string]interface{}{"tenant_id": expected})
		err := client.VerifyTenantTokenMatch(jwt, "")
		if err == nil || !strings.Contains(err.Error(), "expected tenant (NSC_TEST_TENANT) cannot be empty") {
			t.Fatalf("expected empty expectedTenant error, got: %v", err)
		}
	})

	t.Run("Empty token returns error", func(t *testing.T) {
		err := client.VerifyTenantTokenMatch("", expected)
		if err == nil || !strings.Contains(err.Error(), "token cannot be empty") {
			t.Fatalf("expected empty token error, got: %v", err)
		}
	})

	t.Run("Opaque token fails closed with unsupported format error", func(t *testing.T) {
		err := client.VerifyTenantTokenMatch("opaque-mock-token", expected)
		if err == nil || !strings.Contains(err.Error(), "unsupported or opaque token format") {
			t.Fatalf("expected opaque token error, got: %v", err)
		}
	})
}

func TestExtractClaims(t *testing.T) {
	t.Run("Valid st_, nsct_, nscw_ JWTs with integer and fractional exp", func(t *testing.T) {
		expSec := int64(1893456000)
		for _, prefix := range []string{"st_", "nsct_", "nscw_"} {
			jwt := createTestJWT(map[string]interface{}{
				"exp":             expSec,
				"tenant_id":       "tenant-123",
				"actor_id":        "actor-456",
				"instance_id":     "inst-789",
				"owner_id":        "owner-abc",
				"primary_region":  "eu",
				"workload_region": "us",
			})
			claims, err := client.ExtractClaims(prefix + jwt)
			if err != nil {
				t.Fatalf("ExtractClaims(%s...) failed: %v", prefix, err)
			}
			if claims.ExpiresAt == nil || claims.ExpiresAt.Unix() != expSec {
				t.Fatalf("expected ExpiresAt unix=%d, got %v", expSec, claims.ExpiresAt)
			}
			if claims.TenantID != "tenant-123" || claims.ActorID != "actor-456" || claims.InstanceID != "inst-789" ||
				claims.OwnerID != "owner-abc" || claims.PrimaryRegion != "eu" || claims.WorkloadRegion != "us" {
				t.Fatalf("unexpected claims parsed: %+v", claims)
			}
		}

		// Fractional exp numeric date
		fracJWT := createTestJWT(map[string]interface{}{
			"exp":       1893456000.5,
			"tenant_id": "frac-tenant",
		})
		claims, err := client.ExtractClaims("nsct_" + fracJWT)
		if err != nil {
			t.Fatalf("ExtractClaims fractional exp failed: %v", err)
		}
		if claims.ExpiresAt == nil || claims.ExpiresAt.Unix() != 1893456000 || claims.ExpiresAt.Nanosecond() == 0 {
			t.Fatalf("expected fractional ExpiresAt, got %v", claims.ExpiresAt)
		}
	})

	t.Run("Missing exp and null exp yield nil ExpiresAt", func(t *testing.T) {
		noExp := "nsct_" + createTestJWT(map[string]interface{}{"tenant_id": "t1"})
		claims, err := client.ExtractClaims(noExp)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if claims.ExpiresAt != nil {
			t.Fatalf("expected nil ExpiresAt when missing, got %v", claims.ExpiresAt)
		}

		nullExp := "nsct_" + createTestJWT(map[string]interface{}{"tenant_id": "t1", "exp": nil})
		claims, err = client.ExtractClaims(nullExp)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if claims.ExpiresAt != nil {
			t.Fatalf("expected nil ExpiresAt when null, got %v", claims.ExpiresAt)
		}
	})

	t.Run("Unsupported prefixes and empty string return ErrNotLoggedIn", func(t *testing.T) {
		bareJWT := createTestJWT(map[string]interface{}{"tenant_id": "t1"})
		unsupported := []string{
			"",
			bareJWT,
			"nsrt_" + bareJWT,
			"nscu_" + bareJWT,
			"tok_" + bareJWT,
		}
		for _, tok := range unsupported {
			_, err := client.ExtractClaims(tok)
			if !errors.Is(err, client.ErrNotLoggedIn) {
				t.Fatalf("expected ErrNotLoggedIn for %q, got %v", tok, err)
			}
		}
	})

	t.Run("Malformed tokens return ErrNotLoggedIn", func(t *testing.T) {
		validHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
		validPay := base64.RawURLEncoding.EncodeToString([]byte(`{"tenant_id":"t"}`))
		badHeader := "!!!" + "." + validPay + ".sig"
		nonJSONHeader := base64.RawURLEncoding.EncodeToString([]byte("not-json")) + "." + validPay + ".sig"
		nullHeader := base64.RawURLEncoding.EncodeToString([]byte("null")) + "." + validPay + ".sig"
		badPayload := validHdr + ".!!!.sig"
		nonJSONPayload := validHdr + "." + base64.RawURLEncoding.EncodeToString([]byte("not-json")) + ".sig"
		nullPayload := validHdr + "." + base64.RawURLEncoding.EncodeToString([]byte("null")) + ".sig"
		arrayPayload := validHdr + "." + base64.RawURLEncoding.EncodeToString([]byte("[]")) + ".sig"
		emptySig := validHdr + "." + validPay + "."
		internalSpace := " " + validHdr + " . " + validPay + " . sig"
		nonNumericExp := createTestJWT(map[string]interface{}{"exp": "not-a-number", "tenant_id": "t"})
		quotedNumericExp := createTestJWT(map[string]interface{}{"exp": "1893456000", "tenant_id": "t"})
		overflowFloatExp := validHdr + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"exp":1e20,"tenant_id":"t"}`)) + ".sig"
		underflowFloatExp := validHdr + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"exp":-1e20,"tenant_id":"t"}`)) + ".sig"
		overflowIntExp := validHdr + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"exp":9223372036854775808,"tenant_id":"t"}`)) + ".sig"

		malformed := []string{
			"st_",
			"st_not-a-jwt",
			"nsct_a.b",
			"nsct_" + badHeader,
			"nsct_" + nonJSONHeader,
			"nsct_" + nullHeader,
			"nsct_" + badPayload,
			"nsct_" + nonJSONPayload,
			"nsct_" + nullPayload,
			"nsct_" + arrayPayload,
			"nsct_" + emptySig,
			"nsct_" + internalSpace,
			"nsct_" + nonNumericExp,
			"nsct_" + quotedNumericExp,
			"nsct_" + overflowFloatExp,
			"nsct_" + underflowFloatExp,
			"nsct_" + overflowIntExp,
		}
		for _, tok := range malformed {
			_, err := client.ExtractClaims(tok)
			if !errors.Is(err, client.ErrNotLoggedIn) {
				t.Fatalf("expected ErrNotLoggedIn for malformed %q, got %v", tok, err)
			}
		}
	})

	t.Run("Int64 boundary exp values succeed cleanly", func(t *testing.T) {
		for _, expVal := range []int64{math.MaxInt64, math.MinInt64} {
			tok := "nsct_" + createTestJWT(map[string]interface{}{"exp": expVal, "tenant_id": "t"})
			claims, err := client.ExtractClaims(tok)
			if err != nil {
				t.Fatalf("ExtractClaims(exp=%d) failed: %v", expVal, err)
			}
			if claims.ExpiresAt == nil || claims.ExpiresAt.Unix() != expVal {
				t.Fatalf("expected ExpiresAt=%d, got %v", expVal, claims.ExpiresAt)
			}
		}
	})

	t.Run("Control characters, non-ASCII spaces, and invalid signature segments return ErrNotLoggedIn", func(t *testing.T) {
		hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
		pay := base64.RawURLEncoding.EncodeToString([]byte(`{"tenant_id":"t"}`))
		badTokens := []string{
			"nsct_" + hdr + "\v." + pay + ".sig",
			"nsct_" + hdr + "." + pay + ".sig\v",
			"nsct_" + hdr + "\f." + pay + ".sig",
			"nsct_" + hdr + "\u00a0." + pay + ".sig",
			"nsct_" + hdr + "\x00." + pay + ".sig",
			"nsct_" + hdr + "\x7f." + pay + ".sig",
			"nsct_" + hdr + "." + pay + ".bad sig!",
			"nsct_" + hdr + "." + pay + ".bad/sig+",
			"nsct_" + hdr + "." + pay + ".==",
		}
		for _, bad := range badTokens {
			if _, err := client.ExtractClaims(bad); !errors.Is(err, client.ErrNotLoggedIn) {
				t.Fatalf("expected ErrNotLoggedIn for %q, got %v", bad, err)
			}
		}

		// Padded base64url segments remain accepted when valid
		paddedHdr := base64.URLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
		paddedPay := base64.URLEncoding.EncodeToString([]byte(`{"tenant_id":"padded-t"}`))
		paddedSig := base64.URLEncoding.EncodeToString([]byte("sig!"))
		claims, err := client.ExtractClaims("nsct_" + paddedHdr + "." + paddedPay + "." + paddedSig)
		if err != nil || claims.TenantID != "padded-t" {
			t.Fatalf("expected padded valid JWT to succeed, got claims=%+v err=%v", claims, err)
		}
	})
}

func TestResolveTokenSource_SessionTokenExchange(t *testing.T) {
	origRTS := client.RequireTransportSecurity
	client.RequireTransportSecurity = false
	t.Cleanup(func() {
		client.RequireTransportSecurity = origRTS
	})

	ctx := context.Background()

	t.Run("Raw st_ token file is validated and exchanged via UserSessionsService", func(t *testing.T) {
		mockIAM := startMockIAMServer(t, "raw-st-file")
		tmpDir := t.TempDir()
		rawSTFile := filepath.Join(tmpDir, "session.tok")
		sessionTok := "st_" + "raw_file_session_token_123456"
		if err := os.WriteFile(rawSTFile, []byte(sessionTok+"\n"), 0600); err != nil {
			t.Fatalf("failed to write raw st_ file: %v", err)
		}

		ts, err := client.ResolveTokenSource(ctx, client.AuthConfig{
			TokenFile:   rawSTFile,
			IAMEndpoint: mockIAM.Endpoint(),
			Creds:       insecure.NewCredentials(),
			DialOptions: []grpc.DialOption{mockIAM.DialOption()},
		})
		if err != nil {
			t.Fatalf("expected raw st_ token file to pass validation, got: %v", err)
		}
		if closer, ok := ts.(interface{ Close() error }); ok {
			t.Cleanup(func() { _ = closer.Close() })
		}

		tok, err := ts.IssueToken(ctx, time.Minute, false)
		if err != nil {
			t.Fatalf("expected raw st_ IssueToken exchange to succeed, got: %v", err)
		}
		if !strings.HasPrefix(tok, "nsct_") {
			t.Fatalf("expected exchanged nsct_ tenant token, got %q", tok)
		}
		if mockIAM.requestCt.Load() != 1 {
			t.Fatalf("expected 1 IAM exchange request, got %d", mockIAM.requestCt.Load())
		}
	})

	t.Run("Invalid st_ literal and malformed JSON still fail validation", func(t *testing.T) {
		tmpDir := t.TempDir()
		bareST := filepath.Join(tmpDir, "bare_st.tok")
		_ = os.WriteFile(bareST, []byte("st_"), 0600)
		if _, err := client.ResolveTokenSource(ctx, client.AuthConfig{TokenFile: bareST}); err == nil || !strings.Contains(err.Error(), "contains malformed JSON") {
			t.Fatalf("expected bare st_ file to fail with malformed JSON error, got: %v", err)
		}

		spacedST := filepath.Join(tmpDir, "spaced_st.tok")
		_ = os.WriteFile(spacedST, []byte("st_foo bar"), 0600)
		if _, err := client.ResolveTokenSource(ctx, client.AuthConfig{TokenFile: spacedST}); err == nil || !strings.Contains(err.Error(), "contains malformed JSON") {
			t.Fatalf("expected spaced st_ file to fail with malformed JSON error, got: %v", err)
		}
	})

	t.Run("Inline st_ via cfg.Token wraps in SessionTokenSource and exchanges", func(t *testing.T) {
		mockIAM := startMockIAMServer(t, "inline-cfg-st")
		sessionTok := "st_" + "inline_cfg_session_token_123456"

		ts, err := client.ResolveTokenSource(ctx, client.AuthConfig{
			Token:       sessionTok,
			IAMEndpoint: mockIAM.Endpoint(),
			Creds:       insecure.NewCredentials(),
			DialOptions: []grpc.DialOption{mockIAM.DialOption()},
		})
		if err != nil {
			t.Fatalf("unexpected ResolveTokenSource error: %v", err)
		}
		sts, ok := ts.(*client.SessionTokenSource)
		if !ok {
			t.Fatalf("expected *client.SessionTokenSource for inline st_ cfg.Token, got %T", ts)
		}
		t.Cleanup(func() { _ = sts.Close() })

		tok, err := ts.IssueToken(ctx, time.Minute, false)
		if err != nil {
			t.Fatalf("expected inline st_ exchange to succeed, got: %v", err)
		}
		if !strings.HasPrefix(tok, "nsct_") || mockIAM.requestCt.Load() != 1 {
			t.Fatalf("expected exchanged nsct_ token with 1 IAM call, got tok=%q calls=%d", tok, mockIAM.requestCt.Load())
		}
	})

	t.Run("Inline st_ via NSC_TOKEN wraps in SessionTokenSource and exchanges", func(t *testing.T) {
		mockIAM := startMockIAMServer(t, "inline-env-st")
		sessionTok := "st_" + "inline_env_session_token_123456"
		clearAuthEnv(t)
		t.Setenv("NSC_TOKEN", sessionTok)

		ts, err := client.ResolveTokenSource(ctx, client.AuthConfig{
			IAMEndpoint: mockIAM.Endpoint(),
			Creds:       insecure.NewCredentials(),
			DialOptions: []grpc.DialOption{mockIAM.DialOption()},
		})
		if err != nil {
			t.Fatalf("unexpected ResolveTokenSource error: %v", err)
		}
		sts, ok := ts.(*client.SessionTokenSource)
		if !ok {
			t.Fatalf("expected *client.SessionTokenSource for inline st_ NSC_TOKEN, got %T", ts)
		}
		t.Cleanup(func() { _ = sts.Close() })

		tok, err := ts.IssueToken(ctx, time.Minute, false)
		if err != nil {
			t.Fatalf("expected env inline st_ exchange to succeed, got: %v", err)
		}
		if !strings.HasPrefix(tok, "nsct_") || mockIAM.requestCt.Load() != 1 {
			t.Fatalf("expected exchanged nsct_ token with 1 IAM call, got tok=%q calls=%d", tok, mockIAM.requestCt.Load())
		}
	})

	t.Run("Inline nsct_ and nsrt_ remain StaticTokenSource", func(t *testing.T) {
		for _, tok := range []string{"nsct_" + "static_bearer_123456", "nsrt_" + "static_revokable_123456"} {
			ts, err := client.ResolveTokenSource(ctx, client.AuthConfig{Token: tok})
			if err != nil {
				t.Fatalf("unexpected error for %q: %v", tok, err)
			}
			if _, ok := ts.(client.StaticTokenSource); !ok {
				t.Fatalf("expected StaticTokenSource for %q, got %T", tok, ts)
			}
		}
	})
}

func TestOIDCTokenSource(t *testing.T) {
	origRTS := client.RequireTransportSecurity
	client.RequireTransportSecurity = false
	t.Cleanup(func() {
		client.RequireTransportSecurity = origRTS
	})

	ctx := context.Background()

	t.Run("Exchanges OIDC token without Authorization header, caches, refreshes via nowFn and force, and clamps duration", func(t *testing.T) {
		srv := testutil.NewMockServer()
		var calls atomic.Int32
		var seenAuthHeaders []string
		var seenDurations []time.Duration
		var seenTenantIDs []string
		var seenOIDCTokens []string

		currentTime := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)

		srv.Token.IssueTenantTokenWithOIDCFunc = func(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
			n := calls.Add(1)
			md, _ := metadata.FromIncomingContext(ctx)
			authVals := md.Get("authorization")
			if len(authVals) > 0 {
				seenAuthHeaders = append(seenAuthHeaders, authVals[0])
			} else {
				seenAuthHeaders = append(seenAuthHeaders, "")
			}
			seenDurations = append(seenDurations, req.GetDuration().AsDuration())
			seenTenantIDs = append(seenTenantIDs, req.GetTenantId())
			seenOIDCTokens = append(seenOIDCTokens, req.GetOidcToken())

			exp := currentTime.Add(req.GetDuration().AsDuration())
			jwt := createTestJWT(map[string]interface{}{
				"tenant_id": req.GetTenantId(),
				"exp":       exp.Unix(),
				"call":      n,
			})
			return &iamv1beta.IssueTenantTokenResponse{
				BearerToken: "nsct_" + jwt,
			}, nil
		}

		srv.Start()
		t.Cleanup(srv.Stop)

		ots := client.NewOIDCTokenSource("eyJ.ci.oidc", "t_prod_123", "https://iam.namespaceapis.com:443", insecure.NewCredentials(), srv.DialOption())
		t.Cleanup(func() { _ = ots.Close() })
		client.SetOIDCNowFunc(ots, func() time.Time { return currentTime })

		// 1. minDuration = 5m -> clamped duration = 10m; first call hits server
		tok1, err := ots.IssueToken(ctx, 5*time.Minute, false)
		if err != nil {
			t.Fatalf("first IssueToken failed: %v", err)
		}
		if calls.Load() != 1 {
			t.Fatalf("expected 1 RPC call, got %d", calls.Load())
		}
		if seenAuthHeaders[0] != "" {
			t.Fatalf("expected zero Authorization header on OIDC exchange, got %q", seenAuthHeaders[0])
		}
		if seenDurations[0] != 10*time.Minute || seenTenantIDs[0] != "t_prod_123" || seenOIDCTokens[0] != "eyJ.ci.oidc" {
			t.Fatalf("unexpected OIDC exchange request: dur=%v tenant=%q oidc=%q", seenDurations[0], seenTenantIDs[0], seenOIDCTokens[0])
		}

		// 2. Advance 4m (< 5m remaining threshold) -> still cached
		currentTime = currentTime.Add(4 * time.Minute)
		tok2, err := ots.IssueToken(ctx, 5*time.Minute, false)
		if err != nil || tok2 != tok1 {
			t.Fatalf("expected cached token, got tok=%q err=%v", tok2, err)
		}
		if calls.Load() != 1 {
			t.Fatalf("expected cache hit (1 RPC call), got %d", calls.Load())
		}

		// 3. Advance 1m (now = +5m, now+5m == expiry -> not Before expiry) -> refreshes
		currentTime = currentTime.Add(1 * time.Minute)
		tok3, err := ots.IssueToken(ctx, 5*time.Minute, false)
		if err != nil || tok3 == tok1 {
			t.Fatalf("expected refreshed token, got tok=%q err=%v", tok3, err)
		}
		if calls.Load() != 2 || seenDurations[1] != 10*time.Minute {
			t.Fatalf("expected 2nd call with 10m duration, got calls=%d dur=%v", calls.Load(), seenDurations[1])
		}

		// 4. Advance near new expiry (12:15:00 - 5s) and request minDuration=10s -> clamped to 1m
		currentTime = currentTime.Add(9*time.Minute + 55*time.Second)
		tok4, err := ots.IssueToken(ctx, 10*time.Second, false)
		if err != nil || tok4 == tok3 {
			t.Fatalf("expected refreshed token for 10s minDuration, got tok=%q err=%v", tok4, err)
		}
		if calls.Load() != 3 || seenDurations[2] != time.Minute {
			t.Fatalf("expected 3rd call with 1m clamped duration, got calls=%d dur=%v", calls.Load(), seenDurations[2])
		}

		// 5. force=true bypasses cache and tests minDuration=45m (clamped to 1h)
		tok5, err := ots.IssueToken(ctx, 45*time.Minute, true)
		if err != nil || tok5 == tok4 {
			t.Fatalf("expected forced refresh token, got tok=%q err=%v", tok5, err)
		}
		if calls.Load() != 4 || seenDurations[3] != time.Hour {
			t.Fatalf("expected 4th call with 1h clamped duration, got calls=%d dur=%v", calls.Load(), seenDurations[3])
		}

		// 6. Close() + subsequent call with minDuration=0 (defaults to 1h) re-dials cleanly
		if err := ots.Close(); err != nil {
			t.Fatalf("Close() failed: %v", err)
		}
		tok6, err := ots.IssueToken(ctx, 0, true)
		if err != nil || tok6 == "" {
			t.Fatalf("expected re-dial after Close() to succeed, got tok=%q err=%v", tok6, err)
		}
		if calls.Load() != 5 || seenDurations[4] != time.Hour {
			t.Fatalf("expected 5th call with 1h default duration, got calls=%d dur=%v", calls.Load(), seenDurations[4])
		}

		// 7. Regression: very large minDuration must not overflow 2*minDuration to negative and clamp to 1m
		if _, err := ots.IssueToken(ctx, time.Duration(math.MaxInt64), true); err != nil {
			t.Fatalf("expected MaxInt64 minDuration to clamp to 1h, got err=%v", err)
		}
		if calls.Load() != 6 || seenDurations[5] != time.Hour {
			t.Fatalf("expected 6th call with 1h clamped duration for MaxInt64, got calls=%d dur=%v", calls.Load(), seenDurations[5])
		}

		// 8. Negative and exact half-hour minDuration also resolve to 1h
		if _, err := ots.IssueToken(ctx, -5*time.Second, true); err != nil {
			t.Fatalf("expected negative minDuration to default to 1h, got err=%v", err)
		}
		if calls.Load() != 7 || seenDurations[6] != time.Hour {
			t.Fatalf("expected 7th call with 1h duration for negative minDuration, got calls=%d dur=%v", calls.Load(), seenDurations[6])
		}
		if _, err := ots.IssueToken(ctx, 30*time.Minute, true); err != nil {
			t.Fatalf("expected 30m minDuration to clamp to 1h, got err=%v", err)
		}
		if calls.Load() != 8 || seenDurations[7] != time.Hour {
			t.Fatalf("expected 8th call with 1h duration for 30m minDuration, got calls=%d dur=%v", calls.Load(), seenDurations[7])
		}
	})

	t.Run("Fallback expiry when returned bearer token lacks exp claim", func(t *testing.T) {
		srv := testutil.NewMockServer()
		var calls atomic.Int32
		srv.Token.IssueTenantTokenWithOIDCFunc = func(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
			calls.Add(1)
			return &iamv1beta.IssueTenantTokenResponse{
				BearerToken: "nsct_opaque_token_without_jwt_exp",
			}, nil
		}
		srv.Start()
		t.Cleanup(srv.Stop)

		now := time.Date(2026, 11, 21, 14, 0, 0, 0, time.UTC)
		ots := client.NewOIDCTokenSource("eyJ.oidc", "t_1", "https://iam.namespaceapis.com:443", insecure.NewCredentials(), srv.DialOption())
		t.Cleanup(func() { _ = ots.Close() })
		client.SetOIDCNowFunc(ots, func() time.Time { return now })

		tok, err := ots.IssueToken(ctx, 5*time.Minute, false) // dur = 10m -> fallback expiry = now + 10m
		if err != nil || tok != "nsct_opaque_token_without_jwt_exp" {
			t.Fatalf("unexpected result: tok=%q err=%v", tok, err)
		}
		// Still valid at +4m
		now = now.Add(4 * time.Minute)
		if _, err := ots.IssueToken(ctx, 5*time.Minute, false); err != nil || calls.Load() != 1 {
			t.Fatalf("expected cached token at +4m, calls=%d err=%v", calls.Load(), err)
		}
		// Expired threshold at +5m
		now = now.Add(1 * time.Minute)
		if _, err := ots.IssueToken(ctx, 5*time.Minute, false); err != nil || calls.Load() != 2 {
			t.Fatalf("expected refresh at +5m, calls=%d err=%v", calls.Load(), err)
		}
	})

	t.Run("Validation and error paths", func(t *testing.T) {
		otsEmptyTok := client.NewOIDCTokenSource("", "t_1", "", insecure.NewCredentials())
		if _, err := otsEmptyTok.IssueToken(ctx, time.Minute, false); err == nil || !strings.Contains(err.Error(), "empty OIDC token") {
			t.Fatalf("expected empty OIDC token error, got: %v", err)
		}

		otsEmptyTenant := client.NewOIDCTokenSource("eyJ.oidc", "  ", "", insecure.NewCredentials())
		if _, err := otsEmptyTenant.IssueToken(ctx, time.Minute, false); err == nil || !strings.Contains(err.Error(), "empty tenant ID") {
			t.Fatalf("expected empty tenant ID error, got: %v", err)
		}

		srv := testutil.NewMockServer()
		srv.Token.IssueTenantTokenWithOIDCFunc = func(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
			if req.GetTenantId() == "empty-resp" {
				return &iamv1beta.IssueTenantTokenResponse{BearerToken: "  "}, nil
			}
			return nil, status.Error(codes.Unauthenticated, "invalid oidc token")
		}
		srv.Start()
		t.Cleanup(srv.Stop)

		otsEmptyResp := client.NewOIDCTokenSource("eyJ.oidc", "empty-resp", "", insecure.NewCredentials(), srv.DialOption())
		t.Cleanup(func() { _ = otsEmptyResp.Close() })
		if _, err := otsEmptyResp.IssueToken(ctx, time.Minute, false); err == nil || !strings.Contains(err.Error(), "empty bearer token") {
			t.Fatalf("expected empty bearer token error, got: %v", err)
		}

		otsErr := client.NewOIDCTokenSource("eyJ.oidc", "t_bad", "", insecure.NewCredentials(), srv.DialOption())
		t.Cleanup(func() { _ = otsErr.Close() })
		if _, err := otsErr.IssueToken(ctx, time.Minute, false); err == nil || status.Code(err) != codes.Unauthenticated {
			t.Fatalf("expected Unauthenticated gRPC error, got: %v", err)
		}
	})
}

func TestResolveTokenSource_OIDCPrecedenceAndValidation(t *testing.T) {
	ctx := context.Background()

	tmpDir := t.TempDir()
	tokenFile := filepath.Join(tmpDir, "token.json")
	if err := os.WriteFile(tokenFile, []byte(`{"bearer_token":"file-bearer-token"}`), 0600); err != nil {
		t.Fatalf("failed to write token file: %v", err)
	}

	t.Run("HCL conflict between token/token_file and oidc_token/tenant_id fails closed", func(t *testing.T) {
		for _, cfg := range []client.AuthConfig{
			{Token: "nsct_1", OIDCToken: "eyJ.1"},
			{Token: "nsct_1", TenantID: "t_1"},
			{TokenFile: tokenFile, OIDCToken: "eyJ.1"},
			{TokenFile: tokenFile, TenantID: "t_1"},
		} {
			if _, err := client.ResolveTokenSource(ctx, cfg); err == nil || !strings.Contains(err.Error(), "conflicting authentication configuration") {
				t.Fatalf("expected HCL conflict error for %+v, got: %v", cfg, err)
			}
		}
	})

	t.Run("HCL Token still takes precedence over HCL TokenFile for backwards compatibility", func(t *testing.T) {
		ts, err := client.ResolveTokenSource(ctx, client.AuthConfig{Token: "explicit-token", TokenFile: tokenFile})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		tok, err := ts.IssueToken(ctx, 0, false)
		if err != nil || tok != "explicit-token" {
			t.Fatalf("expected explicit-token, got tok=%q err=%v", tok, err)
		}
	})

	t.Run("HCL token and token_file override even conflicting env vars", func(t *testing.T) {
		t.Setenv("NSC_TOKEN", "env-token")
		t.Setenv("NSC_OIDC_TOKEN", "env-oidc")

		ts1, err := client.ResolveTokenSource(ctx, client.AuthConfig{Token: "hcl-token"})
		if err != nil {
			t.Fatalf("unexpected error for HCL token overriding conflicting env: %v", err)
		}
		if tok, _ := ts1.IssueToken(ctx, 0, false); tok != "hcl-token" {
			t.Fatalf("expected hcl-token, got %q", tok)
		}

		ts2, err := client.ResolveTokenSource(ctx, client.AuthConfig{TokenFile: tokenFile})
		if err != nil {
			t.Fatalf("unexpected error for HCL token_file overriding conflicting env: %v", err)
		}
		if tok, _ := ts2.IssueToken(ctx, 0, false); tok != "file-bearer-token" {
			t.Fatalf("expected file-bearer-token, got %q", tok)
		}
	})

	t.Run("HCL OIDC resolves with HCL+HCL, HCL+env split, and overrides NSC_TOKEN", func(t *testing.T) {
		t.Setenv("NSC_TOKEN", "env-token-ignored")
		t.Setenv("NSC_TOKEN_FILE", tokenFile)
		t.Setenv("NSC_OIDC_TOKEN", "env-oidc")
		t.Setenv("NSC_TENANT_ID", "env-tenant")

		for _, cfg := range []client.AuthConfig{
			{OIDCToken: "hcl-oidc", TenantID: "hcl-tenant"},
			{OIDCToken: "hcl-oidc"},
			{TenantID: "hcl-tenant"},
		} {
			ts, err := client.ResolveTokenSource(ctx, cfg)
			if err != nil {
				t.Fatalf("unexpected error for %+v: %v", cfg, err)
			}
			if _, ok := ts.(*client.OIDCTokenSource); !ok {
				t.Fatalf("expected *client.OIDCTokenSource for %+v, got %T", cfg, ts)
			}
		}
	})

	t.Run("Partial HCL OIDC fails closed without falling back to NSC_TOKEN", func(t *testing.T) {
		t.Setenv("NSC_TOKEN", "env-token-must-not-be-used")
		t.Setenv("NSC_TOKEN_FILE", "")
		t.Setenv("NSC_OIDC_TOKEN", "")
		t.Setenv("NSC_TENANT_ID", "")

		if _, err := client.ResolveTokenSource(ctx, client.AuthConfig{OIDCToken: "hcl-oidc"}); err == nil || !strings.Contains(err.Error(), "tenant_id") {
			t.Fatalf("expected partial OIDC error mentioning tenant_id, got: %v", err)
		}
		if _, err := client.ResolveTokenSource(ctx, client.AuthConfig{TenantID: "hcl-tenant"}); err == nil || !strings.Contains(err.Error(), "oidc_token") {
			t.Fatalf("expected partial OIDC error mentioning oidc_token, got: %v", err)
		}
	})

	t.Run("Env conflict between NSC_TOKEN/NSC_TOKEN_FILE and NSC_OIDC_TOKEN/NSC_TENANT_ID fails closed", func(t *testing.T) {
		cases := []struct {
			tok, file, oidc, tenant string
		}{
			{tok: "env-tok", oidc: "env-oidc"},
			{tok: "env-tok", tenant: "env-tenant"},
			{file: tokenFile, oidc: "env-oidc"},
			{file: tokenFile, tenant: "env-tenant"},
		}
		for _, tc := range cases {
			t.Setenv("NSC_TOKEN", tc.tok)
			t.Setenv("NSC_TOKEN_FILE", tc.file)
			t.Setenv("NSC_OIDC_TOKEN", tc.oidc)
			t.Setenv("NSC_TENANT_ID", tc.tenant)

			if _, err := client.ResolveTokenSource(ctx, client.AuthConfig{}); err == nil || !strings.Contains(err.Error(), "conflicting environment authentication configuration") {
				t.Fatalf("expected env conflict error for %+v, got: %v", tc, err)
			}
		}
	})

	t.Run("Env OIDC resolves when complete and fails closed when partial", func(t *testing.T) {
		t.Setenv("NSC_TOKEN", "")
		t.Setenv("NSC_TOKEN_FILE", "")
		t.Setenv("NSC_OIDC_TOKEN", "env-oidc")
		t.Setenv("NSC_TENANT_ID", "env-tenant")

		ts, err := client.ResolveTokenSource(ctx, client.AuthConfig{})
		if err != nil {
			t.Fatalf("unexpected error for complete env OIDC: %v", err)
		}
		if _, ok := ts.(*client.OIDCTokenSource); !ok {
			t.Fatalf("expected *client.OIDCTokenSource, got %T", ts)
		}

		t.Setenv("NSC_TENANT_ID", "")
		if _, err := client.ResolveTokenSource(ctx, client.AuthConfig{}); err == nil || !strings.Contains(err.Error(), "NSC_TENANT_ID") {
			t.Fatalf("expected partial env OIDC error mentioning NSC_TENANT_ID, got: %v", err)
		}

		t.Setenv("NSC_OIDC_TOKEN", "")
		t.Setenv("NSC_TENANT_ID", "env-tenant")
		if _, err := client.ResolveTokenSource(ctx, client.AuthConfig{}); err == nil || !strings.Contains(err.Error(), "NSC_OIDC_TOKEN") {
			t.Fatalf("expected partial env OIDC error mentioning NSC_OIDC_TOKEN, got: %v", err)
		}
	})

	t.Run("Default fallback error preserves expected diagnostic substrings", func(t *testing.T) {
		if _, err := os.Stat("/var/run/nsc/token.json"); err == nil {
			t.Skip("cannot isolate default credential discovery when /var/run/nsc/token.json exists")
		}
		t.Setenv("NSC_TOKEN", "")
		t.Setenv("NSC_TOKEN_FILE", "")
		t.Setenv("NSC_OIDC_TOKEN", "")
		t.Setenv("NSC_TENANT_ID", "")
		tmpHome := t.TempDir()
		t.Setenv("HOME", tmpHome)
		t.Setenv("XDG_CONFIG_HOME", tmpHome)

		_, err := client.ResolveTokenSource(ctx, client.AuthConfig{})
		if err == nil {
			t.Fatal("expected error when no credentials exist")
		}
		if !strings.Contains(err.Error(), "no Namespace credentials found") || !strings.Contains(err.Error(), "Provide provider token") {
			t.Fatalf("fallback error missing required substrings: %v", err)
		}
	})
}

func TestOIDCTokenSource_ConcurrentRace(t *testing.T) {
	origRTS := client.RequireTransportSecurity
	client.RequireTransportSecurity = false
	t.Cleanup(func() {
		client.RequireTransportSecurity = origRTS
	})

	srv := testutil.NewMockServer()
	var counter atomic.Int64
	srv.Token.IssueTenantTokenWithOIDCFunc = func(ctx context.Context, req *iamv1beta.IssueTenantTokenWithOIDCRequest) (*iamv1beta.IssueTenantTokenResponse, error) {
		n := counter.Add(1)
		exp := time.Now().Add(30 * time.Minute).Unix()
		jwt := createTestJWT(map[string]interface{}{
			"tenant_id": req.GetTenantId(),
			"exp":       exp,
			"seq":       n,
		})
		return &iamv1beta.IssueTenantTokenResponse{
			BearerToken: "nsct_" + jwt,
		}, nil
	}
	srv.Start()
	t.Cleanup(srv.Stop)

	ots := client.NewOIDCTokenSource("oidc-concurrent-jwt", "t_concurrent", "https://iam.namespaceapis.com:443", insecure.NewCredentials(), srv.DialOption())
	t.Cleanup(func() { _ = ots.Close() })

	ctx := context.Background()
	const workers = 16
	const iters = 15

	var wg sync.WaitGroup
	errCh := make(chan error, workers*iters)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				force := (id+i)%5 == 0
				tok, err := ots.IssueToken(ctx, 5*time.Minute, force)
				if err != nil {
					errCh <- fmt.Errorf("worker %d iter %d IssueToken failed: %w", id, i, err)
					return
				}
				if strings.TrimSpace(tok) == "" {
					errCh <- fmt.Errorf("worker %d iter %d returned empty token", id, i)
					return
				}
				if (id+i)%7 == 0 {
					if closeErr := ots.Close(); closeErr != nil {
						errCh <- fmt.Errorf("worker %d iter %d Close failed: %w", id, i, closeErr)
						return
					}
				}
			}
		}(w)
	}

	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatal(err)
	}
}
