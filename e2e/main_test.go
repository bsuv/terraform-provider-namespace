//go:build e2e

package e2e_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

var (
	e2eTempDir        string
	e2eMirrorTFRCPath string
	e2eCAPEMPath      string
	e2eServerCert     tls.Certificate
	e2eBaseGODEBUG    string
	e2eTerraformBin   string
)

func TestMain(m *testing.M) {
	tfBin, err := resolveTerraformBinary()
	if err != nil {
		fmt.Fprintf(os.Stderr, "e2e setup error: %v\n", err)
		os.Exit(1)
	}
	e2eTerraformBin = tfBin
	if _, err := exec.LookPath("go"); err != nil {
		fmt.Fprintf(os.Stderr, "e2e setup error: go binary not found in PATH: %v\n", err)
		os.Exit(1)
	}
	if runtime.GOOS == "darwin" {
		if err := checkDarwinGoVersion(runtime.Version()); err != nil {
			fmt.Fprintf(os.Stderr, "e2e setup error: %v\n", err)
			os.Exit(1)
		}
	}

	tmpDir, err := os.MkdirTemp("", "tf-provider-ns-e2e-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "e2e setup error: create temp dir: %v\n", err)
		os.Exit(1)
	}
	e2eTempDir = tmpDir

	repoRoot, err := findRepoRoot()
	if err != nil {
		fmt.Fprintf(os.Stderr, "e2e setup error: %v\n", err)
		_ = os.RemoveAll(tmpDir)
		os.Exit(1)
	}

	mirrorDir := filepath.Join(tmpDir, "mirror")
	platformDir := fmt.Sprintf("%s_%s", runtime.GOOS, runtime.GOARCH)
	binDir := filepath.Join(mirrorDir, "registry.terraform.io", "bsuv", "namespace", "0.1.0", platformDir)
	if err := os.MkdirAll(binDir, 0700); err != nil {
		fmt.Fprintf(os.Stderr, "e2e setup error: mkdir mirror bin dir: %v\n", err)
		_ = os.RemoveAll(tmpDir)
		os.Exit(1)
	}

	binName := "terraform-provider-namespace_v0.1.0"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(binDir, binName)

	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	buildCmd.Dir = repoRoot
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	var buildOut bytes.Buffer
	buildCmd.Stdout = &buildOut
	buildCmd.Stderr = &buildOut
	if err := buildCmd.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "e2e setup error: go build failed: %v\n%s\n", err, buildOut.String())
		_ = os.RemoveAll(tmpDir)
		os.Exit(1)
	}

	mirrorTFRC := fmt.Sprintf(`provider_installation {
  filesystem_mirror {
    path    = %q
    include = ["registry.terraform.io/bsuv/namespace"]
  }
  direct {
    exclude = ["*/*"]
  }
}
`, filepath.ToSlash(mirrorDir))

	e2eMirrorTFRCPath = filepath.Join(tmpDir, "mirror.tfrc")
	if err := os.WriteFile(e2eMirrorTFRCPath, []byte(mirrorTFRC), 0600); err != nil {
		fmt.Fprintf(os.Stderr, "e2e setup error: write mirror.tfrc: %v\n", err)
		_ = os.RemoveAll(tmpDir)
		os.Exit(1)
	}

	caPEM, serverCert, err := generateEphemeralTLS()
	if err != nil {
		fmt.Fprintf(os.Stderr, "e2e setup error: generate TLS certs: %v\n", err)
		_ = os.RemoveAll(tmpDir)
		os.Exit(1)
	}
	e2eServerCert = serverCert
	e2eCAPEMPath = filepath.Join(tmpDir, "ca.pem")
	if err := os.WriteFile(e2eCAPEMPath, caPEM, 0600); err != nil {
		fmt.Fprintf(os.Stderr, "e2e setup error: write ca.pem: %v\n", err)
		_ = os.RemoveAll(tmpDir)
		os.Exit(1)
	}

	e2eBaseGODEBUG = buildGODEBUG(os.Getenv("GODEBUG"))

	code := m.Run()
	_ = os.RemoveAll(tmpDir)
	os.Exit(code)
}

func resolveTerraformBinary() (string, error) {
	tfPath, err := exec.LookPath("terraform")
	if err != nil {
		return "", fmt.Errorf("terraform binary not found in PATH: %w", err)
	}
	if tfenvPath, err := exec.LookPath("tfenv"); err == nil && tfenvPath != "" {
		verOut, verErr := exec.Command(tfenvPath, "version-name").Output()
		if verErr == nil {
			ver := strings.TrimSpace(string(verOut))
			if ver != "" {
				cfgDir := os.Getenv("TFENV_CONFIG_DIR")
				if cfgDir == "" {
					if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
						cfgDir = filepath.Join(xdg, "tfenv")
					} else if home := os.Getenv("HOME"); home != "" {
						cfgDir = filepath.Join(home, ".config", "tfenv")
					}
				}
				if cfgDir != "" {
					directBin := filepath.Join(cfgDir, "versions", ver, "terraform")
					if st, statErr := os.Stat(directBin); statErr == nil && !st.IsDir() {
						return directBin, nil
					}
				}
			}
		}
	}
	return tfPath, nil
}

func checkDarwinGoVersion(ver string) error {
	trimmed := strings.TrimPrefix(ver, "go")
	parts := strings.Split(trimmed, ".")
	if len(parts) < 2 {
		return nil
	}
	major, err1 := strconv.Atoi(parts[0])
	minorPart := parts[1]
	if idx := strings.IndexAny(minorPart, "rcbetadevel"); idx >= 0 {
		minorPart = minorPart[:idx]
	}
	minor, err2 := strconv.Atoi(minorPart)
	if err1 != nil || err2 != nil {
		return nil
	}
	if major < 1 || (major == 1 && minor < 27) {
		return fmt.Errorf("macOS requires Go >= 1.27 for GODEBUG=x509sslcertoverrideplatform=1 to honor SSL_CERT_FILE (found %s)", ver)
	}
	return nil
}

func buildGODEBUG(existing string) string {
	const flag = "x509sslcertoverrideplatform=1"
	trimmed := strings.TrimSpace(existing)
	if trimmed == "" {
		return flag
	}
	for _, part := range strings.Split(trimmed, ",") {
		if strings.TrimSpace(part) == flag {
			return trimmed
		}
	}
	return trimmed + "," + flag
}

func findRepoRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("getwd: %w", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("could not locate go.mod walking up from %s", dir)
		}
		dir = parent
	}
}

func generateEphemeralTLS() ([]byte, tls.Certificate, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, tls.Certificate{}, fmt.Errorf("generate CA key: %w", err)
	}

	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   "Namespace E2E Test Ephemeral CA",
			Organization: []string{"Namespace E2E"},
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}

	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, tls.Certificate{}, fmt.Errorf("create CA cert: %w", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, tls.Certificate{}, fmt.Errorf("parse CA cert: %w", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, tls.Certificate{}, fmt.Errorf("generate leaf key: %w", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject: pkix.Name{
			CommonName:   "localhost",
			Organization: []string{"Namespace E2E"},
		},
		NotBefore:   now.Add(-1 * time.Hour),
		NotAfter:    now.Add(24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		DNSNames:    []string{"localhost"},
	}

	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		return nil, tls.Certificate{}, fmt.Errorf("create leaf cert: %w", err)
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	leafKeyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return nil, tls.Certificate{}, fmt.Errorf("marshal leaf key: %w", err)
	}
	leafKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: leafKeyDER})

	serverCert, err := tls.X509KeyPair(leafPEM, leafKeyPEM)
	if err != nil {
		return nil, tls.Certificate{}, fmt.Errorf("load server keypair: %w", err)
	}

	return caPEM, serverCert, nil
}
