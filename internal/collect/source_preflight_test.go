package collect

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testSelfSignedCAPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestProvisionCLISourcePreflightPreventsGrantBurnOnPrivateDirFailure(t *testing.T) {
	// Simulates a case where mkdirPrivate succeeds, but verifyPrivateDir
	// rejects the created directory (e.g., elevated Windows TokenOwner mismatch or
	// unsafe ACL). provisionCLISource MUST fail before calling POST /v1/cli/sources,
	// burning 0 grant slots and leaving 0 .preflight-* directories behind.
	var serverCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serverCalls.Add(1)
		http.Error(w, "should not be called when local preflight fails", http.StatusInternalServerError)
	}))
	defer srv.Close()

	origCheck := checkPrivateDir
	checkPrivateDir = func(string, os.FileInfo) bool { return false }
	t.Cleanup(func() { checkPrivateDir = origCheck })

	pkDir := t.TempDir()
	var out bytes.Buffer
	ui := &termUI{
		out:          &out,
		patchkeepDir: pkDir,
	}
	grant := cliGrantRecord{
		ConsoleURL:  srv.URL,
		ProjectID:   "proj-1",
		ProjectName: "Example Project",
		CLIToken:    "tok-test",
		Remaining:   16,
	}

	src, err := ui.provisionCLISource(context.Background(), &grant, "example-go", "binary")
	if !errors.Is(err, errSetupDir) {
		t.Fatalf("expected errSetupDir, got src=%v err=%v", src, err)
	}
	if src != nil {
		t.Fatalf("expected nil source on preflight failure, got %+v", src)
	}
	if got := serverCalls.Load(); got != 0 {
		t.Fatalf("expected 0 server calls when preflight fails, got %d", got)
	}
	if grant.Remaining != 16 {
		t.Fatalf("expected grant.Remaining unchanged (16), got %d", grant.Remaining)
	}
	entries, err := os.ReadDir(pkDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".preflight-") {
			t.Fatalf("expected preflight dir cleaned up on failure, found %s", e.Name())
		}
	}
}

func TestProvisionCLISourcePreflightRejectsNonDirAndSymlinkParent(t *testing.T) {
	var serverCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serverCalls.Add(1)
		http.Error(w, "should not be called", http.StatusInternalServerError)
	}))
	defer srv.Close()

	// 1. Regular file blocking patchkeepDir creation.
	tmp := t.TempDir()
	blockingFile := filepath.Join(tmp, "not-a-dir")
	if err := os.WriteFile(blockingFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	ui := &termUI{out: &bytes.Buffer{}, patchkeepDir: blockingFile}
	grant := cliGrantRecord{ConsoleURL: srv.URL, ProjectID: "proj-1", CLIToken: "tok", Remaining: 16}
	if _, err := ui.provisionCLISource(context.Background(), &grant, "example-sbom", "other"); !errors.Is(err, errSetupDir) {
		t.Fatalf("expected errSetupDir when patchkeepDir is a file, got %v", err)
	}
	if serverCalls.Load() != 0 || grant.Remaining != 16 {
		t.Fatalf("expected 0 server calls and 16 remaining, got calls=%d remaining=%d", serverCalls.Load(), grant.Remaining)
	}

	// 2. Symlinked patchkeepDir must be refused before calling server.
	realDir := filepath.Join(tmp, "real-pk")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(tmp, "link-pk")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Skipf("symlink unavailable on this platform: %v", err)
	}
	uiLink := &termUI{out: &bytes.Buffer{}, patchkeepDir: linkDir}
	if _, err := uiLink.provisionCLISource(context.Background(), &grant, "example-sbom", "other"); !errors.Is(err, errSetupDir) {
		t.Fatalf("expected errSetupDir when patchkeepDir is a symlink, got %v", err)
	}
	if serverCalls.Load() != 0 || grant.Remaining != 16 {
		t.Fatalf("expected 0 server calls and 16 remaining for symlink parent, got calls=%d remaining=%d", serverCalls.Load(), grant.Remaining)
	}
}

func TestProvisionCLISourcePreflightHappyPathWritesIntoPatchkeepDir(t *testing.T) {
	caPEM := testSelfSignedCAPEM(t)
	var serverCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/cli/sources" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		serverCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(cliCreateSourceResult{
			Version:     1,
			Folder:      "example-go-12345678",
			Source:      "12345678-1234-4123-8123-123456789abc",
			URL:         "https://inbound.patkp.com",
			Token:       strings.Repeat("a", 43),
			CA:          caPEM,
			ProjectID:   "proj-1",
			ProjectName: "Example Project",
			SourceName:  "example-go",
			Remaining:   15,
		})
	}))
	defer srv.Close()

	pkDir := t.TempDir()
	var out bytes.Buffer
	ui := &termUI{out: &out, patchkeepDir: pkDir}
	grant := cliGrantRecord{
		ConsoleURL:  srv.URL,
		ProjectID:   "proj-1",
		ProjectName: "Example Project",
		CLIToken:    "tok-test",
		Remaining:   16,
	}

	src, err := ui.provisionCLISource(context.Background(), &grant, "example-go", "binary")
	if err != nil {
		t.Fatalf("provisionCLISource failed: %v", err)
	}
	if got := serverCalls.Load(); got != 1 {
		t.Fatalf("expected 1 server call, got %d", got)
	}
	if grant.Remaining != 15 {
		t.Fatalf("expected grant.Remaining=15, got %d", grant.Remaining)
	}
	wantDir := filepath.Join(pkDir, "example-go-12345678")
	if src.folder != wantDir {
		t.Fatalf("expected source folder %s, got %s", wantDir, src.folder)
	}
	for _, fname := range []string{SetupConfig, SetupToken, SetupCA} {
		if _, err := os.Stat(filepath.Join(wantDir, fname)); err != nil {
			t.Fatalf("expected %s to exist: %v", fname, err)
		}
	}
	entries, err := os.ReadDir(pkDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".preflight-") {
			t.Fatalf("expected preflight dir cleaned up on success, found %s", e.Name())
		}
	}
}
