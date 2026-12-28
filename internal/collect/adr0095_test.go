package collect

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestADR0095HostRuntimeDigestAndReviewHints verifies UH7 & SEC-05:
//   - CycloneDX patchkeep:host:running_kernel and patchkeep:host:reboot_required
//     project into Projection.HostRuntime and serialize into POST /v1/reports.
//   - Local-only apt hints (candidate_updates, manual_roots) surface in --review
//     output and are NEVER included in the outgoing POST /v1/reports wire body.
//   - Rebooting into a new kernel changes rowsDigest so patkp collect does NOT
//     report "Unchanged since the inventory accepted at ...".
func TestADR0095HostRuntimeDigestAndReviewHints(t *testing.T) {
	cdx := func(kernel string, reboot bool) []byte {
		rb := "false"
		if reboot {
			rb = "true"
		}
		return []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "metadata": {
    "properties": [
      {"name": "patchkeep:host:system", "value": "ubuntu 24.04"},
      {"name": "patchkeep:host:running_kernel", "value": "` + kernel + `"},
      {"name": "patchkeep:host:reboot_required", "value": "` + rb + `"},
      {"name": "patchkeep:host:candidate_updates", "value": "3"},
      {"name": "patchkeep:host:manual_roots", "value": "nginx,openssl"}
    ]
  },
  "components": [
    {
      "type": "library",
      "name": "nginx",
      "version": "1.24.0-2ubuntu7.5",
      "purl": "pkg:deb/ubuntu/nginx@1.24.0-2ubuntu7.5?arch=amd64&distro=ubuntu-24.04&upstream=nginx%401.24.0-2ubuntu7.5",
      "properties": [{"name": "patchkeep:deb:origin", "value": "distribution"}]
    }
  ]
}`)
	}

	p1, err := Project(cdx("6.8.0-90-generic", true), "cyclonedx", Rules{})
	if err != nil {
		t.Fatalf("Project p1: %v", err)
	}
	if p1.HostRuntime == nil || p1.HostRuntime.RunningKernel != "6.8.0-90-generic" || p1.HostRuntime.RebootRequired == nil || !*p1.HostRuntime.RebootRequired {
		t.Fatalf("unexpected p1.HostRuntime: %+v", p1.HostRuntime)
	}
	if p1.HostCandidateUpdates != 3 || strings.Join(p1.HostManualRoots, ",") != "nginx,openssl" {
		t.Fatalf("unexpected local review hints: updates=%d roots=%v", p1.HostCandidateUpdates, p1.HostManualRoots)
	}

	// Verify wire payload includes host_runtime and omits local review hints (SEC-05).
	bodies, err := encode(p1, newRun(), 100, time.Now().UTC().Truncate(time.Second), 0)
	if err != nil || len(bodies) != 1 {
		t.Fatalf("encode p1: err=%v len=%d", err, len(bodies))
	}
	wire := string(bodies[0])
	if !strings.Contains(wire, `"host_runtime":{"running_kernel":"6.8.0-90-generic","reboot_required":true}`) {
		t.Fatalf("wire body missing host_runtime: %s", wire)
	}
	if strings.Contains(wire, "candidate_updates") || strings.Contains(wire, "manual_roots") {
		t.Fatalf("SEC-05 violation: local apt hints leaked into wire body: %s", wire)
	}

	// Verify rebooting changes rowsDigest even when installed packages are identical.
	p2, err := Project(cdx("6.8.0-100-generic", false), "cyclonedx", Rules{})
	if err != nil {
		t.Fatalf("Project p2: %v", err)
	}
	if rowsDigest(p1) == rowsDigest(p2) {
		t.Fatalf("UH7: rowsDigest must differ when running_kernel / reboot_required changes")
	}

	// Verify tilde (~) backport/RC kernel passes parity check and letter-prefixed kernel is rejected.
	pTilde, err := Project(cdx("6.8.0-45~22.04.1", false), "cyclonedx", Rules{})
	if err != nil || pTilde.HostRuntime == nil || pTilde.HostRuntime.RunningKernel != "6.8.0-45~22.04.1" {
		t.Fatalf("expected tilde kernel to project cleanly: err=%v hr=%+v", err, pTilde.HostRuntime)
	}
	for _, badKernel := range []string{"bad kernel with spaces!", "v6.8.0-generic"} {
		bad := p1
		bad.HostRuntime = &HostRuntime{RunningKernel: badKernel}
		if _, err := encode(bad, newRun(), 101, time.Now().UTC().Truncate(time.Second), 0); err == nil {
			t.Fatalf("expected invalid host_runtime kernel %q to be rejected", badKernel)
		}
	}

	// Verify mergeProjections + projection JSON round-trip preserves HostRuntime (for --rescan).
	merged, mergedBytes, err := mergeProjections([]Projection{p1}, nil)
	if err != nil {
		t.Fatalf("mergeProjections: %v", err)
	}
	if merged.HostRuntime == nil || merged.HostRuntime.RunningKernel != "6.8.0-90-generic" || merged.HostCandidateUpdates != 3 {
		t.Fatalf("mergeProjections dropped host runtime/hints: %+v", merged)
	}
	if strings.Contains(string(mergedBytes), "candidate_updates") || strings.Contains(string(mergedBytes), "manual_roots") {
		t.Fatalf("local apt hints must not be written into projection JSON: %s", string(mergedBytes))
	}
	pRoundTrip, err := Project(mergedBytes, "projection", Rules{})
	if err != nil || pRoundTrip.HostRuntime == nil || pRoundTrip.HostRuntime.RunningKernel != "6.8.0-90-generic" {
		t.Fatalf("projection round-trip dropped HostRuntime: err=%v hr=%+v", err, pRoundTrip.HostRuntime)
	}
}

// TestADR0095OptionalSummaryTokenIsolation verifies UH8 & SEC-02:
//   - Config refuses reusing token_file as summary_token_file.
//   - When a separate read-only summary_token_file + summary_url is configured,
//     a non-scheduled send prints the project alert summary after 204 Accepted
//     using ONLY the summary token, while POST /v1/reports uses ONLY the Report token.
func TestADR0095OptionalSummaryTokenIsolation(t *testing.T) {
	dir := t.TempDir()
	reportTok := "pk_report_token_1234567890abcdef"
	summaryTok := "pk_summary_token_abcdef1234567890"
	reportTokPath := filepath.Join(dir, "source.token")
	summaryTokPath := filepath.Join(dir, "summary.token")
	if err := os.WriteFile(reportTokPath, []byte(reportTok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(summaryTokPath, []byte(summaryTok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Self-signed TLS test server serving both /v1/reports and /v1/alerts/summary.
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	var gotReportAuth, gotSummaryAuth atomic.Value
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "POST" && r.URL.Path == "/v1/reports":
			gotReportAuth.Store(r.Header.Get("Authorization"))
			w.WriteHeader(http.StatusNoContent)
		case r.Method == "GET" && r.URL.Path == "/v1/alerts/summary":
			gotSummaryAuth.Store(r.Header.Get("Authorization"))
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"schema":"patchkeep.summary.v1","as_of":"2026-12-28T00:00:00Z","feeds_healthy":true,"total_sources":1,"truncated":false,"sources":[{"source_id":"11111111-1111-4111-8111-111111111111","state":"ready","summary":{"urgent":2,"exploited":0,"malware":0,"open":9,"unverified":0,"waiting":0}}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
	}
	srv.StartTLS()
	defer srv.Close()

	invPath := filepath.Join(dir, "inv.json")
	if err := os.WriteFile(invPath, []byte(`{"omitted_count":0,"components":[{"ecosystem":"npm","name":"lodash","version":"4.17.21"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// SEC-02 guard: reusing token_file as summary_token_file MUST be rejected by loadConfig.
	badCfgPath := filepath.Join(dir, "bad.json")
	badCfg, _ := json.Marshal(Config{
		Source:       "11111111-1111-4111-8111-111111111111",
		URL:          srv.URL,
		CA:           caPath,
		Token:        reportTokPath,
		Spool:        filepath.Join(dir, "spool-bad"),
		Input:        invPath,
		Consent:      filepath.Join(dir, "consent.json"),
		SummaryURL:   srv.URL,
		SummaryToken: reportTokPath,
	})
	_ = os.WriteFile(badCfgPath, badCfg, 0o600)
	if _, err := loadConfig(badCfgPath); err == nil {
		t.Fatalf("SEC-02: loadConfig must reject summary_token_file == token_file")
	}

	// Valid config with separate summary_token_file succeeds and prints summary.
	cfgPath := filepath.Join(dir, "source.json")
	cfgBytes, _ := json.Marshal(Config{
		Source:       "11111111-1111-4111-8111-111111111111",
		URL:          srv.URL,
		CA:           caPath,
		Token:        reportTokPath,
		Spool:        filepath.Join(dir, "spool"),
		Input:        invPath,
		Consent:      filepath.Join(dir, "consent.json"),
		SummaryURL:   srv.URL,
		SummaryToken: summaryTokPath,
	})
	_ = os.WriteFile(cfgPath, cfgBytes, 0o600)

	var out bytes.Buffer
	if err := Run(context.Background(), []string{"--config", cfgPath}, &out); err != nil {
		t.Fatalf("Run failed: %v\n%s", err, out.String())
	}
	if got, _ := gotReportAuth.Load().(string); got != "Bearer "+reportTok {
		t.Fatalf("POST /v1/reports auth = %q, want report token", got)
	}
	if got, _ := gotSummaryAuth.Load().(string); got != "Bearer "+summaryTok {
		t.Fatalf("GET /v1/alerts/summary auth = %q, want summary token", got)
	}
	if !strings.Contains(out.String(), "Current source summary (ready): 2 urgent, 9 open") {
		t.Fatalf("expected summary line in output, got:\n%s", out.String())
	}

	// SEC-02 guard: symlink to report token file must be rejected by loadConfig.
	symTokPath := filepath.Join(dir, "summary-link.token")
	if err := os.Symlink(reportTokPath, symTokPath); err == nil {
		symCfgPath := filepath.Join(dir, "sym.json")
		symCfg, _ := json.Marshal(Config{
			Source:       "11111111-1111-4111-8111-111111111111",
			URL:          srv.URL,
			CA:           caPath,
			Token:        reportTokPath,
			Spool:        filepath.Join(dir, "spool-sym"),
			Input:        invPath,
			Consent:      filepath.Join(dir, "consent.json"),
			SummaryURL:   srv.URL,
			SummaryToken: symTokPath,
		})
		_ = os.WriteFile(symCfgPath, symCfg, 0o600)
		if _, err := loadConfig(symCfgPath); err == nil {
			t.Fatalf("SEC-02: loadConfig must reject symlink summary_token_file -> token_file")
		}
	}

	// SEC-02 guard: separate file containing identical Report token must never be sent to /v1/alerts/summary.
	dupTokPath := filepath.Join(dir, "dup.token")
	_ = os.WriteFile(dupTokPath, []byte(reportTok+"\n"), 0o600)
	client, err := newClient(caPath)
	if err != nil {
		t.Fatal(err)
	}
	dupCfg := Config{
		Source:       "11111111-1111-4111-8111-111111111111",
		URL:          srv.URL,
		SummaryURL:   srv.URL,
		SummaryToken: dupTokPath,
	}
	if line := fetchPostUploadSummary(context.Background(), client, dupCfg, reportTok); line != "" {
		t.Fatalf("SEC-02: fetchPostUploadSummary must refuse identical report token, got %q", line)
	}
}
