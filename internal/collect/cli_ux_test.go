package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PatchKeep/collectors/internal/k8s"
)

func setupSimpleNpmRepo(t *testing.T, includePrivate bool) string {
	t.Helper()
	dir := t.TempDir()
	if includePrivate {
		pkg := `{"name":"demo-svc","version":"1.0.0","dependencies":{"lodash":"4.17.21","@acme/internal":"1.0.0","@myorg/sdk":"2.0.0"}}`
		lock := `{
			"name":"demo-svc","version":"1.0.0","lockfileVersion":3,
			"packages":{
				"":{"name":"demo-svc","version":"1.0.0","dependencies":{"lodash":"4.17.21","@acme/internal":"1.0.0","@myorg/sdk":"2.0.0"}},
				"node_modules/lodash":{"version":"4.17.21","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"},
				"node_modules/@acme/internal":{"version":"1.0.0","resolved":"https://npm.internal.acme.test/@acme/internal/-/internal-1.0.0.tgz"},
				"node_modules/@myorg/sdk":{"version":"2.0.0","resolved":"https://registry.npmjs.org/@myorg/sdk/-/sdk-2.0.0.tgz"}
			}
		}`
		_ = os.WriteFile(filepath.Join(dir, "package.json"), []byte(pkg), 0o600)
		_ = os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(lock), 0o600)
	} else {
		pkg := `{"name":"demo-svc","version":"1.0.0","dependencies":{"lodash":"4.17.21"}}`
		lock := `{
			"name":"demo-svc","version":"1.0.0","lockfileVersion":3,
			"packages":{
				"":{"name":"demo-svc","version":"1.0.0","dependencies":{"lodash":"4.17.21"}},
				"node_modules/lodash":{"version":"4.17.21","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"}
			}
		}`
		_ = os.WriteFile(filepath.Join(dir, "package.json"), []byte(pkg), 0o600)
		_ = os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(lock), 0o600)
	}
	return dir
}

func TestPushReceiptsRunIDAndIngestStatusMapping(t *testing.T) {
	prevSleeps := ingestRetrySleeps
	ingestRetrySleeps = []time.Duration{time.Millisecond}
	defer func() { ingestRetrySleeps = prevSleeps }()

	repoDir := setupSimpleNpmRepo(t, true)
	apiKey := testIngestAPIKey(0xA1)
	env := testEnvMap(map[string]string{"PATKP_API_KEY": apiKey})
	const wantRunID = "550e8400-e29b-41d4-a716-446655440000"

	statuses := []string{"accepted", "deduplicated", "superseded", "presence_only", "unresolved_recorded", "stored"}
	var firstDigest string

	for _, hdrStatus := range statuses {
		t.Run("ingest_status_"+hdrStatus, func(t *testing.T) {
			var gotBody ingestBody
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				_ = json.Unmarshal(b, &gotBody)
				w.Header().Set("X-PK-Ingest-Status", hdrStatus)
				w.WriteHeader(http.StatusNoContent)
			}))
			defer srv.Close()
			caFile := writeTestServerCA(t, srv)
			receiptFile := filepath.Join(t.TempDir(), "nested", "receipt.json")

			var out, errOut bytes.Buffer
			code := PushMain(context.Background(), []string{
				"--name", "production/api",
				"--repo", repoDir,
				"--deploy-ts", "1798089600123",
				"--run-id", strings.ToUpper(wantRunID),
				"--output", "json",
				"--receipt", receiptFile,
				"--ci",
				"--url", srv.URL,
				"--ca", caFile,
			}, &out, &errOut, env)
			if code != ExitSuccess {
				t.Fatalf("push exit=%d want 0 (stdout=%s stderr=%s)", code, out.String(), errOut.String())
			}

			// Verify --run-id preserved verbatim (normalized lowercase) on wire.
			if gotBody.Run != wantRunID {
				t.Fatalf("wire run_id=%q want %q", gotBody.Run, wantRunID)
			}

			// Verify stdout is valid JSON receipt and matches file receipt.
			var stdoutRec, fileRec Receipt
			if err := json.Unmarshal(out.Bytes(), &stdoutRec); err != nil {
				t.Fatalf("stdout is not valid JSON receipt: %v\n%s", err, out.String())
			}
			fileBytes, err := os.ReadFile(receiptFile)
			if err != nil {
				t.Fatalf("read receipt file: %v", err)
			}
			if runtime.GOOS != "windows" {
				fi, err := os.Stat(receiptFile)
				if err != nil {
					t.Fatal(err)
				}
				if fi.Mode().Perm() != 0o600 {
					t.Fatalf("receipt file mode=%o want 0600", fi.Mode().Perm())
				}
			}
			if err := json.Unmarshal(fileBytes, &fileRec); err != nil {
				t.Fatalf("receipt file invalid JSON: %v", err)
			}
			if stdoutRec.Schema != ReceiptSchemaVersion || fileRec.Schema != ReceiptSchemaVersion {
				t.Fatalf("unexpected schema: stdout=%q file=%q", stdoutRec.Schema, fileRec.Schema)
			}
			if stdoutRec.Command != "push" || stdoutRec.Status != "ok" || stdoutRec.IngestStatus != hdrStatus {
				t.Fatalf("unexpected receipt status/ingest_status: %+v", stdoutRec)
			}
			if stdoutRec.RunID != wantRunID || stdoutRec.Sequence != 1798089600123 || stdoutRec.Target != "ci/v1/production/api" {
				t.Fatalf("unexpected receipt identity/sequence: %+v", stdoutRec)
			}
			if stdoutRec.Coverage != "app_only" || stdoutRec.ExitCode != 0 || stdoutRec.Retryable {
				t.Fatalf("unexpected receipt metadata: %+v", stdoutRec)
			}
			if stdoutRec.Components == nil || stdoutRec.Components.Total != 2 || stdoutRec.Components.Application != 2 || stdoutRec.Components.OperatingSystem != 0 || stdoutRec.Components.Omitted < 1 {
				t.Fatalf("unexpected components: %+v", stdoutRec.Components)
			}
			if !strings.HasPrefix(stdoutRec.InventoryDigest, "sha256:") || len(stdoutRec.InventoryDigest) != len("sha256:")+64 {
				t.Fatalf("invalid inventory_digest: %q", stdoutRec.InventoryDigest)
			}
			if firstDigest == "" {
				firstDigest = stdoutRec.InventoryDigest
			} else if stdoutRec.InventoryDigest != firstDigest {
				t.Fatalf("inventory_digest not deterministic: got %q want %q", stdoutRec.InventoryDigest, firstDigest)
			}

			// Verify ZERO leakage of private package name or API key in receipt or stdout.
			combined := out.String() + string(fileBytes)
			if strings.Contains(combined, "@acme/internal") || strings.Contains(combined, apiKey) {
				t.Fatalf("receipt leaked private package or API key:\n%s", combined)
			}

			// Verify no leftover temp files in receipt directory.
			entries, _ := os.ReadDir(filepath.Dir(receiptFile))
			if len(entries) != 1 || entries[0].Name() != "receipt.json" {
				t.Fatalf("unexpected temp files left in receipt dir: %v", entries)
			}
		})
	}

	// Verify symlink receipt target is rejected cleanly.
	symDir := t.TempDir()
	realTarget := filepath.Join(symDir, "real.json")
	symTarget := filepath.Join(symDir, "sym.json")
	_ = os.WriteFile(realTarget, []byte("keep"), 0o600)
	if runtime.GOOS != "windows" {
		if err := os.Symlink(realTarget, symTarget); err == nil {
			if err := writeReceiptAtomic(symTarget, Receipt{Schema: ReceiptSchemaVersion}); err == nil {
				t.Fatalf("expected symlink receipt target to be refused")
			}
		}
	}
}

func TestPushDocumentedExitCodesAndPrivacyRedaction(t *testing.T) {
	prevSleeps := ingestRetrySleeps
	ingestRetrySleeps = []time.Duration{time.Millisecond}
	defer func() { ingestRetrySleeps = prevSleeps }()

	t.Setenv("GOENV", filepath.Join(t.TempDir(), "go.env"))
	t.Setenv("GOPRIVATE", "")
	t.Setenv("GONOPROXY", "")
	t.Setenv("GONOSUMDB", "")

	cleanRepo := setupSimpleNpmRepo(t, false)
	privRepo := setupSimpleNpmRepo(t, true)
	apiKey := testIngestAPIKey(0xA2)
	env := testEnvMap(map[string]string{"PATKP_API_KEY": apiKey})

	// Exit 2: invalid --output, invalid --run-id, missing PATKP_API_KEY.
	for _, tc := range []struct {
		name string
		args []string
		e    Env
	}{
		{"bad_output", []string{"--name", "svc", "--repo", cleanRepo, "--output", "yaml", "--review"}, env},
		{"bad_run_id", []string{"--name", "svc", "--repo", cleanRepo, "--run-id", "not-a-uuid", "--output", "json", "--review"}, env},
		{"missing_key", []string{"--name", "svc", "--repo", cleanRepo, "--output", "json"}, testEnvMap(nil)},
	} {
		t.Run("exit2_"+tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			if code := PushMain(context.Background(), tc.args, &out, &errOut, tc.e); code != ExitInvalidArgs {
				t.Fatalf("%s: exit=%d want %d (stderr=%q)", tc.name, code, ExitInvalidArgs, errOut.String())
			}
		})
	}

	// Exit 3: incomplete discovery (--max-depth exceeded).
	deepRepo := setupSimpleNpmRepo(t, false)
	_ = os.MkdirAll(filepath.Join(deepRepo, "a", "b", "c", "d"), 0o700)
	{
		var out, errOut bytes.Buffer
		code := PushMain(context.Background(), []string{"--name", "svc", "--repo", deepRepo, "--max-depth", "2", "--output", "json", "--review"}, &out, &errOut, env)
		if code != ExitIncompleteDiscovery {
			t.Fatalf("incomplete discovery exit=%d want %d", code, ExitIncompleteDiscovery)
		}
		var rec Receipt
		if err := json.Unmarshal(out.Bytes(), &rec); err != nil || rec.ExitCode != ExitIncompleteDiscovery || rec.ErrorCode != "incomplete_discovery" || rec.Retryable {
			t.Fatalf("unexpected exit 3 receipt: %+v (%v)", rec, err)
		}
	}

	// Exit 4 (401), Exit 5 (403), Exit 6 (429, 503, 409 targeted_in_progress), Exit 9 (409 ignored/scope_mismatch).
	httpCases := []struct {
		name          string
		httpCode      int
		body          string
		wantExit      int
		wantRetryable bool
		wantErrCode   string
	}{
		{"http_401", http.StatusUnauthorized, `{"status":"unauthorized"}`, ExitAuthFailure, false, "auth_failed"},
		{"http_403", http.StatusForbidden, `{"status":"forbidden"}`, ExitAuthzFailure, false, "authz_failed"},
		{"http_429_rate", http.StatusTooManyRequests, `{"status":"rate_limited"}`, ExitRetryable, true, "rate_limited"},
		{"http_503", http.StatusServiceUnavailable, `{"status":"unavailable"}`, ExitRetryable, true, "http_503"},
		{"http_409_retryable", http.StatusConflict, `{"status":"targeted_in_progress"}`, ExitRetryable, true, "targeted_in_progress"},
		{"http_409_ignored", http.StatusConflict, `{"status":"ignored"}`, ExitConflict, false, "ignored"},
		{"http_409_scope_mismatch", http.StatusConflict, `{"status":"scope_mismatch"}`, ExitConflict, false, "scope_mismatch"},
	}
	for _, tc := range httpCases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.httpCode)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			caFile := writeTestServerCA(t, srv)
			var out, errOut bytes.Buffer
			code := PushMain(context.Background(), []string{
				"--name", "svc", "--repo", cleanRepo, "--output", "json", "--ci",
				"--url", srv.URL, "--ca", caFile,
			}, &out, &errOut, env)
			if code != tc.wantExit {
				t.Fatalf("%s: exit=%d want %d (stderr=%q)", tc.name, code, tc.wantExit, errOut.String())
			}
			var rec Receipt
			if err := json.Unmarshal(out.Bytes(), &rec); err != nil {
				t.Fatalf("%s: invalid json stdout: %v\n%s", tc.name, err, out.String())
			}
			if rec.ExitCode != tc.wantExit || rec.Retryable != tc.wantRetryable || rec.ErrorCode != tc.wantErrCode || rec.Status != "error" {
				t.Fatalf("%s: unexpected receipt: %+v", tc.name, rec)
			}
		})
	}

	// Exit 8: privacy policy violation (--strict-held without --ci AND missing GOPRIVATE) — NEVER leak private names into receipt!
	{
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Error("HTTP request should not be sent on privacy policy violation")
			w.WriteHeader(http.StatusNoContent)
		}))
		defer srv.Close()
		caFile := writeTestServerCA(t, srv)
		receiptFile := filepath.Join(t.TempDir(), "priv-receipt.json")
		var out, errOut bytes.Buffer
		// Note: intentionally NOT passing --ci so stderr names @acme/internal,
		// while receipt + JSON stdout MUST still redact private package names!
		code := PushMain(context.Background(), []string{
			"--name", "svc", "--repo", privRepo, "--strict-held", "--output", "json", "--receipt", receiptFile,
			"--url", srv.URL, "--ca", caFile,
		}, &out, &errOut, env)
		if code != ExitPrivacyViolation {
			t.Fatalf("--strict-held exit=%d want %d", code, ExitPrivacyViolation)
		}
		recBytes, _ := os.ReadFile(receiptFile)
		if strings.Contains(out.String(), "@acme/internal") || strings.Contains(string(recBytes), "@acme/internal") {
			t.Fatalf("receipt or JSON stdout leaked private package name:\nstdout=%s\nfile=%s", out.String(), string(recBytes))
		}
	}
	{
		goRepo := t.TempDir()
		_ = os.WriteFile(filepath.Join(goRepo, "go.mod"), []byte("module github.com/public/app\n\ngo 1.22\n\nrequire golang.org/x/text v0.16.0\n"), 0o600)
		t.Setenv("GOPRIVATE", "git.secretcorp.internal/*")
		var out, errOut bytes.Buffer
		code := PushMain(context.Background(), []string{"--name", "go-svc", "--repo", goRepo, "--output", "json", "--review"}, &out, &errOut, env)
		if code != ExitPrivacyViolation {
			t.Fatalf("missing GOPRIVATE exit=%d want %d (stderr=%q)", code, ExitPrivacyViolation, errOut.String())
		}
		if strings.Contains(out.String(), "git.secretcorp.internal") {
			t.Fatalf("JSON receipt leaked GOPRIVATE pattern: %s", out.String())
		}
	}
}

func TestK8sSyncReceiptMultiTargetAndExit7(t *testing.T) {
	prevSleeps := ingestRetrySleeps
	ingestRetrySleeps = []time.Duration{time.Millisecond}
	defer func() { ingestRetrySleeps = prevSleeps }()

	const regHost = "reg.k8s-rec.test"
	manAMD64Dig, _, _ := setupMockOCIRegistry(t, regHost)
	imgAMD64 := "containerd://" + regHost + "/org/api@" + manAMD64Dig

	prevK8s := k8sOpts
	defer func() { k8sOpts = prevK8s }()
	k8sOpts = k8s.Options{KubectlBin: writeTestKubectl(t, fmt.Sprintf(`
case "$*" in
  *"get namespace kube-system -o json"*) echo '{"metadata":{"name":"kube-system","uid":"uid-rec"}}' ;;
  *"get pods"*)
    cat <<'EOF'
{"items":[
  {"metadata":{"name":"api-1","namespace":"prod","ownerReferences":[{"kind":"Deployment","name":"api","controller":true}]},"spec":{"nodeName":"n1"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"name":"app","imageID":"%s","ready":true}]}},
  {"metadata":{"name":"web-1","namespace":"prod","ownerReferences":[{"kind":"Deployment","name":"web","controller":true}]},"spec":{"nodeName":"n1"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"name":"app","imageID":"%s","ready":true}]}}
]}
EOF
    ;;
  *"get node n1"*) echo '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}' ;;
  *"get deployment does-not-exist"*) echo 'Error from server (NotFound): deployments.apps "does-not-exist" not found' >&2; exit 1 ;;
esac
`, imgAMD64, imgAMD64))}

	var mu sync.Mutex
	var gotRunIDs []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body ingestBody
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &body)
		mu.Lock()
		gotRunIDs = append(gotRunIDs, body.Run)
		mu.Unlock()
		w.Header().Set("X-PK-Ingest-Status", "accepted")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	caFile := writeTestServerCA(t, srv)
	apiKey := testIngestAPIKey(0xA3)
	env := testEnvMap(map[string]string{"PATKP_API_KEY": apiKey})
	receiptFile := filepath.Join(t.TempDir(), "k8s-receipt.json")
	const baseRunID = "11111111-2222-4333-8444-555555555555"

	// 1. Multi-target fleet sync produces targets slice + aggregated OS components + deterministic per-target run_ids.
	var out, errOut bytes.Buffer
	code := K8sMain(context.Background(), []string{
		"sync", "--cluster-id", "prod-us", "--all-namespaces", "--ci",
		"--run-id", baseRunID, "--output", "json", "--receipt", receiptFile,
		"--url", srv.URL, "--ca", caFile,
	}, &out, &errOut, env)
	if code != ExitSuccess {
		t.Fatalf("k8s fleet sync exit=%d stderr=%q", code, errOut.String())
	}
	var rec Receipt
	if err := json.Unmarshal(out.Bytes(), &rec); err != nil {
		t.Fatalf("k8s stdout invalid json: %v\n%s", err, out.String())
	}
	if rec.Schema != ReceiptSchemaVersion || rec.Command != "k8s sync" || rec.Status != "ok" || rec.RunID != baseRunID {
		t.Fatalf("unexpected k8s receipt header: %+v", rec)
	}
	if len(rec.Targets) != 2 {
		t.Fatalf("expected 2 targets in receipt, got %d: %+v", len(rec.Targets), rec.Targets)
	}
	if rec.Targets[0].IngestStatus != "accepted" || rec.Targets[1].IngestStatus != "accepted" {
		t.Fatalf("expected ingest_status=accepted on targets: %+v", rec.Targets)
	}
	if rec.Targets[0].RunID == rec.Targets[1].RunID {
		t.Fatalf("multi-target derived run_ids should be distinct: %+v", rec.Targets)
	}
	if rec.Components == nil || rec.Components.OperatingSystem == 0 || rec.Components.Total != rec.Components.OperatingSystem {
		t.Fatalf("expected OS components in k8s receipt: %+v", rec.Components)
	}

	// 2. Targeted workload with no running pods exits 7 (ExitWorkloadUnavailable).
	out.Reset()
	errOut.Reset()
	code = K8sMain(context.Background(), []string{
		"sync", "--cluster-id", "prod-us", "--namespace", "prod",
		"--workload", "deployment/does-not-exist", "--output", "json",
		"--url", srv.URL, "--ca", caFile,
	}, &out, &errOut, env)
	if code != ExitWorkloadUnavailable {
		t.Fatalf("no running pods exit=%d want %d (stderr=%q)", code, ExitWorkloadUnavailable, errOut.String())
	}
	var errRec Receipt
	if err := json.Unmarshal(out.Bytes(), &errRec); err != nil || errRec.ExitCode != ExitWorkloadUnavailable || errRec.ErrorCode != "workload_unavailable" {
		t.Fatalf("unexpected exit 7 receipt: %+v (%v)", errRec, err)
	}
}

func TestAuthTestCommand(t *testing.T) {
	apiKey := testIngestAPIKey(0xB1)
	env := testEnvMap(map[string]string{"PATKP_API_KEY": apiKey})

	// 1. 200 OK project key with expires_at (both text & json).
	var gotMethod, gotPath, gotAuth string
	var gotBodyLen int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		gotBodyLen = len(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","key_prefix":"pk_api_test","scope_kind":"project","grants":["ingest:write","ingest:prune"],"expires_at":"2027-06-01T00:00:00Z"}`))
	}))
	defer srv.Close()
	caFile := writeTestServerCA(t, srv)

	var out, errOut bytes.Buffer
	code := AuthMain(context.Background(), []string{"test", "--url", srv.URL, "--ca", caFile, "--output", "json"}, &out, &errOut, env)
	if code != ExitSuccess {
		t.Fatalf("auth test 200 exit=%d stderr=%q", code, errOut.String())
	}
	if gotMethod != http.MethodPost || gotPath != "/v1/ingest/check" || gotAuth != "Bearer "+apiKey || gotBodyLen != 0 {
		t.Fatalf("unexpected wire request: method=%s path=%s bodyLen=%d", gotMethod, gotPath, gotBodyLen)
	}
	var rep AuthTestReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, out.String())
	}
	if !rep.OK || rep.KeyPrefix != "pk_api_test" || rep.ScopeKind != "project" || len(rep.Grants) != 2 || rep.Grants[0] != "ingest:write" || rep.ExpiresAt != "2027-06-01T00:00:00Z" || rep.ExitCode != 0 {
		t.Fatalf("unexpected auth report: %+v", rep)
	}
	if strings.Contains(out.String(), apiKey) || strings.Contains(errOut.String(), apiKey) {
		t.Fatalf("auth test leaked API key")
	}

	// Text output check.
	out.Reset()
	errOut.Reset()
	if c := AuthMain(context.Background(), []string{"test", "--url", srv.URL, "--ca", caFile}, &out, &errOut, env); c != ExitSuccess || !strings.Contains(out.String(), "scope_kind: project") || !strings.Contains(out.String(), "grants: ingest:write, ingest:prune") {
		t.Fatalf("auth test text failed: code=%d out=%q err=%q", c, out.String(), errOut.String())
	}

	// 2. HTTP 401 -> exit 4, HTTP 403 -> exit 5, HTTP 429 -> exit 6, HTTP 503 -> exit 6.
	for _, tc := range []struct {
		name     string
		status   int
		wantExit int
		retry    bool
	}{
		{"401_unauthorized", http.StatusUnauthorized, ExitAuthFailure, false},
		{"403_forbidden", http.StatusForbidden, ExitAuthzFailure, false},
		{"429_rate_limit", http.StatusTooManyRequests, ExitRetryable, true},
		{"503_unavailable", http.StatusServiceUnavailable, ExitRetryable, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
			}))
			defer s.Close()
			ca := writeTestServerCA(t, s)
			var o, eo bytes.Buffer
			c := AuthMain(context.Background(), []string{"test", "--url", s.URL, "--ca", ca, "--output", "json"}, &o, &eo, env)
			if c != tc.wantExit {
				t.Fatalf("%s: exit=%d want %d", tc.name, c, tc.wantExit)
			}
			var r AuthTestReport
			if err := json.Unmarshal(o.Bytes(), &r); err != nil || r.Retryable != tc.retry || r.OK {
				t.Fatalf("%s: unexpected report %+v (%v)", tc.name, r, err)
			}
		})
	}

	// 3b. Network error (closed server) -> exit 6 retryable.
	closedSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closedCA := writeTestServerCA(t, closedSrv)
	closedURL := closedSrv.URL
	closedSrv.Close()
	{
		var o, eo bytes.Buffer
		c := AuthMain(context.Background(), []string{"test", "--url", closedURL, "--ca", closedCA, "--output", "json"}, &o, &eo, env)
		if c != ExitRetryable {
			t.Fatalf("auth test closed server exit=%d want %d", c, ExitRetryable)
		}
		var r AuthTestReport
		if err := json.Unmarshal(o.Bytes(), &r); err != nil || !r.Retryable || r.OK {
			t.Fatalf("unexpected network error report: %+v (%v)", r, err)
		}
	}

	// 4. Missing/malformed PATKP_API_KEY and --api-key flag refusal -> exit 2 without echoing secret.
	for _, tc := range []struct {
		name string
		args []string
		e    Env
	}{
		{"missing_key", []string{"test", "--url", srv.URL, "--ca", caFile}, testEnvMap(nil)},
		{"malformed_key", []string{"test", "--url", srv.URL, "--ca", caFile}, testEnvMap(map[string]string{"PATKP_API_KEY": "bad-key"})},
		{"api_key_flag", []string{"test", "--api-key=" + apiKey}, env},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var o, eo bytes.Buffer
			if c := AuthMain(context.Background(), tc.args, &o, &eo, tc.e); c != ExitInvalidArgs {
				t.Fatalf("%s: exit=%d want 2", tc.name, c)
			}
			if strings.Contains(o.String()+eo.String(), apiKey) {
				t.Fatalf("%s: leaked API key", tc.name)
			}
		})
	}
}

func TestDoctorOfflineRepoK8sAndAuth(t *testing.T) {
	t.Setenv("GOENV", filepath.Join(t.TempDir(), "go.env"))
	t.Setenv("GOPRIVATE", "")
	t.Setenv("GONOPROXY", "")
	t.Setenv("GONOSUMDB", "")

	repoDir := setupSimpleNpmRepo(t, true)

	// 1. Offline doctor with --repo (zero network calls even if --url points at unreachable host).
	var out, errOut bytes.Buffer
	code := DoctorMain(context.Background(), []string{"--repo", repoDir, "--output", "json"}, &out, &errOut, testEnvMap(nil))
	if code != ExitSuccess {
		t.Fatalf("doctor --repo exit=%d stderr=%q stdout=%s", code, errOut.String(), out.String())
	}
	var rep DoctorReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("doctor json decode failed: %v\n%s", err, out.String())
	}
	if !rep.OK || !rep.Offline || rep.Repo == nil || rep.Repo.ManifestsFound != 1 || rep.Repo.Config.Status != "absent" {
		t.Fatalf("unexpected doctor repo report: %+v", rep)
	}
	if rep.Repo.Privacy == nil || rep.Repo.Privacy.PublicCount != 2 || rep.Repo.Privacy.HeldCount != 2 {
		t.Fatalf("unexpected doctor privacy summary: %+v", rep.Repo.Privacy)
	}
	if len(rep.Repo.Privacy.PotentialOrgPrefixes) != 2 {
		t.Fatalf("expected 2 potential org prefixes (@acme/*, @myorg/*), got %+v", rep.Repo.Privacy.PotentialOrgPrefixes)
	}
	// Verify text output renders cleanly too.
	out.Reset()
	errOut.Reset()
	if c := DoctorMain(context.Background(), []string{"--repo", repoDir}, &out, &errOut, testEnvMap(nil)); c != ExitSuccess || !strings.Contains(out.String(), "offline (zero network calls)") {
		t.Fatalf("doctor text output failed: code=%d out=%q", c, out.String())
	}

	// 2. Invalid .patkp.json reported with exit 2.
	_ = os.WriteFile(filepath.Join(repoDir, ".patkp.json"), []byte(`{"bad_field":true}`), 0o600)
	out.Reset()
	errOut.Reset()
	code = DoctorMain(context.Background(), []string{"--repo", repoDir, "--output", "json"}, &out, &errOut, testEnvMap(nil))
	if code != ExitInvalidArgs {
		t.Fatalf("doctor invalid .patkp.json exit=%d want 2", code)
	}
	var badRep DoctorReport
	_ = json.Unmarshal(out.Bytes(), &badRep)
	if badRep.Repo == nil || badRep.Repo.Config.Status != "invalid" || !strings.Contains(badRep.Repo.Config.Error, "unknown property") {
		t.Fatalf("unexpected invalid config doctor report: %+v", badRep.Repo)
	}
	_ = os.Remove(filepath.Join(repoDir, ".patkp.json"))

	// 3. --k8s check verifies read-only kubectl access and NEVER touches Secret objects.
	prevK8s := k8sOpts
	defer func() { k8sOpts = prevK8s }()
	secretLog := filepath.Join(t.TempDir(), "kubectl-calls.log")
	k8sOpts = k8s.Options{KubectlBin: writeTestKubectl(t, fmt.Sprintf(`
echo "$*" >> %q
case "$*" in
  *"config get-contexts"*) echo "prod-ctx" ;;
  *"config current-context"*) echo "prod-ctx" ;;
  *"get namespace kube-system -o json"*) echo '{"metadata":{"name":"kube-system","uid":"uid-doc"}}' ;;
  *) exit 1 ;;
esac
`, secretLog))}

	out.Reset()
	errOut.Reset()
	code = DoctorMain(context.Background(), []string{"--k8s", "--output", "json"}, &out, &errOut, testEnvMap(nil))
	if code != ExitSuccess {
		t.Fatalf("doctor --k8s exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var k8sRep DoctorReport
	_ = json.Unmarshal(out.Bytes(), &k8sRep)
	if k8sRep.K8s == nil || !k8sRep.K8s.KubectlFound || k8sRep.K8s.CurrentContext != "prod-ctx" || !k8sRep.K8s.ClusterReachable || !k8sRep.K8s.ClusterUIDReadable {
		t.Fatalf("unexpected doctor k8s report: %+v", k8sRep.K8s)
	}
	calls, _ := os.ReadFile(secretLog)
	if strings.Contains(strings.ToLower(string(calls)), "secret") {
		t.Fatalf("doctor --k8s must NEVER read Kubernetes Secrets: %s", string(calls))
	}

	// 4. --check-auth calls POST /v1/ingest/check.
	authSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","scope_kind":"source"}`))
	}))
	defer authSrv.Close()
	caFile := writeTestServerCA(t, authSrv)
	apiKey := testIngestAPIKey(0xB2)
	out.Reset()
	errOut.Reset()
	code = DoctorMain(context.Background(), []string{"--check-auth", "--url", authSrv.URL, "--ca", caFile, "--output", "json"}, &out, &errOut, testEnvMap(map[string]string{"PATKP_API_KEY": apiKey}))
	if code != ExitSuccess {
		t.Fatalf("doctor --check-auth exit=%d stdout=%s", code, out.String())
	}
	var authRep DoctorReport
	_ = json.Unmarshal(out.Bytes(), &authRep)
	if authRep.Offline || authRep.Auth == nil || !authRep.Auth.OK || authRep.Auth.ScopeKind != "source" {
		t.Fatalf("unexpected doctor --check-auth report: %+v", authRep)
	}
}

func TestPrivacyCheckInitAndExplain(t *testing.T) {
	t.Setenv("GOENV", filepath.Join(t.TempDir(), "go.env"))
	t.Setenv("GOPRIVATE", "")
	t.Setenv("GONOPROXY", "")
	t.Setenv("GONOSUMDB", "")

	repoDir := setupSimpleNpmRepo(t, true)
	// Also add a go.mod with same-org module to verify Go same-org detection + init recommendations.
	goMod := "module github.com/acme/api\n\ngo 1.22\n\nrequire (\n\tgithub.com/acme/shared v1.0.0\n\tgolang.org/x/text v0.16.0\n)\n"
	_ = os.WriteFile(filepath.Join(repoDir, "go.mod"), []byte(goMod), 0o600)

	// 1. `patkp privacy check --repo DIR --output json`
	var out, errOut bytes.Buffer
	code := PrivacyMain(context.Background(), []string{"check", "--repo", repoDir, "--output", "json"}, &out, &errOut, testEnvMap(nil))
	if code != ExitSuccess {
		t.Fatalf("privacy check exit=%d stderr=%q", code, errOut.String())
	}
	var checkRep PrivacyCheckReport
	if err := json.Unmarshal(out.Bytes(), &checkRep); err != nil {
		t.Fatalf("privacy check invalid json: %v\n%s", err, out.String())
	}
	if checkRep.PublicCount < 3 || checkRep.HeldCount < 2 {
		t.Fatalf("unexpected privacy check counts: %+v", checkRep)
	}
	foundAcmeNpm, foundAcmeGo, foundMyOrg := false, false, false
	for _, s := range checkRep.PotentialOrgPrefixes {
		switch s.Prefix {
		case "@acme/*":
			foundAcmeNpm = true
		case "github.com/acme/*":
			foundAcmeGo = true
		case "@myorg/*":
			foundMyOrg = true
		}
	}
	if !foundAcmeNpm || !foundAcmeGo || !foundMyOrg {
		t.Fatalf("expected @acme/*, github.com/acme/*, and @myorg/* suggestions, got: %+v", checkRep.PotentialOrgPrefixes)
	}

	// 2. `patkp privacy init --repo DIR` creates valid .patkp.json with $schema and refuses overwrite without --force.
	out.Reset()
	errOut.Reset()
	code = PrivacyMain(context.Background(), []string{"init", "--repo", repoDir, "--env", "production", "--output", "json"}, &out, &errOut, testEnvMap(nil))
	if code != ExitSuccess {
		t.Fatalf("privacy init exit=%d stderr=%q", code, errOut.String())
	}
	cfgPath := filepath.Join(repoDir, ".patkp.json")
	rawCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read generated .patkp.json: %v", err)
	}
	if !strings.Contains(string(rawCfg), patkpConfigSchemaURL) {
		t.Fatalf("generated .patkp.json missing $schema: %s", string(rawCfg))
	}
	// Verify loadRepoPatkpConfig cleanly accepts the generated .patkp.json with $schema!
	loadedCfg, err := loadRepoPatkpConfig(repoDir)
	if err != nil {
		t.Fatalf("loadRepoPatkpConfig rejected generated .patkp.json: %v", err)
	}
	if loadedCfg.Schema != patkpConfigSchemaURL || loadedCfg.Env != "production" || len(loadedCfg.PrivatePatterns) < 2 {
		t.Fatalf("unexpected loaded .patkp.json: %+v", loadedCfg)
	}

	// Refuse overwrite without --force.
	out.Reset()
	errOut.Reset()
	if c := PrivacyMain(context.Background(), []string{"init", "--repo", repoDir}, &out, &errOut, testEnvMap(nil)); c != ExitInvalidArgs {
		t.Fatalf("privacy init without --force exit=%d want 2", c)
	}
	// Overwrite with --force succeeds.
	out.Reset()
	errOut.Reset()
	if c := PrivacyMain(context.Background(), []string{"init", "--repo", repoDir, "--force"}, &out, &errOut, testEnvMap(nil)); c != ExitSuccess {
		t.Fatalf("privacy init --force exit=%d stderr=%q", c, errOut.String())
	}

	// Non-string $schema is rejected cleanly.
	if _, err := decodeRepoPatkpConfig([]byte(`{"$schema":123}`)); err == nil || !strings.Contains(err.Error(), `invalid type for "$schema"`) {
		t.Fatalf("expected invalid type error for numeric $schema, got: %v", err)
	}

	// 3. `patkp privacy explain <package>` evaluates all rule sources and supports positional arg before flags.
	t.Setenv("GOPRIVATE", "git.envcorp.example/*")
	explainCases := []struct {
		name           string
		args           []string
		wantClass      string
		wantSource     string
		wantRuleSubstr string
	}{
		{
			name:           "cli_flag_precedence",
			args:           []string{"explain", "@custom/pkg", "--repo", repoDir, "--private", "@custom/*", "--output", "json"},
			wantClass:      "held_local",
			wantSource:     "cli_flag",
			wantRuleSubstr: "@custom/*",
		},
		{
			name:           "patkp_json_pattern",
			args:           []string{"explain", "npm/@acme/internal", "--repo", repoDir, "--output", "json"},
			wantClass:      "held_local",
			wantSource:     "patkp_json",
			wantRuleSubstr: "@acme/*",
		},
		{
			name:           "go_env_goprivate",
			args:           []string{"explain", "git.envcorp.example/lib", "--output", "json"},
			wantClass:      "held_local",
			wantSource:     "go_env",
			wantRuleSubstr: "git.envcorp.example/*",
		},
		{
			name:           "builtin_internal_host",
			args:           []string{"explain", "golang/git.corp.internal/svc", "--output", "json"},
			wantClass:      "held_local",
			wantSource:     "builtin",
			wantRuleSubstr: "builtin",
		},
		{
			name:           "public_package",
			args:           []string{"explain", "npm/lodash@4.17.21", "--repo", repoDir, "--output", "json"},
			wantClass:      "public_send",
			wantSource:     "builtin_public",
			wantRuleSubstr: "public",
		},
		{
			name:           "flags_before_positional_local_workspace",
			args:           []string{"explain", "--repo", repoDir, "--output", "json", "npm/demo-svc"},
			wantClass:      "held_local",
			wantSource:     "local_workspace",
			wantRuleSubstr: "npm/demo-svc",
		},
	}
	for _, tc := range explainCases {
		t.Run(tc.name, func(t *testing.T) {
			var o, eo bytes.Buffer
			c := PrivacyMain(context.Background(), tc.args, &o, &eo, testEnvMap(nil))
			if c != ExitSuccess {
				t.Fatalf("%s: exit=%d stderr=%q", tc.name, c, eo.String())
			}
			var er PrivacyExplainReport
			if err := json.Unmarshal(o.Bytes(), &er); err != nil {
				t.Fatalf("%s: invalid json: %v\n%s", tc.name, err, o.String())
			}
			if er.Classification != tc.wantClass || er.RuleSource != tc.wantSource || !strings.Contains(er.MatchedRule, tc.wantRuleSubstr) {
				t.Fatalf("%s: got %+v, want class=%s source=%s rule~=%s", tc.name, er, tc.wantClass, tc.wantSource, tc.wantRuleSubstr)
			}
		})
	}
}

func TestPushExplicitManifestInvalidArgsExitCode(t *testing.T) {
	repoDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("# docs\n"), 0o600); err != nil {
		t.Fatalf("write README: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(repoDir, "subdir"), 0o755); err != nil {
		t.Fatalf("mkdir subdir: %v", err)
	}
	for _, bad := range []string{"missing.lock", "README.md", "subdir"} {
		var out, errOut bytes.Buffer
		c := PushMain(context.Background(), []string{
			"--name", "app", "--repo", repoDir, "--manifest", bad, "--review",
		}, &out, &errOut, testEnvMap(nil))
		if c != ExitInvalidArgs {
			t.Fatalf("--manifest %s exit=%d want %d (stderr=%q)", bad, c, ExitInvalidArgs, errOut.String())
		}
	}
}
