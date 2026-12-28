package collect

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PatchKeep/collectors/internal/container"
	"github.com/PatchKeep/collectors/internal/k8s"
)

func setupMockBatchOCIRegistry(t *testing.T, regHost string) (manDig string, blobFetches *atomic.Int32) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	osRel := []byte("ID=alpine\nVERSION_ID=3.22.1\n")
	_ = tw.WriteHeader(&tar.Header{Name: "etc/os-release", Mode: 0o644, Size: int64(len(osRel))})
	_, _ = tw.Write(osRel)
	apkDB := []byte("P:openssl\nV:3.5.4-r0\no:openssl\n\n")
	_ = tw.WriteHeader(&tar.Header{Name: "lib/apk/db/installed", Mode: 0o644, Size: int64(len(apkDB))})
	_, _ = tw.Write(apkDB)
	_ = tw.Close()
	_ = gz.Close()
	layerBytes := buf.Bytes()
	layerSum := sha256.Sum256(layerBytes)
	layerDig := "sha256:" + hex.EncodeToString(layerSum[:])

	cfgBytes := []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":["` + layerDig + `"]}}`)
	cfgSum := sha256.Sum256(cfgBytes)
	cfgDig := "sha256:" + hex.EncodeToString(cfgSum[:])

	manBytes := []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":%q,"size":%d},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":%q,"size":%d}]}`,
		cfgDig, len(cfgBytes), layerDig, len(layerBytes)))
	manSum := sha256.Sum256(manBytes)
	manDig = "sha256:" + hex.EncodeToString(manSum[:])

	fetches := &atomic.Int32{}
	regHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/org/app/manifests/" + manDig:
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			_, _ = w.Write(manBytes)
		case "/v2/org/app/blobs/" + cfgDig:
			_, _ = w.Write(cfgBytes)
		case "/v2/org/app/blobs/" + layerDig:
			fetches.Add(1)
			_, _ = w.Write(layerBytes)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	prevOpts := containerOpts
	t.Cleanup(func() { containerOpts = prevOpts })
	containerOpts = container.Options{
		DockerConfigDir:         t.TempDir(),
		DisableCloudCLIFallback: true,
		HTTPClient: &http.Client{
			Transport: &testHostRouter{hosts: map[string]http.Handler{
				regHost: regHandler,
			}},
		},
	}
	return manDig, fetches
}

func TestParseK8sSyncManifest_YAMLAndJSONValidation(t *testing.T) {
	validYAML := `
# Batch manifest comment
version: 1
sources:
  - id: app
    repo: ./app # inline comment
    binary: "./dist/worker"
    sbom: './bom.cdx.json'
targets:
  - namespace: prod-app
    workload: deployment/exp
    container: exp
    source: app
    env: production
    exposure: internal
  -
    namespace: prod-jobs
    workload: cronjob/nightly
    container: job
`
	m, err := parseK8sSyncManifest([]byte(validYAML))
	if err != nil {
		t.Fatalf("valid YAML rejected: %v", err)
	}
	if m.Version != 1 || len(m.Sources) != 1 || m.Sources[0].ID != "app" || m.Sources[0].Repo != "./app" ||
		m.Sources[0].Binary != "./dist/worker" || m.Sources[0].SBOM != "./bom.cdx.json" || len(m.Targets) != 2 {
		t.Fatalf("unexpected parsed YAML manifest: %+v", m)
	}

	validJSON := `{"version":1,"sources":[{"id":"app","repo":"./app"}],"targets":[{"namespace":"prod-app","workload":"deployment/exp","container":"exp","source":"app","env":"production","exposure":"internal"}]}`
	mj, err := parseK8sSyncManifest([]byte(validJSON))
	if err != nil || mj.Version != 1 || len(mj.Targets) != 1 || mj.Targets[0].Source != "app" {
		t.Fatalf("valid JSON failed: %+v err=%v", mj, err)
	}

	badCases := []struct {
		name string
		raw  string
		want string
	}{
		{"missing_version", "targets:\n  - namespace: ns\n    workload: deployment/a\n", "version must be 1"},
		{"wrong_version", "version: 2\ntargets:\n  - namespace: ns\n    workload: deployment/a\n", "version must be 1"},
		{"unknown_top_key", "version: 1\nextra: foo\ntargets:\n  - namespace: ns\n    workload: deployment/a\n", "unknown top-level key"},
		{"unknown_source_key", "version: 1\nsources:\n  - id: s1\n    repo: .\n    bogus: 1\ntargets:\n  - namespace: ns\n    workload: deployment/a\n", "unknown source key"},
		{"unknown_target_key", "version: 1\ntargets:\n  - namespace: ns\n    workload: deployment/a\n    bogus: 1\n", "unknown target key"},
		{"dup_source_id", "version: 1\nsources:\n  - id: s1\n    repo: ./a\n  - id: s1\n    repo: ./b\ntargets:\n  - namespace: ns\n    workload: deployment/a\n", "duplicate source id"},
		{"unknown_source_ref", "version: 1\nsources:\n  - id: s1\n    repo: ./a\ntargets:\n  - namespace: ns\n    workload: deployment/a\n    source: missing\n", "unknown source"},
		{"empty_targets", "version: 1\nsources:\n  - id: s1\n    repo: ./a\ntargets: []\n", "at least one entry"},
		{"bad_env", "version: 1\ntargets:\n  - namespace: ns\n    workload: deployment/a\n    env: bogus\n", "invalid env"},
		{"bad_platform", "version: 1\ntargets:\n  - namespace: ns\n    workload: deployment/a\n    platform: linux-amd64\n", "invalid platform"},
		{"tabs_indent", "version: 1\ntargets:\n\t- namespace: ns\n", "tabs are not allowed"},
		{"json_unknown_key", `{"version":1,"bogus":true,"targets":[{"namespace":"ns","workload":"deployment/a"}]}`, "unknown property"},
	}
	for _, tc := range badCases {
		if _, err := parseK8sSyncManifest([]byte(tc.raw)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("case %s: got err=%v, want substring %q", tc.name, err, tc.want)
		}
	}

	mFile := filepath.Join(t.TempDir(), "patchkeep.yaml")
	_ = os.WriteFile(mFile, []byte(validYAML), 0o600)
	for _, badArgs := range [][]string{
		{"sync", "--manifest", mFile, "--workload", "deployment/api"},
		{"sync", "--manifest", mFile, "--all-namespaces"},
		{"sync", "--manifest", mFile, "--namespace", "prod-app"},
		{"sync", "--manifest", mFile, "--prune-missing"},
		{"sync", "--manifest", mFile, "--concurrency", "0"},
		{"sync", "--manifest", mFile, "--concurrency", "17"},
		{"sync", "--manifest", mFile, "--manifest", mFile},
		{"sync", "--all-namespaces", "--concurrency", "2"},
		{"sync", "--all-namespaces", "--resolve-template-tags", "--no-resolve-template-tags"},
		{"sync", "--all-namespaces", "--include-suspended"},
	} {
		var out, errOut bytes.Buffer
		if c := K8sMain(context.Background(), badArgs, &out, &errOut, testEnvMap(nil)); c != ExitInvalidArgs {
			t.Errorf("args %v: got exit %d, want %d (stderr=%q)", badArgs, c, ExitInvalidArgs, errOut.String())
		}
	}
}

func TestK8sSyncManifest_FiveTargetsSharedRepoAndOCICacheAndFailureIsolation(t *testing.T) {
	prevSleeps := ingestRetrySleeps
	ingestRetrySleeps = []time.Duration{time.Millisecond}
	defer func() { ingestRetrySleeps = prevSleeps }()

	const regHost = "reg.batch.test"
	manDig, blobFetches := setupMockBatchOCIRegistry(t, regHost)

	var (
		mu       sync.Mutex
		ingests  []ingestBody
		failKeys = map[string]int{}
	)
	inboundSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var body ingestBody
		_ = json.Unmarshal(b, &body)
		mu.Lock()
		code := failKeys[body.ExternalKey]
		if code == 0 {
			ingests = append(ingests, body)
		}
		mu.Unlock()
		if code != 0 {
			w.WriteHeader(code)
			_, _ = w.Write([]byte(`{"status":"denied"}`))
			return
		}
		w.Header().Set("X-PK-Ingest-Status", "accepted")
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(inboundSrv.Close)
	caFile := writeTestServerCA(t, inboundSrv)
	apiKey := testIngestAPIKey(0x50)
	env := testEnvMap(map[string]string{"PATKP_API_KEY": apiKey})

	var repoParses atomic.Int32
	prevProj := projectRepoForManifest
	projectRepoForManifest = func(ctx context.Context, repoDir string, privatePatterns []string, ciMode, rejectEmptySBOM bool, opts repoProjectOptions) (Projection, error) {
		repoParses.Add(1)
		return prevProj(ctx, repoDir, privatePatterns, ciMode, rejectEmptySBOM, opts)
	}
	t.Cleanup(func() { projectRepoForManifest = prevProj })

	workDir := t.TempDir()
	appDir := filepath.Join(workDir, "app")
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		t.Fatalf("mkdir app: %v", err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "go.mod"), []byte("module example.com/app\n\ngo 1.24.0\n\nrequire golang.org/x/text v0.21.0\n"), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}

	podCallsFile := filepath.Join(t.TempDir(), "pod-calls.txt")
	prevK8s := k8sOpts
	t.Cleanup(func() { k8sOpts = prevK8s })
	k8sOpts = k8s.Options{KubectlBin: writeTestKubectl(t, fmt.Sprintf(`
case "$*" in
  *"get pods"*"status.phase!=Running"*) echo '{"items":[]}' ;;
  *"get pods"*)
    echo call >> %q
    cat <<'EOF'
{"items":[
  {"metadata":{"name":"exp-1","namespace":"prod-app","ownerReferences":[{"kind":"Deployment","name":"svc-exp","controller":true}]},
   "spec":{"nodeName":"n-amd"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],
     "containerStatuses":[{"name":"exp","imageID":"containerd://%s/org/app@%s","ready":true}]}},
  {"metadata":{"name":"api-1","namespace":"prod-app","ownerReferences":[{"kind":"Deployment","name":"svc-api","controller":true}]},
   "spec":{"nodeName":"n-amd"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],
     "containerStatuses":[{"name":"api","imageID":"containerd://%s/org/app@%s","ready":true}]}},
  {"metadata":{"name":"web-1","namespace":"prod-app","ownerReferences":[{"kind":"Deployment","name":"svc-web","controller":true}]},
   "spec":{"nodeName":"n-amd"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],
     "containerStatuses":[{"name":"web","imageID":"containerd://%s/org/app@%s","ready":true}]}}
]}
EOF
    ;;
  *"get cronjobs"*)
    echo '{"items":[{"metadata":{"name":"nightly","namespace":"prod-app","uid":"cj-1"},"spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"job","image":"%s/org/app@%s"}]}}}}}}]}'
    ;;
  *"get deployments"*)
    echo '{"items":[{"metadata":{"name":"dr-worker","namespace":"prod-app","uid":"dep-dr"},"spec":{"replicas":0,"template":{"spec":{"containers":[{"name":"dr","image":"%s/org/app@%s"}]}}}}]}'
    ;;
  *"get statefulsets"*) echo '{"items":[]}' ;;
  *"get jobs"*)
    echo '{"items":[{"metadata":{"name":"active-single-1","namespace":"prod","ownerReferences":[{"kind":"CronJob","name":"active-single","controller":true}]}}]}'
    ;;
  *"get node n-amd"*) echo '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}' ;;
  *"get nodes"*) echo '{"items":[{"status":{"conditions":[{"type":"Ready","status":"True"}],"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}]}' ;;
  *) echo '{"items":[]}' ;;
esac
`, podCallsFile, regHost, manDig, regHost, manDig, regHost, manDig, regHost, manDig, regHost, manDig))}

	manifestPath := filepath.Join(workDir, "patchkeep.yaml")
	manifestYAML := `
version: 1
sources:
  - id: app
    repo: ./app
targets:
  - namespace: prod-app
    workload: deployment/svc-exp
    container: exp
    source: app
    env: production
    exposure: internal
  - namespace: prod-app
    workload: deployment/svc-api
    container: api
    source: app
  - namespace: prod-app
    workload: deployment/svc-web
    container: web
    source: app
  - namespace: prod-app
    workload: cronjob/nightly
    container: job
    source: app
  - namespace: prod-app
    workload: deployment/dr-worker
    container: dr
    source: app
`
	if err := os.WriteFile(manifestPath, []byte(manifestYAML), 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}

	receiptPath := filepath.Join(t.TempDir(), "batch-receipt.json")
	var out, errOut bytes.Buffer
	code := K8sMain(context.Background(), []string{
		"sync", "--manifest", manifestPath, "--cluster-id", "c-prod", "--concurrency", "4",
		"--deploy-ts", "1766700005000", "--ci", "--receipt", receiptPath,
		"--url", inboundSrv.URL, "--ca", caFile,
	}, &out, &errOut, env)
	if code != ExitSuccess {
		t.Fatalf("batch 5-target sync failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "3 running, 2 scheduled, 0 unresolved") {
		t.Fatalf("expected 3 running, 2 scheduled, 0 unresolved; got %q", out.String())
	}
	if got := repoParses.Load(); got != 1 {
		t.Fatalf("expected shared repo source to be parsed strictly ONCE, got %d", got)
	}
	if got := blobFetches.Load(); got != 1 {
		t.Fatalf("expected shared OCI digest to be fetched strictly ONCE across 5 concurrent targets, got %d", got)
	}
	podCallBytes, _ := os.ReadFile(podCallsFile)
	if lines := strings.Split(strings.TrimSpace(string(podCallBytes)), "\n"); len(lines) != 1 {
		t.Fatalf("expected 1 kubectl get pods discovery snapshot, got %d", len(lines))
	}

	rawRec, err := os.ReadFile(receiptPath)
	if err != nil {
		t.Fatalf("read batch receipt: %v", err)
	}
	var rec Receipt
	if err := json.Unmarshal(rawRec, &rec); err != nil {
		t.Fatalf("unmarshal batch receipt: %v", err)
	}
	if rec.Status != "ok" || len(rec.Targets) != 5 || rec.Components == nil || rec.Components.Application == 0 || rec.Components.OperatingSystem == 0 {
		t.Fatalf("unexpected batch receipt: %+v", rec)
	}

	mu.Lock()
	if len(ingests) != 5 {
		mu.Unlock()
		t.Fatalf("expected 5 distinct uploads, got %d", len(ingests))
	}
	seenKeys := map[string]string{}
	for _, ing := range ingests {
		seenKeys[ing.ExternalKey] = ing.EvidenceLevel
		if ing.CoverageScope != "combined" {
			mu.Unlock()
			t.Fatalf("expected combined coverage scope for %s, got %q", ing.ExternalKey, ing.CoverageScope)
		}
		if ing.IngestMode != "targeted" || !ing.ChangeReported {
			mu.Unlock()
			t.Fatalf("expected targeted change_reported=true for %s", ing.ExternalKey)
		}
		if strings.Contains(ing.ExternalKey, "/cronjob/") && !ing.IsCronJob {
			mu.Unlock()
			t.Fatalf("expected is_cronjob=true for %s", ing.ExternalKey)
		}
	}
	mu.Unlock()
	if seenKeys["k8s/v1/c-prod/prod-app/cronjob/nightly/job/linux-amd64"] != "configured_digest" ||
		seenKeys["k8s/v1/c-prod/prod-app/deployment/dr-worker/dr/linux-amd64"] != "configured_digest" ||
		seenKeys["k8s/v1/c-prod/prod-app/deployment/svc-exp/exp/linux-amd64"] != "running" {
		t.Fatalf("unexpected evidence levels across batch targets: %v", seenKeys)
	}

	// Failure isolation: 1 missing target + 1 HTTP 403 target; 4 healthy targets still upload cleanly.
	mu.Lock()
	ingests = nil
	failKeys["k8s/v1/c-prod/prod-app/deployment/svc-web/web/linux-amd64"] = http.StatusForbidden
	mu.Unlock()
	failManifest := manifestYAML + `
  - namespace: prod-app
    workload: deployment/does-not-exist
    container: ghost
    source: app
`
	failPath := filepath.Join(workDir, "patchkeep-fail.yaml")
	if err := os.WriteFile(failPath, []byte(failManifest), 0o600); err != nil {
		t.Fatalf("write fail manifest: %v", err)
	}
	out.Reset()
	errOut.Reset()
	code = K8sMain(context.Background(), []string{
		"sync", "--manifest", failPath, "--cluster-id", "c-prod", "--concurrency", "4", "--ci",
		"--url", inboundSrv.URL, "--ca", caFile,
	}, &out, &errOut, env)
	if code != ExitAuthzFailure {
		t.Fatalf("expected fatal exit %d (authz_failed) to take precedence over workload_unavailable when targets fail with 403 + missing, got %d (stdout=%q stderr=%q)", ExitAuthzFailure, code, out.String(), errOut.String())
	}
	mu.Lock()
	gotUploads := len(ingests)
	mu.Unlock()
	if gotUploads != 4 {
		t.Fatalf("healthy targets must not be aborted on sibling failure: expected 4 uploads, got %d", gotUploads)
	}
	if !strings.Contains(out.String(), "synced 4 target(s)") || !strings.Contains(out.String(), "2 failed") {
		t.Fatalf("expected 4 synced and 2 failed in summary, got %q", out.String())
	}
}

func TestK8sSyncManifest_MultiArchIndexRunningPrecedenceAndReceiptRedaction(t *testing.T) {
	prevSleeps := ingestRetrySleeps
	ingestRetrySleeps = []time.Duration{time.Millisecond}
	defer func() { ingestRetrySleeps = prevSleeps }()

	// Build a multi-arch OCI Index (amd64 + arm64/v8) and a single-arch amd64 manifest.
	const regHost = "reg.multiarch.test"
	layerBytes, layerDig := makeOCIGzipLayer(t, map[string]string{
		"etc/os-release":       "ID=alpine\nVERSION_ID=3.22.1\n",
		"lib/apk/db/installed": "P:openssl\nV:3.5.4-r0\no:openssl\n\n",
	})
	cfgAMD64 := []byte(`{"os":"linux","architecture":"amd64"}`)
	cfgARM64V8 := []byte(`{"os":"linux","architecture":"arm64","variant":"v8"}`)
	cfgAMD64Dig := sha256Hex(cfgAMD64)
	cfgARM64Dig := sha256Hex(cfgARM64V8)

	manAMD, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"config":        map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cfgAMD64Dig, "size": len(cfgAMD64)},
		"layers":        []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": layerDig, "size": len(layerBytes)}},
	})
	manARM, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"config":        map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cfgARM64Dig, "size": len(cfgARM64V8)},
		"layers":        []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": layerDig, "size": len(layerBytes)}},
	})
	manAMDDig := sha256Hex(manAMD)
	manARMDig := sha256Hex(manARM)

	idxBytes, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.index.v1+json",
		"manifests": []map[string]any{
			{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": manAMDDig, "size": len(manAMD), "platform": map[string]string{"os": "linux", "architecture": "amd64"}},
			{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": manARMDig, "size": len(manARM), "platform": map[string]string{"os": "linux", "architecture": "arm64", "variant": "v8"}},
		},
	})
	idxDig := sha256Hex(idxBytes)

	regHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/org/multi/manifests/" + idxDig:
			w.Header().Set("Content-Type", "application/vnd.oci.image.index.v1+json")
			_, _ = w.Write(idxBytes)
		case "/v2/org/multi/manifests/" + manAMDDig, "/v2/org/single/manifests/" + manAMDDig:
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			_, _ = w.Write(manAMD)
		case "/v2/org/multi/manifests/" + manARMDig:
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			_, _ = w.Write(manARM)
		case "/v2/org/multi/blobs/" + cfgAMD64Dig, "/v2/org/single/blobs/" + cfgAMD64Dig:
			_, _ = w.Write(cfgAMD64)
		case "/v2/org/multi/blobs/" + cfgARM64Dig:
			_, _ = w.Write(cfgARM64V8)
		case "/v2/org/multi/blobs/" + layerDig, "/v2/org/single/blobs/" + layerDig:
			_, _ = w.Write(layerBytes)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	prevOpts := containerOpts
	t.Cleanup(func() { containerOpts = prevOpts })
	containerOpts = container.Options{
		DockerConfigDir:         t.TempDir(),
		DisableCloudCLIFallback: true,
		HTTPClient: &http.Client{
			Transport: &testHostRouter{hosts: map[string]http.Handler{regHost: regHandler}},
		},
	}

	var (
		mu      sync.Mutex
		ingests []ingestBody
	)
	inboundSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var body ingestBody
		_ = json.Unmarshal(b, &body)
		mu.Lock()
		ingests = append(ingests, body)
		mu.Unlock()
		w.Header().Set("X-PK-Ingest-Status", "accepted")
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(inboundSrv.Close)
	caFile := writeTestServerCA(t, inboundSrv)
	env := testEnvMap(map[string]string{"PATKP_API_KEY": testIngestAPIKey(0x52)})

	// Mixed-arch cluster (amd64 + arm64):
	// 1. cronjob/multi-idle: inactive multi-arch OCI Index -> must expand to linux-amd64 + linux-arm64 (canonicalized, no -v8!).
	// 2. cronjob/active-single: running on amd64 with single-arch image -> must keep running evidence ONCE without configured_digest duplicate!
	prevK8s := k8sOpts
	t.Cleanup(func() { k8sOpts = prevK8s })
	k8sOpts = k8s.Options{KubectlBin: writeTestKubectl(t, fmt.Sprintf(`
case "$*" in
  *"get pods"*"status.phase!=Running"*) echo '{"items":[]}' ;;
  *"get pods"*)
    cat <<'EOF'
{"items":[
  {"metadata":{"name":"active-job-1","namespace":"prod","ownerReferences":[{"kind":"Job","name":"active-single-1","controller":true}]},
   "spec":{"nodeName":"n-amd"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],
     "containerStatuses":[{"name":"job","imageID":"containerd://%s/org/single@%s","ready":true}]}}
]}
EOF
    ;;
  *"get job"*"active-single-1"*)
    echo '{"metadata":{"name":"active-single-1","namespace":"prod","ownerReferences":[{"kind":"CronJob","name":"active-single","controller":true}]}}'
    ;;
  *"get cronjobs"*)
    cat <<'EOF'
{"items":[
  {"metadata":{"name":"multi-idle","namespace":"prod","uid":"cj-multi"},"spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"worker","image":"%s/org/multi@%s"}]}}}}}},
  {"metadata":{"name":"active-single","namespace":"prod","uid":"cj-act"},"spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"job","image":"%s/org/single@%s"}]}}}}}}
]}
EOF
    ;;
  *"get jobs"*)
    echo '{"items":[{"metadata":{"name":"active-single-1","namespace":"prod","ownerReferences":[{"kind":"CronJob","name":"active-single","controller":true}]}}]}'
    ;;
  *"get node n-amd"*) echo '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}' ;;
  *"get nodes"*) echo '{"items":[{"status":{"conditions":[{"type":"Ready","status":"True"}],"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}},{"status":{"conditions":[{"type":"Ready","status":"True"}],"nodeInfo":{"operatingSystem":"linux","architecture":"arm64"}}}]}' ;;
  *) echo '{"items":[]}' ;;
esac
`, regHost, manAMDDig, regHost, idxDig, regHost, manAMDDig))}

	workDir := t.TempDir()
	mPath := filepath.Join(workDir, "multi.yaml")
	mYAML := `
version: 1
targets:
  - namespace: prod
    workload: cronjob/multi-idle
    container: worker
  - namespace: prod
    workload: cronjob/active-single
    container: job
`
	if err := os.WriteFile(mPath, []byte(mYAML), 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}

	var out, errOut bytes.Buffer
	code := K8sMain(context.Background(), []string{
		"sync", "--manifest", mPath, "--cluster-id", "c-mix", "--ci",
		"--url", inboundSrv.URL, "--ca", caFile,
	}, &out, &errOut, env)
	if code != ExitSuccess {
		t.Fatalf("multi-arch + running precedence batch failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	mu.Lock()
	gotIngests := append([]ingestBody(nil), ingests...)
	mu.Unlock()
	if len(gotIngests) != 3 {
		t.Fatalf("expected exactly 3 uploads (multi-idle amd64+arm64 + active-single running once), got %d: %+v", len(gotIngests), gotIngests)
	}
	byKey := map[string]string{}
	for _, ing := range gotIngests {
		if _, dup := byKey[ing.ExternalKey]; dup {
			t.Fatalf("duplicate upload to same external_key %s", ing.ExternalKey)
		}
		byKey[ing.ExternalKey] = ing.EvidenceLevel
	}
	if byKey["k8s/v1/c-mix/prod/cronjob/multi-idle/worker/linux-amd64"] != "configured_digest" ||
		byKey["k8s/v1/c-mix/prod/cronjob/multi-idle/worker/linux-arm64"] != "configured_digest" ||
		byKey["k8s/v1/c-mix/prod/cronjob/active-single/job/linux-amd64"] != "running" {
		t.Fatalf("unexpected evidence levels / canonical keys: %v", byKey)
	}

	// F2 regression: --strict-held without --ci must redact private package names from both
	// TargetReceipt.ErrorMessage and top-level Receipt.ErrorMessage.
	privRepo := filepath.Join(workDir, "priv-repo")
	if err := os.MkdirAll(privRepo, 0o755); err != nil {
		t.Fatalf("mkdir priv-repo: %v", err)
	}
	if err := os.WriteFile(filepath.Join(privRepo, ".patkp.json"), []byte(`{"private_patterns":["github.com/secret-org/*"]}`), 0o600); err != nil {
		t.Fatalf("write .patkp.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(privRepo, "go.mod"), []byte("module example.com/app\n\ngo 1.24.0\n\nrequire (\n\tgithub.com/secret-org/crown-jewel v1.0.0\n\tgolang.org/x/text v0.21.0\n)\n"), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	privManifest := filepath.Join(workDir, "priv.yaml")
	if err := os.WriteFile(privManifest, []byte(`
version: 1
sources:
  - id: priv
    repo: ./priv-repo
targets:
  - namespace: prod
    workload: cronjob/active-single
    container: job
    source: priv
`), 0o600); err != nil {
		t.Fatalf("write priv manifest: %v", err)
	}
	privReceipt := filepath.Join(workDir, "priv-receipt.json")
	out.Reset()
	errOut.Reset()
	code = K8sMain(context.Background(), []string{
		"sync", "--manifest", privManifest, "--cluster-id", "c-mix", "--strict-held",
		"--output", "json", "--receipt", privReceipt,
		"--url", inboundSrv.URL, "--ca", caFile,
	}, &out, &errOut, env)
	if code != ExitPrivacyViolation {
		t.Fatalf("expected exit %d for --strict-held violation, got %d (stderr=%q)", ExitPrivacyViolation, code, errOut.String())
	}
	rawPrivRec, err := os.ReadFile(privReceipt)
	if err != nil {
		t.Fatalf("read priv receipt: %v", err)
	}
	if strings.Contains(string(rawPrivRec), "crown-jewel") || strings.Contains(string(rawPrivRec), "secret-org") {
		t.Fatalf("batch receipt leaked private package name without --ci: %s", string(rawPrivRec))
	}
	if strings.Contains(out.String(), "crown-jewel") || strings.Contains(out.String(), "secret-org") {
		t.Fatalf("batch --output json leaked private package name without --ci: %s", out.String())
	}
}
