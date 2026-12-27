package collect

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PatchKeep/collectors/internal/container"
	"github.com/PatchKeep/collectors/internal/k8s"
)

type testHostRouter struct {
	hosts map[string]http.Handler
}

func (h *testHostRouter) RoundTrip(req *http.Request) (*http.Response, error) {
	handler, ok := h.hosts[req.URL.Host]
	if !ok {
		return nil, errors.New("unexpected host: " + req.URL.Host)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

func makeOCIGzipLayer(t *testing.T, files map[string]string) ([]byte, string) {
	t.Helper()
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatalf("tar header: %v", err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatalf("tar write: %v", err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	if _, err := gw.Write(tarBuf.Bytes()); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	b := gzBuf.Bytes()
	s := sha256.Sum256(b)
	return b, "sha256:" + hex.EncodeToString(s[:])
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

func writeTestKubectl(t *testing.T, script string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "kubectl")
	if err := os.WriteFile(p, []byte("#!/bin/sh\nset -eu\n"+script+"\n"), 0o755); err != nil {
		t.Fatalf("write fake kubectl: %v", err)
	}
	return p
}

func TestK8sWorkload_ReviewRolloutOutageAndPrivacyCanary(t *testing.T) {
	// End-to-end k8s-workload review, rollout, outage, and privacy canaries.
	const (
		canaryCtx  = "CANARY-CTX-SECRET"
		canaryNS   = "canary-payments-ns"
		canaryPod  = "canary-pod-999"
		canaryNode = "canary-node-internal"
		canaryReg  = "canary-private-reg.internal.test"
	)

	layerA, layerADigest := makeOCIGzipLayer(t, map[string]string{
		"etc/os-release":       "ID=alpine\nVERSION_ID=3.22.1\n",
		"lib/apk/db/installed": "P:musl\nV:1.2.5-r8\no:musl\n\n",
	})
	layerB, layerBDigest := makeOCIGzipLayer(t, map[string]string{
		"etc/os-release":       "ID=alpine\nVERSION_ID=3.22.1\n",
		"lib/apk/db/installed": "P:musl\nV:1.2.5-r9\no:musl\n\nP:busybox\nV:1.37.0-r12\no:busybox\n\n",
	})
	cfgAMD64 := []byte(`{"os":"linux","architecture":"amd64"}`)
	manA, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"config":        map[string]any{"digest": sha256Hex(cfgAMD64), "size": len(cfgAMD64)},
		"layers":        []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": layerADigest, "size": len(layerA)}},
	})
	manB, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"config":        map[string]any{"digest": sha256Hex(cfgAMD64), "size": len(cfgAMD64)},
		"layers":        []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": layerBDigest, "size": len(layerB)}},
	})
	manADigest := sha256Hex(manA)
	manBDigest := sha256Hex(manB)

	regHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/org/api/manifests/" + manADigest:
			_, _ = w.Write(manA)
		case "/v2/org/api/manifests/" + manBDigest:
			_, _ = w.Write(manB)
		case "/v2/org/api/blobs/" + sha256Hex(cfgAMD64):
			_, _ = w.Write(cfgAMD64)
		case "/v2/org/api/blobs/" + layerADigest:
			_, _ = w.Write(layerA)
		case "/v2/org/api/blobs/" + layerBDigest:
			_, _ = w.Write(layerB)
		case "/v2/org/private/manifests/" + manADigest:
			w.Header().Set("WWW-Authenticate", `Basic realm="private"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		default:
			http.NotFound(w, r)
		}
	})

	origContainerOpts := containerOpts
	origK8sOpts := k8sOpts
	t.Cleanup(func() {
		containerOpts = origContainerOpts
		k8sOpts = origK8sOpts
	})
	containerOpts = container.Options{
		HTTPClient:      &http.Client{Transport: &testHostRouter{hosts: map[string]http.Handler{canaryReg: regHandler}}},
		DockerConfigDir: t.TempDir(),
	}

	modeFile := filepath.Join(t.TempDir(), "mode")
	writeMode := func(m string) {
		if err := os.WriteFile(modeFile, []byte(m), 0o600); err != nil {
			t.Fatalf("write mode: %v", err)
		}
	}

	fakeKubectl := writeTestKubectl(t, `
for a in "$@"; do
  case "$a" in
    *secret*) echo "FORBIDDEN: secret requested" >&2; exit 99 ;;
  esac
done
MODE=$(cat "`+modeFile+`")
if [ "$MODE" = "outage" ]; then
  echo "Unable to connect to cluster `+canaryCtx+`" >&2
  exit 1
fi
case "$*" in
  *"get replicasets"*)
    echo '{"items":[{"metadata":{"name":"api-1","namespace":"`+canaryNS+`","uid":"rs-1","ownerReferences":[{"kind":"Deployment","name":"api","uid":"dep-1","controller":true}]}}]}'
    ;;
  *"get jobs"*)
    echo '{"items":[]}'
    ;;
  *"get node `+canaryNode+`"*)
    echo '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}'
    ;;
  *"get pods"*)
    case "$MODE" in
      digestA)
        echo '{"items":[{"metadata":{"name":"`+canaryPod+`","namespace":"`+canaryNS+`","annotations":{"secret":"`+canaryCtx+`"},"ownerReferences":[{"kind":"ReplicaSet","name":"api-1","uid":"rs-1","controller":true}]},"spec":{"nodeName":"`+canaryNode+`"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"name":"api","image":"`+canaryReg+`/org/api:v1","imageID":"`+canaryReg+`/org/api@`+manADigest+`","ready":true}]}}]}'
        ;;
      digestB)
        echo '{"items":[{"metadata":{"name":"`+canaryPod+`","namespace":"`+canaryNS+`","ownerReferences":[{"kind":"ReplicaSet","name":"api-1","uid":"rs-1","controller":true}]},"spec":{"nodeName":"`+canaryNode+`"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"name":"api","image":"`+canaryReg+`/org/api:v2","imageID":"`+canaryReg+`/org/api@`+manBDigest+`","ready":true}]}}]}'
        ;;
      split)
        echo '{"items":[{"metadata":{"name":"`+canaryPod+`-1","namespace":"`+canaryNS+`","ownerReferences":[{"kind":"ReplicaSet","name":"api-1","uid":"rs-1","controller":true}]},"spec":{"nodeName":"`+canaryNode+`"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"name":"api","image":"`+canaryReg+`/org/api:v1","imageID":"`+canaryReg+`/org/api@`+manADigest+`","ready":true}]}},{"metadata":{"name":"`+canaryPod+`-2","namespace":"`+canaryNS+`","ownerReferences":[{"kind":"ReplicaSet","name":"api-1","uid":"rs-1","controller":true}]},"spec":{"nodeName":"`+canaryNode+`"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"name":"api","image":"`+canaryReg+`/org/api:v2","imageID":"`+canaryReg+`/org/api@`+manBDigest+`","ready":true}]}}]}'
        ;;
      bare)
        echo '{"items":[{"metadata":{"name":"`+canaryPod+`","namespace":"`+canaryNS+`","ownerReferences":[{"kind":"ReplicaSet","name":"api-1","uid":"rs-1","controller":true}]},"spec":{"nodeName":"`+canaryNode+`"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"name":"api","image":"`+canaryReg+`/org/api:v1","imageID":"docker://`+manADigest+`","ready":true}]}}]}'
        ;;
      private401)
        echo '{"items":[{"metadata":{"name":"`+canaryPod+`","namespace":"`+canaryNS+`","ownerReferences":[{"kind":"ReplicaSet","name":"api-1","uid":"rs-1","controller":true}]},"spec":{"nodeName":"`+canaryNode+`"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"name":"api","image":"`+canaryReg+`/org/private:v1","imageID":"`+canaryReg+`/org/private@`+manADigest+`","ready":true}]}}]}'
        ;;
    esac
    ;;
  *)
    echo "unexpected args: $*" >&2; exit 1 ;;
esac
`)
	k8sOpts = k8s.Options{KubectlBin: fakeKubectl}

	cfgPath, invPath := makeTestSourceConfig(t, t.TempDir())

	// 1. Full review on digestA produces normalized rows with ZERO canaries in wire JSON.
	writeMode("digestA")
	var fullOut bytes.Buffer
	err := Run(context.Background(), []string{
		"--config", cfgPath,
		"--stack", "k8s-workload",
		"--context", canaryCtx,
		"--namespace", canaryNS,
		"--workload", "deployment/api",
		"--container", "api",
		"--platform", "linux/amd64",
		"--review", "--full",
	}, &fullOut)
	if err != nil {
		t.Fatalf("k8s-workload review failed: %v", err)
	}
	wireJSON := fullOut.String()
	if !strings.Contains(wireJSON, "musl") || !strings.Contains(wireJSON, "1.2.5-r8") {
		t.Fatalf("expected musl 1.2.5-r8 in full review output, got: %s", wireJSON)
	}
	for _, canary := range []string{canaryCtx, canaryNS, canaryPod, canaryNode, canaryReg} {
		if strings.Contains(wireJSON, canary) {
			t.Fatalf("privacy canary %q leaked into outbound wire JSON!", canary)
		}
	}
	savedA, err := os.ReadFile(invPath)
	if err != nil || !strings.Contains(string(savedA), "1.2.5-r8") {
		t.Fatalf("expected saved inventory for digestA")
	}

	// 2. Bare config ID refuses and preserves previous inventory.
	writeMode("bare")
	var stdout, stderr bytes.Buffer
	code := Main(context.Background(), []string{
		"--config", cfgPath,
		"--stack", "k8s-workload",
		"--context", canaryCtx,
		"--namespace", canaryNS,
		"--workload", "deployment/api",
		"--container", "api",
		"--platform", "linux/amd64",
		"--scheduled",
	}, &stdout, &stderr, Env{}, false)
	if code == 0 {
		t.Fatalf("expected non-zero exit for bare config ID")
	}
	if !strings.Contains(stderr.String(), "not a verified pullable digest") {
		t.Fatalf("expected privacy-safe category, got: %s", stderr.String())
	}
	for _, canary := range []string{canaryCtx, canaryNS, canaryPod, canaryNode, canaryReg} {
		if strings.Contains(stderr.String(), canary) {
			t.Fatalf("privacy canary %q leaked into --scheduled stderr!", canary)
		}
	}
	afterBare, _ := os.ReadFile(invPath)
	if !bytes.Equal(afterBare, savedA) {
		t.Fatalf("bare config ID refusal must preserve previous inventory")
	}

	// 3. Rollout to digestB updates inventory and displays resolved digest/platform in local --review;
	// split rollout and outage preserve digestB + privacy-safe logs.
	writeMode("digestB")
	fullOut.Reset()
	if err := Run(context.Background(), []string{
		"--config", cfgPath,
		"--stack", "k8s-workload",
		"--context", canaryCtx,
		"--namespace", canaryNS,
		"--workload", "deployment/api",
		"--container", "api",
		"--platform", "linux/amd64",
		"--review",
	}, &fullOut); err != nil {
		t.Fatalf("digestB review failed: %v", err)
	}
	if !strings.Contains(fullOut.String(), manBDigest) || !strings.Contains(fullOut.String(), "linux/amd64") {
		t.Fatalf("expected local --review to display resolved digest %s and platform linux/amd64, got:\n%s", manBDigest, fullOut.String())
	}
	// Native scanners must not require the embedded shell helper (Windows compatibility).
	if targetsNeedShellHelper([]discoveredTarget{{Stack: "oci-image"}, {Stack: "k8s-workload"}}) {
		t.Fatalf("oci-image and k8s-workload must not require the shell helper")
	}
	savedB, _ := os.ReadFile(invPath)
	if !strings.Contains(string(savedB), "1.2.5-r9") || !strings.Contains(string(savedB), "busybox") {
		t.Fatalf("expected updated digestB inventory")
	}

	for _, failMode := range []struct {
		mode     string
		wantText string
	}{
		{"split", "workload rollout in progress"},
		{"outage", "kubectl unavailable or cluster unreachable"},
		{"private401", "registry authentication required or denied"},
	} {
		writeMode(failMode.mode)
		stdout.Reset()
		stderr.Reset()
		code = Main(context.Background(), []string{
			"--config", cfgPath,
			"--stack", "k8s-workload",
			"--context", canaryCtx,
			"--namespace", canaryNS,
			"--workload", "deployment/api",
			"--container", "api",
			"--platform", "linux/amd64",
			"--scheduled",
		}, &stdout, &stderr, Env{}, false)
		if code == 0 {
			t.Fatalf("mode %s: expected failure", failMode.mode)
		}
		if !strings.Contains(stderr.String(), failMode.wantText) {
			t.Fatalf("mode %s: want %q in stderr, got %q", failMode.mode, failMode.wantText, stderr.String())
		}
		for _, canary := range []string{canaryCtx, canaryNS, canaryPod, canaryNode, canaryReg} {
			if strings.Contains(stderr.String(), canary) {
				t.Fatalf("mode %s: privacy canary %q leaked into --scheduled stderr: %s", failMode.mode, canary, stderr.String())
			}
		}
		cur, _ := os.ReadFile(invPath)
		if !bytes.Equal(cur, savedB) {
			t.Fatalf("mode %s: previous inventory was not preserved", failMode.mode)
		}
	}
}

func TestK8sFanOut_DeduplicatesSharedDigestAndIsolatesSidecarFailure(t *testing.T) {
	// 2-container Deployment (app + 401 sidecar) + second Deployment sharing app's (imageID, platform).
	appLayer, appLayerDigest := makeOCIGzipLayer(t, map[string]string{
		"etc/os-release":       "ID=alpine\nVERSION_ID=3.22.1\n",
		"lib/apk/db/installed": "P:musl\nV:1.2.5-r8\no:musl\n\n",
	})
	cfgAMD64 := []byte(`{"os":"linux","architecture":"amd64"}`)
	appMan, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"config":        map[string]any{"digest": sha256Hex(cfgAMD64), "size": len(cfgAMD64)},
		"layers":        []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": appLayerDigest, "size": len(appLayer)}},
	})
	appManDigest := sha256Hex(appMan)
	sidecarDigest := sha256Hex([]byte("sidecar"))

	const regHost = "fanout.reg.test"
	appBlobHits := 0
	regHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/org/app/manifests/" + appManDigest:
			_, _ = w.Write(appMan)
		case "/v2/org/app/blobs/" + sha256Hex(cfgAMD64):
			_, _ = w.Write(cfgAMD64)
		case "/v2/org/app/blobs/" + appLayerDigest:
			appBlobHits++
			_, _ = w.Write(appLayer)
		case "/v2/org/sidecar/manifests/" + sidecarDigest:
			w.Header().Set("WWW-Authenticate", `Basic realm="private"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		default:
			http.NotFound(w, r)
		}
	})

	origContainerOpts := containerOpts
	t.Cleanup(func() { containerOpts = origContainerOpts })
	containerOpts = container.Options{
		HTTPClient:      &http.Client{Transport: &testHostRouter{hosts: map[string]http.Handler{regHost: regHandler}}},
		DockerConfigDir: t.TempDir(),
	}

	targets := []k8s.Target{
		{Namespace: "prod", Workload: "deployment/api", Container: "app", Platform: "linux/amd64", ImageRef: regHost + "/org/app@" + appManDigest, Verifiable: true},
		{Namespace: "prod", Workload: "deployment/api", Container: "sidecar", Platform: "linux/amd64", ImageRef: regHost + "/org/sidecar@" + sidecarDigest, Verifiable: true},
		{Namespace: "prod", Workload: "deployment/worker", Container: "app", Platform: "linux/amd64", ImageRef: regHost + "/org/app@" + appManDigest, Verifiable: true},
	}

	cache := NewOCIScanCache()
	delivered := 0
	outcomes := FanOutK8sTargets(context.Background(), targets, cache, func(ctx context.Context, tgt k8s.Target, res *container.Result) error {
		delivered++
		return nil
	})

	if len(outcomes) != 3 {
		t.Fatalf("want 3 outcomes, got %d", len(outcomes))
	}
	if appBlobHits != 1 {
		t.Fatalf("shared (imageID, platform) blob fetched %d times, want 1", appBlobHits)
	}
	if delivered != 2 {
		t.Fatalf("want 2 healthy targets delivered, got %d", delivered)
	}
	if outcomes[0].Err != nil || outcomes[2].Err != nil {
		t.Fatalf("expected healthy app targets to succeed, got %v / %v", outcomes[0].Err, outcomes[2].Err)
	}
	if outcomes[1].Err == nil || !errors.Is(outcomes[1].Err, container.ErrRegistryAuth) {
		t.Fatalf("expected sidecar ErrRegistryAuth, got %v", outcomes[1].Err)
	}
}

func TestOCIScanCache_InvalidateRegistryAllowsRetry(t *testing.T) {
	appLayer, appLayerDigest := makeOCIGzipLayer(t, map[string]string{
		"etc/os-release":       "ID=alpine\nVERSION_ID=3.22.1\n",
		"lib/apk/db/installed": "P:musl\nV:1.2.5-r8\no:musl\n\n",
	})
	cfgAMD64 := []byte(`{"os":"linux","architecture":"amd64"}`)
	appMan, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"config":        map[string]any{"digest": sha256Hex(cfgAMD64), "size": len(cfgAMD64)},
		"layers":        []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": appLayerDigest, "size": len(appLayer)}},
	})
	appManDigest := sha256Hex(appMan)

	const regHost = "retry.reg.test"
	allowAuth := false
	regHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !allowAuth {
			w.Header().Set("WWW-Authenticate", `Basic realm="private"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v2/org/app/manifests/" + appManDigest:
			_, _ = w.Write(appMan)
		case "/v2/org/app/blobs/" + sha256Hex(cfgAMD64):
			_, _ = w.Write(cfgAMD64)
		case "/v2/org/app/blobs/" + appLayerDigest:
			_, _ = w.Write(appLayer)
		default:
			http.NotFound(w, r)
		}
	})

	opts := container.Options{
		HTTPClient:      &http.Client{Transport: &testHostRouter{hosts: map[string]http.Handler{regHost: regHandler}}},
		DockerConfigDir: t.TempDir(),
	}
	cache := NewOCIScanCache()
	ref := regHost + "/org/app@" + appManDigest
	if _, err := cache.ScanOCI(context.Background(), ref, opts); !errors.Is(err, container.ErrRegistryAuth) {
		t.Fatalf("first scan: want ErrRegistryAuth, got %v", err)
	}
	// After user logs in and InvalidateRegistry is called, retry must succeed.
	allowAuth = true
	cache.InvalidateRegistry(regHost)
	res, err := cache.ScanOCI(context.Background(), ref, opts)
	if err != nil || res == nil || res.ComponentCount != 1 {
		t.Fatalf("retry after InvalidateRegistry failed: res=%v err=%v", res, err)
	}
}

func TestExistingK8sTargetKeys_DetectsConnectedSources(t *testing.T) {
	pkDir := t.TempDir()
	srcDir := filepath.Join(pkDir, "src-1")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgJSON := `{"source":"11111111-1111-1111-1111-111111111111","url":"https://inbound.patkp.com","ca_file":"ca.pem","token_file":"token","input":"inventory.json","spool_dir":"spool","consent_file":"consent.json"}`
	if err := os.WriteFile(filepath.Join(srcDir, SetupConfig), []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	spec := k8sTargetSpec{
		Context:   "example-cluster",
		Namespace: "lab-app",
		Workload:  "deployment/lab-exp",
		Container: "exp",
		Platform:  "linux/amd64",
	}
	meta := sourceMeta{
		ProjectID: "proj-a",
		LastStack: "k8s-workload",
		LastRepo:  encodeK8sTargetSpec(spec),
	}
	saveSourceMeta(srcDir, meta)

	// Same project detects the connected target.
	keysA := existingK8sTargetKeys(pkDir, "proj-a")
	if !keysA[k8sTargetKey(spec)] {
		t.Fatalf("expected existing k8s target key to be detected for proj-a")
	}
	other := spec
	other.Container = "sidecar"
	if keysA[k8sTargetKey(other)] {
		t.Fatalf("unexpected match for different container")
	}

	// A different project must NOT treat proj-a's sources as existing duplicates.
	keysB := existingK8sTargetKeys(pkDir, "proj-b")
	if keysB[k8sTargetKey(spec)] {
		t.Fatalf("proj-b must not treat proj-a's local source as an existing target")
	}
}
