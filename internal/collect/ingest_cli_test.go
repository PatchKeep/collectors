package collect

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PatchKeep/collectors/internal/container"
	"github.com/PatchKeep/collectors/internal/k8s"
	"github.com/PatchKeep/collectors/internal/reportwire"
)

func testIngestAPIKey(seed byte) string {
	b := make([]byte, 32)
	for i := range b {
		b[i] = seed + byte(i)
	}
	return reportwire.APIKeyPrefix + base64.RawURLEncoding.EncodeToString(b)
}

func testEnvMap(m map[string]string) Env {
	return Env{
		Lookup: func(k string) (string, bool) {
			v, ok := m[k]
			return v, ok
		},
	}
}

func writeTestServerCA(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	cert := srv.Certificate()
	p := filepath.Join(t.TempDir(), "ca.pem")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}
	return p
}

func setupMockOCIRegistry(t *testing.T, regHost string) (manAMD64Digest, manARM64Digest string, blobFetches *atomic.Int32) {
	t.Helper()
	layerAMD64, layerAMD64Dig := makeOCIGzipLayer(t, map[string]string{
		"etc/os-release":       "ID=alpine\nVERSION_ID=3.22.1\n",
		"lib/apk/db/installed": "P:openssl\nV:3.5.4-r0\no:openssl\n\nP:musl\nV:1.2.5-r8\no:musl\n\n",
	})
	layerARM64, layerARM64Dig := makeOCIGzipLayer(t, map[string]string{
		"etc/os-release":       "ID=alpine\nVERSION_ID=3.22.1\n",
		"lib/apk/db/installed": "P:openssl\nV:3.5.4-r0\no:openssl\n\n",
	})
	cfgAMD64 := []byte(`{"os":"linux","architecture":"amd64"}`)
	cfgARM64 := []byte(`{"os":"linux","architecture":"arm64"}`)
	manAMD64, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"config":        map[string]any{"digest": sha256Hex(cfgAMD64), "size": len(cfgAMD64)},
		"layers":        []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": layerAMD64Dig, "size": len(layerAMD64)}},
	})
	manARM64, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"config":        map[string]any{"digest": sha256Hex(cfgARM64), "size": len(cfgARM64)},
		"layers":        []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": layerARM64Dig, "size": len(layerARM64)}},
	})
	manAMD64Digest = sha256Hex(manAMD64)
	manARM64Digest = sha256Hex(manARM64)
	blobFetches = &atomic.Int32{}

	regHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/org/api/manifests/" + manAMD64Digest:
			_, _ = w.Write(manAMD64)
		case "/v2/org/api/manifests/" + manARM64Digest:
			_, _ = w.Write(manARM64)
		case "/v2/org/api/blobs/" + sha256Hex(cfgAMD64):
			_, _ = w.Write(cfgAMD64)
		case "/v2/org/api/blobs/" + sha256Hex(cfgARM64):
			_, _ = w.Write(cfgARM64)
		case "/v2/org/api/blobs/" + layerAMD64Dig:
			blobFetches.Add(1)
			_, _ = w.Write(layerAMD64)
		case "/v2/org/api/blobs/" + layerARM64Dig:
			blobFetches.Add(1)
			_, _ = w.Write(layerARM64)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	prevContainerOpts := containerOpts
	containerOpts = container.Options{
		HTTPClient: &http.Client{Transport: &testHostRouter{hosts: map[string]http.Handler{regHost: regHandler}}},
	}
	t.Cleanup(func() { containerOpts = prevContainerOpts })
	return manAMD64Digest, manARM64Digest, blobFetches
}

func TestK8sSync_MultiClusterOversizedKeyAndPrune(t *testing.T) {
	// two clusters with overlapping workload names, multi-container,
	// mixed-arch, kube-system infra, oversized >256-byte target -> k8s/v1h/<sha256>,
	// OCI scan deduplication, PATCHKEEP_API_KEY fallback, and RBAC UID fail-closed.
	prevSleeps := ingestRetrySleeps
	ingestRetrySleeps = []time.Duration{time.Millisecond, time.Millisecond}
	defer func() { ingestRetrySleeps = prevSleeps }()

	const regHost = "reg.k8s-sync.test"
	manAMD64Dig, manARM64Dig, blobFetches := setupMockOCIRegistry(t, regHost)
	imgAMD64 := "containerd://" + regHost + "/org/api@" + manAMD64Dig
	imgARM64 := "containerd://" + regHost + "/org/api@" + manARM64Dig

	longWorkload := strings.Repeat("svc-long-name-", 18) // > 250 bytes -> raw key > 256 bytes

	var mu sync.Mutex
	var ingests []ingestBody
	var prunes []pruneBody
	inboundSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/v1/ingest":
			var req ingestBody
			if err := json.Unmarshal(b, &req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			ingests = append(ingests, req)
			w.WriteHeader(http.StatusNoContent)
		case "/v1/ingest/prune":
			var req pruneBody
			if err := json.Unmarshal(b, &req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			prunes = append(prunes, req)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer inboundSrv.Close()
	caFile := writeTestServerCA(t, inboundSrv)

	makeClusterKubectl := func(clusterUID string) string {
		podsJSON := fmt.Sprintf(`{"items":[
			{"metadata":{"name":"api-amd-1","namespace":"production","ownerReferences":[{"kind":"Deployment","name":"api","controller":true}]},"spec":{"nodeName":"node-amd"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"name":"app","imageID":"%s","ready":true},{"name":"sidecar","imageID":"%s","ready":true}]}},
			{"metadata":{"name":"api-arm-1","namespace":"production","ownerReferences":[{"kind":"Deployment","name":"api","controller":true}]},"spec":{"nodeName":"node-arm"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"name":"app","imageID":"%s","ready":true}]}},
			{"metadata":{"name":"long-1","namespace":"production","ownerReferences":[{"kind":"Deployment","name":"%s","controller":true}]},"spec":{"nodeName":"node-amd"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"name":"app","imageID":"%s","ready":true}]}},
			{"metadata":{"name":"coredns-1","namespace":"kube-system","ownerReferences":[{"kind":"DaemonSet","name":"coredns","controller":true}]},"spec":{"nodeName":"node-amd"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"name":"coredns","imageID":"%s","ready":true}]}}
		]}`, imgAMD64, imgAMD64, imgARM64, longWorkload, imgAMD64, imgAMD64)
		return writeTestKubectl(t, fmt.Sprintf(`
case "$*" in
  *"get namespace kube-system -o json"*)
    echo '{"metadata":{"name":"kube-system","uid":"%s"}}'
    ;;
  *"get pods"*)
    cat <<'EOF'
%s
EOF
    ;;
  *"get node node-amd"*)
    echo '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}'
    ;;
  *"get node node-arm"*)
    echo '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"arm64"}}}'
    ;;
  *)
    echo '{"items":[]}'
    ;;
esac
`, clusterUID, podsJSON))
	}

	apiKey := testIngestAPIKey(0x21)
	prevK8s := k8sOpts
	defer func() { k8sOpts = prevK8s }()

	// Cluster US (using PATKP_API_KEY)
	k8sOpts = k8s.Options{KubectlBin: makeClusterKubectl("uid-us-111")}
	t.Run("blank container cannot turn a populated fleet into an empty prune", func(t *testing.T) {
		var errOut bytes.Buffer
		code := K8sMain(context.Background(), []string{
			"sync", "--all-namespaces", "--container", " \t", "--prune-missing", "--allow-empty-prune",
			"--url", inboundSrv.URL, "--ca", caFile,
		}, io.Discard, &errOut, testEnvMap(map[string]string{"PATKP_API_KEY": apiKey}))
		mu.Lock()
		defer mu.Unlock()
		if code != 2 || !strings.Contains(errOut.String(), "--container requires a nonblank name") || len(ingests) != 0 || len(prunes) != 0 {
			t.Fatalf("expected usage error before sending, got exit %d, %d ingests, %d prunes: %s", code, len(ingests), len(prunes), errOut.String())
		}
	})
	var out, errOut bytes.Buffer
	code := K8sMain(context.Background(), []string{
		"sync", "--all-namespaces", "--prune-missing", "--env", "production", "--ci",
		"--url", inboundSrv.URL, "--ca", caFile,
	}, &out, &errOut, testEnvMap(map[string]string{"PATKP_API_KEY": apiKey}))
	if code != 0 {
		t.Fatalf("cluster-us sync failed (code %d): stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	// API key must never appear in logs.
	if strings.Contains(out.String(), apiKey) || strings.Contains(errOut.String(), apiKey) {
		t.Fatalf("API key leaked into output")
	}
	// OCI cache: 2 unique (imageRef, platform) pairs (amd64 + arm64) fetched once each for 5 targets!
	if got := blobFetches.Load(); got != 2 {
		t.Fatalf("expected 2 OCI layer fetches (amd64+arm64 cached across 5 targets), got %d", got)
	}

	// Cluster EU (using PATCHKEEP_API_KEY fallback)
	k8sOpts = k8s.Options{KubectlBin: makeClusterKubectl("uid-eu-222")}
	out.Reset()
	errOut.Reset()
	code = K8sMain(context.Background(), []string{
		"sync", "--all-namespaces", "--prune-missing", "--ci",
		"--url", inboundSrv.URL, "--ca", caFile,
	}, &out, &errOut, testEnvMap(map[string]string{"PATCHKEEP_API_KEY": apiKey}))
	if code != 0 {
		t.Fatalf("cluster-eu sync failed (code %d): %s", code, errOut.String())
	}

	mu.Lock()
	defer mu.Unlock()
	if len(ingests) != 10 {
		t.Fatalf("expected 10 total ingests (5 per cluster), got %d", len(ingests))
	}
	if len(prunes) != 2 {
		t.Fatalf("expected 2 prune calls (1 per cluster), got %d", len(prunes))
	}
	// Verify distinct sync_groups, zero cross-cluster key collision, oversized k8s/v1h/<sha256>, and exact prune match.
	keysByCluster := map[string]map[string]bool{}
	foundHashedKey := ""
	foundKubeSystem := false
	for _, ing := range ingests {
		if ing.WorkloadClass != "k8s" || ing.CadenceMode != "on_deploy" || ing.CoverageScope != "os_only" || ing.IngestMode != "fleet" || ing.ChangeReported {
			t.Fatalf("unexpected ingest metadata: %+v", ing)
		}
		if len(ing.ExternalKey) > 256 {
			t.Fatalf("external_key exceeded 256 bytes: %d", len(ing.ExternalKey))
		}
		if strings.HasPrefix(ing.ExternalKey, "k8s/v1h/") {
			if len(ing.ExternalKey) != len("k8s/v1h/")+64 {
				t.Fatalf("unexpected hashed key length: %q", ing.ExternalKey)
			}
			foundHashedKey = ing.ExternalKey
		}
		if ing.ScopeKey == "ns/kube-system" {
			foundKubeSystem = true
		}
		if keysByCluster[ing.SyncGroup] == nil {
			keysByCluster[ing.SyncGroup] = map[string]bool{}
		}
		keysByCluster[ing.SyncGroup][ing.ExternalKey] = true
	}
	if !foundKubeSystem {
		t.Fatalf("expected kube-system target discovered by default in --all-namespaces")
	}
	if foundHashedKey == "" {
		t.Fatalf("expected oversized target to encode as k8s/v1h/<sha256-hex>")
	}
	if len(keysByCluster) != 2 {
		t.Fatalf("expected 2 distinct sync_groups, got %d", len(keysByCluster))
	}
	for k := range keysByCluster["k8s-uid-uid-us-111"] {
		if keysByCluster["k8s-uid-uid-eu-222"][k] {
			t.Fatalf("cross-cluster external_key collision on %q", k)
		}
	}
	// Verify prune active_external_keys matches uploaded keys (including k8s/v1h/<sha256>).
	for _, pr := range prunes {
		if pr.ScopeKey != "" {
			t.Fatalf("--all-namespaces prune must send empty scope_key, got %q", pr.ScopeKey)
		}
		if len(pr.ActiveExternalKeys) != 5 {
			t.Fatalf("expected 5 active_external_keys in prune for %s, got %d", pr.SyncGroup, len(pr.ActiveExternalKeys))
		}
		for _, k := range pr.ActiveExternalKeys {
			if !keysByCluster[pr.SyncGroup][k] {
				t.Fatalf("prune key %q not in uploaded set for %s", k, pr.SyncGroup)
			}
		}
	}

	// Verify --api-key CLI flag is explicitly refused with exit 2.
	out.Reset()
	errOut.Reset()
	if c := K8sMain(context.Background(), []string{"sync", "--all-namespaces", "--api-key", apiKey}, &out, &errOut, testEnvMap(nil)); c != 2 {
		t.Fatalf("--api-key flag must return exit 2, got %d (%s)", c, errOut.String())
	}

	// Verify RBAC denial on kube-system UID fails closed instructing --cluster-id, and --cluster-id succeeds.
	k8sOpts = k8s.Options{KubectlBin: writeTestKubectl(t, `
case "$*" in
  *"get namespace kube-system -o json"*)
    echo 'Forbidden' >&2
    exit 1
    ;;
  *"get pods"*)
    echo '{"items":[]}'
    ;;
esac
`)}
	out.Reset()
	errOut.Reset()
	if c := K8sMain(context.Background(), []string{"sync", "--all-namespaces", "--url", inboundSrv.URL, "--ca", caFile}, &out, &errOut, testEnvMap(map[string]string{"PATKP_API_KEY": apiKey})); c != 1 || !strings.Contains(errOut.String(), "--cluster-id") {
		t.Fatalf("expected fail-closed RBAC guidance with --cluster-id, got code=%d stderr=%q", c, errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if c := K8sMain(context.Background(), []string{"sync", "--all-namespaces", "--cluster-id", "my-explicit-cluster", "--url", inboundSrv.URL, "--ca", caFile}, &out, &errOut, testEnvMap(map[string]string{"PATKP_API_KEY": apiKey})); c != 0 {
		t.Fatalf("explicit --cluster-id should succeed, got code=%d stderr=%q", c, errOut.String())
	}
}

func TestK8sSync_TargetedCombinedGuardrailsAndNeutralCanary(t *testing.T) {
	prevSleeps := ingestRetrySleeps
	ingestRetrySleeps = []time.Duration{time.Millisecond, time.Millisecond}
	defer func() { ingestRetrySleeps = prevSleeps }()

	const (
		regHost         = "reg.k8s-guard.test"
		canaryCluster   = "CANARY_CLUSTER_99"
		canaryNS        = "CANARY_NS_PAYMENTS"
		canaryWorkload  = "CANARY_WORKLOAD_API"
		canaryContainer = "CANARY_CONTAINER_APP"
	)
	manAMD64Dig, _, _ := setupMockOCIRegistry(t, regHost)
	imgAMD64 := "containerd://" + regHost + "/org/api@" + manAMD64Dig

	// Build a local repo with public npm dep + private @acme/internal package.
	repoDir := t.TempDir()
	pkgJSON := `{"name":"my-app","version":"1.0.0","dependencies":{"lodash":"4.17.21","@acme/internal":"1.0.0"}}`
	lockJSON := `{
		"name":"my-app","version":"1.0.0","lockfileVersion":3,
		"packages":{
			"":{"name":"my-app","version":"1.0.0","dependencies":{"lodash":"4.17.21","@acme/internal":"1.0.0"}},
			"node_modules/lodash":{"version":"4.17.21","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"},
			"node_modules/@acme/internal":{"version":"1.0.0","resolved":"https://npm.internal.acme.test/@acme/internal/-/internal-1.0.0.tgz"}
		}
	}`
	if err := os.WriteFile(filepath.Join(repoDir, "package.json"), []byte(pkgJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "package-lock.json"), []byte(lockJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	podsJSON := fmt.Sprintf(`{"items":[
		{"metadata":{"name":"p1","namespace":"%s","ownerReferences":[{"kind":"Deployment","name":"%s","controller":true}]},"spec":{"nodeName":"n1"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"name":"%s","imageID":"%s","ready":true},{"name":"sidecar","imageID":"%s","ready":true}]}}
	]}`, canaryNS, canaryWorkload, canaryContainer, imgAMD64, imgAMD64)
	prevK8s := k8sOpts
	defer func() { k8sOpts = prevK8s }()
	k8sOpts = k8s.Options{KubectlBin: writeTestKubectl(t, fmt.Sprintf(`
case "$*" in
  *"get pods"*)
    cat <<'EOF'
%s
EOF
    ;;
  *"get node n1"*)
    echo '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}'
    ;;
  *)
    echo '{"items":[]}'
    ;;
esac
`, podsJSON))}

	var mu sync.Mutex
	var rawRequests []string
	var ingests []ingestBody
	var prunes []pruneBody
	nextConflictStatus := ""
	inboundSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		rawRequests = append(rawRequests, string(b))
		if nextConflictStatus != "" && r.URL.Path == "/v1/ingest" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"status":"` + nextConflictStatus + `"}`))
			return
		}
		switch r.URL.Path {
		case "/v1/ingest":
			var req ingestBody
			_ = json.Unmarshal(b, &req)
			ingests = append(ingests, req)
			w.WriteHeader(http.StatusNoContent)
		case "/v1/ingest/prune":
			var req pruneBody
			_ = json.Unmarshal(b, &req)
			prunes = append(prunes, req)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer inboundSrv.Close()
	caFile := writeTestServerCA(t, inboundSrv)
	apiKey := testIngestAPIKey(0x33)
	env := testEnvMap(map[string]string{"PATKP_API_KEY": apiKey, "PATKP_NEUTRAL_SALT": "s3cr3t-salt"})

	var out, errOut bytes.Buffer

	t.Run("targeted sync rejects a blank container", func(t *testing.T) {
		var stderr bytes.Buffer
		code := K8sMain(context.Background(), []string{
			"sync", "--cluster-id", canaryCluster, "--namespace", canaryNS,
			"--workload", "deployment/" + canaryWorkload, "--container", " \t",
			"--url", inboundSrv.URL, "--ca", caFile,
		}, io.Discard, &stderr, env)
		mu.Lock()
		defer mu.Unlock()
		if code != 2 || !strings.Contains(stderr.String(), "--container requires a nonblank name") || len(rawRequests) != 0 {
			t.Fatalf("expected usage error before sending, got exit %d, %d requests: %s", code, len(rawRequests), stderr.String())
		}
	})

	// 1. --review --ci refused with exit 2.
	if c := K8sMain(context.Background(), []string{"sync", "--all-namespaces", "--review", "--ci"}, &out, &errOut, env); c != 2 {
		t.Fatalf("--review --ci must return exit 2, got %d", c)
	}
	// 2. Fleet --deploy-ts refused with exit 2 without --allow-fleet-deploy-ts.
	out.Reset()
	errOut.Reset()
	if c := K8sMain(context.Background(), []string{"sync", "--all-namespaces", "--deploy-ts", "1798089600000"}, &out, &errOut, env); c != 2 {
		t.Fatalf("fleet --deploy-ts without --allow-fleet-deploy-ts must return exit 2, got %d", c)
	}
	// 3. Multi-container --workload --repo without --container refused with exit 2 (AK10(f)).
	out.Reset()
	errOut.Reset()
	if c := K8sMain(context.Background(), []string{
		"sync", "--cluster-id", canaryCluster, "--namespace", canaryNS,
		"--workload", "deployment/" + canaryWorkload, "--repo", repoDir,
		"--url", inboundSrv.URL, "--ca", caFile,
	}, &out, &errOut, env); c != 2 {
		t.Fatalf("multi-container --workload --repo without --container must return exit 2, got %d (%s)", c, errOut.String())
	}

	// 4. --neutral-labels across fleet + single-ns prune + targeted combined sync (AK10(d)):
	// Zero canary leakage in ANY payload, stdout, or stderr, AND identical external_key/sync_group/scope_key!
	out.Reset()
	errOut.Reset()
	if c := K8sMain(context.Background(), []string{
		"sync", "--cluster-id", canaryCluster, "--all-namespaces", "--prune-missing", "--neutral-labels", "--ci",
		"--url", inboundSrv.URL, "--ca", caFile,
	}, &out, &errOut, env); c != 0 {
		t.Fatalf("neutral fleet sync failed: %d %s", c, errOut.String())
	}
	if c := K8sMain(context.Background(), []string{
		"sync", "--cluster-id", canaryCluster, "--namespace", canaryNS, "--prune-missing", "--neutral-labels", "--ci",
		"--url", inboundSrv.URL, "--ca", caFile,
	}, &out, &errOut, env); c != 0 {
		t.Fatalf("neutral single-ns sync failed: %d %s", c, errOut.String())
	}
	if c := K8sMain(context.Background(), []string{
		"sync", "--cluster-id", canaryCluster, "--namespace", canaryNS,
		"--workload", "deployment/" + canaryWorkload, "--container", canaryContainer,
		"--repo", repoDir, "--deploy-ts", "1798089600555",
		"--neutral-labels", "--keep-local-held", "--ci",
		"--url", inboundSrv.URL, "--ca", caFile,
	}, &out, &errOut, env); c != 0 {
		t.Fatalf("neutral targeted combined sync failed: %d %s", c, errOut.String())
	}
	allText := out.String() + "\n" + errOut.String() + "\n" + strings.Join(rawRequests, "\n")
	for _, canary := range []string{canaryCluster, canaryNS, canaryWorkload, canaryContainer, "@acme/internal"} {
		if strings.Contains(allText, canary) {
			t.Fatalf("privacy canary %q leaked into neutral payload or CI logs", canary)
		}
	}
	// Check fleet & targeted produced identical neutral external_key, sync_group, scope_key,
	// and targeted combined payload includes BOTH apk-alpine-3.22/openssl and npm/lodash!
	targetedIng := ingests[len(ingests)-1]
	if targetedIng.CoverageScope != "combined" || targetedIng.IngestMode != "targeted" || !targetedIng.ChangeReported || targetedIng.Sequence != 1798089600555 {
		t.Fatalf("unexpected targeted combined ingest: %+v", targetedIng)
	}
	hasAPK, hasNPM := false, false
	for _, c := range targetedIng.Components {
		if c.Ecosystem == "apk-alpine-3.22" && c.Name == "openssl" {
			hasAPK = true
		}
		if c.Ecosystem == "npm" && c.Name == "lodash" {
			hasNPM = true
		}
	}
	if !hasAPK || !hasNPM || targetedIng.Omitted < 1 {
		t.Fatalf("targeted combined sync missing merged OS+npm rows or omitted private count: %+v", targetedIng)
	}
	// Exact key match between fleet prune and targeted ingest!
	fleetPrune := prunes[0]
	nsPrune := prunes[1]
	if fleetPrune.SyncGroup != targetedIng.SyncGroup || nsPrune.ScopeKey != targetedIng.ScopeKey {
		t.Fatalf("neutral sync_group/scope_key mismatch between fleet prune and targeted ingest")
	}
	matchedKey := false
	for _, k := range nsPrune.ActiveExternalKeys {
		if k == targetedIng.ExternalKey {
			matchedKey = true
		}
	}
	if !matchedKey {
		t.Fatalf("targeted neutral external_key %q not present in prune list %v", targetedIng.ExternalKey, nsPrune.ActiveExternalKeys)
	}

	// 5. 409 targeted_in_progress suppresses --prune-missing.
	mu.Lock()
	prunesBefore := len(prunes)
	nextConflictStatus = "targeted_in_progress"
	mu.Unlock()
	out.Reset()
	errOut.Reset()
	if c := K8sMain(context.Background(), []string{
		"sync", "--cluster-id", canaryCluster, "--all-namespaces", "--prune-missing", "--ci",
		"--url", inboundSrv.URL, "--ca", caFile,
	}, &out, &errOut, env); c != ExitRetryable {
		t.Fatalf("409 targeted_in_progress should exit %d, got %d", ExitRetryable, c)
	}
	if !strings.Contains(errOut.String(), "prune-missing suppressed") {
		t.Fatalf("expected prune-missing suppression warning, got: %s", errOut.String())
	}
	mu.Lock()
	if len(prunes) != prunesBefore {
		t.Fatalf("prune should have been suppressed on 409 targeted_in_progress")
	}
	// 6. Fleet 409 ignored does NOT fail sync or suppress --prune-missing!
	nextConflictStatus = "ignored"
	mu.Unlock()
	out.Reset()
	errOut.Reset()
	if c := K8sMain(context.Background(), []string{
		"sync", "--cluster-id", canaryCluster, "--all-namespaces", "--prune-missing", "--allow-empty-prune", "--ci",
		"--url", inboundSrv.URL, "--ca", caFile,
	}, &out, &errOut, env); c != 0 {
		t.Fatalf("fleet 409 ignored should exit 0 (owner exclusion), got %d (%s)", c, errOut.String())
	}
	mu.Lock()
	if len(prunes) != prunesBefore+1 {
		t.Fatalf("fleet 409 ignored should NOT suppress prune")
	}
	// 7. Targeted 409 ignored returns exit 9 (conflict) with actionable Console Restore/Re-enable guidance.
	mu.Unlock()
	out.Reset()
	errOut.Reset()
	if c := K8sMain(context.Background(), []string{
		"sync", "--cluster-id", canaryCluster, "--namespace", canaryNS,
		"--workload", "deployment/" + canaryWorkload, "--container", canaryContainer,
		"--url", inboundSrv.URL, "--ca", caFile,
	}, &out, &errOut, env); c != ExitConflict || !strings.Contains(errOut.String(), "Removed sources") || !strings.Contains(errOut.String(), "Re-enable") {
		t.Fatalf("targeted 409 ignored missing actionable recovery guidance: code=%d stderr=%q", c, errOut.String())
	}
}

func TestPush_CombinedReviewRetriesAndChunking(t *testing.T) {
	prevSleeps := ingestRetrySleeps
	ingestRetrySleeps = []time.Duration{time.Millisecond, time.Millisecond}
	defer func() { ingestRetrySleeps = prevSleeps }()

	const regHost = "reg.push.test"
	manAMD64Dig, _, _ := setupMockOCIRegistry(t, regHost)
	imgRef := regHost + "/org/api@" + manAMD64Dig

	repoDir := t.TempDir()
	pkgJSON := `{"name":"svc","version":"1.0.0","dependencies":{"lodash":"4.17.21","@acme/internal":"1.0.0"}}`
	lockJSON := `{
		"name":"svc","version":"1.0.0","lockfileVersion":3,
		"packages":{
			"":{"name":"svc","version":"1.0.0","dependencies":{"lodash":"4.17.21","@acme/internal":"1.0.0"}},
			"node_modules/lodash":{"version":"4.17.21","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"},
			"node_modules/@acme/internal":{"version":"1.0.0","resolved":"https://npm.internal.acme.test/@acme/internal/-/internal-1.0.0.tgz"}
		}
	}`
	patkpCfg := `{"private_patterns":["@corp/*"],"env":"staging","exposure":"internal"}`
	_ = os.WriteFile(filepath.Join(repoDir, "package.json"), []byte(pkgJSON), 0o600)
	_ = os.WriteFile(filepath.Join(repoDir, "package-lock.json"), []byte(lockJSON), 0o600)
	_ = os.WriteFile(filepath.Join(repoDir, ".patkp.json"), []byte(patkpCfg), 0o600)

	var attempts atomic.Int32
	var received []ingestBody
	var mu sync.Mutex
	inboundSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		b, _ := io.ReadAll(r.Body)
		if n == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		var req ingestBody
		_ = json.Unmarshal(b, &req)
		mu.Lock()
		received = append(received, req)
		mu.Unlock()
		if req.Chunk != nil && req.Chunk.Index < req.Chunk.Count-1 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer inboundSrv.Close()
	caFile := writeTestServerCA(t, inboundSrv)
	apiKey := testIngestAPIKey(0x44)
	env := testEnvMap(map[string]string{"PATKP_API_KEY": apiKey})

	var out, errOut bytes.Buffer

	// 1. --review --ci refused (exit 2).
	if c := PushMain(context.Background(), []string{"--name", "prod/api", "--repo", repoDir, "--review", "--ci"}, &out, &errOut, env); c != 2 {
		t.Fatalf("push --review --ci must exit 2, got %d", c)
	}
	// 2. --strict-held refuses when @acme/internal is held locally (exit 8).
	out.Reset()
	errOut.Reset()
	if c := PushMain(context.Background(), []string{"--name", "prod/api", "--repo", repoDir, "--strict-held", "--ci", "--url", inboundSrv.URL, "--ca", caFile}, &out, &errOut, env); c != ExitPrivacyViolation || strings.Contains(errOut.String(), "@acme/internal") {
		t.Fatalf("push --strict-held --ci should exit %d without leaking private pkg name: code=%d stderr=%q", ExitPrivacyViolation, c, errOut.String())
	}
	// 3. --review --full prints outgoing payload locally and makes zero HTTP calls.
	out.Reset()
	errOut.Reset()
	if c := PushMain(context.Background(), []string{"--name", "prod/api", "--repo", repoDir, "--review", "--full"}, &out, &errOut, env); c != 0 {
		t.Fatalf("push --review --full failed: %d %s", c, errOut.String())
	}
	if attempts.Load() != 0 || !strings.Contains(out.String(), `"external_key":"ci/v1/prod/api"`) || !strings.Contains(out.String(), "@acme/internal") {
		t.Fatalf("push --review --full unexpected output/calls: attempts=%d out=%s", attempts.Load(), out.String())
	}
	// 4. Combined --image + --repo push with RFC3339 --deploy-ts and transient 503 retry.
	out.Reset()
	errOut.Reset()
	if c := PushMain(context.Background(), []string{
		"--name", "production/api", "--image", imgRef, "--platform", "linux/amd64",
		"--repo", repoDir, "--deploy-ts", "2026-12-24T12:00:00Z", "--ci",
		"--url", inboundSrv.URL, "--ca", caFile,
	}, &out, &errOut, env); c != 0 {
		t.Fatalf("push combined failed: %d %s", c, errOut.String())
	}
	if attempts.Load() != 2 {
		t.Fatalf("expected 2 attempts (1 transient 503 retry), got %d", attempts.Load())
	}
	mu.Lock()
	req := received[0]
	mu.Unlock()
	wantSeq, _ := time.Parse(time.RFC3339, "2026-12-24T12:00:00Z")
	if req.CoverageScope != "combined" || req.Sequence != wantSeq.UnixMilli() || req.Placement == nil || req.Placement.Env != "staging" || req.Placement.Exposure != "internal" {
		t.Fatalf("unexpected combined push request (including .patkp.json defaults): %+v", req)
	}

	// 5. Chunked upload (>4096 rows -> 2 chunks: 202 then 204) via projection SBOM.
	bigRows := make([]Row, 4100)
	for i := range bigRows {
		bigRows[i] = Row{Ecosystem: "npm", Name: fmt.Sprintf("pkg-%04d", i), Version: "1.0.0"}
	}
	sbomPath := filepath.Join(t.TempDir(), "big.json")
	sbomBytes, _ := json.Marshal(map[string]any{"components": bigRows, "omitted_count": 0})
	_ = os.WriteFile(sbomPath, sbomBytes, 0o600)
	mu.Lock()
	received = nil
	mu.Unlock()
	out.Reset()
	errOut.Reset()
	if c := PushMain(context.Background(), []string{
		"--name", "big-app", "--sbom", sbomPath, "--ci",
		"--url", inboundSrv.URL, "--ca", caFile,
	}, &out, &errOut, env); c != 0 {
		t.Fatalf("chunked push failed: %d %s", c, errOut.String())
	}
	mu.Lock()
	if len(received) != 2 || received[0].Chunk == nil || received[0].Chunk.Index != 0 || received[0].Chunk.Count != 2 || received[1].Chunk.Index != 1 || received[1].Chunk.Count != 2 {
		t.Fatalf("expected 2 chunks (0/2 and 1/2), got %d chunks", len(received))
	}
	mu.Unlock()
}

func TestIngestVersionFloorPruneAndPathGuards(t *testing.T) {
	// 1. mergeIngestProjections golang/stdlib Declared floor must take minimum, and empty clears floor.
	p1 := Projection{Rows: []Row{{Ecosystem: "golang", Name: "stdlib", Version: "", Declared: "1.23"}}}
	p2 := Projection{Rows: []Row{{Ecosystem: "golang", Name: "stdlib", Version: "", Declared: "1.21"}}}
	pNone := Projection{Rows: []Row{{Ecosystem: "golang", Name: "stdlib", Version: "", Declared: ""}}}

	mMin := mergeIngestProjections(p1, p2)
	if len(mMin.Rows) != 1 || mMin.Rows[0].Declared != "1.21" {
		t.Fatalf("expected min stdlib floor 1.21, got %+v", mMin.Rows)
	}
	mClearA := mergeIngestProjections(p1, pNone)
	mClearB := mergeIngestProjections(pNone, p1)
	if mClearA.Rows[0].Declared != "" || mClearB.Rows[0].Declared != "" {
		t.Fatalf("expected empty stdlib floor when any module lacks enforcement, got %q / %q", mClearA.Rows[0].Declared, mClearB.Rows[0].Declared)
	}

	// 2. Fleet --platform + --prune-missing refused with exit 2 (never silently retire other architectures).
	var out, errOut bytes.Buffer
	if c := K8sMain(context.Background(), []string{"sync", "--all-namespaces", "--platform", "linux/amd64", "--prune-missing"}, &out, &errOut, testEnvMap(nil)); c != 2 {
		t.Fatalf("fleet --platform --prune-missing must exit 2, got %d (%s)", c, errOut.String())
	}

	// 3. Out-of-repo SBOM symlink refused cleanly and --ci stderr never leaks raw paths.
	outsideDir := t.TempDir()
	secretSBOM := filepath.Join(outsideDir, "secret-outside.cdx.json")
	_ = os.WriteFile(secretSBOM, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}`), 0o600)
	repoDir := t.TempDir()
	_ = os.Symlink(secretSBOM, filepath.Join(repoDir, "bom.cdx.json"))

	out.Reset()
	errOut.Reset()
	if c := PushMain(context.Background(), []string{"--name", "svc", "--repo", repoDir, "--ci"}, &out, &errOut, testEnvMap(map[string]string{"PATKP_API_KEY": testIngestAPIKey(0x55)})); c != 1 {
		t.Fatalf("symlink escape SBOM must exit 1, got %d", c)
	}
	if strings.Contains(errOut.String(), outsideDir) || strings.Contains(errOut.String(), "secret-outside") {
		t.Fatalf("symlink error leaked host path under --ci: %s", errOut.String())
	}
}

func TestFleetSyncAndPushValidation(t *testing.T) {
	prevSleeps := ingestRetrySleeps
	prevDeadline := ingestCIDeadline
	prevPerReq := ingestCIPerReqTimeout
	ingestRetrySleeps = []time.Duration{time.Millisecond, time.Millisecond}
	defer func() {
		ingestRetrySleeps = prevSleeps
		ingestCIDeadline = prevDeadline
		ingestCIPerReqTimeout = prevPerReq
	}()

	apiKey := testIngestAPIKey(0x66)
	env := testEnvMap(map[string]string{"PATKP_API_KEY": apiKey})
	const regHost = "reg.fleet.test"
	manAMD64Dig, _, _ := setupMockOCIRegistry(t, regHost)
	imgAMD64 := "containerd://" + regHost + "/org/api@" + manAMD64Dig

	// Mixed healthy + non-Ready pod + degraded ReplicaSet lookup suppresses --prune-missing
	// and never uploads a degraded fallback replicaset/ identity.
	var mu sync.Mutex
	var ingestKeys []string
	pruneCount := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/v1/ingest":
			var req ingestBody
			_ = json.Unmarshal(b, &req)
			ingestKeys = append(ingestKeys, req.ExternalKey)
			w.WriteHeader(http.StatusNoContent)
		case "/v1/ingest/prune":
			pruneCount++
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()
	caFile := writeTestServerCA(t, srv)

	prevK8s := k8sOpts
	defer func() { k8sOpts = prevK8s }()
	k8sOpts = k8s.Options{KubectlBin: writeTestKubectl(t, fmt.Sprintf(`
case "$*" in
  *"get pods"*)
    cat <<'EOF'
{"items":[
  {"metadata":{"name":"healthy-1","namespace":"prod","ownerReferences":[{"kind":"Deployment","name":"api","controller":true}]},"spec":{"nodeName":"n1"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"name":"app","imageID":"%s","ready":true}]}},
  {"metadata":{"name":"starting-1","namespace":"prod"},"spec":{"nodeName":"n1"},"status":{"phase":"Pending","containerStatuses":[{"name":"app","imageID":"","ready":false}]}},
  {"metadata":{"name":"rs-degraded-1","namespace":"prod","ownerReferences":[{"kind":"ReplicaSet","name":"worker-xyz","uid":"u1","controller":true}]},"spec":{"nodeName":"n1"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"name":"worker","imageID":"%s","ready":true}]}}
]}
EOF
    ;;
  *"get replicasets"*|*"get replicaset"*)
    echo "Forbidden" >&2
    exit 1
    ;;
  *"get node n1"*)
    echo '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}'
    ;;
esac
`, imgAMD64, imgAMD64))}

	var out, errOut bytes.Buffer
	code := K8sMain(context.Background(), []string{
		"sync", "--cluster-id", "c-deg", "--all-namespaces", "--prune-missing", "--ci",
		"--url", srv.URL, "--ca", caFile,
	}, &out, &errOut, env)
	if code != ExitIncompleteDiscovery {
		t.Fatalf("degraded fleet sync should exit %d, got %d", ExitIncompleteDiscovery, code)
	}
	mu.Lock()
	if pruneCount != 0 {
		t.Fatalf("degraded discovery must suppress prune, got %d prune calls", pruneCount)
	}
	if len(ingestKeys) != 1 || strings.Contains(ingestKeys[0], "replicaset") {
		t.Fatalf("should upload only healthy workload and never degraded replicaset fallback: %v", ingestKeys)
	}
	mu.Unlock()

	// --all-namespaces --include-kube-system=false --prune-missing and
	// --include-init-containers=false --prune-missing both exit 2; default fleet includes init container.
	out.Reset()
	errOut.Reset()
	if c := K8sMain(context.Background(), []string{"sync", "--all-namespaces", "--include-kube-system=false", "--prune-missing"}, &out, &errOut, env); c != 2 {
		t.Fatalf("expected exit 2 for --include-kube-system=false --prune-missing, got %d", c)
	}
	out.Reset()
	errOut.Reset()
	if c := K8sMain(context.Background(), []string{"sync", "--all-namespaces", "--include-init-containers=false", "--prune-missing"}, &out, &errOut, env); c != 2 {
		t.Fatalf("expected exit 2 for --include-init-containers=false --prune-missing, got %d", c)
	}

	// Lossless push external_key (spaces, punctuation, case, Unicode never collide).
	k1, _, err1 := buildPushIdentity("production/api worker", false, "")
	k2, _, err2 := buildPushIdentity("production/api-worker", false, "")
	k3, _, err3 := buildPushIdentity("Production/api-worker", false, "")
	k4, _, err4 := buildPushIdentity("svc-α", false, "")
	k5, _, err5 := buildPushIdentity("svc-β", false, "")
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || err5 != nil {
		t.Fatalf("unexpected buildPushIdentity errors")
	}
	if k2 != "ci/v1/production/api-worker" {
		t.Fatalf("safe slug should stay ci/v1/..., got %q", k2)
	}
	seenKeys := map[string]bool{k1: true, k2: true, k3: true, k4: true, k5: true}
	if len(seenKeys) != 5 {
		t.Fatalf("distinct push names collided: %q %q %q %q %q", k1, k2, k3, k4, k5)
	}

	// Repo holds private-registry npm/@acme/internal in Pending; SBOM emits plain
	// pkg:npm/%40acme/internal@1.0.0; merged projection MUST suppress it from Rows!
	repoPriv := t.TempDir()
	_ = os.WriteFile(filepath.Join(repoPriv, "package.json"), []byte(`{"name":"app","version":"1.0.0","dependencies":{"lodash":"4.17.21","@acme/internal":"1.0.0"}}`), 0o600)
	_ = os.WriteFile(filepath.Join(repoPriv, "package-lock.json"), []byte(`{"name":"app","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"app","version":"1.0.0","dependencies":{"lodash":"4.17.21","@acme/internal":"1.0.0"}},"node_modules/lodash":{"version":"4.17.21","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"},"node_modules/@acme/internal":{"version":"1.0.0","resolved":"https://npm.internal.acme.test/@acme/internal/-/internal-1.0.0.tgz"}}}`), 0o600)
	sbomPub := filepath.Join(t.TempDir(), "sbom.cdx.json")
	_ = os.WriteFile(sbomPub, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"@acme/internal","version":"1.0.0","purl":"pkg:npm/%40acme/internal@1.0.0"},{"type":"library","name":"lodash","version":"4.17.21","purl":"pkg:npm/lodash@4.17.21"}]}`), 0o600)
	rp, err := projectRepoDir(context.Background(), repoPriv, nil, true)
	if err != nil {
		t.Fatalf("projectRepoDir: %v", err)
	}
	sp, err := projectSBOMFile(context.Background(), sbomPub, "", nil, true)
	if err != nil {
		t.Fatalf("projectSBOMFile: %v", err)
	}
	mergedPriv := mergeIngestProjections(rp, sp)
	for _, r := range mergedPriv.Rows {
		if r.Name == "@acme/internal" {
			t.Fatalf("held private package leaked into merged Rows via SBOM: %+v", mergedPriv.Rows)
		}
	}

	// Out-of-repo Cargo.lock and .github/workflows symlinks refused.
	outside := t.TempDir()
	outCargo := filepath.Join(outside, "Cargo.lock")
	_ = os.WriteFile(outCargo, []byte("version = 3\n[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\n"), 0o600)
	repoCargo := t.TempDir()
	_ = os.Symlink(outCargo, filepath.Join(repoCargo, "Cargo.lock"))
	if _, err := projectRepoDir(context.Background(), repoCargo, nil, true); err == nil {
		t.Fatalf("out-of-repo Cargo.lock symlink must be rejected")
	}
	outWF := filepath.Join(outside, "ci.yml")
	_ = os.WriteFile(outWF, []byte("name: ci\non: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n"), 0o600)
	repoWF := t.TempDir()
	_ = os.MkdirAll(filepath.Join(repoWF, ".github", "workflows"), 0o700)
	_ = os.Symlink(outWF, filepath.Join(repoWF, ".github", "workflows", "ci.yml"))
	if _, err := projectRepoDir(context.Background(), repoWF, nil, true); err == nil {
		t.Fatalf("out-of-repo .github/workflows symlink must be rejected")
	}

	// Trimmed --private pattern matches both GOPRIVATE check and Project().
	cleanPat, ok := normalizePrivatePattern("  github.com/acme/*  ")
	if !ok || cleanPat != "github.com/acme/*" {
		t.Fatalf("normalizePrivatePattern failed: %q %v", cleanPat, ok)
	}
	projGo, err := Project([]byte(`{"components":[{"ecosystem":"golang","name":"github.com/acme/secret","version":"v1.0.0"}],"omitted_count":0}`), "projection", Rules{Private: []string{cleanPat}})
	if err != nil || len(projGo.Rows) != 0 || len(projGo.Pending) != 1 {
		t.Fatalf("normalized private pattern did not hold Go module: rows=%+v pending=%+v err=%v", projGo.Rows, projGo.Pending, err)
	}

	// Invalid --env / --exposure / .patkp.json placement values must NOT echo canary in stderr.
	const placementCanary = "CANARY_SECRET_ENV_VALUE"
	out.Reset()
	errOut.Reset()
	if c := PushMain(context.Background(), []string{"--name", "svc", "--repo", repoPriv, "--env", placementCanary, "--ci"}, &out, &errOut, env); c != 2 || strings.Contains(errOut.String(), placementCanary) {
		t.Fatalf("--env error leaked canary: code=%d stderr=%q", c, errOut.String())
	}
	badCfgRepo := t.TempDir()
	_ = os.WriteFile(filepath.Join(badCfgRepo, ".patkp.json"), []byte(`{"exposure":"`+placementCanary+`"}`), 0o600)
	out.Reset()
	errOut.Reset()
	if c := PushMain(context.Background(), []string{"--name", "svc", "--repo", badCfgRepo, "--ci"}, &out, &errOut, env); c != 2 || strings.Contains(errOut.String(), placementCanary) {
		t.Fatalf(".patkp.json error leaked canary: code=%d stderr=%q", c, errOut.String())
	}

	// Stalled server obeys short injectable CI retry deadline.
	blockCh := make(chan struct{})
	stallSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-blockCh:
		case <-r.Context().Done():
		}
	}))
	defer func() {
		close(blockCh)
		stallSrv.Close()
	}()
	stallCA := writeTestServerCA(t, stallSrv)
	ingestCIDeadline = 120 * time.Millisecond
	ingestCIPerReqTimeout = 50 * time.Millisecond
	stallClient, err := newIngestClient(stallCA)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	perr := postIngestRun(context.Background(), stallClient, stallSrv.URL, apiKey, [][]byte{[]byte(`{}`)}, true)
	if perr == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("stalled CI ingest did not honor deadline: err=%v dur=%v", perr, time.Since(start))
	}

	// --strict-held refuses when a distribution package matches --private (reasonDebPriv in NotCovered).
	privDistro := Projection{
		Rows:       []Row{{Ecosystem: "apk-alpine-3.22", Name: "musl", Version: "1.2.5-r8"}},
		NotCovered: []Held{{Row: Row{Ecosystem: "apk-alpine-3.22", Name: "acme-internal", Version: "1.0.0"}, Reason: reasonDebPriv}},
		Omitted:    1,
	}
	if err := checkHeldPolicy(privDistro, false, true, true, 0); err == nil {
		t.Fatalf("--strict-held must refuse private-pattern-matched distribution package")
	}

	// Stateless error descriptions must NOT claim "run kept for the next attempt".
	for _, e := range []error{errLost, errNoNet, errHeld, context.DeadlineExceeded} {
		msg := describeIngestError(e, ingestErrTargeted)
		if strings.Contains(msg, "run kept") {
			t.Fatalf("stateless error still promised saved retry: %q", msg)
		}
	}
}

func TestRolloutAndChunkUploadGuards(t *testing.T) {
	prevSleeps := ingestRetrySleeps
	prevDeadline := ingestCIDeadline
	prevPerReq := ingestCIPerReqTimeout
	prevK8s := k8sOpts
	ingestRetrySleeps = []time.Duration{time.Millisecond, time.Millisecond}
	defer func() {
		ingestRetrySleeps = prevSleeps
		ingestCIDeadline = prevDeadline
		ingestCIPerReqTimeout = prevPerReq
		k8sOpts = prevK8s
	}()

	apiKey := testIngestAPIKey(0x77)
	env := testEnvMap(map[string]string{"PATKP_API_KEY": apiKey})
	const regHost = "reg.rollout.test"
	manAMD64Dig, manARM64Dig, _ := setupMockOCIRegistry(t, regHost)
	imgA := "containerd://" + regHost + "/org/api@" + manAMD64Dig
	imgB := "containerd://" + regHost + "/org/api@" + manARM64Dig

	// Split rollout moving regular sidecar `envoy` (imgA) to native init sidecar `envoy` (imgB)
	// produces the same external_key with conflicting digests -> MUST skip entire group (0 uploads) & suppress prune!
	var mu sync.Mutex
	uploads := 0
	prunes := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path == "/v1/ingest" {
			uploads++
		} else if r.URL.Path == "/v1/ingest/prune" {
			prunes++
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	caFile := writeTestServerCA(t, srv)

	k8sOpts = k8s.Options{KubectlBin: writeTestKubectl(t, fmt.Sprintf(`
case "$*" in
  *"get pods"*"--field-selector=status.phase!=Succeeded,status.phase!=Failed"*)
    cat <<'EOF'
{"items":[
  {"metadata":{"name":"api-old","namespace":"prod","ownerReferences":[{"kind":"Deployment","name":"api","controller":true}]},"spec":{"nodeName":"n1"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"name":"envoy","imageID":"%s","ready":true}]}},
  {"metadata":{"name":"api-new","namespace":"prod","ownerReferences":[{"kind":"Deployment","name":"api","controller":true}]},"spec":{"nodeName":"n1","initContainers":[{"name":"envoy","restartPolicy":"Always"}]},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"initContainerStatuses":[{"name":"envoy","imageID":"%s","ready":true}]}}
]}
EOF
    ;;
  *"get node n1"*)
    echo '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}'
    ;;
esac
`, imgA, imgB))}
	var out, errOut bytes.Buffer
	if c := K8sMain(context.Background(), []string{"sync", "--cluster-id", "c-roll", "--all-namespaces", "--prune-missing", "--ci", "--url", srv.URL, "--ca", caFile}, &out, &errOut, env); c != ExitWorkloadUnavailable {
		t.Fatalf("split regular/native-sidecar rollout should exit %d, got %d", ExitWorkloadUnavailable, c)
	}
	mu.Lock()
	if uploads != 0 || prunes != 0 {
		t.Fatalf("conflicting regular/native-sidecar group must upload 0 and prune 0, got uploads=%d prunes=%d", uploads, prunes)
	}
	mu.Unlock()

	// Delayed multi-chunk upload where total duration (4 chunks * 30ms = 120ms)
	// exceeds per-request timeout (70ms) but fits overall CI deadline (1s) MUST succeed!
	chunkHits := 0
	delaySrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(30 * time.Millisecond)
		b, _ := io.ReadAll(r.Body)
		var req ingestBody
		_ = json.Unmarshal(b, &req)
		mu.Lock()
		chunkHits++
		mu.Unlock()
		if req.Chunk != nil && req.Chunk.Index < req.Chunk.Count-1 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer delaySrv.Close()
	delayCA := writeTestServerCA(t, delaySrv)
	ingestCIPerReqTimeout = 70 * time.Millisecond
	ingestCIDeadline = time.Second
	delayClient, err := newIngestClient(delayCA)
	if err != nil {
		t.Fatal(err)
	}
	var bodies [][]byte
	for i := 0; i < 4; i++ {
		idx, cnt := i, 4
		b, _ := json.Marshal(ingestBody{ExternalKey: "ci/v1/x", CoverageScope: "app_only", IngestMode: "targeted", Run: newRun(), Sequence: 100, Collected: now().UTC().Format(time.RFC3339), Chunk: &chunkRef{Index: idx, Count: cnt}, Components: []Row{}})
		bodies = append(bodies, b)
	}
	if err := postIngestRun(context.Background(), delayClient, delaySrv.URL, apiKey, bodies, true); err != nil {
		t.Fatalf("multi-chunk upload exceeding per-req timeout (but within overall CI deadline) failed: %v", err)
	}
	if chunkHits != 4 {
		t.Fatalf("expected 4 chunk hits, got %d", chunkHits)
	}

	// Invalid k8s subcommand carrying --api-key=<secret> MUST NOT echo secret to stdout/stderr.
	out.Reset()
	errOut.Reset()
	if c := K8sMain(context.Background(), []string{"--api-key=" + apiKey, "--ci"}, &out, &errOut, env); c != 2 {
		t.Fatalf("expected exit 2, got %d", c)
	}
	if strings.Contains(out.String(), apiKey) || strings.Contains(errOut.String(), apiKey) {
		t.Fatalf("API key echoed in stderr/stdout")
	}

	// Immediate transport failure in CI postIngestPrune must NOT report context.Canceled
	// and must give prune-specific recovery advice (never --deploy-ts).
	closedSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closedCA := writeTestServerCA(t, closedSrv)
	closedURL := closedSrv.URL
	closedSrv.Close()
	ingestCIPerReqTimeout = 5 * time.Second
	ingestCIDeadline = 5 * time.Second
	closedClient, err := newIngestClient(closedCA)
	if err != nil {
		t.Fatal(err)
	}
	pruneErr := postIngestPrune(context.Background(), closedClient, closedURL, apiKey, pruneBody{SyncGroup: "g", SyncSeq: 100, ActiveExternalKeys: []string{"k"}}, true)
	if pruneErr == nil || errors.Is(pruneErr, context.Canceled) {
		t.Fatalf("immediate transport error misclassified as canceled: %v", pruneErr)
	}
	pruneMsg := describeIngestError(pruneErr, ingestErrPrune)
	if strings.Contains(pruneMsg, "--deploy-ts") || !strings.Contains(pruneMsg, "--prune-missing") {
		t.Fatalf("prune error message should advise fleet sync (--prune-missing), got: %q", pruneMsg)
	}

	// Isolated Pending pod alongside healthy workload (all lookups succeeding!)
	// must suppress --prune-missing AND return exit 1 even WITHOUT --prune-missing!
	k8sOpts = k8s.Options{KubectlBin: writeTestKubectl(t, fmt.Sprintf(`
case "$*" in
  *"get pods"*"--field-selector=status.phase!=Succeeded,status.phase!=Failed"*)
    cat <<'EOF'
{"items":[
  {"metadata":{"name":"healthy-1","namespace":"prod","ownerReferences":[{"kind":"Deployment","name":"api","controller":true}]},"spec":{"nodeName":"n1"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"name":"app","imageID":"%s","ready":true}]}},
  {"metadata":{"name":"pending-1","namespace":"prod","ownerReferences":[{"kind":"Deployment","name":"worker","controller":true}]},"spec":{"nodeName":"n1"},"status":{"phase":"Pending"}}
]}
EOF
    ;;
  *"get node n1"*)
    echo '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}'
    ;;
esac
`, imgA))}
	mu.Lock()
	uploads, prunes = 0, 0
	mu.Unlock()
	out.Reset()
	errOut.Reset()
	if c := K8sMain(context.Background(), []string{"sync", "--cluster-id", "c-pend", "--all-namespaces", "--prune-missing", "--ci", "--url", srv.URL, "--ca", caFile}, &out, &errOut, env); c != ExitIncompleteDiscovery {
		t.Fatalf("isolated pending pod with --prune-missing should exit %d, got %d", ExitIncompleteDiscovery, c)
	}
	mu.Lock()
	if uploads != 1 || prunes != 0 {
		t.Fatalf("expected 1 healthy upload and 0 prunes, got uploads=%d prunes=%d", uploads, prunes)
	}
	mu.Unlock()
	// Also without --prune-missing: must still exit 3 and report incomplete discovery counts!
	out.Reset()
	errOut.Reset()
	if c := K8sMain(context.Background(), []string{"sync", "--cluster-id", "c-pend", "--all-namespaces", "--ci", "--url", srv.URL, "--ca", caFile}, &out, &errOut, env); c != ExitIncompleteDiscovery || !strings.Contains(errOut.String(), "discovery was incomplete") || strings.Contains(errOut.String(), "worker") {
		t.Fatalf("incomplete discovery without --prune-missing must exit %d with counts-only warning: code=%d stderr=%q", ExitIncompleteDiscovery, c, errOut.String())
	}
}

func TestGoPrivacyAcrossRepoAndSBOM(t *testing.T) {
	// Isolate developer/CI Go privacy environment before running Go privacy assertions.
	t.Setenv("GOENV", filepath.Join(t.TempDir(), "go.env"))
	t.Setenv("GOPRIVATE", "")
	t.Setenv("GONOPROXY", "")
	t.Setenv("GONOSUMDB", "")

	// (case A): Go SameOrgPatterns from repo go.mod must suppress matching
	// Go modules from a merged CycloneDX SBOM AND trigger --strict-held!
	goRepo := t.TempDir()
	_ = os.WriteFile(filepath.Join(goRepo, "go.mod"), []byte("module github.com/acme/api\n\ngo 1.22\n\nrequire golang.org/x/text v0.16.0\n"), 0o600)
	goSBOM := filepath.Join(t.TempDir(), "go.cdx.json")
	_ = os.WriteFile(goSBOM, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"github.com/acme/internal","version":"v1.0.0","purl":"pkg:golang/github.com/acme/internal@v1.0.0"},{"type":"library","name":"golang.org/x/net","version":"v0.26.0","purl":"pkg:golang/golang.org/x/net@v0.26.0"}]}`), 0o600)
	rp, err := projectRepoDir(context.Background(), goRepo, nil, true)
	if err != nil {
		t.Fatalf("projectRepoDir: %v", err)
	}
	sp, err := projectSBOMFile(context.Background(), goSBOM, goRepo, nil, true)
	if err != nil {
		t.Fatalf("projectSBOMFile: %v", err)
	}
	mergedGo := mergeIngestProjections(rp, sp)
	for _, r := range mergedGo.Rows {
		if r.Name == "github.com/acme/internal" {
			t.Fatalf("Go SameOrgPatterns did not suppress SBOM same-org module: %+v", mergedGo.Rows)
		}
	}
	if err := checkHeldPolicy(mergedGo, false, true, true, 0); err == nil {
		t.Fatalf("--strict-held must refuse same-org Go module held from SBOM")
	}

	// (case B): Explicit --sbom AND auto-discovered --repo SBOM-only directories
	// containing Go modules MUST enforce GOPRIVATE!
	t.Setenv("GOPRIVATE", "github.com/secretorg/*")
	if _, err := projectSBOMFile(context.Background(), goSBOM, "", nil, true); err == nil {
		t.Fatalf("SBOM-only Go upload must enforce GOPRIVATE when --private lacks pattern")
	}
	if _, err := projectSBOMFile(context.Background(), goSBOM, "", []string{"github.com/secretorg/*"}, true); err != nil {
		t.Fatalf("SBOM-only Go upload with matching --private should pass: %v", err)
	}
	sbomOnlyRepo := t.TempDir()
	_ = os.WriteFile(filepath.Join(sbomOnlyRepo, "inventory.cdx.json"), []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"github.com/secretorg/internal","version":"v1.0.0","purl":"pkg:golang/github.com/secretorg/internal@v1.0.0"}]}`), 0o600)
	if _, err := projectRepoDir(context.Background(), sbomOnlyRepo, nil, true); err == nil {
		t.Fatalf("auto-discovered SBOM inside --repo must enforce GOPRIVATE")
	}
	if p, err := projectRepoDir(context.Background(), sbomOnlyRepo, []string{"github.com/secretorg/*"}, true); err != nil || len(p.Rows) != 0 {
		t.Fatalf("auto-discovered SBOM with matching --private should hold private module: rows=%+v err=%v", p.Rows, err)
	}

	// Deeply nested non-Git repo beyond default fallback maxDepth (16) MUST fail closed as truncated!
	deepRepo := t.TempDir()
	_ = os.WriteFile(filepath.Join(deepRepo, "package.json"), []byte(`{"name":"root","version":"1.0.0"}`), 0o600)
	_ = os.WriteFile(filepath.Join(deepRepo, "package-lock.json"), []byte(`{"name":"root","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"root","version":"1.0.0"}}}`), 0o600)
	deepSub := filepath.Join(deepRepo, "d01", "d02", "d03", "d04", "d05", "d06", "d07", "d08", "d09", "d10", "d11", "d12", "d13", "d14", "d15", "d16", "d17")
	_ = os.MkdirAll(deepSub, 0o700)
	_ = os.WriteFile(filepath.Join(deepSub, "package-lock.json"), []byte(`{"name":"deep","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"deep","version":"1.0.0"}}}`), 0o600)
	if _, err := projectRepoDir(context.Background(), deepRepo, nil, true); err == nil || !strings.Contains(err.Error(), "incomplete") {
		t.Fatalf("deeply nested non-Git repo beyond maxDepth must fail closed as incomplete, got: %v", err)
	}

	// Truncated non-Git repository walk beyond maxFallbackWalkEntries MUST fail closed!
	prevMax := maxFallbackWalkEntries
	maxFallbackWalkEntries = 4
	defer func() { maxFallbackWalkEntries = prevMax }()
	truncRepo := t.TempDir()
	_ = os.WriteFile(filepath.Join(truncRepo, "package.json"), []byte(`{"name":"a","version":"1.0.0"}`), 0o600)
	_ = os.WriteFile(filepath.Join(truncRepo, "package-lock.json"), []byte(`{"name":"a","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"a","version":"1.0.0"}}}`), 0o600)
	for i := 0; i < 6; i++ {
		_ = os.WriteFile(filepath.Join(truncRepo, fmt.Sprintf("extra-%d.txt", i)), []byte("x"), 0o600)
	}
	if _, err := projectRepoDir(context.Background(), truncRepo, nil, true); err == nil || !strings.Contains(err.Error(), "incomplete") {
		t.Fatalf("truncated non-Git walk must fail closed, got: %v", err)
	}

	// Strict-held advice is accurate both inside --ci and outside --ci.
	errStrictCI := checkHeldPolicy(mergedGo, false, true, true, 1)
	if errStrictCI == nil || strings.Contains(errStrictCI.Error(), "nothing sent") || !strings.Contains(errStrictCI.Error(), "1 earlier target") || strings.Contains(errStrictCI.Error(), "--keep-local-held") {
		t.Fatalf("/53 CI strict-held message mismatch: %v", errStrictCI)
	}
	errStrictLocal := checkHeldPolicy(mergedGo, false, true, false, 0)
	if errStrictLocal == nil || !strings.Contains(errStrictLocal.Error(), "remove --strict-held and pass --keep-local-held") {
		t.Fatalf("non-CI strict-held message must advise both removing --strict-held and passing --keep-local-held: %v", errStrictLocal)
	}

	// Ordinary fleet upload transport failure must recommend rerunning fleet sync,
	// NOT --deploy-ts!
	fleetMsg := describeIngestError(errLost, ingestErrFleet)
	if strings.Contains(fleetMsg, "--deploy-ts") || !strings.Contains(fleetMsg, "rerun fleet sync") {
		t.Fatalf("ordinary fleet failure should recommend fleet sync, not --deploy-ts: %q", fleetMsg)
	}
}

func TestPushInputsAndTransportErrors(t *testing.T) {
	// Empty SBOM generator stub must be refused by default in BOTH
	// standalone `patkp push --sbom` and combined `patkp k8s sync --workload ... --sbom`,
	// and allowed only with explicit `--allow-empty`.
	t.Run("EmptySBOMSafeguard", func(t *testing.T) {
		dir := t.TempDir()
		emptySBOM := filepath.Join(dir, "empty.cdx.json")
		if err := os.WriteFile(emptySBOM, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		var calls int
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			w.WriteHeader(http.StatusNoContent)
		}))
		defer srv.Close()
		caFile := writeTestServerCA(t, srv)
		apiKey := testIngestAPIKey(0x51)
		env := testEnvMap(map[string]string{"PATKP_API_KEY": apiKey})

		// 1. Standalone push --sbom with empty CycloneDX stub -> exit 2, 0 HTTP calls.
		var out, errOut bytes.Buffer
		code := PushMain(context.Background(), []string{
			"--name", "prod/empty-sbom", "--sbom", emptySBOM,
			"--url", srv.URL, "--ca", caFile, "--ci",
		}, &out, &errOut, env)
		if code != 2 || calls != 0 || !strings.Contains(errOut.String(), "--allow-empty") {
			t.Fatalf("empty standalone SBOM push: code=%d calls=%d err=%q", code, calls, errOut.String())
		}

		// 2. Standalone push --sbom with --allow-empty -> exit 0, 1 HTTP call.
		out.Reset()
		errOut.Reset()
		code = PushMain(context.Background(), []string{
			"--name", "prod/empty-sbom", "--sbom", emptySBOM, "--allow-empty",
			"--url", srv.URL, "--ca", caFile, "--ci",
		}, &out, &errOut, env)
		if code != 0 || calls != 1 {
			t.Fatalf("empty standalone SBOM with --allow-empty: code=%d calls=%d err=%q", code, calls, errOut.String())
		}

		// 3. Combined k8s sync --workload ... --sbom with empty CycloneDX stub -> exit 2, 0 new HTTP calls.
		const regHost = "reg.empty-sbom.test"
		manAMD64Dig, _, _ := setupMockOCIRegistry(t, regHost)
		imgAMD64 := "containerd://" + regHost + "/org/api@" + manAMD64Dig
		podsJSON := fmt.Sprintf(`{"items":[{"metadata":{"name":"api-1","namespace":"prod","ownerReferences":[{"kind":"Deployment","name":"api","controller":true}]},"spec":{"nodeName":"node-amd"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"name":"app","imageID":"%s","ready":true}]}}]}`, imgAMD64)
		prevK8s := k8sOpts
		t.Cleanup(func() { k8sOpts = prevK8s })
		k8sOpts = k8s.Options{KubectlBin: writeTestKubectl(t, fmt.Sprintf(`
case "$*" in
  *"get namespace kube-system -o json"*) echo '{"metadata":{"name":"kube-system","uid":"uid-empty-sbom"}}' ;;
  *"get pods"*) cat <<'EOF'
%s
EOF
    ;;
  *"get node node-amd"*) echo '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}' ;;
  *) echo '{"items":[]}' ;;
esac
`, podsJSON))}

		calls = 0
		out.Reset()
		errOut.Reset()
		code = K8sMain(context.Background(), []string{
			"sync", "--namespace", "prod", "--workload", "deployment/api", "--container", "app",
			"--sbom", emptySBOM, "--url", srv.URL, "--ca", caFile, "--ci",
		}, &out, &errOut, env)
		if code != 2 || calls != 0 || !strings.Contains(errOut.String(), "--allow-empty") {
			t.Fatalf("empty combined k8s sync --sbom: code=%d calls=%d err=%q", code, calls, errOut.String())
		}

		// 4. Combined k8s sync --workload ... --sbom --allow-empty -> exit 0, 1 HTTP call.
		out.Reset()
		errOut.Reset()
		code = K8sMain(context.Background(), []string{
			"sync", "--namespace", "prod", "--workload", "deployment/api", "--container", "app",
			"--sbom", emptySBOM, "--allow-empty", "--url", srv.URL, "--ca", caFile, "--ci",
		}, &out, &errOut, env)
		if code != 0 || calls != 1 {
			t.Fatalf("empty combined k8s sync --sbom --allow-empty: code=%d calls=%d err=%q", code, calls, errOut.String())
		}

		// 5. Valid lockfile MUST NOT mask an empty auto-discovered SBOM inside --repo
		// for either `patkp push --repo` or targeted `patkp k8s sync --repo`.
		mixedRepo := t.TempDir()
		validPkgLock := `{"name":"app","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"app","version":"1.0.0"},"node_modules/lodash":{"version":"4.17.21"}}}`
		if err := os.WriteFile(filepath.Join(mixedRepo, "package-lock.json"), []byte(validPkgLock), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(mixedRepo, "inventory.cdx.json"), []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		calls = 0
		out.Reset()
		errOut.Reset()
		code = PushMain(context.Background(), []string{
			"--name", "prod/mixed-empty-sbom", "--repo", mixedRepo,
			"--url", srv.URL, "--ca", caFile, "--ci",
		}, &out, &errOut, env)
		if code != 2 || calls != 0 || !strings.Contains(errOut.String(), "--allow-empty") {
			t.Fatalf("push mixed lockfile+empty SBOM: code=%d calls=%d err=%q", code, calls, errOut.String())
		}
		out.Reset()
		errOut.Reset()
		code = PushMain(context.Background(), []string{
			"--name", "prod/mixed-empty-sbom", "--repo", mixedRepo, "--allow-empty",
			"--url", srv.URL, "--ca", caFile, "--ci",
		}, &out, &errOut, env)
		if code != 0 || calls != 1 {
			t.Fatalf("push mixed lockfile+empty SBOM with --allow-empty: code=%d calls=%d err=%q", code, calls, errOut.String())
		}
		calls = 0
		out.Reset()
		errOut.Reset()
		code = K8sMain(context.Background(), []string{
			"sync", "--namespace", "prod", "--workload", "deployment/api", "--container", "app",
			"--repo", mixedRepo, "--url", srv.URL, "--ca", caFile, "--ci",
		}, &out, &errOut, env)
		if code != 2 || calls != 0 || !strings.Contains(errOut.String(), "--allow-empty") {
			t.Fatalf("k8s sync mixed lockfile+empty SBOM: code=%d calls=%d err=%q", code, calls, errOut.String())
		}
		out.Reset()
		errOut.Reset()
		code = K8sMain(context.Background(), []string{
			"sync", "--namespace", "prod", "--workload", "deployment/api", "--container", "app",
			"--repo", mixedRepo, "--allow-empty", "--url", srv.URL, "--ca", caFile, "--ci",
		}, &out, &errOut, env)
		if code != 0 || calls != 1 {
			t.Fatalf("k8s sync mixed lockfile+empty SBOM with --allow-empty: code=%d calls=%d err=%q", code, calls, errOut.String())
		}
	})

	// Unreadable recognized manifest candidates (broken symlink or
	// missing git-tracked manifest) alongside a valid manifest must fail closed
	// as incomplete discovery rather than silently dropping an ecosystem.
	t.Run("UnreadableManifestCandidates", func(t *testing.T) {
		validPkgLock := `{"name":"app","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"app","version":"1.0.0"},"node_modules/lodash":{"version":"4.17.21"}}}`

		// Case A: Non-Git repo with valid package-lock.json + broken Cargo.lock symlink.
		symRepo := t.TempDir()
		if err := os.WriteFile(filepath.Join(symRepo, "package-lock.json"), []byte(validPkgLock), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(symRepo, "does-not-exist"), filepath.Join(symRepo, "Cargo.lock")); err != nil {
			t.Fatal(err)
		}
		if _, err := projectRepoDir(context.Background(), symRepo, nil, true); err == nil || !strings.Contains(err.Error(), "incomplete") {
			t.Fatalf("broken Cargo.lock symlink must fail as incomplete discovery, got: %v", err)
		}

		// Case B: Git repo with valid package-lock.json + git-tracked Cargo.lock deleted from worktree.
		if _, lookErr := exec.LookPath("git"); lookErr == nil {
			gitRepo := t.TempDir()
			runGit := func(args ...string) {
				t.Helper()
				cmd := exec.Command("git", append([]string{"-C", gitRepo}, args...)...)
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
				}
			}
			runGit("init", "-q")
			runGit("config", "user.email", "test@example.com")
			runGit("config", "user.name", "Test")
			if err := os.WriteFile(filepath.Join(gitRepo, "package-lock.json"), []byte(validPkgLock), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(gitRepo, "Cargo.lock"), []byte("version = 3\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			runGit("add", "package-lock.json", "Cargo.lock")
			if err := os.Remove(filepath.Join(gitRepo, "Cargo.lock")); err != nil {
				t.Fatal(err)
			}
			if _, err := projectRepoDir(context.Background(), gitRepo, nil, true); err == nil || !strings.Contains(err.Error(), "incomplete") {
				t.Fatalf("deleted git-tracked Cargo.lock must fail as incomplete discovery, got: %v", err)
			}
		}
	})

	// Both postIngestRun and postIngestPrune fail fast (1 attempt) on
	// permanent DNS and TLS certificate verification failures, while retrying
	// transient transport EOF errors.
	t.Run("TransportRetryClassification", func(t *testing.T) {
		origSleeps := ingestRetrySleeps
		ingestRetrySleeps = []time.Duration{time.Millisecond, time.Millisecond}
		defer func() { ingestRetrySleeps = origSleeps }()

		bodies := [][]byte{[]byte(`{"external_key":"ci/v1/x"}`)}
		pb := pruneBody{SyncGroup: "c1", SyncSeq: 1, ActiveExternalKeys: []string{"k1"}}
		apiKey := "pk_ing_" + strings.Repeat("T", 43)

		for _, tc := range []struct {
			name    string
			err     error
			wantErr error
		}{
			{"dns_failure", &net.DNSError{Err: "no such host", Name: "inbound.patkp.com"}, errNoNet},
			{"x509_unknown_authority", x509.UnknownAuthorityError{}, errTLS},
			{"tls_cert_verification", &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}, errTLS},
		} {
			t.Run(tc.name, func(t *testing.T) {
				runAttempts := 0
				runClient := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					runAttempts++
					return nil, tc.err
				})}
				if err := postIngestRun(context.Background(), runClient, "https://inbound.test", apiKey, bodies, false); !errors.Is(err, tc.wantErr) {
					t.Fatalf("postIngestRun err = %v, want %v", err, tc.wantErr)
				}
				if runAttempts != 1 {
					t.Fatalf("postIngestRun made %d attempts on %s, want 1", runAttempts, tc.name)
				}

				pruneAttempts := 0
				pruneClient := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					pruneAttempts++
					return nil, tc.err
				})}
				if err := postIngestPrune(context.Background(), pruneClient, "https://inbound.test", apiKey, pb, false); !errors.Is(err, tc.wantErr) {
					t.Fatalf("postIngestPrune err = %v, want %v", err, tc.wantErr)
				}
				if pruneAttempts != 1 {
					t.Fatalf("postIngestPrune made %d attempts on %s, want 1", pruneAttempts, tc.name)
				}
			})
		}

		// Verify transient EOF still retries and succeeds on attempt 2 for both upload and prune.
		runTransient := 0
		runClient := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			runTransient++
			if runTransient == 1 {
				return nil, io.ErrUnexpectedEOF
			}
			return &http.Response{StatusCode: http.StatusNoContent, Body: io.NopCloser(strings.NewReader(""))}, nil
		})}
		if err := postIngestRun(context.Background(), runClient, "https://inbound.test", apiKey, bodies, false); err != nil || runTransient != 2 {
			t.Fatalf("postIngestRun transient retry: attempts=%d err=%v", runTransient, err)
		}

		pruneTransient := 0
		pruneClient := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			pruneTransient++
			if pruneTransient == 1 {
				return nil, io.ErrUnexpectedEOF
			}
			return &http.Response{StatusCode: http.StatusNoContent, Body: io.NopCloser(strings.NewReader(""))}, nil
		})}
		if err := postIngestPrune(context.Background(), pruneClient, "https://inbound.test", apiKey, pb, false); err != nil || pruneTransient != 2 {
			t.Fatalf("postIngestPrune transient retry: attempts=%d err=%v", pruneTransient, err)
		}

		// Temporary / timeout DNS errors MUST retry and succeed on attempt 2
		// for both upload and prune, while permanent DNS lookup errors stop after 1 attempt.
		for _, dnsCase := range []struct {
			name string
			err  *net.DNSError
		}{
			{"dns_temporary", &net.DNSError{Err: "server misbehaving", Name: "inbound.patkp.com", IsTemporary: true}},
			{"dns_timeout", &net.DNSError{Err: "i/o timeout", Name: "inbound.patkp.com", IsTimeout: true}},
		} {
			t.Run(dnsCase.name, func(t *testing.T) {
				ra := 0
				rc := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					ra++
					if ra == 1 {
						return nil, dnsCase.err
					}
					return &http.Response{StatusCode: http.StatusNoContent, Body: io.NopCloser(strings.NewReader(""))}, nil
				})}
				if err := postIngestRun(context.Background(), rc, "https://inbound.test", apiKey, bodies, false); err != nil || ra != 2 {
					t.Fatalf("postIngestRun %s: attempts=%d err=%v", dnsCase.name, ra, err)
				}

				pa := 0
				pc := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					pa++
					if pa == 1 {
						return nil, dnsCase.err
					}
					return &http.Response{StatusCode: http.StatusNoContent, Body: io.NopCloser(strings.NewReader(""))}, nil
				})}
				if err := postIngestPrune(context.Background(), pc, "https://inbound.test", apiKey, pb, false); err != nil || pa != 2 {
					t.Fatalf("postIngestPrune %s: attempts=%d err=%v", dnsCase.name, pa, err)
				}
			})
		}

		// Paired errTLS message & nextAfter refer to source.json ca_file (never --ca),
		// while stateless describeIngestError refers to system roots or --ca.
		if strings.Contains(errTLS.Error(), "--ca") || !strings.Contains(errTLS.Error(), "source.json") {
			t.Fatalf("paired errTLS message mismatch: %q", errTLS.Error())
		}
		steps := nextAfter(errTLS, []string{"--config", "/tmp/demo/source.json"})
		if len(steps) == 0 || !strings.Contains(steps[0].say, "ca_file") || strings.Contains(steps[0].say, "--ca") {
			t.Fatalf("nextAfter(errTLS) mismatch: %+v", steps)
		}
		if got := describeIngestError(errTLS, ingestErrTargeted); !strings.Contains(got, "--ca") {
			t.Fatalf("describeIngestError(errTLS) should mention --ca: %q", got)
		}
	})
}

func TestNonGitDiscoveryDepthFlagsAndDiagnostics(t *testing.T) {
	t.Setenv("GOENV", filepath.Join(t.TempDir(), "go.env"))
	t.Setenv("GOPRIVATE", "")
	t.Setenv("GONOPROXY", "")
	t.Setenv("GONOSUMDB", "")

	// Minimal repro: non-Git repo with go.mod + empty 6-level subdir a/b/c/d/e/f.
	repo := t.TempDir()
	goMod := "module github.com/acme/demo\n\ngo 1.22.3\n\nrequire golang.org/x/text v0.16.0\n"
	if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte(goMod), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, "a", "b", "c", "d", "e", "f"), 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. Succeeds by default now that default fallback maxDepth is 16.
	var out, errOut bytes.Buffer
	if c := PushMain(context.Background(), []string{"--name", "prod/demo", "--repo", repo, "--review"}, &out, &errOut, testEnvMap(nil)); c != 0 {
		t.Fatalf("default depth=16 should succeed on 6-level subdir: code=%d stdout=%s stderr=%s", c, out.String(), errOut.String())
	}

	// 2. Explicit --max-depth 5 fails closed with exact cause, offending path, limit, mode, git reason, and manifests found.
	out.Reset()
	errOut.Reset()
	if c := PushMain(context.Background(), []string{"--name", "prod/demo", "--repo", repo, "--max-depth", "5", "--review"}, &out, &errOut, testEnvMap(nil)); c != ExitIncompleteDiscovery {
		t.Fatalf("--max-depth 5 should fail closed with exit %d, got %d (stderr=%q)", ExitIncompleteDiscovery, c, errOut.String())
	}
	msg := errOut.String()
	for _, want := range []string{"depth limit", "5", "a/b/c/d/e/f", "filesystem", "manifests found: 1", "--max-depth", "--exclude", "--manifest"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("non-CI depth-limit error missing %q: %q", want, msg)
		}
	}

	// 3. Same failure under --ci redacts local offending path while preserving cause, limit, mode, and count.
	out.Reset()
	errOut.Reset()
	apiKey := testIngestAPIKey(0x81)
	if c := PushMain(context.Background(), []string{"--name", "prod/demo", "--repo", repo, "--max-depth", "5", "--ci"}, &out, &errOut, testEnvMap(map[string]string{"PATKP_API_KEY": apiKey})); c != ExitIncompleteDiscovery {
		t.Fatalf("--max-depth 5 --ci should fail closed with exit %d, got %d (stderr=%q)", ExitIncompleteDiscovery, c, errOut.String())
	}
	ciMsg := errOut.String()
	for _, want := range []string{"depth limit", "5", "filesystem", "manifests found: 1"} {
		if !strings.Contains(ciMsg, want) {
			t.Fatalf("CI depth-limit error missing %q: %q", want, ciMsg)
		}
	}
	if strings.Contains(ciMsg, "a/b/c/d/e/f") || strings.Contains(ciMsg, repo) {
		t.Fatalf("CI depth-limit error leaked local repo path: %q", ciMsg)
	}

	// 4. --max-depth 20, --manifest go.mod, and --exclude 'a/**' all succeed cleanly.
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"max_depth_20", []string{"--name", "prod/demo", "--repo", repo, "--max-depth", "20", "--review"}},
		{"manifest_go_mod", []string{"--name", "prod/demo", "--repo", repo, "--max-depth", "5", "--manifest", "go.mod", "--review"}},
		{"exclude_a_glob", []string{"--name", "prod/demo", "--repo", repo, "--max-depth", "5", "--exclude", "a/**", "--review"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var o, eo bytes.Buffer
			if c := PushMain(context.Background(), tc.args, &o, &eo, testEnvMap(nil)); c != 0 {
				t.Fatalf("%s failed: code=%d stdout=%s stderr=%s", tc.name, c, o.String(), eo.String())
			}
		})
	}

	// 5. --manifest rejects path traversal (../outside) and out-of-repo symlinks.
	out.Reset()
	errOut.Reset()
	if c := PushMain(context.Background(), []string{"--name", "prod/demo", "--repo", repo, "--manifest", "../outside/go.mod", "--review"}, &out, &errOut, testEnvMap(nil)); c != 2 {
		t.Fatalf("--manifest traversal must exit 2, got %d (stderr=%q)", c, errOut.String())
	}
	outsideDir := t.TempDir()
	outsideGoMod := filepath.Join(outsideDir, "go.mod")
	_ = os.WriteFile(outsideGoMod, []byte(goMod), 0o600)
	symRepo := t.TempDir()
	_ = os.Symlink(outsideGoMod, filepath.Join(symRepo, "go.mod"))
	out.Reset()
	errOut.Reset()
	if c := PushMain(context.Background(), []string{"--name", "prod/demo", "--repo", symRepo, "--manifest", "go.mod", "--ci"}, &out, &errOut, testEnvMap(map[string]string{"PATKP_API_KEY": apiKey})); c != ExitInvalidArgs {
		t.Fatalf("--manifest symlink escape must exit %d, got %d (stderr=%q)", ExitInvalidArgs, c, errOut.String())
	}
	if strings.Contains(errOut.String(), outsideDir) {
		t.Fatalf("--manifest symlink escape leaked host path: %q", errOut.String())
	}

	// 6. Entry-limit diagnostic names entry limit, limit value, and redacts path under --ci.
	prevMax := maxFallbackWalkEntries
	maxFallbackWalkEntries = 3
	defer func() { maxFallbackWalkEntries = prevMax }()
	entryRepo := t.TempDir()
	_ = os.WriteFile(filepath.Join(entryRepo, "go.mod"), []byte(goMod), 0o600)
	for i := 0; i < 5; i++ {
		_ = os.WriteFile(filepath.Join(entryRepo, fmt.Sprintf("z-%d.txt", i)), []byte("x"), 0o600)
	}
	out.Reset()
	errOut.Reset()
	if c := PushMain(context.Background(), []string{"--name", "prod/demo", "--repo", entryRepo, "--review"}, &out, &errOut, testEnvMap(nil)); c != ExitIncompleteDiscovery {
		t.Fatalf("entry limit should exit %d, got %d", ExitIncompleteDiscovery, c)
	}
	if !strings.Contains(errOut.String(), "entry limit (3)") || !strings.Contains(errOut.String(), "manifests found: 1") {
		t.Fatalf("unexpected entry-limit diagnostic: %q", errOut.String())
	}
	// --manifest bypasses the entry-limit walk completely!
	out.Reset()
	errOut.Reset()
	if c := PushMain(context.Background(), []string{"--name", "prod/demo", "--repo", entryRepo, "--manifest", "go.mod", "--review"}, &out, &errOut, testEnvMap(nil)); c != 0 {
		t.Fatalf("--manifest should bypass entry limit, got %d (%s)", c, errOut.String())
	}
	maxFallbackWalkEntries = prevMax

	// 7. Git dubious ownership / safe.directory reason is captured and surfaced.
	if got := classifyGitDiscoveryErr(errors.New("exit status 128"), "fatal: detected dubious ownership in repository at '/mnt/c/repo'\nTo add an exception for this directory, call:\n\tgit config --global --add safe.directory /mnt/c/repo", "rev-parse"); !strings.Contains(got, "dubious ownership") || !strings.Contains(got, "safe.directory") {
		t.Fatalf("classifyGitDiscoveryErr dubious ownership = %q", got)
	}
	if got := classifyGitDiscoveryErr(exec.ErrNotFound, "", "rev-parse"); got != "git not installed" {
		t.Fatalf("classifyGitDiscoveryErr ErrNotFound = %q", got)
	}
	if runtime.GOOS != "windows" {
		fakeBin := t.TempDir()
		fakeGit := filepath.Join(fakeBin, "git")
		script := "#!/bin/sh\necho \"fatal: detected dubious ownership in repository at '/mnt/c/work'\" >&2\nexit 128\n"
		if err := os.WriteFile(fakeGit, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"))
		out.Reset()
		errOut.Reset()
		if c := PushMain(context.Background(), []string{"--name", "prod/demo", "--repo", repo, "--max-depth", "5", "--review"}, &out, &errOut, testEnvMap(nil)); c != ExitIncompleteDiscovery {
			t.Fatalf("stub dubious-ownership git with --max-depth 5 should fail closed, got %d", c)
		}
		if !strings.Contains(errOut.String(), "dubious ownership") || strings.Contains(errOut.String(), "/mnt/c/work") {
			t.Fatalf("dubious ownership diagnostic mismatch or leaked path: %q", errOut.String())
		}
	}

	// 8. Unreadable directory diagnostic + --exclude recovery (POSIX non-root).
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		unreadableRepo := t.TempDir()
		_ = os.WriteFile(filepath.Join(unreadableRepo, "go.mod"), []byte(goMod), 0o600)
		locked := filepath.Join(unreadableRepo, "secret-dir")
		_ = os.MkdirAll(locked, 0o700)
		_ = os.Chmod(locked, 0o000)
		defer os.Chmod(locked, 0o700)

		out.Reset()
		errOut.Reset()
		if c := PushMain(context.Background(), []string{"--name", "prod/demo", "--repo", unreadableRepo, "--review"}, &out, &errOut, testEnvMap(nil)); c != ExitIncompleteDiscovery {
			t.Fatalf("unreadable dir should fail closed, got %d", c)
		}
		if !strings.Contains(errOut.String(), "unreadable directory") || !strings.Contains(errOut.String(), "secret-dir") {
			t.Fatalf("non-CI unreadable-dir diagnostic mismatch: %q", errOut.String())
		}
		out.Reset()
		errOut.Reset()
		if c := PushMain(context.Background(), []string{"--name", "prod/demo", "--repo", unreadableRepo, "--ci"}, &out, &errOut, testEnvMap(map[string]string{"PATKP_API_KEY": apiKey})); c != ExitIncompleteDiscovery {
			t.Fatalf("unreadable dir --ci should fail closed, got %d", c)
		}
		if !strings.Contains(errOut.String(), "unreadable directory") || strings.Contains(errOut.String(), "secret-dir") {
			t.Fatalf("CI unreadable-dir diagnostic leaked dir name or missed cause: %q", errOut.String())
		}
		out.Reset()
		errOut.Reset()
		if c := PushMain(context.Background(), []string{"--name", "prod/demo", "--repo", unreadableRepo, "--exclude", "secret-dir/**", "--review"}, &out, &errOut, testEnvMap(nil)); c != 0 {
			t.Fatalf("--exclude on unreadable dir should succeed, got %d (stderr=%q)", c, errOut.String())
		}
	}

	// 9. Flag validation guards on both push and k8s sync.
	for _, bad := range [][]string{
		{"--name", "prod/demo", "--repo", repo, "--max-depth", "0", "--review"},
		{"--name", "prod/demo", "--repo", repo, "--max-depth", "-2", "--review"},
		{"--name", "prod/demo", "--repo", repo, "--exclude", "[unclosed", "--review"},
		{"--name", "prod/demo", "--sbom", "/tmp/x.json", "--max-depth", "10", "--review"},
	} {
		out.Reset()
		errOut.Reset()
		if c := PushMain(context.Background(), bad, &out, &errOut, testEnvMap(nil)); c != 2 {
			t.Fatalf("push %v: got exit %d, want 2 (stderr=%q)", bad, c, errOut.String())
		}
	}
	for _, bad := range [][]string{
		{"sync", "--all-namespaces", "--max-depth", "10"},
		{"sync", "--namespace", "prod", "--workload", "deployment/api", "--max-depth", "10"},
		{"sync", "--namespace", "prod", "--workload", "deployment/api", "--repo", repo, "--max-depth", "0"},
		{"sync", "--namespace", "prod", "--workload", "deployment/api", "--repo", repo, "--manifest", "../escape"},
	} {
		out.Reset()
		errOut.Reset()
		if c := K8sMain(context.Background(), bad, &out, &errOut, testEnvMap(nil)); c != 2 {
			t.Fatalf("k8s %v: got exit %d, want 2 (stderr=%q)", bad, c, errOut.String())
		}
	}

	// 10. K8s targeted sync honors --max-depth, --manifest, and --exclude on --repo.
	const regHost = "reg.k8s-disc.test"
	manAMD64Dig, _, _ := setupMockOCIRegistry(t, regHost)
	imgAMD64 := "containerd://" + regHost + "/org/api@" + manAMD64Dig
	podsJSON := fmt.Sprintf(`{"items":[{"metadata":{"name":"api-1","namespace":"prod","ownerReferences":[{"kind":"Deployment","name":"api","controller":true}]},"spec":{"nodeName":"n1"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"name":"app","imageID":"%s","ready":true}]}}]}`, imgAMD64)
	prevK8s := k8sOpts
	t.Cleanup(func() { k8sOpts = prevK8s })
	k8sOpts = k8s.Options{KubectlBin: writeTestKubectl(t, fmt.Sprintf(`
case "$*" in
  *"get namespace kube-system -o json"*) echo '{"metadata":{"name":"kube-system","uid":"uid-disc"}}' ;;
  *"get pods"*) cat <<'EOF'
%s
EOF
    ;;
  *"get node n1"*) echo '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}' ;;
  *) echo '{"items":[]}' ;;
esac
`, podsJSON))}

	out.Reset()
	errOut.Reset()
	if c := K8sMain(context.Background(), []string{
		"sync", "--namespace", "prod", "--workload", "deployment/api", "--container", "app",
		"--repo", repo, "--max-depth", "5", "--review",
	}, &out, &errOut, testEnvMap(nil)); c != ExitIncompleteDiscovery || !strings.Contains(errOut.String(), "depth limit (5)") {
		t.Fatalf("k8s sync --max-depth 5 should fail with depth limit: code=%d stderr=%q", c, errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if c := K8sMain(context.Background(), []string{
		"sync", "--namespace", "prod", "--workload", "deployment/api", "--container", "app",
		"--repo", repo, "--max-depth", "5", "--exclude", "a/**", "--review",
	}, &out, &errOut, testEnvMap(nil)); c != 0 {
		t.Fatalf("k8s sync --exclude a/** should succeed: code=%d stderr=%q", c, errOut.String())
	}
}

func TestTimestampMain(t *testing.T) {
	var out, errOut bytes.Buffer
	if c := TimestampMain(nil, &out, &errOut); c != 0 {
		t.Fatalf("TimestampMain exit=%d stderr=%q", c, errOut.String())
	}
	raw := out.String()
	if !strings.HasSuffix(raw, "\n") {
		t.Fatalf("expected trailing newline, got %q", raw)
	}
	msStr := strings.TrimSuffix(raw, "\n")
	ms, err := strconv.ParseInt(msStr, 10, 64)
	if err != nil || ms <= 0 {
		t.Fatalf("expected positive Unix ms integer, got %q (%v)", msStr, err)
	}
	parsed, err := parseDeployTS(msStr)
	if err != nil || parsed != ms {
		t.Fatalf("parseDeployTS(%q) = %d, %v; want %d", msStr, parsed, err, ms)
	}

	for _, helpArg := range []string{"-h", "--help"} {
		out.Reset()
		errOut.Reset()
		if c := TimestampMain([]string{helpArg}, &out, &errOut); c != 0 || !strings.Contains(out.String(), "--deploy-ts") {
			t.Fatalf("TimestampMain(%q): code=%d out=%q err=%q", helpArg, c, out.String(), errOut.String())
		}
	}
	for _, badArgs := range [][]string{{"--unknown"}, {"extra"}} {
		out.Reset()
		errOut.Reset()
		if c := TimestampMain(badArgs, &out, &errOut); c != 2 {
			t.Fatalf("TimestampMain(%v): code=%d, want 2 (stderr=%q)", badArgs, c, errOut.String())
		}
	}
}

func TestPatkpJSONActionableErrors(t *testing.T) {
	const secretCanary = "SUPER_SECRET_CANARY_VALUE_999"
	cases := []struct {
		name     string
		body     string
		wantSub  []string
		forbid   []string
	}{
		{
			name:    "unknown_property",
			body:    `{"private_patterns_typo":["@corp/*"]}`,
			wantSub: []string{`.patkp.json: unknown property "private_patterns_typo"`, "allowed: private_patterns, env, exposure"},
			forbid:  []string{"@corp/*"},
		},
		{
			name:    "wrong_type_private_patterns_string",
			body:    `{"private_patterns":"` + secretCanary + `"}`,
			wantSub: []string{`.patkp.json: invalid type for "private_patterns"`, "got string", "expected array of strings"},
			forbid:  []string{secretCanary},
		},
		{
			name:    "wrong_type_private_patterns_element",
			body:    `{"private_patterns":[123]}`,
			wantSub: []string{`.patkp.json: invalid type for "private_patterns"`, "got number", "expected array of strings"},
		},
		{
			name:    "wrong_type_env_number",
			body:    `{"env":42}`,
			wantSub: []string{`.patkp.json: invalid type for "env"`, "got number", "expected string"},
		},
		{
			name:    "top_level_array",
			body:    `["` + secretCanary + `"]`,
			wantSub: []string{".patkp.json: expected JSON object", "got array"},
			forbid:  []string{secretCanary},
		},
		{
			name:    "top_level_null",
			body:    `null`,
			wantSub: []string{".patkp.json: expected JSON object", "got null"},
		},
		{
			name:    "trailing_garbage",
			body:    `{"env":"staging"} ` + secretCanary,
			wantSub: []string{".patkp.json: invalid JSON syntax", "trailing data"},
			forbid:  []string{secretCanary},
		},
		{
			name:    "trailing_brace",
			body:    `{"env":"staging"}}`,
			wantSub: []string{".patkp.json: invalid JSON syntax", "trailing data"},
		},
		{
			name:    "invalid_json_syntax",
			body:    "{\"env\":\"staging\",\n  \"exposure\": \"" + secretCanary + "\"",
			wantSub: []string{".patkp.json: invalid JSON syntax"},
			forbid:  []string{secretCanary},
		},
		{
			name:    "empty_file",
			body:    "   \n",
			wantSub: []string{".patkp.json: invalid JSON syntax", "empty file"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, ".patkp.json"), []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := loadRepoPatkpConfig(dir)
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			msg := err.Error()
			for _, sub := range tc.wantSub {
				if !strings.Contains(msg, sub) {
					t.Errorf("error %q missing %q", msg, sub)
				}
			}
			for _, bad := range tc.forbid {
				if strings.Contains(msg, bad) {
					t.Errorf("error %q leaked forbidden content %q", msg, bad)
				}
			}
		})
	}
}

func buildTestGoBinaryWithDep(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not on PATH")
	}
	// Create a tiny offline file:// GOPROXY serving one public-shaped dependency
	// (github.com/publicorg/lib@v1.2.3) and one same-org dependency
	// (github.com/acme/internal@v1.0.0) so debug/buildinfo records real linked deps.
	proxyDir := t.TempDir()
	writeProxyMod := func(modPath, ver, goSrc string) {
		t.Helper()
		modDir := filepath.Join(proxyDir, filepath.FromSlash(modPath), "@v")
		if err := os.MkdirAll(modDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(modDir, ver+".info"), []byte(`{"Version":"`+ver+`","Time":"2026-01-01T00:00:00Z"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		modText := "module " + modPath + "\n\ngo 1.22\n"
		if err := os.WriteFile(filepath.Join(modDir, ver+".mod"), []byte(modText), 0o600); err != nil {
			t.Fatal(err)
		}
		zf, err := os.Create(filepath.Join(modDir, ver+".zip"))
		if err != nil {
			t.Fatal(err)
		}
		zw := zip.NewWriter(zf)
		prefix := modPath + "@" + ver + "/"
		for name, content := range map[string]string{
			prefix + "go.mod": modText,
			prefix + "lib.go": goSrc,
		} {
			w, err := zw.Create(name)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write([]byte(content)); err != nil {
				t.Fatal(err)
			}
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := zf.Close(); err != nil {
			t.Fatal(err)
		}
	}
	writeProxyMod("github.com/publicorg/lib", "v1.2.3", "package lib\nfunc Hello() string { return \"ok\" }\n")
	writeProxyMod("github.com/acme/internal", "v1.0.0", "package internal\nfunc Secret() string { return \"s\" }\n")

	srcDir := t.TempDir()
	modCache := t.TempDir()
	mainGoMod := "module github.com/acme/demo\n\ngo 1.22\n\nrequire (\n\tgithub.com/acme/internal v1.0.0\n\tgithub.com/publicorg/lib v1.2.3\n)\n"
	mainGo := "package main\nimport (\n\t\"fmt\"\n\t\"github.com/acme/internal\"\n\t\"github.com/publicorg/lib\"\n)\nfunc main() { fmt.Println(lib.Hello(), internal.Secret()) }\n"
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte(mainGoMod), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(mainGo), 0o600); err != nil {
		t.Fatal(err)
	}

	binPath := filepath.Join(t.TempDir(), "demo-bin")
	if runtime.GOOS == "windows" {
		binPath += ".exe"
	}
	proxyURL := "file://" + filepath.ToSlash(proxyDir)
	if runtime.GOOS == "windows" && !strings.HasPrefix(proxyURL, "file:///") {
		proxyURL = "file:///" + filepath.ToSlash(proxyDir)
	}
	cmd := exec.Command("go", "build", "-mod=mod", "-modcacherw", "-o", binPath, ".")
	cmd.Dir = srcDir
	cmd.Env = append(os.Environ(),
		"GOENV=off",
		"GOPROXY="+proxyURL,
		"GOSUMDB=off",
		"GOTOOLCHAIN=local",
		"GOMODCACHE="+modCache,
		"GOPRIVATE=",
		"GONOPROXY=",
		"GONOSUMDB=",
		"GOFLAGS=",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build synthetic binary failed: %v\n%s", err, string(out))
	}
	return binPath
}

func TestPushAndK8sBinaryFlagAndStdlibReviewNote(t *testing.T) {
	t.Setenv("GOENV", filepath.Join(t.TempDir(), "go.env"))
	t.Setenv("GOPRIVATE", "")
	t.Setenv("GONOPROXY", "")
	t.Setenv("GONOSUMDB", "")

	binPath := buildTestGoBinaryWithDep(t)

	// 1. patkp push --name prod/api --binary <bin> --review --full emits exact go1.x.y stdlib + linked public dep,
	// holds same-org github.com/acme/internal locally, and does NOT emit the go.mod unknown-stdlib note.
	var out, errOut bytes.Buffer
	if c := PushMain(context.Background(), []string{
		"--name", "prod/api", "--binary", binPath, "--review", "--full",
	}, &out, &errOut, testEnvMap(nil)); c != 0 {
		t.Fatalf("push --binary --review --full failed: code=%d stderr=%q", c, errOut.String())
	}
	reviewOut := out.String()
	wantStdlib := toolchain(runtime.Version())
	if wantStdlib == "" || !strings.Contains(reviewOut, `"name":"stdlib","version":"`+wantStdlib+`"`) {
		t.Fatalf("expected observed stdlib %q in --binary review payload, got:\n%s", wantStdlib, reviewOut)
	}
	if !strings.Contains(reviewOut, `"name":"github.com/publicorg/lib","version":"v1.2.3"`) {
		t.Fatalf("expected linked public dep in --binary review payload, got:\n%s", reviewOut)
	}
	if !strings.Contains(reviewOut, `"covers":"binary"`) {
		t.Fatalf("expected placement covers=binary for standalone --binary push, got:\n%s", reviewOut)
	}
	if !strings.Contains(reviewOut, "golang/github.com/acme/internal") {
		t.Fatalf("expected same-org dep listed under held locally in --review, got:\n%s", reviewOut)
	}
	if strings.Contains(reviewOut, `"name":"github.com/acme/internal"`) {
		t.Fatalf("same-org dep leaked into outgoing components JSON:\n%s", reviewOut)
	}
	if strings.Contains(reviewOut, "pass --binary <path>") {
		t.Fatalf("did not expect unknown-stdlib note when --binary provided exact stdlib:\n%s", reviewOut)
	}

	// 2. Nonexistent, non-Go text file, and directory are rejected cleanly without leaking paths under --ci.
	notGo := filepath.Join(t.TempDir(), "not-a-go-binary.txt")
	_ = os.WriteFile(notGo, []byte("hello world"), 0o600)
	missingBin := filepath.Join(t.TempDir(), "does-not-exist-bin")
	apiKey := testIngestAPIKey(0x92)
	env := testEnvMap(map[string]string{"PATKP_API_KEY": apiKey})
	for _, tc := range []struct {
		name    string
		path    string
		wantErr string
	}{
		{"missing", missingBin, "not found"},
		{"non_go", notGo, "no Go buildinfo"},
		{"directory", t.TempDir(), "not a regular file"},
	} {
		t.Run("bad_binary_"+tc.name, func(t *testing.T) {
			var o, eo bytes.Buffer
			if c := PushMain(context.Background(), []string{"--name", "prod/api", "--binary", tc.path, "--ci"}, &o, &eo, env); c != 1 {
				t.Fatalf("bad binary %s: exit=%d, want 1 (stderr=%q)", tc.name, c, eo.String())
			}
			if !strings.Contains(eo.String(), tc.wantErr) {
				t.Fatalf("bad binary %s stderr=%q missing %q", tc.name, eo.String(), tc.wantErr)
			}
			if strings.Contains(eo.String(), tc.path) {
				t.Fatalf("bad binary %s leaked host path under --ci: %q", tc.name, eo.String())
			}
		})
	}

	// 3. Combined --image + --binary push and targeted k8s sync --workload ... --binary produce coverage_scope="combined"
	// with both OS packages and exact Go stdlib + linked deps.
	const regHost = "reg.bin-combined.test"
	manAMD64Dig, _, _ := setupMockOCIRegistry(t, regHost)
	imgRef := regHost + "/org/api@" + manAMD64Dig

	var mu sync.Mutex
	var received []ingestBody
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var req ingestBody
		_ = json.Unmarshal(b, &req)
		mu.Lock()
		received = append(received, req)
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	caFile := writeTestServerCA(t, srv)

	out.Reset()
	errOut.Reset()
	if c := PushMain(context.Background(), []string{
		"--name", "prod/api", "--image", imgRef, "--platform", "linux/amd64",
		"--binary", binPath, "--ci", "--url", srv.URL, "--ca", caFile,
	}, &out, &errOut, env); c != 0 {
		t.Fatalf("push --image --binary failed: code=%d stderr=%q", c, errOut.String())
	}
	mu.Lock()
	if len(received) != 1 || received[0].CoverageScope != "combined" {
		t.Fatalf("expected 1 combined push ingest, got %+v", received)
	}
	hasOS, hasStdlib, hasLinked := false, false, false
	for _, r := range received[0].Components {
		if r.Ecosystem == "apk-alpine-3.22" && r.Name == "openssl" {
			hasOS = true
		}
		if r.Ecosystem == "golang" && r.Name == "stdlib" && r.Version == wantStdlib {
			hasStdlib = true
		}
		if r.Ecosystem == "golang" && r.Name == "github.com/publicorg/lib" && r.Version == "v1.2.3" {
			hasLinked = true
		}
	}
	mu.Unlock()
	if !hasOS || !hasStdlib || !hasLinked {
		t.Fatalf("combined --image --binary missing expected rows: os=%v stdlib=%v linked=%v", hasOS, hasStdlib, hasLinked)
	}

	// Targeted k8s sync --workload ... --binary
	podsJSON := fmt.Sprintf(`{"items":[{"metadata":{"name":"api-1","namespace":"prod","ownerReferences":[{"kind":"Deployment","name":"api","controller":true}]},"spec":{"nodeName":"n1"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"name":"app","imageID":"containerd://%s","ready":true}]}}]}`, imgRef)
	prevK8s := k8sOpts
	t.Cleanup(func() { k8sOpts = prevK8s })
	k8sOpts = k8s.Options{KubectlBin: writeTestKubectl(t, fmt.Sprintf(`
case "$*" in
  *"get namespace kube-system -o json"*) echo '{"metadata":{"name":"kube-system","uid":"uid-bin"}}' ;;
  *"get pods"*) cat <<'EOF'
%s
EOF
    ;;
  *"get node n1"*) echo '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}' ;;
  *) echo '{"items":[]}' ;;
esac
`, podsJSON))}

	// Fleet k8s sync with --binary must fail with exit 2.
	out.Reset()
	errOut.Reset()
	if c := K8sMain(context.Background(), []string{"sync", "--all-namespaces", "--binary", binPath}, &out, &errOut, env); c != 2 {
		t.Fatalf("fleet k8s sync --binary must exit 2, got %d", c)
	}
	out.Reset()
	errOut.Reset()
	if c := K8sMain(context.Background(), []string{
		"sync", "--namespace", "prod", "--workload", "deployment/api", "--container", "app",
		"--binary", binPath, "--ci", "--url", srv.URL, "--ca", caFile,
	}, &out, &errOut, env); c != 0 {
		t.Fatalf("k8s sync --workload --binary failed: code=%d stderr=%q", c, errOut.String())
	}
	mu.Lock()
	k8sReq := received[len(received)-1]
	mu.Unlock()
	if k8sReq.CoverageScope != "combined" {
		t.Fatalf("k8s sync --workload --binary coverage_scope = %q, want combined", k8sReq.CoverageScope)
	}

	// 4. --review prose stdlib clarity note (without altering JSON wire schema).
	// Case A: go.mod declares enforced minimum Go 1.22.3 with toolchain directive (declared set, version "").
	repoDeclared := t.TempDir()
	_ = os.WriteFile(filepath.Join(repoDeclared, "go.mod"), []byte("module github.com/acme/a\n\ngo 1.22.3\n\ntoolchain go1.22.3\n\nrequire golang.org/x/text v0.16.0\n"), 0o600)
	out.Reset()
	errOut.Reset()
	if c := PushMain(context.Background(), []string{"--name", "prod/a", "--repo", repoDeclared, "--review", "--full"}, &out, &errOut, testEnvMap(nil)); c != 0 {
		t.Fatalf("push --review go.mod declared failed: %d %s", c, errOut.String())
	}
	wantNoteA := "go.mod declares minimum Go 1.22.3 (not observed runtime); pass --binary <path> for exact Go stdlib & linked modules"
	if !strings.Contains(out.String(), wantNoteA) {
		t.Fatalf("missing declared stdlib review note %q in:\n%s", wantNoteA, out.String())
	}
	if !strings.Contains(out.String(), `{"ecosystem":"golang","name":"stdlib","version":"","declared":"1.22.3"}`) {
		t.Fatalf("JSON wire schema for declared stdlib changed unexpectedly:\n%s", out.String())
	}

	// Case B: go.mod declares Go 1.20 (no enforced floor -> declared empty, version "").
	repoUnknown := t.TempDir()
	_ = os.WriteFile(filepath.Join(repoUnknown, "go.mod"), []byte("module github.com/acme/b\n\ngo 1.20\n\nrequire golang.org/x/text v0.16.0\n"), 0o600)
	out.Reset()
	errOut.Reset()
	if c := PushMain(context.Background(), []string{"--name", "prod/b", "--repo", repoUnknown, "--review", "--full"}, &out, &errOut, testEnvMap(nil)); c != 0 {
		t.Fatalf("push --review go.mod unknown failed: %d %s", c, errOut.String())
	}
	wantNoteB := "Go stdlib version unknown from go.mod; pass --binary <path> for exact runtime version"
	if !strings.Contains(out.String(), wantNoteB) {
		t.Fatalf("missing unknown stdlib review note %q in:\n%s", wantNoteB, out.String())
	}
	if !strings.Contains(out.String(), `{"ecosystem":"golang","name":"stdlib","version":""}`) {
		t.Fatalf("JSON wire schema for unknown stdlib changed unexpectedly:\n%s", out.String())
	}
}
