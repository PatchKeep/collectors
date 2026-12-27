package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/PatchKeep/collectors/internal/container"
	"github.com/PatchKeep/collectors/internal/k8s"
)

// os-macos major.minor versions like "14.0" (not only 3-part "14.0.1")
// must be accepted by publicVersion and projected as ready rows.
func TestMacOSMajorMinorVersionAccepted(t *testing.T) {
	for _, ver := range []string{"14.0", "14.0.1", "15.0", "26.7.2"} {
		body := `{"omitted_count":0,"components":[{"ecosystem":"os-macos","name":"macos","version":"` + ver + `"}]}`
		p, err := Project([]byte(body), "", Rules{})
		if err != nil {
			t.Fatalf("Project(os-macos %s): %v", ver, err)
		}
		if len(p.Rows) != 1 || p.Rows[0].Version != ver {
			t.Fatalf("os-macos %s expected 1 ready row, got rows=%+v omitted=%d", ver, p.Rows, p.Omitted)
		}
		if p.Omitted != 0 {
			t.Fatalf("os-macos %s unexpectedly omitted %d rows", ver, p.Omitted)
		}
	}
}

// Bare `patchkeep collect --config <file>`must refuse to
// silently re-stamp collected_at on a saved OCI/K8s/container inventory.json
// without live target re-extraction (both via CycloneDX metadata and via
// spool/state.json live_target_kind), while --review and draining an already
// spooled pending run still work.
func TestRefusesBareResendOfSavedContainerInventory(t *testing.T) {
	for _, kind := range []string{"oci-image", "k8s-workload", "docker-container", "docker-image", "docker-tar"} {
		t.Run("metadata_"+kind, func(t *testing.T) {
			dir := t.TempDir()
			invPath := filepath.Join(dir, "inventory.json")
			cdx := `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "metadata": {
    "properties": [
      {"name": "patchkeep:source:kind", "value": "` + kind + `"}
    ]
  },
  "components": [
    {"type": "library", "name": "musl", "version": "1.2.5-r0", "purl": "pkg:apk/alpine/musl@1.2.5-r0?distro=3.22",
     "properties": [{"name": "patchkeep:apk:origin", "value": "image-inferred"}]}
  ]
}`
			if err := os.WriteFile(invPath, []byte(cdx), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "source.token"), []byte("tok"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "ca.pem"), []byte("pem"), 0o600); err != nil {
				t.Fatal(err)
			}
			cfgPath := filepath.Join(dir, "source.json")
			cfgJSON := `{
  "source": "11111111-1111-4111-8111-111111111111",
  "url": "https://127.0.0.1:1",
  "ca_file": "ca.pem",
  "token_file": "source.token",
  "spool_dir": "spool",
  "input": "inventory.json",
  "format": "cyclonedx",
  "consent_file": "consent.json"
}`
			if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
				t.Fatal(err)
			}

			// --review must still work on saved inventory.
			var revOut bytes.Buffer
			if err := Run(context.Background(), []string{"--config", cfgPath, "--review"}, &revOut); err != nil {
				t.Fatalf("--review on saved %s inventory failed: %v\n%s", kind, err, revOut.String())
			}

			// Bare collect without target flags must fail and must NOT spool a new pending run.
			var sendOut bytes.Buffer
			err := Run(context.Background(), []string{"--config", cfgPath}, &sendOut)
			if err == nil {
				t.Fatalf("expected bare collect on saved %s inventory to fail, got nil\n%s", kind, sendOut.String())
			}
			if !strings.Contains(err.Error(), "not re-checked") {
				t.Fatalf("unexpected error for %s: %v", kind, err)
			}
			sp, serr := openSpool(filepath.Join(dir, "spool"))
			if serr != nil {
				t.Fatal(serr)
			}
			defer sp.close()
			st, sterr := sp.state()
			if sterr != nil {
				t.Fatal(sterr)
			}
			if st.Pending != nil {
				t.Fatalf("bare collect for %s must not queue a pending run with a fresh timestamp: %+v", kind, st.Pending)
			}
		})
	}

	// Spool state transition: if a previously k8s-workload source is explicitly
	// switched to a static non-live CycloneDX SBOM (no patchkeep:source:kind),
	// bare collect clears stale LiveTargetKind and sends normally.
	t.Run("switching_to_static_sbom_clears_live_target_kind", func(t *testing.T) {
		tok := strings.Repeat("B", 43)
		in := newInbound(t, tok)
		dir := t.TempDir()
		invPath := filepath.Join(dir, "inventory.json")
		cdx := `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "components": [
    {"type": "library", "name": "lodash", "version": "4.17.21", "purl": "pkg:npm/lodash@4.17.21"}
  ]
}`
		if err := os.WriteFile(invPath, []byte(cdx), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "source.token"), []byte(tok), 0o600); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(dir, "source.json")
		cfg, _ := json.Marshal(map[string]any{
			"source":       "11111111-1111-4111-8111-111111111111",
			"url":          in.srv.URL,
			"ca_file":      in.ca,
			"token_file":   filepath.Join(dir, "source.token"),
			"spool_dir":    filepath.Join(dir, "spool"),
			"input":        invPath,
			"format":       "cyclonedx",
			"consent_file": filepath.Join(dir, "consent.json"),
		})
		if err := os.WriteFile(cfgPath, cfg, 0o600); err != nil {
			t.Fatal(err)
		}
		sp, err := openSpool(filepath.Join(dir, "spool"))
		if err != nil {
			t.Fatal(err)
		}
		if err := sp.save(State{
			Version:        1,
			Source:         "11111111-1111-4111-8111-111111111111",
			Credential:     credential(tok),
			Epoch:          1,
			Next:           2,
			LiveTargetKind: "k8s-workload",
		}); err != nil {
			sp.close()
			t.Fatal(err)
		}
		sp.close()

		var sendOut bytes.Buffer
		if err := Run(context.Background(), []string{"--config", cfgPath}, &sendOut); err != nil {
			t.Fatalf("switching to static SBOM should clear LiveTargetKind and succeed: %v\n%s", err, sendOut.String())
		}
		if commits, _, _ := in.count(); commits != 1 {
			t.Fatalf("expected 1 commit for static SBOM, got %d", commits)
		}
		sp2, err := openSpool(filepath.Join(dir, "spool"))
		if err != nil {
			t.Fatal(err)
		}
		defer sp2.close()
		st2, err := sp2.state()
		if err != nil {
			t.Fatal(err)
		}
		if st2.LiveTargetKind != "" {
			t.Fatalf("expected LiveTargetKind to be cleared, got %q", st2.LiveTargetKind)
		}
	})

	// Spool fallback refusal (flow.go:473): when saved inventory lacks metadata
	// and is not a static non-live input (e.g. missing inventory.json), spool
	// LiveTargetKind still refuses bare collect without re-checking the live target.
	t.Run("spool_live_target_kind_fallback_refusal", func(t *testing.T) {
		tok := strings.Repeat("C", 43)
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "source.token"), []byte(tok), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "ca.pem"), []byte("pem"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(dir, "source.json")
		cfg, _ := json.Marshal(map[string]any{
			"source":       "11111111-1111-4111-8111-111111111111",
			"url":          "https://127.0.0.1:1",
			"ca_file":      filepath.Join(dir, "ca.pem"),
			"token_file":   filepath.Join(dir, "source.token"),
			"spool_dir":    filepath.Join(dir, "spool"),
			"input":        filepath.Join(dir, "inventory.json"),
			"format":       "cyclonedx",
			"consent_file": filepath.Join(dir, "consent.json"),
		})
		if err := os.WriteFile(cfgPath, cfg, 0o600); err != nil {
			t.Fatal(err)
		}
		sp, err := openSpool(filepath.Join(dir, "spool"))
		if err != nil {
			t.Fatal(err)
		}
		if err := sp.save(State{
			Version:        1,
			Source:         "11111111-1111-4111-8111-111111111111",
			Credential:     credential(tok),
			Epoch:          1,
			Next:           2,
			LiveTargetKind: "k8s-workload",
		}); err != nil {
			sp.close()
			t.Fatal(err)
		}
		sp.close()

		var sendOut bytes.Buffer
		err = Run(context.Background(), []string{"--config", cfgPath}, &sendOut)
		if err == nil || !strings.Contains(err.Error(), "not re-checked") || !strings.Contains(err.Error(), "k8s-workload") {
			t.Fatalf("expected spool LiveTargetKind fallback refusal, got err=%v out=%s", err, sendOut.String())
		}
	})
}

// Accepted sends for --stack oci-image and --stack k8s-workload
// must print a refresh ("again") command carrying the full live target flags,
// immediately refuse a subsequent bare `collect --config <file>` without minting a
// new commit, and still allow draining an already-spooled pending run.
func TestReceiptRefreshCommandPreservesOCIK8sFlagsAndSpoolDrain(t *testing.T) {
	const (
		regHost = "reg.cache.internal.test"
		srcUUID = "22222222-2222-4222-8222-222222222222"
	)
	tok := strings.Repeat("A", 43)
	layer, layerDigest := makeOCIGzipLayer(t, map[string]string{
		"etc/os-release":       "ID=alpine\nVERSION_ID=3.22.1\n",
		"lib/apk/db/installed": "P:musl\nV:1.2.5-r8\no:musl\n\n",
	})
	cfgAMD64 := []byte(`{"os":"linux","architecture":"amd64"}`)
	man, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"config":        map[string]any{"digest": sha256Hex(cfgAMD64), "size": len(cfgAMD64)},
		"layers":        []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": layerDigest, "size": len(layer)}},
	})
	manDigest := sha256Hex(man)

	regHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/org/api/manifests/v1", "/v2/org/api/manifests/" + manDigest:
			_, _ = w.Write(man)
		case "/v2/org/api/blobs/" + sha256Hex(cfgAMD64):
			_, _ = w.Write(cfgAMD64)
		case "/v2/org/api/blobs/" + layerDigest:
			_, _ = w.Write(layer)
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
		HTTPClient:      &http.Client{Transport: &testHostRouter{hosts: map[string]http.Handler{regHost: regHandler}}},
		DockerConfigDir: t.TempDir(),
	}

	fakeKubectl := writeTestKubectl(t, `
case "$*" in
  *"get replicasets"*)
    echo '{"items":[{"metadata":{"name":"api-1","namespace":"prod-ns","uid":"rs-1","ownerReferences":[{"kind":"Deployment","name":"api","uid":"dep-1","controller":true}]}}]}'
    ;;
  *"get jobs"*)
    echo '{"items":[]}'
    ;;
  *"get node node-1"*)
    echo '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}'
    ;;
  *"get pods"*)
    echo '{"items":[{"metadata":{"name":"api-pod-1","namespace":"prod-ns","ownerReferences":[{"kind":"ReplicaSet","name":"api-1","uid":"rs-1","controller":true}]},"spec":{"nodeName":"node-1"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"name":"app","image":"`+regHost+`/org/api:v1","imageID":"`+regHost+`/org/api@`+manDigest+`","ready":true}]}}]}'
    ;;
  *)
    echo "unexpected kubectl args: $*" >&2; exit 1 ;;
esac
`)
	k8sOpts = k8s.Options{KubectlBin: fakeKubectl}

	in := newInbound(t, tok)
	writeCfg := func(t *testing.T) string {
		t.Helper()
		dir := t.TempDir()
		tokPath := filepath.Join(dir, "source.token")
		if err := os.WriteFile(tokPath, []byte(tok), 0o600); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(dir, "source.json")
		cfg, _ := json.Marshal(map[string]any{
			"source":       srcUUID,
			"url":          in.srv.URL,
			"ca_file":      in.ca,
			"token_file":   tokPath,
			"spool_dir":    filepath.Join(dir, "spool"),
			"input":        filepath.Join(dir, "inventory.json"),
			"format":       "cyclonedx",
			"consent_file": filepath.Join(dir, "consent.json"),
		})
		if err := os.WriteFile(cfgPath, cfg, 0o600); err != nil {
			t.Fatal(err)
		}
		return cfgPath
	}

	// Normalize wrapped shell line continuations (`\\\n    `) printed by display.Next.
	unwrapCmd := func(s string) string {
		return regexp.MustCompile(`\\\r?\n\s+`).ReplaceAllString(s, "")
	}

	// 1. OCI image send prints full --stack oci-image --image ... --platform ... refresh command.
	ociCfg := writeCfg(t)
	var ociOut bytes.Buffer
	imageRef := regHost + "/org/api:v1"
	if err := Run(context.Background(), []string{
		"--config", ociCfg,
		"--stack", "oci-image",
		"--image", imageRef,
		"--platform", "linux/amd64",
	}, &ociOut); err != nil {
		t.Fatalf("oci-image send failed: %v\n%s", err, ociOut.String())
	}
	wantOCI := "--stack oci-image --image " + imageRef + " --platform linux/amd64"
	if !strings.Contains(unwrapCmd(ociOut.String()), wantOCI) {
		t.Fatalf("oci-image receipt refresh command missing %q:\n%s", wantOCI, ociOut.String())
	}
	if commits, _, _ := in.count(); commits != 1 {
		t.Fatalf("expected 1 commit after oci-image send, got %d", commits)
	}
	// Bare resend after accepted oci-image send must refuse and NOT send a 2nd commit.
	var bareOCI bytes.Buffer
	if err := Run(context.Background(), []string{"--config", ociCfg}, &bareOCI); err == nil || !strings.Contains(err.Error(), "not re-checked") {
		t.Fatalf("expected bare collect after oci-image send to refuse, got err=%v out=%s", err, bareOCI.String())
	}
	if commits, _, _ := in.count(); commits != 1 {
		t.Fatalf("bare collect after oci-image send must not commit, got commits=%d", commits)
	}

	// 2. K8s workload send prints full --stack k8s-workload --context/--namespace/--workload/--container/--platform.
	k8sCfg := writeCfg(t)
	var k8sOut bytes.Buffer
	if err := Run(context.Background(), []string{
		"--config", k8sCfg,
		"--stack", "k8s-workload",
		"--context", "prod-ctx",
		"--namespace", "prod-ns",
		"--workload", "deployment/api",
		"--container", "app",
		"--platform", "linux/amd64",
	}, &k8sOut); err != nil {
		t.Fatalf("k8s-workload send failed: %v\n%s", err, k8sOut.String())
	}
	wantK8s := "--stack k8s-workload --context prod-ctx --namespace prod-ns --workload deployment/api --container app --platform linux/amd64"
	if !strings.Contains(unwrapCmd(k8sOut.String()), wantK8s) {
		t.Fatalf("k8s-workload receipt refresh command missing %q:\n%s", wantK8s, k8sOut.String())
	}
	if commits, _, _ := in.count(); commits != 2 {
		t.Fatalf("expected 2 commits after k8s-workload send, got %d", commits)
	}
	var bareK8s bytes.Buffer
	if err := Run(context.Background(), []string{"--config", k8sCfg}, &bareK8s); err == nil || !strings.Contains(err.Error(), "not re-checked") {
		t.Fatalf("expected bare collect after k8s-workload send to refuse, got err=%v out=%s", err, bareK8s.String())
	}
	if commits, _, _ := in.count(); commits != 2 {
		t.Fatalf("bare collect after k8s-workload send must not commit, got commits=%d", commits)
	}

	// 3. If a live oci-image send fails mid-upload and leaves a pending spooled run,
	// bare `collect --config`must still drain that kept run (without re-stamping a fresh run).
	spoolCfg := writeCfg(t)
	in.mu.Lock()
	in.hook = func(w http.ResponseWriter, r *http.Request, b body) bool {
		w.WriteHeader(http.StatusServiceUnavailable)
		return true
	}
	in.mu.Unlock()
	var failOut bytes.Buffer
	if err := Run(context.Background(), []string{
		"--config", spoolCfg,
		"--stack", "oci-image",
		"--image", imageRef,
		"--platform", "linux/amd64",
	}, &failOut); err == nil {
		t.Fatalf("expected 503 upload failure to spool pending run, got nil")
	}
	in.mu.Lock()
	in.hook = nil
	in.mu.Unlock()
	var drainOut bytes.Buffer
	if err := Run(context.Background(), []string{"--config", spoolCfg}, &drainOut); err != nil {
		t.Fatalf("bare collect must drain already-spooled oci-image run, got err=%v\n%s", err, drainOut.String())
	}
	if commits, _, _ := in.count(); commits != 3 {
		t.Fatalf("expected spooled oci-image run to commit (commits=3), got %d", commits)
	}
}
