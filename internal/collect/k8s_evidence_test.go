package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PatchKeep/collectors/internal/container"
	"github.com/PatchKeep/collectors/internal/k8s"
)

func TestK8sSync_IdleCronJobsEvidenceLevelsAndPruneGuard(t *testing.T) {
	prevSleeps := ingestRetrySleeps
	ingestRetrySleeps = []time.Duration{time.Millisecond, time.Millisecond}
	defer func() { ingestRetrySleeps = prevSleeps }()

	const (
		regHost       = "reg.evidence.test"
		cdnHost       = "cdn.evidence.test"
		privCanaryReg = "canary-private-reg-991.invalid"
		privCanaryTag = "canary-secret-tag-882"
		privCanaryCJ  = "canary-cronjob-773"
	)

	// Build two distinct single-arch OCI images + one multi-arch index + one 401 private registry
	// + dual-origin redirect verifying Authorization stripping on cross-origin blob fetch.
	layerPin, layerPinDig := makeOCIGzipLayer(t, map[string]string{
		"etc/os-release":       "ID=alpine\nVERSION_ID=3.22.1\n",
		"lib/apk/db/installed": "P:openssl\nV:3.5.4-r0\no:openssl\n\n",
	})
	layerTag, layerTagDig := makeOCIGzipLayer(t, map[string]string{
		"etc/os-release":       "ID=alpine\nVERSION_ID=3.22.1\n",
		"lib/apk/db/installed": "P:busybox\nV:1.37.0-r0\no:busybox\n\n",
	})
	cfgAMD64 := []byte(`{"os":"linux","architecture":"amd64"}`)
	cfgARM64 := []byte(`{"os":"linux","architecture":"arm64"}`)
	cfgARM64V8 := []byte(`{"os":"linux","architecture":"arm64","variant":"v8"}`)

	manPin, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"config":        map[string]any{"digest": sha256Hex(cfgAMD64), "size": len(cfgAMD64)},
		"layers":        []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": layerPinDig, "size": len(layerPin)}},
	})
	manTag, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"config":        map[string]any{"digest": sha256Hex(cfgAMD64), "size": len(cfgAMD64)},
		"layers":        []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": layerTagDig, "size": len(layerTag)}},
	})
	manARM, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"config":        map[string]any{"digest": sha256Hex(cfgARM64), "size": len(cfgARM64)},
		"layers":        []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": layerTagDig, "size": len(layerTag)}},
	})
	manARMV8, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"config":        map[string]any{"digest": sha256Hex(cfgARM64V8), "size": len(cfgARM64V8)},
		"layers":        []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": layerTagDig, "size": len(layerTag)}},
	})
	manPinDig := sha256Hex(manPin)
	manTagDig := sha256Hex(manTag)
	manARMDig := sha256Hex(manARM)
	manARMV8Dig := sha256Hex(manARMV8)

	idxMulti, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.index.v1+json",
		"manifests": []map[string]any{
			{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": manTagDig, "size": len(manTag), "platform": map[string]string{"os": "linux", "architecture": "amd64"}},
			{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": manARMDig, "size": len(manARM), "platform": map[string]string{"os": "linux", "architecture": "arm64"}},
		},
	})
	idxMultiDig := sha256Hex(idxMulti)

	var redirectAuthLeaked bool
	cdnHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			redirectAuthLeaked = true
		}
		if r.URL.Path == "/blobs/"+layerPinDig {
			_, _ = w.Write(layerPin)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	regHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/app/manifests/" + manPinDig:
			_, _ = w.Write(manPin)
		case "/v2/app/manifests/v1.2.3", "/v2/app/manifests/" + manTagDig:
			_, _ = w.Write(manTag)
		case "/v2/app/manifests/" + manARMDig:
			_, _ = w.Write(manARM)
		case "/v2/app/manifests/" + manARMV8Dig:
			_, _ = w.Write(manARMV8)
		case "/v2/multi/manifests/" + idxMultiDig:
			_, _ = w.Write(idxMulti)
		case "/v2/multi/manifests/" + manTagDig:
			_, _ = w.Write(manTag)
		case "/v2/multi/manifests/" + manARMDig:
			_, _ = w.Write(manARM)
		case "/v2/app/blobs/" + sha256Hex(cfgAMD64), "/v2/multi/blobs/" + sha256Hex(cfgAMD64):
			_, _ = w.Write(cfgAMD64)
		case "/v2/app/blobs/" + sha256Hex(cfgARM64), "/v2/multi/blobs/" + sha256Hex(cfgARM64):
			_, _ = w.Write(cfgARM64)
		case "/v2/app/blobs/" + sha256Hex(cfgARM64V8):
			_, _ = w.Write(cfgARM64V8)
		case "/v2/app/blobs/" + layerPinDig:
			http.Redirect(w, r, "https://"+cdnHost+"/blobs/"+layerPinDig, http.StatusFound)
		case "/v2/app/blobs/" + layerTagDig, "/v2/multi/blobs/" + layerTagDig:
			_, _ = w.Write(layerTag)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	unauthHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", `Basic realm="private"`)
		w.WriteHeader(http.StatusUnauthorized)
	})

	prevContainerOpts := containerOpts
	containerOpts = container.Options{
		DockerConfigDir:         t.TempDir(),
		DisableCloudCLIFallback: true,
		HTTPClient: &http.Client{
			Transport: &testHostRouter{hosts: map[string]http.Handler{
				regHost:       regHandler,
				cdnHost:       cdnHandler,
				privCanaryReg: unauthHandler,
			}},
		},
	}
	t.Cleanup(func() { containerOpts = prevContainerOpts })

	var mu sync.Mutex
	var rawIngests []string
	var ingests []ingestBody
	var prunes []pruneBody
	inboundSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/v1/ingest":
			rawIngests = append(rawIngests, string(b))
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
	env := testEnvMap(map[string]string{
		"PATKP_API_KEY":      testIngestAPIKey(0x51),
		"PATKP_NEUTRAL_SALT": "unit-salt-k8s",
	})

	writeScript := func(body string) string {
		p := filepath.Join(t.TempDir(), "kubectl")
		guard := `#!/bin/sh
set -eu
for a in "$@"; do
  case "$a" in
    *secret*|exec|debug|create|apply|patch|delete) echo "FORBIDDEN: $a" >&2; exit 99 ;;
  esac
done
`
		if err := os.WriteFile(p, []byte(guard+body+"\n"), 0o755); err != nil {
			t.Fatalf("write fake kubectl: %v", err)
		}
		return p
	}

	prevK8sOpts := k8sOpts
	t.Cleanup(func() { k8sOpts = prevK8sOpts })

	// ------------------------------------------------------------------ KC1: Idle CronJob pinned digest + --repo combined AND mutable tag resolved
	t.Run("KC1_idle_cronjob_pinned_combined_and_mutable_tag", func(t *testing.T) {
		repoDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(repoDir, "package-lock.json"), []byte(`{"name":"job-app","lockfileVersion":3,"packages":{"":{"name":"job-app","version":"1.0.0"},"node_modules/undici":{"version":"6.29.1","resolved":"https://registry.npmjs.org/undici/-/undici-6.29.1.tgz"}}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		k8sOpts = k8s.Options{KubectlBin: writeScript(`
case "$*" in
  *"get pods"*) echo '{"items":[]}' ;;
  *"get cronjob nightly-retention"*)
    echo '{"metadata":{"name":"nightly-retention","namespace":"prod","uid":"cj-1"},"spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"worker","image":"` + regHost + `/app@` + manPinDig + `"}]}}}}}}'
    ;;
  *"get cronjob tag-job"*)
    echo '{"metadata":{"name":"tag-job","namespace":"prod","uid":"cj-2"},"spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"worker","image":"` + regHost + `/app:v1.2.3"}]}}}}}}'
    ;;
  *"get jobs"*) echo '{"items":[]}' ;;
  *"get nodes"*) echo '{"items":[{"status":{"conditions":[{"type":"Ready","status":"True"}],"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}]}' ;;
  *) echo "unexpected: $*" >&2; exit 1 ;;
esac
`)}
		mu.Lock()
		ingests = nil
		mu.Unlock()

		var out, errOut bytes.Buffer
		code := K8sMain(context.Background(), []string{
			"sync", "--cluster-id", "cl-kc1", "--namespace", "prod",
			"--workload", "cronjob/nightly-retention", "--repo", repoDir,
			"--deploy-ts", "1798089600100", "--ci", "--url", inboundSrv.URL, "--ca", caFile,
		}, &out, &errOut, env)
		if code != 0 {
			t.Fatalf("KC1 pinned combined failed (exit %d): out=%s err=%s", code, out.String(), errOut.String())
		}
		if redirectAuthLeaked {
			t.Fatal("cross-origin CDN redirect leaked Authorization header")
		}

		// Second variant: mutable tag resolved automatically on targeted CronJob.
		out.Reset()
		errOut.Reset()
		code = K8sMain(context.Background(), []string{
			"sync", "--cluster-id", "cl-kc1", "--namespace", "prod",
			"--workload", "cronjob/tag-job", "--deploy-ts", "1798089600200",
			"--ci", "--url", inboundSrv.URL, "--ca", caFile,
		}, &out, &errOut, env)
		if code != 0 {
			t.Fatalf("KC1 mutable tag failed (exit %d): out=%s err=%s", code, out.String(), errOut.String())
		}

		mu.Lock()
		defer mu.Unlock()
		if len(ingests) != 2 {
			t.Fatalf("want 2 ingests, got %d", len(ingests))
		}
		pinIng := ingests[0]
		if pinIng.EvidenceLevel != "configured_digest" || !pinIng.IsCronJob || pinIng.CoverageScope != "combined" || pinIng.ExternalKey != "k8s/v1/cl-kc1/prod/cronjob/nightly-retention/worker/linux-amd64" {
			t.Fatalf("unexpected KC1 pinned ingest: %+v", pinIng)
		}
		if len(pinIng.Components) < 2 {
			t.Fatalf("expected combined OS + npm components, got %+v", pinIng.Components)
		}
		tagIng := ingests[1]
		if tagIng.EvidenceLevel != "registry_verified" || !tagIng.IsCronJob || tagIng.CoverageScope != "os_only" || len(tagIng.Components) == 0 {
			t.Fatalf("unexpected KC1 mutable tag ingest: %+v", tagIng)
		}
	})

	// ------------------------------------------------------------------ KC2: Completed pod vs updated template
	t.Run("KC2_completed_pod_and_stale_template_invalidation", func(t *testing.T) {
		k8sOpts = k8s.Options{KubectlBin: writeScript(`
case "$*" in
  *"status.phase!=Succeeded"*) echo '{"items":[]}' ;;
  *"status.phase!=Running"*)
    echo '{"items":[{"metadata":{"name":"rec-job-1-pod","namespace":"prod","ownerReferences":[{"kind":"Job","name":"rec-job-1","uid":"j-1","controller":true}]},"spec":{"nodeName":"node-1","containers":[{"name":"worker","image":"` + regHost + `/app:v1.2.3"}]},"status":{"phase":"Succeeded","startTime":"2026-12-26T02:00:00Z","containerStatuses":[{"name":"worker","image":"` + regHost + `/app:v1.2.3","imageID":"containerd://` + regHost + `/app@` + manTagDig + `"}]}}]}'
    ;;
  *"get cronjob reconcile-same"*)
    echo '{"metadata":{"name":"reconcile-same","namespace":"prod","uid":"cj-rec"},"spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"worker","image":"` + regHost + `/app:v1.2.3"}]}}}}}}'
    ;;
  *"get cronjob reconcile-changed"*)
    echo '{"metadata":{"name":"reconcile-changed","namespace":"prod","uid":"cj-rec"},"spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"worker","image":"` + regHost + `/app@` + manPinDig + `"}]}}}}}}'
    ;;
  *"get jobs"*)
    echo '{"items":[{"metadata":{"name":"rec-job-1","namespace":"prod","uid":"j-1","ownerReferences":[{"kind":"CronJob","name":"reconcile-same","uid":"cj-rec","controller":true}]}},{"metadata":{"name":"rec-job-2","namespace":"prod","uid":"j-1","ownerReferences":[{"kind":"CronJob","name":"reconcile-changed","uid":"cj-rec","controller":true}]}}]}'
    ;;
  *"get node node-1"*) echo '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}' ;;
  *"get nodes"*) echo '{"items":[{"status":{"conditions":[{"type":"Ready","status":"True"}],"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}]}' ;;
  *) echo "unexpected: $*" >&2; exit 1 ;;
esac
`)}
		mu.Lock()
		ingests = nil
		mu.Unlock()

		var out, errOut bytes.Buffer
		if code := K8sMain(context.Background(), []string{
			"sync", "--cluster-id", "cl-kc2", "--namespace", "prod", "--workload", "cronjob/reconcile-same",
			"--no-resolve-template-tags", "--ci", "--url", inboundSrv.URL, "--ca", caFile,
		}, &out, &errOut, env); code != 0 {
			t.Fatalf("KC2 same template failed: %d %s %s", code, out.String(), errOut.String())
		}
		out.Reset()
		errOut.Reset()
		if code := K8sMain(context.Background(), []string{
			"sync", "--cluster-id", "cl-kc2", "--namespace", "prod", "--workload", "cronjob/reconcile-changed",
			"--ci", "--url", inboundSrv.URL, "--ca", caFile,
		}, &out, &errOut, env); code != 0 {
			t.Fatalf("KC2 changed template failed: %d %s %s", code, out.String(), errOut.String())
		}

		mu.Lock()
		defer mu.Unlock()
		if len(ingests) != 2 {
			t.Fatalf("want 2 ingests, got %d", len(ingests))
		}
		if ingests[0].EvidenceLevel != "completed_pod" {
			t.Fatalf("KC2(a) want completed_pod, got %+v", ingests[0])
		}
		if ingests[1].EvidenceLevel != "configured_digest" {
			t.Fatalf("KC2(b) want configured_digest after template update, got %+v", ingests[1])
		}
	})

	// ------------------------------------------------------------------ KC3: Scaled-to-zero Deployment targeted and fleet
	t.Run("KC3_scaled_to_zero_deployment", func(t *testing.T) {
		k8sOpts = k8s.Options{KubectlBin: writeScript(`
case "$*" in
  *"get pods"*) echo '{"items":[]}' ;;
  *"get deployment dr-worker"*)
    echo '{"metadata":{"name":"dr-worker","namespace":"prod","uid":"dep-dr"},"spec":{"replicas":0,"template":{"spec":{"containers":[{"name":"worker","image":"` + regHost + `/app@` + manPinDig + `"}]}}}}'
    ;;
  *"get deployments"*)
    echo '{"items":[{"metadata":{"name":"dr-worker","namespace":"prod","uid":"dep-dr"},"spec":{"replicas":0,"template":{"spec":{"containers":[{"name":"worker","image":"` + regHost + `/app@` + manPinDig + `"}]}}}}]}'
    ;;
  *"get statefulsets"*) echo '{"items":[]}' ;;
  *"get nodes"*) echo '{"items":[{"status":{"conditions":[{"type":"Ready","status":"True"}],"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}]}' ;;
  *) echo "unexpected: $*" >&2; exit 1 ;;
esac
`)}
		mu.Lock()
		ingests = nil
		mu.Unlock()

		var out, errOut bytes.Buffer
		if code := K8sMain(context.Background(), []string{
			"sync", "--cluster-id", "cl-kc3", "--namespace", "prod", "--workload", "deployment/dr-worker",
			"--ci", "--url", inboundSrv.URL, "--ca", caFile,
		}, &out, &errOut, env); code != 0 {
			t.Fatalf("KC3 targeted failed: %d %s %s", code, out.String(), errOut.String())
		}
		out.Reset()
		errOut.Reset()
		if code := K8sMain(context.Background(), []string{
			"sync", "--cluster-id", "cl-kc3", "--all-namespaces", "--include-scaled-zero",
			"--ci", "--url", inboundSrv.URL, "--ca", caFile,
		}, &out, &errOut, env); code != 0 {
			t.Fatalf("KC3 fleet failed: %d %s %s", code, out.String(), errOut.String())
		}

		mu.Lock()
		defer mu.Unlock()
		if len(ingests) != 2 {
			t.Fatalf("want 2 ingests, got %d", len(ingests))
		}
		for i, ing := range ingests {
			if ing.EvidenceLevel != "configured_digest" || ing.IsCronJob || ing.ExternalKey != "k8s/v1/cl-kc3/prod/deployment/dr-worker/worker/linux-amd64" {
				t.Fatalf("KC3 ingest[%d] unexpected: %+v", i, ing)
			}
		}
	})

	// ------------------------------------------------------------------ KC4: Unresolved (401 + disabled tag resolution) + privacy canary + no secret reads
	t.Run("KC4_unresolved_privacy_canary_and_no_secret_reads", func(t *testing.T) {
		k8sOpts = k8s.Options{KubectlBin: writeScript(`
case "$*" in
  *"get pods"*) echo '{"items":[]}' ;;
  *"get cronjob ` + privCanaryCJ + `"*)
    echo '{"metadata":{"name":"` + privCanaryCJ + `","namespace":"prod","uid":"cj-unauth"},"spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"worker","image":"` + privCanaryReg + `/job:` + privCanaryTag + `"}]}}}}}}'
    ;;
  *"get cronjob multi-denied"*)
    echo '{"metadata":{"name":"multi-denied","namespace":"prod","uid":"cj-multi"},"spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"worker","image":"` + regHost + `/multi@` + idxMultiDig + `"}]}}}}}}'
    ;;
  *"get cronjob single-denied"*)
    echo '{"metadata":{"name":"single-denied","namespace":"prod","uid":"cj-single"},"spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"worker","image":"` + regHost + `/app@` + manPinDig + `"}]}}}}}}'
    ;;
  *"get jobs"*) echo '{"items":[]}' ;;
  *"get nodes"*)
    echo 'Error from server (Forbidden): nodes is forbidden' >&2
    exit 1
    ;;
  *) echo "unexpected: $*" >&2; exit 1 ;;
esac
`)}
		mu.Lock()
		ingests = nil
		rawIngests = nil
		mu.Unlock()

		var out, errOut bytes.Buffer
		// 1. Registry 401 -> unresolved / registry_auth_required, neutral labels hide CronJob name too.
		if code := K8sMain(context.Background(), []string{
			"sync", "--cluster-id", "cl-kc4", "--namespace", "prod", "--workload", "cronjob/" + privCanaryCJ,
			"--neutral-labels", "--ci", "--url", inboundSrv.URL, "--ca", caFile,
		}, &out, &errOut, env); code != 0 {
			t.Fatalf("KC4 401 unresolved failed: %d out=%s err=%s", code, out.String(), errOut.String())
		}
		// 2. Tag resolution disabled -> unresolved / mutable_tag_unverified.
		if code := K8sMain(context.Background(), []string{
			"sync", "--cluster-id", "cl-kc4", "--namespace", "prod", "--workload", "cronjob/" + privCanaryCJ,
			"--no-resolve-template-tags", "--neutral-labels", "--ci", "--url", inboundSrv.URL, "--ca", caFile,
		}, &out, &errOut, env); code != 0 {
			t.Fatalf("KC4 disabled tag resolution failed: %d out=%s err=%s", code, out.String(), errOut.String())
		}
		// 3. Multi-arch index with denied get nodes -> unresolved / platform_unknown.
		if code := K8sMain(context.Background(), []string{
			"sync", "--cluster-id", "cl-kc4", "--namespace", "prod", "--workload", "cronjob/multi-denied",
			"--ci", "--url", inboundSrv.URL, "--ca", caFile,
		}, &out, &errOut, env); code != 0 {
			t.Fatalf("KC4 multi-arch denied failed: %d out=%s err=%s", code, out.String(), errOut.String())
		}
		// 4. Single-arch manifest with denied get nodes -> resolves platform linux/amd64 from image config!
		if code := K8sMain(context.Background(), []string{
			"sync", "--cluster-id", "cl-kc4", "--namespace", "prod", "--workload", "cronjob/single-denied",
			"--ci", "--url", inboundSrv.URL, "--ca", caFile,
		}, &out, &errOut, env); code != 0 {
			t.Fatalf("KC4 single-arch denied failed: %d out=%s err=%s", code, out.String(), errOut.String())
		}

		// Privacy canary check across wire JSON AND CI stdout/stderr.
		combinedLogs := out.String() + "\n" + errOut.String()
		for _, canary := range []string{privCanaryReg, privCanaryTag, privCanaryCJ} {
			if strings.Contains(combinedLogs, canary) {
				t.Fatalf("privacy canary %q leaked into --ci logs: %s", canary, combinedLogs)
			}
		}

		mu.Lock()
		defer mu.Unlock()
		if len(ingests) != 4 {
			t.Fatalf("want 4 ingests, got %d", len(ingests))
		}
		for _, raw := range rawIngests {
			for _, canary := range []string{privCanaryReg, privCanaryTag, privCanaryCJ} {
				if strings.Contains(raw, canary) {
					t.Fatalf("privacy canary %q leaked into wire JSON: %s", canary, raw)
				}
			}
		}
		if ingests[0].EvidenceLevel != "unresolved" || ingests[0].UnresolvedReason != "registry_auth_required" || len(ingests[0].Components) != 0 || ingests[0].Chunk != nil || !ingests[0].IsCronJob {
			t.Fatalf("KC4 401 ingest unexpected: %+v", ingests[0])
		}
		if !strings.Contains(rawIngests[0], `"components":[]`) {
			t.Fatalf("KC4 unresolved must send empty components array, got: %s", rawIngests[0])
		}
		if ingests[1].EvidenceLevel != "unresolved" || ingests[1].UnresolvedReason != "mutable_tag_unverified" || len(ingests[1].Components) != 0 || !ingests[1].IsCronJob {
			t.Fatalf("KC4 disabled tag ingest unexpected: %+v", ingests[1])
		}
		if ingests[2].EvidenceLevel != "unresolved" || ingests[2].UnresolvedReason != "platform_unknown" {
			t.Fatalf("KC4 multi-arch denied unexpected: %+v", ingests[2])
		}
		if ingests[3].EvidenceLevel != "configured_digest" || ingests[3].ExternalKey != "k8s/v1/cl-kc4/prod/cronjob/single-denied/worker/linux-amd64" {
			t.Fatalf("KC4 single-arch config platform resolution unexpected: %+v", ingests[3])
		}

		// 5. Combined --repo targeted sync with unresolved image must fail non-zero and send nothing.
		repoDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(repoDir, "package-lock.json"), []byte(`{"name":"job-app","lockfileVersion":3,"packages":{"":{"name":"job-app","version":"1.0.0"},"node_modules/undici":{"version":"6.29.1","resolved":"https://registry.npmjs.org/undici/-/undici-6.29.1.tgz"}}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		before := len(ingests)
		mu.Unlock()
		out.Reset()
		errOut.Reset()
		code := K8sMain(context.Background(), []string{
			"sync", "--cluster-id", "cl-kc4", "--namespace", "prod", "--workload", "cronjob/" + privCanaryCJ,
			"--repo", repoDir, "--ci", "--url", inboundSrv.URL, "--ca", caFile,
		}, &out, &errOut, env)
		mu.Lock()
		if code == 0 || len(ingests) != before {
			t.Fatalf("combined unresolved must fail closed without uploading: code=%d uploaded=%d", code, len(ingests)-before)
		}
	})

	// ------------------------------------------------------------------ KC5 & KC6: Fleet --include-cronjobs --prune-missing + RBAC fail-closed
	t.Run("KC5_KC6_fleet_cronjobs_prune_and_rbac_suppression", func(t *testing.T) {
		k8sOpts = k8s.Options{KubectlBin: writeScript(`
case "$*" in
  *"status.phase!=Succeeded"*)
    echo '{"items":[{"metadata":{"name":"api-1","namespace":"prod","ownerReferences":[{"kind":"Deployment","name":"api","controller":true}]},"spec":{"nodeName":"node-1"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"name":"app","image":"` + regHost + `/app@` + manPinDig + `","imageID":"containerd://` + regHost + `/app@` + manPinDig + `","ready":true}]}}]}'
    ;;
  *"status.phase!=Running"*) echo '{"items":[]}' ;;
  *"get cronjobs"*)
    echo '{"items":[{"metadata":{"name":"nightly","namespace":"prod","uid":"cj-1"},"spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"worker","image":"` + regHost + `/app@` + manPinDig + `"}]}}}}}},{"metadata":{"name":"unauth","namespace":"prod","uid":"cj-2"},"spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"worker","image":"` + privCanaryReg + `/job:` + privCanaryTag + `"}]}}}}}}]}'
    ;;
  *"get jobs"*) echo '{"items":[]}' ;;
  *"get node node-1"*) echo '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}' ;;
  *"get nodes"*) echo '{"items":[{"status":{"conditions":[{"type":"Ready","status":"True"}],"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}]}' ;;
  *) echo "unexpected: $*" >&2; exit 1 ;;
esac
`)}
		mu.Lock()
		ingests = nil
		prunes = nil
		mu.Unlock()

		var out, errOut bytes.Buffer
		code := K8sMain(context.Background(), []string{
			"sync", "--cluster-id", "cl-kc6", "--all-namespaces", "--include-cronjobs", "--prune-missing",
			"--ci", "--url", inboundSrv.URL, "--ca", caFile,
		}, &out, &errOut, env)
		if code != 0 {
			t.Fatalf("KC6 fleet include-cronjobs failed (exit %d): out=%s err=%s", code, out.String(), errOut.String())
		}

		mu.Lock()
		if len(ingests) != 3 || len(prunes) != 1 {
			mu.Unlock()
			t.Fatalf("want 3 ingests (1 running + 1 configured_digest + 1 unresolved) and 1 prune, got %d ingests, %d prunes", len(ingests), len(prunes))
		}
		pr := prunes[0]
		if !pr.IncludeCronJobs || len(pr.ActiveExternalKeys) != 3 {
			mu.Unlock()
			t.Fatalf("KC6 prune must send include_cronjobs=true and keep all 3 keys active (including idle & unresolved CronJobs): %+v", pr)
		}
		evByKey := map[string]string{}
		for _, ing := range ingests {
			evByKey[ing.ExternalKey] = ing.EvidenceLevel
		}
		mu.Unlock()
		if evByKey["k8s/v1/cl-kc6/prod/deployment/api/app/linux-amd64"] != "running" ||
			evByKey["k8s/v1/cl-kc6/prod/cronjob/nightly/worker/linux-amd64"] != "configured_digest" ||
			evByKey["k8s/v1/cl-kc6/prod/cronjob/unauth/worker/linux-amd64"] != "unresolved" {
			t.Fatalf("unexpected evidence levels: %+v", evByKey)
		}

		// RBAC denial on get cronjobs MUST suppress --prune-missing and exit non-zero.
		k8sOpts = k8s.Options{KubectlBin: writeScript(`
case "$*" in
  *"status.phase!=Succeeded"*)
    echo '{"items":[{"metadata":{"name":"api-1","namespace":"prod","ownerReferences":[{"kind":"Deployment","name":"api","controller":true}]},"spec":{"nodeName":"node-1"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"name":"app","image":"` + regHost + `/app@` + manPinDig + `","imageID":"containerd://` + regHost + `/app@` + manPinDig + `","ready":true}]}}]}'
    ;;
  *"get cronjobs"*)
    echo 'Error from server (Forbidden): cronjobs.batch is forbidden' >&2
    exit 1
    ;;
  *"get node node-1"*) echo '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}' ;;
  *) echo "unexpected: $*" >&2; exit 1 ;;
esac
`)}
		mu.Lock()
		prunesBefore := len(prunes)
		mu.Unlock()
		out.Reset()
		errOut.Reset()
		code = K8sMain(context.Background(), []string{
			"sync", "--cluster-id", "cl-kc6", "--all-namespaces", "--include-cronjobs", "--prune-missing",
			"--ci", "--url", inboundSrv.URL, "--ca", caFile,
		}, &out, &errOut, env)
		mu.Lock()
		prunesAfter := len(prunes)
		mu.Unlock()
		if code != ExitIncompleteDiscovery || prunesAfter != prunesBefore || !strings.Contains(errOut.String(), "prune-missing suppressed") {
			t.Fatalf("KC6 RBAC denial must exit %d (incomplete discovery) and suppress prune: code=%d prunes=%d->%d err=%s", ExitIncompleteDiscovery, code, prunesBefore, prunesAfter, errOut.String())
		}
	})

	// ------------------------------------------------------------------ Mixed-arch fleet deferred fan-out & denied-nodes prune suppression
	t.Run("mixed_arch_single_arch_vs_index_and_denied_nodes_prune_guard", func(t *testing.T) {
		k8sOpts = k8s.Options{KubectlBin: writeScript(`
case "$*" in
  *"get pods"*) echo '{"items":[]}' ;;
  *"get cronjobs"*)
    echo '{"items":[{"metadata":{"name":"single-arch-cj","namespace":"prod","uid":"cj-sa"},"spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"worker","image":"` + regHost + `/app@` + manPinDig + `"}]}}}}}},{"metadata":{"name":"multi-arch-cj","namespace":"prod","uid":"cj-ma"},"spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"worker","image":"` + regHost + `/multi@` + idxMultiDig + `"}]}}}}}}]}'
    ;;
  *"get jobs"*) echo '{"items":[]}' ;;
  *"get nodes"*)
    echo '{"items":[{"status":{"conditions":[{"type":"Ready","status":"True"}],"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}},{"status":{"conditions":[{"type":"Ready","status":"True"}],"nodeInfo":{"operatingSystem":"linux","architecture":"arm64"}}}]}'
    ;;
  *) echo "unexpected: $*" >&2; exit 1 ;;
esac
`)}
		mu.Lock()
		ingests = nil
		prunes = nil
		mu.Unlock()

		var out, errOut bytes.Buffer
		if code := K8sMain(context.Background(), []string{
			"sync", "--cluster-id", "cl-mix", "--all-namespaces", "--include-cronjobs", "--prune-missing",
			"--ci", "--url", inboundSrv.URL, "--ca", caFile,
		}, &out, &errOut, env); code != 0 {
			t.Fatalf("mixed-arch fleet failed (exit %d): out=%s err=%s", code, out.String(), errOut.String())
		}
		mu.Lock()
		// Expect exactly 3 verified ingests: 1 for single-arch-cj (linux-amd64 ONLY — zero phantom arm64 unresolved!)
		// + 2 for multi-arch-cj (linux-amd64 and linux-arm64).
		if len(ingests) != 3 || len(prunes) != 1 {
			mu.Unlock()
			t.Fatalf("want 3 ingests and 1 prune on mixed-arch cluster, got %d ingests (%+v), %d prunes", len(ingests), ingests, len(prunes))
		}
		keys := map[string]string{}
		for _, ing := range ingests {
			keys[ing.ExternalKey] = ing.EvidenceLevel
		}
		mu.Unlock()
		if keys["k8s/v1/cl-mix/prod/cronjob/single-arch-cj/worker/linux-amd64"] != "configured_digest" ||
			keys["k8s/v1/cl-mix/prod/cronjob/multi-arch-cj/worker/linux-amd64"] != "configured_digest" ||
			keys["k8s/v1/cl-mix/prod/cronjob/multi-arch-cj/worker/linux-arm64"] != "configured_digest" {
			t.Fatalf("mixed-arch deferred fan-out keys mismatch: %+v", keys)
		}

		// Denied get nodes in fleet --prune-missing MUST suppress pruning (never retire real arch keys with /unknown).
		k8sOpts = k8s.Options{KubectlBin: writeScript(`
case "$*" in
  *"get pods"*) echo '{"items":[]}' ;;
  *"get cronjobs"*)
    echo '{"items":[{"metadata":{"name":"multi-arch-cj","namespace":"prod","uid":"cj-ma"},"spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"worker","image":"` + regHost + `/multi@` + idxMultiDig + `"}]}}}}}}]}'
    ;;
  *"get jobs"*) echo '{"items":[]}' ;;
  *"get nodes"*) echo 'Error from server (Forbidden): nodes is forbidden' >&2; exit 1 ;;
  *) echo "unexpected: $*" >&2; exit 1 ;;
esac
`)}
		mu.Lock()
		prunesBefore := len(prunes)
		mu.Unlock()
		out.Reset()
		errOut.Reset()
		code := K8sMain(context.Background(), []string{
			"sync", "--cluster-id", "cl-mix", "--all-namespaces", "--include-cronjobs", "--prune-missing",
			"--ci", "--url", inboundSrv.URL, "--ca", caFile,
		}, &out, &errOut, env)
		mu.Lock()
		prunesAfter := len(prunes)
		mu.Unlock()
		if code != ExitIncompleteDiscovery || prunesAfter != prunesBefore || !strings.Contains(errOut.String(), "prune-missing suppressed") {
			t.Fatalf("denied nodes in fleet prune must exit %d (incomplete discovery) and suppress prune: code=%d prunes=%d->%d err=%s", ExitIncompleteDiscovery, code, prunesBefore, prunesAfter, errOut.String())
		}
	})

	// ------------------------------------------------------------------ Suspended CronJob, mixed-arch, and RBAC edge-case regressions
	t.Run("suspended_mixed_running_container_401_variant_denied_nodes", func(t *testing.T) {
		// Fleet --include-cronjobs --prune-missing with a skipped suspended CronJob must suppress include_cronjobs on prune.
		k8sOpts = k8s.Options{KubectlBin: writeScript(`
case "$*" in
  *"get pods"*) echo '{"items":[]}' ;;
  *"get cronjobs"*)
    echo '{"items":[{"metadata":{"name":"active-cj","namespace":"prod","uid":"cj-a"},"spec":{"suspend":false,"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"worker","image":"` + regHost + `/app@` + manPinDig + `"}]}}}}}},{"metadata":{"name":"paused-cj","namespace":"prod","uid":"cj-p"},"spec":{"suspend":true,"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"worker","image":"` + regHost + `/app@` + manPinDig + `"}]}}}}}}]}'
    ;;
  *"get jobs"*) echo '{"items":[]}' ;;
  *"get nodes"*) echo 'Error from server (Forbidden): nodes is forbidden' >&2; exit 1 ;;
  *) echo "unexpected: $*" >&2; exit 1 ;;
esac
`)}
		mu.Lock()
		ingests = nil
		prunes = nil
		mu.Unlock()
		var out, errOut bytes.Buffer
		// Also verifies denied get nodes with single-arch image still exits 0 and runs prune.
		if code := K8sMain(context.Background(), []string{
			"sync", "--cluster-id", "cl-f1f9", "--all-namespaces", "--include-cronjobs", "--prune-missing",
			"--ci", "--url", inboundSrv.URL, "--ca", caFile,
		}, &out, &errOut, env); code != 0 {
			t.Fatalf("single-arch with denied nodes + suspended cronjob must exit 0: code=%d out=%s err=%s", code, out.String(), errOut.String())
		}
		mu.Lock()
		if len(prunes) != 1 || prunes[0].IncludeCronJobs {
			mu.Unlock()
			t.Fatalf("suspended CronJob skipped must set prune IncludeCronJobs=false (preventing retirement): prunes=%+v", prunes)
		}
		mu.Unlock()

		// Mixed-arch CronJob with running amd64 pod must still keep idle arm64 target active.
		k8sOpts = k8s.Options{KubectlBin: writeScript(`
case "$*" in
  *"status.phase!=Succeeded"*)
    echo '{"items":[{"metadata":{"name":"mix-cj-1","namespace":"prod","ownerReferences":[{"kind":"Job","name":"mix-job-1","uid":"mj-1","controller":true}]},"spec":{"nodeName":"node-amd64"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"name":"worker","image":"` + regHost + `/multi@` + idxMultiDig + `","imageID":"containerd://` + regHost + `/multi@` + manTagDig + `","ready":true}]}}]}'
    ;;
  *"status.phase!=Running"*) echo '{"items":[]}' ;;
  *"get cronjobs"*)
    echo '{"items":[{"metadata":{"name":"mix-cj","namespace":"prod","uid":"mcj-1"},"spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"worker","image":"` + regHost + `/multi@` + idxMultiDig + `"}]}}}}}}]}'
    ;;
  *"get jobs"*)
    echo '{"items":[{"metadata":{"name":"mix-job-1","namespace":"prod","uid":"mj-1","ownerReferences":[{"kind":"CronJob","name":"mix-cj","uid":"mcj-1","controller":true}]}}]}'
    ;;
  *"get node node-amd64"*) echo '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}' ;;
  *"get nodes"*)
    echo '{"items":[{"status":{"conditions":[{"type":"Ready","status":"True"}],"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}},{"status":{"conditions":[{"type":"Ready","status":"True"}],"nodeInfo":{"operatingSystem":"linux","architecture":"arm64"}}}]}'
    ;;
  *) echo "unexpected: $*" >&2; exit 1 ;;
esac
`)}
		mu.Lock()
		ingests = nil
		prunes = nil
		mu.Unlock()
		out.Reset()
		errOut.Reset()
		if code := K8sMain(context.Background(), []string{
			"sync", "--cluster-id", "cl-f2", "--all-namespaces", "--include-cronjobs", "--prune-missing",
			"--ci", "--url", inboundSrv.URL, "--ca", caFile,
		}, &out, &errOut, env); code != 0 {
			t.Fatalf("mixed-arch running+idle failed: %d %s %s", code, out.String(), errOut.String())
		}
		mu.Lock()
		evByKey := map[string]string{}
		for _, ing := range ingests {
			evByKey[ing.ExternalKey] = ing.EvidenceLevel
		}
		mu.Unlock()
		if evByKey["k8s/v1/cl-f2/prod/cronjob/mix-cj/worker/linux-amd64"] != "running" ||
			evByKey["k8s/v1/cl-f2/prod/cronjob/mix-cj/worker/linux-arm64"] != "configured_digest" {
			t.Fatalf("must preserve running amd64 AND idle arm64 targets: %+v", evByKey)
		}

		// Targeted container, auth-error unresolved fallback, and single-arch variant canonicalization:
		// - targeted --container new-ctr succeeds even while old-ctr is running in an active Job.
		// - targeted running deployment hitting registry 401 submits unresolved/registry_auth_required.
		// - single-arch linux/arm64/v8 image on homogeneous linux/amd64 cluster resolves as linux-arm64 (canonical os/arch).
		k8sOpts = k8s.Options{KubectlBin: writeScript(`
case "$*" in
  *"status.phase!=Succeeded"*)
    echo '{"items":[{"metadata":{"name":"cj-run-pod","namespace":"prod","ownerReferences":[{"kind":"Job","name":"cj-run-job","uid":"j-r1","controller":true}]},"spec":{"nodeName":"node-amd64"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"name":"old-ctr","image":"` + regHost + `/app@` + manPinDig + `","imageID":"containerd://` + regHost + `/app@` + manPinDig + `","ready":true}]}},{"metadata":{"name":"priv-api-1","namespace":"prod","ownerReferences":[{"kind":"Deployment","name":"priv-api","controller":true}]},"spec":{"nodeName":"node-amd64"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"name":"api","image":"` + privCanaryReg + `/api:v1","imageID":"containerd://` + privCanaryReg + `/api@` + manPinDig + `","ready":true}]}}]}'
    ;;
  *"status.phase!=Running"*) echo '{"items":[]}' ;;
  *"get cronjob evolving"*)
    echo '{"metadata":{"name":"evolving","namespace":"prod","uid":"cj-ev"},"spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"old-ctr","image":"` + regHost + `/app@` + manPinDig + `"},{"name":"new-ctr","image":"` + regHost + `/app@` + manARMV8Dig + `"}]}}}}}}'
    ;;
  *"get jobs"*)
    echo '{"items":[{"metadata":{"name":"cj-run-job","namespace":"prod","uid":"j-r1","ownerReferences":[{"kind":"CronJob","name":"evolving","uid":"cj-ev","controller":true}]}}]}'
    ;;
  *"get node node-amd64"*) echo '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}' ;;
  *"get nodes"*)
    echo '{"items":[{"status":{"conditions":[{"type":"Ready","status":"True"}],"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}]}'
    ;;
  *) echo "unexpected: $*" >&2; exit 1 ;;
esac
`)}
		mu.Lock()
		ingests = nil
		mu.Unlock()
		out.Reset()
		errOut.Reset()
		if code := K8sMain(context.Background(), []string{
			"sync", "--cluster-id", "cl-f356", "--namespace", "prod", "--workload", "cronjob/evolving", "--container", "new-ctr",
			"--ci", "--url", inboundSrv.URL, "--ca", caFile,
		}, &out, &errOut, env); code != 0 {
			t.Fatalf("targeted new-ctr on arm64/v8 failed: %d %s %s", code, out.String(), errOut.String())
		}
		out.Reset()
		errOut.Reset()
		if code := K8sMain(context.Background(), []string{
			"sync", "--cluster-id", "cl-f4", "--namespace", "prod", "--workload", "deployment/priv-api",
			"--ci", "--url", inboundSrv.URL, "--ca", caFile,
		}, &out, &errOut, env); code != 0 {
			t.Fatalf("targeted running 401 should submit unresolved: %d %s %s", code, out.String(), errOut.String())
		}
		mu.Lock()
		defer mu.Unlock()
		if len(ingests) != 2 {
			t.Fatalf("want 2 ingests (targeted new-ctr + running 401), got %d: %+v", len(ingests), ingests)
		}
		if ingests[0].EvidenceLevel != "configured_digest" || ingests[0].ExternalKey != "k8s/v1/cl-f356/prod/cronjob/evolving/new-ctr/linux-arm64" {
			t.Fatalf("targeted new-ctr unexpected ingest: %+v", ingests[0])
		}
		if ingests[1].EvidenceLevel != "unresolved" || ingests[1].UnresolvedReason != "registry_auth_required" || len(ingests[1].Components) != 0 {
			t.Fatalf("running 401 unexpected ingest: %+v", ingests[1])
		}
	})

	// ------------------------------------------------------------------ Mixed-arch completed-pod sibling, legacy RBAC, and arch-failure prune guard regressions
	t.Run("completed_sibling_targeted_mixed_reg_fail_prune_platform_rbac", func(t *testing.T) {
		// Retained amd64 completed pod on mixed-arch CronJob must still discover sibling arm64 template target.
		k8sOpts = k8s.Options{KubectlBin: writeScript(`
case "$*" in
  *"status.phase!=Succeeded"*) echo '{"items":[]}' ;;
  *"status.phase!=Running"*)
    echo '{"items":[{"metadata":{"name":"mix-comp-pod","namespace":"prod","ownerReferences":[{"kind":"Job","name":"mix-comp-job","uid":"mcj-job-1","controller":true}]},"spec":{"nodeName":"node-amd64","containers":[{"name":"worker","image":"` + regHost + `/multi@` + idxMultiDig + `"}]},"status":{"phase":"Succeeded","startTime":"2026-12-26T02:00:00Z","containerStatuses":[{"name":"worker","image":"` + regHost + `/multi@` + idxMultiDig + `","imageID":"containerd://` + regHost + `/multi@` + manTagDig + `"}]}}]}'
    ;;
  *"get cronjobs"*)
    echo '{"items":[{"metadata":{"name":"mix-comp","namespace":"prod","uid":"mcj-uid-1"},"spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"worker","image":"` + regHost + `/multi@` + idxMultiDig + `"}]}}}}}}]}'
    ;;
  *"get jobs"*)
    echo '{"items":[{"metadata":{"name":"mix-comp-job","namespace":"prod","uid":"mcj-job-1","ownerReferences":[{"kind":"CronJob","name":"mix-comp","uid":"mcj-uid-1","controller":true}]}}]}'
    ;;
  *"get node node-amd64"*) echo '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}' ;;
  *"get nodes"*)
    echo '{"items":[{"status":{"conditions":[{"type":"Ready","status":"True"}],"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}},{"status":{"conditions":[{"type":"Ready","status":"True"}],"nodeInfo":{"operatingSystem":"linux","architecture":"arm64"}}}]}'
    ;;
  *) echo "unexpected: $*" >&2; exit 1 ;;
esac
`)}
		mu.Lock()
		ingests = nil
		prunes = nil
		mu.Unlock()
		var out, errOut bytes.Buffer
		if code := K8sMain(context.Background(), []string{
			"sync", "--cluster-id", "cl-f2c", "--all-namespaces", "--include-cronjobs", "--prune-missing",
			"--ci", "--url", inboundSrv.URL, "--ca", caFile,
		}, &out, &errOut, env); code != 0 {
			t.Fatalf("completed+sibling failed: %d %s %s", code, out.String(), errOut.String())
		}
		mu.Lock()
		evMap := map[string]string{}
		for _, ing := range ingests {
			evMap[ing.ExternalKey] = ing.EvidenceLevel
		}
		mu.Unlock()
		if evMap["k8s/v1/cl-f2c/prod/cronjob/mix-comp/worker/linux-amd64"] != "completed_pod" ||
			evMap["k8s/v1/cl-f2c/prod/cronjob/mix-comp/worker/linux-arm64"] != "configured_digest" {
			t.Fatalf("must preserve completed_pod amd64 AND configured_digest arm64: %+v", evMap)
		}

		// Targeted running CronJob without --container on mixed-arch cluster must NOT emit phantom /unknown,
		// AND must still succeed if legacy ClusterRole denies get cronjob.
		k8sOpts = k8s.Options{KubectlBin: writeScript(`
case "$*" in
  *"status.phase!=Succeeded"*)
    echo '{"items":[{"metadata":{"name":"run-cj-pod","namespace":"prod","ownerReferences":[{"kind":"Job","name":"run-cj-job","uid":"rcj-j1","controller":true}]},"spec":{"nodeName":"node-amd64"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"name":"worker","image":"` + regHost + `/multi@` + idxMultiDig + `","imageID":"containerd://` + regHost + `/multi@` + manTagDig + `","ready":true}]}}]}'
    ;;
  *"status.phase!=Running"*) echo '{"items":[]}' ;;
  *"get cronjob run-cj"*)
    echo '{"metadata":{"name":"run-cj","namespace":"prod","uid":"rcj-1"},"spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"worker","image":"` + regHost + `/multi@` + idxMultiDig + `"}]}}}}}}'
    ;;
  *"get cronjob legacy-cj"*)
    echo 'Error from server (Forbidden): cronjobs.batch "legacy-cj" is forbidden' >&2; exit 1
    ;;
  *"get jobs"*)
    echo '{"items":[{"metadata":{"name":"run-cj-job","namespace":"prod","uid":"rcj-j1","ownerReferences":[{"kind":"CronJob","name":"run-cj","uid":"rcj-1","controller":true}]}}]}'
    ;;
  *"get node node-amd64"*) echo '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}' ;;
  *"get nodes"*)
    echo '{"items":[{"status":{"conditions":[{"type":"Ready","status":"True"}],"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}},{"status":{"conditions":[{"type":"Ready","status":"True"}],"nodeInfo":{"operatingSystem":"linux","architecture":"arm64"}}}]}'
    ;;
  *) echo "unexpected: $*" >&2; exit 1 ;;
esac
`)}
		mu.Lock()
		ingests = nil
		mu.Unlock()
		out.Reset()
		errOut.Reset()
		if code := K8sMain(context.Background(), []string{
			"sync", "--cluster-id", "cl-f11", "--namespace", "prod", "--workload", "cronjob/run-cj",
			"--ci", "--url", inboundSrv.URL, "--ca", caFile,
		}, &out, &errOut, env); code != 0 {
			t.Fatalf("targeted running cronjob failed: %d %s %s", code, out.String(), errOut.String())
		}
		mu.Lock()
		if len(ingests) != 1 || ingests[0].EvidenceLevel != "running" || ingests[0].ExternalKey != "k8s/v1/cl-f11/prod/cronjob/run-cj/worker/linux-amd64" {
			mu.Unlock()
			t.Fatalf("must emit only running amd64 target with zero phantom /unknown: %+v", ingests)
		}
		mu.Unlock()

		// Legacy ClusterRole denying get cronjob still succeeds when running pod matches.
		k8sOpts = k8s.Options{KubectlBin: writeScript(`
case "$*" in
  *"status.phase!=Succeeded"*)
    echo '{"items":[{"metadata":{"name":"leg-cj-pod","namespace":"prod","ownerReferences":[{"kind":"Job","name":"leg-cj-job","uid":"lcj-j1","controller":true}]},"spec":{"nodeName":"node-amd64"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"name":"worker","image":"` + regHost + `/app@` + manPinDig + `","imageID":"containerd://` + regHost + `/app@` + manPinDig + `","ready":true}]}}]}'
    ;;
  *"get cronjob legacy-cj"*)
    echo 'Error from server (Forbidden): cronjobs.batch "legacy-cj" is forbidden' >&2; exit 1
    ;;
  *"get jobs"*)
    echo '{"items":[{"metadata":{"name":"leg-cj-job","namespace":"prod","uid":"lcj-j1","ownerReferences":[{"kind":"CronJob","name":"legacy-cj","uid":"lcj-1","controller":true}]}}]}'
    ;;
  *"get node node-amd64"*) echo '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}' ;;
  *) echo "unexpected: $*" >&2; exit 1 ;;
esac
`)}
		mu.Lock()
		ingests = nil
		mu.Unlock()
		out.Reset()
		errOut.Reset()
		if code := K8sMain(context.Background(), []string{
			"sync", "--cluster-id", "cl-f14", "--namespace", "prod", "--workload", "cronjob/legacy-cj",
			"--ci", "--url", inboundSrv.URL, "--ca", caFile,
		}, &out, &errOut, env); code != 0 {
			t.Fatalf("running cronjob with forbidden get cronjob must still succeed: %d %s %s", code, out.String(), errOut.String())
		}
		mu.Lock()
		if len(ingests) != 1 || ingests[0].EvidenceLevel != "running" {
			mu.Unlock()
			t.Fatalf("expected 1 running ingest, got %+v", ingests)
		}
		mu.Unlock()

		// Registry failure during deferred Step 3 arch inspection on amd64 cluster must suppress --prune-missing
		// so a previously verified linux-arm64 source is never retired.
		k8sOpts = k8s.Options{KubectlBin: writeScript(`
case "$*" in
  *"get pods"*) echo '{"items":[]}' ;;
  *"get cronjobs"*)
    echo '{"items":[{"metadata":{"name":"arm-cj","namespace":"prod","uid":"cj-arm"},"spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"worker","image":"` + privCanaryReg + `/arm@` + manARMV8Dig + `"}]}}}}}}]}'
    ;;
  *"get jobs"*) echo '{"items":[]}' ;;
  *"get nodes"*)
    echo '{"items":[{"status":{"conditions":[{"type":"Ready","status":"True"}],"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}]}'
    ;;
  *) echo "unexpected: $*" >&2; exit 1 ;;
esac
`)}
		mu.Lock()
		prunesBefore := len(prunes)
		mu.Unlock()
		out.Reset()
		errOut.Reset()
		_ = K8sMain(context.Background(), []string{
			"sync", "--cluster-id", "cl-f12", "--all-namespaces", "--include-cronjobs", "--prune-missing",
			"--ci", "--url", inboundSrv.URL, "--ca", caFile,
		}, &out, &errOut, env)
		mu.Lock()
		prunesAfter := len(prunes)
		mu.Unlock()
		if prunesAfter != prunesBefore || !strings.Contains(errOut.String(), "prune-missing suppressed") {
			t.Fatalf("failed arch verification must suppress prune: prunes=%d->%d err=%s", prunesBefore, prunesAfter, errOut.String())
		}

		// Denied list nodes with completed amd64 pod on multi-arch index must suppress pruning so sibling arm64 is not retired.
		k8sOpts = k8s.Options{KubectlBin: writeScript(`
case "$*" in
  *"status.phase!=Succeeded"*) echo '{"items":[]}' ;;
  *"status.phase!=Running"*)
    echo '{"items":[{"metadata":{"name":"comp-amd-pod","namespace":"prod","ownerReferences":[{"kind":"Job","name":"comp-amd-job","uid":"caj-1","controller":true}]},"spec":{"nodeName":"node-amd64","containers":[{"name":"worker","image":"` + regHost + `/multi@` + idxMultiDig + `"}]},"status":{"phase":"Succeeded","startTime":"2026-12-26T02:00:00Z","containerStatuses":[{"name":"worker","image":"` + regHost + `/multi@` + idxMultiDig + `","imageID":"containerd://` + regHost + `/multi@` + manTagDig + `"}]}}]}'
    ;;
  *"get cronjobs"*)
    echo '{"items":[{"metadata":{"name":"comp-multi","namespace":"prod","uid":"cm-1"},"spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"worker","image":"` + regHost + `/multi@` + idxMultiDig + `"}]}}}}}}]}'
    ;;
  *"get jobs"*)
    echo '{"items":[{"metadata":{"name":"comp-amd-job","namespace":"prod","uid":"caj-1","ownerReferences":[{"kind":"CronJob","name":"comp-multi","uid":"cm-1","controller":true}]}}]}'
    ;;
  *"get node node-amd64"*) echo '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}' ;;
  *"get nodes"*) echo 'Error from server (Forbidden): nodes is forbidden' >&2; exit 1 ;;
  *) echo "unexpected: $*" >&2; exit 1 ;;
esac
`)}
		mu.Lock()
		prunesBefore = len(prunes)
		mu.Unlock()
		out.Reset()
		errOut.Reset()
		code := K8sMain(context.Background(), []string{
			"sync", "--cluster-id", "cl-f2d", "--all-namespaces", "--include-cronjobs", "--prune-missing",
			"--ci", "--url", inboundSrv.URL, "--ca", caFile,
		}, &out, &errOut, env)
		mu.Lock()
		prunesAfter = len(prunes)
		mu.Unlock()
		if code != ExitIncompleteDiscovery || prunesAfter != prunesBefore || !strings.Contains(errOut.String(), "prune-missing suppressed") {
			t.Fatalf("denied list nodes with multi-arch completed pod must exit %d (incomplete discovery) and suppress prune: code=%d prunes=%d->%d err=%s", ExitIncompleteDiscovery, code, prunesBefore, prunesAfter, errOut.String())
		}
	})

	// ------------------------------------------------------------------ Flag validation
	t.Run("flag_validation", func(t *testing.T) {
		var out, errOut bytes.Buffer
		badCases := [][]string{
			{"sync", "--all-namespaces", "--resolve-template-tags", "--no-resolve-template-tags"},
			{"sync", "--all-namespaces", "--include-suspended"},
			{"sync", "--namespace", "prod", "--workload", "cronjob/a", "--include-cronjobs"},
			{"sync", "--all-namespaces", "--no-resolve-template-tags"},
			{"sync", "--namespace", "prod", "--workload", "cronjob/a", "--platform", "linux-amd64"},
			{"sync", "--namespace", "prod", "--workload", "cronjob/a", "--platform", "linux/"},
			{"sync", "--namespace", "prod", "--workload", "cronjob/a", "--platform", "linux/arm64/v8"},
		}
		for _, tc := range badCases {
			out.Reset()
			errOut.Reset()
			if c := K8sMain(context.Background(), tc, &out, &errOut, env); c != 2 {
				t.Fatalf("args %v: want exit 2, got %d (%s)", tc, c, errOut.String())
			}
		}
	})
}
