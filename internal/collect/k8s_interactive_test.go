package collect

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PatchKeep/collectors/internal/container"
	"github.com/PatchKeep/collectors/internal/k8s"
)

func TestChooseMulti_SelectAllNoneToggleDisabledAndWindow(t *testing.T) {
	items := []multiItem{
		{id: "ns1", label: "lab-app", selected: true},
		{id: "ns2", label: "lab-jobs", selected: true},
		{id: "ns3", label: "broken", disabled: true, hint: "unverifiable"},
		{id: "ns4", label: "kube-system", selected: false, hint: "system"},
	}

	// 1. Press 'n' (clear all), Enter (ignored with warning), 'a' (select all enabled, skips disabled),
	// Space on ns1 (unchecks ns1), Enter (confirms ns2 + ns4).
	var out bytes.Buffer
	ui := &termUI{
		in: &seqReader{chunks: [][]byte{
			[]byte("n"),
			[]byte("\r"),
			[]byte("a"),
			[]byte(" "),
			[]byte("\r"),
		}},
		out:   &out,
		width: 100,
	}
	got, ok, err := ui.chooseMulti("Select namespaces", "Context: prod", items)
	if err != nil || !ok {
		t.Fatalf("chooseMulti failed: got=%v ok=%v err=%v", got, ok, err)
	}
	want := []string{"ns2", "ns4"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("chooseMulti = %v, want %v", got, want)
	}
	if !strings.Contains(out.String(), "Select at least 1 item") {
		t.Fatalf("expected empty-selection warning when Enter pressed with 0 selected:\n%s", out.String())
	}

	// 2. Left arrow backs out cleanly.
	out.Reset()
	uiBack := &termUI{
		in:    &seqReader{chunks: [][]byte{[]byte("\x1b[D")}},
		out:   &out,
		width: 100,
	}
	if got, ok, err := uiBack.chooseMulti("Select namespaces", "", items); err != nil || ok || len(got) != 0 {
		t.Fatalf("chooseMulti left back = (%v, %v, %v), want (nil, false, nil)", got, ok, err)
	}

	// 3. Short terminal windowing still navigates with PgDn and confirms.
	var many []multiItem
	for i := 0; i < 20; i++ {
		many = append(many, multiItem{id: fmt.Sprintf("item:%d", i), label: fmt.Sprintf("ns-%02d", i), selected: false})
	}
	out.Reset()
	uiWin := &termUI{
		in: &seqReader{chunks: [][]byte{
			[]byte("\x1b[6~"), // PgDn
			[]byte(" "),       // select highlighted item
			[]byte("\x1b[C"),  // Right confirms
		}},
		out:    &out,
		width:  80,
		height: 10,
	}
	gotWin, okWin, errWin := uiWin.chooseMulti("Windowed", "Sub", many)
	if errWin != nil || !okWin || len(gotWin) != 1 {
		t.Fatalf("windowed chooseMulti = (%v, %v, %v), want 1 selected", gotWin, okWin, errWin)
	}
}

func TestPickK8sSingleTarget_AllNamespacesOption(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fake kubectl script test runs on Unix")
	}
	fakeKubectl := writeTestKubectl(t, `
case "$*" in
  *"config get-contexts"*)
    printf "prod\n"
    ;;
  *"config current-context"*)
    printf "prod\n"
    ;;
  *"get namespaces"*)
    printf '{"items":[{"metadata":{"name":"lab-app"}},{"metadata":{"name":"lab-jobs"}},{"metadata":{"name":"kube-system"}}]}'
    ;;
  *"get pods -A"*)
    printf '{"items":[{"metadata":{"name":"api-1","namespace":"lab-app","ownerReferences":[{"kind":"ReplicaSet","name":"api-rs","uid":"rs-1","controller":true}]},"spec":{"nodeName":"n1"},"status":{"phase":"Running","containerStatuses":[{"name":"api","ready":true,"imageID":"ghcr.io/org/api@sha256:1111111111111111111111111111111111111111111111111111111111111111"}]}},{"metadata":{"name":"worker-1","namespace":"lab-jobs","ownerReferences":[{"kind":"ReplicaSet","name":"worker-rs","uid":"rs-2","controller":true}]},"spec":{"nodeName":"n1"},"status":{"phase":"Running","containerStatuses":[{"name":"worker","ready":true,"imageID":"ghcr.io/org/worker@sha256:2222222222222222222222222222222222222222222222222222222222222222"}]}}]}'
    ;;
  *"-n lab-app get replicasets"*)
    printf '{"items":[{"metadata":{"name":"api-rs","namespace":"lab-app","uid":"rs-1","ownerReferences":[{"kind":"Deployment","name":"api","uid":"dep-1","controller":true}]}}]}'
    ;;
  *"-n lab-jobs get replicasets"*)
    printf '{"items":[{"metadata":{"name":"worker-rs","namespace":"lab-jobs","uid":"rs-2","ownerReferences":[{"kind":"Deployment","name":"worker","uid":"dep-2","controller":true}]}}]}'
    ;;
  *"get node n1"*)
    printf '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}'
    ;;
  *)
    printf '{}'
    ;;
esac
`)
	orig := k8sOpts
	k8sOpts.KubectlBin = fakeKubectl
	t.Cleanup(func() { k8sOpts = orig })

	// Enter context (prod) -> Enter namespaces (both lab-app and lab-jobs pre-selected, kube-system unchecked) ->
	// Space (deselect first target lab-app/deployment/api) -> Enter (confirm single target lab-jobs/deployment/worker).
	var out bytes.Buffer
	ui := &termUI{
		in: &seqReader{chunks: [][]byte{
			[]byte("\r"), // prod
			[]byte("\r"), // confirm all non-system namespaces
			[]byte(" "),  // deselect first target (lab-app/deployment/api)
			[]byte("\r"), // select remaining single target (lab-jobs/deployment/worker)
		}},
		out:   &out,
		width: 100,
	}
	src := &localSource{folder: t.TempDir(), name: "job-src", meta: sourceMeta{SourceName: "job-src"}}
	targets, pre, multiSent, ok, err := ui.runK8sFromSourceFlow(context.Background(), src)
	if err != nil || !ok || multiSent || pre != nil || len(targets) != 1 {
		t.Fatalf("runK8sFromSourceFlow(single across all namespaces): targets=%+v pre=%v multi=%v ok=%v err=%v\n%s", targets, pre, multiSent, ok, err, out.String())
	}
	spec, decoded := decodeK8sTargetSpec(targets[0].Path)
	if !decoded || spec.Namespace != "lab-jobs" || spec.Workload != "deployment/worker" || spec.Container != "worker" {
		t.Fatalf("unexpected spec: %+v", spec)
	}
}

func TestDiscoverK8sTargetsForNamespaces_RBACFallback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fake kubectl script test runs on Unix")
	}
	fakeKubectl := writeTestKubectl(t, `
case "$*" in
  *"get pods -A"*)
    echo "Error from server (Forbidden): pods is forbidden at cluster scope" >&2
    exit 1
    ;;
  *"get pods -n lab-app"*)
    printf '{"items":[{"metadata":{"name":"api-1","namespace":"lab-app"},"spec":{"nodeName":"n1"},"status":{"phase":"Running","containerStatuses":[{"name":"api","ready":true,"imageID":"ghcr.io/org/api@sha256:1111111111111111111111111111111111111111111111111111111111111111"}]}}]}'
    ;;
  *"get pods -n lab-jobs"*)
    printf '{"items":[{"metadata":{"name":"job-1","namespace":"lab-jobs"},"spec":{"nodeName":"n1"},"status":{"phase":"Running","containerStatuses":[{"name":"worker","ready":true,"imageID":"ghcr.io/org/worker@sha256:2222222222222222222222222222222222222222222222222222222222222222"}]}}]}'
    ;;
  *"get node n1"*)
    printf '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}'
    ;;
  *)
    printf '{}'
    ;;
esac
`)
	orig := k8sOpts
	k8sOpts.KubectlBin = fakeKubectl
	t.Cleanup(func() { k8sOpts = orig })

	rep, partialErr, err := discoverK8sTargetsDetailedForNamespaces(context.Background(), "prod", []string{"lab-jobs", "lab-app"}, false, false)
	if err != nil || partialErr != nil {
		t.Fatalf("discoverK8sTargetsDetailedForNamespaces fallback failed: partial=%v err=%v", partialErr, err)
	}
	got := rep.Targets
	if len(got) != 2 || got[0].Namespace != "lab-app" || got[1].Namespace != "lab-jobs" {
		t.Fatalf("unexpected fallback targets: %+v", got)
	}
}

func TestK8sFromSourceFlow_CombineAllNamespacesSendFreshnessAndRescan(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fake kubectl script test runs on Unix")
	}
	const (
		canaryCtx = "CANARY-K8S-CTX"
		canaryReg = "canary-combine.reg.test"
	)

	sharedLayer, sharedLayerDigest := makeOCIGzipLayer(t, map[string]string{
		"etc/os-release":       "ID=alpine\nVERSION_ID=3.22.1\n",
		"lib/apk/db/installed": "P:musl\nV:1.2.5-r8\no:musl\n\n",
	})
	extraLayer, extraLayerDigest := makeOCIGzipLayer(t, map[string]string{
		"etc/os-release":       "ID=alpine\nVERSION_ID=3.22.1\n",
		"lib/apk/db/installed": "P:busybox\nV:1.37.0-r12\no:busybox\n\n",
	})
	cfgAMD64 := []byte(`{"os":"linux","architecture":"amd64"}`)
	manShared, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"config":        map[string]any{"digest": sha256Hex(cfgAMD64), "size": len(cfgAMD64)},
		"layers":        []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": sharedLayerDigest, "size": len(sharedLayer)}},
	})
	manExtra, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"config":        map[string]any{"digest": sha256Hex(cfgAMD64), "size": len(cfgAMD64)},
		"layers":        []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": extraLayerDigest, "size": len(extraLayer)}},
	})
	manSharedDigest := sha256Hex(manShared)
	manExtraDigest := sha256Hex(manExtra)
	brokenDigest := sha256Hex([]byte("broken-sidecar"))

	var sharedHits atomic.Int32
	regHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/org/shared/manifests/" + manSharedDigest:
			_, _ = w.Write(manShared)
		case "/v2/org/shared/blobs/" + sha256Hex(cfgAMD64):
			_, _ = w.Write(cfgAMD64)
		case "/v2/org/shared/blobs/" + sharedLayerDigest:
			sharedHits.Add(1)
			_, _ = w.Write(sharedLayer)
		case "/v2/org/extra/manifests/" + manExtraDigest:
			_, _ = w.Write(manExtra)
		case "/v2/org/extra/blobs/" + sha256Hex(cfgAMD64):
			_, _ = w.Write(cfgAMD64)
		case "/v2/org/extra/blobs/" + extraLayerDigest:
			_, _ = w.Write(extraLayer)
		case "/v2/org/broken/manifests/" + brokenDigest:
			http.Error(w, "internal error", http.StatusInternalServerError)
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

	// Cluster has 3 namespaces: lab-app (api + broken), lab-jobs (worker sharing api's image + extra), kube-system (coredns).
	fakeKubectl := writeTestKubectl(t, `
case "$*" in
  *"config get-contexts"*)
    printf "`+canaryCtx+`\n"
    ;;
  *"config current-context"*)
    printf "`+canaryCtx+`\n"
    ;;
  *"get namespaces"*)
    printf '{"items":[{"metadata":{"name":"lab-app"}},{"metadata":{"name":"lab-jobs"}},{"metadata":{"name":"kube-system"}}]}'
    ;;
  *"get pods -A"*)
    printf '{"items":[{"metadata":{"name":"api-1","namespace":"lab-app","ownerReferences":[{"kind":"ReplicaSet","name":"api-rs","uid":"rs-1","controller":true}]},"spec":{"nodeName":"n1"},"status":{"phase":"Running","containerStatuses":[{"name":"api","ready":true,"imageID":"`+canaryReg+`/org/shared@`+manSharedDigest+`"},{"name":"broken","ready":true,"imageID":"`+canaryReg+`/org/broken@`+brokenDigest+`"}]}},{"metadata":{"name":"worker-1","namespace":"lab-jobs","ownerReferences":[{"kind":"ReplicaSet","name":"worker-rs","uid":"rs-2","controller":true}]},"spec":{"nodeName":"n1"},"status":{"phase":"Running","containerStatuses":[{"name":"worker","ready":true,"imageID":"`+canaryReg+`/org/shared@`+manSharedDigest+`"},{"name":"extra","ready":true,"imageID":"`+canaryReg+`/org/extra@`+manExtraDigest+`"}]}},{"metadata":{"name":"coredns-1","namespace":"kube-system"},"spec":{"nodeName":"n1"},"status":{"phase":"Running","containerStatuses":[{"name":"coredns","ready":true,"imageID":"`+canaryReg+`/org/extra@`+manExtraDigest+`"}]}}]}'
    ;;
  *"get pods -n lab-app"*)
    printf '{"items":[{"metadata":{"name":"api-1","namespace":"lab-app","ownerReferences":[{"kind":"ReplicaSet","name":"api-rs","uid":"rs-1","controller":true}]},"spec":{"nodeName":"n1"},"status":{"phase":"Running","containerStatuses":[{"name":"api","ready":true,"imageID":"`+canaryReg+`/org/shared@`+manSharedDigest+`"}]}}]}'
    ;;
  *"get pods -n lab-jobs"*)
    printf '{"items":[{"metadata":{"name":"worker-1","namespace":"lab-jobs","ownerReferences":[{"kind":"ReplicaSet","name":"worker-rs","uid":"rs-2","controller":true}]},"spec":{"nodeName":"n1"},"status":{"phase":"Running","containerStatuses":[{"name":"worker","ready":true,"imageID":"`+canaryReg+`/org/shared@`+manSharedDigest+`"},{"name":"extra","ready":true,"imageID":"`+canaryReg+`/org/extra@`+manExtraDigest+`"}]}}]}'
    ;;
  *"-n lab-app get replicasets"*)
    printf '{"items":[{"metadata":{"name":"api-rs","namespace":"lab-app","uid":"rs-1","ownerReferences":[{"kind":"Deployment","name":"api","uid":"dep-1","controller":true}]}}]}'
    ;;
  *"-n lab-jobs get replicasets"*)
    printf '{"items":[{"metadata":{"name":"worker-rs","namespace":"lab-jobs","uid":"rs-2","ownerReferences":[{"kind":"Deployment","name":"worker","uid":"dep-2","controller":true}]}}]}'
    ;;
  *"get node n1"*)
    printf '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}'
    ;;
  *)
    printf '{}'
    ;;
esac
`)
	k8sOpts = k8s.Options{KubectlBin: fakeKubectl}

	tok := strings.Repeat("K", 43)
	in := newInbound(t, tok)
	pkDir := t.TempDir()
	srcDir := filepath.Join(pkDir, "demo-store-k8s")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "token"), []byte(tok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	caBytes, err := os.ReadFile(in.ca)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "ca.pem"), caBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(srcDir, SetupConfig)
	cfgJSON := fmt.Sprintf(`{
  "source": "11111111-1111-4111-8111-111111111111",
  "url": %q,
  "ca_file": "ca.pem",
  "token_file": "token",
  "input": "inventory.json",
  "spool_dir": "spool",
  "consent_file": "consent.json"
}`, in.srv.URL)
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	loadedCfg, err := loadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	src := &localSource{
		folder:  srcDir,
		name:    "demo-store-k8s",
		cfgPath: cfgPath,
		cfg:     loadedCfg,
		meta:    sourceMeta{ProjectID: "proj-lab", ProjectName: "Demo Store", SourceName: "k8s-all"},
	}

	// Flow:
	// 1. Select context (Enter)
	// 2. Select namespaces (default = lab-app + lab-jobs checked, kube-system unchecked -> Enter)
	// 3. Select container targets (all 4 verifiable targets in lab-app + lab-jobs checked -> Enter)
	// 4. Organize: first item = "Combine all 4 into this source" -> Enter
	// 5. Ready to send? -> first item ("Send 2 packages to PatchKeep now") -> Enter
	var out bytes.Buffer
	ui := &termUI{
		in: &seqReader{chunks: [][]byte{
			[]byte("\r"), // context
			[]byte("\r"), // namespaces (all non-kube-system pre-checked)
			[]byte("\r"), // targets (all verifiable pre-checked)
			[]byte("\r"), // Combine into this source
			[]byte("\r"), // Confirm send in scanTargetsReviewSend
		}},
		out:          &out,
		width:        120,
		patchkeepDir: pkDir,
	}

	kTargets, preScanned, multiSent, ok, err := ui.runK8sFromSourceFlow(context.Background(), src)
	if err != nil || !ok || multiSent {
		t.Fatalf("runK8sFromSourceFlow(combine) = (len=%d, multi=%v, ok=%v, err=%v)\n%s", len(kTargets), multiSent, ok, err, out.String())
	}
	// broken container failed and was skipped; 3 healthy targets remain; kube-system excluded.
	if len(kTargets) != 3 {
		t.Fatalf("expected 3 healthy combined targets (broken skipped, kube-system excluded), got %d:\n%s", len(kTargets), out.String())
	}
	if got := sharedHits.Load(); got != 1 {
		t.Fatalf("expected shared image blob fetched once during combine, got %d", got)
	}

	ui.preScannedOCI = preScanned
	sent, serr := ui.scanTargetsReviewSend(context.Background(), src, kTargets)
	ui.preScannedOCI = nil
	if serr != nil || !sent {
		t.Fatalf("scanTargetsReviewSend(combined k8s) = (sent=%v, err=%v)\n%s", sent, serr, out.String())
	}
	if !strings.Contains(out.String(), "Origin inferred from container/image package database") {
		t.Fatalf("expected InferredOrigin caveat in combined k8s review:\n%s", out.String())
	}

	// Verify wire payload carries workload_class="k8s", merged packages (musl + busybox), and ZERO canaries.
	in.mu.Lock()
	if len(in.seen) != 1 {
		in.mu.Unlock()
		t.Fatalf("expected 1 Inbound report, got %d", len(in.seen))
	}
	wire := string(in.seen[0].body)
	in.mu.Unlock()
	if !strings.Contains(wire, `"workload_class":"k8s"`) {
		t.Fatalf("expected workload_class=k8s on combined k8s wire payload, got:\n%s", wire)
	}
	if !strings.Contains(wire, `"name":"musl"`) || !strings.Contains(wire, `"name":"busybox"`) {
		t.Fatalf("expected merged musl + busybox packages on wire, got:\n%s", wire)
	}
	for _, canary := range []string{canaryCtx, canaryReg, "lab-app", "lab-jobs", "deployment/api"} {
		if strings.Contains(wire, canary) {
			t.Fatalf("privacy canary %q leaked into wire payload:\n%s", canary, wire)
		}
	}

	// Verify source.meta saved all 3 targets and formats nicely for sourceFlow Rescan label.
	meta := loadSourceMeta(srcDir)
	if len(meta.LastTargets) != 3 || !allSavedTargetsStack(meta.LastTargets, "k8s-workload") {
		t.Fatalf("expected 3 saved k8s-workload LastTargets, got %+v", meta.LastTargets)
	}
	if hint := formatK8sLastTargetsHint(meta.LastTargets); !strings.Contains(hint, "2 namespaces") {
		t.Fatalf("unexpected K8s LastTargets hint: %q", hint)
	}

	// Bare collect without --rescan must refuse honestly.
	var bareOut bytes.Buffer
	if berr := Run(context.Background(), []string{"--config", cfgPath}, &bareOut); berr == nil || !strings.Contains(berr.Error(), "not re-checked") {
		t.Fatalf("expected bare collect on combined k8s source to refuse without --rescan, got err=%v out=%s", berr, bareOut.String())
	}

	// Scheduled --rescan refreshes all 3 saved targets using in-run OCIScanCache (sharedHits increments by 1, not 2!)
	// and preserves workload_class="k8s".
	var schedOut, schedErr bytes.Buffer
	code := Main(context.Background(), []string{"--config", cfgPath, "--rescan", "--scheduled"}, &schedOut, &schedErr, Env{}, false)
	if code != 0 {
		t.Fatalf("--rescan --scheduled failed (code %d): stdout=%s stderr=%s", code, schedOut.String(), schedErr.String())
	}
	if got := sharedHits.Load(); got != 2 {
		t.Fatalf("expected --rescan to deduplicate shared image fetch (total hits=2), got %d", got)
	}
	in.mu.Lock()
	if len(in.seen) != 2 {
		in.mu.Unlock()
		t.Fatalf("expected 2 total Inbound reports after --rescan, got %d", len(in.seen))
	}
	wire2 := string(in.seen[1].body)
	in.mu.Unlock()
	if !strings.Contains(wire2, `"workload_class":"k8s"`) {
		t.Fatalf("expected workload_class=k8s after --rescan --scheduled, got:\n%s", wire2)
	}
}

func TestK8sFromSourceFlow_AddSeparateSourcesWithSavedGrant(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fake kubectl script test runs on Unix")
	}
	const regHost = "sep-from-src.reg.test"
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

	var blobHits atomic.Int32
	regHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/org/app/manifests/" + appManDigest:
			_, _ = w.Write(appMan)
		case "/v2/org/app/blobs/" + sha256Hex(cfgAMD64):
			_, _ = w.Write(cfgAMD64)
		case "/v2/org/app/blobs/" + appLayerDigest:
			blobHits.Add(1)
			_, _ = w.Write(appLayer)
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
  *"config get-contexts"*) printf "prod\n" ;;
  *"config current-context"*) printf "prod\n" ;;
  *"get namespaces"*) printf '{"items":[{"metadata":{"name":"lab-app"}},{"metadata":{"name":"lab-jobs"}}]}' ;;
  *"get pods -A"*)
    printf '{"items":[{"metadata":{"name":"api-1","namespace":"lab-app","ownerReferences":[{"kind":"ReplicaSet","name":"api-rs","uid":"rs-1","controller":true}]},"spec":{"nodeName":"n1"},"status":{"phase":"Running","containerStatuses":[{"name":"api","ready":true,"imageID":"`+regHost+`/org/app@`+appManDigest+`"}]}},{"metadata":{"name":"worker-1","namespace":"lab-jobs","ownerReferences":[{"kind":"ReplicaSet","name":"worker-rs","uid":"rs-2","controller":true}]},"spec":{"nodeName":"n1"},"status":{"phase":"Running","containerStatuses":[{"name":"worker","ready":true,"imageID":"`+regHost+`/org/app@`+appManDigest+`"}]}}]}'
    ;;
  *"-n lab-app get replicasets"*) printf '{"items":[{"metadata":{"name":"api-rs","namespace":"lab-app","uid":"rs-1","ownerReferences":[{"kind":"Deployment","name":"api","uid":"dep-1","controller":true}]}}]}' ;;
  *"-n lab-jobs get replicasets"*) printf '{"items":[{"metadata":{"name":"worker-rs","namespace":"lab-jobs","uid":"rs-2","ownerReferences":[{"kind":"Deployment","name":"worker","uid":"dep-2","controller":true}]}}]}' ;;
  *"get node n1"*) printf '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}' ;;
  *) printf '{}' ;;
esac
`)
	k8sOpts = k8s.Options{KubectlBin: fakeKubectl}

	tok1 := strings.Repeat("1", 43)
	tok2 := strings.Repeat("2", 43)
	in := newInbound(t, tok1, tok2)
	inCAPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: in.srv.Certificate().Raw}))

	var createdNames []string
	var createdCount atomic.Int32
	consoleSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/cli/sources" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		var req struct {
			Name string `json:"name"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		n := createdCount.Add(1)
		createdNames = append(createdNames, req.Name)
		tok := tok1
		if n == 2 {
			tok = tok2
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(cliCreateSourceResult{
			Version:     1,
			Folder:      fmt.Sprintf("k8s-src-%d", n),
			Source:      fmt.Sprintf("11111111-1111-4111-8111-00000000000%d", n),
			URL:         in.srv.URL,
			Token:       tok,
			CA:          inCAPEM,
			ProjectID:   "proj-lab",
			ProjectName: "Demo Store",
			SourceName:  req.Name,
			Remaining:   int(16 - n),
		})
	}))
	defer consoleSrv.Close()

	pkDir := t.TempDir()
	consoleCAPath := filepath.Join(pkDir, "console-ca.pem")
	if err := os.WriteFile(consoleCAPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: consoleSrv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := saveCLIConfig(pkDir, cliConfig{ConsoleURL: consoleSrv.URL, ConsoleCA: consoleCAPath}); err != nil {
		t.Fatal(err)
	}
	if err := saveCLIGrant(pkDir, cliGrantRecord{
		ConsoleURL:  consoleSrv.URL,
		ProjectID:   "proj-lab",
		ProjectName: "Demo Store",
		CLIToken:    "cli-tok-lab",
		Remaining:   16,
	}); err != nil {
		t.Fatal(err)
	}

	src := &localSource{
		folder: filepath.Join(pkDir, "existing"),
		name:   "existing",
		meta:   sourceMeta{ProjectID: "proj-lab", ProjectName: "Demo Store", SourceName: "old-src"},
	}

	// Flow from inside single source:
	// 1. Context: Enter
	// 2. Namespaces: Enter (both lab-app + lab-jobs pre-selected)
	// 3. Targets: Enter (both targets pre-selected)
	// 4. Organize: Down to "Add each as its own separate source in Demo Store (2)" -> Enter
	// 5. Labels: Down to "Neutral labels" -> Enter
	// 6. Send source 1: Enter
	// 7. Send source 2: Enter
	var out bytes.Buffer
	ui := &termUI{
		in: &seqReader{chunks: [][]byte{
			[]byte("\r"),     // context
			[]byte("\r"),     // namespaces
			[]byte("\r"),     // targets
			[]byte("\x1b[B"), // separate sources
			[]byte("\r"),
			[]byte("\x1b[B"), // neutral labels
			[]byte("\r"),
			[]byte("\r"), // send source 1
			[]byte("\r"), // send source 2
		}},
		out:          &out,
		width:        120,
		patchkeepDir: pkDir,
	}

	kTargets, _, multiSent, ok, err := ui.runK8sFromSourceFlow(context.Background(), src)
	if err != nil || !multiSent || ok || len(kTargets) != 0 {
		t.Fatalf("runK8sFromSourceFlow(separate) = (len=%d, multi=%v, ok=%v, err=%v)\n%s", len(kTargets), multiSent, ok, err, out.String())
	}
	if got := createdCount.Load(); got != 2 {
		t.Fatalf("expected 2 separate sources provisioned, got %d (names=%v)\n%s", got, createdNames, out.String())
	}
	if strings.Join(createdNames, ",") != "k8s-source-1,k8s-source-2" {
		t.Fatalf("expected neutral labels k8s-source-1,k8s-source-2, got %v", createdNames)
	}
	if got := blobHits.Load(); got != 1 {
		t.Fatalf("expected shared image blob fetched once across 2 separate sources, got %d", got)
	}
	in.mu.Lock()
	reportCount := len(in.seen)
	in.mu.Unlock()
	if reportCount != 2 {
		t.Fatalf("expected 2 Inbound reports sent, got %d", reportCount)
	}
}

func TestK8sInteractiveFlow_AddSourceSelectAllIncludingKubeSystemAndCombine(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fake kubectl script test runs on Unix")
	}
	const (
		regHost   = "add-combine.reg.test"
		canaryCtx = "arn:aws:eks:us-east-1:123456789012:cluster/CANARY-SECRET-CTX"
	)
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

	regHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
  *"config get-contexts"*) printf "`+canaryCtx+`\n" ;;
  *"config current-context"*) printf "`+canaryCtx+`\n" ;;
  *"get namespaces"*) printf '{"items":[{"metadata":{"name":"lab-app"}},{"metadata":{"name":"kube-system"}}]}' ;;
  *"get pods -A"*)
    printf '{"items":[{"metadata":{"name":"api-1","namespace":"lab-app"},"spec":{"nodeName":"n1"},"status":{"phase":"Running","containerStatuses":[{"name":"api","ready":true,"imageID":"`+regHost+`/org/app@`+appManDigest+`"}]}},{"metadata":{"name":"dns-1","namespace":"kube-system"},"spec":{"nodeName":"n1"},"status":{"phase":"Running","containerStatuses":[{"name":"coredns","ready":true,"imageID":"`+regHost+`/org/app@`+appManDigest+`"}]}}]}'
    ;;
  *"get node n1"*) printf '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}' ;;
  *) printf '{}' ;;
esac
`)
	k8sOpts = k8s.Options{KubectlBin: fakeKubectl}

	tok := strings.Repeat("M", 43)
	in := newInbound(t, tok)
	inCAPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: in.srv.Certificate().Raw}))

	var gotName string
	consoleSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Name string `json:"name"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		gotName = req.Name
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(cliCreateSourceResult{
			Version:     1,
			Folder:      "prod-k8s",
			Source:      "22222222-2222-4222-8222-222222222222",
			URL:         in.srv.URL,
			Token:       tok,
			CA:          inCAPEM,
			ProjectID:   "proj-lab",
			ProjectName: "Demo Store",
			SourceName:  req.Name,
			Remaining:   15,
		})
	}))
	defer consoleSrv.Close()

	pkDir := t.TempDir()
	consoleCAPath := filepath.Join(pkDir, "console-ca.pem")
	if err := os.WriteFile(consoleCAPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: consoleSrv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := saveCLIConfig(pkDir, cliConfig{ConsoleURL: consoleSrv.URL, ConsoleCA: consoleCAPath}); err != nil {
		t.Fatal(err)
	}
	grant := cliGrantRecord{
		ConsoleURL:  consoleSrv.URL,
		ProjectID:   "proj-lab",
		ProjectName: "Demo Store",
		CLIToken:    "cli-tok-lab",
		Remaining:   16,
	}

	// Flow in addSourceFlow:
	// 1. Context: Enter (prod)
	// 2. Namespaces: 'a' (select all INCLUDING kube-system) + Enter
	// 3. Targets: Enter (both lab-app/pod/api-1 and kube-system/pod/dns-1 pre-selected)
	// 4. Organize: Down to "Combine all 2 targets into ONE source" -> Enter
	// 5. Source name: Enter (accept default "prod-k8s")
	// 6. Send: Enter
	// 7. Post-scan menu: q (exit)
	var out bytes.Buffer
	ui := &termUI{
		in: &seqReader{chunks: [][]byte{
			[]byte("\r"),     // context
			[]byte("a"),      // select all namespaces incl. kube-system
			[]byte("\r"),     // confirm namespaces
			[]byte("\r"),     // confirm targets (2 selected)
			[]byte("\x1b[B"), // combine into ONE source
			[]byte("\r"),
			[]byte("\r"), // default source name "prod-k8s"
			[]byte("\r"), // send
			[]byte("q"),  // exit postScanFlow
		}},
		out:          &out,
		width:        120,
		patchkeepDir: pkDir,
	}

	sent, err := ui.runK8sInteractiveFlow(context.Background(), &grant)
	if (err != nil && !errors.Is(err, errExit)) || !sent {
		t.Fatalf("runK8sInteractiveFlow(combine all incl. kube-system) = (sent=%v, err=%v)\n%s", sent, err, out.String())
	}
	if gotName != "k8s-cluster" {
		t.Fatalf("expected default combined source name k8s-cluster (never kubeCtx), got %q", gotName)
	}
	if strings.Contains(gotName, canaryCtx) || strings.Contains(gotName, "CANARY") {
		t.Fatalf("kubeconfig context leaked into outbound POST /v1/cli/sources name: %q", gotName)
	}
	if !strings.Contains(out.String(), "live Kubernetes scope ("+canaryCtx+" · all namespaces)") {
		t.Fatalf("expected live Kubernetes scope summary in postScanFlow, got:\n%s", out.String())
	}
	meta := loadSourceMeta(filepath.Join(pkDir, "prod-k8s"))
	if len(meta.LastTargets) != 1 || meta.LastTargets[0].Stack != "k8s-scope" {
		t.Fatalf("expected clean full-scope combine to promote to k8s-scope, got %+v", meta.LastTargets)
	}
	scope, ok := decodeK8sScopeSpec(meta.LastTargets[0].Path)
	if !ok || !scope.AllNamespaces || !scope.IncludeKubeSystem || scope.Context != canaryCtx {
		t.Fatalf("unexpected saved k8s-scope spec: ok=%v spec=%+v", ok, scope)
	}
	if !strings.Contains(ui.lastRescanCmd, "--rescan") || !strings.Contains(ui.lastRescanCmd, filepath.Join(pkDir, "prod-k8s", "source.json")) {
		t.Fatalf("expected exact --rescan command in lastRescanCmd, got %q", ui.lastRescanCmd)
	}
	in.mu.Lock()
	if len(in.seen) != 1 || !strings.Contains(string(in.seen[0].body), `"workload_class":"k8s"`) {
		in.mu.Unlock()
		t.Fatalf("expected 1 Inbound report with workload_class=k8s, got %d", len(in.seen))
	}
	in.mu.Unlock()
}

func TestK8sAdversarialRegressions_FreshnessFormatStopAndSwitchedSource(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fake kubectl script test runs on Unix")
	}

	// 1. Switching a former k8s-workload source to a non-live repo clears
	// stale LiveTargetKind and does NOT emit workload_class="k8s".
	t.Run("switched_k8s_source_clears_stale_live_target_kind", func(t *testing.T) {
		tok := strings.Repeat("S", 43)
		in := newInbound(t, tok)
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "token"), []byte(tok+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		caBytes, err := os.ReadFile(in.ca)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "ca.pem"), caBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(dir, SetupConfig)
		cfgJSON := fmt.Sprintf(`{
  "source": "33333333-3333-4333-8333-333333333333",
  "url": %q,
  "ca_file": "ca.pem",
  "token_file": "token",
  "input": "inventory.json",
  "spool_dir": "spool",
  "consent_file": "consent.json"
}`, in.srv.URL)
		if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := loadConfig(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		// Seed spool with stale k8s-workload LiveTargetKind from an earlier K8s scan.
		sp, err := openSpool(cfg.Spool)
		if err != nil {
			t.Fatal(err)
		}
		seedState, err := sp.state()
		if err != nil {
			sp.close()
			t.Fatal(err)
		}
		seedState.Source = cfg.Source
		seedState.LiveTargetKind = "k8s-workload"
		if err := sp.save(seedState); err != nil {
			sp.close()
			t.Fatal(err)
		}
		sp.close()

		// Now switch this source to a Cargo.lock repo via interactive scanTargetsReviewSend.
		repoDir := t.TempDir()
		cargo := "version = 3\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
		if err := os.WriteFile(filepath.Join(repoDir, "Cargo.lock"), []byte(cargo), 0o644); err != nil {
			t.Fatal(err)
		}
		src := &localSource{folder: dir, name: "switched", cfgPath: cfgPath, cfg: cfg}
		var out bytes.Buffer
		ui := &termUI{
			in:           &seqReader{chunks: [][]byte{[]byte("\r")}}, // confirm send
			out:          &out,
			width:        100,
			patchkeepDir: filepath.Dir(dir),
		}
		sent, serr := ui.scanTargetsReviewSend(context.Background(), src, []discoveredTarget{
			{Stack: "cargo", Path: repoDir, RelDir: ".", Scannable: true},
		})
		if serr != nil || !sent {
			t.Fatalf("switched cargo send failed: sent=%v err=%v\n%s", sent, serr, out.String())
		}
		in.mu.Lock()
		wire := string(in.seen[0].body)
		in.mu.Unlock()
		if strings.Contains(wire, `"workload_class":"k8s"`) {
			t.Fatalf("switched non-live source must not emit workload_class=k8s:\n%s", wire)
		}
		sp2, err := openSpool(cfg.Spool)
		if err != nil {
			t.Fatal(err)
		}
		st2, _ := sp2.state()
		sp2.close()
		if st2.LiveTargetKind != "" {
			t.Fatalf("expected stale LiveTargetKind to be cleared, got %q", st2.LiveTargetKind)
		}
	})

	// 2. Saved PatchKeep K8s CycloneDX export cannot bypass
	// via --rescan with LastStack=sbom or interactive SBOM scan.
	t.Run("rescan_sbom_refuses_saved_k8s_export_without_clobbering", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath, invPath := makeTestSourceConfig(t, dir)
		origInv := []byte(`{"components":[{"ecosystem":"npm","name":"lodash","version":"4.17.21"}],"omitted_count":0}`)
		if err := os.WriteFile(invPath, origInv, 0o600); err != nil {
			t.Fatal(err)
		}
		savedK8s := filepath.Join(t.TempDir(), "saved-k8s.cdx.json")
		cdx := `{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"properties":[{"name":"patchkeep:source:kind","value":"k8s-workload"}]},"components":[{"type":"library","name":"requests","version":"2.31.0","purl":"pkg:pypi/requests@2.31.0"}]}`
		if err := os.WriteFile(savedK8s, []byte(cdx), 0o600); err != nil {
			t.Fatal(err)
		}
		saveSourceMeta(dir, sourceMeta{
			LastStack:   "sbom",
			LastRepo:    savedK8s,
			LastTargets: []savedTarget{{Stack: "sbom", Path: savedK8s}},
		})
		cfg, err := loadConfig(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := refreshSavedTargets(context.Background(), cfgPath, cfg, Consent{}); err == nil || !strings.Contains(err.Error(), "not re-checked") {
			t.Fatalf("expected  refusal on saved k8s export via --rescan sbom, got %v", err)
		}
		after, _ := os.ReadFile(invPath)
		if !bytes.Equal(after, origInv) {
			t.Fatalf("previous inventory was clobbered after  refusal")
		}
	})

	// 3. Combined K8s --rescan refuses mismatched cfg.Format="projection"
	// upfront without clobbering cfg.Input.
	t.Run("rescan_k8s_refuses_projection_format_without_clobbering", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath, invPath := makeTestSourceConfig(t, dir)
		rawCfg, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		_ = json.Unmarshal(rawCfg, &doc)
		doc["format"] = "projection"
		b, _ := json.MarshalIndent(doc, "", "  ")
		if err := os.WriteFile(cfgPath, b, 0o600); err != nil {
			t.Fatal(err)
		}
		origInv := []byte(`{"components":[{"ecosystem":"npm","name":"debug","version":"4.3.4"}],"omitted_count":0}`)
		if err := os.WriteFile(invPath, origInv, 0o600); err != nil {
			t.Fatal(err)
		}
		spec := encodeK8sTargetSpec(k8sTargetSpec{Namespace: "prod", Workload: "deployment/api", Container: "api"})
		saveSourceMeta(dir, sourceMeta{
			LastStack:   "k8s-workload",
			LastRepo:    spec,
			LastTargets: []savedTarget{{Stack: "k8s-workload", Path: spec}},
		})
		cfg, err := loadConfig(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := refreshSavedTargets(context.Background(), cfgPath, cfg, Consent{}); err == nil || !strings.Contains(err.Error(), "CycloneDX") {
			t.Fatalf("expected CycloneDX format refusal, got %v", err)
		}
		after, _ := os.ReadFile(invPath)
		if !bytes.Equal(after, origInv) {
			t.Fatalf("previous inventory was clobbered on format mismatch")
		}
	})

	// 4. Stopping combined K8s scan during 401 auth prompt returns ok=false
	// and never proceeds to Review/Send with a partial subset.
	t.Run("combine_stop_on_401_aborts_without_partial_send", func(t *testing.T) {
		const regHost = "stop-auth.reg.test"
		layer, layerDigest := makeOCIGzipLayer(t, map[string]string{
			"etc/os-release":       "ID=alpine\nVERSION_ID=3.22.1\n",
			"lib/apk/db/installed": "P:musl\nV:1.2.5-r8\no:musl\n\n",
		})
		cfgAMD64 := []byte(`{"os":"linux","architecture":"amd64"}`)
		manOK, _ := json.Marshal(map[string]any{
			"schemaVersion": 2,
			"config":        map[string]any{"digest": sha256Hex(cfgAMD64), "size": len(cfgAMD64)},
			"layers":        []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": layerDigest, "size": len(layer)}},
		})
		manOKDigest := sha256Hex(manOK)
		man401Digest := sha256Hex([]byte("private-401"))
		regHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v2/org/pub/manifests/" + manOKDigest:
				_, _ = w.Write(manOK)
			case "/v2/org/pub/blobs/" + sha256Hex(cfgAMD64):
				_, _ = w.Write(cfgAMD64)
			case "/v2/org/pub/blobs/" + layerDigest:
				_, _ = w.Write(layer)
			case "/v2/org/priv/manifests/" + man401Digest:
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

		// User presses 'q' on the 401 auth menu ("Stop Kubernetes scan").
		var out bytes.Buffer
		ui := &termUI{
			in:    &seqReader{chunks: [][]byte{[]byte("q")}},
			out:   &out,
			width: 100,
		}
		ready, pre, _, _, ok, err := ui.scanK8sTargetsForCombine(context.Background(), []k8s.Target{
			{Namespace: "prod", Workload: "deployment/pub", Container: "app", Platform: "linux/amd64", ImageRef: regHost + "/org/pub@" + manOKDigest, Verifiable: true},
			{Namespace: "prod", Workload: "deployment/priv", Container: "api", Platform: "linux/amd64", ImageRef: regHost + "/org/priv@" + man401Digest, Verifiable: true},
		})
		if err != nil || ok || len(ready) != 0 || pre != nil {
			t.Fatalf("stopping on 401 must return ok=false with no partial targets: ready=%d pre=%v ok=%v err=%v\n%s", len(ready), pre, ok, err, out.String())
		}
	})

	// 5. Low note: mergeCycloneDXDocs preserves shared image digest & platform metadata.
	t.Run("merge_cyclonedx_preserves_common_digest_and_platform", func(t *testing.T) {
		doc := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"properties":[{"name":"patchkeep:source:kind","value":"image"},{"name":"patchkeep:image:digest","value":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},{"name":"patchkeep:image:platform","value":"linux/amd64"}]},"components":[{"type":"library","name":"musl","version":"1.2.5-r8","purl":"pkg:apk/alpine/musl@1.2.5-r8?distro=3.22","properties":[{"name":"patchkeep:apk:origin","value":"image-inferred"}]}]}`)
		merged, ok, err := mergeCycloneDXDocs([][]byte{doc, doc}, "k8s-workload")
		if err != nil || !ok {
			t.Fatalf("mergeCycloneDXDocs failed: ok=%v err=%v", ok, err)
		}
		p, err := Project(merged, "cyclonedx", Rules{})
		if err != nil {
			t.Fatalf("Project(merged) failed: %v", err)
		}
		if p.ImageDigest != "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" || p.ImagePlatform != "linux/amd64" || p.LiveTargetKind != "k8s-workload" {
			t.Fatalf("expected preserved digest/platform/source kind, got digest=%q platform=%q kind=%q", p.ImageDigest, p.ImagePlatform, p.LiveTargetKind)
		}
	})
}

func TestK8sScopeLiveRescan_ClusterDriftSkipsRolloutAndFreshness(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fake kubectl script test runs on Unix")
	}
	const (
		regHost     = "scope-drift.reg.test"
		skipRegHost = "skipped-priv.reg.test"
	)

	cfgAMD64 := []byte(`{"os":"linux","architecture":"amd64"}`)
	cfgDigest := sha256Hex(cfgAMD64)
	makeImg := func(files map[string]string) ([]byte, string, []byte, string) {
		layer, layerDigest := makeOCIGzipLayer(t, files)
		man, _ := json.Marshal(map[string]any{
			"schemaVersion": 2,
			"config":        map[string]any{"digest": cfgDigest, "size": len(cfgAMD64)},
			"layers":        []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": layerDigest, "size": len(layer)}},
		})
		return layer, layerDigest, man, sha256Hex(man)
	}

	apiLayer, apiLayerDigest, apiMan, apiManDigest := makeImg(map[string]string{
		"etc/os-release":       "ID=alpine\nVERSION_ID=3.22.1\n",
		"lib/apk/db/installed": "P:musl\nV:1.2.5-r8\no:musl\n\n",
	})
	workerLayer, workerLayerDigest, workerMan, workerManDigest := makeImg(map[string]string{
		"etc/os-release":       "ID=alpine\nVERSION_ID=3.22.1\n",
		"lib/apk/db/installed": "P:zlib\nV:1.3.1-r2\no:zlib\n\n",
	})
	// FROM scratch image (no os-release / package DB -> ErrUnsupportedDistro)
	scratchLayer, scratchLayerDigest, scratchMan, scratchManDigest := makeImg(map[string]string{
		"bin/static-app": "elf",
	})
	brokenDigest := sha256Hex([]byte("broken-500-manifest"))

	var skippedRegHits atomic.Int32
	regHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/org/api/manifests/" + apiManDigest:
			_, _ = w.Write(apiMan)
		case "/v2/org/api/blobs/" + cfgDigest, "/v2/org/worker/blobs/" + cfgDigest, "/v2/org/scratch/blobs/" + cfgDigest:
			_, _ = w.Write(cfgAMD64)
		case "/v2/org/api/blobs/" + apiLayerDigest:
			_, _ = w.Write(apiLayer)
		case "/v2/org/worker/manifests/" + workerManDigest:
			_, _ = w.Write(workerMan)
		case "/v2/org/worker/blobs/" + workerLayerDigest:
			_, _ = w.Write(workerLayer)
		case "/v2/org/scratch/manifests/" + scratchManDigest:
			_, _ = w.Write(scratchMan)
		case "/v2/org/scratch/blobs/" + scratchLayerDigest:
			_, _ = w.Write(scratchLayer)
		case "/v2/org/broken/manifests/" + brokenDigest:
			http.Error(w, "registry boom", http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	})
	skipHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		skippedRegHits.Add(1)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	})

	origContainerOpts := containerOpts
	origK8sOpts := k8sOpts
	t.Cleanup(func() {
		containerOpts = origContainerOpts
		k8sOpts = origK8sOpts
	})
	containerOpts = container.Options{
		HTTPClient: &http.Client{Transport: &testHostRouter{hosts: map[string]http.Handler{
			regHost:     regHandler,
			skipRegHost: skipHandler,
		}}},
		DockerConfigDir: t.TempDir(),
	}

	podsFile := filepath.Join(t.TempDir(), "pods.json")
	writePods := func(jsonStr string) {
		t.Helper()
		if err := os.WriteFile(podsFile, []byte(jsonStr), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fakeKubectl := writeTestKubectl(t, `
case "$*" in
  *"get pods -A"*) cat "`+podsFile+`" ;;
  *"get node n1"*) printf '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}' ;;
  *) printf '{"items":[]}' ;;
esac
`)
	k8sOpts = k8s.Options{KubectlBin: fakeKubectl}

	tok := strings.Repeat("K", 43)
	in := newInbound(t, tok)
	srcDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(srcDir, "token"), []byte(tok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	caBytes, err := os.ReadFile(in.ca)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "inbound-ca.pem"), caBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	invPath := filepath.Join(srcDir, "inventory.json")
	cfgPath := filepath.Join(srcDir, "source.json")
	cfgRaw, _ := json.Marshal(Config{
		Source:  "33333333-3333-4333-8333-333333333333",
		URL:     in.srv.URL,
		Token:   "token",
		CA:      "inbound-ca.pem",
		Input:   "inventory.json",
		Consent: "consent.json",
		Spool:   "spool",
	})
	if err := os.WriteFile(cfgPath, cfgRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	scopePath := encodeK8sScopeSpec(k8sScopeSpec{
		Context:           "prod",
		AllNamespaces:     true,
		IncludeKubeSystem: false,
		SkipRegistries:    []string{skipRegHost},
	})
	saveSourceMeta(srcDir, sourceMeta{
		ProjectName: "Demo Store",
		SourceName:  "cluster-all",
		LastStack:   "k8s-scope",
		LastRepo:    scopePath,
		LastTargets: []savedTarget{{Stack: "k8s-scope", Path: scopePath}},
	})

	// Tick 1: api (musl) + scratch (ErrUnsupportedDistro -> skipped) + skipped-reg (SkipRegistries -> skipped) + unverifiable (skipped) + kube-system (excluded).
	writePods(`{"items":[` +
		`{"metadata":{"name":"api-1","namespace":"lab-app"},"spec":{"nodeName":"n1"},"status":{"phase":"Running","containerStatuses":[{"name":"api","ready":true,"imageID":"` + regHost + `/org/api@` + apiManDigest + `"}]}},` +
		`{"metadata":{"name":"scratch-1","namespace":"lab-app"},"spec":{"nodeName":"n1"},"status":{"phase":"Running","containerStatuses":[{"name":"scratch","ready":true,"imageID":"` + regHost + `/org/scratch@` + scratchManDigest + `"}]}},` +
		`{"metadata":{"name":"priv-1","namespace":"lab-app"},"spec":{"nodeName":"n1"},"status":{"phase":"Running","containerStatuses":[{"name":"priv","ready":true,"imageID":"` + skipRegHost + `/org/priv@` + apiManDigest + `"}]}},` +
		`{"metadata":{"name":"bare-1","namespace":"lab-app"},"spec":{"nodeName":"n1"},"status":{"phase":"Running","containerStatuses":[{"name":"bare","ready":true,"imageID":"docker://sha256:0000000000000000000000000000000000000000000000000000000000000000"}]}},` +
		`{"metadata":{"name":"dns-1","namespace":"kube-system"},"spec":{"nodeName":"n1"},"status":{"phase":"Running","containerStatuses":[{"name":"coredns","ready":true,"imageID":"` + regHost + `/org/worker@` + workerManDigest + `"}]}}` +
		`]}`)

	var out1, err1 bytes.Buffer
	if code := Main(context.Background(), []string{"--config", cfgPath, "--rescan", "--scheduled"}, &out1, &err1, Env{}, false); code != 0 {
		t.Fatalf("tick 1 --rescan --scheduled failed (code %d): stdout=%s stderr=%s", code, out1.String(), err1.String())
	}
	if skippedRegHits.Load() != 0 {
		t.Fatalf("expected skipped registry never to be contacted, got %d hits", skippedRegHits.Load())
	}
	in.mu.Lock()
	if len(in.seen) != 1 {
		in.mu.Unlock()
		t.Fatalf("expected 1 Inbound report after tick 1, got %d", len(in.seen))
	}
	wire1 := string(in.seen[0].body)
	in.mu.Unlock()
	if !strings.Contains(wire1, `"musl"`) || strings.Contains(wire1, `"zlib"`) || !strings.Contains(wire1, `"workload_class":"k8s"`) {
		t.Fatalf("tick 1 wire payload unexpected:\n%s", wire1)
	}

	// Bare collect without --rescan MUST fail closed.
	var bareOut, bareErr bytes.Buffer
	if code := Main(context.Background(), []string{"--config", cfgPath}, &bareOut, &bareErr, Env{}, false); code == 0 {
		t.Fatalf("bare collect on k8s-scope must fail closed; stdout=%s stderr=%s", bareOut.String(), bareErr.String())
	}
	if !strings.Contains(bareErr.String(), "--rescan") {
		t.Fatalf("expected --rescan hint on bare collect failure, got:\n%s", bareErr.String())
	}

	// Tick 2 (cluster drift): api deleted, new namespace lab-new with worker (zlib) added.
	writePods(`{"items":[` +
		`{"metadata":{"name":"worker-1","namespace":"lab-new"},"spec":{"nodeName":"n1"},"status":{"phase":"Running","containerStatuses":[{"name":"worker","ready":true,"imageID":"` + regHost + `/org/worker@` + workerManDigest + `"}]}}` +
		`]}`)
	var out2, err2 bytes.Buffer
	if code := Main(context.Background(), []string{"--config", cfgPath, "--rescan", "--scheduled"}, &out2, &err2, Env{}, false); code != 0 {
		t.Fatalf("tick 2 cluster drift --rescan --scheduled failed (code %d): stdout=%s stderr=%s", code, out2.String(), err2.String())
	}
	in.mu.Lock()
	if len(in.seen) != 2 {
		in.mu.Unlock()
		t.Fatalf("expected 2 Inbound reports after tick 2, got %d", len(in.seen))
	}
	wire2 := string(in.seen[1].body)
	in.mu.Unlock()
	if !strings.Contains(wire2, `"zlib"`) || strings.Contains(wire2, `"musl"`) || !strings.Contains(wire2, `"workload_class":"k8s"`) {
		t.Fatalf("tick 2 expected zlib only (dropped api, added worker), got:\n%s", wire2)
	}
	savedBeforeFail, err := os.ReadFile(invPath)
	if err != nil {
		t.Fatal(err)
	}

	// Tick 3 (rollout in progress): two pods under same workload with divergent digests -> fail closed.
	writePods(`{"items":[` +
		`{"metadata":{"name":"worker-1","namespace":"lab-new","ownerReferences":[{"kind":"Deployment","name":"worker","uid":"d1","controller":true}]},"spec":{"nodeName":"n1"},"status":{"phase":"Running","containerStatuses":[{"name":"worker","ready":true,"imageID":"` + regHost + `/org/worker@` + workerManDigest + `"}]}},` +
		`{"metadata":{"name":"worker-2","namespace":"lab-new","ownerReferences":[{"kind":"Deployment","name":"worker","uid":"d1","controller":true}]},"spec":{"nodeName":"n1"},"status":{"phase":"Running","containerStatuses":[{"name":"worker","ready":true,"imageID":"` + regHost + `/org/api@` + apiManDigest + `"}]}}` +
		`]}`)
	var out3, err3 bytes.Buffer
	if code := Main(context.Background(), []string{"--config", cfgPath, "--rescan", "--scheduled"}, &out3, &err3, Env{}, false); code == 0 {
		t.Fatalf("tick 3 rollout in progress must fail closed; stdout=%s stderr=%s", out3.String(), err3.String())
	}
	in.mu.Lock()
	if len(in.seen) != 2 {
		in.mu.Unlock()
		t.Fatalf("rollout fail-closed must not send to Inbound, got %d reports", len(in.seen))
	}
	in.mu.Unlock()
	afterRollout, _ := os.ReadFile(invPath)
	if !bytes.Equal(savedBeforeFail, afterRollout) {
		t.Fatalf("rollout fail-closed must leave previous inventory.json untouched")
	}

	// Tick 4 (transient OCI HTTP 500 error): fail closed without clobbering inventory.json.
	writePods(`{"items":[` +
		`{"metadata":{"name":"worker-1","namespace":"lab-new"},"spec":{"nodeName":"n1"},"status":{"phase":"Running","containerStatuses":[{"name":"worker","ready":true,"imageID":"` + regHost + `/org/worker@` + workerManDigest + `"}]}},` +
		`{"metadata":{"name":"broken-1","namespace":"lab-new"},"spec":{"nodeName":"n1"},"status":{"phase":"Running","containerStatuses":[{"name":"broken","ready":true,"imageID":"` + regHost + `/org/broken@` + brokenDigest + `"}]}}` +
		`]}`)
	var out4, err4 bytes.Buffer
	if code := Main(context.Background(), []string{"--config", cfgPath, "--rescan", "--scheduled"}, &out4, &err4, Env{}, false); code == 0 {
		t.Fatalf("tick 4 transient OCI error must fail closed; stdout=%s stderr=%s", out4.String(), err4.String())
	}
	after500, _ := os.ReadFile(invPath)
	if !bytes.Equal(savedBeforeFail, after500) {
		t.Fatalf("transient OCI failure must leave previous inventory.json untouched")
	}
}

func TestPendingDrainBeforeRefresh_ScheduledAndManual(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fake kubectl script test runs on Unix")
	}
	const regHost = "pending-drain.reg.test"
	cfgAMD64 := []byte(`{"os":"linux","architecture":"amd64"}`)
	cfgDigest := sha256Hex(cfgAMD64)
	freshLayer, freshLayerDigest := makeOCIGzipLayer(t, map[string]string{
		"etc/os-release":       "ID=alpine\nVERSION_ID=3.22.1\n",
		"lib/apk/db/installed": "P:zlib\nV:1.3.1-r2\no:zlib\n\n",
	})
	freshMan, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"config":        map[string]any{"digest": cfgDigest, "size": len(cfgAMD64)},
		"layers":        []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": freshLayerDigest, "size": len(freshLayer)}},
	})
	freshManDigest := sha256Hex(freshMan)

	regHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/org/app/manifests/" + freshManDigest:
			_, _ = w.Write(freshMan)
		case "/v2/org/app/blobs/" + cfgDigest:
			_, _ = w.Write(cfgAMD64)
		case "/v2/org/app/blobs/" + freshLayerDigest:
			_, _ = w.Write(freshLayer)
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

	setupPendingSource := func(t *testing.T) (string, *inbound) {
		t.Helper()
		tok := strings.Repeat("P", 43)
		in := newInbound(t, tok)
		srcDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(srcDir, "token"), []byte(tok+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		caBytes, err := os.ReadFile(in.ca)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(srcDir, "inbound-ca.pem"), caBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		// Initial inventory with "musl" spooled from an earlier failed upload.
		oldDoc := `{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"properties":[{"name":"patchkeep:source:kind","value":"k8s-scope"}]},"components":[{"type":"library","name":"musl","version":"1.2.5-r8","purl":"pkg:apk/alpine/musl@1.2.5-r8?distro=3.22&upstream=musl","properties":[{"name":"patchkeep:apk:origin","value":"image-inferred"}]}]}`
		if err := os.WriteFile(filepath.Join(srcDir, "inventory.json"), []byte(oldDoc), 0o600); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(srcDir, "source.json")
		cfgRaw, _ := json.Marshal(Config{
			Source:  "44444444-4444-4444-8444-444444444444",
			URL:     in.srv.URL,
			Token:   "token",
			CA:      "inbound-ca.pem",
			Input:   "inventory.json",
			Consent: "consent.json",
			Spool:   "spool",
		})
		if err := os.WriteFile(cfgPath, cfgRaw, 0o600); err != nil {
			t.Fatal(err)
		}
		scopePath := encodeK8sScopeSpec(k8sScopeSpec{Context: "prod", AllNamespaces: true})
		saveSourceMeta(srcDir, sourceMeta{
			ProjectName: "Demo Store",
			SourceName:  "cluster-all",
			LastStack:   "k8s-scope",
			LastRepo:    scopePath,
			LastTargets: []savedTarget{{Stack: "k8s-scope", Path: scopePath}},
		})
		// Seed a pending run directly in spool.
		cfg, err := loadConfig(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		sp, err := openSpool(cfg.Spool)
		if err != nil {
			t.Fatal(err)
		}
		p, err := read(cfg, Rules{})
		if err != nil {
			sp.close()
			t.Fatal(err)
		}
		p.WorkloadClass = "k8s"
		bodies, err := encode(p, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", 100, now().UTC(), 0)
		if err != nil {
			sp.close()
			t.Fatal(err)
		}
		digests, err := sp.write(bodies)
		if err != nil {
			sp.close()
			t.Fatal(err)
		}
		st, err := sp.state()
		if err != nil {
			sp.close()
			t.Fatal(err)
		}
		st.Source = cfg.Source
		st.Epoch = 1
		st.Next = 101
		st.LiveTargetKind = "k8s-scope"
		st.Pending = &Pending{
			Run:      "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
			Sequence: 100,
			Epoch:    1,
			Digests:  digests,
			Rows:     rowsDigest(p),
		}
		if err := sp.save(st); err != nil {
			sp.close()
			t.Fatal(err)
		}
		sp.close()
		return cfgPath, in
	}

	t.Run("scheduled_drains_pending_then_refreshes_and_sends_fresh", func(t *testing.T) {
		cfgPath, in := setupPendingSource(t)
		k8sOpts = k8s.Options{KubectlBin: writeTestKubectl(t, `
case "$*" in
  *"get pods -A"*)
    printf '{"items":[{"metadata":{"name":"app-1","namespace":"lab-app"},"spec":{"nodeName":"n1"},"status":{"phase":"Running","containerStatuses":[{"name":"app","ready":true,"imageID":"`+regHost+`/org/app@`+freshManDigest+`"}]}}]}'
    ;;
  *"get node n1"*) printf '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}' ;;
  *) printf '{"items":[]}' ;;
esac
`)}
		var stdout, stderr bytes.Buffer
		code := Main(context.Background(), []string{"--config", cfgPath, "--rescan", "--scheduled"}, &stdout, &stderr, Env{}, false)
		if code != 0 {
			t.Fatalf("--rescan --scheduled failed (code %d): stdout=%s stderr=%s", code, stdout.String(), stderr.String())
		}
		in.mu.Lock()
		defer in.mu.Unlock()
		if len(in.seen) != 2 {
			t.Fatalf("expected 2 commits (1 pending drain + 1 fresh capture), got %d\nstdout=%s", len(in.seen), stdout.String())
		}
		if !strings.Contains(string(in.seen[0].body), `"musl"`) {
			t.Fatalf("expected first commit to be the kept pending run (musl), got:\n%s", string(in.seen[0].body))
		}
		if !strings.Contains(string(in.seen[1].body), `"zlib"`) || !strings.Contains(string(in.seen[1].body), `"workload_class":"k8s"`) {
			t.Fatalf("expected second commit to be the fresh k8s capture (zlib), got:\n%s", string(in.seen[1].body))
		}
		if strings.Contains(stdout.String(), "musl") || strings.Contains(stdout.String(), "zlib") {
			t.Fatalf("--scheduled stdout must never contain package names:\n%s", stdout.String())
		}
		if !strings.Contains(stdout.String(), "accepted the kept run") || !strings.Contains(stdout.String(), "1 rows sent") {
			t.Fatalf("expected both scheduled summary lines, got:\n%s", stdout.String())
		}
	})

	t.Run("scheduled_drains_pending_even_when_fresh_kubectl_fails", func(t *testing.T) {
		cfgPath, in := setupPendingSource(t)
		k8sOpts = k8s.Options{KubectlBin: writeTestKubectl(t, `exit 1`)}
		var stdout, stderr bytes.Buffer
		code := Main(context.Background(), []string{"--config", cfgPath, "--rescan", "--scheduled"}, &stdout, &stderr, Env{}, false)
		if code == 0 {
			t.Fatalf("expected non-zero exit when fresh kubectl fails after pending drain; stdout=%s", stdout.String())
		}
		in.mu.Lock()
		n := len(in.seen)
		var firstBody string
		if n > 0 {
			firstBody = string(in.seen[0].body)
		}
		in.mu.Unlock()
		if n != 1 || !strings.Contains(firstBody, `"musl"`) {
			t.Fatalf("expected pending run to drain BEFORE failing kubectl; commits=%d body=%s", n, firstBody)
		}
		cfg, _ := loadConfig(cfgPath)
		sp, err := openSpool(cfg.Spool)
		if err != nil {
			t.Fatal(err)
		}
		st, err := sp.state()
		sp.close()
		if err != nil || st.Pending != nil {
			t.Fatalf("expected pending run cleared after drain, st=%+v err=%v", st, err)
		}
	})

	t.Run("manual_drains_pending_without_calling_kubectl", func(t *testing.T) {
		cfgPath, in := setupPendingSource(t)
		sentinel := filepath.Join(t.TempDir(), "kubectl-called")
		k8sOpts = k8s.Options{KubectlBin: writeTestKubectl(t, `touch "`+sentinel+`" && exit 1`)}
		var stdout, stderr bytes.Buffer
		code := Main(context.Background(), []string{"--config", cfgPath, "--rescan"}, &stdout, &stderr, Env{}, false)
		if code != 0 {
			t.Fatalf("manual --rescan pending drain failed (code %d): stdout=%s stderr=%s", code, stdout.String(), stderr.String())
		}
		if _, err := os.Stat(sentinel); !os.IsNotExist(err) {
			t.Fatalf("manual pending drain must NOT invoke kubectl before draining st.Pending")
		}
		in.mu.Lock()
		n := len(in.seen)
		in.mu.Unlock()
		if n != 1 {
			t.Fatalf("manual drain must send only 1 run (the kept run), got %d", n)
		}
		if !strings.Contains(stdout.String(), "--rescan") {
			t.Fatalf("manual drain next-step command should preserve --rescan, got:\n%s", stdout.String())
		}
	})
}

func TestScheduledEnvPropagationAndSystemdUnits(t *testing.T) {
	root := t.TempDir()
	srcDir := filepath.Join(root, "k8s-cluster-12345678")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	scopePath := encodeK8sScopeSpec(k8sScopeSpec{Context: "prod", AllNamespaces: true})
	k8sSrc := localSource{
		folder:  srcDir,
		name:    "k8s-cluster-12345678",
		cfgPath: filepath.Join(srcDir, "source.json"),
		cfg:     Config{Source: "55555555-5555-4555-8555-555555555555"},
		meta: sourceMeta{
			ProjectName: "Demo Store",
			SourceName:  "cluster-all",
			LastStack:   "k8s-scope",
			LastRepo:    scopePath,
			LastTargets: []savedTarget{{Stack: "k8s-scope", Path: scopePath}},
		},
	}

	t.Run("zero_diff_when_env_unset_and_exact_rescan_cmd", func(t *testing.T) {
		t.Setenv("KUBECONFIG", "")
		t.Setenv("DOCKER_CONFIG", "")
		cronLine, _, _ := buildCronEntryWith("/opt/helper.sh", "/usr/local/bin/patkp", k8sSrc, "k8s-scope", scopePath, "17 3 * * *")
		if strings.Contains(cronLine, "KUBECONFIG=") || strings.Contains(cronLine, "DOCKER_CONFIG=") {
			t.Fatalf("cron line must omit unset env vars:\n%s", cronLine)
		}
		if !strings.Contains(cronLine, "--rescan --scheduled") {
			t.Fatalf("cron line for k8s-scope must run --rescan --scheduled:\n%s", cronLine)
		}
		_, _, plistXML, _ := buildLaunchdPlistWith("/opt/helper.sh", "/usr/local/bin/patkp", k8sSrc, "k8s-scope", scopePath)
		if strings.Contains(plistXML, "KUBECONFIG") || strings.Contains(plistXML, "DOCKER_CONFIG") {
			t.Fatalf("launchd plist must omit unset env vars:\n%s", plistXML)
		}
		if !strings.Contains(plistXML, "<string>--rescan</string>") || !strings.Contains(plistXML, "<string>--scheduled</string>") {
			t.Fatalf("launchd plist for k8s-scope must run direct --rescan --scheduled:\n%s", plistXML)
		}
		_, _, _, svcUnit, timerUnit, _, berr := buildSystemdUnitsWith("/opt/helper.sh", "/usr/local/bin/patkp", k8sSrc, "k8s-scope", scopePath)
		if berr != nil {
			t.Fatalf("buildSystemdUnitsWith failed: %v", berr)
		}
		if strings.Contains(svcUnit, "KUBECONFIG=") || strings.Contains(svcUnit, "DOCKER_CONFIG=") {
			t.Fatalf("systemd unit must omit unset env vars:\n%s", svcUnit)
		}
		if !strings.Contains(svcUnit, "--rescan --scheduled") || strings.Contains(svcUnit, "/bin/sh -c") {
			t.Fatalf("systemd unit for k8s-scope should run patkp directly with --rescan --scheduled:\n%s", svcUnit)
		}
		if !strings.Contains(timerUnit, "Persistent=true") || !strings.Contains(timerUnit, "OnCalendar=*-*-* 03:17:00") {
			t.Fatalf("systemd timer missing Persistent=true or OnCalendar:\n%s", timerUnit)
		}
		if got := rescanCommand("/opt/helper.sh", "/usr/local/bin/patkp", k8sSrc.cfgPath, "k8s-scope", scopePath); !strings.Contains(got, "--rescan") {
			t.Fatalf("rescanCommand(k8s-scope) = %q, want --rescan", got)
		}
	})

	t.Run("propagates_kubeconfig_and_docker_config_safely", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("Unix absolute path serialization test runs on Unix")
		}
		kubeVal := "/opt/k8s/my prod%cfg.yaml:/etc/kube/extra.yaml"
		dockerVal := "/opt/docker cfg"
		t.Setenv("KUBECONFIG", kubeVal)
		t.Setenv("DOCKER_CONFIG", dockerVal)

		cronLine, _, _ := buildCronEntryWith("/opt/helper.sh", "/usr/local/bin/patkp", k8sSrc, "k8s-scope", scopePath, "17 3 * * *")
		if !strings.Contains(cronLine, `KUBECONFIG='/opt/k8s/my prod\%cfg.yaml:/etc/kube/extra.yaml'`) {
			t.Fatalf("cron line missing escaped KUBECONFIG:\n%s", cronLine)
		}
		if !strings.Contains(cronLine, `DOCKER_CONFIG='/opt/docker cfg'`) {
			t.Fatalf("cron line missing quoted DOCKER_CONFIG:\n%s", cronLine)
		}

		_, _, plistXML, _ := buildLaunchdPlistWith("/opt/helper.sh", "/usr/local/bin/patkp", k8sSrc, "k8s-scope", scopePath)
		var parsed any
		if err := xml.Unmarshal([]byte(plistXML), &parsed); err != nil {
			t.Fatalf("launchd plist invalid XML: %v\n%s", err, plistXML)
		}
		if !strings.Contains(plistXML, "<key>KUBECONFIG</key>\n    <string>"+kubeVal+"</string>") {
			t.Fatalf("launchd plist missing KUBECONFIG:\n%s", plistXML)
		}
		if !strings.Contains(plistXML, "<key>DOCKER_CONFIG</key>\n    <string>"+dockerVal+"</string>") {
			t.Fatalf("launchd plist missing DOCKER_CONFIG:\n%s", plistXML)
		}

		_, _, _, svcUnit, _, _, berr := buildSystemdUnitsWith("/opt/helper.sh", "/usr/local/bin/patkp", k8sSrc, "k8s-scope", scopePath)
		if berr != nil {
			t.Fatalf("buildSystemdUnitsWith failed: %v", berr)
		}
		if !strings.Contains(svcUnit, `Environment="KUBECONFIG=/opt/k8s/my prod%%cfg.yaml:/etc/kube/extra.yaml"`) {
			t.Fatalf("systemd unit missing specifier-escaped KUBECONFIG:\n%s", svcUnit)
		}
		if !strings.Contains(svcUnit, `Environment="DOCKER_CONFIG=/opt/docker cfg"`) {
			t.Fatalf("systemd unit missing DOCKER_CONFIG:\n%s", svcUnit)
		}

		// Non-K8s/non-Docker stack (npm) must NOT inherit KUBECONFIG/DOCKER_CONFIG.
		npmSrc := k8sSrc
		npmSrc.meta = sourceMeta{LastStack: "npm", LastRepo: "/tmp/app"}
		npmCron, _, _ := buildCronEntryWith("/opt/helper.sh", "/usr/local/bin/patkp", npmSrc, "npm", "/tmp/app", "17 3 * * *")
		if strings.Contains(npmCron, "KUBECONFIG=") || strings.Contains(npmCron, "DOCKER_CONFIG=") {
			t.Fatalf("npm cron line must not capture KUBECONFIG/DOCKER_CONFIG:\n%s", npmCron)
		}
	})

	t.Run("systemd_show_install_active_detect_and_remove", func(t *testing.T) {
		unitDir := filepath.Join(t.TempDir(), "systemd-user")
		unitBase := systemdUnitBase(k8sSrc.name)
		timerFile := unitBase + ".timer"
		svcFile := unitBase + ".service"

		// 1. Show systemd units (option 5: daily, weekly, show, systemd-install, systemd-show -> 4 Downs + Enter)
		var out bytes.Buffer
		uiShow := &termUI{
			in:             &seqReader{chunks: [][]byte{[]byte("\x1b[B\x1b[B\x1b[B\x1b[B\r")}},
			out:            &out,
			width:          100,
			goos:           "linux",
			systemdUserDir: unitDir,
		}
		if err := uiShow.scheduleFlow(context.Background(), k8sSrc, "k8s-scope", scopePath); err != nil {
			t.Fatalf("systemd-show failed: %v", err)
		}
		if !strings.Contains(out.String(), svcFile) || !strings.Contains(out.String(), timerFile) || !strings.Contains(out.String(), "Persistent=true") {
			t.Fatalf("systemd-show missing unit content:\n%s", out.String())
		}
		if _, err := os.Stat(filepath.Join(unitDir, timerFile)); !os.IsNotExist(err) {
			t.Fatalf("systemd-show must not create files in unitDir")
		}

		// 2. Install systemd user timer (option 4: 3 Downs + Enter)
		out.Reset()
		var sysCalls [][]string
		enabled := false
		uiInstall := &termUI{
			in:             &seqReader{chunks: [][]byte{[]byte("\x1b[B\x1b[B\x1b[B\r")}},
			out:            &out,
			width:          100,
			goos:           "linux",
			systemdUserDir: unitDir,
			runSystemctl: func(_ context.Context, args ...string) ([]byte, error) {
				sysCalls = append(sysCalls, append([]string(nil), args...))
				if len(args) >= 2 && args[1] == "enable" {
					enabled = true
				}
				if len(args) >= 2 && args[1] == "disable" {
					enabled = false
				}
				if len(args) >= 2 && (args[1] == "is-enabled" || args[1] == "is-active") && !enabled {
					return []byte("disabled"), errors.New("exit status 1")
				}
				return []byte("enabled"), nil
			},
		}
		if err := uiInstall.scheduleFlow(context.Background(), k8sSrc, "k8s-scope", scopePath); err != nil {
			t.Fatalf("systemd-install failed: %v", err)
		}
		if !strings.Contains(out.String(), "Installed daily systemd user timer") {
			t.Fatalf("expected systemd install confirmation, got:\n%s", out.String())
		}
		if _, err := os.Stat(filepath.Join(unitDir, svcFile)); err != nil {
			t.Fatalf("expected service file written: %v", err)
		}
		if _, err := os.Stat(filepath.Join(unitDir, timerFile)); err != nil {
			t.Fatalf("expected timer file written: %v", err)
		}
		if len(sysCalls) != 4 || sysCalls[0][1] != "daemon-reload" || sysCalls[1][1] != "enable" || sysCalls[2][1] != "is-enabled" || sysCalls[3][1] != "is-active" {
			t.Fatalf("unexpected systemctl calls: %#v", sysCalls)
		}
		if !uiInstall.sourceHasActiveSchedule(k8sSrc) {
			t.Fatalf("expected sourceHasActiveSchedule to return true when systemd timer is enabled")
		}

		// 3. Remove via uninstallSystemdTimer
		removed, err := uiInstall.uninstallSystemdTimer(context.Background(), k8sSrc)
		if err != nil || !removed {
			t.Fatalf("uninstallSystemdTimer = (removed=%v, err=%v)", removed, err)
		}
		if uiInstall.sourceHasActiveSchedule(k8sSrc) {
			t.Fatalf("expected sourceHasActiveSchedule to return false after uninstall")
		}
		if _, err := os.Stat(filepath.Join(unitDir, timerFile)); !os.IsNotExist(err) {
			t.Fatalf("expected timer file removed")
		}
		if _, err := os.Stat(filepath.Join(unitDir, svcFile)); !os.IsNotExist(err) {
			t.Fatalf("expected service file removed")
		}

		// 4. False-positive check: if systemctl is-enabled fails, do NOT report installed.
		out.Reset()
		uiUnenabled := &termUI{
			in:             &seqReader{chunks: [][]byte{[]byte("\x1b[B\x1b[B\x1b[B\r")}},
			out:            &out,
			width:          100,
			goos:           "linux",
			systemdUserDir: unitDir,
			runSystemctl: func(_ context.Context, args ...string) ([]byte, error) {
				if len(args) >= 2 && args[1] == "is-enabled" {
					return []byte("disabled"), errors.New("exit status 1")
				}
				return nil, nil
			},
		}
		if err := uiUnenabled.scheduleFlow(context.Background(), k8sSrc, "k8s-scope", scopePath); err != nil {
			t.Fatalf("systemd-install false-positive check failed: %v", err)
		}
		if strings.Contains(out.String(), "Installed daily systemd user timer") {
			t.Fatalf("must not report Installed when systemctl is-enabled fails:\n%s", out.String())
		}
		if !strings.Contains(out.String(), "timer is not enabled") {
			t.Fatalf("expected honest not-enabled message, got:\n%s", out.String())
		}
	})
}

func TestK8sScopePromotionAndScheduleGuards(t *testing.T) {
	// 1. Partial namespace failure fails closed in k8s-scope,
	// while full AllNamespaces=true RBAC fallback re-lists namespaces and succeeds.
	t.Run("k8s_scope_rbac_fallback_relists_and_fails_closed_on_partial_ns", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("shell fake kubectl script test runs on Unix")
		}
		const regHost = "rbac-scope.reg.test"
		cfgAMD64 := []byte(`{"os":"linux","architecture":"amd64"}`)
		cfgDigest := sha256Hex(cfgAMD64)
		layer, layerDigest := makeOCIGzipLayer(t, map[string]string{
			"etc/os-release":       "ID=alpine\nVERSION_ID=3.22.1\n",
			"lib/apk/db/installed": "P:musl\nV:1.2.5-r8\no:musl\n\n",
		})
		man, _ := json.Marshal(map[string]any{
			"schemaVersion": 2,
			"config":        map[string]any{"digest": cfgDigest, "size": len(cfgAMD64)},
			"layers":        []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": layerDigest, "size": len(layer)}},
		})
		manDigest := sha256Hex(man)
		regHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v2/org/app/manifests/" + manDigest:
				_, _ = w.Write(man)
			case "/v2/org/app/blobs/" + cfgDigest:
				_, _ = w.Write(cfgAMD64)
			case "/v2/org/app/blobs/" + layerDigest:
				_, _ = w.Write(layer)
			default:
				http.NotFound(w, r)
			}
		})
		origContainerOpts, origK8sOpts := containerOpts, k8sOpts
		t.Cleanup(func() { containerOpts, k8sOpts = origContainerOpts, origK8sOpts })
		containerOpts = container.Options{
			HTTPClient:      &http.Client{Transport: &testHostRouter{hosts: map[string]http.Handler{regHost: regHandler}}},
			DockerConfigDir: t.TempDir(),
		}

		failNS2Flag := filepath.Join(t.TempDir(), "fail-ns2")
		fakeKubectl := writeTestKubectl(t, `
case "$*" in
  *"get pods -A"*) echo "pods forbidden at cluster scope" >&2; exit 1 ;;
  *"get namespaces"*) printf '{"items":[{"metadata":{"name":"ns1"}},{"metadata":{"name":"ns2"}},{"metadata":{"name":"kube-system"}}]}' ;;
  *"get pods -n ns1"*)
    printf '{"items":[{"metadata":{"name":"a-1","namespace":"ns1"},"spec":{"nodeName":"n1"},"status":{"phase":"Running","containerStatuses":[{"name":"a","ready":true,"imageID":"`+regHost+`/org/app@`+manDigest+`"}]}}]}'
    ;;
  *"get pods -n ns2"*)
    if [ -f "`+failNS2Flag+`" ]; then echo "ns2 timeout" >&2; exit 1; fi
    printf '{"items":[{"metadata":{"name":"b-1","namespace":"ns2"},"spec":{"nodeName":"n1"},"status":{"phase":"Running","containerStatuses":[{"name":"b","ready":true,"imageID":"`+regHost+`/org/app@`+manDigest+`"}]}}]}'
    ;;
  *"get node n1"*) printf '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}' ;;
  *) printf '{"items":[]}' ;;
esac
`)
		k8sOpts = k8s.Options{KubectlBin: fakeKubectl}

		srcDir := t.TempDir()
		cfgPath := filepath.Join(srcDir, "source.json")
		invPath := filepath.Join(srcDir, "inventory.json")
		cfg := Config{Input: invPath}
		spec := k8sScopeSpec{Context: "prod", AllNamespaces: true, IncludeKubeSystem: false}

		// AllNamespaces=true with Namespaces=nil re-lists ns1+ns2 and succeeds.
		if err := refreshK8sScopeInventoryWithCache(context.Background(), cfgPath, cfg, spec, nil); err != nil {
			t.Fatalf("expected AllNamespaces RBAC fallback to succeed via ListNamespaces, got: %v", err)
		}
		goodInv, err := os.ReadFile(invPath)
		if err != nil || !strings.Contains(string(goodInv), "musl") {
			t.Fatalf("expected valid inventory written after RBAC fallback: err=%v", err)
		}

		// When ns2 fails while ns1 succeeds, refreshK8sScopeInventoryWithCache MUST fail closed.
		if err := os.WriteFile(failNS2Flag, []byte("1"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := refreshK8sScopeInventoryWithCache(context.Background(), cfgPath, cfg, spec, nil); err == nil {
			t.Fatalf("partial namespace discovery failure MUST fail closed in refreshK8sScopeInventoryWithCache")
		}
		afterFail, _ := os.ReadFile(invPath)
		if !bytes.Equal(goodInv, afterFail) {
			t.Fatalf("partial namespace failure must leave previous inventory untouched")
		}
	})

	// 2. Mixed public+private targets on the same registry must NOT promote to k8s-scope.
	t.Run("mixed_public_private_same_registry_refuses_k8s_scope_promotion", func(t *testing.T) {
		const regHost = "shared.reg.test"
		cfgAMD64 := []byte(`{"os":"linux","architecture":"amd64"}`)
		cfgDigest := sha256Hex(cfgAMD64)
		layer, layerDigest := makeOCIGzipLayer(t, map[string]string{
			"etc/os-release":       "ID=alpine\nVERSION_ID=3.22.1\n",
			"lib/apk/db/installed": "P:musl\nV:1.2.5-r8\no:musl\n\n",
		})
		manOK, _ := json.Marshal(map[string]any{
			"schemaVersion": 2,
			"config":        map[string]any{"digest": cfgDigest, "size": len(cfgAMD64)},
			"layers":        []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": layerDigest, "size": len(layer)}},
		})
		manOKDigest := sha256Hex(manOK)
		man401Digest := sha256Hex([]byte("priv-401-shared"))
		regHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v2/org/pub/manifests/" + manOKDigest:
				_, _ = w.Write(manOK)
			case "/v2/org/pub/blobs/" + cfgDigest:
				_, _ = w.Write(cfgAMD64)
			case "/v2/org/pub/blobs/" + layerDigest:
				_, _ = w.Write(layer)
			case "/v2/org/priv/manifests/" + man401Digest:
				w.Header().Set("WWW-Authenticate", `Basic realm="priv"`)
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
		// On 401 prompt, choose option 2 ("Skip remaining targets on shared.reg.test"): Down + Enter.
		var out bytes.Buffer
		ui := &termUI{
			in:    &seqReader{chunks: [][]byte{[]byte("\x1b[B\r")}},
			out:   &out,
			width: 100,
		}
		ready, pre, skipRegs, transientFailed, ok, err := ui.scanK8sTargetsForCombine(context.Background(), []k8s.Target{
			{Namespace: "prod", Workload: "deployment/pub", Container: "app", Platform: "linux/amd64", ImageRef: regHost + "/org/pub@" + manOKDigest, Verifiable: true},
			{Namespace: "prod", Workload: "deployment/priv", Container: "api", Platform: "linux/amd64", ImageRef: regHost + "/org/priv@" + man401Digest, Verifiable: true},
		})
		if err != nil || !ok || len(ready) != 1 || transientFailed == 0 {
			t.Fatalf("expected ready=1 with transientFailed>0 on mixed shared registry skip: ready=%d transient=%d ok=%v err=%v", len(ready), transientFailed, ok, err)
		}
		finalTargets, _ := buildCombinedK8sTargets("prod", []string{"prod"}, false, false, true, false, ready, pre, skipRegs, transientFailed)
		if len(finalTargets) != 1 || finalTargets[0].Stack != "k8s-workload" {
			t.Fatalf("mixed shared-registry skip must NOT promote to k8s-scope, got %+v", finalTargets)
		}
	})

	// 3. Unselected rollout target in discovered blocks k8s-scope promotion.
	t.Run("unselected_rollout_target_blocks_k8s_scope_promotion", func(t *testing.T) {
		var out bytes.Buffer
		ui := &termUI{
			in:    &seqReader{chunks: [][]byte{[]byte("\r")}}, // accept default selection (steady only)
			out:   &out,
			width: 100,
		}
		discovered := []k8s.Target{
			{Namespace: "prod", Workload: "deployment/api", Container: "api", Platform: "linux/amd64", ImageRef: "reg.test/a@sha256:" + strings.Repeat("1", 64), Verifiable: true},
			{Namespace: "prod", Workload: "deployment/web", Container: "web", Platform: "linux/amd64", ImageRef: "reg.test/b@sha256:" + strings.Repeat("2", 64), Verifiable: true},
			{Namespace: "prod", Workload: "deployment/worker", Container: "worker", Platform: "linux/amd64", ImageRef: "reg.test/c@sha256:" + strings.Repeat("3", 64), Verifiable: true, DivergentDigests: []string{"reg.test/c@sha256:" + strings.Repeat("3", 64), "reg.test/c@sha256:" + strings.Repeat("4", 64)}},
		}
		chosen, _, allSteadySelected, ok, err := ui.pickK8sTargetsMulti("prod", discovered, "", false, nil)
		if err != nil || !ok || len(chosen) != 2 {
			t.Fatalf("expected 2 steady targets selected, got chosen=%d ok=%v err=%v", len(chosen), ok, err)
		}
		if allSteadySelected {
			t.Fatalf("unselected rollout target in discovered must set allSteadySelected=false")
		}
	})

	// 4. systemd $VAR escaping + newline rejection, and cron %/\% escaping across full command.
	t.Run("systemd_dollar_newline_and_cron_percent_escaping", func(t *testing.T) {
		srcDir := filepath.Join(t.TempDir(), "s1")
		if err := os.MkdirAll(srcDir, 0o700); err != nil {
			t.Fatal(err)
		}
		src := localSource{
			folder:  srcDir,
			name:    "s1",
			cfgPath: filepath.Join(srcDir, "source.json"),
			meta:    sourceMeta{LastStack: "npm", LastRepo: "/tmp/repo${KUBECONFIG}/100%"},
		}
		// systemd escapes $ -> $$ in ExecStart (both direct and /bin/sh -c branches).
		_, _, _, svcUnit, _, _, err := buildSystemdUnitsWith("/opt/helper.sh", "/usr/local/bin/patkp", src, "npm", "/tmp/repo${KUBECONFIG}/100%")
		if err != nil {
			t.Fatalf("buildSystemdUnitsWith failed: %v", err)
		}
		if !strings.Contains(svcUnit, "$${KUBECONFIG}") || !strings.Contains(svcUnit, "100%%") {
			t.Fatalf("systemd ExecStart must escape $->$$ and %%->%%%%:\n%s", svcUnit)
		}
		// systemd rejects newline in targetPath.
		if _, _, _, _, _, _, err := buildSystemdUnitsWith("/opt/helper.sh", "/usr/local/bin/patkp", src, "npm", "/tmp/bad\nExecStart=/bin/evil"); err == nil {
			t.Fatalf("buildSystemdUnitsWith must reject newline in targetPath")
		}
		// cron escapes % in targetPath AND handles literal \% inside single quotes safely.
		cronLine, _, _ := buildCronEntryWith("/opt/helper.sh", "/usr/local/bin/patkp", src, "npm", `/tmp/100%/a\%b`, "17 3 * * *")
		if strings.Contains(cronLine, "\n") {
			t.Fatalf("cronLine must never contain newline:\n%s", cronLine)
		}
		if !strings.Contains(cronLine, `100\%`) || !strings.Contains(cronLine, `a\''\%b`) {
			t.Fatalf("cronLine did not escape %% and \\%% safely:\n%s", cronLine)
		}
	})

	// 5. detectScheduleKind maps PATKP_SCHEDULE_KIND=systemd -> "cron".
	t.Run("detect_schedule_kind_maps_systemd", func(t *testing.T) {
		t.Setenv("PATKP_SCHEDULE_KIND", "systemd")
		if got := detectScheduleKind(true); got != "cron" {
			t.Fatalf("detectScheduleKind(true) with PATKP_SCHEDULE_KIND=systemd = %q, want cron", got)
		}
		if got := detectScheduleKind(false); got != "cron" {
			t.Fatalf("detectScheduleKind(false) with PATKP_SCHEDULE_KIND=systemd = %q, want cron", got)
		}
	})

	// 6. uninstallSystemdTimer preserves unit files and returns error on non-not-found systemctl failure.
	t.Run("uninstall_systemd_timer_preserves_units_on_systemctl_failure", func(t *testing.T) {
		unitDir := t.TempDir()
		src := localSource{name: "keep-on-err"}
		unitBase := systemdUnitBase(src.name)
		timerPath := filepath.Join(unitDir, unitBase+".timer")
		svcPath := filepath.Join(unitDir, unitBase+".service")
		if err := os.WriteFile(timerPath, []byte("[Timer]\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(svcPath, []byte("[Service]\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		ui := &termUI{
			goos:           "linux",
			systemdUserDir: unitDir,
			runSystemctl: func(_ context.Context, _ ...string) ([]byte, error) {
				return []byte("Failed to connect to bus: No medium found"), errors.New("exit status 1")
			},
		}
		removed, err := ui.uninstallSystemdTimer(context.Background(), src)
		if err == nil || removed {
			t.Fatalf("expected uninstallSystemdTimer error when systemctl disable fails, got removed=%v err=%v", removed, err)
		}
		if _, err := os.Stat(timerPath); err != nil {
			t.Fatalf("timer unit must be preserved on systemctl disable failure: %v", err)
		}
		if _, err := os.Stat(svcPath); err != nil {
			t.Fatalf("service unit must be preserved on systemctl disable failure: %v", err)
		}
	})
}

func TestScopeRefreshAndPendingSends(t *testing.T) {
	// Live scope refresh must refuse replacement on incomplete discovery
	// (non-Ready pods, empty imageIDs, or controller lookup errors in the selected
	// scope), while ignoring non-Ready pods strictly outside the selected scope.
	t.Run("scope_refresh_refuses_incomplete_discovery", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("shell fake kubectl script test runs on Unix")
		}
		const regHost = "scope-refresh.reg.test"
		cfgAMD64 := []byte(`{"os":"linux","architecture":"amd64"}`)
		cfgDigest := sha256Hex(cfgAMD64)
		layer, layerDigest := makeOCIGzipLayer(t, map[string]string{
			"etc/os-release":       "ID=alpine\nVERSION_ID=3.22.1\n",
			"lib/apk/db/installed": "P:musl\nV:1.2.5-r8\no:musl\n\n",
		})
		man, _ := json.Marshal(map[string]any{
			"schemaVersion": 2,
			"config":        map[string]any{"digest": cfgDigest, "size": len(cfgAMD64)},
			"layers":        []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": layerDigest, "size": len(layer)}},
		})
		manDigest := sha256Hex(man)
		regHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v2/org/api/manifests/" + manDigest:
				_, _ = w.Write(man)
			case "/v2/org/api/blobs/" + cfgDigest:
				_, _ = w.Write(cfgAMD64)
			case "/v2/org/api/blobs/" + layerDigest:
				_, _ = w.Write(layer)
			default:
				http.NotFound(w, r)
			}
		})
		origContainerOpts, origK8sOpts := containerOpts, k8sOpts
		t.Cleanup(func() { containerOpts, k8sOpts = origContainerOpts, origK8sOpts })
		containerOpts = container.Options{
			HTTPClient:      &http.Client{Transport: &testHostRouter{hosts: map[string]http.Handler{regHost: regHandler}}},
			DockerConfigDir: t.TempDir(),
		}

		podsFile := filepath.Join(t.TempDir(), "pods.json")
		rsFailFile := filepath.Join(t.TempDir(), "rs-fail")
		fakeKubectl := writeTestKubectl(t, `
case "$*" in
  *"get pods"*) cat "`+podsFile+`" ;;
  *"get replicasets"*)
    if [ -f "`+rsFailFile+`" ]; then echo "rs forbidden" >&2; exit 1; fi
    printf '{"items":[{"metadata":{"name":"api-rs","namespace":"app","uid":"rs-1","ownerReferences":[{"kind":"Deployment","name":"api","uid":"dep-1","controller":true}]}}]}'
    ;;
  *"get node n1"*) printf '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}' ;;
  *) printf '{"items":[]}' ;;
esac
`)
		k8sOpts = k8s.Options{KubectlBin: fakeKubectl}

		srcDir := t.TempDir()
		cfgPath := filepath.Join(srcDir, "source.json")
		invPath := filepath.Join(srcDir, "inventory.json")
		sentinel := []byte(`{"sentinel":"keep-me"}`)
		if err := os.WriteFile(invPath, sentinel, 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := Config{Input: invPath, Consent: filepath.Join(srcDir, "consent.json")}
		spec := k8sScopeSpec{Context: "prod", Namespaces: []string{"app", "jobs"}}

		healthyPod := `{"metadata":{"name":"api-1","namespace":"app","ownerReferences":[{"kind":"ReplicaSet","name":"api-rs","uid":"rs-1","controller":true}]},"spec":{"nodeName":"n1"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"name":"api","ready":true,"imageID":"` + regHost + `/org/api@` + manDigest + `"}]}}`

		// Case A: Non-Ready pod inside selected namespace "jobs" -> fail closed.
		nonReadyPod := `{"metadata":{"name":"worker-1","namespace":"jobs"},"spec":{"nodeName":"n1"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"False"}],"containerStatuses":[{"name":"worker","ready":false,"imageID":"` + regHost + `/org/api@` + manDigest + `"}]}}`
		_ = os.WriteFile(podsFile, []byte(`{"items":[`+healthyPod+`,`+nonReadyPod+`]}`), 0o600)
		if err := refreshK8sScopeInventoryWithCache(context.Background(), cfgPath, cfg, spec, nil); err == nil {
			t.Fatalf("non-Ready pod in selected scope must fail closed")
		}
		if got, _ := os.ReadFile(invPath); !bytes.Equal(got, sentinel) {
			t.Fatalf("inventory overwritten after non-Ready pod failure")
		}

		// Case B: Empty imageID pod inside selected namespace "jobs" -> fail closed.
		emptyImgPod := `{"metadata":{"name":"worker-2","namespace":"jobs"},"spec":{"nodeName":"n1"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"name":"worker","ready":true,"imageID":""}]}}`
		_ = os.WriteFile(podsFile, []byte(`{"items":[`+healthyPod+`,`+emptyImgPod+`]}`), 0o600)
		if err := refreshK8sScopeInventoryWithCache(context.Background(), cfgPath, cfg, spec, nil); err == nil {
			t.Fatalf("empty imageID pod in selected scope must fail closed")
		}
		if got, _ := os.ReadFile(invPath); !bytes.Equal(got, sentinel) {
			t.Fatalf("inventory overwritten after empty imageID failure")
		}

		// Case C: Controller lookup failure (ReplicaSet lookup denied) -> fail closed.
		_ = os.WriteFile(podsFile, []byte(`{"items":[`+healthyPod+`]}`), 0o600)
		_ = os.WriteFile(rsFailFile, []byte("1"), 0o600)
		if err := refreshK8sScopeInventoryWithCache(context.Background(), cfgPath, cfg, spec, nil); err == nil {
			t.Fatalf("controller lookup failure in selected scope must fail closed")
		}
		if got, _ := os.ReadFile(invPath); !bytes.Equal(got, sentinel) {
			t.Fatalf("inventory overwritten after controller lookup failure")
		}
		_ = os.Remove(rsFailFile)

		// Case D: Non-Ready pod strictly OUTSIDE selected scope ("other-ns") must NOT block refresh.
		unrelatedNonReady := `{"metadata":{"name":"crash-1","namespace":"other-ns"},"spec":{"nodeName":"n1"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"False"}],"containerStatuses":[{"name":"c","ready":false,"imageID":""}]}}`
		_ = os.WriteFile(podsFile, []byte(`{"items":[`+healthyPod+`,`+unrelatedNonReady+`]}`), 0o600)
		if err := refreshK8sScopeInventoryWithCache(context.Background(), cfgPath, cfg, spec, nil); err != nil {
			t.Fatalf("unrelated namespace non-Ready pod must not block scoped refresh: %v", err)
		}
	})

	// Large combined explicit target selections (>16 KiB meta.json) round-trip intact.
	t.Run("large_explicit_targets_survive_meta_reload", func(t *testing.T) {
		dir := t.TempDir()
		src := &localSource{
			folder: dir,
			name:   "big-k8s",
			meta:   sourceMeta{ProjectID: "proj-1", ProjectName: "Demo Store", SourceName: "big-k8s"},
		}
		targets := make([]discoveredTarget, 0, 120)
		for i := 0; i < 120; i++ {
			spec := encodeK8sTargetSpec(k8sTargetSpec{
				Context:   "example-cluster-cluster",
				Namespace: fmt.Sprintf("lab-ns-%02d", i%15),
				Workload:  fmt.Sprintf("deployment/service-component-%03d", i),
				Container: fmt.Sprintf("container-%03d", i),
				Platform:  "linux/amd64",
			})
			targets = append(targets, discoveredTarget{Stack: "k8s-workload", Path: spec, RelDir: ".", Scannable: true})
		}
		if err := persistScanSourceMeta(src, targets[0], targets); err != nil {
			t.Fatalf("persistScanSourceMeta(120 targets) failed: %v", err)
		}
		info, err := os.Stat(filepath.Join(dir, "meta.json"))
		if err != nil || info.Size() <= 16<<10 {
			t.Fatalf("expected meta.json > 16 KiB to exercise raised bound, got size=%d err=%v", info.Size(), err)
		}
		reloaded := loadSourceMeta(dir)
		if len(reloaded.LastTargets) != 120 || reloaded.SourceName != "big-k8s" {
			t.Fatalf("expected 120 targets after reload, got %d (name=%q)", len(reloaded.LastTargets), reloaded.SourceName)
		}
		// Reject payloads exceeding maxSourceMetaBytes cleanly.
		oversized := sourceMeta{SourceName: strings.Repeat("a", maxSourceMetaBytes+100)}
		if err := saveSourceMetaErr(dir, oversized); err == nil {
			t.Fatalf("expected saveSourceMetaErr to reject metadata exceeding %d bytes", maxSourceMetaBytes)
		}
	})

	// Unconfirmed interactive combined review must never overwrite cfg.Input
	// while a scheduled run holds the source spool lock.
	t.Run("interactive_combined_respects_spool_lock_until_confirm", func(t *testing.T) {
		dir := t.TempDir()
		repoA := filepath.Join(t.TempDir(), "repo-a")
		repoB := filepath.Join(t.TempDir(), "repo-b")
		if err := os.MkdirAll(repoA, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(repoB, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repoA, "Cargo.lock"), []byte("version = 3\n[[package]]\nname = \"serde\"\nversion = \"1.0.210\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repoB, "Cargo.lock"), []byte("version = 3\n[[package]]\nname = \"tokio\"\nversion = \"1.40.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		invPath := filepath.Join(dir, "inventory.json")
		scheduledSentinel := []byte(`{"omitted_count":0,"components":[{"ecosystem":"cargo","name":"scheduled-only","version":"1.0.0"}]}`)
		if err := os.WriteFile(invPath, scheduledSentinel, 0o600); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(dir, "source.json")
		cfgRaw, _ := json.Marshal(Config{
			Source:  "66666666-6666-4666-8666-666666666666",
			URL:     "https://127.0.0.1:1",
			Token:   "token",
			CA:      "inbound-ca.pem",
			Input:   "inventory.json",
			Consent: "consent.json",
			Spool:   "spool",
		})
		if err := os.WriteFile(cfgPath, cfgRaw, 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := loadConfig(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		// Hold the exclusive source spool lock (simulating an in-flight scheduled --rescan).
		sp, err := openSpool(cfg.Spool)
		if err != nil {
			t.Fatal(err)
		}
		defer sp.close()

		src := &localSource{folder: dir, name: "locked-src", cfgPath: cfgPath, cfg: cfg}
		targets := []discoveredTarget{
			{Stack: "cargo", Path: repoA, RelDir: "repo-a", Scannable: true},
			{Stack: "cargo", Path: repoB, RelDir: "repo-b", Scannable: true},
		}
		var out bytes.Buffer
		// Cancel at the "Ready to send?" menu ('q').
		ui := &termUI{
			in:    &seqReader{chunks: [][]byte{[]byte("q")}},
			out:   &out,
			width: 100,
		}
		sent, err := ui.scanTargetsReviewSend(context.Background(), src, targets)
		if sent || (err != nil && !errors.Is(err, errAbort)) {
			t.Fatalf("expected clean cancel while spool locked, got sent=%v err=%v\n%s", sent, err, out.String())
		}
		after, err := os.ReadFile(invPath)
		if err != nil || !bytes.Equal(after, scheduledSentinel) {
			t.Fatalf("unconfirmed interactive combined review overwrote scheduled inventory.json!\ngot: %s", string(after))
		}
	})

	// Partial discovery blocks live-scope promotion
	// in grant-limit fallback; label menus disclose project metadata accurately;
	// mismatched initial pairing and mid-batch re-auth are blocked.
	t.Run("grant_fallback_labels_and_project_binding", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("shell fake kubectl script test runs on Unix")
		}
		const regHost = "grant-fallback.reg.test"
		cfgAMD64 := []byte(`{"os":"linux","architecture":"amd64"}`)
		cfgDigest := sha256Hex(cfgAMD64)
		layer, layerDigest := makeOCIGzipLayer(t, map[string]string{
			"etc/os-release":       "ID=alpine\nVERSION_ID=3.22.1\n",
			"lib/apk/db/installed": "P:musl\nV:1.2.5-r8\no:musl\n\n",
		})
		man, _ := json.Marshal(map[string]any{
			"schemaVersion": 2,
			"config":        map[string]any{"digest": cfgDigest, "size": len(cfgAMD64)},
			"layers":        []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": layerDigest, "size": len(layer)}},
		})
		manDigest := sha256Hex(man)
		regHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v2/org/app/manifests/" + manDigest:
				_, _ = w.Write(man)
			case "/v2/org/app/blobs/" + cfgDigest:
				_, _ = w.Write(cfgAMD64)
			case "/v2/org/app/blobs/" + layerDigest:
				_, _ = w.Write(layer)
			default:
				http.NotFound(w, r)
			}
		})
		origContainerOpts, origK8sOpts := containerOpts, k8sOpts
		t.Cleanup(func() { containerOpts, k8sOpts = origContainerOpts, origK8sOpts })
		containerOpts = container.Options{
			HTTPClient:      &http.Client{Transport: &testHostRouter{hosts: map[string]http.Handler{regHost: regHandler}}},
			DockerConfigDir: t.TempDir(),
		}

		// ns1 returns 2 targets, ns2 fails RBAC -> partialDiscovery = true.
		fakeKubectl := writeTestKubectl(t, `
case "$*" in
  *"config get-contexts"*) printf "prod\n" ;;
  *"config current-context"*) printf "prod\n" ;;
  *"get namespaces"*) printf '{"items":[{"metadata":{"name":"ns1"}},{"metadata":{"name":"ns2"}}]}' ;;
  *"get pods -A"*) echo "cluster pods forbidden" >&2; exit 1 ;;
  *"get pods -n ns1"*)
    printf '{"items":[{"metadata":{"name":"a-1","namespace":"ns1"},"spec":{"nodeName":"n1"},"status":{"phase":"Running","containerStatuses":[{"name":"a","ready":true,"imageID":"`+regHost+`/org/app@`+manDigest+`"}]}},{"metadata":{"name":"b-1","namespace":"ns1"},"spec":{"nodeName":"n1"},"status":{"phase":"Running","containerStatuses":[{"name":"b","ready":true,"imageID":"`+regHost+`/org/app@`+manDigest+`"}]}}]}'
    ;;
  *"get pods -n ns2"*) echo "ns2 forbidden" >&2; exit 1 ;;
  *"get node n1"*) printf '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}' ;;
  *) printf '{"items":[]}' ;;
esac
`)
		k8sOpts = k8s.Options{KubectlBin: fakeKubectl}

		// Subtest A: grant has Remaining=1 < 2 targets -> choose "Combine all 2 targets into this source instead".
		pkDir := t.TempDir()
		_ = saveCLIConfig(pkDir, cliConfig{ConsoleURL: "https://console.test"})
		_ = saveCLIGrant(pkDir, cliGrantRecord{
			ConsoleURL:  "https://console.test",
			ProjectID:   "proj-lab",
			ProjectName: "Demo Store",
			CLIToken:    "tok-lab",
			Remaining:   1,
		})
		src := &localSource{
			folder: filepath.Join(pkDir, "existing"),
			name:   "existing",
			meta:   sourceMeta{ProjectID: "proj-lab", ProjectName: "Demo Store", SourceName: "old"},
		}
		var out bytes.Buffer
		ui := &termUI{
			in: &seqReader{chunks: [][]byte{
				[]byte("\r"),     // context: prod
				[]byte("\r"),     // namespaces: ns1 + ns2
				[]byte("\r"),     // targets: both a + b
				[]byte("\x1b[B"), // organize: separate
				[]byte("\r"),
				[]byte("\x1b[B"), // grant limit: combine instead
				[]byte("\r"),
			}},
			out:          &out,
			width:        120,
			patchkeepDir: pkDir,
		}
		gotTargets, _, multiSent, ok, err := ui.runK8sFromSourceFlow(context.Background(), src)
		if err != nil || !ok || multiSent {
			t.Fatalf("grant-limit combine failed: ok=%v multi=%v err=%v\n%s", ok, multiSent, err, out.String())
		}
		if len(gotTargets) != 2 || gotTargets[0].Stack != "k8s-workload" {
			t.Fatalf("partial discovery must NOT promote to k8s-scope via grant-limit fallback, got %+v", gotTargets)
		}

		// Subtest B: no saved grant;
		// connectFn returns a grant for proj-OTHER -> must stop and NOT provision.
		pkDir2 := t.TempDir()
		_ = saveCLIConfig(pkDir2, cliConfig{ConsoleURL: "https://console.test"})
		out.Reset()
		uiMismatch := &termUI{
			in: &seqReader{chunks: [][]byte{
				[]byte("\r"),     // context
				[]byte("\r"),     // namespaces
				[]byte("\r"),     // targets
				[]byte("\x1b[B"), // organize: separate
				[]byte("\r"),
				[]byte("\r"), // connect on patkp.com now
				[]byte("q"),  // exit after mismatch warning returns to target menu
			}},
			out:          &out,
			width:        120,
			patchkeepDir: pkDir2,
			connectFn: func(context.Context) (*localSource, *cliGrantRecord, error) {
				return nil, &cliGrantRecord{
					ConsoleURL:  "https://console.test",
					ProjectID:   "proj-other",
					ProjectName: "Wrong Project",
					CLIToken:    "tok-wrong",
					Remaining:   16,
				}, nil
			},
		}
		_, _, multiSent, ok, _ = uiMismatch.runK8sFromSourceFlow(context.Background(), src)
		if multiSent || ok {
			t.Fatalf("mismatched pairing must not provision or succeed: multi=%v ok=%v", multiSent, ok)
		}
		if !strings.Contains(out.String(), "does not match") {
			t.Fatalf("expected mismatch warning, got:\n%s", out.String())
		}

		// Subtest C:
		var postCalls atomic.Int32
		consoleSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			postCalls.Add(1)
			http.Error(w, "expired", http.StatusUnauthorized)
		}))
		defer consoleSrv.Close()
		pkDir3 := t.TempDir()
		caPath := filepath.Join(pkDir3, "console-ca.pem")
		_ = os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: consoleSrv.Certificate().Raw}), 0o600)
		_ = saveCLIConfig(pkDir3, cliConfig{ConsoleURL: consoleSrv.URL, ConsoleCA: caPath})
		origGrant := cliGrantRecord{
			ConsoleURL:  consoleSrv.URL,
			ProjectID:   "proj-lab",
			ProjectName: "Demo Store",
			CLIToken:    "expired-tok",
			Remaining:   5,
		}
		out.Reset()
		uiReauth := &termUI{
			out:          &out,
			width:        100,
			patchkeepDir: pkDir3,
			connectFn: func(context.Context) (*localSource, *cliGrantRecord, error) {
				return nil, &cliGrantRecord{
					ConsoleURL:  consoleSrv.URL,
					ProjectID:   "proj-evil",
					ProjectName: "Other Project",
					CLIToken:    "new-tok",
					Remaining:   10,
				}, nil
			},
		}
		if _, err := uiReauth.provisionCLISource(context.Background(), &origGrant, "svc-1", "os"); err == nil || !strings.Contains(err.Error(), "does not match") {
			t.Fatalf("expected mid-batch reauth project mismatch error, got: %v", err)
		}
		if origGrant.ProjectID != "proj-lab" {
			t.Fatalf("mismatched reauth must not overwrite grant: %+v", origGrant)
		}
		if postCalls.Load() != 1 {
			t.Fatalf("must not retry POST /v1/cli/sources against mismatched project, calls=%d", postCalls.Load())
		}

		// Subtest D: verify honest project-metadata disclosure.
		out.Reset()
		uiLabel := &termUI{
			in: &seqReader{chunks: [][]byte{
				[]byte("\r"), // context
				[]byte("\r"), // namespaces
				[]byte("\r"), // targets
				[]byte("\r"), // organize: separate (in runK8sInteractiveFlow, slot 1 is separate)
				[]byte("q"),  // abort at label menu after rendering
			}},
			out:          &out,
			width:        120,
			patchkeepDir: pkDir,
		}
		grant16 := cliGrantRecord{ConsoleURL: "https://console.test", ProjectID: "proj-lab", ProjectName: "Demo Store", Remaining: 16}
		_, _ = uiLabel.runK8sInteractiveFlow(context.Background(), &grant16)
		labelOut := out.String()
		if strings.Contains(labelOut, "sealed in encrypted map") || strings.Contains(labelOut, "encrypted project map") {
			t.Fatalf("label menu must not promise encrypted-only source name storage:\n%s", labelOut)
		}
		if !strings.Contains(labelOut, "stored as project source name") || !strings.Contains(labelOut, "keeps namespace and workload names off PatchKeep") {
			t.Fatalf("label menu missing honest project-metadata copy:\n%s", labelOut)
		}
	})

	// Interactive executeConfirmedSend drains st.Pending first, then sends
	// the newly confirmed inventory, and only persists metadata if the new send succeeds.
	t.Run("interactive_pending_drain_before_new_send_and_meta", func(t *testing.T) {
		tok := strings.Repeat("I", 43)
		in := newInbound(t, tok)
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "token"), []byte(tok+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		caBytes, _ := os.ReadFile(in.ca)
		if err := os.WriteFile(filepath.Join(dir, "inbound-ca.pem"), caBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		oldDoc := `{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"properties":[{"name":"patchkeep:source:kind","value":"k8s-scope"}]},"components":[{"type":"library","name":"musl","version":"1.2.5-r8","purl":"pkg:apk/alpine/musl@1.2.5-r8?distro=3.22&upstream=musl","properties":[{"name":"patchkeep:apk:origin","value":"image-inferred"}]}]}`
		newDoc := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"properties":[{"name":"patchkeep:source:kind","value":"k8s-scope"}]},"components":[{"type":"library","name":"zlib","version":"1.3.1-r2","purl":"pkg:apk/alpine/zlib@1.3.1-r2?distro=3.22&upstream=zlib","properties":[{"name":"patchkeep:apk:origin","value":"image-inferred"}]}]}`)
		invPath := filepath.Join(dir, "inventory.json")
		if err := os.WriteFile(invPath, []byte(oldDoc), 0o600); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(dir, "source.json")
		cfgRaw, _ := json.Marshal(Config{
			Source:  "77777777-7777-4777-8777-777777777777",
			URL:     in.srv.URL,
			Token:   "token",
			CA:      "inbound-ca.pem",
			Input:   "inventory.json",
			Consent: "consent.json",
			Spool:   "spool",
		})
		if err := os.WriteFile(cfgPath, cfgRaw, 0o600); err != nil {
			t.Fatal(err)
		}
		saveSourceMeta(dir, sourceMeta{SourceName: "s", LastStack: "k8s-scope", LastRepo: "old-scope"})

		// Seed st.Pending with oldDoc (musl).
		cfg, err := loadConfig(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		sp, err := openSpool(cfg.Spool)
		if err != nil {
			t.Fatal(err)
		}
		pOld, err := read(cfg, Rules{})
		if err != nil {
			sp.close()
			t.Fatal(err)
		}
		pOld.WorkloadClass = "k8s"
		bodies, err := encode(pOld, "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", 50, now().UTC(), 0)
		if err != nil {
			sp.close()
			t.Fatal(err)
		}
		digests, err := sp.write(bodies)
		if err != nil {
			sp.close()
			t.Fatal(err)
		}
		st, _ := sp.state()
		st.Source = cfg.Source
		st.Epoch = 1
		st.Next = 51
		st.LiveTargetKind = "k8s-scope"
		st.Pending = &Pending{Run: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", Sequence: 50, Epoch: 1, Digests: digests, Rows: rowsDigest(pOld)}
		_ = sp.save(st)
		sp.close()

		// Now executeConfirmedSend with a combined stagedBytes containing newDoc (zlib).
		newScope := encodeK8sScopeSpec(k8sScopeSpec{Context: "prod", Namespaces: []string{"new-ns"}})
		primary := discoveredTarget{Stack: "k8s-scope", Path: newScope, RelDir: ".", Scannable: true}
		src := &localSource{folder: dir, name: "s", cfgPath: cfgPath, cfg: cfg, meta: loadSourceMeta(dir)}
		var out bytes.Buffer
		ui := &termUI{out: &out, width: 100}
		if err := ui.executeConfirmedSend(context.Background(), src, cfg, Consent{}, []discoveredTarget{primary}, "", primary, true, false, true, sha256.Sum256(newDoc), newDoc); err != nil {
			t.Fatalf("executeConfirmedSend failed: %v\n%s", err, out.String())
		}
		in.mu.Lock()
		if len(in.seen) != 2 {
			in.mu.Unlock()
			t.Fatalf("expected 2 commits (old pending musl + new reviewed zlib), got %d", len(in.seen))
		}
		firstBody, secondBody := string(in.seen[0].body), string(in.seen[1].body)
		in.mu.Unlock()
		if !strings.Contains(firstBody, `"musl"`) || !strings.Contains(secondBody, `"zlib"`) {
			t.Fatalf("expected musl then zlib, got:\n1: %s\n2: %s", firstBody, secondBody)
		}
		if reloaded := loadSourceMeta(dir); reloaded.LastRepo != newScope {
			t.Fatalf("expected new scope persisted after new send succeeded, got %q", reloaded.LastRepo)
		}

		// Subcase B: Pending drain succeeds (commit #3), then new send fails (503) ->
		// executeConfirmedSend must return error and NOT overwrite meta.json with failedScope.
		sp2, err := openSpool(cfg.Spool)
		if err != nil {
			t.Fatal(err)
		}
		bodies2, _ := encode(pOld, "cccccccc-cccc-4ccc-8ccc-cccccccccccc", 200, now().UTC(), 0)
		digests2, _ := sp2.write(bodies2)
		st2, _ := sp2.state()
		st2.Pending = &Pending{Run: "cccccccc-cccc-4ccc-8ccc-cccccccccccc", Sequence: 200, Epoch: st2.Epoch, Digests: digests2, Rows: rowsDigest(pOld)}
		_ = sp2.save(st2)
		sp2.close()

		var reqCount atomic.Int32
		in.set(func(w http.ResponseWriter, _ *http.Request, _ body) bool {
			if reqCount.Add(1) >= 2 {
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
				return true
			}
			return false
		}, nil)
		failedScope := encodeK8sScopeSpec(k8sScopeSpec{Context: "prod", Namespaces: []string{"failed-ns"}})
		failedPrimary := discoveredTarget{Stack: "k8s-scope", Path: failedScope, RelDir: ".", Scannable: true}
		if err := ui.executeConfirmedSend(context.Background(), src, cfg, Consent{}, []discoveredTarget{failedPrimary}, "", failedPrimary, true, false, true, sha256.Sum256(newDoc), newDoc); err == nil {
			t.Fatalf("expected error when new send returns 503 after pending drain")
		}
		if reloaded := loadSourceMeta(dir); reloaded.LastRepo != newScope {
			t.Fatalf("failed new send must NOT overwrite meta.json; got %q want %q", reloaded.LastRepo, newScope)
		}
	})

	// Aggregate MaxRunRows validation runs BEFORE replacing cfg.Input.
	t.Run("aggregate_row_limit_preserves_previous_inventory", func(t *testing.T) {
		dir := t.TempDir()
		makeSBOM := func(path, prefix string, n int) {
			t.Helper()
			var b strings.Builder
			b.WriteString(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[`)
			for i := 0; i < n; i++ {
				if i > 0 {
					b.WriteByte(',')
				}
				fmt.Fprintf(&b, `{"type":"library","name":"%s-%d","version":"1.0.0","purl":"pkg:npm/%s-%d@1.0.0"}`, prefix, i, prefix, i)
			}
			b.WriteString(`]}`)
			if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		sbom1 := filepath.Join(t.TempDir(), "s1.json")
		sbom2 := filepath.Join(t.TempDir(), "s2.json")
		makeSBOM(sbom1, "pkg-a", 33000)
		makeSBOM(sbom2, "pkg-b", 33000)

		invPath := filepath.Join(dir, "inventory.json")
		prevBytes := []byte(`{"omitted_count":0,"components":[{"ecosystem":"npm","name":"lodash","version":"4.17.21"}]}`)
		if err := os.WriteFile(invPath, prevBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(dir, "source.json")
		cfgRaw, _ := json.Marshal(Config{
			Source:  "88888888-8888-4888-8888-888888888888",
			URL:     "https://127.0.0.1:1",
			Token:   "token",
			CA:      "inbound-ca.pem",
			Input:   "inventory.json",
			Consent: "consent.json",
			Spool:   "spool",
		})
		if err := os.WriteFile(cfgPath, cfgRaw, 0o600); err != nil {
			t.Fatal(err)
		}
		saveSourceMeta(dir, sourceMeta{
			LastStack: "sbom",
			LastRepo:  sbom1,
			LastTargets: []savedTarget{
				{Stack: "sbom", Path: sbom1},
				{Stack: "sbom", Path: sbom2},
			},
		})
		cfg, err := loadConfig(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := refreshSavedTargets(context.Background(), cfgPath, cfg, Consent{}); !errors.Is(err, ErrTooMany) {
			t.Fatalf("expected ErrTooMany on 66,000 combined rows, got: %v", err)
		}
		if got, _ := os.ReadFile(invPath); !bytes.Equal(got, prevBytes) {
			t.Fatalf("oversized aggregate must leave previous inventory.json byte-identical")
		}
	})

	// Switching an existing go-binary source (external cfg.Input) to
	// combined repository manifests must succeed and leave the external binary untouched.
	t.Run("go_binary_source_switches_to_combined_repo_manifests", func(t *testing.T) {
		tok := strings.Repeat("G", 43)
		in := newInbound(t, tok)
		dir := t.TempDir()
		extBin := filepath.Join(t.TempDir(), "my-service-bin")
		binPayload := []byte("ELF-pretend-binary-keep-untouched")
		if err := os.WriteFile(extBin, binPayload, 0o755); err != nil {
			t.Fatal(err)
		}
		repoA := filepath.Join(t.TempDir(), "repo-a")
		repoB := filepath.Join(t.TempDir(), "repo-b")
		_ = os.MkdirAll(repoA, 0o755)
		_ = os.MkdirAll(repoB, 0o755)
		_ = os.WriteFile(filepath.Join(repoA, "Cargo.lock"), []byte("version = 3\n[[package]]\nname = \"serde\"\nversion = \"1.0.210\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"), 0o644)
		_ = os.WriteFile(filepath.Join(repoB, "Cargo.lock"), []byte("version = 3\n[[package]]\nname = \"tokio\"\nversion = \"1.40.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"), 0o644)

		_ = os.WriteFile(filepath.Join(dir, "token"), []byte(tok+"\n"), 0o600)
		caBytes, _ := os.ReadFile(in.ca)
		_ = os.WriteFile(filepath.Join(dir, "inbound-ca.pem"), caBytes, 0o600)
		cfgPath := filepath.Join(dir, "source.json")
		cfgRaw, _ := json.Marshal(Config{
			Source:  "99999999-9999-4999-8999-999999999999",
			URL:     in.srv.URL,
			Token:   "token",
			CA:      "inbound-ca.pem",
			Input:   extBin,
			Format:  "go-binary",
			Consent: "consent.json",
			Spool:   "spool",
		})
		_ = os.WriteFile(cfgPath, cfgRaw, 0o600)
		cfg, err := loadConfig(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		src := &localSource{folder: dir, name: "gobin-src", cfgPath: cfgPath, cfg: cfg}
		targets := []discoveredTarget{
			{Stack: "cargo", Path: repoA, RelDir: "repo-a", Scannable: true},
			{Stack: "cargo", Path: repoB, RelDir: "repo-b", Scannable: true},
		}
		var out bytes.Buffer
		ui := &termUI{
			in:    &seqReader{chunks: [][]byte{[]byte("\r")}}, // confirm Send
			out:   &out,
			width: 100,
		}
		sent, err := ui.scanTargetsReviewSend(context.Background(), src, targets)
		if err != nil || !sent {
			t.Fatalf("switching go-binary to combined manifests failed: sent=%v err=%v\n%s", sent, err, out.String())
		}
		if gotBin, _ := os.ReadFile(extBin); !bytes.Equal(gotBin, binPayload) {
			t.Fatalf("external Go binary must remain untouched!")
		}
		reloadedCfg, err := loadConfig(cfgPath)
		if err != nil || reloadedCfg.Format == "go-binary" || filepath.Base(reloadedCfg.Input) != "inventory.json" {
			t.Fatalf("expected source.json transitioned to inventory.json, got %+v err=%v", reloadedCfg, err)
		}
	})
}

func TestScopeReuseAndRescanFailures(t *testing.T) {
	// Imported sources without ProjectID must NEVER auto-reuse a
	// cached grant by display name across two distinct projects sharing a name,
	// and must require explicit destination confirmation after fresh pairing.
	t.Run("imported_source_same_display_name_no_auto_reuse", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("shell fake kubectl script test runs on Unix")
		}
		pkDir := t.TempDir()
		_ = saveCLIConfig(pkDir, cliConfig{ConsoleURL: "https://console.test"})
		// Cached grant belongs to proj-B, which shares display name "Demo Store" with imported proj-A source.
		_ = saveCLIGrant(pkDir, cliGrantRecord{
			ConsoleURL:  "https://console.test",
			ProjectID:   "proj-B",
			ProjectName: "Demo Store",
			CLIToken:    "tok-proj-B",
			Remaining:   16,
		})
		if g, ok := findGrantForProject(pkDir, ""); ok || g != nil {
			t.Fatalf("imported source with empty ProjectID must never auto-reuse cached grant, got %+v", g)
		}

		origK8sOpts := k8sOpts
		t.Cleanup(func() { k8sOpts = origK8sOpts })
		k8sOpts = k8s.Options{KubectlBin: writeTestKubectl(t, `
case "$*" in
  *"config get-contexts"*) printf "prod\n" ;;
  *"config current-context"*) printf "prod\n" ;;
  *"get namespaces"*) printf '{"items":[{"metadata":{"name":"app"}}]}' ;;
  *"get pods"*)
    printf '{"items":[{"metadata":{"name":"a-1","namespace":"app"},"spec":{"nodeName":"n1"},"status":{"phase":"Running","containerStatuses":[{"name":"a","ready":true,"imageID":"reg.test/a@sha256:`+strings.Repeat("1", 64)+`"}]}},{"metadata":{"name":"b-1","namespace":"app"},"spec":{"nodeName":"n1"},"status":{"phase":"Running","containerStatuses":[{"name":"b","ready":true,"imageID":"reg.test/b@sha256:`+strings.Repeat("2", 64)+`"}]}}]}'
    ;;
  *"get node n1"*) printf '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}' ;;
  *) printf '{"items":[]}' ;;
esac
`)}

		importedSrc := &localSource{
			folder: filepath.Join(pkDir, "imported-src"),
			name:   "imported-src",
			meta:   sourceMeta{ProjectID: "", ProjectName: "Demo Store", SourceName: "web"},
		}
		var connectCalled atomic.Bool
		var out bytes.Buffer
		ui := &termUI{
			in: &seqReader{chunks: [][]byte{
				[]byte("\r"),     // context: prod
				[]byte("\r"),     // namespaces: app
				[]byte("\r"),     // targets: a + b
				[]byte("\x1b[B"), // organize: separate
				[]byte("\r"),
				[]byte("\r"),     // connect on patkp.com now (proves cached proj-B was NOT reused)
				[]byte("\x1b[B"), // destination confirmation menu: Back (abort before provisioning)
				[]byte("\r"),
				[]byte("q"), // exit
			}},
			out:          &out,
			width:        120,
			patchkeepDir: pkDir,
			connectFn: func(context.Context) (*localSource, *cliGrantRecord, error) {
				connectCalled.Store(true)
				return nil, &cliGrantRecord{
					ConsoleURL:  "https://console.test",
					ProjectID:   "proj-A",
					ProjectName: "Demo Store",
					CLIToken:    "tok-proj-A",
					Remaining:   16,
				}, nil
			},
		}
		_, _, multiSent, ok, _ := ui.runK8sFromSourceFlow(context.Background(), importedSrc)
		if !connectCalled.Load() {
			t.Fatalf("expected fresh connectFlow instead of silently reusing same-name cached grant proj-B\n%s", out.String())
		}
		if multiSent || ok {
			t.Fatalf("declining destination confirmation must not provision: multi=%v ok=%v", multiSent, ok)
		}
		if !strings.Contains(out.String(), "Confirm destination project for separate sources") {
			t.Fatalf("expected explicit destination confirmation prompt for imported source without ProjectID, got:\n%s", out.String())
		}
	})

	// Promoted k8s-scope scans must validate MaxRunRows BEFORE
	// replacing cfg.Input and keep cfg.Input untouched if cancelled in review.
	t.Run("promoted_k8s_scope_oversized_and_cancel_preserve_inventory", func(t *testing.T) {
		dir := t.TempDir()
		invPath := filepath.Join(dir, "inventory.json")
		sentinel := []byte(`{"omitted_count":0,"components":[{"ecosystem":"npm","name":"keep-existing","version":"1.0.0"}]}`)
		if err := os.WriteFile(invPath, sentinel, 0o600); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(dir, "source.json")
		cfgRaw, _ := json.Marshal(Config{
			Source:  "aaaaaaaa-aaaa-4aaa-8aaa-111111111111",
			URL:     "https://127.0.0.1:1",
			Token:   "token",
			CA:      "inbound-ca.pem",
			Input:   "inventory.json",
			Consent: "consent.json",
			Spool:   "spool",
		})
		if err := os.WriteFile(cfgPath, cfgRaw, 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := loadConfig(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		src := &localSource{folder: dir, name: "scope-src", cfgPath: cfgPath, cfg: cfg}
		scopePath := encodeK8sScopeSpec(k8sScopeSpec{Context: "prod", AllNamespaces: true})
		scopeTarget := []discoveredTarget{{Stack: "k8s-scope", Path: scopePath, RelDir: ".", Scannable: true}}

		// Subcase A: oversized promoted k8s-scope (66,000 rows > MaxRunRows).
		var big strings.Builder
		big.WriteString(`{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"properties":[{"name":"patchkeep:source:kind","value":"k8s-scope"}]},"components":[`)
		for i := 0; i < 66000; i++ {
			if i > 0 {
				big.WriteByte(',')
			}
			fmt.Fprintf(&big, `{"type":"library","name":"pkg-%d","version":"1.0.0-r0","purl":"pkg:apk/alpine/pkg-%d@1.0.0-r0?distro=3.22&upstream=pkg-%d","properties":[{"name":"patchkeep:apk:origin","value":"image-inferred"}]}`, i, i, i)
		}
		big.WriteString(`]}`)
		var out bytes.Buffer
		uiBig := &termUI{
			out:           &out,
			width:         100,
			preScannedOCI: map[string]*container.Result{scopePath: {CycloneDX: []byte(big.String())}},
		}
		if sent, serr := uiBig.scanTargetsReviewSend(context.Background(), src, scopeTarget); sent || !errors.Is(serr, ErrTooMany) {
			t.Fatalf("oversized promoted k8s-scope expected ErrTooMany, got sent=%v err=%v", sent, serr)
		}
		if got, _ := os.ReadFile(invPath); !bytes.Equal(got, sentinel) {
			t.Fatalf("oversized promoted k8s-scope overwrote existing inventory.json!")
		}

		// Subcase B: valid promoted k8s-scope cancelled in review ('q') must leave inventory.json untouched.
		smallCDX := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"properties":[{"name":"patchkeep:source:kind","value":"k8s-scope"}]},"components":[{"type":"library","name":"zlib","version":"1.3.1-r2","purl":"pkg:apk/alpine/zlib@1.3.1-r2?distro=3.22&upstream=zlib","properties":[{"name":"patchkeep:apk:origin","value":"image-inferred"}]}]}`)
		out.Reset()
		uiCancel := &termUI{
			in:            &seqReader{chunks: [][]byte{[]byte("q")}},
			out:           &out,
			width:         100,
			preScannedOCI: map[string]*container.Result{scopePath: {CycloneDX: smallCDX}},
		}
		if sent, serr := uiCancel.scanTargetsReviewSend(context.Background(), src, scopeTarget); sent || (serr != nil && !errors.Is(serr, errAbort)) {
			t.Fatalf("cancelling promoted k8s-scope review returned sent=%v err=%v", sent, serr)
		}
		if got, _ := os.ReadFile(invPath); !bytes.Equal(got, sentinel) {
			t.Fatalf("cancelling promoted k8s-scope review overwrote existing inventory.json!")
		}
	})

	// Partial node lookup failures concealing a split rollout must fail
	// closed with ErrNodePlatformUnavailable, while verified mixed-arch and
	// shared-digest node-denied fallbacks still succeed.
	t.Run("partial_node_lookup_concealed_rollout", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("shell fake kubectl script test runs on Unix")
		}
		const regHost = "partial-lookup.reg.test"
		makeSingleArchImg := func(arch, pkg string) ([]byte, string, []byte, string, []byte, string) {
			cfgB := []byte(fmt.Sprintf(`{"os":"linux","architecture":"%s"}`, arch))
			cfgD := sha256Hex(cfgB)
			lyr, lyrD := makeOCIGzipLayer(t, map[string]string{
				"etc/os-release":       "ID=alpine\nVERSION_ID=3.22.1\n",
				"lib/apk/db/installed": fmt.Sprintf("P:%s\nV:1.0.0-r0\no:%s\n\n", pkg, pkg),
			})
			man, _ := json.Marshal(map[string]any{
				"schemaVersion": 2,
				"config":        map[string]any{"digest": cfgD, "size": len(cfgB)},
				"layers":        []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": lyrD, "size": len(lyr)}},
			})
			return cfgB, cfgD, lyr, lyrD, man, sha256Hex(man)
		}
		cfgA, cfgAD, lyrA, lyrAD, manA, manAD := makeSingleArchImg("amd64", "musl")
		cfgB, cfgBD, lyrB, lyrBD, manB, manBD := makeSingleArchImg("arm64", "zlib")

		regHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v2/org/api/manifests/" + manAD:
				_, _ = w.Write(manA)
			case "/v2/org/api/blobs/" + cfgAD:
				_, _ = w.Write(cfgA)
			case "/v2/org/api/blobs/" + lyrAD:
				_, _ = w.Write(lyrA)
			case "/v2/org/api/manifests/" + manBD:
				_, _ = w.Write(manB)
			case "/v2/org/api/blobs/" + cfgBD:
				_, _ = w.Write(cfgB)
			case "/v2/org/api/blobs/" + lyrBD:
				_, _ = w.Write(lyrB)
			default:
				http.NotFound(w, r)
			}
		})
		origContainerOpts, origK8sOpts := containerOpts, k8sOpts
		t.Cleanup(func() { containerOpts, k8sOpts = origContainerOpts, origK8sOpts })
		containerOpts = container.Options{
			HTTPClient:      &http.Client{Transport: &testHostRouter{hosts: map[string]http.Handler{regHost: regHandler}}},
			DockerConfigDir: t.TempDir(),
		}

		modeFile := filepath.Join(t.TempDir(), "mode")
		podsFile := filepath.Join(t.TempDir(), "pods.json")
		fakeKubectl := writeTestKubectl(t, `
mode=$(cat "`+modeFile+`")
case "$*" in
  *"get pods"*) cat "`+podsFile+`" ;;
  *"get node n1"*)
    if [ "$mode" = "deny-all" ]; then echo "node denied" >&2; exit 1; fi
    printf '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}'
    ;;
  *"get node n2"*)
    if [ "$mode" = "partial-deny" ] || [ "$mode" = "deny-all" ]; then echo "node denied" >&2; exit 1; fi
    printf '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"arm64"}}}'
    ;;
  *) printf '{"items":[]}' ;;
esac
`)
		k8sOpts = k8s.Options{KubectlBin: fakeKubectl}

		srcDir := t.TempDir()
		cfgPath := filepath.Join(srcDir, "source.json")
		invPath := filepath.Join(srcDir, "inventory.json")
		sentinel := []byte(`{"sentinel":"partial-lookup"}`)
		_ = os.WriteFile(invPath, sentinel, 0o600)
		cfg := Config{Input: invPath, Consent: filepath.Join(srcDir, "consent.json")}
		spec := k8sScopeSpec{Context: "prod", Namespaces: []string{"app"}}

		// Subcase A: Partial node failure (n1=amd64 digest A, n2=denied digest B) on SAME workload/container -> FAIL CLOSED.
		_ = os.WriteFile(modeFile, []byte("partial-deny"), 0o600)
		_ = os.WriteFile(podsFile, []byte(`{"items":[`+
			`{"metadata":{"name":"api-1","namespace":"app","ownerReferences":[{"kind":"Deployment","name":"api","uid":"d1","controller":true}]},"spec":{"nodeName":"n1"},"status":{"phase":"Running","containerStatuses":[{"name":"api","ready":true,"imageID":"`+regHost+`/org/api@`+manAD+`"}]}},`+
			`{"metadata":{"name":"api-2","namespace":"app","ownerReferences":[{"kind":"Deployment","name":"api","uid":"d1","controller":true}]},"spec":{"nodeName":"n2"},"status":{"phase":"Running","containerStatuses":[{"name":"api","ready":true,"imageID":"`+regHost+`/org/api@`+manBD+`"}]}}`+
			`]}`), 0o600)
		err := refreshK8sScopeInventoryWithCache(context.Background(), cfgPath, cfg, spec, nil)
		if err == nil || !errors.Is(err, k8s.ErrNodePlatformUnavailable) {
			t.Fatalf("expected ErrNodePlatformUnavailable on partial node failure + divergent digests, got: %v", err)
		}
		if got, _ := os.ReadFile(invPath); !bytes.Equal(got, sentinel) {
			t.Fatalf("failed partial-node refresh overwrote inventory.json")
		}

		// Subcase B: Verified mixed-arch (both n1=amd64 and n2=arm64 succeed) -> SUCCEEDS.
		_ = os.WriteFile(modeFile, []byte("both-ok"), 0o600)
		if err := refreshK8sScopeInventoryWithCache(context.Background(), cfgPath, cfg, spec, nil); err != nil {
			t.Fatalf("verified mixed-arch must still succeed, got: %v", err)
		}
		if got, _ := os.ReadFile(invPath); !strings.Contains(string(got), "musl") || !strings.Contains(string(got), "zlib") {
			t.Fatalf("expected both arch packages merged, got:\n%s", string(got))
		}

		// Subcase C: Shared-digest fallback when all node lookups are denied (both pods share digest A) -> SUCCEEDS.
		_ = os.WriteFile(modeFile, []byte("deny-all"), 0o600)
		_ = os.WriteFile(podsFile, []byte(`{"items":[`+
			`{"metadata":{"name":"api-1","namespace":"app","ownerReferences":[{"kind":"Deployment","name":"api","uid":"d1","controller":true}]},"spec":{"nodeName":"n1"},"status":{"phase":"Running","containerStatuses":[{"name":"api","ready":true,"imageID":"`+regHost+`/org/api@`+manAD+`"}]}},`+
			`{"metadata":{"name":"api-2","namespace":"app","ownerReferences":[{"kind":"Deployment","name":"api","uid":"d1","controller":true}]},"spec":{"nodeName":"n2"},"status":{"phase":"Running","containerStatuses":[{"name":"api","ready":true,"imageID":"`+regHost+`/org/api@`+manAD+`"}]}}`+
			`]}`), 0o600)
		if err := refreshK8sScopeInventoryWithCache(context.Background(), cfgPath, cfg, spec, nil); err != nil {
			t.Fatalf("shared-digest node-denied fallback must still succeed, got: %v", err)
		}
	})

	// executeConfirmedSend holds the exclusive source spool lock through
	// persistScanSourceMeta so a concurrent scheduled --rescan cannot read stale LastTargets.
	t.Run("rescan_waits_for_spool_lock_through_meta_persist", func(t *testing.T) {
		tok := strings.Repeat("L", 43)
		in := newInbound(t, tok)
		dir := t.TempDir()
		_ = os.WriteFile(filepath.Join(dir, "token"), []byte(tok+"\n"), 0o600)
		caBytes, _ := os.ReadFile(in.ca)
		_ = os.WriteFile(filepath.Join(dir, "inbound-ca.pem"), caBytes, 0o600)

		oldSBOM := filepath.Join(t.TempDir(), "old.json")
		newSBOM := filepath.Join(t.TempDir(), "new.json")
		oldDoc := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"old-stale-pkg","version":"1.0.0","purl":"pkg:npm/old-stale-pkg@1.0.0"}]}`)
		newDoc := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"new-fresh-pkg","version":"2.0.0","purl":"pkg:npm/new-fresh-pkg@2.0.0"}]}`)
		_ = os.WriteFile(oldSBOM, oldDoc, 0o600)
		_ = os.WriteFile(newSBOM, newDoc, 0o600)
		_ = os.WriteFile(filepath.Join(dir, "inventory.json"), oldDoc, 0o600)

		cfgPath := filepath.Join(dir, "source.json")
		cfgRaw, _ := json.Marshal(Config{
			Source:  "bbbbbbbb-bbbb-4bbb-8bbb-222222222222",
			URL:     in.srv.URL,
			Token:   "token",
			CA:      "inbound-ca.pem",
			Input:   "inventory.json",
			Consent: "consent.json",
			Spool:   "spool",
		})
		_ = os.WriteFile(cfgPath, cfgRaw, 0o600)
		// Previous meta.json points to oldSBOM.
		saveSourceMeta(dir, sourceMeta{
			LastStack:   "sbom",
			LastRepo:    oldSBOM,
			LastTargets: []savedTarget{{Stack: "sbom", Path: oldSBOM}},
		})

		cfg, err := loadConfig(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		src := &localSource{folder: dir, name: "sync-src", cfgPath: cfgPath, cfg: cfg, meta: loadSourceMeta(dir)}
		newPrimary := discoveredTarget{Stack: "sbom", Path: newSBOM, RelDir: ".", Scannable: true}

		rescanDone := make(chan int, 1)
		var rescanOut, rescanErr bytes.Buffer
		var out bytes.Buffer
		ui := &termUI{
			out:   &out,
			width: 100,
			afterConfirmedSendBeforeMeta: func() {
				// Start a concurrent scheduled --rescan right between sendRun acceptance
				// and persistScanSourceMeta. Because executeConfirmedSend keeps the spool
				// lock held through meta.json persistence, the rescan must either fail
				// busy or wait and read newSBOM — NEVER upload old-stale-pkg.
				go func() {
					code := Main(context.Background(), []string{"--config", cfgPath, "--rescan", "--scheduled"}, &rescanOut, &rescanErr, Env{}, false)
					rescanDone <- code
				}()
				time.Sleep(50 * time.Millisecond)
			},
		}
		if err := ui.executeConfirmedSend(context.Background(), src, cfg, Consent{}, []discoveredTarget{newPrimary}, "", newPrimary, true, false, true, sha256.Sum256(newDoc), newDoc); err != nil {
			t.Fatalf("executeConfirmedSend failed: %v", err)
		}
		<-rescanDone
		in.mu.Lock()
		defer in.mu.Unlock()
		for i, seen := range in.seen {
			if strings.Contains(string(seen.body), "old-stale-pkg") {
				t.Fatalf("concurrent scheduled --rescan read stale meta.json and uploaded old-stale-pkg (commit %d): %s", i, string(seen.body))
			}
		}
		if len(in.seen) == 0 || !strings.Contains(string(in.seen[0].body), "new-fresh-pkg") {
			t.Fatalf("expected new-fresh-pkg uploaded, got %d commits", len(in.seen))
		}
	})

	// Payload inspection for a staged combined scan must never silently
	// fall back to reading the previous cfg.Input when temp storage fails.
	t.Run("payload_preview_never_falls_back_to_previous_inventory", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("POSIX read-only dir test requires non-root Unix")
		}
		dir := t.TempDir()
		invPath := filepath.Join(dir, "inventory.json")
		_ = os.WriteFile(invPath, []byte(`{"omitted_count":0,"components":[{"ecosystem":"npm","name":"old-secret-fallback","version":"1.0.0"}]}`), 0o600)
		cfgPath := filepath.Join(dir, "source.json")
		cfgRaw, _ := json.Marshal(Config{
			Source:  "cccccccc-cccc-4ccc-8ccc-333333333333",
			URL:     "https://127.0.0.1:1",
			Token:   "token",
			CA:      "inbound-ca.pem",
			Input:   "inventory.json",
			Consent: "consent.json",
			Spool:   "spool",
		})
		_ = os.WriteFile(cfgPath, cfgRaw, 0o600)
		cfg, err := loadConfig(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		// Pre-create spool dir so openSpool succeeds even when src.folder is 0500.
		if sp, serr := openSpool(cfg.Spool); serr != nil {
			t.Fatal(serr)
		} else {
			sp.close()
		}
		subStage := filepath.Join(t.TempDir(), "sub-0.json")
		_ = os.WriteFile(subStage, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"properties":[{"name":"patchkeep:source:kind","value":"k8s-scope"}]},"components":[{"type":"library","name":"zlib","version":"1.3.1-r2","purl":"pkg:apk/alpine/zlib@1.3.1-r2?distro=3.22&upstream=zlib","properties":[{"name":"patchkeep:apk:origin","value":"image-inferred"}]}]}`), 0o600)

		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

		src := &localSource{folder: dir, name: "ro-src", cfgPath: cfgPath, cfg: cfg}
		scopePath := encodeK8sScopeSpec(k8sScopeSpec{Context: "prod", AllNamespaces: true})
		var out bytes.Buffer
		// In "Ready to send?" with 0 held items: slot 1 = send, slot 2 = payload, slot 3 = cancel.
		// Down -> Enter (payload) -> 'q' (cancel).
		ui := &termUI{
			in:    &seqReader{chunks: [][]byte{[]byte("\x1b[B\r"), []byte("q")}},
			out:   &out,
			width: 100,
		}
		_, _, _ = ui.scanTargetsReviewSendStaged(context.Background(), src, []discoveredTarget{{Stack: "k8s-scope", Path: scopePath, RelDir: ".", Scannable: true}}, []string{subStage}, nil, nil)
		got := out.String()
		if !strings.Contains(got, "Could not prepare staged payload preview") {
			t.Fatalf("expected explicit staged preview error when dir is read-only, got:\n%s", got)
		}
		if strings.Contains(got, "old-secret-fallback") {
			t.Fatalf("staged payload preview fell back to previous cfg.Input!\n%s", got)
		}
	})

	// Relative and mixed KUBECONFIG / DOCKER_CONFIG paths
	// resolve to host-native absolute paths in order on all OSes, and Unix
	// schedulers serialize them with proper escaping.
	t.Run("relative_kubeconfig_and_docker_config_resolved_to_abs", func(t *testing.T) {
		wd, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		sep := string(filepath.ListSeparator)
		absB := filepath.Join(t.TempDir(), "b.yaml")
		relA := filepath.Join(".", "rel-a.yaml")
		relC := filepath.Join("sub", "rel-c.yaml")
		relDocker := filepath.Join(".", "rel-docker")
		t.Setenv("KUBECONFIG", relA+sep+absB+sep+sep+relC)
		t.Setenv("DOCKER_CONFIG", relDocker)

		wantKube := strings.Join([]string{
			filepath.Join(wd, "rel-a.yaml"),
			absB,
			filepath.Join(wd, "sub", "rel-c.yaml"),
		}, sep)
		wantDocker := filepath.Join(wd, "rel-docker")

		// Cross-platform check: scheduledExtraEnv resolves paths on every OS (incl. Windows).
		envVars := scheduledExtraEnv("k8s-scope")
		if len(envVars) != 2 || envVars[0].key != "KUBECONFIG" || envVars[0].val != wantKube || envVars[1].key != "DOCKER_CONFIG" || envVars[1].val != wantDocker {
			t.Fatalf("scheduledExtraEnv = %+v, want KUBECONFIG=%q DOCKER_CONFIG=%q", envVars, wantKube, wantDocker)
		}
		// systemdQuoteEnv backslash escaping check (cross-platform).
		if got := systemdQuoteEnv("KUBECONFIG", `C:\kube\cfg%1.yaml`); got != `Environment="KUBECONFIG=C:\\kube\\cfg%%1.yaml"` {
			t.Fatalf("systemdQuoteEnv backslash/percent escaping = %q", got)
		}

		if runtime.GOOS == "windows" {
			return
		}
		srcDir := filepath.Join(t.TempDir(), "k8s-rel")
		_ = os.MkdirAll(srcDir, 0o700)
		scopePath := encodeK8sScopeSpec(k8sScopeSpec{Context: "prod", AllNamespaces: true})
		src := localSource{
			folder:  srcDir,
			name:    "k8s-rel",
			cfgPath: filepath.Join(srcDir, "source.json"),
			meta:    sourceMeta{LastStack: "k8s-scope", LastRepo: scopePath, LastTargets: []savedTarget{{Stack: "k8s-scope", Path: scopePath}}},
		}
		cronLine, _, _ := buildCronEntryWith("/opt/helper.sh", "/usr/local/bin/patkp", src, "k8s-scope", scopePath, "17 3 * * *")
		if !strings.Contains(cronLine, "KUBECONFIG="+wantKube) && !strings.Contains(cronLine, "KUBECONFIG='"+wantKube+"'") {
			t.Fatalf("cron missing resolved KUBECONFIG %q:\n%s", wantKube, cronLine)
		}
		if !strings.Contains(cronLine, "DOCKER_CONFIG="+wantDocker) && !strings.Contains(cronLine, "DOCKER_CONFIG='"+wantDocker+"'") {
			t.Fatalf("cron missing resolved DOCKER_CONFIG %q:\n%s", wantDocker, cronLine)
		}
		_, _, plistXML, _ := buildLaunchdPlistWith("/opt/helper.sh", "/usr/local/bin/patkp", src, "k8s-scope", scopePath)
		if !strings.Contains(plistXML, "<string>"+xmlEscape(wantKube)+"</string>") || !strings.Contains(plistXML, "<string>"+xmlEscape(wantDocker)+"</string>") {
			t.Fatalf("launchd plist missing resolved absolute env paths:\n%s", plistXML)
		}
		_, _, _, svcUnit, _, _, berr := buildSystemdUnitsWith("/opt/helper.sh", "/usr/local/bin/patkp", src, "k8s-scope", scopePath)
		if berr != nil {
			t.Fatalf("buildSystemdUnitsWith failed: %v", berr)
		}
		if !strings.Contains(svcUnit, systemdQuoteEnv("KUBECONFIG", wantKube)) || !strings.Contains(svcUnit, systemdQuoteEnv("DOCKER_CONFIG", wantDocker)) {
			t.Fatalf("systemd service missing resolved absolute env paths:\n%s", svcUnit)
		}
	})

	// Interactive entry points (both runK8sInteractiveFlow and
	// runK8sFromSourceFlow) must disable and refuse ambiguous partial-node-failure
	// groups while preserving selection of unaffected healthy workloads.
	t.Run("interactive_flows_refuse_ambiguous_partial_node_groups", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("shell fake kubectl script test runs on Unix")
		}
		const regHost = "ambiguous-groups.reg.test"
		cfgAMD64 := []byte(`{"os":"linux","architecture":"amd64"}`)
		cfgDigest := sha256Hex(cfgAMD64)
		makeImg := func(pkg string) ([]byte, string, []byte, string) {
			lyr, lyrD := makeOCIGzipLayer(t, map[string]string{
				"etc/os-release":       "ID=alpine\nVERSION_ID=3.22.1\n",
				"lib/apk/db/installed": fmt.Sprintf("P:%s\nV:1.0.0-r0\no:%s\n\n", pkg, pkg),
			})
			man, _ := json.Marshal(map[string]any{
				"schemaVersion": 2,
				"config":        map[string]any{"digest": cfgDigest, "size": len(cfgAMD64)},
				"layers":        []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": lyrD, "size": len(lyr)}},
			})
			return lyr, lyrD, man, sha256Hex(man)
		}
		lyrWeb, lyrWebD, manWeb, manWebD := makeImg("musl")
		_, _, _, manAmbigA := makeImg("ambig-a")
		_, _, _, manAmbigB := makeImg("ambig-b")

		var ambigFetched atomic.Int32
		regHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v2/org/web/manifests/" + manWebD:
				_, _ = w.Write(manWeb)
			case "/v2/org/web/blobs/" + cfgDigest:
				_, _ = w.Write(cfgAMD64)
			case "/v2/org/web/blobs/" + lyrWebD:
				_, _ = w.Write(lyrWeb)
			case "/v2/org/ambig/manifests/" + manAmbigA, "/v2/org/ambig/manifests/" + manAmbigB:
				ambigFetched.Add(1)
				http.NotFound(w, r)
			default:
				http.NotFound(w, r)
			}
		})
		origContainerOpts, origK8sOpts := containerOpts, k8sOpts
		t.Cleanup(func() { containerOpts, k8sOpts = origContainerOpts, origK8sOpts })
		containerOpts = container.Options{
			HTTPClient:      &http.Client{Transport: &testHostRouter{hosts: map[string]http.Handler{regHost: regHandler}}},
			DockerConfigDir: t.TempDir(),
		}

		podsFile := filepath.Join(t.TempDir(), "pods.json")
		fakeKubectl := writeTestKubectl(t, `
case "$*" in
  *"config get-contexts"*) printf "prod\n" ;;
  *"config current-context"*) printf "prod\n" ;;
  *"get namespaces"*) printf '{"items":[{"metadata":{"name":"app"}}]}' ;;
  *"get pods"*) cat "`+podsFile+`" ;;
  *"get node n1"*) printf '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}' ;;
  *"get node n2"*) echo "node n2 denied" >&2; exit 1 ;;
  *) printf '{"items":[]}' ;;
esac
`)
		k8sOpts = k8s.Options{KubectlBin: fakeKubectl}

		ambigPod1 := `{"metadata":{"name":"api-1","namespace":"app","ownerReferences":[{"kind":"Deployment","name":"api","uid":"d1","controller":true}]},"spec":{"nodeName":"n1"},"status":{"phase":"Running","containerStatuses":[{"name":"api","ready":true,"imageID":"` + regHost + `/org/ambig@` + manAmbigA + `"}]}}`
		ambigPod2 := `{"metadata":{"name":"api-2","namespace":"app","ownerReferences":[{"kind":"Deployment","name":"api","uid":"d1","controller":true}]},"spec":{"nodeName":"n2"},"status":{"phase":"Running","containerStatuses":[{"name":"api","ready":true,"imageID":"` + regHost + `/org/ambig@` + manAmbigB + `"}]}}`
		healthyWeb := `{"metadata":{"name":"web-1","namespace":"app","ownerReferences":[{"kind":"Deployment","name":"web","uid":"d2","controller":true}]},"spec":{"nodeName":"n1"},"status":{"phase":"Running","containerStatuses":[{"name":"web","ready":true,"imageID":"` + regHost + `/org/web@` + manWebD + `"}]}}`

		// Subcase A: Only ambiguous workload exists -> BOTH runK8sFromSourceFlow and runK8sInteractiveFlow refuse cleanly.
		_ = os.WriteFile(podsFile, []byte(`{"items":[`+ambigPod1+`,`+ambigPod2+`]}`), 0o600)
		src := &localSource{folder: t.TempDir(), name: "s", meta: sourceMeta{SourceName: "s"}}
		var out bytes.Buffer
		uiFromSrc := &termUI{
			in:    &seqReader{chunks: [][]byte{[]byte("\r"), []byte("\r"), []byte("q"), []byte("q")}},
			out:   &out,
			width: 120,
		}
		targets, _, multiSent, ok, _ := uiFromSrc.runK8sFromSourceFlow(context.Background(), src)
		if ok || multiSent || len(targets) != 0 {
			t.Fatalf("runK8sFromSourceFlow must refuse when only ambiguous partial-node targets exist: len=%d ok=%v multi=%v", len(targets), ok, multiSent)
		}
		if !strings.Contains(out.String(), "unknown node platform") {
			t.Fatalf("expected refusal explanation for ambiguous partial-node targets, got:\n%s", out.String())
		}

		out.Reset()
		uiAdd := &termUI{
			in:    &seqReader{chunks: [][]byte{[]byte("\r"), []byte("\r"), []byte("q"), []byte("q")}},
			out:   &out,
			width: 120,
		}
		sent, _ := uiAdd.runK8sInteractiveFlow(context.Background(), &cliGrantRecord{Remaining: 10})
		if sent || !strings.Contains(out.String(), "unknown node platform") {
			t.Fatalf("runK8sInteractiveFlow must refuse when only ambiguous partial-node targets exist: sent=%v\n%s", sent, out.String())
		}

		// Subcase B: Ambiguous api + unaffected healthy web -> pressing 'a' then Enter selects ONLY unaffected web
		// (ambiguous api rows are disabled and never scanned/uploaded).
		_ = os.WriteFile(podsFile, []byte(`{"items":[`+ambigPod1+`,`+ambigPod2+`,`+healthyWeb+`]}`), 0o600)
		out.Reset()
		uiMixed := &termUI{
			in:    &seqReader{chunks: [][]byte{[]byte("\r"), []byte("\r"), []byte("a"), []byte("\r")}},
			out:   &out,
			width: 120,
		}
		targets, _, multiSent, ok, err := uiMixed.runK8sFromSourceFlow(context.Background(), src)
		if err != nil || !ok || multiSent || len(targets) != 1 {
			t.Fatalf("expected only unaffected healthy web target selectable, got len=%d ok=%v multi=%v err=%v\n%s", len(targets), ok, multiSent, err, out.String())
		}
		spec, decoded := decodeK8sTargetSpec(targets[0].Path)
		if !decoded || spec.Workload != "deployment/web" || spec.Container != "web" {
			t.Fatalf("expected deployment/web only, got %+v", spec)
		}
		if !strings.Contains(out.String(), "node platform unavailable (ambiguous digests)") {
			t.Fatalf("expected disabled hint for ambiguous target, got:\n%s", out.String())
		}

		// Subcase C: Direct defense-in-depth check on scanK8sTargetsForCombine & provisionK8sSeparateSources.
		ambigTargets := []k8s.Target{
			{Namespace: "app", Workload: "deployment/api", Container: "api", Platform: "linux/amd64", ImageRef: regHost + "/org/ambig@" + manAmbigA, Verifiable: true},
			{Namespace: "app", Workload: "deployment/api", Container: "api", Platform: "", NodePlatformUnknown: true, ImageRef: regHost + "/org/ambig@" + manAmbigB, Verifiable: true},
		}
		if _, _, _, _, scanOK, _ := uiMixed.scanK8sTargetsForCombine(context.Background(), ambigTargets); scanOK {
			t.Fatalf("scanK8sTargetsForCombine must refuse ambiguous unknown-node targets")
		}
		if provOK, _ := uiMixed.provisionK8sSeparateSources(context.Background(), &cliGrantRecord{Remaining: 10}, ambigTargets, map[string]int{}, "neutral"); provOK {
			t.Fatalf("provisionK8sSeparateSources must refuse ambiguous unknown-node targets")
		}
		if ambigFetched.Load() != 0 {
			t.Fatalf("ambiguous partial-node targets must never be fetched from registry, hits=%d", ambigFetched.Load())
		}
	})
}
