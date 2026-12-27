package k8s

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFakeKubectl(t *testing.T, script string) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "kubectl")
	if err := os.WriteFile(p, []byte("#!/bin/sh\nset -eu\n"+script+"\n"), 0o755); err != nil {
		t.Fatalf("write fake kubectl: %v", err)
	}
	return p
}

func TestNormalizePullableImageID(t *testing.T) {
	d := "sha256:" + strings.Repeat("a", 64)
	cases := []struct {
		raw  string
		want string
		ok   bool
	}{
		{"docker-pullable://ghcr.io/org/app@" + d, "ghcr.io/org/app@" + d, true},
		{"containerd://registry.digitalocean.com/ns/web@" + d, "registry.digitalocean.com/ns/web@" + d, true},
		{"cri-o://quay.io/org/api@" + d, "quay.io/org/api@" + d, true},
		{"registry-1.docker.io/library/alpine@" + d, "registry-1.docker.io/library/alpine@" + d, true},
		// Bare config/runtime IDs must be rejected.
		{d, "", false},
		{"docker://" + d, "", false},
		{"containerd://" + d, "", false},
		{"ghcr.io/org/app:latest", "", false},
		{"", "", false},
	}
	for _, tc := range cases {
		got, ok := NormalizePullableImageID(tc.raw)
		if ok != tc.ok || got != tc.want {
			t.Errorf("NormalizePullableImageID(%q) = (%q, %v), want (%q, %v)", tc.raw, got, ok, tc.want, tc.ok)
		}
	}
}

func TestDiscoverTargets_OwnerRefsStandaloneRSAndCronJob(t *testing.T) {
	d1 := "sha256:" + strings.Repeat("1", 64)
	d2 := "sha256:" + strings.Repeat("2", 64)
	d3 := "sha256:" + strings.Repeat("3", 64)

	// Fake kubectl fails immediately if "secret" is ever requested.
	fakeBin := writeFakeKubectl(t, `
for a in "$@"; do
  case "$a" in
    *secret*) echo "FORBIDDEN: secret requested" >&2; exit 99 ;;
  esac
done
case "$*" in
  *"get pods"*)
    cat <<'EOF'
{"items":[
  {"metadata":{"name":"api-7f8b-abc","namespace":"prod","ownerReferences":[{"kind":"ReplicaSet","name":"api-7f8b","uid":"rs-uid-1","controller":true}]},
   "spec":{"nodeName":"node-amd64"},
   "status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],
     "containerStatuses":[
       {"name":"api","image":"ghcr.io/org/api:v1","imageID":"docker-pullable://ghcr.io/org/api@`+d1+`","ready":true},
       {"name":"sidecar","image":"ghcr.io/org/proxy:v1","imageID":"docker://`+d2+`","ready":true}
     ]}},
  {"metadata":{"name":"standalone-9a9b-xyz","namespace":"prod","ownerReferences":[{"kind":"ReplicaSet","name":"standalone-9a9b","uid":"rs-uid-2","controller":true}]},
   "spec":{"nodeName":"node-amd64"},
   "status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],
     "containerStatuses":[{"name":"worker","image":"ghcr.io/org/worker:v1","imageID":"containerd://ghcr.io/org/worker@`+d2+`","ready":true}]}},
  {"metadata":{"name":"nightly-28901-aaa","namespace":"prod","ownerReferences":[{"kind":"Job","name":"nightly-28901","uid":"job-uid-1","controller":true}]},
   "spec":{"nodeName":"node-arm64"},
   "status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],
     "containerStatuses":[{"name":"feed","image":"ghcr.io/org/feed:v1","imageID":"ghcr.io/org/feed@`+d3+`","ready":true}]}}
]}
EOF
    ;;
  *"get replicasets"*)
    cat <<'EOF'
{"items":[
  {"metadata":{"name":"api-7f8b","namespace":"prod","uid":"rs-uid-1","ownerReferences":[{"kind":"Deployment","name":"api","uid":"dep-uid-1","controller":true}]}},
  {"metadata":{"name":"standalone-9a9b","namespace":"prod","uid":"rs-uid-2"}}
]}
EOF
    ;;
  *"get jobs"*)
    cat <<'EOF'
{"items":[
  {"metadata":{"name":"nightly-28901","namespace":"prod","uid":"job-uid-1","ownerReferences":[{"kind":"CronJob","name":"nightly","uid":"cj-uid-1","controller":true}]}}
]}
EOF
    ;;
  *"get node node-amd64"*)
    echo '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}'
    ;;
  *"get node node-arm64"*)
    echo '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"arm64"}}}'
    ;;
  *)
    echo "unexpected args: $*" >&2; exit 1 ;;
esac
`)

	targets, err := DiscoverTargets(context.Background(), "prod-ctx", "prod", false, Options{KubectlBin: fakeBin})
	if err != nil {
		t.Fatalf("DiscoverTargets: %v", err)
	}
	if len(targets) != 4 {
		t.Fatalf("want 4 targets, got %d: %+v", len(targets), targets)
	}

	byKey := map[string]Target{}
	for _, tgt := range targets {
		byKey[tgt.Workload+"/"+tgt.Container] = tgt
	}
	// Deployment resolved via ownerReferences + UID.
	if api, ok := byKey["deployment/api/api"]; !ok || !api.Verifiable || api.Platform != "linux/amd64" {
		t.Fatalf("expected deployment/api/api verifiable linux/amd64, got %+v", api)
	}
	// Bare docker://sha256:... flagged unverifiable.
	if sc, ok := byKey["deployment/api/sidecar"]; !ok || sc.Verifiable {
		t.Fatalf("expected sidecar unverifiable, got %+v", sc)
	}
	// Standalone ReplicaSet matching <name>-<hash> must NOT be misclassified as Deployment.
	if rs, ok := byKey["replicaset/standalone-9a9b/worker"]; !ok || !rs.Verifiable {
		t.Fatalf("expected standalone replicaset/standalone-9a9b/worker, got %+v", rs)
	}
	// Pod -> Job -> CronJob resolved via ownerReferences + UID.
	if cj, ok := byKey["cronjob/nightly/feed"]; !ok || !cj.Verifiable || cj.Platform != "linux/arm64" {
		t.Fatalf("expected cronjob/nightly/feed linux/arm64, got %+v", cj)
	}
}

func TestResolveTarget_MixedArchFilteringAndRBACNodeDenied(t *testing.T) {
	digestAMD64 := "sha256:" + strings.Repeat("a", 64)
	digestARM64 := "sha256:" + strings.Repeat("b", 64)
	digestRollout := "sha256:" + strings.Repeat("c", 64)

	// healthy Deployment running 1 amd64 pod (digestA) and 1 arm64 pod (digestB).
	mixedBin := writeFakeKubectl(t, `
case "$*" in
  *"get pods"*)
    cat <<'EOF'
{"items":[
  {"metadata":{"name":"web-amd64","namespace":"app","ownerReferences":[{"kind":"ReplicaSet","name":"web-1","uid":"rs-1","controller":true}]},
   "spec":{"nodeName":"n-amd64"},
   "status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],
     "containerStatuses":[{"name":"web","image":"ghcr.io/org/web:v1","imageID":"ghcr.io/org/web@`+digestAMD64+`","ready":true}]}},
  {"metadata":{"name":"web-arm64","namespace":"app","ownerReferences":[{"kind":"ReplicaSet","name":"web-1","uid":"rs-1","controller":true}]},
   "spec":{"nodeName":"n-arm64"},
   "status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],
     "containerStatuses":[{"name":"web","image":"ghcr.io/org/web:v1","imageID":"ghcr.io/org/web@`+digestARM64+`","ready":true}]}}
]}
EOF
    ;;
  *"get replicasets"*)
    echo '{"items":[{"metadata":{"name":"web-1","namespace":"app","uid":"rs-1","ownerReferences":[{"kind":"Deployment","name":"web","uid":"dep-1","controller":true}]}}]}'
    ;;
  *"get jobs"*)
    echo '{"items":[]}'
    ;;
  *"get node n-amd64"*)
    echo '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}'
    ;;
  *"get node n-arm64"*)
    echo '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"arm64"}}}'
    ;;
  *)
    echo "unexpected args: $*" >&2; exit 1 ;;
esac
`)

	// Filtering by --platform linux/amd64 excludes the arm64 pod and succeeds.
	amd, err := ResolveTarget(context.Background(), "ctx", "app", "deployment/web", "web", "linux/amd64", Options{KubectlBin: mixedBin})
	if err != nil {
		t.Fatalf("ResolveTarget amd64: %v", err)
	}
	if amd.ImageRef != "ghcr.io/org/web@"+digestAMD64 || amd.Platform != "linux/amd64" || amd.PodCount != 1 {
		t.Fatalf("unexpected amd64 target: %+v", amd)
	}

	// Filtering by --platform linux/arm64 excludes the amd64 pod and succeeds.
	arm, err := ResolveTarget(context.Background(), "ctx", "app", "deployment/web", "web", "linux/arm64", Options{KubectlBin: mixedBin})
	if err != nil {
		t.Fatalf("ResolveTarget arm64: %v", err)
	}
	if arm.ImageRef != "ghcr.io/org/web@"+digestARM64 || arm.Platform != "linux/arm64" || arm.PodCount != 1 {
		t.Fatalf("unexpected arm64 target: %+v", arm)
	}

	// Omitting --platform on a mixed-arch workload returns ErrAmbiguousTarget.
	if _, err := ResolveTarget(context.Background(), "ctx", "app", "deployment/web", "web", "", Options{KubectlBin: mixedBin}); !errors.Is(err, ErrAmbiguousTarget) {
		t.Fatalf("want ErrAmbiguousTarget, got %v", err)
	}

	// RBAC-denied get node with distinct digests must fail closed (ErrNodePlatformUnavailable).
	deniedBin := writeFakeKubectl(t, `
case "$*" in
  *"get pods"*)
    cat <<'EOF'
{"items":[
  {"metadata":{"name":"web-1","namespace":"app","ownerReferences":[{"kind":"ReplicaSet","name":"web-1","uid":"rs-1","controller":true}]},
   "spec":{"nodeName":"n-1"},
   "status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],
     "containerStatuses":[{"name":"web","image":"ghcr.io/org/web:v1","imageID":"ghcr.io/org/web@`+digestAMD64+`","ready":true}]}},
  {"metadata":{"name":"web-2","namespace":"app","ownerReferences":[{"kind":"ReplicaSet","name":"web-1","uid":"rs-1","controller":true}]},
   "spec":{"nodeName":"n-2"},
   "status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],
     "containerStatuses":[{"name":"web","image":"ghcr.io/org/web:v1","imageID":"ghcr.io/org/web@`+digestARM64+`","ready":true}]}}
]}
EOF
    ;;
  *"get replicasets"*)
    echo '{"items":[{"metadata":{"name":"web-1","namespace":"app","uid":"rs-1","ownerReferences":[{"kind":"Deployment","name":"web","uid":"dep-1","controller":true}]}}]}'
    ;;
  *"get jobs"*)
    echo '{"items":[]}'
    ;;
  *"get node"*)
    echo 'Error from server (Forbidden): nodes is forbidden' >&2; exit 1 ;;
  *)
    echo "unexpected args: $*" >&2; exit 1 ;;
esac
`)
	if _, err := ResolveTarget(context.Background(), "ctx", "app", "deployment/web", "web", "linux/amd64", Options{KubectlBin: deniedBin}); !errors.Is(err, ErrNodePlatformUnavailable) {
		t.Fatalf("want ErrNodePlatformUnavailable when node lookup denied with distinct digests, got %v", err)
	}

	// Same-platform split rollout returns ErrWorkloadRolloutInProgress.
	rolloutBin := writeFakeKubectl(t, `
case "$*" in
  *"get pods"*)
    cat <<'EOF'
{"items":[
  {"metadata":{"name":"web-1","namespace":"app","ownerReferences":[{"kind":"ReplicaSet","name":"web-1","uid":"rs-1","controller":true}]},
   "spec":{"nodeName":"n-amd64"},
   "status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],
     "containerStatuses":[{"name":"web","image":"ghcr.io/org/web:v1","imageID":"ghcr.io/org/web@`+digestAMD64+`","ready":true}]}},
  {"metadata":{"name":"web-2","namespace":"app","ownerReferences":[{"kind":"ReplicaSet","name":"web-2","uid":"rs-2","controller":true}]},
   "spec":{"nodeName":"n-amd64"},
   "status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],
     "containerStatuses":[{"name":"web","image":"ghcr.io/org/web:v2","imageID":"ghcr.io/org/web@`+digestRollout+`","ready":true}]}}
]}
EOF
    ;;
  *"get replicasets"*)
    echo '{"items":[{"metadata":{"name":"web-1","namespace":"app","uid":"rs-1","ownerReferences":[{"kind":"Deployment","name":"web","uid":"dep-1","controller":true}]}},{"metadata":{"name":"web-2","namespace":"app","uid":"rs-2","ownerReferences":[{"kind":"Deployment","name":"web","uid":"dep-1","controller":true}]}}]}'
    ;;
  *"get jobs"*)
    echo '{"items":[]}'
    ;;
  *"get node n-amd64"*)
    echo '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}'
    ;;
  *)
    echo "unexpected args: $*" >&2; exit 1 ;;
esac
`)
	if _, err := ResolveTarget(context.Background(), "ctx", "app", "deployment/web", "web", "linux/amd64", Options{KubectlBin: rolloutBin}); !errors.Is(err, ErrWorkloadRolloutInProgress) {
		t.Fatalf("want ErrWorkloadRolloutInProgress, got %v", err)
	}
}

// Kubernetes 1.28+ native sidecars (spec.initContainers[].restartPolicy == "Always")
// are tagged IsNativeSidecar=true and sorted ahead of one-shot init containers.
func TestDiscoverTargetsNativeSidecar(t *testing.T) {
	const digestAMD64 = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	bin := writeFakeKubectl(t, `
case "$*" in
  *"get pods"*)
    cat <<'EOF'
{"items":[
  {"metadata":{"name":"api-1","namespace":"prod","ownerReferences":[{"kind":"ReplicaSet","name":"api-rs","uid":"rs-1","controller":true}]},
   "spec":{
     "nodeName":"n-amd64",
     "initContainers":[
       {"name":"db-migrate"},
       {"name":"envoy-sidecar","restartPolicy":"Always"}
     ]
   },
   "status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],
     "containerStatuses":[
       {"name":"app","image":"ghcr.io/org/app:v1","imageID":"ghcr.io/org/app@`+digestAMD64+`","ready":true},
       {"name":"classic-sidecar","image":"ghcr.io/org/proxy:v1","imageID":"ghcr.io/org/proxy@`+digestAMD64+`","ready":true}
     ],
     "initContainerStatuses":[
       {"name":"db-migrate","image":"ghcr.io/org/migrate:v1","imageID":"ghcr.io/org/migrate@`+digestAMD64+`","ready":true},
       {"name":"envoy-sidecar","image":"ghcr.io/org/envoy:v1","imageID":"ghcr.io/org/envoy@`+digestAMD64+`","ready":true}
     ]}}
]}
EOF
    ;;
  *"get replicasets"*)
    echo '{"items":[{"metadata":{"name":"api-rs","namespace":"prod","uid":"rs-1","ownerReferences":[{"kind":"Deployment","name":"api","uid":"dep-1","controller":true}]}}]}'
    ;;
  *"get jobs"*)
    echo '{"items":[]}'
    ;;
  *"get node n-amd64"*)
    echo '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}'
    ;;
  *)
    echo "unexpected args: $*" >&2; exit 1 ;;
esac
`)
	targets, err := DiscoverTargets(context.Background(), "ctx", "prod", false, Options{KubectlBin: bin})
	if err != nil {
		t.Fatalf("DiscoverTargets: %v", err)
	}
	if len(targets) != 4 {
		t.Fatalf("got %d targets, want 4: %+v", len(targets), targets)
	}
	// Expected sort: regular containers (app, classic-sidecar), then native sidecar (envoy-sidecar), then one-shot init (db-migrate).
	wantOrder := []struct {
		name            string
		isInit          bool
		isNativeSidecar bool
	}{
		{"app", false, false},
		{"classic-sidecar", false, false},
		{"envoy-sidecar", true, true},
		{"db-migrate", true, false},
	}
	for i, w := range wantOrder {
		got := targets[i]
		if got.Container != w.name || got.IsInit != w.isInit || got.IsNativeSidecar != w.isNativeSidecar {
			t.Errorf("target[%d] = (%s, init=%v, sidecar=%v), want (%s, init=%v, sidecar=%v)",
				i, got.Container, got.IsInit, got.IsNativeSidecar, w.name, w.isInit, w.isNativeSidecar)
		}
	}
	resolved, err := ResolveTarget(context.Background(), "ctx", "prod", "deployment/api", "envoy-sidecar", "linux/amd64", Options{KubectlBin: bin})
	if err != nil {
		t.Fatalf("ResolveTarget native sidecar: %v", err)
	}
	if !resolved.IsInit || !resolved.IsNativeSidecar {
		t.Fatalf("ResolveTarget native sidecar = (%v, %v), want (true, true)", resolved.IsInit, resolved.IsNativeSidecar)
	}
}

func TestClusterUID(t *testing.T) {
	okBin := writeFakeKubectl(t, `
case "$*" in
  *"get namespace kube-system -o json"*)
    echo '{"metadata":{"name":"kube-system","uid":"3a9f1c2e-1111-4000-8000-abcdef012345"}}'
    ;;
  *)
    exit 1
    ;;
esac
`)
	uid, err := ClusterUID(context.Background(), "prod-ctx", Options{KubectlBin: okBin})
	if err != nil {
		t.Fatalf("ClusterUID ok: %v", err)
	}
	if uid != "3a9f1c2e-1111-4000-8000-abcdef012345" {
		t.Fatalf("unexpected uid: %q", uid)
	}

	denyBin := writeFakeKubectl(t, `
echo 'Error from server (Forbidden): namespaces "kube-system" is forbidden' >&2
exit 1
`)
	if _, err := ClusterUID(context.Background(), "", Options{KubectlBin: denyBin}); !errors.Is(err, ErrClusterUIDUnavailable) {
		t.Fatalf("expected ErrClusterUIDUnavailable on RBAC deny, got %v", err)
	}
}

func TestDiscoverTargetsDetailed_DegradedSignals(t *testing.T) {
	// non-Ready pod + missing ReplicaSet lookup + empty imageID must mark report Degraded.
	bin := writeFakeKubectl(t, `
case "$*" in
  *"get pods"*)
    cat <<'EOF'
{"items":[
  {"metadata":{"name":"unready-1","namespace":"prod"},"spec":{"nodeName":"n1"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"False"}],"containerStatuses":[{"name":"app","imageID":"containerd://reg/app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","ready":false}]}},
  {"metadata":{"name":"rs-1","namespace":"prod","ownerReferences":[{"kind":"ReplicaSet","name":"api-abc","uid":"u1","controller":true}]},"spec":{"nodeName":"n1"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"name":"app","imageID":"containerd://reg/app@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","ready":true},{"name":"starting","imageID":"","ready":false}]}}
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
`)
	rep, err := DiscoverTargetsDetailed(context.Background(), "", "prod", true, Options{KubectlBin: bin})
	if err != nil {
		t.Fatalf("DiscoverTargetsDetailed: %v", err)
	}
	if !rep.Degraded || rep.SkippedNonReadyPods != 1 || rep.SkippedEmptyImageIDs != 1 || rep.ControllerLookupErrs != 1 {
		t.Fatalf("expected degraded discovery counts, got %+v", rep)
	}
	if len(rep.Targets) != 1 || !rep.Targets[0].DegradedIdentity {
		t.Fatalf("expected 1 target with DegradedIdentity=true, got %+v", rep.Targets)
	}

	// selector-aware check: DiscoverTargetsDetailed MUST pass non-terminal selector
	// (not status.phase=Running) so Pending pods are actually visible on a real cluster!
	selBin := writeFakeKubectl(t, `
case "$*" in
  *"get pods"*"--field-selector=status.phase!=Succeeded,status.phase!=Failed"*)
    cat <<'EOF'
{"items":[
  {"metadata":{"name":"ok-1","namespace":"prod","ownerReferences":[{"kind":"Deployment","name":"api","controller":true}]},"spec":{"nodeName":"n1"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"name":"app","imageID":"containerd://reg/app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","ready":true}]}},
  {"metadata":{"name":"pend-1","namespace":"prod","ownerReferences":[{"kind":"Deployment","name":"worker","controller":true}]},"spec":{"nodeName":"n1"},"status":{"phase":"Pending"}}
]}
EOF
    ;;
  *"get pods"*)
    echo '{"items":[]}'
    ;;
  *"get node n1"*)
    echo '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}'
    ;;
esac
`)
	rep2, err := DiscoverTargetsDetailed(context.Background(), "", "prod", true, Options{KubectlBin: selBin})
	if err != nil {
		t.Fatalf("DiscoverTargetsDetailed selector check: %v", err)
	}
	if !rep2.Degraded || rep2.SkippedNonReadyPods != 1 || rep2.ControllerLookupErrs != 0 || rep2.NodeLookupErrs != 0 {
		t.Fatalf("expected Degraded=true with 1 Pending pod and 0 lookup errors, got %+v", rep2)
	}
}
