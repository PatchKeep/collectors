package k8s

import (
	"context"
	"strings"
	"testing"
)

const forbidMutatingOrSecretKubectl = `
for a in "$@"; do
  case "$a" in
    *secret*|exec|debug|create|apply|patch|delete)
      echo "FORBIDDEN kubectl arg: $a" >&2
      exit 99
      ;;
  esac
done
`

func TestDiscoverTargetsWithOptions_IdleCronJobAndScaleToZero(t *testing.T) {
	d1 := "sha256:" + strings.Repeat("a", 64)
	d2 := "sha256:" + strings.Repeat("b", 64)

	fakeBin := writeFakeKubectl(t, forbidMutatingOrSecretKubectl+`
case "$*" in
  *"get pods"*)
    echo '{"items":[]}'
    ;;
  *"get cronjob nightly-retention"*)
    cat <<'EOF'
{"metadata":{"name":"nightly-retention","namespace":"prod","uid":"cj-uid-1"},
 "spec":{"suspend":false,"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"worker","image":"registry.test/app@`+d1+`"}]}}}}}}
EOF
    ;;
  *"get cronjob mutable-job"*)
    cat <<'EOF'
{"metadata":{"name":"mutable-job","namespace":"prod","uid":"cj-uid-2"},
 "spec":{"suspend":true,"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"worker","image":"registry.test/job:v1.2.3"}]}}}}}}
EOF
    ;;
  *"get cronjobs"*)
    cat <<'EOF'
{"items":[
  {"metadata":{"name":"nightly-retention","namespace":"prod","uid":"cj-uid-1"},
   "spec":{"suspend":false,"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"worker","image":"registry.test/app@`+d1+`"}]}}}}}},
  {"metadata":{"name":"mutable-job","namespace":"prod","uid":"cj-uid-2"},
   "spec":{"suspend":true,"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"worker","image":"registry.test/job:v1.2.3"}]}}}}}}
]}
EOF
    ;;
  *"get deployment dr-worker"*)
    cat <<'EOF'
{"metadata":{"name":"dr-worker","namespace":"prod","uid":"dep-uid-1"},
 "spec":{"replicas":0,"template":{"spec":{"containers":[{"name":"worker","image":"registry.test/dr@`+d2+`"}]}}}}
EOF
    ;;
  *"get deployment broken-live"*)
    cat <<'EOF'
{"metadata":{"name":"broken-live","namespace":"prod","uid":"dep-uid-2"},
 "spec":{"replicas":3,"template":{"spec":{"containers":[{"name":"api","image":"registry.test/api@`+d2+`"}]}}}}
EOF
    ;;
  *"get deployments"*)
    cat <<'EOF'
{"items":[
  {"metadata":{"name":"dr-worker","namespace":"prod","uid":"dep-uid-1"},
   "spec":{"replicas":0,"template":{"spec":{"containers":[{"name":"worker","image":"registry.test/dr@`+d2+`"}]}}}},
  {"metadata":{"name":"broken-live","namespace":"prod","uid":"dep-uid-2"},
   "spec":{"replicas":3,"template":{"spec":{"containers":[{"name":"api","image":"registry.test/api@`+d2+`"}]}}}}
]}
EOF
    ;;
  *"get statefulsets"*)
    echo '{"items":[]}'
    ;;
  *"get jobs"*)
    echo '{"items":[]}'
    ;;
  *"get nodes"*)
    echo '{"items":[{"status":{"conditions":[{"type":"Ready","status":"True"}],"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}]}'
    ;;
  *)
    echo "unexpected args: $*" >&2; exit 1 ;;
esac
`)
	opts := Options{KubectlBin: fakeBin}

	// Targeted pinned CronJob -> configured_digest.
	rep, err := DiscoverTargetsWithOptions(context.Background(), "", "prod", DiscoveryOptions{
		TargetedWorkload:    "cronjob/nightly-retention",
		ResolveTemplateTags: true,
	}, opts)
	if err != nil {
		t.Fatalf("targeted pinned cronjob: %v", err)
	}
	if len(rep.Targets) != 1 {
		t.Fatalf("want 1 target, got %d: %+v", len(rep.Targets), rep.Targets)
	}
	got := rep.Targets[0]
	if got.EvidenceLevel != "configured_digest" || !got.Verifiable || !got.IsCronJob || got.Platform != "" || len(got.FallbackPlatforms) != 1 || got.FallbackPlatforms[0] != "linux/amd64" {
		t.Fatalf("unexpected pinned cronjob target: %+v", got)
	}

	// Targeted suspended mutable-tag CronJob: included even when suspended;
	// tag resolution on -> registry_verified, off -> unresolved/mutable_tag_unverified.
	rep, err = DiscoverTargetsWithOptions(context.Background(), "", "prod", DiscoveryOptions{
		TargetedWorkload:    "cronjob/mutable-job",
		ResolveTemplateTags: true,
	}, opts)
	if err != nil || len(rep.Targets) != 1 || rep.Targets[0].EvidenceLevel != "registry_verified" || !rep.Targets[0].Suspended {
		t.Fatalf("targeted mutable cronjob resolved: err=%v targets=%+v", err, rep.Targets)
	}
	rep, err = DiscoverTargetsWithOptions(context.Background(), "", "prod", DiscoveryOptions{
		TargetedWorkload:    "cronjob/mutable-job",
		ResolveTemplateTags: false,
	}, opts)
	if err != nil || len(rep.Targets) != 1 || rep.Targets[0].EvidenceLevel != "unresolved" || rep.Targets[0].UnresolvedReason != "mutable_tag_unverified" {
		t.Fatalf("targeted mutable cronjob disabled: err=%v targets=%+v", err, rep.Targets)
	}

	// Targeted scaled-to-zero Deployment -> configured_digest; replicas=3 with 0 pods -> no fallback.
	rep, err = DiscoverTargetsWithOptions(context.Background(), "", "prod", DiscoveryOptions{
		TargetedWorkload:    "deployment/dr-worker",
		ResolveTemplateTags: true,
	}, opts)
	if err != nil || len(rep.Targets) != 1 || rep.Targets[0].EvidenceLevel != "configured_digest" || rep.Targets[0].Workload != "deployment/dr-worker" {
		t.Fatalf("targeted dr-worker: err=%v targets=%+v", err, rep.Targets)
	}
	rep, err = DiscoverTargetsWithOptions(context.Background(), "", "prod", DiscoveryOptions{
		TargetedWorkload:    "deployment/broken-live",
		ResolveTemplateTags: true,
	}, opts)
	if err != nil || len(rep.Targets) != 0 {
		t.Fatalf("replicas=3 deployment with 0 pods must not fall back to template: err=%v targets=%+v", err, rep.Targets)
	}

	// Fleet --include-cronjobs skips suspended by default; --include-suspended includes it.
	rep, err = DiscoverTargetsWithOptions(context.Background(), "", "", DiscoveryOptions{
		IncludeCronJobs:   true,
		IncludeScaledZero: true,
	}, opts)
	if err != nil {
		t.Fatalf("fleet cronjobs+scaled-zero: %v", err)
	}
	if len(rep.Targets) != 2 {
		t.Fatalf("want 2 fleet targets (nightly-retention + dr-worker, skipping suspended & replicas=3), got %d: %+v", len(rep.Targets), rep.Targets)
	}
	rep, err = DiscoverTargetsWithOptions(context.Background(), "", "", DiscoveryOptions{
		IncludeCronJobs:  true,
		IncludeSuspended: true,
	}, opts)
	if err != nil || len(rep.Targets) != 2 {
		t.Fatalf("fleet include-suspended: err=%v targets=%+v", err, rep.Targets)
	}
}

func TestDiscoverTargetsWithOptions_CompletedPodUIDAndTemplateParity(t *testing.T) {
	dOld := "sha256:" + strings.Repeat("1", 64)
	dNew := "sha256:" + strings.Repeat("2", 64)
	dTemplate := "sha256:" + strings.Repeat("3", 64)

	fakeBin := writeFakeKubectl(t, forbidMutatingOrSecretKubectl+`
case "$*" in
  *"status.phase!=Succeeded"*)
    echo '{"items":[]}'
    ;;
  *"status.phase!=Running"*)
    cat <<'EOF'
{"items":[
  {"metadata":{"name":"reconcile-old-pod","namespace":"prod","ownerReferences":[{"kind":"Job","name":"reconcile-job-1","uid":"job-uid-1","controller":true}]},
   "spec":{"nodeName":"node-amd64","containers":[{"name":"worker","image":"registry.test/reconcile:v1"}]},
   "status":{"phase":"Succeeded","startTime":"2026-12-26T01:00:00Z",
     "containerStatuses":[{"name":"worker","image":"registry.test/reconcile:v1","imageID":"containerd://registry.test/reconcile@`+dOld+`","state":{"terminated":{"finishedAt":"2026-12-26T01:05:00Z"}}}]}},
  {"metadata":{"name":"reconcile-new-pod","namespace":"prod","ownerReferences":[{"kind":"Job","name":"reconcile-job-2","uid":"job-uid-2","controller":true}]},
   "spec":{"nodeName":"node-arm64","containers":[{"name":"worker","image":"registry.test/reconcile:v1"}]},
   "status":{"phase":"Succeeded","startTime":"2026-12-26T02:00:00Z",
     "containerStatuses":[{"name":"worker","image":"registry.test/reconcile:v1","imageID":"containerd://registry.test/reconcile@`+dNew+`","state":{"terminated":{"finishedAt":"2026-12-26T02:05:00Z"}}}]}},
  {"metadata":{"name":"wrong-uid-pod","namespace":"prod","ownerReferences":[{"kind":"Job","name":"reconcile-job-3","uid":"job-uid-wrong","controller":true}]},
   "spec":{"nodeName":"node-amd64","containers":[{"name":"worker","image":"registry.test/reconcile:v1"}]},
   "status":{"phase":"Succeeded","startTime":"2026-12-26T03:00:00Z",
     "containerStatuses":[{"name":"worker","image":"registry.test/reconcile:v1","imageID":"containerd://registry.test/reconcile@`+dOld+`","state":{"terminated":{"finishedAt":"2026-12-26T03:05:00Z"}}}]}}
]}
EOF
    ;;
  *"get cronjob reconcile-match"*)
    cat <<'EOF'
{"metadata":{"name":"reconcile-match","namespace":"prod","uid":"cj-uid-match"},
 "spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"worker","image":"registry.test/reconcile:v1"}]}}}}}}
EOF
    ;;
  *"get cronjob reconcile-updated"*)
    cat <<'EOF'
{"metadata":{"name":"reconcile-updated","namespace":"prod","uid":"cj-uid-match"},
 "spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"worker","image":"registry.test/reconcile@`+dTemplate+`"}]}}}}}}
EOF
    ;;
  *"get cronjob reconcile-uid-mismatch"*)
    cat <<'EOF'
{"metadata":{"name":"reconcile-match","namespace":"prod","uid":"cj-uid-brand-new"},
 "spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"worker","image":"registry.test/reconcile:v1"}]}}}}}}
EOF
    ;;
  *"get jobs"*)
    cat <<'EOF'
{"items":[
  {"metadata":{"name":"reconcile-job-1","namespace":"prod","uid":"job-uid-1","ownerReferences":[{"kind":"CronJob","name":"reconcile-match","uid":"cj-uid-match","controller":true}]}},
  {"metadata":{"name":"reconcile-job-2","namespace":"prod","uid":"job-uid-2","ownerReferences":[{"kind":"CronJob","name":"reconcile-match","uid":"cj-uid-match","controller":true}]}},
  {"metadata":{"name":"reconcile-job-3","namespace":"prod","uid":"job-uid-3","ownerReferences":[{"kind":"CronJob","name":"reconcile-match","uid":"cj-uid-match","controller":true}]}},
  {"metadata":{"name":"reconcile-job-upd","namespace":"prod","uid":"job-uid-1","ownerReferences":[{"kind":"CronJob","name":"reconcile-updated","uid":"cj-uid-match","controller":true}]}}
]}
EOF
    ;;
  *"get node node-amd64"*)
    echo '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}'
    ;;
  *"get node node-arm64"*)
    echo '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"arm64"}}}'
    ;;
  *"get nodes"*)
    echo '{"items":[{"status":{"conditions":[{"type":"Ready","status":"True"}],"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}]}'
    ;;
  *)
    echo "unexpected args: $*" >&2; exit 1 ;;
esac
`)
	opts := Options{KubectlBin: fakeBin}

	// (a) Matching template picks newest valid Succeeded pod (dNew on node-arm64), ignoring wrong-uid-pod.
	rep, err := DiscoverTargetsWithOptions(context.Background(), "", "prod", DiscoveryOptions{
		TargetedWorkload:    "cronjob/reconcile-match",
		ResolveTemplateTags: false,
	}, opts)
	if err != nil || len(rep.Targets) != 1 {
		t.Fatalf("completed_pod match: err=%v targets=%+v", err, rep.Targets)
	}
	got := rep.Targets[0]
	if got.EvidenceLevel != "completed_pod" || got.ImageRef != "registry.test/reconcile@"+dNew || got.Platform != "linux/arm64" {
		t.Fatalf("want newest valid completed_pod dNew on linux/arm64, got: %+v", got)
	}

	// (b) Updated jobTemplate ignores stale completed pod and falls through to configured_digest.
	rep, err = DiscoverTargetsWithOptions(context.Background(), "", "prod", DiscoveryOptions{
		TargetedWorkload:    "cronjob/reconcile-updated",
		ResolveTemplateTags: false,
	}, opts)
	if err != nil || len(rep.Targets) != 1 {
		t.Fatalf("updated template: err=%v targets=%+v", err, rep.Targets)
	}
	if rep.Targets[0].EvidenceLevel != "configured_digest" || rep.Targets[0].ImageRef != "registry.test/reconcile@"+dTemplate {
		t.Fatalf("want configured_digest on updated template, got: %+v", rep.Targets[0])
	}

	// (c) Recreated CronJob with different UID must reject old Jobs' pods and not emit completed_pod.
	rep, err = DiscoverTargetsWithOptions(context.Background(), "", "prod", DiscoveryOptions{
		TargetedWorkload:    "cronjob/reconcile-uid-mismatch",
		ResolveTemplateTags: false,
	}, opts)
	if err != nil || len(rep.Targets) != 1 {
		t.Fatalf("uid mismatch: err=%v targets=%+v", err, rep.Targets)
	}
	if rep.Targets[0].EvidenceLevel != "unresolved" || rep.Targets[0].UnresolvedReason != "mutable_tag_unverified" {
		t.Fatalf("UID-mismatched CronJob must ignore old completed pods, got: %+v", rep.Targets[0])
	}

	// (d) Missing pod spec.containers or missing owner UIDs must never emit completed_pod;
	// explicit --platform with denied get node allows unknown-node completed pod for OCI verification.
	fakeF7F8 := writeFakeKubectl(t, forbidMutatingOrSecretKubectl+`
case "$*" in
  *"status.phase!=Succeeded"*) echo '{"items":[]}' ;;
  *"status.phase!=Running"*)
    cat <<'EOF'
{"items":[
  {"metadata":{"name":"no-spec-pod","namespace":"prod","ownerReferences":[{"kind":"Job","name":"j-nospec","uid":"j-uid-1","controller":true}]},
   "spec":{"nodeName":"node-amd64"},
   "status":{"phase":"Succeeded","containerStatuses":[{"name":"worker","image":"registry.test/reconcile:v1","imageID":"containerd://registry.test/reconcile@`+dNew+`"}]}},
  {"metadata":{"name":"no-uid-pod","namespace":"prod","ownerReferences":[{"kind":"Job","name":"j-nouid","controller":true}]},
   "spec":{"nodeName":"node-amd64","containers":[{"name":"worker","image":"registry.test/reconcile:v1"}]},
   "status":{"phase":"Succeeded","containerStatuses":[{"name":"worker","image":"registry.test/reconcile:v1","imageID":"containerd://registry.test/reconcile@`+dNew+`"}]}},
  {"metadata":{"name":"denied-node-pod","namespace":"prod","ownerReferences":[{"kind":"Job","name":"j-denied","uid":"j-uid-3","controller":true}]},
   "spec":{"nodeName":"ephemeral-node","containers":[{"name":"worker","image":"registry.test/reconcile:v1"}]},
   "status":{"phase":"Succeeded","containerStatuses":[{"name":"worker","image":"registry.test/reconcile:v1","imageID":"containerd://registry.test/reconcile@`+dNew+`"}]}}
]}
EOF
    ;;
  *"get cronjob cj-nospec"*)
    echo '{"metadata":{"name":"cj-nospec","namespace":"prod","uid":"cj-1"},"spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"worker","image":"registry.test/reconcile:v1"}]}}}}}}'
    ;;
  *"get cronjob cj-nouid"*)
    echo '{"metadata":{"name":"cj-nouid","namespace":"prod","uid":"cj-2"},"spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"worker","image":"registry.test/reconcile:v1"}]}}}}}}'
    ;;
  *"get cronjob cj-denied-node"*)
    echo '{"metadata":{"name":"cj-denied-node","namespace":"prod","uid":"cj-3"},"spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"worker","image":"registry.test/reconcile:v1"}]}}}}}}'
    ;;
  *"get jobs"*)
    cat <<'EOF'
{"items":[
  {"metadata":{"name":"j-nospec","namespace":"prod","uid":"j-uid-1","ownerReferences":[{"kind":"CronJob","name":"cj-nospec","uid":"cj-1","controller":true}]}},
  {"metadata":{"name":"j-nouid","namespace":"prod","uid":"j-uid-2","ownerReferences":[{"kind":"CronJob","name":"cj-nouid","uid":"cj-2","controller":true}]}},
  {"metadata":{"name":"j-denied","namespace":"prod","uid":"j-uid-3","ownerReferences":[{"kind":"CronJob","name":"cj-denied-node","uid":"cj-3","controller":true}]}}
]}
EOF
    ;;
  *"get node "*|*"get nodes"*)
    echo 'Error from server (Forbidden): nodes is forbidden' >&2; exit 1
    ;;
  *) echo "unexpected args: $*" >&2; exit 1 ;;
esac
`)
	fOpts := Options{KubectlBin: fakeF7F8}
	for _, cjName := range []string{"cj-nospec", "cj-nouid"} {
		r, rerr := DiscoverTargetsWithOptions(context.Background(), "", "prod", DiscoveryOptions{
			TargetedWorkload: "cronjob/" + cjName,
		}, fOpts)
		if rerr != nil || len(r.Targets) != 1 || r.Targets[0].EvidenceLevel != "unresolved" {
			t.Fatalf("%s must reject incomplete provenance and not emit completed_pod: err=%v targets=%+v", cjName, rerr, r.Targets)
		}
	}
	r, rerr := DiscoverTargetsWithOptions(context.Background(), "", "prod", DiscoveryOptions{
		TargetedWorkload:  "cronjob/cj-denied-node",
		RequestedPlatform: "linux/amd64",
	}, fOpts)
	if rerr != nil || len(r.Targets) != 1 || r.Targets[0].EvidenceLevel != "completed_pod" || r.Targets[0].Platform != "linux/amd64" {
		t.Fatalf("explicit --platform with denied get node must preserve completed_pod for OCI verification: err=%v targets=%+v", rerr, r.Targets)
	}

	// (e) Newer completed pod on a deleted/unknown node must NOT be overridden by an older pod on a surviving node.
	fakeF15 := writeFakeKubectl(t, forbidMutatingOrSecretKubectl+`
case "$*" in
  *"status.phase!=Succeeded"*) echo '{"items":[]}' ;;
  *"status.phase!=Running"*)
    cat <<'EOF'
{"items":[
  {"metadata":{"name":"older-surviving-pod","namespace":"prod","ownerReferences":[{"kind":"Job","name":"j-old","uid":"j-old-uid","controller":true}]},
   "spec":{"nodeName":"node-amd64","containers":[{"name":"worker","image":"registry.test/reconcile:v1"}]},
   "status":{"phase":"Succeeded","startTime":"2026-12-26T01:00:00Z","containerStatuses":[{"name":"worker","image":"registry.test/reconcile:v1","imageID":"containerd://registry.test/reconcile@`+dOld+`","state":{"terminated":{"finishedAt":"2026-12-26T01:05:00Z"}}}]}},
  {"metadata":{"name":"newer-deleted-node-pod","namespace":"prod","ownerReferences":[{"kind":"Job","name":"j-new","uid":"j-new-uid","controller":true}]},
   "spec":{"nodeName":"deleted-node","containers":[{"name":"worker","image":"registry.test/reconcile:v1"}]},
   "status":{"phase":"Succeeded","startTime":"2026-12-26T03:00:00Z","containerStatuses":[{"name":"worker","image":"registry.test/reconcile:v1","imageID":"containerd://registry.test/reconcile@`+dNew+`","state":{"terminated":{"finishedAt":"2026-12-26T03:05:00Z"}}}]}}
]}
EOF
    ;;
  *"get cronjob cj-f15"*)
    echo '{"metadata":{"name":"cj-f15","namespace":"prod","uid":"cj-15"},"spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"worker","image":"registry.test/reconcile:v1"}]}}}}}}'
    ;;
  *"get jobs"*)
    cat <<'EOF'
{"items":[
  {"metadata":{"name":"j-old","namespace":"prod","uid":"j-old-uid","ownerReferences":[{"kind":"CronJob","name":"cj-f15","uid":"cj-15","controller":true}]}},
  {"metadata":{"name":"j-new","namespace":"prod","uid":"j-new-uid","ownerReferences":[{"kind":"CronJob","name":"cj-f15","uid":"cj-15","controller":true}]}}
]}
EOF
    ;;
  *"get node node-amd64"*) echo '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}' ;;
  *"get node deleted-node"*) echo 'Error from server (NotFound): nodes "deleted-node" not found' >&2; exit 1 ;;
  *) echo "unexpected args: $*" >&2; exit 1 ;;
esac
`)
	r, rerr = DiscoverTargetsWithOptions(context.Background(), "", "prod", DiscoveryOptions{
		TargetedWorkload:  "cronjob/cj-f15",
		RequestedPlatform: "linux/amd64",
	}, Options{KubectlBin: fakeF15})
	if rerr != nil || len(r.Targets) != 1 || r.Targets[0].EvidenceLevel != "completed_pod" || r.Targets[0].ImageRef != "registry.test/reconcile@"+dNew {
		t.Fatalf("must preserve newer deleted-node completion (dNew) over older surviving-node completion (dOld): err=%v targets=%+v", rerr, r.Targets)
	}
}

func TestDiscoverTargetsWithOptions_RunningPrecedenceAndRBACDenial(t *testing.T) {
	dRun := "sha256:" + strings.Repeat("4", 64)
	dTpl := "sha256:" + strings.Repeat("5", 64)

	// Case 1: Active running CronJob pod wins over controller template (no duplicate).
	fakeRun := writeFakeKubectl(t, forbidMutatingOrSecretKubectl+`
case "$*" in
  *"status.phase!=Succeeded"*)
    cat <<'EOF'
{"items":[
  {"metadata":{"name":"nightly-28901-aaa","namespace":"prod","ownerReferences":[{"kind":"Job","name":"nightly-28901","uid":"job-uid-1","controller":true}]},
   "spec":{"nodeName":"node-amd64"},
   "status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],
     "containerStatuses":[{"name":"worker","image":"registry.test/app:v1","imageID":"containerd://registry.test/app@`+dRun+`","ready":true}]}}
]}
EOF
    ;;
  *"status.phase!=Running"*)
    echo '{"items":[]}'
    ;;
  *"get jobs"*)
    cat <<'EOF'
{"items":[
  {"metadata":{"name":"nightly-28901","namespace":"prod","uid":"job-uid-1","ownerReferences":[{"kind":"CronJob","name":"nightly","uid":"cj-uid-1","controller":true}]}}
]}
EOF
    ;;
  *"get cronjobs"*)
    cat <<'EOF'
{"items":[
  {"metadata":{"name":"nightly","namespace":"prod","uid":"cj-uid-1"},
   "spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"worker","image":"registry.test/app@`+dTpl+`"}]}}}}}}
]}
EOF
    ;;
  *"get node node-amd64"*)
    echo '{"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}'
    ;;
  *"get nodes"*)
    echo '{"items":[{"status":{"conditions":[{"type":"Ready","status":"True"}],"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}]}'
    ;;
  *)
    echo "unexpected args: $*" >&2; exit 1 ;;
esac
`)
	rep, err := DiscoverTargetsWithOptions(context.Background(), "", "", DiscoveryOptions{
		IncludeCronJobs: true,
	}, Options{KubectlBin: fakeRun})
	if err != nil {
		t.Fatalf("running precedence: %v", err)
	}
	if len(rep.Targets) != 1 || rep.Targets[0].EvidenceLevel != "running" || rep.Targets[0].ImageRef != "registry.test/app@"+dRun {
		t.Fatalf("running pod must win without template duplicate: %+v", rep.Targets)
	}

	// Case 2: batch/cronjobs RBAC Forbidden marks report Degraded so callers suppress pruning.
	fakeDenied := writeFakeKubectl(t, forbidMutatingOrSecretKubectl+`
case "$*" in
  *"get pods"*)
    echo '{"items":[]}'
    ;;
  *"get cronjobs"*)
    echo 'Error from server (Forbidden): cronjobs.batch is forbidden' >&2
    exit 1
    ;;
  *)
    echo "unexpected args: $*" >&2; exit 1 ;;
esac
`)
	rep, err = DiscoverTargetsWithOptions(context.Background(), "", "", DiscoveryOptions{
		IncludeCronJobs: true,
	}, Options{KubectlBin: fakeDenied})
	if err != nil {
		t.Fatalf("cronjobs RBAC denial should return degraded report, not fatal error: %v", err)
	}
	if !rep.Degraded || rep.ControllerLookupErrs == 0 {
		t.Fatalf("cronjobs RBAC denial must set Degraded=true and ControllerLookupErrs>0: %+v", rep)
	}

	// Case 3: Targeted RBAC Forbidden on get cronjob must propagate error (not return empty).
	fakeTargetedDenied := writeFakeKubectl(t, forbidMutatingOrSecretKubectl+`
case "$*" in
  *"get pods"*) echo '{"items":[]}' ;;
  *"get cronjob forbidden-job"*)
    echo 'Error from server (Forbidden): cronjobs.batch "forbidden-job" is forbidden' >&2
    exit 1
    ;;
  *"get cronjob missing-job"*)
    echo 'Error from server (NotFound): cronjobs.batch "missing-job" not found' >&2
    exit 1
    ;;
  *) echo "unexpected args: $*" >&2; exit 1 ;;
esac
`)
	if _, err := DiscoverTargetsWithOptions(context.Background(), "", "prod", DiscoveryOptions{
		TargetedWorkload: "cronjob/forbidden-job",
	}, Options{KubectlBin: fakeTargetedDenied}); err == nil {
		t.Fatal("targeted cronjob RBAC Forbidden must return an error")
	}
	if rep, err := DiscoverTargetsWithOptions(context.Background(), "", "prod", DiscoveryOptions{
		TargetedWorkload: "cronjob/missing-job",
	}, Options{KubectlBin: fakeTargetedDenied}); err != nil || len(rep.Targets) != 0 {
		t.Fatalf("targeted cronjob NotFound should return empty targets without error: rep=%+v err=%v", rep, err)
	}

	// Case 4: Bare sha256:... template image must be unresolved/unverifiable_image_id even with ResolveTemplateTags=true.
	ev, reason, ref, ok := classifyTemplateImage("sha256:"+strings.Repeat("a", 64), true)
	if ev != "unresolved" || reason != "unverifiable_image_id" || ref != "" || ok {
		t.Fatalf("bare sha256 template ref must be unverifiable_image_id, got (%q,%q,%q,%v)", ev, reason, ref, ok)
	}
}
