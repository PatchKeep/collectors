package collect

import (
	"reflect"
	"slices"
	"testing"

	"github.com/PatchKeep/collectors/internal/k8s"
)

func TestSelectSyncTargets(t *testing.T) {
	app := k8s.Target{Workload: "Deployment/api", Container: "app", Platform: "linux/amd64", ImageRef: "first"}
	rollout := app
	rollout.ImageRef = "second"
	initTask := k8s.Target{Workload: app.Workload, Container: "setup", IsInit: true, Platform: "linux/arm64"}
	sidecar := k8s.Target{Workload: app.Workload, Container: "proxy", IsInit: true, IsNativeSidecar: true, NodePlatformUnknown: true}
	other := k8s.Target{Workload: "Deployment/web", Container: "app", Platform: "linux/arm64"}
	overridden := sidecar
	overridden.Platform = "linux/arm64"

	targets := []k8s.Target{app, initTask, sidecar, other, rollout}
	for _, tc := range []struct {
		name, workload, container, platform string
		includeInit                         bool
		want                                []k8s.Target
	}{
		{"fleet includes init", "", "", "", true, targets},
		{"fleet keeps native sidecars", "  ", "", "", false, []k8s.Target{app, sidecar, other, rollout}},
		{"target skips unnamed init", " deployment/API ", "", "", true, []k8s.Target{app, sidecar, rollout}},
		{"target names init", app.Workload, "setup", "", false, []k8s.Target{initTask}},
		{"container match is exact", app.Workload, "APP", "", true, nil},
		{"platform only fills missing values", app.Workload, "", " LINUX/ARM64 ", true, []k8s.Target{overridden}},
		{"keep both rollout digests", app.Workload, "app", "linux/amd64", true, []k8s.Target{app, rollout}},
		{"no workload match", "deployment/unknown", "", "", true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := slices.Clone(targets)
			got := selectSyncTargets(input, tc.workload, tc.container, tc.platform, tc.includeInit)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("selected %+v, want %+v", got, tc.want)
			}
			if !reflect.DeepEqual(input, targets) {
				t.Fatal("selection modified discovery results")
			}
		})
	}
}
