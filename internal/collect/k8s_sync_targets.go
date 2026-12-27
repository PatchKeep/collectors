package collect

import (
	"strings"

	"github.com/PatchKeep/collectors/internal/k8s"
)

// selectSyncTargets preserves discovery order and keeps duplicate identities
// for the caller to check for conflicting digests before uploading.
func selectSyncTargets(targets []k8s.Target, workload, containerName, platform string, includeInitContainer bool) []k8s.Target {
	var selected []k8s.Target
	wantWorkload := strings.ToLower(strings.TrimSpace(workload))
	wantPlat := strings.ToLower(strings.TrimSpace(platform))
	targeted := wantWorkload != ""
	for _, t := range targets {
		// In targeted mode, skip one-shot init containers unless explicitly requested via --container;
		// in fleet mode, respect --include-init-containers (default true).
		if t.IsInit && !t.IsNativeSidecar {
			if targeted && (containerName == "" || t.Container != containerName) {
				continue
			}
			if !targeted && !includeInitContainer {
				continue
			}
		}
		if targeted && strings.ToLower(t.Workload) != wantWorkload {
			continue
		}
		if containerName != "" && t.Container != containerName {
			continue
		}
		if wantPlat != "" && strings.ToLower(t.Platform) != wantPlat {
			// When node lookup was denied (t.Platform == ""), allow requested platform override.
			if t.Platform != "" {
				continue
			}
			t.Platform = wantPlat
		}
		selected = append(selected, t)
	}
	return selected
}
