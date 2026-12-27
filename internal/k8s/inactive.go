package k8s

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// DiscoveryOptions controls optional inactive-workload discovery (idle CronJobs,
// Jobs, and scaled-to-zero Deployments/StatefulSets) alongside live running pods.
type DiscoveryOptions struct {
	IncludeKubeSystem   bool
	IncludeCronJobs     bool
	IncludeScaledZero   bool
	IncludeSuspended    bool
	TargetedWorkload    string // e.g. "cronjob/nightly-retention", "deployment/dr-worker"
	RequestedContainer  string // explicit --container name (targeted mode)
	RequestedPlatform   string // explicit --platform os/arch
	ResolveTemplateTags bool
}

type kubePodTemplateSpec struct {
	Spec kubePodSpec `json:"spec"`
}

type kubeCronJob struct {
	Metadata kubeObjectMeta `json:"metadata"`
	Spec     struct {
		Suspend     *bool `json:"suspend"`
		JobTemplate struct {
			Spec struct {
				Template kubePodTemplateSpec `json:"template"`
			} `json:"spec"`
		} `json:"jobTemplate"`
	} `json:"spec"`
}

type kubeJob struct {
	Metadata kubeObjectMeta `json:"metadata"`
	Spec     struct {
		Template kubePodTemplateSpec `json:"template"`
	} `json:"spec"`
}

type kubeScalableController struct {
	Metadata kubeObjectMeta `json:"metadata"`
	Spec     struct {
		Replicas *int32              `json:"replicas"`
		Template kubePodTemplateSpec `json:"template"`
	} `json:"spec"`
}

type inactiveController struct {
	Namespace string
	Kind      string // "cronjob", "job", "deployment", "statefulset"
	Name      string
	UID       string
	Suspended bool
	Template  kubePodSpec
}

func (c inactiveController) workload() string {
	return c.Kind + "/" + c.Name
}

func isKubectlNotFound(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "notfound") || strings.Contains(msg, "not found")
}

// DiscoverTargetsWithOptions lists running Ready targets and, when requested
// via DiscoveryOptions, discovers inactive CronJobs, Jobs, and scaled-to-zero
// Deployments/StatefulSets using strictly read-only kubectl calls.
//
// Resolution strictly follows:
//
//	running -> completed_pod -> configured_digest -> registry_verified -> unresolved
func DiscoverTargetsWithOptions(ctx context.Context, contextName, namespace string, discOpts DiscoveryOptions, opts Options) (DiscoveryReport, error) {
	report, err := DiscoverTargetsDetailed(ctx, contextName, namespace, discOpts.IncludeKubeSystem, opts)
	if err != nil {
		return DiscoveryReport{}, err
	}

	wantWorkload := strings.ToLower(strings.TrimSpace(discOpts.TargetedWorkload))
	reqContainer := discOpts.RequestedContainer
	reqPlat := strings.ToLower(strings.TrimSpace(discOpts.RequestedPlatform))
	targeted := wantWorkload != ""
	if !targeted && !discOpts.IncludeCronJobs && !discOpts.IncludeScaledZero {
		return report, nil
	}

	// Track running targets both per (ns, workload, container, platform) for
	// mixed-arch fleet precedence and per (ns, workload, container) so targeted
	// syncs without --platform never emit ambiguous template duplicates for a
	// container already satisfied by running evidence.
	type runningPlatKey struct {
		ns        string
		workload  string
		container string
		platform  string
	}
	type runningContainerKey struct {
		ns        string
		workload  string
		container string
	}
	runningByPlat := map[runningPlatKey]bool{}
	runningByContainer := map[runningContainerKey]bool{}
	targetedHasExactRunning := false
	for _, t := range report.Targets {
		wl := strings.ToLower(t.Workload)
		plat := strings.ToLower(strings.TrimSpace(t.Platform))
		runningByPlat[runningPlatKey{
			ns:        t.Namespace,
			workload:  wl,
			container: t.Container,
			platform:  plat,
		}] = true
		runningByContainer[runningContainerKey{
			ns:        t.Namespace,
			workload:  wl,
			container: t.Container,
		}] = true
		if targeted && (namespace == "" || t.Namespace == namespace) && wl == wantWorkload {
			containerMatch := reqContainer == "" || t.Container == reqContainer
			platMatch := reqPlat == "" || plat == reqPlat
			if containerMatch && platMatch {
				targetedHasExactRunning = true
			}
		}
	}
	// Short-circuit before fetching the controller when the requested
	// (workload, container, platform) already has a matching running pod and no
	// unrequested template container can be missed.
	if targeted && targetedHasExactRunning {
		kind, _, _ := strings.Cut(wantWorkload, "/")
		if reqContainer != "" || (kind != "cronjob" && kind != "job") {
			return report, nil
		}
	}

	var controllers []inactiveController
	needCompletedPods := false
	needJobsList := false

	if targeted {
		kind, name, ok := strings.Cut(wantWorkload, "/")
		if !ok || kind == "" || name == "" {
			return report, nil
		}
		if validateArg(namespace) != nil || validateArg(name) != nil {
			return report, nil
		}
		switch kind {
		case "cronjob":
			cj, cerr := fetchCronJob(ctx, contextName, namespace, name, opts)
			if cerr != nil {
				// Preserve matching running targets when optional controller
				// enrichment fails (e.g. legacy ClusterRole without get cronjobs).
				if targetedHasExactRunning || isKubectlNotFound(cerr) {
					return report, nil
				}
				return DiscoveryReport{}, cerr
			}
			controllers = append(controllers, inactiveController{
				Namespace: nsOrDefault(cj.Metadata.Namespace, namespace),
				Kind:      "cronjob",
				Name:      nameOrDefault(cj.Metadata.Name, name),
				UID:       cj.Metadata.UID,
				Suspended: cj.Spec.Suspend != nil && *cj.Spec.Suspend,
				Template:  cj.Spec.JobTemplate.Spec.Template.Spec,
			})
			needCompletedPods = true
			needJobsList = true
		case "job":
			j, jerr := fetchJob(ctx, contextName, namespace, name, opts)
			if jerr != nil {
				if targetedHasExactRunning || isKubectlNotFound(jerr) {
					return report, nil
				}
				return DiscoveryReport{}, jerr
			}
			controllers = append(controllers, inactiveController{
				Namespace: nsOrDefault(j.Metadata.Namespace, namespace),
				Kind:      "job",
				Name:      nameOrDefault(j.Metadata.Name, name),
				UID:       j.Metadata.UID,
				Template:  j.Spec.Template.Spec,
			})
			needCompletedPods = true
		case "deployment", "statefulset":
			sc, serr := fetchScalableController(ctx, contextName, namespace, kind, name, opts)
			if serr != nil {
				if isKubectlNotFound(serr) {
					return report, nil
				}
				return DiscoveryReport{}, serr
			}
			// Only fall back to controller template when intentionally scaled to 0.
			if sc.Spec.Replicas != nil && *sc.Spec.Replicas == 0 {
				controllers = append(controllers, inactiveController{
					Namespace: nsOrDefault(sc.Metadata.Namespace, namespace),
					Kind:      kind,
					Name:      nameOrDefault(sc.Metadata.Name, name),
					UID:       sc.Metadata.UID,
					Template:  sc.Spec.Template.Spec,
				})
			}
		default:
			return report, nil
		}
	} else {
		if discOpts.IncludeCronJobs {
			cjs, cerr := fetchCronJobs(ctx, contextName, namespace, opts)
			if cerr != nil {
				report.ControllerLookupErrs++
				report.Degraded = true
			} else {
				for _, cj := range cjs {
					ns := nsOrDefault(cj.Metadata.Namespace, namespace)
					if namespace == "" && !discOpts.IncludeKubeSystem && ns == "kube-system" {
						continue
					}
					if cj.Metadata.Name == "" {
						continue
					}
					suspended := cj.Spec.Suspend != nil && *cj.Spec.Suspend
					if suspended && !discOpts.IncludeSuspended {
						report.SkippedSuspendedCronJobs++
						continue
					}
					controllers = append(controllers, inactiveController{
						Namespace: ns,
						Kind:      "cronjob",
						Name:      cj.Metadata.Name,
						UID:       cj.Metadata.UID,
						Suspended: suspended,
						Template:  cj.Spec.JobTemplate.Spec.Template.Spec,
					})
				}
				if len(controllers) > 0 {
					needCompletedPods = true
					needJobsList = true
				}
			}
		}
		if discOpts.IncludeScaledZero {
			for _, kind := range []string{"deployment", "statefulset"} {
				items, serr := fetchScalableControllers(ctx, contextName, namespace, kind, opts)
				if serr != nil {
					report.ControllerLookupErrs++
					report.Degraded = true
					continue
				}
				for _, sc := range items {
					ns := nsOrDefault(sc.Metadata.Namespace, namespace)
					if namespace == "" && !discOpts.IncludeKubeSystem && ns == "kube-system" {
						continue
					}
					if sc.Metadata.Name == "" || sc.Spec.Replicas == nil || *sc.Spec.Replicas != 0 {
						continue
					}
					controllers = append(controllers, inactiveController{
						Namespace: ns,
						Kind:      kind,
						Name:      sc.Metadata.Name,
						UID:       sc.Metadata.UID,
						Template:  sc.Spec.Template.Spec,
					})
				}
			}
		}
	}

	if len(controllers) == 0 {
		return report, nil
	}

	// Load completed pods and jobs once when resolving CronJob or Job targets.
	var (
		completedPods []kubePod
		jobsByNS      = map[string][]kubeJob{}
		nodeRes       = newOwnerResolver(ctx, contextName, opts)
	)
	if needCompletedPods {
		pods, perr := fetchCompletedPods(ctx, contextName, namespace, opts)
		if perr != nil {
			if targeted {
				if targetedHasExactRunning {
					return report, nil
				}
				return DiscoveryReport{}, perr
			}
			report.ControllerLookupErrs++
			report.Degraded = true
		} else {
			completedPods = pods
		}
	}
	if needJobsList {
		jobs, jerr := fetchJobs(ctx, contextName, namespace, opts)
		if jerr != nil {
			if targeted {
				if targetedHasExactRunning {
					return report, nil
				}
				return DiscoveryReport{}, jerr
			}
			report.ControllerLookupErrs++
			report.Degraded = true
		} else {
			for _, j := range jobs {
				ns := nsOrDefault(j.Metadata.Namespace, namespace)
				jobsByNS[ns] = append(jobsByNS[ns], j)
			}
		}
	}

	// Lazy cached cluster node platform lookup (at most one kubectl get nodes call).
	// Do NOT mark report.Degraded on denied get nodes here: single-arch images
	// resolve their verified platform from OCI config without needing nodes; the
	// caller degrades only if an actual platform ambiguity remains after OCI check.
	var (
		clusterPlatsLoaded bool
		clusterPlats       []string
		clusterNodesDenied bool
	)
	getClusterPlatforms := func() ([]string, bool) {
		if !clusterPlatsLoaded {
			clusterPlatsLoaded = true
			plats, nerr := fetchClusterNodePlatforms(ctx, contextName, opts)
			if nerr != nil || len(plats) == 0 {
				clusterNodesDenied = true
			} else {
				clusterPlats = plats
			}
		}
		return clusterPlats, clusterNodesDenied
	}

	// fallbackPlatformsForTemplate computes Steps 4-5 (nodeSelector -> cluster nodes)
	// as fallback platforms used ONLY after Step 3 (single-arch OCI image config)
	// sees a multi-arch OCI Image Index, or when the image cannot be inspected.
	fallbackPlatformsForTemplate := func(tpl kubePodSpec) (fallbacks []string, nodeUnknown bool) {
		if nsPlat := nodeSelectorPlatform(tpl.NodeSelector); nsPlat != "" {
			return []string{nsPlat}, false
		}
		plats, denied := getClusterPlatforms()
		if denied || len(plats) == 0 {
			return nil, true
		}
		if len(plats) == 1 {
			return []string{plats[0]}, false
		}
		if targeted {
			// Mixed-arch cluster in targeted mode without --platform or nodeSelector:
			// single-arch manifests still resolve from OCI config; multi-arch indexes
			// fail closed as platform_unknown.
			return nil, true
		}
		return append([]string(nil), plats...), false
	}

	for _, ctrl := range controllers {
		wl := ctrl.workload()
		wlLower := strings.ToLower(wl)
		isCronJob := ctrl.Kind == "cronjob"
		var candidatePods []kubePod
		if needCompletedPods && (ctrl.Kind == "cronjob" || ctrl.Kind == "job") {
			candidatePods = findOwnedCompletedPods(ctrl, jobsByNS[ctrl.Namespace], completedPods)
		}

		addTemplateContainer := func(cs kubeContainerSpec, isInit bool) {
			if cs.Name == "" {
				return
			}
			// In targeted mode without explicit --platform, if this container is
			// already satisfied by a verified running pod, do not emit an ambiguous
			// template duplicate (prevents phantom /unknown targets on mixed-arch clusters).
			if targeted && reqPlat == "" && runningByContainer[runningContainerKey{ns: ctrl.Namespace, workload: wlLower, container: cs.Name}] {
				return
			}
			nativeSidecar := isInit && strings.EqualFold(strings.TrimSpace(cs.RestartPolicy), "Always")

			// Step 2: completed_pod (strict UID-verified ownerReferences + exact
			// pod-spec image parity), resolved per platform so a completed amd64 pod
			// never drops sibling arm64 discovery on a mixed-arch cluster.
			completedMatches := matchCompletedPodContainers(candidatePods, cs.Name, cs.Image, isInit, reqPlat, nodeRes)
			coveredPlats := map[string]bool{}
			hasCompletedAny := false
			for _, cm := range completedMatches {
				var plat string
				var fallbacks []string
				var nodeUnknown bool
				if cm.podNodeOK {
					plat = cm.podPlat
				} else if reqPlat != "" {
					plat = reqPlat
					nodeUnknown = true
				} else {
					if nsPlat := nodeSelectorPlatform(ctrl.Template.NodeSelector); nsPlat != "" {
						fallbacks = []string{nsPlat}
					} else {
						plats, denied := getClusterPlatforms()
						if !denied && len(plats) == 1 {
							fallbacks = []string{plats[0]}
						} else {
							nodeUnknown = true
						}
					}
				}
				if plat != "" {
					coveredPlats[plat] = true
					if runningByPlat[runningPlatKey{ns: ctrl.Namespace, workload: wlLower, container: cs.Name, platform: plat}] {
						continue
					}
				}
				hasCompletedAny = true
				report.Targets = append(report.Targets, Target{
					Context:             contextName,
					Namespace:           ctrl.Namespace,
					Workload:            wl,
					Container:           cs.Name,
					IsInit:              isInit,
					IsNativeSidecar:     nativeSidecar,
					IsCronJob:           isCronJob,
					Suspended:           ctrl.Suspended,
					EvidenceLevel:       "completed_pod",
					Platform:            plat,
					FallbackPlatforms:   fallbacks,
					NodePlatformUnknown: nodeUnknown,
					ImageRef:            cm.normRef,
					RawImageID:          cm.rawID,
					ImageSpec:           cs.Image,
					Verifiable:          true,
					PodCount:            0,
				})
				// In targeted mode, a single matching completed pod satisfies the target.
				if targeted {
					return
				}
			}

			// Steps 3-5: configured_digest / registry_verified / unresolved.
			evLevel, unresReason, imgRef, verifiable := classifyTemplateImage(cs.Image, discOpts.ResolveTemplateTags)
			if reqPlat != "" {
				if coveredPlats[reqPlat] || runningByPlat[runningPlatKey{ns: ctrl.Namespace, workload: wlLower, container: cs.Name, platform: reqPlat}] {
					return
				}
				report.Targets = append(report.Targets, Target{
					Context:          contextName,
					Namespace:        ctrl.Namespace,
					Workload:         wl,
					Container:        cs.Name,
					IsInit:           isInit,
					IsNativeSidecar:  nativeSidecar,
					IsCronJob:        isCronJob,
					Suspended:        ctrl.Suspended,
					EvidenceLevel:    evLevel,
					UnresolvedReason: unresReason,
					Platform:         reqPlat,
					ImageRef:         imgRef,
					ImageSpec:        cs.Image,
					Verifiable:       verifiable,
					PodCount:         0,
				})
				return
			}

			fallbacks, nodeUnknown := fallbackPlatformsForTemplate(ctrl.Template)
			// Filter out fallback platforms already covered by running or completed pods.
			var remainingFallbacks []string
			for _, p := range fallbacks {
				if coveredPlats[p] || runningByPlat[runningPlatKey{ns: ctrl.Namespace, workload: wlLower, container: cs.Name, platform: p}] {
					continue
				}
				remainingFallbacks = append(remainingFallbacks, p)
			}
			// If all known fallback platforms are already covered by running/completed
			// evidence, no template target is needed.
			if len(fallbacks) > 0 && len(remainingFallbacks) == 0 {
				return
			}
			// If a completed pod already satisfied the workload and cluster
			// architecture coverage is known with no uncovered sibling archs, stop here.
			// When nodeUnknown is true (e.g. list nodes denied in fleet mode), continue
			// into deferred OCI inspection so a multi-arch index suppresses pruning
			// while a single-arch image still merges cleanly with completed_pod.
			if hasCompletedAny && len(remainingFallbacks) == 0 && !nodeUnknown {
				return
			}

			if !verifiable {
				if len(remainingFallbacks) > 0 {
					for _, p := range remainingFallbacks {
						report.Targets = append(report.Targets, Target{
							Context:          contextName,
							Namespace:        ctrl.Namespace,
							Workload:         wl,
							Container:        cs.Name,
							IsInit:           isInit,
							IsNativeSidecar:  nativeSidecar,
							IsCronJob:        isCronJob,
							Suspended:        ctrl.Suspended,
							EvidenceLevel:    evLevel,
							UnresolvedReason: unresReason,
							Platform:         p,
							ImageSpec:        cs.Image,
							Verifiable:       false,
							PodCount:         0,
						})
					}
					return
				}
				report.Targets = append(report.Targets, Target{
					Context:             contextName,
					Namespace:           ctrl.Namespace,
					Workload:            wl,
					Container:           cs.Name,
					IsInit:              isInit,
					IsNativeSidecar:     nativeSidecar,
					IsCronJob:           isCronJob,
					Suspended:           ctrl.Suspended,
					EvidenceLevel:       evLevel,
					UnresolvedReason:    unresReason,
					Platform:            "",
					NodePlatformUnknown: true,
					ImageSpec:           cs.Image,
					Verifiable:          false,
					PodCount:            0,
				})
				return
			}

			// Verifiable template image with no explicit --platform: defer platform
			// assignment until Step 3 (single-arch OCI image config) runs before
			// falling back to uncovered nodeSelector / cluster architectures.
			report.Targets = append(report.Targets, Target{
				Context:             contextName,
				Namespace:           ctrl.Namespace,
				Workload:            wl,
				Container:           cs.Name,
				IsInit:              isInit,
				IsNativeSidecar:     nativeSidecar,
				IsCronJob:           isCronJob,
				Suspended:           ctrl.Suspended,
				EvidenceLevel:       evLevel,
				UnresolvedReason:    unresReason,
				Platform:            "",
				FallbackPlatforms:   remainingFallbacks,
				NodePlatformUnknown: nodeUnknown,
				ImageRef:            imgRef,
				ImageSpec:           cs.Image,
				Verifiable:          true,
				PodCount:            0,
			})
		}

		for _, cs := range ctrl.Template.Containers {
			addTemplateContainer(cs, false)
		}
		for _, cs := range ctrl.Template.InitContainers {
			addTemplateContainer(cs, true)
		}
	}

	sortTargets(report.Targets)
	return report, nil
}

func nsOrDefault(ns, fallback string) string {
	if strings.TrimSpace(ns) != "" {
		return ns
	}
	return fallback
}

func nameOrDefault(name, fallback string) string {
	if strings.TrimSpace(name) != "" {
		return name
	}
	return fallback
}

func nodeSelectorPlatform(sel map[string]string) string {
	if len(sel) == 0 {
		return ""
	}
	osVal := strings.ToLower(strings.TrimSpace(sel["kubernetes.io/os"]))
	if osVal == "" {
		osVal = strings.ToLower(strings.TrimSpace(sel["beta.kubernetes.io/os"]))
	}
	archVal := strings.ToLower(strings.TrimSpace(sel["kubernetes.io/arch"]))
	if archVal == "" {
		archVal = strings.ToLower(strings.TrimSpace(sel["beta.kubernetes.io/arch"]))
	}
	if osVal == "" || archVal == "" || strings.ContainsAny(osVal+archVal, " \t\r\n/") {
		return ""
	}
	return osVal + "/" + archVal
}

// classifyTemplateImage determines whether a controller pod-template image
// pins an immutable sha256 digest (configured_digest), uses a mutable tag
// (registry_verified when allowed, else unresolved/mutable_tag_unverified),
// or is malformed (unresolved/unverifiable_image_id).
func classifyTemplateImage(raw string, resolveTags bool) (evidenceLevel, unresolvedReason, imageRef string, verifiable bool) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, " \t\r\n") || strings.Contains(s, "://") || strings.HasPrefix(strings.ToLower(s), "sha256:") {
		return "unresolved", "unverifiable_image_id", "", false
	}
	if repoPart, digPart, hasAt := strings.Cut(s, "@"); hasAt {
		if repoPart == "" || !isValidSHA256(digPart) {
			return "unresolved", "unverifiable_image_id", "", false
		}
		return "configured_digest", "", s, true
	}
	if resolveTags {
		return "registry_verified", "", s, true
	}
	return "unresolved", "mutable_tag_unverified", "", false
}

// findOwnedCompletedPods returns completed pods strictly verified via non-empty
// matching controller ownerReferences UIDs at every ownership hop.
func findOwnedCompletedPods(ctrl inactiveController, nsJobs []kubeJob, allCompleted []kubePod) []kubePod {
	if ctrl.UID == "" {
		return nil
	}
	ownedJobs := map[string]string{} // jobName -> jobUID
	if ctrl.Kind == "job" {
		ownedJobs[ctrl.Name] = ctrl.UID
	} else if ctrl.Kind == "cronjob" {
		for _, j := range nsJobs {
			if j.Metadata.UID == "" {
				continue
			}
			ref, ok := controllerOwner(j.Metadata.OwnerReferences)
			if !ok || ref.Kind != "CronJob" || ref.Name != ctrl.Name {
				continue
			}
			if ref.UID == "" || ref.UID != ctrl.UID {
				continue
			}
			ownedJobs[j.Metadata.Name] = j.Metadata.UID
		}
	}
	if len(ownedJobs) == 0 {
		return nil
	}

	var matched []kubePod
	for _, p := range allCompleted {
		if p.Metadata.Namespace != ctrl.Namespace {
			continue
		}
		if p.Status.Phase != "Succeeded" && p.Status.Phase != "Failed" {
			continue
		}
		ref, ok := controllerOwner(p.Metadata.OwnerReferences)
		if !ok || ref.Kind != "Job" || ref.UID == "" {
			continue
		}
		jobUID, ok := ownedJobs[ref.Name]
		if !ok || jobUID == "" || ref.UID != jobUID {
			continue
		}
		matched = append(matched, p)
	}
	return matched
}

func parseKubeTime(raw string) time.Time {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

func completedPodTimestamp(p kubePod, containerName string, isInit bool) time.Time {
	statuses := p.Status.ContainerStatuses
	if isInit {
		statuses = p.Status.InitContainerStatuses
	}
	for _, cs := range statuses {
		if cs.Name == containerName && cs.State.Terminated != nil {
			if t := parseKubeTime(cs.State.Terminated.FinishedAt); !t.IsZero() {
				return t
			}
		}
	}
	if t := parseKubeTime(p.Status.StartTime); !t.IsZero() {
		return t
	}
	return parseKubeTime(p.Metadata.CreationTimestamp)
}

func podContainerSpecImage(p kubePod, containerName string, isInit bool) string {
	specs := p.Spec.Containers
	if isInit {
		specs = p.Spec.InitContainers
	}
	for _, c := range specs {
		if c.Name == containerName {
			return strings.TrimSpace(c.Image)
		}
	}
	return ""
}

type completedContainerMatch struct {
	normRef   string
	rawID     string
	podPlat   string
	podNodeOK bool
}

// matchCompletedPodContainers returns the newest valid completed pod match per
// observed node platform (or at most one unknown-node match when no verified
// platform match was found), enforcing strict pod.spec image parity.
func matchCompletedPodContainers(candidates []kubePod, containerName, templateImage string, isInit bool, reqPlat string, nodeRes *ownerResolver) []completedContainerMatch {
	wantSpec := strings.TrimSpace(templateImage)
	if len(candidates) == 0 || wantSpec == "" {
		return nil
	}
	sorted := make([]kubePod, len(candidates))
	copy(sorted, candidates)
	sort.Slice(sorted, func(i, j int) bool {
		// Prefer Succeeded pods over Failed pods.
		iSucc := sorted[i].Status.Phase == "Succeeded"
		jSucc := sorted[j].Status.Phase == "Succeeded"
		if iSucc != jSucc {
			return iSucc
		}
		ti := completedPodTimestamp(sorted[i], containerName, isInit)
		tj := completedPodTimestamp(sorted[j], containerName, isInit)
		if !ti.Equal(tj) {
			return ti.After(tj)
		}
		return sorted[i].Metadata.Name > sorted[j].Metadata.Name
	})

	var (
		out         []completedContainerMatch
		seenPlat    = map[string]bool{}
		seenUnknown bool
	)
	for _, p := range sorted {
		// Strict spec parity: require exact pod.spec container image equality
		// against the controller's current pod template (no status.image fallback).
		podImg := podContainerSpecImage(p, containerName, isInit)
		if podImg == "" || podImg != wantSpec {
			continue
		}
		statuses := p.Status.ContainerStatuses
		if isInit {
			statuses = p.Status.InitContainerStatuses
		}
		for _, cs := range statuses {
			if cs.Name != containerName {
				continue
			}
			norm, ok := NormalizePullableImageID(cs.ImageID)
			if !ok {
				break
			}
			plat, nodeOK := nodeRes.nodePlatform(p.Spec.NodeName)
			// Reject known platform mismatches when --platform is requested; allow
			// unknown-node completed digests so OCI verification checks --platform.
			if reqPlat != "" && nodeOK && plat != reqPlat {
				break
			}
			if reqPlat != "" {
				// Preserve strict newest-first order for targeted --platform so a
				// newer completion on a deleted/unknown node is never overridden by
				// an older completion on a surviving node.
				return []completedContainerMatch{{
					normRef:   norm,
					rawID:     cs.ImageID,
					podPlat:   plat,
					podNodeOK: nodeOK,
				}}
			}
			if nodeOK {
				if !seenPlat[plat] {
					seenPlat[plat] = true
					out = append(out, completedContainerMatch{
						normRef:   norm,
						rawID:     cs.ImageID,
						podPlat:   plat,
						podNodeOK: true,
					})
				}
			} else if !seenUnknown {
				seenUnknown = true
				out = append(out, completedContainerMatch{
					normRef:   norm,
					rawID:     cs.ImageID,
					podNodeOK: false,
				})
			}
			break
		}
	}
	return out
}

func kubectlScopeArgs(contextName, namespace string, verbArgs ...string) ([]string, error) {
	var args []string
	if contextName != "" {
		if err := validateArg(contextName); err != nil {
			return nil, err
		}
		args = append(args, "--context", contextName)
	}
	args = append(args, verbArgs...)
	if namespace != "" {
		if err := validateArg(namespace); err != nil {
			return nil, err
		}
		args = append(args, "-n", namespace)
	} else {
		args = append(args, "-A")
	}
	args = append(args, "-o", "json")
	return args, nil
}

func fetchCompletedPods(ctx context.Context, contextName, namespace string, opts Options) ([]kubePod, error) {
	return fetchPodsBySelector(ctx, contextName, namespace, "status.phase!=Running,status.phase!=Pending", opts)
}

func fetchCronJob(ctx context.Context, contextName, namespace, name string, opts Options) (kubeCronJob, error) {
	if err := validateArg(namespace); err != nil {
		return kubeCronJob{}, err
	}
	if err := validateArg(name); err != nil {
		return kubeCronJob{}, err
	}
	args := []string{"get", "cronjob", name, "-n", namespace, "-o", "json"}
	if contextName != "" {
		if err := validateArg(contextName); err != nil {
			return kubeCronJob{}, err
		}
		args = append([]string{"--context", contextName}, args...)
	}
	out, err := runKubectl(ctx, opts, args...)
	if err != nil {
		return kubeCronJob{}, err
	}
	var obj kubeCronJob
	if err := json.Unmarshal(out, &obj); err != nil {
		return kubeCronJob{}, fmt.Errorf("parsing cronjob: %w", err)
	}
	return obj, nil
}

func fetchCronJobs(ctx context.Context, contextName, namespace string, opts Options) ([]kubeCronJob, error) {
	args, err := kubectlScopeArgs(contextName, namespace, "get", "cronjobs")
	if err != nil {
		return nil, err
	}
	out, err := runKubectl(ctx, opts, args...)
	if err != nil {
		return nil, err
	}
	var list struct {
		Items []kubeCronJob `json:"items"`
	}
	if err := json.Unmarshal(out, &list); err != nil {
		return nil, fmt.Errorf("parsing cronjobs: %w", err)
	}
	return list.Items, nil
}

func fetchJob(ctx context.Context, contextName, namespace, name string, opts Options) (kubeJob, error) {
	if err := validateArg(namespace); err != nil {
		return kubeJob{}, err
	}
	if err := validateArg(name); err != nil {
		return kubeJob{}, err
	}
	args := []string{"get", "job", name, "-n", namespace, "-o", "json"}
	if contextName != "" {
		if err := validateArg(contextName); err != nil {
			return kubeJob{}, err
		}
		args = append([]string{"--context", contextName}, args...)
	}
	out, err := runKubectl(ctx, opts, args...)
	if err != nil {
		return kubeJob{}, err
	}
	var obj kubeJob
	if err := json.Unmarshal(out, &obj); err != nil {
		return kubeJob{}, fmt.Errorf("parsing job: %w", err)
	}
	return obj, nil
}

func fetchJobs(ctx context.Context, contextName, namespace string, opts Options) ([]kubeJob, error) {
	args, err := kubectlScopeArgs(contextName, namespace, "get", "jobs")
	if err != nil {
		return nil, err
	}
	out, err := runKubectl(ctx, opts, args...)
	if err != nil {
		return nil, err
	}
	var list struct {
		Items []kubeJob `json:"items"`
	}
	if err := json.Unmarshal(out, &list); err != nil {
		return nil, fmt.Errorf("parsing jobs: %w", err)
	}
	return list.Items, nil
}

func fetchScalableController(ctx context.Context, contextName, namespace, kind, name string, opts Options) (kubeScalableController, error) {
	if kind != "deployment" && kind != "statefulset" {
		return kubeScalableController{}, fmt.Errorf("unsupported controller kind %q", kind)
	}
	if err := validateArg(namespace); err != nil {
		return kubeScalableController{}, err
	}
	if err := validateArg(name); err != nil {
		return kubeScalableController{}, err
	}
	args := []string{"get", kind, name, "-n", namespace, "-o", "json"}
	if contextName != "" {
		if err := validateArg(contextName); err != nil {
			return kubeScalableController{}, err
		}
		args = append([]string{"--context", contextName}, args...)
	}
	out, err := runKubectl(ctx, opts, args...)
	if err != nil {
		return kubeScalableController{}, err
	}
	var obj kubeScalableController
	if err := json.Unmarshal(out, &obj); err != nil {
		return kubeScalableController{}, fmt.Errorf("parsing %s: %w", kind, err)
	}
	return obj, nil
}

func fetchScalableControllers(ctx context.Context, contextName, namespace, kind string, opts Options) ([]kubeScalableController, error) {
	var plural string
	switch kind {
	case "deployment":
		plural = "deployments"
	case "statefulset":
		plural = "statefulsets"
	default:
		return nil, fmt.Errorf("unsupported controller kind %q", kind)
	}
	args, err := kubectlScopeArgs(contextName, namespace, "get", plural)
	if err != nil {
		return nil, err
	}
	out, err := runKubectl(ctx, opts, args...)
	if err != nil {
		return nil, err
	}
	var list struct {
		Items []kubeScalableController `json:"items"`
	}
	if err := json.Unmarshal(out, &list); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", plural, err)
	}
	return list.Items, nil
}

func fetchClusterNodePlatforms(ctx context.Context, contextName string, opts Options) ([]string, error) {
	args := []string{"get", "nodes", "-o", "json"}
	if contextName != "" {
		if err := validateArg(contextName); err != nil {
			return nil, err
		}
		args = append([]string{"--context", contextName}, args...)
	}
	out, err := runKubectl(ctx, opts, args...)
	if err != nil {
		return nil, err
	}
	var list struct {
		Items []struct {
			Status struct {
				Conditions []struct {
					Type   string `json:"type"`
					Status string `json:"status"`
				} `json:"conditions"`
				NodeInfo struct {
					OperatingSystem string `json:"operatingSystem"`
					Architecture    string `json:"architecture"`
				} `json:"nodeInfo"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal(out, &list); err != nil {
		return nil, fmt.Errorf("parsing nodes: %w", err)
	}
	readyPlats := map[string]bool{}
	allPlats := map[string]bool{}
	for _, n := range list.Items {
		osName := strings.ToLower(strings.TrimSpace(n.Status.NodeInfo.OperatingSystem))
		arch := strings.ToLower(strings.TrimSpace(n.Status.NodeInfo.Architecture))
		if osName == "" || arch == "" {
			continue
		}
		plat := osName + "/" + arch
		allPlats[plat] = true
		nodeReady := true
		for _, c := range n.Status.Conditions {
			if c.Type == "Ready" {
				nodeReady = (c.Status == "True")
				break
			}
		}
		if nodeReady {
			readyPlats[plat] = true
		}
	}
	chosen := readyPlats
	if len(chosen) == 0 {
		chosen = allPlats
	}
	outPlats := make([]string, 0, len(chosen))
	for p := range chosen {
		outPlats = append(outPlats, p)
	}
	sort.Strings(outPlats)
	return outPlats, nil
}
