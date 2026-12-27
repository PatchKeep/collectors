// Package k8s implements read-only live Kubernetes workload discovery via the
// operator's local `kubectl` binary.
//
// It never runs `kubectl exec`, never reads Kubernetes `Secret` objects
// (including imagePullSecrets), never guesses controller ownership from names,
// and never substitutes mutable image tags for unverifiable runtime IDs.
package k8s

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	DefaultMaxOutputBytes int64 = 32 << 20 // 32 MiB
	DefaultTimeout              = 30 * time.Second
)

var (
	// ErrKubectlUnavailable is returned when kubectl cannot be executed or the cluster is unreachable.
	ErrKubectlUnavailable = errors.New("kubectl unavailable or cluster unreachable")
	// ErrNoRunningPods is returned when no matching running Ready pods are found.
	ErrNoRunningPods = errors.New("no running container image digest found for target")
	// ErrUnverifiableImageDigest is returned when a container's runtime imageID is
	// a bare config/local ID rather than a verified pullable repo@sha256:... reference.
	ErrUnverifiableImageDigest = errors.New("container runtime imageID is not a verified pullable manifest digest")
	// ErrWorkloadRolloutInProgress is returned when Ready pods for the same
	// (workload, container, platform) report multiple distinct image digests.
	ErrWorkloadRolloutInProgress = errors.New("workload rollout in progress (multiple image digests running on the same platform)")
	// ErrNodePlatformUnavailable is returned when node platform lookup is denied by
	// RBAC and platform membership or multi-arch selection cannot be verified safely.
	ErrNodePlatformUnavailable = errors.New("node platform unavailable; cannot verify platform membership safely")
	// ErrAmbiguousTarget is returned when multiple containers or platforms exist
	// for a workload and the caller did not specify --container or --platform.
	ErrAmbiguousTarget = errors.New("multiple containers or platforms found; specify --container and --platform")
	// ErrClusterUIDUnavailable is returned when read-only kube-system namespace
	// UID discovery fails (for example, when RBAC denies get namespace kube-system).
	ErrClusterUIDUnavailable = errors.New("could not read kube-system namespace UID; pass --cluster-id <id>")
	// ErrIncompleteDiscovery is returned when live scope discovery observes
	// non-ready/pending pods, empty container imageIDs, or controller lookup
	// failures in the selected scope so previous inventory is not truncated.
	ErrIncompleteDiscovery = errors.New("cluster discovery incomplete")
)

// Options controls the kubectl binary path and execution bounds.
type Options struct {
	KubectlBin     string
	MaxOutputBytes int64
	Timeout        time.Duration
}

func (o Options) normalized() Options {
	if o.KubectlBin == "" {
		o.KubectlBin = "kubectl"
	}
	if o.MaxOutputBytes <= 0 {
		o.MaxOutputBytes = DefaultMaxOutputBytes
	}
	if o.Timeout <= 0 {
		o.Timeout = DefaultTimeout
	}
	return o
}

// Target represents one discovered (namespace, workload, container, platform) unit.
type Target struct {
	Context             string
	Namespace           string
	Workload            string // e.g. "deployment/api", "cronjob/feed", "replicaset/standalone-1"
	Container           string
	IsInit              bool
	IsNativeSidecar     bool     // true when spec.initContainers[].restartPolicy == "Always" (K8s 1.28+)
	IsCronJob           bool     // true when owning workload kind is cronjob
	Suspended           bool     // true when CronJob spec.suspend == true
	EvidenceLevel       string   // "running", "completed_pod", "configured_digest", "registry_verified", "unresolved"
	UnresolvedReason    string   // closed-enum reason when EvidenceLevel == "unresolved"
	Platform            string   // observed node "os/arch", or "" if deferred to OCI config / fallback platforms
	FallbackPlatforms   []string // nodeSelector or cluster node platforms used only when OCI manifest is multi-arch or unverifiable
	NodePlatformUnknown bool     // true when node platform lookup was denied/unavailable or cluster is mixed-arch without --platform
	DegradedIdentity    bool     // true when controller ownership lookup failed and fell back to ReplicaSet/Job
	ImageRef            string   // verified pullable repo@sha256:... or template OCI ref when Verifiable
	RawImageID          string   // raw status imageID (local display only)
	ImageSpec           string   // spec container image (local display only)
	Verifiable          bool     // true iff ImageRef can be scanned via OCI client
	DivergentDigests    []string // >1 distinct verified ImageRefs on the same platform
	PodCount            int
}

// DiscoveryReport captures both discovered targets and completeness signals so
// callers using --prune-missing can suppress pruning whenever cluster discovery
// was partial or degraded.
type DiscoveryReport struct {
	Targets                  []Target
	Degraded                 bool
	SkippedNonReadyPods      int
	SkippedEmptyImageIDs     int
	SkippedSuspendedCronJobs int
	ControllerLookupErrs     int
	NodeLookupErrs           int
}

// RolloutError carries the distinct digests observed during a split rollout so
// interactive callers can present choices to the operator.
type RolloutError struct {
	Digests []string
}

func (e *RolloutError) Error() string {
	return ErrWorkloadRolloutInProgress.Error()
}

func (e *RolloutError) Unwrap() error {
	return ErrWorkloadRolloutInProgress
}

func validateArg(val string) error {
	if val == "" || strings.HasPrefix(val, "-") || strings.ContainsAny(val, " \t\r\n\x00") {
		return fmt.Errorf("invalid kubectl argument %q", val)
	}
	return nil
}

type boundedWriter struct {
	buf      bytes.Buffer
	limit    int64
	exceeded bool
}

func (w *boundedWriter) Write(p []byte) (int, error) {
	rem := w.limit - int64(w.buf.Len())
	if rem <= 0 {
		w.exceeded = true
		return 0, errors.New("kubectl output exceeded size limit")
	}
	if int64(len(p)) > rem {
		w.buf.Write(p[:rem])
		w.exceeded = true
		return int(rem), errors.New("kubectl output exceeded size limit")
	}
	return w.buf.Write(p)
}

func runKubectl(ctx context.Context, opts Options, args ...string) ([]byte, error) {
	opts = opts.normalized()
	kctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	cmd := exec.CommandContext(kctx, opts.KubectlBin, args...)
	stdout := &boundedWriter{limit: opts.MaxOutputBytes}
	stderr := &boundedWriter{limit: 64 << 10}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		if stdout.exceeded {
			return nil, errors.New("kubectl output exceeded size limit")
		}
		detail := strings.TrimSpace(stderr.buf.String())
		if detail != "" {
			return nil, fmt.Errorf("%w: %s", ErrKubectlUnavailable, detail)
		}
		return nil, fmt.Errorf("%w: %v", ErrKubectlUnavailable, err)
	}
	return stdout.buf.Bytes(), nil
}

// ListContexts returns all configured kubeconfig context names and the current context.
func ListContexts(ctx context.Context, opts Options) ([]string, string, error) {
	out, err := runKubectl(ctx, opts, "config", "get-contexts", "-o", "name")
	if err != nil {
		return nil, "", err
	}
	var contexts []string
	for _, line := range strings.Split(string(out), "\n") {
		if s := strings.TrimSpace(line); s != "" {
			contexts = append(contexts, s)
		}
	}
	sort.Strings(contexts)
	curOut, curErr := runKubectl(ctx, opts, "config", "current-context")
	cur := ""
	if curErr == nil {
		cur = strings.TrimSpace(string(curOut))
	}
	return contexts, cur, nil
}

// ListNamespaces returns sorted namespace names in the given context.
func ListNamespaces(ctx context.Context, contextName string, opts Options) ([]string, error) {
	args := []string{"get", "namespaces", "-o", "json"}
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
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
		} `json:"items"`
	}
	if err := json.Unmarshal(out, &list); err != nil {
		return nil, fmt.Errorf("parsing namespaces: %w", err)
	}
	var names []string
	for _, item := range list.Items {
		if item.Metadata.Name != "" {
			names = append(names, item.Metadata.Name)
		}
	}
	sort.Strings(names)
	return names, nil
}

// ClusterUID returns the immutable metadata.uid of the cluster's kube-system
// namespace via read-only `kubectl get namespace kube-system -o json`.
// Fails closed with ErrClusterUIDUnavailable when RBAC denies the read or the
// namespace UID is missing so callers can instruct --cluster-id <id>.
func ClusterUID(ctx context.Context, contextName string, opts Options) (string, error) {
	args := []string{"get", "namespace", "kube-system", "-o", "json"}
	if contextName != "" {
		if err := validateArg(contextName); err != nil {
			return "", err
		}
		args = append([]string{"--context", contextName}, args...)
	}
	out, err := runKubectl(ctx, opts, args...)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrClusterUIDUnavailable, err)
	}
	var ns struct {
		Metadata struct {
			UID string `json:"uid"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(out, &ns); err != nil {
		return "", fmt.Errorf("%w: invalid namespace json", ErrClusterUIDUnavailable)
	}
	uid := strings.TrimSpace(ns.Metadata.UID)
	if uid == "" || len(uid) > 100 || strings.ContainsAny(uid, " \t\r\n\x00/") {
		return "", fmt.Errorf("%w: empty or invalid metadata.uid", ErrClusterUIDUnavailable)
	}
	return uid, nil
}

type kubeOwnerRef struct {
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	UID        string `json:"uid"`
	Controller *bool  `json:"controller"`
}

type kubeObjectMeta struct {
	Name              string         `json:"name"`
	Namespace         string         `json:"namespace"`
	UID               string         `json:"uid"`
	CreationTimestamp string         `json:"creationTimestamp"`
	OwnerReferences   []kubeOwnerRef `json:"ownerReferences"`
}

type kubeContainerSpec struct {
	Name          string `json:"name"`
	Image         string `json:"image"`
	RestartPolicy string `json:"restartPolicy"`
}

type kubePodSpec struct {
	NodeName       string              `json:"nodeName"`
	NodeSelector   map[string]string   `json:"nodeSelector"`
	Containers     []kubeContainerSpec `json:"containers"`
	InitContainers []kubeContainerSpec `json:"initContainers"`
}

type kubePod struct {
	Metadata kubeObjectMeta `json:"metadata"`
	Spec     kubePodSpec    `json:"spec"`
	Status   struct {
		Phase      string `json:"phase"`
		StartTime  string `json:"startTime"`
		Conditions []struct {
			Type   string `json:"type"`
			Status string `json:"status"`
		} `json:"conditions"`
		ContainerStatuses     []kubeContainerStatus `json:"containerStatuses"`
		InitContainerStatuses []kubeContainerStatus `json:"initContainerStatuses"`
	} `json:"status"`
}

type kubeContainerStatus struct {
	Name    string `json:"name"`
	Image   string `json:"image"`
	ImageID string `json:"imageID"`
	Ready   bool   `json:"ready"`
	State   struct {
		Terminated *struct {
			FinishedAt string `json:"finishedAt"`
		} `json:"terminated"`
	} `json:"state"`
}

type kubeWorkloadObj struct {
	Metadata kubeObjectMeta `json:"metadata"`
}

func podInitIsNativeSidecar(pod kubePod, name string) bool {
	for _, ic := range pod.Spec.InitContainers {
		if ic.Name == name && strings.EqualFold(strings.TrimSpace(ic.RestartPolicy), "Always") {
			return true
		}
	}
	return false
}

func controllerOwner(refs []kubeOwnerRef) (kubeOwnerRef, bool) {
	for _, r := range refs {
		if r.Controller != nil && *r.Controller && r.Kind != "" && r.Name != "" {
			return r, true
		}
	}
	return kubeOwnerRef{}, false
}

// NormalizePullableImageID strips known CRI prefixes and returns a verified
// pullable manifest reference (<repo>@sha256:<64-hex>). Bare runtime/config IDs
// such as "sha256:..." or "docker://sha256:..." return ("", false).
func NormalizePullableImageID(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	// Strip known pullable/CRI prefixes, but explicitly reject docker://sha256:... (config ID).
	for _, prefix := range []string{"docker-pullable://", "containerd://", "cri-o://"} {
		if strings.HasPrefix(s, prefix) {
			s = strings.TrimPrefix(s, prefix)
			break
		}
	}
	if strings.HasPrefix(s, "docker://") || strings.HasPrefix(s, "sha256:") {
		return "", false
	}
	repo, digest, ok := strings.Cut(s, "@")
	if !ok || repo == "" || strings.ContainsAny(repo, " \t\r\n") {
		return "", false
	}
	if !isValidSHA256(digest) {
		return "", false
	}
	return repo + "@" + digest, true
}

func isValidSHA256(d string) bool {
	alg, hexPart, ok := strings.Cut(d, ":")
	if !ok || alg != "sha256" || len(hexPart) != 64 {
		return false
	}
	for i := 0; i < len(hexPart); i++ {
		c := hexPart[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

type ownerResolver struct {
	ctx         context.Context
	contextName string
	opts        Options
	rsCache     map[string]kubeWorkloadObj // key: ns/name
	jobCache    map[string]kubeWorkloadObj // key: ns/name
	rsDone      map[string]bool
	jobDone     map[string]bool
	rsListed    map[string]bool
	jobListed   map[string]bool
	nodeCache   map[string]string // nodeName -> "os/arch" or ""
	nodeDone    map[string]bool
}

func newOwnerResolver(ctx context.Context, contextName string, opts Options) *ownerResolver {
	return &ownerResolver{
		ctx:         ctx,
		contextName: contextName,
		opts:        opts,
		rsCache:     map[string]kubeWorkloadObj{},
		jobCache:    map[string]kubeWorkloadObj{},
		rsDone:      map[string]bool{},
		jobDone:     map[string]bool{},
		rsListed:    map[string]bool{},
		jobListed:   map[string]bool{},
		nodeCache:   map[string]string{},
		nodeDone:    map[string]bool{},
	}
}

func (r *ownerResolver) contextPrefix() []string {
	if r.contextName != "" {
		return []string{"--context", r.contextName}
	}
	return nil
}

func (r *ownerResolver) preloadParallel(nsNeedsRS, nsNeedsJob, nodesNeeded map[string]bool) {
	var tasks []func()
	var mu sync.Mutex

	for ns := range nsNeedsRS {
		ns := ns
		if validateArg(ns) != nil {
			continue
		}
		tasks = append(tasks, func() {
			args := append(r.contextPrefix(), "-n", ns, "get", "replicasets", "-o", "json")
			if out, err := runKubectl(r.ctx, r.opts, args...); err == nil {
				var list struct {
					Items []kubeWorkloadObj `json:"items"`
				}
				if json.Unmarshal(out, &list) == nil {
					mu.Lock()
					r.rsListed[ns] = true
					for _, item := range list.Items {
						r.rsCache[ns+"/"+item.Metadata.Name] = item
					}
					mu.Unlock()
				}
			}
		})
	}
	for ns := range nsNeedsJob {
		ns := ns
		if validateArg(ns) != nil {
			continue
		}
		tasks = append(tasks, func() {
			args := append(r.contextPrefix(), "-n", ns, "get", "jobs", "-o", "json")
			if out, err := runKubectl(r.ctx, r.opts, args...); err == nil {
				var list struct {
					Items []kubeWorkloadObj `json:"items"`
				}
				if json.Unmarshal(out, &list) == nil {
					mu.Lock()
					r.jobListed[ns] = true
					for _, item := range list.Items {
						r.jobCache[ns+"/"+item.Metadata.Name] = item
					}
					mu.Unlock()
				}
			}
		})
	}
	for nodeName := range nodesNeeded {
		nodeName := nodeName
		if validateArg(nodeName) != nil {
			continue
		}
		tasks = append(tasks, func() {
			args := append(r.contextPrefix(), "get", "node", nodeName, "-o", "json")
			var plat string
			if out, err := runKubectl(r.ctx, r.opts, args...); err == nil {
				var node struct {
					Status struct {
						NodeInfo struct {
							OperatingSystem string `json:"operatingSystem"`
							Architecture    string `json:"architecture"`
						} `json:"nodeInfo"`
					} `json:"status"`
				}
				if json.Unmarshal(out, &node) == nil {
					osName := strings.ToLower(strings.TrimSpace(node.Status.NodeInfo.OperatingSystem))
					arch := strings.ToLower(strings.TrimSpace(node.Status.NodeInfo.Architecture))
					if osName != "" && arch != "" {
						plat = osName + "/" + arch
					}
				}
			}
			mu.Lock()
			r.nodeDone[nodeName] = true
			if plat != "" {
				r.nodeCache[nodeName] = plat
			}
			mu.Unlock()
		})
	}

	if len(tasks) == 0 {
		return
	}
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for _, fn := range tasks {
		if r.ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(f func()) {
			defer wg.Done()
			defer func() { <-sem }()
			f()
		}(fn)
	}
	wg.Wait()
}

func (r *ownerResolver) preloadNamespaceControllers(ns string) {
	if validateArg(ns) != nil {
		return
	}
	if !r.rsListed[ns] {
		args := append(r.contextPrefix(), "-n", ns, "get", "replicasets", "-o", "json")
		if out, err := runKubectl(r.ctx, r.opts, args...); err == nil {
			var list struct {
				Items []kubeWorkloadObj `json:"items"`
			}
			if json.Unmarshal(out, &list) == nil {
				r.rsListed[ns] = true
				for _, item := range list.Items {
					r.rsCache[ns+"/"+item.Metadata.Name] = item
				}
			}
		}
	}
	if !r.jobListed[ns] {
		args := append(r.contextPrefix(), "-n", ns, "get", "jobs", "-o", "json")
		if out, err := runKubectl(r.ctx, r.opts, args...); err == nil {
			var list struct {
				Items []kubeWorkloadObj `json:"items"`
			}
			if json.Unmarshal(out, &list) == nil {
				r.jobListed[ns] = true
				for _, item := range list.Items {
					r.jobCache[ns+"/"+item.Metadata.Name] = item
				}
			}
		}
	}
}

func (r *ownerResolver) getReplicaSet(ns, name string) (kubeWorkloadObj, bool) {
	key := ns + "/" + name
	if obj, ok := r.rsCache[key]; ok {
		return obj, true
	}
	if r.rsListed[ns] || r.rsDone[key] || validateArg(ns) != nil || validateArg(name) != nil {
		return kubeWorkloadObj{}, false
	}
	r.rsDone[key] = true
	args := append(r.contextPrefix(), "-n", ns, "get", "replicaset", name, "-o", "json")
	out, err := runKubectl(r.ctx, r.opts, args...)
	if err != nil {
		return kubeWorkloadObj{}, false
	}
	var obj kubeWorkloadObj
	if json.Unmarshal(out, &obj) != nil {
		return kubeWorkloadObj{}, false
	}
	r.rsCache[key] = obj
	return obj, true
}

func (r *ownerResolver) getJob(ns, name string) (kubeWorkloadObj, bool) {
	key := ns + "/" + name
	if obj, ok := r.jobCache[key]; ok {
		return obj, true
	}
	if r.jobListed[ns] || r.jobDone[key] || validateArg(ns) != nil || validateArg(name) != nil {
		return kubeWorkloadObj{}, false
	}
	r.jobDone[key] = true
	args := append(r.contextPrefix(), "-n", ns, "get", "job", name, "-o", "json")
	out, err := runKubectl(r.ctx, r.opts, args...)
	if err != nil {
		return kubeWorkloadObj{}, false
	}
	var obj kubeWorkloadObj
	if json.Unmarshal(out, &obj) != nil {
		return kubeWorkloadObj{}, false
	}
	r.jobCache[key] = obj
	return obj, true
}

// resolveWorkload resolves a pod's canonical owning workload strictly from
// controller ownerReferences and UID verification.
func (r *ownerResolver) resolveWorkload(pod kubePod) string {
	w, _ := r.resolveWorkloadDetailed(pod)
	return w
}

// resolveWorkloadDetailed returns the owning workload and reports whether
// controller lookup failed (falling back to ReplicaSet/Job without confirming
// whether a parent Deployment/CronJob exists).
func (r *ownerResolver) resolveWorkloadDetailed(pod kubePod) (string, bool) {
	ref, ok := controllerOwner(pod.Metadata.OwnerReferences)
	if !ok {
		return "pod/" + pod.Metadata.Name, false
	}
	ns := pod.Metadata.Namespace
	switch ref.Kind {
	case "ReplicaSet":
		rs, found := r.getReplicaSet(ns, ref.Name)
		if !found {
			return "replicaset/" + ref.Name, true
		}
		if ref.UID != "" && rs.Metadata.UID != ref.UID {
			return "replicaset/" + ref.Name, true
		}
		if parent, pok := controllerOwner(rs.Metadata.OwnerReferences); pok && parent.Kind == "Deployment" {
			return "deployment/" + parent.Name, false
		}
		return "replicaset/" + ref.Name, false
	case "Job":
		job, found := r.getJob(ns, ref.Name)
		if !found {
			return "job/" + ref.Name, true
		}
		if ref.UID != "" && job.Metadata.UID != ref.UID {
			return "job/" + ref.Name, true
		}
		if parent, pok := controllerOwner(job.Metadata.OwnerReferences); pok && parent.Kind == "CronJob" {
			return "cronjob/" + parent.Name, false
		}
		return "job/" + ref.Name, false
	default:
		return strings.ToLower(ref.Kind) + "/" + ref.Name, false
	}
}

func (r *ownerResolver) nodePlatform(nodeName string) (string, bool) {
	if nodeName == "" || validateArg(nodeName) != nil {
		return "", false
	}
	if r.nodeDone[nodeName] {
		p := r.nodeCache[nodeName]
		return p, p != ""
	}
	r.nodeDone[nodeName] = true
	args := append(r.contextPrefix(), "get", "node", nodeName, "-o", "json")
	out, err := runKubectl(r.ctx, r.opts, args...)
	if err != nil {
		return "", false
	}
	var node struct {
		Status struct {
			NodeInfo struct {
				OperatingSystem string `json:"operatingSystem"`
				Architecture    string `json:"architecture"`
			} `json:"nodeInfo"`
		} `json:"status"`
	}
	if json.Unmarshal(out, &node) != nil {
		return "", false
	}
	osName := strings.ToLower(strings.TrimSpace(node.Status.NodeInfo.OperatingSystem))
	arch := strings.ToLower(strings.TrimSpace(node.Status.NodeInfo.Architecture))
	if osName == "" || arch == "" {
		return "", false
	}
	plat := osName + "/" + arch
	r.nodeCache[nodeName] = plat
	return plat, true
}

func podReady(pod kubePod) bool {
	if pod.Status.Phase != "" && pod.Status.Phase != "Running" {
		return false
	}
	if len(pod.Status.Conditions) == 0 {
		return true
	}
	for _, c := range pod.Status.Conditions {
		if c.Type == "Ready" {
			return c.Status == "True"
		}
	}
	return true
}

func fetchRunningPods(ctx context.Context, contextName, namespace string, opts Options) ([]kubePod, error) {
	return fetchPodsBySelector(ctx, contextName, namespace, "status.phase=Running", opts)
}

func fetchNonTerminalPods(ctx context.Context, contextName, namespace string, opts Options) ([]kubePod, error) {
	return fetchPodsBySelector(ctx, contextName, namespace, "status.phase!=Succeeded,status.phase!=Failed", opts)
}

func fetchPodsBySelector(ctx context.Context, contextName, namespace, fieldSelector string, opts Options) ([]kubePod, error) {
	var args []string
	if contextName != "" {
		if err := validateArg(contextName); err != nil {
			return nil, err
		}
		args = append(args, "--context", contextName)
	}
	args = append(args, "get", "pods")
	if namespace != "" {
		if err := validateArg(namespace); err != nil {
			return nil, err
		}
		args = append(args, "-n", namespace)
	} else {
		args = append(args, "-A")
	}
	if fieldSelector != "" {
		args = append(args, "--field-selector="+fieldSelector)
	}
	args = append(args, "-o", "json")
	out, err := runKubectl(ctx, opts, args...)
	if err != nil {
		return nil, err
	}
	var list struct {
		Items []kubePod `json:"items"`
	}
	if err := json.Unmarshal(out, &list); err != nil {
		return nil, fmt.Errorf("parsing pods: %w", err)
	}
	return list.Items, nil
}

// DiscoverTargets lists unique running (namespace, workload, container, platform)
// targets for a namespace (or all namespaces when namespace == "").
func DiscoverTargets(ctx context.Context, contextName, namespace string, includeKubeSystem bool, opts Options) ([]Target, error) {
	pods, err := fetchRunningPods(ctx, contextName, namespace, opts)
	if err != nil {
		return nil, err
	}
	rep := buildDiscoveryReport(ctx, contextName, namespace, includeKubeSystem, pods, opts)
	return rep.Targets, nil
}

// DiscoverTargetsDetailed lists running targets along with completeness signals
// (Pending/Unknown/non-Ready active pods, empty container imageIDs, controller/node
// lookup errors) by querying all non-terminal pods so callers can suppress
// destructive pruning on degraded discovery.
func DiscoverTargetsDetailed(ctx context.Context, contextName, namespace string, includeKubeSystem bool, opts Options) (DiscoveryReport, error) {
	pods, err := fetchNonTerminalPods(ctx, contextName, namespace, opts)
	if err != nil {
		return DiscoveryReport{}, err
	}
	return buildDiscoveryReport(ctx, contextName, namespace, includeKubeSystem, pods, opts), nil
}

// DiscoverTargetsDetailedForNamespaces lists running targets and completeness
// signals scoped strictly to namespaces (or all namespaces when len(namespaces) == 0)
// so non-Ready pods or controller errors outside the selected scope never taint
// the completeness report.
func DiscoverTargetsDetailedForNamespaces(ctx context.Context, contextName string, namespaces []string, includeKubeSystem bool, opts Options) (DiscoveryReport, error) {
	if len(namespaces) == 0 {
		return DiscoverTargetsDetailed(ctx, contextName, "", includeKubeSystem, opts)
	}
	if len(namespaces) == 1 {
		return DiscoverTargetsDetailed(ctx, contextName, namespaces[0], true, opts)
	}
	pods, err := fetchNonTerminalPods(ctx, contextName, "", opts)
	if err != nil {
		return DiscoveryReport{}, err
	}
	want := make(map[string]bool, len(namespaces))
	for _, ns := range namespaces {
		want[ns] = true
	}
	filtered := make([]kubePod, 0, len(pods))
	for _, p := range pods {
		if want[p.Metadata.Namespace] {
			filtered = append(filtered, p)
		}
	}
	// Pass includeKubeSystem=true because want already enforces the exact namespace set.
	return buildDiscoveryReport(ctx, contextName, "", true, filtered, opts), nil
}

func buildDiscoveryReport(ctx context.Context, contextName, namespace string, includeKubeSystem bool, pods []kubePod, opts Options) DiscoveryReport {
	var report DiscoveryReport
	res := newOwnerResolver(ctx, contextName, opts)
	// Parallelize independent read-only kubectl preloads (replicasets, jobs,
	// nodes) with bounded concurrency so multi-namespace WAN clusters complete
	// in ~1-2 RTTs instead of N*2 + M sequential calls.
	nsNeedsRS := map[string]bool{}
	nsNeedsJob := map[string]bool{}
	nodesNeeded := map[string]bool{}
	for _, p := range pods {
		if namespace == "" && !includeKubeSystem && p.Metadata.Namespace == "kube-system" {
			continue
		}
		if !podReady(p) {
			continue
		}
		if ref, ok := controllerOwner(p.Metadata.OwnerReferences); ok && p.Metadata.Namespace != "" {
			switch ref.Kind {
			case "ReplicaSet":
				nsNeedsRS[p.Metadata.Namespace] = true
			case "Job":
				nsNeedsJob[p.Metadata.Namespace] = true
			}
		}
		if p.Spec.NodeName != "" {
			nodesNeeded[p.Spec.NodeName] = true
		}
	}
	res.preloadParallel(nsNeedsRS, nsNeedsJob, nodesNeeded)

	type targetKey struct {
		ns        string
		workload  string
		container string
		isInit    bool
		platform  string
	}
	type acc struct {
		target       Target
		digests      map[string]bool
		unverifiable bool
	}
	groups := map[targetKey]*acc{}

	addContainer := func(pod kubePod, workload string, degradedID bool, plat string, nodeUnknown bool, cs kubeContainerStatus, isInit bool) {
		if cs.Name == "" {
			return
		}
		if cs.ImageID == "" {
			report.SkippedEmptyImageIDs++
			report.Degraded = true
			return
		}
		nativeSidecar := isInit && podInitIsNativeSidecar(pod, cs.Name)
		key := targetKey{
			ns:        pod.Metadata.Namespace,
			workload:  workload,
			container: cs.Name,
			isInit:    isInit,
			platform:  plat,
		}
		a, ok := groups[key]
		if !ok {
			a = &acc{
				target: Target{
					Context:             contextName,
					Namespace:           pod.Metadata.Namespace,
					Workload:            workload,
					Container:           cs.Name,
					IsInit:              isInit,
					IsNativeSidecar:     nativeSidecar,
					IsCronJob:           strings.HasPrefix(strings.ToLower(workload), "cronjob/"),
					EvidenceLevel:       "running",
					Platform:            plat,
					NodePlatformUnknown: nodeUnknown,
					DegradedIdentity:    degradedID,
					RawImageID:          cs.ImageID,
					ImageSpec:           cs.Image,
				},
				digests: map[string]bool{},
			}
			groups[key] = a
		} else {
			if nativeSidecar {
				a.target.IsNativeSidecar = true
			}
			if degradedID {
				a.target.DegradedIdentity = true
			}
			if nodeUnknown {
				a.target.NodePlatformUnknown = true
			}
		}
		a.target.PodCount++
		if norm, ok := NormalizePullableImageID(cs.ImageID); ok {
			a.digests[norm] = true
		} else {
			a.unverifiable = true
		}
	}

	for _, pod := range pods {
		if namespace == "" && !includeKubeSystem && pod.Metadata.Namespace == "kube-system" {
			continue
		}
		if !podReady(pod) {
			// Completed/Failed pods are normal terminated workloads; Pending, Unknown,
			// or Running-but-not-Ready pods mean active workload presence is degraded.
			if pod.Status.Phase != "Succeeded" && pod.Status.Phase != "Failed" {
				report.SkippedNonReadyPods++
				report.Degraded = true
			}
			continue
		}
		workload, degradedID := res.resolveWorkloadDetailed(pod)
		if degradedID {
			report.ControllerLookupErrs++
			report.Degraded = true
		}
		plat, ok := res.nodePlatform(pod.Spec.NodeName)
		nodeUnknown := !ok
		if nodeUnknown {
			report.NodeLookupErrs++
			report.Degraded = true
		}
		for _, cs := range pod.Status.ContainerStatuses {
			addContainer(pod, workload, degradedID, plat, nodeUnknown, cs, false)
		}
		for _, cs := range pod.Status.InitContainerStatuses {
			addContainer(pod, workload, degradedID, plat, nodeUnknown, cs, true)
		}
	}

	out := make([]Target, 0, len(groups))
	for _, a := range groups {
		var sorted []string
		for d := range a.digests {
			sorted = append(sorted, d)
		}
		sort.Strings(sorted)
		if !a.unverifiable && len(sorted) == 1 {
			a.target.Verifiable = true
			a.target.ImageRef = sorted[0]
		} else if !a.unverifiable && len(sorted) > 1 {
			a.target.Verifiable = true
			a.target.ImageRef = sorted[0]
			a.target.DivergentDigests = sorted
		}
		out = append(out, a.target)
	}
	sortTargets(out)
	report.Targets = out
	return report
}

func sortTargets(out []Target) {
	sort.Slice(out, func(i, j int) bool {
		if out[i].Namespace != out[j].Namespace {
			return out[i].Namespace < out[j].Namespace
		}
		if out[i].Workload != out[j].Workload {
			return out[i].Workload < out[j].Workload
		}
		// Sort regular containers & native sidecars before one-shot init containers.
		iOneShot := out[i].IsInit && !out[i].IsNativeSidecar
		jOneShot := out[j].IsInit && !out[j].IsNativeSidecar
		if iOneShot != jOneShot {
			return !iOneShot
		}
		if out[i].IsNativeSidecar != out[j].IsNativeSidecar {
			return !out[i].IsNativeSidecar
		}
		if out[i].Container != out[j].Container {
			return out[i].Container < out[j].Container
		}
		return out[i].Platform < out[j].Platform
	})
}

// ResolveTarget resolves one live (namespace, workload, container, platform) target
// for direct/scheduled collection.
//
// requestedPlatform filters pods by their observed node platform (never relabeling
// pods scheduled on other architectures). When node lookup is denied by
// RBAC, platform membership is accepted only if all Ready pods share one verified
// imageID digest and requestedPlatform is supplied (or single-arch).
func ResolveTarget(ctx context.Context, contextName, namespace, workload, containerName, requestedPlatform string, opts Options) (Target, error) {
	if namespace == "" || workload == "" {
		return Target{}, errors.New("namespace and workload are required")
	}
	if err := validateArg(namespace); err != nil {
		return Target{}, err
	}
	requestedPlatform = strings.ToLower(strings.TrimSpace(requestedPlatform))
	wantWorkload := strings.ToLower(strings.TrimSpace(workload))

	pods, err := fetchRunningPods(ctx, contextName, namespace, opts)
	if err != nil {
		return Target{}, err
	}
	res := newOwnerResolver(ctx, contextName, opts)
	res.preloadNamespaceControllers(namespace)

	type podMatch struct {
		container       string
		isInit          bool
		isNativeSidecar bool
		platform        string
		nodeUnknown     bool
		cs              kubeContainerStatus
	}
	var matches []podMatch
	containersSeen := map[string]bool{}

	for _, pod := range pods {
		if !podReady(pod) {
			continue
		}
		w := res.resolveWorkload(pod)
		if strings.ToLower(w) != wantWorkload {
			continue
		}
		plat, ok := res.nodePlatform(pod.Spec.NodeName)
		nodeUnknown := !ok
		for _, cs := range pod.Status.ContainerStatuses {
			if cs.Name == "" {
				continue
			}
			if containerName != "" && cs.Name != containerName {
				continue
			}
			containersSeen[cs.Name] = true
			matches = append(matches, podMatch{container: cs.Name, isInit: false, platform: plat, nodeUnknown: nodeUnknown, cs: cs})
		}
		for _, cs := range pod.Status.InitContainerStatuses {
			if cs.Name == "" {
				continue
			}
			if containerName != "" && cs.Name != containerName {
				continue
			}
			containersSeen[cs.Name] = true
			matches = append(matches, podMatch{container: cs.Name, isInit: true, isNativeSidecar: podInitIsNativeSidecar(pod, cs.Name), platform: plat, nodeUnknown: nodeUnknown, cs: cs})
		}
	}
	if len(matches) == 0 {
		return Target{}, ErrNoRunningPods
	}
	if containerName == "" && len(containersSeen) > 1 {
		return Target{}, fmt.Errorf("%w: workload has %d containers", ErrAmbiguousTarget, len(containersSeen))
	}
	resolvedContainer := containerName
	if resolvedContainer == "" {
		for c := range containersSeen {
			resolvedContainer = c
		}
	}

	// Separate pods with verified observed platform from those where node lookup was denied.
	anyNodeUnknown := false
	for _, m := range matches {
		if m.nodeUnknown {
			anyNodeUnknown = true
			break
		}
	}

	var filtered []podMatch
	if requestedPlatform != "" {
		if !anyNodeUnknown {
			for _, m := range matches {
				if m.platform == requestedPlatform {
					filtered = append(filtered, m)
				}
			}
			if len(filtered) == 0 {
				return Target{}, fmt.Errorf("%w: no running pods on platform %s", ErrNoRunningPods, requestedPlatform)
			}
		} else {
			// Node lookup denied: allow only if all Ready pods share one identical verified imageID.
			filtered = matches
		}
	} else {
		plats := map[string]bool{}
		for _, m := range matches {
			if m.platform != "" {
				plats[m.platform] = true
			}
		}
		if len(plats) > 1 {
			return Target{}, fmt.Errorf("%w: workload spans %d platforms", ErrAmbiguousTarget, len(plats))
		}
		filtered = matches
	}

	digests := map[string]bool{}
	var first podMatch
	for i, m := range filtered {
		if i == 0 {
			first = m
		}
		if m.cs.ImageID == "" {
			return Target{}, ErrNoRunningPods
		}
		norm, ok := NormalizePullableImageID(m.cs.ImageID)
		if !ok {
			return Target{}, fmt.Errorf("%w: %s", ErrUnverifiableImageDigest, m.cs.ImageID)
		}
		digests[norm] = true
	}

	var sorted []string
	for d := range digests {
		sorted = append(sorted, d)
	}
	sort.Strings(sorted)
	if len(sorted) > 1 {
		if anyNodeUnknown {
			// Node platform could not be verified, so we cannot tell whether distinct
			// digests represent mixed-arch pods or a rollout.
			return Target{}, fmt.Errorf("%w: pods report %d distinct digests with node lookup unavailable", ErrNodePlatformUnavailable, len(sorted))
		}
		return Target{}, &RolloutError{Digests: sorted}
	}

	outPlat := first.platform
	if requestedPlatform != "" {
		outPlat = requestedPlatform
	}
	return Target{
		Context:             contextName,
		Namespace:           namespace,
		Workload:            wantWorkload,
		Container:           resolvedContainer,
		IsInit:              first.isInit,
		IsNativeSidecar:     first.isNativeSidecar,
		IsCronJob:           strings.HasPrefix(wantWorkload, "cronjob/"),
		EvidenceLevel:       "running",
		Platform:            outPlat,
		NodePlatformUnknown: anyNodeUnknown,
		ImageRef:            sorted[0],
		RawImageID:          first.cs.ImageID,
		ImageSpec:           first.cs.Image,
		Verifiable:          true,
		PodCount:            len(filtered),
	}, nil
}
