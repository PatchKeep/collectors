package collect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/PatchKeep/collectors/internal/container"
	"github.com/PatchKeep/collectors/internal/k8s"
)

// k8sOpts can be overridden in tests to inject a fake kubectl binary.
var k8sOpts = k8s.Options{}

func classifyK8sErr(err error) error {
	switch {
	case errors.Is(err, k8s.ErrKubectlUnavailable):
		return &containerScanError{category: "kubectl unavailable or cluster unreachable; nothing sent", detail: err}
	case errors.Is(err, k8s.ErrNoRunningPods):
		return &containerScanError{category: "no running container image digest found for target; nothing sent", detail: err}
	case errors.Is(err, k8s.ErrUnverifiableImageDigest):
		return &containerScanError{category: "container runtime imageID is not a verified pullable digest; nothing sent", detail: err}
	case errors.Is(err, k8s.ErrWorkloadRolloutInProgress):
		return &containerScanError{category: "workload rollout in progress on this platform; nothing sent", detail: err}
	case errors.Is(err, k8s.ErrNodePlatformUnavailable):
		return &containerScanError{category: "node platform unavailable for multi-arch verification; nothing sent", detail: err}
	case errors.Is(err, k8s.ErrAmbiguousTarget):
		return &containerScanError{category: "multiple containers or platforms found; specify --container and --platform; nothing sent", detail: err}
	case errors.Is(err, k8s.ErrIncompleteDiscovery):
		return &containerScanError{category: "cluster discovery incomplete (non-ready pods, pending image IDs, or controller lookup error); nothing sent", detail: err}
	default:
		return classifyContainerErr(err)
	}
}

// OCIScanCache deduplicates remote OCI image scans by (imageRef, platform)
// strictly within a single in-memory multi-target fan-out run. Safe for
// concurrent use across worker goroutines with singleflight deduplication.
type OCIScanCache struct {
	mu            sync.Mutex
	entries       map[string]ociCacheEntry
	inflight      map[string]*ociInFlight
	inflightByRef map[string]*ociInFlight
	credCache     *container.RegistryCredCache
	Fetches       int
}

type ociCacheEntry struct {
	res *container.Result
	err error
}

type ociInFlight struct {
	done chan struct{}
	res  *container.Result
	err  error
}

// NewOCIScanCache returns an empty in-run OCI scan cache.
func NewOCIScanCache() *OCIScanCache {
	return &OCIScanCache{
		entries:       map[string]ociCacheEntry{},
		inflight:      map[string]*ociInFlight{},
		inflightByRef: map[string]*ociInFlight{},
		credCache:     container.NewRegistryCredCache(),
	}
}

// FetchCount returns the number of upstream OCI scans performed by this cache.
func (c *OCIScanCache) FetchCount() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.Fetches
}

// InvalidateRegistry drops cached auth failures and cached credentials for
// registry so an interactive retry starts cleanly after the user signs in.
func (c *OCIScanCache) InvalidateRegistry(registry string) {
	if c == nil {
		return
	}
	c.credCache.Delete(registry)
	want := strings.ToLower(strings.TrimSpace(registry))
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, e := range c.entries {
		if e.err == nil || !errors.Is(e.err, container.ErrRegistryAuth) {
			continue
		}
		imgRef, _, _ := strings.Cut(k, "\x00")
		if parsed, perr := container.ParseOCIImageRef(imgRef); perr == nil && strings.EqualFold(parsed.Registry, want) {
			delete(c.entries, k)
		}
	}
}

// ScanOCI streams an OCI image once per unique (imageRef, platform) in the cache,
// coalescing concurrent callers via singleflight and aliasing proven single-arch
// manifests across explicit-platform and deferred-platform lookups.
func (c *OCIScanCache) ScanOCI(ctx context.Context, imageRef string, opts container.Options) (*container.Result, error) {
	if c == nil {
		return container.ScanOCIImage(ctx, imageRef, opts)
	}
	key := imageRef + "\x00" + strings.ToLower(strings.TrimSpace(opts.Platform)) + "\x00" + strconv.FormatBool(opts.RequireExplicitMultiArch)
	waitedRef := false
	for {
		c.mu.Lock()
		if e, ok := c.entries[key]; ok {
			c.mu.Unlock()
			return e.res, e.err
		}
		if call, ok := c.inflight[key]; ok {
			c.mu.Unlock()
			select {
			case <-call.done:
				return call.res, call.err
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		// If another goroutine is already scanning the same imageRef (e.g., running
		// target with explicit platform alongside an inactive target with deferred
		// platform), wait once for it so a single-arch manifest is never fetched twice.
		if !waitedRef {
			if refCall, ok := c.inflightByRef[imageRef]; ok {
				c.mu.Unlock()
				waitedRef = true
				select {
				case <-refCall.done:
					continue
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
		}
		call := &ociInFlight{done: make(chan struct{})}
		if c.inflight == nil {
			c.inflight = map[string]*ociInFlight{}
		}
		if c.inflightByRef == nil {
			c.inflightByRef = map[string]*ociInFlight{}
		}
		c.inflight[key] = call
		if _, exists := c.inflightByRef[imageRef]; !exists {
			c.inflightByRef[imageRef] = call
		}
		if opts.CredCache == nil {
			opts.CredCache = c.credCache
		}
		c.mu.Unlock()

		res, err := container.ScanOCIImage(ctx, imageRef, opts)

		c.mu.Lock()
		call.res = res
		call.err = err
		close(call.done)
		delete(c.inflight, key)
		if c.inflightByRef[imageRef] == call {
			delete(c.inflightByRef, imageRef)
		}
		c.Fetches++
		if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			if c.entries == nil {
				c.entries = map[string]ociCacheEntry{}
			}
			entry := ociCacheEntry{res: res, err: err}
			c.entries[key] = entry
			if err == nil && res != nil && res.Platform != "" {
				plat := strings.ToLower(strings.TrimSpace(res.Platform))
				c.entries[imageRef+"\x00"+plat+"\x00false"] = entry
				c.entries[imageRef+"\x00"+plat+"\x00true"] = entry
				// When the resolved manifest digest equals the pinned ref digest,
				// the ref is a single-arch manifest (not a multi-arch index), so
				// deferred-platform lookups can safely reuse this exact result.
				if res.Digest != "" && strings.HasSuffix(strings.ToLower(imageRef), "@"+strings.ToLower(res.Digest)) {
					c.entries[imageRef+"\x00\x00false"] = entry
					c.entries[imageRef+"\x00\x00true"] = entry
				}
			}
		}
		c.mu.Unlock()
		return res, err
	}
}

func scanK8sTarget(ctx context.Context, tgt k8s.Target, cache *OCIScanCache) (*container.Result, error) {
	if !tgt.Verifiable || tgt.ImageRef == "" {
		return nil, fmt.Errorf("%w: %s", k8s.ErrUnverifiableImageDigest, tgt.RawImageID)
	}
	opts := containerOpts
	opts.Platform = tgt.Platform
	if tgt.Platform == "" && (tgt.NodePlatformUnknown || len(tgt.FallbackPlatforms) > 0) {
		opts.RequireExplicitMultiArch = true
	}
	res, err := cache.ScanOCI(ctx, tgt.ImageRef, opts)
	if err != nil {
		if tgt.NodePlatformUnknown && tgt.Platform == "" && errors.Is(err, container.ErrPlatformNotFound) {
			return nil, fmt.Errorf("%w: multi-arch index requires --platform when node lookup is denied", k8s.ErrNodePlatformUnavailable)
		}
		return nil, err
	}
	return res, nil
}

// refreshOCIOrK8sInventoryLocked acquires the source spool lock and verifies
// source-ID ownership before writing the refreshed OCI/Kubernetes inventory
// (mirroring refreshContainerInventoryLocked).
func refreshOCIOrK8sInventoryLocked(ctx context.Context, o options, cfg Config, preScanned *container.Result) error {
	return refreshOCIOrK8sInventoryLockedWithCache(ctx, o, cfg, preScanned, nil)
}

func refreshOCIOrK8sInventoryLockedWithCache(ctx context.Context, o options, cfg Config, preScanned *container.Result, cache *OCIScanCache) error {
	sp, err := openSpool(cfg.Spool)
	if err != nil {
		return err
	}
	defer sp.close()
	st, err := sp.state()
	if err != nil {
		return err
	}
	if st.Source != "" && st.Source != cfg.Source {
		return errOther
	}
	if preScanned != nil {
		if cfg.Format != "" && cfg.Format != "cyclonedx" {
			return &containerScanError{
				category: "source config format does not support container/image scanning; nothing sent",
				detail:   fmt.Errorf("container/image scan requires a CycloneDX source config (format %q cannot be overwritten)", cfg.Format),
			}
		}
		if !pathWithinDir(cfg.Input, filepath.Dir(o.config)) {
			return &containerScanError{
				category: "source input path is outside the source folder; nothing sent",
				detail:   errors.New("container/image scan refuses to overwrite an input path outside the source folder"),
			}
		}
		if err := writeAtomicFile(cfg.Input, preScanned.CycloneDX, 0o600); err != nil {
			return &containerScanError{category: "could not write container inventory; nothing sent", detail: err}
		}
		if o.stack != "" {
			st.LiveTargetKind = o.stack
			if err := sp.save(st); err != nil {
				return err
			}
		}
		return nil
	}
	if err := refreshOCIOrK8sInventoryWithCache(ctx, o, cfg, cache); err != nil {
		return err
	}
	if o.stack != "" {
		st.LiveTargetKind = o.stack
		if err := sp.save(st); err != nil {
			return err
		}
	}
	return nil
}

// isNonLiveInput reports whether cfg currently points to a valid non-container
// input (go-binary, SPDX, projection JSON, or CycloneDX without a container
// source marker) so switching a source off container/OCI/K8s clears stale
// LiveTargetKind state cleanly. Uses nonblocking bounded reads so FIFOs or
// oversized files never block or exhaust memory.
func isNonLiveInput(cfg Config) bool {
	if cfg.Input == "-" || cfg.Format == "go-binary" || cfg.Format == "spdx" || cfg.Format == "projection" {
		return true
	}
	data, err := readBoundedFile(cfg.Input)
	if err != nil || len(data) == 0 {
		return false
	}
	var doc map[string]any
	if json.Unmarshal(data, &doc) != nil {
		return false
	}
	if _, ok := doc["spdxVersion"]; ok {
		return true
	}
	if _, ok := doc["omitted_count"]; ok {
		return true
	}
	if bf, _ := doc["bomFormat"].(string); bf == "CycloneDX" {
		return savedLiveTargetKindFromBytes(data) == ""
	}
	return false
}

func liveTargetFlagHint(liveKind string) string {
	switch liveKind {
	case "oci-image":
		return "--stack oci-image --image <ref>"
	case "k8s-workload":
		return "--stack k8s-workload --namespace <ns> --workload <kind/name>"
	case "k8s-scope":
		return "--rescan"
	case "docker-container", "container":
		return "--container <name>"
	case "docker-image", "image":
		return "--image <ref>"
	case "docker-tar", "tar":
		return "--tar <file>"
	default:
		return "its target rescan flags"
	}
}

// savedLiveTargetKind inspects a saved CycloneDX inventory.json for a
// PatchKeep container/OCI/Kubernetes extraction marker so
// even a copied config without spool/state.json cannot silently re-stamp a
// fresh collected_at without re-checking the live target. Uses readBoundedFile
// so FIFOs fail closed without blocking and oversized inputs are never loaded.
func savedLiveTargetKind(inputPath string) string {
	if inputPath == "-" {
		return ""
	}
	data, err := readBoundedFile(inputPath)
	if err != nil || len(data) == 0 {
		return ""
	}
	return savedLiveTargetKindFromBytes(data)
}

func savedLiveTargetKindFromBytes(data []byte) string {
	var doc struct {
		BOMFormat string `json:"bomFormat"`
		Metadata  struct {
			Properties []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"properties"`
		} `json:"metadata"`
	}
	if json.Unmarshal(data, &doc) != nil || doc.BOMFormat != "CycloneDX" {
		return ""
	}
	for _, p := range doc.Metadata.Properties {
		if p.Name == "patchkeep:source:kind" {
			if k := normalizeLiveTargetKind(p.Value); k != "" {
				return k
			}
		}
	}
	return ""
}

func refreshOCIOrK8sInventory(ctx context.Context, o options, cfg Config) error {
	return refreshOCIOrK8sInventoryWithCache(ctx, o, cfg, nil)
}

func refreshOCIOrK8sInventoryWithCache(ctx context.Context, o options, cfg Config, cache *OCIScanCache) error {
	if cfg.Format != "" && cfg.Format != "cyclonedx" {
		return &containerScanError{
			category: "source config format does not support container/image scanning; nothing sent",
			detail:   fmt.Errorf("container/image scan requires a CycloneDX source config (format %q cannot be overwritten)", cfg.Format),
		}
	}
	if !pathWithinDir(cfg.Input, filepath.Dir(o.config)) {
		return &containerScanError{
			category: "source input path is outside the source folder; nothing sent",
			detail:   errors.New("container/image scan refuses to overwrite an input path outside the source folder"),
		}
	}
	var (
		res *container.Result
		err error
	)
	switch o.stack {
	case "oci-image":
		opts := containerOpts
		opts.Platform = o.platform
		res, err = cache.ScanOCI(ctx, o.image, opts)
		if err != nil {
			return classifyContainerErr(err)
		}
	case "k8s-workload":
		tgt, rerr := k8s.ResolveTarget(ctx, o.kubeContext, o.namespace, o.workload, o.container, o.platform, k8sOpts)
		if rerr != nil {
			return classifyK8sErr(rerr)
		}
		res, err = scanK8sTarget(ctx, tgt, cache)
		if err != nil {
			return classifyK8sErr(err)
		}
	default:
		return errUsage
	}
	if err := writeAtomicFile(cfg.Input, res.CycloneDX, 0o600); err != nil {
		return &containerScanError{category: "could not write container inventory; nothing sent", detail: err}
	}
	return nil
}

// refreshK8sScopeInventoryLockedWithCache acquires the source spool lock,
// verifies source ownership, and refreshes a live Kubernetes namespace/cluster
// scope into cfg.Input.
func refreshK8sScopeInventoryLockedWithCache(ctx context.Context, cfgPath string, cfg Config, spec k8sScopeSpec, preScanned *container.Result, cache *OCIScanCache) error {
	sp, err := openSpool(cfg.Spool)
	if err != nil {
		return err
	}
	defer sp.close()
	st, err := sp.state()
	if err != nil {
		return err
	}
	if st.Source != "" && st.Source != cfg.Source {
		return errOther
	}
	if preScanned != nil {
		if cfg.Format != "" && cfg.Format != "cyclonedx" {
			return &containerScanError{
				category: "source config format does not support container/image scanning; nothing sent",
				detail:   fmt.Errorf("container/image scan requires a CycloneDX source config (format %q cannot be overwritten)", cfg.Format),
			}
		}
		if !pathWithinDir(cfg.Input, filepath.Dir(cfgPath)) {
			return &containerScanError{
				category: "source input path is outside the source folder; nothing sent",
				detail:   errors.New("container/image scan refuses to overwrite an input path outside the source folder"),
			}
		}
		// Validate pre-merged k8s-scope inventory (including MaxRunRows)
		// before writing to cfg.Input.
		consent, _ := readConsent(cfg.Consent)
		if _, perr := Project(preScanned.CycloneDX, "cyclonedx", Rules{Private: cfg.Private, Consent: consent}); perr != nil {
			return perr
		}
		if err := writeAtomicFile(cfg.Input, preScanned.CycloneDX, 0o600); err != nil {
			return &containerScanError{category: "could not write container inventory; nothing sent", detail: err}
		}
		st.LiveTargetKind = "k8s-scope"
		return sp.save(st)
	}
	if err := refreshK8sScopeInventoryWithCache(ctx, cfgPath, cfg, spec, cache); err != nil {
		return err
	}
	st.LiveTargetKind = "k8s-scope"
	return sp.save(st)
}

// refreshK8sScopeInventoryWithCache re-discovers all live containers in a saved
// Kubernetes namespace/cluster scope, deduplicates shared (imageID, platform)
// pulls via OCIScanCache, skips structural non-scannable targets (bare config
// IDs, unsupported/scratch distros, and operator-skipped registries), and fails
// closed on any rollout or transient error so previous inventory is never
// replaced with an incomplete snapshot.
func refreshK8sScopeInventoryWithCache(ctx context.Context, cfgPath string, cfg Config, spec k8sScopeSpec, cache *OCIScanCache) error {
	if cfg.Format != "" && cfg.Format != "cyclonedx" {
		return &containerScanError{
			category: "source config format does not support container/image scanning; nothing sent",
			detail:   fmt.Errorf("container/image scan requires a CycloneDX source config (format %q cannot be overwritten)", cfg.Format),
		}
	}
	if !pathWithinDir(cfg.Input, filepath.Dir(cfgPath)) {
		return &containerScanError{
			category: "source input path is outside the source folder; nothing sent",
			detail:   errors.New("container/image scan refuses to overwrite an input path outside the source folder"),
		}
	}
	report, partialErr, err := discoverK8sTargetsDetailedForNamespaces(ctx, spec.Context, spec.Namespaces, spec.AllNamespaces, spec.IncludeKubeSystem)
	if err != nil {
		return classifyK8sErr(err)
	}
	if partialErr != nil {
		return classifyK8sErr(partialErr)
	}
	if hasIncompleteScopeDiscovery(report) {
		return classifyK8sErr(k8s.ErrIncompleteDiscovery)
	}
	discovered := report.Targets
	if len(discovered) == 0 {
		return classifyK8sErr(k8s.ErrNoRunningPods)
	}
	if cache == nil {
		cache = NewOCIScanCache()
	}
	skipRegs := map[string]bool{}
	for _, r := range spec.SkipRegistries {
		if k := strings.ToLower(strings.TrimSpace(r)); k != "" {
			skipRegs[k] = true
		}
	}
	// If partial node lookup failure split a workload/container across
	// known and unknown platforms with >1 distinct digest, fail closed under
	// rather than publishing both digests of a concealed rollout.
	if hasAmbiguousUnknownNodeRollout(discovered, skipRegs) {
		return classifyK8sErr(k8s.ErrNodePlatformUnavailable)
	}
	var rawDocs [][]byte
	for _, tgt := range discovered {
		if !tgt.Verifiable {
			continue
		}
		if len(tgt.DivergentDigests) > 1 {
			allSkipped := true
			for _, d := range tgt.DivergentDigests {
				if reg := registryForImageRef(d); reg == "" || !skipRegs[reg] {
					allSkipped = false
					break
				}
			}
			if allSkipped {
				continue
			}
			return classifyK8sErr(k8s.ErrWorkloadRolloutInProgress)
		}
		if reg := registryForImageRef(tgt.ImageRef); reg != "" && skipRegs[reg] {
			continue
		}
		res, serr := scanK8sTarget(ctx, tgt, cache)
		if serr != nil {
			if errors.Is(serr, container.ErrUnsupportedDistro) || errors.Is(serr, container.ErrUnsupportedLayerCompression) {
				continue
			}
			return classifyK8sErr(serr)
		}
		rawDocs = append(rawDocs, res.CycloneDX)
	}
	if len(rawDocs) == 0 {
		return &containerScanError{
			category: "no scannable container targets found in Kubernetes scope; nothing sent",
			detail:   errors.New("no scannable container targets found in Kubernetes scope"),
		}
	}
	mergedCDX, ok, merr := mergeCycloneDXDocs(rawDocs, "k8s-scope")
	if merr != nil {
		return &containerScanError{category: "could not merge container inventories; nothing sent", detail: merr}
	}
	if !ok {
		return &containerScanError{category: "could not merge container inventories; nothing sent", detail: ErrMalformed}
	}
	// Validate the complete merged document (including MaxRunRows)
	// before replacing cfg.Input so an oversized aggregate never clobbers the
	// last good inventory.
	consent, _ := readConsent(cfg.Consent)
	if _, perr := Project(mergedCDX, "cyclonedx", Rules{Private: cfg.Private, Consent: consent}); perr != nil {
		return perr
	}
	if err := writeAtomicFile(cfg.Input, mergedCDX, 0o600); err != nil {
		return &containerScanError{category: "could not write container inventory; nothing sent", detail: err}
	}
	return nil
}

// FanOutOutcome records the per-target result of a multi-target Kubernetes fan-out.
type FanOutOutcome struct {
	Target k8s.Target
	Result *container.Result
	Err    error
}

// FanOutK8sTargets scans and delivers each selected (namespace, workload, container,
// platform) target independently using an in-run OCIScanCache so identical
// (imageID, platform) images are fetched once and per-target failures never abort
// healthy targets.
func FanOutK8sTargets(ctx context.Context, targets []k8s.Target, cache *OCIScanCache, deliver func(ctx context.Context, tgt k8s.Target, res *container.Result) error) []FanOutOutcome {
	if cache == nil {
		cache = NewOCIScanCache()
	}
	outcomes := make([]FanOutOutcome, 0, len(targets))
	for _, tgt := range targets {
		res, err := scanK8sTarget(ctx, tgt, cache)
		if err != nil {
			outcomes = append(outcomes, FanOutOutcome{Target: tgt, Err: classifyK8sErr(err)})
			continue
		}
		if deliver != nil {
			if derr := deliver(ctx, tgt, res); derr != nil {
				outcomes = append(outcomes, FanOutOutcome{Target: tgt, Result: res, Err: derr})
				continue
			}
		}
		outcomes = append(outcomes, FanOutOutcome{Target: tgt, Result: res})
	}
	return outcomes
}

// k8sDefaultSourceName builds the editable default source label for one
// (namespace, workload, container, platform) target.
func k8sDefaultSourceName(tgt k8s.Target, mixedArch bool) string {
	w := strings.ReplaceAll(tgt.Workload, "/", "-")
	base := cleanNamePart(tgt.Namespace + "-" + w + "-" + tgt.Container)
	if mixedArch && tgt.Platform != "" {
		arch := tgt.Platform
		if _, a, ok := strings.Cut(tgt.Platform, "/"); ok && a != "" {
			arch = a
		}
		base = cleanNamePart(base + "-" + arch)
	}
	base = truncateName(base)
	if base == "" {
		return "k8s-source"
	}
	return base
}
