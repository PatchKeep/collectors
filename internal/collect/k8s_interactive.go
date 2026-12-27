package collect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/PatchKeep/collectors/internal/container"
	"github.com/PatchKeep/collectors/internal/k8s"
)

type k8sTargetSpec struct {
	Context   string `json:"context,omitempty"`
	Namespace string `json:"namespace"`
	Workload  string `json:"workload"`
	Container string `json:"container,omitempty"`
	Platform  string `json:"platform,omitempty"`
}

// k8sScopeSpec stores a live Kubernetes namespace/cluster scope locally in
// meta.json so interactive Rescan and unattended cron/launchd/systemd --rescan
// re-discover active workloads cleanly without hardcoding stale pod/deployment
// snapshots.
type k8sScopeSpec struct {
	Context           string   `json:"context,omitempty"`
	Namespaces        []string `json:"namespaces,omitempty"`
	AllNamespaces     bool     `json:"all_namespaces,omitempty"`
	IncludeKubeSystem bool     `json:"include_kube_system,omitempty"`
	SkipRegistries    []string `json:"skip_registries,omitempty"`
}

func encodeK8sScopeSpec(s k8sScopeSpec) string {
	if s.AllNamespaces {
		s.Namespaces = nil
	} else if len(s.Namespaces) > 1 {
		cp := append([]string(nil), s.Namespaces...)
		sort.Strings(cp)
		s.Namespaces = cp
	}
	if len(s.SkipRegistries) > 1 {
		cp := append([]string(nil), s.SkipRegistries...)
		sort.Strings(cp)
		s.SkipRegistries = cp
	}
	b, _ := json.Marshal(s)
	return string(b)
}

func decodeK8sScopeSpec(raw string) (k8sScopeSpec, bool) {
	var s k8sScopeSpec
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		return k8sScopeSpec{}, false
	}
	if !s.AllNamespaces && len(s.Namespaces) == 0 {
		return k8sScopeSpec{}, false
	}
	return s, true
}

func formatK8sScopeShort(s k8sScopeSpec) string {
	var scopePart string
	switch {
	case s.AllNamespaces && s.IncludeKubeSystem:
		scopePart = "all namespaces"
	case s.AllNamespaces:
		scopePart = "all namespaces (excl. kube-system)"
	case len(s.Namespaces) == 1:
		scopePart = s.Namespaces[0]
	default:
		scopePart = fmt.Sprintf("%d namespaces", len(s.Namespaces))
	}
	if s.Context != "" {
		return s.Context + " · " + scopePart
	}
	return scopePart
}

func encodeK8sTargetSpec(s k8sTargetSpec) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func decodeK8sTargetSpec(raw string) (k8sTargetSpec, bool) {
	var s k8sTargetSpec
	if err := json.Unmarshal([]byte(raw), &s); err != nil || s.Namespace == "" || s.Workload == "" {
		return k8sTargetSpec{}, false
	}
	return s, true
}

func k8sTargetKey(s k8sTargetSpec) string {
	return strings.ToLower(strings.TrimSpace(s.Context)) + "\x00" +
		strings.ToLower(strings.TrimSpace(s.Namespace)) + "\x00" +
		strings.ToLower(strings.TrimSpace(s.Workload)) + "\x00" +
		strings.ToLower(strings.TrimSpace(s.Container)) + "\x00" +
		strings.ToLower(strings.TrimSpace(s.Platform))
}

func existingK8sTargetKeys(patchkeepDir, projectID string) map[string]bool {
	out := map[string]bool{}
	if patchkeepDir == "" {
		return out
	}
	wantProj := strings.TrimSpace(projectID)
	for _, src := range discoverSources(patchkeepDir) {
		if wantProj != "" && !strings.EqualFold(strings.TrimSpace(src.meta.ProjectID), wantProj) {
			continue
		}
		for _, dt := range savedTargetsForSource(src) {
			if dt.Stack != "k8s-workload" {
				continue
			}
			if spec, ok := decodeK8sTargetSpec(dt.Path); ok {
				out[k8sTargetKey(spec)] = true
			}
		}
	}
	return out
}

func k8sSpecArgs(s k8sTargetSpec) []string {
	args := []string{"--stack", "k8s-workload"}
	if s.Context != "" {
		args = append(args, "--context", s.Context)
	}
	args = append(args, "--namespace", s.Namespace, "--workload", s.Workload)
	if s.Container != "" {
		args = append(args, "--container", s.Container)
	}
	if s.Platform != "" {
		args = append(args, "--platform", s.Platform)
	}
	return args
}

func combinedTargetsLiveKind(targets []discoveredTarget) string {
	best := ""
	for _, t := range targets {
		best = higherPriorityLiveKind(best, normalizeLiveTargetKind(t.Stack))
	}
	return best
}

func savedTargetsLiveKind(targets []savedTarget) string {
	best := ""
	for _, t := range targets {
		best = higherPriorityLiveKind(best, normalizeLiveTargetKind(t.Stack))
	}
	return best
}

func allSavedTargetsStack(targets []savedTarget, stack string) bool {
	if len(targets) == 0 {
		return false
	}
	for _, t := range targets {
		if t.Stack != stack {
			return false
		}
	}
	return true
}

func formatK8sSpecShort(s k8sTargetSpec) string {
	if s.Container != "" {
		return fmt.Sprintf("%s/%s · %s", s.Namespace, s.Workload, s.Container)
	}
	return s.Namespace + "/" + s.Workload
}

func formatK8sLastTargetsHint(targets []savedTarget) string {
	ctxSet := map[string]bool{}
	nsSet := map[string]bool{}
	var onlyCtx, onlyNS string
	for _, t := range targets {
		spec, ok := decodeK8sTargetSpec(t.Path)
		if !ok {
			continue
		}
		if spec.Context != "" {
			ctxSet[spec.Context] = true
			onlyCtx = spec.Context
		}
		if spec.Namespace != "" {
			nsSet[spec.Namespace] = true
			onlyNS = spec.Namespace
		}
	}
	var parts []string
	if len(ctxSet) == 1 && onlyCtx != "" {
		parts = append(parts, onlyCtx)
	} else if len(ctxSet) > 1 {
		parts = append(parts, fmt.Sprintf("%d contexts", len(ctxSet)))
	}
	if len(nsSet) == 1 && onlyNS != "" {
		parts = append(parts, onlyNS)
	} else if len(nsSet) > 1 {
		parts = append(parts, fmt.Sprintf("%d namespaces", len(nsSet)))
	}
	return strings.Join(parts, " · ")
}

func k8sCombinedDefaultSourceName(targets []k8s.Target) string {
	nsSet := map[string]bool{}
	var onlyNS string
	for _, t := range targets {
		if t.Namespace != "" {
			nsSet[t.Namespace] = true
			onlyNS = t.Namespace
		}
	}
	// Never embed kubeconfig context/cluster names into outbound source names
	//.
	if len(nsSet) == 1 && onlyNS != "" {
		if base := truncateName(cleanNamePart(onlyNS + "-k8s")); base != "" {
			return base
		}
	}
	return "k8s-cluster"
}

func sameConsoleOrigin(a, b string) bool {
	na, erra := normalizeConsoleURL(a)
	nb, errb := normalizeConsoleURL(b)
	if erra != nil || errb != nil {
		return strings.EqualFold(strings.TrimRight(strings.TrimSpace(a), "/"), strings.TrimRight(strings.TrimSpace(b), "/"))
	}
	return strings.EqualFold(na, nb)
}

func grantMatchesDestination(g cliGrantRecord, wantProjectID, wantConsoleURL string) bool {
	if wantConsoleURL = strings.TrimSpace(wantConsoleURL); wantConsoleURL != "" {
		if !sameConsoleOrigin(g.ConsoleURL, wantConsoleURL) {
			return false
		}
	}
	if wantProjectID = strings.TrimSpace(wantProjectID); wantProjectID != "" {
		return strings.EqualFold(strings.TrimSpace(g.ProjectID), wantProjectID)
	}
	return true
}

// findGrantForProject returns an active cached CLI grant ONLY when the source
// carries a verified ProjectID matching both ProjectID and normalized console
// origin. Imported sources without a saved ProjectID never auto-reuse a cached
// grant by display name alone.
func findGrantForProject(patchkeepDir, projectID string) (*cliGrantRecord, bool) {
	wantID := strings.TrimSpace(projectID)
	if patchkeepDir == "" || wantID == "" {
		return nil, false
	}
	grants := loadCLIGrants(patchkeepDir)
	wantConsole := strings.TrimSpace(loadCLIConfig(patchkeepDir).ConsoleURL)
	for _, g := range grants {
		if g.Remaining > 0 && grantMatchesDestination(g, wantID, wantConsole) {
			cp := g
			return &cp, true
		}
	}
	return nil, false
}

type ociTargetSpec struct {
	Image    string `json:"image"`
	Platform string `json:"platform,omitempty"`
}

func encodeOCITargetSpec(image, platform string) string {
	if platform == "" {
		return image
	}
	b, _ := json.Marshal(ociTargetSpec{Image: image, Platform: platform})
	return string(b)
}

func decodeOCITargetSpec(raw string) ociTargetSpec {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "{") {
		var spec ociTargetSpec
		if json.Unmarshal([]byte(s), &spec) == nil && spec.Image != "" {
			return spec
		}
	}
	return ociTargetSpec{Image: s}
}

func ociSpecArgs(s ociTargetSpec) []string {
	args := []string{"--stack", "oci-image", "--image", s.Image}
	if s.Platform != "" {
		args = append(args, "--platform", s.Platform)
	}
	return args
}

func k8sTargetMenuLabel(t k8s.Target) string {
	label := fmt.Sprintf("%s · %s", t.Workload, t.Container)
	if t.IsNativeSidecar {
		label += " (sidecar)"
	} else if t.IsInit {
		label += " (init)"
	}
	return label
}

func registryForImageRef(imageRef string) string {
	if parsed, err := container.ParseOCIImageRef(imageRef); err == nil {
		return strings.ToLower(parsed.Registry)
	}
	return ""
}

func k8sTargetArchCounts(targets []k8s.Target) map[string]int {
	archCounts := map[string]int{}
	for _, t := range targets {
		archCounts[t.Namespace+"/"+t.Workload+"/"+t.Container]++
	}
	return archCounts
}

func k8sTargetSpecFromTarget(t k8s.Target) string {
	return encodeK8sTargetSpec(k8sTargetSpec{
		Context:   t.Context,
		Namespace: t.Namespace,
		Workload:  t.Workload,
		Container: t.Container,
		Platform:  t.Platform,
	})
}

func (u *termUI) pickK8sNamespacesMulti(
	ctx context.Context,
	kubeCtx string,
	prevSelected map[string]bool,
) (selectedNS []string, allNS bool, includeKubeSystem bool, nextSelected map[string]bool, ok bool, err error) {
	namespaces, nerr := k8s.ListNamespaces(ctx, kubeCtx, k8sOpts)
	if nerr != nil {
		raw, pok, perr := u.promptLine("Namespace(s) (comma-separated, or * for all namespaces)", "*")
		if perr != nil || !pok {
			return nil, false, false, prevSelected, false, perr
		}
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || trimmed == "*" {
			return nil, true, false, nil, true, nil
		}
		seen := map[string]bool{}
		var list []string
		for _, part := range strings.Split(trimmed, ",") {
			ns := strings.TrimSpace(part)
			if ns == "" || seen[ns] {
				continue
			}
			seen[ns] = true
			if ns == "kube-system" {
				includeKubeSystem = true
			}
			list = append(list, ns)
		}
		if len(list) == 0 {
			return nil, false, false, prevSelected, false, nil
		}
		return list, false, includeKubeSystem, seen, true, nil
	}
	if len(namespaces) == 0 {
		fmt.Fprintf(u.out, "\n  %s No namespaces found in context %s.\n", u.paint(colAmber, "!"), kubeCtx)
		return nil, false, false, prevSelected, false, nil
	}

	items := make([]multiItem, 0, len(namespaces))
	for _, ns := range namespaces {
		sel := ns != "kube-system" || len(namespaces) == 1
		if prevSelected != nil {
			sel = prevSelected[ns]
		}
		hint := ""
		if ns == "kube-system" {
			hint = "system namespace · Space to include"
		}
		items = append(items, multiItem{
			id:       ns,
			label:    ns,
			hint:     hint,
			selected: sel,
		})
	}
	picked, pok, perr := u.chooseMulti("Select namespaces", "Context: "+kubeCtx, items)
	if perr != nil || !pok || len(picked) == 0 {
		return nil, false, false, prevSelected, false, perr
	}
	nextSel := make(map[string]bool, len(picked))
	for _, ns := range picked {
		nextSel[ns] = true
		if ns == "kube-system" {
			includeKubeSystem = true
		}
	}
	allNonSystemSelected := len(namespaces) > 1
	for _, ns := range namespaces {
		if ns == "kube-system" {
			continue
		}
		if !nextSel[ns] {
			allNonSystemSelected = false
			break
		}
	}
	return picked, allNonSystemSelected, includeKubeSystem, nextSel, true, nil
}

func hasIncompleteScopeDiscovery(rep k8s.DiscoveryReport) bool {
	return rep.SkippedNonReadyPods > 0 || rep.SkippedEmptyImageIDs > 0 || rep.ControllerLookupErrs > 0
}

type k8sWorkloadGroupKey struct {
	ns        string
	workload  string
	isInit    bool
	container string
}

func k8sGroupKeyForTarget(t k8s.Target) k8sWorkloadGroupKey {
	return k8sWorkloadGroupKey{ns: t.Namespace, workload: t.Workload, isInit: t.IsInit, container: t.Container}
}

// ambiguousUnknownNodeGroups returns the set of (namespace, workload, isInit,
// container) groups where any replica has an unknown node platform (partial or
// denied `kubectl get node`) AND the group carries >1 distinct non-skipped
// digest — a concealed split rollout. Verified
// mixed-architecture workloads (all nodes known) and shared-digest fallbacks
// (1 digest across unknown nodes) are not flagged.
func ambiguousUnknownNodeGroups(targets []k8s.Target, skipRegs map[string]bool) map[k8sWorkloadGroupKey]bool {
	type groupInfo struct {
		unknownNode bool
		digests     map[string]bool
	}
	groups := map[k8sWorkloadGroupKey]*groupInfo{}
	for _, t := range targets {
		if !t.Verifiable {
			continue
		}
		var refs []string
		if len(t.DivergentDigests) > 1 {
			refs = t.DivergentDigests
		} else if t.ImageRef != "" {
			refs = []string{t.ImageRef}
		}
		var kept []string
		for _, r := range refs {
			if len(skipRegs) > 0 {
				if reg := registryForImageRef(r); reg != "" && skipRegs[reg] {
					continue
				}
			}
			kept = append(kept, r)
		}
		if len(kept) == 0 {
			continue
		}
		k := k8sGroupKeyForTarget(t)
		g := groups[k]
		if g == nil {
			g = &groupInfo{digests: map[string]bool{}}
			groups[k] = g
		}
		if t.NodePlatformUnknown || t.Platform == "" {
			g.unknownNode = true
		}
		for _, r := range kept {
			g.digests[r] = true
		}
	}
	out := map[k8sWorkloadGroupKey]bool{}
	for k, g := range groups {
		if g.unknownNode && len(g.digests) > 1 {
			out[k] = true
		}
	}
	return out
}

func hasAmbiguousUnknownNodeRollout(targets []k8s.Target, skipRegs map[string]bool) bool {
	return len(ambiguousUnknownNodeGroups(targets, skipRegs)) > 0
}

func discoverK8sTargetsDetailedForNamespaces(
	ctx context.Context,
	kubeCtx string,
	selectedNS []string,
	allNS, includeKubeSystem bool,
) (k8s.DiscoveryReport, error, error) {
	var scopeNS []string
	if !allNS {
		scopeNS = selectedNS
	}
	rep, err := k8s.DiscoverTargetsDetailedForNamespaces(ctx, kubeCtx, scopeNS, includeKubeSystem, k8sOpts)
	if err == nil {
		return rep, nil, nil
	}
	// If cluster-wide `get pods -A` is denied by namespace-scoped RBAC, fall back
	// to querying each selected namespace individually. When an all-namespaces
	// k8s-scope has no static Namespaces list, re-list readable namespaces first.
	nsList := selectedNS
	if len(nsList) == 0 && allNS {
		listed, lerr := k8s.ListNamespaces(ctx, kubeCtx, k8sOpts)
		if lerr != nil {
			return k8s.DiscoveryReport{}, nil, err
		}
		for _, ns := range listed {
			if !includeKubeSystem && ns == "kube-system" {
				continue
			}
			nsList = append(nsList, ns)
		}
	}
	if len(nsList) == 0 {
		return k8s.DiscoveryReport{}, nil, err
	}
	var combined k8s.DiscoveryReport
	var firstErr error
	succeeded := 0
	for _, ns := range nsList {
		nsRep, nerr := k8s.DiscoverTargetsDetailed(ctx, kubeCtx, ns, true, k8sOpts)
		if nerr != nil {
			if firstErr == nil {
				firstErr = nerr
			}
			continue
		}
		succeeded++
		combined.Targets = append(combined.Targets, nsRep.Targets...)
		combined.SkippedNonReadyPods += nsRep.SkippedNonReadyPods
		combined.SkippedEmptyImageIDs += nsRep.SkippedEmptyImageIDs
		combined.ControllerLookupErrs += nsRep.ControllerLookupErrs
		combined.NodeLookupErrs += nsRep.NodeLookupErrs
		if nsRep.Degraded {
			combined.Degraded = true
		}
	}
	if succeeded == 0 {
		if firstErr != nil {
			return k8s.DiscoveryReport{}, nil, firstErr
		}
		return k8s.DiscoveryReport{}, nil, err
	}
	sort.Slice(combined.Targets, func(i, j int) bool {
		if combined.Targets[i].Namespace != combined.Targets[j].Namespace {
			return combined.Targets[i].Namespace < combined.Targets[j].Namespace
		}
		if combined.Targets[i].Workload != combined.Targets[j].Workload {
			return combined.Targets[i].Workload < combined.Targets[j].Workload
		}
		if combined.Targets[i].IsInit != combined.Targets[j].IsInit {
			return !combined.Targets[i].IsInit
		}
		if combined.Targets[i].Container != combined.Targets[j].Container {
			return combined.Targets[i].Container < combined.Targets[j].Container
		}
		return combined.Targets[i].Platform < combined.Targets[j].Platform
	})
	return combined, firstErr, nil
}

func (u *termUI) pickK8sTargetsMulti(
	kubeCtx string,
	discovered []k8s.Target,
	activeProjectID string,
	markExisting bool,
	prevSelected map[string]bool,
) ([]k8s.Target, map[string]bool, bool, bool, error) {
	nsSeen := map[string]bool{}
	for _, t := range discovered {
		nsSeen[t.Namespace] = true
	}
	multiNS := len(nsSeen) > 1

	var existing map[string]bool
	if markExisting {
		existing = existingK8sTargetKeys(u.patchkeepDir, activeProjectID)
	}

	ambiguousGroups := ambiguousUnknownNodeGroups(discovered, nil)
	items := make([]multiItem, 0, len(discovered))
	verifiableCount := 0
	steadyVerifiable := 0
	ambiguousCount := 0
	existingCount := 0
	newCount := 0
	for i, t := range discovered {
		label := k8sTargetMenuLabel(t)
		if multiNS {
			label = t.Namespace + "/" + label
		}
		hint := t.Platform
		if hint == "" {
			hint = "arch unknown"
		}
		id := fmt.Sprintf("t:%d", i)
		isAmbiguous := t.Verifiable && ambiguousGroups[k8sGroupKeyForTarget(t)]
		disabled := !t.Verifiable || isAmbiguous
		sel := false
		if !t.Verifiable {
			hint += " · unverifiable imageID"
		} else if isAmbiguous {
			ambiguousCount++
			hint += " · node platform unavailable (ambiguous digests)"
		} else {
			verifiableCount++
			if len(t.DivergentDigests) > 1 {
				hint += fmt.Sprintf(" · %d digests (rollout)", len(t.DivergentDigests))
				sel = false
			} else {
				steadyVerifiable++
				key := k8sTargetKey(k8sTargetSpec{
					Context:   t.Context,
					Namespace: t.Namespace,
					Workload:  t.Workload,
					Container: t.Container,
					Platform:  t.Platform,
				})
				if markExisting && existing[key] {
					hint += " · already connected"
					existingCount++
					sel = false
				} else {
					newCount++
					sel = true
				}
			}
			if prevSelected != nil {
				sel = prevSelected[id]
			}
		}
		items = append(items, multiItem{
			id:       id,
			label:    label,
			hint:     hint,
			selected: sel,
			disabled: disabled,
		})
	}
	if verifiableCount == 0 {
		if ambiguousCount > 0 {
			fmt.Fprintf(u.out, "\n  %s Refused: %d container target(s) have multiple digests with unknown node platform (cannot verify rollout vs multi-arch).\n", u.paint(colAmber, "!"), ambiguousCount)
		} else {
			fmt.Fprintf(u.out, "\n  %s Found %d container(s), but none have a verified pullable image digest.\n", u.paint(colAmber, "!"), len(discovered))
		}
		return nil, prevSelected, false, false, nil
	}

	sub := fmt.Sprintf("Context: %s · %d verifiable target(s)", kubeCtx, verifiableCount)
	if markExisting && existingCount > 0 {
		if newCount == 0 {
			sub = fmt.Sprintf("Context: %s · all %d already connected (press 'a' to select anyway)", kubeCtx, verifiableCount)
		} else {
			sub = fmt.Sprintf("Context: %s · %d new pre-selected (%d already connected)", kubeCtx, newCount, existingCount)
		}
	}
	pickedIDs, ok, err := u.chooseMulti("Select container targets", sub, items)
	if err != nil || !ok || len(pickedIDs) == 0 {
		return nil, prevSelected, false, false, err
	}
	nextSel := make(map[string]bool, len(pickedIDs))
	chosen := make([]k8s.Target, 0, len(pickedIDs))
	selectedSteady := 0
	for _, id := range pickedIDs {
		var idx int
		if _, serr := fmt.Sscanf(id, "t:%d", &idx); serr != nil || idx < 0 || idx >= len(discovered) {
			continue
		}
		tgt := discovered[idx]
		if !tgt.Verifiable || ambiguousGroups[k8sGroupKeyForTarget(tgt)] {
			continue
		}
		nextSel[id] = true
		if len(tgt.DivergentDigests) <= 1 {
			selectedSteady++
		}
		chosen = append(chosen, tgt)
	}
	if len(chosen) == 0 {
		return nil, prevSelected, false, false, nil
	}
	// Only treat as full-scope selection when EVERY verifiable target in the
	// discovered scope is steady (no mid-rollout or ambiguous-node targets omitted)
	// and selected.
	allSteadySelected := ambiguousCount == 0 && verifiableCount > 0 && steadyVerifiable == verifiableCount && len(chosen) == verifiableCount && selectedSteady == verifiableCount
	return chosen, nextSel, allSteadySelected, true, nil
}

func (u *termUI) resolveK8sRolloutTargets(ctx context.Context, chosen []k8s.Target) ([]k8s.Target, bool, error) {
	resolved := append([]k8s.Target(nil), chosen...)
	for i := range resolved {
		if len(resolved[i].DivergentDigests) <= 1 {
			continue
		}
		var dItems []menuItem
		for di, d := range resolved[i].DivergentDigests {
			dItems = append(dItems, menuItem{id: fmt.Sprintf("d:%d", di), label: d})
		}
		dItems = append(dItems, menuItem{id: "back", label: "Back"})
		sub := resolved[i].Namespace + "/" + resolved[i].Workload + " · " + resolved[i].Container
		dPick, derr := u.chooseMenu("Rollout in progress — select which image digest to scan", sub, dItems)
		if derr != nil || dPick == "" || dPick == "back" {
			return nil, false, derr
		}
		var dIdx int
		if _, err := fmt.Sscanf(dPick, "d:%d", &dIdx); err != nil || dIdx < 0 || dIdx >= len(resolved[i].DivergentDigests) {
			return nil, false, nil
		}
		resolved[i].ImageRef = resolved[i].DivergentDigests[dIdx]
		resolved[i].DivergentDigests = nil
	}
	return resolved, true, nil
}

func (u *termUI) handleK8sRegistryAuth(reg string, authErr *container.RegistryAuthError, tgt k8s.Target) (string, error) {
	statusPart := ""
	if authErr.StatusCode > 0 {
		statusPart = fmt.Sprintf(" (HTTP %d)", authErr.StatusCode)
	}
	fmt.Fprintf(u.out, "\n  %s Registry authentication failed for %s%s\n",
		u.paint(colAmber, "!"), u.paint(colBold, reg), statusPart)
	if authErr.CredSource != "" || authErr.Reason != "" {
		detail := strings.TrimSpace(authErr.CredSource)
		if authErr.Reason != "" {
			if detail != "" {
				detail += " · " + authErr.Reason
			} else {
				detail = authErr.Reason
			}
		}
		fmt.Fprintf(u.out, "    %s\n", u.paint(colDim, detail))
	}
	if authErr.Hint != "" {
		fmt.Fprintf(u.out, "    %s %s\n", u.paint(colDim, "Local login:"), authErr.Hint)
	}
	return u.chooseMenu(
		"How should PatchKeep handle "+reg+"?",
		fmt.Sprintf("Hit on %s/%s (%s)", tgt.Namespace, tgt.Workload, tgt.Container),
		[]menuItem{
			{id: "retry", label: "Retry " + reg + " now", hint: "sign in from another terminal, then press Enter"},
			{id: "skip", label: "Skip remaining targets on " + reg, hint: "continue scanning targets on other registries"},
			{id: "continue", label: "Keep trying other repos on " + reg, hint: "for mixed public/private registries"},
			{id: "cancel", label: "Stop Kubernetes scan"},
		},
	)
}

func (u *termUI) printBypassedRegistries(skippedRegCounts map[string]int, registryHints map[string]string) {
	if len(skippedRegCounts) == 0 {
		return
	}
	var regs []string
	for r := range skippedRegCounts {
		regs = append(regs, r)
	}
	sort.Strings(regs)
	fmt.Fprintln(u.out)
	for _, r := range regs {
		hint := registryHints[r]
		if hint == "" {
			hint = container.RegistryLoginHint(r)
		}
		fmt.Fprintf(u.out, "  %s Bypassed %d target(s) on %s (1 failed + %d skipped) — run: %s\n",
			u.paint(colAmber, "!"), skippedRegCounts[r], r, skippedRegCounts[r]-1, hint)
	}
}

// scanK8sTargetsForCombine streams each unique (imageID, platform) once via
// OCIScanCache, isolates per-target failures so healthy containers still
// combine cleanly, and distinguishes structural skips (unsupported/scratch
// distros, user-skipped registries) from unexpected transient failures so
// full-scope combines can persist as live k8s-scope targets safely.
func (u *termUI) scanK8sTargetsForCombine(
	ctx context.Context,
	targets []k8s.Target,
) ([]discoveredTarget, map[string]*container.Result, []string, int, bool, error) {
	if hasAmbiguousUnknownNodeRollout(targets, nil) {
		fmt.Fprintf(u.out, "\n  %s Refused: multiple digests observed with unknown node platform; nothing sent.\n", u.paint(colAmber, "!"))
		return nil, nil, nil, 0, false, nil
	}
	cache := NewOCIScanCache()
	preScanned := map[string]*container.Result{}
	var ready []discoveredTarget
	failed := 0
	transientFailed := 0
	skipped := 0
	skipRegistry := map[string]bool{}
	continueRegistry := map[string]bool{}
	succeededRegs := map[string]bool{}
	skippedRegCounts := map[string]int{}
	registryHints := map[string]string{}

	for i := 0; i < len(targets); i++ {
		tgt := targets[i]
		regHost := registryForImageRef(tgt.ImageRef)
		if regHost != "" && skipRegistry[regHost] {
			skipped++
			skippedRegCounts[regHost]++
			continue
		}
		fmt.Fprintf(u.out, "  %s [%d/%d] Scanning %s/%s (%s)…\n",
			u.paint(colCyan, "…"), i+1, len(targets), tgt.Namespace, tgt.Workload, tgt.Container)
		res, err := scanK8sTarget(ctx, tgt, cache)
		if err != nil {
			var authErr *container.RegistryAuthError
			if errors.As(err, &authErr) {
				reg := strings.ToLower(authErr.Registry)
				if reg == "" {
					reg = regHost
				}
				if authErr.Hint != "" {
					registryHints[reg] = authErr.Hint
				}
				if reg != "" && !continueRegistry[reg] {
					act, aerr := u.handleK8sRegistryAuth(reg, authErr, tgt)
					if aerr != nil {
						if errors.Is(aerr, errAbort) || errors.Is(aerr, errExit) {
							return nil, nil, nil, 0, false, aerr
						}
						failed++
						transientFailed++
						continue
					}
					switch act {
					case "retry":
						cache.InvalidateRegistry(reg)
						i--
						continue
					case "skip":
						skipRegistry[reg] = true
						failed++
						skippedRegCounts[reg]++
						continue
					case "continue":
						continueRegistry[reg] = true
						failed++
						transientFailed++
						fmt.Fprintf(u.out, "  %s Skipped %s/%s (%s): auth denied for %s\n", u.paint(colAmber, "!"), tgt.Namespace, tgt.Workload, tgt.Container, reg)
						continue
					default:
						fmt.Fprintf(u.out, "\n  %s Kubernetes scan stopped; nothing sent.\n", u.paint(colAmber, "!"))
						return nil, nil, nil, 0, false, nil
					}
				}
				failed++
				transientFailed++
				fmt.Fprintf(u.out, "  %s Skipped %s/%s (%s): auth denied for %s\n", u.paint(colAmber, "!"), tgt.Namespace, tgt.Workload, tgt.Container, reg)
				continue
			}
			failed++
			if !errors.Is(err, container.ErrUnsupportedDistro) && !errors.Is(err, container.ErrUnsupportedLayerCompression) {
				transientFailed++
			}
			fmt.Fprintf(u.out, "  %s Skipped %s/%s (%s): %v\n", u.paint(colAmber, "!"), tgt.Namespace, tgt.Workload, tgt.Container, err)
			continue
		}
		spec := k8sTargetSpecFromTarget(tgt)
		preScanned[spec] = res
		if regHost != "" {
			succeededRegs[regHost] = true
		}
		ready = append(ready, discoveredTarget{Stack: "k8s-workload", Path: spec, RelDir: ".", Scannable: true})
	}

	u.printBypassedRegistries(skippedRegCounts, registryHints)
	if len(ready) == 0 {
		fmt.Fprintf(u.out, "\n  %s No Kubernetes targets could be scanned (%d failed, %d skipped); nothing sent.\n",
			u.paint(colAmber, "!"), failed, skipped)
		return nil, nil, nil, transientFailed, false, nil
	}
	fmt.Fprintf(u.out, "\n  %s Scanned %d of %d Kubernetes target(s)", u.paint(colGreen, u.markOK()), len(ready), len(targets))
	if failed > 0 || skipped > 0 {
		fmt.Fprintf(u.out, " (%d failed, %d skipped)", failed, skipped)
	}
	fmt.Fprintf(u.out, " · %d unique image fetch(es).\n", cache.Fetches)
	var skipRegs []string
	for r := range skipRegistry {
		// If another target on this same registry already succeeded (e.g. a
		// public Docker Hub / GHCR image alongside a private 401 repo), refuse
		// k8s-scope promotion so future rescans never silently drop the
		// already-scanned public workloads.
		if succeededRegs[r] {
			transientFailed++
		}
		skipRegs = append(skipRegs, r)
	}
	sort.Strings(skipRegs)
	return ready, preScanned, skipRegs, transientFailed, true, nil
}

func hasRolloutTargets(targets []k8s.Target) bool {
	for _, t := range targets {
		if len(t.DivergentDigests) > 1 {
			return true
		}
	}
	return false
}

// buildCombinedK8sTargets promotes a clean full-scope combine (all verifiable
// targets in the chosen namespace(s)/cluster selected with zero unexpected
// transient failures) to a live k8s-scope target so future rescans and
// cron/launchd/systemd jobs re-discover workloads dynamically. Cherry-picked
// subsets or partial transient-failure runs remain explicit k8s-workload lists.
func buildCombinedK8sTargets(
	kubeCtx string,
	selectedNS []string,
	allNS, includeKS, allSteadySelected, hadRollout bool,
	ready []discoveredTarget,
	preScanned map[string]*container.Result,
	skipRegistries []string,
	transientFailed int,
) ([]discoveredTarget, map[string]*container.Result) {
	if !allSteadySelected || hadRollout || transientFailed > 0 || len(ready) == 0 {
		return ready, preScanned
	}
	rawDocs := make([][]byte, 0, len(ready))
	for _, dt := range ready {
		res := preScanned[dt.Path]
		if res == nil || len(res.CycloneDX) == 0 {
			return ready, preScanned
		}
		rawDocs = append(rawDocs, res.CycloneDX)
	}
	mergedCDX, ok, err := mergeCycloneDXDocs(rawDocs, "k8s-scope")
	if err != nil || !ok {
		return ready, preScanned
	}
	scope := k8sScopeSpec{
		Context:           kubeCtx,
		AllNamespaces:     allNS,
		IncludeKubeSystem: includeKS,
		SkipRegistries:    skipRegistries,
	}
	if !allNS {
		scope.Namespaces = selectedNS
	}
	scopePath := encodeK8sScopeSpec(scope)
	return []discoveredTarget{{Stack: "k8s-scope", Path: scopePath, RelDir: ".", Scannable: true}},
		map[string]*container.Result{scopePath: {CycloneDX: mergedCDX}}
}

// combineSelectedK8sTargets resolves any rollout picks, scans unique images,
// and builds the combined targets (promoting clean full-scope selections to a
// live k8s-scope only when discovery was complete and no partial failures
// occurred).
func (u *termUI) combineSelectedK8sTargets(
	ctx context.Context,
	kubeCtx string,
	selectedNS []string,
	allNS, includeKS, allSteadySelected, partialDiscovery bool,
	chosen []k8s.Target,
) ([]discoveredTarget, map[string]*container.Result, bool, error) {
	hadRollout := hasRolloutTargets(chosen)
	resolved, rok, rerr := u.resolveK8sRolloutTargets(ctx, chosen)
	if rerr != nil || !rok {
		return nil, nil, false, rerr
	}
	readyTargets, pre, skipRegs, transientFailed, scanOK, serr := u.scanK8sTargetsForCombine(ctx, resolved)
	if serr != nil || !scanOK || len(readyTargets) == 0 {
		return nil, nil, false, serr
	}
	finalTargets, finalPre := buildCombinedK8sTargets(
		kubeCtx, selectedNS, allNS, includeKS, allSteadySelected && !partialDiscovery, hadRollout,
		readyTargets, pre, skipRegs, transientFailed,
	)
	return finalTargets, finalPre, true, nil
}

func (u *termUI) maybeFilterExistingForSeparate(targets []k8s.Target, activeProjectID string) ([]k8s.Target, bool, error) {
	existing := existingK8sTargetKeys(u.patchkeepDir, activeProjectID)
	if len(existing) == 0 {
		return targets, true, nil
	}
	var newTargets []k8s.Target
	for _, t := range targets {
		key := k8sTargetKey(k8sTargetSpec{
			Context:   t.Context,
			Namespace: t.Namespace,
			Workload:  t.Workload,
			Container: t.Container,
			Platform:  t.Platform,
		})
		if !existing[key] {
			newTargets = append(newTargets, t)
		}
	}
	existingCount := len(targets) - len(newTargets)
	if existingCount == 0 {
		return targets, true, nil
	}
	var dupItems []menuItem
	var title, sub string
	if len(newTargets) == 0 {
		title = fmt.Sprintf("All %d selected target(s) are already connected in this project", len(targets))
		sub = "Rescan existing sources from the main menu, or add duplicates explicitly"
		dupItems = []menuItem{
			{id: "back", label: "Back", hint: "rescan existing sources from the main menu"},
			{id: "all", label: fmt.Sprintf("Include all %d target(s) anyway", len(targets)), hint: "creates additional sources for existing targets"},
		}
	} else {
		title = fmt.Sprintf("%d of %d selected target(s) already connected in this project", existingCount, len(targets))
		sub = "Choose whether to add only new workloads or include existing ones"
		dupItems = []menuItem{
			{id: "new", label: fmt.Sprintf("Add %d new target(s) only", len(newTargets)), hint: fmt.Sprintf("skips %d already connected", existingCount)},
			{id: "all", label: fmt.Sprintf("Include all %d target(s)", len(targets)), hint: "creates additional sources for existing targets"},
			{id: "back", label: "Back"},
		}
	}
	dupChoice, derr := u.chooseMenu(title, sub, dupItems)
	if derr != nil || dupChoice == "" || dupChoice == "back" {
		return nil, false, derr
	}
	if dupChoice == "new" {
		return newTargets, true, nil
	}
	return targets, true, nil
}

func (u *termUI) provisionK8sSeparateSources(
	ctx context.Context,
	grant *cliGrantRecord,
	verifiable []k8s.Target,
	archCounts map[string]int,
	labelStyle string,
) (bool, error) {
	if hasAmbiguousUnknownNodeRollout(verifiable, nil) {
		fmt.Fprintf(u.out, "\n  %s Refused: multiple digests observed with unknown node platform; nothing sent.\n", u.paint(colAmber, "!"))
		return false, nil
	}
	cache := NewOCIScanCache()
	u.preScannedOCI = map[string]*container.Result{}
	defer func() { u.preScannedOCI = nil }()
	succeeded := 0
	failed := 0
	skipped := 0
	skipRegistry := map[string]bool{}
	continueRegistry := map[string]bool{}
	skippedRegCounts := map[string]int{}
	registryHints := map[string]string{}

	for i := 0; i < len(verifiable); i++ {
		tgt := verifiable[i]
		if grant.Remaining <= 0 {
			fmt.Fprintf(u.out, "\n  %s Pairing grant source limit reached after %d source(s).\n", u.paint(colAmber, "!"), succeeded)
			break
		}
		regHost := registryForImageRef(tgt.ImageRef)
		if regHost != "" && skipRegistry[regHost] {
			skipped++
			skippedRegCounts[regHost]++
			continue
		}
		// Stream each unique (imageID, platform) once via OCIScanCache and hand the
		// cached result directly to stageAndSendSourceBatch so no target re-downloads layers.
		fmt.Fprintf(u.out, "  %s [%d/%d] Scanning %s/%s (%s)…\n", u.paint(colCyan, "…"), i+1, len(verifiable), tgt.Namespace, tgt.Workload, tgt.Container)
		res, err := scanK8sTarget(ctx, tgt, cache)
		if err != nil {
			var authErr *container.RegistryAuthError
			if errors.As(err, &authErr) {
				reg := strings.ToLower(authErr.Registry)
				if reg == "" {
					reg = regHost
				}
				if authErr.Hint != "" {
					registryHints[reg] = authErr.Hint
				}
				if reg != "" && !continueRegistry[reg] {
					act, aerr := u.handleK8sRegistryAuth(reg, authErr, tgt)
					if aerr != nil {
						if errors.Is(aerr, errAbort) || errors.Is(aerr, errExit) {
							return succeeded > 0, aerr
						}
						skipRegistry[reg] = true
						failed++
						skippedRegCounts[reg]++
						continue
					}
					switch act {
					case "retry":
						cache.InvalidateRegistry(reg)
						i--
						continue
					case "skip":
						skipRegistry[reg] = true
						failed++
						skippedRegCounts[reg]++
						continue
					case "continue":
						continueRegistry[reg] = true
						failed++
						fmt.Fprintf(u.out, "  %s Skipped %s/%s (%s): auth denied for %s\n", u.paint(colAmber, "!"), tgt.Namespace, tgt.Workload, tgt.Container, reg)
						continue
					default:
						failed++
						i = len(verifiable)
						continue
					}
				}
				failed++
				fmt.Fprintf(u.out, "  %s Skipped %s/%s (%s): auth denied for %s\n", u.paint(colAmber, "!"), tgt.Namespace, tgt.Workload, tgt.Container, reg)
				continue
			}
			failed++
			fmt.Fprintf(u.out, "  %s Skipped %s/%s (%s): %v\n", u.paint(colAmber, "!"), tgt.Namespace, tgt.Workload, tgt.Container, err)
			continue
		}
		var name string
		if labelStyle == "neutral" {
			name = fmt.Sprintf("k8s-source-%d", i+1)
		} else {
			mixed := archCounts[tgt.Namespace+"/"+tgt.Workload+"/"+tgt.Container] > 1
			name = k8sDefaultSourceName(tgt, mixed)
		}
		spec := k8sTargetSpecFromTarget(tgt)
		u.preScannedOCI[spec] = res
		targets := []discoveredTarget{{Stack: "k8s-workload", Path: spec, RelDir: ".", Scannable: true}}
		sent, serr := u.stageAndSendSourceBatch(ctx, grant, name, coversForStack("k8s-workload"), targets)
		if sent {
			succeeded++
		}
		if errors.Is(serr, errExit) || errors.Is(serr, errAbort) {
			return succeeded > 0, serr
		}
		if errors.Is(serr, errCLIGrantLimit) {
			fmt.Fprintf(u.out, "\n  %s %s — stopping batch after %d source(s).\n", u.paint(colAmber, "!"), serr.Error(), succeeded)
			break
		}
		if serr != nil {
			if !sent {
				failed++
			}
			fmt.Fprintf(u.out, "  %s Failed %s/%s (%s): %v\n", u.paint(colAmber, "!"), tgt.Namespace, tgt.Workload, tgt.Container, serr)
			continue
		}
		if !sent {
			failed++
			continue
		}
	}
	u.printBypassedRegistries(skippedRegCounts, registryHints)
	fmt.Fprintf(u.out, "\n  %s Kubernetes fan-out complete: %d sent, %d failed, %d skipped (%d unique image fetch(es)).\n",
		u.paint(colGreen, u.markOK()), succeeded, failed, skipped, cache.Fetches)
	return succeeded > 0, nil
}

func (u *termUI) runK8sInteractiveFlow(ctx context.Context, grant *cliGrantRecord) (bool, error) {
	contexts, currentCtx, err := k8s.ListContexts(ctx, k8sOpts)
	if err != nil {
		fmt.Fprintf(u.out, "\n  %s Could not read kubectl contexts: %v\n", u.paint(colAmber, "!"), err)
		return false, nil
	}
	if len(contexts) == 0 {
		fmt.Fprintf(u.out, "\n  %s No kubectl contexts found in your kubeconfig.\n", u.paint(colAmber, "!"))
		return false, nil
	}

	var ctxItems []menuItem
	for _, c := range contexts {
		hint := ""
		if c == currentCtx {
			hint = "current"
		}
		ctxItems = append(ctxItems, menuItem{id: "ctx:" + c, label: c, hint: hint, submenu: true})
	}
	ctxItems = append(ctxItems, menuItem{id: "back", label: "Back", hint: ""})

	var activeProjectID string
	if grant != nil {
		activeProjectID = grant.ProjectID
	}

	lastCtx := ""
	if currentCtx != "" {
		lastCtx = "ctx:" + currentCtx
	}
	for {
		ctxChoice, cerr := u.chooseMenuAt("Select a Kubernetes context", "Read-only kubectl discovery · no cluster agent or secrets read", ctxItems, lastCtx)
		if cerr != nil || ctxChoice == "" || ctxChoice == "back" {
			return false, cerr
		}
		lastCtx = ctxChoice
		kubeCtx := strings.TrimPrefix(ctxChoice, "ctx:")

		var prevNS map[string]bool
		for {
			selectedNS, allNS, includeKS, nextNS, nsOK, nerr := u.pickK8sNamespacesMulti(ctx, kubeCtx, prevNS)
			if nerr != nil {
				return false, nerr
			}
			if !nsOK {
				break // back to context picker
			}
			prevNS = nextNS

			fmt.Fprintf(u.out, "\n  %s Discovering running containers via kubectl…\n", u.paint(colCyan, "…"))
			report, partialErr, derr := discoverK8sTargetsDetailedForNamespaces(ctx, kubeCtx, selectedNS, allNS, includeKS)
			if derr != nil {
				fmt.Fprintf(u.out, "  %s Discovery failed: %v\n", u.paint(colAmber, "!"), derr)
				continue
			}
			discovered := report.Targets
			incompleteDiscovery := hasIncompleteScopeDiscovery(report) || hasAmbiguousUnknownNodeRollout(discovered, nil)
			if partialErr != nil {
				fmt.Fprintf(u.out, "  %s Warning: some namespaces could not be queried (showing partial results): %v\n", u.paint(colAmber, "!"), partialErr)
			}
			if incompleteDiscovery {
				fmt.Fprintf(u.out, "  %s Note: cluster discovery saw non-ready pods, pending image IDs, ambiguous node platforms, or controller lookup errors — keeping explicit target list.\n", u.paint(colAmber, "!"))
			}
			if len(discovered) == 0 {
				fmt.Fprintf(u.out, "  %s No running Ready containers found.\n", u.paint(colAmber, "!"))
				continue
			}
			archCounts := k8sTargetArchCounts(discovered)
			partialDiscovery := partialErr != nil || incompleteDiscovery

			var prevTargets map[string]bool
			for {
				chosen, nextTargets, allSteadySelected, tOK, terr := u.pickK8sTargetsMulti(kubeCtx, discovered, activeProjectID, true, prevTargets)
				if terr != nil {
					return false, terr
				}
				if !tOK {
					break // back to namespace picker
				}
				prevTargets = nextTargets

				if len(chosen) == 1 {
					resolved, rok, rerr := u.resolveK8sRolloutTargets(ctx, chosen)
					if rerr != nil {
						return false, rerr
					}
					if !rok {
						continue
					}
					tgt := resolved[0]
					var preScanned *container.Result
					if len(chosen[0].DivergentDigests) > 1 {
						res, serr := scanK8sTarget(ctx, tgt, nil)
						if serr != nil {
							fmt.Fprintf(u.out, "\n  %s Scan failed: %v\n", u.paint(colAmber, "!"), serr)
							continue
						}
						preScanned = res
					}
					mixed := archCounts[tgt.Namespace+"/"+tgt.Workload+"/"+tgt.Container] > 1
					defName := k8sDefaultSourceName(tgt, mixed)
					name, ok, nerr := u.promptLine("Source name (or enter a neutral label like k8s-source-1)", defName)
					if nerr != nil {
						return false, nerr
					}
					if !ok || strings.TrimSpace(name) == "" {
						continue
					}
					spec := k8sTargetSpecFromTarget(tgt)
					if preScanned != nil {
						u.preScannedOCI = map[string]*container.Result{spec: preScanned}
						defer func() { u.preScannedOCI = nil }()
					}
					targets := []discoveredTarget{{Stack: "k8s-workload", Path: spec, RelDir: ".", Scannable: true}}
					return u.stageAndSendSource(ctx, grant, strings.TrimSpace(name), coversForStack("k8s-workload"), targets)
				}

				// Multiple targets selected: choose separate sources vs combined single source.
				sepHint := "1 source per container · deduplicates shared image digests"
				if grant != nil && grant.Remaining > 0 && len(chosen) > grant.Remaining {
					sepHint = fmt.Sprintf("session allows up to %d more source(s)", grant.Remaining)
				}
				orgChoice, oerr := u.chooseMenu(
					fmt.Sprintf("How should these %d Kubernetes targets be organized?", len(chosen)),
					"Add each container as its own source, or combine them into one source.",
					[]menuItem{
						{id: "separate", label: fmt.Sprintf("Add each as its own separate source (%d)", len(chosen)), hint: sepHint},
						{id: "combine", label: fmt.Sprintf("Combine all %d targets into ONE source", len(chosen)), hint: "merges into 1 source · deduplicates shared image digests"},
						{id: "back", label: "Back"},
					},
				)
				if oerr != nil {
					return false, oerr
				}
				if orgChoice == "" || orgChoice == "back" {
					continue
				}

				if orgChoice == "separate" && grant != nil && grant.Remaining > 0 && len(chosen) > grant.Remaining {
					limChoice, lerr := u.chooseMenu(
						fmt.Sprintf("Session allows up to %d more new source(s) (%d selected)", grant.Remaining, len(chosen)),
						"Provision up to the session limit, combine into one source, or narrow your selection",
						[]menuItem{
							{id: "first_grant", label: fmt.Sprintf("Provision first %d of %d targets", grant.Remaining, len(chosen)), hint: "creates separate sources up to session limit"},
							{id: "combine", label: fmt.Sprintf("Combine all %d targets into ONE source instead", len(chosen)), hint: "uses 1 source slot"},
							{id: "back", label: "Back"},
						},
					)
					if lerr != nil {
						return false, lerr
					}
					if limChoice == "" || limChoice == "back" {
						continue
					}
					if limChoice == "combine" {
						orgChoice = "combine"
					} else if limChoice == "first_grant" {
						chosen = chosen[:grant.Remaining]
					}
				}

				if orgChoice == "combine" {
					defName := k8sCombinedDefaultSourceName(chosen)
					name, ok, nerr := u.promptLine("Source name (or enter a neutral label like k8s-source-1)", defName)
					if nerr != nil {
						return false, nerr
					}
					if !ok || strings.TrimSpace(name) == "" {
						continue
					}
					finalTargets, finalPre, combOK, cerr := u.combineSelectedK8sTargets(
						ctx, kubeCtx, selectedNS, allNS, includeKS, allSteadySelected, partialDiscovery, chosen,
					)
					if cerr != nil {
						return false, cerr
					}
					if !combOK {
						continue
					}
					u.preScannedOCI = finalPre
					defer func() { u.preScannedOCI = nil }()
					return u.stageAndSendSource(ctx, grant, strings.TrimSpace(name), coversForStack(finalTargets[0].Stack), finalTargets)
				}

				resolved, rok, rerr := u.resolveK8sRolloutTargets(ctx, chosen)
				if rerr != nil {
					return false, rerr
				}
				if !rok {
					continue
				}

				labelStyle, lerr := u.chooseMenu(
					fmt.Sprintf("Provision %d Kubernetes target(s)", len(resolved)),
					"Choose how source names are labeled in your PatchKeep project",
					[]menuItem{
						{id: "descriptive", label: "Descriptive labels (<namespace>-<workload>-<container>)", hint: "stored as project source name; reports use opaque UUID"},
						{id: "neutral", label: "Neutral labels (k8s-source-1, k8s-source-2, …)", hint: "keeps namespace and workload names off PatchKeep"},
						{id: "back", label: "Back", hint: ""},
					},
				)
				if lerr != nil {
					return false, lerr
				}
				if labelStyle == "" || labelStyle == "back" {
					continue
				}
				return u.provisionK8sSeparateSources(ctx, grant, resolved, archCounts, labelStyle)
			}
		}
	}
}

// runK8sFromSourceFlow drives Kubernetes selection when entered from an existing
// single source (sourceFlow). It supports selecting 1 container, combining
// multiple/all containers across namespaces into this single source, OR adding
// multiple separate sources into the project directly without backing out.
func (u *termUI) runK8sFromSourceFlow(
	ctx context.Context,
	src *localSource,
) (targets []discoveredTarget, preScanned map[string]*container.Result, multiSent bool, ok bool, err error) {
	contexts, currentCtx, err := k8s.ListContexts(ctx, k8sOpts)
	if err != nil {
		fmt.Fprintf(u.out, "\n  %s Could not read kubectl contexts: %v\n", u.paint(colAmber, "!"), err)
		return nil, nil, false, false, nil
	}
	if len(contexts) == 0 {
		fmt.Fprintf(u.out, "\n  %s No kubectl contexts found in your kubeconfig.\n", u.paint(colAmber, "!"))
		return nil, nil, false, false, nil
	}

	var ctxItems []menuItem
	for _, c := range contexts {
		hint := ""
		if c == currentCtx {
			hint = "current"
		}
		ctxItems = append(ctxItems, menuItem{id: "ctx:" + c, label: c, hint: hint, submenu: true})
	}
	ctxItems = append(ctxItems, menuItem{id: "back", label: "Back", hint: ""})

	projLabel := strings.TrimSpace(src.meta.ProjectName)
	if projLabel == "" {
		projLabel = "your project"
	}

	lastCtx := ""
	if currentCtx != "" {
		lastCtx = "ctx:" + currentCtx
	}
	for {
		ctxChoice, cerr := u.chooseMenuAt("Select a Kubernetes context", "Read-only kubectl discovery · no cluster agent or secrets read", ctxItems, lastCtx)
		if cerr != nil || ctxChoice == "" || ctxChoice == "back" {
			return nil, nil, false, false, cerr
		}
		lastCtx = ctxChoice
		kubeCtx := strings.TrimPrefix(ctxChoice, "ctx:")

		var prevNS map[string]bool
		for {
			selectedNS, allNS, includeKS, nextNS, nsOK, nerr := u.pickK8sNamespacesMulti(ctx, kubeCtx, prevNS)
			if nerr != nil {
				return nil, nil, false, false, nerr
			}
			if !nsOK {
				break // back to context picker
			}
			prevNS = nextNS

			fmt.Fprintf(u.out, "\n  %s Discovering running containers via kubectl…\n", u.paint(colCyan, "…"))
			report, partialErr, derr := discoverK8sTargetsDetailedForNamespaces(ctx, kubeCtx, selectedNS, allNS, includeKS)
			if derr != nil {
				fmt.Fprintf(u.out, "  %s Discovery failed: %v\n", u.paint(colAmber, "!"), derr)
				continue
			}
			discovered := report.Targets
			incompleteDiscovery := hasIncompleteScopeDiscovery(report) || hasAmbiguousUnknownNodeRollout(discovered, nil)
			if partialErr != nil {
				fmt.Fprintf(u.out, "  %s Warning: some namespaces could not be queried (showing partial results): %v\n", u.paint(colAmber, "!"), partialErr)
			}
			if incompleteDiscovery {
				fmt.Fprintf(u.out, "  %s Note: cluster discovery saw non-ready pods, pending image IDs, ambiguous node platforms, or controller lookup errors — keeping explicit target list.\n", u.paint(colAmber, "!"))
			}
			if len(discovered) == 0 {
				fmt.Fprintf(u.out, "  %s No running Ready containers found.\n", u.paint(colAmber, "!"))
				continue
			}
			archCounts := k8sTargetArchCounts(discovered)
			partialDiscovery := partialErr != nil || incompleteDiscovery

			var prevTargets map[string]bool
			for {
				chosen, nextTargets, allSteadySelected, tOK, terr := u.pickK8sTargetsMulti(kubeCtx, discovered, src.meta.ProjectID, false, prevTargets)
				if terr != nil {
					return nil, nil, false, false, terr
				}
				if !tOK {
					break // back to namespace picker
				}
				prevTargets = nextTargets

				if len(chosen) == 1 {
					resolved, rok, rerr := u.resolveK8sRolloutTargets(ctx, chosen)
					if rerr != nil {
						return nil, nil, false, false, rerr
					}
					if !rok {
						continue
					}
					tgt := resolved[0]
					spec := k8sTargetSpecFromTarget(tgt)
					var pre map[string]*container.Result
					if len(chosen[0].DivergentDigests) > 1 {
						res, serr := scanK8sTarget(ctx, tgt, nil)
						if serr != nil {
							fmt.Fprintf(u.out, "\n  %s Scan failed: %v\n", u.paint(colAmber, "!"), serr)
							continue
						}
						pre = map[string]*container.Result{spec: res}
					}
					return []discoveredTarget{{Stack: "k8s-workload", Path: spec, RelDir: ".", Scannable: true}}, pre, false, true, nil
				}

				orgChoice, oerr := u.chooseMenu(
					fmt.Sprintf("How should these %d Kubernetes targets be scanned?", len(chosen)),
					"Combine them into this source, or add each as its own separate source.",
					[]menuItem{
						{id: "combine", label: fmt.Sprintf("Combine all %d into this source (%s)", len(chosen), src.displayLabel()), hint: "merges into 1 source · deduplicates shared image digests"},
						{id: "separate", label: fmt.Sprintf("Add each as its own separate source in %s (%d)", projLabel, len(chosen)), hint: "1 source per container · per-container risk tracking"},
						{id: "back", label: "Back"},
					},
				)
				if oerr != nil {
					return nil, nil, false, false, oerr
				}
				if orgChoice == "" || orgChoice == "back" {
					continue
				}

				if orgChoice == "combine" {
					finalTargets, finalPre, combOK, cerr := u.combineSelectedK8sTargets(
						ctx, kubeCtx, selectedNS, allNS, includeKS, allSteadySelected, partialDiscovery, chosen,
					)
					if cerr != nil {
						return nil, nil, false, false, cerr
					}
					if !combOK {
						continue
					}
					return finalTargets, finalPre, false, true, nil
				}

				// Separate sources requested from inside a single-source menu:
				// reuse a live CLI grant only when this source carries a verified
				// ProjectID matching both ProjectID and console origin.
				wantConsoleURL := strings.TrimSpace(loadCLIConfig(u.patchkeepDir).ConsoleURL)
				wantProjectID := strings.TrimSpace(src.meta.ProjectID)
				grant, hasGrant := findGrantForProject(u.patchkeepDir, wantProjectID)
				if !hasGrant {
					pairChoice, perr := u.chooseMenu(
						"Connect project to add multiple sources",
						fmt.Sprintf("Adding separate sources in %s requires a project pairing session on patkp.com", projLabel),
						[]menuItem{
							{id: "connect", label: "Connect on patkp.com now", hint: "approve project access in your browser"},
							{id: "back", label: "Back"},
						},
					)
					if perr != nil {
						return nil, nil, false, false, perr
					}
					if pairChoice != "connect" {
						continue
					}
					_, newGrant, cerr := u.connectFlow(ctx)
					if cerr != nil {
						if errors.Is(cerr, errAbort) || errors.Is(cerr, errExit) {
							return nil, nil, false, false, cerr
						}
						fmt.Fprintf(u.out, "\n  %s %s\n", u.paint(colRed, u.markX()), cerr.Error())
						continue
					}
					if newGrant == nil {
						fmt.Fprintf(u.out, "\n  %s Multi-source fan-out requires approving a project (add-source) session.\n", u.paint(colAmber, "!"))
						continue
					}
					if !grantMatchesDestination(*newGrant, wantProjectID, wantConsoleURL) {
						fmt.Fprintf(u.out, "\n  %s Approved pairing session targets %q (%s), which does not match %s — stopped so workloads are not provisioned into a different project.\n",
							u.paint(colAmber, "!"), newGrant.ProjectName, newGrant.ConsoleURL, projLabel)
						continue
					}
					if wantProjectID == "" {
						// Imported source without a saved ProjectID: require explicit
						// confirmation of the approved project destination before provisioning.
						destLabel := strings.TrimSpace(newGrant.ProjectName)
						if destLabel == "" {
							destLabel = newGrant.ProjectID
						}
						conf, cerr := u.chooseMenu(
							"Confirm destination project for separate sources",
							fmt.Sprintf("This source was imported without a saved project ID. Add separate sources to %q (%s)?", destLabel, newGrant.ConsoleURL),
							[]menuItem{
								{id: "confirm", label: fmt.Sprintf("Confirm: add separate sources to %s", destLabel), hint: newGrant.ConsoleURL},
								{id: "back", label: "Back"},
							},
						)
						if cerr != nil {
							return nil, nil, false, false, cerr
						}
						if conf != "confirm" {
							continue
						}
					}
					grant = newGrant
				}

				toProvision, dok, derr := u.maybeFilterExistingForSeparate(chosen, grant.ProjectID)
				if derr != nil {
					return nil, nil, false, false, derr
				}
				if !dok || len(toProvision) == 0 {
					continue
				}

				if grant.Remaining > 0 && len(toProvision) > grant.Remaining {
					limChoice, lerr := u.chooseMenu(
						fmt.Sprintf("Session allows up to %d more new source(s) (%d selected)", grant.Remaining, len(toProvision)),
						"Provision up to the session limit, combine into this source instead, or narrow your selection",
						[]menuItem{
							{id: "first_grant", label: fmt.Sprintf("Provision first %d of %d targets", grant.Remaining, len(toProvision)), hint: "creates separate sources up to session limit"},
							{id: "combine", label: fmt.Sprintf("Combine all %d targets into this source instead", len(chosen)), hint: "uses this existing source"},
							{id: "back", label: "Back"},
						},
					)
					if lerr != nil {
						return nil, nil, false, false, lerr
					}
					if limChoice == "" || limChoice == "back" {
						continue
					}
					if limChoice == "combine" {
						finalTargets, finalPre, combOK, cerr := u.combineSelectedK8sTargets(
							ctx, kubeCtx, selectedNS, allNS, includeKS, allSteadySelected, partialDiscovery, chosen,
						)
						if cerr != nil {
							return nil, nil, false, false, cerr
						}
						if !combOK {
							continue
						}
						return finalTargets, finalPre, false, true, nil
					}
					toProvision = toProvision[:grant.Remaining]
				}

				resolved, rok, rerr := u.resolveK8sRolloutTargets(ctx, toProvision)
				if rerr != nil {
					return nil, nil, false, false, rerr
				}
				if !rok {
					continue
				}

				labelStyle, lerr := u.chooseMenu(
					fmt.Sprintf("Provision %d Kubernetes target(s) in %s", len(resolved), grant.ProjectName),
					"Choose how source names are labeled in your PatchKeep project",
					[]menuItem{
						{id: "descriptive", label: "Descriptive labels (<namespace>-<workload>-<container>)", hint: "stored as project source name; reports use opaque UUID"},
						{id: "neutral", label: "Neutral labels (k8s-source-1, k8s-source-2, …)", hint: "keeps namespace and workload names off PatchKeep"},
						{id: "back", label: "Back", hint: ""},
					},
				)
				if lerr != nil {
					return nil, nil, false, false, lerr
				}
				if labelStyle == "" || labelStyle == "back" {
					continue
				}
				sent, perr := u.provisionK8sSeparateSources(ctx, grant, resolved, archCounts, labelStyle)
				return nil, nil, sent, false, perr
			}
		}
	}
}
