package collect

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/PatchKeep/collectors/internal/container"
	"github.com/PatchKeep/collectors/internal/k8s"
)

// ExtractComponent is one allowlisted component emitted by `patchkeep extract`
// for local review in the native Rust GUI.
type ExtractComponent struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	Declared  string `json:"declared,omitempty"`
}

// ExtractHeld is one locally held component with its reason (kept local unless
// explicitly tracked by the user).
type ExtractHeld struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	Reason    string `json:"reason"`
	IsSubject bool   `json:"is_subject,omitempty"`
}

// ExtractResult is the strict read-only local JSON envelope emitted by
// `patchkeep extract`. It never contacts PatchKeep servers.
type ExtractResult struct {
	Schema         string             `json:"schema"`
	Kind           string             `json:"kind"`
	System         string             `json:"system,omitempty"`
	Digest         string             `json:"digest,omitempty"`
	Platform       string             `json:"platform,omitempty"`
	Caveats        []string           `json:"caveats,omitempty"`
	ExcludedMounts []string           `json:"excluded_mounts,omitempty"`
	Components     []ExtractComponent `json:"components"`
	Held           []ExtractHeld      `json:"held,omitempty"`
	OmittedCount   int                `json:"omitted_count"`
	OmittedByType  map[string]int     `json:"omitted_by_type,omitempty"`
}

// ExtractK8sTarget is a local-only summary of one discovered Kubernetes
// (namespace, workload, container, platform) target.
type ExtractK8sTarget struct {
	Context             string   `json:"context"`
	Namespace           string   `json:"namespace"`
	Workload            string   `json:"workload"`
	Container           string   `json:"container"`
	IsInit              bool     `json:"is_init"`
	IsNativeSidecar     bool     `json:"is_native_sidecar,omitempty"`
	Platform            string   `json:"platform"`
	NodePlatformUnknown bool     `json:"node_platform_unknown"`
	ImageRef            string   `json:"image_ref"`
	RawImageID          string   `json:"raw_image_id"`
	ImageSpec           string   `json:"image_spec"`
	Verifiable          bool     `json:"verifiable"`
	DivergentDigests    []string `json:"divergent_digests,omitempty"`
	PodCount            int      `json:"pod_count"`
	DefaultSourceName   string   `json:"default_source_name"`
}

type extractErrorEnvelope struct {
	Error    string `json:"error"`
	Category string `json:"category"`
}

func writeExtractJSON(w io.Writer, v any) int {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return 1
	}
	return 0
}

func writeExtractErr(w io.Writer, err error) int {
	cat := "extraction failed; nothing sent"
	var ce *containerScanError
	if errors.As(err, &ce) && ce.category != "" {
		cat = ce.category
	} else if err != nil {
		// Keep generic usage errors brief without leaking raw URLs/paths.
		cat = err.Error()
	}
	_ = writeExtractJSON(w, extractErrorEnvelope{Error: cat, Category: cat})
	return 1
}

func projectToExtractResult(kind string, p Projection, res *container.Result, caveats []string) ExtractResult {
	held := make([]ExtractHeld, 0, len(p.Pending)+len(p.Kept))
	for _, h := range append(append([]Held{}, p.Pending...), p.Kept...) {
		held = append(held, ExtractHeld{
			Ecosystem: h.Ecosystem,
			Name:      h.Name,
			Version:   h.Version,
			Reason:    h.Reason,
			IsSubject: h.Reason == reasonSubject,
		})
	}
	// p.Omitted already counts Pending + Kept + NotCovered + Counted.
	// Subtract the held items we emit below so downstream privacy.rs owns the
	// per-held-item keep_local/track accounting without double-counting.
	baseOmitted := p.Omitted - len(held)
	if baseOmitted < 0 {
		baseOmitted = 0
	}
	out := ExtractResult{
		Schema:        "patchkeep.extract.v1",
		Kind:          kind,
		Components:    make([]ExtractComponent, 0, len(p.Rows)),
		Held:          held,
		OmittedCount:  baseOmitted,
		OmittedByType: p.ByType,
		Caveats:       caveats,
	}
	if res != nil {
		out.System = res.System
		out.Digest = res.Digest
		out.Platform = res.Platform
		out.ExcludedMounts = res.ExcludedMounts
	}
	if out.Digest == "" && p.ImageDigest != "" {
		out.Digest = p.ImageDigest
	}
	if out.Platform == "" && p.ImagePlatform != "" {
		out.Platform = p.ImagePlatform
	}
	for _, c := range p.Rows {
		out.Components = append(out.Components, ExtractComponent{
			Ecosystem: c.Ecosystem,
			Name:      c.Name,
			Version:   c.Version,
			Declared:  c.Declared,
		})
	}
	return out
}

// ExtractMain runs the read-only local `patchkeep extract` subcommand consumed
// by the Rust desktop GUI (`collector-rust/`).
// It never makes any network request to PatchKeep servers.
func ExtractMain(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("extract", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		kind              string
		kubeContext       string
		namespace         string
		allNamespaces     bool
		includeKubeSystem bool
		workload          string
		containerName     string
		imageRef          string
		platform          string
		tarPath           string
		binPath           string
		hostRoot          string
	)
	fs.StringVar(&kind, "kind", "", "extraction kind: k8s-contexts, k8s-namespaces, k8s-targets, k8s-workload, oci-image, docker-containers, docker-images, docker-container, docker-image, docker-tar, go-binary, linux-host")
	fs.StringVar(&kubeContext, "context", "", "kubeconfig context name")
	fs.StringVar(&namespace, "namespace", "", "Kubernetes namespace")
	fs.BoolVar(&allNamespaces, "all-namespaces", false, "discover targets across all namespaces")
	fs.BoolVar(&includeKubeSystem, "include-kube-system", false, "include kube-system namespace targets")
	fs.StringVar(&workload, "workload", "", "Kubernetes workload (e.g. deployment/api)")
	fs.StringVar(&containerName, "container", "", "container name or ID")
	fs.StringVar(&imageRef, "image", "", "container or OCI image reference")
	fs.StringVar(&platform, "platform", "", "OCI image platform (e.g. linux/amd64)")
	fs.StringVar(&tarPath, "tar", "", "path to local OCI or Docker tar archive")
	fs.StringVar(&binPath, "path", "", "path to local Go binary")
	fs.StringVar(&hostRoot, "host-root", "/", "filesystem root for linux-host scan")

	if err := fs.Parse(args); err != nil {
		return writeExtractErr(stdout, err)
	}

	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "k8s-contexts":
		ctxs, cur, err := k8s.ListContexts(ctx, k8sOpts)
		if err != nil {
			return writeExtractErr(stdout, classifyK8sErr(err))
		}
		if ctxs == nil {
			ctxs = []string{}
		}
		return writeExtractJSON(stdout, map[string]any{
			"schema":   "patchkeep.extract.v1",
			"kind":     "k8s-contexts",
			"contexts": ctxs,
			"current":  cur,
		})

	case "k8s-namespaces":
		nss, err := k8s.ListNamespaces(ctx, kubeContext, k8sOpts)
		if err != nil {
			return writeExtractErr(stdout, classifyK8sErr(err))
		}
		if nss == nil {
			nss = []string{}
		}
		return writeExtractJSON(stdout, map[string]any{
			"schema":     "patchkeep.extract.v1",
			"kind":       "k8s-namespaces",
			"context":    kubeContext,
			"namespaces": nss,
		})

	case "k8s-targets":
		ns := namespace
		if allNamespaces {
			ns = ""
		}
		targets, err := k8s.DiscoverTargets(ctx, kubeContext, ns, includeKubeSystem, k8sOpts)
		if err != nil {
			return writeExtractErr(stdout, classifyK8sErr(err))
		}
		// Detect mixed-arch workloads so default source names include arch only when needed.
		platformsByKey := map[string]map[string]bool{}
		for _, t := range targets {
			k := t.Namespace + "/" + t.Workload + "/" + t.Container
			if platformsByKey[k] == nil {
				platformsByKey[k] = map[string]bool{}
			}
			if t.Platform != "" {
				platformsByKey[k][t.Platform] = true
			}
		}
		outTargets := make([]ExtractK8sTarget, 0, len(targets))
		for _, t := range targets {
			k := t.Namespace + "/" + t.Workload + "/" + t.Container
			mixed := len(platformsByKey[k]) > 1
			outTargets = append(outTargets, ExtractK8sTarget{
				Context:             t.Context,
				Namespace:           t.Namespace,
				Workload:            t.Workload,
				Container:           t.Container,
				IsInit:              t.IsInit,
				IsNativeSidecar:     t.IsNativeSidecar,
				Platform:            t.Platform,
				NodePlatformUnknown: t.NodePlatformUnknown,
				ImageRef:            t.ImageRef,
				RawImageID:          t.RawImageID,
				ImageSpec:           t.ImageSpec,
				Verifiable:          t.Verifiable,
				DivergentDigests:    t.DivergentDigests,
				PodCount:            t.PodCount,
				DefaultSourceName:   k8sDefaultSourceName(t, mixed),
			})
		}
		return writeExtractJSON(stdout, map[string]any{
			"schema":  "patchkeep.extract.v1",
			"kind":    "k8s-targets",
			"targets": outTargets,
		})

	case "k8s-workload":
		if strings.TrimSpace(namespace) == "" || strings.TrimSpace(workload) == "" {
			return writeExtractErr(stdout, errors.New("k8s-workload requires --namespace and --workload"))
		}
		tgt, err := k8s.ResolveTarget(ctx, kubeContext, namespace, workload, containerName, platform, k8sOpts)
		if err != nil {
			return writeExtractErr(stdout, classifyK8sErr(err))
		}
		res, err := scanK8sTarget(ctx, tgt, nil)
		if err != nil {
			return writeExtractErr(stdout, classifyK8sErr(err))
		}
		proj, err := Project(res.CycloneDX, "cyclonedx", Rules{})
		if err != nil {
			return writeExtractErr(stdout, &containerScanError{category: "inventory projection failed; nothing sent", detail: err})
		}
		caveats := []string{"image-inferred"}
		if tgt.NodePlatformUnknown {
			caveats = append(caveats, "node-platform-unknown")
		}
		return writeExtractJSON(stdout, projectToExtractResult("k8s-workload", proj, res, caveats))

	case "oci-image":
		if strings.TrimSpace(imageRef) == "" {
			return writeExtractErr(stdout, errors.New("oci-image requires --image"))
		}
		opts := containerOpts
		opts.Platform = platform
		res, err := container.ScanOCIImage(ctx, imageRef, opts)
		if err != nil {
			return writeExtractErr(stdout, classifyContainerErr(err))
		}
		proj, err := Project(res.CycloneDX, "cyclonedx", Rules{})
		if err != nil {
			return writeExtractErr(stdout, &containerScanError{category: "inventory projection failed; nothing sent", detail: err})
		}
		return writeExtractJSON(stdout, projectToExtractResult("oci-image", proj, res, []string{"image-inferred"}))

	case "docker-containers":
		ctrs, err := container.ListContainers(ctx, containerOpts)
		if err != nil {
			return writeExtractErr(stdout, &containerScanError{
				category: "Docker daemon unavailable (not running or not installed)",
				detail:   err,
			})
		}
		type ctrRow struct {
			ID     string `json:"id"`
			Name   string `json:"name"`
			Image  string `json:"image"`
			Status string `json:"status"`
		}
		rows := make([]ctrRow, 0, len(ctrs))
		for _, c := range ctrs {
			rows = append(rows, ctrRow{ID: c.ID, Name: c.Name, Image: c.Image, Status: c.Status})
		}
		sort.Slice(rows, func(i, j int) bool { return rows[i].Name < rows[j].Name })
		return writeExtractJSON(stdout, map[string]any{
			"schema":     "patchkeep.extract.v1",
			"kind":       "docker-containers",
			"containers": rows,
		})

	case "docker-images":
		imgs, err := container.ListImages(ctx, containerOpts)
		if err != nil {
			return writeExtractErr(stdout, &containerScanError{
				category: "Docker daemon unavailable (not running or not installed)",
				detail:   err,
			})
		}
		type imgRow struct {
			ID   string `json:"id"`
			Repo string `json:"repo"`
			Tag  string `json:"tag"`
			Ref  string `json:"ref"`
			Size string `json:"size"`
		}
		rows := make([]imgRow, 0, len(imgs))
		for _, im := range imgs {
			ref := im.Ref()
			if ref == "" {
				continue
			}
			rows = append(rows, imgRow{ID: im.ID, Repo: im.Repository, Tag: im.Tag, Ref: ref, Size: im.Size})
		}
		sort.Slice(rows, func(i, j int) bool { return rows[i].Ref < rows[j].Ref })
		return writeExtractJSON(stdout, map[string]any{
			"schema": "patchkeep.extract.v1",
			"kind":   "docker-images",
			"images": rows,
		})

	case "docker-container":
		if strings.TrimSpace(containerName) == "" {
			return writeExtractErr(stdout, errors.New("docker-container requires --container"))
		}
		res, err := container.ExportContainer(ctx, containerName, containerOpts)
		if err != nil {
			return writeExtractErr(stdout, classifyContainerErr(err))
		}
		proj, err := Project(res.CycloneDX, "cyclonedx", Rules{})
		if err != nil {
			return writeExtractErr(stdout, &containerScanError{category: "inventory projection failed; nothing sent", detail: err})
		}
		caveats := []string{"image-inferred"}
		if len(res.ExcludedMounts) > 0 {
			caveats = append(caveats, fmt.Sprintf("excluded-mounts:%d", len(res.ExcludedMounts)))
		}
		return writeExtractJSON(stdout, projectToExtractResult("docker-container", proj, res, caveats))

	case "docker-image":
		if strings.TrimSpace(imageRef) == "" {
			return writeExtractErr(stdout, errors.New("docker-image requires --image"))
		}
		res, err := container.ScanImage(ctx, imageRef, containerOpts)
		if err != nil {
			return writeExtractErr(stdout, classifyContainerErr(err))
		}
		proj, err := Project(res.CycloneDX, "cyclonedx", Rules{})
		if err != nil {
			return writeExtractErr(stdout, &containerScanError{category: "inventory projection failed; nothing sent", detail: err})
		}
		return writeExtractJSON(stdout, projectToExtractResult("docker-image", proj, res, []string{"image-inferred"}))

	case "docker-tar":
		if strings.TrimSpace(tarPath) == "" {
			return writeExtractErr(stdout, errors.New("docker-tar requires --tar"))
		}
		res, err := container.ScanImageTarFile(tarPath, containerOpts)
		if err != nil {
			return writeExtractErr(stdout, classifyContainerErr(err))
		}
		proj, err := Project(res.CycloneDX, "cyclonedx", Rules{})
		if err != nil {
			return writeExtractErr(stdout, &containerScanError{category: "inventory projection failed; nothing sent", detail: err})
		}
		return writeExtractJSON(stdout, projectToExtractResult("docker-tar", proj, res, []string{"image-inferred"}))

	case "go-binary":
		if strings.TrimSpace(binPath) == "" {
			return writeExtractErr(stdout, errors.New("go-binary requires --path"))
		}
		proj, err := ProjectBinary(binPath, Rules{})
		if err != nil {
			return writeExtractErr(stdout, &containerScanError{category: "Go binary unreadable or contains no Go buildinfo; nothing sent", detail: err})
		}
		return writeExtractJSON(stdout, projectToExtractResult("go-binary", proj, nil, nil))

	case "linux-host":
		res, err := container.ScanHostRoot(hostRoot, containerOpts)
		if err != nil {
			return writeExtractErr(stdout, classifyContainerErr(err))
		}
		proj, err := Project(res.CycloneDX, "cyclonedx", Rules{})
		if err != nil {
			return writeExtractErr(stdout, &containerScanError{category: "inventory projection failed; nothing sent", detail: err})
		}
		return writeExtractJSON(stdout, projectToExtractResult("linux-host", proj, res, nil))

	default:
		return writeExtractErr(stdout, fmt.Errorf("unknown extract --kind %q", kind))
	}
}
