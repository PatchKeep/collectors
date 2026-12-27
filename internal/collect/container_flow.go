package collect

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/PatchKeep/collectors/internal/container"
)

// containerOpts can be overridden in tests to inject a fake docker binary or tight stream budget.
var containerOpts = container.Options{}

// containerScanError carries a privacy-safe category for --scheduled logs
// while preserving actionable details for interactive runs.
type containerScanError struct {
	category string
	detail   error
}

func (e *containerScanError) Error() string { return "collect: " + e.detail.Error() }
func (e *containerScanError) Unwrap() error { return e.detail }

func classifyContainerErr(err error) error {
	switch {
	case errors.Is(err, container.ErrStreamBudgetExceeded):
		return &containerScanError{category: "container export exceeded size limit; nothing sent", detail: err}
	case errors.Is(err, container.ErrHeaderLimitExceeded):
		return &containerScanError{category: "container export exceeded header limit; nothing sent", detail: err}
	case errors.Is(err, container.ErrMountedPackageDB):
		return &containerScanError{category: "container package database shadowed by mount; nothing sent", detail: err}
	case errors.Is(err, container.ErrUnsupportedLinkReplacement):
		return &containerScanError{category: "image replaces required package metadata with an unsupported link; nothing sent", detail: err}
	case errors.Is(err, container.ErrUnsupportedDistro):
		return &containerScanError{category: "no supported OS package database found in container/image (supported: Alpine 3.19–3.25, Ubuntu LTS, Debian 12/13, RHEL/Rocky/Alma 8–10, openSUSE Leap 15.6/16.0); nothing sent", detail: err}
	case errors.Is(err, container.ErrUnsupportedLayerCompression):
		return &containerScanError{category: "zstd-compressed image layer not supported yet; nothing sent", detail: err}
	case errors.Is(err, container.ErrDigestMismatch):
		return &containerScanError{category: "image manifest or layer digest verification failed; nothing sent", detail: err}
	case errors.Is(err, container.ErrRegistryAuth):
		return &containerScanError{category: "registry authentication required or denied; nothing sent", detail: err}
	case errors.Is(err, container.ErrPlatformNotFound):
		return &containerScanError{category: "requested platform not found in image manifest; nothing sent", detail: err}
	default:
		return &containerScanError{category: "container/image scan failed; nothing sent", detail: err}
	}
}

func pathWithinDir(target, dir string) bool {
	absTarget, err1 := filepath.Abs(target)
	absDir, err2 := filepath.Abs(dir)
	if err1 != nil || err2 != nil {
		return false
	}
	rel, err := filepath.Rel(absDir, absTarget)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	realDir, err := filepath.EvalSymlinks(absDir)
	if err != nil {
		return false
	}
	// Reject any symlinked parent component between absDir and filepath.Dir(absTarget)
	// so writeAtomicFile cannot create temp files or rename outside the source directory.
	parentRel := filepath.Dir(rel)
	if parentRel != "." {
		cur := absDir
		for _, seg := range strings.Split(parentRel, string(filepath.Separator)) {
			if seg == "" || seg == "." {
				continue
			}
			cur = filepath.Join(cur, seg)
			info, lerr := os.Lstat(cur)
			if lerr != nil {
				if os.IsNotExist(lerr) {
					break
				}
				return false
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return false
			}
		}
		// Resolve the nearest existing ancestor of filepath.Dir(absTarget) and confirm
		// it still lives within realDir.
		check := filepath.Dir(absTarget)
		for {
			resolved, rerr := filepath.EvalSymlinks(check)
			if rerr == nil {
				rRel, err := filepath.Rel(realDir, resolved)
				if err != nil || rRel == ".." || strings.HasPrefix(rRel, ".."+string(filepath.Separator)) {
					return false
				}
				break
			}
			if !os.IsNotExist(rerr) {
				return false
			}
			next := filepath.Dir(check)
			if next == check {
				return false
			}
			check = next
		}
	}
	return true
}

func fileSHA256(path string) ([32]byte, bool) {
	b, err := readBoundedFile(path)
	if err != nil {
		return [32]byte{}, false
	}
	return sha256.Sum256(b), true
}

// refreshContainerInventoryLocked acquires the source spool lock and verifies
// source-ID ownership before writing the refreshed container/image inventory
// (used by interactive scans so they serialize with direct/scheduled runs).
func refreshContainerInventoryLocked(ctx context.Context, o options, cfg Config) error {
	return refreshContainerInventoryLockedWithProgress(ctx, o, cfg, nil)
}

func refreshContainerInventoryLockedWithProgress(ctx context.Context, o options, cfg Config, onProgress func(int64)) error {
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
	if err := refreshContainerInventoryWithProgress(ctx, o, cfg, onProgress); err != nil {
		return err
	}
	switch {
	case o.container != "":
		st.LiveTargetKind = "docker-container"
	case o.image != "":
		st.LiveTargetKind = "docker-image"
	case o.tar != "":
		st.LiveTargetKind = "docker-tar"
	}
	if st.LiveTargetKind != "" {
		if err := sp.save(st); err != nil {
			return err
		}
	}
	return nil
}

func refreshContainerInventory(ctx context.Context, o options, cfg Config) error {
	return refreshContainerInventoryWithProgress(ctx, o, cfg, nil)
}

func refreshContainerInventoryWithProgress(ctx context.Context, o options, cfg Config, onProgress func(int64)) error {
	// Never overwrite a go-binary executable, non-CycloneDX input, or any path
	// outside the collector-owned source directory.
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
	opts := containerOpts
	if onProgress != nil {
		opts.OnProgress = onProgress
	}
	var (
		res *container.Result
		err error
	)
	switch {
	case o.container != "":
		res, err = container.ExportContainer(ctx, o.container, opts)
	case o.image != "":
		res, err = container.ScanImage(ctx, o.image, opts)
	case o.tar != "":
		res, err = container.ScanImageTarFile(o.tar, opts)
	default:
		return errUsage
	}
	if err != nil {
		return classifyContainerErr(err)
	}
	if err := writeAtomicFile(cfg.Input, res.CycloneDX, 0o600); err != nil {
		return &containerScanError{category: "could not write container inventory; nothing sent", detail: err}
	}
	return nil
}

func writeAtomicFile(dst string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".pk-inv-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func (u *termUI) pickDockerContainer(ctx context.Context) (string, bool, error) {
	containers, err := container.ListContainers(ctx, containerOpts)
	var items []menuItem
	for _, c := range containers {
		label := c.Name
		if label == "" {
			label = c.ID
		}
		hint := strings.TrimSpace(c.Image)
		if c.Status != "" {
			if hint != "" {
				hint += " · "
			}
			hint += c.Status
		}
		items = append(items, menuItem{id: "ctr:" + label, label: label, hint: hint})
	}
	items = append(items,
		menuItem{id: "manual", label: "Enter a container name or ID manually…", hint: ""},
		menuItem{id: "back", label: "Back", hint: ""},
	)
	sub := fmt.Sprintf("%d running container(s) found · read-only docker export · Alpine 3.19–3.25, Ubuntu LTS, Debian 12/13", len(containers))
	if err != nil {
		sub = "Docker daemon unavailable — enter a container name/ID or check permissions"
		if isWSL() {
			sub = "Docker daemon unavailable in this WSL distro — enable Docker Desktop WSL integration for it, or enter a container name/ID"
		}
	}
	choice, cerr := u.chooseMenu("Select a running Docker container", sub, items)
	if cerr != nil || choice == "" || choice == "back" {
		return "", false, cerr
	}
	if choice == "manual" {
		ref, ok, perr := u.promptLine("Running container name or ID", "")
		return strings.TrimSpace(ref), ok, perr
	}
	return strings.TrimPrefix(choice, "ctr:"), true, nil
}

func (u *termUI) pickDockerImage(ctx context.Context) (string, string, bool, error) {
	images, err := container.ListImages(ctx, containerOpts)
	var items []menuItem
	for _, img := range images {
		ref := img.Ref()
		if ref == "" {
			continue
		}
		items = append(items, menuItem{id: "img:" + ref, label: ref, hint: img.Size})
	}
	items = append(items,
		menuItem{id: "tar", label: "Scan a local OCI / Docker tar archive (.tar)…", hint: "no Docker daemon needed"},
		menuItem{id: "manual", label: "Enter a local image name or ID manually…", hint: "never pulls remote images"},
		menuItem{id: "back", label: "Back", hint: ""},
	)
	sub := fmt.Sprintf("%d local image(s) found · read-only docker save (never pulls) · Alpine 3.19–3.25, Ubuntu LTS, Debian 12/13", len(images))
	if err != nil {
		sub = "Docker daemon unavailable — choose a local .tar archive or enter an image ref"
		if isWSL() {
			sub = "Docker daemon unavailable in this WSL distro — enable Docker Desktop WSL integration, or choose a local .tar archive"
		}
	}
	choice, cerr := u.chooseMenu("Select a local Docker image or tar archive", sub, items)
	if cerr != nil || choice == "" || choice == "back" {
		return "", "", false, cerr
	}
	switch choice {
	case "tar":
		p, ok, perr := u.promptLine("Path to OCI or Docker image tar file", "")
		if perr != nil || !ok || strings.TrimSpace(p) == "" {
			return "", "", false, perr
		}
		return "docker-tar", expandTilde(strings.TrimSpace(p)), true, nil
	case "manual":
		ref, ok, perr := u.promptLine("Local image reference (e.g. alpine:3.25, ubuntu:24.04, debian:12)", "")
		if perr != nil || !ok || strings.TrimSpace(ref) == "" {
			return "", "", false, perr
		}
		return "docker-image", strings.TrimSpace(ref), true, nil
	default:
		return "docker-image", strings.TrimPrefix(choice, "img:"), true, nil
	}
}
