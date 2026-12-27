// Package container implements zero-dependency, read-only Docker container and
// OCI/Docker image tar inspection.
//
// It never executes commands inside containers (`docker exec`/`run`) and never
// pulls remote images. Running containers are inspected in one `docker inspect`
// call returning both the full container ID and mount destinations, then
// exported by that exact ID via `docker export <id>` under a total-stream byte
// budget that cancels the Docker process on overflow. Image archives (`docker
// save` or local `--tar`) support both OCI Image Layout (`index.json`) and
// legacy Docker v1 (`manifest.json`) with OCI whiteout handling.
package container

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"

	eco "github.com/PatchKeep/collectors/internal/ecosystem"
)

const (
	// DefaultMaxStreamBytes caps total bytes read from a single docker export
	// or image archive stream.
	DefaultMaxStreamBytes int64 = 2 << 30 // 2 GiB
	// DefaultMaxFileBytes caps any single allowlisted metadata file.
	DefaultMaxFileBytes int64 = 32 << 20 // 32 MiB
	// DefaultMaxHeaders caps total tar entries processed in one scan.
	DefaultMaxHeaders = 500_000
	// DefaultMaxLayers caps layers applied from one image archive.
	DefaultMaxLayers = 256
)

var (
	// ErrStreamBudgetExceeded is returned when a container export or image tar
	// exceeds Options.MaxStreamBytes and the export process is cancelled.
	ErrStreamBudgetExceeded = errors.New("container export exceeded total stream byte budget")
	// ErrHeaderLimitExceeded is returned when a tar stream exceeds Options.MaxHeaders.
	ErrHeaderLimitExceeded = errors.New("container export exceeded tar header limit")
	// ErrMountedPackageDB is returned when a mount shadows the container's OS
	// package database (e.g. /lib/apk/db or /var/lib/dpkg/status.d), making an export incomplete.
	ErrMountedPackageDB = errors.New("container package database is shadowed by a mounted volume")
	// ErrUnsupportedLinkReplacement is returned when an upper image layer replaces
	// required OS package metadata (or its ancestor directory) with a symlink,
	// hardlink, or other non-regular entry (OCI layer replacement rules).
	ErrUnsupportedLinkReplacement = errors.New("image replaces required package metadata with an unsupported link or non-regular entry")
	// ErrUnsupportedDistro is returned when no supported OS package database is found.
	ErrUnsupportedDistro = errors.New("no supported OS package database found in container/image (supported: Alpine 3.19–3.25, Ubuntu 20.04–26.04 LTS, Debian 12/13, RHEL/Rocky/Alma 8–10, openSUSE Leap 15.6/16.0)")
	// ErrUnsupportedLayerCompression is returned when an OCI image uses a layer
	// compression format not supported by Go stdlib (such as zstd).
	ErrUnsupportedLayerCompression = errors.New("zstd-compressed image layer not supported yet")
	// ErrDigestMismatch is returned when an OCI manifest or layer blob fails SHA-256 verification.
	ErrDigestMismatch = errors.New("image manifest or layer SHA-256 digest mismatch")
	// ErrRegistryAuth is returned when a remote OCI registry denies access (401/403).
	ErrRegistryAuth = errors.New("registry authentication required or denied")
	// ErrPlatformNotFound is returned when the requested os/arch is absent from an image manifest or index.
	ErrPlatformNotFound = errors.New("requested platform not found in image manifest")
)

// Options controls bounds, the Docker binary path, and OCI registry settings.
type Options struct {
	MaxStreamBytes           int64
	MaxFileBytes             int64
	MaxHeaders               int
	MaxLayers                int
	DockerBin                string
	Platform                 string             // optional os/arch[/variant], e.g. "linux/amd64" or "linux/arm64"
	RequireExplicitMultiArch bool               // when true and Platform == "", refuse multi-arch indexes rather than defaulting to linux/amd64
	HTTPClient               *http.Client       // optional HTTP client for OCI registry calls (tests/custom TLS)
	DockerConfigDir          string             // optional override for ~/.docker (or $DOCKER_CONFIG); isolates tests from host Podman/cloud CLIs
	CredCache                *RegistryCredCache // optional in-run cache for verified fallback registry credentials
	DisableCloudCLIFallback  bool               // when true, never invoke cloud CLIs (doctl/aws/gcloud/az/gh) as auth fallback
	AllowInsecureHTTP        bool               // test-only: permit http:// registry/token URLs
	OnProgress               func(int64)        // optional callback receiving cumulative streamed bytes
}

func (o Options) normalized() Options {
	if o.MaxStreamBytes <= 0 {
		o.MaxStreamBytes = DefaultMaxStreamBytes
	}
	if o.MaxFileBytes <= 0 {
		o.MaxFileBytes = DefaultMaxFileBytes
	}
	if o.MaxHeaders <= 0 {
		o.MaxHeaders = DefaultMaxHeaders
	}
	if o.MaxLayers <= 0 {
		o.MaxLayers = DefaultMaxLayers
	}
	if o.DockerBin == "" {
		o.DockerBin = "docker"
	}
	return o
}

// Result is the output of a container or image scan.
type Result struct {
	Kind           string   // "container" or "image"
	System         string   // e.g. "alpine 3.25.0", "ubuntu 24.04", "debian 12"
	Digest         string   // resolved manifest sha256:... digest when known (local review only)
	Platform       string   // resolved os/arch when known (local review only)
	ExcludedMounts []string // normalized mount destinations excluded from export
	CycloneDX      []byte   // CycloneDX 1.5 JSON
	ComponentCount int
}

// ContainerInfo describes one running Docker container for local interactive selection.
type ContainerInfo struct {
	ID     string
	Name   string
	Image  string
	Status string
}

// ImageInfo describes one local Docker image for local interactive selection.
type ImageInfo struct {
	ID         string
	Repository string
	Tag        string
	Size       string
}

// Ref returns a human-friendly image reference ("repo:tag" or short ID).
func (i ImageInfo) Ref() string {
	if i.Repository != "" && i.Repository != "<none>" {
		if i.Tag != "" && i.Tag != "<none>" {
			return i.Repository + ":" + i.Tag
		}
		return i.Repository
	}
	return i.ID
}

// ListContainers returns currently running Docker containers for the interactive picker.
func ListContainers(ctx context.Context, opts Options) ([]ContainerInfo, error) {
	opts = opts.normalized()
	cmd := exec.CommandContext(ctx, opts.DockerBin, "ps", "--format", "{{json .}}")
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("docker ps failed: %w", err)
	}
	var list []ContainerInfo
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var row struct {
			ID     string `json:"ID"`
			Names  string `json:"Names"`
			Image  string `json:"Image"`
			Status string `json:"Status"`
		}
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			continue
		}
		name := row.Names
		if first, _, ok := strings.Cut(name, ","); ok {
			name = first
		}
		list = append(list, ContainerInfo{
			ID:     row.ID,
			Name:   strings.TrimPrefix(name, "/"),
			Image:  row.Image,
			Status: row.Status,
		})
	}
	return list, nil
}

// ListImages returns local Docker images for the interactive picker.
func ListImages(ctx context.Context, opts Options) ([]ImageInfo, error) {
	opts = opts.normalized()
	cmd := exec.CommandContext(ctx, opts.DockerBin, "images", "--format", "{{json .}}")
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("docker images failed: %w", err)
	}
	var list []ImageInfo
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var row struct {
			ID         string `json:"ID"`
			Repository string `json:"Repository"`
			Tag        string `json:"Tag"`
			Size       string `json:"Size"`
		}
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			continue
		}
		info := ImageInfo{
			ID:         row.ID,
			Repository: row.Repository,
			Tag:        row.Tag,
			Size:       row.Size,
		}
		ref := info.Ref()
		if ref == "" || seen[ref] {
			continue
		}
		seen[ref] = true
		list = append(list, info)
	}
	return list, nil
}

// inspectResult holds the full container ID and mount destinations from a
// single `docker inspect` call.
type inspectResult struct {
	ID     string `json:"Id"`
	Mounts []struct {
		Destination string `json:"Destination"`
	} `json:"Mounts"`
}

func inspectContainer(ctx context.Context, dockerBin, ref string) (string, []string, error) {
	// Single inspect call returning both full container ID and mount destinations
	// (never reads host Source paths).
	cmd := exec.CommandContext(ctx, dockerBin, "inspect", "--type=container", "--format", "{{json .}}", ref)
	out, err := cmd.Output()
	if err != nil {
		return "", nil, fmt.Errorf("docker inspect %q failed: %w", ref, err)
	}
	var info inspectResult
	if err := json.Unmarshal(bytes.TrimSpace(out), &info); err != nil {
		return "", nil, fmt.Errorf("docker inspect parse failed: %w", err)
	}
	if strings.TrimSpace(info.ID) == "" {
		return "", nil, errors.New("docker inspect returned empty container ID")
	}
	var mounts []string
	for _, m := range info.Mounts {
		if d := normalizeMount(m.Destination); d != "" {
			mounts = append(mounts, d)
		}
	}
	mounts = dedupSorted(mounts)
	return info.ID, mounts, nil
}

// budgetReader enforces a hard total-stream byte cap and invokes cancel on overflow.
type budgetReader struct {
	r            io.Reader
	limit        int64
	read         int64
	cancel       context.CancelFunc
	exceeded     bool
	onProgress   func(int64)
	lastReported int64
}

func (b *budgetReader) Read(p []byte) (int, error) {
	if b.exceeded {
		return 0, ErrStreamBudgetExceeded
	}
	rem := b.limit - b.read
	if rem <= 0 {
		// Probe 1 byte to detect actual overflow vs exact-size EOF.
		var one [1]byte
		n, err := b.r.Read(one[:])
		if n > 0 {
			b.exceeded = true
			if b.cancel != nil {
				b.cancel()
			}
			return 0, ErrStreamBudgetExceeded
		}
		return 0, err
	}
	if int64(len(p)) > rem {
		p = p[:rem]
	}
	n, err := b.r.Read(p)
	b.read += int64(n)
	if b.onProgress != nil && ((n > 0 && (b.lastReported == 0 || b.read-b.lastReported >= 1<<20)) || (errors.Is(err, io.EOF) && b.read > b.lastReported)) {
		b.lastReported = b.read
		b.onProgress(b.read)
	}
	return n, err
}

func (b *budgetReader) flushProgress() {
	if b.onProgress != nil && b.read > b.lastReported {
		b.lastReported = b.read
		b.onProgress(b.read)
	}
}

// ExportContainer inspects a running container in one call (full ID + mounts)
// and streams `docker export <id>` under a total-stream byte budget.
func ExportContainer(ctx context.Context, ref string, opts Options) (*Result, error) {
	opts = opts.normalized()
	if strings.TrimSpace(ref) == "" {
		return nil, errors.New("container reference is empty")
	}
	id, mounts, err := inspectContainer(ctx, opts.DockerBin, ref)
	if err != nil {
		return nil, err
	}
	exportCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	cmd := exec.CommandContext(exportCtx, opts.DockerBin, "export", id)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("docker export pipe: %w", err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("docker export start: %w", err)
	}

	br := &budgetReader{r: stdout, limit: opts.MaxStreamBytes, cancel: cancel, onProgress: opts.OnProgress}
	res, scanErr := scanExportTarBounded(br, mounts, opts)
	if br.exceeded || scanErr != nil {
		cancel()
		_ = stdout.Close()
		_ = cmd.Wait()
		if br.exceeded {
			return nil, ErrStreamBudgetExceeded
		}
		return nil, scanErr
	}
	waitErr := cmd.Wait()
	if waitErr != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return nil, fmt.Errorf("docker export failed: %s", msg)
		}
		return nil, fmt.Errorf("docker export failed: %w", waitErr)
	}
	return res, nil
}

// ScanExportTar scans a raw `docker export` tar stream with mount exclusion and
// total-stream byte bounds (exported for unit tests and pipe callers).
func ScanExportTar(r io.Reader, mountDestinations []string, opts Options) (*Result, error) {
	opts = opts.normalized()
	return scanExportTarBounded(&budgetReader{r: r, limit: opts.MaxStreamBytes, onProgress: opts.OnProgress}, mountDestinations, opts)
}

func scanExportTarBounded(br *budgetReader, mountDestinations []string, opts Options) (*Result, error) {
	defer br.flushProgress()
	var mounts []string
	for _, m := range mountDestinations {
		if d := normalizeMount(m); d != "" {
			mounts = append(mounts, d)
		}
	}
	mounts = dedupSorted(mounts)

	files := map[string][]byte{}
	unsupportedReplaced := map[string]bool{}
	shadowedDB := false
	tr := tar.NewReader(br)
	headers := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if br.exceeded {
				return nil, ErrStreamBudgetExceeded
			}
			return nil, fmt.Errorf("reading container tar: %w", err)
		}
		headers++
		if headers > opts.MaxHeaders {
			if br.cancel != nil {
				br.cancel()
			}
			return nil, ErrHeaderLimitExceeded
		}
		p, ok := cleanTarPath(hdr.Name)
		if !ok {
			continue
		}
		if isUnderAnyMount(p, mounts) {
			if isRequiredDBPath(p) {
				shadowedDB = true
			}
			continue
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			if hdr.Typeflag != tar.TypeDir {
				if p == "/etc/os-release" && hdr.Typeflag == tar.TypeSymlink && resolvesToUsrLibOSRelease(hdr.Linkname) {
					continue
				}
				if isRequiredDBPath(p) {
					unsupportedReplaced[p] = true
				}
			}
			continue
		}
		if !isAllowlistedFile(p) {
			continue
		}
		delete(unsupportedReplaced, p)
		if hdr.Size > opts.MaxFileBytes {
			return nil, fmt.Errorf("metadata file %s exceeds size limit (%d bytes)", p, opts.MaxFileBytes)
		}
		data, err := io.ReadAll(io.LimitReader(tr, opts.MaxFileBytes+1))
		if err != nil {
			if br.exceeded {
				return nil, ErrStreamBudgetExceeded
			}
			return nil, fmt.Errorf("reading %s from tar: %w", p, err)
		}
		if int64(len(data)) > opts.MaxFileBytes {
			return nil, fmt.Errorf("metadata file %s exceeds size limit", p)
		}
		files[p] = data
	}

	// Also detect if a mount directly covers or overlaps any supported package DB
	// location (/etc/os-release, /usr/lib/os-release, /lib/apk/db/installed,
	// var/lib/dpkg/status, or /var/lib/dpkg/status.d) even when the export tar
	// omitted entries underneath.
	if isUnderAnyMount("/etc/os-release", mounts) ||
		(files["/etc/os-release"] == nil && isUnderAnyMount("/usr/lib/os-release", mounts)) {
		shadowedDB = true
	}
	hasDPKG := files["/var/lib/dpkg/status"] != nil
	if !hasDPKG {
		for k := range files {
			if strings.HasPrefix(k, "/var/lib/dpkg/status.d/") {
				hasDPKG = true
				break
			}
		}
	}
	hasAPK := files["/lib/apk/db/installed"] != nil
	hasRPM := files["/var/lib/rpm/rpmdb.sqlite"] != nil || files["/usr/lib/sysimage/rpm/rpmdb.sqlite"] != nil
	if isUnderAnyMount("/lib/apk/db/installed", mounts) && !hasDPKG && !hasRPM {
		shadowedDB = true
	}
	if (isUnderAnyMount("/var/lib/dpkg/status", mounts) || isMountOverlappingPath("/var/lib/dpkg/status.d", mounts)) &&
		!hasAPK && !hasRPM {
		shadowedDB = true
	}
	if (isUnderAnyMount("/var/lib/rpm/rpmdb.sqlite", mounts) || isUnderAnyMount("/usr/lib/sysimage/rpm/rpmdb.sqlite", mounts)) &&
		!hasAPK && !hasDPKG {
		shadowedDB = true
	}

	return buildResultFromFiles("container", mounts, shadowedDB, unsupportedReplaced, files)
}

// ScanImage verifies a Docker image exists locally (never pulls) and streams
// `docker save <id>` through ScanImageTar under a total-stream byte budget.
func ScanImage(ctx context.Context, ref string, opts Options) (*Result, error) {
	opts = opts.normalized()
	if strings.TrimSpace(ref) == "" {
		return nil, errors.New("image reference is empty")
	}
	inspectCmd := exec.CommandContext(ctx, opts.DockerBin, "image", "inspect", "--format", "{{.Id}}", ref)
	idOut, err := inspectCmd.Output()
	if err != nil {
		return nil, fmt.Errorf("local image %q not found (PatchKeep never pulls remote images): %w", ref, err)
	}
	id := strings.TrimSpace(string(idOut))
	if id == "" {
		return nil, errors.New("docker image inspect returned empty ID")
	}

	saveCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(saveCtx, opts.DockerBin, "save", id)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("docker save pipe: %w", err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("docker save start: %w", err)
	}
	br := &budgetReader{r: stdout, limit: opts.MaxStreamBytes, cancel: cancel, onProgress: opts.OnProgress}
	res, scanErr := scanImageTarBounded(br, opts)
	if br.exceeded || scanErr != nil {
		cancel()
		_ = stdout.Close()
		_ = cmd.Wait()
		if br.exceeded {
			return nil, ErrStreamBudgetExceeded
		}
		return nil, scanErr
	}
	waitErr := cmd.Wait()
	if waitErr != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return nil, fmt.Errorf("docker save failed: %s", msg)
		}
		return nil, fmt.Errorf("docker save failed: %w", waitErr)
	}
	return res, nil
}

// ScanImageTarFile opens a local OCI or Docker v1 image tarball and scans it
// without requiring a Docker daemon.
func ScanImageTarFile(tarPath string, opts Options) (*Result, error) {
	f, err := os.Open(tarPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ScanImageTar(f, opts)
}

// ScanImageTar scans a Docker v1 (`manifest.json`) or OCI (`index.json`) image
// tar stream, applying layer whiteouts in order under strict byte bounds.
func ScanImageTar(r io.Reader, opts Options) (*Result, error) {
	opts = opts.normalized()
	return scanImageTarBounded(&budgetReader{r: r, limit: opts.MaxStreamBytes, onProgress: opts.OnProgress}, opts)
}

func scanImageTarBounded(br *budgetReader, opts Options) (*Result, error) {
	defer br.flushProgress()
	// Stage the outer archive into a private temp directory so layers can be
	// applied in exact manifest order regardless of tar entry ordering.
	tmpDir, err := os.MkdirTemp("", "pk-img-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	tr := tar.NewReader(br)
	headers := 0
	staged := map[string]string{} // normalized relative path -> file on disk
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if br.exceeded {
				return nil, ErrStreamBudgetExceeded
			}
			return nil, fmt.Errorf("reading image tar: %w", err)
		}
		headers++
		if headers > opts.MaxHeaders {
			if br.cancel != nil {
				br.cancel()
			}
			return nil, ErrHeaderLimitExceeded
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}
		rel, ok := cleanRelPath(hdr.Name)
		if !ok {
			continue
		}
		dst := filepath.Join(tmpDir, fmt.Sprintf("entry-%d", headers))
		f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			return nil, err
		}
		_, copyErr := io.Copy(f, tr)
		closeErr := f.Close()
		if copyErr != nil {
			if br.exceeded {
				return nil, ErrStreamBudgetExceeded
			}
			return nil, fmt.Errorf("extracting image tar member %s: %w", rel, copyErr)
		}
		if closeErr != nil {
			return nil, closeErr
		}
		staged[rel] = dst
	}

	layerPaths, err := resolveImageLayers(staged)
	if err != nil {
		return nil, err
	}
	if len(layerPaths) > opts.MaxLayers {
		return nil, fmt.Errorf("image exceeds maximum layer limit (%d)", opts.MaxLayers)
	}

	files := map[string][]byte{}
	unsupportedReplaced := map[string]bool{}
	totalHeaders := 0
	var layerBudgetRemaining = opts.MaxStreamBytes
	for _, lp := range layerPaths {
		diskPath, ok := staged[lp]
		if !ok {
			return nil, fmt.Errorf("image layer %q missing from archive", lp)
		}
		n, used, err := applyImageLayer(diskPath, files, unsupportedReplaced, opts, layerBudgetRemaining, opts.MaxHeaders-totalHeaders)
		if err != nil {
			return nil, err
		}
		totalHeaders += n
		layerBudgetRemaining -= used
		if layerBudgetRemaining < 0 {
			return nil, ErrStreamBudgetExceeded
		}
	}

	return buildResultFromFiles("image", nil, false, unsupportedReplaced, files)
}

func resolveImageLayers(staged map[string]string) ([]string, error) {
	// 1. Prefer OCI Image Layout (index.json -> manifest blob -> layers).
	if idxPath, ok := staged["index.json"]; ok {
		b, err := os.ReadFile(idxPath)
		if err != nil {
			return nil, err
		}
		var idx struct {
			Manifests []struct {
				Digest    string `json:"digest"`
				MediaType string `json:"mediaType"`
			} `json:"manifests"`
		}
		if err := json.Unmarshal(b, &idx); err == nil && len(idx.Manifests) > 0 {
			for _, m := range idx.Manifests {
				layers, err := resolveOCIManifest(staged, m.Digest, 0)
				if err == nil && len(layers) > 0 {
					return layers, nil
				}
			}
		}
	}
	// 2. Fallback to Docker v1 manifest.json.
	if manPath, ok := staged["manifest.json"]; ok {
		b, err := os.ReadFile(manPath)
		if err != nil {
			return nil, err
		}
		var entries []struct {
			Layers []string `json:"Layers"`
		}
		if err := json.Unmarshal(b, &entries); err != nil || len(entries) == 0 {
			return nil, errors.New("invalid Docker manifest.json in image archive")
		}
		var layers []string
		for _, l := range entries[0].Layers {
			if rel, ok := cleanRelPath(l); ok {
				layers = append(layers, rel)
			}
		}
		if len(layers) == 0 {
			return nil, errors.New("image manifest.json lists no layers")
		}
		return layers, nil
	}
	return nil, errors.New("image archive contains neither OCI index.json nor Docker manifest.json")
}

func resolveOCIManifest(staged map[string]string, digest string, depth int) ([]string, error) {
	if depth > 4 {
		return nil, errors.New("OCI index nesting too deep")
	}
	alg, hexDigest, ok := strings.Cut(digest, ":")
	if !ok || alg != "sha256" || hexDigest == "" {
		return nil, errors.New("unsupported OCI digest")
	}
	blobRel := "blobs/sha256/" + hexDigest
	blobPath, ok := staged[blobRel]
	if !ok {
		return nil, fmt.Errorf("missing OCI blob %s", blobRel)
	}
	b, err := os.ReadFile(blobPath)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Manifests []struct {
			Digest string `json:"digest"`
		} `json:"manifests"`
		Layers []struct {
			Digest string `json:"digest"`
		} `json:"layers"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	if len(doc.Layers) > 0 {
		var layers []string
		for _, l := range doc.Layers {
			a, h, ok := strings.Cut(l.Digest, ":")
			if !ok || a != "sha256" || h == "" {
				return nil, errors.New("unsupported OCI layer digest")
			}
			layers = append(layers, "blobs/sha256/"+h)
		}
		return layers, nil
	}
	for _, sub := range doc.Manifests {
		if layers, err := resolveOCIManifest(staged, sub.Digest, depth+1); err == nil && len(layers) > 0 {
			return layers, nil
		}
	}
	return nil, errors.New("OCI manifest lists no layers")
}

func applyImageLayer(diskPath string, files map[string][]byte, unsupportedReplaced map[string]bool, opts Options, maxBytes int64, maxHeaders int) (int, int64, error) {
	f, err := os.Open(diskPath)
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	return applyImageLayerReader(f, files, unsupportedReplaced, opts, maxBytes, maxHeaders)
}

func applyImageLayerReader(r io.Reader, files map[string][]byte, unsupportedReplaced map[string]bool, opts Options, maxBytes int64, maxHeaders int) (int, int64, error) {
	buf := bufio.NewReaderSize(r, 32<<10)
	// Detect zstd magic bytes (28 B5 2F FD) and gzip magic bytes (1F 8B) in a
	// single Peek so transient read errors at byte 0 (e.g. io.ErrUnexpectedEOF
	// or ECONNRESET) are never swallowed and misclassified as an empty tar /
	// ErrDigestMismatch.
	magic, peekErr := buf.Peek(4)
	if peekErr != nil && !errors.Is(peekErr, io.EOF) && !errors.Is(peekErr, bufio.ErrBufferFull) {
		return 0, 0, fmt.Errorf("reading image layer header: %w", peekErr)
	}
	if len(magic) >= 4 && magic[0] == 0x28 && magic[1] == 0xb5 && magic[2] == 0x2f && magic[3] == 0xfd {
		return 0, 0, ErrUnsupportedLayerCompression
	}
	var rawReader io.Reader = buf
	var gz *gzip.Reader
	if len(magic) >= 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		var err error
		gz, err = gzip.NewReader(buf)
		if err != nil {
			return 0, 0, fmt.Errorf("decompressing image layer: %w", err)
		}
		rawReader = gz
	}

	br := &budgetReader{r: rawReader, limit: maxBytes}
	tr := tar.NewReader(br)
	headers := 0
	// OCI Image Spec (layer.md): whiteouts in a layer apply ONLY to lower layers,
	// never to files added in the same layer, regardless of tar entry ordering.
	var opaqueDirs []string
	var whiteoutTargets []string
	var dirPaths []string
	var replacedPaths []string
	var safeOSReleaseLink bool
	added := map[string][]byte{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if gz != nil {
				_ = gz.Close()
			}
			if br.exceeded {
				return headers, br.read, ErrStreamBudgetExceeded
			}
			return headers, br.read, fmt.Errorf("reading image layer tar: %w", err)
		}
		headers++
		if headers > maxHeaders {
			if gz != nil {
				_ = gz.Close()
			}
			return headers, br.read, ErrHeaderLimitExceeded
		}
		p, ok := cleanTarPath(hdr.Name)
		if !ok {
			continue
		}
		base := path.Base(p)
		dir := path.Dir(p)
		if base == ".wh..wh..opq" {
			prefix := dir
			if !strings.HasSuffix(prefix, "/") {
				prefix += "/"
			}
			opaqueDirs = append(opaqueDirs, prefix)
			continue
		}
		if strings.HasPrefix(base, ".wh.") {
			whiteoutTargets = append(whiteoutTargets, path.Join(dir, strings.TrimPrefix(base, ".wh.")))
			continue
		}
		if hdr.Typeflag == tar.TypeDir {
			// Directory-on-file replacement must remove any lower-layer regular file at p
			// (while preserving descendants under p/ for normal directory-on-directory updates).
			dirPaths = append(dirPaths, p)
			delete(added, p)
			continue
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			// Standard systemd/Debian layout: /etc/os-release -> ../usr/lib/os-release
			// (or /usr/lib/os-release). Invalidate any stale lower-layer /etc/os-release
			// so buildResultFromFiles falls back to /usr/lib/os-release without refusing.
			if hdr.Typeflag == tar.TypeSymlink && p == "/etc/os-release" && resolvesToUsrLibOSRelease(hdr.Linkname) {
				safeOSReleaseLink = true
				delete(added, p)
				continue
			}
			// OCI replacement rules: symlinks, hardlinks, and other non-regular
			// entries replace any lower-layer file/subtree at p.
			replacedPaths = append(replacedPaths, p)
			delete(added, p)
			continue
		}
		if !isAllowlistedFile(p) {
			// A regular file replacing a lower-layer directory (e.g. /lib/apk/db)
			// must also invalidate any lower-layer descendants under p/.
			replacedPaths = append(replacedPaths, p)
			continue
		}
		if hdr.Size > opts.MaxFileBytes {
			if gz != nil {
				_ = gz.Close()
			}
			return headers, br.read, fmt.Errorf("metadata file %s exceeds size limit", p)
		}
		data, err := io.ReadAll(io.LimitReader(tr, opts.MaxFileBytes+1))
		if err != nil {
			if gz != nil {
				_ = gz.Close()
			}
			if br.exceeded {
				return headers, br.read, ErrStreamBudgetExceeded
			}
			return headers, br.read, err
		}
		if int64(len(data)) > opts.MaxFileBytes {
			if gz != nil {
				_ = gz.Close()
			}
			return headers, br.read, fmt.Errorf("metadata file %s exceeds size limit", p)
		}
		added[p] = data
	}

	// Drain through actual stream EOF under the remaining byte budget:
	// - For gzip streams, verifies CRC32/ISIZE trailer and consumes any trailing bytes.
	// - For uncompressed tar streams, consumes trailing record padding (e.g. 10 KiB
	// blocking) so any outer SHA-256 TeeReader hashes the complete blob.
	if _, derr := io.Copy(io.Discard, br); derr != nil {
		if gz != nil {
			_ = gz.Close()
		}
		if br.exceeded {
			return headers, br.read, ErrStreamBudgetExceeded
		}
		return headers, br.read, fmt.Errorf("draining image layer: %w", derr)
	}
	if gz != nil {
		if cerr := gz.Close(); cerr != nil {
			return headers, br.read, fmt.Errorf("validating gzip image layer trailer: %w", cerr)
		}
		// Consume any trailing bytes after the gzip member in buf/r within budget.
		tailLimit := maxBytes - br.read
		if tailLimit < 0 {
			tailLimit = 0
		}
		tailBR := &budgetReader{r: buf, limit: tailLimit}
		if _, derr := io.Copy(io.Discard, tailBR); derr != nil {
			if tailBR.exceeded {
				return headers, br.read + tailBR.read, ErrStreamBudgetExceeded
			}
			return headers, br.read + tailBR.read, fmt.Errorf("draining trailing image layer bytes: %w", derr)
		}
	}

	// Apply deletions to lower-layer files first, then non-regular replacements,
	// then install this layer's regular files.
	for _, prefix := range opaqueDirs {
		for k := range files {
			if strings.HasPrefix(k, prefix) {
				delete(files, k)
			}
		}
		for k := range unsupportedReplaced {
			if strings.HasPrefix(k, prefix) {
				delete(unsupportedReplaced, k)
			}
		}
	}
	for _, target := range whiteoutTargets {
		delete(files, target)
		delete(unsupportedReplaced, target)
		prefix := target + "/"
		for k := range files {
			if strings.HasPrefix(k, prefix) {
				delete(files, k)
			}
		}
		for k := range unsupportedReplaced {
			if strings.HasPrefix(k, prefix) {
				delete(unsupportedReplaced, k)
			}
		}
	}
	for _, d := range dirPaths {
		delete(files, d)
		delete(unsupportedReplaced, d)
	}
	if safeOSReleaseLink {
		delete(files, "/etc/os-release")
		delete(unsupportedReplaced, "/etc/os-release")
	}
	for _, p := range replacedPaths {
		delete(files, p)
		prefix := p + "/"
		for k := range files {
			if strings.HasPrefix(k, prefix) {
				delete(files, k)
			}
		}
		if isRequiredDBPath(p) || isAncestorOfRequiredDB(p) {
			unsupportedReplaced[p] = true
		}
	}
	for k, v := range added {
		prefix := k + "/"
		for existing := range files {
			if strings.HasPrefix(existing, prefix) {
				delete(files, existing)
			}
		}
		files[k] = v
		delete(unsupportedReplaced, k)
	}
	return headers, br.read, nil
}

func buildResultFromFiles(kind string, excludedMounts []string, shadowedDB bool, unsupportedReplaced map[string]bool, files map[string][]byte) (*Result, error) {
	return buildResultFromFilesWithMeta(kind, excludedMounts, shadowedDB, unsupportedReplaced, files, "", "")
}

func buildResultFromFilesWithMeta(kind string, excludedMounts []string, shadowedDB bool, unsupportedReplaced map[string]bool, files map[string][]byte, imageDigest, imagePlatform string) (*Result, error) {
	if shadowedDB {
		return nil, fmt.Errorf("%w (excluded mounts: %s)", ErrMountedPackageDB, strings.Join(excludedMounts, ", "))
	}
	osRelease := files["/etc/os-release"]
	if len(osRelease) == 0 {
		osRelease = files["/usr/lib/os-release"]
	}
	id, ver := parseOSRelease(osRelease)
	if bad := relevantUnsupportedReplacements(id, unsupportedReplaced); len(bad) > 0 {
		return nil, fmt.Errorf("%w (%s)", ErrUnsupportedLinkReplacement, strings.Join(bad, ", "))
	}
	system := strings.TrimSpace(id + " " + ver)

	if apkDB, ok := files["/lib/apk/db/installed"]; ok && id == "alpine" {
		comps, err := parseAPKInstalled(apkDB, ver)
		if err != nil {
			return nil, err
		}
		cdx, err := buildCycloneDX(kind, system, excludedMounts, comps, imageDigest, imagePlatform)
		if err != nil {
			return nil, err
		}
		return &Result{
			Kind:           kind,
			System:         system,
			ExcludedMounts: excludedMounts,
			CycloneDX:      cdx,
			ComponentCount: len(comps),
		}, nil
	}

	if id == "debian" || id == "ubuntu" {
		var combined bytes.Buffer
		if status, ok := files["/var/lib/dpkg/status"]; ok {
			combined.Write(status)
			combined.WriteString("\n\n")
		}
		// Include Google Distroless /var/lib/dpkg/status.d/* files in deterministic order.
		var statusD []string
		for k := range files {
			if strings.HasPrefix(k, "/var/lib/dpkg/status.d/") && !strings.HasSuffix(k, ".md5sums") {
				statusD = append(statusD, k)
			}
		}
		sort.Strings(statusD)
		for _, k := range statusD {
			combined.Write(files[k])
			combined.WriteString("\n\n")
		}
		if combined.Len() > 0 {
			comps, err := parseDPKGStatus(combined.Bytes(), id, ver)
			if err != nil {
				return nil, err
			}
			cdx, err := buildCycloneDX(kind, system, excludedMounts, comps, imageDigest, imagePlatform)
			if err != nil {
				return nil, err
			}
			return &Result{
				Kind:           kind,
				System:         system,
				ExcludedMounts: excludedMounts,
				CycloneDX:      cdx,
				ComponentCount: len(comps),
			}, nil
		}
	}

	if eco.RPMVendor(id) {
		rpmPath := "/var/lib/rpm/rpmdb.sqlite"
		rpmDB := files[rpmPath]
		if len(rpmDB) == 0 {
			rpmPath = "/usr/lib/sysimage/rpm/rpmdb.sqlite"
			rpmDB = files[rpmPath]
		}
		if len(rpmDB) > 0 {
			if len(files[rpmPath+"-wal"]) > 0 || len(files[rpmPath+"-journal"]) > 0 {
				return nil, fmt.Errorf("rpmdb.sqlite has uncheckpointed WAL or journal sidecar (%s); refusing incomplete RPM inventory", rpmPath)
			}
			comps, err := parseRPMDB(rpmDB, id, ver)
			if err != nil {
				return nil, err
			}
			cdx, err := buildCycloneDX(kind, system, excludedMounts, comps, imageDigest, imagePlatform)
			if err != nil {
				return nil, err
			}
			return &Result{
				Kind:           kind,
				System:         system,
				ExcludedMounts: excludedMounts,
				CycloneDX:      cdx,
				ComponentCount: len(comps),
			}, nil
		}
	}

	if system != "" {
		return nil, fmt.Errorf("%w (detected %s)", ErrUnsupportedDistro, system)
	}
	return nil, ErrUnsupportedDistro
}

// ScanHostRoot reads allowlisted OS release and package database files directly
// from a local Linux filesystem root (e.g. "/") without executing any host
// package manager or reading private host identity files.
func ScanHostRoot(root string, opts Options) (*Result, error) {
	maxBytes := opts.MaxFileBytes
	if maxBytes <= 0 {
		maxBytes = 128 << 20 // 128 MiB cap for real host rpmdb.sqlite / dpkg status
	}
	if root == "" {
		root = "/"
	}
	files := map[string][]byte{}
	readBounded := func(rel string) error {
		p := filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(rel, "/")))
		f, err := os.Open(p)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return nil
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() {
			return nil
		}
		if st.Size() > maxBytes {
			return fmt.Errorf("%w: host file %s exceeds %d-byte limit", ErrStreamBudgetExceeded, rel, maxBytes)
		}
		b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
		if err != nil {
			return nil
		}
		if int64(len(b)) > maxBytes {
			return fmt.Errorf("%w: host file %s exceeds %d-byte limit", ErrStreamBudgetExceeded, rel, maxBytes)
		}
		files[rel] = b
		return nil
	}
	for _, rel := range []string{
		"/etc/os-release",
		"/usr/lib/os-release",
		"/lib/apk/db/installed",
		"/var/lib/dpkg/status",
		"/var/lib/rpm/rpmdb.sqlite",
		"/var/lib/rpm/rpmdb.sqlite-wal",
		"/var/lib/rpm/rpmdb.sqlite-journal",
		"/usr/lib/sysimage/rpm/rpmdb.sqlite",
		"/usr/lib/sysimage/rpm/rpmdb.sqlite-wal",
		"/usr/lib/sysimage/rpm/rpmdb.sqlite-journal",
	} {
		if err := readBounded(rel); err != nil {
			return nil, err
		}
	}
	return buildResultFromFilesWithMeta("host", nil, false, nil, files, "", "")
}

func normalizeMount(dest string) string {
	d := strings.TrimSpace(dest)
	if d == "" {
		return ""
	}
	d = path.Clean("/" + d)
	if d == "/" {
		return ""
	}
	return d
}

func cleanTarPath(name string) (string, bool) {
	n := strings.TrimSpace(name)
	if n == "" {
		return "", false
	}
	n = strings.TrimPrefix(n, "./")
	n = strings.TrimPrefix(n, "/")
	if n == "" || n == "." {
		return "", false
	}
	for _, seg := range strings.Split(n, "/") {
		if seg == ".." {
			return "", false
		}
	}
	return path.Clean("/" + n), true
}

func cleanRelPath(name string) (string, bool) {
	p, ok := cleanTarPath(name)
	if !ok {
		return "", false
	}
	return strings.TrimPrefix(p, "/"), true
}

func isUnderAnyMount(p string, mounts []string) bool {
	for _, m := range mounts {
		if p == m || strings.HasPrefix(p, m+"/") {
			return true
		}
	}
	return false
}

func isMountOverlappingPath(target string, mounts []string) bool {
	for _, m := range mounts {
		if target == m || strings.HasPrefix(target, m+"/") || strings.HasPrefix(m, target+"/") {
			return true
		}
	}
	return false
}

func isAncestorOfRequiredDB(p string) bool {
	prefix := p + "/"
	for _, req := range []string{
		"/etc/os-release",
		"/usr/lib/os-release",
		"/lib/apk/db/installed",
		"/var/lib/dpkg/status",
		"/var/lib/dpkg/status.d/",
		"/var/lib/rpm/rpmdb.sqlite",
		"/usr/lib/sysimage/rpm/rpmdb.sqlite",
	} {
		if strings.HasPrefix(req, prefix) {
			return true
		}
	}
	return false
}

func relevantUnsupportedReplacements(distroID string, replaced map[string]bool) []string {
	if len(replaced) == 0 {
		return nil
	}
	targets := []string{"/etc/os-release", "/usr/lib/os-release"}
	switch {
	case distroID == "alpine":
		targets = append(targets, "/lib/apk/db/installed")
	case distroID == "debian" || distroID == "ubuntu":
		targets = append(targets, "/var/lib/dpkg/status", "/var/lib/dpkg/status.d/")
	case eco.RPMVendor(distroID):
		targets = append(targets,
			"/var/lib/rpm/rpmdb.sqlite", "/var/lib/rpm/rpmdb.sqlite-wal", "/var/lib/rpm/rpmdb.sqlite-journal",
			"/usr/lib/sysimage/rpm/rpmdb.sqlite", "/usr/lib/sysimage/rpm/rpmdb.sqlite-wal", "/usr/lib/sysimage/rpm/rpmdb.sqlite-journal",
		)
	default:
		targets = append(targets,
			"/lib/apk/db/installed", "/var/lib/dpkg/status", "/var/lib/dpkg/status.d/",
			"/var/lib/rpm/rpmdb.sqlite", "/var/lib/rpm/rpmdb.sqlite-wal", "/var/lib/rpm/rpmdb.sqlite-journal",
			"/usr/lib/sysimage/rpm/rpmdb.sqlite", "/usr/lib/sysimage/rpm/rpmdb.sqlite-wal", "/usr/lib/sysimage/rpm/rpmdb.sqlite-journal",
		)
	}
	var bad []string
	for p := range replaced {
		prefix := p + "/"
		matched := false
		for _, t := range targets {
			if p == t || strings.HasPrefix(t, prefix) || (strings.HasSuffix(t, "/") && strings.HasPrefix(p, t)) {
				matched = true
				break
			}
		}
		if matched {
			bad = append(bad, p)
		}
	}
	sort.Strings(bad)
	return bad
}

func resolvesToUsrLibOSRelease(linkname string) bool {
	if linkname == "" {
		return false
	}
	var target string
	if strings.HasPrefix(linkname, "/") {
		target = path.Clean(linkname)
	} else {
		target = path.Clean(path.Join("/etc", linkname))
	}
	return target == "/usr/lib/os-release"
}

func isRequiredDBPath(p string) bool {
	return p == "/etc/os-release" || p == "/usr/lib/os-release" ||
		p == "/lib/apk/db/installed" || p == "/var/lib/dpkg/status" ||
		strings.HasPrefix(p, "/var/lib/dpkg/status.d/") ||
		p == "/var/lib/rpm/rpmdb.sqlite" || p == "/var/lib/rpm/rpmdb.sqlite-wal" || p == "/var/lib/rpm/rpmdb.sqlite-journal" ||
		p == "/usr/lib/sysimage/rpm/rpmdb.sqlite" || p == "/usr/lib/sysimage/rpm/rpmdb.sqlite-wal" || p == "/usr/lib/sysimage/rpm/rpmdb.sqlite-journal"
}

func isAllowlistedFile(p string) bool {
	return isRequiredDBPath(p)
}

func dedupSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	sort.Strings(in)
	out := in[:0]
	for _, s := range in {
		if len(out) == 0 || out[len(out)-1] != s {
			out = append(out, s)
		}
	}
	return out
}
