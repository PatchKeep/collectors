package collect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/PatchKeep/collectors/internal/container"
	"github.com/PatchKeep/collectors/internal/k8s"
)

const (
	prescanProbeTimeout = 250 * time.Millisecond
	prescanCWDTimeout   = 500 * time.Millisecond
)

// localPrescan summarizes fast, read-only, strictly offline discovery results
// gathered before showing the interactive scan target menu so the user sees
// what is available here without guessing from a long flat list.
//
// Privacy & performance guarantees:
// - Zero network requests: Docker probe only runs when the active endpoint
// (DOCKER_HOST, DOCKER_CONTEXT, or ~/.docker/config.json currentContext)
//
// resolves to a verified local socket/pipe; unknown or remote endpoints
// fail closed and skip probing.
// - Never auto-walks $HOME / %USERPROFILE%, filesystem or Windows/WSL drive
//
// roots (/, C:\, C:\Users, /Users, /home, /mnt/<drive>, /mnt/<drive>/Users),
// or top-level macOS TCC folders (~/Desktop, ~/Documents, ~/Downloads, ~/Library).
// - All external probes and CWD discovery run concurrently under strict
//
// cancellable timeouts and degrade cleanly when unavailable.
type localPrescan struct {
	CWD              string
	CWDAutoSkipped   bool // true when CWD is $HOME, filesystem/drive root, or top-level TCC folder
	CWDTimedOut      bool // true when CWD discovery did not finish within prescanCWDTimeout
	Repo             discoveredRepo
	OSLabel          string // e.g. "macOS 15.3", "Linux kernel 6.8", "Windows 10.0.22631"
	HasHomebrew      bool
	HostPkgHint      string
	DockerAvailable  bool
	DockerContainers int // >= 0 when DockerAvailable; -1 otherwise
	DockerImages     int // >= 0 when DockerAvailable; -1 otherwise
	KubeContexts     int // >= 0 when local kubeconfig probed; -1 otherwise
}

func (u *termUI) runPrescan(ctx context.Context) localPrescan {
	if u.prescanFn != nil {
		return u.prescanFn(ctx, u.cwd)
	}
	return prescanLocal(ctx, u.cwd, u.osName(), u.userHomeDir())
}

// shouldSkipCWDPrescan reports whether dir is a broad user/system root that
// should never be auto-walked before the user explicitly picks a folder.
func shouldSkipCWDPrescan(dir, goos, homeDir string) bool {
	if strings.TrimSpace(dir) == "" {
		return true
	}
	clean := filepath.Clean(dir)
	// Filesystem root ("/" or "C:\").
	if filepath.Dir(clean) == clean {
		return true
	}
	// Bare $HOME / %USERPROFILE% (even when a dotfiles .git exists in $HOME,
	// since walking $HOME touches Desktop/Documents/Downloads/Library).
	if (homeDir != "" && sameDirPath(clean, filepath.Clean(homeDir))) || isUserHomeDir(clean) {
		return true
	}
	// Normalize both '/' and '\' so Windows volume-qualified roots (C:\, C:\Users,
	// D:\Users, C:\Users\<user>) are caught identically across platforms.
	norm := strings.ReplaceAll(strings.TrimSpace(dir), `\`, "/")
	norm = strings.TrimRight(norm, "/")
	if norm == "" {
		return true
	}
	// Volume-qualified Windows paths: "C:", "C:/Users", "C:/Users/<name>".
	if len(norm) >= 2 && isASCIIAlpha(norm[0]) && norm[1] == ':' {
		rest := strings.TrimPrefix(norm[2:], "/")
		if rest == "" {
			return true // e.g. C:\ or D:/
		}
		segs := strings.Split(rest, "/")
		if len(segs) == 1 && strings.EqualFold(segs[0], "users") {
			return true // e.g. C:\Users or D:\Users
		}
		if len(segs) == 2 && strings.EqualFold(segs[0], "users") && segs[1] != "" {
			return true // e.g. C:\Users\<user>
		}
		return false
	}
	// Broad top-level Unix / WSL drive container roots.
	parts := strings.Split(strings.TrimPrefix(norm, "/"), "/")
	if len(parts) == 1 && (parts[0] == "Users" || parts[0] == "home" || parts[0] == "mnt") {
		return true
	}
	// mnt/<drive> or /mnt/<drive>/Users on WSL2.
	if len(parts) == 2 && parts[0] == "mnt" && len(parts[1]) == 1 && isASCIIAlpha(parts[1][0]) {
		return true
	}
	if len(parts) == 3 && parts[0] == "mnt" && len(parts[1]) == 1 && isASCIIAlpha(parts[1][0]) && strings.EqualFold(parts[2], "users") {
		return true
	}
	// Top-level macOS TCC roots (~/Desktop, ~/Documents, ~/Downloads, ~/Library,
	// ~/Library/Mobile Documents).
	if goos == "darwin" && isDarwinTCCRoot(homeDir, clean) {
		return true
	}
	return false
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isDarwinTCCRoot(homeDir, target string) bool {
	if strings.TrimSpace(homeDir) == "" || strings.TrimSpace(target) == "" {
		return false
	}
	base := filepath.Clean(homeDir)
	for _, sub := range []string{
		"Desktop",
		"Documents",
		"Downloads",
		"Library",
		filepath.Join("Library", "Mobile Documents"),
	} {
		if sameDirPath(target, filepath.Join(base, sub)) {
			return true
		}
	}
	return false
}

func isVerifiedLocalDockerHost(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.HasPrefix(s, "unix:///"):
		return len(s) > len("unix:///")
	case strings.HasPrefix(s, "fd://"):
		return true
	case strings.HasPrefix(s, "npipe://"):
		// Windows local named pipes must target the local machine "." only
		// (npipe:////./pipe/<name> or npipe://\\.\pipe\<name>). Reject remote
		// host pipes such as npipe:////server/pipe/<name>.
		rest := strings.ReplaceAll(s[len("npipe://"):], `\`, "/")
		return strings.HasPrefix(rest, "//./pipe/") && len(rest) > len("//./pipe/")
	default:
		return false
	}
}

// readBoundedRegularFile checks that path is a regular file BEFORE opening it
// so a FIFO or device node at a config path can never block os.Open indefinitely.
func readBoundedRegularFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file")
	}
	return readBoundedFile(path)
}

// isLocalDockerEndpoint resolves the active Docker daemon endpoint strictly
// from local environment variables and local Docker config/context metadata
// (zero network calls). It fails closed (returns false) for any remote,
// unrecognized, or unresolvable endpoint (including unreadable, non-regular,
// or oversized config.json) so prescan can never contact a remote Docker daemon
// via DOCKER_HOST, DOCKER_CONTEXT, or `docker context use`.
func isLocalDockerEndpoint(dockerHost, dockerContext, dockerConfigDir string) bool {
	if h := strings.TrimSpace(dockerHost); h != "" {
		return isVerifiedLocalDockerHost(h)
	}
	ctxName := strings.TrimSpace(dockerContext)
	if ctxName == "" && dockerConfigDir != "" {
		cfgPath := filepath.Join(dockerConfigDir, "config.json")
		data, err := readBoundedRegularFile(cfgPath)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				// Unreadable, non-regular, directory, or oversized config.json: fail closed.
				return false
			}
		} else {
			var cfg struct {
				CurrentContext string `json:"currentContext"`
			}
			if json.Unmarshal(data, &cfg) != nil {
				// Malformed config.json: fail closed rather than guessing.
				return false
			}
			ctxName = strings.TrimSpace(cfg.CurrentContext)
		}
	}
	if ctxName == "" || ctxName == "default" {
		return true
	}
	if dockerConfigDir == "" {
		return false
	}
	sum := sha256.Sum256([]byte(ctxName))
	metaPath := filepath.Join(dockerConfigDir, "contexts", "meta", hex.EncodeToString(sum[:]), "meta.json")
	data, err := readBoundedRegularFile(metaPath)
	if err != nil {
		return false
	}
	var meta struct {
		Endpoints map[string]struct {
			Host string `json:"Host"`
		} `json:"Endpoints"`
	}
	if err := json.Unmarshal(data, &meta); err != nil {
		return false
	}
	ep, ok := meta.Endpoints["docker"]
	if !ok {
		return false
	}
	return isVerifiedLocalDockerHost(ep.Host)
}

func resolveDockerConfigDir(homeDir string) string {
	if d := strings.TrimSpace(containerOpts.DockerConfigDir); d != "" {
		return d
	}
	if d := strings.TrimSpace(os.Getenv("DOCKER_CONFIG")); d != "" {
		return d
	}
	if homeDir != "" {
		return filepath.Join(homeDir, ".docker")
	}
	return ""
}

// discoverCWDHook allows unit tests to simulate slow or cancellable CWD
// discovery without modifying production behavior.
var discoverCWDHook func(ctx context.Context, dir string) (discoveredRepo, bool)

func prescanLocal(ctx context.Context, cwd, goos, homeDir string) localPrescan {
	pre := localPrescan{
		CWD:              cwd,
		DockerContainers: -1,
		DockerImages:     -1,
		KubeContexts:     -1,
	}

	probeCtx, cancelProbe := context.WithTimeout(ctx, prescanProbeTimeout)
	defer cancelProbe()

	cwdCtx, cancelCWD := context.WithTimeout(ctx, prescanCWDTimeout)
	defer cancelCWD()

	// Snapshot package-level options and env before spawning workers so probes
	// cannot race with test overrides and every filesystem/CLI check is bounded.
	cOpts := containerOpts
	kOpts := k8sOpts
	dockerHostEnv := os.Getenv("DOCKER_HOST")
	dockerCtxEnv := os.Getenv("DOCKER_CONTEXT")
	dockerCfgDir := resolveDockerConfigDir(homeDir)
	discoverFn := discoverManifestsContext
	if discoverCWDHook != nil {
		discoverFn = discoverCWDHook
	}

	// 1. Bounded CWD skip-check + manifest discovery on an isolated buffered
	// channel so neither stat stalls in shouldSkipCWDPrescan nor uninterruptible
	// FS stalls in discovery can block the menu past prescanCWDTimeout.
	type cwdResult struct {
		skipped   bool
		repo      discoveredRepo
		completed bool
	}
	cwdCh := make(chan cwdResult, 1)
	go func() {
		if shouldSkipCWDPrescan(cwd, goos, homeDir) {
			cwdCh <- cwdResult{skipped: true, completed: true}
			return
		}
		cleanCWD := filepath.Clean(cwd)
		disc, completed := discoverFn(cwdCtx, cleanCWD)
		cwdCh <- cwdResult{repo: disc, completed: completed}
	}()

	// 2. Bounded offline OS, Homebrew, Linux host, Docker, and kubectl probes
	// on isolated buffered channels so any stalled stat/config/daemon call
	// degrades cleanly at prescanProbeTimeout.
	osCh := make(chan string, 1)
	go func() {
		if _, summary, err := detectOSFor(goos, readBoundedRegularFile, func(name string, args ...string) (string, error) {
			out, err := exec.CommandContext(probeCtx, name, args...).Output()
			if err != nil {
				return "", err
			}
			return strings.TrimSpace(string(out)), nil
		}); err == nil {
			osCh <- summary
			return
		}
		osCh <- ""
	}()

	hostCh := make(chan struct {
		hasBrew bool
		pkgHint string
	}, 1)
	go func() {
		hasBrew := hasLocalHomebrew()
		pkgHint := ""
		if goos == "linux" {
			if runtime.GOOS == "linux" {
				pkgHint = hostScanHintFor(goos, func(bin string) bool {
					_, err := exec.LookPath(bin)
					return err == nil
				})
			} else {
				pkgHint = "Linux installed packages (dpkg / apk / rpm)"
			}
		}
		hostCh <- struct {
			hasBrew bool
			pkgHint string
		}{hasBrew: hasBrew, pkgHint: pkgHint}
	}()

	type dockerResult struct {
		avail      bool
		containers int
		images     int
	}
	dockerCh := make(chan dockerResult, 1)
	go func() {
		res := dockerResult{containers: -1, images: -1}
		if !isLocalDockerEndpoint(dockerHostEnv, dockerCtxEnv, dockerCfgDir) {
			dockerCh <- res
			return
		}
		dockerBin := cOpts.DockerBin
		if dockerBin == "" {
			dockerBin = "docker"
		}
		if _, err := exec.LookPath(dockerBin); err != nil {
			dockerCh <- res
			return
		}
		var cCount, iCount int
		var cOK, iOK bool
		var dwg sync.WaitGroup
		dwg.Add(2)
		go func() {
			defer dwg.Done()
			if list, err := container.ListContainers(probeCtx, cOpts); err == nil {
				cCount = len(list)
				cOK = true
			}
		}()
		go func() {
			defer dwg.Done()
			if list, err := container.ListImages(probeCtx, cOpts); err == nil {
				iCount = len(list)
				iOK = true
			}
		}()
		dwg.Wait()
		if cOK || iOK {
			res.avail = true
			if cOK {
				res.containers = cCount
			}
			if iOK {
				res.images = iCount
			}
		}
		dockerCh <- res
	}()

	kubeCh := make(chan int, 1)
	go func() {
		if !hasLocalKubeconfig(homeDir) {
			kubeCh <- -1
			return
		}
		kubectlBin := kOpts.KubectlBin
		if kubectlBin == "" {
			kubectlBin = "kubectl"
		}
		if _, err := exec.LookPath(kubectlBin); err != nil {
			kubeCh <- -1
			return
		}
		opts := kOpts
		opts.Timeout = prescanProbeTimeout
		if contexts, _, err := k8s.ListContexts(probeCtx, opts); err == nil {
			kubeCh <- len(contexts)
			return
		}
		kubeCh <- -1
	}()

	// Collect fast probes under probeCtx deadline.
	select {
	case pre.OSLabel = <-osCh:
	case <-probeCtx.Done():
	}
	select {
	case h := <-hostCh:
		pre.HasHomebrew = h.hasBrew
		pre.HostPkgHint = h.pkgHint
	case <-probeCtx.Done():
	}
	select {
	case d := <-dockerCh:
		pre.DockerAvailable = d.avail
		pre.DockerContainers = d.containers
		pre.DockerImages = d.images
	case <-probeCtx.Done():
	}
	select {
	case pre.KubeContexts = <-kubeCh:
	case <-probeCtx.Done():
	}

	// Collect CWD discovery under cwdCtx deadline.
	select {
	case res := <-cwdCh:
		if res.skipped {
			pre.CWDAutoSkipped = true
		} else if !res.completed || cwdCtx.Err() != nil {
			pre.CWDTimedOut = true
		} else {
			pre.Repo = res.repo
		}
	case <-cwdCtx.Done():
		pre.CWDTimedOut = true
	}
	return pre
}

func hasLocalKubeconfig(homeDir string) bool {
	if raw := strings.TrimSpace(os.Getenv("KUBECONFIG")); raw != "" {
		for _, p := range filepath.SplitList(raw) {
			if p == "" {
				continue
			}
			if info, err := os.Stat(p); err == nil && !info.IsDir() {
				return true
			}
		}
		return false
	}
	if homeDir == "" {
		return false
	}
	info, err := os.Stat(filepath.Join(homeDir, ".kube", "config"))
	return err == nil && !info.IsDir()
}

// stackFriendlyName returns a clean human-readable ecosystem name for menu
// hints and prescan summaries (without changing stackDisplayLabel used for
// source naming).
func stackFriendlyName(stack string) string {
	switch strings.ToLower(strings.TrimSpace(stack)) {
	case "npm":
		return "npm"
	case "yarn":
		return "Yarn"
	case "go-modules":
		return "Go"
	case "go-binary":
		return "Go binary"
	case "python":
		return "Python"
	case "cargo":
		return "Rust"
	case "composer":
		return "PHP"
	case "nuget":
		return ".NET"
	case "gem":
		return "Ruby"
	case "gradle":
		return "Gradle"
	case "hex":
		return "Elixir"
	case "pub":
		return "Dart/Flutter"
	case "githubactions":
		return "GitHub Actions"
	case "sbom":
		return "SBOM"
	default:
		return stackDisplayLabel(stack)
	}
}

// friendlyCombinedStacks joins unique human-readable stack names in order of
// appearance, e.g. "npm + GitHub Actions".
func friendlyCombinedStacks(targets []discoveredTarget) string {
	seen := map[string]bool{}
	var names []string
	for _, t := range targets {
		n := stackFriendlyName(t.Stack)
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		names = append(names, n)
	}
	if len(names) == 0 {
		return "repo"
	}
	if len(names) > 3 {
		return fmt.Sprintf("%s + %d more", strings.Join(names[:3], " + "), len(names)-3)
	}
	return strings.Join(names, " + ")
}

// matchingTargetsForStack returns the subset of targets whose stack matches
// wantStack (e.g. "python", "npm", "go-modules").
func matchingTargetsForStack(targets []discoveredTarget, wantStack string) []discoveredTarget {
	if wantStack == "" {
		return nil
	}
	var out []discoveredTarget
	for _, t := range targets {
		if t.Stack == wantStack {
			out = append(out, t)
		}
	}
	return out
}

func (p localPrescan) machineHint(goos string) string {
	var parts []string
	if goos == "linux" {
		if p.HostPkgHint != "" {
			parts = append(parts, p.HostPkgHint)
		} else {
			parts = append(parts, "installed packages")
		}
		if p.OSLabel != "" {
			parts = append(parts, p.OSLabel)
		} else {
			parts = append(parts, "Linux kernel")
		}
		if p.HasHomebrew {
			parts = append(parts, "Homebrew")
		}
		return strings.Join(parts, " · ")
	}
	if p.OSLabel != "" {
		parts = append(parts, p.OSLabel)
	} else if goos == "darwin" {
		parts = append(parts, "macOS")
	} else if goos == "windows" {
		parts = append(parts, "Windows")
	} else {
		parts = append(parts, "OS")
	}
	if goos == "darwin" || p.HasHomebrew {
		parts = append(parts, "Homebrew")
	}
	return strings.Join(parts, " · ")
}

func (p localPrescan) containersHint() string {
	var parts []string
	if p.DockerAvailable {
		if p.DockerContainers >= 0 {
			parts = append(parts, pluralCount(p.DockerContainers, "running container", "running containers"))
		}
		if p.DockerImages >= 0 {
			parts = append(parts, pluralCount(p.DockerImages, "local image", "local images"))
		}
	}
	if p.KubeContexts > 0 {
		parts = append(parts, pluralCount(p.KubeContexts, "k8s context", "k8s contexts"))
	}
	if len(parts) == 0 {
		return "containers · local/remote OCI · kubectl"
	}
	return strings.Join(parts, " · ")
}

func (p localPrescan) otherTargetsHint(goos string) string {
	var parts []string
	if goos == "linux" {
		parts = append(parts, "Linux packages")
	} else if p.OSLabel != "" {
		parts = append(parts, p.OSLabel)
	} else if goos == "darwin" {
		parts = append(parts, "macOS")
	} else if goos == "windows" {
		parts = append(parts, "Windows")
	}
	if goos == "darwin" || p.HasHomebrew {
		parts = append(parts, "Homebrew")
	}
	if p.DockerAvailable && p.DockerContainers > 0 {
		parts = append(parts, pluralCount(p.DockerContainers, "Docker container", "Docker containers"))
	} else if p.DockerAvailable && p.DockerImages > 0 {
		parts = append(parts, pluralCount(p.DockerImages, "Docker image", "Docker images"))
	} else {
		parts = append(parts, "Docker/OCI")
	}
	if p.KubeContexts > 0 {
		parts = append(parts, pluralCount(p.KubeContexts, "k8s context", "k8s contexts"))
	}
	parts = append(parts, "Go binary", "SBOM")
	return strings.Join(parts, " · ")
}

func pluralCount(n int, singular, plural string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", singular)
	}
	return fmt.Sprintf("%d %s", n, plural)
}

func manifestDisplayPath(t discoveredTarget) string {
	if t.RelDir == "" || t.RelDir == "." {
		return t.Manifest
	}
	return t.RelDir + "/" + t.Manifest
}

func formatOtherManifestNames(other []discoveredTarget) string {
	var names []string
	for i, o := range other {
		if i >= 2 {
			names = append(names, fmt.Sprintf("+%d more", len(other)-2))
			break
		}
		names = append(names, manifestDisplayPath(o))
	}
	return strings.Join(names, ", ")
}

// renderPrescanSummary prints a compact, high-signal summary of what was found
// in the current folder so the user immediately understands what the top
// recommended menu option will scan.
func (u *termUI) renderPrescanSummary(pre localPrescan) {
	if pre.CWDTimedOut {
		fmt.Fprintln(u.out)
		fmt.Fprintf(u.out, "  %s Folder prescan did not finish in time for %s %s\n",
			u.paint(colDim, "·"),
			tilde(pre.CWD),
			u.paint(colDim, "— choose \"Scan a repository folder…\" to scan explicitly"))
		return
	}

	if len(pre.Repo.Scannable) > 0 {
		fmt.Fprintln(u.out)
		via := "folder"
		if pre.Repo.UsedGit {
			via = "git repo"
		}
		meta := via
		if len(pre.Repo.Scannable) > 1 {
			meta = fmt.Sprintf("%s · %d manifests", via, len(pre.Repo.Scannable))
		}
		fmt.Fprintf(u.out, "  %s Found in %s %s:\n",
			u.paint(colGreen+colBold, u.markOK()),
			u.paint(colBold, tilde(pre.CWD)),
			u.paint(colDim, "("+meta+")"))
		const maxShow = 4
		for i, t := range pre.Repo.Scannable {
			if i >= maxShow {
				fmt.Fprintf(u.out, "    %s … and %d more\n", u.paint(colDim, "·"), len(pre.Repo.Scannable)-maxShow)
				break
			}
			fmt.Fprintf(u.out, "    %s %s %s\n",
				u.paint(colDim, "·"),
				manifestDisplayPath(t),
				u.paint(colDim, "("+stackFriendlyName(t.Stack)+")"))
		}
		if len(pre.Repo.Other) > 0 {
			fmt.Fprintf(u.out, "    %s\n", u.paint(colDim, "Also noticed (needs SBOM): "+formatOtherManifestNames(pre.Repo.Other)))
		}
		return
	}

	if len(pre.Repo.Other) > 0 {
		fmt.Fprintln(u.out)
		fmt.Fprintf(u.out, "  %s No auto-scannable lockfile in %s (other manifests detected):\n",
			u.paint(colDim, "·"),
			tilde(pre.CWD))
		const maxOther = 3
		for i, o := range pre.Repo.Other {
			if i >= maxOther {
				fmt.Fprintf(u.out, "    %s … and %d more\n", u.paint(colDim, "·"), len(pre.Repo.Other)-maxOther)
				break
			}
			if o.Note != "" {
				fmt.Fprintf(u.out, "    %s %s — %s\n", u.paint(colDim, "·"), manifestDisplayPath(o), u.paint(colDim, o.Note))
			} else {
				fmt.Fprintf(u.out, "    %s %s\n", u.paint(colDim, "·"), manifestDisplayPath(o))
			}
		}
		return
	}

	if pre.CWD != "" && !pre.CWDAutoSkipped {
		fmt.Fprintln(u.out)
		fmt.Fprintf(u.out, "  %s No package manifests detected in %s\n", u.paint(colDim, "·"), tilde(pre.CWD))
	}
}

type targetMenuOpts struct {
	title          string
	subtitle       string
	scopeLabel     string // short label used in submenu titles (e.g. source or project name)
	preferredStack string // optional stack inferred from source name
	singleSource   bool   // true in sourceFlow, false in addSourceFlow
	showCovers     bool   // true in addSourceFlow
	hasLastTarget  bool
	lastLabel      string
	lastHint       string
	canSchedule    bool
	scheduleLabel  string
	backLabel      string
}

func (u *termUI) buildTargetMenuItems(pre localPrescan, opts targetMenuOpts) []menuItem {
	goos := u.osName()
	var items []menuItem

	if opts.hasLastTarget {
		items = append(items, menuItem{
			id:    "last",
			label: opts.lastLabel,
			hint:  opts.lastHint,
		})
		// keep Schedule at slot #2 directly under Rescan last target
		// once the source already has a scanned target.
		if opts.singleSource && opts.scheduleLabel != "" {
			items = append(items, menuItem{
				id:    "schedule",
				label: opts.scheduleLabel,
				hint:  "unattended daily check",
			})
		}
	}

	hasCWD := len(pre.Repo.Scannable) > 0
	if hasCWD {
		short := tilde(pre.CWD)
		recSuffix := ""
		if !opts.hasLastTarget {
			recSuffix = " (recommended)"
		}
		if len(pre.Repo.Scannable) == 1 {
			t := pre.Repo.Scannable[0]
			items = append(items, menuItem{
				id:    "cwd-all",
				label: fmt.Sprintf("Scan %s%s", short, recSuffix),
				hint:  fmt.Sprintf("%s · %s", manifestDisplayPath(t), stackFriendlyName(t.Stack)),
			})
		} else {
			stacks := friendlyCombinedStacks(pre.Repo.Scannable)
			if opts.singleSource {
				// when a named source (e.g. "Python uv lockfile") matches
				// a specific ecosystem present in a mixed-stack folder, promote that
				// ecosystem ahead of Scan all while keeping combined & subset choices.
				prefTargets := matchingTargetsForStack(pre.Repo.Scannable, opts.preferredStack)
				allSuffix := recSuffix
				if len(prefTargets) > 0 && len(prefTargets) < len(pre.Repo.Scannable) {
					prefHint := manifestDisplayPath(prefTargets[0])
					if len(prefTargets) > 1 {
						prefHint = fmt.Sprintf("%d %s manifests", len(prefTargets), stackFriendlyName(opts.preferredStack))
					}
					items = append(items, menuItem{
						id:    "cwd-preferred",
						label: fmt.Sprintf("Scan %s in %s%s", stackFriendlyName(opts.preferredStack), short, recSuffix),
						hint:  prefHint,
					})
					allSuffix = ""
				}
				items = append(items,
					menuItem{
						id:    "cwd-all",
						label: fmt.Sprintf("Scan all in %s%s", short, allSuffix),
						hint:  fmt.Sprintf("%d manifests · %s", len(pre.Repo.Scannable), stacks),
					},
					menuItem{
						id:      "cwd-pick",
						label:   fmt.Sprintf("Pick specific manifests in %s…", short),
						hint:    fmt.Sprintf("choose from %d found", len(pre.Repo.Scannable)),
						submenu: true,
					},
				)
			} else {
				items = append(items,
					menuItem{
						id:    "cwd-all",
						label: fmt.Sprintf("Scan all in %s%s", short, recSuffix),
						hint:  fmt.Sprintf("%d manifests (%s) · 1 combined source", len(pre.Repo.Scannable), stacks),
					},
					menuItem{
						id:      "cwd-organize",
						label:   fmt.Sprintf("Split or pick manifests in %s…", short),
						hint:    "separate sources per manifest, or pick a subset",
						submenu: true,
					},
				)
			}
		}
		items = append(items,
			menuItem{
				id:    "repo",
				label: "Scan another folder…",
				hint:  "enter a repository path (git-aware)",
			},
			menuItem{
				id:      "cat-more",
				label:   "Scan this machine, containers, or other…",
				hint:    pre.otherTargetsHint(goos),
				submenu: true,
			},
		)
	} else {
		items = append(items,
			menuItem{
				id:    "repo",
				label: "Scan a repository folder…",
				hint:  "discovers root & subfolders (git-aware)",
			},
			menuItem{
				id:      "cat-machine",
				label:   "Scan this machine…",
				hint:    pre.machineHint(goos),
				submenu: true,
			},
			menuItem{
				id:      "cat-containers",
				label:   "Scan Docker, OCI, or Kubernetes…",
				hint:    pre.containersHint(),
				submenu: true,
			},
			menuItem{
				id:      "cat-other",
				label:   "Scan a Go binary or SBOM file…",
				hint:    "compiled binary · CycloneDX / SPDX JSON",
				submenu: true,
			},
		)
	}

	if opts.singleSource {
		manageHint := "remove locally"
		if opts.canSchedule && !opts.hasLastTarget {
			manageHint = "schedule daily refresh · remove locally"
		}
		items = append(items, menuItem{
			id:      "cat-manage",
			label:   "Manage this source…",
			hint:    manageHint,
			submenu: true,
		})
	}

	items = append(items, menuItem{id: "back", label: opts.backLabel, hint: ""})
	return items
}

func (u *termUI) buildMachineItems(pre localPrescan, showCovers bool) []menuItem {
	goos := u.osName()
	cov := ""
	if showCovers {
		cov = " · covers: host"
	}
	var items []menuItem
	if goos == "linux" {
		pkgHint := pre.HostPkgHint
		if pkgHint == "" {
			if runtime.GOOS == "linux" {
				pkgHint = hostScanHint()
			} else {
				pkgHint = "Linux installed packages (dpkg / apk / rpm)"
			}
		}
		osHint := "kernel build only · advisories pending · offline"
		if pre.OSLabel != "" {
			osHint = pre.OSLabel + " · advisories pending · offline"
		}
		items = append(items,
			menuItem{id: "host", label: "Scan this machine's installed packages", hint: pkgHint + cov},
			menuItem{id: "os", label: "Scan Linux kernel version only", hint: osHint + cov},
		)
		if pre.HasHomebrew {
			items = append(items, menuItem{
				id:    "homebrew",
				label: "Scan Homebrew formulae & casks",
				hint:  "Cellar & Caskroom · offline" + cov,
			})
		}
		return items
	}

	osHint := "macOS / Windows / Linux · offline"
	if pre.OSLabel != "" {
		osHint = pre.OSLabel + " · offline"
	}
	items = append(items, menuItem{
		id:    "os",
		label: "Scan this machine's operating system",
		hint:  osHint + cov,
	})
	if goos == "darwin" || pre.HasHomebrew {
		items = append(items, menuItem{
			id:    "homebrew",
			label: "Scan Homebrew formulae & casks",
			hint:  "Cellar & Caskroom · offline" + cov,
		})
	}
	return items
}

func (u *termUI) buildContainerItems(pre localPrescan, singleSource, showCovers bool) []menuItem {
	cov := ""
	if showCovers {
		cov = " · covers: image"
	}
	ctrHint := "read-only docker export"
	if pre.DockerAvailable && pre.DockerContainers >= 0 {
		ctrHint = fmt.Sprintf("%d running · %s", pre.DockerContainers, ctrHint)
	}
	imgHint := "read-only docker save / OCI tar"
	if pre.DockerAvailable && pre.DockerImages >= 0 {
		imgHint = fmt.Sprintf("%s · %s", pluralCount(pre.DockerImages, "local image", "local images"), imgHint)
	}
	k8sLabel := "Scan a live Kubernetes cluster…"
	k8sHint := "read-only kubectl + OCI stream · no Docker needed"
	if singleSource {
		k8sLabel = "Scan a live Kubernetes cluster…"
		k8sHint = "1 container, combined into this source, or multi-source · kubectl"
	}
	if pre.KubeContexts > 0 {
		k8sHint = fmt.Sprintf("%s · %s", pluralCount(pre.KubeContexts, "context", "contexts"), k8sHint)
	}
	return []menuItem{
		{id: "docker-container", label: "Scan a running Docker container…", hint: ctrHint + cov},
		{id: "docker-image", label: "Scan a local Docker image or tar…", hint: imgHint + cov},
		{id: "oci-image", label: "Scan a remote OCI image…", hint: "pure-Go HTTPS stream · no Docker needed" + cov},
		{id: "k8s-cluster", label: k8sLabel, hint: k8sHint + cov},
	}
}

func (u *termUI) buildBinarySBOMItems(showCovers bool) []menuItem {
	binHint := "reads Go module build info"
	sbomHint := "CycloneDX or SPDX JSON"
	if showCovers {
		binHint = "reads Go module build info · covers: binary"
		sbomHint = "CycloneDX or SPDX JSON · covers: other"
	}
	return []menuItem{
		{id: "binary", label: "Scan a built Go binary…", hint: binHint},
		{id: "sbom", label: "Scan an existing SBOM file…", hint: sbomHint},
	}
}

// pickPrescanAction drives the unified top-level target menu and its
// submenus, supporting ← (back) and → (forward/select) with cursor memory so
// the user can freely peek inside any category and change their mind.
func (u *termUI) pickPrescanAction(pre localPrescan, opts targetMenuOpts, lastID *string) (string, error) {
	items := u.buildTargetMenuItems(pre, opts)
	for {
		sel := ""
		if lastID != nil {
			sel = *lastID
		}
		choice, err := u.chooseMenuAt(opts.title, opts.subtitle, items, sel)
		if err != nil {
			return "", err
		}
		if choice == "" || choice == "back" {
			return "back", nil
		}
		if lastID != nil {
			*lastID = choice
		}

		switch choice {
		case "cat-more":
			var sub []menuItem
			sub = append(sub, u.buildMachineItems(pre, opts.showCovers)...)
			sub = append(sub, u.buildContainerItems(pre, opts.singleSource, opts.showCovers)...)
			sub = append(sub, u.buildBinarySBOMItems(opts.showCovers)...)
			sub = append(sub, menuItem{id: "back", label: "Back", hint: ""})
			subChoice, serr := u.chooseMenu(
				"Other scan targets · "+opts.scopeLabel,
				"Choose a machine, container, binary, or SBOM target (← to go back)",
				sub,
			)
			if serr != nil {
				return "", serr
			}
			if subChoice == "" || subChoice == "back" {
				continue
			}
			return subChoice, nil

		case "cat-machine":
			sub := append(u.buildMachineItems(pre, opts.showCovers), menuItem{id: "back", label: "Back", hint: ""})
			subTitle := "Offline local scan"
			if opts.showCovers {
				subTitle += " · covers: host"
			}
			subChoice, serr := u.chooseMenu("Scan this machine · "+opts.scopeLabel, subTitle, sub)
			if serr != nil {
				return "", serr
			}
			if subChoice == "" || subChoice == "back" {
				continue
			}
			return subChoice, nil

		case "cat-containers":
			sub := append(u.buildContainerItems(pre, opts.singleSource, opts.showCovers), menuItem{id: "back", label: "Back", hint: ""})
			subTitle := "Read-only container, image & cluster scans"
			if opts.showCovers {
				subTitle += " · covers: image"
			}
			subChoice, serr := u.chooseMenu("Scan Docker, OCI, or Kubernetes · "+opts.scopeLabel, subTitle, sub)
			if serr != nil {
				return "", serr
			}
			if subChoice == "" || subChoice == "back" {
				continue
			}
			return subChoice, nil

		case "cat-other":
			sub := append(u.buildBinarySBOMItems(opts.showCovers), menuItem{id: "back", label: "Back", hint: ""})
			subChoice, serr := u.chooseMenu("Scan a Go binary or SBOM · "+opts.scopeLabel, "Offline local file inspection", sub)
			if serr != nil {
				return "", serr
			}
			if subChoice == "" || subChoice == "back" {
				continue
			}
			return subChoice, nil

		case "cat-manage":
			var sub []menuItem
			if opts.canSchedule && !opts.hasLastTarget && opts.scheduleLabel != "" {
				sub = append(sub, menuItem{id: "schedule", label: opts.scheduleLabel, hint: "unattended daily check"})
			}
			sub = append(sub,
				menuItem{id: "remove", label: "Remove source locally", hint: "this machine only — stays on PatchKeep"},
				menuItem{id: "back", label: "Back", hint: ""},
			)
			subChoice, serr := u.chooseMenu("Manage source · "+opts.scopeLabel, opts.subtitle, sub)
			if serr != nil {
				return "", serr
			}
			if subChoice == "" || subChoice == "back" {
				continue
			}
			return subChoice, nil

		case "cwd-organize":
			n := len(pre.Repo.Scannable)
			sub := []menuItem{
				{id: "cwd-separate", label: fmt.Sprintf("Add & scan each manifest as its own source (%d)", n), hint: "separate risk tracking per manifest"},
				{id: "cwd-pick", label: "Pick specific manifest(s)…", hint: "↑/↓ + Space checklist"},
				{id: "back", label: "Back", hint: ""},
			}
			subChoice, serr := u.chooseMenu(
				fmt.Sprintf("Organize %d manifests in %s", n, tilde(pre.CWD)),
				"Create separate sources per manifest, or pick a subset (← to go back)",
				sub,
			)
			if serr != nil {
				return "", serr
			}
			if subChoice == "" || subChoice == "back" {
				continue
			}
			return subChoice, nil

		default:
			return choice, nil
		}
	}
}
