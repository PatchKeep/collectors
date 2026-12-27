package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"unicode"
)

// discoveredTarget is one scannable or detected manifest found inside a repo.
type discoveredTarget struct {
	Stack     string // "npm", "go-modules", "python", "yarn", "cargo", "composer", "nuget", "gem", "gradle", "githubactions", "sbom", or hint-only ("pnpm", "java")
	Path      string // repo/subfolder dir for manifests, .github/workflows dir for githubactions, or file path for sbom
	RelDir    string // "." for root, or slash-separated relative path like "api" or "apps/web"
	Manifest  string // filename like "package-lock.json", "go.mod", "Cargo.lock", ".github/workflows"
	Scannable bool   // true when PatchKeep can scan it directly
	Note      string // human-readable hint for non-auto-scanned manifests
}

// discoveredRepo summarizes everything found under a root directory.
type discoveredRepo struct {
	Root       string
	UsedGit    bool
	Truncated  bool
	WalkErrors int
	Scannable  []discoveredTarget
	Other      []discoveredTarget
}

// savedTarget records one scanned manifest inside meta.json so Rescan works
// identically for both single-target and combined multi-target sources.
type savedTarget struct {
	Stack string `json:"stack"`
	Path  string `json:"path"`
}

// machineLabel returns a clean, privacy-safe hardware/OS label (never the
// personal machine hostname) for smart source name suggestions.
func machineLabel() string {
	switch runtime.GOOS {
	case "darwin":
		if out, err := exec.Command("sysctl", "-n", "hw.model").Output(); err == nil {
			return parseDarwinModel(string(out))
		}
		return "mac"
	case "linux":
		if data, err := os.ReadFile("/etc/os-release"); err == nil {
			return parseLinuxOSRelease(string(data))
		}
		return "linux"
	default:
		if runtime.GOOS != "" {
			return runtime.GOOS
		}
		return "host"
	}
}

func parseDarwinModel(raw string) string {
	m := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.HasPrefix(m, "macbook"):
		return "macbook"
	case strings.HasPrefix(m, "imac"):
		return "imac"
	case strings.HasPrefix(m, "macmini"):
		return "mac-mini"
	case strings.HasPrefix(m, "macstudio"):
		return "mac-studio"
	case strings.HasPrefix(m, "macpro"):
		return "mac-pro"
	default:
		return "mac"
	}
}

func parseLinuxOSRelease(content string) string {
	var id, ver string
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if k, v, ok := strings.Cut(line, "="); ok {
			v = strings.Trim(strings.TrimSpace(v), `"'`)
			switch k {
			case "ID":
				id = strings.ToLower(v)
			case "VERSION_ID":
				ver = v
			}
		}
	}
	if id == "" {
		return "linux"
	}
	if ver != "" {
		return cleanNamePart(id + "-" + ver)
	}
	return cleanNamePart(id)
}

// coversForStack maps a collector stack to the exact vault.Covers vocabulary
// ("requirement", "installed", "binary", "image", "host", "other").
func coversForStack(stack string) string {
	switch strings.ToLower(strings.TrimSpace(stack)) {
	case "npm", "yarn", "go-modules", "go", "node", "python",
		"cargo", "rust", "composer", "php", "nuget", "dotnet", "gem", "ruby", "gradle", "maven", "hex", "elixir", "pub", "dart", "flutter", "githubactions", "github-actions",
		"auto", "combined", "multi":
		return "requirement"
	case "go-binary", "binary":
		return "binary"
	case "host", "os", "homebrew", "brew":
		return "host"
	case "docker-container", "docker-image", "docker-tar", "oci-image", "k8s-workload", "k8s-scope", "container", "image":
		return "image"
	case "sbom":
		return "other"
	default:
		if strings.Contains(stack, "+") {
			return "requirement"
		}
		return "other"
	}
}

// stackDisplayLabel converts an internal stack identifier to a short,
// readable token for source names.
func stackDisplayLabel(stack string) string {
	switch strings.ToLower(strings.TrimSpace(stack)) {
	case "npm":
		return "node"
	case "go-modules":
		return "go"
	case "go-binary":
		return "go-bin"
	case "python":
		return "python"
	case "cargo":
		return "rust"
	case "composer":
		return "php"
	case "nuget":
		return "dotnet"
	case "gem":
		return "ruby"
	case "gradle":
		return "gradle"
	case "hex":
		return "hex"
	case "pub":
		return "pub"
	case "githubactions":
		return "github-actions"
	case "host":
		return "host"
	case "os":
		return "os"
	case "homebrew", "brew":
		return "homebrew"
	case "docker-container", "docker-image", "docker-tar", "oci-image", "k8s-workload", "k8s-scope", "container", "image":
		return "image"
	case "sbom":
		return "sbom"
	case "", "auto":
		return "repo"
	default:
		return cleanNamePart(stack)
	}
}

// combinedStackLabel summarizes the distinct stacks across multiple targets,
// e.g. "node+go" or "node".
func combinedStackLabel(targets []discoveredTarget) string {
	seen := map[string]bool{}
	var labels []string
	for _, t := range targets {
		lbl := stackDisplayLabel(t.Stack)
		if !seen[lbl] {
			seen[lbl] = true
			labels = append(labels, lbl)
		}
	}
	sort.Strings(labels)
	if len(labels) == 0 {
		return "repo"
	}
	return strings.Join(labels, "+")
}

// suggestSourceName formats "<folder> · <stack>" for repository/binary/SBOM
// sources (keeping "<machine> · host" for host package scans) so the sidebar
// never truncates repo names behind an OS distro prefix.
func suggestSourceName(machine, stack, root, relDir string) string {
	m := cleanNamePart(machine)
	if m == "" {
		m = "host"
	}
	st := stackDisplayLabel(stack)
	if st == "host" || st == "os" || st == "homebrew" {
		return truncateName(m + " · " + st)
	}
	base := filepath.Base(filepath.Clean(root))
	if st == "sbom" {
		low := strings.ToLower(base)
		switch {
		case strings.HasSuffix(low, ".cdx.json"):
			base = base[:len(base)-len(".cdx.json")]
		case strings.HasSuffix(low, ".spdx.json"):
			base = base[:len(base)-len(".spdx.json")]
		case strings.HasSuffix(low, ".json"):
			base = base[:len(base)-len(".json")]
		}
		// strip redundant trailing -sbom/_sbom/.sbom/-cdx/-spdx so
		// "app-sbom.json" suggests "app · sbom" instead of "app-sbom · sbom".
		for _, suffix := range []string{"-sbom", "_sbom", ".sbom", "-cdx", "_cdx", "-spdx", "_spdx"} {
			if strings.HasSuffix(strings.ToLower(base), suffix) && len(base) > len(suffix) {
				base = base[:len(base)-len(suffix)]
				break
			}
		}
		// Maven (target/bom.json) and Gradle (build/reports/cyclonedx/bom.json)
		// emit generic filenames; climb past standard build-output directories to name
		// the enclosing project folder instead of suggesting "bom · sbom".
		if isGenericSBOMStem(base) && (relDir == "" || relDir == ".") {
			if proj := enclosingProjectDirForSBOM(root); proj != "" {
				base = proj
			}
		}
	}
	folder := cleanNamePart(base)
	rel := filepath.ToSlash(filepath.Clean(relDir))
	if rel != "" && rel != "." && rel != "/" && !strings.HasPrefix(rel, "..") {
		if folder != "" {
			folder = folder + "/" + cleanNamePart(rel)
		} else {
			folder = cleanNamePart(rel)
		}
	}
	if folder == "" {
		return truncateName(m + " · " + st)
	}
	return truncateName(folder + " · " + st)
}

func isGenericSBOMStem(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "bom", "sbom", "cyclonedx", "spdx", "dependencies":
		return true
	}
	return false
}

func isSBOMOutputDir(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "cyclonedx", "cyclonedx-direct", "reports", "report", "build", "target", "dist", "out", "sbom", "sboms":
		return true
	}
	return false
}

func isSystemOrScratchDir(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "tmp", "temp", "var", "private", "downloads", "desktop", "documents", "users", "home", "root", "mnt", "opt", "etc", "usr":
		return true
	}
	return false
}

func sameDirPath(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	if a == b {
		return true
	}
	if (runtime.GOOS == "darwin" || runtime.GOOS == "windows") && strings.EqualFold(a, b) {
		return true
	}
	if ia, errA := os.Stat(a); errA == nil {
		if ib, errB := os.Stat(b); errB == nil && os.SameFile(ia, ib) {
			return true
		}
	}
	return false
}

func enclosingProjectDirForSBOM(path string) string {
	clean := filepath.Clean(strings.TrimSpace(path))
	if clean != "" && !filepath.IsAbs(clean) && !strings.HasPrefix(clean, "~") {
		if abs, err := filepath.Abs(clean); err == nil {
			clean = abs
		}
	}
	dir := filepath.Dir(clean)
	home, _ := os.UserHomeDir()
	cleanHome := ""
	if home != "" {
		cleanHome = filepath.Clean(home)
	}
	cleanTmp := filepath.Clean(os.TempDir())
	for steps := 0; steps < 8; steps++ {
		if dir == "" || dir == "." || dir == "~" || dir == string(filepath.Separator) {
			return ""
		}
		if sameDirPath(dir, cleanHome) {
			return ""
		}
		if sameDirPath(dir, cleanTmp) {
			return ""
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		name := filepath.Base(dir)
		if name == "~" || isSystemOrScratchDir(name) {
			return ""
		}
		if !isSBOMOutputDir(name) && !strings.HasPrefix(name, ".") {
			return name
		}
		dir = parent
	}
	return ""
}

func defaultSBOMCandidates() []string {
	return []string{
		"target/bom.json",
		"build/reports/cyclonedx/bom.json",
		"bom.json",
	}
}

// isSBOMJSONFile inspects at most the first 4 KiB of path to confirm it is a
// regular JSON file declaring CycloneDX or SPDX 2.x without loading large files
// or blocking on FIFOs.
func isSBOMJSONFile(path string) bool {
	f, err := os.OpenFile(path, os.O_RDONLY|openNonBlockFlag, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > MaxInput {
		return false
	}
	var buf [4096]byte
	n, _ := io.ReadFull(f, buf[:])
	head := strings.TrimLeft(string(buf[:n]), " \t\r\n")
	if !strings.HasPrefix(head, "{") {
		return false
	}
	if strings.Contains(head, `"bomFormat"`) && strings.Contains(head, `"CycloneDX"`) {
		return true
	}
	if strings.Contains(head, `"spdxVersion"`) && strings.Contains(head, `"SPDX-2.`) {
		return true
	}
	return false
}

func cleanNamePart(s string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func truncateName(s string) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) > 180 {
		r = r[:180]
	}
	return strings.TrimSpace(string(r))
}

// discoverManifests finds all scannable and recognized package manifests under
// root. Inside a Git work tree it uses `git ls-files --cached --others
// --exclude-standard -z` so `.gitignore` is honored without any hardcoded
// build-folder exclusion lists, while still always excluding `node_modules`
// so unignored dependencies never clutter the manifest picker.
// Outside Git it walks up to depth 5 (capped at 20,000 entries) skipping
// `.git` and `node_modules`.
func discoverManifests(root string) discoveredRepo {
	res, _ := discoverManifestsContext(context.Background(), root)
	return res
}

// discoverManifestsContext is like discoverManifests but propagates ctx
// cancellation into Git subprocesses and fallback filesystem traversal. The
// second return value is false when ctx was cancelled or timed out before
// discovery completed.
func discoverManifestsContext(ctx context.Context, root string) (discoveredRepo, bool) {
	absRoot := absPath(root)
	res := discoveredRepo{Root: absRoot}
	if absRoot == "" {
		return res, true
	}
	if ctx.Err() != nil {
		return res, false
	}
	info, err := os.Stat(absRoot)
	if err != nil || !info.IsDir() {
		return res, true
	}

	var relFiles []string
	if files, ok := gitRepoFilesContext(ctx, absRoot); ok {
		res.UsedGit = true
		relFiles = files
	} else {
		if ctx.Err() != nil {
			return discoveredRepo{Root: absRoot}, false
		}
		var completed, truncated bool
		var walkErrs int
		relFiles, completed, truncated, walkErrs = walkFallbackFilesDetailed(ctx, absRoot, 5)
		if !completed || ctx.Err() != nil {
			return discoveredRepo{Root: absRoot}, false
		}
		res.Truncated = truncated
		res.WalkErrors = walkErrs
	}

	// Track per-(relDir, stack) so package-lock.json + npm-shrinkwrap.json or
	// go.work + go.mod in the same folder don't produce duplicate entries.
	scannableSeen := map[string]int{} // key -> index in res.Scannable
	otherSeen := map[string]bool{}

	for _, rel := range relFiles {
		if ctx.Err() != nil {
			return discoveredRepo{Root: absRoot}, false
		}
		rel = filepath.ToSlash(filepath.Clean(rel))
		if rel == "." || strings.HasPrefix(rel, "..") || hasIgnoredManifestSegment(rel) {
			continue
		}
		base := filepath.Base(rel)
		low := strings.ToLower(base)
		relDir := filepath.ToSlash(filepath.Dir(rel))
		absDir := absRoot
		if relDir != "." {
			absDir = filepath.Join(absRoot, filepath.FromSlash(relDir))
		}
		absFile := filepath.Join(absRoot, filepath.FromSlash(rel))

		var t *discoveredTarget
		switch {
		case base == "package-lock.json" || base == "npm-shrinkwrap.json":
			t = &discoveredTarget{Stack: "npm", Path: absDir, RelDir: relDir, Manifest: base, Scannable: true}
		case base == "go.work" || base == "go.mod":
			t = &discoveredTarget{Stack: "go-modules", Path: absDir, RelDir: relDir, Manifest: base, Scannable: true}
		case strings.HasSuffix(low, ".cdx.json") || strings.HasSuffix(low, ".spdx.json"):
			t = &discoveredTarget{Stack: "sbom", Path: absFile, RelDir: relDir, Manifest: base, Scannable: true}
		case base == "pnpm-lock.yaml":
			t = &discoveredTarget{Stack: "pnpm", Path: absDir, RelDir: relDir, Manifest: base, Note: "pnpm lockfile (run: npx @cyclonedx/cyclonedx-npm --output-file sbom.cdx.json, or use Coding agent)"}
		case base == "yarn.lock":
			if isYarnBerry(absFile) {
				t = &discoveredTarget{Stack: "yarn", Path: absDir, RelDir: relDir, Manifest: base, Note: "Yarn Berry v2+ lockfile (run: yarn dlx @cyclonedx/cyclonedx-yarn --output-file sbom.cdx.json, or use Coding agent)"}
			} else {
				t = &discoveredTarget{Stack: "yarn", Path: absDir, RelDir: relDir, Manifest: base, Scannable: true}
			}
		case base == "Cargo.lock":
			t = &discoveredTarget{Stack: "cargo", Path: absDir, RelDir: relDir, Manifest: base, Scannable: true}
		case base == "uv.lock" || base == "requirements.txt":
			t = &discoveredTarget{Stack: "python", Path: absDir, RelDir: relDir, Manifest: base, Scannable: true}
		case base == "poetry.lock" || base == "Pipfile.lock":
			t = &discoveredTarget{Stack: "python", Path: absDir, RelDir: relDir, Manifest: base, Note: "Python " + base + " (export CycloneDX SBOM or uv.lock / pinned requirements.txt to scan)"}
		case base == "Gemfile.lock":
			t = &discoveredTarget{Stack: "gem", Path: absDir, RelDir: relDir, Manifest: base, Scannable: true}
		case base == "composer.lock":
			t = &discoveredTarget{Stack: "composer", Path: absDir, RelDir: relDir, Manifest: base, Scannable: true}
		case base == "packages.lock.json":
			t = &discoveredTarget{Stack: "nuget", Path: absDir, RelDir: relDir, Manifest: base, Scannable: true}
		case base == "gradle.lockfile":
			t = &discoveredTarget{Stack: "gradle", Path: absDir, RelDir: relDir, Manifest: base, Scannable: true}
		case base == "mix.lock":
			t = &discoveredTarget{Stack: "hex", Path: absDir, RelDir: relDir, Manifest: base, Scannable: true}
		case base == "pubspec.lock":
			t = &discoveredTarget{Stack: "pub", Path: absDir, RelDir: relDir, Manifest: base, Scannable: true}
		case (relDir == ".github/workflows" || strings.HasSuffix(relDir, "/.github/workflows")) &&
			(strings.HasSuffix(low, ".yml") || strings.HasSuffix(low, ".yaml")):
			wfRelDir := "."
			if strings.HasSuffix(relDir, "/.github/workflows") {
				wfRelDir = strings.TrimSuffix(relDir, "/.github/workflows")
			}
			// Keep the explicit .github/workflows path so rescans require the
			// workflow directory to exist; scanGitHubActionsTarget
			// anchors os.OpenRoot containment at the parent repo root.
			t = &discoveredTarget{Stack: "githubactions", Path: absDir, RelDir: wfRelDir, Manifest: ".github/workflows", Scannable: true}
		case base == "pom.xml":
			t = &discoveredTarget{Stack: "java", Path: absDir, RelDir: relDir, Manifest: base, Note: "Maven pom.xml (run mvn org.cyclonedx:cyclonedx-maven-plugin:2.9.3:makeAggregateBom, which writes target/bom.json, then rescan)"}
		case base == "build.gradle" || base == "build.gradle.kts":
			t = &discoveredTarget{Stack: "gradle-build", Path: absDir, RelDir: relDir, Manifest: base, Note: `Gradle build file (add id("org.cyclonedx.bom") version "3.6.1" and run ./gradlew cyclonedxBom, or enable dependencyLocking { lockAllConfigurations() } and run ./gradlew dependencies --write-locks)`}
		}
		if t == nil {
			continue
		}
		// Reject non-regular manifest candidates (e.g. FIFOs, devices) only after
		// matching a manifest name so unrelated repository files incur zero stats.
		// Record failed stat calls on recognized scannable manifests
		// (broken symlinks, missing tracked files, unreadable paths) so stateless
		// CI ingestion refuses incomplete discovery rather than silently dropping
		// an ecosystem.
		if info, serr := os.Stat(absFile); serr != nil || !info.Mode().IsRegular() {
			if t.Scannable && serr != nil {
				res.WalkErrors++
			}
			continue
		}
		if t.Scannable {
			key := t.RelDir + "|" + t.Stack
			if t.Stack == "sbom" {
				key += "|" + t.Manifest
			}
			if idx, exists := scannableSeen[key]; exists {
				// Prefer go.work over go.mod, package-lock.json over npm-shrinkwrap.json, and uv.lock over requirements.txt.
				if t.Manifest == "go.work" || t.Manifest == "package-lock.json" || t.Manifest == "uv.lock" {
					res.Scannable[idx] = *t
				}
				continue
			}
			scannableSeen[key] = len(res.Scannable)
			res.Scannable = append(res.Scannable, *t)
		} else {
			key := t.RelDir + "|" + t.Stack
			if otherSeen[key] {
				continue
			}
			otherSeen[key] = true
			res.Other = append(res.Other, *t)
		}
	}

	// Suppress Gradle build-file hint in any folder that already has a scannable gradle.lockfile.
	if len(res.Other) > 0 {
		filtered := res.Other[:0]
		for _, o := range res.Other {
			if o.Stack == "gradle-build" {
				if _, hasLock := scannableSeen[o.RelDir+"|gradle"]; hasLock {
					continue
				}
			}
			filtered = append(filtered, o)
		}
		res.Other = filtered
	}

	// Probe standard Maven/Gradle/CycloneDX SBOM output
	// locations at both the repository root and every discovered nested Java /
	// Gradle project directory, even when target/ or build/ is .gitignored.
	type sbomProbe struct {
		absDir     string
		relDir     string
		candidates []string
	}
	probes := []sbomProbe{{absDir: absRoot, relDir: ".", candidates: defaultSBOMCandidates()}}
	for _, o := range res.Other {
		if o.RelDir == "." {
			continue
		}
		switch o.Stack {
		case "java":
			probes = append(probes, sbomProbe{absDir: o.Path, relDir: o.RelDir, candidates: []string{"target/bom.json", "bom.json"}})
		case "gradle-build":
			probes = append(probes, sbomProbe{absDir: o.Path, relDir: o.RelDir, candidates: []string{"build/reports/cyclonedx/bom.json", "bom.json"}})
		}
	}
	for _, sc := range res.Scannable {
		if sc.RelDir != "." && sc.Stack == "gradle" {
			probes = append(probes, sbomProbe{absDir: sc.Path, relDir: sc.RelDir, candidates: []string{"build/reports/cyclonedx/bom.json", "bom.json"}})
		}
	}
	for _, pr := range probes {
		if ctx.Err() != nil {
			return discoveredRepo{Root: absRoot}, false
		}
		for _, relSBOM := range pr.candidates {
			if ctx.Err() != nil {
				return discoveredRepo{Root: absRoot}, false
			}
			cand := filepath.Join(pr.absDir, filepath.FromSlash(relSBOM))
			if !isSBOMJSONFile(cand) {
				continue
			}
			key := pr.relDir + "|sbom|" + relSBOM
			if _, exists := scannableSeen[key]; exists {
				continue
			}
			scannableSeen[key] = len(res.Scannable)
			res.Scannable = append(res.Scannable, discoveredTarget{
				Stack:     "sbom",
				Path:      cand,
				RelDir:    pr.relDir,
				Manifest:  relSBOM,
				Scannable: true,
			})
		}
	}

	if ctx.Err() != nil {
		return discoveredRepo{Root: absRoot}, false
	}
	sortDiscovered(res.Scannable)
	sortDiscovered(res.Other)
	return res, true
}

func sortDiscovered(list []discoveredTarget) {
	sort.Slice(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if (a.RelDir == ".") != (b.RelDir == ".") {
			return a.RelDir == "."
		}
		if a.RelDir != b.RelDir {
			return a.RelDir < b.RelDir
		}
		if a.Stack != b.Stack {
			return a.Stack < b.Stack
		}
		return a.Manifest < b.Manifest
	})
}

func gitSafeArgs(root string, args ...string) []string {
	out := make([]string, 0, len(args)+4)
	out = append(out, "-c", "core.fsmonitor=false", "-C", root)
	return append(out, args...)
}

func gitRepoFiles(root string) ([]string, bool) {
	return gitRepoFilesContext(context.Background(), root)
}

func gitRepoFilesContext(ctx context.Context, root string) ([]string, bool) {
	check := exec.CommandContext(ctx, "git", gitSafeArgs(root, "rev-parse", "--is-inside-work-tree")...)
	out, err := check.Output()
	if err != nil || strings.TrimSpace(string(out)) != "true" {
		return nil, false
	}
	ls := exec.CommandContext(ctx, "git", gitSafeArgs(root, "ls-files", "--cached", "--others", "--exclude-standard", "-z")...)
	raw, err := ls.Output()
	if err != nil {
		return nil, false
	}
	var files []string
	for _, chunk := range bytes.Split(raw, []byte{0}) {
		if len(chunk) > 0 {
			files = append(files, string(chunk))
		}
	}
	return files, true
}

func hasIgnoredManifestSegment(rel string) bool {
	segs := strings.Split(rel, "/")
	for i, seg := range segs {
		if seg == "node_modules" || seg == ".git" {
			return true
		}
		// skip hidden dotfolders (.amplify, .bun, .vscode, .cache, etc.)
		// while preserving .github (for .github/workflows) and leaving filenames intact.
		if i < len(segs)-1 && strings.HasPrefix(seg, ".") && seg != "." && seg != ".." && seg != ".github" {
			return true
		}
	}
	return false
}

var maxFallbackWalkEntries = 20000

func walkFallbackFiles(root string, maxDepth int) []string {
	files, _ := walkFallbackFilesContext(context.Background(), root, maxDepth)
	return files
}

func walkFallbackFilesContext(ctx context.Context, root string, maxDepth int) ([]string, bool) {
	files, ok, _, _ := walkFallbackFilesDetailed(ctx, root, maxDepth)
	return files, ok
}

func walkFallbackFilesDetailed(ctx context.Context, root string, maxDepth int) ([]string, bool, bool, int) {
	var files []string
	visited := 0
	aborted := false
	truncated := false
	walkErrs := 0
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			aborted = true
			return fs.SkipAll
		}
		if err != nil {
			walkErrs++
			return nil
		}
		visited++
		if visited > maxFallbackWalkEntries {
			truncated = true
			return fs.SkipAll
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return nil
		}
		if rel == "." {
			return nil
		}
		depth := strings.Count(filepath.ToSlash(rel), "/")
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "node_modules" ||
				(strings.HasPrefix(name, ".") && name != ".github") {
				return filepath.SkipDir
			}
			// Skip directories at depth >= maxDepth immediately so over-depth
			// subtrees never exhaust the 20k interactive discovery budget, while flagging
			// Truncated for stateless CI ingestion.
			if depth >= maxDepth {
				truncated = true
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type().IsRegular() || d.Type()&os.ModeSymlink != 0 {
			files = append(files, rel)
		}
		return nil
	})
	return files, !aborted && ctx.Err() == nil, truncated, walkErrs
}

// extractGoMods reads any go_mod array from a raw projection JSON document.
func extractGoMods(raw []byte) []GoMod {
	var doc struct {
		GoMod json.RawMessage `json:"go_mod"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || len(doc.GoMod) == 0 {
		return nil
	}
	mods, err := parseGoMods(doc.GoMod)
	if err != nil {
		return nil
	}
	return mods
}

// qualifyGoMods scopes each GoMod.File to its contributing target so merging
// independent Go subprojects (each reporting "go.mod") preserves every file's
// Go version and toolchain enforcement fact instead of deduplicating them.
func qualifyGoMods(targetScope string, mods []GoMod) []GoMod {
	scope := strings.Trim(strings.TrimSpace(filepath.ToSlash(targetScope)), "/")
	if scope == "" || scope == "." || len(mods) == 0 {
		return mods
	}
	out := make([]GoMod, len(mods))
	for i, m := range mods {
		if m.File != "" {
			m.File = scope + "/" + strings.TrimLeft(filepath.ToSlash(m.File), "/")
		}
		out[i] = m
	}
	return out
}

// mergeProjections combines multiple scanned sub-inventories into one unified
// Projection and its canonical projection JSON bytes, preserving omitted counts,
// held/pending items, and Go declared floor facts.
func mergeProjections(parts []Projection, goMods []GoMod) (Projection, []byte, error) {
	out := Projection{
		Format:  "projection",
		Counted: map[string]int{},
		ByType:  map[string]int{},
	}
	rowSet := map[Row]bool{}
	trackedSet := map[Row]bool{}
	pendingSeen := map[Held]bool{}
	keptSeen := map[Held]bool{}
	notCovSeen := map[Held]bool{}
	kernelHdrSeen := map[Row]bool{}
	sameOrgSeen := map[string]bool{}

	for _, p := range parts {
		if p.InferredOrigin {
			out.InferredOrigin = true
		}
		out.LiveTargetKind = higherPriorityLiveKind(out.LiveTargetKind, p.LiveTargetKind)
		for _, pat := range p.SameOrgPatterns {
			k := strings.ToLower(strings.TrimSpace(pat))
			if k != "" && !sameOrgSeen[k] {
				sameOrgSeen[k] = true
				out.SameOrgPatterns = append(out.SameOrgPatterns, pat)
			}
		}
		for _, r := range p.Rows {
			// Clear Declared before deduping; applyFloor will recompute it from
			// the combined goMods below so mixed Go versions resolve cleanly.
			cleanRow := Row{Ecosystem: r.Ecosystem, Name: r.Name, Version: r.Version}
			rowSet[cleanRow] = true
		}
		for _, r := range p.Tracked {
			trackedSet[Row{Ecosystem: r.Ecosystem, Name: r.Name, Version: r.Version}] = true
		}
		for _, h := range p.Pending {
			out.Pending = appendHeld(out.Pending, pendingSeen, h)
		}
		for _, h := range p.Kept {
			out.Kept = appendHeld(out.Kept, keptSeen, h)
		}
		for _, h := range p.NotCovered {
			out.NotCovered = appendHeld(out.NotCovered, notCovSeen, h)
		}
		for _, kh := range p.KernelHeadersOmitted {
			if !kernelHdrSeen[kh] {
				kernelHdrSeen[kh] = true
				out.KernelHeadersOmitted = append(out.KernelHeadersOmitted, kh)
			}
		}
		for k, v := range p.Counted {
			out.Counted[k] += v
		}
		for k, v := range p.ByType {
			if v < 0 || out.ByType[k] > math.MaxInt32-v {
				return Projection{}, nil, ErrTooMany
			}
			out.ByType[k] += v
		}
		out.NotCoveredBinaries += p.NotCoveredBinaries
		out.KernelHeaderBinaries += p.KernelHeaderBinaries
		out.DevOmitted += p.DevOmitted
		if p.Omitted < 0 || out.Omitted > math.MaxInt32-p.Omitted {
			return Projection{}, nil, ErrTooMany
		}
		out.Omitted += p.Omitted
		out.Packages += p.Packages
	}

	for r := range rowSet {
		out.Rows = append(out.Rows, r)
	}
	for r := range trackedSet {
		out.Tracked = append(out.Tracked, r)
	}
	sortRows(out.Rows)
	sortRows(out.Tracked)
	sortRows(out.KernelHeadersOmitted)
	for _, list := range [][]Held{out.Pending, out.Kept, out.NotCovered} {
		sort.Slice(list, func(i, j int) bool {
			if list[i].Identity() != list[j].Identity() {
				return list[i].Identity() < list[j].Identity()
			}
			return list[i].Version < list[j].Version
		})
	}
	if len(out.Rows) > MaxRunRows {
		return Projection{}, nil, ErrTooMany
	}

	// Deduplicate goMods by file path.
	var dedupMods []GoMod
	seenMod := map[string]bool{}
	for _, m := range goMods {
		if m.File != "" && seenMod[m.File] {
			continue
		}
		if m.File != "" {
			seenMod[m.File] = true
		}
		dedupMods = append(dedupMods, m)
	}
	if len(dedupMods) > 0 {
		out.Floor = decideFloor(dedupMods)
		applyFloor(&out)
	}

	type wireRow struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
		Version   string `json:"version"`
	}
	comps := make([]wireRow, 0, len(out.Rows))
	for _, r := range out.Rows {
		comps = append(comps, wireRow{Ecosystem: r.Ecosystem, Name: r.Name, Version: r.Version})
	}
	payload := struct {
		Components   []wireRow `json:"components"`
		OmittedCount int       `json:"omitted_count"`
		GoMod        []GoMod   `json:"go_mod,omitempty"`
	}{
		Components:   comps,
		OmittedCount: out.Omitted,
		GoMod:        dedupMods,
	}
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return Projection{}, nil, err
	}
	return out, append(raw, '\n'), nil
}

// mergeCycloneDXDocs combines multiple CycloneDX 1.5 inventories (such as
// combined Kubernetes or container targets) into a single CycloneDX 1.5 document,
// preserving every package PURL and distro origin property required by
// while deduplicating identical components deterministically.
func mergeCycloneDXDocs(rawDocs [][]byte, liveKind string) ([]byte, bool, error) {
	if len(rawDocs) == 0 {
		return nil, false, nil
	}
	type cdxProp struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	type cdxToolComp struct {
		Type string `json:"type"`
		Name string `json:"name"`
	}
	type cdxDoc struct {
		BOMFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		Metadata    struct {
			Component json.RawMessage `json:"component,omitempty"`
			Tools     struct {
				Components []cdxToolComp `json:"components,omitempty"`
			} `json:"tools,omitempty"`
			Properties []cdxProp `json:"properties,omitempty"`
		} `json:"metadata"`
		Components []json.RawMessage `json:"components"`
	}

	seenComp := map[string]bool{}
	var canonicalComps []string
	mountSeen := map[string]bool{}
	var mounts []string
	detectedKind := normalizeLiveTargetKind(liveKind)
	commonDigest := ""
	commonPlatform := ""
	digestMixed := false
	platformMixed := false

	for idx, raw := range rawDocs {
		var doc cdxDoc
		if err := json.Unmarshal(raw, &doc); err != nil || doc.BOMFormat != "CycloneDX" || len(doc.Metadata.Component) > 0 {
			return nil, false, nil
		}
		var docDigest, docPlatform string
		for _, prop := range doc.Metadata.Properties {
			switch prop.Name {
			case "patchkeep:source:kind":
				detectedKind = higherPriorityLiveKind(detectedKind, prop.Value)
			case "patchkeep:image:digest":
				docDigest = strings.TrimSpace(prop.Value)
			case "patchkeep:image:platform":
				docPlatform = strings.TrimSpace(prop.Value)
			case "patchkeep:container:excluded_mounts":
				for _, m := range strings.Split(prop.Value, ",") {
					m = strings.TrimSpace(m)
					if m != "" && !mountSeen[m] {
						mountSeen[m] = true
						mounts = append(mounts, m)
					}
				}
			}
		}
		if idx == 0 {
			commonDigest = docDigest
			commonPlatform = docPlatform
		} else {
			if docDigest == "" || docDigest != commonDigest {
				digestMixed = true
			}
			if docPlatform == "" || docPlatform != commonPlatform {
				platformMixed = true
			}
		}
		for _, comp := range doc.Components {
			var compact bytes.Buffer
			if err := json.Compact(&compact, comp); err != nil {
				return nil, false, ErrMalformed
			}
			key := compact.String()
			if !seenComp[key] {
				seenComp[key] = true
				canonicalComps = append(canonicalComps, key)
			}
		}
	}

	sort.Strings(canonicalComps)
	sort.Strings(mounts)

	mergedComps := make([]json.RawMessage, 0, len(canonicalComps))
	for _, k := range canonicalComps {
		mergedComps = append(mergedComps, json.RawMessage(k))
	}

	var props []cdxProp
	if detectedKind != "" {
		props = append(props, cdxProp{Name: "patchkeep:source:kind", Value: detectedKind})
	}
	if !digestMixed && commonDigest != "" {
		props = append(props, cdxProp{Name: "patchkeep:image:digest", Value: commonDigest})
	}
	if !platformMixed && commonPlatform != "" {
		props = append(props, cdxProp{Name: "patchkeep:image:platform", Value: commonPlatform})
	}
	if len(mounts) > 0 {
		props = append(props, cdxProp{Name: "patchkeep:container:excluded_mounts", Value: strings.Join(mounts, ",")})
	}

	toolName := "patchkeep collect"
	if detectedKind == "k8s-scope" {
		toolName = "patchkeep collect --rescan"
	} else if detectedKind == "k8s-workload" {
		toolName = "patchkeep collect --stack k8s-workload"
	} else if detectedKind != "" {
		toolName = "patchkeep collect --image"
	}

	outDoc := cdxDoc{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.5",
		Components:  mergedComps,
	}
	outDoc.Metadata.Tools.Components = []cdxToolComp{{Type: "application", Name: toolName}}
	outDoc.Metadata.Properties = props

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(outDoc); err != nil {
		return nil, false, err
	}
	if buf.Len() > MaxInput {
		return nil, false, ErrTooLarge
	}
	return buf.Bytes(), true, nil
}

func higherPriorityLiveKind(a, b string) string {
	a = normalizeLiveTargetKind(a)
	b = normalizeLiveTargetKind(b)
	if a == "k8s-scope" || b == "k8s-scope" {
		return "k8s-scope"
	}
	if a == "k8s-workload" || b == "k8s-workload" {
		return "k8s-workload"
	}
	if a != "" {
		return a
	}
	return b
}

func normalizeLiveTargetKind(kind string) string {
	switch strings.TrimSpace(kind) {
	case "container", "image", "tar", "oci-image", "k8s-workload", "k8s-scope", "docker-container", "docker-image", "docker-tar":
		return strings.TrimSpace(kind)
	default:
		return ""
	}
}

// isYarnBerry reports whether a yarn.lock file uses Yarn Berry (v2+) YAML
// format (marked by a top-level "__metadata:" key) rather than Yarn classic v1,
// opening nonblocking to avoid stalling on FIFOs.
func isYarnBerry(path string) bool {
	f, err := os.OpenFile(path, os.O_RDONLY|openNonBlockFlag, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	buf := make([]byte, 4096)
	n, _ := f.Read(buf)
	head := string(buf[:n])
	return strings.HasPrefix(head, "__metadata:") || strings.Contains(head, "\n__metadata:")
}
