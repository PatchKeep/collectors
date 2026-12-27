package collect

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// LockfileComponent is one extracted dependency row in PatchKeep's canonical
// projection JSON shape.
type LockfileComponent struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
}

// LockfileInventory is the offline extraction result for a lockfile or
// GitHub Actions workflow directory.
type LockfileInventory struct {
	Components   []LockfileComponent `json:"components"`
	OmittedCount int                 `json:"omitted_count"`
}

// MarshalProjectionJSON encodes inv as canonical projection JSON that Project()
// accepts directly (always emitting "components": [] rather than null).
func (inv LockfileInventory) MarshalProjectionJSON() ([]byte, error) {
	out := inv
	if out.Components == nil {
		out.Components = []LockfileComponent{}
	}
	raw, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// isNativeLockfileStack reports whether stack is handled directly offline by
// the pure-Go lockfile and workflow parsers in this file.
func isNativeLockfileStack(stack string) bool {
	switch strings.ToLower(strings.TrimSpace(stack)) {
	case "cargo", "composer", "nuget", "gem", "gradle", "hex", "pub", "githubactions":
		return true
	}
	return false
}

// targetsNeedShellHelper reports whether any target requires the embedded
// shell inventory helper (as opposed to pure-Go native scanners).
func targetsNeedShellHelper(targets []discoveredTarget) bool {
	for _, t := range targets {
		switch t.Stack {
		case "docker-container", "docker-image", "docker-tar", "oci-image", "k8s-workload", "k8s-scope", "go-binary", "sbom":
			continue
		default:
			if isNativeLockfileStack(t.Stack) || isNativeMachineStack(t.Stack) || isNativeRepoStack(t.Stack) {
				continue
			}
			return true
		}
	}
	return false
}

// lockfileScanError carries a privacy-safe category for --scheduled logs
// while preserving actionable details for interactive runs.
type lockfileScanError struct {
	category string
	detail   error
}

func (e *lockfileScanError) Error() string { return "collect: " + e.detail.Error() }
func (e *lockfileScanError) Unwrap() error { return e.detail }

// readBoundedFile reads a regular file up to MaxInput bytes without blocking on
// FIFOs or non-regular special files.
func readBoundedFile(path string) ([]byte, error) {
	return readBoundedFileLimit(path, MaxInput)
}

// scanLockfileTarget parses one native lockfile or GitHub Actions workflow
// directory offline (zero external commands, pure Go stdlib).
// targetPath may be either the containing directory or the exact lockfile path.
func scanLockfileTarget(stack, targetPath string) (LockfileInventory, error) {
	st := strings.ToLower(strings.TrimSpace(stack))
	if st == "githubactions" {
		return scanGitHubActionsTarget(targetPath)
	}
	info, err := os.Stat(targetPath)
	if err != nil {
		return LockfileInventory{}, &lockfileScanError{
			category: "lockfile target unreadable; nothing sent",
			detail:   errors.New("lockfile target could not be read"),
		}
	}

	var data []byte
	var rerr error
	if info.IsDir() {
		var name string
		switch st {
		case "cargo":
			name = "Cargo.lock"
		case "composer":
			name = "composer.lock"
		case "nuget":
			name = "packages.lock.json"
		case "gem":
			name = "Gemfile.lock"
		case "gradle":
			name = "gradle.lockfile"
		case "hex":
			name = "mix.lock"
		case "pub":
			name = "pubspec.lock"
		default:
			return LockfileInventory{}, errUsage
		}
		data, rerr = readBoundedRelWithinRoot(targetPath, name, MaxInput)
	} else {
		data, rerr = readBoundedFile(targetPath)
	}
	if rerr != nil {
		if errors.Is(rerr, ErrTooLarge) {
			return LockfileInventory{}, ErrTooLarge
		}
		if errors.Is(rerr, errRepoEscape) {
			return LockfileInventory{}, &lockfileScanError{
				category: "lockfile escapes repository; nothing sent",
				detail:   fmt.Errorf("%s lockfile symlink escapes repository", st),
			}
		}
		return LockfileInventory{}, &lockfileScanError{
			category: "lockfile unreadable; nothing sent",
			detail:   fmt.Errorf("%s lockfile could not be read", st),
		}
	}

	switch st {
	case "cargo":
		return ParseCargoLock(data)
	case "composer":
		return ParseComposerLock(data)
	case "nuget":
		return ParsePackagesLockJSON(data)
	case "gem":
		return ParseGemfileLock(data)
	case "gradle":
		return ParseGradleLockfile(data)
	case "hex":
		return ParseMixLock(data)
	case "pub":
		return ParsePubspecLock(data)
	default:
		return LockfileInventory{}, errUsage
	}
}

// refreshLockfileInventoryLocked acquires the source spool lock, verifies
// source-ID ownership, parses the native lockfile target offline, and writes
// the resulting projection JSON atomically to cfg.Input.
func refreshLockfileInventoryLocked(stack, targetPath, cfgPath string, cfg Config) error {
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
	return refreshLockfileInventory(stack, targetPath, cfgPath, cfg)
}

func refreshLockfileInventory(stack, targetPath, cfgPath string, cfg Config) error {
	if cfg.Format != "" && cfg.Format != "projection" {
		return &lockfileScanError{
			category: "source config format does not support lockfile scanning; nothing sent",
			detail:   fmt.Errorf("lockfile scan requires a projection source config (format %q cannot be overwritten)", cfg.Format),
		}
	}
	if !pathWithinDir(cfg.Input, filepath.Dir(cfgPath)) {
		return &lockfileScanError{
			category: "source input path is outside the source folder; nothing sent",
			detail:   errors.New("lockfile scan refuses to overwrite an input path outside the source folder"),
		}
	}
	inv, err := scanLockfileTarget(stack, targetPath)
	if err != nil {
		return err
	}
	raw, err := inv.MarshalProjectionJSON()
	if err != nil {
		return &lockfileScanError{
			category: "could not encode lockfile inventory; nothing sent",
			detail:   errors.New("could not encode lockfile inventory"),
		}
	}
	if err := writeAtomicFile(cfg.Input, raw, 0o600); err != nil {
		return &lockfileScanError{
			category: "could not write lockfile inventory; nothing sent",
			detail:   errors.New("could not write lockfile inventory"),
		}
	}
	return nil
}

func sortAndDedupComponents(in []LockfileComponent) []LockfileComponent {
	if len(in) == 0 {
		return []LockfileComponent{}
	}
	seen := make(map[LockfileComponent]bool, len(in))
	out := make([]LockfileComponent, 0, len(in))
	for _, c := range in {
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Ecosystem != out[j].Ecosystem {
			return out[i].Ecosystem < out[j].Ecosystem
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	return out
}

// ---------------------------------------------------------------------------
// 1. Cargo.lock (cargo)
// ---------------------------------------------------------------------------

// ParseCargoLock parses a Rust Cargo.lock file offline.
// It keeps [[package]] entries whose source is crates.io
// ("registry+https://github.com/rust-lang/crates.io-index" or
// "sparse+https://index.crates.io/"), omits and counts path/git/private-registry
// entries, and normalizes crate names to lowercase.
func ParseCargoLock(data []byte) (LockfileInventory, error) {
	var comps []LockfileComponent
	omitted := 0

	var inPkg bool
	var curName, curVer, curSrc string

	flush := func() {
		if !inPkg {
			return
		}
		if curName != "" && curVer != "" && isCratesIOSource(curSrc) {
			comps = append(comps, LockfileComponent{
				Ecosystem: "cargo",
				Name:      strings.ToLower(curName),
				Version:   curVer,
			})
		} else {
			omitted++
		}
		curName, curVer, curSrc = "", "", ""
	}

	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(stripTOMLComment(sc.Text()))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			flush()
			if line == "[[package]]" {
				inPkg = true
			} else {
				inPkg = false
			}
			continue
		}
		if !inPkg {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		val, ok := parseTOMLString(strings.TrimSpace(v))
		if !ok {
			continue
		}
		switch key {
		case "name":
			curName = val
		case "version":
			curVer = val
		case "source":
			curSrc = val
		}
	}
	if err := sc.Err(); err != nil {
		return LockfileInventory{}, err
	}
	flush()

	return LockfileInventory{
		Components:   sortAndDedupComponents(comps),
		OmittedCount: omitted,
	}, nil
}

func isCratesIOSource(src string) bool {
	return src == "registry+https://github.com/rust-lang/crates.io-index" ||
		src == "sparse+https://index.crates.io/" ||
		src == "sparse+https://index.crates.io"
}

func stripTOMLComment(line string) string {
	inDouble := false
	inSingle := false
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if inDouble {
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		switch c {
		case '"':
			inDouble = true
		case '\'':
			inSingle = true
		case '#':
			return line[:i]
		}
	}
	return line
}

func parseTOMLString(raw string) (string, bool) {
	if len(raw) < 2 {
		return "", false
	}
	if raw[0] == '"' && raw[len(raw)-1] == '"' {
		var out strings.Builder
		escaped := false
		for i := 1; i < len(raw)-1; i++ {
			c := raw[i]
			if escaped {
				switch c {
				case '"', '\\':
					out.WriteByte(c)
				case 'n':
					out.WriteByte('\n')
				case 't':
					out.WriteByte('\t')
				case 'r':
					out.WriteByte('\r')
				default:
					out.WriteByte('\\')
					out.WriteByte(c)
				}
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			out.WriteByte(c)
		}
		if escaped {
			return "", false
		}
		return out.String(), true
	}
	if raw[0] == '\'' && raw[len(raw)-1] == '\'' {
		return raw[1 : len(raw)-1], true
	}
	return "", false
}

// ---------------------------------------------------------------------------
// 2. composer.lock (composer)
// ---------------------------------------------------------------------------

// ParseComposerLock parses a PHP composer.lock JSON file offline.
// It keeps production packages from "packages", omits and counts "packages-dev",
// path repositories (dist/source type "path" or local path URLs), and branch
// versions ("dev-*", "*.x-dev"), and normalizes vendor/name to lowercase.
func ParseComposerLock(data []byte) (LockfileInventory, error) {
	type composerRef struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	}
	type composerPkg struct {
		Name    string       `json:"name"`
		Version string       `json:"version"`
		Source  *composerRef `json:"source"`
		Dist    *composerRef `json:"dist"`
	}
	var doc struct {
		Packages    []composerPkg     `json:"packages"`
		PackagesDev []json.RawMessage `json:"packages-dev"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return LockfileInventory{}, &lockfileScanError{
			category: "composer.lock is malformed; nothing sent",
			detail:   errors.New("composer.lock is not valid JSON"),
		}
	}

	var comps []LockfileComponent
	omitted := len(doc.PackagesDev)

	for _, pkg := range doc.Packages {
		name := strings.ToLower(strings.TrimSpace(pkg.Name))
		ver := strings.TrimSpace(pkg.Version)
		if name == "" || ver == "" {
			omitted++
			continue
		}
		if (pkg.Dist != nil && isComposerPathRepo(pkg.Dist.Type, pkg.Dist.URL)) ||
			(pkg.Source != nil && isComposerPathRepo(pkg.Source.Type, pkg.Source.URL)) {
			omitted++
			continue
		}
		if isComposerBranchVersion(ver) {
			omitted++
			continue
		}
		comps = append(comps, LockfileComponent{
			Ecosystem: "composer",
			Name:      name,
			Version:   ver,
		})
	}

	return LockfileInventory{
		Components:   sortAndDedupComponents(comps),
		OmittedCount: omitted,
	}, nil
}

func isComposerPathRepo(typ, rawURL string) bool {
	if strings.EqualFold(strings.TrimSpace(typ), "path") {
		return true
	}
	u := strings.TrimSpace(rawURL)
	if u == "" {
		return false
	}
	low := strings.ToLower(u)
	return strings.HasPrefix(low, "file://") ||
		strings.HasPrefix(u, "./") ||
		strings.HasPrefix(u, "../") ||
		strings.HasPrefix(u, "/") ||
		strings.HasPrefix(u, `\`)
}

func isComposerBranchVersion(v string) bool {
	low := strings.ToLower(strings.TrimSpace(v))
	return strings.HasPrefix(low, "dev-") || strings.HasSuffix(low, ".x-dev")
}

// ---------------------------------------------------------------------------
// 3. packages.lock.json (nuget)
// ---------------------------------------------------------------------------

// ParsePackagesLockJSON parses a .NET packages.lock.json file offline.
// It walks dependencies across all target frameworks, keeps Direct, Transitive,
// and CentralTransitive entries with non-empty resolved versions, omits and
// counts Project (and unresolved) entries, deduplicates (name, version), and
// normalizes package IDs to lowercase.
func ParsePackagesLockJSON(data []byte) (LockfileInventory, error) {
	type nugetDep struct {
		Type     string `json:"type"`
		Resolved string `json:"resolved"`
	}
	var doc struct {
		Dependencies map[string]map[string]nugetDep `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return LockfileInventory{}, &lockfileScanError{
			category: "packages.lock.json is malformed; nothing sent",
			detail:   errors.New("packages.lock.json is not valid JSON"),
		}
	}

	var comps []LockfileComponent
	omittedSeen := map[string]bool{}
	omitted := 0

	// Walk TFMs in sorted order for determinism.
	tfms := make([]string, 0, len(doc.Dependencies))
	for tfm := range doc.Dependencies {
		tfms = append(tfms, tfm)
	}
	sort.Strings(tfms)

	for _, tfm := range tfms {
		deps := doc.Dependencies[tfm]
		names := make([]string, 0, len(deps))
		for n := range deps {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, rawName := range names {
			d := deps[rawName]
			name := strings.ToLower(strings.TrimSpace(rawName))
			ver := strings.TrimSpace(d.Resolved)
			typ := strings.TrimSpace(d.Type)
			keepType := strings.EqualFold(typ, "Direct") ||
				strings.EqualFold(typ, "Transitive") ||
				strings.EqualFold(typ, "CentralTransitive")
			if !keepType || name == "" || ver == "" {
				key := strings.ToLower(typ) + "|" + name + "|" + ver
				if !omittedSeen[key] {
					omittedSeen[key] = true
					omitted++
				}
				continue
			}
			comps = append(comps, LockfileComponent{
				Ecosystem: "nuget",
				Name:      name,
				Version:   ver,
			})
		}
	}

	return LockfileInventory{
		Components:   sortAndDedupComponents(comps),
		OmittedCount: omitted,
	}, nil
}

// ---------------------------------------------------------------------------
// 4. Gemfile.lock (gem)
// ---------------------------------------------------------------------------

// ParseGemfileLock parses a Ruby Bundler Gemfile.lock file offline.
// It keeps exact specs under GEM sections whose remote is rubygems.org,
// strips platform suffixes ("1.16.0-x86_64-linux" -> "1.16.0"), and omits
// and counts PATH, GIT, and non-rubygems GEM specs.
func ParseGemfileLock(data []byte) (LockfileInventory, error) {
	var comps []LockfileComponent
	omitted := 0

	section := "" // "GEM", "GIT", "PATH", or other
	inSpecs := false
	isPublicGemRemote := false

	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		raw := strings.TrimRight(sc.Text(), "\r")
		if strings.TrimSpace(raw) == "" {
			section = ""
			inSpecs = false
			isPublicGemRemote = false
			continue
		}
		indent := countLeadingSpaces(raw)
		trimmed := strings.TrimSpace(raw)

		if indent == 0 {
			section = trimmed
			inSpecs = false
			isPublicGemRemote = false
			continue
		}

		if section != "GEM" && section != "GIT" && section != "PATH" {
			continue
		}

		if indent == 2 {
			if rest, ok := strings.CutPrefix(trimmed, "remote:"); ok {
				if section == "GEM" {
					isPublicGemRemote = isRubyGemsRemote(strings.TrimSpace(rest))
				}
				continue
			}
			if trimmed == "specs:" {
				inSpecs = true
				continue
			}
			inSpecs = false
			continue
		}

		// Resolved gem specs sit at indent 4; nested dependency constraints sit at indent 6+.
		if inSpecs && indent == 4 {
			name, ver, ok := parseGemfileSpecLine(trimmed)
			if !ok {
				continue
			}
			if section == "GEM" && isPublicGemRemote {
				// Strip Gemfile.lock platform suffix (e.g. "1.16.0-x86_64-linux" -> "1.16.0").
				cleanVer, _, _ := strings.Cut(ver, "-")
				if cleanVer == "" {
					omitted++
					continue
				}
				comps = append(comps, LockfileComponent{
					Ecosystem: "gem",
					Name:      name,
					Version:   cleanVer,
				})
			} else {
				omitted++
			}
		}
	}
	if err := sc.Err(); err != nil {
		return LockfileInventory{}, err
	}

	return LockfileInventory{
		Components:   sortAndDedupComponents(comps),
		OmittedCount: omitted,
	}, nil
}

func countLeadingSpaces(s string) int {
	n := 0
	for n < len(s) && s[n] == ' ' {
		n++
	}
	return n
}

func isRubyGemsRemote(remote string) bool {
	r := strings.ToLower(strings.TrimRight(strings.TrimSpace(remote), "/"))
	return r == "https://rubygems.org" || r == "http://rubygems.org"
}

func parseGemfileSpecLine(line string) (name, version string, ok bool) {
	open := strings.IndexByte(line, '(')
	close := strings.LastIndexByte(line, ')')
	if open <= 0 || close <= open+1 || close != len(line)-1 {
		return "", "", false
	}
	name = strings.TrimSpace(line[:open])
	version = strings.TrimSpace(line[open+1 : close])
	if name == "" || version == "" || strings.ContainsAny(version, " ,><=~!") {
		return "", "", false
	}
	return name, version, true
}

// ---------------------------------------------------------------------------
// 5. gradle.lockfile (maven)
// ---------------------------------------------------------------------------

// ParseGradleLockfile parses Gradle's lockfile grammar:
//
//	group:artifact:version=configuration-list
//
// Comment lines ("#...") and "empty=..." lines are ignored. "-SNAPSHOT"
// versions are omitted and counted.
func ParseGradleLockfile(data []byte) (LockfileInventory, error) {
	var comps []LockfileComponent
	omitted := 0

	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "empty=") {
			continue
		}
		coord, _, hasEq := strings.Cut(line, "=")
		if !hasEq {
			continue
		}
		coord = strings.TrimSpace(coord)
		parts := strings.Split(coord, ":")
		if len(parts) != 3 {
			omitted++
			continue
		}
		group := strings.TrimSpace(parts[0])
		artifact := strings.TrimSpace(parts[1])
		version := strings.TrimSpace(parts[2])
		if group == "" || artifact == "" || version == "" {
			omitted++
			continue
		}
		if strings.HasSuffix(strings.ToUpper(version), "-SNAPSHOT") || strings.EqualFold(version, "SNAPSHOT") {
			omitted++
			continue
		}
		comps = append(comps, LockfileComponent{
			Ecosystem: "maven",
			Name:      group + ":" + artifact,
			Version:   version,
		})
	}
	if err := sc.Err(); err != nil {
		return LockfileInventory{}, err
	}

	return LockfileInventory{
		Components:   sortAndDedupComponents(comps),
		OmittedCount: omitted,
	}, nil
}

// ---------------------------------------------------------------------------
// 6. .github/workflows/*.yml / *.yaml (githubactions)
// ---------------------------------------------------------------------------

// scanGitHubActionsTarget enforces repository-root containment for both
// repository-root targets and legacy saved `<repo>/.github/workflows` (or
// `<repo>/.github/workflows/<file>.yml`) targets before following any symlink
// beneath `<repo>`.
func scanGitHubActionsTarget(targetPath string) (LockfileInventory, error) {
	clean := filepath.Clean(targetPath)
	if filepath.Base(clean) == "workflows" && filepath.Base(filepath.Dir(clean)) == ".github" {
		repoRoot := filepath.Dir(filepath.Dir(clean))
		return parseGitHubActionsWithinRoot(repoRoot, filepath.Join(".github", "workflows"))
	}
	if filepath.Base(filepath.Dir(clean)) == "workflows" && filepath.Base(filepath.Dir(filepath.Dir(clean))) == ".github" {
		repoRoot := filepath.Dir(filepath.Dir(filepath.Dir(clean)))
		relFile := filepath.Join(".github", "workflows", filepath.Base(clean))
		return parseGitHubActionsFileWithinRoot(repoRoot, relFile)
	}
	info, err := os.Stat(clean)
	if err != nil {
		return LockfileInventory{}, &lockfileScanError{
			category: "lockfile target unreadable; nothing sent",
			detail:   errors.New("lockfile target could not be read"),
		}
	}
	if info.IsDir() {
		return scanGitHubActionsRepoDir(clean)
	}
	data, rerr := readBoundedFile(clean)
	if rerr != nil {
		if errors.Is(rerr, ErrTooLarge) {
			return LockfileInventory{}, ErrTooLarge
		}
		return LockfileInventory{}, &lockfileScanError{
			category: "workflow file unreadable; nothing sent",
			detail:   errors.New("workflow file could not be read"),
		}
	}
	return ParseGitHubActionsWorkflow(data)
}

func parseGitHubActionsFileWithinRoot(rootDir, relFile string) (LockfileInventory, error) {
	data, rerr := readBoundedRelWithinRoot(rootDir, relFile, MaxInput)
	if rerr != nil {
		if errors.Is(rerr, ErrTooLarge) {
			return LockfileInventory{}, ErrTooLarge
		}
		if errors.Is(rerr, errRepoEscape) {
			return LockfileInventory{}, &lockfileScanError{
				category: "workflow file escapes repository; nothing sent",
				detail:   errors.New("workflow file symlink escapes repository"),
			}
		}
		return LockfileInventory{}, &lockfileScanError{
			category: "workflow file unreadable; nothing sent",
			detail:   errors.New("workflow file could not be read"),
		}
	}
	return ParseGitHubActionsWorkflow(data)
}

// ParseGitHubActionsDir scans all *.yml and *.yaml files directly inside dir
// (e.g. ".github/workflows"), deduplicating (name, ref) across files.
// scanGitHubActionsRepoDir anchors containment at targetPath (the selected
// repository root or standalone workflow directory) so symlinked `.github` or
// `.github/workflows` directories escaping the repository fail closed.
func scanGitHubActionsRepoDir(targetPath string) (LockfileInventory, error) {
	root, err := os.OpenRoot(targetPath)
	if err != nil {
		return LockfileInventory{}, &lockfileScanError{
			category: "workflows directory unreadable; nothing sent",
			detail:   errors.New("workflows directory could not be read"),
		}
	}
	defer root.Close()

	wfRel := filepath.Join(".github", "workflows")
	wfDir, werr := root.OpenFile(wfRel, os.O_RDONLY|openNonBlockFlag, 0)
	if werr == nil {
		wfInfo, serr := wfDir.Stat()
		if serr == nil && wfInfo.IsDir() {
			defer wfDir.Close()
			inv, _, err := readGitHubActionsFromOpenRootDir(root, wfDir, wfRel)
			return inv, err
		}
		wfDir.Close()
		return LockfileInventory{}, &lockfileScanError{
			category: "workflows directory unreadable; nothing sent",
			detail:   errors.New("workflows directory could not be read"),
		}
	} else if isRootEscapeErr(werr) {
		return LockfileInventory{}, &lockfileScanError{
			category: "workflow file escapes repository; nothing sent",
			detail:   errors.New("workflow directory symlink escapes repository"),
		}
	} else if !errors.Is(werr, os.ErrNotExist) {
		return LockfileInventory{}, &lockfileScanError{
			category: "workflows directory unreadable; nothing sent",
			detail:   errors.New("workflows directory could not be read"),
		}
	}
	// No .github/workflows subdirectory present; read YAML files directly under
	// a standalone workflow directory, failing closed if none exist so a
	// removed .github/workflows directory cannot silently clear coverage.
	topDir, terr := root.OpenFile(".", os.O_RDONLY|openNonBlockFlag, 0)
	if terr != nil {
		return LockfileInventory{}, &lockfileScanError{
			category: "workflows directory unreadable; nothing sent",
			detail:   errors.New("workflows directory could not be read"),
		}
	}
	defer topDir.Close()
	inv, count, err := readGitHubActionsFromOpenRootDir(root, topDir, "")
	if err != nil {
		return LockfileInventory{}, err
	}
	if count == 0 {
		return LockfileInventory{}, &lockfileScanError{
			category: "workflows directory unreadable; nothing sent",
			detail:   errors.New("workflows directory could not be read"),
		}
	}
	return inv, nil
}

func parseGitHubActionsWithinRoot(rootDir, relSubDir string) (LockfileInventory, error) {
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return LockfileInventory{}, &lockfileScanError{
			category: "workflows directory unreadable; nothing sent",
			detail:   errors.New("workflows directory could not be read"),
		}
	}
	defer root.Close()
	openTarget := relSubDir
	if openTarget == "" {
		openTarget = "."
	}
	d, derr := root.OpenFile(openTarget, os.O_RDONLY|openNonBlockFlag, 0)
	if derr != nil {
		if isRootEscapeErr(derr) {
			return LockfileInventory{}, &lockfileScanError{
				category: "workflow file escapes repository; nothing sent",
				detail:   errors.New("workflow directory symlink escapes repository"),
			}
		}
		return LockfileInventory{}, &lockfileScanError{
			category: "workflows directory unreadable; nothing sent",
			detail:   errors.New("workflows directory could not be read"),
		}
	}
	defer d.Close()
	if di, serr := d.Stat(); serr != nil || !di.IsDir() {
		return LockfileInventory{}, &lockfileScanError{
			category: "workflows directory unreadable; nothing sent",
			detail:   errors.New("workflows directory could not be read"),
		}
	}
	inv, _, err := readGitHubActionsFromOpenRootDir(root, d, relSubDir)
	return inv, err
}

func readGitHubActionsFromOpenRootDir(root *os.Root, dirFile *os.File, relSubDir string) (LockfileInventory, int, error) {
	entries, err := dirFile.ReadDir(-1)
	if err != nil {
		return LockfileInventory{}, 0, &lockfileScanError{
			category: "workflows directory unreadable; nothing sent",
			detail:   errors.New("workflows directory could not be read"),
		}
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		low := strings.ToLower(e.Name())
		if strings.HasSuffix(low, ".yml") || strings.HasSuffix(low, ".yaml") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)

	var all []LockfileComponent
	omitted := 0
	for _, name := range names {
		relPath := name
		if relSubDir != "" {
			relPath = filepath.Join(relSubDir, name)
		}
		f, ferr := root.OpenFile(relPath, os.O_RDONLY|openNonBlockFlag, 0)
		if ferr != nil {
			if isRootEscapeErr(ferr) {
				return LockfileInventory{}, 0, &lockfileScanError{
					category: "workflow file escapes repository; nothing sent",
					detail:   errors.New("workflow file symlink escapes repository"),
				}
			}
			return LockfileInventory{}, 0, &lockfileScanError{
				category: "workflow file unreadable; nothing sent",
				detail:   errors.New("workflow file could not be read"),
			}
		}
		data, rerr := readBoundedOpenFile(f, MaxInput)
		f.Close()
		if rerr != nil {
			if errors.Is(rerr, ErrTooLarge) {
				return LockfileInventory{}, 0, ErrTooLarge
			}
			return LockfileInventory{}, 0, &lockfileScanError{
				category: "workflow file unreadable; nothing sent",
				detail:   errors.New("workflow file could not be read"),
			}
		}
		part, perr := ParseGitHubActionsWorkflow(data)
		if perr != nil {
			return LockfileInventory{}, 0, perr
		}
		all = append(all, part.Components...)
		omitted += part.OmittedCount
	}

	return LockfileInventory{
		Components:   sortAndDedupComponents(all),
		OmittedCount: omitted,
	}, len(names), nil
}

func ParseGitHubActionsDir(dir string) (LockfileInventory, error) {
	return parseGitHubActionsWithinRoot(dir, "")
}

// ParseGitHubActionsWorkflow extracts "uses:" action and reusable workflow
// references from one GitHub Actions workflow YAML file offline.
// Local ("./...") and Docker ("docker://...") refs are omitted and counted;
// syntactically valid "owner/repo[/subpath]@ref" refs are canonicalized to
// lowercase "owner/repo" so subpath actions (e.g. github/codeql-action/analyze)
// match repository-level OSV advisories. Scanner errors
// (such as lines exceeding the 4 MiB token limit) fail closed instead of
// returning a truncated inventory.
func ParseGitHubActionsWorkflow(data []byte) (LockfileInventory, error) {
	var comps []LockfileComponent
	omitted := 0

	inBlockScalar := false
	blockIndent := 0

	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		raw := strings.TrimRight(sc.Text(), "\r")
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := countLeadingSpaces(raw)
		if inBlockScalar {
			if indent > blockIndent {
				continue
			}
			inBlockScalar = false
		}

		// Detect YAML block scalars (e.g. "run: |", "run: |-") so embedded
		// scripts containing "uses:" text are never misread as workflow refs.
		noComment := strings.TrimSpace(stripYAMLComment(trimmed))
		if isYAMLBlockScalarHeader(noComment) {
			inBlockScalar = true
			blockIndent = indent
			continue
		}

		// Strip optional YAML sequence item prefix ("- uses: ...").
		rest := noComment
		if strings.HasPrefix(rest, "-") {
			afterDash := rest[1:]
			if afterDash == "" || afterDash[0] == ' ' || afterDash[0] == '\t' {
				rest = strings.TrimSpace(afterDash)
			}
		}
		val, ok := strings.CutPrefix(rest, "uses:")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		val = unquoteYAMLScalar(val)
		if val == "" {
			continue
		}

		lowVal := strings.ToLower(val)
		if strings.HasPrefix(val, "./") || strings.HasPrefix(val, "../") || strings.HasPrefix(lowVal, "docker://") {
			omitted++
			continue
		}
		if strings.Contains(val, "${{") {
			omitted++
			continue
		}
		action, ref, hasAt := strings.Cut(val, "@")
		if !hasAt {
			omitted++
			continue
		}
		action = strings.ToLower(strings.TrimSpace(action))
		ref = strings.TrimSpace(ref)
		if ref == "" || !validGitHubActionName(action) {
			omitted++
			continue
		}
		// Preserve the full lowercased action path (including any subpath) so
		// Project can evaluate subpath-specific private_patterns and consent
		// rules before canonicalizing eligible rows to owner/repo.
		comps = append(comps, LockfileComponent{
			Ecosystem: "githubactions",
			Name:      action,
			Version:   ref,
		})
	}
	if err := sc.Err(); err != nil {
		return LockfileInventory{}, &lockfileScanError{
			category: "workflow file unreadable; nothing sent",
			detail:   fmt.Errorf("workflow scan error: %w", err),
		}
	}

	return LockfileInventory{
		Components:   sortAndDedupComponents(comps),
		OmittedCount: omitted,
	}, nil
}

func isYAMLBlockScalarHeader(line string) bool {
	_, after, ok := strings.Cut(line, ":")
	if !ok {
		return false
	}
	v := strings.TrimSpace(after)
	switch v {
	case "|", "|-", "|+", ">", ">-", ">+":
		return true
	}
	return false
}

func stripYAMLComment(line string) string {
	inDouble := false
	inSingle := false
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if inDouble {
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		switch c {
		case '"':
			inDouble = true
		case '\'':
			inSingle = true
		case '#':
			if i == 0 || line[i-1] == ' ' || line[i-1] == '\t' {
				return line[:i]
			}
		}
	}
	return line
}

func unquoteYAMLScalar(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return strings.TrimSpace(s[1 : len(s)-1])
		}
	}
	return s
}

func validGitHubActionName(name string) bool {
	if len(name) == 0 || len(name) > 255 {
		return false
	}
	// First character must satisfy Inbound's namePattern (alphanumeric owner).
	c0 := name[0]
	if !((c0 >= 'a' && c0 <= 'z') || (c0 >= '0' && c0 <= '9')) {
		return false
	}
	parts := strings.Split(name, "/")
	if len(parts) < 2 {
		return false
	}
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return false
		}
		for j := 0; j < len(p); j++ {
			c := p[j]
			ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-'
			if !ok {
				return false
			}
		}
	}
	return true
}

// ParseMixLock extracts public Hex.pm packages from an Elixir mix.lock file
// offline. Non-hex dependencies (:git, :path)
// and private Hex organization/custom repos (repo != "hexpm") are omitted and
// counted in OmittedCount.
func ParseMixLock(data []byte) (LockfileInventory, error) {
	if len(data) > MaxInput {
		return LockfileInventory{}, ErrTooLarge
	}
	// Strip full-line and trailing Elixir comments outside strings, then locate
	// the outer %{ ... } map body.
	clean := stripElixirComments(string(data))
	start := strings.Index(clean, "%{")
	end := strings.LastIndex(clean, "}")
	if start < 0 || end <= start+1 {
		return LockfileInventory{}, &lockfileScanError{
			category: "invalid mix.lock; nothing sent",
			detail:   errors.New("mix.lock is not a valid Elixir map"),
		}
	}
	body := clean[start+2 : end]
	entries := splitElixirTopLevel(body, ',')
	var out []LockfileComponent
	omitted := 0
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		// Entry form: "app_name": {:hex, ...} or "app_name" => {:hex, ...}
		tupleStart := strings.IndexByte(entry, '{')
		tupleEnd := strings.LastIndexByte(entry, '}')
		if tupleStart < 0 || tupleEnd <= tupleStart {
			omitted++
			continue
		}
		elems := splitElixirTopLevel(entry[tupleStart+1:tupleEnd], ',')
		if len(elems) < 3 {
			omitted++
			continue
		}
		kind := strings.TrimSpace(elems[0])
		if kind != ":hex" {
			omitted++
			continue
		}
		name, ok := parseElixirAtom(elems[1])
		if !ok || name == "" || strings.Contains(name, "/") {
			omitted++
			continue
		}
		ver, ok := parseElixirString(elems[2])
		if !ok || ver == "" {
			omitted++
			continue
		}
		// Standard Mix >= 1.6 tuple:
		// {:hex, :pkg, "ver", "inner_hash", [:mix], [deps], "repo"[, "outer_hash"]}
		// Private Hex orgs use "hexpm:<org>" or a custom repo name.
		if len(elems) >= 7 {
			repo, rok := parseElixirString(elems[6])
			if !rok || !strings.EqualFold(repo, "hexpm") {
				omitted++
				continue
			}
		}
		out = append(out, LockfileComponent{
			Ecosystem: "hex",
			Name:      name,
			Version:   ver,
		})
	}
	return LockfileInventory{
		Components:   sortAndDedupComponents(out),
		OmittedCount: omitted,
	}, nil
}

func stripElixirComments(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inStr := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inStr {
			b.WriteByte(c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			b.WriteByte(c)
			continue
		}
		if c == '#' {
			for i < len(s) && s[i] != '\n' {
				i++
			}
			if i < len(s) {
				b.WriteByte('\n')
			}
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func splitElixirTopLevel(s string, sep byte) []string {
	var parts []string
	depth := 0
	inStr := false
	escaped := false
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inStr {
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '{', '[', '(':
			depth++
		case '}', ']', ')':
			if depth > 0 {
				depth--
			}
		default:
			if c == sep && depth == 0 {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	parts = append(parts, s[start:])
	return parts
}

func parseElixirString(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return "", false
	}
	return strings.TrimSpace(s[1 : len(s)-1]), true
}

func parseElixirAtom(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(s, ":") || len(s) < 2 {
		return "", false
	}
	s = s[1:]
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return strings.TrimSpace(s[1 : len(s)-1]), true
	}
	return strings.TrimSpace(s), true
}

// ParsePubspecLock extracts public pub.dev packages from a Dart/Flutter
// pubspec.lock file offline. Non-hosted
// dependencies (sdk, path, git) and packages hosted on private registries
// outside pub.dev / pub.dartlang.org are omitted and counted in OmittedCount.
func ParsePubspecLock(data []byte) (LockfileInventory, error) {
	if len(data) > MaxInput {
		return LockfileInventory{}, ErrTooLarge
	}
	type pubPkg struct {
		key      string
		descName string
		source   string
		url      string
		version  string
	}
	var out []LockfileComponent
	omitted := 0
	foundPackages := false
	inPackages := false
	inDesc := false
	pkgIndent := -1
	fieldIndent := -1
	var cur *pubPkg

	flush := func() {
		if cur == nil {
			return
		}
		defer func() { cur = nil }()
		if !strings.EqualFold(cur.source, "hosted") {
			omitted++
			return
		}
		if cur.url == "" || !publicDownload("pub", cur.url) {
			omitted++
			return
		}
		name := cur.descName
		if name == "" {
			name = cur.key
		}
		if name == "" || cur.version == "" {
			omitted++
			return
		}
		out = append(out, LockfileComponent{
			Ecosystem: "pub",
			Name:      name,
			Version:   cur.version,
		})
	}

	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		clean := stripYAMLComment(line)
		trimmed := strings.TrimSpace(clean)
		if trimmed == "" {
			continue
		}
		indent := len(clean) - len(strings.TrimLeft(clean, " "))
		if indent == 0 {
			flush()
			inDesc = false
			if trimmed == "packages:" {
				foundPackages = true
				inPackages = true
				pkgIndent = -1
				fieldIndent = -1
			} else {
				inPackages = false
			}
			continue
		}
		if !inPackages {
			continue
		}
		if pkgIndent < 0 {
			pkgIndent = indent
		}
		if indent == pkgIndent {
			flush()
			inDesc = false
			fieldIndent = -1
			if k, rest, ok := strings.Cut(trimmed, ":"); ok && strings.TrimSpace(rest) == "" {
				cur = &pubPkg{key: unquoteYAMLScalar(k)}
			}
			continue
		}
		if cur == nil || indent < pkgIndent {
			continue
		}
		if fieldIndent < 0 {
			fieldIndent = indent
		}
		if indent == fieldIndent {
			inDesc = false
			k, v, ok := strings.Cut(trimmed, ":")
			if !ok {
				continue
			}
			k = strings.TrimSpace(k)
			v = unquoteYAMLScalar(v)
			switch k {
			case "source":
				cur.source = v
			case "version":
				cur.version = v
			case "description":
				if v == "" {
					inDesc = true
				}
			}
			continue
		}
		if inDesc && indent > fieldIndent {
			k, v, ok := strings.Cut(trimmed, ":")
			if !ok {
				continue
			}
			k = strings.TrimSpace(k)
			v = unquoteYAMLScalar(v)
			switch k {
			case "name":
				cur.descName = v
			case "url":
				cur.url = v
			}
		}
	}
	if err := sc.Err(); err != nil {
		return LockfileInventory{}, &lockfileScanError{
			category: "invalid pubspec.lock; nothing sent",
			detail:   errors.New("pubspec.lock could not be parsed"),
		}
	}
	flush()
	if !foundPackages {
		return LockfileInventory{}, &lockfileScanError{
			category: "invalid pubspec.lock; nothing sent",
			detail:   errors.New("pubspec.lock has no packages section"),
		}
	}
	return LockfileInventory{
		Components:   sortAndDedupComponents(out),
		OmittedCount: omitted,
	}, nil
}
