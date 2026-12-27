package collect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var errRepoEscape = errors.New("path escapes repository")

// isNativeRepoStack reports whether stack has a pure-Go offline repository
// extractor in this file (used natively on Windows where /bin/sh is absent,
// and available for scheduled --stack/--repo refreshes).
func isNativeRepoStack(stack string) bool {
	switch strings.ToLower(strings.TrimSpace(stack)) {
	case "npm", "yarn", "python", "go-modules":
		return true
	}
	return false
}

// refreshNativeRepoInventory extracts a repository stack (npm, yarn, python,
// go-modules) offline in pure Go (zero external commands or /bin/sh) and writes
// canonical CycloneDX or projection JSON atomically to cfg.Input.
func refreshNativeRepoInventory(ctx context.Context, stack, targetPath, cfgPath string, cfg Config, scheduled bool) error {
	st := strings.ToLower(strings.TrimSpace(stack))
	if st == "go-modules" {
		if cfg.Format != "" && cfg.Format != "projection" {
			return &lockfileScanError{
				category: "source config format does not support Go module scanning; nothing sent",
				detail:   fmt.Errorf("go-modules scan cannot overwrite source config format %q", cfg.Format),
			}
		}
	} else {
		if cfg.Format != "" && cfg.Format != "cyclonedx" {
			return &lockfileScanError{
				category: "source config format does not support repository scanning; nothing sent",
				detail:   fmt.Errorf("repository scan cannot overwrite source config format %q", cfg.Format),
			}
		}
	}
	if !pathWithinDir(cfg.Input, filepath.Dir(cfgPath)) {
		return &lockfileScanError{
			category: "source input path is outside the source folder; nothing sent",
			detail:   errors.New("repository scan refuses to overwrite an input path outside the source folder"),
		}
	}
	if st == "go-modules" {
		if err := checkGoPrivatePatterns(ctx, targetPath, cfgPath, cfg, scheduled); err != nil {
			return err
		}
	}
	raw, err := scanNativeRepoTarget(st, targetPath)
	if err != nil {
		return err
	}
	if err := writeAtomicFile(cfg.Input, raw, 0o600); err != nil {
		return &lockfileScanError{
			category: "could not write repository inventory; nothing sent",
			detail:   errors.New("could not write repository inventory"),
		}
	}
	return nil
}

// refreshNativeRepoInventoryLocked acquires the source spool lock, verifies
// source-ID ownership, and refreshes cfg.Input via pure-Go repo extraction.
func refreshNativeRepoInventoryLocked(ctx context.Context, stack, targetPath, cfgPath string, cfg Config, scheduled bool) error {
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
	return refreshNativeRepoInventory(ctx, stack, targetPath, cfgPath, cfg, scheduled)
}

// checkGoPrivatePatterns enforces parity with scripts/patchkeep-inventory.sh
// any GOPRIVATE/GONOPROXY/GONOSUMDB pattern must also appear in
// cfg.Private so private Go modules on public hostnames are never uploaded.
func checkGoPrivatePatterns(ctx context.Context, targetPath, cfgPath string, cfg Config, scheduled bool) error {
	dir := targetPath
	if info, err := os.Stat(targetPath); err == nil && !info.IsDir() {
		dir = filepath.Dir(targetPath)
	}
	envPats := goPrivateEnvPatterns(ctx, dir)
	if len(envPats) == 0 {
		return nil
	}
	have := make(map[string]bool, len(cfg.Private))
	for _, p := range cfg.Private {
		if s := strings.ToLower(strings.TrimSpace(p)); s != "" {
			have[s] = true
		}
	}
	var missing []string
	for _, p := range envPats {
		if !have[strings.ToLower(strings.TrimSpace(p))] {
			missing = append(missing, p)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	if scheduled {
		msg := fmt.Sprintf("%d GOPRIVATE patterns are missing from private_patterns; run without --scheduled to see them", len(missing))
		return &lockfileScanError{
			category: msg,
			detail:   errors.New(msg),
		}
	}
	return &lockfileScanError{
		category: "GOPRIVATE patterns missing from source config; nothing sent",
		detail:   fmt.Errorf("go env names private modules that %s private_patterns lacks: %s — add them, then run again", cfgPath, strings.Join(missing, ", ")),
	}
}

func resolveRepoRoot(repoDir string) (string, error) {
	absRoot, err := filepath.Abs(repoDir)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return "", err
	}
	return resolved, nil
}

// readBoundedFileWithin enforces kernel-level os.OpenRoot containment inside
// absRoot with O_NONBLOCK FIFO refusal up to MaxInput bytes.
func readBoundedFileWithin(absRoot, path string) ([]byte, error) {
	return readBoundedFileWithinLimit(absRoot, path, MaxInput)
}

func scanNativeRepoTarget(stack, targetPath string) ([]byte, error) {
	st := strings.ToLower(strings.TrimSpace(stack))
	info, err := os.Stat(targetPath)
	if err != nil {
		return nil, &lockfileScanError{
			category: "repository target unreadable; nothing sent",
			detail:   errors.New("repository target could not be read"),
		}
	}
	repoDir := targetPath
	if !info.IsDir() {
		repoDir = filepath.Dir(targetPath)
	}
	switch st {
	case "npm":
		return extractNPMRepoOffline(repoDir)
	case "yarn":
		return extractYarnV1RepoOffline(repoDir)
	case "python":
		return extractPythonRepoOffline(repoDir)
	case "go-modules":
		return extractGoModulesRepoOffline(repoDir)
	default:
		return nil, errUsage
	}
}

type nativeCDXExtRef struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

type nativeCDXProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type nativeCDXComponent struct {
	Type               string            `json:"type"`
	Name               string            `json:"name,omitempty"`
	Version            string            `json:"version,omitempty"`
	PURL               string            `json:"purl,omitempty"`
	ExternalReferences []nativeCDXExtRef `json:"externalReferences,omitempty"`
}

type nativeCDXMetadata struct {
	Component  *nativeCDXComponent `json:"component,omitempty"`
	Properties []nativeCDXProperty `json:"properties,omitempty"`
}

type nativeCDXDocument struct {
	BOMFormat   string               `json:"bomFormat"`
	SpecVersion string               `json:"specVersion"`
	Version     int                  `json:"version"`
	Metadata    *nativeCDXMetadata   `json:"metadata,omitempty"`
	Components  []nativeCDXComponent `json:"components"`
}

func npmPURL(name, ver string) string {
	var p string
	if strings.HasPrefix(name, "@") && strings.Contains(name, "/") {
		scope, pkg, _ := strings.Cut(name, "/")
		p = strings.ReplaceAll(url.PathEscape(scope), "@", "%40") + "/" + url.PathEscape(pkg)
	} else {
		p = url.PathEscape(name)
	}
	if ver == "" {
		return "pkg:npm/" + p
	}
	return "pkg:npm/" + p + "@" + url.PathEscape(ver)
}

func pypiPURL(name, ver string) string {
	if ver == "" {
		return "pkg:pypi/" + url.PathEscape(name)
	}
	return "pkg:pypi/" + url.PathEscape(name) + "@" + url.PathEscape(ver)
}

func normPyPIName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	var b strings.Builder
	prevDash := false
	for _, r := range name {
		if r == '-' || r == '_' || r == '.' {
			if !prevDash {
				b.WriteByte('-')
				prevDash = true
			}
			continue
		}
		b.WriteRune(r)
		prevDash = false
	}
	return b.String()
}

// extractNPMRepoOffline parses npm-shrinkwrap.json or package-lock.json (v2/v3)
// offline into CycloneDX 1.5 JSON, matching scripts/patchkeep-inventory.sh's
// npm_lockfile_extract.
func extractNPMRepoOffline(repoDir string) ([]byte, error) {
	absRoot, err := resolveRepoRoot(repoDir)
	if err != nil {
		return nil, &lockfileScanError{
			category: "repository target unreadable; nothing sent",
			detail:   errors.New("repository target could not be read"),
		}
	}
	lockPath := filepath.Join(absRoot, "npm-shrinkwrap.json")
	if _, serr := os.Lstat(lockPath); serr != nil {
		lockPath = filepath.Join(absRoot, "package-lock.json")
	}
	data, err := readBoundedFileWithin(absRoot, lockPath)
	if err != nil {
		if errors.Is(err, ErrTooLarge) {
			return nil, ErrTooLarge
		}
		if errors.Is(err, errRepoEscape) {
			return nil, &lockfileScanError{
				category: "npm lockfile escapes repository; nothing sent",
				detail:   errors.New("npm lockfile symlink escapes repository"),
			}
		}
		return nil, &lockfileScanError{
			category: "npm lockfile unreadable; nothing sent",
			detail:   errors.New("no readable package-lock.json or npm-shrinkwrap.json found in repository"),
		}
	}
	var pkgJSON []byte
	pkgPath := filepath.Join(absRoot, "package.json")
	if _, lerr := os.Lstat(pkgPath); lerr == nil {
		rawPkg, perr := readBoundedFileWithin(absRoot, pkgPath)
		if perr != nil {
			if errors.Is(perr, ErrTooLarge) {
				return nil, ErrTooLarge
			}
			if errors.Is(perr, errRepoEscape) {
				return nil, &lockfileScanError{
					category: "package.json escapes repository; nothing sent",
					detail:   errors.New("package.json symlink escapes repository"),
				}
			}
		} else {
			pkgJSON = rawPkg
		}
	}
	return ParseNPMLockfileCDX(data, pkgJSON)
}

// ParseNPMLockfileCDX parses a package-lock.json (v2/v3) document into
// CycloneDX 1.5 JSON preserving root subject, devDependencies exclusion count,
// and resolved registry URLs for Project()  enforcement.
func ParseNPMLockfileCDX(lockData, pkgJSON []byte) ([]byte, error) {
	if len(lockData) > MaxInput {
		return nil, ErrTooLarge
	}
	type lockPkg struct {
		Name        string `json:"name"`
		Version     string `json:"version"`
		Resolved    string `json:"resolved"`
		Dev         bool   `json:"dev"`
		DevOptional bool   `json:"devOptional"`
		Extraneous  bool   `json:"extraneous"`
		Link        bool   `json:"link"`
	}
	var lock struct {
		LockfileVersion int                `json:"lockfileVersion"`
		Packages        map[string]lockPkg `json:"packages"`
	}
	if err := json.Unmarshal(lockData, &lock); err != nil {
		return nil, &lockfileScanError{
			category: "package-lock.json malformed; nothing sent",
			detail:   errors.New("could not parse package-lock.json"),
		}
	}
	if lock.LockfileVersion < 2 || lock.Packages == nil {
		return nil, &lockfileScanError{
			category: "package-lock.json version unsupported; nothing sent",
			detail:   fmt.Errorf("lockfile version %d predates npm 7 (lockfileVersion 2 or 3 required)", lock.LockfileVersion),
		}
	}

	nameFromKey := func(k string, info lockPkg) string {
		if n := strings.TrimSpace(info.Name); n != "" {
			return n
		}
		const marker = "node_modules/"
		if idx := strings.LastIndex(k, marker); idx >= 0 {
			return strings.TrimSpace(k[idx+len(marker):])
		}
		return ""
	}

	paths := make([]string, 0, len(lock.Packages))
	for k := range lock.Packages {
		paths = append(paths, k)
	}
	sort.Strings(paths)

	// Record every workspace / linked package name so hoisted copies under
	// node_modules/ can never leak as public even if they carry a resolved URL.
	links := map[string]bool{}
	for _, p := range paths {
		if p == "" {
			continue
		}
		info := lock.Packages[p]
		isNM := strings.HasPrefix(p, "node_modules/") || strings.Contains(p, "/node_modules/")
		if info.Link || !isNM {
			if n := nameFromKey(p, info); n != "" {
				links[n] = true
			}
		}
	}

	collect := func(includeDev bool) ([]nativeCDXComponent, int) {
		type seenKey struct{ name, ver, dist string }
		type nvKey struct{ name, ver string }
		comps := make([]nativeCDXComponent, 0)
		seen := map[seenKey]bool{}
		prodSeen := map[nvKey]bool{}
		devSeen := map[nvKey]bool{}
		for _, p := range paths {
			if p == "" {
				continue
			}
			info := lock.Packages[p]
			if info.Extraneous {
				continue
			}
			isNM := strings.HasPrefix(p, "node_modules/") || strings.Contains(p, "/node_modules/")
			name := nameFromKey(p, info)
			ver := strings.TrimSpace(info.Version)
			if info.Link || !isNM {
				continue
			}
			if name == "" || ver == "" {
				continue
			}
			res := strings.TrimSpace(info.Resolved)
			if !includeDev && (info.Dev || info.DevOptional) {
				devSeen[nvKey{name, ver}] = true
				continue
			}
			prodSeen[nvKey{name, ver}] = true
			distURL := "file://local"
			if !links[name] && res != "" {
				distURL, _, _ = strings.Cut(res, "#")
			}
			sk := seenKey{name, ver, distURL}
			if seen[sk] {
				continue
			}
			seen[sk] = true
			comps = append(comps, nativeCDXComponent{
				Type:               "library",
				Name:               name,
				Version:            ver,
				PURL:               npmPURL(name, ver),
				ExternalReferences: []nativeCDXExtRef{{Type: "distribution", URL: distURL}},
			})
		}
		devOnlyCount := 0
		for k := range devSeen {
			if !prodSeen[k] {
				devOnlyCount++
			}
		}
		return comps, devOnlyCount
	}

	components, devOmitted := collect(false)
	if len(components) == 0 {
		allComps, _ := collect(true)
		if len(allComps) > 0 {
			components = allComps
			devOmitted = 0
		}
	}

	rootInfo := lock.Packages[""]
	pname := strings.TrimSpace(rootInfo.Name)
	pver := strings.TrimSpace(rootInfo.Version)
	if (pname == "" || pver == "") && len(pkgJSON) > 0 {
		var pkg struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		}
		if json.Unmarshal(pkgJSON, &pkg) == nil {
			if pname == "" {
				pname = strings.TrimSpace(pkg.Name)
			}
			if pver == "" {
				pver = strings.TrimSpace(pkg.Version)
			}
		}
	}

	doc := nativeCDXDocument{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.5",
		Version:     1,
		Components:  components,
	}
	var meta nativeCDXMetadata
	hasMeta := false
	if pname != "" {
		meta.Component = &nativeCDXComponent{
			Type:    "application",
			Name:    pname,
			Version: pver,
			PURL:    npmPURL(pname, pver),
		}
		hasMeta = true
	}
	if devOmitted > 0 {
		meta.Properties = []nativeCDXProperty{{Name: "patchkeep:npm:dev_omitted", Value: strconv.Itoa(devOmitted)}}
		hasMeta = true
	}
	if hasMeta {
		doc.Metadata = &meta
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// extractYarnV1RepoOffline parses Yarn classic (v1) yarn.lock offline into
// CycloneDX 1.5 JSON, matching scripts/patchkeep-inventory.sh's yarn_v1_extract.
func extractYarnV1RepoOffline(repoDir string) ([]byte, error) {
	absRoot, err := resolveRepoRoot(repoDir)
	if err != nil {
		return nil, &lockfileScanError{
			category: "repository target unreadable; nothing sent",
			detail:   errors.New("repository target could not be read"),
		}
	}
	data, err := readBoundedFileWithin(absRoot, filepath.Join(absRoot, "yarn.lock"))
	if err != nil {
		if errors.Is(err, ErrTooLarge) {
			return nil, ErrTooLarge
		}
		if errors.Is(err, errRepoEscape) {
			return nil, &lockfileScanError{
				category: "yarn.lock escapes repository; nothing sent",
				detail:   errors.New("yarn.lock symlink escapes repository"),
			}
		}
		return nil, &lockfileScanError{
			category: "yarn.lock unreadable; nothing sent",
			detail:   errors.New("no readable yarn.lock found in repository"),
		}
	}
	var pkgJSON []byte
	pkgPath := filepath.Join(absRoot, "package.json")
	if _, lerr := os.Lstat(pkgPath); lerr == nil {
		rawPkg, perr := readBoundedFileWithin(absRoot, pkgPath)
		if perr != nil {
			if errors.Is(perr, ErrTooLarge) {
				return nil, ErrTooLarge
			}
			if errors.Is(perr, errRepoEscape) {
				return nil, &lockfileScanError{
					category: "package.json escapes repository; nothing sent",
					detail:   errors.New("package.json symlink escapes repository"),
				}
			}
		} else {
			pkgJSON = rawPkg
		}
	}
	return ParseYarnV1LockCDX(data, pkgJSON)
}

var (
	reYarnVersion  = regexp.MustCompile(`^version\s+"([^"]+)"$`)
	reYarnResolved = regexp.MustCompile(`^resolved\s+"([^"]+)"$`)
)

func ParseYarnV1LockCDX(lockData, pkgJSON []byte) ([]byte, error) {
	if len(lockData) > MaxInput {
		return nil, ErrTooLarge
	}
	text := strings.ReplaceAll(string(lockData), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	for _, raw := range lines {
		if strings.HasPrefix(raw, "__metadata:") {
			return nil, &lockfileScanError{
				category: "Yarn Berry lockfile not supported offline; nothing sent",
				detail:   errors.New("Yarn Berry (v2+) yarn.lock found; only Yarn classic (v1) is parsed natively offline. Export a CycloneDX SBOM (yarn dlx @cyclonedx/cyclonedx-yarn --output-file sbom.cdx.json) and scan it via 'Scan an existing SBOM file'"),
			}
		}
	}

	parseHeaderSelector := func(header string) (string, string) {
		first, _, _ := strings.Cut(header, ",")
		first = strings.TrimSpace(first)
		if len(first) >= 2 && first[0] == '"' && first[len(first)-1] == '"' {
			first = first[1 : len(first)-1]
		}
		if first == "" {
			return "", ""
		}
		start := 0
		if strings.HasPrefix(first, "@") {
			start = 1
		}
		rel := strings.IndexByte(first[start:], '@')
		if rel < 0 {
			return "", ""
		}
		sep := start + rel
		if sep <= 0 {
			return "", ""
		}
		name := strings.TrimSpace(first[:sep])
		spec := strings.TrimSpace(first[sep+1:])
		if strings.HasPrefix(spec, "npm:") {
			target := strings.TrimSpace(spec[4:])
			tstart := 0
			if strings.HasPrefix(target, "@") {
				tstart = 1
			}
			if trel := strings.IndexByte(target[tstart:], '@'); trel >= 0 && tstart+trel > 0 {
				name = strings.TrimSpace(target[:tstart+trel])
			} else if target != "" {
				name = target
			}
		}
		return name, spec
	}
	isLocalRef := func(s string) bool {
		return strings.HasPrefix(s, "file:") || strings.HasPrefix(s, "link:") ||
			strings.HasPrefix(s, "workspace:") || strings.HasPrefix(s, "portal:")
	}

	type seenKey struct{ name, ver, res string }
	seen := map[seenKey]bool{}
	components := make([]nativeCDXComponent, 0)
	var curName, curSpec, curVer, curRes string

	flush := func() {
		if curName == "" || curVer == "" {
			return
		}
		if isLocalRef(curSpec) || (curRes != "" && isLocalRef(curRes)) {
			components = append(components, nativeCDXComponent{
				Type:               "library",
				ExternalReferences: []nativeCDXExtRef{{Type: "distribution", URL: "file://local"}},
			})
			return
		}
		sk := seenKey{curName, curVer, curRes}
		if seen[sk] {
			return
		}
		seen[sk] = true
		distURL := "file://local"
		if curRes != "" {
			distURL, _, _ = strings.Cut(curRes, "#")
		} else if curSpec != "" && (strings.Contains(curSpec, "://") || strings.HasPrefix(curSpec, "git+") || strings.HasPrefix(curSpec, "github:")) {
			distURL = curSpec
		}
		components = append(components, nativeCDXComponent{
			Type:               "library",
			Name:               curName,
			Version:            curVer,
			PURL:               npmPURL(curName, curVer),
			ExternalReferences: []nativeCDXExtRef{{Type: "distribution", URL: distURL}},
		})
	}

	for _, raw := range lines {
		if raw == "" || strings.HasPrefix(raw, "#") {
			continue
		}
		if raw[0] != ' ' && raw[0] != '\t' && strings.HasSuffix(raw, ":") {
			flush()
			curName, curSpec = parseHeaderSelector(raw[:len(raw)-1])
			curVer, curRes = "", ""
			continue
		}
		if curName == "" {
			continue
		}
		if !(strings.HasPrefix(raw, "  ") && !strings.HasPrefix(raw, "   ")) {
			continue
		}
		s := raw[2:]
		if m := reYarnVersion.FindStringSubmatch(s); len(m) == 2 {
			curVer = m[1]
		} else if m := reYarnResolved.FindStringSubmatch(s); len(m) == 2 {
			curRes = m[1]
		}
	}
	flush()

	doc := nativeCDXDocument{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.5",
		Version:     1,
		Components:  components,
	}
	if len(pkgJSON) > 0 {
		var pkg struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		}
		if json.Unmarshal(pkgJSON, &pkg) == nil && strings.TrimSpace(pkg.Name) != "" {
			pname := strings.TrimSpace(pkg.Name)
			pver := strings.TrimSpace(pkg.Version)
			doc.Metadata = &nativeCDXMetadata{
				Component: &nativeCDXComponent{
					Type:    "application",
					Name:    pname,
					Version: pver,
					PURL:    npmPURL(pname, pver),
				},
			}
		}
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// extractPythonRepoOffline parses uv.lock or exact-pinned requirements.txt
// offline into CycloneDX 1.5 JSON, enforcing fail-closed UNPINNED refusals and
// custom-index/local-source holds.
func extractPythonRepoOffline(repoDir string) ([]byte, error) {
	absRoot, err := resolveRepoRoot(repoDir)
	if err != nil {
		return nil, &lockfileScanError{
			category: "repository target unreadable; nothing sent",
			detail:   errors.New("repository target could not be read"),
		}
	}
	uvPath := filepath.Join(absRoot, "uv.lock")
	if _, lerr := os.Lstat(uvPath); lerr == nil {
		data, rerr := readBoundedFileWithin(absRoot, uvPath)
		if rerr != nil {
			if errors.Is(rerr, ErrTooLarge) {
				return nil, ErrTooLarge
			}
			if errors.Is(rerr, errRepoEscape) {
				return nil, &lockfileScanError{category: "uv.lock escapes repository; nothing sent", detail: errors.New("uv.lock symlink escapes repository")}
			}
			return nil, &lockfileScanError{category: "uv.lock unreadable; nothing sent", detail: errors.New("could not read uv.lock")}
		}
		return ParseUVLockCDX(data)
	}
	reqPath := filepath.Join(absRoot, "requirements.txt")
	if _, lerr := os.Lstat(reqPath); lerr == nil {
		return ParseRequirementsDirCDX(absRoot, "requirements.txt")
	}
	return nil, &lockfileScanError{
		category: "no Python lockfile found; nothing sent",
		detail:   errors.New("no uv.lock or requirements.txt found in repository"),
	}
}

func isPublicPyPIURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	if !strings.EqualFold(u.Scheme, "https") || u.User != nil {
		return false
	}
	if p := u.Port(); p != "" && p != "443" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "pypi.org" || host == "pypi.python.org" || host == "files.pythonhosted.org"
}

func sanitizeURLForRef(raw string) string {
	s := strings.TrimSpace(raw)
	if u, err := url.Parse(s); err == nil && u.Scheme != "" {
		u.User = nil
		u.RawQuery = ""
		u.Fragment = ""
		return u.String()
	}
	return "file://local"
}

const (
	maxReqDepth = 32
	maxReqFiles = 128
)

var (
	reReqDirectURL   = regexp.MustCompile(`^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)(?:\s*\[([^\]]*)\])?\s*@\s*(\S+)$`)
	reReqSpec        = regexp.MustCompile(`^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)(?:\s*\[([^\]]*)\])?\s*(.*)$`)
	reReqOp          = regexp.MustCompile(`^(===|==|~=|[<>!]=|[<>])\s*(.+)$`)
	reReqBareURL     = regexp.MustCompile(`^(?:(?:git|hg|svn|bzr)\+|https?://|file://)\S+$`)
	reReqInlineHash  = regexp.MustCompile(`\s+--hash(?:=|\s|$)`)
	rePEP440Concrete = regexp.MustCompile(`(?i)^v?(?:[0-9]+!)?[0-9]+(?:\.[0-9]+)*(?:[-_.]?(?:a|b|c|rc|alpha|beta|pre|preview)[-_.]?[0-9]*)?(?:-[0-9]+|[-_.]?(?:post|rev|r)[-_.]?[0-9]*)?(?:[-_.]?dev[-_.]?[0-9]*)?(?:\+[A-Za-z0-9._-]+)?$`)
	reLocalVerChars  = regexp.MustCompile(`^[A-Za-z0-9._+~!-]{1,128}$`)
)

func stripReqComment(s string) string {
	for j := 0; j < len(s); j++ {
		if s[j] == '#' && (j == 0 || s[j-1] == ' ' || s[j-1] == '\t') {
			return s[:j]
		}
	}
	return s
}

func isAllowedHarmlessPipBoolFlag(flag string) bool {
	switch flag {
	case "--require-hashes", "--pre", "--no-deps", "--prefer-binary",
		"--use-pep517", "--no-use-pep517", "--compile", "--no-compile":
		return true
	}
	return false
}

func isAllowedHarmlessPipValueFlag(flag string) bool {
	switch flag {
	case "--no-binary", "--only-binary", "--trusted-host", "--platform",
		"--python-version", "--implementation", "--abi":
		return true
	}
	return false
}

func isAllowedHarmlessPipInlineFlag(flag string) bool {
	for _, prefix := range []string{
		"--no-binary=", "--only-binary=", "--trusted-host=",
		"--platform=", "--python-version=", "--implementation=", "--abi=",
	} {
		if strings.HasPrefix(flag, prefix) && len(flag) > len(prefix) {
			return true
		}
	}
	return false
}

// ParseRequirementsDirCDX parses exact-pinned requirements.txt (with bounded -r
// includes) into CycloneDX 1.5 JSON, failing closed with UNPINNED guidance on
// any unpinned entry (matching scripts/patchkeep-inventory.sh).
func ParseRequirementsDirCDX(repoDir, entryFile string) ([]byte, error) {
	absRoot, err := resolveRepoRoot(repoDir)
	if err != nil {
		return nil, &lockfileScanError{category: "requirements.txt unreadable; nothing sent", detail: errors.New("could not resolve repository root")}
	}

	type reqEntry struct {
		held    bool
		name    string
		ver     string
		ref     string
		refKind string
	}
	var entries []reqEntry
	customIndex := ""
	activeStack := map[string]bool{}
	filesRead := 0
	totalBytes := 0

	var parseFile func(path string, depth int) error
	parseFile = func(path string, depth int) error {
		if depth > maxReqDepth {
			return &lockfileScanError{category: "requirements include depth exceeded; nothing sent", detail: errors.New("requirements.txt include (-r) exceeds maximum nesting depth")}
		}
		origAbs, aerr := filepath.Abs(path)
		if aerr != nil {
			return &lockfileScanError{category: "requirements.txt unreadable; nothing sent", detail: errors.New("could not resolve requirements.txt")}
		}
		resolved, rerr := filepath.EvalSymlinks(origAbs)
		if rerr != nil {
			return &lockfileScanError{category: "requirements.txt unreadable; nothing sent", detail: errors.New("could not read requirements.txt")}
		}
		if !pathWithinDir(resolved, absRoot) {
			return &lockfileScanError{category: "requirements include escapes repository; nothing sent", detail: errors.New("requirements.txt include (-r) escapes repository")}
		}
		if activeStack[resolved] {
			return &lockfileScanError{category: "requirements include cycle; nothing sent", detail: errors.New("requirements.txt include (-r) forms a cycle")}
		}
		filesRead++
		if filesRead > maxReqFiles {
			return &lockfileScanError{category: "requirements include limit exceeded; nothing sent", detail: errors.New("requirements.txt includes exceed maximum file count")}
		}
		activeStack[resolved] = true
		defer delete(activeStack, resolved)

		relResolved, relErr := filepath.Rel(absRoot, resolved)
		if relErr != nil {
			return &lockfileScanError{category: "requirements include escapes repository; nothing sent", detail: errors.New("requirements.txt include (-r) escapes repository")}
		}
		data, berr := readBoundedRelWithinRoot(absRoot, relResolved, MaxInput)
		if berr != nil {
			if errors.Is(berr, ErrTooLarge) {
				return ErrTooLarge
			}
			if errors.Is(berr, errRepoEscape) {
				return &lockfileScanError{category: "requirements include escapes repository; nothing sent", detail: errors.New("requirements.txt include (-r) escapes repository")}
			}
			return &lockfileScanError{category: "requirements.txt unreadable; nothing sent", detail: errors.New("could not read requirements.txt")}
		}
		totalBytes += len(data)
		if totalBytes > MaxInput {
			return ErrTooLarge
		}
		rawLines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
		// Strip comments BEFORE joining backslash continuations so `# comment \`
		// never swallows the following requirement line.
		type logicalLine struct {
			no   int
			text string
		}
		var lines []logicalLine
		for i := 0; i < len(rawLines); i++ {
			lno := i + 1
			buf := stripReqComment(rawLines[i])
			for strings.HasSuffix(strings.TrimRight(buf, " \t"), `\`) && i+1 < len(rawLines) {
				buf = strings.TrimSuffix(strings.TrimRight(buf, " \t"), `\`) + " " + strings.TrimLeft(stripReqComment(rawLines[i+1]), " \t")
				i++
			}
			lines = append(lines, logicalLine{no: lno, text: buf})
		}

		for _, ll := range lines {
			line := strings.TrimSpace(ll.text)
			if line == "" {
				continue
			}
			if strings.HasPrefix(line, "-") {
				fields := strings.Fields(line)
				for fi := 0; fi < len(fields); {
					flag := fields[fi]
					if !strings.HasPrefix(flag, "-") {
						return &lockfileScanError{
							category: "requirements.txt malformed; nothing sent",
							detail:   fmt.Errorf("line %d: unexpected argument %q on option line", ll.no, flag),
						}
					}
					nextArg := func() (string, bool) {
						if fi+1 < len(fields) && !strings.HasPrefix(fields[fi+1], "-") {
							fi += 2
							return fields[fi-1], true
						}
						return "", false
					}
					switch {
					case flag == "-c" || flag == "--constraint" || strings.HasPrefix(flag, "-c") || strings.HasPrefix(flag, "--constraint="):
						return &lockfileScanError{
							category: "requirements.txt constraints unsupported offline; nothing sent",
							detail:   fmt.Errorf("line %d: unsupported option %q (constraints files can declare private indexes; use uv.lock or export a CycloneDX SBOM)", ll.no, flag),
						}
					case flag == "-r" || flag == "--requirement":
						inc, ok := nextArg()
						if !ok || inc == "" {
							return &lockfileScanError{category: "requirements.txt malformed; nothing sent", detail: fmt.Errorf("line %d: empty -r include", ll.no)}
						}
						if err := parseFile(filepath.Join(filepath.Dir(origAbs), inc), depth+1); err != nil {
							return err
						}
					case strings.HasPrefix(flag, "--requirement=") || (len(flag) > 2 && strings.HasPrefix(flag, "-r")):
						inc := strings.TrimPrefix(flag, "--requirement=")
						if strings.HasPrefix(flag, "-r") && !strings.HasPrefix(flag, "--") {
							inc = flag[2:]
						}
						if inc == "" {
							return &lockfileScanError{category: "requirements.txt malformed; nothing sent", detail: fmt.Errorf("line %d: empty -r include", ll.no)}
						}
						fi++
						if err := parseFile(filepath.Join(filepath.Dir(origAbs), inc), depth+1); err != nil {
							return err
						}
					case flag == "-e" || flag == "--editable":
						target, ok := nextArg()
						if !ok || strings.TrimSpace(target) == "" {
							return &lockfileScanError{category: "requirements.txt malformed; nothing sent", detail: fmt.Errorf("line %d: empty editable requirement", ll.no)}
						}
						entries = append(entries, reqEntry{held: true, ref: "file://local", refKind: "url"})
					case strings.HasPrefix(flag, "--editable=") || (len(flag) > 2 && strings.HasPrefix(flag, "-e")):
						target := strings.TrimPrefix(flag, "--editable=")
						if strings.HasPrefix(flag, "-e") && !strings.HasPrefix(flag, "--") {
							target = flag[2:]
						}
						if strings.TrimSpace(target) == "" {
							return &lockfileScanError{category: "requirements.txt malformed; nothing sent", detail: fmt.Errorf("line %d: empty editable requirement", ll.no)}
						}
						fi++
						entries = append(entries, reqEntry{held: true, ref: "file://local", refKind: "url"})
					case flag == "-i" || flag == "--index-url":
						u, ok := nextArg()
						if !ok || u == "" {
							return &lockfileScanError{category: "requirements.txt malformed; nothing sent", detail: fmt.Errorf("line %d: empty index URL", ll.no)}
						}
						if !isPublicPyPIURL(u) && customIndex == "" {
							customIndex = privatePyPIRef(u)
						}
					case strings.HasPrefix(flag, "--index-url=") || (len(flag) > 2 && strings.HasPrefix(flag, "-i")):
						u := strings.TrimPrefix(flag, "--index-url=")
						if strings.HasPrefix(flag, "-i") && !strings.HasPrefix(flag, "--") {
							u = flag[2:]
						}
						if u == "" {
							return &lockfileScanError{category: "requirements.txt malformed; nothing sent", detail: fmt.Errorf("line %d: empty index URL", ll.no)}
						}
						fi++
						if !isPublicPyPIURL(u) && customIndex == "" {
							customIndex = privatePyPIRef(u)
						}
					case flag == "--extra-index-url":
						u, ok := nextArg()
						if !ok || u == "" {
							return &lockfileScanError{category: "requirements.txt malformed; nothing sent", detail: fmt.Errorf("line %d: empty extra-index-url", ll.no)}
						}
						if !isPublicPyPIURL(u) && customIndex == "" {
							customIndex = privatePyPIRef(u)
						}
					case strings.HasPrefix(flag, "--extra-index-url="):
						u := strings.TrimPrefix(flag, "--extra-index-url=")
						if u == "" {
							return &lockfileScanError{category: "requirements.txt malformed; nothing sent", detail: fmt.Errorf("line %d: empty extra-index-url", ll.no)}
						}
						fi++
						if !isPublicPyPIURL(u) && customIndex == "" {
							customIndex = privatePyPIRef(u)
						}
					case flag == "-f" || flag == "--find-links":
						u, ok := nextArg()
						if !ok || u == "" {
							return &lockfileScanError{category: "requirements.txt malformed; nothing sent", detail: fmt.Errorf("line %d: empty find-links", ll.no)}
						}
						if customIndex == "" {
							customIndex = "file://local"
						}
					case strings.HasPrefix(flag, "--find-links=") || (len(flag) > 2 && strings.HasPrefix(flag, "-f")):
						u := strings.TrimPrefix(flag, "--find-links=")
						if strings.HasPrefix(flag, "-f") && !strings.HasPrefix(flag, "--") {
							u = flag[2:]
						}
						if u == "" {
							return &lockfileScanError{category: "requirements.txt malformed; nothing sent", detail: fmt.Errorf("line %d: empty find-links", ll.no)}
						}
						fi++
						if customIndex == "" {
							customIndex = "file://local"
						}
					case flag == "--no-index":
						if customIndex == "" {
							customIndex = "file://no-index"
						}
						fi++
					case isAllowedHarmlessPipBoolFlag(flag) || isAllowedHarmlessPipInlineFlag(flag):
						fi++
					case isAllowedHarmlessPipValueFlag(flag):
						if _, ok := nextArg(); !ok {
							return &lockfileScanError{
								category: "requirements.txt malformed; nothing sent",
								detail:   fmt.Errorf("line %d: option %q missing value", ll.no, flag),
							}
						}
					default:
						return &lockfileScanError{
							category: "requirements.txt malformed; nothing sent",
							detail:   fmt.Errorf("line %d: unsupported option %q", ll.no, flag),
						}
					}
				}
				continue
			}

			// Strip environment markers (; ...) and validate whitespace-delimited --hash=...
			if semi := strings.IndexByte(line, ';'); semi >= 0 {
				line = strings.TrimSpace(line[:semi])
			}
			if loc := reReqInlineHash.FindStringIndex(line); loc != nil {
				hashTail := strings.Fields(line[loc[0]:])
				for hi := 0; hi < len(hashTail); {
					tok := hashTail[hi]
					if strings.HasPrefix(tok, "--hash=") && len(tok) > len("--hash=") {
						hi++
					} else if tok == "--hash" && hi+1 < len(hashTail) && !strings.HasPrefix(hashTail[hi+1], "-") {
						hi += 2
					} else {
						return &lockfileScanError{
							category: "requirements.txt malformed; nothing sent",
							detail:   fmt.Errorf("line %d: unsupported inline option %q", ll.no, tok),
						}
					}
				}
				line = strings.TrimSpace(line[:loc[0]])
			}
			if line == "" {
				continue
			}

			if reReqBareURL.MatchString(line) {
				kind := "url"
				if strings.HasPrefix(line, "git+") || strings.HasPrefix(line, "hg+") || strings.HasPrefix(line, "svn+") || strings.HasPrefix(line, "bzr+") {
					kind = "vcs"
				}
				entries = append(entries, reqEntry{held: true, ref: sanitizeURLForRef(line), refKind: kind})
				continue
			}

			low := strings.ToLower(line)
			if !strings.Contains(line, "@") && (strings.HasPrefix(line, "./") || strings.HasPrefix(line, "../") ||
				strings.HasPrefix(line, "/") || strings.Contains(line, "/") || strings.Contains(line, `\`) ||
				strings.HasSuffix(low, ".whl") || strings.HasSuffix(low, ".tar.gz") || strings.HasSuffix(low, ".tgz") || strings.HasSuffix(low, ".zip")) {
				entries = append(entries, reqEntry{held: true, ref: "file://local", refKind: "url"})
				continue
			}

			if m := reReqDirectURL.FindStringSubmatch(line); len(m) == 4 {
				ref := sanitizeURLForRef(m[3])
				kind := "url"
				if strings.HasPrefix(ref, "git+") || strings.HasPrefix(ref, "hg+") {
					kind = "vcs"
				}
				entries = append(entries, reqEntry{held: true, name: normPyPIName(m[1]), ref: ref, refKind: kind})
				continue
			}

			m := reReqSpec.FindStringSubmatch(line)
			if len(m) != 4 {
				return &lockfileScanError{
					category: "requirements.txt malformed; nothing sent",
					detail:   fmt.Errorf("line %d: could not parse requirement", ll.no),
				}
			}
			rawName := m[1]
			constraint := strings.TrimSpace(m[3])
			unpinnedErr := func(why string) error {
				return &lockfileScanError{
					category: "requirements.txt has unpinned dependencies; nothing sent",
					detail: fmt.Errorf("UNPINNED: line %d: %s — refusing rather than guessing versions.\n  Use uv.lock, pin exact == versions in requirements.txt (e.g. pip freeze > requirements.txt from an active virtualenv), or export a CycloneDX SBOM and scan it via 'Scan an existing SBOM file'",
						ll.no, why),
				}
			}
			if constraint == "" {
				return unpinnedErr(fmt.Sprintf("unversioned package %q", rawName))
			}
			if strings.Contains(constraint, ",") {
				return unpinnedErr("version range is not an exact pin")
			}
			cm := reReqOp.FindStringSubmatch(constraint)
			if len(cm) != 3 {
				return &lockfileScanError{
					category: "requirements.txt malformed; nothing sent",
					detail:   fmt.Errorf("line %d: invalid version specifier", ll.no),
				}
			}
			op, ver := cm[1], strings.TrimSpace(cm[2])
			if op != "==" && op != "===" {
				return unpinnedErr(fmt.Sprintf("unpinned specifier %q", op))
			}
			if strings.Contains(ver, "*") {
				return unpinnedErr("wildcard pin is not concrete")
			}
			if !rePEP440Concrete.MatchString(ver) {
				if !(op == "===" && reLocalVerChars.MatchString(ver)) {
					return &lockfileScanError{
						category: "requirements.txt malformed; nothing sent",
						detail:   fmt.Errorf("line %d: invalid version %q", ll.no, ver),
					}
				}
			}
			entries = append(entries, reqEntry{name: normPyPIName(rawName), ver: ver, refKind: "pypi"})
		}
		return nil
	}

	if err := parseFile(filepath.Join(absRoot, entryFile), 0); err != nil {
		return nil, err
	}

	components := make([]nativeCDXComponent, 0, len(entries))
	type seenKey struct{ name, ver, ref string }
	seen := map[seenKey]bool{}
	for _, e := range entries {
		if e.held {
			if e.name != "" {
				qkey := "download_url"
				if e.refKind == "vcs" {
					qkey = "vcs_url"
				}
				sk := seenKey{e.name, "", e.ref}
				if !seen[sk] {
					seen[sk] = true
					components = append(components, nativeCDXComponent{
						Type:               "library",
						Name:               e.name,
						PURL:               "pkg:pypi/" + url.PathEscape(e.name) + "?" + qkey + "=" + url.QueryEscape(e.ref),
						ExternalReferences: []nativeCDXExtRef{{Type: "distribution", URL: e.ref}},
					})
				}
			} else {
				components = append(components, nativeCDXComponent{
					Type:               "library",
					Name:               "local-python-dep",
					ExternalReferences: []nativeCDXExtRef{{Type: "distribution", URL: e.ref}},
				})
			}
			continue
		}
		sk := seenKey{e.name, e.ver, customIndex}
		if seen[sk] {
			continue
		}
		seen[sk] = true
		comp := nativeCDXComponent{
			Type:    "library",
			Name:    e.name,
			Version: e.ver,
			PURL:    pypiPURL(e.name, e.ver),
		}
		if customIndex != "" {
			comp.ExternalReferences = []nativeCDXExtRef{{Type: "distribution", URL: customIndex}}
		}
		components = append(components, comp)
	}

	doc := nativeCDXDocument{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.5",
		Version:     1,
		Components:  components,
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// extractGoModulesRepoOffline parses go.work / go.mod / vendor/modules.txt
// offline into PatchKeep's canonical projection JSON (including go_mod and
// main_modules so Project() enforces stdlib floor and same-org privacy even
// when GOPRIVATE is unset).
func extractGoModulesRepoOffline(repoDir string) ([]byte, error) {
	absRoot, err := resolveRepoRoot(repoDir)
	if err != nil {
		return nil, &lockfileScanError{
			category: "repository target unreadable; nothing sent",
			detail:   errors.New("repository target could not be read"),
		}
	}

	var goMods []string
	var workData []byte
	workPath := filepath.Join(absRoot, "go.work")
	if _, lerr := os.Lstat(workPath); lerr == nil {
		rawWork, werr := readBoundedFileWithin(absRoot, workPath)
		if werr != nil {
			if errors.Is(werr, ErrTooLarge) {
				return nil, ErrTooLarge
			}
			if errors.Is(werr, errRepoEscape) {
				return nil, &lockfileScanError{
					category: "go.work escapes repository; nothing sent",
					detail:   errors.New("go.work symlink escapes repository"),
				}
			}
			return nil, &lockfileScanError{
				category: "go.work unreadable; nothing sent",
				detail:   errors.New("could not read go.work"),
			}
		}
		workData = rawWork
		uses, uerr := parseGoWorkUses(string(rawWork))
		if uerr != nil {
			return nil, &lockfileScanError{
				category: "go.work malformed; nothing sent",
				detail:   uerr,
			}
		}
		for _, d := range uses {
			rel := filepath.ToSlash(filepath.Clean(d))
			if rel == "." || rel == "" {
				goMods = append(goMods, "go.mod")
			} else if strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, "..") || strings.Contains(rel, "/..") {
				return nil, &lockfileScanError{
					category: "go.work member escapes repository; nothing sent",
					detail:   errors.New("go.work use directive points outside repository"),
				}
			} else {
				goMods = append(goMods, rel+"/go.mod")
			}
		}
	}
	if len(goMods) == 0 {
		goMods = []string{"go.mod"}
	}

	type goModFact struct {
		File      string `json:"file"`
		Go        string `json:"go"`
		Toolchain bool   `json:"toolchain"`
	}
	type modReq struct{ path, ver string }
	type repTarget struct {
		path, ver string
		local     bool
	}

	mainSet := map[string]bool{}
	var mainModules []string
	var facts []goModFact
	reqs := map[modReq]bool{}
	modReplaces := map[string]repTarget{}
	workReplaces := map[string]repTarget{}

	isGoReplaceDirPath := func(p string) bool {
		return p == "." || p == ".." ||
			strings.HasPrefix(p, "./") || strings.HasPrefix(p, "../") || strings.HasPrefix(p, "/") ||
			strings.HasPrefix(p, `.\`) || strings.HasPrefix(p, `..\`) ||
			isWindowsDrivePath(p) || strings.HasPrefix(p, `\\`)
	}
	parseReplaceTokens := func(toks []string, dst map[string]repTarget) error {
		arrowIdx := -1
		for idx, tok := range toks {
			if tok == "=>" {
				if arrowIdx >= 0 {
					return errors.New("replace directive has multiple '=>'")
				}
				arrowIdx = idx
			}
		}
		if arrowIdx < 0 {
			return errors.New("replace directive missing '=>'")
		}
		lf := toks[:arrowIdx]
		rf := toks[arrowIdx+1:]
		if len(lf) < 1 || len(lf) > 2 || len(rf) < 1 || len(rf) > 2 {
			return errors.New("malformed replace directive")
		}
		op := lf[0]
		ov := ""
		if len(lf) == 2 {
			var ok bool
			ov, ok = canonicalGoModVersion(lf[1])
			if !ok {
				return errors.New("replace directive has invalid old version")
			}
		}
		np := rf[0]
		nv := ""
		if len(rf) == 2 {
			nv = rf[1]
		}
		key := op
		if ov != "" {
			key = op + " " + ov
		}
		if nv == "" {
			if !isGoReplaceDirPath(np) {
				return errors.New("replace directive target requires a version or directory path")
			}
			dst[key] = repTarget{local: true}
			return nil
		}
		if isGoReplaceDirPath(np) {
			return errors.New("replace directive has invalid target path or version")
		}
		canonNV, ok := canonicalGoModVersion(nv)
		if !ok {
			return errors.New("replace directive has invalid target version")
		}
		dst[key] = repTarget{path: np, ver: canonNV}
		return nil
	}

	for _, relMod := range goMods {
		full := filepath.Join(absRoot, filepath.FromSlash(relMod))
		raw, rerr := readBoundedFileWithin(absRoot, full)
		if rerr != nil {
			if errors.Is(rerr, ErrTooLarge) {
				return nil, ErrTooLarge
			}
			if errors.Is(rerr, errRepoEscape) {
				return nil, &lockfileScanError{
					category: "go.mod escapes repository; nothing sent",
					detail:   errors.New("go.mod symlink escapes repository"),
				}
			}
			return nil, &lockfileScanError{
				category: "go.mod unreadable; nothing sent",
				detail:   fmt.Errorf("could not read %s", relMod),
			}
		}
		text := strings.ReplaceAll(string(raw), "\r\n", "\n")
		var goVer string
		modCount := 0
		goCount := 0
		goBad := false
		hasToolchain := false
		blockKind := "" // "", "require", "replace", "other"
		for _, rawLine := range strings.Split(text, "\n") {
			toks, terr := tokenizeGoModLine(rawLine)
			if terr != nil {
				return nil, &lockfileScanError{
					category: "go.mod malformed; nothing sent",
					detail:   fmt.Errorf("%s: %w", relMod, terr),
				}
			}
			if len(toks) == 0 {
				continue
			}
			if blockKind != "" {
				if len(toks) == 1 && toks[0] == ")" {
					blockKind = ""
					continue
				}
				switch blockKind {
				case "require":
					if len(toks) != 2 {
						return nil, &lockfileScanError{
							category: "go.mod malformed; nothing sent",
							detail:   fmt.Errorf("%s has malformed require line", relMod),
						}
					}
					canonV, ok := canonicalGoModVersion(toks[1])
					if !ok {
						return nil, &lockfileScanError{
							category: "go.mod malformed; nothing sent",
							detail:   fmt.Errorf("%s has invalid require version", relMod),
						}
					}
					reqs[modReq{toks[0], canonV}] = true
				case "replace":
					if perr := parseReplaceTokens(toks, modReplaces); perr != nil {
						return nil, &lockfileScanError{
							category: "go.mod malformed; nothing sent",
							detail:   fmt.Errorf("%s: %w", relMod, perr),
						}
					}
				case "other":
					// Validated closing ')' above; ignore entries in exclude/retract/godebug/tool/ignore blocks.
				}
				continue
			}
			if toks[0] == ")" || toks[0] == "(" {
				return nil, &lockfileScanError{
					category: "go.mod malformed; nothing sent",
					detail:   fmt.Errorf("%s has unexpected %q", relMod, toks[0]),
				}
			}
			switch toks[0] {
			case "module":
				if len(toks) != 2 || toks[1] == "" || toks[1] == "(" || toks[1] == ")" {
					return nil, &lockfileScanError{
						category: "go.mod malformed; nothing sent",
						detail:   fmt.Errorf("%s has malformed module directive", relMod),
					}
				}
				modCount++
				if !mainSet[toks[1]] {
					mainSet[toks[1]] = true
					mainModules = append(mainModules, toks[1])
				}
			case "go":
				if len(toks) == 2 && toks[1] == "(" {
					goBad = true
					blockKind = "other"
				} else if len(toks) == 2 && toks[1] != ")" {
					goCount++
					goVer = toks[1]
				} else {
					return nil, &lockfileScanError{
						category: "go.mod malformed; nothing sent",
						detail:   fmt.Errorf("%s has malformed go directive", relMod),
					}
				}
			case "toolchain":
				if len(toks) == 2 && toks[1] == "(" {
					hasToolchain = true
					blockKind = "other"
				} else if len(toks) == 2 && toks[1] != ")" {
					hasToolchain = true
				} else {
					return nil, &lockfileScanError{
						category: "go.mod malformed; nothing sent",
						detail:   fmt.Errorf("%s has malformed toolchain directive", relMod),
					}
				}
			case "require":
				if len(toks) == 2 && toks[1] == "(" {
					blockKind = "require"
				} else if len(toks) == 3 {
					canonV, ok := canonicalGoModVersion(toks[2])
					if !ok {
						return nil, &lockfileScanError{
							category: "go.mod malformed; nothing sent",
							detail:   fmt.Errorf("%s has invalid require version", relMod),
						}
					}
					reqs[modReq{toks[1], canonV}] = true
				} else {
					return nil, &lockfileScanError{
						category: "go.mod malformed; nothing sent",
						detail:   fmt.Errorf("%s has malformed require directive", relMod),
					}
				}
			case "replace":
				if len(toks) == 2 && toks[1] == "(" {
					blockKind = "replace"
				} else {
					if perr := parseReplaceTokens(toks[1:], modReplaces); perr != nil {
						return nil, &lockfileScanError{
							category: "go.mod malformed; nothing sent",
							detail:   fmt.Errorf("%s: %w", relMod, perr),
						}
					}
				}
			case "exclude", "retract", "godebug", "tool", "ignore":
				if len(toks) == 2 && toks[1] == "(" {
					blockKind = "other"
				} else if len(toks) < 2 {
					return nil, &lockfileScanError{
						category: "go.mod malformed; nothing sent",
						detail:   fmt.Errorf("%s has malformed %s directive", relMod, toks[0]),
					}
				}
			default:
				return nil, &lockfileScanError{
					category: "go.mod malformed; nothing sent",
					detail:   fmt.Errorf("%s has unrecognized directive %q", relMod, toks[0]),
				}
			}
		}
		if blockKind != "" {
			return nil, &lockfileScanError{
				category: "go.mod malformed; nothing sent",
				detail:   fmt.Errorf("%s has unterminated block", relMod),
			}
		}
		if modCount != 1 {
			return nil, &lockfileScanError{
				category: "go.mod malformed; nothing sent",
				detail:   fmt.Errorf("%s missing valid module directive", relMod),
			}
		}
		if goCount != 1 || goBad {
			goVer = ""
		}
		facts = append(facts, goModFact{File: relMod, Go: goVer, Toolchain: hasToolchain})
	}

	if len(workData) > 0 {
		blockKind := ""
		for _, rawLine := range strings.Split(strings.ReplaceAll(string(workData), "\r\n", "\n"), "\n") {
			toks, terr := tokenizeGoModLine(rawLine)
			if terr != nil {
				return nil, &lockfileScanError{
					category: "go.work malformed; nothing sent",
					detail:   fmt.Errorf("go.work: %w", terr),
				}
			}
			if len(toks) == 0 {
				continue
			}
			if blockKind != "" {
				if len(toks) == 1 && toks[0] == ")" {
					blockKind = ""
					continue
				}
				if blockKind == "replace" {
					if perr := parseReplaceTokens(toks, workReplaces); perr != nil {
						return nil, &lockfileScanError{
							category: "go.work malformed; nothing sent",
							detail:   fmt.Errorf("go.work: %w", perr),
						}
					}
				}
				continue
			}
			switch toks[0] {
			case "replace":
				if len(toks) == 2 && toks[1] == "(" {
					blockKind = "replace"
				} else {
					if perr := parseReplaceTokens(toks[1:], workReplaces); perr != nil {
						return nil, &lockfileScanError{
							category: "go.work malformed; nothing sent",
							detail:   fmt.Errorf("go.work: %w", perr),
						}
					}
				}
			case "use", "godebug":
				if len(toks) == 2 && toks[1] == "(" {
					blockKind = "other"
				}
			case "go", "toolchain":
				if len(toks) != 2 {
					return nil, &lockfileScanError{
						category: "go.work malformed; nothing sent",
						detail:   fmt.Errorf("go.work has malformed %s directive", toks[0]),
					}
				}
			default:
				return nil, &lockfileScanError{
					category: "go.work malformed; nothing sent",
					detail:   fmt.Errorf("go.work has unrecognized directive %q", toks[0]),
				}
			}
		}
		if blockKind != "" {
			return nil, &lockfileScanError{
				category: "go.work malformed; nothing sent",
				detail:   errors.New("go.work has unterminated block"),
			}
		}
	}

	omitted := 0
	seenComp := map[LockfileComponent]bool{}
	comps := []LockfileComponent{{Ecosystem: "golang", Name: "stdlib", Version: ""}}

	vendorPath := filepath.Join(absRoot, "vendor", "modules.txt")
	var vendorRaw []byte
	if _, lerr := os.Lstat(vendorPath); lerr == nil {
		vr, verr := readBoundedFileWithin(absRoot, vendorPath)
		if verr != nil {
			if errors.Is(verr, ErrTooLarge) {
				return nil, ErrTooLarge
			}
			if errors.Is(verr, errRepoEscape) {
				return nil, &lockfileScanError{
					category: "vendor/modules.txt escapes repository; nothing sent",
					detail:   errors.New("vendor/modules.txt symlink escapes repository"),
				}
			}
			return nil, &lockfileScanError{
				category: "vendor/modules.txt unreadable; nothing sent",
				detail:   errors.New("could not read vendor/modules.txt"),
			}
		}
		vendorRaw = vr
	}

	if len(vendorRaw) > 0 {
		for _, rawLine := range strings.Split(strings.ReplaceAll(string(vendorRaw), "\r\n", "\n"), "\n") {
			if !strings.HasPrefix(rawLine, "# ") {
				continue
			}
			f := strings.Fields(strings.TrimPrefix(rawLine, "# "))
			if len(f) >= 2 && f[1] != "=>" {
				if len(f) >= 4 && f[2] == "=>" {
					if len(f) >= 5 && strings.HasPrefix(f[4], "v") {
						c := LockfileComponent{Ecosystem: "golang", Name: f[3], Version: f[4]}
						if !seenComp[c] {
							seenComp[c] = true
							comps = append(comps, c)
						}
					} else {
						omitted++
					}
				} else if strings.HasPrefix(f[1], "v") {
					c := LockfileComponent{Ecosystem: "golang", Name: f[0], Version: f[1]}
					if !seenComp[c] {
						seenComp[c] = true
						comps = append(comps, c)
					}
				}
			} else if len(f) >= 3 && f[1] == "=>" {
				if len(f) >= 4 && strings.HasPrefix(f[3], "v") {
					c := LockfileComponent{Ecosystem: "golang", Name: f[2], Version: f[3]}
					if !seenComp[c] {
						seenComp[c] = true
						comps = append(comps, c)
					}
				} else {
					omitted++
				}
			}
		}
	} else {
		for req := range reqs {
			if mainSet[req.path] {
				continue
			}
			k := req.path + " " + req.ver
			var rep repTarget
			var ok bool
			if rep, ok = workReplaces[k]; !ok {
				if rep, ok = workReplaces[req.path]; !ok {
					if rep, ok = modReplaces[k]; !ok {
						rep, ok = modReplaces[req.path]
					}
				}
			}
			if ok {
				if rep.local {
					omitted++
				} else {
					c := LockfileComponent{Ecosystem: "golang", Name: rep.path, Version: rep.ver}
					if !seenComp[c] {
						seenComp[c] = true
						comps = append(comps, c)
					}
				}
			} else if strings.HasPrefix(req.ver, "v") {
				c := LockfileComponent{Ecosystem: "golang", Name: req.path, Version: req.ver}
				if !seenComp[c] {
					seenComp[c] = true
					comps = append(comps, c)
				}
			}
		}
	}

	// Keep stdlib first and sort remaining components deterministically.
	if len(comps) > 1 {
		rest := comps[1:]
		sort.Slice(rest, func(i, j int) bool {
			if rest[i].Name != rest[j].Name {
				return rest[i].Name < rest[j].Name
			}
			return rest[i].Version < rest[j].Version
		})
	}
	if facts == nil {
		facts = []goModFact{}
	}
	if mainModules == nil {
		mainModules = []string{}
	}

	out := struct {
		OmittedCount int                 `json:"omitted_count"`
		Components   []LockfileComponent `json:"components"`
		GoMod        []goModFact         `json:"go_mod"`
		MainModules  []string            `json:"main_modules"`
	}{
		OmittedCount: omitted,
		Components:   comps,
		GoMod:        facts,
		MainModules:  mainModules,
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

var (
	reGoSemverShort = regexp.MustCompile(`^v(0|[1-9][0-9]*)(?:\.(0|[1-9][0-9]*))?$`)
	reGoSemverFull  = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$`)
)

func isDigitsOnly(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// canonicalGoModVersion validates and canonicalizes a Go module version
// matching golang.org/x/mod/module.CanonicalVersion:
// - Accepts abbreviated vMAJOR and vMAJOR.MINOR (only without suffixes)
// - Requires full vMAJOR.MINOR.PATCH before any -prerelease or +build suffix
// - Rejects leading zeros in numeric-only prerelease identifiers (e.g. -01)
// - Discards ordinary +build metadata while preserving +incompatible
func canonicalGoModVersion(v string) (string, bool) {
	if m := reGoSemverShort.FindStringSubmatch(v); len(m) == 3 {
		minor := m[2]
		if minor == "" {
			minor = "0"
		}
		return "v" + m[1] + "." + minor + ".0", true
	}
	m := reGoSemverFull.FindStringSubmatch(v)
	if len(m) != 6 {
		return "", false
	}
	major, minor, patch, pre, build := m[1], m[2], m[3], m[4], m[5]
	if pre != "" {
		for _, id := range strings.Split(pre, ".") {
			if id == "" || (len(id) > 1 && id[0] == '0' && isDigitsOnly(id)) {
				return "", false
			}
		}
	}
	out := "v" + major + "." + minor + "." + patch
	if pre != "" {
		out += "-" + pre
	}
	if build == "incompatible" {
		out += "+incompatible"
	}
	return out, true
}

// tokenizeGoModLine lexes a single go.mod / go.work line following Go's
// modfile grammar: strips // comments outside quotes, unquotes "..." and `...`
// preserving internal whitespace, and splits '(' and ')' as standalone tokens.
func tokenizeGoModLine(line string) ([]string, error) {
	var toks []string
	i, n := 0, len(line)
	for i < n {
		for i < n && (line[i] == ' ' || line[i] == '\t' || line[i] == '\r') {
			i++
		}
		if i >= n {
			break
		}
		if i+1 < n && line[i] == '/' && line[i+1] == '/' {
			break
		}
		c := line[i]
		if c == '(' || c == ')' {
			toks = append(toks, string(c))
			i++
			continue
		}
		if c == '"' {
			start := i
			i++
			closed := false
			for i < n {
				if line[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if line[i] == '"' {
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, errors.New("unterminated quoted string")
			}
			unq, err := strconv.Unquote(line[start:i])
			if err != nil {
				return nil, fmt.Errorf("invalid quoted string: %w", err)
			}
			toks = append(toks, unq)
			continue
		}
		if c == '`' {
			start := i + 1
			i++
			closed := false
			for i < n {
				if line[i] == '`' {
					toks = append(toks, line[start:i])
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, errors.New("unterminated raw string")
			}
			continue
		}
		start := i
		for i < n {
			ch := line[i]
			if ch == ' ' || ch == '\t' || ch == '\r' || ch == '(' || ch == ')' {
				break
			}
			if ch == '/' && i+1 < n && line[i+1] == '/' {
				break
			}
			i++
		}
		toks = append(toks, line[start:i])
	}
	return toks, nil
}

func parseGoWorkUses(text string) ([]string, error) {
	var uses []string
	blockKind := ""
	for _, rawLine := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		toks, err := tokenizeGoModLine(rawLine)
		if err != nil {
			return nil, fmt.Errorf("go.work: %w", err)
		}
		if len(toks) == 0 {
			continue
		}
		if blockKind != "" {
			if len(toks) == 1 && toks[0] == ")" {
				blockKind = ""
				continue
			}
			if blockKind == "use" {
				if len(toks) != 1 || toks[0] == "" {
					return nil, errors.New("go.work has malformed use entry")
				}
				uses = append(uses, toks[0])
			}
			continue
		}
		switch toks[0] {
		case "use":
			if len(toks) == 2 && toks[1] == "(" {
				blockKind = "use"
			} else if len(toks) == 2 && toks[1] != ")" {
				uses = append(uses, toks[1])
			} else {
				return nil, errors.New("go.work has malformed use directive")
			}
		case "replace", "godebug":
			if len(toks) == 2 && toks[1] == "(" {
				blockKind = "other"
			}
		}
	}
	if blockKind != "" {
		return nil, errors.New("go.work has unterminated block")
	}
	return uses, nil
}
