package collect

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const maxLocalManifestBytes = 4 << 20

var errLocalManifestUnreadable = errors.New("collect: local workspace manifest could not be safely inspected; nothing sent")

// readLocalManifestWithin reads a workspace manifest strictly confined inside
// dir with O_NONBLOCK FIFO refusal. Truly missing manifests return (nil, false, nil);
// absolute in-root symlinks are verified to resolve within dir and reopened via
// os.OpenRoot; escaping symlinks, FIFOs, oversized files, or unreadable existing
// manifests fail closed so private workspace packages are never silently sent
// as public rows.
func readLocalManifestWithin(dir, rel string, maxBytes int64) ([]byte, bool, error) {
	full := filepath.Join(dir, rel)
	linfo, lerr := os.Lstat(full)
	if lerr != nil {
		if errors.Is(lerr, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, errLocalManifestUnreadable
	}
	if linfo.IsDir() {
		return nil, false, errLocalManifestUnreadable
	}
	data, err := readBoundedRelWithinRoot(dir, rel, maxBytes)
	if err == nil {
		if len(data) == 0 {
			return nil, false, nil
		}
		return data, true, nil
	}
	if errors.Is(err, errRepoEscape) && linfo.Mode()&os.ModeSymlink != 0 {
		absRoot, rerr1 := resolveRepoRoot(dir)
		resolved, rerr2 := filepath.EvalSymlinks(full)
		if rerr1 == nil && rerr2 == nil && pathWithinDir(resolved, absRoot) {
			if relResolved, rerr3 := filepath.Rel(absRoot, resolved); rerr3 == nil {
				data2, err2 := readBoundedRelWithinRoot(absRoot, relResolved, maxBytes)
				if err2 == nil {
					if len(data2) == 0 {
						return nil, false, nil
					}
					return data2, true, nil
				}
			}
		}
		return nil, false, errLocalManifestUnreadable
	}
	return nil, false, errLocalManifestUnreadable
}

// detectLocalWorkspaceSubjects reads immediate project manifest files in dir
// (package.json, pyproject.toml, uv.lock, poetry.lock, pdm.lock, go.mod,
// Cargo.toml) and returns normalized lowercase "ecosystem/name" identities for
// the directory's own application/workspace packages.
func detectLocalWorkspaceSubjects(dir string) map[string]bool {
	subs, err := detectLocalWorkspaceSubjectsChecked(dir)
	if err != nil {
		return nil
	}
	return subs
}

// detectLocalWorkspaceSubjectsChecked behaves like detectLocalWorkspaceSubjects
// but returns errLocalManifestUnreadable if an existing manifest file cannot be
// safely inspected (escaping symlink, FIFO, oversized, or permission error),
// failing closed rather than dropping workspace privacy holds.
func detectLocalWorkspaceSubjectsChecked(dir string) (map[string]bool, error) {
	subs, _, err := detectLocalWorkspaceSubjectsWithPresence(dir)
	return subs, err
}

// detectLocalWorkspaceSubjectsWithPresence inspects immediate project manifest
// files in dir, returning detected local workspace subjects and whether any
// known project manifest file was present in dir.
func detectLocalWorkspaceSubjectsWithPresence(dir string) (map[string]bool, bool, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, false, nil
	}
	out := map[string]bool{}
	foundManifest := false
	add := func(eco, name string) {
		n := strings.TrimSpace(name)
		if eco == "" || n == "" {
			return
		}
		if eco == "pypi" {
			n = pep503Normalize(n)
		} else {
			n = strings.ToLower(n)
		}
		if n != "" {
			out[eco+"/"+n] = true
		}
	}

	// 1. package.json (root npm package name)
	if b, ok, err := readLocalManifestWithin(dir, "package.json", maxLocalManifestBytes); err != nil {
		return nil, false, err
	} else if ok {
		foundManifest = true
		var pkg struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(b, &pkg) == nil && pkg.Name != "" {
			add("npm", pkg.Name)
		}
	}

	// 2. pyproject.toml ([project] name or [tool.poetry] name)
	if b, ok, err := readLocalManifestWithin(dir, "pyproject.toml", maxLocalManifestBytes); err != nil {
		return nil, false, err
	} else if ok {
		foundManifest = true
		section := ""
		for _, raw := range strings.Split(string(b), "\n") {
			line := stripLocalTOMLComment(raw)
			if line == "" {
				continue
			}
			if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
				section = strings.TrimSpace(line[1 : len(line)-1])
				continue
			}
			if section == "project" || section == "tool.poetry" {
				if val, ok := parseTOMLStringKV(line, "name"); ok {
					add("pypi", val)
				}
			}
		}
	}

	// 3. uv.lock / poetry.lock / pdm.lock local/virtual/editable workspace packages
	for _, lockName := range []string{"uv.lock", "poetry.lock", "pdm.lock"} {
		if b, ok, err := readLocalManifestWithin(dir, lockName, maxLocalManifestBytes); err != nil {
			return nil, false, err
		} else if ok {
			foundManifest = true
			for _, name := range extractLocalPythonLockSubjects(string(b)) {
				add("pypi", name)
			}
		}
	}

	// 4. go.mod (module path)
	if b, ok, err := readLocalManifestWithin(dir, "go.mod", maxLocalManifestBytes); err != nil {
		return nil, false, err
	} else if ok {
		foundManifest = true
		for _, raw := range strings.Split(string(b), "\n") {
			line := strings.TrimSpace(raw)
			if i := strings.Index(line, "//"); i >= 0 {
				line = strings.TrimSpace(line[:i])
			}
			if rest, ok := strings.CutPrefix(line, "module "); ok {
				mod := strings.Trim(strings.TrimSpace(rest), `"'`)
				if mod != "" {
					add("golang", mod)
				}
				break
			}
		}
	}

	// 5. Cargo.toml ([package] name)
	if b, ok, err := readLocalManifestWithin(dir, "Cargo.toml", maxLocalManifestBytes); err != nil {
		return nil, false, err
	} else if ok {
		foundManifest = true
		section := ""
		for _, raw := range strings.Split(string(b), "\n") {
			line := stripLocalTOMLComment(raw)
			if line == "" {
				continue
			}
			if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
				section = strings.TrimSpace(line[1 : len(line)-1])
				continue
			}
			if section == "package" {
				if val, ok := parseTOMLStringKV(line, "name"); ok {
					add("cargo", val)
				}
			}
		}
	}

	if len(out) == 0 {
		return nil, foundManifest, nil
	}
	return out, foundManifest, nil
}

func pep503Normalize(name string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		if r == '-' || r == '_' || r == '.' {
			if !prevDash {
				b.WriteByte('-')
				prevDash = true
			}
		} else {
			b.WriteRune(r)
			prevDash = false
		}
	}
	return strings.Trim(b.String(), "-")
}

func stripLocalTOMLComment(raw string) string {
	s := strings.TrimSpace(raw)
	inSingle, inDouble := false, false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle && (i == 0 || s[i-1] != '\\') {
				inDouble = !inDouble
			}
		case '#':
			if !inSingle && !inDouble {
				return strings.TrimSpace(s[:i])
			}
		}
	}
	return s
}

func parseTOMLStringKV(line, key string) (string, bool) {
	rest, ok := strings.CutPrefix(line, key)
	if !ok {
		return "", false
	}
	if len(rest) > 0 && rest[0] != ' ' && rest[0] != '\t' && rest[0] != '=' {
		return "", false
	}
	rest = strings.TrimSpace(rest)
	rest, ok = strings.CutPrefix(rest, "=")
	if !ok {
		return "", false
	}
	val := strings.TrimSpace(rest)
	if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
		return val[1 : len(val)-1], true
	}
	return "", false
}

func extractLocalPythonLockSubjects(content string) []string {
	var out []string
	var pkgName string
	inPkg := false
	inSrc := false
	isLocal := false

	flush := func() {
		if inPkg && pkgName != "" && isLocal {
			out = append(out, pkgName)
		}
		pkgName = ""
		isLocal = false
	}

	for _, raw := range strings.Split(content, "\n") {
		line := stripLocalTOMLComment(raw)
		if line == "" {
			continue
		}
		if line == "[[package]]" {
			flush()
			inPkg = true
			inSrc = false
			continue
		}
		if line == "[package.source]" {
			inSrc = true
			continue
		}
		if strings.HasPrefix(line, "[") {
			if !strings.HasPrefix(line, "[package.") && !strings.HasPrefix(line, "[[package.") {
				flush()
				inPkg = false
			}
			inSrc = false
			continue
		}
		if !inPkg {
			continue
		}
		if inSrc {
			if v, ok := parseTOMLStringKV(line, "type"); ok {
				lv := strings.ToLower(v)
				if lv == "directory" || lv == "file" || lv == "path" || lv == "virtual" || lv == "editable" {
					isLocal = true
				}
			}
			if _, ok := parseTOMLStringKV(line, "virtual"); ok {
				isLocal = true
			}
			if _, ok := parseTOMLStringKV(line, "directory"); ok {
				isLocal = true
			}
			if _, ok := parseTOMLStringKV(line, "path"); ok {
				isLocal = true
			}
			if _, ok := parseTOMLStringKV(line, "file"); ok {
				isLocal = true
			}
			if strings.HasPrefix(line, "editable") && strings.Contains(line, "=") && !strings.Contains(line, "false") {
				isLocal = true
			}
			continue
		}
		if v, ok := parseTOMLStringKV(line, "name"); ok {
			pkgName = v
		} else if strings.HasPrefix(line, "source") {
			rest := strings.TrimSpace(strings.TrimPrefix(line, "source"))
			if strings.HasPrefix(rest, "=") {
				rhs := strings.TrimSpace(strings.TrimPrefix(rest, "="))
				if hasInlineTOMLLocalKey(rhs) {
					isLocal = true
				}
			}
		} else if _, ok := parseTOMLStringKV(line, "path"); ok {
			isLocal = true
		} else if isTOMLEditableTrue(line) {
			isLocal = true
		}
	}
	flush()
	return out
}

func isTOMLEditableTrue(line string) bool {
	if !strings.HasPrefix(line, "editable") {
		return false
	}
	rest := strings.TrimSpace(strings.TrimPrefix(line, "editable"))
	if !strings.HasPrefix(rest, "=") {
		return false
	}
	val := strings.TrimSpace(strings.TrimPrefix(rest, "="))
	val = strings.Trim(val, `"'`)
	return val != "" && !strings.EqualFold(val, "false")
}

// hasInlineTOMLLocalKey inspects a TOML inline table `{ k = v, ... }` outside
// quoted values so URLs like files.pythonhosted.org or virtualenv.git never
// trigger false positives.
func hasInlineTOMLLocalKey(rhs string) bool {
	rhs = strings.TrimSpace(rhs)
	if !strings.HasPrefix(rhs, "{") {
		return false
	}
	if end := strings.LastIndex(rhs, "}"); end > 0 {
		rhs = rhs[1:end]
	} else {
		rhs = rhs[1:]
	}
	// Split top-level comma-separated key=value pairs while respecting quotes.
	var parts []string
	start := 0
	var quote byte
	escaped := false
	for i := 0; i < len(rhs); i++ {
		ch := rhs[i]
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' && quote == '"' {
				escaped = true
			} else if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
		} else if ch == ',' {
			parts = append(parts, rhs[start:i])
			start = i + 1
		}
	}
	parts = append(parts, rhs[start:])
	for _, part := range parts {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		switch key {
		case "virtual", "directory", "path", "file":
			return true
		case "editable":
			val = strings.Trim(val, `"'`)
			if val != "" && !strings.EqualFold(val, "false") {
				return true
			}
		}
	}
	return false
}

// isSBOMAppSubjectPURL returns true when an SBOM component PURL belongs to a
// package ecosystem that can represent a scanned repo's own root application
// (never OS/distro or Homebrew packages).
func isSBOMAppSubjectPURL(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return false
	}
	lower := strings.ToLower(raw)
	if !strings.HasPrefix(lower, "pkg:") {
		return false
	}
	rest := strings.TrimPrefix(lower, "pkg:")
	typ, _, ok := strings.Cut(rest, "/")
	if !ok {
		return false
	}
	switch typ {
	case "brew", "deb", "apk", "rpm", "alpm", "oci", "docker", "generic":
		return false
	default:
		return true
	}
}

func sbomLocalSubjects(o options, cfg Config) map[string]bool {
	subs, _ := sbomLocalSubjectsChecked(o, cfg)
	return subs
}

func sbomLocalSubjectsChecked(o options, cfg Config) (map[string]bool, error) {
	subs, _, _, _, err := sbomLocalSubjectsWithPresence(o, cfg)
	return subs, err
}

func sbomLocalSubjectsWithPresence(o options, cfg Config) (subs map[string]bool, scannedDir string, manifestFound bool, pipedStdin bool, err error) {
	if cfg.Format == "go-binary" || cfg.Format == "projection" {
		return nil, "", false, false, nil
	}
	if cfg.Input == "-" || o.file == "-" {
		pipedStdin = true
		dir := strings.TrimSpace(o.repo)
		if dir != "" {
			dir = absPath(dir)
			info, serr := os.Stat(dir)
			if serr != nil || !info.IsDir() {
				return nil, dir, false, true, fmt.Errorf("collect: --repo directory not found: %s", o.repo)
			}
			subs, manifestFound, err = detectLocalWorkspaceSubjectsWithPresence(dir)
			return subs, dir, manifestFound, true, err
		}
		if cwd, werr := os.Getwd(); werr == nil {
			subs, manifestFound, err = detectLocalWorkspaceSubjectsWithPresence(cwd)
			return subs, cwd, manifestFound, true, err
		}
		return nil, "", false, true, nil
	}
	if strings.TrimSpace(o.repo) != "" && o.stack == "sbom" {
		dir := absPath(o.repo)
		info, serr := os.Stat(dir)
		if serr != nil || !info.IsDir() {
			return nil, dir, false, false, fmt.Errorf("collect: --repo directory not found: %s", o.repo)
		}
		subs, manifestFound, err = detectLocalWorkspaceSubjectsWithPresence(dir)
		return subs, dir, manifestFound, false, err
	}
	if o.file != "" {
		dir := filepath.Dir(o.file)
		subs, manifestFound, err = detectLocalWorkspaceSubjectsWithPresence(dir)
		return subs, dir, manifestFound, false, err
	}
	if cfg.Input != "" {
		dir := filepath.Dir(cfg.Input)
		subs, manifestFound, err = detectLocalWorkspaceSubjectsWithPresence(dir)
		return subs, dir, manifestFound, false, err
	}
	return nil, "", false, false, nil
}

func sbomLocalSubjectsForTargets(targets []discoveredTarget) map[string]bool {
	subs, _ := sbomLocalSubjectsForTargetsChecked(targets)
	return subs
}

func sbomLocalSubjectsForTargetsChecked(targets []discoveredTarget) (map[string]bool, error) {
	var merged map[string]bool
	for _, t := range targets {
		if t.Stack != "sbom" || strings.TrimSpace(t.Path) == "" {
			continue
		}
		subs, err := detectLocalWorkspaceSubjectsChecked(filepath.Dir(t.Path))
		if err != nil {
			return nil, err
		}
		if len(subs) == 0 {
			continue
		}
		if merged == nil {
			merged = map[string]bool{}
		}
		for k := range subs {
			merged[k] = true
		}
	}
	return merged, nil
}

func sbomLocalSubjectsForSavedTargets(targets []savedTarget) map[string]bool {
	subs, _ := sbomLocalSubjectsForSavedTargetsChecked(targets)
	return subs
}

func sbomLocalSubjectsForSavedTargetsChecked(targets []savedTarget) (map[string]bool, error) {
	var merged map[string]bool
	for _, t := range targets {
		if t.Stack != "sbom" || strings.TrimSpace(t.Path) == "" {
			continue
		}
		subs, err := detectLocalWorkspaceSubjectsChecked(filepath.Dir(t.Path))
		if err != nil {
			return nil, err
		}
		if len(subs) == 0 {
			continue
		}
		if merged == nil {
			merged = map[string]bool{}
		}
		for k := range subs {
			merged[k] = true
		}
	}
	return merged, nil
}
