package collect

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
)

// isNativeMachineStack reports whether stack is handled directly offline by
// the pure-Go machine scanners (os, homebrew) in this file.
func isNativeMachineStack(stack string) bool {
	switch strings.ToLower(strings.TrimSpace(stack)) {
	case "os", "homebrew", "brew":
		return true
	}
	return false
}

// canonicalMachineStack normalizes aliases ("brew" -> "homebrew").
func canonicalMachineStack(stack string) string {
	switch strings.ToLower(strings.TrimSpace(stack)) {
	case "os":
		return "os"
	case "homebrew", "brew":
		return "homebrew"
	default:
		return strings.ToLower(strings.TrimSpace(stack))
	}
}

var plistProductVersionRE = regexp.MustCompile(`<key>ProductVersion</key>\s*<string>([^<]+)</string>`)

// scanOSTarget detects the local operating system version offline without
// reading hostnames, usernames, or serial numbers.
func scanOSTarget() ([]byte, string, error) {
	runCmd := func(name string, args ...string) (string, error) {
		out, err := exec.Command(name, args...).Output()
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(out)), nil
	}
	comp, summary, err := detectOSFor(runtime.GOOS, readBoundedFile, runCmd)
	if err != nil {
		return nil, "", &lockfileScanError{
			category: "operating system version unreadable; nothing sent",
			detail:   err,
		}
	}
	raw, err := LockfileInventory{Components: []LockfileComponent{comp}}.MarshalProjectionJSON()
	if err != nil {
		return nil, "", err
	}
	return raw, summary, nil
}

func detectOSFor(goos string, readFile func(string) ([]byte, error), runCmd func(string, ...string) (string, error)) (LockfileComponent, string, error) {
	switch goos {
	case "darwin":
		ver := ""
		if runCmd != nil {
			if v, err := runCmd("sw_vers", "-productVersion"); err == nil {
				ver = cleanOSVersion(v)
			}
		}
		if ver == "" && readFile != nil {
			if data, err := readFile("/System/Library/CoreServices/SystemVersion.plist"); err == nil {
				if m := plistProductVersionRE.FindSubmatch(data); len(m) == 2 {
					ver = cleanOSVersion(string(m[1]))
				}
			}
		}
		if ver == "" {
			return LockfileComponent{}, "", errors.New("could not read macOS ProductVersion")
		}
		if !strings.Contains(ver, ".") {
			ver += ".0"
		}
		return LockfileComponent{Ecosystem: "os-macos", Name: "macos", Version: ver}, "macOS " + ver, nil

	case "windows":
		ver := ""
		if runCmd != nil {
			if raw, err := runCmd("cmd", "/C", "ver"); err == nil {
				ver = parseWindowsVerOutput(raw)
			}
		}
		if ver == "" {
			return LockfileComponent{}, "", errors.New("could not read Windows OS version")
		}
		return LockfileComponent{Ecosystem: "os-windows", Name: "windows", Version: ver}, "Windows " + ver, nil

	case "linux":
		ver := ""
		if readFile != nil {
			if data, err := readFile("/proc/sys/kernel/osrelease"); err == nil {
				ver = cleanOSVersion(string(data))
			}
		}
		if ver == "" && runCmd != nil {
			if v, err := runCmd("uname", "-r"); err == nil {
				ver = cleanOSVersion(v)
			}
		}
		if ver == "" {
			return LockfileComponent{}, "", errors.New("could not read Linux kernel release")
		}
		return LockfileComponent{Ecosystem: "os-linux-kernel", Name: "linux-kernel", Version: ver}, "Linux kernel " + ver, nil

	default:
		return LockfileComponent{}, "", fmt.Errorf("operating system scanning is supported on macOS, Windows, and Linux (got %s)", goos)
	}
}

func cleanOSVersion(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) > 128 {
		return ""
	}
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || r == '.' || r == '_' || r == '+' || r == '~' || r == '-') {
			return ""
		}
	}
	return s
}

func parseWindowsVerOutput(raw string) string {
	// Example: "Microsoft Windows [Version 10.0.26100.2605]"
	_, after, ok := strings.Cut(raw, "[")
	if !ok {
		return ""
	}
	inside, _, ok := strings.Cut(after, "]")
	if !ok {
		return ""
	}
	inside = strings.TrimSpace(inside)
	// Strip localized leading word before the numeric version (e.g. "Version ").
	if idx := strings.LastIndexByte(inside, ' '); idx >= 0 {
		inside = inside[idx+1:]
	}
	return cleanOSVersion(inside)
}

type brewEntry struct {
	Name    string
	Version string
	IsCask  bool
	Tap     string
}

// defaultHomebrewPrefixes returns the standard macOS Homebrew installation roots.
func defaultHomebrewPrefixes() []string {
	return []string{"/opt/homebrew", "/usr/local"}
}

// hasLocalHomebrew reports whether any standard Homebrew Cellar or Caskroom
// directory exists on this machine.
func hasLocalHomebrew() bool {
	for _, p := range defaultHomebrewPrefixes() {
		if fi, err := os.Stat(filepath.Join(p, "Cellar")); err == nil && fi.IsDir() {
			return true
		}
		if fi, err := os.Stat(filepath.Join(p, "Caskroom")); err == nil && fi.IsDir() {
			return true
		}
	}
	return false
}

// scanHomebrewTarget reads Homebrew formulae and casks directly from local
// Cellar and Caskroom directories without shelling out to `brew`.
// It emits minimal CycloneDX JSON with `pkg:brew/` purls
// and `?tap=` qualifiers so Project()'s classifyBrew applies exact tap and
// version hold rules.
func scanHomebrewTarget(prefixes ...string) ([]byte, string, error) {
	if len(prefixes) == 0 {
		prefixes = defaultHomebrewPrefixes()
	}
	entries, err := readLocalHomebrew(prefixes)
	if err != nil {
		return nil, "", &lockfileScanError{
			category: "homebrew directory unreadable; previous inventory kept",
			detail:   err,
		}
	}
	if len(entries) == 0 {
		return nil, "", &lockfileScanError{
			category: "no Homebrew Cellar or Caskroom packages found; nothing sent",
			detail:   errors.New("no Homebrew formulae or casks found in /opt/homebrew or /usr/local"),
		}
	}

	type cdxComp struct {
		Type    string `json:"type"`
		Name    string `json:"name"`
		Version string `json:"version"`
		Purl    string `json:"purl"`
	}
	type cdxDoc struct {
		BOMFormat   string    `json:"bomFormat"`
		SpecVersion string    `json:"specVersion"`
		Components  []cdxComp `json:"components"`
	}

	doc := cdxDoc{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.5",
		Components:  make([]cdxComp, 0, len(entries)),
	}
	formulae, casks := 0, 0
	for _, e := range entries {
		var p string
		if e.IsCask {
			casks++
			p = "pkg:brew/cask/" + url.PathEscape(e.Name) + "@" + url.PathEscape(e.Version)
		} else {
			formulae++
			p = "pkg:brew/" + url.PathEscape(e.Name) + "@" + url.PathEscape(e.Version)
		}
		if e.Tap != "" {
			p += "?tap=" + e.Tap
		}
		doc.Components = append(doc.Components, cdxComp{
			Type:    "library",
			Name:    e.Name,
			Version: e.Version,
			Purl:    p,
		})
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, "", err
	}
	summary := fmt.Sprintf("Homebrew (%d formulae, %d casks)", formulae, casks)
	return append(raw, '\n'), summary, nil
}

func readLocalHomebrew(prefixes []string) ([]brewEntry, error) {
	var out []brewEntry
	seen := map[string]bool{}
	add := func(e brewEntry) {
		k := fmt.Sprintf("%v\x00%s\x00%s", e.IsCask, e.Name, e.Version)
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, e)
	}
	for _, prefix := range prefixes {
		cellar := filepath.Join(prefix, "Cellar")
		if ok, err := checkOptionalDir(cellar); err != nil {
			return nil, err
		} else if ok {
			if err := readBrewCellar(cellar, add); err != nil {
				return nil, err
			}
		}
		caskroom := filepath.Join(prefix, "Caskroom")
		if ok, err := checkOptionalDir(caskroom); err != nil {
			return nil, err
		} else if ok {
			if err := readBrewCaskroom(caskroom, add); err != nil {
				return nil, err
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsCask != out[j].IsCask {
			return !out[i].IsCask
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	return out, nil
}

// checkOptionalDir distinguishes an absent optional prefix directory (false, nil)
// from an unreadable existing path (false, err) so partial scans fail closed
// and preserve the previous inventory.
func checkOptionalDir(path string) (bool, error) {
	fi, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	return fi.IsDir(), nil
}

func readBrewCellar(cellar string, add func(brewEntry)) error {
	formulae, err := os.ReadDir(cellar)
	if err != nil {
		return err
	}
	for _, f := range formulae {
		name := f.Name()
		if !f.IsDir() || strings.HasPrefix(name, ".") {
			continue
		}
		fPath := filepath.Join(cellar, name)
		versions, err := os.ReadDir(fPath)
		if err != nil {
			return err
		}
		for _, v := range versions {
			ver := v.Name()
			if !v.IsDir() || strings.HasPrefix(ver, ".") {
				continue
			}
			tap := readBrewReceiptTap(filepath.Join(fPath, ver, "INSTALL_RECEIPT.json"))
			add(brewEntry{Name: name, Version: ver, IsCask: false, Tap: tap})
		}
	}
	return nil
}

func readBrewCaskroom(caskroom string, add func(brewEntry)) error {
	casks, err := os.ReadDir(caskroom)
	if err != nil {
		return err
	}
	for _, c := range casks {
		name := c.Name()
		if !c.IsDir() || strings.HasPrefix(name, ".") {
			continue
		}
		cPath := filepath.Join(caskroom, name)
		children, err := os.ReadDir(cPath)
		if err != nil {
			return err
		}
		tap, err := readCaskTap(filepath.Join(cPath, ".metadata"))
		if err != nil {
			return err
		}
		for _, ch := range children {
			ver := ch.Name()
			if strings.HasPrefix(ver, ".") {
				continue
			}
			add(brewEntry{Name: name, Version: ver, IsCask: true, Tap: tap})
		}
	}
	return nil
}

var brewTapPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._-]*$`)

func readBrewReceiptTap(path string) string {
	data, err := readBoundedFile(path)
	if err != nil {
		return ""
	}
	var doc struct {
		Tap    string `json:"tap"`
		Source struct {
			Tap string `json:"tap"`
		} `json:"source"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return ""
	}
	tap := strings.ToLower(strings.TrimSpace(doc.Source.Tap))
	if tap == "" {
		tap = strings.ToLower(strings.TrimSpace(doc.Tap))
	}
	if !brewTapPattern.MatchString(tap) {
		return ""
	}
	return tap
}

// readCaskTap looks for INSTALL_RECEIPT.json or metadata JSON inside a cask's
// .metadata directory (bounded depth <= 4). Returns ("", nil) if .metadata is
// absent or records no valid tap (so Project() holds unverified casks locally),
// and propagates directory enumeration errors so unreadable metadata
// fails closed.
func readCaskTap(metaDir string) (string, error) {
	ok, err := checkOptionalDir(metaDir)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", nil
	}
	if tap := readBrewReceiptTap(filepath.Join(metaDir, "INSTALL_RECEIPT.json")); tap != "" {
		return tap, nil
	}
	type frame struct {
		dir   string
		depth int
	}
	queue := []frame{{dir: metaDir, depth: 0}}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		entries, err := os.ReadDir(cur.dir)
		if err != nil {
			return "", err
		}
		for _, e := range entries {
			p := filepath.Join(cur.dir, e.Name())
			if e.IsDir() {
				if cur.depth < 4 {
					queue = append(queue, frame{dir: p, depth: cur.depth + 1})
				}
				continue
			}
			if strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
				if tap := readBrewReceiptTap(p); tap != "" {
					return tap, nil
				}
			}
		}
	}
	return "", nil
}

// refreshMachineInventoryLocked acquires the source spool lock, verifies
// source-ID ownership, and writes a fresh offline OS or Homebrew inventory into
// cfg.Input.
func refreshMachineInventoryLocked(stack, cfgPath string, cfg Config) (string, error) {
	sp, err := openSpool(cfg.Spool)
	if err != nil {
		return "", err
	}
	defer sp.close()
	st, err := sp.state()
	if err != nil {
		return "", err
	}
	if st.Source != "" && st.Source != cfg.Source {
		return "", errOther
	}
	return refreshMachineInventory(stack, cfgPath, cfg)
}

func refreshMachineInventory(stack, cfgPath string, cfg Config) (string, error) {
	st := canonicalMachineStack(stack)
	if st == "os" && cfg.Format != "" && cfg.Format != "projection" {
		return "", &lockfileScanError{
			category: "source format mismatch; nothing sent",
			detail:   fmt.Errorf("os scan requires a projection source config (format %q cannot be overwritten)", cfg.Format),
		}
	}
	if st == "homebrew" && cfg.Format != "" && cfg.Format != "cyclonedx" {
		return "", &lockfileScanError{
			category: "source format mismatch; nothing sent",
			detail:   fmt.Errorf("homebrew scan requires a CycloneDX or auto-format source config (format %q cannot be overwritten)", cfg.Format),
		}
	}
	if !pathWithinDir(cfg.Input, filepath.Dir(cfgPath)) {
		return "", &lockfileScanError{
			category: "source input path is outside the source folder; nothing sent",
			detail:   errors.New("machine scan refuses to overwrite an input path outside the source folder"),
		}
	}
	var (
		raw     []byte
		summary string
		err     error
	)
	switch st {
	case "os":
		raw, summary, err = scanOSTarget()
	case "homebrew":
		raw, summary, err = scanHomebrewTarget()
	default:
		return "", fmt.Errorf("collect: unsupported machine stack %q", stack)
	}
	if err != nil {
		return "", err
	}
	if err := writeAtomicFile(cfg.Input, raw, 0o600); err != nil {
		return "", &lockfileScanError{
			category: "could not write machine inventory; nothing sent",
			detail:   errors.New("could not write machine inventory"),
		}
	}
	return summary, nil
}
