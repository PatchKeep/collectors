package collect

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
)

// The setup file: what the console's Download setup saves
// for one source. `patchkeep collect --setup FILE [--dir DIR]` turns it into
// the source's folder, ~/.patchkeep/<folder>/ unless --dir names another:
// source.token and inbound-ca.pem (0600, replaced), and source.json (0600,
// written only when absent, so the owner's private patterns and input
// survive a new token). A folder whose source.json names another source is
// refused. FILE holds the token, so it is removed once the folder is ready.
type setupFile struct {
	Version     int    `json:"patchkeep_setup"`
	Folder      string `json:"folder"`
	ProjectName string `json:"project_name,omitempty"`
	SourceName  string `json:"source_name,omitempty"`
	Source      string `json:"source"`
	URL         string `json:"url"`
	Token       string `json:"token"`
	CA          string `json:"ca_pem"`
}

var folderPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$`)

var (
	errSetupUsage = errors.New("collect: usage: patkp collect --setup FILE [--dir DIR]")
	errSetupFile  = errors.New("collect: setup file unreadable or malformed; nothing written")
	errSetupDir   = errors.New("collect: the folder could not be created or is not a private directory; nothing written")
	errSetupOther = errors.New("collect: this folder belongs to another source; nothing written")
)

// folderOfSource is a folder under parent whose source.json names source,
// or "".
func folderOfSource(parent, source string) string {
	entries, err := os.ReadDir(parent)
	if err != nil {
		return ""
	}
	for _, e := range entries {
		if !e.IsDir() || e.Name() == "bin" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(parent, e.Name(), SetupConfig))
		if err != nil || len(data) > 64<<10 {
			continue
		}
		var c Config
		if strictJSON(data, &c) == nil && c.Source == source {
			return filepath.Join(parent, e.Name())
		}
	}
	return ""
}

// errSetupMoved: this source already has a folder under another name.
var errSetupMoved = errors.New("collect: this source already has a folder under another name; nothing written")

type setupMoved struct{ from, to string }

func (e setupMoved) Error() string {
	return "collect: this source already has a folder, " + filepath.Base(e.from) + ", with your source.json, private patterns and choices; the console now names it " +
		filepath.Base(e.to) + ". Nothing written. Rename the folder, then run this setup again"
}

func (e setupMoved) Is(target error) bool { return target == errSetupMoved }

// setupOther is errSetupOther with the two sources' ID starts.
type setupOther struct{ folder, file string }

func (e setupOther) Error() string {
	return "collect: this folder belongs to source " + e.folder + "…, and the setup file is for source " + e.file +
		"…; nothing written. Commands that name this folder would send to " + e.folder + "…, not to " + e.file +
		"…. Each source's console page names its own folder (it ends in the source ID's first eight characters): download the setup from the right page, or pass --dir with a new folder and use that folder in every command"
}

func (e setupOther) Is(target error) bool { return target == errSetupOther }

// Setup names the files a setup writes, relative to its folder.
const (
	SetupToken  = "source.token"
	SetupCA     = "inbound-ca.pem"
	SetupConfig = "source.json"
)

func runSetup(args []string, d *display) error {
	fs := flag.NewFlagSet("collect", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	file := fs.String("setup", "", "")
	dir := fs.String("dir", "", "")
	fs.Bool("plain", false, "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writeCollectHelp(d.w)
			return nil
		}
		return usageError(errSetupUsage, err, args)
	}
	if fs.NArg() != 0 || *file == "" {
		return errSetupUsage
	}
	d.Title("setup", "")
	d.Steps(2)
	d.Step("Checking the setup file", tilde(absPath(*file)))
	s, err := readSetup(*file)
	if err != nil {
		return err
	}
	host := s.URL
	if u, err := url.Parse(s.URL); err == nil {
		host = u.Host
	}
	d.OK("source %s…, PatchKeep at %s", s.Source[:8], host)
	target, cfgPath, kept, err := applySetup(s, *dir)
	if err != nil {
		return err
	}
	removed := os.Remove(*file) == nil
	d.Step("Writing the source's folder", "readable only by you")
	if kept {
		d.OK("set up %s: replaced source.token and inbound-ca.pem; kept your source.json", target)
	} else {
		d.OK("set up %s: source.json, source.token, inbound-ca.pem", target)
	}
	if removed {
		d.OK("removed the setup file, which held the token")
	} else {
		d.Note("could not remove the setup file; delete it: it holds the token")
	}
	pkDir := ""
	if *dir == "" {
		pkDir = filepath.Dir(target)
	} else if home, herr := os.UserHomeDir(); herr == nil && home != "" {
		pkDir = filepath.Join(home, ".patkp")
	}
	binPath, helperPath := ensureInstalledTools(pkDir)
	if binPath != "" && helperPath != "" {
		d.OK("tools ready in %s (%s and patkp-inventory.sh)", tilde(filepath.Join(pkDir, "bin")), installedBinaryName())
	} else if helperPath != "" {
		d.OK("tools ready in %s (patkp-inventory.sh)", tilde(filepath.Join(pkDir, "bin")))
	}
	cfg := cfgPath
	useCollector := self()
	if binPath != "" {
		useCollector = binPath
	}
	helper := helperPath
	if helper == "" {
		helper = filepath.Join(filepath.Dir(useCollector), "patkp-inventory.sh")
	}
	if _, err := os.Stat(helper); err == nil {
		d.Next(nextStep{say: "From your repository's folder, check what would be sent (nothing is sent):",
			cmds: [][]string{{helper, "--collector", useCollector, "--config", cfg, "--repo", "."}}})
	} else {
		d.Next(nextStep{say: "Write the inventory as the console shows, then check what would be sent (nothing is sent):",
			cmds: [][]string{{useCollector, "collect", "--config", cfg, "--review"}}})
	}
	return nil
}

// checkPrivateDir is a package-internal hook defaulting to verifyPrivateDir so
// unit tests can exercise private-directory verification failures cleanly.
var checkPrivateDir = verifyPrivateDir

// preflightPrivateSourceDir verifies that a new private source directory can be
// created under parent (defaulting to ~/.patchkeep), passes verifyPrivateDir,
// and supports atomic file writes BEFORE provisionCLISource calls the server to
// allocate a source or spend an add-only grant slot.
func preflightPrivateSourceDir(parent string) error {
	if parent == "" {
		home, herr := os.UserHomeDir()
		if herr != nil || home == "" {
			return errSetupDir
		}
		parent = filepath.Join(home, ".patkp")
	}
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return errSetupDir
	}
	if pinfo, lerr := os.Lstat(parent); lerr != nil || !pinfo.IsDir() || pinfo.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return errSetupDir
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return errSetupDir
	}
	probeDir := filepath.Join(parent, ".preflight-"+hex.EncodeToString(rnd[:]))
	if err := mkdirPrivate(probeDir); err != nil {
		return errSetupDir
	}
	defer os.RemoveAll(probeDir)
	if info, lerr := os.Lstat(probeDir); lerr != nil || !checkPrivateDir(probeDir, info) {
		return errSetupDir
	}
	if err := writeAtomic(filepath.Join(probeDir, ".probe"), []byte("ok\n")); err != nil {
		return errSetupDir
	}
	return nil
}

// applySetup validates s and writes its private source folder (mode 700)
// and files (mode 600), preserving an existing source.json when rotating.
func applySetup(s setupFile, dir string) (target, cfgPath string, kept bool, err error) {
	if err = validateSetup(s); err != nil {
		return "", "", false, err
	}
	target = dir
	if target == "" {
		home, herr := os.UserHomeDir()
		if herr != nil || home == "" {
			return "", "", false, errSetupDir
		}
		parent := filepath.Join(home, ".patkp")
		if err = os.MkdirAll(parent, 0o700); err != nil {
			return "", "", false, errSetupDir
		}
		target = filepath.Join(parent, s.Folder)
		// A source set up before folders carried the ID's start has its
		// folder, with its private patterns and choices, under its old
		// name. A new folder would start with an empty source.json, so
		// names those patterns held would look public: refuse and say how
		// to move it.
		if _, statErr := os.Stat(target); errors.Is(statErr, os.ErrNotExist) {
			if old := folderOfSource(parent, s.Source); old != "" {
				return "", "", false, setupMoved{from: old, to: target}
			}
		}
	}
	if err = mkdirPrivate(target); err != nil && !errors.Is(err, os.ErrExist) {
		return "", "", false, errSetupDir
	}
	// Never write through a link, and never into a folder others can read.
	if info, lerr := os.Lstat(target); lerr != nil || !checkPrivateDir(target, info) {
		return "", "", false, errSetupDir
	}
	cfgPath = filepath.Join(target, SetupConfig)
	if data, rerr := os.ReadFile(cfgPath); rerr == nil {
		var c Config
		if len(data) > 64<<10 || strictJSON(data, &c) != nil {
			return "", "", false, errConfig
		}
		if c.Source != s.Source {
			return "", "", false, setupOther{folder: c.Source[:8], file: s.Source[:8]}
		}
		kept = true
	} else if !errors.Is(rerr, os.ErrNotExist) {
		return "", "", false, errConfig
	}
	if err = writeAtomic(filepath.Join(target, SetupToken), []byte(s.Token+"\n")); err != nil {
		return "", "", false, err
	}
	if err = writeAtomic(filepath.Join(target, SetupCA), []byte(s.CA)); err != nil {
		return "", "", false, err
	}
	if !kept {
		cfg, _ := json.MarshalIndent(Config{Source: s.Source, URL: s.URL, CA: SetupCA, Token: SetupToken, Spool: "spool",
			Input: "inventory.json", Format: "", Private: []string{}, Consent: "consent.json"}, "", "  ")
		if err = writeAtomic(cfgPath, append(cfg, '\n')); err != nil {
			return "", "", false, err
		}
	}
	// Persist optional local display labels (b) into meta.json (0600,
	// never sent to PatchKeep) while preserving any existing scan history.
	projName := truncateName(cleanNamePart(s.ProjectName))
	srcName := truncateName(cleanNamePart(s.SourceName))
	if projName != "" || srcName != "" {
		meta := loadSourceMeta(target)
		if projName != "" {
			meta.ProjectName = projName
		}
		if srcName != "" {
			meta.SourceName = srcName
		}
		saveSourceMeta(target, meta)
	}
	return target, cfgPath, kept, nil
}

func validateSetup(s setupFile) error {
	if s.Version != 1 || !folderPattern.MatchString(s.Folder) || s.Folder == "bin" ||
		!sourcePattern.MatchString(s.Source) || !tokenPattern.MatchString(s.Token) || len(s.CA) > 16<<10 ||
		len(s.ProjectName) > 256 || len(s.SourceName) > 256 ||
		!x509.NewCertPool().AppendCertsFromPEM([]byte(s.CA)) {
		return errSetupFile
	}
	u, err := url.Parse(s.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return errSetupFile
	}
	return nil
}

func readSetup(file string) (setupFile, error) {
	var s setupFile
	info, err := os.Stat(file)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 64<<10 {
		return s, errSetupFile
	}
	data, err := os.ReadFile(file)
	if err != nil || strictJSON(data, &s) != nil || validateSetup(s) != nil {
		return setupFile{}, errSetupFile
	}
	return s, nil
}
