package collect

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	eco "github.com/PatchKeep/collectors/internal/ecosystem"
	"github.com/PatchKeep/collectors/internal/reportwire"
)

// Run is `patchkeep collect`, undecorated, writing to out. It returns a
// fixed error; neither carries a path, host, token or package name, except
// that the review lists held identities so the owner can choose.
func Run(ctx context.Context, args []string, out io.Writer) error {
	return run(ctx, args, plainDisplay(out))
}

// Main is the command: it decides the display from the terminal rule,
// runs, restores the terminal, and prints an error with what to do next.
// It returns the exit status: 0 done, 1 refused or failed, 2 usage.
func Main(ctx context.Context, args []string, stdout, stderr io.Writer, env Env, stderrTerminal bool) int {
	defer env.Cleanup()
	plain := boolFlagArg(args, "plain")
	scheduled := boolFlagArg(args, "scheduled")
	logPath := stringFlagArg(args, "log-file")
	var logFile *os.File
	if logPath != "" && scheduled {
		if fi, lerr := os.Lstat(logPath); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
			fmt.Fprintf(stderr, "%s patkp collect: refusing symlink log file\n", now().Format(logTime))
			return 1
		}
		f, oerr := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if oerr != nil {
			fmt.Fprintf(stderr, "%s patkp collect: could not open log file\n", now().Format(logTime))
			return 1
		}
		logFile = f
		stdout = io.MultiWriter(stdout, logFile)
		stderr = io.MultiWriter(stderr, logFile)
	}
	finishLog := func(code int) int {
		if logFile == nil {
			return code
		}
		serr := logFile.Sync()
		cerr := logFile.Close()
		if (serr != nil || cerr != nil) && code == 0 {
			return 1
		}
		return code
	}
	width := Width(env, os.Stdout)
	deco := Decorate(env, plain || scheduled)
	d := newDisplay(stdout, deco, utf8Locale(env), width)
	err := run(ctx, args, d)
	d.Restore()
	if err == nil {
		return finishLog(0)
	}
	code := 1
	if errors.Is(err, errUsage) || errors.Is(err, errSetupUsage) {
		code = 2
	}
	msg := strings.TrimPrefix(err.Error(), "collect: ")
	if scheduled {
		// One dated line: cron and CI logs can tell when a tick failed without
		// exposing container names, image refs, mount paths, or Docker stderr.
		var ce *containerScanError
		if errors.As(err, &ce) {
			msg = ce.category
		}
		var le *lockfileScanError
		if errors.As(err, &le) {
			msg = le.category
		}
		fmt.Fprintf(stderr, "%s patkp collect: %s\n", now().Format(logTime), msg)
		return finishLog(code)
	}
	e := newDisplay(stderr, deco && stderrTerminal, utf8Locale(env), width)
	e.Fail("%s", msg)
	if next := nextAfter(err, args); len(next) > 0 {
		e.Next(next...)
	}
	return finishLog(code)
}

// logTime is the time on every scheduled line and on "Accepted".
const logTime = "2006-01-02 15:04:05 -0700"

var lookPathSelf = exec.LookPath

// self is this binary's path as the owner can paste it.
func self() string {
	if p, err := os.Executable(); err == nil {
		if r, err := filepath.EvalSymlinks(p); err == nil {
			return r
		}
		return p
	}
	return "patkp"
}

// displaySelf prefers the short command name "patkp" for user-facing Next
// hints when patkp is available on PATH (or points to the same binary /
// standard .app bundle install), instead of printing a long
// .app/Contents/MacOS/patkp path.
func displaySelf() string {
	return displaySelfFor(self(), lookPathSelf)
}

func displaySelfFor(exe string, lookPath func(string) (string, error)) string {
	if exe == "" || exe == "patkp" {
		return "patkp"
	}
	if lookPath == nil {
		return exe
	}
	lp, err := lookPath("patkp")
	if err != nil || strings.TrimSpace(lp) == "" {
		return exe
	}
	resolvedExe := exe
	if r, rerr := filepath.EvalSymlinks(exe); rerr == nil {
		resolvedExe = r
	}
	resolvedLP := lp
	if r, rerr := filepath.EvalSymlinks(lp); rerr == nil {
		resolvedLP = r
	}
	if filepath.Clean(resolvedLP) == filepath.Clean(resolvedExe) {
		return "patkp"
	}
	normExe := filepath.ToSlash(filepath.Clean(resolvedExe))
	if strings.HasSuffix(normExe, ".app/Contents/MacOS/patkp") {
		return "patkp"
	}
	if filepath.Base(normExe) == "patkp" {
		switch filepath.Dir(normExe) {
		case "/usr/local/bin", "/opt/homebrew/bin", "/usr/bin":
			return "patkp"
		}
		if home, herr := os.UserHomeDir(); herr == nil && home != "" {
			normHome := filepath.ToSlash(filepath.Clean(home))
			if normExe == normHome+"/.patkp/bin/patkp" || normExe == normHome+"/.patchkeep/bin/patkp" {
				return "patkp"
			}
		}
	}
	return exe
}

func absPath(p string) string {
	if a, err := filepath.Abs(p); err == nil {
		return a
	}
	return p
}

// configArg is the --config value in args, absolute, or "".
func configArg(args []string) string {
	for i, a := range args {
		if (a == "--config" || a == "-config") && i+1 < len(args) {
			return absPath(args[i+1])
		}
		if v, ok := strings.CutPrefix(a, "--config="); ok {
			return absPath(v)
		}
	}
	return ""
}

// nextAfter is what to do after a refusal or failure, with real paths.
func nextAfter(err error, args []string) []nextStep {
	cfg := configArg(args)
	cmdSelf := displaySelf()
	again := append([]string{cmdSelf}, "collect")
	again = append(again, args...)
	for i, a := range again {
		if (a == "--config" || a == "-config") && i+1 < len(again) {
			again[i+1] = cfg
		}
	}
	switch {
	case errors.As(err, new(setupMoved)):
		var m setupMoved
		errors.As(err, &m)
		return []nextStep{{say: "Rename the folder, which keeps its source.json, then run the same setup command again:",
			cmds: [][]string{{"mv", m.from, m.to}, again}}}
	case errors.Is(err, errUsage), errors.Is(err, errSetupUsage):
		return []nextStep{{say: "See what each mode does, and never does:", cmds: [][]string{{cmdSelf, "collect", "--explain"}}}}
	case errors.Is(err, err408):
		return []nextStep{{say: "Nothing is lost: the upload timed out on a slow connection, so the run is kept on this machine and goes first. Run the same command again (and pass --chunk-rows 1000 on future runs if your connection stays slow):", cmds: [][]string{again}}}
	case errors.Is(err, err400):
		return []nextStep{{say: "PatchKeep rejected the request format. Check that your CLI is up to date, or inspect the queued payload with --review --full before retrying:", cmds: [][]string{again}}}
	case errors.Is(err, errTLS):
		return []nextStep{{say: "Nothing is lost: the run is kept on this machine and goes first. Check the ca_file configured in " + cfg + " (or download fresh setup from the console), then run the same command again:", cmds: [][]string{again}}}
	case errors.Is(err, errLost), errors.Is(err, errHeld), errors.Is(err, errServer):
		return []nextStep{{say: "Nothing is lost: the run is kept on this machine and goes first. When PatchKeep can be reached, run the same command again:", cmds: [][]string{again}}}
	case errors.Is(err, err401), errors.Is(err, errToken):
		setupFile := "patkp-setup-" + filepath.Base(filepath.Dir(cfg)) + ".json"
		home, _ := os.UserHomeDir()
		return []nextStep{
			{say: "In the console, open the source and choose Download setup to issue a new token. Then run this; it replaces the token and keeps your source.json:",
				cmds: [][]string{{cmdSelf, "collect", "--setup", filepath.Join(home, "Downloads", setupFile)}}},
			{say: "and then this command again.", cmds: [][]string{again}},
		}
	case errors.Is(err, errEmpty):
		reviewCmd := []string{cmdSelf, "collect", "--config", cfg}
		if boolFlagArg(args, "rescan") {
			reviewCmd = append(reviewCmd, "--rescan")
		}
		reviewCmd = append(reviewCmd, "--review")
		return []nextStep{{say: "Read why each row stays out:", cmds: [][]string{reviewCmd}}}
	case errors.Is(err, errConfig) && cfg != "" && !exists(cfg):
		return []nextStep{{say: "There is no file at " + cfg + ". Pass a source config (~/.patkp/<source>/source.json), or run `" + cmdSelf + "` interactively to scan a folder."}}
	case errors.Is(err, errConfig) && cfg != "" && isDirOrManifest(cfg):
		return []nextStep{{say: "--config expects a PatchKeep source config (~/.patkp/<source>/source.json), not a repository folder or lockfile. Run `" + cmdSelf + "` interactively to scan a folder."}}
	case errors.Is(err, errConfig), errors.Is(err, errCA):
		return []nextStep{{say: "Download this source's setup again from the console and run the setup command it shows; it writes a fresh source.json only when none is there, so move a broken one aside first."}}
	case errors.Is(err, errBusy):
		return []nextStep{{say: "Wait for the other run to finish, then run the same command again:", cmds: [][]string{again}}}
	}
	return nil
}

func isValueFlag(a string) bool {
	switch a {
	case "--config", "-config", "--setup", "-setup", "--dir", "-dir", "--url", "-url",
		"--ca", "-ca", "--chunk-rows", "-chunk-rows", "--track", "-track",
		"--keep-local", "-keep-local", "--keep-local-from", "-keep-local-from",
		"--stack", "-stack", "--repo", "-repo", "--file", "-file", "--sbom", "-sbom",
		"--container", "-container", "--image", "-image", "--tar", "-tar",
		"--platform", "-platform", "--context", "-context", "--namespace", "-namespace", "--workload", "-workload",
		"--schedule-kind", "-schedule-kind", "--log-file", "-log-file":
		return true
	}
	return false
}

func stringFlagArg(args []string, name string) string {
	val := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if a == "--"+name || a == "-"+name {
			if i+1 < len(args) {
				val = args[i+1]
				i++
			}
			continue
		}
		if v, ok := strings.CutPrefix(a, "--"+name+"="); ok {
			val = v
			continue
		}
		if v, ok := strings.CutPrefix(a, "-"+name+"="); ok {
			val = v
			continue
		}
		if isValueFlag(a) {
			i++
		}
	}
	return val
}

// boolFlagArg reports the effective value of a Go flag-style boolean flag
// (--name, -name, --name=true, --name=1, --name=false, etc.) in args while
// skipping values belonging to string/int flags.
func boolFlagArg(args []string, name string) bool {
	val := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if isValueFlag(a) {
			i++
			continue
		}
		trimmed := a
		if strings.HasPrefix(trimmed, "--") {
			trimmed = trimmed[2:]
		} else if strings.HasPrefix(trimmed, "-") {
			trimmed = trimmed[1:]
		} else {
			continue
		}
		if trimmed == name {
			val = true
		} else if strings.HasPrefix(trimmed, name+"=") {
			if b, err := strconv.ParseBool(trimmed[len(name)+1:]); err == nil {
				val = b
			}
		}
	}
	return val
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func isDirOrManifest(p string) bool {
	info, err := os.Stat(p)
	if err != nil {
		return false
	}
	if info.IsDir() {
		return true
	}
	switch strings.ToLower(filepath.Base(p)) {
	case "package.json", "package-lock.json", "npm-shrinkwrap.json",
		"yarn.lock", "pnpm-lock.yaml",
		"go.mod", "go.work", "go.sum",
		"requirements.txt", "uv.lock", "poetry.lock", "pipfile.lock",
		"cargo.lock", "gemfile.lock", "composer.lock",
		"pom.xml", "gradle.lockfile", "packages.lock.json",
		"mix.lock", "pubspec.lock":
		return true
	}
	return false
}

// errServer matches every serverError.
var errServer = errors.New("collect: PatchKeep answered with an error; run kept for the next attempt")

type options struct {
	config        string
	stack         string
	repo          string
	file          string
	sbom          string
	container     string
	image         string
	tar           string
	platform      string
	kubeContext   string
	namespace     string
	workload      string
	review        bool
	full          bool
	chunkRows     int
	allowEmpty    bool
	track         list
	keep          list
	keepFrom      string
	keepHeld      bool
	scheduled     bool
	scheduleKind  string
	logFile       string
	rescan        bool
	explain       bool
	interactive        bool
	refreshedLive      bool
	rescannedProj      *Projection
	pipedNoManifestDir string
}

func writeCollectHelp(w io.Writer) {
	fmt.Fprint(w, `patkp collect - review and send dependency inventories

Usage:
  patkp collect
      Start guided pairing and review in a terminal
  patkp collect --setup FILE [--dir DIR]
      Install a downloaded source setup file
  patkp collect --config FILE --review [--full]
      Preview what would be sent (nothing leaves this machine)
  patkp collect --config FILE --stack npm --repo DIR --review
      Scan a repository offline and preview without sending
  patkp collect --config FILE [options]
      Send the reviewed inventory to PatchKeep
  patkp collect --explain
      Describe what each mode does and never does
  patkp collect --help
      Show this help

Options for --config FILE:
  --stack STACK            Target collector stack: sbom, k8s-workload,
                           oci-image, docker-container, docker-image,
                           homebrew, os, npm, yarn, python, go-modules,
                           cargo, nuget, composer, gem, gradle, hex, pub,
                           githubactions
  --repo DIR               Repository directory for native stacks (default
                           ".") or local checkout for piped --stack sbom
  --file FILE|-            Read a CycloneDX or SPDX JSON SBOM from FILE or
                           stdin (-) with --stack sbom
  --container NAME|ID      Scan a running Docker container, or select a
                           Kubernetes container name
  --image REF              Scan a local Docker image (docker-image) or
                           remote OCI image (oci-image)
  --tar FILE               Scan a local OCI or Docker image tar archive
                           (no daemon needed)
  --platform OS/ARCH       Target platform for oci-image or k8s-workload
                           (e.g. linux/amd64, linux/arm64)
  --context NAME           Kubernetes kubeconfig context (k8s-workload)
  --namespace NAME         Kubernetes namespace (k8s-workload)
  --workload KIND/NAME     Kubernetes workload (e.g. deployment/api)
  --review                 Preview counts, sample rows, and held names
                           without sending
  --full                   With --review, print every request body verbatim
  --track ECO/NAME         Record a held name to send without advisory
                           coverage
  --keep-local ECO/NAME    Record a held name to keep on this machine
  --keep-local-from FILE   Keep every name listed in FILE on this machine
  --keep-local-held        Keep every currently held name on this machine
  --allow-empty            Allow sending an empty inventory
  --chunk-rows N           Override rows per request chunk
  --rescan                 Regenerate inventory from saved source targets
                           before review/send
  --scheduled              Emit one dated summary line for cron or CI logs
  --plain                  Disable colour and spinner output

Run `+"`patkp --version`"+` to print the binary version.
`)
}

func hasTopFlag(args []string, names ...string) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		for _, n := range names {
			if a == "--"+n || a == "-"+n || strings.HasPrefix(a, "--"+n+"=") || strings.HasPrefix(a, "-"+n+"=") {
				return true
			}
		}
		if isValueFlag(a) {
			i++
		}
	}
	return false
}

func run(ctx context.Context, args []string, d *display) error {
	if len(args) == 1 && args[0] == "help" {
		writeCollectHelp(d.w)
		return nil
	}
	if hasTopFlag(args, "setup") {
		return runSetup(args, d)
	}
	if hasTopFlag(args, "explain") {
		explain(d)
		return nil
	}
	var o options
	fs := flag.NewFlagSet("collect", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&o.config, "config", "", "")
	fs.StringVar(&o.stack, "stack", "", "")
	fs.StringVar(&o.repo, "repo", "", "")
	fs.StringVar(&o.file, "file", "", "")
	fs.StringVar(&o.sbom, "sbom", "", "")
	fs.StringVar(&o.container, "container", "", "")
	fs.StringVar(&o.image, "image", "", "")
	fs.StringVar(&o.tar, "tar", "", "")
	fs.StringVar(&o.platform, "platform", "", "")
	fs.StringVar(&o.kubeContext, "context", "", "")
	fs.StringVar(&o.namespace, "namespace", "", "")
	fs.StringVar(&o.workload, "workload", "", "")
	fs.BoolVar(&o.review, "review", false, "")
	fs.BoolVar(&o.full, "full", false, "")
	fs.IntVar(&o.chunkRows, "chunk-rows", 0, "")
	fs.BoolVar(&o.allowEmpty, "allow-empty", false, "")
	fs.Var(&o.track, "track", "")
	fs.Var(&o.keep, "keep-local", "")
	fs.StringVar(&o.keepFrom, "keep-local-from", "", "")
	fs.BoolVar(&o.keepHeld, "keep-local-held", false, "")
	fs.BoolVar(&o.rescan, "rescan", false, "")
	fs.BoolVar(&o.scheduled, "scheduled", false, "")
	fs.StringVar(&o.scheduleKind, "schedule-kind", "", "")
	fs.StringVar(&o.logFile, "log-file", "", "")
	fs.Bool("plain", false, "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writeCollectHelp(d.w)
			return nil
		}
		return usageError(errUsage, err, args)
	}
	if o.scheduleKind != "" {
		if _, ok := normalizeScheduleKind(o.scheduleKind); !ok {
			return errUsage
		}
	}
	if o.logFile != "" && !o.scheduled {
		return errUsage
	}
	containerModes := 0
	if o.container != "" {
		containerModes++
	}
	if o.image != "" {
		containerModes++
	}
	if o.tar != "" {
		containerModes++
	}
	if containerModes > 1 {
		return errUsage
	}
	if o.file != "" && o.sbom != "" && o.file != o.sbom {
		return errUsage
	}
	if o.file == "" && o.sbom != "" {
		o.file = o.sbom
	}
	switch o.stack {
	case "":
		if o.repo != "" || o.platform != "" || o.kubeContext != "" || o.namespace != "" || o.workload != "" {
			return errUsage
		}
		if o.file != "" && containerModes > 0 {
			return errUsage
		}
	case "sbom":
		if o.file == "" || containerModes > 0 || o.platform != "" || o.kubeContext != "" || o.namespace != "" || o.workload != "" {
			return errUsage
		}
		if hasTopFlag(args, "repo") && strings.TrimSpace(o.repo) == "" {
			return errUsage
		}
	case "docker-container":
		if o.container == "" || o.file != "" || o.repo != "" || o.platform != "" || o.kubeContext != "" || o.namespace != "" || o.workload != "" {
			return errUsage
		}
	case "docker-image":
		if (o.image == "" && o.tar == "") || o.file != "" || o.repo != "" || o.platform != "" || o.kubeContext != "" || o.namespace != "" || o.workload != "" {
			return errUsage
		}
	case "oci-image":
		if o.image == "" || o.file != "" || o.container != "" || o.tar != "" || o.repo != "" || o.kubeContext != "" || o.namespace != "" || o.workload != "" {
			return errUsage
		}
	case "k8s-workload":
		if o.namespace == "" || o.workload == "" || o.file != "" || o.image != "" || o.tar != "" || o.repo != "" {
			return errUsage
		}
	case "cargo", "composer", "nuget", "gem", "gradle", "hex", "pub", "githubactions", "npm", "yarn", "python", "go-modules":
		if o.file != "" || containerModes > 0 || o.platform != "" || o.kubeContext != "" || o.namespace != "" || o.workload != "" {
			return errUsage
		}
		if o.repo == "" {
			if hasTopFlag(args, "repo") {
				return errUsage
			}
			o.repo = "."
		}
	case "os", "homebrew", "brew":
		if o.repo != "" || o.file != "" || containerModes > 0 {
			return errUsage
		}
	default:
		return errUsage
	}
	if fs.NArg() != 0 || o.config == "" || o.chunkRows < 0 || o.chunkRows > reportwire.MaxRows ||
		o.full && !o.review || o.scheduled && o.review ||
		o.rescan && (containerModes > 0 || o.stack != "" || o.file != "" || o.repo != "" || o.platform != "" || o.kubeContext != "" || o.namespace != "" || o.workload != "") {
		return errUsage
	}
	o.config = absPath(o.config)
	if o.keepFrom != "" {
		// Every identity a file lists, one per line, in one step: the
		// helper writes the names it holds there and shows them first.
		ids, err := readIdentities(o.keepFrom)
		if err != nil {
			return err
		}
		o.keep = append(o.keep, ids...)
	}
	cfg, err := loadConfig(o.config)
	if err != nil {
		return err
	}
	if o.file != "" {
		if o.file == "-" {
			cfg.Input = "-"
		} else {
			cfg.Input = absPath(o.file)
		}
		if o.stack == "sbom" {
			cfg.Format = "sbom"
		} else if cfg.Format == "go-binary" {
			cfg.Format = ""
		}
	}
	consent, err := readConsent(cfg.Consent)
	if err != nil {
		return err
	}
	if len(o.track)+len(o.keep) > 0 || o.keepHeld {
		if o.review || o.scheduled || containerModes > 0 || (o.repo != "" && o.stack != "sbom") || (o.rescan && !o.keepHeld) {
			return errUsage
		}
		return choose(ctx, d, o, cfg, consent)
	}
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
	hasRefresh := o.stack == "oci-image" || o.stack == "k8s-workload" ||
		containerModes == 1 ||
		isNativeLockfileStack(o.stack) || isNativeRepoStack(o.stack) || isNativeMachineStack(o.stack) ||
		o.rescan
	// When an earlier run is already spooled
	// and awaiting acknowledgment, a non-review send MUST drain it unchanged
	// before fresh target extraction, empty-rescan refusal, or workspace
	// manifest lookup can block recovery. In --scheduled mode
	// with a refresh flag, continue to capture and send the fresh inventory in
	// the same tick once the kept run is accepted; otherwise stop after draining.
	if !o.review && st.Pending != nil {
		if err := sendRun(ctx, d, o, sp, st, cfg, Rules{Private: cfg.Private, Consent: consent}); err != nil {
			return err
		}
		if !o.scheduled || !hasRefresh {
			return nil
		}
		st, err = sp.state()
		if err != nil {
			return err
		}
	}
	if o.stack == "oci-image" || o.stack == "k8s-workload" {
		if err := refreshOCIOrK8sInventory(ctx, o, cfg); err != nil {
			return err
		}
		o.refreshedLive = true
		st.LiveTargetKind = o.stack
		if err := sp.save(st); err != nil {
			return err
		}
	} else if containerModes == 1 {
		if err := refreshContainerInventory(ctx, o, cfg); err != nil {
			return err
		}
		o.refreshedLive = true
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
	} else if isNativeLockfileStack(o.stack) {
		if err := refreshLockfileInventory(o.stack, o.repo, o.config, cfg); err != nil {
			return err
		}
		if st.LiveTargetKind != "" {
			st.LiveTargetKind = ""
			if err := sp.save(st); err != nil {
				return err
			}
		}
	} else if isNativeRepoStack(o.stack) {
		if err := refreshNativeRepoInventory(ctx, o.stack, o.repo, o.config, cfg, o.scheduled); err != nil {
			return err
		}
		if st.LiveTargetKind != "" {
			st.LiveTargetKind = ""
			if err := sp.save(st); err != nil {
				return err
			}
		}
	} else if isNativeMachineStack(o.stack) {
		if _, err := refreshMachineInventory(o.stack, o.config, cfg); err != nil {
			return err
		}
		if st.LiveTargetKind != "" {
			st.LiveTargetKind = ""
			if err := sp.save(st); err != nil {
				return err
			}
		}
	} else if o.rescan {
		writeMode := rescanWriteNonEmpty
		if o.allowEmpty {
			writeMode = rescanWriteAlways
		}
		liveKind, rescannedProj, err := refreshSavedTargetsResult(ctx, o.config, cfg, consent, !o.review && !o.allowEmpty, writeMode)
		if err != nil {
			return err
		}
		o.rescannedProj = rescannedProj
		if liveKind != "" {
			o.refreshedLive = true
		}
		if st.LiveTargetKind != liveKind {
			st.LiveTargetKind = liveKind
			if err := sp.save(st); err != nil {
				return err
			}
		}
	} else if !o.review && st.Pending == nil && o.stack != "sbom" && o.file == "" && cfg.Input != "-" {
		// Never silently re-stamp collected_at=now on a
		// saved container/OCI/Kubernetes inventory.json without re-checking the
		// live image or workload. If the source was switched to a non-container
		// input (e.g. static SBOM, projection, or go-binary), clear stale state.
		savedKind := savedLiveTargetKind(cfg.Input)
		liveKind := savedKind
		if liveKind == "" && st.LiveTargetKind != "" {
			if isNonLiveInput(cfg) {
				st.LiveTargetKind = ""
				if err := sp.save(st); err != nil {
					return err
				}
			} else {
				liveKind = st.LiveTargetKind
			}
		} else if liveKind == "image" && (st.LiveTargetKind == "k8s-workload" || st.LiveTargetKind == "k8s-scope" || st.LiveTargetKind == "oci-image" || st.LiveTargetKind == "tar" || st.LiveTargetKind == "docker-tar") {
			liveKind = st.LiveTargetKind
		}
		if liveKind != "" {
			return fmt.Errorf("collect: saved %s inventory was not re-checked; rerun with %s to inspect the live target (nothing sent)", liveKind, liveTargetFlagHint(liveKind))
		}
	}
	localSubs, scannedDir, manifestFound, pipedStdin, err := sbomLocalSubjectsWithPresence(o, cfg)
	if err != nil {
		return err
	}
	if pipedStdin && !manifestFound && scannedDir != "" {
		o.pipedNoManifestDir = scannedDir
	}
	rules := Rules{Private: cfg.Private, Consent: consent, LocalSubjects: localSubs}
	if o.review && o.full {
		return fullReviewWithProjection(d.w, sp, st, cfg, rules, o.chunkRows, o.stack, o.file, o.rescannedProj)
	}
	if o.review {
		return review(d, o, sp, st, cfg, rules)
	}
	return sendRun(ctx, d, o, sp, st, cfg, rules)
}

func effectiveWorkloadClass(liveTargetKind, savedTargetKind, stack, file string) string {
	effectiveKind := liveTargetKind
	if stack == "" && file == "" && (effectiveKind == "" || effectiveKind == "image") &&
		(savedTargetKind == "k8s-workload" || savedTargetKind == "k8s-scope" || savedTargetKind == "oci-image" ||
			savedTargetKind == "docker-container" || savedTargetKind == "docker-image" || savedTargetKind == "docker-tar" || savedTargetKind == "tar") {
		effectiveKind = savedTargetKind
	}
	return inferWorkloadClass(effectiveKind, stack)
}

// folderOf is the source's folder for the title line.
func folderOf(config string) string { return tilde(filepath.Dir(config)) }

// tilde shows a path under the home directory as ~/… (or ~\… on Windows),
// for reading only; commands keep the full path.
func tilde(p string) string {
	if p == "-" {
		return "stdin"
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" && home != "/" {
		if p == home {
			return "~"
		}
		if r, ok := strings.CutPrefix(p, home+string(filepath.Separator)); ok {
			return "~" + string(filepath.Separator) + r
		}
	}
	return p
}

// choose records Track and Keep local. Nothing is sent.
func choose(ctx context.Context, d *display, o options, cfg Config, consent Consent) error {
	keep := []string(o.keep)
	if o.keepHeld {
		// Every identity the review lists as awaiting a choice. Under --rescan,
		// evaluate the saved targets read-only so choices match --rescan --review
		// without overwriting cfg.Input or sending anything.
		var p Projection
		var err error
		if o.rescan {
			sp, serr := openSpool(cfg.Spool)
			if serr != nil {
				return serr
			}
			st, stErr := sp.state()
			if stErr != nil {
				sp.close()
				return stErr
			}
			if st.Source != "" && st.Source != cfg.Source {
				sp.close()
				return errOther
			}
			_, rescanned, rerr := refreshSavedTargetsResult(ctx, o.config, cfg, consent, false, rescanWriteNever)
			sp.close()
			if rerr != nil {
				return rerr
			}
			if rescanned != nil {
				p = *rescanned
			} else {
				localSubs, lerr := sbomLocalSubjectsChecked(o, cfg)
				if lerr != nil {
					return lerr
				}
				p, err = read(cfg, Rules{Private: cfg.Private, Consent: consent, LocalSubjects: localSubs})
				if err != nil {
					return err
				}
			}
		} else {
			localSubs, lerr := sbomLocalSubjectsChecked(o, cfg)
			if lerr != nil {
				return lerr
			}
			p, err = read(cfg, Rules{Private: cfg.Private, Consent: consent, LocalSubjects: localSubs})
			if err != nil {
				return err
			}
		}
		for _, h := range onePerIdentity(p.Pending) {
			if h.Reason != reasonSubject {
				keep = append(keep, h.Identity())
			}
		}
	}
	for _, id := range append(append([]string{}, o.track...), keep...) {
		if !validIdentity(id) {
			return errIdentity
		}
	}
	d.Title("choices", folderOf(o.config))
	d.Steps(1)
	d.Step("Recording your choices", "nothing is sent")
	if len(o.track) > 0 {
		d.OK("Track %s: its name and version will be sent, shown as not covered by public advisories", sample(o.track, 5))
	}
	if len(keep) > 0 {
		d.OK("Keep local %s: never sent", sample(keep, 10))
	}
	if o.keepHeld && len(keep) == 0 {
		d.OK("nothing awaits a choice")
	}
	consent.record(o.track, keep)
	data, _ := json.MarshalIndent(consent, "", "  ")
	if err := writeAtomic(cfg.Consent, append(data, '\n')); err != nil {
		return err
	}
	d.OK("recorded: %d tracked, %d kept local; nothing sent", len(consent.Track), len(consent.KeepLocal))
	reviewCmd := append(collectCommand(o), "--review")
	d.Next(nextStep{say: "Check what would now be sent:", cmds: [][]string{reviewCmd}})
	return nil
}

// review is the owner's summary of what the next run sends and keeps; the
// exact request is one flag away (--full), so 's promise holds: the
// owner can see every byte before choosing to send.
func review(d *display, o options, sp *spool, st State, cfg Config, rules Rules) error {
	d.Title("review", folderOf(o.config))
	d.Steps(2)
	d.Step("Reading the inventory", tilde(cfg.Input))
	var p Projection
	if o.rescannedProj != nil {
		p = *o.rescannedProj
	} else {
		stop := d.Spin("reading the inventory")
		var err error
		p, err = read(cfg, rules)
		stop()
		if err != nil {
			return err
		}
	}
	if p.WorkloadClass == "" {
		p.WorkloadClass = effectiveWorkloadClass(p.LiveTargetKind, st.LiveTargetKind, o.stack, o.file)
	}
	at := now().UTC().Truncate(time.Second)
	bodies, err := encode(p, newRun(), max(st.Next, at.Unix()), at, o.chunkRows)
	if err != nil {
		return err
	}
	d.OK("%s: %s listed", p.Format, plural(p.Packages, "package", "packages"))
	d.Step("Checking what may be sent", "nothing is sent")
	if o.pipedNoManifestDir != "" {
		d.Note("Warning: no local project manifests found in %s beside the piped SBOM — your own project package may appear as a dependency. Run from the project root or pass --repo <dir> / --keep-local.", tilde(o.pipedNoManifestDir))
	}
	if p.Packages == 0 {
		d.Note("It lists no package of a covered ecosystem: collect refuses it unless you pass --allow-empty.")
	} else if emptySnapshot(p) {
		d.Note("No sendable package remains (all non-stdlib packages are omitted or awaiting a choice): collect refuses it unless you pass --allow-empty.")
	}
	summarize(d, p)
	if st.Pending != nil {
		d.Note("A run kept from an earlier attempt (run %s) is sent first, unchanged.", st.Pending.Run[:8])
	}
	awaiting := awaitingCount(p)
	d.Blank()
	d.Text(1, fmt.Sprintf("Nothing has been sent. The next run is %s; to see it byte for byte, add --full.", plural(len(bodies), "request", "requests")))
	baseCmd := collectCommand(o)
	cmdSelf := displaySelf()
	keepBase := []string{cmdSelf, "collect", "--config", o.config}
	if o.rescan {
		keepBase = append(keepBase, "--rescan")
	} else if o.stack == "sbom" && o.file != "" {
		keepBase = append(keepBase, "--stack", "sbom", "--file", o.file)
		if o.repo != "" {
			keepBase = append(keepBase, "--repo", absPath(o.repo))
		}
	} else if o.file != "" {
		keepBase = append(keepBase, "--file", o.file)
	}
	var next []nextStep
	if awaiting > 0 {
		keepCmd := append(append([]string{}, keepBase...), "--keep-local-held")
		trackCmd := []string{cmdSelf, "collect", "--config", o.config, "--track", firstAwaiting(p)}
		next = append(next,
			nextStep{say: fmt.Sprintf("Choose for the %s awaiting a choice. Keep them all local, which never sends them:", plural(awaiting, "name", "names")),
				cmds: [][]string{keepCmd}},
			nextStep{say: "or send one by name (Track):", cmds: [][]string{trackCmd}},
			nextStep{say: "then send:", cmds: [][]string{baseCmd}})
	} else {
		next = append(next, nextStep{say: "Send it:", cmds: [][]string{baseCmd}})
	}
	d.Next(next...)
	return nil
}

// collectCommand builds the canonical non-interactive `patkp collect` command
// carrying all active target/stack flags so both --review Next hints and send
// receipts always emit an executable, freshness-safe command.
func collectCommand(o options) []string {
	cmd := []string{displaySelf(), "collect", "--config", o.config}
	switch {
	case o.stack == "oci-image":
		cmd = append(cmd, "--stack", "oci-image", "--image", o.image)
		if o.platform != "" {
			cmd = append(cmd, "--platform", o.platform)
		}
	case o.stack == "k8s-workload":
		cmd = append(cmd, "--stack", "k8s-workload")
		if o.kubeContext != "" {
			cmd = append(cmd, "--context", o.kubeContext)
		}
		cmd = append(cmd, "--namespace", o.namespace, "--workload", o.workload)
		if o.container != "" {
			cmd = append(cmd, "--container", o.container)
		}
		if o.platform != "" {
			cmd = append(cmd, "--platform", o.platform)
		}
	case o.container != "":
		cmd = append(cmd, "--container", o.container)
	case o.image != "":
		cmd = append(cmd, "--image", o.image)
	case o.tar != "":
		cmd = append(cmd, "--tar", o.tar)
	case isNativeLockfileStack(o.stack) || isNativeRepoStack(o.stack):
		cmd = append(cmd, "--stack", o.stack, "--repo", absPath(o.repo))
	case isNativeMachineStack(o.stack):
		cmd = append(cmd, "--stack", canonicalMachineStack(o.stack))
	case o.stack == "sbom":
		cmd = append(cmd, "--stack", "sbom", "--file", o.file)
		if o.repo != "" {
			cmd = append(cmd, "--repo", absPath(o.repo))
		}
	case o.file != "":
		cmd = append(cmd, "--file", o.file)
	case o.rescan:
		cmd = append(cmd, "--rescan")
	}
	return cmd
}

// inferStackFromInventoryFile inspects a saved inventory JSON file (CycloneDX
// or PatchKeep projection) for helper stack provenance without reading any
// private host paths. Used to populate missing meta.LastStack on config-only
// resends and scheduled plist generation.
func inferStackFromInventoryFile(inputPath, format string) string {
	if format == "go-binary" {
		return "go-binary"
	}
	if strings.TrimSpace(inputPath) == "" || inputPath == "-" {
		return ""
	}
	raw, err := readBoundedFile(inputPath)
	if err != nil || len(raw) == 0 {
		return ""
	}
	var env struct {
		GoMod    []json.RawMessage `json:"go_mod"`
		Metadata *struct {
			Properties []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"properties"`
			Tools *struct {
				Components []struct {
					Name string `json:"name"`
				} `json:"components"`
			} `json:"tools"`
		} `json:"metadata"`
	}
	if json.Unmarshal(raw, &env) != nil {
		return ""
	}
	if env.Metadata != nil {
		for _, prop := range env.Metadata.Properties {
			if prop.Name == "patchkeep:source:stack" {
				if st := normalizeHelperStackName(prop.Value); st != "" {
					return st
				}
			}
		}
		if env.Metadata.Tools != nil {
			for _, c := range env.Metadata.Tools.Components {
				if idx := strings.Index(c.Name, "--stack "); idx >= 0 {
					fields := strings.Fields(c.Name[idx+len("--stack "):])
					if len(fields) > 0 {
						if st := normalizeHelperStackName(fields[0]); st != "" {
							return st
						}
					}
				}
			}
		}
		// npm sbom --omit dev records patchkeep:npm:dev_omitted when written by patchkeep-inventory.sh.
		for _, prop := range env.Metadata.Properties {
			if prop.Name == "patchkeep:npm:dev_omitted" {
				return "npm"
			}
		}
	}
	if len(env.GoMod) > 0 {
		return "go-modules"
	}
	return ""
}

func normalizeHelperStackName(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "npm", "yarn", "go-modules", "go-binary", "python", "host", "sbom",
		"cargo", "composer", "nuget", "gem", "gradle", "hex", "pub", "githubactions", "os", "homebrew":
		return strings.ToLower(strings.TrimSpace(s))
	case "brew":
		return "homebrew"
	default:
		return ""
	}
}

// persistNonInteractiveMetaWithConfig extends persistNonInteractiveMeta for
// config-only sends (`patkp collect --config ...`), preserving any existing
// LastStack/LastRepo/LastTargets and opportunistically recording stack
// provenance from the saved inventory when LastStack is not yet set.
func persistNonInteractiveMetaWithConfig(o options, cfg Config) {
	if o.interactive || o.scheduled || o.config == "" {
		return
	}
	if o.stack != "" || o.container != "" || o.image != "" || o.tar != "" {
		persistNonInteractiveMeta(o)
		return
	}
	folder := filepath.Dir(o.config)
	meta := loadSourceMeta(folder)
	if len(meta.LastTargets) > 1 || meta.LastStack != "" {
		return
	}
	if inferred := inferStackFromInventoryFile(cfg.Input, cfg.Format); inferred != "" {
		meta.LastStack = inferred
		if len(meta.LastTargets) == 0 {
			meta.LastTargets = []savedTarget{{Stack: inferred, Path: meta.LastRepo}}
		}
		saveSourceMeta(folder, meta)
	}
}

// persistNonInteractiveMeta records LastStack/LastRepo into meta.json after a
// non-interactive direct-stack send succeeds so subsequent interactive
// scheduling (e.g. macOS launchd via `patkp`) generates the matching command
// instead of falling back to the current working directory.
func persistNonInteractiveMeta(o options) {
	if o.interactive || o.scheduled || o.config == "" {
		return
	}
	var stack, repo string
	switch {
	case isNativeMachineStack(o.stack):
		stack = canonicalMachineStack(o.stack)
	case o.stack == "k8s-workload" && o.namespace != "" && o.workload != "":
		stack = "k8s-workload"
		repo = encodeK8sTargetSpec(k8sTargetSpec{
			Context:   o.kubeContext,
			Namespace: o.namespace,
			Workload:  o.workload,
			Container: o.container,
			Platform:  o.platform,
		})
	case o.stack == "oci-image" && o.image != "":
		stack = "oci-image"
		repo = encodeOCITargetSpec(o.image, o.platform)
	case o.container != "":
		stack = "docker-container"
		repo = o.container
	case o.image != "":
		stack = "docker-image"
		repo = o.image
	case o.tar != "":
		stack = "docker-tar"
		repo = absPath(o.tar)
	case (isNativeLockfileStack(o.stack) || isNativeRepoStack(o.stack)) && o.repo != "":
		stack = o.stack
		repo = absPath(o.repo)
	default:
		return
	}
	folder := filepath.Dir(o.config)
	meta := loadSourceMeta(folder)
	if len(meta.LastTargets) > 1 {
		// Preserve existing interactive multi-target configuration.
		return
	}
	meta.LastStack = stack
	meta.LastRepo = repo
	meta.LastTargets = []savedTarget{{Stack: stack, Path: repo}}
	saveSourceMeta(folder, meta)
}

// summarize prints the counts and samples the review and the send share.
func summarize(d *display, p Projection) {
	var names []string
	for _, r := range p.Rows {
		v := r.Version
		if v == "" {
			v = "version unknown"
		}
		names = append(names, r.Identity()+" "+v)
	}
	if len(p.Rows) > 0 {
		d.OK("%s to send: %s", plural(len(p.Rows), "package", "packages"), sample(names, 3))
	} else {
		d.OK("no package to send")
	}
	if w := waitingRows(p); len(w) > 0 {
		// rows of types nothing matches yet are sent so that
		// they match, with no new collection, once the data is loaded. The
		// owner sees them as their own block before anything is sent.
		var names []string
		for _, r := range w {
			v := r.Version
			if v == "" {
				v = "version unknown"
			}
			names = append(names, r.Identity()+" "+v)
		}
		d.Note("Sent so PatchKeep can check them once it has advisory data: %s: %s", waitingSummary(w), sample(names, 5))
	}
	if hasHomebrewRows(p) {
		d.Note("%s", homebrewCuratedNotice)
	}
	if eol := eolDistroLabels(p.Rows); len(eol) > 0 {
		d.Note("End of life: %s no longer receives security fixes (no advisories matched; upgrade your base image).", strings.Join(eol, ", "))
	}
	if p.DevOmitted > 0 {
		d.Note("%s excluded by default (production dependencies only).", plural(p.DevOmitted, "devDependency", "devDependencies"))
	}
	if p.HostRuntime != nil {
		rk := p.HostRuntime.RunningKernel
		if rk == "" {
			rk = "unknown"
		}
		if p.HostRuntime.RebootRequired != nil && *p.HostRuntime.RebootRequired {
			d.Note("Host runtime (sent): running kernel %s · reboot required", rk)
		} else {
			d.OK("Host runtime (sent): running kernel %s", rk)
		}
	}
	if p.HostCandidateUpdates > 0 {
		if len(p.HostManualRoots) > 0 {
			d.Note("Local apt cache (not sent): %s have a newer candidate (manually installed include: %s)",
				plural(p.HostCandidateUpdates, "package", "packages"), strings.Join(p.HostManualRoots, ", "))
		} else {
			d.Note("Local apt cache (not sent): %s have a newer candidate", plural(p.HostCandidateUpdates, "package", "packages"))
		}
	}
	if len(p.KernelHeadersOmitted) > 0 {
		var hdrs []string
		for _, r := range p.KernelHeadersOmitted {
			hdrs = append(hdrs, r.Name+" "+r.Version)
		}
		d.Note("%s omitted (no linux-image-* installed): %s", plural(len(p.KernelHeadersOmitted), "kernel header-only source package", "kernel header-only source packages"), sample(hdrs, 3))
	}
	if n := awaitingCount(p); n > 0 {
		d.Note("%s held on this machine until you choose: %s", thousands(n), sample(heldNames(p.Pending, true), 5))
	}
	for _, h := range p.Pending {
		if h.Reason == reasonSubject {
			d.OK("%s is the inventory's own subject: held, never sent unless you Track it", h.Identity())
			break
		}
	}
	if len(p.Tracked) > 0 {
		var t []string
		for _, r := range p.Tracked {
			t = append(t, r.Identity())
		}
		d.OK("%s tracked by your choice: sent, shown as not covered by public advisories: %s", thousands(len(p.Tracked)), sample(t, 5))
	}
	if k := onePerIdentity(p.Kept); len(k) > 0 {
		d.OK("%s kept local by your choice: %s", thousands(len(k)), sample(heldNames(k, false), 5))
	}
	if len(p.NotCovered) > 0 {
		if p.NotCoveredBinaries > len(p.NotCovered) {
			d.Note("%s not covered (%s; listed and never sent, no choice to make):",
				plural(len(p.NotCovered), "source package", "source packages"),
				plural(p.NotCoveredBinaries, "binary package", "binary packages"))
		} else {
			d.Note("%s not covered, listed and never sent (no choice to make):", thousands(len(p.NotCovered)))
		}
		for _, h := range p.NotCovered {
			d.Text(8, fmt.Sprintf("%s %s  (%s)", h.Identity(), h.Version, h.Reason))
		}
	}
	counted := 0
	for _, n := range p.Counted {
		counted += n
	}
	if counted > 0 {
		var why []string
		for _, reason := range []string{reasonNoPurl, reasonType, reasonBadPurl, reasonName, reasonReserved, reasonLocal} {
			if n := p.Counted[reason]; n > 0 {
				why = append(why, fmt.Sprintf("%s %s", thousands(n), reason))
			}
		}
		d.OK("%s counted and never sent: %s", thousands(counted), strings.Join(why, "; "))
		if by := byTypeList(p); by != "" {
			d.Text(8, "Not assessed (unsupported package types). Only these numbers are sent, by type: "+by)
		}
	}
	// Projection JSONs (e.g. from patchkeep-inventory.sh or merged
	// multi-manifest scans) carry omitted_count without stripped root names.
	// Surface the omitted count explicitly so `collect --review` never hides it,
	// without misreporting duplicate held entries in raw CycloneDX/SPDX SBOMs.
	explained := len(p.Pending) + len(p.Kept) + len(p.NotCovered) + counted
	if p.Format == "projection" && p.Omitted > explained {
		d.OK("%s omitted during projection (kept local on this machine; never sent)", thousands(p.Omitted-explained))
		d.Text(8, "Run 'patkp' (Rescan) in your repo to inspect kept-local names from the lockfile.")
	}
	for _, line := range p.Floor.summary() {
		d.Text(8, line)
	}
	if p.ImageDigest != "" {
		if p.ImagePlatform != "" {
			d.OK("Resolved image: %s (%s)", p.ImageDigest, p.ImagePlatform)
		} else {
			d.OK("Resolved image: %s", p.ImageDigest)
		}
	}
	if p.InferredOrigin {
		d.Note("Origin inferred from container/image package database (matched without repository-index verification; local review caveat)")
	}
	if len(p.ExcludedMounts) > 0 {
		d.Note("Mounted paths excluded from container export: %s", strings.Join(p.ExcludedMounts, ", "))
	}
}

// homebrewCuratedNotice discloses curated NVD + CISA KEV mapping coverage for
// Homebrew formulae and casks.
const homebrewCuratedNotice = "Homebrew matching uses curated NVD and CISA KEV advisories (niche unmapped utilities are skipped rather than guessed)."

func hasHomebrewRows(p Projection) bool {
	for _, r := range p.Rows {
		if r.Ecosystem == "brew" || r.Ecosystem == "brew-cask" {
			return true
		}
	}
	return false
}

// allDistroSourcePackages reports whether every projected row belongs to a
// distro family (Debian/Ubuntu deb-* or Alpine apk-*) that deduplicates binary
// packages to their source/origin package.
func allDistroSourcePackages(rows []Row) bool {
	if len(rows) == 0 {
		return false
	}
	for _, r := range rows {
		if !strings.HasPrefix(r.Ecosystem, "deb-") && !strings.HasPrefix(r.Ecosystem, "apk-") {
			return false
		}
	}
	return true
}

// waitingRows are the rows of types nothing matches yet.
func waitingRows(p Projection) []Row {
	var out []Row
	for _, r := range p.Rows {
		if eco.IsWaiting(r.Ecosystem) {
			out = append(out, r)
		}
	}
	return out
}

// waitingSummary counts rows by group in plain words: "63 Homebrew
// packages, 1 Homebrew cask".
func waitingSummary(rows []Row) string {
	counts := map[string]int{}
	var keys []string
	for _, r := range rows {
		if counts[r.Ecosystem] == 0 {
			keys = append(keys, r.Ecosystem)
		}
		counts[r.Ecosystem]++
	}
	var parts []string
	for _, k := range keys {
		one, many := groupWords(k)
		parts = append(parts, plural(counts[k], one, many))
	}
	return strings.Join(parts, ", ")
}

// groupWords names a waiting key consistently with the console.
func groupWords(key string) (one, many string) {
	switch key {
	case "brew":
		return "Homebrew package", "Homebrew packages"
	case "brew-cask":
		return "Homebrew cask", "Homebrew casks"
	case "hex":
		return "Hex package", "Hex packages"
	case "pub":
		return "Dart package", "Dart packages"
	case "swift":
		return "Swift package", "Swift packages"
	case "cocoapods":
		return "CocoaPods pod", "CocoaPods pods"
	case "cran":
		return "R package", "R packages"
	case "hackage":
		return "Haskell package", "Haskell packages"
	case "luarocks":
		return "Lua rock", "Lua rocks"
	case "os-windows":
		return "Windows OS", "Windows OS"
	case "os-linux-kernel":
		return "Linux kernel", "Linux kernels"
	}
	if label := rpmLabel(key); label != "" {
		return label + " package", label + " packages"
	}
	return key + " package", key + " packages"
}

// rpmLabel: "Rocky Linux 9" for rpm-rocky-9.
func rpmLabel(key string) string {
	rest, ok := strings.CutPrefix(key, "rpm-")
	if !ok {
		return ""
	}
	fam, rel, _ := strings.Cut(rest, "-")
	names := map[string]string{"rhel": "Red Hat Enterprise Linux", "rocky": "Rocky Linux", "alma": "AlmaLinux", "centos": "CentOS Stream",
		"ol": "Oracle Linux", "amzn": "Amazon Linux", "fedora": "Fedora", "opensuse": "openSUSE Leap", "sles": "SUSE Linux Enterprise"}
	if n, ok := names[fam]; ok {
		return n + " " + rel
	}
	return ""
}

// byTypeList is omitted_by_type in words: "2 github, 1 other".
func byTypeList(p Projection) string {
	var keys []string
	for k := range p.ByType {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		parts = append(parts, thousands(p.ByType[k])+" "+k)
	}
	return strings.Join(parts, ", ")
}

func heldNames(list []Held, skipSubject bool) []string {
	var out []string
	for _, h := range onePerIdentity(list) {
		if skipSubject && h.Reason == reasonSubject {
			continue
		}
		out = append(out, h.Identity())
	}
	return out
}

// awaitingCount is the identities awaiting a choice, the app itself left
// out: it is held as the subject and never blocks a send. The helper's
// scheduled line counts the same way.
func awaitingCount(p Projection) int { return len(heldNames(p.Pending, true)) }

func firstAwaiting(p Projection) string {
	if n := heldNames(p.Pending, true); len(n) > 0 {
		return n[0]
	}
	return "ecosystem/name"
}

// scheduledRetryDelays bounds in-process retries for --scheduled runs when a
// brief local network or DNS outage fails the initial send.
var scheduledRetryDelays = []time.Duration{2 * time.Minute, 5 * time.Minute}

func sendWithRetry(ctx context.Context, client *http.Client, target, token string, bodies [][]byte, scheduled bool) error {
	return sendWithRetryKind(ctx, client, target, token, bodies, scheduled, "")
}

func sendWithRetryKind(ctx context.Context, client *http.Client, target, token string, bodies [][]byte, scheduled bool, scheduleKind string) error {
	err := sendWithScheduleKind(ctx, client, target, token, bodies, scheduled, scheduleKind)
	if !scheduled || err == nil || !errors.Is(err, errLost) {
		return err
	}
	for _, delay := range scheduledRetryDelays {
		if delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return err
			case <-timer.C:
			}
		}
		err = sendWithScheduleKind(ctx, client, target, token, bodies, scheduled, scheduleKind)
		if err == nil || !errors.Is(err, errLost) {
			return err
		}
	}
	return err
}

// nonStdlibRows counts sendable rows excluding Go's synthetic golang/stdlib
// entry so blanket holds on Go repositories cannot slip through as non-empty.
func nonStdlibRows(p Projection) int {
	n := 0
	for _, r := range p.Rows {
		if r.Ecosystem == "golang" && r.Name == "stdlib" {
			continue
		}
		n++
	}
	return n
}

// emptySnapshot reports whether projecting the input yields no usable non-empty
// snapshot: zero packages of covered ecosystems (including tracked subject-only
// stubs where p.Packages == 0), zero sendable rows (all packages omitted/held),
// or a Go blanket hold where only golang/stdlib remains while non-subject
// modules still await a choice in Pending. A pure-stdlib Go binary
// whose only Pending entry is its own main module (reasonSubject) is not a
// blanket hold.
func emptySnapshot(p Projection) bool {
	if p.Packages == 0 || len(p.Rows) == 0 {
		return true
	}
	if nonStdlibRows(p) == 0 && awaitingCount(p) > 0 {
		return true
	}
	return false
}

// sendRun spools a new run, or resends the kept one, and sends it.
func sendRun(ctx context.Context, d *display, o options, sp *spool, st State, cfg Config, rules Rules) error {
	token, err := readToken(cfg.Token)
	if err != nil {
		return err
	}
	client, err := newClient(cfg.CA)
	if err != nil {
		return err
	}
	// A token this spool has not seen is a rotated credential: a new local
	// epoch. The pending run is resent unchanged under it.
	// It may have been committed under the old token with its answer lost;
	// Inbound treats a run ID as its source's in every epoch, so that resend
	// is a replay (204) and records nothing new.
	if c := credential(token); st.Credential != c {
		st.Source, st.Credential, st.Epoch = cfg.Source, c, st.Epoch+1
		if st.Pending != nil {
			st.Pending.Epoch = st.Epoch
		}
		if err := sp.save(st); err != nil {
			return err
		}
	}
	host := cfg.URL
	if u, err := url.Parse(cfg.URL); err == nil {
		host = u.Host
	}
	if !o.scheduled {
		d.Title("send", folderOf(o.config))
		d.Steps(2)
		d.Step("Reading the inventory", tilde(cfg.Input))
	}
	resend := st.Pending != nil
	var p Projection
	unchanged := ""
	rows := 0
	if !resend {
		if o.rescannedProj != nil {
			p = *o.rescannedProj
		} else if p, err = read(cfg, rules); err != nil {
			return err
		}
		if p.WorkloadClass == "" {
			if o.refreshedLive {
				p.WorkloadClass = effectiveWorkloadClass(p.LiveTargetKind, st.LiveTargetKind, o.stack, o.file)
			} else {
				p.WorkloadClass = inferWorkloadClass(p.LiveTargetKind, o.stack)
			}
		}
		// Validate source-kind metadata from the
		// exact bounded input bytes (both --file and stdin) before clearing any
		// prior live-target state or stamping collected_at=now. Saved PatchKeep
		// container/OCI/Kubernetes CycloneDX exports must never be re-sent as a
		// fresh check without inspecting the live target.
		if !o.refreshedLive {
			if p.LiveTargetKind != "" {
				return fmt.Errorf("collect: saved %s inventory was not re-checked; rerun with %s to inspect the live target (nothing sent)", p.LiveTargetKind, liveTargetFlagHint(p.LiveTargetKind))
			}
			if st.LiveTargetKind != "" {
				st.LiveTargetKind = ""
			}
		}
		// An empty snapshot (or Go blanket hold) would replace the source's current inventory.
		if emptySnapshot(p) && !o.allowEmpty {
			return errEmpty
		}
		at := now().UTC().Truncate(time.Second)
		seq := max(st.Next, at.Unix())
		runID := newRun()
		bodies, err := encode(p, runID, seq, at, o.chunkRows)
		if err != nil {
			return err
		}
		digests, err := sp.write(bodies)
		if err != nil {
			return err
		}
		digest := rowsDigest(p)
		if st.Last != nil && st.Last.Rows == digest {
			unchanged = st.Last.At
		}
		st.Pending = &Pending{Run: runID, Sequence: seq, Epoch: st.Epoch, Digests: digests, Rows: digest}
		st.Next = seq + 1
		if err := sp.save(st); err != nil {
			return err
		}
		rows = len(p.Rows)
		if !o.scheduled {
			// Counts only: a send may run from a schedule whose log must
			// never hold a package name. The review shows names.
			split := ""
			if len(bodies) > 1 {
				// A large inventory goes as several requests of one run.
				split = ", in " + thousands(len(bodies)) + " requests"
			}
			d.OK("%s to send, %s omitted%s", plural(len(p.Rows), "package", "packages"), thousands(p.Omitted), split)
			if o.pipedNoManifestDir != "" {
				d.Note("Warning: no local project manifests found in %s beside the piped SBOM — your own project package may appear as a dependency. Run from the project root or pass --repo <dir> / --keep-local.", tilde(o.pipedNoManifestDir))
			}
			if w := waitingRows(p); len(w) > 0 {
				d.Note("%s of them sent so PatchKeep can check them once it has advisory data", thousands(len(w)))
			}
			if hasHomebrewRows(p) {
				d.Note("%s", homebrewCuratedNotice)
			}
			if n := awaitingCount(p); n > 0 {
				d.Note("%s awaiting a choice stay on this machine; the review lists them", thousands(n))
			}
			if n := len(onePerIdentity(p.Kept)); n > 0 {
				d.OK("%s kept local by your choice", thousands(n))
			}
		}
	} else if !o.scheduled {
		d.Note("A run kept from an earlier attempt (run %s) goes first, unchanged; this inventory goes with the next run.", st.Pending.Run[:8])
	}
	bodies, err := sp.bodies(st.Pending)
	if err != nil {
		return err
	}
	var stop func() = func() {}
	if !o.scheduled {
		d.Step("Sending to PatchKeep at "+host, "only these rows, over TLS")
		what := "the kept run"
		if !resend {
			what = plural(rows, "row", "rows")
		}
		stop = d.Spin("sending " + what)
	}
	err = sendWithRetryKind(ctx, client, postURL(cfg.URL), token, bodies, o.scheduled, o.scheduleKind)
	stop()
	if err != nil {
		return err
	}
	// Only 204 removes the run.
	done := st.Pending
	acceptedAt := now()
	st.Pending = nil
	if done.Rows != "" {
		st.Last = &Accepted{Rows: done.Rows, At: acceptedAt.Format(logTime)}
	}
	if err := sp.save(st); err != nil {
		return err
	}
	sp.clearChunks()
	if !resend {
		persistNonInteractiveMetaWithConfig(o, cfg)
	}
	if o.scheduled {
		// Counts only, never a name, with the time (defects 10 and 11).
		line := fmt.Sprintf("%s patkp collect: accepted", acceptedAt.Format(logTime))
		if resend {
			line += " the kept run"
		} else {
			line += fmt.Sprintf(": %s rows sent, %s omitted, %s awaiting a choice (kept local)", thousands(len(p.Rows)), thousands(p.Omitted), thousands(awaitingCount(p)))
		}
		if unchanged != "" {
			line += "; unchanged since the last accepted run"
		}
		fmt.Fprintln(d.w, line)
		return nil
	}
	d.OK("Accepted at %s (run %s)", acceptedAt.Format(logTime), done.Run[:8])
	if unchanged != "" {
		d.Note("Unchanged since the inventory accepted at %s. Freshness updated; check the console for current assessment status.", unchanged)
	}
	if cfg.SummaryURL != "" && cfg.SummaryToken != "" {
		if line := fetchPostUploadSummary(ctx, client, cfg, token); line != "" {
			d.Note("%s", line)
		}
	}
	again := collectCommand(o)
	if resend {
		liveKind := savedLiveTargetKind(cfg.Input)
		if liveKind == "" && st.LiveTargetKind != "" && !isNonLiveInput(cfg) {
			liveKind = st.LiveTargetKind
		} else if liveKind == "image" && (st.LiveTargetKind == "k8s-workload" || st.LiveTargetKind == "k8s-scope" || st.LiveTargetKind == "oci-image" || st.LiveTargetKind == "tar" || st.LiveTargetKind == "docker-tar") {
			liveKind = st.LiveTargetKind
		}
		if liveKind != "" && !o.rescan && o.container == "" && o.image == "" && o.tar == "" && o.stack != "oci-image" && o.stack != "k8s-workload" {
			d.Note("Pending run sent. To inspect the live %s target again, rerun with %s.", liveKind, liveTargetFlagHint(liveKind))
		} else {
			d.Next(nextStep{say: "Send the current inventory now:", cmds: [][]string{again}})
		}
	} else if o.interactive {
		if unchanged == "" {
			d.Note("PatchKeep matches it now; its risks show in the console within a minute or two.")
		}
	} else if o.stack == "" && !o.rescan && o.container == "" && o.image == "" && o.tar == "" && !isNativeMachineStack(o.stack) && cfg.Format != "go-binary" && filepath.Base(cfg.Input) == "inventory.json" {
		if unchanged != "" {
			d.Note("To refresh later, regenerate inventory.json (for example with patkp or patkp-inventory.sh) before sending again.")
		} else {
			d.Note("PatchKeep matches it now; its risks show in the console within a minute or two. To refresh later, regenerate inventory.json (for example with patkp or patkp-inventory.sh) before sending again.")
		}
	} else {
		say := "PatchKeep matches it now; its risks show in the console within a minute or two. To refresh later, run the same command again:"
		if unchanged != "" {
			say = "To refresh later, run the same command again:"
		}
		d.Next(nextStep{say: say, cmds: [][]string{again}})
	}
	return nil
}

// fetchPostUploadSummary performs an optional best-effort read-only
// GET /v1/alerts/summary (ADR-0052, schema patchkeep.summary.v1) using a
// separate summary token file, strictly preserving write-only POST /v1/reports
// (SEC-02). Never sends reportToken, never fails an accepted upload, and never
// prints raw server errors.
func fetchPostUploadSummary(ctx context.Context, client *http.Client, cfg Config, reportToken string) string {
	tok, err := readToken(cfg.SummaryToken)
	if err != nil {
		return ""
	}
	// SEC-02: never send the write-capable Report token to the read-only summary endpoint.
	if reportToken != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(reportToken)) == 1 {
		return ""
	}
	qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	target := strings.TrimSuffix(cfg.SummaryURL, "/") + "/v1/alerts/summary"
	req, err := http.NewRequestWithContext(qctx, "GET", target, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "patkp-collect")
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return ""
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 128<<10))
	if err != nil {
		return ""
	}
	var doc struct {
		Schema       string `json:"schema"`
		TotalSources int64  `json:"total_sources"`
		Truncated    bool   `json:"truncated"`
		Sources      []struct {
			SourceID string `json:"source_id"`
			State    string `json:"state"`
			Summary  *struct {
				Urgent    int64 `json:"urgent"`
				Exploited int64 `json:"exploited"`
				Malware   int64 `json:"malware"`
				Open      int64 `json:"open"`
			} `json:"summary"`
		} `json:"sources"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || doc.Schema != "patchkeep.summary.v1" {
		return ""
	}
	// Prefer this source's own counts when present in the summary; fall back to
	// aggregated project counts across evaluated sources.
	for _, s := range doc.Sources {
		if strings.EqualFold(s.SourceID, cfg.Source) {
			if s.Summary != nil {
				return fmt.Sprintf("Current source summary (%s): %d urgent, %d open (this upload may still be matching; check the console in a minute for updated results).",
					s.State, s.Summary.Urgent, s.Summary.Open)
			}
			if s.State != "" {
				return fmt.Sprintf("Current source status: %s (check the console in a minute for updated results).", s.State)
			}
		}
	}
	var urgent, open int64
	evaluated := 0
	for _, s := range doc.Sources {
		if s.Summary != nil {
			urgent += s.Summary.Urgent
			open += s.Summary.Open
			evaluated++
		}
	}
	if evaluated == 0 {
		return ""
	}
	extra := ""
	if doc.Truncated {
		extra = fmt.Sprintf(" across first %d of %d sources", len(doc.Sources), doc.TotalSources)
	}
	return fmt.Sprintf("Project alert summary%s: %d urgent, %d open (this upload may still be matching; check the console in a minute for updated results).", extra, urgent, open)
}

// explain is --explain: what each mode does and never does. It runs
// nothing.
func explain(d *display) {
	d.Title("collect", "what each step does")
	for _, s := range []struct{ name, does, never string }{
		{"--setup FILE", "Reads the setup file the console saved, makes the source's folder (~/.patkp/<source>/, readable only by you), writes source.json (only if none is there), source.token and inbound-ca.pem, and deletes the setup file, which holds the token.",
			"contact anything, print the token, or write through a link or into a folder others can read."},
		{"--config FILE --review", "Reads the inventory the config names and shows what the next run would send: counts, a sample, and what stays on this machine and why. --full prints every request byte for byte.",
			"send, spool or write a file."},
		{"--config FILE --track NAME / --keep-local NAME", "Records your choice for a held name in consent.json. --keep-local-held keeps every name awaiting a choice local; --keep-local-from FILE every name a file lists.",
			"send anything."},
		{"--config FILE", "Reads the inventory, writes the run to the spool, then sends only the rows the review showed (ecosystem, name and version) to the PatchKeep address in source.json, over TLS with its own CA. A run that does not arrive is kept and goes first next time.",
			"send a held name, a path, a host name or anything from your environment, use a proxy, or follow a redirect."},
		{"--scheduled", "For cron, systemd and CI logs: one dated line with counts only (retries brief network outages).", "print a package name."},
	} {
		d.Text(1, s.name)
		d.Text(6, "Does: "+s.does)
		d.Text(6, "Never: "+s.never)
		d.Blank()
	}
	d.Text(1, "Colour and the spinner appear only in a terminal, and never with NO_COLOR, TERM=dumb, --plain or --scheduled.")
}
