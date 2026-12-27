package diagwire

import (
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/PatchKeep/collectors/internal/ecosystem"
)

var (
	uuidPattern       = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	cliVerPattern     = regexp.MustCompile(`^(?:unknown|dev|v?[0-9]{1,6}(?:\.[0-9]{1,6}){0,3})$`)
	numVerPattern     = regexp.MustCompile(`^[0-9]{1,6}(?:\.[0-9]{1,6}){0,3}$`)
	toolVerPattern    = regexp.MustCompile(`^[0-9]{1,6}(?:\.[0-9]{1,6}){1,3}$`)
	stackFramePattern = regexp.MustCompile(`^(?:cmd|internal)/[A-Za-z0-9_/-]+(?:\.[A-Za-z0-9_/-]+)*\.go:[0-9]{1,6}$`)

	ValidArgsShape = map[string]bool{
		"--config": true, "--review": true, "--scheduled": true, "--plain": true,
		"--setup": true, "--zero-identity": true, "--explain": true, "--save": true,
		"--dir": true, "--stack": true, "--format": true, "--send": true,
		"--out": true, "--version": true, "--help": true,
		"collect": true, "report-issue": true,
		"<path>": true, "<file>": true, "<dir>": true, "<value>": true,
	}
	ValidGitErrClasses = map[string]bool{
		"not_git_repo": true, "git_missing": true, "git_failed": true,
		"git_timeout": true, "permission_denied": true, "other": true,
	}
	ValidDetectedFormats = map[string]bool{
		"CycloneDX": true, "SPDX": true, "Go binary": true,
		"cyclonedx": true, "spdx": true, "projection": true, "go-binary": true, "unknown": true,
	}
	ValidErrorClasses = map[string]bool{
		"discover_empty": true, "discover_unsupported": true,
		"project_malformed": true, "project_too_large": true,
		"project_too_many": true, "project_empty": true,
		"helper_missing": true, "helper_nonzero": true, "helper_bad_json": true,
		"network_error": true, "http_5xx": true, "tls_error": true,
		"timeout": true, "panic": true, "other": true,
	}
	ValidSortingReasons = map[string]bool{
		"matches a private pattern":                                               true,
		"shares org with this repo — likely private":                              true,
		"names a registry or download location":                                   true,
		"internal or unqualified host":                                            true,
		"local or unpublished version":                                            true,
		"no package URL":                                                          true,
		"malformed package URL":                                                   true,
		"name Inbound cannot take":                                                true,
		"reserved drill name":                                                     true,
		"local replacement":                                                       true,
		"the inventory's own subject, not a dependency":                           true,
		"looks public; kept local by your choice":                                 true,
		"installed from another publisher; not covered":                           true,
		"origin unknown; not covered":                                             true,
		"installed from the distribution's backports; not covered":                true,
		"origin not stated (only the PatchKeep host scan states it); not covered": true,
		"distribution release unknown; not covered":                               true,
		"source package not stated; not covered":                                  true,
		"version not in dpkg form; not covered":                                   true,
		"distribution not supported yet; not covered":                             true,
		"matches a private pattern; not covered":                                  true,
		"version not in apk form; not covered":                                    true,
		"version not in rpm form; not covered":                                    true,
		"from another tap":                                                        true,
		"tap not stated":                                                          true,
		"package type not monitored (covered: " + strings.Join(ecosystem.Covered, ", ") + ", deb-ubuntu-<release>, deb-debian-<release>, apk-alpine-<release>; sent and waiting for data: " + strings.Join(ecosystem.Waiting, ", ") + ", rpm-<distribution>-<release>)": true,
	}

	ValidGOOS = map[string]bool{
		"darwin": true, "linux": true, "windows": true,
		"freebsd": true, "openbsd": true, "netbsd": true, "other": true,
	}
	ValidGOARCH = map[string]bool{
		"amd64": true, "arm64": true, "386": true, "arm": true, "other": true,
	}
	ValidShells = map[string]bool{
		"zsh": true, "bash": true, "fish": true, "sh": true,
		"dash": true, "ksh": true, "pwsh": true, "other": true,
	}
	ValidTerms = map[string]bool{
		"screen": true, "screen-256color": true, "xterm": true,
		"xterm-256color": true, "tmux-256color": true, "dumb": true,
		"linux": true, "vt100": true, "other": true,
	}
	ValidTermPrograms = map[string]bool{
		"Apple_Terminal": true, "iTerm.app": true, "vscode": true,
		"tmux": true, "WezTerm": true, "ghostty": true, "other": true,
	}
	ValidToolKeys = map[string]bool{
		"git": true, "go": true, "node": true, "npm": true,
		"pnpm": true, "yarn": true, "python3": true, "uv": true, "pip": true,
	}
	ValidPatchKeepFlags = map[string]bool{
		"has_console_url": true, "has_console_ca": true,
		"has_diag_url": true, "no_diagnostics": true,
	}

	ValidTriggers = map[string]bool{
		"discover_empty":       true,
		"discover_unsupported": true,
		"project_malformed":    true,
		"project_empty":        true,
		"sort_feedback":        true,
		"helper_error":         true,
		"network_error":        true,
		"panic":                true,
		"manual":               true,
	}

	ValidModes = map[string]bool{
		"interactive": true,
		"collect":     true,
		"setup":       true,
		"zero":        true,
		"manual":      true,
	}

	// Closed manifest-type vocabulary for Tier 1 discovery counts.
	ValidManifestTypes = map[string]bool{
		"package-lock.json":   true,
		"npm-shrinkwrap.json": true,
		"go.work":             true,
		"go.mod":              true,
		"uv.lock":             true,
		"requirements.txt":    true,
		"sbom:cyclonedx":      true,
		"sbom:spdx":           true,
		"pnpm-lock.yaml":      true,
		"yarn.lock":           true,
		"Cargo.lock":          true,
		"poetry.lock":         true,
		"Pipfile.lock":        true,
		"Gemfile.lock":        true,
		"composer.lock":       true,
		"packages.lock.json":  true,
		"pom.xml":             true,
		"gradle.lockfile":     true,
	}

	// Fixed allowlist of recognized SBOM/projection top-level keys for Tier 1.
	RecognizedTopKeys = map[string]bool{
		"bomFormat":     true,
		"specVersion":   true,
		"spdxVersion":   true,
		"SPDXID":        true,
		"format":        true,
		"components":    true,
		"packages":      true,
		"dependencies":  true,
		"rows":          true,
		"go_mod":        true,
		"metadata":      true,
		"omitted_count": true,
	}

	// Closed trace step & outcome vocabularies for Tier 1.
	ValidTraceSteps = map[string]bool{
		"start":        true,
		"discover":     true,
		"git_ls_files": true,
		"walk_dir":     true,
		"helper_run":   true,
		"project":      true,
		"review":       true,
		"pair":         true,
		"send":         true,
		"panic":        true,
	}
	ValidTraceOutcomes = map[string]bool{
		"ok":          true,
		"empty":       true,
		"unsupported": true,
		"malformed":   true,
		"error":       true,
		"timeout":     true,
		"skipped":     true,
		"fallback":    true,
	}
)

// CanonicalManifestType maps a filename to the closed Tier 1 manifest vocabulary.
func CanonicalManifestType(base string) (string, bool) {
	low := strings.ToLower(strings.TrimSpace(base))
	if strings.HasSuffix(low, ".cdx.json") {
		return "sbom:cyclonedx", true
	}
	if strings.HasSuffix(low, ".spdx.json") {
		return "sbom:spdx", true
	}
	if ValidManifestTypes[base] {
		return base, true
	}
	return "", false
}

// ValidateBundle enforces the diagnostic schema, closed enums, Tier 1 purity, and bounds.
func ValidateBundle(b Bundle) error {
	if b.SchemaV != SchemaVersion {
		return errors.New("unsupported schema_v")
	}
	if !uuidPattern.MatchString(b.ReportID) {
		return errors.New("invalid report_id")
	}
	if _, err := time.Parse(time.RFC3339, b.CreatedAt); err != nil {
		return errors.New("invalid created_at")
	}
	if b.Tier != "standard" && b.Tier != "expanded" {
		return errors.New("invalid tier")
	}
	if b.Tier == "standard" && b.Expanded != nil {
		return errors.New("expanded block not allowed in standard tier")
	}
	if !ValidTriggers[b.Trigger] {
		return errors.New("invalid trigger")
	}
	if !ValidModes[b.CLI.Mode] {
		return errors.New("invalid cli.mode")
	}
	if !cliVerPattern.MatchString(b.CLI.Version) {
		return errors.New("invalid cli.version")
	}
	if len(b.CLI.ArgsShape) > 32 {
		return errors.New("cli.args_shape exceeds 32")
	}
	for _, a := range b.CLI.ArgsShape {
		if !ValidArgsShape[a] {
			return errors.New("invalid cli.args_shape entry")
		}
	}
	if !ValidGOOS[b.Env.GOOS] || !ValidGOARCH[b.Env.GOARCH] {
		return errors.New("invalid env os/arch")
	}
	if b.Env.OSRelease != "" && !numVerPattern.MatchString(b.Env.OSRelease) {
		return errors.New("invalid env.os_release")
	}
	if b.Env.Shell != "" && !ValidShells[b.Env.Shell] {
		return errors.New("invalid env.shell")
	}
	if b.Env.Term != "" && !ValidTerms[b.Env.Term] {
		return errors.New("invalid env.term")
	}
	if b.Env.TermProgram != "" && !ValidTermPrograms[b.Env.TermProgram] {
		return errors.New("invalid env.term_program")
	}
	for k, v := range b.Env.Tools {
		if !ValidToolKeys[k] || !toolVerPattern.MatchString(v) {
			return errors.New("invalid env.tools entry")
		}
	}
	for k := range b.Env.PatchKeepFlags {
		if !ValidPatchKeepFlags[k] {
			return errors.New("invalid env.patchkeep_flags key")
		}
	}
	if b.Expanded != nil && utf8.RuneCountInString(b.Expanded.UserNote) > 500 {
		return errors.New("user_note exceeds 500 runes")
	}
	if len(b.Trace) > 40 {
		return errors.New("trace exceeds 40 entries")
	}
	for _, tr := range b.Trace {
		if !ValidTraceSteps[tr.Step] || !ValidTraceOutcomes[tr.Outcome] {
			return errors.New("invalid trace step or outcome")
		}
	}
	if b.Discovery != nil {
		if b.Discovery.GitErrClass != "" && !ValidGitErrClasses[b.Discovery.GitErrClass] {
			return errors.New("invalid discovery.git_err_class")
		}
		for k, v := range b.Discovery.ScannableByType {
			if !ValidManifestTypes[k] || v < 0 {
				return errors.New("invalid discovery scannable_by_type")
			}
		}
		for k, v := range b.Discovery.OtherByType {
			if !ValidManifestTypes[k] || v < 0 {
				return errors.New("invalid discovery other_by_type")
			}
		}
	}
	if b.Sorting != nil {
		if b.Sorting.DetectedFormat != "" && !ValidDetectedFormats[b.Sorting.DetectedFormat] {
			return errors.New("invalid sorting.detected_format")
		}
		for _, k := range b.Sorting.RecognizedTopKeys {
			if !RecognizedTopKeys[k] {
				return errors.New("unrecognized key in recognized_top_keys")
			}
		}
		if len(b.Sorting.ReasonCounts) > 64 {
			return errors.New("sorting.reason_counts exceeds 64 entries")
		}
		for k, v := range b.Sorting.ReasonCounts {
			if !ValidSortingReasons[k] || v < 0 {
				return errors.New("invalid sorting.reason_counts entry")
			}
		}
		for _, m := range []map[string]int{b.Sorting.EcosystemCounts, b.Sorting.ByType} {
			if len(m) > 64 {
				return errors.New("sorting map exceeds 64 entries")
			}
			for k, v := range m {
				if (!ecosystem.IsAccepted(k) && ecosystem.CountKey(k) != k) || v < 0 {
					return errors.New("invalid sorting ecosystem/type key")
				}
			}
		}
	}
	if b.Error != nil {
		if b.Error.Class != "" && !ValidErrorClasses[b.Error.Class] {
			return errors.New("invalid error.class")
		}
		if len(b.Error.StackFrames) > 32 {
			return errors.New("stack_frames exceeds 32")
		}
		for _, f := range b.Error.StackFrames {
			if !stackFramePattern.MatchString(f) || strings.Contains(f, "..") {
				return errors.New("invalid stack_frames entry")
			}
		}
	}
	if b.Expanded != nil {
		if len(b.Expanded.RelativeManifests) > 64 {
			return errors.New("relative_manifests exceeds 64")
		}
		for _, m := range b.Expanded.RelativeManifests {
			if utf8.RuneCountInString(m) > 160 {
				return errors.New("relative_manifests entry exceeds 160 runes")
			}
		}
		if len(b.Expanded.PathDirs) > 32 {
			return errors.New("path_dirs exceeds 32")
		}
		if len(b.Expanded.HelperStderr) > 4096 {
			return errors.New("helper_stderr exceeds 4096 bytes")
		}
		if utf8.RuneCountInString(b.Expanded.ErrorMessage) > 512 {
			return errors.New("error_message exceeds 512 runes")
		}
		if len(b.Expanded.HeldSamples) > 25 {
			return errors.New("held_samples exceeds 25")
		}
	}
	return nil
}
