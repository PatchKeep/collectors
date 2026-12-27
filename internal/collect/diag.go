package collect

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/PatchKeep/collectors/internal/diagwire"
	"github.com/PatchKeep/collectors/internal/ecosystem"
)

// CLIVersion is set by cmd/patkp from the build-time version
// (-X main.version=...). Empty values fall back to "unknown".
var CLIVersion = "unknown"

var cliVersionNormalizePattern = regexp.MustCompile(`^v?([0-9]{1,6}(?:\.[0-9]{1,6}){0,3})(?:$|[-+ ])`)

func resolvedCLIVersion() string {
	v := strings.TrimSpace(CLIVersion)
	if v == "" {
		return "unknown"
	}
	if m := cliVersionNormalizePattern.FindStringSubmatch(v); m != nil {
		return m[1]
	}
	return "unknown"
}

// Hard secret scrubber patterns. Enforced in BOTH Tier 1 and Tier 2.
var (
	rePEMBlock    = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----`)
	reAuthHeader  = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}`)
	reURLCreds    = regexp.MustCompile(`(https?://)([^/\s:@]+):([^/\s@]+)@`)
	reKnownTokens = regexp.MustCompile(`\b((?:pk|pkzk)_[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{16,})`)
	reJWT         = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)
	reEmail       = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	reWindowsRoot = regexp.MustCompile(`^(?:[A-Za-z]:[/\\]|[/\\]{2})`)
	reUnixHome    = regexp.MustCompile(`(/(?:Users|home)/[^/\s:'"]+)`)
	reWSLWinTilde = regexp.MustCompile(`(/mnt/[a-zA-Z])~(/|$)`)
	reKVSecret    = regexp.MustCompile(`(?i)\b(token|poll_secret|cli_token|password|secret|api_key|authorization)\s*[:=]\s*["']?([^\s"',}]{6,})["']?`)
)

func scrubSecrets(s, homeDir string) string {
	if s == "" {
		return ""
	}
	out := s
	// Windows tools can mix separators and change drive or directory case.
	// Match the full known home before the generic path scrubber sees a space.
	if reWindowsRoot.MatchString(homeDir) {
		home := strings.TrimRight(strings.ReplaceAll(homeDir, `\`, "/"), "/")
		if home == "" || len(home) > 128<<10 {
			return "[REDACTED]"
		}
		pattern := strings.ReplaceAll(regexp.QuoteMeta(home), "/", `[/\\]`)
		matcher, err := regexp.Compile("(?i)" + pattern)
		if err != nil {
			return "[REDACTED]"
		}
		out = matcher.ReplaceAllString(out, "~")
	} else if homeDir != "" && homeDir != "/" {
		out = strings.ReplaceAll(out, homeDir, "~")
	}
	out = rePEMBlock.ReplaceAllString(out, "[REDACTED_PEM]")
	out = reURLCreds.ReplaceAllString(out, "${1}[REDACTED]@")
	out = reAuthHeader.ReplaceAllString(out, "$1 [REDACTED]")
	out = reKnownTokens.ReplaceAllString(out, "[REDACTED_TOKEN]")
	out = reJWT.ReplaceAllString(out, "[REDACTED_JWT]")
	out = reKVSecret.ReplaceAllString(out, "$1=[REDACTED]")
	out = reEmail.ReplaceAllString(out, "[REDACTED_EMAIL]")
	out = reUnixHome.ReplaceAllString(out, "~")
	out = reWSLWinTilde.ReplaceAllString(out, "${1}/Users/~${2}")
	return out
}

func sanitizeHomePath(p, homeDir string) string {
	if p == "" {
		return ""
	}
	return scrubSecrets(filepath.ToSlash(p), homeDir)
}

func truncateStringBytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	b := s[:maxBytes]
	for len(b) > 0 && !utf8.ValidString(b) {
		b = b[:len(b)-1]
	}
	return b
}

func truncateStringRunes(s string, maxRunes int) string {
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes])
}

// DiagInput holds the local context captured when a CLI problem or finding/sorting
// anomaly occurs. BuildDiagBundle projects it cleanly into Tier 1 or Tier 2.
type DiagInput struct {
	Trigger        string
	Mode           string
	ArgsShape      []string
	Repo           *discoveredRepo
	Projection     *Projection
	RawInputJSON   []byte // inspected ONLY for recognized top-level keys & byte size; never sent
	InputBytes     int64
	DetectedFormat string
	ErrorClass     string
	ErrorMessage   string
	HTTPStatus     int
	ExitCode       int
	StackFrames    []string
	HelperStderr   string
	Trace          []diagwire.TraceEntry
	UserNote       string
	Cwd            string
	HomeDir        string
}

var toolVersionPattern = regexp.MustCompile(`^(?:git version |go version go|Python |v)?([0-9]{1,6}(?:\.[0-9]{1,6}){1,3})(?:$|[-+ (])`)

func knownEnvLabel(raw string, known ...string) string {
	for _, label := range known {
		if raw == label {
			return label
		}
	}
	return "other"
}

func probeToolVersion(name string, args ...string) string {
	p, err := exec.LookPath(name)
	if err != nil || p == "" {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, p, args...)
	if name == "go" {
		cmd.Env = isolatedGoEnv(os.Environ())
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return ""
	}
	line := strings.TrimSpace(strings.Split(string(out), "\n")[0])
	match := toolVersionPattern.FindStringSubmatch(line)
	if match == nil {
		return ""
	}
	return match[1]
}

func collectEnvInfo(env Env, cwd string) diagwire.EnvInfo {
	lookup := env.Lookup
	if lookup == nil {
		lookup = os.LookupEnv
	}
	get := func(k string) string {
		v, _ := lookup(k)
		return strings.TrimSpace(v)
	}
	shell := filepath.Base(get("SHELL"))
	if shell == "." || shell == "/" {
		shell = ""
	}
	_, cwdErr := os.Stat(cwd)
	hasProxy := get("HTTP_PROXY") != "" || get("HTTPS_PROXY") != "" || get("http_proxy") != "" || get("https_proxy") != ""
	tools := map[string]string{
		"git":     probeToolVersion("git", "--version"),
		"go":      probeToolVersion("go", "version"),
		"node":    probeToolVersion("node", "--version"),
		"npm":     probeToolVersion("npm", "--version"),
		"python3": probeToolVersion("python3", "--version"),
	}
	for key, version := range tools {
		if version == "" {
			delete(tools, key)
		}
	}
	flags := map[string]bool{
		"has_console_url": get("PATKP_CONSOLE_URL") != "" || get("PATCHKEEP_CONSOLE_URL") != "",
		"has_console_ca":  get("PATKP_CONSOLE_CA_FILE") != "" || get("PATCHKEEP_CONSOLE_CA_FILE") != "",
		"has_diag_url":    get("PATKP_DIAG_URL") != "" || get("PATCHKEEP_DIAG_URL") != "",
		"no_diagnostics":  get("PATKP_NO_DIAGNOSTICS") == "1" || get("PATCHKEEP_NO_DIAGNOSTICS") == "1",
	}
	return diagwire.EnvInfo{
		GOOS:   runtime.GOOS,
		GOARCH: runtime.GOARCH,

		Shell:          knownEnvLabel(shell, "zsh", "bash", "fish", "sh", "dash", "ksh", "pwsh"),
		Term:           knownEnvLabel(get("TERM"), "screen", "screen-256color", "xterm", "xterm-256color", "tmux-256color", "dumb", "linux", "vt100"),
		TermProgram:    knownEnvLabel(get("TERM_PROGRAM"), "Apple_Terminal", "iTerm.app", "vscode", "tmux", "WezTerm", "ghostty"),
		IsTTY:          env.Terminal,
		IsUTF8:         utf8Locale(env),
		TermWidth:      Width(env, os.Stdout),
		SSHSession:     get("SSH_CONNECTION") != "" || get("SSH_TTY") != "",
		CwdExists:      cwd != "" && cwdErr == nil,
		HasProxyEnv:    hasProxy,
		Tools:          tools,
		PatchKeepFlags: flags,
	}
}

// BuildDiagBundle builds a strictly validated diagnostic bundle.
// Tier "standard" contains ZERO private names, custom filenames, relative paths,
// arbitrary JSON keys, or raw helper stderr.
func BuildDiagBundle(in DiagInput, env Env, tier string, reportID string, now time.Time) diagwire.Bundle {
	if tier != "expanded" {
		tier = "standard"
	}
	if reportID == "" {
		reportID = diagwire.NewUUIDv4()
	}
	if !diagwire.ValidTriggers[in.Trigger] {
		in.Trigger = "manual"
	}
	if !diagwire.ValidModes[in.Mode] {
		in.Mode = "manual"
	}
	home := in.HomeDir
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	cwd := in.Cwd
	if cwd == "" {
		cwd, _ = os.Getwd()
	}

	b := diagwire.Bundle{
		SchemaV:   diagwire.SchemaVersion,
		ReportID:  reportID,
		CreatedAt: now.UTC().Format(time.RFC3339),
		Tier:      tier,
		Trigger:   in.Trigger,
		CLI: diagwire.CLIInfo{
			Version:   resolvedCLIVersion(),
			Mode:      in.Mode,
			ArgsShape: in.ArgsShape,
		},
		Env: collectEnvInfo(env, cwd),
	}

	// Trace (closed enums only, max 40).
	if len(in.Trace) > 0 {
		start := 0
		if len(in.Trace) > 40 {
			start = len(in.Trace) - 40
		}
		for _, tr := range in.Trace[start:] {
			if diagwire.ValidTraceSteps[tr.Step] && diagwire.ValidTraceOutcomes[tr.Outcome] {
				b.Trace = append(b.Trace, tr)
			}
		}
	}

	// Discovery (Tier 1: strictly closed manifest types & counts; zero custom filenames/paths).
	if in.Repo != nil {
		scByType := map[string]int{}
		otByType := map[string]int{}
		maxDepth := 0
		for _, t := range in.Repo.Scannable {
			if ct, ok := diagwire.CanonicalManifestType(t.Manifest); ok {
				scByType[ct]++
			}
			if d := manifestDepth(t.RelDir); d > maxDepth {
				maxDepth = d
			}
		}
		for _, t := range in.Repo.Other {
			if ct, ok := diagwire.CanonicalManifestType(t.Manifest); ok {
				otByType[ct]++
			}
			if d := manifestDepth(t.RelDir); d > maxDepth {
				maxDepth = d
			}
		}
		b.Discovery = &diagwire.DiscoveryInfo{
			UsedGit:          in.Repo.UsedGit,
			WalkDepthHit:     !in.Repo.UsedGit && maxDepth >= 3,
			FilesScanned:     len(in.Repo.Scannable) + len(in.Repo.Other),
			ScannableByType:  scByType,
			OtherByType:      otByType,
			MaxManifestDepth: maxDepth,
		}
	}

	// Sorting (Tier 1: recognized top-level keys + counts/histograms only).
	if in.Projection != nil || len(in.RawInputJSON) > 0 || in.DetectedFormat != "" {
		si := &diagwire.SortingInfo{
			DetectedFormat: in.DetectedFormat,
			InputBytes:     in.InputBytes,
		}
		if len(in.RawInputJSON) > 0 {
			if si.InputBytes == 0 {
				si.InputBytes = int64(len(in.RawInputJSON))
			}
			var rawMap map[string]json.RawMessage
			if json.Unmarshal(in.RawInputJSON, &rawMap) == nil {
				for k := range rawMap {
					if diagwire.RecognizedTopKeys[k] {
						si.RecognizedTopKeys = append(si.RecognizedTopKeys, k)
					} else {
						si.OtherTopKeyCount++
					}
				}
				sort.Strings(si.RecognizedTopKeys)
			}
		}
		if in.Projection != nil {
			p := in.Projection
			if si.DetectedFormat == "" {
				si.DetectedFormat = p.Format
			}
			si.Counts = diagwire.SortingCounts{
				Sendable:   len(p.Rows),
				Tracked:    len(p.Tracked),
				Pending:    len(p.Pending),
				Kept:       len(p.Kept),
				NotCovered: len(p.NotCovered),
				Omitted:    p.Omitted,
				Packages:   p.Packages,
			}
			reasons := map[string]int{}
			ecos := map[string]int{}
			for _, r := range p.Rows {
				ecos[diagEcosystem(r.Ecosystem)]++
			}
			for _, h := range p.Pending {
				reasons[h.Reason]++
				ecos[diagEcosystem(h.Ecosystem)]++
			}
			for _, h := range p.Kept {
				reasons[h.Reason]++
				ecos[diagEcosystem(h.Ecosystem)]++
			}
			for _, h := range p.NotCovered {
				reasons[h.Reason]++
				ecos[diagEcosystem(h.Ecosystem)]++
			}
			for k, v := range p.Counted {
				reasons[k] += v
			}
			if len(reasons) > 0 {
				si.ReasonCounts = reasons
			}
			if len(ecos) > 0 {
				si.EcosystemCounts = ecos
			}
			if len(p.ByType) > 0 {
				si.ByType = p.ByType
			}
		}
		b.Sorting = si
	}

	// Error (Tier 1: closed class + HTTP/exit codes + package-relative panic frames only).
	if in.ErrorClass != "" || in.HTTPStatus != 0 || in.ExitCode != 0 || len(in.StackFrames) > 0 {
		frames := in.StackFrames
		if len(frames) > 32 {
			frames = frames[:32]
		}
		b.Error = &diagwire.ErrorInfo{
			Class:       in.ErrorClass,
			HTTPStatus:  in.HTTPStatus,
			ExitCode:    in.ExitCode,
			StackFrames: frames,
		}
	}

	// Tier 2 (Expanded — explicit opt-in + mandatory preview).
	if tier == "expanded" {
		exp := &diagwire.ExpandedInfo{
			UserNote:     truncateStringRunes(scrubSecrets(strings.TrimSpace(in.UserNote), home), 500),
			SanitizedCwd: sanitizeHomePath(cwd, home),
			HelperStderr: truncateStringBytes(scrubSecrets(strings.TrimSpace(in.HelperStderr), home), 4096),
			ErrorMessage: truncateStringRunes(scrubSecrets(strings.TrimSpace(in.ErrorMessage), home), 512),
		}
		if in.Repo != nil {
			var rels []string
			for _, t := range append(append([]discoveredTarget{}, in.Repo.Scannable...), in.Repo.Other...) {
				rel := t.Manifest
				if t.RelDir != "" && t.RelDir != "." {
					rel = t.RelDir + "/" + t.Manifest
				}
				rel = sanitizeHomePath(rel, home)
				if len(rel) > 160 {
					rel = rel[:160]
				}
				rels = append(rels, rel)
				if len(rels) >= 64 {
					break
				}
			}
			exp.RelativeManifests = rels
		}
		if env.Lookup != nil {
			if rawPath, ok := env.Lookup("PATH"); ok && rawPath != "" {
				for _, dir := range filepath.SplitList(rawPath) {
					if dir == "" {
						continue
					}
					exp.PathDirs = append(exp.PathDirs, sanitizeHomePath(dir, home))
					if len(exp.PathDirs) >= 32 {
						break
					}
				}
			}
		}
		if in.Projection != nil {
			var samples []diagwire.HeldSample
			for _, h := range append(append(append([]Held{}, in.Projection.Pending...), in.Projection.Kept...), in.Projection.NotCovered...) {
				samples = append(samples, diagwire.HeldSample{
					Ecosystem: h.Ecosystem,
					Name:      scrubSecrets(h.Name, home),
					Version:   scrubSecrets(h.Version, home),
					Reason:    h.Reason,
				})
				if len(samples) >= 25 {
					break
				}
			}
			exp.HeldSamples = samples
		}
		b.Expanded = exp
	}
	return b
}

func diagEcosystem(key string) string {
	if ecosystem.IsAccepted(key) {
		return key
	}
	return ecosystem.CountKey(key)
}

func manifestDepth(relDir string) int {
	if relDir == "" || relDir == "." {
		return 0
	}
	return strings.Count(filepath.ToSlash(filepath.Clean(relDir)), "/") + 1
}

// resolveDiagDestination validates and pins the effective diagnostic origin.
// Non-HTTPS URLs are refused outright.
func resolveDiagDestination(env Env) (origin string, caFile string, isCustom bool, err error) {
	lookup := env.Lookup
	if lookup == nil {
		lookup = os.LookupEnv
	}
	raw, _ := lookup("PATKP_DIAG_URL")
	if strings.TrimSpace(raw) == "" {
		raw, _ = lookup("PATCHKEEP_DIAG_URL")
	}
	raw = strings.TrimSpace(raw)
	ca, _ := lookup("PATKP_DIAG_CA_FILE")
	if strings.TrimSpace(ca) == "" {
		ca, _ = lookup("PATCHKEEP_DIAG_CA_FILE")
	}
	ca = strings.TrimSpace(ca)
	if raw == "" {
		return diagwire.DefaultURL, ca, false, nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", "", false, errors.New("PATKP_DIAG_URL must be an https:// origin (for example https://127.0.0.1:8449)")
	}
	norm := "https://" + u.Host
	return norm, ca, norm != diagwire.DefaultURL, nil
}

func diagHTTPClient(caFile string) (*http.Client, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		pemBytes, err := os.ReadFile(caFile)
		if err != nil || len(pemBytes) > 64<<10 {
			return nil, fmt.Errorf("cannot read diagnostic CA file %s", caFile)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("invalid PEM certificate in %s", caFile)
		}
		tlsCfg.RootCAs = pool
	}
	return &http.Client{
		Transport: &http.Transport{
			Proxy:               nil,
			DialContext:         (&net.Dialer{Timeout: 8 * time.Second}).DialContext,
			TLSClientConfig:     tlsCfg,
			TLSHandshakeTimeout: 8 * time.Second,
		},
		Timeout: 12 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

// submitDiagBundle fetches a signed challenge, solves the payload-bound PoW,
// and POSTs the bundle to the pinned origin. Automatically retries once on challenge_expired.
func submitDiagBundle(ctx context.Context, origin, caFile string, b diagwire.Bundle) (diagwire.SubmitResponse, error) {
	if err := diagwire.ValidateBundle(b); err != nil {
		return diagwire.SubmitResponse{}, fmt.Errorf("bundle validation failed: %w", err)
	}
	rawBundle, err := json.Marshal(b)
	if err != nil {
		return diagwire.SubmitResponse{}, err
	}
	if len(rawBundle) > diagwire.MaxDiagBundleBytes {
		return diagwire.SubmitResponse{}, fmt.Errorf("diagnostic bundle exceeds %d bytes", diagwire.MaxDiagBundleBytes)
	}
	client, err := diagHTTPClient(caFile)
	if err != nil {
		return diagwire.SubmitResponse{}, err
	}
	bundleHash := sha256.Sum256(rawBundle)

	for attempt := 0; attempt < 2; attempt++ {
		chReq, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/v1/diag/challenge", nil)
		if err != nil {
			return diagwire.SubmitResponse{}, err
		}
		chResp, err := client.Do(chReq)
		if err != nil {
			return diagwire.SubmitResponse{}, err
		}
		chBody, _ := io.ReadAll(io.LimitReader(chResp.Body, 4096))
		chResp.Body.Close()
		if chResp.StatusCode != http.StatusOK {
			return diagwire.SubmitResponse{}, fmt.Errorf("challenge failed (HTTP %d)", chResp.StatusCode)
		}
		var ch diagwire.ChallengeResponse
		if err := json.Unmarshal(chBody, &ch); err != nil || ch.Challenge == "" {
			return diagwire.SubmitResponse{}, errors.New("malformed challenge response")
		}
		nonce, err := diagwire.SolvePoW(ctx, ch.Challenge, bundleHash, ch.Bits)
		if err != nil {
			return diagwire.SubmitResponse{}, err
		}
		envBody, err := json.Marshal(diagwire.SubmitRequest{
			Challenge: ch.Challenge,
			Nonce:     nonce,
			Bundle:    rawBundle,
		})
		if err != nil {
			return diagwire.SubmitResponse{}, err
		}
		postReq, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+"/v1/diag", bytes.NewReader(envBody))
		if err != nil {
			return diagwire.SubmitResponse{}, err
		}
		postReq.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(postReq)
		if err != nil {
			return diagwire.SubmitResponse{}, err
		}
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode == http.StatusCreated || resp.StatusCode == http.StatusOK {
			var out diagwire.SubmitResponse
			if err := json.Unmarshal(respBody, &out); err != nil || out.ReportID != b.ReportID || out.Reference != diagwire.ReferenceFromID(b.ReportID) {
				return diagwire.SubmitResponse{}, errors.New("malformed receipt from server")
			}
			return out, nil
		}
		if resp.StatusCode == http.StatusForbidden && strings.Contains(string(respBody), "challenge_expired") && attempt == 0 {
			continue
		}
		return diagwire.SubmitResponse{}, fmt.Errorf("server answered HTTP %d", resp.StatusCode)
	}
	return diagwire.SubmitResponse{}, errors.New("challenge expired after retry")
}

func saveDiagLocal(patchkeepDir string, b diagwire.Bundle) (string, error) {
	dir := patchkeepDir
	if dir == "" {
		home, _ := os.UserHomeDir()
		if home != "" {
			dir = filepath.Join(home, ".patkp")
		} else {
			dir = "."
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	ref := strings.ToLower(strings.TrimPrefix(diagwire.ReferenceFromID(b.ReportID), "PK-DIAG-"))
	path := filepath.Join(dir, "diag-"+ref+".json")
	pretty, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return "", err
	}
	if err := writeDiagFile(path, pretty); err != nil {
		return "", err
	}
	return path, nil
}

// Write through a private temporary file, even when replacing an existing report.
func writeDiagFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".diag-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(append(data, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// diagConsentFlow runs the interactive consent, preview, and send flow.
func (u *termUI) diagConsentFlow(ctx context.Context, in DiagInput) error {
	if u.env.Lookup != nil {
		if v, ok := u.env.Lookup("PATKP_NO_DIAGNOSTICS"); ok && v == "1" {
			return nil
		}
		if v, ok := u.env.Lookup("PATCHKEEP_NO_DIAGNOSTICS"); ok && v == "1" {
			return nil
		}
	}
	origin, caFile, isCustom, destErr := resolveDiagDestination(u.env)
	reportID := diagwire.NewUUIDv4()

	bFull := BuildDiagBundle(in, u.env, "expanded", reportID, time.Now())
	bMin := bFull
	bMin.Tier = "standard"
	bMin.Expanded = nil
	prettyMin, _ := json.MarshalIndent(bMin, "", "  ")
	prettyFull, _ := json.MarshalIndent(bFull, "", "  ")
	rawMin, _ := json.Marshal(bMin)
	rawFull, _ := json.Marshal(bFull)

	for {
		fmt.Fprintln(u.out)
		fmt.Fprintf(u.out, "  %s %s\n", u.paint(colAmber+colBold, "!"), u.paint(colBold, fmt.Sprintf("We ran into a problem (%s).", bMin.Trigger)))
		fmt.Fprintln(u.out, "  Can we send the specifics to our team so we can resolve it?")
		fmt.Fprintln(u.out)
		if destErr != nil {
			fmt.Fprintf(u.out, "  %s %s\n", u.paint(colRed+colBold, "Destination error:"), destErr.Error())
		} else if isCustom {
			fmt.Fprintf(u.out, "  %s %s\n", u.paint(colAmber+colBold, "⚠ Custom destination (PATKP_DIAG_URL):"), u.paint(colBold, origin+" — NOT PatchKeep"))
		} else {
			fmt.Fprintf(u.out, "  %s %s\n", u.paint(colDim, "Destination:"), u.paint(colBold, origin))
		}
		fmt.Fprintf(u.out, "  %s %s\n",
			u.paint(colGreen+colBold, "Minimal:"),
			u.paint(colDim, fmt.Sprintf("%d B · CLI/OS/tools, fixed manifest types, sorting counts & error class (zero private names/paths)", len(rawMin))))
		fmt.Fprintf(u.out, "  %s    %s\n",
			u.paint(colAmber+colBold, "Full:"),
			u.paint(colDim, fmt.Sprintf("%d B · adds relative paths, $PATH, scrubbed stderr & up to 25 held names (previewed first)", len(rawFull))))
		fmt.Fprintln(u.out, u.paint(colDim, "  Never included: tokens, keys, passwords, raw lockfiles, SBOMs, or source code."))

		var items []menuItem
		if destErr == nil {
			items = append(items,
				menuItem{id: "send_min", label: "Send minimal report", hint: fmt.Sprintf("redacted · %s", origin)},
				menuItem{id: "send_full", label: "Send full report", hint: "paths, stderr & held names · preview first"},
			)
		}
		items = append(items,
			menuItem{id: "preview", label: "Preview minimal or full report", hint: fmt.Sprintf("minimal %d lines / full %d lines", strings.Count(string(prettyMin), "\n")+1, strings.Count(string(prettyFull), "\n")+1)},
			menuItem{id: "save", label: "Save to local file only", hint: "~/.patkp/diag-*.json"},
			menuItem{id: "cancel", label: "Don't send", hint: "nothing leaves this machine"},
		)

		act, err := u.chooseMenu("Send diagnostic report?", "", items)
		if err != nil {
			return err
		}
		switch act {
		case "", "cancel":
			fmt.Fprintln(u.out, "  Nothing was sent.")
			return nil

		case "preview":
			pChoice, perr := u.chooseMenu("Which report would you like to preview?", "", []menuItem{
				{id: "min", label: "Minimal report (redacted)", hint: fmt.Sprintf("%d bytes · %d lines", len(rawMin), strings.Count(string(prettyMin), "\n")+1)},
				{id: "full", label: "Full report (paths, stderr, held names)", hint: fmt.Sprintf("%d bytes · %d lines", len(rawFull), strings.Count(string(prettyFull), "\n")+1)},
			})
			if perr != nil {
				return perr
			}
			switch pChoice {
			case "min":
				if serr := u.viewScrollable(
					fmt.Sprintf("Exact minimal JSON (%d bytes)", len(rawMin)),
					"↑/↓ scroll · / filter · q close",
					strings.Split(string(prettyMin), "\n"),
				); serr != nil {
					return serr
				}
			case "full":
				if serr := u.viewScrollable(
					fmt.Sprintf("Exact full JSON (%d bytes)", len(rawFull)),
					"↑/↓ scroll · / filter · q close",
					strings.Split(string(prettyFull), "\n"),
				); serr != nil {
					return serr
				}
			}

		case "save":
			sChoice, serr := u.chooseMenu("Save which report locally?", "Nothing will be sent over the network.", []menuItem{
				{id: "standard", label: "Save minimal report", hint: fmt.Sprintf("%d bytes", len(rawMin))},
				{id: "expanded", label: "Save full report", hint: fmt.Sprintf("%d bytes", len(rawFull))},
			})
			if serr != nil {
				return serr
			}
			if sChoice == "" {
				continue
			}
			toSave := bMin
			if sChoice == "expanded" {
				toSave = bFull
			}
			p, werr := saveDiagLocal(u.patchkeepDir, toSave)
			if werr != nil {
				fmt.Fprintf(u.out, "  %s Could not save locally: %s\n", u.paint(colRed, u.markX()), werr.Error())
				continue
			}
			fmt.Fprintf(u.out, "  %s Saved locally to %s (nothing sent).\n", u.paint(colGreen+colBold, u.markOK()), tilde(p))
			return nil

		case "send_min", "send_full":
			b := bMin
			if act == "send_full" {
				note, ok, err := u.promptLine("Optional note (press Enter to skip)", "")
				if err != nil {
					return err
				}
				if !ok {
					continue
				}
				b = bFull
				expanded := *bFull.Expanded
				b.Expanded = &expanded
				b.Expanded.UserNote = truncateStringRunes(scrubSecrets(strings.TrimSpace(note), in.HomeDir), 500)

				pretty, _ := json.MarshalIndent(b, "", "  ")
				raw, _ := json.Marshal(b)
				okPreview, serr := u.viewScrollableConfirm(
					fmt.Sprintf("Review full report before sending (%d bytes)", len(raw)),
					"Inspect every field, then press Enter to continue or q to cancel.",
					strings.Split(string(pretty), "\n"),
				)
				if serr != nil {
					return serr
				}
				if !okPreview {
					continue
				}
				confirmDest := "PatchKeep (" + origin + ")"
				if isCustom {
					confirmDest = origin + " (custom override — NOT PatchKeep)"
				}
				cAct, cerr := u.chooseMenu("Confirm sending this exact full report?", "Destination: "+confirmDest, []menuItem{
					{id: "yes", label: "Yes, send this exact report", hint: confirmDest},
					{id: "no", label: "Back (do not send)", hint: ""},
				})
				if cerr != nil {
					return cerr
				}
				if cAct != "yes" {
					continue
				}
			}

			fmt.Fprintf(u.out, "  Solving proof-of-work and sending to %s…\n", origin)
			resp, serr := submitDiagBundle(ctx, origin, caFile, b)
			if serr != nil {
				fmt.Fprintf(u.out, "  %s Could not send to %s: %s\n", u.paint(colRed, u.markX()), origin, serr.Error())
				fb, ferr := u.chooseMenu("Save the diagnostic report locally instead?", "", []menuItem{
					{id: "save", label: "Save to ~/.patkp/diag-*.json", hint: "mode 0600"},
					{id: "no", label: "Discard", hint: "nothing saved"},
				})
				if ferr != nil {
					return ferr
				}
				if fb == "save" {
					if p, werr := saveDiagLocal(u.patchkeepDir, b); werr == nil {
						fmt.Fprintf(u.out, "  %s Saved locally to %s.\n", u.paint(colGreen+colBold, u.markOK()), tilde(p))
					}
				}
				return nil
			}
			if isCustom {
				fmt.Fprintf(u.out, "\n  %s Sent to %s (reference %s).\n",
					u.paint(colGreen+colBold, u.markOK()),
					u.paint(colBold, origin),
					u.paint(colBold, resp.Reference))
			} else {
				fmt.Fprintf(u.out, "\n  %s Sent to PatchKeep at %s (reference %s).\n",
					u.paint(colGreen+colBold, u.markOK()),
					u.paint(colBold, origin),
					u.paint(colBold, resp.Reference))
				fmt.Fprintln(u.out, u.paint(colDim, "  Nothing else was sent. Quote this reference code if you email support."))
			}
			return nil
		}
	}
}

func manualDiagInput(cwd string) DiagInput {
	repo := discoverManifests(cwd)
	return DiagInput{Trigger: "manual", Mode: "manual", Repo: &repo, Cwd: cwd}
}

// ReportIssueMain runs the manual diagnostic command.
func ReportIssueMain(ctx context.Context, args []string, in *os.File, out, errOut io.Writer, env Env) int {
	defer env.Cleanup()
	fs := flag.NewFlagSet("report-issue", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	savePath := fs.String("save", "", "")
	tierFlag := fs.String("tier", "standard", "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || (*tierFlag != "standard" && *tierFlag != "expanded") {
		fmt.Fprintln(errOut, "usage: patkp report-issue [--save FILE] [--tier standard|expanded]")
		return 2
	}
	cwd, _ := os.Getwd()
	di := manualDiagInput(cwd)

	if *savePath != "" {
		tier := *tierFlag
		b := BuildDiagBundle(di, env, tier, diagwire.NewUUIDv4(), time.Now())
		pretty, err := json.MarshalIndent(b, "", "  ")
		if err != nil {
			fmt.Fprintf(errOut, "report-issue: %s\n", err)
			return 1
		}
		if err := writeDiagFile(*savePath, pretty); err != nil {
			fmt.Fprintf(errOut, "report-issue: %s\n", err)
			return 1
		}
		fmt.Fprintf(out, "Saved %s diagnostic bundle (%s) to %s (nothing sent).\n", tier, diagwire.ReferenceFromID(b.ReportID), *savePath)
		return 0
	}

	if !IsTerminal(in) || !IsTerminal(os.Stdout) {
		fmt.Fprintln(errOut, "report-issue: interactive terminal required to send (use --save FILE for non-interactive capture)")
		return 2
	}
	ui := newTermUI(in, out, env)
	defer ui.cleanup()
	ui.banner()
	if err := ui.diagConsentFlow(ctx, di); err != nil && !errors.Is(err, errAbort) && !errors.Is(err, errExit) {
		fmt.Fprintf(errOut, "report-issue: %s\n", err)
		return 1
	}
	return 0
}
