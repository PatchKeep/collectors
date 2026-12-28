package collect

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/PatchKeep/collectors/internal/reportwire"
)

// Config is the file named by --config, one per source. Relative paths are
// read from the config file's directory.
type Config struct {
	Source       string   `json:"source"`                       // the source ID from setup
	URL          string   `json:"url"`                          // Inbound's https origin
	CA           string   `json:"ca_file"`                      // PEM roots for Inbound
	Token        string   `json:"token_file"`                   // the source's Report token
	Spool        string   `json:"spool_dir"`                    // state.json and the pending run
	Input        string   `json:"input"`                        // the inventory to read
	Format       string   `json:"format"`                       // "", cyclonedx, spdx, projection or go-binary
	Private      []string `json:"private_patterns"`
	Consent      string   `json:"consent_file"`
	SummaryURL   string   `json:"summary_url,omitempty"`        // optional pk-alert https origin for read-only summary (ADR-0052)
	SummaryToken string   `json:"summary_token_file,omitempty"` // optional separate read-only summary token file (never Report token)
}

var (
	errUsage  = errors.New("collect: usage: patkp collect --setup FILE [--dir DIR] | patkp collect --config FILE [--review [--full]] [--allow-empty] [--chunk-rows N] [--track ecosystem/name]... [--keep-local ecosystem/name]... [--keep-local-from FILE]")
	errList   = errors.New("collect: the --keep-local-from file is unreadable, larger than 1 MiB, or lists no identity; nothing recorded")
	errEmpty  = errors.New("collect: input lists no package of a covered ecosystem, as a failed generator's stub would; nothing sent (--allow-empty sends an empty inventory)")
	errConfig = errors.New("collect: config file unreadable or malformed")
	errInput  = errors.New("collect: input unreadable; nothing sent")
	errToken  = errors.New("collect: token file unreadable or malformed; nothing sent")
	errCA     = errors.New("collect: CA file unreadable; nothing sent")
	errLost   = errors.New("collect: PatchKeep could not be reached, or its answer was lost; run kept for the next attempt")
	errNoNet  = networkError{msg: "collect: no network connection (could not resolve or reach PatchKeep — check this machine's network or DNS); run kept for the next attempt"}
	errTLS    = errors.New("collect: TLS certificate verification failed (check the CA file configured in source.json); run kept for the next attempt")
	errHeld   = errors.New("collect: PatchKeep holds the run incomplete; run kept for the next attempt")
	err400    = errors.New("collect: PatchKeep rejected the inventory payload (400); run kept for the next attempt")
	err401    = errors.New("collect: PatchKeep refused the source token (401); run kept for the next attempt")
	err408    = errors.New("collect: upload timed out while sending to PatchKeep (408); run kept for the next attempt")
	err409    = errors.New("collect: PatchKeep holds a different run with this ID or sequence (409); run kept")
)

type networkError struct{ msg string }

func (e networkError) Error() string { return e.msg }
func (e networkError) Unwrap() error { return errLost }

// classifySendError distinguishes immediate local network/DNS unavailability
// from server reachability or lost-response failures while preserving
// errors.Is(err, errLost) and never leaking raw OS errors or hosts.
func classifySendError(err error) error {
	if err == nil {
		return nil
	}
	var tlsVerifyErr *tls.CertificateVerificationError
	var unknownAuthErr x509.UnknownAuthorityError
	var certInvalidErr x509.CertificateInvalidError
	var hostErr x509.HostnameError
	var sysRootsErr x509.SystemRootsError
	var recHdrErr tls.RecordHeaderError
	if errors.As(err, &tlsVerifyErr) ||
		errors.As(err, &unknownAuthErr) ||
		errors.As(err, &certInvalidErr) ||
		errors.As(err, &hostErr) ||
		errors.As(err, &sysRootsErr) ||
		errors.As(err, &recHdrErr) {
		return errTLS
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		// Preserve transient DNS timeouts / temporary resolver errors as
		// retryable errLost; classify only permanent lookup failures as errNoNet.
		if dnsErr.Timeout() || dnsErr.Temporary() {
			return errLost
		}
		return errNoNet
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" {
		low := strings.ToLower(opErr.Error())
		for _, hint := range []string{
			"network is unreachable",
			"no route to host",
			"host is unreachable",
			"network is down",
			"host is down",
			"cannot assign requested address",
			"unreachable network",
			"no such host",
		} {
			if strings.Contains(low, hint) {
				return errNoNet
			}
		}
	}
	return errLost
}

type wrappedUsageError struct {
	base error
	msg  string
}

func (e wrappedUsageError) Error() string { return e.msg }
func (e wrappedUsageError) Unwrap() error { return e.base }

// sanitizeFlagName returns a bounded, safe flag token (no values, paths, or
// control characters), preserving whether args wrote "-" or "--".
func sanitizeFlagName(raw string, args []string) string {
	name := strings.TrimLeft(strings.TrimSpace(raw), "-")
	if i := strings.IndexByte(name, '='); i >= 0 {
		name = name[:i]
	}
	var clean strings.Builder
	for i := 0; i < len(name) && clean.Len() < 32; i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			clean.WriteByte(c)
		}
	}
	tok := clean.String()
	if tok == "" {
		return ""
	}
	prefix := "--"
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			continue
		}
		head, _, _ := strings.Cut(a, "=")
		if strings.TrimLeft(head, "-") == tok {
			if strings.HasPrefix(head, "--") {
				prefix = "--"
			} else {
				prefix = "-"
			}
			break
		}
	}
	return prefix + tok
}

func usageError(base, parseErr error, args []string) error {
	if parseErr == nil {
		return base
	}
	msg := parseErr.Error()
	if raw, ok := strings.CutPrefix(msg, "flag provided but not defined: "); ok {
		flagTok := sanitizeFlagName(raw, args)
		if flagTok == "" {
			return base
		}
		if strings.TrimLeft(flagTok, "-") == "send" {
			return wrappedUsageError{
				base: base,
				msg:  "collect: unknown flag --send (patkp collect --config sends by default; use --review for a dry run)",
			}
		}
		return wrappedUsageError{base: base, msg: "collect: unknown flag " + flagTok}
	}
	return base
}

var sourcePattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var tokenPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{16,512}$`)

// now is the collector's clock: collected_at is the owner's claim of when
// it collected, and the first sequence is that time in Unix seconds.
var now = time.Now

// stdinReader is the stream read when cfg.Input == "-" (--file -). Tests may
// replace it with an in-memory reader.
var stdinReader io.Reader = os.Stdin

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

// readIdentities reads one ecosystem/name per line; blank lines and lines
// starting with # are skipped.
func readIdentities(file string) ([]string, error) {
	data, err := os.ReadFile(file)
	if err != nil || len(data) > 1<<20 {
		return nil, errList
	}
	var ids []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		ids = append(ids, line)
	}
	if len(ids) == 0 {
		return nil, errList
	}
	return ids, nil
}

func loadConfig(file string) (Config, error) {
	var c Config
	data, err := os.ReadFile(file)
	if err != nil || len(data) > 64<<10 || strictJSON(data, &c) != nil {
		return c, errConfig
	}
	base := filepath.Dir(file)
	for _, p := range []*string{&c.CA, &c.Token, &c.Spool, &c.Input, &c.Consent} {
		if *p == "" {
			return c, errConfig
		}
		if p == &c.Input && *p == "-" {
			continue
		}
		if !filepath.IsAbs(*p) {
			*p = filepath.Join(base, *p)
		}
	}
	u, err := url.Parse(c.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return c, errConfig
	}
	switch c.Format {
	case "", "cyclonedx", "spdx", "projection", "go-binary":
	default:
		return c, errConfig
	}
	if !sourcePattern.MatchString(c.Source) {
		return c, errConfig
	}
	for _, p := range c.Private {
		if !ValidPattern(p) {
			return c, errConfig
		}
	}
	if (c.SummaryURL != "") != (c.SummaryToken != "") {
		return c, errConfig
	}
	if c.SummaryURL != "" {
		su, serr := url.Parse(c.SummaryURL)
		if serr != nil || su.Scheme != "https" || su.Opaque != "" || su.Host == "" || su.User != nil || (su.Path != "" && su.Path != "/") || su.RawQuery != "" || su.Fragment != "" {
			return c, errConfig
		}
		if !filepath.IsAbs(c.SummaryToken) {
			c.SummaryToken = filepath.Join(base, c.SummaryToken)
		}
		if filepath.Clean(c.SummaryToken) == filepath.Clean(c.Token) {
			return c, errConfig
		}
		if r1, err1 := filepath.EvalSymlinks(c.Token); err1 == nil {
			if r2, err2 := filepath.EvalSymlinks(c.SummaryToken); err2 == nil && r1 == r2 {
				return c, errConfig
			}
		}
		if fi1, err1 := os.Stat(c.Token); err1 == nil {
			if fi2, err2 := os.Stat(c.SummaryToken); err2 == nil && os.SameFile(fi1, fi2) {
				return c, errConfig
			}
		}
	}
	return c, nil
}

func postURL(origin string) string { return strings.TrimSuffix(origin, "/") + "/v1/reports" }

func readToken(file string) (string, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return "", errToken
	}
	t := strings.TrimRight(string(data), "\r\n")
	if !tokenPattern.MatchString(t) {
		return "", errToken
	}
	return t, nil
}

// read projects the configured input, refusing an oversized file or stdin
// stream (> MaxInput = 64 MiB) before projecting it.
func read(cfg Config, rules Rules) (Projection, error) {
	if cfg.Format == "go-binary" {
		if cfg.Input == "-" {
			return Projection{}, errInput
		}
		return ProjectBinary(cfg.Input, rules)
	}
	if cfg.Input == "-" {
		data, err := io.ReadAll(io.LimitReader(stdinReader, MaxInput+1))
		if err != nil {
			return Projection{}, errInput
		}
		if len(data) > MaxInput {
			return Projection{}, ErrTooLarge
		}
		return Project(data, cfg.Format, rules)
	}
	f, err := os.OpenFile(cfg.Input, os.O_RDONLY|openNonBlockFlag, 0)
	if err != nil {
		return Projection{}, errInput
	}
	defer f.Close()
	data, err := readBoundedOpenFile(f, MaxInput)
	if err != nil {
		if errors.Is(err, ErrTooLarge) {
			return Projection{}, ErrTooLarge
		}
		return Projection{}, errInput
	}
	return Project(data, cfg.Format, rules)
}

func newRun() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

type chunkRef struct {
	Index int `json:"index"`
	Count int `json:"count"`
}

// body is one request, in the field order the README documents.
type body struct {
	Run       string `json:"run_id"`
	Sequence  int64  `json:"sequence"`
	Collected string `json:"collected_at"`
	Omitted   int    `json:"omitted_count"`
	// ByType is omitted_by_type: of the rows counted
	// as "package type not monitored", how many of each type, keys from
	// the collector's fixed list (eco.Counted) or "other". Absent when
	// there are none, so a body without such rows is unchanged.
	ByType        map[string]int `json:"omitted_by_type,omitempty"`
	WorkloadClass string         `json:"workload_class,omitempty"`
	HostRuntime   *HostRuntime   `json:"host_runtime,omitempty"`
	Chunk         *chunkRef      `json:"chunk,omitempty"`
	Components    []Row          `json:"components"`
}

// inferWorkloadClass maps a local live target kind or CLI stack to the closed
// coarse billing enum ("k8s" | "host" | "repo"). Returns "" when
// unknown so static/raw projections stay byte-compatible with existing tests.
func inferWorkloadClass(liveTargetKind, stack string) string {
	for _, k := range []string{strings.ToLower(strings.TrimSpace(stack)), strings.ToLower(strings.TrimSpace(liveTargetKind))} {
		switch k {
		case "k8s-workload", "k8s-scope", "k8s":
			return "k8s"
		case "oci-image", "docker-container", "docker-image", "docker-tar", "container", "image", "tar", "host":
			return "host"
		}
	}
	return ""
}

// maxBody leaves room under Inbound's 1 MiB cap for the run header.
// report.accept also bounds the chunk's items as jsonb text, which adds a
// space after each of a row's three colons and two commas and after the
// comma between rows, so each row is budgeted at its compact size plus 6.
const maxBody, jsonbExtra = 1<<20 - 1024, 6

// validateReportBody checks one outgoing report request against Inbound's
// exact contract (int32 omitted_count, omitted_by_type, workload_class, chunk,
// row/declared validity, and 1 MiB byte cap) BEFORE anything is written to the
// spool so an invalid payload can never wedge spool/state.json.
func validateReportBody(b body, at time.Time, encoded []byte) error {
	if len(encoded) > 1<<20 {
		return ErrTooMany
	}
	if !sourcePattern.MatchString(b.Run) || b.Sequence <= 0 || at.IsZero() || at.Nanosecond()%1000 != 0 {
		return ErrMalformed
	}
	if b.Omitted < 0 {
		return ErrMalformed
	}
	if b.Omitted > math.MaxInt32 {
		return ErrTooMany
	}
	if b.WorkloadClass != "" && b.WorkloadClass != "repo" && b.WorkloadClass != "host" && b.WorkloadClass != "k8s" {
		return ErrMalformed
	}
	if !validHostRuntime(b.HostRuntime) {
		return ErrMalformed
	}
	if b.Components == nil || len(b.Components) > reportwire.MaxRows {
		return ErrTooMany
	}
	if b.Chunk != nil {
		if b.Chunk.Count < 1 || b.Chunk.Count > reportwire.MaxChunks || b.Chunk.Index < 0 || b.Chunk.Index >= b.Chunk.Count {
			return ErrTooMany
		}
	}
	if len(b.ByType) > 0 {
		by64 := make(map[string]int64, len(b.ByType))
		for k, v := range b.ByType {
			if v < 0 || v > math.MaxInt32 {
				return ErrMalformed
			}
			by64[k] = int64(v)
		}
		if !reportwire.ValidByType(by64, int64(b.Omitted)) {
			return ErrMalformed
		}
	}
	for _, r := range b.Components {
		if !reportwire.ValidRow(r.Ecosystem, r.Name, r.Version) {
			return ErrMalformed
		}
		if r.Declared != "" && !reportwire.ValidDeclared(r.Ecosystem, r.Name, r.Version, r.Declared) {
			return ErrMalformed
		}
	}
	return nil
}

// encode splits the rows into requests: one single run when they fit,
// otherwise chunks of at most 4096 rows (or chunkRows) and 1 MiB, at most 16.
// Every request is validated against Inbound's exact contract before returning
// so spool/state.json can never be wedged by an invalid run.
func encode(p Projection, run string, seq int64, at time.Time, chunkRows int) ([][]byte, error) {
	if p.Omitted < 0 {
		return nil, ErrMalformed
	}
	if p.Omitted > math.MaxInt32 {
		return nil, ErrTooMany
	}
	limit := reportwire.MaxRows
	if chunkRows > 0 {
		if chunkRows > reportwire.MaxRows {
			return nil, ErrTooMany
		}
		limit = chunkRows
	}
	groups := [][]Row{{}}
	size := 0
	for _, r := range p.Rows {
		b, _ := json.Marshal(r)
		g := &groups[len(groups)-1]
		n := len(b) + 1 + jsonbExtra
		if r.Declared != "" {
			n += 2 // jsonb's spaces after the fourth key's colon and comma
		}
		if len(*g) == limit || size+n > maxBody {
			groups = append(groups, nil)
			g, size = &groups[len(groups)-1], 0
		}
		*g = append(*g, r)
		size += n
	}
	if len(groups) > reportwire.MaxChunks {
		return nil, ErrTooMany
	}
	var out [][]byte
	for i, g := range groups {
		b := body{Run: run, Sequence: seq, Collected: at.Format(time.RFC3339), Omitted: p.Omitted, ByType: p.ByType, WorkloadClass: p.WorkloadClass, HostRuntime: p.HostRuntime, Components: g}
		if len(b.ByType) == 0 {
			b.ByType = nil
		}
		if b.Components == nil {
			b.Components = []Row{}
		}
		if len(groups) > 1 {
			b.Chunk = &chunkRef{Index: i, Count: len(groups)}
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(b); err != nil {
			return nil, ErrMalformed
		}
		data := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
		if err := validateReportBody(b, at, data); err != nil {
			return nil, err
		}
		out = append(out, data)
	}
	return out, nil
}

// newClient trusts only the configured roots, uses no proxy and follows no
// redirect, so the only request it can make is the POST it is given.
func newClient(caFile string) (*http.Client, error) {
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, errCA
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, errCA
	}
	return &http.Client{
		Timeout: 60 * time.Second,
		Transport: &http.Transport{
			Proxy:               nil,
			DialContext:         (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			TLSClientConfig:     &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout: 10 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// send posts every request of the run in order. 202 holds a chunk; 204 at
// any request means the run is committed, now or before (a lost
// acknowledgment). Anything else keeps the run.
func send(ctx context.Context, client *http.Client, target, token string, bodies [][]byte, scheduled bool) error {
	return sendWithScheduleKind(ctx, client, target, token, bodies, scheduled, "")
}

func sendWithScheduleKind(ctx context.Context, client *http.Client, target, token string, bodies [][]byte, scheduled bool, scheduleKind string) error {
	for i, b := range bodies {
		req, err := http.NewRequestWithContext(ctx, "POST", target, bytes.NewReader(b))
		if err != nil {
			return errConfig
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "patkp-collect")
		if sk := detectScheduleKindWith(scheduleKind, scheduled); sk != "" {
			req.Header.Set("X-PK-Schedule", sk)
		}
		resp, err := client.Do(req)
		if err != nil {
			return classifySendError(err)
		}
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		switch {
		case resp.StatusCode == 204:
			return nil
		case resp.StatusCode == 202 && i < len(bodies)-1:
			continue
		case resp.StatusCode == 202:
			return errHeld
		case resp.StatusCode == 400:
			return err400
		case resp.StatusCode == 401:
			return err401
		case resp.StatusCode == 408:
			return err408
		case resp.StatusCode == 409:
			return err409
		default:
			return serverError(resp.StatusCode)
		}
	}
	return errHeld
}

// fullReview prints exactly the requests the next attempt sends, then what
// stays local and why (--review --full, and the helper's own reading). It
// sends nothing and writes nothing.
func fullReview(out io.Writer, sp *spool, st State, cfg Config, rules Rules, chunkRows int, stack, file string) error {
	return fullReviewWithProjection(out, sp, st, cfg, rules, chunkRows, stack, file, nil)
}

func fullReviewWithProjection(out io.Writer, sp *spool, st State, cfg Config, rules Rules, chunkRows int, stack, file string, rescannedProj *Projection) error {
	fmt.Fprintln(out, "Review only: nothing is sent and nothing is spooled.")
	if st.Pending != nil {
		bodies, err := sp.bodies(st.Pending)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "A pending run is resent unchanged before any new run, as %d request(s):\n", len(bodies))
		for _, b := range bodies {
			fmt.Fprintf(out, "%s\n", b)
		}
	}
	var p Projection
	if rescannedProj != nil {
		p = *rescannedProj
	} else {
		var err error
		p, err = read(cfg, rules)
		if err != nil {
			return err
		}
	}
	if p.WorkloadClass == "" {
		p.WorkloadClass = effectiveWorkloadClass(p.LiveTargetKind, st.LiveTargetKind, stack, file)
	}
	at := now().UTC().Truncate(time.Second)
	bodies, err := encode(p, newRun(), max(st.Next, at.Unix()), at, chunkRows)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "%s input: %d rows to send, %d omitted.\n", p.Format, len(p.Rows), p.Omitted)
	if p.Packages == 0 {
		fmt.Fprintln(out, "It lists no package of a covered ecosystem: collect refuses it unless you pass --allow-empty.")
	} else if emptySnapshot(p) {
		fmt.Fprintln(out, "No sendable package remains (all non-stdlib packages are omitted or awaiting a choice): collect refuses it unless you pass --allow-empty.")
	}
	fmt.Fprintf(out, "The next run sends these %d request(s). Its run ID, sequence and time are fixed when it is spooled:\n", len(bodies))
	for _, b := range bodies {
		fmt.Fprintf(out, "%s\n", b)
	}
	for _, line := range p.Floor.describe() {
		fmt.Fprintln(out, line)
	}
	if w := waitingRows(p); len(w) > 0 {
		// every such row, by name, in its own section.
		fmt.Fprintf(out, "Sent so PatchKeep can check them once it has advisory data (%s):\n", waitingSummary(w))
		for _, r := range w {
			v := r.Version
			if v == "" {
				v = "(version unknown)"
			}
			fmt.Fprintf(out, "  %s %s\n", r.Identity(), v)
		}
	}
	if hasHomebrewRows(p) {
		fmt.Fprintln(out, homebrewCuratedNotice)
	}
	if eol := eolDistroLabels(p.Rows); len(eol) > 0 {
		fmt.Fprintf(out, "End of life: %s no longer receives security fixes (no advisories matched; upgrade your base image).\n", strings.Join(eol, ", "))
	}
	if p.DevOmitted > 0 {
		fmt.Fprintf(out, "%s excluded by default (production dependencies only).\n", plural(p.DevOmitted, "devDependency", "devDependencies"))
	}
	if p.HostRuntime != nil {
		rk := p.HostRuntime.RunningKernel
		if rk == "" {
			rk = "unknown"
		}
		rb := ""
		if p.HostRuntime.RebootRequired != nil {
			if *p.HostRuntime.RebootRequired {
				rb = " (reboot required)"
			} else {
				rb = " (no reboot required)"
			}
		}
		fmt.Fprintf(out, "Host runtime (sent with inventory): running kernel %s%s.\n", rk, rb)
	}
	if p.HostCandidateUpdates > 0 {
		line := fmt.Sprintf("Local apt review hint (not sent): %s have a newer candidate in apt's local cache", plural(p.HostCandidateUpdates, "installed package", "installed packages"))
		if len(p.HostManualRoots) > 0 {
			line += fmt.Sprintf(" (manually installed include: %s)", strings.Join(p.HostManualRoots, ", "))
		}
		fmt.Fprintln(out, line+".")
	}
	if len(p.KernelHeadersOmitted) > 0 {
		fmt.Fprintf(out, "Kernel header-only source packages omitted (%d; no linux-image-* installed):\n", len(p.KernelHeadersOmitted))
		for _, r := range p.KernelHeadersOmitted {
			fmt.Fprintf(out, "  %s %s\n", r.Identity(), r.Version)
		}
	}
	if len(p.Tracked) > 0 {
		fmt.Fprintln(out, "Tracked by your choice. Sent, but not covered: no public advisory source names them.")
		for _, r := range p.Tracked {
			fmt.Fprintf(out, "  %s\n", r.Identity())
		}
	}
	if len(p.Pending) > 0 {
		fmt.Fprintln(out, "Awaiting your choice. Kept local until you run --track or --keep-local:")
		for _, h := range onePerIdentity(p.Pending) {
			fmt.Fprintf(out, "  %s  (%s)\n", h.Identity(), h.Reason)
		}
	}
	if len(p.Kept) > 0 {
		fmt.Fprintln(out, "Kept local by your choice:")
		for _, h := range onePerIdentity(p.Kept) {
			fmt.Fprintf(out, "  %s  (%s)\n", h.Identity(), h.Reason)
		}
	}
	if len(p.NotCovered) > 0 {
		if p.NotCoveredBinaries > len(p.NotCovered) {
			fmt.Fprintf(out, "Not covered, listed and never sent (%d source, %d binary; no choice to make):\n", len(p.NotCovered), p.NotCoveredBinaries)
		} else {
			fmt.Fprintf(out, "Not covered, listed and never sent (%d; no choice to make):\n", len(p.NotCovered))
		}
		for _, h := range p.NotCovered {
			fmt.Fprintf(out, "  %s %s  (%s)\n", h.Identity(), h.Version, h.Reason)
		}
	}
	if len(p.Counted) > 0 {
		fmt.Fprintln(out, "Counted and never sent, by reason:")
		for _, reason := range []string{reasonNoPurl, reasonType, reasonBadPurl, reasonName, reasonReserved, reasonLocal} {
			if n := p.Counted[reason]; n > 0 {
				fmt.Fprintf(out, "  %d  %s\n", n, reason)
			}
		}
	}
	if len(p.ByType) > 0 {
		fmt.Fprintln(out, "Counted by package type; only these numbers are sent (omitted_by_type):")
		var keys []string
		for k := range p.ByType {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(out, "  %d  %s\n", p.ByType[k], k)
		}
	}
	return nil
}

// onePerIdentity keeps the first of each identity: Track and Keep local
// choose per identity, so two versions of one name are one choice.
// The lists are sorted by identity.
func onePerIdentity(list []Held) []Held {
	var out []Held
	for _, h := range list {
		if len(out) == 0 || out[len(out)-1].Identity() != h.Identity() {
			out = append(out, h)
		}
	}
	return out
}

// serverError is any other answer from Inbound; the run is kept.
type serverError int

func (e serverError) Error() string {
	return fmt.Sprintf("collect: PatchKeep answered %d; run kept for the next attempt", int(e))
}

func (e serverError) Is(target error) bool { return target == errServer }

// normalizeScheduleKind validates a closed-enum scheduler origin token.
func normalizeScheduleKind(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "manual", "launchd", "cron", "schtasks", "ci", "desktop":
		return strings.ToLower(strings.TrimSpace(raw)), true
	case "systemd":
		// Inbound's closed obs.reason_t enum currently groups Linux local
		// schedulers under "cron"; mapping "systemd" -> "cron" preserves
		// scheduled telemetry without requiring a server/DB enum migration.
		return "cron", true
	default:
		return "", false
	}
}

// detectScheduleKind returns a closed-enum scheduler origin token for the
// X-PK-Schedule request header on POST /v1/reports.
// Legacy --scheduled invocations without PATKP_SCHEDULE_KIND or CI env omit
// the header ("") so they are never misclassified as manual runs.
func detectScheduleKind(scheduled bool) string {
	return detectScheduleKindWith("", scheduled)
}

func detectScheduleKindWith(explicit string, scheduled bool) string {
	if sk, ok := normalizeScheduleKind(explicit); ok {
		return sk
	}
	if sk, ok := normalizeScheduleKind(os.Getenv("PATKP_SCHEDULE_KIND")); ok {
		return sk
	}
	for _, k := range []string{"CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "CIRCLECI"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" && v != "0" && strings.ToLower(v) != "false" {
			return "ci"
		}
	}
	if scheduled {
		return ""
	}
	return "manual"
}
