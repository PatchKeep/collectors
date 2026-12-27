package collect

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// cliConfig holds non-secret CLI settings in ~/.patchkeep/cli.json (mode 600),
// so returning interactive runs remember the PatchKeep Console URL (and optional
// local development CA certificate).
type cliConfig struct {
	ConsoleURL string `json:"console_url"`
	ConsoleCA  string `json:"console_ca_file,omitempty"`
}

// sourceMeta holds optional local display labels for a connected source
// (~/.patchkeep/<folder>/meta.json, mode 600). Never sent to PatchKeep.
type sourceMeta struct {
	ProjectID     string        `json:"project_id,omitempty"`
	ProjectName   string        `json:"project_name,omitempty"`
	SourceName    string        `json:"source_name,omitempty"`
	Covers        string        `json:"covers,omitempty"`
	LastRepo      string        `json:"last_repo,omitempty"`
	LastStack     string        `json:"last_stack,omitempty"`
	LastTargets   []savedTarget `json:"last_targets,omitempty"`
	WindowsRunner string        `json:"windows_runner,omitempty"`
}

// cliGrantRecord holds a session-bound, project-scoped, add-only CLI token
// in ~/.patchkeep/cli-grants.json (mode 600). It can only create net-new
// sources in that one project while the owner's Inspect session is live.
type cliGrantRecord struct {
	ConsoleURL  string `json:"console_url"`
	ProjectID   string `json:"project_id"`
	ProjectName string `json:"project_name"`
	CLIToken    string `json:"cli_token"`
	ExpiresAt   string `json:"expires_at"`
	Remaining   int    `json:"remaining"`
}

type pairSession struct {
	PairID     string `json:"pair_id"`
	UserCode   string `json:"user_code"`
	PollSecret string `json:"poll_secret"`
	VerifyPath string `json:"verify_path"`
	ExpiresIn  int    `json:"expires_in"`
	Interval   int    `json:"interval"`
}

type pairPollResult struct {
	Status             string `json:"status"`
	Mode               string `json:"mode"`
	Version            int    `json:"patchkeep_setup"`
	Folder             string `json:"folder"`
	ProjectID          string `json:"project_id"`
	ProjectName        string `json:"project_name"`
	SourceName         string `json:"source_name"`
	Source             string `json:"source"`
	URL                string `json:"url"`
	Token              string `json:"token"`
	CA                 string `json:"ca_pem"`
	CLIToken           string `json:"cli_token"`
	ExpiresAt          string `json:"expires_at"`
	MaxSources         int    `json:"max_sources"`
	SummaryToken       string `json:"summary_token,omitempty"`
	SummaryTokenStatus string `json:"summary_token_status,omitempty"`
	AlertURL           string `json:"alert_url,omitempty"`
}

type cliCreateSourceResult struct {
	Version     int    `json:"patchkeep_setup"`
	Folder      string `json:"folder"`
	ProjectID   string `json:"project_id"`
	ProjectName string `json:"project_name"`
	SourceName  string `json:"source_name"`
	Source      string `json:"source"`
	URL         string `json:"url"`
	Token       string `json:"token"`
	CA          string `json:"ca_pem"`
	Remaining   int    `json:"remaining"`
}

var (
	errPairDenied      = errors.New("pairing was denied in the browser")
	errPairExpired     = errors.New("pairing expired before approval")
	errPairMalformed   = errors.New("malformed approval payload from server")
	errPairTLS         = errors.New("could not verify the PatchKeep Console TLS certificate")
	errCLIGrantExpired = errors.New("project authorization expired or browser session signed out")
	errCLIGrantLimit   = errors.New("source creation limit reached for this authorization or project")
)

// decodeServerJSON decodes a single JSON object from an Inspect HTTP response.
// Unlike strictJSON (used for local config/state files), it ignores unknown
// additive fields from newer servers while still rejecting malformed JSON or
// trailing tokens.
func decodeServerJSON(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(v); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

func lookupCLIEnv(primary, legacy string) string {
	if v := strings.TrimSpace(os.Getenv(primary)); v != "" {
		return v
	}
	return strings.TrimSpace(os.Getenv(legacy))
}

func loadCLIConfig(patchkeepDir string) cliConfig {
	var c cliConfig
	if data, err := os.ReadFile(filepath.Join(patchkeepDir, "cli.json")); err == nil && len(data) <= 16<<10 {
		_ = strictJSON(data, &c)
	}
	if v := lookupCLIEnv("PATKP_CONSOLE_URL", "PATCHKEEP_CONSOLE_URL"); v != "" {
		c.ConsoleURL = v
	}
	if v := lookupCLIEnv("PATKP_CONSOLE_CA_FILE", "PATCHKEEP_CONSOLE_CA_FILE"); v != "" {
		c.ConsoleCA = v
	}
	if c.ConsoleCA == "" {
		// Check for a local development console CA placed in ~/.patkp/console-ca.pem.
		p := filepath.Join(patchkeepDir, "console-ca.pem")
		if _, err := os.Stat(p); err == nil {
			c.ConsoleCA = p
		}
	}
	if c.ConsoleCA != "" && !filepath.IsAbs(c.ConsoleCA) {
		c.ConsoleCA = filepath.Join(patchkeepDir, c.ConsoleCA)
	}
	return c
}

func saveCLIConfig(patchkeepDir string, c cliConfig) error {
	if err := os.MkdirAll(patchkeepDir, 0o700); err != nil {
		return err
	}
	out := c
	if rel, err := filepath.Rel(patchkeepDir, out.ConsoleCA); err == nil && !strings.HasPrefix(rel, "..") && out.ConsoleCA != "" {
		out.ConsoleCA = rel
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	return writeAtomic(filepath.Join(patchkeepDir, "cli.json"), append(b, '\n'))
}

// maxSourceMetaBytes bounds local source meta.json reads and writes while
// comfortably accommodating large explicit combined target lists.
const maxSourceMetaBytes = 2 << 20

func loadSourceMeta(folder string) sourceMeta {
	var m sourceMeta
	f, err := os.Open(filepath.Join(folder, "meta.json"))
	if err != nil {
		return m
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxSourceMetaBytes+1))
	if err == nil && len(data) <= maxSourceMetaBytes {
		_ = strictJSON(data, &m)
	}
	return m
}

func saveSourceMetaErr(folder string, m sourceMeta) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return fmt.Errorf("encode source metadata: %w", err)
	}
	b = append(b, '\n')
	if len(b) > maxSourceMetaBytes {
		return fmt.Errorf("source metadata exceeds %d-byte limit (%d bytes)", maxSourceMetaBytes, len(b))
	}
	return writeAtomic(filepath.Join(folder, "meta.json"), b)
}

func saveSourceMeta(folder string, m sourceMeta) {
	_ = saveSourceMetaErr(folder, m)
}

func normalizeConsoleURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("console URL is required")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return "", errors.New("console URL must be an https:// origin (for example https://app.patkp.com)")
	}
	return u.Scheme + "://" + u.Host, nil
}

// pairHTTPClient builds a strict HTTPS client (no proxies, no redirects,
// TLS 1.2+) using caFile when provided or system roots otherwise.
func pairHTTPClient(caFile string) (*http.Client, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		pemBytes, err := os.ReadFile(caFile)
		if err != nil || len(pemBytes) > 64<<10 {
			return nil, fmt.Errorf("cannot read console CA file %s", caFile)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("invalid PEM certificate in %s", caFile)
		}
		tlsCfg.RootCAs = pool
	}
	tr := &http.Transport{
		Proxy:               nil,
		DialContext:         (&net.Dialer{Timeout: 8 * time.Second}).DialContext,
		TLSClientConfig:     tlsCfg,
		TLSHandshakeTimeout: 8 * time.Second,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

func startPairing(ctx context.Context, client *http.Client, consoleURL string) (pairSession, error) {
	return startPairingWithTarget(ctx, client, consoleURL, "")
}

func startPairingWithTarget(ctx context.Context, client *http.Client, consoleURL, targetSourceID string) (pairSession, error) {
	ps, status, err := postPairStart(ctx, client, consoleURL, targetSourceID)
	// Backward compatibility: an older server using strictBody rejects
	// the optional target_source_id field with HTTP 400; retry once with {}.
	if err != nil && targetSourceID != "" && status == http.StatusBadRequest {
		ps, _, err = postPairStart(ctx, client, consoleURL, "")
	}
	return ps, err
}

func canonicalPairCode(s string) (string, bool) {
	if len(s) < 4 || len(s) > 32 {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return "", false
		}
	}
	return strings.ToUpper(s), true
}

// canonicalPairVerifyPath validates user_code independently (rejecting control
// characters and arbitrary strings) and always constructs the verification
// path strictly from that canonical code (ignoring any external or mismatched
// verify_path so the opened URL always matches the displayed code).
func canonicalPairVerifyPath(verifyPath, userCode string) (code, path string, ok bool) {
	canonCode, ok := canonicalPairCode(userCode)
	if !ok {
		return "", "", false
	}
	_ = verifyPath
	return canonCode, "/pair/" + canonCode, true
}

func postPairStart(ctx context.Context, client *http.Client, consoleURL, targetSourceID string) (pairSession, int, error) {
	var ps pairSession
	payload := []byte("{}")
	if targetSourceID != "" {
		var err error
		payload, err = json.Marshal(map[string]string{"target_source_id": targetSourceID})
		if err != nil {
			return ps, 0, err
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, consoleURL+"/v1/pair", bytes.NewReader(payload))
	if err != nil {
		return ps, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "patkp-cli")
	resp, err := client.Do(req)
	if err != nil {
		var uae x509.UnknownAuthorityError
		if errors.As(err, &uae) {
			return ps, 0, errPairTLS
		}
		return ps, 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if resp.StatusCode == http.StatusServiceUnavailable {
		return ps, resp.StatusCode, errors.New("this PatchKeep server is not configured for collector pairing (Inbound URL/CA missing)")
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		return ps, resp.StatusCode, errors.New("too many pending pairing requests on the server; try again shortly")
	}
	if resp.StatusCode != http.StatusCreated {
		return ps, resp.StatusCode, fmt.Errorf("server answered HTTP %d", resp.StatusCode)
	}
	if err := decodeServerJSON(body, &ps); err != nil || ps.PairID == "" || ps.UserCode == "" || ps.PollSecret == "" {
		return pairSession{}, resp.StatusCode, errors.New("malformed pairing response from server")
	}
	canonCode, verifyPath, ok := canonicalPairVerifyPath(ps.VerifyPath, ps.UserCode)
	if !ok {
		return pairSession{}, resp.StatusCode, errors.New("malformed pairing response from server")
	}
	ps.UserCode = canonCode
	ps.VerifyPath = verifyPath
	if ps.Interval <= 0 {
		ps.Interval = 2
	}
	return ps, resp.StatusCode, nil
}

type pairTerminalError struct {
	base   error
	reason string
	msg    string
}

func (e pairTerminalError) Error() string { return e.msg }
func (e pairTerminalError) Unwrap() error { return e.base }

func parsePair404Error(body []byte) (string, error) {
	var doc struct {
		Reason string `json:"reason"`
	}
	_ = json.Unmarshal(body, &doc)
	switch doc.Reason {
	case "restarted":
		return "restarted", pairTerminalError{
			base:   errPairExpired,
			reason: "restarted",
			msg:    "server restarted before pairing finished; start a new connection",
		}
	case "used":
		return "used", pairTerminalError{
			base:   errPairExpired,
			reason: "used",
			msg:    "pairing code was already used",
		}
	case "not_found":
		return "not_found", pairTerminalError{
			base:   errPairExpired,
			reason: "not_found",
			msg:    "pairing code was not found or is no longer active",
		}
	case "expired":
		return "expired", pairTerminalError{
			base:   errPairExpired,
			reason: "expired",
			msg:    "pairing code expired after 10 minutes",
		}
	default:
		return "expired", errPairExpired
	}
}

func pollPairing(ctx context.Context, client *http.Client, consoleURL string, ps pairSession) (string, *pairPollResult, error) {
	payload, _ := json.Marshal(map[string]string{
		"pair_id":     ps.PairID,
		"poll_secret": ps.PollSecret,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, consoleURL+"/v1/pair/poll", bytes.NewReader(payload))
	if err != nil {
		return "", nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "patkp-cli")
	resp, err := client.Do(req)
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	switch resp.StatusCode {
	case http.StatusAccepted:
		return "pending", nil, nil
	case http.StatusForbidden:
		return "denied", nil, errPairDenied
	case http.StatusNotFound:
		reason, perr := parsePair404Error(body)
		return reason, nil, perr
	case http.StatusOK:
		var res pairPollResult
		if err := decodeServerJSON(body, &res); err != nil || res.Status != "approved" {
			return "", nil, errPairMalformed
		}
		return "approved", &res, nil
	default:
		return "", nil, fmt.Errorf("unexpected server status HTTP %d", resp.StatusCode)
	}
}

func loadCLIGrants(patchkeepDir string) []cliGrantRecord {
	if patchkeepDir == "" {
		return nil
	}
	data, err := os.ReadFile(filepath.Join(patchkeepDir, "cli-grants.json"))
	if err != nil || len(data) > 64<<10 {
		return nil
	}
	var raw []cliGrantRecord
	if strictJSON(data, &raw) != nil {
		return nil
	}
	now := time.Now()
	var live []cliGrantRecord
	for _, g := range raw {
		if g.ConsoleURL == "" || g.ProjectID == "" || g.CLIToken == "" || g.Remaining <= 0 {
			continue
		}
		if g.ExpiresAt != "" {
			if exp, err := time.Parse(time.RFC3339, g.ExpiresAt); err == nil && !exp.After(now) {
				continue
			}
		}
		live = append(live, g)
	}
	return live
}

func writeCLIGrants(patchkeepDir string, grants []cliGrantRecord) error {
	if patchkeepDir == "" {
		return nil
	}
	if err := os.MkdirAll(patchkeepDir, 0o700); err != nil {
		return err
	}
	if grants == nil {
		grants = []cliGrantRecord{}
	}
	b, _ := json.MarshalIndent(grants, "", "  ")
	return writeAtomic(filepath.Join(patchkeepDir, "cli-grants.json"), append(b, '\n'))
}

func saveCLIGrant(patchkeepDir string, rec cliGrantRecord) error {
	grants := loadCLIGrants(patchkeepDir)
	replaced := false
	for i, g := range grants {
		if g.ConsoleURL == rec.ConsoleURL && g.ProjectID == rec.ProjectID {
			grants[i] = rec
			replaced = true
			break
		}
	}
	if !replaced {
		grants = append(grants, rec)
	}
	return writeCLIGrants(patchkeepDir, grants)
}

func removeCLIGrant(patchkeepDir, consoleURL, projectID string) {
	grants := loadCLIGrants(patchkeepDir)
	var kept []cliGrantRecord
	for _, g := range grants {
		if g.ConsoleURL == consoleURL && g.ProjectID == projectID {
			continue
		}
		kept = append(kept, g)
	}
	_ = writeCLIGrants(patchkeepDir, kept)
}

func createCLISource(ctx context.Context, client *http.Client, consoleURL, cliToken, name, covers string) (*cliCreateSourceResult, error) {
	bodyMap := map[string]string{
		"cli_token": cliToken,
		"name":      name,
	}
	if covers != "" {
		bodyMap["covers"] = covers
	}
	payload, _ := json.Marshal(bodyMap)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(consoleURL, "/")+"/v1/cli/sources", bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "patkp-cli")
	resp, err := client.Do(req)
	if err != nil {
		var certErr x509.UnknownAuthorityError
		if errors.As(err, &certErr) {
			return nil, errPairTLS
		}
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	switch resp.StatusCode {
	case http.StatusCreated:
		var res cliCreateSourceResult
		if err := decodeServerJSON(body, &res); err != nil || res.Source == "" || res.Token == "" {
			return nil, errors.New("malformed source creation response from server")
		}
		return &res, nil
	case http.StatusUnauthorized:
		return nil, errCLIGrantExpired
	case http.StatusTooManyRequests:
		return nil, errCLIGrantLimit
	case http.StatusBadRequest:
		return nil, errors.New("invalid source name or covers type")
	default:
		return nil, fmt.Errorf("server answered HTTP %d when creating source", resp.StatusCode)
	}
}
