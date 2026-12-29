package collect

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/PatchKeep/collectors/internal/agentwire"
)

const (
	defaultAPIOrigin   = "https://api.patkp.com"
	defaultAlertOrigin = "https://alert.patkp.com"

	maxAgentResponseBytes = 8 << 20 // 8 MiB response ceiling
	maxTriageRequestBytes = 32 << 10
)

var (
	actionRefPattern = regexp.MustCompile(`^pk-act-[0-9a-f]{16}$`)

	errVerificationFailed = errors.New("verification failed")

	// Test hooks for deterministic backoff and polling tests.
	apiSleepFn         = sleepWithContext
	apiJitterFn        = applyJitter20Pct
	apiRateLimitMaxTry = 3
)

// applyJitter20Pct adds uniform ±20% jitter to d using crypto/rand.
func applyJitter20Pct(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return d
	}
	// Map uint64 to [-0.20, +0.20].
	frac := float64(binary.BigEndian.Uint64(b[:])) / float64(^uint64(0))
	factor := 0.8 + 0.4*frac
	out := time.Duration(float64(d) * factor)
	if out <= 0 {
		return time.Millisecond
	}
	return out
}

// APIError is a structured HTTP error returned by PatchKeep APIs.
type APIError struct {
	HTTPCode      int
	Status        string
	RequiredGrant string
	Operation     string
	Note          string
	ConsoleURL    string
	Matches       []agentwire.AmbiguousRunMatch
	RetryAfter    time.Duration
}

func (e *APIError) Error() string {
	switch e.HTTPCode {
	case http.StatusUnauthorized:
		return "PatchKeep refused the API key (401): check that PATKP_API_KEY is valid, not expired, and not revoked"
	case http.StatusForbidden:
		switch e.Status {
		case "missing_grant":
			if e.RequiredGrant != "" {
				return fmt.Sprintf("API key lacks required grant %q (403 missing_grant): create or use a key with %s", e.RequiredGrant, e.RequiredGrant)
			}
			return "API key lacks the required grant for this operation (403 missing_grant)"
		case "gui_required":
			var b strings.Builder
			b.WriteString("this operation requires a human session in the PatchKeep Console (403 gui_required)")
			if e.Note != "" {
				b.WriteString(": ")
				b.WriteString(e.Note)
			}
			if e.ConsoleURL != "" {
				b.WriteString(" (Console: ")
				b.WriteString(e.ConsoleURL)
				b.WriteString(")")
			}
			return b.String()
		default:
			return "API key scope or permissions refused this request (403 forbidden)"
		}
	case http.StatusNotFound:
		if e.Status == "action_not_found" {
			return "requested action was not found in scope (404 action_not_found)"
		}
		return "requested resource was not found in scope (404 not_found)"
	case http.StatusConflict:
		switch e.Status {
		case "ambiguous_run_id":
			if len(e.Matches) > 0 {
				var parts []string
				for _, m := range e.Matches {
					if m.ExternalKey != nil && *m.ExternalKey != "" {
						parts = append(parts, fmt.Sprintf("%s (external_key=%s)", m.SourceID, *m.ExternalKey))
					} else {
						parts = append(parts, m.SourceID)
					}
				}
				return fmt.Sprintf("run_id matches multiple sources (409 ambiguous_run_id); pass --external-key or --source-id (%s)", strings.Join(parts, ", "))
			}
			return "run_id matches multiple sources (409 ambiguous_run_id); pass --external-key or --source-id"
		case "idempotency_payload_mismatch":
			return "idempotency key was already used with a different request payload (409 idempotency_payload_mismatch)"
		case "limit_reached":
			return "resource or active marker limit reached (409 limit_reached)"
		default:
			if e.Status != "" {
				return fmt.Sprintf("request conflicted with current state (409 %s)", e.Status)
			}
			return "request conflicted with current state (409)"
		}
	case http.StatusTooManyRequests:
		return "rate limited by PatchKeep (429): retry shortly"
	case http.StatusBadRequest:
		if e.Status == "contains_possible_secret" {
			return "request rejected because a field appears to contain a secret or credential (400 contains_possible_secret)"
		}
		if e.Status != "" && e.Note != "" {
			return fmt.Sprintf("PatchKeep rejected the request (400 %s): %s", e.Status, e.Note)
		}
		if e.Status != "" {
			return fmt.Sprintf("PatchKeep rejected the request (400 %s)", e.Status)
		}
		return "PatchKeep rejected the request (400)"
	case http.StatusRequestEntityTooLarge:
		if e.Note != "" {
			return fmt.Sprintf("request body too large (413): %s", e.Note)
		}
		return "request body too large (413)"
	case http.StatusInternalServerError:
		if e.Status != "" {
			return fmt.Sprintf("PatchKeep encountered an internal server error (HTTP 500 %s); do not loop retries", e.Status)
		}
		return "PatchKeep encountered an internal server error (HTTP 500); do not loop retries"
	case http.StatusServiceUnavailable:
		if e.Status == "timeout" {
			return "PatchKeep request timed out (HTTP 503 timeout); reduce concurrency or retry shortly"
		}
		return "PatchKeep service temporarily unavailable (HTTP 503); retry shortly"
	default:
		if e.HTTPCode == http.StatusBadGateway || e.HTTPCode == http.StatusGatewayTimeout {
			return fmt.Sprintf("PatchKeep service temporarily unavailable (HTTP %d); retry shortly", e.HTTPCode)
		}
		if e.Status != "" {
			return fmt.Sprintf("PatchKeep returned HTTP %d (%s)", e.HTTPCode, e.Status)
		}
		return fmt.Sprintf("PatchKeep returned HTTP %d", e.HTTPCode)
	}
}

// ExitCode maps an APIError to the documented CLI exit code.
func (e *APIError) ExitCode() int {
	switch {
	case e.HTTPCode == http.StatusUnauthorized:
		return ExitAuthFailure
	case e.HTTPCode == http.StatusForbidden:
		return ExitAuthzFailure
	case e.HTTPCode == http.StatusNotFound && e.Status == "action_not_found":
		return ExitVerificationFailed
	case e.HTTPCode == http.StatusBadRequest:
		return ExitInvalidArgs
	case e.HTTPCode == http.StatusConflict:
		return ExitConflict
	case e.Retryable():
		return ExitRetryable
	default:
		return ExitError
	}
}

// ErrorCode returns a safe machine-readable error code for receipts/JSON output.
func (e *APIError) ErrorCode() string {
	if s := sanitizeIngestStatusHeader(e.Status); s != "" {
		return s
	}
	switch {
	case e.HTTPCode == http.StatusUnauthorized:
		return "auth_failed"
	case e.HTTPCode == http.StatusForbidden:
		return "authz_failed"
	case e.HTTPCode == http.StatusNotFound:
		return "not_found"
	case e.HTTPCode == http.StatusConflict:
		return "conflict"
	case e.HTTPCode == http.StatusTooManyRequests:
		return "rate_limited"
	case e.HTTPCode == http.StatusBadRequest:
		return "bad_request"
	default:
		return fmt.Sprintf("http_%d", e.HTTPCode)
	}
}

// Retryable reports whether the APIError is transient and safe to retry.
func (e *APIError) Retryable() bool {
	return e.HTTPCode == http.StatusTooManyRequests ||
		e.HTTPCode == http.StatusRequestTimeout ||
		e.HTTPCode == http.StatusBadGateway ||
		e.HTTPCode == http.StatusServiceUnavailable ||
		e.HTTPCode == http.StatusGatewayTimeout
}

// validateOriginURL validates an HTTPS origin flag or env var.
func validateOriginURL(raw, flagName, defaultOrigin string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return defaultOrigin, nil
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("invalid %s (expected https://origin with no path, query, or credentials)", flagName)
	}
	return strings.TrimSuffix(u.String(), "/"), nil
}

// resolveOrigin resolves an origin with precedence: explicit CLI flag > env var > default.
func resolveOrigin(env Env, flagVal string, flagSet bool, flagName, envKey, defaultOrigin string) (string, error) {
	raw := flagVal
	if !flagSet {
		if v, ok := lookupEnv(env, envKey); ok && strings.TrimSpace(v) != "" {
			raw = v
		} else {
			raw = defaultOrigin
		}
	}
	return validateOriginURL(raw, flagName, defaultOrigin)
}

// APIClientOptions configures origins and TLS CA bundle for APIClient.
type APIClientOptions struct {
	IngestOrigin string
	APIOrigin    string
	AlertOrigin  string
	CAFile       string
}

// APIClient talks to PatchKeep's Ingest/Triage, Agent Read, and Alert Summary origins
// over TLS >= 1.2 with redirects disabled and env-only API key authentication.
type APIClient struct {
	httpClient   *http.Client
	apiKey       string
	ingestOrigin string
	apiOrigin    string
	alertOrigin  string
}

// NewAPIClient constructs an authenticated APIClient reading PATKP_API_KEY
// (fallback PATCHKEEP_API_KEY) strictly from env.
func NewAPIClient(env Env, opts APIClientOptions) (*APIClient, error) {
	apiKey, err := readIngestAPIKey(env)
	if err != nil {
		return nil, &taggedError{msg: err.Error(), tag: errInvalidArgs}
	}
	ingestOrigin, err := resolveOrigin(env, opts.IngestOrigin, strings.TrimSpace(opts.IngestOrigin) != "", "--url", "PATKP_INGEST_URL", defaultIngestOrigin)
	if err != nil {
		return nil, &taggedError{msg: err.Error(), tag: errInvalidArgs}
	}
	apiOrigin, err := resolveOrigin(env, opts.APIOrigin, strings.TrimSpace(opts.APIOrigin) != "", "--api-url", "PATKP_API_URL", defaultAPIOrigin)
	if err != nil {
		return nil, &taggedError{msg: err.Error(), tag: errInvalidArgs}
	}
	alertOrigin, err := resolveOrigin(env, opts.AlertOrigin, strings.TrimSpace(opts.AlertOrigin) != "", "--alert-url", "PATKP_ALERT_URL", defaultAlertOrigin)
	if err != nil {
		return nil, &taggedError{msg: err.Error(), tag: errInvalidArgs}
	}
	client, err := newIngestClient(opts.CAFile)
	if err != nil {
		return nil, &taggedError{msg: err.Error(), tag: errInvalidArgs}
	}
	return &APIClient{
		httpClient:   client,
		apiKey:       apiKey,
		ingestOrigin: ingestOrigin,
		apiOrigin:    apiOrigin,
		alertOrigin:  alertOrigin,
	}, nil
}

// APIOrigin returns the resolved Agent Read API origin.
func (c *APIClient) APIOrigin() string { return c.apiOrigin }

// IngestOrigin returns the resolved Ingest/Triage origin.
func (c *APIClient) IngestOrigin() string { return c.ingestOrigin }

// AlertOrigin returns the resolved Alert/Summary origin.
func (c *APIClient) AlertOrigin() string { return c.alertOrigin }

func parseRetryAfterSecondsFull(h string) time.Duration {
	s := strings.TrimSpace(h)
	if s == "" {
		return 0
	}
	if secs, err := strconv.Atoi(s); err == nil && secs > 0 {
		d := time.Duration(secs) * time.Second
		if d > 60*time.Second {
			return 60 * time.Second
		}
		return d
	}
	return 0
}

func parseAPIError(statusCode int, retryAfterHdr string, body []byte) *APIError {
	ae := &APIError{
		HTTPCode:   statusCode,
		RetryAfter: parseRetryAfterSecondsFull(retryAfterHdr),
	}
	var er agentwire.ErrorResponse
	if json.Unmarshal(body, &er) == nil {
		ae.Status = strings.TrimSpace(er.Status)
		ae.RequiredGrant = strings.TrimSpace(er.RequiredGrant)
		ae.Operation = strings.TrimSpace(er.Operation)
		ae.Note = strings.TrimSpace(er.Note)
		ae.ConsoleURL = strings.TrimSpace(er.ConsoleURL)
		ae.Matches = er.Matches
	}
	return ae
}

func (c *APIClient) doJSON(ctx context.Context, method, fullURL string, reqBody []byte, extraHeaders map[string]string, allowRetry429 bool, dst any) error {
	maxTries := 1
	if allowRetry429 && apiRateLimitMaxTry > 1 {
		maxTries = apiRateLimitMaxTry
	}
	var lastErr error
	for attempt := 0; attempt < maxTries; attempt++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if attempt > 0 {
			wait := 2 * time.Second
			var ae *APIError
			if errors.As(lastErr, &ae) && ae.RetryAfter > 0 {
				wait = ae.RetryAfter
			}
			wait = apiJitterFn(wait)
			if !apiSleepFn(ctx, wait) {
				return ctx.Err()
			}
		}

		var bodyReader io.Reader
		if reqBody != nil {
			bodyReader = bytes.NewReader(reqBody)
		}
		req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
		if err != nil {
			return &taggedError{msg: "failed to construct HTTP request", tag: errInvalidArgs}
		}
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "patkp-cli")
		if reqBody != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		for k, v := range extraHeaders {
			req.Header.Set(k, v)
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return classifySendError(err)
		}
		respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxAgentResponseBytes+1))
		resp.Body.Close()
		if readErr != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return classifySendError(readErr)
		}
		if len(respBody) > maxAgentResponseBytes {
			return errors.New("PatchKeep response exceeded maximum size limit")
		}

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			if dst == nil {
				return nil
			}
			// Use forward-compatible JSON decoding on the client so additive server fields
			// never break older patkp binaries (the server enforces strict wire allowlists).
			if err := json.Unmarshal(respBody, dst); err != nil {
				return fmt.Errorf("PatchKeep returned a malformed JSON response: %v", err)
			}
			return nil
		}

		ae := parseAPIError(resp.StatusCode, resp.Header.Get("Retry-After"), respBody)
		lastErr = ae
		if resp.StatusCode == http.StatusTooManyRequests && attempt+1 < maxTries {
			continue
		}
		return ae
	}
	return lastErr
}

// KeySelf calls GET /v1/key/self on the Agent Read API origin.
func (c *APIClient) KeySelf(ctx context.Context) (*agentwire.KeySelfResponse, error) {
	var out agentwire.KeySelfResponse
	if err := c.doJSON(ctx, http.MethodGet, c.apiOrigin+"/v1/key/self", nil, nil, true, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// IngestCheck calls POST /v1/ingest/check on the Ingest origin as a fallback key introspection route.
func (c *APIClient) IngestCheck(ctx context.Context) (*agentwire.KeySelfResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.ingestOrigin+"/v1/ingest/check", http.NoBody)
	if err != nil {
		return nil, &taggedError{msg: "failed to construct auth check request", tag: errInvalidArgs}
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	req.Header.Set("User-Agent", "patkp-cli")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, classifySendError(err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, parseAPIError(resp.StatusCode, resp.Header.Get("Retry-After"), body)
	}

	var parsed struct {
		Schema         string            `json:"schema"`
		Status         string            `json:"status"`
		KeyPrefix      string            `json:"key_prefix"`
		ScopeKind      string            `json:"scope_kind"`
		TargetSourceID *string           `json:"target_source_id"`
		Grants         []agentwire.Grant `json:"grants"`
		ExpiresAt      *time.Time        `json:"expires_at"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, errors.New("PatchKeep returned a malformed auth check response")
	}
	schema := parsed.Schema
	if schema == "" {
		schema = agentwire.SchemaKeySelf
	}
	return &agentwire.KeySelfResponse{
		Schema:         schema,
		Status:         parsed.Status,
		KeyPrefix:      parsed.KeyPrefix,
		ScopeKind:      parsed.ScopeKind,
		TargetSourceID: parsed.TargetSourceID,
		Grants:         parsed.Grants,
		ExpiresAt:      parsed.ExpiresAt,
	}, nil
}

// Overview calls GET /v1/agent/overview.
func (c *APIClient) Overview(ctx context.Context) (*agentwire.AgentOverviewResponse, error) {
	var out agentwire.AgentOverviewResponse
	if err := c.doJSON(ctx, http.MethodGet, c.apiOrigin+"/v1/agent/overview", nil, nil, true, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Config calls GET /v1/agent/config.
func (c *APIClient) Config(ctx context.Context) (*agentwire.AgentConfigResponse, error) {
	var out agentwire.AgentConfigResponse
	if err := c.doJSON(ctx, http.MethodGet, c.apiOrigin+"/v1/agent/config", nil, nil, true, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Sources calls GET /v1/agent/sources with optional filters.
func (c *APIClient) Sources(ctx context.Context, externalKey, syncGroup, scopeKey string) (*agentwire.AgentSourcesResponse, error) {
	q := url.Values{}
	if strings.TrimSpace(externalKey) != "" {
		q.Set("external_key", strings.TrimSpace(externalKey))
	}
	if strings.TrimSpace(syncGroup) != "" {
		q.Set("sync_group", strings.TrimSpace(syncGroup))
	}
	if strings.TrimSpace(scopeKey) != "" {
		q.Set("scope_key", strings.TrimSpace(scopeKey))
	}
	target := c.apiOrigin + "/v1/agent/sources"
	if enc := q.Encode(); enc != "" {
		target += "?" + enc
	}
	var out agentwire.AgentSourcesResponse
	if err := c.doJSON(ctx, http.MethodGet, target, nil, nil, true, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Actions calls GET /v1/agent/actions.
func (c *APIClient) Actions(ctx context.Context, level, sourceFilter string, includeSuppressed bool, cursor string) (*agentwire.AgentActionsResponse, error) {
	q := url.Values{}
	if strings.TrimSpace(level) != "" {
		q.Set("level", strings.TrimSpace(level))
	}
	if strings.TrimSpace(sourceFilter) != "" {
		q.Set("source", strings.TrimSpace(sourceFilter))
	}
	if includeSuppressed {
		q.Set("include_suppressed", "true")
	}
	if strings.TrimSpace(cursor) != "" {
		q.Set("cursor", strings.TrimSpace(cursor))
	}
	target := c.apiOrigin + "/v1/agent/actions"
	if enc := q.Encode(); enc != "" {
		target += "?" + enc
	}
	var out agentwire.AgentActionsResponse
	if err := c.doJSON(ctx, http.MethodGet, target, nil, nil, true, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ActionDetail calls GET /v1/agent/actions/{action_ref}.
func (c *APIClient) ActionDetail(ctx context.Context, actionRef string) (*agentwire.AgentActionDetailResponse, error) {
	ref := strings.TrimSpace(actionRef)
	if !actionRefPattern.MatchString(ref) {
		return nil, &taggedError{msg: "invalid action reference (expected pk-act-<16 hex chars>)", tag: errInvalidArgs}
	}
	var out agentwire.AgentActionDetailResponse
	if err := c.doJSON(ctx, http.MethodGet, c.apiOrigin+"/v1/agent/actions/"+url.PathEscape(ref), nil, nil, true, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// FindingDetail calls GET /v1/agent/findings/{finding_id}.
func (c *APIClient) FindingDetail(ctx context.Context, findingID string) (*agentwire.AgentFindingResponse, error) {
	fid := strings.TrimSpace(findingID)
	if !uuidPattern.MatchString(fid) {
		return nil, &taggedError{msg: "invalid finding ID (expected canonical UUID)", tag: errInvalidArgs}
	}
	var out agentwire.AgentFindingResponse
	if err := c.doJSON(ctx, http.MethodGet, c.apiOrigin+"/v1/agent/findings/"+url.PathEscape(strings.ToLower(fid)), nil, nil, true, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PackageStops calls GET /v1/agent/packages?ecosystem=<eco>&name=<pkg>.
func (c *APIClient) PackageStops(ctx context.Context, ecosystem, name string) (*agentwire.AgentPackagesResponse, error) {
	eco := strings.TrimSpace(ecosystem)
	pkg := strings.TrimSpace(name)
	if eco == "" || pkg == "" {
		return nil, &taggedError{msg: "--ecosystem and --name are required", tag: errInvalidArgs}
	}
	q := url.Values{}
	q.Set("ecosystem", eco)
	q.Set("name", pkg)
	var out agentwire.AgentPackagesResponse
	if err := c.doJSON(ctx, http.MethodGet, c.apiOrigin+"/v1/agent/packages?"+q.Encode(), nil, nil, true, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RunVerification calls GET /v1/agent/runs/{run_id}.
func (c *APIClient) RunVerification(ctx context.Context, runID, externalKey, sourceID, actionRef string) (*agentwire.RunVerificationResponse, error) {
	rid := strings.TrimSpace(runID)
	if !uuidPattern.MatchString(rid) {
		return nil, &taggedError{msg: "invalid run ID (expected canonical UUID)", tag: errInvalidArgs}
	}
	q := url.Values{}
	if strings.TrimSpace(externalKey) != "" {
		q.Set("external_key", strings.TrimSpace(externalKey))
	}
	if strings.TrimSpace(sourceID) != "" {
		sid := strings.TrimSpace(sourceID)
		if !uuidPattern.MatchString(sid) {
			return nil, &taggedError{msg: "invalid --source-id (expected canonical UUID)", tag: errInvalidArgs}
		}
		q.Set("source_id", strings.ToLower(sid))
	}
	if strings.TrimSpace(actionRef) != "" {
		ref := strings.TrimSpace(actionRef)
		if !actionRefPattern.MatchString(ref) {
			return nil, &taggedError{msg: "invalid action reference (expected pk-act-<16 hex chars>)", tag: errInvalidArgs}
		}
		q.Set("action", ref)
	}
	target := c.apiOrigin + "/v1/agent/runs/" + url.PathEscape(strings.ToLower(rid))
	if enc := q.Encode(); enc != "" {
		target += "?" + enc
	}
	var out agentwire.RunVerificationResponse
	if err := c.doJSON(ctx, http.MethodGet, target, nil, nil, true, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ClaimStatus calls GET /v1/alerts/sources/{source_id}/claims/{run_id} on the Alert/Summary origin.
func (c *APIClient) ClaimStatus(ctx context.Context, sourceID, runID string) (*agentwire.ClaimStatusResponse, error) {
	sid := strings.TrimSpace(sourceID)
	rid := strings.TrimSpace(runID)
	if !uuidPattern.MatchString(sid) {
		return nil, &taggedError{msg: "invalid source ID (expected canonical UUID)", tag: errInvalidArgs}
	}
	if !uuidPattern.MatchString(rid) {
		return nil, &taggedError{msg: "invalid run ID (expected canonical UUID)", tag: errInvalidArgs}
	}
	target := c.alertOrigin + "/v1/alerts/sources/" + url.PathEscape(strings.ToLower(sid)) + "/claims/" + url.PathEscape(strings.ToLower(rid))
	var out agentwire.ClaimStatusResponse
	if err := c.doJSON(ctx, http.MethodGet, target, nil, nil, true, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Suppressions calls GET /v1/agent/suppressions.
func (c *APIClient) Suppressions(ctx context.Context, stateFilter, before string) (*agentwire.AgentSuppressionsResponse, error) {
	q := url.Values{}
	if st := strings.TrimSpace(stateFilter); st != "" {
		if st != "review" && st != "active" && st != "ended" {
			return nil, &taggedError{msg: "invalid --state (allowed: review, active, ended)", tag: errInvalidArgs}
		}
		q.Set("state", st)
	}
	if bf := strings.TrimSpace(before); bf != "" {
		if _, err := time.Parse(time.RFC3339Nano, bf); err != nil {
			return nil, &taggedError{msg: "invalid --before timestamp (expected RFC3339)", tag: errInvalidArgs}
		}
		q.Set("before", bf)
	}
	target := c.apiOrigin + "/v1/agent/suppressions"
	if enc := q.Encode(); enc != "" {
		target += "?" + enc
	}
	var out agentwire.AgentSuppressionsResponse
	if err := c.doJSON(ctx, http.MethodGet, target, nil, nil, true, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Activity calls GET /v1/agent/activity.
func (c *APIClient) Activity(ctx context.Context, category, sourceFilter, since string, limit int) (*agentwire.AgentActivityResponse, error) {
	q := url.Values{}
	if cat := strings.TrimSpace(category); cat != "" {
		q.Set("category", cat)
	}
	if src := strings.TrimSpace(sourceFilter); src != "" {
		q.Set("source", src)
	}
	if sn := strings.TrimSpace(since); sn != "" {
		if _, err := time.Parse(time.RFC3339Nano, sn); err != nil {
			return nil, &taggedError{msg: "invalid --since timestamp (expected RFC3339)", tag: errInvalidArgs}
		}
		q.Set("since", sn)
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	target := c.apiOrigin + "/v1/agent/activity"
	if enc := q.Encode(); enc != "" {
		target += "?" + enc
	}
	var out agentwire.AgentActivityResponse
	if err := c.doJSON(ctx, http.MethodGet, target, nil, nil, true, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// SubmitTriageMarker validates client-side secret hygiene and submits POST /v1/triage/markers.
func (c *APIClient) SubmitTriageMarker(ctx context.Context, idempotencyKey string, req agentwire.TriageMarkerRequest) (*agentwire.TriageMarkerResponse, error) {
	if req.ContainsPossibleSecret() {
		return nil, &taggedError{msg: "refused locally: triage marker contains text resembling a secret or credential", tag: errInvalidArgs}
	}
	if strings.TrimSpace(req.Note) == "" {
		return nil, &taggedError{msg: "--note is required for triage markers", tag: errInvalidArgs}
	}
	if len(req.SourceIDs) == 0 {
		return nil, &taggedError{msg: "at least one --source UUID is required", tag: errInvalidArgs}
	}
	for _, sid := range req.SourceIDs {
		if !uuidPattern.MatchString(strings.TrimSpace(sid)) {
			return nil, &taggedError{msg: "invalid --source UUID", tag: errInvalidArgs}
		}
	}
	if len(req.Targets) == 0 {
		return nil, &taggedError{msg: "at least one target (--advisory, --ecosystem, --package) is required", tag: errInvalidArgs}
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, &taggedError{msg: "failed to encode triage marker request", tag: errInvalidArgs}
	}
	if len(payload) > maxTriageRequestBytes {
		return nil, &taggedError{msg: "triage marker payload exceeds 32 KiB limit", tag: errInvalidArgs}
	}
	var headers map[string]string
	if idem := strings.TrimSpace(idempotencyKey); idem != "" {
		if len(idem) > 128 || hasASCIIControlChars(idem) {
			return nil, &taggedError{msg: "invalid --idempotency-key (1-128 printable ASCII chars)", tag: errInvalidArgs}
		}
		headers = map[string]string{"Idempotency-Key": idem}
	}
	var out agentwire.TriageMarkerResponse
	if err := c.doJSON(ctx, http.MethodPost, c.ingestOrigin+"/v1/triage/markers", payload, headers, false, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// WithdrawTriageMarker calls POST /v1/triage/markers/{id}/withdraw.
func (c *APIClient) WithdrawTriageMarker(ctx context.Context, markerID string, req agentwire.TriageWithdrawRequest) (*agentwire.TriageWithdrawResponse, error) {
	mid := strings.TrimSpace(markerID)
	if !uuidPattern.MatchString(mid) {
		return nil, &taggedError{msg: "invalid marker ID (expected canonical UUID)", tag: errInvalidArgs}
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, &taggedError{msg: "failed to encode withdraw request", tag: errInvalidArgs}
	}
	var out agentwire.TriageWithdrawResponse
	if err := c.doJSON(ctx, http.MethodPost, c.ingestOrigin+"/v1/triage/markers/"+url.PathEscape(strings.ToLower(mid))+"/withdraw", payload, nil, false, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// AttachActionWorkLink validates URL and secret hygiene, then calls POST /v1/triage/actions/{ref}/work-link.
func (c *APIClient) AttachActionWorkLink(ctx context.Context, actionRef string, req agentwire.ActionWorkLinkRequest) (*agentwire.ActionWorkLinkResponse, error) {
	ref := strings.TrimSpace(actionRef)
	if !actionRefPattern.MatchString(ref) {
		return nil, &taggedError{msg: "invalid action reference (expected pk-act-<16 hex chars>)", tag: errInvalidArgs}
	}
	switch req.Kind {
	case "pr", "ticket", "commit":
	default:
		return nil, &taggedError{msg: "invalid --kind (allowed: pr, ticket, commit)", tag: errInvalidArgs}
	}
	u, err := url.Parse(strings.TrimSpace(req.URL))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, &taggedError{msg: "invalid --url-ref (must be an https:// URL without embedded credentials)", tag: errInvalidArgs}
	}
	if strings.TrimSpace(req.Label) == "" || len(req.Label) > 80 {
		return nil, &taggedError{msg: "--label is required and must be at most 80 characters", tag: errInvalidArgs}
	}
	if req.ContainsPossibleSecret() {
		return nil, &taggedError{msg: "refused locally: work link contains text resembling a secret or credential", tag: errInvalidArgs}
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, &taggedError{msg: "failed to encode work link request", tag: errInvalidArgs}
	}
	var out agentwire.ActionWorkLinkResponse
	if err := c.doJSON(ctx, http.MethodPost, c.ingestOrigin+"/v1/triage/actions/"+url.PathEscape(ref)+"/work-link", payload, nil, false, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
