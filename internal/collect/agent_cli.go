package collect

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/PatchKeep/collectors/internal/agentwire"
)

// FailOnSet holds validated --fail-on verification thresholds.
type FailOnSet map[string]bool

var validFailOnValues = map[string]bool{
	"urgent":     true,
	"exploited":  true,
	"malware":    true,
	"open":       true,
	"regression": true,
	"unverified": true,
}

// ParseFailOnValues parses repeatable or comma-separated --fail-on values.
func ParseFailOnValues(raw []string) (FailOnSet, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make(FailOnSet)
	for _, entry := range raw {
		for _, part := range strings.Split(entry, ",") {
			v := strings.ToLower(strings.TrimSpace(part))
			if v == "" {
				continue
			}
			if !validFailOnValues[v] {
				return nil, fmt.Errorf("invalid --fail-on value %q (allowed: urgent, exploited, malware, open, regression, unverified)", v)
			}
			out[v] = true
		}
	}
	if len(out) == 0 {
		return nil, errors.New("--fail-on requires at least one condition (urgent, exploited, malware, open, regression, unverified)")
	}
	return out, nil
}

// Has reports whether condition c is enabled in the set.
func (s FailOnSet) Has(c string) bool { return s != nil && s[c] }

// Sorted returns a canonical sorted slice of enabled conditions.
func (s FailOnSet) Sorted() []string {
	if len(s) == 0 {
		return nil
	}
	out := make([]string, 0, len(s))
	for k := range s {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ParseRequiredGrants parses repeatable or comma-separated --require-grant values.
func ParseRequiredGrants(raw []string) ([]agentwire.Grant, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	seen := make(map[agentwire.Grant]bool)
	var out []agentwire.Grant
	for _, entry := range raw {
		for _, part := range strings.Split(entry, ",") {
			v := strings.TrimSpace(part)
			if v == "" {
				continue
			}
			if !agentwire.ValidGrant(v) {
				return nil, fmt.Errorf("invalid --require-grant value %q", v)
			}
			g := agentwire.Grant(v)
			if !seen[g] {
				seen[g] = true
				out = append(out, g)
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("--require-grant requires at least one grant name")
	}
	return out, nil
}

// VerifyMode selects which verification endpoint is used.
type VerifyMode int

const (
	VerifyModeAgentAPI VerifyMode = iota
	VerifyModeClaimFallback
)

// VerifyOptions configures run verification and polling.
type VerifyOptions struct {
	RunID               string
	ExternalKey         string
	SourceID            string
	Action              string
	Wait                bool
	Timeout             time.Duration
	Deadline            time.Time
	FailOn              FailOnSet
	AllowPartial        bool
	RequireIngestWrite  bool
	RequireIngestPrune  bool
	RequireProjectScope bool
}

// VerifyPlan holds the preflighted verification route and key capabilities.
type VerifyPlan struct {
	Mode           VerifyMode
	TargetSourceID string
	KeySelf        *agentwire.KeySelfResponse
}

// VerifyOutcome holds the evaluated result of a verification check.
type VerifyOutcome struct {
	ExitCode        int
	Passed          bool
	Pending         bool
	TimedOut        bool
	Reason          string
	ResumeCommand   string
	RunVerification *agentwire.RunVerificationResponse
	Claim           *agentwire.ClaimStatusResponse
}

// PreflightVerify validates key grants via GET /v1/key/self before polling or uploading.
func PreflightVerify(ctx context.Context, client *APIClient, opts VerifyOptions) (VerifyPlan, error) {
	if opts.Action != "" && !actionRefPattern.MatchString(strings.TrimSpace(opts.Action)) {
		return VerifyPlan{}, &taggedError{msg: "invalid action reference (expected pk-act-<16 hex chars>)", tag: errInvalidArgs}
	}
	if opts.SourceID != "" && !uuidPattern.MatchString(strings.TrimSpace(opts.SourceID)) {
		return VerifyPlan{}, &taggedError{msg: "invalid --source-id (expected canonical UUID)", tag: errInvalidArgs}
	}
	ks, err := client.KeySelf(ctx)
	if err != nil {
		return VerifyPlan{}, err
	}
	if opts.RequireIngestWrite && !ks.HasGrant(agentwire.GrantIngestWrite) {
		return VerifyPlan{}, &APIError{
			HTTPCode:      http.StatusForbidden,
			Status:        "missing_grant",
			RequiredGrant: string(agentwire.GrantIngestWrite),
		}
	}
	if opts.RequireIngestPrune && !ks.HasGrant(agentwire.GrantIngestPrune) {
		return VerifyPlan{}, &APIError{
			HTTPCode:      http.StatusForbidden,
			Status:        "missing_grant",
			RequiredGrant: string(agentwire.GrantIngestPrune),
		}
	}
	if opts.RequireProjectScope && ks.ScopeKind != "project" {
		return VerifyPlan{}, &APIError{
			HTTPCode: http.StatusForbidden,
			Status:   "forbidden",
		}
	}
	if ks.HasGrant(agentwire.GrantRiskRead) {
		return VerifyPlan{
			Mode:    VerifyModeAgentAPI,
			KeySelf: ks,
		}, nil
	}
	if ks.ScopeKind == "source" && ks.HasGrant(agentwire.GrantSummaryRead) && ks.TargetSourceID != nil && strings.TrimSpace(*ks.TargetSourceID) != "" {
		if strings.TrimSpace(opts.Action) != "" {
			return VerifyPlan{}, &APIError{
				HTTPCode:      http.StatusForbidden,
				Status:        "missing_grant",
				RequiredGrant: string(agentwire.GrantRiskRead),
			}
		}
		if opts.FailOn.Has("regression") || opts.FailOn.Has("unverified") {
			return VerifyPlan{}, &APIError{
				HTTPCode:      http.StatusForbidden,
				Status:        "missing_grant",
				RequiredGrant: string(agentwire.GrantRiskRead),
			}
		}
		targetSID := strings.TrimSpace(*ks.TargetSourceID)
		if opts.SourceID != "" && !strings.EqualFold(strings.TrimSpace(opts.SourceID), targetSID) {
			return VerifyPlan{}, &APIError{
				HTTPCode: http.StatusForbidden,
				Status:   "forbidden",
			}
		}
		return VerifyPlan{
			Mode:           VerifyModeClaimFallback,
			TargetSourceID: targetSID,
			KeySelf:        ks,
		}, nil
	}
	return VerifyPlan{}, &APIError{
		HTTPCode:      http.StatusForbidden,
		Status:        "missing_grant",
		RequiredGrant: string(agentwire.GrantRiskRead),
	}
}

func shellQuoteArg(s string) string {
	if s == "" {
		return `""`
	}
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '-' || r == '_' || r == '.' || r == '/' || r == ':' || r == ',') {
			return strconv.Quote(s)
		}
	}
	return s
}

// FormatVerifyResumeCommand constructs the exact patkp verify command to resume
// waiting after a timeout without re-uploading an inventory.
func FormatVerifyResumeCommand(opts VerifyOptions) string {
	parts := []string{"patkp", "verify", "--run", shellQuoteArg(strings.ToLower(strings.TrimSpace(opts.RunID))), "--wait"}
	if strings.TrimSpace(opts.ExternalKey) != "" {
		parts = append(parts, "--external-key", shellQuoteArg(strings.TrimSpace(opts.ExternalKey)))
	}
	if strings.TrimSpace(opts.SourceID) != "" {
		parts = append(parts, "--source-id", shellQuoteArg(strings.ToLower(strings.TrimSpace(opts.SourceID))))
	}
	if strings.TrimSpace(opts.Action) != "" {
		parts = append(parts, "--action", shellQuoteArg(strings.TrimSpace(opts.Action)))
	}
	if sorted := opts.FailOn.Sorted(); len(sorted) > 0 {
		parts = append(parts, "--fail-on", shellQuoteArg(strings.Join(sorted, ",")))
	}
	if opts.AllowPartial {
		parts = append(parts, "--allow-partial")
	}
	return strings.Join(parts, " ")
}

// ExecuteVerify polls (when opts.Wait is true) and evaluates run verification.
func ExecuteVerify(ctx context.Context, client *APIClient, plan VerifyPlan, opts VerifyOptions) (*VerifyOutcome, error) {
	deadline := opts.Deadline
	if deadline.IsZero() {
		timeout := opts.Timeout
		if timeout <= 0 {
			timeout = 300 * time.Second
		}
		deadline = now().Add(timeout)
	}
	resumeCmd := FormatVerifyResumeCommand(opts)
	clampedFinal := false

	for {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if plan.Mode == VerifyModeClaimFallback {
			claim, err := client.ClaimStatus(ctx, plan.TargetSourceID, opts.RunID)
			if err != nil {
				return nil, err
			}
			if claim.State == "pending" {
				if !opts.Wait {
					return &VerifyOutcome{
						ExitCode:      ExitRetryable,
						Pending:       true,
						Reason:        "run evaluation is still pending",
						ResumeCommand: resumeCmd,
						Claim:         claim,
					}, nil
				}
				if clampedFinal {
					return &VerifyOutcome{
						ExitCode:      ExitRetryable,
						Pending:       true,
						TimedOut:      true,
						Reason:        "timed out while run evaluation remained pending",
						ResumeCommand: resumeCmd,
						Claim:         claim,
					}, nil
				}
				rem := deadline.Sub(now())
				if rem <= 0 {
					return &VerifyOutcome{
						ExitCode:      ExitRetryable,
						Pending:       true,
						TimedOut:      true,
						Reason:        "timed out while run evaluation remained pending",
						ResumeCommand: resumeCmd,
						Claim:         claim,
					}, nil
				}
				retrySec := claim.RetryAfterSeconds
				if retrySec <= 0 {
					retrySec = 5
				}
				wait := apiJitterFn(time.Duration(retrySec) * time.Second)
				if wait >= rem {
					wait = rem
					clampedFinal = true
				}
				if !apiSleepFn(ctx, wait) {
					return nil, ctx.Err()
				}
				continue
			}
			return evaluateClaimStatus(claim, opts), nil
		}

		rv, err := client.RunVerification(ctx, opts.RunID, opts.ExternalKey, opts.SourceID, opts.Action)
		if err != nil {
			return nil, err
		}
		if rv.State == "pending" {
			if !opts.Wait {
				return &VerifyOutcome{
					ExitCode:        ExitRetryable,
					Pending:         true,
					Reason:          "run evaluation is still pending",
					ResumeCommand:   resumeCmd,
					RunVerification: rv,
				}, nil
			}
			if clampedFinal {
				return &VerifyOutcome{
					ExitCode:        ExitRetryable,
					Pending:         true,
					TimedOut:        true,
					Reason:          "timed out while run evaluation remained pending",
					ResumeCommand:   resumeCmd,
					RunVerification: rv,
				}, nil
			}
			rem := deadline.Sub(now())
			if rem <= 0 {
				return &VerifyOutcome{
					ExitCode:        ExitRetryable,
					Pending:         true,
					TimedOut:        true,
					Reason:          "timed out while run evaluation remained pending",
					ResumeCommand:   resumeCmd,
					RunVerification: rv,
				}, nil
			}
			retrySec := rv.RetryAfterSeconds
			if retrySec <= 0 {
				retrySec = 5
			}
			wait := apiJitterFn(time.Duration(retrySec) * time.Second)
			if wait >= rem {
				wait = rem
				clampedFinal = true
			}
			if !apiSleepFn(ctx, wait) {
				return nil, ctx.Err()
			}
			continue
		}
		return evaluateRunVerification(rv, opts), nil
	}
}

func evaluateRunVerification(rv *agentwire.RunVerificationResponse, opts VerifyOptions) *VerifyOutcome {
	out := &VerifyOutcome{
		ExitCode:        ExitSuccess,
		Passed:          true,
		RunVerification: rv,
	}
	fail := func(reason string) *VerifyOutcome {
		out.ExitCode = ExitVerificationFailed
		out.Passed = false
		out.Reason = reason
		return out
	}

	switch rv.State {
	case "ready", "partial":
	case "failed":
		return fail("run evaluation failed")
	case "superseded":
		return fail("run was superseded before evaluation completed")
	default:
		return fail(fmt.Sprintf("unexpected verification state %q", rv.State))
	}
	if rv.Evidence.DropFlagged {
		return fail("inventory drop flagged; fix cannot be verified")
	}
	switch rv.Verdict {
	case "action_still_open":
		return fail("requested action is still open")
	case "unverified_fix":
		return fail("fix could not be positively verified")
	case "incomplete_cohort":
		return fail("fix cleared this source, but other cohort sources remain open")
	case "regression_introduced":
		return fail("new vulnerability regression introduced by this run")
	case "failed":
		return fail("run evaluation failed")
	case "superseded":
		return fail("run was superseded before evaluation")
	}
	if rv.State == "partial" && !opts.AllowPartial {
		return fail("evaluation completed with partial coverage (pass --allow-partial to accept)")
	}
	if opts.FailOn.Has("urgent") && rv.Summary.Urgent > 0 {
		return fail(fmt.Sprintf("--fail-on urgent breached (%d urgent finding(s) open)", rv.Summary.Urgent))
	}
	if opts.FailOn.Has("exploited") && rv.Summary.Exploited > 0 {
		return fail(fmt.Sprintf("--fail-on exploited breached (%d exploited finding(s) open)", rv.Summary.Exploited))
	}
	if opts.FailOn.Has("malware") && rv.Summary.Malware > 0 {
		return fail(fmt.Sprintf("--fail-on malware breached (%d malware finding(s) open)", rv.Summary.Malware))
	}
	if opts.FailOn.Has("open") && rv.Summary.Open > 0 {
		return fail(fmt.Sprintf("--fail-on open breached (%d open finding(s))", rv.Summary.Open))
	}
	if opts.FailOn.Has("regression") && (len(rv.ActionsIntroduced) > 0 || rv.Verdict == "regression_introduced") {
		return fail(fmt.Sprintf("--fail-on regression breached (%d new action(s) introduced)", len(rv.ActionsIntroduced)))
	}
	if opts.FailOn.Has("unverified") && (rv.Summary.Unverified > 0 || rv.Evidence.PartialGap || rv.State == "partial" || rv.Verdict == "unverified_fix") {
		return fail("--fail-on unverified breached (unverified components or partial evaluation coverage)")
	}
	return out
}

func evaluateClaimStatus(claim *agentwire.ClaimStatusResponse, opts VerifyOptions) *VerifyOutcome {
	out := &VerifyOutcome{
		ExitCode: ExitSuccess,
		Passed:   true,
		Claim:    claim,
	}
	fail := func(reason string) *VerifyOutcome {
		out.ExitCode = ExitVerificationFailed
		out.Passed = false
		out.Reason = reason
		return out
	}
	switch claim.State {
	case "ready":
	case "partial":
		if !opts.AllowPartial {
			return fail("evaluation completed with partial coverage (pass --allow-partial to accept)")
		}
	case "failed":
		return fail("run evaluation failed")
	case "superseded":
		return fail("run was superseded before evaluation")
	default:
		return fail(fmt.Sprintf("unexpected claim state %q", claim.State))
	}
	if claim.Summary == nil {
		if len(opts.FailOn) > 0 {
			return fail("claim response omitted summary counts required to evaluate --fail-on")
		}
		return out
	}
	if opts.FailOn.Has("urgent") && claim.Summary.Urgent > 0 {
		return fail(fmt.Sprintf("--fail-on urgent breached (%d urgent finding(s) open)", claim.Summary.Urgent))
	}
	if opts.FailOn.Has("exploited") && claim.Summary.Exploited > 0 {
		return fail(fmt.Sprintf("--fail-on exploited breached (%d exploited finding(s) open)", claim.Summary.Exploited))
	}
	if opts.FailOn.Has("malware") && claim.Summary.Malware > 0 {
		return fail(fmt.Sprintf("--fail-on malware breached (%d malware finding(s) open)", claim.Summary.Malware))
	}
	if opts.FailOn.Has("open") && claim.Summary.Open > 0 {
		return fail(fmt.Sprintf("--fail-on open breached (%d open finding(s))", claim.Summary.Open))
	}
	return out
}

func resolveJSONOutputFormat(jsonFlag bool, outputRaw string) (string, error) {
	if jsonFlag {
		return "json", nil
	}
	return validateOutputFormat(outputRaw)
}

func writeJSONOut(out io.Writer, v any) {
	if data, err := encodeReceiptJSON(v); err == nil {
		_, _ = out.Write(data)
	}
}

func emitAPIError(cmd string, out, errOut io.Writer, outputFmt string, err error) int {
	code, errCode, retryable := classifyExitCode(err)
	msg := err.Error()
	if !errors.Is(err, errInvalidArgs) {
		var ae *APIError
		if !errors.As(err, &ae) {
			msg = describeIngestError(err, ingestErrTargeted)
		}
	}
	fmt.Fprintf(errOut, "%s: %s\n", cmd, msg)
	if outputFmt == "json" {
		payload := map[string]any{
			"status":        "error",
			"exit_code":     code,
			"error_code":    errCode,
			"error_message": msg,
			"retryable":     retryable,
		}
		var ae *APIError
		if errors.As(err, &ae) {
			if ae.RequiredGrant != "" {
				payload["required_grant"] = ae.RequiredGrant
			}
			if ae.Operation != "" {
				payload["operation"] = ae.Operation
			}
			if ae.Note != "" {
				payload["note"] = ae.Note
			}
			if ae.ConsoleURL != "" {
				payload["console_url"] = ae.ConsoleURL
			}
			if len(ae.Matches) > 0 {
				payload["matches"] = ae.Matches
			}
		}
		writeJSONOut(out, payload)
	}
	return code
}

// ConfigMain implements `patkp config`.
func ConfigMain(ctx context.Context, args []string, out, errOut io.Writer, env Env) int {
	fs := flag.NewFlagSet("config", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		apiURL    string
		caFile    string
		jsonFlag  bool
		outputRaw string
	)
	fs.StringVar(&apiURL, "api-url", "", "")
	fs.StringVar(&caFile, "ca", "", "")
	fs.BoolVar(&jsonFlag, "json", false, "")
	fs.StringVar(&outputRaw, "output", "text", "")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writeConfigHelp(out)
			return ExitSuccess
		}
		if strings.Contains(err.Error(), "api-key") {
			fmt.Fprintln(errOut, "config: API keys are never accepted as CLI flags; set PATKP_API_KEY in the environment")
			return ExitInvalidArgs
		}
		fmt.Fprintf(errOut, "config: %v\n", usageError(errors.New("invalid flags; run 'patkp config --help'"), err, args))
		return ExitInvalidArgs
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(errOut, "config: unexpected positional arguments; run 'patkp config --help'")
		return ExitInvalidArgs
	}
	outputFmt, err := resolveJSONOutputFormat(jsonFlag, outputRaw)
	if err != nil {
		fmt.Fprintf(errOut, "config: %v\n", err)
		return ExitInvalidArgs
	}
	client, err := NewAPIClient(env, APIClientOptions{APIOrigin: apiURL, CAFile: caFile})
	if err != nil {
		return emitAPIError("config", out, errOut, outputFmt, err)
	}
	cfg, err := client.Config(ctx)
	if err != nil {
		return emitAPIError("config", out, errOut, outputFmt, err)
	}
	if outputFmt == "json" {
		writeJSONOut(out, cfg)
		return ExitSuccess
	}
	fmt.Fprintf(out, "Project: %s (%s)\n", cfg.Project.Name, cfg.Project.ID)
	fmt.Fprintf(out, "  alert_threshold: %.1f (kev_any_score=%v, malware_any_score=%v)\n",
		cfg.Project.AlertThreshold, cfg.Project.AlertKEVAnyScore, cfg.Project.AlertMalwareAnyScore)
	if len(cfg.Watchlist) > 0 {
		fmt.Fprintf(out, "  watchlist: %s\n", strings.Join(cfg.Watchlist, ", "))
	}
	fmt.Fprintf(out, "Alerting:\n")
	fmt.Fprintf(out, "  active_path: %v, verified_emails: %d (detailed=%d, redacted=%d), webhooks: %d\n",
		cfg.Alerting.HasActiveAlertPath, cfg.Alerting.VerifiedEmailCount, cfg.Alerting.DetailedEmailCount, cfg.Alerting.RedactedEmailCount, len(cfg.Alerting.Webhooks))
	for _, wh := range cfg.Alerting.Webhooks {
		state := "enabled"
		if !wh.Enabled {
			state = "paused"
			if wh.PausedReason != nil && *wh.PausedReason != "" {
				state += " (" + *wh.PausedReason + ")"
			}
		}
		fmt.Fprintf(out, "    - webhook %s [%s]: %s\n", wh.ID, wh.Preset, state)
	}
	fmt.Fprintf(out, "API keys: %d / %d active\n", cfg.APIKeys.ActiveCount, cfg.APIKeys.Cap)
	for _, k := range cfg.APIKeys.Keys {
		gs := make([]string, len(k.Grants))
		for i, g := range k.Grants {
			gs[i] = string(g)
		}
		fmt.Fprintf(out, "  - %s (%s, %s): %s\n", k.Label, k.KeyPrefix, k.ScopeKind, strings.Join(gs, ", "))
	}
	fmt.Fprintf(out, "Sources: %d / %d active (ignored_external_keys=%d)\n",
		cfg.SourcesPolicy.ActiveCount, cfg.SourcesPolicy.Cap, cfg.SourcesPolicy.IgnoredExternalKeysCount)
	if len(cfg.GUIRequiredChanges) > 0 {
		fmt.Fprintln(out, "Console-only changes (require a human browser session):")
		for _, ch := range cfg.GUIRequiredChanges {
			fmt.Fprintf(out, "  - %s: %s\n    Console: %s\n", ch.Area, ch.Note, ch.ConsoleURL)
		}
	}
	return ExitSuccess
}

func writeConfigHelp(w io.Writer) {
	fmt.Fprint(w, `patkp config - inspect non-secret project posture and Console-only change links

Usage:
  patkp config [--api-url ORIGIN] [--ca FILE] [--json]

Environment:
  PATKP_API_KEY         API key with config:read grant (fallback: PATCHKEEP_API_KEY)
  PATKP_API_URL         Agent API HTTPS origin (default https://api.patkp.com)

Flags:
  --api-url ORIGIN      Agent API HTTPS origin (default https://api.patkp.com)
  --ca FILE             Optional PEM CA bundle
  --json                Emit raw JSON response
  --output FORMAT       Output format: text or json (default text)
`+exitCodesHelpText)
}

// SourcesMain implements `patkp sources`.
func SourcesMain(ctx context.Context, args []string, out, errOut io.Writer, env Env) int {
	fs := flag.NewFlagSet("sources", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		syncGroup   string
		externalKey string
		scopeKey    string
		apiURL      string
		caFile      string
		jsonFlag    bool
		outputRaw   string
	)
	fs.StringVar(&syncGroup, "sync-group", "", "")
	fs.StringVar(&externalKey, "external-key", "", "")
	fs.StringVar(&scopeKey, "scope-key", "", "")
	fs.StringVar(&apiURL, "api-url", "", "")
	fs.StringVar(&caFile, "ca", "", "")
	fs.BoolVar(&jsonFlag, "json", false, "")
	fs.StringVar(&outputRaw, "output", "text", "")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writeSourcesHelp(out)
			return ExitSuccess
		}
		if strings.Contains(err.Error(), "api-key") {
			fmt.Fprintln(errOut, "sources: API keys are never accepted as CLI flags; set PATKP_API_KEY in the environment")
			return ExitInvalidArgs
		}
		fmt.Fprintf(errOut, "sources: %v\n", usageError(errors.New("invalid flags; run 'patkp sources --help'"), err, args))
		return ExitInvalidArgs
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(errOut, "sources: unexpected positional arguments; run 'patkp sources --help'")
		return ExitInvalidArgs
	}
	outputFmt, err := resolveJSONOutputFormat(jsonFlag, outputRaw)
	if err != nil {
		fmt.Fprintf(errOut, "sources: %v\n", err)
		return ExitInvalidArgs
	}
	client, err := NewAPIClient(env, APIClientOptions{APIOrigin: apiURL, CAFile: caFile})
	if err != nil {
		return emitAPIError("sources", out, errOut, outputFmt, err)
	}
	res, err := client.Sources(ctx, externalKey, syncGroup, scopeKey)
	if err != nil {
		return emitAPIError("sources", out, errOut, outputFmt, err)
	}
	if outputFmt == "json" {
		writeJSONOut(out, res)
		return ExitSuccess
	}
	fmt.Fprintf(out, "Sources: %d total (showing %d)\n", res.Total, len(res.Sources))
	for _, s := range res.Sources {
		label := s.SourceID
		if s.Name != nil && *s.Name != "" {
			label = *s.Name + " (" + s.SourceID + ")"
		}
		flags := ""
		if s.Stale {
			flags += " [stale]"
		}
		if s.DropFlagged {
			flags += " [drop_flagged]"
		}
		runtimeNote := ""
		if s.HostRuntime != nil {
			var rt []string
			if s.HostRuntime.RunningKernel != nil && *s.HostRuntime.RunningKernel != "" {
				rt = append(rt, "kernel="+*s.HostRuntime.RunningKernel)
			}
			if s.HostRuntime.RebootRequired != nil && *s.HostRuntime.RebootRequired {
				rt = append(rt, "reboot_required=true")
			}
			if len(rt) > 0 {
				runtimeNote = " (" + strings.Join(rt, ", ") + ")"
			}
		}
		fmt.Fprintf(out, "  - %s%s%s: urgent=%d open=%d exploited=%d malware=%d unverified=%d\n",
			label, flags, runtimeNote, s.Counts.Urgent, s.Counts.Open, s.Counts.Exploited, s.Counts.Malware, s.Counts.Unverified)
	}
	return ExitSuccess
}

func writeSourcesHelp(w io.Writer) {
	fmt.Fprint(w, `patkp sources - list monitored sources and finding counts

Usage:
  patkp sources [--sync-group GROUP] [--external-key KEY] [--scope-key KEY] [--json]

Environment:
  PATKP_API_KEY         API key with risk:read grant (fallback: PATCHKEEP_API_KEY)
  PATKP_API_URL         Agent API HTTPS origin (default https://api.patkp.com)

Flags:
  --sync-group GROUP    Filter by Kubernetes sync_group
  --external-key KEY    Filter by exact external_key
  --scope-key KEY       Filter by scope_key
  --api-url ORIGIN      Agent API HTTPS origin (default https://api.patkp.com)
  --ca FILE             Optional PEM CA bundle
  --json                Emit raw JSON response
  --output FORMAT       Output format: text or json (default text)
`+exitCodesHelpText)
}

// RiskMain implements `patkp risk`.
func RiskMain(ctx context.Context, args []string, out, errOut io.Writer, env Env) int {
	fs := flag.NewFlagSet("risk", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		sourceFilter      string
		urgentOnly        bool
		includeSuppressed bool
		cursor            string
		apiURL            string
		caFile            string
		jsonFlag          bool
		outputRaw         string
	)
	fs.StringVar(&sourceFilter, "source", "", "")
	fs.BoolVar(&urgentOnly, "urgent", false, "")
	fs.BoolVar(&includeSuppressed, "include-suppressed", false, "")
	fs.StringVar(&cursor, "cursor", "", "")
	fs.StringVar(&apiURL, "api-url", "", "")
	fs.StringVar(&caFile, "ca", "", "")
	fs.BoolVar(&jsonFlag, "json", false, "")
	fs.StringVar(&outputRaw, "output", "text", "")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writeRiskHelp(out)
			return ExitSuccess
		}
		if strings.Contains(err.Error(), "api-key") {
			fmt.Fprintln(errOut, "risk: API keys are never accepted as CLI flags; set PATKP_API_KEY in the environment")
			return ExitInvalidArgs
		}
		fmt.Fprintf(errOut, "risk: %v\n", usageError(errors.New("invalid flags; run 'patkp risk --help'"), err, args))
		return ExitInvalidArgs
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(errOut, "risk: unexpected positional arguments; run 'patkp risk --help'")
		return ExitInvalidArgs
	}
	outputFmt, err := resolveJSONOutputFormat(jsonFlag, outputRaw)
	if err != nil {
		fmt.Fprintf(errOut, "risk: %v\n", err)
		return ExitInvalidArgs
	}
	client, err := NewAPIClient(env, APIClientOptions{APIOrigin: apiURL, CAFile: caFile})
	if err != nil {
		return emitAPIError("risk", out, errOut, outputFmt, err)
	}
	level := "all"
	if urgentOnly {
		level = "urgent"
	}
	res, err := client.Actions(ctx, level, sourceFilter, includeSuppressed, cursor)
	if err != nil {
		return emitAPIError("risk", out, errOut, outputFmt, err)
	}
	if outputFmt == "json" {
		writeJSONOut(out, res)
		return ExitSuccess
	}
	fmt.Fprintf(out, "Project: %s (alert_threshold=%.1f)\n", res.Project.Name, res.AlertThreshold)
	fmt.Fprintf(out, "Actions: %d\n", len(res.Actions))
	for _, a := range res.Actions {
		urg := "non-urgent"
		if a.Urgent {
			urg = "URGENT"
		}
		target := "no fix listed"
		if a.UpgradeTo != nil && *a.UpgradeTo != "" {
			target = "-> " + *a.UpgradeTo
		} else if len(a.ProFixed) > 0 {
			target = "-> " + a.ProFixed[0] + " (requires Ubuntu Pro)"
		}
		fmt.Fprintf(out, "  - [%s] %s %s/%s@%s %s (%d finding(s), %d source(s))\n",
			urg, a.ActionRef, a.Ecosystem, a.Package, a.Installed, target, len(a.Findings), len(a.Sources))
	}
	for _, note := range res.StatusNotes {
		fmt.Fprintf(out, "Status note: %s\n", note)
	}
	if len(res.GUINotes) > 0 {
		fmt.Fprintln(out, "Console attention required:")
		for _, gn := range res.GUINotes {
			fmt.Fprintf(out, "  - [%s] %s (%s)\n", gn.Kind, gn.Summary, gn.ConsoleURL)
		}
	}
	if res.NextCursor != nil && *res.NextCursor != "" {
		fmt.Fprintf(out, "Next page: --cursor %s\n", *res.NextCursor)
	}
	return ExitSuccess
}

func writeRiskHelp(w io.Writer) {
	fmt.Fprint(w, `patkp risk - list grouped remediation actions and risk posture

Usage:
  patkp risk [--source UUID|EXT] [--urgent] [--include-suppressed] [--cursor TOKEN] [--json]

Environment:
  PATKP_API_KEY         API key with risk:read grant (fallback: PATCHKEEP_API_KEY)
  PATKP_API_URL         Agent API HTTPS origin (default https://api.patkp.com)

Flags:
  --source VALUE        Filter by source UUID or external_key
  --urgent              Show urgent actions only
  --include-suppressed  Include mitigated/suppressed markers
  --cursor TOKEN        Pagination cursor from previous response
  --api-url ORIGIN      Agent API HTTPS origin (default https://api.patkp.com)
  --ca FILE             Optional PEM CA bundle
  --json                Emit raw JSON response
  --output FORMAT       Output format: text or json (default text)
`+exitCodesHelpText)
}

// extractLeadingPositional allows `<positional> [flags...]` as well as `[flags...] <positional>`.
func reorderPositionalAndFlags(args []string, valueFlags map[string]bool) ([]string, []string) {
	var flagsOut, posOut []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			posOut = append(posOut, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flagsOut = append(flagsOut, a)
			name := strings.TrimLeft(a, "-")
			if !strings.Contains(name, "=") && valueFlags[name] && i+1 < len(args) {
				i++
				flagsOut = append(flagsOut, args[i])
			}
			continue
		}
		posOut = append(posOut, a)
	}
	return flagsOut, posOut
}

// FindingMain implements `patkp finding <finding_id>`.
func FindingMain(ctx context.Context, args []string, out, errOut io.Writer, env Env) int {
	flagArgs, posArgs := reorderPositionalAndFlags(args, map[string]bool{
		"api-url": true, "ca": true, "output": true,
	})
	fs := flag.NewFlagSet("finding", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		apiURL    string
		caFile    string
		jsonFlag  bool
		outputRaw string
	)
	fs.StringVar(&apiURL, "api-url", "", "")
	fs.StringVar(&caFile, "ca", "", "")
	fs.BoolVar(&jsonFlag, "json", false, "")
	fs.StringVar(&outputRaw, "output", "text", "")

	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writeFindingHelp(out)
			return ExitSuccess
		}
		if strings.Contains(err.Error(), "api-key") {
			fmt.Fprintln(errOut, "finding: API keys are never accepted as CLI flags; set PATKP_API_KEY in the environment")
			return ExitInvalidArgs
		}
		fmt.Fprintf(errOut, "finding: %v\n", usageError(errors.New("invalid flags; run 'patkp finding --help'"), err, args))
		return ExitInvalidArgs
	}
	posArgs = append(posArgs, fs.Args()...)
	if len(posArgs) != 1 {
		fmt.Fprintln(errOut, "finding: expected exactly one <finding_id> UUID; run 'patkp finding --help'")
		return ExitInvalidArgs
	}
	outputFmt, err := resolveJSONOutputFormat(jsonFlag, outputRaw)
	if err != nil {
		fmt.Fprintf(errOut, "finding: %v\n", err)
		return ExitInvalidArgs
	}
	client, err := NewAPIClient(env, APIClientOptions{APIOrigin: apiURL, CAFile: caFile})
	if err != nil {
		return emitAPIError("finding", out, errOut, outputFmt, err)
	}
	res, err := client.FindingDetail(ctx, posArgs[0])
	if err != nil {
		return emitAPIError("finding", out, errOut, outputFmt, err)
	}
	if outputFmt == "json" {
		writeJSONOut(out, res)
		return ExitSuccess
	}
	fmt.Fprintf(out, "Finding: %s (%s)\n", res.FindingID, res.Advisory)
	fmt.Fprintf(out, "  package:  %s/%s@%s\n", res.Ecosystem, res.Package, res.Installed)
	fmt.Fprintf(out, "  state:    %s (%s)\n", res.State, res.Urgency)
	if res.Score != nil {
		fmt.Fprintf(out, "  score:    %.1f\n", *res.Score)
	}
	if len(res.Fixed) > 0 {
		fmt.Fprintf(out, "  fixed:    %s\n", strings.Join(res.Fixed, ", "))
	}
	fmt.Fprintf(out, "  console:  %s\n", res.ConsoleURL)
	return ExitSuccess
}

func writeFindingHelp(w io.Writer) {
	fmt.Fprint(w, `patkp finding - inspect detail, provenance, and suppression history for one finding

Usage:
  patkp finding <finding_id> [--api-url ORIGIN] [--ca FILE] [--json]

Environment:
  PATKP_API_KEY         API key with risk:read grant (fallback: PATCHKEEP_API_KEY)
  PATKP_API_URL         Agent API HTTPS origin (default https://api.patkp.com)

Flags:
  --api-url ORIGIN      Agent API HTTPS origin (default https://api.patkp.com)
  --ca FILE             Optional PEM CA bundle
  --json                Emit raw JSON response
  --output FORMAT       Output format: text or json (default text)
`+exitCodesHelpText)
}

// PackagesMain implements `patkp packages --ecosystem <eco> --name <pkg>`.
func PackagesMain(ctx context.Context, args []string, out, errOut io.Writer, env Env) int {
	fs := flag.NewFlagSet("packages", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		ecosystem string
		pkgName   string
		apiURL    string
		caFile    string
		jsonFlag  bool
		outputRaw string
	)
	fs.StringVar(&ecosystem, "ecosystem", "", "")
	fs.StringVar(&pkgName, "name", "", "")
	fs.StringVar(&apiURL, "api-url", "", "")
	fs.StringVar(&caFile, "ca", "", "")
	fs.BoolVar(&jsonFlag, "json", false, "")
	fs.StringVar(&outputRaw, "output", "text", "")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writePackagesHelp(out)
			return ExitSuccess
		}
		if strings.Contains(err.Error(), "api-key") {
			fmt.Fprintln(errOut, "packages: API keys are never accepted as CLI flags; set PATKP_API_KEY in the environment")
			return ExitInvalidArgs
		}
		fmt.Fprintf(errOut, "packages: %v\n", usageError(errors.New("invalid flags; run 'patkp packages --help'"), err, args))
		return ExitInvalidArgs
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(errOut, "packages: unexpected positional arguments; run 'patkp packages --help'")
		return ExitInvalidArgs
	}
	outputFmt, err := resolveJSONOutputFormat(jsonFlag, outputRaw)
	if err != nil {
		fmt.Fprintf(errOut, "packages: %v\n", err)
		return ExitInvalidArgs
	}
	client, err := NewAPIClient(env, APIClientOptions{APIOrigin: apiURL, CAFile: caFile})
	if err != nil {
		return emitAPIError("packages", out, errOut, outputFmt, err)
	}
	res, err := client.PackageStops(ctx, ecosystem, pkgName)
	if err != nil {
		return emitAPIError("packages", out, errOut, outputFmt, err)
	}
	if outputFmt == "json" {
		writeJSONOut(out, res)
		return ExitSuccess
	}
	fmt.Fprintf(out, "Package: %s/%s (coverage=%s)\n", res.Ecosystem, res.Name, res.Coverage)
	if res.OpenFindingsCount == 0 {
		fmt.Fprintln(out, "  open_findings:  0 (clean)")
	} else {
		fmt.Fprintf(out, "  open_findings:  %d (urgent=%d)\n", res.OpenFindingsCount, res.UrgentFindingsCount)
	}
	if res.TargetFix != nil && *res.TargetFix != "" {
		fmt.Fprintf(out, "  target_fix:     %s\n", *res.TargetFix)
	}
	if len(res.ProFixed) > 0 {
		fmt.Fprintf(out, "  pro_fixed:      %s (requires Ubuntu Pro)\n", strings.Join(res.ProFixed, ", "))
	}
	if res.LatestRelease != nil && *res.LatestRelease != "" {
		fmt.Fprintf(out, "  latest_release: %s\n", *res.LatestRelease)
	}
	for _, st := range res.Stops {
		status := "clean"
		if !st.Clean {
			status = fmt.Sprintf("%d advisory(s) affect this version", len(st.AffectingAdvisories))
		}
		note := ""
		if st.Kind == "pro_fix" {
			note = " (Ubuntu Pro)"
		}
		fmt.Fprintf(out, "  stop [%s] %s%s: %s\n", st.Kind, st.Version, note, status)
	}
	return ExitSuccess
}

func writePackagesHelp(w io.Writer) {
	fmt.Fprint(w, `patkp packages - inspect installed versions and safe upgrade stops for a package

Usage:
  patkp packages --ecosystem ECO --name PKG [--api-url ORIGIN] [--ca FILE] [--json]

Environment:
  PATKP_API_KEY         API key with risk:read grant (fallback: PATCHKEEP_API_KEY)
  PATKP_API_URL         Agent API HTTPS origin (default https://api.patkp.com)

Flags:
  --ecosystem ECO       Package ecosystem (e.g. pypi, npm, golang)
  --name PKG            Package name
  --api-url ORIGIN      Agent API HTTPS origin (default https://api.patkp.com)
  --ca FILE             Optional PEM CA bundle
  --json                Emit raw JSON response
  --output FORMAT       Output format: text or json (default text)
`+exitCodesHelpText)
}

// VerifyMain implements `patkp verify`.
func VerifyMain(ctx context.Context, args []string, out, errOut io.Writer, env Env) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		runID        string
		externalKey  string
		sourceID     string
		actionRef    string
		wait         bool
		timeout      time.Duration
		failOnFlags  list
		allowPartial bool
		apiURL       string
		alertURL     string
		caFile       string
		jsonFlag     bool
		outputRaw    string
	)
	fs.StringVar(&runID, "run", "", "")
	fs.StringVar(&externalKey, "external-key", "", "")
	fs.StringVar(&sourceID, "source-id", "", "")
	fs.StringVar(&actionRef, "action", "", "")
	fs.BoolVar(&wait, "wait", false, "")
	fs.DurationVar(&timeout, "timeout", 300*time.Second, "")
	fs.Var(&failOnFlags, "fail-on", "")
	fs.BoolVar(&allowPartial, "allow-partial", false, "")
	fs.StringVar(&apiURL, "api-url", "", "")
	fs.StringVar(&alertURL, "alert-url", "", "")
	fs.StringVar(&caFile, "ca", "", "")
	fs.BoolVar(&jsonFlag, "json", false, "")
	fs.StringVar(&outputRaw, "output", "text", "")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writeVerifyHelp(out)
			return ExitSuccess
		}
		if strings.Contains(err.Error(), "api-key") {
			fmt.Fprintln(errOut, "verify: API keys are never accepted as CLI flags; set PATKP_API_KEY in the environment")
			return ExitInvalidArgs
		}
		fmt.Fprintf(errOut, "verify: %v\n", usageError(errors.New("invalid flags; run 'patkp verify --help'"), err, args))
		return ExitInvalidArgs
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(errOut, "verify: unexpected positional arguments; run 'patkp verify --help'")
		return ExitInvalidArgs
	}
	outputFmt, err := resolveJSONOutputFormat(jsonFlag, outputRaw)
	if err != nil {
		fmt.Fprintf(errOut, "verify: %v\n", err)
		return ExitInvalidArgs
	}
	cleanRunID, err := validateRunID(runID)
	if err != nil || cleanRunID == "" {
		if err == nil {
			err = errors.New("--run <run_id> UUID is required")
		}
		return emitAPIError("verify", out, errOut, outputFmt, &taggedError{msg: err.Error(), tag: errInvalidArgs})
	}
	if timeout <= 0 {
		return emitAPIError("verify", out, errOut, outputFmt, &taggedError{msg: "--timeout must be a positive duration", tag: errInvalidArgs})
	}
	failOn, err := ParseFailOnValues(failOnFlags)
	if err != nil {
		return emitAPIError("verify", out, errOut, outputFmt, &taggedError{msg: err.Error(), tag: errInvalidArgs})
	}

	client, err := NewAPIClient(env, APIClientOptions{
		APIOrigin:   apiURL,
		AlertOrigin: alertURL,
		CAFile:      caFile,
	})
	if err != nil {
		return emitAPIError("verify", out, errOut, outputFmt, err)
	}

	opts := VerifyOptions{
		RunID:        cleanRunID,
		ExternalKey:  strings.TrimSpace(externalKey),
		SourceID:     strings.TrimSpace(sourceID),
		Action:       strings.TrimSpace(actionRef),
		Wait:         wait,
		Timeout:      timeout,
		FailOn:       failOn,
		AllowPartial: allowPartial,
	}

	plan, err := PreflightVerify(ctx, client, opts)
	if err != nil {
		return emitAPIError("verify", out, errOut, outputFmt, err)
	}
	outcome, err := ExecuteVerify(ctx, client, plan, opts)
	if err != nil {
		return emitAPIError("verify", out, errOut, outputFmt, err)
	}

	if outcome.Pending {
		fmt.Fprintf(errOut, "verify: %s; resume without re-uploading:\n  %s\n", outcome.Reason, outcome.ResumeCommand)
	} else if !outcome.Passed && outcome.Reason != "" {
		fmt.Fprintf(errOut, "verify: %s\n", outcome.Reason)
	}

	if outputFmt == "json" {
		if outcome.RunVerification != nil {
			writeJSONOut(out, outcome.RunVerification)
		} else if outcome.Claim != nil {
			writeJSONOut(out, outcome.Claim)
		}
		return outcome.ExitCode
	}

	if outcome.RunVerification != nil {
		rv := outcome.RunVerification
		fmt.Fprintf(out, "Verification: state=%s verdict=%s run_id=%s\n", rv.State, rv.Verdict, rv.RunID)
		fmt.Fprintf(out, "  summary: urgent=%d open=%d exploited=%d malware=%d unverified=%d waiting=%d\n",
			rv.Summary.Urgent, rv.Summary.Open, rv.Summary.Exploited, rv.Summary.Malware, rv.Summary.Unverified, rv.Summary.Waiting)
		if rv.Evidence.DropFlagged {
			fmt.Fprintln(out, "  warning: inventory drop flagged")
		}
		if len(rv.ActionsResolved) > 0 {
			fmt.Fprintf(out, "  resolved actions: %d\n", len(rv.ActionsResolved))
		}
		if len(rv.ActionsIntroduced) > 0 {
			fmt.Fprintf(out, "  introduced regressions: %d\n", len(rv.ActionsIntroduced))
		}
		if rv.ConsoleURL != "" {
			fmt.Fprintf(out, "  console: %s\n", rv.ConsoleURL)
		}
	} else if outcome.Claim != nil {
		cl := outcome.Claim
		fmt.Fprintf(out, "Claim verification: state=%s run_id=%s source_id=%s\n", cl.State, cl.ClaimID, cl.SourceID)
		if cl.Summary != nil {
			fmt.Fprintf(out, "  summary: urgent=%d open=%d exploited=%d malware=%d unverified=%d waiting=%d\n",
				cl.Summary.Urgent, cl.Summary.Open, cl.Summary.Exploited, cl.Summary.Malware, cl.Summary.Unverified, cl.Summary.Waiting)
		}
	}
	return outcome.ExitCode
}

func writeVerifyHelp(w io.Writer) {
	fmt.Fprint(w, `patkp verify - verify evaluation outcome and fix closure for an uploaded run

Usage:
  patkp verify --run RUN_UUID [--external-key KEY] [--source-id UUID] [--action REF] [--wait] [--timeout 300s] [--fail-on LIST] [--allow-partial] [--json]

Environment:
  PATKP_API_KEY         API key with risk:read (or source-scoped summary:read for count-only checks)
  PATKP_API_URL         Agent API HTTPS origin (default https://api.patkp.com)
  PATKP_ALERT_URL       Alert summary HTTPS origin (default https://alert.patkp.com)

Flags:
  --run UUID            Uploaded run UUID to verify (required)
  --external-key KEY    Disambiguate run by external_key
  --source-id UUID      Disambiguate run by source UUID
  --action REF          Verify closure of a specific action reference (pk-act-...)
  --wait                Poll until evaluation finishes or --timeout elapses
  --timeout DURATION    Maximum wait duration when --wait is set (default 300s)
  --fail-on LIST        Fail (exit 10) on: urgent, exploited, malware, open, regression, unverified (repeatable or comma-separated)
  --allow-partial       Accept partial evaluation coverage without failing
  --api-url ORIGIN      Agent API HTTPS origin (default https://api.patkp.com)
  --alert-url ORIGIN    Alert summary HTTPS origin (default https://alert.patkp.com)
  --ca FILE             Optional PEM CA bundle
  --json                Emit raw JSON response
  --output FORMAT       Output format: text or json (default text)
`+exitCodesHelpText)
}

// TriageMain implements `patkp triage mark|escalate|withdraw|list|link`.
func TriageMain(ctx context.Context, args []string, out, errOut io.Writer, env Env) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		writeTriageHelp(out)
		return ExitSuccess
	}
	switch args[0] {
	case "mark":
		return runTriageMark(ctx, args[1:], false, out, errOut, env)
	case "escalate":
		return runTriageMark(ctx, args[1:], true, out, errOut, env)
	case "withdraw":
		return runTriageWithdraw(ctx, args[1:], out, errOut, env)
	case "list":
		return runTriageList(ctx, args[1:], out, errOut, env)
	case "link":
		return runTriageLink(ctx, args[1:], out, errOut, env)
	default:
		if strings.Contains(args[0], "api-key") {
			fmt.Fprintln(errOut, "triage: API keys are never accepted as CLI flags; set PATKP_API_KEY in the environment")
		} else {
			fmt.Fprintln(errOut, "triage: unknown subcommand (expected mark, escalate, withdraw, list, or link)")
		}
		return ExitInvalidArgs
	}
}

func writeTriageHelp(w io.Writer) {
	fmt.Fprint(w, `patkp triage - submit guarded mitigation markers, escalations, withdrawals, and work links

Usage:
  patkp triage mark --direction suppress|escalate --class CLASS --reason REASON --note TEXT --source UUID --advisory ID --ecosystem ECO --package PKG [FLAGS]
  patkp triage escalate --reason REASON --note TEXT --source UUID --advisory ID --ecosystem ECO --package PKG [FLAGS]
  patkp triage withdraw <marker_id> [--shorten-to RFC3339] [--url ORIGIN] [--json]
  patkp triage list [--state review|active|ended] [--before RFC3339] [--api-url ORIGIN] [--json]
  patkp triage link <action_ref> --kind pr|ticket|commit --url-ref https://... --label TEXT [--url ORIGIN] [--json]

Run 'patkp triage mark --help' or 'patkp triage escalate --help' for all valid classes, reasons, flags, and limits.

Environment:
  PATKP_API_KEY         API key with triage:propose, triage:mark, or risk:read (for list)
  PATKP_INGEST_URL      Inbound/Triage HTTPS origin (default https://inbound.patkp.com)
  PATKP_API_URL         Agent API HTTPS origin (default https://api.patkp.com)
`+exitCodesHelpText)
}

func writeTriageMarkHelp(w io.Writer) {
	fmt.Fprint(w, `patkp triage mark - submit a guarded suppression or escalation marker

Usage:
  patkp triage mark --class CLASS --reason REASON --note TEXT --source UUID --advisory ID --ecosystem ECO --package PKG [FLAGS]

Valid classes and reasons (direction=suppress):
  mitigated       config_control, waf_control, network_control, isolated
  not_applicable  code_not_present, not_reachable, feature_not_used
  false_match     wrong_package, wrong_version, advisory_range
  fix_scheduled   fix_scheduled
  accepted_risk   accepted_risk (requires human approval in Console)

Valid reasons (direction=escalate, class=escalated):
  public_exposure, confirmed_affected, critical_asset, under_scored

Flags:
  --direction DIR        suppress or escalate (default suppress)
  --class CLASS          Marker class (mitigated, not_applicable, false_match, fix_scheduled, accepted_risk, or escalated)
  --reason REASON        Structured reason matching --class (see above)
  --note TEXT            Plain-text explanation (20-1000 chars for suppress, 10-1000 for escalate; secrets are refused)
  --source UUID          Target source UUID (repeatable or comma-separated)
  --advisory ID          Advisory or CVE ID (repeatable or comma-separated; e.g. CVE-2025-54121)
  --ecosystem ECO        Package ecosystem (e.g. pypi, deb-ubuntu-24.04)
  --package PKG          Package name
  --pinned-version VER   Optional installed version pin (auto-breaks when version changes)
  --config-ref REF       Optional control reference (e.g. WAF_RULE_42 or env flag)
  --evidence-url URL     Optional HTTPS link to supporting evidence
  --submitted-by NAME    Optional short actor label (e.g. agent name)
  --days N               Requested expiry in days (unconfirmed agent suppressions cap at 14 days)
  --idempotency-key KEY  Optional 24-hour idempotency key
  --url ORIGIN           Inbound/Triage HTTPS origin (default https://inbound.patkp.com)
  --ca FILE              Optional PEM CA bundle
  --json                 Emit raw JSON response
  --output FORMAT        Output format: text or json (default text)

Limits:
  API submissions accept 1-10 targets and up to 32 KiB per request. Outcomes are classified
  asynchronously; inspect final state, expiry, and any downgrade code with 'patkp triage list'.

Environment:
  PATKP_API_KEY          API key with triage:propose or triage:mark grant
  PATKP_INGEST_URL       Inbound/Triage HTTPS origin (default https://inbound.patkp.com)
`+exitCodesHelpText)
}

func writeTriageEscalateHelp(w io.Writer) {
	fmt.Fprint(w, `patkp triage escalate - raise an urgent priority escalation marker on a finding

Usage:
  patkp triage escalate --reason REASON --note TEXT --source UUID --advisory ID --ecosystem ECO --package PKG [FLAGS]

Valid reasons:
  public_exposure, confirmed_affected, critical_asset, under_scored

Flags:
  --reason REASON        Escalation reason (see above)
  --note TEXT            Plain-text explanation (10-1000 chars; secrets are refused)
  --source UUID          Target source UUID (repeatable or comma-separated)
  --advisory ID          Advisory or CVE ID (repeatable or comma-separated; e.g. CVE-2025-54121)
  --ecosystem ECO        Package ecosystem (e.g. pypi, deb-ubuntu-24.04)
  --package PKG          Package name
  --pinned-version VER   Optional installed version pin
  --config-ref REF       Optional context reference
  --evidence-url URL     Optional HTTPS link to supporting evidence
  --submitted-by NAME    Optional short actor label
  --idempotency-key KEY  Optional 24-hour idempotency key
  --url ORIGIN           Inbound/Triage HTTPS origin (default https://inbound.patkp.com)
  --ca FILE              Optional PEM CA bundle
  --json                 Emit raw JSON response
  --output FORMAT        Output format: text or json (default text)

Environment:
  PATKP_API_KEY          API key with triage:propose or triage:mark grant
  PATKP_INGEST_URL       Inbound/Triage HTTPS origin (default https://inbound.patkp.com)
`+exitCodesHelpText)
}

func runTriageMark(ctx context.Context, args []string, forceEscalate bool, out, errOut io.Writer, env Env) int {
	subName := "triage mark"
	if forceEscalate {
		subName = "triage escalate"
	}
	fs := flag.NewFlagSet(subName, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		direction      string
		class          string
		reason         string
		note           string
		sourceFlags    list
		advisoryFlags  list
		ecosystem      string
		pkgName        string
		pinnedVersion  string
		configRef      string
		evidenceURL    string
		submittedBy    string
		days           int
		idempotencyKey string
		originURL      string
		caFile         string
		jsonFlag       bool
		outputRaw      string
	)
	if !forceEscalate {
		fs.StringVar(&direction, "direction", "suppress", "")
		fs.StringVar(&class, "class", "", "")
	}
	fs.StringVar(&reason, "reason", "", "")
	fs.StringVar(&note, "note", "", "")
	fs.Var(&sourceFlags, "source", "")
	fs.Var(&advisoryFlags, "advisory", "")
	fs.StringVar(&ecosystem, "ecosystem", "", "")
	fs.StringVar(&pkgName, "package", "", "")
	fs.StringVar(&pinnedVersion, "pinned-version", "", "")
	fs.StringVar(&configRef, "config-ref", "", "")
	fs.StringVar(&evidenceURL, "evidence-url", "", "")
	fs.StringVar(&submittedBy, "submitted-by", "", "")
	fs.IntVar(&days, "days", 0, "")
	fs.StringVar(&idempotencyKey, "idempotency-key", "", "")
	fs.StringVar(&originURL, "url", "", "")
	fs.StringVar(&caFile, "ca", "", "")
	fs.BoolVar(&jsonFlag, "json", false, "")
	fs.StringVar(&outputRaw, "output", "text", "")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			if forceEscalate {
				writeTriageEscalateHelp(out)
			} else {
				writeTriageMarkHelp(out)
			}
			return ExitSuccess
		}
		if strings.Contains(err.Error(), "api-key") {
			fmt.Fprintf(errOut, "%s: API keys are never accepted as CLI flags; set PATKP_API_KEY in the environment\n", subName)
			return ExitInvalidArgs
		}
		fmt.Fprintf(errOut, "%s: %v\n", subName, usageError(errors.New("invalid flags; run 'patkp triage --help'"), err, args))
		return ExitInvalidArgs
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(errOut, "%s: unexpected positional arguments; run 'patkp triage --help'\n", subName)
		return ExitInvalidArgs
	}
	outputFmt, err := resolveJSONOutputFormat(jsonFlag, outputRaw)
	if err != nil {
		fmt.Fprintf(errOut, "%s: %v\n", subName, err)
		return ExitInvalidArgs
	}
	if forceEscalate {
		direction = "escalate"
		class = "escalated"
	} else {
		direction = strings.ToLower(strings.TrimSpace(direction))
		if direction != "suppress" && direction != "escalate" {
			return emitAPIError(subName, out, errOut, outputFmt, &taggedError{msg: "invalid --direction (allowed: suppress, escalate)", tag: errInvalidArgs})
		}
	}

	var sourceIDs []string
	for _, s := range sourceFlags {
		for _, part := range strings.Split(s, ",") {
			p := strings.TrimSpace(part)
			if p != "" {
				sourceIDs = append(sourceIDs, strings.ToLower(p))
			}
		}
	}
	var advisories []string
	seenAdvisories := map[string]struct{}{}
	for _, raw := range advisoryFlags {
		for _, part := range strings.Split(raw, ",") {
			adv := strings.TrimSpace(part)
			if adv == "" {
				continue
			}
			key := strings.ToLower(adv)
			if _, ok := seenAdvisories[key]; ok {
				continue
			}
			seenAdvisories[key] = struct{}{}
			advisories = append(advisories, adv)
		}
	}
	if len(advisories) == 0 || strings.TrimSpace(ecosystem) == "" || strings.TrimSpace(pkgName) == "" {
		return emitAPIError(subName, out, errOut, outputFmt, &taggedError{msg: "--advisory, --ecosystem, and --package are required", tag: errInvalidArgs})
	}

	daysSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "days" {
			daysSet = true
		}
	})
	var daysPtr *int
	if daysSet {
		if days <= 0 {
			return emitAPIError(subName, out, errOut, outputFmt, &taggedError{msg: "--days must be a positive integer", tag: errInvalidArgs})
		}
		daysPtr = &days
	}

	targets := make([]agentwire.TriageTargetInput, 0, len(advisories))
	ecoTrim := strings.TrimSpace(ecosystem)
	pkgTrim := strings.TrimSpace(pkgName)
	pinTrim := strings.TrimSpace(pinnedVersion)
	for _, adv := range advisories {
		targets = append(targets, agentwire.TriageTargetInput{
			AdvisoryID:    adv,
			Ecosystem:     ecoTrim,
			PackageName:   pkgTrim,
			PinnedVersion: pinTrim,
		})
	}
	req := agentwire.TriageMarkerRequest{
		Direction:   direction,
		Class:       strings.TrimSpace(class),
		Reason:      strings.TrimSpace(reason),
		Note:        strings.TrimSpace(note),
		ConfigRef:   strings.TrimSpace(configRef),
		EvidenceURL: strings.TrimSpace(evidenceURL),
		SubmittedBy: strings.TrimSpace(submittedBy),
		Days:        daysPtr,
		SourceIDs:   sourceIDs,
		Targets:     targets,
	}
	// Run client-side secret scan BEFORE creating client or touching network.
	if req.ContainsPossibleSecret() {
		return emitAPIError(subName, out, errOut, outputFmt, &taggedError{msg: "refused locally: triage marker contains text resembling a secret or credential", tag: errInvalidArgs})
	}

	client, err := NewAPIClient(env, APIClientOptions{IngestOrigin: originURL, CAFile: caFile})
	if err != nil {
		return emitAPIError(subName, out, errOut, outputFmt, err)
	}
	res, err := client.SubmitTriageMarker(ctx, idempotencyKey, req)
	if err != nil {
		return emitAPIError(subName, out, errOut, outputFmt, err)
	}
	if outputFmt == "json" {
		writeJSONOut(out, res)
		return ExitSuccess
	}
	fmt.Fprintf(out, "Triage marker submitted: marker_id=%s status=%s\n", res.MarkerID, res.Status)
	if res.ReviewURL != "" {
		fmt.Fprintf(out, "  review_url: %s\n", res.ReviewURL)
	}
	return ExitSuccess
}

func runTriageWithdraw(ctx context.Context, args []string, out, errOut io.Writer, env Env) int {
	flagArgs, posArgs := reorderPositionalAndFlags(args, map[string]bool{
		"shorten-to": true, "url": true, "ca": true, "output": true,
	})
	fs := flag.NewFlagSet("triage withdraw", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		shortenToRaw string
		originURL    string
		caFile       string
		jsonFlag     bool
		outputRaw    string
	)
	fs.StringVar(&shortenToRaw, "shorten-to", "", "")
	fs.StringVar(&originURL, "url", "", "")
	fs.StringVar(&caFile, "ca", "", "")
	fs.BoolVar(&jsonFlag, "json", false, "")
	fs.StringVar(&outputRaw, "output", "text", "")

	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writeTriageHelp(out)
			return ExitSuccess
		}
		if strings.Contains(err.Error(), "api-key") {
			fmt.Fprintln(errOut, "triage withdraw: API keys are never accepted as CLI flags; set PATKP_API_KEY in the environment")
			return ExitInvalidArgs
		}
		fmt.Fprintf(errOut, "triage withdraw: %v\n", usageError(errors.New("invalid flags; run 'patkp triage --help'"), err, args))
		return ExitInvalidArgs
	}
	posArgs = append(posArgs, fs.Args()...)
	if len(posArgs) != 1 {
		fmt.Fprintln(errOut, "triage withdraw: expected exactly one <marker_id> UUID")
		return ExitInvalidArgs
	}
	outputFmt, err := resolveJSONOutputFormat(jsonFlag, outputRaw)
	if err != nil {
		fmt.Fprintf(errOut, "triage withdraw: %v\n", err)
		return ExitInvalidArgs
	}
	var req agentwire.TriageWithdrawRequest
	if strings.TrimSpace(shortenToRaw) != "" {
		t, perr := time.Parse(time.RFC3339, strings.TrimSpace(shortenToRaw))
		if perr != nil {
			return emitAPIError("triage withdraw", out, errOut, outputFmt, &taggedError{msg: "invalid --shorten-to timestamp (expected RFC3339)", tag: errInvalidArgs})
		}
		u := t.UTC()
		req.ShortenTo = &u
	}
	client, err := NewAPIClient(env, APIClientOptions{IngestOrigin: originURL, CAFile: caFile})
	if err != nil {
		return emitAPIError("triage withdraw", out, errOut, outputFmt, err)
	}
	res, err := client.WithdrawTriageMarker(ctx, posArgs[0], req)
	if err != nil {
		return emitAPIError("triage withdraw", out, errOut, outputFmt, err)
	}
	if outputFmt == "json" {
		writeJSONOut(out, res)
		return ExitSuccess
	}
	fmt.Fprintf(out, "Marker updated: marker_id=%s state=%s status=%s\n", res.MarkerID, res.State, res.Status)
	return ExitSuccess
}

func runTriageList(ctx context.Context, args []string, out, errOut io.Writer, env Env) int {
	fs := flag.NewFlagSet("triage list", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		stateFilter string
		before      string
		apiURL      string
		caFile      string
		jsonFlag    bool
		outputRaw   string
	)
	fs.StringVar(&stateFilter, "state", "", "")
	fs.StringVar(&before, "before", "", "")
	fs.StringVar(&apiURL, "api-url", "", "")
	fs.StringVar(&caFile, "ca", "", "")
	fs.BoolVar(&jsonFlag, "json", false, "")
	fs.StringVar(&outputRaw, "output", "text", "")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writeTriageHelp(out)
			return ExitSuccess
		}
		if strings.Contains(err.Error(), "api-key") {
			fmt.Fprintln(errOut, "triage list: API keys are never accepted as CLI flags; set PATKP_API_KEY in the environment")
			return ExitInvalidArgs
		}
		fmt.Fprintf(errOut, "triage list: %v\n", usageError(errors.New("invalid flags; run 'patkp triage --help'"), err, args))
		return ExitInvalidArgs
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(errOut, "triage list: unexpected positional arguments")
		return ExitInvalidArgs
	}
	outputFmt, err := resolveJSONOutputFormat(jsonFlag, outputRaw)
	if err != nil {
		fmt.Fprintf(errOut, "triage list: %v\n", err)
		return ExitInvalidArgs
	}
	client, err := NewAPIClient(env, APIClientOptions{APIOrigin: apiURL, CAFile: caFile})
	if err != nil {
		return emitAPIError("triage list", out, errOut, outputFmt, err)
	}
	res, err := client.Suppressions(ctx, stateFilter, before)
	if err != nil {
		return emitAPIError("triage list", out, errOut, outputFmt, err)
	}
	if outputFmt == "json" {
		writeJSONOut(out, res)
		return ExitSuccess
	}
	fmt.Fprintf(out, "Triage markers: %d\n", len(res.Markers))
	for _, m := range res.Markers {
		fmt.Fprintf(out, "  - %s [%s/%s] %s (%s)\n", m.MarkerID, m.Direction, m.State, m.Class, m.Reason)
		if m.GUIActionNote != nil && *m.GUIActionNote != "" {
			fmt.Fprintf(out, "    note: %s (%s)\n", *m.GUIActionNote, m.ConsoleURL)
		}
	}
	return ExitSuccess
}

func runTriageLink(ctx context.Context, args []string, out, errOut io.Writer, env Env) int {
	flagArgs, posArgs := reorderPositionalAndFlags(args, map[string]bool{
		"action": true, "kind": true, "url-ref": true, "label": true, "url": true, "ca": true, "output": true,
	})
	fs := flag.NewFlagSet("triage link", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		actionFlag string
		kind       string
		urlRef     string
		label      string
		originURL  string
		caFile     string
		jsonFlag   bool
		outputRaw  string
	)
	fs.StringVar(&actionFlag, "action", "", "")
	fs.StringVar(&kind, "kind", "", "")
	fs.StringVar(&urlRef, "url-ref", "", "")
	fs.StringVar(&label, "label", "", "")
	fs.StringVar(&originURL, "url", "", "")
	fs.StringVar(&caFile, "ca", "", "")
	fs.BoolVar(&jsonFlag, "json", false, "")
	fs.StringVar(&outputRaw, "output", "text", "")

	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writeTriageHelp(out)
			return ExitSuccess
		}
		if strings.Contains(err.Error(), "api-key") {
			fmt.Fprintln(errOut, "triage link: API keys are never accepted as CLI flags; set PATKP_API_KEY in the environment")
			return ExitInvalidArgs
		}
		fmt.Fprintf(errOut, "triage link: %v\n", usageError(errors.New("invalid flags; run 'patkp triage --help'"), err, args))
		return ExitInvalidArgs
	}
	posArgs = append(posArgs, fs.Args()...)
	actionRef := strings.TrimSpace(actionFlag)
	if actionRef == "" && len(posArgs) == 1 {
		actionRef = strings.TrimSpace(posArgs[0])
	} else if actionRef != "" && len(posArgs) > 0 {
		fmt.Fprintln(errOut, "triage link: pass <action_ref> either positionally or via --action, not both")
		return ExitInvalidArgs
	}
	if actionRef == "" {
		fmt.Fprintln(errOut, "triage link: expected <action_ref> (pk-act-...)")
		return ExitInvalidArgs
	}
	outputFmt, err := resolveJSONOutputFormat(jsonFlag, outputRaw)
	if err != nil {
		fmt.Fprintf(errOut, "triage link: %v\n", err)
		return ExitInvalidArgs
	}

	req := agentwire.ActionWorkLinkRequest{
		Kind:  strings.ToLower(strings.TrimSpace(kind)),
		URL:   strings.TrimSpace(urlRef),
		Label: strings.TrimSpace(label),
	}
	if req.ContainsPossibleSecret() {
		return emitAPIError("triage link", out, errOut, outputFmt, &taggedError{msg: "refused locally: work link contains text resembling a secret or credential", tag: errInvalidArgs})
	}
	client, err := NewAPIClient(env, APIClientOptions{IngestOrigin: originURL, CAFile: caFile})
	if err != nil {
		return emitAPIError("triage link", out, errOut, outputFmt, err)
	}
	res, err := client.AttachActionWorkLink(ctx, actionRef, req)
	if err != nil {
		return emitAPIError("triage link", out, errOut, outputFmt, err)
	}
	if outputFmt == "json" {
		writeJSONOut(out, res)
		return ExitSuccess
	}
	fmt.Fprintf(out, "Work link attached: id=%s kind=%s label=%q url=%s\n", res.WorkLink.ID, res.WorkLink.Kind, res.WorkLink.Label, res.WorkLink.URL)
	return ExitSuccess
}

// ScanPreviewResult summarizes an offline local repository scan preview without uploading anything.
type ScanPreviewResult struct {
	Offline         bool           `json:"offline"`
	RepoDir         string         `json:"repo_dir"`
	PublicCount     int            `json:"public_count"`
	HeldLocalCount  int            `json:"held_local_count"`
	OmittedCount    int            `json:"omitted_count"`
	ByEcosystem     map[string]int `json:"by_ecosystem"`
	InventoryDigest string         `json:"inventory_digest"`
}

// ScanRepoPreviewOffline runs a zero-upload local repository projection suitable for MCP and local preview.
// It never includes private package names in its structured summary.
func ScanRepoPreviewOffline(ctx context.Context, repoDir string, privatePatterns []string, maxDepth int, manifests, excludes []string) (*ScanPreviewResult, error) {
	if strings.TrimSpace(repoDir) == "" {
		return nil, &taggedError{msg: "repo_dir is required", tag: errInvalidArgs}
	}
	repoCfg, err := loadRepoPatkpConfig(repoDir)
	if err != nil {
		return nil, &taggedError{msg: err.Error(), tag: errInvalidArgs}
	}
	pats := append([]string{}, repoCfg.PrivatePatterns...)
	for _, p := range privatePatterns {
		clean, ok := normalizePrivatePattern(p)
		if !ok {
			return nil, &taggedError{msg: "invalid private pattern", tag: errInvalidArgs}
		}
		pats = append(pats, clean)
	}
	var normManifests []string
	for _, m := range manifests {
		clean, merr := normalizeManifestRelPath(m)
		if merr != nil {
			return nil, &taggedError{msg: merr.Error(), tag: errInvalidArgs}
		}
		normManifests = append(normManifests, clean)
	}
	var normExcludes []string
	for _, ex := range excludes {
		clean, xerr := normalizeExcludeGlob(ex)
		if xerr != nil {
			return nil, &taggedError{msg: xerr.Error(), tag: errInvalidArgs}
		}
		normExcludes = append(normExcludes, clean)
	}
	proj, err := projectRepoDirWithOptions(ctx, repoDir, pats, true, false, repoProjectOptions{
		MaxDepth:  maxDepth,
		Manifests: normManifests,
		Excludes:  normExcludes,
	})
	if err != nil {
		return nil, err
	}
	byEco := make(map[string]int)
	for _, r := range proj.Rows {
		byEco[r.Ecosystem]++
	}
	held := heldPackagesForPolicy(proj)
	return &ScanPreviewResult{
		Offline:         true,
		RepoDir:         repoDir,
		PublicCount:     len(proj.Rows),
		HeldLocalCount:  len(held),
		OmittedCount:    proj.Omitted,
		ByEcosystem:     byEco,
		InventoryDigest: computeInventoryDigest(proj.Rows),
	}, nil
}

// MCPPushParams configures a fail-closed push invoked from the local stdio MCP server.
// Held/private packages are ALWAYS kept local (--keep-local-held forced true).
type MCPPushParams struct {
	Name          string
	Repo          string
	Image         string
	Platform      string
	SBOM          string
	Binary        string
	Private       []string
	EnvName       string
	Exposure      string
	Wait          bool
	VerifyAction  string
	Timeout       time.Duration
	FailOn        []string
	AllowPartial  bool
	IngestOrigin  string
	APIOrigin     string
	AlertOrigin   string
	CAFile        string
}

// PushForMCP executes patkp push with --keep-local-held ALWAYS enforced fail-closed
// (and --ci counts-only output) so private/local packages can never be uploaded.
func PushForMCP(ctx context.Context, env Env, p MCPPushParams) (Receipt, int) {
	args := []string{
		"--name", p.Name,
		"--keep-local-held",
		"--ci",
		"--output", "json",
	}
	if strings.TrimSpace(p.Repo) != "" {
		args = append(args, "--repo", p.Repo)
	}
	if strings.TrimSpace(p.Image) != "" {
		args = append(args, "--image", p.Image)
	}
	if strings.TrimSpace(p.Platform) != "" {
		args = append(args, "--platform", p.Platform)
	}
	if strings.TrimSpace(p.SBOM) != "" {
		args = append(args, "--sbom", p.SBOM)
	}
	if strings.TrimSpace(p.Binary) != "" {
		args = append(args, "--binary", p.Binary)
	}
	for _, pat := range p.Private {
		if strings.TrimSpace(pat) != "" {
			args = append(args, "--private", pat)
		}
	}
	if strings.TrimSpace(p.EnvName) != "" {
		args = append(args, "--env", p.EnvName)
	}
	if strings.TrimSpace(p.Exposure) != "" {
		args = append(args, "--exposure", p.Exposure)
	}
	if p.Wait {
		args = append(args, "--wait")
	}
	if strings.TrimSpace(p.VerifyAction) != "" {
		args = append(args, "--verify-action", p.VerifyAction)
	}
	if p.Timeout > 0 {
		args = append(args, "--timeout", p.Timeout.String())
	}
	for _, fo := range p.FailOn {
		if strings.TrimSpace(fo) != "" {
			args = append(args, "--fail-on", fo)
		}
	}
	if p.AllowPartial {
		args = append(args, "--allow-partial")
	}
	if strings.TrimSpace(p.IngestOrigin) != "" {
		args = append(args, "--url", p.IngestOrigin)
	}
	if strings.TrimSpace(p.APIOrigin) != "" {
		args = append(args, "--api-url", p.APIOrigin)
	}
	if strings.TrimSpace(p.AlertOrigin) != "" {
		args = append(args, "--alert-url", p.AlertOrigin)
	}
	if strings.TrimSpace(p.CAFile) != "" {
		args = append(args, "--ca", p.CAFile)
	}

	var outBuf, errBuf strings.Builder
	code := PushMain(ctx, args, &outBuf, &errBuf, env)
	var rec Receipt
	if json.Unmarshal([]byte(outBuf.String()), &rec) != nil {
		rec = Receipt{
			Schema:       ReceiptSchemaVersion,
			Command:      "push",
			Status:       "error",
			ExitCode:     code,
			ErrorCode:    "error",
			ErrorMessage: strings.TrimSpace(errBuf.String()),
		}
	}
	return rec, code
}
