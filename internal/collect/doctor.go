package collect

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/PatchKeep/collectors/internal/agentwire"
	eco "github.com/PatchKeep/collectors/internal/ecosystem"
	"github.com/PatchKeep/collectors/internal/k8s"
	"github.com/PatchKeep/collectors/internal/reportwire"
)

const (
	patkpConfigSchemaURL     = "https://patkp.com/schemas/patkp-config.schema.json"
	doctorSchemaVersion      = "patkp.doctor/v1"
	privacyCheckSchemaVer    = "patkp.privacy_check/v1"
	privacyInitSchemaVer     = "patkp.privacy_init/v1"
	privacyExplainSchemaVer  = "patkp.privacy_explain/v1"
	authTestSchemaVersion    = "patkp.auth_test/v1"
)

// AuthTestReport is the machine-readable output of `patkp auth test` and
// `patkp doctor --check-auth`. It never includes raw API keys or tokens.
type AuthTestReport struct {
	Schema         string   `json:"schema,omitempty"`
	Status         string   `json:"status"`
	OK             bool     `json:"ok"`
	KeyPrefix      string   `json:"key_prefix,omitempty"`
	ScopeKind      string   `json:"scope_kind,omitempty"`
	TargetSourceID string   `json:"target_source_id,omitempty"`
	Grants         []string `json:"grants,omitempty"`
	ExpiresAt      string   `json:"expires_at,omitempty"`
	HTTPStatus     int      `json:"http_status,omitempty"`
	Retryable      bool     `json:"retryable"`
	ExitCode       int      `json:"exit_code"`
	ErrorCode      string   `json:"error_code,omitempty"`
	ErrorMessage   string   `json:"error_message,omitempty"`
}

// DoctorReport is the machine-readable output of `patkp doctor`.
type DoctorReport struct {
	Schema     string             `json:"schema"`
	OK         bool               `json:"ok"`
	ExitCode   int                `json:"exit_code"`
	CLIVersion string             `json:"cli_version"`
	OS         string             `json:"os"`
	Arch       string             `json:"arch"`
	Offline    bool               `json:"offline"`
	Repo       *DoctorRepoSection `json:"repo,omitempty"`
	K8s        *DoctorK8sSection  `json:"k8s,omitempty"`
	Auth       *AuthTestReport    `json:"auth,omitempty"`
}

type DoctorManifest struct {
	RelDir   string `json:"rel_dir"`
	Manifest string `json:"manifest"`
	Stack    string `json:"stack"`
}

type DoctorConfigStatus struct {
	Status               string   `json:"status"` // "valid", "absent", "invalid"
	PrivatePatternsCount int      `json:"private_patterns_count,omitempty"`
	Env                  string   `json:"env,omitempty"`
	Exposure             string   `json:"exposure,omitempty"`
	Error                string   `json:"error,omitempty"`
}

type DoctorPrivacySummary struct {
	PublicCount          int      `json:"public_count"`
	HeldCount            int      `json:"held_count"`
	OmittedCount         int      `json:"omitted_count"`
	GoPrivateMissing     []string `json:"goprivate_missing,omitempty"`
	PotentialOrgPrefixes []string `json:"potential_org_prefixes,omitempty"`
}

type DoctorRepoSection struct {
	Strategy       string                `json:"strategy"`
	GitReason      string                `json:"git_reason,omitempty"`
	ManifestsFound int                   `json:"manifests_found"`
	Manifests      []DoctorManifest      `json:"manifests,omitempty"`
	Incomplete     bool                  `json:"incomplete"`
	Warnings       []string              `json:"warnings,omitempty"`
	Config         DoctorConfigStatus    `json:"config"`
	Privacy        *DoctorPrivacySummary `json:"privacy,omitempty"`
}

type DoctorK8sSection struct {
	KubectlFound       bool     `json:"kubectl_found"`
	CurrentContext     string   `json:"current_context,omitempty"`
	ContextsCount      int      `json:"contexts_count"`
	ClusterReachable   bool     `json:"cluster_reachable"`
	ClusterUIDReadable bool     `json:"cluster_uid_readable"`
	ReadOnlyOnly       bool     `json:"read_only_no_secrets"`
	Warnings           []string `json:"warnings,omitempty"`
	Error              string   `json:"error,omitempty"`
}

// PrivacyCheckReport is the output of `patkp privacy check`.
type PrivacyCheckReport struct {
	Schema               string                 `json:"schema"`
	OK                   bool                   `json:"ok"`
	ExitCode             int                    `json:"exit_code"`
	PublicCount          int                    `json:"public_count"`
	PublicByEcosystem    map[string]int         `json:"public_by_ecosystem,omitempty"`
	HeldCount            int                    `json:"held_count"`
	OmittedCount         int                    `json:"omitted_count"`
	Held                 []PrivacyHeldItem      `json:"held,omitempty"`
	ConfiguredPatterns   []string               `json:"configured_patterns,omitempty"`
	GoPrivateMissing     []string               `json:"goprivate_missing,omitempty"`
	PotentialOrgPrefixes []OrgPrefixSuggestion  `json:"potential_org_prefixes,omitempty"`
	Warnings             []string               `json:"warnings,omitempty"`
	ErrorCode            string                 `json:"error_code,omitempty"`
	ErrorMessage         string                 `json:"error_message,omitempty"`
}

type PrivacyHeldItem struct {
	Identity  string `json:"identity"`
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Reason    string `json:"reason"`
}

type OrgPrefixSuggestion struct {
	Prefix  string `json:"prefix"`
	Source  string `json:"source"`
	Covered bool   `json:"covered"`
}

// PrivacyInitReport is the output of `patkp privacy init`.
type PrivacyInitReport struct {
	Schema          string   `json:"schema"`
	OK              bool     `json:"ok"`
	ExitCode        int      `json:"exit_code"`
	Path            string   `json:"path,omitempty"`
	Overwritten     bool     `json:"overwritten,omitempty"`
	PrivatePatterns []string `json:"private_patterns"`
	Env             string   `json:"env,omitempty"`
	Exposure        string   `json:"exposure,omitempty"`
	ErrorCode       string   `json:"error_code,omitempty"`
	ErrorMessage    string   `json:"error_message,omitempty"`
}

// PrivacyExplainReport is the output of `patkp privacy explain`.
type PrivacyExplainReport struct {
	Schema         string `json:"schema"`
	Input          string `json:"input"`
	Ecosystem      string `json:"ecosystem"`
	Name           string `json:"name"`
	Version        string `json:"version,omitempty"`
	Classification string `json:"classification"` // "held_local" | "public_send"
	RuleSource     string `json:"rule_source"`    // "cli_flag" | "patkp_json" | "go_env" | "same_org" | "local_workspace" | "builtin" | "builtin_public"
	MatchedRule    string `json:"matched_rule"`
	Reason         string `json:"reason"`
	ExitCode       int    `json:"exit_code"`
}

// AuthMain implements `patkp auth test ...`.
func AuthMain(ctx context.Context, args []string, out, errOut io.Writer, env Env) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		writeAuthHelp(out)
		return ExitSuccess
	}
	if args[0] != "test" {
		if strings.Contains(args[0], "api-key") {
			fmt.Fprintln(errOut, "auth: API keys are never accepted as CLI flags; set PATKP_API_KEY in the environment and run 'patkp auth test'")
		} else {
			fmt.Fprintln(errOut, "auth: unknown subcommand (expected 'patkp auth test')")
		}
		return ExitInvalidArgs
	}
	return runAuthTest(ctx, args[1:], out, errOut, env)
}

func writeAuthHelp(w io.Writer) {
	fmt.Fprint(w, `patkp auth test - verify PATKP_API_KEY against PatchKeep without uploading an inventory

Usage:
  patkp auth test [--require-grant GRANT]... [--api-url ORIGIN] [--url ORIGIN] [--ca FILE] [--json]

Environment:
  PATKP_API_KEY         Project or source API key (pk_api_...); fallback: PATCHKEEP_API_KEY
  PATKP_API_URL         Agent API HTTPS origin (default https://api.patkp.com)
  PATKP_INGEST_URL      Inbound HTTPS origin fallback (default https://inbound.patkp.com)

Flags:
  --require-grant GRANT Require specific grant(s), repeatable or comma-separated (exits 5 if missing)
  --api-url ORIGIN      Agent API HTTPS origin (default https://api.patkp.com)
  --url ORIGIN          Inbound HTTPS origin fallback (default https://inbound.patkp.com)
  --ca FILE             Optional PEM CA bundle
  --json                Emit machine-readable JSON output
  --output FORMAT       Output format: text or json (default text)
`+exitCodesHelpText)
}

func runAuthTest(ctx context.Context, args []string, out, errOut io.Writer, env Env) int {
	fs := flag.NewFlagSet("auth test", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		apiURL        string
		originURL     string
		caFile        string
		jsonFlag      bool
		outputRaw     string
		requireGrants list
	)
	fs.StringVar(&apiURL, "api-url", "", "")
	fs.StringVar(&originURL, "url", "", "")
	fs.StringVar(&caFile, "ca", "", "")
	fs.BoolVar(&jsonFlag, "json", false, "")
	fs.StringVar(&outputRaw, "output", "text", "")
	fs.Var(&requireGrants, "require-grant", "")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writeAuthHelp(out)
			return ExitSuccess
		}
		if strings.Contains(err.Error(), "api-key") {
			fmt.Fprintln(errOut, "auth test: API keys are never accepted as CLI flags; set PATKP_API_KEY in the environment")
			return ExitInvalidArgs
		}
		fmt.Fprintf(errOut, "auth test: %v\n", usageError(errors.New("invalid flags; run 'patkp auth --help'"), err, args))
		return ExitInvalidArgs
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(errOut, "auth test: unexpected positional arguments; run 'patkp auth --help'")
		return ExitInvalidArgs
	}
	outputFmt, err := resolveJSONOutputFormat(jsonFlag, outputRaw)
	if err != nil {
		fmt.Fprintf(errOut, "auth test: %v\n", err)
		return ExitInvalidArgs
	}
	reqGrants, err := ParseRequiredGrants(requireGrants)
	if err != nil {
		rep := AuthTestReport{
			Schema:       authTestSchemaVersion,
			Status:       "error",
			OK:           false,
			ExitCode:     ExitInvalidArgs,
			ErrorCode:    "invalid_args",
			ErrorMessage: err.Error(),
		}
		return emitAuthTestReport(out, errOut, outputFmt, rep)
	}

	var apiSet, urlSet bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "api-url":
			apiSet = true
		case "url":
			urlSet = true
		}
	})
	_, apiEnvSet := lookupEnv(env, "PATKP_API_URL")

	resolvedAPI, err := resolveOrigin(env, apiURL, apiSet, "--api-url", "PATKP_API_URL", defaultAPIOrigin)
	if err != nil {
		rep := AuthTestReport{
			Schema:       authTestSchemaVersion,
			Status:       "error",
			OK:           false,
			ExitCode:     ExitInvalidArgs,
			ErrorCode:    "invalid_args",
			ErrorMessage: err.Error(),
		}
		return emitAuthTestReport(out, errOut, outputFmt, rep)
	}
	resolvedIngest, err := resolveOrigin(env, originURL, urlSet, "--url", "PATKP_INGEST_URL", defaultIngestOrigin)
	if err != nil {
		rep := AuthTestReport{
			Schema:       authTestSchemaVersion,
			Status:       "error",
			OK:           false,
			ExitCode:     ExitInvalidArgs,
			ErrorCode:    "invalid_args",
			ErrorMessage: err.Error(),
		}
		return emitAuthTestReport(out, errOut, outputFmt, rep)
	}

	var rep AuthTestReport
	if urlSet && !apiSet && !apiEnvSet {
		// Explicit --url without --api-url: query POST /v1/ingest/check directly.
		rep = performAuthCheck(ctx, resolvedIngest, caFile, env)
	} else {
		// Default or explicit --api-url: query GET /v1/key/self first, falling back to
		// POST /v1/ingest/check when api-url is unreachable or unavailable (never on 401/403).
		rep = performKeySelfCheck(ctx, resolvedAPI, caFile, env)
		if !rep.OK && rep.ExitCode != ExitAuthFailure && rep.ExitCode != ExitAuthzFailure && rep.ExitCode != ExitInvalidArgs {
			if !apiSet || urlSet {
				fallback := performAuthCheck(ctx, resolvedIngest, caFile, env)
				if fallback.OK || fallback.ExitCode == ExitAuthFailure || fallback.ExitCode == ExitAuthzFailure {
					rep = fallback
				}
			}
		}
	}

	if rep.OK && len(reqGrants) > 0 {
		have := make(map[string]bool, len(rep.Grants))
		for _, g := range rep.Grants {
			have[g] = true
		}
		var missing []string
		for _, rg := range reqGrants {
			if !have[string(rg)] {
				missing = append(missing, string(rg))
			}
		}
		if len(missing) > 0 {
			rep.OK = false
			rep.Status = "error"
			rep.ExitCode = ExitAuthzFailure
			rep.ErrorCode = "missing_grant"
			rep.ErrorMessage = fmt.Sprintf("API key is missing required grant(s): %s", strings.Join(missing, ", "))
		}
	}

	rep.Schema = authTestSchemaVersion
	return emitAuthTestReport(out, errOut, outputFmt, rep)
}

func performKeySelfCheck(ctx context.Context, apiOrigin, caFile string, env Env) AuthTestReport {
	client, err := NewAPIClient(env, APIClientOptions{APIOrigin: apiOrigin, CAFile: caFile})
	if err != nil {
		return AuthTestReport{
			Status:       "error",
			OK:           false,
			ExitCode:     ExitInvalidArgs,
			ErrorCode:    "invalid_api_key",
			ErrorMessage: err.Error(),
		}
	}
	ks, err := client.KeySelf(ctx)
	if err != nil {
		code, ec, retryable := classifyExitCode(err)
		httpStatus := 0
		var ae *APIError
		if errors.As(err, &ae) {
			httpStatus = ae.HTTPCode
		}
		msg := err.Error()
		if !errors.As(err, &ae) {
			msg = describeIngestError(err, ingestErrTargeted)
		}
		return AuthTestReport{
			Status:       "error",
			OK:           false,
			HTTPStatus:   httpStatus,
			Retryable:    retryable,
			ExitCode:     code,
			ErrorCode:    ec,
			ErrorMessage: msg,
		}
	}
	return keySelfToAuthReport(ks)
}

func keySelfToAuthReport(ks *agentwire.KeySelfResponse) AuthTestReport {
	grants := make([]string, 0, len(ks.Grants))
	for _, g := range ks.Grants {
		s := strings.TrimSpace(string(g))
		if s != "" && len(s) <= 32 && !hasASCIIControlChars(s) {
			grants = append(grants, s)
		}
	}
	targetSID := ""
	if ks.TargetSourceID != nil {
		targetSID = strings.TrimSpace(*ks.TargetSourceID)
	}
	expiresAt := ""
	if ks.ExpiresAt != nil {
		expiresAt = ks.ExpiresAt.UTC().Format(time.RFC3339)
	}
	return AuthTestReport{
		Status:         "ok",
		OK:             true,
		KeyPrefix:      strings.TrimSpace(ks.KeyPrefix),
		ScopeKind:      sanitizeIngestStatusHeader(ks.ScopeKind),
		TargetSourceID: targetSID,
		Grants:         grants,
		ExpiresAt:      expiresAt,
		HTTPStatus:     http.StatusOK,
		ExitCode:       ExitSuccess,
	}
}

func emitAuthTestReport(out, errOut io.Writer, outputFmt string, rep AuthTestReport) int {
	if outputFmt == "json" {
		if data, err := encodeReceiptJSON(rep); err == nil {
			_, _ = out.Write(data)
		}
		return rep.ExitCode
	}
	if rep.OK {
		fmt.Fprintf(out, "Auth check: OK\n")
		if rep.KeyPrefix != "" {
			fmt.Fprintf(out, "  key_prefix: %s\n", rep.KeyPrefix)
		}
		if rep.ScopeKind != "" {
			fmt.Fprintf(out, "  scope_kind: %s\n", rep.ScopeKind)
		}
		if rep.TargetSourceID != "" {
			fmt.Fprintf(out, "  target_source_id: %s\n", rep.TargetSourceID)
		}
		if len(rep.Grants) > 0 {
			fmt.Fprintf(out, "  grants: %s\n", strings.Join(rep.Grants, ", "))
		}
		if rep.ExpiresAt != "" {
			fmt.Fprintf(out, "  expires_at: %s\n", rep.ExpiresAt)
		}
		return ExitSuccess
	}
	fmt.Fprintf(errOut, "auth test: %s\n", rep.ErrorMessage)
	return rep.ExitCode
}

func performAuthCheck(ctx context.Context, origin, caFile string, env Env) AuthTestReport {
	apiKey, err := readIngestAPIKey(env)
	if err != nil {
		return AuthTestReport{
			Status:       "error",
			OK:           false,
			ExitCode:     ExitInvalidArgs,
			ErrorCode:    "invalid_api_key",
			ErrorMessage: err.Error(),
		}
	}
	client, err := newIngestClient(caFile)
	if err != nil {
		return AuthTestReport{
			Status:       "error",
			OK:           false,
			ExitCode:     ExitInvalidArgs,
			ErrorCode:    "invalid_ca",
			ErrorMessage: err.Error(),
		}
	}
	target := strings.TrimSuffix(origin, "/") + "/v1/ingest/check"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, http.NoBody)
	if err != nil {
		return AuthTestReport{
			Status:       "error",
			OK:           false,
			ExitCode:     ExitInvalidArgs,
			ErrorCode:    "invalid_request",
			ErrorMessage: "failed to construct auth check request",
		}
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("User-Agent", "patkp-ingest")
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			code, ec, retryable := classifyExitCode(ctx.Err())
			return AuthTestReport{
				Status:       "error",
				OK:           false,
				Retryable:    retryable,
				ExitCode:     code,
				ErrorCode:    ec,
				ErrorMessage: describeIngestError(ctx.Err(), ingestErrTargeted),
			}
		}
		cerr := classifySendError(err)
		code, ec, retryable := classifyExitCode(cerr)
		return AuthTestReport{
			Status:       "error",
			OK:           false,
			Retryable:    retryable,
			ExitCode:     code,
			ErrorCode:    ec,
			ErrorMessage: describeIngestError(cerr, ingestErrTargeted),
		}
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	resp.Body.Close()

	if resp.StatusCode == http.StatusOK {
		var parsed struct {
			Status         string   `json:"status"`
			KeyPrefix      string   `json:"key_prefix"`
			ScopeKind      string   `json:"scope_kind"`
			TargetSourceID string   `json:"target_source_id"`
			Grants         []string `json:"grants"`
			ExpiresAt      string   `json:"expires_at"`
		}
		if err := json.Unmarshal(body, &parsed); err != nil {
			return AuthTestReport{
				Status:       "error",
				OK:           false,
				HTTPStatus:   resp.StatusCode,
				ExitCode:     ExitError,
				ErrorCode:    "invalid_response",
				ErrorMessage: "PatchKeep returned a malformed auth check response",
			}
		}
		keyPrefix := strings.TrimSpace(parsed.KeyPrefix)
		if hasASCIIControlChars(keyPrefix) || len(keyPrefix) > 32 {
			keyPrefix = ""
		}
		scopeKind := sanitizeIngestStatusHeader(parsed.ScopeKind)
		targetSourceID := strings.TrimSpace(parsed.TargetSourceID)
		if hasASCIIControlChars(targetSourceID) || len(targetSourceID) > 64 {
			targetSourceID = ""
		}
		var grants []string
		for _, g := range parsed.Grants {
			g = strings.TrimSpace(g)
			if g == "" || len(g) > 32 || hasASCIIControlChars(g) {
				continue
			}
			grants = append(grants, g)
			if len(grants) >= 16 {
				break
			}
		}
		expiresAt := strings.TrimSpace(parsed.ExpiresAt)
		if hasASCIIControlChars(expiresAt) || len(expiresAt) > 64 {
			expiresAt = ""
		}
		return AuthTestReport{
			Status:         "ok",
			OK:             true,
			KeyPrefix:      keyPrefix,
			ScopeKind:      scopeKind,
			TargetSourceID: targetSourceID,
			Grants:         grants,
			ExpiresAt:      expiresAt,
			HTTPStatus:     resp.StatusCode,
			ExitCode:       ExitSuccess,
		}
	}

	se := &ingestStatusError{
		httpCode:   resp.StatusCode,
		status:     parseInboundStatus(body),
		retryAfter: parseRetryAfterHeader(resp.Header.Get("Retry-After")),
	}
	code, ec, retryable := classifyExitCode(se)
	return AuthTestReport{
		Status:       "error",
		OK:           false,
		HTTPStatus:   resp.StatusCode,
		Retryable:    retryable,
		ExitCode:     code,
		ErrorCode:    ec,
		ErrorMessage: describeIngestError(se, ingestErrTargeted),
	}
}

// DoctorMain implements `patkp doctor ...`.
func DoctorMain(ctx context.Context, args []string, out, errOut io.Writer, env Env) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		repoDir      string
		maxDepth     int
		excludeFlags list
		checkK8s     bool
		kubeCtx      string
		checkAuth    bool
		originURL    string
		caFile       string
		outputRaw    string
	)
	fs.StringVar(&repoDir, "repo", "", "")
	fs.IntVar(&maxDepth, "max-depth", 0, "")
	fs.Var(&excludeFlags, "exclude", "")
	fs.BoolVar(&checkK8s, "k8s", false, "")
	fs.StringVar(&kubeCtx, "context", "", "")
	fs.BoolVar(&checkAuth, "check-auth", false, "")
	fs.StringVar(&originURL, "url", defaultIngestOrigin, "")
	fs.StringVar(&caFile, "ca", "", "")
	fs.StringVar(&outputRaw, "output", "text", "")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writeDoctorHelp(out)
			return ExitSuccess
		}
		if strings.Contains(err.Error(), "api-key") {
			fmt.Fprintln(errOut, "doctor: API keys are never accepted as CLI flags; set PATKP_API_KEY in the environment")
			return ExitInvalidArgs
		}
		fmt.Fprintf(errOut, "doctor: %v\n", usageError(errors.New("invalid flags; run 'patkp doctor --help'"), err, args))
		return ExitInvalidArgs
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(errOut, "doctor: unexpected positional arguments; run 'patkp doctor --help'")
		return ExitInvalidArgs
	}
	outputFmt, err := validateOutputFormat(outputRaw)
	if err != nil {
		fmt.Fprintf(errOut, "doctor: %v\n", err)
		return ExitInvalidArgs
	}
	maxDepthSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "max-depth" {
			maxDepthSet = true
		}
	})
	if maxDepthSet && maxDepth <= 0 {
		fmt.Fprintln(errOut, "doctor: --max-depth must be a positive integer")
		return ExitInvalidArgs
	}
	var normExcludes []string
	for _, ex := range excludeFlags {
		clean, xerr := normalizeExcludeGlob(ex)
		if xerr != nil {
			fmt.Fprintf(errOut, "doctor: %v\n", xerr)
			return ExitInvalidArgs
		}
		normExcludes = append(normExcludes, clean)
	}
	var origin string
	if checkAuth {
		origin, err = validateIngestOrigin(originURL)
		if err != nil {
			fmt.Fprintf(errOut, "doctor: %v\n", err)
			return ExitInvalidArgs
		}
	}

	rep := DoctorReport{
		Schema:     doctorSchemaVersion,
		OK:         true,
		ExitCode:   ExitSuccess,
		CLIVersion: resolvedCLIVersion(),
		OS:         runtime.GOOS,
		Arch:       runtime.GOARCH,
		Offline:    !checkAuth,
	}

	if strings.TrimSpace(repoDir) != "" {
		repoSec, repoCode := runDoctorRepoCheck(ctx, repoDir, maxDepth, normExcludes)
		rep.Repo = repoSec
		if repoCode != ExitSuccess {
			rep.OK = false
			rep.ExitCode = repoCode
		}
	}

	if checkK8s {
		k8sSec, k8sCode := runDoctorK8sCheck(ctx, kubeCtx)
		rep.K8s = k8sSec
		if k8sCode != ExitSuccess && rep.ExitCode == ExitSuccess {
			rep.OK = false
			rep.ExitCode = k8sCode
		}
	}

	if checkAuth {
		authRep := performAuthCheck(ctx, origin, caFile, env)
		rep.Auth = &authRep
		if !authRep.OK {
			rep.OK = false
			if rep.ExitCode == ExitSuccess {
				rep.ExitCode = authRep.ExitCode
			}
		}
	}

	if outputFmt == "json" {
		if data, err := encodeReceiptJSON(rep); err == nil {
			_, _ = out.Write(data)
		}
		return rep.ExitCode
	}
	renderDoctorText(out, rep)
	return rep.ExitCode
}

func writeDoctorHelp(w io.Writer) {
	fmt.Fprint(w, `patkp doctor - zero-upload local diagnostics for repositories, Kubernetes, and API keys

Usage:
  patkp doctor [--repo DIR] [--k8s] [--check-auth] [--output text|json]

Offline by default: nothing is uploaded and no network request is made unless
--check-auth is explicitly passed.

Flags:
  --repo DIR            Inspect repository discovery, .patkp.json, and privacy classification
  --max-depth N         Maximum directory depth for non-Git --repo walk (default 16)
  --exclude GLOB        Path glob relative to --repo to skip during discovery (repeatable)
  --k8s                 Check kubectl presence, context, and read-only cluster access (zero Secret reads)
  --context NAME        Kubeconfig context name for --k8s
  --check-auth          Verify PATKP_API_KEY against POST /v1/ingest/check (network call)
  --url ORIGIN          Inbound HTTPS origin for --check-auth (default https://inbound.patkp.com)
  --ca FILE             Optional PEM CA bundle for --check-auth
  --output FORMAT       Output format: text or json (default text)
`+exitCodesHelpText)
}

func runDoctorRepoCheck(ctx context.Context, repoDir string, maxDepth int, excludes []string) (*DoctorRepoSection, int) {
	sec := &DoctorRepoSection{}
	info, err := os.Stat(repoDir)
	if err != nil || !info.IsDir() {
		sec.Config = DoctorConfigStatus{Status: "absent"}
		sec.Warnings = append(sec.Warnings, "--repo path is unreadable or not a directory")
		return sec, ExitInvalidArgs
	}
	absRoot, err := resolveRepoRoot(repoDir)
	if err != nil {
		sec.Config = DoctorConfigStatus{Status: "absent"}
		sec.Warnings = append(sec.Warnings, "--repo path is unreadable")
		return sec, ExitInvalidArgs
	}

	// 1. Validate .patkp.json if present.
	cfgPath := filepath.Join(absRoot, ".patkp.json")
	var repoCfg repoPatkpConfig
	configErrCode := ExitSuccess
	if _, lerr := os.Lstat(cfgPath); os.IsNotExist(lerr) {
		sec.Config = DoctorConfigStatus{Status: "absent"}
	} else {
		loaded, cerr := loadRepoPatkpConfig(absRoot)
		if cerr != nil {
			sec.Config = DoctorConfigStatus{
				Status: "invalid",
				Error:  cerr.Error(),
			}
			configErrCode = ExitInvalidArgs
		} else {
			repoCfg = loaded
			sec.Config = DoctorConfigStatus{
				Status:               "valid",
				PrivatePatternsCount: len(loaded.PrivatePatterns),
				Env:                  loaded.Env,
				Exposure:             loaded.Exposure,
			}
		}
	}

	// 2. Discover manifests.
	disc, ok := discoverManifestsWithOptions(ctx, absRoot, discoverOptions{
		MaxDepth: maxDepth,
		Excludes: excludes,
	})
	if !ok {
		sec.Strategy = "filesystem"
		sec.Incomplete = true
		sec.Warnings = append(sec.Warnings, "repository discovery cancelled")
		return sec, ExitError
	}
	if disc.UsedGit {
		sec.Strategy = "git"
	} else {
		sec.Strategy = "filesystem"
		sec.GitReason = disc.GitReason
	}
	sec.ManifestsFound = len(disc.Scannable)
	for _, t := range disc.Scannable {
		sec.Manifests = append(sec.Manifests, DoctorManifest{
			RelDir:   t.RelDir,
			Manifest: t.Manifest,
			Stack:    t.Stack,
		})
	}
	if disc.DepthLimitHit {
		sec.Incomplete = true
		sec.Warnings = append(sec.Warnings, fmt.Sprintf("depth limit (%d) reached at ./%s", disc.MaxDepth, disc.OffendingPath))
	}
	if disc.EntryLimitHit {
		sec.Incomplete = true
		sec.Warnings = append(sec.Warnings, fmt.Sprintf("entry limit (%d) reached", disc.EntryLimit))
	}
	if disc.UnreadableDir {
		sec.Incomplete = true
		sec.Warnings = append(sec.Warnings, fmt.Sprintf("unreadable directory encountered at ./%s", disc.OffendingPath))
	} else if disc.WalkErrors > 0 {
		sec.Incomplete = true
		sec.Warnings = append(sec.Warnings, fmt.Sprintf("%d walk error(s) encountered", disc.WalkErrors))
	}
	for _, o := range disc.Other {
		if o.Note != "" {
			sec.Warnings = append(sec.Warnings, fmt.Sprintf("%s (%s): %s", o.Manifest, o.RelDir, o.Note))
		}
	}

	// 3. Offline privacy summary when config is not broken and manifests exist.
	if configErrCode == ExitSuccess && len(disc.Scannable) > 0 && !sec.Incomplete {
		pcheck, perr := inspectRepoPrivacyOffline(ctx, absRoot, disc, repoCfg.PrivatePatterns)
		if perr != nil {
			sec.Warnings = append(sec.Warnings, perr.Error())
		} else {
			var prefixes []string
			for _, s := range pcheck.PotentialOrgPrefixes {
				if !s.Covered {
					prefixes = append(prefixes, s.Prefix)
				}
			}
			sec.Privacy = &DoctorPrivacySummary{
				PublicCount:          pcheck.PublicCount,
				HeldCount:            pcheck.HeldCount,
				OmittedCount:         pcheck.OmittedCount,
				GoPrivateMissing:     pcheck.GoPrivateMissing,
				PotentialOrgPrefixes: prefixes,
			}
			if len(pcheck.GoPrivateMissing) > 0 {
				sec.Warnings = append(sec.Warnings, fmt.Sprintf("GOPRIVATE pattern(s) missing from .patkp.json: %s", strings.Join(pcheck.GoPrivateMissing, ", ")))
			}
		}
	}

	switch {
	case configErrCode != ExitSuccess:
		return sec, configErrCode
	case sec.Incomplete:
		return sec, ExitIncompleteDiscovery
	case sec.Privacy != nil && len(sec.Privacy.GoPrivateMissing) > 0:
		return sec, ExitPrivacyViolation
	default:
		return sec, ExitSuccess
	}
}

func runDoctorK8sCheck(ctx context.Context, kubeCtx string) (*DoctorK8sSection, int) {
	sec := &DoctorK8sSection{ReadOnlyOnly: true}
	bin := k8sOpts.KubectlBin
	if bin == "" {
		bin = "kubectl"
	}
	if _, err := exec.LookPath(bin); err != nil {
		sec.KubectlFound = false
		sec.Error = "kubectl not found on PATH"
		return sec, ExitError
	}
	sec.KubectlFound = true

	contexts, current, err := k8s.ListContexts(ctx, k8sOpts)
	if err != nil {
		sec.Error = "could not list kubeconfig contexts"
		return sec, ExitError
	}
	sec.ContextsCount = len(contexts)
	sec.CurrentContext = current
	effectiveCtx := strings.TrimSpace(kubeCtx)
	if effectiveCtx == "" {
		effectiveCtx = current
	}
	if effectiveCtx == "" && len(contexts) == 0 {
		sec.Error = "no kubeconfig context configured"
		return sec, ExitError
	}

	// Read-only cluster check (kube-system namespace UID only; zero Secret reads).
	if _, uerr := k8s.ClusterUID(ctx, kubeCtx, k8sOpts); uerr == nil {
		sec.ClusterReachable = true
		sec.ClusterUIDReadable = true
		return sec, ExitSuccess
	}
	// Fallback read-only namespace listing if kube-system UID is RBAC-restricted.
	if _, nerr := k8s.ListNamespaces(ctx, kubeCtx, k8sOpts); nerr == nil {
		sec.ClusterReachable = true
		sec.ClusterUIDReadable = false
		sec.Warnings = append(sec.Warnings, "kube-system namespace UID is not readable by current RBAC; pass --cluster-id <id> to 'patkp k8s sync'")
		return sec, ExitSuccess
	}
	sec.ClusterReachable = false
	sec.Error = "cluster unreachable or read-only namespace access denied"
	return sec, ExitError
}

func renderDoctorText(out io.Writer, rep DoctorReport) {
	fmt.Fprintf(out, "patkp doctor\n")
	fmt.Fprintf(out, "  cli:     %s (%s/%s)\n", rep.CLIVersion, rep.OS, rep.Arch)
	if rep.Offline {
		fmt.Fprintf(out, "  network: offline (zero network calls)\n")
	}
	if rep.Repo != nil {
		fmt.Fprintf(out, "\nRepository:\n")
		if rep.Repo.GitReason != "" {
			fmt.Fprintf(out, "  discovery: %s (git: %s)\n", rep.Repo.Strategy, rep.Repo.GitReason)
		} else {
			fmt.Fprintf(out, "  discovery: %s\n", rep.Repo.Strategy)
		}
		fmt.Fprintf(out, "  manifests: %d scannable\n", rep.Repo.ManifestsFound)
		for _, m := range rep.Repo.Manifests {
			fmt.Fprintf(out, "    - %s/%s (%s)\n", m.RelDir, m.Manifest, m.Stack)
		}
		switch rep.Repo.Config.Status {
		case "valid":
			fmt.Fprintf(out, "  .patkp.json: valid (%d private pattern(s))\n", rep.Repo.Config.PrivatePatternsCount)
		case "absent":
			fmt.Fprintf(out, "  .patkp.json: not present (run 'patkp privacy init --repo .' to generate)\n")
		case "invalid":
			fmt.Fprintf(out, "  .patkp.json: INVALID - %s\n", rep.Repo.Config.Error)
		}
		if rep.Repo.Privacy != nil {
			fmt.Fprintf(out, "  privacy:   %d public, %d held locally, %d omitted\n",
				rep.Repo.Privacy.PublicCount, rep.Repo.Privacy.HeldCount, rep.Repo.Privacy.OmittedCount)
			if len(rep.Repo.Privacy.PotentialOrgPrefixes) > 0 {
				fmt.Fprintf(out, "  potential org prefixes to review: %s\n", strings.Join(rep.Repo.Privacy.PotentialOrgPrefixes, ", "))
			}
		}
		for _, w := range rep.Repo.Warnings {
			fmt.Fprintf(out, "  warning:   %s\n", w)
		}
	}
	if rep.K8s != nil {
		fmt.Fprintf(out, "\nKubernetes (read-only, zero Secret reads):\n")
		fmt.Fprintf(out, "  kubectl:   %v\n", rep.K8s.KubectlFound)
		if rep.K8s.CurrentContext != "" {
			fmt.Fprintf(out, "  context:   %s (%d configured)\n", rep.K8s.CurrentContext, rep.K8s.ContextsCount)
		}
		fmt.Fprintf(out, "  cluster:   reachable=%v kube-system-uid=%v\n", rep.K8s.ClusterReachable, rep.K8s.ClusterUIDReadable)
		for _, w := range rep.K8s.Warnings {
			fmt.Fprintf(out, "  warning:   %s\n", w)
		}
		if rep.K8s.Error != "" {
			fmt.Fprintf(out, "  error:     %s\n", rep.K8s.Error)
		}
	}
	if rep.Auth != nil {
		fmt.Fprintf(out, "\nAuth (--check-auth):\n")
		if rep.Auth.OK {
			fmt.Fprintf(out, "  status:     ok (write-only ingest key)\n")
			if rep.Auth.ScopeKind != "" {
				fmt.Fprintf(out, "  scope_kind: %s\n", rep.Auth.ScopeKind)
			}
			if rep.Auth.ExpiresAt != "" {
				fmt.Fprintf(out, "  expires_at: %s\n", rep.Auth.ExpiresAt)
			}
		} else {
			fmt.Fprintf(out, "  status:     failed (%s)\n", rep.Auth.ErrorMessage)
		}
	}
}

// PrivacyMain implements `patkp privacy check|init|explain ...`.
func PrivacyMain(ctx context.Context, args []string, out, errOut io.Writer, env Env) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		writePrivacyHelp(out)
		return ExitSuccess
	}
	switch args[0] {
	case "check":
		return runPrivacyCheck(ctx, args[1:], out, errOut)
	case "init":
		return runPrivacyInit(ctx, args[1:], out, errOut)
	case "explain":
		return runPrivacyExplain(ctx, args[1:], out, errOut)
	default:
		fmt.Fprintln(errOut, "privacy: unknown subcommand (expected 'check', 'init', or 'explain'; run 'patkp privacy --help')")
		return ExitInvalidArgs
	}
}

func writePrivacyHelp(w io.Writer) {
	fmt.Fprint(w, `patkp privacy - offline privacy classification, .patkp.json scaffolding, and package rule explanations

Usage:
  patkp privacy check --repo DIR [--private PATTERN]... [--output text|json]
  patkp privacy init --repo DIR [--force] [--env VALUE] [--exposure VALUE] [--output text|json]
  patkp privacy explain <package> [--repo DIR] [--ecosystem ECO] [--private PATTERN]... [--output text|json]

All privacy subcommands run 100% offline and never upload inventory data.
`+exitCodesHelpText)
}

func runPrivacyCheck(ctx context.Context, args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("privacy check", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		repoDir      string
		maxDepth     int
		excludeFlags list
		privateFlags list
		outputRaw    string
	)
	fs.StringVar(&repoDir, "repo", "", "")
	fs.IntVar(&maxDepth, "max-depth", 0, "")
	fs.Var(&excludeFlags, "exclude", "")
	fs.Var(&privateFlags, "private", "")
	fs.StringVar(&outputRaw, "output", "text", "")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writePrivacyHelp(out)
			return ExitSuccess
		}
		fmt.Fprintf(errOut, "privacy check: %v\n", usageError(errors.New("invalid flags; run 'patkp privacy --help'"), err, args))
		return ExitInvalidArgs
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(errOut, "privacy check: unexpected positional arguments; run 'patkp privacy --help'")
		return ExitInvalidArgs
	}
	outputFmt, err := validateOutputFormat(outputRaw)
	if err != nil {
		fmt.Fprintf(errOut, "privacy check: %v\n", err)
		return ExitInvalidArgs
	}
	if strings.TrimSpace(repoDir) == "" {
		fmt.Fprintln(errOut, "privacy check: --repo DIR is required")
		return ExitInvalidArgs
	}
	maxDepthSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "max-depth" {
			maxDepthSet = true
		}
	})
	if maxDepthSet && maxDepth <= 0 {
		fmt.Fprintln(errOut, "privacy check: --max-depth must be a positive integer")
		return ExitInvalidArgs
	}
	var normExcludes []string
	for _, ex := range excludeFlags {
		clean, xerr := normalizeExcludeGlob(ex)
		if xerr != nil {
			fmt.Fprintf(errOut, "privacy check: %v\n", xerr)
			return ExitInvalidArgs
		}
		normExcludes = append(normExcludes, clean)
	}
	absRoot, err := resolveRepoRoot(repoDir)
	if err != nil {
		fmt.Fprintln(errOut, "privacy check: --repo path is unreadable or not a directory")
		return ExitInvalidArgs
	}
	info, err := os.Stat(absRoot)
	if err != nil || !info.IsDir() {
		fmt.Fprintln(errOut, "privacy check: --repo path is unreadable or not a directory")
		return ExitInvalidArgs
	}
	repoCfg, err := loadRepoPatkpConfig(absRoot)
	if err != nil {
		fmt.Fprintf(errOut, "privacy check: %v\n", err)
		return ExitInvalidArgs
	}
	var privatePatterns []string
	privatePatterns = append(privatePatterns, repoCfg.PrivatePatterns...)
	for _, p := range privateFlags {
		clean, ok := normalizePrivatePattern(p)
		if !ok {
			fmt.Fprintln(errOut, "privacy check: invalid --private pattern")
			return ExitInvalidArgs
		}
		privatePatterns = append(privatePatterns, clean)
	}

	disc, ok := discoverManifestsWithOptions(ctx, absRoot, discoverOptions{
		MaxDepth: maxDepth,
		Excludes: normExcludes,
	})
	if !ok {
		fmt.Fprintln(errOut, "privacy check: repository discovery cancelled")
		return ExitError
	}
	if disc.Truncated || disc.WalkErrors > 0 {
		err := formatIncompleteDiscoveryError(disc, false)
		rep := PrivacyCheckReport{
			Schema:       privacyCheckSchemaVer,
			OK:           false,
			ExitCode:     ExitIncompleteDiscovery,
			ErrorCode:    "incomplete_discovery",
			ErrorMessage: describeIngestError(err, ingestErrTargeted),
		}
		if outputFmt == "json" {
			if data, e := encodeReceiptJSON(rep); e == nil {
				_, _ = out.Write(data)
			}
			return ExitIncompleteDiscovery
		}
		fmt.Fprintf(errOut, "privacy check: %s\n", rep.ErrorMessage)
		return ExitIncompleteDiscovery
	}

	rep, err := inspectRepoPrivacyOffline(ctx, absRoot, disc, privatePatterns)
	if err != nil {
		code, ec, _ := classifyExitCode(err)
		rep = PrivacyCheckReport{
			Schema:       privacyCheckSchemaVer,
			OK:           false,
			ExitCode:     code,
			ErrorCode:    ec,
			ErrorMessage: describeIngestError(err, ingestErrTargeted),
		}
		if outputFmt == "json" {
			if data, e := encodeReceiptJSON(rep); e == nil {
				_, _ = out.Write(data)
			}
			return code
		}
		fmt.Fprintf(errOut, "privacy check: %s\n", rep.ErrorMessage)
		return code
	}
	if outputFmt == "json" {
		if data, e := encodeReceiptJSON(rep); e == nil {
			_, _ = out.Write(data)
		}
		return rep.ExitCode
	}
	renderPrivacyCheckText(out, rep)
	return rep.ExitCode
}

var wellKnownPublicNpmScopes = map[string]bool{
	"@types": true, "@babel": true, "@eslint": true, "@typescript-eslint": true,
	"@angular": true, "@vue": true, "@sveltejs": true, "@testing-library": true,
	"@vitejs": true, "@rollup": true, "@swc": true, "@esbuild": true,
	"@aws-sdk": true, "@aws-crypto": true, "@smithy": true, "@azure": true,
	"@google-cloud": true, "@octokit": true, "@radix-ui": true, "@tanstack": true,
	"@trpc": true, "@prisma": true, "@nestjs": true, "@mui": true,
	"@emotion": true, "@tailwindcss": true, "@storybook": true, "@playwright": true,
	"@jest": true, "@vitest": true, "@sentry": true, "@opentelemetry": true,
	"@grpc": true, "@protobufjs": true, "@node-rs": true, "@napi-rs": true,
	"@isaacs": true, "@npmcli": true, "@pkgjs": true, "@jridgewell": true,
	"@ungap": true, "@floating-ui": true, "@headlessui": true, "@heroicons": true,
	"@remix-run": true, "@next": true, "@vercel": true, "@cloudflare": true,
	"@stripe": true, "@apollo": true, "@graphql-tools": true, "@hapi": true,
	"@fastify": true, "@koa": true, "@reduxjs": true, "@hookform": true,
	"@sinclair": true, "@formatjs": true, "@fontsource": true,
}

func deriveOrgPrefixFromRow(r Row) string {
	switch r.Ecosystem {
	case "npm":
		if strings.HasPrefix(r.Name, "@") {
			if scope, _, ok := strings.Cut(r.Name, "/"); ok && scope != "@" {
				return scope + "/*"
			}
		}
	case "golang", "swift":
		parts := strings.Split(r.Name, "/")
		if len(parts) >= 2 && strings.Contains(parts[0], ".") {
			host := strings.ToLower(parts[0])
			if multiTenantGoHosts[host] {
				if parts[1] != "" {
					return parts[0] + "/" + parts[1] + "/*"
				}
			} else {
				return parts[0] + "/*"
			}
		}
	case "maven":
		if group, _, ok := strings.Cut(r.Name, ":"); ok && group != "" {
			return group + ".*"
		}
	}
	return ""
}

func inspectRepoPrivacyOffline(ctx context.Context, absRoot string, disc discoveredRepo, privatePatterns []string) (PrivacyCheckReport, error) {
	rep := PrivacyCheckReport{
		Schema:             privacyCheckSchemaVer,
		OK:                 true,
		ExitCode:           ExitSuccess,
		PublicByEcosystem:  map[string]int{},
		ConfiguredPatterns: append([]string{}, privatePatterns...),
	}
	var parts []Projection
	hasGo := false
	for _, t := range disc.Scannable {
		if t.Stack == "go-modules" {
			hasGo = true
		}
		var (
			raw     []byte
			fmtHint string
			err     error
		)
		switch {
		case isNativeRepoStack(t.Stack):
			if err := checkPathWithinOrEqualRoot(absRoot, t.Path); err != nil {
				return PrivacyCheckReport{}, &lockfileScanError{
					category: "repository manifest symlink escapes repository root",
					detail:   errors.New("repository manifest symlink escapes repository directory"),
				}
			}
			raw, err = scanNativeRepoTarget(t.Stack, t.Path)
			if err != nil {
				return PrivacyCheckReport{}, err
			}
			if t.Stack == "go-modules" {
				fmtHint = "projection"
			} else {
				fmtHint = "cyclonedx"
			}
		case isNativeLockfileStack(t.Stack):
			if err := checkLockfileTargetWithinRepo(absRoot, t); err != nil {
				return PrivacyCheckReport{}, &lockfileScanError{
					category: "lockfile target unreadable or escapes repository root",
					detail:   err,
				}
			}
			inv, lerr := scanLockfileTarget(t.Stack, t.Path)
			if lerr != nil {
				return PrivacyCheckReport{}, lerr
			}
			raw, err = inv.MarshalProjectionJSON()
			if err != nil {
				return PrivacyCheckReport{}, err
			}
			fmtHint = "projection"
		case t.Stack == "sbom":
			raw, err = readBoundedFileWithin(absRoot, t.Path)
			if err != nil {
				return PrivacyCheckReport{}, &lockfileScanError{
					category: "repository SBOM unreadable or escapes repository root",
					detail:   err,
				}
			}
		default:
			continue
		}
		subjDir := t.Path
		if t.Stack == "sbom" {
			subjDir = filepath.Dir(t.Path)
		}
		localSubj, lerr := detectLocalWorkspaceSubjectsChecked(subjDir)
		if lerr != nil {
			return PrivacyCheckReport{}, lerr
		}
		p, perr := Project(raw, fmtHint, Rules{Private: privatePatterns, LocalSubjects: localSubj})
		if perr != nil {
			return PrivacyCheckReport{}, perr
		}
		parts = append(parts, p)
	}

	merged := mergeIngestProjections(parts...)
	rep.PublicCount = len(merged.Rows)
	rep.OmittedCount = merged.Omitted
	for _, r := range merged.Rows {
		rep.PublicByEcosystem[r.Ecosystem]++
	}
	if len(rep.PublicByEcosystem) == 0 {
		rep.PublicByEcosystem = nil
	}

	heldAll := heldPackagesForPolicy(merged)
	for _, h := range heldAll {
		rep.Held = append(rep.Held, PrivacyHeldItem{
			Identity:  h.Identity(),
			Ecosystem: h.Ecosystem,
			Name:      h.Name,
			Reason:    h.Reason,
		})
	}
	rep.HeldCount = len(rep.Held)

	havePat := map[string]bool{}
	for _, p := range privatePatterns {
		if s := strings.ToLower(strings.TrimSpace(p)); s != "" {
			havePat[s] = true
		}
	}

	// Collect potential org prefixes from Go same-org, GOPRIVATE, held items, and non-well-known scoped npm rows.
	sugMap := map[string]OrgPrefixSuggestion{}
	addSuggestion := func(prefix, source string) {
		p, ok := normalizePrivatePattern(prefix)
		if !ok {
			return
		}
		key := strings.ToLower(p)
		if _, exists := sugMap[key]; !exists {
			sugMap[key] = OrgPrefixSuggestion{
				Prefix:  p,
				Source:  source,
				Covered: havePat[key],
			}
		}
	}

	for _, sp := range merged.SameOrgPatterns {
		addSuggestion(sp, "go_same_org")
	}
	if hasGo || projectionHasGolang(merged) {
		for _, gp := range goPrivateEnvPatterns(ctx, absRoot) {
			if !havePat[strings.ToLower(strings.TrimSpace(gp))] {
				rep.GoPrivateMissing = append(rep.GoPrivateMissing, gp)
			}
			addSuggestion(gp, "goprivate")
		}
	}
	for _, h := range heldAll {
		if pref := deriveOrgPrefixFromRow(h.Row); pref != "" {
			addSuggestion(pref, "held_package")
		}
	}
	for _, r := range merged.Rows {
		if r.Ecosystem == "npm" && strings.HasPrefix(r.Name, "@") {
			if scope, _, ok := strings.Cut(r.Name, "/"); ok && !wellKnownPublicNpmScopes[strings.ToLower(scope)] {
				addSuggestion(scope+"/*", "scoped_npm")
			}
		}
	}

	for _, s := range sugMap {
		rep.PotentialOrgPrefixes = append(rep.PotentialOrgPrefixes, s)
	}
	sort.Slice(rep.PotentialOrgPrefixes, func(i, j int) bool {
		return strings.ToLower(rep.PotentialOrgPrefixes[i].Prefix) < strings.ToLower(rep.PotentialOrgPrefixes[j].Prefix)
	})
	if len(disc.Scannable) == 0 {
		rep.Warnings = append(rep.Warnings, "no supported lockfiles, manifests, or SBOMs found in --repo")
	}
	return rep, nil
}

func renderPrivacyCheckText(out io.Writer, rep PrivacyCheckReport) {
	fmt.Fprintf(out, "Privacy check (offline, zero upload)\n")
	fmt.Fprintf(out, "  public components: %d\n", rep.PublicCount)
	if len(rep.PublicByEcosystem) > 0 {
		var keys []string
		for k := range rep.PublicByEcosystem {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var parts []string
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf("%s=%d", k, rep.PublicByEcosystem[k]))
		}
		fmt.Fprintf(out, "    by ecosystem:    %s\n", strings.Join(parts, ", "))
	}
	fmt.Fprintf(out, "  held locally:      %d (total omitted: %d)\n", rep.HeldCount, rep.OmittedCount)
	for _, h := range rep.Held {
		fmt.Fprintf(out, "    - %s (%s)\n", h.Identity, h.Reason)
	}
	if len(rep.GoPrivateMissing) > 0 {
		fmt.Fprintf(out, "  missing GOPRIVATE patterns: %s\n", strings.Join(rep.GoPrivateMissing, ", "))
	}
	if len(rep.PotentialOrgPrefixes) > 0 {
		fmt.Fprintf(out, "  potential org prefixes:\n")
		for _, s := range rep.PotentialOrgPrefixes {
			state := "unconfigured"
			if s.Covered {
				state = "configured"
			}
			fmt.Fprintf(out, "    - %s (%s, %s)\n", s.Prefix, s.Source, state)
		}
	}
	for _, w := range rep.Warnings {
		fmt.Fprintf(out, "  warning: %s\n", w)
	}
}

type patkpInitFile struct {
	Schema          string   `json:"$schema"`
	PrivatePatterns []string `json:"private_patterns"`
	Env             string   `json:"env,omitempty"`
	Exposure        string   `json:"exposure,omitempty"`
}

func runPrivacyInit(ctx context.Context, args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("privacy init", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		repoDir   string
		force     bool
		envName   string
		exposure  string
		outputRaw string
	)
	fs.StringVar(&repoDir, "repo", "", "")
	fs.BoolVar(&force, "force", false, "")
	fs.StringVar(&envName, "env", "", "")
	fs.StringVar(&exposure, "exposure", "", "")
	fs.StringVar(&outputRaw, "output", "text", "")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writePrivacyHelp(out)
			return ExitSuccess
		}
		fmt.Fprintf(errOut, "privacy init: %v\n", usageError(errors.New("invalid flags; run 'patkp privacy --help'"), err, args))
		return ExitInvalidArgs
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(errOut, "privacy init: unexpected positional arguments; run 'patkp privacy --help'")
		return ExitInvalidArgs
	}
	outputFmt, err := validateOutputFormat(outputRaw)
	if err != nil {
		fmt.Fprintf(errOut, "privacy init: %v\n", err)
		return ExitInvalidArgs
	}
	if strings.TrimSpace(repoDir) == "" {
		fmt.Fprintln(errOut, "privacy init: --repo DIR is required")
		return ExitInvalidArgs
	}
	if envName != "" && !slices.Contains(reportwire.Envs, envName) {
		fmt.Fprintf(errOut, "privacy init: invalid --env (allowed: %s)\n", strings.Join(reportwire.Envs, ", "))
		return ExitInvalidArgs
	}
	if exposure != "" && !slices.Contains(reportwire.Exposures, exposure) {
		fmt.Fprintf(errOut, "privacy init: invalid --exposure (allowed: %s)\n", strings.Join(reportwire.Exposures, ", "))
		return ExitInvalidArgs
	}
	absRoot, err := resolveRepoRoot(repoDir)
	if err != nil {
		fmt.Fprintln(errOut, "privacy init: --repo path is unreadable or not a directory")
		return ExitInvalidArgs
	}
	info, err := os.Stat(absRoot)
	if err != nil || !info.IsDir() {
		fmt.Fprintln(errOut, "privacy init: --repo path is unreadable or not a directory")
		return ExitInvalidArgs
	}
	cfgPath := filepath.Join(absRoot, ".patkp.json")
	existed := false
	if fi, lerr := os.Lstat(cfgPath); lerr == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			fmt.Fprintln(errOut, "privacy init: refusing to overwrite symlink .patkp.json")
			return ExitInvalidArgs
		}
		if fi.IsDir() {
			fmt.Fprintln(errOut, "privacy init: .patkp.json is a directory")
			return ExitInvalidArgs
		}
		if !force {
			msg := ".patkp.json already exists; pass --force to overwrite"
			if outputFmt == "json" {
				rep := PrivacyInitReport{
					Schema:          privacyInitSchemaVer,
					OK:              false,
					ExitCode:        ExitInvalidArgs,
					Path:            cfgPath,
					PrivatePatterns: []string{},
					ErrorCode:       "file_exists",
					ErrorMessage:    msg,
				}
				if data, e := encodeReceiptJSON(rep); e == nil {
					_, _ = out.Write(data)
				}
				return ExitInvalidArgs
			}
			fmt.Fprintf(errOut, "privacy init: %s\n", msg)
			return ExitInvalidArgs
		}
		existed = true
	}

	// Scan repo offline to derive recommended private_patterns.
	recommended := []string{}
	seen := map[string]bool{}
	addPat := func(p string) {
		clean, ok := normalizePrivatePattern(p)
		if !ok {
			return
		}
		k := strings.ToLower(clean)
		if !seen[k] {
			seen[k] = true
			recommended = append(recommended, clean)
		}
	}
	disc, ok := discoverManifestsWithOptions(ctx, absRoot, discoverOptions{})
	if ok && !disc.Truncated && disc.WalkErrors == 0 && len(disc.Scannable) > 0 {
		if check, cerr := inspectRepoPrivacyOffline(ctx, absRoot, disc, nil); cerr == nil {
			for _, s := range check.PotentialOrgPrefixes {
				// Auto-include confirmed internal sources (go_same_org, goprivate, held_package).
				if s.Source == "go_same_org" || s.Source == "goprivate" || s.Source == "held_package" {
					addPat(s.Prefix)
				}
			}
		}
	}
	// Also include GOPRIVATE if a go.mod exists at root even when discovery had no other manifests.
	if _, serr := os.Stat(filepath.Join(absRoot, "go.mod")); serr == nil {
		for _, gp := range goPrivateEnvPatterns(ctx, absRoot) {
			addPat(gp)
		}
	}
	sort.Strings(recommended)

	doc := patkpInitFile{
		Schema:          patkpConfigSchemaURL,
		PrivatePatterns: recommended,
		Env:             envName,
		Exposure:        exposure,
	}
	data, err := encodeReceiptJSON(doc)
	if err != nil {
		fmt.Fprintf(errOut, "privacy init: failed to encode .patkp.json: %v\n", err)
		return ExitError
	}
	if err := writeAtomicFile(cfgPath, data, 0o644); err != nil {
		fmt.Fprintf(errOut, "privacy init: failed to write .patkp.json: %v\n", err)
		return ExitError
	}
	// Self-verify written file against the real config loader.
	if _, err := loadRepoPatkpConfig(absRoot); err != nil {
		fmt.Fprintf(errOut, "privacy init: generated .patkp.json failed validation: %v\n", err)
		return ExitError
	}

	rep := PrivacyInitReport{
		Schema:          privacyInitSchemaVer,
		OK:              true,
		ExitCode:        ExitSuccess,
		Path:            cfgPath,
		Overwritten:     existed,
		PrivatePatterns: recommended,
		Env:             envName,
		Exposure:        exposure,
	}
	if outputFmt == "json" {
		if outData, e := encodeReceiptJSON(rep); e == nil {
			_, _ = out.Write(outData)
		}
		return ExitSuccess
	}
	fmt.Fprintf(out, "Wrote %s (%d recommended private pattern(s)).\n", cfgPath, len(recommended))
	for _, p := range recommended {
		fmt.Fprintf(out, "  - %s\n", p)
	}
	return ExitSuccess
}

// reorderExplainArgs allows flags both before and after the positional <package>
// argument, matching `patkp privacy explain <package> [--repo DIR] [--private PAT]...`.
func reorderExplainArgs(args []string) ([]string, error) {
	valueFlags := map[string]bool{
		"repo": true, "ecosystem": true, "version": true, "private": true, "output": true,
	}
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			name := strings.TrimLeft(a, "-")
			if eq := strings.IndexByte(name, '='); eq >= 0 {
				flags = append(flags, a)
				continue
			}
			flags = append(flags, a)
			if valueFlags[name] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		pos = append(pos, a)
	}
	return append(flags, pos...), nil
}

func parseExplainTarget(raw, ecoOverride, verOverride string) (ecoName, pkgName, pkgVer, purl string) {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(strings.ToLower(s), "pkg:") {
		if row, ok := parsePurl(s, verOverride); ok {
			ecoName = row.Ecosystem
			pkgName = row.Name
			pkgVer = row.Version
			purl = s
		} else {
			purl = s
			pkgName = s
		}
		if ecoOverride != "" {
			ecoName = strings.ToLower(strings.TrimSpace(ecoOverride))
		}
		if verOverride != "" {
			pkgVer = strings.TrimSpace(verOverride)
		}
		return ecoName, pkgName, pkgVer, purl
	}

	rest := s
	if head, tail, ok := strings.Cut(s, "/"); ok {
		lowHead := strings.ToLower(head)
		if eco.IsAccepted(lowHead) && tail != "" {
			ecoName = lowHead
			rest = tail
		}
	}
	if ecoOverride != "" {
		ecoName = strings.ToLower(strings.TrimSpace(ecoOverride))
	}

	// Extract optional @version suffix (preserving npm @scope/name).
	if strings.HasPrefix(rest, "@") {
		if idx := strings.LastIndex(rest[1:], "@"); idx >= 0 {
			pkgVer = rest[1+idx+1:]
			rest = rest[:1+idx]
		}
	} else if idx := strings.LastIndex(rest, "@"); idx > 0 {
		pkgVer = rest[idx+1:]
		rest = rest[:idx]
	}
	if verOverride != "" {
		pkgVer = strings.TrimSpace(verOverride)
	}

	pkgName = rest
	if ecoName == "" {
		switch {
		case strings.HasPrefix(pkgName, "@") && strings.Contains(pkgName, "/"):
			ecoName = "npm"
		case strings.Contains(pkgName, ":"):
			ecoName = "maven"
		case strings.Contains(pkgName, "/"):
			host, _, _ := strings.Cut(pkgName, "/")
			if strings.Contains(host, ".") {
				ecoName = "golang"
			} else {
				ecoName = "npm"
			}
		default:
			ecoName = "npm"
		}
	}
	return ecoName, pkgName, pkgVer, ""
}

func firstMatchingPattern(patterns []string, normName, rawName string) (string, bool) {
	for _, p := range patterns {
		if matchesAny([]string{p}, normName) || (rawName != "" && rawName != normName && matchesAny([]string{p}, rawName)) {
			return p, true
		}
	}
	return "", false
}

func runPrivacyExplain(ctx context.Context, args []string, out, errOut io.Writer) int {
	reordered, _ := reorderExplainArgs(args)
	fs := flag.NewFlagSet("privacy explain", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		repoDir      string
		ecoFlag      string
		verFlag      string
		privateFlags list
		outputRaw    string
	)
	fs.StringVar(&repoDir, "repo", "", "")
	fs.StringVar(&ecoFlag, "ecosystem", "", "")
	fs.StringVar(&verFlag, "version", "", "")
	fs.Var(&privateFlags, "private", "")
	fs.StringVar(&outputRaw, "output", "text", "")

	if err := fs.Parse(reordered); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writePrivacyHelp(out)
			return ExitSuccess
		}
		fmt.Fprintf(errOut, "privacy explain: %v\n", usageError(errors.New("invalid flags; run 'patkp privacy --help'"), err, args))
		return ExitInvalidArgs
	}
	outputFmt, err := validateOutputFormat(outputRaw)
	if err != nil {
		fmt.Fprintf(errOut, "privacy explain: %v\n", err)
		return ExitInvalidArgs
	}
	if fs.NArg() != 1 || strings.TrimSpace(fs.Arg(0)) == "" {
		fmt.Fprintln(errOut, "privacy explain: expected a single <package> argument (e.g. 'patkp privacy explain @acme/internal --repo .')")
		return ExitInvalidArgs
	}
	rawPkg := fs.Arg(0)

	var cliPatterns []string
	for _, p := range privateFlags {
		clean, ok := normalizePrivatePattern(p)
		if !ok {
			fmt.Fprintln(errOut, "privacy explain: invalid --private pattern")
			return ExitInvalidArgs
		}
		cliPatterns = append(cliPatterns, clean)
	}

	var (
		cfgPatterns []string
		sameOrgPats []string
		localSubj   map[string]bool
		absRoot     string
	)
	if strings.TrimSpace(repoDir) != "" {
		var rerr error
		absRoot, rerr = resolveRepoRoot(repoDir)
		if rerr != nil {
			fmt.Fprintln(errOut, "privacy explain: --repo path is unreadable or not a directory")
			return ExitInvalidArgs
		}
		repoCfg, cerr := loadRepoPatkpConfig(absRoot)
		if cerr != nil {
			fmt.Fprintf(errOut, "privacy explain: %v\n", cerr)
			return ExitInvalidArgs
		}
		cfgPatterns = repoCfg.PrivatePatterns
		if ls, lerr := detectLocalWorkspaceSubjectsChecked(absRoot); lerr == nil {
			localSubj = ls
		}
		if disc, ok := discoverManifestsWithOptions(ctx, absRoot, discoverOptions{}); ok && !disc.Truncated && disc.WalkErrors == 0 {
			for _, t := range disc.Scannable {
				if t.Stack == "go-modules" {
					if raw, serr := scanNativeRepoTarget(t.Stack, t.Path); serr == nil {
						if p, perr := Project(raw, "projection", Rules{}); perr == nil {
							sameOrgPats = append(sameOrgPats, p.SameOrgPatterns...)
						}
					}
				}
			}
		}
	}

	goEnvPats := goPrivateEnvPatterns(ctx, absRoot)

	ecoName, rawName, pkgVer, purl := parseExplainTarget(rawPkg, ecoFlag, verFlag)
	normName := eco.Normalize(ecoName, rawName)

	rep := PrivacyExplainReport{
		Schema:    privacyExplainSchemaVer,
		Input:     rawPkg,
		Ecosystem: ecoName,
		Name:      normName,
		Version:   pkgVer,
		ExitCode:  ExitSuccess,
	}

	// Evaluate in deterministic precedence order.
	switch {
	case func() bool {
		if pat, ok := firstMatchingPattern(cliPatterns, normName, rawName); ok {
			rep.Classification = "held_local"
			rep.RuleSource = "cli_flag"
			rep.MatchedRule = pat
			rep.Reason = "matches --private pattern"
			return true
		}
		return false
	}():
	case func() bool {
		if pat, ok := firstMatchingPattern(cfgPatterns, normName, rawName); ok {
			rep.Classification = "held_local"
			rep.RuleSource = "patkp_json"
			rep.MatchedRule = pat
			rep.Reason = "matches .patkp.json private_patterns"
			return true
		}
		return false
	}():
	case func() bool {
		if pat, ok := firstMatchingPattern(goEnvPats, normName, rawName); ok {
			rep.Classification = "held_local"
			rep.RuleSource = "go_env"
			rep.MatchedRule = pat
			rep.Reason = "matches GOPRIVATE/GONOPROXY/GONOSUMDB (add to .patkp.json private_patterns or --private)"
			return true
		}
		return false
	}():
	case func() bool {
		if ecoName == "golang" {
			if pat, ok := firstMatchingPattern(sameOrgPats, normName, rawName); ok {
				rep.Classification = "held_local"
				rep.RuleSource = "same_org"
				rep.MatchedRule = pat
				rep.Reason = reasonSameOrg
				return true
			}
		}
		return false
	}():
	case func() bool {
		if len(localSubj) > 0 {
			idLower := strings.ToLower(ecoName + "/" + normName)
			rawLower := strings.ToLower(ecoName + "/" + rawName)
			if localSubj[idLower] || localSubj[rawLower] {
				rep.Classification = "held_local"
				rep.RuleSource = "local_workspace"
				rep.MatchedRule = ecoName + "/" + normName
				rep.Reason = reasonLocalWorkspace
				return true
			}
		}
		return false
	}():
	default:
		ent := entry{
			purl:    purl,
			eco:     ecoName,
			name:    rawName,
			version: pkgVer,
		}
		row, _, reason, _ := classify(ent, nil, nil)
		if row.Ecosystem != "" {
			rep.Ecosystem = row.Ecosystem
		}
		if row.Name != "" {
			rep.Name = row.Name
		}
		if reason != "" {
			rep.Classification = "held_local"
			rep.RuleSource = "builtin"
			rep.MatchedRule = "builtin"
			rep.Reason = reason
		} else {
			rep.Classification = "public_send"
			rep.RuleSource = "builtin_public"
			rep.MatchedRule = "public"
			rep.Reason = "recognized public package; would be included in upload"
		}
	}

	if outputFmt == "json" {
		if data, e := encodeReceiptJSON(rep); e == nil {
			_, _ = out.Write(data)
		}
		return ExitSuccess
	}
	fmt.Fprintf(out, "Package:        %s/%s\n", rep.Ecosystem, rep.Name)
	if rep.Version != "" {
		fmt.Fprintf(out, "Version:        %s\n", rep.Version)
	}
	fmt.Fprintf(out, "Classification: %s\n", rep.Classification)
	fmt.Fprintf(out, "Rule source:    %s\n", rep.RuleSource)
	fmt.Fprintf(out, "Matched rule:   %s\n", rep.MatchedRule)
	fmt.Fprintf(out, "Reason:         %s\n", rep.Reason)
	return ExitSuccess
}
