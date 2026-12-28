// Package mcp implements a pure-stdlib local stdio Model Context Protocol (MCP)
// JSON-RPC 2.0 server for PatchKeep (`patkp mcp`).
//
// Zero network listeners. Reads newline-delimited JSON-RPC messages from stdin,
// writes responses to stdout, and writes operational diagnostics strictly to
// stderr without ever logging API keys, tokens, or package names.
package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/PatchKeep/collectors/internal/agentwire"
	"github.com/PatchKeep/collectors/internal/collect"
)

const (
	defaultProtocolVersion = "2024-11-05"
	maxRPCMessageBytes     = 1 << 20 // 1 MiB per JSON-RPC line
)

// Options configures a local stdio MCP Server.
type Options struct {
	IngestOrigin string
	APIOrigin    string
	AlertOrigin  string
	CAFile       string
	Version      string
}

// Server serves MCP JSON-RPC 2.0 requests over stdio.
type Server struct {
	env    collect.Env
	opts   Options
	errOut io.Writer

	mu       sync.Mutex
	keySelf  *agentwire.KeySelfResponse
	keyErr   error
	probed   bool
	apiCli   *collect.APIClient
	initDone bool
}

// NewServer creates a local stdio MCP server.
func NewServer(env collect.Env, opts Options, errOut io.Writer) *Server {
	if errOut == nil {
		errOut = io.Discard
	}
	if opts.Version == "" {
		opts.Version = collect.CLIVersion
	}
	return &Server{
		env:    env,
		opts:   opts,
		errOut: errOut,
	}
}

// Main implements `patkp mcp`.
func Main(ctx context.Context, args []string, in io.Reader, out, errOut io.Writer, env collect.Env) int {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		apiURL    string
		ingestURL string
		alertURL  string
		caFile    string
	)
	fs.StringVar(&apiURL, "api-url", "", "")
	fs.StringVar(&ingestURL, "url", "", "")
	fs.StringVar(&alertURL, "alert-url", "", "")
	fs.StringVar(&caFile, "ca", "", "")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writeMCPHelp(out)
			return collect.ExitSuccess
		}
		if strings.Contains(err.Error(), "api-key") {
			fmt.Fprintln(errOut, "mcp: API keys are never accepted as CLI flags; set PATKP_API_KEY in the environment")
			return collect.ExitInvalidArgs
		}
		fmt.Fprintln(errOut, "mcp: invalid flags; run 'patkp mcp --help'")
		return collect.ExitInvalidArgs
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(errOut, "mcp: unexpected positional arguments; run 'patkp mcp --help'")
		return collect.ExitInvalidArgs
	}

	srv := NewServer(env, Options{
		IngestOrigin: ingestURL,
		APIOrigin:    apiURL,
		AlertOrigin:  alertURL,
		CAFile:       caFile,
		Version:      collect.CLIVersion,
	}, errOut)
	if err := srv.Serve(ctx, in, out); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintf(errOut, "mcp: server stopped: %v\n", err)
		return collect.ExitError
	}
	return collect.ExitSuccess
}

func writeMCPHelp(w io.Writer) {
	fmt.Fprint(w, `patkp mcp - run a local stdio MCP server exposing tools matching PATKP_API_KEY grants

Usage:
  patkp mcp [--api-url ORIGIN] [--url ORIGIN] [--alert-url ORIGIN] [--ca FILE]

Runs strictly over stdin/stdout (newline-delimited JSON-RPC 2.0) with zero
network listeners. Tool visibility is dynamically restricted to the active
grants on PATKP_API_KEY, and repository uploads always keep private and
unrecognized packages local.

Environment:
  PATKP_API_KEY         API key (pk_api_...); fallback: PATCHKEEP_API_KEY
  PATKP_API_URL         Agent API HTTPS origin (default https://api.patkp.com)
  PATKP_INGEST_URL      Inbound/Triage HTTPS origin (default https://inbound.patkp.com)
  PATKP_ALERT_URL       Alert summary HTTPS origin (default https://alert.patkp.com)

Flags:
  --api-url ORIGIN      Agent API HTTPS origin (default https://api.patkp.com)
  --url ORIGIN          Inbound/Triage HTTPS origin (default https://inbound.patkp.com)
  --alert-url ORIGIN    Alert summary HTTPS origin (default https://alert.patkp.com)
  --ca FILE             Optional PEM CA bundle
`)
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpToolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

type mcpTextContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type mcpToolResult struct {
	Content []mcpTextContent `json:"content"`
	IsError bool             `json:"isError,omitempty"`
}

// readBoundedLine reads one newline-delimited frame up to maxBytes using a
// bounded bufio.Reader. Oversized frames are drained through the next newline
// without unbounded allocation and reported via tooLong=true so the loop can
// emit JSON-RPC -32700 and keep serving subsequent frames.
func readBoundedLine(br *bufio.Reader, maxBytes int) ([]byte, bool, error) {
	var buf []byte
	tooLong := false
	for {
		chunk, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			if !tooLong {
				if len(buf)+len(chunk) > maxBytes {
					tooLong = true
					buf = nil
				} else {
					buf = append(buf, chunk...)
				}
			}
			continue
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, false, err
		}
		if !tooLong {
			if len(buf)+len(chunk) > maxBytes {
				tooLong = true
				buf = nil
			} else {
				buf = append(buf, chunk...)
			}
		}
		if errors.Is(err, io.EOF) {
			if len(buf) == 0 && !tooLong {
				return nil, false, io.EOF
			}
			return buf, tooLong, nil
		}
		return buf, tooLong, nil
	}
}

// Serve processes newline-delimited JSON-RPC 2.0 requests from in until EOF or ctx cancellation.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	br := bufio.NewReaderSize(in, 64<<10)

	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		rawLine, tooLong, err := readBoundedLine(br, maxRPCMessageBytes)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if tooLong {
			resp := &rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32700, Message: "request exceeds maximum frame size"},
			}
			if err := enc.Encode(resp); err != nil {
				return err
			}
			continue
		}
		line := strings.TrimSpace(string(rawLine))
		if line == "" {
			continue
		}
		resp := s.handleLine(ctx, []byte(line))
		if resp != nil {
			if err := enc.Encode(resp); err != nil {
				return err
			}
		}
	}
}

func (s *Server) handleLine(ctx context.Context, raw []byte) *rpcResponse {
	var req rpcRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &rpcError{Code: -32700, Message: "parse error"},
		}
	}
	if req.JSONRPC != "2.0" || strings.TrimSpace(req.Method) == "" {
		id := req.ID
		if len(id) == 0 {
			id = json.RawMessage("null")
		}
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &rpcError{Code: -32600, Message: "invalid JSON-RPC 2.0 request"},
		}
	}

	isNotification := len(req.ID) == 0

	switch req.Method {
	case "notifications/initialized":
		return nil
	case "initialize":
		var params struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &params)
		proto := strings.TrimSpace(params.ProtocolVersion)
		if proto == "" {
			proto = defaultProtocolVersion
		}
		s.probeKeySelf(ctx, true)
		s.mu.Lock()
		s.initDone = true
		s.mu.Unlock()
		if isNotification {
			return nil
		}
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": proto,
				"capabilities": map[string]any{
					"tools": map[string]any{
						"listChanged": false,
					},
				},
				"serverInfo": map[string]any{
					"name":    "patchkeep",
					"version": s.opts.Version,
				},
			},
		}
	case "ping":
		if isNotification {
			return nil
		}
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{},
		}
	case "tools/list":
		if isNotification {
			return nil
		}
		ks, _ := s.probeKeySelf(ctx, false)
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"tools": s.visibleTools(ks),
			},
		}
	case "tools/call":
		if isNotification {
			return nil
		}
		return s.handleToolCall(ctx, req.ID, req.Params)
	default:
		if isNotification {
			return nil
		}
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: "method not found"},
		}
	}
}

func (s *Server) probeKeySelf(ctx context.Context, force bool) (*agentwire.KeySelfResponse, error) {
	s.mu.Lock()
	if s.probed && !force {
		ks, err := s.keySelf, s.keyErr
		s.mu.Unlock()
		return ks, err
	}
	s.mu.Unlock()

	cli, err := collect.NewAPIClient(s.env, collect.APIClientOptions{
		IngestOrigin: s.opts.IngestOrigin,
		APIOrigin:    s.opts.APIOrigin,
		AlertOrigin:  s.opts.AlertOrigin,
		CAFile:       s.opts.CAFile,
	})
	if err != nil {
		s.mu.Lock()
		s.probed = true
		s.apiCli = nil
		s.keySelf = nil
		s.keyErr = err
		s.mu.Unlock()
		fmt.Fprintln(s.errOut, "mcp: PATKP_API_KEY not configured or malformed; exposing offline tools only")
		return nil, err
	}

	ks, kerr := cli.KeySelf(ctx)
	if kerr != nil {
		var ae *collect.APIError
		isPermAuth := errors.As(kerr, &ae) && ae.HTTPCode == http.StatusUnauthorized
		if !isPermAuth {
			if fb, fberr := cli.IngestCheck(ctx); fberr == nil && fb != nil {
				ks, kerr = fb, nil
			} else if fberr != nil {
				var fae *collect.APIError
				if errors.As(fberr, &fae) && fae.HTTPCode == http.StatusUnauthorized {
					isPermAuth = true
					kerr = fberr
				}
			}
		}
		if kerr != nil {
			fmt.Fprintln(s.errOut, "mcp: key introspection failed; exposing offline tools only")
			s.mu.Lock()
			s.apiCli = cli
			s.keySelf = nil
			s.keyErr = kerr
			// Cache permanently ONLY on permanent 401 auth failure; leave probed=false on
			// transient 5xx/network failures so subsequent requests retry automatically.
			s.probed = isPermAuth
			s.mu.Unlock()
			return nil, kerr
		}
	}
	s.mu.Lock()
	s.probed = true
	s.apiCli = cli
	s.keySelf = ks
	s.keyErr = nil
	s.mu.Unlock()
	return ks, nil
}

func (s *Server) getAPIClient() (*collect.APIClient, error) {
	s.mu.Lock()
	cli := s.apiCli
	s.mu.Unlock()
	if cli != nil {
		return cli, nil
	}
	return collect.NewAPIClient(s.env, collect.APIClientOptions{
		IngestOrigin: s.opts.IngestOrigin,
		APIOrigin:    s.opts.APIOrigin,
		AlertOrigin:  s.opts.AlertOrigin,
		CAFile:       s.opts.CAFile,
	})
}

func (s *Server) authorizeTool(name string, ks *agentwire.KeySelfResponse) (allowed bool, reqDesc string, known bool) {
	switch name {
	case "patchkeep_auth_check", "patchkeep_scan_preview":
		return true, "", true
	case "patchkeep_push":
		return ks != nil && ks.HasGrant(agentwire.GrantIngestWrite), string(agentwire.GrantIngestWrite), true
	case "patchkeep_verify_run":
		ok := ks != nil && (ks.HasGrant(agentwire.GrantRiskRead) ||
			(ks.ScopeKind == "source" && ks.HasGrant(agentwire.GrantSummaryRead) && ks.TargetSourceID != nil && strings.TrimSpace(*ks.TargetSourceID) != ""))
		return ok, "risk:read or source-scoped summary:read", true
	case "patchkeep_list_actions", "patchkeep_get_finding",
		"patchkeep_package_stops", "patchkeep_list_sources", "patchkeep_list_suppressions":
		return ks != nil && ks.HasGrant(agentwire.GrantRiskRead), string(agentwire.GrantRiskRead), true
	case "patchkeep_get_config":
		return ks != nil && ks.HasGrant(agentwire.GrantConfigRead), string(agentwire.GrantConfigRead), true
	case "patchkeep_triage_mark", "patchkeep_triage_escalate", "patchkeep_triage_work_link":
		ok := ks != nil && (ks.HasGrant(agentwire.GrantTriagePropose) || ks.HasGrant(agentwire.GrantTriageMark))
		return ok, "triage:propose or triage:mark", true
	case "patchkeep_triage_withdraw":
		return ks != nil && ks.HasGrant(agentwire.GrantTriageMark), string(agentwire.GrantTriageMark), true
	default:
		return false, "", false
	}
}

func (s *Server) visibleTools(ks *agentwire.KeySelfResponse) []mcpToolDef {
	all := allToolDefinitions()
	out := make([]mcpToolDef, 0, len(all))
	for _, td := range all {
		if ok, _, _ := s.authorizeTool(td.Name, ks); ok {
			out = append(out, td)
		}
	}
	return out
}

func toolTextJSON(v any, isErr bool) mcpToolResult {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return mcpToolResult{
			Content: []mcpTextContent{{Type: "text", Text: `{"error":"failed to encode result"}`}},
			IsError: true,
		}
	}
	return mcpToolResult{
		Content: []mcpTextContent{{Type: "text", Text: string(b)}},
		IsError: isErr,
	}
}

func toolErrorText(msg string) mcpToolResult {
	return mcpToolResult{
		Content: []mcpTextContent{{Type: "text", Text: msg}},
		IsError: true,
	}
}

func (s *Server) handleToolCall(ctx context.Context, id json.RawMessage, rawParams json.RawMessage) *rpcResponse {
	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(rawParams, &params); err != nil || strings.TrimSpace(params.Name) == "" {
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &rpcError{Code: -32602, Message: "invalid tools/call params"},
		}
	}
	_, reqDesc, known := s.authorizeTool(params.Name, nil)
	if !known {
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &rpcError{Code: -32602, Message: "unknown tool: " + params.Name},
		}
	}

	if reqDesc != "" {
		ks, _ := s.probeKeySelf(ctx, false)
		if ok, desc, _ := s.authorizeTool(params.Name, ks); !ok {
			msg := fmt.Sprintf("tool %q refused: active API key lacks required grant (%s)", params.Name, desc)
			return &rpcResponse{
				JSONRPC: "2.0",
				ID:      id,
				Result:  toolErrorText(msg),
			}
		}
	}

	var res mcpToolResult
	switch params.Name {
	case "patchkeep_auth_check":
		res = s.toolAuthCheck(ctx)
	case "patchkeep_scan_preview":
		res = s.toolScanPreview(ctx, params.Arguments)
	case "patchkeep_push":
		res = s.toolPush(ctx, params.Arguments)
	case "patchkeep_verify_run":
		res = s.toolVerifyRun(ctx, params.Arguments)
	case "patchkeep_list_actions":
		res = s.toolListActions(ctx, params.Arguments)
	case "patchkeep_get_config":
		res = s.toolGetConfig(ctx)
	case "patchkeep_get_finding":
		res = s.toolGetFinding(ctx, params.Arguments)
	case "patchkeep_package_stops":
		res = s.toolPackageStops(ctx, params.Arguments)
	case "patchkeep_list_sources":
		res = s.toolListSources(ctx, params.Arguments)
	case "patchkeep_list_suppressions":
		res = s.toolListSuppressions(ctx, params.Arguments)
	case "patchkeep_triage_mark":
		res = s.toolTriageMark(ctx, params.Arguments, false)
	case "patchkeep_triage_escalate":
		res = s.toolTriageMark(ctx, params.Arguments, true)
	case "patchkeep_triage_withdraw":
		res = s.toolTriageWithdraw(ctx, params.Arguments)
	case "patchkeep_triage_work_link":
		res = s.toolTriageWorkLink(ctx, params.Arguments)
	}

	return &rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result:  res,
	}
}

func (s *Server) toolAuthCheck(ctx context.Context) mcpToolResult {
	ks, err := s.probeKeySelf(ctx, true)
	if err != nil {
		return toolErrorText("auth check failed: " + err.Error())
	}
	return toolTextJSON(ks, false)
}

func (s *Server) toolScanPreview(ctx context.Context, raw json.RawMessage) mcpToolResult {
	var args struct {
		RepoDir         string   `json:"repo_dir"`
		PrivatePatterns []string `json:"private_patterns"`
		MaxDepth        int      `json:"max_depth"`
		Manifests       []string `json:"manifests"`
		Excludes        []string `json:"excludes"`
	}
	if len(raw) > 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &args); err != nil {
			return toolErrorText("invalid arguments for patchkeep_scan_preview")
		}
	}
	if strings.TrimSpace(args.RepoDir) == "" {
		args.RepoDir = "."
	}
	res, err := collect.ScanRepoPreviewOffline(ctx, args.RepoDir, args.PrivatePatterns, args.MaxDepth, args.Manifests, args.Excludes)
	if err != nil {
		return toolErrorText("scan preview failed: " + err.Error())
	}
	return toolTextJSON(res, false)
}

func (s *Server) toolPush(ctx context.Context, raw json.RawMessage) mcpToolResult {
	var args struct {
		Name           string   `json:"name"`
		RepoDir        string   `json:"repo_dir"`
		Image          string   `json:"image"`
		Platform       string   `json:"platform"`
		SBOM           string   `json:"sbom"`
		Binary         string   `json:"binary"`
		Private        []string `json:"private_patterns"`
		Env            string   `json:"env"`
		Exposure       string   `json:"exposure"`
		Wait           bool     `json:"wait"`
		VerifyAction   string   `json:"verify_action"`
		TimeoutSeconds int      `json:"timeout_seconds"`
		FailOn         []string `json:"fail_on"`
		AllowPartial   bool     `json:"allow_partial"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return toolErrorText("invalid arguments for patchkeep_push")
	}
	if strings.TrimSpace(args.Name) == "" {
		return toolErrorText("patchkeep_push requires 'name'")
	}
	var timeout time.Duration
	if args.TimeoutSeconds > 0 {
		timeout = time.Duration(args.TimeoutSeconds) * time.Second
	}
	// Fail-closed privacy guard: PushForMCP ALWAYS enforces --keep-local-held and --ci
	// so private or unrecognized local packages are NEVER uploaded.
	rec, code := collect.PushForMCP(ctx, s.env, collect.MCPPushParams{
		Name:         args.Name,
		Repo:         args.RepoDir,
		Image:        args.Image,
		Platform:     args.Platform,
		SBOM:         args.SBOM,
		Binary:       args.Binary,
		Private:      args.Private,
		EnvName:      args.Env,
		Exposure:     args.Exposure,
		Wait:         args.Wait,
		VerifyAction: args.VerifyAction,
		Timeout:      timeout,
		FailOn:       args.FailOn,
		AllowPartial: args.AllowPartial,
		IngestOrigin: s.opts.IngestOrigin,
		APIOrigin:    s.opts.APIOrigin,
		AlertOrigin:  s.opts.AlertOrigin,
		CAFile:       s.opts.CAFile,
	})
	return toolTextJSON(rec, code != collect.ExitSuccess)
}

func (s *Server) toolVerifyRun(ctx context.Context, raw json.RawMessage) mcpToolResult {
	var args struct {
		RunID          string   `json:"run_id"`
		ExternalKey    string   `json:"external_key"`
		SourceID       string   `json:"source_id"`
		Action         string   `json:"action"`
		Wait           bool     `json:"wait"`
		TimeoutSeconds int      `json:"timeout_seconds"`
		FailOn         []string `json:"fail_on"`
		AllowPartial   bool     `json:"allow_partial"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return toolErrorText("invalid arguments for patchkeep_verify_run")
	}
	failOn, err := collect.ParseFailOnValues(args.FailOn)
	if err != nil {
		return toolErrorText(err.Error())
	}
	cli, err := s.getAPIClient()
	if err != nil {
		return toolErrorText(err.Error())
	}
	timeout := 300 * time.Second
	if args.TimeoutSeconds > 0 {
		timeout = time.Duration(args.TimeoutSeconds) * time.Second
	}
	vopts := collect.VerifyOptions{
		RunID:        args.RunID,
		ExternalKey:  args.ExternalKey,
		SourceID:     args.SourceID,
		Action:       args.Action,
		Wait:         args.Wait,
		Timeout:      timeout,
		FailOn:       failOn,
		AllowPartial: args.AllowPartial,
	}
	plan, err := collect.PreflightVerify(ctx, cli, vopts)
	if err != nil {
		return toolErrorText(err.Error())
	}
	outcome, err := collect.ExecuteVerify(ctx, cli, plan, vopts)
	if err != nil {
		return toolErrorText(err.Error())
	}
	payload := map[string]any{
		"passed":       outcome.Passed,
		"exit_code":    outcome.ExitCode,
		"pending":      outcome.Pending,
		"timed_out":    outcome.TimedOut,
		"reason":       outcome.Reason,
		"resume_cmd":   outcome.ResumeCommand,
		"verification": outcome.RunVerification,
		"claim":        outcome.Claim,
	}
	return toolTextJSON(payload, !outcome.Passed)
}

func (s *Server) toolListActions(ctx context.Context, raw json.RawMessage) mcpToolResult {
	var args struct {
		Source            string `json:"source"`
		UrgentOnly        bool   `json:"urgent_only"`
		IncludeSuppressed bool   `json:"include_suppressed"`
		Cursor            string `json:"cursor"`
	}
	if len(raw) > 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &args); err != nil {
			return toolErrorText("invalid arguments for patchkeep_list_actions")
		}
	}
	cli, err := s.getAPIClient()
	if err != nil {
		return toolErrorText(err.Error())
	}
	level := "all"
	if args.UrgentOnly {
		level = "urgent"
	}
	res, err := cli.Actions(ctx, level, args.Source, args.IncludeSuppressed, args.Cursor)
	if err != nil {
		return toolErrorText(err.Error())
	}
	return toolTextJSON(res, false)
}

func (s *Server) toolGetConfig(ctx context.Context) mcpToolResult {
	cli, err := s.getAPIClient()
	if err != nil {
		return toolErrorText(err.Error())
	}
	res, err := cli.Config(ctx)
	if err != nil {
		return toolErrorText(err.Error())
	}
	return toolTextJSON(res, false)
}

func (s *Server) toolGetFinding(ctx context.Context, raw json.RawMessage) mcpToolResult {
	var args struct {
		FindingID string `json:"finding_id"`
	}
	if err := json.Unmarshal(raw, &args); err != nil || strings.TrimSpace(args.FindingID) == "" {
		return toolErrorText("patchkeep_get_finding requires 'finding_id'")
	}
	cli, err := s.getAPIClient()
	if err != nil {
		return toolErrorText(err.Error())
	}
	res, err := cli.FindingDetail(ctx, args.FindingID)
	if err != nil {
		return toolErrorText(err.Error())
	}
	return toolTextJSON(res, false)
}

func (s *Server) toolPackageStops(ctx context.Context, raw json.RawMessage) mcpToolResult {
	var args struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	}
	if err := json.Unmarshal(raw, &args); err != nil || strings.TrimSpace(args.Ecosystem) == "" || strings.TrimSpace(args.Name) == "" {
		return toolErrorText("patchkeep_package_stops requires 'ecosystem' and 'name'")
	}
	cli, err := s.getAPIClient()
	if err != nil {
		return toolErrorText(err.Error())
	}
	res, err := cli.PackageStops(ctx, args.Ecosystem, args.Name)
	if err != nil {
		return toolErrorText(err.Error())
	}
	return toolTextJSON(res, false)
}

func (s *Server) toolListSources(ctx context.Context, raw json.RawMessage) mcpToolResult {
	var args struct {
		ExternalKey string `json:"external_key"`
		SyncGroup   string `json:"sync_group"`
		ScopeKey    string `json:"scope_key"`
	}
	if len(raw) > 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &args); err != nil {
			return toolErrorText("invalid arguments for patchkeep_list_sources")
		}
	}
	cli, err := s.getAPIClient()
	if err != nil {
		return toolErrorText(err.Error())
	}
	res, err := cli.Sources(ctx, args.ExternalKey, args.SyncGroup, args.ScopeKey)
	if err != nil {
		return toolErrorText(err.Error())
	}
	return toolTextJSON(res, false)
}

func (s *Server) toolListSuppressions(ctx context.Context, raw json.RawMessage) mcpToolResult {
	var args struct {
		State  string `json:"state"`
		Before string `json:"before"`
	}
	if len(raw) > 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &args); err != nil {
			return toolErrorText("invalid arguments for patchkeep_list_suppressions")
		}
	}
	cli, err := s.getAPIClient()
	if err != nil {
		return toolErrorText(err.Error())
	}
	res, err := cli.Suppressions(ctx, args.State, args.Before)
	if err != nil {
		return toolErrorText(err.Error())
	}
	return toolTextJSON(res, false)
}

func (s *Server) toolTriageMark(ctx context.Context, raw json.RawMessage, forceEscalate bool) mcpToolResult {
	var args struct {
		Direction      string                        `json:"direction"`
		Class          string                        `json:"class"`
		Reason         string                        `json:"reason"`
		Note           string                        `json:"note"`
		ConfigRef      string                        `json:"config_ref"`
		EvidenceURL    string                        `json:"evidence_url"`
		SubmittedBy    string                        `json:"submitted_by"`
		Days           *int                          `json:"days"`
		SourceIDs      []string                      `json:"source_ids"`
		Targets        []agentwire.TriageTargetInput `json:"targets"`
		IdempotencyKey string                        `json:"idempotency_key"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return toolErrorText("invalid arguments for triage marker")
	}
	dir := strings.ToLower(strings.TrimSpace(args.Direction))
	cls := strings.TrimSpace(args.Class)
	if forceEscalate {
		dir = "escalate"
		cls = "escalated"
	} else if dir == "" {
		dir = "suppress"
	}
	req := agentwire.TriageMarkerRequest{
		Direction:   dir,
		Class:       cls,
		Reason:      strings.TrimSpace(args.Reason),
		Note:        strings.TrimSpace(args.Note),
		ConfigRef:   strings.TrimSpace(args.ConfigRef),
		EvidenceURL: strings.TrimSpace(args.EvidenceURL),
		SubmittedBy: strings.TrimSpace(args.SubmittedBy),
		Days:        args.Days,
		SourceIDs:   args.SourceIDs,
		Targets:     args.Targets,
	}
	cli, err := s.getAPIClient()
	if err != nil {
		return toolErrorText(err.Error())
	}
	res, err := cli.SubmitTriageMarker(ctx, args.IdempotencyKey, req)
	if err != nil {
		return toolErrorText(err.Error())
	}
	return toolTextJSON(res, false)
}

func (s *Server) toolTriageWithdraw(ctx context.Context, raw json.RawMessage) mcpToolResult {
	var args struct {
		MarkerID  string `json:"marker_id"`
		ShortenTo string `json:"shorten_to"`
	}
	if err := json.Unmarshal(raw, &args); err != nil || strings.TrimSpace(args.MarkerID) == "" {
		return toolErrorText("patchkeep_triage_withdraw requires 'marker_id'")
	}
	var req agentwire.TriageWithdrawRequest
	if strings.TrimSpace(args.ShortenTo) != "" {
		t, err := time.Parse(time.RFC3339, strings.TrimSpace(args.ShortenTo))
		if err != nil {
			return toolErrorText("invalid shorten_to timestamp (expected RFC3339)")
		}
		u := t.UTC()
		req.ShortenTo = &u
	}
	cli, err := s.getAPIClient()
	if err != nil {
		return toolErrorText(err.Error())
	}
	res, err := cli.WithdrawTriageMarker(ctx, args.MarkerID, req)
	if err != nil {
		return toolErrorText(err.Error())
	}
	return toolTextJSON(res, false)
}

func (s *Server) toolTriageWorkLink(ctx context.Context, raw json.RawMessage) mcpToolResult {
	var args struct {
		ActionRef string `json:"action_ref"`
		Kind      string `json:"kind"`
		URL       string `json:"url"`
		Label     string `json:"label"`
	}
	if err := json.Unmarshal(raw, &args); err != nil || strings.TrimSpace(args.ActionRef) == "" {
		return toolErrorText("patchkeep_triage_work_link requires 'action_ref', 'kind', 'url', and 'label'")
	}
	cli, err := s.getAPIClient()
	if err != nil {
		return toolErrorText(err.Error())
	}
	res, err := cli.AttachActionWorkLink(ctx, args.ActionRef, agentwire.ActionWorkLinkRequest{
		Kind:  strings.ToLower(strings.TrimSpace(args.Kind)),
		URL:   strings.TrimSpace(args.URL),
		Label: strings.TrimSpace(args.Label),
	})
	if err != nil {
		return toolErrorText(err.Error())
	}
	return toolTextJSON(res, false)
}

func allToolDefinitions() []mcpToolDef {
	return []mcpToolDef{
		{
			Name:        "patchkeep_auth_check",
			Description: "Verify PATKP_API_KEY status, scope, active grants, and expiry without uploading any inventory.",
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
		{
			Name:        "patchkeep_scan_preview",
			Description: "Run an offline local repository dependency preview without uploading anything. Returns public and locally-held package counts.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"repo_dir":         map[string]any{"type": "string", "description": "Local repository directory path (default '.')"},
					"private_patterns": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"max_depth":        map[string]any{"type": "integer"},
					"manifests":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"excludes":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				},
			},
		},
		{
			Name:        "patchkeep_push",
			Description: "Scan a local repository, OCI image, Go binary, or SBOM and upload public packages to PatchKeep. Private and unrecognized packages are always kept local.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"name"},
				"properties": map[string]any{
					"name":             map[string]any{"type": "string", "description": "Stable service or source label"},
					"repo_dir":         map[string]any{"type": "string"},
					"image":            map[string]any{"type": "string"},
					"platform":         map[string]any{"type": "string"},
					"sbom":             map[string]any{"type": "string"},
					"binary":           map[string]any{"type": "string"},
					"private_patterns": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"env":              map[string]any{"type": "string"},
					"exposure":         map[string]any{"type": "string"},
					"wait":             map[string]any{"type": "boolean"},
					"verify_action":    map[string]any{"type": "string"},
					"timeout_seconds":  map[string]any{"type": "integer"},
					"fail_on":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"allow_partial":    map[string]any{"type": "boolean"},
				},
			},
		},
		{
			Name:        "patchkeep_verify_run",
			Description: "Verify evaluation completion, fix closure, cohort status, regressions, and inventory integrity for an uploaded run_id.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"run_id"},
				"properties": map[string]any{
					"run_id":          map[string]any{"type": "string"},
					"external_key":    map[string]any{"type": "string"},
					"source_id":       map[string]any{"type": "string"},
					"action":          map[string]any{"type": "string"},
					"wait":            map[string]any{"type": "boolean"},
					"timeout_seconds": map[string]any{"type": "integer"},
					"fail_on":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"allow_partial":   map[string]any{"type": "boolean"},
				},
			},
		},
		{
			Name:        "patchkeep_list_actions",
			Description: "List grouped open remediation actions, urgent risks, upgrade targets, and Console handoff notes.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"source":             map[string]any{"type": "string"},
					"urgent_only":        map[string]any{"type": "boolean"},
					"include_suppressed": map[string]any{"type": "boolean"},
					"cursor":             map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "patchkeep_get_config",
			Description: "Inspect non-secret project alerting posture, API key metadata, source placement policy, and Console-only change guidance.",
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
		{
			Name:        "patchkeep_get_finding",
			Description: "Retrieve full advisory details, provenance, occurrences, and suppression history for one finding UUID.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"finding_id"},
				"properties": map[string]any{
					"finding_id": map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "patchkeep_package_stops",
			Description: "Check installed versions and candidate safe version stops (target_fix, latest_release) for a package.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"ecosystem", "name"},
				"properties": map[string]any{
					"ecosystem": map[string]any{"type": "string"},
					"name":      map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "patchkeep_list_sources",
			Description: "List monitored sources and open finding counts for the scoped project or source.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"external_key": map[string]any{"type": "string"},
					"sync_group":   map[string]any{"type": "string"},
					"scope_key":    map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "patchkeep_list_suppressions",
			Description: "List suppression and escalation markers and their review or confirmation status.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"state":  map[string]any{"type": "string", "enum": []string{"review", "active", "ended"}},
					"before": map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "patchkeep_triage_mark",
			Description: "Submit a guarded mitigation or suppression marker (checked locally for accidental secrets).",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"note", "source_ids", "targets"},
				"properties": map[string]any{
					"direction":       map[string]any{"type": "string", "enum": []string{"suppress", "escalate"}},
					"class":           map[string]any{"type": "string"},
					"reason":          map[string]any{"type": "string"},
					"note":            map[string]any{"type": "string"},
					"config_ref":      map[string]any{"type": "string"},
					"evidence_url":    map[string]any{"type": "string"},
					"submitted_by":    map[string]any{"type": "string"},
					"days":            map[string]any{"type": "integer"},
					"source_ids":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"targets":         map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
					"idempotency_key": map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "patchkeep_triage_escalate",
			Description: "Submit a priority escalation marker for an advisory and package.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"note", "source_ids", "targets"},
				"properties": map[string]any{
					"reason":          map[string]any{"type": "string"},
					"note":            map[string]any{"type": "string"},
					"config_ref":      map[string]any{"type": "string"},
					"evidence_url":    map[string]any{"type": "string"},
					"submitted_by":    map[string]any{"type": "string"},
					"days":            map[string]any{"type": "integer"},
					"source_ids":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"targets":         map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
					"idempotency_key": map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "patchkeep_triage_work_link",
			Description: "Attach a non-silencing PR, ticket, or commit HTTPS link to an open action.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"action_ref", "kind", "url", "label"},
				"properties": map[string]any{
					"action_ref": map[string]any{"type": "string"},
					"kind":       map[string]any{"type": "string", "enum": []string{"pr", "ticket", "commit"}},
					"url":        map[string]any{"type": "string"},
					"label":      map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "patchkeep_triage_withdraw",
			Description: "Withdraw or shorten an unconfirmed suppression marker created by this API key.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"marker_id"},
				"properties": map[string]any{
					"marker_id":  map[string]any{"type": "string"},
					"shorten_to": map[string]any{"type": "string"},
				},
			},
		},
	}
}
