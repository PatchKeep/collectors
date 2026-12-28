package mcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PatchKeep/collectors/internal/agentwire"
	"github.com/PatchKeep/collectors/internal/collect"
)

func testAPIKey(seed byte) string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = seed + byte(i)
	}
	return agentwire.APIKeyPrefix + base64.RawURLEncoding.EncodeToString(raw)
}

func testEnv(kv map[string]string) collect.Env {
	return collect.Env{
		Lookup: func(k string) (string, bool) {
			v, ok := kv[k]
			return v, ok
		},
	}
}

func writeServerCA(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ca.pem")
	b := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatalf("write ca: %v", err)
	}
	return p
}

func setupRepoWithPrivatePkg(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	pkg := `{"name":"demo-svc","version":"1.0.0","dependencies":{"lodash":"4.17.21","@acme/internal":"1.0.0"}}`
	lock := `{
		"name":"demo-svc","version":"1.0.0","lockfileVersion":3,
		"packages":{
			"":{"name":"demo-svc","version":"1.0.0","dependencies":{"lodash":"4.17.21","@acme/internal":"1.0.0"}},
			"node_modules/lodash":{"version":"4.17.21","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"},
			"node_modules/@acme/internal":{"version":"1.0.0","resolved":"https://npm.internal.acme.test/@acme/internal/-/internal-1.0.0.tgz"}
		}
	}`
	_ = os.WriteFile(filepath.Join(dir, "package.json"), []byte(pkg), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(lock), 0o600)
	return dir
}

func runRPC(t *testing.T, srv *Server, reqs ...string) ([]rpcResponse, string) {
	t.Helper()
	var in bytes.Buffer
	for _, r := range reqs {
		in.WriteString(r)
		in.WriteByte('\n')
	}
	var out, errOut bytes.Buffer
	srv.errOut = &errOut
	if err := srv.Serve(context.Background(), &in, &out); err != nil {
		t.Fatalf("Serve error: %v", err)
	}
	var resps []rpcResponse
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var r rpcResponse
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("decode rpc response %q: %v", line, err)
		}
		resps = append(resps, r)
	}
	return resps, errOut.String()
}

func toolNamesFromListResp(t *testing.T, r rpcResponse) []string {
	t.Helper()
	b, _ := json.Marshal(r.Result)
	var parsed struct {
		Tools []mcpToolDef `json:"tools"`
	}
	if err := json.Unmarshal(b, &parsed); err != nil {
		t.Fatalf("unmarshal tools/list result: %v", err)
	}
	names := make([]string, len(parsed.Tools))
	for i, td := range parsed.Tools {
		names[i] = td.Name
	}
	sort.Strings(names)
	return names
}

func TestMCPToolVisibilityAndUngrantedRefusal(t *testing.T) {
	apiKey := testAPIKey(0xD1)
	env := testEnv(map[string]string{"PATKP_API_KEY": apiKey})

	// 1. risk:read-only key: exposes ONLY always-on + risk:read tools; ungranted calls refused with ZERO backend calls.
	var unauthorizedHits atomic.Int32
	riskSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/key/self" {
			_, _ = w.Write([]byte(`{"schema":"patchkeep.key_self.v1","status":"ok","key_prefix":"pk_api_ro","scope_kind":"project","target_source_id":null,"grants":["risk:read"]}`))
			return
		}
		unauthorizedHits.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer riskSrv.Close()
	ca := writeServerCA(t, riskSrv)

	srv := NewServer(env, Options{
		APIOrigin:    riskSrv.URL,
		IngestOrigin: riskSrv.URL,
		AlertOrigin:  riskSrv.URL,
		CAFile:       ca,
		Version:      "v0.1-test",
	}, nil)

	resps, stderr := runRPC(t, srv,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"patchkeep_push","arguments":{"name":"api","repo_dir":"."}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"patchkeep_get_config","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"patchkeep_triage_mark","arguments":{"note":"x"}}}`,
	)

	// Notification must produce no response -> 6 responses total.
	if len(resps) != 6 {
		t.Fatalf("got %d responses, want 6", len(resps))
	}
	gotTools := toolNamesFromListResp(t, resps[2])
	wantTools := []string{
		"patchkeep_auth_check",
		"patchkeep_get_finding",
		"patchkeep_list_actions",
		"patchkeep_list_sources",
		"patchkeep_list_suppressions",
		"patchkeep_package_stops",
		"patchkeep_scan_preview",
		"patchkeep_verify_run",
	}
	if strings.Join(gotTools, ",") != strings.Join(wantTools, ",") {
		t.Fatalf("risk:read tools mismatch:\ngot:  %v\nwant: %v", gotTools, wantTools)
	}

	// Ungranted tool calls must return isError: true WITHOUT making unauthorized network calls.
	for _, idx := range []int{3, 4, 5} {
		b, _ := json.Marshal(resps[idx].Result)
		var tr mcpToolResult
		if err := json.Unmarshal(b, &tr); err != nil || !tr.IsError || len(tr.Content) == 0 || !strings.Contains(tr.Content[0].Text, "lacks required grant") {
			t.Fatalf("resp[%d] expected grant refusal, got: %+v", idx, resps[idx])
		}
	}
	if unauthorizedHits.Load() != 0 {
		t.Fatalf("ungranted MCP tool calls made %d network requests, want 0", unauthorizedHits.Load())
	}
	if strings.Contains(stderr, apiKey) {
		t.Fatalf("stderr leaked PATKP_API_KEY!")
	}

	// 2. triage:propose key exposes mark/escalate/work_link, NOT withdraw!
	proposeSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"schema":"patchkeep.key_self.v1","status":"ok","key_prefix":"pk_api_pr","scope_kind":"project","target_source_id":null,"grants":["triage:propose"]}`))
	}))
	defer proposeSrv.Close()
	srvProp := NewServer(env, Options{APIOrigin: proposeSrv.URL, CAFile: writeServerCA(t, proposeSrv)}, nil)
	propResps, _ := runRPC(t, srvProp, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	propTools := toolNamesFromListResp(t, propResps[0])
	wantProp := []string{
		"patchkeep_auth_check",
		"patchkeep_scan_preview",
		"patchkeep_triage_escalate",
		"patchkeep_triage_mark",
		"patchkeep_triage_work_link",
	}
	if strings.Join(propTools, ",") != strings.Join(wantProp, ",") {
		t.Fatalf("triage:propose tools mismatch:\ngot:  %v\nwant: %v", propTools, wantProp)
	}
}

func TestMCPFullLoopConfigPushPrivacyVerifyAndTriage(t *testing.T) {
	apiKey := testAPIKey(0xD2)
	env := testEnv(map[string]string{"PATKP_API_KEY": apiKey})
	repoDir := setupRepoWithPrivatePkg(t)

	const runUUID = "550e8400-e29b-41d4-a716-446655440099"
	const srcUUID = "a1b2c3d4-0000-4000-8000-000000000001"
	const markerUUID = "b1b2c3d4-0000-4000-8000-000000000009"
	const actRef = "pk-act-9f3c12a8e4b071d2"

	var uploadedBody string
	srvHTTP := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/key/self":
			_, _ = w.Write([]byte(`{"schema":"patchkeep.key_self.v1","status":"ok","key_prefix":"pk_api_full","scope_kind":"project","target_source_id":null,"grants":["ingest:write","risk:read","config:read","triage:mark"]}`))
		case "/v1/agent/config":
			_, _ = w.Write([]byte(`{
				"schema":"patchkeep.agent_config.v1",
				"project":{"id":"22222222-2222-4222-8222-222222222222","name":"Prod","alert_threshold":7.0,"alert_kev_any_score":true,"alert_malware_any_score":true,"alert_triggers_updated_at":null},
				"alerting":{"verified_email_count":1,"detailed_email_count":1,"redacted_email_count":0,"has_active_alert_path":true,"webhooks":[]},
				"api_keys":{"active_count":1,"cap":100,"keys":[]},
				"sources_policy":{"active_count":1,"cap":500,"ignored_external_keys_count":0,"placements":[]},
				"gui_required_changes":[{"area":"alerting","operations":["edit_triggers"],"note":"Edit alert triggers in Console.","console_url":"https://app.patkp.com/#/22222222-2222-4222-8222-222222222222/alerting"}],
				"as_of":"2026-12-28T10:00:00Z"
			}`))
		case "/v1/ingest":
			b, _ := io.ReadAll(r.Body)
			uploadedBody = string(b)
			w.Header().Set("X-PK-Ingest-Status", "accepted")
			w.WriteHeader(http.StatusNoContent)
		case "/v1/agent/runs/" + runUUID:
			_, _ = w.Write([]byte(`{
				"schema":"patchkeep.run_verification.v1","run_id":"` + runUUID + `","source_id":"` + srcUUID + `",
				"external_key":"ci/v1/demo","source_name":"demo","sequence":100,"state":"ready","verdict":"verified_clean",
				"committed_at":"2026-12-28T10:00:00Z","evaluated_at":"2026-12-28T10:00:05Z","retry_after_seconds":0,
				"evidence":{"feeds_healthy":true,"osv_ok":true,"partial_gap":false,"omitted_count":0,"coverage_scope":"app_only","evidence_level":null,"drop_flagged":false,"prev_component_count":1,"curr_component_count":1},
				"summary":{"urgent":0,"exploited":0,"malware":0,"open":0,"unverified":0,"waiting":0},
				"actions_resolved":[],"actions_still_open":[],"actions_introduced":[],"is_current_sequence":true,"console_url":"https://app.patkp.com/source/` + srcUUID + `"
			}`))
		case "/v1/triage/markers":
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"marker_id":"` + markerUUID + `","status":"received","review_url":"https://app.patkp.com/#/proj/suppressions/` + markerUUID + `"}`))
		case "/v1/triage/markers/" + markerUUID + "/withdraw":
			_, _ = w.Write([]byte(`{"status":"ok","marker_id":"` + markerUUID + `","state":"removed","version":3}`))
		case "/v1/triage/actions/" + actRef + "/work-link":
			_, _ = w.Write([]byte(`{"status":"ok","work_link":{"id":"c1b2c3d4-0000-4000-8000-000000000001","kind":"pr","url":"https://github.com/org/repo/pull/412","label":"PR #412","created_at":"2026-12-28T10:00:00Z"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srvHTTP.Close()
	ca := writeServerCA(t, srvHTTP)

	srv := NewServer(env, Options{
		APIOrigin:    srvHTTP.URL,
		IngestOrigin: srvHTTP.URL,
		AlertOrigin:  srvHTTP.URL,
		CAFile:       ca,
		Version:      "v0.1-test",
	}, nil)

	pushReq, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{
			"name":      "patchkeep_push",
			"arguments": map[string]any{"name": "demo/svc", "repo_dir": repoDir},
		},
	})
	previewReq, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{
			"name":      "patchkeep_scan_preview",
			"arguments": map[string]any{"repo_dir": repoDir},
		},
	})
	triageReq, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 6, "method": "tools/call",
		"params": map[string]any{
			"name": "patchkeep_triage_mark",
			"arguments": map[string]any{
				"direction":  "suppress",
				"class":      "mitigated",
				"reason":     "config_control",
				"note":       "VIPS_BLOCK_UNTRUSTED=1",
				"source_ids": []string{srcUUID},
				"targets":    []map[string]any{{"advisory_id": "CVE-2026-0001", "ecosystem": "pypi", "package_name": "pyvips"}},
			},
		},
	})

	resps, stderr := runRPC(t, srv,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		string(previewReq),
		string(pushReq),
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"patchkeep_get_config","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"patchkeep_verify_run","arguments":{"run_id":"`+runUUID+`"}}}`,
		string(triageReq),
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"patchkeep_triage_work_link","arguments":{"action_ref":"`+actRef+`","kind":"pr","url":"https://github.com/org/repo/pull/412","label":"PR #412"}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"patchkeep_triage_withdraw","arguments":{"marker_id":"`+markerUUID+`"}}}`,
	)

	if len(resps) != 8 {
		t.Fatalf("got %d responses, want 8", len(resps))
	}
	// Full-loop key sees all 14 tools!
	allTools := toolNamesFromListResp(t, resps[0])
	if len(allTools) != 14 {
		t.Fatalf("full-loop key exposed %d tools, want 14: %v", len(allTools), allTools)
	}

	// Verify scan_preview never leaks private package names.
	previewBytes, _ := json.Marshal(resps[1].Result)
	if strings.Contains(string(previewBytes), "@acme/internal") {
		t.Fatalf("patchkeep_scan_preview leaked private package name: %s", string(previewBytes))
	}

	// Verify patchkeep_push fail-closed --keep-local-held privacy guard:
	// public package `lodash` uploaded, private `@acme/internal` NEVER uploaded or returned!
	if !strings.Contains(uploadedBody, "lodash") || strings.Contains(uploadedBody, "@acme/internal") {
		t.Fatalf("patchkeep_push failed privacy guard! uploaded=%s", uploadedBody)
	}
	pushBytes, _ := json.Marshal(resps[2].Result)
	if strings.Contains(string(pushBytes), "@acme/internal") || strings.Contains(string(pushBytes), apiKey) {
		t.Fatalf("patchkeep_push result leaked private package or API key: %s", string(pushBytes))
	}

	// Verify patchkeep_get_config exposes gui_required_changes notes directly to LLM!
	cfgBytes, _ := json.Marshal(resps[3].Result)
	if !strings.Contains(string(cfgBytes), "gui_required_changes") || !strings.Contains(string(cfgBytes), "Edit alert triggers in Console.") {
		t.Fatalf("patchkeep_get_config missing gui_required_changes: %s", string(cfgBytes))
	}

	// Verify verify_run, triage_mark, triage_work_link, triage_withdraw all succeeded with isError=false.
	for _, idx := range []int{4, 5, 6, 7} {
		b, _ := json.Marshal(resps[idx].Result)
		var tr mcpToolResult
		if err := json.Unmarshal(b, &tr); err != nil || tr.IsError {
			t.Fatalf("resp[%d] unexpected error result: %s", idx, string(b))
		}
	}
	withdrawBytes, _ := json.Marshal(resps[7].Result)
	var withdrawTR mcpToolResult
	if err := json.Unmarshal(withdrawBytes, &withdrawTR); err != nil || len(withdrawTR.Content) == 0 {
		t.Fatalf("triage_withdraw result decode failed: %s", string(withdrawBytes))
	}
	var wResp agentwire.TriageWithdrawResponse
	if err := agentwire.DecodeStrict([]byte(withdrawTR.Content[0].Text), &wResp); err != nil || wResp.Version != 3 || wResp.State != "removed" {
		t.Fatalf("triage_withdraw strict decode failed: %+v (%v) text=%s", wResp, err, withdrawTR.Content[0].Text)
	}

	// Verify ZERO secrets or package names in stderr!
	if strings.Contains(stderr, apiKey) || strings.Contains(stderr, "@acme/internal") || strings.Contains(stderr, "lodash") {
		t.Fatalf("stderr leaked token or package name: %q", stderr)
	}
}

func TestMCPNoInternalIDsInToolDefinitionsOrHelp(t *testing.T) {
	forbiddenRe := regexp.MustCompile(`\b[A-Z]{2,4}-[0-9]{2,}\b|PatchKeep[a-z]+|\bmvp\b`)
	for _, td := range allToolDefinitions() {
		if m := forbiddenRe.FindString(td.Description); m != "" {
			t.Errorf("tool %s description leaked internal ID %q: %q", td.Name, m, td.Description)
		}
	}
	var helpBuf bytes.Buffer
	writeMCPHelp(&helpBuf)
	if m := forbiddenRe.FindString(helpBuf.String()); m != "" {
		t.Errorf("mcp help leaked internal ID %q", m)
	}
}

func TestMCPNotificationsTransientKeySelfFallbackSourceVerifyAndOversizedFrame(t *testing.T) {
	apiKey := testAPIKey(0xD3)
	env := testEnv(map[string]string{"PATKP_API_KEY": apiKey})
	const srcUUID = "a1b2c3d4-0000-4000-8000-000000000088"
	const runUUID = "550e8400-e29b-41d4-a716-446655440088"

	// 1. Transient KeySelf + IngestCheck 503 is NOT permanently cached; second tools/list retries and succeeds,
	//    and source-scoped summary:read exposes + runs patchkeep_verify_run via claim fallback.
	var keySelfCalls atomic.Int32
	var claimCalled atomic.Bool
	srvHTTP := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/key/self":
			if keySelfCalls.Add(1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"status":"unavailable"}`))
				return
			}
			_, _ = w.Write([]byte(`{"schema":"patchkeep.key_self.v1","status":"ok","key_prefix":"pk_api_src","scope_kind":"source","target_source_id":"` + srcUUID + `","grants":["summary:read"]}`))
		case "/v1/ingest/check":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/v1/alerts/sources/" + srcUUID + "/claims/" + runUUID:
			claimCalled.Store(true)
			_, _ = w.Write([]byte(`{
				"schema":"patchkeep.claim.v1","claim_id":"` + runUUID + `","source_id":"` + srcUUID + `",
				"sequence":100,"state":"ready","committed_at":"2026-12-28T10:00:00Z","evaluated_at":"2026-12-28T10:00:05Z",
				"retry_after_seconds":0,"summary":{"urgent":0,"exploited":0,"malware":0,"open":0,"unverified":0,"waiting":0},
				"freshness":{"feeds_healthy":true,"partial_gap":false,"waiting_groups":0},"console_url":"https://app.patkp.com/source/` + srcUUID + `"
			}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srvHTTP.Close()
	ca := writeServerCA(t, srvHTTP)

	srv := NewServer(env, Options{
		APIOrigin:    srvHTTP.URL,
		IngestOrigin: srvHTTP.URL,
		AlertOrigin:  srvHTTP.URL,
		CAFile:       ca,
		Version:      "v0.1-test",
	}, nil)

	// Notification initialize (no id) -> no response; explicit "id": null ping -> MUST receive response!
	// Oversized frame (> 1 MiB) -> emits JSON-RPC -32700 and continues serving subsequent frames!
	oversized := `{"jsonrpc":"2.0","id":99,"method":"ping","params":"` + strings.Repeat("a", maxRPCMessageBytes+128) + `"}`
	resps, _ := runRPC(t, srv,
		`{"jsonrpc":"2.0","method":"initialize","params":{"protocolVersion":"2024-11-05"}}`,
		`{"jsonrpc":"2.0","id":null,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"patchkeep_verify_run","arguments":{"run_id":"`+runUUID+`"}}}`,
		oversized,
		`{"jsonrpc":"2.0","id":3,"method":"ping"}`,
	)

	// Expected 5 responses: id=null ping, id=1 tools/list, id=2 verify_run, -32700 oversized, id=3 ping.
	// (Notification initialize produced 0 responses.)
	if len(resps) != 5 {
		t.Fatalf("got %d responses, want 5: %+v", len(resps), resps)
	}
	if string(resps[0].ID) != "null" || resps[0].Error != nil {
		t.Fatalf("explicit id:null ping did not receive valid response: %+v", resps[0])
	}
	// First call was initialize (transient 503), so tools/list retried KeySelf and succeeded with source-scoped summary:read!
	tools := toolNamesFromListResp(t, resps[1])
	want := []string{"patchkeep_auth_check", "patchkeep_scan_preview", "patchkeep_verify_run"}
	if strings.Join(tools, ",") != strings.Join(want, ",") {
		t.Fatalf("source-scoped summary:read tools mismatch:\ngot:  %v\nwant: %v", tools, want)
	}
	// patchkeep_verify_run succeeded via claim fallback!
	vb, _ := json.Marshal(resps[2].Result)
	var tr mcpToolResult
	if err := json.Unmarshal(vb, &tr); err != nil || tr.IsError || !claimCalled.Load() {
		t.Fatalf("source-scoped summary:read verify_run failed: tr=%+v claimCalled=%v", tr, claimCalled.Load())
	}
	// Oversized frame emitted JSON-RPC -32700 without crashing the loop, and id=3 ping succeeded after it!
	if resps[3].Error == nil || resps[3].Error.Code != -32700 {
		t.Fatalf("oversized frame expected -32700 error, got: %+v", resps[3])
	}
	if string(resps[4].ID) != "3" || resps[4].Error != nil {
		t.Fatalf("post-oversized ping failed: %+v", resps[4])
	}
}
