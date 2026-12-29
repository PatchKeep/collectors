package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PatchKeep/collectors/internal/agentwire"
)

func withFastAPITests(t *testing.T) {
	t.Helper()
	prevSleep := apiSleepFn
	prevJitter := apiJitterFn
	apiSleepFn = func(ctx context.Context, _ time.Duration) bool { return ctx.Err() == nil }
	apiJitterFn = func(d time.Duration) time.Duration { return d }
	t.Cleanup(func() {
		apiSleepFn = prevSleep
		apiJitterFn = prevJitter
	})
}

func TestAPIClientErrorClassificationAndRetry429(t *testing.T) {
	withFastAPITests(t)

	apiKey := testIngestAPIKey(0xC1)
	env := testEnvMap(map[string]string{"PATKP_API_KEY": apiKey})

	// 1. 429 retry-after backoff succeeds on attempt 2.
	var hits atomic.Int32
	srv429 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+apiKey {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if hits.Add(1) == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"status":"rate_limited"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"schema":"patchkeep.key_self.v1",
			"status":"ok",
			"key_prefix":"pk_api_test01",
			"scope_kind":"project",
			"target_source_id":null,
			"grants":["risk:read","config:read"]
		}`))
	}))
	defer srv429.Close()
	ca := writeTestServerCA(t, srv429)

	cli, err := NewAPIClient(env, APIClientOptions{APIOrigin: srv429.URL, CAFile: ca})
	if err != nil {
		t.Fatalf("NewAPIClient: %v", err)
	}
	ks, err := cli.KeySelf(context.Background())
	if err != nil {
		t.Fatalf("KeySelf after 429 retry failed: %v", err)
	}
	if hits.Load() != 2 || !ks.HasGrant(agentwire.GrantRiskRead) {
		t.Fatalf("expected 2 attempts with risk:read, got hits=%d ks=%+v", hits.Load(), ks)
	}

	// 2. Typed HTTP error responses: 401, 403 missing_grant, 403 gui_required, 404 action_not_found, 409 ambiguous_run_id, 503.
	errCases := []struct {
		name       string
		status     int
		body       string
		wantExit   int
		wantSubstr string
	}{
		{"401", http.StatusUnauthorized, `{"status":"unauthorized"}`, ExitAuthFailure, "401"},
		{"403_missing_grant", http.StatusForbidden, `{"status":"missing_grant","required_grant":"config:read"}`, ExitAuthzFailure, "config:read"},
		{"403_gui_required", http.StatusForbidden, `{"status":"gui_required","operation":"modify_project_config","note":"Use Console","console_url":"https://app.patkp.com/#/p/alerting"}`, ExitAuthzFailure, "https://app.patkp.com/#/p/alerting"},
		{"404_action_not_found", http.StatusNotFound, `{"status":"action_not_found"}`, ExitVerificationFailed, "action_not_found"},
		{"409_ambiguous_run_id", http.StatusConflict, `{"status":"ambiguous_run_id","matches":[{"source_id":"11111111-1111-4111-8111-111111111111","external_key":"ci/v1/a"}]}`, ExitConflict, "ci/v1/a"},
		{"500_internal_error", http.StatusInternalServerError, `{"status":"internal_error"}`, ExitError, "do not loop retries"},
		{"503_timeout", http.StatusServiceUnavailable, `{"status":"timeout"}`, ExitRetryable, "HTTP 503 timeout"},
		{"503_unavailable", http.StatusServiceUnavailable, `{"status":"unavailable"}`, ExitRetryable, "HTTP 503"},
	}
	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			c, err := NewAPIClient(env, APIClientOptions{APIOrigin: srv.URL, CAFile: writeTestServerCA(t, srv)})
			if err != nil {
				t.Fatalf("NewAPIClient: %v", err)
			}
			_, err = c.Config(context.Background())
			if err == nil {
				t.Fatalf("%s: expected error", tc.name)
			}
			code, _, _ := classifyExitCode(err)
			if code != tc.wantExit {
				t.Fatalf("%s: exit=%d want %d (err=%v)", tc.name, code, tc.wantExit, err)
			}
			if !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Fatalf("%s: err %q missing %q", tc.name, err.Error(), tc.wantSubstr)
			}
		})
	}
}

func TestAuthTestRequireGrantAndAPIFallback(t *testing.T) {
	apiKey := testIngestAPIKey(0xC2)
	env := testEnvMap(map[string]string{"PATKP_API_KEY": apiKey})

	apiSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/key/self" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"schema":"patchkeep.key_self.v1",
			"status":"ok",
			"key_prefix":"pk_api_7x9Km2",
			"scope_kind":"project",
			"target_source_id":null,
			"grants":["ingest:write","risk:read"],
			"expires_at":"2027-03-28T00:00:00Z"
		}`))
	}))
	defer apiSrv.Close()
	ca := writeTestServerCA(t, apiSrv)

	// Satisfied --require-grant -> exit 0.
	var out, errOut bytes.Buffer
	code := AuthMain(context.Background(), []string{
		"test", "--api-url", apiSrv.URL, "--ca", ca,
		"--require-grant", "ingest:write,risk:read", "--json",
	}, &out, &errOut, env)
	if code != ExitSuccess {
		t.Fatalf("auth test satisfied grants exit=%d stderr=%q stdout=%s", code, errOut.String(), out.String())
	}
	var rep AuthTestReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil || !rep.OK || rep.KeyPrefix != "pk_api_7x9Km2" {
		t.Fatalf("unexpected auth report: %+v (%v)", rep, err)
	}

	// Missing --require-grant -> exit 5 (ExitAuthzFailure).
	out.Reset()
	errOut.Reset()
	code = AuthMain(context.Background(), []string{
		"test", "--api-url", apiSrv.URL, "--ca", ca,
		"--require-grant", "risk:read", "--require-grant", "triage:mark", "--json",
	}, &out, &errOut, env)
	if code != ExitAuthzFailure {
		t.Fatalf("auth test missing grant exit=%d want %d (stdout=%s)", code, ExitAuthzFailure, out.String())
	}
	if !strings.Contains(out.String(), "triage:mark") {
		t.Fatalf("missing grant output did not name triage:mark: %s", out.String())
	}

	// Fallback to POST /v1/ingest/check when --api-url returns 503 and --url is healthy.
	downAPI := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer downAPI.Close()
	upIngest := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/v1/ingest/check" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"ok","key_prefix":"pk_api_fb0001","scope_kind":"project","grants":["ingest:write"]}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer upIngest.Close()
	// Combine both CAs into one temp PEM bundle.
	ca1, _ := io.ReadAll(strings.NewReader(mustReadFile(t, writeTestServerCA(t, downAPI))))
	ca2, _ := io.ReadAll(strings.NewReader(mustReadFile(t, writeTestServerCA(t, upIngest))))
	comboCA := t.TempDir() + "/combo.pem"
	writeFile0600(t, comboCA, append(ca1, ca2...))

	out.Reset()
	errOut.Reset()
	code = AuthMain(context.Background(), []string{
		"test", "--api-url", downAPI.URL, "--url", upIngest.URL, "--ca", comboCA, "--json",
	}, &out, &errOut, env)
	if code != ExitSuccess {
		t.Fatalf("auth test fallback exit=%d stderr=%q stdout=%s", code, errOut.String(), out.String())
	}
	if !strings.Contains(out.String(), "pk_api_fb0001") {
		t.Fatalf("auth test fallback response missing key_prefix: %s", out.String())
	}
}

func TestAgentReadCommandsConfigSourcesRiskFindingPackages(t *testing.T) {
	apiKey := testIngestAPIKey(0xC3)
	env := testEnvMap(map[string]string{"PATKP_API_KEY": apiKey})
	const findingUUID = "11111111-1111-4111-8111-111111111111"

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/agent/config":
			_, _ = w.Write([]byte(`{
				"schema":"patchkeep.agent_config.v1",
				"project":{"id":"22222222-2222-4222-8222-222222222222","name":"Demo","alert_threshold":7.5,"alert_kev_any_score":true,"alert_malware_any_score":true,"alert_triggers_updated_at":null},
				"watchlist":["nginx"],
				"alerting":{"verified_email_count":1,"detailed_email_count":1,"redacted_email_count":0,"has_active_alert_path":true,"webhooks":[]},
				"api_keys":{"active_count":1,"cap":100,"keys":[]},
				"sources_policy":{"active_count":2,"cap":500,"ignored_external_keys_count":0,"placements":[]},
				"gui_required_changes":[{"area":"alerting","operations":["edit_recipients"],"note":"Edit alert recipients in Console.","console_url":"https://app.patkp.com/#/22222222-2222-4222-8222-222222222222/alerting"}],
				"future_additive_field":"ignored_safely",
				"as_of":"2026-12-28T10:00:00Z"
			}`))
		case "/v1/agent/sources":
			if r.URL.Query().Get("sync_group") != "prod-cluster" {
				t.Errorf("unexpected sync_group=%q", r.URL.Query().Get("sync_group"))
			}
			_, _ = w.Write([]byte(`{
				"schema":"patchkeep.agent_sources.v1",
				"sources":[{"source_id":"33333333-3333-4333-8333-333333333333","external_key":"ci/v1/api","sync_group":"prod-cluster","scope_key":null,"name":"api","workload_class":"repo","cadence_mode":"on_deploy","coverage_scope":"app_only","evidence_level":null,"placement":{},"host_runtime":{"running_kernel":"6.8.0-55-generic","reboot_required":true},"last_observed_at":null,"last_changed_at":null,"evaluated_at":null,"stale":false,"drop_flagged":false,"counts":{"urgent":1,"exploited":0,"malware":0,"open":2,"unverified":0,"waiting":0}}],
				"total":1,"truncated":false
			}`))
		case "/v1/agent/actions":
			if r.URL.Query().Get("level") != "urgent" || r.URL.Query().Get("include_suppressed") != "true" {
				t.Errorf("unexpected actions query: %s", r.URL.RawQuery)
			}
			_, _ = w.Write([]byte(`{
				"schema":"patchkeep.agent_actions.v1",
				"project":{"id":"22222222-2222-4222-8222-222222222222","name":"Demo","alert_threshold":7.5,"alert_kev_any_score":true,"alert_malware_any_score":true},
				"as_of":"2026-12-28T10:00:00Z",
				"alert_threshold":7.5,
				"status_notes":["All feeds healthy"],
				"actions":[
					{"action_ref":"pk-act-0123456789abcdef","action":"upgrade","state":"open","ecosystem":"pypi","package":"starlette","installed":"0.37.2","upgrade_to":"1.3.1","major_upgrade":true,"urgent":true,"priority_escalated":false,"exploitation_reported":false,"malware":false,"highest_score":8.2,"worst_flaw":"CWE-400","flaw_types":["CWE-400"],"sources":[],"work_links":[],"findings":[]},
					{"action_ref":"pk-act-fedcba9876543210","action":"review","state":"open","ecosystem":"deb-ubuntu-24.04","package":"imagemagick","installed":"8:6.9.12.98+dfsg1-5.2build2","upgrade_to":null,"pro_fixed":["8:6.9.12.98+dfsg1-5.2ubuntu0.1~esm1"],"major_upgrade":false,"urgent":true,"priority_escalated":false,"exploitation_reported":false,"malware":false,"highest_score":9.8,"worst_flaw":"CWE-119","flaw_types":["CWE-119"],"sources":[],"work_links":[],"findings":[]}
				],
				"pinned_automation":[],"pending_proposals":[],"already_mitigated":[],"waiting_groups":[],
				"gui_notes":[{"kind":"pending_proposal","summary":"Review proposal in Console","console_url":"https://app.patkp.com/#/demo/suppressions"}],
				"next_cursor":null
			}`))
		case "/v1/agent/findings/" + findingUUID:
			_, _ = w.Write([]byte(`{
				"schema":"patchkeep.agent_finding.v1",
				"finding_id":"11111111-1111-4111-8111-111111111111",
				"advisory_id":"GHSA-test-0001",
				"advisory":"CVE-2026-0001",
				"cve_id":"CVE-2026-0001",
				"aliases":["GHSA-test-0001"],
				"ecosystem":"pypi","package":"starlette","installed":"0.37.2",
				"state":"open","urgency":"urgent","reason":"score",
				"score":8.2,"score_source":"nvd","exploited":false,"malware":false,
				"fixed":["1.3.1"],"pro_fixed":[],"vendor_severity":null,
				"coverage_limits":[],"summary":"DoS","cwes":["CWE-400"],"latest":"1.3.1",
				"occurrences":[],"suppression_history":[],
				"console_url":"https://app.patkp.com/#/demo/findings/11111111-1111-4111-8111-111111111111",
				"as_of":"2026-12-28T10:00:00Z"
			}`))
		case "/v1/agent/packages":
			if r.URL.Query().Get("name") == "imagemagick" {
				_, _ = w.Write([]byte(`{
					"schema":"patchkeep.agent_package.v1",
					"ecosystem":"deb-ubuntu-24.04","name":"imagemagick",
					"installed":[{"version":"8:6.9.12.98+dfsg1-5.2build2","sources":["33333333-3333-4333-8333-333333333333"]}],
					"open_findings_count":4,"urgent_findings_count":1,
					"target_fix":null,"pro_fixed":["8:6.9.12.98+dfsg1-5.2ubuntu0.1~esm1"],"latest_release":null,"latest_prerelease":null,
					"stops":[{"kind":"pro_fix","version":"8:6.9.12.98+dfsg1-5.2ubuntu0.1~esm1","clean":true,"affecting_advisories":[]}],
					"coverage":"covered","as_of":"2026-12-28T10:00:00Z"
				}`))
				return
			}
			if r.URL.Query().Get("ecosystem") != "pypi" || r.URL.Query().Get("name") != "starlette" {
				t.Errorf("unexpected packages query: %s", r.URL.RawQuery)
			}
			_, _ = w.Write([]byte(`{
				"schema":"patchkeep.agent_package.v1",
				"ecosystem":"pypi","name":"starlette",
				"installed":[{"version":"0.37.2","sources":["33333333-3333-4333-8333-333333333333"]}],
				"open_findings_count":2,"urgent_findings_count":1,
				"target_fix":"1.3.1","pro_fixed":[],"latest_release":"1.3.1","latest_prerelease":null,
				"stops":[{"kind":"target_fix","version":"1.3.1","clean":true,"affecting_advisories":[]}],
				"coverage":"covered","as_of":"2026-12-28T10:00:00Z"
			}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	ca := writeTestServerCA(t, srv)

	// config (text + json)
	var out, errOut bytes.Buffer
	if code := ConfigMain(context.Background(), []string{"--api-url", srv.URL, "--ca", ca}, &out, &errOut, env); code != ExitSuccess {
		t.Fatalf("config exit=%d stderr=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "https://app.patkp.com/#/22222222-2222-4222-8222-222222222222/alerting") || !strings.Contains(out.String(), "watchlist: nginx") {
		t.Fatalf("config text missing console_url or watchlist: %s", out.String())
	}
	out.Reset()
	if code := ConfigMain(context.Background(), []string{"--api-url", srv.URL, "--ca", ca, "--json"}, &out, &errOut, env); code != ExitSuccess {
		t.Fatalf("config --json exit=%d", code)
	}
	var cfgResp agentwire.AgentConfigResponse
	if err := agentwire.DecodeStrict(out.Bytes(), &cfgResp); err != nil {
		t.Fatalf("config --json strict decode failed: %v", err)
	}

	// sources (text + json)
	out.Reset()
	if code := SourcesMain(context.Background(), []string{"--sync-group", "prod-cluster", "--api-url", srv.URL, "--ca", ca}, &out, &errOut, env); code != ExitSuccess {
		t.Fatalf("sources text exit=%d stderr=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "kernel=6.8.0-55-generic") || !strings.Contains(out.String(), "reboot_required=true") {
		t.Fatalf("sources text missing host_runtime: %s", out.String())
	}
	out.Reset()
	if code := SourcesMain(context.Background(), []string{"--sync-group", "prod-cluster", "--api-url", srv.URL, "--ca", ca, "--json"}, &out, &errOut, env); code != ExitSuccess {
		t.Fatalf("sources exit=%d stderr=%q", code, errOut.String())
	}
	var srcResp agentwire.AgentSourcesResponse
	if err := agentwire.DecodeStrict(out.Bytes(), &srcResp); err != nil || srcResp.Total != 1 || srcResp.Sources[0].HostRuntime == nil {
		t.Fatalf("sources decode failed: %+v (%v)", srcResp, err)
	}

	// risk
	out.Reset()
	if code := RiskMain(context.Background(), []string{"--urgent", "--include-suppressed", "--api-url", srv.URL, "--ca", ca}, &out, &errOut, env); code != ExitSuccess {
		t.Fatalf("risk exit=%d stderr=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "pk-act-0123456789abcdef") || !strings.Contains(out.String(), "Review proposal in Console") || !strings.Contains(out.String(), "(requires Ubuntu Pro)") {
		t.Fatalf("risk text output unexpected: %s", out.String())
	}

	// finding (positional before flags)
	out.Reset()
	if code := FindingMain(context.Background(), []string{findingUUID, "--api-url", srv.URL, "--ca", ca, "--json"}, &out, &errOut, env); code != ExitSuccess {
		t.Fatalf("finding exit=%d stderr=%q", code, errOut.String())
	}
	var findResp agentwire.AgentFindingResponse
	if err := agentwire.DecodeStrict(out.Bytes(), &findResp); err != nil || findResp.Advisory != "CVE-2026-0001" {
		t.Fatalf("finding decode failed: %+v (%v)", findResp, err)
	}

	// packages (standard + Ubuntu Pro text)
	out.Reset()
	if code := PackagesMain(context.Background(), []string{"--ecosystem", "pypi", "--name", "starlette", "--api-url", srv.URL, "--ca", ca, "--json"}, &out, &errOut, env); code != ExitSuccess {
		t.Fatalf("packages exit=%d stderr=%q", code, errOut.String())
	}
	var pkgResp agentwire.AgentPackagesResponse
	if err := agentwire.DecodeStrict(out.Bytes(), &pkgResp); err != nil || len(pkgResp.Stops) != 1 || !pkgResp.Stops[0].Clean || pkgResp.OpenFindingsCount != 2 {
		t.Fatalf("packages decode failed: %+v (%v)", pkgResp, err)
	}
	out.Reset()
	if code := PackagesMain(context.Background(), []string{"--ecosystem", "deb-ubuntu-24.04", "--name", "imagemagick", "--api-url", srv.URL, "--ca", ca}, &out, &errOut, env); code != ExitSuccess {
		t.Fatalf("packages ubuntu pro text exit=%d stderr=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "open_findings:  4 (urgent=1)") || !strings.Contains(out.String(), "(requires Ubuntu Pro)") || !strings.Contains(out.String(), "stop [pro_fix]") {
		t.Fatalf("packages ubuntu pro text unexpected: %s", out.String())
	}
}

func TestVerifyPollingVerdictsFallbackAndTimeoutResume(t *testing.T) {
	withFastAPITests(t)

	apiKey := testIngestAPIKey(0xC4)
	env := testEnvMap(map[string]string{"PATKP_API_KEY": apiKey})
	const runUUID = "550e8400-e29b-41d4-a716-446655440000"
	const srcUUID = "a1b2c3d4-0000-4000-8000-000000000001"
	const actRef = "pk-act-9f3c12a8e4b071d2"

	// 1. risk:read polling: pending -> ready (verified_clean) -> exit 0.
	var pollCount atomic.Int32
	srvClean := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/key/self" {
			_, _ = w.Write([]byte(`{"schema":"patchkeep.key_self.v1","status":"ok","key_prefix":"pk_api_v1","scope_kind":"project","target_source_id":null,"grants":["risk:read"]}`))
			return
		}
		if r.URL.Path == "/v1/agent/runs/"+runUUID {
			if pollCount.Add(1) == 1 {
				_, _ = w.Write([]byte(`{
					"schema":"patchkeep.run_verification.v1","run_id":"` + runUUID + `","source_id":"` + srcUUID + `",
					"external_key":"ci/v1/api","source_name":"api","sequence":100,"state":"pending","verdict":"pending",
					"committed_at":"2026-12-28T10:00:00Z","evaluated_at":null,"retry_after_seconds":5,
					"evidence":{"feeds_healthy":true,"osv_ok":true,"partial_gap":false,"omitted_count":0,"coverage_scope":"app_only","evidence_level":null,"drop_flagged":false,"prev_component_count":10,"curr_component_count":10},
					"summary":{"urgent":0,"exploited":0,"malware":0,"open":0,"unverified":0,"waiting":0},
					"actions_resolved":[],"actions_still_open":[],"actions_introduced":[],"is_current_sequence":true,"console_url":"https://app.patkp.com/source/` + srcUUID + `"
				}`))
				return
			}
			_, _ = w.Write([]byte(`{
				"schema":"patchkeep.run_verification.v1","run_id":"` + runUUID + `","source_id":"` + srcUUID + `",
				"external_key":"ci/v1/api","source_name":"api","sequence":100,"state":"ready","verdict":"verified_clean",
				"committed_at":"2026-12-28T10:00:00Z","evaluated_at":"2026-12-28T10:00:05Z","retry_after_seconds":0,
				"evidence":{"feeds_healthy":true,"osv_ok":true,"partial_gap":false,"omitted_count":0,"coverage_scope":"app_only","evidence_level":null,"drop_flagged":false,"prev_component_count":10,"curr_component_count":10},
				"summary":{"urgent":0,"exploited":0,"malware":0,"open":0,"unverified":0,"waiting":0},
				"actions_resolved":[{"action_ref":"` + actRef + `","ecosystem":"pypi","package":"starlette","installed":"0.37.2","state":"resolved","verified_fix":true,"cause":"inventory_update","cohort_incomplete":false,"remaining_sources":[]}],
				"actions_still_open":[],"actions_introduced":[],"is_current_sequence":true,"console_url":"https://app.patkp.com/source/` + srcUUID + `"
			}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srvClean.Close()

	var out, errOut bytes.Buffer
	code := VerifyMain(context.Background(), []string{
		"--run", runUUID, "--external-key", "ci/v1/api", "--action", actRef, "--wait",
		"--api-url", srvClean.URL, "--ca", writeTestServerCA(t, srvClean), "--json",
	}, &out, &errOut, env)
	if code != ExitSuccess || pollCount.Load() != 2 {
		t.Fatalf("verify clean exit=%d polls=%d stderr=%q stdout=%s", code, pollCount.Load(), errOut.String(), out.String())
	}

	// 2. Failure verdicts -> ExitVerificationFailed (10).
	for _, verdict := range []string{"action_still_open", "unverified_fix", "incomplete_cohort", "regression_introduced"} {
		t.Run("verdict_"+verdict, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.URL.Path == "/v1/key/self" {
					_, _ = w.Write([]byte(`{"schema":"patchkeep.key_self.v1","status":"ok","key_prefix":"pk_api_v2","scope_kind":"project","target_source_id":null,"grants":["risk:read"]}`))
					return
				}
				_, _ = w.Write([]byte(`{
					"schema":"patchkeep.run_verification.v1","run_id":"` + runUUID + `","source_id":"` + srcUUID + `",
					"external_key":"ci/v1/api","source_name":"api","sequence":100,"state":"ready","verdict":"` + verdict + `",
					"committed_at":"2026-12-28T10:00:00Z","evaluated_at":"2026-12-28T10:00:05Z","retry_after_seconds":0,
					"evidence":{"feeds_healthy":true,"osv_ok":true,"partial_gap":false,"omitted_count":0,"coverage_scope":"app_only","evidence_level":null,"drop_flagged":false,"prev_component_count":10,"curr_component_count":10},
					"summary":{"urgent":1,"exploited":0,"malware":0,"open":1,"unverified":0,"waiting":0},
					"actions_resolved":[],"actions_still_open":[],"actions_introduced":[],"is_current_sequence":true,"console_url":"https://app.patkp.com/source/` + srcUUID + `"
				}`))
			}))
			defer srv.Close()
			var o, eo bytes.Buffer
			c := VerifyMain(context.Background(), []string{
				"--run", runUUID, "--api-url", srv.URL, "--ca", writeTestServerCA(t, srv),
			}, &o, &eo, env)
			if c != ExitVerificationFailed {
				t.Fatalf("verdict %s: exit=%d want %d", verdict, c, ExitVerificationFailed)
			}
		})
	}

	// 3. Timeout while pending -> exit 6 + exact resume command preserving all flags!
	srvPending := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/key/self" {
			_, _ = w.Write([]byte(`{"schema":"patchkeep.key_self.v1","status":"ok","key_prefix":"pk_api_v3","scope_kind":"project","target_source_id":null,"grants":["risk:read"]}`))
			return
		}
		_, _ = w.Write([]byte(`{
			"schema":"patchkeep.run_verification.v1","run_id":"` + runUUID + `","source_id":"` + srcUUID + `",
			"external_key":"ci/v1/api","source_name":"api","sequence":100,"state":"pending","verdict":"pending",
			"committed_at":"2026-12-28T10:00:00Z","evaluated_at":null,"retry_after_seconds":10,
			"evidence":{"feeds_healthy":true,"osv_ok":true,"partial_gap":false,"omitted_count":0,"coverage_scope":"app_only","evidence_level":null,"drop_flagged":false,"prev_component_count":10,"curr_component_count":10},
			"summary":{"urgent":0,"exploited":0,"malware":0,"open":0,"unverified":0,"waiting":0},
			"actions_resolved":[],"actions_still_open":[],"actions_introduced":[],"is_current_sequence":true,"console_url":"https://app.patkp.com/source/` + srcUUID + `"
		}`))
	}))
	defer srvPending.Close()

	out.Reset()
	errOut.Reset()
	code = VerifyMain(context.Background(), []string{
		"--run", runUUID, "--external-key", "ci/v1/api", "--source-id", srcUUID, "--action", actRef,
		"--fail-on", "urgent,regression", "--allow-partial", "--wait", "--timeout", "5s",
		"--api-url", srvPending.URL, "--ca", writeTestServerCA(t, srvPending),
	}, &out, &errOut, env)
	if code != ExitRetryable {
		t.Fatalf("pending timeout exit=%d want %d (stderr=%q)", code, ExitRetryable, errOut.String())
	}
	wantResume := "patkp verify --run " + runUUID + " --wait --external-key ci/v1/api --source-id " + srcUUID + " --action " + actRef + " --fail-on regression,urgent --allow-partial"
	if !strings.Contains(errOut.String(), wantResume) {
		t.Fatalf("stderr missing exact resume command:\ngot:  %s\nwant: %s", errOut.String(), wantResume)
	}

	// 4. Source-scoped summary:read fallback to GET /v1/alerts/sources/{source_id}/claims/{run_id}.
	var claimCalled atomic.Bool
	srvFallback := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/key/self":
			_, _ = w.Write([]byte(`{"schema":"patchkeep.key_self.v1","status":"ok","key_prefix":"pk_api_src","scope_kind":"source","target_source_id":"` + srcUUID + `","grants":["summary:read"]}`))
		case "/v1/alerts/sources/" + srcUUID + "/claims/" + runUUID:
			claimCalled.Store(true)
			_, _ = w.Write([]byte(`{
				"schema":"patchkeep.claim.v1","claim_id":"` + runUUID + `","source_id":"` + srcUUID + `",
				"sequence":100,"state":"ready","committed_at":"2026-12-28T10:00:00Z","evaluated_at":"2026-12-28T10:00:05Z",
				"retry_after_seconds":0,"summary":{"urgent":0,"exploited":0,"malware":0,"open":1,"unverified":0,"waiting":0},
				"freshness":{"feeds_healthy":true,"partial_gap":false,"waiting_groups":0},"console_url":"https://app.patkp.com/source/` + srcUUID + `"
			}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srvFallback.Close()
	fbCA := writeTestServerCA(t, srvFallback)

	out.Reset()
	errOut.Reset()
	code = VerifyMain(context.Background(), []string{
		"--run", runUUID, "--fail-on", "urgent", "--api-url", srvFallback.URL, "--alert-url", srvFallback.URL, "--ca", fbCA, "--json",
	}, &out, &errOut, env)
	if code != ExitSuccess || !claimCalled.Load() {
		t.Fatalf("source-scoped summary:read fallback exit=%d called=%v stderr=%q", code, claimCalled.Load(), errOut.String())
	}

	// Same key requesting --fail-on regression must fail fast with exit 5 (ExitAuthzFailure).
	claimCalled.Store(false)
	out.Reset()
	errOut.Reset()
	code = VerifyMain(context.Background(), []string{
		"--run", runUUID, "--fail-on", "regression", "--api-url", srvFallback.URL, "--alert-url", srvFallback.URL, "--ca", fbCA,
	}, &out, &errOut, env)
	if code != ExitAuthzFailure || claimCalled.Load() {
		t.Fatalf("summary:read with --fail-on regression exit=%d want %d (claimCalled=%v)", code, ExitAuthzFailure, claimCalled.Load())
	}
}

func TestPushWaitPreflightRefusalAndVerification(t *testing.T) {
	withFastAPITests(t)

	repoDir := setupSimpleNpmRepo(t, false)
	apiKey := testIngestAPIKey(0xC5)
	env := testEnvMap(map[string]string{"PATKP_API_KEY": apiKey})
	const runUUID = "550e8400-e29b-41d4-a716-446655440011"
	const srcUUID = "a1b2c3d4-0000-4000-8000-000000000002"

	// 1. Project-scoped summary:read without risk:read MUST fail fast BEFORE uploading (exit 5)!
	var ingestHits atomic.Int32
	srvNoRisk := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/key/self" {
			_, _ = w.Write([]byte(`{"schema":"patchkeep.key_self.v1","status":"ok","key_prefix":"pk_api_p1","scope_kind":"project","target_source_id":null,"grants":["ingest:write","summary:read"]}`))
			return
		}
		if r.URL.Path == "/v1/ingest" {
			ingestHits.Add(1)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srvNoRisk.Close()

	var out, errOut bytes.Buffer
	code := PushMain(context.Background(), []string{
		"--name", "production/api", "--repo", repoDir, "--ci", "--wait",
		"--url", srvNoRisk.URL, "--api-url", srvNoRisk.URL, "--ca", writeTestServerCA(t, srvNoRisk), "--json",
	}, &out, &errOut, env)
	if code != ExitAuthzFailure {
		t.Fatalf("push --wait preflight exit=%d want %d (stderr=%q)", code, ExitAuthzFailure, errOut.String())
	}
	if ingestHits.Load() != 0 {
		t.Fatalf("push --wait uploaded despite failing preflight! ingestHits=%d", ingestHits.Load())
	}

	// 2. Full-loop push --wait with drop_flagged -> uploads, then exits 10 (ExitVerificationFailed)!
	srvDrop := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/key/self":
			_, _ = w.Write([]byte(`{"schema":"patchkeep.key_self.v1","status":"ok","key_prefix":"pk_api_p2","scope_kind":"project","target_source_id":null,"grants":["ingest:write","risk:read"]}`))
		case "/v1/ingest":
			w.Header().Set("X-PK-Ingest-Status", "accepted")
			w.WriteHeader(http.StatusNoContent)
		case "/v1/agent/runs/" + runUUID:
			_, _ = w.Write([]byte(`{
				"schema":"patchkeep.run_verification.v1","run_id":"` + runUUID + `","source_id":"` + srcUUID + `",
				"external_key":"ci/v1/production/api","source_name":"production/api","sequence":100,"state":"ready","verdict":"unverified_fix",
				"committed_at":"2026-12-28T10:00:00Z","evaluated_at":"2026-12-28T10:00:05Z","retry_after_seconds":0,
				"evidence":{"feeds_healthy":true,"osv_ok":true,"partial_gap":false,"omitted_count":0,"coverage_scope":"app_only","evidence_level":null,"drop_flagged":true,"prev_component_count":40,"curr_component_count":1},
				"summary":{"urgent":0,"exploited":0,"malware":0,"open":0,"unverified":0,"waiting":0},
				"actions_resolved":[],"actions_still_open":[],"actions_introduced":[],"is_current_sequence":true,"console_url":"https://app.patkp.com/source/` + srcUUID + `"
			}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srvDrop.Close()

	out.Reset()
	errOut.Reset()
	code = PushMain(context.Background(), []string{
		"--name", "production/api", "--repo", repoDir, "--run-id", runUUID, "--ci", "--wait",
		"--url", srvDrop.URL, "--api-url", srvDrop.URL, "--ca", writeTestServerCA(t, srvDrop), "--json",
	}, &out, &errOut, env)
	if code != ExitVerificationFailed {
		t.Fatalf("push --wait drop_flagged exit=%d want %d (stderr=%q stdout=%s)", code, ExitVerificationFailed, errOut.String(), out.String())
	}
	var rec Receipt
	if err := json.Unmarshal(out.Bytes(), &rec); err != nil || rec.Verification == nil || !rec.Verification.Evidence.DropFlagged {
		t.Fatalf("push --wait receipt missing verification details: %+v (%v)", rec, err)
	}

	// 3. k8s sync --wait with missing risk:read grant MUST fail fast BEFORE cluster discovery or upload (exit 5)!
	out.Reset()
	errOut.Reset()
	code = K8sMain(context.Background(), []string{
		"sync", "--namespace", "default", "--wait",
		"--url", srvNoRisk.URL, "--api-url", srvNoRisk.URL, "--ca", writeTestServerCA(t, srvNoRisk), "--json",
	}, &out, &errOut, env)
	if code != ExitAuthzFailure {
		t.Fatalf("k8s sync --wait preflight exit=%d want %d (stderr=%q)", code, ExitAuthzFailure, errOut.String())
	}

	// 4. risk:read-only key (missing ingest:write) on push --wait MUST fail fast pre-upload with exit 5 and 0 uploads!
	var roIngestHits atomic.Int32
	srvRiskOnly := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/key/self" {
			_, _ = w.Write([]byte(`{"schema":"patchkeep.key_self.v1","status":"ok","key_prefix":"pk_api_ro","scope_kind":"project","target_source_id":null,"grants":["risk:read"]}`))
			return
		}
		if r.URL.Path == "/v1/ingest" {
			roIngestHits.Add(1)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srvRiskOnly.Close()

	out.Reset()
	errOut.Reset()
	code = PushMain(context.Background(), []string{
		"--name", "production/api", "--repo", repoDir, "--ci", "--wait",
		"--url", srvRiskOnly.URL, "--api-url", srvRiskOnly.URL, "--ca", writeTestServerCA(t, srvRiskOnly), "--json",
	}, &out, &errOut, env)
	if code != ExitAuthzFailure || roIngestHits.Load() != 0 {
		t.Fatalf("risk:read-only push --wait exit=%d uploads=%d want exit=%d uploads=0 (stderr=%q)", code, roIngestHits.Load(), ExitAuthzFailure, errOut.String())
	}
	if !strings.Contains(errOut.String(), "ingest:write") {
		t.Fatalf("expected missing ingest:write error, got: %q", errOut.String())
	}

	// 5. Source-scoped ingest:write + summary:read key on multi-target fleet k8s sync --wait MUST fail pre-upload with exit 5!
	srvSrcScoped := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/key/self" {
			_, _ = w.Write([]byte(`{"schema":"patchkeep.key_self.v1","status":"ok","key_prefix":"pk_api_ss","scope_kind":"source","target_source_id":"` + srcUUID + `","grants":["ingest:write","summary:read"]}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srvSrcScoped.Close()

	out.Reset()
	errOut.Reset()
	code = K8sMain(context.Background(), []string{
		"sync", "--namespace", "default", "--wait",
		"--url", srvSrcScoped.URL, "--api-url", srvSrcScoped.URL, "--ca", writeTestServerCA(t, srvSrcScoped), "--json",
	}, &out, &errOut, env)
	if code != ExitAuthzFailure {
		t.Fatalf("source-scoped fleet k8s sync --wait exit=%d want %d (stderr=%q)", code, ExitAuthzFailure, errOut.String())
	}
}

func TestVerifyFinalClampedPollAndFailClosedStates(t *testing.T) {
	withFastAPITests(t)

	apiKey := testIngestAPIKey(0xC7)
	env := testEnvMap(map[string]string{"PATKP_API_KEY": apiKey})
	const runUUID = "550e8400-e29b-41d4-a716-446655440077"
	const srcUUID = "a1b2c3d4-0000-4000-8000-000000000077"

	// 1. Agent-API final clamped sleep poll: timeout=5s < retry_after=10s -> Poll 1 pending -> clamped sleep -> Poll 2 ready -> exit 0!
	var polls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/key/self" {
			_, _ = w.Write([]byte(`{"schema":"patchkeep.key_self.v1","status":"ok","key_prefix":"pk_api_cl","scope_kind":"project","target_source_id":null,"grants":["risk:read"]}`))
			return
		}
		if polls.Add(1) == 1 {
			_, _ = w.Write([]byte(`{
				"schema":"patchkeep.run_verification.v1","run_id":"` + runUUID + `","source_id":"` + srcUUID + `",
				"external_key":"ci/v1/api","source_name":"api","sequence":100,"state":"pending","verdict":"pending",
				"committed_at":"2026-12-28T10:00:00Z","evaluated_at":null,"retry_after_seconds":10,
				"evidence":{"feeds_healthy":true,"osv_ok":true,"partial_gap":false,"omitted_count":0,"coverage_scope":"app_only","evidence_level":null,"drop_flagged":false,"prev_component_count":10,"curr_component_count":10},
				"summary":{"urgent":0,"exploited":0,"malware":0,"open":0,"unverified":0,"waiting":0},
				"actions_resolved":[],"actions_still_open":[],"actions_introduced":[],"is_current_sequence":true,"console_url":"https://app.patkp.com/source/` + srcUUID + `"
			}`))
			return
		}
		_, _ = w.Write([]byte(`{
			"schema":"patchkeep.run_verification.v1","run_id":"` + runUUID + `","source_id":"` + srcUUID + `",
			"external_key":"ci/v1/api","source_name":"api","sequence":100,"state":"ready","verdict":"verified_clean",
			"committed_at":"2026-12-28T10:00:00Z","evaluated_at":"2026-12-28T10:00:05Z","retry_after_seconds":0,
			"evidence":{"feeds_healthy":true,"osv_ok":true,"partial_gap":false,"omitted_count":0,"coverage_scope":"app_only","evidence_level":null,"drop_flagged":false,"prev_component_count":10,"curr_component_count":10},
			"summary":{"urgent":0,"exploited":0,"malware":0,"open":0,"unverified":0,"waiting":0},
			"actions_resolved":[],"actions_still_open":[],"actions_introduced":[],"is_current_sequence":true,"console_url":"https://app.patkp.com/source/` + srcUUID + `"
		}`))
	}))
	defer srv.Close()

	var out, errOut bytes.Buffer
	code := VerifyMain(context.Background(), []string{
		"--run", runUUID, "--wait", "--timeout", "5s",
		"--api-url", srv.URL, "--ca", writeTestServerCA(t, srv), "--json",
	}, &out, &errOut, env)
	if code != ExitSuccess || polls.Load() != 2 {
		t.Fatalf("final clamped poll exit=%d polls=%d want exit=0 polls=2 (stderr=%q)", code, polls.Load(), errOut.String())
	}

	// 2. Fail-closed on unexpected verification state or nil claim.Summary when --fail-on is non-empty.
	resBadState := evaluateRunVerification(&agentwire.RunVerificationResponse{State: "unexpected_state", Verdict: "verified_clean"}, VerifyOptions{})
	if resBadState.Passed || resBadState.ExitCode != ExitVerificationFailed {
		t.Fatalf("unexpected verification state did not fail closed: %+v", resBadState)
	}
	resBadClaimState := evaluateClaimStatus(&agentwire.ClaimStatusResponse{State: "unexpected_state"}, VerifyOptions{})
	if resBadClaimState.Passed || resBadClaimState.ExitCode != ExitVerificationFailed {
		t.Fatalf("unexpected claim state did not fail closed: %+v", resBadClaimState)
	}
	resNilSummary := evaluateClaimStatus(&agentwire.ClaimStatusResponse{State: "ready", Summary: nil}, VerifyOptions{FailOn: FailOnSet{"urgent": true}})
	if resNilSummary.Passed || resNilSummary.ExitCode != ExitVerificationFailed {
		t.Fatalf("nil claim.Summary with --fail-on urgent did not fail closed: %+v", resNilSummary)
	}

	// 3. Shared overall deadline across verifyTargetReceipts (2 targets both pending with expired deadline -> each gets 1 check, no second fresh timeout).
	var targetPolls atomic.Int32
	srvPend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetPolls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"schema":"patchkeep.run_verification.v1","run_id":"` + runUUID + `","source_id":"` + srcUUID + `",
			"external_key":"ci/v1/api","source_name":"api","sequence":100,"state":"pending","verdict":"pending",
			"committed_at":"2026-12-28T10:00:00Z","evaluated_at":null,"retry_after_seconds":10,
			"evidence":{"feeds_healthy":true,"osv_ok":true,"partial_gap":false,"omitted_count":0,"coverage_scope":"app_only","evidence_level":null,"drop_flagged":false,"prev_component_count":10,"curr_component_count":10},
			"summary":{"urgent":0,"exploited":0,"malware":0,"open":0,"unverified":0,"waiting":0},
			"actions_resolved":[],"actions_still_open":[],"actions_introduced":[],"is_current_sequence":true,"console_url":"https://app.patkp.com/source/` + srcUUID + `"
		}`))
	}))
	defer srvPend.Close()
	cli, err := NewAPIClient(env, APIClientOptions{APIOrigin: srvPend.URL, CAFile: writeTestServerCA(t, srvPend)})
	if err != nil {
		t.Fatalf("NewAPIClient: %v", err)
	}
	targets := []TargetReceipt{
		{Target: "k8s/v1/c/ns/d/a", Status: "ok", RunID: runUUID},
		{Target: "k8s/v1/c/ns/d/b", Status: "ok", RunID: runUUID},
	}
	var errBuf bytes.Buffer
	vc, _, _, _ := verifyTargetReceipts(context.Background(), "k8s sync", cli, VerifyPlan{Mode: VerifyModeAgentAPI}, targets, VerifyOptions{
		Wait:     true,
		Deadline: now().Add(-time.Second),
	}, &errBuf)
	if vc != ExitRetryable || targetPolls.Load() != 2 {
		t.Fatalf("shared deadline verifyTargetReceipts code=%d polls=%d want code=6 polls=2", vc, targetPolls.Load())
	}
}

func TestTriageCLISubcommandsAndLocalSecretPreCheck(t *testing.T) {
	apiKey := testIngestAPIKey(0xC6)
	env := testEnvMap(map[string]string{"PATKP_API_KEY": apiKey})
	const srcUUID = "a1b2c3d4-0000-4000-8000-000000000001"
	const markerUUID = "b1b2c3d4-0000-4000-8000-000000000009"
	const actRef = "pk-act-9f3c12a8e4b071d2"

	var sawIdem string
	var sawEscalateDir, sawEscalateClass string
	var sawWithdraw, sawWorkLink bool
	var secretHits atomic.Int32

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/triage/markers":
			raw, _ := io.ReadAll(r.Body)
			if agentwire.ContainsPossibleSecret(string(raw)) {
				secretHits.Add(1)
			}
			var req agentwire.TriageMarkerRequest
			_ = json.Unmarshal(raw, &req)
			if req.Direction == "escalate" {
				sawEscalateDir = req.Direction
				sawEscalateClass = req.Class
			} else {
				sawIdem = r.Header.Get("Idempotency-Key")
			}
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"marker_id":"` + markerUUID + `","status":"received","review_url":"https://app.patkp.com/#/proj/suppressions/` + markerUUID + `"}`))
		case "/v1/triage/markers/" + markerUUID + "/withdraw":
			sawWithdraw = true
			_, _ = w.Write([]byte(`{"status":"ok","marker_id":"` + markerUUID + `","state":"removed","version":3}`))
		case "/v1/agent/suppressions":
			_, _ = w.Write([]byte(`{"schema":"patchkeep.agent_suppressions.v1","markers":[],"as_of":"2026-12-28T10:00:00Z"}`))
		case "/v1/triage/actions/" + actRef + "/work-link":
			sawWorkLink = true
			_, _ = w.Write([]byte(`{"status":"ok","work_link":{"id":"c1b2c3d4-0000-4000-8000-000000000001","kind":"pr","url":"https://github.com/org/repo/pull/412","label":"PR #412","created_at":"2026-12-28T10:00:00Z"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	ca := writeTestServerCA(t, srv)

	// 1. Secret in --note MUST be refused locally BEFORE any network call!
	var out, errOut bytes.Buffer
	code := TriageMain(context.Background(), []string{
		"mark", "--direction", "suppress", "--class", "mitigated", "--reason", "config_control",
		"--note", "leaked token ghp_1234567890abcdefghij",
		"--source", srcUUID, "--advisory", "CVE-2026-0001", "--ecosystem", "pypi", "--package", "pyvips",
		"--url", srv.URL, "--ca", ca,
	}, &out, &errOut, env)
	if code != ExitInvalidArgs || secretHits.Load() != 0 {
		t.Fatalf("local secret pre-check failed: exit=%d secretHits=%d stderr=%q", code, secretHits.Load(), errOut.String())
	}

	// 2. Clean mark with Idempotency-Key succeeds.
	out.Reset()
	errOut.Reset()
	code = TriageMain(context.Background(), []string{
		"mark", "--direction", "suppress", "--class", "mitigated", "--reason", "config_control",
		"--note", "Mitigated via VIPS_BLOCK_UNTRUSTED=1", "--config-ref", "VIPS_BLOCK_UNTRUSTED=1",
		"--source", srcUUID, "--advisory", "CVE-2026-0001", "--ecosystem", "pypi", "--package", "pyvips",
		"--days", "14", "--idempotency-key", "idem-123",
		"--url", srv.URL, "--ca", ca, "--json",
	}, &out, &errOut, env)
	if code != ExitSuccess || sawIdem != "idem-123" {
		t.Fatalf("triage mark exit=%d idem=%q stderr=%q", code, sawIdem, errOut.String())
	}

	// 3. triage escalate sets direction=escalate, class=escalated.
	out.Reset()
	errOut.Reset()
	code = TriageMain(context.Background(), []string{
		"escalate", "--reason", "internet_exposed", "--note", "Public endpoint",
		"--source", srcUUID, "--advisory", "CVE-2026-0001", "--ecosystem", "pypi", "--package", "pyvips",
		"--url", srv.URL, "--ca", ca, "--json",
	}, &out, &errOut, env)
	if code != ExitSuccess || sawEscalateDir != "escalate" || sawEscalateClass != "escalated" {
		t.Fatalf("triage escalate exit=%d dir=%q class=%q stderr=%q", code, sawEscalateDir, sawEscalateClass, errOut.String())
	}

	// 4. triage withdraw
	out.Reset()
	errOut.Reset()
	code = TriageMain(context.Background(), []string{
		"withdraw", markerUUID, "--shorten-to", "2026-12-30T00:00:00Z",
		"--url", srv.URL, "--ca", ca, "--json",
	}, &out, &errOut, env)
	if code != ExitSuccess || !sawWithdraw {
		t.Fatalf("triage withdraw exit=%d saw=%v stderr=%q", code, sawWithdraw, errOut.String())
	}
	var wResp agentwire.TriageWithdrawResponse
	if err := agentwire.DecodeStrict(out.Bytes(), &wResp); err != nil || wResp.State != "removed" || wResp.Version != 3 {
		t.Fatalf("triage withdraw strict decode failed: %+v (%v)", wResp, err)
	}

	// 5. triage list
	out.Reset()
	errOut.Reset()
	code = TriageMain(context.Background(), []string{
		"list", "--state", "active", "--api-url", srv.URL, "--ca", ca, "--json",
	}, &out, &errOut, env)
	if code != ExitSuccess {
		t.Fatalf("triage list exit=%d stderr=%q", code, errOut.String())
	}

	// 6. triage link
	out.Reset()
	errOut.Reset()
	code = TriageMain(context.Background(), []string{
		"link", actRef, "--kind", "pr", "--url-ref", "https://github.com/org/repo/pull/412", "--label", "PR #412",
		"--url", srv.URL, "--ca", ca, "--json",
	}, &out, &errOut, env)
	if code != ExitSuccess || !sawWorkLink {
		t.Fatalf("triage link exit=%d saw=%v stderr=%q", code, sawWorkLink, errOut.String())
	}

	// 7. triage mark --help and triage escalate --help list valid classes, reasons, flags, and limits.
	out.Reset()
	errOut.Reset()
	if code := TriageMain(context.Background(), []string{"mark", "--help"}, &out, &errOut, env); code != ExitSuccess {
		t.Fatalf("triage mark --help exit=%d", code)
	}
	for _, want := range []string{"mitigated", "not_applicable", "false_match", "fix_scheduled", "accepted_risk", "waf_control", "config_control", "network_control", "isolated", "code_not_present", "not_reachable", "feature_not_used", "wrong_package", "20-1000 chars", "--pinned-version", "--config-ref", "--evidence-url", "--days", "14 days", "1-10 targets"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("triage mark --help missing %q:\n%s", want, out.String())
		}
	}
	out.Reset()
	if code := TriageMain(context.Background(), []string{"escalate", "--help"}, &out, &errOut, env); code != ExitSuccess {
		t.Fatalf("triage escalate --help exit=%d", code)
	}
	for _, want := range []string{"public_exposure", "confirmed_affected", "critical_asset", "under_scored", "10-1000 chars", "--pinned-version"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("triage escalate --help missing %q:\n%s", want, out.String())
		}
	}

	// 8. APIError formats 400 note and 413 note cleanly.
	ae400 := &APIError{HTTPCode: http.StatusBadRequest, Status: "invalid_targets", Note: "targets must contain between 1 and 10 items per request (received 11)"}
	if !strings.Contains(ae400.Error(), "received 11") {
		t.Fatalf("expected 400 note in error: %q", ae400.Error())
	}
	ae413 := &APIError{HTTPCode: http.StatusRequestEntityTooLarge, Status: "payload_too_large", Note: "triage marker request exceeds the 32 KiB body limit"}
	if !strings.Contains(ae413.Error(), "32 KiB") {
		t.Fatalf("expected 413 note in error: %q", ae413.Error())
	}
}

func TestTriageMarkRepeatedAndCommaSeparatedAdvisories(t *testing.T) {
	var gotBody agentwire.TriageMarkerRequest
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/triage/markers" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(agentwire.TriageMarkerResponse{
			Status:   "accepted",
			MarkerID: "00000000-0000-4000-8000-000000000099",
		})
	}))
	defer srv.Close()

	caFile := writeTestServerCA(t, srv)

	env := testEnvMap(map[string]string{
		"PATKP_API_KEY":    testIngestAPIKey(0xD1),
		"PATKP_INGEST_URL": srv.URL,
	})
	var out, errOut bytes.Buffer
	code := TriageMain(context.Background(), []string{
		"mark",
		"--class", "mitigated",
		"--reason", "waf_control",
		"--note", "Mitigated across all five advisories by edge WAF rule",
		"--source", "11111111-1111-4111-8111-111111111111",
		"--advisory", "CVE-2020-7471",
		"--advisory", "CVE-2021-35042,CVE-2022-28346",
		"--advisory", "CVE-2022-28347",
		"--advisory", "CVE-2022-34265",
		"--advisory", "cve-2020-7471",
		"--ecosystem", "pypi",
		"--package", "django",
		"--ca", caFile,
		"--json",
	}, &out, &errOut, env)
	if code != ExitSuccess {
		t.Fatalf("triage mark repeated --advisory failed: code=%d stderr=%q stdout=%q", code, errOut.String(), out.String())
	}
	want := []string{"CVE-2020-7471", "CVE-2021-35042", "CVE-2022-28346", "CVE-2022-28347", "CVE-2022-34265"}
	if len(gotBody.Targets) != len(want) {
		t.Fatalf("expected %d targets, got %d: %+v", len(want), len(gotBody.Targets), gotBody.Targets)
	}
	for i, wAdv := range want {
		if gotBody.Targets[i].AdvisoryID != wAdv || gotBody.Targets[i].Ecosystem != "pypi" || gotBody.Targets[i].PackageName != "django" {
			t.Fatalf("target[%d] mismatch: got %+v, want advisory=%s", i, gotBody.Targets[i], wAdv)
		}
	}
}

func mustReadFile(t *testing.T, p string) string {
	t.Helper()
	b, err := readBoundedFile(p)
	if err != nil {
		t.Fatalf("read %s: %v", p, err)
	}
	return string(b)
}

func writeFile0600(t *testing.T, p string, data []byte) {
	t.Helper()
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
}
