package collect

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

func pairJSONResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(bytes.NewBufferString(body)),
	}
}

func TestParsePair404Error(t *testing.T) {
	cases := []struct {
		body       string
		wantReason string
		wantSubstr string
	}{
		{`{"reason":"expired"}`, "expired", "expired after 10 minutes"},
		{`{"reason":"restarted"}`, "restarted", "server restarted"},
		{`{"reason":"used"}`, "used", "already used"},
		{`{"reason":"not_found"}`, "not_found", "not found"},
		{`{"status":"not_found"}`, "expired", "expired"},
		{``, "expired", "expired"},
	}
	for _, tc := range cases {
		reason, err := parsePair404Error([]byte(tc.body))
		if reason != tc.wantReason {
			t.Errorf("body=%q: got reason %q, want %q", tc.body, reason, tc.wantReason)
		}
		if !errors.Is(err, errPairExpired) {
			t.Errorf("body=%q: errors.Is(err, errPairExpired) = false, want true", tc.body)
		}
		if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.wantSubstr)) {
			t.Errorf("body=%q: err=%q does not contain %q", tc.body, err.Error(), tc.wantSubstr)
		}
	}
}

func TestPollPairingAcceptsSummaryAndAdditiveFields(t *testing.T) {
	var gotUA string
	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			gotUA = r.UserAgent()
			return pairJSONResponse(http.StatusOK, `{
				"status":"approved",
				"mode":"project",
				"project_id":"11111111-1111-4111-8111-111111111111",
				"project_name":"Demo Store",
				"cli_token":"cli-tok-123",
				"expires_at":"2026-12-17T00:00:00Z",
				"max_sources":16,
				"summary_token":"sum-tok-456",
				"summary_token_status":"ok",
				"alert_url":"https://alert.patkp.com",
				"future_additive_field":{"nested":true}
			}`), nil
		}),
	}

	status, res, err := pollPairing(context.Background(), client, "https://app.patkp.com", pairSession{
		PairID:     "pair-1",
		PollSecret: "secret-1",
	})
	if err != nil {
		t.Fatalf("pollPairing returned error: %v", err)
	}
	if status != "approved" || res == nil {
		t.Fatalf("pollPairing = (%q, %+v), want approved", status, res)
	}
	if res.Mode != "project" || res.ProjectName != "Demo Store" || res.CLIToken != "cli-tok-123" || res.MaxSources != 16 {
		t.Fatalf("unexpected result fields: %+v", res)
	}
	if res.SummaryToken != "sum-tok-456" || res.SummaryTokenStatus != "ok" || res.AlertURL != "https://alert.patkp.com" {
		t.Fatalf("unexpected  fields: %+v", res)
	}
	if gotUA != "patkp-cli" {
		t.Errorf("User-Agent = %q, want %q", gotUA, "patkp-cli")
	}
}

func TestPollPairingMalformedReturnsTerminalError(t *testing.T) {
	for _, body := range []string{
		`{"status":"approved"}{"trailing":true}`,
		`{"status":"approved"}}`,
		`{"status":"approved"}]`,
		`null`,
		``,
	} {
		client := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				return pairJSONResponse(http.StatusOK, body), nil
			}),
		}

		_, _, err := pollPairing(context.Background(), client, "https://app.patkp.com", pairSession{
			PairID:     "pair-1",
			PollSecret: "secret-1",
		})
		if !errors.Is(err, errPairMalformed) {
			t.Errorf("body=%q: pollPairing err = %v, want errPairMalformed", body, err)
		}
	}
}

func TestStartAndCreateCLISourceTolerateAdditiveFields(t *testing.T) {
	var seenUAs []string
	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			seenUAs = append(seenUAs, r.UserAgent())
			switch r.URL.Path {
			case "/v1/pair":
				return pairJSONResponse(http.StatusCreated, `{"pair_id":"p1","user_code":"ABCD-2345","poll_secret":"sec1","verify_path":"/pair/ABCD-2345","expires_in":600,"interval":2,"extra_flag":true}`), nil
			case "/v1/cli/sources":
				return pairJSONResponse(http.StatusCreated, `{"patchkeep_setup":1,"folder":"src-1","project_id":"p","project_name":"P","source_name":"S","source":"s1","url":"https://inbound.patkp.com","token":"tok","ca_pem":"pem","remaining":15,"extra_flag":true}`), nil
			default:
				return pairJSONResponse(http.StatusNotFound, `{}`), nil
			}
		}),
	}

	ps, err := startPairing(context.Background(), client, "https://app.patkp.com")
	if err != nil || ps.UserCode != "ABCD-2345" {
		t.Fatalf("startPairing = (%+v, %v), want ABCD-2345", ps, err)
	}
	res, err := createCLISource(context.Background(), client, "https://app.patkp.com", "cli-token", "my-src", "repo")
	if err != nil || res.Source != "s1" || res.Remaining != 15 {
		t.Fatalf("createCLISource = (%+v, %v), want s1 remaining=15", res, err)
	}
	if len(seenUAs) != 2 || seenUAs[0] != "patkp-cli" || seenUAs[1] != "patkp-cli" {
		t.Fatalf("seen User-Agents = %v, want [patkp-cli patkp-cli]", seenUAs)
	}
}

func TestStartPairingSanitizesVerifyPath(t *testing.T) {
	cases := []struct {
		name     string
		body     string
		wantCode string
		wantPath string
		wantErr  bool
	}{
		{
			name:     "valid relative verify_path",
			body:     `{"pair_id":"p1","user_code":"ABCD-2345","poll_secret":"sec1","verify_path":"/pair/ABCD-2345"}`,
			wantCode: "ABCD-2345",
			wantPath: "/pair/ABCD-2345",
		},
		{
			name:     "lowercase user_code canonicalized consistently",
			body:     `{"pair_id":"p1","user_code":"abcd-2345","poll_secret":"sec1","verify_path":"/pair/abcd-2345"}`,
			wantCode: "ABCD-2345",
			wantPath: "/pair/ABCD-2345",
		},
		{
			name:     "mismatched verify_path ignored so URL always matches displayed user_code",
			body:     `{"pair_id":"p1","user_code":"ABCD-2345","poll_secret":"sec1","verify_path":"/pair/WXYZ-6789"}`,
			wantCode: "ABCD-2345",
			wantPath: "/pair/ABCD-2345",
		},
		{
			name:     "external http verify_path falls back to user_code",
			body:     `{"pair_id":"p1","user_code":"ABCD-2345","poll_secret":"sec1","verify_path":"http://evil.example/phish"}`,
			wantCode: "ABCD-2345",
			wantPath: "/pair/ABCD-2345",
		},
		{
			name:     "protocol-relative verify_path falls back to user_code",
			body:     `{"pair_id":"p1","user_code":"ABCD-2345","poll_secret":"sec1","verify_path":"//evil.example/pair/ABCD-2345"}`,
			wantCode: "ABCD-2345",
			wantPath: "/pair/ABCD-2345",
		},
		{
			name:     "query injection in verify_path falls back to user_code",
			body:     `{"pair_id":"p1","user_code":"ABCD-2345","poll_secret":"sec1","verify_path":"/pair/ABCD-2345?next=https://evil"}`,
			wantCode: "ABCD-2345",
			wantPath: "/pair/ABCD-2345",
		},
		{
			name:    "control chars in user_code rejected even when verify_path is valid",
			body:    `{"pair_id":"p1","user_code":"ABCD-2345\u001b[31m","poll_secret":"sec1","verify_path":"/pair/ABCD-2345"}`,
			wantErr: true,
		},
		{
			name:    "newline in user_code rejected even when verify_path is valid",
			body:    `{"pair_id":"p1","user_code":"ABCD\n2345","poll_secret":"sec1","verify_path":"/pair/ABCD-2345"}`,
			wantErr: true,
		},
		{
			name:    "both verify_path and user_code malformed rejected",
			body:    `{"pair_id":"p1","user_code":"../evil","poll_secret":"sec1","verify_path":"http://evil.example"}`,
			wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{
				Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					return pairJSONResponse(http.StatusCreated, tc.body), nil
				}),
			}
			ps, err := startPairing(context.Background(), client, "https://app.patkp.com")
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %+v", ps)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if ps.UserCode != tc.wantCode || ps.VerifyPath != tc.wantPath {
				t.Fatalf("got (code=%q, path=%q), want (%q, %q)", ps.UserCode, ps.VerifyPath, tc.wantCode, tc.wantPath)
			}
		})
	}
}
