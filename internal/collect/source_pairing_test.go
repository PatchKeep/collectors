package collect

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSourceArgParsingAndLocalMatching(t *testing.T) {
	// Invalid arguments rejected before any filesystem/network I/O.
	for _, bad := range []string{"", "   ", "1234567", "../etc/passwd", "not-hex-uuid", strings.Repeat("a", 33)} {
		if _, err := parseSourceArg(bad); err == nil {
			t.Fatalf("parseSourceArg(%q): expected error, got nil", bad)
		}
	}

	u1 := "70e6e3c0-56ea-44d0-bbad-d997290e9ef6"
	u2 := "70e6e3c0-9999-44d0-bbad-d997290e9ef6"
	u3 := "a1b2c3d4-1111-4222-8333-444455556666"
	sources := []localSource{
		{name: "s1", cfg: Config{Source: u1}, meta: sourceMeta{LastRepo: "/tmp/repo1", LastStack: "npm"}},
		{name: "s2", cfg: Config{Source: u2}},
		{name: "s3", cfg: Config{Source: u3}},
	}

	// Exact UUID match wins even when another source shares the 8-char prefix.
	got, err := matchLocalSource(sources, strings.ToUpper(u1))
	if err != nil || got == nil || got.name != "s1" {
		t.Fatalf("exact match: got (%v, %v), want s1", got, err)
	}
	if targets := savedTargetsForSource(*got); len(targets) != 1 || targets[0].Path != "/tmp/repo1" || targets[0].Stack != "npm" {
		t.Fatalf("savedTargetsForSource: got %+v", targets)
	}

	// Unique 8-char prefix matches cleanly.
	got, err = matchLocalSource(sources, "a1b2c3d4")
	if err != nil || got == nil || got.name != "s3" {
		t.Fatalf("unique prefix match: got (%v, %v), want s3", got, err)
	}

	// Ambiguous prefix refuses cleanly without selecting either source.
	if got, err := matchLocalSource(sources, "70e6e3c0"); err == nil || got != nil {
		t.Fatalf("ambiguous prefix: got (%v, %v), want error", got, err)
	}

	// Absent source returns (nil, nil) so caller decides between pairing (UUID) vs refusal (prefix).
	if got, err := matchLocalSource(sources, "ffffffff-ffff-4fff-8fff-ffffffffffff"); err != nil || got != nil {
		t.Fatalf("absent UUID: got (%v, %v), want (nil, nil)", got, err)
	}
}

func TestStartPairingWithTargetAndFallback(t *testing.T) {
	wantUUID := "70e6e3c0-56ea-44d0-bbad-d997290e9ef6"

	// 1. Server accepts target_source_id on first try.
	var gotBody map[string]string
	srvOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/pair" || r.Method != http.MethodPost {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"pair_id":"p1","user_code":"ABCD-2345","poll_secret":"0123456789abcdef0123456789abcdef","verify_path":"/pair/ABCD-2345","expires_in":600,"interval":2}`))
	}))
	defer srvOK.Close()

	ps, err := startPairingWithTarget(context.Background(), srvOK.Client(), srvOK.URL, wantUUID)
	if err != nil {
		t.Fatalf("startPairingWithTarget: %v", err)
	}
	if ps.UserCode != "ABCD-2345" || gotBody["target_source_id"] != wantUUID {
		t.Fatalf("unexpected pairing result ps=%+v body=%v", ps, gotBody)
	}

	// 2. Older server rejects target_source_id with HTTP 400 -> retries once with {}.
	attempts := 0
	var secondBody map[string]string
	srvOld := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		var m map[string]string
		_ = json.NewDecoder(r.Body).Decode(&m)
		if attempts == 1 {
			if m["target_source_id"] != wantUUID {
				t.Errorf("first attempt missing target_source_id: %v", m)
			}
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		secondBody = m
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"pair_id":"p2","user_code":"WXYZ-6789","poll_secret":"0123456789abcdef0123456789abcdef","verify_path":"/pair/WXYZ-6789","expires_in":600,"interval":2}`))
	}))
	defer srvOld.Close()

	ps2, err := startPairingWithTarget(context.Background(), srvOld.Client(), srvOld.URL, wantUUID)
	if err != nil {
		t.Fatalf("startPairingWithTarget fallback: %v", err)
	}
	if attempts != 2 || ps2.UserCode != "WXYZ-6789" || len(secondBody) != 0 {
		t.Fatalf("expected 2 attempts with {} fallback, got attempts=%d ps=%+v secondBody=%v", attempts, ps2, secondBody)
	}
}
