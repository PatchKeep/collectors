package collect

import (
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/PatchKeep/collectors/internal/diagwire"
)

// Drive the actual prompts. Previewing the expanded report must not grant
// permission to send it, even when the user subsequently sends a minimal one.
func TestDiagnosticConsentOverTLS(t *testing.T) {
	t.Setenv("PATH", t.TempDir()) // Don't run installed tool version probes.
	const fullPreview = "j\r\r"
	for _, tc := range []struct {
		name, keys, tier string
		save             bool
	}{
		{"decline", "q", "", false},
		{"save locally", "jjj\r\r", "standard", true},
		{"cancel full preview", fullPreview + "qq", "", false},
		{"back at confirmation then send minimal", fullPreview + "\rj\r\r", "standard", false},
		{"confirm full", fullPreview + "\r\r", "expanded", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			var mu sync.Mutex
			var requests []string
			var raw []byte
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				key := r.Method + " " + r.URL.RequestURI()
				requests = append(requests, key)
				if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
					t.Error("unexpected credentials on diagnostic request")
				}
				switch key {
				case "GET /v1/diag/challenge":
					if data, err := io.ReadAll(r.Body); err != nil || len(data) != 0 {
						t.Error("unexpected challenge body")
					}
					json.NewEncoder(w).Encode(diagwire.ChallengeResponse{Challenge: "test", Bits: diagwire.DefaultPoWBits})
				case "POST /v1/diag":
					var req diagwire.SubmitRequest
					var b diagwire.Bundle
					if json.NewDecoder(r.Body).Decode(&req) != nil || json.Unmarshal(req.Bundle, &b) != nil {
						t.Error("malformed submission")
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					raw = req.Bundle
					json.NewEncoder(w).Encode(diagwire.SubmitResponse{ReportID: b.ReportID, Reference: diagwire.ReferenceFromID(b.ReportID)})
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer server.Close()
			ca := filepath.Join(home, "test.crt")
			if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
				t.Fatal(err)
			}
			var output strings.Builder
			values := map[string]string{"PATKP_DIAG_URL": server.URL, "PATKP_DIAG_CA_FILE": ca}
			ui := termUI{in: strings.NewReader(tc.keys), out: &output, width: 120, height: 24, deco: true, patchkeepDir: home,
				env: Env{Lookup: func(key string) (string, bool) { v, ok := values[key]; return v, ok }}}
			input := DiagInput{HomeDir: home, Cwd: filepath.Join(home, "private-folder"), Mode: "interactive",
				RawInputJSON: []byte(`{"components":[],"private-field":"raw-marker"}`),
				HelperStderr: "Authorization: Bearer " + tokenA}
			if err := ui.diagConsentFlow(t.Context(), input); err != nil {
				t.Fatal(err)
			}
			if strings.HasPrefix(tc.keys, fullPreview) && !strings.Contains(output.String(), "Review full report before sending") {
				t.Fatal("missing expanded preview")
			}
			mu.Lock()
			defer mu.Unlock()
			var want []string
			if tc.tier != "" && !tc.save {
				want = []string{"GET /v1/diag/challenge", "POST /v1/diag"}
				if !strings.Contains(output.String(), "(reference ") {
					t.Fatal("no receipt")
				}
			}
			if !slices.Equal(requests, want) {
				t.Fatalf("expected %d requests in order, got %d", len(want), len(requests))
			}
			files, err := filepath.Glob(filepath.Join(home, "diag-*.json"))
			if err != nil || len(files) > 1 || (len(files) == 1) != tc.save {
				t.Fatal("unexpected local diagnostic files")
			}
			if tc.save {
				info, err := os.Stat(files[0])
				if err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0600) {
					t.Fatal("unsafe file permissions")
				}
				raw, err = os.ReadFile(files[0])
				if err != nil {
					t.Fatal(err)
				}
			}
			if tc.tier == "" {
				return
			}
			var bundle diagwire.Bundle
			if json.Unmarshal(raw, &bundle) != nil || diagwire.ValidateBundle(bundle) != nil || bundle.Tier != tc.tier {
				t.Fatal("wrong or invalid report")
			}
			if (bundle.Expanded != nil) != (tc.tier == "expanded") || (bundle.Expanded != nil && bundle.Expanded.SanitizedCwd != "~/private-folder") {
				t.Fatal("expanded details did not match consent")
			}
			absent(t, "diagnostic report", string(raw), []string{"private-field", "raw-marker", tokenA})
		})
	}
}
