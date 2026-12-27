package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PatchKeep/collectors/internal/diagwire"
)

func TestDiagTier1ExcludesPrivateNamesAndTier2ScrubsSecrets(t *testing.T) {
	home := "/Users/alice"
	in := DiagInput{
		Trigger: "discover_unsupported",
		Mode:    "interactive",
		Repo: &discoveredRepo{
			Root:    home + "/work/secret-merger",
			UsedGit: true,
			Scannable: []discoveredTarget{
				{Stack: "sbom", RelDir: ".", Manifest: "private-client.cdx.json", Scannable: true},
			},
			Other: []discoveredTarget{
				{Stack: "python", RelDir: "services/secret-merger", Manifest: "poetry.lock"},
			},
		},
		RawInputJSON: []byte(`{"components":[],"acme_internal_id":"proj-42"}`),
		ErrorClass:   "helper_nonzero",
		ErrorMessage: "failed on /Users/alice/work/secret-merger with token=pk_live_1234567890",
		HelperStderr: "Authorization: Bearer pk_live_canary_secret_9999\n" +
			"email alice@corp.example https://alice:pass123@git.corp.internal/repo\n" +
			"-----BEGIN PRIVATE KEY-----\nSUPERSECRETKEY\n-----END PRIVATE KEY-----\n",
		UserNote: "hit bug at /Users/alice/work/secret-merger contact alice@corp.example",
		Cwd:      home + "/work/secret-merger",
		HomeDir:  home,
	}
	env := Env{Lookup: func(key string) (string, bool) {
		switch key {
		case "SHELL", "TERM", "TERM_PROGRAM":
			return "private-terminal-marker", true
		}
		return "", false
	}}

	// Tier 1: zero private names, custom filenames, relative paths, arbitrary keys, or stderr.
	b1 := BuildDiagBundle(in, env, "standard", diagwire.NewUUIDv4(), time.Now())
	if err := diagwire.ValidateBundle(b1); err != nil {
		t.Fatalf("Tier 1 bundle invalid: %v", err)
	}
	raw1, _ := json.Marshal(b1)
	s1 := string(raw1)
	for _, forbidden := range []string{
		"private-terminal-marker", "user_note", "hit bug",
		"private-client.cdx.json",
		"services/secret-merger",
		"acme_internal_id",
		"pk_live_canary_secret_9999",
		"SUPERSECRETKEY",
		"pass123",
		"alice@corp.example",
		"/Users/alice",
	} {
		if strings.Contains(s1, forbidden) {
			t.Fatalf("Tier 1 leaked %q in payload: %s", forbidden, s1)
		}
	}
	if b1.Discovery.ScannableByType["sbom:cyclonedx"] != 1 || b1.Discovery.OtherByType["poetry.lock"] != 1 {
		t.Fatalf("unexpected Tier 1 discovery counts: %+v", b1.Discovery)
	}
	if b1.Sorting.OtherTopKeyCount != 1 {
		t.Fatalf("expected 1 other top key, got %+v", b1.Sorting)
	}

	// Tier 2: includes disclosed paths/stderr, still scrubs all canary secrets.
	b2 := BuildDiagBundle(in, env, "expanded", diagwire.NewUUIDv4(), time.Now())
	if err := diagwire.ValidateBundle(b2); err != nil {
		t.Fatalf("Tier 2 bundle invalid: %v", err)
	}
	raw2, _ := json.Marshal(b2)
	s2 := string(raw2)
	if b2.Expanded == nil || !strings.Contains(b2.Expanded.UserNote, "hit bug") {
		t.Fatal("expanded report omitted note")
	}
	if !strings.Contains(s2, "services/secret-merger/poetry.lock") {
		t.Fatalf("Tier 2 missing disclosed relative path: %s", s2)
	}
	for _, secret := range []string{
		"pk_live_canary_secret_9999",
		"pk_live_1234567890",
		"SUPERSECRETKEY",
		"pass123",
		"alice@corp.example",
		"/Users/alice",
	} {
		if strings.Contains(s2, secret) {
			t.Fatalf("Tier 2 leaked secret %q in payload: %s", secret, s2)
		}
	}
}

func TestResolveDiagDestinationEnforcesHTTPS(t *testing.T) {
	orig, _, custom, err := resolveDiagDestination(Env{Lookup: func(string) (string, bool) { return "", false }})
	if err != nil || orig != diagwire.DefaultURL || custom {
		t.Fatalf("unexpected default destination: orig=%q custom=%v err=%v", orig, custom, err)
	}
	if _, _, _, err := resolveDiagDestination(Env{Lookup: func(k string) (string, bool) {
		if k == "PATCHKEEP_DIAG_URL" {
			return "http://127.0.0.1:8449", true
		}
		return "", false
	}}); err == nil {
		t.Fatal("expected non-HTTPS PATCHKEEP_DIAG_URL to be refused")
	}
	orig, _, custom, err = resolveDiagDestination(Env{Lookup: func(k string) (string, bool) {
		if k == "PATCHKEEP_DIAG_URL" {
			return "https://127.0.0.1:8449", true
		}
		return "", false
	}})
	if err != nil || orig != "https://127.0.0.1:8449" || !custom {
		t.Fatalf("unexpected custom HTTPS destination via legacy fallback: orig=%q custom=%v err=%v", orig, custom, err)
	}
	orig, _, custom, err = resolveDiagDestination(Env{Lookup: func(k string) (string, bool) {
		if k == "PATKP_DIAG_URL" {
			return "https://127.0.0.1:9449", true
		}
		if k == "PATCHKEEP_DIAG_URL" {
			return "https://127.0.0.1:8449", true
		}
		return "", false
	}})
	if err != nil || orig != "https://127.0.0.1:9449" || !custom {
		t.Fatalf("expected PATKP_DIAG_URL to take precedence over legacy PATCHKEEP_DIAG_URL: orig=%q custom=%v err=%v", orig, custom, err)
	}
}

func TestBuildDiagBundleCLIVersion(t *testing.T) {
	prev := CLIVersion
	defer func() { CLIVersion = prev }()

	env := Env{Lookup: func(string) (string, bool) { return "", false }}
	in := DiagInput{Trigger: "manual", Mode: "manual"}

	for _, tc := range []struct {
		raw  string
		want string
	}{
		{"0.1.0-rc3", "0.1.0"},
		{"v0.1", "0.1"},
		{"v0.1.0-g1234567", "0.1.0"},
		{"dev", "unknown"},
		{"   ", "unknown"},
	} {
		CLIVersion = tc.raw
		b := BuildDiagBundle(in, env, "standard", diagwire.NewUUIDv4(), time.Now())
		if b.CLI.Version != tc.want {
			t.Fatalf("raw=%q: expected cli.version %q, got %q", tc.raw, tc.want, b.CLI.Version)
		}
		if err := diagwire.ValidateBundle(b); err != nil {
			t.Fatalf("raw=%q: ValidateBundle failed: %v", tc.raw, err)
		}
	}
}

func TestBuildDiagBundleSortingFormatsValidate(t *testing.T) {
	env := Env{Lookup: func(string) (string, bool) { return "", false }}
	for _, format := range []string{"CycloneDX", "SPDX", "Go binary", "projection"} {
		in := DiagInput{
			Trigger:        "sort_feedback",
			Mode:           "interactive",
			DetectedFormat: format,
			Projection: &Projection{
				Format: format,
				Rows:   []Row{{Ecosystem: "npm", Name: "lodash", Version: "4.17.21"}},
			},
		}
		for _, tier := range []string{"standard", "expanded"} {
			b := BuildDiagBundle(in, env, tier, diagwire.NewUUIDv4(), time.Now())
			if err := diagwire.ValidateBundle(b); err != nil {
				t.Fatalf("format=%q tier=%q ValidateBundle failed: %v", format, tier, err)
			}
		}
	}
}

func TestReportIssueLocalSave(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("PATH", dir) // Keep discovery and version probes local to the fixture.
	path := filepath.Join(dir, "report.json")
	var out, errOut bytes.Buffer
	env := Env{Lookup: func(k string) (string, bool) {
		if k == "PATKP_DIAG_URL" {
			return "http://invalid.example", true // Refused for submission, irrelevant for local saves.
		}
		return "", false
	}}
	if code := ReportIssueMain(context.Background(), []string{"--save", path}, nil, &out, &errOut, env); code != 0 {
		t.Fatalf("local save returned %d: %s", code, errOut.String())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var b diagwire.Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	if err := diagwire.ValidateBundle(b); err != nil {
		t.Fatal(err)
	}
	if !b.Env.PatchKeepFlags["has_diag_url"] || bytes.Contains(raw, []byte("invalid.example")) {
		t.Fatal("expected only the presence of a custom URL to be recorded")
	}
	if b.Tier != "standard" || b.Trigger != "manual" || b.CLI.Mode != "manual" || b.Expanded != nil {
		t.Fatal("expected a manual standard report without expanded details")
	}
	if !strings.Contains(out.String(), diagwire.ReferenceFromID(b.ReportID)) || !strings.Contains(out.String(), "nothing sent") {
		t.Fatal("missing local-save receipt")
	}
}

func TestExpandedDiagnosticsRedactWindowsHome(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	const home = `C:\Users\Test Account (Local)`
	in := DiagInput{
		HomeDir:      home + `\`,
		Cwd:          "C:/Users/Test Account (Local)/work",
		UserNote:     "scan " + home + `\work`,
		HelperStderr: `failed in C:/Users/Test Account (Local)/work and c:\USERS/Test Account (Local)\work`,
		ErrorMessage: "read C:/Users/Test Account (Local)/file",
	}
	env := Env{Lookup: func(string) (string, bool) { return "", false }}
	b := BuildDiagBundle(in, env, "expanded", diagwire.NewUUIDv4(), time.Now())
	e := b.Expanded
	if e == nil || e.SanitizedCwd != "~/work" || e.UserNote != `scan ~\work` ||
		e.HelperStderr != `failed in ~/work and ~\work` || e.ErrorMessage != "read ~/file" {
		t.Fatal("expanded diagnostics did not replace the entire Windows home")
	}
}

func TestInvalidWindowsHomeRedactsText(t *testing.T) {
	for _, home := range []string{"C:/Users/\xff", "C:/" + strings.Repeat("x", 129<<10)} {
		if scrubSecrets("private", home) != "[REDACTED]" {
			t.Fatal("invalid home did not suppress diagnostic text")
		}
	}
}
