package collect

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/PatchKeep/collectors/scripts"
)

var internalLabelPattern = regexp.MustCompile(`\b[A-Z]{2,4}-[0-9]{2,}\b|PatchKeep[a-z]+`)

// seqReader serves each chunk on one Read call, simulating raw-mode terminal
// keystrokes where an ANSI escape sequence like "\x1b[B" arrives in one read.
type seqReader struct {
	chunks [][]byte
	idx    int
}

func (s *seqReader) Read(p []byte) (int, error) {
	if s.idx >= len(s.chunks) {
		return 0, io.EOF
	}
	n := copy(p, s.chunks[s.idx])
	s.idx++
	return n, nil
}

// arrow-key menu navigation selects items, wraps cleanly, and
// handles q/Esc back and Ctrl-C abort.
func TestInteractiveMenuNavigation(t *testing.T) {
	items := []menuItem{
		{id: "first", label: "First"},
		{id: "second", label: "Second"},
		{id: "third", label: "Third"},
	}

	// Down, Down, Up -> selects "second".
	var out bytes.Buffer
	ui := &termUI{
		in:    &seqReader{chunks: [][]byte{[]byte("\x1b[B"), []byte("\x1b[B"), []byte("\x1b[A"), []byte("\r")}},
		out:   &out,
		width: 80,
	}
	got, err := ui.chooseMenu("Pick", "", items)
	if err != nil || got != "second" {
		t.Fatalf("got (%q, %v), want (\"second\", nil)", got, err)
	}

	// Up wraps to last ("third"), then j wraps back to "first".
	ui.in = &seqReader{chunks: [][]byte{[]byte("\x1b[A"), []byte("j"), []byte("\r")}}
	got, err = ui.chooseMenu("Pick", "", items)
	if err != nil || got != "first" {
		t.Fatalf("wrap got (%q, %v), want (\"first\", nil)", got, err)
	}

	// Esc backs out cleanly with "".
	ui.in = &seqReader{chunks: [][]byte{[]byte("\x1b")}}
	got, err = ui.chooseMenu("Pick", "", items)
	if err != nil || got != "" {
		t.Fatalf("esc got (%q, %v), want (\"\", nil)", got, err)
	}

	// Ctrl-C returns errAbort.
	ui.in = &seqReader{chunks: [][]byte{[]byte{3}}}
	_, err = ui.chooseMenu("Pick", "", items)
	if err != errAbort {
		t.Fatalf("ctrl-c got %v, want errAbort", err)
	}

	// Decorated menu collapses unselected options via ANSI clear-to-EOS (\x1b[J)
	// and fits long labels/hints within width-1 so lines never wrap.
	out.Reset()
	uiDeco := &termUI{
		in:    &seqReader{chunks: [][]byte{[]byte("\r")}},
		out:   &out,
		deco:  true,
		utf:   true,
		width: 60,
	}
	longItems := []menuItem{
		{id: "a", label: "Choice A", hint: strings.Repeat("x", 90)},
		{id: "b", label: "Choice B", hint: "short"},
	}
	got, err = uiDeco.chooseMenu("Pick one", "Sub", longItems)
	if err != nil || got != "a" {
		t.Fatalf("deco select: got (%q, %v)", got, err)
	}
	if !strings.Contains(out.String(), "\x1b[6A\x1b[J") || !strings.Contains(out.String(), "Choice A") {
		t.Fatalf("expected collapsed menu sequence, got %q", out.String())
	}
	if lbl, hnt := fitLabelHint(4, "Choice A", strings.Repeat("x", 90), 59); len([]rune(lbl))+2+len([]rune(hnt))+4 > 59 {
		t.Fatalf("fitLabelHint overflowed width: lbl=%q hnt=%q", lbl, hnt)
	}
}

// held names default to Keep local; Space toggles Track,
// 'a' resets all to Keep local, Enter confirms.
func TestInteractiveHeldToggle(t *testing.T) {
	var out bytes.Buffer
	items := []heldChoice{
		{identity: "npm/@corp/ui", reason: "workspace"},
		{identity: "npm/@corp/auth", reason: "workspace"},
		{identity: "npm/my-public", reason: "no resolved URL"},
	}
	// Space (track #0), Down, Down, Space (track #2), Enter.
	ui := &termUI{
		in:    &seqReader{chunks: [][]byte{[]byte(" "), []byte("\x1b[B"), []byte("\x1b[B"), []byte(" "), []byte("\r")}},
		out:   &out,
		width: 80,
	}
	track, keep, ok, err := ui.reviewHeldNames(items)
	if err != nil || !ok {
		t.Fatalf("reviewHeldNames: ok=%v err=%v", ok, err)
	}
	if strings.Join(track, ",") != "npm/@corp/ui,npm/my-public" {
		t.Fatalf("track=%v", track)
	}
	if strings.Join(keep, ",") != "npm/@corp/auth" {
		t.Fatalf("keep=%v", keep)
	}

	// Pressing 'a' resets every tracked item back to Keep local.
	items2 := []heldChoice{
		{identity: "npm/@corp/ui", track: true},
		{identity: "npm/@corp/auth", track: true},
	}
	ui.in = &seqReader{chunks: [][]byte{[]byte("a"), []byte("\r")}}
	track, keep, ok, err = ui.reviewHeldNames(items2)
	if err != nil || !ok || len(track) != 0 || len(keep) != 2 {
		t.Fatalf("reset all: track=%v keep=%v ok=%v err=%v", track, keep, ok, err)
	}
}

// detectTargets finds Go modules, workspaces, npm/pnpm/yarn
// lockfiles, and SBOM files in a directory.
func TestInteractiveTargetDetection(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"go.mod", "package-lock.json", "app.cdx.json"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	targets := detectTargets(dir)
	stacks := map[string]bool{}
	for _, dt := range targets {
		stacks[dt.stack] = true
	}
	for _, want := range []string{"go-modules", "npm", "sbom"} {
		if !stacks[want] {
			t.Fatalf("missing detected stack %q in %+v", want, targets)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func selfSignedPEM(t *testing.T) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-inbound"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}, &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-inbound"},
	}, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// pairing client starts pairing, polls pending -> approved,
// validates the returned setup payload, and writes a mode 700/600 folder.
func TestInteractivePairingClient(t *testing.T) {
	caPEM := selfSignedPEM(t)
	polls := 0
	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			resp := func(code int, body any) *http.Response {
				b, _ := json.Marshal(body)
				return &http.Response{
					StatusCode: code,
					Header:     http.Header{"Content-Type": {"application/json"}},
					Body:       io.NopCloser(bytes.NewReader(b)),
				}
			}
			switch r.URL.Path {
			case "/v1/pair":
				return resp(http.StatusCreated, map[string]any{
					"pair_id":     "pair-1234567890abcdef",
					"user_code":   "ABCD-2345",
					"poll_secret": strings.Repeat("s", 43),
					"verify_path": "/#/pair/ABCD-2345",
					"expires_in":  600,
					"interval":    1,
				}), nil
			case "/v1/pair/poll":
				polls++
				if polls == 1 {
					return resp(http.StatusAccepted, map[string]any{"status": "pending"}), nil
				}
				return resp(http.StatusOK, map[string]any{
					"status":          "approved",
					"patchkeep_setup": 1,
					"folder":          "web-00000000",
					"project_name":    "Shop",
					"source_name":     "web",
					"source":          "00000000-0000-4000-8000-0000000000a1",
					"url":             "https://127.0.0.1:8443",
					"token":           strings.Repeat("t", 43),
					"ca_pem":          caPEM,
				}), nil
			default:
				return resp(http.StatusNotFound, map[string]any{"status": "not_found"}), nil
			}
		}),
	}

	ctx := context.Background()
	ps, err := startPairing(ctx, client, "https://127.0.0.1:8445")
	if err != nil || ps.UserCode != "ABCD-2345" {
		t.Fatalf("startPairing: %+v %v", ps, err)
	}
	st, res, err := pollPairing(ctx, client, "https://127.0.0.1:8445", ps)
	if err != nil || st != "pending" || res != nil {
		t.Fatalf("first poll: st=%q res=%v err=%v", st, res, err)
	}
	st, res, err = pollPairing(ctx, client, "https://127.0.0.1:8445", ps)
	if err != nil || st != "approved" || res == nil || res.Folder != "web-00000000" {
		t.Fatalf("second poll: st=%q res=%+v err=%v", st, res, err)
	}

	home := t.TempDir()
	t.Setenv("HOME", home)
	target, cfgPath, kept, err := applySetup(setupFile{
		Version: res.Version,
		Folder:  res.Folder,
		Source:  res.Source,
		URL:     res.URL,
		Token:   res.Token,
		CA:      res.CA,
	}, "")
	if err != nil || kept {
		t.Fatalf("applySetup: target=%q kept=%v err=%v", target, kept, err)
	}
	if info, err := os.Stat(target); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("folder perms: %v %v", info, err)
	}
	if _, err := loadConfig(cfgPath); err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	// Rotating the same source via pairing keeps source.json and updates source.token.
	_, _, kept2, err := applySetup(setupFile{
		Version: res.Version,
		Folder:  res.Folder,
		Source:  res.Source,
		URL:     res.URL,
		Token:   strings.Repeat("u", 43),
		CA:      res.CA,
	}, "")
	if err != nil || !kept2 {
		t.Fatalf("second applySetup: kept=%v err=%v", kept2, err)
	}
}

func TestInteractivePostScanAndRescanCmd(t *testing.T) {
	// Verify rescanCommand quotes paths and emits the exact --send one-liner.
	got := rescanCommand("/h/.patchkeep/bin/patchkeep-inventory.sh", "/h/.patchkeep/bin/patchkeep", "/h/.patchkeep/web-12345678/source.json", "auto", "/h/my repo")
	want := "/h/.patchkeep/bin/patchkeep-inventory.sh --collector /h/.patchkeep/bin/patchkeep --config /h/.patchkeep/web-12345678/source.json --repo '/h/my repo' --send"
	if got != want {
		t.Fatalf("auto repo:\ngot  %s\nwant %s", got, want)
	}
	gotHost := rescanCommand("/h/bin/patchkeep-inventory.sh", "/h/bin/patchkeep", "/h/s/source.json", "host", "/ignored")
	if !strings.HasSuffix(gotHost, "--stack host --send") {
		t.Fatalf("host: %s", gotHost)
	}
	gotSBOM := rescanCommand("/h/bin/patchkeep-inventory.sh", "/h/bin/patchkeep", "/h/s/source.json", "sbom", "/h/app.cdx.json")
	if !strings.HasSuffix(gotSBOM, "collect --config /h/s/source.json --stack sbom --file /h/app.cdx.json") {
		t.Fatalf("sbom: %s", gotSBOM)
	}

	// Post-scan menu: default option is Browse results on PatchKeep (patkp.com);
	// Schedule -> Show cron lines -> New source returns nil; Done returns errExit.
	root := t.TempDir()
	src := &localSource{
		folder:  filepath.Join(root, "s"),
		name:    "web-12345678",
		cfgPath: filepath.Join(root, "s", "source.json"),
		cfg:     Config{Source: "00000000-0000-4000-8000-0000000000a1"},
		meta:    sourceMeta{ProjectName: "Shop", SourceName: "web", LastRepo: "/tmp/repo", LastStack: "auto"},
	}
	// Launch from a repo containing a same-named helper, with a stale managed copy.
	t.Chdir(t.TempDir())
	if err := os.Mkdir("scripts", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("scripts/patchkeep-inventory.sh", []byte("repo fixture"), 0o700); err != nil {
		t.Fatal(err)
	}
	helper := filepath.Join(root, "bin", "patkp-inventory.sh")
	if err := os.Mkdir(filepath.Dir(helper), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(helper, []byte("old release"), 0o700); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	// Enter (Schedule automatic refresh at slot #1), then Down x2 (Show cron lines) + Enter, then Down x3 (New source) + Enter.
	ui := &termUI{
		in: &seqReader{chunks: [][]byte{
			[]byte("\r"),
			[]byte("\x1b[B"), []byte("\x1b[B"), []byte("\r"),
			[]byte("\x1b[B"), []byte("\x1b[B"), []byte("\x1b[B"), []byte("\r"),
		}},
		out:   &out,
		width: 80,
		goos:  "linux",
	}
	targets := []discoveredTarget{{Stack: "auto", Path: "/tmp/repo", RelDir: "."}}
	if err := ui.postScanFlow(context.Background(), src, targets); err != nil {
		t.Fatalf("newsource: %v", err)
	}
	if !strings.Contains(out.String(), "Browse results on PatchKeep (patkp.com)") ||
		!strings.Contains(out.String(), "/source/00000000-0000-4000-8000-0000000000a1") ||
		!strings.Contains(out.String(), "Attempt daily cron add now") ||
		!strings.Contains(out.String(), "Attempt weekly cron add now") {
		t.Fatalf("expected browse deep link and daily/weekly cron options, got:\n%s", out.String())
	}

	gotHelper, err := os.ReadFile(helper)
	if err != nil || !bytes.Equal(gotHelper, scripts.InventoryScript) || !strings.Contains(out.String(), helper) {
		t.Fatal("scheduled command must use the refreshed embedded helper")
	}

	// Upsert & remove crontab lines preserve unrelated entries and avoid duplicates.
	existing := "0 * * * * /usr/local/bin/other-job\n"
	daily, marker, _ := buildCronEntryWith(helper, self(), *src, "auto", "/tmp/repo", "17 3 * * *")
	weekly, _, _ := buildCronEntryWith(helper, self(), *src, "auto", "/tmp/repo", "17 3 * * 1")
	u1, rep1 := upsertCronSourceLine(existing, src.name, daily)
	if rep1 || !strings.Contains(u1, "other-job") || !strings.Contains(u1, daily) {
		t.Fatalf("first upsert: rep=%v\n%s", rep1, u1)
	}
	u2, rep2 := upsertCronSourceLine(u1, src.name, weekly)
	if !rep2 || strings.Count(u2, marker) != 1 || !strings.Contains(u2, "17 3 * * 1") || !strings.Contains(u2, "other-job") {
		t.Fatalf("second upsert: rep=%v\n%s", rep2, u2)
	}
	u3, rem := removeCronSourceLines(u2, src.name)
	if !rem || strings.Contains(u3, marker) || !strings.Contains(u3, "other-job") {
		t.Fatalf("remove: rem=%v\n%s", rem, u3)
	}

	// Down x4 (Done) + Enter -> errExit.
	out.Reset()
	ui.in = &seqReader{chunks: [][]byte{[]byte("\x1b[B"), []byte("\x1b[B"), []byte("\x1b[B"), []byte("\x1b[B"), []byte("\r")}}
	if err := ui.postScanFlow(context.Background(), src, targets); err != errExit {
		t.Fatalf("done: got %v, want errExit", err)
	}
}

// subfolder manifest discovery uses Git (.gitignore)
// inside Git repos without any hardcoded build-folder exclusion lists, and
// falls back to bounded walk skipping only .git and node_modules outside Git.
func TestDiscoverManifestsGitAndFallback(t *testing.T) {
	// 1. Git repository: respects .gitignore and does NOT hardcode-exclude "dist".
	gitDir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", gitDir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit("init", "-q")
	writeF := func(base, rel, content string) {
		t.Helper()
		p := filepath.Join(base, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeF(gitDir, ".gitignore", "ignored-app/\n")
	writeF(gitDir, "package-lock.json", "{}")
	writeF(gitDir, "dist/package-lock.json", "{}")
	writeF(gitDir, "api/go.mod", "module example.com/api\ngo 1.22\n")
	writeF(gitDir, "apps/docs/pnpm-lock.yaml", "lockfileVersion: 6.0\n")
	writeF(gitDir, "ignored-app/package-lock.json", "{}")

	disc := discoverManifests(gitDir)
	if !disc.UsedGit {
		t.Fatal("expected UsedGit=true inside git repository")
	}
	gotScan := map[string]string{}
	for _, s := range disc.Scannable {
		gotScan[s.RelDir] = s.Stack
	}
	if gotScan["."] != "npm" || gotScan["dist"] != "npm" || gotScan["api"] != "go-modules" {
		t.Fatalf("unexpected git scannable targets: %+v", disc.Scannable)
	}
	if _, leaked := gotScan["ignored-app"]; leaked {
		t.Fatalf("gitignored folder should not be discovered: %+v", disc.Scannable)
	}
	if len(disc.Other) != 1 || disc.Other[0].Stack != "pnpm" || disc.Other[0].RelDir != "apps/docs" {
		t.Fatalf("unexpected non-scannable manifests: %+v", disc.Other)
	}

	// 2. Non-Git directory: fallback walks up to depth 3 skipping only .git and node_modules.
	plainDir := t.TempDir()
	writeF(plainDir, "package-lock.json", "{}")
	writeF(plainDir, "api/go.mod", "module example.com/api\ngo 1.22\n")
	writeF(plainDir, "node_modules/pkg/package-lock.json", "{}")
	discPlain := discoverManifests(plainDir)
	if discPlain.UsedGit {
		t.Fatal("expected UsedGit=false outside git repository")
	}
	if len(discPlain.Scannable) != 2 || discPlain.Scannable[0].RelDir != "." || discPlain.Scannable[1].RelDir != "api" {
		t.Fatalf("unexpected fallback targets: %+v", discPlain.Scannable)
	}
}

// smart source naming formats "<machine> · <stack> · <folder>"
// without leaking hostnames, and maps stacks to exact vault.Covers values.
func TestSmartSourceNamingAndCovers(t *testing.T) {
	if got := parseDarwinModel("MacBookPro18,3\n"); got != "macbook" {
		t.Fatalf("darwin model: got %q, want macbook", got)
	}
	if got := parseDarwinModel("Macmini9,1"); got != "mac-mini" {
		t.Fatalf("darwin mini: got %q, want mac-mini", got)
	}
	if got := parseLinuxOSRelease("NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"22.04\"\n"); got != "ubuntu-22.04" {
		t.Fatalf("linux release: got %q, want ubuntu-22.04", got)
	}
	if got := suggestSourceName("macbook", "npm", "/Users/dev/demoapp", "."); got != "demoapp · node" {
		t.Fatalf("root npm name: got %q", got)
	}
	if got := suggestSourceName("macbook", "go-modules", "/Users/dev/demoapp", "api"); got != "demoapp/api · go" {
		t.Fatalf("sub go name: got %q", got)
	}
	if got := suggestSourceName("macbook", "node+go", "/Users/dev/demoapp", "."); got != "demoapp · node+go" {
		t.Fatalf("combined name: got %q", got)
	}
	if got := suggestSourceName("ubuntu-22.04", "host", "", "."); got != "ubuntu-22.04 · host" {
		t.Fatalf("host name: got %q", got)
	}
	for stack, want := range map[string]string{
		"npm":        "requirement",
		"yarn":       "requirement",
		"go-modules": "requirement",
		"node+go":    "requirement",
		"go-binary":  "binary",
		"host":       "host",
		"sbom":       "other",
	} {
		if got := coversForStack(stack); got != want {
			t.Fatalf("coversForStack(%q) = %q, want %q", stack, got, want)
		}
	}
}

func TestSourceNamingAndScrubbing(t *testing.T) {
	// --config passed a directory or lockfile explains source.json.
	dir := t.TempDir()
	yarnLock := filepath.Join(dir, "yarn.lock")
	if err := os.WriteFile(yarnLock, []byte("# yarn lockfile v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{dir, yarnLock} {
		steps := nextAfter(errConfig, []string{"--config", bad})
		if len(steps) == 0 || !strings.Contains(steps[0].say, "source.json") {
			t.Fatalf("nextAfter(%q) = %+v, want source.json hint", bad, steps)
		}
	}
	// WU-2: gradle.lockfile is now a native scannable stack,
	// while unpinned pom.xml still surfaces the concrete CycloneDX Maven hint.
	if err := os.WriteFile(filepath.Join(dir, "gradle.lockfile"), []byte("org.example:app:1.0=compileClasspath\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mvnDir := filepath.Join(dir, "svc-maven")
	if err := os.MkdirAll(mvnDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mvnDir, "pom.xml"), []byte("<project/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	disc := discoverManifests(dir)
	var sawGradle, sawMaven bool
	for _, s := range disc.Scannable {
		if s.Manifest == "gradle.lockfile" && s.Stack == "gradle" && s.Scannable {
			sawGradle = true
		}
	}
	for _, h := range disc.Other {
		if h.Manifest == "pom.xml" && strings.Contains(h.Note, "cyclonedx-maven-plugin") {
			sawMaven = true
		}
	}
	if !sawGradle || !sawMaven {
		t.Fatalf("expected scannable gradle.lockfile and actionable Maven SBOM hint, got scannable=%+v other=%+v", disc.Scannable, disc.Other)
	}
	// localTimezoneLabel returns a non-empty timezone string.
	if got := localTimezoneLabel(time.Date(2026, 12, 5, 3, 17, 0, 0, time.UTC)); got != "UTC" {
		t.Fatalf("localTimezoneLabel(UTC) = %q, want UTC", got)
	}
	// WSL Windows user paths scrub cleanly without eating /Users/.
	gotScrub := scrubSecrets("/mnt/c/Users/DEMO/AppData/Local/Python", "/home/demo")
	if gotScrub != "/mnt/c/Users/~/AppData/Local/Python" {
		t.Fatalf("scrubSecrets WSL path = %q, want /mnt/c/Users/~/AppData/Local/Python", gotScrub)
	}
}

// omitted-item review explicitly names held/own
// packages including reasonSubject, and Send All records Track consent so
// omitted_count drops to zero on re-projection.
func TestInteractiveSendAllAndOmittedBreakdown(t *testing.T) {
	cdx := `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "metadata": {
    "component": { "type": "application", "name": "demoapp", "version": "0.0.0", "purl": "pkg:npm/demoapp@0.0.0" }
  },
  "components": [
    { "type": "library", "name": "lodash", "version": "4.17.21", "purl": "pkg:npm/lodash@4.17.21" },
    { "type": "library", "name": "@corp/secret", "version": "1.0.0", "purl": "pkg:npm/%40corp/secret@1.0.0" }
  ]
}`
	dir := t.TempDir()
	cfg := Config{
		Private: []string{"@corp/*"},
		Consent: filepath.Join(dir, "consent.json"),
	}
	p, err := Project([]byte(cdx), "cyclonedx", Rules{Private: cfg.Private})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Rows) != 1 || p.Omitted != 2 {
		t.Fatalf("before consent: rows=%d omitted=%d", len(p.Rows), p.Omitted)
	}
	rev := reviewableHeld(p)
	if len(rev) != 2 {
		t.Fatalf("expected 2 reviewable held items (including root subject), got %+v", rev)
	}
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"demoapp"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	attachHeldLocations([]discoveredTarget{{Stack: "npm", Path: dir, RelDir: "."}}, rev)
	var out bytes.Buffer
	ui := &termUI{out: &out, width: 80}
	ui.renderOmittedBreakdown(p, rev)
	if !strings.Contains(out.String(), "npm/demoapp") || !strings.Contains(out.String(), "package.json") ||
		!strings.Contains(out.String(), "root package") || !strings.Contains(out.String(), "npm/@corp/secret") {
		t.Fatalf("breakdown missing held items/locations/reasons:\n%s", out.String())
	}

	// Ready-to-send menu omits redundant "Choose per package" when only 1 item is held,
	// and includes it when 2+ items are held.
	oneActs := readyToSendActions(p, rev[:1], false, "https://127.0.0.1:8443")
	for _, a := range oneActs {
		if a.id == "decide" {
			t.Fatalf("single held item should not show Choose per package: %+v", oneActs)
		}
	}
	if oneActs[0].id != "send" || oneActs[1].id != "sendall" || !strings.Contains(oneActs[1].label, "+ 1 local") {
		t.Fatalf("unexpected single-item actions: %+v", oneActs)
	}
	twoActs := readyToSendActions(p, rev, false, "https://127.0.0.1:8443")
	hasDecide := false
	for _, a := range twoActs {
		if a.id == "decide" {
			hasDecide = true
		}
	}
	if !hasDecide {
		t.Fatalf("multi held items should include Choose per package: %+v", twoActs)
	}

	// Send All records Track consent for every reviewable item and drops omitted to 0.
	consent, err := applySendAll(cfg, p)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := Project([]byte(cdx), "cyclonedx", Rules{Private: cfg.Private, Consent: consent})
	if err != nil {
		t.Fatal(err)
	}
	if len(p2.Rows) != 3 || p2.Omitted != 0 {
		t.Fatalf("after Send All: rows=%d omitted=%d (want 3, 0)", len(p2.Rows), p2.Omitted)
	}
}

// merging multiple sub-inventories (e.g., npm + Go)
// produces one deduplicated projection JSON preserving omitted_count and Go's
// declared stdlib floor, and round-trips cleanly through Project.
func TestMergeCombinedInventory(t *testing.T) {
	npmDoc := []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "components": [
    { "type": "library", "name": "lodash", "version": "4.17.21", "purl": "pkg:npm/lodash@4.17.21" }
  ]
}`)
	goDoc := []byte(`{
  "components": [
    { "ecosystem": "golang", "name": "stdlib", "version": "" },
    { "ecosystem": "golang", "name": "golang.org/x/net", "version": "v0.25.0" }
  ],
  "omitted_count": 1,
  "go_mod": [
    { "file": "api/go.mod", "go": "1.22.5", "toolchain": true }
  ]
}`)
	pNpm, err := Project(npmDoc, "", Rules{})
	if err != nil {
		t.Fatal(err)
	}
	pGo, err := Project(goDoc, "", Rules{})
	if err != nil {
		t.Fatal(err)
	}
	merged, rawJSON, err := mergeProjections([]Projection{pNpm, pGo}, extractGoMods(goDoc))
	if err != nil {
		t.Fatal(err)
	}
	if len(merged.Rows) != 3 || merged.Omitted != 1 {
		t.Fatalf("merged: rows=%d omitted=%d", len(merged.Rows), merged.Omitted)
	}
	// Round-trip the merged JSON through Project("projection") to verify Inbound compatibility.
	rt, err := Project(rawJSON, "projection", Rules{})
	if err != nil {
		t.Fatalf("round-trip Project failed: %v\n%s", err, rawJSON)
	}
	if len(rt.Rows) != 3 || rt.Omitted != 1 || !rt.Floor.Enforced || rt.Floor.Floor != "1.22.5" {
		t.Fatalf("round-trip mismatch: rows=%d omitted=%d floor=%+v", len(rt.Rows), rt.Omitted, rt.Floor)
	}
}

func TestInteractiveRemoveLocalSource(t *testing.T) {
	pkDir := t.TempDir()
	binDir := filepath.Join(pkDir, "bin")
	srcDir := filepath.Join(pkDir, "lab-417ae84c")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, SetupConfig), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Safety guards: refuses bin, parent, and non-source folders.
	if err := removeLocalSource(pkDir, binDir); err == nil {
		t.Fatal("expected refusal for bin directory")
	}
	if err := removeLocalSource(pkDir, pkDir); err == nil {
		t.Fatal("expected refusal for patchkeepDir itself")
	}
	if err := removeLocalSource(pkDir, filepath.Dir(pkDir)); err == nil {
		t.Fatal("expected refusal for parent directory")
	}
	// Valid local source folder is removed cleanly.
	if err := removeLocalSource(pkDir, srcDir); err != nil {
		t.Fatalf("removeLocalSource: %v", err)
	}
	if exists(srcDir) {
		t.Fatal("source folder still exists after removeLocalSource")
	}
}

func TestInteractiveStateTimeAndStaleness(t *testing.T) {
	ts, ok := parseStateTime("2026-12-01 09:27:29 -0500")
	if !ok || ts.Year() != 2026 || ts.Month() != 12 || ts.Day() != 1 || ts.Hour() != 9 || ts.Minute() != 27 {
		t.Fatalf("parseStateTime local format: ok=%v ts=%v", ok, ts)
	}
	if _, ok := parseStateTime("2026-12-01T14:27:29Z"); !ok {
		t.Fatal("parseStateTime RFC3339 failed")
	}
	for d, want := range map[time.Duration]string{
		20 * time.Second:   "just now",
		73 * time.Minute:   "73m ago",
		14 * time.Hour:     "14h ago",
		6 * 24 * time.Hour: "6d ago",
	} {
		if got := humanAge(d); got != want {
			t.Fatalf("humanAge(%v) = %q, want %q", d, got, want)
		}
	}
	now := time.Now()
	if got := stalenessColor(now.Add(-6*24*time.Hour), now); got != colDim {
		t.Fatalf("6d color = %q, want colDim", got)
	}
	if got := stalenessColor(now.Add(-8*24*time.Hour), now); got != colAmber {
		t.Fatalf("8d color = %q, want colAmber", got)
	}
	if got := stalenessColor(now.Add(-15*24*time.Hour), now); got != colRed {
		t.Fatalf("15d color = %q, want colRed", got)
	}
}

func TestInteractiveInspectJSONFormatAndStandIn(t *testing.T) {
	// 1. formatInspectJSON turns minified report JSON into readable multi-line
	// JSON with 1 component per line while remaining valid, equivalent JSON.
	raw := []byte(`{"run_id":"run-1","sequence":42,"collected_at":"2026-12-01T14:45:00Z","omitted_count":1,"components":[{"ecosystem":"npm","name":"lodash","version":"4.17.21"},{"ecosystem":"npm","name":"zod","version":"3.25.76"}]}`)
	lines := formatInspectJSON(raw)
	joined := strings.Join(lines, "\n")
	if !json.Valid([]byte(joined)) {
		t.Fatalf("formatInspectJSON emitted invalid JSON:\n%s", joined)
	}
	if len(lines) < 8 || !strings.Contains(joined, `    {"ecosystem": "npm", "name": "lodash", "version": "4.17.21"},`) {
		t.Fatalf("expected one component per line, got:\n%s", joined)
	}

	// 2. viewScrollable filters and collapses cleanly on q in decorated mode.
	var out bytes.Buffer
	ui := &termUI{
		in:    &seqReader{chunks: [][]byte{[]byte("/"), []byte("z"), []byte("o"), []byte("d"), []byte("\r"), []byte("q")}},
		out:   &out,
		deco:  true,
		utf:   true,
		width: 80,
	}
	if err := ui.viewScrollable("Outgoing JSON", "Sub", lines); err != nil {
		t.Fatalf("viewScrollable: %v", err)
	}
	if !strings.Contains(out.String(), "zod") || !strings.Contains(out.String(), "\x1b[J") {
		t.Fatalf("expected filtered match and clean collapse, got %q", out.String())
	}

	// 3. The helper's stand-in version "0.0.0-patchkeep-stand-in" is never sent,
	// even when the owner explicitly tracks the root subject package.
	cdx := `{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"component":{"type":"application","name":"lab-tooling","version":"0.0.0-patchkeep-stand-in","purl":"pkg:npm/lab-tooling@0.0.0-patchkeep-stand-in"}},"components":[{"type":"library","name":"lodash","version":"4.17.21","purl":"pkg:npm/lodash@4.17.21"}]}`
	p, err := Project([]byte(cdx), "cyclonedx", Rules{Consent: Consent{Track: []string{"npm/lab-tooling"}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range p.Rows {
		if r.Name == "lab-tooling" && r.Version != "" {
			t.Fatalf("stand-in version leaked into tracked row: %+v", r)
		}
	}
}

func TestRepoScanRequiresEmbeddedHelper(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.Mkdir("scripts", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("scripts/patchkeep-inventory.sh", []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "bin"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ui := &termUI{patchkeepDir: dir, out: io.Discard}
	_, err := ui.scanTargetsReviewSend(context.Background(), &localSource{}, []discoveredTarget{{Stack: "host", Path: "."}})
	if runtime.GOOS == "windows" {
		if err == nil || !strings.Contains(err.Error(), "requires a Unix shell") {
			t.Fatalf("expected Windows Unix-shell guidance, got %v", err)
		}
	} else if err == nil || !strings.Contains(err.Error(), "embedded inventory helper") {
		t.Fatalf("expected managed helper install failure, got %v", err)
	}
}

func TestEmbeddedHelperAndDefaultOrigin(t *testing.T) {
	dir := t.TempDir()
	got := materializeEmbeddedHelper(dir)
	if got == "" {
		t.Fatal("materializeEmbeddedHelper returned empty path")
	}
	raw, err := os.ReadFile(got)
	if err != nil {
		t.Fatalf("read materialized helper: %v", err)
	}
	if !bytes.HasPrefix(raw, []byte("#!/bin/sh\n")) {
		t.Fatalf("materialized helper does not start with POSIX sh shebang")
	}
	info, err := os.Stat(got)
	if err != nil || info.Mode()&0o100 == 0 {
		t.Fatalf("materialized helper not executable: mode=%v err=%v", info.Mode(), err)
	}

	// Overwrite with stale content and confirm materializeEmbeddedHelper refreshes it.
	if err := os.WriteFile(got, []byte("#!/bin/sh\necho stale\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got2 := materializeEmbeddedHelper(dir)
	raw2, err := os.ReadFile(got2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, raw2) {
		t.Fatal("materializeEmbeddedHelper did not refresh stale script")
	}

	// Default console origin points to app.patkp.com, not patkp.com or loopback.
	t.Setenv("PATCHKEEP_CONSOLE_URL", "")
	ui := &termUI{patchkeepDir: dir}
	want := "https://app.patkp.com/source/11111111-1111-1111-1111-111111111111"
	if u := ui.resultsURL(&localSource{cfg: Config{Source: "11111111-1111-1111-1111-111111111111"}}); u != want {
		t.Fatalf("resultsURL = %q, want %q", u, want)
	}
}

func TestMaterializeEmbeddedHelperTightensOwnedGroupWritableDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX umask 0002 / 0775 directory permission check")
	}
	dir := filepath.Join(t.TempDir(), ".patchkeep")
	if err := os.Mkdir(dir, 0o775); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o775); err != nil {
		t.Fatal(err)
	}
	binDir := filepath.Join(dir, "bin")
	if err := os.Mkdir(binDir, 0o775); err != nil {
		t.Fatal(err)
	}
	// Explicitly chmod in case the test runner's umask masked off 0o020.
	if err := os.Chmod(binDir, 0o775); err != nil {
		t.Fatal(err)
	}
	stalePath := filepath.Join(binDir, "patchkeep-inventory.sh")
	if err := os.WriteFile(stalePath, []byte("#!/bin/sh\necho dec3-stale\n"), 0o775); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stalePath, 0o775); err != nil {
		t.Fatal(err)
	}

	got := materializeEmbeddedHelper(dir)
	if got == "" {
		t.Fatal("materializeEmbeddedHelper rejected owned 0775 bin dir")
	}
	pinfo, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if pinfo.Mode().Perm()&0o022 != 0 {
		t.Fatalf("patchkeep dir mode = %#o, want group/other write bits cleared", pinfo.Mode().Perm())
	}
	binfo, err := os.Lstat(binDir)
	if err != nil {
		t.Fatal(err)
	}
	if binfo.Mode().Perm()&0o022 != 0 {
		t.Fatalf("bin dir mode = %#o, want group/other write bits cleared", binfo.Mode().Perm())
	}
	raw, err := os.ReadFile(got)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("dec3-stale")) {
		t.Fatal("materializeEmbeddedHelper left stale 0775 helper script in place")
	}
	finfo, err := os.Lstat(got)
	if err != nil {
		t.Fatal(err)
	}
	if !isSafeHelperFile(finfo) {
		t.Fatalf("materialized helper mode = %#o, want safe executable file", finfo.Mode().Perm())
	}

	// Symlinked bin directory and symlinked patchkeepDir must both be rejected.
	symParent := t.TempDir()
	realTarget := t.TempDir()
	if err := os.Chmod(realTarget, 0o775); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realTarget, filepath.Join(symParent, "bin")); err != nil {
		t.Fatal(err)
	}
	if gotSym := materializeEmbeddedHelper(symParent); gotSym != "" {
		t.Fatalf("materializeEmbeddedHelper accepted symlinked bin dir: %q", gotSym)
	}
	symRoot := filepath.Join(t.TempDir(), "pk-link")
	if err := os.Symlink(realTarget, symRoot); err != nil {
		t.Fatal(err)
	}
	if gotRootSym := materializeEmbeddedHelper(symRoot); gotRootSym != "" {
		t.Fatalf("materializeEmbeddedHelper accepted symlinked patchkeepDir: %q", gotRootSym)
	}
}

func TestInstallBinaryAndEnsureTools(t *testing.T) {
	pkDir := filepath.Join(t.TempDir(), ".patchkeep")
	srcDir := t.TempDir()
	srcBin := filepath.Join(srcDir, "patchkeep-downloaded")
	want := []byte("#!/bin/sh\necho fake-patchkeep-binary\n")
	if err := os.WriteFile(srcBin, want, 0o600); err != nil {
		t.Fatal(err)
	}

	got := installBinaryTo(srcBin, pkDir)
	if got == "" {
		t.Fatal("installBinaryTo returned empty path")
	}
	raw, err := os.ReadFile(got)
	if err != nil || !bytes.Equal(raw, want) {
		t.Fatalf("installed binary bytes mismatch: err=%v len=%d", err, len(raw))
	}
	info, err := os.Stat(got)
	if err != nil || info.Mode()&0o100 == 0 {
		t.Fatalf("installed binary not executable: mode=%v err=%v", info.Mode(), err)
	}

	// Idempotent second call when bytes already match.
	if got2 := installBinaryTo(srcBin, pkDir); got2 != got {
		t.Fatalf("idempotent installBinaryTo returned %q, want %q", got2, got)
	}

	// Replace a symlink atomically without modifying the symlink target.
	victim := filepath.Join(srcDir, "victim.txt")
	if err := os.WriteFile(victim, []byte("untouched-target"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(got); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, got); err != nil {
		t.Fatal(err)
	}
	if got3 := installBinaryTo(srcBin, pkDir); got3 != got {
		t.Fatalf("symlink replacement returned %q, want %q", got3, got)
	}
	if linfo, err := os.Lstat(got); err != nil || linfo.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("destination is still a symlink or missing: mode=%v err=%v", linfo, err)
	}
	if vbytes, err := os.ReadFile(victim); err != nil || string(vbytes) != "untouched-target" {
		t.Fatalf("symlink target was modified: %q err=%v", vbytes, err)
	}

	// ensureInstalledTools skips .test executables while materializing the helper.
	binPath, helperPath := ensureInstalledTools(pkDir)
	if binPath != "" {
		t.Fatalf("expected ensureInstalledTools to skip go test executable, got %q", binPath)
	}
	if helperPath == "" {
		t.Fatal("expected ensureInstalledTools to materialize helper script")
	}
	if _, err := os.Stat(helperPath); err != nil {
		t.Fatalf("materialized helper missing: %v", err)
	}
}

func TestPromptLineCapturesSingleChunkPasteAndBracketedPaste(t *testing.T) {
	// Plain burst paste delivered in a single Read chunk.
	var out bytes.Buffer
	ui := &termUI{
		in:    bytes.NewBufferString("Sample API requirements\r"),
		out:   &out,
		width: 80,
	}
	got, ok, err := ui.promptLine("Source name", "")
	if err != nil || !ok {
		t.Fatalf("promptLine burst failed: ok=%v err=%v", ok, err)
	}
	if got != "Sample API requirements" {
		t.Fatalf("promptLine burst dropped bytes: got %q (%d chars), want %q (23 chars)", got, len(got), "Sample API requirements")
	}

	// Bracketed paste wrapped with ESC[200~ ... ESC[201~ in one chunk.
	out.Reset()
	ui2 := &termUI{
		in:    bytes.NewBufferString("\x1b[200~Sample API requirements\x1b[201~\r"),
		out:   &out,
		width: 80,
	}
	got2, ok2, err2 := ui2.promptLine("Source name", "")
	if err2 != nil || !ok2 {
		t.Fatalf("promptLine bracketed paste failed: ok=%v err=%v", ok2, err2)
	}
	if got2 != "Sample API requirements" {
		t.Fatalf("promptLine bracketed paste mismatch: got %q, want %q", got2, "Sample API requirements")
	}
}

func TestPrioritizeDetectedTargetsBySourceName(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"package-lock.json", "uv.lock"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	detected := detectTargets(dir)
	if len(detected) < 2 {
		t.Fatalf("expected at least 2 detected targets, got %+v", detected)
	}
	if detected[0].stack != "npm" {
		t.Fatalf("expected default order npm first, got %+v", detected)
	}

	ordered := prioritizeDetectedTargets(detected, "Example Python uv")
	if ordered[0].stack != "python" {
		t.Fatalf("expected python promoted first for %q, got %+v", "Example Python uv", ordered)
	}
	if ordered[1].stack != "npm" {
		t.Fatalf("expected npm second, got %+v", ordered)
	}

	// Non-matching word ("mango") must not trigger Go promotion.
	if pref := preferredStackForSourceName("mango-service"); pref != "" {
		t.Fatalf("expected no stack hint for %q, got %q", "mango-service", pref)
	}
	if pref := preferredStackForSourceName("golang-api"); pref != "go-modules" {
		t.Fatalf("expected go-modules hint for %q, got %q", "golang-api", pref)
	}
	if pref := preferredStackForSourceName("frontend-react"); pref != "npm" {
		t.Fatalf("expected npm hint for %q, got %q", "frontend-react", pref)
	}
}

func TestScanCancelDoesNotOverwriteSourceMeta(t *testing.T) {
	dir := t.TempDir()
	srcDir := filepath.Join(dir, "src")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	tokPath := filepath.Join(srcDir, "source.token")
	if err := os.WriteFile(tokPath, []byte("tok-test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(srcDir, "source.json")
	cfgRaw := `{"url":"https://127.0.0.1:1","source":"00000000-0000-4000-8000-0000000000a1","ca_file":"inbound-ca.pem","token_file":"source.token","input":"inventory.json","spool_dir":"spool","consent_file":"consent.json"}`
	if err := os.WriteFile(cfgPath, []byte(cfgRaw+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	origMeta := sourceMeta{
		ProjectName: "Demo",
		SourceName:  "Example Python uv",
		LastRepo:    "/original/python-repo",
		LastStack:   "python",
		LastTargets: []savedTarget{{Stack: "python", Path: "/original/python-repo"}},
	}
	saveSourceMeta(srcDir, origMeta)

	sbomPath := filepath.Join(dir, "sample.cdx.json")
	sbomJSON := `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"lodash","version":"4.17.21","purl":"pkg:npm/lodash@4.17.21"}]}`
	if err := os.WriteFile(sbomPath, []byte(sbomJSON+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := loadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	src := localSource{
		folder:  srcDir,
		name:    "src",
		cfgPath: cfgPath,
		cfg:     cfg,
		meta:    origMeta,
	}

	sp, err := openSpool(cfg.Spool)
	if err != nil {
		t.Fatal(err)
	}
	err = sp.save(State{Version: 1, Source: cfg.Source, Epoch: 7, Next: 42})
	sp.close()
	if err != nil {
		t.Fatal(err)
	}
	stateFile := filepath.Join(cfg.Spool, "state.json")
	before, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	ui := &termUI{
		in:    bytes.NewBufferString("q"), // cancel in offline review menu
		out:   &out,
		width: 80,
		cwd:   dir,
	}
	sent, err := ui.scanTargetsReviewSend(context.Background(), &src, []discoveredTarget{
		{Stack: "sbom", Path: sbomPath, RelDir: ".", Scannable: true},
	})
	if err != nil {
		t.Fatalf("scanTargetsReviewSend returned error on cancel: %v", err)
	}
	if sent {
		t.Fatal("expected sent=false when cancelled in offline review")
	}

	if data, err := os.ReadFile(stateFile); err != nil || !bytes.Equal(before, data) {
		t.Fatalf("cancel changed the existing spool state (read error: %v)", err)
	}
	after := loadSourceMeta(srcDir)
	if after.LastRepo != origMeta.LastRepo || after.LastStack != origMeta.LastStack || len(after.LastTargets) != 1 || after.LastTargets[0].Stack != "python" {
		t.Fatalf("cancel overwrote sourceMeta: got %+v, want %+v", after, origMeta)
	}
	if internalLabelPattern.MatchString(out.String()) {
		t.Fatalf("public CLI output leaked internal ID %s", out.String())
	}
}

func TestOscLinkDoesNotEmitRawOSC8(t *testing.T) {
	ui := &termUI{deco: true}
	got := ui.oscLink("https://app.patkp.com/#/pair/ABCD-1234")
	if strings.Contains(got, "]8;;") || strings.Contains(got, "\x1b]") {
		t.Fatalf("oscLink emitted raw OSC-8 escape sequence: %q", got)
	}
	if !strings.Contains(got, "https://app.patkp.com/#/pair/ABCD-1234") {
		t.Fatalf("oscLink missing URL: %q", got)
	}
}

func TestReadKeyHandlesSplitUTF8AndSplitEscapeSequences(t *testing.T) {
	// 1. 3-byte UTF-8 runes delivered 1 byte per Read.
	text := "日本語"
	var byteChunks [][]byte
	for _, b := range []byte(text) {
		byteChunks = append(byteChunks, []byte{b})
	}
	byteChunks = append(byteChunks, []byte{'\r'})
	var out bytes.Buffer
	uiUTF := &termUI{in: &seqReader{chunks: byteChunks}, out: &out, width: 80}
	gotUTF, ok, err := uiUTF.promptLine("Name", "")
	if err != nil || !ok || gotUTF != text {
		t.Fatalf("1-byte-per-Read UTF-8 failed: got=%q ok=%v err=%v", gotUTF, ok, err)
	}

	// 2. Split CSI arrow key ("\x1b[" + "A") and split SS3 arrow key ("\x1bO" + "B").
	uiArrow := &termUI{
		in:    &seqReader{chunks: [][]byte{[]byte("\x1b["), []byte("A"), []byte("\x1bO"), []byte("B")}},
		out:   &out,
		width: 80,
	}
	ev1, err1 := uiArrow.readKey()
	if err1 != nil || ev1.kind != keyUp {
		t.Fatalf("split CSI up arrow failed: ev=%+v err=%v", ev1, err1)
	}
	ev2, err2 := uiArrow.readKey()
	if err2 != nil || ev2.kind != keyDown {
		t.Fatalf("split SS3 down arrow failed: ev=%+v err=%v", ev2, err2)
	}

	// 3. Split bracketed paste delimiter ("\x1b[20" + "0~" + text + "\x1b[20" + "1~" + "\r").
	out.Reset()
	uiPaste := &termUI{
		in: &seqReader{chunks: [][]byte{
			[]byte("\x1b[20"), []byte("0~"),
			[]byte("Sample API"),
			[]byte("\x1b[20"), []byte("1~"),
			[]byte("\r"),
		}},
		out:   &out,
		width: 80,
	}
	gotPaste, okP, errP := uiPaste.promptLine("Name", "")
	if errP != nil || !okP || gotPaste != "Sample API" {
		t.Fatalf("split bracketed paste failed: got=%q ok=%v err=%v", gotPaste, okP, errP)
	}
}

// distinguish a standalone Esc keypress from an ANSI escape sequence
// split immediately after the leading 0x1b byte across two Read calls.
func TestReadKeyLoneEscSplitLookahead(t *testing.T) {
	var out bytes.Buffer

	// 1. Split CSI arrow immediately after ESC: "\x1b" + "[A" -> keyUp.
	uiArrow := &termUI{
		in:    &seqReader{chunks: [][]byte{[]byte("\x1b"), []byte("[A")}},
		out:   &out,
		width: 80,
	}
	ev, err := uiArrow.readKey()
	if err != nil || ev.kind != keyUp {
		t.Fatalf("split ESC + [A failed: ev=%+v err=%v", ev, err)
	}

	// 2. Split bracketed paste immediately after ESC: "\x1b" + "[200~hello\x1b" + "[201~\r" -> "hello".
	out.Reset()
	uiPaste := &termUI{
		in: &seqReader{chunks: [][]byte{
			[]byte("\x1b"),
			[]byte("[200~hello\x1b"),
			[]byte("[201~\r"),
		}},
		out:   &out,
		width: 80,
	}
	got, ok, err := uiPaste.promptLine("Name", "")
	if err != nil || !ok || got != "hello" {
		t.Fatalf("split ESC bracketed paste failed: got=%q ok=%v err=%v", got, ok, err)
	}

	// 3. Standalone "\x1b" at EOF still returns keyBack cleanly without hanging.
	uiEscEOF := &termUI{
		in:    &seqReader{chunks: [][]byte{[]byte("\x1b")}},
		out:   &out,
		width: 80,
	}
	evEsc, errEsc := uiEscEOF.readKey()
	if errEsc != nil || evEsc.kind != keyBack {
		t.Fatalf("standalone ESC at EOF failed: ev=%+v err=%v", evEsc, errEsc)
	}

	// 4. Standalone "\x1b" followed by non-sequence key "q" returns keyBack then 'q' without dropping 'q'.
	uiEscQ := &termUI{
		in:    &seqReader{chunks: [][]byte{[]byte("\x1b"), []byte("q")}},
		out:   &out,
		width: 80,
	}
	ev1, err1 := uiEscQ.readKey()
	ev2, err2 := uiEscQ.readKey()
	if err1 != nil || ev1.kind != keyBack || err2 != nil || ev2.kind != keyRune || ev2.r != 'q' {
		t.Fatalf("ESC then q failed: ev1=%+v err1=%v ev2=%+v err2=%v", ev1, err1, ev2, err2)
	}

	// 5. Real os.Pipe() (open writer, no EOF): standalone "\x1b" returns keyBack
	// within bounded timeout, and delayed split "\x1b" + "[A" resolves to keyUp.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	uiPipe := &termUI{in: r, inFile: r, out: &out, width: 80}

	if _, err := w.Write([]byte("\x1b")); err != nil {
		t.Fatal(err)
	}
	done := make(chan keyEvent, 1)
	go func() {
		k, _ := uiPipe.readKey()
		done <- k
	}()
	select {
	case k := <-done:
		if k.kind != keyBack {
			t.Fatalf("open-pipe standalone ESC got %+v, want keyBack", k)
		}
	case <-time.After(time.Second):
		t.Fatal("open-pipe standalone ESC hung waiting for continuation byte")
	}

	if _, err := w.Write([]byte("\x1b")); err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(3 * time.Millisecond)
		_, _ = w.Write([]byte("[A"))
	}()
	evPipeArrow, errPipeArrow := uiPipe.readKey()
	if errPipeArrow != nil || evPipeArrow.kind != keyUp {
		t.Fatalf("open-pipe split ESC + [A got ev=%+v err=%v, want keyUp", evPipeArrow, errPipeArrow)
	}
}

// U8 (a): macOS scheduleFlow leads with LaunchAgent (launchd) options,
// emits valid XML plist with --scheduled, and keeps Linux directly on cron.
func TestScheduleFlowDarwinAndLinux(t *testing.T) {
	root := t.TempDir()
	agentDir := filepath.Join(root, "LaunchAgents")
	srcDir := filepath.Join(root, "web-app-12345678")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	src := localSource{
		folder:  srcDir,
		name:    "web-app-12345678",
		cfgPath: filepath.Join(srcDir, "source.json"),
		cfg:     Config{Source: "00000000-0000-4000-8000-0000000000b2"},
		meta:    sourceMeta{ProjectName: "Shop", SourceName: "web", LastRepo: "/tmp/repo & docs", LastStack: "npm"},
	}

	// 1. Direct buildLaunchdPlistWith emits valid XML with --scheduled and escaped paths.
	label, filename, plistXML, logFile := buildLaunchdPlistWith("/opt/bin/patchkeep-inventory.sh", "/opt/bin/patchkeep", src, "npm", "/tmp/repo & docs")
	if label != "com.patkp.refresh.web-app-12345678" || filename != "com.patkp.refresh.web-app-12345678.plist" {
		t.Fatalf("unexpected label/filename: %q / %q", label, filename)
	}
	if !strings.Contains(plistXML, "--scheduled") || !strings.Contains(plistXML, "<integer>3</integer>") || !strings.Contains(plistXML, "<integer>17</integer>") {
		t.Fatalf("plist missing expected schedule or --scheduled flag:\n%s", plistXML)
	}
	if !strings.Contains(plistXML, "<key>AssociatedBundleIdentifiers</key>") ||
		!strings.Contains(plistXML, "<string>com.patkp.patkp</string>") ||
		!strings.Contains(plistXML, "<string>com.patkp.desktop</string>") {
		t.Fatalf("plist missing AssociatedBundleIdentifiers for macOS Background Activity icon:\n%s", plistXML)
	}
	// Verify enclosing PatchKeep.app bundle detection for lsregister.
	appBundle := filepath.Join(root, ".patkp", "PatchKeep.app")
	if err := os.MkdirAll(filepath.Join(appBundle, "Contents", "MacOS"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appBundle, "Contents", "Info.plist"), []byte("<plist/>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := findEnclosingMacOSAppBundle(filepath.Join(appBundle, "Contents", "MacOS", "patkp"), ""); got != appBundle {
		t.Fatalf("findEnclosingMacOSAppBundle(enclosing) = %q, want %q", got, appBundle)
	}
	if got := findEnclosingMacOSAppBundle("/usr/local/bin/patkp", root); got != appBundle {
		t.Fatalf("findEnclosingMacOSAppBundle(home fallback) = %q, want %q", got, appBundle)
	}
	if got := findEnclosingMacOSAppBundle("/usr/local/bin/patkp", filepath.Join(root, "empty-home")); got != "" {
		t.Fatalf("findEnclosingMacOSAppBundle(absent) = %q, want empty", got)
	}
	// installBinaryTo must preserve the macOS bundle symlink when it resolves
	// to the running executable inside ~/.patkp/PatchKeep.app, while replacing unrelated symlinks.
	patkpDir := filepath.Join(root, ".patkp")
	bundleBin := filepath.Join(patkpDir, "PatchKeep.app", "Contents", "MacOS", installedBinaryName())
	if err := os.WriteFile(bundleBin, []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	binDir := filepath.Join(patkpDir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dstLink := filepath.Join(binDir, installedBinaryName())
	if err := os.Symlink(filepath.Join("..", "PatchKeep.app", "Contents", "MacOS", installedBinaryName()), dstLink); err != nil {
		t.Fatal(err)
	}
	if got := installBinaryTo(bundleBin, patkpDir); got != absPath(dstLink) {
		t.Fatalf("installBinaryTo(bundle symlink) = %q, want %q", got, absPath(dstLink))
	}
	if li, err := os.Lstat(dstLink); err != nil || li.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("expected bundle symlink to be preserved, got mode=%v err=%v", li.Mode(), err)
	}
	// An unrelated symlink pointing outside the local PatchKeep.app bundle must still be replaced.
	otherBin := filepath.Join(root, "other-patkp")
	if err := os.WriteFile(otherBin, []byte("#!/bin/sh\necho other\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(dstLink)
	if err := os.Symlink(otherBin, dstLink); err != nil {
		t.Fatal(err)
	}
	if got := installBinaryTo(otherBin, patkpDir); got != absPath(dstLink) {
		t.Fatalf("installBinaryTo(unrelated symlink) = %q, want %q", got, absPath(dstLink))
	}
	if li, err := os.Lstat(dstLink); err != nil || li.Mode()&os.ModeSymlink != 0 || !li.Mode().IsRegular() {
		t.Fatalf("expected unrelated symlink to be replaced by regular file, got mode=%v err=%v", li.Mode(), err)
	}
	if !strings.Contains(plistXML, "&amp;") || !strings.Contains(plistXML, xmlEscape(logFile)) {
		t.Fatalf("plist missing XML escaping or log path:\n%s", plistXML)
	}
	var parsed any
	if err := xml.Unmarshal([]byte(plistXML), &parsed); err != nil {
		t.Fatalf("plist XML did not parse cleanly: %v\n%s", err, plistXML)
	}

	// 2. macOS: "Show launchd plist only" displays LaunchAgent menu and valid XML without writing files.
	var out bytes.Buffer
	uiShow := &termUI{
		in:             &seqReader{chunks: [][]byte{[]byte("\x1b[B"), []byte("\r")}}, // option 2: launchd-show
		out:            &out,
		width:          80,
		goos:           "darwin",
		launchAgentDir: agentDir,
	}
	if err := uiShow.scheduleFlow(context.Background(), src, "npm", "/tmp/repo"); err != nil {
		t.Fatalf("darwin launchd-show failed: %v", err)
	}
	showOut := out.String()
	for _, want := range []string{
		"Install macOS LaunchAgent (recommended)",
		"Show launchd plist only (install manually)",
		"Cron fallback (daily / weekly / show lines)",
		"com.patkp.refresh.web-app-12345678",
		"<plist version=\"1.0\">",
		"--scheduled",
	} {
		if !strings.Contains(showOut, want) {
			t.Fatalf("darwin launchd-show missing %q:\n%s", want, showOut)
		}
	}
	if internalLabelPattern.MatchString(showOut) {
		t.Fatalf("public CLI output must not expose internal ID:\n%s", showOut)
	}
	if _, err := os.Stat(filepath.Join(agentDir, filename)); !os.IsNotExist(err) {
		t.Fatalf("launchd-show must not touch LaunchAgents dir, stat err=%v", err)
	}

	// 3. macOS: "Install macOS LaunchAgent (recommended)" writes valid plist and runs launchctl unload + load.
	out.Reset()
	var launchctlCalls [][]string
	uiInstall := &termUI{
		in:             &seqReader{chunks: [][]byte{[]byte("\r")}}, // option 1: launchd-install
		out:            &out,
		width:          80,
		goos:           "darwin",
		launchAgentDir: agentDir,
		runLaunchctl: func(_ context.Context, args ...string) ([]byte, error) {
			launchctlCalls = append(launchctlCalls, append([]string(nil), args...))
			return nil, nil
		},
	}
	if err := uiInstall.scheduleFlow(context.Background(), src, "npm", "/tmp/repo"); err != nil {
		t.Fatalf("darwin launchd-install failed: %v", err)
	}
	plistPath := filepath.Join(agentDir, filename)
	written, err := os.ReadFile(plistPath)
	if err != nil {
		t.Fatalf("expected installed plist at %s: %v", plistPath, err)
	}
	if err := xml.Unmarshal(written, &parsed); err != nil {
		t.Fatalf("installed plist is invalid XML: %v\n%s", err, written)
	}
	if !strings.Contains(string(written), "--scheduled") {
		t.Fatalf("installed plist missing --scheduled:\n%s", written)
	}
	domain := fmt.Sprintf("gui/%d", os.Getuid())
	serviceTarget := domain + "/" + label
	if len(launchctlCalls) != 3 ||
		len(launchctlCalls[0]) != 3 || launchctlCalls[0][0] != "bootout" || launchctlCalls[0][1] != domain || launchctlCalls[0][2] != plistPath ||
		len(launchctlCalls[1]) != 3 || launchctlCalls[1][0] != "bootstrap" || launchctlCalls[1][1] != domain || launchctlCalls[1][2] != plistPath ||
		len(launchctlCalls[2]) != 2 || launchctlCalls[2][0] != "print" || launchctlCalls[2][1] != serviceTarget {
		t.Fatalf("expected launchctl bootout + bootstrap + print calls, got: %#v", launchctlCalls)
	}
	if !strings.Contains(out.String(), "Installed macOS LaunchAgent") {
		t.Fatalf("expected install confirmation, got:\n%s", out.String())
	}

	// 3b. if launchctl bootstrap exits 0 (e.g. sandboxed session) but launchctl print
	// reports the service is not loaded, CLI MUST NOT report "Installed macOS LaunchAgent".
	out.Reset()
	uiFalsePositive := &termUI{
		in:             &seqReader{chunks: [][]byte{[]byte("\r")}}, // option 1: launchd-install
		out:            &out,
		width:          80,
		goos:           "darwin",
		launchAgentDir: agentDir,
		runLaunchctl: func(_ context.Context, args ...string) ([]byte, error) {
			if len(args) > 0 && (args[0] == "print" || args[0] == "list") {
				return []byte("Could not find service"), errors.New("exit status 113")
			}
			return []byte("Load failed: 5: Input/output error"), nil
		},
	}
	if err := uiFalsePositive.scheduleFlow(context.Background(), src, "npm", "/tmp/repo"); err != nil {
		t.Fatalf("darwin launchd-install false-positive check returned unexpected error: %v", err)
	}
	if strings.Contains(out.String(), "Installed macOS LaunchAgent") {
		t.Fatalf("must not report Installed macOS LaunchAgent when launchctl print fails:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "LaunchAgent is not loaded") || !strings.Contains(out.String(), "launchctl bootstrap gui/$(id -u)") {
		t.Fatalf("expected honest unloaded error and bootstrap hint, got:\n%s", out.String())
	}

	// 4. Linux: goes directly to cron options without showing macOS LaunchAgent.
	out.Reset()
	uiLinux := &termUI{
		in:    &seqReader{chunks: [][]byte{[]byte("\x1b[B"), []byte("\x1b[B"), []byte("\r")}}, // option 3: show cron
		out:   &out,
		width: 80,
		goos:  "linux",
	}
	if err := uiLinux.scheduleFlow(context.Background(), src, "npm", "/tmp/repo"); err != nil {
		t.Fatalf("linux scheduleFlow failed: %v", err)
	}
	linuxOut := out.String()
	if strings.Contains(linuxOut, "Install macOS LaunchAgent") {
		t.Fatalf("linux scheduleFlow must not offer macOS LaunchAgent:\n%s", linuxOut)
	}
	if !strings.Contains(linuxOut, "Attempt daily cron add now") || !strings.Contains(linuxOut, "17 3 * * *") {
		t.Fatalf("linux scheduleFlow missing cron options/lines:\n%s", linuxOut)
	}
	if internalLabelPattern.MatchString(linuxOut) {
		t.Fatalf("public CLI output must not expose internal ID:\n%s", linuxOut)
	}
}

// verify launchctl unload failures keep the plist intact and report
// failure honestly, while already-unloaded jobs and removeLocalSourceFlow tear
// down the macOS LaunchAgent cleanly.
func TestLaunchAgentUnloadFailureAndLocalSourceTeardown(t *testing.T) {
	root := t.TempDir()
	t.Setenv("PATH", root) // Source removal also checks cron. Never access the user crontab.
	pkDir := filepath.Join(root, ".patchkeep")
	agentDir := filepath.Join(root, "LaunchAgents")
	srcDir := filepath.Join(pkDir, "web-app-99887766")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "source.json"), []byte(`{"source":"00000000-0000-4000-8000-0000000000c3"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	src := localSource{
		folder:  srcDir,
		name:    "web-app-99887766",
		cfgPath: filepath.Join(srcDir, "source.json"),
		cfg:     Config{Source: "00000000-0000-4000-8000-0000000000c3"},
		meta:    sourceMeta{ProjectName: "Shop", SourceName: "web", LastRepo: "/tmp/repo", LastStack: "npm"},
	}

	// Install the LaunchAgent first.
	var out bytes.Buffer
	uiInstall := &termUI{
		in:             &seqReader{chunks: [][]byte{[]byte("\r")}}, // option 1: launchd-install
		out:            &out,
		width:          80,
		patchkeepDir:   pkDir,
		goos:           "darwin",
		launchAgentDir: agentDir,
		runLaunchctl: func(_ context.Context, _ ...string) ([]byte, error) {
			return nil, nil
		},
	}
	if err := uiInstall.scheduleFlow(context.Background(), src, "npm", "/tmp/repo"); err != nil {
		t.Fatalf("initial launchd-install failed: %v", err)
	}
	plistPath := filepath.Join(agentDir, "com.patkp.refresh.web-app-99887766.plist")
	if _, err := os.Stat(plistPath); err != nil {
		t.Fatalf("expected installed plist at %s: %v", plistPath, err)
	}

	// failing launchctl unload MUST keep plist on disk and report failure honestly.
	out.Reset()
	uiFailRemove := &termUI{
		in:             &seqReader{chunks: [][]byte{[]byte("\x1b[B"), []byte("\x1b[B"), []byte("\r")}}, // option 3: launchd-remove (list also fails -> saved-but-inactive menu)
		out:            &out,
		width:          80,
		patchkeepDir:   pkDir,
		goos:           "darwin",
		launchAgentDir: agentDir,
		runLaunchctl: func(_ context.Context, args ...string) ([]byte, error) {
			return []byte("Unload failed: 1: Operation not permitted"), os.ErrPermission
		},
	}
	err := uiFailRemove.scheduleFlow(context.Background(), src, "npm", "/tmp/repo")
	if err == nil {
		t.Fatalf("expected non-nil error when launchctl unload fails; out:\n%s", out.String())
	}
	if _, statErr := os.Stat(plistPath); statErr != nil {
		t.Fatalf("plist MUST NOT be deleted when launchctl unload fails: %v", statErr)
	}
	if strings.Contains(out.String(), "Removed macOS LaunchAgent") {
		t.Fatalf("must not claim removal succeeded on unload failure:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "Could not remove macOS LaunchAgent") {
		t.Fatalf("expected actionable error in output:\n%s", out.String())
	}

	// already-unloaded ("Could not find specified service.") is treated cleanly and removes stale plist.
	out.Reset()
	uiAlreadyUnloaded := &termUI{
		in:             &seqReader{chunks: [][]byte{[]byte("\x1b[B"), []byte("\x1b[B"), []byte("\r")}},
		out:            &out,
		width:          80,
		patchkeepDir:   pkDir,
		goos:           "darwin",
		launchAgentDir: agentDir,
		runLaunchctl: func(_ context.Context, _ ...string) ([]byte, error) {
			return []byte("Unload failed: 5: Could not find specified service"), os.ErrNotExist
		},
	}
	if err := uiAlreadyUnloaded.scheduleFlow(context.Background(), src, "npm", "/tmp/repo"); err != nil {
		t.Fatalf("already-unloaded LaunchAgent should remove cleanly, got err=%v", err)
	}
	if _, statErr := os.Stat(plistPath); !os.IsNotExist(statErr) {
		t.Fatalf("stale plist should be deleted when service is already unloaded, statErr=%v", statErr)
	}

	// Reinstall LaunchAgent, then run removeLocalSourceFlow -> unloads and deletes plist + local folder.
	out.Reset()
	uiReinstall := &termUI{
		in:             &seqReader{chunks: [][]byte{[]byte("\r")}},
		out:            &out,
		width:          80,
		patchkeepDir:   pkDir,
		goos:           "darwin",
		launchAgentDir: agentDir,
		runLaunchctl:   func(_ context.Context, _ ...string) ([]byte, error) { return nil, nil },
	}
	if err := uiReinstall.scheduleFlow(context.Background(), src, "npm", "/tmp/repo"); err != nil {
		t.Fatalf("reinstall failed: %v", err)
	}
	if _, err := os.Stat(plistPath); err != nil {
		t.Fatalf("expected reinstalled plist: %v", err)
	}

	out.Reset()
	var unloadCalls [][]string
	uiRemoveSrc := &termUI{
		in:             &seqReader{chunks: [][]byte{[]byte("\x1b[B"), []byte("\r")}}, // option 2: confirm local removal
		out:            &out,
		width:          80,
		patchkeepDir:   pkDir,
		goos:           "darwin",
		launchAgentDir: agentDir,
		runLaunchctl: func(_ context.Context, args ...string) ([]byte, error) {
			unloadCalls = append(unloadCalls, append([]string(nil), args...))
			return nil, nil
		},
	}
	removed, rerr := uiRemoveSrc.removeLocalSourceFlow(context.Background(), src)
	if rerr != nil || !removed {
		t.Fatalf("removeLocalSourceFlow failed: removed=%v err=%v out:\n%s", removed, rerr, out.String())
	}
	if len(unloadCalls) != 1 || unloadCalls[0][0] != "unload" || unloadCalls[0][1] != plistPath {
		t.Fatalf("expected launchctl unload call for %s, got %#v", plistPath, unloadCalls)
	}
	if _, statErr := os.Stat(plistPath); !os.IsNotExist(statErr) {
		t.Fatalf("LaunchAgent plist should be deleted on local source removal, statErr=%v", statErr)
	}
	if _, statErr := os.Stat(srcDir); !os.IsNotExist(statErr) {
		t.Fatalf("local source folder should be deleted, statErr=%v", statErr)
	}
}

func TestCronDualMarkerUpsertAndRemove(t *testing.T) {
	srcName := "web-12345678"
	legacyLine := "17 3 * * * /home/dev/.patchkeep/bin/patchkeep collect --scheduled # patchkeep:" + srcName
	newLine := "17 3 * * * /home/dev/.patkp/bin/patkp collect --scheduled # patkp:" + srcName
	otherLine := "0 * * * * /usr/local/bin/unrelated-job"
	both := strings.Join([]string{otherLine, legacyLine, newLine}, "\n") + "\n"

	// Removing a source when BOTH legacy and new markers exist must strip both.
	afterRem, removed := removeCronSourceLines(both, srcName)
	if !removed {
		t.Fatal("expected removeCronSourceLines to report removed=true")
	}
	if strings.Contains(afterRem, "# patkp:"+srcName) || strings.Contains(afterRem, "# patchkeep:"+srcName) {
		t.Fatalf("expected both cron markers removed, got:\n%s", afterRem)
	}
	if strings.TrimSpace(afterRem) != otherLine {
		t.Fatalf("expected unrelated cron line preserved, got:\n%s", afterRem)
	}

	// Upserting over a crontab containing a legacy entry (or both entries) replaces with one new entry.
	replacement := "17 3 * * 1 /home/dev/.patkp/bin/patkp collect --scheduled # patkp:" + srcName
	for name, start := range map[string]string{
		"legacy-only": otherLine + "\n" + legacyLine + "\n",
		"both":        both,
	} {
		updated, replaced := upsertCronSourceLine(start, srcName, replacement)
		if !replaced {
			t.Fatalf("%s: expected replaced=true", name)
		}
		if strings.Contains(updated, "# patchkeep:"+srcName) {
			t.Fatalf("%s: legacy marker survived upsert:\n%s", name, updated)
		}
		if strings.Count(updated, "# patkp:"+srcName) != 1 || !strings.Contains(updated, replacement) {
			t.Fatalf("%s: expected single replacement line, got:\n%s", name, updated)
		}
		if !strings.Contains(updated, otherLine) {
			t.Fatalf("%s: unrelated cron line lost:\n%s", name, updated)
		}
	}
}
