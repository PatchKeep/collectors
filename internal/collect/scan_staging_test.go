package collect

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestNodeModulesFilteredEvenWithoutGitignore(t *testing.T) {
	root := t.TempDir()
	// Initialize a Git repo with NO .gitignore so git ls-files includes node_modules.
	if _, err := exec.LookPath("git"); err == nil {
		cmd := exec.Command("git", "init")
		cmd.Dir = root
		if err := cmd.Run(); err != nil {
			t.Fatalf("git init: %v", err)
		}
	}
	mustWrite := func(rel, body string) {
		t.Helper()
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("frontend/package-lock.json", `{"lockfileVersion":3,"packages":{}}`)
	mustWrite("frontend/node_modules/some-lib/package-lock.json", `{"lockfileVersion":3,"packages":{}}`)
	mustWrite("frontend/node_modules/some-lib/yarn.lock", "# yarn lockfile v1\n")

	disc := discoverManifests(root)
	if len(disc.Scannable) != 1 {
		t.Fatalf("expected exactly 1 scannable manifest (node_modules excluded), got %d: %+v", len(disc.Scannable), disc.Scannable)
	}
	if disc.Scannable[0].RelDir != "frontend" {
		t.Fatalf("expected frontend manifest, got %+v", disc.Scannable[0])
	}
}

func TestFallbackWalkDepth5(t *testing.T) {
	root := t.TempDir()
	deep := filepath.Join(root, "a", "b", "c", "d", "package-lock.json")
	if err := os.MkdirAll(filepath.Dir(deep), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(deep, []byte(`{"lockfileVersion":3,"packages":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}

	disc := discoverManifests(root)
	if len(disc.Scannable) != 1 || disc.Scannable[0].RelDir != "a/b/c/d" {
		t.Fatalf("expected depth-4 manifest to be discovered, got %+v", disc.Scannable)
	}
}

func TestListChildDirsAndWSLTaskScheduler(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{".git", "node_modules", "frontend", "backend"} {
		if err := os.Mkdir(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	subs := listChildDirs(root, 5)
	if len(subs) != 2 || subs[0] != "backend/" || subs[1] != "frontend/" {
		t.Fatalf("unexpected child dirs: %v", subs)
	}

	t.Setenv("WSL_DISTRO_NAME", "Debian")
	srcDir := t.TempDir()
	src := localSource{
		folder:  srcDir,
		name:    "app-1234",
		cfgPath: filepath.Join(srcDir, "source.json"),
	}
	cmd, wrapperPath, err := buildWSLTaskSchedulerCommand("/home/u/.patchkeep/patchkeep-inventory.sh", "/home/u/.patchkeep/bin/patchkeep", src, "npm", "/mnt/c/Users/John Doe/My App")
	if err != nil {
		t.Fatalf("buildWSLTaskSchedulerCommand: %v", err)
	}
	for _, want := range []string{"schtasks /Create", "/SC DAILY", `PatchKeep-app-1234`, "wsl.exe -d Debian ", " -- /bin/sh ", wrapperPath} {
		if !strings.Contains(cmd, want) {
			t.Fatalf("WSL Task Scheduler command missing %q: %s", want, cmd)
		}
	}
	if strings.Contains(cmd, "--send") {
		t.Fatalf("schtasks command must not combine --send --scheduled: %s", cmd)
	}
	wrapperBody, rerr := os.ReadFile(wrapperPath)
	if rerr != nil {
		t.Fatalf("read wrapper: %v", rerr)
	}
	if !strings.Contains(string(wrapperBody), "patchkeep-inventory.sh") || !strings.Contains(string(wrapperBody), "collect") || !strings.Contains(string(wrapperBody), "refresh.log") {
		t.Fatalf("unexpected wrapper body:\n%s", string(wrapperBody))
	}
	// Hostile WSL_DISTRO_NAME must be rejected to prevent Windows command injection.
	t.Setenv("WSL_DISTRO_NAME", `Debian" & calc.exe & "`)
	if _, _, herr := buildWSLTaskSchedulerCommand("/home/u/.patchkeep/patchkeep-inventory.sh", "/home/u/.patchkeep/bin/patchkeep", src, "npm", "/mnt/c/Users/u/app"); herr == nil {
		t.Fatalf("expected hostile WSL_DISTRO_NAME to be rejected")
	}
}

func TestCopyStagedArtifactsPreservesConsent(t *testing.T) {
	stageDir := t.TempDir()
	srcDir := t.TempDir()
	consentBytes := []byte(`{"entries":{"npm/my-local-pkg":"keep"}}` + "\n")
	if err := os.WriteFile(filepath.Join(stageDir, "consent.json"), consentBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stageDir, "inventory.json"), []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(srcDir, "source.json")
	if err := os.WriteFile(cfgPath, []byte(`{"source":"s1","url":"https://inbound.patkp.com/v1/reports","token":"token","input":"inventory.json","spool":"spool.db","consent":"consent.json"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	src := &localSource{
		folder:  srcDir,
		name:    "app-1234",
		cfgPath: cfgPath,
		cfg:     Config{Consent: filepath.Join(srcDir, "consent.json")},
	}
	if _, err := copyStagedArtifacts(stageDir, src, []discoveredTarget{{Stack: "npm", Path: "/tmp/repo"}}, nil, nil); err != nil {
		t.Fatalf("copyStagedArtifacts: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(srcDir, "consent.json"))
	if err != nil {
		t.Fatalf("expected consent.json to be copied: %v", err)
	}
	if string(got) != string(consentBytes) {
		t.Fatalf("consent mismatch: got %q want %q", string(got), string(consentBytes))
	}
}

func TestStageLocalScanSuccessFailureAndCancelReview(t *testing.T) {
	pkDir := t.TempDir()
	// Prevent materializeEmbeddedHelper from invoking `collect.test` as `--collector`;
	// `sbom` and `go-binary` run cleanly in-process when helper == "".
	if err := os.WriteFile(filepath.Join(pkDir, "bin"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	ui := &termUI{
		out:          &out,
		patchkeepDir: pkDir,
	}

	// 1. Failure case: missing SBOM must fail in collection (NOT loadConfig) and clean up.
	_, _, err := ui.stageLocalScan(context.Background(), []discoveredTarget{
		{Stack: "sbom", Path: filepath.Join(pkDir, "nonexistent.cdx.json")},
	})
	if err == nil {
		t.Fatalf("expected stageLocalScan to fail on missing SBOM")
	}
	if strings.Contains(err.Error(), "config file") {
		t.Fatalf("stageLocalScan failed in loadConfig instead of collection: %v", err)
	}
	entries, rerr := os.ReadDir(pkDir)
	if rerr != nil {
		t.Fatal(rerr)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".stage-") {
			t.Fatalf("expected staging dir to be cleaned up on failure, found %s", e.Name())
		}
	}

	// 2. Success case + cancel at review: valid Go binary (the test binary
	// itself) stages cleanly without spawning a recursive helper, and cancelling
	// at review makes 0 provision calls and leaves no permanent source.
	exePath, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	stageSrc, outcome, err := ui.stageLocalScan(context.Background(), []discoveredTarget{
		{Stack: "go-binary", Path: exePath},
	})
	if err != nil {
		t.Fatalf("expected stageLocalScan to succeed on valid Go binary: %v", err)
	}
	defer os.RemoveAll(stageSrc.folder)

	// Simulate pressing 'q' (Cancel) at the Ready to send? review menu.
	ui.in = strings.NewReader("q\n")
	provisionCalls := 0
	sent, _, serr := ui.scanTargetsReviewSendStaged(context.Background(), stageSrc, outcome.targets, outcome.subFiles, outcome.skipped, func() (*localSource, error) {
		provisionCalls++
		return nil, os.ErrInvalid
	})
	if serr != nil {
		t.Fatalf("unexpected error on review cancel: %v", serr)
	}
	if sent {
		t.Fatalf("expected sent=false when review is cancelled")
	}
	if provisionCalls != 0 {
		t.Fatalf("expected 0 provision calls when review is cancelled, got %d", provisionCalls)
	}
}
