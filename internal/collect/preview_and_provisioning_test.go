package collect

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildWSLTaskSchedulerCommandIncludesUser(t *testing.T) {
	t.Setenv("WSL_DISTRO_NAME", "Example-Linux")
	dir := t.TempDir()
	src := localSource{
		name:    "example-npm-1234abcd",
		folder:  dir,
		cfgPath: filepath.Join(dir, SetupConfig),
	}
	cmd, wrapper, err := buildWSLTaskSchedulerCommand("/usr/bin/helper", "/usr/bin/patchkeep", src, "npm", "/tmp/repo")
	if err != nil {
		t.Fatalf("buildWSLTaskSchedulerCommand failed: %v", err)
	}
	if wrapper != filepath.Join(dir, "refresh.sh") {
		t.Fatalf("unexpected wrapper path: %s", wrapper)
	}
	if !strings.Contains(cmd, "-d Example-Linux ") {
		t.Fatalf("expected distro flag in command, got: %s", cmd)
	}
	usr := currentWSLUser()
	if usr != "" && isSafeWindowsSchtasksToken(usr) && !strings.Contains(usr, "/") {
		want := "-u " + usr + " "
		if !strings.Contains(cmd, want) {
			t.Fatalf("expected %q in schtasks command, got: %s", want, cmd)
		}
	}
}

func TestSanitizeStagedHelperOutput(t *testing.T) {
	stageCfg := "/home/demo/.patchkeep/.stage-1234567890/source.json"
	raw := "UNPINNED: line 1: unpinned specifier 'requests>=2.31.0'\n" +
		"Retry:\n" +
		"sh /home/demo/.patchkeep/patchkeep-inventory.sh --config /home/demo/.patchkeep/.stage-1234567890/source.json --repo /tmp/app\n"
	got := sanitizeStagedHelperOutput(raw, stageCfg)
	if !strings.Contains(got, "UNPINNED: line 1") {
		t.Fatalf("expected diagnostic line preserved, got:\n%s", got)
	}
	if strings.Contains(got, ".stage-1234567890") {
		t.Fatalf("expected .stage-* path removed, got:\n%s", got)
	}
	if !strings.Contains(got, "run 'patkp' again to rescan") {
		t.Fatalf("expected clean rescan guidance, got:\n%s", got)
	}

	// Multi-line backslash-continued command block with tilde-shortened path.
	multiRaw := "UNPINNED: line 1: unpinned specifier 'requests>=2.31.0'\n" +
		"  sh ~/.patchkeep/bin/patchkeep-inventory.sh \\\n" +
		"    --collector ~/.patchkeep/bin/patchkeep \\\n" +
		"    --config ~/.patchkeep/.stage-1234567890/source.json \\\n" +
		"    --repo /tmp/app \\\n" +
		"    --stack python\n"
	gotMulti := sanitizeStagedHelperOutput(multiRaw, stageCfg)
	if !strings.Contains(gotMulti, "UNPINNED: line 1") {
		t.Fatalf("expected diagnostic preserved in multi-line output, got:\n%s", gotMulti)
	}
	for _, forbidden := range []string{".stage-1234567890", "patchkeep-inventory.sh", "--collector", "--stack python"} {
		if strings.Contains(gotMulti, forbidden) {
			t.Fatalf("expected multi-line staged command fragment %q stripped, got:\n%s", forbidden, gotMulti)
		}
	}

	// Non-staged config paths must be preserved untouched.
	realCfg := "/home/demo/.patchkeep/my-app-12345678/source.json"
	realRaw := "sh helper --config " + realCfg
	if gotReal := sanitizeStagedHelperOutput(realRaw, realCfg); gotReal != realRaw {
		t.Fatalf("expected non-staged output unchanged, got:\n%s", gotReal)
	}
}

func TestCoversForStackDockerTar(t *testing.T) {
	if got := coversForStack("docker-tar"); got != "image" {
		t.Fatalf("coversForStack(docker-tar) = %q, want %q", got, "image")
	}
}

func TestPreviewLocalScanFlowDoesNotPersistInvalidDir(t *testing.T) {
	var out bytes.Buffer
	ui := &termUI{
		in:           strings.NewReader("nonexistent-dir-xyz\n"),
		out:          &out,
		cwd:          t.TempDir(),
		patchkeepDir: t.TempDir(),
	}
	connect, err := ui.previewLocalScanFlow(context.Background())
	if err != nil {
		t.Fatalf("previewLocalScanFlow error: %v", err)
	}
	if connect {
		t.Fatalf("expected connect=false on invalid folder")
	}
	if ui.lastEnteredRepo != "" {
		t.Fatalf("expected lastEnteredRepo to remain empty, got %q", ui.lastEnteredRepo)
	}
	if !strings.Contains(out.String(), "Not a folder") {
		t.Fatalf("expected 'Not a folder' message, got:\n%s", out.String())
	}
}

func TestIsPrivateDir(t *testing.T) {
	priv := filepath.Join(t.TempDir(), "priv")
	if err := os.Mkdir(priv, 0o700); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(priv)
	if err != nil {
		t.Fatal(err)
	}
	if !verifyPrivateDir(priv, info) {
		t.Fatalf("expected 0700 dir to be private")
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(priv, link); err != nil {
		t.Fatal(err)
	}
	linfo, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	if verifyPrivateDir(link, linfo) {
		t.Fatalf("expected symlink to fail verifyPrivateDir")
	}
}

func TestStageAndSendSourceCancelBurnsZeroSlots(t *testing.T) {
	// Canceling at Review for an SBOM target must not invoke provisionCLISource
	// (no network call, no grant slot consumed, and .stage-* dir cleaned up).
	tmp := t.TempDir()
	pkDir := filepath.Join(tmp, "pk")
	if err := os.MkdirAll(pkDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Prevent materializeEmbeddedHelper from invoking `collect.test` as `--collector`;
	// `sbom` runs cleanly in-process when helper == "".
	if err := os.WriteFile(filepath.Join(pkDir, "bin"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	sbomPath := filepath.Join(tmp, "bom.json")
	sbom := `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"lodash","version":"4.17.20","purl":"pkg:npm/lodash@4.17.20"}]}`
	if err := os.WriteFile(sbomPath, []byte(sbom), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	// Provide "q\n" (cancel) to the Ready-to-send review menu.
	ui := &termUI{
		in:           strings.NewReader("q\n"),
		out:          &out,
		cwd:          tmp,
		patchkeepDir: pkDir,
	}
	// Grant has an unreachable URL; if provisionCLISource were called it would error.
	grant := cliGrantRecord{
		ConsoleURL: "http://127.0.0.1:1",
		ProjectID:  "proj-1",
		CLIToken:   "tok",
		Remaining:  16,
	}
	targets := []discoveredTarget{{Stack: "sbom", Path: sbomPath, RelDir: "."}}
	sent, err := ui.stageAndSendSource(context.Background(), &grant, "example-sbom", "other", targets)
	if err != nil {
		t.Fatalf("stageAndSendSource error: %v", err)
	}
	if sent {
		t.Fatalf("expected sent=false when cancelled at review")
	}
	if grant.Remaining != 16 {
		t.Fatalf("expected grant.Remaining unchanged (16), got %d", grant.Remaining)
	}
	entries, _ := os.ReadDir(pkDir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".stage-") {
			t.Fatalf("expected staging directory cleaned up, found %s", e.Name())
		}
	}
}
