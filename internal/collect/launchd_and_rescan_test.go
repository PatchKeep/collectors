package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestMultiManifestScheduledCommandAndRescan(t *testing.T) {
	dir := t.TempDir()
	pkDir := filepath.Join(dir, ".patchkeep")
	srcDir := filepath.Join(pkDir, "multi-node-12345678")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(srcDir, "source.json")

	src := localSource{
		folder:  srcDir,
		name:    "multi-node-12345678",
		cfgPath: cfgPath,
		meta: sourceMeta{
			ProjectName: "test",
			SourceName:  "multi · node",
			LastRepo:    filepath.Join(dir, "repo"),
			LastStack:   "npm",
			LastTargets: []savedTarget{
				{Stack: "npm", Path: filepath.Join(dir, "repo")},
				{Stack: "npm", Path: filepath.Join(dir, "repo", "back")},
				{Stack: "npm", Path: filepath.Join(dir, "repo", "front")},
			},
		},
	}

	// 1. Combined multi-manifest source MUST emit `collect --config ... --rescan --scheduled`
	// instead of single-`--repo` patchkeep-inventory.sh.
	cmd, _, _ := buildScheduledCommandWith("/bin/helper", "/bin/patchkeep", src, "npm", src.meta.LastRepo)
	if !strings.Contains(cmd, "--rescan") || !strings.Contains(cmd, "--scheduled") {
		t.Fatalf("expected --rescan --scheduled for multi-manifest source, got:\n%s", cmd)
	}
	if strings.Contains(cmd, "/bin/helper") {
		t.Fatalf("multi-manifest scheduled command must not drop subfolders via single-repo helper:\n%s", cmd)
	}

	// 2. Verify refreshSavedTargets actually rescans and merges multiple saved targets
	// (using native offline Cargo.lock targets so no external runtime is required).
	repoA := filepath.Join(dir, "svc-a")
	repoB := filepath.Join(dir, "svc-b")
	if err := os.MkdirAll(repoA, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(repoB, 0o755); err != nil {
		t.Fatal(err)
	}
	cargoA := "version = 3\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
	cargoB := "version = 3\n\n[[package]]\nname = \"regex\"\nversion = \"1.10.4\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
	if err := os.WriteFile(filepath.Join(repoA, "Cargo.lock"), []byte(cargoA), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoB, "Cargo.lock"), []byte(cargoB), 0o644); err != nil {
		t.Fatal(err)
	}

	tokPath := filepath.Join(srcDir, "token")
	caPath := filepath.Join(srcDir, "ca.pem")
	invPath := filepath.Join(srcDir, "inventory.json")
	if err := os.WriteFile(tokPath, []byte("test_token_1234567890abcdef\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caPath, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgObj := map[string]any{
		"source":       "103192c5-8fa6-47b8-9cdb-34f61d80388a",
		"url":          "https://inbound.patkp.com",
		"ca_file":      caPath,
		"token_file":   tokPath,
		"input":        invPath,
		"consent_file": filepath.Join(srcDir, "consent.json"),
		"spool_dir":    filepath.Join(srcDir, "spool"),
	}
	cb, _ := json.MarshalIndent(cfgObj, "", "  ")
	if err := os.WriteFile(cfgPath, append(cb, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	saveSourceMeta(srcDir, sourceMeta{
		ProjectName: "test",
		SourceName:  "multi-rust",
		LastRepo:    repoA,
		LastStack:   "cargo",
		LastTargets: []savedTarget{
			{Stack: "cargo", Path: repoA},
			{Stack: "cargo", Path: repoB},
		},
	})

	// Run end-to-end through Run() so we exercise the spool lock alongside --rescan.
	var reviewOut bytes.Buffer
	if err := Run(context.Background(), []string{"--config", cfgPath, "--rescan", "--review"}, &reviewOut); err != nil {
		t.Fatalf("Run(--rescan --review) failed: %v\n%s", err, reviewOut.String())
	}
	mergedRaw, err := os.ReadFile(invPath)
	if err != nil {
		t.Fatalf("read merged inventory: %v", err)
	}
	mergedStr := string(mergedRaw)
	if !strings.Contains(mergedStr, "serde") || !strings.Contains(mergedStr, "regex") {
		t.Fatalf("merged inventory missing one of the saved targets:\n%s", mergedStr)
	}
	if !strings.Contains(reviewOut.String(), "2 packages to send") {
		t.Fatalf("expected 2 packages in --rescan --review output, got:\n%s", reviewOut.String())
	}
}

func TestReviewShowsProjectionOmittedCount(t *testing.T) {
	dir := t.TempDir()
	tokPath := filepath.Join(dir, "token")
	caPath := filepath.Join(dir, "ca.pem")
	invPath := filepath.Join(dir, "inventory.json")
	cfgPath := filepath.Join(dir, "source.json")
	if err := os.WriteFile(tokPath, []byte("test_token_1234567890abcdef\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caPath, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	projJSON := `{"omitted_count": 3, "components": [{"ecosystem": "npm", "name": "axios", "version": "1.6.7"}]}`
	if err := os.WriteFile(invPath, []byte(projJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgObj := map[string]any{
		"source":       "103192c5-8fa6-47b8-9cdb-34f61d80388a",
		"url":          "https://inbound.patkp.com",
		"ca_file":      caPath,
		"token_file":   tokPath,
		"input":        invPath,
		"consent_file": filepath.Join(dir, "consent.json"),
		"spool_dir":    filepath.Join(dir, "spool"),
	}
	cb, _ := json.MarshalIndent(cfgObj, "", "  ")
	if err := os.WriteFile(cfgPath, append(cb, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := Run(context.Background(), []string{"--config", cfgPath, "--review"}, &out); err != nil {
		t.Fatalf("collect --review failed: %v", err)
	}
	got := out.String()
	if !strings.Contains(got, "3 omitted during projection") {
		t.Fatalf("collect --review must surface omitted_count from projection JSON; got:\n%s", got)
	}
}

func TestDarwinScheduleActiveBannerDefaultsToDone(t *testing.T) {
	dir := t.TempDir()
	agentDir := filepath.Join(dir, "LaunchAgents")
	srcDir := filepath.Join(dir, "web-app-12345678")
	if err := os.MkdirAll(agentDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	plistPath := filepath.Join(agentDir, "com.patkp.refresh.web-app-12345678.plist")
	if err := os.WriteFile(plistPath, []byte("<plist/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	src := localSource{
		folder:  srcDir,
		name:    "web-app-12345678",
		cfgPath: filepath.Join(srcDir, "source.json"),
		meta:    sourceMeta{ProjectName: "Shop", SourceName: "web", LastRepo: "/tmp/repo", LastStack: "npm"},
	}

	var out bytes.Buffer
	var calls [][]string
	ui := &termUI{
		in:             &seqReader{chunks: [][]byte{[]byte("\r")}}, // Enter selects option 1: Done
		out:            &out,
		width:          100,
		goos:           "darwin",
		launchAgentDir: agentDir,
		runLaunchctl: func(_ context.Context, args ...string) ([]byte, error) {
			calls = append(calls, args)
			if len(args) > 0 && args[0] == "list" {
				return []byte(`{ "Label" = "com.patkp.refresh.web-app-12345678"; };`), nil
			}
			return nil, nil
		},
	}
	if err := ui.scheduleFlow(context.Background(), src, "npm", "/tmp/repo"); err != nil {
		t.Fatalf("scheduleFlow failed: %v", err)
	}
	for _, c := range calls {
		if len(c) > 0 && c[0] != "list" {
			t.Fatalf("pressing Enter on active LaunchAgent menu should select Done, not run %v", c)
		}
	}
	got := out.String()
	if !strings.Contains(got, "Automatic daily refresh active") || !strings.Contains(got, "Done (keep current LaunchAgent)") {
		t.Fatalf("expected active banner and Done default option; got:\n%s", got)
	}

	// When plist exists on disk but launchctl list fails, do NOT claim active.
	out.Reset()
	uiInactive := &termUI{
		in:             &seqReader{chunks: [][]byte{[]byte("q")}},
		out:            &out,
		width:          100,
		goos:           "darwin",
		launchAgentDir: agentDir,
		runLaunchctl: func(_ context.Context, args ...string) ([]byte, error) {
			return []byte("Could not find service"), os.ErrNotExist
		},
	}
	_ = uiInactive.scheduleFlow(context.Background(), src, "npm", "/tmp/repo")
	inactiveOut := out.String()
	if strings.Contains(inactiveOut, "Automatic daily refresh active") {
		t.Fatalf("saved-but-unloaded plist must not claim active refresh:\n%s", inactiveOut)
	}
	if !strings.Contains(inactiveOut, "not currently loaded") {
		t.Fatalf("expected saved-but-unloaded warning:\n%s", inactiveOut)
	}
}

func TestMacOSTCCProtectedFolderDetection(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	desktopRepo := filepath.Join(home, "Desktop", "my-app")
	devDir := filepath.Join(home, "dev")
	if err := os.MkdirAll(desktopRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(devDir, 0o755); err != nil {
		t.Fatal(err)
	}
	symlinkToDesktop := filepath.Join(devDir, "linked-app")
	if err := os.Symlink(desktopRepo, symlinkToDesktop); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name     string
		path     string
		wantLbl  string
		wantProt bool
	}{
		{"desktop child", filepath.Join(home, "Desktop", "my-app"), "~/Desktop", true},
		{"desktop root", filepath.Join(home, "Desktop"), "~/Desktop", true},
		{"desktop lowercase", filepath.Join(home, "desktop", "my-app"), "~/Desktop", true},
		{"desktop tilde", "~/Desktop/sub/app", "~/Desktop", true},
		{"documents child", filepath.Join(home, "Documents", "work", "repo"), "~/Documents", true},
		{"downloads child", filepath.Join(home, "Downloads", "project"), "~/Downloads", true},
		{"icloud drive", filepath.Join(home, "Library", "Mobile Documents", "com~apple~CloudDocs", "repo"), "~/Library/Mobile Documents (iCloud Drive)", true},
		{"symlink into desktop", symlinkToDesktop, "~/Desktop", true},
		{"safe dev dir", filepath.Join(home, "dev", "my-app"), "", false},
		{"similar prefix not protected", filepath.Join(home, "DesktopArchive", "my-app"), "", false},
		{"nested Desktop under dev", filepath.Join(home, "dev", "Desktop", "my-app"), "", false},
		{"outside home", "/tmp/Desktop/my-app", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotLbl, gotProt := macOSTCCProtectedFolder(home, tc.path)
			if gotProt != tc.wantProt || gotLbl != tc.wantLbl {
				t.Fatalf("macOSTCCProtectedFolder(%q, %q) = (%q, %v); want (%q, %v)",
					home, tc.path, gotLbl, gotProt, tc.wantLbl, tc.wantProt)
			}
		})
	}

	// Deduplicates 3 combined targets inside ~/Desktop into one warning label.
	multiSrc := localSource{
		meta: sourceMeta{
			LastRepo:  desktopRepo,
			LastStack: "npm",
			LastTargets: []savedTarget{
				{Stack: "npm", Path: desktopRepo},
				{Stack: "npm", Path: filepath.Join(desktopRepo, "back")},
				{Stack: "npm", Path: filepath.Join(desktopRepo, "front")},
			},
		},
	}
	gotMulti := findMacOSTCCProtectedTargets(home, multiSrc, "npm", desktopRepo)
	if len(gotMulti) != 1 || gotMulti[0] != "~/Desktop" {
		t.Fatalf("expected deduplicated [~/Desktop], got %v", gotMulti)
	}

	// Non-filesystem stacks must not trigger a false-positive folder warning.
	for _, st := range []string{"homebrew", "os", "host", "docker-container", "docker-image", "oci-image", "k8s-workload"} {
		nonFS := localSource{meta: sourceMeta{LastRepo: desktopRepo, LastStack: st}}
		if got := findMacOSTCCProtectedTargets(home, nonFS, st, desktopRepo); len(got) != 0 {
			t.Fatalf("non-filesystem stack %q triggered unexpected TCC warning: %v", st, got)
		}
	}

	// Single-element LastTargets and go-binary cfg.Input inside ~/Desktop must be detected.
	singleTargetSrc := localSource{
		meta: sourceMeta{
			LastTargets: []savedTarget{{Stack: "npm", Path: desktopRepo}},
		},
	}
	if got := findMacOSTCCProtectedTargets(home, singleTargetSrc, "", ""); len(got) != 1 || got[0] != "~/Desktop" {
		t.Fatalf("expected single LastTarget in ~/Desktop to be detected, got %v", got)
	}
	goBinSrc := localSource{
		cfg:  Config{Input: filepath.Join(desktopRepo, "app-bin")},
		meta: sourceMeta{LastStack: "go-binary"},
	}
	if got := findMacOSTCCProtectedTargets(home, goBinSrc, "go-binary", ""); len(got) != 1 || got[0] != "~/Desktop" {
		t.Fatalf("expected go-binary cfg.Input in ~/Desktop to be detected, got %v", got)
	}

	// Relative path "." when CWD is inside ~/Desktop must be detected via filepath.Abs.
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })
	if err := os.Chdir(desktopRepo); err != nil {
		t.Fatal(err)
	}
	if lbl, ok := macOSTCCProtectedFolder(home, "."); !ok || lbl != "~/Desktop" {
		t.Fatalf("macOSTCCProtectedFolder(%q, %q) = (%q, %v); want (~/Desktop, true)", home, ".", lbl, ok)
	}
	emptyTargetSrc := localSource{meta: sourceMeta{LastStack: "npm"}}
	if got := findMacOSTCCProtectedTargets(home, emptyTargetSrc, "npm", ""); len(got) != 1 || got[0] != "~/Desktop" {
		t.Fatalf("expected CWD fallback in ~/Desktop to be detected, got %v", got)
	}
}

func TestDirectBinaryLaunchdPlistAvoidsShellWrapper(t *testing.T) {
	dir := t.TempDir()
	srcDir := filepath.Join(dir, "multi-node-12345678")
	cfgPath := filepath.Join(srcDir, "source.json")

	directCases := []struct {
		name       string
		src        localSource
		stack      string
		targetPath string
		wantArg    string
	}{
		{
			name: "multi-manifest combined",
			src: localSource{
				folder:  srcDir,
				name:    "multi-node-12345678",
				cfgPath: cfgPath,
				meta: sourceMeta{
					LastRepo:  filepath.Join(dir, "repo"),
					LastStack: "npm",
					LastTargets: []savedTarget{
						{Stack: "npm", Path: filepath.Join(dir, "repo")},
						{Stack: "npm", Path: filepath.Join(dir, "repo", "back")},
					},
				},
			},
			stack:      "npm",
			targetPath: filepath.Join(dir, "repo"),
			wantArg:    "<string>--rescan</string>",
		},
		{
			name: "native cargo lockfile",
			src: localSource{
				folder:  srcDir,
				name:    "rust-app-12345678",
				cfgPath: cfgPath,
				meta:    sourceMeta{LastRepo: filepath.Join(dir, "rust"), LastStack: "cargo"},
			},
			stack:      "cargo",
			targetPath: filepath.Join(dir, "rust"),
			wantArg:    "<string>cargo</string>",
		},
		{
			name: "homebrew host",
			src: localSource{
				folder:  srcDir,
				name:    "mac-brew-12345678",
				cfgPath: cfgPath,
				meta:    sourceMeta{LastStack: "homebrew"},
			},
			stack:   "homebrew",
			wantArg: "<string>homebrew</string>",
		},
	}

	plutilBin, _ := exec.LookPath("plutil")
	for _, tc := range directCases {
		t.Run(tc.name, func(t *testing.T) {
			_, filename, plistXML, _ := buildLaunchdPlistWith("/opt/bin/patchkeep-inventory.sh", "/opt/bin/patchkeep", tc.src, tc.stack, tc.targetPath)
			if strings.Contains(plistXML, "<string>/bin/sh</string>") {
				t.Fatalf("direct-capable LaunchAgent should not wrap in /bin/sh:\n%s", plistXML)
			}
			for _, want := range []string{
				"<string>/opt/bin/patchkeep</string>",
				"<string>collect</string>",
				"<string>--scheduled</string>",
				"<key>EnvironmentVariables</key>",
				"<key>PATH</key>",
				tc.wantArg,
			} {
				if !strings.Contains(plistXML, want) {
					t.Fatalf("plist missing %q:\n%s", want, plistXML)
				}
			}
			var parsed any
			if err := xml.Unmarshal([]byte(plistXML), &parsed); err != nil {
				t.Fatalf("invalid XML plist: %v\n%s", err, plistXML)
			}
			if plutilBin != "" {
				p := filepath.Join(t.TempDir(), filename)
				if err := os.WriteFile(p, []byte(plistXML), 0o600); err != nil {
					t.Fatal(err)
				}
				if out, err := exec.Command(plutilBin, "-lint", "-s", p).CombinedOutput(); err != nil {
					t.Fatalf("plutil -lint failed: %v\n%s\n%s", err, out, plistXML)
				}
			}
		})
	}
}

func TestDarwinScheduleWarnsOnTCCProtectedRepo(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	agentDir := filepath.Join(home, "Library", "LaunchAgents")
	srcDir := filepath.Join(home, ".patchkeep", "web-app-12345678")
	desktopRepo := filepath.Join(home, "Desktop", "my-app")
	devRepo := filepath.Join(home, "dev", "my-app")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. Source under ~/Desktop triggers clear warning before menu AND reminder on install.
	srcDesktop := localSource{
		folder:  srcDir,
		name:    "web-app-12345678",
		cfgPath: filepath.Join(srcDir, "source.json"),
		meta:    sourceMeta{ProjectName: "Test", SourceName: "web", LastRepo: desktopRepo, LastStack: "npm"},
	}
	var out bytes.Buffer
	uiDesktop := &termUI{
		in:             &seqReader{chunks: [][]byte{[]byte("\r")}}, // Install macOS LaunchAgent
		out:            &out,
		width:          100,
		goos:           "darwin",
		homeDir:        home,
		launchAgentDir: agentDir,
		runLaunchctl:   func(_ context.Context, _ ...string) ([]byte, error) { return nil, nil },
	}
	if err := uiDesktop.scheduleFlow(context.Background(), srcDesktop, "npm", desktopRepo); err != nil {
		t.Fatalf("darwin scheduleFlow failed: %v", err)
	}
	got := out.String()
	for _, want := range []string{
		"macOS privacy warning: this source is inside ~/Desktop",
		"Desktop, Documents, Downloads, and iCloud Drive",
		"Do not grant Full Disk Access to /bin/sh",
		"Reminder: macOS will block background reads under ~/Desktop",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected %q in output:\n%s", want, got)
		}
	}
	if forbidden := internalLabelPattern.FindString(got); forbidden != "" {
		t.Fatalf("public CLI output must not expose internal identifier %q:\n%s", forbidden, got)
	}

	// 2. Source under ~/dev emits zero macOS privacy warning.
	out.Reset()
	srcDev := localSource{
		folder:  srcDir,
		name:    "web-app-12345678",
		cfgPath: filepath.Join(srcDir, "source.json"),
		meta:    sourceMeta{ProjectName: "Test", SourceName: "web", LastRepo: devRepo, LastStack: "npm"},
	}
	uiDev := &termUI{
		in:             &seqReader{chunks: [][]byte{[]byte("q")}},
		out:            &out,
		width:          100,
		goos:           "darwin",
		homeDir:        home,
		launchAgentDir: agentDir,
		runLaunchctl:   func(_ context.Context, _ ...string) ([]byte, error) { return nil, nil },
	}
	if err := uiDev.scheduleFlow(context.Background(), srcDev, "npm", devRepo); err != nil {
		t.Fatalf("darwin scheduleFlow (dev) failed: %v", err)
	}
	if strings.Contains(out.String(), "macOS privacy warning") {
		t.Fatalf("safe ~/dev repo must not trigger macOS privacy warning:\n%s", out.String())
	}
}

func TestIsPermissionFailure(t *testing.T) {
	if !isPermissionFailure(nil, os.ErrPermission) {
		t.Fatal("expected os.ErrPermission to match")
	}
	if !isPermissionFailure([]byte("find: /Users/x/Desktop/app: Operation not permitted\n"), errors.New("exit status 1")) {
		t.Fatal("expected Operation not permitted stderr to match")
	}
	if !isPermissionFailure([]byte("open package-lock.json: Permission denied"), errors.New("exit status 1")) {
		t.Fatal("expected Permission denied stderr to match")
	}
	if isPermissionFailure([]byte("network timeout"), errors.New("exit status 1")) {
		t.Fatal("unrelated error must not match isPermissionFailure")
	}
}

func TestEmbeddedHelperReportsPermissionDeniedInsteadOfLockfileVersionUnknown(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses chmod 000 read restrictions")
	}
	dir := t.TempDir()
	pkDir := filepath.Join(dir, ".patchkeep")
	srcDir := filepath.Join(pkDir, "demo-npm-12345678")
	repoDir := filepath.Join(dir, "secret-desktop-repo")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	helper := materializeEmbeddedHelper(pkDir)
	if helper == "" {
		t.Fatal("materializeEmbeddedHelper returned empty path")
	}
	lockPath := filepath.Join(repoDir, "package-lock.json")
	if err := os.WriteFile(lockPath, []byte(`{"name":"app","lockfileVersion":3,"packages":{}}`), 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(lockPath, 0o600) })

	tokPath := filepath.Join(srcDir, "token")
	caPath := filepath.Join(srcDir, "ca.pem")
	invPath := filepath.Join(srcDir, "inventory.json")
	cfgPath := filepath.Join(srcDir, "source.json")
	if err := os.WriteFile(tokPath, []byte("test_token_1234567890abcdef\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caPath, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgObj := map[string]any{
		"source":       "103192c5-8fa6-47b8-9cdb-34f61d80388a",
		"url":          "https://inbound.patkp.com",
		"ca_file":      caPath,
		"token_file":   tokPath,
		"input":        invPath,
		"consent_file": filepath.Join(srcDir, "consent.json"),
		"spool_dir":    filepath.Join(srcDir, "spool"),
	}
	cb, _ := json.MarshalIndent(cfgObj, "", "  ")
	if err := os.WriteFile(cfgPath, append(cb, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	stubCollector := filepath.Join(dir, "stub-collector")
	if err := os.WriteFile(stubCollector, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(helper, "--collector", stubCollector, "--config", cfgPath, "--repo", repoDir, "--stack", "npm", "--scheduled")
	cmd.Env = append(os.Environ(), "HOME="+dir)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected failure on unreadable package-lock.json; got success:\n%s", out)
	}
	got := string(out)
	if strings.Contains(got, "predates npm 7") || strings.Contains(got, "lockfile version unknown") {
		t.Fatalf("unreadable lockfile must not be misclassified as old lockfileVersion:\n%s", got)
	}
	if !strings.Contains(got, "cannot read input file (permission denied") {
		t.Fatalf("expected clear permission-denied refusal:\n%s", got)
	}
	if strings.Contains(got, "secret-desktop-repo") {
		t.Fatalf("scheduled permission refusal must not leak repository path:\n%s", got)
	}
}

// TestMixedRepoConfigOnlyResendPreservesStackInShowPlist verifies that:
// 1. After a config-only resend (`patkp collect --config ...`) on a mixed repo
//    (`package-lock.json` + `uv.lock`), stack provenance from inventory.json
//    (or preserved meta.LastStack) is recorded in meta.json and included as
//    `--stack python` in `buildLaunchdPlistWith` and interactive `launchd-show`.
// 2. When a mixed repo has NO saved stack and NO inventory stack provenance,
//    `buildLaunchdPlistChecked` fails closed with an actionable error requiring
//    `--stack` and interactive `scheduleFlow` prompts to select the stack
//    rather than emitting a broken plist without `--stack`.
func TestMixedRepoConfigOnlyResendPreservesStackInShowPlist(t *testing.T) {
	mixedRepo := t.TempDir()
	if err := os.WriteFile(filepath.Join(mixedRepo, "package-lock.json"), []byte(`{"name":"web","lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.21"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mixedRepo, "uv.lock"), []byte("version = 1\n[[package]]\nname = \"certifi\"\nversion = \"2026.11.20\"\nsource = { registry = \"https://pypi.org/simple\" }\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Case 1: inventory.json written by patchkeep-inventory.sh --stack python,
	// then resent via config-only `patkp collect --config ...`.
	pyInv := `{
		"bomFormat": "CycloneDX",
		"specVersion": "1.5",
		"metadata": {
			"tools": {
				"components": [{"type": "application", "name": "patchkeep-inventory.sh --stack python"}]
			}
		},
		"components": [
			{"type": "library", "name": "certifi", "version": "2026.11.20", "purl": "pkg:pypi/certifi@2026.11.20"}
		]
	}`
	f := newInbound(t, tokenA)
	e := newEnv(t, f, []byte(pyInv), "")
	// Seed meta.json with LastRepo only (simulating pre-fix helper run without LastStack).
	saveSourceMeta(e.dir, sourceMeta{SourceName: "mixed-py", LastRepo: mixedRepo})

	var sendOut bytes.Buffer
	if err := Run(context.Background(), []string{"--config", e.config, "--plain"}, &sendOut); err != nil {
		t.Fatalf("config-only resend failed: %v\n%s", err, sendOut.String())
	}
	metaAfter := loadSourceMeta(e.dir)
	if metaAfter.LastStack != "python" {
		t.Fatalf("expected config-only resend to infer LastStack=python, got %+v", metaAfter)
	}
	if metaAfter.LastRepo != mixedRepo {
		t.Fatalf("expected LastRepo preserved, got %+v", metaAfter)
	}

	cfg, err := loadConfig(e.config)
	if err != nil {
		t.Fatal(err)
	}
	src := localSource{folder: e.dir, name: "mixed-py", cfgPath: e.config, cfg: cfg, meta: metaAfter}
	_, _, plistXML, _, err := buildLaunchdPlistChecked("/opt/bin/patchkeep-inventory.sh", "/opt/bin/patkp", src, "", "")
	if err != nil {
		t.Fatalf("buildLaunchdPlistChecked unexpected error: %v", err)
	}
	if !strings.Contains(plistXML, "--stack python") {
		t.Fatalf("Show plist omitted --stack python after config-only resend:\n%s", plistXML)
	}

	// Case 2: Existing LastStack in meta.json is preserved across config-only resend
	// even if inventory.json carries no tool provenance.
	plainInv := `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"certifi","version":"2026.11.20","purl":"pkg:pypi/certifi@2026.11.20"}]}`
	f2 := newInbound(t, tokenA)
	e2 := newEnv(t, f2, []byte(plainInv), "")
	saveSourceMeta(e2.dir, sourceMeta{SourceName: "mixed-py-2", LastRepo: mixedRepo, LastStack: "python"})
	sendOut.Reset()
	if err := Run(context.Background(), []string{"--config", e2.config, "--plain"}, &sendOut); err != nil {
		t.Fatalf("config-only resend 2 failed: %v\n%s", err, sendOut.String())
	}
	if got := loadSourceMeta(e2.dir).LastStack; got != "python" {
		t.Fatalf("config-only resend clobbered existing LastStack: got %q, want python", got)
	}

	// Case 3: Ambiguous mixed repo with no LastStack and no inventory stack provenance
	// fails closed in buildLaunchdPlistChecked and prompts in scheduleFlow.
	f3 := newInbound(t, tokenA)
	e3 := newEnv(t, f3, []byte(plainInv), "")
	cfg3, err := loadConfig(e3.config)
	if err != nil {
		t.Fatal(err)
	}
	ambigSrc := localSource{
		folder:  e3.dir,
		name:    "mixed-ambig",
		cfgPath: e3.config,
		cfg:     cfg3,
		meta:    sourceMeta{SourceName: "mixed-ambig", LastRepo: mixedRepo},
	}
	_, _, _, _, ambigErr := buildLaunchdPlistChecked("/opt/bin/patchkeep-inventory.sh", "/opt/bin/patkp", ambigSrc, "", "")
	if ambigErr == nil || !strings.Contains(ambigErr.Error(), "multiple stacks found") || !strings.Contains(ambigErr.Error(), "--stack") {
		t.Fatalf("expected fail-closed ambiguity error for mixed repo without stack, got %v", ambigErr)
	}

	// Interactive scheduleFlow on ambiguous mixed repo: select 2nd stack (python -> Down + Enter),
	// then select 2nd option in darwin schedule menu (launchd-show -> Down + Enter).
	var showBuf bytes.Buffer
	uiShow := &termUI{
		in:             &seqReader{chunks: [][]byte{[]byte("\x1b[B"), []byte("\r"), []byte("\x1b[B"), []byte("\r")}},
		out:            &showBuf,
		width:          100,
		goos:           "darwin",
		homeDir:        t.TempDir(),
		launchAgentDir: filepath.Join(t.TempDir(), "LaunchAgents"),
		runLaunchctl:   func(context.Context, ...string) ([]byte, error) { return nil, errors.New("not loaded") },
	}
	if err := uiShow.scheduleFlow(context.Background(), ambigSrc, "", ""); err != nil {
		t.Fatalf("scheduleFlow with stack selection failed: %v\n%s", err, showBuf.String())
	}
	if !strings.Contains(showBuf.String(), "--stack python") {
		t.Fatalf("interactive launchd-show after selecting python omitted --stack python:\n%s", showBuf.String())
	}
}
