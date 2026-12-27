package collect

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestLeftRightKeyDecodingAndNavigation(t *testing.T) {
	// CSI and SS3 sequences decode to keyRight / keyLeft.
	cases := []struct {
		seq  string
		want keyKind
	}{
		{"\x1b[C", keyRight},
		{"\x1b[D", keyLeft},
		{"\x1bOC", keyRight},
		{"\x1bOD", keyLeft},
	}
	for _, tc := range cases {
		ev, consumed, skip, needMore := parseNextKey([]byte(tc.seq))
		if ev.kind != tc.want || consumed != len(tc.seq) || skip || needMore {
			t.Fatalf("parseNextKey(%q) = (%v, %d, %v, %v), want (%v, %d, false, false)",
				tc.seq, ev.kind, consumed, skip, needMore, tc.want, len(tc.seq))
		}
	}

	items := []menuItem{
		{id: "first", label: "First"},
		{id: "second", label: "Second"},
		{id: "sub", label: "Submenu…", submenu: true},
	}

	// Right arrow selects highlighted item in chooseMenu.
	var out bytes.Buffer
	ui := &termUI{
		in:    &seqReader{chunks: [][]byte{[]byte("\x1b[B"), []byte("\x1b[C")}},
		out:   &out,
		width: 80,
	}
	got, err := ui.chooseMenu("Pick", "", items)
	if err != nil || got != "second" {
		t.Fatalf("right arrow select: got (%q, %v), want (\"second\", nil)", got, err)
	}

	// Left arrow backs out cleanly with "".
	ui.in = &seqReader{chunks: [][]byte{[]byte("\x1b[D")}}
	got, err = ui.chooseMenu("Pick", "", items)
	if err != nil || got != "" {
		t.Fatalf("left arrow back: got (%q, %v), want (\"\", nil)", got, err)
	}

	// Top-level menu (allowLeftBack=false) ignores Left arrow instead of quitting.
	ui.in = &seqReader{chunks: [][]byte{[]byte("\x1b[D"), []byte("\x1b[D"), []byte("\x1b[C")}}
	got, err = ui.chooseMenuOpts("Top", "", items, "", false)
	if err != nil || got != "first" {
		t.Fatalf("top-level left ignored: got (%q, %v), want (\"first\", nil)", got, err)
	}

	// Submenu items collapse cleanly without printing a stale checkmark summary line.
	out.Reset()
	uiDeco := &termUI{
		in:    &seqReader{chunks: [][]byte{[]byte("\x1b[B"), []byte("\x1b[B"), []byte("\x1b[C")}},
		out:   &out,
		deco:  true,
		utf:   true,
		width: 80,
	}
	got, err = uiDeco.chooseMenu("Parent", "Sub", items)
	if err != nil || got != "sub" {
		t.Fatalf("submenu select: got (%q, %v), want (\"sub\", nil)", got, err)
	}
	if strings.Contains(out.String(), "✓ Parent") {
		t.Fatalf("expected submenu selection to collapse without summary line, got %q", out.String())
	}

	// selectTargets: Left backs out, Right confirms.
	targets := []discoveredTarget{
		{Stack: "npm", Path: "/tmp/app", RelDir: ".", Manifest: "package-lock.json", Scannable: true},
		{Stack: "githubactions", Path: "/tmp/app/.github/workflows", RelDir: ".", Manifest: ".github/workflows", Scannable: true},
	}
	ui.in = &seqReader{chunks: [][]byte{[]byte("\x1b[D")}}
	if picked, ok, err := ui.selectTargets("Select", "", targets); err != nil || ok || len(picked) != 0 {
		t.Fatalf("selectTargets left: got (%v, %v, %v), want (nil, false, nil)", picked, ok, err)
	}
	ui.in = &seqReader{chunks: [][]byte{[]byte(" "), []byte("\x1b[C")}} // uncheck #0, confirm #1 with Right
	picked, ok, err := ui.selectTargets("Select", "", targets)
	if err != nil || !ok || len(picked) != 1 || picked[0].Stack != "githubactions" {
		t.Fatalf("selectTargets right: got (%+v, %v, %v)", picked, ok, err)
	}

	// reviewHeldNames: Left cancels, Right saves.
	held := []heldChoice{{identity: "npm/@corp/ui", reason: "workspace"}}
	ui.in = &seqReader{chunks: [][]byte{[]byte("\x1b[D")}}
	if _, _, ok, err := ui.reviewHeldNames(held); err != nil || ok {
		t.Fatalf("reviewHeldNames left: got (ok=%v, err=%v), want (false, nil)", ok, err)
	}
	ui.in = &seqReader{chunks: [][]byte{[]byte(" "), []byte("\x1b[C")}}
	track, keep, ok, err := ui.reviewHeldNames(held)
	if err != nil || !ok || len(track) != 1 || len(keep) != 0 {
		t.Fatalf("reviewHeldNames right: track=%v keep=%v ok=%v err=%v", track, keep, ok, err)
	}

	// promptLine and promptPathLine ignore Left/Right instead of aborting input.
	ui.in = &seqReader{chunks: [][]byte{[]byte("a"), []byte("\x1b[D"), []byte("b"), []byte("\x1b[C"), []byte("\r")}}
	line, ok, err := ui.promptLine("Name", "")
	if err != nil || !ok || line != "ab" {
		t.Fatalf("promptLine with arrows: got (%q, %v, %v), want (\"ab\", true, nil)", line, ok, err)
	}
	ui.in = &seqReader{chunks: [][]byte{[]byte("x"), []byte("\x1b[D"), []byte("y"), []byte("\x1b[C"), []byte("\r")}}
	line, ok, err = ui.promptPathLine("Path", "")
	if err != nil || !ok || line != "xy" {
		t.Fatalf("promptPathLine with arrows: got (%q, %v, %v), want (\"xy\", true, nil)", line, ok, err)
	}
}

func TestPrescanLocalDiscoversRepoAndSkipsBroadAndTCCRoots(t *testing.T) {
	// Repo with root package-lock.json, .github/workflows/ci.yml, and subfolder api/go.mod.
	repo := t.TempDir()
	if err := os.WriteFile(filepath.Join(repo, "package-lock.json"), []byte(`{"lockfileVersion":3}`), 0o600); err != nil {
		t.Fatal(err)
	}
	wfDir := filepath.Join(repo, ".github", "workflows")
	if err := os.MkdirAll(wfDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wfDir, "ci.yml"), []byte("on: push\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	apiDir := filepath.Join(repo, "api")
	if err := os.MkdirAll(apiDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(apiDir, "go.mod"), []byte("module example.com/api\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	origDocker := containerOpts.DockerBin
	origKubectl := k8sOpts.KubectlBin
	containerOpts.DockerBin = "nonexistent-docker-bin-for-test"
	k8sOpts.KubectlBin = "nonexistent-kubectl-bin-for-test"
	defer func() {
		containerOpts.DockerBin = origDocker
		k8sOpts.KubectlBin = origKubectl
	}()

	fakeHome := t.TempDir()
	pre := prescanLocal(context.Background(), repo, "darwin", fakeHome)
	if pre.CWDAutoSkipped {
		t.Fatalf("expected repo not to be skipped: %+v", pre)
	}
	if len(pre.Repo.Scannable) != 3 {
		t.Fatalf("expected 3 scannable manifests (npm + githubactions + api/go.mod), got %+v", pre.Repo.Scannable)
	}

	// $HOME (even with a dotfiles .git and stray lockfile) is skipped.
	if err := os.MkdirAll(filepath.Join(fakeHome, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fakeHome, "package-lock.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	preHome := prescanLocal(context.Background(), fakeHome, "darwin", fakeHome)
	if !preHome.CWDAutoSkipped || len(preHome.Repo.Scannable) != 0 {
		t.Fatalf("expected $HOME (even with .git) to be skipped, got %+v", preHome)
	}

	// Top-level macOS TCC folders and broad system/WSL roots are skipped.
	for _, sub := range []string{"Desktop", "Documents", "Downloads", "Library"} {
		d := filepath.Join(fakeHome, sub)
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "package-lock.json"), []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}
		preTCC := prescanLocal(context.Background(), d, "darwin", fakeHome)
		if !preTCC.CWDAutoSkipped || len(preTCC.Repo.Scannable) != 0 {
			t.Fatalf("expected macOS TCC root %s to be skipped, got %+v", sub, preTCC)
		}
	}
	for _, broad := range []string{"/", "/Users", "/home", "/mnt", "/mnt/c", "/mnt/c/Users", `C:\`, `D:\`, `C:\Users`, `D:\Users`, `C:\Users\alice`} {
		if !shouldSkipCWDPrescan(broad, "linux", fakeHome) {
			t.Errorf("shouldSkipCWDPrescan(%q) = false, want true", broad)
		}
	}
	for _, repoPath := range []string{filepath.Join(fakeHome, "src", "myapp"), `C:\Users\alice\src\myapp`, `D:\work\repo`} {
		if shouldSkipCWDPrescan(repoPath, "darwin", fakeHome) {
			t.Errorf("shouldSkipCWDPrescan(%q) = true, want false", repoPath)
		}
	}
}

func TestIsLocalDockerEndpointFailClosed(t *testing.T) {
	cfgDir := t.TempDir()
	writeCtx := func(name, host string) {
		sum := sha256.Sum256([]byte(name))
		dir := filepath.Join(cfgDir, "contexts", "meta", hex.EncodeToString(sum[:]))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		body := fmt.Sprintf(`{"Name":%q,"Endpoints":{"docker":{"Host":%q}}}`, name, host)
		if err := os.WriteFile(filepath.Join(dir, "meta.json"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeCtx("remote-prod", "ssh://ops@prod.example")
	writeCtx("remote-tcp", "tcp://10.0.0.5:2376")
	writeCtx("remote-npipe", "npipe:////remote-host/pipe/docker_engine")
	writeCtx("colima", "unix:///Users/dev/.colima/default/docker.sock")
	writeCtx("winpipe", "npipe:////./pipe/docker_engine")
	writeCtx("winpipe-bs", `npipe://\\.\pipe\docker_engine`)

	// Explicit DOCKER_HOST takes precedence and only verified local schemes pass.
	for _, local := range []string{"unix:///var/run/docker.sock", "npipe:////./pipe/docker_engine", `npipe://\\.\pipe\docker_engine`, "fd://"} {
		if !isLocalDockerEndpoint(local, "remote-prod", cfgDir) {
			t.Errorf("expected local DOCKER_HOST=%q to be allowed", local)
		}
	}
	for _, remote := range []string{
		"tcp://10.0.0.1:2376",
		"ssh://ops@host",
		"https://docker.example",
		"unix://relative/sock",
		"npipe:////server/pipe/docker_engine",
		"npipe:////10.0.0.5/pipe/docker_engine",
		"npipe:////localhost/pipe/docker_engine",
		`npipe://\\remote\pipe\docker_engine`,
		"weird://host",
	} {
		if isLocalDockerEndpoint(remote, "", cfgDir) {
			t.Errorf("expected DOCKER_HOST=%q to fail closed", remote)
		}
	}

	// Environment DOCKER_CONTEXT resolves local meta.json and fails closed on remote/missing.
	for _, badCtx := range []string{"remote-prod", "remote-tcp", "remote-npipe", "nonexistent-ctx"} {
		if isLocalDockerEndpoint("", badCtx, cfgDir) {
			t.Errorf("expected DOCKER_CONTEXT=%q to fail closed", badCtx)
		}
	}
	for _, okCtx := range []string{"colima", "winpipe", "winpipe-bs"} {
		if !isLocalDockerEndpoint("", okCtx, cfgDir) {
			t.Errorf("expected DOCKER_CONTEXT=%q to be allowed", okCtx)
		}
	}

	// Persisted config.json currentContext is respected and fails closed on remote, malformed, directory, or oversized files.
	cfgPath := filepath.Join(cfgDir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"currentContext":"remote-prod"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if isLocalDockerEndpoint("", "", cfgDir) {
		t.Error("expected persisted currentContext=remote-prod to fail closed")
	}
	if err := os.WriteFile(cfgPath, []byte(`{"currentContext":"remote-npipe"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if isLocalDockerEndpoint("", "", cfgDir) {
		t.Error("expected persisted currentContext=remote-npipe to fail closed")
	}
	if err := os.WriteFile(cfgPath, []byte(`{"currentContext":"colima"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if !isLocalDockerEndpoint("", "", cfgDir) {
		t.Error("expected persisted currentContext=colima to be allowed")
	}
	if err := os.WriteFile(cfgPath, []byte(`{"currentContext":"default"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if !isLocalDockerEndpoint("", "", cfgDir) {
		t.Error("expected persisted currentContext=default to be allowed")
	}
	if err := os.WriteFile(cfgPath, []byte(`{invalid-json`), 0o600); err != nil {
		t.Fatal(err)
	}
	if isLocalDockerEndpoint("", "", cfgDir) {
		t.Error("expected malformed config.json to fail closed")
	}
	// Oversized config.json (> MaxInput) must fail closed rather than falling back to local default.
	if err := os.Truncate(cfgPath, MaxInput+1); err != nil {
		t.Fatal(err)
	}
	if isLocalDockerEndpoint("", "", cfgDir) {
		t.Error("expected oversized config.json to fail closed")
	}
	// Non-regular config.json (e.g. directory) must fail closed.
	_ = os.Remove(cfgPath)
	if err := os.Mkdir(cfgPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if isLocalDockerEndpoint("", "", cfgDir) {
		t.Error("expected unreadable/directory config.json to fail closed")
	}
	// Genuinely absent config.json allows default local daemon.
	_ = os.Remove(cfgPath)
	if !isLocalDockerEndpoint("", "", cfgDir) {
		t.Error("expected absent config.json to allow default local daemon")
	}

	// FIFO at ~/.docker/config.json must fail closed immediately without blocking open().
	if runtime.GOOS != "windows" {
		if mkfifoBin, err := exec.LookPath("mkfifo"); err == nil {
			fifoHome := t.TempDir()
			fifoDockerDir := filepath.Join(fifoHome, ".docker")
			if err := os.MkdirAll(fifoDockerDir, 0o700); err != nil {
				t.Fatal(err)
			}
			fifoCfg := filepath.Join(fifoDockerDir, "config.json")
			if err := exec.Command(mkfifoBin, fifoCfg).Run(); err == nil {
				done := make(chan bool, 1)
				go func() {
					done <- isLocalDockerEndpoint("", "", fifoDockerDir)
				}()
				select {
				case allowed := <-done:
					if allowed {
						t.Fatal("expected FIFO config.json to fail closed")
					}
				case <-time.After(time.Second):
					t.Fatal("isLocalDockerEndpoint blocked on FIFO config.json")
				}

				// Full prescanLocal with a FIFO ~/.docker/config.json also completes promptly.
				origDocker := containerOpts.DockerBin
				origKubectl := k8sOpts.KubectlBin
				containerOpts.DockerBin = "nonexistent-docker-bin-for-test"
				k8sOpts.KubectlBin = "nonexistent-kubectl-bin-for-test"
				defer func() {
					containerOpts.DockerBin = origDocker
					k8sOpts.KubectlBin = origKubectl
				}()
				prescanDone := make(chan localPrescan, 1)
				go func() {
					prescanDone <- prescanLocal(context.Background(), t.TempDir(), "darwin", fifoHome)
				}()
				select {
				case pre := <-prescanDone:
					if pre.DockerAvailable {
						t.Fatalf("expected DockerAvailable=false with FIFO config.json, got %+v", pre)
					}
				case <-time.After(2 * time.Second):
					t.Fatal("prescanLocal blocked with FIFO ~/.docker/config.json")
				}
			}
		}
	}
}

func TestPrescanSlowDiscoveryCancelsAndReportsTimeout(t *testing.T) {
	// discoverManifestsContext stops immediately when ctx is already cancelled.
	cCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, completed := discoverManifestsContext(cCtx, t.TempDir()); completed {
		t.Fatal("expected cancelled discoverManifestsContext to report completed=false")
	}

	// prescanLocal cancels slow CWD discovery at prescanCWDTimeout and reports timeout cleanly.
	origHook := discoverCWDHook
	origDocker := containerOpts.DockerBin
	origKubectl := k8sOpts.KubectlBin
	containerOpts.DockerBin = "nonexistent-docker-bin-for-test"
	k8sOpts.KubectlBin = "nonexistent-kubectl-bin-for-test"
	cancelledCh := make(chan struct{}, 1)
	discoverCWDHook = func(ctx context.Context, dir string) (discoveredRepo, bool) {
		<-ctx.Done()
		select {
		case cancelledCh <- struct{}{}:
		default:
		}
		return discoveredRepo{Root: dir}, false
	}
	defer func() {
		discoverCWDHook = origHook
		containerOpts.DockerBin = origDocker
		k8sOpts.KubectlBin = origKubectl
	}()

	repo := t.TempDir()
	pre := prescanLocal(context.Background(), repo, "darwin", t.TempDir())
	select {
	case <-cancelledCh:
	case <-time.After(time.Second):
		t.Fatal("expected discoverCWDHook context to be cancelled")
	}
	if !pre.CWDTimedOut {
		t.Fatalf("expected CWDTimedOut=true, got %+v", pre)
	}
	var out bytes.Buffer
	ui := &termUI{out: &out, goos: "darwin", width: 100}
	ui.renderPrescanSummary(pre)
	if !strings.Contains(out.String(), "did not finish in time") {
		t.Fatalf("expected timeout summary message, got:\n%s", out.String())
	}
	// prescanLocal recovers promptly at prescanCWDTimeout even when discovery
	// stays blocked beyond the deadline (simulating an uninterruptible FS stall),
	// with zero data race under -race.
	release := make(chan struct{})
	defer close(release)
	discoverCWDHook = func(ctx context.Context, dir string) (discoveredRepo, bool) {
		<-release
		return discoveredRepo{Root: dir, Scannable: []discoveredTarget{{Stack: "npm", Manifest: "package-lock.json", Scannable: true}}}, true
	}
	started := time.Now()
	preBlocked := prescanLocal(context.Background(), repo, "darwin", t.TempDir())
	elapsed := time.Since(started)
	if !preBlocked.CWDTimedOut || len(preBlocked.Repo.Scannable) != 0 {
		t.Fatalf("expected uninterruptible stall to time out cleanly with empty Repo, got %+v", preBlocked)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("prescanLocal took too long on blocked worker: %v", elapsed)
	}

	// Non-regular yarn.lock (Unix FIFO) must be skipped before opening so it never blocks.
	if runtime.GOOS != "windows" {
		if mkfifoBin, err := exec.LookPath("mkfifo"); err == nil {
			fifoRepo := t.TempDir()
			fifoPath := filepath.Join(fifoRepo, "yarn.lock")
			if err := exec.Command(mkfifoBin, fifoPath).Run(); err == nil {
				if isYarnBerry(fifoPath) {
					t.Fatal("isYarnBerry should return false for FIFO")
				}
				disc, completed := discoverManifestsContext(context.Background(), fifoRepo)
				if !completed || len(disc.Scannable) != 0 || len(disc.Other) != 0 {
					t.Fatalf("expected FIFO yarn.lock to be ignored cleanly, got completed=%v disc=%+v", completed, disc)
				}
			}
		}
	}
}

func TestNamedSourcePromotesMatchingEcosystem(t *testing.T) {
	preMixed := localPrescan{
		CWD: "/tmp/fullstack",
		Repo: discoveredRepo{
			Root:    "/tmp/fullstack",
			UsedGit: true,
			Scannable: []discoveredTarget{
				{Stack: "npm", Path: "/tmp/fullstack", RelDir: ".", Manifest: "package-lock.json", Scannable: true},
				{Stack: "python", Path: "/tmp/fullstack", RelDir: ".", Manifest: "uv.lock", Scannable: true},
			},
		},
	}
	ui := &termUI{goos: "darwin", width: 100}
	prefStack := preferredStackForSourceName("Example Python uv")
	if prefStack != "python" {
		t.Fatalf("preferredStackForSourceName = %q, want python", prefStack)
	}
	items := ui.buildTargetMenuItems(preMixed, targetMenuOpts{
		title:          "Source: Example Python uv",
		scopeLabel:     "Example Python uv",
		preferredStack: prefStack,
		singleSource:   true,
		backLabel:      "Back to sources",
	})
	if len(items) < 3 || items[0].id != "cwd-preferred" || items[1].id != "cwd-all" || items[2].id != "cwd-pick" {
		t.Fatalf("expected [cwd-preferred, cwd-all, cwd-pick] for named Python source, got %+v", items)
	}
	if !strings.Contains(items[0].label, "Python") || !strings.Contains(items[0].label, "(recommended)") {
		t.Errorf("expected recommended Python quick-pick, got %q", items[0].label)
	}
	if strings.Contains(items[1].label, "(recommended)") {
		t.Errorf("cwd-all should not also carry (recommended) when cwd-preferred is first: %q", items[1].label)
	}
	matched := matchingTargetsForStack(preMixed.Repo.Scannable, prefStack)
	if len(matched) != 1 || matched[0].Manifest != "uv.lock" {
		t.Fatalf("matchingTargetsForStack = %+v, want [uv.lock]", matched)
	}
}

func TestChooseMenuWindowingLargeList(t *testing.T) {
	items := make([]menuItem, 0, 25)
	for i := 1; i <= 25; i++ {
		items = append(items, menuItem{id: fmt.Sprintf("item:%d", i), label: fmt.Sprintf("Target %02d", i)})
	}
	// PgDn (1 -> 15), Down x7 (15 -> 22), Right (select item:22).
	var out bytes.Buffer
	ui := &termUI{
		in: &seqReader{chunks: [][]byte{
			[]byte("\x1b[6~"), // PgDn
			[]byte("\x1b[B"), []byte("\x1b[B"), []byte("\x1b[B"), []byte("\x1b[B"),
			[]byte("\x1b[B"), []byte("\x1b[B"), []byte("\x1b[B"),
			[]byte("\x1b[C"), // Right select
		}},
		out:   &out,
		width: 80,
	}
	got, err := ui.chooseMenuAt("Large namespace", "25 targets", items, "")
	if err != nil || got != "item:22" {
		t.Fatalf("windowed chooseMenuAt: got (%q, %v), want (\"item:22\", nil)", got, err)
	}
	if !strings.Contains(out.String(), "showing 1–14 of 25") || !strings.Contains(out.String(), "showing 9–22 of 25") {
		t.Fatalf("expected viewport footer updates in output:\n%s", out.String())
	}

	// Left arrow backs out cleanly from windowed menu.
	ui.in = &seqReader{chunks: [][]byte{[]byte("\x1b[D")}}
	if got, err = ui.chooseMenuAt("Large namespace", "", items, "item:20"); err != nil || got != "" {
		t.Fatalf("windowed chooseMenuAt left back: got (%q, %v), want (\"\", nil)", got, err)
	}

	// Short terminal (height=12, headerLines=4 with subtitle -> 6 visible rows + 1 footer = 12 total rows).
	// Redraw cursor-up must move up 7 lines (never 15), keeping the highlighted item visible.
	out.Reset()
	uiShort := &termUI{
		in: &seqReader{chunks: [][]byte{
			[]byte("\x1b[B"), []byte("\x1b[B"), []byte("\x1b[B"),
			[]byte("\x1b[B"), []byte("\x1b[B"), []byte("\x1b[B"), // moves to Target 07 (scrolls window to 2–7)
			[]byte("\x1b[C"), // Right select item:7
		}},
		out:    &out,
		deco:   true,
		utf:    true,
		width:  80,
		height: 12,
	}
	got, err = uiShort.chooseMenuAt("Short term", "25 targets", items, "")
	if err != nil || got != "item:7" {
		t.Fatalf("short-terminal chooseMenuAt: got (%q, %v), want (\"item:7\", nil)", got, err)
	}
	rendered := out.String()
	if !strings.Contains(rendered, "showing 1–6 of 25") || !strings.Contains(rendered, "showing 2–7 of 25") {
		t.Fatalf("expected short-terminal 6-row viewport, got:\n%q", rendered)
	}
	if !strings.Contains(rendered, "\x1b[7A") || strings.Contains(rendered, "\x1b[15A") {
		t.Fatalf("expected cursor-up redraw of 7 rows on 12-row terminal, got:\n%q", rendered)
	}
}

func TestAddSourceSameFolderMixedStackPerManifestWording(t *testing.T) {
	preSameDir := localPrescan{
		CWD: "/tmp/mixed-root",
		Repo: discoveredRepo{
			Root:    "/tmp/mixed-root",
			UsedGit: true,
			Scannable: []discoveredTarget{
				{Stack: "go-modules", Path: "/tmp/mixed-root", RelDir: ".", Manifest: "go.mod", Scannable: true},
				{Stack: "npm", Path: "/tmp/mixed-root", RelDir: ".", Manifest: "package-lock.json", Scannable: true},
			},
		},
	}
	var out bytes.Buffer
	ui := &termUI{
		in: &seqReader{chunks: [][]byte{
			[]byte("\x1b[B"), // -> cwd-organize
			[]byte("\x1b[C"), // enter cwd-organize submenu
			[]byte("\x1b[C"), // select cwd-separate
		}},
		out:   &out,
		goos:  "darwin",
		width: 100,
	}
	lastID := ""
	got, err := ui.pickPrescanAction(preSameDir, targetMenuOpts{
		title:        "Add & scan a new source in Mixed",
		scopeLabel:   "Mixed",
		singleSource: false,
		showCovers:   true,
		backLabel:    "Back to main menu",
	}, &lastID)
	if err != nil || got != "cwd-separate" {
		t.Fatalf("mixed-root split selection: got (%q, %v), want (\"cwd-separate\", nil)", got, err)
	}
	rendered := out.String()
	for _, want := range []string{"per manifest", "each manifest as its own source (2)", "Pick specific manifest(s)"} {
		if !strings.Contains(rendered, want) {
			t.Errorf("expected %q in split submenu output:\n%s", want, rendered)
		}
	}
	if strings.Contains(strings.ToLower(rendered), "subfolder") {
		t.Errorf("split submenu should use per-manifest wording instead of subfolder:\n%s", rendered)
	}
}

func TestPrescanMenuLayoutsAndSubmenuExploration(t *testing.T) {
	preRepo := localPrescan{
		CWD: "/tmp/demoapp",
		Repo: discoveredRepo{
			Root:    "/tmp/demoapp",
			UsedGit: true,
			Scannable: []discoveredTarget{
				{Stack: "npm", Path: "/tmp/demoapp", RelDir: ".", Manifest: "package-lock.json", Scannable: true},
				{Stack: "githubactions", Path: "/tmp/demoapp/.github/workflows", RelDir: ".", Manifest: ".github/workflows", Scannable: true},
			},
		},
		OSLabel:          "macOS 15.3",
		HasHomebrew:      true,
		DockerAvailable:  true,
		DockerContainers: 2,
		DockerImages:     5,
		KubeContexts:     1,
	}

	var out bytes.Buffer
	ui := &termUI{out: &out, goos: "darwin", width: 100}

	// 1. Prescan summary prints cleanly with human-readable names and no internal IDs.
	ui.renderPrescanSummary(preRepo)
	summary := out.String()
	for _, want := range []string{"Found in", "package-lock.json", "(npm)", ".github/workflows", "(GitHub Actions)"} {
		if !strings.Contains(summary, want) {
			t.Errorf("summary missing %q:\n%s", want, summary)
		}
	}
	if forbidden := internalLabelPattern.FindString(summary); forbidden != "" {
		t.Errorf("summary leaked internal ID %q:\n%s", forbidden, summary)
	}

	// Unsupported-only CWD prints actionable SBOM export Note.
	out.Reset()
	ui.renderPrescanSummary(localPrescan{
		CWD: "/tmp/java-app",
		Repo: discoveredRepo{
			Root: "/tmp/java-app",
			Other: []discoveredTarget{
				{Stack: "java", RelDir: ".", Manifest: "pom.xml", Note: "Maven pom.xml (run mvn cyclonedx)"},
			},
		},
	})
	if !strings.Contains(out.String(), "run mvn cyclonedx") {
		t.Errorf("expected actionable Note for unsupported CWD manifest, got:\n%s", out.String())
	}

	// 2. Single-source menu inside a 2-manifest repo collapses to 6 crisp rows (no duplicate cwd rows).
	srcOpts := targetMenuOpts{
		title:         "Source: Demo Store / LAB",
		subtitle:      "~/.patkp/lab",
		scopeLabel:    "Demo Store / LAB",
		singleSource:  true,
		canSchedule:   false,
		scheduleLabel: "Schedule automatic refresh (launchd)",
		backLabel:     "Back to sources",
	}
	items := ui.buildTargetMenuItems(preRepo, srcOpts)
	wantIDs := []string{"cwd-all", "cwd-pick", "repo", "cat-more", "cat-manage", "back"}
	if len(items) != len(wantIDs) {
		t.Fatalf("repo source menu len=%d (%+v), want %d (%v)", len(items), items, len(wantIDs), wantIDs)
	}
	for i, id := range wantIDs {
		if items[i].id != id {
			t.Errorf("items[%d].id = %q, want %q", i, items[i].id, id)
		}
	}
	if !strings.Contains(items[0].label, "(recommended)") {
		t.Errorf("expected top repo item to be marked (recommended), got %q", items[0].label)
	}

	// 3. On macOS, machine submenu omits redundant Linux "host" packages item.
	machItems := ui.buildMachineItems(preRepo, false)
	for _, it := range machItems {
		if it.id == "host" {
			t.Errorf("macOS machine menu should not duplicate Homebrew as host: %+v", machItems)
		}
	}
	// Linux machine menu on a non-Linux test host never leaks macOS Homebrew into Linux host hint.
	linUI := &termUI{goos: "linux"}
	for _, it := range linUI.buildMachineItems(localPrescan{}, false) {
		if it.id == "host" && strings.Contains(strings.ToLower(it.hint), "macos") {
			t.Errorf("Linux host hint leaked macOS: %q", it.hint)
		}
	}
	if h := (localPrescan{OSLabel: "Linux kernel 6.8"}).otherTargetsHint("linux"); !strings.Contains(h, "Linux packages") {
		t.Errorf("Linux otherTargetsHint missing Linux packages: %q", h)
	}

	// Single-source container submenu includes OCI and Kubernetes parity + live counts.
	ctrItems := ui.buildContainerItems(preRepo, true, false)
	ctrIDs := map[string]string{}
	for _, it := range ctrItems {
		ctrIDs[it.id] = it.hint
	}
	for _, want := range []string{"docker-container", "docker-image", "oci-image", "k8s-cluster"} {
		if _, ok := ctrIDs[want]; !ok {
			t.Errorf("single-source container menu missing %q: %+v", want, ctrItems)
		}
	}
	if !strings.Contains(ctrIDs["docker-container"], "2 running") || !strings.Contains(ctrIDs["k8s-cluster"], "1 context") {
		t.Errorf("expected live prescan counts in container hints, got %+v", ctrIDs)
	}

	// 4. Interactive Left/Right exploration with cursor memory:
	// Down x3 (to cat-more) -> Right (open cat-more) -> Left (back; cursor stays on cat-more!)
	// -> Down (to cat-manage) -> Right (open cat-manage) -> Left (back; cursor stays on cat-manage!)
	// -> Up x4 (back to cwd-all) -> Right (select cwd-all).
	out.Reset()
	ui.in = &seqReader{chunks: [][]byte{
		[]byte("\x1b[B"), []byte("\x1b[B"), []byte("\x1b[B"), // -> cat-more
		[]byte("\x1b[C"),                                                       // enter cat-more
		[]byte("\x1b[D"),                                                       // back to top (cursor remembered on cat-more!)
		[]byte("\x1b[B"),                                                       // -> cat-manage
		[]byte("\x1b[C"),                                                       // enter cat-manage
		[]byte("\x1b[D"),                                                       // back to top (cursor remembered on cat-manage!)
		[]byte("\x1b[A"), []byte("\x1b[A"), []byte("\x1b[A"), []byte("\x1b[A"), // -> cwd-all
		[]byte("\x1b[C"), // select cwd-all
	}}
	lastID := ""
	gotAction, err := ui.pickPrescanAction(preRepo, srcOpts, &lastID)
	if err != nil || gotAction != "cwd-all" {
		t.Fatalf("pickPrescanAction exploration: got (%q, %v), want (\"cwd-all\", nil)\noutput:\n%s", gotAction, err, out.String())
	}
	if !strings.Contains(out.String(), "Other scan targets") || !strings.Contains(out.String(), "Manage source") {
		t.Fatalf("expected both submenus to be visited during exploration, got:\n%s", out.String())
	}

	// 5. Outside a repo (e.g. ~): top-level shows direct categories and lets user drill in with Right.
	preHome := localPrescan{
		CWD:              "/Users/dev",
		CWDAutoSkipped:   true,
		OSLabel:          "macOS 15.3",
		HasHomebrew:      true,
		DockerAvailable:  true,
		DockerContainers: 1,
		DockerImages:     3,
		KubeContexts:     2,
	}
	addOpts := targetMenuOpts{
		title:        "Add & scan a new source in Demo",
		subtitle:     "Add-only grant (16 left)",
		scopeLabel:   "Demo",
		singleSource: false,
		showCovers:   true,
		backLabel:    "Back to main menu",
	}
	homeItems := ui.buildTargetMenuItems(preHome, addOpts)
	wantHomeIDs := []string{"repo", "cat-machine", "cat-containers", "cat-other", "back"}
	if len(homeItems) != len(wantHomeIDs) {
		t.Fatalf("non-repo addSource menu len=%d (%+v), want %d", len(homeItems), homeItems, len(wantHomeIDs))
	}
	for i, id := range wantHomeIDs {
		if homeItems[i].id != id {
			t.Errorf("homeItems[%d].id = %q, want %q", i, homeItems[i].id, id)
		}
	}

	// Drill into cat-containers (Down x2, Right) -> pick oci-image (Down x2, Right).
	out.Reset()
	ui.in = &seqReader{chunks: [][]byte{
		[]byte("\x1b[B"), []byte("\x1b[B"), []byte("\x1b[C"), // enter cat-containers
		[]byte("\x1b[B"), []byte("\x1b[B"), []byte("\x1b[C"), // select oci-image
	}}
	lastID = ""
	gotAction, err = ui.pickPrescanAction(preHome, addOpts, &lastID)
	if err != nil || gotAction != "oci-image" {
		t.Fatalf("non-repo container drill-in: got (%q, %v), want (\"oci-image\", nil)", gotAction, err)
	}
}

func TestPickK8sSingleTargetBackNavigationAndSidecarLabel(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fake kubectl script test runs on Unix")
	}
	dir := t.TempDir()
	fakeKubectl := filepath.Join(dir, "kubectl")
	script := `#!/bin/sh
case "$*" in
  *"config get-contexts"*)
    printf "prod\nstaging\n"
    ;;
  *"config current-context"*)
    printf "prod\n"
    ;;
  *"get namespaces"*)
    printf '{"items":[{"metadata":{"name":"app"}}]}'
    ;;
  *"get pods"*)
    printf '{"items":[{"metadata":{"name":"web-1","namespace":"app","ownerReferences":[{"kind":"ReplicaSet","name":"web-rs","uid":"rs-1","controller":true}]},"spec":{"nodeName":"n1","initContainers":[{"name":"proxy","restartPolicy":"Always","image":"envoy:1"}],"containers":[{"name":"api","image":"app:1"}]},"status":{"phase":"Running","initContainerStatuses":[{"name":"proxy","ready":true,"state":{"running":{}},"imageID":"ghcr.io/org/envoy@sha256:1111111111111111111111111111111111111111111111111111111111111111"}],"containerStatuses":[{"name":"api","ready":true,"state":{"running":{}},"imageID":"ghcr.io/org/api@sha256:2222222222222222222222222222222222222222222222222222222222222222"}]}}]}'
    ;;
  *"get replicasets"*)
    printf '{"items":[{"metadata":{"name":"web-rs","namespace":"app","uid":"rs-1","ownerReferences":[{"kind":"Deployment","name":"web","uid":"dep-1","controller":true}]}}]}'
    ;;
  *"get nodes"*)
    printf '{"items":[{"metadata":{"name":"n1"},"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}]}'
    ;;
  *)
    printf '{}'
    ;;
esac
`
	if err := os.WriteFile(fakeKubectl, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	orig := k8sOpts
	k8sOpts.KubectlBin = fakeKubectl
	defer func() { k8sOpts = orig }()

	// Right (select prod context) -> Right (confirm app ns) -> Left (back to ns!) ->
	// Right (re-confirm app ns) -> Space (deselect first target api, leaving proxy sidecar) -> Right (confirm).
	var out bytes.Buffer
	ui := &termUI{
		in: &seqReader{chunks: [][]byte{
			[]byte("\x1b[C"), // context: prod
			[]byte("\x1b[C"), // namespace: app
			[]byte("\x1b[D"), // back from target picker to namespace picker
			[]byte("\x1b[C"), // re-enter namespace: app
			[]byte(" "),      // deselect first target (api), keeping proxy sidecar selected
			[]byte("\x1b[C"), // confirm single target (proxy)
		}},
		out:   &out,
		width: 100,
	}
	src := &localSource{folder: t.TempDir(), name: "web-src", meta: sourceMeta{SourceName: "web-src"}}
	targets, pre, multiSent, ok, err := ui.runK8sFromSourceFlow(context.Background(), src)
	if err != nil || !ok || multiSent || pre != nil || len(targets) != 1 {
		t.Fatalf("runK8sFromSourceFlow(single sidecar): targets=%+v pre=%v multi=%v ok=%v err=%v\noutput:\n%s", targets, pre, multiSent, ok, err, out.String())
	}
	if !strings.Contains(out.String(), "(sidecar)") {
		t.Errorf("expected native sidecar to be labeled (sidecar), got:\n%s", out.String())
	}
	spec, decoded := decodeK8sTargetSpec(targets[0].Path)
	if !decoded || spec.Context != "prod" || spec.Namespace != "app" || spec.Workload != "deployment/web" || spec.Container != "proxy" {
		t.Fatalf("unexpected decoded k8s target spec: %+v (ok=%v)", spec, decoded)
	}
}
