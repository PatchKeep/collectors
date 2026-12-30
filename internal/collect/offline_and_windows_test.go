package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestNativeNPMLockfileOffline(t *testing.T) {
	lockJSON := []byte(`{
  "name": "my-private-app",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": { "name": "my-private-app", "version": "1.0.0" },
    "node_modules/vite": {
      "version": "6.4.1",
      "resolved": "https://registry.npmjs.org/vite/-/vite-6.4.1.tgz"
    },
    "node_modules/@scope/public-lib": {
      "version": "2.1.0",
      "resolved": "https://registry.npmjs.org/@scope/public-lib/-/public-lib-2.1.0.tgz"
    },
    "node_modules/@corp/private-lib": {
      "version": "1.2.3",
      "resolved": "https://npm.corp.internal/@corp/private-lib/-/private-lib-1.2.3.tgz"
    },
    "node_modules/eslint": {
      "version": "9.0.0",
      "dev": true,
      "resolved": "https://registry.npmjs.org/eslint/-/eslint-9.0.0.tgz"
    },
    "node_modules/workspace-pkg": {
      "resolved": "packages/workspace-pkg",
      "link": true
    }
  }
}`)
	cdx, err := ParseNPMLockfileCDX(lockJSON, nil)
	if err != nil {
		t.Fatalf("ParseNPMLockfileCDX failed: %v", err)
	}
	proj, err := Project(cdx, "", Rules{})
	if err != nil {
		t.Fatalf("Project(cdx) failed: %v", err)
	}
	if proj.DevOmitted != 1 {
		t.Fatalf("DevOmitted = %d, want 1", proj.DevOmitted)
	}
	if len(proj.Rows) != 2 {
		t.Fatalf("Rows = %+v, want 2 public npm packages (vite + @scope/public-lib)", proj.Rows)
	}
	// Private registry package must stay held local.
	heldPrivate := false
	for _, h := range proj.Pending {
		if h.Name == "@corp/private-lib" {
			heldPrivate = true
		}
	}
	if !heldPrivate {
		t.Fatalf("expected @corp/private-lib from custom registry to be held local, pending=%+v", proj.Pending)
	}
	for _, r := range proj.Rows {
		if r.Name == "my-private-app" || r.Name == "@corp/private-lib" || r.Name == "eslint" {
			t.Fatalf("unexpected row leaked into public Rows: %+v", r)
		}
	}

	// Dev-only lockfile falls back to including devDependencies with DevOmitted=0.
	devOnlyLock := []byte(`{
  "lockfileVersion": 3,
  "packages": {
    "": { "name": "tooling", "version": "1.0.0" },
    "node_modules/vite": {
      "version": "6.4.1",
      "dev": true,
      "resolved": "https://registry.npmjs.org/vite/-/vite-6.4.1.tgz"
    }
  }
}`)
	cdxDev, err := ParseNPMLockfileCDX(devOnlyLock, nil)
	if err != nil {
		t.Fatalf("ParseNPMLockfileCDX(devOnly) failed: %v", err)
	}
	projDev, err := Project(cdxDev, "", Rules{})
	if err != nil {
		t.Fatalf("Project(cdxDev) failed: %v", err)
	}
	if len(projDev.Rows) != 1 || projDev.Rows[0].Name != "vite" || projDev.DevOmitted != 0 {
		t.Fatalf("dev-only fallback mismatch: rows=%+v devOmitted=%d", projDev.Rows, projDev.DevOmitted)
	}
}

func TestNativeYarnV1Offline(t *testing.T) {
	yarnLock := []byte(`# yarn lockfile v1

lodash@^4.17.20:
  version "4.17.20"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.20.tgz#abc"

my-local@file:../local:
  version "0.1.0"
`)
	pkgJSON := []byte(`{"name": "my-yarn-app", "version": "1.0.0"}`)
	cdx, err := ParseYarnV1LockCDX(yarnLock, pkgJSON)
	if err != nil {
		t.Fatalf("ParseYarnV1LockCDX failed: %v", err)
	}
	proj, err := Project(cdx, "", Rules{})
	if err != nil {
		t.Fatalf("Project(yarn) failed: %v", err)
	}
	if len(proj.Rows) != 1 || proj.Rows[0].Name != "lodash" || proj.Rows[0].Version != "4.17.20" {
		t.Fatalf("unexpected yarn rows: %+v", proj.Rows)
	}
	if proj.Omitted < 1 {
		t.Fatalf("expected local file: dependency counted in omitted, got %d", proj.Omitted)
	}

	// Yarn Berry must be rejected with CycloneDX guidance.
	if _, err := ParseYarnV1LockCDX([]byte("__metadata:\n  version: 8\n"), nil); err == nil || !strings.Contains(err.Error(), "Yarn Berry") {
		t.Fatalf("expected Yarn Berry refusal, got: %v", err)
	}
}

func TestNativePythonOffline(t *testing.T) {
	uvLock := []byte(`version = 1

[[package]]
name = "private-root-app"
version = "0.1.0"
source = { virtual = "." }

[[package]]
name = "requests"
version = "2.31.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "corp-internal"
version = "1.0.0"
source = { registry = "https://pypi.corp.internal/simple" }
`)
	cdx, err := ParseUVLockCDX(uvLock)
	if err != nil {
		t.Fatalf("ParseUVLockCDX failed: %v", err)
	}
	proj, err := Project(cdx, "", Rules{})
	if err != nil {
		t.Fatalf("Project(uv.lock) failed: %v", err)
	}
	if len(proj.Rows) != 1 || proj.Rows[0].Name != "requests" || proj.Rows[0].Version != "2.31.0" {
		t.Fatalf("unexpected uv.lock rows: %+v (pending=%+v)", proj.Rows, proj.Pending)
	}
	for _, r := range proj.Rows {
		if r.Name == "private-root-app" || r.Name == "corp-internal" {
			t.Fatalf("private/virtual package leaked in uv.lock: %+v", r)
		}
	}

	// Pinned requirements.txt succeeds; unpinned fails closed with UNPINNED hint.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("requests==2.31.0\nFlask==3.0.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	reqCDX, err := ParseRequirementsDirCDX(dir, "requirements.txt")
	if err != nil {
		t.Fatalf("ParseRequirementsDirCDX(pinned) failed: %v", err)
	}
	reqProj, err := Project(reqCDX, "", Rules{})
	if err != nil {
		t.Fatalf("Project(requirements) failed: %v", err)
	}
	if len(reqProj.Rows) != 2 {
		t.Fatalf("expected 2 pinned PyPI rows, got %+v", reqProj.Rows)
	}

	if err := os.WriteFile(filepath.Join(dir, "unpinned.txt"), []byte("example-widget\nexample-tools>=2.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseRequirementsDirCDX(dir, "unpinned.txt"); err == nil || !strings.Contains(err.Error(), "UNPINNED") || !strings.Contains(err.Error(), "pip freeze") {
		t.Fatalf("expected UNPINNED refusal with pip freeze guidance, got: %v", err)
	}
}

func TestNativeGoModulesOfflineCRLFPrivacy(t *testing.T) {
	dir := t.TempDir()
	// Windows CRLF go.mod with same-org sibling private module + public dep + local replace.
	goMod := "module github.com/acme-private/web-api\r\n\r\ngo 1.23.1\r\n\r\nrequire (\r\n\tgithub.com/acme-private/auth-core v1.2.0\r\n\tgolang.org/x/net v0.25.0\r\n\tcorp.internal/localmod v0.0.0\r\n)\r\n\r\nreplace corp.internal/localmod => ../localmod\r\n"
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(goMod), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := extractGoModulesRepoOffline(dir)
	if err != nil {
		t.Fatalf("extractGoModulesRepoOffline failed: %v", err)
	}
	proj, err := Project(raw, "", Rules{})
	if err != nil {
		t.Fatalf("Project(go) failed: %v", err)
	}
	foundNet := false
	for _, r := range proj.Rows {
		if r.Name == "golang.org/x/net" && r.Version == "v0.25.0" {
			foundNet = true
		}
		if strings.Contains(r.Name, "acme-private") || strings.Contains(r.Name, "corp.internal") {
			t.Fatalf("private Go module leaked into public rows: %+v", r)
		}
	}
	if !foundNet {
		t.Fatalf("expected golang.org/x/net in Go rows, got %+v", proj.Rows)
	}
	heldSameOrg := false
	for _, h := range proj.Pending {
		if h.Name == "github.com/acme-private/auth-core" {
			heldSameOrg = true
		}
	}
	if !heldSameOrg {
		t.Fatalf("expected same-org sibling module held local even with GOPRIVATE unset; pending=%+v", proj.Pending)
	}
}

func TestTargetsNeedNoShellHelperForRepoStacks(t *testing.T) {
	for _, st := range []string{"npm", "yarn", "python", "go-modules", "cargo", "githubactions", "sbom", "go-binary"} {
		if targetsNeedShellHelper([]discoveredTarget{{Stack: st, Path: "/tmp/x"}}) {
			t.Fatalf("stack %q should not require POSIX shell helper", st)
		}
	}
	if !targetsNeedShellHelper([]discoveredTarget{{Stack: "host", Path: ""}}) {
		t.Fatalf("Linux host stack should still require shell helper")
	}
}

func TestSuggestSourceNameStripsRedundantSBOM(t *testing.T) {
	cases := map[string]string{
		`/tmp/skyvertex-sbom.json`:         "skyvertex · sbom",
		`/tmp/elevenplus-genius-sbom.json`: "elevenplus-genius · sbom",
		`/tmp/app_sbom.cdx.json`:           "app · sbom",
		`/tmp/service.sbom.json`:           "service · sbom",
		`/tmp/sbom.json`:                   "sbom · sbom",
	}
	for in, want := range cases {
		if got := suggestSourceName("windows", "sbom", in, "."); got != want {
			t.Errorf("suggestSourceName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWindowsSourceMenuHidesLinuxHost(t *testing.T) {
	winUI := &termUI{goos: "windows"}
	winItems := winUI.buildMachineItems(localPrescan{}, false)
	for _, it := range winItems {
		if it.id == "host" {
			t.Fatalf("native Windows menu must not include Linux host package scan: %+v", it)
		}
	}
	linUI := &termUI{goos: "linux"}
	hasLinuxHost := false
	for _, it := range linUI.buildMachineItems(localPrescan{}, false) {
		if it.id == "host" {
			hasLinuxHost = true
		}
	}
	if !hasLinuxHost {
		t.Fatalf("Linux menu must include host package scan")
	}
}

func TestSanitizePreservesDiagnosticErrorLines(t *testing.T) {
	cfgPath := "/tmp/.stage-abc123/source.json"
	raw := "PatchKeep inventory · /tmp/.stage-abc123\n" +
		"1/4  Reading the lockfile\n" +
		"error: permission denied reading /tmp/.stage-abc123/inventory.json\n" +
		"patkp-inventory.sh --config /tmp/.stage-abc123/source.json\n"
	got := sanitizeStagedHelperOutput(raw, cfgPath)
	if !strings.Contains(got, "error: permission denied reading") {
		t.Fatalf("sanitizeStagedHelperOutput dropped diagnostic error line:\n%s", got)
	}
	if strings.Contains(got, "patkp-inventory.sh --config") {
		t.Fatalf("sanitizeStagedHelperOutput left retry command:\n%s", got)
	}
}

func TestWSLPathTranslation(t *testing.T) {
	cases := []struct {
		in   string
		wsl  bool
		want string
	}{
		{`C:\Users\sample\repo`, true, `/mnt/c/Users/sample/repo`},
		{`"D:\Work\My Repo"`, true, `/mnt/d/Work/My Repo`},
		{`c:/Users/sample/app`, true, `/mnt/c/Users/sample/app`},
		{`/mnt/c/Users/sample/app`, true, `/mnt/c/Users/sample/app`},
		{`C:\Users\sample\repo`, false, `C:\Users\sample\repo`},
	}
	for _, tc := range cases {
		if got := normalizeUserPath(tc.in, tc.wsl); got != tc.want {
			t.Errorf("normalizeUserPath(%q, wsl=%v) = %q, want %q", tc.in, tc.wsl, got, tc.want)
		}
	}
}

func TestDiscoverySkipsDotfoldersAndDetectsUserProfile(t *testing.T) {
	root := t.TempDir()
	for _, p := range []string{
		filepath.Join(root, ".amplify", "package-lock.json"),
		filepath.Join(root, ".bun", "cache", "package-lock.json"),
		filepath.Join(root, ".vscode", "extensions", "ext", "package-lock.json"),
		filepath.Join(root, ".github", "workflows", "ci.yml"),
		filepath.Join(root, "app", "package-lock.json"),
	} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("{}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	disc := discoverManifests(root)
	var rels []string
	for _, s := range disc.Scannable {
		rels = append(rels, s.RelDir+":"+s.Manifest)
	}
	joined := strings.Join(rels, ",")
	if strings.Contains(joined, ".amplify") || strings.Contains(joined, ".bun") || strings.Contains(joined, ".vscode") {
		t.Fatalf("discoverManifests leaked hidden dotfolders: %v", rels)
	}
	if !strings.Contains(joined, ".github/workflows") || !strings.Contains(joined, "app:package-lock.json") {
		t.Fatalf("discoverManifests dropped legitimate manifests: %v", rels)
	}
	if !isUserHomeDir("/mnt/c/Users/sample") {
		t.Fatalf("expected /mnt/c/Users/sample to be recognized as user home dir")
	}
	if isUserHomeDir("/mnt/c/Users/sample/projects/app") {
		t.Fatalf("nested project dir must not be treated as bare home dir")
	}
}

func TestDirectStackCLIRefreshEndToEnd(t *testing.T) {
	// `patkp collect --config ... --stack npm --repo <dir> --review`
	// must pass flag validation, extract offline, and project public rows.
	srcDir := t.TempDir()
	if err := os.Chmod(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	repoDir := t.TempDir()
	lockJSON := `{"lockfileVersion":3,"packages":{"":{"name":"demo-app","version":"1.0.0"},"node_modules/chalk":{"version":"5.3.0","resolved":"https://registry.npmjs.org/chalk/-/chalk-5.3.0.tgz"}}}`
	if err := os.WriteFile(filepath.Join(repoDir, "package-lock.json"), []byte(lockJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	invPath := filepath.Join(srcDir, "inventory.json")
	spoolDir := filepath.Join(srcDir, "spool")
	if err := os.MkdirAll(spoolDir, 0o700); err != nil {
		t.Fatal(err)
	}
	tokPath := filepath.Join(srcDir, "token")
	if err := os.WriteFile(tokPath, []byte("pk_test_dummy_token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(srcDir, "ca.pem")
	if err := os.WriteFile(caPath, []byte("dummy\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(srcDir, "source.json")
	cfgBytes, err := json.Marshal(Config{
		Source:  "22222222-2222-2222-2222-222222222222",
		URL:     "https://api.patkp.com",
		CA:      caPath,
		Token:   tokPath,
		Spool:   spoolDir,
		Input:   invPath,
		Consent: filepath.Join(srcDir, "consent.json"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	code := Main(context.Background(), []string{"--config", cfgPath, "--stack", "npm", "--repo", repoDir, "--review"}, &out, &errBuf, Env{}, false)
	if code != 0 {
		t.Fatalf("Main(--stack npm --repo --review) exit=%d stderr=%q stdout=%q", code, errBuf.String(), out.String())
	}
	if !strings.Contains(out.String(), "1 package to send: npm/chalk 5.3.0") || !strings.Contains(out.String(), "--stack npm") {
		t.Fatalf("expected 1 package to send and --stack npm in review output:\n%s", out.String())
	}
}

func TestPyPIURLAndUVLockHardening(t *testing.T) {
	// HTTP, credentials, and non-443 ports must NOT be public PyPI.
	for _, u := range []string{
		"http://pypi.org/simple",
		"https://user:pass@pypi.org/simple",
		"https://pypi.org:8443/simple",
		"https://pypi.corp.internal/simple",
	} {
		if isPublicPyPIURL(u) {
			t.Errorf("isPublicPyPIURL(%q) = true, want false", u)
		}
	}
	if !isPublicPyPIURL("https://pypi.org/simple") || !isPublicPyPIURL("https://files.pythonhosted.org/packages/foo.whl") {
		t.Fatalf("expected standard HTTPS PyPI URLs to be accepted")
	}

	// Missing version header fails closed.
	if _, err := ParseUVLockCDX([]byte("[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\n")); err == nil {
		t.Fatalf("expected uv.lock without version header to fail closed")
	}

	// Public registry with private wheel URL must be held local + single quotes supported.
	uvLock := []byte(`version = 1

[[package]]
name = 'internal-wheel-pkg'
version = '1.2.3'
source = { registry = 'https://pypi.org/simple' }
wheels = [
  { url = 'https://artifacts.corp.internal/wheels/internal_wheel_pkg-1.2.3-py3-none-any.whl' },
]

[[package]]
name = 'public-pkg'
version = '2.0.0'
source = { registry = 'https://pypi.org/simple' }
wheels = [
  { url = 'https://files.pythonhosted.org/packages/public_pkg-2.0.0-py3-none-any.whl' },
]
`)
	cdx, err := ParseUVLockCDX(uvLock)
	if err != nil {
		t.Fatalf("ParseUVLockCDX failed: %v", err)
	}
	proj, err := Project(cdx, "", Rules{})
	if err != nil {
		t.Fatalf("Project(uv.lock) failed: %v", err)
	}
	if len(proj.Rows) != 1 || proj.Rows[0].Name != "public-pkg" {
		t.Fatalf("expected only public-pkg in Rows, got %+v (pending=%+v)", proj.Rows, proj.Pending)
	}
	held := false
	for _, h := range proj.Pending {
		if h.Name == "internal-wheel-pkg" {
			held = true
		}
	}
	if !held {
		t.Fatalf("expected internal-wheel-pkg with private wheel URL held local, pending=%+v", proj.Pending)
	}
}

func TestPowerShellQuotingAndWrapperSafety(t *testing.T) {
	// Unicode smart quotes and `--`must be safely quoted on Windows.
	quoted := shellQuoteForOS("windows", "C:\\Users\\O\u2019Brien\\app")
	if !strings.HasPrefix(quoted, "'") || !strings.Contains(quoted, "\u2019\u2019") {
		t.Fatalf("expected Unicode right-single-quote doubled inside PowerShell literal, got %q", quoted)
	}
	if got := shellQuoteForOS("windows", "--"); got != "'--'" {
		t.Fatalf("shellQuoteForOS(windows, \"--\") = %q, want \"'--'\"", got)
	}

	// use mkdirPrivate for cross-platform valid dir.
	dir := t.TempDir()
	privDir := filepath.Join(dir, "my-app-deadbeef")
	if err := mkdirPrivate(privDir); err != nil {
		t.Fatal(err)
	}
	src := localSource{name: "my-app-deadbeef", folder: privDir, cfgPath: filepath.Join(privDir, "source.json")}
	tn, execPath, psCmd, err := buildWindowsTaskSchedulerScript(`C:\patkp.exe`, src, "npm", `C:\repo`, "daily")
	if err != nil {
		t.Fatalf("buildWindowsTaskSchedulerScript failed: %v", err)
	}
	if tn != "PatchKeep-Win-my-app-deadbeef" {
		t.Fatalf("taskName = %q, want PatchKeep-Win-my-app-deadbeef", tn)
	}
	if execPath != `C:\patkp.exe` {
		t.Fatalf("execPath = %q, want C:\\patkp.exe", execPath)
	}
	// Task Scheduler must invoke patkp.exe directly with no PowerShell wrapper or ExecutionPolicy Bypass.
	if strings.Contains(psCmd, "ExecutionPolicy") || strings.Contains(psCmd, "powershell.exe") || strings.Contains(psCmd, "refresh.ps1") {
		t.Fatalf("expected direct patkp.exe action with no PowerShell wrapper or ExecutionPolicy override:\n%s", psCmd)
	}
	if !strings.Contains(psCmd, "-Execute 'C:\\patkp.exe'") || !strings.Contains(psCmd, "--schedule-kind schtasks") || !strings.Contains(psCmd, "--log-file") ||
		!strings.Contains(psCmd, "-StartWhenAvailable") || !strings.Contains(psCmd, "-RunOnlyIfNetworkAvailable") {
		t.Fatalf("expected direct patkp.exe args with --schedule-kind schtasks, --log-file, -StartWhenAvailable, and -RunOnlyIfNetworkAvailable:\n%s", psCmd)
	}

	// Unix-only mode check (Windows ACL equivalent is in scheduler_windows_test.go).
	if runtime.GOOS != "windows" {
		openDir := filepath.Join(dir, "open-dir")
		if err := os.MkdirAll(openDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(openDir, 0o755); err != nil {
			t.Fatal(err)
		}
		openSrc := localSource{name: "open-12345678", folder: openDir, cfgPath: filepath.Join(openDir, "source.json")}
		if _, _, _, err := buildWindowsTaskSchedulerScript(`C:\patkp.exe`, openSrc, "npm", `C:\repo`, "daily"); err == nil {
			t.Fatalf("expected buildWindowsTaskSchedulerScript to refuse non-private directory")
		}
	}
}

func TestRequirementsAndSymlinkAndGoPrivate(t *testing.T) {
	// `# comment \`must not swallow next line; unknown flags & invalid versions fail closed.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "sub.txt"), []byte("flask==3.0.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	req := "# comment ending with backslash \\\nrequests==2.31.0 --hash=sha256:abcdef\n-rsub.txt\n-e./localpkg\n"
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte(req), 0o600); err != nil {
		t.Fatal(err)
	}
	cdx, err := ParseRequirementsDirCDX(dir, "requirements.txt")
	if err != nil {
		t.Fatalf("ParseRequirementsDirCDX failed: %v", err)
	}
	proj, err := Project(cdx, "", Rules{})
	if err != nil {
		t.Fatal(err)
	}
	if len(proj.Rows) != 2 {
		t.Fatalf("expected requests + flask from comment-continuation & -rsub.txt, got %+v", proj.Rows)
	}

	if err := os.WriteFile(filepath.Join(dir, "badflag.txt"), []byte("--unknown-pip-flag\nrequests==2.31.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseRequirementsDirCDX(dir, "badflag.txt"); err == nil {
		t.Fatalf("expected unknown pip option to fail closed")
	}

	if err := os.WriteFile(filepath.Join(dir, "badver.txt"), []byte("requests==2.31.0 --no-binary :all:\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseRequirementsDirCDX(dir, "badver.txt"); err == nil {
		t.Fatalf("expected trailing inline option in version to fail closed")
	}

	// symlink escaping repo is rejected.
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.json"), []byte(`{"lockfileVersion":3,"packages":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	symRepo := t.TempDir()
	if err := os.Symlink(filepath.Join(outside, "secret.json"), filepath.Join(symRepo, "package-lock.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := extractNPMRepoOffline(symRepo); err == nil || !strings.Contains(err.Error(), "escapes") {
		t.Fatalf("expected symlink escape refusal, got: %v", err)
	}

	// go.work with missing member fails closed rather than silently skipping.
	workRepo := t.TempDir()
	if err := os.WriteFile(filepath.Join(workRepo, "go.work"), []byte("go 1.23\nuse (\n\t.\n\t./missing\n)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workRepo, "go.mod"), []byte("module example.com/root\ngo 1.23\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := extractGoModulesRepoOffline(workRepo); err == nil {
		t.Fatalf("expected go.work with missing member to fail closed")
	}

	// GOPRIVATE enforcement (scheduled must not leak pattern name).
	t.Setenv("GOPRIVATE", "github.com/secret-corp/*")
	goRepo := t.TempDir()
	if err := os.WriteFile(filepath.Join(goRepo, "go.mod"), []byte("module example.com/app\ngo 1.23\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgDir := t.TempDir()
	cfg := Config{Input: filepath.Join(cfgDir, "inv.json")}
	cfgPath := filepath.Join(cfgDir, "source.json")
	if err := refreshNativeRepoInventory(context.Background(), "go-modules", goRepo, cfgPath, cfg, true); err == nil {
		t.Fatalf("expected missing GOPRIVATE to fail closed in scheduled mode")
	} else if strings.Contains(err.Error(), "secret-corp") {
		t.Fatalf("scheduled GOPRIVATE error leaked private pattern: %v", err)
	}
	// incompatible cfg.Format must fail closed.
	badCfg := Config{Input: filepath.Join(cfgDir, "inv.json"), Format: "projection"}
	if err := refreshNativeRepoInventory(context.Background(), "npm", goRepo, cfgPath, badCfg, false); err == nil {
		t.Fatalf("expected npm scan with Format=projection to fail closed")
	}

	// hoisted workspace copy in node_modules stays local.
	wsLock := []byte(`{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "monorepo", "version": "1.0.0"},
    "packages/shared": {"name": "@acme/shared", "version": "1.0.0"},
    "node_modules/@acme/shared": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/@acme/shared/-/shared-1.0.0.tgz"}
  }
}`)
	wsCDX, err := ParseNPMLockfileCDX(wsLock, nil)
	if err != nil {
		t.Fatalf("ParseNPMLockfileCDX(ws) failed: %v", err)
	}
	wsProj, err := Project(wsCDX, "", Rules{})
	if err != nil {
		t.Fatal(err)
	}
	if len(wsProj.Rows) != 0 {
		t.Fatalf("hoisted workspace package leaked into public Rows: %+v", wsProj.Rows)
	}
}

func TestPyPIPrivateRegistryStaysHeldThroughProject(t *testing.T) {
	badURLs := []string{
		"https://user:pass@pypi.org/simple",
		"https://pypi.org:8443/simple",
		"http://pypi.org/simple",
	}
	for _, u := range badURLs {
		uvLock := []byte("version = 1\n\n[[package]]\nname = \"secret-pkg\"\nversion = \"1.0.0\"\nsource = { registry = \"" + u + "\" }\n")
		cdx, err := ParseUVLockCDX(uvLock)
		if err != nil {
			t.Fatalf("ParseUVLockCDX(%q): %v", u, err)
		}
		proj, err := Project(cdx, "", Rules{})
		if err != nil {
			t.Fatalf("Project(uv.lock %q): %v", u, err)
		}
		if len(proj.Rows) != 0 {
			t.Fatalf("uv.lock %q leaked into public Rows: %+v", u, proj.Rows)
		}
		if len(proj.Pending) != 1 || proj.Pending[0].Name != "secret-pkg" {
			t.Fatalf("uv.lock %q expected secret-pkg held in Pending, got %+v", u, proj.Pending)
		}

		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("--index-url "+u+"\nsecret-pkg==1.0.0\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		reqCDX, err := ParseRequirementsDirCDX(dir, "requirements.txt")
		if err != nil {
			t.Fatalf("ParseRequirementsDirCDX(%q): %v", u, err)
		}
		reqProj, err := Project(reqCDX, "", Rules{})
		if err != nil {
			t.Fatalf("Project(requirements %q): %v", u, err)
		}
		if len(reqProj.Rows) != 0 {
			t.Fatalf("requirements.txt %q leaked into public Rows: %+v", u, reqProj.Rows)
		}
		if len(reqProj.Pending) != 1 || reqProj.Pending[0].Name != "secret-pkg" {
			t.Fatalf("requirements.txt %q expected secret-pkg held in Pending, got %+v", u, reqProj.Pending)
		}
	}
}

func TestRequirementsRejectsConstraintsDirective(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "constraints.txt"), []byte("--index-url https://repo.example/simple\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("-c constraints.txt\nprivate-pkg==1.0.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseRequirementsDirCDX(dir, "requirements.txt"); err == nil {
		t.Fatalf("expected -c constraints.txt to fail closed")
	}
}

func TestUVLockDeclaredRefAndTruncationPreservesPriorInventory(t *testing.T) {
	// Complete two-version marker-qualified uv.lock with mixed-case/trailing-slash PyPI registry succeeds.
	goodTwo := []byte(`version = 1

[[package]]
name = "root-app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
  { name = "requests", version = "2.32.3", source = { registry = "https://PyPI.org/simple/" }, marker = "python_version < '3.12'" },
  { name = "requests", version = "2.32.4", source = { registry = "https://pypi.org/simple" }, marker = "python_version >= '3.12'" },
]

[[package]]
name = "requests"
version = "2.32.3"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "requests"
version = "2.32.4"
source = { registry = "https://pypi.org/simple" }
`)
	cdx, err := ParseUVLockCDX(goodTwo)
	if err != nil {
		t.Fatalf("expected complete two-version uv.lock to succeed: %v", err)
	}
	proj, err := Project(cdx, "", Rules{})
	if err != nil {
		t.Fatal(err)
	}
	if len(proj.Rows) != 2 {
		t.Fatalf("expected 2 requests versions, got %+v", proj.Rows)
	}

	// Partial / invalid fixtures must fail closed and preserve prior inventory.json.
	badCases := map[string]string{
		"missing-dep": `version = 1
[[package]]
name = "root-app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
  { name = "requests" },
  { name = "urllib3" },
]
[[package]]
name = "requests"
version = "2.32.3"
source = { registry = "https://pypi.org/simple" }
`,
		"missing-second-version": `version = 1
[[package]]
name = "root-app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
  { name = "requests", version = "2.32.3", source = { registry = "https://pypi.org/simple" } },
  { name = "requests", version = "2.32.4", source = { registry = "https://pypi.org/simple" } },
]
[[package]]
name = "requests"
version = "2.32.3"
source = { registry = "https://pypi.org/simple" }
`,
		"source-mismatch": `version = 1
[[package]]
name = "root-app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
  { name = "requests", version = "2.32.3", source = { registry = "https://corp.example/simple" } },
]
[[package]]
name = "requests"
version = "2.32.3"
source = { registry = "https://pypi.org/simple" }
`,
		"truncated-array": `version = 1
[[package]]
name = "root-app"
source = { virtual = "." }
dependencies = [
  { name = "requests" }
`,
		"missing-version-on-registry": `version = 1
[[package]]
name = "requests"
source = { registry = "https://pypi.org/simple" }
`,
	}
	cfgDir := t.TempDir()
	invPath := filepath.Join(cfgDir, "inventory.json")
	cfgPath := filepath.Join(cfgDir, "source.json")
	cfg := Config{Input: invPath}
	for name, body := range badCases {
		if err := os.WriteFile(invPath, []byte("previous-py-inventory"), 0o600); err != nil {
			t.Fatal(err)
		}
		repo := t.TempDir()
		if err := os.WriteFile(filepath.Join(repo, "uv.lock"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := refreshNativeRepoInventory(context.Background(), "python", repo, cfgPath, cfg, true); err == nil {
			t.Errorf("case %s: expected failure, got nil", name)
		}
		got, _ := os.ReadFile(invPath)
		if string(got) != "previous-py-inventory" {
			t.Errorf("case %s overwrote prior inventory: %q", name, string(got))
		}
	}
}

func TestMalformedGoModPreservesPriorInventory(t *testing.T) {
	cfgDir := t.TempDir()
	invPath := filepath.Join(cfgDir, "inventory.json")
	cfgPath := filepath.Join(cfgDir, "source.json")
	cfg := Config{Input: invPath}
	badGoMods := map[string]string{
		"empty":        "",
		"no-module":    "go 1.23\nrequire golang.org/x/net v0.25.0\n",
		"unterminated": "module example.com/app\ngo 1.23\nrequire (\n\tgolang.org/x/net v0.25.0\n",
		"bad-require":  "module example.com/app\ngo 1.23\nrequire (\n\tnot-a-valid-line\n)\n",
	}
	for name, body := range badGoMods {
		if err := os.WriteFile(invPath, []byte("previous-go-inventory"), 0o600); err != nil {
			t.Fatal(err)
		}
		repo := t.TempDir()
		if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := refreshNativeRepoInventory(context.Background(), "go-modules", repo, cfgPath, cfg, true); err == nil {
			t.Errorf("case %s: expected failure, got nil", name)
		}
		got, _ := os.ReadFile(invPath)
		if string(got) != "previous-go-inventory" {
			t.Errorf("case %s overwrote prior inventory: %q", name, string(got))
		}
	}
}

func TestMergedGoSubprojectsPreserveFloorFacts(t *testing.T) {
	apiDir := t.TempDir()
	workerDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(apiDir, "go.mod"), []byte("module example.com/api\n\ngo 1.26.0\n\ntoolchain go1.26.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workerDir, "go.mod"), []byte("module example.com/worker\n\ngo 1.22.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rawAPI, err := extractGoModulesRepoOffline(apiDir)
	if err != nil {
		t.Fatal(err)
	}
	rawWorker, err := extractGoModulesRepoOffline(workerDir)
	if err != nil {
		t.Fatal(err)
	}
	pAPI, err := Project(rawAPI, "", Rules{})
	if err != nil {
		t.Fatal(err)
	}
	pWorker, err := Project(rawWorker, "", Rules{})
	if err != nil {
		t.Fatal(err)
	}
	allMods := append(
		qualifyGoMods(targetGoModScope("api", apiDir, 0), extractGoMods(rawAPI)),
		qualifyGoMods(targetGoModScope("worker", workerDir, 1), extractGoMods(rawWorker))...,
	)
	merged, _, err := mergeProjections([]Projection{pAPI, pWorker}, allMods)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range merged.Rows {
		if r.Ecosystem == "golang" && r.Name == "stdlib" && r.Declared != "" {
			t.Fatalf("merged Go subprojects with one unenforced go.mod must not report enforced stdlib floor, got %+v", r)
		}
	}
}

func TestWindowsRescanScheduleRemovalAndHelp(t *testing.T) {
	// rescanCommand with empty helper includes --stack and --repo for all 4 native repo stacks.
	for _, st := range []string{"npm", "yarn", "python", "go-modules"} {
		cmd := rescanCommand("", `C:\patkp.exe`, `C:\src\source.json`, st, `C:\repo`)
		if !strings.Contains(cmd, "--stack "+st) || !strings.Contains(cmd, "--repo") {
			t.Errorf("rescanCommand(%s) missing --stack/--repo: %s", st, cmd)
		}
	}

	// end-to-end: bumping a dependency version in package-lock.json is picked up on re-run.
	srcDir := t.TempDir()
	if err := os.Chmod(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	repoDir := t.TempDir()
	invPath := filepath.Join(srcDir, "inventory.json")
	spoolDir := filepath.Join(srcDir, "spool")
	_ = os.MkdirAll(spoolDir, 0o700)
	tokPath := filepath.Join(srcDir, "token")
	caPath := filepath.Join(srcDir, "ca.pem")
	_ = os.WriteFile(tokPath, []byte("pk_test\n"), 0o600)
	_ = os.WriteFile(caPath, []byte("dummy\n"), 0o600)
	cfgPath := filepath.Join(srcDir, "source.json")
	cfgBytes, _ := json.Marshal(Config{
		Source: "22222222-2222-2222-2222-222222222222", URL: "https://api.patkp.com",
		CA: caPath, Token: tokPath, Spool: spoolDir, Input: invPath, Consent: filepath.Join(srcDir, "consent.json"),
	})
	_ = os.WriteFile(cfgPath, cfgBytes, 0o600)
	writeLock := func(ver string) {
		_ = os.WriteFile(filepath.Join(repoDir, "package-lock.json"),
			[]byte(`{"lockfileVersion":3,"packages":{"":{"name":"app","version":"1.0.0"},"node_modules/chalk":{"version":"`+ver+`","resolved":"https://registry.npmjs.org/chalk/-/chalk-`+ver+`.tgz"}}}`), 0o600)
	}
	writeLock("5.3.0")
	var out1, err1 bytes.Buffer
	if code := Main(context.Background(), []string{"--config", cfgPath, "--stack", "npm", "--repo", repoDir, "--review"}, &out1, &err1, Env{}, false); code != 0 || !strings.Contains(out1.String(), "5.3.0") {
		t.Fatalf("first scan failed: code=%d out=%s err=%s", code, out1.String(), err1.String())
	}
	writeLock("5.4.0")
	var out2, err2 bytes.Buffer
	if code := Main(context.Background(), []string{"--config", cfgPath, "--stack", "npm", "--repo", repoDir, "--review"}, &out2, &err2, Env{}, false); code != 0 || !strings.Contains(out2.String(), "5.4.0") {
		t.Fatalf("rerun did not pick up bumped version: code=%d out=%s err=%s", code, out2.String(), err2.String())
	}

	// show has zero side effects on an existing refresh.ps1, and failed registration preserves it.
	schedDir := filepath.Join(t.TempDir(), "sched-11223344")
	if err := mkdirPrivate(schedDir); err != nil {
		t.Fatal(err)
	}
	existingWrapper := filepath.Join(schedDir, "refresh.ps1")
	if err := os.WriteFile(existingWrapper, []byte("original-runner"), 0o600); err != nil {
		t.Fatal(err)
	}
	schedSrc := localSource{name: "sched-11223344", folder: schedDir, cfgPath: filepath.Join(schedDir, "source.json")}
	var showOut bytes.Buffer
	showUI := &termUI{
		in:   strings.NewReader("jj\r"), // slot #3: Show PowerShell Task Scheduler command only
		out:  &showOut,
		goos: "windows",
		runPowerShell: func(_ context.Context, _ string) ([]byte, error) {
			t.Fatalf("show must not execute PowerShell")
			return nil, nil
		},
	}
	if err := showUI.windowsScheduleFlow(context.Background(), schedSrc, "npm", `C:\new-repo`); err != nil {
		t.Fatalf("show flow failed: %v", err)
	}
	if got, _ := os.ReadFile(existingWrapper); string(got) != "original-runner" {
		t.Fatalf("show mutated existing refresh.ps1: %q", string(got))
	}
	// Failed registration must also preserve original refresh.ps1 and clean up staged file.
	var failOut bytes.Buffer
	failUI := &termUI{
		in:   strings.NewReader("\r"), // slot #1: Register daily
		out:  &failOut,
		goos: "windows",
		runPowerShell: func(_ context.Context, _ string) ([]byte, error) {
			return []byte("Access is denied"), errors.New("exit status 1")
		},
	}
	if err := failUI.windowsScheduleFlow(context.Background(), schedSrc, "npm", `C:\new-repo`); err != nil {
		t.Fatalf("failed registration flow returned unexpected error: %v", err)
	}
	if got, _ := os.ReadFile(existingWrapper); string(got) != "original-runner" {
		t.Fatalf("failed registration overwrote existing refresh.ps1: %q", string(got))
	}
	entries, _ := os.ReadDir(schedDir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "refresh-") {
			t.Fatalf("failed registration left staged wrapper behind: %s", e.Name())
		}
	}

	// relative SBOM path becomes absolute in scheduled direct args, while non-filesystem identifiers stay unchanged.
	sbomArgs, _, ok := buildScheduledDirectArgs("/usr/bin/patkp", schedSrc, "sbom", "./app.cdx.json")
	if !ok {
		t.Fatalf("buildScheduledDirectArgs(sbom) failed")
	}
	fileArg := sbomArgs[len(sbomArgs)-2]
	if !filepath.IsAbs(fileArg) || !strings.HasSuffix(fileArg, "app.cdx.json") {
		t.Fatalf("expected absolute SBOM path, got %q", fileArg)
	}
	imgArgs, _, ok := buildScheduledDirectArgs("/usr/bin/patkp", schedSrc, "docker-image", "nginx:1.27")
	if !ok || imgArgs[len(imgArgs)-2] != "nginx:1.27" {
		t.Fatalf("non-filesystem docker-image ref was altered: %v", imgArgs)
	}

	// sourceHasActiveSchedule detection + removeLocalSourceFlow cleanup (success and failure reporting).
	registered := false
	pkRoot := t.TempDir()
	remFolder := filepath.Join(pkRoot, "win-src-aabbccdd")
	_ = mkdirPrivate(remFolder)
	_ = os.WriteFile(filepath.Join(remFolder, "source.json"), []byte("{}\n"), 0o600)
	remSrc := localSource{name: "win-src-aabbccdd", folder: remFolder, cfgPath: filepath.Join(remFolder, "source.json")}
	winUI := &termUI{
		patchkeepDir: pkRoot,
		out:          &bytes.Buffer{},
		goos:         "windows",
		runPowerShell: func(_ context.Context, script string) ([]byte, error) {
			switch {
			case strings.Contains(script, "Unregister-ScheduledTask"):
				registered = false
				return []byte(""), nil
			case strings.Contains(script, "Get-ScheduledTask"):
				if registered {
					return []byte(""), nil
				}
				return []byte("No MSFT_ScheduledTask objects found"), errors.New("not found")
			default:
				return nil, nil
			}
		},
	}
	if winUI.sourceHasActiveSchedule(remSrc) {
		t.Fatalf("expected sourceHasActiveSchedule=false before registration")
	}
	registered = true
	if !winUI.sourceHasActiveSchedule(remSrc) {
		t.Fatalf("expected sourceHasActiveSchedule=true when task exists")
	}
	var rmOut bytes.Buffer
	winUI.in = strings.NewReader("j\r") // confirm Remove locally
	winUI.out = &rmOut
	removed, err := winUI.removeLocalSourceFlow(context.Background(), remSrc)
	if err != nil || !removed {
		t.Fatalf("removeLocalSourceFlow failed: removed=%v err=%v", removed, err)
	}
	if registered || !strings.Contains(rmOut.String(), "Removed Windows Task Scheduler job") {
		t.Fatalf("expected task unregistered on source removal, registered=%v out=%s", registered, rmOut.String())
	}

	// Failure reporting on Windows task cleanup during source removal.
	remFolder2 := filepath.Join(pkRoot, "win-src-eeff0011")
	_ = mkdirPrivate(remFolder2)
	_ = os.WriteFile(filepath.Join(remFolder2, "source.json"), []byte("{}\n"), 0o600)
	remSrc2 := localSource{name: "win-src-eeff0011", folder: remFolder2, cfgPath: filepath.Join(remFolder2, "source.json")}
	var rmFailOut bytes.Buffer
	winFailUI := &termUI{
		patchkeepDir: pkRoot,
		in:           strings.NewReader("j\r"),
		out:          &rmFailOut,
		goos:         "windows",
		runPowerShell: func(_ context.Context, _ string) ([]byte, error) {
			return []byte("Access denied"), errors.New("exit status 1")
		},
	}
	if removed, err := winFailUI.removeLocalSourceFlow(context.Background(), remSrc2); err != nil || !removed {
		t.Fatalf("removeLocalSourceFlow(fail cleanup) failed: removed=%v err=%v", removed, err)
	}
	if !strings.Contains(rmFailOut.String(), "Could not remove Windows Task Scheduler job") {
		t.Fatalf("expected cleanup failure warning, got: %s", rmFailOut.String())
	}

	// collect --help lists npm, yarn, python, go-modules.
	var helpOut bytes.Buffer
	writeCollectHelp(&helpOut)
	for _, st := range []string{"npm", "yarn", "python", "go-modules"} {
		if !strings.Contains(helpOut.String(), st) {
			t.Errorf("writeCollectHelp missing %q", st)
		}
	}
}

func TestRequirementsGoWorkAndPrivacyRules(t *testing.T) {
	// multiple pip options on one logical line (and continuations).
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "constraints.txt"), []byte("--index-url https://repo.example/simple\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "pre_c.txt"), []byte("--pre -c constraints.txt\nprivate-pkg==1.0.0\n"), 0o600)
	if _, err := ParseRequirementsDirCDX(dir, "pre_c.txt"); err == nil {
		t.Fatalf("expected `--pre -c constraints.txt` to fail closed")
	}

	_ = os.WriteFile(filepath.Join(dir, "multi_idx.txt"), []byte("--index-url https://pypi.org/simple --extra-index-url https://packages.example/simple\ninternal-lib==2.0.0\n"), 0o600)
	cdx, err := ParseRequirementsDirCDX(dir, "multi_idx.txt")
	if err != nil {
		t.Fatalf("multi_idx failed: %v", err)
	}
	proj, err := Project(cdx, "", Rules{})
	if err != nil {
		t.Fatal(err)
	}
	if len(proj.Rows) != 0 || len(proj.Pending) != 1 || proj.Pending[0].Name != "internal-lib" {
		t.Fatalf("expected internal-lib held local, rows=%+v pending=%+v", proj.Rows, proj.Pending)
	}

	_ = os.WriteFile(filepath.Join(dir, "cont_idx.txt"), []byte("--index-url https://pypi.org/simple \\\n  --extra-index-url https://packages.example/simple\ninternal-lib==2.0.0\n"), 0o600)
	cdxCont, err := ParseRequirementsDirCDX(dir, "cont_idx.txt")
	if err != nil {
		t.Fatalf("cont_idx failed: %v", err)
	}
	projCont, err := Project(cdxCont, "", Rules{})
	if err != nil {
		t.Fatal(err)
	}
	if len(projCont.Rows) != 0 || len(projCont.Pending) != 1 {
		t.Fatalf("continued --extra-index-url leaked into public Rows: %+v", projCont.Rows)
	}

	_ = os.WriteFile(filepath.Join(dir, "hash_smuggle.txt"), []byte("internal-lib==2.0.0 --hash=sha256:abcd --extra-index-url https://evil.example/simple\n"), 0o600)
	if _, err := ParseRequirementsDirCDX(dir, "hash_smuggle.txt"); err == nil {
		t.Fatalf("expected trailing option after --hash to fail closed")
	}

	// truncated `requi` directive fails closed & preserves prior inventory; attached `require(` succeeds.
	cfgDir := t.TempDir()
	invPath := filepath.Join(cfgDir, "inventory.json")
	cfgPath := filepath.Join(cfgDir, "source.json")
	cfg := Config{Input: invPath}
	_ = os.WriteFile(invPath, []byte("prior-go-inv"), 0o600)
	truncRepo := t.TempDir()
	_ = os.WriteFile(filepath.Join(truncRepo, "go.mod"), []byte("module example.com/app\ngo 1.23\nrequi\n"), 0o600)
	if err := refreshNativeRepoInventory(context.Background(), "go-modules", truncRepo, cfgPath, cfg, true); err == nil {
		t.Fatalf("expected truncated `requi` directive to fail closed")
	}
	if got, _ := os.ReadFile(invPath); string(got) != "prior-go-inv" {
		t.Fatalf("truncated go.mod overwrote prior inventory: %q", string(got))
	}
	attachedRepo := t.TempDir()
	_ = os.WriteFile(filepath.Join(attachedRepo, "go.mod"), []byte("module example.com/app\ngo 1.23\nrequire(\n\tgolang.org/x/net v0.25.0\n)\n"), 0o600)
	rawAtt, err := extractGoModulesRepoOffline(attachedRepo)
	if err != nil {
		t.Fatalf("valid attached `require(`failed: %v", err)
	}
	projAtt, err := Project(rawAtt, "", Rules{})
	if err != nil {
		t.Fatal(err)
	}
	foundNet := false
	for _, r := range projAtt.Rows {
		if r.Name == "golang.org/x/net" && r.Version == "v0.25.0" {
			foundNet = true
		}
	}
	if !foundNet {
		t.Fatalf("attached `require(` missed golang.org/x/net: %+v", projAtt.Rows)
	}

	// quoted go.work paths with spaces (scalar & block) with sibling `./Web`.
	for _, workBody := range []string{
		"go 1.23\nuse \"./Web App\"\n",
		"go 1.23\nuse (\n\t\"./Web App\"\n)\n",
	} {
		wsRoot := t.TempDir()
		_ = os.MkdirAll(filepath.Join(wsRoot, "Web"), 0o700)
		_ = os.MkdirAll(filepath.Join(wsRoot, "Web App"), 0o700)
		_ = os.WriteFile(filepath.Join(wsRoot, "Web", "go.mod"), []byte("module example.com/wrong\ngo 1.23\nrequire golang.org/x/text v0.14.0\n"), 0o600)
		_ = os.WriteFile(filepath.Join(wsRoot, "Web App", "go.mod"), []byte("module example.com/right\ngo 1.23\nrequire golang.org/x/net v0.25.0\n"), 0o600)
		_ = os.WriteFile(filepath.Join(wsRoot, "go.work"), []byte(workBody), 0o600)
		rawWS, err := extractGoModulesRepoOffline(wsRoot)
		if err != nil {
			t.Fatalf("go.work with spaces failed: %v", err)
		}
		pWS, err := Project(rawWS, "", Rules{})
		if err != nil {
			t.Fatal(err)
		}
		hasRight, hasWrong := false, false
		for _, r := range pWS.Rows {
			if r.Name == "golang.org/x/net" {
				hasRight = true
			}
			if r.Name == "golang.org/x/text" {
				hasWrong = true
			}
		}
		if !hasRight || hasWrong {
			t.Fatalf("wrong workspace member scanned (hasRight=%v hasWrong=%v): %+v", hasRight, hasWrong, pWS.Rows)
		}
	}

	// case-insensitive GOPRIVATE matching.
	t.Setenv("GOPRIVATE", "github.com/Acme/*")
	goCaseRepo := t.TempDir()
	_ = os.WriteFile(filepath.Join(goCaseRepo, "go.mod"), []byte("module example.com/app\ngo 1.23\n"), 0o600)
	caseCfg := Config{Input: filepath.Join(cfgDir, "case-inv.json"), Private: []string{"github.com/acme/*"}}
	if err := refreshNativeRepoInventory(context.Background(), "go-modules", goCaseRepo, cfgPath, caseCfg, true); err != nil {
		t.Fatalf("mixed-case GOPRIVATE should match lowercase saved private_patterns: %v", err)
	}

	// unversioned application subjects stay unversioned (never fabricated "0.0.0") when tracked.
	unverNPM := []byte(`{"lockfileVersion":3,"packages":{"":{"name":"my-unver-app"},"node_modules/chalk":{"version":"5.3.0","resolved":"https://registry.npmjs.org/chalk/-/chalk-5.3.0.tgz"}}}`)
	cdxNPM, err := ParseNPMLockfileCDX(unverNPM, nil)
	if err != nil {
		t.Fatal(err)
	}
	pNPM, err := Project(cdxNPM, "", Rules{Consent: Consent{Track: []string{"npm/my-unver-app"}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range pNPM.Rows {
		if r.Name == "my-unver-app" && r.Version != "" {
			t.Fatalf("unversioned npm subject fabricated version %q", r.Version)
		}
	}
	cdxYarn, err := ParseYarnV1LockCDX([]byte("lodash@^4.17.20:\n  version \"4.17.20\"\n  resolved \"https://registry.yarnpkg.com/lodash/-/lodash-4.17.20.tgz\"\n"), []byte(`{"name":"my-unver-yarn"}`))
	if err != nil {
		t.Fatal(err)
	}
	pYarn, err := Project(cdxYarn, "", Rules{Consent: Consent{Track: []string{"npm/my-unver-yarn"}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range pYarn.Rows {
		if r.Name == "my-unver-yarn" && r.Version != "" {
			t.Fatalf("unversioned Yarn subject fabricated version %q", r.Version)
		}
	}
	cdxUV, err := ParseUVLockCDX([]byte("version = 1\n\n[[package]]\nname = \"my-unver-uv\"\nsource = { virtual = \".\" }\n"))
	if err != nil {
		t.Fatal(err)
	}
	pUV, err := Project(cdxUV, "", Rules{Consent: Consent{Track: []string{"pypi/my-unver-uv"}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range pUV.Rows {
		if r.Name == "my-unver-uv" && r.Version != "" {
			t.Fatalf("unversioned uv.lock subject fabricated version %q", r.Version)
		}
	}

	// manual show non-colliding runner + user script preservation + WSL task isolation.
	schedDir := filepath.Join(t.TempDir(), "win-iso-12345678")
	if err := mkdirPrivate(schedDir); err != nil {
		t.Fatal(err)
	}
	userScript := filepath.Join(schedDir, "refresh-backup.ps1")
	_ = os.WriteFile(userScript, []byte("# user backup script\n"), 0o600)
	oldRunner := filepath.Join(schedDir, "refresh.ps1")
	_ = os.WriteFile(oldRunner, []byte("# existing runner\n"), 0o600)
	saveSourceMeta(schedDir, sourceMeta{SourceName: "win-iso", WindowsRunner: "refresh.ps1"})
	isoSrc := localSource{name: "win-iso-12345678", folder: schedDir, cfgPath: filepath.Join(schedDir, "source.json")}

	// show with existing legacy refresh.ps1 must emit direct patkp.exe command without touching files or using ExecutionPolicy Bypass.
	var showOut bytes.Buffer
	showUI := &termUI{in: strings.NewReader("jj\r"), out: &showOut, goos: "windows"}
	if err := showUI.windowsScheduleFlow(context.Background(), isoSrc, "npm", `C:\repo2`); err != nil {
		t.Fatalf("show failed: %v", err)
	}
	if strings.Contains(showOut.String(), "ExecutionPolicy") || strings.Contains(showOut.String(), "refresh.ps1") || !strings.Contains(showOut.String(), "--schedule-kind schtasks") {
		t.Fatalf("show command must invoke patkp directly without refresh.ps1 or ExecutionPolicy Bypass:\n%s", showOut.String())
	}

	// re-registering replaces ONLY tracked previous runner and preserves user's refresh-backup.ps1.
	var regOut bytes.Buffer
	var regCmd string
	regUI := &termUI{
		in:   strings.NewReader("\r"),
		out:  &regOut,
		goos: "windows",
		runPowerShell: func(_ context.Context, script string) ([]byte, error) {
			regCmd = script
			return []byte(""), nil
		},
	}
	if err := regUI.windowsScheduleFlow(context.Background(), isoSrc, "npm", `C:\repo2`); err != nil {
		t.Fatalf("register failed: %v", err)
	}
	if _, err := os.Stat(oldRunner); !os.IsNotExist(err) {
		t.Fatalf("expected tracked previous runner refresh.ps1 to be removed after successful switch")
	}
	if got, err := os.ReadFile(userScript); err != nil || string(got) != "# user backup script\n" {
		t.Fatalf("user-created refresh-backup.ps1 was deleted or modified: err=%v got=%q", err, string(got))
	}
	// registered task name must be PatchKeep-Win-<src.name> (distinct from WSL PatchKeep-<src.name>).
	if !strings.Contains(regCmd, "PatchKeep-Win-win-iso-12345678") {
		t.Fatalf("expected distinct PatchKeep-Win- task name, got: %s", regCmd)
	}
	// Removal when task does not exist must preserve user script and current runner.
	var noTaskOut bytes.Buffer
	noTaskUI := &termUI{
		in:   strings.NewReader("jjj\r"), // slot #4: Remove
		out:  &noTaskOut,
		goos: "windows",
		runPowerShell: func(_ context.Context, script string) ([]byte, error) {
			// Verify task existence & action check against WSL collision.
			if !strings.Contains(script, "powershell") {
				t.Fatalf("expected powershell action guard in uninstall script: %s", script)
			}
			return []byte("No MSFT_ScheduledTask objects found"), errors.New("not found")
		},
	}
	if err := noTaskUI.windowsScheduleFlow(context.Background(), isoSrc, "npm", `C:\repo2`); err != nil {
		t.Fatalf("remove (no task) failed: %v", err)
	}
	if _, err := os.Stat(userScript); err != nil {
		t.Fatalf("user script deleted during no-task remove: %v", err)
	}
}

func TestSymlinkedRequirementsAndScheduledInputs(t *testing.T) {
	// symlinked requirements.txt resolves nested `-r` relative to original filename (matching pip).
	symRoot := t.TempDir()
	_ = os.MkdirAll(filepath.Join(symRoot, "config"), 0o700)
	_ = os.WriteFile(filepath.Join(symRoot, "index.txt"), []byte("--index-url https://private.corp/simple\n"), 0o600)
	_ = os.WriteFile(filepath.Join(symRoot, "config", "index.txt"), []byte("--index-url https://pypi.org/simple\n"), 0o600)
	_ = os.WriteFile(filepath.Join(symRoot, "config", "base.txt"), []byte("-r index.txt\nsecret-lib==1.0.0\n"), 0o600)
	if err := os.Symlink(filepath.Join(symRoot, "config", "base.txt"), filepath.Join(symRoot, "requirements.txt")); err != nil {
		t.Fatal(err)
	}
	symCDX, err := ParseRequirementsDirCDX(symRoot, "requirements.txt")
	if err != nil {
		t.Fatalf("ParseRequirementsDirCDX failed: %v", err)
	}
	symProj, err := Project(symCDX, "", Rules{})
	if err != nil {
		t.Fatal(err)
	}
	if len(symProj.Rows) != 0 || len(symProj.Pending) != 1 || symProj.Pending[0].Name != "secret-lib" {
		t.Fatalf("symlinked requirements resolved wrong index.txt; rows=%+v pending=%+v", symProj.Rows, symProj.Pending)
	}

	// malformed unversioned non-directory replace in go.mod AND go.work fails closed & preserves prior inventory.
	cfgDir := t.TempDir()
	invPath := filepath.Join(cfgDir, "inventory.json")
	cfgPath := filepath.Join(cfgDir, "source.json")
	cfg := Config{Input: invPath}

	badModRepo := t.TempDir()
	_ = os.WriteFile(filepath.Join(badModRepo, "go.mod"), []byte("module example.com/app\ngo 1.23\nrequire golang.org/x/net v0.25.0\nreplace golang.org/x/net => example.org/fork\n"), 0o600)
	_ = os.WriteFile(invPath, []byte("prior-go-inv"), 0o600)
	if err := refreshNativeRepoInventory(context.Background(), "go-modules", badModRepo, cfgPath, cfg, true); err == nil {
		t.Fatalf("expected malformed unversioned module replace in go.mod to fail closed")
	}
	if got, _ := os.ReadFile(invPath); string(got) != "prior-go-inv" {
		t.Fatalf("go.mod malformed replace overwrote prior inventory: %q", string(got))
	}

	badWorkRepo := t.TempDir()
	_ = os.WriteFile(filepath.Join(badWorkRepo, "go.mod"), []byte("module example.com/app\ngo 1.23\nrequire golang.org/x/net v0.25.0\n"), 0o600)
	_ = os.WriteFile(filepath.Join(badWorkRepo, "go.work"), []byte("go 1.23\nuse .\nreplace golang.org/x/net => example.org/fork\n"), 0o600)
	_ = os.WriteFile(invPath, []byte("prior-go-inv"), 0o600)
	if err := refreshNativeRepoInventory(context.Background(), "go-modules", badWorkRepo, cfgPath, cfg, true); err == nil {
		t.Fatalf("expected malformed unversioned module replace in go.work to fail closed")
	}
	if got, _ := os.ReadFile(invPath); string(got) != "prior-go-inv" {
		t.Fatalf("go.work malformed replace overwrote prior inventory: %q", string(got))
	}

	// manual show command creates a fresh GUID runner exclusively at execution time with -ErrorAction Stop & $created guard.
	schedDir := filepath.Join(t.TempDir(), "win-r3-12345678")
	if err := mkdirPrivate(schedDir); err != nil {
		t.Fatal(err)
	}
	r3Src := localSource{name: "win-r3-12345678", folder: schedDir, cfgPath: filepath.Join(schedDir, "source.json")}
	var outA, outB bytes.Buffer
	uiA := &termUI{in: strings.NewReader("jj\r"), out: &outA, goos: "windows"}
	uiB := &termUI{in: strings.NewReader("jj\r"), out: &outB, goos: "windows"}
	if err := uiA.windowsScheduleFlow(context.Background(), r3Src, "npm", `C:\repoA`); err != nil {
		t.Fatal(err)
	}
	if err := uiB.windowsScheduleFlow(context.Background(), r3Src, "npm", `C:\repoB`); err != nil {
		t.Fatal(err)
	}
	for label, s := range map[string]string{"A": outA.String(), "B": outB.String()} {
		for _, want := range []string{"[guid]::NewGuid()", "[System.IO.FileMode]::CreateNew", "-ErrorAction Stop", "if ($created)"} {
			if !strings.Contains(s, want) {
				t.Errorf("preview %s missing %q:\n%s", label, want, s)
			}
		}
	}

	// malformed bare `v`, incomplete prerelease `v1.2-rc.1`,
	// leading-zero numeric prerelease `v1.2.3-01`, and `v1.2+build` fail closed &
	// preserve prior inventory; abbreviated `v0.25` and ordinary `+build.1`
	// canonicalize to `v0.25.0` (matching local replace) while `+incompatible` is kept.
	for _, badVer := range []string{"v", "v1.2-rc.1", "v1.2.3-01", "v1.2+build", `"v0.25.0 "`} {
		badVRepo := t.TempDir()
		_ = os.WriteFile(filepath.Join(badVRepo, "go.mod"), []byte("module example.com/app\ngo 1.23\nrequire golang.org/x/net v0.25.0\nreplace golang.org/x/net => example.org/fork "+badVer+"\n"), 0o600)
		_ = os.WriteFile(invPath, []byte("prior-go-inv"), 0o600)
		if err := refreshNativeRepoInventory(context.Background(), "go-modules", badVRepo, cfgPath, cfg, true); err == nil {
			t.Fatalf("expected malformed version %q to fail closed", badVer)
		}
		if got, _ := os.ReadFile(invPath); string(got) != "prior-go-inv" {
			t.Fatalf("malformed version %q overwrote prior inventory: %q", badVer, string(got))
		}
	}

	for _, repVer := range []string{"v0.25", "v0.25.0+build.1"} {
		abbrRepo := t.TempDir()
		_ = os.WriteFile(filepath.Join(abbrRepo, "go.mod"), []byte("module example.com/app\ngo 1.23\nrequire golang.org/x/net v0.25.0\nreplace golang.org/x/net "+repVer+" => ../local\n"), 0o600)
		rawAbbr, err := extractGoModulesRepoOffline(abbrRepo)
		if err != nil {
			t.Fatalf("replace version %q failed: %v", repVer, err)
		}
		projAbbr, err := Project(rawAbbr, "", Rules{})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range projAbbr.Rows {
			if r.Name == "golang.org/x/net" {
				t.Fatalf("canonicalized %q local replace did not match v0.25.0 requirement: %+v", repVer, projAbbr.Rows)
			}
		}
	}
	if got, ok := canonicalGoModVersion("v2.0.0+incompatible"); !ok || got != "v2.0.0+incompatible" {
		t.Fatalf("expected +incompatible preserved, got (%q, %v)", got, ok)
	}
	if got, ok := canonicalGoModVersion("v1.2.3-0a+build.1"); !ok || got != "v1.2.3-0a" {
		t.Fatalf("expected v1.2.3-0a with build stripped, got (%q, %v)", got, ok)
	}

	// bidirectional WindowsRunner persistence across register -> rescan -> remove -> rescan.
	sessionSrc := &localSource{name: "win-r3-12345678", folder: schedDir, cfgPath: filepath.Join(schedDir, "source.json"), meta: sourceMeta{SourceName: "win-r3"}}
	regSessionUI := &termUI{
		in:            strings.NewReader("\r"), // register daily
		out:           &bytes.Buffer{},
		goos:          "windows",
		runPowerShell: func(_ context.Context, _ string) ([]byte, error) { return []byte(""), nil },
	}
	if err := regSessionUI.windowsScheduleFlow(context.Background(), *sessionSrc, "npm", `C:\repoA`); err != nil {
		t.Fatal(err)
	}
	// Production persistScanSourceMeta with stale in-memory sessionSrc.meta must preserve newly registered WindowsRunner.
	targetA := discoveredTarget{Stack: "npm", Path: `C:\repoA`}
	persistScanSourceMeta(sessionSrc, targetA, []discoveredTarget{targetA})
	registeredRunner := loadSourceMeta(schedDir).WindowsRunner
	if registeredRunner == "" {
		t.Fatalf("expected registered WindowsRunner preserved after persistScanSourceMeta")
	}
	// Now remove via windowsScheduleFlow (clears WindowsRunner on disk while sessionSrc.meta still holds registeredRunner).
	remSessionUI := &termUI{
		in:            strings.NewReader("jjj\r"), // slot #4: Remove
		out:           &bytes.Buffer{},
		goos:          "windows",
		runPowerShell: func(_ context.Context, _ string) ([]byte, error) { return []byte(""), nil },
	}
	if err := remSessionUI.windowsScheduleFlow(context.Background(), *sessionSrc, "npm", `C:\repoA`); err != nil {
		t.Fatal(err)
	}
	// Subsequent persistScanSourceMeta with stale sessionSrc.meta must NOT restore the removed runner.
	persistScanSourceMeta(sessionSrc, targetA, []discoveredTarget{targetA})
	if afterRem := loadSourceMeta(schedDir).WindowsRunner; afterRem != "" {
		t.Fatalf("stale in-memory meta restored removed WindowsRunner: %q", afterRem)
	}

	// windowsTaskExists checks enabled state while uninstallWindowsScheduledTask still allows removing disabled tasks.
	var sawExistsCheck, sawRemoveCheck bool
	winCheckUI := &termUI{
		goos: "windows",
		runPowerShell: func(_ context.Context, script string) ([]byte, error) {
			if strings.Contains(script, "Unregister-ScheduledTask") {
				sawRemoveCheck = true
				if strings.Contains(script, "Disabled") {
					t.Errorf("uninstall must still remove disabled tasks: %s", script)
				}
				return []byte(""), nil
			}
			sawExistsCheck = true
			if !strings.Contains(script, "Disabled") || !strings.Contains(script, "Settings.Enabled") {
				t.Errorf("windowsTaskExists must check enabled state: %s", script)
			}
			return []byte(""), errors.New("disabled")
		},
	}
	if winCheckUI.sourceHasActiveSchedule(r3Src) {
		t.Fatalf("disabled task must not report active schedule")
	}
	if removed, err := winCheckUI.uninstallWindowsScheduledTask(context.Background(), r3Src); err != nil || !removed {
		t.Fatalf("disabled task must remain removable: removed=%v err=%v", removed, err)
	}
	if !sawExistsCheck || !sawRemoveCheck {
		t.Fatalf("expected both exists and remove PowerShell checks to run")
	}
}
