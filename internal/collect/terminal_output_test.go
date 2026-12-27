package collect

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestBreakCommandForOSWindowsPowerShell(t *testing.T) {
	words := []string{
		`C:\Users\alice\AppData\Local\Temp\example\patchkeep.exe`,
		"collect",
		"--config",
		`C:\Users\alice\O'Brien\.patchkeep\manual-fixture-abcdef01\source.json`,
		"--review",
	}
	lines := breakCommandForOS("windows", words, 60)
	if len(lines) != 1 {
		t.Fatalf("expected single-line PowerShell command, got %d lines: %q", len(lines), lines)
	}
	got := lines[0]
	if !strings.HasPrefix(got, `& 'C:\Users\alice\AppData\Local\Temp\example\patchkeep.exe' collect `) {
		t.Fatalf("expected PowerShell call operator '&', got: %s", got)
	}
	if !strings.Contains(got, `'C:\Users\alice\O''Brien\.patchkeep\manual-fixture-abcdef01\source.json'`) {
		t.Fatalf("expected PowerShell doubled single-quote escaping, got: %s", got)
	}
	if strings.Contains(got, " \\") || strings.Contains(got, `'\''`) {
		t.Fatalf("unexpected POSIX continuation or quote escape in PowerShell command: %s", got)
	}
	// PowerShell treats '@', ',' and '%' as operators and must single-quote them.
	for _, special := range []string{"@scope/pkg", "a,b", "%USERPROFILE%"} {
		q := shellQuoteForOS("windows", special)
		if q != "'"+special+"'" {
			t.Fatalf("shellQuoteForOS(windows, %q) = %q, want single-quoted", special, q)
		}
	}
}

func TestDecorateWindowsVTWithoutTERM(t *testing.T) {
	lookup := func(vars map[string]string) func(string) (string, bool) {
		return func(k string) (string, bool) { v, ok := vars[k]; return v, ok }
	}
	if !Decorate(Env{Terminal: true, VT: true, Lookup: lookup(map[string]string{})}, false) {
		t.Fatalf("expected Decorate=true on VT-capable Windows console with TERM unset")
	}
	if Decorate(Env{Terminal: true, VT: true, Lookup: lookup(map[string]string{"NO_COLOR": "1"})}, false) {
		t.Fatalf("expected NO_COLOR to disable decoration even with VT=true")
	}
	if Decorate(Env{Terminal: true, VT: true, Lookup: lookup(map[string]string{"TERM": "dumb"})}, false) {
		t.Fatalf("expected TERM=dumb to disable decoration even with VT=true")
	}
	if Decorate(Env{Terminal: true, VT: true, Lookup: lookup(map[string]string{})}, true) {
		t.Fatalf("expected --plain to disable decoration even with VT=true")
	}
	if Decorate(Env{Terminal: false, VT: true, Lookup: lookup(map[string]string{})}, false) {
		t.Fatalf("expected non-terminal to disable decoration even with VT=true")
	}
}

func TestMarkArrowAlwaysASCII(t *testing.T) {
	u := &termUI{deco: true, utf: true}
	if got := u.markArrow(); got != ">" {
		t.Fatalf("markArrow() = %q, want %q", got, ">")
	}
}

func TestSanitizeStagedHelperOutputTitleAndPreviewAndDanglingThen(t *testing.T) {
	// Case 1: Unpinned Python in .stage-* with line-0 title and wrapped "Then\n run:".
	stageCfg := "/home/example/.patchkeep/.stage-1234567890/source.json"
	unpinnedOut := "PatchKeep inventory · ~/.patchkeep/.stage-1234567890\n" +
		"\n" +
		" 1/5  Looking at the repository     /mnt/c/Users/alice/Desktop/App/python\n" +
		"      ok requirements.txt found: Python\n" +
		" 2/5  Reading the Python dependencies  offline, nothing installed\n" +
		"      x  requirements.txt contains unpinned dependency range(s)\n" +
		"UNPINNED: line 1: unpinned specifier 'requests>=2.31.0'\n" +
		" Nothing was sent. Your previous inventory is unchanged.\n" +
		" Next   Use uv.lock, pin exact == versions in requirements.txt, or export a\n" +
		"        CycloneDX SBOM and pass --sbom FILE. Then\n" +
		"        run:\n" +
		"          /home/example/.patchkeep/bin/patchkeep-inventory.sh \\\n" +
		"            --collector /home/example/.patchkeep/bin/patchkeep \\\n" +
		"            --config /home/example/.patchkeep/.stage-1234567890/source.json \\\n" +
		"            --repo '/mnt/c/Users/alice/Desktop/App/python' \\\n" +
		"            --stack python\n"
	got := sanitizeStagedHelperOutput(unpinnedOut, stageCfg)
	if strings.Contains(got, ".stage-1234567890") {
		t.Fatalf("expected .stage-* stripped, got:\n%s", got)
	}
	if strings.HasPrefix(strings.TrimSpace(got), "After fixing") {
		t.Fatalf("expected retry instruction at bottom, not hijacking line 0 title:\n%s", got)
	}
	if strings.Contains(got, "Then\n") || strings.Contains(got, "run:") || strings.HasSuffix(strings.TrimSpace(got), "Then:") {
		t.Fatalf("expected dangling 'Then run:' stripped, got:\n%s", got)
	}
	if !strings.HasSuffix(strings.TrimSpace(got), "After fixing the issue above, run 'patkp' again to rescan.") {
		t.Fatalf("expected retry instruction at end, got:\n%s", got)
	}

	// Case 2: Missing reader in /tmp/patchkeep-preview-* with "Then:".
	previewCfg := "/tmp/patchkeep-preview-946016681/source.json"
	previewOut := "PatchKeep inventory · /tmp/patchkeep-preview-946016681\n" +
		" 1/5  Looking at the repository     /mnt/c/Users/alice/Desktop/App\n" +
		"      ok package-lock.json found: npm\n" +
		" 2/5  Reading the lockfile          offline, nothing installed\n" +
		"      x  npm is not installed (and python3 is not available for offline\n" +
		"         lockfile reading)\n" +
		" Nothing was sent. Your previous inventory is unchanged.\n" +
		" Next   Install npm (10.2+) or python3 yourself, or run this where it is\n" +
		"        installed (command -v npm or command -v python3 shows where it is). Then:\n" +
		"          /tmp/bin/patchkeep-inventory.sh \\\n" +
		"            --collector /tmp/bin/patchkeep \\\n" +
		"            --config /tmp/patchkeep-preview-946016681/source.json \\\n" +
		"            --repo '/mnt/c/Users/alice/Desktop/App' \\\n" +
		"            --stack npm\n"
	gotPreview := sanitizeStagedHelperOutput(previewOut, previewCfg)
	if strings.Contains(gotPreview, "patchkeep-preview-946016681") {
		t.Fatalf("expected /tmp/patchkeep-preview-* stripped, got:\n%s", gotPreview)
	}
	if strings.Contains(gotPreview, "Then:") {
		t.Fatalf("expected dangling 'Then:' stripped, got:\n%s", gotPreview)
	}
	if !strings.HasSuffix(strings.TrimSpace(gotPreview), "After fixing the issue above, run 'patkp' again to rescan.") {
		t.Fatalf("expected retry instruction at end of preview output, got:\n%s", gotPreview)
	}
}

func TestEnvRestoreVTCalledOnAllEntryPoints(t *testing.T) {
	// Main (--help, usage error) and ReportIssueMain (early error)
	// must all invoke Env.RestoreVT via defer env.Cleanup().
	for _, tc := range []struct {
		name string
		run  func(env Env) int
	}{
		{
			name: "Main --help",
			run: func(env Env) int {
				var out, errOut bytes.Buffer
				return Main(context.Background(), []string{"--help"}, &out, &errOut, env, false)
			},
		},
		{
			name: "Main usage error",
			run: func(env Env) int {
				var out, errOut bytes.Buffer
				return Main(context.Background(), []string{"--bogus-flag"}, &out, &errOut, env, false)
			},
		},
		{
			name: "ReportIssueMain early error",
			run: func(env Env) int {
				var out, errOut bytes.Buffer
				return ReportIssueMain(context.Background(), []string{"--bad-flag"}, nil, &out, &errOut, env)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called := 0
			env := Env{
				Lookup:    func(string) (string, bool) { return "", false },
				RestoreVT: func() { called++ },
			}
			_ = tc.run(env)
			if called != 1 {
				t.Fatalf("%s: RestoreVT called %d times, want 1", tc.name, called)
			}
		})
	}
}
