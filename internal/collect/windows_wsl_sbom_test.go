package collect

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestQuoteWindowsCommandArg(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{`--scheduled`, `--scheduled`},
		{`C:\Users\dev\Café App 1`, `"C:\Users\dev\Café App 1"`},
		{`C:\Users\dev\dir with trailing\`, `"C:\Users\dev\dir with trailing\\"`},
		{`a"b`, `"a\"b"`},
		{``, `""`},
	}
	for _, tc := range cases {
		if got := quoteWindowsCommandArg(tc.in); got != tc.want {
			t.Errorf("quoteWindowsCommandArg(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestCollectLogFileAndScheduleKindFlags(t *testing.T) {
	// --log-file without --scheduled must fail usage (exit 2).
	var out, errOut bytes.Buffer
	if code := Main(context.Background(), []string{"--config", "/nonexistent", "--log-file", "/tmp/x.log"}, &out, &errOut, Env{}, false); code != 2 {
		t.Fatalf("expected usage error (2) for --log-file without --scheduled, got %d", code)
	}
	// Invalid --schedule-kind must fail usage (exit 2).
	out.Reset()
	errOut.Reset()
	if code := Main(context.Background(), []string{"--config", "/nonexistent", "--scheduled", "--schedule-kind", "bogus"}, &out, &errOut, Env{}, false); code != 2 {
		t.Fatalf("expected usage error (2) for invalid --schedule-kind, got %d", code)
	}
	// --scheduled --log-file appends dated error line to regular log file and refuses symlinks.
	dir := t.TempDir()
	logPath := filepath.Join(dir, "refresh.log")
	out.Reset()
	errOut.Reset()
	code := Main(context.Background(), []string{"--config", filepath.Join(dir, "missing.json"), "--scheduled", "--schedule-kind", "schtasks", "--log-file", logPath}, &out, &errOut, Env{}, false)
	if code != 1 {
		t.Fatalf("expected exit 1 on missing config, got %d", code)
	}
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("expected log file to be created: %v", err)
	}
	if !strings.Contains(string(raw), "patkp collect:") {
		t.Fatalf("expected dated patkp collect line in log file, got %q", string(raw))
	}
	symPath := filepath.Join(dir, "sym.log")
	if err := os.Symlink(logPath, symPath); err == nil {
		out.Reset()
		errOut.Reset()
		if code := Main(context.Background(), []string{"--config", filepath.Join(dir, "missing.json"), "--scheduled", "--log-file", symPath}, &out, &errOut, Env{}, false); code != 1 || !strings.Contains(errOut.String(), "refusing symlink log file") {
			t.Fatalf("expected symlink log refusal, got code=%d err=%q", code, errOut.String())
		}
	}
	// detectScheduleKindWith prioritizes explicit flag over env.
	t.Setenv("PATKP_SCHEDULE_KIND", "cron")
	if got := detectScheduleKindWith("schtasks", true); got != "schtasks" {
		t.Fatalf("detectScheduleKindWith(schtasks) = %q, want schtasks", got)
	}
}

func TestPushSBOMHonorsCwdPatkpJSON(t *testing.T) {
	dir := t.TempDir()
	sbom := `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[
		{"type":"library","name":"internal-sdk","version":"1.0.0","purl":"pkg:npm/internal-sdk@1.0.0"},
		{"type":"library","name":"lodash","version":"4.17.21","purl":"pkg:npm/lodash@4.17.21"}
	]}`
	sbomPath := filepath.Join(dir, "bom.cdx.json")
	if err := os.WriteFile(sbomPath, []byte(sbom), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".patkp.json"), []byte(`{"private_patterns":["internal-sdk"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(origWD) }()

	var out, errOut bytes.Buffer
	code := PushMain(context.Background(), []string{"--name", "prod/sbom-only", "--sbom", sbomPath, "--review", "--full"}, &out, &errOut, Env{})
	if code != 0 {
		t.Fatalf("RunPush --sbom --review --full failed: code=%d err=%s out=%s", code, errOut.String(), out.String())
	}
	if strings.Contains(out.String(), `"internal-sdk"`) || !strings.Contains(out.String(), `"lodash"`) {
		t.Fatalf("expected .patkp.json private_patterns to hold internal-sdk locally in --sbom mode:\n%s", out.String())
	}
}

func TestWSLSchedulePrioritizesWindowsTaskScheduler(t *testing.T) {
	t.Setenv("WSL_DISTRO_NAME", "Ubuntu")
	dir := t.TempDir()
	srcDir := filepath.Join(dir, "vite-app-12345678")
	if err := mkdirPrivate(srcDir); err != nil {
		t.Fatal(err)
	}
	src := localSource{
		name:    "vite-app-12345678",
		folder:  srcDir,
		cfgPath: filepath.Join(srcDir, "source.json"),
		meta:    sourceMeta{SourceName: "vite-app · node"},
	}
	var out bytes.Buffer
	ui := &termUI{
		in:           strings.NewReader("\r"), // default slot #1 on WSL must now be Windows Task Scheduler!
		out:          &out,
		goos:         "linux",
		checkCrontab: func() bool { return false },
		checkWSL:     func() bool { return true },
	}
	if err := ui.cronScheduleFlow(context.Background(), src, "npm", "/mnt/c/Users/dev/My Vite App"); err != nil {
		t.Fatalf("cronScheduleFlow on WSL failed: %v", err)
	}
	s := out.String()
	if !strings.Contains(s, "schtasks /Create") || !strings.Contains(s, "crontab not installed") {
		t.Fatalf("expected WSL default slot #1 to produce Windows Task Scheduler command and note missing crontab:\n%s", s)
	}
}
