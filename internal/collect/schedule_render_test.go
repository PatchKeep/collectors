package collect

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWindowsScheduleFlow(t *testing.T) {
	dir := t.TempDir()
	srcDir := filepath.Join(dir, "my-app-abcd1234")
	if err := mkdirPrivate(srcDir); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(srcDir, "source.json")
	src := localSource{
		name:    "my-app-abcd1234",
		folder:  srcDir,
		cfgPath: cfgPath,
		meta:    sourceMeta{SourceName: "my-app · node", LastStack: "npm", LastRepo: `C:\Users\dev\my-app`},
	}

	var out bytes.Buffer
	var ranScript string
	ui := &termUI{
		in:   strings.NewReader("\r"), // choose slot #1: Register daily Windows Task Scheduler job
		out:  &out,
		goos: "windows",
		runPowerShell: func(_ context.Context, script string) ([]byte, error) {
			ranScript = script
			return []byte(""), nil
		},
	}
	if got := ui.scheduleMenuHint(); !strings.Contains(got, "Windows Task Scheduler") {
		t.Fatalf("scheduleMenuHint() = %q, want Windows Task Scheduler", got)
	}
	if got := ui.scheduleSourceMenuLabel(); !strings.Contains(got, "Task Scheduler") {
		t.Fatalf("scheduleSourceMenuLabel() = %q, want Task Scheduler", got)
	}
	if err := ui.scheduleFlow(context.Background(), src, "npm", `C:\Users\dev\my-app`); err != nil {
		t.Fatalf("windows scheduleFlow failed: %v", err)
	}
	if strings.Contains(out.String(), "Attempt daily cron") || strings.Contains(out.String(), "crontab") {
		t.Fatalf("Windows scheduleFlow leaked Unix cron terminology:\n%s", out.String())
	}
	if !strings.Contains(ranScript, "Register-ScheduledTask") || !strings.Contains(ranScript, "-StartWhenAvailable") || !strings.Contains(ranScript, "-RunOnlyIfNetworkAvailable") {
		t.Fatalf("expected Register-ScheduledTask with -StartWhenAvailable and -RunOnlyIfNetworkAvailable, got: %s", ranScript)
	}
	if strings.Contains(ranScript, "ExecutionPolicy") || strings.Contains(ranScript, "powershell.exe") || strings.Contains(ranScript, "refresh.ps1") {
		t.Fatalf("Windows Task Scheduler must invoke patkp directly without PowerShell wrapper or ExecutionPolicy override, got: %s", ranScript)
	}
	if !strings.Contains(ranScript, "--schedule-kind schtasks") || !strings.Contains(ranScript, "--log-file") || !strings.Contains(ranScript, "--stack npm") || !strings.Contains(ranScript, "--scheduled") {
		t.Fatalf("expected direct patkp collect args in Register-ScheduledTask, got: %s", ranScript)
	}
	if _, err := os.Stat(filepath.Join(srcDir, "refresh.ps1")); !os.IsNotExist(err) {
		t.Fatalf("expected no refresh.ps1 wrapper file to be written, got err=%v", err)
	}
}

func TestScheduleRenderingLeavesNoFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "example")
	if err := mkdirPrivate(dir); err != nil {
		t.Fatal(err)
	}
	src := localSource{name: "example", folder: dir, cfgPath: filepath.Join(dir, "source.json")}
	line, _, _ := buildCronEntryWith("helper", "patkp", src, "cargo", dir, "17 3 * * *")
	_, _, plist, _ := buildLaunchdPlistWith("helper", "patkp", src, "cargo", dir)
	_, _, _, service, timer, _, err := buildSystemdUnitsWith("helper", "patkp", src, "cargo", dir)
	if err != nil {
		t.Fatal(err)
	}
	if line == "" || plist == "" || service == "" || timer == "" {
		t.Fatal("empty schedule preview")
	}

	var out bytes.Buffer
	ui := &termUI{
		goos: "windows",
		in:   strings.NewReader("jj\r"), // Show the PowerShell command only.
		out:  &out,
		runPowerShell: func(context.Context, string) ([]byte, error) {
			t.Fatal("preview ran PowerShell")
			return nil, nil
		},
	}
	if err := ui.scheduleFlow(context.Background(), src, "cargo", dir); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Register-ScheduledTask") || !strings.Contains(out.String(), "-RunOnlyIfNetworkAvailable") {
		t.Fatal("missing manual registration command or network condition")
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 0 {
		t.Fatalf("preview wrote files: %v", files)
	}
}
