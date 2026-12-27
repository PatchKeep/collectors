package collect

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScheduleKindHeaderAndGenerators(t *testing.T) {
	// detectScheduleKind honors PATKP_SCHEDULE_KIND allowlist, detects CI,
	// omits header ("") on legacy --scheduled runs without origin env, and defaults to manual.
	t.Setenv("PATKP_SCHEDULE_KIND", "launchd")
	if got := detectScheduleKind(true); got != "launchd" {
		t.Fatalf("detectScheduleKind(launchd) = %q, want launchd", got)
	}
	t.Setenv("PATKP_SCHEDULE_KIND", "bogus/value")
	t.Setenv("CI", "")
	t.Setenv("GITHUB_ACTIONS", "")
	t.Setenv("GITLAB_CI", "")
	t.Setenv("BUILDKITE", "")
	t.Setenv("CIRCLECI", "")
	if got := detectScheduleKind(false); got != "manual" {
		t.Fatalf("detectScheduleKind(manual) = %q, want manual", got)
	}
	if got := detectScheduleKind(true); got != "" {
		t.Fatalf("detectScheduleKind(legacy scheduled) = %q, want empty", got)
	}
	t.Setenv("GITHUB_ACTIONS", "true")
	if got := detectScheduleKind(true); got != "ci" {
		t.Fatalf("detectScheduleKind(GITHUB_ACTIONS) = %q, want ci", got)
	}

	// Generated launchd plist, cron line, and WSL wrapper all tag PATKP_SCHEDULE_KIND.
	dir := t.TempDir()
	src := localSource{
		name:    "api-repo",
		folder:  dir,
		cfgPath: filepath.Join(dir, "source.json"),
		meta:    sourceMeta{LastRepo: dir, LastStack: "npm"},
	}
	_, _, plistXML, _ := buildLaunchdPlistWith("/bin/helper", "/bin/patkp", src, "npm", dir)
	if !strings.Contains(plistXML, "<key>PATKP_SCHEDULE_KIND</key>") || !strings.Contains(plistXML, "<string>launchd</string>") {
		t.Fatalf("launchd plist missing PATKP_SCHEDULE_KIND=launchd:\n%s", plistXML)
	}
	cronLine, _, _ := buildCronEntryWith("/bin/helper", "/bin/patkp", src, "npm", dir, "17 3 * * *")
	if !strings.Contains(cronLine, "PATKP_SCHEDULE_KIND=cron") {
		t.Fatalf("cron line missing PATKP_SCHEDULE_KIND=cron: %s", cronLine)
	}
	_, wrapperPath, err := buildWSLTaskSchedulerCommand("/bin/helper", "/bin/patkp", src, "npm", dir)
	if err != nil {
		t.Fatalf("buildWSLTaskSchedulerCommand: %v", err)
	}
	rawWrapper, err := os.ReadFile(wrapperPath)
	if err != nil {
		t.Fatalf("read wrapper: %v", err)
	}
	if !strings.Contains(string(rawWrapper), "PATKP_SCHEDULE_KIND=schtasks") {
		t.Fatalf("WSL wrapper missing PATKP_SCHEDULE_KIND=schtasks:\n%s", string(rawWrapper))
	}
}

func TestPostScanPromotesScheduleWhenUnscheduled(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	srcDir := filepath.Join(home, ".patkp", "demo-src")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	loaded := false
	ui := &termUI{
		in:           &seqReader{chunks: [][]byte{[]byte("q")}},
		out:          &out,
		goos:         "darwin",
		patchkeepDir: filepath.Join(home, ".patkp"),
		runLaunchctl: func(ctx context.Context, args ...string) ([]byte, error) {
			if loaded {
				return []byte("{\n}"), nil
			}
			return nil, os.ErrNotExist
		},
	}
	src := localSource{
		name:   "demo-src",
		folder: srcDir,
		meta:   sourceMeta{SourceName: "demo-src", LastRepo: "/tmp/repo", LastStack: "npm"},
	}
	if ui.sourceHasActiveSchedule(src) {
		t.Fatalf("expected unscheduled source to report false")
	}
	// Saved plist that is NOT loaded in launchctl must still report false.
	agentDir := filepath.Join(home, "Library", "LaunchAgents")
	if err := os.MkdirAll(agentDir, 0o700); err != nil {
		t.Fatal(err)
	}
	plistPath := filepath.Join(agentDir, "com.patkp.refresh."+launchdSlug(src.name)+".plist")
	if err := os.WriteFile(plistPath, []byte("<plist/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ui.sourceHasActiveSchedule(src) {
		t.Fatalf("expected unloaded LaunchAgent plist to report false")
	}
	loaded = true
	if !ui.sourceHasActiveSchedule(src) {
		t.Fatalf("expected loaded LaunchAgent source to report true")
	}
	if crontabHasSourceMarker("17 3 * * * /bin/patkp # patkp:api-prod\n", "api") {
		t.Fatalf("crontabHasSourceMarker must not match prefix api against api-prod")
	}
	if crontabHasSourceMarker("# 17 3 * * * /bin/patkp # patkp:api\n", "api") {
		t.Fatalf("crontabHasSourceMarker must ignore commented-out cron entries")
	}
	if !crontabHasSourceMarker("17 3 * * * /bin/patkp # patkp:api\n", "api") {
		t.Fatalf("crontabHasSourceMarker should match exact trailing marker")
	}
}
