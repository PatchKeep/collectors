package collect

import (
	"strings"
	"testing"
)

func TestAttachHeldLocationsSkipsHostCWD(t *testing.T) {
	items := []heldChoice{
		{identity: "brew/stripe", reason: "from another tap"},
		{identity: "brew/supabase", reason: "from another tap"},
	}
	targets := []discoveredTarget{
		{Path: "/tmp/unrelated-cwd", Stack: "host"},
	}
	attachHeldLocations(targets, items)
	for _, it := range items {
		if it.location != "" {
			t.Errorf("host scan leaked CWD path %q onto %s", it.location, it.identity)
		}
	}
}

func TestScheduleMenuLabelsMatchScheduleFlow(t *testing.T) {
	darwinUI := &termUI{goos: "darwin"}
	if got := darwinUI.scheduleMenuHint(); !strings.Contains(got, "launchd") {
		t.Errorf("darwin hint = %q, want launchd", got)
	}
	if got := darwinUI.scheduleSourceMenuLabel(); !strings.Contains(got, "launchd") {
		t.Errorf("darwin label = %q, want launchd", got)
	}
	linuxUI := &termUI{goos: "linux"}
	if got := linuxUI.scheduleMenuHint(); got != "daily or weekly cron" {
		t.Errorf("linux hint = %q, want daily or weekly cron", got)
	}
	if got := linuxUI.scheduleSourceMenuLabel(); got != "Schedule daily refresh (cron)" {
		t.Errorf("linux label = %q, want Schedule daily refresh (cron)", got)
	}
	winUI := &termUI{goos: "windows"}
	if got := winUI.scheduleMenuHint(); !strings.Contains(got, "Windows Task Scheduler") {
		t.Errorf("windows hint = %q, want Windows Task Scheduler", got)
	}
	if got := winUI.scheduleSourceMenuLabel(); !strings.Contains(got, "Task Scheduler") {
		t.Errorf("windows label = %q, want Task Scheduler", got)
	}
}
