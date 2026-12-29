package collect

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

func isSafeWindowsSchtasksToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-' || c == '/' {
			continue
		}
		return false
	}
	return true
}

func windowsTaskName(srcName string) string {
	// Distinct prefix from WSL's "PatchKeep-<src.name>" so native Windows
	// registration, detection, and removal never collide with or delete an
	// existing WSL scheduled task for the same source.
	cand := "PatchKeep-Win-" + srcName
	if isSafeWindowsSchtasksToken(cand) && !strings.Contains(cand, "/") {
		return cand
	}
	return "PatchKeep-Win-" + launchdSlug(srcName)
}

// quoteWindowsCommandArg quotes one argument using Win32 CommandLineToArgvW rules
// so Task Scheduler invokes patkp.exe directly with spaces and non-ASCII paths intact.
func quoteWindowsCommandArg(arg string) string {
	if arg == "" {
		return `""`
	}
	needsQuote := false
	for i := 0; i < len(arg); i++ {
		switch arg[i] {
		case ' ', '\t', '"':
			needsQuote = true
		}
	}
	if !needsQuote {
		return arg
	}
	var b strings.Builder
	b.WriteByte('"')
	slashes := 0
	for i := 0; i < len(arg); i++ {
		switch arg[i] {
		case '\\':
			slashes++
		case '"':
			for j := 0; j < slashes*2+1; j++ {
				b.WriteByte('\\')
			}
			b.WriteByte('"')
			slashes = 0
		default:
			for j := 0; j < slashes; j++ {
				b.WriteByte('\\')
			}
			slashes = 0
			b.WriteByte(arg[i])
		}
	}
	for j := 0; j < slashes*2; j++ {
		b.WriteByte('\\')
	}
	b.WriteByte('"')
	return b.String()
}

// renderWindowsTaskSchedulerScript renders a direct-executable Windows Task Scheduler
// Register-ScheduledTask command invoking patkp.exe with no PowerShell wrapper script
// and no ExecutionPolicy override.
func renderWindowsTaskSchedulerScript(collector string, src localSource, stack, targetPath, frequency, _ string) (taskName, execPath, argStr, psRegisterCmd string, err error) {
	argv, ok := buildWindowsScheduledDirectArgs(collector, src, stack, targetPath)
	if !ok || len(argv) < 2 {
		return "", "", "", "", errors.New("this scan mode cannot be scheduled directly on native Windows; use WSL or CI")
	}
	logFile := filepath.Join(src.folder, "refresh.log")
	fullArgs := append(append([]string{}, argv[1:]...), "--schedule-kind", "schtasks", "--log-file", logFile)
	for _, s := range append([]string{argv[0], logFile}, fullArgs...) {
		if strings.ContainsAny(s, "\r\n\x00") {
			return "", "", "", "", errors.New("path contains unsupported control characters for Windows Task Scheduler")
		}
	}
	quoted := make([]string, len(fullArgs))
	for i, a := range fullArgs {
		quoted[i] = quoteWindowsCommandArg(a)
	}
	execPath = argv[0]
	argStr = strings.Join(quoted, " ")
	taskName = windowsTaskName(src.name)
	trigger := "New-ScheduledTaskTrigger -Daily -At '03:17'"
	if frequency == "weekly" {
		trigger = "New-ScheduledTaskTrigger -Weekly -DaysOfWeek Monday -At '03:17'"
	}
	psRegisterCmd = fmt.Sprintf(
		"$a = New-ScheduledTaskAction -Execute %s -Argument %s; "+
			"$t = %s; "+
			"$s = New-ScheduledTaskSettingsSet -StartWhenAvailable -RunOnlyIfNetworkAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries; "+
			"Register-ScheduledTask -TaskName %s -Action $a -Trigger $t -Settings $s -Force -ErrorAction Stop | Out-Null",
		shellQuoteForOS("windows", execPath),
		shellQuoteForOS("windows", argStr),
		trigger,
		shellQuoteForOS("windows", taskName),
	)
	return taskName, execPath, argStr, psRegisterCmd, nil
}

func renderWSLWrapper(path, schedCmd, logFile string) string {
	return fmt.Sprintf("#!/bin/sh\nPATH=%s\nexport PATH\nPATKP_SCHEDULE_KIND=schtasks\nexport PATKP_SCHEDULE_KIND\n%s >> %s 2>&1\n",
		shellQuote(path), schedCmd, shellQuote(logFile))
}

func renderWSLTaskCommand(taskName, wslFlags, wrapperPath string) string {
	return fmt.Sprintf(`schtasks /Create /SC DAILY /TN "%s" /ST 09:00 /TR "wsl.exe %s-- /bin/sh %s"`, taskName, wslFlags, wrapperPath)
}
