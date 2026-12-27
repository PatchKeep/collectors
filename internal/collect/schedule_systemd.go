package collect

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

func systemdUnitBase(name string) string {
	return "patkp-refresh-" + launchdSlug(name)
}

func systemdEscapeSpecifiers(s string) string {
	return strings.ReplaceAll(s, "%", "%%")
}

func systemdQuoteEnv(key, val string) string {
	esc := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`).Replace(val)
	return fmt.Sprintf(`Environment="%s=%s"`, key, esc)
}

func systemdQuoteArg(s string) string {
	esc := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`, `$`, `$$`).Replace(s)
	if s == "" || strings.ContainsAny(s, " \t\n\r\"'\\;$") {
		return `"` + esc + `"`
	}
	return esc
}

// buildSystemdUnitsWith builds Linux systemd user .service and .timer units
// that run daily at 03:17 with Persistent=true (catch-up after sleep/downtime),
// logging counts only to refresh.log.
func buildSystemdUnitsWith(helper, collector string, src localSource, stack, targetPath string) (unitBase, serviceFile, timerFile, serviceUnit, timerUnit, logFile string, err error) {
	logFile = filepath.Join(src.folder, "refresh.log")
	if containsControlLineBreak(logFile) || containsControlLineBreak(src.cfgPath) || containsControlLineBreak(collector) || containsControlLineBreak(helper) || containsControlLineBreak(targetPath) {
		return "", "", "", "", "", "", errors.New("path contains unsupported control characters for systemd unit files")
	}
	unitBase = systemdUnitBase(src.name)
	serviceFile = unitBase + ".service"
	timerFile = unitBase + ".timer"
	stacks := scheduledStacks(stack, src)
	pathEnv := scheduledPATHForOS("linux", stacks...)
	extraEnv := scheduledExtraEnv(stacks...)

	var execStart string
	if directArgs, _, ok := buildScheduledDirectArgs(collector, src, stack, targetPath); ok {
		quoted := make([]string, len(directArgs))
		for i, a := range directArgs {
			if containsControlLineBreak(a) {
				return "", "", "", "", "", "", errors.New("scheduled argument contains unsupported control characters for systemd unit files")
			}
			quoted[i] = systemdQuoteArg(a)
		}
		execStart = strings.Join(quoted, " ")
	} else {
		shellCmd, _, _ := buildScheduledCommandWith(helper, collector, src, stack, targetPath)
		if containsControlLineBreak(shellCmd) {
			return "", "", "", "", "", "", errors.New("scheduled command contains unsupported control characters for systemd unit files")
		}
		execStart = "/bin/sh -c " + systemdQuoteArg(shellCmd)
	}

	svcLines := []string{
		"[Unit]",
		"Description=PatchKeep scheduled inventory refresh",
		"",
		"[Service]",
		"Type=oneshot",
		systemdQuoteEnv("PATH", pathEnv),
		systemdQuoteEnv("PATKP_SCHEDULE_KIND", "systemd"),
	}
	for _, kv := range extraEnv {
		svcLines = append(svcLines, systemdQuoteEnv(kv.key, kv.val))
	}
	svcLines = append(svcLines,
		"ExecStart="+execStart,
		"StandardOutput=append:"+systemdEscapeSpecifiers(logFile),
		"StandardError=append:"+systemdEscapeSpecifiers(logFile),
		"",
	)
	serviceUnit = strings.Join(svcLines, "\n")

	timerLines := []string{
		"[Unit]",
		"Description=PatchKeep daily inventory refresh timer",
		"",
		"[Timer]",
		"OnCalendar=*-*-* 03:17:00",
		"Persistent=true",
		"Unit=" + serviceFile,
		"",
		"[Install]",
		"WantedBy=timers.target",
		"",
	}
	timerUnit = strings.Join(timerLines, "\n")
	return unitBase, serviceFile, timerFile, serviceUnit, timerUnit, logFile, nil
}
