package collect

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"path/filepath"
	"strings"
)

func xmlEscape(s string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	return buf.String()
}

func launchdSlug(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	slug := strings.Trim(b.String(), "-.")
	if slug == "" {
		return "source"
	}
	return slug
}

// buildLaunchdPlistChecked validates that a mixed-stack repository is not
// scheduled without an explicit --stack before rendering the LaunchAgent plist.
func buildLaunchdPlistChecked(helper, collector string, src localSource, stack, targetPath string) (label, filename, plistXML, logFile string, err error) {
	resolvedStack, resolvedRepo, ambig := checkScheduledStackAmbiguity(src, stack, targetPath)
	if len(ambig) > 1 {
		return "", "", "", "", fmt.Errorf("multiple stacks found in %s (%s); pass --stack <stack> before generating a launchd plist", tilde(resolvedRepo), strings.Join(ambig, ", "))
	}
	if stack == "" && resolvedStack != "" {
		stack = resolvedStack
	}
	if targetPath == "" && resolvedRepo != "" {
		targetPath = resolvedRepo
	}
	label, filename, plistXML, logFile = buildLaunchdPlistWith(helper, collector, src, stack, targetPath)
	return label, filename, plistXML, logFile, nil
}

// buildLaunchdPlistWith builds a macOS LaunchAgent property list matching the
// console's launchd command structure: daily at 03:17 (with catch-up on wake),
// logging counts only to refresh.log. When PatchKeep can run the scheduled
// refresh directly without the POSIX shell helper (multi-manifest rescans,
// native lockfiles, containers, k8s, Homebrew/OS), ProgramArguments invokes
// the signed patchkeep binary directly with EnvironmentVariables.PATH instead
// of wrapping in /bin/sh -c.
func buildLaunchdPlistWith(helper, collector string, src localSource, stack, targetPath string) (label, filename, plistXML, logFile string) {
	logFile = filepath.Join(src.folder, "refresh.log")
	label = "com.patkp.refresh." + launchdSlug(src.name)
	filename = label + ".plist"
	stacks := scheduledStacks(stack, src)
	pathEnv := scheduledPATH(stacks...)
	extraEnv := scheduledExtraEnv(stacks...)
	var progArgs []string
	if directArgs, _, ok := buildScheduledDirectArgs(collector, src, stack, targetPath); ok {
		progArgs = directArgs
	} else {
		shellCmd, _, _ := buildScheduledCommandWith(helper, collector, src, stack, targetPath)
		progArgs = []string{"/bin/sh", "-c", shellCmd}
	}
	lines := []string{
		`<?xml version="1.0" encoding="UTF-8"?>`,
		`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">`,
		`<plist version="1.0">`,
		`<dict>`,
		`  <key>Label</key>`,
		`  <string>` + xmlEscape(label) + `</string>`,
		`  <key>AssociatedBundleIdentifiers</key>`,
		`  <array>`,
		`    <string>com.patkp.patkp</string>`,
		`    <string>com.patkp.desktop</string>`,
		`  </array>`,
		`  <key>ProgramArguments</key>`,
		`  <array>`,
	}
	for _, arg := range progArgs {
		lines = append(lines, `    <string>`+xmlEscape(arg)+`</string>`)
	}
	lines = append(lines,
		`  </array>`,
		`  <key>EnvironmentVariables</key>`,
		`  <dict>`,
		`    <key>PATH</key>`,
		`    <string>`+xmlEscape(pathEnv)+`</string>`,
		`    <key>PATKP_SCHEDULE_KIND</key>`,
		`    <string>launchd</string>`,
	)
	for _, kv := range extraEnv {
		lines = append(lines,
			`    <key>`+xmlEscape(kv.key)+`</key>`,
			`    <string>`+xmlEscape(kv.val)+`</string>`,
		)
	}
	lines = append(lines,
		`  </dict>`,
		`  <key>StartCalendarInterval</key>`,
		`  <dict>`,
		`    <key>Hour</key>`,
		`    <integer>3</integer>`,
		`    <key>Minute</key>`,
		`    <integer>17</integer>`,
		`  </dict>`,
		`  <key>StandardOutPath</key>`,
		`  <string>`+xmlEscape(logFile)+`</string>`,
		`  <key>StandardErrorPath</key>`,
		`  <string>`+xmlEscape(logFile)+`</string>`,
		`</dict>`,
		`</plist>`,
		"",
	)
	plistXML = strings.Join(lines, "\n")
	return label, filename, plistXML, logFile
}
