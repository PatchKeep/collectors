package collect

import (
	"fmt"
	"strings"
)

// cronEscapeCommand escapes '%' for Vixie crontab(5) across an already
// POSIX-shell-quoted command segment and strips raw CR/LF/NUL bytes so crontab
// lines can never be split. Inside single quotes, a literal '\' immediately
// preceding '%' would pair with cron's escape backslash (turning '\\%' into
// '\\' + newline); inserting "”" separates the literal '\' from cron's '\%'
// escape while POSIX sh concatenates the adjacent single-quoted strings.
func cronEscapeCommand(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 8)
	inSingle := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\r' || c == '\n' || c == 0 {
			continue
		}
		if !inSingle && c == '\\' && i+1 < len(s) && s[i+1] == '\'' {
			b.WriteByte('\\')
			b.WriteByte('\'')
			i++
			continue
		}
		if c == '\'' {
			inSingle = !inSingle
			b.WriteByte(c)
			continue
		}
		if c == '%' {
			if i > 0 && s[i-1] == '\\' && inSingle {
				b.WriteString(`''\%`)
			} else {
				b.WriteString(`\%`)
			}
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func buildCronEntryWith(helper, collector string, src localSource, stack, targetPath, expr string) (line, marker, logFile string) {
	shellCmd, logFile, isDocker := buildScheduledCommandWith(helper, collector, src, stack, targetPath)
	marker = "# patkp:" + strings.NewReplacer("\r", "", "\n", "", "\x00", "").Replace(src.name)
	stacks := scheduledStacks(stack, src)
	pathEnv := scheduledPATH(stacks...)
	extraEnv := scheduledExtraEnv(stacks...)
	escShellCmd := cronEscapeCommand(shellCmd)
	escLogFile := cronEscapeCommand(shellQuote(logFile))
	if isDocker {
		var envBuf strings.Builder
		for _, kv := range extraEnv {
			envBuf.WriteString(" ")
			envBuf.WriteString(kv.key)
			envBuf.WriteString("=")
			envBuf.WriteString(cronEscapeCommand(shellQuote(kv.val)))
		}
		line = fmt.Sprintf("%s PATH=%s; PATKP_SCHEDULE_KIND=cron%s %s >>%s 2>&1 %s",
			expr, pathEnv, envBuf.String(), escShellCmd, escLogFile, marker)
		return line, marker, logFile
	}
	var exportBuf strings.Builder
	for _, kv := range extraEnv {
		exportBuf.WriteString(" ")
		exportBuf.WriteString(kv.key)
		exportBuf.WriteString("=")
		exportBuf.WriteString(cronEscapeCommand(shellQuote(kv.val)))
		exportBuf.WriteString("; export ")
		exportBuf.WriteString(kv.key)
		exportBuf.WriteString(";")
	}
	line = fmt.Sprintf("%s PATH=%s; PATKP_SCHEDULE_KIND=cron; export PATKP_SCHEDULE_KIND;%s { %s; } >>%s 2>&1 %s",
		expr, pathEnv, exportBuf.String(), escShellCmd, escLogFile, marker)
	return line, marker, logFile
}

// Only active lines ending in a separate current or legacy marker belong
// to the source. A shorter source name must never claim another job.
func cronLineHasSourceMarker(raw, srcName string) bool {
	line := strings.TrimSpace(raw)
	if srcName == "" || strings.HasPrefix(line, "#") {
		return false
	}
	for _, prefix := range []string{"# patkp:", "# patchkeep:"} {
		if cmd, ok := strings.CutSuffix(line, prefix+srcName); ok {
			return strings.HasSuffix(cmd, " ") || strings.HasSuffix(cmd, "\t")
		}
	}
	return false
}

func crontabHasSourceMarker(crontab, srcName string) bool {
	for raw := range strings.SplitSeq(crontab, "\n") {
		if cronLineHasSourceMarker(raw, srcName) {
			return true
		}
	}
	return false
}

func removeCronSourceLines(existing, srcName string) (string, bool) {
	return editCronSourceLines(existing, srcName, "")
}

func upsertCronSourceLine(existing, srcName, line string) (string, bool) {
	return editCronSourceLines(existing, srcName, line)
}

// Replace the first active entry and drop duplicates. An empty replacement
// removes all matching entries. Copy unrelated lines with their original endings.
func editCronSourceLines(existing, srcName, replacement string) (string, bool) {
	var out strings.Builder
	found := false
	for raw := range strings.SplitAfterSeq(existing, "\n") {
		if !cronLineHasSourceMarker(raw, srcName) {
			out.WriteString(raw)
			continue
		}
		if !found && replacement != "" {
			out.WriteString(replacement)
			out.WriteByte('\n')
		}
		found = true
	}
	if !found && replacement != "" {
		if existing != "" && !strings.HasSuffix(existing, "\n") {
			out.WriteByte('\n')
		}
		out.WriteString(replacement)
		out.WriteByte('\n')
	}
	return out.String(), found
}
