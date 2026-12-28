package collect

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// selectOmittedPreview chooses up to maxShow items for renderOmittedBreakdown,
// guaranteeing at least one example from every distinct hold reason so
// registry-held public packages are never silently hidden behind own-module
// holds.
func selectOmittedPreview(reviewable []heldChoice, maxShow int) (shown, hidden []heldChoice) {
	if len(reviewable) <= maxShow || maxShow <= 0 {
		return reviewable, nil
	}
	picked := make([]bool, len(reviewable))
	pickedCount := 0
	seenReason := map[string]bool{}
	// Pass 1: pick the first item of each distinct hold reason.
	for i, it := range reviewable {
		if pickedCount >= maxShow {
			break
		}
		if !seenReason[it.reason] {
			seenReason[it.reason] = true
			picked[i] = true
			pickedCount++
		}
	}
	// Pass 2: fill remaining preview slots in original sorted order.
	for i := range reviewable {
		if pickedCount >= maxShow {
			break
		}
		if !picked[i] {
			picked[i] = true
			pickedCount++
		}
	}
	for i, it := range reviewable {
		if picked[i] {
			shown = append(shown, it)
		} else {
			hidden = append(hidden, it)
		}
	}
	return shown, hidden
}

func summarizeHiddenReasons(hidden []heldChoice) string {
	if len(hidden) == 0 {
		return ""
	}
	counts := map[string]int{}
	var order []string
	for _, it := range hidden {
		r := strings.TrimSpace(it.reason)
		if r == "" {
			continue
		}
		if counts[r] == 0 {
			order = append(order, r)
		}
		counts[r]++
	}
	if len(order) == 0 {
		return ""
	}
	var parts []string
	for _, r := range order {
		parts = append(parts, fmt.Sprintf("%d %s", counts[r], r))
	}
	return strings.Join(parts, "; ")
}

func (u *termUI) renderOmittedBreakdown(p Projection, reviewable []heldChoice) {
	if len(reviewable) > 0 {
		word := "item"
		if len(reviewable) != 1 {
			word = "items"
		}
		fmt.Fprintf(u.out, "  %s %d %s currently omitted / staying local:\n", u.paint(colAmber+colBold, "!"), len(reviewable), word)
		bullet := ">"
		if u.utf {
			bullet = "▸"
		}
		const maxShow = 6
		shown, hidden := selectOmittedPreview(reviewable, maxShow)
		for _, it := range shown {
			loc := ""
			if it.location != "" {
				loc = "  " + u.paint(colCyan, it.location)
			}
			fmt.Fprintf(u.out, "    %s %s%s\n", u.paint(colAmber, bullet), u.paint(colAmber+colBold, it.identity), loc)
			fmt.Fprintf(u.out, "      %s\n", u.paint(colDim, it.reason))
		}
		if len(hidden) > 0 {
			summary := summarizeHiddenReasons(hidden)
			if summary != "" {
				fmt.Fprintf(u.out, "    %s … and %d more (%s; choose \"Choose per package\" to inspect all)\n",
					u.paint(colDim, "·"), len(hidden), summary)
			} else {
				fmt.Fprintf(u.out, "    %s … and %d more (choose \"Choose per package\" to inspect all)\n",
					u.paint(colDim, "·"), len(hidden))
			}
		}
	}
	if len(p.NotCovered) > 0 {
		nc := onePerIdentity(p.NotCovered)
		if p.NotCoveredBinaries > len(nc) {
			fmt.Fprintf(u.out, "  %s %d distribution source package(s) not covered (%d binary packages; cannot be tracked):\n", u.paint(colDim, "·"), len(nc), p.NotCoveredBinaries)
		} else {
			fmt.Fprintf(u.out, "  %s %d distribution package(s) not covered (cannot be tracked):\n", u.paint(colDim, "·"), len(nc))
		}
		const maxShow = 4
		for i, h := range nc {
			if i >= maxShow {
				fmt.Fprintf(u.out, "    %s … and %d more\n", u.paint(colDim, "·"), len(nc)-maxShow)
				break
			}
			fmt.Fprintf(u.out, "    %s %s — %s\n", u.paint(colDim, "·"), h.Identity(), u.paint(colDim, h.Reason))
		}
	}
	if len(p.KernelHeadersOmitted) > 0 {
		var names []string
		for i, r := range p.KernelHeadersOmitted {
			if i >= 2 {
				break
			}
			names = append(names, r.Name+" "+r.Version)
		}
		suffix := strings.Join(names, ", ")
		if len(p.KernelHeadersOmitted) > 2 {
			suffix += fmt.Sprintf(", +%d more", len(p.KernelHeadersOmitted)-2)
		}
		if p.KernelHeaderBinaries > len(p.KernelHeadersOmitted) {
			fmt.Fprintf(u.out, "  %s %s omitted (%s; %s — no linux-image-* installed)\n",
				u.paint(colDim, "·"),
				plural(len(p.KernelHeadersOmitted), "kernel header-only source package", "kernel header-only source packages"),
				plural(p.KernelHeaderBinaries, "binary package", "binary packages"),
				suffix)
		} else {
			fmt.Fprintf(u.out, "  %s %s omitted (%s — no linux-image-* installed)\n",
				u.paint(colDim, "·"),
				plural(len(p.KernelHeadersOmitted), "kernel header-only source package", "kernel header-only source packages"),
				suffix)
		}
	}
	if p.DevOmitted > 0 {
		word := "devDependencies"
		if p.DevOmitted == 1 {
			word = "devDependency"
		}
		fmt.Fprintf(u.out, "  %s %s %s excluded by default (production dependencies only)\n",
			u.paint(colDim, "·"), thousands(p.DevOmitted), word)
	}
	if len(p.Counted) > 0 {
		var reasons []string
		for r := range p.Counted {
			reasons = append(reasons, r)
		}
		sort.Strings(reasons)
		for _, r := range reasons {
			fmt.Fprintf(u.out, "  %s %d counted only (never sent): %s\n", u.paint(colDim, "·"), p.Counted[r], u.paint(colDim, r))
		}
	}
}

// formatInspectJSON pretty-prints a PatchKeep report JSON payload so it is
// genuinely readable: top-level metadata fields are cleanly indented, and each
// element of "components" sits on its own indented line (still 100% valid JSON
// with identical keys and values to what goes over the wire).
func formatInspectJSON(raw []byte) []string {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		var buf bytes.Buffer
		if json.Indent(&buf, raw, "", "  ") == nil {
			return strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
		}
		return []string{string(raw)}
	}
	preferred := []string{
		"run_id", "sequence", "collected_at",
		"chunk_index", "chunk_count",
		"omitted_count", "omitted_by_type", "workload_class", "host_runtime",
		"components",
	}
	var keys []string
	seen := map[string]bool{}
	for _, k := range preferred {
		if _, ok := top[k]; ok {
			keys = append(keys, k)
			seen[k] = true
		}
	}
	var extra []string
	for k := range top {
		if !seen[k] {
			extra = append(extra, k)
		}
	}
	sort.Strings(extra)
	// Put any unknown keys before "components" so components stay last.
	if len(extra) > 0 && len(keys) > 0 && keys[len(keys)-1] == "components" {
		keys = append(append(keys[:len(keys)-1], extra...), "components")
	} else {
		keys = append(keys, extra...)
	}

	var lines []string
	lines = append(lines, "{")
	for i, k := range keys {
		comma := ","
		if i == len(keys)-1 {
			comma = ""
		}
		keyJSON, _ := json.Marshal(k)
		val := top[k]
		if k == "components" {
			var comps []json.RawMessage
			if json.Unmarshal(val, &comps) == nil {
				if len(comps) == 0 {
					lines = append(lines, fmt.Sprintf("  %s: []%s", keyJSON, comma))
					continue
				}
				lines = append(lines, fmt.Sprintf("  %s: [", keyJSON))
				for ci, c := range comps {
					cComma := ","
					if ci == len(comps)-1 {
						cComma = ""
					}
					// Compact spacing inside each single-line component object.
					cStr := formatComponentLine(c)
					lines = append(lines, fmt.Sprintf("    %s%s", cStr, cComma))
				}
				lines = append(lines, fmt.Sprintf("  ]%s", comma))
				continue
			}
		}
		var vbuf bytes.Buffer
		if json.Indent(&vbuf, val, "  ", "  ") == nil {
			vLines := strings.Split(strings.TrimRight(vbuf.String(), "\n"), "\n")
			if len(vLines) == 1 {
				lines = append(lines, fmt.Sprintf("  %s: %s%s", keyJSON, vLines[0], comma))
			} else {
				lines = append(lines, fmt.Sprintf("  %s: %s", keyJSON, vLines[0]))
				for vi := 1; vi < len(vLines)-1; vi++ {
					lines = append(lines, vLines[vi])
				}
				lines = append(lines, vLines[len(vLines)-1]+comma)
			}
		} else {
			lines = append(lines, fmt.Sprintf("  %s: %s%s", keyJSON, string(val), comma))
		}
	}
	lines = append(lines, "}")
	return lines
}

func formatComponentLine(raw json.RawMessage) string {
	var row struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
		Version   string `json:"version"`
		Declared  string `json:"declared,omitempty"`
	}
	if err := json.Unmarshal(raw, &row); err == nil && row.Ecosystem != "" && row.Name != "" {
		eJSON, _ := json.Marshal(row.Ecosystem)
		nJSON, _ := json.Marshal(row.Name)
		vJSON, _ := json.Marshal(row.Version)
		if row.Declared != "" {
			dJSON, _ := json.Marshal(row.Declared)
			return fmt.Sprintf(`{"ecosystem": %s, "name": %s, "version": %s, "declared": %s}`, eJSON, nJSON, vJSON, dJSON)
		}
		return fmt.Sprintf(`{"ecosystem": %s, "name": %s, "version": %s}`, eJSON, nJSON, vJSON)
	}
	var buf bytes.Buffer
	if json.Compact(&buf, raw) == nil {
		return buf.String()
	}
	return string(raw)
}

func humanBytes(n int) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	if n < 1024*1024 {
		return fmt.Sprintf("%.1f KB", float64(n)/1024)
	}
	return fmt.Sprintf("%.1f MB", float64(n)/(1024*1024))
}

func buildInspectPayloadLines(sp *spool, st State, cfg Config, rules Rules) (title, subtitle string, lines []string, err error) {
	return buildInspectPayloadLinesWithStack(sp, st, cfg, rules, "")
}

func buildInspectPayloadLinesWithStack(sp *spool, st State, cfg Config, rules Rules, targetStack string) (title, subtitle string, lines []string, err error) {
	p, err := read(cfg, rules)
	if err != nil {
		return "", "", nil, err
	}
	if p.WorkloadClass == "" {
		if targetStack != "" {
			p.WorkloadClass = inferWorkloadClass(p.LiveTargetKind, targetStack)
		} else {
			p.WorkloadClass = inferWorkloadClass(p.LiveTargetKind, "")
		}
	}
	at := now().UTC().Truncate(time.Second)
	bodies, err := encode(p, newRun(), max(st.Next, at.Unix()), at, 0)
	if err != nil {
		return "", "", nil, err
	}
	totalBytes := 0
	for _, b := range bodies {
		totalBytes += len(b)
	}
	reqWord := "request"
	if len(bodies) != 1 {
		reqWord = "requests"
	}
	title = fmt.Sprintf("Outgoing JSON payload · %s components, %s omitted", thousands(len(p.Rows)), thousands(p.Omitted))
	subtitle = fmt.Sprintf("Exact wire payload (%d %s, %s) · nothing sent or spooled yet", len(bodies), reqWord, humanBytes(totalBytes))
	for i, b := range bodies {
		if i > 0 {
			lines = append(lines, "")
		}
		lines = append(lines, formatInspectJSON(b)...)
	}
	return title, subtitle, lines, nil
}

func (u *termUI) colorizeJSONLine(line, filter string) string {
	if !u.deco {
		return line
	}
	trimmed := strings.TrimSpace(line)
	if strings.HasPrefix(trimmed, "//") {
		return u.paint(colDim, line)
	}
	if filter != "" {
		lowLine := strings.ToLower(line)
		lowFilt := strings.ToLower(filter)
		if idx := strings.Index(lowLine, lowFilt); idx >= 0 {
			end := idx + len(filter)
			return line[:idx] + u.paint(colAmber+colBold, line[idx:end]) + line[end:]
		}
	}
	// Highlight component name for fast scanning.
	if strings.HasPrefix(trimmed, `{"ecosystem":`) {
		const marker = `"name": "`
		if idx := strings.Index(line, marker); idx >= 0 {
			start := idx + len(marker)
			if end := strings.Index(line[start:], `"`); end >= 0 {
				return u.paint(colDim, line[:start]) + u.paint(colBold, line[start:start+end]) + u.paint(colDim, line[start+end:])
			}
		}
		return u.paint(colDim, line)
	}
	// Highlight top-level JSON keys in cyan.
	if strings.HasPrefix(trimmed, `"`) {
		if colon := strings.Index(line, `": `); colon > 0 {
			return u.paint(colCyan, line[:colon+1]) + line[colon+1:]
		}
	}
	return u.paint(colDim, line)
}

func sampleRows(rows []Row, n int) string {
	var parts []string
	for i := 0; i < len(rows) && i < n; i++ {
		s := rows[i].Identity()
		if rows[i].Version != "" {
			s += " " + rows[i].Version
		}
		parts = append(parts, s)
	}
	if len(rows) > n {
		parts = append(parts, fmt.Sprintf("+%s more", thousands(len(rows)-n)))
	}
	return strings.Join(parts, ", ")
}

func (u *termUI) renderPreviewSummary(proj Projection, reviewable []heldChoice) {
	fmt.Fprintln(u.out)
	fmt.Fprintln(u.out, u.paint(colBold, "Local preview — offline, nothing sent, not signed in"))
	if len(proj.Rows) == 0 {
		fmt.Fprintf(u.out, "  %s %s packages would be sent\n",
			u.paint(colAmber, "!"),
			u.paint(colBold, "0"))
	} else {
		fmt.Fprintf(u.out, "  %s %s %s would be sent (%s)\n",
			u.paint(colGreen+colBold, u.markOK()),
			u.paint(colBold, thousands(len(proj.Rows))),
			pluralWord(len(proj.Rows), "package", "packages"),
			sampleRows(proj.Rows, 3))
	}
	u.renderOmittedBreakdown(proj, reviewable)
}
