package collect

import (
	"fmt"
	"unicode/utf8"
)

type menuItem struct {
	id      string
	label   string
	hint    string
	hintCol string // optional ANSI color for hint; defaults to colDim
	submenu bool   // when true, selecting collapses cleanly in-place without printing a ✓ summary line
}

func truncateRunes(s string, maxCols int) string {
	if maxCols <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= maxCols {
		return s
	}
	if maxCols == 1 {
		return "…"
	}
	return string(r[:maxCols-1]) + "…"
}

// fitLabelHint fits prefix + label + "  " + hint within maxCols visible runes
// (before ANSI coloring) so menu rows never wrap and cursor-up redraw/collapse
// stays exact on narrow terminals.
func fitLabelHint(prefixCols int, label, hint string, maxCols int) (string, string) {
	if maxCols <= 0 {
		maxCols = 80
	}
	avail := maxCols - prefixCols
	if avail <= 4 {
		return truncateRunes(label, max(avail, 1)), ""
	}
	lLen := utf8.RuneCountInString(label)
	if lLen >= avail {
		return truncateRunes(label, avail), ""
	}
	if hint == "" {
		return label, ""
	}
	rem := avail - lLen - 2
	if rem < 4 {
		return label, ""
	}
	return label, truncateRunes(hint, rem)
}

func (u *termUI) lineBudget() int {
	if u.width > 10 {
		return u.width - 1
	}
	return 79
}

// collapseBlock erases n printed lines above the cursor and prints one clean
// summary line (or nothing when summary is empty) so terminal history stays uncluttered.
func (u *termUI) collapseBlock(lines int, summary string) {
	if !u.deco || lines <= 0 {
		return
	}
	fmt.Fprintf(u.out, "\x1b[%dA\x1b[J", lines)
	if summary != "" {
		fmt.Fprintln(u.out, summary)
	}
}

// chooseMenu renders an in-place arrow-key menu and returns the chosen item ID,
// or "" when the user presses ←/Esc/q. →/Enter selects the highlighted item.
// When decorated, unselected options collapse away on selection/cancel so
// terminal history reads cleanly.
func (u *termUI) chooseMenu(title, subtitle string, items []menuItem) (string, error) {
	return u.chooseMenuOpts(title, subtitle, items, "", true)
}

// chooseMenuAt is like chooseMenu but starts the cursor on defaultID if present.
func (u *termUI) chooseMenuAt(title, subtitle string, items []menuItem, defaultID string) (string, error) {
	return u.chooseMenuOpts(title, subtitle, items, defaultID, true)
}

func (u *termUI) menuWindowSize(totalItems, headerLines int) int {
	const maxMenuWindow = 14
	if totalItems <= 0 {
		return 0
	}
	capWin := maxMenuWindow
	if u.height > 0 {
		// Total printed lines without footer = 1 (leading blank) + headerLines + totalItems.
		if totalItems <= maxMenuWindow && 1+headerLines+totalItems <= u.height {
			return totalItems
		}
		// Reserve 1 leading blank + headerLines + 1 footer line so the entire
		// menu (header, highlighted row, and footer) fits inside u.height rows.
		avail := u.height - headerLines - 2
		if avail < 1 {
			avail = 1
		}
		if avail < capWin {
			capWin = avail
		}
	}
	return min(totalItems, capWin)
}

func (u *termUI) chooseMenuOpts(title, subtitle string, items []menuItem, defaultID string, allowLeftBack bool) (string, error) {
	if len(items) == 0 {
		return "", nil
	}
	u.enterRaw()
	defer u.exitRaw()
	if u.deco {
		fmt.Fprint(u.out, hideCur)
		defer fmt.Fprint(u.out, showCur)
	}
	budget := u.lineBudget()
	headerLines := 3 // title + key-hint + blank
	fmt.Fprintln(u.out)
	fmt.Fprintln(u.out, u.paint(colBold, truncateRunes(title, budget)))
	if subtitle != "" {
		fmt.Fprintln(u.out, u.paint(colDim, truncateRunes(subtitle, budget)))
		headerLines++
	}
	navHint := "  ↑/↓ move · →/Enter select · ←/q back"
	if !allowLeftBack {
		navHint = "  ↑/↓ move · →/Enter select · q quit"
	}
	fmt.Fprintln(u.out, u.paint(colDim, truncateRunes(navHint, budget)))
	fmt.Fprintln(u.out)

	winSize := u.menuWindowSize(len(items), headerLines)
	sel := 0
	if defaultID != "" {
		for i, it := range items {
			if it.id == defaultID {
				sel = i
				break
			}
		}
	}
	top := 0
	if sel >= winSize {
		top = sel - winSize + 1
	}
	hasFooter := len(items) > winSize
	renderedLines := winSize
	if hasFooter {
		renderedLines++
	}
	totalLines := headerLines + renderedLines
	draw := func(first bool) {
		if !first && u.deco {
			fmt.Fprintf(u.out, "\x1b[%dA", renderedLines)
		}
		if sel < top {
			top = sel
		}
		if sel >= top+winSize {
			top = sel - winSize + 1
		}
		for i := top; i < top+winSize; i++ {
			it := items[i]
			if u.deco {
				fmt.Fprint(u.out, clearLn)
			}
			lbl, hnt := it.label, it.hint
			if u.deco {
				lbl, hnt = fitLabelHint(4, lbl, hnt, budget)
			}
			hint := ""
			if hnt != "" {
				hc := it.hintCol
				if hc == "" {
					hc = colDim
				}
				hint = "  " + u.paint(hc, hnt)
			}
			if i == sel {
				fmt.Fprintf(u.out, "  %s %s%s\n", u.paint(colGreen+colBold, u.markArrow()), u.paint(colBold, lbl), hint)
			} else {
				fmt.Fprintf(u.out, "    %s%s\n", lbl, hint)
			}
		}
		if hasFooter {
			if u.deco {
				fmt.Fprint(u.out, clearLn)
			}
			fmt.Fprintf(u.out, "    %s\n", u.paint(colDim, fmt.Sprintf("showing %d–%d of %d", top+1, top+winSize, len(items))))
		}
	}
	draw(true)
	for {
		ev, err := u.readKey()
		if err != nil {
			return "", err
		}
		switch ev.kind {
		case keyAbort:
			u.collapseBlock(totalLines+1, "")
			return "", errAbort
		case keyBack:
			u.collapseBlock(totalLines+1, "")
			return "", nil
		case keyLeft:
			if allowLeftBack {
				u.collapseBlock(totalLines+1, "")
				return "", nil
			}
		case keyUp:
			sel = (sel - 1 + len(items)) % len(items)
			draw(false)
		case keyDown:
			sel = (sel + 1) % len(items)
			draw(false)
		case keyPgUp:
			sel = max(sel-winSize, 0)
			draw(false)
		case keyPgDn:
			sel = min(sel+winSize, len(items)-1)
			draw(false)
		case keyEnter, keyRight:
			chosen := items[sel]
			if chosen.submenu || chosen.id == "back" {
				u.collapseBlock(totalLines+1, "")
			} else {
				lbl, _ := fitLabelHint(2+utf8.RuneCountInString(title)+2, chosen.label, "", budget)
				summary := fmt.Sprintf("%s %s  %s", u.paint(colGreen+colBold, u.markOK()), u.paint(colDim, title), u.paint(colBold, lbl))
				u.collapseBlock(totalLines, summary)
			}
			return chosen.id, nil
		case keyRune:
			switch ev.r {
			case 'k', 'K':
				sel = (sel - 1 + len(items)) % len(items)
				draw(false)
			case 'j', 'J':
				sel = (sel + 1) % len(items)
				draw(false)
			case 'q', 'Q':
				u.collapseBlock(totalLines+1, "")
				return "", nil
			}
		}
	}
}

type multiItem struct {
	id       string
	label    string
	hint     string
	hintCol  string
	selected bool
	disabled bool
}

// chooseMulti renders a windowed arrow-key multi-select checklist (↑/↓ move,
// Space toggle, a select all enabled, n select none, →/Enter confirm, ←/q back).
// Returns the selected item IDs in list order and confirmed=true on confirm.
func (u *termUI) chooseMulti(title, subtitle string, items []multiItem) ([]string, bool, error) {
	if len(items) == 0 {
		return nil, false, nil
	}
	u.enterRaw()
	defer u.exitRaw()
	if u.deco {
		fmt.Fprint(u.out, hideCur)
		defer fmt.Fprint(u.out, showCur)
	}
	budget := u.lineBudget()
	headerLines := 3
	fmt.Fprintln(u.out)
	fmt.Fprintln(u.out, u.paint(colBold, truncateRunes(title, budget)))
	if subtitle != "" {
		fmt.Fprintln(u.out, u.paint(colDim, truncateRunes(subtitle, budget)))
		headerLines++
	}
	fmt.Fprintln(u.out, u.paint(colDim, truncateRunes("  ↑/↓ move · Space toggle · a all · n none · →/Enter confirm · ←/q back", budget)))
	fmt.Fprintln(u.out)

	selected := make([]bool, len(items))
	enabledCount := 0
	firstEnabled := -1
	for i, it := range items {
		if !it.disabled {
			enabledCount++
			if firstEnabled < 0 {
				firstEnabled = i
			}
			selected[i] = it.selected
		}
	}

	// Reserve 1 persistent footer line for live selection count & scroll window.
	winSize := u.menuWindowSize(len(items), headerLines+1)
	sel := 0
	if firstEnabled >= 0 {
		sel = firstEnabled
	}
	top := 0
	if sel >= winSize {
		top = sel - winSize + 1
	}
	renderedLines := winSize + 1
	totalLines := headerLines + renderedLines
	emptyWarn := false

	countSelected := func() int {
		n := 0
		for i, ok := range selected {
			if ok && !items[i].disabled {
				n++
			}
		}
		return n
	}

	draw := func(first bool) {
		if !first && u.deco {
			fmt.Fprintf(u.out, "\x1b[%dA", renderedLines)
		}
		if sel < top {
			top = sel
		}
		if sel >= top+winSize {
			top = sel - winSize + 1
		}
		for i := top; i < top+winSize; i++ {
			if u.deco {
				fmt.Fprint(u.out, clearLn)
			}
			it := items[i]
			var box string
			switch {
			case it.disabled:
				if u.utf {
					box = u.paint(colDim, "[–]")
				} else {
					box = u.paint(colDim, "[-]")
				}
			case selected[i]:
				box = u.paint(colGreen+colBold, "[x]")
			default:
				box = u.paint(colDim, "[ ]")
			}
			lbl, hnt := it.label, it.hint
			if u.deco {
				lbl, hnt = fitLabelHint(8, lbl, hnt, budget)
			}
			hint := ""
			if hnt != "" {
				hc := it.hintCol
				if hc == "" || it.disabled {
					hc = colDim
				}
				hint = "  " + u.paint(hc, hnt)
			}
			if it.disabled {
				lbl = u.paint(colDim, lbl)
			} else if i == sel {
				lbl = u.paint(colBold, lbl)
			}
			if i == sel {
				fmt.Fprintf(u.out, "  %s %s %s%s\n", u.paint(colGreen+colBold, u.markArrow()), box, lbl, hint)
			} else {
				fmt.Fprintf(u.out, "    %s %s%s\n", box, lbl, hint)
			}
		}
		if u.deco {
			fmt.Fprint(u.out, clearLn)
		}
		if emptyWarn {
			msg := "Select at least 1 item (Space or a), or ←/q to go back"
			if enabledCount == 0 {
				msg = "No selectable items — press ←/q to go back"
			}
			fmt.Fprintf(u.out, "    %s\n", u.paint(colAmber, truncateRunes(msg, max(budget-4, 10))))
		} else {
			footer := fmt.Sprintf("%d of %d selected", countSelected(), enabledCount)
			if len(items) > winSize {
				footer += fmt.Sprintf(" · showing %d–%d of %d", top+1, top+winSize, len(items))
			}
			fmt.Fprintf(u.out, "    %s\n", u.paint(colDim, truncateRunes(footer, max(budget-4, 10))))
		}
	}

	draw(true)
	for {
		ev, rerr := u.readKey()
		if rerr != nil {
			return nil, false, rerr
		}
		switch ev.kind {
		case keyAbort:
			u.collapseBlock(totalLines+1, "")
			return nil, false, errAbort
		case keyBack, keyLeft:
			u.collapseBlock(totalLines+1, "")
			return nil, false, nil
		case keyUp:
			sel = (sel - 1 + len(items)) % len(items)
			draw(false)
		case keyDown:
			sel = (sel + 1) % len(items)
			draw(false)
		case keyPgUp:
			sel = max(sel-winSize, 0)
			draw(false)
		case keyPgDn:
			sel = min(sel+winSize, len(items)-1)
			draw(false)
		case keySpace:
			if !items[sel].disabled {
				selected[sel] = !selected[sel]
				emptyWarn = false
				draw(false)
			}
		case keyEnter, keyRight:
			var ids []string
			var lastLabel string
			for i, ok := range selected {
				if ok && !items[i].disabled {
					ids = append(ids, items[i].id)
					lastLabel = items[i].label
				}
			}
			if len(ids) == 0 {
				emptyWarn = true
				draw(false)
				continue
			}
			var summaryVal string
			switch {
			case len(ids) == 1:
				summaryVal, _ = fitLabelHint(2+utf8.RuneCountInString(title)+2, lastLabel, "", budget)
			case len(ids) == enabledCount && enabledCount == len(items):
				summaryVal = fmt.Sprintf("all %d selected", len(ids))
			default:
				summaryVal = fmt.Sprintf("%d of %d selected", len(ids), enabledCount)
			}
			summary := fmt.Sprintf("%s %s  %s", u.paint(colGreen+colBold, u.markOK()), u.paint(colDim, title), u.paint(colBold, summaryVal))
			u.collapseBlock(totalLines, summary)
			return ids, true, nil
		case keyRune:
			switch ev.r {
			case 'k', 'K':
				sel = (sel - 1 + len(items)) % len(items)
				draw(false)
			case 'j', 'J':
				sel = (sel + 1) % len(items)
				draw(false)
			case 'a', 'A':
				for i := range selected {
					if !items[i].disabled {
						selected[i] = true
					}
				}
				emptyWarn = false
				draw(false)
			case 'n', 'N':
				for i := range selected {
					selected[i] = false
				}
				emptyWarn = false
				draw(false)
			case 'q', 'Q':
				u.collapseBlock(totalLines+1, "")
				return nil, false, nil
			}
		}
	}
}
