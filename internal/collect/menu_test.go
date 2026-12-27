package collect

import (
	"io"
	"regexp"
	"strings"
	"testing"
	"testing/iotest"
	"unicode/utf8"
)

func TestMenuInterruptedReadRestoresTerminal(t *testing.T) {
	var out strings.Builder
	restored := 0
	// Interrupt a bracketed paste partway through an escape sequence.
	ui := &termUI{
		in:  io.MultiReader(strings.NewReader("\x1b[200~\r\x1b["), iotest.ErrReader(io.ErrUnexpectedEOF)),
		out: &out, width: 40, deco: true,
		rawActive: true, rawRestore: func() { restored++ },
	}
	got, err := ui.chooseMenu("Pick", "", []menuItem{{id: "one", label: "One"}})
	if got != "" || err != io.ErrUnexpectedEOF {
		t.Fatalf("interrupted menu returned %q, %v", got, err)
	}
	if restored != 1 || ui.rawActive || ui.rawRestore != nil || ui.inPaste || !strings.HasSuffix(out.String(), showCur+pasteOff) {
		t.Fatalf("terminal was not restored on read failure: restores=%d output=%q", restored, out.String())
	}
	ui.cleanup()
	if restored != 1 || !strings.HasSuffix(out.String(), pasteOff+showCur+colOff) {
		t.Fatalf("unexpected final cleanup: restores=%d output=%q", restored, out.String())
	}
}

func TestMenuNarrowRedraw(t *testing.T) {
	var out strings.Builder
	ui := &termUI{
		in: strings.NewReader("\x1b[B\x1b[B\r"), out: &out,
		width: 24, height: 7, deco: true, utf: true,
	}
	items := []menuItem{
		{id: "first", label: "First", hint: strings.Repeat("a", 40)},
		{id: "second", label: strings.Repeat("b", 40)},
		{id: "third", label: "Third"},
		{id: "fourth", label: "Fourth"},
	}
	got, err := ui.chooseMenu("Pick", "", items)
	if err != nil || got != "third" {
		t.Fatalf("narrow menu returned %q, %v", got, err)
	}
	// Two rows plus a footer redraw twice, then collapse with three header lines.
	rendered := out.String()
	if strings.Count(rendered, "\x1b[3A") != 2 || !strings.Contains(rendered, "showing 2–3 of 4") || !strings.Contains(rendered, "\x1b[6A\x1b[J") {
		t.Fatalf("unexpected window redraw: %q", rendered)
	}
	plain := regexp.MustCompile("\x1b\\[[?0-9;]*[a-zA-Z]|\r").ReplaceAllString(rendered, "")
	for _, line := range strings.Split(plain, "\n") {
		if utf8.RuneCountInString(line) >= ui.width {
			t.Fatalf("menu row risks wrapping at %d columns: %q", ui.width, line)
		}
	}
}
