package collect

import (
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// The display of `patkp collect` provides numbered steps and a spinner with elapsed seconds
// on a step that can take more than a second, ✓ ✗ ! endings, a summary and
// an exact Next command. Colour and animation only when standard output is
// a terminal, NO_COLOR is unset, TERM is set and not "dumb", and neither
// --plain nor --scheduled is given. Otherwise the same words are printed
// as plain lines, with "ok", "x" and "!" for the three marks, and no
// control code ever reaches a file, a pipe, cron or a CI log. The shell
// helper, scripts/patchkeep-inventory.sh, prints the same shapes.

// Env is what the display reads from the environment.
type Env struct {
	Lookup    func(string) (string, bool)
	Terminal  bool   // standard output is a terminal
	VT        bool   // output handle supports VT/ANSI sequences even when TERM is unset (Windows console)
	RestoreVT func() // optional idempotent cleanup callback restoring Windows console output mode
}

// Cleanup restores any console output mode modified by OSEnv. Safe to call multiple times.
func (e *Env) Cleanup() {
	if e != nil && e.RestoreVT != nil {
		fn := e.RestoreVT
		e.RestoreVT = nil
		fn()
	}
}

// OSEnv reads the process environment and standard output. On Windows consoles
// it enables VT output processing only when NO_COLOR is unset and TERM is not
// "dumb", returning a RestoreVT callback for cleanup.
func OSEnv() Env {
	term := IsTerminal(os.Stdout)
	vt := false
	var restoreVT func()
	if term {
		_, noColor := os.LookupEnv("NO_COLOR")
		tval, tset := os.LookupEnv("TERM")
		if !noColor && (!tset || (tval != "" && tval != "dumb")) {
			restoreVT, vt = enableVTOutput(os.Stdout)
		}
	}
	return Env{Lookup: os.LookupEnv, Terminal: term, VT: vt, RestoreVT: restoreVT}
}

// Decorate applies the rule above. On Windows consoles where VT output
// processing is enabled, decoration is active even when TERM is unset.
func Decorate(env Env, plain bool) bool {
	if plain || !env.Terminal || env.Lookup == nil {
		return false
	}
	if _, set := env.Lookup("NO_COLOR"); set {
		return false
	}
	term, set := env.Lookup("TERM")
	if set {
		return term != "" && term != "dumb"
	}
	return env.VT
}

// utf8Locale reports whether the owner's locale can show ✓ and the
// braille spinner; otherwise the marks stay ASCII even when decorated.
func utf8Locale(env Env) bool {
	if env.Lookup == nil {
		return false
	}
	for _, k := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		if v, ok := env.Lookup(k); ok && v != "" {
			v = strings.ToLower(v)
			return strings.Contains(v, "utf-8") || strings.Contains(v, "utf8")
		}
	}
	// macOS Terminal and most others are UTF-8 without saying so.
	return true
}

// Width is the terminal's columns: COLUMNS when set, else the terminal's
// own size, else 80; never under 40 or over 160.
func Width(env Env, f *os.File) int {
	w := 0
	if env.Lookup != nil {
		if v, ok := env.Lookup("COLUMNS"); ok {
			w, _ = strconv.Atoi(v)
		}
	}
	if w <= 0 && f != nil {
		w = termWidth(f)
	}
	if w <= 0 {
		w = 80
	}
	return min(max(w, 40), 160)
}

// Height returns the terminal's visible row count (from LINES or the terminal
// window), or 0 when unknown.
func Height(env Env, f *os.File) int {
	h := 0
	if env.Lookup != nil {
		if v, ok := env.Lookup("LINES"); ok {
			h, _ = strconv.Atoi(v)
		}
	}
	if h <= 0 && f != nil {
		h = termHeight(f)
	}
	if h <= 0 {
		return 0
	}
	return h
}

const (
	colRed   = "\x1b[31m"
	colGreen = "\x1b[32m"
	colAmber = "\x1b[33m"
	colBold  = "\x1b[1m"
	colDim   = "\x1b[2m"
	colOff   = "\x1b[0m"
	hideCur  = "\x1b[?25l"
	showCur  = "\x1b[?25h"
	clearLn  = "\r\x1b[K"
)

// display writes one run's story. Its zero value is not usable; see
// newDisplay.
type display struct {
	w      io.Writer
	deco   bool
	utf    bool
	width  int
	mu     sync.Mutex
	spin   chan struct{}
	done   chan struct{}
	steps  int
	step   int
	clock  func() time.Time
	ticker time.Duration
}

func newDisplay(w io.Writer, deco, utf bool, width int) *display {
	if width <= 0 {
		width = 80
	}
	return &display{w: w, deco: deco, utf: utf && deco, width: width, clock: time.Now, ticker: 100 * time.Millisecond}
}

// plainDisplay is the undecorated display at 80 columns.
func plainDisplay(w io.Writer) *display { return newDisplay(w, false, false, 80) }

func (d *display) paint(col, s string) string {
	if !d.deco {
		return s
	}
	return col + s + colOff
}

// Mark words: the plain equivalents of ✓ ✗ !.
const (
	markOK   = "ok"
	markFail = "x"
	markNote = "!"
)

func (d *display) mark(kind string) string {
	switch kind {
	case markOK:
		if d.utf {
			return d.paint(colGreen, "✓")
		}
		return d.paint(colGreen, "ok")
	case markFail:
		if d.utf {
			return d.paint(colRed, "✗")
		}
		return d.paint(colRed, "x")
	default:
		return d.paint(colAmber, "!")
	}
}

// Title is the first line: what runs, and for which folder.
func (d *display) Title(what, where string) {
	d.stopSpin()
	line := "PatchKeep " + what
	if where != "" {
		line += " · " + d.fit(where, d.width-len(line)-4)
	}
	fmt.Fprintln(d.w, d.paint(colBold, line))
	fmt.Fprintln(d.w)
}

// Steps sets how many steps the story has.
func (d *display) Steps(n int) { d.steps, d.step = n, 0 }

// Step starts the next numbered step: " 2/5 Reading the lockfile   offline".
func (d *display) Step(name, note string) {
	d.stopSpin()
	d.step++
	head := fmt.Sprintf(" %d/%d  %s", d.step, d.steps, name)
	if note != "" {
		pad := 37 - utf8.RuneCountInString(head)
		if pad < 2 {
			pad = 2
		}
		room := d.width - utf8.RuneCountInString(head) - pad
		if room < 12 {
			// Too narrow for a column: the note goes on the next line.
			fmt.Fprintln(d.w, head)
			fmt.Fprintln(d.w, "      "+d.paint(colDim, d.fit(note, d.width-6)))
			return
		}
		head += strings.Repeat(" ", pad) + d.paint(colDim, d.fit(note, room))
	}
	fmt.Fprintln(d.w, head)
}

// line prints one result line under a step, wrapped to the width with the
// continuation indented under the text.
func (d *display) line(kind, text string) {
	d.stopSpin()
	// The mark takes two columns and a space whatever it is ("✓  ",
	// "ok ", "x  ", "!  "), so wrapped lines line up the same in both
	// modes.
	w := utf8.RuneCountInString(markWord(kind, d.utf))
	prefix := "      " + d.mark(kind) + strings.Repeat(" ", 3-w)
	plainLen := 9
	// One column spare: a line as wide as the terminal can wrap by itself.
	for i, l := range wrap(text, d.width-plainLen-1) {
		if i == 0 {
			fmt.Fprintln(d.w, prefix+l)
		} else {
			fmt.Fprintln(d.w, strings.Repeat(" ", plainLen)+l)
		}
	}
}

func markWord(kind string, utf bool) string {
	if utf {
		return "x" // one column, like ✓ ✗ !
	}
	return kind
}

func (d *display) OK(format string, a ...any)   { d.line(markOK, fmt.Sprintf(format, a...)) }
func (d *display) Fail(format string, a ...any) { d.line(markFail, fmt.Sprintf(format, a...)) }
func (d *display) Note(format string, a ...any) { d.line(markNote, fmt.Sprintf(format, a...)) }

// Text prints an unmarked line under a step, or a paragraph at the margin.
func (d *display) Text(indent int, text string) {
	d.stopSpin()
	for _, l := range wrap(text, d.width-indent-1) {
		fmt.Fprintln(d.w, strings.Repeat(" ", indent)+l)
	}
}

// Blank prints an empty line.
func (d *display) Blank() { d.stopSpin(); fmt.Fprintln(d.w) }

// Field prints one summary line: " To send      1,279 packages".
func (d *display) Field(label, value string) {
	d.stopSpin()
	head := " " + label
	pad := 14 - utf8.RuneCountInString(head)
	if pad < 2 {
		pad = 2
	}
	indent := utf8.RuneCountInString(head) + pad
	for i, l := range wrap(value, d.width-indent-1) {
		if i == 0 {
			fmt.Fprintln(d.w, d.paint(colBold, head)+strings.Repeat(" ", pad)+l)
		} else {
			fmt.Fprintln(d.w, strings.Repeat(" ", indent)+l)
		}
	}
}

// Next prints the exact next step: a sentence, then each command whole,
// never cut. A command longer than the width is broken before an option
// with " \" so it still pastes as one command.
func (d *display) Next(steps ...nextStep) {
	d.stopSpin()
	fmt.Fprintln(d.w)
	for i, s := range steps {
		label := "        "
		if i == 0 {
			label = d.paint(colBold, " Next") + "   "
		}
		for j, l := range wrap(s.say, d.width-9) {
			if j == 0 {
				fmt.Fprintln(d.w, label+l)
			} else {
				fmt.Fprintln(d.w, "        "+l)
			}
		}
		for _, c := range s.cmds {
			for _, l := range breakCommand(c, d.width-10) {
				fmt.Fprintln(d.w, "          "+l)
			}
		}
	}
}

type nextStep struct {
	say  string
	cmds [][]string
}

// Spin shows "⠹ label … 4s" on the current line until the next output or
// stop. It draws only when decorated; the cursor is hidden while it runs
// and shown again by stop, which a signal handler may also call.
func (d *display) Spin(label string) (stop func()) {
	if !d.deco {
		return func() {}
	}
	d.stopSpin()
	frames := []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
	if !d.utf {
		frames = []string{"|", "/", "-", "\\"}
	}
	d.mu.Lock()
	d.spin, d.done = make(chan struct{}), make(chan struct{})
	spin, done := d.spin, d.done
	d.mu.Unlock()
	start := d.clock()
	fmt.Fprint(d.w, hideCur)
	go func() {
		defer close(done)
		t := time.NewTicker(d.ticker)
		defer t.Stop()
		for i := 0; ; i++ {
			s := int(d.clock().Sub(start).Seconds())
			fmt.Fprintf(d.w, "%s      %s %s … %ds", clearLn, d.paint(colAmber, frames[i%len(frames)]), d.fit(label, d.width-16), s)
			select {
			case <-spin:
				fmt.Fprint(d.w, clearLn+showCur)
				return
			case <-t.C:
			}
		}
	}()
	return d.stopSpin
}

func (d *display) stopSpin() {
	d.mu.Lock()
	spin, done := d.spin, d.done
	d.spin, d.done = nil, nil
	d.mu.Unlock()
	if spin != nil {
		close(spin)
		<-done
	}
}

// Restore leaves the terminal as it was: no spinner, cursor visible. Safe
// to call more than once and from a signal path.
func (d *display) Restore() {
	d.stopSpin()
	if d.deco {
		fmt.Fprint(d.w, showCur)
	}
}

// fit shortens s to n columns by cutting its middle: a path keeps its
// start and its end (~/.patchkeep/…/inventory.json).
func (d *display) fit(s string, n int) string { return fitMiddle(s, n) }

func fitMiddle(s string, n int) string {
	r := []rune(s)
	if n < 5 || len(r) <= n {
		return s
	}
	head := (n - 1) / 2
	tail := n - 1 - head
	return string(r[:head]) + "…" + string(r[len(r)-tail:])
}

// wrap breaks text at spaces into lines of at most n columns; a word
// longer than n stays whole on its own line.
func wrap(text string, n int) []string {
	if n < 20 {
		n = 20
	}
	var lines []string
	for _, para := range strings.Split(text, "\n") {
		cur := ""
		for _, w := range strings.Fields(para) {
			switch {
			case cur == "":
				cur = w
			case utf8.RuneCountInString(cur)+1+utf8.RuneCountInString(w) <= n:
				cur += " " + w
			default:
				lines = append(lines, cur)
				cur = w
			}
		}
		lines = append(lines, cur)
	}
	return lines
}

// breakCommand quotes each word for the current OS shell. On POSIX shells,
// commands wider than n break before each option ("--name") with " \". On
// Windows PowerShell, quoted executables use the "&" call operator and the
// command stays on a single paste-safe line (no POSIX "\" continuations).
func breakCommand(words []string, n int) []string {
	return breakCommandForOS(runtime.GOOS, words, n)
}

func breakCommandForOS(goos string, words []string, n int) []string {
	if len(words) == 0 {
		return nil
	}
	if goos == "windows" {
		return []string{formatCommandForOS("windows", words)}
	}
	q := make([]string, len(words))
	for i, w := range words {
		q[i] = shellQuote(w)
	}
	whole := strings.Join(q, " ")
	if utf8.RuneCountInString(whole) <= n {
		return []string{whole}
	}
	var lines []string
	cur := ""
	for i, w := range q {
		if i > 0 && strings.HasPrefix(words[i], "--") && cur != "" {
			lines = append(lines, cur+" \\")
			cur = "  " + w
			continue
		}
		if cur == "" {
			cur = w
		} else {
			cur += " " + w
		}
	}
	return append(lines, cur)
}

// formatCommandForOS formats a single-line pasteable command for goos.
func formatCommandForOS(goos string, words []string) string {
	if len(words) == 0 {
		return ""
	}
	q := make([]string, len(words))
	for i, w := range words {
		q[i] = shellQuoteForOS(goos, w)
	}
	if goos == "windows" && strings.HasPrefix(q[0], "'") {
		q[0] = "& " + q[0]
	}
	return strings.Join(q, " ")
}

// shellQuoteForOS quotes a single argument for PowerShell (on windows) or POSIX
// sh/bash/zsh (elsewhere). PowerShell treats '@', ',', '%', '--', and Unicode
// single-quote variants (\u2018..\u201B) specially, so they are quoted/escaped.
func shellQuoteForOS(goos, s string) string {
	if goos == "windows" {
		if s != "" && s != "--" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_./:=+-") == "" {
			return s
		}
		repl := strings.NewReplacer(
			"'", "''",
			"\u2018", "\u2018\u2018",
			"\u2019", "\u2019\u2019",
			"\u201A", "\u201A\u201A",
			"\u201B", "\u201B\u201B",
		)
		return "'" + repl.Replace(s) + "'"
	}
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_./:=@%+,-") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// shellQuote: a word as the owner can paste it into zsh, bash or sh;
// single-quoted only when it holds a character a shell reads specially.
func shellQuote(s string) string {
	return shellQuoteForOS("unix", s)
}

// thousands writes n with comma separators: 1,284.
func thousands(n int) string {
	s := strconv.Itoa(n)
	if n < 0 {
		return "-" + thousands(-n)
	}
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// sample lists up to limit items, then "+N more".
func sample(items []string, limit int) string {
	if len(items) <= limit {
		return strings.Join(items, ", ")
	}
	return strings.Join(items[:limit], ", ") + ", +" + thousands(len(items)-limit) + " more"
}

func pluralWord(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// plural: "1 package", "2 packages".
func plural(n int, one, many string) string {
	return thousands(n) + " " + pluralWord(n, one, many)
}
