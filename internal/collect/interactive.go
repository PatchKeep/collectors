package collect

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/PatchKeep/collectors/internal/container"
	"github.com/PatchKeep/collectors/scripts"
)

// Interactive runs the guided, keyboard-navigated PatchKeep CLI:
// connect a source via browser pairing, pick a target, watch live scanning
// progress, toggle held names between Keep local and Track with the keyboard,
// review, confirm and send. Zero external dependencies.
func Interactive(ctx context.Context, in *os.File, out, errOut io.Writer, env Env) int {
	return InteractiveWithSource(ctx, in, out, errOut, env, "")
}

// InteractiveWithSource runs the interactive CLI targeted at a specific source
// ID or >= 8-hex-char prefix. When rawSource is empty it behaves
// identically to Interactive.
func InteractiveWithSource(ctx context.Context, in *os.File, out, errOut io.Writer, env Env, rawSource string) int {
	defer env.Cleanup()
	if rawSource != "" {
		if _, err := parseSourceArg(rawSource); err != nil {
			fmt.Fprintf(errOut, "\n%s %s\n", "x", err.Error())
			return 1
		}
	}
	ui := newTermUI(in, out, env)
	defer ui.cleanup()
	var err error
	if rawSource != "" {
		err = ui.runForSource(ctx, rawSource)
	} else {
		err = ui.run(ctx)
	}
	printRestartHint := func() {
		if _, lpErr := exec.LookPath("patkp"); lpErr != nil {
			exe := self()
			if exe != "" && exe != "patkp" {
				fmt.Fprintf(out, "%s %s\n", ui.paint(colDim, "Run again:"), formatCommandForOS(ui.osName(), []string{exe}))
			}
		}
	}
	if err == nil || errors.Is(err, errExit) {
		if ui.lastRescanCmd != "" {
			fmt.Fprintf(out, "\n%s %s\n", ui.paint(colBold, "Rescan anytime:"), ui.lastRescanCmd)
		}
		printRestartHint()
		return 0
	}
	if errors.Is(err, errAbort) || errors.Is(err, context.Canceled) {
		if ui.lastRescanCmd != "" {
			fmt.Fprintf(out, "\n%s %s\n", ui.paint(colBold, "Rescan anytime:"), ui.lastRescanCmd)
		} else {
			fmt.Fprintln(out, "\nCancelled. Nothing was sent.")
		}
		printRestartHint()
		return 0
	}
	fmt.Fprintf(errOut, "\n%s %s\n", ui.paint(colRed, ui.markX()), err.Error())
	return 1
}

var (
	errAbort = errors.New("aborted")
	errExit  = errors.New("exit")
)

type termUI struct {
	in                           io.Reader
	inBuf                        []byte
	inFile                       *os.File
	escWait                      func(time.Duration) bool // optional test hook for lone-ESC lookahead
	out                          io.Writer
	env                          Env
	deco                         bool
	utf                          bool
	width                        int
	height                       int
	patchkeepDir                 string
	cwd                          string
	rawRestore                   func()
	rawActive                    bool
	inPaste                      bool
	lastRescanCmd                string
	lastEnteredRepo              string
	goos                         string
	homeDir                      string
	launchAgentDir               string
	runLaunchctl                 func(ctx context.Context, args ...string) ([]byte, error)
	systemdUserDir               string
	runSystemctl                 func(ctx context.Context, args ...string) ([]byte, error)
	runPowerShell                func(ctx context.Context, script string) ([]byte, error)
	checkCrontab                 func() bool // optional test hook for crontab binary availability
	checkWSL                     func() bool // optional test hook for WSL detection
	prescanFn                    func(ctx context.Context, cwd string) localPrescan // optional test hook
	connectFn                    func(ctx context.Context) (*localSource, *cliGrantRecord, error)
	afterConfirmedSendBeforeMeta func()                       // optional test hook invoked under spool lock before meta.json save
	preScannedOCI                map[string]*container.Result // in-run cached OCI results for k8s fan-out & rollout digest pick
}

func newTermUI(in *os.File, out io.Writer, env Env) *termUI {
	home, _ := os.UserHomeDir()
	cwd, _ := os.Getwd()
	pkDir := ""
	if home != "" {
		pkDir = filepath.Join(home, ".patkp")
	}
	deco := Decorate(env, false)
	w := Width(env, os.Stdout)
	h := Height(env, os.Stdout)
	return &termUI{
		in:           in,
		inFile:       in,
		out:          out,
		env:          env,
		deco:         deco,
		utf:          utf8Locale(env) && deco,
		width:        w,
		height:       h,
		patchkeepDir: pkDir,
		cwd:          cwd,
	}
}

func (u *termUI) cleanup() {
	u.exitRaw()
	if u.deco {
		fmt.Fprint(u.out, pasteOff+showCur+colOff)
	}
	u.env.Cleanup()
}

const (
	colCyan = "\x1b[36m"
)

func (u *termUI) paint(col, s string) string {
	if !u.deco {
		return s
	}
	return col + s + colOff
}

func (u *termUI) markOK() string {
	if u.utf {
		return "✓"
	}
	return "ok"
}

func (u *termUI) markX() string {
	if u.utf {
		return "✗"
	}
	return "x"
}

func (u *termUI) markArrow() string {
	return ">"
}

func (u *termUI) oscLink(rawURL string) string {
	if !u.deco {
		return rawURL
	}
	// Plain underlined URLs are natively clickable in modern terminals and avoid
	// leaking raw OSC-8 escape sequences (]8;;...) in multiplexers and transcripts.
	return colCyan + "\x1b[4m" + rawURL + colOff
}

func (u *termUI) banner() {
	fmt.Fprintln(u.out)
	fmt.Fprintf(u.out, "%s %s\n", u.paint(colBold, "PatchKeep"), u.paint(colDim, "· interactive collector"))
	rule := strings.Repeat("─", min(u.width-2, 62))
	if !u.utf {
		rule = strings.Repeat("-", min(u.width-2, 62))
	}
	fmt.Fprintln(u.out, u.paint(colDim, rule))
}

type heldChoice struct {
	identity string
	location string // local manifest/file path for display only (never sent)
	reason   string
	track    bool // false = Keep local (safe default), true = Track
}

// reviewHeldNames lets the owner toggle each held package between Keep local
// and Track using arrow keys and Space. Returns confirmed=false on cancel.
func (u *termUI) reviewHeldNames(items []heldChoice) (track []string, keep []string, confirmed bool, err error) {
	if len(items) == 0 {
		return nil, nil, true, nil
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
	fmt.Fprintf(u.out, "%s\n", u.paint(colBold, truncateRunes(fmt.Sprintf("Held / omitted items (%d) — choose what stays local", len(items)), budget)))
	fmt.Fprintln(u.out, u.paint(colDim, truncateRunes("  ↑/↓ move · Space toggle · t track all · a keep all · →/Enter save · ←/q cancel", budget)))
	fmt.Fprintln(u.out)

	// Window height so large lists don't overflow the terminal.
	const maxWindow = 14
	winSize := min(len(items), maxWindow)
	sel := 0
	top := 0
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
			if u.deco {
				fmt.Fprint(u.out, clearLn)
			}
			it := items[i]
			badge := u.paint(colGreen, "[Keep local]")
			if it.track {
				badge = u.paint(colAmber+colBold, "[Track     ]")
			}
			idStr, rsn := fitLabelHint(17, it.identity, it.reason, budget)
			reason := ""
			if rsn != "" {
				reason = "  " + u.paint(colDim, rsn)
			}
			if i == sel {
				fmt.Fprintf(u.out, "  %s %s %s%s\n", u.paint(colGreen+colBold, u.markArrow()), badge, u.paint(colBold, idStr), reason)
			} else {
				fmt.Fprintf(u.out, "    %s %s%s\n", badge, idStr, reason)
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
		ev, rerr := u.readKey()
		if rerr != nil {
			return nil, nil, false, rerr
		}
		switch ev.kind {
		case keyAbort:
			u.collapseBlock(totalLines+1, "")
			return nil, nil, false, errAbort
		case keyBack, keyLeft:
			u.collapseBlock(totalLines+1, "")
			return nil, nil, false, nil
		case keyUp:
			sel = (sel - 1 + len(items)) % len(items)
			draw(false)
		case keyDown:
			sel = (sel + 1) % len(items)
			draw(false)
		case keySpace:
			items[sel].track = !items[sel].track
			draw(false)
		case keyEnter, keyRight:
			for _, it := range items {
				if it.track {
					track = append(track, it.identity)
				} else {
					keep = append(keep, it.identity)
				}
			}
			summary := fmt.Sprintf("%s %s  %s", u.paint(colGreen+colBold, u.markOK()), u.paint(colDim, "Held / omitted items"), u.paint(colBold, fmt.Sprintf("%d tracked, %d kept local", len(track), len(keep))))
			u.collapseBlock(totalLines, summary)
			return track, keep, true, nil
		case keyRune:
			switch ev.r {
			case 'k', 'K':
				sel = (sel - 1 + len(items)) % len(items)
				draw(false)
			case 'j', 'J':
				sel = (sel + 1) % len(items)
				draw(false)
			case 'a', 'A':
				for i := range items {
					items[i].track = false
				}
				draw(false)
			case 't', 'T':
				for i := range items {
					items[i].track = true
				}
				draw(false)
			case 'q', 'Q':
				u.collapseBlock(totalLines+1, "")
				return nil, nil, false, nil
			}
		}
	}
}

// selectTargets lets the owner pick one or more discovered subfolder manifests
// using ↑/↓ and Space. All items start selected.
func (u *termUI) selectTargets(title, subtitle string, targets []discoveredTarget) ([]discoveredTarget, bool, error) {
	if len(targets) == 0 {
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

	selected := make([]bool, len(targets))
	for i := range selected {
		selected[i] = true
	}
	const maxWindow = 14
	winSize := min(len(targets), maxWindow)
	sel := 0
	top := 0
	hasFooter := len(targets) > winSize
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
			if u.deco {
				fmt.Fprint(u.out, clearLn)
			}
			t := targets[i]
			box := u.paint(colDim, "[ ]")
			if selected[i] {
				box = u.paint(colGreen+colBold, "[x]")
			}
			loc := t.RelDir
			if loc == "." {
				loc = ". (root)"
			}
			label := truncateRunes(fmt.Sprintf("%s  (%s · %s)", loc, t.Manifest, stackDisplayLabel(t.Stack)), max(budget-8, 10))
			if i == sel {
				fmt.Fprintf(u.out, "  %s %s %s\n", u.paint(colGreen+colBold, u.markArrow()), box, u.paint(colBold, label))
			} else {
				fmt.Fprintf(u.out, "    %s %s\n", box, label)
			}
		}
		if hasFooter {
			if u.deco {
				fmt.Fprint(u.out, clearLn)
			}
			fmt.Fprintf(u.out, "    %s\n", u.paint(colDim, fmt.Sprintf("showing %d–%d of %d", top+1, top+winSize, len(targets))))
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
			sel = (sel - 1 + len(targets)) % len(targets)
			draw(false)
		case keyDown:
			sel = (sel + 1) % len(targets)
			draw(false)
		case keySpace:
			selected[sel] = !selected[sel]
			draw(false)
		case keyEnter, keyRight:
			var out []discoveredTarget
			for i, ok := range selected {
				if ok {
					out = append(out, targets[i])
				}
			}
			if len(out) == 0 {
				continue
			}
			summary := fmt.Sprintf("%s %s  %s", u.paint(colGreen+colBold, u.markOK()), u.paint(colDim, title), u.paint(colBold, fmt.Sprintf("%d selected", len(out))))
			u.collapseBlock(totalLines, summary)
			return out, true, nil
		case keyRune:
			switch ev.r {
			case 'k', 'K':
				sel = (sel - 1 + len(targets)) % len(targets)
				draw(false)
			case 'j', 'J':
				sel = (sel + 1) % len(targets)
				draw(false)
			case 'a', 'A':
				for i := range selected {
					selected[i] = true
				}
				draw(false)
			case 'n', 'N':
				for i := range selected {
					selected[i] = false
				}
				draw(false)
			case 'q', 'Q':
				u.collapseBlock(totalLines+1, "")
				return nil, false, nil
			}
		}
	}
}

// promptLine asks for a single line of text with an optional default value.
func (u *termUI) promptLine(label, def string) (string, bool, error) {
	return u.promptLineWith(label, def, false)
}

// promptPathLine asks for a filesystem path with optional default value and
// Tab path completion.
func (u *termUI) promptPathLine(label, def string) (string, bool, error) {
	return u.promptLineWith(label, def, true)
}

func (u *termUI) promptLineWith(label, def string, pathComplete bool) (string, bool, error) {
	u.enterRaw()
	defer u.exitRaw()
	hint := ""
	if def != "" {
		hint = " " + u.paint(colDim, "["+def+"]")
	}
	printPrompt := func() {
		fmt.Fprintf(u.out, "\n%s%s: ", u.paint(colBold, label), hint)
	}
	printPrompt()
	var chars []rune
	for {
		ev, err := u.readKey()
		if err != nil {
			return "", false, err
		}
		switch ev.kind {
		case keyAbort:
			fmt.Fprintln(u.out)
			return "", false, errAbort
		case keyBack:
			fmt.Fprintln(u.out)
			return "", false, nil
		case keyEnter:
			fmt.Fprintln(u.out)
			val := strings.TrimSpace(string(chars))
			if val == "" {
				val = def
			}
			return val, true, nil
		case keyBackspace:
			if len(chars) > 0 {
				chars = chars[:len(chars)-1]
				fmt.Fprint(u.out, "\b \b")
			}
		case keyClearLine:
			for range chars {
				fmt.Fprint(u.out, "\b \b")
			}
			chars = nil
		case keyTab:
			if !pathComplete {
				continue
			}
			cur := string(chars)
			completed, matches := completePathInput(cur, u.cwd, u.homeDir)
			if completed != cur {
				if strings.HasPrefix(completed, cur) {
					added := []rune(completed[len(cur):])
					chars = append(chars, added...)
					fmt.Fprint(u.out, string(added))
				} else {
					for range chars {
						fmt.Fprint(u.out, "\b \b")
					}
					chars = []rune(completed)
					fmt.Fprint(u.out, completed)
				}
			} else if len(matches) > 1 {
				const maxShow = 12
				shown := matches
				more := 0
				if len(shown) > maxShow {
					more = len(shown) - maxShow
					shown = shown[:maxShow]
				}
				fmt.Fprintf(u.out, "\n  %s", u.paint(colDim, strings.Join(shown, "  ")))
				if more > 0 {
					fmt.Fprintf(u.out, "  %s", u.paint(colDim, fmt.Sprintf("… (+%d more)", more)))
				}
				printPrompt()
				fmt.Fprint(u.out, string(chars))
			}
		case keySpace:
			chars = append(chars, ' ')
			fmt.Fprint(u.out, " ")
		case keyRune:
			if ev.r >= 32 {
				chars = append(chars, ev.r)
				fmt.Fprintf(u.out, "%c", ev.r)
			}
		}
	}
}

// completePathInput performs single-level filesystem Tab completion for path
// prompts while preserving "~/" and relative prefixes.
func completePathInput(input, cwd, homeDir string) (string, []string) {
	if homeDir == "" {
		homeDir, _ = os.UserHomeDir()
	}
	if cwd == "" {
		cwd, _ = os.Getwd()
	}
	sep := "/"
	if strings.Contains(input, "\\") && !strings.Contains(input, "/") {
		sep = "\\"
	}
	// Bare "~" completes to "~/".
	if input == "~" && homeDir != "" {
		return "~" + sep, nil
	}
	// Split display directory prefix from basename prefix.
	lastSep := strings.LastIndexAny(input, "/\\")
	dirDisplay := ""
	namePrefix := input
	if lastSep >= 0 {
		dirDisplay = input[:lastSep+1]
		namePrefix = input[lastSep+1:]
	}
	lookupDir := cwd
	if dirDisplay != "" {
		exp := dirDisplay
		if strings.HasPrefix(exp, "~/") || strings.HasPrefix(exp, "~\\") {
			if homeDir != "" {
				exp = filepath.Join(homeDir, exp[2:])
			}
		} else if !filepath.IsAbs(exp) && cwd != "" {
			exp = filepath.Join(cwd, exp)
		}
		lookupDir = filepath.Clean(exp)
	}
	entries, err := os.ReadDir(lookupDir)
	if err != nil {
		return input, nil
	}
	showHidden := strings.HasPrefix(namePrefix, ".")
	var matches []string
	for _, e := range entries {
		name := e.Name()
		if !showHidden && strings.HasPrefix(name, ".") {
			continue
		}
		if !strings.HasPrefix(name, namePrefix) {
			continue
		}
		isDir := e.IsDir()
		if !isDir && e.Type()&os.ModeSymlink != 0 {
			if st, serr := os.Stat(filepath.Join(lookupDir, name)); serr == nil && st.IsDir() {
				isDir = true
			}
		}
		if isDir {
			name += sep
		}
		matches = append(matches, name)
	}
	if len(matches) == 0 {
		return input, nil
	}
	sort.Strings(matches)
	if len(matches) == 1 {
		return dirDisplay + matches[0], matches
	}
	lcp := commonRunePrefix(matches)
	if len(lcp) > len(namePrefix) {
		return dirDisplay + lcp, matches
	}
	return input, matches
}

func commonRunePrefix(list []string) string {
	if len(list) == 0 {
		return ""
	}
	prefix := []rune(list[0])
	for _, s := range list[1:] {
		rs := []rune(s)
		i := 0
		for i < len(prefix) && i < len(rs) && prefix[i] == rs[i] {
			i++
		}
		prefix = prefix[:i]
		if len(prefix) == 0 {
			return ""
		}
	}
	return string(prefix)
}

// localSource is one configured source folder under ~/.patchkeep/.
type localSource struct {
	folder   string // absolute path to ~/.patchkeep/<slug>
	name     string // folder basename
	cfgPath  string
	cfg      Config
	meta     sourceMeta
	lastSent time.Time
}

func discoverSources(patchkeepDir string) []localSource {
	entries, err := os.ReadDir(patchkeepDir)
	if err != nil {
		return nil
	}
	var out []localSource
	for _, e := range entries {
		if !e.IsDir() || e.Name() == "bin" {
			continue
		}
		dir := filepath.Join(patchkeepDir, e.Name())
		cfgPath := filepath.Join(dir, SetupConfig)
		cfg, err := loadConfig(cfgPath)
		if err != nil {
			continue
		}
		s := localSource{
			folder:  dir,
			name:    e.Name(),
			cfgPath: cfgPath,
			cfg:     cfg,
			meta:    loadSourceMeta(dir),
		}
		if stData, err := os.ReadFile(filepath.Join(cfg.Spool, "state.json")); err == nil {
			var st State
			if strictJSON(stData, &st) == nil && st.Last != nil && st.Last.At != "" {
				if parsed, ok := parseStateTime(st.Last.At); ok {
					s.lastSent = parsed
				}
			}
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

func parseStateTime(raw string) (time.Time, bool) {
	raw = strings.TrimSpace(raw)
	for _, layout := range []string{
		"2006-01-02 15:04:05 -0700",
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05 MST",
	} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func (s localSource) displayLabel() string {
	if s.meta.ProjectName != "" && s.meta.SourceName != "" {
		return s.meta.ProjectName + " / " + s.meta.SourceName
	}
	if s.meta.SourceName != "" {
		return s.meta.SourceName
	}
	return s.name
}

func (s localSource) displayHint() string {
	parts := []string{}
	if s.meta.ProjectName != "" || s.meta.SourceName != "" {
		parts = append(parts, s.name)
	}
	if s.lastSent.IsZero() {
		parts = append(parts, "not sent yet")
	} else {
		parts = append(parts, "sent "+humanAge(time.Since(s.lastSent)))
	}
	return strings.Join(parts, " · ")
}

func (s localSource) displayHintColor() string {
	return stalenessColor(s.lastSent, time.Now())
}

func stalenessColor(lastSent, now time.Time) string {
	if lastSent.IsZero() {
		return colDim
	}
	age := now.Sub(lastSent)
	switch {
	case age >= 14*24*time.Hour:
		return colRed
	case age >= 7*24*time.Hour:
		return colAmber
	default:
		return colDim
	}
}

func humanAge(d time.Duration) string {
	if d < time.Minute {
		return "just now"
	}
	if d < 2*time.Hour {
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	}
	if d < 24*time.Hour {
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	}
	return fmt.Sprintf("%dd ago", int(d.Hours()/24))
}

type detectedTarget struct {
	stack string // "npm", "go-modules", "python", "sbom", "pnpm", "yarn"
	path  string // repo dir or sbom file
	label string
	hint  string
}

// detectTargets inspects dir for lockfiles, Go modules and SBOM files so the
// owner can pick a scan target with one keypress instead of typing flags.
func detectTargets(dir string) []detectedTarget {
	if dir == "" {
		return nil
	}
	// Do not treat the user's home directory itself as a repository unless it
	// is actually a git checkout (stray ~/package.json files are common).
	if home, err := os.UserHomeDir(); err == nil && home != "" && filepath.Clean(dir) == filepath.Clean(home) {
		if _, gerr := os.Stat(filepath.Join(dir, ".git")); gerr != nil {
			return nil
		}
	}
	var out []detectedTarget
	has := func(name string) bool {
		info, err := os.Stat(filepath.Join(dir, name))
		return err == nil && !info.IsDir()
	}
	short := tilde(dir)
	if has("go.work") {
		out = append(out, detectedTarget{stack: "go-modules", path: dir, label: "Scan current Go workspace", hint: short + " (go.work)"})
	} else if has("go.mod") {
		out = append(out, detectedTarget{stack: "go-modules", path: dir, label: "Scan current Go repository", hint: short + " (go.mod)"})
	}
	if has("package-lock.json") || has("npm-shrinkwrap.json") {
		out = append(out, detectedTarget{stack: "npm", path: dir, label: "Scan current npm repository", hint: short + " (package-lock.json)"})
	}
	if has("uv.lock") {
		out = append(out, detectedTarget{stack: "python", path: dir, label: "Scan current Python repository", hint: short + " (uv.lock)"})
	} else if has("requirements.txt") {
		out = append(out, detectedTarget{stack: "python", path: dir, label: "Scan current Python repository", hint: short + " (requirements.txt)"})
	}
	if has("pnpm-lock.yaml") {
		out = append(out, detectedTarget{stack: "pnpm", path: dir, label: "pnpm repository detected (needs SBOM / coding agent)", hint: short + " (pnpm-lock.yaml)"})
	}
	if has("yarn.lock") {
		if isYarnBerry(filepath.Join(dir, "yarn.lock")) {
			out = append(out, detectedTarget{stack: "yarn", path: dir, label: "Yarn Berry v2+ repository detected (needs SBOM / coding agent)", hint: short + " (yarn.lock)"})
		} else {
			out = append(out, detectedTarget{stack: "yarn", path: dir, label: "Scan current Yarn classic repository", hint: short + " (yarn.lock)"})
		}
	}
	if has("Cargo.lock") {
		out = append(out, detectedTarget{stack: "cargo", path: dir, label: "Scan current Rust repository", hint: short + " (Cargo.lock)"})
	}
	if has("composer.lock") {
		out = append(out, detectedTarget{stack: "composer", path: dir, label: "Scan current PHP repository", hint: short + " (composer.lock)"})
	}
	if has("packages.lock.json") {
		out = append(out, detectedTarget{stack: "nuget", path: dir, label: "Scan current .NET repository", hint: short + " (packages.lock.json)"})
	}
	if has("Gemfile.lock") {
		out = append(out, detectedTarget{stack: "gem", path: dir, label: "Scan current Ruby repository", hint: short + " (Gemfile.lock)"})
	}
	if has("gradle.lockfile") {
		out = append(out, detectedTarget{stack: "gradle", path: dir, label: "Scan current Gradle repository", hint: short + " (gradle.lockfile)"})
	}
	if has("mix.lock") {
		out = append(out, detectedTarget{stack: "hex", path: dir, label: "Scan current Elixir repository", hint: short + " (mix.lock)"})
	}
	if has("pubspec.lock") {
		out = append(out, detectedTarget{stack: "pub", path: dir, label: "Scan current Dart/Flutter repository", hint: short + " (pubspec.lock)"})
	}
	if wfDir := filepath.Join(dir, ".github", "workflows"); hasWorkflowYAML(wfDir) {
		out = append(out, detectedTarget{stack: "githubactions", path: wfDir, label: "Scan GitHub Actions workflows", hint: short + " (.github/workflows)"})
	}
	seenSBOM := map[string]bool{}
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			n := strings.ToLower(e.Name())
			if strings.HasSuffix(n, ".cdx.json") || strings.HasSuffix(n, ".spdx.json") {
				p := filepath.Join(dir, e.Name())
				seenSBOM[p] = true
				out = append(out, detectedTarget{stack: "sbom", path: p, label: "Scan SBOM file: " + e.Name(), hint: short})
			}
		}
	}
	// Auto-detect standard Maven (target/bom.json), Gradle
	// (build/reports/cyclonedx/bom.json), and top-level CycloneDX/SPDX bom.json.
	for _, relSBOM := range defaultSBOMCandidates() {
		cand := filepath.Join(dir, filepath.FromSlash(relSBOM))
		if seenSBOM[cand] || !isSBOMJSONFile(cand) {
			continue
		}
		seenSBOM[cand] = true
		lbl := "Scan SBOM file: " + relSBOM
		switch relSBOM {
		case "target/bom.json":
			lbl = "Scan Maven SBOM: " + relSBOM
		case "build/reports/cyclonedx/bom.json":
			lbl = "Scan Gradle SBOM: " + relSBOM
		}
		out = append(out, detectedTarget{stack: "sbom", path: cand, label: lbl, hint: short})
	}
	return out
}

func defaultSBOMForDir(dir string) string {
	if dir == "" {
		return ""
	}
	for _, dt := range detectTargets(dir) {
		if dt.stack == "sbom" && dt.path != "" {
			return tilde(dt.path)
		}
	}
	return ""
}

func hasWorkflowYAML(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		low := strings.ToLower(e.Name())
		if strings.HasSuffix(low, ".yml") || strings.HasSuffix(low, ".yaml") {
			return true
		}
	}
	return false
}

// preferredStackForSourceName returns a stack identifier ("python", "npm",
// "go-modules", "cargo", "composer", "nuget", "gem", "gradle", "githubactions")
// when the source's name clearly hints at that stack, or "".
func preferredStackForSourceName(name string) string {
	tokens := strings.FieldsFunc(strings.ToLower(name), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	for _, tok := range tokens {
		switch tok {
		case "python", "uv", "requirements", "pypi":
			return "python"
		case "npm", "node", "nodejs", "frontend", "react":
			return "npm"
		case "go", "golang":
			return "go-modules"
		case "cargo", "rust":
			return "cargo"
		case "composer", "php":
			return "composer"
		case "nuget", "dotnet":
			return "nuget"
		case "gem", "ruby", "bundler":
			return "gem"
		case "gradle":
			return "gradle"
		case "hex", "elixir", "mix":
			return "hex"
		case "pub", "dart", "flutter":
			return "pub"
		case "githubactions", "actions", "workflows":
			return "githubactions"
		}
	}
	return ""
}

// prioritizeDetectedTargets promotes detected targets matching the source
// name's stack hint to the front while preserving relative order.
func prioritizeDetectedTargets(detected []detectedTarget, sourceName string) []detectedTarget {
	pref := preferredStackForSourceName(sourceName)
	if pref == "" || len(detected) < 2 {
		return detected
	}
	var head, tail []detectedTarget
	for _, dt := range detected {
		if dt.stack == pref {
			head = append(head, dt)
		} else {
			tail = append(tail, dt)
		}
	}
	if len(head) == 0 {
		return detected
	}
	return append(head, tail...)
}

func (u *termUI) run(ctx context.Context) error {
	u.banner()
	return u.runMenu(ctx)
}

func (u *termUI) runMenu(ctx context.Context) error {
	for {
		sources := discoverSources(u.patchkeepDir)
		grants := loadCLIGrants(u.patchkeepDir)
		var items []menuItem
		// place unfinished ("not sent yet") sources ahead of "+ Add a new source"
		// so retrying after a stopped scan defaults to resuming the unfinished source.
		var unfinished, sentSources []localSource
		for _, s := range sources {
			if s.lastSent.IsZero() {
				unfinished = append(unfinished, s)
			} else {
				sentSources = append(sentSources, s)
			}
		}
		for _, s := range unfinished {
			items = append(items, menuItem{id: "src:" + s.name, label: s.displayLabel(), hint: s.displayHint(), hintCol: s.displayHintColor()})
		}
		for _, s := range sentSources {
			items = append(items, menuItem{id: "src:" + s.name, label: s.displayLabel(), hint: s.displayHint(), hintCol: s.displayHintColor()})
		}
		for i, g := range grants {
			items = append(items, menuItem{
				id:    fmt.Sprintf("add:%d", i),
				label: fmt.Sprintf("+ Add source(s) in %s", g.ProjectName),
				hint:  fmt.Sprintf("connected · %d left", g.Remaining),
			})
		}
		if len(grants) == 0 && len(sources) == 0 {
			items = append(items,
				menuItem{
					id:    "connect",
					label: "Add a new project / source",
					hint:  "connect on patkp.com",
				},
				menuItem{
					id:    "preview",
					label: "Preview a local scan first",
					hint:  "offline · no sign-in required",
				},
			)
		}
		if len(grants) > 0 || len(sources) > 0 {
			connectLabel := "+ Add a new project / source"
			if len(grants) > 0 {
				connectLabel = "+ Connect another project"
			}
			items = append(items, menuItem{
				id:    "connect",
				label: connectLabel,
				hint:  "connect on patkp.com",
			})
		}
		setupHint := "~/Downloads/patkp-setup-*.json"
		if u.osName() == "windows" {
			setupHint = `%USERPROFILE%\Downloads\patkp-setup-*.json`
		}
		items = append(items,
			menuItem{id: "setupfile", label: "Import a downloaded setup file…", hint: setupHint},
			menuItem{id: "explain", label: "Explain what PatchKeep reads & never sends", hint: "offline guarantees"},
			menuItem{id: "report_issue", label: "Report a CLI problem (opt-in diagnostic)", hint: "wrong package sorting, crash, or CLI bug"},
			menuItem{id: "quit", label: "Quit", hint: ""},
		)

		subtitle := "Rescan a connected source, or add a new project or source."
		if len(sources) == 0 && len(grants) == 0 {
			subtitle = "Connect on patkp.com to add your first project or source."
		}
		choice, err := u.chooseMenuOpts("What would you like to do?", subtitle, items, "", false)
		if err != nil {
			return err
		}
		if choice == "" || choice == "quit" {
			return nil
		}
		switch {
		case strings.HasPrefix(choice, "add:"):
			idx, _ := strconv.Atoi(strings.TrimPrefix(choice, "add:"))
			if idx >= 0 && idx < len(grants) {
				if err := u.addSourceFlow(ctx, grants[idx]); err != nil {
					if errors.Is(err, errAbort) || errors.Is(err, errExit) {
						return err
					}
					fmt.Fprintf(u.out, "\n  %s %s\n", u.paint(colRed, u.markX()), err.Error())
				}
			}
		case choice == "preview":
			wantConnect, perr := u.previewLocalScanFlow(ctx)
			if perr != nil {
				if errors.Is(perr, errAbort) || errors.Is(perr, errExit) {
					return perr
				}
				fmt.Fprintf(u.out, "\n  %s %s\n", u.paint(colRed, u.markX()), perr.Error())
				continue
			}
			if !wantConnect {
				continue
			}
			fallthrough
		case choice == "connect":
			src, grant, err := u.connectFlow(ctx)
			if err != nil {
				if errors.Is(err, errAbort) || errors.Is(err, errExit) {
					return err
				}
				fmt.Fprintf(u.out, "\n  %s %s\n", u.paint(colRed, u.markX()), err.Error())
				continue
			}
			if grant != nil {
				if err := u.addSourceFlow(ctx, *grant); err != nil {
					if errors.Is(err, errAbort) || errors.Is(err, errExit) {
						return err
					}
					fmt.Fprintf(u.out, "\n  %s %s\n", u.paint(colRed, u.markX()), err.Error())
				}
			} else if src != nil {
				if err := u.sourceFlow(ctx, *src); err != nil {
					if errors.Is(err, errAbort) || errors.Is(err, errExit) {
						return err
					}
					fmt.Fprintf(u.out, "\n  %s %s\n", u.paint(colRed, u.markX()), err.Error())
				}
			}
		case choice == "setupfile":
			src, err := u.importSetupFlow()
			if err != nil {
				if errors.Is(err, errAbort) || errors.Is(err, errExit) {
					return err
				}
				fmt.Fprintf(u.out, "\n  %s %s\n", u.paint(colRed, u.markX()), err.Error())
				continue
			}
			if src != nil {
				if err := u.sourceFlow(ctx, *src); err != nil {
					if errors.Is(err, errAbort) || errors.Is(err, errExit) {
						return err
					}
					fmt.Fprintf(u.out, "\n  %s %s\n", u.paint(colRed, u.markX()), err.Error())
				}
			}
		case choice == "explain":
			d := newDisplay(u.out, u.deco, u.utf, u.width)
			explain(d)
		case choice == "report_issue":
			di := manualDiagInput(u.cwd)
			if derr := u.diagConsentFlow(ctx, di); derr != nil {
				if errors.Is(derr, errAbort) || errors.Is(derr, errExit) {
					return derr
				}
				fmt.Fprintf(u.out, "\n  %s %s\n", u.paint(colRed, u.markX()), derr.Error())
			}
		case strings.HasPrefix(choice, "src:"):
			name := strings.TrimPrefix(choice, "src:")
			for _, s := range sources {
				if s.name == name {
					if err := u.sourceFlow(ctx, s); err != nil {
						if errors.Is(err, errAbort) || errors.Is(err, errExit) {
							return err
						}
						fmt.Fprintf(u.out, "\n  %s %s\n", u.paint(colRed, u.markX()), err.Error())
					}
					break
				}
			}
		}
	}
}

// addSourceFlow lets an authorized CLI pick what to scan first, discover any
// subfolders via Git, suggest smart names & covers, create the source(s)
// automatically, and run the transparent review + send flow.
func (u *termUI) addSourceFlow(ctx context.Context, grant cliGrantRecord) error {
	machine := machineLabel()
	pre := u.runPrescan(ctx)
	u.renderPrescanSummary(pre)
	lastChoice := ""
	for {
		choice, err := u.pickPrescanAction(pre, targetMenuOpts{
			title:        "Add & scan a new source in " + grant.ProjectName,
			subtitle:     fmt.Sprintf("Add-only grant (%d left) · smart names & covers auto-detected", grant.Remaining),
			scopeLabel:   grant.ProjectName,
			singleSource: false,
			showCovers:   true,
			backLabel:    "Back to main menu",
		}, &lastChoice)
		if err != nil || choice == "" || choice == "back" {
			return err
		}

		switch choice {
		case "cwd-all", "cwd-separate", "cwd-pick", "repo":
			var disc discoveredRepo
			if choice == "repo" {
				p, ok, perr := u.promptPathLine(folderPromptLabel(), u.repoPromptDefault())
				if perr != nil {
					return perr
				}
				if !ok {
					continue
				}
				trimmed := strings.TrimSpace(p)
				expanded := expandTilde(trimmed)
				if strings.EqualFold(trimmed, "q") {
					if _, serr := os.Stat(expanded); serr != nil {
						continue
					}
				}
				info, serr := os.Stat(expanded)
				if serr != nil || !info.IsDir() {
					example := "~/src/my-app"
					if u.osName() == "windows" {
						example = `C:\src\my-app`
					} else if isWSL() {
						example = `/mnt/c/Users/<you>/project`
					}
					fmt.Fprintf(u.out, "\n  %s Not a folder: %s — enter a directory path (e.g. %s), or press Esc to go back.\n",
						u.paint(colAmber, "!"), trimmed, example)
					continue
				}
				if expanded != "" {
					u.lastEnteredRepo = expanded
				}
				disc = discoverManifests(expanded)
				if len(disc.Other) > 0 {
					fmt.Fprintln(u.out)
					fmt.Fprintln(u.out, u.paint(colDim, "  Other manifests detected (not auto-scanned):"))
					for _, o := range disc.Other {
						loc := o.RelDir
						if loc == "." {
							loc = o.Manifest
						} else {
							loc = o.RelDir + "/" + o.Manifest
						}
						fmt.Fprintf(u.out, "    %s %s — %s\n", u.paint(colDim, "·"), loc, u.paint(colDim, o.Note))
					}
				}
			} else {
				disc = pre.Repo
			}
			if len(disc.Scannable) == 0 {
				depthNote := ""
				if !disc.UsedGit {
					depthNote = " (searched up to 5 folders deep)"
				}
				fmt.Fprintf(u.out, "\n  %s No supported lockfile, manifest, Go module, or SBOM file found under %s%s.\n", u.paint(colAmber, "!"), tilde(disc.Root), depthNote)
				if subs := listChildDirs(disc.Root, 5); len(subs) > 0 {
					fmt.Fprintf(u.out, "    %s %s\n", u.paint(colDim, "Subfolders here:"), strings.Join(subs, ", "))
				}
				continue
			}

			// Decide combined vs. separate vs. subset when >1 manifest exists.
			type sourceJob struct {
				targets []discoveredTarget
				defName string
				covers  string
			}
			buildJobs := func(chosen []discoveredTarget, combine bool) []sourceJob {
				if combine && len(chosen) > 1 {
					return []sourceJob{{
						targets: chosen,
						defName: suggestSourceName(machine, combinedStackLabel(chosen), disc.Root, "."),
						covers:  "requirement",
					}}
				}
				out := make([]sourceJob, 0, len(chosen))
				for _, t := range chosen {
					out = append(out, sourceJob{
						targets: []discoveredTarget{t},
						defName: suggestSourceName(machine, t.Stack, disc.Root, t.RelDir),
						covers:  coversForStack(t.Stack),
					})
				}
				return out
			}
			pickSubsetJobs := func() ([]sourceJob, bool, error) {
				picked, ok, serr := u.selectTargets("Select manifests to scan", tilde(disc.Root), disc.Scannable)
				if serr != nil {
					return nil, false, serr
				}
				if !ok || len(picked) == 0 {
					return nil, false, nil
				}
				combine := false
				if len(picked) > 1 {
					subCombName := suggestSourceName(machine, combinedStackLabel(picked), disc.Root, ".")
					subMode, scerr := u.chooseMenu(
						fmt.Sprintf("Combine %d selected manifests or create separate sources?", len(picked)),
						"",
						[]menuItem{
							{id: "combine", label: fmt.Sprintf("Scan all %d together into ONE source", len(picked)), hint: "suggested: " + subCombName},
							{id: "separate", label: fmt.Sprintf("Add & scan each as its own source (%d)", len(picked)), hint: ""},
							{id: "back", label: "Back", hint: ""},
						},
					)
					if scerr != nil {
						return nil, false, scerr
					}
					if subMode == "" || subMode == "back" {
						return nil, false, nil
					}
					combine = subMode == "combine"
				}
				return buildJobs(picked, combine), true, nil
			}
			var jobs []sourceJob
			switch {
			case len(disc.Scannable) == 1:
				jobs = buildJobs(disc.Scannable, false)
			case choice == "cwd-all":
				jobs = buildJobs(disc.Scannable, true)
			case choice == "cwd-separate":
				jobs = buildJobs(disc.Scannable, false)
			case choice == "cwd-pick":
				pickedJobs, ok, perr := pickSubsetJobs()
				if perr != nil {
					return perr
				}
				if !ok {
					continue
				}
				jobs = pickedJobs
			default:
				fmt.Fprintln(u.out)
				via := "folder scan"
				if disc.UsedGit {
					via = "git-aware (.gitignore honored)"
				}
				fmt.Fprintf(u.out, "  %s Found %d scannable manifests under %s %s:\n",
					u.paint(colGreen+colBold, u.markOK()), len(disc.Scannable), u.paint(colBold, tilde(disc.Root)), u.paint(colDim, "("+via+")"))
				for i, t := range disc.Scannable {
					loc := t.RelDir
					if loc == "." {
						loc = ". (root)"
					}
					fmt.Fprintf(u.out, "    %d. %s %s\n", i+1, loc, u.paint(colDim, fmt.Sprintf("(%s · %s)", t.Manifest, stackDisplayLabel(t.Stack))))
				}
				combName := suggestSourceName(machine, combinedStackLabel(disc.Scannable), disc.Root, ".")
				modeChoice, cerr := u.chooseMenu(
					fmt.Sprintf("How should these %d manifests be organized?", len(disc.Scannable)),
					"Combine into one source, or add each subfolder as its own source.",
					[]menuItem{
						{id: "combine", label: fmt.Sprintf("Scan all %d together into ONE source", len(disc.Scannable)), hint: "suggested: " + combName},
						{id: "separate", label: fmt.Sprintf("Add & scan each as its own separate source (%d)", len(disc.Scannable)), hint: "separate risk tracking per subfolder"},
						{id: "pick", label: "Pick specific subfolder(s)…", hint: "↑/↓ + Space checklist"},
						{id: "back", label: "Back", hint: ""},
					},
				)
				if cerr != nil {
					return cerr
				}
				if modeChoice == "" || modeChoice == "back" {
					continue
				}
				if modeChoice == "pick" {
					pickedJobs, ok, perr := pickSubsetJobs()
					if perr != nil {
						return perr
					}
					if !ok {
						continue
					}
					jobs = pickedJobs
				} else {
					jobs = buildJobs(disc.Scannable, modeChoice == "combine")
				}
			}

			var lastSrc *localSource
			var lastTargets []discoveredTarget
			for idx, job := range jobs {
				if len(jobs) > 1 {
					fmt.Fprintf(u.out, "\n%s\n", u.paint(colBold, fmt.Sprintf("Source %d of %d", idx+1, len(jobs))))
				}
				name, ok, nerr := u.promptLine("Source name", job.defName)
				if nerr != nil {
					return nerr
				}
				if !ok || strings.TrimSpace(name) == "" {
					fmt.Fprintln(u.out, "  Skipped.")
					continue
				}
				// run local collection and interactive review in a temporary
				// staging folder BEFORE calling provisionCLISource so failed OR cancelled
				// scans create 0 orphan sources and consume 0 grant slots.
				stageSrc, outcome, stErr := u.stageLocalScan(ctx, job.targets)
				if stErr != nil {
					if errors.Is(stErr, errCancelScan) {
						continue
					}
					if errors.Is(stErr, errAbort) || errors.Is(stErr, errExit) {
						return stErr
					}
					fmt.Fprintf(u.out, "\n  %s %s\n", u.paint(colRed, u.markX()), stErr.Error())
					continue
				}
				stageDir := stageSrc.folder
				trimmedName := strings.TrimSpace(name)
				covers := job.covers
				provisionFn := func() (*localSource, error) {
					return u.provisionCLISource(ctx, &grant, trimmedName, covers)
				}
				sent, provisionedSrc, serr := u.scanTargetsReviewSendStaged(ctx, stageSrc, outcome.targets, outcome.subFiles, outcome.skipped, provisionFn)
				_ = os.RemoveAll(stageDir)
				if serr != nil {
					if errors.Is(serr, errAbort) || errors.Is(serr, errExit) {
						return serr
					}
					fmt.Fprintf(u.out, "\n  %s %s\n", u.paint(colRed, u.markX()), serr.Error())
					continue
				}
				if sent && provisionedSrc != nil {
					lastSrc = provisionedSrc
					lastTargets = outcome.targets
				}
			}
			if lastSrc != nil {
				if err := u.postScanFlow(ctx, lastSrc, lastTargets); err != nil {
					return err
				}
				return nil
			}

		case "binary":
			p, ok, perr := u.promptPathLine("Path to Go binary", "")
			if perr != nil || !ok || p == "" {
				if perr != nil {
					return perr
				}
				continue
			}
			binPath := expandTilde(p)
			defName := suggestSourceName(machine, "go-binary", binPath, ".")
			name, ok, nerr := u.promptLine("Source name", defName)
			if nerr != nil || !ok || strings.TrimSpace(name) == "" {
				if nerr != nil {
					return nerr
				}
				continue
			}
			targets := []discoveredTarget{{Stack: "go-binary", Path: binPath, RelDir: "."}}
			sent, serr := u.stageAndSendSource(ctx, &grant, strings.TrimSpace(name), coversForStack("go-binary"), targets)
			if serr != nil {
				return serr
			}
			if sent {
				return nil
			}

		case "os", "homebrew":
			defName := suggestSourceName(machine, choice, "", ".")
			name, ok, nerr := u.promptLine("Source name", defName)
			if nerr != nil || !ok || strings.TrimSpace(name) == "" {
				if nerr != nil {
					return nerr
				}
				continue
			}
			targets := []discoveredTarget{{Stack: choice, Path: u.cwd, RelDir: ".", Scannable: true}}
			sent, serr := u.stageAndSendSource(ctx, &grant, strings.TrimSpace(name), coversForStack(choice), targets)
			if serr != nil {
				return serr
			}
			if sent {
				return nil
			}

		case "host":
			defName := suggestSourceName(machine, "host", "", ".")
			name, ok, nerr := u.promptLine("Source name", defName)
			if nerr != nil || !ok || strings.TrimSpace(name) == "" {
				if nerr != nil {
					return nerr
				}
				continue
			}
			targets := []discoveredTarget{{Stack: "host", Path: u.cwd, RelDir: "."}}
			sent, serr := u.stageAndSendSource(ctx, &grant, strings.TrimSpace(name), coversForStack("host"), targets)
			if serr != nil {
				return serr
			}
			if sent {
				return nil
			}

		case "docker-container":
			ref, ok, perr := u.pickDockerContainer(ctx)
			if perr != nil || !ok || ref == "" {
				if perr != nil {
					return perr
				}
				continue
			}
			defName := cleanNamePart(ref)
			if defName == "" {
				defName = "container"
			}
			name, ok, nerr := u.promptLine("Source name", defName)
			if nerr != nil || !ok || strings.TrimSpace(name) == "" {
				if nerr != nil {
					return nerr
				}
				continue
			}
			targets := []discoveredTarget{{Stack: "docker-container", Path: ref, RelDir: ".", Scannable: true}}
			sent, serr := u.stageAndSendSource(ctx, &grant, strings.TrimSpace(name), coversForStack("docker-container"), targets)
			if serr != nil {
				return serr
			}
			if sent {
				return nil
			}

		case "docker-image":
			stack, ref, ok, perr := u.pickDockerImage(ctx)
			if perr != nil || !ok || ref == "" {
				if perr != nil {
					return perr
				}
				continue
			}
			defName := cleanNamePart(filepath.Base(ref))
			if defName == "" {
				defName = "image"
			}
			name, ok, nerr := u.promptLine("Source name", defName)
			if nerr != nil || !ok || strings.TrimSpace(name) == "" {
				if nerr != nil {
					return nerr
				}
				continue
			}
			targets := []discoveredTarget{{Stack: stack, Path: ref, RelDir: ".", Scannable: true}}
			sent, serr := u.stageAndSendSource(ctx, &grant, strings.TrimSpace(name), coversForStack(stack), targets)
			if serr != nil {
				return serr
			}
			if sent {
				return nil
			}

		case "oci-image":
			ref, ok, perr := u.promptLine("Remote OCI image reference (e.g. alpine:3.22 or ghcr.io/org/app@sha256:...)", "")
			if perr != nil || !ok || strings.TrimSpace(ref) == "" {
				if perr != nil {
					return perr
				}
				continue
			}
			defName := cleanNamePart(filepath.Base(strings.Split(strings.TrimSpace(ref), "@")[0]))
			if defName == "" {
				defName = "oci-image"
			}
			name, ok, nerr := u.promptLine("Source name", defName)
			if nerr != nil || !ok || strings.TrimSpace(name) == "" {
				if nerr != nil {
					return nerr
				}
				continue
			}
			targets := []discoveredTarget{{Stack: "oci-image", Path: strings.TrimSpace(ref), RelDir: ".", Scannable: true}}
			sent, serr := u.stageAndSendSource(ctx, &grant, strings.TrimSpace(name), coversForStack("oci-image"), targets)
			if serr != nil {
				return serr
			}
			if sent {
				return nil
			}

		case "k8s-cluster":
			sent, kerr := u.runK8sInteractiveFlow(ctx, &grant)
			if kerr != nil {
				return kerr
			}
			if sent {
				return nil
			}

		case "sbom":
			p, ok, perr := u.promptPathLine("Path to CycloneDX or SPDX JSON file", defaultSBOMForDir(u.cwd))
			if perr != nil || !ok || p == "" {
				if perr != nil {
					return perr
				}
				continue
			}
			sbomPath := absTargetPath(expandTilde(p))
			defName := suggestSourceName(machine, "sbom", sbomPath, ".")
			name, ok, nerr := u.promptLine("Source name", defName)
			if nerr != nil || !ok || strings.TrimSpace(name) == "" {
				if nerr != nil {
					return nerr
				}
				continue
			}
			targets := []discoveredTarget{{Stack: "sbom", Path: sbomPath, RelDir: "."}}
			sent, serr := u.stageAndSendSource(ctx, &grant, strings.TrimSpace(name), coversForStack("sbom"), targets)
			if serr != nil {
				return serr
			}
			if sent {
				return nil
			}
		}
	}
}

// stageAndSendSource stages local collection and interactive review BEFORE
// calling provisionCLISource so failed or cancelled scans in any mode (host,
// container, image/tar, Go binary, SBOM) create 0 orphan sources and consume
// 0 grant slots.
func (u *termUI) stageAndSendSource(ctx context.Context, grant *cliGrantRecord, name, covers string, targets []discoveredTarget) (bool, error) {
	return u.stageAndSendSourceMode(ctx, grant, name, covers, targets, true)
}

// stageAndSendSourceBatch runs the same local staging, review, provisioning,
// and send flow without entering per-source postScanFlow menus so multi-target
// Kubernetes fan-out can provision multiple targets cleanly in one pass.
func (u *termUI) stageAndSendSourceBatch(ctx context.Context, grant *cliGrantRecord, name, covers string, targets []discoveredTarget) (bool, error) {
	return u.stageAndSendSourceMode(ctx, grant, name, covers, targets, false)
}

func (u *termUI) stageAndSendSourceMode(ctx context.Context, grant *cliGrantRecord, name, covers string, targets []discoveredTarget, runPostScan bool) (bool, error) {
	stageSrc, outcome, stErr := u.stageLocalScan(ctx, targets)
	if stErr != nil {
		if errors.Is(stErr, errCancelScan) {
			return false, nil
		}
		if errors.Is(stErr, errAbort) || errors.Is(stErr, errExit) {
			return false, stErr
		}
		fmt.Fprintf(u.out, "\n  %s %s\n", u.paint(colRed, u.markX()), stErr.Error())
		return false, nil
	}
	stageDir := stageSrc.folder
	defer os.RemoveAll(stageDir)
	provisionFn := func() (*localSource, error) {
		return u.provisionCLISource(ctx, grant, name, covers)
	}
	sent, provisionedSrc, serr := u.scanTargetsReviewSendStaged(ctx, stageSrc, outcome.targets, outcome.subFiles, outcome.skipped, provisionFn)
	_ = os.RemoveAll(stageDir)
	if serr != nil {
		if errors.Is(serr, errAbort) || errors.Is(serr, errExit) {
			return false, serr
		}
		if !runPostScan && errors.Is(serr, errCLIGrantLimit) {
			return false, serr
		}
		fmt.Fprintf(u.out, "\n  %s %s\n", u.paint(colRed, u.markX()), serr.Error())
		return false, nil
	}
	if sent && provisionedSrc != nil {
		if runPostScan {
			if err := u.postScanFlow(ctx, provisionedSrc, outcome.targets); err != nil {
				return true, err
			}
		}
		return true, nil
	}
	return false, nil
}

func (u *termUI) importSetupFlow() (*localSource, error) {
	home, _ := os.UserHomeDir()
	defPath := ""
	if home != "" {
		matches, _ := filepath.Glob(filepath.Join(home, "Downloads", "patkp-setup-*.json"))
		if len(matches) == 0 {
			matches, _ = filepath.Glob(filepath.Join(home, "Downloads", "patchkeep-setup-*.json"))
		}
		if len(matches) > 0 {
			sort.Strings(matches)
			defPath = matches[len(matches)-1]
		}
	}
	p, ok, err := u.promptPathLine("Setup file path", defPath)
	if err != nil || !ok || p == "" {
		return nil, err
	}
	p = expandTilde(p)
	s, err := readSetup(p)
	if err != nil {
		return nil, err
	}
	target, cfgPath, _, err := applySetup(s, "")
	if err != nil {
		return nil, err
	}
	_ = os.Remove(p)
	fmt.Fprintf(u.out, "  %s Imported %s and removed setup file\n", u.paint(colGreen+colBold, u.markOK()), tilde(target))
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return nil, err
	}
	return &localSource{folder: target, name: filepath.Base(target), cfgPath: cfgPath, cfg: cfg, meta: loadSourceMeta(target)}, nil
}

func (u *termUI) sourceFlow(ctx context.Context, src localSource) error {
	pre := u.runPrescan(ctx)
	u.renderPrescanSummary(pre)
	lastChoice := ""
	for {
		hasLast := false
		lastLabel := ""
		lastHint := ""
		if len(src.meta.LastTargets) > 1 {
			hasLast = true
			if allSavedTargetsStack(src.meta.LastTargets, "k8s-workload") {
				lastLabel = fmt.Sprintf("Rescan last %d Kubernetes containers", len(src.meta.LastTargets))
				lastHint = formatK8sLastTargetsHint(src.meta.LastTargets)
			} else {
				lastLabel = fmt.Sprintf("Rescan last %d combined manifests", len(src.meta.LastTargets))
				lastHint = tilde(src.meta.LastRepo)
			}
		} else if src.meta.LastRepo != "" && src.meta.LastStack != "" {
			hasLast = true
			lastLabel = fmt.Sprintf("Rescan last target (%s)", src.meta.LastStack)
			switch src.meta.LastStack {
			case "k8s-workload":
				if spec, ok := decodeK8sTargetSpec(src.meta.LastRepo); ok {
					lastHint = formatK8sSpecShort(spec)
				} else {
					lastHint = tilde(src.meta.LastRepo)
				}
			case "k8s-scope":
				lastLabel = "Rescan live Kubernetes scope"
				if spec, ok := decodeK8sScopeSpec(src.meta.LastRepo); ok {
					lastHint = formatK8sScopeShort(spec)
				} else {
					lastHint = "live Kubernetes scope"
				}
			default:
				lastHint = tilde(src.meta.LastRepo)
			}
		}
		nameHint := src.meta.SourceName
		if nameHint == "" {
			nameHint = src.name
		}
		prefStack := preferredStackForSourceName(nameHint)
		choice, err := u.pickPrescanAction(pre, targetMenuOpts{
			title:          "Source: " + src.displayLabel(),
			subtitle:       tilde(src.folder),
			scopeLabel:     src.displayLabel(),
			preferredStack: prefStack,
			singleSource:   true,
			showCovers:     false,
			hasLastTarget:  hasLast,
			lastLabel:      lastLabel,
			lastHint:       lastHint,
			canSchedule:    hasLast || !src.lastSent.IsZero(),
			scheduleLabel:  u.scheduleSourceMenuLabel(),
			backLabel:      "Back to sources",
		}, &lastChoice)
		if err != nil || choice == "" || choice == "back" {
			return err
		}
		var targets []discoveredTarget
		var clearPreScanned bool
		switch choice {
		case "last":
			if len(src.meta.LastTargets) > 0 {
				for _, st := range src.meta.LastTargets {
					targets = append(targets, discoveredTarget{Stack: st.Stack, Path: st.Path, RelDir: ".", Scannable: true})
				}
			} else {
				targets = []discoveredTarget{{Stack: src.meta.LastStack, Path: src.meta.LastRepo, RelDir: ".", Scannable: true}}
			}
		case "cwd-preferred":
			targets = matchingTargetsForStack(pre.Repo.Scannable, prefStack)
		case "cwd-all":
			targets = pre.Repo.Scannable
		case "cwd-pick":
			picked, ok, serr := u.selectTargets("Select manifests for "+src.displayLabel(), tilde(pre.Repo.Root), pre.Repo.Scannable)
			if serr != nil {
				return serr
			}
			if !ok || len(picked) == 0 {
				continue
			}
			targets = picked
		case "repo":
			p, ok, perr := u.promptPathLine(folderPromptLabel(), u.repoPromptDefault())
			if perr != nil {
				return perr
			}
			if !ok {
				continue
			}
			trimmed := strings.TrimSpace(p)
			targetPath := expandTilde(trimmed)
			if strings.EqualFold(trimmed, "q") {
				if _, serr := os.Stat(targetPath); serr != nil {
					continue
				}
			}
			info, serr := os.Stat(targetPath)
			if serr != nil || !info.IsDir() {
				example := "~/src/my-app"
				if u.osName() == "windows" {
					example = `C:\src\my-app`
				} else if isWSL() {
					example = `/mnt/c/Users/<you>/project`
				}
				fmt.Fprintf(u.out, "\n  %s Not a folder: %s — enter a directory path (e.g. %s), or press Esc to go back.\n",
					u.paint(colAmber, "!"), trimmed, example)
				continue
			}
			if targetPath != "" {
				u.lastEnteredRepo = targetPath
			}
			disc := discoverManifests(targetPath)
			if len(disc.Other) > 0 {
				fmt.Fprintln(u.out)
				fmt.Fprintln(u.out, u.paint(colDim, "  Other manifests detected (not auto-scanned):"))
				for _, o := range disc.Other {
					loc := o.RelDir
					if loc == "." {
						loc = o.Manifest
					} else {
						loc = o.RelDir + "/" + o.Manifest
					}
					fmt.Fprintf(u.out, "    %s %s — %s\n", u.paint(colDim, "·"), loc, u.paint(colDim, o.Note))
				}
			}
			switch len(disc.Scannable) {
			case 0:
				targets = []discoveredTarget{{Stack: "auto", Path: targetPath, RelDir: ".", Scannable: true}}
			case 1:
				targets = disc.Scannable
			default:
				fmt.Fprintln(u.out)
				via := "folder scan"
				if disc.UsedGit {
					via = "git-aware (.gitignore honored)"
				}
				fmt.Fprintf(u.out, "  %s Found %d scannable manifests under %s %s:\n",
					u.paint(colGreen+colBold, u.markOK()), len(disc.Scannable), u.paint(colBold, tilde(disc.Root)), u.paint(colDim, "("+via+")"))
				for i, t := range disc.Scannable {
					loc := t.RelDir
					if loc == "." {
						loc = ". (root)"
					}
					fmt.Fprintf(u.out, "    %d. %s %s\n", i+1, loc, u.paint(colDim, fmt.Sprintf("(%s · %s)", t.Manifest, stackDisplayLabel(t.Stack))))
				}
				pickedMode, cerr := u.chooseMenu(
					fmt.Sprintf("Multiple manifests found (%d) — what should this source scan?", len(disc.Scannable)),
					"Tip: to add each subfolder as its own separate source, use '+ Add & scan a new source' on the main menu.",
					[]menuItem{
						{id: "all", label: fmt.Sprintf("Combine all %d manifests into this source", len(disc.Scannable)), hint: "merges inventories cleanly"},
						{id: "pick", label: "Pick specific subfolder(s)…", hint: "↑/↓ + Space checklist"},
						{id: "back", label: "Back", hint: ""},
					},
				)
				if cerr != nil {
					return cerr
				}
				if pickedMode == "" || pickedMode == "back" {
					continue
				}
				if pickedMode == "all" {
					targets = disc.Scannable
				} else {
					picked, ok, serr := u.selectTargets("Select manifests for "+src.displayLabel(), tilde(disc.Root), disc.Scannable)
					if serr != nil {
						return serr
					}
					if !ok || len(picked) == 0 {
						continue
					}
					targets = picked
				}
			}
		case "binary":
			p, ok, perr := u.promptPathLine("Path to Go binary", "")
			if perr != nil || !ok || p == "" {
				if perr != nil {
					return perr
				}
				continue
			}
			targets = []discoveredTarget{{Stack: "go-binary", Path: expandTilde(p), RelDir: ".", Scannable: true}}
		case "os", "homebrew":
			targets = []discoveredTarget{{Stack: choice, Path: u.cwd, RelDir: ".", Scannable: true}}
		case "host":
			targets = []discoveredTarget{{Stack: "host", Path: u.cwd, RelDir: ".", Scannable: true}}
		case "docker-container":
			ref, ok, perr := u.pickDockerContainer(ctx)
			if perr != nil || !ok || ref == "" {
				if perr != nil {
					return perr
				}
				continue
			}
			targets = []discoveredTarget{{Stack: "docker-container", Path: ref, RelDir: ".", Scannable: true}}
		case "docker-image":
			stack, ref, ok, perr := u.pickDockerImage(ctx)
			if perr != nil || !ok || ref == "" {
				if perr != nil {
					return perr
				}
				continue
			}
			targets = []discoveredTarget{{Stack: stack, Path: ref, RelDir: ".", Scannable: true}}
		case "oci-image":
			ref, ok, perr := u.promptLine("Remote OCI image reference (e.g. alpine:3.22 or ghcr.io/org/app@sha256:...)", "")
			if perr != nil || !ok || strings.TrimSpace(ref) == "" {
				if perr != nil {
					return perr
				}
				continue
			}
			targets = []discoveredTarget{{Stack: "oci-image", Path: strings.TrimSpace(ref), RelDir: ".", Scannable: true}}
		case "k8s-cluster":
			kTargets, preScanned, multiSent, ok, kerr := u.runK8sFromSourceFlow(ctx, &src)
			if kerr != nil {
				return kerr
			}
			if multiSent || !ok || len(kTargets) == 0 {
				continue
			}
			targets = kTargets
			if len(preScanned) > 0 {
				u.preScannedOCI = preScanned
				clearPreScanned = true
			}
		case "sbom":
			defSBOM := ""
			if src.meta.LastStack == "sbom" && src.meta.LastRepo != "" {
				defSBOM = tilde(src.meta.LastRepo)
			} else {
				defSBOM = defaultSBOMForDir(u.cwd)
			}
			p, ok, perr := u.promptPathLine("Path to CycloneDX or SPDX JSON file", defSBOM)
			if perr != nil || !ok || p == "" {
				if perr != nil {
					return perr
				}
				continue
			}
			targets = []discoveredTarget{{Stack: "sbom", Path: absTargetPath(expandTilde(p)), RelDir: ".", Scannable: true}}
		case "schedule":
			if err := u.scheduleFlow(ctx, src, src.meta.LastStack, src.meta.LastRepo); err != nil {
				if errors.Is(err, errAbort) || errors.Is(err, errExit) {
					return err
				}
				fmt.Fprintf(u.out, "\n  %s %s\n", u.paint(colRed, u.markX()), err.Error())
			}
			src.meta = loadSourceMeta(src.folder)
			continue
		case "remove":
			removed, rerr := u.removeLocalSourceFlow(ctx, src)
			if rerr != nil {
				if errors.Is(rerr, errAbort) || errors.Is(rerr, errExit) {
					return rerr
				}
				fmt.Fprintf(u.out, "\n  %s %s\n", u.paint(colRed, u.markX()), rerr.Error())
				continue
			}
			if removed {
				return nil
			}
			continue
		}

		sent, err := u.scanTargetsReviewSend(ctx, &src, targets)
		if clearPreScanned {
			u.preScannedOCI = nil
		}
		if err != nil {
			if errors.Is(err, errAbort) || errors.Is(err, errExit) {
				return err
			}
			fmt.Fprintf(u.out, "\n  %s %s\n", u.paint(colRed, u.markX()), err.Error())
			continue
		}
		if sent {
			if err := u.postScanFlow(ctx, &src, targets); err != nil {
				return err
			}
			return nil // "New source" returns to the main menu
		}
	}
}

func (u *termUI) resultsURL(src *localSource) string {
	base := loadCLIConfig(u.patchkeepDir).ConsoleURL
	if base == "" {
		base = defaultConsoleURL
	}
	base = strings.TrimSuffix(base, "/")
	if src != nil && sourcePattern.MatchString(src.cfg.Source) {
		return base + "/source/" + src.cfg.Source
	}
	return base + "/"
}

func targetsSummary(targets []discoveredTarget) string {
	if len(targets) == 0 {
		return ""
	}
	if len(targets) == 1 {
		if targets[0].Stack == "host" {
			return "this machine's installed packages"
		}
		if targets[0].Stack == "k8s-workload" {
			if spec, ok := decodeK8sTargetSpec(targets[0].Path); ok {
				return formatK8sSpecShort(spec)
			}
		}
		if targets[0].Stack == "k8s-scope" {
			if spec, ok := decodeK8sScopeSpec(targets[0].Path); ok {
				return "live Kubernetes scope (" + formatK8sScopeShort(spec) + ")"
			}
			return "live Kubernetes scope"
		}
		return tilde(targets[0].Path)
	}
	allK8s := true
	saved := make([]savedTarget, 0, len(targets))
	for _, t := range targets {
		if t.Stack != "k8s-workload" {
			allK8s = false
			break
		}
		saved = append(saved, savedTarget{Stack: t.Stack, Path: t.Path})
	}
	if allK8s {
		if hint := formatK8sLastTargetsHint(saved); hint != "" {
			return fmt.Sprintf("%d Kubernetes containers (%s)", len(targets), hint)
		}
		return fmt.Sprintf("%d Kubernetes containers", len(targets))
	}
	return fmt.Sprintf("%d combined manifests (%s)", len(targets), tilde(targets[0].Path))
}

func (u *termUI) sourceHasActiveSchedule(src localSource) bool {
	if u.osName() == "darwin" {
		if agentDir, err := u.launchAgentsDir(); err == nil {
			label := "com.patkp.refresh." + launchdSlug(src.name)
			plistPath := filepath.Join(agentDir, label+".plist")
			if _, err := os.Stat(plistPath); err == nil {
				// Only treat a LaunchAgent as active when registered with launchd.
				tctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				if _, lerr := u.execLaunchctl(tctx, "list", label); lerr == nil {
					return true
				}
			}
		}
		return false
	}
	if u.osName() == "windows" {
		if u.runPowerShell == nil && runtime.GOOS != "windows" {
			return false
		}
		tctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		return u.windowsTaskExists(tctx, src)
	}
	if u.osName() == "linux" || u.systemdUserDir != "" || u.runSystemctl != nil {
		if unitDir, err := u.systemdUserUnitDir(); err == nil {
			timerName := systemdUnitBase(src.name) + ".timer"
			timerPath := filepath.Join(unitDir, timerName)
			if _, err := os.Stat(timerPath); err == nil {
				tctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				if _, serr := u.execSystemctl(tctx, "--user", "is-enabled", timerName); serr == nil {
					if _, aerr := u.execSystemctl(tctx, "--user", "is-active", timerName); aerr == nil {
						return true
					}
				}
			}
		}
	}
	if u.goos != "" {
		return false
	}
	tctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if existing, err := readUserCrontab(tctx); err == nil {
		if crontabHasSourceMarker(existing, src.name) {
			return true
		}
	}
	return false
}

func (u *termUI) postScanFlow(ctx context.Context, src *localSource, targets []discoveredTarget) error {
	primaryStack := "auto"
	primaryPath := src.meta.LastRepo
	if len(targets) > 0 {
		primaryStack = targets[0].Stack
		primaryPath = targets[0].Path
	}
	deepLink := u.resultsURL(src)
	fmt.Fprintf(u.out, "\n  %s %s\n", u.paint(colBold, "Results:"), u.oscLink(deepLink))
	for {
		sub := targetsSummary(targets)
		var postItems []menuItem
		if !u.sourceHasActiveSchedule(*src) {
			postItems = []menuItem{
				{id: "schedule", label: "Schedule automatic refresh", hint: "recommended · " + u.scheduleMenuHint()},
				{id: "browse", label: "Browse results on PatchKeep (patkp.com)", hint: "opens in browser"},
				{id: "rescan", label: "Rescan", hint: sub},
				{id: "newsource", label: "New source", hint: "back to main menu"},
				{id: "exit", label: "Done", hint: ""},
			}
		} else {
			postItems = []menuItem{
				{id: "browse", label: "Browse results on PatchKeep (patkp.com)", hint: "opens in browser"},
				{id: "rescan", label: "Rescan", hint: sub},
				{id: "schedule", label: "Schedule rescan", hint: "active · " + u.scheduleMenuHint()},
				{id: "newsource", label: "New source", hint: "back to main menu"},
				{id: "exit", label: "Done", hint: ""},
			}
		}
		post, err := u.chooseMenuOpts(
			"Scan complete · "+src.displayLabel(),
			sub,
			postItems,
			"",
			false,
		)
		if err != nil {
			return err
		}
		switch post {
		case "browse":
			if err := openBrowser(deepLink); err == nil {
				fmt.Fprintf(u.out, "\n  %s Opening %s\n", u.paint(colGreen+colBold, u.markOK()), u.oscLink(deepLink))
			} else {
				fmt.Fprintf(u.out, "\n  Open in your browser: %s\n", u.oscLink(deepLink))
			}
		case "rescan":
			if _, rerr := u.scanTargetsReviewSend(ctx, src, targets); rerr != nil {
				if errors.Is(rerr, errAbort) || errors.Is(rerr, errExit) {
					return rerr
				}
				fmt.Fprintf(u.out, "\n  %s %s\n", u.paint(colRed, u.markX()), rerr.Error())
			}
		case "schedule":
			if serr := u.scheduleFlow(ctx, *src, primaryStack, primaryPath); serr != nil {
				if errors.Is(serr, errAbort) || errors.Is(serr, errExit) {
					return serr
				}
				fmt.Fprintf(u.out, "\n  %s %s\n", u.paint(colRed, u.markX()), serr.Error())
			}
			src.meta = loadSourceMeta(src.folder)
		case "newsource":
			return nil
		case "exit", "":
			return errExit
		}
	}
}

// rescanCommand formats the single-line command to re-run and send a scan
// for src, stack and targetPath without re-entering the interactive menu.
func rescanCommand(helperPath, collectorPath, cfgPath, stack, targetPath string) string {
	var cmd []string
	switch stack {
	case "docker-container":
		cmd = []string{collectorPath, "collect", "--config", cfgPath, "--container", targetPath}
	case "docker-image":
		cmd = []string{collectorPath, "collect", "--config", cfgPath, "--image", targetPath}
	case "docker-tar":
		cmd = []string{collectorPath, "collect", "--config", cfgPath, "--tar", targetPath}
	case "oci-image":
		spec := decodeOCITargetSpec(targetPath)
		cmd = append([]string{collectorPath, "collect", "--config", cfgPath}, ociSpecArgs(spec)...)
	case "k8s-workload":
		if spec, ok := decodeK8sTargetSpec(targetPath); ok {
			cmd = append([]string{collectorPath, "collect", "--config", cfgPath}, k8sSpecArgs(spec)...)
		} else {
			cmd = []string{collectorPath, "collect", "--config", cfgPath, "--rescan"}
		}
	case "k8s-scope":
		cmd = []string{collectorPath, "collect", "--config", cfgPath, "--rescan"}
	case "cargo", "composer", "nuget", "gem", "gradle", "hex", "pub", "githubactions":
		cmd = []string{collectorPath, "collect", "--config", cfgPath, "--stack", stack, "--repo", targetPath}
	case "os", "homebrew", "brew":
		cmd = []string{collectorPath, "collect", "--config", cfgPath, "--stack", canonicalMachineStack(stack)}
	case "sbom":
		if strings.TrimSpace(targetPath) != "" {
			cmd = []string{collectorPath, "collect", "--config", cfgPath, "--stack", "sbom", "--file", targetPath}
		} else if isNativeRepoStack(stack) && strings.TrimSpace(targetPath) != "" {
			cmd = []string{collectorPath, "collect", "--config", cfgPath, "--stack", stack, "--repo", absTargetPath(targetPath)}
		} else {
			cmd = []string{collectorPath, "collect", "--config", cfgPath}
		}
	default:
		if helperPath != "" {
			cmd = []string{helperPath, "--collector", collectorPath, "--config", cfgPath}
			switch stack {
			case "host":
				cmd = append(cmd, "--stack", "host")
			case "go-binary":
				cmd = append(cmd, "--stack", "go-binary")
			case "sbom":
				cmd = append(cmd, "--stack", "sbom", "--sbom", targetPath)
			case "", "auto":
				cmd = append(cmd, "--repo", targetPath)
			default:
				cmd = append(cmd, "--repo", targetPath, "--stack", stack)
			}
			cmd = append(cmd, "--send")
		} else if isNativeRepoStack(stack) && strings.TrimSpace(targetPath) != "" {
			cmd = []string{collectorPath, "collect", "--config", cfgPath, "--stack", stack, "--repo", absTargetPath(targetPath)}
		} else {
			cmd = []string{collectorPath, "collect", "--config", cfgPath}
		}
	}
	return formatCommandForOS(runtime.GOOS, cmd)
}

func hostScanHint() string {
	return hostScanHintFor(runtime.GOOS, func(bin string) bool {
		_, err := exec.LookPath(bin)
		return err == nil
	})
}

func hostScanHintFor(goos string, hasBin func(string) bool) string {
	if goos == "darwin" {
		return "macOS Homebrew (inventory review)"
	}
	if hasBin("apk") {
		return "Alpine apk installed packages"
	}
	if hasBin("dpkg-query") {
		return "Linux dpkg / Ubuntu LTS packages"
	}
	if hasBin("rpm") {
		return "Linux RPM installed packages"
	}
	return "Linux installed packages (dpkg / apk / rpm)"
}

func materializeEmbeddedHelper(patchkeepDir string) string {
	// Native Windows has no /bin/sh; return "" so in-process Go collectors
	// (go-binary, sbom, container/image/tar) run directly.
	if runtime.GOOS == "windows" {
		return ""
	}
	if len(scripts.InventoryScript) == 0 || patchkeepDir == "" {
		return ""
	}
	if err := os.MkdirAll(patchkeepDir, 0o700); err != nil || !ensureSafeHelperDir(patchkeepDir) {
		return ""
	}
	binDir := filepath.Join(patchkeepDir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil || !ensureSafeHelperDir(binDir) {
		return ""
	}
	dst := filepath.Join(binDir, "patkp-inventory.sh")
	if info, err := os.Lstat(dst); err == nil && isSafeHelperFile(info) && info.Size() == int64(len(scripts.InventoryScript)) {
		if existing, err := os.ReadFile(dst); err == nil && bytes.Equal(existing, scripts.InventoryScript) {
			return absPath(dst)
		}
	}
	tmp, err := os.CreateTemp(binDir, "patkp-inventory-*.sh")
	if err != nil {
		return ""
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(scripts.InventoryScript); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return ""
	}
	if err := tmp.Chmod(0o700); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return ""
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpPath)
		return ""
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		os.Remove(tmpPath)
		return ""
	}
	return absPath(dst)
}

func installedBinaryName() string {
	if runtime.GOOS == "windows" {
		return "patkp.exe"
	}
	return "patkp"
}

// installBinaryTo atomically copies srcPath into <patchkeepDir>/bin/patchkeep
// (mode 0755) without following an existing symlink at the destination.
func installBinaryTo(srcPath, patchkeepDir string) string {
	if srcPath == "" || patchkeepDir == "" {
		return ""
	}
	srcReal := srcPath
	if resolved, err := filepath.EvalSymlinks(srcPath); err == nil {
		srcReal = resolved
	}
	srcInfo, err := os.Stat(srcReal)
	if err != nil || !srcInfo.Mode().IsRegular() {
		return ""
	}
	if err := os.MkdirAll(patchkeepDir, 0o700); err != nil || !ensureSafeHelperDir(patchkeepDir) {
		return ""
	}
	binDir := filepath.Join(patchkeepDir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil || !ensureSafeHelperDir(binDir) {
		return ""
	}
	dst := filepath.Join(binDir, installedBinaryName())
	if dstLinfo, err := os.Lstat(dst); err == nil {
		if dstLinfo.Mode()&os.ModeSymlink != 0 {
			// Preserve the installer-created macOS bundle symlink
			// (~/.patkp/bin/patkp -> ../PatchKeep.app/Contents/MacOS/patkp)
			// when it resolves to the running executable inside the local bundle.
			if dstReal, rerr := filepath.EvalSymlinks(dst); rerr == nil {
				if dstRealInfo, serr := os.Stat(dstReal); serr == nil && dstRealInfo.Mode().IsRegular() && os.SameFile(srcInfo, dstRealInfo) {
					expectedBundleBin := filepath.Join(patchkeepDir, "PatchKeep.app", "Contents", "MacOS", installedBinaryName())
					if expInfo, eerr := os.Stat(expectedBundleBin); eerr == nil && os.SameFile(dstRealInfo, expInfo) {
						return absPath(dst)
					}
				}
			}
		} else if dstLinfo.Mode().IsRegular() {
			if os.SameFile(srcInfo, dstLinfo) {
				if dstLinfo.Mode()&0o100 == 0 {
					_ = os.Chmod(dst, 0o755)
				}
				return absPath(dst)
			}
			if srcBytes, rerr := os.ReadFile(srcReal); rerr == nil {
				if dstBytes, derr := os.ReadFile(dst); derr == nil && sha256.Sum256(srcBytes) == sha256.Sum256(dstBytes) {
					if dstLinfo.Mode()&0o100 == 0 {
						_ = os.Chmod(dst, 0o755)
					}
					return absPath(dst)
				}
			}
		}
	}
	srcFile, err := os.Open(srcReal)
	if err != nil {
		return ""
	}
	defer srcFile.Close()
	tmp, err := os.CreateTemp(binDir, "patkp-bin-*")
	if err != nil {
		return ""
	}
	tmpPath := tmp.Name()
	if _, err := io.Copy(tmp, srcFile); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return ""
	}
	if err := tmp.Chmod(0o700); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return ""
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpPath)
		return ""
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		os.Remove(tmpPath)
		return ""
	}
	return absPath(dst)
}

// ensureInstalledTools materializes the embedded helper and installs the running
// patchkeep binary into <patchkeepDir>/bin/ so console commands referencing
// ~/.patchkeep/bin/ work after both `collect --zero-identity` and `collect --setup`.
func ensureInstalledTools(patchkeepDir string) (binPath, helperPath string) {
	if patchkeepDir == "" {
		return "", ""
	}
	helperPath = materializeEmbeddedHelper(patchkeepDir)
	exe, err := os.Executable()
	if err != nil || exe == "" {
		return "", helperPath
	}
	base := strings.ToLower(filepath.Base(exe))
	if strings.HasSuffix(base, ".test") || strings.HasSuffix(base, ".test.exe") {
		return "", helperPath
	}
	binPath = installBinaryTo(exe, patchkeepDir)
	return binPath, helperPath
}

var helperStepRe = regexp.MustCompile(`^\s*([1-5])/5\s+(.+)$`)

func friendlyReason(reason string) string {
	switch reason {
	case reasonSubject:
		return "this repo's own root package (kept local by default for privacy)"
	case reasonPrivate:
		return "matches a private pattern (kept local for privacy)"
	case reasonSameOrg:
		return "shares org with this repo — likely private (kept local by default)"
	case reasonRegistry:
		return "custom/private registry URL (kept local for privacy)"
	case reasonHost:
		return "internal or unqualified host name (kept local for privacy)"
	case reasonVersion:
		return "local or unpublished version (kept local for privacy)"
	case reasonLocal:
		return "local directory replacement (kept local for privacy)"
	case reasonChosen:
		return "kept local by your earlier choice"
	default:
		return reason
	}
}

// reviewableHeld collects every trackable held/omitted identity from p (including
// the repo's own root package, reasonSubject, and previously kept items) so the
// review never hides why an item was omitted.
func reviewableHeld(p Projection) []heldChoice {
	seen := map[string]bool{}
	var out []heldChoice
	add := func(list []Held) {
		for _, h := range onePerIdentity(list) {
			id := h.Identity()
			if seen[id] || !validIdentity(id) {
				continue
			}
			seen[id] = true
			out = append(out, heldChoice{
				identity: id,
				reason:   friendlyReason(h.Reason),
				track:    false,
			})
		}
	}
	add(p.Pending)
	add(p.Kept)
	sort.Slice(out, func(i, j int) bool { return out[i].identity < out[j].identity })
	return out
}

// applySendAll records explicit Track consent for every reviewable held/own
// identity in p (including reasonSubject) and returns the updated Consent.
func applySendAll(cfg Config, p Projection) (Consent, error) {
	items := reviewableHeld(p)
	var track []string
	for _, it := range items {
		track = append(track, it.identity)
	}
	if len(track) > 0 {
		if err := recordConsentInteractive(cfg, track, nil); err != nil {
			return Consent{}, err
		}
	}
	return readConsent(cfg.Consent)
}

// attachHeldLocations resolves the local manifest/file path on disk for each
// omitted/held identity (strictly for local review display, never sent).
func attachHeldLocations(targets []discoveredTarget, items []heldChoice) {
	if len(targets) == 0 || len(items) == 0 {
		return
	}
	wanted := map[string]bool{}
	for _, it := range items {
		wanted[it.identity] = true
	}
	found := map[string]string{}
	fallbackByEco := map[string]string{}
	fallbackAny := ""

	for _, t := range targets {
		if t.Path == "" || t.Stack == "host" {
			continue
		}
		if fallbackAny == "" {
			fallbackAny = tilde(t.Path)
		}
		switch t.Stack {
		case "go-binary", "sbom":
			for id := range wanted {
				if _, ok := found[id]; !ok {
					found[id] = tilde(t.Path)
				}
			}
			continue
		}
		// Check npm package.json & package-lock.json in t.Path.
		pkgJSON := filepath.Join(t.Path, "package.json")
		if data, err := readBoundedRelWithinRoot(t.Path, "package.json", 256<<10); err == nil {
			var pkg struct {
				Name string `json:"name"`
			}
			if json.Unmarshal(data, &pkg) == nil && pkg.Name != "" {
				id := "npm/" + pkg.Name
				if wanted[id] {
					found[id] = tilde(pkgJSON)
				}
			}
		}
		lockName := "package-lock.json"
		lockJSON := filepath.Join(t.Path, lockName)
		if _, err := os.Lstat(lockJSON); err != nil {
			lockName = "npm-shrinkwrap.json"
			lockJSON = filepath.Join(t.Path, lockName)
		}
		if data, err := readBoundedRelWithinRoot(t.Path, lockName, 8<<20); err == nil {
			if _, ok := fallbackByEco["npm"]; !ok {
				fallbackByEco["npm"] = tilde(lockJSON)
			}
			var lock struct {
				Name     string `json:"name"`
				Packages map[string]struct {
					Name string `json:"name"`
				} `json:"packages"`
			}
			if json.Unmarshal(data, &lock) == nil {
				if lock.Name != "" && wanted["npm/"+lock.Name] {
					if _, ok := found["npm/"+lock.Name]; !ok {
						if exists(pkgJSON) {
							found["npm/"+lock.Name] = tilde(pkgJSON)
						} else {
							found["npm/"+lock.Name] = tilde(lockJSON)
						}
					}
				}
				for relKey, entry := range lock.Packages {
					name := entry.Name
					if name == "" && relKey != "" {
						// Derive npm package name from trailing node_modules/<name>.
						if idx := strings.LastIndex(relKey, "node_modules/"); idx >= 0 {
							name = relKey[idx+len("node_modules/"):]
						}
					}
					if name == "" {
						continue
					}
					id := "npm/" + name
					if !wanted[id] {
						continue
					}
					if relKey == "" {
						if exists(pkgJSON) {
							found[id] = tilde(pkgJSON)
						} else {
							found[id] = tilde(lockJSON)
						}
						continue
					}
					// Prefer workspace/local subfolder paths over node_modules.
					isNodeMod := strings.Contains(relKey, "node_modules/")
					if _, already := found[id]; !already || !isNodeMod {
						cand := filepath.Join(t.Path, filepath.FromSlash(relKey), "package.json")
						if exists(cand) {
							found[id] = tilde(cand)
						} else {
							found[id] = tilde(filepath.Join(t.Path, filepath.FromSlash(relKey)))
						}
					}
				}
			}
		}
		// Check Go module declaration in go.mod.
		goMod := filepath.Join(t.Path, "go.mod")
		if data, err := readBoundedRelWithinRoot(t.Path, "go.mod", 256<<10); err == nil {
			if _, ok := fallbackByEco["golang"]; !ok {
				fallbackByEco["golang"] = tilde(goMod)
			}
			for _, line := range strings.Split(string(data), "\n") {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "module ") {
					modPath := strings.TrimSpace(strings.TrimPrefix(line, "module "))
					modPath = strings.Trim(modPath, `"'`)
					if modPath != "" && wanted["golang/"+modPath] {
						found["golang/"+modPath] = tilde(goMod)
					}
					break
				}
			}
		}
		// Check Python uv.lock or requirements.txt in t.Path.
		if uvLock := filepath.Join(t.Path, "uv.lock"); exists(uvLock) {
			if _, ok := fallbackByEco["pypi"]; !ok {
				fallbackByEco["pypi"] = tilde(uvLock)
			}
		} else if reqTxt := filepath.Join(t.Path, "requirements.txt"); exists(reqTxt) {
			if _, ok := fallbackByEco["pypi"]; !ok {
				fallbackByEco["pypi"] = tilde(reqTxt)
			}
		}
		// Check native offline lockfiles and GitHub Actions workflows.
		for _, pair := range []struct{ eco, file string }{
			{"cargo", "Cargo.lock"},
			{"composer", "composer.lock"},
			{"nuget", "packages.lock.json"},
			{"gem", "Gemfile.lock"},
			{"maven", "gradle.lockfile"},
			{"hex", "mix.lock"},
			{"pub", "pubspec.lock"},
		} {
			if p := filepath.Join(t.Path, pair.file); exists(p) {
				if _, ok := fallbackByEco[pair.eco]; !ok {
					fallbackByEco[pair.eco] = tilde(p)
				}
			}
		}
		if t.Stack == "githubactions" {
			if _, ok := fallbackByEco["githubactions"]; !ok {
				fallbackByEco["githubactions"] = tilde(t.Path)
			}
		}
	}

	for i := range items {
		id := items[i].identity
		if loc, ok := found[id]; ok {
			items[i].location = loc
			continue
		}
		eco, _, _ := strings.Cut(id, "/")
		if loc, ok := fallbackByEco[eco]; ok {
			items[i].location = loc
			continue
		}
		items[i].location = fallbackAny
	}
}

func (u *termUI) scanOneTarget(ctx context.Context, helper, cfgPath, folder string, cfg Config, t discoveredTarget) error {
	return u.scanOneTargetWithCache(ctx, helper, cfgPath, folder, cfg, t, nil)
}

func (u *termUI) scanOneTargetWithCache(ctx context.Context, helper, cfgPath, folder string, cfg Config, t discoveredTarget, ociCache *OCIScanCache) error {
	switch t.Stack {
	case "docker-container", "docker-image", "docker-tar":
		o := options{config: cfgPath}
		label := "container " + t.Path
		switch t.Stack {
		case "docker-container":
			o.container = t.Path
		case "docker-image":
			o.image = t.Path
			label = "image " + t.Path
		case "docker-tar":
			o.tar = t.Path
			label = "archive " + tilde(t.Path)
		}
		return u.runScanWithProgress("Scanning "+label+" (read-only)", label, func(onBytes func(int64)) error {
			return refreshContainerInventoryLockedWithProgress(ctx, o, cfg, onBytes)
		})
	case "oci-image":
		spec := decodeOCITargetSpec(t.Path)
		o := options{config: cfgPath, stack: "oci-image", image: spec.Image, platform: spec.Platform}
		pre := u.preScannedOCI[t.Path]
		delete(u.preScannedOCI, t.Path)
		return u.runScanWithProgress("Streaming OCI image "+spec.Image+" (read-only, no Docker)", spec.Image, func(func(int64)) error {
			return refreshOCIOrK8sInventoryLockedWithCache(ctx, o, cfg, pre, ociCache)
		})
	case "k8s-workload":
		spec, ok := decodeK8sTargetSpec(t.Path)
		if !ok {
			return errUsage
		}
		o := options{
			config:      cfgPath,
			stack:       "k8s-workload",
			kubeContext: spec.Context,
			namespace:   spec.Namespace,
			workload:    spec.Workload,
			container:   spec.Container,
			platform:    spec.Platform,
		}
		pre := u.preScannedOCI[t.Path]
		delete(u.preScannedOCI, t.Path)
		label := fmt.Sprintf("%s/%s (%s)", spec.Namespace, spec.Workload, spec.Container)
		return u.runScanWithProgress("Scanning Kubernetes target "+label+" (read-only)", label, func(func(int64)) error {
			return refreshOCIOrK8sInventoryLockedWithCache(ctx, o, cfg, pre, ociCache)
		})
	case "k8s-scope":
		spec, ok := decodeK8sScopeSpec(t.Path)
		if !ok {
			return errUsage
		}
		pre := u.preScannedOCI[t.Path]
		delete(u.preScannedOCI, t.Path)
		label := formatK8sScopeShort(spec)
		return u.runScanWithProgress("Scanning Kubernetes scope "+label+" (read-only)", label, func(func(int64)) error {
			return refreshK8sScopeInventoryLockedWithCache(ctx, cfgPath, cfg, spec, pre, ociCache)
		})
	case "cargo", "composer", "nuget", "gem", "gradle", "hex", "pub", "githubactions":
		label := tilde(t.Path)
		fmt.Fprintf(u.out, "\n  %s Scanning %s (%s, offline)…\n", u.paint(colCyan, "…"), label, stackDisplayLabel(t.Stack))
		if err := refreshLockfileInventoryLocked(t.Stack, t.Path, cfgPath, cfg); err != nil {
			return err
		}
		fmt.Fprintf(u.out, "  %s Scanned %s.\n", u.paint(colGreen, u.markOK()), label)
		return nil
	case "os", "homebrew", "brew":
		st := canonicalMachineStack(t.Stack)
		label := "this machine's operating system"
		if st == "homebrew" {
			label = "Homebrew Cellar & Caskroom"
		}
		fmt.Fprintf(u.out, "\n  %s Scanning %s (offline)…\n", u.paint(colCyan, "…"), label)
		summary, err := refreshMachineInventoryLocked(st, cfgPath, cfg)
		if err != nil {
			return err
		}
		fmt.Fprintf(u.out, "  %s Scanned %s.\n", u.paint(colGreen, u.markOK()), summary)
		return nil
	}
	for attempt := 0; attempt < 2; attempt++ {
		if helper != "" {
			args := []string{helper, "--plain", "--collector", self(), "--config", cfgPath}
			switch t.Stack {
			case "host":
				args = append(args, "--stack", "host")
			case "go-binary":
				args = append(args, "--stack", "go-binary")
			case "sbom":
				args = append(args, "--stack", "sbom", "--sbom", t.Path)
			case "", "auto":
				args = append(args, "--repo", t.Path)
			default:
				args = append(args, "--repo", t.Path, "--stack", t.Stack)
			}
			outText, runErr := u.runHelperWithProgress(ctx, args, t.Stack, t.Path)
			if runErr != nil {
				heldFile := filepath.Join(folder, "held-names.txt")
				if attempt == 0 && exists(heldFile) {
					if ids, rerr := readIdentities(heldFile); rerr == nil && len(ids) > 0 {
						fmt.Fprintf(u.out, "\n  %s %s workspace or private %s your choice before scanning can finish.\n",
							u.paint(colAmber, "!"), thousands(len(ids)), pluralWord(len(ids), "package needs", "packages need"))
						var items []heldChoice
						for _, id := range ids {
							items = append(items, heldChoice{identity: id, reason: "workspace or private package"})
						}
						track, keep, ok, herr := u.reviewHeldNames(items)
						if herr != nil {
							return herr
						}
						if !ok {
							fmt.Fprintln(u.out, "  Cancelled. Nothing was sent.")
							return errCancelScan
						}
						if err := recordConsentInteractive(cfg, track, keep); err != nil {
							return err
						}
						_ = os.Remove(heldFile)
						fmt.Fprintf(u.out, "  %s Saved choices (%d kept local, %d tracked). Re-checking…\n",
							u.paint(colGreen, u.markOK()), len(keep), len(track))
						continue
					}
				}
				fmt.Fprintln(u.out)
				cleaned := sanitizeStagedHelperOutput(outText, cfgPath)
				printedReason := false
				var refusalLine string
				for _, line := range strings.Split(strings.TrimSpace(cleaned), "\n") {
					trimmed := strings.TrimSpace(line)
					if trimmed != "" {
						fmt.Fprintf(u.out, "  %s\n", line)
						printedReason = true
						if refusalLine == "" {
							if strings.HasPrefix(trimmed, "x ") {
								refusalLine = strings.TrimSpace(strings.TrimPrefix(trimmed, "x "))
							} else if strings.HasPrefix(trimmed, "✕ ") {
								refusalLine = strings.TrimSpace(strings.TrimPrefix(trimmed, "✕ "))
							}
						}
					}
				}
				if refusalLine != "" {
					return fmt.Errorf("scan stopped: %s", refusalLine)
				}
				// never emit a bare "scan stopped; nothing was sent"
				// without surfacing the concrete underlying error reason.
				if !printedReason {
					return fmt.Errorf("scan stopped (%v); nothing was sent", runErr)
				}
				return errors.New("scan stopped; nothing was sent")
			}
		} else if isNativeRepoStack(t.Stack) {
			// pure-Go offline extraction for npm, yarn,
			// python, and go-modules when no /bin/sh helper is present (native Windows).
			label := tilde(t.Path)
			fmt.Fprintf(u.out, "\n  %s Scanning %s (%s, offline)…\n", u.paint(colCyan, "…"), label, stackDisplayLabel(t.Stack))
			if err := refreshNativeRepoInventoryLocked(ctx, t.Stack, t.Path, cfgPath, cfg, false); err != nil {
				return err
			}
			fmt.Fprintf(u.out, "  %s Scanned %s.\n", u.paint(colGreen, u.markOK()), label)
			return nil
		} else if t.Stack == "go-binary" {
			return nil
		} else if t.Stack == "sbom" {
			data, err := os.ReadFile(t.Path)
			if err != nil {
				return err
			}
			if err := writeAtomic(cfg.Input, data); err != nil {
				return err
			}
		} else {
			return errors.New(u.missingHelperError())
		}
		return nil
	}
	return errors.New("scan stopped after reviewing held items; nothing was sent")
}

var errCancelScan = errors.New("scan cancelled")

// readyToSendActions builds the Ready-to-send menu choices. When there is only
// 1 held/local item (common for a repo's own root package), it omits the
// redundant "Choose per package" picker and shows the two direct choices.
func readyToSendActions(p Projection, reviewable []heldChoice, allowEmpty bool, serverURL string) []menuItem {
	var actions []menuItem
	canSendPublic := len(p.Rows) > 0 || allowEmpty
	if !canSendPublic && len(reviewable) > 0 {
		// when every package is held local and
		// 0 public rows remain, never default Enter to sending held items.
		cancelHint := fmt.Sprintf("recommended · keeps all %d local", len(reviewable))
		if len(reviewable) == 1 {
			cancelHint = "recommended · keeps 1 item local"
		}
		actions = append(actions, menuItem{
			id:    "cancel",
			label: "Cancel (send nothing)",
			hint:  cancelHint,
		})
		if len(reviewable) > 1 {
			actions = append(actions, menuItem{
				id:    "decide",
				label: fmt.Sprintf("Choose per package (%d local items)", len(reviewable)),
				hint:  "↑/↓ + Space to toggle Track / Keep local",
			})
		}
		actions = append(actions,
			menuItem{id: "payload", label: "Inspect exact outgoing JSON payload", hint: "see exact bytes before sending"},
			menuItem{id: "diag", label: "Sorting looks wrong? Send diagnostic report", hint: "opt-in · preview before sending"},
		)
		if len(reviewable) == 1 {
			only := reviewable[0].identity
			actions = append(actions, menuItem{
				id:    "sendall",
				label: "Send 0 public + 1 local (1 total)",
				hint:  "also includes " + only,
			})
		} else {
			actions = append(actions, menuItem{
				id:    "sendall",
				label: fmt.Sprintf("Send 0 public + %d local (%s total)", len(reviewable), thousands(len(reviewable))),
				hint:  "records consent & sends all",
			})
		}
		return actions
	}
	if len(reviewable) == 1 {
		only := reviewable[0].identity
		if canSendPublic {
			actions = append(actions, menuItem{
				id:    "send",
				label: fmt.Sprintf("Send %s public %s (keep 1 local)", thousands(len(p.Rows)), pluralWord(len(p.Rows), "package", "packages")),
				hint:  "recommended · keeps " + only + " local",
			})
		}
		actions = append(actions, menuItem{
			id:    "sendall",
			label: fmt.Sprintf("Send %s public + 1 local (%s total)", thousands(len(p.Rows)), thousands(len(p.Rows)+1)),
			hint:  "also includes " + only,
		})
	} else if len(reviewable) > 1 {
		if canSendPublic {
			actions = append(actions, menuItem{
				id:    "send",
				label: fmt.Sprintf("Send %s public %s (keep %d local)", thousands(len(p.Rows)), pluralWord(len(p.Rows), "package", "packages"), len(reviewable)),
				hint:  fmt.Sprintf("recommended · keeps %d items local", len(reviewable)),
			})
		}
		actions = append(actions,
			menuItem{
				id:    "sendall",
				label: fmt.Sprintf("Send %s public + %d local (%s total)", thousands(len(p.Rows)), len(reviewable), thousands(len(p.Rows)+len(reviewable))),
				hint:  "records consent & sends all",
			},
			menuItem{
				id:    "decide",
				label: fmt.Sprintf("Choose per package (%d local items)", len(reviewable)),
				hint:  "↑/↓ + Space to toggle Track / Keep local",
			},
		)
	} else if canSendPublic {
		sendLabel := fmt.Sprintf("Send %s to PatchKeep now", plural(len(p.Rows), "package", "packages"))
		if len(p.Rows) == 0 && allowEmpty {
			sendLabel = "Send host count to PatchKeep now (0 packages, counts only)"
		}
		actions = append(actions, menuItem{id: "send", label: sendLabel, hint: "over TLS to " + serverURL})
	}
	actions = append(actions,
		menuItem{id: "payload", label: "Inspect exact outgoing JSON payload", hint: "see exact bytes before sending"},
		menuItem{id: "diag", label: "Sorting looks wrong? Send diagnostic report", hint: "opt-in · preview before sending"},
		menuItem{id: "cancel", label: "Cancel (send nothing)", hint: ""},
	)
	return actions
}

// viewScrollable renders an in-place scrollable, filterable text viewer that
// collapses cleanly on q/Esc so large JSON payloads never flood scrollback.
func (u *termUI) viewScrollable(title, subtitle string, allLines []string) error {
	_, err := u.viewScrollableMode(title, subtitle, allLines, false)
	return err
}

// viewScrollableConfirm is like viewScrollable, except Enter continues to the
// next step (returning confirmed=true) and q/Esc goes back (confirmed=false).
func (u *termUI) viewScrollableConfirm(title, subtitle string, allLines []string) (bool, error) {
	return u.viewScrollableMode(title, subtitle, allLines, true)
}

func (u *termUI) viewScrollableMode(title, subtitle string, allLines []string, enterContinues bool) (bool, error) {
	if len(allLines) == 0 {
		return true, nil
	}
	if !u.deco {
		fmt.Fprintln(u.out)
		fmt.Fprintln(u.out, title)
		if subtitle != "" {
			fmt.Fprintln(u.out, subtitle)
		}
		for _, l := range allLines {
			fmt.Fprintln(u.out, l)
		}
		return true, nil
	}

	u.enterRaw()
	defer u.exitRaw()
	fmt.Fprint(u.out, hideCur)
	defer fmt.Fprint(u.out, showCur)

	budget := u.lineBudget()
	const viewHeight = 18
	type indexedLine struct {
		num  int
		text string
	}
	filter := ""
	filtering := false
	var filterRunes []rune
	var visible []indexedLine
	rebuild := func() {
		visible = visible[:0]
		lowF := strings.ToLower(filter)
		for i, l := range allLines {
			if lowF == "" || strings.Contains(strings.ToLower(l), lowF) {
				visible = append(visible, indexedLine{num: i + 1, text: l})
			}
		}
	}
	rebuild()

	top := 0
	headerLines := 3
	if subtitle != "" {
		headerLines++
	}
	// leading blank + header + viewHeight body rows + 1 footer status row
	bodyAndFooter := viewHeight + 1
	totalLines := headerLines + bodyAndFooter

	fmt.Fprintln(u.out)
	fmt.Fprintln(u.out, u.paint(colBold, truncateRunes(title, budget)))
	if subtitle != "" {
		fmt.Fprintln(u.out, u.paint(colDim, truncateRunes(subtitle, budget)))
	}
	keyHint := "  ↑/↓ scroll · Space/b page · / filter · g/G top/end · ←/q back"
	if enterContinues {
		keyHint = "  ↑/↓ scroll · Space/b page · / filter · →/Enter continue · ←/q cancel"
	}
	fmt.Fprintln(u.out, u.paint(colDim, truncateRunes(keyHint, budget)))
	fmt.Fprintln(u.out)

	sep := "│"
	if !u.utf {
		sep = "|"
	}
	gutterCols := 7 // " 1234 │ "
	contentBudget := max(budget-gutterCols, 12)

	draw := func(first bool) {
		if !first {
			fmt.Fprintf(u.out, "\x1b[%dA", bodyAndFooter)
		}
		maxTop := max(len(visible)-viewHeight, 0)
		if top > maxTop {
			top = maxTop
		}
		if top < 0 {
			top = 0
		}
		for row := 0; row < viewHeight; row++ {
			fmt.Fprint(u.out, clearLn)
			idx := top + row
			if idx < len(visible) {
				item := visible[idx]
				clipped := truncateRunes(item.text, contentBudget)
				fmt.Fprintf(u.out, "%s %s\n",
					u.paint(colDim, fmt.Sprintf("%4d %s", item.num, sep)),
					u.colorizeJSONLine(clipped, filter))
			} else if row == 0 && len(visible) == 0 {
				fmt.Fprintf(u.out, "  %s\n", u.paint(colAmber, "No lines match filter \""+filter+"\" (press / then Enter to clear)"))
			} else {
				fmt.Fprintln(u.out)
			}
		}
		fmt.Fprint(u.out, clearLn)
		if filtering {
			prompt := fmt.Sprintf("  Filter: /%s_  (Enter apply · Esc cancel)", string(filterRunes))
			fmt.Fprintln(u.out, u.paint(colAmber+colBold, truncateRunes(prompt, budget)))
		} else {
			end := min(top+viewHeight, len(visible))
			start := 0
			if len(visible) > 0 {
				start = top + 1
			}
			pct := 100
			if len(visible) > 0 {
				pct = (end * 100) / len(visible)
			}
			status := fmt.Sprintf("  lines %d–%d of %d (%d%%)", start, end, len(visible), pct)
			if filter != "" {
				status += fmt.Sprintf(" · filter: %q (/ + Enter to clear)", filter)
			}
			fmt.Fprintln(u.out, u.paint(colDim, truncateRunes(status, budget)))
		}
	}

	draw(true)
	for {
		ev, err := u.readKey()
		if err != nil {
			u.collapseBlock(totalLines+1, "")
			return false, err
		}
		if filtering {
			switch ev.kind {
			case keyAbort:
				u.collapseBlock(totalLines+1, "")
				return false, errAbort
			case keyBack:
				filtering = false
				draw(false)
			case keyEnter:
				filter = strings.TrimSpace(string(filterRunes))
				filtering = false
				top = 0
				rebuild()
				draw(false)
			case keyBackspace:
				if len(filterRunes) > 0 {
					filterRunes = filterRunes[:len(filterRunes)-1]
				}
				draw(false)
			case keySpace:
				filterRunes = append(filterRunes, ' ')
				draw(false)
			case keyRune:
				if ev.r >= 32 {
					filterRunes = append(filterRunes, ev.r)
					draw(false)
				}
			}
			continue
		}
		switch ev.kind {
		case keyAbort:
			u.collapseBlock(totalLines+1, "")
			return false, errAbort
		case keyBack, keyLeft:
			u.collapseBlock(totalLines+1, "")
			return false, nil
		case keyEnter, keyRight:
			if enterContinues {
				u.collapseBlock(totalLines+1, "")
				return true, nil
			}
		case keyUp:
			top--
			draw(false)
		case keyDown:
			top++
			draw(false)
		case keyPgUp:
			top -= viewHeight
			draw(false)
		case keyPgDn, keySpace:
			top += viewHeight
			draw(false)
		case keyRune:
			switch ev.r {
			case 'q', 'Q':
				u.collapseBlock(totalLines+1, "")
				return false, nil
			case 'k', 'K':
				top--
				draw(false)
			case 'j', 'J':
				top++
				draw(false)
			case 'b', 'B':
				top -= viewHeight
				draw(false)
			case 'f', 'F':
				top += viewHeight
				draw(false)
			case 'g':
				top = 0
				draw(false)
			case 'G':
				top = len(visible)
				draw(false)
			case '/':
				filtering = true
				filterRunes = []rune(filter)
				draw(false)
			}
		}
	}
}

// failedTarget records one target that failed during a multi-target scan
// so the owner can inspect, retry, or skip it (on brand-new sources).
type failedTarget struct {
	target  discoveredTarget
	summary string
}

// collectOutcome captures the surviving targets, their staged sub-inventory
// files (when collected via the multi-target sub/ path), and any targets the
// owner explicitly chose to skip.
type collectOutcome struct {
	targets  []discoveredTarget
	subFiles []string
	skipped  []failedTarget
}

func conciseTargetErr(err error) string {
	if err == nil {
		return ""
	}
	line := strings.TrimSpace(strings.SplitN(err.Error(), "\n", 2)[0])
	if len(line) > 120 {
		line = line[:117] + "..."
	}
	return line
}

// collectTargetsIntoSource runs local extraction for targets into src.folder.
// When len(targets) > 1, every selected target is attempted before prompting
// on failures. allowSkip must only be true for brand-new sources that do not
// yet exist on the server (stageLocalScan), keeping existing/paired sources
// strictly fail-closed so omitted targets can never close findings.
func (u *termUI) collectTargetsIntoSource(ctx context.Context, src *localSource, targets []discoveredTarget, allowSkip bool) (collectOutcome, error) {
	primary := targets[0]
	combined := len(targets) > 1
	stagedScope := !combined && primary.Stack == "k8s-scope"
	if !combined && primary.Stack == "go-binary" {
		if err := u.setSourceBinary(src, primary.Path); err != nil {
			return collectOutcome{}, err
		}
	}
	helper := materializeEmbeddedHelper(u.patchkeepDir)
	if helper == "" && targetsNeedShellHelper(targets) {
		return collectOutcome{}, errors.New(u.missingHelperError())
	}
	// sync GOPRIVATE/GONOPROXY/GONOSUMDB into source.json via an
	// inline TUI prompt before scanning Go targets so users never hand-edit JSON.
	if err := u.syncGoPrivatePatternsInteractive(ctx, src, targets); err != nil {
		return collectOutcome{}, err
	}

	if !combined && !stagedScope {
		if err := u.scanOneTarget(ctx, helper, src.cfgPath, src.folder, src.cfg, primary); err != nil {
			return collectOutcome{}, err
		}
		return collectOutcome{targets: targets}, nil
	}
	baseRaw, err := os.ReadFile(src.cfgPath)
	if err != nil {
		return collectOutcome{}, err
	}
	var baseCfg Config
	if err := strictJSON(baseRaw, &baseCfg); err != nil {
		return collectOutcome{}, err
	}
	liveKind := combinedTargetsLiveKind(targets)
	// A go-binary source intentionally stores an external binary path
	// in cfg.Input; when switching to non-live combined repository manifests,
	// validate the intended new inventory.json destination and leave the
	// external binary untouched.
	dstInput := src.cfg.Input
	if baseCfg.Format == "go-binary" && liveKind == "" && src.folder != "" {
		dstInput = filepath.Join(src.folder, "inventory.json")
	}
	if src.folder != "" && !pathWithinDir(dstInput, src.folder) {
		return collectOutcome{}, errors.New("collect: combined scan refuses to overwrite an input path outside the source folder; nothing sent")
	}
	if liveKind != "" {
		if baseCfg.Format != "" && baseCfg.Format != "cyclonedx" {
			return collectOutcome{}, fmt.Errorf("collect: combined container/Kubernetes scan requires a CycloneDX source config (format %q cannot be overwritten); nothing sent", baseCfg.Format)
		}
	} else if baseCfg.Format != "" && baseCfg.Format != "projection" && baseCfg.Format != "go-binary" {
		return collectOutcome{}, fmt.Errorf("collect: combined scan requires a projection source config (format %q cannot be overwritten); nothing sent", baseCfg.Format)
	}
	// Stage combined sub-target scans in an isolated temporary
	// directory with private scratch spools so unconfirmed interactive scans
	// never contend with or overwrite an active scheduled refresh.
	subDir, err := os.MkdirTemp(src.folder, ".stage-*")
	if err != nil {
		return collectOutcome{}, err
	}
	_ = os.Chmod(subDir, 0o700)
	cleanupStage := true
	defer func() {
		if cleanupStage {
			_ = os.RemoveAll(subDir)
		}
	}()
	ociCache := NewOCIScanCache()

	okDone := make([]bool, len(targets))
	okSubFiles := make([]string, len(targets))
	pendingIdx := make([]int, len(targets))
	for i := range targets {
		pendingIdx[i] = i
	}

	for {
		var failedIdx []int
		failedSummary := make(map[int]string)

		for _, i := range pendingIdx {
			t := targets[i]
			subInv := filepath.Join(subDir, fmt.Sprintf("sub-%d.json", i))
			subCfgPath := filepath.Join(subDir, fmt.Sprintf("sub-%d.config.json", i))
			subCfg := baseCfg
			subCfg.Input = subInv
			subCfg.Format = ""
			subCfg.Spool = filepath.Join(subDir, fmt.Sprintf("sub-%d.spool", i))
			// Resolve relative paths from src.folder so sub-config inside .stage-* points to the real files.
			if !filepath.IsAbs(subCfg.Token) {
				subCfg.Token = absPath(filepath.Join(src.folder, subCfg.Token))
			}
			if subCfg.CA != "" && !filepath.IsAbs(subCfg.CA) {
				subCfg.CA = absPath(filepath.Join(src.folder, subCfg.CA))
			}
			if !filepath.IsAbs(subCfg.Consent) {
				subCfg.Consent = absPath(filepath.Join(src.folder, subCfg.Consent))
			}
			b, _ := json.MarshalIndent(subCfg, "", "  ")
			if err := writeAtomic(subCfgPath, append(b, '\n')); err != nil {
				return collectOutcome{}, err
			}
			loadedSub, err := loadConfig(subCfgPath)
			if err != nil {
				return collectOutcome{}, err
			}
			// Clear any stale held-names.txt or partial sub-inventory before scanning this target.
			_ = os.Remove(filepath.Join(subDir, "held-names.txt"))
			_ = os.Remove(subInv)
			if err := u.scanOneTargetWithCache(ctx, helper, subCfgPath, subDir, loadedSub, t, ociCache); err != nil {
				if errors.Is(err, errCancelScan) || errors.Is(err, errAbort) || errors.Is(err, errExit) {
					return collectOutcome{}, err
				}
				if stagedScope {
					return collectOutcome{}, err
				}
				failedIdx = append(failedIdx, i)
				failedSummary[i] = conciseTargetErr(err)
				continue
			}
			okDone[i] = true
			okSubFiles[i] = subInv
		}

		var survTargets []discoveredTarget
		var survSubFiles []string
		var skipped []failedTarget
		for i, t := range targets {
			if okDone[i] {
				survTargets = append(survTargets, t)
				survSubFiles = append(survSubFiles, okSubFiles[i])
			} else {
				skipped = append(skipped, failedTarget{target: t, summary: failedSummary[i]})
			}
		}

		if len(failedIdx) == 0 {
			cleanupStage = false
			return collectOutcome{targets: survTargets, subFiles: survSubFiles}, nil
		}

		// Present consolidated recovery summary + menu.
		fmt.Fprintln(u.out)
		fmt.Fprintf(u.out, "  %s %d of %d targets scanned; %d could not be scanned:\n",
			u.paint(colAmber+colBold, "!"), len(survTargets), len(targets), len(skipped))
		for _, sk := range skipped {
			label := fmt.Sprintf("%s · %s", stackDisplayLabel(sk.target.Stack), tilde(sk.target.Path))
			if sk.summary != "" {
				fmt.Fprintf(u.out, "    %s %s — %s\n", u.paint(colRed, u.markX()), label, u.paint(colDim, sk.summary))
			} else {
				fmt.Fprintf(u.out, "    %s %s\n", u.paint(colRed, u.markX()), label)
			}
		}
		if !allowSkip && len(survTargets) > 0 {
			fmt.Fprintf(u.out, "  %s Skipping failed targets is unavailable on an existing source (omitting a previously scanned target would close its findings).\n",
				u.paint(colDim, "·"))
		}

		var actions []menuItem
		if allowSkip && len(survTargets) > 0 {
			actions = append(actions, menuItem{
				id:    "skip",
				label: fmt.Sprintf("Skip failed and continue with %d scanned", len(survTargets)),
				hint:  "review before anything is sent",
			})
		}
		if len(survTargets) == 0 {
			actions = append(actions, menuItem{
				id:    "retry",
				label: fmt.Sprintf("Retry all %s", plural(len(failedIdx), "failed target", "failed targets")),
				hint:  "re-scan after fixing the issue",
			})
		} else {
			actions = append(actions, menuItem{
				id:    "retry",
				label: fmt.Sprintf("Retry %s", plural(len(failedIdx), "failed target", "failed targets")),
				hint:  "re-scan only the failed targets",
			})
		}
		cancelHint := "nothing is sent"
		if !allowSkip {
			cancelHint = "keeps your previous inventory unchanged"
		}
		actions = append(actions, menuItem{
			id:    "cancel",
			label: "Cancel (send nothing)",
			hint:  cancelHint,
		})

		act, merr := u.chooseMenu("How would you like to continue?", "", actions)
		if merr != nil {
			return collectOutcome{}, merr
		}
		switch act {
		case "skip":
			if allowSkip && len(survTargets) > 0 {
				cleanupStage = false
				return collectOutcome{targets: survTargets, subFiles: survSubFiles, skipped: skipped}, nil
			}
			fmt.Fprintln(u.out, "  Nothing was sent.")
			return collectOutcome{}, errCancelScan
		case "retry":
			pendingIdx = failedIdx
			continue
		default:
			fmt.Fprintln(u.out, "  Nothing was sent.")
			return collectOutcome{}, errCancelScan
		}
	}
}

// scanTargetsReviewSend generates one or more inventories (merging them when
// len(targets) > 1), prints a transparent breakdown of every ready and omitted
// item (including the repo's own root package), offers Send public only /
// Send all / Choose per package / Inspect JSON, and sends only on confirmation.
func (u *termUI) scanTargetsReviewSend(ctx context.Context, src *localSource, targets []discoveredTarget) (bool, error) {
	if len(targets) == 0 {
		return false, errors.New("no scan target selected")
	}
	// Already-provisioned/paired sources stay strictly fail-closed on partial
	// failures (allowSkip=false) because server inventory history is unknown locally.
	outcome, err := u.collectTargetsIntoSource(ctx, src, targets, false)
	if err != nil {
		if errors.Is(err, errCancelScan) {
			return false, nil
		}
		return false, err
	}
	if len(outcome.subFiles) > 0 {
		stageDir := filepath.Dir(outcome.subFiles[0])
		if strings.HasPrefix(filepath.Base(stageDir), ".stage-") {
			defer os.RemoveAll(stageDir)
		}
	}
	sent, _, err := u.scanTargetsReviewSendStaged(ctx, src, outcome.targets, outcome.subFiles, outcome.skipped, nil)
	return sent, err
}

func (u *termUI) scanTargetsReviewSendStaged(ctx context.Context, src *localSource, targets []discoveredTarget, subFiles []string, skipped []failedTarget, provision func() (*localSource, error)) (bool, *localSource, error) {
	if len(targets) == 0 {
		return false, nil, errors.New("no scan target selected")
	}
	primary := targets[0]
	combined := len(targets) > 1
	stagedMode := combined || len(subFiles) > 0
	helper := materializeEmbeddedHelper(u.patchkeepDir)

	// Reload config + consent and inspect the projected inventory.
	cfg, err := loadConfig(src.cfgPath)
	if err != nil {
		return false, nil, err
	}
	src.cfg = cfg
	activeSrc := src

	ensureProvisioned := func() error {
		if provision == nil {
			return nil
		}
		stageDir := activeSrc.folder
		realSrc, perr := provision()
		if perr != nil {
			return perr
		}
		copiedSubs, cerr := copyStagedArtifacts(stageDir, realSrc, targets, subFiles, cfg.Private)
		if cerr != nil {
			return cerr
		}
		reloaded, lerr := loadConfig(realSrc.cfgPath)
		if lerr != nil {
			return lerr
		}
		realSrc.cfg = reloaded
		activeSrc = realSrc
		cfg = reloaded
		subFiles = copiedSubs
		provision = nil
		return nil
	}

	projectCurrent := func(consent Consent) (Projection, [32]byte, bool, []byte, error) {
		localSubs, lerr := sbomLocalSubjectsForTargetsChecked(targets)
		if lerr != nil {
			return Projection{}, [32]byte{}, false, nil, lerr
		}
		rules := Rules{Private: cfg.Private, Consent: consent, LocalSubjects: localSubs}
		if !stagedMode {
			if cfg.Format == "go-binary" {
				p, err := read(cfg, rules)
				return p, [32]byte{}, false, nil, err
			}
			data, rerr := readBoundedFile(cfg.Input)
			if rerr != nil {
				if errors.Is(rerr, ErrTooLarge) {
					return Projection{}, [32]byte{}, false, nil, ErrTooLarge
				}
				return Projection{}, [32]byte{}, false, nil, errInput
			}
			digest := sha256.Sum256(data)
			p, perr := Project(data, cfg.Format, rules)
			return p, digest, true, nil, perr
		}
		liveKind := combinedTargetsLiveKind(targets)
		dstInput := cfg.Input
		if cfg.Format == "go-binary" && liveKind == "" && activeSrc.folder != "" {
			dstInput = filepath.Join(activeSrc.folder, "inventory.json")
		}
		if activeSrc.folder != "" && !pathWithinDir(dstInput, activeSrc.folder) {
			return Projection{}, [32]byte{}, false, nil, errors.New("collect: combined scan refuses to overwrite an input path outside the source folder; nothing sent")
		}
		if liveKind != "" {
			if cfg.Format != "" && cfg.Format != "cyclonedx" {
				return Projection{}, [32]byte{}, false, nil, fmt.Errorf("collect: combined container/Kubernetes scan requires a CycloneDX source config (format %q cannot be overwritten); nothing sent", cfg.Format)
			}
			rawDocs := make([][]byte, 0, len(subFiles))
			for _, sf := range subFiles {
				data, rerr := os.ReadFile(sf)
				if rerr != nil {
					return Projection{}, [32]byte{}, false, nil, rerr
				}
				rawDocs = append(rawDocs, data)
			}
			if mergedCDX, ok, merr := mergeCycloneDXDocs(rawDocs, liveKind); merr != nil {
				return Projection{}, [32]byte{}, false, nil, merr
			} else if ok {
				// Validate the complete merged CycloneDX in
				// memory and keep cfg.Input untouched until confirmed under the
				// exclusive source spool lock.
				p, perr := Project(mergedCDX, "cyclonedx", rules)
				if perr != nil {
					return Projection{}, [32]byte{}, false, nil, perr
				}
				return p, sha256.Sum256(mergedCDX), true, mergedCDX, nil
			}
		}
		if cfg.Format != "" && cfg.Format != "projection" && cfg.Format != "go-binary" {
			return Projection{}, [32]byte{}, false, nil, fmt.Errorf("collect: combined scan requires a projection source config (format %q cannot be overwritten); nothing sent", cfg.Format)
		}
		var parts []Projection
		var allMods []GoMod
		for idx, sf := range subFiles {
			data, rerr := os.ReadFile(sf)
			if rerr != nil {
				return Projection{}, [32]byte{}, false, nil, rerr
			}
			// apply the combined target union consistently across review, preview, send, and rescan.
			part, perr := Project(data, "", rules)
			if perr != nil {
				return Projection{}, [32]byte{}, false, nil, perr
			}
			if idx < len(targets) {
				part.LiveTargetKind = higherPriorityLiveKind(part.LiveTargetKind, normalizeLiveTargetKind(targets[idx].Stack))
			}
			parts = append(parts, part)
			scope := fmt.Sprintf("target-%d", idx)
			if idx < len(targets) {
				scope = targetGoModScope(targets[idx].RelDir, targets[idx].Path, idx)
			}
			allMods = append(allMods, qualifyGoMods(scope, extractGoMods(data))...)
		}
		merged, mergedJSON, merr := mergeProjections(parts, allMods)
		if merr != nil {
			return Projection{}, [32]byte{}, false, nil, merr
		}
		if len(merged.Rows) > MaxRunRows {
			return Projection{}, [32]byte{}, false, nil, ErrTooMany
		}
		if _, perr := Project(mergedJSON, "projection", rules); perr != nil {
			return Projection{}, [32]byte{}, false, nil, perr
		}
		return merged, sha256.Sum256(mergedJSON), true, mergedJSON, nil
	}

	allowEmpty := len(targets) == 1 && primary.Stack == "host" && runtime.GOOS == "darwin"

	for {
		consent, err := readConsent(cfg.Consent)
		if err != nil {
			return false, activeSrc, err
		}
		p, reviewedDigest, hasReviewedDigest, stagedBytes, err := projectCurrent(consent)
		if err != nil {
			return false, activeSrc, err
		}
		reviewable := reviewableHeld(p)
		attachHeldLocations(targets, reviewable)

		// Show clear review summary.
		fmt.Fprintln(u.out)
		fmt.Fprintln(u.out, u.paint(colBold, "Review — nothing has been sent yet"))
		if len(p.Rows) > 0 {
			pkgWord := pluralWord(len(p.Rows), "package", "packages")
			readyHead := fmt.Sprintf("%s %s ready to send", thousands(len(p.Rows)), pkgWord)
			if p.Packages > len(p.Rows) && allDistroSourcePackages(p.Rows) {
				readyHead = fmt.Sprintf("%s source %s ready to send (from %s binary packages)", thousands(len(p.Rows)), pkgWord, thousands(p.Packages))
			}
			_, sampleHint := fitLabelHint(4, readyHead, "("+sampleRows(p.Rows, 3)+")", u.lineBudget())
			if sampleHint != "" {
				sampleHint = " " + u.paint(colDim, sampleHint)
			}
			fmt.Fprintf(u.out, "  %s %s%s\n",
				u.paint(colGreen+colBold, u.markOK()),
				u.paint(colBold, readyHead),
				sampleHint)
		} else if allowEmpty {
			fmt.Fprintf(u.out, "  %s 0 matched packages (%s Homebrew packages counted locally, not sent)\n",
				u.paint(colAmber, "!"), thousands(p.Omitted))
		} else {
			fmt.Fprintf(u.out, "  %s 0 packages ready to send (%s omitted)\n", u.paint(colAmber, "!"), thousands(p.Omitted))
		}
		if !allowEmpty || len(p.Rows) > 0 {
			u.renderOmittedBreakdown(p, reviewable)
		}
		if len(skipped) > 0 {
			var skippedLabels []string
			for _, sk := range skipped {
				skippedLabels = append(skippedLabels, fmt.Sprintf("%s · %s", stackDisplayLabel(sk.target.Stack), tilde(sk.target.Path)))
			}
			fmt.Fprintf(u.out, "  %s %s skipped (not included in this inventory): %s\n",
				u.paint(colAmber+colBold, "!"), plural(len(skipped), "target", "targets"), strings.Join(skippedLabels, ", "))
		}
		if p.ImageDigest != "" {
			if p.ImagePlatform != "" {
				fmt.Fprintf(u.out, "  %s Resolved image: %s (%s)\n", u.paint(colGreen, u.markOK()), p.ImageDigest, p.ImagePlatform)
			} else {
				fmt.Fprintf(u.out, "  %s Resolved image: %s\n", u.paint(colGreen, u.markOK()), p.ImageDigest)
			}
		}
		if p.InferredOrigin {
			fmt.Fprintf(u.out, "  %s Origin inferred from container/image package database (without repository-index verification).\n", u.paint(colAmber, "!"))
			fmt.Fprintf(u.out, "  %s Container scan covers OS packages only (not app dependencies like npm or pip).\n", u.paint(colAmber, "!"))
		}
		if eol := eolDistroLabels(p.Rows); len(eol) > 0 {
			fmt.Fprintf(u.out, "  %s End of life: %s no longer receives security fixes (no advisories matched; upgrade your base image).\n",
				u.paint(colAmber+colBold, "!"), strings.Join(eol, ", "))
		}
		if hasHomebrewRows(p) {
			fmt.Fprintf(u.out, "  %s %s\n", u.paint(colAmber, "!"), homebrewCuratedNotice)
		}
		if len(p.ExcludedMounts) > 0 {
			fmt.Fprintf(u.out, "  %s Mounted paths excluded from export: %s\n", u.paint(colAmber, "!"), strings.Join(p.ExcludedMounts, ", "))
		}

		actions := readyToSendActions(p, reviewable, allowEmpty, cfg.URL)
		act, err := u.chooseMenu("Ready to send?", "", actions)
		if err != nil || act == "" || act == "cancel" {
			fmt.Fprintln(u.out, "  Nothing was sent.")
			return false, activeSrc, err
		}
		switch act {
		case "decide":
			track, keep, ok, cerr := u.reviewHeldNames(reviewable)
			if cerr != nil {
				return false, activeSrc, cerr
			}
			if ok {
				if err := recordConsentInteractive(cfg, track, keep); err != nil {
					return false, activeSrc, err
				}
				fmt.Fprintf(u.out, "  %s Saved choices (%d kept local, %d tracked).\n",
					u.paint(colGreen, u.markOK()), len(keep), len(track))
			}
		case "payload":
			sp, err := openSpool(cfg.Spool)
			if err != nil {
				return false, activeSrc, err
			}
			st, err := sp.state()
			if err == nil {
				localSubs, lerr := sbomLocalSubjectsForTargetsChecked(targets)
				if lerr != nil {
					sp.close()
					return false, activeSrc, lerr
				}
				previewStack := combinedTargetsLiveKind(targets)
				if previewStack == "" && !combined && primary.Stack == "host" {
					previewStack = "host"
				}
				previewCfg := cfg
				var previewCleanup func()
				if stagedMode {
					// Never fall back to the previous cfg.Input when
					// previewing a staged combined or k8s-scope inventory.
					if len(stagedBytes) == 0 {
						sp.close()
						fmt.Fprintf(u.out, "\n  %s Could not prepare staged payload preview: staged inventory is empty.\n", u.paint(colAmber, "!"))
						continue
					}
					pdir, perr := os.MkdirTemp(activeSrc.folder, ".preview-*")
					if perr != nil {
						sp.close()
						fmt.Fprintf(u.out, "\n  %s Could not prepare staged payload preview: %v\n", u.paint(colAmber, "!"), perr)
						continue
					}
					_ = os.Chmod(pdir, 0o700)
					pinv := filepath.Join(pdir, "inventory.json")
					if werr := writeAtomic(pinv, stagedBytes); werr != nil {
						_ = os.RemoveAll(pdir)
						sp.close()
						fmt.Fprintf(u.out, "\n  %s Could not prepare staged payload preview: %v\n", u.paint(colAmber, "!"), werr)
						continue
					}
					previewCfg.Input = pinv
					if previewStack != "" {
						previewCfg.Format = "cyclonedx"
					} else {
						previewCfg.Format = "projection"
					}
					previewCleanup = func() { _ = os.RemoveAll(pdir) }
				}
				vTitle, vSub, vLines, verr := buildInspectPayloadLinesWithStack(sp, st, previewCfg, Rules{
					Private:       cfg.Private,
					Consent:       consent,
					LocalSubjects: localSubs,
				}, previewStack)
				if previewCleanup != nil {
					previewCleanup()
				}
				sp.close()
				if verr != nil {
					return false, activeSrc, verr
				}
				if serr := u.viewScrollable(vTitle, vSub, vLines); serr != nil {
					return false, activeSrc, serr
				}
			} else {
				sp.close()
			}
		case "diag":
			home, _ := os.UserHomeDir()
			pCopy := p
			di := DiagInput{
				Trigger:        "sort_feedback",
				Mode:           "interactive",
				Projection:     &pCopy,
				DetectedFormat: p.Format,
				Cwd:            u.cwd,
				HomeDir:        home,
			}
			if derr := u.diagConsentFlow(ctx, di); derr != nil {
				return false, activeSrc, derr
			}
		case "sendall":
			updatedConsent, cerr := applySendAll(cfg, p)
			if cerr != nil {
				return false, activeSrc, cerr
			}
			consent = updatedConsent
			if _, d2, ok2, b2, perr := projectCurrent(consent); perr != nil {
				return false, activeSrc, perr
			} else if stagedMode {
				reviewedDigest, hasReviewedDigest, stagedBytes = d2, ok2, b2
			}
			if perr := ensureProvisioned(); perr != nil {
				return false, activeSrc, perr
			}
			if err := u.executeConfirmedSend(ctx, activeSrc, cfg, consent, targets, helper, primary, stagedMode, allowEmpty, hasReviewedDigest, reviewedDigest, stagedBytes); err != nil {
				if errors.Is(err, errInventoryChanged) {
					continue
				}
				return false, activeSrc, err
			}
			return true, activeSrc, nil
		case "send":
			// persist "keep local" choices when the user confirms
			// "Send N public packages (keep M local)" so scheduled runs log
			// 0 awaiting a choice instead of repeating pending items.
			reprojectCombined := false
			if keepIDs := pendingKeepLocalIDs(p); len(keepIDs) > 0 {
				if cerr := recordConsentInteractive(cfg, nil, keepIDs); cerr != nil {
					return false, activeSrc, cerr
				}
				if updated, rerr := readConsent(cfg.Consent); rerr == nil {
					consent = updated
					reprojectCombined = true
				}
			}
			// if same-org heuristic held private Go modules, also
			// persist those org patterns into source.json private_patterns so
			// future private modules in the same org stay local automatically.
			if sameOrgPats := missingSameOrgPatterns(cfg.Private, p); len(sameOrgPats) > 0 {
				if aerr := appendPrivatePatternsToSourceConfig(activeSrc.cfgPath, sameOrgPats); aerr == nil {
					if reloaded, lerr := loadConfig(activeSrc.cfgPath); lerr == nil {
						cfg = reloaded
						activeSrc.cfg = reloaded
						reprojectCombined = true
					}
				}
			}
			if stagedMode && reprojectCombined {
				if _, d2, ok2, b2, perr := projectCurrent(consent); perr != nil {
					return false, activeSrc, perr
				} else {
					reviewedDigest, hasReviewedDigest, stagedBytes = d2, ok2, b2
				}
			}
			if perr := ensureProvisioned(); perr != nil {
				return false, activeSrc, perr
			}
			if err := u.executeConfirmedSend(ctx, activeSrc, cfg, consent, targets, helper, primary, stagedMode, allowEmpty, hasReviewedDigest, reviewedDigest, stagedBytes); err != nil {
				if errors.Is(err, errInventoryChanged) {
					continue
				}
				return false, activeSrc, err
			}
			return true, activeSrc, nil
		}
	}
}

func (u *termUI) setSourceBinary(src *localSource, binPath string) error {
	data, err := os.ReadFile(src.cfgPath)
	if err != nil {
		return err
	}
	var c Config
	if err := strictJSON(data, &c); err != nil {
		return err
	}
	c.Input = absPath(binPath)
	c.Format = "go-binary"
	b, _ := json.MarshalIndent(c, "", "  ")
	if err := writeAtomic(src.cfgPath, append(b, '\n')); err != nil {
		return err
	}
	cfg, err := loadConfig(src.cfgPath)
	if err != nil {
		return err
	}
	src.cfg = cfg
	return nil
}

func recordConsentInteractive(cfg Config, track, keep []string) error {
	consent, err := readConsent(cfg.Consent)
	if err != nil {
		return err
	}
	for _, id := range append(append([]string{}, track...), keep...) {
		if !validIdentity(id) {
			return errIdentity
		}
	}
	consent.record(track, keep)
	data, _ := json.MarshalIndent(consent, "", "  ")
	return writeAtomic(cfg.Consent, append(data, '\n'))
}

func (u *termUI) scheduleMenuHint() string {
	switch u.osName() {
	case "darwin":
		return "daily launchd (catches up after sleep)"
	case "windows":
		return "daily Windows Task Scheduler (catches up after sleep)"
	default:
		return "daily or weekly cron"
	}
}

func (u *termUI) scheduleSourceMenuLabel() string {
	switch u.osName() {
	case "darwin":
		return "Schedule automatic refresh (launchd)"
	case "windows":
		return "Schedule automatic refresh (Task Scheduler)"
	default:
		return "Schedule daily refresh (cron)"
	}
}

func (u *termUI) missingHelperError() string {
	if u.osName() == "windows" {
		return "this scan mode requires a Unix shell — on Windows, run patkp in WSL or export a CycloneDX/SPDX SBOM and choose 'Scan an existing SBOM file'"
	}
	return "could not install the embedded inventory helper"
}

// runScanWithProgress runs a potentially long streaming scan (e.g. docker export,
// docker save, OCI stream, or Kubernetes workload scan) with a live TTY spinner,
// elapsed timer, and streamed-byte counter.
func (u *termUI) runScanWithProgress(activity, doneLabel string, fn func(onBytes func(int64)) error) error {
	if !u.deco {
		fmt.Fprintf(u.out, "\n  %s %s…\n", u.paint(colCyan, "…"), activity)
		if err := fn(nil); err != nil {
			return err
		}
		fmt.Fprintf(u.out, "  %s Scanned %s.\n", u.paint(colGreen, u.markOK()), doneLabel)
		return nil
	}
	var streamed atomic.Int64
	done := make(chan error, 1)
	go func() {
		done <- fn(func(n int64) {
			streamed.Store(n)
		})
	}()
	fmt.Fprintln(u.out)
	fmt.Fprint(u.out, hideCur)
	defer fmt.Fprint(u.out, showCur)
	started := time.Now()
	tick := time.NewTicker(120 * time.Millisecond)
	defer tick.Stop()
	frames := []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
	if !u.utf {
		frames = []string{"|", "/", "-", "\\"}
	}
	frame := 0
	render := func() {
		elapsed := time.Since(started).Truncate(100 * time.Millisecond)
		b := streamed.Load()
		var meta string
		if b > 0 {
			meta = fmt.Sprintf("%s streamed · %s", formatStreamBytes(b), elapsed)
		} else {
			meta = elapsed.String()
		}
		fmt.Fprint(u.out, clearLn)
		fmt.Fprintf(u.out, "  %s %s… %s", u.paint(colCyan, frames[frame%len(frames)]), activity, u.paint(colDim, meta))
	}
	render()
	for {
		select {
		case err := <-done:
			elapsed := time.Since(started).Truncate(100 * time.Millisecond)
			b := streamed.Load()
			fmt.Fprint(u.out, clearLn)
			if err != nil {
				fmt.Fprintf(u.out, "  %s %s failed %s\n", u.paint(colRed, "x"), activity, u.paint(colDim, elapsed.String()))
				return err
			}
			if b > 0 {
				fmt.Fprintf(u.out, "  %s Scanned %s %s\n", u.paint(colGreen, u.markOK()), doneLabel, u.paint(colDim, fmt.Sprintf("(%s · %s)", formatStreamBytes(b), elapsed)))
			} else {
				fmt.Fprintf(u.out, "  %s Scanned %s %s\n", u.paint(colGreen, u.markOK()), doneLabel, u.paint(colDim, elapsed.String()))
			}
			return nil
		case <-tick.C:
			frame++
			render()
		}
	}
}

func formatStreamBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.0f KB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}

// runHelperWithProgress executes patchkeep-inventory.sh while drawing a live
// progress bar, spinner and elapsed time derived from the helper's step output.
func (u *termUI) runHelperWithProgress(ctx context.Context, argv []string, stack, targetPath string) (string, error) {
	fmt.Fprintln(u.out)
	displayTarget := tilde(targetPath)
	if stack == "host" {
		displayTarget = "this machine"
	}
	fmt.Fprintf(u.out, "%s %s\n", u.paint(colBold, "Scanning"), u.paint(colDim, fmt.Sprintf("(%s · %s)", stack, displayTarget)))

	cmd := exec.CommandContext(ctx, "/bin/sh", argv...)
	pr, pw := io.Pipe()
	cmd.Stdout = pw
	cmd.Stderr = pw

	if err := cmd.Start(); err != nil {
		pr.Close()
		pw.Close()
		return "", err
	}

	var mu sync.Mutex
	curStep := 1
	totalSteps := 5
	curLabel := "Inspecting target…"
	var allOut strings.Builder
	done := make(chan error, 1)

	go func() {
		sc := bufio.NewScanner(pr)
		sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
		for sc.Scan() {
			line := sc.Text()
			mu.Lock()
			allOut.WriteString(line)
			allOut.WriteByte('\n')
			if m := helperStepRe.FindStringSubmatch(line); m != nil {
				if n, err := strconv.Atoi(m[1]); err == nil {
					curStep = n
				}
				lbl := strings.TrimSpace(m[2])
				if idx := strings.Index(lbl, "  "); idx > 0 {
					lbl = strings.TrimSpace(lbl[:idx])
				}
				curLabel = lbl
			}
			mu.Unlock()
		}
	}()

	go func() {
		err := cmd.Wait()
		pw.Close()
		done <- err
	}()

	if u.deco {
		fmt.Fprint(u.out, hideCur)
		defer fmt.Fprint(u.out, showCur)
	}
	started := time.Now()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	frames := []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
	if !u.utf {
		frames = []string{"|", "/", "-", "\\"}
	}
	frame := 0

	renderBar := func(pct int, lbl string, doneState int) {
		const barWidth = 20
		filled := (pct * barWidth) / 100
		if filled > barWidth {
			filled = barWidth
		}
		barChar, emptyChar := "█", "░"
		if !u.utf {
			barChar, emptyChar = "#", "-"
		}
		bar := strings.Repeat(barChar, filled) + strings.Repeat(emptyChar, barWidth-filled)
		elapsed := time.Since(started).Truncate(100 * time.Millisecond)
		if u.deco {
			fmt.Fprint(u.out, clearLn)
		}
		switch doneState {
		case 0:
			if u.deco {
				fmt.Fprintf(u.out, "  %s [%s] %3d%% · %s %s",
					u.paint(colCyan, frames[frame%len(frames)]),
					u.paint(colGreen, bar), pct, lbl, u.paint(colDim, elapsed.String()))
			}
		case 1:
			fmt.Fprintf(u.out, "  %s [%s] 100%% · %s %s\n",
				u.paint(colGreen+colBold, u.markOK()),
				u.paint(colGreen, strings.Repeat(barChar, barWidth)),
				"Scan complete", u.paint(colDim, elapsed.String()))
		case -1:
			fmt.Fprintf(u.out, "  %s [%s] %3d%% · %s %s\n",
				u.paint(colRed+colBold, u.markX()),
				u.paint(colRed, bar), pct, "Scan stopped", u.paint(colDim, elapsed.String()))
		}
		frame++
	}

	for {
		select {
		case err := <-done:
			mu.Lock()
			step := curStep
			text := allOut.String()
			mu.Unlock()
			if err != nil {
				renderBar((step*100)/totalSteps, "", -1)
				return text, err
			}
			renderBar(100, "", 1)
			return text, nil
		case <-tick.C:
			mu.Lock()
			step := curStep
			lbl := curLabel
			mu.Unlock()
			pct := min(((step-1)*100)/totalSteps+10, 95)
			renderBar(pct, lbl, 0)
		}
	}
}

func (u *termUI) osName() string {
	if u.goos != "" {
		return u.goos
	}
	return runtime.GOOS
}

func (u *termUI) userHomeDir() string {
	if u != nil && u.homeDir != "" {
		return u.homeDir
	}
	home, _ := os.UserHomeDir()
	return home
}

func (u *termUI) launchAgentsDir() (string, error) {
	if u != nil && u.launchAgentDir != "" {
		return u.launchAgentDir, nil
	}
	home := u.userHomeDir()
	if home == "" {
		return "", errors.New("could not resolve home directory for ~/Library/LaunchAgents")
	}
	return filepath.Join(home, "Library", "LaunchAgents"), nil
}

func (u *termUI) execLaunchctl(ctx context.Context, args ...string) ([]byte, error) {
	if u.runLaunchctl != nil {
		return u.runLaunchctl(ctx, args...)
	}
	tctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(tctx, "launchctl", args...)
	out, err := cmd.CombinedOutput()
	if err != nil && tctx.Err() == context.DeadlineExceeded {
		return out, errors.New("launchctl timed out")
	}
	return out, err
}

func (u *termUI) systemdUserUnitDir() (string, error) {
	if u != nil && u.systemdUserDir != "" {
		return u.systemdUserDir, nil
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" && filepath.IsAbs(xdg) {
		return filepath.Join(xdg, "systemd", "user"), nil
	}
	home := u.userHomeDir()
	if home == "" {
		return "", errors.New("could not resolve home directory for ~/.config/systemd/user")
	}
	return filepath.Join(home, ".config", "systemd", "user"), nil
}

func (u *termUI) execSystemctl(ctx context.Context, args ...string) ([]byte, error) {
	if u.runSystemctl != nil {
		return u.runSystemctl(ctx, args...)
	}
	tctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(tctx, "systemctl", args...)
	out, err := cmd.CombinedOutput()
	if err != nil && tctx.Err() == context.DeadlineExceeded {
		return out, errors.New("systemctl timed out")
	}
	return out, err
}

// refreshSavedTargets rescans all saved targets from source.meta (used by
// `collect --config <source.json> --rescan [--scheduled]` so combined
// multi-manifest sources refresh every manifest rather than dropping subfolders).
// The caller (run) already holds the spool lock on cfg.Spool.
// If any target fails, cfg.Input is left untouched. All errors are fixed
// strings with no local filesystem paths.
type rescanWriteMode int

const (
	rescanWriteNever    rescanWriteMode = iota // consent-only rescan (--rescan --keep-local-held): never overwrite cfg.Input
	rescanWriteNonEmpty                        // default rescan/review: overwrite cfg.Input only when merged projection is non-empty
	rescanWriteAlways                          // --allow-empty or compat refreshSavedTargets: always overwrite cfg.Input
)

func refreshSavedTargets(ctx context.Context, cfgPath string, cfg Config, consent Consent) (string, error) {
	liveKind, _, err := refreshSavedTargetsResult(ctx, cfgPath, cfg, consent, false, rescanWriteAlways)
	return liveKind, err
}

// refreshSavedTargetsResult rescans all saved targets, merges their
// projections (or CycloneDX docs for live container/K8s targets), and returns
// the live target kind plus the merged Projection (retaining Pending/Kept
// evidence so emptySnapshot, --review, and --rescan --keep-local-held see
// blanket holds even though the serialized projection JSON only persists
// sendable rows).
// When rejectEmpty is true and emptySnapshot(merged) holds, it returns
// errEmpty before overwriting cfg.Input. writeMode controls whether cfg.Input
// is updated (never, non-empty only, or always). For go-binary configs, it
// returns ("", nil, nil).
func refreshSavedTargetsResult(ctx context.Context, cfgPath string, cfg Config, consent Consent, rejectEmpty bool, writeMode rescanWriteMode) (string, *Projection, error) {
	if cfg.Format == "go-binary" {
		// Built Go binaries are projected directly from cfg.Input; nothing to regenerate.
		return "", nil, nil
	}
	folder := filepath.Dir(cfgPath)
	if !pathWithinDir(cfg.Input, folder) {
		return "", nil, errors.New("collect: --rescan refuses to overwrite an inventory outside the source folder; previous inventory kept")
	}
	meta := loadSourceMeta(folder)
	var targets []savedTarget
	if len(meta.LastTargets) > 0 {
		targets = meta.LastTargets
	} else if meta.LastRepo != "" || meta.LastStack != "" {
		targets = []savedTarget{{Stack: meta.LastStack, Path: meta.LastRepo}}
	}
	if len(targets) == 0 {
		return "", nil, errors.New("collect: no saved scan targets in source metadata; run 'patkp' to scan first")
	}
	savedLiveKind := savedTargetsLiveKind(targets)
	if savedLiveKind != "" {
		if cfg.Format != "" && cfg.Format != "cyclonedx" {
			return "", nil, errors.New("collect: --rescan for container/Kubernetes targets requires a CycloneDX source config; previous inventory kept")
		}
	} else if cfg.Format != "" && cfg.Format != "projection" {
		return "", nil, errors.New("collect: --rescan requires a projection source config; previous inventory kept")
	}
	savedLocalSubs, lerr := sbomLocalSubjectsForSavedTargetsChecked(targets)
	if lerr != nil {
		return "", nil, lerr
	}

	subDir, err := os.MkdirTemp(folder, ".rescan-*")
	if err != nil {
		return "", nil, errors.New("collect: could not create rescan workspace; previous inventory kept")
	}
	defer os.RemoveAll(subDir)
	_ = os.Chmod(subDir, 0o700)

	helper := materializeEmbeddedHelper(filepath.Dir(folder))
	collectorBin := self()
	ociCache := NewOCIScanCache()

	var rawDocs [][]byte
	var parts []Projection
	var allMods []GoMod
	rules := Rules{Private: cfg.Private, Consent: consent, LocalSubjects: savedLocalSubs}

	for i, t := range targets {
		subInv := filepath.Join(subDir, fmt.Sprintf("sub-%d.json", i))
		subCfgPath := filepath.Join(subDir, fmt.Sprintf("sub-%d.config.json", i))
		subCfg := cfg
		subCfg.Input = subInv
		subCfg.Format = ""
		// Use an isolated scratch spool so child helper `collect --review` never
		// collides with the parent's exclusive spool lock on cfg.Spool.
		subCfg.Spool = filepath.Join(subDir, fmt.Sprintf("sub-%d.spool", i))
		sb, err := json.MarshalIndent(subCfg, "", "  ")
		if err != nil {
			return "", nil, errors.New("collect: could not encode rescan config; previous inventory kept")
		}
		if err := os.WriteFile(subCfgPath, append(sb, '\n'), 0o600); err != nil {
			return "", nil, errors.New("collect: could not write rescan config; previous inventory kept")
		}
		loadedSub, err := loadConfig(subCfgPath)
		if err != nil {
			return "", nil, err
		}
		switch t.Stack {
		case "docker-container", "docker-image", "docker-tar":
			o := options{config: subCfgPath}
			switch t.Stack {
			case "docker-container":
				o.container = t.Path
			case "docker-image":
				o.image = t.Path
			case "docker-tar":
				o.tar = t.Path
			}
			if err := refreshContainerInventory(ctx, o, loadedSub); err != nil {
				return "", nil, err
			}
		case "oci-image":
			spec := decodeOCITargetSpec(t.Path)
			o := options{config: subCfgPath, stack: "oci-image", image: spec.Image, platform: spec.Platform}
			if err := refreshOCIOrK8sInventoryWithCache(ctx, o, loadedSub, ociCache); err != nil {
				return "", nil, err
			}
		case "k8s-workload":
			spec, ok := decodeK8sTargetSpec(t.Path)
			if !ok {
				return "", nil, errUsage
			}
			o := options{
				config:      subCfgPath,
				stack:       "k8s-workload",
				kubeContext: spec.Context,
				namespace:   spec.Namespace,
				workload:    spec.Workload,
				container:   spec.Container,
				platform:    spec.Platform,
			}
			if err := refreshOCIOrK8sInventoryWithCache(ctx, o, loadedSub, ociCache); err != nil {
				return "", nil, err
			}
		case "k8s-scope":
			spec, ok := decodeK8sScopeSpec(t.Path)
			if !ok {
				return "", nil, errUsage
			}
			if err := refreshK8sScopeInventoryWithCache(ctx, subCfgPath, loadedSub, spec, ociCache); err != nil {
				return "", nil, err
			}
		case "cargo", "composer", "nuget", "gem", "gradle", "hex", "pub", "githubactions":
			if err := refreshLockfileInventory(t.Stack, t.Path, subCfgPath, loadedSub); err != nil {
				return "", nil, err
			}
		case "os", "homebrew", "brew":
			if _, err := refreshMachineInventory(t.Stack, subCfgPath, loadedSub); err != nil {
				return "", nil, err
			}
		case "sbom":
			rawSBOM, rerr := readBoundedFile(t.Path)
			if rerr != nil {
				if errors.Is(rerr, ErrTooLarge) {
					return "", nil, errors.New("collect: scheduled SBOM file exceeds size limit; previous inventory kept")
				}
				return "", nil, errors.New("collect: could not read scheduled SBOM file; previous inventory kept")
			}
			if werr := writeAtomicFile(subInv, rawSBOM, 0o600); werr != nil {
				return "", nil, errors.New("collect: could not write scheduled SBOM inventory; previous inventory kept")
			}
		default:
			if helper == "" {
				if isNativeRepoStack(t.Stack) {
					if err := refreshNativeRepoInventory(ctx, t.Stack, t.Path, subCfgPath, loadedSub, true); err != nil {
						return "", nil, err
					}
					break
				}
				return "", nil, errors.New("collect: this scan mode requires a Unix shell (use WSL on Windows or an SBOM file)")
			}
			argv := []string{helper, "--collector", collectorBin, "--config", subCfgPath}
			switch t.Stack {
			case "host":
				argv = append(argv, "--stack", "host")
			case "go-binary":
				argv = append(argv, "--stack", "go-binary")
			case "sbom":
				argv = append(argv, "--stack", "sbom", "--sbom", t.Path)
			default:
				argv = append(argv, "--repo", t.Path)
				if t.Stack != "" && t.Stack != "auto" {
					argv = append(argv, "--stack", t.Stack)
				}
			}
			argv = append(argv, "--scheduled")
			cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
			if out, err := cmd.CombinedOutput(); err != nil {
				if isPermissionFailure(out, err) {
					return "", nil, errors.New("collect: scheduled target rescan blocked by folder permissions (on macOS, background jobs cannot read Desktop, Documents, Downloads, or iCloud Drive — move the repo to e.g. ~/dev and re-run Schedule rescan); previous inventory kept")
				}
				return "", nil, errors.New("collect: scheduled target rescan failed; previous inventory kept")
			}
		}
		data, err := os.ReadFile(subInv)
		if err != nil {
			return "", nil, errInput
		}
		if savedLiveKind != "" {
			rawDocs = append(rawDocs, data)
		}
		part, err := Project(data, "", rules)
		if err != nil {
			return "", nil, err
		}
		// A non-live saved target (e.g. static SBOM file)
		// must never re-stamp a saved PatchKeep container/OCI/K8s export as fresh.
		if normalizeLiveTargetKind(t.Stack) == "" && part.LiveTargetKind != "" {
			return "", nil, fmt.Errorf("collect: saved %s inventory was not re-checked; rerun with %s to inspect the live target (nothing sent)", part.LiveTargetKind, liveTargetFlagHint(part.LiveTargetKind))
		}
		part.LiveTargetKind = higherPriorityLiveKind(part.LiveTargetKind, normalizeLiveTargetKind(t.Stack))
		parts = append(parts, part)
		allMods = append(allMods, qualifyGoMods(targetGoModScope("", t.Path, i), extractGoMods(data))...)
	}

	if savedLiveKind != "" {
		if mergedCDX, ok, merr := mergeCycloneDXDocs(rawDocs, savedLiveKind); merr != nil {
			return "", nil, merr
		} else if ok {
			// Validate the complete merged CycloneDX (including
			// MaxRunRows) before replacing cfg.Input so oversized aggregates
			// leave the previous inventory byte-identical.
			aggRules := rules
			aggRules.LocalSubjects = savedLocalSubs
			mergedLive, perr := Project(mergedCDX, "cyclonedx", aggRules)
			if perr != nil {
				return "", nil, perr
			}
			if emptySnapshot(mergedLive) {
				if rejectEmpty {
					return "", nil, errEmpty
				}
				if writeMode != rescanWriteAlways {
					return savedLiveKind, &mergedLive, nil
				}
			}
			if writeMode == rescanWriteNever {
				return savedLiveKind, &mergedLive, nil
			}
			if err := writeAtomic(cfg.Input, mergedCDX); err != nil {
				return "", nil, errors.New("collect: could not write rescanned inventory; previous inventory kept")
			}
			return savedLiveKind, &mergedLive, nil
		}
	}
	if cfg.Format != "" && cfg.Format != "projection" {
		return "", nil, errors.New("collect: --rescan requires a projection source config; previous inventory kept")
	}

	merged, mergedJSON, err := mergeProjections(parts, allMods)
	if err != nil {
		return "", nil, err
	}
	if len(merged.Rows) > MaxRunRows {
		return "", nil, ErrTooMany
	}
	if _, perr := Project(mergedJSON, "projection", rules); perr != nil {
		return "", nil, perr
	}
	if emptySnapshot(merged) {
		if rejectEmpty {
			return "", nil, errEmpty
		}
		if writeMode != rescanWriteAlways {
			return "", &merged, nil
		}
	}
	if writeMode == rescanWriteNever {
		return "", &merged, nil
	}
	if err := writeAtomic(cfg.Input, mergedJSON); err != nil {
		return "", nil, errors.New("collect: could not write rescanned inventory; previous inventory kept")
	}
	return "", &merged, nil
}

func isPermissionFailure(out []byte, err error) bool {
	if errors.Is(err, os.ErrPermission) {
		return true
	}
	lower := strings.ToLower(string(out))
	if err != nil {
		lower += " " + strings.ToLower(err.Error())
	}
	return strings.Contains(lower, "operation not permitted") || strings.Contains(lower, "permission denied")
}

// isNonFilesystemScheduledStack reports whether a stack scans a runtime/daemon
// or host package manager rather than reading a user repository folder.
func isNonFilesystemScheduledStack(stack string) bool {
	switch stack {
	case "docker-container", "docker-image", "oci-image", "k8s-workload", "k8s-scope", "host", "os", "homebrew", "brew":
		return true
	default:
		return false
	}
}

// macOSTCCProtectedFolder reports whether path p lies inside a macOS
// TCC-protected folder (Desktop, Documents, Downloads, or iCloud Drive) that
// background LaunchAgents and cron cannot read without elevated disk access.
func macOSTCCProtectedFolder(home, p string) (string, bool) {
	home = strings.TrimSpace(home)
	p = strings.TrimSpace(p)
	if home == "" || p == "" {
		return "", false
	}
	if p == "~" {
		p = home
	} else if strings.HasPrefix(p, "~/") {
		p = filepath.Join(home, p[2:])
	}
	if !filepath.IsAbs(home) {
		if absHome, err := filepath.Abs(home); err == nil {
			home = absHome
		}
	}
	if !filepath.IsAbs(p) {
		if absP, err := filepath.Abs(p); err == nil {
			p = absP
		}
	}
	check := func(base, target string) (string, bool) {
		rel, err := filepath.Rel(filepath.Clean(base), filepath.Clean(target))
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return "", false
		}
		norm := strings.ToLower(filepath.ToSlash(rel))
		switch {
		case norm == "desktop" || strings.HasPrefix(norm, "desktop/"):
			return "~/Desktop", true
		case norm == "documents" || strings.HasPrefix(norm, "documents/"):
			return "~/Documents", true
		case norm == "downloads" || strings.HasPrefix(norm, "downloads/"):
			return "~/Downloads", true
		case norm == "library/mobile documents" || strings.HasPrefix(norm, "library/mobile documents/"):
			return "~/Library/Mobile Documents (iCloud Drive)", true
		default:
			return "", false
		}
	}
	if label, ok := check(home, p); ok {
		return label, true
	}
	if resolvedTarget, err := filepath.EvalSymlinks(p); err == nil {
		resolvedHome := home
		if rh, herr := filepath.EvalSymlinks(home); herr == nil {
			resolvedHome = rh
		}
		if label, ok := check(resolvedHome, resolvedTarget); ok {
			return label, true
		}
	}
	return "", false
}

// findMacOSTCCProtectedTargets returns deduplicated macOS TCC-protected folder
// labels (e.g. "~/Desktop") for any filesystem target that the scheduled job
// for src will read.
func findMacOSTCCProtectedTargets(home string, src localSource, stack, targetPath string) []string {
	var labels []string
	seen := map[string]bool{}
	addPath := func(st, p string) {
		if isNonFilesystemScheduledStack(st) || strings.TrimSpace(p) == "" {
			return
		}
		if lbl, ok := macOSTCCProtectedFolder(home, p); ok && !seen[lbl] {
			seen[lbl] = true
			labels = append(labels, lbl)
		}
	}
	if len(src.meta.LastTargets) > 1 {
		for _, t := range src.meta.LastTargets {
			addPath(t.Stack, t.Path)
		}
		return labels
	}
	st := stack
	if st == "" {
		st = src.meta.LastStack
	}
	if st == "" && len(src.meta.LastTargets) == 1 {
		st = src.meta.LastTargets[0].Stack
	}
	repo := targetPath
	if repo == "" && len(src.meta.LastTargets) == 1 {
		repo = src.meta.LastTargets[0].Path
	}
	if repo == "" {
		repo = src.meta.LastRepo
	}
	if repo == "" && st != "go-binary" {
		repo, _ = os.Getwd()
	}
	addPath(st, repo)
	if st == "go-binary" && src.cfg.Input != "" {
		addPath(st, src.cfg.Input)
	}
	return labels
}

// detectHelperStacksInDir reports the distinct helper-supported stacks present
// in dir, matching scripts/patchkeep-inventory.sh's multi-stack detection.
func detectHelperStacksInDir(dir string) []string {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil
	}
	has := func(name string) bool {
		info, err := os.Stat(filepath.Join(dir, name))
		return err == nil && !info.IsDir()
	}
	var found []string
	if has("package-lock.json") || has("npm-shrinkwrap.json") {
		found = append(found, "npm")
	}
	if has("pnpm-lock.yaml") {
		found = append(found, "pnpm")
	}
	if has("yarn.lock") {
		found = append(found, "yarn")
	}
	if has("go.mod") || has("go.work") {
		found = append(found, "go-modules")
	}
	if has("uv.lock") || has("requirements.txt") {
		found = append(found, "python")
	}
	return found
}

// resolveScheduledTarget resolves the effective stack and repository/target
// path for a scheduled command from explicit args, saved meta.json
// (LastStack/LastRepo/LastTargets), and saved inventory stack provenance.
func resolveScheduledTarget(src localSource, stack, targetPath string) (resolvedStack, resolvedRepo string) {
	resolvedRepo = strings.TrimSpace(targetPath)
	if resolvedRepo == "" && len(src.meta.LastTargets) == 1 {
		resolvedRepo = strings.TrimSpace(src.meta.LastTargets[0].Path)
	}
	if resolvedRepo == "" {
		resolvedRepo = strings.TrimSpace(src.meta.LastRepo)
	}
	if resolvedRepo == "" {
		resolvedRepo, _ = os.Getwd()
	}
	resolvedStack = strings.TrimSpace(stack)
	if resolvedStack == "" || resolvedStack == "auto" {
		if s := strings.TrimSpace(src.meta.LastStack); s != "" && s != "auto" {
			resolvedStack = s
		} else if len(src.meta.LastTargets) == 1 && strings.TrimSpace(src.meta.LastTargets[0].Stack) != "" {
			resolvedStack = strings.TrimSpace(src.meta.LastTargets[0].Stack)
		} else if inferred := inferStackFromInventoryFile(src.cfg.Input, src.cfg.Format); inferred != "" {
			resolvedStack = inferred
		}
	}
	return resolvedStack, resolvedRepo
}

// checkScheduledStackAmbiguity checks whether scheduling src without an
// explicit stack would hit a multi-stack repository (where patchkeep-inventory.sh
// refuses to run without --stack).
func checkScheduledStackAmbiguity(src localSource, stack, targetPath string) (resolvedStack, resolvedRepo string, ambiguousStacks []string) {
	if len(src.meta.LastTargets) > 1 {
		return src.meta.LastStack, src.meta.LastRepo, nil
	}
	resolvedStack, resolvedRepo = resolveScheduledTarget(src, stack, targetPath)
	if resolvedStack != "" && resolvedStack != "auto" {
		return resolvedStack, resolvedRepo, nil
	}
	detected := detectHelperStacksInDir(resolvedRepo)
	if len(detected) > 1 {
		return "", resolvedRepo, detected
	}
	return resolvedStack, resolvedRepo, nil
}

// buildScheduledDirectArgs returns the direct argv for `patchkeep collect ...`
// when a scheduled refresh does not require the POSIX shell helper script.
// Running the signed patchkeep binary directly in LaunchAgent ProgramArguments
// avoids wrapping background jobs in /bin/sh -c on macOS.
func buildScheduledDirectArgs(collector string, src localSource, stack, targetPath string) (argv []string, isSingleStage bool, ok bool) {
	if len(src.meta.LastTargets) > 1 {
		return []string{collector, "collect", "--config", src.cfgPath, "--rescan", "--scheduled"}, false, true
	}
	stack, repo := resolveScheduledTarget(src, stack, targetPath)
	switch stack {
	case "docker-container":
		return []string{collector, "collect", "--config", src.cfgPath, "--container", repo, "--scheduled"}, true, true
	case "docker-image":
		return []string{collector, "collect", "--config", src.cfgPath, "--image", repo, "--scheduled"}, true, true
	case "docker-tar":
		return []string{collector, "collect", "--config", src.cfgPath, "--tar", absTargetPath(repo), "--scheduled"}, true, true
	case "oci-image":
		spec := decodeOCITargetSpec(repo)
		cmd := append([]string{collector, "collect", "--config", src.cfgPath}, ociSpecArgs(spec)...)
		return append(cmd, "--scheduled"), true, true
	case "k8s-workload":
		if spec, ok := decodeK8sTargetSpec(repo); ok {
			cmd := append([]string{collector, "collect", "--config", src.cfgPath}, k8sSpecArgs(spec)...)
			return append(cmd, "--scheduled"), true, true
		}
		return []string{collector, "collect", "--config", src.cfgPath, "--rescan", "--scheduled"}, true, true
	case "k8s-scope":
		return []string{collector, "collect", "--config", src.cfgPath, "--rescan", "--scheduled"}, true, true
	case "cargo", "composer", "nuget", "gem", "gradle", "hex", "pub", "githubactions":
		return []string{collector, "collect", "--config", src.cfgPath, "--stack", stack, "--repo", absTargetPath(repo), "--scheduled"}, true, true
	case "os", "homebrew", "brew":
		return []string{collector, "collect", "--config", src.cfgPath, "--stack", canonicalMachineStack(stack), "--scheduled"}, true, true
	case "sbom":
		if strings.TrimSpace(repo) != "" {
			return []string{collector, "collect", "--config", src.cfgPath, "--stack", "sbom", "--file", absTargetPath(repo), "--scheduled"}, true, true
		}
		return nil, false, false
	default:
		return nil, false, false
	}
}

func buildScheduledCommandWith(helper, collector string, src localSource, stack, targetPath string) (shellCmd, logFile string, isDocker bool) {
	logFile = filepath.Join(src.folder, "refresh.log")
	// Combined multi-manifest sources, containers, k8s, native
	// lockfiles, and host/Homebrew scans invoke `patchkeep collect` directly.
	if directArgs, singleStage, ok := buildScheduledDirectArgs(collector, src, stack, targetPath); ok {
		quoted := make([]string, len(directArgs))
		for i, w := range directArgs {
			quoted[i] = shellQuote(w)
		}
		return strings.Join(quoted, " "), logFile, singleStage
	}
	stack, repo := resolveScheduledTarget(src, stack, targetPath)
	cmd := []string{helper, "--collector", collector, "--config", src.cfgPath}
	switch stack {
	case "host":
		cmd = append(cmd, "--stack", "host")
	case "go-binary":
		cmd = append(cmd, "--stack", "go-binary")
	case "sbom":
		cmd = append(cmd, "--stack", "sbom", "--sbom", repo)
	default:
		cmd = append(cmd, "--repo", repo)
		if stack != "" && stack != "auto" {
			cmd = append(cmd, "--stack", stack)
		}
	}
	cmd = append(cmd, "--scheduled")
	quotedHelper := make([]string, len(cmd))
	for i, w := range cmd {
		quotedHelper[i] = shellQuote(w)
	}
	collectCmd := []string{collector, "collect", "--config", src.cfgPath, "--scheduled"}
	quotedCollect := make([]string, len(collectCmd))
	for i, w := range collectCmd {
		quotedCollect[i] = shellQuote(w)
	}
	return strings.Join(quotedHelper, " ") + " && " + strings.Join(quotedCollect, " "), logFile, false
}

// scheduledPATH builds a deterministic PATH for cron and launchd jobs that
// preserves the directory of the working stack binaries (e.g. /usr/local/go/bin
// for Go) alongside standard system paths.
func scheduledPATH(stacks ...string) string {
	return scheduledPATHForOS(runtime.GOOS, stacks...)
}

func scheduledPATHForOS(goos string, stacks ...string) string {
	var dirs []string
	seen := map[string]bool{}
	add := func(d string) {
		d = strings.TrimSpace(d)
		if d == "" || !filepath.IsAbs(d) || seen[d] {
			return
		}
		// Never embed whitespace, crontab special chars (% #), or shell metacharacters.
		if strings.ContainsAny(d, " \t\n\r;:$`'\"\\|&<>()%#*?[]~") {
			return
		}
		seen[d] = true
		dirs = append(dirs, d)
	}
	for _, stack := range stacks {
		switch stack {
		case "go-modules", "go-binary":
			if p, err := exec.LookPath("go"); err == nil && p != "" {
				add(filepath.Dir(p))
			}
			add("/usr/local/go/bin")
		case "npm":
			if p, err := exec.LookPath("node"); err == nil && p != "" {
				add(filepath.Dir(p))
			}
		case "python", "yarn":
			if p, err := exec.LookPath("python3"); err == nil && p != "" {
				add(filepath.Dir(p))
			}
		case "k8s-workload", "k8s-scope":
			if p, err := exec.LookPath("kubectl"); err == nil && p != "" {
				add(filepath.Dir(p))
			}
		}
	}
	stdDirs := []string{"/usr/local/bin", "/usr/bin", "/bin"}
	if goos == "darwin" {
		stdDirs = []string{"/usr/local/bin", "/opt/homebrew/bin", "/usr/bin", "/bin"}
	}
	for _, std := range stdDirs {
		add(std)
	}
	return strings.Join(dirs, ":")
}

func scheduledStacks(stack string, src localSource) []string {
	out := make([]string, 0, 2+len(src.meta.LastTargets))
	if stack != "" {
		out = append(out, stack)
	}
	if src.meta.LastStack != "" {
		out = append(out, src.meta.LastStack)
	}
	for _, t := range src.meta.LastTargets {
		if t.Stack != "" {
			out = append(out, t.Stack)
		}
	}
	return out
}

type scheduledEnvVar struct {
	key string
	val string
}

func resolveScheduledPath(p string) (string, bool) {
	p = strings.TrimSpace(p)
	if p == "" || containsControlLineBreak(p) {
		return "", false
	}
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if p == "~" {
				p = home
			} else {
				p = filepath.Join(home, p[2:])
			}
		}
	}
	if !filepath.IsAbs(p) {
		abs, err := filepath.Abs(p)
		if err != nil {
			return "", false
		}
		p = abs
	}
	return p, true
}

func resolveScheduledPathList(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || containsControlLineBreak(raw) {
		return "", false
	}
	sep := string(filepath.ListSeparator)
	parts := strings.Split(raw, sep)
	resolved := make([]string, 0, len(parts))
	for _, part := range parts {
		if strings.TrimSpace(part) == "" {
			continue
		}
		abs, ok := resolveScheduledPath(part)
		if !ok {
			return "", false
		}
		resolved = append(resolved, abs)
	}
	if len(resolved) == 0 {
		return "", false
	}
	return strings.Join(resolved, sep), true
}

// scheduledExtraEnv returns explicitly set KUBECONFIG / DOCKER_CONFIG variables
// needed by Kubernetes, OCI, and Docker scheduled jobs, resolving relative
// paths to absolute paths so unattended cron/launchd/systemd runs do not depend
// on the interactive working directory. Unset variables are omitted.
func scheduledExtraEnv(stacks ...string) []scheduledEnvVar {
	var needKube, needDocker bool
	for _, s := range stacks {
		switch s {
		case "k8s-workload", "k8s-scope":
			needKube = true
			needDocker = true
		case "oci-image", "docker-container", "docker-image", "docker-tar":
			needDocker = true
		}
	}
	var out []scheduledEnvVar
	if needKube {
		if val, ok := resolveScheduledPathList(os.Getenv("KUBECONFIG")); ok {
			out = append(out, scheduledEnvVar{key: "KUBECONFIG", val: val})
		}
	}
	if needDocker {
		if val, ok := resolveScheduledPath(os.Getenv("DOCKER_CONFIG")); ok {
			out = append(out, scheduledEnvVar{key: "DOCKER_CONFIG", val: val})
		}
	}
	return out
}

func containsControlLineBreak(s string) bool {
	return strings.ContainsAny(s, "\x00\r\n")
}

func isSystemctlNotLoaded(out []byte, err error) bool {
	if errors.Is(err, exec.ErrNotFound) {
		return false
	}
	low := strings.ToLower(strings.TrimSpace(string(out)))
	if err != nil {
		low += " " + strings.ToLower(err.Error())
	}
	return strings.Contains(low, "not loaded") ||
		strings.Contains(low, "could not be found") ||
		strings.Contains(low, "does not exist") ||
		strings.Contains(low, "no such file")
}

func (u *termUI) uninstallSystemdTimer(ctx context.Context, src localSource) (bool, error) {
	unitDir, err := u.systemdUserUnitDir()
	if err != nil {
		return false, err
	}
	unitBase := systemdUnitBase(src.name)
	timerName := unitBase + ".timer"
	servicePath := filepath.Join(unitDir, unitBase+".service")
	timerPath := filepath.Join(unitDir, timerName)
	_, sErr := os.Stat(servicePath)
	_, tErr := os.Stat(timerPath)
	if os.IsNotExist(sErr) && os.IsNotExist(tErr) {
		return false, nil
	}
	if out, derr := u.execSystemctl(ctx, "--user", "disable", "--now", timerName); derr != nil && !isSystemctlNotLoaded(out, derr) {
		return false, fmt.Errorf("systemctl --user disable --now %s failed (%s); kept unit files in %s",
			timerName, firstNonEmptyLine(string(out), derr.Error()), tilde(unitDir))
	}
	var firstErr error
	for _, p := range []string{
		timerPath,
		servicePath,
		filepath.Join(unitDir, "timers.target.wants", timerName),
	} {
		if rerr := os.Remove(p); rerr != nil && !os.IsNotExist(rerr) && firstErr == nil {
			firstErr = rerr
		}
	}
	_, _ = u.execSystemctl(ctx, "--user", "daemon-reload")
	if firstErr != nil {
		return false, firstErr
	}
	return true, nil
}

// findEnclosingMacOSAppBundle returns the .app bundle enclosing binPath
// (<bundle>.app/Contents/MacOS/<bin>) or the local CLI bundle at
// ~/.patkp/PatchKeep.app if present, so LaunchServices can attribute
// LaunchAgent background activity to PatchKeep with its app icon.
func findEnclosingMacOSAppBundle(binPath, homeDir string) string {
	if strings.TrimSpace(binPath) != "" {
		clean := filepath.Clean(binPath)
		binParent := filepath.Dir(clean)
		contentsDir := filepath.Dir(binParent)
		appDir := filepath.Dir(contentsDir)
		parentName := filepath.Base(binParent)
		appBase := filepath.Base(appDir)
		if (parentName == "MacOS" || parentName == "bin") && filepath.Base(contentsDir) == "Contents" && strings.HasSuffix(appBase, ".app") && len(appBase) > 4 {
			if st, err := os.Stat(filepath.Join(appDir, "Contents", "Info.plist")); err == nil && !st.IsDir() {
				return appDir
			}
		}
	}
	if strings.TrimSpace(homeDir) != "" {
		cand := filepath.Join(homeDir, ".patkp", "PatchKeep.app")
		if st, err := os.Stat(filepath.Join(cand, "Contents", "Info.plist")); err == nil && !st.IsDir() {
			return cand
		}
	}
	return ""
}

const macOSLSRegisterPath = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"

// registerMacOSAppBundle best-effort registers a signed PatchKeep.app bundle
// with LaunchServices before launchctl bootstrap so System Settings -> App
// Background Activity resolves the PatchKeep name and icon immediately.
func registerMacOSAppBundle(ctx context.Context, appBundle string) {
	if appBundle == "" {
		return
	}
	if _, err := os.Stat(macOSLSRegisterPath); err != nil {
		return
	}
	tctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	_ = exec.CommandContext(tctx, macOSLSRegisterPath, "-f", appBundle).Run()
}

var absentCrontab = regexp.MustCompile(`^(crontab: )?no crontab for [A-Za-z0-9_.$-]+$`)

func readUserCrontab(ctx context.Context) (string, error) {
	tctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	// Only stdout belongs to the table. Never append diagnostics to user jobs.
	out, err := exec.CommandContext(tctx, "crontab", "-l").Output()
	if err == nil {
		return string(out), nil
	}
	if tctx.Err() == context.DeadlineExceeded {
		return "", errors.New("crontab timed out (macOS may be waiting for permission)")
	}
	var exit *exec.ExitError
	if len(out) == 0 && errors.As(err, &exit) && exit.ExitCode() == 1 && absentCrontab.Match(bytes.TrimSpace(exit.Stderr)) {
		return "", nil
	}
	return "", err
}

func writeUserCrontab(ctx context.Context, content string) error {
	tctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(tctx, "crontab", "-")
	cmd.Stdin = strings.NewReader(content)
	out, err := cmd.CombinedOutput()
	if err != nil {
		if tctx.Err() == context.DeadlineExceeded {
			return errors.New("crontab timed out (macOS may be waiting for permission)")
		}
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return errors.New(msg)
	}
	return nil
}

func isLaunchctlNotLoaded(out []byte, err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return false
	}
	combined := strings.ToLower(strings.TrimSpace(string(out) + " " + err.Error()))
	if strings.Contains(combined, "timed out") || strings.Contains(combined, "timeout") {
		return false
	}
	for _, phrase := range []string{
		"could not find specified service",
		"could not find service",
		"no such process",
		"not loaded",
	} {
		if strings.Contains(combined, phrase) {
			return true
		}
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 3 {
		return true
	}
	return false
}

// uninstallLaunchAgent unloads and deletes a source's macOS LaunchAgent plist.
// If launchctl unload fails for any reason other than the job already being
// unloaded, it preserves the plist on disk and returns an actionable error.
func (u *termUI) uninstallLaunchAgent(ctx context.Context, src localSource) (bool, error) {
	agentDir, err := u.launchAgentsDir()
	if err != nil {
		return false, err
	}
	plistPath := filepath.Join(agentDir, "com.patkp.refresh."+launchdSlug(src.name)+".plist")
	if _, err := os.Stat(plistPath); os.IsNotExist(err) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	outBytes, lerr := u.execLaunchctl(ctx, "unload", plistPath)
	if lerr != nil && !isLaunchctlNotLoaded(outBytes, lerr) {
		msg := strings.TrimSpace(string(outBytes))
		if msg == "" {
			msg = lerr.Error()
		}
		return false, fmt.Errorf("launchctl unload failed (%s); kept %s — try: launchctl unload %s", msg, tilde(plistPath), shellQuote(plistPath))
	}
	if rerr := os.Remove(plistPath); rerr != nil && !os.IsNotExist(rerr) {
		return false, fmt.Errorf("unloaded LaunchAgent but could not remove %s: %w", tilde(plistPath), rerr)
	}
	return true, nil
}

func (u *termUI) scheduleFlow(ctx context.Context, src localSource, stack, targetPath string) error {
	resolvedStack, resolvedRepo, ambig := checkScheduledStackAmbiguity(src, stack, targetPath)
	if len(ambig) > 1 {
		var items []menuItem
		for _, st := range ambig {
			items = append(items, menuItem{
				id:    st,
				label: fmt.Sprintf("--stack %s", st),
				hint:  stackDisplayLabel(st),
			})
		}
		items = append(items, menuItem{id: "back", label: "Cancel", hint: ""})
		chosen, err := u.chooseMenu(
			"Multiple stacks found in "+tilde(resolvedRepo),
			"Each scheduled source covers one stack. Choose which stack to include with --stack:",
			items,
		)
		if err != nil || chosen == "" || chosen == "back" {
			return fmt.Errorf("multiple stacks found in %s (%s); select a stack or rerun with --stack <stack> before scheduling", tilde(resolvedRepo), strings.Join(ambig, ", "))
		}
		stack = chosen
		if targetPath == "" {
			targetPath = resolvedRepo
		}
		if src.folder != "" && len(src.meta.LastTargets) <= 1 {
			meta := loadSourceMeta(src.folder)
			meta.LastStack = chosen
			if meta.LastRepo == "" {
				meta.LastRepo = resolvedRepo
			}
			meta.LastTargets = []savedTarget{{Stack: chosen, Path: meta.LastRepo}}
			saveSourceMeta(src.folder, meta)
			src.meta = meta
		}
	} else if stack == "" && resolvedStack != "" {
		stack = resolvedStack
		if targetPath == "" {
			targetPath = resolvedRepo
		}
	}
	switch u.osName() {
	case "darwin":
		return u.darwinScheduleFlow(ctx, src, stack, targetPath)
	case "windows":
		return u.windowsScheduleFlow(ctx, src, stack, targetPath)
	default:
		return u.cronScheduleFlow(ctx, src, stack, targetPath)
	}
}

func (u *termUI) execPowerShell(ctx context.Context, script string) ([]byte, error) {
	if u.runPowerShell != nil {
		return u.runPowerShell(ctx, script)
	}
	psBin := "powershell.exe"
	if p, err := exec.LookPath("pwsh.exe"); err == nil && p != "" {
		psBin = p
	}
	return exec.CommandContext(ctx, psBin, "-NoProfile", "-NonInteractive", "-Command", script).CombinedOutput()
}

// buildWindowsScheduledDirectArgs returns the direct `patkp.exe collect ...`
// argv for unattended Windows Task Scheduler runs.
func buildWindowsScheduledDirectArgs(collector string, src localSource, stack, targetPath string) ([]string, bool) {
	if argv, _, ok := buildScheduledDirectArgs(collector, src, stack, targetPath); ok {
		return argv, true
	}
	repo := targetPath
	if repo == "" {
		repo = src.meta.LastRepo
	}
	if repo == "" {
		repo, _ = os.Getwd()
	}
	if stack == "" {
		stack = src.meta.LastStack
	}
	if isNativeRepoStack(stack) && strings.TrimSpace(repo) != "" {
		return []string{collector, "collect", "--config", src.cfgPath, "--stack", stack, "--repo", absTargetPath(repo), "--scheduled"}, true
	}
	if stack == "go-binary" || stack == "" {
		return []string{collector, "collect", "--config", src.cfgPath, "--scheduled"}, true
	}
	return nil, false
}

func isWindowsDrivePath(p string) bool {
	return len(p) >= 3 && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':' && (p[2] == '\\' || p[2] == '/')
}

func absTargetPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" || p == "-" || isWindowsDrivePath(p) || strings.HasPrefix(p, `\\`) {
		return p
	}
	return absPath(p)
}

func targetGoModScope(relDir, targetPath string, idx int) string {
	rd := strings.Trim(strings.TrimSpace(filepath.ToSlash(relDir)), "/")
	if rd != "" && rd != "." {
		return rd
	}
	tp := strings.TrimSpace(targetPath)
	if tp != "" {
		return fmt.Sprintf("target-%s", shortHexHash(filepath.Clean(tp)))
	}
	return fmt.Sprintf("target-%d", idx)
}

func shortHexHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return fmt.Sprintf("%x", sum[:4])
}

func isValidWindowsRunnerBase(name string) bool {
	if name == "" || strings.ContainsAny(name, `/\`) || filepath.Base(name) != name {
		return false
	}
	return name == "refresh.ps1" || (strings.HasPrefix(name, "refresh-") && strings.HasSuffix(name, ".ps1"))
}

// stageWindowsWrapperExclusive creates a brand-new collector-owned runner file
// using O_CREATE|O_EXCL so concurrent or repeated registrations can never
// overwrite an active runner.
func stageWindowsWrapperExclusive(folder, body string) (string, error) {
	candidates := []string{"refresh.ps1"}
	for range 16 {
		var rnd [4]byte
		_, _ = rand.Read(rnd[:])
		candidates = append(candidates, fmt.Sprintf("refresh-%x.ps1", rnd))
	}
	for _, name := range candidates {
		full := filepath.Join(folder, name)
		f, err := os.OpenFile(full, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			if os.IsExist(err) {
				continue
			}
			return "", err
		}
		_, werr := f.Write([]byte(body))
		serr := f.Sync()
		cerr := f.Close()
		if werr != nil || serr != nil || cerr != nil {
			_ = os.Remove(full)
			if werr != nil {
				return "", werr
			}
			if serr != nil {
				return "", serr
			}
			return "", cerr
		}
		return full, nil
	}
	return "", errors.New("could not allocate unique Windows Task Scheduler runner file")
}

// removePreviousWindowsRunner removes only the exact previously tracked
// collector-owned runner file, never deleting unrelated user scripts or
// concurrent staging files.
func removePreviousWindowsRunner(folder, prevBase, keepBase string) {
	if prevBase == "" || prevBase == keepBase || !isValidWindowsRunnerBase(prevBase) {
		return
	}
	_ = os.Remove(filepath.Join(folder, prevBase))
}

// buildWindowsTaskSchedulerScript verifies src.folder ownership/ACLs and
// returns a direct patkp.exe Register-ScheduledTask command (no refresh.ps1
// wrapper and no ExecutionPolicy override).
func buildWindowsTaskSchedulerScript(collector string, src localSource, stack, targetPath, frequency string) (taskName, execPath, psRegisterCmd string, err error) {
	dirInfo, lerr := os.Lstat(src.folder)
	if lerr != nil || !checkPrivateDir(src.folder, dirInfo) {
		return "", "", "", errors.New("source folder failed private directory check; refusing to register Windows Task Scheduler job")
	}
	taskName, execPath, _, psRegisterCmd, err = renderWindowsTaskSchedulerScript(collector, src, stack, targetPath, frequency, "")
	if err != nil {
		return "", "", "", err
	}
	return taskName, execPath, psRegisterCmd, nil
}

func (u *termUI) windowsTaskExists(ctx context.Context, src localSource) bool {
	taskName := windowsTaskName(src.name)
	cmd := fmt.Sprintf(
		"$t = Get-ScheduledTask -TaskName %s -ErrorAction Stop; "+
			"if ($t.State -eq 'Disabled' -or $t.Settings.Enabled -eq $false -or -not ($t.Actions | Where-Object { $_.Execute -match 'patkp(\\.exe)?$|powershell' })) { exit 1 }",
		shellQuoteForOS("windows", taskName),
	)
	_, err := u.execPowerShell(ctx, cmd)
	return err == nil
}

func (u *termUI) uninstallWindowsScheduledTask(ctx context.Context, src localSource) (bool, error) {
	taskName := windowsTaskName(src.name)
	rmCmd := fmt.Sprintf(
		"$t = Get-ScheduledTask -TaskName %s -ErrorAction Stop; "+
			"if (-not ($t.Actions | Where-Object { $_.Execute -match 'patkp(\\.exe)?$|powershell' })) { throw 'task action does not match PatchKeep runner' }; "+
			"Unregister-ScheduledTask -TaskName %s -Confirm:$false -ErrorAction Stop",
		shellQuoteForOS("windows", taskName),
		shellQuoteForOS("windows", taskName),
	)
	outBytes, rerr := u.execPowerShell(ctx, rmCmd)
	if rerr != nil {
		msg := strings.TrimSpace(string(outBytes))
		low := strings.ToLower(msg)
		if strings.Contains(low, "no msft_scheduledtask") || strings.Contains(low, "cannot find") {
			return false, nil
		}
		return false, errors.New(firstNonEmptyLine(msg, rerr.Error()))
	}
	return true, nil
}

func (u *termUI) windowsScheduleFlow(ctx context.Context, src localSource, stack, targetPath string) error {
	logFile := filepath.Join(src.folder, "refresh.log")
	tzLabel := localTimezoneLabel(time.Now())
	taskName := windowsTaskName(src.name)
	items := []menuItem{
		{id: "daily", label: "Register daily Windows Task Scheduler job (recommended)", hint: "every day at 03:17 " + tzLabel + " · catches up after sleep"},
		{id: "weekly", label: "Register weekly Windows Task Scheduler job", hint: "every Monday at 03:17 " + tzLabel + " · catches up after sleep"},
		{id: "show", label: "Show PowerShell Task Scheduler command only (add manually)", hint: "does not modify Task Scheduler"},
		{id: "remove", label: "Remove scheduled Windows task for this source", hint: "deletes " + taskName},
		{id: "back", label: "Back", hint: ""},
	}
	choice, err := u.chooseMenu(
		"Schedule rescan · "+src.displayLabel(),
		"Logs counts only to "+tilde(logFile)+", never package names. Schedule runs in machine timezone ("+tzLabel+").",
		items,
	)
	if err != nil || choice == "" || choice == "back" {
		return err
	}
	if choice == "remove" {
		removed, rerr := u.uninstallWindowsScheduledTask(ctx, src)
		if rerr != nil {
			fmt.Fprintf(u.out, "\n  %s Could not remove Windows task %s: %s\n", u.paint(colAmber, "!"), taskName, rerr.Error())
			return nil
		}
		if !removed {
			fmt.Fprintf(u.out, "\n  %s No scheduled Windows task found for %s.\n", u.paint(colDim, "·"), src.displayLabel())
			return nil
		}
		meta := loadSourceMeta(src.folder)
		if meta.WindowsRunner != "" {
			removePreviousWindowsRunner(src.folder, meta.WindowsRunner, "")
			meta.WindowsRunner = ""
			saveSourceMeta(src.folder, meta)
		}
		fmt.Fprintf(u.out, "\n  %s Removed Windows Task Scheduler job %s.\n", u.paint(colGreen+colBold, u.markOK()), taskName)
		return nil
	}
	if choice == "show" {
		dirInfo, lerr := os.Lstat(src.folder)
		if lerr != nil || !checkPrivateDir(src.folder, dirInfo) {
			return errors.New("source folder failed private directory check; refusing to generate Windows Task Scheduler command")
		}
		tn, _, _, manualCmd, berr := renderWindowsTaskSchedulerScript(self(), src, stack, targetPath, "daily", "")
		if berr != nil {
			return berr
		}
		fmt.Fprintln(u.out)
		fmt.Fprintf(u.out, "%s\n", u.paint(colBold, "Windows Task Scheduler (PowerShell, daily 03:17 "+tzLabel+" with StartWhenAvailable and RunOnlyIfNetworkAvailable — runs patkp.exe directly):"))
		fmt.Fprintf(u.out, "  %s\n\n", manualCmd)
		fmt.Fprintf(u.out, "  %s %s\n", u.paint(colDim, "Log file:"), tilde(logFile))
		fmt.Fprintf(u.out, "  %s Unregister-ScheduledTask -TaskName %s -Confirm:$false\n", u.paint(colDim, "Remove later:"), shellQuoteForOS("windows", tn))
		return nil
	}
	freq := "daily"
	if choice == "weekly" {
		freq = "weekly"
	}
	prevMeta := loadSourceMeta(src.folder)
	tn, execPath, psCmd, berr := buildWindowsTaskSchedulerScript(self(), src, stack, targetPath, freq)
	if berr != nil {
		return berr
	}
	outBytes, rerr := u.execPowerShell(ctx, psCmd)
	if rerr != nil {
		msg := firstNonEmptyLine(strings.TrimSpace(string(outBytes)), rerr.Error())
		fmt.Fprintf(u.out, "\n  %s Could not register Windows Task Scheduler job automatically: %s\n", u.paint(colAmber, "!"), msg)
		fmt.Fprintf(u.out, "  %s\n  %s\n", u.paint(colDim, "Run manually in PowerShell:"), psCmd)
		return nil
	}
	if prevMeta.WindowsRunner != "" {
		removePreviousWindowsRunner(src.folder, prevMeta.WindowsRunner, "")
		prevMeta.WindowsRunner = ""
		saveSourceMeta(src.folder, prevMeta)
	}
	when := "daily at 03:17 " + tzLabel
	if freq == "weekly" {
		when = "weekly Monday at 03:17 " + tzLabel
	}
	fmt.Fprintf(u.out, "\n  %s Registered Windows Task Scheduler job %s (%s, catches up after sleep).\n", u.paint(colGreen+colBold, u.markOK()), tn, when)
	fmt.Fprintf(u.out, "  %s %s\n", u.paint(colDim, "Executable:"), tilde(execPath))
	fmt.Fprintf(u.out, "  %s %s\n", u.paint(colDim, "Log file:"), tilde(logFile))
	return nil
}

func firstNonEmptyLine(s, fallback string) string {
	for _, line := range strings.Split(s, "\n") {
		if t := strings.TrimSpace(line); t != "" {
			return t
		}
	}
	return fallback
}

func (u *termUI) darwinScheduleFlow(ctx context.Context, src localSource, stack, targetPath string) error {
	logFile := filepath.Join(src.folder, "refresh.log")
	label := "com.patkp.refresh." + launchdSlug(src.name)
	filename := label + ".plist"
	agentDir, dirErr := u.launchAgentsDir()
	plistExists := false
	agentActive := false
	if dirErr == nil {
		if _, err := os.Stat(filepath.Join(agentDir, filename)); err == nil {
			plistExists = true
			// Verify the agent is actually registered/loaded in launchd
			// rather than inferring active status from a saved plist alone.
			if _, lerr := u.execLaunchctl(ctx, "list", label); lerr == nil {
				agentActive = true
			}
		}
	}
	var items []menuItem
	subtitle := "Logs counts only to " + tilde(logFile) + ", never package names."
	if plistExists && agentActive {
		// Make active LaunchAgent status unmistakable and default to
		// Done so owners don't accidentally wander into crontab / macOS TCC.
		subtitle = u.markOK() + " Automatic daily refresh active (LaunchAgent, 03:17 local time) · logs counts only to " + tilde(logFile)
		items = []menuItem{
			{id: "back", label: "Done (keep current LaunchAgent)", hint: "daily at 03:17; catches up after sleep"},
			{id: "launchd-install", label: "Reinstall / update macOS LaunchAgent", hint: "rewrites plist with latest command"},
			{id: "launchd-show", label: "Show launchd plist only (install manually)", hint: "does not touch ~/Library/LaunchAgents"},
			{id: "launchd-remove", label: "Remove macOS LaunchAgent for this source", hint: "unloads and deletes plist"},
			{id: "cron", label: "Cron fallback (only if you don't use LaunchAgent)", hint: "crontab daily / weekly / show lines"},
		}
	} else if plistExists {
		subtitle = "! LaunchAgent plist saved, but not currently loaded — install/load to activate · logs to " + tilde(logFile)
		items = []menuItem{
			{id: "launchd-install", label: "Install / load macOS LaunchAgent (recommended)", hint: "daily at 03:17; catches up after sleep"},
			{id: "launchd-show", label: "Show launchd plist only (install manually)", hint: "does not touch ~/Library/LaunchAgents"},
			{id: "launchd-remove", label: "Remove macOS LaunchAgent for this source", hint: "unloads and deletes plist"},
			{id: "cron", label: "Cron fallback (daily / weekly / show lines)", hint: "crontab fallback"},
			{id: "back", label: "Back", hint: ""},
		}
	} else {
		items = []menuItem{
			{id: "launchd-install", label: "Install macOS LaunchAgent (recommended)", hint: "daily at 03:17; catches up after sleep"},
			{id: "launchd-show", label: "Show launchd plist only (install manually)", hint: "does not touch ~/Library/LaunchAgents"},
			{id: "cron", label: "Cron fallback (daily / weekly / show lines)", hint: "crontab fallback"},
			{id: "back", label: "Back", hint: ""},
		}
	}
	tccFolders := findMacOSTCCProtectedTargets(u.userHomeDir(), src, stack, targetPath)
	if len(tccFolders) > 0 {
		fmt.Fprintf(u.out, "\n  %s macOS privacy warning: this source is inside %s.\n", u.paint(colAmber+colBold, "!"), strings.Join(tccFolders, ", "))
		fmt.Fprintf(u.out, "    %s\n", u.paint(colDim, "macOS blocks background LaunchAgents and cron from reading Desktop, Documents, Downloads, and iCloud Drive."))
		fmt.Fprintf(u.out, "    %s\n", u.paint(colDim, "Move or clone the repo outside that folder (e.g. ~/dev/) and rescan, or run refreshes in CI. Do not grant Full Disk Access to /bin/sh."))
	}
	choice, err := u.chooseMenu(
		"Schedule rescan · "+src.displayLabel(),
		subtitle,
		items,
	)
	if err != nil || choice == "" || choice == "back" {
		return err
	}
	if choice == "cron" {
		return u.cronScheduleFlow(ctx, src, stack, targetPath)
	}
	if choice == "launchd-remove" {
		removed, rerr := u.uninstallLaunchAgent(ctx, src)
		if rerr != nil {
			fmt.Fprintf(u.out, "\n  %s Could not remove macOS LaunchAgent: %s\n", u.paint(colAmber, "!"), rerr.Error())
			return rerr
		}
		if !removed {
			fmt.Fprintf(u.out, "\n  %s No macOS LaunchAgent found for %s.\n", u.paint(colDim, "·"), src.displayLabel())
			return nil
		}
		fmt.Fprintf(u.out, "\n  %s Removed macOS LaunchAgent for %s.\n", u.paint(colGreen+colBold, u.markOK()), src.displayLabel())
		return nil
	}
	helper := materializeEmbeddedHelper(filepath.Dir(src.folder))
	if helper == "" {
		return errors.New("could not install the embedded inventory helper for scheduled scans")
	}
	label, filename, plistXML, _ := buildLaunchdPlistWith(helper, self(), src, stack, targetPath)
	displayPath := "~/Library/LaunchAgents/" + filename
	if dirErr == nil {
		displayPath = tilde(filepath.Join(agentDir, filename))
	}
	if choice == "launchd-show" {
		fmt.Fprintln(u.out)
		fmt.Fprintf(u.out, "%s %s\n\n", u.paint(colBold, "Save as:"), displayPath)
		fmt.Fprint(u.out, plistXML)
		fmt.Fprintln(u.out)
		fmt.Fprintf(u.out, "  %s launchctl bootstrap gui/$(id -u) %s\n", u.paint(colDim, "Load with:"), displayPath)
		if len(tccFolders) > 0 {
			fmt.Fprintf(u.out, "  %s Reminder: macOS will block background reads under %s — move the repo to e.g. ~/dev/ and rescan.\n", u.paint(colAmber, "!"), strings.Join(tccFolders, ", "))
		}
		return nil
	}
	// launchd-install
	if dirErr != nil {
		fmt.Fprintf(u.out, "\n  %s %s\n", u.paint(colAmber, "!"), dirErr.Error())
		fmt.Fprint(u.out, "\n"+plistXML)
		return nil
	}
	if mkErr := os.MkdirAll(agentDir, 0o755); mkErr != nil {
		fmt.Fprintf(u.out, "\n  %s Could not create %s: %s\n", u.paint(colAmber, "!"), tilde(agentDir), mkErr.Error())
		return nil
	}
	plistPath := filepath.Join(agentDir, filename)
	tmpPath := plistPath + ".tmp"
	if werr := os.WriteFile(tmpPath, []byte(plistXML), 0o600); werr != nil {
		fmt.Fprintf(u.out, "\n  %s Could not write %s: %s\n", u.paint(colAmber, "!"), tilde(plistPath), werr.Error())
		return nil
	}
	if plutilBin, lookErr := exec.LookPath("plutil"); lookErr == nil {
		lctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		lintOut, lintErr := exec.CommandContext(lctx, plutilBin, "-lint", "-s", tmpPath).CombinedOutput()
		cancel()
		if lintErr != nil {
			_ = os.Remove(tmpPath)
			msg := strings.TrimSpace(string(lintOut))
			if msg == "" {
				msg = lintErr.Error()
			}
			fmt.Fprintf(u.out, "\n  %s Plist validation failed: %s\n", u.paint(colAmber, "!"), msg)
			return nil
		}
	}
	if rerr := os.Rename(tmpPath, plistPath); rerr != nil {
		_ = os.Remove(tmpPath)
		fmt.Fprintf(u.out, "\n  %s Could not install %s: %s\n", u.paint(colAmber, "!"), tilde(plistPath), rerr.Error())
		return nil
	}
	if u.runLaunchctl == nil {
		if appBundle := findEnclosingMacOSAppBundle(self(), u.userHomeDir()); appBundle != "" {
			registerMacOSAppBundle(ctx, appBundle)
		}
	}
	domain := fmt.Sprintf("gui/%d", os.Getuid())
	serviceTarget := domain + "/" + label
	_, _ = u.execLaunchctl(ctx, "bootout", domain, plistPath)
	outBytes, lerr := u.execLaunchctl(ctx, "bootstrap", domain, plistPath)
	if lerr != nil {
		msg := strings.TrimSpace(string(outBytes))
		if msg == "" {
			msg = lerr.Error()
		}
		fmt.Fprintf(u.out, "\n  %s Saved %s, but launchctl bootstrap returned: %s\n", u.paint(colAmber, "!"), tilde(plistPath), msg)
		fmt.Fprintf(u.out, "    %s launchctl bootstrap gui/$(id -u) %s\n", u.paint(colDim, "Load manually:"), shellQuote(plistPath))
		return nil
	}
	// Verify the LaunchAgent is actually registered with launchd before reporting success
	// (launchctl can occasionally exit 0 on restricted/sandboxed sessions without loading).
	printOut, perr := u.execLaunchctl(ctx, "print", serviceTarget)
	if perr != nil {
		msg := strings.TrimSpace(string(printOut))
		if msg == "" {
			msg = perr.Error()
		}
		fmt.Fprintf(u.out, "\n  %s Saved %s, but LaunchAgent is not loaded (%s)\n", u.paint(colAmber, "!"), tilde(plistPath), msg)
		fmt.Fprintf(u.out, "    %s launchctl bootstrap gui/$(id -u) %s\n", u.paint(colDim, "Load manually:"), shellQuote(plistPath))
		return nil
	}
	fmt.Fprintf(u.out, "\n  %s Installed macOS LaunchAgent for %s (daily at 03:17, catches up after sleep)\n", u.paint(colGreen+colBold, u.markOK()), u.paint(colBold, src.displayLabel()))
	fmt.Fprintf(u.out, "    %s\n", u.paint(colDim, "Plist: "+tilde(plistPath)))
	fmt.Fprintf(u.out, "    %s\n", u.paint(colDim, "Log:   "+tilde(logFile)+" (verify with: launchctl print gui/$(id -u)/"+label+")"))
	if len(tccFolders) > 0 {
		fmt.Fprintf(u.out, "    %s Reminder: macOS will block background reads under %s — move the repo to e.g. ~/dev/ and rescan.\n", u.paint(colAmber, "!"), strings.Join(tccFolders, ", "))
	}
	return nil
}

func folderPromptLabel() string {
	if isWSL() {
		return `Folder path (e.g. /mnt/c/Users/<you>/project or C:\Users\<you>\project · Esc to go back)`
	}
	if runtime.GOOS == "windows" {
		return `Folder path (e.g. C:\src\my-app · Esc to go back)`
	}
	return "Folder path (e.g. ~/src/my-app · Esc to go back)"
}

func listChildDirs(root string, limit int) []string {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasPrefix(name, ".") || name == "node_modules" {
			continue
		}
		out = append(out, name+"/")
		if len(out) >= limit {
			break
		}
	}
	return out
}

// isLinuxCronRunning inspects /proc/*/comm on Linux to detect whether a cron
// daemon (cron or crond) is running without depending on service or pgrep in $PATH.
func isLinuxCronRunning() bool {
	if runtime.GOOS != "linux" {
		return true
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return true // cannot inspect /proc; avoid false warning
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid := e.Name()
		if len(pid) == 0 || pid[0] < '0' || pid[0] > '9' {
			continue
		}
		raw, rerr := os.ReadFile(filepath.Join("/proc", pid, "comm"))
		if rerr != nil {
			continue
		}
		comm := strings.TrimSpace(string(raw))
		if comm == "cron" || comm == "crond" || comm == "busybox" {
			if comm == "busybox" {
				cmdRaw, cerr := os.ReadFile(filepath.Join("/proc", pid, "cmdline"))
				if cerr != nil || !strings.Contains(string(cmdRaw), "crond") {
					continue
				}
			}
			return true
		}
	}
	return false
}

// buildWSLTaskSchedulerCommand writes a collector-owned 0700 shell wrapper inside
// src.folder that reuses buildScheduledCommandWith + scheduledPATH + refresh.log,
// and returns a validated Windows schtasks command invoking only /bin/sh <wrapper>.
func buildWSLTaskSchedulerCommand(helper, collectorBin string, src localSource, stack, targetPath string) (string, string, error) {
	schedCmd, logFile, _ := buildScheduledCommandWith(helper, collectorBin, src, stack, targetPath)
	wrapperPath := filepath.Join(src.folder, "refresh.sh")
	body := renderWSLWrapper(scheduledPATH(stack), schedCmd, logFile)
	if err := writeAtomic(wrapperPath, []byte(body)); err != nil {
		return "", "", err
	}
	if err := os.Chmod(wrapperPath, 0o700); err != nil {
		return "", "", err
	}
	taskName := "PatchKeep-" + src.name
	if !isSafeWindowsSchtasksToken(taskName) || !isSafeWindowsSchtasksToken(wrapperPath) {
		return "", wrapperPath, errors.New("source or home path contains characters that cannot be safely pasted into Windows schtasks; create a Task Scheduler entry pointing to wsl.exe manually")
	}
	distro := strings.TrimSpace(os.Getenv("WSL_DISTRO_NAME"))
	wslFlags := ""
	if distro != "" {
		if !isSafeWindowsSchtasksToken(distro) || strings.HasPrefix(distro, "-") {
			return "", wrapperPath, errors.New("WSL_DISTRO_NAME contains unsupported characters for schtasks")
		}
		wslFlags += "-d " + distro + " "
	}
	if usr := currentWSLUser(); usr != "" && isSafeWindowsSchtasksToken(usr) && !strings.Contains(usr, "/") && !strings.HasPrefix(usr, "-") {
		wslFlags += "-u " + usr + " "
	}
	return renderWSLTaskCommand(taskName, wslFlags, wrapperPath), wrapperPath, nil
}

func currentWSLUser() string {
	if u, err := user.Current(); err == nil && strings.TrimSpace(u.Username) != "" {
		return strings.TrimSpace(u.Username)
	}
	return strings.TrimSpace(os.Getenv("USER"))
}

func isEphemeralConfigPath(cfgPath string) bool {
	if cfgPath == "" {
		return false
	}
	s := strings.ReplaceAll(filepath.ToSlash(cfgPath), "\\", "/")
	return strings.Contains(s, "/.stage-") || strings.Contains(s, "/patkp-preview-") || strings.Contains(s, "/patchkeep-preview-")
}

// trimDanglingThen removes a trailing "Then:" or "Then run:" lead-in (including
// when line-wrapped across the last two lines of out) left behind after a
// transient helper retry command block is stripped.
func trimDanglingThen(out []string) []string {
	for len(out) > 0 && strings.TrimSpace(out[len(out)-1]) == "" {
		out = out[:len(out)-1]
	}
	if len(out) == 0 {
		return out
	}
	lastTrim := strings.TrimSpace(out[len(out)-1])
	switch {
	case strings.EqualFold(lastTrim, "Then:") || strings.EqualFold(lastTrim, "Then run:"):
		out = out[:len(out)-1]
	case strings.EqualFold(lastTrim, "run:"):
		if len(out) >= 2 && strings.HasSuffix(strings.TrimRight(out[len(out)-2], " \t\r"), " Then") {
			out = out[:len(out)-1]
			out[len(out)-1] = strings.TrimSuffix(strings.TrimRight(out[len(out)-1], " \t\r"), " Then")
		} else if len(out) >= 2 && strings.EqualFold(strings.TrimSpace(out[len(out)-2]), "Then") {
			out = out[:len(out)-2]
		}
	case strings.HasSuffix(lastTrim, " Then run:"):
		out[len(out)-1] = strings.TrimSuffix(strings.TrimRight(out[len(out)-1], " \t\r"), " Then run:")
	case strings.HasSuffix(lastTrim, " Then:"):
		out[len(out)-1] = strings.TrimSuffix(strings.TrimRight(out[len(out)-1], " \t\r"), " Then:")
	}
	return out
}

// sanitizeStagedHelperOutput replaces any copy-paste retry command (including
// backslash-continued multi-line commands or tilde-shortened paths) referencing
// a transient .stage-* or patchkeep-preview-* config path (deleted on error)
// with a clean instruction to re-run patchkeep, without hijacking the line-0
// title or leaving a dangling "Then:" / "Then run:" lead-in.
func sanitizeStagedHelperOutput(outText, cfgPath string) string {
	if !isEphemeralConfigPath(cfgPath) {
		return outText
	}
	stageDir := filepath.Dir(cfgPath)
	stageBase := filepath.Base(stageDir)
	tildeStage := tilde(stageDir)
	isEphemeralBase := strings.HasPrefix(stageBase, ".stage-") || strings.HasPrefix(stageBase, "patkp-preview-") || strings.HasPrefix(stageBase, "patchkeep-preview-")
	matchesStage := func(s string) bool {
		if strings.Contains(s, cfgPath) || (stageDir != "" && strings.Contains(s, stageDir)) {
			return true
		}
		if tildeStage != "" && strings.Contains(s, tildeStage) {
			return true
		}
		return isEphemeralBase && stageBase != "" && strings.Contains(s, stageBase)
	}
	lines := strings.Split(outText, "\n")
	dropTitle := make([]bool, len(lines))
	dropCmd := make([]bool, len(lines))
	for i, line := range lines {
		if !matchesStage(line) {
			continue
		}
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "PatchKeep inventory") {
			dropTitle[i] = true
			continue
		}
		// numbered step headers (e.g. "3/5 Writing the inventory ...")
		// are progress output, not copy-paste retry commands; leave them intact.
		if len(trim) >= 4 && trim[0] >= '1' && trim[0] <= '9' && trim[1] == '/' && trim[2] >= '1' && trim[2] <= '9' && trim[3] == ' ' {
			continue
		}
		// never swallow actual refusal/error diagnostic lines even if
		// they reference a staged path; only strip copy-paste retry commands.
		lowTrim := strings.ToLower(trim)
		if strings.HasPrefix(lowTrim, "error:") || strings.HasPrefix(lowTrim, "refused:") ||
			strings.HasPrefix(lowTrim, "unpinned:") || strings.HasPrefix(lowTrim, "collect:") ||
			strings.HasPrefix(trim, "✗") || strings.HasPrefix(trim, "x ") {
			continue
		}
		dropCmd[i] = true
		for b := i - 1; b >= 0 && strings.HasSuffix(strings.TrimRight(lines[b], " \t\r"), `\`); b-- {
			dropCmd[b] = true
		}
		for f := i; f < len(lines)-1 && strings.HasSuffix(strings.TrimRight(lines[f], " \t\r"), `\`); f++ {
			dropCmd[f+1] = true
		}
	}
	out := make([]string, 0, len(lines))
	replaced := false
	for i, line := range lines {
		if dropTitle[i] {
			continue
		}
		if dropCmd[i] {
			if !replaced {
				out = trimDanglingThen(out)
				out = append(out, "After fixing the issue above, run 'patkp' again to rescan.")
				replaced = true
			}
			continue
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

func (u *termUI) crontabAvailable() bool {
	if u.checkCrontab != nil {
		return u.checkCrontab()
	}
	_, err := exec.LookPath("crontab")
	return err == nil
}

func (u *termUI) wslActive() bool {
	if u.checkWSL != nil {
		return u.checkWSL()
	}
	return isWSL()
}

func (u *termUI) cronScheduleFlow(ctx context.Context, src localSource, stack, targetPath string) error {
	logFile := filepath.Join(src.folder, "refresh.log")
	tzLabel := localTimezoneLabel(time.Now())
	onWSL := u.wslActive()
	cronSuffix := ""
	if onWSL && !u.crontabAvailable() {
		cronSuffix = " · crontab not installed"
	}
	var items []menuItem
	if onWSL {
		items = append(items, menuItem{
			id:    "wsl-task",
			label: "Show Windows Task Scheduler command (recommended on WSL)",
			hint:  "runs at 09:00 even when WSL is closed",
		})
	}
	items = append(items,
		menuItem{id: "daily", label: "Attempt daily cron add now", hint: "every day at 03:17 " + tzLabel + cronSuffix},
		menuItem{id: "weekly", label: "Attempt weekly cron add now", hint: "every Monday at 03:17 " + tzLabel + cronSuffix},
		menuItem{id: "show", label: "Show cron lines only (add manually)", hint: "does not touch crontab"},
	)
	if u.osName() == "linux" && !onWSL {
		items = append(items,
			menuItem{id: "systemd-install", label: "Install daily systemd user timer", hint: "03:17 " + tzLabel + " · catches up after sleep/downtime"},
			menuItem{id: "systemd-show", label: "Show systemd .service & .timer units", hint: "does not touch ~/.config/systemd/user"},
		)
	}
	items = append(items,
		menuItem{id: "remove", label: "Remove scheduled refresh for this source", hint: "deletes this source's cron line / systemd timer"},
		menuItem{id: "back", label: "Back", hint: ""},
	)
	choice, err := u.chooseMenu(
		"Schedule rescan · "+src.displayLabel(),
		"Logs counts only to "+tilde(logFile)+", never package names. Schedule runs in machine timezone ("+tzLabel+").",
		items,
	)
	if err != nil || choice == "" || choice == "back" {
		return err
	}
	if choice == "remove" {
		var removedCron, removedSystemd bool
		if u.osName() == "linux" || u.systemdUserDir != "" {
			if ok, serr := u.uninstallSystemdTimer(ctx, src); serr != nil {
				fmt.Fprintf(u.out, "\n  %s Could not remove systemd user timer: %s\n", u.paint(colAmber, "!"), serr.Error())
			} else if ok {
				removedSystemd = true
				fmt.Fprintf(u.out, "\n  %s Removed systemd user timer for %s.\n", u.paint(colGreen+colBold, u.markOK()), src.displayLabel())
			}
		}
		existing, rerr := readUserCrontab(ctx)
		if rerr != nil {
			if !removedSystemd {
				fmt.Fprintf(u.out, "\n  %s Could not read crontab: %s\n", u.paint(colAmber, "!"), rerr.Error())
			}
			return nil
		}
		updated, removed := removeCronSourceLines(existing, src.name)
		if removed {
			if werr := writeUserCrontab(ctx, updated); werr != nil {
				fmt.Fprintf(u.out, "\n  %s Could not update crontab: %s\n", u.paint(colAmber, "!"), werr.Error())
				return nil
			}
			removedCron = true
			fmt.Fprintf(u.out, "\n  %s Removed scheduled cron entry for %s.\n", u.paint(colGreen+colBold, u.markOK()), src.displayLabel())
		}
		if !removedCron && !removedSystemd {
			fmt.Fprintf(u.out, "\n  %s No scheduled cron entry or systemd timer found for %s.\n", u.paint(colDim, "·"), src.displayLabel())
		}
		return nil
	}
	helper := materializeEmbeddedHelper(filepath.Dir(src.folder))
	if helper == "" {
		return errors.New("could not install the embedded inventory helper for scheduled scans")
	}
	dailyLine, _, _ := buildCronEntryWith(helper, self(), src, stack, targetPath, "17 3 * * *")
	weeklyLine, _, _ := buildCronEntryWith(helper, self(), src, stack, targetPath, "17 3 * * 1")

	switch choice {
	case "systemd-show":
		_, svcFile, timerFile, svcUnit, timerUnit, _, berr := buildSystemdUnitsWith(helper, self(), src, stack, targetPath)
		if berr != nil {
			fmt.Fprintf(u.out, "\n  %s %s\n", u.paint(colAmber, "!"), berr.Error())
			return nil
		}
		fmt.Fprintln(u.out)
		fmt.Fprintf(u.out, "%s\n%s\n", u.paint(colBold, "~/.config/systemd/user/"+svcFile+":"), svcUnit)
		fmt.Fprintf(u.out, "%s\n%s\n", u.paint(colBold, "~/.config/systemd/user/"+timerFile+":"), timerUnit)
		fmt.Fprintf(u.out, "  %s systemctl --user daemon-reload && systemctl --user enable --now %s\n", u.paint(colDim, "Enable with:"), timerFile)
		fmt.Fprintf(u.out, "  %s loginctl enable-linger \"$USER\"\n", u.paint(colDim, "Run while logged out (headless server):"))
		return nil
	case "systemd-install":
		unitDir, derr := u.systemdUserUnitDir()
		if derr != nil {
			fmt.Fprintf(u.out, "\n  %s %s\n", u.paint(colAmber, "!"), derr.Error())
			return nil
		}
		_, svcFile, timerFile, svcUnit, timerUnit, _, berr := buildSystemdUnitsWith(helper, self(), src, stack, targetPath)
		if berr != nil {
			fmt.Fprintf(u.out, "\n  %s %s\n", u.paint(colAmber, "!"), berr.Error())
			return nil
		}
		if err := os.MkdirAll(unitDir, 0o700); err != nil {
			fmt.Fprintf(u.out, "\n  %s Could not create %s: %s\n", u.paint(colAmber, "!"), tilde(unitDir), err.Error())
			return nil
		}
		svcPath := filepath.Join(unitDir, svcFile)
		timerPath := filepath.Join(unitDir, timerFile)
		if err := writeAtomicFile(svcPath, []byte(svcUnit), 0o600); err != nil {
			fmt.Fprintf(u.out, "\n  %s Could not write %s: %s\n", u.paint(colAmber, "!"), tilde(svcPath), err.Error())
			return nil
		}
		if err := writeAtomicFile(timerPath, []byte(timerUnit), 0o600); err != nil {
			_ = os.Remove(svcPath)
			fmt.Fprintf(u.out, "\n  %s Could not write %s: %s\n", u.paint(colAmber, "!"), tilde(timerPath), err.Error())
			return nil
		}
		if out, rerr := u.execSystemctl(ctx, "--user", "daemon-reload"); rerr != nil {
			fmt.Fprintf(u.out, "\n  %s Wrote systemd units to %s, but systemctl --user daemon-reload failed: %s\n",
				u.paint(colAmber, "!"), tilde(unitDir), firstNonEmptyLine(string(out), rerr.Error()))
			fmt.Fprintf(u.out, "  %s systemctl --user daemon-reload && systemctl --user enable --now %s\n", u.paint(colDim, "Enable manually when user systemd is available:"), timerFile)
			return nil
		}
		if out, eerr := u.execSystemctl(ctx, "--user", "enable", "--now", timerFile); eerr != nil {
			// Roll back any partial enablement symlink if --now start failed.
			_, _ = u.execSystemctl(ctx, "--user", "disable", timerFile)
			fmt.Fprintf(u.out, "\n  %s Wrote systemd units to %s, but systemctl --user enable --now %s failed: %s\n",
				u.paint(colAmber, "!"), tilde(unitDir), timerFile, firstNonEmptyLine(string(out), eerr.Error()))
			fmt.Fprintf(u.out, "  %s systemctl --user enable --now %s\n", u.paint(colDim, "Enable manually:"), timerFile)
			return nil
		}
		if out, verr := u.execSystemctl(ctx, "--user", "is-enabled", timerFile); verr != nil {
			fmt.Fprintf(u.out, "\n  %s Wrote systemd units to %s, but timer is not enabled (%s).\n",
				u.paint(colAmber, "!"), tilde(unitDir), firstNonEmptyLine(string(out), verr.Error()))
			fmt.Fprintf(u.out, "  %s systemctl --user enable --now %s\n", u.paint(colDim, "Enable manually:"), timerFile)
			return nil
		}
		if out, aerr := u.execSystemctl(ctx, "--user", "is-active", timerFile); aerr != nil {
			fmt.Fprintf(u.out, "\n  %s Wrote systemd units to %s, but timer is not active (%s).\n",
				u.paint(colAmber, "!"), tilde(unitDir), firstNonEmptyLine(string(out), aerr.Error()))
			fmt.Fprintf(u.out, "  %s systemctl --user start %s\n", u.paint(colDim, "Start manually:"), timerFile)
			return nil
		}
		fmt.Fprintf(u.out, "\n  %s Installed daily systemd user timer %s for %s (03:17 %s, catches up after downtime)\n",
			u.paint(colGreen+colBold, u.markOK()), u.paint(colBold, timerFile), u.paint(colBold, src.displayLabel()), tzLabel)
		fmt.Fprintf(u.out, "    %s\n", u.paint(colDim, "Log: "+tilde(logFile)+" (verify with: systemctl --user list-timers "+timerFile+")"))
		fmt.Fprintf(u.out, "    %s\n", u.paint(colDim, "Headless server? Run once: loginctl enable-linger \"$USER\""))
		return nil
	case "wsl-task":
		taskCmd, wrapperPath, terr := buildWSLTaskSchedulerCommand(helper, self(), src, stack, targetPath)
		fmt.Fprintln(u.out)
		if terr != nil {
			fmt.Fprintf(u.out, "  %s %s\n", u.paint(colAmber, "!"), terr.Error())
			if wrapperPath != "" {
				fmt.Fprintf(u.out, "  %s %s\n", u.paint(colDim, "Wrapper written:"), tilde(wrapperPath))
			}
			return nil
		}
		fmt.Fprintln(u.out, u.paint(colBold, "Windows Task Scheduler (run in Windows PowerShell or Command Prompt):"))
		fmt.Fprintf(u.out, "  %s\n\n", taskCmd)
		fmt.Fprintf(u.out, "  %s %s\n", u.paint(colDim, "Wrapper script:"), tilde(wrapperPath))
		fmt.Fprintf(u.out, "  %s Set-ScheduledTask -TaskName \"PatchKeep-%s\" -Settings (New-ScheduledTaskSettingsSet -StartWhenAvailable -RunOnlyIfNetworkAvailable)\n", u.paint(colDim, "Catch up after sleep (PowerShell):"), src.name)
		fmt.Fprintln(u.out, u.paint(colDim, "  Change /ST 09:00 to any preferred local time. Remove later with: schtasks /Delete /TN \"PatchKeep-"+src.name+"\" /F"))
		return nil
	case "show", "daily", "weekly":
		if containsControlLineBreak(src.cfgPath) || containsControlLineBreak(logFile) || containsControlLineBreak(targetPath) || containsControlLineBreak(helper) || containsControlLineBreak(self()) {
			fmt.Fprintf(u.out, "\n  %s Path contains unsupported newline or control characters for cron.\n", u.paint(colAmber, "!"))
			return nil
		}
		if choice == "show" {
			fmt.Fprintln(u.out)
			fmt.Fprintf(u.out, "%s\n", u.paint(colBold, "Daily (03:17 "+tzLabel+" every day):"))
			fmt.Fprintf(u.out, "  %s\n\n", dailyLine)
			fmt.Fprintf(u.out, "%s\n", u.paint(colBold, "Weekly (03:17 "+tzLabel+" every Monday):"))
			fmt.Fprintf(u.out, "  %s\n\n", weeklyLine)
			fmt.Fprintln(u.out, u.paint(colDim, "  Add either line with: crontab -e"))
			if isWSL() {
				fmt.Fprintln(u.out, u.paint(colAmber, "  Note: WSL cron only runs while WSL and the cron service are active. For always-on daily scans on Windows, consider Windows Task Scheduler or CI."))
			}
			return nil
		}
		line := dailyLine
		desc := "daily (03:17 " + tzLabel + " every day)"
		if choice == "weekly" {
			line = weeklyLine
			desc = "weekly (03:17 " + tzLabel + " every Monday)"
		}
		existing, rerr := readUserCrontab(ctx)
		if rerr != nil {
			fmt.Fprintf(u.out, "\n  %s Could not read crontab: %s\n", u.paint(colAmber, "!"), rerr.Error())
			if errors.Is(rerr, exec.ErrNotFound) && onWSL {
				fmt.Fprintln(u.out, u.paint(colAmber, "  cron is not installed in this WSL distro (and WSL cron only runs while WSL is open)."))
				if taskCmd, wrapperPath, terr := buildWSLTaskSchedulerCommand(helper, self(), src, stack, targetPath); terr == nil {
					fmt.Fprintln(u.out, u.paint(colBold, "  Recommended — schedule via Windows Task Scheduler (run in Windows PowerShell or Command Prompt):"))
					fmt.Fprintf(u.out, "    %s\n", taskCmd)
					fmt.Fprintf(u.out, "    %s %s\n", u.paint(colDim, "Wrapper script:"), tilde(wrapperPath))
					fmt.Fprintf(u.out, "    %s Set-ScheduledTask -TaskName \"PatchKeep-%s\" -Settings (New-ScheduledTaskSettingsSet -StartWhenAvailable -RunOnlyIfNetworkAvailable)\n", u.paint(colDim, "Catch up after sleep:"), src.name)
				}
				return nil
			}
			if errors.Is(rerr, exec.ErrNotFound) && runtime.GOOS == "linux" {
				fmt.Fprintln(u.out, u.paint(colAmber, "  cron is not installed. On Debian/Ubuntu, install and start it first:"))
				fmt.Fprintln(u.out, u.paint(colDim, "    sudo apt update && sudo apt install -y cron && sudo service cron start"))
				fmt.Fprintln(u.out, u.paint(colDim, "    (without sudo, run as root: su -c \"apt update && apt install -y cron && /usr/sbin/service cron start\")"))
				fmt.Fprintln(u.out, u.paint(colDim, "  After installing cron, add this line with crontab -e:"))
			} else {
				fmt.Fprintln(u.out, u.paint(colDim, "  Then add this line with crontab -e:"))
			}
			fmt.Fprintf(u.out, "  %s\n", line)
			return nil
		}
		updated, replaced := upsertCronSourceLine(existing, src.name, line)
		if werr := writeUserCrontab(ctx, updated); werr != nil {
			fmt.Fprintf(u.out, "\n  %s Could not update crontab: %s\n", u.paint(colAmber, "!"), werr.Error())
			fmt.Fprintln(u.out, u.paint(colDim, "  Add this line manually with crontab -e:"))
			fmt.Fprintf(u.out, "  %s\n", line)
			return nil
		}
		verb := "Added"
		if replaced {
			verb = "Updated"
		}
		fmt.Fprintf(u.out, "\n  %s %s %s cron job for %s\n", u.paint(colGreen+colBold, u.markOK()), verb, desc, u.paint(colBold, src.displayLabel()))
		fmt.Fprintf(u.out, "    %s\n", u.paint(colDim, "Log: "+tilde(logFile)+" (verify with: crontab -l)"))
		if runtime.GOOS == "linux" && !isLinuxCronRunning() {
			fmt.Fprintf(u.out, "    %s\n", u.paint(colAmber, "! Warning: cron is installed, but the cron service is not running — this job will not fire until you start it:"))
			fmt.Fprintf(u.out, "    %s\n", u.paint(colDim, "  sudo service cron start   (or as root: /usr/sbin/service cron start)"))
		}
		if isWSL() {
			fmt.Fprintf(u.out, "    %s\n", u.paint(colAmber, "Note: WSL cron only runs while WSL and the cron service are active. For always-on daily scans on Windows, use Windows Task Scheduler (option in this menu) or CI."))
		}
		return nil

	}
	return nil
}

func expandTilde(p string) string {
	return normalizeUserPath(p, isWSL())
}

// normalizeUserPath trims surrounding Explorer quotes, expands ~, and under WSL
// translates pasted Windows drive paths (e.g. C:\Users\you\app) to /mnt/c/....
func normalizeUserPath(p string, wsl bool) string {
	p = strings.TrimSpace(p)
	if len(p) >= 2 && ((p[0] == '"' && p[len(p)-1] == '"') || (p[0] == '\'' && p[len(p)-1] == '\'')) {
		p = strings.TrimSpace(p[1 : len(p)-1])
	}
	if wsl {
		if converted, ok := convertWindowsDrivePathToWSL(p); ok {
			return converted
		}
	}
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			rest := strings.TrimPrefix(p, "~")
			rest = strings.TrimPrefix(rest, "/")
			rest = strings.TrimPrefix(rest, `\`)
			if rest == "" {
				return home
			}
			return filepath.Join(home, filepath.FromSlash(strings.ReplaceAll(rest, `\`, "/")))
		}
	}
	return p
}

func convertWindowsDrivePathToWSL(p string) (string, bool) {
	if len(p) < 2 || p[1] != ':' {
		return "", false
	}
	drive := p[0]
	if !((drive >= 'A' && drive <= 'Z') || (drive >= 'a' && drive <= 'z')) {
		return "", false
	}
	if len(p) > 2 && p[2] != '\\' && p[2] != '/' {
		return "", false
	}
	dl := strings.ToLower(string(drive))
	rest := ""
	if len(p) > 2 {
		rest = strings.TrimPrefix(strings.ReplaceAll(p[2:], `\`, "/"), "/")
	}
	if rest == "" {
		return "/mnt/" + dl, true
	}
	return "/mnt/" + dl + "/" + rest, true
}

// isUserHomeDir reports whether dir is the user's home directory or a WSL
// Windows %USERPROFILE% mount (/mnt/<drive>/Users/<name>) so "Scan current
// folder" does not walk noisy home-directory trees.
func isUserHomeDir(dir string) bool {
	clean := filepath.Clean(dir)
	if home, err := os.UserHomeDir(); err == nil && home != "" && clean == filepath.Clean(home) {
		return true
	}
	slash := filepath.ToSlash(clean)
	parts := strings.Split(strings.TrimPrefix(slash, "/"), "/")
	// mnt/c/Users/<user>
	if len(parts) == 4 && parts[0] == "mnt" && len(parts[1]) == 1 && strings.EqualFold(parts[2], "users") && parts[3] != "" {
		return true
	}
	// C:\Users\<user>
	if len(parts) == 3 && len(parts[0]) == 2 && parts[0][1] == ':' && strings.EqualFold(parts[1], "users") && parts[2] != "" {
		return true
	}
	return false
}

func localTimezoneLabel(now time.Time) string {
	name, offset := now.Zone()
	if name != "" && name != "Local" {
		return name
	}
	sign := "+"
	if offset < 0 {
		sign = "-"
		offset = -offset
	}
	return fmt.Sprintf("UTC%s%02d:%02d", sign, offset/3600, (offset%3600)/60)
}

func isWSL() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	if os.Getenv("WSL_DISTRO_NAME") != "" || os.Getenv("WSL_INTEROP") != "" {
		return true
	}
	b, err := os.ReadFile("/proc/version")
	if err != nil {
		return false
	}
	low := strings.ToLower(string(b))
	return strings.Contains(low, "microsoft") || strings.Contains(low, "wsl")
}

func openBrowser(rawURL string) error {
	if !strings.HasPrefix(rawURL, "https://") && !strings.HasPrefix(rawURL, "http://") {
		return errors.New("refusing to open non-http URL")
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", rawURL)
	case "linux":
		// on WSL2, bridge to the Windows host browser instead of
		// calling xdg-open (which hangs or fails silently without opening Chrome).
		if isWSL() {
			if p, err := exec.LookPath("wslview"); err == nil {
				cmd = exec.Command(p, rawURL)
			} else if p, err := exec.LookPath("cmd.exe"); err == nil {
				// Escape & for cmd.exe start without altering clean PatchKeep URLs.
				safeURL := strings.ReplaceAll(rawURL, "&", "^&")
				cmd = exec.Command(p, "/c", "start", "", safeURL)
			} else {
				return errors.New("WSL browser interop unavailable")
			}
			return cmd.Run()
		}
		// never claim "Opened in your browser" in headless/SSH or
		// sandboxed Linux shells where no graphical display is available.
		if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
			return errors.New("no graphical display available")
		}
		cmd = exec.Command("xdg-open", rawURL)
	default:
		return errors.New("unsupported OS")
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	if runtime.GOOS == "linux" {
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case err := <-done:
			return err
		case <-time.After(250 * time.Millisecond):
			return nil
		}
	}
	return nil
}

var errInventoryChanged = errors.New("inventory changed since review")

func (u *termUI) repoPromptDefault() string {
	if u.lastEnteredRepo != "" {
		return u.lastEnteredRepo
	}
	return u.cwd
}

func (u *termUI) executeConfirmedSend(
	ctx context.Context,
	src *localSource,
	cfg Config,
	consent Consent,
	targets []discoveredTarget,
	helper string,
	primary discoveredTarget,
	combined, allowEmpty, hasReviewedDigest bool,
	reviewedDigest [32]byte,
	stagedBytes []byte,
) error {
	sp, err := openSpool(cfg.Spool)
	if err != nil {
		return err
	}
	st, err := sp.state()
	if err != nil {
		sp.close()
		return err
	}
	if st.Source != "" && st.Source != cfg.Source {
		sp.close()
		return errOther
	}
	liveStack := combinedTargetsLiveKind(targets)
	sendStack := liveStack
	if sendStack == "" && !combined && primary.Stack == "host" {
		sendStack = "host"
	}
	d := newDisplay(u.out, u.deco, u.utf, u.width)
	o := options{
		config:        src.cfgPath,
		stack:         sendStack,
		allowEmpty:    allowEmpty,
		interactive:   true,
		refreshedLive: liveStack != "",
	}
	// If an earlier run is still pending in the spool, drain it first
	// BEFORE publishing combined stagedBytes or recording new target metadata.
	// Only after the newly confirmed inventory itself is accepted do we persist
	// LastTargets/lastSent and report completion.
	if st.Pending != nil {
		if drainErr := sendRun(ctx, d, o, sp, st, cfg, Rules{}); drainErr != nil {
			sp.close()
			return drainErr
		}
		st, err = sp.state()
		if err != nil {
			sp.close()
			return err
		}
	}
	if combined {
		if !hasReviewedDigest || len(stagedBytes) == 0 || sha256.Sum256(stagedBytes) != reviewedDigest {
			sp.close()
			fmt.Fprintf(u.out, "\n  %s Inventory changed on disk since review — review the updated contents before sending.\n", u.paint(colAmber, "!"))
			return errInventoryChanged
		}
		// Publish the reviewed combined inventory (and any
		// go-binary -> inventory.json source config transition) only under the
		// exclusive source spool lock.
		dstInput := cfg.Input
		migratingGoBin := cfg.Format == "go-binary" && liveStack == ""
		if migratingGoBin && src.folder != "" {
			dstInput = filepath.Join(src.folder, "inventory.json")
		}
		if src.folder != "" && !pathWithinDir(dstInput, src.folder) {
			sp.close()
			return errors.New("collect: combined scan refuses to overwrite an input path outside the source folder; nothing sent")
		}
		if werr := writeAtomic(dstInput, stagedBytes); werr != nil {
			sp.close()
			return werr
		}
		if migratingGoBin {
			baseRaw, rerr := os.ReadFile(src.cfgPath)
			if rerr != nil {
				sp.close()
				return rerr
			}
			var baseCfg Config
			if jerr := strictJSON(baseRaw, &baseCfg); jerr != nil {
				sp.close()
				return jerr
			}
			baseCfg.Format = ""
			baseCfg.Input = "inventory.json"
			b, _ := json.MarshalIndent(baseCfg, "", "  ")
			if werr := writeAtomic(src.cfgPath, append(b, '\n')); werr != nil {
				sp.close()
				return werr
			}
			cfg.Format = ""
			cfg.Input = dstInput
			src.cfg = cfg
		}
	} else if cfg.Format != "go-binary" {
		curDigest, ok := fileSHA256(cfg.Input)
		if !hasReviewedDigest || !ok || curDigest != reviewedDigest {
			sp.close()
			fmt.Fprintf(u.out, "\n  %s Inventory changed on disk since review — review the updated contents before sending.\n", u.paint(colAmber, "!"))
			return errInventoryChanged
		}
	}
	localSubs, lerr := sbomLocalSubjectsForTargetsChecked(targets)
	if lerr != nil {
		sp.close()
		return lerr
	}
	if liveStack != "" && st.LiveTargetKind != liveStack {
		st.LiveTargetKind = liveStack
		if err := sp.save(st); err != nil {
			sp.close()
			return err
		}
	}
	sendErr := sendRun(ctx, d, o, sp, st, cfg, Rules{
		Private:       cfg.Private,
		Consent:       consent,
		LocalSubjects: localSubs,
	})
	if sendErr != nil {
		sp.close()
		return sendErr
	}
	if u.afterConfirmedSendBeforeMeta != nil {
		u.afterConfirmedSendBeforeMeta()
	}
	// Hold the exclusive source spool lock through target metadata
	// persistence so a concurrent scheduled --rescan cannot acquire the lock
	// between acceptance and meta.json write and re-upload the previous scope.
	merr := persistScanSourceMeta(src, primary, targets)
	sp.close()
	if merr != nil {
		fmt.Fprintf(u.out, "  %s Warning: sent inventory, but could not save rescan targets locally: %v\n", u.paint(colAmber, "!"), merr)
	}
	src.lastSent = time.Now()
	if combined || primary.Stack == "k8s-scope" {
		u.lastRescanCmd = formatCommandForOS(runtime.GOOS, []string{self(), "collect", "--config", src.cfgPath, "--rescan"})
	} else {
		u.lastRescanCmd = rescanCommand(helper, self(), src.cfgPath, primary.Stack, primary.Path)
	}
	return nil
}

// persistScanSourceMeta updates LastRepo/LastStack/LastTargets after a
// confirmed send while synchronizing WindowsRunner bidirectionally from disk
// (preserving both newly registered and cleared/removed runner state).
func persistScanSourceMeta(src *localSource, primary discoveredTarget, targets []discoveredTarget) error {
	src.meta.WindowsRunner = loadSourceMeta(src.folder).WindowsRunner
	src.meta.LastRepo = primary.Path
	src.meta.LastStack = primary.Stack
	var saved []savedTarget
	for _, t := range targets {
		saved = append(saved, savedTarget{Stack: t.Stack, Path: t.Path})
	}
	src.meta.LastTargets = saved
	return saveSourceMetaErr(src.folder, src.meta)
}

// pendingKeepLocalIDs returns the unique trackable pending identities in p
// so confirming "Send N public packages (keep M local)" persists KeepLocal
// consent.
func pendingKeepLocalIDs(p Projection) []string {
	seen := map[string]bool{}
	var out []string
	for _, h := range onePerIdentity(p.Pending) {
		id := h.Identity()
		if !seen[id] && validIdentity(id) {
			seen[id] = true
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// missingSameOrgPatterns returns any same-org Go patterns from p that held at
// least one dependency and are not yet present in existing private_patterns.
func missingSameOrgPatterns(existing []string, p Projection) []string {
	if len(p.SameOrgPatterns) == 0 {
		return nil
	}
	hasSameOrgHeld := false
	for _, h := range p.Pending {
		if h.Reason == reasonSameOrg {
			hasSameOrgHeld = true
			break
		}
	}
	if !hasSameOrgHeld {
		return nil
	}
	have := map[string]bool{}
	for _, pat := range existing {
		have[strings.ToLower(strings.TrimSpace(pat))] = true
	}
	var missing []string
	for _, pat := range p.SameOrgPatterns {
		if !have[strings.ToLower(strings.TrimSpace(pat))] {
			missing = append(missing, pat)
		}
	}
	return missing
}

// goPrivateEnvPatterns reads GOPRIVATE, GONOPROXY, and GONOSUMDB from the
// process environment AND (when `go` is installed) via `go env` offline
// (GOPROXY=off, GOTOOLCHAIN=local), returning deduplicated patterns.
func goPrivateEnvPatterns(ctx context.Context, dir string) []string {
	seen := map[string]bool{}
	var pats []string
	addRaw := func(raw string) {
		for _, line := range strings.Split(raw, "\n") {
			for _, tok := range strings.Split(line, ",") {
				tok = strings.TrimSpace(tok)
				if tok == "" || !ValidPattern(tok) {
					continue
				}
				k := strings.ToLower(tok)
				if !seen[k] {
					seen[k] = true
					pats = append(pats, tok)
				}
			}
		}
	}
	for _, k := range []string{"GOPRIVATE", "GONOPROXY", "GONOSUMDB"} {
		addRaw(os.Getenv(k))
	}
	if _, err := exec.LookPath("go"); err == nil {
		cmd := exec.CommandContext(ctx, "go", "env", "GOPRIVATE", "GONOPROXY", "GONOSUMDB")
		if dir != "" {
			cmd.Dir = dir
		}
		cmd.Env = append(os.Environ(), "GOPROXY=off", "GOSUMDB=off", "GOTOOLCHAIN=local", "GOFLAGS=")
		if out, err := cmd.Output(); err == nil {
			addRaw(string(out))
		}
	}
	sort.Strings(pats)
	return pats
}

// appendPrivatePatternsToSourceConfig atomically merges new patterns into the
// "private_patterns" array of source.json (mode 0600).
func appendPrivatePatternsToSourceConfig(cfgPath string, add []string) error {
	if len(add) == 0 {
		return nil
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return err
	}
	have := map[string]bool{}
	var merged []string
	if cur, ok := doc["private_patterns"].([]any); ok {
		for _, v := range cur {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				s = strings.TrimSpace(s)
				have[strings.ToLower(s)] = true
				merged = append(merged, s)
			}
		}
	}
	changed := false
	for _, p := range add {
		p = strings.TrimSpace(p)
		if p == "" || !ValidPattern(p) || have[strings.ToLower(p)] {
			continue
		}
		have[strings.ToLower(p)] = true
		merged = append(merged, p)
		changed = true
	}
	if !changed {
		return nil
	}
	doc["private_patterns"] = merged
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(cfgPath, append(b, '\n'))
}

// syncGoPrivatePatternsInteractive prompts inline to add missing GOPRIVATE /
// GONOPROXY / GONOSUMDB patterns to source.json before running the helper,
// eliminating manual JSON editing.
func (u *termUI) syncGoPrivatePatternsInteractive(ctx context.Context, src *localSource, targets []discoveredTarget) error {
	var goDir string
	for _, t := range targets {
		if t.Stack == "go-modules" {
			goDir = t.Path
			break
		}
		if t.Stack == "go-binary" {
			goDir = filepath.Dir(t.Path)
			break
		}
	}
	if goDir == "" {
		return nil
	}
	envPats := goPrivateEnvPatterns(ctx, goDir)
	if len(envPats) == 0 {
		return nil
	}
	have := map[string]bool{}
	for _, p := range src.cfg.Private {
		have[strings.ToLower(strings.TrimSpace(p))] = true
	}
	var missing []string
	for _, p := range envPats {
		if !have[strings.ToLower(p)] {
			missing = append(missing, p)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	joined := strings.Join(missing, ", ")
	choice, err := u.chooseMenu(
		"Keep GOPRIVATE modules local?",
		"Go marks "+joined+" as private. Save to source.json private_patterns so they never leave this machine.",
		[]menuItem{
			{id: "save", label: "Keep them local and save to source.json", hint: "recommended · adds " + joined},
			{id: "cancel", label: "Cancel scan (send nothing)", hint: ""},
		},
	)
	if err != nil {
		return err
	}
	if choice != "save" {
		return errCancelScan
	}
	if err := appendPrivatePatternsToSourceConfig(src.cfgPath, missing); err != nil {
		return err
	}
	if reloaded, err := loadConfig(src.cfgPath); err == nil {
		src.cfg = reloaded
	}
	fmt.Fprintf(u.out, "  %s Saved private_patterns (%s) to source.json.\n", u.paint(colGreen, u.markOK()), joined)
	return nil
}

// previewLocalScanFlow implements "Scan first. Then sign in.":
// scans a local repository into a temporary throwaway directory, shows the
// exact review summary and outgoing JSON payload with zero network calls, and
// returns true if the user wants to connect on patkp.com afterwards.
func (u *termUI) previewLocalScanFlow(ctx context.Context) (bool, error) {
	var targetDir string
	for {
		p, ok, perr := u.promptPathLine("Repository directory to preview", u.repoPromptDefault())
		if errors.Is(perr, io.EOF) {
			return false, nil
		}
		if perr != nil || !ok {
			return false, perr
		}
		cand := expandTilde(p)
		if info, serr := os.Stat(cand); serr != nil || !info.IsDir() {
			fmt.Fprintf(u.out, "\n  %s Not a folder: %s\n", u.paint(colAmber, "!"), tilde(cand))
			continue
		}
		targetDir = cand
		break
	}
	disc := discoverManifests(targetDir)
	if len(disc.Scannable) == 0 {
		fmt.Fprintf(u.out, "\n  %s No auto-scannable lockfile found in %s.\n", u.paint(colAmber, "!"), tilde(disc.Root))
		for _, h := range disc.Other {
			rel := h.Manifest
			if h.RelDir != "" && h.RelDir != "." {
				rel = h.RelDir + "/" + h.Manifest
			}
			fmt.Fprintf(u.out, "    · %s — %s\n", rel, h.Note)
		}
		return false, nil
	}
	if targetDir != "" {
		u.lastEnteredRepo = targetDir
	}
	// Preview all selected manifests (not just picked[0]) so local
	// preview matches what connecting and sending will actually transmit.
	targets := []discoveredTarget{disc.Scannable[0]}
	if len(disc.Scannable) > 1 {
		picked, pok, serr := u.selectTargets("Select manifest to preview locally", tilde(disc.Root), disc.Scannable)
		if serr != nil || !pok || len(picked) == 0 {
			return false, serr
		}
		targets = picked
	}
	tmpDir, err := os.MkdirTemp("", "patkp-preview-*")
	if err != nil {
		return false, err
	}
	defer os.RemoveAll(tmpDir)
	_ = os.Chmod(tmpDir, 0o700)

	tokFile := filepath.Join(tmpDir, "token")
	_ = os.WriteFile(tokFile, []byte("preview-only-token\n"), 0o600)
	// loadConfig requires a non-empty ca_file path; write an offline
	// placeholder inside tmpDir (preview never opens any network connection).
	caFile := filepath.Join(tmpDir, "preview-ca.pem")
	_ = os.WriteFile(caFile, []byte(""), 0o600)
	invFile := filepath.Join(tmpDir, "inventory.json")
	cfgPath := filepath.Join(tmpDir, "source.json")
	privPats := []string{}
	seenPriv := map[string]bool{}
	for _, t := range targets {
		if t.Stack == "go-modules" {
			for _, pat := range goPrivateEnvPatterns(ctx, t.Path) {
				if !seenPriv[pat] {
					seenPriv[pat] = true
					privPats = append(privPats, pat)
				}
			}
		}
	}
	previewCfg := map[string]any{
		"source":           "00000000-0000-0000-0000-000000000000",
		"url":              "https://inbound.patkp.com",
		"ca_file":          caFile,
		"token_file":       tokFile,
		"input":            invFile,
		"consent_file":     filepath.Join(tmpDir, "consent.json"),
		"spool_dir":        filepath.Join(tmpDir, "spool"),
		"private_patterns": privPats,
	}
	cb, _ := json.MarshalIndent(previewCfg, "", "  ")
	if err := os.WriteFile(cfgPath, append(cb, '\n'), 0o600); err != nil {
		return false, err
	}
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return false, err
	}
	helper := materializeEmbeddedHelper(u.patchkeepDir)
	if helper == "" && targetsNeedShellHelper(targets) {
		return false, errors.New(u.missingHelperError())
	}
	var previewConsent Consent
	var proj Projection
	if len(targets) == 1 {
		if err := u.scanOneTarget(ctx, helper, cfgPath, tmpDir, cfg, targets[0]); err != nil {
			if errors.Is(err, errCancelScan) {
				return false, nil
			}
			return false, err
		}
		raw, err := os.ReadFile(invFile)
		if err != nil {
			return false, err
		}
		// Reload consent after scanOneTarget so scan-time Keep local/Track
		// choices are honored in the preview projection and exact-payload view.
		previewConsent, _ = readConsent(cfg.Consent)
		localSubs, lerr := sbomLocalSubjectsForTargetsChecked(targets)
		if lerr != nil {
			return false, lerr
		}
		proj, err = Project(raw, "", Rules{
			Private:       cfg.Private,
			Consent:       previewConsent,
			LocalSubjects: localSubs,
		})
		if err != nil {
			return false, err
		}
	} else {
		subDir := filepath.Join(tmpDir, "sub")
		if err := os.MkdirAll(subDir, 0o700); err != nil {
			return false, err
		}
		subInvs := make([]string, 0, len(targets))
		for i, t := range targets {
			subInv := filepath.Join(subDir, fmt.Sprintf("sub-%d.json", i))
			subCfgPath := filepath.Join(subDir, fmt.Sprintf("sub-%d.config.json", i))
			subCfg := cfg
			subCfg.Input = subInv
			subCfg.Format = ""
			sb, _ := json.MarshalIndent(subCfg, "", "  ")
			if err := os.WriteFile(subCfgPath, append(sb, '\n'), 0o600); err != nil {
				return false, err
			}
			loadedSub, err := loadConfig(subCfgPath)
			if err != nil {
				return false, err
			}
			if err := u.scanOneTarget(ctx, helper, subCfgPath, subDir, loadedSub, t); err != nil {
				if errors.Is(err, errCancelScan) {
					return false, nil
				}
				return false, err
			}
			subInvs = append(subInvs, subInv)
		}
		// Reload final consent once after all scanOneTarget calls finish so
		// scan-time Keep local/Track choices apply consistently across targets.
		previewConsent, _ = readConsent(cfg.Consent)
		localSubs, lerr := sbomLocalSubjectsForTargetsChecked(targets)
		if lerr != nil {
			return false, lerr
		}
		rules := Rules{
			Private:       cfg.Private,
			Consent:       previewConsent,
			LocalSubjects: localSubs,
		}
		var parts []Projection
		var allMods []GoMod
		for idx, subInv := range subInvs {
			data, err := os.ReadFile(subInv)
			if err != nil {
				return false, err
			}
			part, err := Project(data, "", rules)
			if err != nil {
				return false, err
			}
			parts = append(parts, part)
			scope := fmt.Sprintf("target-%d", idx)
			if idx < len(targets) {
				scope = targetGoModScope(targets[idx].RelDir, targets[idx].Path, idx)
			}
			allMods = append(allMods, qualifyGoMods(scope, extractGoMods(data))...)
		}
		merged, mergedJSON, merr := mergeProjections(parts, allMods)
		if merr != nil {
			return false, merr
		}
		if werr := writeAtomic(invFile, mergedJSON); werr != nil {
			return false, werr
		}
		proj = merged
	}
	reviewable := reviewableHeld(proj)
	attachHeldLocations(targets, reviewable)
	for {
		u.renderPreviewSummary(proj, reviewable)

		act, aerr := u.chooseMenu("Local preview complete", "Nothing has left this machine.", []menuItem{
			{id: "payload", label: "Inspect exact outgoing JSON payload", hint: "see exact bytes that would be sent"},
			{id: "connect", label: "Connect on patkp.com to send this scan", hint: "opens browser pairing"},
			{id: "done", label: "Done (send nothing)", hint: ""},
		})
		if aerr != nil || act == "" || act == "done" {
			fmt.Fprintln(u.out, "  Nothing was sent.")
			return false, aerr
		}
		if act == "payload" {
			localSubs, lerr := sbomLocalSubjectsForTargetsChecked(targets)
			if lerr != nil {
				return false, lerr
			}
			sp, serr := openSpool(cfg.Spool)
			if serr == nil {
				if st, stErr := sp.state(); stErr == nil {
					vTitle, vSub, vLines, verr := buildInspectPayloadLines(sp, st, cfg, Rules{
						Private:       cfg.Private,
						Consent:       previewConsent,
						LocalSubjects: localSubs,
					})
					sp.close()
					if verr == nil {
						_ = u.viewScrollable(vTitle, vSub, vLines)
					}
				} else {
					sp.close()
				}
			}
			continue
		}
		if act == "connect" {
			return true, nil
		}
	}
}
