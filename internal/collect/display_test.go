package collect

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func envOf(terminal bool, vars map[string]string) Env {
	return Env{Terminal: terminal, Lookup: func(k string) (string, bool) { v, ok := vars[k]; return v, ok }}
}

// colour and animation only on a terminal, with NO_COLOR unset,
// TERM set and not dumb, and neither --plain nor --scheduled.
func TestDecorateRule(t *testing.T) {
	for _, tc := range []struct {
		name     string
		terminal bool
		vars     map[string]string
		plain    bool
		want     bool
	}{
		{"terminal", true, map[string]string{"TERM": "xterm-256color"}, false, true},
		{"piped", false, map[string]string{"TERM": "xterm-256color"}, false, false},
		{"NO_COLOR", true, map[string]string{"TERM": "xterm", "NO_COLOR": "1"}, false, false},
		{"NO_COLOR empty is still set", true, map[string]string{"TERM": "xterm", "NO_COLOR": ""}, false, false},
		{"TERM=dumb", true, map[string]string{"TERM": "dumb"}, false, false},
		{"TERM unset", true, map[string]string{}, false, false},
		{"--plain or --scheduled", true, map[string]string{"TERM": "xterm"}, true, false},
	} {
		if got := Decorate(envOf(tc.terminal, tc.vars), tc.plain); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}

// A file, a pipe and /dev/null (a character device, not a terminal) are
// never terminals.
func TestIsTerminal(t *testing.T) {
	f, _ := os.Create(filepath.Join(t.TempDir(), "log"))
	defer f.Close()
	r, w, _ := os.Pipe()
	defer r.Close()
	defer w.Close()
	null, _ := os.Open(os.DevNull)
	defer null.Close()
	for name, x := range map[string]*os.File{"file": f, "pipe": w, "/dev/null": null, "nil": nil} {
		if IsTerminal(x) {
			t.Errorf("%s reported as a terminal", name)
		}
	}
}

func TestWidth(t *testing.T) {
	if w := Width(envOf(false, map[string]string{"COLUMNS": "60"}), nil); w != 60 {
		t.Fatal(w)
	}
	if w := Width(envOf(false, map[string]string{"COLUMNS": "12"}), nil); w != 40 {
		t.Fatal("narrowest", w)
	}
	if w := Width(envOf(false, nil), nil); w != 80 {
		t.Fatal("default", w)
	}
}

var controls = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)

// normalize is what a terminal shows: each line's text after its last
// carriage return, control sequences dropped, marks as their plain words.
func normalize(s string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if i := strings.LastIndex(l, "\r"); i >= 0 {
			l = l[i+1:]
		}
		l = controls.ReplaceAllString(l, "")
		l = strings.NewReplacer("✓", "ok", "✗", "x").Replace(l)
		out = append(out, strings.Join(strings.Fields(l), " "))
	}
	return strings.Join(out, "\n")
}

// The decorated story has the same words as the plain one, and the plain
// one has no control code at all.
func TestDecoratedWordsEqualPlain(t *testing.T) {
	sbom := `{"bomFormat":"CycloneDX","components":[{"purl":"pkg:npm/%40corp/x@1.0.0"},{"purl":"pkg:npm/lodash@4.17.21"},{"purl":"pkg:npm/ms@2.1.3"}]}`
	f := newInbound(t, tokenA)
	e := newEnv(t, f, []byte(sbom), "cyclonedx", "@corp/*")
	defer func() { now = time.Now }()
	for _, args := range [][]string{{"--review"}, {"--track", "npm/@corp/x"}, {"--review"}, {"presend"}, {}, {"--explain"}} {
		if len(args) == 1 && args[0] == "presend" {
			// One send first, so the send below is an unchanged rerun in
			// both modes.
			if _, err := e.run(); err != nil {
				t.Fatal(err)
			}
			continue
		}
		var plain, deco bytes.Buffer
		frozen := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
		now = func() time.Time { return frozen }
		pd := newDisplay(&plain, false, false, 80)
		if err := run(context.Background(), append([]string{"--config", e.config}, args...), pd); err != nil {
			t.Fatal(args, err)
		}
		if strings.ContainsAny(plain.String(), "\x1b\r") {
			t.Fatalf("%v: plain output has a control code:\n%q", args, plain.String())
		}
		dd := newDisplay(&deco, true, true, 80)
		dd.ticker = time.Millisecond
		if err := run(context.Background(), append([]string{"--config", e.config}, args...), dd); err != nil {
			t.Fatal(args, err)
		}
		dd.Restore()
		if !strings.Contains(deco.String(), "\x1b[") {
			t.Fatalf("%v: decorated output has no colour at all", args)
		}
		// Run IDs differ between the two sends; mask them.
		mask := regexp.MustCompile(`run [0-9a-f]{8}`)
		p, d := mask.ReplaceAllString(normalize(plain.String()), "run X"), mask.ReplaceAllString(normalize(deco.String()), "run X")
		if p != d {
			t.Fatalf("%v: words differ\nplain:\n%s\ndecorated:\n%s", args, p, d)
		}
	}
}

// The spinner hides the cursor while it turns and always shows it again.
func TestSpinnerRestoresCursor(t *testing.T) {
	var b bytes.Buffer
	d := newDisplay(&b, true, true, 80)
	d.ticker = time.Millisecond
	stop := d.Spin("reading the lockfile")
	time.Sleep(20 * time.Millisecond)
	d.Restore() // as a signal path would
	stop()      // and a second stop is harmless
	out := b.String()
	if strings.Count(out, hideCur) != 1 || strings.Count(out, showCur) < 1 || !strings.HasSuffix(out, showCur) {
		t.Fatalf("%q", out)
	}
	if !strings.Contains(out, "reading the lockfile … 0s") {
		t.Fatalf("no elapsed time: %q", out)
	}
	var p bytes.Buffer
	newDisplay(&p, false, false, 80).Spin("x")()
	if p.Len() != 0 {
		t.Fatal("plain spinner drew", p.String())
	}
}

// A Next command is never cut: broken before options with " \" when it is
// wider than the screen, and quoted so it pastes as the same words.
func TestNextCommandPastes(t *testing.T) {
	words := []string{"/Users/o w/.patchkeep/bin/patchkeep", "collect", "--config", "/Users/o w/.patchkeep/web-0f6c1a2e/source.json", "--track", "npm/it's"}
	for _, width := range []int{60, 80, 120} {
		var b bytes.Buffer
		newDisplay(&b, false, false, width).Next(nextStep{say: "Send it:", cmds: [][]string{words}})
		var cmd []string
		for _, l := range strings.Split(b.String(), "\n") {
			if strings.HasPrefix(l, "          ") {
				cmd = append(cmd, strings.TrimSuffix(strings.TrimSpace(l), " \\"))
			}
		}
		joined := strings.Join(cmd, " ")
		for _, w := range words {
			if !strings.Contains(joined, shellQuote(w)) {
				t.Fatalf("width %d: %q lacks %q", width, joined, shellQuote(w))
			}
		}
		if width == 60 && len(cmd) < 2 {
			t.Fatalf("width 60: not broken: %q", b.String())
		}
	}
	if shellQuote("/a b/it's") != `'/a b/it'\''s'` || shellQuote("/plain/path") != "/plain/path" {
		t.Fatal(shellQuote("/a b/it's"))
	}
}

func TestDisplayHelpers(t *testing.T) {
	if thousands(1284) != "1,284" || thousands(46261) != "46,261" || thousands(7) != "7" || thousands(1234567) != "1,234,567" {
		t.Fatal(thousands(1284), thousands(1234567))
	}
	if s := sample([]string{"a", "b", "c", "d"}, 2); s != "a, b, +2 more" {
		t.Fatal(s)
	}
	if s := fitMiddle("/Users/owner/.patchkeep/web-0f6c1a2e/inventory.json", 30); len([]rune(s)) != 30 || !strings.HasPrefix(s, "/Users") || !strings.HasSuffix(s, "inventory.json") {
		t.Fatal(s)
	}
	for _, l := range wrap(strings.Repeat("word ", 40), 60) {
		if len(l) > 60 {
			t.Fatal(l)
		}
	}
}

// A rerun with nothing changed still
// sends (the source's last-seen time depends on it) and says it is
// unchanged; --scheduled prints one dated line with counts and no name.
func TestUnchangedRerunAndScheduledLine(t *testing.T) {
	sbom := `{"bomFormat":"CycloneDX","components":[{"purl":"pkg:npm/%40corp/x@1.0.0"},{"purl":"pkg:npm/lodash@4.17.21"}]}`
	f := newInbound(t, tokenA)
	e := newEnv(t, f, []byte(sbom), "cyclonedx", "@corp/*")
	first, err := e.run()
	if err != nil || strings.Contains(first, "Unchanged since") {
		t.Fatal(first, err)
	}
	second, err := e.run()
	if err != nil || !strings.Contains(second, "Unchanged since the inventory accepted at") || !strings.Contains(second, "Freshness updated") || strings.Contains(second, "PatchKeep matches it now") || len(f.requests()) != 2 {
		t.Fatal(second, err)
	}
	line, err := e.run("--scheduled")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d [+-]\d{4} patkp collect: accepted: 1 rows sent, 1 omitted, 1 awaiting a choice \(kept local\); unchanged since the last accepted run\n$`).MatchString(line) {
		t.Fatalf("%q", line)
	}
	absent(t, "scheduled line", line, append(never, "lodash", "@corp"))
	os.WriteFile(filepath.Join(e.dir, "inventory.json"), []byte(`{"bomFormat":"CycloneDX","components":[{"purl":"pkg:npm/lodash@4.17.22"}]}`), 0o600)
	if third, _ := e.run(); strings.Contains(third, "Unchanged since") {
		t.Fatal("a changed inventory read as unchanged", third)
	}
}

// --keep-local-held keeps every name awaiting a choice local, the subject
// left out, and lists them first.
func TestKeepLocalHeld(t *testing.T) {
	sbom := `{"bomFormat":"CycloneDX","metadata":{"component":{"purl":"pkg:npm/acme-portal@1.0.0"}},"components":[{"purl":"pkg:npm/%40corp/x@1.0.0"},{"purl":"pkg:npm/%40corp/y@1.0.0"},{"purl":"pkg:npm/lodash@4.17.21"}]}`
	f := newInbound(t, tokenA)
	e := newEnv(t, f, []byte(sbom), "cyclonedx", "@corp/*")
	out, err := e.run("--keep-local-held")
	if err != nil || !strings.Contains(out, "Keep local npm/@corp/x, npm/@corp/y: never sent") || !strings.Contains(out, "0 tracked, 2 kept local") {
		t.Fatal(out, err)
	}
	review, _ := e.run("--review")
	if strings.Contains(review, "held on this machine until you choose") {
		t.Fatal(review)
	}
}

// --explain runs nothing: no config is needed and nothing is written.
func TestExplain(t *testing.T) {
	var b bytes.Buffer
	if err := Run(context.Background(), []string{"--explain"}, &b); err != nil || !strings.Contains(b.String(), "Never: send, spool or write a file") {
		t.Fatal(b.String(), err)
	}
}

// Main prints a refusal with what to do next, and never a control code
// when standard error is not a terminal.
func TestMainRefusalHasNext(t *testing.T) {
	var out, errb bytes.Buffer
	code := Main(context.Background(), []string{"--config", filepath.Join(t.TempDir(), "absent.json")}, &out, &errb, envOf(true, map[string]string{"TERM": "xterm"}), false)
	if code != 1 || !strings.Contains(errb.String(), "x  config file unreadable or malformed") || !strings.Contains(errb.String(), "Next") || strings.Contains(errb.String(), "\x1b") {
		t.Fatalf("%d %q", code, errb.String())
	}
	errb.Reset()
	if code := Main(context.Background(), []string{"--bogus"}, &out, &errb, envOf(false, nil), false); code != 2 {
		t.Fatal(code)
	}
	errb.Reset()
	Main(context.Background(), []string{"--config", "absent.json", "--scheduled"}, &out, &errb, envOf(false, nil), false)
	if !regexp.MustCompile(`^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d [+-]\d{4} patkp collect: config file unreadable or malformed\n$`).MatchString(errb.String()) {
		t.Fatalf("%q", errb.String())
	}
}
