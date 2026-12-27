package collect

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCancelSourceRemovalKeepsConfigAndSchedule(t *testing.T) {
	root := t.TempDir()
	src := localSource{name: "example", folder: filepath.Join(root, "example")}
	if err := os.Mkdir(src.folder, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(src.folder, SetupConfig)
	if err := os.WriteFile(cfg, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	ui := termUI{
		patchkeepDir: root, in: bytes.NewBufferString("\r"), out: &out, width: 80, goos: "darwin",
		launchAgentDir: t.TempDir(),
		runLaunchctl: func(context.Context, ...string) ([]byte, error) {
			t.Fatal("cancellation attempted scheduler cleanup")
			return nil, nil
		},
	}
	plist := filepath.Join(ui.launchAgentDir, "com.patkp.refresh.example.plist")
	if err := os.WriteFile(plist, []byte("scheduled"), 0o600); err != nil {
		t.Fatal(err)
	}
	if removed, err := ui.removeLocalSourceFlow(context.Background(), src); err != nil || removed {
		t.Fatalf("default choice should cancel, removed=%v err=%v", removed, err)
	}
	for path, want := range map[string]string{cfg: "{}", plist: "scheduled"} {
		if data, err := os.ReadFile(path); err != nil || string(data) != want {
			t.Fatalf("cancellation changed %s (read error: %v)", filepath.Base(path), err)
		}
	}
}

func TestSourceRemovalCronCleanup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires a POSIX shell")
	}
	const unrelated = "# \xff\n0 * * * * other-job\n"
	const original = unrelated + "17 3 * * * refresh # patkp:example\n"
	const fakeCron = `#!/bin/sh
case "$1" in
  -l) case "$CASE" in
        absent) echo "crontab: no crontab for dev" >&2; exit 1 ;;
        denied) echo "permission denied" >&2; exit 1 ;;
        partial) /bin/cat "$TEST_CRONTAB"; echo "no crontab for dev" >&2; exit 1 ;;
        ambiguous) echo "warning: no crontab for dev" >&2; exit 1 ;;
      esac
      echo "private diagnostic" >&2
      /bin/cat "$TEST_CRONTAB" ;;
  -) [ "$CASE" != write_failed ] || exit 1
     /bin/cat > "$TEST_CRONTAB" ;;
  *) exit 1 ;;
esac
`
	for _, tc := range []string{"success", "write_failed", "denied", "partial", "ambiguous", "absent", "missing"} {
		t.Run(tc, func(t *testing.T) {
			root := t.TempDir()
			table := filepath.Join(root, "table")
			t.Setenv("PATH", root)
			t.Setenv("TEST_CRONTAB", table)
			t.Setenv("CASE", tc)
			if tc != "missing" {
				if err := os.WriteFile(filepath.Join(root, "crontab"), []byte(fakeCron), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(table, []byte(original), 0o600); err != nil {
				t.Fatal(err)
			}
			src := localSource{name: "example", folder: filepath.Join(root, "example")}
			if err := os.Mkdir(src.folder, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(src.folder, SetupConfig), []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			ui := termUI{patchkeepDir: root, goos: "darwin", launchAgentDir: t.TempDir(), width: 80, out: &out,
				in: &seqReader{chunks: [][]byte{[]byte("\x1b[B"), []byte("\r")}}}
			if removed, err := ui.removeLocalSourceFlow(context.Background(), src); err != nil || !removed {
				t.Fatalf("source removal failed, removed=%v err=%v", removed, err)
			}
			want := unrelated
			if tc != "success" {
				want = original
			}
			if got, err := os.ReadFile(table); err != nil || string(got) != want {
				t.Fatalf("unexpected cron table %q, err=%v", got, err)
			}
			readFailure := tc == "denied" || tc == "partial" || tc == "ambiguous"
			if strings.Contains(out.String(), "Could not check cron jobs") != readFailure ||
				strings.Contains(out.String(), "Could not remove cron job") != (tc == "write_failed") ||
				strings.Contains(out.String(), "private diagnostic") {
				t.Fatalf("incorrect cron cleanup status: %s", out.String())
			}
		})
	}
}
