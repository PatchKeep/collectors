package collect

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestPluralWordAndReadyActions(t *testing.T) {
	if got := pluralWord(0, "package", "packages"); got != "packages" {
		t.Fatalf("pluralWord(0) = %q, want packages", got)
	}
	if got := pluralWord(1, "package", "packages"); got != "package" {
		t.Fatalf("pluralWord(1) = %q, want package", got)
	}
	if got := pluralWord(2, "package", "packages"); got != "packages" {
		t.Fatalf("pluralWord(2) = %q, want packages", got)
	}
	if got := plural(1, "package", "packages"); got != "1 package" {
		t.Fatalf("plural(1) = %q, want '1 package'", got)
	}
	if got := plural(1284, "package", "packages"); got != "1,284 packages" {
		t.Fatalf("plural(1284) = %q, want '1,284 packages'", got)
	}

	oneRow := Projection{Rows: []Row{{Ecosystem: "npm", Name: "lodash", Version: "4.17.20"}}}
	noHeld := readyToSendActions(oneRow, nil, false, "https://inbound.patkp.com")
	if len(noHeld) == 0 || noHeld[0].label != "Send 1 package to PatchKeep now" {
		t.Fatalf("unexpected 1-row send label: %+v", noHeld)
	}
	oneHeld := readyToSendActions(oneRow, []heldChoice{{identity: "npm/root"}}, false, "https://inbound.patkp.com")
	if len(oneHeld) == 0 || oneHeld[0].label != "Send 1 public package (keep 1 local)" {
		t.Fatalf("unexpected 1-row 1-held send label: %+v", oneHeld)
	}
	twoHeld := readyToSendActions(oneRow, []heldChoice{{identity: "npm/a"}, {identity: "npm/b"}}, false, "https://inbound.patkp.com")
	if len(twoHeld) == 0 || twoHeld[0].label != "Send 1 public package (keep 2 local)" {
		t.Fatalf("unexpected 1-row 2-held send label: %+v", twoHeld)
	}

	twoRows := Projection{Rows: []Row{
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.20"},
		{Ecosystem: "npm", Name: "ms", Version: "2.1.3"},
	}}
	twoNoHeld := readyToSendActions(twoRows, nil, false, "https://inbound.patkp.com")
	if len(twoNoHeld) == 0 || twoNoHeld[0].label != "Send 2 packages to PatchKeep now" {
		t.Fatalf("unexpected 2-row send label: %+v", twoNoHeld)
	}
}

func TestPreviewSingularAndPluralOutput(t *testing.T) {
	for _, tc := range []struct {
		name      string
		rows      []Row
		wantSub   string
		forbidSub string
	}{
		{
			name:      "zero packages",
			rows:      nil,
			wantSub:   "0 packages would be sent\n",
			forbidSub: "()",
		},
		{
			name:      "singular one package",
			rows:      []Row{{Ecosystem: "npm", Name: "lodash", Version: "4.17.20"}},
			wantSub:   "1 package would be sent (npm/lodash 4.17.20)",
			forbidSub: "1 packages",
		},
		{
			name: "plural two packages",
			rows: []Row{
				{Ecosystem: "npm", Name: "lodash", Version: "4.17.20"},
				{Ecosystem: "npm", Name: "ms", Version: "2.1.3"},
			},
			wantSub:   "2 packages would be sent (",
			forbidSub: "2 package would",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			ui := &termUI{out: &out}
			ui.renderPreviewSummary(Projection{Rows: tc.rows}, nil)
			got := out.String()
			if !strings.Contains(got, tc.wantSub) {
				t.Fatalf("expected %q in preview output, got:\n%s", tc.wantSub, got)
			}
			if strings.Contains(got, tc.forbidSub) {
				t.Fatalf("unexpected %q in preview output, got:\n%s", tc.forbidSub, got)
			}
		})
	}
}

func TestPreviewRepromptsAfterInvalidFolder(t *testing.T) {
	// Typing an invalid folder ("dir") must stay in the preview prompt and
	// accept Enter on the next line (using the preserved default folder) rather
	// than kicking the user back to the top-level menu.
	emptyDir := t.TempDir()
	var out bytes.Buffer
	ui := &termUI{
		in:           strings.NewReader("dir\n\n"),
		out:          &out,
		cwd:          emptyDir,
		patchkeepDir: t.TempDir(),
	}
	connect, err := ui.previewLocalScanFlow(context.Background())
	if err != nil {
		t.Fatalf("previewLocalScanFlow error: %v", err)
	}
	if connect {
		t.Fatalf("expected connect=false")
	}
	got := out.String()
	if !strings.Contains(got, "Not a folder: dir") {
		t.Fatalf("expected 'Not a folder: dir' message, got:\n%s", got)
	}
	if strings.Count(got, "Repository directory to preview") != 2 {
		t.Fatalf("expected prompt to repeat once after invalid folder, got:\n%s", got)
	}
	if !strings.Contains(got, "No auto-scannable lockfile found") {
		t.Fatalf("expected second Enter to accept default folder and run discovery, got:\n%s", got)
	}
}
