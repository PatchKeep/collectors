package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testCargoLockA = `version = 3

[[package]]
name = "serde"
version = "1.0.210"
source = "registry+https://github.com/rust-lang/crates.io-index"
`

const testCargoLockB = `version = 3

[[package]]
name = "tokio"
version = "1.41.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
`

func writeCargoRepo(t *testing.T, dir, content string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "Cargo.lock"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func makePairedEmptySpoolSource(t *testing.T, baseDir string) *localSource {
	t.Helper()
	srcDir := filepath.Join(baseDir, "paired-src")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "token"), []byte("tok-test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "ca.pem"), []byte{}, 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(srcDir, SetupConfig)
	cfgObj := Config{
		Source:  "3a7d6612-f0db-4e1d-b019-626fc800610b",
		URL:     "https://inbound.patkp.com",
		CA:      "ca.pem",
		Token:   "token",
		Input:   "inventory.json",
		Spool:   "spool.db", // intentionally empty/absent local spool (freshly paired)
		Consent: "consent.json",
	}
	raw, err := json.MarshalIndent(cfgObj, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := writeAtomic(cfgPath, append(raw, '\n')); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	return &localSource{
		folder:  srcDir,
		name:    "paired-src",
		cfgPath: cfgPath,
		cfg:     loaded,
	}
}

type hookReader struct {
	fn   func()
	done bool
	r    *strings.Reader
}

func (h *hookReader) Read(p []byte) (int, error) {
	if !h.done {
		h.done = true
		if h.fn != nil {
			h.fn()
		}
	}
	return h.r.Read(p)
}

func TestMultiScanRecovery_NewSourceSkipFailedAndReviewBanner(t *testing.T) {
	tmp := t.TempDir()
	pkDir := filepath.Join(tmp, ".patkp")
	goodDir := filepath.Join(tmp, "repo-good")
	badDir := filepath.Join(tmp, "repo-broken-secret-path")
	writeCargoRepo(t, goodDir, testCargoLockA)
	if err := os.MkdirAll(badDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// badDir intentionally has no Cargo.lock so cargo scan fails.

	var out bytes.Buffer
	ui := &termUI{
		in:           strings.NewReader("1\n"), // 1 = Skip failed and continue with 1 scanned
		out:          &out,
		patchkeepDir: pkDir,
	}

	stageSrc, outcome, err := ui.stageLocalScan(context.Background(), []discoveredTarget{
		{Stack: "cargo", Path: goodDir},
		{Stack: "cargo", Path: badDir},
	})
	if err != nil {
		t.Fatalf("stageLocalScan unexpected err: %v\n%s", err, out.String())
	}
	defer os.RemoveAll(stageSrc.folder)

	if len(outcome.targets) != 1 || outcome.targets[0].Path != goodDir {
		t.Fatalf("expected 1 surviving target (%s), got %+v", goodDir, outcome.targets)
	}
	if len(outcome.subFiles) != 1 {
		t.Fatalf("expected 1 surviving subFile, got %d", len(outcome.subFiles))
	}
	if len(outcome.skipped) != 1 || outcome.skipped[0].target.Path != badDir {
		t.Fatalf("expected 1 skipped target (%s), got %+v", badDir, outcome.skipped)
	}

	// Proceed into Review (cancel at Ready to send?) and verify amber skipped banner
	// appears and skipped target path does NOT enter merged inventory.json.
	ui.in = strings.NewReader("q\n")
	sent, _, serr := ui.scanTargetsReviewSendStaged(context.Background(), stageSrc, outcome.targets, outcome.subFiles, outcome.skipped, func() (*localSource, error) {
		t.Fatal("provision must not be called when review is cancelled")
		return nil, io.EOF
	})
	if serr != nil {
		t.Fatalf("scanTargetsReviewSendStaged unexpected err: %v", serr)
	}
	if sent {
		t.Fatal("expected sent=false on review cancel")
	}
	gotOut := out.String()
	if !strings.Contains(gotOut, "1 of 2 targets scanned; 1 could not be scanned:") {
		t.Fatalf("missing partial-failure summary:\n%s", gotOut)
	}
	if !strings.Contains(gotOut, "1 target skipped (not included in this inventory):") {
		t.Fatalf("missing  amber skipped-target banner in Review:\n%s", gotOut)
	}
	if _, serr := os.Stat(stageSrc.cfg.Input); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("cancelled review must not write inventory.json before send confirmation, stat err=%v", serr)
	}
	subRaw, rerr := os.ReadFile(outcome.subFiles[0])
	if rerr != nil {
		t.Fatalf("expected surviving sub-inventory to exist: %v", rerr)
	}
	if strings.Contains(string(subRaw), "repo-broken-secret-path") {
		t.Fatalf("violation: skipped target path leaked into staged sub-inventory")
	}
	if !strings.Contains(string(subRaw), "serde") {
		t.Fatalf("expected surviving serde package in staged sub-inventory: %s", string(subRaw))
	}
}

func TestMultiScanRecovery_PairedSourceFailClosedEvenWithEmptyLocalSpool(t *testing.T) {
	tmp := t.TempDir()
	pkDir := filepath.Join(tmp, ".patkp")
	goodDir := filepath.Join(tmp, "repo-good")
	badDir := filepath.Join(tmp, "repo-bad")
	writeCargoRepo(t, goodDir, testCargoLockA)
	if err := os.MkdirAll(badDir, 0o755); err != nil {
		t.Fatal(err)
	}

	src := makePairedEmptySpoolSource(t, pkDir)
	var out bytes.Buffer
	// Menu has only Retry and Cancel (NO Skip failed); press 'q' to cancel.
	ui := &termUI{
		in:           strings.NewReader("q\n"),
		out:          &out,
		patchkeepDir: pkDir,
	}

	sent, err := ui.scanTargetsReviewSend(context.Background(), src, []discoveredTarget{
		{Stack: "cargo", Path: goodDir},
		{Stack: "cargo", Path: badDir},
	})
	if err != nil {
		t.Fatalf("scanTargetsReviewSend unexpected err on cancel: %v", err)
	}
	if sent {
		t.Fatal("expected sent=false on fail-closed cancel")
	}
	gotOut := out.String()
	if strings.Contains(gotOut, "Skip failed") {
		t.Fatalf("R1b violation: Skip failed must NOT be offered on already-paired source even with empty local spool:\n%s", gotOut)
	}
	if !strings.Contains(gotOut, "Skipping failed targets is unavailable on an existing source") {
		t.Fatalf("expected fail-closed explanation on paired source:\n%s", gotOut)
	}
}

func TestMultiScanRecovery_CopyStagedArtifactsSingleAndMultiSurvivor(t *testing.T) {
	for _, tc := range []struct {
		name      string
		survivors int
	}{
		{"two-of-three-survive", 2},
		{"one-of-three-survives", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			pkDir := filepath.Join(tmp, ".patkp")
			d1 := filepath.Join(tmp, "r1")
			d2 := filepath.Join(tmp, "r2")
			d3 := filepath.Join(tmp, "r3")
			writeCargoRepo(t, d1, testCargoLockA)
			if tc.survivors == 2 {
				writeCargoRepo(t, d2, testCargoLockB)
			} else {
				_ = os.MkdirAll(d2, 0o755)
			}
			_ = os.MkdirAll(d3, 0o755)

			var out bytes.Buffer
			ui := &termUI{
				in:           strings.NewReader("1\n"), // 1 = Skip failed
				out:          &out,
				patchkeepDir: pkDir,
			}
			stageSrc, outcome, err := ui.stageLocalScan(context.Background(), []discoveredTarget{
				{Stack: "cargo", Path: d1},
				{Stack: "cargo", Path: d2},
				{Stack: "cargo", Path: d3},
			})
			if err != nil {
				t.Fatalf("stageLocalScan err: %v\n%s", err, out.String())
			}
			defer os.RemoveAll(stageSrc.folder)

			if len(outcome.targets) != tc.survivors || len(outcome.subFiles) != tc.survivors {
				t.Fatalf("expected %d survivors, got targets=%d subFiles=%d", tc.survivors, len(outcome.targets), len(outcome.subFiles))
			}

			dstSrc := makePairedEmptySpoolSource(t, pkDir)
			copied, cerr := copyStagedArtifacts(stageSrc.folder, dstSrc, outcome.targets, outcome.subFiles, nil)
			if cerr != nil {
				t.Fatalf("copyStagedArtifacts failed for %d survivor(s): %v", tc.survivors, cerr)
			}
			if len(copied) != tc.survivors {
				t.Fatalf("expected %d copied subFiles, got %d", tc.survivors, len(copied))
			}
			for _, sf := range copied {
				if !exists(sf) {
					t.Fatalf("copied subFile missing: %s", sf)
				}
			}
		})
	}
}

func TestMultiScanRecovery_RetryOnlyFailedTargetSucceeds(t *testing.T) {
	tmp := t.TempDir()
	pkDir := filepath.Join(tmp, ".patkp")
	goodDir := filepath.Join(tmp, "repo-good")
	fixableDir := filepath.Join(tmp, "repo-fixable")
	writeCargoRepo(t, goodDir, testCargoLockA)
	if err := os.MkdirAll(fixableDir, 0o755); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	// When the recovery menu reads input, write Cargo.lock into fixableDir and move down ('j') + Enter to select Retry.
	ui := &termUI{
		in: &hookReader{
			fn: func() {
				writeCargoRepo(t, fixableDir, testCargoLockB)
			},
			r: strings.NewReader("j\n"), // 0=Skip, 1=Retry, 2=Cancel
		},
		out:          &out,
		patchkeepDir: pkDir,
	}

	stageSrc, outcome, err := ui.stageLocalScan(context.Background(), []discoveredTarget{
		{Stack: "cargo", Path: goodDir},
		{Stack: "cargo", Path: fixableDir},
	})
	if err != nil {
		t.Fatalf("stageLocalScan retry err: %v\n%s", err, out.String())
	}
	defer os.RemoveAll(stageSrc.folder)

	if len(outcome.targets) != 2 || len(outcome.subFiles) != 2 || len(outcome.skipped) != 0 {
		t.Fatalf("expected 2 targets, 2 subFiles, 0 skipped after retry; got targets=%d subFiles=%d skipped=%d",
			len(outcome.targets), len(outcome.subFiles), len(outcome.skipped))
	}
	// Verify repo-good was scanned once (not re-scanned on retry) and repo-fixable succeeded on retry.
	gotOut := out.String()
	if strings.Count(gotOut, "Scanned "+tilde(goodDir)) != 1 {
		t.Fatalf("expected repo-good to be scanned exactly once, got output:\n%s", gotOut)
	}
	if strings.Count(gotOut, "Scanned "+tilde(fixableDir)) != 1 {
		t.Fatalf("expected repo-fixable to succeed on retry, got output:\n%s", gotOut)
	}
}

func TestMultiScanRecovery_AllTargetsFailCancelCleansStaging(t *testing.T) {
	tmp := t.TempDir()
	pkDir := filepath.Join(tmp, ".patkp")
	bad1 := filepath.Join(tmp, "bad-1")
	bad2 := filepath.Join(tmp, "bad-2")
	_ = os.MkdirAll(bad1, 0o755)
	_ = os.MkdirAll(bad2, 0o755)

	var out bytes.Buffer
	// Menu has Retry all 2 failed targets and Cancel (send nothing); press 'q' to cancel.
	ui := &termUI{
		in:           strings.NewReader("q\n"),
		out:          &out,
		patchkeepDir: pkDir,
	}

	_, _, err := ui.stageLocalScan(context.Background(), []discoveredTarget{
		{Stack: "cargo", Path: bad1},
		{Stack: "cargo", Path: bad2},
	})
	if !errors.Is(err, errCancelScan) {
		t.Fatalf("expected errCancelScan when all targets fail and user cancels, got %v\n%s", err, out.String())
	}
	gotOut := out.String()
	if strings.Contains(gotOut, "Skip failed") {
		t.Fatalf("Skip failed must not be offered when 0 targets succeeded:\n%s", gotOut)
	}
	entries, rerr := os.ReadDir(pkDir)
	if rerr != nil {
		t.Fatal(rerr)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".stage-") {
			t.Fatalf("expected staging dir to be cleaned up on cancel, found %s", e.Name())
		}
	}
}
