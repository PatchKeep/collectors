package collect

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/PatchKeep/collectors/internal/container"
)

// TestKernelHeaderOnlyOmission verifies  (2a):
// - linux-libc-dev / linux-headers-* with no linux-image-* binary omits the
//
// kernel source row locally (preventing LXC/cloud header-only CVE floods),
// - an installed linux-image-* binary retains the kernel source row,
// - non-header packages like linux-firmware and linux-pam are never dropped.
func TestKernelHeaderOnlyOmission(t *testing.T) {
	debOrigin := []map[string]string{{"name": debOriginProperty, "value": "distribution"}}
	doc := map[string]any{
		"bomFormat":   "CycloneDX",
		"specVersion": "1.5",
		"components": []map[string]any{
			// Header-only kernel source (LXC / cloud VM with different booted flavor): must be omitted.
			{
				"name":       "linux-libc-dev",
				"version":    "6.8.0-155.155",
				"purl":       "pkg:deb/ubuntu/linux-libc-dev@6.8.0-155.155?arch=amd64&distro=ubuntu-24.04&upstream=linux%406.8.0-155.155",
				"properties": debOrigin,
			},
			{
				"name":       "linux-headers-6.8.0-155",
				"version":    "6.8.0-155.155",
				"purl":       "pkg:deb/ubuntu/linux-headers-6.8.0-155@6.8.0-155.155?arch=all&distro=ubuntu-24.04&upstream=linux%406.8.0-155.155",
				"properties": debOrigin,
			},
			// Active booted kernel flavor with linux-image-*: must be kept.
			{
				"name":       "linux-image-7.0.0-1020-oracle",
				"version":    "7.0.0-1020.20",
				"purl":       "pkg:deb/ubuntu/linux-image-7.0.0-1020-oracle@7.0.0-1020.20?arch=arm64&distro=ubuntu-24.04&upstream=linux-oracle-7.0%407.0.0-1020.20",
				"properties": debOrigin,
			},
			// Non-kernel-header linux-* package: must NEVER be dropped.
			{
				"name":       "linux-firmware",
				"version":    "20240318.git3b128b60-0ubuntu2",
				"purl":       "pkg:deb/ubuntu/linux-firmware@20240318.git3b128b60-0ubuntu2?arch=all&distro=ubuntu-24.04&upstream=linux-firmware%4020240318.git3b128b60-0ubuntu2",
				"properties": debOrigin,
			},
			// Regular distro package.
			{
				"name":       "libssl3",
				"version":    "3.0.13-0ubuntu3",
				"purl":       "pkg:deb/ubuntu/libssl3@3.0.13-0ubuntu3?arch=amd64&distro=ubuntu-24.04&upstream=openssl%403.0.13-0ubuntu3",
				"properties": debOrigin,
			},
		},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	p, err := Project(raw, "", Rules{})
	if err != nil {
		t.Fatalf("Project error: %v", err)
	}
	gotNames := map[string]bool{}
	for _, r := range p.Rows {
		gotNames[r.Name] = true
	}
	if gotNames["linux"] {
		t.Fatalf("expected header-only linux source package to be omitted, got rows: %+v", p.Rows)
	}
	for _, want := range []string{"linux-oracle-7.0", "linux-firmware", "openssl"} {
		if !gotNames[want] {
			t.Errorf("expected %q to remain in sent rows, got %+v", want, p.Rows)
		}
	}
	if len(p.KernelHeadersOmitted) != 1 || p.KernelHeadersOmitted[0].Name != "linux" {
		t.Fatalf("KernelHeadersOmitted = %+v, want 1 entry for linux", p.KernelHeadersOmitted)
	}
	if p.KernelHeaderBinaries != 2 {
		t.Fatalf("KernelHeaderBinaries = %d, want 2", p.KernelHeaderBinaries)
	}
	if p.Omitted != 2 {
		t.Fatalf("Omitted = %d, want 2", p.Omitted)
	}

	var buf bytes.Buffer
	ui := &termUI{out: &buf}
	ui.renderOmittedBreakdown(p, nil)
	if !strings.Contains(buf.String(), "kernel header-only source package") || !strings.Contains(buf.String(), "no linux-image-* installed") {
		t.Fatalf("renderOmittedBreakdown missing kernel header note:\n%s", buf.String())
	}

	// Verify mergeProjections propagates the new fields cleanly.
	merged, _, err := mergeProjections([]Projection{p}, nil)
	if err != nil {
		t.Fatalf("mergeProjections error: %v", err)
	}
	if len(merged.KernelHeadersOmitted) != 1 || merged.KernelHeaderBinaries != 2 {
		t.Fatalf("mergeProjections lost kernel header metadata: %+v", merged)
	}

	// Debian 12/13 signed kernel regression test: linux-image-*-amd64 has source
	// "linux-signed-amd64" while Debian advisories file CVEs under "linux".
	// Installing linux-image-* from linux-signed-* MUST preserve source "linux".
	deb12Doc := map[string]any{
		"bomFormat":   "CycloneDX",
		"specVersion": "1.5",
		"components": []map[string]any{
			{
				"name":       "linux-image-6.1.0-28-amd64",
				"version":    "6.1.123-1",
				"purl":       "pkg:deb/debian/linux-image-6.1.0-28-amd64@6.1.123-1?arch=amd64&distro=debian-12&upstream=linux-signed-amd64%406.1.123%2B1",
				"properties": debOrigin,
			},
			{
				"name":       "linux-libc-dev",
				"version":    "6.1.123-1",
				"purl":       "pkg:deb/debian/linux-libc-dev@6.1.123-1?arch=amd64&distro=debian-12&upstream=linux%406.1.123-1",
				"properties": debOrigin,
			},
		},
	}
	deb12Raw, err := json.Marshal(deb12Doc)
	if err != nil {
		t.Fatal(err)
	}
	pDeb, err := Project(deb12Raw, "", Rules{})
	if err != nil {
		t.Fatalf("Debian 12 Project error: %v", err)
	}
	foundLinux := false
	for _, r := range pDeb.Rows {
		if r.Ecosystem == "deb-debian-12" && r.Name == "linux" {
			foundLinux = true
		}
	}
	if !foundLinux || len(pDeb.KernelHeadersOmitted) != 0 {
		t.Fatalf("Debian 12 signed kernel host must retain deb-debian-12/linux: rows=%+v omitted=%+v", pDeb.Rows, pDeb.KernelHeadersOmitted)
	}

	// regression test: Ubuntu cloud host with linux-signed-oracle image,
	// linux-oracle modules, and generic linux-libc-dev MUST omit unrelated generic
	// "linux" while retaining the Oracle kernel packages.
	ubuntuOracleDoc := map[string]any{
		"bomFormat":   "CycloneDX",
		"specVersion": "1.5",
		"components": []map[string]any{
			{
				"name":       "linux-image-6.8.0-1010-oracle",
				"version":    "6.8.0-1010.10",
				"purl":       "pkg:deb/ubuntu/linux-image-6.8.0-1010-oracle@6.8.0-1010.10?arch=arm64&distro=ubuntu-24.04&upstream=linux-signed-oracle%406.8.0-1010.10",
				"properties": debOrigin,
			},
			{
				"name":       "linux-modules-6.8.0-1010-oracle",
				"version":    "6.8.0-1010.10",
				"purl":       "pkg:deb/ubuntu/linux-modules-6.8.0-1010-oracle@6.8.0-1010.10?arch=arm64&distro=ubuntu-24.04&upstream=linux-oracle%406.8.0-1010.10",
				"properties": debOrigin,
			},
			{
				"name":       "linux-libc-dev",
				"version":    "6.8.0-155.155",
				"purl":       "pkg:deb/ubuntu/linux-libc-dev@6.8.0-155.155?arch=arm64&distro=ubuntu-24.04&upstream=linux%406.8.0-155.155",
				"properties": debOrigin,
			},
		},
	}
	ubuntuOracleRaw, err := json.Marshal(ubuntuOracleDoc)
	if err != nil {
		t.Fatal(err)
	}
	pUbuOracle, err := Project(ubuntuOracleRaw, "", Rules{})
	if err != nil {
		t.Fatalf("Ubuntu Oracle Project error: %v", err)
	}
	oracleRows := map[string]bool{}
	for _, r := range pUbuOracle.Rows {
		oracleRows[r.Name] = true
	}
	if oracleRows["linux"] {
		t.Fatalf("Ubuntu linux-signed-oracle host must omit unrelated generic linux header row: rows=%+v", pUbuOracle.Rows)
	}
	if !oracleRows["linux-oracle"] || !oracleRows["linux-signed-oracle"] {
		t.Fatalf("Ubuntu linux-signed-oracle host must retain Oracle kernel rows: rows=%+v", pUbuOracle.Rows)
	}
	if len(pUbuOracle.KernelHeadersOmitted) != 1 || pUbuOracle.KernelHeadersOmitted[0].Name != "linux" {
		t.Fatalf("expected generic linux in KernelHeadersOmitted, got %+v", pUbuOracle.KernelHeadersOmitted)
	}
}

func TestDevOmittedAndNotCoveredBinaries(t *testing.T) {
	otherOrigin := []map[string]string{{"name": debOriginProperty, "value": "other"}}
	doc := map[string]any{
		"bomFormat":   "CycloneDX",
		"specVersion": "1.5",
		"metadata": map[string]any{
			"properties": []map[string]string{
				{"name": "patchkeep:npm:dev_omitted", "value": "175"},
			},
		},
		"components": []map[string]any{
			{
				"name":    "debug",
				"version": "4.3.4",
				"purl":    "pkg:npm/debug@4.3.4",
			},
			// Two third-party binary packages sharing one source package ("docker-ce"):
			// NotCovered deduplicates to 1 source row, NotCoveredBinaries counts 2.
			{
				"name":       "docker-ce",
				"version":    "5:27.0.0-1~ubuntu.24.04~noble",
				"purl":       "pkg:deb/ubuntu/docker-ce@5%3A27.0.0-1~ubuntu.24.04~noble?arch=amd64&distro=ubuntu-24.04&upstream=docker-ce%405%3A27.0.0-1~ubuntu.24.04~noble",
				"properties": otherOrigin,
			},
			{
				"name":       "docker-ce-rootless-extras",
				"version":    "5:27.0.0-1~ubuntu.24.04~noble",
				"purl":       "pkg:deb/ubuntu/docker-ce-rootless-extras@5%3A27.0.0-1~ubuntu.24.04~noble?arch=amd64&distro=ubuntu-24.04&upstream=docker-ce%405%3A27.0.0-1~ubuntu.24.04~noble",
				"properties": otherOrigin,
			},
		},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	p, err := Project(raw, "", Rules{})
	if err != nil {
		t.Fatalf("Project error: %v", err)
	}
	if p.DevOmitted != 175 {
		t.Fatalf("DevOmitted = %d, want 175", p.DevOmitted)
	}
	if len(p.NotCovered) != 1 || p.NotCoveredBinaries != 2 {
		t.Fatalf("NotCovered=%d NotCoveredBinaries=%d, want 1 and 2", len(p.NotCovered), p.NotCoveredBinaries)
	}
	var buf bytes.Buffer
	ui := &termUI{out: &buf}
	ui.renderOmittedBreakdown(p, nil)
	out := buf.String()
	if !strings.Contains(out, "175 devDependencies excluded by default (production dependencies only)") {
		t.Fatalf("missing devDependencies note in review:\n%s", out)
	}
	if !strings.Contains(out, "1 distribution source package(s) not covered (2 binary packages; cannot be tracked)") {
		t.Fatalf("missing reconciled binary count in review:\n%s", out)
	}

	var sumBuf bytes.Buffer
	d := newDisplay(&sumBuf, false, false, 80)
	summarize(d, p)
	sumOut := sumBuf.String()
	if !strings.Contains(sumOut, "175 devDependencies excluded by default") {
		t.Fatalf("summarize missing devDependencies note:\n%s", sumOut)
	}
	if !strings.Contains(sumOut, "1 source package not covered (2 binary packages") {
		t.Fatalf("summarize missing binary count reconciliation:\n%s", sumOut)
	}
}

// TestEOLDistroWarning verifies pre-send EOL distro detection
// while confirming covered Alpine 3.19-3.21 are not flagged as unmatched EOL.
func TestEOLDistroWarning(t *testing.T) {
	rows := []Row{
		{Ecosystem: "apk-alpine-3.17", Name: "openssl", Version: "3.0.12-r0"},
		{Ecosystem: "apk-alpine-3.18", Name: "busybox", Version: "1.36.1-r2"},
		{Ecosystem: "apk-alpine-3.19", Name: "zlib", Version: "1.3.1-r0"},
		{Ecosystem: "apk-alpine-3.20", Name: "openssl", Version: "3.3.2-r0"},
		{Ecosystem: "apk-alpine-3.21", Name: "busybox", Version: "1.37.0-r0"},
		{Ecosystem: "apk-alpine-3.22", Name: "musl", Version: "1.2.5-r0"},
	}
	got := eolDistroLabels(rows)
	if len(got) != 2 || got[0] != "Alpine 3.17" || got[1] != "Alpine 3.18" {
		t.Fatalf("eolDistroLabels = %v, want [Alpine 3.17 Alpine 3.18]", got)
	}
	var sumBuf bytes.Buffer
	d := newDisplay(&sumBuf, false, false, 80)
	summarize(d, Projection{Rows: rows})
	if !strings.Contains(sumBuf.String(), "End of life: Alpine 3.17, Alpine 3.18") {
		t.Fatalf("summarize missing EOL warning:\n%s", sumBuf.String())
	}
}

func TestContainerProgressCallbackAndUI(t *testing.T) {
	// Build a tiny Alpine 3.22 export tar stream and confirm Options.OnProgress fires.
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	files := map[string]string{
		"etc/os-release":       "ID=alpine\nVERSION_ID=3.22.0\n",
		"lib/apk/db/installed": "P:busybox\nV:1.36.1-r29\no:busybox\n\n",
	}
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	var lastBytes int64
	res, err := container.ScanExportTar(bytes.NewReader(tarBuf.Bytes()), nil, container.Options{
		OnProgress: func(n int64) { lastBytes = n },
	})
	if err != nil {
		t.Fatalf("ScanExportTar error: %v", err)
	}
	if res.ComponentCount != 1 || lastBytes != int64(tarBuf.Len()) {
		t.Fatalf("expected component=1 and OnProgress==%d, got count=%d lastBytes=%d", tarBuf.Len(), res.ComponentCount, lastBytes)
	}

	// Verify runScanWithProgress renders bytes & elapsed in deco mode and handles errors.
	var ttyBuf bytes.Buffer
	ui := &termUI{out: &ttyBuf, deco: true, utf: false}
	err = ui.runScanWithProgress("Scanning container example-container (read-only)", "container example-container", func(onBytes func(int64)) error {
		onBytes(12 * 1024 * 1024)
		return nil
	})
	if err != nil {
		t.Fatalf("runScanWithProgress unexpected error: %v", err)
	}
	if !strings.Contains(ttyBuf.String(), "Scanned container example-container") || !strings.Contains(ttyBuf.String(), "12.0 MB") {
		t.Fatalf("expected scanned summary with byte size, got:\n%s", ttyBuf.String())
	}

	var errBuf bytes.Buffer
	uiErr := &termUI{out: &errBuf, deco: true, utf: false}
	wantErr := errors.New("boom")
	if gotErr := uiErr.runScanWithProgress("Scanning container bad", "container bad", func(func(int64)) error { return wantErr }); !errors.Is(gotErr, wantErr) {
		t.Fatalf("got error %v, want %v", gotErr, wantErr)
	}
	if !strings.Contains(errBuf.String(), "failed") {
		t.Fatalf("expected failed line on error, got:\n%s", errBuf.String())
	}
}

func TestCronPathAndHelperPerms(t *testing.T) {
	t.Setenv("PATH", "/usr/bin:/bin")
	linuxPath := scheduledPATHForOS("linux", "python")
	if strings.Contains(linuxPath, "/opt/homebrew/bin") {
		t.Fatalf("linux scheduledPATH must not include /opt/homebrew/bin: %s", linuxPath)
	}
	darwinPath := scheduledPATHForOS("darwin", "python")
	if !strings.Contains(darwinPath, "/opt/homebrew/bin") {
		t.Fatalf("darwin scheduledPATH should include /opt/homebrew/bin: %s", darwinPath)
	}
	if runtime.GOOS != "windows" {
		dir := t.TempDir()
		helper := materializeEmbeddedHelper(dir)
		if helper == "" {
			t.Fatal("materializeEmbeddedHelper returned empty path")
		}
		info, err := os.Stat(helper)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0o700 {
			t.Fatalf("helper %s mode = %04o, want 0700", filepath.Base(helper), got)
		}
	}
}

// TestSourceFlowScheduleOrder verifies when a source already
// has a last scanned target, Schedule daily refresh sits at slot #2 directly
// under Rescan last target instead of buried at slot #10.
func TestSourceFlowScheduleOrder(t *testing.T) {
	ui := &termUI{goos: "linux"}
	pre := localPrescan{
		CWD: "/home/ops/repos/sample-api",
		Repo: discoveredRepo{
			Root: "/home/ops/repos/sample-api",
			Scannable: []discoveredTarget{
				{Stack: "python", Path: "/home/ops/repos/sample-api", RelDir: ".", Manifest: "uv.lock", Scannable: true},
			},
		},
	}
	items := ui.buildTargetMenuItems(pre, targetMenuOpts{
		singleSource:  true,
		hasLastTarget: true,
		lastLabel:     "Rescan last target (python)",
		lastHint:      "/home/ops/repos/sample-api",
		canSchedule:   true,
		scheduleLabel: ui.scheduleSourceMenuLabel(),
		backLabel:     "Back to sources",
	})
	if len(items) < 2 || items[0].id != "last" || items[1].id != "schedule" {
		t.Fatalf("expected [last, schedule] as top two sourceFlow items, got %+v", items[:min(4, len(items))])
	}
}
