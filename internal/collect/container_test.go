package collect

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/PatchKeep/collectors/internal/container"
)

func makeTestTar(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{
			Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func makeTestSourceConfig(t *testing.T, dir string) (cfgPath, invPath string) {
	t.Helper()
	invPath = filepath.Join(dir, "inventory.json")
	tokPath := filepath.Join(dir, "source.token")
	if err := os.WriteFile(tokPath, []byte("test-token-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath = filepath.Join(dir, "source.json")
	cfg := map[string]any{
		"source":       "11111111-1111-1111-1111-111111111111",
		"url":          "https://inbound.example.test",
		"ca_file":      filepath.Join(dir, "ca.pem"),
		"token_file":   tokPath,
		"input":        invPath,
		"spool_dir":    filepath.Join(dir, "spool"),
		"consent_file": filepath.Join(dir, "consent.json"),
	}
	b, _ := json.MarshalIndent(cfg, "", "  ")
	if err := os.WriteFile(cfgPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgPath, invPath
}

func TestContainerFlowReviewCaveatsAndPrivacy(t *testing.T) {
	dir := t.TempDir()
	cfgPath, invPath := makeTestSourceConfig(t, dir)
	tarPath := filepath.Join(dir, "export.tar")
	rawTar := makeTestTar(t, map[string][]byte{
		"etc/os-release": []byte("ID=alpine\nVERSION_ID=3.22.1\n"),
		"lib/apk/db/installed": []byte(
			"P:libssl3\nV:3.5.0-r0\no:openssl\n\n" +
				"P:openssl\nV:3.5.0-r0\no:openssl\n\n" +
				"P:ambiguous-no-origin\nV:1.0.0-r0\n\n",
		),
		"etc/secret.env": []byte("DB_PASS=super-secret-password"),
	})
	if err := os.WriteFile(tarPath, rawTar, 0o600); err != nil {
		t.Fatal(err)
	}
	fullID := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	fakeDocker := filepath.Join(dir, "docker")
	script := `#!/bin/sh
if [ "$1" = "inspect" ]; then
  printf '{"Id":"` + fullID + `","Mounts":[{"Destination":"/var/log/app","Source":"/host/secret/client-data"}]}\n'
  exit 0
fi
if [ "$1" = "export" ] && [ "$2" = "` + fullID + `" ]; then
  cat "` + tarPath + `"
  exit 0
fi
exit 1
`
	if err := os.WriteFile(fakeDocker, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	orig := containerOpts
	containerOpts = container.Options{DockerBin: fakeDocker}
	t.Cleanup(func() { containerOpts = orig })

	var out bytes.Buffer
	if err := Run(context.Background(), []string{"--config", cfgPath, "--container", "secret-client-web", "--review"}, &out); err != nil {
		t.Fatalf("Run --container --review: %v\n%s", err, out.String())
	}
	got := out.String()
	if !strings.Contains(got, "Origin inferred from container/image package database") {
		t.Fatalf("expected inferred-origin caveat in review:\n%s", got)
	}
	if !strings.Contains(got, "Mounted paths excluded from container export: /var/log/app") {
		t.Fatalf("expected excluded mount note in review:\n%s", got)
	}
	if !strings.Contains(got, "ambiguous-no-origin") {
		t.Fatalf("expected ambiguous row listed as not covered:\n%s", got)
	}

	// Verify privacy boundary: projected Inbound payload contains ONLY public
	// apk-alpine-3.22/openssl and zero container names, host mount paths, or secrets.
	invBytes, err := os.ReadFile(invPath)
	if err != nil {
		t.Fatal(err)
	}
	proj, err := Project(invBytes, "", Rules{})
	if err != nil {
		t.Fatalf("Project: %v", err)
	}
	if len(proj.Rows) != 1 || proj.Rows[0].Ecosystem != "apk-alpine-3.22" || proj.Rows[0].Name != "openssl" || proj.Rows[0].Version != "3.5.0-r0" {
		t.Fatalf("unexpected projected rows: %+v", proj.Rows)
	}
	if !proj.InferredOrigin || len(proj.ExcludedMounts) != 1 || proj.ExcludedMounts[0] != "/var/log/app" {
		t.Fatalf("unexpected projection caveats: inferred=%v mounts=%v", proj.InferredOrigin, proj.ExcludedMounts)
	}
	payloadJSON, _ := json.Marshal(proj.Rows)
	for _, marker := range []string{"secret-client-web", "/host/secret/client-data", "super-secret-password", "/var/log/app"} {
		if strings.Contains(string(payloadJSON), marker) {
			t.Fatalf("private marker %q leaked into projected Inbound rows: %s", marker, string(payloadJSON))
		}
	}
}

func TestContainerFlowDivergentReplicasRescanAndPreservePriorOnFailure(t *testing.T) {
	dir := t.TempDir()
	cfgPath, invPath := makeTestSourceConfig(t, dir)
	tarPath := filepath.Join(dir, "export.tar")
	mountFile := filepath.Join(dir, "mounts.json")

	writeTar := func(ver string) {
		raw := makeTestTar(t, map[string][]byte{
			"etc/os-release":       []byte("ID=alpine\nVERSION_ID=3.22.1\n"),
			"lib/apk/db/installed": []byte("P:openssl\nV:" + ver + "\no:openssl\n\n"),
		})
		if err := os.WriteFile(tarPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeTar("3.5.0-r0")
	if err := os.WriteFile(mountFile, []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}
	fullID := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	fakeDocker := filepath.Join(dir, "docker")
	script := `#!/bin/sh
if [ "$1" = "inspect" ]; then
  printf '{"Id":"` + fullID + `","Mounts":%s}\n' "$(cat "` + mountFile + `")"
  exit 0
fi
if [ "$1" = "export" ] && [ "$2" = "` + fullID + `" ]; then
  cat "` + tarPath + `"
  exit 0
fi
exit 1
`
	if err := os.WriteFile(fakeDocker, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	orig := containerOpts
	containerOpts = container.Options{DockerBin: fakeDocker}
	t.Cleanup(func() { containerOpts = orig })

	// Scan 1: vulnerable 3.5.0-r0.
	var out bytes.Buffer
	if err := Run(context.Background(), []string{"--config", cfgPath, "--container", "replica-b", "--review"}, &out); err != nil {
		t.Fatalf("scan 1: %v", err)
	}
	b1, _ := os.ReadFile(invPath)
	if !strings.Contains(string(b1), "3.5.0-r0") {
		t.Fatalf("scan 1 missing 3.5.0-r0: %s", string(b1))
	}

	// Scan 2: same container ID & image digest, runtime upgrade to 3.5.4-r0 -> must be observed immediately.
	writeTar("3.5.4-r0")
	out.Reset()
	if err := Run(context.Background(), []string{"--config", cfgPath, "--container", "replica-b", "--review"}, &out); err != nil {
		t.Fatalf("scan 2: %v", err)
	}
	b2, _ := os.ReadFile(invPath)
	if !strings.Contains(string(b2), "3.5.4-r0") || strings.Contains(string(b2), "3.5.0-r0") {
		t.Fatalf("scan 2 did not observe runtime upgrade: %s", string(b2))
	}

	// Scan 3: /lib/apk/db shadowed by mount -> refuses and preserves b2 byte-for-byte!
	if err := os.WriteFile(mountFile, []byte(`[{"Destination":"/lib/apk/db"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Run(context.Background(), []string{"--config", cfgPath, "--container", "replica-b", "--review"}, &out); err == nil {
		t.Fatal("expected refusal when /lib/apk/db is mounted")
	}
	b3, _ := os.ReadFile(invPath)
	if !bytes.Equal(b2, b3) {
		t.Fatal("prior inventory was modified after shadowed-DB refusal")
	}

	// Scan 4: stream budget overflow -> refuses and preserves b2 byte-for-byte!
	if err := os.WriteFile(mountFile, []byte(`[]`), 0o600); err != nil {
		t.Fatal(err)
	}
	containerOpts = container.Options{DockerBin: fakeDocker, MaxStreamBytes: 128}
	if err := Run(context.Background(), []string{"--config", cfgPath, "--container", "replica-b", "--review"}, &out); err == nil {
		t.Fatal("expected refusal on stream budget overflow")
	}
	b4, _ := os.ReadFile(invPath)
	if !bytes.Equal(b2, b4) {
		t.Fatal("prior inventory was modified after stream overflow")
	}
}

func TestContainerFlowLocalOCITarAndRescanCommands(t *testing.T) {
	dir := t.TempDir()
	cfgPath, invPath := makeTestSourceConfig(t, dir)

	// Build a minimal OCI image tarball (no Docker daemon needed).
	layerRaw := makeTestTar(t, map[string][]byte{
		"etc/os-release":       []byte("ID=alpine\nVERSION_ID=3.22.0\n"),
		"lib/apk/db/installed": []byte("P:openssl\nV:3.5.4-r0\no:openssl\n\n"),
	})
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write(layerRaw)
	_ = gw.Close()
	layerGz := gzBuf.Bytes()

	shaHex := func(b []byte) string {
		s := sha256.Sum256(b)
		return hex.EncodeToString(s[:])
	}
	lHex := shaHex(layerGz)
	manBytes, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"layers":        []map[string]string{{"digest": "sha256:" + lHex}},
	})
	manHex := shaHex(manBytes)
	idxBytes, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"manifests":     []map[string]string{{"digest": "sha256:" + manHex}},
	})
	ociTarPath := filepath.Join(dir, "alpine-3.22.tar")
	ociTar := makeTestTar(t, map[string][]byte{
		"index.json":             idxBytes,
		"blobs/sha256/" + manHex: manBytes,
		"blobs/sha256/" + lHex:   layerGz,
	})
	if err := os.WriteFile(ociTarPath, ociTar, 0o600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := Run(context.Background(), []string{"--config", cfgPath, "--tar", ociTarPath, "--review"}, &out); err != nil {
		t.Fatalf("Run --tar --review: %v\n%s", err, out.String())
	}
	invBytes, _ := os.ReadFile(invPath)
	proj, err := Project(invBytes, "", Rules{})
	if err != nil {
		t.Fatal(err)
	}
	if len(proj.Rows) != 1 || proj.Rows[0].Ecosystem != "apk-alpine-3.22" || proj.Rows[0].Version != "3.5.4-r0" {
		t.Fatalf("unexpected OCI tar rows: %+v", proj.Rows)
	}

	// Verify single-binary rescanCommand formatting for container/image/tar stacks.
	if got := rescanCommand("/bin/helper", "/bin/patchkeep", "/cfg/source.json", "docker-container", "web"); got != "/bin/patchkeep collect --config /cfg/source.json --container web" {
		t.Fatalf("rescanCommand docker-container=%q", got)
	}
	if got := rescanCommand("/bin/helper", "/bin/patchkeep", "/cfg/source.json", "docker-image", "alpine:3.22"); got != "/bin/patchkeep collect --config /cfg/source.json --image alpine:3.22" {
		t.Fatalf("rescanCommand docker-image=%q", got)
	}
	if got := rescanCommand("/bin/helper", "/bin/patchkeep", "/cfg/source.json", "docker-tar", "/tmp/img.tar"); got != "/bin/patchkeep collect --config /cfg/source.json --tar /tmp/img.tar" {
		t.Fatalf("rescanCommand docker-tar=%q", got)
	}

	// Verify buildCronEntryWith emits native collector commands (never shell helper --stack).
	src := localSource{name: "web", folder: dir, cfgPath: cfgPath}
	for _, tc := range []struct {
		stack, target, wantFlag string
	}{
		{"docker-container", "web", "--container web"},
		{"docker-image", "alpine:3.22", "--image alpine:3.22"},
		{"docker-tar", ociTarPath, "--tar "},
	} {
		line, _, _ := buildCronEntryWith("/bin/patchkeep-inventory.sh", "/bin/patchkeep", src, tc.stack, tc.target, "0 4 * * *")
		if strings.Contains(line, "patchkeep-inventory.sh") || strings.Contains(line, "--stack") {
			t.Fatalf("cron line for %s must not invoke shell helper: %s", tc.stack, line)
		}
		if !strings.Contains(line, "/bin/patchkeep collect --config") || !strings.Contains(line, tc.wantFlag) || !strings.Contains(line, "--scheduled") {
			t.Fatalf("cron line for %s missing native collector flags: %s", tc.stack, line)
		}
	}
}

func TestContainerFlowRefusesGoBinaryExternalInputAndBusySpool(t *testing.T) {
	dir := t.TempDir()
	// Build a valid tiny OCI tar for the attempt.
	layerRaw := makeTestTar(t, map[string][]byte{
		"etc/os-release":       []byte("ID=alpine\nVERSION_ID=3.22.0\n"),
		"lib/apk/db/installed": []byte("P:openssl\nV:3.5.4-r0\no:openssl\n\n"),
	})
	shaHex := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	lHex := shaHex(layerRaw)
	manBytes, _ := json.Marshal(map[string]any{"schemaVersion": 2, "layers": []map[string]string{{"digest": "sha256:" + lHex}}})
	manHex := shaHex(manBytes)
	idxBytes, _ := json.Marshal(map[string]any{"schemaVersion": 2, "manifests": []map[string]string{{"digest": "sha256:" + manHex}}})
	ociTarPath := filepath.Join(dir, "img.tar")
	if err := os.WriteFile(ociTarPath, makeTestTar(t, map[string][]byte{
		"index.json": idxBytes, "blobs/sha256/" + manHex: manBytes, "blobs/sha256/" + lHex: layerRaw,
	}), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. go-binary source pointing to an executable -> must refuse and preserve bytes + 0755 mode.
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(binDir, "myserver")
	binOrig := []byte("#!/bin/sh\necho original-binary\n")
	if err := os.WriteFile(binPath, binOrig, 0o755); err != nil {
		t.Fatal(err)
	}
	srcDir := filepath.Join(dir, "src-bin")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	tokPath := filepath.Join(srcDir, "source.token")
	_ = os.WriteFile(tokPath, []byte("tok\n"), 0o600)
	binCfgPath := filepath.Join(srcDir, "source.json")
	b, _ := json.Marshal(map[string]any{
		"source": "11111111-1111-1111-1111-111111111111", "url": "https://inbound.example.test",
		"ca_file": filepath.Join(srcDir, "ca.pem"), "token_file": tokPath,
		"input": binPath, "format": "go-binary",
		"spool_dir": filepath.Join(srcDir, "spool"), "consent_file": filepath.Join(srcDir, "consent.json"),
	})
	_ = os.WriteFile(binCfgPath, b, 0o600)

	var out bytes.Buffer
	if err := Run(context.Background(), []string{"--config", binCfgPath, "--tar", ociTarPath, "--review"}, &out); err == nil {
		t.Fatal("expected refusal for go-binary source config")
	}
	gotBin, _ := os.ReadFile(binPath)
	st, _ := os.Stat(binPath)
	if !bytes.Equal(gotBin, binOrig) || st.Mode().Perm()&0o111 == 0 {
		t.Fatalf("go-binary executable was modified: mode=%v bytes=%q", st.Mode().Perm(), string(gotBin))
	}

	// 2. Concurrent run while spool lock is held -> must fail as busy without overwriting inventory.json.
	lockDir := filepath.Join(dir, "src-lock")
	if err := os.MkdirAll(lockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath, invPath := makeTestSourceConfig(t, lockDir)
	origInv := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}`)
	if err := os.WriteFile(invPath, origInv, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := openSpool(cfg.Spool)
	if err != nil {
		t.Fatal(err)
	}
	defer sp.close()

	if err := Run(context.Background(), []string{"--config", cfgPath, "--tar", ociTarPath, "--review"}, &out); err == nil {
		t.Fatal("expected busy error when spool lock is held")
	}
	afterInv, _ := os.ReadFile(invPath)
	if !bytes.Equal(afterInv, origInv) {
		t.Fatal("concurrent invocation overwrote inventory.json before acquiring spool lock")
	}

	// 3. Interactive scanOneTarget must also honor the spool lock and leave inventory.json untouched.
	var uiOut bytes.Buffer
	ui := &termUI{out: &uiOut, cwd: lockDir}
	if err := ui.scanOneTarget(context.Background(), "", cfgPath, lockDir, cfg, discoveredTarget{
		Stack: "docker-tar", Path: ociTarPath, RelDir: ".", Scannable: true,
	}); err == nil {
		t.Fatal("expected interactive scanOneTarget to fail when spool lock is held")
	}
	afterInteractiveInv, _ := os.ReadFile(invPath)
	if !bytes.Equal(afterInteractiveInv, origInv) {
		t.Fatal("interactive scanOneTarget overwrote inventory.json while spool lock was held")
	}

	// 4. Parent-directory symlink escape (source/linked -> /outside) must be refused without touching /outside/keep.json.
	outsideDir := filepath.Join(dir, "outside")
	if err := os.MkdirAll(outsideDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(outsideDir, "keep.json")
	sentinelOrig := []byte("DO-NOT-OVERWRITE")
	if err := os.WriteFile(sentinel, sentinelOrig, 0o600); err != nil {
		t.Fatal(err)
	}
	symSrcDir := filepath.Join(dir, "src-sym")
	if err := os.MkdirAll(symSrcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(symSrcDir, "linked")); err != nil {
		t.Fatal(err)
	}
	symTok := filepath.Join(symSrcDir, "source.token")
	_ = os.WriteFile(symTok, []byte("tok\n"), 0o600)
	symCfgPath := filepath.Join(symSrcDir, "source.json")
	symCfgBytes, _ := json.Marshal(map[string]any{
		"source": "11111111-1111-1111-1111-111111111111", "url": "https://inbound.example.test",
		"ca_file": filepath.Join(symSrcDir, "ca.pem"), "token_file": symTok,
		"input":     filepath.Join(symSrcDir, "linked", "keep.json"),
		"spool_dir": filepath.Join(symSrcDir, "spool"), "consent_file": filepath.Join(symSrcDir, "consent.json"),
	})
	_ = os.WriteFile(symCfgPath, symCfgBytes, 0o600)

	if err := Run(context.Background(), []string{"--config", symCfgPath, "--tar", ociTarPath, "--review"}, &out); err == nil {
		t.Fatal("expected refusal when cfg.Input traverses a symlinked parent directory")
	}
	gotSentinel, _ := os.ReadFile(sentinel)
	if !bytes.Equal(gotSentinel, sentinelOrig) {
		t.Fatalf("external sentinel file was overwritten through symlinked parent: %q", string(gotSentinel))
	}
}

func TestInteractiveSendRefusesStaleReviewedSnapshot(t *testing.T) {
	dir := t.TempDir()
	cfgPath, invPath := makeTestSourceConfig(t, dir)
	buildTar := func(ver string) string {
		layerRaw := makeTestTar(t, map[string][]byte{
			"etc/os-release":       []byte("ID=alpine\nVERSION_ID=3.22.0\n"),
			"lib/apk/db/installed": []byte("P:openssl\nV:" + ver + "\no:openssl\n\n"),
		})
		shaHex := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
		lHex := shaHex(layerRaw)
		manBytes, _ := json.Marshal(map[string]any{"schemaVersion": 2, "layers": []map[string]string{{"digest": "sha256:" + lHex}}})
		manHex := shaHex(manBytes)
		idxBytes, _ := json.Marshal(map[string]any{"schemaVersion": 2, "manifests": []map[string]string{{"digest": "sha256:" + manHex}}})
		p := filepath.Join(dir, "img-"+ver+".tar")
		if err := os.WriteFile(p, makeTestTar(t, map[string][]byte{
			"index.json": idxBytes, "blobs/sha256/" + manHex: manBytes, "blobs/sha256/" + lHex: layerRaw,
		}), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	tar1 := buildTar("3.5.0-r0")
	tar2 := buildTar("3.6.0-r0")

	cfg, err := loadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	src := &localSource{name: "web", folder: dir, cfgPath: cfgPath, cfg: cfg}

	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()

	// Deterministically overwrite invPath with tar2 only AFTER "Ready to send?"
	// is rendered (meaning reviewedDigest for 3.5.0-r0 has been recorded), then
	// press Enter ("send") and 'q' (cancel the re-displayed review).
	readyCh := make(chan struct{})
	var readyOnce sync.Once
	var mu sync.Mutex
	var uiOut bytes.Buffer
	outW := &watchWriter{
		write: func(p []byte) (int, error) {
			mu.Lock()
			n, werr := uiOut.Write(p)
			hasPrompt := strings.Contains(uiOut.String(), "Ready to send?")
			mu.Unlock()
			if hasPrompt {
				readyOnce.Do(func() { close(readyCh) })
			}
			return n, werr
		},
	}
	go func() {
		defer pw.Close()
		<-readyCh
		_ = refreshContainerInventoryLocked(context.Background(), options{config: cfgPath, tar: tar2}, cfg)
		_, _ = pw.Write([]byte("\rq"))
	}()

	ui := &termUI{in: pr, out: outW, cwd: dir, width: 80}
	sent, serr := ui.scanTargetsReviewSend(context.Background(), src, []discoveredTarget{
		{Stack: "docker-tar", Path: tar1, RelDir: ".", Scannable: true},
	})
	mu.Lock()
	gotOut := uiOut.String()
	mu.Unlock()
	if serr != nil && serr.Error() != "EOF" {
		t.Fatalf("scanTargetsReviewSend unexpected error: %v\n%s", serr, gotOut)
	}
	if sent {
		t.Fatalf("expected send to be refused when inventory changed on disk, got sent=true\n%s", gotOut)
	}
	if !strings.Contains(gotOut, "Inventory changed on disk since review") || !strings.Contains(gotOut, "3.6.0-r0") {
		t.Fatalf("expected stale-inventory warning and refreshed 3.6.0-r0 review:\n%s", gotOut)
	}
	_ = invPath
}

type watchWriter struct {
	write func([]byte) (int, error)
}

func (w *watchWriter) Write(p []byte) (int, error) { return w.write(p) }

func TestContainerFlowScheduledErrorHidesPrivateIdentifiers(t *testing.T) {
	dir := t.TempDir()
	cfgPath, _ := makeTestSourceConfig(t, dir)
	fakeDocker := filepath.Join(dir, "docker")
	script := `#!/bin/sh
echo "Error: No such container: secret-client-ctr at /host/private/mount" >&2
exit 1
`
	if err := os.WriteFile(fakeDocker, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	orig := containerOpts
	containerOpts = container.Options{DockerBin: fakeDocker}
	t.Cleanup(func() { containerOpts = orig })

	var stdout, stderr bytes.Buffer
	code := Main(context.Background(), []string{"--config", cfgPath, "--container", "secret-client-ctr", "--scheduled"}, &stdout, &stderr, Env{}, false)
	if code == 0 {
		t.Fatal("expected non-zero exit code on failing scheduled container scan")
	}
	errLog := stderr.String()
	if !strings.Contains(errLog, "container/image scan failed") {
		t.Fatalf("expected fixed error category in scheduled log, got: %s", errLog)
	}
	for _, secret := range []string{"secret-client-ctr", "/host/private/mount"} {
		if strings.Contains(errLog, secret) || strings.Contains(stdout.String(), secret) {
			t.Fatalf("private identifier %q leaked in scheduled output: stdout=%q stderr=%q", secret, stdout.String(), errLog)
		}
	}
}

func TestSelfDeclaredImageInferredAndNoOriginHold(t *testing.T) {
	// Self-declared image-inferred SBOM is accepted with InferredOrigin=true.
	inferredSBOM := `{
		"bomFormat": "CycloneDX",
		"specVersion": "1.5",
		"components": [{
			"type": "library",
			"name": "openssl",
			"version": "3.5.0-r0",
			"purl": "pkg:apk/alpine/openssl@3.5.0-r0?distro=alpine-3.22&upstream=openssl",
			"properties": [{"name": "patchkeep:apk:origin", "value": "image-inferred"}]
		}]
	}`
	p, err := Project([]byte(inferredSBOM), "", Rules{})
	if err != nil {
		t.Fatalf("Project inferred SBOM: %v", err)
	}
	if len(p.Rows) != 1 || !p.InferredOrigin {
		t.Fatalf("expected 1 row with InferredOrigin=true, got rows=%+v inferred=%v", p.Rows, p.InferredOrigin)
	}

	// External SBOM without any origin property is still held as reasonNoOrigin.
	noOriginSBOM := `{
		"bomFormat": "CycloneDX",
		"specVersion": "1.5",
		"components": [{
			"type": "library",
			"name": "openssl",
			"version": "3.5.0-r0",
			"purl": "pkg:apk/alpine/openssl@3.5.0-r0?distro=alpine-3.22&upstream=openssl"
		}]
	}`
	p2, err := Project([]byte(noOriginSBOM), "", Rules{})
	if err != nil {
		t.Fatalf("Project no-origin SBOM: %v", err)
	}
	if len(p2.Rows) != 0 || len(p2.NotCovered) != 1 || p2.NotCovered[0].Reason != reasonNoOrigin {
		t.Fatalf("expected 0 rows and 1 reasonNoOrigin hold, got rows=%+v notCovered=%+v", p2.Rows, p2.NotCovered)
	}

	// RPM rows must keep strict "distribution" origin rule (image-inferred is NOT accepted for RPM).
	rpmInferredSBOM := `{
		"bomFormat": "CycloneDX",
		"specVersion": "1.5",
		"components": [{
			"type": "library",
			"name": "openssl",
			"version": "3.0.7-27.el9",
			"purl": "pkg:rpm/rocky/openssl@3.0.7-27.el9?distro=rocky-9.4",
			"properties": [{"name": "patchkeep:rpm:origin", "value": "image-inferred"}]
		}]
	}`
	p3, err := Project([]byte(rpmInferredSBOM), "", Rules{})
	if err != nil {
		t.Fatalf("Project rpm image-inferred SBOM: %v", err)
	}
	if len(p3.Rows) != 0 || len(p3.NotCovered) != 1 || p3.NotCovered[0].Reason != reasonNoOrigin || p3.InferredOrigin {
		t.Fatalf("RPM image-inferred must stay held, got rows=%+v notCovered=%+v inferred=%v", p3.Rows, p3.NotCovered, p3.InferredOrigin)
	}
}

func buildTestOCITarFile(t *testing.T, path string, files map[string][]byte) {
	t.Helper()
	layerRaw := makeTestTar(t, files)
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	if _, err := gw.Write(layerRaw); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	layerGz := gzBuf.Bytes()
	shaHex := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	lHex := shaHex(layerGz)
	manBytes, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"layers":        []map[string]string{{"digest": "sha256:" + lHex}},
	})
	manHex := shaHex(manBytes)
	idxBytes, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"manifests":     []map[string]string{{"digest": "sha256:" + manHex}},
	})
	ociTar := makeTestTar(t, map[string][]byte{
		"index.json":             idxBytes,
		"blobs/sha256/" + manHex: manBytes,
		"blobs/sha256/" + lHex:   layerGz,
	})
	if err := os.WriteFile(path, ociTar, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestContainerFlowMultiDistroProjectionAndInferredOrigin(t *testing.T) {
	// 1. Alpine 3.23, 3.24, 3.25 OCI tars project to apk-alpine-<rel> with InferredOrigin=true;
	// Alpine edge is held in NotCovered (never false-clean).
	for _, tc := range []struct {
		ver      string
		wantEco  string
		wantHeld bool
	}{
		{"3.23.0", "apk-alpine-3.23", false},
		{"3.24.1", "apk-alpine-3.24", false},
		{"3.25.0", "apk-alpine-3.25", false},
		{"edge", "", true},
	} {
		t.Run("alpine-"+tc.ver, func(t *testing.T) {
			dir := t.TempDir()
			cfgPath, invPath := makeTestSourceConfig(t, dir)
			tarPath := filepath.Join(dir, "alpine.tar")
			buildTestOCITarFile(t, tarPath, map[string][]byte{
				"etc/os-release":       []byte("ID=alpine\nVERSION_ID=" + tc.ver + "\n"),
				"lib/apk/db/installed": []byte("P:openssl\nV:3.5.1-r0\no:openssl\n\n"),
			})
			var out bytes.Buffer
			if err := Run(context.Background(), []string{"--config", cfgPath, "--tar", tarPath, "--review"}, &out); err != nil {
				t.Fatalf("Run --tar --review (%s): %v\n%s", tc.ver, err, out.String())
			}
			invBytes, err := os.ReadFile(invPath)
			if err != nil {
				t.Fatal(err)
			}
			proj, err := Project(invBytes, "", Rules{})
			if err != nil {
				t.Fatalf("Project(%s): %v", tc.ver, err)
			}
			if tc.wantHeld {
				if len(proj.Rows) != 0 || len(proj.NotCovered) != 1 || proj.NotCovered[0].Reason != reasonRelease {
					t.Fatalf("expected Alpine %s held as reasonRelease, got rows=%+v notCovered=%+v", tc.ver, proj.Rows, proj.NotCovered)
				}
				return
			}
			if len(proj.Rows) != 1 || proj.Rows[0].Ecosystem != tc.wantEco || proj.Rows[0].Name != "openssl" || proj.Rows[0].Version != "3.5.1-r0" {
				t.Fatalf("unexpected rows for Alpine %s: %+v", tc.ver, proj.Rows)
			}
			if !proj.InferredOrigin {
				t.Fatalf("expected InferredOrigin=true for Alpine %s", tc.ver)
			}
			if !strings.Contains(out.String(), "Origin inferred from container/image package database") {
				t.Fatalf("expected inferred-origin caveat in review for Alpine %s:\n%s", tc.ver, out.String())
			}
		})
	}

	// 2. Ubuntu 22.04/24.04 and Debian 12/13 (both OCI tar and live docker export)
	// resolve Source: name (source-version), Source: name, default Package:, exclude
	// non-installed stanzas, and preserve InferredOrigin=true through collect.Project.
	const dpkgStatus = `Package: libssl3
Status: install ok installed
Source: openssl (3.0.11-1~deb12u2)
Version: 3.0.11-1~deb12u2+b1

Package: zlib1g
Status: install ok installed
Source: zlib
Version: 1:1.2.13.dfsg-1

Package: bash
Status: install ok installed
Version: 5.2.15-2+b7

Package: old-deinstalled
Status: deinstall ok config-files
Version: 1.0-1

Package: partial-install
Status: install ok half-installed
Version: 2.0-1
`
	for _, tc := range []struct {
		id      string
		ver     string
		wantEco string
		viaLive bool
	}{
		{"ubuntu", "22.04", "deb-ubuntu-22.04", false},
		{"ubuntu", "24.04", "deb-ubuntu-24.04", true},
		{"debian", "12", "deb-debian-12", true},
		{"debian", "13", "deb-debian-13", false},
	} {
		t.Run(tc.id+"-"+tc.ver, func(t *testing.T) {
			dir := t.TempDir()
			cfgPath, invPath := makeTestSourceConfig(t, dir)
			files := map[string][]byte{
				"etc/os-release":      []byte("ID=" + tc.id + "\nVERSION_ID=\"" + tc.ver + "\"\n"),
				"var/lib/dpkg/status": []byte(dpkgStatus),
			}
			var out bytes.Buffer
			if tc.viaLive {
				exportPath := filepath.Join(dir, "export.tar")
				if err := os.WriteFile(exportPath, makeTestTar(t, files), 0o600); err != nil {
					t.Fatal(err)
				}
				fullID := "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
				fakeDocker := filepath.Join(dir, "docker")
				script := `#!/bin/sh
if [ "$1" = "inspect" ]; then
  printf '{"Id":"` + fullID + `","Mounts":[{"Destination":"/var/lib/app","Source":"/host/private"}]}\n'
  exit 0
fi
if [ "$1" = "export" ] && [ "$2" = "` + fullID + `" ]; then
  cat "` + exportPath + `"
  exit 0
fi
exit 1
`
				if err := os.WriteFile(fakeDocker, []byte(script), 0o700); err != nil {
					t.Fatal(err)
				}
				orig := containerOpts
				containerOpts = container.Options{DockerBin: fakeDocker}
				t.Cleanup(func() { containerOpts = orig })
				if err := Run(context.Background(), []string{"--config", cfgPath, "--container", "app-" + tc.id, "--review"}, &out); err != nil {
					t.Fatalf("Run --container --review (%s %s): %v\n%s", tc.id, tc.ver, err, out.String())
				}
			} else {
				tarPath := filepath.Join(dir, tc.id+".tar")
				buildTestOCITarFile(t, tarPath, files)
				if err := Run(context.Background(), []string{"--config", cfgPath, "--tar", tarPath, "--review"}, &out); err != nil {
					t.Fatalf("Run --tar --review (%s %s): %v\n%s", tc.id, tc.ver, err, out.String())
				}
			}

			invBytes, err := os.ReadFile(invPath)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(invBytes), `"patchkeep:deb:origin"`) || !strings.Contains(string(invBytes), `"image-inferred"`) {
				t.Fatalf("inventory missing patchkeep:deb:origin=image-inferred:\n%s", string(invBytes))
			}
			proj, err := Project(invBytes, "", Rules{})
			if err != nil {
				t.Fatalf("Project(%s %s): %v", tc.id, tc.ver, err)
			}
			if !proj.InferredOrigin {
				t.Fatalf("expected proj.InferredOrigin=true for %s %s", tc.id, tc.ver)
			}
			if !strings.Contains(out.String(), "Origin inferred from container/image package database") {
				t.Fatalf("expected inferred-origin caveat in review output for %s %s:\n%s", tc.id, tc.ver, out.String())
			}
			wantRows := []Row{
				{Ecosystem: tc.wantEco, Name: "bash", Version: "5.2.15-2+b7"},
				{Ecosystem: tc.wantEco, Name: "openssl", Version: "3.0.11-1~deb12u2"},
				{Ecosystem: tc.wantEco, Name: "zlib", Version: "1:1.2.13.dfsg-1"},
			}
			if len(proj.Rows) != len(wantRows) {
				t.Fatalf("%s %s: got %d rows %+v, want %+v", tc.id, tc.ver, len(proj.Rows), proj.Rows, wantRows)
			}
			for i := range wantRows {
				if proj.Rows[i] != wantRows[i] {
					t.Fatalf("%s %s: row[%d]=%+v, want %+v", tc.id, tc.ver, i, proj.Rows[i], wantRows[i])
				}
			}
		})
	}
}
