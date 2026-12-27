package container

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type tarEntry struct {
	name string
	body []byte
}

func makeOrderedTar(t *testing.T, entries []tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		hdr := &tar.Header{
			Name:     e.name,
			Mode:     0o644,
			Size:     int64(len(e.body)),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(e.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func makeTar(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, body := range files {
		hdr := &tar.Header{
			Name:     name,
			Mode:     0o644,
			Size:     int64(len(body)),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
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

func gzipBytes(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

const sampleAlpineOSRelease = "NAME=\"Alpine Linux\"\nID=alpine\nVERSION_ID=3.22.1\n"

const sampleAlpineAPKDB = `C:Q1abc=
P:libssl3
V:3.5.0-r0
o:openssl

C:Q1def=
P:openssl
V:3.5.0-r0
o:openssl

C:Q1ghi=
P:custom-no-origin
V:1.0.0-r0
`

func TestScanExportTarAlpine322(t *testing.T) {
	raw := makeTar(t, map[string][]byte{
		"etc/os-release":       []byte(sampleAlpineOSRelease),
		"lib/apk/db/installed": []byte(sampleAlpineAPKDB),
		"app/secret.env":       []byte("API_KEY=do-not-leak"),
	})
	res, err := ScanExportTar(bytes.NewReader(raw), []string{"/data"}, Options{})
	if err != nil {
		t.Fatalf("ScanExportTar: %v", err)
	}
	if res.Kind != "container" || res.System != "alpine 3.22.1" || res.ComponentCount != 3 {
		t.Fatalf("unexpected result: kind=%q system=%q count=%d", res.Kind, res.System, res.ComponentCount)
	}
	if len(res.ExcludedMounts) != 1 || res.ExcludedMounts[0] != "/data" {
		t.Fatalf("excluded mounts=%v, want [/data]", res.ExcludedMounts)
	}
	cdx := string(res.CycloneDX)
	if strings.Contains(cdx, "do-not-leak") {
		t.Fatal("secret env leaked into CycloneDX")
	}
	if !strings.Contains(cdx, `"patchkeep:source:kind"`) || !strings.Contains(cdx, `"image-inferred"`) {
		t.Fatalf("missing expected provenance properties in CycloneDX:\n%s", cdx)
	}
	if !strings.Contains(cdx, `pkg:apk/alpine/openssl@3.5.0-r0?distro=alpine-3.22`) {
		t.Fatalf("missing openssl purl in CycloneDX:\n%s", cdx)
	}
}

func TestScanExportTarMountShadowsAPKDB(t *testing.T) {
	raw := makeTar(t, map[string][]byte{
		"etc/os-release":       []byte(sampleAlpineOSRelease),
		"lib/apk/db/installed": []byte(sampleAlpineAPKDB),
	})
	_, err := ScanExportTar(bytes.NewReader(raw), []string{"/lib/apk/db"}, Options{})
	if !errors.Is(err, ErrMountedPackageDB) {
		t.Fatalf("expected ErrMountedPackageDB when /lib/apk/db is mounted, got %v", err)
	}
}

func TestScanExportTarStreamBudgetOverflowBeforeDB(t *testing.T) {
	// Build a tar with an oversized unrelated entry BEFORE /lib/apk/db/installed.
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	bigPayload := bytes.Repeat([]byte("A"), 4096)
	for _, entry := range []struct {
		name string
		body []byte
	}{
		{"usr/share/big-unrelated.bin", bigPayload},
		{"etc/os-release", []byte(sampleAlpineOSRelease)},
		{"lib/apk/db/installed", []byte(sampleAlpineAPKDB)},
	} {
		if err := tw.WriteHeader(&tar.Header{
			Name: entry.name, Mode: 0o644, Size: int64(len(entry.body)), Typeflag: tar.TypeReg,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(entry.body); err != nil {
			t.Fatal(err)
		}
	}
	_ = tw.Close()

	_, err := ScanExportTar(bytes.NewReader(buf.Bytes()), nil, Options{MaxStreamBytes: 2048})
	if !errors.Is(err, ErrStreamBudgetExceeded) {
		t.Fatalf("expected ErrStreamBudgetExceeded, got %v", err)
	}
}

func TestExportContainerSingleInspectBindsIDAndCancelsOnOverflow(t *testing.T) {
	dir := t.TempDir()
	logFile := filepath.Join(dir, "docker.log")
	tarFile := filepath.Join(dir, "export.tar")
	raw := makeTar(t, map[string][]byte{
		"etc/os-release":       []byte(sampleAlpineOSRelease),
		"lib/apk/db/installed": []byte(sampleAlpineAPKDB),
	})
	if err := os.WriteFile(tarFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	fullID := "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
	fakeDocker := filepath.Join(dir, "docker")
	script := `#!/bin/sh
echo "$@" >> "` + logFile + `"
if [ "$1" = "inspect" ]; then
  printf '{"Id":"` + fullID + `","Mounts":[{"Destination":"/var/log/app","Source":"/host/secret/logs"}]}\n'
  exit 0
fi
if [ "$1" = "export" ]; then
  if [ "$2" != "` + fullID + `" ]; then
    echo "expected full container ID, got $2" >&2
    exit 1
  fi
  cat "` + tarFile + `"
  exit 0
fi
exit 1
`
	if err := os.WriteFile(fakeDocker, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	res, err := ExportContainer(context.Background(), "web-reusable-name", Options{DockerBin: fakeDocker})
	if err != nil {
		t.Fatalf("ExportContainer: %v", err)
	}
	if res.ComponentCount != 3 || len(res.ExcludedMounts) != 1 || res.ExcludedMounts[0] != "/var/log/app" {
		t.Fatalf("unexpected export result: count=%d mounts=%v", res.ComponentCount, res.ExcludedMounts)
	}
	if strings.Contains(string(res.CycloneDX), "/host/secret/logs") {
		t.Fatal("mount host Source path leaked into CycloneDX")
	}

	logged, _ := os.ReadFile(logFile)
	lines := strings.Split(strings.TrimSpace(string(logged)), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "inspect ") || lines[1] != "export "+fullID {
		t.Fatalf("expected 1 inspect + 1 export by full ID, got:\n%s", string(logged))
	}

	// Overflow test via fake docker export cancels immediately.
	_, err = ExportContainer(context.Background(), "web-reusable-name", Options{
		DockerBin:      fakeDocker,
		MaxStreamBytes: 256,
	})
	if !errors.Is(err, ErrStreamBudgetExceeded) {
		t.Fatalf("expected ErrStreamBudgetExceeded on fake docker export overflow, got %v", err)
	}
}

func TestScanImageTarOCIMultiLayerWhiteout(t *testing.T) {
	layer1 := gzipBytes(t, makeTar(t, map[string][]byte{
		"etc/os-release": []byte(sampleAlpineOSRelease),
		"lib/apk/db/installed": []byte(
			"P:openssl\nV:3.5.0-r0\no:openssl\n\nP:old-removed\nV:1.0.0-r0\no:old-removed\n\n",
		),
	}))
	// Layer 2 puts the replacement installed file BEFORE its .wh.installed marker
	// to prove whiteouts apply only to lower layers regardless of tar entry order.
	layer2 := gzipBytes(t, makeOrderedTar(t, []tarEntry{
		{name: "lib/apk/db/installed", body: []byte("P:openssl\nV:3.5.4-r0\no:openssl\n\n")},
		{name: "lib/apk/db/.wh.installed", body: []byte{}},
	}))

	shaHex := func(b []byte) string {
		s := sha256.Sum256(b)
		return hex.EncodeToString(s[:])
	}
	l1Hex, l2Hex := shaHex(layer1), shaHex(layer2)
	manifestBytes, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"layers": []map[string]string{
			{"digest": "sha256:" + l1Hex},
			{"digest": "sha256:" + l2Hex},
		},
	})
	manHex := shaHex(manifestBytes)
	indexBytes, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"manifests":     []map[string]string{{"digest": "sha256:" + manHex}},
	})

	ociTar := makeTar(t, map[string][]byte{
		"index.json":             indexBytes,
		"blobs/sha256/" + manHex: manifestBytes,
		"blobs/sha256/" + l1Hex:  layer1,
		"blobs/sha256/" + l2Hex:  layer2,
	})

	res, err := ScanImageTar(bytes.NewReader(ociTar), Options{})
	if err != nil {
		t.Fatalf("ScanImageTar OCI: %v", err)
	}
	if res.Kind != "image" || res.ComponentCount != 1 {
		t.Fatalf("unexpected OCI result: kind=%q count=%d\n%s", res.Kind, res.ComponentCount, string(res.CycloneDX))
	}
	cdx := string(res.CycloneDX)
	if !strings.Contains(cdx, "3.5.4-r0") || strings.Contains(cdx, "3.5.0-r0") || strings.Contains(cdx, "old-removed") {
		t.Fatalf("whiteout/upgrade not applied cleanly:\n%s", cdx)
	}
}

func TestScanImageTarDockerV1AndDistroless(t *testing.T) {
	layer := makeTar(t, map[string][]byte{
		"etc/os-release": []byte("ID=debian\nVERSION_ID=\"12\"\n"),
		"var/lib/dpkg/status.d/openssl": []byte(
			"Package: libssl3\nSource: openssl (3.0.11-1~deb12u2)\nVersion: 3.0.11-1~deb12u2\nStatus: install ok installed\n",
		),
	})
	manifestBytes, _ := json.Marshal([]map[string]any{
		{"Layers": []string{"layer1/layer.tar"}},
	})
	dockerTar := makeTar(t, map[string][]byte{
		"manifest.json":    manifestBytes,
		"layer1/layer.tar": layer,
	})

	res, err := ScanImageTar(bytes.NewReader(dockerTar), Options{})
	if err != nil {
		t.Fatalf("ScanImageTar Docker v1 distroless: %v", err)
	}
	if res.Kind != "image" || res.System != "debian 12" || res.ComponentCount != 1 {
		t.Fatalf("unexpected distroless result: kind=%q system=%q count=%d", res.Kind, res.System, res.ComponentCount)
	}
	if !strings.Contains(string(res.CycloneDX), "pkg:deb/debian/libssl3@3.0.11-1~deb12u2?distro=debian-12&upstream=openssl%403.0.11-1~deb12u2") {
		t.Fatalf("missing distroless deb purl:\n%s", string(res.CycloneDX))
	}
}

func TestParseOversizedLineReturnsError(t *testing.T) {
	hugeLine := append([]byte("P:openssl\nV:3.5.0-r0\no:openssl\nD:"), bytes.Repeat([]byte("x"), 5*1024*1024)...)
	if _, err := parseAPKInstalled(hugeLine, "3.22.0"); err == nil {
		t.Fatal("expected error for oversized line in APK DB")
	}
	hugeDeb := append([]byte("Package: libssl3\nVersion: 3.0.11-1~deb12u2\nDescription: "), bytes.Repeat([]byte("x"), 5*1024*1024)...)
	if _, err := parseDPKGStatus(hugeDeb, "debian", "12"); err == nil {
		t.Fatal("expected error for oversized line in DPKG status")
	}
}

func TestScanExportTarDebianShadowedStatusWithSurvivingStatusD(t *testing.T) {
	raw := makeTar(t, map[string][]byte{
		"etc/os-release":                []byte("ID=debian\nVERSION_ID=\"12\"\n"),
		"var/lib/dpkg/status":           []byte("Package: openssl\nVersion: 3.0.11-1~deb12u2\nStatus: install ok installed\n"),
		"var/lib/dpkg/status.d/libssl3": []byte("Package: libssl3\nVersion: 3.0.11-1~deb12u2\nStatus: install ok installed\n"),
	})
	// Mounting over /var/lib/dpkg/status shadows the main DB; even though status.d/libssl3
	// survives outside that mount, the scanner must refuse with ErrMountedPackageDB.
	_, err := ScanExportTar(bytes.NewReader(raw), []string{"/var/lib/dpkg/status"}, Options{})
	if !errors.Is(err, ErrMountedPackageDB) {
		t.Fatalf("expected ErrMountedPackageDB when /var/lib/dpkg/status is shadowed, got %v", err)
	}
}

func TestExportContainerEarlyFileSizeErrorDoesNotHang(t *testing.T) {
	dir := t.TempDir()
	tarFile := filepath.Join(dir, "big-os-release.tar")
	raw := makeOrderedTar(t, []tarEntry{
		{name: "etc/os-release", body: bytes.Repeat([]byte("A"), 2048)},
		{name: "lib/apk/db/installed", body: []byte(sampleAlpineAPKDB)},
	})
	if err := os.WriteFile(tarFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	fullID := "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	fakeDocker := filepath.Join(dir, "docker")
	// After emitting the tar with an oversized /etc/os-release, keep streaming
	// zeros until killed to verify ExportContainer cancels the child immediately.
	script := `#!/bin/sh
if [ "$1" = "inspect" ]; then
  printf '{"Id":"` + fullID + `","Mounts":[]}\n'
  exit 0
fi
if [ "$1" = "export" ]; then
  cat "` + tarFile + `"
  exec dd if=/dev/zero bs=65536 2>/dev/null
fi
exit 1
`
	if err := os.WriteFile(fakeDocker, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := ExportContainer(ctx, "hang-test", Options{
		DockerBin:    fakeDocker,
		MaxFileBytes: 512,
	})
	if err == nil {
		t.Fatal("expected error for oversized /etc/os-release")
	}
	if ctx.Err() != nil {
		t.Fatalf("ExportContainer hung until timeout: %v", err)
	}
}

func TestScanImageTarUpperLayerSymlinkReplacementRefused(t *testing.T) {
	layer1 := gzipBytes(t, makeTar(t, map[string][]byte{
		"etc/os-release":       []byte(sampleAlpineOSRelease),
		"lib/apk/db/installed": []byte("P:openssl\nV:3.5.0-r0\no:openssl\n\n"),
	}))
	// Layer 2 replaces lib/apk/db/installed with a symlink.
	var l2Buf bytes.Buffer
	tw := tar.NewWriter(&l2Buf)
	if err := tw.WriteHeader(&tar.Header{
		Name:     "lib/apk/db/installed",
		Mode:     0o777,
		Typeflag: tar.TypeSymlink,
		Linkname: "/opt/other/installed",
	}); err != nil {
		t.Fatal(err)
	}
	_ = tw.Close()
	layer2 := gzipBytes(t, l2Buf.Bytes())

	shaHex := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	l1Hex, l2Hex := shaHex(layer1), shaHex(layer2)
	manBytes, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"layers":        []map[string]string{{"digest": "sha256:" + l1Hex}, {"digest": "sha256:" + l2Hex}},
	})
	manHex := shaHex(manBytes)
	idxBytes, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"manifests":     []map[string]string{{"digest": "sha256:" + manHex}},
	})
	ociTar := makeTar(t, map[string][]byte{
		"index.json":             idxBytes,
		"blobs/sha256/" + manHex: manBytes,
		"blobs/sha256/" + l1Hex:  layer1,
		"blobs/sha256/" + l2Hex:  layer2,
	})

	_, err := ScanImageTar(bytes.NewReader(ociTar), Options{})
	if !errors.Is(err, ErrUnsupportedLinkReplacement) {
		t.Fatalf("expected ErrUnsupportedLinkReplacement when upper layer symlinks installed DB, got %v", err)
	}
}

func TestScanExportTarMissingMountedStatusDRefused(t *testing.T) {
	raw := makeTar(t, map[string][]byte{
		"etc/os-release":      []byte("ID=debian\nVERSION_ID=\"12\"\n"),
		"var/lib/dpkg/status": []byte("Package: openssl\nVersion: 3.0.11-1~deb12u2\nStatus: install ok installed\n"),
	})
	// Mount at /var/lib/dpkg/status.d with no entries under status.d in tar must still refuse.
	_, err := ScanExportTar(bytes.NewReader(raw), []string{"/var/lib/dpkg/status.d"}, Options{})
	if !errors.Is(err, ErrMountedPackageDB) {
		t.Fatalf("expected ErrMountedPackageDB when /var/lib/dpkg/status.d is mounted, got %v", err)
	}
}

func TestScanImageTarTruncatedAndCorruptGzipLayerRefused(t *testing.T) {
	rawLayer := makeTar(t, map[string][]byte{
		"etc/os-release":       []byte(sampleAlpineOSRelease),
		"lib/apk/db/installed": []byte("P:openssl\nV:3.5.0-r0\no:openssl\n\n"),
	})
	validGz := gzipBytes(t, rawLayer)

	buildOCI := func(layer []byte) []byte {
		shaHex := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
		lHex := shaHex(layer)
		manBytes, _ := json.Marshal(map[string]any{
			"schemaVersion": 2,
			"layers":        []map[string]string{{"digest": "sha256:" + lHex}},
		})
		manHex := shaHex(manBytes)
		idxBytes, _ := json.Marshal(map[string]any{
			"schemaVersion": 2,
			"manifests":     []map[string]string{{"digest": "sha256:" + manHex}},
		})
		return makeTar(t, map[string][]byte{
			"index.json":             idxBytes,
			"blobs/sha256/" + manHex: manBytes,
			"blobs/sha256/" + lHex:   layer,
		})
	}

	// (a) Truncated gzip layer (last 8-byte CRC32+ISIZE trailer removed).
	truncGz := validGz[:len(validGz)-8]
	if _, err := ScanImageTar(bytes.NewReader(buildOCI(truncGz)), Options{}); err == nil {
		t.Fatal("expected error for truncated gzip layer missing trailer")
	}

	// (b) Corrupt gzip trailer CRC32 (flip a bit in the 4-byte CRC32).
	corruptGz := append([]byte(nil), validGz...)
	corruptGz[len(corruptGz)-8] ^= 0xff
	if _, err := ScanImageTar(bytes.NewReader(buildOCI(corruptGz)), Options{}); err == nil {
		t.Fatal("expected checksum error for corrupt gzip layer trailer")
	}
}

func TestScanImageTarStandardOSReleaseSymlink(t *testing.T) {
	var l1Buf bytes.Buffer
	tw := tar.NewWriter(&l1Buf)
	// Standard systemd/Debian layout: /etc/os-release -> ../usr/lib/os-release.
	if err := tw.WriteHeader(&tar.Header{
		Name: "etc/os-release", Mode: 0o777, Typeflag: tar.TypeSymlink, Linkname: "../usr/lib/os-release",
	}); err != nil {
		t.Fatal(err)
	}
	for _, e := range []tarEntry{
		{name: "usr/lib/os-release", body: []byte("ID=debian\nVERSION_ID=\"12\"\n")},
		{name: "var/lib/dpkg/status", body: []byte("Package: libssl3\nSource: openssl (3.0.11-1~deb12u2)\nVersion: 3.0.11-1~deb12u2\nStatus: install ok installed\n")},
	} {
		if err := tw.WriteHeader(&tar.Header{
			Name: e.name, Mode: 0o644, Size: int64(len(e.body)), Typeflag: tar.TypeReg,
		}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write(e.body)
	}
	_ = tw.Close()
	layer1 := gzipBytes(t, l1Buf.Bytes())

	shaHex := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	l1Hex := shaHex(layer1)
	manBytes, _ := json.Marshal(map[string]any{"schemaVersion": 2, "layers": []map[string]string{{"digest": "sha256:" + l1Hex}}})
	manHex := shaHex(manBytes)
	idxBytes, _ := json.Marshal(map[string]any{"schemaVersion": 2, "manifests": []map[string]string{{"digest": "sha256:" + manHex}}})
	ociTar := makeTar(t, map[string][]byte{
		"index.json":             idxBytes,
		"blobs/sha256/" + manHex: manBytes,
		"blobs/sha256/" + l1Hex:  layer1,
	})

	res, err := ScanImageTar(bytes.NewReader(ociTar), Options{})
	if err != nil {
		t.Fatalf("standard /etc/os-release -> ../usr/lib/os-release symlink should succeed, got %v", err)
	}
	if res.System != "debian 12" || res.ComponentCount != 1 {
		t.Fatalf("unexpected result: system=%q count=%d", res.System, res.ComponentCount)
	}
}

func TestScanImageTarDirectoryReplacesMetadataFile(t *testing.T) {
	layer1 := gzipBytes(t, makeTar(t, map[string][]byte{
		"etc/os-release":       []byte(sampleAlpineOSRelease),
		"lib/apk/db/installed": []byte("P:openssl\nV:3.5.0-r0\no:openssl\n\n"),
	}))
	// Layer 2 replaces lib/apk/db/installed with a directory entry.
	var l2Buf bytes.Buffer
	tw := tar.NewWriter(&l2Buf)
	if err := tw.WriteHeader(&tar.Header{
		Name: "lib/apk/db/installed/", Mode: 0o755, Typeflag: tar.TypeDir,
	}); err != nil {
		t.Fatal(err)
	}
	_ = tw.Close()
	layer2 := gzipBytes(t, l2Buf.Bytes())

	shaHex := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	l1Hex, l2Hex := shaHex(layer1), shaHex(layer2)
	manBytes, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"layers":        []map[string]string{{"digest": "sha256:" + l1Hex}, {"digest": "sha256:" + l2Hex}},
	})
	manHex := shaHex(manBytes)
	idxBytes, _ := json.Marshal(map[string]any{"schemaVersion": 2, "manifests": []map[string]string{{"digest": "sha256:" + manHex}}})
	ociTar := makeTar(t, map[string][]byte{
		"index.json":             idxBytes,
		"blobs/sha256/" + manHex: manBytes,
		"blobs/sha256/" + l1Hex:  layer1,
		"blobs/sha256/" + l2Hex:  layer2,
	})

	if _, err := ScanImageTar(bytes.NewReader(ociTar), Options{}); !errors.Is(err, ErrUnsupportedDistro) {
		t.Fatalf("expected ErrUnsupportedDistro when directory replaces /lib/apk/db/installed, got %v", err)
	}
}

func TestScanImageTarDebianMergedUsr(t *testing.T) {
	var l1Buf bytes.Buffer
	tw := tar.NewWriter(&l1Buf)
	// Debian 12 bookworm merged-/usr layout: /lib -> usr/lib and /etc/os-release -> ../usr/lib/os-release.
	for _, link := range []struct{ name, target string }{
		{"lib", "usr/lib"},
		{"etc/os-release", "../usr/lib/os-release"},
	} {
		if err := tw.WriteHeader(&tar.Header{
			Name: link.name, Mode: 0o777, Typeflag: tar.TypeSymlink, Linkname: link.target,
		}); err != nil {
			t.Fatal(err)
		}
	}
	for _, e := range []tarEntry{
		{name: "usr/lib/os-release", body: []byte("ID=debian\nVERSION_ID=\"12\"\n")},
		{name: "var/lib/dpkg/status", body: []byte("Package: libssl3\nSource: openssl (3.0.11-1~deb12u2)\nVersion: 3.0.11-1~deb12u2\nStatus: install ok installed\n")},
	} {
		if err := tw.WriteHeader(&tar.Header{
			Name: e.name, Mode: 0o644, Size: int64(len(e.body)), Typeflag: tar.TypeReg,
		}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write(e.body)
	}
	_ = tw.Close()
	layer1 := gzipBytes(t, l1Buf.Bytes())

	shaHex := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	l1Hex := shaHex(layer1)
	manBytes, _ := json.Marshal(map[string]any{"schemaVersion": 2, "layers": []map[string]string{{"digest": "sha256:" + l1Hex}}})
	manHex := shaHex(manBytes)
	idxBytes, _ := json.Marshal(map[string]any{"schemaVersion": 2, "manifests": []map[string]string{{"digest": "sha256:" + manHex}}})
	ociTar := makeTar(t, map[string][]byte{
		"index.json":             idxBytes,
		"blobs/sha256/" + manHex: manBytes,
		"blobs/sha256/" + l1Hex:  layer1,
	})

	res, err := ScanImageTar(bytes.NewReader(ociTar), Options{})
	if err != nil {
		t.Fatalf("Debian 12 merged-/usr image should succeed, got %v", err)
	}
	if res.System != "debian 12" || res.ComponentCount != 1 {
		t.Fatalf("unexpected merged-/usr result: system=%q count=%d", res.System, res.ComponentCount)
	}
}

func makeOCITarFromLayer(t *testing.T, layerFiles map[string][]byte) []byte {
	t.Helper()
	layerGz := gzipBytes(t, makeTar(t, layerFiles))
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
	return makeTar(t, map[string][]byte{
		"index.json":             idxBytes,
		"blobs/sha256/" + manHex: manBytes,
		"blobs/sha256/" + lHex:   layerGz,
	})
}

func TestScanMultiDistroAlpineReleases(t *testing.T) {
	apkDB := []byte("P:libssl3\nV:3.5.1-r0\no:openssl\n\nP:busybox\nV:1.37.0-r0\no:busybox\n\n")
	for _, tc := range []struct {
		versionID  string
		wantDistro string
	}{
		{"3.22.1", "alpine-3.22"},
		{"3.23.0", "alpine-3.23"},
		{"3.24.2", "alpine-3.24"},
		{"3.25.0", "alpine-3.25"},
		{"3.21.3", "alpine-3.21"},
		{"edge", "alpine-edge"},
	} {
		t.Run("alpine-"+tc.versionID, func(t *testing.T) {
			files := map[string][]byte{
				"etc/os-release":       []byte("NAME=\"Alpine Linux\"\nID=alpine\nVERSION_ID=" + tc.versionID + "\n"),
				"lib/apk/db/installed": apkDB,
			}
			// 1. Live container export tar.
			expRes, err := ScanExportTar(bytes.NewReader(makeTar(t, files)), nil, Options{})
			if err != nil {
				t.Fatalf("ScanExportTar(%s): %v", tc.versionID, err)
			}
			// 2. Saved OCI image tar.
			imgRes, err := ScanImageTar(bytes.NewReader(makeOCITarFromLayer(t, files)), Options{})
			if err != nil {
				t.Fatalf("ScanImageTar(%s): %v", tc.versionID, err)
			}
			for _, res := range []*Result{expRes, imgRes} {
				if res.System != "alpine "+tc.versionID || res.ComponentCount != 2 {
					t.Fatalf("kind=%s: got system=%q count=%d", res.Kind, res.System, res.ComponentCount)
				}
				cdx := string(res.CycloneDX)
				wantPurl := "pkg:apk/alpine/libssl3@3.5.1-r0?distro=" + tc.wantDistro + "&upstream=openssl"
				if !strings.Contains(cdx, wantPurl) {
					t.Fatalf("kind=%s: missing %q in CycloneDX:\n%s", res.Kind, wantPurl, cdx)
				}
				if !strings.Contains(cdx, `"patchkeep:apk:origin"`) || !strings.Contains(cdx, `"image-inferred"`) {
					t.Fatalf("kind=%s: missing patchkeep:apk:origin=image-inferred:\n%s", res.Kind, cdx)
				}
			}
		})
	}
}

func TestScanMultiDistroUbuntuAndDebianDPKG(t *testing.T) {
	const dpkgStatus = `Package: libssl3
Status: install ok installed
Source: openssl (3.0.11-1~deb12u2)
Version: 3.0.11-1~deb12u2+b1

Package: zlib1g
Status: install ok installed
Source: zlib
Version: 1:1.2.13.dfsg-1

Package: bash
Status: hold ok installed
Version: 5.2.15-2+b7

Package: pending-removal-still-installed
Status: deinstall ok installed
Version: 1.5-1

Package: pending-purge-still-installed
Status: purge ok installed
Version: 1.6-1

Package: removed-config-only
Status: deinstall ok config-files
Version: 1.0-1

Package: broken-half-installed
Status: install ok half-installed
Version: 2.0-1

Package: reinstreq-half-installed
Status: install reinstreq half-installed
Version: 2.1-1

Package: deinstall-half-installed
Status: deinstall ok half-installed
Version: 2.2-1

Package: purged-pkg
Status: purge ok not-installed
Version: 3.0-1

Package: unpacked-only
Status: install ok unpacked
Version: 4.0-1
`

	for _, tc := range []struct {
		id         string
		versionID  string
		wantDistro string
	}{
		{"ubuntu", "20.04", "ubuntu-20.04"},
		{"ubuntu", "22.04", "ubuntu-22.04"},
		{"ubuntu", "24.04", "ubuntu-24.04"},
		{"ubuntu", "26.04", "ubuntu-26.04"},
		{"debian", "12", "debian-12"},
		{"debian", "12.8", "debian-12"},
		{"debian", "13", "debian-13"},
	} {
		t.Run(tc.id+"-"+tc.versionID, func(t *testing.T) {
			files := map[string][]byte{
				"etc/os-release":      []byte("ID=" + tc.id + "\nVERSION_ID=\"" + tc.versionID + "\"\n"),
				"var/lib/dpkg/status": []byte(dpkgStatus),
			}
			expRes, err := ScanExportTar(bytes.NewReader(makeTar(t, files)), []string{"/data"}, Options{})
			if err != nil {
				t.Fatalf("ScanExportTar(%s %s): %v", tc.id, tc.versionID, err)
			}
			imgRes, err := ScanImageTar(bytes.NewReader(makeOCITarFromLayer(t, files)), Options{})
			if err != nil {
				t.Fatalf("ScanImageTar(%s %s): %v", tc.id, tc.versionID, err)
			}
			for _, res := range []*Result{expRes, imgRes} {
				if res.System != tc.id+" "+tc.versionID {
					t.Fatalf("kind=%s: system=%q, want %q", res.Kind, res.System, tc.id+" "+tc.versionID)
				}
				if res.ComponentCount != 5 {
					t.Fatalf("kind=%s: count=%d, want 5 (all actual-state installed stanzas):\n%s", res.Kind, res.ComponentCount, string(res.CycloneDX))
				}
				cdx := string(res.CycloneDX)
				for _, want := range []string{
					"pkg:deb/" + tc.id + "/libssl3@3.0.11-1~deb12u2+b1?distro=" + tc.wantDistro + "&upstream=openssl%403.0.11-1~deb12u2",
					"pkg:deb/" + tc.id + "/zlib1g@1:1.2.13.dfsg-1?distro=" + tc.wantDistro + "&upstream=zlib",
					"pkg:deb/" + tc.id + "/bash@5.2.15-2+b7?distro=" + tc.wantDistro + "&upstream=bash",
					"pkg:deb/" + tc.id + "/pending-removal-still-installed@1.5-1?distro=" + tc.wantDistro + "&upstream=pending-removal-still-installed",
					"pkg:deb/" + tc.id + "/pending-purge-still-installed@1.6-1?distro=" + tc.wantDistro + "&upstream=pending-purge-still-installed",
					`"name": "patchkeep:deb:origin"`,
					`"value": "image-inferred"`,
				} {
					if !strings.Contains(cdx, want) {
						t.Fatalf("kind=%s: missing %q in CycloneDX:\n%s", res.Kind, want, cdx)
					}
				}
				for _, forbidden := range []string{
					"removed-config-only",
					"broken-half-installed",
					"reinstreq-half-installed",
					"deinstall-half-installed",
					"purged-pkg",
					"unpacked-only",
					`"value": "distribution"`,
				} {
					if strings.Contains(cdx, forbidden) {
						t.Fatalf("kind=%s: forbidden %q appeared in CycloneDX:\n%s", res.Kind, forbidden, cdx)
					}
				}
			}
		})
	}
}

func TestScanExportTarMountShadowsDPKGAndUsrLibOSRelease(t *testing.T) {
	ubuntuTar := makeTar(t, map[string][]byte{
		"usr/lib/os-release":  []byte("ID=ubuntu\nVERSION_ID=\"24.04\"\n"),
		"var/lib/dpkg/status": []byte("Package: bash\nStatus: install ok installed\nVersion: 5.2.21-2ubuntu4\n"),
	})
	if _, err := ScanExportTar(bytes.NewReader(ubuntuTar), []string{"/var/lib/dpkg"}, Options{}); !errors.Is(err, ErrMountedPackageDB) {
		t.Fatalf("expected ErrMountedPackageDB when /var/lib/dpkg is mounted, got %v", err)
	}
	if _, err := ScanExportTar(bytes.NewReader(ubuntuTar), []string{"/usr/lib/os-release"}, Options{}); !errors.Is(err, ErrMountedPackageDB) {
		t.Fatalf("expected ErrMountedPackageDB when /usr/lib/os-release is mounted without /etc/os-release, got %v", err)
	}
}
