package container

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os/exec"
	"strings"
	"testing"
)

func buildTestRPMHeader(name, ver, rel string, epoch uint32, vendor string) []byte {
	type entry struct {
		tag uint32
		typ uint32
		val []byte
	}
	var entries []entry
	addStr := func(tag uint32, s string) {
		entries = append(entries, entry{tag: tag, typ: rpmTypeString, val: append([]byte(s), 0)})
	}
	addStr(rpmTagName, name)
	addStr(rpmTagVersion, ver)
	addStr(rpmTagRelease, rel)
	if epoch > 0 {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], epoch)
		entries = append(entries, entry{tag: rpmTagEpoch, typ: rpmTypeInt32, val: b[:]})
	}
	if vendor != "" {
		addStr(rpmTagVendor, vendor)
	}

	var store bytes.Buffer
	var idx bytes.Buffer
	for _, e := range entries {
		if e.typ == rpmTypeInt32 {
			for store.Len()%4 != 0 {
				store.WriteByte(0)
			}
		}
		off := uint32(store.Len())
		store.Write(e.val)
		binary.Write(&idx, binary.BigEndian, e.tag)
		binary.Write(&idx, binary.BigEndian, e.typ)
		binary.Write(&idx, binary.BigEndian, off)
		binary.Write(&idx, binary.BigEndian, uint32(1))
	}
	var out bytes.Buffer
	binary.Write(&out, binary.BigEndian, uint32(len(entries)))
	binary.Write(&out, binary.BigEndian, uint32(store.Len()))
	out.Write(idx.Bytes())
	out.Write(store.Bytes())
	return out.Bytes()
}

func buildTestRPMDBSQLite(t *testing.T, blobs [][]byte) []byte {
	t.Helper()
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 required to generate SQLite test fixture")
	}
	var hexBlobs []string
	for _, b := range blobs {
		hexBlobs = append(hexBlobs, binaryHex(b))
	}
	script := `
import sqlite3, sys, tempfile, pathlib
p = pathlib.Path(tempfile.mkdtemp()) / "rpmdb.sqlite"
con = sqlite3.connect(p)
con.execute("CREATE TABLE Packages(hnum INTEGER PRIMARY KEY AUTOINCREMENT, blob BLOB NOT NULL)")
for h in sys.argv[1:]:
    con.execute("INSERT INTO Packages(blob) VALUES (?)", (bytes.fromhex(h),))
con.commit()
con.close()
sys.stdout.buffer.write(p.read_bytes())
`
	args := append([]string{"-c", script}, hexBlobs...)
	out, err := exec.Command(py, args...).Output()
	if err != nil {
		t.Fatalf("python3 build rpmdb.sqlite: %v", err)
	}
	return out
}

func binaryHex(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, c := range b {
		out[i*2] = digits[c>>4]
		out[i*2+1] = digits[c&0x0f]
	}
	return string(out)
}

func TestScanImageTarRPMDB(t *testing.T) {
	cases := []struct {
		name       string
		osID       string
		versionID  string
		dbPath     string
		ownVendor  string
		wantDistro string
	}{
		{"rhel10", "rhel", "10.1", "/var/lib/rpm/rpmdb.sqlite", "Red Hat, Inc.", "rhel-10"},
		{"rocky9", "rocky", "9.5", "/var/lib/rpm/rpmdb.sqlite", "Rocky Enterprise Software Foundation", "rocky-9"},
		{"alma10", "almalinux", "10.0", "/var/lib/rpm/rpmdb.sqlite", "AlmaLinux", "alma-10"},
		{"opensuse16", "opensuse-leap", "16.0", "/usr/lib/sysimage/rpm/rpmdb.sqlite", "openSUSE", "opensuse-16.0"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			blobs := [][]byte{
				buildTestRPMHeader("rv", "6.12.0", "264.15.1.el10_3", 0, tc.ownVendor),
				buildTestRPMHeader("vim", "9.1.0", "1.el10", 2, tc.ownVendor),
				buildTestRPMHeader("thirdparty", "1.0.0", "1", 0, "Some Third Party Corp"),
				buildTestRPMHeader("novendor", "1.0.0", "1", 0, ""),
				buildTestRPMHeader("gpg-pubkey", "abcdef", "123456", 0, tc.ownVendor),
			}
			dbBytes := buildTestRPMDBSQLite(t, blobs)
			tarBytes := makeOCITarFromLayer(t, map[string][]byte{
				"etc/os-release":                   []byte("ID=" + tc.osID + "\nVERSION_ID=\"" + tc.versionID + "\"\n"),
				strings.TrimPrefix(tc.dbPath, "/"): dbBytes,
			})
			res, err := ScanImageTar(bytes.NewReader(tarBytes), Options{})
			if err != nil {
				t.Fatalf("ScanImageTar(%s): %v", tc.name, err)
			}
			var bom cdxBOM
			if err := json.Unmarshal(res.CycloneDX, &bom); err != nil {
				t.Fatalf("unmarshal CycloneDX: %v", err)
			}
			if len(bom.Components) != 4 {
				t.Fatalf("components = %d, want 4 (gpg-pubkey skipped): %+v", len(bom.Components), bom.Components)
			}
			byName := map[string]cdxComponent{}
			for _, c := range bom.Components {
				byName[c.Name] = c
			}
			rv := byName["rv"]
			if !strings.Contains(rv.PURL, "distro="+tc.wantDistro) || rv.Properties[0].Value != "distribution" {
				t.Errorf("rv component = %+v, want distro=%s and origin=distribution", rv, tc.wantDistro)
			}
			vim := byName["vim"]
			if !strings.Contains(vim.PURL, "epoch=2") || vim.Properties[0].Value != "distribution" {
				t.Errorf("vim component = %+v, want epoch=2 and origin=distribution", vim)
			}
			if got := byName["thirdparty"].Properties[0].Value; got != "other" {
				t.Errorf("thirdparty origin = %q, want other", got)
			}
			if got := byName["novendor"].Properties[0].Value; got != "unknown" {
				t.Errorf("novendor origin = %q, want unknown", got)
			}
		})
	}
}

func TestParseRPMDBMalformed(t *testing.T) {
	if _, err := parseRPMDB([]byte("not a sqlite file"), "rhel", "10"); err == nil {
		t.Fatal("expected error for non-SQLite input")
	}
	if _, ok := parseRPMHeaderBlob([]byte{0, 0, 0, 1}); ok {
		t.Fatal("expected false for truncated RPM header")
	}
}

func TestParseRPMDBMixedCorruptRefused(t *testing.T) {
	// a mix of valid and malformed RPM blobs must fail closed, never emit a partial inventory.
	blobs := [][]byte{
		buildTestRPMHeader("rv", "6.12.0", "264.15.1.el10_3", 0, "Red Hat, Inc."),
		{0, 0, 0, 1, 0, 0, 0, 1}, // malformed header
	}
	dbBytes := buildTestRPMDBSQLite(t, blobs)
	if _, err := parseRPMDB(dbBytes, "rhel", "10"); err == nil {
		t.Fatal("expected error for mixed valid + malformed RPM records")
	}

	// Missing required release field must also fail closed.
	incomplete := buildTestRPMHeader("rv", "6.12.0", "", 0, "Red Hat, Inc.")
	dbBytes2 := buildTestRPMDBSQLite(t, [][]byte{incomplete})
	if _, err := parseRPMDB(dbBytes2, "rhel", "10"); err == nil {
		t.Fatal("expected error for RPM header missing release")
	}
}

func TestScanImageTarRPMDBUncheckpointedWALRefused(t *testing.T) {
	// an rpmdb.sqlite exported alongside a non-empty -wal file must fail closed.
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 required")
	}
	blobHex := binaryHex(buildTestRPMHeader("rv", "6.12.0", "264.15.1.el10_3", 0, "Red Hat, Inc."))
	script := `
import json, pathlib, sqlite3, sys, tempfile
d = pathlib.Path(tempfile.mkdtemp())
p = d / "rpmdb.sqlite"
con = sqlite3.connect(p)
con.execute("PRAGMA journal_mode=WAL")
con.execute("PRAGMA wal_autocheckpoint=0")
con.execute("CREATE TABLE Packages(hnum INTEGER PRIMARY KEY AUTOINCREMENT, blob BLOB NOT NULL)")
con.execute("INSERT INTO Packages(blob) VALUES (?)", (bytes.fromhex(sys.argv[1]),))
con.commit()
out = {"db": p.read_bytes().hex(), "wal": (d / "rpmdb.sqlite-wal").read_bytes().hex()}
con.close()
print(json.dumps(out))
`
	raw, err := exec.Command(py, "-c", script, blobHex).Output()
	if err != nil {
		t.Fatalf("python3 WAL fixture: %v", err)
	}
	var fx struct {
		DB  string `json:"db"`
		WAL string `json:"wal"`
	}
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatalf("unmarshal WAL fixture: %v", err)
	}
	fromHex := func(s string) []byte {
		out := make([]byte, len(s)/2)
		for i := 0; i < len(out); i++ {
			hi := strings.IndexByte("0123456789abcdef", s[2*i])
			lo := strings.IndexByte("0123456789abcdef", s[2*i+1])
			out[i] = byte(hi<<4 | lo)
		}
		return out
	}
	tarBytes := makeOCITarFromLayer(t, map[string][]byte{
		"etc/os-release":               []byte("ID=rhel\nVERSION_ID=\"10.1\"\n"),
		"var/lib/rpm/rpmdb.sqlite":     fromHex(fx.DB),
		"var/lib/rpm/rpmdb.sqlite-wal": fromHex(fx.WAL),
	})
	if _, err := ScanImageTar(bytes.NewReader(tarBytes), Options{}); err == nil {
		t.Fatal("expected error when rpmdb.sqlite has uncheckpointed -wal sidecar")
	}
}

func TestParseSQLiteRecordOverflow(t *testing.T) {
	// crafted max-uint64 varint serial types must return an error without panicking.
	cases := [][]byte{
		{0x0a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe}, // max even blob serial type
		{0x0a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, // max odd text serial type
	}
	for i, tc := range cases {
		if _, err := parseSQLiteRecord(tc); err == nil {
			t.Errorf("case %d: expected error for crafted overflow varint, got nil", i)
		}
	}
}

func TestParseRPMDBEmptyAndWrongTypeRowsRefused(t *testing.T) {
	// mixed valid + empty BLOB or TEXT row in Packages must fail closed.
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 required")
	}
	goodHex := binaryHex(buildTestRPMHeader("rv", "6.12.0", "264.15.1.el10_3", 0, "Red Hat, Inc."))
	for _, tc := range []struct {
		name string
		sql  string
	}{
		{"empty_blob", "INSERT INTO Packages(blob) VALUES (X'')"},
		{"wrong_type_text", "INSERT INTO Packages(blob) VALUES ('not-a-blob')"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			script := `
import pathlib, sqlite3, sys, tempfile
p = pathlib.Path(tempfile.mkdtemp()) / "rpmdb.sqlite"
con = sqlite3.connect(p)
con.execute("CREATE TABLE Packages(hnum INTEGER PRIMARY KEY AUTOINCREMENT, blob BLOB NOT NULL)")
con.execute("INSERT INTO Packages(blob) VALUES (?)", (bytes.fromhex(sys.argv[1]),))
con.execute(sys.argv[2])
con.commit()
con.close()
sys.stdout.buffer.write(p.read_bytes())
`
			out, err := exec.Command(py, "-c", script, goodHex, tc.sql).Output()
			if err != nil {
				t.Fatalf("python3 build %s: %v", tc.name, err)
			}
			if _, err := parseRPMDB(out, "rhel", "10"); err == nil {
				t.Fatalf("%s: expected error, got nil", tc.name)
			}
		})
	}
}

func TestScanRPMDBLinkedWALRefused(t *testing.T) {
	// hardlinked/symlinked rpmdb.sqlite-wal sidecar must fail closed
	// in both image tar (OCI) and container export tar scans.
	dbBytes := buildTestRPMDBSQLite(t, [][]byte{
		buildTestRPMHeader("rv", "6.12.0", "264.15.1.el10_3", 0, "Red Hat, Inc."),
	})
	var lbuf bytes.Buffer
	tw := tar.NewWriter(&lbuf)
	osRel := []byte("ID=rhel\nVERSION_ID=\"10.1\"\n")
	for _, hdr := range []struct {
		h    tar.Header
		body []byte
	}{
		{tar.Header{Name: "etc/os-release", Mode: 0o644, Size: int64(len(osRel)), Typeflag: tar.TypeReg}, osRel},
		{tar.Header{Name: "var/lib/rpm/rpmdb.sqlite", Mode: 0o644, Size: int64(len(dbBytes)), Typeflag: tar.TypeReg}, dbBytes},
		{tar.Header{Name: "var/lib/rpm/rpmdb.sqlite-wal", Mode: 0o644, Typeflag: tar.TypeLink, Linkname: "var/lib/rpm/rpmdb.sqlite"}, nil},
	} {
		if err := tw.WriteHeader(&hdr.h); err != nil {
			t.Fatal(err)
		}
		if len(hdr.body) > 0 {
			if _, err := tw.Write(hdr.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	layer := lbuf.Bytes()
	// 1. Export tar
	if _, err := ScanExportTar(bytes.NewReader(layer), nil, Options{}); !errors.Is(err, ErrUnsupportedLinkReplacement) {
		t.Fatalf("ScanExportTar hardlinked WAL err = %v, want ErrUnsupportedLinkReplacement", err)
	}
	// 2. OCI image tar
	sum := sha256.Sum256(layer)
	layerHex := hex.EncodeToString(sum[:])
	manifest := `{"schemaVersion":2,"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"sha256:` + layerHex + `"}]}`
	mSum := sha256.Sum256([]byte(manifest))
	mHex := hex.EncodeToString(mSum[:])
	index := `{"schemaVersion":2,"manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:` + mHex + `"}]}`
	ociTar := makeTar(t, map[string][]byte{
		"oci-layout":               []byte(`{"imageLayoutVersion":"1.0.0"}`),
		"index.json":               []byte(index),
		"blobs/sha256/" + mHex:     []byte(manifest),
		"blobs/sha256/" + layerHex: layer,
	})
	if _, err := ScanImageTar(bytes.NewReader(ociTar), Options{}); !errors.Is(err, ErrUnsupportedLinkReplacement) {
		t.Fatalf("ScanImageTar hardlinked WAL err = %v, want ErrUnsupportedLinkReplacement", err)
	}
}
