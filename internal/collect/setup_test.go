package collect

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testCA(t *testing.T) string {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "inbound.test"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// TestSetup: . A setup file becomes the source's folder with
// three private files and is removed; a second one for the same source
// replaces token and CA and keeps the owner's config; another source's, a
// bad folder name or an unknown field is refused with nothing written.
func TestSetup(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	ca := testCA(t)
	write := func(name string, v map[string]any) string {
		p := filepath.Join(t.TempDir(), name)
		b, _ := json.Marshal(v)
		os.WriteFile(p, b, 0o644)
		return p
	}
	file := func(token, source, folder string) map[string]any {
		return map[string]any{"patchkeep_setup": 1, "folder": folder, "source": source, "url": "https://inbound.test:8443", "token": token, "ca_pem": ca}
	}
	src := "00000000-0000-4000-8000-00000000aa01"
	tok1 := strings.Repeat("A", 43)
	f := write("patkp-setup-web.json", file(tok1, src, "web"))
	var out bytes.Buffer
	if err := Run(context.Background(), []string{"--setup", f}, &out); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(home, ".patkp", "web")
	if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatal("folder mode", err)
	}
	for _, name := range []string{SetupConfig, SetupToken, SetupCA} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatal(name, err)
		}
	}
	helperBin := filepath.Join(home, ".patkp", "bin", "patkp-inventory.sh")
	if hinfo, err := os.Stat(helperBin); err != nil || hinfo.Mode()&0o100 == 0 {
		t.Fatalf("expected setup to materialize %s (executable): mode=%v err=%v", helperBin, hinfo, err)
	}
	if !strings.Contains(out.String(), "patkp-inventory.sh") {
		t.Fatalf("expected setup output to mention materialized helper: %s", out.String())
	}
	if _, err := os.Stat(f); !os.IsNotExist(err) {
		t.Fatal("setup file kept")
	}
	if strings.Contains(out.String(), tok1) {
		t.Fatal("token printed")
	}
	cfg, err := loadConfig(filepath.Join(dir, SetupConfig))
	if err != nil || cfg.Source != src || cfg.URL != "https://inbound.test:8443" {
		t.Fatal("config", cfg, err)
	}
	if tk, err := readToken(cfg.Token); err != nil || tk != tok1 {
		t.Fatal("token file", err)
	}
	// The owner edits the config; a rotated token keeps the edit.
	edited := strings.Replace(string(must(os.ReadFile(filepath.Join(dir, SetupConfig)))), `"private_patterns": []`, `"private_patterns": ["@acme/*"]`, 1)
	os.WriteFile(filepath.Join(dir, SetupConfig), []byte(edited), 0o600)
	tok2 := strings.Repeat("B", 43)
	out.Reset()
	if err := Run(context.Background(), []string{"--setup", write("again.json", file(tok2, src, "web"))}, &out); err != nil {
		t.Fatal(err)
	}
	cfg, _ = loadConfig(filepath.Join(dir, SetupConfig))
	if tk, _ := readToken(cfg.Token); tk != tok2 || len(cfg.Private) != 1 || !strings.Contains(out.String(), "kept your source.json") {
		t.Fatal("rotation setup", cfg, out.String())
	}
	// Refusals write nothing.
	other := write("other.json", file(strings.Repeat("C", 43), "00000000-0000-4000-8000-00000000aa02", "web"))
	if err := Run(context.Background(), []string{"--setup", other}, &out); !errors.Is(err, errSetupOther) || !strings.Contains(err.Error(), "Commands that name this folder would send to") {
		t.Fatal("another source", err)
	}
	if tk, _ := readToken(cfg.Token); tk != tok2 {
		t.Fatal("token replaced by a refused setup")
	}
	bad := []map[string]any{file(tok1, src, "../x"), file(tok1, src, "bin"), file(tok1, src, "Web"), file("short", src, "x"),
		file(tok1, "nope", "x"), func() map[string]any { m := file(tok1, src, "x"); m["url"] = "http://inbound.test"; return m }(),
		func() map[string]any { m := file(tok1, src, "x"); m["ca_pem"] = "not a cert"; return m }(),
		func() map[string]any { m := file(tok1, src, "x"); m["extra"] = 1; return m }(),
		func() map[string]any { m := file(tok1, src, "x"); m["patchkeep_setup"] = 2; return m }()}
	for i, m := range bad {
		p := write("bad.json", m)
		if err := Run(context.Background(), []string{"--setup", p}, &out); err != errSetupFile {
			t.Fatal("bad setup", i, err)
		}
		if _, err := os.Stat(p); err != nil {
			t.Fatal("refused setup file removed", i)
		}
	}
	if _, err := os.Stat(filepath.Join(home, ".patkp", "x")); !os.IsNotExist(err) {
		t.Fatal("folder made for a refused setup")
	}
	// --dir names the folder; a group-readable one is refused.
	custom := filepath.Join(t.TempDir(), "elsewhere")
	if err := Run(context.Background(), []string{"--setup", write("d.json", file(tok1, src, "web")), "--dir", custom}, &out); err != nil {
		t.Fatal("--dir", err)
	}
	open := filepath.Join(t.TempDir(), "open")
	os.Mkdir(open, 0o755)
	if err := Run(context.Background(), []string{"--setup", write("e.json", file(tok1, src, "web")), "--dir", open}, &out); err != errSetupDir {
		t.Fatal("readable folder", err)
	}
	if err := Run(context.Background(), []string{"--setup"}, &out); err != errSetupUsage {
		t.Fatal("usage", err)
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

// A source set up under its old folder name (before
// folders carried the ID's start) is never set up afresh beside it, which
// would drop its private patterns; the refusal says how to rename it.
func TestSetupOldFolder(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	src := "0f6c1a2e-5b7d-4c3e-9a1f-2b4c6d8e0a13"
	old := filepath.Join(home, ".patkp", "web")
	os.MkdirAll(old, 0o700)
	os.WriteFile(filepath.Join(old, "source.json"), []byte(`{"source":"`+src+`","url":"https://inbound.test:8443","ca_file":"inbound-ca.pem","token_file":"source.token","spool_dir":"spool","input":"inventory.json","format":"","private_patterns":["@corp/*"],"consent_file":"consent.json"}`), 0o600)
	b, _ := json.Marshal(map[string]any{"patchkeep_setup": 1, "folder": "web-0f6c1a2e", "source": src, "url": "https://inbound.test:8443",
		"token": strings.Repeat("B", 43), "ca_pem": testCA(t)})
	f := filepath.Join(t.TempDir(), "setup.json")
	os.WriteFile(f, b, 0o600)
	var out, errb bytes.Buffer
	err := Run(context.Background(), []string{"--setup", f}, &out)
	if !errors.Is(err, errSetupMoved) {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home, ".patkp", "web-0f6c1a2e")); err == nil {
		t.Fatal("a new folder was made beside the old one")
	}
	if code := Main(context.Background(), []string{"--setup", f}, &out, &errb, envOf(false, nil), false); code != 1 ||
		!strings.Contains(errb.String(), "mv "+old+" "+filepath.Join(home, ".patkp", "web-0f6c1a2e")) {
		t.Fatalf("%d %s", code, errb.String())
	}
}

// b: Setup JSONs carrying optional project_name and source_name
// persist them into ~/.patchkeep/<folder>/meta.json (mode 0600) so the CLI
// source picker renders "Project / Source" just like paired sources, while
// older setup JSONs without those fields remain backward compatible and
// rotations preserve saved scan history.
func TestSetupPersistsProjectAndSourceNames(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	ca := testCA(t)
	src := "00000000-0000-4000-8000-00000000bb01"
	write := func(name string, v map[string]any) string {
		p := filepath.Join(t.TempDir(), name)
		b, _ := json.Marshal(v)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// 1. Setup file with project_name and source_name (including a control char to sanitize).
	f1 := write("setup-named.json", map[string]any{
		"patchkeep_setup": 1,
		"folder":          "web-npm-00000000",
		"project_name":    "Example web (staging)\x07",
		"source_name":     "Example npm lockfile",
		"source":          src,
		"url":             "https://inbound.test:8443",
		"token":           strings.Repeat("A", 43),
		"ca_pem":          ca,
	})
	var out bytes.Buffer
	if err := Run(context.Background(), []string{"--setup", f1}, &out); err != nil {
		t.Fatalf("named setup failed: %v", err)
	}
	dir := filepath.Join(home, ".patkp", "web-npm-00000000")
	info, err := os.Stat(filepath.Join(dir, "meta.json"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("meta.json missing or wrong mode: info=%v err=%v", info, err)
	}
	sources := discoverSources(filepath.Join(home, ".patkp"))
	if len(sources) != 1 {
		t.Fatalf("discoverSources len=%d, want 1", len(sources))
	}
	if got := sources[0].displayLabel(); got != "Example web (staging) / Example npm lockfile" {
		t.Fatalf("displayLabel = %q, want %q", got, "Example web (staging) / Example npm lockfile")
	}

	// 2. Persist scan history, then rotate with an older setup JSON (no names) -> existing names and LastRepo survive.
	meta := loadSourceMeta(dir)
	meta.LastRepo = "/work/example-web"
	meta.LastStack = "npm"
	saveSourceMeta(dir, meta)

	f2 := write("setup-legacy-rotate.json", map[string]any{
		"patchkeep_setup": 1,
		"folder":          "web-npm-00000000",
		"source":          src,
		"url":             "https://inbound.test:8443",
		"token":           strings.Repeat("B", 43),
		"ca_pem":          ca,
	})
	if err := Run(context.Background(), []string{"--setup", f2}, &out); err != nil {
		t.Fatalf("legacy rotate failed: %v", err)
	}
	afterLegacy := loadSourceMeta(dir)
	if afterLegacy.ProjectName != "Example web (staging)" || afterLegacy.SourceName != "Example npm lockfile" || afterLegacy.LastRepo != "/work/example-web" {
		t.Fatalf("legacy rotate clobbered meta: %+v", afterLegacy)
	}

	// 3. Rotate with updated names -> updates names while preserving LastRepo/LastStack.
	f3 := write("setup-renamed-rotate.json", map[string]any{
		"patchkeep_setup": 1,
		"folder":          "web-npm-00000000",
		"project_name":    "Example web v2",
		"source_name":     "Example web packages",
		"source":          src,
		"url":             "https://inbound.test:8443",
		"token":           strings.Repeat("C", 43),
		"ca_pem":          ca,
	})
	if err := Run(context.Background(), []string{"--setup", f3}, &out); err != nil {
		t.Fatalf("renamed rotate failed: %v", err)
	}
	afterRename := loadSourceMeta(dir)
	if afterRename.ProjectName != "Example web v2" || afterRename.SourceName != "Example web packages" || afterRename.LastRepo != "/work/example-web" || afterRename.LastStack != "npm" {
		t.Fatalf("renamed rotate unexpected meta: %+v", afterRename)
	}

	// 4. Overlong project_name / source_name is refused cleanly with nothing written.
	fBad := write("setup-overlong.json", map[string]any{
		"patchkeep_setup": 1,
		"folder":          "bad-overlong",
		"project_name":    strings.Repeat("x", 257),
		"source":          src,
		"url":             "https://inbound.test:8443",
		"token":           strings.Repeat("D", 43),
		"ca_pem":          ca,
	})
	if err := Run(context.Background(), []string{"--setup", fBad}, &out); err != errSetupFile {
		t.Fatalf("expected errSetupFile for overlong project_name, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, ".patchkeep", "bad-overlong")); !os.IsNotExist(err) {
		t.Fatal("folder created for refused overlong setup")
	}
}
