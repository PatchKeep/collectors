package collect

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestMavenPublicDistributionHostsAndHardening(t *testing.T) {
	cdx := `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "metadata": {
    "component": {
      "type": "application",
      "name": "example-library",
      "version": "1.0.0",
      "purl": "pkg:maven/com.example/example-library@1.0.0"
    }
  },
  "components": [
    {"type":"library","purl":"pkg:maven/org.example.widgets/adapter@1.0.0","externalReferences":[{"type":"distribution","url":"https://repo.spring.io/libs-release-local"}]},
    {"type":"library","purl":"pkg:maven/org.example.widgets/codec@1.0.1","externalReferences":[{"type":"distribution","url":"https://oss.sonatype.org/service/local/staging/deploy/maven2/"}]},
    {"type":"library","purl":"pkg:maven/org.example.widgets/parser@1.0.2","externalReferences":[{"type":"distribution","url":"http://oss.sonatype.org/service/local/staging/deploy/maven2/"}]},
    {"type":"library","purl":"pkg:maven/org.example.widgets/filter@1.0.3","externalReferences":[{"type":"distribution","url":"https://s01.oss.sonatype.org/service/local/staging/deploy/maven2/"}]},
    {"type":"library","purl":"pkg:maven/org.example.widgets/core@1.0.4","externalReferences":[{"type":"distribution","url":"https://repository.apache.org/service/local/staging/deploy/maven2"}]},
    {"type":"library","purl":"pkg:maven/org.example.widgets/model@1.0.5","externalReferences":[{"type":"distribution","url":"https://maven.google.com"}]},
    {"type":"library","purl":"pkg:maven/org.example.widgets/archiver@1.0.7","externalReferences":[{"type":"distribution","url":"https://github.com/example/archiver/releases"}]},
    {"type":"library","purl":"pkg:maven/com.corp/internal-auth@1.0.0","externalReferences":[{"type":"distribution","url":"https://nexus.corp.internal/repository/releases/"}]},
    {"type":"library","purl":"pkg:maven/com.corp/cred-spoof@1.0.0","externalReferences":[{"type":"distribution","url":"https://user:pass@repo.spring.io/libs-release-local"}]},
    {"type":"library","purl":"pkg:maven/com.corp/port-spoof@1.0.0","externalReferences":[{"type":"distribution","url":"https://repo.spring.io:8443/libs-release-local"}]},
    {"type":"library","purl":"pkg:maven/com.corp/empty-port-spoof@1.0.0","externalReferences":[{"type":"distribution","url":"https://repo.maven.apache.org:/maven2"}]},
    {"type":"library","purl":"pkg:maven/com.corp/http-port-spoof@1.0.0","externalReferences":[{"type":"distribution","url":"http://oss.sonatype.org:8080/service/local"}]},
    {"type":"library","purl":"pkg:maven/com.corp/multi-ref-bypass@1.0.0","externalReferences":[{"type":"distribution","url":"https://nexus.corp.internal/repository/releases/"},{"type":"distribution","url":"https://repo.spring.io/libs-release-local"}]},
    {"type":"library","purl":"pkg:maven/com.corp/multi-ref-blank@1.0.0","externalReferences":[{"type":"distribution","url":"https://nexus.corp.internal/repository/releases/"},{"type":"distribution","url":""}]},
    {"type":"library","purl":"pkg:pypi/http-pypi-spoof@1.0.0","externalReferences":[{"type":"distribution","url":"http://pypi.org/simple/http-pypi-spoof/"}]},
    {"type":"library","purl":"pkg:npm/http-npm-spoof@1.0.0","externalReferences":[{"type":"distribution","url":"http://registry.npmjs.org/http-npm-spoof/-/http-npm-spoof-1.0.0.tgz"}]}
  ]
}`
	p, err := Project([]byte(cdx), "", Rules{})
	if err != nil {
		t.Fatalf("Project: %v", err)
	}
	sent := map[string]bool{}
	for _, r := range p.Rows {
		sent[r.Ecosystem+"/"+r.Name] = true
	}
	for _, wantSent := range []string{
		"maven/org.example.widgets:adapter",
		"maven/org.example.widgets:codec",
		"maven/org.example.widgets:parser",
		"maven/org.example.widgets:filter",
		"maven/org.example.widgets:core",
		"maven/org.example.widgets:model",
	} {
		if !sent[wantSent] {
			t.Errorf("expected public Maven Central package %q to be sent; sent=%v pending=%+v", wantSent, sent, p.Pending)
		}
	}
	held := map[string]string{}
	for _, h := range p.Pending {
		held[h.Identity()] = h.Reason
	}
	for _, wantHeld := range []string{
		"maven/org.example.widgets:archiver",
		"maven/com.corp:internal-auth",
		"maven/com.corp:cred-spoof",
		"maven/com.corp:port-spoof",
		"maven/com.corp:empty-port-spoof",
		"maven/com.corp:http-port-spoof",
		"maven/com.corp:multi-ref-bypass",
		"maven/com.corp:multi-ref-blank",
		"pypi/http-pypi-spoof",
		"npm/http-npm-spoof",
	} {
		if sent[wantHeld] {
			t.Errorf("package %q MUST NOT be sent", wantHeld)
		}
		if held[wantHeld] != reasonRegistry {
			t.Errorf("expected %q held with %q, got %q", wantHeld, reasonRegistry, held[wantHeld])
		}
	}
}

func TestRenderOmittedBreakdownSurfacesDistinctReasons(t *testing.T) {
	// 6 own-module items alphabetically before 5 registry-held items must NOT
	// hide the registry-held reason behind "... and 5 more".
	rev := []heldChoice{
		{identity: "maven/org.example.catalog:adapter", reason: friendlyReason(reasonVersion)},
		{identity: "maven/org.example.catalog:browser", reason: friendlyReason(reasonVersion)},
		{identity: "maven/org.example.catalog:cache", reason: friendlyReason(reasonVersion)},
		{identity: "maven/org.example.catalog:catalog", reason: friendlyReason(reasonSubject)},
		{identity: "maven/org.example.catalog:indexer", reason: friendlyReason(reasonVersion)},
		{identity: "maven/org.example.catalog:reader", reason: friendlyReason(reasonVersion)},
		{identity: "maven/org.example.widgets:adapter", reason: friendlyReason(reasonRegistry)},
		{identity: "maven/org.example.widgets:bridge", reason: friendlyReason(reasonRegistry)},
		{identity: "maven/org.example.widgets:component", reason: friendlyReason(reasonRegistry)},
		{identity: "maven/org.example.widgets:data", reason: friendlyReason(reasonRegistry)},
		{identity: "maven/org.example.widgets:events", reason: friendlyReason(reasonRegistry)},
	}
	var buf bytes.Buffer
	ui := &termUI{out: &buf}
	ui.renderOmittedBreakdown(Projection{}, rev)
	out := buf.String()
	if !strings.Contains(out, "maven/org.example.widgets:adapter") {
		t.Fatalf("expected registry-held example package to be surfaced in preview:\n%s", out)
	}
	if !strings.Contains(out, "and 5 more") || !strings.Contains(out, "4 custom/private registry URL") {
		t.Fatalf("expected hidden-reason breakdown in summary line:\n%s", out)
	}
}

func TestSBOMAutoDiscoveryAndGenericSourceName(t *testing.T) {
	cdxBody := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}`)

	// Maven project: target/bom.json auto-detected even if target/ would be ignored, and named catalog · sbom.
	root := t.TempDir()
	catalog := filepath.Join(root, "catalog")
	if err := os.MkdirAll(filepath.Join(catalog, "target"), 0o755); err != nil {
		t.Fatal(err)
	}
	mvnBOM := filepath.Join(catalog, "target", "bom.json")
	if err := os.WriteFile(mvnBOM, cdxBody, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(catalog, "pom.xml"), []byte("<project/>"), 0o644); err != nil {
		t.Fatal(err)
	}

	dtMvn := detectTargets(catalog)
	foundMvn := false
	for _, dt := range dtMvn {
		if dt.stack == "sbom" && dt.path == mvnBOM {
			foundMvn = true
		}
	}
	if !foundMvn {
		t.Fatalf("detectTargets missed Maven target/bom.json: %+v", dtMvn)
	}
	discMvn := discoverManifests(catalog)
	if len(discMvn.Scannable) != 1 || discMvn.Scannable[0].Stack != "sbom" || discMvn.Scannable[0].Path != mvnBOM {
		t.Fatalf("discoverManifests missed Maven target/bom.json: %+v", discMvn.Scannable)
	}
	if len(discMvn.Other) == 0 || !strings.Contains(discMvn.Other[0].Note, "cyclonedx-maven-plugin:2.9.3:makeAggregateBom") {
		t.Fatalf("expected pinned Maven plugin hint in Other, got %+v", discMvn.Other)
	}
	if got := suggestSourceName("ubuntu", "sbom", mvnBOM, "."); got != "catalog · sbom" {
		t.Fatalf("suggestSourceName(%q) = %q, want %q", mvnBOM, got, "catalog · sbom")
	}

	// Gradle project: build/reports/cyclonedx/bom.json auto-detected, build.gradle.kts hint emitted, named example-library · sbom.
	gradleDir := filepath.Join(root, "example-library")
	if err := os.MkdirAll(filepath.Join(gradleDir, "build", "reports", "cyclonedx"), 0o755); err != nil {
		t.Fatal(err)
	}
	gradleBOM := filepath.Join(gradleDir, "build", "reports", "cyclonedx", "bom.json")
	if err := os.WriteFile(gradleBOM, cdxBody, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gradleDir, "build.gradle.kts"), []byte("plugins {}"), 0o644); err != nil {
		t.Fatal(err)
	}
	discGradle := discoverManifests(gradleDir)
	if len(discGradle.Scannable) != 1 || discGradle.Scannable[0].Path != gradleBOM {
		t.Fatalf("discoverManifests missed Gradle bom.json: %+v", discGradle.Scannable)
	}
	hasGradleHint := false
	for _, o := range discGradle.Other {
		if o.Manifest == "build.gradle.kts" && strings.Contains(o.Note, `id("org.cyclonedx.bom")`) {
			hasGradleHint = true
		}
	}
	if !hasGradleHint {
		t.Fatalf("expected Gradle CycloneDX plugin hint in Other, got %+v", discGradle.Other)
	}
	if got := suggestSourceName("ubuntu", "sbom", gradleBOM, "."); got != "example-library · sbom" {
		t.Fatalf("suggestSourceName(%q) = %q, want %q", gradleBOM, got, "example-library · sbom")
	}

	// Non-SBOM bom.json must NOT be detected as an SBOM.
	bogus := filepath.Join(root, "not-sbom")
	if err := os.MkdirAll(bogus, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bogus, "bom.json"), []byte(`{"hello":"world"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if dt := detectTargets(bogus); len(dt) != 0 {
		t.Fatalf("non-SBOM bom.json should not be detected: %+v", dt)
	}
	// SPDX-3.x and UTF-8 BOM-prefixed files must NOT be auto-detected (fromJSON rejects them).
	spdx3 := filepath.Join(root, "spdx3-app")
	if err := os.MkdirAll(spdx3, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(spdx3, "bom.json"), []byte(`{"spdxVersion":"SPDX-3.0","packages":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if isSBOMJSONFile(filepath.Join(spdx3, "bom.json")) {
		t.Fatalf("SPDX-3.0 bom.json should not be accepted by isSBOMJSONFile")
	}
	if err := os.WriteFile(filepath.Join(spdx3, "bom-utf8.json"), append([]byte("\xef\xbb\xbf"), cdxBody...), 0o644); err != nil {
		t.Fatal(err)
	}
	if isSBOMJSONFile(filepath.Join(spdx3, "bom-utf8.json")) {
		t.Fatalf("UTF-8 BOM-prefixed CycloneDX file should not be accepted by isSBOMJSONFile")
	}
	if err := os.WriteFile(filepath.Join(spdx3, "bom-spdx2.json"), []byte(`{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if !isSBOMJSONFile(filepath.Join(spdx3, "bom-spdx2.json")) {
		t.Fatalf("SPDX-2.3 JSON file should be accepted by isSBOMJSONFile")
	}
	// Relative target/bom.json must resolve enclosing project folder cleanly.
	origWD, err := os.Getwd()
	if err == nil {
		if chErr := os.Chdir(catalog); chErr == nil {
			defer os.Chdir(origWD)
			if got := suggestSourceName("ubuntu", "sbom", "target/bom.json", "."); got != "catalog · sbom" {
				t.Fatalf("relative target/bom.json suggestSourceName = %q, want %q", got, "catalog · sbom")
			}
		}
	}

	// Nested Git-ignored Maven (service/target/bom.json) and Gradle
	// (billing/build/reports/cyclonedx/bom.json) outputs must be discovered
	// with preserved RelDir and without duplicates.
	mono := filepath.Join(root, "mono-java")
	if err := os.MkdirAll(filepath.Join(mono, "service", "target"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(mono, "billing", "build", "reports", "cyclonedx"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mono, ".gitignore"), []byte("target/\nbuild/\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mono, "service", "pom.xml"), []byte("<project/>"), 0o644); err != nil {
		t.Fatal(err)
	}
	nestedMvnBOM := filepath.Join(mono, "service", "target", "bom.json")
	if err := os.WriteFile(nestedMvnBOM, cdxBody, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mono, "billing", "build.gradle.kts"), []byte("plugins {}"), 0o644); err != nil {
		t.Fatal(err)
	}
	nestedGradleBOM := filepath.Join(mono, "billing", "build", "reports", "cyclonedx", "bom.json")
	if err := os.WriteFile(nestedGradleBOM, cdxBody, 0o644); err != nil {
		t.Fatal(err)
	}
	if gitPath, err := exec.LookPath("git"); err == nil {
		initCmd := exec.Command(gitPath, "-C", mono, "init", "-q")
		if err := initCmd.Run(); err != nil {
			t.Fatalf("git init mono: %v", err)
		}
		addCmd := exec.Command(gitPath, "-C", mono, "add", ".gitignore", "service/pom.xml", "billing/build.gradle.kts")
		if err := addCmd.Run(); err != nil {
			t.Fatalf("git add mono: %v", err)
		}
	}
	discMono := discoverManifests(mono)
	foundNestedMvn, foundNestedGradle := 0, 0
	for _, sc := range discMono.Scannable {
		if sc.Stack == "sbom" && sc.RelDir == "service" && sc.Manifest == "target/bom.json" && sc.Path == nestedMvnBOM {
			foundNestedMvn++
		}
		if sc.Stack == "sbom" && sc.RelDir == "billing" && sc.Manifest == "build/reports/cyclonedx/bom.json" && sc.Path == nestedGradleBOM {
			foundNestedGradle++
		}
	}
	if foundNestedMvn != 1 || foundNestedGradle != 1 {
		t.Fatalf("expected 1 nested Maven SBOM and 1 nested Gradle SBOM, got mvn=%d gradle=%d scannable=%+v", foundNestedMvn, foundNestedGradle, discMono.Scannable)
	}
}

func TestPromptPathTabCompletionAndBracketedPasteNewline(t *testing.T) {
	home := t.TempDir()
	projDir := filepath.Join(home, "projects", "example-library", "build", "reports", "cyclonedx")
	if err := os.MkdirAll(projDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projDir, "bom.json"), []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projDir, "bom.xml"), []byte(`<bom/>`), 0o644); err != nil {
		t.Fatal(err)
	}

	// Single-match Tab completion with ~/ preservation across nested directories,
	// then multi-match LCP ("bom."), then final "json" + Enter.
	var out bytes.Buffer
	ui := &termUI{
		in:      strings.NewReader("~/pro\texa\tbu\trep\tcy\tb\t\tjson\r"),
		out:     &out,
		cwd:     home,
		homeDir: home,
	}
	got, ok, err := ui.promptPathLine("Path to CycloneDX or SPDX JSON file", "")
	if err != nil || !ok {
		t.Fatalf("promptPathLine failed: ok=%v err=%v", ok, err)
	}
	want := "~/projects/example-library/build/reports/cyclonedx/bom.json"
	if got != want {
		t.Fatalf("Tab completion got %q, want %q\nout:\n%s", got, want, out.String())
	}
	// Pressing Tab again at LCP ("bom.") should display both candidates.
	if !strings.Contains(out.String(), "bom.json") || !strings.Contains(out.String(), "bom.xml") {
		t.Fatalf("expected multi-match candidate list in output:\n%s", out.String())
	}

	// Bracketed paste carrying a trailing newline must NOT submit prematurely.
	var pasteOut bytes.Buffer
	uiPaste := &termUI{
		in:      strings.NewReader("\x1b[200~/tmp/my-app/\n\x1b[201~bom.json\r"),
		out:     &pasteOut,
		cwd:     home,
		homeDir: home,
	}
	gotPaste, okP, errP := uiPaste.promptPathLine("Path", "")
	if errP != nil || !okP || gotPaste != "/tmp/my-app/bom.json" {
		t.Fatalf("bracketed paste with trailing newline: got=%q ok=%v err=%v", gotPaste, okP, errP)
	}
}

func TestUnchangedInteractiveRescanSuppressesMatchingContradiction(t *testing.T) {
	// Verify sendRun suppresses "PatchKeep matches it now" when unchanged != ""
	// for both CLI send and interactive send modes.
	inv := map[string]any{
		"omitted_count": 0,
		"components":    []map[string]string{{"ecosystem": "maven", "name": "org.example:lib", "version": "1.0.0"}},
	}
	raw, _ := json.Marshal(inv)
	f := newInbound(t, tokenA)
	e := newEnv(t, f, raw, "projection")

	norm := func(s string) string { return strings.Join(strings.Fields(s), " ") }

	// 1. CLI send (inventory.json): first send says "PatchKeep matches it now",
	// second identical send says "Freshness updated; check the console for current assessment status."
	// and NOT "PatchKeep matches it now".
	out1, err := e.run()
	if err != nil {
		t.Fatalf("first CLI send failed: %v\n%s", err, out1)
	}
	if !strings.Contains(norm(out1), "PatchKeep matches it now") {
		t.Fatalf("expected matching note on initial send:\n%s", out1)
	}

	out2, err := e.run()
	if err != nil {
		t.Fatalf("second CLI send failed: %v\n%s", err, out2)
	}
	if !strings.Contains(norm(out2), "Freshness updated; check the console for current assessment status.") {
		t.Fatalf("expected unchanged note on second CLI send:\n%s", out2)
	}
	if strings.Contains(norm(out2), "PatchKeep matches it now") {
		t.Fatalf("unchanged CLI rescan must NOT print contradictory 'PatchKeep matches it now':\n%s", out2)
	}

	// 2. Interactive send (o.interactive == true): unchanged rescan must also suppress
	// "PatchKeep matches it now".
	cfg, err := loadConfig(e.config)
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	sp, err := openSpool(cfg.Spool)
	if err != nil {
		t.Fatalf("openSpool: %v", err)
	}
	defer sp.close()
	st, err := sp.state()
	if err != nil {
		t.Fatalf("sp.state: %v", err)
	}
	var interactiveOut bytes.Buffer
	err = sendRun(t.Context(), plainDisplay(&interactiveOut), options{
		config:      e.config,
		interactive: true,
	}, sp, st, cfg, Rules{})
	if err != nil {
		t.Fatalf("interactive sendRun failed: %v\n%s", err, interactiveOut.String())
	}
	if !strings.Contains(norm(interactiveOut.String()), "Freshness updated; check the console for current assessment status.") {
		t.Fatalf("expected unchanged note on interactive rescan:\n%s", interactiveOut.String())
	}
	if strings.Contains(norm(interactiveOut.String()), "PatchKeep matches it now") {
		t.Fatalf("unchanged interactive rescan must NOT print contradictory 'PatchKeep matches it now':\n%s", interactiveOut.String())
	}
}
