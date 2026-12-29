package collect

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// when piping real Trivy CycloneDX or Syft SPDX directory scans from a repo
// directory whose package.json / uv.lock name the local project, both root
// entries are held locally by default and recorded by --keep-local-held.
func TestTrivySyftLocalWorkspaceSubjectsHeld(t *testing.T) {
	repo := t.TempDir()
	if err := os.WriteFile(filepath.Join(repo, "package.json"), []byte(`{
		"name": "sample-pipeline",
		"version": "0.1.0",
		"private": true,
		"dependencies": { "zod": "^4.0.0" }
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "uv.lock"), []byte(`
version = 1
[[package]]
name = "sample-pipeline"
version = "0.1.0"
source = { virtual = "." }

[[package]]
name = "certifi"
version = "2026.11.20"
source = { registry = "https://pypi.org/simple" }
`), 0o600); err != nil {
		t.Fatal(err)
	}

	localSubs := detectLocalWorkspaceSubjects(repo)
	if !localSubs["npm/sample-pipeline"] || !localSubs["pypi/sample-pipeline"] {
		t.Fatalf("expected both npm and pypi local subjects, got %+v", localSubs)
	}
	if localSubs["pypi/certifi"] {
		t.Fatalf("public registry package must not be classified as local subject: %+v", localSubs)
	}

	// Trivy 0.77.0 CycloneDX directory scan: metadata.component is "." with no PURL,
	// and pypi/sample-pipeline appears inside components[] as type="library".
	trivyCDX := `{
		"bomFormat": "CycloneDX",
		"specVersion": "1.6",
		"metadata": { "component": { "type": "application", "name": "." } },
		"components": [
			{ "type": "application", "name": "uv.lock" },
			{ "type": "library", "name": "sample-pipeline", "version": "0.1.0", "purl": "pkg:pypi/sample-pipeline@0.1.0" },
			{ "type": "library", "name": "certifi", "version": "2026.11.20", "purl": "pkg:pypi/certifi@2026.11.20" },
			{ "type": "library", "name": "zod", "version": "4.6.7", "purl": "pkg:npm/zod@4.6.7" },
			{ "type": "application", "name": "internal-app", "version": "1.0.0", "purl": "pkg:npm/internal-app@1.0.0" }
		]
	}`
	pCDX, err := Project([]byte(trivyCDX), "sbom", Rules{LocalSubjects: localSubs})
	if err != nil {
		t.Fatalf("Project(trivyCDX): %v", err)
	}
	for _, r := range pCDX.Rows {
		if r.Name == "sample-pipeline" || r.Name == "internal-app" {
			t.Fatalf("leaked local/application component into public rows: %+v", pCDX.Rows)
		}
	}
	if len(pCDX.Rows) != 2 {
		t.Fatalf("expected 2 public rows (zod, certifi), got %+v", pCDX.Rows)
	}
	if len(pCDX.Pending) < 2 {
		t.Fatalf("expected sample-pipeline and internal-app held in Pending, got %+v", pCDX.Pending)
	}

	// Syft 1.58.0 SPDX directory scan: documentDescribes points to "." (no PURL),
	// and both npm/sample-pipeline and pypi/sample-pipeline appear in packages[].
	syftSPDX := `{
		"spdxVersion": "SPDX-2.3",
		"SPDXID": "SPDXRef-DOCUMENT",
		"documentDescribes": ["SPDXRef-DocumentRoot-Directory-."],
		"packages": [
			{ "SPDXID": "SPDXRef-DocumentRoot-Directory-.", "name": ".", "versionInfo": "" },
			{ "SPDXID": "SPDXRef-Pkg-npm-root", "name": "sample-pipeline", "versionInfo": "0.1.0",
			  "externalRefs": [{ "referenceType": "purl", "referenceLocator": "pkg:npm/sample-pipeline@0.1.0" }] },
			{ "SPDXID": "SPDXRef-Pkg-pypi-root", "name": "sample-pipeline", "versionInfo": "0.1.0",
			  "externalRefs": [{ "referenceType": "purl", "referenceLocator": "pkg:pypi/sample-pipeline@0.1.0" }] },
			{ "SPDXID": "SPDXRef-Pkg-app", "name": "spdx-app", "versionInfo": "2.0.0", "primaryPackagePurpose": "APPLICATION",
			  "externalRefs": [{ "referenceType": "purl", "referenceLocator": "pkg:npm/spdx-app@2.0.0" }] },
			{ "SPDXID": "SPDXRef-Pkg-zod", "name": "zod", "versionInfo": "4.6.7",
			  "externalRefs": [{ "referenceType": "purl", "referenceLocator": "pkg:npm/zod@4.6.7" }] }
		]
	}`
	pSPDX, err := Project([]byte(syftSPDX), "sbom", Rules{LocalSubjects: localSubs})
	if err != nil {
		t.Fatalf("Project(syftSPDX): %v", err)
	}
	if len(pSPDX.Rows) != 1 || pSPDX.Rows[0].Name != "zod" {
		t.Fatalf("expected only zod in Syft SPDX public rows, got %+v", pSPDX.Rows)
	}

	// End-to-end --keep-local-held records local-workspace subjects into consent.json.
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(repo); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	f := newInbound(t, tokenA)
	e := newEnv(t, f, []byte(`{"components":[]}`), "")
	origStdin := stdinReader
	stdinReader = strings.NewReader(syftSPDX)
	t.Cleanup(func() { stdinReader = origStdin })

	var out bytes.Buffer
	if err := Run(context.Background(), []string{"--config", e.config, "--stack", "sbom", "--file", "-", "--keep-local-held"}, &out); err != nil {
		t.Fatalf("--keep-local-held failed (%v):\n%s", err, out.String())
	}
	consentRaw, err := os.ReadFile(filepath.Join(filepath.Dir(e.config), "consent.json"))
	if err != nil {
		t.Fatalf("read consent.json: %v", err)
	}
	consentStr := string(consentRaw)
	if !strings.Contains(consentStr, `"npm/sample-pipeline"`) || !strings.Contains(consentStr, `"pypi/sample-pipeline"`) {
		t.Fatalf("expected --keep-local-held to record both workspace subjects in consent.json, got:\n%s", consentStr)
	}
}

// draining a spooled run for a --tar live target via bare `--config` does not
// print a broken bare `--config` next-step command.
func TestDockerTarSpoolDrainDoesNotRecommendBareConfig(t *testing.T) {
	inv := `{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"properties":[{"name":"patchkeep:source:kind","value":"image"}]},"components":[{"type":"library","name":"musl","version":"1.2.5-r0","purl":"pkg:apk/alpine/musl@1.2.5-r0?distro=alpine-3.20"}]}`
	f := newInbound(t, tokenA)
	e := newEnv(t, f, []byte(inv), "")

	sp := &spool{dir: filepath.Join(filepath.Dir(e.config), "spool")}
	if err := os.MkdirAll(filepath.Join(sp.dir, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"run_id":"11111111-1111-4111-8111-111111111111","sequence":1,"collected_at":"2026-12-20T23:28:06Z","omitted_count":0,"components":[{"ecosystem":"apk-alpine-3.20","name":"musl","version":"1.2.5-r0"}]}`)
	digests, err := sp.write([][]byte{body})
	if err != nil {
		t.Fatal(err)
	}
	st := State{
		Version:        1,
		Next:           2,
		LiveTargetKind: "tar",
		Pending: &Pending{
			Run:      "11111111-1111-4111-8111-111111111111",
			Sequence: 1,
			Digests:  digests,
		},
	}
	if err := sp.save(st); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := Run(context.Background(), []string{"--config", e.config}, &out); err != nil {
		t.Fatalf("spool drain failed (%v):\n%s", err, out.String())
	}
	got := out.String()
	if strings.Contains(got, "Send the current inventory now:") {
		t.Fatalf("spool drain for --tar target must not recommend bare --config:\n%s", got)
	}
	if !strings.Contains(got, "Pending run sent.") || !strings.Contains(got, "--tar <file>") {
		t.Fatalf("expected Pending run sent + --tar hint, got:\n%s", got)
	}
}

// TestHomebrewConsentAndInlineTOMLFalsePositives verifies the following cases.
// 1. Homebrew CycloneDX entries (even if type="application") preserve p.Packages counts
// and honor --keep-local brew/<name> consent rules.
// 2. uv.lock public URLs containing "file" or "virtual" (e.g. files.pythonhosted.org,
// virtualenv.git) are NOT falsely classified as local workspace subjects.
func TestHomebrewConsentAndInlineTOMLFalsePositives(t *testing.T) {
	brewCDX := `{
		"bomFormat": "CycloneDX",
		"specVersion": "1.5",
		"components": [
			{ "type": "application", "name": "openssl@3", "version": "3.4.0", "purl": "pkg:brew/openssl%403@3.4.0?tap=homebrew/core" },
			{ "type": "library", "name": "jq", "version": "1.7.1", "purl": "pkg:brew/jq@1.7.1?tap=homebrew/core" }
		]
	}`
	p, err := Project([]byte(brewCDX), "sbom", Rules{
		Consent: Consent{KeepLocal: []string{"brew/openssl@3"}},
	})
	if err != nil {
		t.Fatalf("Project(brewCDX): %v", err)
	}
	if p.Packages != 2 {
		t.Fatalf("expected p.Packages=2 for Homebrew scan, got %d", p.Packages)
	}
	if len(p.Rows) != 1 || p.Rows[0].Name != "jq" {
		t.Fatalf("expected only jq sent after keeping openssl@3 local, got %+v", p.Rows)
	}
	if len(p.Kept) != 1 || p.Kept[0].Name != "openssl@3" {
		t.Fatalf("expected openssl@3 in p.Kept, got %+v", p.Kept)
	}

	repo := t.TempDir()
	if err := os.WriteFile(filepath.Join(repo, "uv.lock"), []byte(`
version = 1
[[package]]
name = "certifi"
version = "2026.11.20"
source = { url = "https://files.pythonhosted.org/packages/certifi-2026.11.20.whl" }

[[package]]
name = "virtualenv-helper"
version = "1.0.0"
source = { git = "https://github.com/pypa/virtualenv.git" }

[[package]]
name = "local-editable-nospace"
version = "0.1.0"
editable=true
`), 0o600); err != nil {
		t.Fatal(err)
	}
	subs := detectLocalWorkspaceSubjects(repo)
	if subs["pypi/certifi"] || subs["pypi/virtualenv-helper"] {
		t.Fatalf("public URL containing 'file'/'virtual' falsely classified as local subject: %+v", subs)
	}
	if !subs["pypi/local-editable-nospace"] {
		t.Fatalf("editable=true without spaces should be detected as local subject: %+v", subs)
	}
}

// 1. CRLF (\r\n), indented keys, and trailing comments in uv.lock still hold local subjects.
// 2. Configured file-backed SBOMs (`--config` without `--stack sbom --file`) and interactive
// SBOM targets apply workspace subject detection consistently.
// 3. CycloneDX documents without `metadata.component` still hold `type="application"` npm/PyPI entries.
func TestCRLFConfiguredAndNoRootCycloneDX(t *testing.T) {
	// CRLF + indentation + trailing comments on headers/keys.
	repo := t.TempDir()
	crlfLock := "version = 1\r\n" +
		"  [[package]] # local app\r\n" +
		"  name = \"crlf-private-app\" # trailing comment\r\n" +
		"  version = \"0.1.0\"\r\n" +
		"  source = { virtual = \".\" }\r\n" +
		"\r\n" +
		"[[package]]\r\n" +
		"name = \"certifi\"\r\n" +
		"version = \"2026.11.20\"\r\n" +
		"source = { registry = \"https://pypi.org/simple\" }\r\n"
	if err := os.WriteFile(filepath.Join(repo, "uv.lock"), []byte(crlfLock), 0o600); err != nil {
		t.Fatal(err)
	}
	subs := detectLocalWorkspaceSubjects(repo)
	if !subs["pypi/crlf-private-app"] {
		t.Fatalf("CRLF/indented/commented uv.lock missed local subject: %+v", subs)
	}
	if subs["pypi/certifi"] {
		t.Fatalf("public certifi falsely marked local: %+v", subs)
	}

	// CycloneDX document without metadata.component still holds application entry.
	noRootCDX := `{
		"bomFormat": "CycloneDX",
		"specVersion": "1.6",
		"components": [
			{ "type": "application", "name": "no-meta-app", "version": "1.0.0", "purl": "pkg:npm/no-meta-app@1.0.0" },
			{ "type": "library", "name": "crlf-private-app", "version": "0.1.0", "purl": "pkg:pypi/crlf-private-app@0.1.0" },
			{ "type": "library", "name": "certifi", "version": "2026.11.20", "purl": "pkg:pypi/certifi@2026.11.20" }
		]
	}`
	pNoRoot, err := Project([]byte(noRootCDX), "sbom", Rules{LocalSubjects: subs})
	if err != nil {
		t.Fatalf("Project(noRootCDX): %v", err)
	}
	if len(pNoRoot.Rows) != 1 || pNoRoot.Rows[0].Name != "certifi" {
		t.Fatalf("expected only certifi in public rows (holding no-meta-app & crlf-private-app), got %+v", pNoRoot.Rows)
	}

	// Configured file-backed SBOM (bare --config) + interactive sbomLocalSubjectsForTargets.
	sbomPath := filepath.Join(repo, "app.cdx.json")
	if err := os.WriteFile(sbomPath, []byte(noRootCDX), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgSubs := sbomLocalSubjects(options{}, Config{Input: sbomPath})
	if !cfgSubs["pypi/crlf-private-app"] {
		t.Fatalf("configured file-backed SBOM skipped workspace detection: %+v", cfgSubs)
	}
	interSubs := sbomLocalSubjectsForTargets([]discoveredTarget{{Stack: "sbom", Path: sbomPath}})
	if !interSubs["pypi/crlf-private-app"] {
		t.Fatalf("interactive SBOM target helper skipped workspace detection: %+v", interSubs)
	}

	// exact-payload viewer (buildInspectPayloadLines) with workspace-aware Rules
	// excludes the manifest-matched library just like the review summary.
	f := newInbound(t, tokenA)
	e := newEnv(t, f, []byte(noRootCDX), "")
	cfg, err := loadConfig(e.config)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := openSpool(cfg.Spool)
	if err != nil {
		t.Fatal(err)
	}
	st, err := sp.state()
	if err != nil {
		sp.close()
		t.Fatal(err)
	}
	_, _, payloadLines, err := buildInspectPayloadLines(sp, st, cfg, Rules{
		Private:       cfg.Private,
		LocalSubjects: interSubs,
	})
	sp.close()
	if err != nil {
		t.Fatalf("buildInspectPayloadLines: %v", err)
	}
	joinedPayload := strings.Join(payloadLines, "\n")
	if strings.Contains(joinedPayload, "crlf-private-app") || strings.Contains(joinedPayload, "no-meta-app") {
		t.Fatalf("exact-payload viewer leaked held workspace/app subject:\n%s", joinedPayload)
	}
	if !strings.Contains(joinedPayload, "certifi") {
		t.Fatalf("exact-payload viewer missing public certifi:\n%s", joinedPayload)
	}

	// single-SBOM schedule & rescan commands invoke `collect --stack sbom --file <orig>`
	// directly so a renamed workspace root in the original directory is held on --scheduled refresh.
	// With preview spool closed (no errBusy), --scheduled succeeds by uploading public certifi while
	// keeping renamed-private-root strictly out of the wire payload.
	src := localSource{cfgPath: e.config, folder: filepath.Dir(e.config)}
	argv, singleStage, ok := buildScheduledDirectArgs("/usr/local/bin/patkp", src, "sbom", sbomPath)
	if !ok || !singleStage {
		t.Fatalf("expected direct single-stage schedule args for single SBOM, got ok=%v single=%v argv=%v", ok, singleStage, argv)
	}
	joinedArgv := strings.Join(argv, " ")
	if !strings.Contains(joinedArgv, "--stack sbom --file "+sbomPath+" --scheduled") {
		t.Fatalf("single-SBOM schedule argv lost original SBOM path: %v", argv)
	}
	rcmd := rescanCommand("/tmp/helper.sh", "/usr/local/bin/patkp", e.config, "sbom", sbomPath)
	if !strings.Contains(rcmd, "--stack sbom --file") || !strings.Contains(rcmd, sbomPath) {
		t.Fatalf("single-SBOM rescan command lost original SBOM path: %s", rcmd)
	}

	if err := os.WriteFile(filepath.Join(repo, "uv.lock"), []byte("version = 1\n[[package]]\nname = \"renamed-private-root\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	renamedSBOM := `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"application","name":"."}},"components":[{"type":"library","name":"renamed-private-root","version":"0.1.0","purl":"pkg:pypi/renamed-private-root@0.1.0"},{"type":"library","name":"certifi","version":"2026.11.20","purl":"pkg:pypi/certifi@2026.11.20"}]}`
	if err := os.WriteFile(sbomPath, []byte(renamedSBOM), 0o600); err != nil {
		t.Fatal(err)
	}
	var schedOut bytes.Buffer
	if err := Run(context.Background(), []string{"--config", e.config, "--stack", "sbom", "--file", sbomPath, "--scheduled"}, &schedOut); err != nil {
		t.Fatalf("scheduled refresh failed unexpectedly (%v):\n%s", err, schedOut.String())
	}
	if len(f.seen) != 1 {
		t.Fatalf("expected 1 scheduled upload request, got %d (out=%s)", len(f.seen), schedOut.String())
	}
	wire := string(f.seen[0].body)
	if !strings.Contains(wire, `"certifi"`) {
		t.Fatalf("scheduled upload missing public certifi: %s", wire)
	}
	if strings.Contains(wire, "renamed-private-root") {
		t.Fatalf("scheduled upload leaked renamed-private-root: %s", wire)
	}

	// combined two-directory SBOM union holds dirA's local package even when listed
	// only inside dirB's SBOM, consistently across discoveredTarget and savedTarget helpers.
	dirA := t.TempDir()
	dirB := t.TempDir()
	if err := os.WriteFile(filepath.Join(dirA, "package.json"), []byte(`{"name":"dir-a-internal","private":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	sbomA := filepath.Join(dirA, "a.cdx.json")
	sbomB := filepath.Join(dirB, "b.cdx.json")
	bDoc := `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"application","name":"."}},"components":[{"type":"library","name":"dir-a-internal","version":"1.0.0","purl":"pkg:npm/dir-a-internal@1.0.0"},{"type":"library","name":"zod","version":"4.6.7","purl":"pkg:npm/zod@4.6.7"}]}`
	unionDisc := sbomLocalSubjectsForTargets([]discoveredTarget{
		{Stack: "sbom", Path: sbomA},
		{Stack: "sbom", Path: sbomB},
	})
	unionSaved := sbomLocalSubjectsForSavedTargets([]savedTarget{
		{Stack: "sbom", Path: sbomA},
		{Stack: "sbom", Path: sbomB},
	})
	if !unionDisc["npm/dir-a-internal"] || !unionSaved["npm/dir-a-internal"] {
		t.Fatalf("combined SBOM union missed dir-a-internal: disc=%+v saved=%+v", unionDisc, unionSaved)
	}
	pB, err := Project([]byte(bDoc), "", Rules{LocalSubjects: unionSaved})
	if err != nil {
		t.Fatalf("Project(bDoc): %v", err)
	}
	if len(pB.Rows) != 1 || pB.Rows[0].Name != "zod" {
		t.Fatalf("combined SBOM union failed to hold dir-a-internal in dirB SBOM: %+v", pB.Rows)
	}
}

// TestPipedSBOMOutsideCheckoutWarningAndRepoFlag verifies piped stdin SBOM
// local-subject protection:
// (a) piping --stack sbom --file - from outside a checkout emits a clear warning,
// (b) passing --repo <checkout> from outside the checkout holds local workspace
//     roots cleanly without leaking them and without emitting the warning,
// (c) running inside the checkout does not emit a spurious warning, and
// (d) passing a nonexistent --repo directory fails closed.
func TestPipedSBOMOutsideCheckoutWarningAndRepoFlag(t *testing.T) {
	checkout := t.TempDir()
	if err := os.WriteFile(filepath.Join(checkout, "package.json"), []byte(`{
		"name": "checkout-private-app",
		"version": "0.1.0",
		"private": true
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(checkout, "uv.lock"), []byte(`
version = 1
[[package]]
name = "checkout-py-app"
version = "0.2.0"
source = { virtual = "." }
`), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()

	pipedCDX := `{
		"bomFormat": "CycloneDX",
		"specVersion": "1.6",
		"metadata": { "component": { "type": "application", "name": "." } },
		"components": [
			{ "type": "library", "name": "checkout-private-app", "version": "0.1.0", "purl": "pkg:npm/checkout-private-app@0.1.0" },
			{ "type": "library", "name": "checkout-py-app", "version": "0.2.0", "purl": "pkg:pypi/checkout-py-app@0.2.0" },
			{ "type": "library", "name": "certifi", "version": "2026.11.20", "purl": "pkg:pypi/certifi@2026.11.20" }
		]
	}`

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })
	origStdin := stdinReader
	t.Cleanup(func() { stdinReader = origStdin })

	// (a) Outside checkout without --repo: emits unmistakable warning in both --review and send.
	if err := os.Chdir(outside); err != nil {
		t.Fatal(err)
	}
	fA := newInbound(t, tokenA)
	eA := newEnv(t, fA, []byte(`{"components":[]}`), "")
	stdinReader = strings.NewReader(pipedCDX)
	var out bytes.Buffer
	if err := Run(context.Background(), []string{"--config", eA.config, "--stack", "sbom", "--file", "-", "--review", "--plain"}, &out); err != nil {
		t.Fatalf("review outside checkout failed: %v\n%s", err, out.String())
	}
	revOut := out.String()
	if !strings.Contains(revOut, "Warning: no local project manifests found") || !strings.Contains(revOut, "--repo <dir>") {
		t.Fatalf("expected outside-checkout warning in --review output, got:\n%s", revOut)
	}

	stdinReader = strings.NewReader(pipedCDX)
	out.Reset()
	if err := Run(context.Background(), []string{"--config", eA.config, "--stack", "sbom", "--file", "-", "--plain"}, &out); err != nil {
		t.Fatalf("send outside checkout failed: %v\n%s", err, out.String())
	}
	sendOut := out.String()
	if !strings.Contains(sendOut, "Warning: no local project manifests found") || !strings.Contains(sendOut, "--repo <dir>") {
		t.Fatalf("expected outside-checkout warning in send output, got:\n%s", sendOut)
	}

	// (b) Outside checkout WITH --repo <checkout>: holds local workspace roots cleanly,
	// does NOT leak them on the wire, and does NOT emit the warning.
	fB := newInbound(t, tokenA)
	eB := newEnv(t, fB, []byte(`{"components":[]}`), "")
	stdinReader = strings.NewReader(pipedCDX)
	out.Reset()
	if err := Run(context.Background(), []string{"--config", eB.config, "--stack", "sbom", "--file", "-", "--repo", checkout, "--review", "--plain"}, &out); err != nil {
		t.Fatalf("review with --repo failed: %v\n%s", err, out.String())
	}
	revRepo := out.String()
	if strings.Contains(revRepo, "Warning: no local project manifests found") {
		t.Fatalf("unexpected no-manifest warning when --repo points to checkout:\n%s", revRepo)
	}
	if !strings.Contains(revRepo, "npm/checkout-private-app") || !strings.Contains(revRepo, "pypi/checkout-py-app") {
		t.Fatalf("expected local workspace roots to be held in review output:\n%s", revRepo)
	}

	stdinReader = strings.NewReader(pipedCDX)
	out.Reset()
	if err := Run(context.Background(), []string{"--config", eB.config, "--stack", "sbom", "--file", "-", "--repo", checkout, "--plain"}, &out); err != nil {
		t.Fatalf("send with --repo failed: %v\n%s", err, out.String())
	}
	if strings.Contains(out.String(), "Warning: no local project manifests found") {
		t.Fatalf("unexpected no-manifest warning on send with --repo:\n%s", out.String())
	}
	reqs := fB.requests()
	if len(reqs) != 1 {
		t.Fatalf("expected 1 uploaded report, got %d", len(reqs))
	}
	wire := string(reqs[0].body)
	if strings.Contains(wire, "checkout-private-app") || strings.Contains(wire, "checkout-py-app") {
		t.Fatalf("uploaded payload leaked local workspace roots despite --repo:\n%s", wire)
	}
	if !strings.Contains(wire, `"certifi"`) {
		t.Fatalf("uploaded payload missing public certifi:\n%s", wire)
	}

	// (c) Running directly inside checkout without --repo: no spurious warning and roots held.
	if err := os.Chdir(checkout); err != nil {
		t.Fatal(err)
	}
	fC := newInbound(t, tokenA)
	eC := newEnv(t, fC, []byte(`{"components":[]}`), "")
	stdinReader = strings.NewReader(pipedCDX)
	out.Reset()
	if err := Run(context.Background(), []string{"--config", eC.config, "--stack", "sbom", "--file", "-", "--review", "--plain"}, &out); err != nil {
		t.Fatalf("review inside checkout failed: %v\n%s", err, out.String())
	}
	if strings.Contains(out.String(), "Warning: no local project manifests found") {
		t.Fatalf("spurious warning emitted inside checkout:\n%s", out.String())
	}

	// (d) Nonexistent --repo fails closed rather than silently dropping workspace holds.
	stdinReader = strings.NewReader(pipedCDX)
	out.Reset()
	err = Run(context.Background(), []string{"--config", eC.config, "--stack", "sbom", "--file", "-", "--repo", filepath.Join(outside, "does-not-exist"), "--review", "--plain"}, &out)
	if err == nil || !strings.Contains(err.Error(), "--repo directory not found") {
		t.Fatalf("expected fail-closed error for missing --repo, got %v", err)
	}
}
