package collect

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/PatchKeep/collectors/internal/reportwire"
)

// discoverManifests treats uv.lock and requirements.txt as
// scannable Python targets (preferring uv.lock over requirements.txt in the
// same folder), while keeping poetry.lock and Pipfile.lock hint-only.
func TestDiscoverPythonManifests(t *testing.T) {
	writeF := func(base, rel, content string) {
		t.Helper()
		p := filepath.Join(base, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	dir := t.TempDir()
	writeF(dir, "uv.lock", "version = 1\n")
	writeF(dir, "requirements.txt", "requests==2.32.3\n")
	writeF(dir, "worker/requirements.txt", "flask==3.0.0\n")
	writeF(dir, "legacy/poetry.lock", "[[package]]\n")
	writeF(dir, "old/Pipfile.lock", "{}\n")

	disc := discoverManifests(dir)
	if len(disc.Scannable) != 2 {
		t.Fatalf("expected 2 scannable targets (root uv.lock + worker requirements.txt), got %+v", disc.Scannable)
	}
	if disc.Scannable[0].RelDir != "." || disc.Scannable[0].Stack != "python" || disc.Scannable[0].Manifest != "uv.lock" {
		t.Fatalf("root should prefer uv.lock over requirements.txt: %+v", disc.Scannable[0])
	}
	if disc.Scannable[1].RelDir != "worker" || disc.Scannable[1].Stack != "python" || disc.Scannable[1].Manifest != "requirements.txt" {
		t.Fatalf("worker should scan requirements.txt: %+v", disc.Scannable[1])
	}
	if len(disc.Other) != 2 {
		t.Fatalf("expected 2 hint-only targets (poetry.lock, Pipfile.lock), got %+v", disc.Other)
	}
	for _, o := range disc.Other {
		if o.Scannable || o.Stack != "python" || (o.Manifest != "poetry.lock" && o.Manifest != "Pipfile.lock") {
			t.Fatalf("unexpected hint-only target: %+v", o)
		}
	}
}

// interactive Python stack helpers map to valid reportwire.Covers,
// readable source names, target detection, held manifest locations, and
// --stack python helper commands.
func TestInteractivePythonStack(t *testing.T) {
	if got := stackDisplayLabel("python"); got != "python" {
		t.Fatalf("stackDisplayLabel(python) = %q, want python", got)
	}
	cov := coversForStack("python")
	if cov != "requirement" || !slices.Contains(reportwire.Covers, cov) {
		t.Fatalf("coversForStack(python) = %q (valid reportwire.Covers=%v)", cov, reportwire.Covers)
	}
	if got := suggestSourceName("macbook", "python", "/Users/dev/svc", "."); got != "svc · python" {
		t.Fatalf("suggestSourceName = %q", got)
	}
	gotRescan := rescanCommand("/h/bin/patchkeep-inventory.sh", "/h/bin/patchkeep", "/h/s/source.json", "python", "/h/pyapp")
	if !strings.HasSuffix(gotRescan, "--repo /h/pyapp --stack python --send") {
		t.Fatalf("rescanCommand(python) = %q", gotRescan)
	}
	src := localSource{
		folder:  "/tmp/s",
		name:    "py-12345678",
		cfgPath: "/tmp/s/source.json",
	}
	cronLine, _, _ := buildCronEntryWith("/h/bin/patchkeep-inventory.sh", "/h/bin/patchkeep", src, "python", "/tmp/pyapp", "17 3 * * *")
	if !strings.Contains(cronLine, "--repo /tmp/pyapp --stack python --scheduled &&") ||
		!strings.Contains(cronLine, "/h/bin/patchkeep collect --config /tmp/s/source.json --scheduled") ||
		strings.Contains(cronLine, "--scheduled --send") {
		t.Fatalf("buildCronEntry(python) = %q", cronLine)
	}

	// detectTargets prefers uv.lock over requirements.txt, and detects requirements.txt alone.
	dUV := t.TempDir()
	if err := os.WriteFile(filepath.Join(dUV, "uv.lock"), []byte("version = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dUV, "requirements.txt"), []byte("requests==2.32.3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dtUV := detectTargets(dUV)
	if len(dtUV) != 1 || dtUV[0].stack != "python" || !strings.Contains(dtUV[0].hint, "uv.lock") {
		t.Fatalf("detectTargets(uv.lock+requirements.txt) = %+v", dtUV)
	}

	dReq := t.TempDir()
	if err := os.WriteFile(filepath.Join(dReq, "requirements.txt"), []byte("requests==2.32.3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dtReq := detectTargets(dReq)
	if len(dtReq) != 1 || dtReq[0].stack != "python" || !strings.Contains(dtReq[0].hint, "requirements.txt") {
		t.Fatalf("detectTargets(requirements.txt) = %+v", dtReq)
	}

	// attachHeldLocations resolves Python manifest paths for held pypi items.
	rev := []heldChoice{{identity: "pypi/corp-auth", reason: reasonRegistry}}
	attachHeldLocations([]discoveredTarget{{Stack: "python", Path: dUV, RelDir: "."}}, rev)
	if !strings.HasSuffix(rev[0].location, "uv.lock") {
		t.Fatalf("expected uv.lock held location, got %q", rev[0].location)
	}
}

// valid JSON that fails format detection returns an error
// matching errors.Is(err, ErrMalformed) with a secret-free schema hint naming
// expected top-level fields.
func TestProjectMalformedJSONHint(t *testing.T) {
	cases := []struct {
		name   string
		data   string
		format string
		secret string
	}{
		{"unknown-json-object", `{"name":"secret-private-pkg","packages":[]}`, "", "secret-private-pkg"},
		{"missing-omitted-count", `{"components":[{"ecosystem":"pypi","name":"secret-mod","version":"1.0.0"}]}`, "projection", "secret-mod"},
		{"spdx-3", `{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":[]}`, "", "spdx.org"},
		{"format-mismatch", `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[{"SPDXID":"SPDXRef-a","name":"secret-pkg"}]}`, "cyclonedx", "secret-pkg"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Project([]byte(tc.data), tc.format, Rules{})
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("expected errors.Is(err, ErrMalformed), got %v", err)
			}
			msg := err.Error()
			for _, want := range []string{"omitted_count", "components", "bomFormat", "spdxVersion"} {
				if !strings.Contains(msg, want) {
					t.Fatalf("error %q missing expected field hint %q", msg, want)
				}
			}
			if strings.Contains(msg, tc.secret) {
				t.Fatalf("leak: error %q echoed input string %q", msg, tc.secret)
			}
		})
	}
}

// --keep-local pypi/<name> holds a public-looking PyPI package local
// (e.g. a private internal package pinned in requirements.txt when the private
// index is configured in pip.conf), and --track sends it again.
func TestPyPIKeepLocalAndTrack(t *testing.T) {
	cdx := `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "components": [
    {"type": "library", "name": "requests", "version": "2.32.3", "purl": "pkg:pypi/requests@2.32.3"},
    {"type": "library", "name": "private-corp-pkg", "version": "1.2.0", "purl": "pkg:pypi/private-corp-pkg@1.2.0"}
  ]
}`
	kept, err := Project([]byte(cdx), "cyclonedx", Rules{Consent: Consent{KeepLocal: []string{"pypi/private-corp-pkg"}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(kept.Rows) != 1 || kept.Rows[0].Name != "requests" {
		t.Fatalf("expected only requests sent when private-corp-pkg is kept local, got %+v", kept.Rows)
	}
	if len(kept.Kept) != 1 || kept.Kept[0].Identity() != "pypi/private-corp-pkg" || kept.Kept[0].Reason != reasonChosen || kept.Omitted != 1 {
		t.Fatalf("expected private-corp-pkg in Kept (%s), got kept=%+v omitted=%d", reasonChosen, kept.Kept, kept.Omitted)
	}

	tracked, err := Project([]byte(cdx), "cyclonedx", Rules{Consent: Consent{Track: []string{"pypi/private-corp-pkg"}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(tracked.Rows) != 2 || len(tracked.Tracked) != 1 || tracked.Tracked[0].Identity() != "pypi/private-corp-pkg" || tracked.Omitted != 0 {
		t.Fatalf("expected private-corp-pkg tracked back into Rows, got rows=%+v tracked=%+v omitted=%d", tracked.Rows, tracked.Tracked, tracked.Omitted)
	}
}

type pythonCronHarness struct {
	inbound *inbound
	env     *env
	repoDir string
	logFile string
	runCron func() error
}

func setupPythonCronHarness(t *testing.T) pythonCronHarness {
	t.Helper()
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	helperPath, err := filepath.Abs("../../scripts/patchkeep-inventory.sh")
	if err != nil {
		t.Fatal(err)
	}
	pkBin := filepath.Join(t.TempDir(), "patchkeep")
	build := exec.Command("go", "build", "-mod=readonly", "-o", pkBin, "../../cmd/patkp")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build patchkeep: %v\n%s", err, out)
	}

	f := newInbound(t, tokenA)
	e := newEnv(t, f, []byte("{}"), "")
	repoDir := t.TempDir()
	src := localSource{
		folder:  e.dir,
		name:    "py-cron-test",
		cfgPath: e.config,
	}
	cronLine, marker, logFile := buildCronEntryWith(helperPath, pkBin, src, "python", repoDir, "17 3 * * *")
	cronCmd := strings.TrimPrefix(cronLine, "17 3 * * * ")
	cronCmd = strings.TrimSuffix(cronCmd, " "+marker)
	return pythonCronHarness{
		inbound: f,
		env:     e,
		repoDir: repoDir,
		logFile: logFile,
		runCron: func() error {
			return exec.Command("/bin/sh", "-c", cronCmd).Run()
		},
	}
}

// execute the exact two-stage command produced by
// buildCronEntryWith against a temporary Python repo and mock Inbound server:
// (a) changing a pin succeeds and sends the updated pin, and
// (b) a failed generation exits non-zero, skips patchkeep collect (0 Inbound
// requests), and leaves the prior inventory and log clean.
func TestBuildCronEntryExecution(t *testing.T) {
	h := setupPythonCronHarness(t)
	reqFile := filepath.Join(h.repoDir, "requirements.txt")
	if err := os.WriteFile(reqFile, []byte("requests==2.32.2\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// (a) Initial run and pin update both succeed and send updated version.
	if err := h.runCron(); err != nil {
		logBytes, _ := os.ReadFile(h.logFile)
		t.Fatalf("initial cron run failed: %v\n%s", err, logBytes)
	}
	if err := os.WriteFile(reqFile, []byte("requests==2.32.3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.runCron(); err != nil {
		logBytes, _ := os.ReadFile(h.logFile)
		t.Fatalf("pin-update cron run failed: %v\n%s", err, logBytes)
	}
	reqs := h.inbound.requests()
	if len(reqs) != 2 {
		t.Fatalf("expected 2 Inbound requests across two valid cron runs, got %d", len(reqs))
	}
	var lastBody body
	if err := json.Unmarshal(reqs[1].body, &lastBody); err != nil {
		t.Fatal(err)
	}
	if len(lastBody.Components) != 1 || lastBody.Components[0] != (Row{Ecosystem: "pypi", Name: "requests", Version: "2.32.3"}) {
		t.Fatalf("expected updated requests==2.32.3 in 2nd request, got %+v", lastBody.Components)
	}
	goodInv, err := os.ReadFile(filepath.Join(h.env.dir, "inventory.json"))
	if err != nil {
		t.Fatal(err)
	}

	// (b) Failed generation (unpinned range) exits non-zero, skips collect, and sends 0 new requests.
	if err := os.WriteFile(reqFile, []byte("streamlit>=1.38.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.runCron(); err == nil {
		t.Fatal("expected unpinned cron run to exit non-zero")
	}
	if got := len(h.inbound.requests()); got != 2 {
		t.Fatalf("expected failed cron run to skip patchkeep collect (still 2 requests), got %d", got)
	}
	afterInv, err := os.ReadFile(filepath.Join(h.env.dir, "inventory.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(afterInv) != string(goodInv) {
		t.Fatal("prior inventory.json changed after failed scheduled generation")
	}
	logBytes, _ := os.ReadFile(h.logFile)
	if strings.Contains(string(logBytes), "streamlit") || strings.Contains(string(logBytes), "requests") {
		t.Fatalf("leak: scheduled log leaked package names:\n%s", logBytes)
	}
}

// verify the scheduled two-stage command against
// marker-qualified multi-version uv.lock files:
// (a) complete two-version lock succeeds and emits both versions,
// (b) omitting the second [[package]] block fails and skips collect, and
// (c) mismatched dependency source on the same name/version fails and skips collect.
func TestBuildCronEntryUVLockReconciliation(t *testing.T) {
	h := setupPythonCronHarness(t)
	lockPath := filepath.Join(h.repoDir, "uv.lock")

	completeLock := `version = 1

[[package]]
name = "root-app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
  { name = "requests", version = "2.32.3", source = { registry = "https://pypi.org/simple" }, marker = "python_version < '3.12'" },
  { name = "requests", version = "2.32.4", source = { registry = "https://pypi.org/simple" }, marker = "python_version >= '3.12'" },
]

[[package]]
name = "requests"
version = "2.32.3"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "requests"
version = "2.32.4"
source = { registry = "https://pypi.org/simple" }
`
	if err := os.WriteFile(lockPath, []byte(completeLock), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.runCron(); err != nil {
		logBytes, _ := os.ReadFile(h.logFile)
		t.Fatalf("complete two-version uv.lock cron run failed: %v\n%s", err, logBytes)
	}
	reqs := h.inbound.requests()
	if len(reqs) != 1 {
		t.Fatalf("expected 1 Inbound request for valid two-version uv.lock, got %d", len(reqs))
	}
	var gotBody body
	if err := json.Unmarshal(reqs[0].body, &gotBody); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(gotBody.Components, Row{Ecosystem: "pypi", Name: "requests", Version: "2.32.3"}) ||
		!slices.Contains(gotBody.Components, Row{Ecosystem: "pypi", Name: "requests", Version: "2.32.4"}) {
		t.Fatalf("expected both requests 2.32.3 and 2.32.4 in Inbound payload, got %+v", gotBody.Components)
	}
	goodInv, err := os.ReadFile(filepath.Join(h.env.dir, "inventory.json"))
	if err != nil {
		t.Fatal(err)
	}

	omittedSecondVersion := `version = 1

[[package]]
name = "root-app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
  { name = "requests", version = "2.32.3", source = { registry = "https://pypi.org/simple" }, marker = "python_version < '3.12'" },
  { name = "requests", version = "2.32.4", source = { registry = "https://pypi.org/simple" }, marker = "python_version >= '3.12'" },
]

[[package]]
name = "requests"
version = "2.32.3"
source = { registry = "https://pypi.org/simple" }
`
	mismatchedSource := `version = 1

[[package]]
name = "root-app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
  { name = "requests", version = "2.32.4", source = { registry = "https://pypi.corp.example/simple" } },
]

[[package]]
name = "requests"
version = "2.32.4"
source = { registry = "https://pypi.org/simple" }
`

	for _, tc := range []struct {
		name string
		lock string
	}{
		{"omitted second version", omittedSecondVersion},
		{"mismatched source", mismatchedSource},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(lockPath, []byte(tc.lock), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := h.runCron(); err == nil {
				t.Fatalf("%s: expected cron run to fail", tc.name)
			}
			if got := len(h.inbound.requests()); got != 1 {
				t.Fatalf("%s: expected 0 new Inbound requests (still 1), got %d", tc.name, got)
			}
			afterInv, err := os.ReadFile(filepath.Join(h.env.dir, "inventory.json"))
			if err != nil {
				t.Fatal(err)
			}
			if string(afterInv) != string(goodInv) {
				t.Fatalf("%s: prior inventory.json changed after failed generation", tc.name)
			}
		})
	}
}

// verify in-memory Git revision comparison during
// scheduled two-stage cron runs without leaking secrets, queries, or commit SHAs.
func TestBuildCronEntryUVLockGitCommitMismatch(t *testing.T) {
	h := setupPythonCronHarness(t)
	lockPath := filepath.Join(h.repoDir, "uv.lock")
	commitA := "aaaaaaa111111122222223333333444444455555"
	commitB := "bbbbbbb222222233333334444444555555566666"

	validA := `version = 1

[[package]]
name = "root-app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
  { name = "requests", version = "2.32.3", source = { registry = "https://pypi.org/simple" } },
  { name = "private-lib", version = "0.1.0", source = { git = "https://github.com/org/private-lib.git#` + commitA + `" } },
]

[[package]]
name = "requests"
version = "2.32.3"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "private-lib"
version = "0.1.0"
source = { git = "https://github.com/org/private-lib.git#` + commitA + `" }
`
	if err := os.WriteFile(lockPath, []byte(validA), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.runCron(); err != nil {
		logBytes, _ := os.ReadFile(h.logFile)
		t.Fatalf("initial Git uv.lock cron run failed: %v\n%s", err, logBytes)
	}
	reqs := h.inbound.requests()
	if len(reqs) != 1 {
		t.Fatalf("expected 1 Inbound request after valid Git uv.lock run, got %d", len(reqs))
	}
	var firstBody body
	if err := json.Unmarshal(reqs[0].body, &firstBody); err != nil {
		t.Fatal(err)
	}
	if len(firstBody.Components) != 1 || firstBody.Components[0] != (Row{Ecosystem: "pypi", Name: "requests", Version: "2.32.3"}) {
		t.Fatalf("expected only public requests 2.32.3 sent (private-lib held local), got %+v", firstBody.Components)
	}
	goodInv, err := os.ReadFile(filepath.Join(h.env.dir, "inventory.json"))
	if err != nil {
		t.Fatal(err)
	}

	mismatch := `version = 1

[[package]]
name = "root-app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
  { name = "requests", version = "2.32.4", source = { registry = "https://pypi.org/simple" } },
  { name = "private-lib", version = "0.1.0", source = { git = "https://github.com/org/private-lib.git#` + commitA + `" } },
]

[[package]]
name = "requests"
version = "2.32.4"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "private-lib"
version = "0.1.0"
source = { git = "https://github.com/org/private-lib.git#` + commitB + `" }
`
	if err := os.WriteFile(lockPath, []byte(mismatch), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.runCron(); err == nil {
		t.Fatal("expected Git commit mismatch cron run to exit non-zero")
	}
	if got := len(h.inbound.requests()); got != 1 {
		t.Fatalf("expected failed Git commit mismatch run to skip patchkeep collect (still 1 request), got %d", got)
	}
	afterMismatchInv, err := os.ReadFile(filepath.Join(h.env.dir, "inventory.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(afterMismatchInv) != string(goodInv) {
		t.Fatal("prior inventory.json changed after Git commit mismatch refusal")
	}
	logBytes, _ := os.ReadFile(h.logFile)
	for _, forbidden := range []string{"requests", "private-lib", "github.com", "private-lib.git", commitA, commitB} {
		if strings.Contains(string(logBytes), forbidden) {
			t.Fatalf("leak: refresh.log leaked %q:\n%s", forbidden, logBytes)
		}
	}

	validB := `version = 1

[[package]]
name = "root-app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
  { name = "requests", version = "2.32.4", source = { registry = "https://pypi.org/simple" } },
  { name = "private-lib", version = "0.1.0", source = { git = "https://user:topsecret@github.com/org/private-lib.git?token=qsecret#` + commitB + `" } },
]

[[package]]
name = "requests"
version = "2.32.4"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "private-lib"
version = "0.1.0"
source = { git = "https://user:topsecret@github.com/org/private-lib.git?token=qsecret#` + commitB + `" }
`
	if err := os.WriteFile(lockPath, []byte(validB), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.runCron(); err != nil {
		logBytes, _ := os.ReadFile(h.logFile)
		t.Fatalf("matching commit B cron run failed: %v\n%s", err, logBytes)
	}
	reqs = h.inbound.requests()
	if len(reqs) != 2 {
		t.Fatalf("expected 2 Inbound requests after valid commit B run, got %d", len(reqs))
	}
	var secondBody body
	if err := json.Unmarshal(reqs[1].body, &secondBody); err != nil {
		t.Fatal(err)
	}
	if len(secondBody.Components) != 1 || secondBody.Components[0] != (Row{Ecosystem: "pypi", Name: "requests", Version: "2.32.4"}) {
		t.Fatalf("expected updated requests 2.32.4 sent (private-lib held local), got %+v", secondBody.Components)
	}
	finalInv, err := os.ReadFile(filepath.Join(h.env.dir, "inventory.json"))
	if err != nil {
		t.Fatal(err)
	}
	finalLog, _ := os.ReadFile(h.logFile)
	for _, secret := range []string{"topsecret", "qsecret", commitA, commitB} {
		if strings.Contains(string(finalInv), secret) {
			t.Fatalf("leak: inventory.json contains %q", secret)
		}
		if strings.Contains(string(reqs[1].body), secret) {
			t.Fatalf("leak: Inbound payload contains %q", secret)
		}
		if strings.Contains(string(finalLog), secret) {
			t.Fatalf("leak: refresh.log contains %q", secret)
		}
	}
}
