package collect

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
	"time"
)

// A child collector for TestStagedRestart, which kills it mid-upload.
func TestMain(m *testing.M) {
	if a := os.Getenv("PK_COLLECT_CHILD"); a != "" {
		var args []string
		json.Unmarshal([]byte(a), &args)
		if err := Run(context.Background(), args, os.Stdout); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// inbound is a fake Inbound with 's responses: 202 holds a
// chunk, 204 commits or replays, 409 is a changed chunk or header, 401 an
// unknown token. It records every request it receives. Unlike report.accept
// it keeps an open run across a rotation, which no test here relies on.
type inbound struct {
	t      *testing.T
	srv    *httptest.Server
	ca     string
	mu     sync.Mutex
	tokens map[string]bool
	seen   []seen
	runs   map[string]*fakeRun
	// commits counts accepted observations.
	commits int
	// hook may answer a request itself; it runs after the request is
	// recorded and before the fake processes it.
	hook func(w http.ResponseWriter, r *http.Request, b body) bool
	// after may replace the answer once the fake has processed it.
	after func(w http.ResponseWriter, b body, status int) bool
}

type seen struct {
	method, path string
	body         []byte
}

type fakeRun struct {
	head      string
	chunks    map[int]string
	rows      map[int][]Row
	committed bool
}

func newInbound(t *testing.T, tokens ...string) *inbound {
	f := &inbound{t: t, tokens: map[string]bool{}, runs: map[string]*fakeRun{}}
	for _, tok := range tokens {
		f.tokens[tok] = true
	}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	f.ca = filepath.Join(t.TempDir(), "inbound.crt")
	os.WriteFile(f.ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.srv.Certificate().Raw}), 0o600)
	return f
}

func (f *inbound) serve(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.seen = append(f.seen, seen{r.Method, r.URL.Path, raw})
	hook, after := f.hook, f.after
	f.mu.Unlock()
	if r.Method != "POST" || r.URL.Path != "/v1/reports" {
		w.WriteHeader(404)
		return
	}
	var b body
	if json.Unmarshal(raw, &b) != nil || b.Components == nil {
		w.WriteHeader(400)
		return
	}
	if hook != nil && hook(w, r, b) {
		return
	}
	status := f.accept(r.Header.Get("Authorization"), b)
	if after != nil && after(w, b, status) {
		return
	}
	w.WriteHeader(status)
}

func (f *inbound) accept(auth string, b body) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	token, _ := strings.CutPrefix(auth, "Bearer ")
	if !f.tokens[token] {
		return 401
	}
	index, count := 0, 1
	if b.Chunk != nil {
		index, count = b.Chunk.Index, b.Chunk.Count
	}
	head := fmt.Sprint(b.Sequence, b.Collected, b.Omitted, count)
	rows, _ := json.Marshal(b.Components)
	digest := fmt.Sprintf("%x", sha256.Sum256(rows))
	// A run ID is the source's in every epoch, as in report.accept: a run
	// committed under a retired token and resent under its successor is a
	// replay.
	key := b.Run
	run := f.runs[key]
	if run == nil {
		run = &fakeRun{head: head, chunks: map[int]string{}, rows: map[int][]Row{}}
		f.runs[key] = run
	}
	if run.head != head {
		return 409
	}
	if d, ok := run.chunks[index]; ok {
		if d != digest {
			return 409
		}
		if run.committed {
			return 204
		}
		return 202
	}
	if run.committed {
		return 409
	}
	run.chunks[index], run.rows[index] = digest, b.Components
	if len(run.chunks) < count {
		return 202
	}
	run.committed = true
	f.commits++
	return 204
}

// requests returns the bodies received so far.
func (f *inbound) requests() []seen {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]seen{}, f.seen...)
}

// count returns the commits, runs and rows held.
func (f *inbound) count() (commits, runs, rows int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, run := range f.runs {
		for _, r := range run.rows {
			rows += len(r)
		}
	}
	return f.commits, len(f.runs), rows
}

func (f *inbound) allow(tokens ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokens = map[string]bool{}
	for _, t := range tokens {
		f.tokens[t] = true
	}
}

// set installs the hooks before the collector starts; a child process
// gives the race detector no other ordering.
func (f *inbound) set(hook func(http.ResponseWriter, *http.Request, body) bool, after func(http.ResponseWriter, body, int) bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hook, f.after = hook, after
}

// onlyPosts checks that the collector made no request but POST /v1/reports.
func (f *inbound) onlyPosts() {
	for _, s := range f.requests() {
		if s.method != "POST" || s.path != "/v1/reports" {
			f.t.Fatalf("collector sent %s %s", s.method, s.path)
		}
	}
}

// env is one source's collector configuration in a directory whose name is
// itself a private marker.
type env struct {
	t      *testing.T
	dir    string
	config string
	token  string
	f      *inbound
}

const tokenA = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

func newEnv(t *testing.T, f *inbound, input []byte, format string, private ...string) *env {
	dir := filepath.Join(t.TempDir(), "privpath-marker")
	os.MkdirAll(dir, 0o700)
	e := &env{t: t, dir: dir, config: filepath.Join(dir, "source.json"), f: f}
	e.setToken(tokenA)
	os.WriteFile(filepath.Join(dir, "inventory.json"), input, 0o600)
	cfg := Config{Source: "4b0e6a43-6f6e-4c4e-9b53-0d86b1f2a001", URL: f.srv.URL, CA: f.ca, Token: "source.token",
		Spool: "spool", Input: "inventory.json", Format: format, Private: private, Consent: "consent.json"}
	data, _ := json.Marshal(cfg)
	os.WriteFile(e.config, data, 0o600)
	return e
}

func (e *env) setToken(tok string) {
	e.token = tok
	os.WriteFile(filepath.Join(e.dir, "source.token"), []byte(tok+"\n"), 0o600)
}

func (e *env) run(args ...string) (string, error) {
	var out bytes.Buffer
	err := Run(context.Background(), append([]string{"--config", e.config}, args...), &out)
	return out.String(), err
}

func (e *env) state() State {
	var st State
	data, err := os.ReadFile(filepath.Join(e.dir, "spool", "state.json"))
	if err != nil {
		return st
	}
	json.Unmarshal(data, &st)
	return st
}

// spoolFiles returns every file under the spool directory.
func (e *env) spoolFiles() string {
	var all strings.Builder
	filepath.Walk(filepath.Join(e.dir, "spool"), func(p string, info os.FileInfo, err error) error {
		if err == nil && info.Mode().IsRegular() {
			b, _ := os.ReadFile(p)
			all.Write(b)
			all.WriteByte('\n')
		}
		return nil
	})
	return all.String()
}

// previewLines are the review lines that are request bodies.
func previewLines(out string) string {
	var b strings.Builder
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(nil, 2<<20)
	for sc.Scan() {
		if strings.HasPrefix(sc.Text(), "{") {
			b.WriteString(sc.Text() + "\n")
		}
	}
	return b.String()
}

// The seeded SBOM: private paths, internal hosts, a private
// registry scope, private package names and environment fields, beside
// public npm and Go packages.
const cyclonedx = `{
  "bomFormat": "CycloneDX", "specVersion": "1.5",
  "metadata": {
    "timestamp": "2026-11-28T09:00:00Z",
    "component": {"type": "application", "name": "acme-portal", "version": "2.0.0", "purl": "pkg:npm/acme-portal@2.0.0", "bom-ref": "/Users/alice/secret-project"},
    "properties": [{"name": "build:host", "value": "ci7.corp.internal"}, {"name": "env:DEPLOY_KEY", "value": "ENV_SECRET_MARKER"}]
  },
  "components": [
    {"type": "library", "name": "express", "version": "4.18.2", "purl": "pkg:npm/express@4.18.2",
     "externalReferences": [{"type": "distribution", "url": "https://registry.npmjs.org/express/-/express-4.18.2.tgz"}],
     "properties": [{"name": "syft:location:0:path", "value": "/Users/alice/secret-project/package-lock.json"}]},
    {"type": "library", "name": "lodash", "version": "4.17.21+build.zqmarkver.corp.internal", "purl": "pkg:npm/lodash@4.17.21%2Bbuild.zqmarkver.corp.internal"},
    {"type": "library", "group": "@acme-private", "name": "widgets", "version": "1.2.0", "purl": "pkg:npm/%40acme-private/widgets@1.2.0"},
    {"type": "library", "name": "acme-billing-core", "version": "3.0.0", "purl": "pkg:npm/acme-billing-core@3.0.0?repository_url=https://npm.corp-registry.internal"},
    {"type": "library", "name": "left-pad-internal", "version": "1.0.0", "purl": "pkg:npm/left-pad-internal@1.0.0",
     "externalReferences": [{"type": "distribution", "url": "https://npm.corp-registry.internal/left-pad-internal-1.0.0.tgz"}]},
    {"type": "library", "name": "acme-tool", "purl": "pkg:npm/acme-tool@file:../secret-project/tools"},
    {"type": "library", "name": "svc", "version": "v1.4.0", "purl": "pkg:golang/git.corp.internal/team/svc@v1.4.0"},
    {"type": "library", "name": "golang.org/x/net", "version": "v0.17.0", "purl": "pkg:golang/golang.org/x/net@v0.17.0",
     "components": [{"type": "library", "name": "uuid", "version": "v1.6.0+zqmarkgover", "purl": "pkg:golang/github.com/google/uuid@v1.6.0+zqmarkgover"}]},
    {"type": "file", "name": "/Users/alice/secret-project/vendor/thing.so"},
    {"type": "file", "name": "/Users/alice/secret-project/vendor/thing2.so"},
    {"type": "library", "name": "stdlib", "version": "go1.22.5", "purl": "pkg:golang/stdlib@1.22.5"},
    {"type": "library", "name": "zlib", "version": "1.3.1", "purl": "pkg:conan/zlib@1.3.1"}
  ]
}`

// The same components as SPDX 2.3, flattened.
const spdx = `{
  "spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "name": "/Users/alice/secret-project",
  "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-root"}],
  "creationInfo": {"created": "2026-11-28T09:00:00Z", "creators": ["Tool: example", "Organization: ci7.corp.internal"]},
  "packages": [
    {"SPDXID": "SPDXRef-root", "name": "acme-portal", "versionInfo": "2.0.0", "downloadLocation": "NOASSERTION",
     "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:npm/acme-portal@2.0.0"}]},
    {"SPDXID": "SPDXRef-13", "name": "/Users/alice/secret-project/vendor/thing.so", "downloadLocation": "NOASSERTION"},
    {"SPDXID": "SPDXRef-1", "name": "express", "versionInfo": "4.18.2", "downloadLocation": "https://registry.npmjs.org/express/-/express-4.18.2.tgz",
     "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:npm/express@4.18.2"}]},
    {"SPDXID": "SPDXRef-2", "name": "lodash", "versionInfo": "4.17.21+build.zqmarkver.corp.internal", "downloadLocation": "NOASSERTION",
     "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:npm/lodash@4.17.21%2Bbuild.zqmarkver.corp.internal"}]},
    {"SPDXID": "SPDXRef-3", "name": "@acme-private/widgets", "versionInfo": "1.2.0", "downloadLocation": "NOASSERTION",
     "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:npm/%40acme-private/widgets@1.2.0"}]},
    {"SPDXID": "SPDXRef-4", "name": "acme-billing-core", "versionInfo": "3.0.0", "downloadLocation": "NOASSERTION",
     "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:npm/acme-billing-core@3.0.0?repository_url=https://npm.corp-registry.internal"}]},
    {"SPDXID": "SPDXRef-5", "name": "left-pad-internal", "versionInfo": "1.0.0", "downloadLocation": "https://npm.corp-registry.internal/left-pad-internal-1.0.0.tgz",
     "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:npm/left-pad-internal@1.0.0"}]},
    {"SPDXID": "SPDXRef-6", "name": "acme-tool", "downloadLocation": "NOASSERTION",
     "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:npm/acme-tool@file:../secret-project/tools"}]},
    {"SPDXID": "SPDXRef-7", "name": "git.corp.internal/team/svc", "versionInfo": "v1.4.0", "downloadLocation": "NOASSERTION",
     "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:golang/git.corp.internal/team/svc@v1.4.0"}]},
    {"SPDXID": "SPDXRef-8", "name": "golang.org/x/net", "versionInfo": "v0.17.0", "downloadLocation": "NOASSERTION",
     "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:golang/golang.org/x/net@v0.17.0"}]},
    {"SPDXID": "SPDXRef-9", "name": "github.com/google/uuid", "versionInfo": "v1.6.0+zqmarkgover", "downloadLocation": "NOASSERTION",
     "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:golang/github.com/google/uuid@v1.6.0+zqmarkgover"}]},
    {"SPDXID": "SPDXRef-10", "name": "stdlib", "versionInfo": "go1.22.5", "downloadLocation": "NOASSERTION",
     "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:golang/stdlib@1.22.5"}]},
    {"SPDXID": "SPDXRef-11", "name": "zlib", "versionInfo": "1.3.1", "downloadLocation": "NOASSERTION",
     "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:conan/zlib@1.3.1"}]},
    {"SPDXID": "SPDXRef-12", "name": "/Users/alice/secret-project/vendor/thing2.so", "downloadLocation": "NOASSERTION"}
  ]
}`

// Markers that may appear nowhere: not in the preview, the bytes sent, the
// spool, the output or an error.
var never = []string{"secret-project", "ci7.corp.internal", "ENV_SECRET_MARKER", "privpath-marker", "/Users/alice", "zqmark", tokenA}

// neverButPath is never without the source folder's own name, which the
// interactive display shows in its title and Next commands;
// --scheduled and --review --full still never print it.
func neverButPath() []string {
	var out []string
	for _, m := range never {
		if m != "privpath-marker" {
			out = append(out, m)
		}
	}
	return out
}

// Held identities: never sent, never in the preview, only in the review's
// list of what stays local, so the owner can choose. acme-portal is the
// inventory's own subject.
var held = []string{"acme-private", "acme-billing-core", "left-pad-internal", "git.corp.internal", "corp-registry", "acme-tool", "acme-portal"}

var publicRows = []Row{
	{Ecosystem: "golang", Name: "github.com/google/uuid", Version: "v1.6.0"},
	{Ecosystem: "golang", Name: "golang.org/x/net", Version: "v0.17.0"},
	{Ecosystem: "golang", Name: "stdlib", Version: "go1.22.5"},
	{Ecosystem: "npm", Name: "express", Version: "4.18.2"},
	{Ecosystem: "npm", Name: "lodash", Version: "4.17.21"},
}

func absent(t *testing.T, where, text string, markers []string) {
	t.Helper()
	for _, m := range markers {
		if strings.Contains(text, m) {
			t.Fatalf("%s contains %q", where, m)
		}
	}
}

// only public rows leave the machine.
func TestCollectProjection(t *testing.T) {
	for _, tc := range []struct{ name, input string }{{"CycloneDX", cyclonedx}, {"SPDX", spdx}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newInbound(t, tokenA)
			e := newEnv(t, f, []byte(tc.input), "", "@acme-private/*")
			review, err := e.run("--review", "--full")
			if err != nil {
				t.Fatal(err)
			}
			if len(f.requests()) != 0 || e.state().Pending != nil {
				t.Fatal("review sent or spooled a run")
			}
			preview := previewLines(review)
			absent(t, "preview", preview, append(never, held...))
			absent(t, "review", review, never)
			// The owner's summary names the owner's own folder in its title
			// and Next commands, and nothing else private.
			human, err := e.run("--review")
			if err != nil || !strings.Contains(human, "4 held on this machine until you choose") || !strings.Contains(human, "--keep-local-held") {
				t.Fatalf("%v\n%s", err, human)
			}
			absent(t, "summary", human, neverButPath())
			for _, h := range []string{"npm/@acme-private/widgets", "npm/acme-billing-core", "npm/left-pad-internal", "golang/git.corp.internal/team/svc", "npm/acme-portal"} {
				if !strings.Contains(review, "  "+h+"  (") {
					t.Fatalf("review does not list %s as awaiting a choice:\n%s", h, review)
				}
			}
			if !strings.Contains(review, "  npm/acme-portal  (the inventory's own subject") || !strings.Contains(review, "2  no package URL") || !strings.Contains(review, "1  package type not monitored") || !strings.Contains(review, "1  name Inbound cannot take") {
				t.Fatalf("counted omissions:\n%s", review)
			}

			// The spool's sent form, as the first request arrives.
			var spooled string
			f.set(func(w http.ResponseWriter, r *http.Request, b body) bool {
				if spooled == "" {
					spooled = e.spoolFiles()
				}
				return false
			}, nil)
			out, err := e.run()
			if err != nil {
				t.Fatal(err)
			}
			absent(t, "output", out, append(neverButPath(), held...))
			absent(t, "spool", spooled, append(never, held...))
			sent := f.requests()
			if len(sent) != 1 || !strings.Contains(spooled, string(sent[0].body)) {
				t.Fatalf("expected one request whose bytes are the spooled run, got %d", len(sent))
			}
			absent(t, "sent bytes", string(sent[0].body), append(never, held...))
			// The preview showed exactly these bytes, but for the run header.
			var got, shown body
			json.Unmarshal(sent[0].body, &got)
			json.Unmarshal([]byte(strings.TrimSpace(preview)), &shown)
			if !reflect.DeepEqual(got.Components, publicRows) || !reflect.DeepEqual(shown.Components, publicRows) || got.Omitted != 9 || shown.Omitted != 9 {
				t.Fatalf("sent %+v omitted %d; previewed %+v omitted %d", got.Components, got.Omitted, shown.Components, shown.Omitted)
			}
			if e.state().Pending != nil || e.spoolFiles() == spooled {
				t.Fatal("spool not cleared after 204")
			}
			f.onlyPosts()
		})
	}
	// A build host in a prerelease never leaves the machine: not for an npm
	// or Go row, and not for a row the owner tracks, which is sent without
	// its version.
	t.Run("HostInPrerelease", func(t *testing.T) {
		sbom := `{"bomFormat":"CycloneDX","components":[
		  {"purl":"pkg:npm/react-dom@18.2.0-ci.zqprivhost.com"},
		  {"purl":"pkg:golang/github.com/pub/mod@v1.2.3-ci.zqprivgo.com"},
		  {"purl":"pkg:npm/%40zqprivscope/tracked@1.0.0-build.zqprivtrk.net"},
		  {"purl":"pkg:npm/express@4.18.2"}]}`
		f := newInbound(t, tokenA)
		e := newEnv(t, f, []byte(sbom), "cyclonedx", "@zqprivscope/*")
		if _, err := e.run("--track", "npm/@zqprivscope/tracked"); err != nil {
			t.Fatal(err)
		}
		if _, err := e.run(); err != nil {
			t.Fatal(err)
		}
		sent := f.requests()
		if len(sent) != 1 {
			t.Fatalf("expected one request, got %d", len(sent))
		}
		absent(t, "sent bytes", string(sent[0].body), []string{"zqprivhost", "zqprivgo", "zqprivtrk"})
		var b body
		json.Unmarshal(sent[0].body, &b)
		if !reflect.DeepEqual(b.Components, []Row{{Ecosystem: "npm", Name: "@zqprivscope/tracked", Version: ""}, {Ecosystem: "npm", Name: "express", Version: "4.18.2"}}) || b.Omitted != 2 {
			t.Fatalf("sent %+v omitted %d", b.Components, b.Omitted)
		}
	})
}

// CycloneDX and SPDX inputs for the same components project to the same
// rows and omissions.
func TestCollectFormatsAgree(t *testing.T) {
	rules := Rules{Private: []string{"@acme-private/*"}}
	c, err := Project([]byte(cyclonedx), "", rules)
	if err != nil {
		t.Fatal(err)
	}
	s, err := Project([]byte(spdx), "", rules)
	if err != nil {
		t.Fatal(err)
	}
	if c.Format != "CycloneDX" || s.Format != "SPDX" {
		t.Fatal("formats", c.Format, s.Format)
	}
	c.Format, s.Format = "", ""
	if !reflect.DeepEqual(c, s) {
		t.Fatalf("CycloneDX %+v\nSPDX %+v", c, s)
	}
	if !reflect.DeepEqual(c.Rows, publicRows) || c.Omitted != 9 || len(c.Pending) != 5 || c.Packages != 9 {
		t.Fatalf("%+v", c)
	}
	// documentDescribes names the subject as the relationship does.
	described := strings.Replace(spdx, `"relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-root"}],`,
		`"documentDescribes": ["SPDXRef-root"],`, 1)
	if d, err := Project([]byte(described), "", rules); err != nil || described == spdx || d.Format != "SPDX" || !reflect.DeepEqual(d.Pending, s.Pending) {
		t.Fatalf("documentDescribes: %+v %v", d.Pending, err)
	}
	// A format named in the config must match the document.
	if _, err := Project([]byte(spdx), "cyclonedx", rules); !errors.Is(err, ErrMalformed) {
		t.Fatal("SPDX read as CycloneDX", err)
	}
}

// Identifier rules applied before anything is spooled.
func TestCollectIdentifiers(t *testing.T) {
	for _, tc := range []struct {
		row     Row
		sent    Row
		outcome string // sent, held or counted
	}{
		{Row{Ecosystem: "golang", Name: "stdlib", Version: "go1.22.5 X:boringcrypto"}, Row{Ecosystem: "golang", Name: "stdlib", Version: "go1.22.5"}, "sent"},
		{Row{Ecosystem: "golang", Name: "stdlib", Version: "devel go1.23-abc"}, Row{Ecosystem: "golang", Name: "stdlib", Version: ""}, "sent"},
		{Row{Ecosystem: "golang", Name: "stdlib", Version: "1.21.0"}, Row{Ecosystem: "golang", Name: "stdlib", Version: "go1.21.0"}, "sent"},
		{Row{Ecosystem: "npm", Name: "stdlib", Version: "1.0.0"}, Row{Ecosystem: "npm", Name: "stdlib", Version: "1.0.0"}, "sent"},
		{Row{Ecosystem: "golang", Name: "patkp.com/drill/c0000aaaa", Version: "v1.0.0"}, Row{}, "counted"},
		{Row{Ecosystem: "golang", Name: "mycorp/lib", Version: "v1.0.0"}, Row{}, "held"},
		{Row{Ecosystem: "golang", Name: "10.0.0.7/lib", Version: "v1.0.0"}, Row{}, "held"},
		{Row{Ecosystem: "golang", Name: "git.example.com:8443/lib", Version: "v1.0.0"}, Row{}, "counted"},
		{Row{Ecosystem: "golang", Name: "github.com/x/y", Version: "../y"}, Row{}, "held"},
		{Row{Ecosystem: "npm", Name: "left-pad", Version: "workspace"}, Row{}, "held"},
		{Row{Ecosystem: "npm", Name: "@scope/a/b", Version: "1.0.0"}, Row{}, "counted"},
		{Row{Ecosystem: "npm", Name: "left-pad", Version: ""}, Row{Ecosystem: "npm", Name: "left-pad", Version: ""}, "sent"},
		// Build metadata never leaves the machine; Go keeps
		// "+incompatible", which is part of the module version.
		{Row{Ecosystem: "npm", Name: "lodash", Version: "4.17.21+build.zqmarkver.corp.internal"}, Row{Ecosystem: "npm", Name: "lodash", Version: "4.17.21"}, "sent"},
		{Row{Ecosystem: "golang", Name: "github.com/pkg/errors", Version: "v0.9.1+zqmarkgover"}, Row{Ecosystem: "golang", Name: "github.com/pkg/errors", Version: "v0.9.1"}, "sent"},
		{Row{Ecosystem: "golang", Name: "github.com/docker/docker", Version: "v20.10.24+incompatible"}, Row{Ecosystem: "golang", Name: "github.com/docker/docker", Version: "v20.10.24+incompatible"}, "sent"},
		{Row{Ecosystem: "golang", Name: "github.com/x/y", Version: "v2.0.0+incompatible.corp"}, Row{Ecosystem: "golang", Name: "github.com/x/y", Version: "v2.0.0"}, "sent"},
		// Public prerelease and pseudo-version shapes from the fixtures.
		{Row{Ecosystem: "npm", Name: "a", Version: "1.0.6--canary.9.0c3f3b7.0"}, Row{Ecosystem: "npm", Name: "a", Version: "1.0.6--canary.9.0c3f3b7.0"}, "sent"},
		{Row{Ecosystem: "npm", Name: "b", Version: "7.21.0-placeholder-for-preset-env.2"}, Row{Ecosystem: "npm", Name: "b", Version: "7.21.0-placeholder-for-preset-env.2"}, "sent"},
		{Row{Ecosystem: "golang", Name: "github.com/x/z", Version: "v0.0.0-20210101000000-abcdefabcdef"}, Row{Ecosystem: "golang", Name: "github.com/x/z", Version: "v0.0.0-20210101000000-abcdefabcdef"}, "sent"},
		{Row{Ecosystem: "golang", Name: "github.com/x/w", Version: "v1.2.3-20210101000000-faef123"}, Row{Ecosystem: "golang", Name: "github.com/x/w", Version: "v1.2.3-20210101000000-faef123"}, "sent"},
		// A prerelease naming an internal host label is held; other words
		// in a prerelease are sent (residual: no offline rule tells them
		// from a local label).
		{Row{Ecosystem: "npm", Name: "lodash", Version: "4.17.21-build.zqmarkver.corp.internal"}, Row{}, "held"},
		{Row{Ecosystem: "golang", Name: "github.com/pkg/errors", Version: "v0.9.1-ci.Lan.3"}, Row{}, "held"},
		{Row{Ecosystem: "golang", Name: "github.com/pkg/errors", Version: "v0.9.1-local+incompatible"}, Row{}, "held"},
		// A prerelease naming a dotted public-TLD host is held too.
		{Row{Ecosystem: "npm", Name: "react-dom", Version: "18.2.0-ci.zqprivhost.com"}, Row{}, "held"},
		{Row{Ecosystem: "golang", Name: "github.com/pub/mod", Version: "v1.2.3-ci.zqprivgo.com"}, Row{}, "held"},
		{Row{Ecosystem: "npm", Name: "react-dom", Version: "18.2.0-zqprivhost.Net.4"}, Row{}, "held"},
		{Row{Ecosystem: "npm", Name: "react-dom", Version: "18.2.0-rc.1"}, Row{Ecosystem: "npm", Name: "react-dom", Version: "18.2.0-rc.1"}, "sent"},
		// Not a release grammar.
		{Row{Ecosystem: "npm", Name: "lodash", Version: "4.17"}, Row{}, "held"},
		{Row{Ecosystem: "npm", Name: "lodash", Version: "4.17.21-"}, Row{}, "held"},
		{Row{Ecosystem: "npm", Name: "lodash", Version: "4.17.21-a..b"}, Row{}, "held"},
		{Row{Ecosystem: "golang", Name: "github.com/x/y", Version: "v1"}, Row{}, "held"},
		{Row{Ecosystem: "golang", Name: "github.com/x/y", Version: "1.0.0"}, Row{}, "held"},
		// A private pattern matches any case (an upper-case variant of a
		// private scope is not public).
		{Row{Ecosystem: "npm", Name: "@ZQCORP/upper", Version: "1.0.0"}, Row{}, "held"},
		{Row{Ecosystem: "npm", Name: "@zqcorp/lower", Version: "1.0.0"}, Row{}, "held"},
		{Row{Ecosystem: "npm", Name: "JSONStream", Version: "1.3.5"}, Row{Ecosystem: "npm", Name: "JSONStream", Version: "1.3.5"}, "sent"},
	} {
		doc, _ := json.Marshal(map[string]any{"omitted_count": 0, "components": []Row{tc.row}})
		p, err := Project(doc, "projection", Rules{Private: []string{"@zqcorp/*"}})
		if err != nil {
			t.Fatal(tc.row, err)
		}
		got := "counted"
		if len(p.Rows) == 1 {
			got = "sent"
		} else if len(p.Pending) == 1 {
			got = "held"
		}
		if got != tc.outcome || got == "sent" && p.Rows[0] != tc.sent || got != "sent" && p.Omitted != 1 {
			t.Errorf("%+v: %s %+v", tc.row, got, p)
		}
	}
}

// A Go binary's build information: the toolchain cut at the
// first space, and its modules.
func TestCollectGoBinary(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	p, err := ProjectBinary(exe, Rules{})
	if err != nil {
		t.Fatal(err)
	}
	// A test binary records its main module, at "(devel)", and no deps.
	// The main module is the owner's own program: held, never sent by
	// default.
	want := []Row{{Ecosystem: "golang", Name: "stdlib", Version: toolchain(runtime.Version())}}
	if !reflect.DeepEqual(p.Rows, want) || want[0].Version == "" || len(p.Pending) != 1 ||
		p.Pending[0] != (Held{Row{Ecosystem: "golang", Name: "github.com/PatchKeep/collectors", Version: ""}, reasonSubject}) {
		t.Fatalf("%+v %+v", p.Rows, p.Pending)
	}
	// A release build's main module carries a pseudo-version with its
	// commit and "+dirty"; a dependency carries build metadata.
	info := &debug.BuildInfo{GoVersion: "go1.22.5", Main: debug.Module{Path: "github.com/PatchKeep/collectors", Version: "v0.0.0-20261128184152-312bab0ab1e5+dirty"},
		Deps: []*debug.Module{{Path: "github.com/pkg/errors", Version: "v0.9.1+zqmarkgover"}}}
	for _, tc := range []struct {
		main    string
		consent Consent
		sent    []Row
	}{
		{info.Main.Version, Consent{}, nil},
		// Track of the subject sends its name; its version only when it is
		// a plain release.
		{info.Main.Version, Consent{Track: []string{"golang/github.com/PatchKeep/collectors"}}, []Row{{Ecosystem: "golang", Name: "github.com/PatchKeep/collectors", Version: ""}}},
		{"v1.4.0+dirty", Consent{Track: []string{"golang/github.com/PatchKeep/collectors"}}, []Row{{Ecosystem: "golang", Name: "github.com/PatchKeep/collectors", Version: ""}}},
		{"v1.4.0", Consent{Track: []string{"golang/github.com/PatchKeep/collectors"}}, []Row{{Ecosystem: "golang", Name: "github.com/PatchKeep/collectors", Version: "v1.4.0"}}},
	} {
		info.Main.Version = tc.main
		p, err := project(Projection{Format: "Go binary"}, fromBuildInfo(info), Rules{Consent: tc.consent})
		if err != nil {
			t.Fatal(err)
		}
		want := append([]Row{{Ecosystem: "golang", Name: "github.com/pkg/errors", Version: "v0.9.1"}}, tc.sent...)
		want = append(want, Row{Ecosystem: "golang", Name: "stdlib", Version: "go1.22.5"})
		sortRows(want)
		if !reflect.DeepEqual(p.Rows, want) {
			t.Fatalf("main %s: %+v", tc.main, p.Rows)
		}
		data, _ := json.Marshal(p.Rows)
		absent(t, "rows", string(data), []string{"312bab0ab1e5", "dirty", "zqmark"})
	}
	if _, err := ProjectBinary(filepath.Join("testdata-absent"), Rules{}); err != ErrMalformed {
		t.Fatal(err)
	}
}

// Track sends exactly the consented identity and shows it as
// not covered; Keep local never sends; both survive a restart.
func TestCollectConsent(t *testing.T) {
	sbom := `{"bomFormat":"CycloneDX","components":[
	  {"purl":"pkg:npm/%40corp/x@1.0.0+zqheld.corp.internal"},{"purl":"pkg:npm/%40corp/y@2.0.0"},{"purl":"pkg:npm/%40corp/z@3.0.0"},{"purl":"pkg:npm/lodash@4.17.21"}]}`
	f := newInbound(t, tokenA)
	e := newEnv(t, f, []byte(sbom), "cyclonedx", "@corp/*")
	if _, err := e.run("--track", "npm/@corp/x", "--keep-local", "npm/@corp/y"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.run("--track", "conan/zlib"); err != errIdentity {
		t.Fatal("tracked another ecosystem", err)
	}
	if len(f.requests()) != 0 {
		t.Fatal("recording a choice sent a request")
	}
	// Each check runs in a fresh Run, as a restart would.
	check := func() {
		t.Helper()
		review, err := e.run("--review", "--full")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(review, "not covered") || !strings.Contains(review, "  npm/@corp/x\n") ||
			!strings.Contains(review, "Kept local by your choice:\n  npm/@corp/y  (") || !strings.Contains(review, "Awaiting your choice. Kept local until you run --track or --keep-local:\n  npm/@corp/z  (") {
			t.Fatalf("review:\n%s", review)
		}
		absent(t, "preview", previewLines(review), []string{"@corp/y", "@corp/z"})
		before := len(f.requests())
		if _, err := e.run(); err != nil {
			t.Fatal(err)
		}
		sent := f.requests()[before:]
		var b body
		json.Unmarshal(sent[len(sent)-1].body, &b)
		if !reflect.DeepEqual(b.Components, []Row{{Ecosystem: "npm", Name: "@corp/x", Version: "1.0.0"}, {Ecosystem: "npm", Name: "lodash", Version: "4.17.21"}}) || b.Omitted != 2 {
			t.Fatalf("sent %+v omitted %d", b.Components, b.Omitted)
		}
		absent(t, "tracked row", string(sent[len(sent)-1].body), []string{"zqheld"})
	}
	check()
	check()
	var c Consent
	data, _ := os.ReadFile(filepath.Join(e.dir, "consent.json"))
	if json.Unmarshal(data, &c) != nil || !reflect.DeepEqual(c, Consent{Track: []string{"npm/@corp/x"}, KeepLocal: []string{"npm/@corp/y"}}) {
		t.Fatalf("consent file %s", data)
	}
	// A later choice moves an identity to the other list.
	if _, err := e.run("--keep-local", "npm/@corp/x"); err != nil {
		t.Fatal(err)
	}
	before := len(f.requests())
	if _, err := e.run(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(f.requests()[before].body), "@corp/") {
		t.Fatal("identity sent after Keep local")
	}
	f.onlyPosts()
}

// Synthetic 3,164-row npm projection so --chunk-rows 1100 splits into
// three chunks (1100 + 1100 + 964) without external third-party fixtures.
func readFixture(t *testing.T) []byte {
	t.Helper()
	var buf strings.Builder
	buf.WriteString(`{"omitted_count":0,"components":[`)
	for i := 0; i < 3164; i++ {
		if i != 0 {
			buf.WriteByte(',')
		}
		fmt.Fprintf(&buf, `{"ecosystem":"npm","name":"pk-staged-%04d","version":"1.%d.0"}`, i, i%10)
	}
	buf.WriteString(`]}`)
	return []byte(buf.String())
}

// kill the collector after chunk 2 of 3; the rerun resends
// the spooled run byte for byte and Inbound commits it once.
func TestStagedRestart(t *testing.T) {
	f := newInbound(t, tokenA)
	e := newEnv(t, f, readFixture(t), "projection")
	arrived := make(chan struct{})
	var once sync.Once
	f.set(func(w http.ResponseWriter, r *http.Request, b body) bool {
		if b.Chunk != nil && b.Chunk.Index == 2 {
			first := false
			once.Do(func() { first = true })
			if first {
				close(arrived)
				<-r.Context().Done()
				return true
			}
		}
		return false
	}, nil)
	args, _ := json.Marshal([]string{"--config", e.config, "--chunk-rows", "1100"})
	child := exec.Command(os.Args[0])
	child.Env = append(os.Environ(), "PK_COLLECT_CHILD="+string(args))
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-arrived:
	case <-time.After(30 * time.Second):
		child.Process.Kill()
		t.Fatal("chunk 3 never arrived")
	}
	child.Process.Kill()
	child.Wait()
	first := f.requests()
	st := e.state()
	if commits, _, _ := f.count(); len(first) != 3 || st.Pending == nil || len(st.Pending.Digests) != 3 || commits != 0 {
		t.Fatalf("after the kill: %d requests, state %+v, %d commits", len(first), st, commits)
	}
	out, err := e.run()
	if err != nil || !strings.Contains(out, "A run kept from an earlier attempt (run "+st.Pending.Run[:8]+")") {
		t.Fatal(out, err)
	}
	again := f.requests()[3:]
	if len(again) != 3 {
		t.Fatalf("resent %d requests", len(again))
	}
	for i := range again {
		if !bytes.Equal(again[i].body, first[i].body) {
			t.Fatalf("chunk %d changed on resend", i)
		}
	}
	if commits, runs, rows := f.count(); commits != 1 || runs != 1 || rows != 3164 {
		t.Fatalf("%d commits, %d runs, %d rows", commits, runs, rows)
	}
	if e.state().Pending != nil {
		t.Fatal("spool kept after 204")
	}
	f.onlyPosts()
}

// the commit's answer is lost; the replay is 204 and Inbound
// holds one observation.
func TestCollectLostAcknowledgment(t *testing.T) {
	for _, chunkRows := range []string{"0", "1100"} {
		t.Run("chunk-rows-"+chunkRows, func(t *testing.T) {
			f := newInbound(t, tokenA)
			e := newEnv(t, f, readFixture(t), "projection")
			lost := false
			f.set(nil, func(w http.ResponseWriter, b body, status int) bool {
				if status == 204 && !lost {
					lost = true
					conn, _, _ := w.(http.Hijacker).Hijack()
					conn.Close()
					return true
				}
				return false
			})
			if _, err := e.run("--chunk-rows", chunkRows); err != errLost {
				t.Fatal("lost acknowledgment", err)
			}
			first := f.requests()
			if commits, _, _ := f.count(); e.state().Pending == nil || commits != 1 {
				t.Fatal("run not kept, or not committed")
			}
			if _, err := e.run(); err != nil {
				t.Fatal(err)
			}
			replay := f.requests()[len(first):]
			// The replay stops at its first 204: the committed run's chunk 0.
			if commits, _, _ := f.count(); len(replay) != 1 || !bytes.Equal(replay[0].body, first[0].body) || commits != 1 || e.state().Pending != nil {
				t.Fatalf("replay of %d requests, %d commits", len(replay), commits)
			}
			f.onlyPosts()
		})
	}
}

// A rotated token starts a new local epoch. A run pending under the retired
// token gets 401 and is kept, then is accepted unchanged under the new one.
func TestCollectRotation(t *testing.T) {
	const tokenB, tokenC = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA", "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA"
	sbom := `{"omitted_count":0,"components":[{"ecosystem":"npm","name":"lodash","version":"4.17.21"}]}`
	f := newInbound(t, tokenA)
	e := newEnv(t, f, []byte(sbom), "projection")
	if _, err := e.run(); err != nil {
		t.Fatal(err)
	}
	first := e.state()
	// Rotation between runs.
	f.allow(tokenB)
	e.setToken(tokenB)
	if _, err := e.run(); err != nil {
		t.Fatal(err)
	}
	second := e.state()
	if first.Epoch != 1 || second.Epoch != 2 || second.Next <= first.Next || second.Credential == first.Credential {
		t.Fatalf("epochs %+v %+v", first, second)
	}
	// Rotation while the owner's file still holds the old token.
	f.allow(tokenC)
	if _, err := e.run(); err != err401 {
		t.Fatal("old token", err)
	}
	pending := e.state().Pending
	if commits, _, _ := f.count(); pending == nil || commits != 2 {
		t.Fatal("pending run lost after 401")
	}
	refused := f.requests()[len(f.requests())-1]
	e.setToken(tokenC)
	out, err := e.run()
	if err != nil || !strings.Contains(out, "A run kept from an earlier attempt (run "+pending.Run[:8]+")") {
		t.Fatal(out, err)
	}
	accepted := f.requests()[len(f.requests())-1]
	st := e.state()
	if commits, _, _ := f.count(); !bytes.Equal(refused.body, accepted.body) || commits != 3 || st.Epoch != 3 || st.Pending != nil {
		t.Fatalf("state %+v, %d commits", st, commits)
	}
	// The next run commits but its answer is lost; the token
	// is then rotated. The resent run is a replay: no second commit.
	const tokenD = "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDA"
	lost := false
	f.set(nil, func(w http.ResponseWriter, b body, status int) bool {
		if status == 204 && !lost {
			lost = true
			conn, _, _ := w.(http.Hijacker).Hijack()
			conn.Close()
			return true
		}
		return false
	})
	if _, err := e.run(); err != errLost {
		t.Fatal("lost acknowledgment", err)
	}
	f.allow(tokenD)
	e.setToken(tokenD)
	if out, err := e.run(); err != nil || !strings.Contains(out, "A run kept from an earlier attempt") {
		t.Fatal(out, err)
	}
	if commits, _, _ := f.count(); commits != 4 || e.state().Pending != nil || e.state().Epoch != 4 {
		t.Fatalf("lost acknowledgment then rotation: %d commits, state %+v", commits, e.state())
	}
	for _, s := range f.requests() {
		absent(t, "sent bytes", string(s.body), []string{tokenA, tokenB, tokenC, tokenD})
	}
	absent(t, "spool", e.spoolFiles(), []string{tokenA, tokenB, tokenC, tokenD})
	f.onlyPosts()
}

// Malformed, oversized and out-of-bounds input fails locally with a fixed
// message and sends nothing; so do a cleartext URL and a bad token. Inbound
// never answers a redirect with a GET.
func TestCollectRefusals(t *testing.T) {
	many := func(n int) []byte {
		rows := make([]Row, n)
		for i := range rows {
			rows[i] = Row{Ecosystem: "npm", Name: fmt.Sprintf("p%d", i), Version: "1.0.0"}
		}
		b, _ := json.Marshal(map[string]any{"omitted_count": 0, "components": rows})
		return b
	}
	for _, tc := range []struct {
		name  string
		input []byte
		args  []string
		want  error
	}{
		{"not-json", []byte("{\"bomFormat\":\"CycloneDX\",\"components\":[{\"purl\":\"pkg:npm/acme-billing-core@1"), nil, ErrMalformed},
		{"not-an-sbom", []byte(`{"name":"acme-billing-core"}`), nil, ErrMalformed},
		{"spdx-3", []byte(`{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":[]}`), nil, ErrMalformed},
		{"projection-extra-field", []byte(`{"omitted_count":0,"components":[{"ecosystem":"npm","name":"a","version":"1","path":"/Users/alice"}]}`), nil, ErrMalformed},
		{"rows-65537", many(65537), nil, ErrTooMany},
		{"chunks-17", many(17), []string{"--chunk-rows", "1"}, ErrTooMany},
		{"oversized", nil, nil, ErrTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newInbound(t, tokenA)
			e := newEnv(t, f, tc.input, "")
			if tc.input == nil {
				// A sparse file one byte over the bound; it is never read.
				if err := os.Truncate(filepath.Join(e.dir, "inventory.json"), MaxInput+1); err != nil {
					t.Fatal(err)
				}
			}
			for _, args := range [][]string{append([]string{"--review"}, tc.args...), tc.args} {
				out, err := e.run(args...)
				if !errors.Is(err, tc.want) {
					t.Fatalf("%v: %v", args, err)
				}
				absent(t, "message", err.Error()+out, []string{e.dir, "acme-billing-core", "/Users/alice"})
			}
			if len(f.requests()) != 0 || e.state().Pending != nil {
				t.Fatal("a refused input was sent or spooled")
			}
		})
	}
	t.Run("config", func(t *testing.T) {
		f := newInbound(t, tokenA)
		e := newEnv(t, f, []byte(spdx), "")
		var cfg map[string]any
		data, _ := os.ReadFile(e.config)
		json.Unmarshal(data, &cfg)
		for field, value := range map[string]any{"url": strings.Replace(f.srv.URL, "https:", "http:", 1), "format": "syft", "source": "billing", "spool_dir": ""} {
			bad := map[string]any{}
			for k, v := range cfg {
				bad[k] = v
			}
			bad[field] = value
			b, _ := json.Marshal(bad)
			os.WriteFile(e.config, b, 0o600)
			if _, err := e.run(); err != errConfig {
				t.Fatal(field, err)
			}
		}
		os.WriteFile(e.config, data, 0o600)
		e.setToken("not a token")
		if _, err := e.run(); err != errToken {
			t.Fatal("bad token", err)
		}
		if len(f.requests()) != 0 {
			t.Fatal("refused config sent a request")
		}
	})
	t.Run("redirect", func(t *testing.T) {
		f := newInbound(t, tokenA)
		e := newEnv(t, f, []byte(spdx), "")
		f.set(func(w http.ResponseWriter, r *http.Request, b body) bool {
			http.Redirect(w, r, "/v1/runs", http.StatusFound)
			return true
		}, nil)
		if _, err := e.run(); err == nil || !strings.Contains(err.Error(), "302") {
			t.Fatal(err)
		}
		if len(f.requests()) != 1 || e.state().Pending == nil {
			t.Fatal("redirect followed, or run dropped")
		}
		f.onlyPosts()
	})
	// A stub from a failed generator would replace the source's current
	// inventory with an empty one: refused unless the owner allows it.
	t.Run("empty", func(t *testing.T) {
		for _, input := range []string{`{"bomFormat":"CycloneDX","specVersion":"1.5"}`,
			`{"bomFormat":"CycloneDX","metadata":{"component":{"purl":"pkg:npm/acme-portal@1.0.0"}},"components":[]}`,
			`{"spdxVersion":"SPDX-2.3","packages":[{"SPDXID":"SPDXRef-1","name":"x","versionInfo":"1.0.0","downloadLocation":"NOASSERTION"}]}`,
			`{"omitted_count":0,"components":[]}`} {
			f := newInbound(t, tokenA)
			e := newEnv(t, f, []byte(input), "")
			review, err := e.run("--review")
			if err != nil || !strings.Contains(review, "lists no package of a covered ecosystem") {
				t.Fatal(input, review, err)
			}
			if _, err := e.run(); err != errEmpty {
				t.Fatal(input, err)
			}
			if len(f.requests()) != 0 || e.state().Pending != nil {
				t.Fatal("an empty input was sent or spooled")
			}
			if out, err := e.run("--allow-empty"); err != nil || !strings.Contains(out, "0 packages to send") {
				t.Fatal(input, out, err)
			}
			if len(f.requests()) != 1 {
				t.Fatal("--allow-empty did not send")
			}
		}
	})
	// A spool the owner created with loose permissions is tightened.
	t.Run("spool-mode", func(t *testing.T) {
		f := newInbound(t, tokenA)
		e := newEnv(t, f, []byte(spdx), "")
		dir := filepath.Join(e.dir, "spool")
		if err := os.Mkdir(dir, 0o777); err != nil {
			t.Fatal(err)
		}
		os.Chmod(dir, 0o777)
		if _, err := e.run("--review"); err != nil {
			t.Fatal(err)
		}
		for _, d := range []string{dir, filepath.Join(dir, "run")} {
			if fi, err := os.Stat(d); err != nil || fi.Mode().Perm() != 0o700 {
				t.Fatalf("%v", fi.Mode())
			}
		}
	})
	t.Run("busy", func(t *testing.T) {
		f := newInbound(t, tokenA)
		e := newEnv(t, f, []byte(spdx), "")
		sp, err := openSpool(filepath.Join(e.dir, "spool"))
		if err != nil {
			t.Fatal(err)
		}
		defer sp.close()
		if _, err := e.run(); err != errBusy {
			t.Fatal("second collector on one spool", err)
		}
	})
}

// Keep local holds back a name that
// looks public (a workspace copy npm lists without a download location),
// and --keep-local-from records every name a file lists in one step.
func TestKeepLocalFromFile(t *testing.T) {
	sbom := `{"bomFormat":"CycloneDX","components":[
	  {"purl":"pkg:npm/%40npmcli/arborist@9.1.8"},{"purl":"pkg:npm/libnpmexec@10.1.0"},{"purl":"pkg:npm/lodash@4.17.21"}]}`
	f := newInbound(t, tokenA)
	e := newEnv(t, f, []byte(sbom), "cyclonedx")
	list := filepath.Join(e.dir, "held-names.txt")
	os.WriteFile(list, []byte("# names the helper holds\nnpm/@npmcli/arborist\n\nnpm/libnpmexec\n"), 0o600)
	if _, err := e.run("--keep-local-from", filepath.Join(e.dir, "absent.txt")); err != errList {
		t.Fatal("missing list:", err)
	}
	out, err := e.run("--keep-local-from", list)
	if err != nil || !strings.Contains(out, "2 kept local") {
		t.Fatalf("%q %v", out, err)
	}
	if _, err := e.run(); err != nil {
		t.Fatal(err)
	}
	var b body
	reqs := f.requests()
	json.Unmarshal(reqs[len(reqs)-1].body, &b)
	if !reflect.DeepEqual(b.Components, []Row{{Ecosystem: "npm", Name: "lodash", Version: "4.17.21"}}) || b.Omitted != 2 {
		t.Fatalf("sent %+v omitted %d", b.Components, b.Omitted)
	}
	// Track takes one back.
	if _, err := e.run("--track", "npm/libnpmexec"); err != nil {
		t.Fatal(err)
	}
	p, err := read(mustConfig(t, e.config), Rules{Consent: mustConsent(t, filepath.Join(e.dir, "consent.json"))})
	if err != nil || len(p.Rows) != 2 || len(p.Kept) != 1 || p.Kept[0].Name != "@npmcli/arborist" {
		t.Fatalf("%+v %v", p, err)
	}
	// The tracked name is listed as tracked, so the helper's leak check
	// treats it as the owner's choice.
	if len(p.Tracked) != 1 || p.Tracked[0].Name != "libnpmexec" {
		t.Fatalf("tracked %+v", p.Tracked)
	}
}

func mustConfig(t *testing.T, file string) Config {
	t.Helper()
	c, err := loadConfig(file)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func mustConsent(t *testing.T, file string) Consent {
	t.Helper()
	c, err := readConsent(file)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// One identity held at two versions is
// one choice, listed once.
func TestReviewListsAnIdentityOnce(t *testing.T) {
	sbom := `{"bomFormat":"CycloneDX","components":[
	  {"purl":"pkg:npm/%40corp/a@1.0.0"},{"purl":"pkg:npm/%40corp/a@2.0.0"},{"purl":"pkg:npm/lodash@4.17.21"}]}`
	f := newInbound(t, tokenA)
	e := newEnv(t, f, []byte(sbom), "cyclonedx", "@corp/*")
	review, err := e.run("--review", "--full")
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(review, "  npm/@corp/a  ("); n != 1 {
		t.Fatalf("listed %d times:\n%s", n, review)
	}
}

func TestCollectHelpAndUsage(t *testing.T) {
	unknownModes := []string{"example-command", "unavailable-mode"}
	required := []string{
		"patkp collect",
		"--setup",
		"--config",
		"--review",
		"--explain",
		"--version",
	}
	for _, args := range [][]string{{"-h"}, {"--help"}, {"help"}, {"--setup", "f.json", "--help"}} {
		var out, errOut bytes.Buffer
		code := Main(context.Background(), args, &out, &errOut, Env{}, false)
		if code != 0 {
			t.Fatalf("Main(%v) = %d, want 0 (stderr=%q)", args, code, errOut.String())
		}
		if errOut.Len() != 0 {
			t.Fatalf("Main(%v) wrote stderr: %q", args, errOut.String())
		}
		got := out.String()
		for _, term := range required {
			if !strings.Contains(got, term) {
				t.Errorf("Main(%v) help missing %q:\n%s", args, term, got)
			}
		}
		lower := strings.ToLower(got)
		for _, mode := range unknownModes {
			if strings.Contains(lower, mode) {
				t.Errorf("Main(%v) help leaked unknown mode %q:\n%s", args, mode, got)
			}
		}
	}
	// Unknown flags and extra positional `help` exit 2, surfacing the offending flag safely.
	for _, tc := range []struct {
		args    []string
		want    string
		leak    string
		baseErr error
	}{
		{
			args:    []string{"--config", "/tmp/secret-source-path/source.json", "--send"},
			want:    "unknown flag --send (patkp collect --config sends by default; use --review for a dry run)",
			leak:    "secret-source-path",
			baseErr: errUsage,
		},
		{
			args:    []string{"--config", "/tmp/secret-source-path/source.json", "--bogus=secret_value_123"},
			want:    "unknown flag --bogus",
			leak:    "secret_value_123",
			baseErr: errUsage,
		},
		{
			args:    []string{"--setup", "f.json", "--unknown-setup-flag"},
			want:    "unknown flag --unknown-setup-flag",
			baseErr: errSetupUsage,
		},
		{
			args:    []string{"help", "extra"},
			want:    "usage:",
			baseErr: errUsage,
		},
	} {
		var runOut bytes.Buffer
		runErr := Run(context.Background(), tc.args, &runOut)
		if !errors.Is(runErr, tc.baseErr) {
			t.Fatalf("Run(%v) err = %v, want errors.Is(..., %v)", tc.args, runErr, tc.baseErr)
		}
		if !strings.Contains(runErr.Error(), tc.want) {
			t.Fatalf("Run(%v) err = %q, want substring %q", tc.args, runErr.Error(), tc.want)
		}
		var out, errOut bytes.Buffer
		code := Main(context.Background(), tc.args, &out, &errOut, Env{}, false)
		if code != 2 {
			t.Fatalf("Main(%v) = %d, want 2", tc.args, code)
		}
		errText := errOut.String()
		beforeNext := strings.SplitN(errText, "\n\n", 2)[0]
		collapsed := strings.Join(strings.Fields(beforeNext), " ")
		if !strings.Contains(collapsed, tc.want) {
			t.Fatalf("Main(%v) failure = %q, want %q\nfull stderr:\n%s", tc.args, collapsed, tc.want, errText)
		}
		if tc.leak != "" && strings.Contains(errText, tc.leak) {
			t.Fatalf("Main(%v) leaked %q in stderr:\n%s", tc.args, tc.leak, errText)
		}
		if !strings.Contains(errText, "--explain") {
			t.Fatalf("Main(%v) missing nextAfter --explain:\n%s", tc.args, errText)
		}
	}
	// Positional "help" or "-h" as a flag value must not trigger help output.
	for _, args := range [][]string{{"--config", "help"}, {"--config", "-h"}} {
		var out, errOut bytes.Buffer
		code := Main(context.Background(), args, &out, &errOut, Env{}, false)
		if code != 1 || out.Len() != 0 {
			t.Fatalf("Main(%v) = %d, stdout=%q; want 1, empty", args, code, out.String())
		}
	}
}

func TestSend408And400KeepSpoolWithDistinctErrors(t *testing.T) {
	sbom := `{"omitted_count":0,"components":[{"ecosystem":"npm","name":"lodash","version":"4.17.21"}]}`
	f := newInbound(t, tokenA)
	e := newEnv(t, f, []byte(sbom), "projection")

	// 408 timeout keeps the run spooled and retries cleanly on the next attempt.
	timedOut := false
	f.set(nil, func(w http.ResponseWriter, b body, status int) bool {
		if !timedOut {
			timedOut = true
			w.WriteHeader(http.StatusRequestTimeout)
			return true
		}
		return false
	})
	if _, err := e.run(); !errors.Is(err, err408) {
		t.Fatalf("expected err408, got %v", err)
	}
	if e.state().Pending == nil {
		t.Fatal("expected pending run kept after 408")
	}
	if steps := nextAfter(err408, []string{"--config", e.config}); len(steps) == 0 || !strings.Contains(steps[0].say, "--chunk-rows 1000") {
		t.Fatalf("unexpected nextAfter(err408): %+v", steps)
	}
	if _, err := e.run(); err != nil {
		t.Fatalf("retry after 408 failed: %v", err)
	}
	if e.state().Pending != nil {
		t.Fatal("expected pending run cleared after retry succeeded")
	}

	// 400 returns distinct err400 and preserves the spooled run.
	f.set(nil, func(w http.ResponseWriter, b body, status int) bool {
		w.WriteHeader(http.StatusBadRequest)
		return true
	})
	if _, err := e.run(); !errors.Is(err, err400) {
		t.Fatalf("expected err400, got %v", err)
	}
	if e.state().Pending == nil {
		t.Fatal("expected pending run kept after 400")
	}
	if steps := nextAfter(err400, []string{"--config", e.config}); len(steps) == 0 || !strings.Contains(steps[0].say, "--review --full") {
		t.Fatalf("unexpected nextAfter(err400): %+v", steps)
	}
}
