package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestSecurityGuardEmptySnapshot verifies the unified emptySnapshot(p) guard
// across review(), fullReview(), and sendRun():
// 1. Zero sendable rows (all held local or omitted) refused without --allow-empty.
// 2. Go blanket hold (only golang/stdlib in Rows while non-subject modules await
// choice in Pending) refused without --allow-empty, leaving 0 spooled runs.
// 3. Pure-stdlib Go binary (only golang/stdlib in Rows and only reasonSubject
// in Pending) is NOT treated as a blanket hold and sends cleanly.
// 4. Go repo where owner explicitly kept all private modules local (--keep-local-held)
// sends golang/stdlib cleanly without needing --allow-empty.
func TestSecurityGuardEmptySnapshot(t *testing.T) {
	t.Run("all-npm-held-refused", func(t *testing.T) {
		sbom := `{"bomFormat":"CycloneDX","components":[{"purl":"pkg:npm/%40corp/secret@1.0.0"}]}`
		f := newInbound(t, tokenA)
		e := newEnv(t, f, []byte(sbom), "cyclonedx", "@corp/*")
		rev, err := e.run("--review")
		if err != nil {
			t.Fatalf("review err: %v", err)
		}
		if !strings.Contains(rev, "--allow-empty") {
			t.Fatalf("expected --allow-empty refusal note in review:\n%s", rev)
		}
		full, err := e.run("--review", "--full")
		if err != nil {
			t.Fatalf("full review err: %v", err)
		}
		if !strings.Contains(full, "--allow-empty") {
			t.Fatalf("expected --allow-empty refusal note in full review:\n%s", full)
		}
		if _, err := e.run(); !errors.Is(err, errEmpty) {
			t.Fatalf("expected errEmpty when all npm rows held, got %v", err)
		}
		if len(f.requests()) != 0 || e.state().Pending != nil {
			t.Fatalf("all-held snapshot sent or spooled: reqs=%d pending=%+v", len(f.requests()), e.state().Pending)
		}
	})

	t.Run("go-blanket-hold-refused", func(t *testing.T) {
		inv := `{
			"omitted_count": 0,
			"components": [
				{"ecosystem": "golang", "name": "stdlib", "version": ""},
				{"ecosystem": "golang", "name": "github.com/acme/svc", "version": "v1.0.0"}
			]
		}`
		f := newInbound(t, tokenA)
		e := newEnv(t, f, []byte(inv), "projection", "github.com/acme/*")
		rev, err := e.run("--review")
		if err != nil {
			t.Fatalf("review err: %v", err)
		}
		if !strings.Contains(rev, "--allow-empty") {
			t.Fatalf("expected --allow-empty refusal note on Go blanket hold:\n%s", rev)
		}
		if _, err := e.run(); !errors.Is(err, errEmpty) {
			t.Fatalf("expected errEmpty on Go blanket hold, got %v", err)
		}
		if len(f.requests()) != 0 || e.state().Pending != nil {
			t.Fatalf("Go blanket hold sent or spooled: reqs=%d pending=%+v", len(f.requests()), e.state().Pending)
		}
		// Explicit --allow-empty overrides the refusal.
		if _, err := e.run("--allow-empty"); err != nil {
			t.Fatalf("--allow-empty failed on Go blanket hold: %v", err)
		}
		if len(f.requests()) != 1 {
			t.Fatalf("expected 1 request with --allow-empty, got %d", len(f.requests()))
		}
	})

	t.Run("go-keep-local-held-allows-stdlib-monitoring", func(t *testing.T) {
		inv := `{
			"omitted_count": 0,
			"components": [
				{"ecosystem": "golang", "name": "stdlib", "version": ""},
				{"ecosystem": "golang", "name": "github.com/acme/svc", "version": "v1.0.0"}
			]
		}`
		f := newInbound(t, tokenA)
		e := newEnv(t, f, []byte(inv), "projection", "github.com/acme/*")
		if _, err := e.run("--keep-local-held"); err != nil {
			t.Fatalf("--keep-local-held: %v", err)
		}
		if _, err := e.run(); err != nil {
			t.Fatalf("expected explicit --keep-local-held Go repo to allow stdlib monitoring, got %v", err)
		}
		if len(f.requests()) != 1 {
			t.Fatalf("expected 1 request, got %d", len(f.requests()))
		}
	})

	t.Run("pure-stdlib-go-binary-not-blanket-hold", func(t *testing.T) {
		p := Projection{
			Packages: 1,
			Rows:     []Row{{Ecosystem: "golang", Name: "stdlib", Version: "go1.26.0"}},
			Pending: []Held{{
				Row:    Row{Ecosystem: "golang", Name: "example.com/tool"},
				Reason: reasonSubject,
			}},
		}
		if emptySnapshot(p) {
			t.Fatalf("pure-stdlib Go binary with only reasonSubject pending must not be treated as emptySnapshot")
		}
	})

	t.Run("tracked-subject-only-refused", func(t *testing.T) {
		// CycloneDX containing only metadata.component (0 covered
		// dependency packages) must still be refused without --allow-empty even
		// when the owner previously recorded --track for the subject.
		sbom := `{"bomFormat":"CycloneDX","metadata":{"component":{"type":"application","name":"acme-portal","version":"1.0.0","purl":"pkg:npm/acme-portal@1.0.0"}},"components":[]}`
		f := newInbound(t, tokenA)
		e := newEnv(t, f, []byte(sbom), "cyclonedx")
		if _, err := e.run("--track", "npm/acme-portal"); err != nil {
			t.Fatalf("record track consent: %v", err)
		}
		rev, err := e.run("--review")
		if err != nil {
			t.Fatalf("review err: %v", err)
		}
		if !strings.Contains(rev, "--allow-empty") {
			t.Fatalf("expected --allow-empty refusal note in review:\n%s", rev)
		}
		full, err := e.run("--review", "--full")
		if err != nil {
			t.Fatalf("full review err: %v", err)
		}
		if !strings.Contains(full, "--allow-empty") {
			t.Fatalf("expected --allow-empty refusal note in full review:\n%s", full)
		}
		if _, err := e.run(); !errors.Is(err, errEmpty) {
			t.Fatalf("expected errEmpty for tracked subject-only CycloneDX, got %v", err)
		}
		if len(f.requests()) != 0 || e.state().Pending != nil {
			t.Fatalf("tracked subject-only snapshot sent or spooled: reqs=%d pending=%+v", len(f.requests()), e.state().Pending)
		}
		if _, err := e.run("--allow-empty"); err != nil {
			t.Fatalf("--allow-empty failed on tracked subject-only CycloneDX: %v", err)
		}
		if len(f.requests()) != 1 {
			t.Fatalf("expected 1 request with --allow-empty, got %d", len(f.requests()))
		}
	})
}

// TestSecurityGuardRescanGoBlanketHold verifies end-to-end through
// saved-target --rescan --scheduled and --rescan --review:
// 1. A Go repo yielding only golang/stdlib plus undecided private modules is
// refused with errEmpty, preserves the previous inventory.json, sends 0
// requests, and leaves no pending run.
// 2. --rescan --review and --rescan --review --full print the --allow-empty
// refusal note, list the awaiting private module, and preserve inventory.json.
// 3. --rescan --scheduled --allow-empty sends cleanly.
// 4. After recording explicit --keep consent for the private module,
// --rescan --scheduled sends golang/stdlib cleanly without --allow-empty.
func TestSecurityGuardRescanGoBlanketHold(t *testing.T) {
	const testSourceID = "103192c5-8fa6-47b8-9cdb-34f61d80388a"
	setupRescanSource := func(t *testing.T) (*inbound, string, string) {
		t.Helper()
		f := newInbound(t, tokenA)
		base := t.TempDir()
		pkDir := filepath.Join(base, ".patkp")
		srcDir := filepath.Join(pkDir, "go-blanket-12345678")
		if err := os.MkdirAll(srcDir, 0o700); err != nil {
			t.Fatal(err)
		}
		// Prevent materializeEmbeddedHelper from spawning collect.test so
		// refreshSavedTargets uses the in-process native Go scanner on all OSes.
		if err := os.WriteFile(filepath.Join(pkDir, "bin"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		goRepo := filepath.Join(base, "go-repo")
		if err := os.MkdirAll(goRepo, 0o700); err != nil {
			t.Fatal(err)
		}
		goMod := "module example.com/app\n\ngo 1.22.0\n\nrequire github.com/acme/svc v1.0.0\n"
		if err := os.WriteFile(filepath.Join(goRepo, "go.mod"), []byte(goMod), 0o600); err != nil {
			t.Fatal(err)
		}
		tokPath := filepath.Join(srcDir, "source.token")
		invPath := filepath.Join(srcDir, "inventory.json")
		cfgPath := filepath.Join(srcDir, "source.json")
		prevInv := `{"omitted_count":0,"components":[{"ecosystem":"npm","name":"lodash","version":"4.17.21"}]}`
		if err := os.WriteFile(tokPath, []byte(tokenA+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(invPath, []byte(prevInv), 0o600); err != nil {
			t.Fatal(err)
		}
		cfgObj := Config{
			Source:  testSourceID,
			URL:     f.srv.URL,
			CA:      f.ca,
			Token:   tokPath,
			Input:   invPath,
			Consent: filepath.Join(srcDir, "consent.json"),
			Spool:   filepath.Join(srcDir, "spool"),
			Private: []string{"github.com/acme/*"},
		}
		cb, _ := json.MarshalIndent(cfgObj, "", "  ")
		if err := os.WriteFile(cfgPath, append(cb, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		saveSourceMeta(srcDir, sourceMeta{
			ProjectName: "test",
			SourceName:  "go-blanket",
			LastRepo:    goRepo,
			LastStack:   "go-modules",
			LastTargets: []savedTarget{{Stack: "go-modules", Path: goRepo}},
		})
		return f, cfgPath, invPath
	}

	t.Run("scheduled-refuses-and-preserves-previous-inventory", func(t *testing.T) {
		f, cfgPath, invPath := setupRescanSource(t)
		var out bytes.Buffer
		err := Run(context.Background(), []string{"--config", cfgPath, "--rescan", "--scheduled"}, &out)
		if !errors.Is(err, errEmpty) {
			t.Fatalf("expected errEmpty on saved-target Go blanket-hold rescan, got %v\n%s", err, out.String())
		}
		if len(f.requests()) != 0 {
			t.Fatalf("expected 0 requests on refused rescan, got %d", len(f.requests()))
		}
		gotInv, rerr := os.ReadFile(invPath)
		if rerr != nil || !strings.Contains(string(gotInv), "lodash") {
			t.Fatalf("previous inventory.json was clobbered on refused rescan: err=%v body=%q", rerr, string(gotInv))
		}
		sp, serr := openSpool(filepath.Join(filepath.Dir(cfgPath), "spool"))
		if serr != nil {
			t.Fatal(serr)
		}
		st, _ := sp.state()
		sp.close()
		if st.Pending != nil {
			t.Fatalf("refused rescan must not leave a pending run: %+v", st.Pending)
		}

		// CLI error-rendering path for refused --rescan (bare, =true,
		// and =1) must preserve --rescan in its recommended --review recovery
		// command, while --rescan=false must omit --rescan.
		for _, flagArg := range []string{"--rescan", "--rescan=true", "--rescan=1"} {
			var cliOut, cliErr bytes.Buffer
			if code := Main(context.Background(), []string{"--config", cfgPath, flagArg, "--plain"}, &cliOut, &cliErr, Env{}, false); code != 1 {
				t.Fatalf("expected exit 1 from Main(%s) on blanket hold, got %d\nstdout:%s\nstderr:%s", flagArg, code, cliOut.String(), cliErr.String())
			}
			errMsg := cliErr.String()
			if !strings.Contains(errMsg, "--rescan") || !strings.Contains(errMsg, "--review") {
				t.Fatalf("expected --rescan --review recovery command for %s in stderr:\n%s", flagArg, errMsg)
			}
		}
		// With --rescan=false on an empty inventory.json, recovery command omits --rescan.
		emptyInv := filepath.Join(filepath.Dir(cfgPath), "empty-inv.json")
		if err := os.WriteFile(emptyInv, []byte(`{"omitted_count":1,"components":[]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		emptyCfg := filepath.Join(filepath.Dir(cfgPath), "empty-source.json")
		rawCfg, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		var parsedCfg Config
		if err := json.Unmarshal(rawCfg, &parsedCfg); err != nil {
			t.Fatal(err)
		}
		parsedCfg.Input = emptyInv
		emptyCfgBytes, _ := json.MarshalIndent(parsedCfg, "", "  ")
		if err := os.WriteFile(emptyCfg, append(emptyCfgBytes, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		var falseOut, falseErr bytes.Buffer
		if code := Main(context.Background(), []string{"--config", emptyCfg, "--rescan=false", "--plain"}, &falseOut, &falseErr, Env{}, false); code != 1 {
			t.Fatalf("expected exit 1 from Main(--rescan=false) on empty inventory, got %d\nstderr:%s", code, falseErr.String())
		}
		if strings.Contains(falseErr.String(), "--rescan") || !strings.Contains(falseErr.String(), "--review") {
			t.Fatalf("expected bare --review without --rescan for --rescan=false:\n%s", falseErr.String())
		}

		// Scheduled consent operations MUST be rejected
		// before choose() and must never print private module names or source
		// paths to either stdout or stderr.
		for _, schedArgs := range [][]string{
			{"--config", cfgPath, "--rescan", "--keep-local-held", "--scheduled"},
			{"--config", cfgPath, "--rescan", "--keep-local-held", "--scheduled=true"},
			{"--config", cfgPath, "--keep-local-held", "--scheduled"},
		} {
			var sOut, sErr bytes.Buffer
			if code := Main(context.Background(), schedArgs, &sOut, &sErr, Env{}, false); code != 2 {
				t.Fatalf("expected exit 2 for %v, got %d\nstdout:%s\nstderr:%s", schedArgs, code, sOut.String(), sErr.String())
			}
			combined := sOut.String() + "\n" + sErr.String()
			if strings.Contains(combined, "github.com/acme/svc") || strings.Contains(combined, "go-blanket-12345678") {
				t.Fatalf("scheduled consent leaked private identity or source path for %v:\n%s", schedArgs, combined)
			}
			if _, statErr := os.Stat(filepath.Join(filepath.Dir(cfgPath), "consent.json")); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("rejected scheduled consent wrote consent.json: %v", statErr)
			}
		}

		// --rescan --review and --rescan --review --full show the refusal note
		// and awaiting module while preserving inventory.json.
		var revOut bytes.Buffer
		if err := Run(context.Background(), []string{"--config", cfgPath, "--rescan", "--review"}, &revOut); err != nil {
			t.Fatalf("--rescan --review err: %v", err)
		}
		if !strings.Contains(revOut.String(), "--allow-empty") || !strings.Contains(revOut.String(), "github.com/acme/svc") {
			t.Fatalf("expected --allow-empty note and awaiting module in --rescan --review:\n%s", revOut.String())
		}
		var fullOut bytes.Buffer
		if err := Run(context.Background(), []string{"--config", cfgPath, "--rescan", "--review", "--full"}, &fullOut); err != nil {
			t.Fatalf("--rescan --review --full err: %v", err)
		}
		if !strings.Contains(fullOut.String(), "--allow-empty") || !strings.Contains(fullOut.String(), "github.com/acme/svc") {
			t.Fatalf("expected --allow-empty note and awaiting module in --rescan --review --full:\n%s", fullOut.String())
		}
		gotInvAfterRev, _ := os.ReadFile(invPath)
		if !strings.Contains(string(gotInvAfterRev), "lodash") {
			t.Fatalf("--rescan --review must preserve previous inventory.json on blanket hold, got %q", string(gotInvAfterRev))
		}

		// Explicit --allow-empty overrides the refusal.
		var allowOut bytes.Buffer
		if err := Run(context.Background(), []string{"--config", cfgPath, "--rescan", "--scheduled", "--allow-empty"}, &allowOut); err != nil {
			t.Fatalf("--rescan --scheduled --allow-empty err: %v\n%s", err, allowOut.String())
		}
		if len(f.requests()) != 1 {
			t.Fatalf("expected 1 request with --allow-empty, got %d", len(f.requests()))
		}
	})

	t.Run("explicit-keep-local-allows-stdlib-rescan", func(t *testing.T) {
		f, cfgPath, _ := setupRescanSource(t)
		var out bytes.Buffer
		if err := Run(context.Background(), []string{"--config", cfgPath, "--keep-local", "golang/github.com/acme/svc"}, &out); err != nil {
			t.Fatalf("--keep-local err: %v\n%s", err, out.String())
		}
		out.Reset()
		if err := Run(context.Background(), []string{"--config", cfgPath, "--rescan", "--scheduled"}, &out); err != nil {
			t.Fatalf("expected --rescan --scheduled to send stdlib after explicit --keep-local, got %v\n%s", err, out.String())
		}
		if len(f.requests()) != 1 {
			t.Fatalf("expected 1 request after explicit --keep-local, got %d", len(f.requests()))
		}
	})

	t.Run("rescan-review-recommended-keep-local-held-unblocks-rescan", func(t *testing.T) {
		// --rescan --review must recommend --rescan --keep-local-held,
		// executing it must record the held private module into consent.json
		// without overwriting inventory.json, and the subsequent --rescan --scheduled
		// must succeed and send golang/stdlib.
		f, cfgPath, invPath := setupRescanSource(t)
		var revOut bytes.Buffer
		if err := Run(context.Background(), []string{"--config", cfgPath, "--rescan", "--review"}, &revOut); err != nil {
			t.Fatalf("--rescan --review err: %v", err)
		}
		if !strings.Contains(revOut.String(), "--rescan") || !strings.Contains(revOut.String(), "--keep-local-held") {
			t.Fatalf("expected --rescan --keep-local-held recommendation in --rescan --review:\n%s", revOut.String())
		}

		// Execute the exact recommended consent command.
		var keepOut bytes.Buffer
		if err := Run(context.Background(), []string{"--config", cfgPath, "--rescan", "--keep-local-held"}, &keepOut); err != nil {
			t.Fatalf("--rescan --keep-local-held err: %v\n%s", err, keepOut.String())
		}
		if strings.Contains(keepOut.String(), "nothing awaits a choice") {
			t.Fatalf("--rescan --keep-local-held missed pending rescan module:\n%s", keepOut.String())
		}
		if len(f.requests()) != 0 {
			t.Fatalf("--rescan --keep-local-held must not send any request, got %d", len(f.requests()))
		}
		// Previous inventory.json must remain untouched by consent-only rescan.
		gotInv, rerr := os.ReadFile(invPath)
		if rerr != nil || !strings.Contains(string(gotInv), "lodash") {
			t.Fatalf("--rescan --keep-local-held overwrote inventory.json: err=%v body=%q", rerr, string(gotInv))
		}
		consentRaw, cerr := os.ReadFile(filepath.Join(filepath.Dir(cfgPath), "consent.json"))
		if cerr != nil || !strings.Contains(string(consentRaw), "golang/github.com/acme/svc") {
			t.Fatalf("consent.json missing recorded module: err=%v body=%q", cerr, string(consentRaw))
		}

		// Subsequent scheduled rescan now succeeds without --allow-empty.
		var sendOut bytes.Buffer
		if err := Run(context.Background(), []string{"--config", cfgPath, "--rescan", "--scheduled"}, &sendOut); err != nil {
			t.Fatalf("--rescan --scheduled after --rescan --keep-local-held failed: %v\n%s", err, sendOut.String())
		}
		if len(f.requests()) != 1 {
			t.Fatalf("expected 1 request after --rescan --keep-local-held, got %d", len(f.requests()))
		}
		if !strings.Contains(string(f.requests()[0].body), `"stdlib"`) {
			t.Fatalf("expected golang/stdlib in sent body, got %s", string(f.requests()[0].body))
		}
	})

	t.Run("pending-run-replays-unchanged-across-empty-rescan", func(t *testing.T) {
		// A lost acknowledgment leaves a valid run in
		// st.Pending. Even if a subsequent saved rescan would yield an empty
		// Go blanket hold, --rescan --scheduled MUST replay the spooled run
		// unchanged and clear st.Pending once acknowledged, then refuse the
		// empty rescan on the following cycle.
		f, cfgPath, invPath := setupRescanSource(t)
		f.set(nil, func(w http.ResponseWriter, b body, status int) bool {
			w.WriteHeader(http.StatusServiceUnavailable)
			return true
		})
		var firstOut bytes.Buffer
		if err := Run(context.Background(), []string{"--config", cfgPath}, &firstOut); err == nil || !strings.Contains(err.Error(), "run kept for the next attempt") {
			t.Fatalf("expected kept-run error on simulated lost ack (503 after commit), got %v\n%s", err, firstOut.String())
		}
		if len(f.requests()) != 1 {
			t.Fatalf("expected 1 initial attempt, got %d", len(f.requests()))
		}
		origBody := append([]byte(nil), f.requests()[0].body...)

		// Verify st.Pending is present before retry.
		spPath := filepath.Join(filepath.Dir(cfgPath), "spool")
		sp, err := openSpool(spPath)
		if err != nil {
			t.Fatal(err)
		}
		stBefore, _ := sp.state()
		sp.close()
		if stBefore.Pending == nil {
			t.Fatal("expected st.Pending after lost ack")
		}

		// Restore Inbound 204 acknowledgment and retry with --rescan --scheduled
		// while the saved Go target is in a blanket-hold (empty) state.
		// --rescan --scheduled MUST first replay and clear
		// st.Pending unchanged, then continue in the same scheduled tick to the
		// fresh rescan (which refuses the Go blanket hold with errEmpty and
		// leaves inventory.json preserved).
		f.set(nil, nil)
		var retryOut bytes.Buffer
		if err := Run(context.Background(), []string{"--config", cfgPath, "--rescan", "--scheduled"}, &retryOut); !errors.Is(err, errEmpty) {
			t.Fatalf("expected errEmpty after draining kept run on --rescan --scheduled, got %v\n%s", err, retryOut.String())
		}
		if !strings.Contains(retryOut.String(), "accepted the kept run") {
			t.Fatalf("expected kept run to be accepted before fresh rescan refusal:\n%s", retryOut.String())
		}
		reqs := f.requests()
		if len(reqs) != 2 {
			t.Fatalf("expected 2 total requests (initial + replay), got %d", len(reqs))
		}
		if !bytes.Equal(reqs[1].body, origBody) {
			t.Fatalf("replayed pending body changed:\n got: %s\nwant: %s", string(reqs[1].body), string(origBody))
		}
		sp, err = openSpool(spPath)
		if err != nil {
			t.Fatal(err)
		}
		stAfter, _ := sp.state()
		sp.close()
		if stAfter.Pending != nil {
			t.Fatalf("expected st.Pending cleared after replay acknowledgment, got %+v", stAfter.Pending)
		}

		// Now that st.Pending is cleared, the next --rescan --scheduled refuses
		// the Go blanket hold and preserves inventory.json.
		var nextOut bytes.Buffer
		if err := Run(context.Background(), []string{"--config", cfgPath, "--rescan", "--scheduled"}, &nextOut); !errors.Is(err, errEmpty) {
			t.Fatalf("expected errEmpty on post-recovery blanket-hold rescan, got %v\n%s", err, nextOut.String())
		}
		gotInv, _ := os.ReadFile(invPath)
		if !strings.Contains(string(gotInv), "lodash") {
			t.Fatalf("inventory.json should remain preserved after refusal, got %q", string(gotInv))
		}
	})
}

// 1. An absolute symlink pointing to a manifest inside the repo preserves
// workspace-subject privacy holding (private unscoped package NOT sent).
// 2. An escaping manifest symlink fails closed (errLocalManifestUnreadable)
// and sends 0 requests rather than silently treating the package as public.
// 3. A FIFO manifest fails closed in bounded time.
func TestSecurityGuardLocalWorkspaceManifestSymlinks(t *testing.T) {
	spdx := `{
		"spdxVersion": "SPDX-2.3",
		"packages": [
			{"SPDXID": "SPDXRef-app", "name": "my-private-portal", "versionInfo": "1.0.0",
			 "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:npm/my-private-portal@1.0.0"}]},
			{"SPDXID": "SPDXRef-lodash", "name": "lodash", "versionInfo": "4.17.21",
			 "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:npm/lodash@4.17.21"}]}
		]
	}`

	const testSourceID = "103192c5-8fa6-47b8-9cdb-34f61d80388a"
	makeSBOMConfig := func(t *testing.T, f *inbound, repo string) string {
		t.Helper()
		sbomPath := filepath.Join(repo, "sbom.spdx.json")
		if err := os.WriteFile(sbomPath, []byte(spdx), 0o600); err != nil {
			t.Fatal(err)
		}
		srcDir := t.TempDir()
		tokPath := filepath.Join(srcDir, "source.token")
		cfgPath := filepath.Join(srcDir, "source.json")
		if err := os.WriteFile(tokPath, []byte(tokenA+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfgObj := Config{
			Source:  testSourceID,
			URL:     f.srv.URL,
			CA:      f.ca,
			Token:   tokPath,
			Input:   sbomPath,
			Consent: filepath.Join(srcDir, "consent.json"),
			Spool:   filepath.Join(srcDir, "spool"),
		}
		cb, _ := json.MarshalIndent(cfgObj, "", "  ")
		if err := os.WriteFile(cfgPath, append(cb, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		return cfgPath
	}

	t.Run("absolute-in-root-symlink-preserves-privacy-hold", func(t *testing.T) {
		repo := t.TempDir()
		cfgDir := filepath.Join(repo, "config")
		if err := os.MkdirAll(cfgDir, 0o700); err != nil {
			t.Fatal(err)
		}
		realPkg := filepath.Join(cfgDir, "package.json")
		if err := os.WriteFile(realPkg, []byte(`{"name":"my-private-portal"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		absRealPkg, err := filepath.Abs(realPkg)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(absRealPkg, filepath.Join(repo, "package.json")); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		f := newInbound(t, tokenA)
		cfgPath := makeSBOMConfig(t, f, repo)
		var out bytes.Buffer
		if err := Run(context.Background(), []string{"--config", cfgPath}, &out); err != nil {
			t.Fatalf("Run with absolute in-root package.json symlink failed: %v\n%s", err, out.String())
		}
		reqs := f.requests()
		if len(reqs) != 1 {
			t.Fatalf("expected 1 request, got %d", len(reqs))
		}
		body := string(reqs[0].body)
		if strings.Contains(body, "my-private-portal") {
			t.Fatalf("regression: absolute in-root symlink dropped workspace hold and sent private package:\n%s", body)
		}
		if !strings.Contains(body, "lodash") {
			t.Fatalf("expected public dependency lodash to be sent:\n%s", body)
		}
	})

	t.Run("escaping-manifest-symlink-fails-closed", func(t *testing.T) {
		outside := t.TempDir()
		if err := os.WriteFile(filepath.Join(outside, "package.json"), []byte(`{"name":"my-private-portal"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		repo := t.TempDir()
		if err := os.Symlink(filepath.Join(outside, "package.json"), filepath.Join(repo, "package.json")); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		f := newInbound(t, tokenA)
		cfgPath := makeSBOMConfig(t, f, repo)
		var out bytes.Buffer
		err := Run(context.Background(), []string{"--config", cfgPath}, &out)
		if !errors.Is(err, errLocalManifestUnreadable) {
			t.Fatalf("expected errLocalManifestUnreadable for escaping manifest symlink, got %v", err)
		}
		if len(f.requests()) != 0 {
			t.Fatalf("escaping manifest symlink must fail closed with 0 requests, got %d", len(f.requests()))
		}
	})

	t.Run("fifo-manifest-fails-closed-bounded-time", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			return
		}
		mkfifoBin, err := exec.LookPath("mkfifo")
		if err != nil {
			t.Skip("mkfifo not available")
		}
		repo := t.TempDir()
		if err := exec.Command(mkfifoBin, filepath.Join(repo, "package.json")).Run(); err != nil {
			t.Skipf("mkfifo failed: %v", err)
		}
		f := newInbound(t, tokenA)
		cfgPath := makeSBOMConfig(t, f, repo)
		start := time.Now()
		var out bytes.Buffer
		err = Run(context.Background(), []string{"--config", cfgPath}, &out)
		if !errors.Is(err, errLocalManifestUnreadable) {
			t.Fatalf("expected errLocalManifestUnreadable for FIFO manifest, got %v", err)
		}
		if time.Since(start) > 2*time.Second {
			t.Fatalf("FIFO manifest took too long (%v)", time.Since(start))
		}
		if len(f.requests()) != 0 {
			t.Fatalf("FIFO manifest must fail closed with 0 requests, got %d", len(f.requests()))
		}
	})

	t.Run("pending-run-replays-across-escaping-manifest-symlink", func(t *testing.T) {
		// An already-spooled pending run MUST replay unchanged even if
		// the SBOM repo's package.json is later replaced with an escaping symlink.
		outside := t.TempDir()
		if err := os.WriteFile(filepath.Join(outside, "package.json"), []byte(`{"name":"my-private-portal"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		repo := t.TempDir()
		if err := os.WriteFile(filepath.Join(repo, "package.json"), []byte(`{"name":"my-private-portal"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		f := newInbound(t, tokenA)
		cfgPath := makeSBOMConfig(t, f, repo)

		// First attempt commits at Inbound but loses acknowledgment (503 -> st.Pending).
		f.set(nil, func(w http.ResponseWriter, b body, status int) bool {
			w.WriteHeader(http.StatusServiceUnavailable)
			return true
		})
		var firstOut bytes.Buffer
		if err := Run(context.Background(), []string{"--config", cfgPath}, &firstOut); err == nil || !strings.Contains(err.Error(), "run kept for the next attempt") {
			t.Fatalf("expected kept-run error on initial lost-ack attempt, got %v", err)
		}
		origBody := append([]byte(nil), f.requests()[0].body...)

		// Replace repo/package.json with an escaping symlink.
		if err := os.Remove(filepath.Join(repo, "package.json")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(outside, "package.json"), filepath.Join(repo, "package.json")); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}

		// Retry must replay the original pending run unchanged and clear st.Pending.
		f.set(nil, nil)
		var retryOut bytes.Buffer
		if err := Run(context.Background(), []string{"--config", cfgPath}, &retryOut); err != nil {
			t.Fatalf("pending-run replay blocked by escaping workspace manifest: %v\n%s", err, retryOut.String())
		}
		reqs := f.requests()
		if len(reqs) != 2 || !bytes.Equal(reqs[1].body, origBody) {
			t.Fatalf("expected exact unchanged replay on retry (reqs=%d)", len(reqs))
		}
		// Subsequent new send (now with no pending run) must fail closed on escaping manifest.
		var nextOut bytes.Buffer
		if err := Run(context.Background(), []string{"--config", cfgPath}, &nextOut); !errors.Is(err, errLocalManifestUnreadable) {
			t.Fatalf("expected errLocalManifestUnreadable once pending run cleared, got %v", err)
		}
	})
}

// TestSecurityGuardRunEntryPointFIFOAndOversizedInput verifies through
// the full Run() entry point (covering savedLiveTargetKind and isNonLiveInput
// preflight reads as well as read() and ProjectBinary()).
func TestSecurityGuardRunEntryPointFIFOAndOversizedInput(t *testing.T) {
	const testSourceID = "103192c5-8fa6-47b8-9cdb-34f61d80388a"
	makeCfg := func(t *testing.T, f *inbound, inputPath, format, liveKind string) string {
		t.Helper()
		srcDir := t.TempDir()
		tokPath := filepath.Join(srcDir, "source.token")
		cfgPath := filepath.Join(srcDir, "source.json")
		spoolDir := filepath.Join(srcDir, "spool")
		if err := os.WriteFile(tokPath, []byte(tokenA+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfgObj := Config{
			Source:  testSourceID,
			URL:     f.srv.URL,
			CA:      f.ca,
			Token:   tokPath,
			Input:   inputPath,
			Format:  format,
			Consent: filepath.Join(srcDir, "consent.json"),
			Spool:   spoolDir,
		}
		cb, _ := json.MarshalIndent(cfgObj, "", "  ")
		if err := os.WriteFile(cfgPath, append(cb, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		if liveKind != "" {
			sp, err := openSpool(spoolDir)
			if err != nil {
				t.Fatal(err)
			}
			st, _ := sp.state()
			st.Source = testSourceID
			st.LiveTargetKind = liveKind
			if err := sp.save(st); err != nil {
				sp.close()
				t.Fatal(err)
			}
			sp.close()
		}
		return cfgPath
	}

	t.Run("oversized-sparse-input-refused-through-Run", func(t *testing.T) {
		f := newInbound(t, tokenA)
		huge := filepath.Join(t.TempDir(), "inventory.json")
		fh, err := os.Create(huge)
		if err != nil {
			t.Fatal(err)
		}
		if err := fh.Truncate(MaxInput + 1); err != nil {
			fh.Close()
			t.Skipf("sparse truncate unsupported: %v", err)
		}
		fh.Close()
		cfgPath := makeCfg(t, f, huge, "", "")
		var out bytes.Buffer
		if err := Run(context.Background(), []string{"--config", cfgPath}, &out); !errors.Is(err, ErrTooLarge) {
			t.Fatalf("expected ErrTooLarge through Run(), got %v", err)
		}
		if len(f.requests()) != 0 {
			t.Fatalf("oversized input must send 0 requests, got %d", len(f.requests()))
		}
		// With prior LiveTargetKind set, isNonLiveInput must also stay bounded.
		cfgLive := makeCfg(t, f, huge, "", "oci-image")
		out.Reset()
		if err := Run(context.Background(), []string{"--config", cfgLive}, &out); err == nil {
			t.Fatal("expected refusal for oversized input with LiveTargetKind")
		}
		if len(f.requests()) != 0 {
			t.Fatalf("oversized live-target input must send 0 requests, got %d", len(f.requests()))
		}
	})

	if runtime.GOOS == "windows" {
		return
	}
	mkfifoBin, err := exec.LookPath("mkfifo")
	if err != nil {
		t.Skip("mkfifo not available")
	}

	t.Run("fifo-input-refused-through-Run-bounded-time", func(t *testing.T) {
		f := newInbound(t, tokenA)
		fifo := filepath.Join(t.TempDir(), "inventory.json")
		if err := exec.Command(mkfifoBin, fifo).Run(); err != nil {
			t.Skipf("mkfifo failed: %v", err)
		}
		start := time.Now()
		var out bytes.Buffer
		cfgPath := makeCfg(t, f, fifo, "", "")
		if err := Run(context.Background(), []string{"--config", cfgPath}, &out); !errors.Is(err, errInput) {
			t.Fatalf("expected errInput for FIFO through Run(), got %v", err)
		}
		// With prior LiveTargetKind set, isNonLiveInput must not block on FIFO.
		cfgLive := makeCfg(t, f, fifo, "", "oci-image")
		out.Reset()
		if err := Run(context.Background(), []string{"--config", cfgLive}, &out); err == nil {
			t.Fatal("expected refusal for FIFO input with LiveTargetKind")
		}
		// With format=go-binary, ProjectBinary must not block on FIFO.
		cfgBin := makeCfg(t, f, fifo, "go-binary", "")
		out.Reset()
		if err := Run(context.Background(), []string{"--config", cfgBin}, &out); !errors.Is(err, ErrMalformed) {
			t.Fatalf("expected ErrMalformed for FIFO go-binary through Run(), got %v", err)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("Run() on FIFO took too long (%v)", elapsed)
		}
		if len(f.requests()) != 0 {
			t.Fatalf("FIFO input must send 0 requests, got %d", len(f.requests()))
		}
	})
}

// workflow discovery and reads are anchored at the selected repository root so
// intermediate directory symlinks (.github or .github/workflows) and workflow
// file symlinks escaping the repository fail closed, and FIFOs do not hang.
func TestSecurityGuardGitHubActionsRootContainment(t *testing.T) {
	wfYAML := "name: ci\non: [push]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n"

	t.Run("valid-repo-workflows-succeed", func(t *testing.T) {
		repo := t.TempDir()
		wfDir := filepath.Join(repo, ".github", "workflows")
		if err := os.MkdirAll(wfDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(wfDir, "ci.yml"), []byte(wfYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		inv, err := scanLockfileTarget("githubactions", repo)
		if err != nil {
			t.Fatalf("valid githubactions scan failed: %v", err)
		}
		if len(inv.Components) != 1 || inv.Components[0].Name != "actions/checkout" {
			t.Fatalf("unexpected githubactions components: %+v", inv.Components)
		}
	})

	t.Run("escaping-dot-github-dir-symlink-refused", func(t *testing.T) {
		outside := t.TempDir()
		outWF := filepath.Join(outside, "workflows")
		if err := os.MkdirAll(outWF, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(outWF, "ci.yml"), []byte(wfYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		repo := t.TempDir()
		if err := os.Symlink(outside, filepath.Join(repo, ".github")); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		if _, err := scanLockfileTarget("githubactions", repo); err == nil || !strings.Contains(err.Error(), "escapes") {
			t.Fatalf("expected escaping .github symlink refusal, got %v", err)
		}
	})

	t.Run("escaping-workflows-dir-symlink-refused", func(t *testing.T) {
		outside := t.TempDir()
		if err := os.WriteFile(filepath.Join(outside, "ci.yml"), []byte(wfYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		repo := t.TempDir()
		if err := os.MkdirAll(filepath.Join(repo, ".github"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(repo, ".github", "workflows")); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		if _, err := scanLockfileTarget("githubactions", repo); err == nil || !strings.Contains(err.Error(), "escapes") {
			t.Fatalf("expected escaping .github/workflows symlink refusal, got %v", err)
		}
	})

	t.Run("escaping-workflow-file-symlink-refused", func(t *testing.T) {
		outside := t.TempDir()
		if err := os.WriteFile(filepath.Join(outside, "ci.yml"), []byte(wfYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		repo := t.TempDir()
		wfDir := filepath.Join(repo, ".github", "workflows")
		if err := os.MkdirAll(wfDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(outside, "ci.yml"), filepath.Join(wfDir, "ci.yml")); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		if _, err := scanLockfileTarget("githubactions", repo); err == nil || !strings.Contains(err.Error(), "escapes") {
			t.Fatalf("expected escaping workflow file symlink refusal, got %v", err)
		}
	})

	t.Run("fifo-workflows-path-refused-bounded-time", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			return
		}
		mkfifoBin, err := exec.LookPath("mkfifo")
		if err != nil {
			t.Skip("mkfifo not available")
		}
		repo := t.TempDir()
		if err := os.MkdirAll(filepath.Join(repo, ".github"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := exec.Command(mkfifoBin, filepath.Join(repo, ".github", "workflows")).Run(); err != nil {
			t.Skipf("mkfifo failed: %v", err)
		}
		start := time.Now()
		if _, err := scanLockfileTarget("githubactions", repo); err == nil {
			t.Fatal("expected FIFO .github/workflows to fail closed")
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("FIFO .github/workflows took too long (%v)", elapsed)
		}
	})

	t.Run("saved-and-discovered-workflow-targets-refuse-post-save-symlink-escape", func(t *testing.T) {
		// Both newly discovered targets (anchored at repo root) AND
		// legacy already-saved `<repo>/.github/workflows` targets MUST fail
		// closed on scheduled refresh if `.github` or `.github/workflows` is
		// later replaced with an escaping symlink.
		const testSourceID = "103192c5-8fa6-47b8-9cdb-34f61d80388a"
		outside := t.TempDir()
		if err := os.WriteFile(filepath.Join(outside, "evil.yml"), []byte(wfYAML), 0o600); err != nil {
			t.Fatal(err)
		}

		// 1. Verify discoverManifests preserves the explicit .github/workflows path
		// while scanGitHubActionsTarget enforces repo-root containment.
		repo := t.TempDir()
		wfDir := filepath.Join(repo, ".github", "workflows")
		if err := os.MkdirAll(wfDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(wfDir, "ci.yml"), []byte(wfYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		disc := discoverManifests(repo)
		var ghaTarget *discoveredTarget
		for i := range disc.Scannable {
			if disc.Scannable[i].Stack == "githubactions" {
				ghaTarget = &disc.Scannable[i]
				break
			}
		}
		if ghaTarget == nil {
			t.Fatalf("expected githubactions target discovered in %s, got %+v", repo, disc.Scannable)
		}
		if filepath.Clean(ghaTarget.Path) != filepath.Clean(wfDir) {
			t.Fatalf("expected discovered githubactions target path %q, got %q", wfDir, ghaTarget.Path)
		}

		// 2. Test scheduled --rescan for BOTH legacy `<repo>/.github/workflows`
		// and repo-root `<repo>` saved target paths when `.github/workflows`
		// or `.github` is replaced with an escaping symlink after saving.
		for _, tc := range []struct {
			name        string
			savedPath   func(r string) string
			replacePath func(r string) string
			symlinkDest string
		}{
			{
				name:        "legacy-workflows-path-escaping-workflows-dir",
				savedPath:   func(r string) string { return filepath.Join(r, ".github", "workflows") },
				replacePath: func(r string) string { return filepath.Join(r, ".github", "workflows") },
				symlinkDest: outside,
			},
			{
				name:        "legacy-workflows-path-escaping-dot-github-dir",
				savedPath:   func(r string) string { return filepath.Join(r, ".github", "workflows") },
				replacePath: func(r string) string { return filepath.Join(r, ".github") },
				symlinkDest: outside,
			},
			{
				name:        "repo-root-path-escaping-workflows-dir",
				savedPath:   func(r string) string { return r },
				replacePath: func(r string) string { return filepath.Join(r, ".github", "workflows") },
				symlinkDest: outside,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f := newInbound(t, tokenA)
				r := t.TempDir()
				wdir := filepath.Join(r, ".github", "workflows")
				if err := os.MkdirAll(wdir, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(wdir, "ci.yml"), []byte(wfYAML), 0o600); err != nil {
					t.Fatal(err)
				}
				srcDir := t.TempDir()
				tokPath := filepath.Join(srcDir, "source.token")
				invPath := filepath.Join(srcDir, "inventory.json")
				cfgPath := filepath.Join(srcDir, "source.json")
				prevInv := `{"omitted_count":0,"components":[{"ecosystem":"npm","name":"lodash","version":"4.17.21"}]}`
				if err := os.WriteFile(tokPath, []byte(tokenA+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(invPath, []byte(prevInv), 0o600); err != nil {
					t.Fatal(err)
				}
				cfgObj := Config{
					Source:  testSourceID,
					URL:     f.srv.URL,
					CA:      f.ca,
					Token:   tokPath,
					Input:   invPath,
					Consent: filepath.Join(srcDir, "consent.json"),
					Spool:   filepath.Join(srcDir, "spool"),
				}
				cb, _ := json.MarshalIndent(cfgObj, "", "  ")
				if err := os.WriteFile(cfgPath, append(cb, '\n'), 0o600); err != nil {
					t.Fatal(err)
				}
				saveSourceMeta(srcDir, sourceMeta{
					ProjectName: "test",
					SourceName:  "gha-saved",
					LastRepo:    tc.savedPath(r),
					LastStack:   "githubactions",
					LastTargets: []savedTarget{{Stack: "githubactions", Path: tc.savedPath(r)}},
				})

				// Valid initial scheduled rescan succeeds.
				var okOut bytes.Buffer
				if err := Run(context.Background(), []string{"--config", cfgPath, "--rescan", "--scheduled"}, &okOut); err != nil {
					t.Fatalf("initial valid scheduled rescan failed: %v\n%s", err, okOut.String())
				}
				if len(f.requests()) != 1 {
					t.Fatalf("expected 1 initial request, got %d", len(f.requests()))
				}

				// Replace intermediate dir with an escaping symlink.
				target := tc.replacePath(r)
				if err := os.RemoveAll(target); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(tc.symlinkDest, target); err != nil {
					t.Skipf("symlink unavailable: %v", err)
				}

				// Scheduled refresh must now fail closed with an escape error and send nothing.
				var failOut bytes.Buffer
				err := Run(context.Background(), []string{"--config", cfgPath, "--rescan", "--scheduled"}, &failOut)
				if err == nil || !strings.Contains(err.Error(), "escapes") {
					t.Fatalf("expected scheduled rescan to refuse escaping symlink, got err=%v\n%s", err, failOut.String())
				}
				if len(f.requests()) != 1 {
					t.Fatalf("refused scheduled rescan must not send another request, got %d", len(f.requests()))
				}
			})
		}
	})

	t.Run("combined-cargo-and-githubactions-rescan-refuses-missing-workflows-dir", func(t *testing.T) {
		// Removing .github/workflows from a combined
		// Cargo + GitHub Actions source must fail closed rather than silently
		// sending only Cargo packages (even if unrelated root YAML files exist).
		const testSourceID = "103192c5-8fa6-47b8-9cdb-34f61d80388a"
		f := newInbound(t, tokenA)
		repo := t.TempDir()
		wfDir := filepath.Join(repo, ".github", "workflows")
		if err := os.MkdirAll(wfDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(wfDir, "ci.yml"), []byte(wfYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, "Cargo.lock"), []byte(testCargoLockA), 0o600); err != nil {
			t.Fatal(err)
		}
		// Unrelated YAML file at repo root must never masquerade as workflows.
		if err := os.WriteFile(filepath.Join(repo, "docker-compose.yml"), []byte("version: '3'\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		disc := discoverManifests(repo)
		var saved []savedTarget
		for _, dt := range disc.Scannable {
			saved = append(saved, savedTarget{Stack: dt.Stack, Path: dt.Path})
		}
		if len(saved) != 2 {
			t.Fatalf("expected 2 discovered targets (cargo + githubactions), got %+v", saved)
		}

		srcDir := t.TempDir()
		tokPath := filepath.Join(srcDir, "source.token")
		invPath := filepath.Join(srcDir, "inventory.json")
		cfgPath := filepath.Join(srcDir, "source.json")
		if err := os.WriteFile(tokPath, []byte(tokenA+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfgObj := Config{
			Source:  testSourceID,
			URL:     f.srv.URL,
			CA:      f.ca,
			Token:   tokPath,
			Input:   invPath,
			Consent: filepath.Join(srcDir, "consent.json"),
			Spool:   filepath.Join(srcDir, "spool"),
		}
		cb, _ := json.MarshalIndent(cfgObj, "", "  ")
		if err := os.WriteFile(cfgPath, append(cb, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		saveSourceMeta(srcDir, sourceMeta{
			ProjectName: "test",
			SourceName:  "cargo-plus-gha",
			LastRepo:    saved[0].Path,
			LastStack:   saved[0].Stack,
			LastTargets: saved,
		})

		// Initial combined rescan succeeds with both Cargo and GitHub Actions.
		var okOut bytes.Buffer
		if err := Run(context.Background(), []string{"--config", cfgPath, "--rescan", "--scheduled"}, &okOut); err != nil {
			t.Fatalf("initial combined rescan failed: %v\n%s", err, okOut.String())
		}
		if len(f.requests()) != 1 {
			t.Fatalf("expected 1 initial request, got %d", len(f.requests()))
		}
		initialInv, err := os.ReadFile(invPath)
		if err != nil || !strings.Contains(string(initialInv), "actions/checkout") || !strings.Contains(string(initialInv), "serde") {
			t.Fatalf("initial combined inventory missing expected components: err=%v body=%q", err, string(initialInv))
		}

		// Delete .github/workflows and re-run scheduled rescan: must fail closed
		// with 0 new requests and preserve the previous inventory.json.
		if err := os.RemoveAll(wfDir); err != nil {
			t.Fatal(err)
		}
		var failOut bytes.Buffer
		if err := Run(context.Background(), []string{"--config", cfgPath, "--rescan", "--scheduled"}, &failOut); err == nil {
			t.Fatalf("combined rescan silently succeeded after .github/workflows was deleted:\n%s", failOut.String())
		}
		if len(f.requests()) != 1 {
			t.Fatalf("refused combined rescan sent another request (total=%d)", len(f.requests()))
		}
		afterInv, err := os.ReadFile(invPath)
		if err != nil || !bytes.Equal(afterInv, initialInv) {
			t.Fatalf("previous inventory.json was clobbered after missing .github/workflows:\ngot: %q\nwant: %q", string(afterInv), string(initialInv))
		}
	})
}

// TestSecurityGuardGitFSMonitorDisabled verifies that git subprocess calls in
// discover.go always pass `-c core.fsmonitor=false` before `-C <root>`.
func TestSecurityGuardGitFSMonitorDisabled(t *testing.T) {
	args := gitSafeArgs("/tmp/repo", "ls-files", "-z")
	if len(args) < 4 || args[0] != "-c" || args[1] != "core.fsmonitor=false" || args[2] != "-C" || args[3] != "/tmp/repo" {
		t.Fatalf("unexpected gitSafeArgs: %v", args)
	}
	if runtime.GOOS == "windows" {
		return
	}
	shimDir := t.TempDir()
	logFile := filepath.Join(t.TempDir(), "git-argv.log")
	shim := filepath.Join(shimDir, "git")
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"" + logFile + "\"\n" +
		"case \"$*\" in\n" +
		"  *rev-parse*) printf 'true\\n'; exit 0 ;;\n" +
		"  *ls-files*) printf 'package-lock.json\\0'; exit 0 ;;\n" +
		"esac\nexit 1\n"
	if err := os.WriteFile(shim, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	repo := t.TempDir()
	if err := os.WriteFile(filepath.Join(repo, "package-lock.json"), []byte(`{"lockfileVersion":3,"packages":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", shimDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	disc := discoverManifests(repo)
	if !disc.UsedGit || len(disc.Scannable) != 1 {
		t.Fatalf("expected git discovery via shim, got %+v", disc)
	}
	rawLog, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read shim log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(rawLog)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 git invocations (rev-parse + ls-files), got %d:\n%s", len(lines), string(rawLog))
	}
	for _, ln := range lines {
		if !strings.HasPrefix(ln, "-c core.fsmonitor=false -C ") {
			t.Fatalf("git invocation missing -c core.fsmonitor=false: %q", ln)
		}
	}
}

// TestSecurityGuardOpenRootAndFIFORefusal verifies kernel-enforced os.OpenRoot
// containment against intermediate-directory symlink escapes AND bounded-time
// O_NONBLOCK FIFO refusal across lockfile, manifest, and input readers.
func TestSecurityGuardOpenRootAndFIFORefusal(t *testing.T) {
	// 1. Intermediate-directory symlink escape fails closed via os.OpenRoot.
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "Cargo.lock"), []byte(testCargoLockA), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "package-lock.json"), []byte(`{"lockfileVersion":3,"packages":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	repo := t.TempDir()
	subDir := filepath.Join(repo, "sub")
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(subDir, "linkdir")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	_, err := readBoundedFileWithin(repo, filepath.Join(repo, "sub", "linkdir", "package-lock.json"))
	if !errors.Is(err, errRepoEscape) {
		t.Fatalf("expected errRepoEscape for intermediate-dir symlink escape, got %v", err)
	}
	if err := os.Symlink(filepath.Join(outside, "Cargo.lock"), filepath.Join(repo, "Cargo.lock")); err != nil {
		t.Fatal(err)
	}
	if _, err := scanLockfileTarget("cargo", repo); err == nil || !strings.Contains(err.Error(), "escapes") {
		t.Fatalf("expected cargo lockfile symlink escape refusal, got %v", err)
	}
	// Local workspace subjects reader must ignore escaping package.json symlinks.
	if err := os.WriteFile(filepath.Join(outside, "package.json"), []byte(`{"name":"outside-secret"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "package.json"), filepath.Join(repo, "package.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := detectLocalWorkspaceSubjectsChecked(repo); !errors.Is(err, errLocalManifestUnreadable) {
		t.Fatalf("expected detectLocalWorkspaceSubjectsChecked to fail closed on escaping symlink, got %v", err)
	}
	if subs := detectLocalWorkspaceSubjects(repo); subs["npm/outside-secret"] {
		t.Fatalf("detectLocalWorkspaceSubjects followed escaping symlink: %+v", subs)
	}

	// 2. FIFO refusal in bounded time (<500ms) on Unix (mkfifo).
	if runtime.GOOS == "windows" {
		return
	}
	mkfifoBin, err := exec.LookPath("mkfifo")
	if err != nil {
		t.Skip("mkfifo not available")
	}
	fifoRepo := t.TempDir()
	fifoLock := filepath.Join(fifoRepo, "Cargo.lock")
	if err := exec.Command(mkfifoBin, fifoLock).Run(); err != nil {
		t.Skipf("mkfifo failed: %v", err)
	}
	fifoInput := filepath.Join(fifoRepo, "inventory.json")
	if err := exec.Command(mkfifoBin, fifoInput).Run(); err != nil {
		t.Skipf("mkfifo failed: %v", err)
	}
	fifoPkg := filepath.Join(fifoRepo, "package.json")
	if err := exec.Command(mkfifoBin, fifoPkg).Run(); err != nil {
		t.Skipf("mkfifo failed: %v", err)
	}

	start := time.Now()
	if _, err := readBoundedRelWithinRoot(fifoRepo, "Cargo.lock", MaxInput); err == nil {
		t.Fatal("expected FIFO read via os.OpenRoot to fail closed")
	}
	if _, err := scanLockfileTarget("cargo", fifoRepo); err == nil {
		t.Fatal("expected scanLockfileTarget on FIFO Cargo.lock to fail closed")
	}
	if _, err := detectLocalWorkspaceSubjectsChecked(fifoRepo); !errors.Is(err, errLocalManifestUnreadable) {
		t.Fatalf("expected detectLocalWorkspaceSubjectsChecked to fail closed on FIFO package.json, got %v", err)
	}
	if subs := detectLocalWorkspaceSubjects(fifoRepo); len(subs) != 0 {
		t.Fatalf("expected detectLocalWorkspaceSubjects to refuse FIFO package.json, got %+v", subs)
	}
	if isSBOMJSONFile(fifoInput) {
		t.Fatal("expected isSBOMJSONFile to refuse FIFO")
	}
	if isYarnBerry(fifoInput) {
		t.Fatal("expected isYarnBerry to refuse FIFO")
	}
	if _, err := read(Config{Input: fifoInput}, Rules{}); !errors.Is(err, errInput) {
		t.Fatalf("expected read() on FIFO input to return errInput, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("FIFO refusal took too long (%v); O_NONBLOCK may be missing", elapsed)
	}
}

// TestSecurityGuardIsolatedGoEnv verifies offline Go env isolation pins all 5
// required variables and strips inherited GOPRIVATE/GONOPROXY/GOENV.
func TestSecurityGuardIsolatedGoEnv(t *testing.T) {
	base := []string{
		"PATH=/usr/bin:/bin",
		"HOME=/tmp/home",
		"GOENV=/tmp/evil-go-env",
		"GOPRIVATE=github.com/acme/*",
		"GONOPROXY=github.com/acme/*",
		"GONOSUMDB=github.com/acme/*",
		"GOPROXY=https://proxy.golang.org",
		"GOSUMDB=sum.golang.org",
		"GOTOOLCHAIN=auto",
		"GOFLAGS=-mod=mod",
	}
	got := isolatedGoEnv(base)
	m := map[string]string{}
	for _, kv := range got {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if _, dup := m[k]; dup {
			t.Fatalf("duplicate env key %q in isolatedGoEnv: %v", k, got)
		}
		m[k] = v
	}
	want := map[string]string{
		"GOENV":       "off",
		"GONOPROXY":   "none",
		"GOPROXY":     "off",
		"GOSUMDB":     "off",
		"GOTOOLCHAIN": "local",
		"GOFLAGS":     "",
	}
	for k, wv := range want {
		if m[k] != wv {
			t.Errorf("isolatedGoEnv[%q] = %q, want %q", k, m[k], wv)
		}
	}
	if _, hasPriv := m["GOPRIVATE"]; hasPriv {
		t.Errorf("isolatedGoEnv must strip GOPRIVATE, got %q", m["GOPRIVATE"])
	}
	if _, hasNoSum := m["GONOSUMDB"]; hasNoSum {
		t.Errorf("isolatedGoEnv must strip GONOSUMDB, got %q", m["GONOSUMDB"])
	}
	if m["PATH"] != "/usr/bin:/bin" || m["HOME"] != "/tmp/home" {
		t.Errorf("isolatedGoEnv dropped base PATH/HOME: %v", m)
	}
}

// TestSecurityGuardPreSpoolValidation verifies that invalid report bodies
// (omitted_count > MaxInt32, negative omitted_count, invalid omitted_by_type,
// invalid declared floor, invalid workload_class, invalid row, >16 chunks) are
// rejected BEFORE writing anything to spool/state.json.
func TestSecurityGuardPreSpoolValidation(t *testing.T) {
	nowTime := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	runID := "12345678-1234-4234-8234-123456789abc"
	validRow := Row{Ecosystem: "npm", Name: "lodash", Version: "4.17.21"}

	// 1. Direct encode() boundary rejections.
	cases := []struct {
		name string
		proj Projection
		want error
	}{
		{
			name: "omitted_count exceeds MaxInt32",
			proj: Projection{Rows: []Row{validRow}, Omitted: math.MaxInt32 + 1},
			want: ErrTooMany,
		},
		{
			name: "negative omitted_count",
			proj: Projection{Rows: []Row{validRow}, Omitted: -1},
			want: ErrMalformed,
		},
		{
			name: "omitted_by_type exceeds omitted_count",
			proj: Projection{Rows: []Row{validRow}, Omitted: 1, ByType: map[string]int{"docker": 2}},
			want: ErrMalformed,
		},
		{
			name: "invalid omitted_by_type key",
			proj: Projection{Rows: []Row{validRow}, Omitted: 1, ByType: map[string]int{"invented": 1}},
			want: ErrMalformed,
		},
		{
			name: "invalid declared on non-stdlib row",
			proj: Projection{Rows: []Row{{Ecosystem: "npm", Name: "lodash", Version: "4.17.21", Declared: "1.22.3"}}},
			want: ErrMalformed,
		},
		{
			name: "invalid workload_class",
			proj: Projection{Rows: []Row{validRow}, WorkloadClass: "deployment/api"},
			want: ErrMalformed,
		},
		{
			name: "invalid row ecosystem",
			proj: Projection{Rows: []Row{{Ecosystem: "bad-eco", Name: "x", Version: "1.0.0"}}},
			want: ErrMalformed,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := encode(tc.proj, runID, 1, nowTime, 0); !errors.Is(err, tc.want) {
				t.Fatalf("encode(%s): got err=%v, want %v", tc.name, err, tc.want)
			}
		})
	}

	// 2. mergeProjections checked int32 omitted_count overflow guard.
	_, _, merr := mergeProjections([]Projection{
		{Rows: []Row{validRow}, Omitted: math.MaxInt32},
		{Rows: []Row{validRow}, Omitted: 1},
	}, nil)
	if !errors.Is(merr, ErrTooMany) {
		t.Fatalf("mergeProjections int32 overflow: got %v, want ErrTooMany", merr)
	}

	// 3. End-to-end sendRun: projection JSON whose omitted_count overflows int32
	// after holding 1 local package must fail BEFORE spooling, leaving Pending == nil.
	f := newInbound(t, tokenA)
	overflowDoc, _ := json.Marshal(map[string]any{
		"omitted_count": math.MaxInt32,
		"components": []map[string]string{
			{"ecosystem": "npm", "name": "lodash", "version": "4.17.21"},
			{"ecosystem": "npm", "name": "@corp/private", "version": "1.0.0"},
		},
	})
	e := newEnv(t, f, overflowDoc, "projection", "@corp/*")
	if _, err := e.run(); !errors.Is(err, ErrTooMany) {
		t.Fatalf("sendRun int32 omitted_count overflow: got %v, want ErrTooMany", err)
	}
	if len(f.requests()) != 0 || e.state().Pending != nil {
		t.Fatalf("overflow run must not send or wedge spool: reqs=%d pending=%+v", len(f.requests()), e.state().Pending)
	}

	// 4. End-to-end sendRun: raw projection JSON with omitted_count = MaxInt32 + 1.
	overRaw := []byte(`{"omitted_count":2147483648,"components":[{"ecosystem":"npm","name":"lodash","version":"4.17.21"}]}`)
	e2 := newEnv(t, f, overRaw, "projection")
	if _, err := e2.run(); !errors.Is(err, ErrTooMany) {
		t.Fatalf("sendRun MaxInt32+1 raw projection: got %v, want ErrTooMany", err)
	}
	if len(f.requests()) != 0 || e2.state().Pending != nil {
		t.Fatalf("MaxInt32+1 raw projection must not send or wedge spool: reqs=%d pending=%+v", len(f.requests()), e2.state().Pending)
	}

	// 5. End-to-end sendRun with >16 chunks fails before spool write.
	rows := make([]map[string]string, 17)
	for i := range rows {
		rows[i] = map[string]string{"ecosystem": "npm", "name": "pkg-" + string(rune('a'+i)), "version": "1.0.0"}
	}
	chunkDoc, _ := json.Marshal(map[string]any{"omitted_count": 0, "components": rows})
	e3 := newEnv(t, f, chunkDoc, "projection")
	if _, err := e3.run("--chunk-rows", "1"); !errors.Is(err, ErrTooMany) {
		t.Fatalf("sendRun >16 chunks: got %v, want ErrTooMany", err)
	}
	if len(f.requests()) != 0 || e3.state().Pending != nil {
		t.Fatalf(">16 chunk run must not send or wedge spool: reqs=%d pending=%+v", len(f.requests()), e3.state().Pending)
	}
	_ = context.Background()
}
