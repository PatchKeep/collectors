package collect

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Exercise the installed command in fresh processes without registering a job.
// A queued report must remain reviewable and replayable even if the original
// file has disappeared by the next scheduled invocation.
func TestScheduledDeliveryAcrossRestart(t *testing.T) {
	f := newInbound(t, tokenA)
	e := newEnv(t, f, []byte(cyclonedx), "cyclonedx", "@acme-private/*")
	home := t.TempDir()
	binary := filepath.Join(home, installedBinaryName())
	build := exec.CommandContext(t.Context(), "go", "build", "-buildvcs=false", "-o", binary, "../../cmd/patkp")
	build.Env = append(os.Environ(), "GOPROXY=off", "GOWORK=off", "GOTOOLCHAIN=local")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	installed := installBinaryTo(binary, filepath.Join(home, ".patkp"))
	if installed == "" {
		t.Fatal("could not install CLI in temporary home")
	}
	input := filepath.Join(e.dir, "inventory.json")
	args, _, ok := buildScheduledDirectArgs(installed, localSource{cfgPath: e.config}, "sbom", input)
	if !ok {
		t.Fatal("no direct scheduled command for SBOM")
	}
	run := func(argv []string, want int) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
		cmd.Dir = home
		cmd.Env = []string{"HOME=" + home, "USERPROFILE=" + home, "PATH=" + home, "PATKP_SCHEDULE_KIND=launchd"}
		out, err := cmd.CombinedOutput()
		if ctx.Err() != nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != want {
			t.Fatalf("scheduled command expected exit %d, got %v", want, err)
		}
		return string(out)
	}
	markers := append(append([]string{}, never...), held...)
	for _, m := range markers {
		markers = append(markers, url.QueryEscape(m), base64.StdEncoding.EncodeToString([]byte(m)))
	}
	logMarkers := append(append([]string{}, markers...), "lodash", "express", "golang.org/x/net")
	f.set(func(_ http.ResponseWriter, r *http.Request, _ body) bool {
		if r.TLS == nil || r.URL.RequestURI() != "/v1/reports" || r.Header.Get("X-PK-Schedule") != "launchd" {
			t.Error("unexpected scheduled request")
		}
		return false
	}, func(w http.ResponseWriter, _ body, status int) bool {
		// The receiver commits, but the client gets a gateway error.
		if status != http.StatusNoContent {
			t.Error("report was not accepted")
		}
		w.WriteHeader(http.StatusBadGateway)
		return true
	})
	absent(t, "failure log", run(args, 1), logMarkers)
	first := f.requests()
	if len(first) != 1 || e.state().Pending == nil {
		t.Fatal("missing pending report after ambiguous delivery")
	}
	var report body
	if json.Unmarshal(first[0].body, &report) != nil || !reflect.DeepEqual(report.Components, publicRows) {
		t.Fatal("unexpected rows in scheduled report")
	}
	absent(t, "scheduled body", string(first[0].body), markers)
	absent(t, "pending spool", e.spoolFiles(), markers)
	review := run([]string{installed, "collect", "--config", e.config, "--review", "--full"}, 0)
	preview, _, _ := strings.Cut(previewLines(review), "\n")
	if preview != string(first[0].body) || len(f.requests()) != 1 {
		t.Fatal("pending review changed bytes or sent a request")
	}
	if err := os.Remove(input); err != nil {
		t.Fatal(err)
	}
	f.set(nil, nil)
	absent(t, "replay log", run(args, 0), logMarkers)
	got := f.requests()
	if len(got) != 2 || !bytes.Equal(got[0].body, got[1].body) || e.state().Pending != nil {
		t.Fatal("pending bytes were not replayed and cleared")
	}
	absent(t, "missing input log", run(args, 1), logMarkers)
	f.onlyPosts()
	commits, runs, rows := f.count()
	if len(f.requests()) != 2 || commits != 1 || runs != 1 || rows != len(publicRows) {
		t.Fatal("duplicate or stale report committed")
	}
}
