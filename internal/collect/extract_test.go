package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/PatchKeep/collectors/internal/k8s"
)

func TestExtractGoBinary(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	var stdout, stderr bytes.Buffer
	code := ExtractMain(context.Background(), []string{"--kind", "go-binary", "--path", exe}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("ExtractMain go-binary exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	var res ExtractResult
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal extract result: %v\nraw=%s", err, stdout.String())
	}
	if res.Schema != "patchkeep.extract.v1" || res.Kind != "go-binary" {
		t.Fatalf("unexpected header: schema=%q kind=%q", res.Schema, res.Kind)
	}
	foundStdlib := false
	for _, c := range res.Components {
		if c.Ecosystem == "golang" && c.Name == "stdlib" && c.Version != "" {
			foundStdlib = true
		}
	}
	if !foundStdlib {
		t.Fatalf("expected golang stdlib in go-binary extract, got %+v", res.Components)
	}
}

func TestExtractLinuxHostSyntheticAlpine(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "lib", "apk", "db"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc", "os-release"), []byte("ID=alpine\nVERSION_ID=3.22.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	apkInstalled := "P:musl\nV:1.2.5-r9\no:musl\n\nP:busybox\nV:1.37.0-r12\no:busybox\n\n"
	if err := os.WriteFile(filepath.Join(root, "lib", "apk", "db", "installed"), []byte(apkInstalled), 0o644); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := ExtractMain(context.Background(), []string{"--kind", "linux-host", "--host-root", root}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("ExtractMain linux-host exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	var res ExtractResult
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if res.Kind != "linux-host" || res.System != "alpine 3.22.0" {
		t.Fatalf("unexpected kind/system: %q / %q", res.Kind, res.System)
	}
	if len(res.Components) != 2 {
		t.Fatalf("expected 2 alpine components, got %d: %+v", len(res.Components), res.Components)
	}
	for _, c := range res.Components {
		if c.Ecosystem != "apk-alpine-3.22" {
			t.Fatalf("unexpected ecosystem %q", c.Ecosystem)
		}
	}
}

func TestExtractK8sContextsFakeKubectl(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell fake kubectl test")
	}
	dir := t.TempDir()
	fake := filepath.Join(dir, "kubectl")
	script := `#!/bin/sh
if [ "$1" = "config" ] && [ "$2" = "get-contexts" ]; then
  printf "prod-east\nstaging-west\n"
  exit 0
fi
if [ "$1" = "config" ] && [ "$2" = "current-context" ]; then
  printf "prod-east\n"
  exit 0
fi
exit 1
`
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	orig := k8sOpts
	k8sOpts = k8s.Options{KubectlBin: fake}
	defer func() { k8sOpts = orig }()

	var stdout, stderr bytes.Buffer
	code := ExtractMain(context.Background(), []string{"--kind", "k8s-contexts"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("ExtractMain k8s-contexts exit=%d stdout=%s", code, stdout.String())
	}
	var env struct {
		Contexts []string `json:"contexts"`
		Current  string   `json:"current"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &env); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if env.Current != "prod-east" || len(env.Contexts) != 2 {
		t.Fatalf("unexpected contexts: %+v", env)
	}
}

func TestExtractUnknownKindRefusesJSON(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := ExtractMain(context.Background(), []string{"--kind", "bogus"}, &stdout, &stderr)
	if code == 0 {
		t.Fatal("expected non-zero exit for unknown kind")
	}
	var env extractErrorEnvelope
	if err := json.Unmarshal(stdout.Bytes(), &env); err != nil {
		t.Fatalf("expected JSON error envelope, got %q: %v", stdout.String(), err)
	}
	if env.Error == "" || env.Category == "" {
		t.Fatalf("expected non-empty error/category, got %+v", env)
	}
}
