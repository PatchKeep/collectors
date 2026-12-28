package main

import (
	"bytes"
	"errors"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestCollectModeOpensNoDatabase(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DATABASE_URL_FILE", filepath.Join(dir, "absent"))
	for _, args := range [][]string{{"collect"}, {"collect", "--config"}, {"collect", "--config", filepath.Join(dir, "absent.json")},
		{"collect", "--config", "x", "extra"}, {"collect", "--review"}} {
		err := run(append([]string{"patchkeep"}, args...))
		if err == nil || !strings.HasPrefix(err.Error(), "collect: ") || strings.Contains(err.Error(), "database") || strings.Contains(err.Error(), dir) {
			t.Fatalf("%v: %v", args, err)
		}
	}
}

func TestK8sAndPushCLIDispatchAndHelpHygiene(t *testing.T) {
	for _, argv := range [][]string{
		{"patkp", "--help"},
		{"patkp", "help", "k8s"},
		{"patkp", "help", "push"},
		{"patkp", "help", "timestamp"},
		{"patkp", "help", "doctor"},
		{"patkp", "help", "privacy"},
		{"patkp", "help", "auth"},
		{"patkp", "help", "config"},
		{"patkp", "help", "sources"},
		{"patkp", "help", "risk"},
		{"patkp", "help", "finding"},
		{"patkp", "help", "packages"},
		{"patkp", "help", "verify"},
		{"patkp", "help", "triage"},
		{"patkp", "help", "mcp"},
		{"patkp", "k8s", "--help"},
		{"patkp", "push", "--help"},
		{"patkp", "timestamp", "--help"},
		{"patkp", "doctor", "--help"},
		{"patkp", "privacy", "--help"},
		{"patkp", "auth", "--help"},
		{"patkp", "config", "--help"},
		{"patkp", "sources", "--help"},
		{"patkp", "risk", "--help"},
		{"patkp", "finding", "--help"},
		{"patkp", "packages", "--help"},
		{"patkp", "verify", "--help"},
		{"patkp", "triage", "--help"},
		{"patkp", "mcp", "--help"},
	} {
		var buf bytes.Buffer
		if err := runWithOutput(argv, &buf); err != nil {
			t.Fatalf("%v failed: %v", argv, err)
		}
		text := buf.String()
		if forbidden := regexp.MustCompile(`\b[A-Z]{2,4}-[0-9]{2,}\b|PatchKeep[a-z]+`).FindString(text); forbidden != "" {
			t.Fatalf("%v help output leaked internal identifier %q", argv, forbidden)
		}
	}
}

func TestOwnerHelpAndVersion(t *testing.T) {
	t.Setenv("DATABASE_URL_FILE", filepath.Join(t.TempDir(), "absent"))
	unknownModes := []string{"example-command", "unavailable-mode"}
	requiredHelpTerms := []string{
		"patkp",
		"--setup",
		"--config",
		"--review",
		"--explain",
		"--version",
	}

	for _, args := range [][]string{
		{"patchkeep", "-h"},
		{"patchkeep", "--help"},
		{"patchkeep", "help"},
		{"patchkeep", "help", "collect"},
		{"patchkeep", "collect", "-h"},
		{"patchkeep", "collect", "--help"},
		{"patchkeep", "collect", "help"},
	} {
		var out bytes.Buffer
		if err := runWithOutput(args, &out); err != nil {
			t.Fatalf("%v returned error: %v", args, err)
		}
		got := out.String()
		for _, term := range requiredHelpTerms {
			if !strings.Contains(got, term) {
				t.Errorf("%v help missing %q:\n%s", args, term, got)
			}
		}
		lower := strings.ToLower(got)
		for _, mode := range unknownModes {
			if strings.Contains(lower, mode) {
				t.Errorf("%v help leaked unknown command %q:\n%s", args, mode, got)
			}
		}
	}

	for _, args := range [][]string{
		{"patchkeep", "--version"},
		{"patchkeep", "-version"},
		{"patchkeep", "version"},
	} {
		var out bytes.Buffer
		if err := runWithOutput(args, &out); err != nil {
			t.Fatalf("%v returned error: %v", args, err)
		}
		if got := strings.TrimSpace(out.String()); got != "patkp "+version {
			t.Errorf("%v = %q, want %q", args, got, "patkp "+version)
		}
	}

	// Bad top-level flags and unknown commands must fail without dumping unknown commands.
	for _, args := range [][]string{
		{"patchkeep", "--bogus"},
		{"patchkeep", "-x"},
		{"patchkeep", "--help", "extra"},
		{"patchkeep", "help", "unknown"},
		{"patchkeep", "unknown-cmd"},
	} {
		var out bytes.Buffer
		err := runWithOutput(args, &out)
		if err == nil {
			t.Fatalf("%v unexpectedly succeeded", args)
		}
		lower := strings.ToLower(err.Error() + out.String())
		for _, mode := range unknownModes {
			if strings.Contains(lower, mode) {
				t.Errorf("%v error leaked unknown mode %q: %v", args, mode, err)
			}
		}
	}

	// Bad collect flags must return exitStatus(2).
	var out bytes.Buffer
	err := runWithOutput([]string{"patchkeep", "collect", "--bogus"}, &out)
	var code exitStatus
	if !errors.As(err, &code) || code != 2 {
		t.Fatalf("collect --bogus = %v, want exitStatus(2)", err)
	}

	// Build a binary with -ldflags -X main.version and invoke with closed stdin.
	bin := filepath.Join(t.TempDir(), "patchkeep")
	build := exec.Command("go", "build", "-mod=readonly", "-ldflags=-X main.version=v0.1.99-test", "-o", bin, ".")
	if bOut, bErr := build.CombinedOutput(); bErr != nil {
		t.Fatalf("go build failed: %v\n%s", bErr, bOut)
	}
	for _, args := range [][]string{{"-h"}, {"--help"}, {"help"}, {"help", "collect"}, {"collect", "-h"}, {"collect", "--help"}, {"collect", "help"}} {
		cmd := exec.Command(bin, args...)
		cmd.Stdin = nil
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("binary %v failed with closed stdin: %v (stderr=%q)", args, err, stderr.String())
		}
		if stderr.Len() != 0 {
			t.Errorf("binary %v wrote to stderr: %q", args, stderr.String())
		}
		if !strings.Contains(stdout.String(), "--setup") {
			t.Errorf("binary %v unexpected stdout: %q", args, stdout.String())
		}
	}
	verCmd := exec.Command(bin, "--version")
	verCmd.Stdin = nil
	verOut, err := verCmd.Output()
	if err != nil || strings.TrimSpace(string(verOut)) != "patkp v0.1.99-test" {
		t.Fatalf("binary --version = %q, %v", verOut, err)
	}
	badCmd := exec.Command(bin, "collect", "--bogus")
	badCmd.Stdin = nil
	if err := badCmd.Run(); err == nil {
		t.Fatal("binary collect --bogus exited 0")
	} else if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 2 {
		t.Fatalf("binary collect --bogus exit = %v, want 2", err)
	}

	// Verify invoking the downloaded binary directly from a clean directory with empty PATH works.
	cleanDir := t.TempDir()
	for _, args := range [][]string{{"collect", "--help"}, {"--version"}} {
		cmd := exec.Command(bin, args...)
		cmd.Dir = cleanDir
		cmd.Env = []string{"PATH="}
		cmd.Stdin = nil
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("clean-env binary %v failed: %v (stderr=%q)", args, err, stderr.String())
		}
		if stderr.Len() != 0 {
			t.Errorf("clean-env binary %v wrote to stderr: %q", args, stderr.String())
		}
		if args[0] == "--version" && strings.TrimSpace(stdout.String()) != "patkp v0.1.99-test" {
			t.Errorf("clean-env --version = %q", stdout.String())
		}
		if args[0] == "collect" && !strings.Contains(stdout.String(), "--setup") {
			t.Errorf("clean-env collect --help unexpected stdout: %q", stdout.String())
		}
	}
}

func TestCLISourceFlagValidation(t *testing.T) {
	for _, args := range [][]string{
		{"patkp", "--source"},
		{"patkp", "--source="},
		{"patkp", "--source", "   "},
		{"patkp", "--source=70e6e3c0", "extra"},
		{"patkp", "--source", "70e6e3c0", "extra"},
	} {
		var out bytes.Buffer
		err := runWithOutput(args, &out)
		if err == nil || !strings.Contains(err.Error(), "usage: patkp --source") {
			t.Fatalf("args %v: got err=%v, want usage error", args, err)
		}
	}
	// Non-TTY invocation must refuse cleanly pointing to collect --config.
	var out bytes.Buffer
	err := runWithOutput([]string{"patkp", "--source", "70e6e3c0-56ea-44d0-bbad-d997290e9ef6"}, &out)
	if err == nil || !strings.Contains(err.Error(), "interactive terminal") || !strings.Contains(err.Error(), "patkp collect --config") {
		t.Fatalf("non-TTY --source: got err=%v, want interactive terminal refusal", err)
	}
}

// Only known commands may dispatch. An unrecognized command must never
// read configuration, access credentials or initialize a service.
func TestRejectsUnknownCommands(t *testing.T) {
	for _, cmd := range []string{"example-command", "unavailable-mode", "collect-extra", "extraction"} {
		for _, args := range [][]string{{"patkp", cmd}, {"patkp", cmd, "--help"}} {
			var out bytes.Buffer
			err := runWithOutput(args, &out)
			if err == nil || err.Error() != "expected a valid command; run 'patkp --help' for usage" || out.Len() != 0 {
				t.Errorf("unexpected dispatch for %v: %q %v", args, out.String(), err)
			}
		}
	}
}

func TestTimestampSubcommandDispatch(t *testing.T) {
	var out bytes.Buffer
	if err := runWithOutput([]string{"patkp", "timestamp"}, &out); err != nil {
		t.Fatalf("patkp timestamp failed: %v", err)
	}
	raw := out.String()
	if !strings.HasSuffix(raw, "\n") {
		t.Fatalf("patkp timestamp missing trailing newline: %q", raw)
	}
	trimmed := strings.TrimSuffix(raw, "\n")
	if !regexp.MustCompile(`^[1-9][0-9]{11,}$`).MatchString(trimmed) {
		t.Fatalf("patkp timestamp output %q is not a positive Unix ms integer", trimmed)
	}

	for _, helpArgs := range [][]string{
		{"patkp", "timestamp", "-h"},
		{"patkp", "timestamp", "--help"},
		{"patkp", "help", "timestamp"},
	} {
		out.Reset()
		if err := runWithOutput(helpArgs, &out); err != nil {
			t.Fatalf("%v failed: %v", helpArgs, err)
		}
		if !strings.Contains(out.String(), "patkp timestamp") {
			t.Fatalf("%v help missing command name: %q", helpArgs, out.String())
		}
	}

	for _, badArgs := range [][]string{
		{"patkp", "timestamp", "--bogus"},
		{"patkp", "timestamp", "extra"},
	} {
		out.Reset()
		err := runWithOutput(badArgs, &out)
		var code exitStatus
		if !errors.As(err, &code) || code != 2 {
			t.Fatalf("%v = %v, want exitStatus(2)", badArgs, err)
		}
	}
}
