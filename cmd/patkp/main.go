// Command patkp collects and reviews local inventories.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"github.com/PatchKeep/collectors/internal/collect"
)

// version is overridden at build time via -ldflags "-X main.version=...".
var version = "dev"

func init() {
	collect.CLIVersion = version
}

func main() {
	if err := run(os.Args); err != nil {
		var code exitStatus
		if errors.As(err, &code) {
			// collect has printed its own refusal and next step.
			os.Exit(int(code))
		}
		log.Print(err)
		os.Exit(1)
	}
}

// exitStatus is collect's exit status after it printed its own message.
type exitStatus int

func (e exitStatus) Error() string { return "collect: exit status " + strconv.Itoa(int(e)) }

func writeOwnerHelp(w io.Writer) {
	cfgExample := "~/.patkp/<source>/source.json"
	diagExample := "~/.patkp/diag.json"
	if runtime.GOOS == "windows" {
		cfgExample = `%USERPROFILE%\.patkp\<source>\source.json`
		diagExample = `%USERPROFILE%\.patkp\diag.json`
	}
	fmt.Fprintf(w, `patkp - review and send dependency inventories to PatchKeep

Usage:
  patkp                                         Start guided pairing, scan, review and schedule
  patkp --source SOURCE_ID                      Rescan a local source or connect a specific source
  patkp k8s sync [FLAGS]                        Sync Kubernetes workloads in CI using PATKP_API_KEY
  patkp push --name LABEL [FLAGS]               Push a repo, OCI image, Go binary, or SBOM in CI using PATKP_API_KEY
  patkp doctor [FLAGS]                          Run zero-upload local diagnostics (repo, k8s, optional --check-auth)
  patkp privacy check|init|explain [FLAGS]      Audit privacy rules, generate .patkp.json, or explain package handling
  patkp auth test [FLAGS]                       Verify PATKP_API_KEY without uploading an inventory
  patkp timestamp                               Print current UTC Unix timestamp in milliseconds (for --deploy-ts)
  patkp collect --setup FILE [--dir DIR]        Install a downloaded source setup file
  patkp collect --config SOURCE.json --review   Preview what would be sent (nothing leaves this machine)
  patkp collect --config SOURCE.json            Send the reviewed inventory to PatchKeep
  patkp collect --explain                       Describe what each collector mode does and never does
  patkp report-issue [--save FILE]              Send or save an opt-in CLI diagnostic report
  patkp --version                               Print the binary version
  patkp --help                                  Show this help

Examples:
  patkp
  patkp k8s sync --all-namespaces --prune-missing --ci
  patkp push --name production/api --repo . --ci
  patkp doctor --repo .
  patkp privacy check --repo .
  patkp auth test
  patkp collect --config %s --review
  patkp report-issue --save %s

Note: SOURCE.json is a PatchKeep source config under %s (not a repo folder or lockfile).
Run 'patkp push --help' or 'patkp k8s --help' for documented CI exit codes and --receipt/--output json options.
`, cfgExample, diagExample, cfgExample)
}

func run(args []string) error {
	return runWithOutput(args, os.Stdout)
}

func runWithOutput(args []string, stdout io.Writer) (err error) {
	if len(args) >= 2 && (args[1] == "-h" || args[1] == "--help" || args[1] == "help") {
		if len(args) == 2 || (len(args) == 3 && (args[2] == "-h" || args[2] == "--help")) {
			writeOwnerHelp(stdout)
			return nil
		}
		if args[1] == "help" && len(args) == 3 && args[2] == "collect" {
			if code := collect.Main(context.Background(), []string{"--help"}, stdout, os.Stderr, collect.OSEnv(), false); code != 0 {
				return exitStatus(code)
			}
			return nil
		}
		if args[1] == "help" && len(args) == 3 && args[2] == "k8s" {
			if code := collect.K8sMain(context.Background(), []string{"--help"}, stdout, os.Stderr, collect.OSEnv()); code != 0 {
				return exitStatus(code)
			}
			return nil
		}
		if args[1] == "help" && len(args) == 3 && args[2] == "push" {
			if code := collect.PushMain(context.Background(), []string{"--help"}, stdout, os.Stderr, collect.OSEnv()); code != 0 {
				return exitStatus(code)
			}
			return nil
		}
		if args[1] == "help" && len(args) == 3 && args[2] == "timestamp" {
			if code := collect.TimestampMain([]string{"--help"}, stdout, os.Stderr); code != 0 {
				return exitStatus(code)
			}
			return nil
		}
		if args[1] == "help" && len(args) == 3 && args[2] == "doctor" {
			if code := collect.DoctorMain(context.Background(), []string{"--help"}, stdout, os.Stderr, collect.OSEnv()); code != 0 {
				return exitStatus(code)
			}
			return nil
		}
		if args[1] == "help" && len(args) == 3 && args[2] == "privacy" {
			if code := collect.PrivacyMain(context.Background(), []string{"--help"}, stdout, os.Stderr, collect.OSEnv()); code != 0 {
				return exitStatus(code)
			}
			return nil
		}
		if args[1] == "help" && len(args) == 3 && args[2] == "auth" {
			if code := collect.AuthMain(context.Background(), []string{"--help"}, stdout, os.Stderr, collect.OSEnv()); code != 0 {
				return exitStatus(code)
			}
			return nil
		}
		if strings.HasPrefix(args[1], "-") {
			return errors.New("unknown flag; run 'patkp --help' for usage")
		}
		return errors.New("unknown help topic; run 'patkp --help' for usage")
	}
	if len(args) == 2 {
		switch args[1] {
		case "--version", "-version", "version":
			fmt.Fprintf(stdout, "patkp %s\n", version)
			return nil
		}
	}
	if len(args) >= 2 && args[1] == "k8s" {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
		defer stop()
		if code := collect.K8sMain(ctx, args[2:], stdout, os.Stderr, collect.OSEnv()); code != 0 {
			return exitStatus(code)
		}
		return nil
	}
	if len(args) >= 2 && args[1] == "push" {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
		defer stop()
		if code := collect.PushMain(ctx, args[2:], stdout, os.Stderr, collect.OSEnv()); code != 0 {
			return exitStatus(code)
		}
		return nil
	}
	if len(args) >= 2 && args[1] == "timestamp" {
		if code := collect.TimestampMain(args[2:], stdout, os.Stderr); code != 0 {
			return exitStatus(code)
		}
		return nil
	}
	if len(args) >= 2 && args[1] == "doctor" {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
		defer stop()
		if code := collect.DoctorMain(ctx, args[2:], stdout, os.Stderr, collect.OSEnv()); code != 0 {
			return exitStatus(code)
		}
		return nil
	}
	if len(args) >= 2 && args[1] == "privacy" {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
		defer stop()
		if code := collect.PrivacyMain(ctx, args[2:], stdout, os.Stderr, collect.OSEnv()); code != 0 {
			return exitStatus(code)
		}
		return nil
	}
	if len(args) >= 2 && args[1] == "auth" {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
		defer stop()
		if code := collect.AuthMain(ctx, args[2:], stdout, os.Stderr, collect.OSEnv()); code != 0 {
			return exitStatus(code)
		}
		return nil
	}
	if len(args) >= 2 && args[1] == "report-issue" {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
		defer stop()
		if code := collect.ReportIssueMain(ctx, args[2:], os.Stdin, stdout, os.Stderr, collect.OSEnv()); code != 0 {
			return exitStatus(code)
		}
		return nil
	}
	if len(args) >= 2 && args[1] == "extract" {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
		defer stop()
		if code := collect.ExtractMain(ctx, args[2:], stdout, os.Stderr); code != 0 {
			return exitStatus(code)
		}
		return nil
	}
	// Bare `patkp` or `patkp --source <id>` in an interactive terminal
	// opens the guided CLI. Non-interactive invocations
	// keep the standard usage error.
	if len(args) >= 2 && (args[1] == "--source" || strings.HasPrefix(args[1], "--source=")) {
		var sourceID string
		if args[1] == "--source" {
			if len(args) != 3 || strings.TrimSpace(args[2]) == "" {
				return errors.New("usage: patkp --source <source-id> (pass a source UUID or >= 8-char hex prefix from PatchKeep)")
			}
			sourceID = args[2]
		} else {
			if len(args) != 2 {
				return errors.New("usage: patkp --source <source-id> (unexpected extra arguments)")
			}
			sourceID = strings.TrimPrefix(args[1], "--source=")
			if strings.TrimSpace(sourceID) == "" {
				return errors.New("usage: patkp --source <source-id> (missing source ID)")
			}
		}
		if !collect.IsTerminal(os.Stdin) || !collect.IsTerminal(os.Stdout) {
			return errors.New("patkp --source requires an interactive terminal; for scripts/CI run 'patkp collect --config ~/.patkp/<source>/source.json'")
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
		defer stop()
		if code := collect.InteractiveWithSource(ctx, os.Stdin, stdout, os.Stderr, collect.OSEnv(), sourceID); code != 0 {
			return exitStatus(code)
		}
		return nil
	}
	if len(args) == 1 && collect.IsTerminal(os.Stdin) && collect.IsTerminal(os.Stdout) {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
		defer stop()
		if code := collect.Interactive(ctx, os.Stdin, stdout, os.Stderr, collect.OSEnv()); code != 0 {
			return exitStatus(code)
		}
		return nil
	}
	if len(args) >= 2 && args[1] == "collect" {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
		defer stop()
		if len(args) == 2 && collect.IsTerminal(os.Stdin) && collect.IsTerminal(os.Stdout) {
			if code := collect.Interactive(ctx, os.Stdin, stdout, os.Stderr, collect.OSEnv()); code != 0 {
				return exitStatus(code)
			}
			return nil
		}
		// The collector prints its own refusals, with what to do next, and
		// restores the terminal on Ctrl-C (the signal cancels ctx).
		if code := collect.Main(ctx, args[2:], stdout, os.Stderr, collect.OSEnv(), collect.IsTerminal(os.Stderr)); code != 0 {
			return exitStatus(code)
		}
		return nil
	}
	if len(args) >= 2 && strings.HasPrefix(args[1], "-") {
		return errors.New("unknown flag; run 'patkp --help' for usage")
	}
	return errors.New("expected a valid command; run 'patkp --help' for usage")
}
