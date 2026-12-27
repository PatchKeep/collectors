package collect

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// removeLocalSource safely deletes one local source folder under patchkeepDir
// (never touching bin or paths outside patchkeepDir). Only removes local files.
func removeLocalSource(patchkeepDir, folder string) error {
	if patchkeepDir == "" || folder == "" {
		return errors.New("missing source folder path")
	}
	baseDir := filepath.Clean(patchkeepDir)
	target := filepath.Clean(folder)
	if filepath.Dir(target) != baseDir || filepath.Base(target) == "bin" || target == baseDir {
		return errors.New("refusing to remove folder outside ~/.patkp/<source>")
	}
	if !exists(filepath.Join(target, SetupConfig)) {
		return errors.New("folder does not contain a PatchKeep source configuration")
	}
	return os.RemoveAll(target)
}

func (u *termUI) removeLocalSourceFlow(ctx context.Context, src localSource) (bool, error) {
	confirm, err := u.chooseMenu(
		"Remove "+src.displayLabel()+" from this machine?",
		"Removes "+tilde(src.folder)+" locally only — the source stays on PatchKeep.",
		[]menuItem{
			{id: "cancel", label: "Cancel (keep local config)", hint: ""},
			{id: "confirm", label: "Remove locally", hint: "deletes local key & config only"},
		},
	)
	if err != nil || confirm != "confirm" {
		return false, err
	}
	if err := removeLocalSource(u.patchkeepDir, src.folder); err != nil {
		return false, err
	}
	// Clean up any macOS LaunchAgent, Windows Task Scheduler job, and scheduled cron entry for this local source.
	if u.osName() == "darwin" {
		if removedAgent, aerr := u.uninstallLaunchAgent(ctx, src); aerr != nil {
			fmt.Fprintf(u.out, "  %s Could not remove macOS LaunchAgent: %s\n", u.paint(colAmber, "!"), aerr.Error())
		} else if removedAgent {
			fmt.Fprintf(u.out, "  %s Removed macOS LaunchAgent for %s\n", u.paint(colGreen+colBold, u.markOK()), u.paint(colBold, src.displayLabel()))
		}
	} else if u.osName() == "windows" {
		if removedTask, werr := u.uninstallWindowsScheduledTask(ctx, src); werr != nil {
			fmt.Fprintf(u.out, "  %s Could not remove Windows Task Scheduler job %s: %s\n", u.paint(colAmber, "!"), windowsTaskName(src.name), werr.Error())
		} else if removedTask {
			fmt.Fprintf(u.out, "  %s Removed Windows Task Scheduler job %s\n", u.paint(colGreen+colBold, u.markOK()), u.paint(colBold, windowsTaskName(src.name)))
		}
	} else if u.osName() == "linux" || u.systemdUserDir != "" {
		if removedTimer, serr := u.uninstallSystemdTimer(ctx, src); serr != nil {
			fmt.Fprintf(u.out, "  %s Could not remove systemd user timer: %s\n", u.paint(colAmber, "!"), serr.Error())
		} else if removedTimer {
			fmt.Fprintf(u.out, "  %s Removed systemd user timer for %s\n", u.paint(colGreen+colBold, u.markOK()), u.paint(colBold, src.displayLabel()))
		}
	}
	if u.osName() != "windows" {
		if existing, rerr := readUserCrontab(ctx); rerr != nil {
			if !errors.Is(rerr, exec.ErrNotFound) {
				fmt.Fprintf(u.out, "  %s Could not check cron jobs for %s. Check crontab -l.\n", u.paint(colAmber, "!"), u.paint(colBold, src.displayLabel()))
			}
		} else if existing != "" {
			if updated, removed := removeCronSourceLines(existing, src.name); removed {
				if err := writeUserCrontab(ctx, updated); err != nil {
					fmt.Fprintf(u.out, "  %s Could not remove cron job for %s. Check crontab -l.\n", u.paint(colAmber, "!"), u.paint(colBold, src.displayLabel()))
				}
			}
		}
	}
	fmt.Fprintf(u.out, "  %s Removed %s locally %s\n",
		u.paint(colGreen+colBold, u.markOK()),
		u.paint(colBold, src.displayLabel()),
		u.paint(colDim, "(stays on PatchKeep — remove it in the web console to delete it there)"))
	return true, nil
}
