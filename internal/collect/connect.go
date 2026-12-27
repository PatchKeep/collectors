package collect

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"time"
)

const defaultConsoleURL = "https://app.patkp.com"

// resolveConsoleClient connects to patkp.com (https://app.patkp.com) without
// prompting the user for a URL. Local dev/test overrides are honoured only via
// PATCHKEEP_CONSOLE_URL or a previously saved cli.json.
func (u *termUI) resolveConsoleClient(call func(*http.Client, string) error) (string, string, error) {
	cliCfg := loadCLIConfig(u.patchkeepDir)
	rawURL := lookupCLIEnv("PATKP_CONSOLE_URL", "PATCHKEEP_CONSOLE_URL")
	if rawURL == "" {
		rawURL = cliCfg.ConsoleURL
	}
	if rawURL == "" {
		rawURL = defaultConsoleURL
	}
	consoleURL, err := normalizeConsoleURL(rawURL)
	if err != nil {
		return "", "", err
	}
	caFile := cliCfg.ConsoleCA
	client, err := pairHTTPClient(caFile)
	if err != nil {
		return "", "", err
	}
	err = call(client, consoleURL)
	if errors.Is(err, errPairTLS) {
		fmt.Fprintf(u.out, "\n  %s %s\n", u.paint(colAmber, "!"), "TLS certificate was not trusted by system roots (typical for a local self-signed server).")
		caPath, ok, perr := u.promptPathLine("Path to Console CA certificate (.crt / .pem)", caFile)
		if perr != nil || !ok {
			return "", "", errAbort
		}
		caPath = expandTilde(caPath)
		client, err = pairHTTPClient(caPath)
		if err != nil {
			return "", "", err
		}
		caFile = caPath
		err = call(client, consoleURL)
	}
	if err != nil {
		return "", "", err
	}
	_ = saveCLIConfig(u.patchkeepDir, cliConfig{ConsoleURL: consoleURL, ConsoleCA: caFile})
	return consoleURL, caFile, nil
}

// connectFlow runs browser pairing: requests a pairing code from
// Inspect, prints a clickable link + code, lets the owner press Enter/'o' to
// open their browser, and polls until approved in either project add-only mode
// or single-source mode.
func (u *termUI) connectFlow(ctx context.Context) (*localSource, *cliGrantRecord, error) {
	if u.connectFn != nil {
		return u.connectFn(ctx)
	}
	return u.connectFlowWithTarget(ctx, "")
}

func (u *termUI) connectFlowWithTarget(ctx context.Context, targetSourceID string) (*localSource, *cliGrantRecord, error) {
	const maxExpireRetries = 2
	for attempt := 0; attempt <= maxExpireRetries; attempt++ {
		src, grant, err := u.connectFlowAttempt(ctx, targetSourceID)
		if err == nil || !errors.Is(err, errPairExpired) || attempt == maxExpireRetries {
			return src, grant, err
		}
		// Preserve distinct server terminal reasons from parsePair404Error;
		// do not mislabel already-used codes as expiry or assume sign-in occurred.
		var pte pairTerminalError
		title := "Pairing code expired"
		sub := "Generate a new 10-minute code to continue pairing?"
		notice := "Pairing code expired before approval."
		if errors.As(err, &pte) {
			switch pte.reason {
			case "used":
				return src, grant, err
			case "restarted":
				title = "Pairing session reset"
				notice = pte.msg
				sub = "Generate a fresh pairing code and approve again?"
			case "not_found":
				title = "Pairing code unavailable"
				notice = pte.msg
				sub = "Generate a fresh pairing code?"
			default:
				if pte.msg != "" {
					notice = pte.msg
				}
			}
		}
		fmt.Fprintf(u.out, "\n  %s %s\n", u.paint(colAmber, "!"), notice)
		choice, cerr := u.chooseMenu(
			title,
			sub,
			[]menuItem{
				{id: "retry", label: "Generate a fresh pairing code", hint: "recommended"},
				{id: "cancel", label: "Cancel", hint: ""},
			},
		)
		if cerr != nil {
			return nil, nil, cerr
		}
		if choice != "retry" {
			return nil, nil, nil
		}
	}
	return nil, nil, errPairExpired
}

func (u *termUI) connectFlowAttempt(ctx context.Context, targetSourceID string) (*localSource, *cliGrantRecord, error) {
	var ps pairSession
	consoleURL, caFile, err := u.resolveConsoleClient(func(client *http.Client, baseURL string) error {
		var perr error
		ps, perr = startPairingWithTarget(ctx, client, baseURL, targetSourceID)
		return perr
	})
	if err != nil {
		if consoleURL != "" {
			return nil, nil, fmt.Errorf("could not start pairing with %s: %w", consoleURL, err)
		}
		return nil, nil, err
	}
	client, err := pairHTTPClient(caFile)
	if err != nil {
		return nil, nil, err
	}

	verifyURL := consoleURL + ps.VerifyPath
	openedNote := ""
	autoOpened := false
	if err := openBrowser(verifyURL); err == nil {
		autoOpened = true
		openedNote = "  " + u.paint(colDim, "(opened in browser)")
	}

	fmt.Fprintln(u.out)
	fmt.Fprintln(u.out, u.paint(colBold, "Connect this terminal in your browser"))
	fmt.Fprintln(u.out)
	codeLine := u.paint(colBold+colAmber, ps.UserCode)
	if ps.ExpiresIn > 0 {
		if ps.ExpiresIn >= 60 {
			codeLine += "  " + u.paint(colDim, fmt.Sprintf("(expires in %d min)", (ps.ExpiresIn+59)/60))
		} else {
			codeLine += "  " + u.paint(colDim, fmt.Sprintf("(expires in %ds)", ps.ExpiresIn))
		}
	}
	fmt.Fprintf(u.out, "  Verification code:  %s\n", codeLine)
	fmt.Fprintf(u.out, "  Link:               %s\n", u.oscLink(verifyURL))
	fmt.Fprintln(u.out)
	if autoOpened {
		fmt.Fprintf(u.out, "  %s Opened in your browser. Confirm the code above and click Approve.\n", u.paint(colGreen+colBold, u.markOK()))
		fmt.Fprintln(u.out, u.paint(colDim, "  Press Enter, Space, or 'o' to reopen link · 'q' to cancel"))
	} else {
		fmt.Fprintln(u.out, u.paint(colDim, "  Sign in if asked, pick a project (add-only) or a single source, and click Approve."))
		fmt.Fprintln(u.out, u.paint(colDim, "  Press Enter, Space, or 'o' to open in your browser · 'q' to cancel"))
	}
	fmt.Fprintln(u.out)

	// Poll in the background while listening for Enter/Space/'o' (open browser) or 'q'/Ctrl-C.
	u.enterRaw()
	defer u.exitRaw()
	if u.deco {
		fmt.Fprint(u.out, hideCur)
		defer fmt.Fprint(u.out, showCur)
	}

	pollCtx, cancelPoll := context.WithCancel(ctx)
	defer cancelPoll()

	type keyMsg struct{ ev keyEvent }
	keysCh := make(chan keyMsg, 4)
	keysDone := make(chan struct{})
	go func() {
		defer close(keysDone)
		for {
			if pollCtx.Err() != nil {
				return
			}
			if len(u.inBuf) == 0 && u.inFile != nil && !waitReadable(u.inFile, 100*time.Millisecond) {
				continue
			}
			ev, rerr := u.readKey()
			if rerr != nil {
				return
			}
			select {
			case keysCh <- keyMsg{ev: ev}:
			case <-pollCtx.Done():
				return
			}
			if ev.kind == keyAbort || ev.kind == keyBack || (ev.kind == keyRune && (ev.r == 'q' || ev.r == 'Q')) {
				return
			}
		}
	}()
	defer func() {
		cancelPoll()
		if u.inFile != nil {
			<-keysDone
		}
	}()

	type pollMsg struct {
		res *pairPollResult
		err error
	}
	resCh := make(chan pollMsg, 1)
	go func() {
		interval := time.Duration(ps.Interval) * time.Second
		if interval < time.Second {
			interval = 2 * time.Second
		}
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			status, res, perr := pollPairing(pollCtx, client, consoleURL, ps)
			if status == "approved" && res != nil {
				resCh <- pollMsg{res: res}
				return
			}
			if perr != nil && (errors.Is(perr, errPairDenied) || errors.Is(perr, errPairExpired) || errors.Is(perr, errPairMalformed)) {
				resCh <- pollMsg{err: perr}
				return
			}
			select {
			case <-pollCtx.Done():
				return
			case <-t.C:
			}
		}
	}()

	started := time.Now()
	spin := time.NewTicker(120 * time.Millisecond)
	defer spin.Stop()
	frame := 0
	frames := []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
	if !u.utf {
		frames = []string{"|", "/", "-", "\\"}
	}
	drawWait := func() {
		secs := int(time.Since(started).Seconds())
		if u.deco {
			fmt.Fprintf(u.out, "%s  %s Waiting for approval in browser… %ds%s", clearLn, u.paint(colCyan, frames[frame%len(frames)]), secs, openedNote)
		}
		frame++
	}
	if !u.deco {
		fmt.Fprintln(u.out, "  Waiting for approval in browser…")
	} else {
		drawWait()
	}

	var approved *pairPollResult
	for approved == nil {
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-spin.C:
			drawWait()
		case km := <-keysCh:
			switch {
			case km.ev.kind == keyAbort:
				if u.deco {
					fmt.Fprint(u.out, clearLn)
				}
				return nil, nil, errAbort
			case km.ev.kind == keyBack || (km.ev.kind == keyRune && (km.ev.r == 'q' || km.ev.r == 'Q')):
				if u.deco {
					fmt.Fprint(u.out, clearLn)
				}
				fmt.Fprintln(u.out, "  Cancelled pairing.")
				return nil, nil, nil
			case km.ev.kind == keyEnter || km.ev.kind == keySpace || (km.ev.kind == keyRune && (km.ev.r == 'o' || km.ev.r == 'O')):
				if err := openBrowser(verifyURL); err == nil {
					openedNote = "  " + u.paint(colDim, "(opened in browser)")
				} else {
					openedNote = "  " + u.paint(colDim, "(open link manually)")
				}
				drawWait()
			}
		case pm := <-resCh:
			if u.deco {
				fmt.Fprint(u.out, clearLn)
			}
			if pm.err != nil {
				return nil, nil, pm.err
			}
			approved = pm.res
		}
	}

	if approved.Mode == "project" {
		maxSrc := approved.MaxSources
		if maxSrc <= 0 {
			maxSrc = 64
		}
		rec := cliGrantRecord{
			ConsoleURL:  consoleURL,
			ProjectID:   approved.ProjectID,
			ProjectName: approved.ProjectName,
			CLIToken:    approved.CLIToken,
			ExpiresAt:   approved.ExpiresAt,
			Remaining:   maxSrc,
		}
		if err := saveCLIGrant(u.patchkeepDir, rec); err != nil {
			return nil, nil, err
		}
		fmt.Fprintf(u.out, "  %s Authorized CLI for %s %s\n",
			u.paint(colGreen+colBold, u.markOK()),
			u.paint(colBold, rec.ProjectName),
			u.paint(colDim, fmt.Sprintf("(add-only · up to %d new sources while browser session stays signed in)", rec.Remaining)))
		return nil, &rec, nil
	}

	sf := setupFile{
		Version: approved.Version,
		Folder:  approved.Folder,
		Source:  approved.Source,
		URL:     approved.URL,
		Token:   approved.Token,
		CA:      approved.CA,
	}
	target, cfgPath, kept, err := applySetup(sf, "")
	if err != nil {
		return nil, nil, err
	}
	meta := loadSourceMeta(target)
	if approved.ProjectID != "" {
		meta.ProjectID = approved.ProjectID
	}
	if approved.ProjectName != "" {
		meta.ProjectName = approved.ProjectName
	}
	if approved.SourceName != "" {
		meta.SourceName = approved.SourceName
	}
	saveSourceMeta(target, meta)

	actionWord := "Connected"
	if kept {
		actionWord = "Rotated key for"
	}
	label := approved.Folder
	if meta.ProjectName != "" && meta.SourceName != "" {
		label = meta.ProjectName + " / " + meta.SourceName
	}
	fmt.Fprintf(u.out, "  %s %s %s %s\n", u.paint(colGreen+colBold, u.markOK()), actionWord, u.paint(colBold, label), u.paint(colDim, "("+tilde(target)+")"))

	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return nil, nil, err
	}
	return &localSource{
		folder:  target,
		name:    filepath.Base(target),
		cfgPath: cfgPath,
		cfg:     cfg,
		meta:    meta,
	}, nil, nil
}

// provisionCLISource creates one net-new source in grant.ProjectName via
// POST /v1/cli/sources, auto-setting covers, and writes ~/.patchkeep/<folder>/.
// If the browser session expired (401), it offers a 1-step re-authorization.
func (u *termUI) provisionCLISource(ctx context.Context, grant *cliGrantRecord, name, covers string) (*localSource, error) {
	// Pre-flight local private-directory creation,
	// ACL/permission verification, and atomic file writeability BEFORE calling
	// createCLISource so a local setup failure can never burn a grant slot or
	// leave an empty source on PatchKeep.
	if err := preflightPrivateSourceDir(u.patchkeepDir); err != nil {
		return nil, err
	}
	cliCfg := loadCLIConfig(u.patchkeepDir)
	client, err := pairHTTPClient(cliCfg.ConsoleCA)
	if err != nil {
		return nil, err
	}
	var res *cliCreateSourceResult
	wantProjectID := strings.TrimSpace(grant.ProjectID)
	wantConsoleURL := strings.TrimSpace(grant.ConsoleURL)
	for attempt := 0; attempt < 2; attempt++ {
		res, err = createCLISource(ctx, client, grant.ConsoleURL, grant.CLIToken, name, covers)
		if errors.Is(err, errCLIGrantExpired) && attempt == 0 {
			removeCLIGrant(u.patchkeepDir, grant.ConsoleURL, grant.ProjectID)
			fmt.Fprintf(u.out, "\n  %s Terminal authorization expired (session idle timeout or re-login) — re-authorizing this terminal…\n", u.paint(colAmber, "!"))
			_, fresh, perr := u.connectFlow(ctx)
			if perr != nil {
				return nil, perr
			}
			if fresh == nil {
				return nil, errors.New("re-authorization cancelled")
			}
			if !grantMatchesDestination(*fresh, wantProjectID, wantConsoleURL) {
				return nil, fmt.Errorf("re-authorization approved project %q (%s), which does not match the active batch destination; stopped provisioning", fresh.ProjectName, fresh.ConsoleURL)
			}
			*grant = *fresh
			continue
		}
		if err != nil {
			return nil, err
		}
		break
	}
	grant.Remaining = res.Remaining
	if grant.Remaining > 0 {
		_ = saveCLIGrant(u.patchkeepDir, *grant)
	} else {
		removeCLIGrant(u.patchkeepDir, grant.ConsoleURL, grant.ProjectID)
	}
	sf := setupFile{
		Version: res.Version,
		Folder:  res.Folder,
		Source:  res.Source,
		URL:     res.URL,
		Token:   res.Token,
		CA:      res.CA,
	}
	targetDir := ""
	if u.patchkeepDir != "" && folderPattern.MatchString(sf.Folder) && sf.Folder != "bin" {
		targetDir = filepath.Join(u.patchkeepDir, sf.Folder)
	}
	target, cfgPath, _, err := applySetup(sf, targetDir)
	if err != nil {
		return nil, err
	}
	meta := loadSourceMeta(target)
	meta.ProjectID = res.ProjectID
	meta.ProjectName = res.ProjectName
	meta.SourceName = res.SourceName
	meta.Covers = covers
	saveSourceMeta(target, meta)

	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(u.out, "  %s Created source %s %s\n",
		u.paint(colGreen+colBold, u.markOK()),
		u.paint(colBold, meta.ProjectName+" / "+meta.SourceName),
		u.paint(colDim, fmt.Sprintf("(covers: %s · %s)", covers, tilde(target))))
	return &localSource{
		folder:  target,
		name:    filepath.Base(target),
		cfgPath: cfgPath,
		cfg:     cfg,
		meta:    meta,
	}, nil
}
