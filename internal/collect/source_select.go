package collect

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var sourceUUIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// parseSourceArg validates a --source argument before any filesystem or network
// I/O. Accepts either a canonical UUID or an 8-32 hex-char
// prefix (hyphens ignored).
func parseSourceArg(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "", errors.New("missing value for --source (expected a source ID from PatchKeep)")
	}
	var hexOnly strings.Builder
	for _, r := range s {
		switch {
		case (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f'):
			hexOnly.WriteRune(r)
		case r == '-':
			// hyphens allowed in UUID / prefix form
		default:
			return "", fmt.Errorf("invalid --source value %q: expected a source UUID or hex prefix (at least 8 hex characters)", raw)
		}
	}
	h := hexOnly.String()
	if len(h) < 8 || len(h) > 32 {
		return "", fmt.Errorf("invalid --source value %q: expected a source UUID or hex prefix (8-32 hex characters)", raw)
	}
	return h, nil
}

func canonicalSourceUUID(raw string) (string, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if sourceUUIDPattern.MatchString(s) {
		return s, true
	}
	return "", false
}

// matchLocalSource resolves a validated --source argument against local sources
// under ~/.patchkeep/. Exact 32-hex UUID match wins; otherwise a unique >= 8
// hex-char prefix match is returned.
func matchLocalSource(sources []localSource, raw string) (*localSource, error) {
	wantHex, err := parseSourceArg(raw)
	if err != nil {
		return nil, err
	}
	var matches []localSource
	for _, s := range sources {
		gotHex := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(s.cfg.Source)), "-", "")
		if gotHex == "" {
			continue
		}
		if len(wantHex) == 32 && gotHex == wantHex {
			cp := s
			return &cp, nil
		}
		if strings.HasPrefix(gotHex, wantHex) {
			matches = append(matches, s)
		}
	}
	if len(matches) == 1 {
		cp := matches[0]
		return &cp, nil
	}
	if len(matches) > 1 {
		return nil, fmt.Errorf("source prefix %q matches %d local sources; pass the full source UUID from PatchKeep", raw, len(matches))
	}
	return nil, nil
}

func savedTargetsForSource(src localSource) []discoveredTarget {
	if len(src.meta.LastTargets) > 0 {
		out := make([]discoveredTarget, 0, len(src.meta.LastTargets))
		for _, st := range src.meta.LastTargets {
			out = append(out, discoveredTarget{Stack: st.Stack, Path: st.Path, RelDir: ".", Scannable: true})
		}
		return out
	}
	if src.meta.LastRepo != "" && src.meta.LastStack != "" {
		return []discoveredTarget{{Stack: src.meta.LastStack, Path: src.meta.LastRepo, RelDir: ".", Scannable: true}}
	}
	return nil
}

func (u *termUI) runForSource(ctx context.Context, rawSource string) error {
	if _, err := parseSourceArg(rawSource); err != nil {
		return err
	}
	u.banner()
	sources := discoverSources(u.patchkeepDir)
	src, err := matchLocalSource(sources, rawSource)
	if err != nil {
		return err
	}
	if src != nil {
		if targets := savedTargetsForSource(*src); len(targets) > 0 {
			sent, serr := u.scanTargetsReviewSend(ctx, src, targets)
			if serr != nil {
				if errors.Is(serr, errAbort) || errors.Is(serr, errExit) {
					return serr
				}
				fmt.Fprintf(u.out, "\n  %s %s\n", u.paint(colRed, u.markX()), serr.Error())
				if err := u.sourceFlow(ctx, *src); err != nil {
					return err
				}
				return u.runMenu(ctx)
			}
			if sent {
				if err := u.postScanFlow(ctx, src, targets); err != nil {
					return err
				}
				return u.runMenu(ctx)
			}
		}
		if err := u.sourceFlow(ctx, *src); err != nil {
			return err
		}
		return u.runMenu(ctx)
	}
	uuid, ok := canonicalSourceUUID(rawSource)
	if !ok {
		return fmt.Errorf("no local source matching %q was found in %s; copy the full Add inventory command from PatchKeep or run patkp interactively", rawSource, tilde(u.patchkeepDir))
	}
	fmt.Fprintf(u.out, "\n  %s Source %s… is not set up on this machine yet — opening browser to connect it.\n", u.paint(colDim, "·"), uuid[:8])
	connected, grant, err := u.connectFlowWithTarget(ctx, uuid)
	if err != nil {
		return err
	}
	if grant != nil {
		if err := u.addSourceFlow(ctx, *grant); err != nil {
			return err
		}
		return u.runMenu(ctx)
	}
	if connected != nil {
		if err := u.sourceFlow(ctx, *connected); err != nil {
			return err
		}
		return u.runMenu(ctx)
	}
	return nil
}
