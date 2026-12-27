package collect

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func isRootEscapeErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errRepoEscape) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "escapes from parent") || strings.Contains(msg, "path escapes")
}

func readBoundedOpenFile(f *os.File, maxBytes int64) ([]byte, error) {
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file")
	}
	if fi.Size() > maxBytes {
		return nil, ErrTooLarge
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, ErrTooLarge
	}
	return data, nil
}

// readBoundedFileLimit opens path nonblocking (refusing FIFOs/non-regular files
// immediately without blocking) and reads at most maxBytes bytes.
func readBoundedFileLimit(path string, maxBytes int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|openNonBlockFlag, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readBoundedOpenFile(f, maxBytes)
}

// readBoundedRelWithinRoot opens rel strictly inside rootDir using Go's kernel-
// enforced os.OpenRoot containment and O_NONBLOCK FIFO refusal.
func readBoundedRelWithinRoot(rootDir, rel string, maxBytes int64) ([]byte, error) {
	cleanRel := filepath.Clean(rel)
	if cleanRel == "" || cleanRel == "." || cleanRel == ".." || filepath.IsAbs(cleanRel) ||
		strings.HasPrefix(cleanRel, ".."+string(filepath.Separator)) {
		return nil, errRepoEscape
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.OpenFile(cleanRel, os.O_RDONLY|openNonBlockFlag, 0)
	if err != nil {
		if isRootEscapeErr(err) {
			return nil, errRepoEscape
		}
		return nil, err
	}
	defer f.Close()
	return readBoundedOpenFile(f, maxBytes)
}

// readBoundedFileWithinLimit computes path relative to rootDir (never calling
// EvalSymlinks on path itself) and reads it strictly inside os.OpenRoot(rootDir)
// with O_NONBLOCK FIFO refusal.
func readBoundedFileWithinLimit(rootDir, path string, maxBytes int64) ([]byte, error) {
	absRootRaw, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, err
	}
	absPathRaw, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	rel, rerr := filepath.Rel(absRootRaw, absPathRaw)
	if rerr != nil || rel == "." || rel == ".." || filepath.IsAbs(rel) ||
		strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		// Handle platform root symlinks (e.g. macOS /var -> /private/var) on rootDir
		// only, without resolving symlinks inside path.
		if resolvedRoot, serr := filepath.EvalSymlinks(absRootRaw); serr == nil {
			if r2, rerr2 := filepath.Rel(resolvedRoot, absPathRaw); rerr2 == nil &&
				r2 != "." && r2 != ".." && !filepath.IsAbs(r2) &&
				!strings.HasPrefix(r2, ".."+string(filepath.Separator)) {
				rel = r2
				absRootRaw = resolvedRoot
			} else {
				return nil, errRepoEscape
			}
		} else {
			return nil, errRepoEscape
		}
	}
	return readBoundedRelWithinRoot(absRootRaw, rel, maxBytes)
}

// isolatedGoEnv returns an environment suitable for offline `go list` / `go`
// metadata commands: strips inherited Go network/env overrides and pins
// GOENV=off, GONOPROXY=none, GOPROXY=off, GOSUMDB=off, GOTOOLCHAIN=local, and
// GOFLAGS= so Go never contacts a proxy, sumdb, or VCS.
func isolatedGoEnv(base []string) []string {
	drop := map[string]bool{
		"GOENV":       true,
		"GONOPROXY":   true,
		"GOPROXY":     true,
		"GOSUMDB":     true,
		"GOTOOLCHAIN": true,
		"GOFLAGS":     true,
		"GOPRIVATE":   true,
		"GONOSUMDB":   true,
	}
	out := make([]string, 0, len(base)+6)
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if ok && drop[strings.ToUpper(k)] {
			continue
		}
		out = append(out, kv)
	}
	return append(out,
		"GOENV=off",
		"GONOPROXY=none",
		"GOPROXY=off",
		"GOSUMDB=off",
		"GOTOOLCHAIN=local",
		"GOFLAGS=",
	)
}
