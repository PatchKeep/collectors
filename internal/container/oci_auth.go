package container

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

type registryCred struct {
	Username string
	Password string
	// IdentityToken is supported when a credential helper returns a refresh/identity token.
	IdentityToken string
}

func (c registryCred) empty() bool {
	return c.Username == "" && c.Password == "" && c.IdentityToken == ""
}

type namedCred struct {
	cred        registryCred
	source      string // human-readable local source label (never contains secrets)
	fromCache   bool
	fromCloudCL bool
}

type credLoadReport struct {
	missingHelpers []string
}

// RegistryCredCache caches verified ephemeral fallback credentials in memory for
// the lifetime of a single multi-target run (never persisted to disk).
type RegistryCredCache struct {
	mu      sync.RWMutex
	entries map[string]cachedRegistryCred
}

type cachedRegistryCred struct {
	cred      namedCred
	expiresAt time.Time
}

// NewRegistryCredCache returns an empty in-memory credential cache.
func NewRegistryCredCache() *RegistryCredCache {
	return &RegistryCredCache{entries: map[string]cachedRegistryCred{}}
}

func (c *RegistryCredCache) get(registry string) (namedCred, bool) {
	if c == nil {
		return namedCred{}, false
	}
	key := normalizeConfigHost(registry)
	c.mu.RLock()
	e, ok := c.entries[key]
	c.mu.RUnlock()
	if !ok || (!e.expiresAt.IsZero() && time.Now().After(e.expiresAt)) {
		return namedCred{}, false
	}
	out := e.cred
	out.fromCache = true
	return out, true
}

func (c *RegistryCredCache) set(registry string, cred namedCred, ttl time.Duration) {
	if c == nil || cred.cred.empty() {
		return
	}
	key := normalizeConfigHost(registry)
	exp := time.Time{}
	if ttl > 0 {
		exp = time.Now().Add(ttl)
	}
	c.mu.Lock()
	c.entries[key] = cachedRegistryCred{cred: cred, expiresAt: exp}
	c.mu.Unlock()
}

// Delete removes any cached credential for registry (e.g. after rejection or manual re-login).
func (c *RegistryCredCache) Delete(registry string) {
	if c == nil {
		return
	}
	key := normalizeConfigHost(registry)
	c.mu.Lock()
	delete(c.entries, key)
	c.mu.Unlock()
}

// RegistryAuthError wraps ErrRegistryAuth with local-only diagnostic metadata
// (registry host, credential source tried, HTTP status, and local login hint).
// --scheduled logs MUST use classifyContainerErr's privacy-safe category and
// never print Registry or CredSource.
type RegistryAuthError struct {
	Registry   string
	StatusCode int
	CredSource string
	Reason     string
	Hint       string
}

func (e *RegistryAuthError) Unwrap() error { return ErrRegistryAuth }

func (e *RegistryAuthError) Error() string {
	var b strings.Builder
	b.WriteString(ErrRegistryAuth.Error())
	if e.Registry != "" {
		b.WriteString(" for ")
		b.WriteString(e.Registry)
	}
	var details []string
	if e.CredSource != "" {
		details = append(details, e.CredSource)
	}
	if e.Reason != "" {
		details = append(details, e.Reason)
	}
	if len(details) > 0 {
		b.WriteString(" (")
		b.WriteString(strings.Join(details, "; "))
		b.WriteString(")")
	}
	if e.Hint != "" {
		b.WriteString(" — run: ")
		b.WriteString(e.Hint)
	}
	return b.String()
}

var (
	ecrHostRe = regexp.MustCompile(`^([0-9]{12})\.dkr\.ecr(?:-fips)?\.([a-z0-9-]+)\.amazonaws\.com(?:\.cn)?$`)
	garHostRe = regexp.MustCompile(`^[a-z0-9-]+-docker\.pkg\.dev$`)
	acrHostRe = regexp.MustCompile(`^([a-z0-9]{5,50})\.azurecr\.io$`)
	docrRegRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
)

// RegistryLoginHint returns a provider-specific local login command for registry.
func RegistryLoginHint(registry string) string {
	h := normalizeConfigHost(registry)
	switch {
	case h == "registry.digitalocean.com":
		return "doctl registry login --read-only"
	case ecrHostRe.MatchString(h):
		m := ecrHostRe.FindStringSubmatch(h)
		return fmt.Sprintf("aws ecr get-login-password --region %s | docker login --username AWS --password-stdin %s", m[2], h)
	case h == "public.ecr.aws":
		return "aws ecr-public get-login-password --region us-east-1 | docker login --username AWS --password-stdin public.ecr.aws"
	case garHostRe.MatchString(h) || h == "gcr.io" || h == "us.gcr.io" || h == "eu.gcr.io" || h == "asia.gcr.io":
		return fmt.Sprintf("gcloud auth configure-docker %s", h)
	case acrHostRe.MatchString(h):
		m := acrHostRe.FindStringSubmatch(h)
		return fmt.Sprintf("az acr login --name %s", m[1])
	case h == "ghcr.io":
		return "gh auth token | docker login ghcr.io -u <github-user> --password-stdin"
	case h == "registry-1.docker.io" || h == "docker.io" || h == "index.docker.io":
		return "docker login"
	case h != "":
		return "docker login " + h
	default:
		return "docker login"
	}
}

type dockerConfigFile struct {
	Auths       map[string]dockerAuthEntry `json:"auths"`
	CredsStore  string                     `json:"credsStore"`
	CredHelpers map[string]string          `json:"credHelpers"`
}

type dockerAuthEntry struct {
	Auth          string `json:"auth"`
	Username      string `json:"username"`
	Password      string `json:"password"`
	IdentityToken string `json:"identitytoken"`
}

type authConfigFile struct {
	path  string
	label string
}

func localAuthConfigPaths(overrideDir string) []authConfigFile {
	if strings.TrimSpace(overrideDir) != "" {
		p := filepath.Join(strings.TrimSpace(overrideDir), "config.json")
		return []authConfigFile{{path: p, label: p}}
	}
	var out []authConfigFile
	seen := map[string]bool{}
	add := func(p, label string) {
		if p == "" {
			return
		}
		clean := filepath.Clean(p)
		if !seen[clean] {
			seen[clean] = true
			out = append(out, authConfigFile{path: clean, label: label})
		}
	}
	home, _ := os.UserHomeDir()
	// 1. Docker config ($DOCKER_CONFIG/config.json or ~/.docker/config.json).
	if env := strings.TrimSpace(os.Getenv("DOCKER_CONFIG")); env != "" {
		add(filepath.Join(env, "config.json"), "$DOCKER_CONFIG/config.json")
	} else if home != "" {
		add(filepath.Join(home, ".docker", "config.json"), "~/.docker/config.json")
	}
	// 2. Podman / containers/image auth.json ($REGISTRY_AUTH_FILE, XDG_RUNTIME_DIR, ~/.config/containers/auth.json).
	if env := strings.TrimSpace(os.Getenv("REGISTRY_AUTH_FILE")); env != "" {
		add(env, "$REGISTRY_AUTH_FILE")
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR")); xdg != "" {
		add(filepath.Join(xdg, "containers", "auth.json"), "$XDG_RUNTIME_DIR/containers/auth.json")
	}
	if home != "" {
		add(filepath.Join(home, ".config", "containers", "auth.json"), "~/.config/containers/auth.json")
	}
	return out
}

// registryHostCandidates returns normalized host/URL keys to match against
// Docker/Podman config auths and credHelpers (including Docker Hub's legacy key).
func registryHostCandidates(registry string) []string {
	h := strings.ToLower(strings.TrimSpace(registry))
	if h == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	add(h)
	add("https://" + h)
	add("https://" + h + "/v1/")
	add("https://" + h + "/v2/")
	if h == "registry-1.docker.io" || h == "docker.io" || h == "index.docker.io" {
		add("https://index.docker.io/v1/")
		add("https://index.docker.io/v1")
		add("index.docker.io")
		add("registry-1.docker.io")
		add("docker.io")
	}
	return out
}

// registryRepoCandidates returns repo-scoped keys (e.g. registry/org/repo, registry/org)
// ordered most-specific first so path-scoped Docker/Podman auth entries match accurately.
func registryRepoCandidates(registry, repo string) []string {
	h := normalizeConfigHost(registry)
	r := strings.Trim(strings.TrimSpace(repo), "/")
	if h == "" || r == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	parts := strings.Split(r, "/")
	for n := len(parts); n >= 1; n-- {
		prefix := h + "/" + strings.Join(parts[:n], "/")
		add(prefix)
		add("https://" + prefix)
	}
	return out
}

func normalizeConfigHost(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	if s == "docker.io" || s == "index.docker.io" {
		return defaultDockerHubRegistry
	}
	return s
}

// configKeyMatchesRepo reports whether a Docker/Podman config key (from auths or
// credHelpers) applies to (regNorm, repo) without leaking path-scoped credentials
// across sibling repositories. Host-wide keys (no path, or explicit
// http(s)://host/v1[/] and http(s)://host/v2[/] legacy Docker URL endpoints)
// match any repository on that host; bare host/v1, host/v2, and other
// path-scoped keys match only at a path component boundary (exact repo or
// "<keyPath>/...").
func configKeyMatchesRepo(rawKey, regNorm, repo string) bool {
	s := strings.ToLower(strings.TrimSpace(rawKey))
	hasScheme := strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://")
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	if s == "" {
		return false
	}
	host := s
	keyPath := ""
	if i := strings.IndexByte(s, '/'); i >= 0 {
		host = s[:i]
		keyPath = strings.Trim(s[i+1:], "/")
	}
	if host == "docker.io" || host == "index.docker.io" {
		host = defaultDockerHubRegistry
	}
	if host != regNorm {
		return false
	}
	if keyPath == "" {
		return true
	}
	if hasScheme && (keyPath == "v1" || keyPath == "v2") {
		return true
	}
	repoNorm := strings.ToLower(strings.Trim(strings.TrimSpace(repo), "/"))
	if repoNorm == "" {
		return false
	}
	return repoNorm == keyPath || strings.HasPrefix(repoNorm, keyPath+"/")
}

func loadLocalRegistryCreds(ctx context.Context, registry, repo, configDir string, cache *RegistryCredCache) ([]namedCred, credLoadReport) {
	var out []namedCred
	var report credLoadReport
	seenCred := map[registryCred]bool{}
	seenMissing := map[string]bool{}

	addCred := func(nc namedCred) {
		if nc.cred.empty() || seenCred[nc.cred] {
			return
		}
		seenCred[nc.cred] = true
		out = append(out, nc)
	}
	addMissing := func(helper string) {
		bin := "docker-credential-" + helper
		if !seenMissing[bin] {
			seenMissing[bin] = true
			report.missingHelpers = append(report.missingHelpers, bin)
		}
	}

	if cached, ok := cache.get(registry); ok {
		addCred(cached)
	}

	repoCandidates := registryRepoCandidates(registry, repo)
	hostCandidates := registryHostCandidates(registry)
	allCandidates := append(append([]string(nil), repoCandidates...), hostCandidates...)
	regNorm := normalizeConfigHost(registry)

	for _, cf := range localAuthConfigPaths(configDir) {
		raw, err := os.ReadFile(cf.path)
		if err != nil || len(raw) == 0 || len(raw) > 4<<20 {
			continue
		}
		var cfg dockerConfigFile
		if err := json.Unmarshal(raw, &cfg); err != nil {
			continue
		}

		// 1. Registry-specific credHelpers take highest precedence (Docker CLI convention).
		triedHelperKey := map[string]bool{}
		for _, key := range allCandidates {
			if helper, ok := cfg.CredHelpers[key]; ok && strings.TrimSpace(helper) != "" {
				h := strings.TrimSpace(helper)
				triedHelperKey[key] = true
				cred, ok, missing := runCredentialHelper(ctx, h, key)
				if missing {
					addMissing(h)
				} else if ok {
					addCred(namedCred{cred: cred, source: "docker-credential-" + h})
				}
			}
		}
		for k, helper := range cfg.CredHelpers {
			h := strings.TrimSpace(helper)
			if h == "" || triedHelperKey[k] {
				continue
			}
			if configKeyMatchesRepo(k, regNorm, repo) {
				cred, ok, missing := runCredentialHelper(ctx, h, k)
				if missing {
					addMissing(h)
				} else if ok {
					addCred(namedCred{cred: cred, source: "docker-credential-" + h})
				}
			}
		}

		// 2. Global credsStore (e.g. desktop, osxkeychain, secretservice, pass).
		if store := strings.TrimSpace(cfg.CredsStore); store != "" {
			var storeKeys []string
			seenKey := map[string]bool{}
			addKey := func(k string) {
				if k != "" && !seenKey[k] {
					seenKey[k] = true
					storeKeys = append(storeKeys, k)
				}
			}
			// Query repo-scoped & exact keys from cfg.Auths first so path-scoped keychain entries match.
			for _, key := range repoCandidates {
				if _, ok := cfg.Auths[key]; ok {
					addKey(key)
				}
			}
			for _, key := range hostCandidates {
				addKey(key)
			}
			for k := range cfg.Auths {
				if configKeyMatchesRepo(k, regNorm, repo) {
					addKey(k)
				}
			}
			for _, key := range storeKeys {
				cred, ok, missing := runCredentialHelper(ctx, store, key)
				if missing {
					addMissing(store)
					break
				}
				if ok {
					addCred(namedCred{cred: cred, source: "docker-credential-" + store})
				}
			}
		}

		// 3. Inline auths entries (repo-scoped first, then host candidates, then matching scope).
		triedAuthKey := map[string]bool{}
		for _, key := range allCandidates {
			if entry, ok := cfg.Auths[key]; ok {
				triedAuthKey[key] = true
				if cred := decodeDockerAuthEntry(entry); !cred.empty() {
					addCred(namedCred{cred: cred, source: cf.label})
				}
			}
		}
		for k, entry := range cfg.Auths {
			if triedAuthKey[k] {
				continue
			}
			if configKeyMatchesRepo(k, regNorm, repo) {
				if cred := decodeDockerAuthEntry(entry); !cred.empty() {
					addCred(namedCred{cred: cred, source: cf.label})
				}
			}
		}
	}
	return out, report
}

// loadLocalRegistryCred preserves single-credential helper access for unit tests.
func loadLocalRegistryCred(ctx context.Context, registry, configDir string) registryCred {
	creds, _ := loadLocalRegistryCreds(ctx, registry, "", configDir, nil)
	if len(creds) == 0 {
		return registryCred{}
	}
	return creds[0].cred
}

func decodeDockerAuthEntry(e dockerAuthEntry) registryCred {
	if e.Username != "" || e.Password != "" {
		return registryCred{Username: e.Username, Password: e.Password, IdentityToken: e.IdentityToken}
	}
	if strings.TrimSpace(e.Auth) != "" {
		dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(e.Auth))
		if err == nil {
			if user, pass, ok := strings.Cut(string(dec), ":"); ok {
				return registryCred{Username: user, Password: pass, IdentityToken: e.IdentityToken}
			}
		}
	}
	if strings.TrimSpace(e.IdentityToken) != "" {
		return registryCred{IdentityToken: strings.TrimSpace(e.IdentityToken)}
	}
	return registryCred{}
}

// findToolBinary locates a bare executable name on PATH, falling back to
// standard macOS/Linux install directories used by Homebrew, Docker Desktop,
// OrbStack, and Rancher Desktop (so cron/launchd runs with minimal PATH work).
func findToolBinary(name string) (string, bool) {
	if name == "" || strings.ContainsAny(name, "/\\ \t\r\n") {
		return "", false
	}
	if p, err := exec.LookPath(name); err == nil {
		return p, true
	}
	if runtime.GOOS == "windows" {
		return "", false
	}
	home, _ := os.UserHomeDir()
	dirs := []string{
		"/opt/homebrew/bin",
		"/usr/local/bin",
		"/usr/bin",
		"/Applications/Docker.app/Contents/Resources/bin",
	}
	if home != "" {
		dirs = append(dirs,
			filepath.Join(home, ".orbstack", "bin"),
			filepath.Join(home, ".rd", "bin"),
			filepath.Join(home, ".docker", "bin"),
		)
	}
	for _, dir := range dirs {
		cand := filepath.Join(dir, name)
		info, err := os.Stat(cand)
		if err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return cand, true
		}
	}
	return "", false
}

func runCredentialHelper(ctx context.Context, helper, serverURL string) (registryCred, bool, bool) {
	// Reject path separators or whitespace in helper suffix.
	if helper == "" || strings.ContainsAny(helper, "/\\ \t\r\n") {
		return registryCred{}, false, false
	}
	bin, ok := findToolBinary("docker-credential-" + helper)
	if !ok {
		return registryCred{}, false, true
	}
	hctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(hctx, bin, "get")
	cmd.Stdin = strings.NewReader(serverURL + "\n")
	var out bytes.Buffer
	cmd.Stdout = &limitedBuffer{buf: &out, limit: 64 << 10}
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		return registryCred{}, false, false
	}
	var resp struct {
		Username string `json:"Username"`
		Secret   string `json:"Secret"`
	}
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		return registryCred{}, false, false
	}
	if resp.Username == "" && resp.Secret == "" {
		return registryCred{}, false, false
	}
	if resp.Username == "<token>" {
		return registryCred{IdentityToken: resp.Secret}, true, false
	}
	return registryCred{Username: resp.Username, Password: resp.Secret}, true, false
}

// loadCloudCLIRegistryCred attempts a lazy, read-only, ephemeral in-memory
// credential fetch from the matching provider CLI (doctl, aws, gcloud, az, gh)
// when local Docker/Podman credentials are missing or rejected.
// It never writes to disk and strictly allowlists binaries and validated arguments.
func loadCloudCLIRegistryCred(ctx context.Context, registry, repo string) (namedCred, bool) {
	h := normalizeConfigHost(registry)
	switch {
	case h == "registry.digitalocean.com":
		bin, ok := findToolBinary("doctl")
		if !ok {
			return namedCred{}, false
		}
		// Prefer passing the validated registry segment when present (supports
		// multi-registry DO accounts), falling back to the account default.
		var attempts [][]string
		if firstSeg, _, _ := strings.Cut(strings.Trim(repo, "/"), "/"); docrRegRe.MatchString(firstSeg) {
			attempts = append(attempts, []string{"registry", "docker-config", firstSeg, "--expiry-seconds", "600"})
		}
		attempts = append(attempts, []string{"registry", "docker-config", "--expiry-seconds", "600"})
		for _, args := range attempts {
			out, err := runBoundedTool(ctx, bin, 15*time.Second, 128<<10, args...)
			if err != nil {
				continue
			}
			var cfg dockerConfigFile
			if json.Unmarshal(out, &cfg) != nil {
				continue
			}
			for _, key := range registryHostCandidates(h) {
				if entry, ok := cfg.Auths[key]; ok {
					if cred := decodeDockerAuthEntry(entry); !cred.empty() {
						return namedCred{cred: cred, source: "doctl registry docker-config", fromCloudCL: true}, true
					}
				}
			}
			for k, entry := range cfg.Auths {
				if normalizeConfigHost(k) == h {
					if cred := decodeDockerAuthEntry(entry); !cred.empty() {
						return namedCred{cred: cred, source: "doctl registry docker-config", fromCloudCL: true}, true
					}
				}
			}
		}
		return namedCred{}, false

	case ecrHostRe.MatchString(h):
		m := ecrHostRe.FindStringSubmatch(h)
		bin, ok := findToolBinary("aws")
		if !ok {
			return namedCred{}, false
		}
		out, err := runBoundedTool(ctx, bin, 15*time.Second, 64<<10, "ecr", "get-login-password", "--region", m[2])
		if err != nil {
			return namedCred{}, false
		}
		pw := strings.TrimSpace(string(out))
		if pw == "" {
			return namedCred{}, false
		}
		return namedCred{cred: registryCred{Username: "AWS", Password: pw}, source: "aws ecr get-login-password", fromCloudCL: true}, true

	case h == "public.ecr.aws":
		bin, ok := findToolBinary("aws")
		if !ok {
			return namedCred{}, false
		}
		out, err := runBoundedTool(ctx, bin, 15*time.Second, 64<<10, "ecr-public", "get-login-password", "--region", "us-east-1")
		if err != nil {
			return namedCred{}, false
		}
		pw := strings.TrimSpace(string(out))
		if pw == "" {
			return namedCred{}, false
		}
		return namedCred{cred: registryCred{Username: "AWS", Password: pw}, source: "aws ecr-public get-login-password", fromCloudCL: true}, true

	case garHostRe.MatchString(h) || h == "gcr.io" || h == "us.gcr.io" || h == "eu.gcr.io" || h == "asia.gcr.io":
		bin, ok := findToolBinary("gcloud")
		if !ok {
			return namedCred{}, false
		}
		out, err := runBoundedTool(ctx, bin, 15*time.Second, 64<<10, "auth", "print-access-token")
		if err != nil {
			return namedCred{}, false
		}
		tok := strings.TrimSpace(string(out))
		if tok == "" {
			return namedCred{}, false
		}
		return namedCred{cred: registryCred{Username: "oauth2accesstoken", Password: tok}, source: "gcloud auth print-access-token", fromCloudCL: true}, true

	case acrHostRe.MatchString(h):
		m := acrHostRe.FindStringSubmatch(h)
		bin, ok := findToolBinary("az")
		if !ok {
			return namedCred{}, false
		}
		out, err := runBoundedTool(ctx, bin, 15*time.Second, 128<<10, "acr", "login", "--name", m[1], "--expose-token", "--output", "json")
		if err != nil {
			return namedCred{}, false
		}
		var resp struct {
			AccessToken string `json:"accessToken"`
		}
		if json.Unmarshal(out, &resp) != nil || strings.TrimSpace(resp.AccessToken) == "" {
			return namedCred{}, false
		}
		return namedCred{cred: registryCred{IdentityToken: strings.TrimSpace(resp.AccessToken)}, source: "az acr login --expose-token", fromCloudCL: true}, true

	case h == "ghcr.io":
		bin, ok := findToolBinary("gh")
		if !ok {
			return namedCred{}, false
		}
		out, err := runBoundedTool(ctx, bin, 10*time.Second, 64<<10, "auth", "token")
		if err != nil {
			return namedCred{}, false
		}
		tok := strings.TrimSpace(string(out))
		if tok == "" {
			return namedCred{}, false
		}
		return namedCred{cred: registryCred{Username: "x-access-token", Password: tok}, source: "gh auth token", fromCloudCL: true}, true

	default:
		return namedCred{}, false
	}
}

func runBoundedTool(ctx context.Context, bin string, timeout time.Duration, limit int, args ...string) ([]byte, error) {
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(tctx, bin, args...)
	var out bytes.Buffer
	cmd.Stdout = &limitedBuffer{buf: &out, limit: limit}
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

type limitedBuffer struct {
	buf   *bytes.Buffer
	limit int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	rem := l.limit - l.buf.Len()
	if rem <= 0 {
		return 0, errors.New("credential helper output exceeded limit")
	}
	if len(p) > rem {
		l.buf.Write(p[:rem])
		return rem, errors.New("credential helper output exceeded limit")
	}
	return l.buf.Write(p)
}

type authChallenge struct {
	Scheme string            // "bearer" or "basic"
	Params map[string]string // lower-cased param keys
}

func parseWWWAuthenticate(header string) authChallenge {
	h := strings.TrimSpace(header)
	if h == "" {
		return authChallenge{}
	}
	sp := strings.IndexAny(h, " \t")
	if sp < 0 {
		return authChallenge{Scheme: strings.ToLower(h), Params: map[string]string{}}
	}
	scheme := strings.ToLower(strings.TrimSpace(h[:sp]))
	rest := strings.TrimSpace(h[sp+1:])
	params := map[string]string{}
	for len(rest) > 0 {
		rest = strings.TrimLeft(rest, ", \t")
		if rest == "" {
			break
		}
		eq := strings.IndexByte(rest, '=')
		if eq < 0 {
			break
		}
		k := strings.ToLower(strings.TrimSpace(rest[:eq]))
		rest = strings.TrimSpace(rest[eq+1:])
		var v string
		if strings.HasPrefix(rest, `"`) {
			rest = rest[1:]
			var sb strings.Builder
			escaped := false
			closed := false
			for i := 0; i < len(rest); i++ {
				ch := rest[i]
				if escaped {
					sb.WriteByte(ch)
					escaped = false
					continue
				}
				if ch == '\\' {
					escaped = true
					continue
				}
				if ch == '"' {
					rest = rest[i+1:]
					closed = true
					break
				}
				sb.WriteByte(ch)
			}
			if !closed {
				rest = ""
			}
			v = sb.String()
		} else {
			if comma := strings.IndexByte(rest, ','); comma >= 0 {
				v = strings.TrimSpace(rest[:comma])
				rest = rest[comma+1:]
			} else {
				v = strings.TrimSpace(rest)
				rest = ""
			}
		}
		if k != "" {
			params[k] = v
		}
	}
	return authChallenge{Scheme: scheme, Params: params}
}

func exchangeBearerToken(ctx context.Context, client *http.Client, challenge authChallenge, cred registryCred, allowInsecureHTTP bool) (string, int, error) {
	realm := strings.TrimSpace(challenge.Params["realm"])
	if realm == "" {
		return "", 0, fmt.Errorf("%w: bearer challenge missing realm", ErrRegistryAuth)
	}
	u, err := url.Parse(realm)
	if err != nil || u.Host == "" {
		return "", 0, fmt.Errorf("%w: invalid bearer realm URL", ErrRegistryAuth)
	}
	if u.Scheme != "https" && !(allowInsecureHTTP && u.Scheme == "http") {
		return "", 0, fmt.Errorf("%w: refusing non-HTTPS bearer token realm", ErrRegistryAuth)
	}
	var req *http.Request
	if cred.IdentityToken != "" && cred.Username == "" && cred.Password == "" {
		// OCI/Docker OAuth2 refresh_token exchange for credential helpers that return
		// Username="<token>" (e.g. Azure ACR, Docker Desktop OAuth tokens).
		form := url.Values{}
		form.Set("grant_type", "refresh_token")
		form.Set("client_id", "patchkeep")
		form.Set("refresh_token", cred.IdentityToken)
		if svc := challenge.Params["service"]; svc != "" {
			form.Set("service", svc)
		}
		if scope := challenge.Params["scope"]; scope != "" {
			form.Set("scope", scope)
		}
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, u.String(), strings.NewReader(form.Encode()))
		if err != nil {
			return "", 0, err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		q := u.Query()
		if svc := challenge.Params["service"]; svc != "" {
			q.Set("service", svc)
		}
		if scope := challenge.Params["scope"]; scope != "" {
			q.Set("scope", scope)
		}
		u.RawQuery = q.Encode()
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return "", 0, err
		}
		if cred.Username != "" || cred.Password != "" {
			req.SetBasicAuth(cred.Username, cred.Password)
		}
	}
	// Never follow redirects on credential-bearing token exchanges: Go preserves and
	// replays POST bodies (including refresh_token) across 307/308 redirects.
	tokClient := *client
	tokClient.Timeout = 30 * time.Second
	tokClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return errors.New("refusing redirect on registry token exchange")
	}
	resp, err := tokClient.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", 0, err
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return "", resp.StatusCode, fmt.Errorf("%w: token server returned %d", ErrRegistryAuth, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return "", resp.StatusCode, fmt.Errorf("registry token exchange returned HTTP %d", resp.StatusCode)
	}
	var tok struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &tok); err != nil {
		return "", resp.StatusCode, fmt.Errorf("parsing registry token response: %w", err)
	}
	token := tok.Token
	if token == "" {
		token = tok.AccessToken
	}
	if token == "" {
		return "", resp.StatusCode, fmt.Errorf("%w: empty token from registry auth server", ErrRegistryAuth)
	}
	return token, resp.StatusCode, nil
}
