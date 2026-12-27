package container

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	defaultDockerHubRegistry = "registry-1.docker.io"
	maxManifestBytes         = 4 << 20 // 4 MiB
	maxConfigBytes           = 4 << 20 // 4 MiB
	ociAcceptHeader          = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"
)

// ociLayerRetrySleeps bounds transient mid-stream blob retries (e.g. HTTP/2
// INTERNAL_ERROR / peer resets from cloud registry CDNs). Overridable in tests.
var ociLayerRetrySleeps = []time.Duration{500 * time.Millisecond, 1500 * time.Millisecond}

func isTransientOCILayerErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, ErrDigestMismatch) || errors.Is(err, ErrStreamBudgetExceeded) ||
		errors.Is(err, ErrHeaderLimitExceeded) || errors.Is(err, ErrRegistryAuth) ||
		errors.Is(err, ErrUnsupportedLayerCompression) || errors.Is(err, ErrUnsupportedDistro) ||
		errors.Is(err, ErrPlatformNotFound) {
		return false
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	msg := strings.ToLower(err.Error())
	for _, tok := range []string{
		"stream error",
		"internal_error",
		"enhance_your_calm",
		"connection reset",
		"broken pipe",
		"unexpected eof",
		"http2:",
		"tls: bad record mac",
	} {
		if strings.Contains(msg, tok) {
			return true
		}
	}
	return false
}

func isTransientOCIHTTPStatus(code int) bool {
	switch code {
	case http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// OCIImageRef is a parsed OCI/Docker image reference.
type OCIImageRef struct {
	Registry string // e.g. "registry-1.docker.io", "ghcr.io", "123456.dkr.ecr.us-east-1.amazonaws.com"
	Repo     string // e.g. "library/alpine", "org/app"
	Tag      string // e.g. "3.22" (empty when only digest is given)
	Digest   string // e.g. "sha256:..." (takes precedence over Tag when set)
}

// Reference returns the manifest identifier (digest if present, otherwise tag).
func (r OCIImageRef) Reference() string {
	if r.Digest != "" {
		return r.Digest
	}
	if r.Tag != "" {
		return r.Tag
	}
	return "latest"
}

// ParseOCIImageRef parses a Docker/OCI image reference into registry, repository,
// tag, and/or digest, expanding Docker Hub shorthand (e.g. "alpine:3.22" ->
// "registry-1.docker.io/library/alpine:3.22").
func ParseOCIImageRef(raw string) (OCIImageRef, error) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, " \t\r\n") || strings.Contains(s, "://") {
		return OCIImageRef{}, errors.New("invalid OCI image reference")
	}
	var out OCIImageRef
	if idx := strings.IndexByte(s, '@'); idx >= 0 {
		out.Digest = s[idx+1:]
		s = s[:idx]
		if !isValidSHA256Digest(out.Digest) {
			return OCIImageRef{}, errors.New("unsupported or invalid OCI image digest (expected sha256:<64-hex>)")
		}
	}
	// Separate tag if present after the last slash.
	lastSlash := strings.LastIndexByte(s, '/')
	lastColon := strings.LastIndexByte(s, ':')
	if lastColon > lastSlash {
		out.Tag = s[lastColon+1:]
		s = s[:lastColon]
		if out.Tag == "" {
			return OCIImageRef{}, errors.New("empty OCI image tag")
		}
	}
	if s == "" {
		return OCIImageRef{}, errors.New("empty OCI image repository")
	}

	firstSlash := strings.IndexByte(s, '/')
	if firstSlash < 0 {
		out.Registry = defaultDockerHubRegistry
		out.Repo = "library/" + s
	} else {
		first := s[:firstSlash]
		rest := s[firstSlash+1:]
		if rest == "" {
			return OCIImageRef{}, errors.New("empty OCI image repository")
		}
		if strings.ContainsAny(first, ".:") || first == "localhost" {
			out.Registry = strings.ToLower(first)
			out.Repo = rest
		} else {
			out.Registry = defaultDockerHubRegistry
			out.Repo = s
		}
	}
	if out.Registry == "docker.io" || out.Registry == "index.docker.io" {
		out.Registry = defaultDockerHubRegistry
	}
	if out.Registry == defaultDockerHubRegistry && !strings.Contains(out.Repo, "/") {
		out.Repo = "library/" + out.Repo
	}
	if out.Tag == "" && out.Digest == "" {
		out.Tag = "latest"
	}
	return out, nil
}

func isValidSHA256Digest(d string) bool {
	alg, hexPart, ok := strings.Cut(d, ":")
	if !ok || alg != "sha256" || len(hexPart) != 64 {
		return false
	}
	for i := 0; i < len(hexPart); i++ {
		c := hexPart[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

type ociPlatform struct {
	OS      string
	Arch    string
	Variant string
}

func parsePlatform(s string) (ociPlatform, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return ociPlatform{}, nil
	}
	parts := strings.Split(s, "/")
	if len(parts) < 2 || len(parts) > 3 || parts[0] == "" || parts[1] == "" {
		return ociPlatform{}, fmt.Errorf("invalid platform %q (expected os/arch)", s)
	}
	p := ociPlatform{OS: parts[0], Arch: parts[1]}
	if len(parts) == 3 {
		p.Variant = parts[2]
	}
	return p, nil
}

func (p ociPlatform) String() string {
	if p.OS == "" || p.Arch == "" {
		return ""
	}
	if p.Variant != "" {
		return p.OS + "/" + p.Arch + "/" + p.Variant
	}
	return p.OS + "/" + p.Arch
}

type ociManifestDoc struct {
	MediaType string `json:"mediaType"`
	Config    struct {
		MediaType string `json:"mediaType"`
		Digest    string `json:"digest"`
		Size      int64  `json:"size"`
	} `json:"config"`
	Manifests []struct {
		MediaType string `json:"mediaType"`
		Digest    string `json:"digest"`
		Size      int64  `json:"size"`
		Platform  struct {
			OS           string `json:"os"`
			Architecture string `json:"architecture"`
			Variant      string `json:"variant"`
		} `json:"platform"`
		Annotations map[string]string `json:"annotations"`
	} `json:"manifests"`
	Layers []struct {
		MediaType string `json:"mediaType"`
		Digest    string `json:"digest"`
		Size      int64  `json:"size"`
	} `json:"layers"`
}

// ociHTTPClient wraps a base http.Client with strict HTTPS enforcement and
// cross-origin redirect credential stripping.
func ociHTTPClient(base *http.Client, allowInsecureHTTP bool) *http.Client {
	var clone http.Client
	if base != nil {
		clone = *base
	} else {
		var tr http.RoundTripper
		if dt, ok := http.DefaultTransport.(*http.Transport); ok && dt != nil {
			t := dt.Clone()
			t.ResponseHeaderTimeout = 30 * time.Second
			tr = t
		}
		clone = http.Client{
			Transport: tr,
			Timeout:   15 * time.Minute,
		}
	}
	clone.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		if req.URL.Scheme != "https" && !(allowInsecureHTTP && req.URL.Scheme == "http") {
			return errors.New("refusing redirect to non-HTTPS URL")
		}
		if len(via) > 0 {
			// Compare against the initial request origin (via[0]), not just the previous hop:
			// Go's net/http re-copies Authorization/Cookie from via[0] on subdomain/port
			// redirects, so checking via[0] prevents multi-hop credential leakage.
			if !sameOrigin(via[0].URL, req.URL) {
				req.Header.Del("Authorization")
				req.Header.Del("Proxy-Authorization")
				req.Header.Del("Cookie")
			}
		}
		return nil
	}
	return &clone
}

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}

type ociSession struct {
	client     *http.Client
	scheme     string
	ref        OCIImageRef
	creds      []namedCred
	credReport credLoadReport
	cloudTried bool
	authHeader string // cached "Bearer ..." or "Basic ..." for this registry origin
	opts       Options
}

func (s *ociSession) origin() string {
	return s.scheme + "://" + s.ref.Registry
}

func (s *ociSession) canUseCloudCLIFallback() bool {
	return !s.opts.DisableCloudCLIFallback && strings.TrimSpace(s.opts.DockerConfigDir) == ""
}

func (s *ociSession) buildAuthError(status int, triedSource, reason string) error {
	src := triedSource
	if src == "" {
		if len(s.credReport.missingHelpers) > 0 {
			src = "credential helper " + strings.Join(s.credReport.missingHelpers, ", ") + " not found"
		} else {
			src = "no local credentials found"
		}
	}
	return &RegistryAuthError{
		Registry:   s.ref.Registry,
		StatusCode: status,
		CredSource: src,
		Reason:     reason,
		Hint:       RegistryLoginHint(s.ref.Registry),
	}
}

func (s *ociSession) tryAuthAttempt(ctx context.Context, u, accept string, ch authChallenge, nc namedCred) (*http.Response, int, string, error) {
	var hdr string
	switch ch.Scheme {
	case "bearer":
		tok, status, err := exchangeBearerToken(ctx, s.client, ch, nc.cred, s.opts.AllowInsecureHTTP)
		if err != nil {
			if errors.Is(err, ErrRegistryAuth) {
				reason := strings.TrimPrefix(err.Error(), ErrRegistryAuth.Error()+": ")
				return nil, status, reason, ErrRegistryAuth
			}
			return nil, status, "", err
		}
		hdr = "Bearer " + tok
	case "basic":
		if nc.cred.Username == "" && nc.cred.Password == "" {
			return nil, http.StatusUnauthorized, "registry requires Basic authentication", ErrRegistryAuth
		}
		hdr = "Basic " + base64.StdEncoding.EncodeToString([]byte(nc.cred.Username+":"+nc.cred.Password))
	default:
		if nc.cred.Username == "" && nc.cred.Password == "" {
			return nil, http.StatusUnauthorized, "registry returned HTTP 401", ErrRegistryAuth
		}
		hdr = "Basic " + base64.StdEncoding.EncodeToString([]byte(nc.cred.Username+":"+nc.cred.Password))
	}

	retryReq, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, 0, "", err
	}
	if accept != "" {
		retryReq.Header.Set("Accept", accept)
	}
	retryReq.Header.Set("Authorization", hdr)
	retryResp, err := s.client.Do(retryReq)
	if err != nil {
		return nil, 0, "", err
	}
	if retryResp.StatusCode == http.StatusUnauthorized || retryResp.StatusCode == http.StatusForbidden {
		st := retryResp.StatusCode
		_, _ = io.Copy(io.Discard, io.LimitReader(retryResp.Body, 16<<10))
		retryResp.Body.Close()
		return nil, st, fmt.Sprintf("registry returned HTTP %d", st), ErrRegistryAuth
	}
	s.authHeader = hdr
	if nc.fromCloudCL && s.opts.CredCache != nil {
		s.opts.CredCache.set(s.ref.Registry, nc, 5*time.Minute)
	}
	return retryResp, retryResp.StatusCode, "", nil
}

func (s *ociSession) doGet(ctx context.Context, path, accept string) (*http.Response, error) {
	u := s.origin() + path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	if s.authHeader != "" {
		req.Header.Set("Authorization", s.authHeader)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusUnauthorized {
		return resp, nil
	}
	wwwAuth := resp.Header.Get("WWW-Authenticate")
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 16<<10))
	resp.Body.Close()

	// Clear any stale session header before negotiating fresh auth.
	s.authHeader = ""
	ch := parseWWWAuthenticate(wwwAuth)

	var (
		lastStatus     = http.StatusUnauthorized
		lastReason     = "registry returned HTTP 401"
		lastCredSource = ""
		rejectedCred   = false
	)
	recordFailure := func(nc namedCred, status int, reason string) {
		if nc.fromCache && s.opts.CredCache != nil {
			s.opts.CredCache.Delete(s.ref.Registry)
		}
		// Prefer preserving a rejected-credential diagnosis over a trailing anonymous 401.
		if nc.cred.empty() && rejectedCred {
			return
		}
		if status != 0 {
			lastStatus = status
		}
		if reason != "" {
			lastReason = reason
		}
		if !nc.cred.empty() {
			rejectedCred = true
			if nc.source != "" {
				lastCredSource = "credentials from " + nc.source + " were rejected"
			} else {
				lastCredSource = "local credentials were rejected"
			}
		}
	}

	// Build candidate order:
	// - Bearer with no local creds: try anonymous first (fast path for public images), then cloud CLI fallback.
	// - Bearer with local creds: try all local creds -> cloud CLI fallback -> anonymous last-resort (so stale creds never break public pulls).
	// - Basic / unrecognized challenge: try all local creds -> cloud CLI fallback.
	if ch.Scheme == "bearer" && len(s.creds) == 0 {
		anon := namedCred{}
		r, st, reason, aerr := s.tryAuthAttempt(ctx, u, accept, ch, anon)
		if aerr == nil {
			return r, nil
		}
		if !errors.Is(aerr, ErrRegistryAuth) {
			return nil, aerr
		}
		recordFailure(anon, st, reason)
	} else {
		for _, nc := range s.creds {
			r, st, reason, aerr := s.tryAuthAttempt(ctx, u, accept, ch, nc)
			if aerr == nil {
				return r, nil
			}
			if !errors.Is(aerr, ErrRegistryAuth) {
				return nil, aerr
			}
			recordFailure(nc, st, reason)
		}
	}

	// Lazy read-only cloud CLI fallback (doctl / aws / gcloud / az / gh) when
	// local Docker/Podman credentials are missing or rejected.
	if !s.cloudTried && s.canUseCloudCLIFallback() {
		s.cloudTried = true
		if cloudCred, ok := loadCloudCLIRegistryCred(ctx, s.ref.Registry, s.ref.Repo); ok {
			dup := false
			for _, existing := range s.creds {
				if existing.cred == cloudCred.cred {
					dup = true
					break
				}
			}
			if !dup {
				s.creds = append(s.creds, cloudCred)
				r, st, reason, aerr := s.tryAuthAttempt(ctx, u, accept, ch, cloudCred)
				if aerr == nil {
					return r, nil
				}
				if !errors.Is(aerr, ErrRegistryAuth) {
					return nil, aerr
				}
				recordFailure(cloudCred, st, reason)
			}
		}
	}

	// If local credentials were rejected on a Bearer registry (e.g. expired Docker Hub / GHCR login),
	// try anonymous once so public images still pull cleanly.
	if ch.Scheme == "bearer" && len(s.creds) > 0 {
		anon := namedCred{}
		r, st, reason, aerr := s.tryAuthAttempt(ctx, u, accept, ch, anon)
		if aerr == nil {
			return r, nil
		}
		if !errors.Is(aerr, ErrRegistryAuth) {
			return nil, aerr
		}
		recordFailure(anon, st, reason)
	}

	return nil, s.buildAuthError(lastStatus, lastCredSource, lastReason)
}

func (s *ociSession) fetchManifest(ctx context.Context, reference string) (ociManifestDoc, string, error) {
	path := fmt.Sprintf("/v2/%s/manifests/%s", s.ref.Repo, reference)
	resp, err := s.doGet(ctx, path, ociAcceptHeader)
	if err != nil {
		return ociManifestDoc{}, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden {
		return ociManifestDoc{}, "", s.buildAuthError(http.StatusForbidden, "", "registry returned HTTP 403")
	}
	if resp.StatusCode != http.StatusOK {
		return ociManifestDoc{}, "", fmt.Errorf("registry manifest fetch returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxManifestBytes+1))
	if err != nil {
		return ociManifestDoc{}, "", err
	}
	if int64(len(body)) > maxManifestBytes {
		return ociManifestDoc{}, "", errors.New("OCI manifest exceeds size limit")
	}
	sum := sha256.Sum256(body)
	actualDigest := "sha256:" + hex.EncodeToString(sum[:])
	if strings.HasPrefix(reference, "sha256:") && actualDigest != reference {
		return ociManifestDoc{}, "", fmt.Errorf("%w: manifest digest got %s want %s", ErrDigestMismatch, actualDigest, reference)
	}
	var doc ociManifestDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return ociManifestDoc{}, "", fmt.Errorf("parsing OCI manifest: %w", err)
	}
	return doc, actualDigest, nil
}

func (s *ociSession) fetchConfigPlatform(ctx context.Context, digest string) (ociPlatform, error) {
	if !isValidSHA256Digest(digest) {
		return ociPlatform{}, nil
	}
	path := fmt.Sprintf("/v2/%s/blobs/%s", s.ref.Repo, digest)
	resp, err := s.doGet(ctx, path, "")
	if err != nil {
		return ociPlatform{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ociPlatform{}, fmt.Errorf("registry config fetch returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxConfigBytes+1))
	if err != nil {
		return ociPlatform{}, err
	}
	if int64(len(body)) > maxConfigBytes {
		return ociPlatform{}, errors.New("OCI config blob exceeds size limit")
	}
	sum := sha256.Sum256(body)
	if "sha256:"+hex.EncodeToString(sum[:]) != digest {
		return ociPlatform{}, fmt.Errorf("%w: config blob digest mismatch", ErrDigestMismatch)
	}
	var cfg struct {
		OS           string `json:"os"`
		Architecture string `json:"architecture"`
		Variant      string `json:"variant"`
	}
	if err := json.Unmarshal(body, &cfg); err != nil {
		return ociPlatform{}, nil
	}
	return ociPlatform{
		OS:      strings.ToLower(cfg.OS),
		Arch:    strings.ToLower(cfg.Architecture),
		Variant: strings.ToLower(cfg.Variant),
	}, nil
}

// ScanOCIImage streams an OCI or Docker v2 image directly from a remote HTTPS
// registry using local credentials (~/.docker/config.json / credHelpers) with
// zero Docker daemon required.
func ScanOCIImage(ctx context.Context, ref string, opts Options) (*Result, error) {
	opts = opts.normalized()
	scheme := "https"
	if strings.HasPrefix(ref, "http://") {
		if !opts.AllowInsecureHTTP {
			return nil, errors.New("refusing insecure http:// OCI image reference")
		}
		scheme = "http"
		ref = strings.TrimPrefix(ref, "http://")
	}
	parsed, err := ParseOCIImageRef(ref)
	if err != nil {
		return nil, err
	}
	wantPlat, err := parsePlatform(opts.Platform)
	if err != nil {
		return nil, err
	}

	creds, credReport := loadLocalRegistryCreds(ctx, parsed.Registry, parsed.Repo, opts.DockerConfigDir, opts.CredCache)
	sess := &ociSession{
		client:     ociHTTPClient(opts.HTTPClient, opts.AllowInsecureHTTP),
		scheme:     scheme,
		ref:        parsed,
		creds:      creds,
		credReport: credReport,
		opts:       opts,
	}

	doc, resolvedDigest, err := sess.fetchManifest(ctx, parsed.Reference())
	if err != nil {
		return nil, err
	}
	resolvedPlat := wantPlat

	// Resolve OCI Image Index / Docker Manifest List (up to 4 nesting levels).
	for depth := 0; len(doc.Layers) == 0 && len(doc.Manifests) > 0; depth++ {
		if depth >= 4 {
			return nil, errors.New("OCI manifest index nesting too deep")
		}
		targetPlat := wantPlat
		// Filter out BuildKit attestation manifests (os=unknown, arch=unknown or vnd.docker.reference.type=attestation-manifest).
		var candidates []int
		for i, m := range doc.Manifests {
			if strings.EqualFold(m.Platform.OS, "unknown") || strings.EqualFold(m.Platform.Architecture, "unknown") {
				continue
			}
			if m.Annotations["vnd.docker.reference.type"] == "attestation-manifest" {
				continue
			}
			candidates = append(candidates, i)
		}
		if len(candidates) == 0 {
			return nil, errors.New("OCI image index contains no runnable manifests")
		}

		chosenIdx := -1
		if targetPlat.OS != "" {
			for _, i := range candidates {
				m := doc.Manifests[i]
				if strings.EqualFold(m.Platform.OS, targetPlat.OS) &&
					strings.EqualFold(m.Platform.Architecture, targetPlat.Arch) &&
					(targetPlat.Variant == "" || strings.EqualFold(m.Platform.Variant, targetPlat.Variant)) {
					chosenIdx = i
					break
				}
			}
			if chosenIdx < 0 {
				return nil, fmt.Errorf("%w: %s", ErrPlatformNotFound, targetPlat.String())
			}
		} else if len(candidates) == 1 {
			chosenIdx = candidates[0]
		} else if opts.RequireExplicitMultiArch {
			return nil, fmt.Errorf("%w: multi-arch index requires explicit --platform", ErrPlatformNotFound)
		} else {
			// Default to linux/amd64 when caller did not specify a platform on standalone oci-image.
			for _, i := range candidates {
				m := doc.Manifests[i]
				if strings.EqualFold(m.Platform.OS, "linux") && strings.EqualFold(m.Platform.Architecture, "amd64") {
					chosenIdx = i
					break
				}
			}
			if chosenIdx < 0 {
				return nil, fmt.Errorf("%w: multi-arch index requires explicit --platform", ErrPlatformNotFound)
			}
		}
		chosen := doc.Manifests[chosenIdx]
		if !isValidSHA256Digest(chosen.Digest) {
			return nil, errors.New("OCI index entry has unsupported digest")
		}
		resolvedPlat = ociPlatform{
			OS:      strings.ToLower(chosen.Platform.OS),
			Arch:    strings.ToLower(chosen.Platform.Architecture),
			Variant: strings.ToLower(chosen.Platform.Variant),
		}
		doc, resolvedDigest, err = sess.fetchManifest(ctx, chosen.Digest)
		if err != nil {
			return nil, err
		}
	}

	if len(doc.Layers) == 0 {
		return nil, errors.New("OCI manifest lists no layers")
	}
	if len(doc.Layers) > opts.MaxLayers {
		return nil, fmt.Errorf("OCI image has %d layers (limit %d)", len(doc.Layers), opts.MaxLayers)
	}

	// Inspect single-arch image config for os/arch: enforce exact match when
	// wantPlat was requested, and populate resolvedPlat when single-arch
	// platform was otherwise unspecified.
	if len(doc.Manifests) == 0 && doc.Config.Digest != "" {
		if wantPlat.OS != "" {
			if cfgPlat, cerr := sess.fetchConfigPlatform(ctx, doc.Config.Digest); cerr != nil {
				return nil, cerr
			} else if cfgPlat.OS != "" && cfgPlat.Arch != "" {
				if cfgPlat.OS != wantPlat.OS || cfgPlat.Arch != wantPlat.Arch || (wantPlat.Variant != "" && cfgPlat.Variant != "" && cfgPlat.Variant != wantPlat.Variant) {
					return nil, fmt.Errorf("%w: image is %s, requested %s", ErrPlatformNotFound, cfgPlat.String(), wantPlat.String())
				}
				resolvedPlat = cfgPlat
			}
		} else if resolvedPlat.OS == "" {
			cfgPlat, cerr := sess.fetchConfigPlatform(ctx, doc.Config.Digest)
			if errors.Is(cerr, ErrDigestMismatch) {
				return nil, cerr
			}
			if cerr == nil && cfgPlat.OS != "" && cfgPlat.Arch != "" {
				resolvedPlat = cfgPlat
			}
		}
	}

	// Pre-flight layer checks (digest format & unsupported compression).
	for _, layer := range doc.Layers {
		if !isValidSHA256Digest(layer.Digest) {
			return nil, errors.New("OCI layer has unsupported digest")
		}
		if strings.Contains(strings.ToLower(layer.MediaType), "zstd") {
			return nil, ErrUnsupportedLayerCompression
		}
	}

	files := map[string][]byte{}
	unsupportedReplaced := map[string]bool{}
	var totalBytes int64
	totalHeaders := 0

	for _, layer := range doc.Layers {
		blobPath := fmt.Sprintf("/v2/%s/blobs/%s", parsed.Repo, layer.Digest)
		maxAttempts := 1 + len(ociLayerRetrySleeps)
		for attempt := 0; attempt < maxAttempts; attempt++ {
			remBytes := opts.MaxStreamBytes - totalBytes
			if remBytes <= 0 {
				return nil, ErrStreamBudgetExceeded
			}
			remHeaders := opts.MaxHeaders - totalHeaders
			if remHeaders <= 0 {
				return nil, ErrHeaderLimitExceeded
			}
			resp, err := sess.doGet(ctx, blobPath, "")
			if err != nil {
				if attempt+1 < maxAttempts && isTransientOCILayerErr(err) {
					if serr := sleepWithContext(ctx, ociLayerRetrySleeps[attempt]); serr != nil {
						return nil, serr
					}
					continue
				}
				return nil, err
			}
			if resp.StatusCode == http.StatusForbidden {
				resp.Body.Close()
				return nil, sess.buildAuthError(http.StatusForbidden, "", "registry returned HTTP 403 fetching blob")
			}
			if resp.StatusCode != http.StatusOK {
				code := resp.StatusCode
				resp.Body.Close()
				if attempt+1 < maxAttempts && isTransientOCIHTTPStatus(code) {
					if serr := sleepWithContext(ctx, ociLayerRetrySleeps[attempt]); serr != nil {
						return nil, serr
					}
					continue
				}
				return nil, fmt.Errorf("registry blob fetch returned HTTP %d", code)
			}

			// Hash the exact raw blob stream under the remaining byte budget;
			// applyImageLayerReader drains through real stream EOF before
			// mutating files/unsupportedReplaced so retries on transient
			// mid-stream errors remain atomic. Every attempt's
			// consumed bytes and headers are charged against the per-scan
			// budgets so retries can never exceed MaxStreamBytes/MaxHeaders.
			hasher := sha256.New()
			rawBR := &budgetReader{r: resp.Body, limit: remBytes}
			tee := io.TeeReader(rawBR, hasher)
			lh, lb, lerr := applyImageLayerReader(tee, files, unsupportedReplaced, opts, remBytes, remHeaders)
			resp.Body.Close()
			totalHeaders += lh
			if rawBR.read > lb {
				totalBytes += rawBR.read
			} else {
				totalBytes += lb
			}
			if lerr != nil {
				if rawBR.exceeded || totalBytes > opts.MaxStreamBytes {
					return nil, ErrStreamBudgetExceeded
				}
				if errors.Is(lerr, ErrHeaderLimitExceeded) || totalHeaders > opts.MaxHeaders {
					return nil, ErrHeaderLimitExceeded
				}
				if attempt+1 < maxAttempts && isTransientOCILayerErr(lerr) {
					if opts.MaxStreamBytes-totalBytes <= 0 {
						return nil, ErrStreamBudgetExceeded
					}
					if opts.MaxHeaders-totalHeaders <= 0 {
						return nil, ErrHeaderLimitExceeded
					}
					if serr := sleepWithContext(ctx, ociLayerRetrySleeps[attempt]); serr != nil {
						return nil, serr
					}
					continue
				}
				return nil, lerr
			}
			actualDigest := "sha256:" + hex.EncodeToString(hasher.Sum(nil))
			if actualDigest != layer.Digest {
				return nil, fmt.Errorf("%w: layer digest got %s want %s", ErrDigestMismatch, actualDigest, layer.Digest)
			}
			break
		}
	}

	res, err := buildResultFromFilesWithMeta("image", nil, false, unsupportedReplaced, files, resolvedDigest, resolvedPlat.String())
	if err != nil {
		return nil, err
	}
	res.Digest = resolvedDigest
	res.Platform = resolvedPlat.String()
	return res, nil
}
