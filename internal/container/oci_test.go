package container

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type hostRouterTransport struct {
	hosts map[string]http.Handler
}

func (h *hostRouterTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	handler, ok := h.hosts[req.URL.Host]
	if !ok {
		return nil, errors.New("unexpected host: " + req.URL.Host)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

func buildTestTarBytes(t *testing.T, entries map[string]string, trailingPad int) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, content := range entries {
		hdr := &tar.Header{
			Name:     name,
			Mode:     0o644,
			Size:     int64(len(content)),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write tar header %s: %v", name, err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatalf("write tar body %s: %v", name, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if trailingPad > 0 {
		buf.Write(make([]byte, trailingPad))
	}
	return buf.Bytes()
}

func ociGzipBytes(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(raw); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func sha256Digest(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

func TestParseOCIImageRef(t *testing.T) {
	cases := []struct {
		in       string
		registry string
		repo     string
		tag      string
		digest   string
		wantErr  bool
	}{
		{"alpine:3.22", "registry-1.docker.io", "library/alpine", "3.22", "", false},
		{"alpine", "registry-1.docker.io", "library/alpine", "latest", "", false},
		{"org/app:v1", "registry-1.docker.io", "org/app", "v1", "", false},
		{"docker.io/library/nginx:1.27", "registry-1.docker.io", "library/nginx", "1.27", "", false},
		{"ghcr.io/org/app@" + sha256Digest([]byte("x")), "ghcr.io", "org/app", "", sha256Digest([]byte("x")), false},
		{"localhost:5000/ns/svc:v2@" + sha256Digest([]byte("y")), "localhost:5000", "ns/svc", "v2", sha256Digest([]byte("y")), false},
		{"", "", "", "", "", true},
		{"alpine@sha256:short", "", "", "", "", true},
	}
	for _, tc := range cases {
		got, err := ParseOCIImageRef(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseOCIImageRef(%q): expected error, got %+v", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseOCIImageRef(%q): unexpected error: %v", tc.in, err)
			continue
		}
		if got.Registry != tc.registry || got.Repo != tc.repo || got.Tag != tc.tag || got.Digest != tc.digest {
			t.Errorf("ParseOCIImageRef(%q) = %+v, want {%s %s %s %s}", tc.in, got, tc.registry, tc.repo, tc.tag, tc.digest)
		}
	}
}

func TestScanOCIImage_GzipAndPaddedUncompressedTar(t *testing.T) {
	alpineFiles := map[string]string{
		"etc/os-release":       "ID=alpine\nVERSION_ID=3.22.1\n",
		"lib/apk/db/installed": "P:busybox\nV:1.37.0-r12\no:busybox\n\nP:musl\nV:1.2.5-r8\no:musl\n\n",
	}
	rawTar := buildTestTarBytes(t, alpineFiles, 0)
	gzLayer := ociGzipBytes(t, rawTar)
	// Valid uncompressed tar with 10 KiB trailing zero-padding.
	paddedTarLayer := buildTestTarBytes(t, alpineFiles, 10240)

	cfgBytes := []byte(`{"os":"linux","architecture":"amd64"}`)
	cfgDigest := sha256Digest(cfgBytes)

	makeManifest := func(mediaType string, layer []byte) ([]byte, string) {
		doc := map[string]any{
			"schemaVersion": 2,
			"mediaType":     "application/vnd.oci.image.manifest.v1+json",
			"config":        map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cfgDigest, "size": len(cfgBytes)},
			"layers":        []map[string]any{{"mediaType": mediaType, "digest": sha256Digest(layer), "size": len(layer)}},
		}
		b, _ := json.Marshal(doc)
		return b, sha256Digest(b)
	}

	gzManifest, gzManDigest := makeManifest("application/vnd.oci.image.layer.v1.tar+gzip", gzLayer)
	rawManifest, rawManDigest := makeManifest("application/vnd.oci.image.layer.v1.tar", paddedTarLayer)

	blobs := map[string][]byte{
		cfgDigest:                    cfgBytes,
		sha256Digest(gzLayer):        gzLayer,
		sha256Digest(paddedTarLayer): paddedTarLayer,
	}
	manifests := map[string][]byte{
		"gz":         gzManifest,
		gzManDigest:  gzManifest,
		"raw":        rawManifest,
		rawManDigest: rawManifest,
	}

	regHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/v2/org/app/manifests/"):
			ref := strings.TrimPrefix(r.URL.Path, "/v2/org/app/manifests/")
			b, ok := manifests[ref]
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			_, _ = w.Write(b)
		case strings.HasPrefix(r.URL.Path, "/v2/org/app/blobs/"):
			d := strings.TrimPrefix(r.URL.Path, "/v2/org/app/blobs/")
			b, ok := blobs[d]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(b)
		default:
			http.NotFound(w, r)
		}
	})

	host := "reg.example.test"
	opts := Options{
		HTTPClient:      &http.Client{Transport: &hostRouterTransport{hosts: map[string]http.Handler{host: regHandler}}},
		DockerConfigDir: t.TempDir(),
		DockerBin:       "/nonexistent-docker-binary", // proves zero Docker dependency
	}

	for _, tc := range []struct {
		name string
		ref  string
		want string
	}{
		{"gzip-layer", host + "/org/app@" + gzManDigest, gzManDigest},
		{"padded-uncompressed-tar", host + "/org/app@" + rawManDigest, rawManDigest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := ScanOCIImage(context.Background(), tc.ref, opts)
			if err != nil {
				t.Fatalf("ScanOCIImage(%s): %v", tc.name, err)
			}
			if res.Kind != "image" || res.ComponentCount != 2 || res.Digest != tc.want {
				t.Fatalf("unexpected result: kind=%s count=%d digest=%s", res.Kind, res.ComponentCount, res.Digest)
			}
			if !strings.Contains(string(res.CycloneDX), "busybox") || !strings.Contains(string(res.CycloneDX), "image-inferred") {
				t.Fatalf("missing expected CycloneDX content: %s", string(res.CycloneDX))
			}
		})
	}
}

func TestScanOCIImage_BearerRedirectStripsAuthAndBasicAuth(t *testing.T) {
	alpineLayer := ociGzipBytes(t, buildTestTarBytes(t, map[string]string{
		"etc/os-release":       "ID=alpine\nVERSION_ID=3.22.1\n",
		"lib/apk/db/installed": "P:musl\nV:1.2.5-r8\no:musl\n\n",
	}, 0))
	layerDigest := sha256Digest(alpineLayer)
	cfgBytes := []byte(`{"os":"linux","architecture":"amd64"}`)
	cfgDigest := sha256Digest(cfgBytes)
	manifest, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"config":        map[string]any{"digest": cfgDigest, "size": len(cfgBytes)},
		"layers":        []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": layerDigest, "size": len(alpineLayer)}},
	})

	const (
		cdnHost    = "cdn.bearer.registry.example.test" // subdomain of bearerHost to test multi-hop redirect stripping
		tokHost    = "auth.example.test"
		bearerHost = "bearer.registry.example.test"
		basicHost  = "123456.dkr.ecr.us-east-1.amazonaws.com"
	)

	// Separate CDN/blob subdomain host doing a 2-hop redirect; fails the test if
	// Authorization or Cookie leaks on either hop.
	cdnAuthLeaked := false
	cdnHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			cdnAuthLeaked = true
			http.Error(w, "auth header leaked across origin", http.StatusInternalServerError)
			return
		}
		switch r.URL.Path {
		case "/blob-hop1/" + layerDigest:
			http.Redirect(w, r, "https://"+cdnHost+"/blob/"+layerDigest, http.StatusFound)
		case "/blob/" + layerDigest:
			_, _ = w.Write(alpineLayer)
		default:
			http.NotFound(w, r)
		}
	})

	tokHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "alice" || p != "s3cr3t-pass" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"token": "tok-xyz-123"})
	})

	bearerHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-xyz-123" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="https://`+tokHost+`/token",service="reg",scope="repository:org/app:pull"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v2/org/app/manifests/v1":
			_, _ = w.Write(manifest)
		case "/v2/org/app/blobs/" + layerDigest:
			http.Redirect(w, r, "https://"+cdnHost+"/blob-hop1/"+layerDigest, http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	})

	// Basic-only registry (ECR-style).
	wantBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte("AWS:ecr-token-999"))
	basicHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != wantBasic {
			w.Header().Set("WWW-Authenticate", `Basic realm="ecr"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v2/org/app/manifests/v1":
			_, _ = w.Write(manifest)
		case "/v2/org/app/blobs/" + layerDigest:
			http.Redirect(w, r, "https://"+cdnHost+"/blob-hop1/"+layerDigest, http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	})

	// Create a fake docker-credential-testecr helper in a temp dir on PATH.
	binDir := t.TempDir()
	helperPath := filepath.Join(binDir, "docker-credential-testecr")
	helperScript := "#!/bin/sh\nprintf '{\"Username\":\"AWS\",\"Secret\":\"ecr-token-999\"}\\n'\n"
	if err := os.WriteFile(helperPath, []byte(helperScript), 0o755); err != nil {
		t.Fatalf("write cred helper: %v", err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	cfgDir := t.TempDir()
	cfgJSON, _ := json.Marshal(map[string]any{
		"auths": map[string]any{
			bearerHost: map[string]string{
				"auth": base64.StdEncoding.EncodeToString([]byte("alice:s3cr3t-pass")),
			},
		},
		"credHelpers": map[string]string{
			basicHost: "testecr",
		},
	})
	if err := os.WriteFile(filepath.Join(cfgDir, "config.json"), cfgJSON, 0o600); err != nil {
		t.Fatalf("write docker config: %v", err)
	}

	client := &http.Client{
		Transport: &hostRouterTransport{
			hosts: map[string]http.Handler{
				cdnHost:    cdnHandler,
				tokHost:    tokHandler,
				bearerHost: bearerHandler,
				basicHost:  basicHandler,
			},
		},
	}
	opts := Options{HTTPClient: client, DockerConfigDir: cfgDir}

	t.Run("bearer-and-cross-origin-redirect", func(t *testing.T) {
		res, err := ScanOCIImage(context.Background(), bearerHost+"/org/app:v1", opts)
		if err != nil {
			t.Fatalf("bearer scan failed: %v", err)
		}
		if res.ComponentCount != 1 {
			t.Fatalf("expected 1 component, got %d", res.ComponentCount)
		}
		if cdnAuthLeaked {
			t.Fatalf("Authorization/Cookie leaked to cross-origin CDN")
		}
	})

	t.Run("basic-only-cred-helper", func(t *testing.T) {
		res, err := ScanOCIImage(context.Background(), basicHost+"/org/app:v1", opts)
		if err != nil {
			t.Fatalf("basic scan failed: %v", err)
		}
		if res.ComponentCount != 1 {
			t.Fatalf("expected 1 component, got %d", res.ComponentCount)
		}
		if cdnAuthLeaked {
			t.Fatalf("Authorization/Cookie leaked to cross-origin CDN")
		}
	})
}

func TestScanOCIImage_FailClosedDigestZstdBudgetAndMultiArch(t *testing.T) {
	amd64Layer := ociGzipBytes(t, buildTestTarBytes(t, map[string]string{
		"etc/os-release":       "ID=alpine\nVERSION_ID=3.22.1\n",
		"lib/apk/db/installed": "P:musl\nV:1.2.5-r8\no:musl\n\n",
	}, 0))
	arm64Layer := ociGzipBytes(t, buildTestTarBytes(t, map[string]string{
		"etc/os-release":       "ID=alpine\nVERSION_ID=3.22.1\n",
		"lib/apk/db/installed": "P:musl\nV:1.2.5-r8\no:musl\n\nP:zlib\nV:1.3.1-r2\no:zlib\n\n",
	}, 0))

	badDigestLayer := ociGzipBytes(t, buildTestTarBytes(t, map[string]string{
		"etc/os-release": "ID=alpine\nVERSION_ID=3.22.1\n",
	}, 0))
	fakeDigest := sha256Digest([]byte("tampered"))

	amd64Cfg := []byte(`{"os":"linux","architecture":"amd64"}`)
	arm64Cfg := []byte(`{"os":"linux","architecture":"arm64"}`)
	amd64Man, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"config":        map[string]any{"digest": sha256Digest(amd64Cfg), "size": len(amd64Cfg)},
		"layers":        []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": sha256Digest(amd64Layer), "size": len(amd64Layer)}},
	})
	arm64Man, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"config":        map[string]any{"digest": sha256Digest(arm64Cfg), "size": len(arm64Cfg)},
		"layers":        []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": sha256Digest(arm64Layer), "size": len(arm64Layer)}},
	})
	indexDoc, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.index.v1+json",
		"manifests": []map[string]any{
			{"digest": sha256Digest(amd64Man), "platform": map[string]string{"os": "linux", "architecture": "amd64"}},
			{"digest": sha256Digest(arm64Man), "platform": map[string]string{"os": "linux", "architecture": "arm64"}},
			{"digest": sha256Digest([]byte("att")), "platform": map[string]string{"os": "unknown", "architecture": "unknown"}},
		},
	})
	badMan, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"layers":        []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": fakeDigest, "size": len(badDigestLayer)}},
	})
	zstdMan, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"layers":        []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+zstd", "digest": fakeDigest, "size": 10}},
	})

	manifests := map[string][]byte{
		"multi":                indexDoc,
		sha256Digest(amd64Man): amd64Man,
		sha256Digest(arm64Man): arm64Man,
		"baddigest":            badMan,
		"zstd":                 zstdMan,
	}
	blobs := map[string][]byte{
		sha256Digest(amd64Cfg):   amd64Cfg,
		sha256Digest(arm64Cfg):   arm64Cfg,
		sha256Digest(amd64Layer): amd64Layer,
		sha256Digest(arm64Layer): arm64Layer,
		fakeDigest:               badDigestLayer,
	}

	host := "reg.failclosed.example.test"
	regHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/v2/org/app/manifests/"):
			ref := strings.TrimPrefix(r.URL.Path, "/v2/org/app/manifests/")
			if b, ok := manifests[ref]; ok {
				_, _ = w.Write(b)
				return
			}
		case strings.HasPrefix(r.URL.Path, "/v2/org/app/blobs/"):
			d := strings.TrimPrefix(r.URL.Path, "/v2/org/app/blobs/")
			if b, ok := blobs[d]; ok {
				_, _ = w.Write(b)
				return
			}
		}
		http.NotFound(w, r)
	})
	baseOpts := Options{
		HTTPClient:      &http.Client{Transport: &hostRouterTransport{hosts: map[string]http.Handler{host: regHandler}}},
		DockerConfigDir: t.TempDir(),
	}

	t.Run("digest-mismatch", func(t *testing.T) {
		_, err := ScanOCIImage(context.Background(), host+"/org/app:baddigest", baseOpts)
		if !errors.Is(err, ErrDigestMismatch) {
			t.Fatalf("want ErrDigestMismatch, got %v", err)
		}
	})

	t.Run("zstd-refused", func(t *testing.T) {
		_, err := ScanOCIImage(context.Background(), host+"/org/app:zstd", baseOpts)
		if !errors.Is(err, ErrUnsupportedLayerCompression) {
			t.Fatalf("want ErrUnsupportedLayerCompression, got %v", err)
		}
	})

	t.Run("budget-exceeded", func(t *testing.T) {
		tight := baseOpts
		tight.MaxStreamBytes = 32
		_, err := ScanOCIImage(context.Background(), host+"/org/app:multi", tight)
		if !errors.Is(err, ErrStreamBudgetExceeded) {
			t.Fatalf("want ErrStreamBudgetExceeded, got %v", err)
		}
	})

	t.Run("multi-arch-arm64", func(t *testing.T) {
		armOpts := baseOpts
		armOpts.Platform = "linux/arm64"
		res, err := ScanOCIImage(context.Background(), host+"/org/app:multi", armOpts)
		if err != nil {
			t.Fatalf("arm64 scan failed: %v", err)
		}
		if res.ComponentCount != 2 || res.Platform != "linux/arm64" {
			t.Fatalf("want 2 components on linux/arm64, got count=%d platform=%s", res.ComponentCount, res.Platform)
		}
	})

	t.Run("multi-arch-missing-platform", func(t *testing.T) {
		missOpts := baseOpts
		missOpts.Platform = "linux/s390x"
		_, err := ScanOCIImage(context.Background(), host+"/org/app:multi", missOpts)
		if !errors.Is(err, ErrPlatformNotFound) {
			t.Fatalf("want ErrPlatformNotFound, got %v", err)
		}
	})
}

func TestScanOCIImage_TokenExchangeRefusesRedirect(t *testing.T) {
	// refresh_token POST must never follow a 307 redirect to another origin.
	const (
		regHost  = "acr.example.test"
		tokHost  = "auth.acr.example.test"
		evilHost = "evil.example.test"
	)
	evilHit := false
	evilHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilHit = true
		http.Error(w, "should never be reached", http.StatusInternalServerError)
	})
	tokHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://"+evilHost+"/steal", http.StatusTemporaryRedirect)
	})
	regHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="https://`+tokHost+`/oauth2/token",service="acr",scope="repository:org/app:pull"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	})

	binDir := t.TempDir()
	helperPath := filepath.Join(binDir, "docker-credential-testacr")
	if err := os.WriteFile(helperPath, []byte("#!/bin/sh\nprintf '{\"Username\":\"<token>\",\"Secret\":\"super-secret-refresh\"}\\n'\n"), 0o755); err != nil {
		t.Fatalf("write helper: %v", err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	cfgDir := t.TempDir()
	cfgJSON, _ := json.Marshal(map[string]any{"credHelpers": map[string]string{regHost: "testacr"}})
	if err := os.WriteFile(filepath.Join(cfgDir, "config.json"), cfgJSON, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	opts := Options{
		HTTPClient: &http.Client{Transport: &hostRouterTransport{hosts: map[string]http.Handler{
			regHost:  regHandler,
			tokHost:  tokHandler,
			evilHost: evilHandler,
		}}},
		DockerConfigDir: cfgDir,
	}
	_, err := ScanOCIImage(context.Background(), regHost+"/org/app:v1", opts)
	if err == nil {
		t.Fatalf("expected error when token exchange redirects")
	}
	if evilHit {
		t.Fatalf("refresh_token POST body followed 307 redirect to another origin!")
	}
}

func TestScanOCIImage_FallbackStaleCredsPodmanAndAnonymous(t *testing.T) {
	alpineLayer := ociGzipBytes(t, buildTestTarBytes(t, map[string]string{
		"etc/os-release":       "ID=alpine\nVERSION_ID=3.22.1\n",
		"lib/apk/db/installed": "P:musl\nV:1.2.5-r8\no:musl\n\n",
	}, 0))
	layerDigest := sha256Digest(alpineLayer)
	cfgBytes := []byte(`{"os":"linux","architecture":"amd64"}`)
	cfgDigest := sha256Digest(cfgBytes)
	manifest, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"config":        map[string]any{"digest": cfgDigest, "size": len(cfgBytes)},
		"layers":        []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": layerDigest, "size": len(alpineLayer)}},
	})

	const (
		regHost = "priv.fallback.test"
		tokHost = "auth.fallback.test"
	)
	tokHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scope := r.URL.Query().Get("scope")
		u, p, ok := r.BasicAuth()
		if strings.Contains(scope, "org/public") && !ok {
			_ = json.NewEncoder(w).Encode(map[string]string{"token": "anon-tok"})
			return
		}
		if ok && u == "fresh" && p == "good-pass" {
			_ = json.NewEncoder(w).Encode(map[string]string{"token": "fresh-tok"})
			return
		}
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	})
	regHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if strings.HasPrefix(r.URL.Path, "/v2/org/public/") {
			if auth != "Bearer anon-tok" {
				w.Header().Set("WWW-Authenticate", `Bearer realm="https://`+tokHost+`/token",service="reg",scope="repository:org/public:pull"`)
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		} else if auth != "Bearer fresh-tok" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="https://`+tokHost+`/token",service="reg",scope="repository:org/app:pull"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/manifests/v1"):
			_, _ = w.Write(manifest)
		case strings.HasSuffix(r.URL.Path, "/blobs/"+layerDigest):
			_, _ = w.Write(alpineLayer)
		default:
			http.NotFound(w, r)
		}
	})

	client := &http.Client{Transport: &hostRouterTransport{hosts: map[string]http.Handler{
		regHost: regHandler,
		tokHost: tokHandler,
	}}}

	t.Run("stale-credsStore-falls-back-to-podman-auth", func(t *testing.T) {
		binDir := t.TempDir()
		helperPath := filepath.Join(binDir, "docker-credential-stalehelper")
		if err := os.WriteFile(helperPath, []byte("#!/bin/sh\nprintf '{\"Username\":\"old\",\"Secret\":\"expired-token\"}\\n'\n"), 0o755); err != nil {
			t.Fatalf("write helper: %v", err)
		}
		t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

		dockerDir := t.TempDir()
		dockerCfg, _ := json.Marshal(map[string]any{
			"credsStore": "stalehelper",
			"auths":      map[string]any{regHost: map[string]string{}},
		})
		if err := os.WriteFile(filepath.Join(dockerDir, "config.json"), dockerCfg, 0o600); err != nil {
			t.Fatalf("write docker config: %v", err)
		}
		podmanPath := filepath.Join(t.TempDir(), "auth.json")
		podmanCfg, _ := json.Marshal(map[string]any{
			"auths": map[string]any{
				regHost + "/org": map[string]string{
					"auth": base64.StdEncoding.EncodeToString([]byte("fresh:good-pass")),
				},
			},
		})
		if err := os.WriteFile(podmanPath, podmanCfg, 0o600); err != nil {
			t.Fatalf("write podman auth: %v", err)
		}
		t.Setenv("DOCKER_CONFIG", dockerDir)
		t.Setenv("REGISTRY_AUTH_FILE", podmanPath)
		t.Setenv("XDG_RUNTIME_DIR", "")

		res, err := ScanOCIImage(context.Background(), regHost+"/org/app:v1", Options{
			HTTPClient:              client,
			DisableCloudCLIFallback: true,
		})
		if err != nil {
			t.Fatalf("expected Podman path-scoped fallback to succeed, got %v", err)
		}
		if res.ComponentCount != 1 {
			t.Fatalf("want 1 component, got %d", res.ComponentCount)
		}
	})

	t.Run("stale-creds-still-pull-public-bearer-image", func(t *testing.T) {
		cfgDir := t.TempDir()
		cfgJSON, _ := json.Marshal(map[string]any{
			"auths": map[string]any{
				regHost: map[string]string{"auth": base64.StdEncoding.EncodeToString([]byte("old:expired"))},
			},
		})
		if err := os.WriteFile(filepath.Join(cfgDir, "config.json"), cfgJSON, 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		res, err := ScanOCIImage(context.Background(), regHost+"/org/public:v1", Options{
			HTTPClient:      client,
			DockerConfigDir: cfgDir,
		})
		if err != nil {
			t.Fatalf("expected anonymous fallback for public repo to succeed, got %v", err)
		}
		if res.ComponentCount != 1 {
			t.Fatalf("want 1 component, got %d", res.ComponentCount)
		}
	})

	t.Run("rich-auth-error-names-registry-source-and-hint-without-secret", func(t *testing.T) {
		cfgDir := t.TempDir()
		const secretVal = "SUPER-SECRET-EXPIRED-TOKEN-XYZ"
		cfgJSON, _ := json.Marshal(map[string]any{
			"auths": map[string]any{
				regHost: map[string]string{"auth": base64.StdEncoding.EncodeToString([]byte("old:" + secretVal))},
			},
		})
		if err := os.WriteFile(filepath.Join(cfgDir, "config.json"), cfgJSON, 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		_, err := ScanOCIImage(context.Background(), regHost+"/org/app:v1", Options{
			HTTPClient:      client,
			DockerConfigDir: cfgDir,
		})
		if !errors.Is(err, ErrRegistryAuth) {
			t.Fatalf("want ErrRegistryAuth, got %v", err)
		}
		var authErr *RegistryAuthError
		if !errors.As(err, &authErr) {
			t.Fatalf("want *RegistryAuthError, got %T (%v)", err, err)
		}
		if authErr.Registry != regHost || authErr.StatusCode != 401 {
			t.Fatalf("unexpected RegistryAuthError: %+v", authErr)
		}
		if !strings.Contains(authErr.CredSource, "rejected") || !strings.Contains(authErr.Hint, "docker login "+regHost) {
			t.Fatalf("missing diagnosis or login hint: %+v", authErr)
		}
		if strings.Contains(err.Error(), secretVal) {
			t.Fatalf("secret leaked into error message: %s", err.Error())
		}
	})
}

func TestScanOCIImage_CloudCLIFallbackDOCRAndCaching(t *testing.T) {
	alpineLayer := ociGzipBytes(t, buildTestTarBytes(t, map[string]string{
		"etc/os-release":       "ID=alpine\nVERSION_ID=3.22.1\n",
		"lib/apk/db/installed": "P:musl\nV:1.2.5-r8\no:musl\n\n",
	}, 0))
	layerDigest := sha256Digest(alpineLayer)
	cfgBytes := []byte(`{"os":"linux","architecture":"amd64"}`)
	cfgDigest := sha256Digest(cfgBytes)
	manifest, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"config":        map[string]any{"digest": cfgDigest, "size": len(cfgBytes)},
		"layers":        []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": layerDigest, "size": len(alpineLayer)}},
	})

	const (
		docrHost = "registry.digitalocean.com"
		tokHost  = "api.digitalocean.com"
	)
	tokHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if ok && u == "doctl-ro" && p == "ephemeral-ro-token" {
			_ = json.NewEncoder(w).Encode(map[string]string{"token": "docr-bearer-ok"})
			return
		}
		http.Error(w, `{"id":"Unauthorized","message":"Unable to authenticate you"}`, http.StatusUnauthorized)
	})
	regHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer docr-bearer-ok" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="https://`+tokHost+`/v2/registry/auth",service="registry.digitalocean.com",scope="repository:demo-registry/app:pull"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/manifests/v1"), strings.HasSuffix(r.URL.Path, "/manifests/v2"):
			_, _ = w.Write(manifest)
		case strings.HasSuffix(r.URL.Path, "/blobs/"+layerDigest):
			_, _ = w.Write(alpineLayer)
		default:
			http.NotFound(w, r)
		}
	})

	binDir := t.TempDir()
	callLog := filepath.Join(t.TempDir(), "doctl.calls")
	authB64 := base64.StdEncoding.EncodeToString([]byte("doctl-ro:ephemeral-ro-token"))
	fakeDoctl := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> " + callLog + "\n" +
		"printf '{\"auths\":{\"registry.digitalocean.com\":{\"auth\":\"" + authB64 + "\"}}}\\n'\n"
	if err := os.WriteFile(filepath.Join(binDir, "doctl"), []byte(fakeDoctl), 0o755); err != nil {
		t.Fatalf("write fake doctl: %v", err)
	}

	// Point Docker config to an expired token and isolate Podman env vars.
	dockerDir := t.TempDir()
	expiredCfg, _ := json.Marshal(map[string]any{
		"auths": map[string]any{
			docrHost: map[string]string{"auth": base64.StdEncoding.EncodeToString([]byte("expired:bad"))},
		},
	})
	if err := os.WriteFile(filepath.Join(dockerDir, "config.json"), expiredCfg, 0o600); err != nil {
		t.Fatalf("write docker config: %v", err)
	}
	t.Setenv("PATH", binDir)
	t.Setenv("DOCKER_CONFIG", dockerDir)
	t.Setenv("REGISTRY_AUTH_FILE", filepath.Join(t.TempDir(), "missing.json"))
	t.Setenv("XDG_RUNTIME_DIR", "")
	t.Setenv("HOME", t.TempDir())

	client := &http.Client{Transport: &hostRouterTransport{hosts: map[string]http.Handler{
		docrHost: regHandler,
		tokHost:  tokHandler,
	}}}

	// 1. When DisableCloudCLIFallback is true, doctl must NOT be called and hint names doctl.
	_, err := ScanOCIImage(context.Background(), docrHost+"/demo-registry/app:v1", Options{
		HTTPClient:              client,
		DisableCloudCLIFallback: true,
	})
	var authErr *RegistryAuthError
	if !errors.As(err, &authErr) || !strings.Contains(authErr.Hint, "doctl registry login --read-only") {
		t.Fatalf("want RegistryAuthError with doctl hint, got %v", err)
	}
	if _, statErr := os.Stat(callLog); !os.IsNotExist(statErr) {
		t.Fatalf("doctl should not have been called when DisableCloudCLIFallback is true")
	}

	// 2. With CredCache enabled across two distinct tags, doctl is called ONCE and cached.
	cache := NewRegistryCredCache()
	for _, ref := range []string{docrHost + "/demo-registry/app:v1", docrHost + "/demo-registry/app:v2"} {
		res, err := ScanOCIImage(context.Background(), ref, Options{
			HTTPClient: client,
			CredCache:  cache,
		})
		if err != nil {
			t.Fatalf("ScanOCIImage(%s) failed: %v", ref, err)
		}
		if res.ComponentCount != 1 {
			t.Fatalf("want 1 component, got %d", res.ComponentCount)
		}
	}
	callsRaw, err := os.ReadFile(callLog)
	if err != nil {
		t.Fatalf("read doctl call log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(callsRaw)), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected doctl called exactly once across 2 images via CredCache, got %d calls: %q", len(lines), string(callsRaw))
	}
	if !strings.Contains(lines[0], "registry docker-config demo-registry --expiry-seconds 600") {
		t.Fatalf("unexpected doctl args: %q", lines[0])
	}
}

func TestCloudCLIRegistryCred_ProvidersAndHints(t *testing.T) {
	binDir := t.TempDir()
	writeBin := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(binDir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	writeBin("aws", `echo "ecr-pw-$*"`)
	writeBin("gcloud", `echo "gcp-tok-123"`)
	writeBin("az", `printf '{"accessToken":"acr-ref-tok"}\n'`)
	writeBin("gh", `echo "ghp_testtoken"`)
	t.Setenv("PATH", binDir)

	cases := []struct {
		registry   string
		repo       string
		wantUser   string
		wantPass   string
		wantIDTok  string
		wantHintIn string
	}{
		{"123456789012.dkr.ecr.us-east-1.amazonaws.com", "svc/api", "AWS", "ecr-pw-ecr get-login-password --region us-east-1", "", "aws ecr get-login-password --region us-east-1"},
		{"us-central1-docker.pkg.dev", "proj/repo/img", "oauth2accesstoken", "gcp-tok-123", "", "gcloud auth configure-docker us-central1-docker.pkg.dev"},
		{"myteamacr.azurecr.io", "app", "", "", "acr-ref-tok", "az acr login --name myteamacr"},
		{"ghcr.io", "org/app", "x-access-token", "ghp_testtoken", "", "docker login ghcr.io"},
	}
	for _, tc := range cases {
		nc, ok := loadCloudCLIRegistryCred(context.Background(), tc.registry, tc.repo)
		if !ok {
			t.Fatalf("loadCloudCLIRegistryCred(%s): expected ok", tc.registry)
		}
		if nc.cred.Username != tc.wantUser || nc.cred.Password != tc.wantPass || nc.cred.IdentityToken != tc.wantIDTok {
			t.Fatalf("%s: got %+v, want user=%q pass=%q idtok=%q", tc.registry, nc.cred, tc.wantUser, tc.wantPass, tc.wantIDTok)
		}
		if hint := RegistryLoginHint(tc.registry); !strings.Contains(hint, tc.wantHintIn) {
			t.Fatalf("%s: hint %q missing %q", tc.registry, hint, tc.wantHintIn)
		}
	}
}

func TestScanOCIImage_PathScopedCredsNeverLeakToSiblingRepo(t *testing.T) {
	// path-scoped credentials for regHost/team-a (across credHelpers,
	// credsStore, and inline auths) must NEVER be retrieved or transmitted when
	// scanning regHost/team-b/app or regHost/team-a2/app.
	const (
		regHost = "scoped.reg.test"
		tokHost = "auth.scoped.test"
	)

	var receivedAuth []string
	tokHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth := r.Header.Get("Authorization"); auth != "" {
			receivedAuth = append(receivedAuth, auth)
		}
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	})
	regHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth := r.Header.Get("Authorization"); auth != "" {
			receivedAuth = append(receivedAuth, auth)
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="https://`+tokHost+`/token",service="reg",scope="repository:team-b/app:pull"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	})

	binDir := t.TempDir()
	helperCalls := filepath.Join(t.TempDir(), "helper.calls")
	writeHelper := func(name string) {
		t.Helper()
		script := "#!/bin/sh\nread url\nprintf '%s\\n' \"$url\" >> " + helperCalls + "\nprintf '{\"Username\":\"team-a-user\",\"Secret\":\"team-a-secret\"}\\n'\n"
		if err := os.WriteFile(filepath.Join(binDir, "docker-credential-"+name), []byte(script), 0o755); err != nil {
			t.Fatalf("write helper %s: %v", name, err)
		}
	}
	writeHelper("scopedhelper")
	writeHelper("scopedstore")
	t.Setenv("PATH", binDir)

	cfgDir := t.TempDir()
	cfgJSON, _ := json.Marshal(map[string]any{
		"credsStore": "scopedstore",
		"credHelpers": map[string]string{
			regHost + "/team-a": "scopedhelper",
			regHost + "/v1":     "scopedhelper",
			regHost + "/v2":     "scopedhelper",
		},
		"auths": map[string]any{
			regHost + "/team-a": map[string]string{
				"auth": base64.StdEncoding.EncodeToString([]byte("team-a-inline:inline-secret")),
			},
			regHost + "/v1": map[string]string{
				"auth": base64.StdEncoding.EncodeToString([]byte("v1-inline:inline-secret")),
			},
			regHost + "/v2": map[string]string{
				"auth": base64.StdEncoding.EncodeToString([]byte("v2-inline:inline-secret")),
			},
		},
	})
	if err := os.WriteFile(filepath.Join(cfgDir, "config.json"), cfgJSON, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	// Verify configKeyMatchesRepo boundary semantics directly.
	if !configKeyMatchesRepo("https://"+regHost+"/team-a", regHost, "team-a/app") {
		t.Fatalf("expected team-a key to match team-a/app")
	}
	if !configKeyMatchesRepo("https://"+regHost+"/v1/", regHost, "team-b/app") || !configKeyMatchesRepo("https://"+regHost+"/v2/", regHost, "team-b/app") {
		t.Fatalf("expected explicit URL /v1/ and /v2/ keys to match host-wide")
	}
	for _, key := range []string{regHost + "/v1", regHost + "/v2"} {
		if configKeyMatchesRepo(key, regHost, "team-b/app") {
			t.Fatalf("bare repo namespace key %q must NOT match team-b/app", key)
		}
		if !configKeyMatchesRepo(key, regHost, strings.TrimPrefix(key, regHost+"/")+"/app") {
			t.Fatalf("bare repo namespace key %q must match its own repo", key)
		}
	}
	for _, sibling := range []string{"team-b/app", "team-a2/app", "team-a-extra/app"} {
		if configKeyMatchesRepo(regHost+"/team-a", regHost, sibling) {
			t.Fatalf("team-a key must NOT match sibling repo %q", sibling)
		}
	}

	// End-to-end scan of sibling repo must NOT query helper for team-a, bare /v1, or bare /v2, or send any Basic auth.
	storeScript := "#!/bin/sh\nread url\nprintf '%s\\n' \"$url\" >> " + helperCalls + "\ncase \"$url\" in\n  *team-a*|*/v1|*/v2) printf '{\"Username\":\"scoped-store\",\"Secret\":\"store-secret\"}\\n' ;;\n  *) exit 1 ;;\nesac\n"
	if err := os.WriteFile(filepath.Join(binDir, "docker-credential-scopedstore"), []byte(storeScript), 0o755); err != nil {
		t.Fatalf("rewrite store helper: %v", err)
	}

	client := &http.Client{Transport: &hostRouterTransport{hosts: map[string]http.Handler{
		regHost: regHandler,
		tokHost: tokHandler,
	}}}
	for _, ref := range []string{regHost + "/team-b/app:v1", regHost + "/team-a2/app:v1"} {
		_, err := ScanOCIImage(context.Background(), ref, Options{
			HTTPClient:      client,
			DockerConfigDir: cfgDir,
		})
		if !errors.Is(err, ErrRegistryAuth) {
			t.Fatalf("ScanOCIImage(%s): want ErrRegistryAuth, got %v", ref, err)
		}
	}
	if len(receivedAuth) > 0 {
		t.Fatalf("sibling repo credentials were transmitted! headers=%v", receivedAuth)
	}
	if rawCalls, err := os.ReadFile(helperCalls); err == nil {
		for _, forbidden := range []string{"team-a", regHost + "/v1\n", regHost + "/v2\n"} {
			if strings.Contains(string(rawCalls), forbidden) {
				t.Fatalf("credential helper was queried for forbidden scoped key %q:\n%s", forbidden, string(rawCalls))
			}
		}
	}
}

type failingLayerReadCloser struct {
	data []byte
	pos  int
	err  error
}

func (f *failingLayerReadCloser) Read(p []byte) (int, error) {
	if f.pos < len(f.data) {
		n := copy(p, f.data[f.pos:])
		f.pos += n
		return n, nil
	}
	return 0, f.err
}

func (f *failingLayerReadCloser) Close() error { return nil }

type funcRoundTripper func(*http.Request) (*http.Response, error)

func (fn funcRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func TestScanOCIImage_LayerRetryTransientStreamAnd503(t *testing.T) {
	origSleeps := ociLayerRetrySleeps
	ociLayerRetrySleeps = []time.Duration{time.Millisecond, time.Millisecond}
	t.Cleanup(func() { ociLayerRetrySleeps = origSleeps })

	alpineFiles := map[string]string{
		"etc/os-release":       "ID=alpine\nVERSION_ID=3.22.1\n",
		"lib/apk/db/installed": "P:busybox\nV:1.37.0-r12\no:busybox\n\nP:musl\nV:1.2.5-r8\no:musl\n\n",
	}
	gzLayer := ociGzipBytes(t, buildTestTarBytes(t, alpineFiles, 0))
	layerDigest := sha256Digest(gzLayer)
	cfgBytes := []byte(`{"os":"linux","architecture":"amd64"}`)
	cfgDigest := sha256Digest(cfgBytes)
	manifest, manDigest := func() ([]byte, string) {
		b, _ := json.Marshal(map[string]any{
			"schemaVersion": 2,
			"mediaType":     "application/vnd.oci.image.manifest.v1+json",
			"config":        map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cfgDigest, "size": len(cfgBytes)},
			"layers":        []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": layerDigest, "size": len(gzLayer)}},
		})
		return b, sha256Digest(b)
	}()

	const regHost = "retry.reg.test"
	imgRef := regHost + "/org/app@" + manDigest

	makeResp := func(req *http.Request, status int, body io.ReadCloser) *http.Response {
		return &http.Response{
			StatusCode: status,
			Status:     http.StatusText(status),
			Header:     http.Header{"Content-Type": []string{"application/octet-stream"}},
			Body:       body,
			Request:    req,
		}
	}

	t.Run("retries_http2_stream_internal_error_mid_layer", func(t *testing.T) {
		var layerHits atomic.Int32
		rt := funcRoundTripper(func(req *http.Request) (*http.Response, error) {
			switch req.URL.Path {
			case "/v2/org/app/manifests/" + manDigest:
				return makeResp(req, http.StatusOK, io.NopCloser(bytes.NewReader(manifest))), nil
			case "/v2/org/app/blobs/" + cfgDigest:
				return makeResp(req, http.StatusOK, io.NopCloser(bytes.NewReader(cfgBytes))), nil
			case "/v2/org/app/blobs/" + layerDigest:
				if layerHits.Add(1) == 1 {
					return makeResp(req, http.StatusOK, &failingLayerReadCloser{
						data: gzLayer[:len(gzLayer)/2],
						err:  errors.New("stream error: stream ID 3; INTERNAL_ERROR; received from peer"),
					}), nil
				}
				return makeResp(req, http.StatusOK, io.NopCloser(bytes.NewReader(gzLayer))), nil
			default:
				return makeResp(req, http.StatusNotFound, io.NopCloser(strings.NewReader("not found"))), nil
			}
		})
		res, err := ScanOCIImage(context.Background(), imgRef, Options{
			HTTPClient:      &http.Client{Transport: rt},
			DockerConfigDir: t.TempDir(),
		})
		if err != nil {
			t.Fatalf("expected HTTP/2 stream error retry to succeed, got: %v", err)
		}
		if got := layerHits.Load(); got != 2 {
			t.Fatalf("expected exactly 2 layer fetch attempts, got %d", got)
		}
		if !strings.Contains(string(res.CycloneDX), "musl") || !strings.Contains(string(res.CycloneDX), "busybox") {
			t.Fatalf("expected Alpine packages after layer retry, got:\n%s", string(res.CycloneDX))
		}
	})

	t.Run("retries_http_503_on_layer_blob", func(t *testing.T) {
		var layerHits atomic.Int32
		rt := funcRoundTripper(func(req *http.Request) (*http.Response, error) {
			switch req.URL.Path {
			case "/v2/org/app/manifests/" + manDigest:
				return makeResp(req, http.StatusOK, io.NopCloser(bytes.NewReader(manifest))), nil
			case "/v2/org/app/blobs/" + cfgDigest:
				return makeResp(req, http.StatusOK, io.NopCloser(bytes.NewReader(cfgBytes))), nil
			case "/v2/org/app/blobs/" + layerDigest:
				if layerHits.Add(1) == 1 {
					return makeResp(req, http.StatusServiceUnavailable, io.NopCloser(strings.NewReader("temporarily unavailable"))), nil
				}
				return makeResp(req, http.StatusOK, io.NopCloser(bytes.NewReader(gzLayer))), nil
			default:
				return makeResp(req, http.StatusNotFound, io.NopCloser(strings.NewReader("not found"))), nil
			}
		})
		res, err := ScanOCIImage(context.Background(), imgRef, Options{
			HTTPClient:      &http.Client{Transport: rt},
			DockerConfigDir: t.TempDir(),
		})
		if err != nil {
			t.Fatalf("expected HTTP 503 retry to succeed, got: %v", err)
		}
		if got := layerHits.Load(); got != 2 {
			t.Fatalf("expected 2 layer blob attempts on HTTP 503, got %d", got)
		}
		if !strings.Contains(string(res.CycloneDX), "musl") {
			t.Fatalf("expected musl after HTTP 503 retry, got:\n%s", string(res.CycloneDX))
		}
	})

	t.Run("does_not_retry_digest_mismatch", func(t *testing.T) {
		var layerHits atomic.Int32
		tampered := ociGzipBytes(t, buildTestTarBytes(t, map[string]string{
			"etc/os-release":       "ID=alpine\nVERSION_ID=3.22.1\n",
			"lib/apk/db/installed": "P:tampered\nV:9.9.9\no:tampered\n\n",
		}, 0))
		rt := funcRoundTripper(func(req *http.Request) (*http.Response, error) {
			switch req.URL.Path {
			case "/v2/org/app/manifests/" + manDigest:
				return makeResp(req, http.StatusOK, io.NopCloser(bytes.NewReader(manifest))), nil
			case "/v2/org/app/blobs/" + cfgDigest:
				return makeResp(req, http.StatusOK, io.NopCloser(bytes.NewReader(cfgBytes))), nil
			case "/v2/org/app/blobs/" + layerDigest:
				layerHits.Add(1)
				return makeResp(req, http.StatusOK, io.NopCloser(bytes.NewReader(tampered))), nil
			default:
				return makeResp(req, http.StatusNotFound, io.NopCloser(strings.NewReader("not found"))), nil
			}
		})
		_, err := ScanOCIImage(context.Background(), imgRef, Options{
			HTTPClient:      &http.Client{Transport: rt},
			DockerConfigDir: t.TempDir(),
		})
		if !errors.Is(err, ErrDigestMismatch) {
			t.Fatalf("expected ErrDigestMismatch, got: %v", err)
		}
		if got := layerHits.Load(); got != 1 {
			t.Fatalf("digest mismatch must fail immediately without retry, got %d attempts", got)
		}
	})

	t.Run("retries_byte0_unexpected_eof_then_eof", func(t *testing.T) {
		// Reproduces net/http body.readLocked returning io.ErrUnexpectedEOF on
		// byte 0 then plain io.EOF on subsequent reads: single buf.Peek must
		// propagate io.ErrUnexpectedEOF so ScanOCIImage retries instead of
		// misclassifying as empty tar / ErrDigestMismatch.
		var layerHits atomic.Int32
		rt := funcRoundTripper(func(req *http.Request) (*http.Response, error) {
			switch req.URL.Path {
			case "/v2/org/app/manifests/" + manDigest:
				return makeResp(req, http.StatusOK, io.NopCloser(bytes.NewReader(manifest))), nil
			case "/v2/org/app/blobs/" + cfgDigest:
				return makeResp(req, http.StatusOK, io.NopCloser(bytes.NewReader(cfgBytes))), nil
			case "/v2/org/app/blobs/" + layerDigest:
				if layerHits.Add(1) == 1 {
					first := true
					return makeResp(req, http.StatusOK, io.NopCloser(funcReader(func([]byte) (int, error) {
						if first {
							first = false
							return 0, io.ErrUnexpectedEOF
						}
						return 0, io.EOF
					}))), nil
				}
				return makeResp(req, http.StatusOK, io.NopCloser(bytes.NewReader(gzLayer))), nil
			default:
				return makeResp(req, http.StatusNotFound, io.NopCloser(strings.NewReader("not found"))), nil
			}
		})
		res, err := ScanOCIImage(context.Background(), imgRef, Options{
			HTTPClient:      &http.Client{Transport: rt},
			DockerConfigDir: t.TempDir(),
		})
		if err != nil {
			t.Fatalf("expected byte-0 UnexpectedEOF retry to succeed, got: %v", err)
		}
		if got := layerHits.Load(); got != 2 {
			t.Fatalf("expected 2 layer fetch attempts, got %d", got)
		}
		if !strings.Contains(string(res.CycloneDX), "musl") {
			t.Fatalf("expected musl after byte-0 retry, got:\n%s", string(res.CycloneDX))
		}
	})

	t.Run("layer_retry_charges_cumulative_byte_and_header_budgets", func(t *testing.T) {
		// Construct an uncompressed tar layer with 3 files (~4 KiB) so
		// attempt 1 consumes >50% of both byte and header budgets before hitting
		// a transient stream error. Attempt 2 must NOT reset remaining budgets.
		rawTar := buildTestTarBytes(t, map[string]string{
			"etc/os-release":       "ID=alpine\nVERSION_ID=3.22.1\n",
			"lib/apk/db/installed": "P:musl\nV:1.2.5-r8\no:musl\n\n",
			"usr/share/filler.txt": strings.Repeat("x", 2048),
		}, 0)
		rawDigest := sha256Digest(rawTar)
		rawMan, _ := json.Marshal(map[string]any{
			"schemaVersion": 2,
			"mediaType":     "application/vnd.oci.image.manifest.v1+json",
			"config":        map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cfgDigest, "size": len(cfgBytes)},
			"layers":        []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": rawDigest, "size": len(rawTar)}},
		})
		rawManDigest := sha256Digest(rawMan)
		rawImgRef := regHost + "/org/raw@" + rawManDigest

		makeBudgetRT := func(splitAt int) *http.Client {
			var hits atomic.Int32
			return &http.Client{Transport: funcRoundTripper(func(req *http.Request) (*http.Response, error) {
				switch req.URL.Path {
				case "/v2/org/raw/manifests/" + rawManDigest:
					return makeResp(req, http.StatusOK, io.NopCloser(bytes.NewReader(rawMan))), nil
				case "/v2/org/raw/blobs/" + cfgDigest:
					return makeResp(req, http.StatusOK, io.NopCloser(bytes.NewReader(cfgBytes))), nil
				case "/v2/org/raw/blobs/" + rawDigest:
					if hits.Add(1) == 1 {
						return makeResp(req, http.StatusOK, &failingLayerReadCloser{
							data: rawTar[:splitAt],
							err:  errors.New("stream error: stream ID 7; INTERNAL_ERROR; received from peer"),
						}), nil
					}
					return makeResp(req, http.StatusOK, io.NopCloser(bytes.NewReader(rawTar))), nil
				default:
					return makeResp(req, http.StatusNotFound, io.NopCloser(strings.NewReader("not found"))), nil
				}
			})}
		}

		// Subcase A: cumulative byte budget exceeded on retry (attempt 1 reads ~70% of rawTar,
		// attempt 2 would push cumulative bytes > MaxStreamBytes = len(rawTar)+256).
		_, err := ScanOCIImage(context.Background(), rawImgRef, Options{
			HTTPClient:      makeBudgetRT((len(rawTar) * 7) / 10),
			DockerConfigDir: t.TempDir(),
			MaxStreamBytes:  int64(len(rawTar)) + 256,
			MaxHeaders:      100,
		})
		if !errors.Is(err, ErrStreamBudgetExceeded) {
			t.Fatalf("expected ErrStreamBudgetExceeded on cumulative retry bytes, got: %v", err)
		}

		// Subcase B: cumulative header budget exceeded on retry (attempt 1 parses 2 headers,
		// attempt 2 needs 3 headers -> total 5 > MaxHeaders = 4).
		_, err = ScanOCIImage(context.Background(), rawImgRef, Options{
			HTTPClient:      makeBudgetRT((len(rawTar) * 7) / 10),
			DockerConfigDir: t.TempDir(),
			MaxStreamBytes:  int64(len(rawTar)) * 10,
			MaxHeaders:      4,
		})
		if !errors.Is(err, ErrHeaderLimitExceeded) {
			t.Fatalf("expected ErrHeaderLimitExceeded on cumulative retry headers, got: %v", err)
		}
	})
}

type funcReader func([]byte) (int, error)

func (f funcReader) Read(p []byte) (int, error) { return f(p) }
