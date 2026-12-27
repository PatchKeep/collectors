package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSBOMStdinAndStackSBOM verifies the following behaviors.
// - Piping CycloneDX 1.6 (Trivy-style) and SPDX 2.3 (Syft-style) via
// `--stack sbom --file - --review` and `--review --full`.
// - Public packages appear in Ready/Waiting; private `repository_url` packages
//
// and root subjects are fail-closed Held Locally (zero escape into Exact JSON).
// - Unknown PURL types (`pkg:generic/...`) appear under Not Assessed (counted only).
// - Stdin > MaxInput (64 MiB) is refused cleanly with ErrTooLarge.
// - `--stack sbom` refuses non-SBOM projection JSON.
func TestSBOMStdinAndStackSBOM(t *testing.T) {
	trivyCDX16 := `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "metadata": {
    "component": {
      "type": "application",
      "name": "acme-checkout-svc",
      "version": "1.0.0",
      "purl": "pkg:npm/acme-checkout-svc@1.0.0"
    }
  },
  "components": [
    {"type": "library", "name": "requests", "version": "2.32.3", "purl": "pkg:pypi/requests@2.32.3"},
    {"type": "library", "name": "lodash", "version": "4.17.21", "purl": "pkg:npm/lodash@4.17.21"},
    {"type": "library", "name": "acme-secret-sdk", "version": "2.4.0", "purl": "pkg:pypi/acme-secret-sdk@2.4.0?repository_url=https://pypi.corp.internal/simple"},
    {"type": "library", "name": "proprietary-blob", "version": "9.1.0", "purl": "pkg:generic/proprietary-blob@9.1.0"}
  ]
}`
	syftSPDX23 := `{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "/Users/dev/private-checkout",
  "documentDescribes": ["SPDXRef-root"],
  "packages": [
    {"SPDXID": "SPDXRef-root", "name": "acme-checkout-svc", "versionInfo": "1.0.0", "downloadLocation": "NOASSERTION",
     "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:npm/acme-checkout-svc@1.0.0"}]},
    {"SPDXID": "SPDXRef-1", "name": "requests", "versionInfo": "2.32.3", "downloadLocation": "NOASSERTION",
     "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:pypi/requests@2.32.3"}]},
    {"SPDXID": "SPDXRef-2", "name": "lodash", "versionInfo": "4.17.21", "downloadLocation": "NOASSERTION",
     "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:npm/lodash@4.17.21"}]},
    {"SPDXID": "SPDXRef-3", "name": "acme-secret-sdk", "versionInfo": "2.4.0", "downloadLocation": "NOASSERTION",
     "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:pypi/acme-secret-sdk@2.4.0?repository_url=https://pypi.corp.internal/simple"}]},
    {"SPDXID": "SPDXRef-4", "name": "proprietary-blob", "versionInfo": "9.1.0", "downloadLocation": "NOASSERTION",
     "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:generic/proprietary-blob@9.1.0"}]}
  ]
}`

	for _, tc := range []struct {
		name   string
		format string
		doc    string
	}{
		{"CycloneDX-1.6-stdin", "CycloneDX", trivyCDX16},
		{"SPDX-2.3-stdin", "SPDX", syftSPDX23},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newInbound(t, tokenA)
			e := newEnv(t, f, []byte(`{"components":[]}`), "")

			origStdin := stdinReader
			t.Cleanup(func() { stdinReader = origStdin })

			// 1. --stack sbom --file - --review
			stdinReader = strings.NewReader(tc.doc)
			var out bytes.Buffer
			if err := Run(context.Background(), []string{"--config", e.config, "--stack", "sbom", "--file", "-", "--review", "--plain"}, &out); err != nil {
				t.Fatalf("review failed: %v\n%s", err, out.String())
			}
			rev := out.String()
			if !strings.Contains(rev, tc.format) || !strings.Contains(rev, "stdin") {
				t.Fatalf("review missing format/stdin: %s", rev)
			}
			if !strings.Contains(rev, "pypi/acme-secret-sdk") {
				t.Fatalf("review did not hold private repository_url package locally: %s", rev)
			}
			if !strings.Contains(rev, "Not assessed (unsupported package types)") || !strings.Contains(rev, "1 generic") {
				t.Fatalf("review missing not-assessed generic PURL count: %s", rev)
			}

			// 2. --stack sbom --file - --review --full (Exact JSON must NOT leak private/subject/generic)
			stdinReader = strings.NewReader(tc.doc)
			out.Reset()
			if err := Run(context.Background(), []string{"--config", e.config, "--stack", "sbom", "--file", "-", "--review", "--full", "--plain"}, &out); err != nil {
				t.Fatalf("full review failed: %v", err)
			}
			exactOut := out.String()
			var jsonLine string
			for _, line := range strings.Split(exactOut, "\n") {
				if strings.HasPrefix(line, "{") {
					jsonLine = line
					break
				}
			}
			if jsonLine == "" {
				t.Fatalf("missing Exact JSON line in --review --full output:\n%s", exactOut)
			}
			for _, forbidden := range []string{"acme-secret-sdk", "acme-checkout-svc", "proprietary-blob", "corp.internal", "private-checkout"} {
				if strings.Contains(jsonLine, forbidden) {
					t.Fatalf("Exact JSON leaked %q:\n%s", forbidden, jsonLine)
				}
			}
			var req body
			if err := json.Unmarshal([]byte(jsonLine), &req); err != nil {
				t.Fatalf("parse exact JSON: %v\n%s", err, jsonLine)
			}
			if len(req.Components) != 2 || req.ByType["generic"] != 1 {
				t.Fatalf("unexpected exact payload: components=%v by_type=%v", req.Components, req.ByType)
			}

			// 3. Keep held package local via --keep-local-held on stdin, then upload cleanly
			stdinReader = strings.NewReader(tc.doc)
			out.Reset()
			if err := Run(context.Background(), []string{"--config", e.config, "--stack", "sbom", "--file", "-", "--keep-local-held", "--plain"}, &out); err != nil {
				t.Fatalf("keep-local-held on stdin failed: %v", err)
			}
			stdinReader = strings.NewReader(tc.doc)
			out.Reset()
			if err := Run(context.Background(), []string{"--config", e.config, "--stack", "sbom", "--file", "-", "--plain"}, &out); err != nil {
				t.Fatalf("send from stdin failed: %v\n%s", err, out.String())
			}
			reqs := f.requests()
			if len(reqs) != 1 {
				t.Fatalf("expected 1 uploaded report, got %d", len(reqs))
			}
			if strings.Contains(string(reqs[0].body), "acme-secret-sdk") || strings.Contains(string(reqs[0].body), "proprietary-blob") {
				t.Fatalf("uploaded body leaked held/generic name: %s", reqs[0].body)
			}
		})
	}

	t.Run("stdin over MaxInput refused with ErrTooLarge", func(t *testing.T) {
		f := newInbound(t, tokenA)
		e := newEnv(t, f, []byte(`{"components":[]}`), "")
		origStdin := stdinReader
		t.Cleanup(func() { stdinReader = origStdin })
		stdinReader = bytes.NewReader(make([]byte, MaxInput+1))
		var out bytes.Buffer
		err := Run(context.Background(), []string{"--config", e.config, "--stack", "sbom", "--file", "-", "--review", "--plain"}, &out)
		if !errors.Is(err, ErrTooLarge) {
			t.Fatalf("expected ErrTooLarge for >64MiB stdin, got %v", err)
		}
	})

	t.Run("--stack sbom rejects non-SBOM projection JSON", func(t *testing.T) {
		f := newInbound(t, tokenA)
		e := newEnv(t, f, []byte(`{"components":[]}`), "")
		origStdin := stdinReader
		t.Cleanup(func() { stdinReader = origStdin })
		validProjection := `{"omitted_count":0,"components":[{"ecosystem":"npm","name":"lodash","version":"4.17.21"}]}`
		// Confirm the payload is accepted without --stack sbom, then rejected under --stack sbom.
		if _, err := Project([]byte(validProjection), "", Rules{}); err != nil {
			t.Fatalf("expected valid projection JSON to parse without --stack sbom, got %v", err)
		}
		stdinReader = strings.NewReader(validProjection)
		var out bytes.Buffer
		err := Run(context.Background(), []string{"--config", e.config, "--stack", "sbom", "--file", "-", "--review", "--plain"}, &out)
		if !errors.Is(err, ErrMalformed) {
			t.Fatalf("expected ErrMalformed for projection JSON under --stack sbom, got %v", err)
		}
	})

	t.Run("--review with --stack sbom does not clear spool LiveTargetKind", func(t *testing.T) {
		f := newInbound(t, tokenA)
		e := newEnv(t, f, []byte(`{"components":[]}`), "")
		sp, err := openSpool(filepath.Join(e.dir, "spool"))
		if err != nil {
			t.Fatal(err)
		}
		st, err := sp.state()
		if err != nil {
			t.Fatal(err)
		}
		st.Source = "4b0e6a43-6f6e-4c4e-9b53-0d86b1f2a001"
		st.LiveTargetKind = "k8s-workload"
		if err := sp.save(st); err != nil {
			t.Fatal(err)
		}
		sp.close()

		origStdin := stdinReader
		t.Cleanup(func() { stdinReader = origStdin })
		stdinReader = strings.NewReader(trivyCDX16)
		var out bytes.Buffer
		if err := Run(context.Background(), []string{"--config", e.config, "--stack", "sbom", "--file", "-", "--review", "--plain"}, &out); err != nil {
			t.Fatalf("review failed: %v", err)
		}
		if got := e.state().LiveTargetKind; got != "k8s-workload" {
			t.Fatalf("--review mutated LiveTargetKind to %q, want k8s-workload", got)
		}
	})

	t.Run("freshness guard refuses saved OCI/K8s inventory via --file and stdin", func(t *testing.T) {
		savedK8s := `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "metadata": {
    "properties": [
      {"name": "patchkeep:source:kind", "value": "k8s-workload"}
    ]
  },
  "components": [
    {"type": "library", "name": "requests", "version": "2.32.3", "purl": "pkg:pypi/requests@2.32.3"}
  ]
}`
		savedOCI := strings.Replace(savedK8s, `"k8s-workload"`, `"oci-image"`, 1)

		// 1. Explicit --file <saved-k8s-inventory.json> refused
		f1 := newInbound(t, tokenA)
		e1 := newEnv(t, f1, []byte(`{"components":[]}`), "")
		k8sFile := filepath.Join(t.TempDir(), "saved-k8s.cdx.json")
		if err := os.WriteFile(k8sFile, []byte(savedK8s), 0o600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		err := Run(context.Background(), []string{"--config", e1.config, "--stack", "sbom", "--file", k8sFile, "--plain"}, &out)
		if err == nil || !strings.Contains(err.Error(), "saved k8s-workload inventory was not re-checked") {
			t.Fatalf("expected freshness refusal for --file saved k8s inventory, got %v", err)
		}
		if len(f1.requests()) != 0 {
			t.Fatalf("expected 0 requests on freshness refusal, got %d", len(f1.requests()))
		}

		// 2. Piped stdin (--file -) carrying saved OCI inventory refused
		f2 := newInbound(t, tokenA)
		e2 := newEnv(t, f2, []byte(`{"components":[]}`), "")
		origStdin := stdinReader
		t.Cleanup(func() { stdinReader = origStdin })
		stdinReader = strings.NewReader(savedOCI)
		out.Reset()
		err = Run(context.Background(), []string{"--config", e2.config, "--stack", "sbom", "--file", "-", "--plain"}, &out)
		if err == nil || !strings.Contains(err.Error(), "saved oci-image inventory was not re-checked") {
			t.Fatalf("expected freshness refusal for stdin saved oci-image inventory, got %v", err)
		}
		if len(f2.requests()) != 0 {
			t.Fatalf("expected 0 requests on stdin freshness refusal, got %d", len(f2.requests()))
		}
	})

	t.Run("config input='-' preserved by loadConfig and --sbom alias works with file", func(t *testing.T) {
		dir := t.TempDir()
		sbomPath := filepath.Join(dir, "app.cdx.json")
		if err := os.WriteFile(sbomPath, []byte(trivyCDX16), 0o600); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(dir, "source.json")
		rawCfg := `{
  "source": "11111111-2222-4333-8444-555555555555",
  "url": "https://inbound.patkp.com",
  "ca_file": "ca.pem",
  "token_file": "token",
  "spool_dir": "spool",
  "input": "-",
  "format": "",
  "consent_file": "consent.json"
}`
		if err := os.WriteFile(cfgPath, []byte(rawCfg), 0o600); err != nil {
			t.Fatal(err)
		}
		loaded, err := loadConfig(cfgPath)
		if err != nil {
			t.Fatalf("loadConfig input='-': %v", err)
		}
		if loaded.Input != "-" {
			t.Fatalf("loadConfig mangled input='-': got %q", loaded.Input)
		}
		// --stack sbom --sbom <file> compatibility
		f := newInbound(t, tokenA)
		e := newEnv(t, f, []byte(`{"components":[]}`), "")
		var out bytes.Buffer
		if err := Run(context.Background(), []string{"--config", e.config, "--stack", "sbom", "--sbom", sbomPath, "--review", "--plain"}, &out); err != nil {
			t.Fatalf("--stack sbom --sbom FILE failed: %v\n%s", err, out.String())
		}
		if !strings.Contains(out.String(), "CycloneDX") {
			t.Fatalf("expected CycloneDX in review output: %s", out.String())
		}
	})
}
