package collect

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestCollectCommandPreservesTargetFlags(t *testing.T) {
	cfg := "/tmp/src/source.json"
	cases := []struct {
		name string
		opts options
		want []string
	}{
		{
			name: "k8s-workload full flags",
			opts: options{
				config:      cfg,
				stack:       "k8s-workload",
				kubeContext: "prod-cluster",
				namespace:   "production",
				workload:    "deployment/api",
				container:   "app",
				platform:    "linux/amd64",
			},
			want: []string{
				"--config", cfg,
				"--stack", "k8s-workload",
				"--context", "prod-cluster",
				"--namespace", "production",
				"--workload", "deployment/api",
				"--container", "app",
				"--platform", "linux/amd64",
			},
		},
		{
			name: "homebrew canonical stack",
			opts: options{config: cfg, stack: "brew"},
			want: []string{"--config", cfg, "--stack", "homebrew"},
		},
		{
			name: "os stack",
			opts: options{config: cfg, stack: "os"},
			want: []string{"--config", cfg, "--stack", "os"},
		},
		{
			name: "sbom stdin",
			opts: options{config: cfg, stack: "sbom", file: "-"},
			want: []string{"--config", cfg, "--stack", "sbom", "--file", "-"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := collectCommand(tc.opts)
			if len(got) < 2 || got[1] != "collect" {
				t.Fatalf("unexpected prefix: %v", got)
			}
			if !reflect.DeepEqual(got[2:], tc.want) {
				t.Fatalf("collectCommand() args = %v, want %v", got[2:], tc.want)
			}
		})
	}
}

func TestPersistNonInteractiveMetaEnablesDirectScheduling(t *testing.T) {
	cases := []struct {
		name     string
		opts     options
		wantArgs []string
	}{
		{
			name:     "homebrew non-interactive send",
			opts:     options{stack: "homebrew"},
			wantArgs: []string{"--stack", "homebrew", "--scheduled"},
		},
		{
			name:     "os non-interactive send",
			opts:     options{stack: "os"},
			wantArgs: []string{"--stack", "os", "--scheduled"},
		},
		{
			name: "k8s-workload non-interactive send",
			opts: options{
				stack:       "k8s-workload",
				kubeContext: "prod",
				namespace:   "production",
				workload:    "deployment/api",
				container:   "app",
				platform:    "linux/amd64",
			},
			wantArgs: []string{
				"--stack", "k8s-workload",
				"--context", "prod",
				"--namespace", "production",
				"--workload", "deployment/api",
				"--container", "app",
				"--platform", "linux/amd64",
				"--scheduled",
			},
		},
		{
			name: "oci-image explicit arm64 platform preserved",
			opts: options{
				stack:    "oci-image",
				image:    "ghcr.io/acme/api:1.0",
				platform: "linux/arm64",
			},
			wantArgs: []string{
				"--stack", "oci-image",
				"--image", "ghcr.io/acme/api:1.0",
				"--platform", "linux/arm64",
				"--scheduled",
			},
		},
		{
			name: "oci-image without platform keeps plain image ref",
			opts: options{
				stack: "oci-image",
				image: "alpine:3.22",
			},
			wantArgs: []string{
				"--stack", "oci-image",
				"--image", "alpine:3.22",
				"--scheduled",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cfgPath := filepath.Join(dir, "source.json")
			// Seed existing project/source labels to verify they are preserved.
			saveSourceMeta(dir, sourceMeta{ProjectName: "Demo", SourceName: "MacBook"})
			o := tc.opts
			o.config = cfgPath
			persistNonInteractiveMeta(o)

			meta := loadSourceMeta(dir)
			if meta.ProjectName != "Demo" || meta.SourceName != "MacBook" {
				t.Fatalf("existing meta labels clobbered: %+v", meta)
			}
			src := localSource{folder: dir, cfgPath: cfgPath, meta: meta}
			argv, singleStage, ok := buildScheduledDirectArgs("/bin/patkp", src, "", "")
			if !ok || !singleStage {
				t.Fatalf("buildScheduledDirectArgs failed after persistNonInteractiveMeta: ok=%v singleStage=%v meta=%+v", ok, singleStage, meta)
			}
			gotTail := strings.Join(argv[4:], " ")
			wantTail := strings.Join(tc.wantArgs, " ")
			if gotTail != wantTail {
				t.Fatalf("scheduled direct args = %q, want %q", gotTail, wantTail)
			}
			// Verify rescanCommand also preserves the target args (e.g. --platform linux/arm64).
			rescan := rescanCommand("", "/bin/patkp", cfgPath, meta.LastStack, meta.LastRepo)
			wantNoSched := strings.TrimSuffix(wantTail, " --scheduled")
			if !strings.Contains(rescan, wantNoSched) {
				t.Fatalf("rescanCommand = %q, want substring %q", rescan, wantNoSched)
			}
		})
	}
}

func TestPersistNonInteractiveMetaPreservesMultiTargetAndSkipsScheduled(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "source.json")
	origTargets := []savedTarget{
		{Stack: "python", Path: "/tmp/a"},
		{Stack: "npm", Path: "/tmp/b"},
	}
	saveSourceMeta(dir, sourceMeta{LastStack: "python", LastRepo: "/tmp/a", LastTargets: origTargets})
	persistNonInteractiveMeta(options{config: cfgPath, stack: "homebrew"})
	meta := loadSourceMeta(dir)
	if !reflect.DeepEqual(meta.LastTargets, origTargets) {
		t.Fatalf("multi-target meta was overwritten: %+v", meta)
	}

	dir2 := t.TempDir()
	cfg2 := filepath.Join(dir2, "source.json")
	persistNonInteractiveMeta(options{config: cfg2, stack: "homebrew", scheduled: true})
	meta2 := loadSourceMeta(dir2)
	if meta2.LastStack != "" {
		t.Fatalf("scheduled send should not rewrite meta.json, got %+v", meta2)
	}
}

func TestReviewKeepLocalHeldHintExecutesCleanlyForLiveTarget(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "source.json")
	invPath := filepath.Join(dir, "inventory.json")
	if err := os.WriteFile(cfgPath, []byte(`{"source":"00000000-0000-4000-8000-000000000001","url":"https://127.0.0.1:8443","ca_file":"inbound-ca.pem","token_file":"source.token","spool_dir":"spool","input":"inventory.json","consent_file":"consent.json"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cdx := `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"internal-sdk","version":"1.0.0","purl":"pkg:pypi/internal-sdk@1.0.0?repository_url=https://pypi.internal.example/simple"}]}`
	if err := os.WriteFile(invPath, []byte(cdx+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := openSpool(cfg.Spool)
	if err != nil {
		t.Fatal(err)
	}
	defer sp.close()
	st, err := sp.state()
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	d := newDisplay(&buf, false, false, 120)
	o := options{
		config:    cfgPath,
		stack:     "k8s-workload",
		namespace: "production",
		workload:  "deployment/api",
		container: "app",
		platform:  "linux/amd64",
		review:    true,
	}
	if err := review(d, o, sp, st, cfg, Rules{}); err != nil {
		t.Fatalf("review: %v", err)
	}
	out := buf.String()
	// Send hint must carry full k8s-workload flags, while --keep-local-held must NOT carry --container (which run() rejects).
	if !strings.Contains(out, "--stack k8s-workload") || !strings.Contains(out, "--container app") {
		t.Fatalf("review Next send hint missing k8s target flags:\n%s", out)
	}
	if strings.Contains(out, "--container app \\\n            --keep-local-held") || strings.Contains(out, "--container app --keep-local-held") {
		t.Fatalf("review --keep-local-held hint must not include --container (rejected by run()):\n%s", out)
	}
	// Executing the emitted --keep-local-held command via Run must succeed cleanly.
	var keepOut bytes.Buffer
	if err := Run(context.Background(), []string{"--config", cfgPath, "--keep-local-held"}, &keepOut); err != nil {
		t.Fatalf("Run(--config, --keep-local-held) failed: %v\n%s", err, keepOut.String())
	}
}

func TestFullReviewEmitsWorkloadClassMatchingSendRun(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "source.json")
	invPath := filepath.Join(dir, "inventory.json")
	if err := os.WriteFile(cfgPath, []byte(`{"source":"00000000-0000-4000-8000-000000000002","url":"https://127.0.0.1:8443","ca_file":"inbound-ca.pem","token_file":"source.token","spool_dir":"spool","input":"inventory.json","consent_file":"consent.json"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cdx := `{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"properties":[{"name":"patchkeep:source:kind","value":"image"}]},"components":[{"type":"library","name":"musl","version":"1.2.5-r10","purl":"pkg:apk/alpine/musl@1.2.5-r10?distro=alpine-3.22"}]}`
	if err := os.WriteFile(invPath, []byte(cdx+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := openSpool(cfg.Spool)
	if err != nil {
		t.Fatal(err)
	}
	defer sp.close()
	st, err := sp.state()
	if err != nil {
		t.Fatal(err)
	}

	var k8sOut bytes.Buffer
	if err := fullReview(&k8sOut, sp, st, cfg, Rules{}, 0, "k8s-workload", ""); err != nil {
		t.Fatalf("fullReview(k8s-workload): %v", err)
	}
	if !strings.Contains(k8sOut.String(), `"workload_class":"k8s"`) {
		t.Fatalf("fullReview(k8s-workload) missing workload_class=k8s:\n%s", k8sOut.String())
	}

	// Bare --review --full without --stack on a saved Kubernetes source must preserve k8s from spool state.
	stK8s := st
	stK8s.LiveTargetKind = "k8s-workload"
	var bareK8sOut bytes.Buffer
	if err := fullReview(&bareK8sOut, sp, stK8s, cfg, Rules{}, 0, "", ""); err != nil {
		t.Fatalf("fullReview(bare saved k8s-workload): %v", err)
	}
	if !strings.Contains(bareK8sOut.String(), `"workload_class":"k8s"`) {
		t.Fatalf("fullReview(bare saved k8s-workload) misclassified workload_class:\n%s", bareK8sOut.String())
	}

	// Passing an explicit --file override must NOT inherit stale k8s-workload from spool state.
	var overrideOut bytes.Buffer
	if err := fullReview(&overrideOut, sp, stK8s, cfg, Rules{}, 0, "", invPath); err != nil {
		t.Fatalf("fullReview(file override): %v", err)
	}
	if !strings.Contains(overrideOut.String(), `"workload_class":"host"`) {
		t.Fatalf("fullReview(file override) expected workload_class=host:\n%s", overrideOut.String())
	}

	var ociOut bytes.Buffer
	if err := fullReview(&ociOut, sp, st, cfg, Rules{}, 0, "oci-image", ""); err != nil {
		t.Fatalf("fullReview(oci-image): %v", err)
	}
	if !strings.Contains(ociOut.String(), `"workload_class":"host"`) {
		t.Fatalf("fullReview(oci-image) missing workload_class=host:\n%s", ociOut.String())
	}
}

func TestBareReplayK8sHintAndNativeLockfileDefaultRepo(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "source.json")
	invPath := filepath.Join(dir, "inventory.json")
	if err := os.WriteFile(cfgPath, []byte(`{"source":"00000000-0000-4000-8000-000000000003","url":"https://127.0.0.1:8443","ca_file":"inbound-ca.pem","token_file":"source.token","spool_dir":"spool","input":"inventory.json","consent_file":"consent.json"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cdx := `{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"properties":[{"name":"patchkeep:source:kind","value":"image"}]},"components":[{"type":"library","name":"musl","version":"1.2.5-r10","purl":"pkg:apk/alpine/musl@1.2.5-r10?distro=alpine-3.22"}]}`
	if err := os.WriteFile(invPath, []byte(cdx+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := openSpool(cfg.Spool)
	if err != nil {
		t.Fatal(err)
	}
	st, err := sp.state()
	if err != nil {
		sp.close()
		t.Fatal(err)
	}
	st.Source = cfg.Source
	st.LiveTargetKind = "k8s-workload"
	if err := sp.save(st); err != nil {
		sp.close()
		t.Fatal(err)
	}
	sp.close()

	var replayOut bytes.Buffer
	err = Run(context.Background(), []string{"--config", cfgPath}, &replayOut)
	if err == nil || !strings.Contains(err.Error(), "--stack k8s-workload --namespace <ns> --workload <kind/name>") {
		t.Fatalf("bare replay of k8s-workload error = %v, want k8s-workload flag hint", err)
	}

	// Native lockfile stack (--stack cargo) defaults --repo to "." when omitted.
	repo := t.TempDir()
	cargoLock := "version = 3\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.210\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
	if err := os.WriteFile(filepath.Join(repo, "Cargo.lock"), []byte(cargoLock), 0o600); err != nil {
		t.Fatal(err)
	}
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(repo); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(origWD) }()

	var cargoOut bytes.Buffer
	if err := Run(context.Background(), []string{"--config", cfgPath, "--stack", "cargo", "--review"}, &cargoOut); err != nil {
		t.Fatalf("Run(--stack cargo without --repo) failed: %v\n%s", err, cargoOut.String())
	}
	if !strings.Contains(cargoOut.String(), "serde") {
		t.Fatalf("expected cargo review output to list serde:\n%s", cargoOut.String())
	}

	// Explicitly empty --repo must still be rejected with usage error (never silently scan ".").
	for _, badArgs := range [][]string{
		{"--config", cfgPath, "--stack", "cargo", "--repo=", "--review"},
		{"--config", cfgPath, "--stack", "cargo", "--repo", "", "--review"},
	} {
		var badOut bytes.Buffer
		err := Run(context.Background(), badArgs, &badOut)
		if err == nil || !strings.Contains(err.Error(), "usage:") {
			t.Fatalf("Run(%v) = %v, want usage error", badArgs, err)
		}
	}

	// Help output must document --stack and --repo and wrap cleanly within 80 columns.
	var helpOut bytes.Buffer
	if err := Run(context.Background(), []string{"--help"}, &helpOut); err != nil {
		t.Fatalf("Run(--help) failed: %v", err)
	}
	helpText := helpOut.String()
	if !strings.Contains(helpText, "--stack STACK") || !strings.Contains(helpText, "--repo DIR") {
		t.Fatalf("collect --help missing --stack / --repo:\n%s", helpText)
	}
	for i, line := range strings.Split(helpText, "\n") {
		if len(line) > 80 {
			t.Fatalf("collect --help line %d exceeds 80 columns (%d chars): %q", i+1, len(line), line)
		}
	}
}

func TestDisplaySelfPrefersPatkpForAppBundleWhenOnPATH(t *testing.T) {
	fakeLookPath := func(name string) (string, error) {
		if name == "patkp" {
			return "/usr/local/bin/patkp", nil
		}
		return "", os.ErrNotExist
	}
	noLookPath := func(string) (string, error) { return "", os.ErrNotExist }

	if got := displaySelfFor("/Applications/PatchKeep.app/Contents/MacOS/patkp", fakeLookPath); got != "patkp" {
		t.Fatalf("displaySelfFor(.app bundle with patkp on PATH) = %q, want patkp", got)
	}
	if got := displaySelfFor("/usr/local/bin/patkp", fakeLookPath); got != "patkp" {
		t.Fatalf("displaySelfFor(/usr/local/bin/patkp on PATH) = %q, want patkp", got)
	}
	if got := displaySelfFor("/Applications/PatchKeep.app/Contents/MacOS/patkp", noLookPath); got != "/Applications/PatchKeep.app/Contents/MacOS/patkp" {
		t.Fatalf("displaySelfFor(.app bundle NOT on PATH) = %q, want full path", got)
	}
}
