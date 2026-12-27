package collect

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCRLFGoWorkspaceSameOrgPrivacy verifies that main_modules containing
// trailing CR/whitespace (defensive Go-side guard) still holds
// same-org sibling modules local when GOPRIVATE is unset.
func TestCRLFGoWorkspaceSameOrgPrivacy(t *testing.T) {
	inv := `{
		"omitted_count": 0,
		"main_modules": ["github.com/example-workspace-org/app\r"],
		"go_mod": [{"file":"go.mod","go":"1.22.0","toolchain":false}],
		"components": [
			{"ecosystem":"golang","name":"stdlib","version":""},
			{"ecosystem":"golang","name":"github.com/gorilla/websocket","version":"v1.5.0"},
			{"ecosystem":"golang","name":"github.com/example-workspace-org/auth-core","version":"v0.4.2"},
			{"ecosystem":"golang","name":"corp.internal/billing","version":"v0.1.0"}
		]
	}`
	p, err := Project([]byte(inv), "projection", Rules{})
	if err != nil {
		t.Fatalf("Project: %v", err)
	}
	for _, r := range p.Rows {
		if strings.Contains(r.Name, "example-workspace-org") || strings.Contains(r.Name, "corp.internal") {
			t.Fatalf("privacy leak: private module %s queued in Rows", r.Identity())
		}
	}
	foundSameOrg := false
	for _, h := range p.Pending {
		if h.Row.Name == "github.com/example-workspace-org/auth-core" && h.Reason == reasonSameOrg {
			foundSameOrg = true
		}
	}
	if !foundSameOrg {
		t.Fatalf("expected github.com/example-workspace-org/auth-core held with reasonSameOrg; pending=%+v", p.Pending)
	}
}

// TestAllHeldMonorepoReviewDefault verifies that when 0 public rows remain
// and all packages are held local, readyToSendActions defaults to Cancel (index 0)
// instead of Send all.
func TestAllHeldMonorepoReviewDefault(t *testing.T) {
	cases := []struct {
		name       string
		reviewable []heldChoice
		wantChoose bool
	}{
		{
			name:       "single held item",
			reviewable: []heldChoice{{identity: "npm/my-private-app"}},
			wantChoose: false,
		},
		{
			name: "four held monorepo items",
			reviewable: []heldChoice{
				{identity: "npm/axios"},
				{identity: "npm/coverage-api"},
				{identity: "npm/coverage-web"},
				{identity: "npm/lodash"},
			},
			wantChoose: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			actions := readyToSendActions(Projection{}, tc.reviewable, false, "https://inbound.patkp.com")
			if len(actions) < 4 {
				t.Fatalf("expected >=4 actions, got %+v", actions)
			}
			if actions[0].id != "cancel" {
				t.Fatalf("default action[0] = %q (%q), want \"cancel\"", actions[0].id, actions[0].label)
			}
			if actions[len(actions)-1].id != "sendall" {
				t.Fatalf("last action = %q, want \"sendall\"", actions[len(actions)-1].id)
			}
			hasDecide := false
			for _, a := range actions {
				if a.id == "decide" {
					hasDecide = true
				}
			}
			if hasDecide != tc.wantChoose {
				t.Fatalf("hasDecide = %v, want %v", hasDecide, tc.wantChoose)
			}
		})
	}

	// Regression check: when public rows > 0, index 0 still sends public rows and keeps held local.
	withPublic := readyToSendActions(
		Projection{Rows: []Row{{Ecosystem: "npm", Name: "lodash", Version: "4.17.20"}}},
		[]heldChoice{{identity: "npm/my-root"}},
		false,
		"https://inbound.patkp.com",
	)
	if len(withPublic) == 0 || withPublic[0].id != "send" {
		t.Fatalf("with public rows, action[0] = %+v, want id=\"send\"", withPublic)
	}
}

// TestHostScanHintAndStageSanitizer verifies distro-aware hostScanHintFor
// and that sanitizeStagedHelperOutput preserves numbered step lines (3/5 ...).
func TestHostScanHintAndStageSanitizer(t *testing.T) {
	if got := hostScanHintFor("darwin", func(string) bool { return false }); !strings.Contains(got, "Homebrew") {
		t.Fatalf("darwin hint = %q", got)
	}
	if got := hostScanHintFor("linux", func(b string) bool { return b == "apk" }); !strings.Contains(got, "Alpine apk") {
		t.Fatalf("alpine hint = %q", got)
	}
	if got := hostScanHintFor("linux", func(b string) bool { return b == "dpkg-query" }); !strings.Contains(got, "dpkg") {
		t.Fatalf("dpkg hint = %q", got)
	}
	if got := hostScanHintFor("linux", func(b string) bool { return b == "rpm" }); !strings.Contains(got, "RPM") {
		t.Fatalf("rpm hint = %q", got)
	}
	if got := hostScanHintFor("linux", func(string) bool { return false }); !strings.Contains(got, "dpkg / apk / rpm") {
		t.Fatalf("fallback hint = %q", got)
	}

	cfg := "/home/user/.patchkeep/.stage-123456/source.json"
	raw := strings.Join([]string{
		"PatchKeep inventory · ~/.patchkeep/.stage-123456",
		" 1/5  Looking at this machine        read-only, no root",
		" 2/5  Reading the installed packages  the package database, read-only",
		"      ok 16 installed packages listed",
		" 3/5  Writing the inventory          ~/.patchkeep/.stage-123456/inventory.json",
		"      ok written, readable only by you",
		" 4/5  Checking what may be sent      nothing is sent",
		"      x  no installed package can be checked",
	}, "\n")
	san := sanitizeStagedHelperOutput(raw, cfg)
	if !strings.Contains(san, "3/5  Writing the inventory") {
		t.Fatalf("sanitizeStagedHelperOutput dropped 3/5 progress step:\n%s", san)
	}
	if strings.Contains(san, "After fixing the issue above") {
		t.Fatalf("sanitizeStagedHelperOutput spuriously injected rescan hint mid-progress:\n%s", san)
	}
}

// TestYarnBerryHintParity verifies Yarn Berry v2+ discovery aligns with /docs.
func TestYarnBerryHintParity(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "yarn.lock"), []byte("__metadata:\n  version: 6\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := discoverManifests(dir)
	found := false
	for _, u := range res.Other {
		if u.Manifest == "yarn.lock" {
			found = true
			if !strings.Contains(u.Note, "yarn dlx @cyclonedx/cyclonedx-yarn") {
				t.Fatalf("Yarn Berry note = %q, want yarn dlx @cyclonedx/cyclonedx-yarn", u.Note)
			}
		}
	}
	if !found {
		t.Fatalf("expected unsupported Yarn Berry target, got %+v", res)
	}
}
