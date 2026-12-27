package collect

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestScanOSOffline(t *testing.T) {
	t.Run("macOS via sw_vers", func(t *testing.T) {
		comp, summary, err := detectOSFor("darwin", nil, func(cmd string, args ...string) (string, error) {
			if cmd == "sw_vers" {
				return "26.7.4", nil
			}
			return "", errors.New("unexpected cmd")
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if comp.Ecosystem != "os-macos" || comp.Name != "macos" || comp.Version != "26.7.4" {
			t.Fatalf("unexpected component: %+v", comp)
		}
		if summary != "macOS 26.7.4" {
			t.Fatalf("unexpected summary: %q", summary)
		}
		raw, err := LockfileInventory{Components: []LockfileComponent{comp}}.MarshalProjectionJSON()
		if err != nil {
			t.Fatal(err)
		}
		p, err := Project(raw, "", Rules{})
		if err != nil {
			t.Fatalf("Project failed: %v", err)
		}
		if len(p.Rows) != 1 || p.Rows[0].Ecosystem != "os-macos" || p.Rows[0].Name != "macos" || p.Rows[0].Version != "26.7.4" {
			t.Fatalf("unexpected projected rows: %+v", p.Rows)
		}
	})

	t.Run("macOS fallback to SystemVersion.plist", func(t *testing.T) {
		plist := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>ProductName</key><string>macOS</string>
  <key>ProductVersion</key><string>15.3.1</string>
</dict></plist>`)
		comp, _, err := detectOSFor("darwin", func(path string) ([]byte, error) {
			if path == "/System/Library/CoreServices/SystemVersion.plist" {
				return plist, nil
			}
			return nil, os.ErrNotExist
		}, func(string, ...string) (string, error) {
			return "", errors.New("sw_vers unavailable")
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if comp.Version != "15.3.1" {
			t.Fatalf("got version %q, want 15.3.1", comp.Version)
		}
	})

	t.Run("macOS single integer major normalized", func(t *testing.T) {
		comp, _, err := detectOSFor("darwin", nil, func(string, ...string) (string, error) {
			return "26", nil
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if comp.Version != "26.0" {
			t.Fatalf("got version %q, want 26.0", comp.Version)
		}
	})

	t.Run("Windows via cmd ver", func(t *testing.T) {
		comp, _, err := detectOSFor("windows", nil, func(cmd string, args ...string) (string, error) {
			return "Microsoft Windows [Version 10.0.26100.2605]", nil
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if comp.Ecosystem != "os-windows" || comp.Name != "windows" || comp.Version != "10.0.26100.2605" {
			t.Fatalf("unexpected component: %+v", comp)
		}
		raw, _ := LockfileInventory{Components: []LockfileComponent{comp}}.MarshalProjectionJSON()
		p, err := Project(raw, "", Rules{})
		if err != nil {
			t.Fatalf("Project failed: %v", err)
		}
		if len(p.Rows) != 1 || p.Rows[0].Ecosystem != "os-windows" {
			t.Fatalf("unexpected projected rows: %+v", p.Rows)
		}
	})

	t.Run("Linux via proc osrelease", func(t *testing.T) {
		comp, _, err := detectOSFor("linux", func(path string) ([]byte, error) {
			if path == "/proc/sys/kernel/osrelease" {
				return []byte("6.8.0-49-generic\n"), nil
			}
			return nil, os.ErrNotExist
		}, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if comp.Ecosystem != "os-linux-kernel" || comp.Name != "linux-kernel" || comp.Version != "6.8.0-49-generic" {
			t.Fatalf("unexpected component: %+v", comp)
		}
		raw, _ := LockfileInventory{Components: []LockfileComponent{comp}}.MarshalProjectionJSON()
		p, err := Project(raw, "", Rules{})
		if err != nil {
			t.Fatalf("Project failed: %v", err)
		}
		if len(p.Rows) != 1 || p.Rows[0].Ecosystem != "os-linux-kernel" {
			t.Fatalf("unexpected projected rows: %+v", p.Rows)
		}
	})
}

func TestScanHomebrewOffline(t *testing.T) {
	root := t.TempDir()
	mkFile := func(rel, content string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Public core formula
	mkFile("Cellar/openssl@3/3.4.0/INSTALL_RECEIPT.json", `{"source":{"tap":"homebrew/core"}}`)
	// Private third-party tap formula -> MUST be held local
	mkFile("Cellar/zqtool/2.0.1/INSTALL_RECEIPT.json", `{"source":{"tap":"zqcorp/internal"}}`)
	// HEAD formula -> MUST be held local
	mkFile("Cellar/neovim/HEAD-1234567/INSTALL_RECEIPT.json", `{"source":{"tap":"homebrew/core"}}`)
	// Public cask
	mkFile("Caskroom/firefox/133.0/README", "")
	mkFile("Caskroom/firefox/.metadata/INSTALL_RECEIPT.json", `{"source":{"tap":"homebrew/cask"}}`)
	// Unverified cask (no receipt tap) -> MUST be held local
	mkFile("Caskroom/internal-app/1.0.0/README", "")

	raw, summary, err := scanHomebrewTarget(root)
	if err != nil {
		t.Fatalf("scanHomebrewTarget failed: %v", err)
	}
	if summary == "" {
		t.Fatal("expected non-empty summary")
	}
	p, err := Project(raw, "", Rules{})
	if err != nil {
		t.Fatalf("Project failed: %v", err)
	}
	// Only openssl@3 (brew) and firefox (brew-cask) should be ready to send.
	if len(p.Rows) != 2 {
		t.Fatalf("want 2 public rows, got %d: %+v (pending=%+v)", len(p.Rows), p.Rows, p.Pending)
	}
	got := map[string]string{}
	for _, r := range p.Rows {
		got[r.Ecosystem+"/"+r.Name] = r.Version
	}
	if got["brew/openssl@3"] != "3.4.0" || got["brew-cask/firefox"] != "133.0" {
		t.Fatalf("unexpected public rows: %+v", got)
	}
	// zqtool, neovim HEAD, and internal-app must be held local.
	if len(p.Pending) < 3 {
		t.Fatalf("expected at least 3 pending held items, got %d: %+v", len(p.Pending), p.Pending)
	}
}

func TestScanHomebrewOfflineUnreadableDirFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses chmod 0000")
	}
	root := t.TempDir()
	good := filepath.Join(root, "Cellar", "openssl@3", "3.4.0")
	if err := os.MkdirAll(good, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(good, "INSTALL_RECEIPT.json"), []byte(`{"source":{"tap":"homebrew/core"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	unreadable := filepath.Join(root, "Cellar", "curl")
	if err := os.MkdirAll(filepath.Join(unreadable, "8.10.0"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(unreadable, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(unreadable, 0o755) })

	if _, _, err := scanHomebrewTarget(root); err == nil {
		t.Fatal("expected scanHomebrewTarget to fail closed when a formula directory is unreadable")
	}
}
