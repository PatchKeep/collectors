package ecosystem

import "testing"

func TestOSVNamesAndNormalForm(t *testing.T) {
	for osv, key := range map[string]string{"Go": "golang", "npm": "npm", "crates.io": "cargo"} {
		if k, ok := FromOSV(osv); !ok || k != key || !IsCovered(key) {
			t.Errorf("%s: %s %v", osv, k, ok)
		}
	}
	for _, osv := range []string{"PyPI:extra", "Maven:https://repo.example", "crates", "", "Ubuntu:Pro:22.04:LTS", "Ubuntu:Pro:FIPS:20.04:LTS",
		"Ubuntu:22.04:LTS:for:NVIDIA:BlueField", "Ubuntu:Nvidia-BlueField:22.04:LTS", "Debian:12:extra"} {
		if _, ok := FromOSV(osv); ok {
			t.Errorf("%q covered", osv)
		}
	}
	for _, c := range []struct {
		key, in, out string
		valid        bool
	}{
		{"cargo", "Inflector", "inflector", true}, {"cargo", "serde_json", "serde_json", true}, {"cargo", "serde-json", "serde-json", true},
		{"cargo", "-x", "-x", false}, {"cargo", "a.b", "a.b", false}, {"cargo", "@s/x", "@s/x", false},
		{"cargo", "x2345678901234567890123456789012345678901234567890123456789012345", "x2345678901234567890123456789012345678901234567890123456789012345", false},
		{"npm", "JSONStream", "JSONStream", true}, {"golang", "github.com/A/b", "github.com/A/b", true},
	} {
		got := Normalize(c.key, c.in)
		if got != c.out || ValidName(c.key, got) != c.valid {
			t.Errorf("%s %q: %q valid %v", c.key, c.in, got, ValidName(c.key, got))
		}
	}
	if ValidName("cargo", "Inflector") {
		t.Error("a name not in normal form is valid")
	}
}

func TestPyPINames(t *testing.T) {
	for in, out := range map[string]string{"Flask_Login": "flask-login", "zope.interface": "zope-interface", "A--B__C..d": "a-b-c-d",
		"requests": "requests", "PyYAML": "pyyaml"} {
		if got := Normalize("pypi", in); got != out || !ValidName("pypi", got) {
			t.Errorf("%s: %s", in, got)
		}
	}
	for _, bad := range []string{"-x", "x-", "Flask", "a b", "a/b"} {
		if ValidName("pypi", bad) {
			t.Errorf("%q valid", bad)
		}
	}
	if !ValidVersion("pypi", "1!2.0.post1") || ValidVersion("npm", "1!2.0") {
		t.Error("epoch")
	}
}

// RubyGems names are exact, NuGet IDs and Composer
// vendor/name are lowercase on both sides.
func TestGemNuGetComposerNames(t *testing.T) {
	for osv, key := range map[string]string{"RubyGems": "gem", "NuGet": "nuget", "Packagist": "composer"} {
		if k, ok := FromOSV(osv); !ok || k != key || !IsCovered(key) {
			t.Errorf("%s: %s %v", osv, k, ok)
		}
	}
	for _, osv := range []string{"Packagist:https://repo.example", "nuget", "Rubygems"} {
		if _, ok := FromOSV(osv); ok {
			t.Errorf("%q covered", osv)
		}
	}
	for _, c := range []struct {
		key, in, out string
		valid        bool
	}{
		{"gem", "ActiveRecord", "ActiveRecord", true}, {"gem", "net-scp", "net-scp", true}, {"gem", "rack_cors", "rack_cors", true},
		{"gem", "-x", "-x", false}, {"gem", "a/b", "a/b", false},
		{"nuget", "Newtonsoft.Json", "newtonsoft.json", true}, {"nuget", "System.Text.Json", "system.text.json", true},
		{"nuget", "a..b", "a..b", false}, {"nuget", "a/b", "a/b", false}, {"nuget", "x.", "x.", false},
		{"composer", "Symfony/HTTP-Kernel", "symfony/http-kernel", true}, {"composer", "laravel/framework", "laravel/framework", true},
		{"composer", "phpunit", "phpunit", false}, {"composer", "a/b/c", "a/b/c", false}, {"composer", "a/-b", "a/-b", false},
	} {
		got := Normalize(c.key, c.in)
		if got != c.out || ValidName(c.key, got) != c.valid {
			t.Errorf("%s %q: %q valid %v", c.key, c.in, got, ValidName(c.key, got))
		}
	}
	long := "a"
	for len(long) < 101 {
		long += "a"
	}
	if ValidName("nuget", long) || ValidName("nuget", "Newtonsoft.Json") || ValidName("composer", "Vendor/x") {
		t.Error("a long or non-normal name is valid")
	}
	if p, known := PublicHost("nuget", "api.nuget.org"); !p || !known {
		t.Error("nuget.org host")
	}
	if _, known := PublicHost("composer", "github.com"); known {
		t.Error("composer has no download-host rule")
	}
}

// Maven names are groupId:artifactId, exact.
func TestMavenNames(t *testing.T) {
	if k, ok := FromOSV("Maven"); !ok || k != "maven" {
		t.Fatal(k, ok)
	}
	for name, valid := range map[string]bool{"org.apache.logging.log4j:log4j-core": true, "com.fasterxml.jackson.core:jackson-databind": true,
		"io.netty:netty-codec-http2": true, "org.apache.logging.log4j/log4j-core": false, "log4j-core": false, "a:b:c": false,
		":x": false, "x:": false, "a b:c": false, "org.example:x\n": false} {
		if Normalize("maven", name) != name || ValidName("maven", name) != valid {
			t.Errorf("%q: valid %v", name, ValidName("maven", name))
		}
	}
	if ValidName("npm", "a:b") {
		t.Error("a colon outside Maven")
	}
}

// the release is part of the key, and every
// release of a family is a key Inbound takes, loaded or not, so a release
// the data lacks reads "advisory data not loaded" instead of being refused.
func TestDistributionKeys(t *testing.T) {
	for osv, key := range map[string]string{"Ubuntu:22.04:LTS": "deb-ubuntu-22.04", "Ubuntu:20.04:LTS": "deb-ubuntu-20.04",
		"Ubuntu:25.10": "deb-ubuntu-25.10", "Debian:12": "deb-debian-12", "Debian:3": "deb-debian-3"} {
		if k, ok := FromOSV(osv); !ok || k != key || !IsCovered(key) || !IsDistro(key) {
			t.Errorf("%s: %s %v", osv, k, ok)
		}
	}
	if k, ok := FromOSVPro("Ubuntu:Pro:20.04:LTS"); !ok || k != "deb-ubuntu-20.04" {
		t.Errorf("pro: %s %v", k, ok)
	}
	for _, osv := range []string{"Ubuntu:Pro:FIPS-updates:22.04:LTS", "Ubuntu:Pro:Realtime:24.04:LTS", "Ubuntu:22.04:LTS", "Ubuntu:Pro:25.10"} {
		if _, ok := FromOSVPro(osv); ok {
			t.Errorf("%q mapped as Pro", osv)
		}
	}
	// A release no archive has yet is still a key: "not loaded", not refused.
	for _, key := range []string{"deb-ubuntu-27.04", "deb-ubuntu-14.04", "deb-debian-15"} {
		if !IsCovered(key) {
			t.Errorf("%s refused", key)
		}
	}
	for _, key := range []string{"deb", "deb-ubuntu", "deb-ubuntu-22.4", "deb-ubuntu-22.04.3", "deb-ubuntu-jammy", "deb-alpine-3.20", "apk", "rpm"} {
		if IsCovered(key) {
			t.Errorf("%s covered", key)
		}
	}
	for c, want := range map[[2]string]string{{"ubuntu", "ubuntu-22.04"}: "deb-ubuntu-22.04", {"ubuntu", "jammy"}: "deb-ubuntu-22.04",
		{"ubuntu", "22.04"}: "deb-ubuntu-22.04", {"ubuntu", "resolute"}: "deb-ubuntu-26.04", {"debian", "debian-12.4"}: "deb-debian-12",
		{"debian", "bookworm"}: "deb-debian-12", {"Ubuntu", "Noble"}: "deb-ubuntu-24.04"} {
		if k, ok := DistroKey(c[0], c[1]); !ok || k != want {
			t.Errorf("%v: %s %v", c, k, ok)
		}
	}
	for _, c := range [][2]string{{"ubuntu", "nosuchname"}, {"ubuntu", ""}, {"ubuntu", "22.04.3"}, {"alpine", "3.20"}, {"debian", "sid"}} {
		if k, ok := DistroKey(c[0], c[1]); ok {
			t.Errorf("%v: %s", c, k)
		}
	}
	for name, valid := range map[string]bool{"openssl": true, "linux-hwe-6.8": true, "libstdc++6": true, "gcc-12": true, "a": false,
		"OpenSSL": false, "-x": false, "lib/x": false, "lib_x": false} {
		if ValidName("deb-ubuntu-22.04", name) != valid {
			t.Errorf("%q: valid %v", name, !valid)
		}
	}
	for v, valid := range map[string]bool{"1:3.0.2-0ubuntu1.10": true, "1.18.0-6ubuntu14.4": true, "1.0~rc1+dfsg-1": true, "": true,
		"1.0 2": false, "1.0/2": false} {
		if ValidVersion("deb-ubuntu-22.04", v) != valid {
			t.Errorf("version %q: valid %v", v, !valid)
		}
	}
	if ValidVersion("npm", "1:2.0") || Label("deb-ubuntu-22.04") != "Ubuntu 22.04" || Label("deb-debian-12") != "Debian 12" {
		t.Error("epoch outside deb, or label")
	}
}

// RPM families, Hex, Pub, and GitHub Actions are covered, with
// OSV mappings, name normalization/validation, and public registry hosts.
func TestRPMHexPubGHA(t *testing.T) {
	for osv, key := range map[string]string{
		"Hex":                              "hex",
		"Pub":                              "pub",
		"GitHub Actions":                   "githubactions",
		"Rocky Linux:8":                    "rpm-rocky-8",
		"Rocky Linux:9":                    "rpm-rocky-9",
		"Rocky Linux:10":                   "rpm-rocky-10",
		"AlmaLinux:8":                      "rpm-alma-8",
		"AlmaLinux:9":                      "rpm-alma-9",
		"AlmaLinux:10":                     "rpm-alma-10",
		"Red Hat:enterprise_linux:8":       "rpm-rhel-8",
		"Red Hat:enterprise_linux:9::base": "rpm-rhel-9",
		"Red Hat:enterprise_linux:10::app": "rpm-rhel-10",
		"Red Hat:enterprise_linux:10::fastdatapath": "rpm-rhel-10",
		"Red Hat:enterprise_linux:10.0":             "rpm-rhel-10",
		"Red Hat:enterprise_linux:10.1":             "rpm-rhel-10",
		"Red Hat:enterprise_linux:10.2":             "rpm-rhel-10",
		"Red Hat:enterprise_linux:10.3":             "rpm-rhel-10",
		"Red Hat:enterprise_linux:10.2::appstream":  "rpm-rhel-10",
		"openSUSE:Leap 15.6":                        "rpm-opensuse-15.6",
		"openSUSE:Leap 16.0":                        "rpm-opensuse-16.0",
	} {
		if k, ok := FromOSV(osv); !ok || k != key || !IsCovered(key) || IsWaiting(key) {
			t.Errorf("%q -> (%q, %v), covered=%v waiting=%v", osv, k, ok, IsCovered(key), IsWaiting(key))
		}
	}
	for _, bad := range []string{
		"Rocky Linux:9.4", "AlmaLinux:", "Red Hat:enterprise_linux:9:app",
		"Red Hat:enterprise_linux:10.", "Red Hat:enterprise_linux:10.a",
		"Red Hat:enterprise_linux_eus:10.0", "Red Hat:enterprise_linux_nvidia:10::el10",
		"openSUSE:Tumbleweed", "openSUSE:Leap 15", "SUSE:15.6", "Fedora:41", "GitHubActions",
	} {
		if k, ok := FromOSV(bad); ok {
			t.Errorf("FromOSV(%q) = %q, want unmapped", bad, k)
		}
	}
	// Unloaded RPM releases are covered (accepted by --covers, wait until loaded under 0014).
	for _, k := range []string{"rpm-fedora-41", "rpm-amzn-2023", "rpm-sles-15.6"} {
		if !IsCovered(k) || IsWaiting(k) || !IsAccepted(k) {
			t.Errorf("%s: covered=%v waiting=%v accepted=%v", k, IsCovered(k), IsWaiting(k), IsAccepted(k))
		}
	}
	// githubactions is no longer Counted for new collectors, but remains an
	// accepted legacy omitted_by_type wire key for older collectors/retries.
	if CountKey("githubactions") != "other" {
		t.Errorf("CountKey(githubactions) = %q, want other", CountKey("githubactions"))
	}
	if !IsAcceptedCountKey("githubactions") || !IsAcceptedCountKey("other") || IsAcceptedCountKey("zqcorp") {
		t.Error("IsAcceptedCountKey mismatch")
	}
	// GitHub Actions name normalization and validation.
	for _, c := range []struct {
		in, out string
		valid   bool
	}{
		{"Actions/Checkout", "actions/checkout", true},
		{"github/codeql-action/analyze", "github/codeql-action", true},
		{"my_org/my.action/sub/dir", "my_org/my.action", true},
		{"single-segment", "single-segment", false},
		{"-bad/repo", "-bad/repo", false},
		{"owner/repo@v4", "owner/repo@v4", false},
		{"owner/repo/", "owner/repo", true},
		{"owner//repo", "owner/", false},
	} {
		got := Normalize("githubactions", c.in)
		if got != c.out || ValidName("githubactions", got) != c.valid {
			t.Errorf("githubactions %q -> %q valid=%v, want %q valid=%v", c.in, got, ValidName("githubactions", got), c.out, c.valid)
		}
	}
	if ValidName("githubactions", "Actions/Checkout") {
		t.Error("non-normalized uppercase githubactions name accepted")
	}
	// Public registry hosts for hex and pub.
	for _, tc := range []struct {
		eco, host     string
		public, known bool
	}{
		{"hex", "hex.pm", true, true},
		{"hex", "repo.hex.pm", true, true},
		{"hex", "private.hex.example", false, true},
		{"pub", "pub.dev", true, true},
		{"pub", "pub.dartlang.org", true, true},
		{"pub", "private.pub.example", false, true},
	} {
		if pub, known := PublicHost(tc.eco, tc.host); pub != tc.public || known != tc.known {
			t.Errorf("PublicHost(%q,%q) = (%v,%v), want (%v,%v)", tc.eco, tc.host, pub, known, tc.public, tc.known)
		}
	}
}
