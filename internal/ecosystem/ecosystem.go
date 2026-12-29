// Package ecosystem defines public package and version formats used by the collectors.
package ecosystem

import (
	"regexp"
	"strings"
)

// Covered lists the inventory keys PatchKeep matches, in display order.
var Covered = []string{"npm", "golang", "cargo", "pypi", "gem", "nuget", "composer", "maven", "hex", "pub", "githubactions", "os-macos", "brew", "brew-cask"}

// osvNames maps an OSV ecosystem name to its inventory key.
var osvNames = map[string]string{"Go": "golang", "npm": "npm", "crates.io": "cargo", "PyPI": "pypi",
	"RubyGems": "gem", "NuGet": "nuget", "Packagist": "composer", "Maven": "maven",
	"Hex": "hex", "Pub": "pub", "GitHub Actions": "githubactions", "os-macos": "os-macos",
	"brew": "brew", "brew-cask": "brew-cask"}

// Distribution families: the release is
// part of the key, deb-ubuntu-22.04 or deb-debian-12, so the "advisory data
// not loaded" rule works per release. Every release of a
// family is a key Inbound takes, loaded or not: a release the OSV revision
// holds no advisory of (a new one, an end-of-life one, one the import left
// out) reads "advisory data not loaded", never clean.
var (
	ubuntuKey = regexp.MustCompile(`^deb-ubuntu-[0-9]{2}\.[0-9]{2}$`)
	debianKey = regexp.MustCompile(`^deb-debian-[0-9]{1,2}$`)
	// OSV names: "Ubuntu:22.04:LTS" and "Ubuntu:25.10" (the standard
	// archive of one release) and "Debian:12". Ubuntu:Pro:*, FIPS,
	// Realtime and the vendor variants are other archives
	// and are not mapped.
	ubuntuOSV = regexp.MustCompile(`^Ubuntu:([0-9]{2}\.[0-9]{2})(:LTS)?$`)
	ubuntuPro = regexp.MustCompile(`^Ubuntu:Pro:([0-9]{2}\.[0-9]{2}):LTS$`)
	debianOSV = regexp.MustCompile(`^Debian:([0-9]{1,2})$`)
)

// Alpine: apk-alpine-3.20, the release
// cut to major.minor as Alpine's advisories name it (Alpine:v3.20). Matched
// with apk-tools' version order. Names are origin (source) packages.
var (
	alpineKey = regexp.MustCompile(`^apk-alpine-[0-9]{1,2}\.[0-9]{1,2}$`)
	alpineOSV = regexp.MustCompile(`^Alpine:v([0-9]{1,2}\.[0-9]{1,2})$`)
	// RPM families:
	// rpm-<distribution>-<release>, the release as the distribution's
	// advisories name it: the major for the Enterprise Linux family and
	// Amazon Linux, the whole release for Fedora, major.minor for SUSE.
	// Red Hat OSV uses <major>(::<repo>) for RHEL <=9 / fastdatapath and
	// <major>.<minor> (e.g. 10.0..10.3) for RHEL 10+.
	rpmKey      = regexp.MustCompile(`^rpm-((rhel|rocky|alma|centos|ol)-[0-9]{1,2}|amzn-(2|20[0-9]{2})|fedora-[0-9]{2,3}|(opensuse|sles)-[0-9]{2}\.[0-9])$`)
	rockyOSV    = regexp.MustCompile(`^Rocky Linux:([0-9]{1,2})$`)
	almaOSV     = regexp.MustCompile(`^AlmaLinux:([0-9]{1,2})$`)
	rhelOSV     = regexp.MustCompile(`^Red Hat:enterprise_linux:([0-9]{1,2})(?:\.[0-9]+)?(?:::|$)`)
	opensuseOSV = regexp.MustCompile(`^openSUSE:Leap ([0-9]{2}\.[0-9])$`)
)

// IsDistro reports whether key is a distribution release key: deb-ubuntu-NN.NN,
// deb-debian-N, apk-alpine-N.N or rpm-<distribution>-<release>.
func IsDistro(key string) bool {
	return ubuntuKey.MatchString(key) || debianKey.MatchString(key) || alpineKey.MatchString(key) || rpmKey.MatchString(key)
}

// IsDeb reports a Debian or Ubuntu release key.
func IsDeb(key string) bool { return ubuntuKey.MatchString(key) || debianKey.MatchString(key) }

// IsAlpine reports an Alpine release key.
func IsAlpine(key string) bool { return alpineKey.MatchString(key) }

// IsRPM reports an RPM release key.
func IsRPM(key string) bool { return rpmKey.MatchString(key) }

// IsCovered reports whether key is a matched ecosystem: one of Covered, or a
// release key of a family PatchKeep has a version order for (deb, apk, rpm). A
// release with no advisory data loaded still reads "advisory data not
// loaded", never clean. --covers takes only these.
func IsCovered(key string) bool {
	for _, c := range Covered {
		if c == key {
			return true
		}
	}
	return IsDeb(key) || IsAlpine(key) || IsRPM(key)
}

// Waiting lists the package types the collector sends although nothing
// matches them yet: public
// registries and package managers whose names and versions are stored so
// that they match, with no new collection, once their advisory data is
// loaded.
var Waiting = []string{"swift", "cocoapods", "cran", "hackage", "luarocks", "os-windows", "os-linux-kernel"}

// IsWaiting reports a key Inbound takes and nothing matches yet.
func IsWaiting(key string) bool {
	for _, w := range Waiting {
		if w == key {
			return true
		}
	}
	return false
}

// IsAccepted reports a key Inbound and report.accept take: matched or
// waiting.
func IsAccepted(key string) bool { return IsCovered(key) || IsWaiting(key) }

// Counted lists the package types the collector recognises but never
// sends by name: their names can be a private
// repository, registry path or image. Each is counted under its own key in
// omitted_by_type; any other type is counted as "other".
var Counted = []string{"alpm", "bitbucket", "bitnami", "conan", "conda", "cpan", "docker", "generic", "github",
	"huggingface", "julia", "mlflow", "oci", "opam", "otp", "qpkg", "swid", "vscode-extension"}

// LegacyCounted lists count keys previously in Counted that have since been
// promoted to Covered. Inbound and report.accept continue to accept
// them in omitted_by_type so older collectors and spooled retries never fail
// after a server upgrade.
var LegacyCounted = []string{"githubactions"}

// CountKey is the omitted_by_type key of a purl type: its own name when
// Counted lists it, else "other".
func CountKey(typ string) string {
	for _, c := range Counted {
		if c == typ {
			return c
		}
	}
	return "other"
}

// IsAcceptedCountKey reports whether k is an allowed omitted_by_type key on the
// wire: "other", any current Counted key, or any LegacyCounted key.
func IsAcceptedCountKey(k string) bool {
	if k == "other" {
		return true
	}
	for _, c := range Counted {
		if c == k {
			return true
		}
	}
	for _, l := range LegacyCounted {
		if l == k {
			return true
		}
	}
	return false
}

// AlpineKey returns the key of an Alpine release as /etc/os-release
// (VERSION_ID "3.20.3") or a purl distro qualifier ("alpine-3.20.3",
// "3.20") states it, cut to major.minor. "edge" and anything else is not
// a release: ok is false.
func AlpineKey(distro string) (string, bool) {
	d := strings.TrimPrefix(strings.ToLower(distro), "alpine-")
	parts := strings.Split(d, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return "", false
	}
	k := "apk-alpine-" + parts[0] + "." + parts[1]
	for _, p := range parts {
		if p == "" || strings.Trim(p, "0123456789") != "" {
			return "", false
		}
	}
	return k, alpineKey.MatchString(k)
}

// rpmVendors maps an /etc/os-release ID (and a purl rpm namespace) to its
// key family. Derivatives not listed are not guessed.
var rpmVendors = map[string]string{"rhel": "rhel", "redhat": "rhel", "rocky": "rocky", "almalinux": "alma", "alma": "alma",
	"centos": "centos", "ol": "ol", "oracle": "ol", "amzn": "amzn", "amazon": "amzn", "fedora": "fedora",
	"opensuse-leap": "opensuse", "opensuse": "opensuse", "sles": "sles", "suse": "sles"}

// RPMVendor reports an RPM distribution RPMKey knows.
func RPMVendor(vendor string) bool { _, ok := rpmVendors[strings.ToLower(vendor)]; return ok }

// RPMKey returns the key of an RPM distribution and release: the ID and
// VERSION_ID of /etc/os-release, or a purl's namespace and distro
// qualifier ("rocky-9.3", "9.3"). ok is false for anything not listed.
func RPMKey(vendor, distro string) (string, bool) {
	fam, ok := rpmVendors[strings.ToLower(vendor)]
	if !ok {
		return "", false
	}
	d := strings.ToLower(distro)
	if i := strings.LastIndex(d, "-"); i >= 0 {
		d = d[i+1:]
	}
	parts := strings.Split(d, ".")
	switch fam {
	case "opensuse", "sles":
		if len(parts) < 2 {
			return "", false
		}
		d = parts[0] + "." + parts[1]
	default:
		d = parts[0]
	}
	k := "rpm-" + fam + "-" + d
	return k, rpmKey.MatchString(k)
}

// FromOSV returns the inventory key of an OSV ecosystem name, or false for
// an ecosystem PatchKeep does not cover.
func FromOSV(osv string) (string, bool) {
	if m := alpineOSV.FindStringSubmatch(osv); m != nil {
		return "apk-alpine-" + m[1], true
	}
	if m := ubuntuOSV.FindStringSubmatch(osv); m != nil {
		return "deb-ubuntu-" + m[1], true
	}
	if m := debianOSV.FindStringSubmatch(osv); m != nil {
		return "deb-debian-" + m[1], true
	}
	if m := rockyOSV.FindStringSubmatch(osv); m != nil {
		return "rpm-rocky-" + m[1], true
	}
	if m := almaOSV.FindStringSubmatch(osv); m != nil {
		return "rpm-alma-" + m[1], true
	}
	if m := rhelOSV.FindStringSubmatch(osv); m != nil {
		return "rpm-rhel-" + m[1], true
	}
	if m := opensuseOSV.FindStringSubmatch(osv); m != nil {
		return "rpm-opensuse-" + m[1], true
	}
	k, ok := osvNames[osv]
	return k, ok
}

// FromOSVPro returns the release key of Ubuntu Pro's own archive of an LTS
// release ("Ubuntu:Pro:20.04:LTS" is deb-ubuntu-20.04). Its entries name a
// release's packages that Ubuntu tracks only for Pro. The importer uses
// one only where the standard archive has no entry for the same advisory,
// package and release. FIPS, Realtime and the vendor variants are other
// builds and have no key.
func FromOSVPro(osv string) (string, bool) {
	if m := ubuntuPro.FindStringSubmatch(osv); m != nil {
		return "deb-ubuntu-" + m[1], true
	}
	return "", false
}

// DistroKey returns the key of a purl's deb vendor and distro qualifier:
// "ubuntu" with "ubuntu-22.04", "22.04" or a codename ("jammy"), "debian"
// with "debian-12", "12" or "bookworm". A point release ("debian-12.4") is
// cut to its major release, which is how Debian's advisories name it. ok is
// false for anything else: an unknown codename is not guessed.
func DistroKey(vendor, distro string) (string, bool) {
	d := strings.ToLower(distro)
	switch strings.ToLower(vendor) {
	case "ubuntu":
		d = strings.TrimPrefix(d, "ubuntu-")
		if c, ok := ubuntuCodenames[d]; ok {
			d = c
		}
		k := "deb-ubuntu-" + d
		return k, ubuntuKey.MatchString(k)
	case "debian":
		d = strings.TrimPrefix(d, "debian-")
		if c, ok := debianCodenames[d]; ok {
			d = c
		}
		d, _, _ = strings.Cut(d, ".")
		k := "deb-debian-" + d
		return k, debianKey.MatchString(k)
	}
	return "", false
}

// The codenames as /etc/os-release (VERSION_CODENAME) and Ubuntu's own
// purls (distro=jammy) write them.
var ubuntuCodenames = map[string]string{"trusty": "14.04", "xenial": "16.04", "bionic": "18.04", "focal": "20.04",
	"jammy": "22.04", "lunar": "23.04", "mantic": "23.10", "noble": "24.04", "oracular": "24.10", "plucky": "25.04",
	"questing": "25.10", "resolute": "26.04"}
var debianCodenames = map[string]string{"stretch": "9", "buster": "10", "bullseye": "11", "bookworm": "12", "trixie": "13", "forky": "14"}

// Label is the console's name for a key: "Ubuntu 22.04" for a release
// key, else the key itself.
func Label(key string) string {
	switch {
	case ubuntuKey.MatchString(key):
		return "Ubuntu " + strings.TrimPrefix(key, "deb-ubuntu-")
	case debianKey.MatchString(key):
		return "Debian " + strings.TrimPrefix(key, "deb-debian-")
	case alpineKey.MatchString(key):
		return "Alpine " + strings.TrimPrefix(key, "apk-alpine-")
	case key == "os-macos":
		return "macOS"
	case key == "brew":
		return "Homebrew"
	case key == "brew-cask":
		return "Homebrew cask"
	case key == "os-windows":
		return "Windows"
	case key == "os-linux-kernel":
		return "Linux kernel"
	}
	return key
}

// Normalize returns the name in the form both sides store: crates.io
// names lowercase (crates.io refuses a crate whose name differs from an
// existing one only by case); PyPI names in PEP 503 normal form
// (lowercase, each run of "-", "_" and "." one "-"); NuGet IDs lowercase
// (NuGet compares them without case); Composer vendor/name lowercase
// (Packagist names are lowercase). npm, Go, gem and Maven
// (groupId:artifactId) names are exact.
func Normalize(key, name string) string {
	switch key {
	case "cargo", "nuget", "composer", "os-macos", "os-windows", "os-linux-kernel", "brew", "brew-cask":
		return strings.ToLower(name)
	case "githubactions":
		low := strings.ToLower(name)
		parts := strings.Split(low, "/")
		if len(parts) >= 2 {
			return parts[0] + "/" + parts[1]
		}
		return low
	case "pypi":
		return pep503.ReplaceAllString(strings.ToLower(name), "-")
	}
	return name
}

var pep503 = regexp.MustCompile(`[-_.]+`)

var (
	// Inbound's character rule, shared by every ecosystem.
	namePattern    = regexp.MustCompile(`^[@A-Za-z0-9][A-Za-z0-9@._/+~-]{0,254}$`)
	versionPattern = regexp.MustCompile(`^[A-Za-z0-9._+~-]{0,128}$`)
	// A normalised crates.io name: ASCII alphanumerics, "-" and "_",
	// starting with a letter or digit, at most 64 characters.
	cargoName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	// A PEP 503 normalised name of a valid PEP 508 name.
	pypiName = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	// A gem name as rubygems.org takes it.
	gemName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	// A lowercase NuGet ID: NuGet's "^\w+([.-]\w+)*$", at most 100.
	nugetName = regexp.MustCompile(`^[a-z0-9_]+([.-][a-z0-9_]+)*$`)
	// Packagist's vendor/name rule, lowercase.
	composerName = regexp.MustCompile(`^[a-z0-9]([_.-]?[a-z0-9]+)*/[a-z0-9](([_.]|-{1,2})?[a-z0-9]+)*$`)
	// groupId:artifactId, the form OSV and Maven coordinates use; the
	// only name with a ":", so it has its own rule.
	mavenName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*:[A-Za-z0-9_][A-Za-z0-9_.-]*$`)
	// PEP 440 writes an epoch with "!".
	pypiVersion = regexp.MustCompile(`^[A-Za-z0-9._+~!-]{0,128}$`)
	// A Debian source package name (Policy 5.6.1): lowercase letters,
	// digits, "+", "-" and ".", at least two, starting with a letter or
	// digit. Names are exact on both sides.
	debName = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{1,99}$`)
	// A dpkg version's characters: an epoch is written with ":".
	debVersion = regexp.MustCompile(`^[A-Za-z0-9.+~:-]{0,128}$`)
	// An Alpine package name (apk-tools' apk_pkg_valid_name, abuild's
	// pkgname rule): letters, digits, "+", "-", "." and "_", starting with a
	// letter or digit. Exact on both sides.
	apkName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]{0,99}$`)
	// An apk version's characters (apk_version_validate's alphabet).
	apkVersion = regexp.MustCompile(`^[0-9a-z._~-]{0,128}$`)
	// An RPM package name (rpm's own rule is loose; these are the
	// characters every distribution uses) and an [epoch:]version-release.
	rpmName    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]{0,99}$`)
	rpmVersion = regexp.MustCompile(`^[A-Za-z0-9._+~:-]{0,128}$`)
	// A Homebrew formula or cask token: lowercase letters, digits and
	// "@+._-" (openssl@3, gtk+3), as Homebrew's own naming rules allow.
	brewName = regexp.MustCompile(`^[a-z0-9][a-z0-9@+._-]{0,99}$`)
	// Hex and Pub names are lowercase identifiers on their registries.
	hexName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,99}$`)
	pubName = regexp.MustCompile(`^[a-z0-9_]{1,100}$`)
	// GitHub Actions names: canonical lowercase owner/repo (subpaths normalized to owner/repo so
	// github/codeql-action/analyze matches repository-level OSV advisories like github/codeql-action).
	ghaName = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]*/[a-z0-9_.-]+$`)
	// Standalone OS product names: e.g. "macos", "windows", "linux-kernel".
	osName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
)

// ValidName reports whether name is a normalised name of the ecosystem that
// Inbound takes. A name that is not in normal form is refused, so a row can
// never miss the advisories of its own package by spelling.
func ValidName(key, name string) bool {
	if key == "maven" {
		return len(name) <= 255 && mavenName.MatchString(name)
	}
	switch {
	case IsDeb(key):
		return debName.MatchString(name)
	case IsAlpine(key):
		return apkName.MatchString(name)
	case IsRPM(key):
		return rpmName.MatchString(name)
	}
	if !IsAccepted(key) || !namePattern.MatchString(name) {
		return false
	}
	switch key {
	case "cargo":
		return cargoName.MatchString(name)
	case "pypi":
		return pypiName.MatchString(name)
	case "gem":
		return gemName.MatchString(name)
	case "nuget":
		return len(name) <= 100 && nugetName.MatchString(name)
	case "composer":
		return composerName.MatchString(name)
	case "brew", "brew-cask":
		return brewName.MatchString(name)
	case "hex":
		return hexName.MatchString(name)
	case "pub":
		return pubName.MatchString(name)
	case "githubactions":
		return len(name) <= 255 && ghaName.MatchString(name)
	case "os-macos", "os-windows", "os-linux-kernel":
		return osName.MatchString(name)
	}
	return true
}

// ValidVersion reports whether v has only the characters Inbound takes for
// a version of the ecosystem ("" is an unknown version).
func ValidVersion(key, v string) bool {
	if key == "pypi" {
		return pypiVersion.MatchString(v)
	}
	switch {
	case IsDeb(key):
		return debVersion.MatchString(v)
	case IsAlpine(key):
		return apkVersion.MatchString(v)
	case IsRPM(key):
		return rpmVersion.MatchString(v)
	}
	return IsAccepted(key) && versionPattern.MatchString(v)
}

// publicHosts are the public registry and download hosts of each
// ecosystem other than npm (whose rule is in the collector). A download
// location on any other host marks a private registry.
var publicHosts = map[string][]string{
	"cargo": {"crates.io", "static.crates.io", "index.crates.io"},
	"pypi":  {"pypi.org", "files.pythonhosted.org", "pypi.python.org"},
	"gem":   {"rubygems.org", "index.rubygems.org"},
	"nuget": {"api.nuget.org", "www.nuget.org", "globalcdn.nuget.org"},
	"maven": {
		"repo1.maven.org",
		"repo.maven.apache.org",
		"central.sonatype.com",
		"oss.sonatype.org",
		"s01.oss.sonatype.org",
		"ossrh-staging-api.central.sonatype.com",
		"repo.spring.io",
		"repository.apache.org",
		"archive.apache.org",
		"dlcdn.apache.org",
		"downloads.apache.org",
		"maven.google.com",
		"dl.google.com",
		"plugins.gradle.org",
		"repository.jboss.org",
		"maven.repository.redhat.com",
		"repo.eclipse.org",
		"packages.confluent.io",
	},
	"hex": {"hex.pm", "repo.hex.pm"},
	"pub": {"pub.dev", "pub.dartlang.org"},
	// Composer has no download-host rule: a dist URL is usually a code
	// host's archive.
}

// PublicHost reports whether host is a public registry host of the
// ecosystem. An ecosystem without a list has no download-host rule.
func PublicHost(key, host string) (public, known bool) {
	hosts, ok := publicHosts[key]
	if !ok {
		return false, false
	}
	for _, h := range hosts {
		if h == host {
			return true, true
		}
	}
	return false, true
}

// DebVersion checks dpkg versions: [epoch:]upstream[-revision], the
// epoch decimal, the upstream starting with a digit, the revision of
// letters, digits, "+", "." and "~". "" (unknown) is accepted.
func DebVersion(v string) bool {
	if v == "" {
		return true
	}
	rest := v
	if e, r, found := strings.Cut(v, ":"); found {
		if !debEpoch.MatchString(e) || r == "" {
			return false
		}
		rest = r
	}
	up := rest
	if h := strings.LastIndex(rest, "-"); h >= 0 {
		up = rest[:h]
		if !debRevision.MatchString(rest[h+1:]) {
			return false
		}
	}
	return debUpstream.MatchString(up)
}

var (
	debEpoch    = regexp.MustCompile(`^[0-9]+$`)
	debRevision = regexp.MustCompile(`^[0-9A-Za-z.+~]+$`)
	debUpstream = regexp.MustCompile(`^[0-9][0-9A-Za-z.+~:-]*$`)
)
