// Package collect is the owner's collector: it reads a
// CycloneDX or SPDX JSON document, an Inbound projection or a Go binary,
// projects it locally to public rows of the covered ecosystems, spools the run and posts it
// to Inbound until Inbound acknowledges it. It never opens a database and
// makes no request other than POST /v1/reports.
package collect

import (
	"bytes"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"os"
	"path"
	"regexp"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"

	eco "github.com/PatchKeep/collectors/internal/ecosystem"
	"github.com/PatchKeep/collectors/internal/reportwire"
)

// Row is one outgoing component, exactly as Inbound takes it.
type Row struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	// Declared is an enforced go.mod floor, only on golang/stdlib with an
	// unknown version. Omitted when empty, so every other row
	// encodes exactly as before.
	Declared string `json:"declared,omitempty"`
}

// Identity is an ecosystem/name pair, the unit of Track and Keep local.
func (r Row) Identity() string { return r.Ecosystem + "/" + r.Name }

// Held is an npm or Go identity that is not a recognized public package. It
// stays on the owner's machine unless the owner chooses Track.
type Held struct {
	Row
	Reason string
}

// Projection is what one input becomes. Rows are sent; everything else is
// counted in Omitted and never leaves the machine.
type Projection struct {
	Format  string
	Rows    []Row  // sorted, unique; includes Tracked
	Tracked []Row  // rows sent only because the owner chose Track
	Pending []Held // awaiting Track or Keep local
	Kept    []Held // the owner chose Keep local
	// NotCovered are distribution packages the review lists by name and
	// never sends, with no choice to make: another
	// publisher's package, an unknown origin or release, a source package
	// not stated. Track cannot send them: their versions mean nothing to
	// the distribution's advisories.
	NotCovered []Held
	// NotCoveredBinaries counts raw binary/component entries omitted under
	// NotCovered (before source-package deduplication) so Review can reconcile
	// source vs binary counts transparently.
	NotCoveredBinaries int
	// KernelHeadersOmitted lists deb kernel source packages omitted locally
	// because only userspace header/doc packages (e.g. linux-libc-dev,
	// linux-headers-*) are installed with no linux-image-* binary.
	KernelHeadersOmitted []Row
	KernelHeaderBinaries int
	// DevOmitted records the number of npm devDependencies excluded by default
	// during lockfile extraction (local --review display only).
	DevOmitted int
	// Counted holds omissions that cannot be tracked, by reason, without
	// names: they may be file paths or other package types.
	Counted map[string]int
	// ByType counts the rows of package types the collector never sends by
	// name, by eco.CountKey: a type eco.Counted lists,
	// else "other". Sent as omitted_by_type; numbers only.
	ByType  map[string]int
	Omitted int
	// Packages counts the npm and Go packages the input lists other than
	// its own subject, sent or held. Zero means the input lists none.
	Packages int
	// Floor is the collector's reading of a module list's go.mod facts.
	Floor Floor
	// InferredOrigin reports whether any sent row used origin="image-inferred"
	//, so local --review prints the provenance caveat.
	InferredOrigin bool
	// ExcludedMounts lists container mount destinations excluded from export
	//, surfaced in local --review only (never sent to Inbound).
	ExcludedMounts []string
	// ImageDigest, ImagePlatform, and LiveTargetKind record local review/freshness
	// metadata from CycloneDX properties; never sent to Inbound.
	ImageDigest    string
	ImagePlatform  string
	LiveTargetKind string
	// WorkloadClass is the coarse closed-enum billing class ("repo" | "host" | "k8s",
	//  sent optionally to Inbound when locally known; never holds topology.
	WorkloadClass string
	// SameOrgPatterns lists Go org patterns derived from the repository's own
	// main module path(s), surfaced locally so the CLI can
	// offer to persist them into source.json private_patterns.
	SameOrgPatterns []string
	// HostRuntime carries bounded Linux host runtime facts (running kernel
	// release and reboot-required flag) sent optionally with host reports.
	HostRuntime *HostRuntime
	// HostCandidateUpdates and HostManualRoots are local-only --review hints
	// derived from apt-cache policy / apt-mark; never sent to Inbound.
	HostCandidateUpdates int
	HostManualRoots      []string
}

// HostRuntime carries bounded Linux host runtime metadata (ADR-0095 UH7, SEC-05).
// No hostnames, IP addresses, paths, or service lists ever leave the host.
type HostRuntime struct {
	RunningKernel  string `json:"running_kernel,omitempty"`
	RebootRequired *bool  `json:"reboot_required,omitempty"`
}

var runningKernelPattern = regexp.MustCompile(`^[0-9][A-Za-z0-9.+~_-]{0,95}$`)

func validHostRuntime(hr *HostRuntime) bool {
	if hr == nil {
		return true
	}
	if hr.RunningKernel == "" && hr.RebootRequired == nil {
		return false
	}
	if hr.RunningKernel != "" && !runningKernelPattern.MatchString(hr.RunningKernel) {
		return false
	}
	return true
}

// Rules are the owner's private patterns and choices for one source.
type Rules struct {
	Private []string // Go-style path patterns, for example "@corp/*" or "git.corp.example/*"
	Consent Consent
	// LocalSubjects holds lowercase "ecosystem/name" identities declared by
	// immediate workspace manifests (package.json, pyproject.toml, uv.lock,
	// go.mod, Cargo.toml) when projecting a piped or file SBOM.
	LocalSubjects map[string]bool
}

// The fixed refusals. None carries input bytes, a path or a host.
var (
	ErrMalformed = errors.New("collect: input is not CycloneDX, SPDX 2 or projection JSON, or a Go binary; nothing sent")
	ErrTooLarge  = errors.New("collect: input exceeds 64 MiB; nothing sent")
	ErrTooMany   = errors.New("collect: inventory exceeds the staged-run bounds (16 requests, 65536 rows); nothing sent")
)

// MaxInput bounds the file the collector reads; MaxRunRows bounds a run.
const MaxInput, MaxRunRows = 64 << 20, reportwire.MaxRows * reportwire.MaxChunks

// Reasons for holding or counting an entry.
const (
	reasonPrivate        = "matches a private pattern"
	reasonSameOrg        = "shares org with this repo — likely private"
	reasonRegistry       = "names a registry or download location"
	reasonHost           = "internal or unqualified host"
	reasonVersion        = "local or unpublished version"
	reasonNoPurl         = "no package URL"
	reasonBadPurl        = "malformed package URL"
	reasonName           = "name Inbound cannot take"
	reasonReserved       = "reserved drill name"
	reasonLocal          = "local replacement"
	reasonLocalWorkspace = "matches a local project in this directory"
	reasonSubject        = "the inventory's own subject, not a dependency"
	reasonChosen         = "looks public; kept local by your choice"
	// Distribution packages, listed and never sent.
	reasonPublisher = "installed from another publisher; not covered"
	reasonOrigin    = "origin unknown; not covered"
	reasonBackports = "installed from the distribution's backports; not covered"
	reasonNoOrigin  = "origin not stated (only the PatchKeep host scan states it); not covered"
	reasonRelease   = "distribution release unknown; not covered"
	reasonSource    = "source package not stated; not covered"
	reasonDebVer    = "version not in dpkg form; not covered"
	reasonDistro    = "distribution not supported yet; not covered"
	reasonDebPriv   = "matches a private pattern; not covered"
	reasonApkVer    = "version not in apk form; not covered"
	reasonRpmVer    = "version not in rpm form; not covered"
	// Homebrew: only homebrew/core formulae and homebrew/cask
	// casks are public. Any other tap may be private; the owner chooses.
	reasonTap   = "from another tap"
	reasonNoTap = "tap not stated"
)

// listed are the reasons whose rows the review names under NotCovered.
var listed = map[string]bool{reasonPublisher: true, reasonOrigin: true, reasonBackports: true, reasonNoOrigin: true,
	reasonRelease: true, reasonSource: true, reasonDebVer: true, reasonDistro: true, reasonDebPriv: true,
	reasonApkVer: true, reasonRpmVer: true}

// covered names the covered ecosystems in the counted reason; sentWaiting
// the types sent and stored before their advisory data exists.
var (
	covered     = strings.Join(eco.Covered, ", ") + ", deb-ubuntu-<release>, deb-debian-<release>, apk-alpine-<release>, rpm-<distribution>-<release>"
	sentWaiting = strings.Join(eco.Waiting, ", ")
	reasonType  = "package type not monitored (covered: " + covered + "; sent and waiting for data: " + sentWaiting + ")"
)

// Public npm registries; any other download host marks a private registry.
var npmRegistries = map[string]bool{"registry.npmjs.org": true, "registry.yarnpkg.com": true}

// Suffixes of host names that are never public module hosts.
var internalSuffixes = []string{".internal", ".local", ".localhost", ".lan", ".corp", ".home", ".home.arpa",
	".intranet", ".private", ".test", ".example", ".invalid"}

// entry is one input record before projection.
type entry struct {
	purl      string // empty for projection and binary input
	eco       string // set for projection and binary input
	name      string
	version   string
	downloads []string // download/distribution locations named by the input
	local     bool     // a Go replacement by a directory
	// origin is a distribution package's patchkeep:<deb|apk|rpm>:origin
	// property, by property name, which only the PatchKeep host scan
	// writes (absent otherwise).
	origin map[string]string
	// subject is the inventory's own subject: CycloneDX metadata.component,
	// an SPDX package the document describes or a Go binary's main module.
	// It is the owner's application, often unpublished, so it is held.
	subject bool
}

// Project reads one JSON input document. format is "", "cyclonedx", "spdx"
// or "projection"; "" detects the kind.
func Project(data []byte, format string, rules Rules) (Projection, error) {
	if len(data) > MaxInput {
		return Projection{}, ErrTooLarge
	}
	name, entries, omitted, mods, reviewMeta, mainMods, err := fromJSON(data, format)
	if err != nil {
		return Projection{}, err
	}
	p, err := projectWithMainMods(Projection{
		Format:               name,
		Omitted:              omitted,
		ExcludedMounts:       reviewMeta.excludedMounts,
		ImageDigest:          reviewMeta.imageDigest,
		ImagePlatform:        reviewMeta.imagePlatform,
		LiveTargetKind:       reviewMeta.liveTargetKind,
		DevOmitted:           reviewMeta.devOmitted,
		HostRuntime:          reviewMeta.hostRuntime,
		HostCandidateUpdates: reviewMeta.hostCandidateUpdates,
		HostManualRoots:      reviewMeta.hostManualRoots,
	}, entries, rules, mainMods)
	if err != nil {
		return Projection{}, err
	}
	p.Floor = decideFloor(mods)
	applyFloor(&p)
	return p, nil
}

// ProjectBinary reads a Go binary's build information.
func ProjectBinary(file string, rules Rules) (Projection, error) {
	f, err := os.OpenFile(file, os.O_RDONLY|openNonBlockFlag, 0)
	if err != nil {
		return Projection{}, ErrMalformed
	}
	defer f.Close()
	fi, serr := f.Stat()
	if serr != nil || !fi.Mode().IsRegular() {
		return Projection{}, ErrMalformed
	}
	info, err := buildinfo.Read(f)
	if err != nil {
		return Projection{}, ErrMalformed
	}
	return projectWithMainMods(Projection{Format: "Go binary"}, fromBuildInfo(info), rules, nil)
}

var multiTenantGoHosts = map[string]bool{
	"github.com":    true,
	"gitlab.com":    true,
	"bitbucket.org": true,
	"codeberg.org":  true,
	"gitea.com":     true,
	"git.sr.ht":     true,
	"sr.ht":         true,
	"dev.azure.com": true,
}

// goSameOrgPatterns derives Go module path patterns (e.g. "github.com/acme/*")
// from the repository's main module(s) so sibling private modules on public
// VCS hosts are held local by default even when GOPRIVATE is unset.
func goSameOrgPatterns(mainMods []string, entries []entry) []string {
	candidates := append([]string{}, mainMods...)
	for _, e := range entries {
		if e.subject && e.eco == "golang" && e.name != "" {
			candidates = append(candidates, e.name)
		}
	}
	seen := map[string]bool{}
	var out []string
	for _, raw := range candidates {
		mod := strings.TrimSpace(raw)
		if mod == "" {
			continue
		}
		parts := strings.Split(mod, "/")
		host := strings.ToLower(parts[0])
		if !publicHost(mod) {
			continue
		}
		var pat string
		if multiTenantGoHosts[host] {
			if len(parts) < 2 || parts[1] == "" {
				continue
			}
			pat = parts[0] + "/" + parts[1] + "/*"
		} else {
			pat = parts[0] + "/*"
		}
		key := strings.ToLower(pat)
		if !seen[key] {
			seen[key] = true
			out = append(out, pat)
		}
	}
	sort.Strings(out)
	return out
}

func project(p Projection, entries []entry, rules Rules) (Projection, error) {
	return projectWithMainMods(p, entries, rules, nil)
}

func projectWithMainMods(p Projection, entries []entry, rules Rules, mainMods []string) (Projection, error) {
	p.Counted = map[string]int{}
	p.ByType = map[string]int{}
	sameOrg := goSameOrgPatterns(mainMods, entries)
	p.SameOrgPatterns = sameOrg
	rows := map[Row]bool{}
	tracked := map[Row]bool{}
	held := map[Held]bool{}
	kernelHeadersSeen := map[Row]bool{}
	// detect deb kernel source packages that only have userspace
	// header/doc binaries installed (e.g. linux-libc-dev inside LXC or cloud VMs
	// booting a separate kernel flavor) with no linux-image-* binary.
	// On Debian 12/13, booted linux-image-* binaries come from source package
	// linux-signed-* while Debian advisories file kernel CVEs under source
	// package "linux"; preserve "linux" whenever a signed kernel image is
	// installed in the same ecosystem.
	debKernelNonHeader := map[Row]bool{}
	debKernelHeaderCandidate := map[Row]bool{}
	debSignedKernelEco := map[string]bool{}
	for _, e := range entries {
		if !strings.HasPrefix(strings.ToLower(e.purl), "pkg:deb/") {
			continue
		}
		row, _, reason, _ := classify(e, rules.Private, sameOrg)
		if reason != "" || !isKernelSourcePackage(row.Name) {
			continue
		}
		bin := debBinaryName(e.purl)
		if signedKernelMatchesLinux(row.Ecosystem, row.Name) && strings.HasPrefix(bin, "linux-image-") {
			debSignedKernelEco[row.Ecosystem] = true
		}
		if isKernelHeaderOnlyBinary(bin) {
			debKernelHeaderCandidate[row] = true
		} else {
			debKernelNonHeader[row] = true
		}
	}
	for _, e := range entries {
		row, rawName, reason, trackable := classify(e, rules.Private, sameOrg)
		if reason == "" && !e.subject && len(rules.LocalSubjects) > 0 {
			idLower := strings.ToLower(row.Identity())
			rawLower := ""
			if rawName != "" {
				rawLower = row.Ecosystem + "/" + strings.ToLower(rawName)
			}
			if rules.LocalSubjects[idLower] || (rawLower != "" && rules.LocalSubjects[rawLower]) {
				reason = reasonLocalWorkspace
				trackable = true
			}
		}
		if reason == "" && debKernelHeaderCandidate[row] && !debKernelNonHeader[row] && !(row.Name == "linux" && debSignedKernelEco[row.Ecosystem]) {
			if !kernelHeadersSeen[row] {
				kernelHeadersSeen[row] = true
				p.KernelHeadersOmitted = append(p.KernelHeadersOmitted, row)
			}
			p.KernelHeaderBinaries++
			p.Omitted++
			continue
		}
		rawID := ""
		if rawName != "" && !strings.EqualFold(rawName, row.Name) {
			rawID = row.Ecosystem + "/" + strings.ToLower(rawName)
		}
		keptByConsent := rules.Consent.keeps(row.Identity()) || (rawID != "" && rules.Consent.keeps(rawID))
		trackedByConsent := rules.Consent.tracks(row.Identity()) || (rawID != "" && rules.Consent.tracks(rawID))
		if (reason == "" || trackable) && !e.subject {
			p.Packages++
		}
		switch {
		case reason == "" && !e.subject && keepable(row) && keptByConsent:
			// Keep local is the owner's word that a name never leaves the
			// machine, even one that looks public: a workspace or bundled
			// copy npm lists without a download location.
			p.Kept = appendHeld(p.Kept, held, Held{row, reasonChosen})
		case reason == "" && !e.subject && keepable(row) && trackedByConsent:
			// Track of a name that looks public (a workspace copy the owner
			// first kept local) is the owner's choice to send it, and is
			// listed as tracked, so the helper's leak check knows it.
			rows[row], tracked[row] = true, true
			continue
		case reason == "":
			if e.origin[apkOriginProperty] == "image-inferred" || e.origin[debOriginProperty] == "image-inferred" {
				p.InferredOrigin = true
			}
			rows[row] = true
			continue
		case listed[reason]:
			p.NotCovered = appendHeld(p.NotCovered, held, Held{row, reason})
			p.NotCoveredBinaries++
		case !trackable:
			p.Counted[reason]++
			if reason == reasonType {
				p.ByType[row.Ecosystem]++
			}
		case keptByConsent:
			p.Kept = appendHeld(p.Kept, held, Held{row, reason})
		case trackedByConsent:
			// Track sends ecosystem, name and a public-shaped version only;
			// the subject's version only when it is a plain release.
			if !publicVersion(row) || reason == reasonSubject && !plainRelease(row) {
				row.Version = ""
			}
			rows[row], tracked[row] = true, true
			continue
		default:
			p.Pending = appendHeld(p.Pending, held, Held{row, reason})
		}
		if p.Omitted >= math.MaxInt32 {
			return Projection{}, ErrTooMany
		}
		p.Omitted++
	}
	for r := range rows {
		p.Rows = append(p.Rows, r)
	}
	for r := range tracked {
		p.Tracked = append(p.Tracked, r)
	}
	sortRows(p.Rows)
	sortRows(p.Tracked)
	sortRows(p.KernelHeadersOmitted)
	for _, h := range [][]Held{p.Pending, p.Kept, p.NotCovered} {
		sort.Slice(h, func(i, j int) bool {
			if h[i].Identity() != h[j].Identity() {
				return h[i].Identity() < h[j].Identity()
			}
			return h[i].Version < h[j].Version
		})
	}
	if len(p.Rows) > MaxRunRows {
		return Projection{}, ErrTooMany
	}
	return p, nil
}

func appendHeld(list []Held, seen map[Held]bool, h Held) []Held {
	if !seen[h] {
		seen[h] = true
		list = append(list, h)
	}
	return list
}

func sortRows(rows []Row) {
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Version < b.Version
	})
}

// classify returns the row, its pre-normalization name (when normalization
// changes it, e.g. githubactions subpath canonicalization), and the reason it
// is held or counted ("" when it is a recognized public row). trackable reports
// whether Track may send it: only an npm or Go identity whose name Inbound takes.
func classify(e entry, private, sameOrg []string) (row Row, rawName, reason string, trackable bool) {
	switch lp := strings.ToLower(e.purl); {
	case strings.HasPrefix(lp, "pkg:deb/"):
		r, rsn, tr := classifyDeb(e, private)
		return r, "", rsn, tr
	case strings.HasPrefix(lp, "pkg:apk/"):
		r, rsn, tr := classifyApk(e, private)
		return r, "", rsn, tr
	case strings.HasPrefix(lp, "pkg:rpm/"):
		r, rsn, tr := classifyRPM(e, private)
		return r, "", rsn, tr
	case strings.HasPrefix(lp, "pkg:brew/"):
		r, rsn, tr := classifyBrew(e, private)
		return r, "", rsn, tr
	}
	if e.purl == "" && (e.eco == "brew" || e.eco == "brew-cask") {
		// A projection row cannot state its tap.
		row := Row{Ecosystem: e.eco, Name: e.name, Version: e.version}
		if !reportwire.ValidRow(row.Ecosystem, row.Name, "") {
			return Row{}, "", reasonName, false
		}
		return row, "", reasonNoTap, true
	}
	if e.purl == "" && eco.IsDistro(e.eco) {
		// A projection row cannot state where the package came from or its
		// source package, so a hand-written distribution row is never sent.
		return Row{Ecosystem: e.eco, Name: e.name, Version: e.version}, "", reasonNoOrigin, false
	}
	if e.purl != "" || e.eco == "" {
		var ok bool
		if e.purl == "" {
			return Row{}, "", reasonNoPurl, false
		}
		if row, ok = parsePurl(e.purl, e.version); !ok {
			if row.Ecosystem == "" {
				return Row{}, "", reasonBadPurl, false
			}
			return Row{Ecosystem: eco.CountKey(row.Ecosystem)}, "", reasonType, false
		}
		if qualified(e.purl) {
			reason = reasonRegistry
		}
	} else {
		row = Row{Ecosystem: e.eco, Name: e.name, Version: e.version}
	}
	if !eco.IsAccepted(row.Ecosystem) || eco.IsDistro(row.Ecosystem) {
		// A type name from the input is never echoed: only a key of the
		// collector's own fixed list, or "other".
		return Row{Ecosystem: eco.CountKey(row.Ecosystem)}, "", reasonType, false
	}
	// Preserve pre-normalization identity so private_patterns and consent
	// rules matching original action subpaths run before canonicalization
	//.
	rawName = row.Name
	// both sides hold the ecosystem's normal form of the name.
	row.Name = eco.Normalize(row.Ecosystem, row.Name)
	if strings.HasPrefix(row.Name, "patkp.com/drill/") {
		return Row{}, "", reasonReserved, false
	}
	if row.Ecosystem == "golang" && row.Name == "stdlib" {
		row.Version = toolchain(row.Version)
		return row, "", "", false
	}
	if !reportwire.ValidRow(row.Ecosystem, row.Name, "") || !wellFormed(row) {
		return Row{}, "", reasonName, false
	}
	original := row.Version
	row.Version = stripBuild(row)
	switch {
	case reason != "":
	case e.local:
		reason = reasonLocal
	case matchesAny(private, row.Name) || (rawName != "" && rawName != row.Name && matchesAny(private, rawName)):
		reason = reasonPrivate
	case row.Ecosystem == "golang" && !e.subject && len(sameOrg) > 0 && matchesAny(sameOrg, row.Name):
		reason = reasonSameOrg
	case row.Ecosystem == "golang" && !publicHost(row.Name):
		reason = reasonHost
	case row.Ecosystem == "swift" && !publicHost(row.Name):
		// A Swift package is named by its repository's host and path, as a
		// Go module is: the same host rule.
		reason = reasonHost
	case len(e.downloads) > 0 && !allDownloadsPublic(row.Ecosystem, e.downloads):
		reason = reasonRegistry
	case !publicVersion(row):
		reason = reasonVersion
	}
	if reason == reasonLocal {
		return row, rawName, reason, false
	}
	if e.subject {
		// Track of the subject never sends build metadata such as "+dirty".
		if original != row.Version {
			row.Version = ""
		}
		return row, rawName, reasonSubject, true
	}
	return row, rawName, reason, reason != ""
}

// keepable: a row Keep local can hold back, any accepted ecosystem identity
// other than the Go standard library.
func keepable(r Row) bool {
	if eco.IsWaiting(r.Ecosystem) || eco.IsAlpine(r.Ecosystem) {
		// a row sent only so it can be matched later can
		// always be kept local by name.
		return true
	}
	if r.Ecosystem == "golang" && r.Name == "stdlib" {
		return false
	}
	return eco.IsCovered(r.Ecosystem)
}

// wellFormed applies the ecosystems' own name shape on top of Inbound's
// character rule: npm is "name" or "@scope/name"; a Go path has no empty,
// "." or ".." element.
func wellFormed(r Row) bool {
	if r.Ecosystem == "npm" {
		if len(r.Name) > 214 || strings.HasPrefix(r.Name, ".") || strings.HasPrefix(r.Name, "_") {
			return false
		}
		if strings.HasPrefix(r.Name, "@") {
			scope, name, ok := strings.Cut(r.Name[1:], "/")
			return ok && scope != "" && name != "" && !strings.Contains(name, "/") && !strings.Contains(scope, "@")
		}
		return !strings.ContainsAny(r.Name, "/@")
	}
	if r.Ecosystem != "golang" {
		// The ecosystem's own name rule is eco.ValidName, applied above.
		return true
	}
	for _, el := range strings.Split(r.Name, "/") {
		if el == "" || el == "." || el == ".." || strings.Contains(el, "@") {
			return false
		}
	}
	return true
}

// publicHost: a Go module path's first element must be a dotted host name,
// not an address, a port or an internal name.
func publicHost(name string) bool {
	host, _, _ := strings.Cut(name, "/")
	host = strings.ToLower(host)
	if !strings.Contains(host, ".") || strings.Contains(host, ":") || net.ParseIP(host) != nil {
		return false
	}
	last := host[strings.LastIndex(host, ".")+1:]
	if last == "" || strings.Trim(last, "0123456789") == "" {
		return false
	}
	for _, s := range internalSuffixes {
		if strings.HasSuffix(host, s) {
			return false
		}
	}
	return true
}

// Release grammars: semantic versions, with Go's "v" and its one build
// suffix "+incompatible". Inbound's character rule alone would pass "link",
// "workspace" or build metadata naming a host.
var (
	npmVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)
	goVersion  = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+incompatible)?$`)
	// A PEP 440 public version (its appendix grammar, case-insensitive),
	// once any local label is stripped: no free-form word can appear in it.
	pypiVersion = regexp.MustCompile(`(?i)^v?([0-9]+!)?[0-9]+(\.[0-9]+)*([-_.]?(a|b|c|rc|alpha|beta|pre|preview)[-_.]?[0-9]*)?(-[0-9]+|[-_.]?(post|rev|r)[-_.]?[0-9]*)?([-_.]?dev[-_.]?[0-9]*)?$`)
	// A RubyGems version (Gem::Version's grammar without "-": rubygems.org
	// rewrites "-" as ".pre.", so a published version has none) once a
	// Gemfile.lock platform suffix is cut.
	gemVersion = regexp.MustCompile(`^[0-9]+(\.[0-9A-Za-z]+)*$`)
	// A NuGet version: one to four numbers and a SemVer prerelease, once
	// build metadata is stripped.
	nugetVersion = regexp.MustCompile(`^[0-9]+(\.[0-9]+){0,3}(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)
	// A Composer release as composer/semver normalises it (the classical and
	// date forms with a stability suffix), once build metadata is
	// stripped. A branch (dev-main, 1.x-dev) is not a release.
	composerVersion = regexp.MustCompile(`(?i)^v?([0-9]{1,5}(\.[0-9]+){0,3}|[0-9]{4}([.-]?[0-9]{2}){1,6}([.-]?[0-9]{1,3}){0,2})` +
		`([._-]?(stable|beta|b|rc|alpha|a|patch|pl|p)([.-]?[0-9]+)*)?([.-]?dev)?$`)
	// A Maven version as a release repository publishes it: letters,
	// digits, ".", "-" and "_", starting with a digit. A range
	// ("[1.0,2.0)"), a property ("${x}") or a SNAPSHOT is not a release.
	mavenVersion = regexp.MustCompile(`^[0-9][0-9A-Za-z._-]*$`)
	// A release of a waiting language type (Hex, Pub, Swift, CocoaPods,
	// CRAN, Hackage, LuaRocks) or a Homebrew formula: starts with a
	// digit, then letters, digits and ". _ ~ -". Each label is checked for
	// host names below, as a whole gem or Maven version is.
	looseVersion = regexp.MustCompile(`^v?[0-9][0-9A-Za-z._~-]*$`)
	// A GitHub Actions ref is either a SemVer-like tag ("v4", "v4.1",
	// "v4.1.1", "4.1.1-beta.1") or a 40-hex commit SHA.
	// Branch refs ("main", "master") are held, never sent by default.
	githubActionsTag = regexp.MustCompile(`^v?[0-9]+(\.[0-9]+){0,2}(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)
	githubActionsSHA = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
	// A Go pseudo-version names a commit, never a release.
	pseudoVersion = regexp.MustCompile(`[-.](0\.)?[0-9]{14}-[0-9a-f]{12}(\+incompatible)?$`)
)

// stripBuild drops semantic-version build metadata ("+..."), which carries
// build hosts and local markers and plays no part in version precedence.
// Go keeps "+incompatible", part of the module version. A gem version
// drops a Gemfile.lock platform suffix ("1.16.0-x86_64-linux"): a
// published gem version has no "-", and Gem::Version would read the
// platform as a prerelease below the release.
func stripBuild(r Row) string {
	if r.Ecosystem == "gem" {
		v, _, _ := strings.Cut(r.Version, "-")
		return v
	}
	v, build, found := strings.Cut(r.Version, "+")
	if !found || r.Ecosystem == "golang" && build == "incompatible" {
		return r.Version
	}
	return v
}

// publicVersion: an empty (unknown) version, or one in the ecosystem's
// release grammar whose prerelease names no internal host label
// ("1.0.0-build.ci.corp.internal") and no dotted host name
// ("1.0.0-ci.build.example.com"). Another word inside a well-formed
// prerelease ("1.0.0-beta", "1.0.0-vault-3") passes: public registries
// publish such versions, and no offline rule tells them from a local label.
func publicVersion(r Row) bool {
	if r.Version == "" {
		return true
	}
	if r.Version == "0.0.0-patchkeep-stand-in" {
		return false
	}
	if r.Ecosystem == "githubactions" {
		if len(r.Version) > 128 {
			return false
		}
		if eco.IsAccepted(r.Ecosystem) && !reportwire.ValidRow(r.Ecosystem, r.Name, r.Version) {
			return false
		}
		if githubActionsSHA.MatchString(r.Version) {
			return true
		}
	} else if !reportwire.ValidRow(r.Ecosystem, r.Name, r.Version) {
		return false
	}
	// npm and crates.io versions are SemVer without a v; Go's have one.
	// Words inside a gem or NuGet prerelease pass the host check below.
	grammar := npmVersion
	switch r.Ecosystem {
	case "golang":
		grammar = goVersion
	case "pypi":
		return pypiVersion.MatchString(r.Version)
	case "composer":
		return composerVersion.MatchString(r.Version)
	case "gem":
		grammar = gemVersion
	case "nuget":
		grammar = nugetVersion
	case "maven":
		grammar = mavenVersion
		if strings.HasSuffix(strings.ToUpper(r.Version), "-SNAPSHOT") || strings.EqualFold(r.Version, "SNAPSHOT") {
			return false
		}
	case "githubactions":
		grammar = githubActionsTag
	case "brew", "brew-cask", "os-macos", "os-windows", "os-linux-kernel":
		grammar = looseVersion
	default:
		if eco.IsWaiting(r.Ecosystem) {
			grammar = looseVersion
		}
	}
	if !grammar.MatchString(r.Version) {
		return false
	}
	_, pre, _ := strings.Cut(strings.TrimSuffix(r.Version, "+incompatible"), "-")
	whole := r.Ecosystem == "gem" || r.Ecosystem == "maven" || r.Ecosystem == "brew" || r.Ecosystem == "brew-cask" || eco.IsWaiting(r.Ecosystem)
	if whole {
		// A gem prerelease is any word after a dot ("1.0.0.rc1"); a Maven
		// qualifier any word after "." or "-" ("2.0.0.Final", "1.0-jre").
		pre = strings.ReplaceAll(r.Version, "-", ".")
	}
	labels := strings.Split(strings.ToLower(pre), ".")
	for i, label := range labels {
		for _, s := range internalSuffixes {
			if label == s[strings.LastIndex(s, ".")+1:] {
				return false
			}
		}
		// A host name: a DNS label followed by an alphabetic one, as in
		// "ci.build7.example.com" or "host.net". No public fixture
		// prerelease has this shape; "rc.1" and "canary.9.0c3f3b7.0" do not.
		// In a whole gem or Maven version a number before a word is the
		// release ("31.1.jre", "5.6.15.final"), not a host label.
		if whole && i > 0 && strings.Trim(labels[i-1], "0123456789") == "" {
			continue
		}
		if i > 0 && tldLabel.MatchString(label) && dnsLabel.MatchString(labels[i-1]) {
			return false
		}
	}
	return true
}

var (
	dnsLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)
	tldLabel = regexp.MustCompile(`^[a-z]{2,63}$`)
)

// plainRelease is a public version that is not a Go pseudo-version.
func plainRelease(r Row) bool {
	return r.Version != "" && publicVersion(r) && !(r.Ecosystem == "golang" && pseudoVersion.MatchString(r.Version))
}

// toolchain maps a Go version to Inbound's stdlib form: cut
// at the first space, "1.22.5" gains "go", anything else is unknown.
func toolchain(v string) string {
	v, _, _ = strings.Cut(strings.TrimSpace(v), " ")
	if v != "" && v[0] >= '0' && v[0] <= '9' {
		v = "go" + v
	}
	if !reportwire.ValidToolchain(v) {
		return ""
	}
	return v
}

// matchesAny uses the GOPRIVATE rule: a pattern of k elements matches the
// first k elements of the name, element by element with path.Match. A
// Maven name groupId:artifactId is matched on its groupId's "."
// elements: "com.example" and "com.example.*" both hold every
// artifact of com.example and of its subgroups; a pattern with ":"
// matches the whole name.
func matchesAny(patterns []string, name string) bool {
	if group, _, ok := strings.Cut(name, ":"); ok {
		return mavenMatches(patterns, group, name)
	}
	for _, p := range patterns {
		// Case-insensitive, so "@CORP/x" cannot pass a "@corp/*" pattern.
		pe := strings.Split(strings.ToLower(strings.Trim(p, "/")), "/")
		ne := strings.Split(strings.ToLower(name), "/")
		if p == "" || len(ne) < len(pe) {
			continue
		}
		match := true
		for i := range pe {
			if ok, err := path.Match(pe[i], ne[i]); err != nil || !ok {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// ValidPattern reports whether a private pattern is usable.
func ValidPattern(p string) bool {
	if strings.Trim(p, "/") == "" {
		return false
	}
	for _, el := range strings.Split(strings.Trim(p, "/"), "/") {
		if _, err := path.Match(el, ""); err != nil {
			return false
		}
	}
	return true
}

func mavenMatches(patterns []string, group, name string) bool {
	ge := strings.Split(strings.ToLower(group), ".")
	for _, p := range patterns {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		if strings.Contains(p, ":") {
			if ok, err := path.Match(p, strings.ToLower(name)); err == nil && ok {
				return true
			}
			continue
		}
		pe := strings.Split(strings.TrimSuffix(p, ".*"), ".")
		if len(ge) < len(pe) {
			continue
		}
		match := true
		for i := range pe {
			if ok, err := path.Match(pe[i], ge[i]); err != nil || !ok {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// qualified reports a purl qualifier that names a registry, download or
// repository location.
func qualified(purl string) bool {
	_, rest, _ := strings.Cut(purl, "?")
	rest, _, _ = strings.Cut(rest, "#")
	q, err := url.ParseQuery(rest)
	if err != nil {
		return true
	}
	for k := range q {
		switch strings.ToLower(k) {
		case "repository_url", "download_url", "vcs_url":
			return true
		}
	}
	return false
}

// allDownloadsPublic reports whether every recorded download/distribution URL
// for an entry is on an accepted public registry host.
func allDownloadsPublic(key string, downloads []string) bool {
	for _, d := range downloads {
		if key == "npm" {
			if !npmRegistries[downloadHost(d)] {
				return false
			}
			continue
		}
		if !publicDownload(key, d) {
			return false
		}
	}
	return true
}

// publicDownload: a download location on one of the ecosystem's public
// registry hosts, or any location for an ecosystem without a host list.
func publicDownload(key, s string) bool {
	public, known := eco.PublicHost(key, downloadHostFor(key, s))
	return public || !known
}

func downloadHost(s string) string {
	return downloadHostFor("", s)
}

func downloadHostFor(key, s string) string {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || u.User != nil || strings.HasSuffix(u.Host, ":") {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	switch {
	case scheme == "https":
		if p := u.Port(); p != "" && p != "443" {
			return ""
		}
	case key == "maven" && scheme == "http":
		// legacy public Maven Central POMs commonly
		// carry http:// distributionManagement URLs; patkp never fetches them.
		if p := u.Port(); p != "" && p != "80" {
			return ""
		}
	default:
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// parsePurl reads pkg:type/namespace/name@version. The version comes from
// the purl, else from the record's own version field. ok is false for a
// malformed purl (no ecosystem) or another type (ecosystem set).
func parsePurl(purl, fallback string) (Row, bool) {
	rest, found := strings.CutPrefix(purl, "pkg:")
	if !found {
		return Row{}, false
	}
	rest, _, _ = strings.Cut(rest, "#")
	rest, _, _ = strings.Cut(rest, "?")
	rest = strings.TrimLeft(rest, "/")
	typ, body, ok := strings.Cut(rest, "/")
	typ = strings.ToLower(typ)
	if !ok || typ == "" || body == "" {
		return Row{}, false
	}
	if !eco.IsAccepted(typ) || eco.IsDistro(typ) {
		return Row{Ecosystem: typ}, false
	}
	version := ""
	if at := strings.LastIndex(body, "@"); at > strings.LastIndex(body, "/") {
		body, version = body[:at], body[at+1:]
	}
	var parts []string
	for _, seg := range strings.Split(body, "/") {
		s, err := url.PathUnescape(seg)
		if err != nil || s == "" {
			return Row{}, false
		}
		parts = append(parts, s)
	}
	v, err := url.PathUnescape(version)
	if err != nil {
		return Row{}, false
	}
	if v == "" {
		v = fallback
	}
	if v == "NOASSERTION" || v == "NONE" || v == "(devel)" {
		v = ""
	}
	name := strings.Join(parts, "/")
	if typ == "maven" {
		// pkg:maven/<groupId>/<artifactId>: the coordinates OSV and Maven
		// write as groupId:artifactId.
		if len(parts) != 2 {
			return Row{}, false
		}
		name = parts[0] + ":" + parts[1]
	}
	return Row{Ecosystem: typ, Name: name, Version: v}, true
}

type cdxComponent struct {
	Type       string         `json:"type"`
	Purl       string         `json:"purl"`
	Version    string         `json:"version"`
	Components []cdxComponent `json:"components"`
	Properties []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"properties"`
	References []struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	} `json:"externalReferences"`
}

func (c cdxComponent) entry() entry {
	e := entry{purl: c.Purl, version: c.Version}
	for _, p := range c.Properties {
		switch p.Name {
		case debOriginProperty, apkOriginProperty, rpmOriginProperty:
			if e.origin == nil {
				e.origin = map[string]string{}
			}
			e.origin[p.Name] = p.Value
		}
	}
	for _, r := range c.References {
		if r.Type == "distribution" {
			if u := strings.TrimSpace(r.URL); u != "" {
				e.downloads = append(e.downloads, u)
			}
		}
	}
	return e
}

type document struct {
	BomFormat string `json:"bomFormat"`
	Metadata  struct {
		Component  *cdxComponent `json:"component"`
		Properties []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"properties"`
	} `json:"metadata"`
	Components  json.RawMessage `json:"components"`
	Omitted     *int            `json:"omitted_count"`
	GoMod       json.RawMessage `json:"go_mod"`
	MainModules []string        `json:"main_modules"`
	HostRuntime *HostRuntime    `json:"host_runtime,omitempty"`

	SPDXVersion   string   `json:"spdxVersion"`
	SPDXID        string   `json:"SPDXID"`
	Describes     []string `json:"documentDescribes"`
	Relationships []struct {
		From string `json:"spdxElementId"`
		Type string `json:"relationshipType"`
		To   string `json:"relatedSpdxElement"`
	} `json:"relationships"`
	Packages []struct {
		ID             string `json:"SPDXID"`
		PrimaryPurpose string `json:"primaryPackagePurpose"`
		Version        string `json:"versionInfo"`
		Download       string `json:"downloadLocation"`
		Refs           []struct {
			Type    string `json:"referenceType"`
			Locator string `json:"referenceLocator"`
		} `json:"externalRefs"`
	} `json:"packages"`
}

type localReviewMeta struct {
	excludedMounts       []string
	imageDigest          string
	imagePlatform        string
	liveTargetKind       string
	devOmitted           int
	hostRuntime          *HostRuntime
	hostCandidateUpdates int
	hostManualRoots      []string
}

func fromJSON(data []byte, format string) (string, []entry, int, []GoMod, localReviewMeta, []string, error) {
	if t := bytes.TrimLeft(data, " \t\r\n"); len(t) == 0 || t[0] != '{' {
		return "", nil, 0, nil, localReviewMeta{}, nil, ErrMalformed
	}
	var d document
	if err := json.Unmarshal(data, &d); err != nil {
		return "", nil, 0, nil, localReviewMeta{}, nil, ErrMalformed
	}
	var out []entry
	switch {
	case d.BomFormat == "CycloneDX" && (format == "" || format == "cyclonedx" || format == "sbom"):
		var components []cdxComponent
		if len(d.Components) > 0 && string(d.Components) != "null" {
			if err := json.Unmarshal(d.Components, &components); err != nil {
				return "", nil, 0, nil, localReviewMeta{}, nil, ErrMalformed
			}
		}
		rootHasNoPURL := d.Metadata.Component == nil || strings.TrimSpace(d.Metadata.Component.Purl) == ""
		if c := d.Metadata.Component; c != nil {
			// The subject itself is held; components nested in it are
			// ordinary dependencies.
			e := c.entry()
			e.subject = true
			out = append(out, e)
			components = append(append([]cdxComponent{}, c.Components...), components...)
		}
		for todo := components; len(todo) > 0; {
			c := todo[len(todo)-1]
			todo = todo[:len(todo)-1]
			e := c.entry()
			// SBOM scanners such as Trivy/Syft emit directory
			// roots without a PURL in metadata.component and place the repo's
			// application entry in components[] with type="application".
			// Never tag distro/Homebrew packages as subjects so consent/counts remain intact.
			if rootHasNoPURL && strings.EqualFold(c.Type, "application") && isSBOMAppSubjectPURL(e.purl) {
				e.subject = true
			}
			out = append(out, e)
			todo = append(todo, c.Components...)
		}
		var meta localReviewMeta
		for _, prop := range d.Metadata.Properties {
			switch prop.Name {
			case "patchkeep:container:excluded_mounts":
				if prop.Value != "" {
					for _, m := range strings.Split(prop.Value, ",") {
						if m = strings.TrimSpace(m); m != "" {
							meta.excludedMounts = append(meta.excludedMounts, m)
						}
					}
				}
			case "patchkeep:image:digest":
				meta.imageDigest = strings.TrimSpace(prop.Value)
			case "patchkeep:image:platform":
				meta.imagePlatform = strings.TrimSpace(prop.Value)
			case "patchkeep:source:kind":
				switch strings.TrimSpace(prop.Value) {
				case "container", "image", "tar", "oci-image", "k8s-workload", "k8s-scope", "docker-container", "docker-image", "docker-tar":
					meta.liveTargetKind = strings.TrimSpace(prop.Value)
				}
			case "patchkeep:npm:dev_omitted":
				if n, err := strconv.Atoi(strings.TrimSpace(prop.Value)); err == nil && n > 0 {
					meta.devOmitted = n
				}
			case "patchkeep:host:running_kernel":
				rk := strings.TrimSpace(prop.Value)
				if runningKernelPattern.MatchString(rk) {
					if meta.hostRuntime == nil {
						meta.hostRuntime = &HostRuntime{}
					}
					meta.hostRuntime.RunningKernel = rk
				}
			case "patchkeep:host:reboot_required":
				v := strings.ToLower(strings.TrimSpace(prop.Value))
				if v == "true" || v == "false" {
					b := v == "true"
					if meta.hostRuntime == nil {
						meta.hostRuntime = &HostRuntime{}
					}
					meta.hostRuntime.RebootRequired = &b
				}
			case "patchkeep:host:candidate_updates":
				if n, err := strconv.Atoi(strings.TrimSpace(prop.Value)); err == nil && n > 0 {
					meta.hostCandidateUpdates = n
				}
			case "patchkeep:host:manual_roots":
				if prop.Value != "" {
					for _, m := range strings.Split(prop.Value, ",") {
						if m = strings.TrimSpace(m); m != "" && len(meta.hostManualRoots) < 12 {
							meta.hostManualRoots = append(meta.hostManualRoots, m)
						}
					}
				}
			}
		}
		return "CycloneDX", out, 0, nil, meta, nil, nil
	case strings.HasPrefix(d.SPDXVersion, "SPDX-2.") && d.Packages != nil && (format == "" || format == "spdx" || format == "sbom"):
		doc := d.SPDXID
		if doc == "" {
			doc = "SPDXRef-DOCUMENT"
		}
		described := map[string]bool{}
		for _, id := range d.Describes {
			described[id] = true
		}
		for _, r := range d.Relationships {
			switch {
			case r.From == doc && r.Type == "DESCRIBES":
				described[r.To] = true
			case r.To == doc && r.Type == "DESCRIBED_BY":
				described[r.From] = true
			}
		}
		spdxRootHasNoPURL := len(described) == 0
		if !spdxRootHasNoPURL {
			for _, p := range d.Packages {
				if p.ID != "" && described[p.ID] {
					hasPURL := false
					for _, r := range p.Refs {
						if r.Type == "purl" && strings.TrimSpace(r.Locator) != "" {
							hasPURL = true
							break
						}
					}
					if !hasPURL {
						spdxRootHasNoPURL = true
						break
					}
				}
			}
		}
		for _, p := range d.Packages {
			e := entry{version: p.Version, subject: p.ID != "" && described[p.ID]}
			if dl := strings.TrimSpace(p.Download); dl != "" && dl != "NOASSERTION" && dl != "NONE" {
				e.downloads = append(e.downloads, dl)
			}
			for _, r := range p.Refs {
				if r.Type == "purl" {
					e.purl = r.Locator
					break
				}
			}
			if spdxRootHasNoPURL && strings.EqualFold(p.PrimaryPurpose, "APPLICATION") && isSBOMAppSubjectPURL(e.purl) {
				e.subject = true
			}
			out = append(out, e)
		}
		return "SPDX", out, 0, nil, localReviewMeta{}, nil, nil
	case d.BomFormat == "" && d.SPDXVersion == "" && d.Omitted != nil && *d.Omitted >= 0 && (format == "" || format == "projection"):
		if *d.Omitted > math.MaxInt32 {
			return "", nil, 0, nil, localReviewMeta{}, nil, ErrTooMany
		}
		var rows []struct {
			Ecosystem *string `json:"ecosystem"`
			Name      *string `json:"name"`
			Version   *string `json:"version"`
		}
		dec := json.NewDecoder(bytes.NewReader(d.Components))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&rows); err != nil || rows == nil {
			return "", nil, 0, nil, localReviewMeta{}, nil, ErrMalformed
		}
		for _, r := range rows {
			if r.Ecosystem == nil || r.Name == nil || r.Version == nil || *r.Ecosystem == "" {
				return "", nil, 0, nil, localReviewMeta{}, nil, ErrMalformed
			}
			out = append(out, entry{eco: *r.Ecosystem, name: *r.Name, version: *r.Version})
		}
		// the go.mod facts of a module list, from which the
		// collector decides a declared Go floor.
		mods, err := parseGoMods(d.GoMod)
		if err != nil {
			return "", nil, 0, nil, localReviewMeta{}, nil, err
		}
		var meta localReviewMeta
		if d.HostRuntime != nil {
			if !validHostRuntime(d.HostRuntime) {
				return "", nil, 0, nil, localReviewMeta{}, nil, ErrMalformed
			}
			meta.hostRuntime = d.HostRuntime
		}
		return "projection", out, *d.Omitted, mods, meta, d.MainModules, nil
	}
	return "", nil, 0, nil, localReviewMeta{}, nil, fmt.Errorf("%w (expected top-level \"omitted_count\" and \"components\" for projection JSON, or \"bomFormat\" / \"spdxVersion\" for CycloneDX / SPDX 2 SBOMs)", ErrMalformed)
}

// fromBuildInfo lists the main module (the subject, held), each dependency
// as built (its replacement when replaced) and the toolchain, whose version
// Cut at the first space.
func fromBuildInfo(info *debug.BuildInfo) []entry {
	out := []entry{{eco: "golang", name: "stdlib", version: info.GoVersion}}
	if info.Main.Path != "" {
		v := info.Main.Version
		if v == "(devel)" {
			v = ""
		}
		out = append(out, entry{eco: "golang", name: info.Main.Path, version: v, subject: true})
	}
	for _, d := range info.Deps {
		if d.Replace != nil {
			d = d.Replace
		}
		e := entry{eco: "golang", name: d.Path, version: d.Version}
		if d.Version == "" && (strings.HasPrefix(d.Path, ".") || strings.HasPrefix(d.Path, "/")) {
			e = entry{eco: "golang", name: "local", local: true}
		}
		out = append(out, e)
	}
	return out
}

// debOriginProperty is the CycloneDX component property the host scan
// (scripts/patchkeep-inventory.sh --stack host) writes on each Debian or
// Ubuntu package: where apt says the installed version came from.
const debOriginProperty = "patchkeep:deb:origin"

// classifyDeb reads a distribution package:
// pkg:deb/<ubuntu|debian>/<binary>@<version>?distro=<release>&upstream=<source>[@<source version>].
// The row is the source package at its source version, under the
// release's key (deb-ubuntu-22.04), because advisories name source
// packages: libssl3 is sent as openssl. It is sent only when all of these
// hold, and otherwise listed in the review and never sent:
// - the release is known (distro qualifier);
// - the source package is stated (upstream qualifier). dpkg and Syft
//
// state the source version only when it differs from the binary's, so
//
//	"upstream=openssl" means the binary's version; a tool that omits
//
// upstream may also omit a source that differs, and libssl3 would then
// be checked against advisories that never name it;
// - the origin is the distribution's own archive (the patchkeep:deb:origin
//
// property "distribution", or "esm" for Ubuntu Pro). Only the host scan
// writes it: an SBOM from another tool cannot tell nginx.org's nginx
// from Ubuntu's, so its distribution rows are listed, not sent.
func isKernelSourcePackage(name string) bool {
	return name == "linux" || strings.HasPrefix(name, "linux-")
}

// signedKernelMatchesLinux reports whether a linux-image-* binary built from
// sourceName corresponds to the base "linux" source package (Ubuntu generic
// "linux-signed" or Debian arch-signed "linux-signed-<arch>"). Ubuntu cloud
// flavors like "linux-signed-oracle" or "linux-signed-aws" are separate kernel
// trees and must NOT keep an unrelated generic "linux" header-only row.
func signedKernelMatchesLinux(eco, sourceName string) bool {
	if sourceName == "linux-signed" {
		return true
	}
	return strings.HasPrefix(eco, "deb-debian-") && strings.HasPrefix(sourceName, "linux-signed-")
}

var eolDistroDisplay = map[string]string{
	"apk-alpine-3.15":  "Alpine 3.15",
	"apk-alpine-3.16":  "Alpine 3.16",
	"apk-alpine-3.17":  "Alpine 3.17",
	"apk-alpine-3.18":  "Alpine 3.18",
	"deb-ubuntu-18.04": "Ubuntu 18.04",
	"deb-debian-10":    "Debian 10",
	"deb-debian-11":    "Debian 11",
}

// eolDistroLabels returns the sorted display labels of any end-of-life distro
// ecosystems present in rows so pre-send Review warns before upload.
func eolDistroLabels(rows []Row) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range rows {
		lbl, ok := eolDistroDisplay[r.Ecosystem]
		if ok && !seen[lbl] {
			seen[lbl] = true
			out = append(out, lbl)
		}
	}
	sort.Strings(out)
	return out
}

func isKernelHeaderOnlyBinary(binary string) bool {
	return binary == "linux-libc-dev" ||
		strings.HasPrefix(binary, "linux-libc-dev-") ||
		strings.HasPrefix(binary, "linux-headers-") ||
		strings.HasPrefix(binary, "linux-kbuild-") ||
		binary == "linux-source" ||
		strings.HasPrefix(binary, "linux-source-") ||
		binary == "linux-doc" ||
		strings.HasPrefix(binary, "linux-doc-")
}

func debBinaryName(purl string) string {
	if !strings.HasPrefix(strings.ToLower(purl), "pkg:deb/") {
		return ""
	}
	rest := purl[len("pkg:deb/"):]
	rest, _, _ = strings.Cut(rest, "#")
	path, _, _ := strings.Cut(rest, "?")
	_, body, ok := strings.Cut(path, "/")
	if !ok || body == "" {
		return ""
	}
	if at := strings.LastIndex(body, "@"); at >= 0 {
		body = body[:at]
	}
	bin, err := url.PathUnescape(body)
	if err != nil {
		return ""
	}
	return strings.ToLower(bin)
}

func classifyDeb(e entry, private []string) (Row, string, bool) {
	rest := e.purl[len("pkg:deb/"):]
	rest, _, _ = strings.Cut(rest, "#")
	path, query, _ := strings.Cut(rest, "?")
	vendor, body, ok := strings.Cut(path, "/")
	vendor = strings.ToLower(vendor)
	if !ok || body == "" || strings.Contains(body, "/") {
		return Row{}, reasonBadPurl, false
	}
	binary, version := body, e.version
	if at := strings.LastIndex(body, "@"); at >= 0 {
		binary, version = body[:at], body[at+1:]
	}
	binary, err1 := url.PathUnescape(binary)
	version, err2 := url.PathUnescape(version)
	q, err3 := url.ParseQuery(query)
	if err1 != nil || err2 != nil || err3 != nil || binary == "" {
		return Row{}, reasonBadPurl, false
	}
	if vendor != "ubuntu" && vendor != "debian" {
		return Row{Ecosystem: "deb", Name: binary, Version: version}, reasonDistro, false
	}
	key, known := eco.DistroKey(vendor, q.Get("distro"))
	if !known {
		return Row{Ecosystem: "deb-" + vendor, Name: binary, Version: version}, reasonRelease, false
	}
	row := Row{Ecosystem: key, Name: binary, Version: version}
	up := q.Get("upstream")
	if up == "" {
		return row, reasonSource, false
	}
	if name, v, found := strings.Cut(up, "@"); found {
		row.Name, row.Version = name, v
	} else {
		row.Name = up
	}
	switch {
	case !eco.ValidName(key, row.Name):
		return row, reasonSource, false
	case !eco.ValidVersion(key, row.Version) || !eco.DebVersion(row.Version):
		return row, reasonDebVer, false
	case matchesAny(private, row.Name) || matchesAny(private, binary):
		return row, reasonDebPriv, false
	}
	switch e.origin[debOriginProperty] {
	case "distribution", "esm", "image-inferred":
		return row, "", false
	case "other":
		return row, reasonPublisher, false
	case "backports":
		return row, reasonBackports, false
	case "unknown":
		return row, reasonOrigin, false
	}
	return row, reasonNoOrigin, false
}

// The host scan's origin properties for Alpine and RPM packages
// (scripts/patchkeep-inventory.sh --stack host): "distribution" (the
// distribution's own repositories), "other" or "unknown".
const (
	apkOriginProperty = "patchkeep:apk:origin"
	rpmOriginProperty = "patchkeep:rpm:origin"
)

// distroPurl splits pkg:<type>/<namespace>/<name>@<version>?<qualifiers>.
func distroPurl(e entry, prefix string) (vendor, name, version string, q url.Values, ok bool) {
	rest := e.purl[len(prefix):]
	rest, _, _ = strings.Cut(rest, "#")
	path, query, _ := strings.Cut(rest, "?")
	vendor, body, found := strings.Cut(path, "/")
	if !found || body == "" || strings.Contains(body, "/") {
		return "", "", "", nil, false
	}
	name, version = body, e.version
	if at := strings.LastIndex(body, "@"); at >= 0 {
		name, version = body[:at], body[at+1:]
	}
	name, err1 := url.PathUnescape(name)
	version, err2 := url.PathUnescape(version)
	q, err3 := url.ParseQuery(query)
	if err1 != nil || err2 != nil || err3 != nil || name == "" {
		return "", "", "", nil, false
	}
	return strings.ToLower(vendor), name, version, q, true
}

// originReason reads the host scan's origin property for a family: ""
// (send) only for the distribution's own repositories.
func originReason(origin string) string {
	switch origin {
	case "distribution":
		return ""
	case "other":
		return reasonPublisher
	case "unknown":
		return reasonOrigin
	}
	return reasonNoOrigin
}

// apkOriginReason additionally accepts "image-inferred" for Alpine container
// and image scans, while keeping RPM strict.
func apkOriginReason(origin string) string {
	if origin == "image-inferred" {
		return ""
	}
	return originReason(origin)
}

// apkVersion is the version grammar used by apk-tools (apk_version_validate).
var apkVersion = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*[a-z]?(_(alpha|beta|pre|rc|cvs|svn|git|hg|p)[0-9]*)*(~[0-9a-f]+)?(-r[0-9]+)?$`)

// classifyApk reads an Alpine package:
// pkg:apk/alpine/<name>@<version>?distro=<release>&upstream=<origin>. The
// row is the origin (source) package, which Alpine's advisories name, at
// the package's version (every subpackage of an APKBUILD carries its
// origin's version), under the release's key (apk-alpine-3.20). As for
// Debian and Ubuntu, it is sent only when the host scan states that the
// package came from Alpine's own repositories; every other row is listed
// and never sent.
func classifyApk(e entry, private []string) (Row, string, bool) {
	vendor, binary, version, q, ok := distroPurl(e, "pkg:apk/")
	if !ok {
		return Row{}, reasonBadPurl, false
	}
	if vendor != "alpine" {
		return Row{Ecosystem: "apk", Name: binary, Version: version}, reasonDistro, false
	}
	key, known := eco.AlpineKey(q.Get("distro"))
	if !known {
		return Row{Ecosystem: "apk-alpine", Name: binary, Version: version}, reasonRelease, false
	}
	row := Row{Ecosystem: key, Name: q.Get("upstream"), Version: version}
	if n, _, found := strings.Cut(row.Name, "@"); found {
		// The origin's version is the package's own; a stated one is not used.
		row.Name = n
	}
	switch {
	case row.Name == "" || !eco.ValidName(key, row.Name):
		row.Name = binary
		return row, reasonSource, false
	case !eco.ValidVersion(key, row.Version) || !apkVersion.MatchString(row.Version):
		return row, reasonApkVer, false
	case matchesAny(private, row.Name) || matchesAny(private, binary):
		return row, reasonDebPriv, false
	}
	if r := apkOriginReason(e.origin[apkOriginProperty]); r != "" {
		return row, r, false
	}
	return row, "", false
}

// rpmVersionForm: [epoch:]version-release as rpm prints it, each part
// starting with a letter or digit; "^" and the characters Inbound does not
// take are not in it.
var rpmVersionForm = regexp.MustCompile(`^([0-9]{1,10}:)?[0-9A-Za-z][0-9A-Za-z._+~]*-[0-9A-Za-z][0-9A-Za-z._+~]*$`)

// classifyRPM reads an RPM package:
// pkg:rpm/<distribution>/<name>@<version>-<release>?distro=<id>-<release>[&epoch=N].
// The row is the binary package at [epoch:]version-release under the
// release's key (rpm-rocky-9): Red Hat family advisories list binary
// packages. Nothing matches RPM yet, so the row waits. It is sent only
// when the host scan states that the package's vendor is the
// distribution's; any other row is listed and never sent.
func classifyRPM(e entry, private []string) (Row, string, bool) {
	vendor, name, version, q, ok := distroPurl(e, "pkg:rpm/")
	if !ok {
		return Row{}, reasonBadPurl, false
	}
	if !eco.RPMVendor(vendor) {
		return Row{Ecosystem: "rpm", Name: name, Version: version}, reasonDistro, false
	}
	key, known := eco.RPMKey(vendor, q.Get("distro"))
	if q.Get("distro") == "" || !known {
		return Row{Ecosystem: "rpm-" + vendor, Name: name, Version: version}, reasonRelease, false
	}
	if ep := q.Get("epoch"); ep != "" && ep != "0" && !strings.Contains(version, ":") {
		version = ep + ":" + version
	}
	row := Row{Ecosystem: key, Name: name, Version: version}
	switch {
	case !eco.ValidName(key, name):
		return row, reasonSource, false
	case !eco.ValidVersion(key, version) || !rpmVersionForm.MatchString(version):
		return row, reasonRpmVer, false
	case matchesAny(private, name):
		return row, reasonDebPriv, false
	}
	if r := originReason(e.origin[rpmOriginProperty]); r != "" {
		return row, r, false
	}
	return row, "", false
}

// classifyBrew reads a Homebrew formula or cask:
// pkg:brew/<formula>@<version>?tap=homebrew/core or
// pkg:brew/cask/<token>@<version>?tap=homebrew/cask, as the host scan
// writes them from each install receipt. Only the official taps are
// public. A formula or cask of any other tap, or without a stated tap, is
// held for the owner's choice (Track or Keep local), as is one matching a
// private pattern or naming a download location, or a HEAD or unreleased
// version.
func classifyBrew(e entry, private []string) (Row, string, bool) {
	rest := e.purl[len("pkg:brew/"):]
	rest, _, _ = strings.Cut(rest, "#")
	path, query, _ := strings.Cut(rest, "?")
	key, official := "brew", "homebrew/core"
	if p, ok := strings.CutPrefix(path, "cask/"); ok {
		key, official, path = "brew-cask", "homebrew/cask", p
	}
	name, version := path, e.version
	if at := strings.LastIndex(path, "@"); at > 0 {
		name, version = path[:at], path[at+1:]
	}
	name, err1 := url.PathUnescape(name)
	version, err2 := url.PathUnescape(version)
	q, err3 := url.ParseQuery(query)
	if err1 != nil || err2 != nil || err3 != nil || name == "" || strings.Contains(name, "/") {
		return Row{}, reasonBadPurl, false
	}
	if !reportwire.ValidRow(key, name, "") {
		return Row{}, reasonName, false
	}
	row := Row{Ecosystem: key, Name: name, Version: version}
	if key == "brew-cask" && (!eco.ValidVersion(key, version) || version == "latest") {
		// A cask version may hold "," (1.2,345) or be "latest": the name
		// is sent with its version unknown.
		row.Version = ""
	}
	tap := strings.ToLower(q.Get("tap"))
	switch {
	case qualified(e.purl):
		return row, reasonRegistry, true
	case matchesAny(private, name):
		return row, reasonPrivate, true
	case tap == "":
		return row, reasonNoTap, true
	case tap != official:
		return row, reasonTap, true
	case !publicVersion(row) || strings.HasPrefix(strings.ToUpper(row.Version), "HEAD"):
		return row, reasonVersion, true
	}
	return row, "", false
}
