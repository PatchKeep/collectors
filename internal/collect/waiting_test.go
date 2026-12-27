package collect

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

// public packages of types nothing
// matches yet are sent and stored so that they match, with no new
// collection, once their advisory data is loaded. Everything the collector
// held back before stays held back, and each newly sent type has its own
// rule for "public".
func TestCollectWaitingTypes(t *testing.T) {
	comp := func(purl string, props ...string) map[string]any {
		c := map[string]any{"type": "library", "name": "x", "purl": purl}
		if len(props) == 2 {
			c["properties"] = []map[string]string{{"name": props[0], "value": props[1]}}
		}
		return c
	}
	const apkO, rpmO = "patchkeep:apk:origin", "patchkeep:rpm:origin"
	for _, tc := range []struct {
		name string
		c    map[string]any
		sent Row
		// held is the reason a row is held: listed (NotCovered), pending
		// (awaiting a choice) or counted.
		held, how string
	}{
		// Homebrew: only the official taps are public.
		{"core formula", comp("pkg:brew/wget@1.24.5_1?tap=homebrew%2Fcore"), Row{"brew", "wget", "1.24.5_1", ""}, "", ""},
		{"versioned formula name", comp("pkg:brew/openssl%403@3.4.0?tap=homebrew/core"), Row{"brew", "openssl@3", "3.4.0", ""}, "", ""},
		{"official cask", comp("pkg:brew/cask/zqviewer@4.2.1?tap=homebrew/cask"), Row{"brew-cask", "zqviewer", "4.2.1", ""}, "", ""},
		{"cask comma version", comp("pkg:brew/cask/zqviewer@4.2,1801?tap=homebrew/cask"), Row{"brew-cask", "zqviewer", "", ""}, "", ""},
		{"cask latest", comp("pkg:brew/cask/zqviewer@latest?tap=homebrew/cask"), Row{"brew-cask", "zqviewer", "", ""}, "", ""},
		{"another tap", comp("pkg:brew/zqtools-cli@2.0.1?tap=zqtap/tools"), Row{}, reasonTap, "pending"},
		{"a cask in the core tap", comp("pkg:brew/cask/zqviewer@4.2.1?tap=homebrew/core"), Row{}, reasonTap, "pending"},
		{"tap not stated", comp("pkg:brew/wget@1.24.5"), Row{}, reasonNoTap, "pending"},
		{"private pattern in the core tap", comp("pkg:brew/zqcorp-agent@1.0?tap=homebrew/core"), Row{}, reasonPrivate, "pending"},
		{"download location", comp("pkg:brew/wget@1.24.5?tap=homebrew/core&download_url=https://dl.corp.example/w.tgz"), Row{}, reasonRegistry, "pending"},
		{"HEAD build", comp("pkg:brew/wget@HEAD-1a2b3c4?tap=homebrew/core"), Row{}, reasonVersion, "pending"},
		{"host label in version", comp("pkg:brew/wget@1.0-ci.build.example.com?tap=homebrew/core"), Row{}, reasonVersion, "pending"},
		{"uppercase name", comp("pkg:brew/Wget@1.0?tap=homebrew/core"), Row{}, reasonName, "counted"},
		// Alpine: the origin package, from Alpine's own repositories only.
		{"alpine origin", comp("pkg:apk/alpine/libcrypto3@3.3.2-r0?arch=x86_64&distro=alpine-3.20.3&upstream=openssl", apkO, "distribution"),
			Row{"apk-alpine-3.20", "openssl", "3.3.2-r0", ""}, "", ""},
		{"alpine release only", comp("pkg:apk/alpine/busybox@1.36.1-r29?distro=3.20&upstream=busybox", apkO, "distribution"),
			Row{"apk-alpine-3.20", "busybox", "1.36.1-r29", ""}, "", ""},
		{"alpine another repository", comp("pkg:apk/alpine/zqtool@1.0-r0?distro=3.20.3&upstream=zqtool", apkO, "other"), Row{}, reasonPublisher, "listed"},
		{"alpine unknown origin", comp("pkg:apk/alpine/zqtool@1.0-r0?distro=3.20.3&upstream=zqtool", apkO, "unknown"), Row{}, reasonOrigin, "listed"},
		{"alpine origin not stated (Syft)", comp("pkg:apk/alpine/busybox@1.36.1-r29?distro=3.20.3&upstream=busybox"), Row{}, reasonNoOrigin, "listed"},
		{"alpine source not stated", comp("pkg:apk/alpine/busybox@1.36.1-r29?distro=3.20.3", apkO, "distribution"), Row{}, reasonSource, "listed"},
		{"alpine edge", comp("pkg:apk/alpine/busybox@1.37.0-r0?distro=edge&upstream=busybox", apkO, "distribution"), Row{}, reasonRelease, "listed"},
		{"alpine no release", comp("pkg:apk/alpine/busybox@1.37.0-r0?upstream=busybox", apkO, "distribution"), Row{}, reasonRelease, "listed"},
		{"wolfi", comp("pkg:apk/wolfi/busybox@1.37.0-r0?distro=20230201&upstream=busybox", apkO, "distribution"), Row{}, reasonDistro, "listed"},
		{"alpine version not apk form", comp("pkg:apk/alpine/busybox@latest?distro=3.20&upstream=busybox", apkO, "distribution"), Row{}, reasonApkVer, "listed"},
		{"alpine private pattern", comp("pkg:apk/alpine/zqcorp-agent@1.0-r0?distro=3.20&upstream=zqcorp-agent", apkO, "distribution"), Row{}, reasonDebPriv, "listed"},
		// RPM: the binary package at [epoch:]version-release, from the
		// distribution's vendor only.
		{"rocky with epoch", comp("pkg:rpm/rocky/openssl-libs@3.0.7-27.el9?arch=x86_64&epoch=1&distro=rocky-9.4", rpmO, "distribution"),
			Row{"rpm-rocky-9", "openssl-libs", "1:3.0.7-27.el9", ""}, "", ""},
		{"amazon linux", comp("pkg:rpm/amzn/curl@8.5.0-1.amzn2023.0.4?distro=amzn-2023", rpmO, "distribution"),
			Row{"rpm-amzn-2023", "curl", "8.5.0-1.amzn2023.0.4", ""}, "", ""},
		{"fedora", comp("pkg:rpm/fedora/bash@5.2.26-3.fc41?distro=fedora-41", rpmO, "distribution"), Row{"rpm-fedora-41", "bash", "5.2.26-3.fc41", ""}, "", ""},
		{"rpm another vendor", comp("pkg:rpm/rocky/docker-ce@27.3.1-1.el9?distro=rocky-9.4", rpmO, "other"), Row{}, reasonPublisher, "listed"},
		{"rpm unknown vendor", comp("pkg:rpm/rocky/zqtool@1.0-1?distro=rocky-9.4", rpmO, "unknown"), Row{}, reasonOrigin, "listed"},
		{"rpm origin not stated (Syft)", comp("pkg:rpm/rocky/bash@5.1.8-9.el9?distro=rocky-9.4"), Row{}, reasonNoOrigin, "listed"},
		{"rpm caret version", comp("pkg:rpm/fedora/zqtool@1.0^20240101-1.fc41?distro=fedora-41", rpmO, "distribution"), Row{}, reasonRpmVer, "listed"},
		{"rpm unknown distribution", comp("pkg:rpm/mageia/bash@5.2-1.mga9?distro=mageia-9", rpmO, "distribution"), Row{}, reasonDistro, "listed"},
		{"rpm no release", comp("pkg:rpm/rocky/bash@5.1.8-9.el9", rpmO, "distribution"), Row{}, reasonRelease, "listed"},
		{"rpm private pattern", comp("pkg:rpm/rocky/zqcorp-agent@1.0-1.el9?distro=rocky-9.4", rpmO, "distribution"), Row{}, reasonDebPriv, "listed"},
		// Language types with a public registry.
		{"hex", comp("pkg:hex/plug@1.16.1"), Row{"hex", "plug", "1.16.1", ""}, "", ""},
		{"hex organization (private)", comp("pkg:hex/zqcorp/billing@1.0.0"), Row{}, reasonName, "counted"},
		{"pub", comp("pkg:pub/http@1.2.2"), Row{"pub", "http", "1.2.2", ""}, "", ""},
		{"pub hosted elsewhere", comp("pkg:pub/zqbilling@1.0.0?repository_url=https://pub.corp.example"), Row{}, reasonRegistry, "pending"},
		{"swift on a public host", comp("pkg:swift/github.com/apple/swift-nio@2.65.0"), Row{"swift", "github.com/apple/swift-nio", "2.65.0", ""}, "", ""},
		{"swift on an internal host", comp("pkg:swift/git.corp.internal/team/kit@1.0.0"), Row{}, reasonHost, "pending"},
		{"cocoapods", comp("pkg:cocoapods/Alamofire@5.9.1"), Row{"cocoapods", "Alamofire", "5.9.1", ""}, "", ""},
		{"cran", comp("pkg:cran/data.table@1.15.4"), Row{"cran", "data.table", "1.15.4", ""}, "", ""},
		{"cran dash version", comp("pkg:cran/zoo@1.8-12"), Row{"cran", "zoo", "1.8-12", ""}, "", ""},
		{"hackage", comp("pkg:hackage/aeson@2.2.3.0"), Row{"hackage", "aeson", "2.2.3.0", ""}, "", ""},
		{"luarocks", comp("pkg:luarocks/hisham/luafilesystem@1.8.0-1"), Row{"luarocks", "hisham/luafilesystem", "1.8.0-1", ""}, "", ""},
		{"private pattern of a language type", comp("pkg:cran/zqcorpstats@1.0"), Row{}, reasonPrivate, "pending"},
		// Types outside the fixed list: counted by type, never named.
		{"conan", comp("pkg:conan/zlib@1.3.1"), Row{}, reasonType, "counted"},
		{"github action", comp("pkg:githubactions/zqcorp/deploy@v3"), Row{"githubactions", "zqcorp/deploy", "v3", ""}, "", ""},
		{"docker image", comp("pkg:docker/zqcorp/app@1.0"), Row{}, reasonType, "counted"},
		{"an invented type", comp("pkg:zqcorpsecret/zqcorp-ledger@9.9.9"), Row{}, reasonType, "counted"},
	} {
		doc, _ := json.Marshal(map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []any{tc.c}})
		p, err := Project(doc, "", Rules{Private: []string{"zqcorp-*", "zqcorpstats"}})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		switch tc.how {
		case "":
			if len(p.Rows) != 1 || p.Rows[0] != tc.sent || p.Omitted != 0 {
				t.Errorf("%s: rows %+v pending %+v listed %+v counted %v", tc.name, p.Rows, p.Pending, p.NotCovered, p.Counted)
			}
		case "listed":
			if len(p.Rows) != 0 || len(p.NotCovered) != 1 || p.NotCovered[0].Reason != tc.held || p.Omitted != 1 {
				t.Errorf("%s: rows %+v listed %+v, want %q", tc.name, p.Rows, p.NotCovered, tc.held)
			}
		case "pending":
			if len(p.Rows) != 0 || len(p.Pending) != 1 || p.Pending[0].Reason != tc.held || p.Omitted != 1 {
				t.Errorf("%s: rows %+v pending %+v, want %q", tc.name, p.Rows, p.Pending, tc.held)
			}
		case "counted":
			if len(p.Rows) != 0 || p.Counted[tc.held] != 1 || p.Omitted != 1 {
				t.Errorf("%s: rows %+v counted %v, want %q", tc.name, p.Rows, p.Counted, tc.held)
			}
		}
	}
	// A hand-written projection row of a distribution family states no
	// origin, and a Homebrew one no tap.
	p, err := Project([]byte(`{"omitted_count":0,"components":[{"ecosystem":"apk-alpine-3.20","name":"openssl","version":"3.3.2-r0"},
	  {"ecosystem":"rpm-rocky-9","name":"bash","version":"5.1.8-9.el9"},{"ecosystem":"brew","name":"wget","version":"1.24.5"}]}`), "", Rules{})
	if err != nil || len(p.Rows) != 0 || len(p.NotCovered) != 2 || len(p.Pending) != 1 || p.Pending[0].Reason != reasonNoTap {
		t.Fatalf("projection rows: %+v %v", p, err)
	}
}

// and a type outside the fixed list sends only
// a count under its fixed key or "other"; the request and the review never
// carry the type's or the package's name.
func TestCollectInventedTypeSendsOnlyACount(t *testing.T) {
	f := newInbound(t, tokenA)
	doc := `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[
	  {"purl":"pkg:zqcorpsecret/zqcorp-ledger@9.9.9"},{"purl":"pkg:zqcorpsecret/zqcorp-vault@1.0.0"},
	  {"purl":"pkg:docker/zqcorp/deploy-action@v3"},{"purl":"pkg:npm/lodash@4.17.21"}]}`
	e := newEnv(t, f, []byte(doc), "")
	full, err := e.run("--review", "--full")
	if err != nil {
		t.Fatal(err)
	}
	sentOut, err := e.run()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sentOut, homebrewCuratedNotice) {
		t.Errorf("unexpected Homebrew notice when no Homebrew rows sent:\n%s", sentOut)
	}
	reqs := f.requests()
	if len(reqs) != 1 {
		t.Fatalf("%d requests", len(reqs))
	}
	var b map[string]any
	json.Unmarshal(reqs[0].body, &b)
	by, _ := json.Marshal(b["omitted_by_type"])
	if string(by) != `{"docker":1,"other":2}` || b["omitted_count"].(float64) != 3 {
		t.Fatalf("omitted_by_type %s, body %s", by, reqs[0].body)
	}
	for _, leak := range []string{"zqcorp", "zqcorpsecret", "ledger", "deploy-action"} {
		if strings.Contains(string(reqs[0].body), leak) {
			t.Errorf("request carries %q: %s", leak, reqs[0].body)
		}
		if strings.Contains(full, leak) {
			t.Errorf("review carries %q", leak)
		}
	}
	if !strings.Contains(full, "Counted by package type; only these numbers are sent (omitted_by_type):\n  1  docker\n  2  other\n") {
		t.Errorf("review:\n%s", full)
	}
	review, _ := e.run("--review")
	if review = strings.Join(strings.Fields(review), " "); !strings.Contains(review, "Only these numbers are sent, by type: 1 docker, 2 other") {
		t.Errorf("summary review:\n%s", review)
	}
}

// nothing leaves that the review did not show. The request the
// send makes holds exactly the rows --full printed, its waiting rows are
// exactly the review's own block, and its counts are the review's.
func TestCollectWaitingRowsShownBeforeSent(t *testing.T) {
	f := newInbound(t, tokenA)
	doc := `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[
	  {"purl":"pkg:brew/wget@1.24.5_1?tap=homebrew/core"},{"purl":"pkg:brew/jq@1.7.1?tap=homebrew/core"},
	  {"purl":"pkg:brew/cask/zqviewer@4.2,1801?tap=homebrew/cask"},{"purl":"pkg:brew/zqcorp-cli@2.0.1?tap=zqcorp/tools"},
	  {"purl":"pkg:brew/zqother@1.0?tap=someone/tap"},
	  {"purl":"pkg:cran/ggplot2@3.5.0"},{"purl":"pkg:npm/lodash@4.17.21"},{"purl":"pkg:zqinvented/zqhidden@1.0"}]}`
	e := newEnv(t, f, []byte(doc), "")
	full, err := e.run("--review", "--full")
	if err != nil {
		t.Fatal(err)
	}
	review, err := e.run("--review")
	if err != nil {
		t.Fatal(err)
	}
	// The display wraps at 80 columns; the words are what is checked.
	// brew and brew-cask are now covered ecosystems, so only cran
	// remains in the waiting block while non-official taps stay held.
	review = strings.Join(strings.Fields(review), " ")
	if !strings.Contains(review, "Sent so PatchKeep can check them once it has advisory data: 1 R package: cran/ggplot2 3.5.0") {
		t.Errorf("review block:\n%s", review)
	}
	if !strings.Contains(review, homebrewCuratedNotice) {
		t.Errorf("expected curated Homebrew notice in review:\n%s", review)
	}
	if !strings.Contains(full, homebrewCuratedNotice) {
		t.Errorf("expected curated Homebrew notice in full review:\n%s", full)
	}
	if !strings.Contains(review, "2 held on this machine until you choose: brew/zqcorp-cli, brew/zqother") {
		t.Errorf("held:\n%s", review)
	}
	section := regexp.MustCompile(`(?m)^Sent so PatchKeep can check them once it has advisory data \(([^)]*)\):\n((?:  .*\n)*)`).FindStringSubmatch(full)
	if section == nil || section[2] != "  cran/ggplot2 3.5.0\n" {
		t.Fatalf("full review:\n%s", full)
	}
	if !strings.Contains(full, "CycloneDX input: 5 rows to send, 3 omitted.") {
		t.Errorf("counts:\n%s", full)
	}
	var printed []string
	for _, l := range strings.Split(full, "\n") {
		if strings.HasPrefix(l, `{"run_id"`) {
			var b body
			json.Unmarshal([]byte(l), &b)
			for _, r := range b.Components {
				printed = append(printed, r.Identity()+"@"+r.Version)
			}
		}
	}
	sentOut, err := e.run()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(strings.Fields(sentOut), " "), homebrewCuratedNotice) {
		t.Errorf("expected curated Homebrew notice in non-scheduled send output:\n%s", sentOut)
	}
	var sent []string
	for _, r := range f.requests() {
		var b body
		json.Unmarshal(r.body, &b)
		for _, c := range b.Components {
			sent = append(sent, c.Identity()+"@"+c.Version)
		}
		if strings.Contains(string(r.body), "zqcorp") || strings.Contains(string(r.body), "zqother") || strings.Contains(string(r.body), "zqhidden") {
			t.Errorf("a held name was sent: %s", r.body)
		}
	}
	if strings.Join(sent, " ") != strings.Join(printed, " ") || len(sent) != 5 {
		t.Errorf("sent %v, review printed %v", sent, printed)
	}
}

// Keep local works on a waiting row by name, and --keep-local-held keeps
// every Homebrew formula of another tap.
func TestKeepLocalWaitingRows(t *testing.T) {
	f := newInbound(t, tokenA)
	doc := `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[
	  {"purl":"pkg:brew/wget@1.24.5_1?tap=homebrew/core"},{"purl":"pkg:brew/jq@1.7.1?tap=homebrew/core"},
	  {"purl":"pkg:brew/zqcorp-cli@2.0.1?tap=zqcorp/tools"},{"purl":"pkg:apk/alpine/libcrypto3@3.3.2-r0?distro=3.20&upstream=openssl",
	   "properties":[{"name":"patchkeep:apk:origin","value":"distribution"}]}]}`
	e := newEnv(t, f, []byte(doc), "")
	if _, err := e.run("--keep-local", "brew/jq", "--keep-local", "apk-alpine-3.20/openssl"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.run("--keep-local-held"); err != nil {
		t.Fatal(err)
	}
	full, err := e.run("--review", "--full")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(full, "CycloneDX input: 1 rows to send, 3 omitted.") || !strings.Contains(full, `"components":[{"ecosystem":"brew","name":"wget","version":"1.24.5_1"}]`) {
		t.Fatalf("review:\n%s", full)
	}
	for _, id := range []string{"brew/jq", "brew/zqcorp-cli", "apk-alpine-3.20/openssl"} {
		if !strings.Contains(full, "  "+id+"  (") {
			t.Errorf("%s not listed as kept:\n%s", id, full)
		}
	}
}
