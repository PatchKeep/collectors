package collect

import (
	"encoding/json"
	"strings"
	"testing"
)

// a Debian or Ubuntu package is
// sent as its source package at the source version under its release's key,
// and only when its origin is the distribution's own archive. Every other
// distribution row is listed in the review and never sent.
func TestCollectDistributionPackages(t *testing.T) {
	comp := func(purl, origin string) string {
		c := map[string]any{"type": "library", "name": "x", "purl": purl}
		if origin != "" {
			c["properties"] = []map[string]string{{"name": "patchkeep:deb:origin", "value": origin}}
		}
		b, _ := json.Marshal(c)
		return string(b)
	}
	for _, tc := range []struct {
		name, purl, origin string
		sent               Row
		reason             string
	}{
		// (3) a binary package whose source differs is sent as its source,
		// at the source version, which advisories name.
		{"libssl3 is openssl", "pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1.15?arch=amd64&distro=ubuntu-22.04&upstream=openssl%403.0.2-0ubuntu1.15", "distribution",
			Row{"deb-ubuntu-22.04", "openssl", "3.0.2-0ubuntu1.15", ""}, ""},
		{"epoch percent-encoded", "pkg:deb/ubuntu/libx11-6@2%3A1.7.5-1ubuntu0.3?arch=amd64&distro=ubuntu-22.04&upstream=libx11%402%3A1.7.5-1ubuntu0.3", "distribution",
			Row{"deb-ubuntu-22.04", "libx11", "2:1.7.5-1ubuntu0.3", ""}, ""},
		{"a + in a qualifier stays a +", "pkg:deb/ubuntu/libpcre3@2%3A8.39-13ubuntu0.22.04.1?distro=ubuntu-22.04&upstream=pcre3%402%3A8.39-13ubuntu0.22.04.1%2Besm1", "esm",
			Row{"deb-ubuntu-22.04", "pcre3", "2:8.39-13ubuntu0.22.04.1+esm1", ""}, ""},
		{"source version same as the binary's (dpkg and Syft omit it)", "pkg:deb/ubuntu/nginx-core@1.18.0-6ubuntu14?distro=jammy&upstream=nginx", "distribution",
			Row{"deb-ubuntu-22.04", "nginx", "1.18.0-6ubuntu14", ""}, ""},
		{"Debian point release", "pkg:deb/debian/openssl@3.0.15-1~deb12u1?distro=debian-12.8&upstream=openssl", "distribution",
			Row{"deb-debian-12", "openssl", "3.0.15-1~deb12u1", ""}, ""},
		// (1) another publisher's package is never sent, so never clean.
		{"nginx.org's nginx", "pkg:deb/ubuntu/nginx@1.26.2-1~jammy?distro=ubuntu-22.04&upstream=nginx%401.26.2-1~jammy", "other", Row{}, reasonPublisher},
		{"origin unknown", "pkg:deb/ubuntu/example-exporter@1.4.2?distro=ubuntu-22.04&upstream=example-exporter%401.4.2", "unknown", Row{}, reasonOrigin},
		{"backports", "pkg:deb/ubuntu/cockpit@300-1~bpo22.04.1?distro=ubuntu-22.04&upstream=cockpit%40300-1~bpo22.04.1", "backports", Row{}, reasonBackports},
		// An SBOM from another tool states no origin: listed, not sent.
		{"origin not stated", "pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1.15?distro=ubuntu-22.04&upstream=openssl", "", Row{}, reasonNoOrigin},
		{"an unknown origin value", "pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1.15?distro=ubuntu-22.04&upstream=openssl", "Ubuntu", Row{}, reasonNoOrigin},
		// Ambiguous identity: no upstream may mean "same as the binary" or
		// "the tool omits it"; libssl3 would match nothing. Listed.
		{"source not stated", "pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1.15?distro=ubuntu-22.04", "distribution", Row{}, reasonSource},
		{"release not stated", "pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1.15?upstream=openssl", "distribution", Row{}, reasonRelease},
		{"release unknown", "pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1.15?distro=nosuchname&upstream=openssl", "distribution", Row{}, reasonRelease},
		{"another vendor", "pkg:deb/raspbian/libssl3@3.0.2?distro=raspbian-12&upstream=openssl", "distribution", Row{}, reasonDistro},
		{"not a dpkg version", "pkg:deb/ubuntu/libssl3@latest?distro=ubuntu-22.04&upstream=openssl", "distribution", Row{}, reasonDebVer},
		{"bad source name", "pkg:deb/ubuntu/libssl3@3.0.2-1?distro=ubuntu-22.04&upstream=OpenSSL", "distribution", Row{}, reasonSource},
		{"private pattern", "pkg:deb/ubuntu/zqcorp-agent@1.0-1?distro=ubuntu-22.04&upstream=zqcorp-agent", "distribution", Row{}, reasonDebPriv},
		// (2) a release no archive is loaded for is still sent: the service
		// says "advisory data not loaded" for it, never clean.
		{"a release the data lacks", "pkg:deb/ubuntu/libssl3@3.5.0-1ubuntu1?distro=ubuntu-27.04&upstream=openssl", "distribution",
			Row{"deb-ubuntu-27.04", "openssl", "3.5.0-1ubuntu1", ""}, ""},
	} {
		doc := `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[` + comp(tc.purl, tc.origin) + `]}`
		p, err := Project([]byte(doc), "", Rules{Private: []string{"zqcorp-*"}})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		switch {
		case tc.reason == "":
			if len(p.Rows) != 1 || p.Rows[0] != tc.sent || len(p.NotCovered) != 0 {
				t.Errorf("%s: rows %+v, not covered %+v", tc.name, p.Rows, p.NotCovered)
			}
		default:
			if len(p.Rows) != 0 || len(p.NotCovered) != 1 || p.NotCovered[0].Reason != tc.reason || p.Omitted != 1 {
				t.Errorf("%s: rows %+v, not covered %+v, want %q", tc.name, p.Rows, p.NotCovered, tc.reason)
			}
		}
	}
	// A coding agent's projection row cannot state origin or source.
	p, err := Project([]byte(`{"omitted_count":0,"components":[{"ecosystem":"deb-ubuntu-22.04","name":"openssl","version":"3.0.2-0ubuntu1.15"}]}`), "", Rules{})
	if err != nil || len(p.Rows) != 0 || len(p.NotCovered) != 1 || p.NotCovered[0].Reason != reasonNoOrigin {
		t.Fatalf("projection distribution row: %+v %v", p, err)
	}
	// Two binaries of one source at one version are one row; Track never
	// sends a listed row.
	doc := `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[` +
		comp("pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1.15?distro=ubuntu-22.04&upstream=openssl%403.0.2-0ubuntu1.15", "distribution") + "," +
		comp("pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.15?distro=ubuntu-22.04&upstream=openssl%403.0.2-0ubuntu1.15", "distribution") + "," +
		comp("pkg:deb/ubuntu/nginx@1.26.2-1~jammy?distro=ubuntu-22.04&upstream=nginx%401.26.2-1~jammy", "other") + `]}`
	consent := Consent{Track: []string{"deb-ubuntu-22.04/nginx"}}
	p, err = Project([]byte(doc), "", Rules{Consent: consent})
	if err != nil || len(p.Rows) != 1 || p.Rows[0].Name != "openssl" || len(p.Tracked) != 0 || len(p.NotCovered) != 1 {
		t.Fatalf("dedupe or track: %+v %v", p, err)
	}
	if p.Packages != 2 {
		t.Errorf("packages %d", p.Packages)
	}
	if !strings.Contains(reasonType, "deb-ubuntu-<release>") {
		t.Error(reasonType)
	}
}
