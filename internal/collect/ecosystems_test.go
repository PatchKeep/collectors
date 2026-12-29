package collect

import (
	"encoding/json"
	"strings"
	"testing"
)

// rows of a newly covered ecosystem are sent by default, in the
// ecosystem's normal form, with the same holds as npm: a private pattern,
// a registry qualifier, a download location off the public registry and a
// version outside the release grammar.
func TestCollectNewEcosystems(t *testing.T) {
	rules := Rules{Private: []string{"zqcorp-*", "zqcorp.*", "zqcorp/*"}}
	for _, tc := range []struct {
		row     Row
		sent    Row
		outcome string
	}{
		{Row{Ecosystem: "cargo", Name: "serde", Version: "1.0.210"}, Row{Ecosystem: "cargo", Name: "serde", Version: "1.0.210"}, "sent"},
		{Row{Ecosystem: "cargo", Name: "Inflector", Version: "0.11.4"}, Row{Ecosystem: "cargo", Name: "inflector", Version: "0.11.4"}, "sent"},
		{Row{Ecosystem: "cargo", Name: "serde", Version: "1.0.210+build.zqmark"}, Row{Ecosystem: "cargo", Name: "serde", Version: "1.0.210"}, "sent"},
		{Row{Ecosystem: "cargo", Name: "serde", Version: ""}, Row{Ecosystem: "cargo", Name: "serde", Version: ""}, "sent"},
		{Row{Ecosystem: "cargo", Name: "zqcorp-billing", Version: "0.1.0"}, Row{}, "held"},
		{Row{Ecosystem: "cargo", Name: "ZQCORP-Billing", Version: "0.1.0"}, Row{}, "held"},
		{Row{Ecosystem: "cargo", Name: "serde", Version: "v1.0.210"}, Row{}, "held"},
		{Row{Ecosystem: "cargo", Name: "serde", Version: "1.0"}, Row{}, "held"},
		{Row{Ecosystem: "cargo", Name: "serde", Version: "1.0.0-ci.zqprivhost.com"}, Row{}, "held"},
		{Row{Ecosystem: "cargo", Name: "serde json", Version: "1.0.0"}, Row{}, "counted"},
		{Row{Ecosystem: "cargo", Name: "@x/serde", Version: "1.0.0"}, Row{}, "counted"},
		{Row{Ecosystem: "pypi", Name: "Flask_Login", Version: "0.6.3"}, Row{Ecosystem: "pypi", Name: "flask-login", Version: "0.6.3"}, "sent"},
		{Row{Ecosystem: "pypi", Name: "django", Version: "4.2.16"}, Row{Ecosystem: "pypi", Name: "django", Version: "4.2.16"}, "sent"},
		{Row{Ecosystem: "pypi", Name: "numpy", Version: "1!2.0.0rc1.post2.dev3"}, Row{Ecosystem: "pypi", Name: "numpy", Version: "1!2.0.0rc1.post2.dev3"}, "sent"},
		// A local label names a build outside PyPI, which never hosts one:
		// it stays on the machine, like build metadata.
		{Row{Ecosystem: "pypi", Name: "torch", Version: "2.1.0+cu118.zqcorp.internal"}, Row{Ecosystem: "pypi", Name: "torch", Version: "2.1.0"}, "sent"},
		{Row{Ecosystem: "pypi", Name: "zqcorp-tools", Version: "1.0"}, Row{}, "held"},
		{Row{Ecosystem: "pypi", Name: "requests", Version: "latest"}, Row{}, "held"},
		{Row{Ecosystem: "pypi", Name: "requests", Version: "2.x"}, Row{}, "held"},
		// RubyGems: exact names; a Gemfile.lock platform suffix is cut, as
		// a published gem version has no "-".
		{Row{Ecosystem: "gem", Name: "rails", Version: "7.0.4"}, Row{Ecosystem: "gem", Name: "rails", Version: "7.0.4"}, "sent"},
		{Row{Ecosystem: "gem", Name: "ActiveRecord", Version: "7.0.4"}, Row{Ecosystem: "gem", Name: "ActiveRecord", Version: "7.0.4"}, "sent"},
		{Row{Ecosystem: "gem", Name: "nokogiri", Version: "1.16.0-x86_64-linux"}, Row{Ecosystem: "gem", Name: "nokogiri", Version: "1.16.0"}, "sent"},
		{Row{Ecosystem: "gem", Name: "net-scp", Version: "4.0.0.rc1"}, Row{Ecosystem: "gem", Name: "net-scp", Version: "4.0.0.rc1"}, "sent"},
		{Row{Ecosystem: "gem", Name: "zqcorp-auth", Version: "1.0.0"}, Row{}, "held"},
		{Row{Ecosystem: "gem", Name: "rails", Version: "7.0.4.ci.zqprivhost.com"}, Row{}, "held"},
		{Row{Ecosystem: "gem", Name: "rails", Version: "7.0.4.zqbuild.internal"}, Row{}, "held"},
		{Row{Ecosystem: "gem", Name: "rails", Version: "~> 7.0"}, Row{}, "held"},
		// NuGet: IDs lowercase; build metadata stripped; four-part versions.
		{Row{Ecosystem: "nuget", Name: "Newtonsoft.Json", Version: "13.0.1"}, Row{Ecosystem: "nuget", Name: "newtonsoft.json", Version: "13.0.1"}, "sent"},
		{Row{Ecosystem: "nuget", Name: "System.Net.Http", Version: "4.3.4.0"}, Row{Ecosystem: "nuget", Name: "system.net.http", Version: "4.3.4.0"}, "sent"},
		{Row{Ecosystem: "nuget", Name: "Serilog", Version: "3.0.0-dev-02022+sha.zqmark"}, Row{Ecosystem: "nuget", Name: "serilog", Version: "3.0.0-dev-02022"}, "sent"},
		{Row{Ecosystem: "nuget", Name: "ZQCorp.Billing", Version: "1.0.0"}, Row{}, "held"},
		{Row{Ecosystem: "nuget", Name: "Serilog", Version: "[3.0.0, )"}, Row{}, "held"},
		{Row{Ecosystem: "nuget", Name: "Serilog", Version: "3.*"}, Row{}, "held"},
		{Row{Ecosystem: "nuget", Name: "Serilog", Version: "v3.0.0"}, Row{}, "held"},
		// Composer: vendor/name lowercase; a v is kept; a branch is held.
		{Row{Ecosystem: "composer", Name: "Symfony/Console", Version: "v5.4.3"}, Row{Ecosystem: "composer", Name: "symfony/console", Version: "v5.4.3"}, "sent"},
		{Row{Ecosystem: "composer", Name: "laravel/framework", Version: "9.52.16"}, Row{Ecosystem: "composer", Name: "laravel/framework", Version: "9.52.16"}, "sent"},
		{Row{Ecosystem: "composer", Name: "league/oauth2-client", Version: "2.7.0-beta1"}, Row{Ecosystem: "composer", Name: "league/oauth2-client", Version: "2.7.0-beta1"}, "sent"},
		{Row{Ecosystem: "composer", Name: "zqcorp/billing", Version: "1.0.0"}, Row{}, "held"},
		{Row{Ecosystem: "composer", Name: "lox/xhprof", Version: "dev-master"}, Row{}, "held"},
		{Row{Ecosystem: "composer", Name: "lox/xhprof", Version: "1.x-dev"}, Row{}, "held"},
		{Row{Ecosystem: "composer", Name: "phpunit", Version: "9.0.0"}, Row{}, "counted"},
		// Maven: groupId:artifactId exact; a SNAPSHOT or a range is held;
		// a private pattern holds a group and its subgroups.
		{Row{Ecosystem: "maven", Name: "org.apache.logging.log4j:log4j-core", Version: "2.14.1"}, Row{Ecosystem: "maven", Name: "org.apache.logging.log4j:log4j-core", Version: "2.14.1"}, "sent"},
		{Row{Ecosystem: "maven", Name: "com.google.guava:guava", Version: "31.1-jre"}, Row{Ecosystem: "maven", Name: "com.google.guava:guava", Version: "31.1-jre"}, "sent"},
		{Row{Ecosystem: "maven", Name: "org.hibernate:hibernate-core", Version: "5.6.15.Final"}, Row{Ecosystem: "maven", Name: "org.hibernate:hibernate-core", Version: "5.6.15.Final"}, "sent"},
		{Row{Ecosystem: "maven", Name: "org.example:app", Version: "1.0-SNAPSHOT"}, Row{}, "held"},
		{Row{Ecosystem: "maven", Name: "org.example:app", Version: "[1.0,2.0)"}, Row{}, "held"},
		{Row{Ecosystem: "maven", Name: "org.example:app", Version: "${revision}"}, Row{}, "held"},
		{Row{Ecosystem: "maven", Name: "org.example:app", Version: "1.0.0-ci.zqprivhost.com"}, Row{}, "held"},
		{Row{Ecosystem: "maven", Name: "zqcorp.billing:core", Version: "1.0.0"}, Row{}, "held"},
		{Row{Ecosystem: "maven", Name: "zqcorp:core", Version: "1.0.0"}, Row{}, "held"},
		{Row{Ecosystem: "maven", Name: "zqcorpx:core", Version: "1.0.0"}, Row{Ecosystem: "maven", Name: "zqcorpx:core", Version: "1.0.0"}, "sent"},
		{Row{Ecosystem: "maven", Name: "org.apache.logging.log4j/log4j-core", Version: "2.14.1"}, Row{}, "counted"},
		// Not covered: counted, never sent.
		{Row{Ecosystem: "conan", Name: "zlib", Version: "1.3.1"}, Row{}, "counted"},
	} {
		doc, _ := json.Marshal(map[string]any{"omitted_count": 0, "components": []Row{tc.row}})
		p, err := Project(doc, "projection", rules)
		if err != nil {
			t.Fatal(tc.row, err)
		}
		got := "counted"
		if len(p.Rows) == 1 {
			got = "sent"
		} else if len(p.Pending) == 1 {
			got = "held"
		}
		if got != tc.outcome || got == "sent" && p.Rows[0] != tc.sent {
			t.Errorf("%+v: %s %+v", tc.row, got, p)
		}
	}
}

// The same rows from CycloneDX and SPDX purls, with the registry holds.
func TestCollectNewEcosystemPurls(t *testing.T) {
	cdx := `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[
	  {"purl":"pkg:cargo/serde@1.0.210"},
	  {"purl":"pkg:cargo/Inflector@0.11.4"},
	  {"purl":"pkg:cargo/zqinternal@0.3.0?repository_url=https://cargo.zqcorp.example/index"},
	  {"purl":"pkg:cargo/zqmirror@0.3.0","externalReferences":[{"type":"distribution","url":"https://cargo.zqcorp.example/api/v1/crates/zqmirror/0.3.0/download"}]},
	  {"purl":"pkg:cargo/rand@0.8.5","externalReferences":[{"type":"distribution","url":"https://static.crates.io/crates/rand/rand-0.8.5.crate"}]},
	  {"purl":"pkg:pypi/Flask_Login@0.6.3"},
	  {"purl":"pkg:pypi/zqprivate@1.0?repository_url=https://pypi.zqcorp.example/simple"},
	  {"purl":"pkg:pypi/zqmirrored@1.0","externalReferences":[{"type":"distribution","url":"https://pypi.zqcorp.example/packages/zqmirrored-1.0.tar.gz"}]},
	  {"purl":"pkg:pypi/requests@2.32.3","externalReferences":[{"type":"distribution","url":"https://files.pythonhosted.org/packages/requests-2.32.3.tar.gz"}]},
	  {"purl":"pkg:conan/zlib@1.3.1"}]}`
	spdx := `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[
	  {"SPDXID":"SPDXRef-a","versionInfo":"1.0.210","downloadLocation":"NOASSERTION","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:cargo/serde@1.0.210"}]},
	  {"SPDXID":"SPDXRef-b","versionInfo":"0.11.4","downloadLocation":"NOASSERTION","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:cargo/Inflector@0.11.4"}]},
	  {"SPDXID":"SPDXRef-c","versionInfo":"0.3.0","downloadLocation":"NOASSERTION","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:cargo/zqinternal@0.3.0?repository_url=https://cargo.zqcorp.example/index"}]},
	  {"SPDXID":"SPDXRef-d","versionInfo":"0.3.0","downloadLocation":"https://cargo.zqcorp.example/api/v1/crates/zqmirror/0.3.0/download","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:cargo/zqmirror@0.3.0"}]},
	  {"SPDXID":"SPDXRef-e","versionInfo":"0.8.5","downloadLocation":"https://static.crates.io/crates/rand/rand-0.8.5.crate","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:cargo/rand@0.8.5"}]},
	  {"SPDXID":"SPDXRef-g","versionInfo":"0.6.3","downloadLocation":"NOASSERTION","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:pypi/Flask_Login@0.6.3"}]},
	  {"SPDXID":"SPDXRef-h","versionInfo":"1.0","downloadLocation":"NOASSERTION","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:pypi/zqprivate@1.0?repository_url=https://pypi.zqcorp.example/simple"}]},
	  {"SPDXID":"SPDXRef-i","versionInfo":"1.0","downloadLocation":"https://pypi.zqcorp.example/packages/zqmirrored-1.0.tar.gz","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:pypi/zqmirrored@1.0"}]},
	  {"SPDXID":"SPDXRef-j","versionInfo":"2.32.3","downloadLocation":"https://files.pythonhosted.org/packages/requests-2.32.3.tar.gz","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:pypi/requests@2.32.3"}]},
	  {"SPDXID":"SPDXRef-f","versionInfo":"2.32.3","downloadLocation":"NOASSERTION","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:conan/zlib@1.3.1"}]}]}`
	want := []Row{{Ecosystem: "cargo", Name: "inflector", Version: "0.11.4"}, {Ecosystem: "cargo", Name: "rand", Version: "0.8.5"}, {Ecosystem: "cargo", Name: "serde", Version: "1.0.210"},
		{Ecosystem: "pypi", Name: "flask-login", Version: "0.6.3"}, {Ecosystem: "pypi", Name: "requests", Version: "2.32.3"}}
	for name, doc := range map[string]string{"CycloneDX": cdx, "SPDX": spdx} {
		p, err := Project([]byte(doc), "", Rules{})
		if err != nil {
			t.Fatal(name, err)
		}
		b, _ := json.Marshal(p.Rows)
		w, _ := json.Marshal(want)
		if string(b) != string(w) || len(p.Pending) != 4 || p.Omitted != 5 || p.Counted[reasonType] != 1 {
			t.Errorf("%s: rows %s pending %+v omitted %d counted %v", name, b, p.Pending, p.Omitted, p.Counted)
		}
		for _, h := range p.Pending {
			if h.Reason != reasonRegistry {
				t.Errorf("%s: %+v", name, h)
			}
		}
		if !strings.Contains(reasonType, "cargo") {
			t.Error(reasonType)
		}
	}
}

// RubyGems, NuGet and Composer purls: a platform qualifier is not a
// registry; a repository qualifier or a download off the public registry
// holds the row (Composer has no download-host rule).
func TestCollectGemNuGetComposerPurls(t *testing.T) {
	cdx := `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[
	  {"purl":"pkg:gem/nokogiri@1.16.0?platform=x86_64-linux"},
	  {"purl":"pkg:gem/zqgem@1.0.0?repository_url=https://gems.zqcorp.example"},
	  {"purl":"pkg:gem/zqmirrored@1.0.0","externalReferences":[{"type":"distribution","url":"https://gems.zqcorp.example/gems/zqmirrored-1.0.0.gem"}]},
	  {"purl":"pkg:nuget/Newtonsoft.Json@13.0.1","externalReferences":[{"type":"distribution","url":"https://api.nuget.org/v3-flatcontainer/newtonsoft.json/13.0.1/newtonsoft.json.13.0.1.nupkg"}]},
	  {"purl":"pkg:nuget/ZQ.Internal@2.0.0","externalReferences":[{"type":"distribution","url":"https://nuget.zqcorp.example/v3/zq.internal.2.0.0.nupkg"}]},
	  {"purl":"pkg:composer/symfony/console@v5.4.3","externalReferences":[{"type":"distribution","url":"https://api.github.com/repos/symfony/console/zipball/abc"}]},
	  {"purl":"pkg:composer/zq/billing@1.0.0?repository_url=https://satis.zqcorp.example"},
	  {"purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar","externalReferences":[{"type":"distribution","url":"https://repo1.maven.org/maven2/org/apache/logging/log4j/log4j-core/2.14.1/log4j-core-2.14.1.jar"}]},
	  {"purl":"pkg:maven/com.zq/internal@1.0.0","externalReferences":[{"type":"distribution","url":"https://nexus.zqcorp.example/repository/releases/com/zq/internal-1.0.0.jar"}]},
	  {"purl":"pkg:maven/com.zq/other@1.0.0?repository_url=https://nexus.zqcorp.example/repository/releases"},
	  {"purl":"pkg:maven/a/b/c@1.0.0"}]}`
	p, err := Project([]byte(cdx), "", Rules{})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(p.Rows)
	want := `[{"ecosystem":"composer","name":"symfony/console","version":"v5.4.3"},{"ecosystem":"gem","name":"nokogiri","version":"1.16.0"},{"ecosystem":"maven","name":"org.apache.logging.log4j:log4j-core","version":"2.14.1"},{"ecosystem":"nuget","name":"newtonsoft.json","version":"13.0.1"}]`
	if string(b) != want || len(p.Pending) != 6 || p.Counted[reasonBadPurl] != 1 {
		t.Errorf("rows %s pending %+v", b, p.Pending)
	}
	for _, h := range p.Pending {
		if h.Reason != reasonRegistry {
			t.Errorf("%+v", h)
		}
	}
}

// Track and Keep local work for every newly covered ecosystem, with the
// identity in the ecosystem's normal form: composer/vendor/name and
// maven/groupId:artifactId included.
func TestCollectConsentNewEcosystems(t *testing.T) {
	held := []Row{{Ecosystem: "cargo", Name: "zqcorp-a", Version: "1.0.0"}, {Ecosystem: "pypi", Name: "zqcorp-a", Version: "1.0"}, {Ecosystem: "gem", Name: "zqcorp-a", Version: "1.0.0"},
		{Ecosystem: "nuget", Name: "zqcorp.a", Version: "1.0.0"}, {Ecosystem: "composer", Name: "zqcorp/a", Version: "1.0.0"}, {Ecosystem: "maven", Name: "zqcorp.billing:a", Version: "1.0.0"}}
	var rows []Row
	consent := Consent{}
	for _, r := range held {
		rows = append(rows, r, Row{Ecosystem: r.Ecosystem, Name: strings.Replace(r.Name, "a", "b", 1), Version: r.Version})
		consent.Track = append(consent.Track, r.Identity())
		if !validIdentity(r.Identity()) {
			t.Errorf("identity %s refused", r.Identity())
		}
		k := Row{Ecosystem: r.Ecosystem, Name: strings.Replace(r.Name, "a", "b", 1)}
		consent.KeepLocal = append(consent.KeepLocal, k.Identity())
	}
	doc, _ := json.Marshal(map[string]any{"omitted_count": 0, "components": rows})
	p, err := Project(doc, "projection", Rules{Private: []string{"zqcorp-*", "zqcorp.*", "zqcorp/*"}, Consent: consent})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Tracked) != len(held) || len(p.Kept) != len(held) || len(p.Pending) != 0 {
		t.Fatalf("tracked %+v kept %+v pending %+v", p.Tracked, p.Kept, p.Pending)
	}
	for _, r := range p.Tracked {
		found := false
		for _, h := range held {
			found = found || h == r
		}
		if !found {
			t.Errorf("tracked %+v", r)
		}
	}
	for _, bad := range []string{"maven/a/b", "composer/x", "nuget/Newtonsoft.Json", "deb/openssl"} {
		if validIdentity(bad) {
			t.Errorf("identity %s taken", bad)
		}
	}
}

func TestCycloneDXApachePublicMirrorAllowed(t *testing.T) {
	sbom := []byte(`{
	  "bomFormat": "CycloneDX",
	  "specVersion": "1.6",
	  "components": [
	    {"type": "library", "name": "log4j-core", "version": "2.14.1", "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "externalReferences": [{"type": "distribution", "url": "https://archive.apache.org/dist/logging/log4j/2.14.1/apache-log4j-2.14.1-bin.tar.gz"}]},
	    {"type": "library", "name": "commons-io", "version": "2.11.0", "purl": "pkg:maven/commons-io/commons-io@2.11.0", "externalReferences": [{"type": "distribution", "url": "https://dlcdn.apache.org/commons/io/binaries/commons-io-2.11.0-bin.tar.gz"}]},
	    {"type": "library", "name": "internal-core", "version": "1.0.0", "purl": "pkg:maven/com.corp.internal/internal-core@1.0.0", "externalReferences": [{"type": "distribution", "url": "https://nexus.corp.internal/repository/releases/internal-core-1.0.0.jar"}]}
	  ]
	}`)
	p, err := Project(sbom, "", Rules{})
	if err != nil {
		t.Fatalf("Project: %v", err)
	}
	gotPublic := map[string]bool{}
	for _, r := range p.Rows {
		gotPublic[r.Name+"@"+r.Version] = true
	}
	if !gotPublic["org.apache.logging.log4j:log4j-core@2.14.1"] {
		t.Fatalf("expected log4j-core from archive.apache.org to stay public; rows=%+v pending=%+v", p.Rows, p.Pending)
	}
	if !gotPublic["commons-io:commons-io@2.11.0"] {
		t.Fatalf("expected commons-io from dlcdn.apache.org to stay public; rows=%+v pending=%+v", p.Rows, p.Pending)
	}
	if gotPublic["com.corp.internal:internal-core@1.0.0"] {
		t.Fatalf("expected private nexus artifact to remain held locally")
	}
}
