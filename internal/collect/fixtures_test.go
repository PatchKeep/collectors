package collect

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"
)

type syntheticSBOMCase struct {
	name string
	rows []Row
}

func syntheticSBOMCases() []syntheticSBOMCase {
	return []syntheticSBOMCase{
		{
			name: "synthetic-go-server",
			rows: []Row{
				{Ecosystem: "golang", Name: "example.org/pk-synth/net", Version: "v0.42.0"},
				{Ecosystem: "golang", Name: "example.org/pk-synth/crypto", Version: "v1.3.2"},
				{Ecosystem: "golang", Name: "example.org/pk-synth/v2", Version: "v2.1.0+incompatible"},
				{Ecosystem: "golang", Name: "stdlib", Version: "go1.26.6"},
			},
		},
		{
			name: "synthetic-npm-web",
			rows: []Row{
				{Ecosystem: "npm", Name: "@pk-synth/router", Version: "4.18.2"},
				{Ecosystem: "npm", Name: "pk-synth-dom", Version: "18.3.1"},
				{Ecosystem: "npm", Name: "pk-synth-util", Version: "2.0.0-beta.1"},
			},
		},
		{
			name: "synthetic-polyglot",
			rows: []Row{
				{Ecosystem: "golang", Name: "example.org/pk-synth/codec", Version: "v1.4.0"},
				{Ecosystem: "golang", Name: "stdlib", Version: ""},
				{Ecosystem: "npm", Name: "@pk-synth/ui", Version: "3.2.1"},
				{Ecosystem: "npm", Name: "pk-synth-icons", Version: "1.9.4"},
			},
		},
	}
}

func syntheticRowPURL(r Row) string {
	switch r.Ecosystem {
	case "npm":
		if strings.HasPrefix(r.Name, "@") {
			scope, pkg, _ := strings.Cut(r.Name, "/")
			return "pkg:npm/" + url.PathEscape(scope) + "/" + pkg + "@" + r.Version
		}
		return "pkg:npm/" + r.Name + "@" + r.Version
	case "golang":
		if r.Version == "" {
			return "pkg:golang/" + r.Name
		}
		return "pkg:golang/" + r.Name + "@" + url.PathEscape(r.Version)
	default:
		return "pkg:" + r.Ecosystem + "/" + r.Name + "@" + r.Version
	}
}

func buildSyntheticProjection(rows []Row) []byte {
	type projDoc struct {
		OmittedCount int   `json:"omitted_count"`
		Components   []Row `json:"components"`
	}
	b, err := json.Marshal(projDoc{OmittedCount: 0, Components: rows})
	if err != nil {
		panic(err)
	}
	return b
}

func buildSyntheticCycloneDX(name string, rows []Row) []byte {
	type cdxComp struct {
		Type    string `json:"type"`
		Name    string `json:"name"`
		Version string `json:"version,omitempty"`
		PURL    string `json:"purl,omitempty"`
	}
	comps := []cdxComp{
		// Root release entry without a package URL, exercising reasonNoPurl accounting.
		{Type: "application", Name: name + "-release", Version: "1.0.0"},
	}
	for _, r := range rows {
		comps = append(comps, cdxComp{
			Type:    "library",
			Name:    r.Name,
			Version: r.Version,
			PURL:    syntheticRowPURL(r),
		})
	}
	doc := map[string]any{
		"bomFormat":   "CycloneDX",
		"specVersion": "1.6",
		"version":     1,
		"components":  comps,
	}
	b, err := json.Marshal(doc)
	if err != nil {
		panic(err)
	}
	return b
}

func buildSyntheticSPDX(name string, rows []Row) []byte {
	type extRef struct {
		Category string `json:"referenceCategory"`
		Type     string `json:"referenceType"`
		Locator  string `json:"referenceLocator"`
	}
	type spdxPkg struct {
		SPDXID           string   `json:"SPDXID"`
		Name             string   `json:"name"`
		VersionInfo      string   `json:"versionInfo,omitempty"`
		DownloadLocation string   `json:"downloadLocation"`
		ExternalRefs     []extRef `json:"externalRefs,omitempty"`
	}
	pkgs := []spdxPkg{
		// Root release package without a package URL, exercising reasonNoPurl accounting.
		{
			SPDXID:           "SPDXRef-Root",
			Name:             name + "-release",
			VersionInfo:      "1.0.0",
			DownloadLocation: "NOASSERTION",
		},
	}
	for i, r := range rows {
		pkgs = append(pkgs, spdxPkg{
			SPDXID:           fmt.Sprintf("SPDXRef-Pkg-%d", i),
			Name:             r.Name,
			VersionInfo:      r.Version,
			DownloadLocation: "NOASSERTION",
			ExternalRefs: []extRef{{
				Category: "PACKAGE-MANAGER",
				Type:     "purl",
				Locator:  syntheticRowPURL(r),
			}},
		})
	}
	doc := map[string]any{
		"spdxVersion":       "SPDX-2.3",
		"dataLicense":       "CC0-1.0",
		"SPDXID":            "SPDXRef-DOCUMENT",
		"name":              name,
		"documentNamespace": "https://example.invalid/spdx/" + name,
		"packages":          pkgs,
	}
	b, err := json.Marshal(doc)
	if err != nil {
		panic(err)
	}
	return b
}

// Synthetic CycloneDX 1.6 and SPDX 2.3 examples must produce the exact same
// rows as their matching projection inventories, with no held or tracked
// packages and only the root release entry lacking a package URL.
func TestCollectFixtureSBOMs(t *testing.T) {
	ecosystems := map[string]bool{}
	for _, tc := range syntheticSBOMCases() {
		rows := append([]Row(nil), tc.rows...)
		sortRows(rows)
		for _, r := range rows {
			ecosystems[tc.name+"/"+r.Ecosystem] = true
		}

		inv := buildSyntheticProjection(tc.rows)
		ref, err := Project(inv, "projection", Rules{})
		if err != nil || !reflect.DeepEqual(ref.Rows, rows) {
			t.Fatalf("%s: inventory projection differs from its rows: %v", tc.name, err)
		}

		sboms := []struct {
			kind   string
			format string
			label  string
			data   []byte
		}{
			{kind: "cdx", format: "cyclonedx", label: "CycloneDX", data: buildSyntheticCycloneDX(tc.name, tc.rows)},
			{kind: "spdx", format: "spdx", label: "SPDX", data: buildSyntheticSPDX(tc.name, tc.rows)},
		}
		for _, sbom := range sboms {
			for _, named := range []string{"", sbom.format} {
				p, err := Project(sbom.data, named, Rules{})
				if err != nil {
					t.Fatalf("%s/%s (format %q): %v", tc.name, sbom.kind, named, err)
				}
				if p.Format != sbom.label {
					t.Fatalf("%s/%s read as %s, want %s", tc.name, sbom.kind, p.Format, sbom.label)
				}
				if !reflect.DeepEqual(p.Rows, rows) {
					missing, extra := diffRows(rows, p.Rows)
					t.Fatalf("%s/%s: %d rows, inventory %d; missing %v; extra %v", tc.name, sbom.kind, len(p.Rows), len(rows), missing, extra)
				}
				if len(p.Pending) != 0 || len(p.Kept) != 0 || len(p.Tracked) != 0 || p.Omitted != 1 ||
					!reflect.DeepEqual(p.Counted, map[string]int{reasonNoPurl: 1}) || p.Packages != len(rows) {
					t.Fatalf("%s/%s: pending %v kept %v tracked %v omitted %d counted %v packages %d",
						tc.name, sbom.kind, p.Pending, p.Kept, p.Tracked, p.Omitted, p.Counted, p.Packages)
				}
			}
		}
	}
	for _, k := range []string{
		"synthetic-go-server/golang",
		"synthetic-npm-web/npm",
		"synthetic-polyglot/golang",
		"synthetic-polyglot/npm",
	} {
		if !ecosystems[k] {
			t.Fatalf("no %s rows among synthetic SBOM cases", k)
		}
	}
}

func diffRows(want, got []Row) (missing, extra []Row) {
	in := func(list []Row) map[Row]bool {
		m := map[Row]bool{}
		for _, r := range list {
			m[r] = true
		}
		return m
	}
	w, g := in(want), in(got)
	for _, r := range want {
		if !g[r] && len(missing) < 5 {
			missing = append(missing, r)
		}
	}
	for _, r := range got {
		if !w[r] && len(extra) < 5 {
			extra = append(extra, r)
		}
	}
	return
}

// The maximum staged run is sixteen chunks of 4096 rows. Generate
// deterministic public identifiers locally so a clean checkout always
// exercises the boundary. An optional fixture can exercise other inputs.
func TestCollectLargeInventory(t *testing.T) {
	var data []byte
	if path := os.Getenv("PATCHKEEP_LARGE_INVENTORY"); path != "" {
		var err error
		data, err = os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
	} else {
		var buf strings.Builder
		buf.WriteString(`{"components": [`)
		for i := 0; i < MaxRunRows; i++ {
			if i != 0 {
				buf.WriteByte(',')
			}
			fmt.Fprintf(&buf, `{"ecosystem":"npm","name":"pk-load-%05d","version":"1.0.0"}`, i)
		}
		buf.WriteString(`],"omitted_count":0}`)
		data = []byte(buf.String())
	}
	p, err := Project(data, "projection", Rules{})
	if err != nil || len(p.Rows) != MaxRunRows || len(p.Pending) != 0 || len(p.Counted) != 0 || p.Omitted != 0 {
		t.Fatalf("%d rows, pending %d, counted %v, omitted %d: %v", len(p.Rows), len(p.Pending), p.Counted, p.Omitted, err)
	}
	more := strings.Replace(string(data), `{"components": [`, `{"components": [{"ecosystem": "npm", "name": "pk-one-more", "version": "1.0.0"},`, 1)
	if _, err := Project([]byte(more), "projection", Rules{}); err != ErrTooMany {
		t.Fatalf("one row over the maximum: %v", err)
	}
}
