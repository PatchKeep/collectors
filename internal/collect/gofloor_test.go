package collect

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

// the collector, not the inventory's writer, decides whether a
// go.mod go line is an enforced floor.
func TestDecideFloor(t *testing.T) {
	m := func(file, goLine string, tc bool) GoMod { return GoMod{File: file, Go: goLine, Toolchain: tc} }
	for _, tc := range []struct {
		name     string
		mods     []GoMod
		floor    string
		enforced bool
	}{
		{"none", nil, "", false},
		{"three-part with toolchain", []GoMod{m("go.mod", "1.22.3", true)}, "1.22.3", true},
		{"language version with toolchain", []GoMod{m("go.mod", "1.24", true)}, "1.24", true},
		{"rc with toolchain", []GoMod{m("go.mod", "1.25rc2", true)}, "1.25rc2", true},
		{"three-part without toolchain", []GoMod{m("go.mod", "1.22.3", false)}, "1.22.3", false},
		{"two-part without toolchain", []GoMod{m("go.mod", "1.22", false)}, "1.22", false},
		{"below 1.21 with toolchain", []GoMod{m("go.mod", "1.20", true)}, "1.20", false},
		{"1.21 exactly", []GoMod{m("go.mod", "1.21", true)}, "1.21", true},
		{"no go line", []GoMod{m("go.mod", "", true)}, "", false},
		{"toolchain name as go line", []GoMod{m("go.mod", "go1.22.3", true)}, "", false},
		{"quoted", []GoMod{m("go.mod", `"1.22.3"`, true)}, "", false},
		{"beta", []GoMod{m("go.mod", "1.22beta1", true)}, "", false},
		{"lowest wins", []GoMod{m("a/go.mod", "1.24.1", true), m("b/go.mod", "1.23.0", true), m("c/go.mod", "1.25", true)}, "1.23.0", true},
		{"language below its rc and release", []GoMod{m("a/go.mod", "1.23.0", true), m("b/go.mod", "1.23rc1", true), m("c/go.mod", "1.23", true)}, "1.23", true},
		{"one file not enforced", []GoMod{m("a/go.mod", "1.24.1", true), m("b/go.mod", "1.25.0", false)}, "1.24.1", false},
		{"one file unreadable", []GoMod{m("a/go.mod", "1.24.1", true), m("b/go.mod", "", true)}, "", false},
	} {
		f := decideFloor(tc.mods)
		if f.Floor != tc.floor || f.Enforced != tc.enforced || len(f.Files) != len(tc.mods) {
			t.Errorf("%s: floor %q enforced %v, want %q %v", tc.name, f.Floor, f.Enforced, tc.floor, tc.enforced)
		}
	}
}

func TestProjectionFloor(t *testing.T) {
	doc := func(mods string, rows ...string) []byte {
		s := `{"omitted_count":0,"components":[` + strings.Join(rows, ",") + `]`
		if mods != "" {
			s += `,"go_mod":` + mods
		}
		return []byte(s + "}")
	}
	stdlib := `{"ecosystem":"golang","name":"stdlib","version":""}`
	mod := `{"ecosystem":"golang","name":"golang.org/x/net","version":"v0.17.0"}`
	enforced := `[{"file":"go.mod","go":"1.22.3","toolchain":true}]`
	p, err := Project(doc(enforced, stdlib, mod), "projection", Rules{})
	if err != nil {
		t.Fatal(err)
	}
	want := []Row{{Ecosystem: "golang", Name: "golang.org/x/net", Version: "v0.17.0"}, {Ecosystem: "golang", Name: "stdlib", Declared: "1.22.3"}}
	if !reflect.DeepEqual(p.Rows, want) {
		t.Fatalf("rows %+v", p.Rows)
	}
	bodies, err := encode(p, "00000000-0000-4000-8000-000000000000", 1, time.Unix(0, 0).UTC(), 0)
	if err != nil || !bytes.Contains(bodies[0], []byte(`{"ecosystem":"golang","name":"stdlib","version":"","declared":"1.22.3"}`)) ||
		bytes.Count(bodies[0], []byte("declared")) != 1 {
		t.Fatalf("body %s %v", bodies, err)
	}
	// Not enforced, or no facts at all: the row is exactly as before.
	for _, mods := range []string{"", `[]`, `[{"file":"go.mod","go":"1.22.3","toolchain":false}]`} {
		p, err := Project(doc(mods, stdlib, mod), "projection", Rules{})
		if err != nil || p.Rows[1] != (Row{Ecosystem: "golang", Name: "stdlib"}) {
			t.Fatalf("%s: %+v %v", mods, p.Rows, err)
		}
	}
	// An exact toolchain version is never given a floor.
	p, err = Project(doc(enforced, `{"ecosystem":"golang","name":"stdlib","version":"go1.22.5"}`), "projection", Rules{})
	if err != nil || p.Rows[0] != (Row{Ecosystem: "golang", Name: "stdlib", Version: "go1.22.5"}) {
		t.Fatalf("exact stdlib %+v %v", p.Rows, err)
	}
	// The writer of an inventory cannot assert a floor: a row key or a fact
	// outside the shape is malformed.
	for _, bad := range [][]byte{
		doc("", `{"ecosystem":"golang","name":"stdlib","version":"","declared":"1.22.3"}`),
		doc(`[{"file":"go.mod","go":"1.22.3","toolchain":true,"enforced":true}]`, stdlib),
		doc(`[{"file":"go.mod","go":"1.22.3"}]`, stdlib),
		doc(`[{"file":"","go":"1.22.3","toolchain":true}]`, stdlib),
		doc(`[{"file":"go.mod","go":1.22,"toolchain":true}]`, stdlib),
		doc(`{"file":"go.mod","go":"1.22.3","toolchain":true}`, stdlib),
		doc(`[null]`, stdlib),
		doc(`null`, stdlib),
	} {
		if _, err := Project(bad, "projection", Rules{}); err != ErrMalformed {
			t.Fatalf("%s: %v", bad, err)
		}
	}
	// An SBOM's stray go_mod key is not read.
	var sbom map[string]any
	json.Unmarshal([]byte(`{"bomFormat":"CycloneDX","components":[{"purl":"pkg:golang/stdlib"}],"go_mod":`+enforced+`}`), &sbom)
	b, _ := json.Marshal(sbom)
	if p, err := Project(b, "", Rules{}); err != nil || p.Floor.Enforced || len(p.Rows) != 1 || p.Rows[0].Declared != "" {
		t.Fatalf("sbom %+v %v", p, err)
	}
}

func TestFloorReview(t *testing.T) {
	f := decideFloor([]GoMod{{File: "go.mod", Go: "1.22.3", Toolchain: true}})
	got := strings.Join(f.describe(), "\n")
	for _, want := range []string{"at least Go 1.22.3", "declared, not observed", `go.mod: go "1.22.3", toolchain line; enforced`} {
		if !strings.Contains(got, want) {
			t.Fatalf("review %q lacks %q", got, want)
		}
	}
	f = decideFloor([]GoMod{{File: "go.mod", Go: "1.22.3"}})
	got = strings.Join(f.describe(), "\n")
	if !strings.Contains(got, "not as an enforced minimum. Not sent") || !strings.Contains(got, "no toolchain line; not enforced") {
		t.Fatalf("review %q", got)
	}
	for _, word := range []string{"runs", "observed Go", "running"} {
		if strings.Contains(strings.ToLower(got), word) {
			t.Fatalf("review implies an observed version: %q", got)
		}
	}
}

// The format file agents follow is itself a valid projection. Its example
// go_mod entry has no toolchain line, so an agent that copies it sends no
// floor: the stdlib row stays exactly as before.
func TestInventoryFormatExample(t *testing.T) {
	data, err := os.ReadFile("../../docs/prompts/inventory-format.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err := Project(data, "", Rules{})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range p.Rows {
		if r.Name == "stdlib" {
			found = r == Row{Ecosystem: "golang", Name: "stdlib"}
		}
	}
	if !found || p.Floor.Enforced || p.Floor.Floor != "1.22.3" || len(p.Floor.Files) != 1 {
		t.Fatalf("rows %+v floor %+v", p.Rows, p.Floor)
	}
}
