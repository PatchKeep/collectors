package collect

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"

	"github.com/PatchKeep/collectors/internal/reportwire"
)

// GoMod is what a module-list inventory states about one go.mod file the
// inventory was read from:
// its path (shown in the review only, never sent), its go line as written,
// and whether it has a toolchain directive. The collector, not the writer of
// the inventory, decides from these facts whether the go line is a floor.
type GoMod struct {
	File      string `json:"file"`
	Go        string `json:"go"`
	Toolchain bool   `json:"toolchain"`
}

// Floor is the collector's reading of the GoMod facts.
type Floor struct {
	Files    []GoModVerdict
	Floor    string // the lowest go line, when every file has a valid one
	Enforced bool   // sent as "declared" on the stdlib row only when true
}

// GoModVerdict says why one file does or does not make its go line a hard
// minimum.
type GoModVerdict struct {
	GoMod
	Reason string // "" when the go line is enforced
}

const (
	maxGoMods         = 256
	reasonNoGoLine    = "no go line the collector can read as a Go version"
	reasonAdvisory    = "go line below 1.21, where it was advisory"
	reasonNoToolchain = "no toolchain line, so a Go 1.20 or earlier toolchain may still build it (only Go 1.21 and later enforce the go line)"
)

var goLine = regexp.MustCompile(`^1\.(0|[1-9][0-9]{0,3})(?:\.(0|[1-9][0-9]{0,3})|rc([1-9][0-9]{0,3}))?$`)

// floorKey orders go lines as declared floors: 1.N below 1.NrcR below
// 1.N.P (go.dev/doc/toolchain, "Go versions"). ok is false for anything else.
func floorKey(line string) (key [3]int, ok bool) {
	m := goLine.FindStringSubmatch(line)
	if m == nil {
		return key, false
	}
	key[0], _ = strconv.Atoi(m[1])
	switch {
	case m[2] != "":
		key[1] = 2
		key[2], _ = strconv.Atoi(m[2])
	case m[3] != "":
		key[1] = 1
		key[2], _ = strconv.Atoi(m[3])
	}
	return key, true
}

func less(a, b [3]int) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

// decideFloor applies 's enforcement rule. A go line is a hard
// minimum only when the file has a toolchain directive and the line is Go
// 1.21 or later: Go 1.21 and later refuse a module whose go line is newer
// than themselves, and every earlier toolchain since modules began refuses,
// in the main module's go.mod, the toolchain directive it does not know.
// The floor is the lowest go line; one file without an enforced line leaves
// no enforced floor.
func decideFloor(mods []GoMod) Floor {
	var f Floor
	if len(mods) == 0 {
		return f
	}
	f.Enforced = true
	var low [3]int
	valid := true
	for i, m := range mods {
		v := GoModVerdict{GoMod: m}
		k, ok := floorKey(m.Go)
		switch {
		case !ok:
			v.Reason, valid = reasonNoGoLine, false
		case k[0] < 21:
			v.Reason = reasonAdvisory
		case !m.Toolchain:
			v.Reason = reasonNoToolchain
		}
		if v.Reason != "" {
			f.Enforced = false
		}
		if ok && (i == 0 || less(k, low)) {
			low, f.Floor = k, m.Go
		}
		f.Files = append(f.Files, v)
	}
	if !valid {
		f.Floor = ""
	}
	if f.Enforced && !reportwire.ValidDeclared("golang", "stdlib", "", f.Floor) {
		f.Enforced = false
	}
	return f
}

// parseGoMods reads the projection's optional "go_mod" list strictly.
func parseGoMods(raw json.RawMessage) ([]GoMod, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var list []*struct {
		File      *string `json:"file"`
		Go        *string `json:"go"`
		Toolchain *bool   `json:"toolchain"`
	}
	if err := dec.Decode(&list); err != nil || list == nil || len(list) > maxGoMods {
		return nil, ErrMalformed
	}
	out := make([]GoMod, 0, len(list))
	for _, m := range list {
		if m == nil || m.File == nil || m.Go == nil || m.Toolchain == nil || *m.File == "" || len(*m.File) > 512 || len(*m.Go) > 64 {
			return nil, ErrMalformed
		}
		out = append(out, GoMod{File: *m.File, Go: *m.Go, Toolchain: *m.Toolchain})
	}
	return out, nil
}

// applyFloor puts an enforced floor on every golang/stdlib row whose
// version is unknown. An exact version (a built binary) is never touched.
func applyFloor(p *Projection) {
	if !p.Floor.Enforced {
		return
	}
	for i, r := range p.Rows {
		if r.Ecosystem == "golang" && r.Name == "stdlib" && r.Version == "" {
			p.Rows[i].Declared = p.Floor.Floor
		}
	}
}

// describe is the review's account of the floor: which file gave it and
// whether it is sent.
func (f Floor) describe() []string {
	if len(f.Files) == 0 {
		return nil
	}
	var out []string
	switch {
	case f.Enforced:
		out = append(out, fmt.Sprintf("Go standard library: go.mod declares at least Go %s, and every go.mod below enforces it. Sent as \"declared\" on the stdlib row; the Go version itself stays unknown (declared, not observed).", f.Floor))
	case f.Floor != "":
		out = append(out, fmt.Sprintf("Go standard library: go.mod declares Go %s, but not as an enforced minimum. Not sent: the stdlib row stays \"version unknown\".", f.Floor))
	default:
		out = append(out, "Go standard library: no declared floor could be read. Not sent: the stdlib row stays \"version unknown\".")
	}
	for _, v := range f.Files {
		state := "enforced"
		if v.Reason != "" {
			state = "not enforced: " + v.Reason
		}
		tc := "no toolchain line"
		if v.Toolchain {
			tc = "toolchain line"
		}
		out = append(out, fmt.Sprintf("  %s: go %q, %s; %s", v.File, v.Go, tc, state))
	}
	return out
}

// summary is the human review's account of the floor: what is sent, and
// that the owner has nothing to do. describe keeps the full reasons for
// --review --full.
func (f Floor) summary() []string {
	if len(f.Files) == 0 {
		return nil
	}
	switch {
	case f.Enforced:
		return []string{fmt.Sprintf("Go standard library: at least Go %s, as go.mod enforces it; the exact Go version is unknown (declared, not observed).", f.Floor)}
	case f.Floor != "":
		return []string{fmt.Sprintf("Go standard library: version unknown. go.mod says Go %s but does not enforce it as a minimum, so it is not sent. Nothing for you to do.", f.Floor)}
	}
	return []string{"Go standard library: version unknown; go.mod states no Go version the collector can read. Nothing for you to do."}
}
