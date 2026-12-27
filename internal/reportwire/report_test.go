package reportwire

import (
	"encoding/json"
	"testing"
)

func TestComponentVersions(t *testing.T) {
	for _, tc := range []struct {
		version string
		valid   bool
	}{
		{"", true},
		{"go1.22.5", true},
		{"go1.23rc1", true},
		{"go1.22.5 X:custom", false},
		{"1.22.5", false},
	} {
		if ValidToolchain(tc.version) != tc.valid || ValidRow("golang", "stdlib", tc.version) != tc.valid {
			t.Errorf("unexpected toolchain decision for %q", tc.version)
		}
	}
	if !ValidRow("npm", "stdlib", "1.22.5") || ValidRow("npm", "../x", "") {
		t.Error("npm rows must follow npm name and version rules")
	}
	if !ValidDeclared("golang", "stdlib", "", "1.22.3") ||
		ValidDeclared("golang", "stdlib", "go1.22.5", "1.22.3") ||
		ValidDeclared("golang", "stdlib", "", "1.20") ||
		ValidDeclared("npm", "stdlib", "", "1.22.3") {
		t.Error("only unknown Go standard library versions can declare a floor from Go 1.21")
	}
}

func TestOmittedByType(t *testing.T) {
	for _, tc := range []struct {
		counts map[string]int64
		valid  bool
	}{
		{nil, true},
		{map[string]int64{"other": 1}, true},
		{map[string]int64{"docker": 1, "other": 1}, true},
		{map[string]int64{"docker": 1, "other": 2}, false},
		{map[string]int64{"other": 3}, false},
		{map[string]int64{"other": -1}, false},
		{map[string]int64{"private-label": 1}, false},
	} {
		if ValidByType(tc.counts, 2) != tc.valid {
			t.Errorf("unexpected decision for %v with two omissions", tc.counts)
		}
	}
}

func TestPlacementJSON(t *testing.T) {
	for _, tc := range []struct {
		value Placement
		want  string
	}{
		{Placement{}, `{}`},
		{Placement{Env: "production", Covers: "host"}, `{"env":"production","covers":"host"}`},
		{Placement{Env: "staging", Exposure: "internal", Role: "none", Behind: []string{"a"}, Covers: "image"}, `{"env":"staging","exposure":"internal","role":"none","behind":["a"],"covers":"image"}`},
	} {
		b, err := json.Marshal(tc.value)
		if err != nil || string(b) != tc.want {
			t.Errorf("marshal placement = %s (%v), want %s", b, err, tc.want)
		}
	}
}
