package diagwire

import "testing"

func TestDiagnosticStackFrameCompatibility(t *testing.T) {
	b := Bundle{
		SchemaV:   1,
		ReportID:  "00000000-0000-4000-8000-000000000001",
		CreatedAt: "2026-12-26T00:00:00Z",
		Tier:      "standard",
		Trigger:   "panic",
		CLI:       CLIInfo{Version: "v0.1", Mode: "collect"},
		Env:       EnvInfo{GOOS: "linux", GOARCH: "amd64"},
		Error:     &ErrorInfo{Class: "panic"},
	}
	for _, tc := range []struct {
		frame string
		valid bool
	}{
		{"internal/collect/flow.go:42", true},
		{"cmd/patkp/main.go:42", true},
		{"cmd/../secret.go:42", false},
		{"/home/private/console.go:42", false},
	} {
		b.Error.StackFrames = []string{tc.frame}
		if err := ValidateBundle(b); (err == nil) != tc.valid {
			t.Errorf("frame %q: expected valid=%v, got %v", tc.frame, tc.valid, err)
		}
	}
	b.Error = nil
	b.Expanded = &ExpandedInfo{UserNote: "private marker"}
	if ValidateBundle(b) == nil {
		t.Fatal("accepted expanded details in a standard report")
	}
}
