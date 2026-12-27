// Package diagwire defines the diagnostic reports exchanged by the collector and intake service.
package diagwire

import (
	"crypto/rand"
	"fmt"
	"strings"
)

const (
	DefaultURL         = "https://diag.patkp.com"
	SchemaVersion      = 1
	MaxDiagBundleBytes = 65536 // 64 KiB max canonical bundle JSON
)

// Bundle is the diagnostic payload (schema_v: 1).
type Bundle struct {
	SchemaV   int            `json:"schema_v"`
	ReportID  string         `json:"report_id"`
	CreatedAt string         `json:"created_at"`
	Tier      string         `json:"tier"` // "standard" | "expanded"
	Trigger   string         `json:"trigger"`
	CLI       CLIInfo        `json:"cli"`
	Env       EnvInfo        `json:"env"`
	Discovery *DiscoveryInfo `json:"discovery,omitempty"`
	Sorting   *SortingInfo   `json:"sorting,omitempty"`
	Error     *ErrorInfo     `json:"error,omitempty"`
	Trace     []TraceEntry   `json:"trace,omitempty"`
	Expanded  *ExpandedInfo  `json:"expanded,omitempty"` // MUST be nil when Tier == "standard"
}

type CLIInfo struct {
	Version   string   `json:"version"`
	Mode      string   `json:"mode"`
	ArgsShape []string `json:"args_shape,omitempty"`
}

type EnvInfo struct {
	GOOS           string            `json:"goos"`
	GOARCH         string            `json:"goarch"`
	OSRelease      string            `json:"os_release,omitempty"`
	Shell          string            `json:"shell,omitempty"`
	Term           string            `json:"term,omitempty"`
	TermProgram    string            `json:"term_program,omitempty"`
	IsTTY          bool              `json:"is_tty"`
	IsUTF8         bool              `json:"is_utf8"`
	TermWidth      int               `json:"term_width"`
	SSHSession     bool              `json:"ssh_session"`
	CwdExists      bool              `json:"cwd_exists"`
	HasProxyEnv    bool              `json:"has_proxy_env"`
	Tools          map[string]string `json:"tools,omitempty"`
	PatchKeepFlags map[string]bool   `json:"patchkeep_flags,omitempty"`
}

// DiscoveryInfo holds strictly closed-enum counts in Tier 1 (no custom filenames or paths).
type DiscoveryInfo struct {
	UsedGit          bool           `json:"used_git"`
	GitErrClass      string         `json:"git_err_class,omitempty"`
	WalkDepthHit     bool           `json:"walk_depth_hit"`
	FilesScanned     int            `json:"files_scanned"`
	ScannableByType  map[string]int `json:"scannable_by_type,omitempty"`
	OtherByType      map[string]int `json:"other_by_type,omitempty"`
	MaxManifestDepth int            `json:"max_manifest_depth"`
}

type SortingInfo struct {
	DetectedFormat    string         `json:"detected_format"`
	InputBytes        int64          `json:"input_bytes"`
	RecognizedTopKeys []string       `json:"recognized_top_keys,omitempty"`
	OtherTopKeyCount  int            `json:"other_top_key_count"`
	Counts            SortingCounts  `json:"counts"`
	ReasonCounts      map[string]int `json:"reason_counts,omitempty"`
	EcosystemCounts   map[string]int `json:"ecosystem_counts,omitempty"`
	ByType            map[string]int `json:"by_type,omitempty"`
}

type SortingCounts struct {
	Sendable   int `json:"sendable"`
	Tracked    int `json:"tracked"`
	Pending    int `json:"pending"`
	Kept       int `json:"kept"`
	NotCovered int `json:"not_covered"`
	Omitted    int `json:"omitted"`
	Packages   int `json:"packages"`
}

type ErrorInfo struct {
	Class       string   `json:"class"`
	HTTPStatus  int      `json:"http_status,omitempty"`
	ExitCode    int      `json:"exit_code,omitempty"`
	StackFrames []string `json:"stack_frames,omitempty"`
}

type TraceEntry struct {
	TMS     int64  `json:"t_ms"`
	Step    string `json:"step"`
	Outcome string `json:"outcome"`
}

// ExpandedInfo is strictly Tier 2 (explicit opt-in + mandatory preview).
type ExpandedInfo struct {
	UserNote          string       `json:"user_note,omitempty"`
	SanitizedCwd      string       `json:"sanitized_cwd,omitempty"`
	RelativeManifests []string     `json:"relative_manifests,omitempty"`
	PathDirs          []string     `json:"path_dirs,omitempty"`
	HelperStderr      string       `json:"helper_stderr,omitempty"`
	ErrorMessage      string       `json:"error_message,omitempty"`
	HeldSamples       []HeldSample `json:"held_samples,omitempty"`
}

type HeldSample struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	Reason    string `json:"reason"`
}

// ReferenceFromID derives the human-readable reference code PK-DIAG-XXXXXX from a UUIDv4.
func ReferenceFromID(reportID string) string {
	clean := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(reportID)), "-", "")
	if len(clean) < 6 {
		return "PK-DIAG-000000"
	}
	return "PK-DIAG-" + strings.ToUpper(clean[:6])
}

// NewUUIDv4 generates a random RFC 4122 UUIDv4 using crypto/rand.
func NewUUIDv4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
