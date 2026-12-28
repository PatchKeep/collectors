package collect

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/PatchKeep/collectors/internal/agentwire"
	"github.com/PatchKeep/collectors/internal/container"
	eco "github.com/PatchKeep/collectors/internal/ecosystem"
	"github.com/PatchKeep/collectors/internal/k8s"
)

// Documented CLI exit codes shared by push, k8s sync, verify, doctor, privacy, and auth.
const (
	ExitSuccess             = 0
	ExitError               = 1
	ExitInvalidArgs         = 2
	ExitIncompleteDiscovery = 3
	ExitAuthFailure         = 4
	ExitAuthzFailure        = 5
	ExitRetryable           = 6
	ExitWorkloadUnavailable = 7
	ExitPrivacyViolation    = 8
	ExitConflict            = 9
	ExitVerificationFailed  = 10
)

// ReceiptSchemaVersion identifies the versioned machine-readable receipt format.
const ReceiptSchemaVersion = "patkp.receipt/v1"

// exitCodesHelpText documents the CLI exit code contract in --help output.
const exitCodesHelpText = `
Exit codes:
  0  Success
  2  Invalid arguments or configuration
  3  Incomplete discovery (repository limits/unreadable or Kubernetes degraded)
  4  Authentication failure (HTTP 401)
  5  Authorization or key scope failure (HTTP 403)
  6  Temporary network, timeout, rate limit, or server error (retryable)
  7  Workload unavailable (no running pods or unresolved rollout/digest)
  8  Privacy policy violation (--strict-held or missing GOPRIVATE pattern)
  9  Conflict or superseded resource (HTTP 409 non-retryable)
  10 Verification failed (action still open, regression, drop flagged, unverified fix, or --fail-on threshold breached)
`

var (
	errInvalidArgs         = errors.New("invalid arguments or configuration")
	errIncompleteDiscovery = errors.New("incomplete discovery")
	errPrivacyPolicy       = errors.New("privacy policy violation")
	errWorkloadUnavailable = errors.New("workload unavailable")
)

// taggedError preserves an exact user-facing error message while enabling
// errors.Is classification via its sentinel tag.
type taggedError struct {
	msg string
	tag error
}

func (e *taggedError) Error() string { return e.msg }
func (e *taggedError) Unwrap() error { return e.tag }

// ReceiptComponents summarizes component counts without ever naming private packages.
type ReceiptComponents struct {
	Total           int `json:"total"`
	Application     int `json:"application"`
	OperatingSystem int `json:"operating_system"`
	Omitted         int `json:"omitted"`
}

// TargetReceipt captures per-target status for multi-target operations (e.g. k8s sync).
// It never contains private package names, credentials, or raw tokens.
type TargetReceipt struct {
	Target          string             `json:"target"`
	Status          string             `json:"status"`
	IngestStatus    string             `json:"ingest_status,omitempty"`
	RunID           string             `json:"run_id,omitempty"`
	Components      *ReceiptComponents `json:"components,omitempty"`
	Coverage        string             `json:"coverage,omitempty"`
	InventoryDigest string             `json:"inventory_digest,omitempty"`
	Retryable       bool               `json:"retryable,omitempty"`
	ErrorCode       string                             `json:"error_code,omitempty"`
	ErrorMessage    string                             `json:"error_message,omitempty"`
	Verification    *agentwire.RunVerificationResponse `json:"verification,omitempty"`
	Claim           *agentwire.ClaimStatusResponse     `json:"claim,omitempty"`
}

// Receipt is the versioned machine-readable summary emitted via --output json
// and/or written atomically via --receipt FILE.
// Private package names, credentials, and raw tokens must NEVER appear here.
type Receipt struct {
	Schema          string             `json:"schema"`
	Command         string             `json:"command"`
	Status          string             `json:"status"`
	IngestStatus    string             `json:"ingest_status,omitempty"`
	RunID           string             `json:"run_id,omitempty"`
	Sequence        int64              `json:"sequence,omitempty"`
	Target          string             `json:"target,omitempty"`
	Components      *ReceiptComponents `json:"components,omitempty"`
	Coverage        string             `json:"coverage,omitempty"`
	InventoryDigest string             `json:"inventory_digest,omitempty"`
	Retryable       bool               `json:"retryable"`
	ExitCode        int                `json:"exit_code"`
	ErrorCode       string                             `json:"error_code,omitempty"`
	ErrorMessage    string                             `json:"error_message,omitempty"`
	Verification    *agentwire.RunVerificationResponse `json:"verification,omitempty"`
	Claim           *agentwire.ClaimStatusResponse     `json:"claim,omitempty"`
	Targets         []TargetReceipt                    `json:"targets,omitempty"`
}

var (
	uuidPattern         = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	ingestStatusPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
)

func validateOutputFormat(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case "", "text":
		return "text", nil
	case "json":
		return "json", nil
	default:
		return "", errors.New("invalid --output value (allowed: text, json)")
	}
}

func validateRunID(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", nil
	}
	if !uuidPattern.MatchString(v) {
		return "", errors.New("invalid --run-id (expected canonical UUID, e.g. 550e8400-e29b-41d4-a716-446655440000)")
	}
	return strings.ToLower(v), nil
}

// deriveTargetRunID derives a deterministic UUID for a specific target when a
// caller supplies --run-id across a multi-target sync, preserving idempotent
// retries without reusing the same run_id across distinct targets.
func deriveTargetRunID(baseRunID, extKey string) string {
	sum := sha256.Sum256([]byte(baseRunID + "\x00" + extKey))
	var b [16]byte
	copy(b[:], sum[:16])
	b[6] = b[6]&0x0f | 0x50 // version 5 style deterministic UUID
	b[8] = b[8]&0x3f | 0x80 // RFC 4122 variant
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func sanitizeIngestStatusHeader(raw string) string {
	v := strings.ToLower(strings.TrimSpace(raw))
	if !ingestStatusPattern.MatchString(v) {
		return ""
	}
	return v
}

func isOSEcosystem(ecosystem string) bool {
	if eco.IsDistro(ecosystem) {
		return true
	}
	switch ecosystem {
	case "os-macos", "os-windows", "os-linux-kernel":
		return true
	}
	return false
}

// countReceiptComponents splits outgoing rows into application vs OS package
// totals and records omitted count without retaining any package names.
func countReceiptComponents(p Projection) *ReceiptComponents {
	var app, osPkg int
	for _, r := range p.Rows {
		if isOSEcosystem(r.Ecosystem) {
			osPkg++
		} else {
			app++
		}
	}
	return &ReceiptComponents{
		Total:           len(p.Rows),
		Application:     app,
		OperatingSystem: osPkg,
		Omitted:         p.Omitted,
	}
}

// computeInventoryDigest computes a deterministic "sha256:..." digest over the
// canonical outgoing Projection.Rows only (never including held/private items).
func computeInventoryDigest(rows []Row) string {
	h := sha256.New()
	for _, r := range rows {
		_, _ = io.WriteString(h, r.Ecosystem)
		_, _ = io.WriteString(h, "\x00")
		_, _ = io.WriteString(h, r.Name)
		_, _ = io.WriteString(h, "\x00")
		_, _ = io.WriteString(h, r.Version)
		if r.Declared != "" {
			_, _ = io.WriteString(h, "\x00")
			_, _ = io.WriteString(h, r.Declared)
		}
		_, _ = io.WriteString(h, "\n")
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// classifyExitCode maps an error to its documented CLI exit code, machine
// error_code, and retryable flag.
func classifyExitCode(err error) (code int, errCode string, retryable bool) {
	if err == nil {
		return ExitSuccess, "", false
	}
	if errors.Is(err, errInvalidArgs) {
		return ExitInvalidArgs, "invalid_args", false
	}
	if errors.Is(err, errIncompleteDiscovery) || errors.Is(err, k8s.ErrIncompleteDiscovery) {
		return ExitIncompleteDiscovery, "incomplete_discovery", false
	}
	if errors.Is(err, errPrivacyPolicy) {
		return ExitPrivacyViolation, "privacy_policy_violation", false
	}
	if errors.Is(err, errWorkloadUnavailable) ||
		errors.Is(err, k8s.ErrNoRunningPods) ||
		errors.Is(err, k8s.ErrUnverifiableImageDigest) ||
		errors.Is(err, k8s.ErrWorkloadRolloutInProgress) ||
		errors.Is(err, k8s.ErrNodePlatformUnavailable) {
		return ExitWorkloadUnavailable, "workload_unavailable", false
	}
	if errors.Is(err, container.ErrRegistryAuth) {
		return ExitAuthFailure, "registry_auth_failed", false
	}
	if errors.Is(err, errVerificationFailed) {
		return ExitVerificationFailed, "verification_failed", false
	}
	var ae *APIError
	if errors.As(err, &ae) {
		return ae.ExitCode(), ae.ErrorCode(), ae.Retryable()
	}
	var se *ingestStatusError
	if errors.As(err, &se) {
		switch {
		case se.httpCode == http.StatusUnauthorized:
			return ExitAuthFailure, "auth_failed", false
		case se.httpCode == http.StatusForbidden:
			return ExitAuthzFailure, "authz_failed", false
		case se.httpCode == http.StatusBadRequest:
			return ExitInvalidArgs, "bad_request", false
		case se.httpCode == http.StatusConflict:
			if se.status == "targeted_in_progress" {
				return ExitRetryable, "targeted_in_progress", true
			}
			ec := sanitizeIngestStatusHeader(se.status)
			if ec == "" {
				ec = "conflict"
			}
			return ExitConflict, ec, false
		case se.httpCode == http.StatusTooManyRequests:
			if se.status == "limit" {
				return ExitRetryable, "quota_limit", false
			}
			return ExitRetryable, "rate_limited", true
		case se.httpCode == http.StatusRequestTimeout:
			return ExitRetryable, "timeout", true
		case se.httpCode >= 500:
			return ExitRetryable, fmt.Sprintf("http_%d", se.httpCode), true
		default:
			return ExitError, fmt.Sprintf("http_%d", se.httpCode), false
		}
	}
	switch {
	case errors.Is(err, errTLS):
		return ExitError, "tls_error", false
	case errors.Is(err, errNoNet):
		return ExitRetryable, "network_unavailable", true
	case errors.Is(err, errLost):
		return ExitRetryable, "network_error", true
	case errors.Is(err, errHeld):
		return ExitRetryable, "upload_incomplete", true
	case errors.Is(err, context.DeadlineExceeded):
		return ExitRetryable, "timeout", true
	case errors.Is(err, context.Canceled):
		return ExitError, "canceled", false
	}
	return ExitError, "error", false
}

// encodeReceiptJSON encodes a value as clean, indented JSON with HTML escaping disabled.
func encodeReceiptJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// writeReceiptAtomic writes the receipt JSON atomically (0600, temp file in
// the same directory + rename) so concurrent readers never observe partial JSON.
func writeReceiptAtomic(dst string, r Receipt) error {
	clean := strings.TrimSpace(dst)
	if clean == "" {
		return errors.New("receipt path is empty")
	}
	if fi, err := os.Lstat(clean); err == nil {
		if fi.IsDir() {
			return errors.New("receipt path is a directory")
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return errors.New("receipt path must not be a symlink")
		}
	}
	data, err := encodeReceiptJSON(r)
	if err != nil {
		return err
	}
	dir := filepath.Dir(clean)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".patkp-receipt-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, clean); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// emitReceipt writes JSON to stdout (when outputFmt == "json") and atomically
// to receiptPath (when non-empty). Returns an adjusted exit code if writing
// the receipt file itself fails on an otherwise successful run.
func emitReceipt(out, errOut io.Writer, outputFmt, receiptPath string, r Receipt) int {
	if r.Schema == "" {
		r.Schema = ReceiptSchemaVersion
	}
	if strings.TrimSpace(receiptPath) != "" {
		if err := writeReceiptAtomic(receiptPath, r); err != nil {
			fmt.Fprintf(errOut, "%s: failed to write --receipt: %v\n", r.Command, err)
			if r.ExitCode == ExitSuccess {
				r.ExitCode = ExitError
				r.Status = "error"
				r.ErrorCode = "receipt_write_failed"
				r.ErrorMessage = "failed to write receipt file"
			}
		}
	}
	if outputFmt == "json" {
		if data, err := encodeReceiptJSON(r); err == nil {
			_, _ = out.Write(data)
		}
	}
	return r.ExitCode
}

// receiptSafeErrorMessage returns an error message guaranteed never to include
// private package names, local GOPRIVATE patterns, or credentials.
func receiptSafeErrorMessage(err error, mode ingestErrorMode) string {
	if errors.Is(err, errPrivacyPolicy) {
		return "privacy policy violation: private or unrecognized packages held locally or GOPRIVATE pattern missing from --private / .patkp.json"
	}
	return describeIngestError(err, mode)
}
