package collect

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/PatchKeep/collectors/internal/container"
	"github.com/PatchKeep/collectors/internal/k8s"
	"github.com/PatchKeep/collectors/internal/reportwire"
)

const (
	defaultIngestOrigin = "https://inbound.patkp.com"
	maxRepoConfigBytes  = 64 << 10
)

// ingestRetrySleeps, ingestCIDeadline, and ingestCIPerReqTimeout bound CI retries
// to ~15s total; overridable in tests.
var (
	ingestRetrySleeps     = []time.Duration{time.Second, 3 * time.Second}
	ingestCIDeadline      = 15 * time.Second
	ingestCIPerReqTimeout = 5 * time.Second
)

var safePushSlugRe = regexp.MustCompile(`^[a-z0-9._-]+(/[a-z0-9._-]+)*$`)

// ingestBody is one POST /v1/ingest request payload.
type ingestBody struct {
	ExternalKey      string                `json:"external_key"`
	SyncGroup        string                `json:"sync_group,omitempty"`
	ScopeKey         string                `json:"scope_key,omitempty"`
	Name             string                `json:"name,omitempty"`
	WorkloadClass    string                `json:"workload_class,omitempty"`
	CadenceMode      string                `json:"cadence_mode,omitempty"`
	CoverageScope    string                `json:"coverage_scope"`
	IngestMode       string                `json:"ingest_mode"`
	EvidenceLevel    string                `json:"evidence_level,omitempty"`
	UnresolvedReason string                `json:"unresolved_reason,omitempty"`
	IsCronJob        bool                  `json:"is_cronjob,omitempty"`
	ChangeReported   bool                  `json:"change_reported,omitempty"`
	Placement        *reportwire.Placement `json:"placement,omitempty"`
	Run              string                `json:"run_id"`
	Sequence         int64                 `json:"sequence"`
	Collected        string                `json:"collected_at"`
	Omitted          int                   `json:"omitted_count"`
	ByType           map[string]int        `json:"omitted_by_type,omitempty"`
	Chunk            *chunkRef             `json:"chunk,omitempty"`
	Components       []Row                 `json:"components"`
}

// pruneBody is one POST /v1/ingest/prune request payload.
type pruneBody struct {
	SyncGroup          string   `json:"sync_group"`
	ScopeKey           string   `json:"scope_key,omitempty"`
	SyncSeq            int64    `json:"sync_seq"`
	ActiveExternalKeys []string `json:"active_external_keys"`
	AllowEmptyPrune    bool     `json:"allow_empty_prune,omitempty"`
	IncludeCronJobs    bool     `json:"include_cronjobs,omitempty"`
}

type repoPatkpConfig struct {
	Schema          string   `json:"$schema,omitempty"`
	PrivatePatterns []string `json:"private_patterns,omitempty"`
	Env             string   `json:"env,omitempty"`
	Exposure        string   `json:"exposure,omitempty"`
}

type ingestStatusError struct {
	httpCode   int
	status     string
	retryAfter time.Duration
}

func (e *ingestStatusError) Error() string {
	if e.status != "" {
		return fmt.Sprintf("HTTP %d (%s)", e.httpCode, e.status)
	}
	return fmt.Sprintf("HTTP %d", e.httpCode)
}

func lookupEnv(env Env, key string) (string, bool) {
	if env.Lookup != nil {
		return env.Lookup(key)
	}
	return os.LookupEnv(key)
}

func readIngestAPIKey(env Env) (string, error) {
	raw, ok := lookupEnv(env, "PATKP_API_KEY")
	if !ok || strings.TrimSpace(raw) == "" {
		raw, ok = lookupEnv(env, "PATCHKEEP_API_KEY")
	}
	raw = strings.TrimRight(strings.TrimSpace(raw), "\r\n")
	if !ok || raw == "" {
		return "", errors.New("PATKP_API_KEY environment variable is required (API keys are read from the environment, never CLI flags)")
	}
	if !validIngestAPIKey(raw) {
		return "", errors.New("PATKP_API_KEY is malformed (expected pk_api_<43-char-token>)")
	}
	return raw, nil
}

func validIngestAPIKey(raw string) bool {
	secret, ok := strings.CutPrefix(raw, reportwire.APIKeyPrefix)
	if !ok || len(secret) != 43 {
		return false
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(secret)
	clear(b)
	return err == nil && len(b) == 32
}

func validateIngestOrigin(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return defaultIngestOrigin, nil
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("invalid --url (expected https://origin with no path, query, or credentials)")
	}
	return strings.TrimSuffix(u.String(), "/"), nil
}

func newIngestClient(caFile string) (*http.Client, error) {
	if strings.TrimSpace(caFile) != "" {
		return newClient(caFile)
	}
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			Proxy:               http.ProxyFromEnvironment,
			DialContext:         (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout: 10 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

func neutralHashHex(salt, input string) string {
	if salt != "" {
		mac := hmac.New(sha256.New, []byte(salt))
		mac.Write([]byte(input))
		return hex.EncodeToString(mac.Sum(nil))
	}
	sum := sha256.Sum256([]byte(input))
	return hex.EncodeToString(sum[:])
}

func sha256HexString(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func hasASCIIControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxBytes {
		return s
	}
	end := 0
	for i, r := range s {
		rl := utf8.RuneLen(r)
		if i+rl > maxBytes {
			break
		}
		end = i + rl
	}
	return strings.TrimSpace(s[:end])
}

func sanitizeSegment(s string, maxBytes int) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if r < 0x20 || r == 0x7f || r == '/' {
			b.WriteByte('-')
		} else {
			b.WriteRune(r)
		}
	}
	out := strings.TrimSpace(b.String())
	if out == "" {
		return "unknown"
	}
	if len(out) > maxBytes {
		out = truncateUTF8Bytes(out, maxBytes)
	}
	return out
}

func normalizePlatformSlug(plat string) string {
	p := strings.ToLower(strings.TrimSpace(plat))
	if p == "" {
		return "unknown"
	}
	return sanitizeSegment(strings.ReplaceAll(p, "/", "-"), 48)
}

func buildK8sSyncGroup(clusterID string, neutral bool, salt string) string {
	if neutral {
		return "n-" + neutralHashHex(salt, clusterID)[:16]
	}
	sg := sanitizeSegment(clusterID, 128)
	if len(sg) > 128 {
		return "k8s-h-" + sha256HexString(clusterID)[:32]
	}
	return sg
}

func buildK8sScopeKey(clusterID, namespace string, neutral bool, salt string) string {
	if strings.TrimSpace(namespace) == "" {
		return ""
	}
	if neutral {
		return "n-" + neutralHashHex(salt, clusterID+"/"+namespace)[:16]
	}
	raw := "ns/" + strings.TrimSpace(namespace)
	if len(raw) > 128 || hasASCIIControlChars(raw) {
		return "nsh/" + sha256HexString(raw)[:32]
	}
	return raw
}

func buildK8sTargetIdentity(clusterID, syncGroup string, tgt k8s.Target, mixedArch, neutral bool, salt string) (externalKey, scopeKey, displayName string) {
	scopeKey = buildK8sScopeKey(clusterID, tgt.Namespace, neutral, salt)
	kind, wlName, ok := strings.Cut(strings.TrimSpace(tgt.Workload), "/")
	if !ok || kind == "" || wlName == "" {
		kind = "workload"
		wlName = strings.TrimSpace(tgt.Workload)
	}
	platSlug := normalizePlatformSlug(tgt.Platform)
	canonicalWorkload := clusterID + "/" + tgt.Namespace + "/" + kind + "/" + wlName + "/" + tgt.Container + "/" + platSlug
	if neutral {
		h := neutralHashHex(salt, canonicalWorkload)
		externalKey = "neutral/v1/" + syncGroup + "/" + scopeKey + "/" + h[:32]
		displayName = "k8s-" + h[:12]
		return externalKey, scopeKey, displayName
	}
	raw := "k8s/v1/" + syncGroup + "/" + tgt.Namespace + "/" + kind + "/" + wlName + "/" + tgt.Container + "/" + platSlug
	if len(raw) > 256 || hasASCIIControlChars(raw) {
		externalKey = "k8s/v1h/" + sha256HexString(raw)
	} else {
		externalKey = raw
	}
	name := tgt.Namespace + " / " + tgt.Workload + " · " + tgt.Container
	if mixedArch && tgt.Platform != "" {
		name += " (" + tgt.Platform + ")"
	}
	displayName = truncateUTF8Bytes(cleanNamePart(name), 200)
	if displayName == "" {
		displayName = "k8s-" + sha256HexString(canonicalWorkload)[:12]
	}
	return externalKey, scopeKey, displayName
}

func buildPushIdentity(rawName string, neutral bool, salt string) (externalKey, displayName string, err error) {
	clean := strings.TrimSpace(rawName)
	if clean == "" || len(clean) > 200 || !utf8.ValidString(clean) || hasASCIIControlChars(clean) {
		return "", "", errors.New("--name must be 1–200 bytes of valid UTF-8 with no control characters")
	}
	if neutral {
		h := neutralHashHex(salt, clean)
		return "neutral/v1/ci/" + h[:32], "ci-" + h[:12], nil
	}
	// Preserve readable ci/v1/<name> ONLY when clean is already a lossless
	// canonical lowercase slug within 256 bytes; otherwise hash deterministically to
	// ci/v1h/<sha256> so distinct names (spaces, punctuation, case, Unicode) never collide.
	if safePushSlugRe.MatchString(clean) && len("ci/v1/"+clean) <= 256 {
		return "ci/v1/" + clean, clean, nil
	}
	return "ci/v1h/" + sha256HexString(clean), clean, nil
}

func normalizePrivatePattern(raw string) (string, bool) {
	clean := strings.TrimSpace(raw)
	if clean == "" || strings.ContainsAny(clean, " \t\r\n") || !ValidPattern(clean) {
		return "", false
	}
	return clean, true
}

func parseDeployTS(raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, nil
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		if n <= 0 {
			return 0, errors.New("--deploy-ts must be a positive Unix millisecond integer or RFC3339 timestamp")
		}
		return n, nil
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		ms := t.UTC().UnixMilli()
		if ms <= 0 {
			return 0, errors.New("--deploy-ts timestamp must be after 1970-01-01T00:00:00Z")
		}
		return ms, nil
	}
	return 0, errors.New("--deploy-ts must be a positive Unix millisecond integer or RFC3339 timestamp")
}

func lineColAtOffset(data []byte, offset int64) (int, int) {
	if offset < 0 {
		offset = 0
	}
	if offset > int64(len(data)) {
		offset = int64(len(data))
	}
	line, col := 1, 1
	for i := int64(0); i < offset; i++ {
		if data[i] == '\n' {
			line++
			col = 1
		} else {
			col++
		}
	}
	return line, col
}

func sanitizeJSONFieldName(raw string) string {
	s := strings.TrimSpace(raw)
	if unq, err := strconv.Unquote(s); err == nil {
		s = unq
	} else {
		s = strings.Trim(s, `"`)
	}
	var b strings.Builder
	count := 0
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		if count >= 64 {
			break
		}
		b.WriteRune(r)
		count++
	}
	if b.Len() == 0 {
		return "<unknown>"
	}
	return b.String()
}

func safeJSONValueKind(raw string) string {
	low := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case low == "string", low == "number", low == "array", low == "object", low == "bool", low == "null":
		return low
	case strings.HasPrefix(low, "number"):
		return "number"
	default:
		return "unexpected value"
	}
}

func decodeRepoPatkpConfig(data []byte) (repoPatkpConfig, error) {
	var cfg repoPatkpConfig
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return cfg, errors.New(".patkp.json: invalid JSON syntax (empty file)")
	}
	if bytes.Equal(trimmed, []byte("null")) {
		return cfg, errors.New(".patkp.json: expected JSON object (got null)")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		if rawField, ok := strings.CutPrefix(err.Error(), "json: unknown field "); ok {
			return cfg, fmt.Errorf(".patkp.json: unknown property %q (allowed: private_patterns, env, exposure, $schema)", sanitizeJSONFieldName(rawField))
		}
		var typeErr *json.UnmarshalTypeError
		if errors.As(err, &typeErr) {
			got := safeJSONValueKind(typeErr.Value)
			switch typeErr.Field {
			case "":
				return cfg, fmt.Errorf(".patkp.json: expected JSON object (got %s)", got)
			case "$schema":
				return cfg, fmt.Errorf(".patkp.json: invalid type for %q (got %s, expected string)", "$schema", got)
			case "private_patterns":
				return cfg, fmt.Errorf(".patkp.json: invalid type for %q (got %s, expected array of strings)", "private_patterns", got)
			case "env":
				return cfg, fmt.Errorf(".patkp.json: invalid type for %q (got %s, expected string)", "env", got)
			case "exposure":
				return cfg, fmt.Errorf(".patkp.json: invalid type for %q (got %s, expected string)", "exposure", got)
			default:
				return cfg, fmt.Errorf(".patkp.json: invalid type for %q (got %s)", sanitizeJSONFieldName(typeErr.Field), got)
			}
		}
		var synErr *json.SyntaxError
		if errors.As(err, &synErr) {
			line, col := lineColAtOffset(data, synErr.Offset)
			return cfg, fmt.Errorf(".patkp.json: invalid JSON syntax (line %d, column %d)", line, col)
		}
		if errors.Is(err, io.EOF) {
			return cfg, errors.New(".patkp.json: invalid JSON syntax (empty file)")
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return cfg, errors.New(".patkp.json: invalid JSON syntax (unexpected end of file)")
		}
		return cfg, errors.New(".patkp.json: invalid JSON syntax")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return cfg, errors.New(".patkp.json: invalid JSON syntax (unexpected trailing data after JSON object)")
	}
	return cfg, nil
}

func loadRepoPatkpConfig(repoDir string) (repoPatkpConfig, error) {
	if strings.TrimSpace(repoDir) == "" {
		return repoPatkpConfig{}, nil
	}
	absRoot, err := resolveRepoRoot(repoDir)
	if err != nil {
		return repoPatkpConfig{}, nil
	}
	cfgPath := filepath.Join(absRoot, ".patkp.json")
	info, err := os.Lstat(cfgPath)
	if err != nil {
		if os.IsNotExist(err) {
			return repoPatkpConfig{}, nil
		}
		return repoPatkpConfig{}, errors.New("could not read .patkp.json")
	}
	if info.Mode()&os.ModeSymlink != 0 {
		resolved, rerr := filepath.EvalSymlinks(cfgPath)
		if rerr != nil || !pathWithinDir(resolved, absRoot) {
			return repoPatkpConfig{}, errors.New(".patkp.json must reside inside the repository directory")
		}
		info, err = os.Stat(resolved)
		if err != nil {
			return repoPatkpConfig{}, errors.New("could not read .patkp.json")
		}
		cfgPath = resolved
	}
	if !info.Mode().IsRegular() || info.Size() > maxRepoConfigBytes {
		return repoPatkpConfig{}, errors.New(".patkp.json must be a regular file at most 64 KiB")
	}
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		return repoPatkpConfig{}, errors.New("could not read .patkp.json")
	}
	cfg, err := decodeRepoPatkpConfig(data)
	if err != nil {
		return repoPatkpConfig{}, err
	}
	var normPats []string
	for _, p := range cfg.PrivatePatterns {
		clean, ok := normalizePrivatePattern(p)
		if !ok {
			return repoPatkpConfig{}, errors.New(".patkp.json contains an invalid private_patterns entry")
		}
		normPats = append(normPats, clean)
	}
	cfg.PrivatePatterns = normPats
	if cfg.Env != "" && !slices.Contains(reportwire.Envs, cfg.Env) {
		return repoPatkpConfig{}, fmt.Errorf(".patkp.json has invalid env (allowed: %s)", strings.Join(reportwire.Envs, ", "))
	}
	if cfg.Exposure != "" && !slices.Contains(reportwire.Exposures, cfg.Exposure) {
		return repoPatkpConfig{}, fmt.Errorf(".patkp.json has invalid exposure (allowed: %s)", strings.Join(reportwire.Exposures, ", "))
	}
	return cfg, nil
}

func buildIngestPlacement(envName, exposure, covers string) (*reportwire.Placement, error) {
	e := strings.TrimSpace(envName)
	ex := strings.TrimSpace(exposure)
	c := strings.TrimSpace(covers)
	if e != "" && !slices.Contains(reportwire.Envs, e) {
		return nil, fmt.Errorf("invalid --env (allowed: %s)", strings.Join(reportwire.Envs, ", "))
	}
	if ex != "" && !slices.Contains(reportwire.Exposures, ex) {
		return nil, fmt.Errorf("invalid --exposure (allowed: %s)", strings.Join(reportwire.Exposures, ", "))
	}
	if c != "" && !slices.Contains(reportwire.Covers, c) {
		return nil, errors.New("invalid placement covers value")
	}
	if e == "" && ex == "" && c == "" {
		return nil, nil
	}
	return &reportwire.Placement{Env: e, Exposure: ex, Covers: c}, nil
}

func mergeStdlibDeclaredFloor(a, b string) string {
	if a == "" || b == "" {
		return ""
	}
	ka, oka := floorKey(a)
	kb, okb := floorKey(b)
	if !oka || !okb {
		return ""
	}
	if less(kb, ka) {
		return b
	}
	return a
}

// mergeIngestProjections combines multiple projections (e.g. OCI image OS packages +
// repository lockfiles + SBOM) into one deduplicated, canonically sorted Projection.
func mergeIngestProjections(parts ...Projection) Projection {
	out := Projection{
		Counted: map[string]int{},
		ByType:  map[string]int{},
	}
	rowMap := map[string]Row{}
	trackedMap := map[string]Row{}
	pendingMap := map[string]Held{}
	keptMap := map[string]Held{}
	notCovMap := map[string]Held{}
	khMap := map[string]Row{}
	mountsSeen := map[string]bool{}
	sameOrgSeen := map[string]bool{}
	var formats []string

	// Reconcile privacy decisions AND Go same-org patterns
	// across all inputs before building outgoing Rows so an identity held private
	// by one input or matching a repository's Go org pattern is never leaked by
	// another input (such as a generic SBOM).
	trackedIDs := map[string]bool{}
	var combinedSameOrg []string
	for _, p := range parts {
		for _, r := range p.Tracked {
			trackedIDs[strings.ToLower(r.Identity())] = true
		}
		for _, sp := range p.SameOrgPatterns {
			if !sameOrgSeen[sp] {
				sameOrgSeen[sp] = true
				combinedSameOrg = append(combinedSameOrg, sp)
			}
		}
	}
	out.SameOrgPatterns = combinedSameOrg
	heldIDs := map[string]bool{}
	for _, p := range parts {
		for _, h := range p.Pending {
			id := strings.ToLower(h.Identity())
			if !trackedIDs[id] {
				heldIDs[id] = true
			}
		}
		for _, h := range p.Kept {
			id := strings.ToLower(h.Identity())
			if !trackedIDs[id] {
				heldIDs[id] = true
			}
		}
		for _, h := range p.NotCovered {
			if h.Reason == reasonPrivate || h.Reason == reasonDebPriv {
				id := strings.ToLower(h.Identity())
				if !trackedIDs[id] {
					heldIDs[id] = true
				}
			}
		}
	}

	for _, p := range parts {
		if p.Format != "" && !slices.Contains(formats, p.Format) {
			formats = append(formats, p.Format)
		}
		for _, r := range p.Rows {
			lowID := strings.ToLower(r.Identity())
			if heldIDs[lowID] {
				out.Omitted++
				continue
			}
			if r.Ecosystem == "golang" && r.Name != "stdlib" && !trackedIDs[lowID] && len(combinedSameOrg) > 0 && matchesAny(combinedSameOrg, r.Name) {
				pendingMap[r.Identity()+"\x00"+r.Version+"\x00"+reasonSameOrg] = Held{Row: r, Reason: reasonSameOrg}
				out.Omitted++
				continue
			}
			k := r.Ecosystem + "\x00" + r.Name + "\x00" + r.Version
			if prev, ok := rowMap[k]; ok {
				if r.Ecosystem == "golang" && r.Name == "stdlib" && r.Version == "" {
					prev.Declared = mergeStdlibDeclaredFloor(prev.Declared, r.Declared)
					rowMap[k] = prev
				}
			} else {
				rowMap[k] = r
			}
		}
		for _, r := range p.Tracked {
			trackedMap[r.Ecosystem+"\x00"+r.Name+"\x00"+r.Version] = r
		}
		for _, h := range p.Pending {
			pendingMap[h.Identity()+"\x00"+h.Version+"\x00"+h.Reason] = h
		}
		for _, h := range p.Kept {
			keptMap[h.Identity()+"\x00"+h.Version+"\x00"+h.Reason] = h
		}
		for _, h := range p.NotCovered {
			notCovMap[h.Identity()+"\x00"+h.Version+"\x00"+h.Reason] = h
		}
		for _, r := range p.KernelHeadersOmitted {
			khMap[r.Ecosystem+"\x00"+r.Name+"\x00"+r.Version] = r
		}
		for k, v := range p.Counted {
			out.Counted[k] += v
		}
		for k, v := range p.ByType {
			out.ByType[k] += v
		}
		out.Omitted += p.Omitted
		out.Packages += p.Packages
		out.DevOmitted += p.DevOmitted
		out.NotCoveredBinaries += p.NotCoveredBinaries
		out.KernelHeaderBinaries += p.KernelHeaderBinaries
		if p.InferredOrigin {
			out.InferredOrigin = true
		}
		for _, m := range p.ExcludedMounts {
			if !mountsSeen[m] {
				mountsSeen[m] = true
				out.ExcludedMounts = append(out.ExcludedMounts, m)
			}
		}
		for _, sp := range p.SameOrgPatterns {
			if !sameOrgSeen[sp] {
				sameOrgSeen[sp] = true
				out.SameOrgPatterns = append(out.SameOrgPatterns, sp)
			}
		}
	}
	if len(formats) > 0 {
		out.Format = strings.Join(formats, "+")
	}
	for _, r := range rowMap {
		out.Rows = append(out.Rows, r)
	}
	sort.Slice(out.Rows, func(i, j int) bool {
		if out.Rows[i].Ecosystem != out.Rows[j].Ecosystem {
			return out.Rows[i].Ecosystem < out.Rows[j].Ecosystem
		}
		if out.Rows[i].Name != out.Rows[j].Name {
			return out.Rows[i].Name < out.Rows[j].Name
		}
		return out.Rows[i].Version < out.Rows[j].Version
	})
	for _, r := range trackedMap {
		out.Tracked = append(out.Tracked, r)
	}
	for _, h := range pendingMap {
		out.Pending = append(out.Pending, h)
	}
	sort.Slice(out.Pending, func(i, j int) bool { return out.Pending[i].Identity() < out.Pending[j].Identity() })
	for _, h := range keptMap {
		out.Kept = append(out.Kept, h)
	}
	sort.Slice(out.Kept, func(i, j int) bool { return out.Kept[i].Identity() < out.Kept[j].Identity() })
	for _, h := range notCovMap {
		out.NotCovered = append(out.NotCovered, h)
	}
	sort.Slice(out.NotCovered, func(i, j int) bool { return out.NotCovered[i].Identity() < out.NotCovered[j].Identity() })
	for _, r := range khMap {
		out.KernelHeadersOmitted = append(out.KernelHeadersOmitted, r)
	}
	if len(out.Counted) == 0 {
		out.Counted = nil
	}
	if len(out.ByType) == 0 {
		out.ByType = nil
	}
	return out
}

// checkPathWithinOrEqualRoot verifies that path (after resolving symlinks)
// equals absRoot or resides strictly inside absRoot.
func checkPathWithinOrEqualRoot(absRoot, target string) error {
	resolved, err := filepath.EvalSymlinks(target)
	if err != nil {
		return err
	}
	if resolved == absRoot {
		return nil
	}
	if !pathWithinDir(resolved, absRoot) {
		return errRepoEscape
	}
	return nil
}

// checkLockfileTargetWithinRepo enforces repository-root confinement for every
// discovered native lockfile and GitHub Actions workflow file before parsing.
func checkLockfileTargetWithinRepo(absRoot string, t discoveredTarget) error {
	if err := checkPathWithinOrEqualRoot(absRoot, t.Path); err != nil {
		return err
	}
	st := strings.ToLower(strings.TrimSpace(t.Stack))
	if st == "githubactions" {
		dir := t.Path
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			if filepath.Base(dir) != "workflows" {
				cand := filepath.Join(dir, ".github", "workflows")
				if ci, cerr := os.Stat(cand); cerr == nil && ci.IsDir() {
					dir = cand
				}
			}
			if err := checkPathWithinOrEqualRoot(absRoot, dir); err != nil {
				return err
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				return err
			}
			for _, e := range entries {
				low := strings.ToLower(e.Name())
				if !strings.HasSuffix(low, ".yml") && !strings.HasSuffix(low, ".yaml") {
					continue
				}
				if err := checkPathWithinOrEqualRoot(absRoot, filepath.Join(dir, e.Name())); err != nil {
					return err
				}
			}
		}
		return nil
	}
	info, err := os.Stat(t.Path)
	if err != nil {
		return err
	}
	filePath := t.Path
	if info.IsDir() {
		var name string
		switch st {
		case "cargo":
			name = "Cargo.lock"
		case "composer":
			name = "composer.lock"
		case "nuget":
			name = "packages.lock.json"
		case "gem":
			name = "Gemfile.lock"
		case "gradle":
			name = "gradle.lockfile"
		case "hex":
			name = "mix.lock"
		case "pub":
			name = "pubspec.lock"
		}
		if name != "" {
			filePath = filepath.Join(t.Path, name)
		}
	}
	return checkPathWithinOrEqualRoot(absRoot, filePath)
}

func checkGoPrivateForIngest(ctx context.Context, repoDir string, privatePatterns []string, ciMode bool) error {
	envPats := goPrivateEnvPatterns(ctx, repoDir)
	if len(envPats) == 0 {
		return nil
	}
	have := make(map[string]bool, len(privatePatterns))
	for _, p := range privatePatterns {
		if s := strings.ToLower(strings.TrimSpace(p)); s != "" {
			have[s] = true
		}
	}
	var missing []string
	for _, p := range envPats {
		if !have[strings.ToLower(strings.TrimSpace(p))] {
			missing = append(missing, p)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	if ciMode {
		return &taggedError{
			msg: fmt.Sprintf("%d GOPRIVATE pattern(s) are missing from --private / .patkp.json; run locally without --ci to inspect", len(missing)),
			tag: errPrivacyPolicy,
		}
	}
	return &taggedError{
		msg: fmt.Sprintf("go env names private modules not covered by --private / .patkp.json: %s", strings.Join(missing, ", ")),
		tag: errPrivacyPolicy,
	}
}

type repoProjectOptions struct {
	MaxDepth  int
	Manifests []string
	Excludes  []string
}

func normalizeManifestRelPath(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("--manifest requires a non-empty path relative to --repo")
	}
	if hasASCIIControlChars(s) {
		return "", errors.New("--manifest path contains control characters")
	}
	if filepath.IsAbs(s) || strings.HasPrefix(s, "/") || strings.HasPrefix(s, `\`) {
		return "", errors.New("--manifest path must be relative to --repo")
	}
	slashed := strings.ReplaceAll(s, `\`, "/")
	for _, seg := range strings.Split(slashed, "/") {
		if seg == ".." {
			return "", errors.New("--manifest path must stay inside --repo (no '..' traversal)")
		}
	}
	clean := filepath.ToSlash(filepath.Clean(slashed))
	if clean == "." || clean == "" || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", errors.New("--manifest path must name a file inside --repo")
	}
	return clean, nil
}

func resolveExplicitManifests(absRoot string, manifests []string, ciMode bool) (discoveredRepo, error) {
	res := discoveredRepo{Root: absRoot}
	scannableSeen := map[string]int{}
	for _, raw := range manifests {
		rel, err := normalizeManifestRelPath(raw)
		if err != nil {
			return discoveredRepo{}, &lockfileScanError{category: err.Error(), detail: &taggedError{msg: err.Error(), tag: errInvalidArgs}}
		}
		absFile := filepath.Join(absRoot, filepath.FromSlash(rel))
		if _, lerr := os.Lstat(absFile); lerr != nil {
			msg := "--manifest path not found inside --repo; nothing sent"
			if !ciMode {
				msg = fmt.Sprintf("--manifest ./%s not found inside --repo; nothing sent", rel)
			}
			tag := errInvalidArgs
			if !os.IsNotExist(lerr) {
				tag = errIncompleteDiscovery
			}
			return discoveredRepo{}, &lockfileScanError{category: msg, detail: &taggedError{msg: msg, tag: tag}}
		}
		if cerr := checkPathWithinOrEqualRoot(absRoot, absFile); cerr != nil {
			if errors.Is(cerr, errRepoEscape) {
				msg := "--manifest symlink escapes repository root; nothing sent"
				return discoveredRepo{}, &lockfileScanError{category: msg, detail: &taggedError{msg: msg, tag: errInvalidArgs}}
			}
			msg := "--manifest path unreadable; nothing sent"
			if !ciMode {
				msg = fmt.Sprintf("--manifest ./%s is unreadable; nothing sent", rel)
			}
			return discoveredRepo{}, &lockfileScanError{category: msg, detail: &taggedError{msg: msg, tag: errIncompleteDiscovery}}
		}
		info, serr := os.Stat(absFile)
		if serr != nil {
			msg := "--manifest path unreadable; nothing sent"
			if !ciMode {
				msg = fmt.Sprintf("--manifest ./%s is unreadable; nothing sent", rel)
			}
			return discoveredRepo{}, &lockfileScanError{category: msg, detail: &taggedError{msg: msg, tag: errIncompleteDiscovery}}
		}
		var t *discoveredTarget
		if info.IsDir() {
			if rel == ".github/workflows" || strings.HasSuffix(rel, "/.github/workflows") {
				wfRelDir := "."
				if strings.HasSuffix(rel, "/.github/workflows") {
					wfRelDir = strings.TrimSuffix(rel, "/.github/workflows")
				}
				t = &discoveredTarget{Stack: "githubactions", Path: absFile, RelDir: wfRelDir, Manifest: ".github/workflows", Scannable: true}
			} else {
				msg := "--manifest path must be a regular manifest file, not a directory; nothing sent"
				if !ciMode {
					msg = fmt.Sprintf("--manifest ./%s is a directory (expected a manifest file); nothing sent", rel)
				}
				return discoveredRepo{}, &lockfileScanError{category: msg, detail: &taggedError{msg: msg, tag: errInvalidArgs}}
			}
		} else {
			if !info.Mode().IsRegular() {
				msg := "--manifest path must be a regular file; nothing sent"
				return discoveredRepo{}, &lockfileScanError{category: msg, detail: &taggedError{msg: msg, tag: errInvalidArgs}}
			}
			t = classifyManifestCandidate(absRoot, rel)
			if t == nil && strings.HasSuffix(strings.ToLower(filepath.Base(rel)), ".json") && isSBOMJSONFile(absFile) {
				t = &discoveredTarget{
					Stack:     "sbom",
					Path:      absFile,
					RelDir:    filepath.ToSlash(filepath.Dir(rel)),
					Manifest:  filepath.Base(rel),
					Scannable: true,
				}
			}
		}
		if t == nil {
			msg := "--manifest target is not a supported manifest, lockfile, or SBOM; nothing sent"
			if !ciMode {
				msg = fmt.Sprintf("--manifest ./%s is not a supported manifest, lockfile, or SBOM; nothing sent", rel)
			}
			return discoveredRepo{}, &lockfileScanError{category: msg, detail: &taggedError{msg: msg, tag: errInvalidArgs}}
		}
		if !t.Scannable {
			msg := "--manifest target is not directly scannable; nothing sent"
			if t.Note != "" {
				msg = fmt.Sprintf("--manifest target is not directly scannable: %s — nothing sent", t.Note)
			}
			return discoveredRepo{}, &lockfileScanError{category: msg, detail: &taggedError{msg: msg, tag: errInvalidArgs}}
		}
		key := t.RelDir + "|" + t.Stack
		if t.Stack == "sbom" {
			key += "|" + t.Manifest
		}
		if idx, exists := scannableSeen[key]; exists {
			if t.Manifest == "go.work" || t.Manifest == "package-lock.json" || t.Manifest == "uv.lock" {
				res.Scannable[idx] = *t
			}
			continue
		}
		scannableSeen[key] = len(res.Scannable)
		res.Scannable = append(res.Scannable, *t)
	}
	sortDiscovered(res.Scannable)
	return res, nil
}

func formatIncompleteDiscoveryError(disc discoveredRepo, ciMode bool) error {
	var causes []string
	if disc.DepthLimitHit {
		causes = append(causes, fmt.Sprintf("depth limit (%d)", disc.MaxDepth))
	}
	if disc.EntryLimitHit {
		causes = append(causes, fmt.Sprintf("entry limit (%d)", disc.EntryLimit))
	}
	if disc.UnreadableDir {
		causes = append(causes, "unreadable directory")
	} else if disc.WalkErrors > 0 {
		causes = append(causes, "unreadable manifest")
	}
	if len(causes) == 0 {
		causes = append(causes, "truncated traversal")
	}

	modeInfo := "mode: filesystem"
	if disc.UsedGit {
		modeInfo = "mode: git"
	} else if disc.GitReason != "" {
		modeInfo = fmt.Sprintf("mode: filesystem; git: %s", disc.GitReason)
	}

	atPart := ""
	if !ciMode && disc.OffendingPath != "" {
		atPart = fmt.Sprintf(" at ./%s", disc.OffendingPath)
	}

	var hint string
	switch {
	case disc.DepthLimitHit:
		hint = "pass --max-depth <N>, --exclude <glob>, or --manifest <path>"
	case disc.EntryLimitHit:
		hint = "pass --exclude <glob> or --manifest <path>"
	default:
		hint = "fix permissions/missing files, or pass --exclude <glob> or --manifest <path>"
	}

	msg := fmt.Sprintf(
		"repository discovery incomplete: %s%s (%s; manifests found: %d); %s — nothing sent",
		strings.Join(causes, ", "),
		atPart,
		modeInfo,
		len(disc.Scannable),
		hint,
	)
	return &lockfileScanError{
		category: msg,
		detail:   &taggedError{msg: msg, tag: errIncompleteDiscovery},
	}
}

// projectRepoDir discovers and projects every scannable manifest under repoDir
// using pure-Go offline parsers (zero external commands or shells).
func projectRepoDir(ctx context.Context, repoDir string, privatePatterns []string, ciMode bool) (Projection, error) {
	return projectRepoDirWithOptions(ctx, repoDir, privatePatterns, ciMode, false, repoProjectOptions{})
}

func projectRepoDirChecked(ctx context.Context, repoDir string, privatePatterns []string, ciMode, rejectEmptySBOM bool) (Projection, error) {
	return projectRepoDirWithOptions(ctx, repoDir, privatePatterns, ciMode, rejectEmptySBOM, repoProjectOptions{})
}

func projectRepoDirWithOptions(ctx context.Context, repoDir string, privatePatterns []string, ciMode, rejectEmptySBOM bool, opts repoProjectOptions) (Projection, error) {
	info, err := os.Stat(repoDir)
	if err != nil || !info.IsDir() {
		return Projection{}, errors.New("--repo path is unreadable or not a directory")
	}
	absRoot, err := resolveRepoRoot(repoDir)
	if err != nil {
		return Projection{}, errors.New("--repo path is unreadable")
	}
	var disc discoveredRepo
	if len(opts.Manifests) > 0 {
		disc, err = resolveExplicitManifests(absRoot, opts.Manifests, ciMode)
		if err != nil {
			return Projection{}, err
		}
	} else {
		var ok bool
		disc, ok = discoverManifestsWithOptions(ctx, absRoot, discoverOptions{
			MaxDepth: opts.MaxDepth,
			Excludes: opts.Excludes,
		})
		if !ok {
			return Projection{}, errors.New("repository discovery cancelled")
		}
		// Refuse truncated or error-ridden walks so a partial
		// repository snapshot never overwrites a previously complete inventory.
		if disc.Truncated || disc.WalkErrors > 0 {
			return Projection{}, formatIncompleteDiscoveryError(disc, ciMode)
		}
	}
	if len(disc.Scannable) == 0 {
		return Projection{}, errors.New("no supported dependency lockfiles, manifests, or SBOMs found in --repo")
	}
	hasGo := false
	for _, t := range disc.Scannable {
		if t.Stack == "go-modules" {
			hasGo = true
			break
		}
	}
	if hasGo {
		if err := checkGoPrivateForIngest(ctx, repoDir, privatePatterns, ciMode); err != nil {
			return Projection{}, err
		}
	}
	var parts []Projection
	for _, t := range disc.Scannable {
		var (
			raw     []byte
			fmtHint string
		)
		switch {
		case isNativeRepoStack(t.Stack):
			if err := checkPathWithinOrEqualRoot(absRoot, t.Path); err != nil {
				return Projection{}, &lockfileScanError{
					category: "repository manifest symlink escapes repository root; nothing sent",
					detail:   errors.New("repository manifest symlink escapes repository directory"),
				}
			}
			raw, err = scanNativeRepoTarget(t.Stack, t.Path)
			if err != nil {
				return Projection{}, err
			}
			if t.Stack == "go-modules" {
				fmtHint = "projection"
			} else {
				fmtHint = "cyclonedx"
			}
		case isNativeLockfileStack(t.Stack):
			if err := checkLockfileTargetWithinRepo(absRoot, t); err != nil {
				if errors.Is(err, errRepoEscape) {
					return Projection{}, &lockfileScanError{
						category: "repository lockfile symlink escapes repository root; nothing sent",
						detail:   errors.New("repository lockfile symlink escapes repository directory"),
					}
				}
				return Projection{}, &lockfileScanError{
					category: "lockfile target unreadable; nothing sent",
					detail:   errors.New("lockfile target could not be read"),
				}
			}
			inv, lerr := scanLockfileTarget(t.Stack, t.Path)
			if lerr != nil {
				return Projection{}, lerr
			}
			raw, err = inv.MarshalProjectionJSON()
			if err != nil {
				return Projection{}, err
			}
			fmtHint = "projection"
		case t.Stack == "sbom":
			raw, err = readBoundedFileWithin(absRoot, t.Path)
			if err != nil {
				if errors.Is(err, errRepoEscape) {
					return Projection{}, &lockfileScanError{
						category: "SBOM symlink escapes repository root; nothing sent",
						detail:   errors.New("SBOM file symlink escapes repository directory"),
					}
				}
				return Projection{}, &lockfileScanError{
					category: "repository SBOM unreadable or exceeds 64 MiB; nothing sent",
					detail:   errors.New("repository SBOM file unreadable or exceeds 64 MiB"),
				}
			}
		default:
			continue
		}
		subjDir := t.Path
		if t.Stack == "sbom" {
			subjDir = filepath.Dir(t.Path)
		}
		localSubj, lerr := detectLocalWorkspaceSubjectsChecked(subjDir)
		if lerr != nil {
			return Projection{}, lerr
		}
		p, perr := Project(raw, fmtHint, Rules{Private: privatePatterns, LocalSubjects: localSubj})
		if perr != nil {
			return Projection{}, perr
		}
		// Refuse an empty auto-discovered SBOM before merging with other
		// lockfiles so a valid package-lock.json never masks a broken SBOM stub.
		if t.Stack == "sbom" && p.Packages == 0 && rejectEmptySBOM {
			return Projection{}, errEmpty
		}
		parts = append(parts, p)
	}
	if len(parts) == 0 {
		return Projection{}, errors.New("no scannable manifests extracted from --repo")
	}
	merged := mergeIngestProjections(parts...)
	// Enforce GOPRIVATE/GONOPROXY/GONOSUMDB even when Go modules arrive
	// solely via an auto-discovered SBOM inside --repo (no go.mod present).
	if !hasGo && projectionHasGolang(merged) {
		if err := checkGoPrivateForIngest(ctx, absRoot, privatePatterns, ciMode); err != nil {
			return Projection{}, err
		}
	}
	return merged, nil
}

func projectionHasGolang(p Projection) bool {
	for _, r := range p.Rows {
		if r.Ecosystem == "golang" {
			return true
		}
	}
	for _, h := range p.Pending {
		if h.Ecosystem == "golang" {
			return true
		}
	}
	for _, h := range p.Kept {
		if h.Ecosystem == "golang" {
			return true
		}
	}
	for _, h := range p.NotCovered {
		if h.Ecosystem == "golang" {
			return true
		}
	}
	return false
}

func projectBinaryFile(ctx context.Context, binaryPath, repoDir string, privatePatterns []string, ciMode bool) (Projection, error) {
	cleanPath := strings.TrimSpace(binaryPath)
	fi, err := os.Stat(cleanPath)
	if err != nil {
		if os.IsNotExist(err) {
			return Projection{}, &containerScanError{
				category: "--binary file not found; nothing sent",
				detail:   errors.New("--binary file not found"),
			}
		}
		return Projection{}, &containerScanError{
			category: "--binary file unreadable; nothing sent",
			detail:   errors.New("--binary file unreadable"),
		}
	}
	if !fi.Mode().IsRegular() {
		return Projection{}, &containerScanError{
			category: "--binary path is not a regular file; nothing sent",
			detail:   errors.New("--binary path is not a regular file"),
		}
	}
	var localSubj map[string]bool
	if strings.TrimSpace(repoDir) != "" {
		var lerr error
		localSubj, lerr = detectLocalWorkspaceSubjectsChecked(repoDir)
		if lerr != nil {
			return Projection{}, lerr
		}
	}
	p, err := ProjectBinary(cleanPath, Rules{Private: privatePatterns, LocalSubjects: localSubj})
	if err != nil {
		return Projection{}, &containerScanError{
			category: "--binary file unreadable or contains no Go buildinfo; nothing sent",
			detail:   err,
		}
	}
	subjDir := strings.TrimSpace(repoDir)
	if subjDir == "" {
		subjDir = filepath.Dir(cleanPath)
	}
	if projectionHasGolang(p) {
		if gerr := checkGoPrivateForIngest(ctx, subjDir, privatePatterns, ciMode); gerr != nil {
			return Projection{}, gerr
		}
	}
	return p, nil
}

func projectSBOMFile(ctx context.Context, sbomPath, repoDir string, privatePatterns []string, ciMode bool) (Projection, error) {
	raw, err := readBoundedFile(sbomPath)
	if err != nil {
		return Projection{}, errors.New("--sbom file unreadable or exceeds 64 MiB")
	}
	subjDir := repoDir
	if strings.TrimSpace(subjDir) == "" {
		subjDir = filepath.Dir(sbomPath)
	}
	localSubj, lerr := detectLocalWorkspaceSubjectsChecked(subjDir)
	if lerr != nil {
		return Projection{}, lerr
	}
	p, err := Project(raw, "", Rules{Private: privatePatterns, LocalSubjects: localSubj})
	if err != nil {
		return Projection{}, err
	}
	// Enforce GOPRIVATE/GONOPROXY/GONOSUMDB parity on SBOM inputs containing Go modules too.
	if projectionHasGolang(p) {
		if gerr := checkGoPrivateForIngest(ctx, subjDir, privatePatterns, ciMode); gerr != nil {
			return Projection{}, gerr
		}
	}
	return p, nil
}

func encodeIngestBodies(hdr ingestBody, p Projection) ([][]byte, error) {
	limit := reportwire.MaxRows
	groups := [][]Row{{}}
	// Reserve 4 KiB headroom for metadata fields in the JSON header.
	const ingestMaxBody = 1<<20 - 4096
	size := 0
	for _, r := range p.Rows {
		b, _ := json.Marshal(r)
		g := &groups[len(groups)-1]
		n := len(b) + 1 + jsonbExtra
		if r.Declared != "" {
			n += 2
		}
		if len(*g) == limit || size+n > ingestMaxBody {
			groups = append(groups, nil)
			g, size = &groups[len(groups)-1], 0
		}
		*g = append(*g, r)
		size += n
	}
	if len(groups) > reportwire.MaxChunks {
		return nil, ErrTooMany
	}
	var out [][]byte
	for i, g := range groups {
		b := hdr
		b.Omitted = p.Omitted
		if len(p.ByType) > 0 {
			b.ByType = p.ByType
		}
		if g == nil {
			b.Components = []Row{}
		} else {
			b.Components = g
		}
		if len(groups) > 1 {
			b.Chunk = &chunkRef{Index: i, Count: len(groups)}
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(b); err != nil {
			return nil, ErrMalformed
		}
		data := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
		if len(data) > 1<<20 {
			return nil, ErrTooMany
		}
		out = append(out, data)
	}
	return out, nil
}

func parseInboundStatus(body []byte) string {
	var parsed struct {
		Status string `json:"status"`
	}
	if json.Unmarshal(body, &parsed) == nil {
		return strings.TrimSpace(parsed.Status)
	}
	return ""
}

func parseRetryAfterHeader(h string) time.Duration {
	if s := strings.TrimSpace(h); s != "" {
		if secs, err := strconv.Atoi(s); err == nil && secs > 0 {
			d := time.Duration(secs) * time.Second
			if d > 5*time.Second {
				return 5 * time.Second
			}
			return d
		}
	}
	return 0
}

func sleepWithContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func postIngestRun(ctx context.Context, client *http.Client, origin, apiKey string, bodies [][]byte, ciMode bool) error {
	_, err := postIngestRunWithStatus(ctx, client, origin, apiKey, bodies, ciMode)
	return err
}

func postIngestRunWithStatus(ctx context.Context, client *http.Client, origin, apiKey string, bodies [][]byte, ciMode bool) (string, error) {
	if ciMode && ingestCIDeadline > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, ingestCIDeadline)
		defer cancel()
	}
	target := strings.TrimSuffix(origin, "/") + "/v1/ingest"
	maxAttempts := 1 + len(ingestRetrySleeps)
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if attempt > 0 {
			wait := ingestRetrySleeps[attempt-1]
			var se *ingestStatusError
			if errors.As(lastErr, &se) && se.retryAfter > 0 {
				wait = se.retryAfter
			}
			if !sleepWithContext(ctx, wait) {
				return "", ctx.Err()
			}
		}
		ingestStatus, err := sendIngestOnce(ctx, client, target, apiKey, bodies, ciMode)
		if err == nil {
			return ingestStatus, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if !isRetryableIngestErr(err) {
			return "", err
		}
	}
	return "", lastErr
}

func isRetryableIngestErr(err error) bool {
	// Permanent DNS and TLS certificate failures must fail fast (1 attempt)
	// rather than burning retry sleeps via networkError.Unwrap() -> errLost.
	if errors.Is(err, errNoNet) || errors.Is(err, errTLS) {
		return false
	}
	if errors.Is(err, errLost) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var se *ingestStatusError
	if errors.As(err, &se) {
		if se.httpCode >= 500 || se.httpCode == http.StatusRequestTimeout {
			return true
		}
		// Retry rate limits (429 without hard quota "limit") and 409 targeted_in_progress.
		if se.httpCode == http.StatusTooManyRequests && se.status != "limit" {
			return true
		}
		if se.httpCode == http.StatusConflict && se.status == "targeted_in_progress" {
			return true
		}
	}
	return false
}

func sendIngestOnce(ctx context.Context, client *http.Client, target, apiKey string, bodies [][]byte, ciMode bool) (string, error) {
	for i, b := range bodies {
		// Scope the per-request CI timeout to each individual HTTP chunk
		// request (not the entire chunk loop) while keeping the overall 15s deadline.
		reqCtx := ctx
		var reqCancel context.CancelFunc
		if ciMode && ingestCIPerReqTimeout > 0 {
			reqCtx, reqCancel = context.WithTimeout(ctx, ingestCIPerReqTimeout)
		}
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, target, bytes.NewReader(b))
		if err != nil {
			if reqCancel != nil {
				reqCancel()
			}
			return "", errConfig
		}
		req.Header.Set("Authorization", "Bearer "+apiKey)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "patkp-ingest")
		if ciMode {
			req.Header.Set("X-PK-Schedule", "ci")
		} else if sk := detectScheduleKind(false); sk != "" {
			req.Header.Set("X-PK-Schedule", sk)
		}
		resp, err := client.Do(req)
		if err != nil {
			reqErr := reqCtx.Err()
			if reqCancel != nil {
				reqCancel()
			}
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			if reqErr != nil {
				return "", reqErr
			}
			return "", classifySendError(err)
		}
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		ingestStatus := sanitizeIngestStatusHeader(resp.Header.Get("X-PK-Ingest-Status"))
		resp.Body.Close()
		if reqCancel != nil {
			reqCancel()
		}
		switch {
		case resp.StatusCode == http.StatusNoContent:
			return ingestStatus, nil
		case resp.StatusCode == http.StatusAccepted && i < len(bodies)-1:
			continue
		case resp.StatusCode == http.StatusAccepted:
			return ingestStatus, errHeld
		default:
			return "", &ingestStatusError{
				httpCode:   resp.StatusCode,
				status:     parseInboundStatus(respBody),
				retryAfter: parseRetryAfterHeader(resp.Header.Get("Retry-After")),
			}
		}
	}
	return "", errHeld
}

func postIngestPrune(ctx context.Context, client *http.Client, origin, apiKey string, pb pruneBody, ciMode bool) error {
	if ciMode && ingestCIDeadline > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, ingestCIDeadline)
		defer cancel()
	}
	target := strings.TrimSuffix(origin, "/") + "/v1/ingest/prune"
	if pb.ActiveExternalKeys == nil {
		pb.ActiveExternalKeys = []string{}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(pb); err != nil {
		return errConfig
	}
	payload := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	maxAttempts := 1 + len(ingestRetrySleeps)
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if attempt > 0 {
			wait := ingestRetrySleeps[attempt-1]
			var se *ingestStatusError
			if errors.As(lastErr, &se) && se.retryAfter > 0 {
				wait = se.retryAfter
			}
			if !sleepWithContext(ctx, wait) {
				return ctx.Err()
			}
		}
		reqCtx := ctx
		var reqCancel context.CancelFunc
		if ciMode && ingestCIPerReqTimeout > 0 {
			reqCtx, reqCancel = context.WithTimeout(ctx, ingestCIPerReqTimeout)
		}
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, target, bytes.NewReader(payload))
		if err != nil {
			if reqCancel != nil {
				reqCancel()
			}
			return errConfig
		}
		req.Header.Set("Authorization", "Bearer "+apiKey)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "patkp-ingest")
		if ciMode {
			req.Header.Set("X-PK-Schedule", "ci")
		}
		resp, err := client.Do(req)
		if err != nil {
			// Capture reqCtx.Err() BEFORE canceling reqCancel so immediate
			// DNS/TLS/connect errors are not misclassified as context.Canceled.
			reqErr := reqCtx.Err()
			if reqCancel != nil {
				reqCancel()
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if reqErr != nil {
				lastErr = reqErr
				continue
			}
			lastErr = classifySendError(err)
			if !isRetryableIngestErr(lastErr) {
				return lastErr
			}
			continue
		}
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if reqCancel != nil {
			reqCancel()
		}
		if resp.StatusCode == http.StatusNoContent {
			return nil
		}
		lastErr = &ingestStatusError{
			httpCode:   resp.StatusCode,
			status:     parseInboundStatus(respBody),
			retryAfter: parseRetryAfterHeader(resp.Header.Get("Retry-After")),
		}
		if !isRetryableIngestErr(lastErr) {
			return lastErr
		}
	}
	return lastErr
}

type ingestErrorMode int

const (
	ingestErrTargeted ingestErrorMode = iota
	ingestErrFleet
	ingestErrPrune
)

func describeIngestError(err error, mode ingestErrorMode) string {
	var se *ingestStatusError
	if !errors.As(err, &se) {
		var cs *containerScanError
		if errors.As(err, &cs) {
			return cs.category
		}
		var ls *lockfileScanError
		if errors.As(err, &ls) {
			return ls.category
		}
		// Translate legacy spooled collector errors
		// into accurate stateless CLI messages tailored to targeted, fleet, or prune mode.
		var retryHint string
		switch mode {
		case ingestErrPrune:
			retryHint = "rerun fleet sync (--prune-missing)"
		case ingestErrFleet:
			retryHint = "rerun fleet sync"
		default:
			retryHint = "rerun with the same --deploy-ts"
		}
		switch {
		case errors.Is(err, errTLS):
			return "TLS certificate verification failed (check system CA certificates or --ca)"
		case errors.Is(err, errNoNet):
			return "no network connection (could not resolve or reach PatchKeep); request not sent — " + retryHint
		case errors.Is(err, errLost):
			return "PatchKeep could not be reached or response was lost; request unconfirmed — " + retryHint
		case errors.Is(err, errHeld):
			return "upload remained incomplete on PatchKeep; " + retryHint
		case errors.Is(err, context.DeadlineExceeded):
			return "request timed out before PatchKeep confirmed it; " + retryHint
		case errors.Is(err, context.Canceled):
			return "request canceled before completion; " + retryHint
		}
		return err.Error()
	}
	switch se.httpCode {
	case http.StatusUnauthorized:
		return "PatchKeep refused the API key (401): check that PATKP_API_KEY is valid, not expired, and not revoked"
	case http.StatusForbidden:
		if mode == ingestErrPrune {
			return "API key cannot prune sources (403): pruning requires a project-scoped API key, not a source-scoped key"
		}
		return "API key scope refused this upload (403): source-scoped keys only accept their bound active source; if auto-retired, restore in PatchKeep Console (Removed sources -> Restore) or run a project-scoped targeted sync"
	case http.StatusConflict:
		switch se.status {
		case "ignored", "removed":
			return "workload was manually removed in PatchKeep (409 " + se.status + "): restore in PatchKeep Console (Removed sources -> Restore within 30 days, or Excluded from auto-discovery -> Re-enable)"
		case "deploy_managed_retired":
			return "deploy-managed workload was auto-retired (409 deploy_managed_retired): restore in PatchKeep Console (Removed sources -> Restore) or redeploy with a project-scoped targeted sync"
		case "scope_mismatch":
			return "coverage scope would drop previously monitored OS or application packages (409 scope_mismatch): pass both --image and --repo/--sbom/--binary for combined sources"
		case "targeted_in_progress":
			return "a targeted deploy upload is currently in progress for this workload (409 targeted_in_progress): target left incomplete and pruning suppressed until it finishes"
		case "historical_retired":
			return "sequence is older than the source's retirement watermark (409 historical_retired): pass a fresh --deploy-ts"
		default:
			return "upload conflicted with an existing run or sequence (409)"
		}
	case http.StatusTooManyRequests:
		if se.status == "limit" {
			return "project source limit (500 active) or open-upload limit reached (429 limit)"
		}
		return "rate limited by PatchKeep (429): retry shortly"
	case http.StatusBadRequest:
		return "PatchKeep rejected the payload schema (400)"
	default:
		return fmt.Sprintf("PatchKeep returned HTTP %d; retry shortly", se.httpCode)
	}
}

func heldPackagesForPolicy(p Projection) []Held {
	// Share held-package selection across local --review and
	// --strict-held enforcement, including private-pattern-matched distribution packages.
	var heldAll []Held
	heldAll = append(heldAll, p.Pending...)
	for _, h := range p.NotCovered {
		if h.Reason == reasonPrivate || h.Reason == reasonDebPriv {
			heldAll = append(heldAll, h)
		}
	}
	if len(heldAll) == 0 {
		return nil
	}
	sort.Slice(heldAll, func(i, j int) bool { return heldAll[i].Identity() < heldAll[j].Identity() })
	return onePerIdentity(heldAll)
}

func renderIngestReview(out io.Writer, label string, hdr ingestBody, p Projection, bodies [][]byte, full bool) {
	fmt.Fprintf(out, "Target: %s\n", label)
	fmt.Fprintf(out, "  external_key:   %s\n", hdr.ExternalKey)
	if hdr.SyncGroup != "" {
		fmt.Fprintf(out, "  sync_group:     %s\n", hdr.SyncGroup)
	}
	if hdr.ScopeKey != "" {
		fmt.Fprintf(out, "  scope_key:      %s\n", hdr.ScopeKey)
	}
	fmt.Fprintf(out, "  name:           %s\n", hdr.Name)
	fmt.Fprintf(out, "  mode:           %s / %s / %s\n", hdr.IngestMode, hdr.CadenceMode, hdr.CoverageScope)
	if hdr.EvidenceLevel != "" {
		if hdr.UnresolvedReason != "" {
			fmt.Fprintf(out, "  evidence:       %s (%s)\n", hdr.EvidenceLevel, hdr.UnresolvedReason)
		} else {
			fmt.Fprintf(out, "  evidence:       %s\n", hdr.EvidenceLevel)
		}
	}
	if hdr.Placement != nil {
		b, _ := json.Marshal(hdr.Placement)
		fmt.Fprintf(out, "  placement:      %s\n", string(b))
	}
	fmt.Fprintf(out, "  packages:       %d to send, %d omitted (%d request(s))\n", len(p.Rows), p.Omitted, len(bodies))
	for _, r := range p.Rows {
		if r.Ecosystem == "golang" && r.Name == "stdlib" && r.Version == "" {
			if r.Declared != "" {
				fmt.Fprintf(out, "  note:           go.mod declares minimum Go %s (not observed runtime); pass --binary <path> for exact Go stdlib & linked modules\n", r.Declared)
			} else {
				fmt.Fprintf(out, "  note:           Go stdlib version unknown from go.mod; pass --binary <path> for exact runtime version\n")
			}
			break
		}
	}
	if held := heldPackagesForPolicy(p); len(held) > 0 {
		fmt.Fprintf(out, "  held locally (%d):\n", len(held))
		for _, h := range held {
			fmt.Fprintf(out, "    %s (%s)\n", h.Identity(), h.Reason)
		}
	}
	if full {
		fmt.Fprintf(out, "  outgoing payload(s):\n")
		for _, b := range bodies {
			fmt.Fprintf(out, "    %s\n", string(b))
		}
	}
}

func checkHeldPolicy(p Projection, keepLocalHeld, strictHeld, ciMode bool, alreadyUploaded int) error {
	held := heldPackagesForPolicy(p)
	if len(held) == 0 {
		return nil
	}
	if keepLocalHeld && !strictHeld {
		return nil
	}
	// Report accurate upload state when earlier fleet targets
	// already committed, and give mode-specific recovery advice.
	scopeNote := "nothing sent"
	if alreadyUploaded > 0 {
		scopeNote = fmt.Sprintf("this target was withheld; %d earlier target(s) were already uploaded", alreadyUploaded)
	}
	var advice string
	switch {
	case strictHeld && ciMode:
		advice = "remove --strict-held to keep held packages local and continue"
	case strictHeld && !ciMode:
		advice = "remove --strict-held and pass --keep-local-held to keep held packages local and continue"
	default:
		advice = "pass --keep-local-held to keep held packages local and continue"
	}
	if ciMode {
		return &taggedError{
			msg: fmt.Sprintf("%d private or unrecognized package(s) held locally; %s (%s)", len(held), advice, scopeNote),
			tag: errPrivacyPolicy,
		}
	}
	var names []string
	for i, h := range held {
		if i >= 5 {
			names = append(names, fmt.Sprintf("... +%d more", len(held)-5))
			break
		}
		names = append(names, h.Identity())
	}
	return &taggedError{
		msg: fmt.Sprintf("%d private or unrecognized package(s) held locally (%s); %s (%s)", len(held), strings.Join(names, ", "), advice, scopeNote),
		tag: errPrivacyPolicy,
	}
}

// K8sMain implements `patkp k8s sync ...`.
func K8sMain(ctx context.Context, args []string, out, errOut io.Writer, env Env) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		writeK8sHelp(out)
		return 0
	}
	if args[0] != "sync" {
		// Never echo args[0] verbatim (e.g. accidental --api-key=<secret> before sync).
		if strings.Contains(args[0], "api-key") {
			fmt.Fprintln(errOut, "k8s: API keys are never accepted as CLI flags; set PATKP_API_KEY in the environment and run 'patkp k8s sync ...'")
		} else {
			fmt.Fprintln(errOut, "k8s: unknown subcommand (expected 'patkp k8s sync ...'; set PATKP_API_KEY in the environment)")
		}
		return 2
	}
	return runK8sSync(ctx, args[1:], out, errOut, env)
}

func writeK8sHelp(w io.Writer) {
	fmt.Fprint(w, `patkp k8s sync - sync Kubernetes container inventories using PATKP_API_KEY

Usage:
  patkp k8s sync --all-namespaces [--prune-missing] [--ci]
  patkp k8s sync --namespace NS [--prune-missing] [--ci]
  patkp k8s sync --namespace NS --workload KIND/NAME [--container NAME] [--repo DIR] [--sbom FILE] [--binary FILE] [--deploy-ts MS|RFC3339] [--ci]
  patkp k8s sync --manifest patchkeep.yaml [--concurrency N] [--deploy-ts MS|RFC3339] [--ci]

Environment:
  PATKP_API_KEY         Project or source API key (pk_api_...); fallback: PATCHKEEP_API_KEY
  PATKP_NEUTRAL_SALT    Optional HMAC key for --neutral-labels

Flags:
  --context NAME                Kubeconfig context name
  --namespace NS                Target a single namespace
  --all-namespaces              Discover workloads across all namespaces
  --include-kube-system         Include kube-system workloads in --all-namespaces (default true)
  --include-init-containers     Include one-shot init containers in fleet sync (default true)
  --include-cronjobs            Include idle CronJobs in fleet sync and CronJob retirement under --prune-missing
  --include-scaled-zero         Include scaled-to-zero Deployments and StatefulSets in fleet sync
  --include-suspended           With --include-cronjobs, include suspended CronJobs (skipped in fleet by default)
  --resolve-template-tags       Resolve mutable image tags on controller templates in fleet sync
  --no-resolve-template-tags    Disable mutable image tag resolution on targeted workload templates
  --workload KIND/NAME          Targeted workload deploy sync (e.g. deployment/api, cronjob/nightly)
  --container NAME              Container name within --workload
  --platform OS/ARCH            Filter or specify target platform (e.g. linux/amd64)
  --cluster-id ID               Stable cluster identifier (defaults to kube-system namespace UID)
  --repo DIR                    Combine application lockfiles from a local repository (--workload only)
  --max-depth N                 Maximum directory depth for non-Git --repo walk (default 16)
  --manifest PATH               Batch K8s sync manifest YAML/JSON (standalone) or explicit --repo manifest path (repeatable with --repo)
  --concurrency N               Bounded parallel workers for batch --manifest sync (1-16, default 4)
  --exclude GLOB                Path glob relative to --repo to skip during discovery (repeatable)
  --sbom FILE                   Combine a CycloneDX or SPDX SBOM file (--workload only)
  --binary FILE                 Combine a compiled Go binary for exact stdlib and linked modules (--workload only)
  --deploy-ts MS|RFC3339        Deploy-start timestamp in Unix ms or RFC3339 (--workload only, or with --allow-fleet-deploy-ts)
  --allow-fleet-deploy-ts       Explicitly allow --deploy-ts on a serialized whole-cluster/namespace fleet sync
  --prune-missing               Prune workloads missing from a complete fleet sync (24h server grace)
  --allow-empty-prune           Allow --prune-missing when zero active workloads are discovered
  --neutral-labels              Deterministically hash cluster, namespace, and workload names client-side
  --env VALUE                   Placement environment (production, staging, development, build, other)
  --exposure VALUE              Placement exposure (internet, internal, isolated, unknown)
  --private PATTERN             Private package pattern to hold locally (repeatable)
  --keep-local-held             Keep unrecognized/private packages local (default true under --ci)
  --strict-held                 Refuse upload if any private/unrecognized package is held locally
  --allow-empty                 Allow submitting an empty --repo or --sbom application inventory
  --review                      Preview locally without sending (refused with --ci)
  --full                        With --review, print outgoing JSON payloads byte-for-byte
  --ci                          CI mode: counts-only logs and bounded retries
  --output FORMAT               Output format: text or json (default text)
  --json                        Shorthand for --output json
  --receipt FILE                Atomically write a machine-readable JSON receipt (mode 0600)
  --run-id UUID                 Explicit run UUID for idempotent retries
  --wait                        Wait for PatchKeep evaluation and verify outcome after upload
  --verify-action REF           Verify closure of a specific action reference (requires --wait)
  --timeout DURATION            Maximum wait duration when --wait is set (default 300s)
  --fail-on LIST                With --wait, fail (exit 10) on: urgent, exploited, malware, open, regression, unverified
  --allow-partial               With --wait, accept partial evaluation coverage without failing
  --url ORIGIN                  Inbound HTTPS origin (default https://inbound.patkp.com)
  --api-url ORIGIN              Agent API HTTPS origin for --wait (default https://api.patkp.com)
  --alert-url ORIGIN            Alert summary HTTPS origin fallback for --wait (default https://alert.patkp.com)
  --ca FILE                     Optional PEM CA bundle
` + exitCodesHelpText)
}

func validK8sPlatformFlag(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || strings.ContainsAny(s, " \t\r\n\x00") {
		return false
	}
	parts := strings.Split(s, "/")
	if len(parts) != 2 {
		return false
	}
	for _, seg := range parts {
		if seg == "" {
			return false
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

func evidenceRank(level string) int {
	switch level {
	case "", "running":
		return 4
	case "completed_pod":
		return 3
	case "configured_digest":
		return 2
	case "registry_verified":
		return 1
	case "unresolved":
		return 0
	default:
		return -1
	}
}

func canonicalK8sPlatform(raw string) string {
	p := strings.ToLower(strings.TrimSpace(raw))
	if p == "" {
		return ""
	}
	parts := strings.Split(p, "/")
	if len(parts) >= 2 && parts[0] != "" && parts[1] != "" {
		return parts[0] + "/" + parts[1]
	}
	return p
}

func unresolvedReasonForScanErr(err error) string {
	switch {
	case errors.Is(err, container.ErrRegistryAuth):
		return "registry_auth_required"
	case errors.Is(err, container.ErrPlatformNotFound), errors.Is(err, k8s.ErrNodePlatformUnavailable):
		return "platform_unknown"
	case errors.Is(err, container.ErrUnsupportedLayerCompression),
		errors.Is(err, container.ErrUnsupportedDistro),
		errors.Is(err, container.ErrStreamBudgetExceeded),
		errors.Is(err, container.ErrHeaderLimitExceeded),
		errors.Is(err, container.ErrUnsupportedLinkReplacement):
		return "unsupported_image"
	case errors.Is(err, k8s.ErrUnverifiableImageDigest), errors.Is(err, container.ErrDigestMismatch):
		return "unverifiable_image_id"
	default:
		return "registry_unreachable"
	}
}

func runK8sSync(ctx context.Context, args []string, out, errOut io.Writer, env Env) int {
	fs := flag.NewFlagSet("k8s sync", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		kubeCtx               string
		namespace             string
		allNamespaces         bool
		includeKubeSystem     bool
		includeInitContainer  bool
		includeCronJobs       bool
		includeScaledZero     bool
		includeSuspended      bool
		resolveTemplateTags   bool
		noResolveTemplateTags bool
		workload              string
		containerName         string
		platform              string
		clusterID             string
		repoDir               string
		maxDepth              int
		manifestFlags         list
		excludeFlags          list
		sbomFile              string
		binaryFile            string
		deployTSRaw           string
		allowFleetDeployTS    bool
		pruneMissing          bool
		allowEmptyPrune       bool
		neutralLabels         bool
		envName               string
		exposure              string
		privateFlags          list
		keepLocalHeld         bool
		strictHeld            bool
		allowEmpty            bool
		review                bool
		full                  bool
		ciMode                bool
		jsonFlag              bool
		outputRaw             string
		receiptPath           string
		runIDRaw              string
		concurrency           int
		wait                  bool
		verifyAction          string
		timeout               time.Duration
		failOnFlags           list
		allowPartial          bool
		originURL             string
		apiURL                string
		alertURL              string
		caFile                string
	)
	fs.StringVar(&kubeCtx, "context", "", "")
	fs.StringVar(&namespace, "namespace", "", "")
	fs.BoolVar(&allNamespaces, "all-namespaces", false, "")
	fs.BoolVar(&includeKubeSystem, "include-kube-system", true, "")
	fs.BoolVar(&includeInitContainer, "include-init-containers", true, "")
	fs.BoolVar(&includeCronJobs, "include-cronjobs", false, "")
	fs.BoolVar(&includeScaledZero, "include-scaled-zero", false, "")
	fs.BoolVar(&includeSuspended, "include-suspended", false, "")
	fs.BoolVar(&resolveTemplateTags, "resolve-template-tags", false, "")
	fs.BoolVar(&noResolveTemplateTags, "no-resolve-template-tags", false, "")
	fs.StringVar(&workload, "workload", "", "")
	fs.StringVar(&containerName, "container", "", "")
	fs.StringVar(&platform, "platform", "", "")
	fs.StringVar(&clusterID, "cluster-id", "", "")
	fs.StringVar(&repoDir, "repo", "", "")
	fs.IntVar(&maxDepth, "max-depth", 0, "")
	fs.Var(&manifestFlags, "manifest", "")
	fs.Var(&excludeFlags, "exclude", "")
	fs.StringVar(&sbomFile, "sbom", "", "")
	fs.StringVar(&binaryFile, "binary", "", "")
	fs.StringVar(&deployTSRaw, "deploy-ts", "", "")
	fs.BoolVar(&allowFleetDeployTS, "allow-fleet-deploy-ts", false, "")
	fs.BoolVar(&pruneMissing, "prune-missing", false, "")
	fs.BoolVar(&allowEmptyPrune, "allow-empty-prune", false, "")
	fs.BoolVar(&neutralLabels, "neutral-labels", false, "")
	fs.StringVar(&envName, "env", "", "")
	fs.StringVar(&exposure, "exposure", "", "")
	fs.Var(&privateFlags, "private", "")
	fs.BoolVar(&keepLocalHeld, "keep-local-held", false, "")
	fs.BoolVar(&strictHeld, "strict-held", false, "")
	fs.BoolVar(&allowEmpty, "allow-empty", false, "")
	fs.BoolVar(&review, "review", false, "")
	fs.BoolVar(&full, "full", false, "")
	fs.BoolVar(&ciMode, "ci", false, "")
	fs.BoolVar(&jsonFlag, "json", false, "")
	fs.StringVar(&outputRaw, "output", "text", "")
	fs.StringVar(&receiptPath, "receipt", "", "")
	fs.StringVar(&runIDRaw, "run-id", "", "")
	fs.IntVar(&concurrency, "concurrency", defaultBatchConcurrency, "")
	fs.BoolVar(&wait, "wait", false, "")
	fs.StringVar(&verifyAction, "verify-action", "", "")
	fs.DurationVar(&timeout, "timeout", 300*time.Second, "")
	fs.Var(&failOnFlags, "fail-on", "")
	fs.BoolVar(&allowPartial, "allow-partial", false, "")
	fs.StringVar(&originURL, "url", "", "")
	fs.StringVar(&apiURL, "api-url", "", "")
	fs.StringVar(&alertURL, "alert-url", "", "")
	fs.StringVar(&caFile, "ca", "", "")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writeK8sHelp(out)
			return ExitSuccess
		}
		if strings.Contains(err.Error(), "api-key") {
			fmt.Fprintln(errOut, "k8s sync: API keys are never accepted as CLI flags; set PATKP_API_KEY in the environment")
			return ExitInvalidArgs
		}
		fmt.Fprintf(errOut, "k8s sync: %v\n", usageError(errors.New("invalid flags; run 'patkp k8s --help'"), err, args))
		return ExitInvalidArgs
	}
	outputFmt, err := resolveJSONOutputFormat(jsonFlag, outputRaw)
	if err != nil {
		fmt.Fprintf(errOut, "k8s sync: %v\n", err)
		return ExitInvalidArgs
	}
	failK8s := func(code int, errCode, userMsg, receiptMsg string, retryable bool) int {
		if userMsg != "" {
			fmt.Fprintf(errOut, "k8s sync: %s\n", userMsg)
		}
		if receiptMsg == "" {
			receiptMsg = userMsg
		}
		return emitReceipt(out, errOut, outputFmt, receiptPath, Receipt{
			Schema:       ReceiptSchemaVersion,
			Command:      "k8s sync",
			Status:       "error",
			Retryable:    retryable,
			ExitCode:     code,
			ErrorCode:    errCode,
			ErrorMessage: receiptMsg,
		})
	}
	explicitRunID, err := validateRunID(runIDRaw)
	if err != nil {
		return failK8s(ExitInvalidArgs, "invalid_args", err.Error(), err.Error(), false)
	}
	if fs.NArg() > 0 {
		return failK8s(ExitInvalidArgs, "invalid_args", "unexpected positional arguments; run 'patkp k8s --help'", "", false)
	}
	// Refuse --review --ci immediately before touching cluster or emitting names.
	if review && ciMode {
		return failK8s(ExitInvalidArgs, "invalid_args", "--review cannot be combined with --ci (run --review locally to inspect outgoing payloads)", "", false)
	}
	if full && !review {
		return failK8s(ExitInvalidArgs, "invalid_args", "--full requires --review", "", false)
	}
	if wait && review {
		return failK8s(ExitInvalidArgs, "invalid_args", "--wait cannot be combined with --review", "", false)
	}
	if !wait && (strings.TrimSpace(verifyAction) != "" || len(failOnFlags) > 0 || allowPartial) {
		return failK8s(ExitInvalidArgs, "invalid_args", "--verify-action, --fail-on, and --allow-partial require --wait", "", false)
	}
	if wait && timeout <= 0 {
		return failK8s(ExitInvalidArgs, "invalid_args", "--timeout must be a positive duration", "", false)
	}
	failOn, err := ParseFailOnValues(failOnFlags)
	if err != nil {
		return failK8s(ExitInvalidArgs, "invalid_args", err.Error(), "", false)
	}
	urlSet := false
	apiSet := false
	alertSet := false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "url":
			urlSet = true
		case "api-url":
			apiSet = true
		case "alert-url":
			alertSet = true
		}
	})
	if resolveTemplateTags && noResolveTemplateTags {
		return failK8s(ExitInvalidArgs, "invalid_args", "--resolve-template-tags and --no-resolve-template-tags are mutually exclusive", "", false)
	}
	maxDepthSet := false
	concurrencySet := false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "max-depth":
			maxDepthSet = true
		case "concurrency":
			concurrencySet = true
		}
	})
	if maxDepthSet && maxDepth <= 0 {
		return failK8s(ExitInvalidArgs, "invalid_args", "--max-depth must be a positive integer", "", false)
	}
	if concurrencySet && (concurrency < 1 || concurrency > maxBatchConcurrency) {
		return failK8s(ExitInvalidArgs, "invalid_args", fmt.Sprintf("--concurrency must be between 1 and %d", maxBatchConcurrency), "", false)
	}
	if ciMode && !strictHeld {
		keepLocalHeld = true
	}

	// Container matching is literal. Reject blank names and malformed --platform before cluster discovery.
	if containerName != "" && strings.TrimSpace(containerName) == "" {
		return failK8s(ExitInvalidArgs, "invalid_args", "--container requires a nonblank name", "", false)
	}
	if strings.TrimSpace(platform) != "" && !validK8sPlatformFlag(platform) {
		return failK8s(ExitInvalidArgs, "invalid_args", "invalid --platform (expected os/arch, e.g. linux/amd64)", "", false)
	}
	targeted := strings.TrimSpace(workload) != ""
	batchManifestMode := len(manifestFlags) > 0 && strings.TrimSpace(repoDir) == ""
	if batchManifestMode {
		if len(manifestFlags) > 1 {
			return failK8s(ExitInvalidArgs, "invalid_args", "batch --manifest accepts a single manifest file", "", false)
		}
		if targeted || allNamespaces || strings.TrimSpace(namespace) != "" || containerName != "" ||
			strings.TrimSpace(sbomFile) != "" || strings.TrimSpace(binaryFile) != "" ||
			pruneMissing || allowEmptyPrune || maxDepthSet || len(excludeFlags) > 0 ||
			includeCronJobs || includeScaledZero || includeSuspended {
			return failK8s(ExitInvalidArgs, "invalid_args", "--manifest cannot be combined with --workload, --all-namespaces, --namespace, --container, --sbom, --binary, --prune-missing, or fleet include flags", "", false)
		}
		explicitSeq, err := parseDeployTS(deployTSRaw)
		if err != nil {
			return failK8s(ExitInvalidArgs, "invalid_args", err.Error(), err.Error(), false)
		}
		origin, err := resolveOrigin(env, originURL, urlSet, "--url", "PATKP_INGEST_URL", defaultIngestOrigin)
		if err != nil {
			return failK8s(ExitInvalidArgs, "invalid_args", err.Error(), err.Error(), false)
		}
		var (
			apiKey     string
			client     *http.Client
			apiClient  *APIClient
			verifyPlan VerifyPlan
		)
		if !review {
			apiKey, err = readIngestAPIKey(env)
			if err != nil {
				return failK8s(ExitInvalidArgs, "invalid_args", err.Error(), err.Error(), false)
			}
			client, err = newIngestClient(caFile)
			if err != nil {
				return failK8s(ExitInvalidArgs, "invalid_args", err.Error(), err.Error(), false)
			}
			if wait {
				resolvedAPI, aerr := resolveOrigin(env, apiURL, apiSet, "--api-url", "PATKP_API_URL", defaultAPIOrigin)
				if aerr != nil {
					return failK8s(ExitInvalidArgs, "invalid_args", aerr.Error(), aerr.Error(), false)
				}
				resolvedAlert, lerr := resolveOrigin(env, alertURL, alertSet, "--alert-url", "PATKP_ALERT_URL", defaultAlertOrigin)
				if lerr != nil {
					return failK8s(ExitInvalidArgs, "invalid_args", lerr.Error(), lerr.Error(), false)
				}
				apiClient, aerr = NewAPIClient(env, APIClientOptions{
					IngestOrigin: origin,
					APIOrigin:    resolvedAPI,
					AlertOrigin:  resolvedAlert,
					CAFile:       caFile,
				})
				if aerr != nil {
					code, ec, retryable := classifyExitCode(aerr)
					return failK8s(code, ec, aerr.Error(), aerr.Error(), retryable)
				}
				verifyPlan, aerr = PreflightVerify(ctx, apiClient, VerifyOptions{
					Action:              strings.TrimSpace(verifyAction),
					Timeout:             timeout,
					FailOn:              failOn,
					AllowPartial:        allowPartial,
					RequireIngestWrite:  true,
					RequireProjectScope: true,
				})
				if aerr != nil {
					code, ec, retryable := classifyExitCode(aerr)
					return failK8s(code, ec, aerr.Error(), aerr.Error(), retryable)
				}
			}
		}
		var privatePatterns []string
		for _, p := range privateFlags {
			clean, ok := normalizePrivatePattern(p)
			if !ok {
				return failK8s(ExitInvalidArgs, "invalid_args", "invalid --private pattern", "", false)
			}
			privatePatterns = append(privatePatterns, clean)
		}
		if _, err := buildIngestPlacement(envName, exposure, "image"); err != nil {
			return failK8s(ExitInvalidArgs, "invalid_args", err.Error(), err.Error(), false)
		}
		return runK8sSyncManifest(ctx, k8sBatchConfig{
			manifestPath:        manifestFlags[0],
			kubeCtx:             kubeCtx,
			platform:            platform,
			clusterID:           clusterID,
			explicitSeq:         explicitSeq,
			neutralLabels:       neutralLabels,
			envName:             envName,
			exposure:            exposure,
			privatePatterns:     privatePatterns,
			keepLocalHeld:       keepLocalHeld,
			strictHeld:          strictHeld,
			allowEmpty:          allowEmpty,
			review:              review,
			full:                full,
			ciMode:              ciMode,
			outputFmt:           outputFmt,
			receiptPath:         receiptPath,
			explicitRunID:       explicitRunID,
			origin:              origin,
			apiKey:              apiKey,
			client:              client,
			resolveTemplateTags: !noResolveTemplateTags,
			concurrency:         concurrency,
			wait:                wait,
			verifyAction:        strings.TrimSpace(verifyAction),
			timeout:             timeout,
			failOn:              failOn,
			allowPartial:        allowPartial,
			apiClient:           apiClient,
			verifyPlan:          verifyPlan,
		}, out, errOut, env)
	}
	if concurrencySet {
		return failK8s(ExitInvalidArgs, "invalid_args", "--concurrency requires batch --manifest", "", false)
	}
	if includeSuspended && !includeCronJobs {
		return failK8s(ExitInvalidArgs, "invalid_args", "--include-suspended requires --include-cronjobs", "", false)
	}
	hasDiscoveryOpts := maxDepthSet || len(manifestFlags) > 0 || len(excludeFlags) > 0
	if targeted {
		if strings.TrimSpace(namespace) == "" {
			return failK8s(ExitInvalidArgs, "invalid_args", "--workload requires --namespace", "", false)
		}
		if allNamespaces || pruneMissing {
			return failK8s(ExitInvalidArgs, "invalid_args", "--workload cannot be combined with --all-namespaces or --prune-missing", "", false)
		}
		if includeCronJobs || includeScaledZero || includeSuspended {
			fmt.Fprintln(errOut, "k8s sync: --include-cronjobs, --include-scaled-zero, and --include-suspended are fleet-only flags")
			return 2
		}
		if hasDiscoveryOpts && strings.TrimSpace(repoDir) == "" {
			return failK8s(ExitInvalidArgs, "invalid_args", "--max-depth, --manifest, and --exclude require --repo", "", false)
		}
	} else {
		if !allNamespaces && strings.TrimSpace(namespace) == "" {
			return failK8s(ExitInvalidArgs, "invalid_args", "specify --all-namespaces or --namespace <ns> (or add --workload <kind/name> for a targeted deploy)", "", false)
		}
		if allNamespaces && strings.TrimSpace(namespace) != "" {
			return failK8s(ExitInvalidArgs, "invalid_args", "--all-namespaces and --namespace are mutually exclusive", "", false)
		}
		if noResolveTemplateTags {
			fmt.Fprintln(errOut, "k8s sync: --no-resolve-template-tags applies only to targeted --workload syncs")
			return 2
		}
		if strings.TrimSpace(repoDir) != "" || strings.TrimSpace(sbomFile) != "" || strings.TrimSpace(binaryFile) != "" || containerName != "" {
			return failK8s(ExitInvalidArgs, "invalid_args", "--repo, --sbom, --binary, and --container require --workload", "", false)
		}
		if hasDiscoveryOpts {
			return failK8s(ExitInvalidArgs, "invalid_args", "--max-depth, --manifest, and --exclude require --repo (with --workload)", "", false)
		}
		if pruneMissing && strings.TrimSpace(platform) != "" {
			return failK8s(ExitInvalidArgs, "invalid_args", "--platform cannot be combined with --prune-missing (pruning scopes by cluster/namespace, not architecture)", "", false)
		}
		if pruneMissing && allNamespaces && !includeKubeSystem {
			return failK8s(ExitInvalidArgs, "invalid_args", "--include-kube-system=false cannot be combined with --all-namespaces --prune-missing (use --namespace <ns> --prune-missing instead)", "", false)
		}
		if pruneMissing && !includeInitContainer {
			return failK8s(ExitInvalidArgs, "invalid_args", "--include-init-containers=false cannot be combined with --prune-missing", "", false)
		}
		if strings.TrimSpace(deployTSRaw) != "" && !allowFleetDeployTS {
			return failK8s(ExitInvalidArgs, "invalid_args", "--deploy-ts is for targeted --workload deploys (pass --allow-fleet-deploy-ts only for serialized whole-cluster deployments)", "", false)
		}
	}

	explicitSeq, err := parseDeployTS(deployTSRaw)
	if err != nil {
		return failK8s(ExitInvalidArgs, "invalid_args", err.Error(), "", false)
	}

	origin, err := resolveOrigin(env, originURL, urlSet, "--url", "PATKP_INGEST_URL", defaultIngestOrigin)
	if err != nil {
		return failK8s(ExitInvalidArgs, "invalid_args", err.Error(), "", false)
	}

	var (
		apiKey     string
		client     *http.Client
		apiClient  *APIClient
		verifyPlan VerifyPlan
	)
	if !review {
		apiKey, err = readIngestAPIKey(env)
		if err != nil {
			return failK8s(ExitInvalidArgs, "invalid_args", err.Error(), "", false)
		}
		client, err = newIngestClient(caFile)
		if err != nil {
			return failK8s(ExitInvalidArgs, "invalid_args", err.Error(), "", false)
		}
		if wait {
			resolvedAPI, aerr := resolveOrigin(env, apiURL, apiSet, "--api-url", "PATKP_API_URL", defaultAPIOrigin)
			if aerr != nil {
				return failK8s(ExitInvalidArgs, "invalid_args", aerr.Error(), "", false)
			}
			resolvedAlert, lerr := resolveOrigin(env, alertURL, alertSet, "--alert-url", "PATKP_ALERT_URL", defaultAlertOrigin)
			if lerr != nil {
				return failK8s(ExitInvalidArgs, "invalid_args", lerr.Error(), "", false)
			}
			apiClient, aerr = NewAPIClient(env, APIClientOptions{
				IngestOrigin: origin,
				APIOrigin:    resolvedAPI,
				AlertOrigin:  resolvedAlert,
				CAFile:       caFile,
			})
			if aerr != nil {
				code, ec, retryable := classifyExitCode(aerr)
				return failK8s(code, ec, aerr.Error(), aerr.Error(), retryable)
			}
			verifyPlan, aerr = PreflightVerify(ctx, apiClient, VerifyOptions{
				Action:              strings.TrimSpace(verifyAction),
				Timeout:             timeout,
				FailOn:              failOn,
				AllowPartial:        allowPartial,
				RequireIngestWrite:  true,
				RequireIngestPrune:  pruneMissing,
				RequireProjectScope: !targeted || pruneMissing,
			})
			if aerr != nil {
				code, ec, retryable := classifyExitCode(aerr)
				return failK8s(code, ec, aerr.Error(), aerr.Error(), retryable)
			}
		}
	}

	var normManifests []string
	for _, m := range manifestFlags {
		clean, merr := normalizeManifestRelPath(m)
		if merr != nil {
			return failK8s(ExitInvalidArgs, "invalid_args", merr.Error(), "", false)
		}
		normManifests = append(normManifests, clean)
	}
	var normExcludes []string
	for _, ex := range excludeFlags {
		clean, xerr := normalizeExcludeGlob(ex)
		if xerr != nil {
			return failK8s(ExitInvalidArgs, "invalid_args", xerr.Error(), "", false)
		}
		normExcludes = append(normExcludes, clean)
	}
	repoOpts := repoProjectOptions{
		MaxDepth:  maxDepth,
		Manifests: normManifests,
		Excludes:  normExcludes,
	}

	// Validate private patterns and optional .patkp.json.
	patkpCfgDir := repoDir
	if strings.TrimSpace(patkpCfgDir) == "" && strings.TrimSpace(sbomFile) != "" {
		patkpCfgDir = "."
	}
	repoCfg, err := loadRepoPatkpConfig(patkpCfgDir)
	if err != nil {
		return failK8s(ExitInvalidArgs, "invalid_args", err.Error(), "", false)
	}
	var privatePatterns []string
	privatePatterns = append(privatePatterns, repoCfg.PrivatePatterns...)
	for _, p := range privateFlags {
		clean, ok := normalizePrivatePattern(p)
		if !ok {
			return failK8s(ExitInvalidArgs, "invalid_args", "invalid --private pattern", "", false)
		}
		privatePatterns = append(privatePatterns, clean)
	}
	if envName == "" {
		envName = repoCfg.Env
	}
	if exposure == "" {
		exposure = repoCfg.Exposure
	}

	// Resolve stable cluster identity (explicit --cluster-id or immutable kube-system UID).
	rawClusterID := strings.TrimSpace(clusterID)
	if rawClusterID != "" {
		if len(rawClusterID) > 120 || hasASCIIControlChars(rawClusterID) || strings.Contains(rawClusterID, "/") {
			return failK8s(ExitInvalidArgs, "invalid_args", "invalid --cluster-id (1–120 bytes, no control characters or '/')", "", false)
		}
	} else {
		uid, uerr := k8s.ClusterUID(ctx, kubeCtx, k8sOpts)
		if uerr != nil {
			return failK8s(ExitError, "cluster_uid_unavailable", "could not read kube-system namespace UID (check RBAC or pass --cluster-id <id>)", "", false)
		}
		rawClusterID = "k8s-uid-" + uid
	}
	neutralSalt, _ := lookupEnv(env, "PATKP_NEUTRAL_SALT")
	syncGroup := buildK8sSyncGroup(rawClusterID, neutralLabels, neutralSalt)

	// Discover live Kubernetes targets (and optional idle CronJobs / scaled-to-zero
	// controllers) with completeness signals.
	discNS := namespace
	if allNamespaces {
		discNS = ""
	}
	effectiveResolveTags := resolveTemplateTags
	if targeted {
		effectiveResolveTags = !noResolveTemplateTags
	}
	discOpts := k8s.DiscoveryOptions{
		IncludeKubeSystem:   includeKubeSystem,
		IncludeCronJobs:     includeCronJobs,
		IncludeScaledZero:   includeScaledZero,
		IncludeSuspended:    includeSuspended,
		RequestedContainer:  containerName,
		RequestedPlatform:   platform,
		ResolveTemplateTags: effectiveResolveTags,
	}
	if targeted {
		discOpts.TargetedWorkload = workload
	}
	discReport, err := k8s.DiscoverTargetsWithOptions(ctx, kubeCtx, discNS, discOpts, k8sOpts)
	if err != nil {
		errMode := ingestErrFleet
		if targeted || explicitSeq > 0 {
			errMode = ingestErrTargeted
		}
		kerr := classifyK8sErr(err)
		code, ec, retryable := classifyExitCode(kerr)
		return failK8s(code, ec, describeIngestError(kerr, errMode), receiptSafeErrorMessage(kerr, errMode), retryable)
	}

	selected := selectSyncTargets(discReport.Targets, workload, containerName, platform, includeInitContainer)

	if targeted {
		if len(selected) == 0 {
			return failK8s(ExitWorkloadUnavailable, "workload_unavailable", "no running pods matched the requested workload", "", false)
		}
		// Refuse ambiguous multi-container combined scans without --container (AK10).
		if (strings.TrimSpace(repoDir) != "" || strings.TrimSpace(sbomFile) != "" || strings.TrimSpace(binaryFile) != "") && containerName == "" {
			containers := map[string]bool{}
			for _, t := range selected {
				containers[t.Container] = true
			}
			if len(containers) > 1 {
				return failK8s(ExitInvalidArgs, "invalid_args", fmt.Sprintf("workload has %d containers; specify --container <name> when combining --repo, --sbom, or --binary", len(containers)), "", false)
			}
		}
	}

	// Project optional --repo, --sbom, and --binary once for targeted combined sync.
	var extraParts []Projection
	hasAppInput := false
	if strings.TrimSpace(repoDir) != "" {
		rp, rerr := projectRepoDirWithOptions(ctx, repoDir, privatePatterns, ciMode, !review && !allowEmpty, repoOpts)
		if rerr != nil {
			if errors.Is(rerr, errEmpty) {
				return failK8s(ExitInvalidArgs, "empty_inventory", "repository SBOM lists no package of a covered ecosystem, as a failed generator's stub would; nothing sent (--allow-empty sends an empty inventory)", "", false)
			}
			code, ec, retryable := classifyExitCode(rerr)
			return failK8s(code, ec, describeIngestError(rerr, ingestErrTargeted), receiptSafeErrorMessage(rerr, ingestErrTargeted), retryable)
		}
		// Refuse empty application projections by default so a broken
		// generator or stripped manifest never silently wipes app dependencies
		// while preserving coverage_scope='combined'.
		if !review && rp.Packages == 0 && !allowEmpty {
			return failK8s(ExitInvalidArgs, "empty_inventory", "--repo lists no package of a covered ecosystem; nothing sent (--allow-empty sends an empty inventory)", "", false)
		}
		extraParts = append(extraParts, rp)
		hasAppInput = true
	}
	if strings.TrimSpace(sbomFile) != "" {
		sp, serr := projectSBOMFile(ctx, sbomFile, repoDir, privatePatterns, ciMode)
		if serr != nil {
			code, ec, retryable := classifyExitCode(serr)
			return failK8s(code, ec, describeIngestError(serr, ingestErrTargeted), receiptSafeErrorMessage(serr, ingestErrTargeted), retryable)
		}
		if !review && sp.Packages == 0 && !allowEmpty {
			return failK8s(ExitInvalidArgs, "empty_inventory", "--sbom lists no package of a covered ecosystem, as a failed generator's stub would; nothing sent (--allow-empty sends an empty inventory)", "", false)
		}
		extraParts = append(extraParts, sp)
		hasAppInput = true
	}
	if strings.TrimSpace(binaryFile) != "" {
		bp, berr := projectBinaryFile(ctx, binaryFile, repoDir, privatePatterns, ciMode)
		if berr != nil {
			code, ec, retryable := classifyExitCode(berr)
			return failK8s(code, ec, describeIngestError(berr, ingestErrTargeted), receiptSafeErrorMessage(berr, ingestErrTargeted), retryable)
		}
		if !review && bp.Packages == 0 && !allowEmpty {
			return failK8s(ExitInvalidArgs, "empty_inventory", "--binary lists no package of a covered ecosystem; nothing sent (--allow-empty sends an empty inventory)", "", false)
		}
		extraParts = append(extraParts, bp)
		hasAppInput = true
	}

	coverageScope := "os_only"
	if hasAppInput {
		coverageScope = "combined"
	}
	placement, err := buildIngestPlacement(envName, exposure, "image")
	if err != nil {
		return failK8s(ExitInvalidArgs, "invalid_args", err.Error(), "", false)
	}

	cache := NewOCIScanCache()
	// Pre-resolve single-arch image platform (Step 3) BEFORE nodeSelector /
	// cluster-node fallback (Steps 4-5) so single-arch images use their verified
	// OCI config os/arch (canonicalized to os/arch without variants like /v8),
	// never mint verified targets under /unknown, and defer multi-arch fan-out
	// until an OCI Image Index is actually observed.
	preScanned := make(map[int]*container.Result)
	unverifiedPlatformPruneSuppress := false
	expanded := make([]k8s.Target, 0, len(selected))
	for _, t := range selected {
		ev := t.EvidenceLevel
		if ev == "" || ev == "running" || t.Platform != "" {
			expanded = append(expanded, t)
			continue
		}
		if t.Verifiable && t.ImageRef != "" {
			ociRes, serr := scanK8sTarget(ctx, t, cache)
			if serr == nil && ociRes != nil {
				if plat := canonicalK8sPlatform(ociRes.Platform); plat != "" {
					t.Platform = plat
					t.NodePlatformUnknown = false
					t.FallbackPlatforms = nil
					idx := len(expanded)
					expanded = append(expanded, t)
					preScanned[idx] = ociRes
					continue
				}
			}
			if serr != nil && errors.Is(serr, container.ErrPlatformNotFound) && len(t.FallbackPlatforms) > 0 {
				// Multi-arch OCI Image Index: now apply Step 4 (nodeSelector) /
				// Step 5 (cluster node architectures).
				for _, plat := range t.FallbackPlatforms {
					tc := t
					tc.Platform = canonicalK8sPlatform(plat)
					tc.NodePlatformUnknown = false
					tc.FallbackPlatforms = nil
					expanded = append(expanded, tc)
				}
				continue
			}
			// Unresolvable or single-arch manifest missing config os/arch:
			// record honestly as unresolved rather than uploading under /unknown.
			// Because the actual image architecture could not be verified, suppress
			// fleet pruning so an earlier verified arch key (e.g. linux-arm64 on an
			// amd64 cluster) is never retired while the controller still exists.
			t.EvidenceLevel = "unresolved"
			if serr == nil {
				t.UnresolvedReason = "platform_unknown"
			} else {
				t.UnresolvedReason = unresolvedReasonForScanErr(serr)
			}
			t.Verifiable = false
			if !targeted {
				unverifiedPlatformPruneSuppress = true
			}
			if t.Platform == "" && len(t.FallbackPlatforms) == 1 {
				t.Platform = canonicalK8sPlatform(t.FallbackPlatforms[0])
				t.NodePlatformUnknown = false
			} else if t.Platform == "" {
				t.NodePlatformUnknown = true
			}
			t.FallbackPlatforms = nil
			expanded = append(expanded, t)
			continue
		}
		if len(t.FallbackPlatforms) > 0 {
			for _, plat := range t.FallbackPlatforms {
				tc := t
				tc.Platform = canonicalK8sPlatform(plat)
				tc.NodePlatformUnknown = false
				tc.FallbackPlatforms = nil
				expanded = append(expanded, tc)
			}
			continue
		}
		expanded = append(expanded, t)
	}
	selected = expanded

	// Detect mixed-arch workloads so display names disambiguate platforms cleanly.
	platsByWorkload := map[string]map[string]bool{}
	for _, t := range selected {
		k := t.Namespace + "\x00" + t.Workload + "\x00" + t.Container
		if platsByWorkload[k] == nil {
			platsByWorkload[k] = map[string]bool{}
		}
		if t.Platform != "" {
			platsByWorkload[k][t.Platform] = true
		}
	}

	// Stamp sequence: targeted uses --deploy-ts (or now); fleet stamps post-discovery now (or explicit --allow-fleet-deploy-ts).
	at := now().UTC().Truncate(time.Microsecond)
	seq := explicitSeq
	if seq <= 0 {
		seq = at.UnixMilli()
	}
	ingestMode := "fleet"
	changeReported := false
	if targeted {
		ingestMode = "targeted"
		changeReported = true
	}

	var (
		syncedCount      int
		unresolvedCount  int
		excludedCount    int
		failedCount      int
		partialDiscovery = !targeted && (discReport.Degraded || unverifiedPlatformPruneSuppress)
		platformDegraded bool
		activeKeys       []string
		targetReceipts   []TargetReceipt
		aggComponents    ReceiptComponents
		failCode         int
		failErrCode      string
		failErrMsg       string
		failRetryable    bool
	)
	recordK8sFailure := func(code int, errCode, msg string, retryable bool) {
		if failCode == 0 || code == ExitAuthFailure || code == ExitAuthzFailure || code == ExitPrivacyViolation || code == ExitConflict {
			failCode = code
			failErrCode = errCode
			failErrMsg = msg
			failRetryable = retryable
		}
	}
	activeKeySet := map[string]bool{}

	// Group selected targets by their final external_key BEFORE uploading
	// any target so split rollouts spanning regular vs. native-sidecar container
	// entries (which share the same external_key) never upload one digest before
	// detecting the conflict.
	type indexedTarget struct {
		idx int
		tgt k8s.Target
	}
	type k8sTargetGroup struct {
		extKey   string
		scopeKey string
		dispName string
		targets  []indexedTarget
	}
	var groupOrder []string
	groupsByKey := map[string]*k8sTargetGroup{}
	for i, tgt := range selected {
		wlKey := tgt.Namespace + "\x00" + tgt.Workload + "\x00" + tgt.Container
		mixedArch := len(platsByWorkload[wlKey]) > 1
		extKey, scopeKey, dispName := buildK8sTargetIdentity(rawClusterID, syncGroup, tgt, mixedArch, neutralLabels, neutralSalt)
		g, exists := groupsByKey[extKey]
		if !exists {
			g = &k8sTargetGroup{extKey: extKey, scopeKey: scopeKey, dispName: dispName}
			groupsByKey[extKey] = g
			groupOrder = append(groupOrder, extKey)
		}
		g.targets = append(g.targets, indexedTarget{idx: i, tgt: tgt})
	}

	if wait && !review && len(groupOrder) > 1 && verifyPlan.KeySelf != nil && verifyPlan.KeySelf.ScopeKind != "project" {
		return failK8s(ExitAuthzFailure, "forbidden", "multi-target k8s sync --wait requires a project-scoped API key", "", false)
	}

	if review && outputFmt != "json" {
		fmt.Fprintln(out, "Review only: nothing will be sent.")
	}

	for _, extKey := range groupOrder {
		g := groupsByKey[extKey]
		scopeKey := g.scopeKey
		dispName := g.dispName
		targetLabel := dispName
		if neutralLabels || ciMode {
			targetLabel = extKey
		}

		// Apply strict evidence-rank precedence per canonical external_key
		// (running > completed_pod > configured_digest > registry_verified > unresolved),
		// dropping weaker duplicate entries before rollout/digest inspection.
		maxRank := -1
		for _, it := range g.targets {
			if r := evidenceRank(it.tgt.EvidenceLevel); r > maxRank {
				maxRank = r
			}
		}
		evalTargets := make([]indexedTarget, 0, len(g.targets))
		for _, it := range g.targets {
			if evidenceRank(it.tgt.EvidenceLevel) == maxRank {
				evalTargets = append(evalTargets, it)
			}
		}
		anyRunning := maxRank == evidenceRank("running")

		// Inspect every target in the external_key group before any scan/upload.
		var (
			degradedGrp     bool
			nodeUnknownGrp  bool
			unverifiableGrp bool
			divergentGrp    bool
			first           = evalTargets[0]
			firstUnres      string
			distinctRefs    = map[string]bool{}
		)
		for _, it := range evalTargets {
			t := it.tgt
			if t.DegradedIdentity {
				degradedGrp = true
			}
			if t.NodePlatformUnknown && t.Platform == "" {
				nodeUnknownGrp = true
			}
			if len(t.DivergentDigests) > 1 {
				divergentGrp = true
			}
			if !t.Verifiable || t.ImageRef == "" {
				unverifiableGrp = true
				if firstUnres == "" && t.UnresolvedReason != "" {
					firstUnres = t.UnresolvedReason
				}
			} else {
				distinctRefs[t.ImageRef] = true
			}
		}
		if len(distinctRefs) > 1 {
			divergentGrp = true
		}

		tgt := first.tgt
		evLevel := tgt.EvidenceLevel
		if evLevel == "" || anyRunning {
			evLevel = "running"
		}
		isCronJob := tgt.IsCronJob || strings.HasPrefix(strings.ToLower(tgt.Workload), "cronjob/")

		// Never allow fleet --prune-missing to run when any target failed to
		// resolve a concrete platform (prevents /unknown keys from retiring
		// healthy arch-scoped sources).
		if !targeted && nodeUnknownGrp {
			partialDiscovery = true
			platformDegraded = true
		}

		submitUnresolved := func(reason string) {
			if !reportwire.ValidUnresolvedReason(reason) {
				reason = "unverifiable_image_id"
			}
			// Never upload an empty unresolved payload when --repo, --sbom, or --binary was requested,
			// so a partial combined claim is never misrepresented.
			if hasAppInput {
				partialDiscovery = true
				failedCount++
				msg := fmt.Sprintf("target image unresolved (%s); cannot submit combined inventory without a verified container image", reason)
				recordK8sFailure(ExitWorkloadUnavailable, "workload_unavailable", msg, false)
				targetReceipts = append(targetReceipts, TargetReceipt{Target: extKey, Status: "error", ErrorCode: "workload_unavailable", ErrorMessage: msg})
				if ciMode {
					fmt.Fprintf(errOut, "k8s sync: target image unresolved (%s); nothing sent\n", reason)
				} else {
					fmt.Fprintf(errOut, "k8s sync: %s unresolved (%s); cannot submit combined inventory without a verified container image\n", targetLabel, reason)
				}
				return
			}
			unresRunID := newRun()
			if explicitRunID != "" {
				if len(groupOrder) == 1 {
					unresRunID = explicitRunID
				} else {
					unresRunID = deriveTargetRunID(explicitRunID, extKey)
				}
			}
			hdr := ingestBody{
				ExternalKey:      extKey,
				SyncGroup:        syncGroup,
				ScopeKey:         scopeKey,
				Name:             dispName,
				WorkloadClass:    "k8s",
				CadenceMode:      "on_deploy",
				CoverageScope:    "os_only",
				IngestMode:       ingestMode,
				EvidenceLevel:    "unresolved",
				UnresolvedReason: reason,
				IsCronJob:        isCronJob,
				ChangeReported:   changeReported,
				Placement:        placement,
				Run:              unresRunID,
				Sequence:         seq,
				Collected:        at.Format(time.RFC3339Nano),
			}
			bodies, eerr := encodeIngestBodies(hdr, Projection{})
			if eerr != nil {
				partialDiscovery = true
				failedCount++
				code, ec, retryable := classifyExitCode(eerr)
				recordK8sFailure(code, ec, eerr.Error(), retryable)
				targetReceipts = append(targetReceipts, TargetReceipt{Target: extKey, RunID: unresRunID, Status: "error", ErrorCode: ec, ErrorMessage: eerr.Error(), Retryable: retryable})
				if !ciMode {
					fmt.Fprintf(errOut, "k8s sync: skipped %s (%v)\n", targetLabel, eerr)
				}
				return
			}
			if review {
				if outputFmt != "json" {
					renderIngestReview(out, targetLabel, hdr, Projection{}, bodies, full)
				}
				unresolvedCount++
				targetReceipts = append(targetReceipts, TargetReceipt{
					Target:   extKey,
					RunID:    unresRunID,
					Status:   "reviewed",
					Coverage: "os_only",
				})
				if !activeKeySet[extKey] {
					activeKeySet[extKey] = true
					activeKeys = append(activeKeys, extKey)
				}
				return
			}
			uploadErrMode := ingestErrFleet
			if targeted || explicitSeq > 0 {
				uploadErrMode = ingestErrTargeted
			}
			ingestStatus, perr := postIngestRunWithStatus(ctx, client, origin, apiKey, bodies, ciMode)
			if perr != nil {
				var se *ingestStatusError
				if !targeted && errors.As(perr, &se) && se.httpCode == http.StatusConflict && (se.status == "ignored" || se.status == "removed") {
					excludedCount++
					targetReceipts = append(targetReceipts, TargetReceipt{Target: extKey, RunID: unresRunID, Status: "excluded"})
					if !ciMode {
						fmt.Fprintf(out, "k8s sync: skipped excluded %s (%s)\n", targetLabel, describeIngestError(perr, uploadErrMode))
					}
					return
				}
				partialDiscovery = true
				failedCount++
				code, ec, retryable := classifyExitCode(perr)
				msg := describeIngestError(perr, uploadErrMode)
				recordK8sFailure(code, ec, msg, retryable)
				targetReceipts = append(targetReceipts, TargetReceipt{Target: extKey, RunID: unresRunID, Status: "error", ErrorCode: ec, ErrorMessage: msg, Retryable: retryable})
				if ciMode {
					fmt.Fprintf(errOut, "k8s sync: target upload failed: %s\n", msg)
				} else {
					fmt.Fprintf(errOut, "k8s sync: %s failed: %s\n", targetLabel, msg)
				}
				return
			}
			unresolvedCount++
			targetReceipts = append(targetReceipts, TargetReceipt{
				Target:       extKey,
				RunID:        unresRunID,
				Status:       "unresolved",
				IngestStatus: ingestStatus,
				Coverage:     "os_only",
			})
			if !activeKeySet[extKey] {
				activeKeySet[extKey] = true
				activeKeys = append(activeKeys, extKey)
			}
		}

		// Never mint replacement identities from degraded controller lookups or split rollouts.
		if degradedGrp {
			partialDiscovery = true
			failedCount++
			msg := "controller ownership lookup degraded; refusing fallback identity"
			recordK8sFailure(ExitIncompleteDiscovery, "incomplete_discovery", msg, false)
			targetReceipts = append(targetReceipts, TargetReceipt{Target: extKey, Status: "skipped", ErrorCode: "incomplete_discovery", ErrorMessage: msg})
			if !ciMode {
				fmt.Fprintf(errOut, "k8s sync: skipped %s (%s)\n", targetLabel, msg)
			}
			continue
		}
		if divergentGrp {
			partialDiscovery = true
			failedCount++
			msg := "rollout in progress: multiple digests on same target"
			recordK8sFailure(ExitWorkloadUnavailable, "workload_unavailable", msg, false)
			targetReceipts = append(targetReceipts, TargetReceipt{Target: extKey, Status: "skipped", ErrorCode: "workload_unavailable", ErrorMessage: msg})
			if !ciMode {
				fmt.Fprintf(errOut, "k8s sync: skipped %s (%s)\n", targetLabel, msg)
			}
			continue
		}
		if anyRunning && nodeUnknownGrp {
			partialDiscovery = true
			failedCount++
			msg := "node platform lookup unavailable; pass --platform for targeted sync"
			recordK8sFailure(ExitIncompleteDiscovery, "incomplete_discovery", msg, false)
			targetReceipts = append(targetReceipts, TargetReceipt{Target: extKey, Status: "skipped", ErrorCode: "incomplete_discovery", ErrorMessage: msg})
			if !ciMode {
				fmt.Fprintf(errOut, "k8s sync: skipped %s (%s)\n", targetLabel, msg)
			}
			continue
		}
		if evLevel == "unresolved" || unverifiableGrp {
			reason := tgt.UnresolvedReason
			if reason == "" {
				reason = firstUnres
			}
			if reason == "" {
				reason = "unverifiable_image_id"
			}
			submitUnresolved(reason)
			continue
		}

		var ociRes *container.Result
		var serr error
		if cached, ok := preScanned[first.idx]; ok {
			ociRes = cached
		} else {
			ociRes, serr = scanK8sTarget(ctx, tgt, cache)
		}
		if serr != nil {
			submitUnresolved(unresolvedReasonForScanErr(serr))
			continue
		}
		imgProj, perr := Project(ociRes.CycloneDX, "cyclonedx", Rules{Private: privatePatterns})
		if perr != nil {
			partialDiscovery = true
			failedCount++
			code, ec, retryable := classifyExitCode(perr)
			recordK8sFailure(code, ec, perr.Error(), retryable)
			targetReceipts = append(targetReceipts, TargetReceipt{Target: extKey, Status: "error", ErrorCode: ec, ErrorMessage: perr.Error(), Retryable: retryable})
			if !ciMode {
				fmt.Fprintf(errOut, "k8s sync: skipped %s (%v)\n", targetLabel, perr)
			}
			continue
		}
		parts := append([]Projection{imgProj}, extraParts...)
		merged := mergeIngestProjections(parts...)

		if !review {
			if herr := checkHeldPolicy(merged, keepLocalHeld, strictHeld, ciMode, syncedCount+unresolvedCount); herr != nil {
				return failK8s(ExitPrivacyViolation, "privacy_policy_violation", herr.Error(), receiptSafeErrorMessage(herr, ingestErrTargeted), false)
			}
		}

		runID := newRun()
		if explicitRunID != "" {
			if len(groupOrder) == 1 {
				runID = explicitRunID
			} else {
				runID = deriveTargetRunID(explicitRunID, extKey)
			}
		}

		hdr := ingestBody{
			ExternalKey:    extKey,
			SyncGroup:      syncGroup,
			ScopeKey:       scopeKey,
			Name:           dispName,
			WorkloadClass:  "k8s",
			CadenceMode:    "on_deploy",
			CoverageScope:  coverageScope,
			IngestMode:     ingestMode,
			EvidenceLevel:  evLevel,
			IsCronJob:      isCronJob,
			ChangeReported: changeReported,
			Placement:      placement,
			Run:            runID,
			Sequence:       seq,
			Collected:      at.Format(time.RFC3339Nano),
		}
		bodies, eerr := encodeIngestBodies(hdr, merged)
		if eerr != nil {
			partialDiscovery = true
			failedCount++
			code, ec, retryable := classifyExitCode(eerr)
			recordK8sFailure(code, ec, eerr.Error(), retryable)
			targetReceipts = append(targetReceipts, TargetReceipt{Target: extKey, Status: "error", RunID: runID, ErrorCode: ec, ErrorMessage: eerr.Error(), Retryable: retryable})
			if !ciMode {
				fmt.Fprintf(errOut, "k8s sync: skipped %s (%v)\n", targetLabel, eerr)
			}
			continue
		}

		compCounts := countReceiptComponents(merged)
		invDigest := computeInventoryDigest(merged.Rows)

		if review {
			if outputFmt != "json" {
				renderIngestReview(out, targetLabel, hdr, merged, bodies, full)
			}
			syncedCount++
			aggComponents.Total += compCounts.Total
			aggComponents.Application += compCounts.Application
			aggComponents.OperatingSystem += compCounts.OperatingSystem
			aggComponents.Omitted += compCounts.Omitted
			targetReceipts = append(targetReceipts, TargetReceipt{
				Target:          extKey,
				Status:          "reviewed",
				RunID:           runID,
				Components:      compCounts,
				Coverage:        coverageScope,
				InventoryDigest: invDigest,
			})
			if !activeKeySet[extKey] {
				activeKeySet[extKey] = true
				activeKeys = append(activeKeys, extKey)
			}
			continue
		}

		uploadErrMode := ingestErrFleet
		if targeted || explicitSeq > 0 {
			uploadErrMode = ingestErrTargeted
		}
		ingestStatus, perr := postIngestRunWithStatus(ctx, client, origin, apiKey, bodies, ciMode)
		if perr != nil {
			var se *ingestStatusError
			if !targeted && errors.As(perr, &se) && se.httpCode == http.StatusConflict && (se.status == "ignored" || se.status == "removed") {
				// Owner-excluded workload in fleet mode: expected no-op that does not
				// fail the sync or suppress pruning of unrelated deleted workloads.
				excludedCount++
				targetReceipts = append(targetReceipts, TargetReceipt{
					Target:    extKey,
					Status:    "excluded",
					RunID:     runID,
					ErrorCode: se.status,
				})
				if !ciMode && outputFmt != "json" {
					fmt.Fprintf(out, "k8s sync: skipped excluded %s (%s)\n", targetLabel, describeIngestError(perr, uploadErrMode))
				}
				continue
			}
			partialDiscovery = true
			failedCount++
			code, ec, retryable := classifyExitCode(perr)
			msg := describeIngestError(perr, uploadErrMode)
			recordK8sFailure(code, ec, msg, retryable)
			targetReceipts = append(targetReceipts, TargetReceipt{
				Target:          extKey,
				Status:          "error",
				RunID:           runID,
				Components:      compCounts,
				Coverage:        coverageScope,
				InventoryDigest: invDigest,
				Retryable:       retryable,
				ErrorCode:       ec,
				ErrorMessage:    msg,
			})
			if ciMode {
				fmt.Fprintf(errOut, "k8s sync: target upload failed: %s\n", msg)
			} else {
				fmt.Fprintf(errOut, "k8s sync: %s failed: %s\n", targetLabel, msg)
			}
			continue
		}
		syncedCount++
		aggComponents.Total += compCounts.Total
		aggComponents.Application += compCounts.Application
		aggComponents.OperatingSystem += compCounts.OperatingSystem
		aggComponents.Omitted += compCounts.Omitted
		targetReceipts = append(targetReceipts, TargetReceipt{
			Target:          extKey,
			Status:          "ok",
			IngestStatus:    ingestStatus,
			RunID:           runID,
			Components:      compCounts,
			Coverage:        coverageScope,
			InventoryDigest: invDigest,
		})
		if !activeKeySet[extKey] {
			activeKeySet[extKey] = true
			activeKeys = append(activeKeys, extKey)
		}
	}

	effectiveIncludeCronJobs := includeCronJobs
	if effectiveIncludeCronJobs && discReport.SkippedSuspendedCronJobs > 0 && !includeSuspended {
		// Suppress CronJob retirement when suspended CronJobs were skipped so
		// existing suspended controllers are never retired after 24h.
		effectiveIncludeCronJobs = false
		if pruneMissing && !review {
			fmt.Fprintf(errOut, "k8s sync: warning: CronJob pruning suppressed because %d suspended CronJob(s) were skipped (pass --include-suspended to include them)\n", discReport.SkippedSuspendedCronJobs)
		}
	}

	buildK8sReceipt := func(status string, exitCode int, errCode, errMsg string, retryable bool) Receipt {
		r := Receipt{
			Schema:       ReceiptSchemaVersion,
			Command:      "k8s sync",
			Status:       status,
			RunID:        explicitRunID,
			Sequence:     seq,
			Coverage:     coverageScope,
			Retryable:    retryable,
			ExitCode:     exitCode,
			ErrorCode:    errCode,
			ErrorMessage: errMsg,
			Targets:      targetReceipts,
		}
		if len(targetReceipts) == 1 {
			t0 := targetReceipts[0]
			r.Target = t0.Target
			if r.RunID == "" {
				r.RunID = t0.RunID
			}
			r.IngestStatus = t0.IngestStatus
			r.Components = t0.Components
			r.InventoryDigest = t0.InventoryDigest
			r.Verification = t0.Verification
			r.Claim = t0.Claim
		} else if syncedCount > 0 {
			c := aggComponents
			r.Components = &c
		}
		return r
	}

	if review {
		if outputFmt != "json" {
			if pruneMissing {
				pruneScope := ""
				if !allNamespaces {
					pruneScope = buildK8sScopeKey(rawClusterID, namespace, neutralLabels, neutralSalt)
				}
				fmt.Fprintf(out, "Prune preview: sync_group=%s scope_key=%q active_keys=%d include_cronjobs=%v partial=%v\n", syncGroup, pruneScope, len(activeKeys), effectiveIncludeCronJobs, partialDiscovery)
			}
			if unresolvedCount > 0 {
				fmt.Fprintf(out, "Reviewed %d target(s) (%d unresolved, %d skipped); nothing sent.\n", syncedCount, unresolvedCount, failedCount)
			} else {
				fmt.Fprintf(out, "Reviewed %d target(s) (%d skipped); nothing sent.\n", syncedCount, failedCount)
			}
		}
		return emitReceipt(out, errOut, outputFmt, receiptPath, buildK8sReceipt("reviewed", ExitSuccess, "", "", false))
	}

	// Authoritative fleet pruning (suppressed automatically on any partial discovery / upload failure).
	pruneFailed := false
	if pruneMissing {
		if partialDiscovery {
			fmt.Fprintln(errOut, "k8s sync: warning: --prune-missing suppressed because discovery or upload was partial")
		} else if len(activeKeys) == 0 && !allowEmptyPrune {
			fmt.Fprintln(errOut, "k8s sync: warning: --prune-missing skipped because 0 active workloads were found (pass --allow-empty-prune to confirm an empty scope)")
		} else {
			pruneScope := ""
			if !allNamespaces {
				pruneScope = buildK8sScopeKey(rawClusterID, namespace, neutralLabels, neutralSalt)
			}
			sort.Strings(activeKeys)
			pb := pruneBody{
				SyncGroup:          syncGroup,
				ScopeKey:           pruneScope,
				SyncSeq:            seq,
				ActiveExternalKeys: activeKeys,
				AllowEmptyPrune:    allowEmptyPrune,
				IncludeCronJobs:    effectiveIncludeCronJobs,
			}
			if perr := postIngestPrune(ctx, client, origin, apiKey, pb, ciMode); perr != nil {
				pruneFailed = true
				code, ec, retryable := classifyExitCode(perr)
				msg := describeIngestError(perr, ingestErrPrune)
				recordK8sFailure(code, ec, msg, retryable)
				fmt.Fprintf(errOut, "k8s sync: prune failed: %s\n", msg)
			}
		}
	}

	// Report incomplete fleet discovery counts (counts-only, zero workload
	// names) and fail non-zero even when --prune-missing is not set.
	if !targeted && discReport.Degraded {
		degradedMsg := fmt.Sprintf("discovery was incomplete (%d non-ready pod(s), %d empty imageID(s), %d controller lookup error(s), %d node lookup error(s))",
			discReport.SkippedNonReadyPods, discReport.SkippedEmptyImageIDs, discReport.ControllerLookupErrs, discReport.NodeLookupErrs)
		fmt.Fprintf(errOut, "k8s sync: %s\n", degradedMsg)
		recordK8sFailure(ExitIncompleteDiscovery, "incomplete_discovery", degradedMsg, false)
	}

	if outputFmt != "json" {
		if ciMode {
			if unresolvedCount > 0 {
				fmt.Fprintf(out, "k8s sync: synced %d target(s), %d unresolved, %d excluded, %d failed\n", syncedCount, unresolvedCount, excludedCount, failedCount)
			} else {
				fmt.Fprintf(out, "k8s sync: synced %d target(s), %d excluded, %d failed\n", syncedCount, excludedCount, failedCount)
			}
		} else {
			if unresolvedCount > 0 {
				fmt.Fprintf(out, "Synced %d Kubernetes target(s) (%d unresolved, %d excluded, %d failed, %d OCI image fetch(es)).\n", syncedCount, unresolvedCount, excludedCount, failedCount, cache.Fetches)
			} else {
				fmt.Fprintf(out, "Synced %d Kubernetes target(s) (%d excluded, %d failed, %d OCI image fetch(es)).\n", syncedCount, excludedCount, failedCount, cache.Fetches)
			}
		}
	}
	if failedCount > 0 || pruneFailed || (!targeted && (discReport.Degraded || platformDegraded)) {
		if failCode == 0 {
			if platformDegraded {
				failCode = ExitIncompleteDiscovery
				failErrCode = "incomplete_discovery"
			} else {
				failCode = ExitError
				failErrCode = "error"
			}
		}
		return emitReceipt(out, errOut, outputFmt, receiptPath, buildK8sReceipt("error", failCode, failErrCode, failErrMsg, failRetryable))
	}
	if wait && apiClient != nil {
		vcode, vec, vmsg, vretry := verifyTargetReceipts(ctx, "k8s sync", apiClient, verifyPlan, targetReceipts, VerifyOptions{
			Action:       strings.TrimSpace(verifyAction),
			Wait:         true,
			Timeout:      timeout,
			FailOn:       failOn,
			AllowPartial: allowPartial,
		}, errOut)
		if vcode != ExitSuccess {
			return emitReceipt(out, errOut, outputFmt, receiptPath, buildK8sReceipt("error", vcode, vec, vmsg, vretry))
		}
	}
	return emitReceipt(out, errOut, outputFmt, receiptPath, buildK8sReceipt("ok", ExitSuccess, "", "", false))
}

func verifyTargetReceipts(ctx context.Context, cmd string, apiClient *APIClient, plan VerifyPlan, targets []TargetReceipt, baseOpts VerifyOptions, errOut io.Writer) (int, string, string, bool) {
	var (
		failCode  = ExitSuccess
		failEC    string
		failMsg   string
		failRetry bool
	)
	timeout := baseOpts.Timeout
	if timeout <= 0 {
		timeout = 300 * time.Second
	}
	overallDeadline := baseOpts.Deadline
	if overallDeadline.IsZero() {
		overallDeadline = now().Add(timeout)
	}
	for i := range targets {
		t := &targets[i]
		if t.RunID == "" || (t.Status != "ok" && t.Status != "unresolved") {
			continue
		}
		vopts := baseOpts
		vopts.RunID = t.RunID
		vopts.ExternalKey = t.Target
		vopts.Deadline = overallDeadline
		outcome, err := ExecuteVerify(ctx, apiClient, plan, vopts)
		if err != nil {
			code, ec, retryable := classifyExitCode(err)
			msg := err.Error()
			fmt.Fprintf(errOut, "%s: verification failed for %s: %s\n", cmd, t.Target, msg)
			t.Status = "error"
			t.ErrorCode = ec
			t.ErrorMessage = msg
			t.Retryable = retryable
			if failCode == ExitSuccess || code == ExitVerificationFailed {
				failCode, failEC, failMsg, failRetry = code, ec, msg, retryable
			}
			continue
		}
		t.Verification = outcome.RunVerification
		t.Claim = outcome.Claim
		if outcome.Pending {
			fmt.Fprintf(errOut, "%s: %s; resume without re-uploading:\n  %s\n", cmd, outcome.Reason, outcome.ResumeCommand)
			t.Status = "error"
			t.ErrorCode = "verification_timeout"
			t.ErrorMessage = outcome.Reason
			t.Retryable = true
			if failCode == ExitSuccess {
				failCode, failEC, failMsg, failRetry = ExitRetryable, "verification_timeout", outcome.Reason, true
			}
			continue
		}
		if !outcome.Passed {
			fmt.Fprintf(errOut, "%s: verification failed for %s: %s\n", cmd, t.Target, outcome.Reason)
			t.Status = "error"
			t.ErrorCode = "verification_failed"
			t.ErrorMessage = outcome.Reason
			t.Retryable = false
			if failCode == ExitSuccess || outcome.ExitCode == ExitVerificationFailed {
				failCode, failEC, failMsg, failRetry = outcome.ExitCode, "verification_failed", outcome.Reason, false
			}
		}
	}
	return failCode, failEC, failMsg, failRetry
}

// PushMain implements `patkp push ...`.
func PushMain(ctx context.Context, args []string, out, errOut io.Writer, env Env) int {
	fs := flag.NewFlagSet("push", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		name          string
		imageRef      string
		platform      string
		repoDir       string
		maxDepth      int
		manifestFlags list
		excludeFlags  list
		sbomFile      string
		binaryFile    string
		deployTSRaw   string
		neutralLabels bool
		envName       string
		exposure      string
		privateFlags  list
		keepLocalHeld bool
		strictHeld    bool
		allowEmpty    bool
		review        bool
		full          bool
		ciMode        bool
		jsonFlag      bool
		outputRaw     string
		receiptPath   string
		runIDRaw      string
		wait          bool
		verifyAction  string
		timeout       time.Duration
		failOnFlags   list
		allowPartial  bool
		originURL     string
		apiURL        string
		alertURL      string
		caFile        string
	)
	fs.StringVar(&name, "name", "", "")
	fs.StringVar(&imageRef, "image", "", "")
	fs.StringVar(&platform, "platform", "", "")
	fs.StringVar(&repoDir, "repo", "", "")
	fs.IntVar(&maxDepth, "max-depth", 0, "")
	fs.Var(&manifestFlags, "manifest", "")
	fs.Var(&excludeFlags, "exclude", "")
	fs.StringVar(&sbomFile, "sbom", "", "")
	fs.StringVar(&binaryFile, "binary", "", "")
	fs.StringVar(&deployTSRaw, "deploy-ts", "", "")
	fs.BoolVar(&neutralLabels, "neutral-labels", false, "")
	fs.StringVar(&envName, "env", "", "")
	fs.StringVar(&exposure, "exposure", "", "")
	fs.Var(&privateFlags, "private", "")
	fs.BoolVar(&keepLocalHeld, "keep-local-held", false, "")
	fs.BoolVar(&strictHeld, "strict-held", false, "")
	fs.BoolVar(&allowEmpty, "allow-empty", false, "")
	fs.BoolVar(&review, "review", false, "")
	fs.BoolVar(&full, "full", false, "")
	fs.BoolVar(&ciMode, "ci", false, "")
	fs.BoolVar(&jsonFlag, "json", false, "")
	fs.StringVar(&outputRaw, "output", "text", "")
	fs.StringVar(&receiptPath, "receipt", "", "")
	fs.StringVar(&runIDRaw, "run-id", "", "")
	fs.BoolVar(&wait, "wait", false, "")
	fs.StringVar(&verifyAction, "verify-action", "", "")
	fs.DurationVar(&timeout, "timeout", 300*time.Second, "")
	fs.Var(&failOnFlags, "fail-on", "")
	fs.BoolVar(&allowPartial, "allow-partial", false, "")
	fs.StringVar(&originURL, "url", "", "")
	fs.StringVar(&apiURL, "api-url", "", "")
	fs.StringVar(&alertURL, "alert-url", "", "")
	fs.StringVar(&caFile, "ca", "", "")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writePushHelp(out)
			return ExitSuccess
		}
		if strings.Contains(err.Error(), "api-key") {
			fmt.Fprintln(errOut, "push: API keys are never accepted as CLI flags; set PATKP_API_KEY in the environment")
			return ExitInvalidArgs
		}
		fmt.Fprintf(errOut, "push: %v\n", usageError(errors.New("invalid flags; run 'patkp push --help'"), err, args))
		return ExitInvalidArgs
	}
	outputFmt, err := resolveJSONOutputFormat(jsonFlag, outputRaw)
	if err != nil {
		fmt.Fprintf(errOut, "push: %v\n", err)
		return ExitInvalidArgs
	}
	var (
		extKey        string
		runID         string
		seq           int64
		coverageScope string
		compCounts    *ReceiptComponents
		invDigest     string
	)
	failPush := func(code int, errCode, userMsg, receiptMsg string, retryable bool) int {
		if userMsg != "" {
			fmt.Fprintf(errOut, "push: %s\n", userMsg)
		}
		if receiptMsg == "" {
			receiptMsg = userMsg
		}
		return emitReceipt(out, errOut, outputFmt, receiptPath, Receipt{
			Schema:          ReceiptSchemaVersion,
			Command:         "push",
			Status:          "error",
			RunID:           runID,
			Sequence:        seq,
			Target:          extKey,
			Components:      compCounts,
			Coverage:        coverageScope,
			InventoryDigest: invDigest,
			Retryable:       retryable,
			ExitCode:        code,
			ErrorCode:       errCode,
			ErrorMessage:    receiptMsg,
		})
	}
	explicitRunID, err := validateRunID(runIDRaw)
	if err != nil {
		return failPush(ExitInvalidArgs, "invalid_args", err.Error(), "", false)
	}
	runID = explicitRunID
	if fs.NArg() > 0 {
		return failPush(ExitInvalidArgs, "invalid_args", "unexpected positional arguments; run 'patkp push --help'", "", false)
	}
	if review && ciMode {
		return failPush(ExitInvalidArgs, "invalid_args", "--review cannot be combined with --ci (run --review locally to inspect outgoing payloads)", "", false)
	}
	if full && !review {
		return failPush(ExitInvalidArgs, "invalid_args", "--full requires --review", "", false)
	}
	if wait && review {
		return failPush(ExitInvalidArgs, "invalid_args", "--wait cannot be combined with --review", "", false)
	}
	if !wait && (strings.TrimSpace(verifyAction) != "" || len(failOnFlags) > 0 || allowPartial) {
		return failPush(ExitInvalidArgs, "invalid_args", "--verify-action, --fail-on, and --allow-partial require --wait", "", false)
	}
	if wait && timeout <= 0 {
		return failPush(ExitInvalidArgs, "invalid_args", "--timeout must be a positive duration", "", false)
	}
	failOn, err := ParseFailOnValues(failOnFlags)
	if err != nil {
		return failPush(ExitInvalidArgs, "invalid_args", err.Error(), "", false)
	}
	maxDepthSet := false
	urlSet := false
	apiSet := false
	alertSet := false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "max-depth":
			maxDepthSet = true
		case "url":
			urlSet = true
		case "api-url":
			apiSet = true
		case "alert-url":
			alertSet = true
		}
	})
	if maxDepthSet && maxDepth <= 0 {
		return failPush(ExitInvalidArgs, "invalid_args", "--max-depth must be a positive integer", "", false)
	}
	if ciMode && !strictHeld {
		keepLocalHeld = true
	}

	hasImage := strings.TrimSpace(imageRef) != ""
	hasRepo := strings.TrimSpace(repoDir) != ""
	hasSBOM := strings.TrimSpace(sbomFile) != ""
	hasBinary := strings.TrimSpace(binaryFile) != ""
	if !hasImage && !hasRepo && !hasSBOM && !hasBinary {
		return failPush(ExitInvalidArgs, "invalid_args", "specify at least one of --image, --repo, --sbom, or --binary", "", false)
	}
	if !hasRepo && (maxDepthSet || len(manifestFlags) > 0 || len(excludeFlags) > 0) {
		return failPush(ExitInvalidArgs, "invalid_args", "--max-depth, --manifest, and --exclude require --repo", "", false)
	}
	var normManifests []string
	for _, m := range manifestFlags {
		clean, merr := normalizeManifestRelPath(m)
		if merr != nil {
			return failPush(ExitInvalidArgs, "invalid_args", merr.Error(), "", false)
		}
		normManifests = append(normManifests, clean)
	}
	var normExcludes []string
	for _, ex := range excludeFlags {
		clean, xerr := normalizeExcludeGlob(ex)
		if xerr != nil {
			return failPush(ExitInvalidArgs, "invalid_args", xerr.Error(), "", false)
		}
		normExcludes = append(normExcludes, clean)
	}
	repoOpts := repoProjectOptions{
		MaxDepth:  maxDepth,
		Manifests: normManifests,
		Excludes:  normExcludes,
	}

	neutralSalt, _ := lookupEnv(env, "PATKP_NEUTRAL_SALT")
	var dispName string
	extKey, dispName, err = buildPushIdentity(name, neutralLabels, neutralSalt)
	if err != nil {
		return failPush(ExitInvalidArgs, "invalid_args", err.Error(), "", false)
	}

	explicitSeq, err := parseDeployTS(deployTSRaw)
	if err != nil {
		return failPush(ExitInvalidArgs, "invalid_args", err.Error(), "", false)
	}
	origin, err := resolveOrigin(env, originURL, urlSet, "--url", "PATKP_INGEST_URL", defaultIngestOrigin)
	if err != nil {
		return failPush(ExitInvalidArgs, "invalid_args", err.Error(), "", false)
	}

	var (
		apiKey     string
		client     *http.Client
		apiClient  *APIClient
		verifyPlan VerifyPlan
	)
	if !review {
		apiKey, err = readIngestAPIKey(env)
		if err != nil {
			return failPush(ExitInvalidArgs, "invalid_args", err.Error(), "", false)
		}
		client, err = newIngestClient(caFile)
		if err != nil {
			return failPush(ExitInvalidArgs, "invalid_args", err.Error(), "", false)
		}
		if wait {
			resolvedAPI, aerr := resolveOrigin(env, apiURL, apiSet, "--api-url", "PATKP_API_URL", defaultAPIOrigin)
			if aerr != nil {
				return failPush(ExitInvalidArgs, "invalid_args", aerr.Error(), "", false)
			}
			resolvedAlert, lerr := resolveOrigin(env, alertURL, alertSet, "--alert-url", "PATKP_ALERT_URL", defaultAlertOrigin)
			if lerr != nil {
				return failPush(ExitInvalidArgs, "invalid_args", lerr.Error(), "", false)
			}
			apiClient, aerr = NewAPIClient(env, APIClientOptions{
				IngestOrigin: origin,
				APIOrigin:    resolvedAPI,
				AlertOrigin:  resolvedAlert,
				CAFile:       caFile,
			})
			if aerr != nil {
				code, ec, retryable := classifyExitCode(aerr)
				return failPush(code, ec, aerr.Error(), aerr.Error(), retryable)
			}
			verifyPlan, aerr = PreflightVerify(ctx, apiClient, VerifyOptions{
				Action:             strings.TrimSpace(verifyAction),
				Timeout:            timeout,
				FailOn:             failOn,
				AllowPartial:       allowPartial,
				RequireIngestWrite: true,
			})
			if aerr != nil {
				code, ec, retryable := classifyExitCode(aerr)
				return failPush(code, ec, aerr.Error(), aerr.Error(), retryable)
			}
		}
	}

	patkpCfgDir := repoDir
	if strings.TrimSpace(patkpCfgDir) == "" && hasSBOM {
		patkpCfgDir = "."
	}
	repoCfg, err := loadRepoPatkpConfig(patkpCfgDir)
	if err != nil {
		return failPush(ExitInvalidArgs, "invalid_args", err.Error(), "", false)
	}
	var privatePatterns []string
	privatePatterns = append(privatePatterns, repoCfg.PrivatePatterns...)
	for _, p := range privateFlags {
		clean, ok := normalizePrivatePattern(p)
		if !ok {
			return failPush(ExitInvalidArgs, "invalid_args", "invalid --private pattern", "", false)
		}
		privatePatterns = append(privatePatterns, clean)
	}
	if envName == "" {
		envName = repoCfg.Env
	}
	if exposure == "" {
		exposure = repoCfg.Exposure
	}

	var parts []Projection
	if hasImage {
		opts := containerOpts
		opts.Platform = strings.TrimSpace(platform)
		res, ierr := container.ScanOCIImage(ctx, strings.TrimSpace(imageRef), opts)
		if ierr != nil {
			cerr := classifyContainerErr(ierr)
			code, ec, retryable := classifyExitCode(cerr)
			return failPush(code, ec, describeIngestError(cerr, ingestErrTargeted), receiptSafeErrorMessage(cerr, ingestErrTargeted), retryable)
		}
		ip, perr := Project(res.CycloneDX, "cyclonedx", Rules{Private: privatePatterns})
		if perr != nil {
			code, ec, retryable := classifyExitCode(perr)
			return failPush(code, ec, perr.Error(), receiptSafeErrorMessage(perr, ingestErrTargeted), retryable)
		}
		parts = append(parts, ip)
	}
	if hasRepo {
		rp, rerr := projectRepoDirWithOptions(ctx, repoDir, privatePatterns, ciMode, !review && !allowEmpty, repoOpts)
		if rerr != nil {
			if errors.Is(rerr, errEmpty) {
				return failPush(ExitInvalidArgs, "empty_inventory", "repository SBOM lists no package of a covered ecosystem, as a failed generator's stub would; nothing sent (--allow-empty sends an empty inventory)", "", false)
			}
			code, ec, retryable := classifyExitCode(rerr)
			return failPush(code, ec, describeIngestError(rerr, ingestErrTargeted), receiptSafeErrorMessage(rerr, ingestErrTargeted), retryable)
		}
		if !review && rp.Packages == 0 && !allowEmpty {
			return failPush(ExitInvalidArgs, "empty_inventory", "--repo lists no package of a covered ecosystem; nothing sent (--allow-empty sends an empty inventory)", "", false)
		}
		parts = append(parts, rp)
	}
	if hasSBOM {
		sp, serr := projectSBOMFile(ctx, sbomFile, repoDir, privatePatterns, ciMode)
		if serr != nil {
			code, ec, retryable := classifyExitCode(serr)
			return failPush(code, ec, describeIngestError(serr, ingestErrTargeted), receiptSafeErrorMessage(serr, ingestErrTargeted), retryable)
		}
		if !review && sp.Packages == 0 && !allowEmpty {
			return failPush(ExitInvalidArgs, "empty_inventory", "--sbom lists no package of a covered ecosystem, as a failed generator's stub would; nothing sent (--allow-empty sends an empty inventory)", "", false)
		}
		parts = append(parts, sp)
	}
	if hasBinary {
		bp, berr := projectBinaryFile(ctx, binaryFile, repoDir, privatePatterns, ciMode)
		if berr != nil {
			code, ec, retryable := classifyExitCode(berr)
			return failPush(code, ec, describeIngestError(berr, ingestErrTargeted), receiptSafeErrorMessage(berr, ingestErrTargeted), retryable)
		}
		if !review && bp.Packages == 0 && !allowEmpty {
			return failPush(ExitInvalidArgs, "empty_inventory", "--binary lists no package of a covered ecosystem; nothing sent (--allow-empty sends an empty inventory)", "", false)
		}
		parts = append(parts, bp)
	}
	merged := mergeIngestProjections(parts...)
	compCounts = countReceiptComponents(merged)
	invDigest = computeInventoryDigest(merged.Rows)

	var workloadClass, covers string
	switch {
	case hasImage && (hasRepo || hasSBOM || hasBinary):
		coverageScope = "combined"
		workloadClass = "repo"
		covers = "image"
	case hasImage:
		coverageScope = "os_only"
		workloadClass = "host"
		covers = "image"
	default:
		coverageScope = "app_only"
		workloadClass = "repo"
		switch {
		case hasBinary && !hasRepo && !hasSBOM:
			covers = "binary"
		case hasRepo:
			covers = "requirement"
		case hasBinary:
			covers = "binary"
		default:
			covers = "other"
		}
	}

	if !review {
		if merged.Packages == 0 && !allowEmpty {
			return failPush(ExitInvalidArgs, "empty_inventory", "input lists no package of a covered ecosystem, as a failed generator's stub would; nothing sent (--allow-empty sends an empty inventory)", "", false)
		}
		if herr := checkHeldPolicy(merged, keepLocalHeld, strictHeld, ciMode, 0); herr != nil {
			return failPush(ExitPrivacyViolation, "privacy_policy_violation", herr.Error(), receiptSafeErrorMessage(herr, ingestErrTargeted), false)
		}
	}

	placement, err := buildIngestPlacement(envName, exposure, covers)
	if err != nil {
		return failPush(ExitInvalidArgs, "invalid_args", err.Error(), "", false)
	}

	at := now().UTC().Truncate(time.Microsecond)
	seq = explicitSeq
	if seq <= 0 {
		seq = at.UnixMilli()
	}
	if runID == "" {
		runID = newRun()
	}
	hdr := ingestBody{
		ExternalKey:    extKey,
		Name:           dispName,
		WorkloadClass:  workloadClass,
		CadenceMode:    "on_deploy",
		CoverageScope:  coverageScope,
		IngestMode:     "targeted",
		ChangeReported: true,
		Placement:      placement,
		Run:            runID,
		Sequence:       seq,
		Collected:      at.Format(time.RFC3339Nano),
	}
	bodies, err := encodeIngestBodies(hdr, merged)
	if err != nil {
		code, ec, retryable := classifyExitCode(err)
		return failPush(code, ec, err.Error(), "", retryable)
	}

	if review {
		if outputFmt != "json" {
			fmt.Fprintln(out, "Review only: nothing will be sent.")
			label := dispName
			if neutralLabels {
				label = extKey
			}
			renderIngestReview(out, label, hdr, merged, bodies, full)
		}
		return emitReceipt(out, errOut, outputFmt, receiptPath, Receipt{
			Schema:          ReceiptSchemaVersion,
			Command:         "push",
			Status:          "reviewed",
			RunID:           runID,
			Sequence:        seq,
			Target:          extKey,
			Components:      compCounts,
			Coverage:        coverageScope,
			InventoryDigest: invDigest,
			Retryable:       false,
			ExitCode:        ExitSuccess,
		})
	}

	ingestStatus, err := postIngestRunWithStatus(ctx, client, origin, apiKey, bodies, ciMode)
	if err != nil {
		code, ec, retryable := classifyExitCode(err)
		return failPush(code, ec, describeIngestError(err, ingestErrTargeted), receiptSafeErrorMessage(err, ingestErrTargeted), retryable)
	}
	if outputFmt != "json" {
		if ciMode {
			fmt.Fprintf(out, "push: uploaded %d package(s) (%d omitted)\n", len(merged.Rows), merged.Omitted)
		} else {
			label := dispName
			if neutralLabels {
				label = extKey
			}
			fmt.Fprintf(out, "Uploaded %d package(s) (%d omitted) for %s.\n", len(merged.Rows), merged.Omitted, label)
		}
		for _, r := range merged.Rows {
			if r.Ecosystem == "golang" && r.Name == "stdlib" && r.Version == "" {
				if r.Declared != "" {
					fmt.Fprintf(out, "  note: go.mod declares minimum Go %s (not observed runtime); pass --binary <path> for exact Go stdlib & linked modules\n", r.Declared)
				} else {
					fmt.Fprintf(out, "  note: Go stdlib version unknown from go.mod; pass --binary <path> for exact runtime version\n")
				}
				break
			}
		}
	}
	rec := Receipt{
		Schema:          ReceiptSchemaVersion,
		Command:         "push",
		Status:          "ok",
		IngestStatus:    ingestStatus,
		RunID:           runID,
		Sequence:        seq,
		Target:          extKey,
		Components:      compCounts,
		Coverage:        coverageScope,
		InventoryDigest: invDigest,
		Retryable:       false,
		ExitCode:        ExitSuccess,
	}
	if wait && apiClient != nil {
		outcome, verr := ExecuteVerify(ctx, apiClient, verifyPlan, VerifyOptions{
			RunID:        runID,
			ExternalKey:  extKey,
			Action:       strings.TrimSpace(verifyAction),
			Wait:         true,
			Timeout:      timeout,
			FailOn:       failOn,
			AllowPartial: allowPartial,
		})
		if verr != nil {
			code, ec, retryable := classifyExitCode(verr)
			msg := verr.Error()
			fmt.Fprintf(errOut, "push: verification failed: %s\n", msg)
			rec.Status = "error"
			rec.ExitCode = code
			rec.ErrorCode = ec
			rec.ErrorMessage = msg
			rec.Retryable = retryable
			return emitReceipt(out, errOut, outputFmt, receiptPath, rec)
		}
		rec.Verification = outcome.RunVerification
		rec.Claim = outcome.Claim
		if outcome.Pending {
			fmt.Fprintf(errOut, "push: %s; resume without re-uploading:\n  %s\n", outcome.Reason, outcome.ResumeCommand)
			rec.Status = "error"
			rec.ExitCode = ExitRetryable
			rec.ErrorCode = "verification_timeout"
			rec.ErrorMessage = outcome.Reason
			rec.Retryable = true
			return emitReceipt(out, errOut, outputFmt, receiptPath, rec)
		}
		if !outcome.Passed {
			fmt.Fprintf(errOut, "push: verification failed: %s\n", outcome.Reason)
			rec.Status = "error"
			rec.ExitCode = outcome.ExitCode
			rec.ErrorCode = "verification_failed"
			rec.ErrorMessage = outcome.Reason
			rec.Retryable = false
			return emitReceipt(out, errOut, outputFmt, receiptPath, rec)
		}
		if outputFmt != "json" {
			if outcome.RunVerification != nil {
				fmt.Fprintf(out, "Verification: verdict=%s (urgent=%d, open=%d)\n",
					outcome.RunVerification.Verdict, outcome.RunVerification.Summary.Urgent, outcome.RunVerification.Summary.Open)
			} else if outcome.Claim != nil && outcome.Claim.Summary != nil {
				fmt.Fprintf(out, "Verification: state=%s (urgent=%d, open=%d)\n",
					outcome.Claim.State, outcome.Claim.Summary.Urgent, outcome.Claim.Summary.Open)
			}
		}
	}
	return emitReceipt(out, errOut, outputFmt, receiptPath, rec)
}

func writePushHelp(w io.Writer) {
	fmt.Fprint(w, `patkp push - push a repo, OCI image, Go binary, or SBOM inventory from CI using PATKP_API_KEY

Usage:
  patkp push --name LABEL [--image REF] [--platform OS/ARCH] [--repo DIR] [--sbom FILE] [--binary FILE] [--deploy-ts MS|RFC3339] [--ci]

Environment:
  PATKP_API_KEY         Project or source API key (pk_api_...); fallback: PATCHKEEP_API_KEY
  PATKP_NEUTRAL_SALT    Optional HMAC key for --neutral-labels

Flags:
  --name LABEL            Stable service or deployment name (required)
  --image REF             Remote OCI image reference to scan (e.g. ghcr.io/org/app@sha256:...)
  --platform OS/ARCH      Target OCI image platform (e.g. linux/amd64)
  --repo DIR              Local repository directory to scan for lockfiles
  --max-depth N           Maximum directory depth for non-Git --repo walk (default 16)
  --manifest PATH         Explicit manifest path relative to --repo, bypassing full-tree walk (repeatable)
  --exclude GLOB          Path glob relative to --repo to skip during discovery (repeatable)
  --sbom FILE             CycloneDX or SPDX JSON SBOM file
  --binary FILE           Compiled Go binary (extracts exact Go stdlib version and linked modules)
  --deploy-ts MS|RFC3339  Deploy-start timestamp in Unix ms or RFC3339
  --neutral-labels        Deterministically hash source key and display name client-side
  --env VALUE             Placement environment (production, staging, development, build, other)
  --exposure VALUE        Placement exposure (internet, internal, isolated, unknown)
  --private PATTERN       Private package pattern to hold locally (repeatable)
  --keep-local-held       Keep unrecognized/private packages local (default true under --ci)
  --strict-held           Refuse upload if any private/unrecognized package is held locally
  --allow-empty           Allow sending an empty inventory
  --review                Preview locally without sending (refused with --ci)
  --full                  With --review, print outgoing JSON payloads byte-for-byte
  --ci                    CI mode: counts-only logs and bounded retries
  --output FORMAT         Output format: text or json (default text)
  --json                  Shorthand for --output json
  --receipt FILE          Atomically write a machine-readable JSON receipt (mode 0600)
  --run-id UUID           Explicit run UUID for idempotent retries
  --wait                  Wait for PatchKeep evaluation and verify outcome after upload
  --verify-action REF     Verify closure of a specific action reference (requires --wait)
  --timeout DURATION      Maximum wait duration when --wait is set (default 300s)
  --fail-on LIST          With --wait, fail (exit 10) on: urgent, exploited, malware, open, regression, unverified
  --allow-partial         With --wait, accept partial evaluation coverage without failing
  --url ORIGIN            Inbound HTTPS origin (default https://inbound.patkp.com)
  --api-url ORIGIN        Agent API HTTPS origin for --wait (default https://api.patkp.com)
  --alert-url ORIGIN      Alert summary HTTPS origin fallback for --wait (default https://alert.patkp.com)
  --ca FILE               Optional PEM CA bundle
`+exitCodesHelpText)
}

// TimestampMain implements `patkp timestamp`.
func TimestampMain(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("timestamp", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writeTimestampHelp(out)
			return 0
		}
		fmt.Fprintf(errOut, "timestamp: %v\n", usageError(errors.New("invalid flags; run 'patkp timestamp --help'"), err, args))
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(errOut, "timestamp: unexpected positional arguments; run 'patkp timestamp --help'")
		return 2
	}
	fmt.Fprintf(out, "%d\n", now().UTC().UnixMilli())
	return 0
}

func writeTimestampHelp(w io.Writer) {
	fmt.Fprint(w, `patkp timestamp - print the current UTC Unix timestamp in milliseconds

Usage:
  patkp timestamp

Prints the current UTC time as Unix milliseconds followed by a newline, suitable
for passing to --deploy-ts on 'patkp push' and 'patkp k8s sync'.
`)
}
