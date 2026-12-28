package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/PatchKeep/collectors/internal/container"
	"github.com/PatchKeep/collectors/internal/k8s"
	"github.com/PatchKeep/collectors/internal/reportwire"
)

const (
	maxK8sManifestBytes     = 1 << 20 // 1 MiB
	defaultBatchConcurrency = 4
	maxBatchConcurrency     = 16
)

// projectRepoForManifest is overridable in tests to assert exact repo parse counts.
var projectRepoForManifest = projectRepoDirWithOptions

// evidenceCounts summarizes synced targets into the three operator-facing buckets:
// running, scheduled (completed_pod + configured_digest + registry_verified), and unresolved.
type evidenceCounts struct {
	running    int
	scheduled  int
	unresolved int
}

func (e *evidenceCounts) add(level string) {
	switch level {
	case "", "running":
		e.running++
	case "completed_pod", "configured_digest", "registry_verified":
		e.scheduled++
	case "unresolved":
		e.unresolved++
	}
}

// k8sSyncManifest represents a batch multi-target `patkp k8s sync --manifest` file.
type k8sSyncManifest struct {
	Version int                 `json:"version"`
	Sources []k8sManifestSource `json:"sources,omitempty"`
	Targets []k8sManifestTarget `json:"targets"`
}

type k8sManifestSource struct {
	ID     string `json:"id"`
	Repo   string `json:"repo,omitempty"`
	Binary string `json:"binary,omitempty"`
	SBOM   string `json:"sbom,omitempty"`
}

type k8sManifestTarget struct {
	Namespace string `json:"namespace"`
	Workload  string `json:"workload"`
	Container string `json:"container,omitempty"`
	Platform  string `json:"platform,omitempty"`
	Source    string `json:"source,omitempty"`
	Env       string `json:"env,omitempty"`
	Exposure  string `json:"exposure,omitempty"`
}

func loadK8sSyncManifest(path string) (k8sSyncManifest, string, error) {
	clean := strings.TrimSpace(path)
	if clean == "" {
		return k8sSyncManifest{}, "", errors.New("--manifest requires a file path")
	}
	info, err := os.Stat(clean)
	if err != nil {
		if os.IsNotExist(err) {
			return k8sSyncManifest{}, "", errors.New("--manifest file not found")
		}
		return k8sSyncManifest{}, "", errors.New("--manifest file unreadable")
	}
	if !info.Mode().IsRegular() {
		return k8sSyncManifest{}, "", errors.New("--manifest path must be a regular file")
	}
	if info.Size() > maxK8sManifestBytes {
		return k8sSyncManifest{}, "", errors.New("--manifest file exceeds 1 MiB limit")
	}
	data, err := os.ReadFile(clean)
	if err != nil {
		return k8sSyncManifest{}, "", errors.New("--manifest file unreadable")
	}
	m, err := parseK8sSyncManifest(data)
	if err != nil {
		return k8sSyncManifest{}, "", err
	}
	absPath, err := filepath.Abs(clean)
	if err != nil {
		absPath = clean
	}
	return m, filepath.Dir(absPath), nil
}

// parseK8sSyncManifest parses both JSON and the documented YAML subset using
// Go stdlib only, rejecting unknown keys, missing version: 1, duplicate source
// IDs, unknown source references, and malformed target definitions.
func parseK8sSyncManifest(data []byte) (k8sSyncManifest, error) {
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return k8sSyncManifest{}, errors.New("manifest file is empty")
	}

	var m k8sSyncManifest
	var err error
	if trimmed[0] == '{' {
		m, err = parseK8sSyncManifestJSON(trimmed)
	} else {
		m, err = parseK8sSyncManifestYAML(string(data))
	}
	if err != nil {
		return k8sSyncManifest{}, err
	}
	if err := validateK8sSyncManifest(&m); err != nil {
		return k8sSyncManifest{}, err
	}
	return m, nil
}

func parseK8sSyncManifestJSON(data []byte) (k8sSyncManifest, error) {
	var m k8sSyncManifest
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		if rawField, ok := strings.CutPrefix(err.Error(), "json: unknown field "); ok {
			return k8sSyncManifest{}, fmt.Errorf("manifest: unknown property %q", sanitizeJSONFieldName(rawField))
		}
		return k8sSyncManifest{}, fmt.Errorf("manifest: invalid JSON (%v)", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return k8sSyncManifest{}, errors.New("manifest: unexpected trailing data after JSON object")
	}
	return m, nil
}

// stripManifestYAMLComment removes an unquoted # comment from a YAML line.
func stripManifestYAMLComment(s string) string {
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if inDouble {
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		switch c {
		case '"':
			inDouble = true
		case '\'':
			inSingle = true
		case '#':
			if i == 0 || s[i-1] == ' ' || s[i-1] == '\t' {
				return strings.TrimRight(s[:i], " \t")
			}
		}
	}
	return strings.TrimRight(s, " \t")
}

func parseYAMLScalar(raw string, lineNo int) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if strings.HasPrefix(s, `"`) {
		if !strings.HasSuffix(s, `"`) || len(s) < 2 {
			return "", fmt.Errorf("manifest line %d: unterminated double-quoted string", lineNo)
		}
		u, err := strconv.Unquote(s)
		if err != nil {
			return "", fmt.Errorf("manifest line %d: invalid double-quoted string", lineNo)
		}
		return u, nil
	}
	if strings.HasPrefix(s, `'`) {
		if !strings.HasSuffix(s, `'`) || len(s) < 2 {
			return "", fmt.Errorf("manifest line %d: unterminated single-quoted string", lineNo)
		}
		inner := s[1 : len(s)-1]
		return strings.ReplaceAll(inner, "''", "'"), nil
	}
	if strings.HasPrefix(s, "[") || strings.HasPrefix(s, "{") {
		return "", fmt.Errorf("manifest line %d: unexpected inline collection value %q", lineNo, s)
	}
	return s, nil
}

func splitYAMLKeyValue(s string, lineNo int) (string, string, error) {
	colon := strings.IndexByte(s, ':')
	if colon <= 0 {
		return "", "", fmt.Errorf("manifest line %d: expected 'key: value'", lineNo)
	}
	if colon+1 < len(s) && s[colon+1] != ' ' && s[colon+1] != '\t' {
		return "", "", fmt.Errorf("manifest line %d: expected space after ':'", lineNo)
	}
	key := strings.TrimSpace(s[:colon])
	val := ""
	if colon+1 < len(s) {
		val = strings.TrimSpace(s[colon+1:])
	}
	if key == "" {
		return "", "", fmt.Errorf("manifest line %d: empty key", lineNo)
	}
	return key, val, nil
}

func parseK8sSyncManifestYAML(raw string) (k8sSyncManifest, error) {
	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")

	var (
		m              k8sSyncManifest
		section        string // "", "sources", "targets"
		topSeen        = map[string]bool{}
		curItemKeys    map[string]bool
		itemDashIndent = -1
		inItem         bool
	)

	applyField := func(key, rawVal string, lineNo int) error {
		if curItemKeys[key] {
			return fmt.Errorf("manifest line %d: duplicate key %q in %s item", lineNo, key, section)
		}
		curItemKeys[key] = true
		val, err := parseYAMLScalar(rawVal, lineNo)
		if err != nil {
			return err
		}
		switch section {
		case "sources":
			cur := &m.Sources[len(m.Sources)-1]
			switch key {
			case "id":
				cur.ID = val
			case "repo":
				cur.Repo = val
			case "binary":
				cur.Binary = val
			case "sbom":
				cur.SBOM = val
			default:
				return fmt.Errorf("manifest line %d: unknown source key %q (allowed: id, repo, binary, sbom)", lineNo, key)
			}
		case "targets":
			cur := &m.Targets[len(m.Targets)-1]
			switch key {
			case "namespace":
				cur.Namespace = val
			case "workload":
				cur.Workload = val
			case "container":
				cur.Container = val
			case "platform":
				cur.Platform = val
			case "source":
				cur.Source = val
			case "env":
				cur.Env = val
			case "exposure":
				cur.Exposure = val
			default:
				return fmt.Errorf("manifest line %d: unknown target key %q (allowed: namespace, workload, container, platform, source, env, exposure)", lineNo, key)
			}
		default:
			return fmt.Errorf("manifest line %d: unexpected mapping outside sources/targets", lineNo)
		}
		return nil
	}

	for idx, line := range lines {
		lineNo := idx + 1
		indent := 0
		for indent < len(line) {
			if line[indent] == ' ' {
				indent++
			} else if line[indent] == '\t' {
				return k8sSyncManifest{}, fmt.Errorf("manifest line %d: tabs are not allowed for indentation", lineNo)
			} else {
				break
			}
		}
		cleaned := stripManifestYAMLComment(line[indent:])
		if cleaned == "" {
			continue
		}
		if indent == 0 && (cleaned == "---" || cleaned == "...") {
			continue
		}

		if indent == 0 && !strings.HasPrefix(cleaned, "-") {
			key, val, err := splitYAMLKeyValue(cleaned, lineNo)
			if err != nil {
				return k8sSyncManifest{}, err
			}
			if topSeen[key] {
				return k8sSyncManifest{}, fmt.Errorf("manifest line %d: duplicate top-level key %q", lineNo, key)
			}
			topSeen[key] = true
			inItem = false
			curItemKeys = nil
			itemDashIndent = -1
			switch key {
			case "version":
				vStr, err := parseYAMLScalar(val, lineNo)
				if err != nil {
					return k8sSyncManifest{}, err
				}
				v, err := strconv.Atoi(vStr)
				if err != nil {
					return k8sSyncManifest{}, fmt.Errorf("manifest line %d: version must be integer 1", lineNo)
				}
				m.Version = v
				section = ""
			case "sources":
				if val == "[]" {
					section = ""
				} else if val != "" {
					return k8sSyncManifest{}, fmt.Errorf("manifest line %d: sources must be a list", lineNo)
				} else {
					section = "sources"
				}
			case "targets":
				if val == "[]" {
					section = ""
				} else if val != "" {
					return k8sSyncManifest{}, fmt.Errorf("manifest line %d: targets must be a list", lineNo)
				} else {
					section = "targets"
				}
			default:
				return k8sSyncManifest{}, fmt.Errorf("manifest line %d: unknown top-level key %q (allowed: version, sources, targets)", lineNo, key)
			}
			continue
		}

		if section != "sources" && section != "targets" {
			return k8sSyncManifest{}, fmt.Errorf("manifest line %d: unexpected indented content outside sources/targets", lineNo)
		}

		if cleaned == "-" || strings.HasPrefix(cleaned, "- ") {
			if section == "sources" {
				m.Sources = append(m.Sources, k8sManifestSource{})
			} else {
				m.Targets = append(m.Targets, k8sManifestTarget{})
			}
			inItem = true
			itemDashIndent = indent
			curItemKeys = map[string]bool{}
			rest := strings.TrimSpace(strings.TrimPrefix(cleaned, "-"))
			if rest != "" {
				key, val, err := splitYAMLKeyValue(rest, lineNo)
				if err != nil {
					return k8sSyncManifest{}, err
				}
				if err := applyField(key, val, lineNo); err != nil {
					return k8sSyncManifest{}, err
				}
			}
			continue
		}

		if !inItem || indent <= itemDashIndent {
			return k8sSyncManifest{}, fmt.Errorf("manifest line %d: expected list item starting with '- '", lineNo)
		}
		key, val, err := splitYAMLKeyValue(cleaned, lineNo)
		if err != nil {
			return k8sSyncManifest{}, err
		}
		if err := applyField(key, val, lineNo); err != nil {
			return k8sSyncManifest{}, err
		}
	}

	return m, nil
}

func validateK8sSyncManifest(m *k8sSyncManifest) error {
	if m.Version != 1 {
		return errors.New("manifest: version must be 1")
	}
	sourceIDs := map[string]bool{}
	for i := range m.Sources {
		s := &m.Sources[i]
		s.ID = strings.TrimSpace(s.ID)
		s.Repo = strings.TrimSpace(s.Repo)
		s.Binary = strings.TrimSpace(s.Binary)
		s.SBOM = strings.TrimSpace(s.SBOM)
		if s.ID == "" || hasASCIIControlChars(s.ID) {
			return fmt.Errorf("manifest: sources[%d] requires a non-empty id", i)
		}
		if sourceIDs[s.ID] {
			return fmt.Errorf("manifest: duplicate source id %q", s.ID)
		}
		sourceIDs[s.ID] = true
		if s.Repo == "" && s.Binary == "" && s.SBOM == "" {
			return fmt.Errorf("manifest: source %q must specify at least one of repo, binary, or sbom", s.ID)
		}
	}
	if len(m.Targets) == 0 {
		return errors.New("manifest: targets must contain at least one entry")
	}
	for i := range m.Targets {
		t := &m.Targets[i]
		t.Namespace = strings.TrimSpace(t.Namespace)
		t.Workload = strings.TrimSpace(t.Workload)
		t.Container = strings.TrimSpace(t.Container)
		t.Platform = strings.ToLower(strings.TrimSpace(t.Platform))
		t.Source = strings.TrimSpace(t.Source)
		t.Env = strings.TrimSpace(t.Env)
		t.Exposure = strings.TrimSpace(t.Exposure)
		if t.Namespace == "" || hasASCIIControlChars(t.Namespace) || strings.HasPrefix(t.Namespace, "-") {
			return fmt.Errorf("manifest: targets[%d] requires a valid namespace", i)
		}
		kind, wlName, ok := strings.Cut(t.Workload, "/")
		if !ok || strings.TrimSpace(kind) == "" || strings.TrimSpace(wlName) == "" || hasASCIIControlChars(t.Workload) {
			return fmt.Errorf("manifest: targets[%d] workload must be in KIND/NAME format", i)
		}
		if t.Container != "" && hasASCIIControlChars(t.Container) {
			return fmt.Errorf("manifest: targets[%d] has invalid container name", i)
		}
		if t.Platform != "" && !validK8sPlatformFlag(t.Platform) {
			return fmt.Errorf("manifest: targets[%d] has invalid platform %q (expected os/arch)", i, t.Platform)
		}
		if t.Source != "" && !sourceIDs[t.Source] {
			return fmt.Errorf("manifest: targets[%d] references unknown source %q", i, t.Source)
		}
		if t.Env != "" && !slices.Contains(reportwire.Envs, t.Env) {
			return fmt.Errorf("manifest: targets[%d] has invalid env %q (allowed: %s)", i, t.Env, strings.Join(reportwire.Envs, ", "))
		}
		if t.Exposure != "" && !slices.Contains(reportwire.Exposures, t.Exposure) {
			return fmt.Errorf("manifest: targets[%d] has invalid exposure %q (allowed: %s)", i, t.Exposure, strings.Join(reportwire.Exposures, ", "))
		}
	}
	return nil
}

func resolveManifestPath(baseDir, raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || filepath.IsAbs(s) {
		return s
	}
	return filepath.Join(baseDir, s)
}

type k8sBatchConfig struct {
	manifestPath        string
	kubeCtx             string
	platform            string
	clusterID           string
	explicitSeq         int64
	neutralLabels       bool
	envName             string
	exposure            string
	privatePatterns     []string
	keepLocalHeld       bool
	strictHeld          bool
	allowEmpty          bool
	review              bool
	full                bool
	ciMode              bool
	outputFmt           string
	receiptPath         string
	explicitRunID       string
	origin              string
	apiKey              string
	client              *http.Client
	resolveTemplateTags bool
	concurrency         int
	wait                bool
	verifyAction        string
	timeout             time.Duration
	failOn              FailOnSet
	allowPartial        bool
	apiClient           *APIClient
	verifyPlan          VerifyPlan
}

type cachedManifestSource struct {
	proj            Projection
	cfg             repoPatkpConfig
	privatePatterns []string
	err             error
}

type manifestTargetResult struct {
	targetIdx      int
	label          string
	uploaded       int
	evCounts       evidenceCounts
	failed         bool
	failCode       int
	failErrCode    string
	failErrMsg     string
	failRetryable  bool
	errMsg         string
	reviewOutput   string
	targetReceipts []TargetReceipt
	aggComponents  ReceiptComponents
}

func runK8sSyncManifest(ctx context.Context, cfg k8sBatchConfig, out, errOut io.Writer, env Env) int {
	failBatch := func(code int, errCode, userMsg, receiptMsg string, retryable bool) int {
		if userMsg != "" {
			fmt.Fprintf(errOut, "k8s sync: %s\n", userMsg)
		}
		if receiptMsg == "" {
			receiptMsg = userMsg
		}
		return emitReceipt(out, errOut, cfg.outputFmt, cfg.receiptPath, Receipt{
			Schema:       ReceiptSchemaVersion,
			Command:      "k8s sync",
			Status:       "error",
			RunID:        cfg.explicitRunID,
			Retryable:    retryable,
			ExitCode:     code,
			ErrorCode:    errCode,
			ErrorMessage: receiptMsg,
		})
	}

	manifest, baseDir, err := loadK8sSyncManifest(cfg.manifestPath)
	if err != nil {
		return failBatch(ExitInvalidArgs, "invalid_args", err.Error(), err.Error(), false)
	}

	rawClusterID := strings.TrimSpace(cfg.clusterID)
	if rawClusterID != "" {
		if len(rawClusterID) > 120 || hasASCIIControlChars(rawClusterID) || strings.Contains(rawClusterID, "/") {
			return failBatch(ExitInvalidArgs, "invalid_args", "invalid --cluster-id (1–120 bytes, no control characters or '/')", "", false)
		}
	} else {
		uid, uerr := k8s.ClusterUID(ctx, cfg.kubeCtx, k8sOpts)
		if uerr != nil {
			msg := "could not read kube-system namespace UID (check RBAC or pass --cluster-id <id>)"
			return failBatch(ExitIncompleteDiscovery, "incomplete_discovery", msg, msg, false)
		}
		rawClusterID = "k8s-uid-" + uid
	}
	neutralSalt, _ := lookupEnv(env, "PATKP_NEUTRAL_SALT")
	syncGroup := buildK8sSyncGroup(rawClusterID, cfg.neutralLabels, neutralSalt)

	// Step 1: Collect unique namespaces and workload kinds for ONE kubectl discovery snapshot.
	nsSet := map[string]bool{}
	var (
		hasKubeSystem  bool
		hasCronJob     bool
		hasDeployOrSTS bool
	)
	for _, t := range manifest.Targets {
		nsSet[t.Namespace] = true
		if t.Namespace == "kube-system" {
			hasKubeSystem = true
		}
		wlLow := strings.ToLower(t.Workload)
		switch {
		case strings.HasPrefix(wlLow, "cronjob/"):
			hasCronJob = true
		case strings.HasPrefix(wlLow, "deployment/"), strings.HasPrefix(wlLow, "statefulset/"):
			hasDeployOrSTS = true
		}
	}
	namespaces := make([]string, 0, len(nsSet))
	for ns := range nsSet {
		namespaces = append(namespaces, ns)
	}
	sort.Strings(namespaces)

	discNS := ""
	if len(namespaces) == 1 {
		discNS = namespaces[0]
	}

	discReport, err := k8s.DiscoverTargetsWithOptions(ctx, cfg.kubeCtx, discNS, k8s.DiscoveryOptions{
		IncludeKubeSystem:   hasKubeSystem,
		IncludeCronJobs:     hasCronJob,
		IncludeScaledZero:   hasDeployOrSTS,
		IncludeSuspended:    hasCronJob,
		RequestedPlatform:   cfg.platform,
		ResolveTemplateTags: cfg.resolveTemplateTags,
	}, k8sOpts)
	if err != nil {
		kerr := classifyK8sErr(err)
		code, ec, retryable := classifyExitCode(kerr)
		msg := describeIngestError(kerr, ingestErrTargeted)
		return failBatch(code, ec, msg, receiptSafeErrorMessage(kerr, ingestErrTargeted), retryable)
	}

	// Step 2: Parse each referenced manifest source ONCE and cache its Projection.
	referencedSources := map[string]bool{}
	for _, t := range manifest.Targets {
		if t.Source != "" {
			referencedSources[t.Source] = true
		}
	}
	sourceByID := map[string]k8sManifestSource{}
	for _, s := range manifest.Sources {
		sourceByID[s.ID] = s
	}
	sourceCache := make(map[string]cachedManifestSource, len(referencedSources))
	for id := range referencedSources {
		src := sourceByID[id]
		cs := cachedManifestSource{
			privatePatterns: append([]string(nil), cfg.privatePatterns...),
		}
		repoPath := resolveManifestPath(baseDir, src.Repo)
		binaryPath := resolveManifestPath(baseDir, src.Binary)
		sbomPath := resolveManifestPath(baseDir, src.SBOM)

		if repoPath != "" {
			rcfg, rerr := loadRepoPatkpConfig(repoPath)
			if rerr != nil {
				cs.err = rerr
				sourceCache[id] = cs
				continue
			}
			cs.cfg = rcfg
			cs.privatePatterns = append(cs.privatePatterns, rcfg.PrivatePatterns...)
		}

		var parts []Projection
		if repoPath != "" {
			rp, rerr := projectRepoForManifest(ctx, repoPath, cs.privatePatterns, cfg.ciMode, !cfg.review && !cfg.allowEmpty, repoProjectOptions{})
			if rerr != nil {
				cs.err = rerr
				sourceCache[id] = cs
				continue
			}
			if !cfg.review && rp.Packages == 0 && !cfg.allowEmpty {
				cs.err = errors.New("source repo lists no package of a covered ecosystem (--allow-empty sends an empty inventory)")
				sourceCache[id] = cs
				continue
			}
			parts = append(parts, rp)
		}
		if sbomPath != "" {
			sp, serr := projectSBOMFile(ctx, sbomPath, repoPath, cs.privatePatterns, cfg.ciMode)
			if serr != nil {
				cs.err = serr
				sourceCache[id] = cs
				continue
			}
			if !cfg.review && sp.Packages == 0 && !cfg.allowEmpty {
				cs.err = errors.New("source sbom lists no package of a covered ecosystem (--allow-empty sends an empty inventory)")
				sourceCache[id] = cs
				continue
			}
			parts = append(parts, sp)
		}
		if binaryPath != "" {
			bp, berr := projectBinaryFile(ctx, binaryPath, repoPath, cs.privatePatterns, cfg.ciMode)
			if berr != nil {
				cs.err = berr
				sourceCache[id] = cs
				continue
			}
			if !cfg.review && bp.Packages == 0 && !cfg.allowEmpty {
				cs.err = errors.New("source binary lists no package of a covered ecosystem (--allow-empty sends an empty inventory)")
				sourceCache[id] = cs
				continue
			}
			parts = append(parts, bp)
		}
		cs.proj = mergeIngestProjections(parts...)
		sourceCache[id] = cs
	}

	// Precompute mixed-arch lookup per (ns, workload, container).
	platsByWorkload := map[string]map[string]bool{}
	for _, dt := range discReport.Targets {
		k := dt.Namespace + "\x00" + strings.ToLower(dt.Workload) + "\x00" + dt.Container
		if platsByWorkload[k] == nil {
			platsByWorkload[k] = map[string]bool{}
		}
		if dt.Platform != "" {
			platsByWorkload[k][dt.Platform] = true
		}
	}

	at := now().UTC().Truncate(time.Microsecond)
	seq := cfg.explicitSeq
	if seq <= 0 {
		seq = at.UnixMilli()
	}

	// Step 3 & 4: Share ONE concurrency-safe OCIScanCache and execute targets with bounded concurrency.
	cache := NewOCIScanCache()
	concurrency := cfg.concurrency
	if concurrency <= 0 {
		concurrency = defaultBatchConcurrency
	}
	if concurrency > maxBatchConcurrency {
		concurrency = maxBatchConcurrency
	}

	results := make([]manifestTargetResult, len(manifest.Targets))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup

	for i, mt := range manifest.Targets {
		i, mt := i, mt
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()

			res := manifestTargetResult{
				targetIdx: i,
				label:     mt.Namespace + " / " + mt.Workload,
			}
			if mt.Container != "" {
				res.label += " · " + mt.Container
			}
			if cfg.neutralLabels || cfg.ciMode {
				res.label = fmt.Sprintf("target[%d]", i)
			}

			recordTargetErr := func(code int, ec, receiptMsg string, retryable bool) {
				if res.failCode == 0 || code == ExitAuthFailure || code == ExitAuthzFailure || code == ExitPrivacyViolation || code == ExitConflict {
					res.failCode = code
					res.failErrCode = ec
					res.failErrMsg = receiptMsg
					res.failRetryable = retryable
				}
			}

			effPlat := mt.Platform
			if effPlat == "" {
				effPlat = cfg.platform
			}
			var nsMatches []k8s.Target
			for _, dt := range discReport.Targets {
				if dt.Namespace == mt.Namespace {
					nsMatches = append(nsMatches, dt)
				}
			}
			selected := selectSyncTargets(nsMatches, mt.Workload, mt.Container, effPlat, true)
			// Standalone Job workloads are not included in fleet discovery; look up targeted Job on demand.
			if len(selected) == 0 && strings.HasPrefix(strings.ToLower(mt.Workload), "job/") {
				if jobRep, jerr := k8s.DiscoverTargetsWithOptions(ctx, cfg.kubeCtx, mt.Namespace, k8s.DiscoveryOptions{
					TargetedWorkload:    mt.Workload,
					RequestedContainer:  mt.Container,
					RequestedPlatform:   effPlat,
					ResolveTemplateTags: cfg.resolveTemplateTags,
				}, k8sOpts); jerr == nil && len(jobRep.Targets) > 0 {
					selected = selectSyncTargets(jobRep.Targets, mt.Workload, mt.Container, effPlat, true)
				}
			}
			if len(selected) == 0 {
				res.failed = true
				res.errMsg = "no matching workload found"
				recordTargetErr(ExitWorkloadUnavailable, "workload_unavailable", res.errMsg, false)
				res.targetReceipts = append(res.targetReceipts, TargetReceipt{
					Target:       res.label,
					Status:       "error",
					ErrorCode:    "workload_unavailable",
					ErrorMessage: res.errMsg,
				})
				results[i] = res
				return
			}

			hasAppInput := mt.Source != ""
			var (
				extraParts      []Projection
				privatePatterns = cfg.privatePatterns
				srcEnv          string
				srcExposure     string
			)
			if hasAppInput {
				if mt.Container == "" {
					containers := map[string]bool{}
					for _, st := range selected {
						containers[st.Container] = true
					}
					if len(containers) > 1 {
						res.failed = true
						res.errMsg = fmt.Sprintf("workload has %d containers; specify container when attaching a source", len(containers))
						recordTargetErr(ExitInvalidArgs, "invalid_args", res.errMsg, false)
						res.targetReceipts = append(res.targetReceipts, TargetReceipt{
							Target:       res.label,
							Status:       "error",
							ErrorCode:    "invalid_args",
							ErrorMessage: res.errMsg,
						})
						results[i] = res
						return
					}
				}
				cs := sourceCache[mt.Source]
				if cs.err != nil {
					code, ec, retryable := classifyExitCode(cs.err)
					res.failed = true
					res.errMsg = describeIngestError(cs.err, ingestErrTargeted)
					safeMsg := receiptSafeErrorMessage(cs.err, ingestErrTargeted)
					recordTargetErr(code, ec, safeMsg, retryable)
					res.targetReceipts = append(res.targetReceipts, TargetReceipt{
						Target:       res.label,
						Status:       "error",
						ErrorCode:    ec,
						ErrorMessage: safeMsg,
						Retryable:    retryable,
					})
					results[i] = res
					return
				}
				extraParts = []Projection{cs.proj}
				privatePatterns = cs.privatePatterns
				srcEnv = cs.cfg.Env
				srcExposure = cs.cfg.Exposure
			}

			effEnv := mt.Env
			if effEnv == "" {
				effEnv = cfg.envName
			}
			if effEnv == "" {
				effEnv = srcEnv
			}
			effExp := mt.Exposure
			if effExp == "" {
				effExp = cfg.exposure
			}
			if effExp == "" {
				effExp = srcExposure
			}
			placement, perr := buildIngestPlacement(effEnv, effExp, "image")
			if perr != nil {
				res.failed = true
				res.errMsg = perr.Error()
				recordTargetErr(ExitInvalidArgs, "invalid_args", res.errMsg, false)
				results[i] = res
				return
			}

			coverageScope := "os_only"
			if hasAppInput {
				coverageScope = "combined"
			}

			// Pre-resolve deferred verifiable targets (mirroring runK8sSync) BEFORE
			// grouping by external_key so single-arch images canonicalize their OCI
			// platform, multi-arch OCI indexes expand FallbackPlatforms cleanly, and
			// running evidence beats duplicate template entries on the same key.
			preScanned := make(map[int]*container.Result)
			expanded := make([]k8s.Target, 0, len(selected))
			for _, st := range selected {
				ev := st.EvidenceLevel
				if ev == "" || ev == "running" || st.Platform != "" {
					expanded = append(expanded, st)
					continue
				}
				if st.Verifiable && st.ImageRef != "" {
					ociRes, serr := scanK8sTarget(ctx, st, cache)
					if serr == nil && ociRes != nil {
						if plat := canonicalK8sPlatform(ociRes.Platform); plat != "" {
							st.Platform = plat
							st.NodePlatformUnknown = false
							st.FallbackPlatforms = nil
							idx := len(expanded)
							expanded = append(expanded, st)
							preScanned[idx] = ociRes
							continue
						}
					}
					if serr != nil && errors.Is(serr, container.ErrPlatformNotFound) && len(st.FallbackPlatforms) > 0 {
						for _, plat := range st.FallbackPlatforms {
							tc := st
							tc.Platform = canonicalK8sPlatform(plat)
							tc.NodePlatformUnknown = false
							tc.FallbackPlatforms = nil
							expanded = append(expanded, tc)
						}
						continue
					}
					st.EvidenceLevel = "unresolved"
					if serr == nil {
						st.UnresolvedReason = "platform_unknown"
					} else {
						st.UnresolvedReason = unresolvedReasonForScanErr(serr)
					}
					st.Verifiable = false
					if st.Platform == "" && len(st.FallbackPlatforms) == 1 {
						st.Platform = canonicalK8sPlatform(st.FallbackPlatforms[0])
						st.NodePlatformUnknown = false
					} else if st.Platform == "" {
						st.NodePlatformUnknown = true
					}
					st.FallbackPlatforms = nil
					expanded = append(expanded, st)
					continue
				}
				if len(st.FallbackPlatforms) > 0 {
					for _, plat := range st.FallbackPlatforms {
						tc := st
						tc.Platform = canonicalK8sPlatform(plat)
						tc.NodePlatformUnknown = false
						tc.FallbackPlatforms = nil
						expanded = append(expanded, tc)
					}
					continue
				}
				expanded = append(expanded, st)
			}

			localPlats := map[string]map[string]bool{}
			for _, st := range expanded {
				wlKey := st.Namespace + "\x00" + strings.ToLower(st.Workload) + "\x00" + st.Container
				if localPlats[wlKey] == nil {
					localPlats[wlKey] = map[string]bool{}
				}
				if st.Platform != "" {
					localPlats[wlKey][st.Platform] = true
				}
			}

			// Group expanded entries by canonical external_key.
			type indexedBatchTarget struct {
				idx int
				tgt k8s.Target
			}
			type grp struct {
				extKey   string
				scopeKey string
				dispName string
				targets  []indexedBatchTarget
			}
			var grpOrder []string
			grps := map[string]*grp{}
			for idx, st := range expanded {
				wlKey := st.Namespace + "\x00" + strings.ToLower(st.Workload) + "\x00" + st.Container
				mixedArch := len(platsByWorkload[wlKey]) > 1 || len(localPlats[wlKey]) > 1
				ek, sk, dn := buildK8sTargetIdentity(rawClusterID, syncGroup, st, mixedArch, cfg.neutralLabels, neutralSalt)
				g, ok := grps[ek]
				if !ok {
					g = &grp{extKey: ek, scopeKey: sk, dispName: dn}
					grps[ek] = g
					grpOrder = append(grpOrder, ek)
				}
				g.targets = append(g.targets, indexedBatchTarget{idx: idx, tgt: st})
			}

			var reviewBuf bytes.Buffer
			targetFailed := false
			var targetErrs []string

			for _, ek := range grpOrder {
				g := grps[ek]
				// Enforce strict evidence-rank precedence per canonical external_key
				// (running > completed_pod > configured_digest > registry_verified > unresolved).
				maxRank := -1
				for _, it := range g.targets {
					if r := evidenceRank(it.tgt.EvidenceLevel); r > maxRank {
						maxRank = r
					}
				}
				ranked := make([]indexedBatchTarget, 0, len(g.targets))
				for _, it := range g.targets {
					if evidenceRank(it.tgt.EvidenceLevel) == maxRank {
						ranked = append(ranked, it)
					}
				}
				g.targets = ranked

				var degradedGrp, divergentGrp, runningNodeUnknown, unverifiableGrp bool
				distinctRefs := map[string]bool{}
				firstUnres := ""
				for _, it := range g.targets {
					st := it.tgt
					if st.DegradedIdentity {
						degradedGrp = true
					}
					if (st.EvidenceLevel == "" || st.EvidenceLevel == "running") && st.NodePlatformUnknown && st.Platform == "" {
						runningNodeUnknown = true
					}
					if len(st.DivergentDigests) > 1 {
						divergentGrp = true
					}
					if st.EvidenceLevel == "unresolved" {
						if firstUnres == "" {
							firstUnres = st.UnresolvedReason
						}
					} else if !st.Verifiable || st.ImageRef == "" {
						unverifiableGrp = true
					} else {
						distinctRefs[st.ImageRef] = true
					}
				}
				if len(distinctRefs) > 1 {
					divergentGrp = true
				}
				if degradedGrp {
					msg := "controller ownership lookup degraded"
					targetFailed = true
					targetErrs = append(targetErrs, msg)
					recordTargetErr(ExitIncompleteDiscovery, "incomplete_discovery", msg, false)
					res.targetReceipts = append(res.targetReceipts, TargetReceipt{Target: g.extKey, Status: "skipped", ErrorCode: "incomplete_discovery", ErrorMessage: msg})
					continue
				}
				if runningNodeUnknown {
					msg := "node platform lookup unavailable; specify platform"
					targetFailed = true
					targetErrs = append(targetErrs, msg)
					recordTargetErr(ExitIncompleteDiscovery, "incomplete_discovery", msg, false)
					res.targetReceipts = append(res.targetReceipts, TargetReceipt{Target: g.extKey, Status: "skipped", ErrorCode: "incomplete_discovery", ErrorMessage: msg})
					continue
				}
				if divergentGrp {
					msg := "rollout in progress (multiple digests)"
					targetFailed = true
					targetErrs = append(targetErrs, msg)
					recordTargetErr(ExitWorkloadUnavailable, "workload_unavailable", msg, false)
					res.targetReceipts = append(res.targetReceipts, TargetReceipt{Target: g.extKey, Status: "skipped", ErrorCode: "workload_unavailable", ErrorMessage: msg})
					continue
				}

				first := g.targets[0]
				tgt := first.tgt
				evLevel := tgt.EvidenceLevel
				if evLevel == "" {
					evLevel = "running"
				}
				unresReason := ""
				if evLevel == "unresolved" || unverifiableGrp {
					evLevel = "unresolved"
					unresReason = tgt.UnresolvedReason
					if unresReason == "" {
						unresReason = firstUnres
					}
					if !reportwire.ValidUnresolvedReason(unresReason) {
						unresReason = "unverifiable_image_id"
					}
				}

				var merged Projection
				if evLevel != "unresolved" {
					var ociRes *container.Result
					var serr error
					if cached, ok := preScanned[first.idx]; ok {
						ociRes = cached
					} else {
						ociRes, serr = scanK8sTarget(ctx, tgt, cache)
					}
					if serr != nil {
						evLevel = "unresolved"
						unresReason = unresolvedReasonForScanErr(serr)
					} else {
						if plat := canonicalK8sPlatform(ociRes.Platform); tgt.Platform == "" && plat != "" {
							tgt.Platform = plat
							wlKey := tgt.Namespace + "\x00" + strings.ToLower(tgt.Workload) + "\x00" + tgt.Container
							mixedArch := len(platsByWorkload[wlKey]) > 1 || len(localPlats[wlKey]) > 1
							g.extKey, g.scopeKey, g.dispName = buildK8sTargetIdentity(rawClusterID, syncGroup, tgt, mixedArch, cfg.neutralLabels, neutralSalt)
						}
						imgProj, perr := Project(ociRes.CycloneDX, "cyclonedx", Rules{Private: privatePatterns})
						if perr != nil {
							code, ec, retryable := classifyExitCode(perr)
							safeMsg := receiptSafeErrorMessage(perr, ingestErrTargeted)
							targetFailed = true
							targetErrs = append(targetErrs, perr.Error())
							recordTargetErr(code, ec, safeMsg, retryable)
							res.targetReceipts = append(res.targetReceipts, TargetReceipt{Target: g.extKey, Status: "error", ErrorCode: ec, ErrorMessage: safeMsg, Retryable: retryable})
							continue
						}
						parts := append([]Projection{imgProj}, extraParts...)
						merged = mergeIngestProjections(parts...)
						if !cfg.review {
							if herr := checkHeldPolicy(merged, cfg.keepLocalHeld, cfg.strictHeld, cfg.ciMode, 0); herr != nil {
								safeMsg := receiptSafeErrorMessage(herr, ingestErrTargeted)
								targetFailed = true
								targetErrs = append(targetErrs, herr.Error())
								recordTargetErr(ExitPrivacyViolation, "privacy_policy_violation", safeMsg, false)
								res.targetReceipts = append(res.targetReceipts, TargetReceipt{Target: g.extKey, Status: "error", ErrorCode: "privacy_policy_violation", ErrorMessage: safeMsg})
								continue
							}
						}
					}
				}

				// Never upload an empty unresolved payload when a combined app source was requested.
				if evLevel == "unresolved" && hasAppInput {
					msg := fmt.Sprintf("image unresolved (%s); cannot submit combined inventory without a verified container image", unresReason)
					targetFailed = true
					targetErrs = append(targetErrs, msg)
					recordTargetErr(ExitWorkloadUnavailable, "workload_unavailable", msg, false)
					res.targetReceipts = append(res.targetReceipts, TargetReceipt{Target: g.extKey, Status: "error", ErrorCode: "workload_unavailable", ErrorMessage: msg})
					continue
				}

				runID := newRun()
				if cfg.explicitRunID != "" {
					if len(manifest.Targets) == 1 && len(grpOrder) == 1 {
						runID = cfg.explicitRunID
					} else {
						runID = deriveTargetRunID(cfg.explicitRunID, g.extKey)
					}
				}

				effScope := coverageScope
				if evLevel == "unresolved" {
					effScope = "os_only"
				}
				isCronJob := tgt.IsCronJob || strings.HasPrefix(strings.ToLower(tgt.Workload), "cronjob/")

				hdr := ingestBody{
					ExternalKey:      g.extKey,
					SyncGroup:        syncGroup,
					ScopeKey:         g.scopeKey,
					Name:             g.dispName,
					WorkloadClass:    "k8s",
					CadenceMode:      "on_deploy",
					CoverageScope:    effScope,
					IngestMode:       "targeted",
					ChangeReported:   true,
					EvidenceLevel:    evLevel,
					UnresolvedReason: unresReason,
					IsCronJob:        isCronJob,
					Placement:        placement,
					Run:              runID,
					Sequence:         seq,
					Collected:        at.Format(time.RFC3339Nano),
				}
				bodies, eerr := encodeIngestBodies(hdr, merged)
				if eerr != nil {
					code, ec, retryable := classifyExitCode(eerr)
					targetFailed = true
					targetErrs = append(targetErrs, eerr.Error())
					recordTargetErr(code, ec, eerr.Error(), retryable)
					res.targetReceipts = append(res.targetReceipts, TargetReceipt{Target: g.extKey, RunID: runID, Status: "error", ErrorCode: ec, ErrorMessage: eerr.Error(), Retryable: retryable})
					continue
				}

				compCounts := countReceiptComponents(merged)
				invDigest := computeInventoryDigest(merged.Rows)

				if cfg.review {
					if cfg.outputFmt != "json" {
						lbl := g.dispName
						if cfg.neutralLabels {
							lbl = g.extKey
						}
						renderIngestReview(&reviewBuf, lbl, hdr, merged, bodies, cfg.full)
					}
					res.uploaded++
					res.evCounts.add(evLevel)
					if compCounts != nil {
						res.aggComponents.Application += compCounts.Application
						res.aggComponents.OperatingSystem += compCounts.OperatingSystem
						res.aggComponents.Total += compCounts.Total
						res.aggComponents.Omitted += compCounts.Omitted
					}
					res.targetReceipts = append(res.targetReceipts, TargetReceipt{
						Target:          g.extKey,
						RunID:           runID,
						Status:          "reviewed",
						Components:      compCounts,
						Coverage:        effScope,
						InventoryDigest: invDigest,
					})
					continue
				}

				ingestStatus, perr := postIngestRunWithStatus(ctx, cfg.client, cfg.origin, cfg.apiKey, bodies, cfg.ciMode)
				if perr != nil {
					code, ec, retryable := classifyExitCode(perr)
					msg := describeIngestError(perr, ingestErrTargeted)
					targetFailed = true
					targetErrs = append(targetErrs, msg)
					recordTargetErr(code, ec, msg, retryable)
					res.targetReceipts = append(res.targetReceipts, TargetReceipt{
						Target:       g.extKey,
						RunID:        runID,
						Status:       "error",
						ErrorCode:    ec,
						ErrorMessage: msg,
						Retryable:    retryable,
					})
					continue
				}
				res.uploaded++
				res.evCounts.add(evLevel)
				if compCounts != nil {
					res.aggComponents.Application += compCounts.Application
					res.aggComponents.OperatingSystem += compCounts.OperatingSystem
					res.aggComponents.Total += compCounts.Total
					res.aggComponents.Omitted += compCounts.Omitted
				}
				tStatus := "ok"
				if evLevel == "unresolved" {
					tStatus = "unresolved"
				}
				res.targetReceipts = append(res.targetReceipts, TargetReceipt{
					Target:          g.extKey,
					RunID:           runID,
					Status:          tStatus,
					IngestStatus:    ingestStatus,
					Components:      compCounts,
					Coverage:        effScope,
					InventoryDigest: invDigest,
				})
			}

			res.reviewOutput = reviewBuf.String()
			if targetFailed {
				res.failed = true
				res.errMsg = strings.Join(targetErrs, "; ")
			}
			results[i] = res
		}()
	}
	wg.Wait()

	if cfg.review && cfg.outputFmt != "json" {
		fmt.Fprintln(out, "Review only: nothing will be sent.")
	}

	var (
		syncedCount    int
		failedCount    int
		evCounts       evidenceCounts
		targetReceipts []TargetReceipt
		aggComponents  ReceiptComponents
		failCode       int
		failErrCode    string
		failErrMsg     string
		failRetryable  bool
	)
	for _, r := range results {
		if r.reviewOutput != "" {
			fmt.Fprint(out, r.reviewOutput)
		}
		syncedCount += r.uploaded
		evCounts.running += r.evCounts.running
		evCounts.scheduled += r.evCounts.scheduled
		evCounts.unresolved += r.evCounts.unresolved
		aggComponents.Application += r.aggComponents.Application
		aggComponents.OperatingSystem += r.aggComponents.OperatingSystem
		aggComponents.Total += r.aggComponents.Total
		aggComponents.Omitted += r.aggComponents.Omitted
		targetReceipts = append(targetReceipts, r.targetReceipts...)
		if r.failed {
			failedCount++
			if failCode == 0 || r.failCode == ExitAuthFailure || r.failCode == ExitAuthzFailure || r.failCode == ExitPrivacyViolation || r.failCode == ExitConflict {
				failCode = r.failCode
				failErrCode = r.failErrCode
				failErrMsg = r.failErrMsg
				if failErrMsg == "" {
					failErrMsg = r.errMsg
				}
				failRetryable = r.failRetryable
			}
			if cfg.ciMode {
				msg := r.failErrMsg
				if msg == "" {
					msg = r.errMsg
				}
				fmt.Fprintf(errOut, "k8s sync: target failed: %s\n", msg)
			} else {
				fmt.Fprintf(errOut, "k8s sync: %s failed: %s\n", r.label, r.errMsg)
			}
		}
	}

	buildBatchReceipt := func(status string, exitCode int, errCode, errMsg string, retryable bool) Receipt {
		rec := Receipt{
			Schema:       ReceiptSchemaVersion,
			Command:      "k8s sync",
			Status:       status,
			RunID:        cfg.explicitRunID,
			Sequence:     seq,
			Retryable:    retryable,
			ExitCode:     exitCode,
			ErrorCode:    errCode,
			ErrorMessage: errMsg,
			Targets:      targetReceipts,
		}
		if len(targetReceipts) == 1 {
			t0 := targetReceipts[0]
			rec.Target = t0.Target
			if rec.RunID == "" {
				rec.RunID = t0.RunID
			}
			rec.IngestStatus = t0.IngestStatus
			rec.Components = t0.Components
			rec.Coverage = t0.Coverage
			rec.InventoryDigest = t0.InventoryDigest
			rec.Verification = t0.Verification
			rec.Claim = t0.Claim
		} else if syncedCount > 0 {
			c := aggComponents
			rec.Components = &c
		}
		return rec
	}

	if cfg.review {
		if cfg.outputFmt != "json" {
			fmt.Fprintf(out, "Reviewed %d target(s) (%d running, %d scheduled, %d unresolved; %d skipped); nothing sent.\n",
				syncedCount, evCounts.running, evCounts.scheduled, evCounts.unresolved, failedCount)
		}
		if failedCount > 0 {
			if failCode == 0 {
				failCode = ExitError
				failErrCode = "error"
			}
			return emitReceipt(out, errOut, cfg.outputFmt, cfg.receiptPath, buildBatchReceipt("error", failCode, failErrCode, failErrMsg, failRetryable))
		}
		return emitReceipt(out, errOut, cfg.outputFmt, cfg.receiptPath, buildBatchReceipt("reviewed", ExitSuccess, "", "", false))
	}

	if cfg.outputFmt != "json" {
		if cfg.ciMode {
			fmt.Fprintf(out, "k8s sync: synced %d target(s) (%d running, %d scheduled, %d unresolved), 0 excluded, %d failed\n",
				syncedCount, evCounts.running, evCounts.scheduled, evCounts.unresolved, failedCount)
		} else {
			fmt.Fprintf(out, "Synced %d Kubernetes target(s) (%d running, %d scheduled, %d unresolved; 0 excluded, %d failed, %d OCI image fetch(es)).\n",
				syncedCount, evCounts.running, evCounts.scheduled, evCounts.unresolved, failedCount, cache.FetchCount())
		}
	}
	if failedCount > 0 {
		if failCode == 0 {
			failCode = ExitError
			failErrCode = "error"
		}
		return emitReceipt(out, errOut, cfg.outputFmt, cfg.receiptPath, buildBatchReceipt("error", failCode, failErrCode, failErrMsg, failRetryable))
	}
	if cfg.wait && cfg.apiClient != nil {
		vcode, vec, vmsg, vretry := verifyTargetReceipts(ctx, "k8s sync", cfg.apiClient, cfg.verifyPlan, targetReceipts, VerifyOptions{
			Action:       cfg.verifyAction,
			Wait:         true,
			Timeout:      cfg.timeout,
			FailOn:       cfg.failOn,
			AllowPartial: cfg.allowPartial,
		}, errOut)
		if vcode != ExitSuccess {
			return emitReceipt(out, errOut, cfg.outputFmt, cfg.receiptPath, buildBatchReceipt("error", vcode, vec, vmsg, vretry))
		}
	}
	return emitReceipt(out, errOut, cfg.outputFmt, cfg.receiptPath, buildBatchReceipt("ok", ExitSuccess, "", "", false))
}
