// Package agentwire defines the pure-stdlib wire types, strict JSON decoders,
// and secret-hygiene checks for PatchKeep's Agent Core Loop API.
//
// Zero external dependencies. Every read response struct intentionally omits
// free-text suppression notes and credential secrets.
package agentwire

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
)

// Schema identifiers for versioned API responses.
const (
	SchemaKeySelf           = "patchkeep.key_self.v1"
	SchemaAgentOverview     = "patchkeep.agent_overview.v1"
	SchemaAgentConfig       = "patchkeep.agent_config.v1"
	SchemaAgentSources      = "patchkeep.agent_sources.v1"
	SchemaAgentActions      = "patchkeep.agent_actions.v1"
	SchemaAgentActionDetail = "patchkeep.agent_action_detail.v1"
	SchemaAgentFinding      = "patchkeep.agent_finding.v1"
	SchemaAgentPackage      = "patchkeep.agent_package.v1"
	SchemaRunVerification   = "patchkeep.run_verification.v1"
	SchemaAgentSuppressions = "patchkeep.agent_suppressions.v1"
	SchemaAgentActivity     = "patchkeep.agent_activity.v1"
	SchemaClaim             = "patchkeep.claim.v1"
)

// APIKeyPrefix is the unified prefix for all PatchKeep API keys.
const APIKeyPrefix = "pk_api_"

// Grant is one value of the closed 8-grant set.
type Grant string

const (
	GrantIngestWrite   Grant = "ingest:write"
	GrantIngestPrune   Grant = "ingest:prune"
	GrantSummaryRead   Grant = "summary:read"
	GrantMetricsRead   Grant = "metrics:read"
	GrantRiskRead      Grant = "risk:read"
	GrantConfigRead    Grant = "config:read"
	GrantTriagePropose Grant = "triage:propose"
	GrantTriageMark    Grant = "triage:mark"
)

var allGrants = []Grant{
	GrantIngestWrite,
	GrantIngestPrune,
	GrantSummaryRead,
	GrantMetricsRead,
	GrantRiskRead,
	GrantConfigRead,
	GrantTriagePropose,
	GrantTriageMark,
}

// AllGrants returns a copy of the closed 8-grant set.
func AllGrants() []Grant {
	out := make([]Grant, len(allGrants))
	copy(out, allGrants)
	return out
}

// ValidGrant reports whether raw is one of the 8 closed Grant values.
func ValidGrant(raw string) bool {
	switch Grant(raw) {
	case GrantIngestWrite, GrantIngestPrune, GrantSummaryRead, GrantMetricsRead,
		GrantRiskRead, GrantConfigRead, GrantTriagePropose, GrantTriageMark:
		return true
	default:
		return false
	}
}

// ValidateGrants validates a non-empty, duplicate-free list of closed grants and
// enforces the mutual exclusion between triage:propose and triage:mark.
func ValidateGrants(grants []Grant) error {
	if len(grants) == 0 {
		return errors.New("grants must be non-empty")
	}
	seen := make(map[Grant]struct{}, len(grants))
	for _, g := range grants {
		if !ValidGrant(string(g)) {
			return fmt.Errorf("unknown grant %q", g)
		}
		if _, dup := seen[g]; dup {
			return fmt.Errorf("duplicate grant %q", g)
		}
		seen[g] = struct{}{}
	}
	if _, hasPropose := seen[GrantTriagePropose]; hasPropose {
		if _, hasMark := seen[GrantTriageMark]; hasMark {
			return errors.New("triage:propose and triage:mark are mutually exclusive")
		}
	}
	return nil
}

// ValidAPIKey reports whether raw matches pk_api_<43-char-base64url(32 bytes)>.
func ValidAPIKey(raw string) bool {
	body, ok := strings.CutPrefix(raw, APIKeyPrefix)
	if !ok || len(body) != 43 {
		return false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(body)
	clear(decoded)
	return err == nil && len(decoded) == 32
}

// DecodeStrict decodes a single JSON object into dst with DisallowUnknownFields
// and rejects trailing tokens.
func DecodeStrict(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		if err == nil {
			return errors.New("unexpected trailing JSON token")
		}
		return err
	}
	return nil
}

var possibleSecretPattern = regexp.MustCompile(`(?i)(?:-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|pk_(?:api|ing|sum|met|rpt|zk)_[A-Za-z0-9._-]{6,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9._-]{6,}|(?:sk|rk)_[A-Za-z0-9._-]{16,}|gh[pousr]_[A-Za-z0-9]{12,}|glpat-[A-Za-z0-9_-]{12,}|xox[bporas]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._~+/=-]{12,})`)

// ContainsPossibleSecret reports whether s contains a pattern resembling a
// private key, API token, cloud access key, or bearer credential.
func ContainsPossibleSecret(s string) bool {
	if s == "" {
		return false
	}
	return possibleSecretPattern.MatchString(s)
}

// KeySelfResponse is returned by GET /v1/key/self.
type KeySelfResponse struct {
	Schema         string     `json:"schema"`
	Status         string     `json:"status"`
	KeyPrefix      string     `json:"key_prefix"`
	ScopeKind      string     `json:"scope_kind"`
	TargetSourceID *string    `json:"target_source_id"`
	Grants         []Grant    `json:"grants"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
}

// HasGrant reports whether the key includes grant g.
func (k KeySelfResponse) HasGrant(g Grant) bool {
	for _, have := range k.Grants {
		if have == g {
			return true
		}
	}
	return false
}

// OverviewProject summarizes non-secret project alert trigger settings.
type OverviewProject struct {
	ID                   string  `json:"id"`
	Name                 string  `json:"name"`
	AlertThreshold       float64 `json:"alert_threshold"`
	AlertKEVAnyScore     bool    `json:"alert_kev_any_score"`
	AlertMalwareAnyScore bool    `json:"alert_malware_any_score"`
}

// OverviewPosture summarizes aggregate posture counts for the scoped project/source.
type OverviewPosture struct {
	FeedsHealthy           bool `json:"feeds_healthy"`
	SourcesTotal           int  `json:"sources_total"`
	SourcesStale           int  `json:"sources_stale"`
	SourcesFailed          int  `json:"sources_failed"`
	SourcesDropFlagged     int  `json:"sources_drop_flagged"`
	ActionsUrgent          int  `json:"actions_urgent"`
	ActionsOpen            int  `json:"actions_open"`
	ActionsEscalated       int  `json:"actions_escalated"`
	FindingsSuppressed     int  `json:"findings_suppressed"`
	TriagePinned7d         int  `json:"triage_pinned_7d"`
	TriageProposalsPending int  `json:"triage_proposals_pending"`
	ComponentsUnverified   int  `json:"components_unverified"`
	ComponentsWaiting      int  `json:"components_waiting"`
}

// WaitingGroup identifies a software ecosystem waiting for advisory coverage.
type WaitingGroup struct {
	Group      string `json:"group"`
	GroupName  string `json:"group_name"`
	Components int    `json:"components"`
	Sources    int    `json:"sources,omitempty"`
}

// EOLEcosystem identifies an assessed end-of-life OS distribution ecosystem.
type EOLEcosystem struct {
	Ecosystem  string `json:"ecosystem"`
	GroupName  string `json:"group_name"`
	Sources    int    `json:"sources"`
	Components int    `json:"components,omitempty"`
}

// AgentOverviewResponse is returned by GET /v1/agent/overview.
type AgentOverviewResponse struct {
	Schema        string          `json:"schema"`
	Project       OverviewProject `json:"project"`
	Posture       OverviewPosture `json:"posture"`
	WaitingGroups []WaitingGroup  `json:"waiting_groups"`
	EOLEcosystems []EOLEcosystem  `json:"eol_ecosystems"`
	AsOf          time.Time       `json:"as_of"`
}

// ConfigProject holds non-secret project trigger settings for config:read.
type ConfigProject struct {
	ID                     string     `json:"id"`
	Name                   string     `json:"name"`
	AlertThreshold         float64    `json:"alert_threshold"`
	AlertKEVAnyScore       bool       `json:"alert_kev_any_score"`
	AlertMalwareAnyScore   bool       `json:"alert_malware_any_score"`
	AlertTriggersUpdatedAt *time.Time `json:"alert_triggers_updated_at"`
}

// ConfigWebhook exposes non-secret webhook status only (zero URLs or secrets).
type ConfigWebhook struct {
	ID              string     `json:"id"`
	Preset          string     `json:"preset"`
	Enabled         bool       `json:"enabled"`
	PausedReason    *string    `json:"paused_reason"`
	DetailOverride  string     `json:"detail_override"`
	Events          []string   `json:"events"`
	LastStatusCode  *int       `json:"last_status_code"`
	LastDeliveredAt *time.Time `json:"last_delivered_at"`
}

// ConfigAlerting summarizes destination counts and webhook statuses (zero email addresses).
type ConfigAlerting struct {
	VerifiedEmailCount int             `json:"verified_email_count"`
	DetailedEmailCount int             `json:"detailed_email_count"`
	RedactedEmailCount int             `json:"redacted_email_count"`
	HasActiveAlertPath bool            `json:"has_active_alert_path"`
	Webhooks           []ConfigWebhook `json:"webhooks"`
}

// ConfigAPIKey exposes non-secret API key metadata only (zero token_hash or raw key).
type ConfigAPIKey struct {
	ID             string     `json:"id"`
	Label          string     `json:"label"`
	KeyPrefix      string     `json:"key_prefix"`
	ScopeKind      string     `json:"scope_kind"`
	TargetSourceID *string    `json:"target_source_id"`
	Grants         []Grant    `json:"grants"`
	ExpiresAt      *time.Time `json:"expires_at"`
	LastUsedAt     *time.Time `json:"last_used_at"`
}

// ConfigAPIKeys summarizes active API keys for the project.
type ConfigAPIKeys struct {
	ActiveCount int            `json:"active_count"`
	Cap         int            `json:"cap"`
	Keys        []ConfigAPIKey `json:"keys"`
}

// ConfigSourcePlacement exposes non-secret placement metadata for one source.
type ConfigSourcePlacement struct {
	SourceID        string         `json:"source_id"`
	ExternalKey     *string        `json:"external_key"`
	Name            *string        `json:"name"`
	Placement       map[string]any `json:"placement"`
	NameLocked      bool           `json:"name_locked"`
	PlacementLocked bool           `json:"placement_locked"`
}

// ConfigSourcesPolicy summarizes active source counts and placements.
type ConfigSourcesPolicy struct {
	ActiveCount              int                     `json:"active_count"`
	Cap                      int                     `json:"cap"`
	IgnoredExternalKeysCount int                     `json:"ignored_external_keys_count"`
	Placements               []ConfigSourcePlacement `json:"placements"`
}

// GUIRequiredChange describes a configuration area requiring a human browser session.
type GUIRequiredChange struct {
	Area       string   `json:"area"`
	Operations []string `json:"operations"`
	Note       string   `json:"note"`
	ConsoleURL string   `json:"console_url"`
}

// GUIRequiredError is returned on HTTP 403 when a valid API key attempts a GUI-only mutation.
type GUIRequiredError struct {
	Status     string `json:"status"`
	Operation  string `json:"operation"`
	Note       string `json:"note"`
	ConsoleURL string `json:"console_url"`
}

// AgentConfigResponse is returned by GET /v1/agent/config (config:read, project-scoped).
type AgentConfigResponse struct {
	Schema             string              `json:"schema"`
	Project            ConfigProject       `json:"project"`
	Watchlist          []string            `json:"watchlist"`
	Alerting           ConfigAlerting      `json:"alerting"`
	APIKeys            ConfigAPIKeys       `json:"api_keys"`
	SourcesPolicy      ConfigSourcesPolicy `json:"sources_policy"`
	GUIRequiredChanges []GUIRequiredChange `json:"gui_required_changes"`
	AsOf               time.Time           `json:"as_of"`
}

// HostRuntime captures bounded runtime metadata reported by host collectors.
type HostRuntime struct {
	RunningKernel  *string `json:"running_kernel,omitempty"`
	RebootRequired *bool   `json:"reboot_required,omitempty"`
}

// SourceCounts holds per-source open finding counts.
type SourceCounts struct {
	Urgent     int `json:"urgent"`
	Exploited  int `json:"exploited"`
	Malware    int `json:"malware"`
	Open       int `json:"open"`
	Unverified int `json:"unverified"`
	Waiting    int `json:"waiting"`
}

// AgentSource describes one scoped source in GET /v1/agent/sources.
type AgentSource struct {
	SourceID       string         `json:"source_id"`
	ExternalKey    *string        `json:"external_key"`
	SyncGroup      *string        `json:"sync_group"`
	ScopeKey       *string        `json:"scope_key"`
	Name           *string        `json:"name"`
	WorkloadClass  *string        `json:"workload_class"`
	CadenceMode    *string        `json:"cadence_mode"`
	CoverageScope  *string        `json:"coverage_scope"`
	EvidenceLevel  *string        `json:"evidence_level"`
	Placement      map[string]any `json:"placement"`
	HostRuntime    *HostRuntime   `json:"host_runtime,omitempty"`
	LastObservedAt *time.Time     `json:"last_observed_at"`
	LastChangedAt  *time.Time     `json:"last_changed_at"`
	EvaluatedAt    *time.Time     `json:"evaluated_at"`
	Stale          bool           `json:"stale"`
	DropFlagged    bool           `json:"drop_flagged"`
	Counts         SourceCounts   `json:"counts"`
}

// AgentSourcesResponse is returned by GET /v1/agent/sources.
type AgentSourcesResponse struct {
	Schema    string        `json:"schema"`
	Sources   []AgentSource `json:"sources"`
	Total     int           `json:"total"`
	Truncated bool          `json:"truncated"`
}

// ActionSourceRef identifies a source referencing an action or remaining cohort.
type ActionSourceRef struct {
	SourceID    string  `json:"source_id"`
	ExternalKey *string `json:"external_key"`
	Name        *string `json:"name"`
}

// ActionWorkLink is a non-silencing remediation link attached to an action.
type ActionWorkLink struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"`
	URL       string    `json:"url"`
	Label     string    `json:"label"`
	CreatedAt time.Time `json:"created_at"`
}

// UpstreamDisagreement captures distro-vs-upstream advisory disagreement.
type UpstreamDisagreement struct {
	Ecosystem string   `json:"ecosystem"`
	Package   string   `json:"package"`
	Version   string   `json:"version"`
	Bundled   bool     `json:"bundled"`
	Fixed     []string `json:"fixed"`
}

// ActionFinding is one finding inside an AgentAction.
type ActionFinding struct {
	FindingID            string                `json:"finding_id"`
	Advisory             string                `json:"advisory"`
	Aliases              []string              `json:"aliases"`
	Urgency              string                `json:"urgency"`
	Reason               string                `json:"reason,omitempty"`
	Score                *float64              `json:"score"`
	ScoreSource          *string               `json:"score_source"`
	Provisional          bool                  `json:"provisional"`
	Exploited            bool                  `json:"exploited"`
	Malware              bool                  `json:"malware"`
	Fixed                []string              `json:"fixed"`
	ProFixed             []string              `json:"pro_fixed,omitempty"`
	VendorSeverity       *string               `json:"vendor_severity,omitempty"`
	UpstreamDisagreement *UpstreamDisagreement `json:"upstream_disagreement,omitempty"`
	PendingProposalID    *string               `json:"pending_proposal_id,omitempty"`
}

// AgentAction is one canonical grouped remediation action.
type AgentAction struct {
	ActionRef            string            `json:"action_ref"`
	Action               string            `json:"action"`
	State                string            `json:"state"`
	Ecosystem            string            `json:"ecosystem"`
	Package              string            `json:"package"`
	Installed            string            `json:"installed"`
	UpgradeTo            *string           `json:"upgrade_to"`
	ProFixed             []string          `json:"pro_fixed,omitempty"`
	MajorUpgrade         bool              `json:"major_upgrade"`
	Urgent               bool              `json:"urgent"`
	PriorityEscalated    bool              `json:"priority_escalated"`
	ExploitationReported bool              `json:"exploitation_reported"`
	Malware              bool              `json:"malware"`
	HighestScore         *float64          `json:"highest_score"`
	WorstFlaw            *string           `json:"worst_flaw"`
	FlawTypes            []string          `json:"flaw_types"`
	Sources              []ActionSourceRef `json:"sources"`
	WorkLinks            []ActionWorkLink  `json:"work_links"`
	Findings             []ActionFinding   `json:"findings"`
}

// SuppressionTarget identifies one advisory/package target covered by a marker.
type SuppressionTarget struct {
	AdvisoryKeys   []string `json:"advisory_keys"`
	Ecosystem      string   `json:"ecosystem"`
	PackageName    string   `json:"package_name"`
	PinnedVersion  *string  `json:"pinned_version,omitempty"`
	InitialVersion *string  `json:"initial_version,omitempty"`
}

// SuppressionMarker is a read-only projection of a triage marker.
// Free-text suppression notes are strictly omitted on read endpoints.
type SuppressionMarker struct {
	MarkerID        string              `json:"marker_id"`
	Direction       string              `json:"direction"`
	State           string              `json:"state"`
	Class           string              `json:"class"`
	Reason          string              `json:"reason"`
	SubReason       *string             `json:"sub_reason,omitempty"`
	ConfigRef       *string             `json:"config_ref,omitempty"`
	Targets         []SuppressionTarget `json:"targets"`
	SourceIDs       []string            `json:"source_ids"`
	UIVisibleUntil  *time.Time          `json:"ui_visible_until,omitempty"`
	ExpiresAt       *time.Time          `json:"expires_at,omitempty"`
	DowngradeCode   *string             `json:"downgrade_code,omitempty"`
	RejectCode      *string             `json:"reject_code,omitempty"`
	EditedOnConfirm bool                `json:"edited_on_confirm"`
	OwnerAsserted   bool                `json:"owner_asserted"`
	APIKeyPrefix    *string             `json:"api_key_prefix,omitempty"`
	ChainHead       *string             `json:"chain_head,omitempty"`
	GUIActionNote   *string             `json:"gui_action_note,omitempty"`
	ConsoleURL      string              `json:"console_url"`
}

// GUINote flags an action or suppression requiring human Console attention.
type GUINote struct {
	Kind       string `json:"kind"`
	MarkerID   string `json:"marker_id,omitempty"`
	ActionRef  string `json:"action_ref,omitempty"`
	Summary    string `json:"summary"`
	ConsoleURL string `json:"console_url"`
}

// AgentActionsResponse is returned by GET /v1/agent/actions.
type AgentActionsResponse struct {
	Schema           string              `json:"schema"`
	Project          OverviewProject     `json:"project"`
	AsOf             time.Time           `json:"as_of"`
	AlertThreshold   float64             `json:"alert_threshold"`
	StatusNotes      []string            `json:"status_notes"`
	Actions          []AgentAction       `json:"actions"`
	PinnedAutomation []SuppressionMarker `json:"pinned_automation"`
	PendingProposals []SuppressionMarker `json:"pending_proposals"`
	AlreadyMitigated []SuppressionMarker `json:"already_mitigated"`
	WaitingGroups    []WaitingGroup      `json:"waiting_groups"`
	GUINotes         []GUINote           `json:"gui_notes"`
	NextCursor       *string             `json:"next_cursor"`
}

// AgentActionDetailResponse is returned by GET /v1/agent/actions/{action_ref}.
type AgentActionDetailResponse struct {
	Schema            string              `json:"schema"`
	Action            AgentAction         `json:"action"`
	EpisodeSourceIDs  []string            `json:"episode_source_ids"`
	AffectedSourceIDs []string            `json:"affected_source_ids"`
	VerifiedFix       *bool               `json:"verified_fix"`
	Cause             *string             `json:"cause"`
	ResolutionKind    *string             `json:"resolution_kind,omitempty"`
	RelatedMarkers    []SuppressionMarker `json:"related_markers"`
	ConsoleURL        string              `json:"console_url"`
	AsOf              time.Time           `json:"as_of"`
}

// FindingOccurrence represents one source occurrence of a finding.
type FindingOccurrence struct {
	SourceID  string `json:"source_id"`
	State     string `json:"state"`
	OpenedSeq int64  `json:"opened_seq"`
	ClosedSeq *int64 `json:"closed_seq"`
}

// FindingSuppressionEvent is one append-only marker history entry (free-text note omitted).
type FindingSuppressionEvent struct {
	MarkerID      string     `json:"marker_id"`
	Version       int        `json:"version"`
	Direction     string     `json:"direction"`
	State         string     `json:"state"`
	Action        string     `json:"action"`
	Class         string     `json:"class"`
	Reason        string     `json:"reason"`
	SubReason     *string    `json:"sub_reason,omitempty"`
	ConfigRef     *string    `json:"config_ref,omitempty"`
	DowngradeCode *string    `json:"downgrade_code,omitempty"`
	RejectCode    *string    `json:"reject_code,omitempty"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	At            time.Time  `json:"at"`
	ConsoleURL    string     `json:"console_url"`
}

// AgentFindingResponse is returned by GET /v1/agent/findings/{finding_id}.
type AgentFindingResponse struct {
	Schema               string                    `json:"schema"`
	FindingID            string                    `json:"finding_id"`
	AdvisoryID           string                    `json:"advisory_id"`
	Advisory             string                    `json:"advisory"`
	CVEID                *string                   `json:"cve_id"`
	Aliases              []string                  `json:"aliases"`
	Ecosystem            string                    `json:"ecosystem"`
	Package              string                    `json:"package"`
	Installed            string                    `json:"installed"`
	State                string                    `json:"state"`
	Urgency              string                    `json:"urgency"`
	Reason               string                    `json:"reason"`
	Score                *float64                  `json:"score"`
	ScoreSource          *string                   `json:"score_source"`
	Exploited            bool                      `json:"exploited"`
	Malware              bool                      `json:"malware"`
	Fixed                []string                  `json:"fixed"`
	ProFixed             []string                  `json:"pro_fixed"`
	VendorSeverity       *string                   `json:"vendor_severity"`
	UpstreamDisagreement *UpstreamDisagreement     `json:"upstream_disagreement,omitempty"`
	CoverageLimits       []string                  `json:"coverage_limits"`
	Summary              *string                   `json:"summary"`
	CWEs                 []string                  `json:"cwes"`
	Latest               *string                   `json:"latest"`
	Occurrences          []FindingOccurrence       `json:"occurrences"`
	SuppressionHistory   []FindingSuppressionEvent `json:"suppression_history"`
	ConsoleURL           string                    `json:"console_url"`
	AsOf                 time.Time                 `json:"as_of"`
}

// PackageVersionHeld shows one installed version and the scoped sources holding it.
type PackageVersionHeld struct {
	Version  string   `json:"version"`
	Declared *string  `json:"declared,omitempty"`
	Sources  []string `json:"sources"`
}

// PackageAdvisoryBrief summarizes one advisory affecting a candidate stop version.
type PackageAdvisoryBrief struct {
	ID      string   `json:"id"`
	CVEID   *string  `json:"cve_id,omitempty"`
	Verdict string   `json:"verdict"`
	Fixed   []string `json:"fixed,omitempty"`
}

// PackageVersionStop evaluates a candidate target version (target_fix or latest_release).
type PackageVersionStop struct {
	Kind                string                 `json:"kind"`
	Version             string                 `json:"version"`
	Clean               bool                   `json:"clean"`
	AffectingAdvisories []PackageAdvisoryBrief `json:"affecting_advisories"`
}

// AgentPackagesResponse is returned by GET /v1/agent/packages.
type AgentPackagesResponse struct {
	Schema              string               `json:"schema"`
	Ecosystem           string               `json:"ecosystem"`
	Name                string               `json:"name"`
	Installed           []PackageVersionHeld `json:"installed"`
	OpenFindingsCount   int                  `json:"open_findings_count"`
	UrgentFindingsCount int                  `json:"urgent_findings_count"`
	TargetFix           *string              `json:"target_fix"`
	ProFixed            []string             `json:"pro_fixed"`
	LatestRelease       *string              `json:"latest_release"`
	LatestPrerelease    *string              `json:"latest_prerelease"`
	Stops               []PackageVersionStop `json:"stops"`
	Coverage            string               `json:"coverage"`
	AsOf                time.Time            `json:"as_of"`
}

// RunVerificationEvidence carries evaluation integrity and inventory-drop metadata.
type RunVerificationEvidence struct {
	FeedsHealthy       bool    `json:"feeds_healthy"`
	OSVOK              bool    `json:"osv_ok"`
	PartialGap         bool    `json:"partial_gap"`
	OmittedCount       int     `json:"omitted_count"`
	CoverageScope      *string `json:"coverage_scope"`
	EvidenceLevel      *string `json:"evidence_level"`
	DropFlagged        bool    `json:"drop_flagged"`
	PrevComponentCount *int    `json:"prev_component_count"`
	CurrComponentCount *int    `json:"curr_component_count"`
}

// RunVerificationSummary carries current open counts for the verified source.
type RunVerificationSummary struct {
	Urgent     int `json:"urgent"`
	Exploited  int `json:"exploited"`
	Malware    int `json:"malware"`
	Open       int `json:"open"`
	Unverified int `json:"unverified"`
	Waiting    int `json:"waiting"`
}

// RunActionResolved represents an action closed/verified on this run.
type RunActionResolved struct {
	ActionRef        string            `json:"action_ref"`
	Ecosystem        string            `json:"ecosystem"`
	Package          string            `json:"package"`
	Installed        string            `json:"installed"`
	State            string            `json:"state"`
	VerifiedFix      bool              `json:"verified_fix"`
	Cause            string            `json:"cause"`
	ResolutionKind   *string           `json:"resolution_kind,omitempty"`
	CohortIncomplete bool              `json:"cohort_incomplete"`
	RemainingSources []ActionSourceRef `json:"remaining_sources"`
}

// RunActionOpen represents an action still open on this source after the run.
type RunActionOpen struct {
	ActionRef          string  `json:"action_ref"`
	Ecosystem          string  `json:"ecosystem"`
	Package            string  `json:"package"`
	Installed          string  `json:"installed"`
	Urgent             bool    `json:"urgent"`
	State              string  `json:"state"`
	OpenFindingCount   int     `json:"open_finding_count"`
	UrgentFindingCount int     `json:"urgent_finding_count"`
	TargetFix          *string `json:"target_fix,omitempty"`
}

// RunActionIntroduced represents a regression action introduced by this run.
type RunActionIntroduced struct {
	ActionRef          string  `json:"action_ref"`
	Ecosystem          string  `json:"ecosystem"`
	Package            string  `json:"package"`
	Installed          string  `json:"installed"`
	Urgent             bool    `json:"urgent"`
	OpenFindingCount   int     `json:"open_finding_count"`
	UrgentFindingCount int     `json:"urgent_finding_count"`
	TargetFix          *string `json:"target_fix,omitempty"`
}

// RunVerificationResponse is returned by GET /v1/agent/runs/{run_id}.
type RunVerificationResponse struct {
	Schema                string                  `json:"schema"`
	RunID                 string                  `json:"run_id"`
	SourceID              string                  `json:"source_id"`
	ExternalKey           *string                 `json:"external_key"`
	SourceName            *string                 `json:"source_name"`
	Sequence              int64                   `json:"sequence"`
	State                 string                  `json:"state"`
	Verdict               string                  `json:"verdict"`
	CommittedAt           *time.Time              `json:"committed_at"`
	EvaluatedAt           *time.Time              `json:"evaluated_at"`
	RetryAfterSeconds     int                     `json:"retry_after_seconds"`
	Evidence              RunVerificationEvidence `json:"evidence"`
	Summary               RunVerificationSummary  `json:"summary"`
	ActionsResolved       []RunActionResolved     `json:"actions_resolved"`
	ActionsStillOpen      []RunActionOpen         `json:"actions_still_open"`
	ActionsIntroduced     []RunActionIntroduced   `json:"actions_introduced"`
	IsCurrentSequence     bool                    `json:"is_current_sequence"`
	RequestedActionStatus *string                 `json:"requested_action_status,omitempty"`
	ConsoleURL            string                  `json:"console_url"`
}

// ClaimCounts holds aggregate finding counts returned by the count-only claim-check endpoint.
type ClaimCounts struct {
	Urgent     int `json:"urgent"`
	Exploited  int `json:"exploited"`
	Malware    int `json:"malware"`
	Open       int `json:"open"`
	Unverified int `json:"unverified"`
	Waiting    int `json:"waiting"`
}

// ClaimFreshness carries feed freshness and partial-gap flags for claim-check responses.
type ClaimFreshness struct {
	FeedsHealthy  bool `json:"feeds_healthy"`
	PartialGap    bool `json:"partial_gap"`
	WaitingGroups int  `json:"waiting_groups"`
}

// ClaimStatusResponse is returned by GET /v1/alerts/sources/{source_id}/claims/{run_id}.
type ClaimStatusResponse struct {
	Schema            string         `json:"schema"`
	ClaimID           string         `json:"claim_id"`
	SourceID          string         `json:"source_id"`
	Sequence          int64          `json:"sequence"`
	State             string         `json:"state"`
	CommittedAt       time.Time      `json:"committed_at"`
	EvaluatedAt       *time.Time     `json:"evaluated_at"`
	RetryAfterSeconds int            `json:"retry_after_seconds"`
	Summary           *ClaimCounts   `json:"summary"`
	Freshness         ClaimFreshness `json:"freshness"`
	ConsoleURL        string         `json:"console_url"`
}

// AgentSuppressionsResponse is returned by GET /v1/agent/suppressions.
type AgentSuppressionsResponse struct {
	Schema  string              `json:"schema"`
	Markers []SuppressionMarker `json:"markers"`
	AsOf    time.Time           `json:"as_of"`
}

// AgentActivityItem is one secret-free event in GET /v1/agent/activity.
type AgentActivityItem struct {
	ID         string         `json:"id"`
	Category   string         `json:"category"`
	Kind       string         `json:"kind"`
	Reason     string         `json:"reason"`
	SourceID   *string        `json:"source_id,omitempty"`
	SourceName *string        `json:"source_name,omitempty"`
	Summary    string         `json:"summary"`
	Detail     map[string]any `json:"detail,omitempty"`
	RecordedAt time.Time      `json:"recorded_at"`
}

// AgentActivityResponse is returned by GET /v1/agent/activity.
type AgentActivityResponse struct {
	Schema string              `json:"schema"`
	Items  []AgentActivityItem `json:"items"`
	AsOf   time.Time           `json:"as_of"`
}

// AmbiguousRunMatch identifies one source when a run_id matches >1 source.
type AmbiguousRunMatch struct {
	SourceID    string  `json:"source_id"`
	ExternalKey *string `json:"external_key"`
}

// ErrorResponse is the structured JSON error body returned by the API.
type ErrorResponse struct {
	Status        string              `json:"status"`
	RequiredGrant string              `json:"required_grant,omitempty"`
	Operation     string              `json:"operation,omitempty"`
	Note          string              `json:"note,omitempty"`
	ConsoleURL    string              `json:"console_url,omitempty"`
	Matches       []AmbiguousRunMatch `json:"matches,omitempty"`
}

// TriageTargetInput identifies one advisory/package target when submitting a triage marker.
type TriageTargetInput struct {
	AdvisoryID    string `json:"advisory_id"`
	Ecosystem     string `json:"ecosystem"`
	PackageName   string `json:"package_name"`
	PinnedVersion string `json:"pinned_version,omitempty"`
}

// TriageMarkerRequest is the JSON request body for POST /v1/triage/markers.
type TriageMarkerRequest struct {
	Direction   string              `json:"direction,omitempty"`
	Class       string              `json:"class,omitempty"`
	Reason      string              `json:"reason,omitempty"`
	Note        string              `json:"note"`
	ConfigRef   string              `json:"config_ref,omitempty"`
	EvidenceURL string              `json:"evidence_url,omitempty"`
	SubmittedBy string              `json:"submitted_by,omitempty"`
	Days        *int                `json:"days,omitempty"`
	SourceIDs   []string            `json:"source_ids"`
	Targets     []TriageTargetInput `json:"targets"`
}

// ContainsPossibleSecret checks all free-text fields in a triage marker request.
func (r TriageMarkerRequest) ContainsPossibleSecret() bool {
	if ContainsPossibleSecret(r.Note) ||
		ContainsPossibleSecret(r.ConfigRef) ||
		ContainsPossibleSecret(r.EvidenceURL) ||
		ContainsPossibleSecret(r.SubmittedBy) {
		return true
	}
	for _, t := range r.Targets {
		if ContainsPossibleSecret(t.AdvisoryID) ||
			ContainsPossibleSecret(t.Ecosystem) ||
			ContainsPossibleSecret(t.PackageName) ||
			ContainsPossibleSecret(t.PinnedVersion) {
			return true
		}
	}
	return false
}

// TriageMarkerResponse is returned by POST /v1/triage/markers.
type TriageMarkerResponse struct {
	MarkerID  string `json:"marker_id"`
	Status    string `json:"status"`
	ReviewURL string `json:"review_url,omitempty"`
}

// TriageWithdrawRequest is the JSON request body for POST /v1/triage/markers/{id}/withdraw.
type TriageWithdrawRequest struct {
	ShortenTo *time.Time `json:"shorten_to,omitempty"`
}

// TriageWithdrawResponse is returned by POST /v1/triage/markers/{id}/withdraw.
type TriageWithdrawResponse struct {
	Status    string     `json:"status"`
	MarkerID  string     `json:"marker_id"`
	State     string     `json:"state"`
	Version   int        `json:"version,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// ActionWorkLinkRequest is the JSON request body for POST /v1/triage/actions/{ref}/work-link.
type ActionWorkLinkRequest struct {
	Kind  string `json:"kind"`
	URL   string `json:"url"`
	Label string `json:"label"`
}

// ContainsPossibleSecret checks all fields in an action work-link request.
func (r ActionWorkLinkRequest) ContainsPossibleSecret() bool {
	return ContainsPossibleSecret(r.URL) || ContainsPossibleSecret(r.Label) || ContainsPossibleSecret(r.Kind)
}

// ActionWorkLinkResponse is returned by POST /v1/triage/actions/{ref}/work-link.
type ActionWorkLinkResponse struct {
	Status   string         `json:"status"`
	WorkLink ActionWorkLink `json:"work_link"`
}
