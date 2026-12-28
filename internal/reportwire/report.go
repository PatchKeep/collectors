// Package reportwire defines the inventory values and limits shared by
// collectors and ingestion handlers. Both sides validate their own input.
package reportwire

import (
	"regexp"

	eco "github.com/PatchKeep/collectors/internal/ecosystem"
)

const (
	// MaxChunks bounds a staged run. MaxRows bounds one request.
	MaxChunks = 16
	MaxRows   = 4096
	// APIKeyPrefix identifies unified grant-scoped PatchKeep API keys.
	APIKeyPrefix = "pk_api_"
)

// Closed vocabularies for Kubernetes observation evidence levels and
// unresolved reasons. Treat as read-only.
var (
	EvidenceLevels = []string{
		"running",
		"completed_pod",
		"configured_digest",
		"registry_verified",
		"unresolved",
	}
	UnresolvedReasons = []string{
		"mutable_tag_unverified",
		"registry_auth_required",
		"registry_unreachable",
		"platform_unknown",
		"unverifiable_image_id",
		"unsupported_image",
	}
)

// ValidEvidenceLevel reports whether v is a closed-vocabulary non-empty
// Kubernetes observation evidence level.
func ValidEvidenceLevel(v string) bool {
	for _, x := range EvidenceLevels {
		if v == x {
			return true
		}
	}
	return false
}

// ValidUnresolvedReason reports whether v is a closed-vocabulary non-empty
// reason explaining why a Kubernetes container image could not be verified.
func ValidUnresolvedReason(v string) bool {
	for _, x := range UnresolvedReasons {
		if v == x {
			return true
		}
	}
	return false
}

var toolchainPattern = regexp.MustCompile(`^(go[0-9]+\.[0-9]+(\.[0-9]+)?((rc|beta)[0-9]+)?)?$`)

// ValidRow checks a normalized component, including the exact Go toolchain
// format for standard library rows when the version is known.
func ValidRow(ecosystem, name, version string) bool {
	if !eco.ValidName(ecosystem, name) || !eco.ValidVersion(ecosystem, version) {
		return false
	}
	return ecosystem != "golang" || name != "stdlib" || ValidToolchain(version)
}

// floorPattern is a go.mod go line at Go 1.21 or later: the language
// version 1.N, a release candidate 1.NrcR or a release 1.N.P.
var floorPattern = regexp.MustCompile(`^1\.(2[1-9]|[3-9][0-9]|[1-9][0-9]{2,3})(\.(0|[1-9][0-9]{0,3})|rc[1-9][0-9]{0,3})?$`)

// ValidDeclared permits a go.mod floor from Go 1.21 onward only when
// the standard library's exact toolchain version is unknown.
func ValidDeclared(ecosystem, name, version, declared string) bool {
	return ecosystem == "golang" && name == "stdlib" && version == "" && floorPattern.MatchString(declared)
}

// ValidByType bounds omitted counts by the reported total. A collector
// may leave some of the omissions unclassified.
func ValidByType(m map[string]int64, omitted int64) bool {
	if len(m) > 32 {
		return false
	}
	var sum int64
	for k, n := range m {
		if !eco.IsAcceptedCountKey(k) || n < 0 || n > omitted {
			return false
		}
		sum += n
	}
	return sum <= omitted
}

// ValidToolchain accepts a Go toolchain version or the empty unknown value.
func ValidToolchain(v string) bool { return toolchainPattern.MatchString(v) }
