package reportwire

// Placement describes where a source runs and what its inventory covers.
// All fields are optional. Ingest applies stricter rules than stored maps.
type Placement struct {
	Env      string   `json:"env,omitempty"`
	Exposure string   `json:"exposure,omitempty"`
	Role     string   `json:"role,omitempty"`
	Behind   []string `json:"behind,omitempty"`
	Covers   string   `json:"covers,omitempty"`
}

// Treat the vocabulary as read-only. Previously stored values must stay valid.
var (
	Envs      = []string{"production", "staging", "development", "build", "other"}
	Exposures = []string{"internet", "internal", "isolated", "unknown"}
	Roles     = []string{"none", "edge"}
	Covers    = []string{"requirement", "installed", "binary", "image", "host", "other"}
)

// MaxBehind limits the number of edge sources behind which a source can sit.
const MaxBehind = 8
