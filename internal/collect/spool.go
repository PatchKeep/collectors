package collect

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	eco "github.com/PatchKeep/collectors/internal/ecosystem"
	"github.com/PatchKeep/collectors/internal/reportwire"
)

// Consent is the owner's choice per identity for one source, persisted in
// the consent file. An identity in neither list stays local and is listed as
// awaiting a choice; Keep local wins over Track.
type Consent struct {
	Track     []string `json:"track"`
	KeepLocal []string `json:"keep_local"`
}

func (c Consent) tracks(id string) bool { return contains(c.Track, id) }
func (c Consent) keeps(id string) bool  { return contains(c.KeepLocal, id) }

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

var (
	errConsent  = errors.New("collect: consent file unreadable or malformed")
	errIdentity = errors.New("collect: an identity is ecosystem/name, with a covered ecosystem (" + covered + ")")
	errSpool    = errors.New("collect: spool unreadable or damaged; nothing sent")
	errWrite    = errors.New("collect: spool or consent file could not be written; nothing sent")
	errBusy     = errors.New("collect: another collector is running for this spool")
	errOther    = errors.New("collect: the spool belongs to another source")
)

// validIdentity: ecosystem/name with a name Inbound takes.
func validIdentity(id string) bool {
	e, name, ok := strings.Cut(id, "/")
	if !ok {
		return false
	}
	// Preserve existing local consent entries for GitHub Actions subpath
	// identities (e.g. githubactions/org/repo/.github/workflows/deploy.yml)
	// while keeping transmitted rows strictly canonical owner/repo.
	if e == "githubactions" && validGitHubActionName(name) {
		return reportwire.ValidRow(e, eco.Normalize(e, name), "")
	}
	return reportwire.ValidRow(e, name, "")
}

func readConsent(file string) (Consent, error) {
	var c Consent
	data, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil || len(data) > 1<<20 {
		return c, errConsent
	}
	if err := strictJSON(data, &c); err != nil {
		return c, errConsent
	}
	for _, id := range append(append([]string{}, c.Track...), c.KeepLocal...) {
		if !validIdentity(id) {
			return c, errConsent
		}
	}
	return c, nil
}

// record adds the owner's choices: an identity moves to the list chosen
// last and leaves the other.
func (c *Consent) record(track, keep []string) {
	without := func(list, drop []string) []string {
		var out []string
		for _, x := range list {
			if !contains(drop, x) {
				out = append(out, x)
			}
		}
		return out
	}
	c.Track = unique(append(without(c.Track, keep), track...))
	c.KeepLocal = unique(append(without(c.KeepLocal, track), keep...))
}

func unique(list []string) []string {
	out := []string{}
	for _, x := range list {
		if !contains(out, x) {
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}

// State is the spool's state.json. Credential is a domain-separated digest
// of the token, never the token or Inbound's hash of it. Epoch counts the
// credentials this spool has seen, so a rotated token starts a new local
// epoch.
type State struct {
	Version    int      `json:"version"`
	Source     string   `json:"source"`
	Credential string   `json:"credential"`
	Epoch      int64    `json:"epoch"`
	Next       int64    `json:"next_sequence"`
	Pending    *Pending `json:"pending"`
	// Last is the inventory Inbound last accepted, as a digest of its rows,
	// so a rerun with nothing changed can say so.
	// Older spool files omit this field.
	Last *Accepted `json:"last_accepted,omitempty"`
	// LiveTargetKind records when this source's inventory.json was produced
	// by a live container/OCI/Kubernetes extraction (e.g. "oci-image",
	// "k8s-workload", "docker-container", "docker-image") so a bare
	// `patchkeep collect --config` cannot silently re-stamp collected_at on
	// stale saved rows without re-checking the target.
	LiveTargetKind string `json:"live_target_kind,omitempty"`
}

// Accepted records the last run Inbound acknowledged.
type Accepted struct {
	Rows string `json:"rows_digest"`
	At   string `json:"at"`
}

// Pending is a spooled run not yet acknowledged with 204. Its request bodies
// are the files run/<index>.json, resent byte for byte.
type Pending struct {
	Run      string   `json:"run_id"`
	Sequence int64    `json:"sequence"`
	Epoch    int64    `json:"epoch"`
	Digests  []string `json:"digests"`
	// Rows is the digest of the run's rows and omitted count, which
	// becomes State.Last when Inbound accepts it.
	Rows string `json:"rows_digest,omitempty"`
}

// rowsDigest identifies an inventory's content: its sorted rows, omitted
// count, and bounded host runtime state (when present), not the run ID,
// sequence or time. Including HostRuntime ensures rebooting into a newer
// kernel registers as a real change rather than "unchanged".
func rowsDigest(p Projection) string {
	h := sha256.New()
	data, _ := json.Marshal(p.Rows)
	h.Write(data)
	fmt.Fprintf(h, "\x00%d", p.Omitted)
	if p.HostRuntime != nil {
		hr, _ := json.Marshal(p.HostRuntime)
		h.Write([]byte("\x00hr\x00"))
		h.Write(hr)
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

func credential(token string) string {
	sum := sha256.Sum256([]byte("patchkeep collect credential\x00" + token))
	return hex.EncodeToString(sum[:16])
}

type spool struct {
	dir  string
	lock *os.File
}

// openSpool creates the directory and takes an exclusive lock that the
// kernel drops if the collector is killed.
func openSpool(dir string) (*spool, error) {
	if err := os.MkdirAll(filepath.Join(dir, "run"), 0o700); err != nil {
		return nil, errWrite
	}
	// MkdirAll sets the mode only on creation; tighten an existing spool.
	if os.Chmod(dir, 0o700) != nil || os.Chmod(filepath.Join(dir, "run"), 0o700) != nil {
		return nil, errWrite
	}
	f, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, errWrite
	}
	if err := lockFileNonBlocking(f); err != nil {
		f.Close()
		return nil, errBusy
	}
	return &spool{dir: dir, lock: f}, nil
}

func (s *spool) close() { s.lock.Close() }

func (s *spool) state() (State, error) {
	var st State
	data, err := os.ReadFile(filepath.Join(s.dir, "state.json"))
	if errors.Is(err, os.ErrNotExist) {
		return State{Version: 1}, nil
	}
	if err != nil || strictJSON(data, &st) != nil || st.Version != 1 {
		return st, errSpool
	}
	return st, nil
}

// save replaces state.json atomically: write, fsync, rename, fsync the
// directory. The rename is the commit point of a spooled run.
func (s *spool) save(st State) error {
	data, err := json.Marshal(st)
	if err != nil {
		return errWrite
	}
	return writeAtomic(filepath.Join(s.dir, "state.json"), data)
}

func writeAtomic(file string, data []byte) error {
	dir := filepath.Dir(file)
	f, err := os.CreateTemp(dir, "."+filepath.Base(file)+".tmp-*")
	if err != nil {
		return errWrite
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return errWrite
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return errWrite
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return errWrite
	}
	if err := f.Close(); err != nil {
		return errWrite
	}
	if err := os.Rename(tmp, file); err != nil {
		return errWrite
	}
	cleanup = false
	return syncDir(dir)
}

func (s *spool) chunkFile(i int) string {
	return filepath.Join(s.dir, "run", fmt.Sprintf("%02d.json", i))
}

// write puts the bodies on disk, fsynced, and returns their digests. Any
// earlier run's files are removed first.
func (s *spool) write(bodies [][]byte) ([]string, error) {
	s.clearChunks()
	var digests []string
	for i, b := range bodies {
		f, err := os.OpenFile(s.chunkFile(i), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			return nil, errWrite
		}
		_, werr := f.Write(b)
		serr := f.Sync()
		if cerr := f.Close(); werr != nil || serr != nil || cerr != nil {
			return nil, errWrite
		}
		sum := sha256.Sum256(b)
		digests = append(digests, hex.EncodeToString(sum[:]))
	}
	if err := syncDir(filepath.Join(s.dir, "run")); err != nil {
		return nil, err
	}
	return digests, nil
}

// bodies reads a pending run back and checks each file against its digest.
func (s *spool) bodies(p *Pending) ([][]byte, error) {
	var out [][]byte
	for i, d := range p.Digests {
		b, err := os.ReadFile(s.chunkFile(i))
		if err != nil {
			return nil, errSpool
		}
		if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != d {
			return nil, errSpool
		}
		out = append(out, b)
	}
	if len(out) == 0 {
		return nil, errSpool
	}
	return out, nil
}

func (s *spool) clearChunks() {
	entries, _ := os.ReadDir(filepath.Join(s.dir, "run"))
	for _, e := range entries {
		os.Remove(filepath.Join(s.dir, "run", e.Name()))
	}
}

func strictJSON(data []byte, v any) error {
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data")
	}
	return nil
}
