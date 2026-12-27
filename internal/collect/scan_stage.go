package collect

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

// stageLocalScan runs local target collection in a throwaway staging directory
// under u.patchkeepDir so failed or cancelled local scans never provision orphan
// sources or burn add-only grant slots. Because the source does not
// exist on the server yet, partial-failure skipping is permitted here.
func (u *termUI) stageLocalScan(ctx context.Context, targets []discoveredTarget) (*localSource, collectOutcome, error) {
	if len(targets) == 0 {
		return nil, collectOutcome{}, errors.New("no scan target selected")
	}
	if err := os.MkdirAll(u.patchkeepDir, 0o700); err != nil {
		return nil, collectOutcome{}, err
	}
	stageDir, err := os.MkdirTemp(u.patchkeepDir, ".stage-*")
	if err != nil {
		return nil, collectOutcome{}, err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(stageDir)
		}
	}()
	tokPath := filepath.Join(stageDir, "token")
	if err := os.WriteFile(tokPath, []byte("staging-placeholder\n"), 0o600); err != nil {
		return nil, collectOutcome{}, err
	}
	caPath := filepath.Join(stageDir, "ca.pem")
	if err := os.WriteFile(caPath, []byte{}, 0o600); err != nil {
		return nil, collectOutcome{}, err
	}
	stageCfgPath := filepath.Join(stageDir, "source.json")
	stageCfgObj := Config{
		Source:  "00000000-0000-4000-8000-000000000000",
		URL:     "https://inbound.patkp.com",
		CA:      "ca.pem",
		Token:   "token",
		Input:   "inventory.json",
		Spool:   "spool.db",
		Consent: "consent.json",
	}
	rawCfg, err := json.MarshalIndent(stageCfgObj, "", "  ")
	if err != nil {
		return nil, collectOutcome{}, err
	}
	if err := writeAtomic(stageCfgPath, append(rawCfg, '\n')); err != nil {
		return nil, collectOutcome{}, err
	}
	loaded, err := loadConfig(stageCfgPath)
	if err != nil {
		return nil, collectOutcome{}, err
	}
	stageSrc := &localSource{
		folder:  stageDir,
		name:    filepath.Base(stageDir),
		cfgPath: stageCfgPath,
		cfg:     loaded,
	}
	outcome, err := u.collectTargetsIntoSource(ctx, stageSrc, targets, true)
	if err != nil {
		return nil, collectOutcome{}, err
	}
	finalCfg, err := loadConfig(stageCfgPath)
	if err != nil {
		return nil, collectOutcome{}, err
	}
	stageSrc.cfg = finalCfg
	cleanup = false
	return stageSrc, outcome, nil
}

// copyStagedArtifacts copies the staged inventory (and consent / sub-files /
// private_patterns) into a freshly provisioned source directory.
func copyStagedArtifacts(stageDir string, src *localSource, targets []discoveredTarget, stageSubFiles []string, stagePriv []string) ([]string, error) {
	if len(stagePriv) > 0 {
		raw, err := os.ReadFile(src.cfgPath)
		if err != nil {
			return nil, err
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, err
		}
		doc["private_patterns"] = stagePriv
		out, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			return nil, err
		}
		if err := writeAtomic(src.cfgPath, append(out, '\n')); err != nil {
			return nil, err
		}
	}
	// Preserve any Keep-local / Track consent decisions recorded during staging
	// (e.g. unscoped workspace or local-path npm packages via held-names.txt).
	stageConsent := filepath.Join(stageDir, "consent.json")
	if cdata, cerr := os.ReadFile(stageConsent); cerr == nil {
		dstConsent := src.cfg.Consent
		if dstConsent == "" {
			dstConsent = filepath.Join(src.folder, "consent.json")
		}
		if werr := writeAtomic(dstConsent, cdata); werr != nil {
			return nil, werr
		}
	} else if !errors.Is(cerr, os.ErrNotExist) {
		return nil, cerr
	}
	if len(stageSubFiles) == 0 && len(targets) == 1 && targets[0].Stack == "go-binary" {
		raw, err := os.ReadFile(src.cfgPath)
		if err != nil {
			return nil, err
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, err
		}
		doc["format"] = "go-binary"
		doc["input"] = absPath(targets[0].Path)
		out, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			return nil, err
		}
		if err := writeAtomic(src.cfgPath, append(out, '\n')); err != nil {
			return nil, err
		}
		return nil, nil
	}
	if len(targets) == 1 && len(stageSubFiles) == 0 {
		srcInv := filepath.Join(stageDir, "inventory.json")
		dstInv := filepath.Join(src.folder, "inventory.json")
		data, err := os.ReadFile(srcInv)
		if err != nil {
			return nil, err
		}
		if werr := writeAtomic(dstInv, data); werr != nil {
			return nil, werr
		}
		return nil, nil
	}
	dstSubDir := filepath.Join(src.folder, "sub")
	if err := os.MkdirAll(dstSubDir, 0o700); err != nil {
		return nil, err
	}
	var dstSubFiles []string
	for _, sf := range stageSubFiles {
		data, err := os.ReadFile(sf)
		if err != nil {
			return nil, err
		}
		dst := filepath.Join(dstSubDir, filepath.Base(sf))
		if err := writeAtomic(dst, data); err != nil {
			return nil, err
		}
		dstSubFiles = append(dstSubFiles, dst)
	}
	// Also copy merged inventory.json if already produced during staged review.
	srcMerged := filepath.Join(stageDir, "inventory.json")
	if mdata, merr := os.ReadFile(srcMerged); merr == nil {
		if werr := writeAtomic(filepath.Join(src.folder, "inventory.json"), mdata); werr != nil {
			return nil, werr
		}
	} else if !errors.Is(merr, os.ErrNotExist) {
		return nil, merr
	}
	return dstSubFiles, nil
}
