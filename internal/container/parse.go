package container

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	eco "github.com/PatchKeep/collectors/internal/ecosystem"
)

type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cdxComponent struct {
	Type       string        `json:"type"`
	Name       string        `json:"name"`
	Version    string        `json:"version,omitempty"`
	PURL       string        `json:"purl"`
	Properties []cdxProperty `json:"properties,omitempty"`
}

type cdxToolComponent struct {
	Type string `json:"type"`
	Name string `json:"name"`
}

type cdxTools struct {
	Components []cdxToolComponent `json:"components"`
}

type cdxMetadata struct {
	Tools      cdxTools      `json:"tools"`
	Properties []cdxProperty `json:"properties,omitempty"`
}

type cdxBOM struct {
	BOMFormat   string         `json:"bomFormat"`
	SpecVersion string         `json:"specVersion"`
	Metadata    cdxMetadata    `json:"metadata"`
	Components  []cdxComponent `json:"components"`
}

// parseOSRelease extracts ID and VERSION_ID from /etc/os-release.
func parseOSRelease(data []byte) (id, versionID string) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		switch strings.TrimSpace(k) {
		case "ID":
			id = strings.ToLower(v)
		case "VERSION_ID":
			versionID = v
		}
	}
	return id, versionID
}

// parseAPKInstalled parses /lib/apk/db/installed stanzas into CycloneDX components.
// Every eligible native Alpine row is marked with patchkeep:apk:origin=image-inferred
// (/lib/apk/db/installed identifies the source package via o:,
// not the supplying repository). Stanzas with missing origin or invalid versions
// are still emitted so internal/collect/project.go holds them transparently.
func parseAPKInstalled(data []byte, versionID string) ([]cdxComponent, error) {
	distro := "alpine-" + versionID
	if k, ok := eco.AlpineKey(versionID); ok {
		distro = strings.TrimPrefix(k, "apk-")
	}
	var comps []cdxComponent
	var pkg, ver, origin string
	flush := func() {
		defer func() { pkg, ver, origin = "", "", "" }()
		if pkg == "" {
			return
		}
		q := url.Values{}
		if versionID != "" {
			q.Set("distro", distro)
		}
		if origin != "" {
			q.Set("upstream", origin)
		}
		purl := fmt.Sprintf("pkg:apk/alpine/%s@%s?%s",
			url.PathEscape(pkg), url.PathEscape(ver), q.Encode())
		comps = append(comps, cdxComponent{
			Type:    "library",
			Name:    pkg,
			Version: ver,
			PURL:    purl,
			Properties: []cdxProperty{
				{Name: "patchkeep:apk:origin", Value: "image-inferred"},
			},
		})
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flush()
			continue
		}
		if len(line) < 2 || line[1] != ':' {
			continue
		}
		val := line[2:]
		switch line[0] {
		case 'P':
			pkg = val
		case 'V':
			ver = val
		case 'o':
			origin = val
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("parsing /lib/apk/db/installed: %w", err)
	}
	flush()
	sort.Slice(comps, func(i, j int) bool {
		if comps[i].Name != comps[j].Name {
			return comps[i].Name < comps[j].Name
		}
		return comps[i].Version < comps[j].Version
	})
	return comps, nil
}

// isInstalledDPKGStatus reports whether a dpkg Status field denotes a currently
// installed package. Distroless /var/lib/dpkg/status.d/* fragments may omit
// Status altogether (empty string), which is treated as installed.
// In dpkg Status "<selection> <flag> <state>", the third token records actual
// package state independently of requested selection (so "deinstall ok installed"
// and "purge ok installed" are still installed until removal completes, while
// "config-files", "not-installed", "half-installed", and "unpacked" are skipped).
func isInstalledDPKGStatus(status string) bool {
	if status == "" {
		return true
	}
	fields := strings.Fields(strings.ToLower(status))
	return len(fields) == 3 && fields[2] == "installed"
}

// parseDPKGStatus parses /var/lib/dpkg/status (or status.d/* for distroless)
// RFC822 stanzas into CycloneDX components with patchkeep:deb:origin=image-inferred.
func parseDPKGStatus(data []byte, vendor, versionID string) ([]cdxComponent, error) {
	distro := vendor + "-" + versionID
	if k, ok := eco.DistroKey(vendor, versionID); ok {
		distro = strings.TrimPrefix(k, "deb-")
	}
	var comps []cdxComponent
	var pkg, ver, source, status string
	flush := func() {
		defer func() { pkg, ver, source, status = "", "", "", "" }()
		if pkg == "" || !isInstalledDPKGStatus(status) {
			return
		}
		upstream := pkg
		if source != "" {
			// Debian Policy 5.6.1: "Source: name" or "Source: name (source-version)".
			if i := strings.IndexAny(source, " \t"); i >= 0 {
				sp := strings.TrimSpace(source[:i])
				sv := strings.TrimSpace(source[i+1:])
				sv = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(sv, "("), ")"))
				if sp != "" {
					if sv != "" {
						upstream = sp + "@" + sv
					} else {
						upstream = sp
					}
				}
			} else {
				upstream = source
			}
		}
		q := url.Values{}
		if versionID != "" {
			q.Set("distro", distro)
		}
		q.Set("upstream", upstream)
		purl := fmt.Sprintf("pkg:deb/%s/%s@%s?%s",
			url.PathEscape(vendor), url.PathEscape(pkg), url.PathEscape(ver), q.Encode())
		comps = append(comps, cdxComponent{
			Type:    "library",
			Name:    pkg,
			Version: ver,
			PURL:    purl,
			Properties: []cdxProperty{
				{Name: "patchkeep:deb:origin", Value: "image-inferred"},
			},
		})
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "package":
			pkg = v
		case "version":
			ver = v
		case "source":
			source = v
		case "status":
			status = v
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("parsing /var/lib/dpkg/status: %w", err)
	}
	flush()
	sort.Slice(comps, func(i, j int) bool {
		if comps[i].Name != comps[j].Name {
			return comps[i].Name < comps[j].Name
		}
		return comps[i].Version < comps[j].Version
	})
	return comps, nil
}

func buildCycloneDX(kind, system string, excludedMounts []string, comps []cdxComponent, imageDigest, imagePlatform string) ([]byte, error) {
	toolName := "patchkeep collect --container"
	if kind == "image" {
		toolName = "patchkeep collect --image"
	}
	props := []cdxProperty{
		{Name: "patchkeep:source:kind", Value: kind},
	}
	if system != "" {
		props = append(props, cdxProperty{Name: "patchkeep:host:system", Value: system})
	}
	if imageDigest != "" {
		props = append(props, cdxProperty{Name: "patchkeep:image:digest", Value: imageDigest})
	}
	if imagePlatform != "" {
		props = append(props, cdxProperty{Name: "patchkeep:image:platform", Value: imagePlatform})
	}
	if len(excludedMounts) > 0 {
		props = append(props, cdxProperty{
			Name:  "patchkeep:container:excluded_mounts",
			Value: strings.Join(excludedMounts, ","),
		})
	}
	if comps == nil {
		comps = []cdxComponent{}
	}
	bom := cdxBOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.5",
		Metadata: cdxMetadata{
			Tools: cdxTools{
				Components: []cdxToolComponent{{Type: "application", Name: toolName}},
			},
			Properties: props,
		},
		Components: comps,
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(bom); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
