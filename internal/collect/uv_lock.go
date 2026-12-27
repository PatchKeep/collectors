package collect

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var (
	rePEP508Name = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$`)
	reGitCommit  = regexp.MustCompile(`^[0-9A-Fa-f]{7,64}$`)
	reSchemePref = regexp.MustCompile(`^([A-Za-z0-9+.-]+)\+([A-Za-z0-9+.-]+://.*)$`)
)

// privatePyPIRef returns a distribution URL guaranteed to stay held local by
// Project(). If sanitizing raw (stripping credentials/query/fragment)
// or Project's downloadHost check would treat the URL as public PyPI (e.g.,
// https://user:pass@pypi.org/simple or https://pypi.org:8443/simple), it
// returns a fixed non-HTTPS private-registry marker instead.
func privatePyPIRef(raw string) string {
	ref := sanitizeURLForRef(raw)
	if isPublicPyPIURL(ref) || publicDownload("pypi", ref) {
		return "file://private-registry"
	}
	return ref
}

// ParseUVLockCDX strictly parses a uv.lock TOML document into CycloneDX 1.5
// JSON with full structural validation, required package fields, declared
// dependency reference matching, and privacy holds.
func ParseUVLockCDX(data []byte) ([]byte, error) {
	if len(data) > MaxInput {
		return nil, ErrTooLarge
	}
	root, err := parseStrictTOML(string(data))
	if err != nil {
		return nil, &lockfileScanError{
			category: "uv.lock malformed; nothing sent",
			detail:   fmt.Errorf("uv.lock TOML parse error: %w", err),
		}
	}

	verVal, ok := root["version"]
	if !ok {
		return nil, &lockfileScanError{
			category: "uv.lock malformed; nothing sent",
			detail:   errors.New("uv.lock missing required version header"),
		}
	}
	verInt, ok := verVal.(int64)
	if !ok || verInt < 1 {
		return nil, &lockfileScanError{
			category: "uv.lock malformed; nothing sent",
			detail:   errors.New("uv.lock version must be a positive integer"),
		}
	}

	type uvNormSource struct {
		kind   string
		norm   string
		commit string
		refs   string
		subdir string
	}
	normUVSource := func(srcAny any, ownerLabel string) (uvNormSource, string, string, error) {
		srcMap, ok := srcAny.(map[string]any)
		if !ok || len(srcMap) == 0 {
			return uvNormSource{}, "", "", fmt.Errorf("uv.lock %s missing required source", ownerLabel)
		}
		for _, k := range []string{"virtual", "editable", "directory", "path"} {
			if v, exists := srcMap[k]; exists {
				s, ok := v.(string)
				if !ok || s == "" {
					return uvNormSource{}, "", "", fmt.Errorf("uv.lock %s has invalid %s source", ownerLabel, k)
				}
				return uvNormSource{kind: k, norm: path.Clean(strings.ReplaceAll(s, `\`, "/"))}, k, s, nil
			}
		}
		for _, k := range []string{"registry", "git", "url"} {
			if v, exists := srcMap[k]; exists {
				s, ok := v.(string)
				if !ok || s == "" {
					return uvNormSource{}, "", "", fmt.Errorf("uv.lock %s has invalid %s source", ownerLabel, k)
				}
				surl := sanitizeURLForRef(s)
				prefix := ""
				rest := surl
				if m := reSchemePref.FindStringSubmatch(surl); len(m) == 3 {
					prefix = strings.ToLower(m[1]) + "+"
					rest = m[2]
				}
				u, uerr := url.Parse(rest)
				if uerr != nil || u.Scheme == "" {
					return uvNormSource{}, "", "", fmt.Errorf("uv.lock %s has invalid %s URL", ownerLabel, k)
				}
				host := strings.ToLower(u.Hostname())
				if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
					host = "[" + host + "]"
				}
				netloc := host
				if p := u.Port(); p != "" {
					netloc = host + ":" + p
				}
				upath := u.Path
				if k == "registry" {
					upath = strings.TrimRight(upath, "/")
				}
				normU := prefix + (&url.URL{
					Scheme: strings.ToLower(u.Scheme),
					Host:   netloc,
					Path:   upath,
				}).String()
				ns := uvNormSource{kind: k, norm: normU}
				if k == "git" {
					rawRest := s
					if m := reSchemePref.FindStringSubmatch(s); len(m) == 3 {
						rawRest = m[2]
					}
					if ur, rerr := url.Parse(rawRest); rerr == nil {
						frag := strings.TrimSpace(ur.Fragment)
						if reGitCommit.MatchString(frag) {
							frag = strings.ToLower(frag)
						}
						ns.commit = frag
						var refParts []string
						q := ur.Query()
						for qk, qvs := range q {
							qkl := strings.ToLower(qk)
							for _, qv := range qvs {
								switch qkl {
								case "rev", "tag", "branch":
									val := qv
									if qkl == "rev" && reGitCommit.MatchString(val) {
										val = strings.ToLower(val)
									}
									refParts = append(refParts, qkl+"="+val)
								case "subdirectory":
									if qv != "" {
										ns.subdir = path.Clean(strings.ReplaceAll(qv, `\`, "/"))
									}
								}
							}
						}
						sort.Strings(refParts)
						ns.refs = strings.Join(refParts, "&")
					}
				}
				return ns, k, s, nil
			}
		}
		return uvNormSource{}, "", "", fmt.Errorf("uv.lock %s has unsupported source", ownerLabel)
	}

	type declaredRef struct {
		name      string
		hasVer    bool
		ver       string
		hasSource bool
		source    uvNormSource
		ctxLabel  string
	}
	var declaredRefs []declaredRef

	collectDepList := func(val any, ctxLabel string) error {
		list, ok := val.([]any)
		if !ok {
			return fmt.Errorf("uv.lock %s must be an array", ctxLabel)
		}
		for _, item := range list {
			if s, isStr := item.(string); isStr {
				if s == "" || !rePEP508Name.MatchString(s) {
					return fmt.Errorf("uv.lock %s entry missing valid name", ctxLabel)
				}
				declaredRefs = append(declaredRefs, declaredRef{name: s, ctxLabel: ctxLabel})
				continue
			}
			dep, ok := item.(map[string]any)
			if !ok {
				return fmt.Errorf("uv.lock %s entry is not a table", ctxLabel)
			}
			dname, ok := dep["name"].(string)
			if !ok || dname == "" || !rePEP508Name.MatchString(dname) {
				return fmt.Errorf("uv.lock %s entry missing valid name", ctxLabel)
			}
			dr := declaredRef{name: dname, ctxLabel: ctxLabel}
			if dv, exists := dep["version"]; exists && dv != nil {
				dvs, ok := dv.(string)
				if !ok || dvs == "" || !reLocalVerChars.MatchString(dvs) {
					return fmt.Errorf("uv.lock %s entry %q has invalid version", ctxLabel, dname)
				}
				dr.hasVer = true
				dr.ver = dvs
			}
			if ds, exists := dep["source"]; exists && ds != nil {
				ns, _, _, serr := normUVSource(ds, fmt.Sprintf("%s entry %q", ctxLabel, dname))
				if serr != nil {
					return serr
				}
				dr.hasSource = true
				dr.source = ns
			}
			declaredRefs = append(declaredRefs, dr)
		}
		return nil
	}

	malformed := func(err error) ([]byte, error) {
		return nil, &lockfileScanError{
			category: "uv.lock malformed; nothing sent",
			detail:   err,
		}
	}

	if manifestAny, exists := root["manifest"]; exists {
		manifest, ok := manifestAny.(map[string]any)
		if !ok {
			return malformed(errors.New("uv.lock 'manifest' must be a table"))
		}
		if memAny, hasMem := manifest["members"]; hasMem {
			memList, ok := memAny.([]any)
			if !ok {
				return malformed(errors.New("uv.lock 'manifest.members' must be an array"))
			}
			for _, m := range memList {
				ms, ok := m.(string)
				if !ok || ms == "" || !rePEP508Name.MatchString(ms) {
					return malformed(errors.New("uv.lock 'manifest.members' has invalid name"))
				}
				declaredRefs = append(declaredRefs, declaredRef{name: ms, ctxLabel: "manifest.members"})
			}
		}
	}

	var rawPkgs []any
	if pkgAny, exists := root["package"]; exists {
		list, ok := pkgAny.([]any)
		if !ok {
			return malformed(errors.New("uv.lock 'package' must be an array of tables"))
		}
		rawPkgs = list
	}

	checkArtifactURLs := func(pkg map[string]any) string {
		var urls []string
		if sdist, ok := pkg["sdist"].(map[string]any); ok {
			if u, ok := sdist["url"].(string); ok && u != "" {
				urls = append(urls, u)
			}
		}
		if wheels, ok := pkg["wheels"].([]any); ok {
			for _, w := range wheels {
				if wm, ok := w.(map[string]any); ok {
					if u, ok := wm["url"].(string); ok && u != "" {
						urls = append(urls, u)
					}
				}
			}
		}
		for _, u := range urls {
			if !isPublicPyPIURL(u) {
				return privatePyPIRef(u)
			}
		}
		return ""
	}

	type presentPkg struct {
		name   string
		hasVer bool
		ver    string
		source uvNormSource
	}
	var present []presentPkg
	var subject *nativeCDXComponent
	components := make([]nativeCDXComponent, 0, len(rawPkgs))
	type seenKey struct{ kind, name, ver, ref string }
	seen := map[seenKey]bool{}

	for idx, pkgAny := range rawPkgs {
		pkg, ok := pkgAny.(map[string]any)
		if !ok {
			return malformed(fmt.Errorf("uv.lock package #%d is not a table", idx+1))
		}
		rawName, ok := pkg["name"].(string)
		if !ok || rawName == "" || !rePEP508Name.MatchString(rawName) {
			return malformed(fmt.Errorf("uv.lock package #%d missing valid name", idx+1))
		}
		name := normPyPIName(rawName)

		if deps, exists := pkg["dependencies"]; exists {
			if err := collectDepList(deps, fmt.Sprintf("package %q dependencies", rawName)); err != nil {
				return malformed(err)
			}
		}
		for _, grpField := range []string{"optional-dependencies", "dev-dependencies"} {
			if grpAny, exists := pkg[grpField]; exists {
				grpMap, ok := grpAny.(map[string]any)
				if !ok {
					return malformed(fmt.Errorf("uv.lock package %q %s must be a table", rawName, grpField))
				}
				grpKeys := make([]string, 0, len(grpMap))
				for k := range grpMap {
					grpKeys = append(grpKeys, k)
				}
				sort.Strings(grpKeys)
				for _, gname := range grpKeys {
					if err := collectDepList(grpMap[gname], fmt.Sprintf("package %q %s.%s", rawName, grpField, gname)); err != nil {
						return malformed(err)
					}
				}
			}
		}

		normSrc, srcKind, srcVal, serr := normUVSource(pkg["source"], fmt.Sprintf("package %q", rawName))
		if serr != nil {
			return malformed(serr)
		}

		if srcKind == "virtual" {
			pver := ""
			if vv, exists := pkg["version"]; exists && vv != nil {
				vs, ok := vv.(string)
				if !ok {
					return malformed(fmt.Errorf("uv.lock package %q has invalid version", rawName))
				}
				if vs != "" && !reLocalVerChars.MatchString(vs) {
					return malformed(fmt.Errorf("uv.lock package %q has invalid version %q", rawName, vs))
				}
				pver = vs
			}
			present = append(present, presentPkg{name: name, hasVer: pver != "", ver: pver, source: normSrc})
			if subject == nil && srcVal == "." {
				subject = &nativeCDXComponent{
					Type:    "application",
					Name:    name,
					Version: pver,
					PURL:    pypiPURL(name, pver),
				}
			} else {
				ref := "file://" + url.PathEscape(srcVal)
				sk := seenKey{"local", name, pver, srcVal}
				if !seen[sk] {
					seen[sk] = true
					purl := "pkg:pypi/" + url.PathEscape(name)
					if pver != "" {
						purl = pypiPURL(name, pver)
					}
					components = append(components, nativeCDXComponent{
						Type:               "library",
						Name:               name,
						Version:            pver,
						PURL:               purl,
						ExternalReferences: []nativeCDXExtRef{{Type: "distribution", URL: ref}},
					})
				}
			}
			continue
		}

		pver, ok := pkg["version"].(string)
		if !ok || pver == "" || !reLocalVerChars.MatchString(pver) {
			return malformed(fmt.Errorf("uv.lock package %q missing valid version", rawName))
		}
		present = append(present, presentPkg{name: name, hasVer: true, ver: pver, source: normSrc})

		switch srcKind {
		case "editable", "directory", "path":
			if subject == nil && srcVal == "." {
				subject = &nativeCDXComponent{
					Type:    "application",
					Name:    name,
					Version: pver,
					PURL:    pypiPURL(name, pver),
				}
			} else {
				ref := "file://" + url.PathEscape(srcVal)
				sk := seenKey{"local", name, pver, srcVal}
				if !seen[sk] {
					seen[sk] = true
					components = append(components, nativeCDXComponent{
						Type:               "library",
						Name:               name,
						Version:            pver,
						PURL:               pypiPURL(name, pver),
						ExternalReferences: []nativeCDXExtRef{{Type: "distribution", URL: ref}},
					})
				}
			}
		case "registry":
			privRef := ""
			if !isPublicPyPIURL(srcVal) {
				privRef = privatePyPIRef(srcVal)
			} else if badArt := checkArtifactURLs(pkg); badArt != "" {
				privRef = badArt
			}
			if privRef == "" {
				sk := seenKey{"pypi", name, pver, ""}
				if !seen[sk] {
					seen[sk] = true
					components = append(components, nativeCDXComponent{
						Type:    "library",
						Name:    name,
						Version: pver,
						PURL:    pypiPURL(name, pver),
					})
				}
			} else {
				sk := seenKey{"reg", name, pver, privRef}
				if !seen[sk] {
					seen[sk] = true
					components = append(components, nativeCDXComponent{
						Type:               "library",
						Name:               name,
						Version:            pver,
						PURL:               pypiPURL(name, pver),
						ExternalReferences: []nativeCDXExtRef{{Type: "distribution", URL: privRef}},
					})
				}
			}
		case "git":
			ref := privatePyPIRef(srcVal)
			sk := seenKey{"git", name, pver, ref}
			if !seen[sk] {
				seen[sk] = true
				components = append(components, nativeCDXComponent{
					Type:    "library",
					Name:    name,
					Version: pver,
					PURL:    pypiPURL(name, pver) + "?vcs_url=" + url.QueryEscape(ref),
					ExternalReferences: []nativeCDXExtRef{
						{Type: "vcs", URL: ref},
						{Type: "distribution", URL: ref},
					},
				})
			}
		case "url":
			ref := privatePyPIRef(srcVal)
			sk := seenKey{"url", name, pver, ref}
			if !seen[sk] {
				seen[sk] = true
				components = append(components, nativeCDXComponent{
					Type:               "library",
					Name:               name,
					Version:            pver,
					PURL:               pypiPURL(name, pver) + "?download_url=" + url.QueryEscape(ref),
					ExternalReferences: []nativeCDXExtRef{{Type: "distribution", URL: ref}},
				})
			}
		default:
			return malformed(fmt.Errorf("uv.lock package %q has unsupported source", rawName))
		}
	}

	for _, dr := range declaredRefs {
		rn := normPyPIName(dr.name)
		matched := false
		for _, p := range present {
			if p.name != rn {
				continue
			}
			if dr.hasVer && (!p.hasVer || p.ver != dr.ver) {
				continue
			}
			if dr.hasSource && p.source != dr.source {
				continue
			}
			matched = true
			break
		}
		if !matched {
			return malformed(fmt.Errorf("uv.lock %s references %q which has no [[package]] record matching declared version/source", dr.ctxLabel, dr.name))
		}
	}

	doc := nativeCDXDocument{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.5",
		Version:     1,
		Components:  components,
	}
	if subject != nil {
		doc.Metadata = &nativeCDXMetadata{Component: subject}
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// strictTOMLParser parses the TOML 1.0 subset emitted by uv.lock while failing
// closed on truncated/malformed constructs (unclosed strings, arrays, tables).
type strictTOMLParser struct {
	s    string
	i    int
	n    int
	line int
}

func parseStrictTOML(src string) (map[string]any, error) {
	if strings.HasPrefix(src, "\xef\xbb\xbf") {
		src = strings.TrimPrefix(src, "\xef\xbb\xbf")
	}
	src = strings.ReplaceAll(src, "\r\n", "\n")
	src = strings.ReplaceAll(src, "\r", "\n")
	p := &strictTOMLParser{s: src, n: len(src), line: 1}
	return p.parseDocument()
}

func (p *strictTOMLParser) errf(format string, args ...any) error {
	return fmt.Errorf("line %d: "+format, append([]any{p.line}, args...)...)
}

func (p *strictTOMLParser) skipWSOnly() {
	for p.i < p.n && (p.s[p.i] == ' ' || p.s[p.i] == '\t') {
		p.i++
	}
}

func (p *strictTOMLParser) skipWSAndComments() {
	for p.i < p.n {
		c := p.s[p.i]
		if c == ' ' || c == '\t' {
			p.i++
		} else if c == '\n' {
			p.i++
			p.line++
		} else if c == '#' {
			for p.i < p.n && p.s[p.i] != '\n' {
				p.i++
			}
		} else {
			break
		}
	}
}

func (p *strictTOMLParser) skipLineEnd() error {
	p.skipWSOnly()
	if p.i < p.n && p.s[p.i] == '#' {
		for p.i < p.n && p.s[p.i] != '\n' {
			p.i++
		}
	}
	if p.i < p.n {
		if p.s[p.i] != '\n' {
			return p.errf("unexpected trailing token %q", p.s[p.i])
		}
		p.i++
		p.line++
	}
	return nil
}

func isTOMLBareKeyChar(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
}

func (p *strictTOMLParser) parseBasicString(multiline bool) (string, error) {
	if multiline {
		p.i += 3
		if p.i < p.n && p.s[p.i] == '\n' {
			p.i++
			p.line++
		}
	} else {
		p.i++
	}
	var b strings.Builder
	for p.i < p.n {
		if multiline && strings.HasPrefix(p.s[p.i:], `"""`) {
			p.i += 3
			return b.String(), nil
		}
		c := p.s[p.i]
		if !multiline && c == '"' {
			p.i++
			return b.String(), nil
		}
		if !multiline && c == '\n' {
			return "", p.errf("unterminated string")
		}
		if c == '\\' {
			p.i++
			if p.i >= p.n {
				return "", p.errf("unterminated escape in string")
			}
			esc := p.s[p.i]
			p.i++
			switch esc {
			case '"':
				b.WriteByte('"')
			case '\\':
				b.WriteByte('\\')
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case 'u':
				if p.i+4 > p.n {
					return "", p.errf("truncated \\u escape")
				}
				v, err := strconv.ParseUint(p.s[p.i:p.i+4], 16, 32)
				if err != nil {
					return "", p.errf("invalid \\u escape")
				}
				b.WriteRune(rune(v))
				p.i += 4
			case 'U':
				if p.i+8 > p.n {
					return "", p.errf("truncated \\U escape")
				}
				v, err := strconv.ParseUint(p.s[p.i:p.i+8], 16, 32)
				if err != nil {
					return "", p.errf("invalid \\U escape")
				}
				b.WriteRune(rune(v))
				p.i += 8
			case '\n':
				if !multiline {
					return "", p.errf("invalid escape in single-line string")
				}
				p.line++
				for p.i < p.n && (p.s[p.i] == ' ' || p.s[p.i] == '\t' || p.s[p.i] == '\n') {
					if p.s[p.i] == '\n' {
						p.line++
					}
					p.i++
				}
			default:
				return "", p.errf("unsupported string escape \\%c", esc)
			}
			continue
		}
		if c == '\n' {
			p.line++
		}
		b.WriteByte(c)
		p.i++
	}
	return "", p.errf("unterminated string")
}

func (p *strictTOMLParser) parseLiteralString(multiline bool) (string, error) {
	if multiline {
		p.i += 3
		if p.i < p.n && p.s[p.i] == '\n' {
			p.i++
			p.line++
		}
	} else {
		p.i++
	}
	start := p.i
	for p.i < p.n {
		if multiline && strings.HasPrefix(p.s[p.i:], `'''`) {
			out := p.s[start:p.i]
			p.i += 3
			return out, nil
		}
		c := p.s[p.i]
		if !multiline && c == '\'' {
			out := p.s[start:p.i]
			p.i++
			return out, nil
		}
		if !multiline && c == '\n' {
			return "", p.errf("unterminated literal string")
		}
		if c == '\n' {
			p.line++
		}
		p.i++
	}
	return "", p.errf("unterminated literal string")
}

func (p *strictTOMLParser) parseKeySeg() (string, error) {
	p.skipWSOnly()
	if p.i >= p.n {
		return "", p.errf("expected key")
	}
	if p.s[p.i] == '"' {
		return p.parseBasicString(false)
	}
	if p.s[p.i] == '\'' {
		return p.parseLiteralString(false)
	}
	start := p.i
	for p.i < p.n && isTOMLBareKeyChar(p.s[p.i]) {
		p.i++
	}
	if p.i == start {
		return "", p.errf("expected key at %q", p.s[p.i])
	}
	return p.s[start:p.i], nil
}

func (p *strictTOMLParser) parseKeyPath() ([]string, error) {
	seg, err := p.parseKeySeg()
	if err != nil {
		return nil, err
	}
	out := []string{seg}
	for {
		p.skipWSOnly()
		if p.i < p.n && p.s[p.i] == '.' {
			p.i++
			next, err := p.parseKeySeg()
			if err != nil {
				return nil, err
			}
			out = append(out, next)
		} else {
			break
		}
	}
	return out, nil
}

func (p *strictTOMLParser) parseValue(depth int) (any, error) {
	if depth > 64 {
		return nil, p.errf("nesting depth exceeded")
	}
	p.skipWSOnly()
	if p.i >= p.n {
		return nil, p.errf("expected value")
	}
	c := p.s[p.i]
	switch {
	case strings.HasPrefix(p.s[p.i:], `"""`):
		return p.parseBasicString(true)
	case c == '"':
		return p.parseBasicString(false)
	case strings.HasPrefix(p.s[p.i:], `'''`):
		return p.parseLiteralString(true)
	case c == '\'':
		return p.parseLiteralString(false)
	case c == '[':
		return p.parseArray(depth + 1)
	case c == '{':
		return p.parseInlineTable(depth + 1)
	}
	start := p.i
	for p.i < p.n {
		ch := p.s[p.i]
		if ch == ',' || ch == ']' || ch == '}' || ch == '#' || ch == '\n' {
			break
		}
		p.i++
	}
	tok := strings.TrimSpace(p.s[start:p.i])
	if tok == "" {
		return nil, p.errf("empty value")
	}
	if tok == "true" {
		return true, nil
	}
	if tok == "false" {
		return false, nil
	}
	cleanNum := strings.ReplaceAll(tok, "_", "")
	if iv, err := strconv.ParseInt(cleanNum, 0, 64); err == nil {
		return iv, nil
	}
	if fv, err := strconv.ParseFloat(cleanNum, 64); err == nil {
		return fv, nil
	}
	// Accept ISO-8601 date/time literals (e.g. uv.lock metadata timestamps).
	if len(tok) >= 10 && tok[4] == '-' && tok[7] == '-' {
		return tok, nil
	}
	return nil, p.errf("invalid TOML value %q", tok)
}

func (p *strictTOMLParser) parseArray(depth int) ([]any, error) {
	p.i++ // '['
	out := []any{}
	for {
		p.skipWSAndComments()
		if p.i >= p.n {
			return nil, p.errf("unterminated array")
		}
		if p.s[p.i] == ']' {
			p.i++
			return out, nil
		}
		v, err := p.parseValue(depth)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
		p.skipWSAndComments()
		if p.i >= p.n {
			return nil, p.errf("unterminated array")
		}
		if p.s[p.i] == ',' {
			p.i++
			continue
		}
		if p.s[p.i] == ']' {
			p.i++
			return out, nil
		}
		return nil, p.errf("expected ',' or ']' in array")
	}
}

func (p *strictTOMLParser) parseInlineTable(depth int) (map[string]any, error) {
	p.i++ // '{'
	tbl := map[string]any{}
	for {
		p.skipWSOnly()
		if p.i >= p.n {
			return nil, p.errf("unterminated inline table")
		}
		if p.s[p.i] == '}' {
			p.i++
			return tbl, nil
		}
		if p.s[p.i] == '\n' {
			return nil, p.errf("newline not allowed in inline table")
		}
		kp, err := p.parseKeyPath()
		if err != nil {
			return nil, err
		}
		p.skipWSOnly()
		if p.i >= p.n || p.s[p.i] != '=' {
			return nil, p.errf("expected '=' in inline table")
		}
		p.i++
		v, err := p.parseValue(depth)
		if err != nil {
			return nil, err
		}
		if err := assignTOMLPath(tbl, kp, v); err != nil {
			return nil, p.errf("%v", err)
		}
		p.skipWSOnly()
		if p.i >= p.n {
			return nil, p.errf("unterminated inline table")
		}
		if p.s[p.i] == ',' {
			p.i++
			continue
		}
		if p.s[p.i] == '}' {
			p.i++
			return tbl, nil
		}
		return nil, p.errf("expected ',' or '}' in inline table")
	}
}

func assignTOMLPath(tbl map[string]any, path []string, val any) error {
	cur := tbl
	for _, seg := range path[:len(path)-1] {
		next, exists := cur[seg]
		if !exists {
			m := map[string]any{}
			cur[seg] = m
			cur = m
			continue
		}
		m, ok := next.(map[string]any)
		if !ok {
			return fmt.Errorf("key %q is not a table", seg)
		}
		cur = m
	}
	last := path[len(path)-1]
	if _, exists := cur[last]; exists {
		return fmt.Errorf("duplicate key %q", last)
	}
	cur[last] = val
	return nil
}

func (p *strictTOMLParser) parseDocument() (map[string]any, error) {
	root := map[string]any{}
	cur := root
	for {
		p.skipWSAndComments()
		if p.i >= p.n {
			return root, nil
		}
		if p.s[p.i] == '[' {
			isArr := strings.HasPrefix(p.s[p.i:], "[[")
			if isArr {
				p.i += 2
			} else {
				p.i++
			}
			kp, err := p.parseKeyPath()
			if err != nil {
				return nil, err
			}
			p.skipWSOnly()
			if isArr {
				if !strings.HasPrefix(p.s[p.i:], "]]") {
					return nil, p.errf("expected ']]' after array-of-tables header")
				}
				p.i += 2
			} else {
				if p.i >= p.n || p.s[p.i] != ']' {
					return nil, p.errf("expected ']' after table header")
				}
				p.i++
			}
			if err := p.skipLineEnd(); err != nil {
				return nil, err
			}
			node := root
			for _, seg := range kp[:len(kp)-1] {
				next, exists := node[seg]
				if !exists {
					m := map[string]any{}
					node[seg] = m
					node = m
					continue
				}
				switch typed := next.(type) {
				case map[string]any:
					node = typed
				case []any:
					if len(typed) == 0 {
						return nil, p.errf("empty array-of-tables at %q", seg)
					}
					lastTbl, ok := typed[len(typed)-1].(map[string]any)
					if !ok {
						return nil, p.errf("non-table array at %q", seg)
					}
					node = lastTbl
				default:
					return nil, p.errf("key %q is not a table", seg)
				}
			}
			last := kp[len(kp)-1]
			if isArr {
				var arr []any
				if existing, exists := node[last]; exists {
					var ok bool
					arr, ok = existing.([]any)
					if !ok {
						return nil, p.errf("key %q already defined as non-array", last)
					}
				}
				elem := map[string]any{}
				arr = append(arr, elem)
				node[last] = arr
				cur = elem
			} else {
				if existing, exists := node[last]; exists {
					m, ok := existing.(map[string]any)
					if !ok {
						return nil, p.errf("key %q already defined as non-table", last)
					}
					cur = m
				} else {
					m := map[string]any{}
					node[last] = m
					cur = m
				}
			}
			continue
		}

		kp, err := p.parseKeyPath()
		if err != nil {
			return nil, err
		}
		p.skipWSOnly()
		if p.i >= p.n || p.s[p.i] != '=' {
			return nil, p.errf("expected '=' after key")
		}
		p.i++
		val, err := p.parseValue(0)
		if err != nil {
			return nil, err
		}
		if err := p.skipLineEnd(); err != nil {
			return nil, err
		}
		if err := assignTOMLPath(cur, kp, val); err != nil {
			return nil, p.errf("%v", err)
		}
	}
}
