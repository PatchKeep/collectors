//! Native offline lockfile parsers for all covered PatchKeep ecosystems + pnpm/yarn.
//! Zero external dependencies; never invokes npm, go, cargo, or any network call.

use crate::json;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct RawComponent {
    pub ecosystem: String,
    pub name: String,
    pub version: String,
    pub declared: Option<String>, // Used for golang/stdlib declared floor
    pub hold_reason: Option<String>,
    pub registry_host: Option<String>,
    pub is_subject: bool,
}

impl RawComponent {
    pub fn simple(ecosystem: &str, name: &str, version: &str) -> Self {
        Self {
            ecosystem: ecosystem.to_string(),
            name: name.to_string(),
            version: version.to_string(),
            declared: None,
            hold_reason: None,
            registry_host: None,
            is_subject: false,
        }
    }
}

pub fn parse_manifest(stack: &str, path: &Path) -> Result<Vec<RawComponent>, String> {
    if stack == "githubactions" {
        return parse_github_actions_path(path);
    }
    let content = fs::read_to_string(path).map_err(|e| format!("read {}: {}", path.display(), e))?;
    match stack {
        "npm" => parse_package_lock(&content),
        "pnpm" => parse_pnpm_lock(&content),
        "yarn" => parse_yarn_lock(&content),
        "golang" => parse_go_mod(&content),
        "cargo" => parse_cargo_lock(&content),
        "pypi" => {
            let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            match fname {
                "uv.lock" | "poetry.lock" | "pdm.lock" => parse_toml_python_lock(&content),
                "Pipfile.lock" => parse_pipfile_lock(&content),
                _ => parse_requirements_txt(&content),
            }
        }
        "gem" => parse_gemfile_lock(&content),
        "nuget" => parse_nuget_lock(&content),
        "composer" => parse_composer_lock(&content),
        "maven" => parse_gradle_lock(&content),
        "hex" => parse_mix_lock(&content),
        "pub" => parse_pubspec_lock(&content),
        "sbom" => parse_sbom(&content).map(|(rows, _)| rows),
        _ => Err(format!("unsupported stack: {}", stack)),
    }
}

/// Parses CycloneDX JSON, SPDX 2.x JSON, or PatchKeep projection JSON offline.
/// Returns (components, detected_format_label).
pub fn parse_sbom(content: &str) -> Result<(Vec<RawComponent>, String), String> {
    let val = json::parse(content)?;

    // 1. CycloneDX JSON
    if val.get("bomFormat").and_then(|v| v.as_str()) == Some("CycloneDX") {
        let mut out = Vec::new();
        if let Some(meta_comp) = val.get("metadata").and_then(|m| m.get("component")) {
            if let Some(mut c) = parse_cdx_component(meta_comp) {
                c.is_subject = true;
                c.hold_reason = Some("the inventory's own subject".into());
                out.push(c);
            }
        }
        if let Some(comps) = val.get("components").and_then(|v| v.as_arr()) {
            for comp in comps {
                if let Some(c) = parse_cdx_component(comp) {
                    out.push(c);
                }
            }
        }
        let spec = val
            .get("specVersion")
            .and_then(|v| v.as_str())
            .unwrap_or("1.x");
        return Ok((out, format!("CycloneDX {}", spec)));
    }

    // 2. SPDX 2.x JSON
    if let Some(spdx_ver) = val.get("spdxVersion").and_then(|v| v.as_str()) {
        if spdx_ver.starts_with("SPDX-") {
            let mut out = Vec::new();
            if let Some(pkgs) = val.get("packages").and_then(|v| v.as_arr()) {
                for pkg in pkgs {
                    let mut purl = None;
                    if let Some(refs) = pkg.get("externalRefs").and_then(|v| v.as_arr()) {
                        for r in refs {
                            if r.get("referenceType").and_then(|v| v.as_str()) == Some("purl") {
                                purl = r.get("referenceLocator").and_then(|v| v.as_str());
                                break;
                            }
                        }
                    }
                    let Some(purl_str) = purl else {
                        continue;
                    };
                    if let Some(mut c) = parse_purl_component(purl_str) {
                        if let Some(dl) = pkg.get("downloadLocation").and_then(|v| v.as_str()) {
                            let dl_trimmed = dl.trim();
                            if !dl_trimmed.is_empty() && dl_trimmed != "NOASSERTION" && dl_trimmed != "NONE" {
                                match extract_distribution_host(&c.ecosystem, dl_trimmed) {
                                    Ok(host) => {
                                        if has_public_registry_hosts(&c.ecosystem)
                                            && !is_public_registry_host(&c.ecosystem, &host)
                                            && c.hold_reason.is_none()
                                        {
                                            c.hold_reason = Some(format!("non-public download host ({})", host));
                                        }
                                        c.registry_host = Some(host);
                                    }
                                    Err(reason) => {
                                        if has_public_registry_hosts(&c.ecosystem) && c.hold_reason.is_none() {
                                            c.hold_reason = Some(reason.into());
                                        }
                                    }
                                }
                            }
                        }
                        out.push(c);
                    }
                }
            }
            return Ok((out, spdx_ver.to_string()));
        }
    }

    // 3. PatchKeep projection JSON
    if let Some(comps) = val.get("components").and_then(|v| v.as_arr()) {
        let mut out = Vec::new();
        for comp in comps {
            let eco = comp.get("ecosystem").and_then(|v| v.as_str()).unwrap_or("");
            let name = comp.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let ver = comp.get("version").and_then(|v| v.as_str()).unwrap_or("");
            if !eco.is_empty() && !name.is_empty() {
                let mut c = RawComponent::simple(eco, name, ver);
                if let Some(dec) = comp.get("declared").and_then(|v| v.as_str()) {
                    c.declared = Some(dec.to_string());
                }
                out.push(c);
            }
        }
        if !out.is_empty() {
            return Ok((out, "PatchKeep Projection".into()));
        }
    }

    Err("file is not CycloneDX JSON, SPDX JSON, or PatchKeep projection JSON".into())
}

fn parse_cdx_component(comp: &json::Json) -> Option<RawComponent> {
    if let Some(purl) = comp.get("purl").and_then(|v| v.as_str()) {
        let mut c = parse_purl_component(purl)?;
        // Check externalReferences distribution URLs off public hosts (1b)
        if let Some(refs) = comp.get("externalReferences").and_then(|v| v.as_arr()) {
            for r in refs {
                if r.get("type").and_then(|v| v.as_str()) == Some("distribution") {
                    if let Some(url) = r.get("url").and_then(|v| v.as_str()) {
                        let url_trimmed = url.trim();
                        if url_trimmed.is_empty() {
                            continue;
                        }
                        match extract_distribution_host(&c.ecosystem, url_trimmed) {
                            Ok(host) => {
                                if has_public_registry_hosts(&c.ecosystem)
                                    && !is_public_registry_host(&c.ecosystem, &host)
                                    && c.hold_reason.is_none()
                                {
                                    c.hold_reason = Some(format!("non-public distribution host ({})", host));
                                }
                                c.registry_host = Some(host);
                            }
                            Err(reason) => {
                                if has_public_registry_hosts(&c.ecosystem) && c.hold_reason.is_none() {
                                    c.hold_reason = Some(reason.into());
                                }
                            }
                        }
                    }
                }
            }
        }
        return Some(c);
    }
    let name = comp.get("name").and_then(|v| v.as_str())?;
    let ver = comp.get("version").and_then(|v| v.as_str()).unwrap_or("");
    Some(RawComponent {
        ecosystem: "generic".into(),
        name: name.into(),
        version: ver.into(),
        declared: None,
        hold_reason: None,
        registry_host: None,
        is_subject: false,
    })
}

fn parse_purl_component(purl: &str) -> Option<RawComponent> {
    let rest = purl.strip_prefix("pkg:")?;
    let (main_part, qual_part) = match rest.split_once('?') {
        Some((a, b)) => (a, Some(b)),
        None => (rest, None),
    };
    let main_part = main_part.split('#').next().unwrap_or(main_part);
    let (type_and_path, version) = match main_part.rfind('@') {
        Some(idx) if idx > 0 => (&main_part[..idx], percent_decode(&main_part[idx + 1..])),
        _ => (main_part, String::new()),
    };
    let (raw_type, raw_name) = type_and_path.split_once('/')?;
    let eco = raw_type.to_ascii_lowercase();
    let decoded_name = percent_decode(raw_name);
    let name = match eco.as_str() {
        "pypi" => pep503(&decoded_name),
        "cargo" | "nuget" | "composer" | "hex" | "pub" | "os-macos" | "os-windows" | "os-linux-kernel" => {
            decoded_name.to_ascii_lowercase()
        }
        "githubactions" => canonicalize_github_action_name(&decoded_name),
        "maven" => decoded_name.replacen('/', ":", 1),
        _ => decoded_name,
    };

    let mut hold_reason = None;
    let mut registry_host = None;

    if matches!(eco.as_str(), "deb" | "apk" | "rpm") {
        hold_reason = Some("OS package origin not stated in SBOM (use host scan)".into());
    }

    if let Some(qs) = qual_part {
        for pair in qs.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                let k_low = k.to_ascii_lowercase();
                if matches!(k_low.as_str(), "repository_url" | "download_url" | "vcs_url") {
                    let dv = percent_decode(v);
                    // Parity with Go qualified(purl): any purl qualifier naming a
                    // registry, download, or VCS location holds the component local.
                    if let Some(host) = extract_url_host(&dv) {
                        registry_host = Some(host.clone());
                        if hold_reason.is_none() {
                            hold_reason = Some(format!("names registry/source host ({})", host));
                        }
                    } else if hold_reason.is_none() {
                        hold_reason = Some(format!("names qualifier {}", k_low));
                    }
                }
            }
        }
    }

    Some(RawComponent {
        ecosystem: eco,
        name,
        version,
        declared: None,
        hold_reason,
        registry_host,
        is_subject: false,
    })
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(b) = u8::from_str_radix(hex, 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn has_public_registry_hosts(eco: &str) -> bool {
    // Parity with Go internal/ecosystem/ecosystem.go: Composer has no
    // download-host allowlist because dist URLs point to code-host archives.
    matches!(
        eco,
        "npm" | "cargo" | "pypi" | "gem" | "nuget" | "maven" | "hex" | "pub"
    )
}

fn extract_distribution_host(eco: &str, url: &str) -> Result<String, &'static str> {
    let trimmed = url.trim();
    let bytes = trimmed.as_bytes();
    let (is_https, rest) = if bytes.len() >= 8 && bytes[..8].eq_ignore_ascii_case(b"https://") {
        (true, &trimmed[8..])
    } else if eco == "maven" {
        if bytes.len() >= 7 && bytes[..7].eq_ignore_ascii_case(b"http://") {
            (false, &trimmed[7..])
        } else {
            return Err("non-HTTP(S) distribution URL");
        }
    } else {
        return Err("non-HTTPS distribution URL");
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err("invalid distribution URL");
    }
    if authority.contains('@') {
        return Err("credentialed distribution URL");
    }
    let (host, port) = if let Some(h) = authority.strip_prefix('[') {
        // IPv6 literals are never public registry hostnames.
        let _ = h;
        return Err("non-public distribution host");
    } else if let Some((h, p)) = authority.split_once(':') {
        (h, Some(p))
    } else {
        (authority, None)
    };
    if let Some(p) = port {
        let ok_port = (is_https && p == "443") || (!is_https && p == "80");
        if !ok_port {
            return Err("non-default port in distribution URL");
        }
    }
    if host.is_empty() {
        return Err("invalid distribution URL");
    }
    Ok(host.to_ascii_lowercase())
}

fn is_public_registry_host(eco: &str, host: &str) -> bool {
    match eco {
        "npm" => matches!(host, "registry.npmjs.org" | "registry.yarnpkg.com"),
        "cargo" => matches!(host, "crates.io" | "static.crates.io" | "index.crates.io"),
        "pypi" => matches!(host, "pypi.org" | "files.pythonhosted.org" | "pypi.python.org"),
        "gem" => matches!(host, "rubygems.org" | "index.rubygems.org"),
        "nuget" => matches!(host, "api.nuget.org" | "www.nuget.org" | "globalcdn.nuget.org"),
        "maven" => matches!(
            host,
            "repo1.maven.org"
                | "repo.maven.apache.org"
                | "central.sonatype.com"
                | "oss.sonatype.org"
                | "s01.oss.sonatype.org"
                | "ossrh-staging-api.central.sonatype.com"
                | "repo.spring.io"
                | "repository.apache.org"
                | "maven.google.com"
                | "dl.google.com"
                | "plugins.gradle.org"
                | "repository.jboss.org"
                | "maven.repository.redhat.com"
                | "repo.eclipse.org"
                | "packages.confluent.io"
        ),
        "hex" => matches!(host, "hex.pm" | "repo.hex.pm"),
        "pub" => matches!(host, "pub.dev" | "pub.dartlang.org"),
        _ => false,
    }
}

/// Parses npm package-lock.json (v2/v3) offline.
pub fn parse_package_lock(content: &str) -> Result<Vec<RawComponent>, String> {
    let val = json::parse(content)?;
    let mut out = Vec::new();
    let root_name = val.get("name").and_then(|v| v.as_str()).unwrap_or("");
    let root_ver = val.get("version").and_then(|v| v.as_str()).unwrap_or("");
    if !root_name.is_empty() {
        out.push(RawComponent {
            ecosystem: "npm".into(),
            name: root_name.into(),
            version: root_ver.into(),
            declared: None,
            hold_reason: Some("the inventory's own subject".into()),
            registry_host: None,
            is_subject: true,
        });
    }

    if let Some(pkgs) = val.get("packages").and_then(|v| v.as_obj()) {
        for (path_key, entry) in pkgs {
            if path_key.is_empty() {
                continue;
            }
            if entry.get("dev").and_then(|v| v.as_bool()).unwrap_or(false) {
                continue;
            }
            let is_link = entry.get("link").and_then(|v| v.as_bool()).unwrap_or(false);
            let name = entry
                .get("name")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| {
                    path_key
                        .rsplit("node_modules/")
                        .next()
                        .unwrap_or(path_key)
                        .to_string()
                });
            let version = entry
                .get("version")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let resolved = entry
                .get("resolved")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let host = extract_url_host(resolved);
            let mut hold_reason = None;
            if is_link {
                hold_reason = Some("workspace or linked package".into());
            } else if let Some(ref h) = host {
                if h != "registry.npmjs.org" {
                    hold_reason = Some(format!("non-public registry ({})", h));
                }
            }
            out.push(RawComponent {
                ecosystem: "npm".into(),
                name,
                version,
                declared: None,
                hold_reason,
                registry_host: host,
                is_subject: false,
            });
        }
    }
    Ok(out)
}

/// Parses pnpm-lock.yaml package keys offline.
pub fn parse_pnpm_lock(content: &str) -> Result<Vec<RawComponent>, String> {
    let mut out = Vec::new();
    let mut in_packages = false;
    for line in content.lines() {
        if !line.starts_with(' ') && !line.starts_with('\t') {
            in_packages = line.trim_end().starts_with("packages:");
            continue;
        }
        if !in_packages {
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        // pnpm v9: "  'lodash@4.17.21':" or "  /@scope/pkg@1.2.3:"
        if line.starts_with("  ") && !line.starts_with("    ") && trimmed.ends_with(':') {
            let key = trimmed
                .trim_end_matches(':')
                .trim_matches('\'')
                .trim_matches('"')
                .trim_start_matches('/');
            let key = key.split('(').next().unwrap_or(key);
            if let Some(idx) = key.rfind('@') {
                if idx > 0 {
                    let name = &key[..idx];
                    let ver = &key[idx + 1..];
                    if !name.is_empty() && !ver.is_empty() {
                        out.push(RawComponent::simple("npm", name, ver));
                    }
                }
            }
        }
    }
    Ok(out)
}

/// Parses yarn.lock (v1/berry) offline.
pub fn parse_yarn_lock(content: &str) -> Result<Vec<RawComponent>, String> {
    let mut out = Vec::new();
    let mut current_name: Option<String> = None;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') && trimmed.ends_with(':') {
            let first = trimmed.split(',').next().unwrap_or(trimmed);
            let clean = first.trim().trim_end_matches(':').trim_matches('"');
            let clean = clean.replace("@npm:", "@");
            if let Some(idx) = clean.rfind('@') {
                if idx > 0 {
                    current_name = Some(clean[..idx].to_string());
                }
            }
        } else if let Some(ref name) = current_name {
            if let Some(rest) = trimmed.strip_prefix("version ") {
                let ver = rest.trim().trim_matches('"');
                out.push(RawComponent::simple("npm", name, ver));
                current_name = None;
            } else if let Some(rest) = trimmed.strip_prefix("version:") {
                let ver = rest.trim().trim_matches('"');
                out.push(RawComponent::simple("npm", name, ver));
                current_name = None;
            }
        }
    }
    Ok(out)
}

/// Parses go.mod offline (including module subject, declared Go floor, requires, and local replaces).
pub fn parse_go_mod(content: &str) -> Result<Vec<RawComponent>, String> {
    let mut out = Vec::new();
    let mut in_require = false;
    let mut in_replace = false;
    let mut local_replaces: Vec<String> = Vec::new();
    let mut go_floor: Option<String> = None;

    for raw_line in content.lines() {
        let line = raw_line.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("module ") {
            let m = rest.trim().trim_matches('"');
            out.push(RawComponent {
                ecosystem: "golang".into(),
                name: m.into(),
                version: String::new(),
                declared: None,
                hold_reason: Some("the inventory's own subject".into()),
                registry_host: None,
                is_subject: true,
            });
            continue;
        }
        if let Some(rest) = line.strip_prefix("go ") {
            if let Some(norm) = crate::net::normalize_go_declared(rest.trim()) {
                go_floor = Some(norm);
            }
            continue;
        }
        if line == "require (" {
            in_require = true;
            continue;
        }
        if line == "replace (" {
            in_replace = true;
            continue;
        }
        if line == ")" {
            in_require = false;
            in_replace = false;
            continue;
        }
        if let Some(rest) = line.strip_prefix("require ") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.len() >= 2 {
                out.push(RawComponent::simple("golang", parts[0], parts[1]));
            }
            continue;
        }
        if in_require {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 {
                out.push(RawComponent::simple("golang", parts[0], parts[1]));
            }
            continue;
        }
        if in_replace || line.starts_with("replace ") {
            let body = line.strip_prefix("replace ").unwrap_or(line);
            if let Some((lhs, rhs)) = body.split_once("=>") {
                let rhs = rhs.trim();
                if rhs.starts_with('.') || rhs.starts_with('/') {
                    if let Some(mod_path) = lhs.split_whitespace().next() {
                        local_replaces.push(mod_path.to_string());
                    }
                }
            }
        }
    }

    for item in &mut out {
        if local_replaces.contains(&item.name) {
            item.hold_reason = Some("local directory replacement".into());
        }
    }

    if let Some(floor) = go_floor {
        out.push(RawComponent {
            ecosystem: "golang".into(),
            name: "stdlib".into(),
            version: String::new(),
            declared: Some(floor),
            hold_reason: None,
            registry_host: None,
            is_subject: false,
        });
    }

    Ok(out)
}

/// Parses Cargo.lock offline.
pub fn parse_cargo_lock(content: &str) -> Result<Vec<RawComponent>, String> {
    let mut out = Vec::new();
    let mut name = String::new();
    let mut version = String::new();
    let mut source = String::new();
    let mut in_pkg = false;

    let flush = |out: &mut Vec<RawComponent>, n: &mut String, v: &mut String, s: &mut String| {
        if !n.is_empty() && !v.is_empty() {
            let mut hold = None;
            let mut is_subject = false;
            if s.is_empty() {
                hold = Some("local workspace crate (no registry source)".into());
                is_subject = true;
            } else if !s.contains("crates.io") {
                hold = Some(format!("non-crates.io source ({})", s));
            }
            out.push(RawComponent {
                ecosystem: "cargo".into(),
                name: n.to_ascii_lowercase(),
                version: v.clone(),
                declared: None,
                hold_reason: hold,
                registry_host: None,
                is_subject,
            });
        }
        n.clear();
        v.clear();
        s.clear();
    };

    for line in content.lines() {
        let t = line.trim();
        if t == "[[package]]" {
            if in_pkg {
                flush(&mut out, &mut name, &mut version, &mut source);
            }
            in_pkg = true;
            continue;
        }
        if !in_pkg {
            continue;
        }
        if let Some(rest) = t.strip_prefix("name = ") {
            name = rest.trim_matches('"').to_string();
        } else if let Some(rest) = t.strip_prefix("version = ") {
            version = rest.trim_matches('"').to_string();
        } else if let Some(rest) = t.strip_prefix("source = ") {
            source = rest.trim_matches('"').to_string();
        }
    }
    if in_pkg {
        flush(&mut out, &mut name, &mut version, &mut source);
    }
    Ok(out)
}

/// Parses uv.lock / poetry.lock / pdm.lock offline.
/// Privacy rule: packages with local/virtual/editable/path/directory
/// sources are marked as the inventory's own subject (or local dependency) and held
/// local by default; git and non-public registry sources are also held local.
pub fn parse_toml_python_lock(content: &str) -> Result<Vec<RawComponent>, String> {
    let mut out = Vec::new();
    let mut name = String::new();
    let mut version = String::new();
    let mut source_inline = String::new();
    let mut source_type = String::new();
    let mut source_url = String::new();
    let mut pdm_path = String::new();
    let mut pdm_editable = false;
    let mut pdm_git = String::new();
    let mut pdm_url = String::new();
    let mut in_pkg = false;
    let mut in_pkg_source = false;
    let mut saw_pkg_source = false;
    let mut in_other_subtable = false;

    let extract_quoted = |s: &str, key: &str| -> Option<String> {
        let bytes = s.as_bytes();
        let kbytes = key.as_bytes();
        let mut i = 0;
        while i + kbytes.len() <= bytes.len() {
            if &bytes[i..i + kbytes.len()] == kbytes {
                let left_ok = i == 0
                    || matches!(bytes[i - 1], b'{' | b',' | b' ' | b'\t');
                let mut j = i + kbytes.len();
                while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                    j += 1;
                }
                if left_ok && j < bytes.len() && bytes[j] == b'=' {
                    let after = s[j + 1..].trim_start();
                    let q = after.chars().next()?;
                    if q != '"' && q != '\'' {
                        return None;
                    }
                    let rest = &after[1..];
                    let end = rest.find(q)?;
                    return Some(rest[..end].to_string());
                }
            }
            i += 1;
        }
        None
    };

    let strip_toml_kv = |line: &str, key: &str| -> Option<String> {
        let rest = line.strip_prefix(key)?;
        let trimmed = rest.trim_start_matches([' ', '\t']);
        let val = trimmed.strip_prefix('=')?.trim();
        Some(val.to_string())
    };

    let flush = |out: &mut Vec<RawComponent>,
                 n: &mut String,
                 v: &mut String,
                 src_inline: &mut String,
                 src_type: &mut String,
                 src_url: &mut String,
                 saw_src: &mut bool,
                 p_path: &mut String,
                 p_editable: &mut bool,
                 p_git: &mut String,
                 p_url: &mut String| {
        if !n.is_empty() && !v.is_empty() {
            let clean_ver = v.split('+').next().unwrap_or(v); // strip local label
            let mut c = RawComponent::simple("pypi", &pep503(n), clean_ver);
            // Classify uv.lock inline `source = { ... }`
            if !src_inline.is_empty() {
                if let Some(val) = extract_quoted(src_inline, "virtual")
                    .or_else(|| extract_quoted(src_inline, "editable"))
                {
                    if val == "." || val == "./" {
                        c.is_subject = true;
                        c.hold_reason = Some("the inventory's own subject".into());
                    } else {
                        c.hold_reason = Some("local path dependency".into());
                    }
                } else if let Some(val) = extract_quoted(src_inline, "directory")
                    .or_else(|| extract_quoted(src_inline, "path"))
                    .or_else(|| extract_quoted(src_inline, "file"))
                {
                    if val == "." || val == "./" {
                        c.is_subject = true;
                        c.hold_reason = Some("the inventory's own subject".into());
                    } else {
                        c.hold_reason = Some("local path dependency".into());
                    }
                } else if extract_quoted(src_inline, "git").is_some() {
                    c.hold_reason = Some("git dependency".into());
                } else if let Some(direct_url) = extract_quoted(src_inline, "url") {
                    match extract_url_host(&direct_url) {
                        Some(host) => {
                            if !is_public_registry_host("pypi", &host) {
                                c.hold_reason = Some(format!("non-public URL ({})", host));
                            }
                            c.registry_host = Some(host);
                        }
                        None => {
                            c.hold_reason = Some("non-public or invalid direct URL".into());
                        }
                    }
                } else if let Some(reg) = extract_quoted(src_inline, "registry") {
                    match extract_url_host(&reg) {
                        Some(host) => {
                            if !is_public_registry_host("pypi", &host) {
                                c.hold_reason = Some(format!("non-public registry ({})", host));
                            }
                            c.registry_host = Some(host);
                        }
                        None => {
                            c.hold_reason = Some("non-public or invalid registry URL".into());
                        }
                    }
                } else {
                    // Fail closed: any unrecognized or unparseable
                    // source metadata stays local rather than leaking by default.
                    c.hold_reason = Some("unrecognized or non-public package source".into());
                }
            }
            // Classify poetry.lock `[package.source]` subtable
            if c.hold_reason.is_none() && !src_type.is_empty() {
                match src_type.as_str() {
                    "directory" | "file" => {
                        if src_url == "." || src_url == "./" {
                            c.is_subject = true;
                            c.hold_reason = Some("the inventory's own subject".into());
                        } else {
                            c.hold_reason = Some("local path dependency".into());
                        }
                    }
                    "git" => {
                        c.hold_reason = Some("git dependency".into());
                    }
                    "legacy" | "url" => match extract_url_host(src_url) {
                        Some(host) => {
                            if !is_public_registry_host("pypi", &host) {
                                c.hold_reason = Some(format!("non-public registry ({})", host));
                            }
                            c.registry_host = Some(host);
                        }
                        None => {
                            c.hold_reason = Some("non-public or invalid registry URL".into());
                        }
                    },
                    _ => {
                        c.hold_reason = Some(format!("unrecognized package source ({})", src_type));
                    }
                }
            } else if c.hold_reason.is_none() && *saw_src && !src_url.is_empty() {
                // validate [package.source] url even when `type` is omitted.
                match extract_url_host(src_url) {
                    Some(host) => {
                        if !is_public_registry_host("pypi", &host) {
                            c.hold_reason = Some(format!("non-public URL ({})", host));
                        }
                        c.registry_host = Some(host);
                    }
                    None => {
                        c.hold_reason = Some("non-public or invalid registry URL".into());
                    }
                }
            }
            // Classify pdm.lock top-level local/editable/git/url fields
            if c.hold_reason.is_none() {
                if !p_path.is_empty() || *p_editable {
                    if p_path == "." || p_path == "./" {
                        c.is_subject = true;
                        c.hold_reason = Some("the inventory's own subject".into());
                    } else {
                        c.hold_reason = Some("local path dependency".into());
                    }
                } else if !p_git.is_empty() {
                    c.hold_reason = Some("git dependency".into());
                } else if !p_url.is_empty() {
                    match extract_url_host(p_url) {
                        Some(host) => {
                            if !is_public_registry_host("pypi", &host) {
                                c.hold_reason = Some(format!("non-public URL ({})", host));
                            }
                            c.registry_host = Some(host);
                        }
                        None => {
                            c.hold_reason = Some("non-public or invalid direct URL".into());
                        }
                    }
                } else if *saw_src && src_type.is_empty() && src_url.is_empty() {
                    // Fail closed: [package.source] table with only unrecognized keys stays local.
                    c.hold_reason = Some("unrecognized or non-public package source".into());
                }
            }
            out.push(c);
        }
        n.clear();
        v.clear();
        src_inline.clear();
        src_type.clear();
        src_url.clear();
        *saw_src = false;
        p_path.clear();
        *p_editable = false;
        p_git.clear();
        p_url.clear();
    };

    for line in content.lines() {
        let t = line.trim();
        if t == "[[package]]" {
            if in_pkg {
                flush(&mut out, &mut name, &mut version, &mut source_inline, &mut source_type, &mut source_url, &mut saw_pkg_source, &mut pdm_path, &mut pdm_editable, &mut pdm_git, &mut pdm_url);
            }
            in_pkg = true;
            in_pkg_source = false;
            in_other_subtable = false;
            continue;
        }
        if t == "[package.source]" && in_pkg {
            in_pkg_source = true;
            saw_pkg_source = true;
            in_other_subtable = false;
            continue;
        }
        if t.starts_with('[') {
            if in_pkg && (t.starts_with("[package.") || t.starts_with("[[package.")) {
                in_pkg_source = false;
                in_other_subtable = true;
                continue;
            }
            if in_pkg {
                flush(&mut out, &mut name, &mut version, &mut source_inline, &mut source_type, &mut source_url, &mut saw_pkg_source, &mut pdm_path, &mut pdm_editable, &mut pdm_git, &mut pdm_url);
                in_pkg = false;
                in_pkg_source = false;
                in_other_subtable = false;
            }
            continue;
        }
        if !in_pkg || in_other_subtable {
            continue;
        }
        if in_pkg_source {
            if let Some(rest) = strip_toml_kv(t, "type") {
                source_type = rest.trim_matches('"').trim_matches('\'').to_string();
            } else if let Some(rest) = strip_toml_kv(t, "url") {
                source_url = rest.trim_matches('"').trim_matches('\'').to_string();
            } else if let Some(rest) = strip_toml_kv(t, "virtual")
                .or_else(|| strip_toml_kv(t, "directory"))
                .or_else(|| strip_toml_kv(t, "path"))
                .or_else(|| strip_toml_kv(t, "file"))
            {
                // hold local [package.source] tables even when `type` is omitted.
                pdm_path = rest.trim_matches('"').trim_matches('\'').to_string();
            } else if let Some(rest) = strip_toml_kv(t, "editable") {
                let v = rest.trim_matches('"').trim_matches('\'').trim();
                if v != "false" && !v.is_empty() {
                    if v == "." || v == "./" || v.contains('/') || v.starts_with('.') {
                        pdm_path = v.to_string();
                    }
                    pdm_editable = true;
                }
            } else if let Some(rest) = strip_toml_kv(t, "git") {
                pdm_git = rest.trim_matches('"').trim_matches('\'').to_string();
            } else if let Some(rest) = strip_toml_kv(t, "registry") {
                pdm_url = rest.trim_matches('"').trim_matches('\'').to_string();
            }
            continue;
        }
        if let Some(rest) = strip_toml_kv(t, "name") {
            name = rest.trim_matches('"').trim_matches('\'').to_string();
        } else if let Some(rest) = strip_toml_kv(t, "version") {
            version = rest.trim_matches('"').trim_matches('\'').to_string();
        } else if let Some(rest) = strip_toml_kv(t, "source") {
            source_inline = rest;
        } else if let Some(rest) = strip_toml_kv(t, "path")
            .or_else(|| strip_toml_kv(t, "virtual"))
            .or_else(|| strip_toml_kv(t, "directory"))
            .or_else(|| strip_toml_kv(t, "file"))
        {
            pdm_path = rest.trim_matches('"').trim_matches('\'').to_string();
        } else if let Some(rest) = strip_toml_kv(t, "editable") {
            let v = rest.trim_matches('"').trim_matches('\'').trim();
            if v != "false" && !v.is_empty() {
                if v == "." || v == "./" || v.contains('/') || v.starts_with('.') {
                    pdm_path = v.to_string();
                }
                pdm_editable = true;
            }
        } else if let Some(rest) = strip_toml_kv(t, "git") {
            pdm_git = rest.trim_matches('"').trim_matches('\'').to_string();
        } else if let Some(rest) = strip_toml_kv(t, "url") {
            pdm_url = rest.trim_matches('"').trim_matches('\'').to_string();
        }
    }
    if in_pkg {
        flush(&mut out, &mut name, &mut version, &mut source_inline, &mut source_type, &mut source_url, &mut saw_pkg_source, &mut pdm_path, &mut pdm_editable, &mut pdm_git, &mut pdm_url);
    }
    Ok(out)
}

pub fn parse_pipfile_lock(content: &str) -> Result<Vec<RawComponent>, String> {
    let val = json::parse(content)?;
    let mut out = Vec::new();
    if let Some(default_obj) = val.get("default").and_then(|v| v.as_obj()) {
        for (k, v) in default_obj {
            if let Some(ver) = v.get("version").and_then(|x| x.as_str()) {
                let clean = ver.trim_start_matches("==").split('+').next().unwrap_or("");
                out.push(RawComponent::simple("pypi", &pep503(k), clean));
            }
        }
    }
    Ok(out)
}

pub fn parse_requirements_txt(content: &str) -> Result<Vec<RawComponent>, String> {
    let mut out = Vec::new();
    for raw in content.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('-') {
            continue;
        }
        if let Some((n, v)) = line.split_once("==") {
            let name = n.split('[').next().unwrap_or(n).trim();
            let ver = v.split(';').next().unwrap_or(v).trim();
            let ver = ver.split('+').next().unwrap_or(ver);
            if !name.is_empty() && !ver.is_empty() {
                out.push(RawComponent::simple("pypi", &pep503(name), ver));
            }
        }
    }
    Ok(out)
}

/// Parses Ruby Gemfile.lock offline (strips platform suffixes).
pub fn parse_gemfile_lock(content: &str) -> Result<Vec<RawComponent>, String> {
    let mut out = Vec::new();
    let mut in_specs = false;
    for line in content.lines() {
        if line == "  specs:" {
            in_specs = true;
            continue;
        }
        if in_specs && !line.starts_with("    ") {
            in_specs = false;
            continue;
        }
        if in_specs && line.starts_with("    ") && !line.starts_with("      ") {
            let trimmed = line.trim();
            if let Some((name, rest)) = trimmed.split_once(" (") {
                if let Some(ver_raw) = rest.strip_suffix(')') {
                    let ver = ver_raw.split('-').next().unwrap_or(ver_raw);
                    out.push(RawComponent::simple("gem", name, ver));
                }
            }
        }
    }
    Ok(out)
}

/// Parses .NET packages.lock.json offline.
pub fn parse_nuget_lock(content: &str) -> Result<Vec<RawComponent>, String> {
    let val = json::parse(content)?;
    let mut out = Vec::new();
    if let Some(deps) = val.get("dependencies").and_then(|v| v.as_obj()) {
        for (_tfm, pkgs) in deps {
            if let Some(map) = pkgs.as_obj() {
                for (name, info) in map {
                    if info.get("type").and_then(|t| t.as_str()) == Some("Project") {
                        continue;
                    }
                    if let Some(ver) = info.get("resolved").and_then(|v| v.as_str()) {
                        let ver = ver.split('+').next().unwrap_or(ver);
                        out.push(RawComponent::simple("nuget", &name.to_ascii_lowercase(), ver));
                    }
                }
            }
        }
    }
    Ok(out)
}

/// Parses PHP composer.lock offline (skips packages-dev and dev-* branches).
pub fn parse_composer_lock(content: &str) -> Result<Vec<RawComponent>, String> {
    let val = json::parse(content)?;
    let mut out = Vec::new();
    if let Some(pkgs) = val.get("packages").and_then(|v| v.as_arr()) {
        for p in pkgs {
            let name = p.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let ver = p.get("version").and_then(|v| v.as_str()).unwrap_or("");
            if name.is_empty() || ver.is_empty() {
                continue;
            }
            if ver.starts_with("dev-") || ver.ends_with("-dev") {
                out.push(RawComponent {
                    ecosystem: "composer".into(),
                    name: name.to_ascii_lowercase(),
                    version: ver.into(),
                    declared: None,
                    hold_reason: Some("unpublished branch version".into()),
                    registry_host: None,
                    is_subject: false,
                });
            } else {
                out.push(RawComponent::simple("composer", &name.to_ascii_lowercase(), ver));
            }
        }
    }
    Ok(out)
}

/// Parses Gradle gradle.lockfile offline.
pub fn parse_gradle_lock(content: &str) -> Result<Vec<RawComponent>, String> {
    let mut out = Vec::new();
    for line in content.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with("empty=") {
            continue;
        }
        let coords = t.split('=').next().unwrap_or("");
        let parts: Vec<&str> = coords.split(':').collect();
        if parts.len() == 3 {
            let name = format!("{}:{}", parts[0], parts[1]);
            out.push(RawComponent::simple("maven", &name, parts[2]));
        }
    }
    Ok(out)
}

pub fn pep503(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut last_dash = false;
    for ch in name.chars() {
        if ch == '-' || ch == '_' || ch == '.' {
            if !last_dash {
                out.push('-');
                last_dash = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        }
    }
    out
}

fn extract_url_host(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let authority = rest.split('/').next()?;
    // Strip optional user:pass@ userinfo so credentials cannot spoof a public host.
    let host_port = authority.rsplit('@').next()?;
    let host = host_port.split(':').next()?;
    if host.is_empty() {
        None
    } else {
        Some(host.to_ascii_lowercase())
    }
}

/// Canonicalizes a GitHub Actions reference path to lowercase `owner/repo`
/// so subpath actions (e.g. `github/codeql-action/analyze`) match repository-level
/// OSV advisories.
pub fn canonicalize_github_action_name(name: &str) -> String {
    let low = name.trim().to_ascii_lowercase();
    let mut parts = low.split('/');
    match (parts.next(), parts.next()) {
        (Some(owner), Some(repo)) if !owner.is_empty() && !repo.is_empty() => {
            format!("{}/{}", owner, repo)
        }
        _ => low,
    }
}

/// Parses an Elixir `mix.lock` file offline.
/// Non-hex deps (`:git`, `:path`) and private Hex repos (`repo != "hexpm"`)
/// are held locally by default.
pub fn parse_mix_lock(content: &str) -> Result<Vec<RawComponent>, String> {
    let clean = strip_elixir_comments(content);
    let Some(start) = clean.find("%{") else {
        return Err("invalid mix.lock: not a valid Elixir map".into());
    };
    let Some(end) = clean.rfind('}') else {
        return Err("invalid mix.lock: missing closing brace".into());
    };
    if end <= start + 1 {
        return Err("invalid mix.lock: empty or malformed map".into());
    }
    let body = &clean[start + 2..end];
    let entries = split_elixir_top_level(body, b',');
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let Some(tuple_start) = entry.find('{') else {
            continue;
        };
        let Some(tuple_end) = entry.rfind('}') else {
            continue;
        };
        if tuple_end <= tuple_start {
            continue;
        }
        let key_part = entry[..tuple_start].trim();
        let entry_key = key_part
            .split(&[':', '='][..])
            .next()
            .and_then(|s| parse_elixir_string(s))
            .unwrap_or_default();

        let elems = split_elixir_top_level(&entry[tuple_start + 1..tuple_end], b',');
        if elems.len() < 3 {
            continue;
        }
        let kind = elems[0].trim();
        if kind != ":hex" {
            if !entry_key.is_empty() {
                out.push(RawComponent {
                    ecosystem: "hex".into(),
                    name: entry_key.to_ascii_lowercase(),
                    version: String::new(),
                    declared: None,
                    hold_reason: Some(format!("non-hex dependency ({})", kind)),
                    registry_host: None,
                    is_subject: false,
                });
            }
            continue;
        }
        let Some(name) = parse_elixir_atom(&elems[1]) else {
            continue;
        };
        if name.is_empty() || name.contains('/') {
            continue;
        }
        let Some(ver) = parse_elixir_string(&elems[2]) else {
            continue;
        };
        if ver.is_empty() {
            continue;
        }
        let mut hold_reason = None;
        let mut registry_host = Some("hex.pm".to_string());
        if elems.len() >= 7 {
            match parse_elixir_string(&elems[6]) {
                Some(repo) if repo.eq_ignore_ascii_case("hexpm") => {}
                Some(repo) => {
                    hold_reason = Some(format!("private Hex repo ({})", repo));
                    registry_host = Some(repo);
                }
                None => {
                    hold_reason = Some("unrecognized Hex repo".into());
                    registry_host = None;
                }
            }
        }
        out.push(RawComponent {
            ecosystem: "hex".into(),
            name: name.to_ascii_lowercase(),
            version: ver,
            declared: None,
            hold_reason,
            registry_host,
            is_subject: false,
        });
    }
    Ok(out)
}

fn strip_elixir_comments(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_str = false;
    let mut escaped = false;
    let mut in_comment = false;
    for ch in s.chars() {
        if in_comment {
            if ch == '\n' {
                in_comment = false;
                out.push('\n');
            }
            continue;
        }
        if in_str {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        if ch == '"' {
            in_str = true;
            out.push('"');
            continue;
        }
        if ch == '#' {
            in_comment = true;
            continue;
        }
        out.push(ch);
    }
    out
}

fn split_elixir_top_level(s: &str, sep: u8) -> Vec<String> {
    let bytes = s.as_bytes();
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    let mut start = 0usize;
    for i in 0..bytes.len() {
        let c = bytes[i];
        if in_str {
            if escaped {
                escaped = false;
            } else if c == b'\\' {
                escaped = true;
            } else if c == b'"' {
                in_str = false;
            }
            continue;
        }
        match c {
            b'"' => in_str = true,
            b'{' | b'[' | b'(' => depth += 1,
            b'}' | b']' | b')' => depth = depth.saturating_sub(1),
            _ if c == sep && depth == 0 => {
                parts.push(s[start..i].to_string());
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(s[start..].to_string());
    parts
}

fn parse_elixir_string(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        Some(s[1..s.len() - 1].trim().to_string())
    } else {
        None
    }
}

fn parse_elixir_atom(raw: &str) -> Option<String> {
    let s = raw.trim();
    let rest = s.strip_prefix(':')?;
    if rest.is_empty() {
        return None;
    }
    if rest.len() >= 2 && rest.starts_with('"') && rest.ends_with('"') {
        Some(rest[1..rest.len() - 1].trim().to_string())
    } else {
        Some(rest.trim().to_string())
    }
}

/// Parses a Dart/Flutter `pubspec.lock` file offline.
/// Non-hosted deps (`sdk`, `path`, `git`) and packages hosted outside `pub.dev`
/// / `pub.dartlang.org` are held locally by default.
pub fn parse_pubspec_lock(content: &str) -> Result<Vec<RawComponent>, String> {
    #[derive(Default)]
    struct PubPkg {
        key: String,
        desc_name: String,
        source: String,
        url: String,
        version: String,
    }

    let mut out = Vec::new();
    let mut found_packages = false;
    let mut in_packages = false;
    let mut in_desc = false;
    let mut pkg_indent: Option<usize> = None;
    let mut field_indent: Option<usize> = None;
    let mut cur: Option<PubPkg> = None;

    let flush = |cur: &mut Option<PubPkg>, out: &mut Vec<RawComponent>| {
        let Some(p) = cur.take() else {
            return;
        };
        let name = if !p.desc_name.is_empty() { p.desc_name } else { p.key };
        if name.is_empty() {
            return;
        }
        let mut hold_reason = None;
        let mut registry_host = None;
        if !p.source.eq_ignore_ascii_case("hosted") {
            hold_reason = Some(format!("non-hosted pub source ({})", p.source));
        } else if p.url.is_empty() {
            hold_reason = Some("hosted pub package missing registry URL".into());
        } else if let Some(host) = extract_url_host(&p.url) {
            if !is_public_registry_host("pub", &host) {
                hold_reason = Some(format!("private pub registry ({})", host));
            }
            registry_host = Some(host);
        } else {
            hold_reason = Some("invalid pub registry URL".into());
        }
        if hold_reason.is_none() && p.version.is_empty() {
            return;
        }
        out.push(RawComponent {
            ecosystem: "pub".into(),
            name: name.to_ascii_lowercase(),
            version: p.version,
            declared: None,
            hold_reason,
            registry_host,
            is_subject: false,
        });
    };

    for raw_line in content.lines() {
        let line = raw_line.trim_end_matches('\r');
        let clean = strip_yaml_comment(line);
        let trimmed = clean.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = clean.len() - clean.trim_start_matches(' ').len();
        if indent == 0 {
            flush(&mut cur, &mut out);
            in_desc = false;
            if trimmed == "packages:" {
                found_packages = true;
                in_packages = true;
                pkg_indent = None;
                field_indent = None;
            } else {
                in_packages = false;
            }
            continue;
        }
        if !in_packages {
            continue;
        }
        let p_ind = *pkg_indent.get_or_insert(indent);
        if indent == p_ind {
            flush(&mut cur, &mut out);
            in_desc = false;
            field_indent = None;
            if let Some((k, rest)) = trimmed.split_once(':') {
                if rest.trim().is_empty() {
                    cur = Some(PubPkg {
                        key: unquote_yaml_scalar(k),
                        ..Default::default()
                    });
                }
            }
            continue;
        }
        if cur.is_none() || indent < p_ind {
            continue;
        }
        let f_ind = *field_indent.get_or_insert(indent);
        if indent == f_ind {
            in_desc = false;
            if let Some((k, v)) = trimmed.split_once(':') {
                let k = k.trim();
                let v = unquote_yaml_scalar(v);
                if let Some(ref mut p) = cur {
                    match k {
                        "source" => p.source = v,
                        "version" => p.version = v,
                        "description" => {
                            if v.is_empty() {
                                in_desc = true;
                            }
                        }
                        _ => {}
                    }
                }
            }
            continue;
        }
        if in_desc && indent > f_ind {
            if let Some((k, v)) = trimmed.split_once(':') {
                let k = k.trim();
                let v = unquote_yaml_scalar(v);
                if let Some(ref mut p) = cur {
                    match k {
                        "name" => p.desc_name = v,
                        "url" => p.url = v,
                        _ => {}
                    }
                }
            }
        }
    }
    flush(&mut cur, &mut out);
    if !found_packages {
        return Err("invalid pubspec.lock: missing packages section".into());
    }
    Ok(out)
}

/// Parses either a `.github/workflows` directory or a single workflow YAML file.
pub fn parse_github_actions_path(path: &Path) -> Result<Vec<RawComponent>, String> {
    if path.is_dir() {
        let rd = fs::read_dir(path).map_err(|e| format!("read dir {}: {}", path.display(), e))?;
        let mut files = Vec::new();
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_file() {
                if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                    let low = name.to_ascii_lowercase();
                    if low.ends_with(".yml") || low.ends_with(".yaml") {
                        files.push(p);
                    }
                }
            }
        }
        files.sort();
        let mut all = Vec::new();
        for f in files {
            let content = fs::read_to_string(&f).map_err(|e| format!("read {}: {}", f.display(), e))?;
            all.extend(parse_github_actions_workflow(&content)?);
        }
        return Ok(all);
    }
    let content = fs::read_to_string(path).map_err(|e| format!("read {}: {}", path.display(), e))?;
    parse_github_actions_workflow(&content)
}

/// Parses `uses:` references from a GitHub Actions workflow YAML file offline
///. Preserves full lowercased `owner/repo[/subpath]` so
/// `privacy.rs` can evaluate subpath-specific private patterns before
/// canonicalizing eligible rows to `owner/repo`.
pub fn parse_github_actions_workflow(content: &str) -> Result<Vec<RawComponent>, String> {
    let mut out = Vec::new();
    let mut in_block_scalar = false;
    let mut block_indent = 0usize;

    for raw_line in content.lines() {
        let raw = raw_line.trim_end_matches('\r');
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw.len() - raw.trim_start_matches(' ').len();
        if in_block_scalar {
            if indent > block_indent {
                continue;
            }
            in_block_scalar = false;
        }
        let no_comment = strip_yaml_comment(trimmed).trim().to_string();
        if is_yaml_block_scalar_header(&no_comment) {
            in_block_scalar = true;
            block_indent = indent;
            continue;
        }
        let mut rest = no_comment.as_str();
        if let Some(after_dash) = rest.strip_prefix('-') {
            if after_dash.is_empty() || after_dash.starts_with(' ') || after_dash.starts_with('\t') {
                rest = after_dash.trim();
            }
        }
        let Some(val_raw) = rest.strip_prefix("uses:") else {
            continue;
        };
        let val = unquote_yaml_scalar(val_raw);
        if val.is_empty() {
            continue;
        }
        let low_val = val.to_ascii_lowercase();
        if val.starts_with("./")
            || val.starts_with("../")
            || low_val.starts_with("docker://")
            || val.contains("${{")
        {
            out.push(RawComponent {
                ecosystem: "githubactions".into(),
                name: val,
                version: String::new(),
                declared: None,
                hold_reason: Some("local, docker, or expression action ref".into()),
                registry_host: None,
                is_subject: false,
            });
            continue;
        }
        let Some((action_raw, ref_raw)) = val.split_once('@') else {
            continue;
        };
        let action = action_raw.trim().to_ascii_lowercase();
        let ver = ref_raw.trim().to_string();
        if ver.is_empty() || !valid_github_action_name(&action) {
            continue;
        }
        out.push(RawComponent {
            ecosystem: "githubactions".into(),
            name: action,
            version: ver,
            declared: None,
            hold_reason: None,
            registry_host: Some("github.com".into()),
            is_subject: false,
        });
    }
    Ok(out)
}

fn is_yaml_block_scalar_header(line: &str) -> bool {
    let Some((_, after)) = line.split_once(':') else {
        return false;
    };
    matches!(after.trim(), "|" | "|-" | "|+" | ">" | ">-" | ">+")
}

fn strip_yaml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for i in 0..bytes.len() {
        let c = bytes[i];
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            if c == b'\\' {
                escaped = true;
            } else if c == b'"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if c == b'\'' {
                in_single = false;
            }
            continue;
        }
        match c {
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b'#' if i == 0 || bytes[i - 1] == b' ' || bytes[i - 1] == b'\t' => {
                return &line[..i];
            }
            _ => {}
        }
    }
    line
}

fn unquote_yaml_scalar(s: &str) -> String {
    let s = s.trim();
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        s[1..s.len() - 1].trim().to_string()
    } else {
        s.to_string()
    }
}

fn valid_github_action_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 255 {
        return false;
    }
    let bytes = name.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    let parts: Vec<&str> = name.split('/').collect();
    if parts.len() < 2 {
        return false;
    }
    for p in parts {
        if p.is_empty() || p == "." || p == ".." {
            return false;
        }
        if !p
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'.' | b'-'))
        {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_cargo_lock_and_hold_workspace() {
        let sample = r#"
[[package]]
name = "my-local-app"
version = "0.1.0"

[[package]]
name = "Serde_JSON"
version = "1.0.128"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;
        let rows = parse_cargo_lock(sample).unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows[0].is_subject);
        assert!(rows[0].hold_reason.is_some());
        assert_eq!(rows[1].name, "serde_json");
        assert!(rows[1].hold_reason.is_none());
    }

    #[test]
    fn test_parse_go_mod_floor_and_requires() {
        let sample = r#"
module example.com/demo/app

go 1.26.2

require (
    golang.org/x/crypto v0.31.0
)
"#;
        let rows = parse_go_mod(sample).unwrap();
        assert!(rows.iter().any(|r| r.name == "example.com/demo/app" && r.is_subject));
        assert!(rows.iter().any(|r| r.name == "golang.org/x/crypto" && r.version == "v0.31.0"));
        assert!(rows.iter().any(|r| r.name == "stdlib" && r.declared.as_deref() == Some("1.26.2")));
    }

    #[test]
    fn test_pep503_normalization() {
        assert_eq!(pep503("Flask_Login.Ext"), "flask-login-ext");
    }

    #[test]
    fn test_parse_cyclonedx_sbom_holds_subject_and_private_registry() {
        let sample = r#"{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "metadata": {
    "component": { "name": "acme-web", "version": "1.0.0", "purl": "pkg:npm/acme-web@1.0.0" }
  },
  "components": [
    { "name": "lodash", "version": "4.17.21", "purl": "pkg:npm/lodash@4.17.21" },
    { "name": "internal-ui", "version": "2.0.0", "purl": "pkg:npm/%40corp/ui@2.0.0?repository_url=https://npm.corp.internal" }
  ]
}"#;
        let (rows, fmt) = parse_sbom(sample).unwrap();
        assert_eq!(fmt, "CycloneDX 1.5");
        assert_eq!(rows.len(), 3);
        assert!(rows[0].is_subject && rows[0].hold_reason.is_some());
        assert_eq!(rows[1].name, "lodash");
        assert!(rows[1].hold_reason.is_none());
        assert_eq!(rows[2].name, "@corp/ui");
        assert!(rows[2].hold_reason.as_deref().unwrap().contains("npm.corp.internal"));
    }

    #[test]
    fn test_parse_mix_lock_public_private_and_git() {
        let sample = r#"
# Elixir mix.lock comment
%{
  "phoenix": {:hex, :phoenix, "1.7.14", "abc", [:mix], [], "hexpm", "def"},
  "private_pkg": {:hex, :private_pkg, "0.2.0", "abc", [:mix], [], "hexpm:acme", "def"},
  "internal_git": {:git, "https://github.com/acme/internal.git", "deadbeef", []},
}
"#;
        let rows = parse_mix_lock(sample).unwrap();
        let phoenix = rows.iter().find(|r| r.name == "phoenix").unwrap();
        assert_eq!(phoenix.ecosystem, "hex");
        assert_eq!(phoenix.version, "1.7.14");
        assert!(phoenix.hold_reason.is_none());

        let priv_pkg = rows.iter().find(|r| r.name == "private_pkg").unwrap();
        assert!(priv_pkg.hold_reason.as_deref().unwrap().contains("hexpm:acme"));

        let git_pkg = rows.iter().find(|r| r.name == "internal_git").unwrap();
        assert!(git_pkg.hold_reason.as_deref().unwrap().contains(":git"));

        // Non-ASCII UTF-8 in comments/strings must not corrupt valid packages.
        let utf8_sample = "# Café — Elixir lockfile 🚀\n%{\"phoenix\": {:hex, :phoenix, \"1.7.14\", \"abc\", [:mix], [], \"hexpm\", \"def\"}}\n";
        let utf8_rows = parse_mix_lock(utf8_sample).unwrap();
        assert_eq!(utf8_rows.len(), 1);
        assert_eq!(utf8_rows[0].name, "phoenix");

        assert!(parse_mix_lock("not an elixir map").is_err());
    }

    #[test]
    fn test_parse_pubspec_lock_public_private_and_sdk() {
        let sample = r#"
# Generated by pub
sdks:
  dart: ">=3.0.0 <4.0.0"
packages:
  http:
    dependency: "direct main"
    description:
      name: http
      url: "https://pub.dev"
    source: hosted
    version: "1.2.2"
  corp_kit:
    dependency: "direct main"
    description:
      name: corp_kit
      url: "https://pub.corp.internal"
    source: hosted
    version: "0.4.0"
  flutter:
    dependency: "direct main"
    description: flutter
    source: sdk
    version: "0.0.0"
"#;
        let rows = parse_pubspec_lock(sample).unwrap();
        let http = rows.iter().find(|r| r.name == "http").unwrap();
        assert_eq!(http.ecosystem, "pub");
        assert_eq!(http.version, "1.2.2");
        assert!(http.hold_reason.is_none());

        let corp = rows.iter().find(|r| r.name == "corp_kit").unwrap();
        assert!(corp.hold_reason.as_deref().unwrap().contains("pub.corp.internal"));

        let flutter = rows.iter().find(|r| r.name == "flutter").unwrap();
        assert!(flutter.hold_reason.as_deref().unwrap().contains("non-hosted"));

        assert!(parse_pubspec_lock("sdks:\n  dart: 3.0\n").is_err());
    }

    #[test]
    fn test_parse_github_actions_workflow_subpath_block_scalar_and_holds() {
        let sample = r#"
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4 # pinned tag
      - uses: "GitHub/CodeQL-Action/analyze@v3"
      - uses: acme/private-actions/deploy@v1
      - uses: ./local-action
      - uses: docker://alpine:3.22
      - uses: ${{ env.DYNAMIC_ACTION }}@v1
      - run: |
          echo "uses: fake/in-script@v9"
"#;
        let rows = parse_github_actions_workflow(sample).unwrap();
        assert!(rows.iter().any(|r| r.name == "actions/checkout" && r.version == "v4" && r.hold_reason.is_none()));
        // Raw subpath preserved prior to privacy.rs canonicalization
        assert!(rows.iter().any(|r| r.name == "github/codeql-action/analyze" && r.version == "v3" && r.hold_reason.is_none()));
        assert!(rows.iter().any(|r| r.name == "acme/private-actions/deploy" && r.version == "v1" && r.hold_reason.is_none()));
        assert!(rows.iter().any(|r| r.name == "./local-action" && r.hold_reason.is_some()));
        assert!(rows.iter().any(|r| r.name == "docker://alpine:3.22" && r.hold_reason.is_some()));
        assert!(!rows.iter().any(|r| r.name.contains("fake/in-script")));
    }

    #[test]
    fn test_uv_and_poetry_lock_hold_virtual_and_local_subjects() {
        let uv_sample = r#"
version = 1

[[package]]
name = "example-pipeline"
version = "0.1.0"
source = { virtual = "." }

[[package]]
name = "local-helper"
version = "0.2.0"
source = { editable = "../local-helper" }

[[package]]
name = "corp-sdk"
version = "1.0.0"
source = { registry = "https://pypi.corp.internal/simple" }

[[package]]
name = "requests"
version = "2.31.0"
source = { registry = "https://pypi.org/simple" }
"#;
        let rows = parse_toml_python_lock(uv_sample).unwrap();
        let subj = rows.iter().find(|r| r.name == "example-pipeline").unwrap();
        assert!(subj.is_subject, "virtual='.' root project must be marked is_subject");
        assert!(subj.hold_reason.is_some(), "virtual='.' root project must be held local");

        let editable = rows.iter().find(|r| r.name == "local-helper").unwrap();
        assert!(editable.hold_reason.is_some(), "editable path dep must be held local");

        let corp = rows.iter().find(|r| r.name == "corp-sdk").unwrap();
        assert!(corp.hold_reason.as_deref().unwrap().contains("pypi.corp.internal"));

        let pub_pkg = rows.iter().find(|r| r.name == "requests").unwrap();
        assert!(!pub_pkg.is_subject);
        assert!(pub_pkg.hold_reason.is_none());

        let poetry_sample = r#"
[[package]]
name = "internal-app"
version = "0.1.0"

[package.source]
type = "directory"
url = "."

[[package]]
name = "urllib3"
version = "2.2.2"
"#;
        let prows = parse_toml_python_lock(poetry_sample).unwrap();
        let papp = prows.iter().find(|r| r.name == "internal-app").unwrap();
        assert!(papp.is_subject);
        assert!(papp.hold_reason.is_some());
        let purl = prows.iter().find(|r| r.name == "urllib3").unwrap();
        assert!(purl.hold_reason.is_none());

        // Security cases: subtable overwrite, userinfo spoof, direct URL, pdm.lock local path
        let adv_sample = r#"
[[package]]
name = "root-app"
version = "0.1.0"
source = { virtual = "." }

[package.extras]
source = ["dev"]
version = ["9.9.9"]

[[package]]
name = "spoof-pkg"
version = "1.0.0"
source = { registry = "https://pypi.org:tok@private.internal/simple" }

[[package]]
name = "wheel-pkg"
version = "1.0.0"
source = { url = "https://private.corp.internal/wheel-1.0.0.whl" }

[[package]]
name = "pdm-local"
version = "0.1.0"
path = "."
editable = true
"#;
        let arows = parse_toml_python_lock(adv_sample).unwrap();
        let root_app = arows.iter().find(|r| r.name == "root-app").unwrap();
        assert_eq!(root_app.version, "0.1.0", "subtable version must not overwrite package version");
        assert!(root_app.is_subject && root_app.hold_reason.is_some(), "subtable source must not clear virtual subject hold");
        let spoof = arows.iter().find(|r| r.name == "spoof-pkg").unwrap();
        assert!(spoof.hold_reason.as_deref().unwrap().contains("private.internal"), "userinfo must not spoof pypi.org");
        let wheel = arows.iter().find(|r| r.name == "wheel-pkg").unwrap();
        assert!(wheel.hold_reason.as_deref().unwrap().contains("private.corp.internal"));
        let pdm = arows.iter().find(|r| r.name == "pdm-local").unwrap();
        assert!(pdm.is_subject && pdm.hold_reason.is_some());

        // extra whitespace/tabs around '=' and unrecognized source metadata must fail closed.
        let r1_sample = "[[package]]\nname   = \"spaced-virtual\"\nversion\t= \"0.1.0\"\nsource  = { virtual   = \".\" }\n\n[[package]]\nname = \"tabbed-priv\"\nversion = \"1.2.3\"\nsource = { registry\t= \"https://private.example/simple\" }\n\n[[package]]\nname = \"unknown-src\"\nversion = \"0.5.0\"\nsource = { custom_backend = \"internal://repo\" }\n";
        let r1rows = parse_toml_python_lock(r1_sample).unwrap();
        let sv = r1rows.iter().find(|r| r.name == "spaced-virtual").unwrap();
        assert!(sv.is_subject && sv.hold_reason.is_some(), "spaced virtual='.' must be held local");
        let tp = r1rows.iter().find(|r| r.name == "tabbed-priv").unwrap();
        assert!(tp.hold_reason.as_deref().unwrap().contains("private.example"), "tabbed private registry must be held local");
        let us = r1rows.iter().find(|r| r.name == "unknown-src").unwrap();
        assert!(us.hold_reason.is_some(), "unrecognized source metadata must fail closed");

        // [package.source] tables with virtual/editable/path and no `type` must stay local.
        let lock_sample = r#"
[[package]]
name = "tbl-virtual"
version = "0.1.0"
[package.source]
virtual = "."

[[package]]
name = "tbl-editable"
version = "0.1.0"
[package.source]
editable = "../sibling"

[[package]]
name = "tbl-path"
version = "0.1.0"
[package.source]
path = "../local-lib"

[[package]]
name = "tbl-priv-url"
version = "1.0.0"
[package.source]
url = "https://private.corp.internal/pkg-1.0.whl"

[[package]]
name = "tbl-unknown-key"
version = "1.0.0"
[package.source]
custom_backend = "internal://repo"

[[package]]
name = "tbl-public"
version = "2026.11.20"
"#;
        let frows = parse_toml_python_lock(lock_sample).unwrap();
        for local_name in ["tbl-virtual", "tbl-editable", "tbl-path", "tbl-priv-url", "tbl-unknown-key"] {
            let item = frows.iter().find(|r| r.name == local_name).unwrap();
            assert!(item.hold_reason.is_some(), "{} must be held local without [package.source] type", local_name);
        }
        let pub_item = frows.iter().find(|r| r.name == "tbl-public").unwrap();
        assert!(pub_item.hold_reason.is_none(), "public package must remain included");
    }

    #[test]
    fn test_maven_distribution_hosts_and_url_hardening() {
        let cdx = r#"{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "components": [
    {"type":"library","purl":"pkg:maven/org.example.widgets/adapter@1.0.0","externalReferences":[{"type":"distribution","url":"HTTPS://repo.spring.io/libs-release-local"}]},
    {"type":"library","purl":"pkg:maven/org.example.widgets/codec@1.0.1","externalReferences":[{"type":"distribution","url":"https://oss.sonatype.org/service/local/staging/deploy/maven2/"}]},
    {"type":"library","purl":"pkg:maven/org.example.widgets/parser@1.0.2","externalReferences":[{"type":"distribution","url":"HTTP://oss.sonatype.org/service/local/staging/deploy/maven2/"}]},
    {"type":"library","purl":"pkg:maven/org.example.widgets/filter@1.0.3","externalReferences":[{"type":"distribution","url":"https://s01.oss.sonatype.org/service/local/staging/deploy/maven2/"}]},
    {"type":"library","purl":"pkg:npm/lodash@4.17.21","externalReferences":[{"type":"distribution","url":"https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz"}]},
    {"type":"library","purl":"pkg:golang/github.com/gin-gonic/gin@v1.9.1","externalReferences":[{"type":"distribution","url":"https://proxy.golang.org/github.com/gin-gonic/gin/@v/v1.9.1.zip"}]},
    {"type":"library","purl":"pkg:composer/symfony/http-kernel@6.4.0","externalReferences":[{"type":"distribution","url":"https://api.github.com/repos/symfony/http-kernel/zipball/abc"}]},
    {"type":"library","purl":"pkg:maven/org.example.widgets/archiver@1.0.7","externalReferences":[{"type":"distribution","url":"https://github.com/example/archiver/releases"}]},
    {"type":"library","purl":"pkg:maven/com.corp/internal-auth@1.0.0","externalReferences":[{"type":"distribution","url":"https://nexus.corp.internal/repository/releases/"}]},
    {"type":"library","purl":"pkg:maven/com.corp/multi-ref-bypass@1.0.0","externalReferences":[{"type":"distribution","url":"https://nexus.corp.internal/repository/releases/"},{"type":"distribution","url":"https://repo.spring.io/libs-release-local"}]},
    {"type":"library","purl":"pkg:maven/com.corp/cred-spoof@1.0.0","externalReferences":[{"type":"distribution","url":"https://user:pass@repo.spring.io/libs-release-local"}]},
    {"type":"library","purl":"pkg:maven/com.corp/port-spoof@1.0.0","externalReferences":[{"type":"distribution","url":"https://repo.spring.io:8443/libs-release-local"}]},
    {"type":"library","purl":"pkg:maven/com.corp/empty-port-spoof@1.0.0","externalReferences":[{"type":"distribution","url":"https://repo.maven.apache.org:/maven2"}]},
    {"type":"library","purl":"pkg:maven/com.corp/unicode-http-host@1.0.0","externalReferences":[{"type":"distribution","url":"http://ü.example/repo"}]},
    {"type":"library","purl":"pkg:maven/com.corp/unicode-https-host@1.0.0","externalReferences":[{"type":"distribution","url":"https://ü.example/repo"}]},
    {"type":"library","purl":"pkg:maven/com.corp/unicode-short-scheme@1.0.0","externalReferences":[{"type":"distribution","url":"üüüüüüüü"}]},
    {"type":"library","purl":"pkg:maven/com.corp/purl-qual-spoof@1.0.0?repository_url=https://user:pass@repo.spring.io:8443/private"},
    {"type":"library","purl":"pkg:pypi/http-pypi-spoof@1.0.0","externalReferences":[{"type":"distribution","url":"http://pypi.org/simple/http-pypi-spoof/"}]}
  ]
}"#;
        let (rows, _) = parse_sbom(cdx).unwrap();
        for public_name in [
            "org.example.widgets:adapter",
            "org.example.widgets:codec",
            "org.example.widgets:parser",
            "org.example.widgets:filter",
            "lodash",
            "github.com/gin-gonic/gin",
            "symfony/http-kernel",
        ] {
            let item = rows.iter().find(|r| r.name == public_name).unwrap();
            assert!(
                item.hold_reason.is_none(),
                "public package {} must not be held local, got {:?}",
                public_name,
                item.hold_reason
            );
        }
        for held_name in [
            "org.example.widgets:archiver",
            "com.corp:internal-auth",
            "com.corp:multi-ref-bypass",
            "com.corp:cred-spoof",
            "com.corp:port-spoof",
            "com.corp:empty-port-spoof",
            "com.corp:unicode-http-host",
            "com.corp:unicode-https-host",
            "com.corp:unicode-short-scheme",
            "com.corp:purl-qual-spoof",
            "http-pypi-spoof",
        ] {
            let item = rows.iter().find(|r| r.name == held_name).unwrap();
            assert!(
                item.hold_reason.is_some(),
                "{} must stay held local",
                held_name
            );
        }
    }
}
