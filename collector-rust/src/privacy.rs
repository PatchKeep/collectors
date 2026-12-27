//! privacy classification, Track/Keep-local consent, and exact Inbound payload builder.

use crate::extractor;
use crate::host::{self, HostInfo};
use crate::json::{self, Json};
use crate::parsers::{self, RawComponent};
use crate::sha256;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct ScanRequestItem {
    pub id: String,
    pub stack: String,
    pub path: String,
    pub name: String,
    pub covers: String,
}

#[derive(Debug, Clone)]
pub struct ProjectedRow {
    pub ecosystem: String,
    pub name: String,
    pub version: String,
    pub declared: Option<String>,
    pub status: String, // "ready" | "waiting"
    pub origin: String, // e.g. "homebrew/core", "registry", "os"
}

#[derive(Debug, Clone)]
pub struct HeldItem {
    pub key: String, // "ecosystem/name"
    pub ecosystem: String,
    pub name: String,
    pub version: String,
    pub reason: String,
    pub is_subject: bool, // Distinguishes deliberate app-subject exclusion
    pub decision: String, // "keep_local" | "track"
}

#[derive(Debug, Clone)]
pub struct ScanResult {
    pub ready: Vec<ProjectedRow>,
    pub waiting: Vec<ProjectedRow>,
    pub held: Vec<HeldItem>,
    pub omitted_count: usize,
    pub omitted_by_type: BTreeMap<String, usize>,
    pub payload_json: Json,
    pub content_digest: String,
    pub errors: Vec<String>,
    // Local-only review metadata (never sent in POST /v1/reports)
    pub digest: Option<String>,
    pub platform: Option<String>,
    pub caveats: Vec<String>,
    pub excluded_mounts: Vec<String>,
}

/// Formats a privacy-safe opaque source identifier for local logs so private
/// cluster, pod, or registry hostnames never enter console logs.
pub fn safe_log_source(source_id: &str) -> String {
    let prefix: String = source_id.chars().take(8).collect();
    if prefix.is_empty() {
        "source:unknown".into()
    } else {
        format!("source:{}", prefix)
    }
}

pub fn is_covered_ecosystem(eco: &str) -> bool {
    matches!(
        eco,
        "npm"
            | "golang"
            | "cargo"
            | "pypi"
            | "gem"
            | "nuget"
            | "composer"
            | "maven"
            | "hex"
            | "pub"
            | "githubactions"
            | "os-macos"
            | "brew"
            | "brew-cask"
            | "apk-alpine-3.19"
            | "apk-alpine-3.20"
            | "apk-alpine-3.21"
            | "apk-alpine-3.22"
            | "apk-alpine-3.23"
            | "apk-alpine-3.24"
            | "apk-alpine-3.25"
    ) || eco.starts_with("deb-ubuntu-")
        || eco.starts_with("deb-debian-")
        || eco.starts_with("rpm-")
}

pub fn is_waiting_ecosystem(eco: &str) -> bool {
    matches!(
        eco,
        "swift"
            | "cocoapods"
            | "cran"
            | "hackage"
            | "luarocks"
            | "os-windows"
            | "os-linux-kernel"
    )
}

pub fn matches_private_pattern(name: &str, patterns: &[String]) -> bool {
    let lower = name.to_ascii_lowercase();
    for raw in patterns {
        let p = raw.trim().to_ascii_lowercase();
        if p.is_empty() {
            continue;
        }
        if let Some(prefix) = p.strip_suffix('*') {
            if lower.starts_with(prefix) {
                return true;
            }
        } else if lower == p {
            return true;
        }
    }
    false
}

#[cfg(test)]
pub fn scan_items(
    items: &[ScanRequestItem],
    host: &HostInfo,
    private_patterns: &[String],
    decisions: &BTreeMap<String, String>,
) -> ScanResult {
    scan_items_with_blobs(items, host, private_patterns, decisions, &BTreeMap::new())
}

pub fn scan_items_with_blobs(
    items: &[ScanRequestItem],
    host: &HostInfo,
    private_patterns: &[String],
    decisions: &BTreeMap<String, String>,
    sbom_blobs: &BTreeMap<String, String>,
) -> ScanResult {
    scan_items_with_cache(items, host, private_patterns, decisions, sbom_blobs, &BTreeMap::new())
}

pub fn scan_items_with_cache(
    items: &[ScanRequestItem],
    host: &HostInfo,
    private_patterns: &[String],
    decisions: &BTreeMap<String, String>,
    sbom_blobs: &BTreeMap<String, String>,
    extract_cache: &BTreeMap<String, Result<extractor::ExtractPayload, String>>,
) -> ScanResult {
    let mut raw_all: Vec<RawComponent> = Vec::new();
    let mut omitted_by_type: BTreeMap<String, usize> = BTreeMap::new();
    let mut extra_omitted_count = 0usize;
    let mut errors: Vec<String> = Vec::new();
    let mut meta_digest: Option<String> = None;
    let mut meta_platform: Option<String> = None;
    let mut meta_caveats: Vec<String> = Vec::new();
    let mut meta_excluded_mounts: Vec<String> = Vec::new();

    for item in items {
        match item.stack.as_str() {
            "os" => {
                raw_all.push(RawComponent::simple(
                    &host.os_ecosystem,
                    &host.os_package,
                    &host.os_version,
                ));
            }
            "homebrew" => {
                for b in host::read_local_homebrew() {
                    let eco = if b.is_cask { "brew-cask" } else { "brew" };
                    let expected_tap = if b.is_cask {
                        "homebrew/cask"
                    } else {
                        "homebrew/core"
                    };
                    let mut hold = None;
                    if b.tap.is_empty() {
                        hold = Some("no Homebrew tap receipt".into());
                    } else if b.tap != expected_tap {
                        hold = Some(format!("non-core tap ({})", b.tap));
                    } else if b.version.starts_with("HEAD")
                        || (!b.is_cask && !b.version.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false))
                    {
                        hold = Some("unpublished or HEAD version".into());
                    }
                    let ver = if b.is_cask && (b.version.contains(',') || b.version == "latest") {
                        String::new()
                    } else {
                        b.version
                    };
                    raw_all.push(RawComponent {
                        ecosystem: eco.into(),
                        name: b.name,
                        version: ver,
                        declared: None,
                        hold_reason: hold,
                        registry_host: if b.tap.is_empty() { None } else { Some(b.tap) },
                        is_subject: false,
                    });
                }
            }
            "sbom-mem" => {
                if let Some(content) = sbom_blobs.get(&item.path) {
                    match parsers::parse_sbom(content) {
                        Ok((parsed, _)) => raw_all.extend(parsed),
                        Err(e) => errors.push(format!("{}: {}", item.path, e)),
                    }
                } else {
                    errors.push(format!("{}: in-memory SBOM blob missing", item.path));
                }
            }
            stack if extractor::is_extractor_stack(stack) => {
                let extracted = if let Some(cached) = extract_cache.get(&item.id) {
                    cached.clone()
                } else {
                    extractor::extract_stack(stack, &item.path)
                };
                match extracted {
                    Ok(ext) => {
                        if meta_digest.is_none() {
                            meta_digest = ext.digest;
                        }
                        if meta_platform.is_none() {
                            meta_platform = ext.platform;
                        }
                        for c in ext.caveats {
                            if !meta_caveats.contains(&c) {
                                meta_caveats.push(c);
                            }
                        }
                        for m in ext.excluded_mounts {
                            if !meta_excluded_mounts.contains(&m) {
                                meta_excluded_mounts.push(m);
                            }
                        }
                        extra_omitted_count += ext.omitted_count;
                        for (k, v) in ext.omitted_by_type {
                            *omitted_by_type.entry(k).or_insert(0) += v;
                        }
                        raw_all.extend(ext.components);
                    }
                    Err(e) => errors.push(e),
                }
            }
            stack => match parsers::parse_manifest(stack, Path::new(&item.path)) {
                Ok(parsed) => raw_all.extend(parsed),
                Err(e) => errors.push(format!("{}: {}", item.path, e)),
            },
        }
    }

    let mut ready = Vec::new();
    let mut waiting = Vec::new();
    let mut held = Vec::new();
    let mut omitted_count = extra_omitted_count;
    let mut seen_sent = BTreeSet::new();
    let mut seen_held = BTreeSet::new();

    for mut c in raw_all {
        if c.hold_reason.is_none() && matches_private_pattern(&c.name, private_patterns) {
            c.hold_reason = Some("matches private pattern".into());
        }
        if c.hold_reason.is_none()
            && ((c.ecosystem == "golang" && c.name != "stdlib") || c.ecosystem == "swift")
            && !is_public_module_host(&c.name)
        {
            c.hold_reason = Some("internal module host".into());
        }

        if let Some(ref reason) = c.hold_reason {
            let key = format!("{}/{}", c.ecosystem, c.name);
            let decision = decisions
                .get(&key)
                .cloned()
                .unwrap_or_else(|| "keep_local".into());
            if seen_held.insert(key.clone()) {
                held.push(HeldItem {
                    key: key.clone(),
                    ecosystem: c.ecosystem.clone(),
                    name: c.name.clone(),
                    version: c.version.clone(),
                    reason: reason.clone(),
                    is_subject: c.is_subject,
                    decision: decision.clone(),
                });
            }
            if decision == "track" {
                let can_send = if c.ecosystem == "githubactions" {
                    let canon = parsers::canonicalize_github_action_name(&c.name);
                    if !c.version.is_empty() && canon.contains('/') && !canon.starts_with('.') && !canon.starts_with("docker:") && !canon.contains("${{") {
                        c.name = canon;
                        true
                    } else {
                        false
                    }
                } else {
                    is_covered_ecosystem(&c.ecosystem) || is_waiting_ecosystem(&c.ecosystem)
                };
                if can_send {
                    push_sent(&c, &mut seen_sent, &mut ready, &mut waiting);
                } else {
                    omitted_count += 1;
                }
            } else {
                omitted_count += 1;
            }
            continue;
        }

        if c.ecosystem == "githubactions" {
            c.name = parsers::canonicalize_github_action_name(&c.name);
        }

        if is_covered_ecosystem(&c.ecosystem) || is_waiting_ecosystem(&c.ecosystem) {
            push_sent(&c, &mut seen_sent, &mut ready, &mut waiting);
        } else {
            omitted_count += 1;
            *omitted_by_type.entry(c.ecosystem).or_insert(0) += 1;
        }
    }

    // Build exact Inbound projection payload (allowlist: ecosystem, name, version, optional declared)
    let mut components_json = Vec::new();
    for r in ready.iter().chain(waiting.iter()) {
        let mut map = BTreeMap::new();
        map.insert("ecosystem".into(), Json::Str(r.ecosystem.clone()));
        map.insert("name".into(), Json::Str(r.name.clone()));
        map.insert("version".into(), Json::Str(r.version.clone()));
        if let Some(ref dec) = r.declared {
            map.insert("declared".into(), Json::Str(dec.clone()));
        }
        components_json.push(Json::Obj(map));
    }

    let mut payload_map = BTreeMap::new();
    payload_map.insert("schema".into(), Json::Str("patchkeep.inventory.v1".into()));
    payload_map.insert("components".into(), Json::Arr(components_json));
    payload_map.insert("omitted_count".into(), Json::Num(omitted_count as f64));
    if !omitted_by_type.is_empty() {
        let mut omt = BTreeMap::new();
        for (k, v) in &omitted_by_type {
            omt.insert(k.clone(), Json::Num(*v as f64));
        }
        payload_map.insert("omitted_by_type".into(), Json::Obj(omt));
    }
    let payload_json = Json::Obj(payload_map);
    let content_digest = sha256::sha256_hex(payload_json.to_string_compact().as_bytes());

    ScanResult {
        ready,
        waiting,
        held,
        omitted_count,
        omitted_by_type,
        payload_json,
        content_digest,
        errors,
        digest: meta_digest,
        platform: meta_platform,
        caveats: meta_caveats,
        excluded_mounts: meta_excluded_mounts,
    }
}

fn push_sent(
    c: &RawComponent,
    seen: &mut BTreeSet<String>,
    ready: &mut Vec<ProjectedRow>,
    waiting: &mut Vec<ProjectedRow>,
) {
    let dedup = format!("{}|{}|{}", c.ecosystem, c.name, c.version);
    if !seen.insert(dedup) {
        return;
    }
    let status = if is_covered_ecosystem(&c.ecosystem) {
        "ready"
    } else {
        "waiting"
    };
    let row = ProjectedRow {
        ecosystem: c.ecosystem.clone(),
        name: c.name.clone(),
        version: c.version.clone(),
        declared: c.declared.clone(),
        status: status.into(),
        origin: c.registry_host.clone().unwrap_or_default(),
    };
    if status == "ready" {
        ready.push(row);
    } else {
        waiting.push(row);
    }
}

fn is_public_module_host(mod_path: &str) -> bool {
    let host = mod_path.split('/').next().unwrap_or("").to_ascii_lowercase();
    if !host.contains('.') || host.contains(':') || host.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    let last = host.rsplit('.').next().unwrap_or("");
    if last.is_empty() || last.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    const INTERNAL_SUFFIXES: &[&str] = &[
        ".internal",
        ".local",
        ".localhost",
        ".lan",
        ".corp",
        ".home",
        ".home.arpa",
        ".intranet",
        ".private",
        ".test",
        ".example",
        ".invalid",
    ];
    !INTERNAL_SUFFIXES.iter().any(|s| host.ends_with(s))
}

impl ScanResult {
    pub fn to_json(&self) -> Json {
        let map_rows = |rows: &[ProjectedRow]| -> Json {
            Json::Arr(
                rows.iter()
                    .map(|r| {
                        let mut m = BTreeMap::new();
                        m.insert("ecosystem".into(), Json::Str(r.ecosystem.clone()));
                        m.insert("name".into(), Json::Str(r.name.clone()));
                        m.insert("version".into(), Json::Str(r.version.clone()));
                        if let Some(ref d) = r.declared {
                            m.insert("declared".into(), Json::Str(d.clone()));
                        }
                        if !r.origin.is_empty() {
                            m.insert("origin".into(), Json::Str(r.origin.clone()));
                        }
                        m.insert("status".into(), Json::Str(r.status.clone()));
                        Json::Obj(m)
                    })
                    .collect(),
            )
        };
        let held_json = Json::Arr(
            self.held
                .iter()
                .map(|h| {
                    json::obj_from([
                        ("key", Json::Str(h.key.clone())),
                        ("ecosystem", Json::Str(h.ecosystem.clone())),
                        ("name", Json::Str(h.name.clone())),
                        ("version", Json::Str(h.version.clone())),
                        ("reason", Json::Str(h.reason.clone())),
                        ("is_subject", Json::Bool(h.is_subject)),
                        ("decision", Json::Str(h.decision.clone())),
                    ])
                })
                .collect(),
        );
        let mut omt = BTreeMap::new();
        for (k, v) in &self.omitted_by_type {
            omt.insert(k.clone(), Json::Num(*v as f64));
        }

        json::obj_from([
            ("ready_count", Json::Num(self.ready.len() as f64)),
            ("waiting_count", Json::Num(self.waiting.len() as f64)),
            ("held_count", Json::Num(self.held.len() as f64)),
            ("omitted_count", Json::Num(self.omitted_count as f64)),
            ("ready", map_rows(&self.ready)),
            ("waiting", map_rows(&self.waiting)),
            ("held", held_json),
            ("omitted_by_type", Json::Obj(omt)),
            (
                "errors",
                Json::Arr(self.errors.iter().cloned().map(Json::Str).collect()),
            ),
            ("content_digest", Json::Str(self.content_digest.clone())),
            ("payload_preview", self.payload_json.clone()),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_holds_private_patterns_and_keeps_out_of_payload() {
        let host = HostInfo::detect();
        let tmp = std::env::temp_dir().join(format!("pk-private-patterns-{}.json", crate::net::new_uuid_v4()));
        std::fs::write(
            &tmp,
            r#"{
  "name": "my-secret-app",
  "version": "1.0.0",
  "packages": {
    "node_modules/lodash": {"version": "4.17.21", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"},
    "node_modules/@corp/ui": {"version": "2.0.0", "resolved": "https://npm.corp.internal/@corp/ui.tgz"}
  }
}"#,
        )
        .unwrap();

        let item = ScanRequestItem {
            id: "test".into(),
            stack: "npm".into(),
            path: tmp.to_string_lossy().to_string(),
            name: "test".into(),
            covers: "requirement".into(),
        };
        let res = scan_items(&[item.clone()], &host, &["@corp/*".into()], &BTreeMap::new());
        let payload_str = res.payload_json.to_string_compact();
        assert!(payload_str.contains("lodash"));
        assert!(!payload_str.contains("@corp/ui"));
        assert!(!payload_str.contains("my-secret-app"));
        assert_eq!(res.held.len(), 2);

        // Explicit Track consent includes @corp/ui
        let mut dec = BTreeMap::new();
        dec.insert("npm/@corp/ui".into(), "track".into());
        let res2 = scan_items(&[item], &host, &["@corp/*".into()], &dec);
        assert!(res2.payload_json.to_string_compact().contains("@corp/ui"));
        assert!(res2.errors.is_empty());
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn test_missing_and_malformed_manifests_report_errors() {
        let host = HostInfo::detect();
        let missing = ScanRequestItem {
            id: "missing".into(),
            stack: "npm".into(),
            path: "/nonexistent/path/package-lock.json".into(),
            name: "missing".into(),
            covers: "requirement".into(),
        };
        let res_missing = scan_items(&[missing], &host, &[], &BTreeMap::new());
        assert!(!res_missing.errors.is_empty(), "missing manifest must populate errors");

        let bad_path = std::env::temp_dir().join(format!("pk-malformed-{}.json", std::process::id()));
        std::fs::write(&bad_path, "{ not valid json").unwrap();
        let bad = ScanRequestItem {
            id: "bad".into(),
            stack: "npm".into(),
            path: bad_path.to_string_lossy().to_string(),
            name: "bad".into(),
            covers: "requirement".into(),
        };
        let res_bad = scan_items(&[bad], &host, &[], &BTreeMap::new());
        assert!(!res_bad.errors.is_empty(), "malformed JSON manifest must populate errors");
        let _ = std::fs::remove_file(&bad_path);
    }

    #[test]
    fn test_githubactions_subpath_canonicalization_and_private_org_hold() {
        let host = HostInfo::detect();
        let dir = std::env::temp_dir().join(format!("pk-example-gha-{}", std::process::id()));
        let wf = dir.join(".github").join("workflows");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&wf).unwrap();
        std::fs::write(
            wf.join("ci.yml"),
            "jobs:\n  test:\n    steps:\n      - uses: github/codeql-action/analyze@v3\n      - uses: acme/internal-ops/deploy@v2\n      - uses: ./local-step\n",
        )
        .unwrap();

        let item = ScanRequestItem {
            id: "gha".into(),
            stack: "githubactions".into(),
            path: wf.to_string_lossy().to_string(),
            name: "gha".into(),
            covers: "requirement".into(),
        };
        let res = scan_items(&[item], &host, &["acme/*".into()], &BTreeMap::new());
        assert!(res.errors.is_empty());
        assert_eq!(res.ready.len(), 1);
        assert_eq!(res.ready[0].ecosystem, "githubactions");
        assert_eq!(res.ready[0].name, "github/codeql-action");
        assert_eq!(res.ready[0].version, "v3");
        assert!(res.held.iter().any(|h| h.name == "acme/internal-ops/deploy"));
        let payload = res.payload_json.to_string_compact();
        assert!(payload.contains("github/codeql-action"));
        assert!(!payload.contains("acme/internal-ops"));
        assert!(!payload.contains("./local-step"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_ecosystem_classification_matches_go_ecosystem_go() {
        // Cross-check against internal/ecosystem/ecosystem.go
        let eco_go_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("internal")
            .join("ecosystem")
            .join("ecosystem.go");
        let src = std::fs::read_to_string(&eco_go_path)
            .expect("read internal/ecosystem/ecosystem.go for parity check");

        let extract_slice = |var_name: &str| -> Vec<String> {
            let marker = format!("var {} = []string{{", var_name);
            let start = src.find(&marker).expect(&format!("find {}", marker)) + marker.len();
            let end = src[start..].find('}').expect("closing brace") + start;
            src[start..end]
                .split(',')
                .filter_map(|part| {
                    let s = part.trim();
                    if s.starts_with('"') && s.ends_with('"') && s.len() >= 2 {
                        Some(s[1..s.len() - 1].to_string())
                    } else {
                        None
                    }
                })
                .collect()
        };

        let go_covered = extract_slice("Covered");
        let go_waiting = extract_slice("Waiting");
        assert!(!go_covered.is_empty());
        assert!(!go_waiting.is_empty());

        for eco in &go_covered {
            assert!(is_covered_ecosystem(eco), "covered ecosystem '{}' missing in privacy.rs", eco);
            assert!(!is_waiting_ecosystem(eco), "covered ecosystem '{}' wrongly marked waiting in privacy.rs", eco);
        }
        for eco in &go_waiting {
            assert!(is_waiting_ecosystem(eco), "waiting ecosystem '{}' missing in privacy.rs", eco);
            assert!(!is_covered_ecosystem(eco), "waiting ecosystem '{}' wrongly marked covered in privacy.rs", eco);
        }
        // Distro families (Alpine 3.19-3.25 covered; 3.18 unsupported)
        for distro in [
            "deb-ubuntu-24.04",
            "deb-debian-12",
            "apk-alpine-3.19",
            "apk-alpine-3.20",
            "apk-alpine-3.21",
            "apk-alpine-3.22",
            "apk-alpine-3.25",
            "rpm-rhel-9",
            "rpm-rocky-9",
        ] {
            assert!(is_covered_ecosystem(distro), "distro '{}' must be covered", distro);
            assert!(!is_waiting_ecosystem(distro), "distro '{}' must not be waiting", distro);
        }
        assert!(!is_covered_ecosystem("apk-alpine-3.18"), "unsupported apk-alpine-3.18 must not be marked covered");
    }

    #[test]
    fn test_k8s_oci_no_metadata_leak() {
        // Synthetic private K8s/OCI metadata must never appear in POST /v1/reports payload,
        // exercising the real scan_items_with_cache projection pipeline.
        let raw_extract = r#"{
  "schema": "patchkeep.extract.v1",
  "kind": "k8s-workload",
  "system": "alpine 3.22.0",
  "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "platform": "linux/arm64",
  "caveats": ["image-inferred"],
  "excluded_mounts": ["/var/run/secrets/prod-secret-cluster"],
  "components": [
    {"ecosystem": "apk-alpine-3.22", "name": "musl", "version": "1.2.5-r9"}
  ],
  "held": [
    {"ecosystem": "npm", "name": "@secret-corp/pod-helper", "version": "1.0.0", "reason": "registry.corp.internal"}
  ],
  "omitted_count": 1
}"#;
        let parsed = extractor::parse_extract_payload(&json::parse(raw_extract).unwrap()).unwrap();
        let host = HostInfo::detect();
        let req = ScanRequestItem {
            id: "k8s:prod-secret-cluster:payments:deployment/api:app:linux/arm64".into(),
            stack: "k8s-workload".into(),
            path: extractor::encode_k8s_path(
                "prod-secret-cluster",
                "payments",
                "deployment/api",
                "app",
                "linux/arm64",
            ),
            name: "payments-api".into(),
            covers: "image".into(),
        };
        let mut cache = BTreeMap::new();
        cache.insert(req.id.clone(), Ok(parsed));

        let res = scan_items_with_cache(
            &[req],
            &host,
            &[],
            &BTreeMap::new(),
            &BTreeMap::new(),
            &cache,
        );
        assert!(res.errors.is_empty());
        assert_eq!(res.ready.len(), 1);
        assert_eq!(res.held.len(), 1);
        // base omitted_count (1) + 1 kept-local held item = 2 (no double-counting).
        assert_eq!(res.omitted_count, 2);
        assert_eq!(res.caveats, vec!["image-inferred"]);
        assert_eq!(res.platform.as_deref(), Some("linux/arm64"));

        let wire = res.payload_json.to_string_compact();
        assert!(wire.contains("musl"));
        for forbidden in [
            "prod-secret-cluster",
            "registry.corp.internal",
            "@secret-corp",
            "image-inferred",
            "linux/arm64",
            "sha256:aaaa",
            "/var/run/secrets",
        ] {
            assert!(!wire.contains(forbidden), "privacy leak: found '{}' in wire payload {}", forbidden, wire);
        }

        // local log source helper uses only opaque source UUID prefix.
        let log_id = safe_log_source("12345678-aaaa-4bbb-8ccc-1234567890ab");
        assert_eq!(log_id, "source:12345678");
        assert!(!log_id.contains("prod-secret-cluster"));
        assert!(!log_id.contains("registry.corp.internal"));
    }

    #[test]
    fn test_swift_internal_module_hosts_held_in_cdx_and_spdx() {
        let host = HostInfo::detect();
        let cdx = r#"{
          "bomFormat": "CycloneDX",
          "specVersion": "1.6",
          "components": [
            {"type":"library","purl":"pkg:swift/github.com/apple/swift-nio@2.65.0","externalReferences":[{"type":"distribution","url":"https://github.com/apple/swift-nio/archive/2.65.0.tar.gz"}]},
            {"type":"library","purl":"pkg:swift/git.corp.internal/acme/private-auth@1.0.0","externalReferences":[{"type":"distribution","url":"https://git.corp.internal/acme/private-auth.git"}]},
            {"type":"library","purl":"pkg:swift/swift.local/team/wallet@0.2.0"},
            {"type":"library","purl":"pkg:swift/10.0.0.5/team/ip-lib@1.0.0"},
            {"type":"library","purl":"pkg:swift/bare-internal-swift@1.0.0"}
          ]
        }"#;
        let spdx = r#"{
          "spdxVersion": "SPDX-2.3",
          "SPDXID": "SPDXRef-DOCUMENT",
          "packages": [
            {
              "SPDXID": "SPDXRef-PubSwift",
              "name": "swift-log",
              "versionInfo": "1.5.4",
              "downloadLocation": "https://github.com/apple/swift-log.git",
              "externalRefs": [{"referenceType":"purl","referenceLocator":"pkg:swift/github.com/apple/swift-log@1.5.4"}]
            },
            {
              "SPDXID": "SPDXRef-PrivSwift",
              "name": "internal-sdk",
              "versionInfo": "1.0.0",
              "downloadLocation": "https://git.corp.internal/acme/internal-sdk.git",
              "externalRefs": [{"referenceType":"purl","referenceLocator":"pkg:swift/git.corp.internal/acme/internal-sdk@1.0.0"}]
            }
          ]
        }"#;
        let mut blobs = BTreeMap::new();
        blobs.insert("cdx.json".into(), cdx.into());
        blobs.insert("spdx.json".into(), spdx.into());
        let items = vec![
            ScanRequestItem { id: "1".into(), stack: "sbom-mem".into(), path: "cdx.json".into(), name: "cdx".into(), covers: "sbom".into() },
            ScanRequestItem { id: "2".into(), stack: "sbom-mem".into(), path: "spdx.json".into(), name: "spdx".into(), covers: "sbom".into() },
        ];
        let res = scan_items_with_blobs(&items, &host, &[], &BTreeMap::new(), &blobs);
        assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);
        let wire = res.payload_json.to_string_compact();
        assert!(wire.contains("github.com/apple/swift-nio"), "public CDX Swift pkg should be sent: {}", wire);
        assert!(wire.contains("github.com/apple/swift-log"), "public SPDX Swift pkg should be sent: {}", wire);
        for forbidden in [
            "git.corp.internal/acme/private-auth",
            "git.corp.internal/acme/internal-sdk",
            "swift.local/team/wallet",
            "10.0.0.5/team/ip-lib",
            "bare-internal-swift",
        ] {
            assert!(!wire.contains(forbidden), "internal Swift '{}' leaked into wire payload: {}", forbidden, wire);
            assert!(
                res.held.iter().any(|h| h.ecosystem == "swift" && h.name == forbidden),
                "expected internal Swift '{}' in held list: {:?}",
                forbidden,
                res.held
            );
        }
    }
}
