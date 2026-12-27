//! Read-only local Go CLI extractor bridge (`patchkeep extract`) for K8s, OCI,
//! Docker/tar, Go binaries, and Linux host packages.
//!
//! Security boundaries:
//! - Reuses pure-Go stdlib `internal/k8s` & `internal/container` (zero new Rust TLS/tar/OCI crates).
//! - Invokes `Command::new(bin).args(...)` with explicit arg arrays (never `sh -c`).
//! - Never contacts PatchKeep servers; metadata (`digest`, `platform`,
//!   `caveats`, `excluded_mounts`, cluster/context/namespace) is strictly local review only.

#![allow(dead_code)]

use crate::json::{self, Json};
use crate::parsers::RawComponent;
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const MAX_EXTRACT_STDOUT_BYTES: usize = 16 * 1024 * 1024; // 16 MiB
const MAX_EXTRACT_STDERR_BYTES: usize = 256 * 1024; // 256 KiB
const EXTRACT_TIMEOUT: Duration = Duration::from_secs(90);

static CACHED_PATH_CLI: OnceLock<Option<PathBuf>> = OnceLock::new();

#[derive(Debug, Clone)]
pub struct K8sContexts {
    pub contexts: Vec<String>,
    pub current: String,
}

#[derive(Debug, Clone)]
pub struct K8sTarget {
    pub context: String,
    pub namespace: String,
    pub workload: String,
    pub container: String,
    pub is_init: bool,
    pub platform: String,
    pub node_platform_unknown: bool,
    pub image_ref: String,
    pub raw_image_id: String,
    pub image_spec: String,
    pub verifiable: bool,
    pub divergent_digests: Vec<String>,
    pub pod_count: usize,
    pub default_source_name: String,
}

#[derive(Debug, Clone)]
pub struct DockerContainer {
    pub id: String,
    pub name: String,
    pub image: String,
    pub status: String,
}

#[derive(Debug, Clone)]
pub struct DockerImage {
    pub id: String,
    pub repo: String,
    pub tag: String,
    pub ref_name: String,
    pub size: String,
}

#[derive(Debug, Clone)]
pub struct ExtractPayload {
    pub kind: String,
    pub system: String,
    pub digest: Option<String>,
    pub platform: Option<String>,
    pub caveats: Vec<String>,
    pub excluded_mounts: Vec<String>,
    pub components: Vec<RawComponent>,
    pub omitted_count: usize,
    pub omitted_by_type: BTreeMap<String, usize>,
}

fn is_same_binary(candidate: &Path, exe: &Path, exe_canon: &Path) -> bool {
    if let Ok(cand_canon) = candidate.canonicalize() {
        if cand_canon == exe_canon {
            return true;
        }
    }
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    {
        if candidate
            .to_string_lossy()
            .eq_ignore_ascii_case(&exe.to_string_lossy())
        {
            return true;
        }
    }
    false
}

fn is_valid_cli_binary(candidate: &Path, exe: Option<(&Path, &Path)>) -> bool {
    if !candidate.is_file() {
        return false;
    }
    if let Some((e, e_canon)) = exe {
        if is_same_binary(candidate, e, e_canon) {
            return false;
        }
    }
    true
}

/// Locates the local `patkp` CLI binary:
/// 1. `PATKP_CLI_BIN` (or legacy `PATCHKEEP_CLI_BIN`) environment variable
/// 2. Sibling `patkp` (or legacy `patchkeep`) next to the current GUI executable
/// 3. `../bin/patkp` (or legacy `../bin/patchkeep`) relative to the current GUI executable
/// 4. `patkp` (or legacy `patchkeep`) on `PATH` (scanning entries and rejecting the desktop executable itself)
pub fn find_cli_binary() -> Option<PathBuf> {
    let bin_names: &[&str] = if cfg!(windows) {
        &["patkp.exe", "patchkeep.exe"]
    } else {
        &["patkp", "patchkeep"]
    };
    let exe_pair = std::env::current_exe().ok().map(|exe| {
        let canon = exe.canonicalize().unwrap_or_else(|_| exe.clone());
        (exe, canon)
    });
    let exe_ref = exe_pair.as_ref().map(|(e, c)| (e.as_path(), c.as_path()));

    for env_key in ["PATKP_CLI_BIN", "PATCHKEEP_CLI_BIN"] {
        if let Ok(env_path) = std::env::var(env_key) {
            let p = PathBuf::from(env_path.trim());
            if !p.as_os_str().is_empty() && is_valid_cli_binary(&p, exe_ref) {
                return Some(p);
            }
        }
    }

    if let Some((exe, _)) = exe_ref {
        if let Some(dir) = exe.parent() {
            for bin_name in bin_names {
                let sibling = dir.join(bin_name);
                if is_valid_cli_binary(&sibling, exe_ref) {
                    return Some(sibling);
                }
                let parent_bin = dir.join("..").join("bin").join(bin_name);
                if is_valid_cli_binary(&parent_bin, exe_ref) {
                    return Some(parent_bin);
                }
            }
        }
    }

    // Cached PATH scan: resolve each PATH entry to an absolute path, reject the
    // desktop executable itself (critical on case-insensitive macOS/Windows), and
    // verify `--version` succeeds before caching.
    CACHED_PATH_CLI
        .get_or_init(|| {
            let path_var = std::env::var_os("PATH")?;
            for bin_name in bin_names {
                for dir in std::env::split_paths(&path_var) {
                    let cand = dir.join(bin_name);
                    if !is_valid_cli_binary(&cand, exe_ref) {
                        continue;
                    }
                    let ok = Command::new(&cand)
                        .arg("--version")
                        .output()
                        .map(|o| {
                            if !o.status.success() {
                                return false;
                            }
                            let out = String::from_utf8_lossy(&o.stdout);
                            !out.trim_start().starts_with("PatchKeep ")
                        })
                        .unwrap_or(false);
                    if ok {
                        return Some(cand);
                    }
                }
            }
            None
        })
        .clone()
}

/// Verifies the local CLI binary responds to `--version` and returns its version line.
pub fn cli_version(bin: &Path) -> Result<String, String> {
    let out = Command::new(bin)
        .arg("--version")
        .output()
        .map_err(|e| format!("failed to run {}: {}", bin.display(), e))?;
    if !out.status.success() {
        return Err(format!("{} --version exited with {}", bin.display(), out.status));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

// Explicit arg-array builders (never pass through a shell).

pub fn args_k8s_contexts() -> Vec<String> {
    vec!["extract".into(), "--kind".into(), "k8s-contexts".into()]
}

pub fn args_k8s_namespaces(context: &str) -> Vec<String> {
    let mut a = vec!["extract".into(), "--kind".into(), "k8s-namespaces".into()];
    if !context.trim().is_empty() {
        a.push("--context".into());
        a.push(context.trim().into());
    }
    a
}

pub fn args_k8s_targets(context: &str, namespace: &str) -> Vec<String> {
    let mut a = vec!["extract".into(), "--kind".into(), "k8s-targets".into()];
    if !context.trim().is_empty() {
        a.push("--context".into());
        a.push(context.trim().into());
    }
    if namespace.trim().is_empty() || namespace.trim() == "*" {
        a.push("--all-namespaces".into());
    } else {
        a.push("--namespace".into());
        a.push(namespace.trim().into());
    }
    a
}

pub fn args_k8s_workload(
    context: &str,
    namespace: &str,
    workload: &str,
    container: &str,
    platform: &str,
) -> Vec<String> {
    let mut a = vec![
        "extract".into(),
        "--kind".into(),
        "k8s-workload".into(),
        "--namespace".into(),
        namespace.trim().into(),
        "--workload".into(),
        workload.trim().into(),
    ];
    if !context.trim().is_empty() {
        a.push("--context".into());
        a.push(context.trim().into());
    }
    if !container.trim().is_empty() {
        a.push("--container".into());
        a.push(container.trim().into());
    }
    if !platform.trim().is_empty() {
        a.push("--platform".into());
        a.push(platform.trim().into());
    }
    a
}

pub fn args_oci_image(image: &str, platform: &str) -> Vec<String> {
    let mut a = vec![
        "extract".into(),
        "--kind".into(),
        "oci-image".into(),
        "--image".into(),
        image.trim().into(),
    ];
    if !platform.trim().is_empty() {
        a.push("--platform".into());
        a.push(platform.trim().into());
    }
    a
}

pub fn args_docker_containers() -> Vec<String> {
    vec!["extract".into(), "--kind".into(), "docker-containers".into()]
}

pub fn args_docker_images() -> Vec<String> {
    vec!["extract".into(), "--kind".into(), "docker-images".into()]
}

pub fn args_docker_container(container: &str) -> Vec<String> {
    vec![
        "extract".into(),
        "--kind".into(),
        "docker-container".into(),
        "--container".into(),
        container.trim().into(),
    ]
}

pub fn args_docker_image(image: &str) -> Vec<String> {
    vec![
        "extract".into(),
        "--kind".into(),
        "docker-image".into(),
        "--image".into(),
        image.trim().into(),
    ]
}

pub fn args_docker_tar(tar_path: &str) -> Vec<String> {
    vec![
        "extract".into(),
        "--kind".into(),
        "docker-tar".into(),
        "--tar".into(),
        tar_path.trim().into(),
    ]
}

pub fn args_go_binary(bin_path: &str) -> Vec<String> {
    vec![
        "extract".into(),
        "--kind".into(),
        "go-binary".into(),
        "--path".into(),
        bin_path.trim().into(),
    ]
}

pub fn args_linux_host(host_root: &str) -> Vec<String> {
    let mut a = vec!["extract".into(), "--kind".into(), "linux-host".into()];
    if !host_root.trim().is_empty() {
        a.push("--host-root".into());
        a.push(host_root.trim().into());
    }
    a
}

fn read_bounded(mut reader: impl Read, limit: usize) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    let mut limited = reader.by_ref().take((limit + 1) as u64);
    limited
        .read_to_end(&mut buf)
        .map_err(|e| format!("read extractor output: {}", e))?;
    if buf.len() > limit {
        return Err(format!("extractor output exceeded {}-byte limit", limit));
    }
    Ok(buf)
}

fn run_extract_json(args: &[String]) -> Result<Json, String> {
    let bin = find_cli_binary().ok_or_else(|| {
        "patkp CLI binary not found on PATH (install the PatchKeep CLI `patkp` or set PATKP_CLI_BIN)".to_string()
    })?;
    let mut child = Command::new(&bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to run {}: {}", bin.display(), e))?;

    let stdout_pipe = child.stdout.take().ok_or("missing stdout pipe")?;
    let stderr_pipe = child.stderr.take().ok_or("missing stderr pipe")?;
    let out_handle = std::thread::spawn(move || read_bounded(stdout_pipe, MAX_EXTRACT_STDOUT_BYTES));
    let err_handle = std::thread::spawn(move || read_bounded(stderr_pipe, MAX_EXTRACT_STDERR_BYTES));

    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if started.elapsed() >= EXTRACT_TIMEOUT {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("local extractor timed out after 90s".into());
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                return Err(format!("wait extractor: {}", e));
            }
        }
    };

    let stdout_bytes = out_handle
        .join()
        .map_err(|_| "extractor stdout thread panicked".to_string())??;
    let stderr_bytes = err_handle
        .join()
        .map_err(|_| "extractor stderr thread panicked".to_string())?
        .unwrap_or_default();

    let stdout = String::from_utf8_lossy(&stdout_bytes);
    if !status.success() {
        if let Ok(err_doc) = json::parse(&stdout) {
            if let Some(cat) = err_doc.get("category").and_then(|v| v.as_str()) {
                return Err(cat.to_string());
            }
            if let Some(msg) = err_doc.get("error").and_then(|v| v.as_str()) {
                return Err(msg.to_string());
            }
        }
        let stderr = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
        return Err(if !stderr.is_empty() {
            stderr
        } else {
            format!("patkp extract failed (exit {})", status)
        });
    }
    let doc = json::parse(&stdout).map_err(|e| format!("invalid JSON from patkp extract: {}", e))?;
    let kind = args.windows(2).find(|pair| pair[0] == "--kind")
        .ok_or("missing extractor kind")?;
    validate_envelope(&doc, &kind[1])?;
    Ok(doc)
}

// A different CLI on PATH must not silently turn an incompatible reply into
// a successful empty inventory. The CLI emits [] even for an empty result.
fn validate_envelope(doc: &Json, kind: &str) -> Result<(), String> {
    let field = match kind {
        "k8s-contexts" => "contexts",
        "k8s-namespaces" => "namespaces",
        "k8s-targets" => "targets",
        "docker-containers" => "containers",
        "docker-images" => "images",
        stack if is_extractor_stack(stack) => "components",
        _ => return Err("unknown extractor kind".into()),
    };
    if doc.get("schema").and_then(Json::as_str) != Some("patchkeep.extract.v1")
        || doc.get("kind").and_then(Json::as_str) != Some(kind)
        || doc.get(field).and_then(Json::as_arr).is_none()
        || doc.get("held").is_some_and(|value| value.as_arr().is_none())
    {
        return Err("incompatible patkp extract response".into());
    }
    Ok(())
}

pub fn list_k8s_contexts() -> Result<K8sContexts, String> {
    let j = run_extract_json(&args_k8s_contexts())?;
    let contexts = j
        .get("contexts")
        .and_then(|v| v.as_arr())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let current = j
        .get("current")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    Ok(K8sContexts { contexts, current })
}

pub fn list_k8s_namespaces(context: &str) -> Result<Vec<String>, String> {
    let j = run_extract_json(&args_k8s_namespaces(context))?;
    Ok(j.get("namespaces")
        .and_then(|v| v.as_arr())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default())
}

pub fn discover_k8s_targets(context: &str, namespace: &str) -> Result<Vec<K8sTarget>, String> {
    let j = run_extract_json(&args_k8s_targets(context, namespace))?;
    let mut out = Vec::new();
    if let Some(arr) = j.get("targets").and_then(|v| v.as_arr()) {
        for t in arr {
            let s = |k: &str| t.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
            let b = |k: &str| t.get(k).and_then(|v| v.as_bool()).unwrap_or(false);
            let n = |k: &str| match t.get(k) {
                Some(Json::Num(x)) if *x >= 0.0 => *x as usize,
                _ => 0,
            };
            let divergent_digests = t
                .get("divergent_digests")
                .and_then(|v| v.as_arr())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
                .unwrap_or_default();
            out.push(K8sTarget {
                context: s("context"),
                namespace: s("namespace"),
                workload: s("workload"),
                container: s("container"),
                is_init: b("is_init"),
                platform: s("platform"),
                node_platform_unknown: b("node_platform_unknown"),
                image_ref: s("image_ref"),
                raw_image_id: s("raw_image_id"),
                image_spec: s("image_spec"),
                verifiable: b("verifiable"),
                divergent_digests,
                pod_count: n("pod_count"),
                default_source_name: s("default_source_name"),
            });
        }
    }
    Ok(out)
}

pub fn list_docker_containers() -> Result<Vec<DockerContainer>, String> {
    let j = run_extract_json(&args_docker_containers())?;
    let mut out = Vec::new();
    if let Some(arr) = j.get("containers").and_then(|v| v.as_arr()) {
        for c in arr {
            let s = |k: &str| c.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
            out.push(DockerContainer {
                id: s("id"),
                name: s("name"),
                image: s("image"),
                status: s("status"),
            });
        }
    }
    Ok(out)
}

pub fn list_docker_images() -> Result<Vec<DockerImage>, String> {
    let j = run_extract_json(&args_docker_images())?;
    let mut out = Vec::new();
    if let Some(arr) = j.get("images").and_then(|v| v.as_arr()) {
        for im in arr {
            let s = |k: &str| im.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
            out.push(DockerImage {
                id: s("id"),
                repo: s("repo"),
                tag: s("tag"),
                ref_name: s("ref"),
                size: s("size"),
            });
        }
    }
    Ok(out)
}

/// Parses a `patchkeep.extract.v1` JSON document into `ExtractPayload`.
pub fn parse_extract_payload(j: &Json) -> Result<ExtractPayload, String> {
    let kind = j.get("kind").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let system = j.get("system").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let digest = j
        .get("digest")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    let platform = j
        .get("platform")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    let caveats = j
        .get("caveats")
        .and_then(|v| v.as_arr())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default();
    let excluded_mounts = j
        .get("excluded_mounts")
        .and_then(|v| v.as_arr())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default();

    let mut components = Vec::new();
    if let Some(arr) = j.get("components").and_then(|v| v.as_arr()) {
        for c in arr {
            let eco = c.get("ecosystem").and_then(|v| v.as_str()).unwrap_or("");
            let name = c.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let ver = c.get("version").and_then(|v| v.as_str()).unwrap_or("");
            if !eco.is_empty() && !name.is_empty() {
                let mut rc = RawComponent::simple(eco, name, ver);
                if let Some(dec) = c.get("declared").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                    rc.declared = Some(dec.to_string());
                }
                components.push(rc);
            }
        }
    }
    if let Some(arr) = j.get("held").and_then(|v| v.as_arr()) {
        for h in arr {
            let eco = h.get("ecosystem").and_then(|v| v.as_str()).unwrap_or("");
            let name = h.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let ver = h.get("version").and_then(|v| v.as_str()).unwrap_or("");
            let reason = h.get("reason").and_then(|v| v.as_str()).unwrap_or("held locally");
            let is_subject = h.get("is_subject").and_then(|v| v.as_bool()).unwrap_or(false);
            if !eco.is_empty() && !name.is_empty() {
                components.push(RawComponent {
                    ecosystem: eco.into(),
                    name: name.into(),
                    version: ver.into(),
                    declared: None,
                    hold_reason: Some(reason.into()),
                    registry_host: None,
                    is_subject,
                });
            }
        }
    }

    let omitted_count = match j.get("omitted_count") {
        Some(Json::Num(n)) if *n >= 0.0 => *n as usize,
        _ => 0,
    };
    let mut omitted_by_type = BTreeMap::new();
    if let Some(obj) = j.get("omitted_by_type").and_then(|v| v.as_obj()) {
        for (k, v) in obj {
            if let Json::Num(n) = v {
                if *n >= 0.0 {
                    omitted_by_type.insert(k.clone(), *n as usize);
                }
            }
        }
    }

    Ok(ExtractPayload {
        kind,
        system,
        digest,
        platform,
        caveats,
        excluded_mounts,
        components,
        omitted_count,
        omitted_by_type,
    })
}

/// Encodes a K8s target spec into a local-only JSON string stored in `ShelfItem.path`.
pub fn encode_k8s_path(
    context: &str,
    namespace: &str,
    workload: &str,
    container: &str,
    platform: &str,
) -> String {
    json::obj_from([
        ("context", Json::Str(context.into())),
        ("namespace", Json::Str(namespace.into())),
        ("workload", Json::Str(workload.into())),
        ("container", Json::Str(container.into())),
        ("platform", Json::Str(platform.into())),
    ])
    .to_string_compact()
}

/// Encodes an OCI image target spec into a local-only JSON string stored in `ShelfItem.path`.
pub fn encode_oci_path(image: &str, platform: &str) -> String {
    json::obj_from([
        ("image", Json::Str(image.into())),
        ("platform", Json::Str(platform.into())),
    ])
    .to_string_compact()
}

/// Executes a runtime/protocol extraction via `patchkeep extract` for the given stack & target path.
pub fn extract_stack(stack: &str, target_path: &str) -> Result<ExtractPayload, String> {
    let args = match stack {
        "k8s-workload" => {
            let j = json::parse(target_path)
                .map_err(|e| format!("invalid k8s target descriptor: {}", e))?;
            let s = |k: &str| j.get(k).and_then(|v| v.as_str()).unwrap_or("");
            args_k8s_workload(s("context"), s("namespace"), s("workload"), s("container"), s("platform"))
        }
        "oci-image" => {
            if target_path.trim_start().starts_with('{') {
                let j = json::parse(target_path)
                    .map_err(|e| format!("invalid oci target descriptor: {}", e))?;
                let img = j.get("image").and_then(|v| v.as_str()).unwrap_or("");
                let plat = j.get("platform").and_then(|v| v.as_str()).unwrap_or("");
                args_oci_image(img, plat)
            } else {
                args_oci_image(target_path, "")
            }
        }
        "docker-container" => args_docker_container(target_path),
        "docker-image" => args_docker_image(target_path),
        "docker-tar" => args_docker_tar(target_path),
        "go-binary" => args_go_binary(target_path),
        "linux-host" => args_linux_host(target_path),
        other => return Err(format!("unsupported extractor stack: {}", other)),
    };
    let j = run_extract_json(&args)?;
    parse_extract_payload(&j)
}

pub fn is_extractor_stack(stack: &str) -> bool {
    matches!(
        stack,
        "k8s-workload"
            | "oci-image"
            | "docker-container"
            | "docker-image"
            | "docker-tar"
            | "go-binary"
            | "linux-host"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compatible_empty_results_and_mismatched_envelopes() {
        for (kind, field) in [
            ("k8s-contexts", "contexts"), ("k8s-namespaces", "namespaces"),
            ("k8s-targets", "targets"), ("docker-containers", "containers"),
            ("docker-images", "images"), ("k8s-workload", "components"),
            ("oci-image", "components"), ("docker-container", "components"),
            ("docker-image", "components"), ("docker-tar", "components"),
            ("go-binary", "components"), ("linux-host", "components"),
        ] {
            let doc = json::obj_from([
                ("schema", Json::Str("patchkeep.extract.v1".into())),
                ("kind", Json::Str(kind.into())),
                (field, Json::Arr(vec![])),
            ]);
            validate_envelope(&doc, kind).unwrap();
            let other = if kind == "go-binary" { "linux-host" } else { "go-binary" };
            assert!(validate_envelope(&doc, other).is_err());
        }
        for raw in [
            r#"{"schema":"other.v2","kind":"go-binary","components":[]}"#,
            r#"{"schema":"patchkeep.extract.v1","kind":"go-binary"}"#,
            r#"{"schema":"patchkeep.extract.v1","kind":"go-binary","components":null}"#,
            r#"{"schema":"patchkeep.extract.v1","kind":"go-binary","components":[],"held":{}}"#,
        ] {
            assert!(validate_envelope(&json::parse(raw).unwrap(), "go-binary").is_err());
        }
    }

    #[test]
    fn test_explicit_arg_arrays_no_shell() {
        let k8s_args = args_k8s_workload(
            "prod-ctx",
            "payments",
            "deployment/api",
            "app",
            "linux/arm64",
        );
        assert_eq!(
            k8s_args,
            vec![
                "extract",
                "--kind",
                "k8s-workload",
                "--namespace",
                "payments",
                "--workload",
                "deployment/api",
                "--context",
                "prod-ctx",
                "--container",
                "app",
                "--platform",
                "linux/arm64",
            ]
        );

        let oci_args = args_oci_image("ghcr.io/org/app:1.0", "linux/amd64");
        assert_eq!(
            oci_args,
            vec![
                "extract",
                "--kind",
                "oci-image",
                "--image",
                "ghcr.io/org/app:1.0",
                "--platform",
                "linux/amd64",
            ]
        );
    }

    #[test]
    fn test_parse_extract_payload_preserves_caveats_and_digest() {
        let raw = r#"{
  "schema": "patchkeep.extract.v1",
  "kind": "k8s-workload",
  "system": "alpine 3.22.0",
  "digest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "platform": "linux/arm64",
  "caveats": ["image-inferred"],
  "excluded_mounts": ["/var/run/secrets"],
  "components": [
    {"ecosystem": "apk-alpine-3.22", "name": "musl", "version": "1.2.5-r9"}
  ],
  "held": [
    {"ecosystem": "npm", "name": "@corp/internal", "version": "1.0.0", "reason": "private scope", "is_subject": false}
  ],
  "omitted_count": 2,
  "omitted_by_type": {"other": 1}
}"#;
        let j = json::parse(raw).unwrap();
        let parsed = parse_extract_payload(&j).unwrap();
        assert_eq!(parsed.kind, "k8s-workload");
        assert_eq!(parsed.system, "alpine 3.22.0");
        assert!(parsed.digest.as_deref().unwrap().starts_with("sha256:"));
        assert_eq!(parsed.platform.as_deref(), Some("linux/arm64"));
        assert_eq!(parsed.caveats, vec!["image-inferred"]);
        assert_eq!(parsed.excluded_mounts, vec!["/var/run/secrets"]);
        assert_eq!(parsed.components.len(), 2);
        assert_eq!(parsed.omitted_count, 2);
    }
}
