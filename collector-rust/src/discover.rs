//! Offline local workspace & machine shelf discovery.

use crate::host::{self, HostInfo};
use crate::json::{self, Json};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone)]
pub struct ShelfItem {
    pub id: String,
    pub category: String,       // "machine" | "repo" | "binary"
    pub title: String,          // human title on shelf
    pub suggested_name: String, // privacy-safe source name (<machine> · <stack> · <folder>)
    pub stack: String,          // "os" | "homebrew" | "npm" | "golang" | "cargo" | "pypi" | ...
    pub covers: String,         // "host" | "requirement" | "binary" | "other"
    pub path: String,           // local path or logical key
    pub rel_path: String,       // display path relative to scan root
    pub status: String,         // "covered" | "waiting"
    pub summary: String,        // short human note
    pub approx_count: usize,
}

impl ShelfItem {
    /// Human-readable subtitle for the Checkout Queue row: displays the actual
    /// lockfile/manifest name (e.g. `pypi · uv.lock`, `npm · package-lock.json`)
    /// instead of the generic vault covers word `requirement`.
    pub fn queue_subtitle(&self) -> String {
        if self.covers == "requirement" {
            if self.stack == "githubactions" {
                return format!("{} · .github/workflows", self.stack);
            }
            if let Some(fname) = Path::new(&self.path)
                .file_name()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    Path::new(&self.rel_path)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .filter(|s| !s.is_empty())
                })
            {
                return format!("{} · {}", self.stack, fname);
            }
        }
        format!("{} · {}", self.stack, self.covers)
    }

    pub fn to_json(&self) -> Json {
        json::obj_from([
            ("id", Json::Str(self.id.clone())),
            ("category", Json::Str(self.category.clone())),
            ("title", Json::Str(self.title.clone())),
            ("suggested_name", Json::Str(self.suggested_name.clone())),
            ("stack", Json::Str(self.stack.clone())),
            ("covers", Json::Str(self.covers.clone())),
            ("path", Json::Str(self.path.clone())),
            ("rel_path", Json::Str(self.rel_path.clone())),
            ("status", Json::Str(self.status.clone())),
            ("summary", Json::Str(self.summary.clone())),
            ("approx_count", Json::Num(self.approx_count as f64)),
        ])
    }
}

pub fn discover_shelf(root: &Path, host: &HostInfo) -> Vec<ShelfItem> {
    let mut items = Vec::new();

    // 1. Machine OS version shelf item
    let os_local_path = match host.os_family.as_str() {
        "macos" => "/System/Library/CoreServices/SystemVersion.plist".to_string(),
        "windows" => r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion".to_string(),
        "linux" => "/etc/os-release + /proc/version".to_string(),
        _ => "system".to_string(),
    };
    items.push(ShelfItem {
        id: "host:os".into(),
        category: "machine".into(),
        title: format!("Operating System · {}", host.os_display),
        suggested_name: format!("{} · os", host.machine_label),
        stack: "os".into(),
        covers: "host".into(),
        path: os_local_path.clone(),
        rel_path: os_local_path,
        status: if host.os_family == "macos" { "covered".into() } else { "waiting".into() },
        summary: format!("{} {} ({})", host.os_package, host.os_version, host.arch),
        approx_count: 1,
    });

    // 2. macOS Homebrew (real local Cellar + Caskroom receipt scan)
    if host.os_family == "macos" {
        let brew = host::read_local_homebrew();
        if !brew.is_empty() {
            let formulae = brew.iter().filter(|b| !b.is_cask).count();
            let casks = brew.iter().filter(|b| b.is_cask).count();
            let excluded = brew
                .iter()
                .filter(|b| {
                    (!b.is_cask && b.tap != "homebrew/core")
                        || (b.is_cask && b.tap != "homebrew/cask")
                        || b.version.starts_with("HEAD")
                        || (!b.is_cask
                            && !b
                                .version
                                .chars()
                                .next()
                                .map(|c| c.is_ascii_digit())
                                .unwrap_or(false))
                })
                .count();
            let brew_root = if Path::new("/opt/homebrew/Cellar").is_dir() {
                "/opt/homebrew/Cellar"
            } else {
                "/usr/local/Cellar"
            };
            items.push(ShelfItem {
                id: "host:homebrew".into(),
                category: "machine".into(),
                title: "Homebrew".into(),
                suggested_name: format!("{} · homebrew", host.machine_label),
                stack: "homebrew".into(),
                covers: "host".into(),
                path: brew_root.into(),
                rel_path: format!("{} (+ Caskroom)", brew_root),
                status: "covered".into(),
                summary: format!(
                    "{} formulae, {} cask{} · {} excluded",
                    formulae,
                    casks,
                    if casks == 1 { "" } else { "s" },
                    excluded
                ),
                approx_count: brew.len(),
            });
        }
    }

    // 2b. Linux installed OS packages (dpkg / apk / rpm via local extractor)
    if host.os_family == "linux" {
        let pkg_db = if Path::new("/var/lib/dpkg/status").is_file() {
            Some("/var/lib/dpkg/status")
        } else if Path::new("/lib/apk/db/installed").is_file() {
            Some("/lib/apk/db/installed")
        } else if Path::new("/var/lib/rpm/rpmdb.sqlite").is_file() {
            Some("/var/lib/rpm/rpmdb.sqlite")
        } else if Path::new("/usr/lib/sysimage/rpm/rpmdb.sqlite").is_file() {
            Some("/usr/lib/sysimage/rpm/rpmdb.sqlite")
        } else {
            None
        };
        if let Some(db_path) = pkg_db {
            items.push(ShelfItem {
                id: "host:linux-packages".into(),
                category: "machine".into(),
                title: "Linux Installed Packages".into(),
                suggested_name: format!("{} · linux-host", host.machine_label),
                stack: "linux-host".into(),
                covers: "host".into(),
                path: "/".into(),
                rel_path: db_path.into(),
                status: "covered".into(),
                summary: "dpkg / apk / rpm local package DB".into(),
                approx_count: 0,
            });
        }
    }

    // 3. Repository manifests under `root`
    if root.is_dir() {
        let files = collect_candidate_files(root);
        let root_folder = root
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("workspace");
        let mut seen = BTreeSet::new();
        let mut stack_counts: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
        let mut neutral_name = |stack: &str| -> String {
            let cnt = stack_counts.entry(stack.to_string()).or_insert(0);
            *cnt += 1;
            if *cnt == 1 {
                format!("{} · {}", host.machine_label, stack)
            } else {
                format!("{} · {} #{}", host.machine_label, stack, *cnt)
            }
        };

        for rel in files {
            if let Some(wf_rel_dir) = github_workflows_dir_for(&rel) {
                let full_dir = root.join(&wf_rel_dir);
                let canon = std::fs::canonicalize(&full_dir).unwrap_or_else(|_| full_dir.clone());
                let norm_path = canon.to_string_lossy().to_string();
                let key = format!("githubactions:{}", norm_path);
                if !seen.insert(key) {
                    continue;
                }
                let id = format!("repo:githubactions:{}", norm_path);
                let pkg_count = crate::parsers::parse_manifest("githubactions", &full_dir)
                    .map(|v| v.len())
                    .unwrap_or(0);
                items.push(ShelfItem {
                    id,
                    category: "repo".into(),
                    title: format!("{} · GitHub Actions", root_folder),
                    // neutral default source name so private
                    // folder/repo names are never sent to the console by default.
                    suggested_name: neutral_name("githubactions"),
                    stack: "githubactions".into(),
                    covers: "requirement".into(),
                    path: full_dir.to_string_lossy().to_string(),
                    rel_path: format!("{}/{}", root_folder, wf_rel_dir),
                    status: "covered".into(),
                    summary: format!("{} action{}", pkg_count, if pkg_count == 1 { "" } else { "s" }),
                    approx_count: pkg_count,
                });
                continue;
            }
            let fname = Path::new(&rel)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            let Some((stack, label)) = match_manifest(fname) else {
                continue;
            };
            let full = root.join(&rel);
            let canon = std::fs::canonicalize(&full).unwrap_or_else(|_| full.clone());
            let norm_path = canon.to_string_lossy().to_string();
            let key = format!("{}:{}", stack, norm_path);
            if !seen.insert(key) {
                continue;
            }
            let id = format!("repo:{}:{}", stack, norm_path);
            let pkg_count = crate::parsers::parse_manifest(stack, &full)
                .map(|v| v.len())
                .unwrap_or(0);
            items.push(ShelfItem {
                id,
                category: "repo".into(),
                title: format!("{} · {}", root_folder, label),
                // neutral default source name so private
                // folder/repo names are never sent to the console by default.
                suggested_name: neutral_name(stack),
                stack: stack.into(),
                covers: "requirement".into(),
                path: full.to_string_lossy().to_string(),
                rel_path: format!("{}/{}", root_folder, rel),
                status: "covered".into(),
                summary: format!("{} package{}", pkg_count, if pkg_count == 1 { "" } else { "s" }),
                approx_count: pkg_count,
            });
        }
    }

    items
}

fn match_manifest(fname: &str) -> Option<(&'static str, &'static str)> {
    match fname {
        "package-lock.json" | "npm-shrinkwrap.json" => Some(("npm", "npm")),
        "pnpm-lock.yaml" => Some(("pnpm", "pnpm (npm)")),
        "yarn.lock" => Some(("yarn", "Yarn (npm)")),
        "go.mod" => Some(("golang", "Go")),
        "Cargo.lock" => Some(("cargo", "Rust / crates.io")),
        "uv.lock" | "poetry.lock" | "pdm.lock" | "Pipfile.lock" | "requirements.txt" => {
            Some(("pypi", "Python / PyPI"))
        }
        "Gemfile.lock" => Some(("gem", "Ruby / RubyGems")),
        "packages.lock.json" => Some(("nuget", ".NET / NuGet")),
        "composer.lock" => Some(("composer", "PHP / Packagist")),
        "gradle.lockfile" => Some(("maven", "Java / Maven")),
        "mix.lock" => Some(("hex", "Elixir / Hex")),
        "pubspec.lock" => Some(("pub", "Dart / Flutter (Pub)")),
        _ if fname.ends_with(".cdx.json") || fname.ends_with(".spdx.json") => Some(("sbom", "SBOM")),
        _ => None,
    }
}

/// Returns the relative `.github/workflows` directory when `rel` is a workflow
/// YAML file directly inside a `.github/workflows` directory.
fn github_workflows_dir_for(rel: &str) -> Option<String> {
    let norm = rel.replace('\\', "/");
    let low = norm.to_ascii_lowercase();
    if !(low.ends_with(".yml") || low.ends_with(".yaml")) {
        return None;
    }
    let parent = Path::new(&norm).parent()?.to_str()?;
    if parent == ".github/workflows" || parent.ends_with("/.github/workflows") {
        Some(parent.to_string())
    } else {
        None
    }
}

fn collect_candidate_files(root: &Path) -> Vec<String> {
    // Prefer `git ls-files` inside Git repos (respects .gitignore)
    if root.join(".git").exists() {
        if let Ok(out) = Command::new("git")
            .args(["-C", &root.to_string_lossy(), "ls-files", "--cached", "--others", "--exclude-standard"])
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                let mut list: Vec<String> = text
                    .lines()
                    .filter(|l| !l.is_empty())
                    .filter(|l| {
                        if github_workflows_dir_for(l).is_some() {
                            return true;
                        }
                        let f = Path::new(l).file_name().and_then(|s| s.to_str()).unwrap_or("");
                        match_manifest(f).is_some()
                    })
                    .take(64)
                    .map(|s| s.to_string())
                    .collect();
                list.sort();
                return list;
            }
        }
    }

    // Bounded fallback walk (max depth 4, skips heavy/hidden dirs)
    let mut found = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > 4 || found.len() >= 64 {
            continue;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if p.is_dir() {
                if matches!(
                    name.as_str(),
                    ".git" | "node_modules" | "target" | "vendor" | ".venv" | "dist" | "build"
                ) || (name.starts_with('.') && name != ".github")
                {
                    continue;
                }
                stack.push((p, depth + 1));
            } else if let Ok(rel_p) = p.strip_prefix(root) {
                let rel_s = rel_p.to_string_lossy().to_string();
                if match_manifest(&name).is_some() || github_workflows_dir_for(&rel_s).is_some() {
                    found.push(rel_s);
                }
            }
        }
    }
    found.sort();
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_identical_lockfile_names_in_separate_roots_have_distinct_ids() {
        let base = std::env::temp_dir().join(format!("pk-disc-{}", std::process::id()));
        let dir_a = base.join("app-a");
        let dir_b = base.join("app-b");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        let lock = r#"{"name":"demo","lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.21"}}}"#;
        fs::write(dir_a.join("package-lock.json"), lock).unwrap();
        fs::write(dir_b.join("package-lock.json"), lock).unwrap();

        let host = HostInfo::detect();

        let items_a: Vec<ShelfItem> = discover_shelf(&dir_a, &host)
            .into_iter()
            .filter(|i| i.category == "repo")
            .collect();
        let items_b: Vec<ShelfItem> = discover_shelf(&dir_b, &host)
            .into_iter()
            .filter(|i| i.category == "repo")
            .collect();
        let items_parent: Vec<ShelfItem> = discover_shelf(&base, &host)
            .into_iter()
            .filter(|i| i.category == "repo")
            .collect();

        assert_eq!(items_a.len(), 1);
        assert_eq!(items_b.len(), 1);
        assert_ne!(
            items_a[0].id, items_b[0].id,
            "identical lockfile names in separate roots must have distinct IDs"
        );
        // Overlapping parent root produces the exact same canonical IDs for dedup.
        let parent_ids: BTreeSet<String> = items_parent.into_iter().map(|i| i.id).collect();
        assert!(parent_ids.contains(&items_a[0].id));
        assert!(parent_ids.contains(&items_b[0].id));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_discovers_mix_pubspec_and_github_workflows() {
        let base = std::env::temp_dir().join(format!("pk-disc-example-{}", std::process::id()));
        let wf = base.join(".github").join("workflows");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&wf).unwrap();

        fs::write(
            base.join("mix.lock"),
            r#"%{"phoenix": {:hex, :phoenix, "1.7.14", "abc", [:mix], [], "hexpm", "def"}}"#,
        )
        .unwrap();
        fs::write(
            base.join("pubspec.lock"),
            "packages:\n  http:\n    description:\n      name: http\n      url: \"https://pub.dev\"\n    source: hosted\n    version: \"1.2.2\"\n",
        )
        .unwrap();
        fs::write(
            wf.join("ci.yml"),
            "jobs:\n  build:\n    steps:\n      - uses: actions/checkout@v4\n",
        )
        .unwrap();

        let host = HostInfo::detect();
        let items: Vec<ShelfItem> = discover_shelf(&base, &host)
            .into_iter()
            .filter(|i| i.category == "repo")
            .collect();

        let stacks: BTreeSet<String> = items.iter().map(|i| i.stack.clone()).collect();
        assert!(stacks.contains("hex"), "mix.lock must be discovered as hex");
        assert!(stacks.contains("pub"), "pubspec.lock must be discovered as pub");
        assert!(stacks.contains("githubactions"), ".github/workflows/*.yml must be discovered as githubactions");
        for it in &items {
            assert_eq!(it.status, "covered");
            assert_eq!(it.approx_count, 1);
            // neutral default source names must never embed the local folder name.
            assert!(
                !it.suggested_name.contains("pk-disc-example"),
                "suggested_name leaked local folder name: {}",
                it.suggested_name
            );
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_queue_subtitle_shows_manifest_filename_instead_of_requirement() {
        let mk = |stack: &str, covers: &str, path: &str, rel_path: &str| ShelfItem {
            id: "x".into(),
            category: "repo".into(),
            title: "t".into(),
            suggested_name: "s".into(),
            stack: stack.into(),
            covers: covers.into(),
            path: path.into(),
            rel_path: rel_path.into(),
            status: "covered".into(),
            summary: String::new(),
            approx_count: 1,
        };
        assert_eq!(
            mk("pypi", "requirement", "/tmp/demo/uv.lock", "demo/uv.lock").queue_subtitle(),
            "pypi · uv.lock"
        );
        assert_eq!(
            mk("npm", "requirement", "/tmp/demo/package-lock.json", "demo/package-lock.json").queue_subtitle(),
            "npm · package-lock.json"
        );
        assert_eq!(
            mk("githubactions", "requirement", "/tmp/demo/.github/workflows", "demo/.github/workflows").queue_subtitle(),
            "githubactions · .github/workflows"
        );
        assert_eq!(
            mk("os", "host", "/System/Library/CoreServices/SystemVersion.plist", "SystemVersion.plist").queue_subtitle(),
            "os · host"
        );
    }
}
