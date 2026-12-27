//! Real offline local host & OS discovery (macOS, Windows, Linux).
//! Never reads hostnames, usernames, serial numbers, or credentials.

use crate::json::{self, Json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone)]
pub struct HostInfo {
    pub os_family: String,      // "macos" | "windows" | "linux"
    pub os_display: String,     // e.g. "macOS 15.2 (24C101)"
    pub os_ecosystem: String,   // e.g. "os-macos" | "os-windows" | "os-linux-kernel"
    pub os_package: String,     // e.g. "macos" | "windows-11" | "linux-kernel"
    pub os_version: String,     // e.g. "15.2" | "10.0.26100.2605" | "6.8.0"
    pub os_build: String,       // e.g. "24C101"
    pub arch: String,           // e.g. "aarch64" | "x86_64"
    pub machine_label: String,  // privacy-safe label: "macbook", "mac-mini", "win-pc", "ubuntu-22.04"
}

#[derive(Debug, Clone)]
pub struct BrewEntry {
    pub name: String,
    pub version: String,
    pub is_cask: bool,
    pub tap: String, // e.g. "homebrew/core", "homebrew/cask", "custom/tap", or ""
}

impl HostInfo {
    pub fn detect() -> Self {
        let arch = std::env::consts::ARCH.to_string();
        match std::env::consts::OS {
            "macos" => detect_macos(arch),
            "windows" => detect_windows(arch),
            "linux" => detect_linux(arch),
            other => HostInfo {
                os_family: other.to_string(),
                os_display: format!("{} ({})", other, arch),
                os_ecosystem: format!("os-{}", other),
                os_package: other.to_string(),
                os_version: String::new(),
                os_build: String::new(),
                arch,
                machine_label: "host".to_string(),
            },
        }
    }

    pub fn to_json(&self) -> Json {
        json::obj_from([
            ("os_family", Json::Str(self.os_family.clone())),
            ("os_display", Json::Str(self.os_display.clone())),
            ("os_ecosystem", Json::Str(self.os_ecosystem.clone())),
            ("os_package", Json::Str(self.os_package.clone())),
            ("os_version", Json::Str(self.os_version.clone())),
            ("os_build", Json::Str(self.os_build.clone())),
            ("arch", Json::Str(self.arch.clone())),
            ("machine_label", Json::Str(self.machine_label.clone())),
        ])
    }
}

fn run_trimmed(cmd: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(cmd).args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn detect_macos(arch: String) -> HostInfo {
    let prod_name = run_trimmed("sw_vers", &["-productName"]).unwrap_or_else(|| "macOS".into());
    let prod_ver = run_trimmed("sw_vers", &["-productVersion"]).unwrap_or_else(|| "unknown".into());
    let build_ver = run_trimmed("sw_vers", &["-buildVersion"]).unwrap_or_default();
    let hw_model = run_trimmed("sysctl", &["-n", "hw.model"]).unwrap_or_default();
    let machine_label = parse_darwin_model(&hw_model);
    let os_display = if build_ver.is_empty() {
        format!("{} {}", prod_name, prod_ver)
    } else {
        format!("{} {} ({})", prod_name, prod_ver, build_ver)
    };
    HostInfo {
        os_family: "macos".into(),
        os_display,
        os_ecosystem: "os-macos".into(),
        os_package: "macos".into(),
        os_version: prod_ver,
        os_build: build_ver,
        arch,
        machine_label,
    }
}

pub fn parse_darwin_model(raw: &str) -> String {
    let m = raw.trim().to_ascii_lowercase();
    if m.starts_with("macbook") {
        "macbook".into()
    } else if m.starts_with("imac") {
        "imac".into()
    } else if m.starts_with("macmini") {
        "mac-mini".into()
    } else if m.starts_with("macstudio") {
        "mac-studio".into()
    } else if m.starts_with("macpro") {
        "mac-pro".into()
    } else {
        "mac".into()
    }
}

fn detect_windows(arch: String) -> HostInfo {
    // Offline registry/command probe without admin rights.
    let ver = run_trimmed("cmd", &["/C", "ver"]).unwrap_or_else(|| "Windows".into());
    let version_num = ver
        .split('[')
        .nth(1)
        .and_then(|s| s.split(']').next())
        .map(|s| s.trim_start_matches("Version ").trim().to_string())
        .unwrap_or_else(|| "unknown".into());
    HostInfo {
        os_family: "windows".into(),
        os_display: format!("Windows ({})", version_num),
        os_ecosystem: "os-windows".into(),
        os_package: "windows".into(),
        os_version: version_num,
        os_build: String::new(),
        arch,
        machine_label: "win-host".into(),
    }
}

fn detect_linux(arch: String) -> HostInfo {
    let kernel = run_trimmed("uname", &["-r"]).unwrap_or_else(|| "unknown".into());
    let mut id = String::new();
    let mut ver = String::new();
    if let Ok(content) = fs::read_to_string("/etc/os-release") {
        for line in content.lines() {
            if let Some((k, v)) = line.split_once('=') {
                let v = v.trim().trim_matches('"').trim_matches('\'');
                match k.trim() {
                    "ID" => id = v.to_ascii_lowercase(),
                    "VERSION_ID" => ver = v.to_string(),
                    _ => {}
                }
            }
        }
    }
    let label = if !id.is_empty() && !ver.is_empty() {
        format!("{}-{}", id, ver)
    } else if !id.is_empty() {
        id.clone()
    } else {
        "linux".into()
    };
    HostInfo {
        os_family: "linux".into(),
        os_display: format!("{} (kernel {})", label, kernel),
        os_ecosystem: "os-linux-kernel".into(),
        os_package: "linux-kernel".into(),
        os_version: kernel,
        os_build: String::new(),
        arch,
        machine_label: label,
    }
}

/// Reads Homebrew formulae and casks directly from local Cellar / Caskroom
/// without shelling out to `brew` (instant, zero network, zero env leakage).
pub fn read_local_homebrew() -> Vec<BrewEntry> {
    let mut entries = Vec::new();
    let prefixes = ["/opt/homebrew", "/usr/local"];

    for prefix in prefixes {
        let cellar = Path::new(prefix).join("Cellar");
        if cellar.is_dir() {
            read_cellar(&cellar, &mut entries);
        }
        let caskroom = Path::new(prefix).join("Caskroom");
        if caskroom.is_dir() {
            read_caskroom(&caskroom, &mut entries);
        }
    }

    entries.sort_by(|a, b| {
        a.is_cask
            .cmp(&b.is_cask)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.version.cmp(&b.version))
    });
    entries.dedup_by(|a, b| a.is_cask == b.is_cask && a.name == b.name && a.version == b.version);
    entries
}

fn read_cellar(cellar: &Path, out: &mut Vec<BrewEntry>) {
    let Ok(formulae) = fs::read_dir(cellar) else {
        return;
    };
    for f_entry in formulae.flatten() {
        let f_path = f_entry.path();
        if !f_path.is_dir() {
            continue;
        }
        let name = f_entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        let Ok(versions) = fs::read_dir(&f_path) else {
            continue;
        };
        for v_entry in versions.flatten() {
            let v_path = v_entry.path();
            if !v_path.is_dir() {
                continue;
            }
            let version = v_entry.file_name().to_string_lossy().to_string();
            if version.starts_with('.') {
                continue;
            }
            let tap = read_brew_receipt_tap(&v_path.join("INSTALL_RECEIPT.json"));
            out.push(BrewEntry {
                name: name.clone(),
                version,
                is_cask: false,
                tap,
            });
        }
    }
}

fn read_caskroom(caskroom: &Path, out: &mut Vec<BrewEntry>) {
    let Ok(casks) = fs::read_dir(caskroom) else {
        return;
    };
    for c_entry in casks.flatten() {
        let c_path = c_entry.path();
        if !c_path.is_dir() {
            continue;
        }
        let name = c_entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        let Ok(children) = fs::read_dir(&c_path) else {
            continue;
        };
        let mut tap = String::new();
        let meta_dir = c_path.join(".metadata");
        if meta_dir.is_dir() {
            tap = detect_cask_tap(&meta_dir);
        }
        for v_entry in children.flatten() {
            let v_name = v_entry.file_name().to_string_lossy().to_string();
            if v_name.starts_with('.') {
                continue;
            }
            out.push(BrewEntry {
                name: name.clone(),
                version: v_name,
                is_cask: true,
                tap: tap.clone(),
            });
        }
    }
}

fn read_brew_receipt_tap(receipt_path: &Path) -> String {
    let Ok(raw) = fs::read_to_string(receipt_path) else {
        return String::new();
    };
    let Ok(val) = json::parse(&raw) else {
        return String::new();
    };
    val.get("source")
        .and_then(|s| s.get("tap"))
        .and_then(|t| t.as_str())
        .unwrap_or("")
        .to_string()
}

fn detect_cask_tap(meta_dir: &Path) -> String {
    // Caskroom/.metadata/<ver>/<ts>/Casks/<name>.rb or .json often names the tap,
    // or defaults to homebrew/cask if present in standard metadata structure.
    let mut stack: Vec<PathBuf> = vec![meta_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if let Ok(rd) = fs::read_dir(dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().and_then(|x| x.to_str()) == Some("json") {
                    if let Ok(raw) = fs::read_to_string(&p) {
                        if let Ok(val) = json::parse(&raw) {
                            if let Some(tap) = val.get("tap").and_then(|t| t.as_str()) {
                                return tap.to_string();
                            }
                        }
                    }
                }
            }
        }
    }
    "homebrew/cask".into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_darwin_model_privacy_safe() {
        assert_eq!(parse_darwin_model("MacBookPro18,2"), "macbook");
        assert_eq!(parse_darwin_model("MacMini9,1"), "mac-mini");
        assert_eq!(parse_darwin_model("MacStudio14,13"), "mac-studio");
        assert_eq!(parse_darwin_model("UnknownBox"), "mac");
    }

    #[test]
    fn test_os_projection_excludes_hostname_and_paths() {
        let info = HostInfo::detect();
        let js = info.to_json().to_string_compact();
        assert!(!js.contains("/Users/"));
        assert!(!js.contains("C:\\Users\\"));
        assert!(!info.machine_label.contains('.'));
    }
}
