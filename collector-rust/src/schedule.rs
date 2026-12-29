//! Native OS daily scheduling & headless refresh for PatchKeep Desktop.
//!
//! Installs a daily 03:17 local-time OS schedule that invokes this executable with
//! `--scheduled-refresh`:
//! - macOS: `~/Library/LaunchAgents/com.patkp.desktop.refresh.plist` (`launchctl bootout`/`bootstrap`)
//! - Linux: user `crontab` entry marked `# patkp-desktop:refresh` (exact trailing marker, outside CLI namespace)
//! - Windows: `schtasks /Create /SC DAILY /ST 03:17 /TN PatchKeep-Desktop-Refresh`
//!
//! Headless `--scheduled-refresh` coordinates with the GUI via an interprocess state lockfile
//! and per-source upload lockfiles, shares the per-source durable spool (`~/.patkp/spool/<id>.json`)
//! for exact-body replay, persists accepted progress BEFORE deleting spools,
//! revalidates membership & privacy policy before uploading, retires HTTP 400 spools,
//! carries accurate inventory counts, and logs counts-only lines to `~/.patkp/desktop-refresh.log` (0600).

use crate::extractor;
use crate::host;
use crate::json::{self, Json};
use crate::net::{self, ReportOutcome};
use crate::privacy::{self, ScanRequestItem};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const LAUNCHD_LABEL: &str = "com.patkp.desktop.refresh";
/// Dedicated Desktop cron marker outside the CLI `# patkp:<source>` namespace.
pub const CRON_MARKER: &str = "# patkp-desktop:refresh";
pub const WINDOWS_TASK_NAME: &str = "PatchKeep-Desktop-Refresh";

pub fn home_dir() -> Option<PathBuf> {
    std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
}

pub fn live_state_path() -> Option<PathBuf> {
    Some(home_dir()?.join(".patkp").join("collector-live-state.json"))
}

pub fn state_lock_path() -> Option<PathBuf> {
    Some(home_dir()?.join(".patkp").join("collector-live-state.lock"))
}

pub fn desktop_log_path() -> Option<PathBuf> {
    Some(home_dir()?.join(".patkp").join("desktop-refresh.log"))
}

fn safe_source_slug(source_id: &str) -> Option<String> {
    let safe_id: String = source_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    if safe_id.is_empty() {
        None
    } else {
        Some(safe_id)
    }
}

pub fn spool_file_path(source_id: &str) -> Option<PathBuf> {
    let home = home_dir()?;
    let safe_id = safe_source_slug(source_id)?;
    Some(home.join(".patkp").join("spool").join(format!("{}.json", safe_id)))
}

/// Per-source lockfile serializing sequence allocation, spool ownership, and uploads
/// between the Desktop GUI and `--scheduled-refresh`.
pub fn source_lock_path(source_id: &str) -> Option<PathBuf> {
    let home = home_dir()?;
    let safe_id = safe_source_slug(source_id)?;
    Some(home.join(".patkp").join("spool").join(format!("{}.lock", safe_id)))
}

/// Normalizes filesystem-backed scan targets (including `go-binary` and `docker-tar`
/// extractors) to absolute paths while preserving logical extractor identifiers
/// (Docker container/image refs, OCI/K8s descriptors, host/Homebrew). Used identically
/// by checkout and `tracked_match`.
pub fn normalize_target_path(stack: &str, raw: &str) -> String {
    if raw.is_empty() || stack == "sbom-mem" {
        return raw.to_string();
    }
    let fs_backed = !extractor::is_extractor_stack(stack) || stack == "go-binary" || stack == "docker-tar";
    if !fs_backed {
        return raw.to_string();
    }
    let p = PathBuf::from(raw);
    if let Ok(canon) = fs::canonicalize(&p) {
        return canon.display().to_string();
    }
    if p.is_absolute() {
        return raw.to_string();
    }
    std::env::current_dir()
        .map(|cwd| cwd.join(&p).display().to_string())
        .unwrap_or_else(|_| raw.to_string())
}

/// Cross-process OS-backed exclusive file lock (`std::fs::File::try_lock`).
/// Automatically released by the OS kernel on drop or process crash; never evicts a live holder
/// and never unlinks another process's lockfile.
pub struct StateLockGuard {
    _file: fs::File,
}

pub fn acquire_state_lock(lock_path: &Path, timeout: Duration) -> Result<StateLockGuard, String> {
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create lock dir: {}", e))?;
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .open(lock_path)
        .map_err(|e| format!("open lock file: {}", e))?;
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(StateLockGuard { _file: file }),
            Err(fs::TryLockError::WouldBlock) => {
                if std::time::Instant::now() >= deadline {
                    return Err("timed out waiting for live state lock".into());
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(fs::TryLockError::Error(e)) => return Err(format!("acquire OS file lock: {}", e)),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct PersistedSourceProgress {
    pub sequence: u64,
    pub accepted_sequence: u64,
    pub last_run_id: String,
    pub last_digest: String,
    pub last_sent_epoch: u64,
    pub ready_count: usize,
    pub waiting_count: usize,
    pub held_count: usize,
}

/// Reads the latest persisted progress (both allocated `sequence` and `accepted_sequence` + metadata)
/// for `source_id` under `lock_path` so the GUI never infers acceptance from spool absence.
pub fn read_persisted_progress_locked(
    state_path: &Path,
    lock_path: &Path,
    source_id: &str,
) -> Result<PersistedSourceProgress, String> {
    let _guard = acquire_state_lock(lock_path, Duration::from_secs(5))?;
    let Ok(raw) = fs::read_to_string(state_path) else {
        return Ok(PersistedSourceProgress::default());
    };
    let Ok(doc) = json::parse(&raw) else {
        return Ok(PersistedSourceProgress::default());
    };
    if let Some(subs) = doc.get("subscriptions").and_then(|v| v.as_arr()) {
        for sub in subs {
            if let Some(obj) = sub.as_obj() {
                if obj.get("source_id").and_then(|v| v.as_str()) == Some(source_id) {
                    return Ok(PersistedSourceProgress {
                        sequence: match obj.get("sequence") {
                            Some(Json::Num(n)) if *n >= 0.0 => *n as u64,
                            _ => 0,
                        },
                        accepted_sequence: match obj.get("accepted_sequence") {
                            Some(Json::Num(n)) if *n >= 0.0 => *n as u64,
                            _ => 0,
                        },
                        last_run_id: obj.get("last_run_id").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        last_digest: obj.get("last_digest").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        last_sent_epoch: match obj.get("last_sent_epoch") {
                            Some(Json::Num(n)) if *n >= 0.0 => *n as u64,
                            _ => 0,
                        },
                        ready_count: match obj.get("ready_count") {
                            Some(Json::Num(n)) if *n >= 0.0 => *n as usize,
                            _ => 0,
                        },
                        waiting_count: match obj.get("waiting_count") {
                            Some(Json::Num(n)) if *n >= 0.0 => *n as usize,
                            _ => 0,
                        },
                        held_count: match obj.get("held_count") {
                            Some(Json::Num(n)) if *n >= 0.0 => *n as usize,
                            _ => 0,
                        },
                    });
                }
            }
        }
    }
    Ok(PersistedSourceProgress::default())
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}

/// Returns the enclosing `.app` bundle path when `exe_path` has the standard
/// `<Bundle>.app/Contents/MacOS/<binary>` layout.
pub fn find_enclosing_macos_app_bundle(exe_path: &Path) -> Option<PathBuf> {
    let macos_dir = exe_path.parent()?;
    if macos_dir.file_name().and_then(|n| n.to_str()) != Some("MacOS") {
        return None;
    }
    let contents_dir = macos_dir.parent()?;
    if contents_dir.file_name().and_then(|n| n.to_str()) != Some("Contents") {
        return None;
    }
    let app_dir = contents_dir.parent()?;
    let name = app_dir.file_name().and_then(|n| n.to_str())?;
    if name.ends_with(".app") {
        Some(app_dir.to_path_buf())
    } else {
        None
    }
}

pub fn build_launchd_plist(exe_path: &Path, log_path: &Path) -> String {
    let exe = xml_escape(&exe_path.display().to_string());
    let log = xml_escape(&log_path.display().to_string());
    format!(
        concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
            "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
            "<plist version=\"1.0\">\n",
            "<dict>\n",
            "  <key>Label</key>\n",
            "  <string>{label}</string>\n",
            "  <key>AssociatedBundleIdentifiers</key>\n",
            "  <array>\n",
            "    <string>com.patkp.desktop</string>\n",
            "  </array>\n",
            "  <key>ProgramArguments</key>\n",
            "  <array>\n",
            "    <string>{exe}</string>\n",
            "    <string>--scheduled-refresh</string>\n",
            "  </array>\n",
            "  <key>EnvironmentVariables</key>\n",
            "  <dict>\n",
            "    <key>PATH</key>\n",
            "    <string>/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin</string>\n",
            "    <key>PATKP_SCHEDULE_KIND</key>\n",
            "    <string>desktop</string>\n",
            "  </dict>\n",
            "  <key>StartCalendarInterval</key>\n",
            "  <dict>\n",
            "    <key>Hour</key>\n",
            "    <integer>3</integer>\n",
            "    <key>Minute</key>\n",
            "    <integer>17</integer>\n",
            "  </dict>\n",
            "  <key>StandardOutPath</key>\n",
            "  <string>{log}</string>\n",
            "  <key>StandardErrorPath</key>\n",
            "  <string>{log}</string>\n",
            "</dict>\n",
            "</plist>\n"
        ),
        label = LAUNCHD_LABEL,
        exe = exe,
        log = log
    )
}

pub fn build_cron_line(exe_path: &Path, log_path: &Path) -> Result<String, String> {
    let exe = exe_path.display().to_string();
    let log = log_path.display().to_string();
    if exe.contains('\n') || exe.contains('\r') || log.contains('\n') || log.contains('\r') {
        return Err("path contains newline characters unsupported in crontab".into());
    }
    let esc_cron = |s: &str| shell_quote(s).replace('%', "\\%");
    Ok(format!(
        "17 3 * * * PATH=/usr/local/bin:/usr/bin:/bin; PATKP_SCHEDULE_KIND=desktop {} --scheduled-refresh >>{} 2>&1 {}",
        esc_cron(&exe),
        esc_cron(&log),
        CRON_MARKER
    ))
}

/// Distinguishes a confirmed absent crontab from transient/permission errors.
pub fn parse_crontab_list_output(code: Option<i32>, stdout: &[u8], stderr: &[u8]) -> Result<String, String> {
    if code == Some(0) {
        return std::str::from_utf8(stdout)
            .map(str::to_owned)
            .map_err(|_| "existing crontab is not UTF-8; refusing to overwrite it".into());
    }
    // A partial listing or additional diagnostics could indicate a failed read.
    if code == Some(1) && stdout.is_empty() {
        let msg = std::str::from_utf8(stderr).unwrap_or("").trim();
        let msg = msg.strip_prefix("crontab: ").unwrap_or(msg);
        if let Some(user) = msg.strip_prefix("no crontab for ") {
            if !user.is_empty() && user.bytes().all(|c| c.is_ascii_alphanumeric() || b"_.-$".contains(&c)) {
                return Ok(String::new());
            }
        }
    }
    Err("could not read existing crontab; refusing to overwrite unrelated jobs".into())
}

/// Replace the first active job with a separate trailing marker and drop duplicates.
/// Keep unrelated lines, including blank lines and their original line endings.
pub fn upsert_cron_line(existing: &str, marker: &str, line: &str) -> String {
    let mut out = String::new();
    let mut replaced = false;
    for raw in existing.split_inclusive('\n') {
        let trimmed = raw.trim();
        let owned = !trimmed.starts_with('#')
            && trimmed
                .strip_suffix(marker)
                .is_some_and(|cmd| cmd.ends_with([' ', '\t']));
        if !owned {
            out.push_str(raw);
        } else if !replaced {
            out.push_str(line);
            out.push('\n');
            replaced = true;
        }
    }
    if !replaced {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

pub fn build_windows_schtasks_args(exe_path: &Path) -> Result<Vec<String>, String> {
    let exe = exe_path.display().to_string();
    if exe.contains('"') || exe.contains('\n') || exe.contains('\r') {
        return Err("executable path contains unsupported characters for Task Scheduler".into());
    }
    Ok(vec![
        "/Create".into(),
        "/SC".into(),
        "DAILY".into(),
        "/ST".into(),
        "03:17".into(),
        "/TN".into(),
        WINDOWS_TASK_NAME.into(),
        "/TR".into(),
        format!("\"{}\" --scheduled-refresh", exe),
        "/F".into(),
    ])
}

/// Best-effort registers a signed `.app` bundle with macOS LaunchServices,
/// bounded to 3 seconds so a stalled `lsd` never blocks the Desktop UI thread.
#[cfg(target_os = "macos")]
fn register_macos_app_bundle_bounded(app_bundle: &Path) {
    let lsregister = Path::new("/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister");
    if !lsregister.is_file() {
        return;
    }
    let Ok(mut child) = Command::new(lsregister)
        .arg("-f")
        .arg(app_bundle)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return;
    };
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return;
            }
        }
    }
}

/// Collapses internal newlines/tabs/repeated whitespace into single spaces so
/// OS scheduler stderr never slices vertically in UI banners or status bars.
pub fn sanitize_schedule_error(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Verifies `launchctl print gui/<uid>/com.patkp.desktop.refresh` after
/// `launchctl bootstrap` exits 0, matching the CLI's honesty guard.
pub fn verify_launchctl_print_outcome(
    code: Option<i32>,
    stdout: &[u8],
    stderr: &[u8],
) -> Result<(), String> {
    if code == Some(0) {
        return Ok(());
    }
    let detail = sanitize_schedule_error(&String::from_utf8_lossy(stderr));
    let detail = if detail.is_empty() {
        sanitize_schedule_error(&String::from_utf8_lossy(stdout))
    } else {
        detail
    };
    Err(format!(
        "LaunchAgent not loaded after bootstrap (exit {}: {})",
        code.unwrap_or(1),
        if detail.is_empty() {
            "check System Settings -> Login Items"
        } else {
            &detail
        }
    ))
}

/// Installs the native OS daily schedule for the currently running PatchKeep Desktop binary.
pub fn install_daily_schedule() -> Result<String, String> {
    let raw_exe = std::env::current_exe().map_err(|e| format!("resolve executable path: {}", e))?;
    let exe = fs::canonicalize(&raw_exe).unwrap_or(raw_exe);
    let log = desktop_log_path().ok_or_else(|| "could not resolve home directory".to_string())?;
    if let Some(parent) = log.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create ~/.patkp dir: {}", e))?;
    }

    #[cfg(target_os = "macos")]
    {
        let home = home_dir().ok_or_else(|| "could not resolve HOME".to_string())?;
        let agents_dir = home.join("Library").join("LaunchAgents");
        fs::create_dir_all(&agents_dir)
            .map_err(|e| format!("create ~/Library/LaunchAgents: {}", e))?;
        let plist_path = agents_dir.join(format!("{}.plist", LAUNCHD_LABEL));
        let plist = build_launchd_plist(&exe, &log);
        net::write_restricted_file(&plist_path, plist.as_bytes())?;

        // Best-effort register enclosing PatchKeep.app with LaunchServices before bootstrap
        // so System Settings -> App Background Activity resolves the PatchKeep icon & name.
        if let Some(app_bundle) = find_enclosing_macos_app_bundle(&exe) {
            register_macos_app_bundle_bounded(&app_bundle);
        }

        let uid_out = Command::new("id")
            .arg("-u")
            .output()
            .map_err(|e| format!("resolve uid: {}", e))?;
        let uid = String::from_utf8_lossy(&uid_out.stdout).trim().to_string();
        if uid.is_empty() {
            return Err("could not resolve macOS gui domain uid".into());
        }
        let domain = format!("gui/{}", uid);
        let service_target = format!("{}/{}", domain, LAUNCHD_LABEL);
        let _ = Command::new("launchctl")
            .args(["bootout", &domain, &plist_path.display().to_string()])
            .output();
        let boot = Command::new("launchctl")
            .args(["bootstrap", &domain, &plist_path.display().to_string()])
            .output()
            .map_err(|e| format!("launchctl bootstrap failed: {}", sanitize_schedule_error(&e.to_string())))?;
        if !boot.status.success() {
            let stderr = sanitize_schedule_error(&String::from_utf8_lossy(&boot.stderr));
            return Err(format!(
                "launchctl bootstrap exited {} ({})",
                boot.status.code().unwrap_or(1),
                if stderr.is_empty() { "check System Settings -> Login Items" } else { &stderr }
            ));
        }
        // Verify the service is actually loaded in launchd before reporting daily active.
        let print_out = Command::new("launchctl")
            .args(["print", &service_target])
            .output()
            .map_err(|e| format!("launchctl print failed: {}", sanitize_schedule_error(&e.to_string())))?;
        verify_launchctl_print_outcome(
            print_out.status.code(),
            &print_out.stdout,
            &print_out.stderr,
        )?;
        return Ok("Daily automatic refresh active (macOS LaunchAgent, 03:17 local)".into());
    }

    #[cfg(target_os = "linux")]
    {
        let list_out = Command::new("crontab")
            .arg("-l")
            .output()
            .map_err(|e| format!("read existing crontab: {}", sanitize_schedule_error(&e.to_string())))?;
        let existing = parse_crontab_list_output(
            list_out.status.code(),
            &list_out.stdout,
            &list_out.stderr,
        )?;
        let line = build_cron_line(&exe, &log)?;
        let updated = upsert_cron_line(&existing, CRON_MARKER, &line);
        let mut child = Command::new("crontab")
            .arg("-")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| format!("launch crontab: {}", sanitize_schedule_error(&e.to_string())))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(updated.as_bytes())
                .map_err(|e| format!("write crontab: {}", sanitize_schedule_error(&e.to_string())))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| format!("crontab wait: {}", sanitize_schedule_error(&e.to_string())))?;
        if !out.status.success() {
            let stderr = sanitize_schedule_error(&String::from_utf8_lossy(&out.stderr));
            return Err(format!("crontab install failed: {}", stderr));
        }
        return Ok("Daily automatic refresh active (cron, 03:17 local)".into());
    }

    #[cfg(target_os = "windows")]
    {
        let args = build_windows_schtasks_args(&exe)?;
        let out = Command::new("schtasks")
            .args(&args)
            .output()
            .map_err(|e| format!("schtasks failed: {}", sanitize_schedule_error(&e.to_string())))?;
        if !out.status.success() {
            let stderr = sanitize_schedule_error(&String::from_utf8_lossy(&out.stderr));
            return Err(format!("Task Scheduler install failed: {}", stderr));
        }
        return Ok("Daily automatic refresh active (Windows Task Scheduler, 03:17 local)".into());
    }

    #[allow(unreachable_code)]
    Err("automatic scheduling is not supported on this OS".into())
}

fn append_log_line_to(log_path: Option<&Path>, line: &str) {
    let owned;
    let target = match log_path {
        Some(p) => p,
        None => match desktop_log_path() {
            Some(p) => {
                owned = p;
                owned.as_path()
            }
            None => return,
        },
    };
    if let Some(parent) = target.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    if let Ok(mut f) = opts.open(target) {
        let _ = writeln!(f, "{} {}", net::rfc3339_now_utc(), line);
    }
}

fn append_log_line(line: &str) {
    append_log_line_to(None, line);
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone)]
pub struct PendingSpool {
    pub run_id: String,
    pub sequence: u64,
    pub bodies: Vec<String>,
    pub digest: String,
    pub ready_count: usize,
    pub waiting_count: usize,
    pub held_count: usize,
}

fn read_spool(path: &Path) -> Option<PendingSpool> {
    let raw = fs::read_to_string(path).ok()?;
    let doc = json::parse(&raw).ok()?;
    let run_id = doc.get("run_id")?.as_str()?.to_string();
    let sequence = match doc.get("sequence") {
        Some(Json::Num(n)) if *n >= 1.0 => *n as u64,
        _ => return None,
    };
    let bodies: Vec<String> = doc
        .get("bodies")?
        .as_arr()?
        .iter()
        .filter_map(|v| v.as_str().map(String::from))
        .collect();
    if run_id.is_empty() || bodies.is_empty() {
        return None;
    }
    let digest = doc.get("digest").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let ready_count = match doc.get("ready_count") {
        Some(Json::Num(n)) if *n >= 0.0 => *n as usize,
        _ => 0,
    };
    let waiting_count = match doc.get("waiting_count") {
        Some(Json::Num(n)) if *n >= 0.0 => *n as usize,
        _ => 0,
    };
    let held_count = match doc.get("held_count") {
        Some(Json::Num(n)) if *n >= 0.0 => *n as usize,
        _ => 0,
    };
    Some(PendingSpool {
        run_id,
        sequence,
        bodies,
        digest,
        ready_count,
        waiting_count,
        held_count,
    })
}

fn write_spool(path: &Path, spool: &PendingSpool) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create spool dir: {}", e))?;
    }
    let doc = json::obj_from([
        ("run_id", Json::Str(spool.run_id.clone())),
        ("sequence", Json::Num(spool.sequence as f64)),
        ("bodies", Json::Arr(spool.bodies.iter().cloned().map(Json::Str).collect())),
        ("digest", Json::Str(spool.digest.clone())),
        ("ready_count", Json::Num(spool.ready_count as f64)),
        ("waiting_count", Json::Num(spool.waiting_count as f64)),
        ("held_count", Json::Num(spool.held_count as f64)),
    ]);
    net::write_restricted_file(path, doc.to_string_compact().as_bytes())
}

#[derive(Debug, Clone)]
pub struct SourceProgressUpdate {
    pub source_id: String,
    pub sequence: u64,
    pub accepted: bool,
    pub last_run_id: Option<String>,
    pub last_digest: Option<String>,
    pub last_sent_epoch: Option<u64>,
    pub ready_count: Option<usize>,
    pub waiting_count: Option<usize>,
    pub held_count: Option<usize>,
}

/// Reloads `state_path` under `lock_path` and merges ONLY per-source upload progress
/// (`sequence`, `last_run_id`, `last_digest`, `last_sent_epoch`, and inventory counts)
/// for sources still present on disk, preserving any concurrent GUI policy/subscription changes.
pub fn merge_source_updates_locked(
    state_path: &Path,
    lock_path: &Path,
    updates: &[SourceProgressUpdate],
) -> Result<(), String> {
    if updates.is_empty() {
        return Ok(());
    }
    let _guard = acquire_state_lock(lock_path, Duration::from_secs(10))?;
    let raw = fs::read_to_string(state_path).map_err(|e| format!("reload live state: {}", e))?;
    let mut doc = json::parse(&raw).map_err(|e| format!("parse reloaded live state: {}", e))?;
    let mut by_id: BTreeMap<&str, &SourceProgressUpdate> = BTreeMap::new();
    for u in updates {
        by_id.insert(u.source_id.as_str(), u);
    }
    if let Json::Obj(ref mut root_obj) = doc {
        if let Some(Json::Arr(ref mut subs)) = root_obj.get_mut("subscriptions") {
            for sub in subs.iter_mut() {
                let Json::Obj(ref mut obj) = sub else { continue };
                let sid = obj.get("source_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                if let Some(upd) = by_id.get(sid.as_str()) {
                    let cur_seq = match obj.get("sequence") {
                        Some(Json::Num(n)) if *n >= 0.0 => *n as u64,
                        _ => 0,
                    };
                    if upd.sequence >= cur_seq {
                        obj.insert("sequence".into(), Json::Num(upd.sequence as f64));
                        if upd.accepted {
                            let cur_acc = match obj.get("accepted_sequence") {
                                Some(Json::Num(n)) if *n >= 0.0 => *n as u64,
                                _ => 0,
                            };
                            if upd.sequence >= cur_acc {
                                obj.insert("accepted_sequence".into(), Json::Num(upd.sequence as f64));
                            }
                        }
                        if let Some(ref rid) = upd.last_run_id {
                            obj.insert("last_run_id".into(), Json::Str(rid.clone()));
                        }
                        if let Some(ref dig) = upd.last_digest {
                            obj.insert("last_digest".into(), Json::Str(dig.clone()));
                        }
                        if let Some(ts) = upd.last_sent_epoch {
                            obj.insert("last_sent_epoch".into(), Json::Num(ts as f64));
                        }
                        if let Some(rc) = upd.ready_count {
                            obj.insert("ready_count".into(), Json::Num(rc as f64));
                        }
                        if let Some(wc) = upd.waiting_count {
                            obj.insert("waiting_count".into(), Json::Num(wc as f64));
                        }
                        if let Some(hc) = upd.held_count {
                            obj.insert("held_count".into(), Json::Num(hc as f64));
                        }
                    }
                }
            }
        }
    }
    net::write_restricted_file(state_path, doc.to_string_pretty().as_bytes())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PolicySnapshot {
    patterns: Vec<String>,
    decisions: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
struct LiveSourceConfig {
    report_token: String,
    inbound_url: String,
    sequence: u64,
    items: Vec<ScanRequestItem>,
    policy: PolicySnapshot,
}

fn load_source_config_locked(
    state_path: &Path,
    lock_path: &Path,
    source_id: &str,
) -> Result<Option<LiveSourceConfig>, String> {
    let _guard = acquire_state_lock(lock_path, Duration::from_secs(10))?;
    let raw = fs::read_to_string(state_path).map_err(|e| format!("read live state: {}", e))?;
    let doc = json::parse(&raw).map_err(|e| format!("parse live state: {}", e))?;
    let patterns: Vec<String> = doc
        .get("private_patterns")
        .and_then(|v| v.as_arr())
        .map(|arr| arr.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let mut decisions: BTreeMap<String, String> = BTreeMap::new();
    if let Some(obj) = doc.get("decisions").and_then(|v| v.as_obj()) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                decisions.insert(k.clone(), s.to_string());
            }
        }
    }
    let policy = PolicySnapshot { patterns, decisions };
    if let Some(subs) = doc.get("subscriptions").and_then(|v| v.as_arr()) {
        for sub in subs {
            let Some(obj) = sub.as_obj() else { continue };
            if obj.get("source_id").and_then(|v| v.as_str()) != Some(source_id) {
                continue;
            }
            let cadence = obj.get("cadence").and_then(|v| v.as_str()).unwrap_or("one-time");
            if cadence == "one-time" || cadence == "manual" {
                return Ok(None);
            }
            let Some(report_token) = obj.get("report_token").and_then(|v| v.as_str()).map(String::from) else {
                return Ok(None);
            };
            let Some(inbound_url) = obj.get("inbound_url").and_then(|v| v.as_str()).map(String::from) else {
                return Ok(None);
            };
            let sequence = match obj.get("sequence") {
                Some(Json::Num(n)) if *n >= 0.0 => *n as u64,
                _ => 0,
            };
            let items: Vec<ScanRequestItem> = obj
                .get("items")
                .and_then(|v| v.as_arr())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|it| {
                            let m = it.as_obj()?;
                            Some(ScanRequestItem {
                                id: m.get("id")?.as_str()?.to_string(),
                                stack: m.get("stack")?.as_str()?.to_string(),
                                path: m.get("path")?.as_str()?.to_string(),
                                name: m.get("name")?.as_str()?.to_string(),
                                covers: m
                                    .get("covers")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("requirement")
                                    .to_string(),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            if items.is_empty() {
                return Ok(None);
            }
            return Ok(Some(LiveSourceConfig {
                report_token,
                inbound_url,
                sequence,
                items,
                policy,
            }));
        }
    }
    Ok(None)
}

/// Applies the upload outcome for one source: persists progress BEFORE deleting the spool,
/// retires HTTP 400 validation-rejected spools, and retains transient spools for replay.
pub fn finalize_source_outcome(
    state_path: &Path,
    lock_path: &Path,
    spool_path: Option<&Path>,
    source_id: &str,
    pending: &PendingSpool,
    outcome: &Result<ReportOutcome, String>,
    log_path: Option<&Path>,
) -> Result<bool, String> {
    match outcome {
        Ok(ReportOutcome::Accepted) => {
            let upd = SourceProgressUpdate {
                source_id: source_id.to_string(),
                sequence: pending.sequence,
                accepted: true,
                last_run_id: Some(pending.run_id.clone()),
                last_digest: Some(pending.digest.clone()),
                last_sent_epoch: Some(now_epoch()),
                ready_count: Some(pending.ready_count),
                waiting_count: Some(pending.waiting_count),
                held_count: Some(pending.held_count),
            };
            // Persist accepted progress durably BEFORE removing the spool.
            merge_source_updates_locked(state_path, lock_path, &[upd])?;
            if let Some(sp) = spool_path {
                let _ = fs::remove_file(sp);
            }
            append_log_line_to(
                log_path,
                &format!(
                    "desktop-refresh: source={} accepted rows={} waiting={} omitted={}",
                    privacy::safe_log_source(source_id),
                    pending.ready_count,
                    pending.waiting_count,
                    pending.held_count
                ),
            );
            Ok(true)
        }
        Ok(ReportOutcome::Conflict) => {
            // & Advance sequence floor durably before retiring stale 409 spool.
            let upd = SourceProgressUpdate {
                source_id: source_id.to_string(),
                sequence: pending.sequence,
                accepted: false,
                last_run_id: None,
                last_digest: None,
                last_sent_epoch: None,
                ready_count: None,
                waiting_count: None,
                held_count: None,
            };
            merge_source_updates_locked(state_path, lock_path, &[upd])?;
            if let Some(sp) = spool_path {
                let _ = fs::remove_file(sp);
            }
            append_log_line_to(
                log_path,
                &format!(
                    "desktop-refresh: source={} conflict_409_sequence_advanced",
                    privacy::safe_log_source(source_id)
                ),
            );
            Ok(false)
        }
        Ok(ReportOutcome::BadRequest(code)) => {
            // Retire permanently rejected spool so fixing the manifest recovers next run.
            if let Some(sp) = spool_path {
                let _ = fs::remove_file(sp);
            }
            append_log_line_to(
                log_path,
                &format!(
                    "desktop-refresh: source={} upload_rejected_http={} spool_cleared=true",
                    privacy::safe_log_source(source_id),
                    code
                ),
            );
            Ok(false)
        }
        Ok(other) => {
            // Retain spool for exact-body replay on transient/uncertain outcomes.
            append_log_line_to(
                log_path,
                &format!(
                    "desktop-refresh: source={} upload_outcome={:?} spooled=true",
                    privacy::safe_log_source(source_id),
                    other
                ),
            );
            Ok(false)
        }
        Err(_) => {
            append_log_line_to(
                log_path,
                &format!(
                    "desktop-refresh: source={} upload_network_error spooled=true",
                    privacy::safe_log_source(source_id)
                ),
            );
            Ok(false)
        }
    }
}

/// Headless `--scheduled-refresh` runner.
pub fn run_scheduled_refresh() -> Result<(), String> {
    let state_path =
        live_state_path().ok_or_else(|| "could not resolve ~/.patkp/collector-live-state.json".to_string())?;
    let lock_path =
        state_lock_path().ok_or_else(|| "could not resolve ~/.patkp/collector-live-state.lock".to_string())?;
    if !state_path.exists() {
        append_log_line("desktop-refresh: no live state file; nothing to refresh");
        return Err("live state file missing (~/.patkp/collector-live-state.json)".into());
    }

    // Read only the candidate source IDs up front; each source reloads fresh config/policy right before scanning.
    let (candidate_ids, mut skipped) = {
        let _guard = acquire_state_lock(&lock_path, Duration::from_secs(10))?;
        let raw = fs::read_to_string(&state_path).map_err(|e| format!("read live state: {}", e))?;
        let doc = json::parse(&raw).map_err(|e| format!("parse live state: {}", e))?;
        let mut ids = Vec::new();
        let mut sk = 0usize;
        if let Some(subs) = doc.get("subscriptions").and_then(|v| v.as_arr()) {
            for sub in subs {
                let Some(obj) = sub.as_obj() else { continue };
                let cadence = obj.get("cadence").and_then(|v| v.as_str()).unwrap_or("one-time");
                let sid = obj.get("source_id").and_then(|v| v.as_str()).unwrap_or("");
                if cadence == "one-time" || cadence == "manual" || sid.is_empty() {
                    sk += 1;
                    continue;
                }
                ids.push(sid.to_string());
            }
        }
        (ids, sk)
    };

    let host_info = host::HostInfo::detect();
    let blobs: BTreeMap<String, String> = BTreeMap::new();
    let mut accepted = 0usize;
    let mut failed = 0usize;

    for sid in candidate_ids {
        let Some(spool_path) = spool_file_path(&sid) else {
            failed += 1;
            continue;
        };
        let Some(src_lock_path) = source_lock_path(&sid) else {
            failed += 1;
            continue;
        };
        // Serialize per-source sequence allocation, spool ownership, and upload across processes.
        let Ok(_src_guard) = acquire_state_lock(&src_lock_path, Duration::from_secs(30)) else {
            failed += 1;
            append_log_line(&format!(
                "desktop-refresh: source={} busy_lock_timeout",
                privacy::safe_log_source(&sid)
            ));
            continue;
        };

        // Reload current membership, cadence, sequence, and privacy policy immediately before scan.
        let cfg = match load_source_config_locked(&state_path, &lock_path, &sid) {
            Ok(Some(c)) => c,
            Ok(None) => {
                skipped += 1;
                continue;
            }
            Err(e) => {
                failed += 1;
                append_log_line(&format!(
                    "desktop-refresh: source={} config_reload_failed ({})",
                    privacy::safe_log_source(&sid),
                    e
                ));
                continue;
            }
        };

        // Replay any pending per-source spool before creating a new run.
        let pending: PendingSpool = if let Some(existing) = read_spool(&spool_path) {
            existing
        } else {
            let mut fresh_extracts = BTreeMap::new();
            let mut seen_ids = BTreeSet::new();
            for it in &cfg.items {
                if seen_ids.insert(it.id.clone()) && extractor::is_extractor_stack(&it.stack) {
                    fresh_extracts.insert(it.id.clone(), extractor::extract_stack(&it.stack, &it.path));
                }
            }
            let scan = privacy::scan_items_with_cache(
                &cfg.items,
                &host_info,
                &cfg.policy.patterns,
                &cfg.policy.decisions,
                &blobs,
                &fresh_extracts,
            );
            if !scan.errors.is_empty() {
                failed += 1;
                append_log_line(&format!(
                    "desktop-refresh: source={} extract_failed errors={}",
                    privacy::safe_log_source(&sid),
                    scan.errors.len()
                ));
                continue;
            }
            // Revalidate membership, cadence, and privacy policy after extraction before spooling/sending.
            match load_source_config_locked(&state_path, &lock_path, &sid) {
                Ok(Some(fresh_cfg)) if fresh_cfg.policy == cfg.policy => {
                    let seq = fresh_cfg.sequence.max(cfg.sequence) + 1;
                    let run_id = net::new_uuid_v4();
                    let collected_at = net::rfc3339_now_utc();
                    let bodies = match net::build_report_chunks(&run_id, seq, &collected_at, &scan) {
                        Ok(b) => b,
                        Err(_) => {
                            failed += 1;
                            continue;
                        }
                    };
                    let p = PendingSpool {
                        run_id,
                        sequence: seq,
                        bodies,
                        digest: scan.content_digest.clone(),
                        ready_count: scan.ready.len(),
                        waiting_count: scan.waiting.len(),
                        held_count: scan.held.iter().filter(|h| h.decision != "track").count(),
                    };
                    if let Err(e) = write_spool(&spool_path, &p) {
                        failed += 1;
                        append_log_line(&format!(
                            "desktop-refresh: source={} spool_write_failed ({})",
                            privacy::safe_log_source(&sid),
                            e
                        ));
                        continue;
                    }
                    p
                }
                Ok(_) => {
                    skipped += 1;
                    append_log_line(&format!(
                        "desktop-refresh: source={} deferred_policy_or_membership_changed",
                        privacy::safe_log_source(&sid)
                    ));
                    continue;
                }
                Err(e) => {
                    failed += 1;
                    append_log_line(&format!(
                        "desktop-refresh: source={} policy_revalidate_failed ({})",
                        privacy::safe_log_source(&sid),
                        e
                    ));
                    continue;
                }
            }
        };

        let outcome = net::post_report_chunks_with_schedule(
            &cfg.inbound_url,
            &cfg.report_token,
            &pending.bodies,
            "desktop",
        );
        match finalize_source_outcome(
            &state_path,
            &lock_path,
            Some(&spool_path),
            &sid,
            &pending,
            &outcome,
            None,
        ) {
            Ok(true) => accepted += 1,
            Ok(false) => failed += 1,
            Err(e) => {
                failed += 1;
                append_log_line(&format!(
                    "desktop-refresh: source={} persist_failed ({}) spool_retained=true",
                    privacy::safe_log_source(&sid),
                    e
                ));
            }
        }
    }

    append_log_line(&format!(
        "desktop-refresh: done accepted={} failed={} skipped={}",
        accepted, failed, skipped
    ));
    if failed > 0 && accepted == 0 {
        return Err(format!("{} scheduled refresh source(s) failed", failed));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launchd_plist_contains_scheduled_refresh_and_env() {
        let xml = build_launchd_plist(
            Path::new("/Applications/PatchKeep.app/Contents/MacOS/PatchKeep"),
            Path::new("/Users/dev/.patkp/desktop-refresh.log"),
        );
        assert!(xml.contains("<string>com.patkp.desktop.refresh</string>"));
        assert!(xml.contains("<key>AssociatedBundleIdentifiers</key>"));
        assert!(xml.contains("<string>com.patkp.desktop</string>"));
        assert!(xml.contains("<string>--scheduled-refresh</string>"));
        assert!(xml.contains("<key>PATKP_SCHEDULE_KIND</key>"));
        assert!(xml.contains("<string>desktop</string>"));
        assert!(xml.contains("<integer>3</integer>"));
        assert!(xml.contains("<integer>17</integer>"));
    }

    #[test]
    fn detects_enclosing_macos_app_bundle() {
        let p = Path::new("/Applications/PatchKeep.app/Contents/MacOS/PatchKeep");
        assert_eq!(
            find_enclosing_macos_app_bundle(p),
            Some(PathBuf::from("/Applications/PatchKeep.app"))
        );
        assert_eq!(find_enclosing_macos_app_bundle(Path::new("/usr/local/bin/patkp")), None);
    }

    #[test]
    fn sanitize_schedule_error_collapses_newlines_and_whitespace() {
        let raw = "Bootstrap failed: 5: Input/output error\nTry re-running the command as root\r\n  for richer errors.\t\n";
        let clean = sanitize_schedule_error(raw);
        assert!(!clean.contains('\n') && !clean.contains('\r'));
        assert_eq!(
            clean,
            "Bootstrap failed: 5: Input/output error Try re-running the command as root for richer errors."
        );
    }

    #[test]
    fn verify_launchctl_print_outcome_enforces_loaded_service_and_sanitizes() {
        assert!(verify_launchctl_print_outcome(Some(0), b"gui/501/com.patkp.desktop.refresh = {\n}", b"").is_ok());
        let err = verify_launchctl_print_outcome(
            Some(113),
            b"",
            b"Could not find service \"com.patkp.desktop.refresh\"\nin domain for user gui: 501\n",
        )
        .unwrap_err();
        assert!(!err.contains('\n'), "error must be single-line: {}", err);
        assert!(err.contains("exit 113"), "error missing exit code: {}", err);
        assert!(err.contains("Could not find service"), "error missing detail: {}", err);

        let fallback = verify_launchctl_print_outcome(Some(1), b"", b"   \n").unwrap_err();
        assert!(fallback.contains("Login Items"), "fallback hint missing: {}", fallback);
    }

    #[test]
    fn cron_upsert_preserves_cli_desktop_prefixed_jobs_and_validates_paths() {
        let existing = concat!(
            "0 * * * * /usr/bin/true\n",
            "17 3 * * * /home/dev/.patkp/bin/patkp collect --scheduled # patkp:desktop-api-12345678\n",
            "17 3 * * * /old --scheduled-refresh # patkp-desktop:refresh\n"
        );
        let line = build_cron_line(
            Path::new("/home/dev/.patkp/PatchKeep"),
            Path::new("/home/dev/.patkp/desktop-refresh.log"),
        )
        .unwrap();
        let updated = upsert_cron_line(existing, CRON_MARKER, &line);
        assert_eq!(updated.matches(CRON_MARKER).count(), 1);
        assert!(updated.contains("# patkp:desktop-api-12345678"));
        assert!(updated.contains("0 * * * * /usr/bin/true"));
        assert!(updated.contains("PATKP_SCHEDULE_KIND=desktop"));
        assert!(build_cron_line(Path::new("/bad\npath"), Path::new("/tmp/a.log")).is_err());
        let pct_line = build_cron_line(Path::new("/home/100%/PatchKeep"), Path::new("/tmp/a.log")).unwrap();
        assert!(pct_line.contains("100\\%"));
    }

    #[test]
    fn cron_upsert_preserves_unrelated_bytes_and_collapses_only_active_jobs() {
        let prior = concat!(
            "0 6 * * * echo item# patkp-desktop:refresh\r\n\r\n",
            "  # 17 3 * * * disabled # patkp-desktop:refresh\n",
        );
        let line = "17 3 * * * new # patkp-desktop:refresh";
        let existing = format!("{prior}17 3 * * * old\t{CRON_MARKER} \n{line}\n# end");
        let updated = upsert_cron_line(&existing, CRON_MARKER, line);
        assert_eq!(updated, format!("{prior}{line}\n# end"));
        assert_eq!(upsert_cron_line(&updated, CRON_MARKER, line), updated);
        assert_eq!(upsert_cron_line("# end", CRON_MARKER, line), format!("# end\n{line}\n"));
    }

    #[test]
    fn crontab_list_parser_refuses_transient_errors_and_allows_absent() {
        let absent = b"no crontab for dev\n";
        assert_eq!(parse_crontab_list_output(Some(1), b"", absent).unwrap(), "");
        assert!(parse_crontab_list_output(Some(1), b"partial", absent).is_err());
        assert!(parse_crontab_list_output(Some(2), b"", absent).is_err());
        assert!(parse_crontab_list_output(Some(1), b"", b"permission denied\nno crontab for dev\n").is_err());
        assert!(parse_crontab_list_output(Some(0), b"# \xff\n", b"").is_err());
        assert_eq!(parse_crontab_list_output(Some(0), b"# keep\n", b"warning").unwrap(), "# keep\n");
    }

    #[test]
    fn windows_schtasks_args_validates_and_builds_daily_task() {
        let args = build_windows_schtasks_args(Path::new(r"C:\Program Files\PatchKeep\PatchKeep.exe")).unwrap();
        assert!(args.contains(&"DAILY".to_string()));
        assert!(args.contains(&"03:17".to_string()));
        assert!(args.contains(&WINDOWS_TASK_NAME.to_string()));
        assert!(args.iter().any(|a| a.contains("--scheduled-refresh")));
        assert!(build_windows_schtasks_args(Path::new("bad\"path")).is_err());
    }

    #[test]
    fn normalize_target_path_resolves_go_binary_and_docker_tar_but_preserves_logical_refs() {
        // Filesystem-backed extractor stacks (go-binary, docker-tar) resolve to absolute paths,
        // while logical refs (docker-image, k8s-workload, oci-image) stay verbatim.
        assert_eq!(normalize_target_path("docker-image", "alpine:3.22"), "alpine:3.22");
        assert_eq!(normalize_target_path("k8s-workload", "ctx|ns|deploy/api"), "ctx|ns|deploy/api");
        assert_eq!(normalize_target_path("oci-image", "ghcr.io/org/app:v1"), "ghcr.io/org/app:v1");
        let go_bin = normalize_target_path("go-binary", "./build/service");
        assert!(Path::new(&go_bin).is_absolute(), "go-binary should be absolute: {}", go_bin);
        let dtar = normalize_target_path("docker-tar", "./images/app.tar");
        assert!(Path::new(&dtar).is_absolute(), "docker-tar should be absolute: {}", dtar);
    }

    #[test]
    fn merge_and_finalize_preserve_counts_retire_400_and_retain_spool_on_state_error() {
        let tmp = std::env::temp_dir().join(format!("pk-sched-replay-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let state_path = tmp.join("state.json");
        let lock_path = tmp.join("state.lock");
        let spool_path = tmp.join("src-1.json");
        let initial = json::obj_from([
            ("schema", Json::Str("patchkeep.checkout.prototype.v1".into())),
            ("private_patterns", Json::Arr(vec![Json::Str("corp/*".into())])),
            (
                "subscriptions",
                Json::Arr(vec![json::obj_from([
                    ("source_id", Json::Str("src-1".into())),
                    ("cadence", Json::Str("daily".into())),
                    ("sequence", Json::Num(2.0)),
                    ("ready_count", Json::Num(1.0)),
                    ("waiting_count", Json::Num(0.0)),
                    ("held_count", Json::Num(0.0)),
                ])]),
            ),
        ]);
        net::write_restricted_file(&state_path, initial.to_string_pretty().as_bytes()).unwrap();

        let sp = PendingSpool {
            run_id: "00000000-0000-4000-8000-000000000001".into(),
            sequence: 3,
            bodies: vec!["{\"chunk\":1}".into()],
            digest: "sha256:abc".into(),
            ready_count: 14,
            waiting_count: 3,
            held_count: 2,
        };
        write_spool(&spool_path, &sp).unwrap();

        let log_path = tmp.join("test-refresh.log");
        // BadRequest(400) clears the rejected spool so next run can recover (temp log only).
        let ok = finalize_source_outcome(
            &state_path,
            &lock_path,
            Some(&spool_path),
            "src-1",
            &sp,
            &Ok(ReportOutcome::BadRequest(400)),
            Some(&log_path),
        )
        .unwrap();
        assert!(!ok);
        assert!(!spool_path.exists(), "HTTP 400 must retire rejected spool");

        // If state write fails (missing state file), accepted spool is RETAINED.
        write_spool(&spool_path, &sp).unwrap();
        let missing_state = tmp.join("nonexistent-state.json");
        let err = finalize_source_outcome(
            &missing_state,
            &lock_path,
            Some(&spool_path),
            "src-1",
            &sp,
            &Ok(ReportOutcome::Accepted),
            Some(&log_path),
        );
        assert!(err.is_err());
        assert!(spool_path.exists(), "Accepted spool must remain if state persistence fails");

        // Successful Accepted persists sequence + accepted_sequence + counts AND deletes spool.
        let ok2 = finalize_source_outcome(
            &state_path,
            &lock_path,
            Some(&spool_path),
            "src-1",
            &sp,
            &Ok(ReportOutcome::Accepted),
            Some(&log_path),
        )
        .unwrap();
        assert!(ok2);
        assert!(!spool_path.exists(), "Spool should be removed after durable state persist");
        let after = json::parse(&fs::read_to_string(&state_path).unwrap()).unwrap();
        let sub = &after.get("subscriptions").unwrap().as_arr().unwrap()[0];
        assert_eq!(match sub.get("sequence") { Some(Json::Num(n)) => *n as u64, _ => 0 }, 3);
        assert_eq!(match sub.get("accepted_sequence") { Some(Json::Num(n)) => *n as u64, _ => 0 }, 3);
        assert_eq!(match sub.get("ready_count") { Some(Json::Num(n)) => *n as usize, _ => 0 }, 14);
        assert_eq!(match sub.get("waiting_count") { Some(Json::Num(n)) => *n as usize, _ => 0 }, 3);
        assert_eq!(match sub.get("held_count") { Some(Json::Num(n)) => *n as usize, _ => 0 }, 2);

        // & OS-backed exclusive file lock fails closed while held, handles empty files,
        // and immediately becomes available when the guard drops.
        let held = acquire_state_lock(&lock_path, Duration::from_millis(50)).unwrap();
        let lock_err = acquire_state_lock(&lock_path, Duration::from_millis(60));
        assert!(lock_err.is_err(), "Contended OS file lock must fail closed (/)");
        drop(held);
        let reacquired = acquire_state_lock(&lock_path, Duration::from_millis(50));
        assert!(reacquired.is_ok(), "OS file lock must be acquirable immediately after drop");
        drop(reacquired);
        let _ = fs::remove_dir_all(&tmp);
    }
}
