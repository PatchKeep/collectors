#![allow(dead_code)]
//! Live HTTPS client for PatchKeep (pairing, POST /v1/reports, claim-check & summary).
//!
//! Uses system `curl` with `--config -` (stdin) so bearer tokens are NEVER passed in
//! process argv and zero external HTTP/TLS crates are added.

use crate::json::{self, Json};
use crate::privacy::ScanResult;
use crate::sha256;
use std::collections::BTreeMap;
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub struct PairInit {
    pub pair_id: String,
    pub user_code: String,
    pub poll_secret: String,
    pub verify_url: String,
}

#[derive(Debug, Clone)]
pub struct PairBundle {
    pub mode: String, // "source" | "project"
    pub project_id: String,
    pub project_name: String,
    pub source_id: String,
    pub source_name: String,
    pub inbound_url: String,
    pub token: String, // Report token (source) or cli_token (project)
    pub summary_token: Option<String>,
    pub summary_status: String,
    pub alert_url: String,
}

#[derive(Debug, Clone)]
pub enum PairPollOutcome {
    Pending,
    Denied,
    Expired(String),
    Approved(PairBundle),
}

#[derive(Debug, Clone)]
pub struct CreatedSource {
    pub source_id: String,
    pub report_token: String,
    pub inbound_url: String,
}

#[derive(Debug, Clone)]
pub enum ReportOutcome {
    Accepted,       // 204
    Conflict,       // 409
    Unauthorized,   // 401
    Transient(u16), // 408 / 429 / 5xx (retain spool & retry)
    Unconfirmed(u16), // retain without a timed retry
    BadRequest(u16),
}

#[derive(Debug, Clone)]
pub struct LiveSummaryCounts {
    pub urgent: usize,
    pub exploited: usize,
    pub malware: usize,
    pub open: usize,
    pub unverified: usize,
    pub waiting: usize,
}

#[derive(Debug, Clone)]
pub struct LiveClaimStatus {
    pub state: String, // "pending" | "ready" | "partial" | "failed" | "superseded"
    pub retry_after_seconds: u64,
    pub feeds_healthy: bool,
    pub partial_gap: bool,
    pub waiting_groups: usize,
    pub counts: Option<LiveSummaryCounts>,
    pub console_url: String,
}

#[derive(Debug, Clone)]
pub enum ClaimOutcome {
    Ok(LiveClaimStatus),
    NotFound,
    Unauthorized,
    RateLimited(u64),
}

#[derive(Debug, Clone)]
pub struct LiveSourceSummary {
    pub source_id: String,
    pub state: String,
    pub sequence: u64,
    pub counts: Option<LiveSummaryCounts>,
    pub feeds_healthy: bool,
    pub partial_gap: bool,
    pub console_url: String,
}

#[derive(Debug, Clone)]
pub enum SummaryOutcome {
    Ok {
        retry_after_seconds: u64,
        sources: Vec<LiveSourceSummary>,
    },
    Unauthorized,
    RateLimited(u64),
}

/// Generates a random RFC 4122 UUIDv4 string using OS entropy (`/dev/urandom` on Unix).
pub fn new_uuid_v4() -> String {
    let mut b = [0u8; 16];
    let mut got_entropy = false;
    #[cfg(unix)]
    {
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            use std::io::Read;
            if f.read_exact(&mut b).is_ok() {
                got_entropy = true;
            }
        }
    }
    if !got_entropy {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let h = sha256::sha256_hex(format!("pk-uuid:{}:{}", nanos, std::process::id()).as_bytes());
        for i in 0..16 {
            b[i] = u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap_or(0);
        }
    }
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

pub fn rfc3339_now_utc() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let hh = tod / 3600;
    let mm = (tod % 3600) / 60;
    let ss = tod % 60;
    // Howard Hinnant civil_from_days
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = if m <= 2 { y + 1 } else { y };
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", yr, m, d, hh, mm, ss)
}

fn curl_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Atomically creates a sensitive file with mode `0600` (on Unix) *before*
/// writing any bytes, failing closed on permission errors.
pub fn write_restricted_file(path: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("create dir: {}", e))?;
    }
    let tmp = path.with_extension(format!("tmp-{}", new_uuid_v4()));
    write_restricted_new(&tmp, bytes)?;
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("rename restricted file: {}", e));
    }
    Ok(())
}

fn write_restricted_new(path: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
    use std::fs::OpenOptions;
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| format!("create restricted file: {}", e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod 0600 failed: {}", e))?;
    }
    f.write_all(bytes)
        .map_err(|e| format!("write restricted file: {}", e))?;
    f.sync_all()
        .map_err(|e| format!("sync restricted file: {}", e))?;
    Ok(())
}

// -q must be first. A user curl configuration can trace headers and bodies
// or enable redirects. Keep key logging and URL globbing off as well.
fn curl_command() -> Command {
    let mut cmd = Command::new("curl");
    cmd.args(["-q", "--proto", "=https", "--globoff", "--config", "-"])
        .env_remove("SSLKEYLOGFILE");
    cmd
}

/// Executes an HTTPS request via system curl (all sensitive headers
/// passed on stdin, never in argv) and returns `(http_status, response_body)`.
fn http_request(
    method: &str,
    url: &str,
    bearer: Option<&str>,
    body: Option<&str>,
) -> Result<(u16, String), String> {
    http_request_with_schedule(method, url, bearer, body, None)
}

fn request_config(
    method: &str,
    url: &str,
    bearer: Option<&str>,
    body: Option<&str>,
    schedule_kind: Option<&str>,
) -> Result<String, String> {
    // curl's config parser unescapes CR and LF in quoted header values.
    let authority = url.strip_prefix("https://").and_then(|s| s.split('/').next());
    if body.is_some_and(|b| b.contains('\0'))
        || !matches!(authority, Some(host) if !host.is_empty() && !host.contains('@'))
        || url.contains(['{', '}', '\\', '#', '?'])
        || [Some(method), Some(url), bearer, schedule_kind]
            .into_iter()
            .flatten()
            .any(|s| s.chars().any(|c| c.is_control() || c.is_whitespace()))
    {
        return Err("invalid HTTPS destination or request header".into());
    }

    let mut cfg = String::new();
    cfg.push_str("silent\n");
    cfg.push_str("connect-timeout = 10\nmax-time = 20\n");
    cfg.push_str(&format!("request = {}\n", curl_escape(method)));
    cfg.push_str(&format!("url = {}\n", curl_escape(url)));
    if let Some(tok) = bearer {
        cfg.push_str(&format!("header = {}\n", curl_escape(&format!("Authorization: Bearer {}", tok))));
    }
    if let Some(b) = body {
        // Keep reports and pairing secrets in the same pipe as the headers.
        // data-raw takes a literal value, even when it starts with '@'.
        cfg.push_str("header = \"Content-Type: application/json\"\n");
        cfg.push_str(&format!("data-raw = {}\n", curl_escape(b)));
    }
    if let Some(sk) = schedule_kind {
        cfg.push_str(&format!("header = {}\n", curl_escape(&format!("X-PK-Schedule: {}", sk))));
    }
    cfg.push_str("write-out = \"\\n%{http_code}\"\n");

    Ok(cfg)
}

fn http_request_with_schedule(
    method: &str,
    url: &str,
    bearer: Option<&str>,
    body: Option<&str>,
    schedule_kind: Option<&str>,
) -> Result<(u16, String), String> {
    let cfg = request_config(method, url, bearer, body, schedule_kind)?;
    let mut child = curl_command()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("spawn curl: {}", e))?;

    let sent = child.stdin.take().is_some_and(|mut pipe| pipe.write_all(cfg.as_bytes()).is_ok());
    if !sent {
        let _ = child.kill();
        let _ = child.wait();
        return Err("network request failed".into());
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("wait curl: {}", e))?;

    if !output.status.success() {
        // Transport errors can echo private URLs and file paths into logs.
        return Err("network request failed".into());
    }

    let full = String::from_utf8_lossy(&output.stdout).to_string();
    let (resp_body, code_str) = match full.rsplit_once('\n') {
        Some((b, c)) => (b.to_string(), c.trim()),
        None => (String::new(), full.trim()),
    };
    let status: u16 = code_str
        .parse()
        .map_err(|_| "invalid HTTP status".to_string())?;
    Ok((status, resp_body))
}

fn canonical_pair_code(s: &str) -> Option<String> {
    let len = s.len();
    if (4..=32).contains(&len)
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        Some(s.to_ascii_uppercase())
    } else {
        None
    }
}

/// Validates and canonicalizes `user_code` independently (rejecting control
/// characters or arbitrary text) and constructs the verification URL strictly
/// from that canonical code so displayed code and opened URL never disagree.
fn safe_pair_verify_url(base: &str, _verify_path: &str, user_code: &str) -> Result<(String, String), String> {
    let canon = canonical_pair_code(user_code)
        .ok_or_else(|| "invalid pairing code in server response".to_string())?;
    let url = format!("{}/pair/{}", base, canon);
    Ok((canon, url))
}

fn normalize_pair_404_reason(body: &str) -> String {
    let raw = json::parse(body)
        .ok()
        .and_then(|j| j.get("reason").and_then(|v| v.as_str()).map(|s| s.to_string()));
    match raw.as_deref() {
        Some("expired") => "expired".to_string(),
        Some("restarted") => "restarted".to_string(),
        Some("used") => "used".to_string(),
        Some("not_found") => "not_found".to_string(),
        _ => "expired".to_string(),
    }
}

pub fn start_pair(console_origin: &str) -> Result<PairInit, String> {
    let base = console_origin.trim_end_matches('/');
    let (status, body) = http_request("POST", &format!("{}/v1/pair", base), None, Some("{}"))?;
    if status != 201 && status != 200 {
        return Err(format!("POST /v1/pair failed (HTTP {})", status));
    }
    let j = json::parse(&body)?;
    let pair_id = j.get("pair_id").and_then(|v| v.as_str()).ok_or("missing pair_id")?.to_string();
    let user_code = j.get("user_code").and_then(|v| v.as_str()).ok_or("missing user_code")?.to_string();
    let poll_secret = j.get("poll_secret").and_then(|v| v.as_str()).ok_or("missing poll_secret")?.to_string();
    let verify_path = j.get("verify_path").and_then(|v| v.as_str()).unwrap_or("");
    let (user_code, verify_url) = safe_pair_verify_url(base, verify_path, &user_code)?;
    Ok(PairInit {
        pair_id,
        user_code,
        poll_secret,
        verify_url,
    })
}

pub fn poll_pair(console_origin: &str, pair_id: &str, poll_secret: &str) -> Result<PairPollOutcome, String> {
    let base = console_origin.trim_end_matches('/');
    let req = json::obj_from([
        ("pair_id", Json::Str(pair_id.into())),
        ("poll_secret", Json::Str(poll_secret.into())),
    ]);
    let (status, body) = http_request(
        "POST",
        &format!("{}/v1/pair/poll", base),
        None,
        Some(&req.to_string_compact()),
    )?;
    match status {
        202 => Ok(PairPollOutcome::Pending),
        403 => Ok(PairPollOutcome::Denied),
        404 => Ok(PairPollOutcome::Expired(normalize_pair_404_reason(&body))),
        200 => {
            let j = json::parse(&body)?;
            let mode = j.get("mode").and_then(|v| v.as_str()).unwrap_or("source").to_string();
            let project_id = j.get("project_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let project_name = j.get("project_name").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let source_id = j.get("source").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let source_name = j.get("source_name").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let inbound_url = j
                .get("url")
                .and_then(|v| v.as_str())
                .unwrap_or("https://inbound.patkp.com")
                .trim_end_matches('/')
                .to_string();
            let token = if mode == "project" {
                j.get("cli_token").and_then(|v| v.as_str()).unwrap_or("").to_string()
            } else {
                j.get("token").and_then(|v| v.as_str()).unwrap_or("").to_string()
            };
            let summary_token = j
                .get("summary_token")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string());
            let summary_status = j
                .get("summary_token_status")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let alert_url = j
                .get("alert_url")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("https://alert.patkp.com")
                .trim_end_matches('/')
                .to_string();
            Ok(PairPollOutcome::Approved(PairBundle {
                mode,
                project_id,
                project_name,
                source_id,
                source_name,
                inbound_url,
                token,
                summary_token,
                summary_status,
                alert_url,
            }))
        }
        other => Err(format!("POST /v1/pair/poll unexpected HTTP {}", other)),
    }
}

pub fn create_cli_source(
    console_origin: &str,
    cli_token: &str,
    name: &str,
    covers: &str,
) -> Result<CreatedSource, String> {
    let base = console_origin.trim_end_matches('/');
    let req = json::obj_from([
        ("cli_token", Json::Str(cli_token.into())),
        ("name", Json::Str(name.into())),
        ("covers", Json::Str(covers.into())),
    ]);
    let (status, body) = http_request(
        "POST",
        &format!("{}/v1/cli/sources", base),
        None,
        Some(&req.to_string_compact()),
    )?;
    if status != 200 && status != 201 {
        return Err(format!("POST /v1/cli/sources failed (HTTP {})", status));
    }
    let j = json::parse(&body)?;
    Ok(CreatedSource {
        source_id: j.get("source").and_then(|v| v.as_str()).ok_or("missing source")?.to_string(),
        report_token: j.get("token").and_then(|v| v.as_str()).ok_or("missing token")?.to_string(),
        inbound_url: j
            .get("url")
            .and_then(|v| v.as_str())
            .unwrap_or("https://inbound.patkp.com")
            .trim_end_matches('/')
            .to_string(),
    })
}

/// Normalizes a `go.mod` declared Go floor to Inbound's `ValidDeclared` contract
/// (`^1\.(2[1-9]|[3-9][0-9]|[1-9][0-9]{2,3})(\.(0|[1-9][0-9]{0,3})|rc[1-9][0-9]{0,3})?$`,
/// no `"go"` prefix, omitting pre-1.21 floors).
pub fn normalize_go_declared(raw: &str) -> Option<String> {
    let s = raw.trim().strip_prefix("go").unwrap_or(raw.trim());
    let rest = s.strip_prefix("1.")?;
    let minor_end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    if minor_end == 0 || minor_end > 4 {
        return None;
    }
    let minor: u32 = rest[..minor_end].parse().ok()?;
    if minor < 21 {
        return None;
    }
    let suffix = &rest[minor_end..];
    if suffix.is_empty() {
        return Some(s.to_string());
    }
    if let Some(patch) = suffix.strip_prefix('.') {
        if !patch.is_empty()
            && patch.len() <= 4
            && patch.bytes().all(|b| b.is_ascii_digit())
            && (patch == "0" || !patch.starts_with('0'))
        {
            return Some(s.to_string());
        }
        return None;
    }
    if let Some(rc) = suffix.strip_prefix("rc") {
        if !rc.is_empty()
            && rc.len() <= 4
            && rc.bytes().all(|b| b.is_ascii_digit())
            && !rc.starts_with('0')
        {
            return Some(s.to_string());
        }
        return None;
    }
    None
}

const MAX_CHUNK_ROWS: usize = 2048;
const MAX_CHUNK_BYTES: usize = 700 * 1024; // Well under Inbound's 1 MiB cap
const MAX_CHUNKS: usize = 16;

/// Builds 1..=16 bounded `POST /v1/reports` JSON bodies matching Inbound's
/// staged-run chunk contract (`chunk: {"index": i, "count": n}`).
pub fn build_report_chunks(
    run_id: &str,
    sequence: u64,
    collected_at: &str,
    scan: &ScanResult,
) -> Result<Vec<String>, String> {
    let mut all_comps: Vec<Json> = Vec::new();
    for r in scan.ready.iter().chain(scan.waiting.iter()) {
        let mut m = BTreeMap::new();
        m.insert("ecosystem".into(), Json::Str(r.ecosystem.clone()));
        m.insert("name".into(), Json::Str(r.name.clone()));
        m.insert("version".into(), Json::Str(r.version.clone()));
        if let Some(ref d) = r.declared {
            if r.ecosystem == "golang" && r.name == "stdlib" && r.version.is_empty() {
                if let Some(norm) = normalize_go_declared(d) {
                    m.insert("declared".into(), Json::Str(norm));
                }
            }
        }
        all_comps.push(Json::Obj(m));
    }

    // Partition components by both row count and serialized byte budget.
    let mut batches: Vec<Vec<Json>> = Vec::new();
    let mut cur: Vec<Json> = Vec::new();
    let mut cur_bytes: usize = 256;
    for comp in all_comps {
        let comp_len = comp.to_string_compact().len() + 1;
        if !cur.is_empty() && (cur.len() >= MAX_CHUNK_ROWS || cur_bytes + comp_len > MAX_CHUNK_BYTES) {
            batches.push(std::mem::take(&mut cur));
            cur_bytes = 256;
        }
        cur_bytes += comp_len;
        cur.push(comp);
    }
    if batches.is_empty() || !cur.is_empty() {
        batches.push(cur);
    }
    if batches.len() > MAX_CHUNKS {
        return Err(format!(
            "inventory requires {} chunks (exceeds server limit of {})",
            batches.len(),
            MAX_CHUNKS
        ));
    }

    let count = batches.len();
    let mut bodies = Vec::with_capacity(count);
    for (idx, comps) in batches.into_iter().enumerate() {
        let mut payload = BTreeMap::new();
        payload.insert("run_id".into(), Json::Str(run_id.into()));
        payload.insert("sequence".into(), Json::Num(sequence as f64));
        payload.insert("collected_at".into(), Json::Str(collected_at.into()));
        payload.insert("omitted_count".into(), Json::Num(scan.omitted_count as f64));
        if !scan.omitted_by_type.is_empty() {
            let mut omt = BTreeMap::new();
            for (k, v) in &scan.omitted_by_type {
                omt.insert(k.clone(), Json::Num(*v as f64));
            }
            payload.insert("omitted_by_type".into(), Json::Obj(omt));
        }
        if count > 1 {
            payload.insert(
                "chunk".into(),
                json::obj_from([
                    ("index", Json::Num(idx as f64)),
                    ("count", Json::Num(count as f64)),
                ]),
            );
        }
        payload.insert("components".into(), Json::Arr(comps));
        bodies.push(Json::Obj(payload).to_string_compact());
    }
    Ok(bodies)
}

pub fn post_report_chunks(
    inbound_url: &str,
    report_token: &str,
    bodies: &[String],
) -> Result<ReportOutcome, String> {
    post_report_chunks_with_schedule(inbound_url, report_token, bodies, "manual")
}

pub fn post_report_chunks_with_schedule(
    inbound_url: &str,
    report_token: &str,
    bodies: &[String],
    schedule_kind: &str,
) -> Result<ReportOutcome, String> {
    let url = format!("{}/v1/reports", inbound_url.trim_end_matches('/'));
    let total = bodies.len();
    for (idx, body) in bodies.iter().enumerate() {
        let (status, _) = http_request_with_schedule("POST", &url, Some(report_token), Some(body), Some(schedule_kind))?;
        let is_last = idx + 1 == total;
        match status {
            204 => return Ok(ReportOutcome::Accepted),
            202 if !is_last => continue,
            409 => return Ok(ReportOutcome::Conflict),
            401 => return Ok(ReportOutcome::Unauthorized),
            400 => return Ok(ReportOutcome::BadRequest(status)),
            408 | 429 | 500..=599 => return Ok(ReportOutcome::Transient(status)),
            // A redirect, final 202 or intermediary response does not commit
            // the report. Keep it for the next refresh without polling.
            other => return Ok(ReportOutcome::Unconfirmed(other)),
        }
    }
    Err("No report chunks to send".into())
}

pub fn post_report(
    inbound_url: &str,
    report_token: &str,
    run_id: &str,
    sequence: u64,
    scan: &ScanResult,
) -> Result<ReportOutcome, String> {
    post_report_with_schedule(inbound_url, report_token, run_id, sequence, scan, "manual")
}

pub fn post_report_with_schedule(
    inbound_url: &str,
    report_token: &str,
    run_id: &str,
    sequence: u64,
    scan: &ScanResult,
    schedule_kind: &str,
) -> Result<ReportOutcome, String> {
    let collected_at = rfc3339_now_utc();
    let bodies = build_report_chunks(run_id, sequence, &collected_at, scan)?;
    post_report_chunks_with_schedule(inbound_url, report_token, &bodies, schedule_kind)
}

fn parse_counts(v: Option<&Json>) -> Option<LiveSummaryCounts> {
    let obj = v?.as_obj()?;
    let n = |k: &str| match obj.get(k) {
        Some(Json::Num(x)) if *x >= 0.0 => *x as usize,
        _ => 0,
    };
    Some(LiveSummaryCounts {
        urgent: n("urgent"),
        exploited: n("exploited"),
        malware: n("malware"),
        open: n("open"),
        unverified: n("unverified"),
        waiting: n("waiting"),
    })
}

pub fn fetch_claim(
    alert_url: &str,
    summary_token: &str,
    source_id: &str,
    run_id: &str,
) -> Result<ClaimOutcome, String> {
    let url = format!(
        "{}/v1/alerts/sources/{}/claims/{}",
        alert_url.trim_end_matches('/'),
        source_id.to_ascii_lowercase(),
        run_id.to_ascii_lowercase()
    );
    let (status, body) = http_request("GET", &url, Some(summary_token), None)?;
    match status {
        401 => Ok(ClaimOutcome::Unauthorized),
        404 => Ok(ClaimOutcome::NotFound),
        429 => Ok(ClaimOutcome::RateLimited(5)),
        200 => {
            let j = json::parse(&body)?;
            let state = j.get("state").and_then(|v| v.as_str()).unwrap_or("pending").to_string();
            let retry_after_seconds = match j.get("retry_after_seconds") {
                Some(Json::Num(n)) if *n >= 0.0 => *n as u64,
                _ => 5,
            };
            let fresh = j.get("freshness");
            let feeds_healthy = fresh.and_then(|f| f.get("feeds_healthy")).and_then(|v| v.as_bool()).unwrap_or(true);
            let partial_gap = fresh.and_then(|f| f.get("partial_gap")).and_then(|v| v.as_bool()).unwrap_or(false);
            let waiting_groups = match fresh.and_then(|f| f.get("waiting_groups")) {
                Some(Json::Num(n)) if *n >= 0.0 => *n as usize,
                _ => 0,
            };
            let console_url = j.get("console_url").and_then(|v| v.as_str()).unwrap_or("").to_string();
            Ok(ClaimOutcome::Ok(LiveClaimStatus {
                state,
                retry_after_seconds,
                feeds_healthy,
                partial_gap,
                waiting_groups,
                counts: parse_counts(j.get("summary")),
                console_url,
            }))
        }
        other => Err(format!("GET claim unexpected HTTP {}", other)),
    }
}

pub fn fetch_summary(alert_url: &str, summary_token: &str) -> Result<SummaryOutcome, String> {
    let url = format!("{}/v1/alerts/summary", alert_url.trim_end_matches('/'));
    let (status, body) = http_request("GET", &url, Some(summary_token), None)?;
    match status {
        401 => Ok(SummaryOutcome::Unauthorized),
        429 => Ok(SummaryOutcome::RateLimited(5)),
        200 => {
            let j = json::parse(&body)?;
            let retry_after_seconds = match j.get("retry_after_seconds") {
                Some(Json::Num(n)) if *n >= 0.0 => *n as u64,
                _ => 0,
            };
            let mut sources = Vec::new();
            if let Some(arr) = j.get("sources").and_then(|v| v.as_arr()) {
                for item in arr {
                    let source_id = item.get("source_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let state = item.get("state").and_then(|v| v.as_str()).unwrap_or("pending").to_string();
                    let sequence = match item.get("sequence") {
                        Some(Json::Num(n)) if *n >= 0.0 => *n as u64,
                        _ => 0,
                    };
                    let fresh = item.get("freshness");
                    let feeds_healthy = fresh.and_then(|f| f.get("feeds_healthy")).and_then(|v| v.as_bool()).unwrap_or(true);
                    let partial_gap = fresh.and_then(|f| f.get("partial_gap")).and_then(|v| v.as_bool()).unwrap_or(false);
                    let console_url = item.get("console_url").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    sources.push(LiveSourceSummary {
                        source_id,
                        state,
                        sequence,
                        counts: parse_counts(item.get("summary")),
                        feeds_healthy,
                        partial_gap,
                        console_url,
                    });
                }
            }
            Ok(SummaryOutcome::Ok {
                retry_after_seconds,
                sources,
            })
        }
        other => Err(format!("GET /v1/alerts/summary unexpected HTTP {}", other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::privacy::ProjectedRow;

    #[test]
    fn curl_ignores_local_config_and_keeps_secrets_off_argv() {
        let cmd = curl_command();
        assert_eq!(
            cmd.get_args().collect::<Vec<_>>(),
            ["-q", "--proto", "=https", "--globoff", "--config", "-"]
        );
        assert!(cmd.get_envs().any(|(k, v)| k == "SSLKEYLOGFILE" && v.is_none()));
    }

    #[test]
    fn curl_keeps_body_literal_in_one_config_line() {
        let url = "https://example.invalid";
        let body = "@file\n\"trace\" = \"x\"\r\\";
        let cfg = request_config("POST", url, None, Some(body), None).unwrap();
        assert!(cfg.lines().any(|s| s == r#"data-raw = "@file\n\"trace\" = \"x\"\r\\""#));
        assert!(!cfg.contains("data-binary"));
        assert!(request_config("POST", url, None, Some("a\0b"), None).is_err());
        assert!(!request_config("GET", url, None, None, None).unwrap().contains("data-"));
    }

    #[test]
    fn rejects_insecure_destinations_and_header_controls_before_sending() {
        for (url, token, schedule) in [
            ("http://127.0.0.1", "token", "manual"),
            ("https://user@example.invalid", "token", "manual"),
            ("https://{a,b}.example.invalid", "token", "manual"),
            ("https://example.invalid", "token\r\nextra: value", "manual"),
            ("https://example.invalid", "token", "manual\nother"),
        ] {
            let err = http_request_with_schedule("POST", url, Some(token), Some("{}"), Some(schedule))
                .unwrap_err();
            assert_eq!(err, "invalid HTTPS destination or request header");
        }
    }

    #[test]
    fn test_normalize_go_declared_matches_inbound_contract() {
        assert_eq!(normalize_go_declared("go1.26.2").as_deref(), Some("1.26.2"));
        assert_eq!(normalize_go_declared("1.24").as_deref(), Some("1.24"));
        assert_eq!(normalize_go_declared("1.24rc1").as_deref(), Some("1.24rc1"));
        assert_eq!(normalize_go_declared("go1.21.0").as_deref(), Some("1.21.0"));
        assert_eq!(normalize_go_declared("go1.20"), None);
        assert_eq!(normalize_go_declared("1.19.5"), None);
        assert_eq!(normalize_go_declared("invalid"), None);
    }

    #[test]
    fn test_build_report_chunks_splits_large_inventories() {
        let mut ready = Vec::new();
        for i in 0..2500 {
            ready.push(ProjectedRow {
                ecosystem: "npm".into(),
                name: format!("pkg-{}", i),
                version: "1.0.0".into(),
                declared: None,
                status: "ready".into(),
                origin: String::new(),
            });
        }
        let scan = ScanResult {
            ready,
            waiting: Vec::new(),
            held: Vec::new(),
            omitted_count: 3,
            omitted_by_type: BTreeMap::new(),
            payload_json: Json::Null,
            content_digest: String::new(),
            errors: Vec::new(),
            digest: None,
            platform: None,
            caveats: Vec::new(),
            excluded_mounts: Vec::new(),
        };
        let chunks = build_report_chunks("11111111-1111-4111-8111-111111111111", 1, "2026-12-11T00:00:00Z", &scan).unwrap();
        assert_eq!(chunks.len(), 2);
        assert!(chunks[0].contains("\"chunk\":{\"count\":2,\"index\":0}"));
        assert!(chunks[1].contains("\"chunk\":{\"count\":2,\"index\":1}"));
    }

    #[test]
    fn test_write_restricted_file_sets_0600_atomically() {
        let p = std::env::temp_dir().join(format!("pk-restricted-{}.json", new_uuid_v4()));
        write_restricted_file(&p, b"{\"secret\":true}").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn test_verify_url_and_404_reason_hardening() {
        assert_eq!(
            safe_pair_verify_url("https://app.patkp.com", "/pair/ABCD-2345", "ABCD-2345").unwrap(),
            ("ABCD-2345".to_string(), "https://app.patkp.com/pair/ABCD-2345".to_string())
        );
        // Lowercase user_code canonicalized consistently for display and URL.
        assert_eq!(
            safe_pair_verify_url("https://app.patkp.com", "/pair/abcd-2345", "abcd-2345").unwrap(),
            ("ABCD-2345".to_string(), "https://app.patkp.com/pair/ABCD-2345".to_string())
        );
        // Mismatched verify_path is ignored so URL always matches displayed user_code.
        assert_eq!(
            safe_pair_verify_url("https://app.patkp.com", "/pair/WXYZ-6789", "ABCD-2345").unwrap(),
            ("ABCD-2345".to_string(), "https://app.patkp.com/pair/ABCD-2345".to_string())
        );
        // External http/https redirect or protocol-relative injection falls back to console origin + user_code.
        assert_eq!(
            safe_pair_verify_url("https://app.patkp.com", "http://evil.example/phish", "ABCD-2345").unwrap(),
            ("ABCD-2345".to_string(), "https://app.patkp.com/pair/ABCD-2345".to_string())
        );
        assert_eq!(
            safe_pair_verify_url("https://app.patkp.com", "//evil.example/pair/ABCD-2345", "ABCD-2345").unwrap(),
            ("ABCD-2345".to_string(), "https://app.patkp.com/pair/ABCD-2345".to_string())
        );
        assert_eq!(
            safe_pair_verify_url("https://app.patkp.com", "/pair/ABCD-2345?x=1", "ABCD-2345").unwrap(),
            ("ABCD-2345".to_string(), "https://app.patkp.com/pair/ABCD-2345".to_string())
        );
        // Control characters / ANSI escapes or traversal in user_code rejected even if verify_path looks valid.
        assert!(safe_pair_verify_url("https://app.patkp.com", "/pair/ABCD-2345", "ABCD-2345\x1b[31m").is_err());
        assert!(safe_pair_verify_url("https://app.patkp.com", "/pair/ABCD-2345", "ABCD\n2345").is_err());
        assert!(safe_pair_verify_url("https://app.patkp.com", "/pair/ABCD-2345", "../bad").is_err());

        // Closed-enum 404 reason normalization prevents raw server strings from entering GUI logs.
        assert_eq!(normalize_pair_404_reason(r#"{"reason":"restarted"}"#), "restarted");
        assert_eq!(normalize_pair_404_reason(r#"{"reason":"used"}"#), "used");
        assert_eq!(normalize_pair_404_reason(r#"{"reason":"not_found"}"#), "not_found");
        assert_eq!(normalize_pair_404_reason(r#"{"reason":"expired"}"#), "expired");
        assert_eq!(normalize_pair_404_reason(r#"{"reason":"<script>evil</script>"}"#), "expired");
        assert_eq!(normalize_pair_404_reason(""), "expired");
    }
}
