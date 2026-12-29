//! Native Rust desktop GUI for PatchKeep Collector (eframe / egui).
//! Pure Rust, zero WebView, zero JS runtime. Offline local discovery and review before upload.

use crate::discover::{self, ShelfItem};
use crate::extractor::{self, DockerContainer, DockerImage, ExtractPayload, K8sContexts, K8sTarget};
use crate::fourbox::{self, BoxColor, BoxSpec, FourBoxSpec, Surface};
use crate::host::HostInfo;
use crate::json::{self, Json};
use crate::net::{self, ClaimOutcome, LiveSourceSummary, PairBundle, PairPollOutcome, ReportOutcome, SummaryOutcome};
use crate::parsers;
use crate::privacy::{self, ScanRequestItem, ScanResult};
use crate::sha256;
use eframe::egui::{self, Color32, CornerRadius, Frame, Margin, Pos2, RichText, Shape, Stroke, Vec2};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

// PatchKeep palette
const PAPER: Color32 = Color32::from_rgb(245, 246, 242);
const SURFACE: Color32 = Color32::from_rgb(255, 255, 255);
const RECESSED: Color32 = Color32::from_rgb(237, 240, 234);
const PINE: Color32 = Color32::from_rgb(15, 34, 27);
const PINE_2: Color32 = Color32::from_rgb(21, 47, 37);
const PINE_DARK: Color32 = Color32::from_rgb(10, 23, 18);
const PINE_BORDER: Color32 = Color32::from_rgb(36, 72, 57);
const FOREST: Color32 = Color32::from_rgb(23, 71, 53);
const FOREST_SOFT: Color32 = Color32::from_rgb(228, 239, 232);
const INK: Color32 = Color32::from_rgb(26, 45, 40);
const MUTED: Color32 = Color32::from_rgb(86, 104, 96);
const MUTED_LIGHT: Color32 = Color32::from_rgb(152, 179, 165);
const HINT_DARK: Color32 = Color32::from_rgb(120, 148, 134);
const BORDER: Color32 = Color32::from_rgb(215, 221, 213);
const LIME: Color32 = Color32::from_rgb(215, 243, 129);
const AMBER: Color32 = Color32::from_rgb(138, 81, 14);
const AMBER_SOFT: Color32 = Color32::from_rgb(252, 243, 227);
const AMBER_LIGHT: Color32 = Color32::from_rgb(241, 191, 103);
const CRIMSON: Color32 = Color32::from_rgb(168, 36, 29);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ViewFilter {
    All,
    Tracked,
    Untracked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GroupMode {
    Separate,
    Combined,
}

#[derive(Debug, Clone)]
struct QueuedItem {
    item: ShelfItem,
    custom_name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MockRemoteMode {
    /// Normal latency: claim settles in ~2-3s (1-2 claim polls)
    Normal,
    /// High load: claim settles in ~11-16s with exponential backoff polls (2s -> 4s -> 8s)
    HighLoad,
    /// Offline: POST /v1/reports fails and queues locally in spool/
    Offline,
}

#[derive(Debug, Clone)]
struct PendingClaim {
    claim_id: String,
    state: String, // "queued" | "matching" | "pending"
    started_at: Instant,
    settle_at: Instant,
    next_poll_at: Instant,
    retry_after_secs: u64,
    attempts: u32,
    inflight: bool,
    target_urgent: usize,
    target_open: usize,
    target_malware: usize,
    target_partial_gap: Option<String>,
}

#[derive(Debug, Clone)]
struct MockSub {
    source_id: String,
    source_name: String,
    cadence: String,
    items: Vec<ScanRequestItem>,
    last_digest: String,
    last_run_id: String,
    last_sent_epoch: u64,
    poll_count: u64,
    ready_count: usize,
    waiting_count: usize,
    held_count: usize,
    has_local_changes: bool,
    // Live connection credentials & sequence (persisted 0600 in live mode)
    report_token: Option<String>,
    summary_token: Option<String>,
    inbound_url: Option<String>,
    alert_url: Option<String>,
    sequence: u64,
    accepted_sequence: u64,
    // Summary results & edge states
    mock_urgent: usize,
    mock_open: usize,
    mock_malware: usize,
    mock_spooled: bool,
    mock_token_expired: bool,
    mock_partial_gap: Option<String>,
    pending_claim: Option<PendingClaim>,
    last_error: Option<String>,
    schedule_failed: bool,
    schedule_error: Option<String>,
    // //live state tracking
    has_summary: bool,
    active_run_id: Option<String>,
    upload_inflight: bool,
    next_spool_retry_at: Option<Instant>,
}

enum LiveCheckoutEvent {
    Progress {
        current: usize,
        total: usize,
        label: String,
    },
    Done {
        created: Vec<(MockSub, privacy::ScanResult)>,
        policy_gen: u64,
        succeeded_item_ids: BTreeSet<String>,
        failed_count: usize,
        errors: Vec<String>,
        updated_extract_cache: BTreeMap<String, Result<extractor::ExtractPayload, String>>,
        summary_note: String,
    },
}

enum LiveSummaryEvent {
    Done {
        token_key: String,
        outcome: Result<SummaryOutcome, String>,
    },
}

enum LivePairEvent {
    CodeReady {
        user_code: String,
        verify_url: String,
    },
    Approved {
        bundle: PairBundle,
        scheduled: bool,
    },
    Denied,
    Expired(String),
    Error(String),
}

enum LiveReportEvent {
    Done {
        source_id: String,
        run_id: String,
        outcome: Result<ReportOutcome, String>,
        spool_persisted: bool,
        persist_err: Option<String>,
        snapshot: Option<(String, usize, usize, usize)>, // (digest, ready, waiting, held)
    },
}

#[allow(dead_code)]
enum LiveClaimEvent {
    Done {
        source_id: String,
        claim_id: String,
        outcome: Result<ClaimOutcome, String>,
    },
}

enum ScanEvent {
    Step {
        source_id: Option<String>,
        status: String,
    },
    SourceDone {
        source_id: String,
        updated: MockSub,
        changed: bool,
        log_line: String,
        scan: Option<privacy::ScanResult>,
        policy_gen: u64,
    },
    Finished {
        shelf: Vec<ShelfItem>,
        log_line: Option<String>,
    },
}

struct PairingAnim {
    started: Instant,
    pair_code: String,
    verify_url: Option<String>,
    scheduled: bool,
    live: bool,
    error_msg: Option<String>,
}

pub struct CheckoutApp {
    live_mode: bool,
    console_origin: String,
    filter: ViewFilter,
    host: HostInfo,
    root_input: String,
    root_error: Option<String>,
    shelf: Vec<ShelfItem>,
    custom_sboms: Vec<ShelfItem>,
    sbom_blobs: BTreeMap<String, String>,

    expanded: BTreeSet<String>,
    hidden_ids: BTreeSet<String>,
    collapsed_sections: BTreeSet<String>,
    collapsed_branches: BTreeSet<String>, // "inc:<id>" | "exc:<id>"
    inspect_cache: BTreeMap<String, ScanResult>,
    drawer_filter: BTreeMap<String, String>,

    basket: Vec<QueuedItem>,
    basket_scan: Option<ScanResult>,
    mode: GroupMode,
    combined_name: String,
    cadence: String,
    patterns_input: String,
    private_patterns: Vec<String>,
    decisions: BTreeMap<String, String>,
    policy_gen: u64,

    subscriptions: Vec<MockSub>,
    revealed_tokens: BTreeSet<String>,
    full_tokens: BTreeSet<String>,
    copied_feedback: Option<(String, Instant)>,
    console_log: Vec<String>,
    show_console: bool,
    sync_status: String,
    schedule_error_banner: Option<String>,

    show_sbom_modal: bool,
    sbom_path_input: String,
    sbom_error: Option<String>,

    show_folder_modal: bool,
    folder_path_input: String,
    folder_error: Option<String>,
    watched_roots: Vec<PathBuf>,
    folder_picker_rx: Option<Receiver<Option<String>>>,
    sbom_picker_rx: Option<Receiver<Option<String>>>,
    rescan_rx: Option<Receiver<ScanEvent>>,
    active_scan_source: Option<String>,
    active_scan_status: String,
    scanned_this_pass: BTreeSet<String>,
    scan_total_this_pass: usize,
    scan_changed_this_pass: usize,
    last_scan_summary: String,
    recently_updated: BTreeMap<String, Instant>,
    tz_offset_secs: i64,
    mock_remote_mode: MockRemoteMode,
    mock_advisory_seq: u64,
    live_pair_rx: Option<Receiver<LivePairEvent>>,
    live_report_tx: mpsc::Sender<LiveReportEvent>,
    live_report_rx: Receiver<LiveReportEvent>,
    #[allow(dead_code)]
    live_claim_tx: mpsc::Sender<LiveClaimEvent>,
    live_claim_rx: Receiver<LiveClaimEvent>,
    live_checkout_rx: Option<Receiver<LiveCheckoutEvent>>,
    checkout_inflight: bool,
    checkout_progress: String,
    live_summary_tx: mpsc::Sender<LiveSummaryEvent>,
    live_summary_rx: Receiver<LiveSummaryEvent>,
    next_project_summary_at: Instant,
    summary_inflight: BTreeSet<String>,

    show_json_modal: bool,
    show_queue_details: bool,
    pairing: Option<PairingAnim>,

    // Source dialogs (K8s cluster, remote OCI image, local Docker / tar / Go binary)
    show_cluster_modal: bool,
    k8s_contexts: Vec<String>,
    k8s_selected_context: String,
    k8s_namespaces: Vec<String>,
    k8s_selected_namespace: String,
    k8s_targets: Vec<K8sTarget>,
    k8s_selected_targets: BTreeSet<usize>,
    k8s_label_overrides: BTreeMap<usize, String>,
    k8s_loading: bool,
    k8s_error: Option<String>,
    k8s_ctx_rx: Option<Receiver<Result<K8sContexts, String>>>,
    k8s_ns_rx: Option<Receiver<Result<Vec<String>, String>>>,
    k8s_tgt_rx: Option<Receiver<Result<Vec<K8sTarget>, String>>>,

    show_image_modal: bool,
    oci_image_input: String,
    oci_platform_input: String,
    oci_label_input: String,
    oci_error: Option<String>,

    show_docker_modal: bool,
    docker_containers: Vec<DockerContainer>,
    docker_images: Vec<DockerImage>,
    docker_loading: bool,
    docker_error: Option<String>,
    docker_rx: Option<Receiver<(Result<Vec<DockerContainer>, String>, Result<Vec<DockerImage>, String>)>>,
    docker_tar_input: String,
    go_binary_input: String,
    k8s_filter: String,
    docker_filter: String,
    workspace_filter: String,
    k8s_settings_open: bool,
    docker_settings_open: bool,
    workspace_settings_open: bool,
    extract_cache: BTreeMap<String, Result<ExtractPayload, String>>,
    inspecting_ids: BTreeSet<String>,
    extract_gen_counter: u64,
    extract_gens: BTreeMap<String, u64>,
    inspect_tx: mpsc::Sender<(String, u64, Result<ExtractPayload, String>)>,
    inspect_rx: Receiver<(String, u64, Result<ExtractPayload, String>)>,
    egui_ctx: Option<egui::Context>,
}

impl CheckoutApp {
    pub fn new(
        default_root: PathBuf,
        demo_synced: bool,
        demo_showcase: bool,
        live_mode: bool,
        console_origin: String,
    ) -> Self {
        let host = HostInfo::detect();
        let shelf = discover::discover_shelf(&default_root, &host);
        let combined_name = format!("{} · combined", host.machine_label);
        let (live_report_tx, live_report_rx) = mpsc::channel();
        let (live_claim_tx, live_claim_rx) = mpsc::channel();
        let (live_summary_tx, live_summary_rx) = mpsc::channel();
        let (inspect_tx, inspect_rx) = mpsc::channel();
        let mut app = Self {
            live_mode,
            console_origin: console_origin.trim_end_matches('/').to_string(),
            filter: ViewFilter::All,
            host,
            root_input: default_root.to_string_lossy().to_string(),
            root_error: None,
            shelf,
            custom_sboms: Vec::new(),
            sbom_blobs: BTreeMap::new(),
            expanded: BTreeSet::new(),
            hidden_ids: BTreeSet::new(),
            collapsed_sections: BTreeSet::from(["sec:hidden".to_string()]),
            collapsed_branches: BTreeSet::new(),
            inspect_cache: BTreeMap::new(),
            drawer_filter: BTreeMap::new(),
            basket: Vec::new(),
            basket_scan: None,
            mode: GroupMode::Separate,
            combined_name,
            cadence: default_cadence_for_mode(live_mode).into(),
            patterns_input: String::new(),
            private_patterns: Vec::new(),
            decisions: BTreeMap::new(),
            policy_gen: 0,
            subscriptions: Vec::new(),
            revealed_tokens: BTreeSet::new(),
            full_tokens: BTreeSet::new(),
            copied_feedback: None,
            console_log: Vec::new(),
            show_console: false,
            sync_status: "Nothing sent yet".into(),
            schedule_error_banner: None,
            show_sbom_modal: false,
            sbom_path_input: String::new(),
            sbom_error: None,
            show_folder_modal: false,
            folder_path_input: String::new(),
            folder_error: None,
            watched_roots: vec![default_root],
            folder_picker_rx: None,
            sbom_picker_rx: None,
            rescan_rx: None,
            active_scan_source: None,
            active_scan_status: String::new(),
            scanned_this_pass: BTreeSet::new(),
            scan_total_this_pass: 0,
            scan_changed_this_pass: 0,
            last_scan_summary: String::new(),
            recently_updated: BTreeMap::new(),
            tz_offset_secs: detect_local_tz_offset_secs(),
            mock_remote_mode: MockRemoteMode::Normal,
            mock_advisory_seq: 0,
            live_pair_rx: None,
            live_report_tx,
            live_report_rx,
            live_claim_tx,
            live_claim_rx,
            live_checkout_rx: None,
            checkout_inflight: false,
            checkout_progress: String::new(),
            live_summary_tx,
            live_summary_rx,
            next_project_summary_at: Instant::now(),
            summary_inflight: BTreeSet::new(),
            show_json_modal: false,
            show_queue_details: false,
            pairing: None,
            show_cluster_modal: false,
            k8s_contexts: Vec::new(),
            k8s_selected_context: String::new(),
            k8s_namespaces: Vec::new(),
            k8s_selected_namespace: "*".into(),
            k8s_targets: Vec::new(),
            k8s_selected_targets: BTreeSet::new(),
            k8s_label_overrides: BTreeMap::new(),
            k8s_loading: false,
            k8s_error: None,
            k8s_ctx_rx: None,
            k8s_ns_rx: None,
            k8s_tgt_rx: None,
            show_image_modal: false,
            oci_image_input: String::new(),
            oci_platform_input: String::new(),
            oci_label_input: String::new(),
            oci_error: None,
            show_docker_modal: false,
            docker_containers: Vec::new(),
            docker_images: Vec::new(),
            docker_loading: false,
            docker_error: None,
            docker_rx: None,
            docker_tar_input: String::new(),
            go_binary_input: String::new(),
            k8s_filter: String::new(),
            docker_filter: String::new(),
            workspace_filter: String::new(),
            k8s_settings_open: false,
            docker_settings_open: false,
            workspace_settings_open: false,
            extract_cache: BTreeMap::new(),
            inspecting_ids: BTreeSet::new(),
            extract_gen_counter: 0,
            extract_gens: BTreeMap::new(),
            inspect_tx,
            inspect_rx,
            egui_ctx: None,
        };
        app.load_persisted_state();
        if demo_showcase {
            app.subscriptions.clear();
            app.seed_demo_showcase();
        } else if demo_synced && app.subscriptions.is_empty() {
            app.seed_demo_synced();
        }
        if !app.subscriptions.is_empty() {
            app.check_local_drift();
            app.sync_status = format!(
                "{} tracked source{}",
                app.subscriptions.len(),
                if app.subscriptions.len() == 1 { "" } else { "s" }
            );
        }
        app
    }

    fn seed_demo_synced(&mut self) {
        let now = now_epoch();
        // Pick up to 3 real local shelf items to pre-sync for the return-visit walkthrough:
        // 1) Cargo.lock (with 1 mock urgent / 3 open), 2) root go.mod (0 known risks), 3) Homebrew (waiting)
        let picks: Vec<(ShelfItem, &str, u64, usize, usize)> = self
            .shelf
            .iter()
            .filter_map(|it| {
                if it.stack == "cargo" {
                    Some((it.clone(), "daily", 1800, 1, 3))
                } else if it.stack == "golang" && (it.rel_path == "go.mod" || it.rel_path.ends_with("/go.mod")) {
                    Some((it.clone(), "daily", 7200, 0, 0))
                } else if it.stack == "homebrew" {
                    Some((it.clone(), "daily", 3600, 0, 0))
                } else {
                    None
                }
            })
            .collect();

        for (idx, (it, cadence, age_secs, urgent, open)) in picks.into_iter().enumerate() {
            let req = ScanRequestItem {
                id: it.id.clone(),
                stack: it.stack.clone(),
                path: it.path.clone(),
                name: it.suggested_name.clone(),
                covers: it.covers.clone(),
            };
            let scan = privacy::scan_items_with_blobs(
                &[req.clone()],
                &self.host,
                &self.private_patterns,
                &self.decisions,
                &self.sbom_blobs,
            );
            let h = sha256::sha256_hex(format!("demo-sync:{}:{}", it.id, idx).as_bytes());
            let source_id = format!(
                "{}-{}-{}-{}-{}",
                &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32]
            );
            let run_id = format!("run_{}", &scan.content_digest[..12]);
            self.subscriptions.push(MockSub {
                source_id,
                source_name: it.suggested_name.clone(),
                cadence: cadence.into(),
                items: vec![req],
                last_digest: scan.content_digest,
                last_run_id: run_id,
                last_sent_epoch: now.saturating_sub(age_secs),
                poll_count: 4,
                ready_count: scan.ready.len(),
                waiting_count: scan.waiting.len(),
                held_count: scan.held.iter().filter(|h| h.decision != "track").count(),
                has_local_changes: false,
                report_token: None,
                summary_token: None,
                inbound_url: None,
                alert_url: None,
                sequence: 1,
                accepted_sequence: 1,
                mock_urgent: urgent,
                mock_open: open,
                mock_malware: 0,
                mock_spooled: false,
                mock_token_expired: false,
                mock_partial_gap: None,
                pending_claim: None,
                last_error: None,
                schedule_failed: false,
                schedule_error: None,
                has_summary: true,
                active_run_id: None,
                upload_inflight: false,
                next_spool_retry_at: None,
            });
        }
    }

    /// Seeds a full breadth of edgy & Docker/container scenarios across Discover and Tracked.
    fn seed_demo_showcase(&mut self) {
        let now = now_epoch();

        // 1. Add Container / Docker & Binary & Edgy SBOM items into Discover
        let container_api_sbom = r#"{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "metadata": {
    "component": { "name": "registry.corp.internal/acme/api-prod", "version": "2.14.1", "purl": "pkg:oci/api-prod@2.14.1?repository_url=https://registry.corp.internal" }
  },
  "components": [
    { "name": "golang.org/x/crypto", "version": "v0.31.0", "purl": "pkg:golang/golang.org/x/crypto@v0.31.0" },
    { "name": "github.com/docker/cli", "version": "v28.3.3+incompatible", "purl": "pkg:golang/github.com/docker/cli@v28.3.3%2Bincompatible" },
    { "name": "openssl", "version": "3.5.4-r0", "purl": "pkg:apk/alpine/openssl@3.5.4-r0" },
    { "name": "curl", "version": "8.11.1-r0", "purl": "pkg:apk/alpine/curl@8.11.1-r0" },
    { "name": "acme-internal-sdk", "version": "1.4.0", "purl": "pkg:golang/git.corp.internal/acme/sdk@v1.4.0" },
    { "name": "deploy-action", "version": "v2", "purl": "pkg:githubactions/acme/deploy-action@v2" }
  ]
}"#;
        let container_worker_sbom = r#"{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "metadata": {
    "component": { "name": "worker-py", "version": "1.9.0", "purl": "pkg:docker/worker-py@1.9.0" }
  },
  "components": [
    { "name": "django", "version": "4.2.13", "purl": "pkg:pypi/Django@4.2.13" },
    { "name": "cryptography", "version": "42.0.7", "purl": "pkg:pypi/cryptography@42.0.7" },
    { "name": "pillow", "version": "10.3.0", "purl": "pkg:pypi/Pillow@10.3.0" },
    { "name": "corp-ml-utils", "version": "0.8.1", "purl": "pkg:pypi/corp-ml-utils@0.8.1?repository_url=https://pypi.corp.internal" },
    { "name": "libssl3", "version": "3.0.2-0ubuntu1.29", "purl": "pkg:deb/debian/libssl3@3.0.2-0ubuntu1.29" }
  ]
}"#;
        let monorepo_sbom = r#"{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "metadata": {
    "component": { "name": "@acme/web-monorepo", "version": "4.2.0", "purl": "pkg:npm/%40acme/web-monorepo@4.2.0" }
  },
  "components": [
    { "name": "next", "version": "14.2.5", "purl": "pkg:npm/next@14.2.5" },
    { "name": "event-stream-mal-test", "version": "3.3.6", "purl": "pkg:npm/event-stream-mal-test@3.3.6" },
    { "name": "@acme/billing-sdk", "version": "2.1.0", "purl": "pkg:npm/%40acme/billing-sdk@2.1.0?repository_url=https://artifactory.corp.internal/npm" },
    { "name": "@acme/shared-ui", "version": "0.1.0", "purl": "pkg:npm/%40acme/shared-ui@0.1.0?vcs_url=git+ssh://git@corp.internal/ui.git" }
  ]
}"#;

        self.sbom_blobs.insert("mem://docker-api-prod".into(), container_api_sbom.into());
        self.sbom_blobs.insert("mem://docker-worker-py".into(), container_worker_sbom.into());
        self.sbom_blobs.insert("mem://monorepo-web".into(), monorepo_sbom.into());

        let container_api = ShelfItem {
            id: "container:api-prod".into(),
            category: "container".into(),
            title: "Docker Image · api-prod:2.14.1 (Alpine 3.22 + Go)".into(),
            suggested_name: "docker · api-prod (alpine-3.22)".into(),
            stack: "sbom-mem".into(),
            covers: "image".into(),
            path: "mem://docker-api-prod".into(),
            rel_path: "docker://api-prod:2.14.1 (Dockerfile + Go binary · 2 OS pkgs held)".into(),
            status: "covered".into(),
            summary: "6 components · OCI registry & custom apk held".into(),
            approx_count: 6,
        };
        let container_worker = ShelfItem {
            id: "container:worker-py".into(),
            category: "container".into(),
            title: "Docker Image · worker-py:1.9.0 (Debian 12 + PyPI)".into(),
            suggested_name: "docker · worker-py (debian-12)".into(),
            stack: "sbom-mem".into(),
            covers: "image".into(),
            path: "mem://docker-worker-py".into(),
            rel_path: "docker://worker-py:1.9.0 (multi-stage · PyPI covered, deb unverified)".into(),
            status: "covered".into(),
            summary: "5 components · 1 private PyPI + deb origin held".into(),
            approx_count: 5,
        };
        let container_compose = ShelfItem {
            id: "container:compose-db".into(),
            category: "container".into(),
            title: "Docker Compose · postgres:17-alpine + nginx:1.27".into(),
            suggested_name: "docker · compose-stack".into(),
            stack: "sbom-mem".into(),
            covers: "image".into(),
            path: "mem://docker-api-prod".into(),
            rel_path: "./docker-compose.yml (untracked local container stack)".into(),
            status: "waiting".into(),
            summary: "2 services · OCI image names counted only".into(),
            approx_count: 2,
        };
        let monorepo_item = ShelfItem {
            id: "sbom:monorepo-web".into(),
            category: "sbom".into(),
            title: "CycloneDX 1.5 · web-monorepo (pnpm + Artifactory)".into(),
            suggested_name: "prod-web · npm · monorepo".into(),
            stack: "sbom-mem".into(),
            covers: "requirement".into(),
            path: "mem://monorepo-web".into(),
            rel_path: "./apps/web/pnpm-lock.yaml (private mirror + workspace links)".into(),
            status: "covered".into(),
            summary: "5 components · 3 private/workspace held".into(),
            approx_count: 5,
        };

        self.custom_sboms.push(container_api.clone());
        self.custom_sboms.push(container_worker.clone());
        self.custom_sboms.push(container_compose);
        self.custom_sboms.push(monorepo_item.clone());

        // 2. Seed rich Tracked scenarios covering every real PatchKeep state:
        let mut add_sub = |it: &ShelfItem,
                           cadence: &str,
                           age: u64,
                           urgent: usize,
                           open: usize,
                           malware: usize,
                           changed: bool,
                           spooled: bool,
                           expired: bool,
                           partial: Option<&str>| {
            let req = ScanRequestItem {
                id: it.id.clone(),
                stack: it.stack.clone(),
                path: it.path.clone(),
                name: it.suggested_name.clone(),
                covers: it.covers.clone(),
            };
            let scan = privacy::scan_items_with_blobs(
                &[req.clone()],
                &self.host,
                &self.private_patterns,
                &self.decisions,
                &self.sbom_blobs,
            );
            let h = sha256::sha256_hex(format!("showcase:{}", it.id).as_bytes());
            let source_id = format!(
                "{}-{}-{}-{}-{}",
                &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32]
            );
            let digest = if changed {
                format!("stale_{}", &scan.content_digest[..10])
            } else {
                scan.content_digest.clone()
            };
            let run_id = format!("run_{}", &scan.content_digest[..12]);
            self.subscriptions.push(MockSub {
                source_id,
                source_name: it.suggested_name.clone(),
                cadence: cadence.into(),
                items: vec![req],
                last_digest: digest,
                last_run_id: run_id,
                last_sent_epoch: now.saturating_sub(age),
                poll_count: 6,
                ready_count: scan.ready.len(),
                waiting_count: scan.waiting.len(),
                held_count: scan.held.iter().filter(|h| h.decision != "track").count(),
                has_local_changes: changed,
                report_token: None,
                summary_token: None,
                inbound_url: None,
                alert_url: None,
                sequence: 1,
                accepted_sequence: 1,
                mock_urgent: urgent,
                mock_open: open,
                mock_malware: malware,
                mock_spooled: spooled,
                mock_token_expired: expired,
                mock_partial_gap: partial.map(|s| s.to_string()),
                pending_claim: None,
                last_error: None,
                schedule_failed: false,
                schedule_error: None,
                has_summary: true,
                active_run_id: None,
                upload_inflight: false,
                next_spool_retry_at: None,
            });
        };

        // (a) Malware finding (OSV MAL-)
        add_sub(&monorepo_item, "daily", 900, 1, 2, 1, false, false, false, None);
        // (b) Container image (Docker Alpine + Go) with open risks + partial OS coverage gap
        add_sub(&container_api, "every 6h", 2400, 0, 2, 0, false, false, false, Some("2 apk rows unverified"));
        // (c) Container image with local drift (Changed locally)
        add_sub(&container_worker, "daily", 14400, 0, 1, 0, true, false, false, None);
        // (d) Real local Cargo.lock (Urgent CVE)
        if let Some(cargo) = self.shelf.iter().find(|i| i.stack == "cargo").cloned() {
            add_sub(&cargo, "daily", 1800, 1, 3, 0, false, false, false, None);
        }
        // (e) Real local go.mod (Spooled offline retry)
        if let Some(gomod) = self.shelf.iter().find(|i| i.stack == "golang" && (i.rel_path == "go.mod" || i.rel_path.ends_with("/go.mod"))).cloned() {
            add_sub(&gomod, "daily", 5400, 0, 0, 0, false, true, false, None);
        }
        // (f) Real local npm fixture (401 Token expired -> inline Re-pair)
        if let Some(npm) = self.shelf.iter().find(|i| i.stack == "npm").cloned() {
            add_sub(&npm, "daily", 86400 * 2, 0, 0, 0, false, false, true, None);
        }
        // (g) Real local Homebrew (Waiting · adding soon)
        if let Some(brew) = self.shelf.iter().find(|i| i.stack == "homebrew").cloned() {
            add_sub(&brew, "on wake", 3600, 0, 0, 0, false, false, false, None);
        }
    }

    fn state_file_path(&self) -> Option<PathBuf> {
        let home = std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .ok()?;
        let fname = if self.live_mode {
            "collector-live-state.json"
        } else {
            "checkout-prototype-state.json"
        };
        Some(PathBuf::from(home).join(".patkp").join(fname))
    }

    fn save_persisted_state(&self) {
        let _ = self.save_persisted_state_checked();
    }

    fn save_persisted_state_checked(&self) -> Result<(), String> {
        let Some(path) = self.state_file_path() else {
            return Err("could not resolve state file path".into());
        };
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        // & Coordinate with --scheduled-refresh via lockfile; in live mode fail closed
        // if lock acquisition fails so we never overwrite the state file without holding the lock.
        let _lock = if self.live_mode {
            let lp = crate::schedule::state_lock_path()
                .ok_or_else(|| "could not resolve live state lock path".to_string())?;
            Some(crate::schedule::acquire_state_lock(&lp, std::time::Duration::from_secs(5))?)
        } else {
            None
        };
        let mut disk_progress: BTreeMap<String, (u64, u64, String, String, u64, usize, usize, usize)> = BTreeMap::new();
        if self.live_mode {
            if let Ok(raw) = std::fs::read_to_string(&path) {
                if let Ok(doc) = json::parse(&raw) {
                    if let Some(subs) = doc.get("subscriptions").and_then(|v| v.as_arr()) {
                        for sub in subs {
                            if let Some(obj) = sub.as_obj() {
                                let sid = obj.get("source_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                                let seq = match obj.get("sequence") {
                                    Some(Json::Num(n)) if *n >= 0.0 => *n as u64,
                                    _ => 0,
                                };
                                let acc_seq = match obj.get("accepted_sequence") {
                                    Some(Json::Num(n)) if *n >= 0.0 => *n as u64,
                                    _ => 0,
                                };
                                let rid = obj.get("last_run_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                                let dig = obj.get("last_digest").and_then(|v| v.as_str()).unwrap_or("").to_string();
                                let ts = match obj.get("last_sent_epoch") {
                                    Some(Json::Num(n)) if *n >= 0.0 => *n as u64,
                                    _ => 0,
                                };
                                let rc = match obj.get("ready_count") { Some(Json::Num(n)) if *n >= 0.0 => *n as usize, _ => 0 };
                                let wc = match obj.get("waiting_count") { Some(Json::Num(n)) if *n >= 0.0 => *n as usize, _ => 0 };
                                let hc = match obj.get("held_count") { Some(Json::Num(n)) if *n >= 0.0 => *n as usize, _ => 0 };
                                if !sid.is_empty() {
                                    disk_progress.insert(sid, (seq, acc_seq, rid, dig, ts, rc, wc, hc));
                                }
                            }
                        }
                    }
                }
            }
        }
        let subs_json: Vec<Json> = self
            .subscriptions
            .iter()
            .map(|s| {
                // & Track explicit accepted_sequence separately from allocated/rejected
                // sequences so a 400 or 409 GUI save can never overwrite newer accepted progress.
                let mem_acc = s.accepted_sequence;
                let (eff_seq, eff_acc, eff_rid, eff_dig, eff_ts, eff_rc, eff_wc, eff_hc) = match disk_progress.get(&s.source_id) {
                    Some((dseq, dacc, drid, ddig, dts, drc, dwc, dhc))
                        if *dacc > mem_acc || (*dacc == mem_acc && *dacc > 0 && *dts > s.last_sent_epoch) =>
                    {
                        (
                            (*dseq).max(s.sequence),
                            (*dacc).max(mem_acc),
                            drid.clone(),
                            ddig.clone(),
                            (*dts).max(s.last_sent_epoch),
                            *drc,
                            *dwc,
                            *dhc,
                        )
                    }
                    Some((dseq, dacc, _, _, _, _, _, _)) => (
                        (*dseq).max(s.sequence),
                        (*dacc).max(mem_acc),
                        s.last_run_id.clone(),
                        s.last_digest.clone(),
                        s.last_sent_epoch,
                        s.ready_count,
                        s.waiting_count,
                        s.held_count,
                    ),
                    _ => (
                        s.sequence,
                        mem_acc,
                        s.last_run_id.clone(),
                        s.last_digest.clone(),
                        s.last_sent_epoch,
                        s.ready_count,
                        s.waiting_count,
                        s.held_count,
                    ),
                };
                let items_j: Vec<Json> = s
                    .items
                    .iter()
                    .map(|it| {
                        json::obj_from([
                            ("id", Json::Str(it.id.clone())),
                            ("stack", Json::Str(it.stack.clone())),
                            ("path", Json::Str(it.path.clone())),
                            ("name", Json::Str(it.name.clone())),
                            ("covers", Json::Str(it.covers.clone())),
                        ])
                    })
                    .collect();
                json::obj_from([
                    ("source_id", Json::Str(s.source_id.clone())),
                    ("source_name", Json::Str(s.source_name.clone())),
                    ("cadence", Json::Str(s.cadence.clone())),
                    ("items", Json::Arr(items_j)),
                    ("last_digest", Json::Str(eff_dig)),
                    ("last_run_id", Json::Str(eff_rid)),
                    ("last_sent_epoch", Json::Num(eff_ts as f64)),
                    ("poll_count", Json::Num(s.poll_count as f64)),
                    ("ready_count", Json::Num(eff_rc as f64)),
                    ("waiting_count", Json::Num(eff_wc as f64)),
                    ("held_count", Json::Num(eff_hc as f64)),
                    ("mock_urgent", Json::Num(s.mock_urgent as f64)),
                    ("mock_open", Json::Num(s.mock_open as f64)),
                    ("sequence", Json::Num(eff_seq as f64)),
                    ("accepted_sequence", Json::Num(eff_acc as f64)),
                    (
                        "report_token",
                        s.report_token.clone().map(Json::Str).unwrap_or(Json::Null),
                    ),
                    (
                        "summary_token",
                        s.summary_token.clone().map(Json::Str).unwrap_or(Json::Null),
                    ),
                    (
                        "inbound_url",
                        s.inbound_url.clone().map(Json::Str).unwrap_or(Json::Null),
                    ),
                    (
                        "alert_url",
                        s.alert_url.clone().map(Json::Str).unwrap_or(Json::Null),
                    ),
                    ("schedule_failed", Json::Bool(s.schedule_failed)),
                    (
                        "schedule_error",
                        s.schedule_error.clone().map(Json::Str).unwrap_or(Json::Null),
                    ),
                ])
            })
            .collect();
        let pats_j: Vec<Json> = self.private_patterns.iter().map(|p| Json::Str(p.clone())).collect();
        let hidden_j: Vec<Json> = self.hidden_ids.iter().map(|id| Json::Str(id.clone())).collect();
        let mut dec_m = BTreeMap::new();
        for (k, v) in &self.decisions {
            dec_m.insert(k.clone(), Json::Str(v.clone()));
        }
        let doc = json::obj_from([
            ("schema", Json::Str("patchkeep.checkout.prototype.v1".into())),
            ("subscriptions", Json::Arr(subs_json)),
            ("private_patterns", Json::Arr(pats_j)),
            ("decisions", Json::Obj(dec_m)),
            ("hidden_ids", Json::Arr(hidden_j)),
        ]);
        net::write_restricted_file(&path, doc.to_string_pretty().as_bytes())
    }

    fn spool_file_path(source_id: &str) -> Option<PathBuf> {
        let home = std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .ok()?;
        let safe_id: String = source_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        if safe_id.is_empty() {
            return None;
        }
        Some(PathBuf::from(home).join(".patkp").join("spool").join(format!("{}.json", safe_id)))
    }

    fn load_persisted_state(&mut self) {
        let Some(path) = self.state_file_path() else {
            return;
        };
        let Ok(raw) = std::fs::read_to_string(&path) else {
            return;
        };
        let Ok(doc) = json::parse(&raw) else {
            return;
        };
        if let Some(arr) = doc.get("private_patterns").and_then(|v| v.as_arr()) {
            self.private_patterns = arr
                .iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect();
            self.patterns_input = self.private_patterns.join(", ");
        }
        if let Some(obj) = doc.get("decisions").and_then(|v| v.as_obj()) {
            for (k, v) in obj {
                if let Some(s) = v.as_str() {
                    self.decisions.insert(k.clone(), s.to_string());
                }
            }
        }
        if let Some(arr) = doc.get("hidden_ids").and_then(|v| v.as_arr()) {
            self.hidden_ids = arr
                .iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect();
        }
        if let Some(subs) = doc.get("subscriptions").and_then(|v| v.as_arr()) {
            for s in subs {
                let source_id = s.get("source_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let source_name = s.get("source_name").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let cadence = s.get("cadence").and_then(|v| v.as_str()).unwrap_or("daily").to_string();
                let last_digest = s.get("last_digest").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let last_run_id = s.get("last_run_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let last_sent_epoch = match s.get("last_sent_epoch") {
                    Some(Json::Num(n)) => *n as u64,
                    _ => now_epoch(),
                };
                let poll_count = match s.get("poll_count") {
                    Some(Json::Num(n)) => *n as u64,
                    _ => 1,
                };
                let ready_count = match s.get("ready_count") {
                    Some(Json::Num(n)) => *n as usize,
                    _ => 0,
                };
                let waiting_count = match s.get("waiting_count") {
                    Some(Json::Num(n)) => *n as usize,
                    _ => 0,
                };
                let held_count = match s.get("held_count") {
                    Some(Json::Num(n)) => *n as usize,
                    _ => 0,
                };
                let mock_urgent = match s.get("mock_urgent") {
                    Some(Json::Num(n)) => *n as usize,
                    _ => 0,
                };
                let mock_open = match s.get("mock_open") {
                    Some(Json::Num(n)) => *n as usize,
                    _ => 0,
                };
                let mut items = Vec::new();
                if let Some(iarr) = s.get("items").and_then(|v| v.as_arr()) {
                    for it in iarr {
                        let stack = it.get("stack").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        if stack.is_empty() || stack == "sbom-mem" {
                            continue;
                        }
                        items.push(ScanRequestItem {
                            id: it.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                            stack,
                            path: it.get("path").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                            name: it.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                            covers: it.get("covers").and_then(|v| v.as_str()).unwrap_or("requirement").to_string(),
                        });
                    }
                }
                if !source_id.is_empty() && !items.is_empty() {
                    let has_spool = Self::spool_file_path(&source_id)
                        .map(|p| p.is_file())
                        .unwrap_or(false);
                    self.subscriptions.push(MockSub {
                        source_id,
                        source_name,
                        cadence,
                        items,
                        last_digest,
                        last_run_id,
                        last_sent_epoch,
                        poll_count,
                        ready_count,
                        waiting_count,
                        held_count,
                        has_local_changes: false,
                        report_token: s.get("report_token").and_then(|v| v.as_str()).map(|v| v.to_string()),
                        summary_token: s.get("summary_token").and_then(|v| v.as_str()).map(|v| v.to_string()),
                        inbound_url: s.get("inbound_url").and_then(|v| v.as_str()).map(|v| v.to_string()),
                        alert_url: s.get("alert_url").and_then(|v| v.as_str()).map(|v| v.to_string()),
                        sequence: match s.get("sequence") {
                            Some(Json::Num(n)) if *n >= 1.0 => *n as u64,
                            _ => 1,
                        },
                        accepted_sequence: match s.get("accepted_sequence") {
                            Some(Json::Num(n)) if *n >= 0.0 => *n as u64,
                            _ => 0,
                        },
                        mock_urgent,
                        mock_open,
                        mock_malware: 0,
                        mock_spooled: has_spool,
                        mock_token_expired: false,
                        mock_partial_gap: None,
                        pending_claim: None,
                        last_error: None,
                        schedule_failed: s
                            .get("schedule_failed")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false),
                        schedule_error: s
                            .get("schedule_error")
                            .and_then(|v| v.as_str())
                            .map(|v| crate::schedule::sanitize_schedule_error(v))
                            .filter(|v| !v.is_empty()),
                        has_summary: !self.live_mode,
                        active_run_id: None,
                        upload_inflight: false,
                        next_spool_retry_at: if has_spool {
                            Some(Instant::now() + std::time::Duration::from_secs(5))
                        } else {
                            None
                        },
                    });
                    if let Some(last) = self.subscriptions.last() {
                        if last.schedule_failed && self.schedule_error_banner.is_none() {
                            self.schedule_error_banner = last
                                .schedule_error
                                .clone()
                                .or_else(|| Some("Daily schedule could not be registered — check System Settings -> Login Items.".into()));
                        }
                    }
                }
            }
        }
    }

    fn check_local_drift(&mut self) {
        for sub in &mut self.subscriptions {
            // Never block startup on heavy runtime/K8s/OCI/Docker extractors.
            if sub.items.iter().any(|i| extractor::is_extractor_stack(&i.stack)) {
                continue;
            }
            let scan = privacy::scan_items_with_blobs(
                &sub.items,
                &self.host,
                &self.private_patterns,
                &self.decisions,
                &self.sbom_blobs,
            );
            if !scan.errors.is_empty() {
                sub.last_error = Some(scan.errors.join("; "));
                continue;
            }
            sub.last_error = None;
            sub.has_local_changes = scan.content_digest != sub.last_digest;
        }
    }

    /// Updates explicit per-subscription schedule status and wrap-safe banner
    /// after attempting to register the OS daily refresh schedule.
    fn apply_schedule_install_result(
        &mut self,
        target_indices: &[usize],
        res: Result<String, String>,
    ) {
        match res {
            Ok(msg) => {
                self.log_line(format!("[schedule] {}", msg));
                self.schedule_error_banner = None;
                for sub in &mut self.subscriptions {
                    if sub.cadence != "one-time" && sub.cadence != "manual" {
                        sub.schedule_failed = false;
                        sub.schedule_error = None;
                    }
                }
            }
            Err(err) => {
                let clean = crate::schedule::sanitize_schedule_error(&err);
                self.log_line(format!("[schedule] error: {}", clean));
                self.schedule_error_banner = Some(clean.clone());
                for &idx in target_indices {
                    if let Some(sub) = self.subscriptions.get_mut(idx) {
                        if sub.cadence != "one-time" && sub.cadence != "manual" {
                            sub.schedule_failed = true;
                            sub.schedule_error = Some(clean.clone());
                        }
                    }
                }
            }
        }
    }

    /// Transitions the footer `sync_status` cleanly out of `"Paired & uploading..."`
    /// once background uploads complete, preserving any schedule failure in its
    /// dedicated wrap-safe warning banner rather than freezing the upload status.
    fn update_sync_status_after_uploads(&mut self) {
        if self.checkout_inflight {
            return;
        }
        let inflight = self.subscriptions.iter().filter(|s| s.upload_inflight).count();
        if inflight > 0 {
            self.sync_status = format!(
                "Uploading {} source{} to PatchKeep...",
                inflight,
                if inflight == 1 { "" } else { "s" }
            );
            return;
        }
        if self.subscriptions.is_empty() {
            self.sync_status = "Nothing sent yet".into();
            return;
        }
        if self.subscriptions.iter().any(|s| s.mock_token_expired) {
            self.sync_status = "Re-pairing required".into();
        } else if self.subscriptions.iter().any(|s| s.last_error.is_some()) {
            self.sync_status = "Upload error — see tracked row".into();
        } else if self.subscriptions.iter().any(|s| s.mock_spooled) {
            self.sync_status = "Queued locally (will retry)".into();
        } else if self.subscriptions.iter().any(|s| s.schedule_failed) {
            self.sync_status = "Synced · schedule failed".into();
        } else {
            self.sync_status = "Up to date".into();
        }
    }

    /// Returns Some((sub_index, cadence, has_local_changes, mock_urgent, mock_open, source_id)) if tracked.
    fn tracked_match(&self, item: &ShelfItem) -> Option<(usize, String, bool, usize, usize, String)> {
        // Normalize filesystem-backed paths consistently with checkout so relative --root
        // shelf items match their canonicalized subscriptions.
        let norm_item_path = crate::schedule::normalize_target_path(&item.stack, &item.path);
        for (idx, sub) in self.subscriptions.iter().enumerate() {
            if sub.items.iter().any(|it| {
                it.stack == item.stack
                    && (it.path == item.path
                        || crate::schedule::normalize_target_path(&it.stack, &it.path) == norm_item_path)
            }) {
                return Some((
                    idx,
                    sub.cadence.clone(),
                    sub.has_local_changes,
                    sub.mock_urgent,
                    sub.mock_open,
                    sub.source_id.clone(),
                ));
            }
        }
        None
    }

    fn open_source_in_console(&mut self, ctx: &egui::Context, source_id: &str, source_name: &str) {
        let url = format!("https://app.patkp.com/source/{}", source_id);
        self.log_line(format!("[open] {} -> console", privacy::safe_log_source(source_id)));
        self.sync_status = format!("Opened {} in PatchKeep Console", source_name);
        ctx.open_url(egui::OpenUrl::new_tab(url));
    }

    fn poll_one_mock(&mut self, idx: usize) {
        if idx >= self.subscriptions.len() {
            return;
        }
        // In live mode, scan & upload entirely on the background thread.
        if self.live_mode {
            self.send_live_report_bg(idx, None);
            return;
        }
        let now = now_epoch();
        let (line, failed) = {
            let sub = &mut self.subscriptions[idx];
            let scan = privacy::scan_items_with_blobs(
                &sub.items,
                &self.host,
                &self.private_patterns,
                &self.decisions,
                &self.sbom_blobs,
            );
            if !scan.errors.is_empty() {
                let err_msg = scan.errors.join("; ");
                sub.last_error = Some(err_msg.clone());
                (
                    format!(
                        "[error] {} -> collection failed (previous snapshot preserved): {}",
                        sub.source_name, err_msg
                    ),
                    true,
                )
            } else {
                let unchanged = scan.content_digest == sub.last_digest;
                sub.last_error = None;
                sub.last_digest = scan.content_digest;
                sub.last_run_id = format!("run_{}", &sub.last_digest[..12]);
                sub.last_sent_epoch = now;
                sub.poll_count += 1;
                sub.ready_count = scan.ready.len();
                sub.waiting_count = scan.waiting.len();
                sub.held_count = scan.held.iter().filter(|h| h.decision != "track").count();
                sub.has_local_changes = false;
                (
                    format!(
                        "[local] {} -> {} ({})",
                        sub.source_name,
                        if unchanged { "unchanged" } else { "updated" },
                        sub.last_run_id
                    ),
                    false,
                )
            }
        };
        self.log_line(line);
        if failed {
            self.sync_status = "Collection error (previous snapshot preserved)".into();
            return;
        }
        if self.live_mode {
            self.send_live_report_bg(idx, None);
        } else {
            self.issue_claim_for_sub(idx, 0);
        }
        self.save_persisted_state();
        self.sync_status = if self.live_mode {
            "Sending inventory...".into()
        } else {
            "Matching claim...".into()
        };
    }

    /// Sends a real POST /v1/reports on a background thread for a paired live source.
    /// When `precomputed` is `Some(scan)`, reuses that fresh operation-scoped scan directly
    /// (already validated against the current `policy_gen`) instead of re-running extraction.
    fn send_live_report_bg(&mut self, idx: usize, precomputed: Option<privacy::ScanResult>) {
        self.send_live_report_bg_opts(idx, precomputed, false);
    }

    fn send_live_report_bg_opts(&mut self, idx: usize, precomputed: Option<privacy::ScanResult>, replay_only: bool) {
        if idx >= self.subscriptions.len() {
            return;
        }
        let st_path_opt = self.state_file_path();
        let (sid, items, report_tok, inbound_url, seq, spool_path, src_lock) = {
            let sub = &mut self.subscriptions[idx];
            if sub.upload_inflight {
                return;
            }
            let Some(tok) = sub.report_token.clone() else {
                let short_id = privacy::safe_log_source(&sub.source_id);
                self.log_line(format!("[live] {} has no Report token; pair first.", short_id));
                return;
            };
            // Acquire per-source lock before inspecting spool or allocating sequence so GUI
            // and --scheduled-refresh never overlap on the same source's spool/sequence.
            let src_lock = if self.live_mode {
                match crate::schedule::source_lock_path(&sub.source_id) {
                    Some(lp) => match crate::schedule::acquire_state_lock(&lp, std::time::Duration::from_millis(250)) {
                        Ok(g) => Some(g),
                        Err(_) => {
                            let short_id = privacy::safe_log_source(&sub.source_id);
                            self.log_line(format!(
                                "[live] {} upload already in progress by scheduled refresh; try again shortly.",
                                short_id
                            ));
                            return;
                        }
                    },
                    None => None,
                }
            } else {
                None
            };
            let url = sub
                .inbound_url
                .clone()
                .unwrap_or_else(|| "https://inbound.patkp.com".into());
            let sp = Self::spool_file_path(&sub.source_id);
            let replaying_spool = sp.as_ref().map(|p| p.is_file()).unwrap_or(false);
            if replay_only && !replaying_spool {
                // & Another process already retired/accepted the spool.
                // Reconcile allocated sequence AND explicit accepted_sequence + metadata separately
                // from disk — NEVER infer acceptance from spool absence.
                if let (Some(st_path), Some(lk_path)) =
                    (st_path_opt.as_ref(), crate::schedule::state_lock_path())
                {
                    if let Ok(prog) =
                        crate::schedule::read_persisted_progress_locked(st_path, &lk_path, &sub.source_id)
                    {
                        if prog.sequence > sub.sequence {
                            sub.sequence = prog.sequence;
                        }
                        if prog.accepted_sequence > sub.accepted_sequence {
                            sub.accepted_sequence = prog.accepted_sequence;
                            if !prog.last_run_id.is_empty() {
                                sub.last_run_id = prog.last_run_id;
                            }
                            if !prog.last_digest.is_empty() {
                                sub.last_digest = prog.last_digest;
                            }
                            if prog.last_sent_epoch > sub.last_sent_epoch {
                                sub.last_sent_epoch = prog.last_sent_epoch;
                            }
                            sub.ready_count = prog.ready_count;
                            sub.waiting_count = prog.waiting_count;
                            sub.held_count = prog.held_count;
                        }
                    }
                }
                sub.mock_spooled = false;
                sub.next_spool_retry_at = None;
                return;
            }
            if !replaying_spool {
                // Reconcile any overnight scheduled sequence increment before allocating next sequence.
                if let (Some(st_path), Some(lk_path)) =
                    (st_path_opt.as_ref(), crate::schedule::state_lock_path())
                {
                    if let Ok(prog) =
                        crate::schedule::read_persisted_progress_locked(st_path, &lk_path, &sub.source_id)
                    {
                        if prog.sequence > sub.sequence {
                            sub.sequence = prog.sequence;
                        }
                        if prog.accepted_sequence > sub.accepted_sequence {
                            sub.accepted_sequence = prog.accepted_sequence;
                        }
                    }
                }
                sub.sequence += 1;
            }
            let seq = sub.sequence;
            sub.upload_inflight = true;
            (
                sub.source_id.clone(),
                sub.items.clone(),
                tok,
                url,
                seq,
                sp,
                src_lock,
            )
        };
        let mut run_id = net::new_uuid_v4();
        let mut spooled_bodies: Option<Vec<String>> = None;
        let mut spooled_snapshot: Option<(String, usize, usize, usize)> = None;
        let mut effective_seq = seq;
        if let Some(ref sp) = spool_path {
            if let Ok(raw) = std::fs::read_to_string(sp) {
                if let Ok(doc) = json::parse(&raw) {
                    let s_run = doc.get("run_id").and_then(|v| v.as_str()).unwrap_or("");
                    let s_seq = match doc.get("sequence") {
                        Some(Json::Num(n)) if *n >= 1.0 => *n as u64,
                        _ => seq,
                    };
                    if let Some(arr) = doc.get("bodies").and_then(|v| v.as_arr()) {
                        let bodies: Vec<String> = arr
                            .iter()
                            .filter_map(|x| x.as_str().map(|s| s.to_string()))
                            .collect();
                        if !s_run.is_empty() && !bodies.is_empty() {
                            run_id = s_run.to_string();
                            effective_seq = s_seq;
                            spooled_bodies = Some(bodies);
                            let dig = doc.get("digest").and_then(|v| v.as_str()).unwrap_or("").to_string();
                            let rc = match doc.get("ready_count") { Some(Json::Num(n)) => *n as usize, _ => 0 };
                            let wc = match doc.get("waiting_count") { Some(Json::Num(n)) => *n as usize, _ => 0 };
                            let hc = match doc.get("held_count") { Some(Json::Num(n)) => *n as usize, _ => 0 };
                            if !dig.is_empty() {
                                spooled_snapshot = Some((dig, rc, wc, hc));
                            }
                        }
                    }
                }
            }
        }
        self.subscriptions[idx].last_run_id = run_id.clone();
        self.subscriptions[idx].active_run_id = Some(run_id.clone());
        self.subscriptions[idx].sequence = effective_seq;
        self.log_line(format!(
            "[http] POST {}/v1/reports ({} · seq {} · run {})...",
            inbound_url,
            privacy::safe_log_source(&sid),
            effective_seq,
            &run_id[..8.min(run_id.len())]
        ));

        let host = self.host.clone();
        let patterns = self.private_patterns.clone();
        let decisions = self.decisions.clone();
        let blobs = self.sbom_blobs.clone();
        let tx = self.live_report_tx.clone();
        let repaint_ctx = self.egui_ctx.clone();
        let state_path_bg = st_path_opt.clone();
        let lock_path_bg = crate::schedule::state_lock_path();
        let is_live_bg = self.live_mode;
        std::thread::spawn(move || {
            let _src_lock_guard = src_lock;
            let mut snapshot = spooled_snapshot;
            let bodies_res: Result<Vec<String>, String> = if let Some(b) = spooled_bodies {
                Ok(b)
            } else {
                let scan = match precomputed {
                    Some(s) => s,
                    None => privacy::scan_items_with_blobs(&items, &host, &patterns, &decisions, &blobs),
                };
                if !scan.errors.is_empty() {
                    Err(format!("collection failed: {}", scan.errors.join("; ")))
                } else {
                    snapshot = Some((
                        scan.content_digest.clone(),
                        scan.ready.len(),
                        scan.waiting.len(),
                        scan.held.len(),
                    ));
                    let collected_at = net::rfc3339_now_utc();
                    match net::build_report_chunks(&run_id, effective_seq, &collected_at, &scan) {
                        Ok(bodies) => {
                            // Persist exact report & snapshot atomically 0600 BEFORE sending; fail closed if persistence fails.
                            if let Some(ref sp) = spool_path {
                                let doc = json::obj_from([
                                    ("run_id", Json::Str(run_id.clone())),
                                    ("sequence", Json::Num(effective_seq as f64)),
                                    ("digest", Json::Str(scan.content_digest.clone())),
                                    ("ready_count", Json::Num(scan.ready.len() as f64)),
                                    ("waiting_count", Json::Num(scan.waiting.len() as f64)),
                                    ("held_count", Json::Num(scan.held.iter().filter(|h| h.decision != "track").count() as f64)),
                                    ("bodies", Json::Arr(bodies.iter().cloned().map(Json::Str).collect())),
                                ]);
                                if let Err(pe) = net::write_restricted_file(sp, doc.to_string_compact().as_bytes()) {
                                    Err(format!("spool persistence failed: {}", pe))
                                } else {
                                    Ok(bodies)
                                }
                            } else {
                                Ok(bodies)
                            }
                        }
                        Err(e) => Err(e),
                    }
                }
            };
            let mut persist_err: Option<String> = None;
            let spool_persisted = bodies_res.is_ok();
            let outcome = match bodies_res {
                Ok(bodies) => {
                    let res = net::post_report_chunks(&inbound_url, &report_tok, &bodies);
                    // & Finalize accepted/conflict/bad-request progress & spool retirement
                    // durably UNDER _src_lock_guard and propagate any persistence error to the GUI.
                    if is_live_bg {
                        if let (Some(ref st_p), Some(ref lk_p)) = (&state_path_bg, &lock_path_bg) {
                            let (dig, rc, wc, hc) = snapshot.clone().unwrap_or_default();
                            let pending = crate::schedule::PendingSpool {
                                run_id: run_id.clone(),
                                sequence: effective_seq,
                                bodies,
                                digest: dig,
                                ready_count: rc,
                                waiting_count: wc,
                                held_count: hc,
                            };
                            if let Err(pe) = crate::schedule::finalize_source_outcome(
                                st_p,
                                lk_p,
                                spool_path.as_deref(),
                                &sid,
                                &pending,
                                &res,
                                None,
                            ) {
                                persist_err = Some(pe);
                            }
                        }
                    } else if matches!(res, Ok(ReportOutcome::Accepted)) {
                        if let Some(ref sp) = spool_path {
                            let _ = std::fs::remove_file(sp);
                        }
                    }
                    res
                }
                Err(e) => Err(e),
            };
            let _ = tx.send(LiveReportEvent::Done {
                source_id: sid,
                run_id,
                outcome,
                spool_persisted,
                persist_err,
                snapshot,
            });
            if let Some(c) = repaint_ctx {
                c.request_repaint();
            }
        });
    }

    /// Drains completed live pairing, report upload, and claim-check events from background threads.
    fn drain_live_events(&mut self, ctx: &egui::Context) {
        let mut pair_done = false;
        let mut approved_bundle: Option<(PairBundle, bool)> = None;
        let mut pair_events = Vec::new();
        if let Some(ref rx) = self.live_pair_rx {
            while let Ok(ev) = rx.try_recv() {
                pair_events.push(ev);
            }
        }
        for ev in pair_events {
            match ev {
                LivePairEvent::CodeReady { user_code, verify_url } => {
                    self.log_line(format!(
                        "[pair] Code {} ready -> opening {}",
                        user_code, verify_url
                    ));
                    open_url_in_browser(&verify_url);
                    if let Some(ref mut p) = self.pairing {
                        p.pair_code = user_code;
                        p.verify_url = Some(verify_url);
                    }
                }
                LivePairEvent::Approved { bundle, scheduled } => {
                    pair_done = true;
                    approved_bundle = Some((bundle, scheduled));
                }
                LivePairEvent::Denied => {
                    pair_done = true;
                    if let Some(ref mut p) = self.pairing {
                        p.error_msg = Some("Pairing was denied in PatchKeep Console.".into());
                    }
                    self.log_line("[pair] Pairing denied in PatchKeep Console.".into());
                    self.sync_status = "Pairing denied".into();
                }
                LivePairEvent::Expired(reason) => {
                    pair_done = true;
                    let (msg, short) = match reason.as_str() {
                        "restarted" => (
                            "Server restarted while finishing pairing. Click Retry for a fresh code.",
                            "Pairing interrupted by server restart",
                        ),
                        "used" => (
                            "This pairing code was already used. Click Retry for a fresh code.",
                            "Pairing code already used",
                        ),
                        "not_found" => (
                            "This pairing code was not found or is no longer active. Click Retry for a fresh code.",
                            "Pairing code not found",
                        ),
                        _ => (
                            "This pairing code expired after 10 minutes. Click Retry for a fresh code.",
                            "Pairing code expired",
                        ),
                    };
                    if let Some(ref mut p) = self.pairing {
                        p.error_msg = Some(msg.into());
                    }
                    self.log_line(format!("[pair] {} ({})", short, reason));
                    self.sync_status = short.into();
                }
                LivePairEvent::Error(e) => {
                    pair_done = true;
                    if let Some(ref mut p) = self.pairing {
                        p.error_msg = Some(format!("Pairing failed: {}", e));
                    }
                    self.log_line(format!("[pair] Error: {}", e));
                    self.sync_status = format!("Pairing failed: {}", e);
                }
            }
        }
        if pair_done {
            self.live_pair_rx = None;
        }
        if let Some((bundle, scheduled)) = approved_bundle {
            self.pairing = None;
            self.finish_live_checkout(bundle, scheduled);
        }

        // Drain background live checkout completions (create_cli_source off UI thread)
        let mut clear_checkout_rx = false;
        let mut checkout_events: Vec<Result<LiveCheckoutEvent, mpsc::TryRecvError>> = Vec::new();
        if let Some(ref rx) = self.live_checkout_rx {
            loop {
                match rx.try_recv() {
                    Ok(ev) => checkout_events.push(Ok(ev)),
                    Err(mpsc::TryRecvError::Disconnected) => {
                        checkout_events.push(Err(mpsc::TryRecvError::Disconnected));
                        break;
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                }
            }
        }
        for item in checkout_events {
            match item {
                Ok(LiveCheckoutEvent::Progress { current, total, label }) => {
                    let msg = format!("Provisioning {}/{}: {}...", current, total, label);
                    self.checkout_progress = format!("Provisioning {}/{}...", current, total);
                    self.sync_status = msg;
                    ctx.request_repaint();
                }
                Ok(LiveCheckoutEvent::Done {
                    created,
                    policy_gen,
                    succeeded_item_ids,
                    failed_count,
                    errors,
                    updated_extract_cache,
                    summary_note,
                }) => {
                    clear_checkout_rx = true;
                    self.checkout_inflight = false;
                    self.checkout_progress.clear();
                    for (k, v) in updated_extract_cache {
                        if v.is_ok() {
                            self.extract_cache.insert(k, v);
                        }
                    }
                    if !summary_note.is_empty() {
                        self.log_line(summary_note);
                    }
                    for err in &errors {
                        self.log_line(format!("[checkout] {}", err));
                    }
                    let created_len = created.len();
                    // Determine scheduling intent strictly from the subscriptions created in THIS checkout.
                    let newly_scheduled = created
                        .iter()
                        .any(|(sub, _)| sub.cadence != "one-time" && sub.cadence != "manual");
                    let policy_fresh = policy_gen == self.policy_gen;
                    let mut created_uploads: Vec<(usize, Option<privacy::ScanResult>)> = Vec::new();
                    let mut created_indices: Vec<usize> = Vec::new();
                    for (sub, fresh_scan) in created {
                        self.subscriptions.push(sub);
                        let new_idx = self.subscriptions.len() - 1;
                        created_indices.push(new_idx);
                        created_uploads.push((
                            new_idx,
                            if policy_fresh { Some(fresh_scan) } else { None },
                        ));
                    }
                    for (i, precomputed_scan) in created_uploads {
                        self.send_live_report_bg(i, precomputed_scan);
                    }
                    self.basket.retain(|q| !succeeded_item_ids.contains(&q.item.id));
                    if self.basket.is_empty() {
                        self.basket_scan = None;
                    } else {
                        self.refresh_basket_scan();
                    }
                    // Check durable state persistence before registering the OS schedule.
                    let save_res = self.save_persisted_state_checked();
                    if self.live_mode && created_len > 0 && newly_scheduled {
                        let sched_res = match &save_res {
                            Err(err) => Err(format!(
                                "State save failed ({}) — schedule not installed",
                                crate::schedule::sanitize_schedule_error(err)
                            )),
                            Ok(()) => crate::schedule::install_daily_schedule(),
                        };
                        self.apply_schedule_install_result(&created_indices, sched_res);
                        let _ = self.save_persisted_state_checked();
                    } else if let Err(err) = &save_res {
                        self.log_line(format!("[state] save failed: {}", err));
                    }
                    if created_len == 0 && failed_count > 0 {
                        self.sync_status = format!(
                            "Could not provision {} source{} — open Console for details",
                            failed_count,
                            if failed_count == 1 { "" } else { "s" }
                        );
                        self.show_console = true;
                    } else if failed_count > 0 {
                        self.sync_status = format!(
                            "Uploading {} source{} ({} skipped/failed — see Console)",
                            created_len,
                            if created_len == 1 { "" } else { "s" },
                            failed_count
                        );
                    } else {
                        self.sync_status = "Paired & uploading to PatchKeep...".into();
                    }
                    ctx.request_repaint();
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    clear_checkout_rx = true;
                    if self.checkout_inflight {
                        self.checkout_inflight = false;
                        self.checkout_progress.clear();
                        self.sync_status = "Provisioning interrupted — please retry".into();
                        ctx.request_repaint();
                    }
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        if clear_checkout_rx {
            self.live_checkout_rx = None;
        }

        // Drain batched project summary completions
        while let Ok(LiveSummaryEvent::Done { token_key, outcome }) = self.live_summary_rx.try_recv() {
            self.summary_inflight.remove(&token_key);
            let now_inst = Instant::now();
            match outcome {
                Ok(SummaryOutcome::Ok { retry_after_seconds, sources }) => {
                    let mut by_id: BTreeMap<String, LiveSourceSummary> = BTreeMap::new();
                    for s in sources {
                        by_id.insert(s.source_id.clone(), s);
                    }
                    let mut any_pending = false;
                    for sub in &mut self.subscriptions {
                        if let Some(ss) = by_id.get(&sub.source_id) {
                            // Only apply/settle if server summary covers our committed sequence.
                            let covers_seq = ss.sequence >= sub.sequence || sub.sequence == 0;
                            let is_terminal_ok = matches!(ss.state.as_str(), "ready" | "partial");
                            let is_terminal_fail = matches!(ss.state.as_str(), "failed" | "superseded");
                            if covers_seq && is_terminal_ok && ss.counts.is_some() {
                                sub.has_summary = true;
                                // Clear only matching errors; preserve unrelated local collection/upload errors.
                                if sub.last_error.as_deref() == Some("Server matching failed for latest report") {
                                    sub.last_error = None;
                                }
                                if let Some(ref c) = ss.counts {
                                    sub.mock_urgent = c.urgent;
                                    sub.mock_open = c.open;
                                    sub.mock_malware = c.malware;
                                    sub.waiting_count = c.waiting;
                                    sub.mock_partial_gap = format_partial_gap_label(
                                        ss.state == "partial" || ss.partial_gap,
                                        c.unverified,
                                        sub.held_count,
                                        ss.feeds_healthy,
                                        0,
                                        c.waiting,
                                    );
                                }
                                // Do NOT overwrite last_sent_epoch with summary poll time.
                                sub.pending_claim = None;
                                self.recently_updated.insert(sub.source_id.clone(), now_inst);
                            } else if covers_seq && is_terminal_fail {
                                // Handle terminal failed/superseded summary states explicitly.
                                sub.pending_claim = None;
                                sub.has_summary = false;
                                sub.mock_partial_gap = Some(if ss.state == "failed" {
                                    "matching failed".into()
                                } else {
                                    "summary superseded".into()
                                });
                                if ss.state == "failed" {
                                    sub.last_error = Some("Server matching failed for latest report".into());
                                }
                            } else if covers_seq && ss.counts.is_none() && ss.state != "pending" {
                                // Non-pending unavailable summary (e.g. never_reported): do not keep stale green pill.
                                sub.has_summary = false;
                                sub.pending_claim = None;
                            } else if sub.pending_claim.is_some() {
                                any_pending = true;
                            }
                        }
                    }
                    let next_secs = if any_pending {
                        retry_after_seconds.clamp(3, 15)
                    } else {
                        retry_after_seconds.max(60)
                    };
                    self.next_project_summary_at = now_inst + std::time::Duration::from_secs(next_secs);
                    self.save_persisted_state();
                    ctx.request_repaint();
                }
                Ok(SummaryOutcome::RateLimited(secs)) => {
                    self.next_project_summary_at = now_inst + std::time::Duration::from_secs(secs.max(10));
                }
                Ok(SummaryOutcome::Unauthorized) => {
                    // Invalidate summary availability & stop polling the revoked token.
                    for sub in &mut self.subscriptions {
                        if let Some(ref sum_tok) = sub.summary_token {
                            let alert_url = sub
                                .alert_url
                                .clone()
                                .unwrap_or_else(|| "https://alert.patkp.com".into());
                            let k = format!("{}|{}", alert_url, sha256::sha256_hex(sum_tok.as_bytes()));
                            if k == token_key {
                                sub.summary_token = None;
                                sub.has_summary = false;
                                sub.pending_claim = None;
                                sub.mock_partial_gap = None;
                            }
                        }
                    }
                    self.log_line("[http] GET /v1/alerts/summary -> 401 Unauthorized (Summary token revoked; polling stopped)".into());
                    self.save_persisted_state();
                    ctx.request_repaint();
                }
                Err(_) => {
                    self.next_project_summary_at = now_inst + std::time::Duration::from_secs(30);
                }
            }
        }

        // Drain live POST /v1/reports completions
        while let Ok(LiveReportEvent::Done { source_id, run_id, outcome, spool_persisted, persist_err, snapshot }) = self.live_report_rx.try_recv() {
            let now_inst = Instant::now();
            let now_ep = now_epoch();
            let mut log_msg = String::new();
            let safe_sid = privacy::safe_log_source(&source_id);
            if let Some(sub) = self.subscriptions.iter_mut().find(|s| s.source_id == source_id) {
                // ignore stale report completions from superseded runs.
                if sub.active_run_id.as_deref() != Some(run_id.as_str()) {
                    continue;
                }
                sub.upload_inflight = false;
                sub.active_run_id = None;
                match outcome {
                    Ok(ReportOutcome::Accepted) => {
                        if let Some(pe) = persist_err {
                            // Server accepted, but local progress save failed (spool retained).
                            sub.mock_spooled = true;
                            sub.next_spool_retry_at = Some(now_inst + std::time::Duration::from_secs(30));
                            sub.last_error = Some(format!("Accepted by server, but local state save failed ({})", pe));
                            log_msg = format!(
                                "[http] POST /v1/reports ({}) -> 204 Accepted, but local state save failed ({}); spool retained",
                                safe_sid, pe
                            );
                        } else {
                            sub.mock_spooled = false;
                            sub.next_spool_retry_at = None;
                            sub.mock_token_expired = false;
                            sub.last_error = None;
                            sub.last_sent_epoch = now_ep;
                            sub.accepted_sequence = sub.accepted_sequence.max(sub.sequence);
                            sub.has_local_changes = false;
                            sub.poll_count += 1;
                            // Commit uploaded snapshot digest & counts after acknowledgment.
                            if let Some((dig, rc, wc, hc)) = snapshot {
                                sub.last_digest = dig;
                                sub.ready_count = rc;
                                sub.waiting_count = wc;
                                sub.held_count = hc;
                            }
                            log_msg = format!(
                                "[http] POST /v1/reports ({}) -> 204 Accepted (run {})",
                                safe_sid,
                                &run_id[..8.min(run_id.len())]
                            );
                        }
                        if sub.summary_token.is_some() {
                            self.next_project_summary_at = now_inst + std::time::Duration::from_secs(2);
                            sub.pending_claim = Some(PendingClaim {
                                claim_id: run_id.clone(),
                                state: "pending".into(),
                                started_at: now_inst,
                                settle_at: now_inst,
                                next_poll_at: now_inst + std::time::Duration::from_secs(2),
                                retry_after_secs: 5,
                                attempts: 0,
                                inflight: false,
                                target_urgent: sub.mock_urgent,
                                target_open: sub.mock_open,
                                target_malware: sub.mock_malware,
                                target_partial_gap: sub.mock_partial_gap.clone(),
                            });
                        }
                    }
                    Ok(ReportOutcome::Unauthorized) => {
                        sub.mock_token_expired = true;
                        sub.pending_claim = None;
                        // Stop automatic retry loop until user re-pairs (retain spool on disk for recovery).
                        sub.next_spool_retry_at = None;
                        log_msg = format!(
                            "[http] POST /v1/reports ({}) -> 401 Unauthorized (token expired; re-pair required)",
                            safe_sid
                        );
                    }
                    Ok(ReportOutcome::Conflict) => {
                        if let Some(pe) = persist_err {
                            // Conflict sequence floor could not be persisted; keep spool/recovery armed.
                            sub.mock_spooled = true;
                            sub.next_spool_retry_at = Some(now_inst + std::time::Duration::from_secs(30));
                            sub.last_error = Some(format!("409 Conflict; local state save failed ({})", pe));
                            log_msg = format!(
                                "[http] POST /v1/reports ({}) -> 409 Conflict, but local state save failed ({}); retrying",
                                safe_sid, pe
                            );
                        } else {
                            sub.sequence += 1;
                            sub.mock_spooled = false;
                            sub.next_spool_retry_at = None;
                            log_msg = format!(
                                "[http] POST /v1/reports ({}) -> 409 Conflict (sequence bumped to {}; click Refresh to retry)",
                                safe_sid, sub.sequence
                            );
                        }
                    }
                    Ok(ReportOutcome::Transient(code)) => {
                        // Retain spool & schedule bounded retry on transient 408/429/5xx.
                        sub.mock_spooled = true;
                        sub.next_spool_retry_at = Some(now_inst + std::time::Duration::from_secs(30));
                        sub.pending_claim = None;
                        log_msg = format!(
                            "[http] POST /v1/reports ({}) -> transient HTTP {} (retained in spool; retrying in 30s)",
                            safe_sid, code
                        );
                    }
                    Ok(ReportOutcome::Unconfirmed(code)) => {
                        sub.mock_spooled = spool_persisted;
                        sub.next_spool_retry_at = None;
                        sub.pending_claim = None;
                        sub.last_error = Some(format!("HTTP {} · refresh to retry", code));
                        log_msg = format!("[http] POST /v1/reports ({}) -> HTTP {} (unconfirmed)", safe_sid, code);
                    }
                    Ok(ReportOutcome::BadRequest(code)) => {
                        sub.last_error = Some(format!("HTTP {}", code));
                        sub.mock_spooled = false;
                        sub.next_spool_retry_at = None;
                        log_msg = format!(
                            "[http] POST /v1/reports ({}) -> HTTP {}",
                            safe_sid, code
                        );
                    }
                    Err(e) => {
                        sub.pending_claim = None;
                        if spool_persisted {
                            // Network error after durable spool write: arm replay_only retry timer.
                            sub.mock_spooled = true;
                            sub.next_spool_retry_at = Some(now_inst + std::time::Duration::from_secs(30));
                            log_msg = format!(
                                "[http] POST /v1/reports ({}) -> offline/spooled ({})",
                                safe_sid, e
                            );
                        } else {
                            // Pre-upload preparation/collection/spool-write error — show actionable error
                            // rather than falsely marking as spooled and silently clearing on retry.
                            sub.mock_spooled = false;
                            sub.next_spool_retry_at = None;
                            sub.last_error = Some(e.clone());
                            log_msg = format!(
                                "[live] {} preparation failed ({}; click Refresh to retry)",
                                safe_sid, e
                            );
                        }
                    }
                }
            }
            if !log_msg.is_empty() {
                self.log_line(log_msg);
            }
            self.recently_updated.insert(source_id, now_inst);
            self.update_sync_status_after_uploads();
            self.save_persisted_state();
            ctx.request_repaint();
        }

        // Drain live GET /v1/alerts/sources/{source_id}/claims/{run_id} completions
        while let Ok(LiveClaimEvent::Done { source_id, claim_id, outcome }) = self.live_claim_rx.try_recv() {
            let now_inst = Instant::now();
            let now_ep = now_epoch();
            let mut log_msg = String::new();
            let mut settled = false;
            if let Some(sub) = self.subscriptions.iter_mut().find(|s| s.source_id == source_id) {
                // ignore obsolete claim completions that do not match the active pending claim.
                if sub.pending_claim.as_ref().map(|c| c.claim_id.as_str()) != Some(claim_id.as_str()) {
                    continue;
                }
                match outcome {
                    Ok(ClaimOutcome::Ok(st)) => {
                        match st.state.as_str() {
                            "ready" | "partial" => {
                                sub.has_summary = true;
                                if let Some(c) = st.counts {
                                    sub.mock_urgent = c.urgent;
                                    sub.mock_open = c.open;
                                    sub.mock_malware = c.malware;
                                    sub.waiting_count = c.waiting;
                                    sub.mock_partial_gap = format_partial_gap_label(
                                        st.state == "partial",
                                        c.unverified,
                                        sub.held_count,
                                        st.feeds_healthy,
                                        st.waiting_groups,
                                        c.waiting,
                                    );
                                }
                                sub.last_sent_epoch = now_ep;
                                sub.pending_claim = None;
                                settled = true;
                                log_msg = format!(
                                    "[http] GET /v1/alerts/sources/{}/claims/{} -> 200 OK state={} (urgent={} open={} malware={})",
                                    &source_id[..8.min(source_id.len())],
                                    &claim_id[..8.min(claim_id.len())],
                                    st.state,
                                    sub.mock_urgent,
                                    sub.mock_open,
                                    sub.mock_malware
                                );
                            }
                            "failed" | "superseded" => {
                                sub.pending_claim = None;
                                settled = true;
                                if st.state == "failed" {
                                    sub.last_error = Some("Server matching failed; will retry automatically".into());
                                }
                                log_msg = format!(
                                    "[http] GET /v1/alerts/sources/{}/claims/{} -> 200 OK state={}",
                                    &source_id[..8.min(source_id.len())],
                                    &claim_id[..8.min(claim_id.len())],
                                    st.state
                                );
                            }
                            _ => {
                                // Still pending -> honor server retry_after_seconds (min 5s)
                                if let Some(ref mut claim) = sub.pending_claim {
                                    claim.inflight = false;
                                    claim.attempts += 1;
                                    claim.state = "matching".into();
                                    let wait = st.retry_after_seconds.max(5).min(30);
                                    claim.retry_after_secs = wait;
                                    claim.next_poll_at = now_inst + std::time::Duration::from_secs(wait);
                                    log_msg = format!(
                                        "[http] GET /v1/alerts/sources/{}/claims/{} -> 200 OK state=pending (retry in {}s)",
                                        &source_id[..8.min(source_id.len())],
                                        &claim_id[..8.min(claim_id.len())],
                                        wait
                                    );
                                }
                            }
                        }
                    }
                    Ok(ClaimOutcome::NotFound) => {
                        if let Some(ref mut claim) = sub.pending_claim {
                            claim.inflight = false;
                            claim.attempts += 1;
                            if claim.attempts >= 5 {
                                sub.pending_claim = None;
                                log_msg = format!(
                                    "[http] GET claim ({}) -> 404 Not Found (stopped polling)",
                                    sub.source_name
                                );
                            } else {
                                claim.next_poll_at = now_inst + std::time::Duration::from_secs(5);
                            }
                        }
                    }
                    Ok(ClaimOutcome::Unauthorized) => {
                        sub.summary_token = None;
                        sub.pending_claim = None;
                        log_msg = format!(
                            "[http] GET claim ({}) -> 401 Unauthorized (Summary token revoked; staying write-only)",
                            sub.source_name
                        );
                    }
                    Ok(ClaimOutcome::RateLimited(sec)) => {
                        if let Some(ref mut claim) = sub.pending_claim {
                            claim.inflight = false;
                            claim.retry_after_secs = sec.max(5);
                            claim.next_poll_at = now_inst + std::time::Duration::from_secs(sec.max(5));
                        }
                        log_msg = format!("[http] GET claim ({}) -> 429 Rate Limited (Retry-After {}s)", privacy::safe_log_source(&sub.source_id), sec);
                    }
                    Err(e) => {
                        if let Some(ref mut claim) = sub.pending_claim {
                            claim.inflight = false;
                            claim.next_poll_at = now_inst + std::time::Duration::from_secs(10);
                        }
                        log_msg = format!("[http] GET claim ({}) -> error: {}", privacy::safe_log_source(&sub.source_id), e);
                    }
                }
            }
            if !log_msg.is_empty() {
                self.log_line(log_msg);
            }
            if settled {
                self.recently_updated.insert(source_id, now_inst);
                self.save_persisted_state();
            }
            ctx.request_repaint();
        }
    }

    fn finish_live_checkout(&mut self, bundle: PairBundle, scheduled: bool) {
        let effective_cadence = if scheduled {
            if self.cadence == "manual" {
                "daily".to_string()
            } else {
                self.cadence.clone()
            }
        } else {
            "one-time".to_string()
        };
        let now = now_epoch();
        let effective_mode = if self.basket_requires_separate() {
            GroupMode::Separate
        } else {
            self.mode
        };
        // Resolve filesystem-backed scan targets (including go-binary & docker-tar) to
        // absolute paths so headless --scheduled-refresh works from any working directory.
        let groups: Vec<(String, String, Vec<ScanRequestItem>)> = match effective_mode {
            GroupMode::Combined => {
                let items = self
                    .basket
                    .iter()
                    .map(|q| ScanRequestItem {
                        id: q.item.id.clone(),
                        stack: q.item.stack.clone(),
                        path: crate::schedule::normalize_target_path(&q.item.stack, &q.item.path),
                        name: q.custom_name.clone(),
                        covers: q.item.covers.clone(),
                    })
                    .collect();
                vec![(self.combined_name.clone(), "requirement".into(), items)]
            }
            GroupMode::Separate => self
                .basket
                .iter()
                .map(|q| {
                    (
                        q.custom_name.clone(),
                        q.item.covers.clone(),
                        vec![ScanRequestItem {
                            id: q.item.id.clone(),
                            stack: q.item.stack.clone(),
                            path: crate::schedule::normalize_target_path(&q.item.stack, &q.item.path),
                            name: q.custom_name.clone(),
                            covers: q.item.covers.clone(),
                        }],
                    )
                })
                .collect(),
        };

        let console_origin = self.console_origin.clone();
        let host = self.host.clone();
        let patterns = self.private_patterns.clone();
        let decisions = self.decisions.clone();
        let checkout_policy_gen = self.policy_gen;
        let blobs = self.sbom_blobs.clone();
        let (tx, rx) = mpsc::channel();
        self.live_checkout_rx = Some(rx);
        let repaint_ctx = self.egui_ctx.clone();
        let total = groups.len();
        self.checkout_inflight = true;
        self.checkout_progress = format!("Provisioning 0/{}...", total);
        self.sync_status = format!("Provisioning {} source{} with PatchKeep...", total, if total == 1 { "" } else { "s" });

        // Run create_cli_source and fresh per-target extractions on a background worker (never block UI).
        std::thread::spawn(move || {
            let mut created = Vec::new();
            let mut succeeded_item_ids: BTreeSet<String> = BTreeSet::new();
            let mut failed_count = 0usize;
            let mut errors: Vec<String> = Vec::new();
            let mut newly_extracted_ok: BTreeMap<String, Result<extractor::ExtractPayload, String>> = BTreeMap::new();

            for (idx, (src_name, covers, grp_items)) in groups.into_iter().enumerate() {
                let _ = tx.send(LiveCheckoutEvent::Progress {
                    current: idx + 1,
                    total,
                    label: src_name.clone(),
                });
                if let Some(ref c) = repaint_ctx {
                    c.request_repaint();
                }

                // Always perform one fresh, independently validated extraction per extractor item
                // for checkout (never trust long-lived preview extract_cache as live collection evidence).
                let mut fresh_extracts: BTreeMap<String, Result<extractor::ExtractPayload, String>> = BTreeMap::new();
                for it in &grp_items {
                    if extractor::is_extractor_stack(&it.stack) {
                        let res = extractor::extract_stack(&it.stack, &it.path);
                        if res.is_ok() {
                            newly_extracted_ok.insert(it.id.clone(), res.clone());
                        }
                        fresh_extracts.insert(it.id.clone(), res);
                    }
                }

                let scan = privacy::scan_items_with_cache(
                    &grp_items,
                    &host,
                    &patterns,
                    &decisions,
                    &blobs,
                    &fresh_extracts,
                );
                if !scan.errors.is_empty() {
                    errors.push(format!(
                        "{}: local extraction failed ({} error{})",
                        privacy::safe_log_source(&src_name),
                        scan.errors.len(),
                        if scan.errors.len() == 1 { "" } else { "s" }
                    ));
                    failed_count += 1;
                    continue;
                }

                let (source_id, report_tok, inbound_url, display_name) = if bundle.mode == "project" {
                    match net::create_cli_source(&console_origin, &bundle.token, &src_name, &covers) {
                        Ok(cs) => (cs.source_id, cs.report_token, cs.inbound_url, src_name),
                        Err(e) => {
                            errors.push(format!("{}: create source failed ({})", privacy::safe_log_source(&src_name), e));
                            failed_count += 1;
                            continue;
                        }
                    }
                } else {
                    if idx > 0 {
                        errors.push(format!("{}: single-source pairing token cannot create additional sources", privacy::safe_log_source(&src_name)));
                        failed_count += 1;
                        continue;
                    }
                    let name = if !bundle.source_name.is_empty() {
                        bundle.source_name.clone()
                    } else {
                        src_name
                    };
                    (
                        bundle.source_id.clone(),
                        bundle.token.clone(),
                        bundle.inbound_url.clone(),
                        name,
                    )
                };

                for it in &grp_items {
                    succeeded_item_ids.insert(it.id.clone());
                }

                // In-memory SBOMs cannot be refreshed headlessly; keep them one-time
                // without disabling scheduling for file-backed sources in the same basket.
                let group_has_mem_sbom = grp_items.iter().any(|it| it.stack == "sbom-mem");
                let group_cadence = if group_has_mem_sbom && effective_cadence != "one-time" && effective_cadence != "manual" {
                    errors.push(format!(
                        "{}: in-memory SBOM uploaded as one-time (save SBOM to disk for automatic daily refresh)",
                        privacy::safe_log_source(&display_name)
                    ));
                    "one-time".to_string()
                } else {
                    effective_cadence.clone()
                };
                created.push((
                    MockSub {
                        source_id,
                        source_name: display_name,
                        cadence: group_cadence,
                        items: grp_items,
                        last_digest: scan.content_digest.clone(),
                        last_run_id: String::new(),
                        last_sent_epoch: now,
                        poll_count: 1,
                        ready_count: scan.ready.len(),
                        waiting_count: scan.waiting.len(),
                        held_count: scan.held.iter().filter(|h| h.decision != "track").count(),
                        has_local_changes: false,
                        report_token: Some(report_tok),
                        summary_token: bundle.summary_token.clone(),
                        inbound_url: Some(inbound_url),
                        alert_url: Some(bundle.alert_url.clone()),
                        sequence: 0,
                        accepted_sequence: 0,
                        mock_urgent: 0,
                        mock_open: 0,
                        mock_malware: 0,
                        mock_spooled: false,
                        mock_token_expired: false,
                        mock_partial_gap: None,
                        pending_claim: None,
                        last_error: None,
                        schedule_failed: false,
                        schedule_error: None,
                        has_summary: false,
                        active_run_id: None,
                        upload_inflight: false,
                        next_spool_retry_at: None,
                    },
                    scan,
                ));
            }

            let summary_note = if bundle.summary_token.is_some() {
                "[pair] Approved with Report + Alert Summary tokens (live claim-check active).".into()
            } else if bundle.summary_status == "limit" {
                "[pair] Approved write-only (16 Summary-token cap reached; revoke one in Console Preferences).".into()
            } else {
                "[pair] Approved write-only (Report token active).".into()
            };

            let _ = tx.send(LiveCheckoutEvent::Done {
                created,
                policy_gen: checkout_policy_gen,
                succeeded_item_ids,
                failed_count,
                errors,
                updated_extract_cache: newly_extracted_ok,
                summary_note,
            });
            if let Some(c) = repaint_ctx {
                c.request_repaint();
            }
        });
    }

    /// Simulates a local registration:
    /// 1) Write-only POST /v1/reports (Report token) -> 202 Accepted { claim_id, status: "queued", retry_after_seconds }
    /// 2) Async polling of GET /v1/alerts/claims/{claim_id} (separate Summary token) until "ready"
    fn issue_claim_for_sub(&mut self, idx: usize, stagger_idx: usize) {
        if idx >= self.subscriptions.len() {
            return;
        }
        let mode = self.mock_remote_mode;
        let now_inst = Instant::now();
        let now_ep = now_epoch();

        let (log_line, source_id) = {
            let sub = &mut self.subscriptions[idx];
            let sid = sub.source_id.clone();

            if sub.mock_token_expired {
                sub.pending_claim = None;
                (
                    format!(
                        "[http] POST /v1/reports ({}) -> 401 Unauthorized {{\"error\":\"token_expired\"}}",
                        sub.source_name
                    ),
                    sid,
                )
            } else if mode == MockRemoteMode::Offline {
                sub.mock_spooled = true;
                sub.pending_claim = None;
                (
                    format!(
                        "[http] POST /v1/reports ({}) -> offline (queued in local spool/)",
                        sub.source_name
                    ),
                    sid,
                )
            } else {
                let was_spooled = sub.mock_spooled;
                sub.mock_spooled = false;

                let h = sha256::sha256_hex(
                    format!("{}:{}:{}:{}", sub.source_id, sub.poll_count, now_ep, stagger_idx)
                        .as_bytes(),
                );
                let claim_id = format!("chk_{}", &h[..10]);

                let (initial_retry, settle_ms) = match mode {
                    MockRemoteMode::Normal => (1u64, 1800u64 + (stagger_idx as u64 % 5) * 450),
                    MockRemoteMode::HighLoad => (2u64, 9500u64 + (stagger_idx as u64 % 5) * 1400),
                    MockRemoteMode::Offline => (2u64, 2000u64),
                };

                // If a spooled source is now flushing online, settle cleanly to 0 known (or keep existing counts)
                let target_urgent = if was_spooled { 0 } else { sub.mock_urgent };
                let target_open = if was_spooled { 0 } else { sub.mock_open };
                let target_malware = if was_spooled { 0 } else { sub.mock_malware };
                let target_partial_gap = sub.mock_partial_gap.clone();

                sub.pending_claim = Some(PendingClaim {
                    claim_id: claim_id.clone(),
                    state: "queued".into(),
                    started_at: now_inst,
                    settle_at: now_inst + std::time::Duration::from_millis(settle_ms),
                    next_poll_at: now_inst + std::time::Duration::from_secs(initial_retry),
                    retry_after_secs: initial_retry,
                    attempts: 0,
                    inflight: false,
                    target_urgent,
                    target_open,
                    target_malware,
                    target_partial_gap,
                });

                let replay_note = if was_spooled { " [spooled replay]" } else { "" };
                (
                    format!(
                        "[http] POST /v1/reports ({}){} -> 202 Accepted {{\"claim_id\":\"{}\",\"sequence\":{},\"status\":\"queued\",\"retry_after_seconds\":{}}}",
                        sub.source_name, replay_note, claim_id, sub.poll_count, initial_retry
                    ),
                    sid,
                )
            }
        };

        self.log_line(log_line);
        self.recently_updated.insert(source_id, now_inst);
    }

    /// Non-blocking poll tick for all in-flight Claim Check IDs (GET /v1/alerts/sources/{id}/claims/{run_id}).
    fn tick_pending_claims(&mut self, ctx: &egui::Context) {
        let now_inst = Instant::now();
        if self.live_mode {
            // Bounded automatic replay for persisted spooled reports.
            let mut replay_indices = Vec::new();
            for (idx, sub) in self.subscriptions.iter().enumerate() {
                if sub.mock_spooled && !sub.upload_inflight {
                    if let Some(due) = sub.next_spool_retry_at {
                        if now_inst >= due {
                            replay_indices.push(idx);
                        }
                    }
                }
            }
            for idx in replay_indices {
                self.subscriptions[idx].next_spool_retry_at = Some(now_inst + std::time::Duration::from_secs(30));
                self.send_live_report_bg_opts(idx, None, true);
            }

            // Batched project-level GET /v1/alerts/summary polling (one request per unique Summary token).
            let mut token_groups: BTreeMap<String, (String, String)> = BTreeMap::new();
            let mut any_pending = false;
            for sub in &self.subscriptions {
                if sub.pending_claim.is_some() {
                    any_pending = true;
                }
                if let Some(ref sum_tok) = sub.summary_token {
                    let alert_url = sub
                        .alert_url
                        .clone()
                        .unwrap_or_else(|| "https://alert.patkp.com".into());
                    let key = format!("{}|{}", alert_url, sha256::sha256_hex(sum_tok.as_bytes()));
                    token_groups.entry(key).or_insert((alert_url, sum_tok.clone()));
                }
            }
            let has_tokens = !token_groups.is_empty();
            if has_tokens && now_inst >= self.next_project_summary_at {
                for (key, (alert_url, sum_tok)) in token_groups {
                    if self.summary_inflight.insert(key.clone()) {
                        let tx = self.live_summary_tx.clone();
                        let repaint_ctx = ctx.clone();
                        std::thread::spawn(move || {
                            let outcome = net::fetch_summary(&alert_url, &sum_tok);
                            let _ = tx.send(LiveSummaryEvent::Done {
                                token_key: key,
                                outcome,
                            });
                            repaint_ctx.request_repaint();
                        });
                    }
                }
                self.next_project_summary_at = now_inst + std::time::Duration::from_secs(if any_pending { 5 } else { 60 });
            }
            // Schedule repaint at the earliest outstanding deadline so idle apps still wake.
            let mut next_wake: Option<Instant> = None;
            if has_tokens {
                next_wake = Some(self.next_project_summary_at);
            }
            for sub in &self.subscriptions {
                if sub.mock_spooled && !sub.upload_inflight {
                    if let Some(due) = sub.next_spool_retry_at {
                        next_wake = Some(match next_wake {
                            Some(cur) => cur.min(due),
                            None => due,
                        });
                    }
                }
            }
            if any_pending || !self.summary_inflight.is_empty() {
                ctx.request_repaint_after(std::time::Duration::from_millis(250));
            } else if let Some(wake) = next_wake {
                let dur = wake.saturating_duration_since(now_inst).max(std::time::Duration::from_millis(250));
                ctx.request_repaint_after(dur);
            }
            return;
        }
        let now_ep = now_epoch();
        let mut any_pending = false;
        let mut logs: Vec<String> = Vec::new();
        let mut settled_ids: Vec<String> = Vec::new();

        for sub in &mut self.subscriptions {
            let mut settled = false;
            if let Some(ref mut claim) = sub.pending_claim {
                any_pending = true;
                if now_inst >= claim.next_poll_at {
                    claim.attempts += 1;
                    if now_inst >= claim.settle_at {
                        sub.mock_urgent = claim.target_urgent;
                        sub.mock_open = claim.target_open;
                        sub.mock_malware = claim.target_malware;
                        sub.mock_partial_gap = claim.target_partial_gap.clone();
                        sub.last_sent_epoch = now_ep;
                        logs.push(format!(
                            "[http] GET /v1/alerts/claims/{} ({}) -> 200 OK {{\"state\":\"ready\",\"summary\":{{\"urgent\":{},\"open\":{},\"malware\":{},\"waiting\":{}}}}}",
                            claim.claim_id,
                            sub.source_name,
                            sub.mock_urgent,
                            sub.mock_open,
                            sub.mock_malware,
                            sub.waiting_count
                        ));
                        settled_ids.push(sub.source_id.clone());
                        settled = true;
                    } else {
                        claim.state = "matching".into();
                        claim.retry_after_secs = (claim.retry_after_secs * 2).min(8);
                        claim.next_poll_at =
                            now_inst + std::time::Duration::from_secs(claim.retry_after_secs);
                        logs.push(format!(
                            "[http] GET /v1/alerts/claims/{} ({}) -> 200 OK {{\"state\":\"matching\",\"attempt\":{},\"retry_after_seconds\":{}}}",
                            claim.claim_id,
                            sub.source_name,
                            claim.attempts,
                            claim.retry_after_secs
                        ));
                    }
                }
            }
            if settled {
                sub.pending_claim = None;
            }
        }

        for l in logs {
            self.log_line(l);
        }
        if !settled_ids.is_empty() {
            for sid in settled_ids {
                self.recently_updated.insert(sid, now_inst);
            }
            self.save_persisted_state();
            let remaining = self
                .subscriptions
                .iter()
                .filter(|s| s.pending_claim.is_some())
                .count();
            if remaining == 0 {
                let total = self.subscriptions.len();
                self.last_scan_summary = format!("{} sources synced", total);
                self.sync_status = self.last_scan_summary.clone();
            }
        }

        if any_pending {
            ctx.request_repaint_after(std::time::Duration::from_millis(200));
        }
    }

    /// Simulates a brand-new advisory matching one of the tracked sources on the Alert endpoint.
    fn simulate_new_advisory(&mut self) {
        self.mock_advisory_seq += 1;
        let target_idx = self
            .subscriptions
            .iter()
            .position(|s| {
                !s.mock_token_expired && !s.mock_spooled && s.ready_count > 0 && s.mock_urgent == 0 && s.mock_malware == 0
            })
            .or_else(|| {
                self.subscriptions
                    .iter()
                    .position(|s| !s.mock_token_expired && s.ready_count > 0)
            });

        let Some(idx) = target_idx else {
            self.log_line("[sim] No eligible ready source to receive a new advisory.".into());
            return;
        };

        let now_inst = Instant::now();
        let now_ep = now_epoch();
        let (log_line, sid) = {
            let sub = &mut self.subscriptions[idx];
            sub.mock_spooled = false;
            let h = sha256::sha256_hex(
                format!("adv:{}:{}", sub.source_id, self.mock_advisory_seq).as_bytes(),
            );
            let claim_id = format!("chk_{}", &h[..10]);
            let next_urgent = sub.mock_urgent + 1;
            let next_open = sub.mock_open + 2;
            let delay_ms = match self.mock_remote_mode {
                MockRemoteMode::HighLoad => 8000,
                _ => 1800,
            };
            sub.pending_claim = Some(PendingClaim {
                claim_id: claim_id.clone(),
                state: "matching".into(),
                started_at: now_inst,
                settle_at: now_inst + std::time::Duration::from_millis(delay_ms),
                next_poll_at: now_inst + std::time::Duration::from_secs(1),
                retry_after_secs: 1,
                attempts: 0,
                inflight: false,
                target_urgent: next_urgent,
                target_open: next_open,
                target_malware: sub.mock_malware,
                target_partial_gap: sub.mock_partial_gap.clone(),
            });
            sub.last_sent_epoch = now_ep;
            (
                format!(
                    "[sim] Feed update triggered for {} -> polling GET /v1/alerts/claims/{} (will settle to {} urgent · {} open)",
                    sub.source_name, claim_id, next_urgent, next_open
                ),
                sub.source_id.clone(),
            )
        };
        self.log_line(log_line);
        self.recently_updated.insert(sid, now_inst);
    }

    fn all_items(&self) -> Vec<ShelfItem> {
        let mut v = self.shelf.clone();
        v.extend(self.custom_sboms.clone());
        v
    }

    fn mark_copied(&mut self, key: String, ctx: &egui::Context) {
        self.copied_feedback = Some((key, Instant::now()));
        ctx.request_repaint_after(std::time::Duration::from_millis(1450));
    }

    fn is_copied(&self, key: &str) -> bool {
        if let Some((ref k, t)) = self.copied_feedback {
            k == key && t.elapsed().as_millis() < 1400
        } else {
            false
        }
    }

    fn log_line(&mut self, msg: String) {
        self.console_log.push(msg);
        if self.console_log.len() > 200 {
            self.console_log.drain(0..50);
        }
    }

    fn add_folder_path(&mut self, raw: &str) {
        self.folder_error = None;
        let path = expand_tilde(raw.trim());
        if !path.is_dir() {
            self.folder_error = Some(format!("Directory not found: {}", path.display()));
            return;
        }
        if !self.watched_roots.contains(&path) {
            self.watched_roots.push(path.clone());
        }
        self.root_input = path.to_string_lossy().to_string();
        self.rebuild_shelf();
        self.show_folder_modal = false;
        self.filter = ViewFilter::All;
        self.log_line(format!("Added folder {} ({} total items)", path.display(), self.shelf.len()));
    }

    fn start_background_rescan(&mut self) {
        if self.rescan_rx.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.rescan_rx = Some(rx);
        self.active_scan_source = None;
        self.active_scan_status = "Discovering local manifests & OS packages...".into();
        self.scanned_this_pass.clear();
        self.scan_total_this_pass = self.subscriptions.len();
        self.scan_changed_this_pass = 0;
        self.sync_status = "Scanning local files...".into();

        let roots = self.watched_roots.clone();
        let host = self.host.clone();
        let subs = self.subscriptions.clone();
        let patterns = self.private_patterns.clone();
        let decisions = self.decisions.clone();
        let scan_policy_gen = self.policy_gen;
        let blobs = self.sbom_blobs.clone();

        std::thread::spawn(move || {
            let now = now_epoch();

            // 1. Stream through each tracked source with visible live status + row highlight
            for mut sub in subs {
                let first_stack = sub.items.first().map(|i| i.stack.as_str()).unwrap_or("local");
                let step_msg = match first_stack {
                    "homebrew" => "Reading Homebrew Cellar & Caskroom receipts...",
                    "os" => "Probing local OS version & build...",
                    "cargo" => "Parsing Cargo.lock & hashing crates...",
                    "golang" => "Parsing go.mod & declared Go floor...",
                    "npm" | "pnpm" | "yarn" => "Parsing lockfile & checking private registries...",
                    "sbom" | "sbom-mem" => "Validating SBOM PURLs & privacy exclusions...",
                    "k8s-workload" => "Inspecting Kubernetes workload & OCI image...",
                    "docker-container" | "oci-image" | "oci-tar" => "Extracting container image packages...",
                    "go-binary" => "Inspecting Go binary build info...",
                    _ => "Reading local manifest & computing SHA-256...",
                };
                let _ = tx.send(ScanEvent::Step {
                    source_id: Some(sub.source_id.clone()),
                    status: step_msg.into(),
                });
                std::thread::sleep(std::time::Duration::from_millis(65));

                let scan = privacy::scan_items_with_blobs(
                    &sub.items,
                    &host,
                    &patterns,
                    &decisions,
                    &blobs,
                );
                let (changed, log_line) = if !scan.errors.is_empty() {
                    let err_msg = scan.errors.join("; ");
                    sub.last_error = Some(err_msg.clone());
                    (
                        false,
                        format!(
                            "[error] {} -> collection failed (previous snapshot preserved): {}",
                            privacy::safe_log_source(&sub.source_id),
                            err_msg
                        ),
                    )
                } else {
                    let unchanged = scan.content_digest == sub.last_digest;
                    sub.last_error = None;
                    sub.last_digest = scan.content_digest.clone();
                    sub.last_run_id = format!("run_{}", &sub.last_digest[..12]);
                    sub.last_sent_epoch = now;
                    sub.poll_count += 1;
                    sub.ready_count = scan.ready.len();
                    sub.waiting_count = scan.waiting.len();
                    sub.held_count = scan.held.iter().filter(|h| h.decision != "track").count();
                    sub.has_local_changes = false;
                    (
                        !unchanged,
                        format!(
                            "[poll] {} -> {} ({})",
                            privacy::safe_log_source(&sub.source_id),
                            if unchanged { "unchanged" } else { "updated" },
                            sub.last_run_id
                        ),
                    )
                };
                let precomputed = if scan.errors.is_empty() { Some(scan) } else { None };
                let _ = tx.send(ScanEvent::SourceDone {
                    source_id: sub.source_id.clone(),
                    updated: sub,
                    changed,
                    log_line,
                    scan: precomputed,
                    policy_gen: scan_policy_gen,
                });
            }

            // 2. Refresh local workspace & machine shelf with granular live status
            let mut combined = Vec::new();
            let mut seen = BTreeSet::new();
            for root in &roots {
                let folder_name = root
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("workspace");
                let _ = tx.send(ScanEvent::Step {
                    source_id: None,
                    status: format!("Checking {} & untracked manifests...", folder_name),
                });
                for item in discover::discover_shelf(root, &host) {
                    if seen.insert(item.id.clone()) {
                        combined.push(item);
                    }
                }
            }
            let _ = tx.send(ScanEvent::Finished {
                shelf: combined,
                log_line: None,
            });
        });
    }

    fn rebuild_shelf(&mut self) {
        let mut combined = Vec::new();
        let mut seen = BTreeSet::new();
        for root in &self.watched_roots {
            for item in discover::discover_shelf(root, &self.host) {
                if seen.insert(item.id.clone()) {
                    combined.push(item);
                }
            }
        }
        self.shelf = combined;
        self.inspect_cache.clear();
    }

    /// Launches native OS folder picker on a background thread so the GUI event loop never blocks.
    fn pick_folder_native(&mut self) {
        if self.folder_picker_rx.is_some() {
            return;
        }
        #[cfg(target_os = "macos")]
        {
            let (tx, rx) = mpsc::channel();
            self.folder_picker_rx = Some(rx);
            std::thread::spawn(move || {
                let chosen = std::process::Command::new("osascript")
                    .args([
                        "-e",
                        "POSIX path of (choose folder with prompt \"Select a repository or workspace folder to scan offline\")",
                    ])
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                    .filter(|s| !s.is_empty());
                let _ = tx.send(chosen);
            });
            return;
        }
        #[cfg(not(target_os = "macos"))]
        {
            self.folder_error = None;
            self.folder_path_input.clear();
            self.show_folder_modal = true;
        }
    }

    fn pick_sbom_file_native(&mut self) {
        if self.sbom_picker_rx.is_some() {
            return;
        }
        #[cfg(target_os = "macos")]
        {
            let (tx, rx) = mpsc::channel();
            self.sbom_picker_rx = Some(rx);
            std::thread::spawn(move || {
                let chosen = std::process::Command::new("osascript")
                    .args([
                        "-e",
                        "POSIX path of (choose file of type {\"public.json\"} with prompt \"Select a CycloneDX, SPDX, or PatchKeep JSON SBOM\")",
                    ])
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                    .filter(|s| !s.is_empty());
                let _ = tx.send(chosen);
            });
        }
    }

    fn inspect_item(&mut self, item: &ShelfItem, force: bool) {
        if !force && (self.inspect_cache.contains_key(&item.id) || self.inspecting_ids.contains(&item.id)) {
            return;
        }
        if extractor::is_extractor_stack(&item.stack) && (force || !self.extract_cache.contains_key(&item.id)) {
            if force {
                self.inspect_cache.remove(&item.id);
            }
            self.extract_gen_counter = self.extract_gen_counter.wrapping_add(1);
            let gen = self.extract_gen_counter;
            self.extract_gens.insert(item.id.clone(), gen);
            self.inspecting_ids.insert(item.id.clone());
            let id = item.id.clone();
            let stack = item.stack.clone();
            let path = item.path.clone();
            let tx = self.inspect_tx.clone();
            let repaint_ctx = self.egui_ctx.clone();
            std::thread::spawn(move || {
                let res = extractor::extract_stack(&stack, &path);
                let _ = tx.send((id, gen, res));
                if let Some(c) = repaint_ctx {
                    c.request_repaint();
                }
            });
            return;
        }
        let req = ScanRequestItem {
            id: item.id.clone(),
            stack: item.stack.clone(),
            path: item.path.clone(),
            name: item.suggested_name.clone(),
            covers: item.covers.clone(),
        };
        let res = privacy::scan_items_with_cache(
            &[req],
            &self.host,
            &self.private_patterns,
            &self.decisions,
            &self.sbom_blobs,
            &self.extract_cache,
        );
        self.inspect_cache.insert(item.id.clone(), res);
    }

    fn basket_requires_separate(&self) -> bool {
        // Extractor stacks and in-memory SBOMs require separate sources so a memory-only
        // SBOM never forces file-backed manifests in the same basket into one-time mode.
        self.basket
            .iter()
            .any(|q| extractor::is_extractor_stack(&q.item.stack) || q.item.stack == "sbom-mem")
    }

    fn refresh_basket_scan(&mut self) {
        if self.basket.is_empty() {
            self.basket_scan = None;
            return;
        }
        if self.basket_requires_separate() {
            self.mode = GroupMode::Separate;
        }
        let mut items: Vec<ScanRequestItem> = Vec::new();
        let mut to_inspect: Vec<ShelfItem> = Vec::new();
        for q in &self.basket {
            if extractor::is_extractor_stack(&q.item.stack) && !self.extract_cache.contains_key(&q.item.id) {
                to_inspect.push(q.item.clone());
                continue;
            }
            items.push(ScanRequestItem {
                id: q.item.id.clone(),
                stack: q.item.stack.clone(),
                path: q.item.path.clone(),
                name: q.custom_name.clone(),
                covers: q.item.covers.clone(),
            });
        }
        for it in to_inspect {
            self.inspect_item(&it, false);
        }
        self.basket_scan = Some(privacy::scan_items_with_cache(
            &items,
            &self.host,
            &self.private_patterns,
            &self.decisions,
            &self.sbom_blobs,
            &self.extract_cache,
        ));
    }

    fn is_queued(&self, id: &str) -> bool {
        self.basket.iter().any(|q| q.item.id == id)
    }

    fn toggle_queue(&mut self, item: &ShelfItem) {
        if let Some(pos) = self.basket.iter().position(|q| q.item.id == item.id) {
            self.basket.remove(pos);
        } else {
            self.basket.push(QueuedItem {
                item: item.clone(),
                custom_name: item.suggested_name.clone(),
            });
        }
        self.refresh_basket_scan();
    }

    fn add_sbom_from_path(&mut self, raw: &str) {
        self.sbom_error = None;
        let p = expand_tilde(raw.trim());
        let Ok(content) = std::fs::read_to_string(&p) else {
            self.sbom_error = Some(format!("Could not read file: {}", p.display()));
            return;
        };
        let (rows, fmt) = match parsers::parse_sbom(&content) {
            Ok(v) => v,
            Err(e) => {
                self.sbom_error = Some(e);
                return;
            }
        };
        let fname = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("sbom.json")
            .to_string();
        let id = format!(
            "sbom:path:{}",
            &sha256::sha256_hex(p.to_string_lossy().as_bytes())[..10]
        );
        let item = ShelfItem {
            id: id.clone(),
            category: "sbom".into(),
            title: format!("{} · {}", fmt, fname),
            // neutral default console source name so private local filenames never leave the machine.
            suggested_name: format!("{} · sbom", self.host.machine_label),
            stack: "sbom".into(),
            covers: "other".into(),
            path: p.to_string_lossy().to_string(),
            rel_path: p.to_string_lossy().to_string(),
            status: "covered".into(),
            summary: format!("{} component{}", rows.len(), if rows.len() == 1 { "" } else { "s" }),
            approx_count: rows.len(),
        };
        if !self.custom_sboms.iter().any(|x| x.id == id) {
            self.custom_sboms.push(item.clone());
        }
        self.show_sbom_modal = false;
        self.expanded.insert(id);
        self.inspect_item(&item, true);
        self.log_line(format!("Loaded {} ({} components) from {}", fmt, rows.len(), p.display()));
    }

    fn add_sbom_from_memory(&mut self, filename: &str, content: String) {
        self.sbom_error = None;
        let (rows, fmt) = match parsers::parse_sbom(&content) {
            Ok(v) => v,
            Err(e) => {
                self.sbom_error = Some(e);
                return;
            }
        };
        let hash = sha256::sha256_hex(content.as_bytes());
        let key = format!("mem://{}", &hash[..12]);
        self.sbom_blobs.insert(key.clone(), content);
        let id = format!("sbom:mem:{}", &hash[..12]);
        let item = ShelfItem {
            id: id.clone(),
            category: "sbom".into(),
            title: format!("{} · {}", fmt, filename),
            // neutral default console source name so private local filenames never leave the machine.
            suggested_name: format!("{} · sbom", self.host.machine_label),
            stack: "sbom-mem".into(),
            covers: "other".into(),
            path: key,
            rel_path: format!("Imported: {} (local memory)", filename),
            status: "covered".into(),
            summary: format!("{} component{}", rows.len(), if rows.len() == 1 { "" } else { "s" }),
            approx_count: rows.len(),
        };
        if !self.custom_sboms.iter().any(|x| x.id == id) {
            self.custom_sboms.push(item.clone());
        }
        self.show_sbom_modal = false;
        self.expanded.insert(id);
        self.inspect_item(&item, true);
        self.log_line(format!("Loaded {} ({} components) from {}", fmt, rows.len(), filename));
    }

    fn start_mock_checkout(&mut self, scheduled: bool) {
        if self.basket.is_empty() {
            return;
        }
        if self.live_mode {
            let origin = self.console_origin.clone();
            let (tx, rx) = mpsc::channel();
            self.live_pair_rx = Some(rx);
            self.pairing = Some(PairingAnim {
                started: Instant::now(),
                pair_code: "····-····".into(),
                verify_url: None,
                scheduled,
                live: true,
                error_msg: None,
            });
            self.log_line(format!("[pair] Starting browser pairing with {}...", origin));
            std::thread::spawn(move || {
                match net::start_pair(&origin) {
                    Err(e) => {
                        let _ = tx.send(LivePairEvent::Error(e));
                    }
                    Ok(init) => {
                        let _ = tx.send(LivePairEvent::CodeReady {
                            user_code: init.user_code.clone(),
                            verify_url: init.verify_url.clone(),
                        });
                        for _ in 0..180 {
                            std::thread::sleep(std::time::Duration::from_secs(2));
                            match net::poll_pair(&origin, &init.pair_id, &init.poll_secret) {
                                Ok(PairPollOutcome::Pending) => continue,
                                Ok(PairPollOutcome::Denied) => {
                                    let _ = tx.send(LivePairEvent::Denied);
                                    return;
                                }
                                Ok(PairPollOutcome::Expired(reason)) => {
                                    let _ = tx.send(LivePairEvent::Expired(reason));
                                    return;
                                }
                                Ok(PairPollOutcome::Approved(bundle)) => {
                                    let _ = tx.send(LivePairEvent::Approved { bundle, scheduled });
                                    return;
                                }
                                Err(_) => continue,
                            }
                        }
                        let _ = tx.send(LivePairEvent::Error("pairing timed out".into()));
                    }
                }
            });
            return;
        }
        let now = now_epoch();
        let h = sha256::sha256_hex(format!("pair:{}", now).as_bytes());
        let code = format!(
            "{}-{}",
            h[0..4].to_ascii_uppercase(),
            h[4..8].to_ascii_uppercase()
        );
        self.pairing = Some(PairingAnim {
            started: Instant::now(),
            pair_code: code,
            verify_url: None,
            scheduled,
            live: false,
            error_msg: None,
        });
    }

    fn finish_mock_checkout(&mut self, scheduled: bool) {
        let effective_cadence = if scheduled {
            if self.cadence == "manual" {
                "daily".to_string()
            } else {
                self.cadence.clone()
            }
        } else {
            "one-time".to_string()
        };
        let now = now_epoch();
        let groups: Vec<(String, Vec<ScanRequestItem>)> = match self.mode {
            GroupMode::Combined => {
                let items = self
                    .basket
                    .iter()
                    .map(|q| ScanRequestItem {
                        id: q.item.id.clone(),
                        stack: q.item.stack.clone(),
                        path: q.item.path.clone(),
                        name: q.custom_name.clone(),
                        covers: q.item.covers.clone(),
                    })
                    .collect();
                vec![(self.combined_name.clone(), items)]
            }
            GroupMode::Separate => self
                .basket
                .iter()
                .map(|q| {
                    (
                        q.custom_name.clone(),
                        vec![ScanRequestItem {
                            id: q.item.id.clone(),
                            stack: q.item.stack.clone(),
                            path: q.item.path.clone(),
                            name: q.custom_name.clone(),
                            covers: q.item.covers.clone(),
                        }],
                    )
                })
                .collect(),
        };

        let mut created_count = 0usize;
        let mut failed_count = 0usize;
        let mut succeeded_item_ids: BTreeSet<String> = BTreeSet::new();
        for (idx, (src_name, grp_items)) in groups.into_iter().enumerate() {
            let scan = privacy::scan_items_with_blobs(
                &grp_items,
                &self.host,
                &self.private_patterns,
                &self.decisions,
                &self.sbom_blobs,
            );
            if !scan.errors.is_empty() {
                failed_count += 1;
                self.log_line(format!(
                    "[error] {} -> checkout skipped (collection failed): {}",
                    src_name,
                    scan.errors.join("; ")
                ));
                continue;
            }
            for it in &grp_items {
                succeeded_item_ids.insert(it.id.clone());
            }
            created_count += 1;
            let h = sha256::sha256_hex(format!("{}:{}:{}", src_name, now, idx).as_bytes());
            let source_id = format!(
                "{}-{}-{}-{}-{}",
                &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32]
            );
            let run_id = format!("run_{}", &scan.content_digest[..12]);
            self.log_line(format!(
                "[{}] {} -> accepted ({}) [{} monitored, {} waiting, {} kept local]",
                if scheduled { "send+schedule" } else { "send-once" },
                src_name,
                run_id,
                scan.ready.len(),
                scan.waiting.len(),
                scan.held.len()
            ));
            let mock_open = if scan.ready.len() > 50 { 3 } else { 0 };
            let mock_urgent = if scan.ready.len() > 50 { 1 } else { 0 };
            self.subscriptions.push(MockSub {
                source_id,
                source_name: src_name,
                cadence: effective_cadence.clone(),
                items: grp_items,
                last_digest: scan.content_digest,
                last_run_id: run_id,
                last_sent_epoch: now,
                poll_count: 1,
                ready_count: scan.ready.len(),
                waiting_count: scan.waiting.len(),
                held_count: scan.held.iter().filter(|h| h.decision != "track").count(),
                has_local_changes: false,
                report_token: None,
                summary_token: None,
                inbound_url: None,
                alert_url: None,
                sequence: 1,
                accepted_sequence: 1,
                mock_urgent,
                mock_open,
                mock_malware: 0,
                mock_spooled: false,
                mock_token_expired: false,
                mock_partial_gap: None,
                pending_claim: None,
                last_error: None,
                schedule_failed: false,
                schedule_error: None,
                has_summary: true,
                active_run_id: None,
                upload_inflight: false,
                next_spool_retry_at: None,
            });
            let new_idx = self.subscriptions.len() - 1;
            self.issue_claim_for_sub(new_idx, idx);
        }
        if failed_count == 0 {
            self.basket.clear();
            self.basket_scan = None;
        } else {
            // Remove succeeded items so retrying after fixing failed manifests never duplicates subscriptions.
            self.basket.retain(|q| !succeeded_item_ids.contains(&q.item.id));
            self.refresh_basket_scan();
        }
        self.save_persisted_state();
        self.sync_status = if failed_count > 0 {
            format!(
                "Checked out {} source{}, {} failed collection",
                created_count,
                if created_count == 1 { "" } else { "s" },
                failed_count
            )
        } else {
            format!(
                "Checked out {} source{} (mock)",
                created_count,
                if created_count == 1 { "" } else { "s" }
            )
        };
    }

    fn basket_cube_spec(&self) -> FourBoxSpec {
        if self.basket.is_empty() {
            return FourBoxSpec::crown();
        }
        let has_machine = self.basket.iter().any(|q| q.item.category == "machine");
        let has_repo = self.basket.iter().any(|q| q.item.category != "machine");
        let has_held = self
            .basket_scan
            .as_ref()
            .map(|s| !s.held.is_empty())
            .unwrap_or(false);
        let has_waiting = has_machine
            || self
                .basket_scan
                .as_ref()
                .map(|s| !s.waiting.is_empty())
                .unwrap_or(false);
        FourBoxSpec {
            back: BoxSpec::new(
                if has_machine { BoxColor::Amber } else { BoxColor::Forest },
                if has_machine { 0.65 } else { 0.4 },
                0.0,
            ),
            left: BoxSpec::new(
                if has_repo { BoxColor::Lime } else { BoxColor::Slate },
                if has_repo { 0.7 } else { 0.35 },
                0.0,
            ),
            right: BoxSpec::new(
                if has_waiting { BoxColor::Amber } else { BoxColor::Forest },
                if has_waiting { 0.6 } else { 0.45 },
                0.0,
            ),
            front: BoxSpec::new(
                if has_held { BoxColor::Amber } else { BoxColor::Lime },
                if has_held { 0.65 } else { 0.55 },
                if has_held { 0.45 } else { 0.0 },
            ),
        }
    }
}

impl eframe::App for CheckoutApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.egui_ctx.is_none() {
            self.egui_ctx = Some(ctx.clone());
        }
        // Drain streaming ScanEvents from background Rescan thread without blocking GUI
        let mut finished_scan = false;
        let mut collected_events = Vec::new();
        if let Some(ref rx) = self.rescan_rx {
            loop {
                match rx.try_recv() {
                    Ok(ev) => collected_events.push(ev),
                    Err(mpsc::TryRecvError::Empty) => {
                        ctx.request_repaint_after(std::time::Duration::from_millis(30));
                        break;
                    }
                    Err(mpsc::TryRecvError::Disconnected) => {
                        finished_scan = true;
                        break;
                    }
                }
            }
        }
        for ev in collected_events {
            match ev {
                ScanEvent::Step { source_id, status } => {
                    self.active_scan_source = source_id;
                    self.active_scan_status = status.clone();
                    self.sync_status = status;
                }
                ScanEvent::SourceDone {
                    source_id,
                    updated,
                    changed,
                    log_line,
                    scan,
                    policy_gen,
                } => {
                    let mut matched_idx = None;
                    for (i, slot) in self.subscriptions.iter_mut().enumerate() {
                        if slot.source_id == source_id {
                            // Merge ONLY local collection fields; preserve upload_inflight, active_run_id, sequence, creds, spool & summary state.
                            slot.last_error = updated.last_error;
                            if slot.last_error.is_none() {
                                slot.last_digest = updated.last_digest;
                                slot.ready_count = updated.ready_count;
                                slot.waiting_count = updated.waiting_count;
                                slot.held_count = updated.held_count;
                                slot.has_local_changes = updated.has_local_changes;
                                if !self.live_mode {
                                    slot.last_run_id = updated.last_run_id;
                                    slot.last_sent_epoch = updated.last_sent_epoch;
                                    slot.poll_count = updated.poll_count;
                                }
                            }
                            matched_idx = Some(i);
                            break;
                        }
                    }
                    if changed {
                        self.scan_changed_this_pass += 1;
                    }
                    let stagger = self.scanned_this_pass.len();
                    self.scanned_this_pass.insert(source_id.clone());
                    self.log_line(log_line);
                    if let Some(i) = matched_idx {
                        if self.subscriptions[i].last_error.is_none() {
                            if self.live_mode {
                                let fresh_scan = if policy_gen == self.policy_gen { scan } else { None };
                                self.send_live_report_bg(i, fresh_scan);
                            } else {
                                self.issue_claim_for_sub(i, stagger);
                            }
                        }
                    }
                }
                ScanEvent::Finished { shelf, log_line } => {
                    self.shelf = shelf;
                    self.inspect_cache.clear();
                    if let Some(l) = log_line {
                        self.log_line(l);
                    }
                    if !self.subscriptions.is_empty() {
                        self.save_persisted_state();
                        let total = self.subscriptions.len();
                        self.last_scan_summary = if self.scan_changed_this_pass > 0 {
                            format!(
                                "{} updated · {} checked",
                                self.scan_changed_this_pass, total
                            )
                        } else {
                            format!("{} sources checked · up to date", total)
                        };
                        self.sync_status = self.last_scan_summary.clone();
                    } else {
                        self.last_scan_summary = format!("{} local items discovered", self.shelf.len());
                        self.sync_status = self.last_scan_summary.clone();
                    }
                    finished_scan = true;
                }
            }
        }
        if finished_scan {
            self.rescan_rx = None;
            self.active_scan_source = None;
            self.active_scan_status.clear();
            self.scanned_this_pass.clear();
        }

        // Keyboard shortcuts: Esc closes modals, Cmd+R / Ctrl+R refreshes in background
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            self.show_sbom_modal = false;
            self.show_folder_modal = false;
            self.show_json_modal = false;
            self.show_cluster_modal = false;
            self.show_image_modal = false;
            self.show_docker_modal = false;
        }
        if ctx.input(|i| i.modifiers.command && i.key_pressed(egui::Key::R)) {
            self.start_background_rescan();
        }

        // Poll background K8s / Docker discovery receivers
        self.poll_runtime_discovery(ctx);

        // Native OS drag-and-drop for SBOM files and OCI/Docker .tar archives
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|f| f.path.clone())
                .collect()
        });
        for p in dropped {
            let ps = p.to_string_lossy().to_string();
            let low = ps.to_ascii_lowercase();
            if low.ends_with(".tar") || low.ends_with(".tar.gz") || low.ends_with(".tgz") {
                self.add_docker_tar_item(&ps);
            } else {
                self.add_sbom_from_path(&ps);
            }
        }

        // Poll background native folder / SBOM file pickers without blocking the UI thread
        if let Some(ref rx) = self.folder_picker_rx {
            match rx.try_recv() {
                Ok(Some(path)) => {
                    self.folder_picker_rx = None;
                    self.add_folder_path(&path);
                }
                Ok(None) | Err(mpsc::TryRecvError::Disconnected) => {
                    self.folder_picker_rx = None;
                }
                Err(mpsc::TryRecvError::Empty) => {
                    ctx.request_repaint_after(std::time::Duration::from_millis(100));
                }
            }
        }
        if let Some(ref rx) = self.sbom_picker_rx {
            match rx.try_recv() {
                Ok(Some(path)) => {
                    self.sbom_picker_rx = None;
                    self.add_sbom_from_path(&path);
                }
                Ok(None) | Err(mpsc::TryRecvError::Disconnected) => {
                    self.sbom_picker_rx = None;
                }
                Err(mpsc::TryRecvError::Empty) => {
                    ctx.request_repaint_after(std::time::Duration::from_millis(100));
                }
            }
        }

        // Fade out post-scan highlight smoothly over 1.8s
        self.recently_updated
            .retain(|_, t| t.elapsed().as_millis() < 1800);
        if !self.recently_updated.is_empty() {
            ctx.request_repaint();
        }

        // Advance any in-flight Claim Check async polls & drain live HTTP events
        self.drain_live_events(ctx);
        self.tick_pending_claims(ctx);

        // Clear expired "Copied" feedback
        if let Some((_, t)) = self.copied_feedback {
            if t.elapsed().as_millis() >= 1400 {
                self.copied_feedback = None;
            }
        }

        // Advance mock pairing animation if active (live pairing waits for browser approval)
        if let Some(scheduled) = self
            .pairing
            .as_ref()
            .filter(|a| !a.live && a.started.elapsed().as_millis() >= 1100)
            .map(|a| a.scheduled)
        {
            self.pairing = None;
            self.finish_mock_checkout(scheduled);
        } else if self.pairing.is_some() {
            ctx.request_repaint_after(std::time::Duration::from_millis(150));
        }

        // 1. Top unified Deep Pine toolbar
        egui::TopBottomPanel::top("toolbar")
            .exact_height(44.0)
            .frame(Frame::new().fill(PINE).inner_margin(Margin::symmetric(12, 6)))
            .show(ctx, |ui| {
                apply_dark_input_visuals(ui);
                ui.horizontal_centered(|ui| {
                    fourbox::widget(ui, 24.0, FourBoxSpec::crown(), Surface::Pine);
                    ui.label(
                        RichText::new("PatchKeep")
                            .color(Color32::from_rgb(240, 246, 242))
                            .strong()
                            .size(14.0),
                    );
                    ui.add_space(6.0);

                    let untracked_count = self
                        .all_items()
                        .iter()
                        .filter(|it| self.tracked_match(it).is_none())
                        .count();
                    Frame::new()
                        .fill(PINE_DARK)
                        .stroke(Stroke::new(1.0, PINE_BORDER))
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::same(2))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                for (mode, label) in [
                                    (ViewFilter::All, "All".to_string()),
                                    (ViewFilter::Tracked, format!("Tracked ({})", self.subscriptions.len())),
                                    (ViewFilter::Untracked, format!("Untracked ({})", untracked_count)),
                                ] {
                                    let on = self.filter == mode;
                                    let btn = egui::Button::new(
                                        RichText::new(label)
                                            .color(if on { LIME } else { MUTED_LIGHT })
                                            .size(12.0),
                                    )
                                    .fill(if on { FOREST } else { Color32::TRANSPARENT })
                                    .corner_radius(CornerRadius::same(4));
                                    if ui.add(btn).clicked() {
                                        self.filter = mode;
                                    }
                                }
                            });
                        });

                    ui.add_space(10.0);
                    // Clean top bar: inventory discovery controls live inline inside the list below.

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let scanning = self.rescan_rx.is_some();
                        let scan_lbl = if scanning {
                            "Scanning..."
                        } else if self.subscriptions.is_empty() {
                            "Scan now"
                        } else {
                            "Rescan"
                        };
                        if draw_primary_rescan_button(ui, scan_lbl, scanning) && !scanning {
                            self.start_background_rescan();
                        }
                        ui.add_space(10.0);
                        let pending_claims = self
                            .subscriptions
                            .iter()
                            .filter(|s| s.pending_claim.is_some())
                            .count();
                        if scanning {
                            let prog = if self.active_scan_source.is_some() && self.scan_total_this_pass > 0 {
                                format!(
                                    "Tracked {}/{} · {}",
                                    (self.scanned_this_pass.len() + 1).min(self.scan_total_this_pass),
                                    self.scan_total_this_pass,
                                    self.active_scan_status
                                )
                            } else if !self.active_scan_status.is_empty() {
                                self.active_scan_status.clone()
                            } else {
                                "Scanning...".into()
                            };
                            ui.label(RichText::new(prog).color(LIME).size(11.5));
                        } else if pending_claims > 0 {
                            ui.label(
                                RichText::new(format!(
                                    "Matching {} claim{}...",
                                    pending_claims,
                                    if pending_claims == 1 { "" } else { "s" }
                                ))
                                .color(LIME)
                                .size(11.5),
                            );
                        } else if !self.last_scan_summary.is_empty() {
                            ui.label(
                                RichText::new(&self.last_scan_summary)
                                    .color(Color32::from_rgb(206, 224, 214))
                                    .size(11.5),
                            );
                        } else {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 5.0;
                                draw_dot(ui, 6.0, LIME);
                                let mode_lbl = if self.live_mode {
                                    let host = self
                                        .console_origin
                                        .trim_start_matches("https://")
                                        .trim_start_matches("http://");
                                    format!("Live · {}", host)
                                } else {
                                    "Offline · Mock remote".into()
                                };
                                ui.label(
                                    RichText::new(mode_lbl)
                                        .color(MUTED_LIGHT)
                                        .size(11.0),
                                );
                            });
                        }
                    });
                });
            });

        // 2. Bottom native status bar (with Console drawer toggle)
        egui::TopBottomPanel::bottom("statusbar")
            .exact_height(26.0)
            .frame(
                Frame::new()
                    .fill(Color32::from_rgb(233, 237, 230))
                    .stroke(Stroke::new(1.0, BORDER))
                    .inner_margin(Margin::symmetric(12, 3)),
            )
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    draw_dot(ui, 6.0, FOREST);
                    ui.label(
                        RichText::new(format!(
                            "Offline scanner · {} · {}",
                            self.host.os_display, self.host.arch
                        ))
                        .color(MUTED)
                        .size(11.0),
                    );

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let console_label = format!(
                            "Console ({}) {}",
                            self.console_log.len(),
                            if self.show_console { "v" } else { "^" }
                        );
                        let cbtn = egui::Button::new(
                            RichText::new(console_label)
                                .color(if self.show_console { FOREST } else { MUTED })
                                .strong()
                                .size(11.0),
                        )
                        .fill(if self.show_console { FOREST_SOFT } else { Color32::TRANSPARENT })
                        .stroke(Stroke::new(
                            1.0,
                            if self.show_console { Color32::from_rgb(176, 204, 187) } else { BORDER },
                        ))
                        .corner_radius(CornerRadius::same(4));
                        if ui.add(cbtn).clicked() {
                            self.show_console = !self.show_console;
                        }

                        ui.add_space(8.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!("PatchKeep Desktop · {}", self.sync_status))
                                    .color(MUTED)
                                    .size(11.0),
                            )
                            .truncate(),
                        );
                    });
                });
            });

        // 3. Optional bottom Console drawer (sits cleanly at bottom above status bar)
        if self.show_console {
            egui::TopBottomPanel::bottom("console_drawer")
                .resizable(true)
                .default_height(125.0)
                .min_height(70.0)
                .max_height(260.0)
                .frame(
                    Frame::new()
                        .fill(PINE_DARK)
                        .stroke(Stroke::new(1.0, PINE_BORDER))
                        .inner_margin(Margin::symmetric(12, 6)),
                )
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("CONSOLE OUTPUT").color(LIME).strong().size(10.0));
                        if show_mock_remote_controls(self.live_mode) {
                            ui.add_space(12.0);
                            ui.label(RichText::new("Mock remote:").color(MUTED_LIGHT).size(10.5));
                            for (mode, label) in [
                                (MockRemoteMode::Normal, "Fast ~2s"),
                                (MockRemoteMode::HighLoad, "High load ~12s"),
                                (MockRemoteMode::Offline, "Offline"),
                            ] {
                                let active = self.mock_remote_mode == mode;
                                let fill = if active { FOREST } else { PINE_2 };
                                let stroke = if active { LIME } else { PINE_BORDER };
                                let fg = if active { LIME } else { MUTED_LIGHT };
                                if ui
                                    .add(
                                        egui::Button::new(RichText::new(label).color(fg).size(10.5))
                                            .fill(fill)
                                            .stroke(Stroke::new(1.0, stroke))
                                            .corner_radius(CornerRadius::same(4)),
                                    )
                                    .clicked()
                                {
                                    self.mock_remote_mode = mode;
                                    self.log_line(format!("[sim] Mock remote mode -> {}", label));
                                }
                            }
                            ui.add_space(6.0);
                            if ui
                                .add(
                                    egui::Button::new(RichText::new("+ New advisory").color(Color32::WHITE).size(10.5))
                                        .fill(PINE_2)
                                        .stroke(Stroke::new(1.0, PINE_BORDER))
                                        .corner_radius(CornerRadius::same(4)),
                                )
                                .on_hover_text("Simulate a new advisory arriving on GET /v1/alerts/claims/{id}")
                                .clicked()
                            {
                                self.simulate_new_advisory();
                            }
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .add(egui::Button::new(RichText::new("Close").color(MUTED_LIGHT).size(11.0)).frame(false))
                                .clicked()
                            {
                                self.show_console = false;
                            }
                            if ui
                                .add(egui::Button::new(RichText::new("Clear").color(MUTED_LIGHT).size(11.0)).frame(false))
                                .clicked()
                            {
                                self.console_log.clear();
                            }
                        });
                    });
                    ui.add_space(4.0);
                    egui::ScrollArea::vertical()
                        .id_salt("console_scroll")
                        .stick_to_bottom(true)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            if self.console_log.is_empty() {
                                ui.label(
                                    RichText::new("No console events yet. Scan a folder, add an SBOM, or poll tracked sources.")
                                        .monospace()
                                        .color(HINT_DARK)
                                        .size(11.0),
                                );
                            } else {
                                for line in &self.console_log {
                                    ui.label(
                                        RichText::new(line)
                                            .monospace()
                                            .color(Color32::from_rgb(206, 228, 214))
                                            .size(11.0),
                                    );
                                }
                            }
                        });
                });
        }

        // 4. Right docked Checkout Queue panel — ONLY shown when items are queued!
        if !self.basket.is_empty() {
            egui::SidePanel::right("checkout_queue")
                .exact_width(324.0)
                .resizable(false)
                .frame(
                    Frame::new()
                        .fill(PINE)
                        .stroke(Stroke::new(1.0, PINE_DARK))
                        .inner_margin(Margin::same(0)),
                )
                .show(ctx, |ui| {
                    self.render_inspector(ui);
                });
        }

        // 5. Unified main pane (Tracked + Untracked in one scannable view)
        egui::CentralPanel::default()
            .frame(Frame::new().fill(SURFACE).inner_margin(Margin::same(0)))
            .show(ctx, |ui| {
                if let Some(ref err) = self.root_error.clone() {
                    Frame::new()
                        .fill(Color32::from_rgb(253, 236, 236))
                        .inner_margin(Margin::symmetric(14, 6))
                        .show(ui, |ui| {
                            ui.label(RichText::new(err).color(CRIMSON).size(12.0));
                        });
                }

                self.render_unified(ui);
            });

        // Modals
        if self.show_folder_modal {
            self.render_folder_modal(ctx);
        }
        if self.show_cluster_modal {
            self.render_cluster_modal(ctx);
        }
        if self.show_image_modal {
            self.render_image_modal(ctx);
        }
        if self.show_docker_modal {
            self.render_docker_modal(ctx);
        }
        if self.show_sbom_modal {
            self.render_sbom_modal(ctx);
        }
        if self.show_json_modal {
            self.render_json_modal(ctx);
        }
        if self.pairing.is_some() {
            self.render_pairing_modal(ctx);
        }
    }
}

impl CheckoutApp {
    fn render_unified(&mut self, ui: &mut egui::Ui) {
        let all = self.all_items();
        let untracked_all: Vec<ShelfItem> = all
            .into_iter()
            .filter(|i| self.tracked_match(i).is_none())
            .collect();
        let visible_untracked: Vec<ShelfItem> = untracked_all
            .iter()
            .filter(|i| !self.hidden_ids.contains(&i.id))
            .cloned()
            .collect();
        let hidden_untracked: Vec<ShelfItem> = untracked_all
            .iter()
            .filter(|i| self.hidden_ids.contains(&i.id))
            .cloned()
            .collect();
        let machine_untracked: Vec<ShelfItem> = visible_untracked
            .iter()
            .filter(|i| i.category == "machine")
            .cloned()
            .collect();
        let k8s_untracked: Vec<ShelfItem> = visible_untracked
            .iter()
            .filter(|i| i.category == "k8s")
            .cloned()
            .collect();
        let container_untracked: Vec<ShelfItem> = visible_untracked
            .iter()
            .filter(|i| i.category == "container" || i.category == "binary")
            .cloned()
            .collect();
        let repo_untracked: Vec<ShelfItem> = visible_untracked
            .iter()
            .filter(|i| i.category == "repo" && i.stack != "sbom")
            .cloned()
            .collect();
        let sbom_untracked: Vec<ShelfItem> = visible_untracked
            .iter()
            .filter(|i| i.category == "sbom" || (i.stack == "sbom" && i.category != "container"))
            .cloned()
            .collect();

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                // 1. TRACKED section (shown in All and Tracked)
                if self.filter != ViewFilter::Untracked && !self.subscriptions.is_empty() {
                    self.render_tracked_section(ui);
                }

                // 2. UNTRACKED sections (collapsible Level 1 tree nodes!)
                if self.filter != ViewFilter::Tracked {
                    if !machine_untracked.is_empty() {
                        if self.collapsible_section_bar(
                            ui,
                            "sec:machine",
                            &format!("UNTRACKED · THIS MACHINE ({})", machine_untracked.len()),
                            "Click any node to expand",
                        ) {
                            for item in &machine_untracked {
                                self.render_tree_row(ui, item);
                            }
                        }
                    }

                    let matches_sub = |it: &ShelfItem, q: &str| -> bool {
                        let q = q.trim().to_ascii_lowercase();
                        if q.is_empty() {
                            return true;
                        }
                        it.title.to_ascii_lowercase().contains(&q)
                            || it.rel_path.to_ascii_lowercase().contains(&q)
                            || it.id.to_ascii_lowercase().contains(&q)
                            || it.suggested_name.to_ascii_lowercase().contains(&q)
                    };

                    // KUBERNETES section — always visible with inline Scan + ... settings drawer
                    let k8s_filtered: Vec<ShelfItem> = k8s_untracked
                        .iter()
                        .filter(|i| matches_sub(i, &self.k8s_filter))
                        .cloned()
                        .collect();
                    if self.collapsible_section_bar(
                        ui,
                        "sec:k8s",
                        &format!("UNTRACKED · KUBERNETES ({})", k8s_filtered.len()),
                        "Read-only kubectl discovery · 1 source per (workload, container, platform)",
                    ) {
                        self.render_k8s_discovery_row(ui, &k8s_filtered);
                        for item in &k8s_filtered {
                            self.render_tree_row(ui, item);
                        }
                    }

                    // CONTAINERS, IMAGES & BINARIES section — always visible with inline Scan + ... settings drawer
                    let container_filtered: Vec<ShelfItem> = container_untracked
                        .iter()
                        .filter(|i| matches_sub(i, &self.docker_filter))
                        .cloned()
                        .collect();
                    if self.collapsible_section_bar(
                        ui,
                        "sec:containers",
                        &format!("UNTRACKED · CONTAINERS, IMAGES & BINARIES ({})", container_filtered.len()),
                        "Local Docker, remote OCI images, .tar archives & Go binaries",
                    ) {
                        self.render_docker_discovery_row(ui);
                        for item in &container_filtered {
                            self.render_tree_row(ui, item);
                        }
                    }

                    let base = PathBuf::from(&self.root_input)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("workspace")
                        .to_ascii_uppercase();
                    let repo_filtered: Vec<ShelfItem> = repo_untracked
                        .iter()
                        .filter(|i| matches_sub(i, &self.workspace_filter))
                        .cloned()
                        .collect();
                    if self.collapsible_section_bar(
                        ui,
                        "sec:workspace",
                        &format!("UNTRACKED · WORKSPACE ({}) ({})", base, repo_filtered.len()),
                        "Offline native lockfile & workflow parsers",
                    ) {
                        self.render_workspace_discovery_row(ui);
                        if repo_filtered.is_empty() {
                            ui.add_space(6.0);
                            ui.horizontal(|ui| {
                                ui.add_space(28.0);
                                let msg = if self.workspace_filter.trim().is_empty() {
                                    "All discovered workspace manifests are tracked."
                                } else {
                                    "No workspace manifests match the current filter."
                                };
                                ui.label(RichText::new(msg).color(MUTED).size(12.0));
                            });
                            ui.add_space(6.0);
                        } else {
                            for item in &repo_filtered {
                                self.render_tree_row(ui, item);
                            }
                        }
                    }

                    if !sbom_untracked.is_empty() {
                        if self.collapsible_section_bar(
                            ui,
                            "sec:sboms",
                            &format!("UNTRACKED · SBOMS & CUSTOM ({})", sbom_untracked.len()),
                            "Drop .cdx.json / .spdx.json or click + SBOM",
                        ) {
                            for item in &sbom_untracked {
                                self.render_tree_row(ui, item);
                            }
                        }
                    }

                    if !hidden_untracked.is_empty() {
                        if self.collapsible_section_bar(
                            ui,
                            "sec:hidden",
                            &format!("HIDDEN ({})", hidden_untracked.len()),
                            "Click the eye icon to restore",
                        ) {
                            for item in &hidden_untracked {
                                self.render_tree_row(ui, item);
                            }
                        }
                    }
                }
            });
    }

    /// Collapsible Level 1 tree category header; returns true when expanded.
    fn collapsible_section_bar(&mut self, ui: &mut egui::Ui, key: &str, title: &str, meta: &str) -> bool {
        let is_open = !self.collapsed_sections.contains(key);
        let mut toggled = false;
        let frame_resp = Frame::new()
            .fill(PAPER)
            .stroke(Stroke::new(1.0, BORDER))
            .inner_margin(Margin::symmetric(12, 5))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    if draw_chevron_button(ui, is_open) {
                        toggled = true;
                    }
                    ui.label(RichText::new(title).color(INK).strong().size(10.5));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(RichText::new(meta).color(MUTED).size(11.0));
                    });
                });
            });
        let row_click = frame_resp
            .response
            .interact(egui::Sense::click())
            .on_hover_cursor(egui::CursorIcon::PointingHand);
        if row_click.clicked() {
            toggled = true;
        }
        if toggled {
            if is_open {
                self.collapsed_sections.insert(key.to_string());
            } else {
                self.collapsed_sections.remove(key);
            }
            return !is_open;
        }
        is_open
    }

    fn render_tree_row(&mut self, ui: &mut egui::Ui, item: &ShelfItem) {
        let selected = self.is_queued(&item.id);
        let tracked = self.tracked_match(item);
        let expanded = self.expanded.contains(&item.id);
        let is_hidden = self.hidden_ids.contains(&item.id);
        let bg = if expanded {
            Color32::from_rgb(243, 245, 240)
        } else if selected {
            Color32::from_rgb(242, 248, 244)
        } else {
            SURFACE
        };

        let mut clicked_expand = false;
        let mut clicked_add = false;
        let mut clicked_toggle_hide = false;
        let mut clicked_repoll: Option<usize> = None;
        let mut clicked_open: Option<(String, String)> = None;

        Frame::new()
            .fill(bg)
            .inner_margin(Margin {
                left: 24,
                right: 14,
                top: 7,
                bottom: 7,
            })
            .show(ui, |ui| {
                let row_resp = ui
                    .horizontal(|ui| {
                        // Crisp vector disclosure triangle
                        if draw_chevron_button(ui, expanded) {
                            clicked_expand = true;
                        }

                        // Four-box color cube
                        let spec = if item.status == "waiting" {
                            FourBoxSpec::waiting(selected)
                        } else {
                            FourBoxSpec::ready(selected)
                        };
                        fourbox::widget(ui, 24.0, spec, Surface::Paper);

                        // Title + summary + local path (bounded width + clean truncation so text never overlaps right controls)
                        let text_w = (ui.available_width() - 168.0).max(110.0);
                        ui.allocate_ui_with_layout(
                            Vec2::new(text_w, 34.0),
                            egui::Layout::top_down(egui::Align::Min),
                            |ui| {
                                ui.set_max_width(text_w);
                                ui.spacing_mut().item_spacing.y = 1.0;
                                ui.horizontal(|ui| {
                                    ui.add(
                                        egui::Label::new(RichText::new(&item.title).color(INK).strong().size(13.0))
                                            .truncate(),
                                    );
                                    if !item.summary.is_empty() && ui.available_width() > 60.0 {
                                        ui.add(
                                            egui::Label::new(RichText::new(&item.summary).color(MUTED).size(11.5))
                                                .truncate(),
                                        );
                                    }
                                });
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&item.rel_path)
                                            .color(Color32::from_rgb(107, 125, 117))
                                            .monospace()
                                            .size(11.0),
                                    )
                                    .truncate(),
                                );
                            },
                        );

                    // Right-aligned live status badge + action button
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if let Some((sub_idx, ref cadence, changed, urgent, open, ref source_id)) = tracked {
                            if draw_refresh_button(ui, true) {
                                clicked_repoll = Some(sub_idx);
                            }
                            ui.add_space(6.0);
                            let tip = format!("Open in PatchKeep Console: https://app.patkp.com/source/{}", source_id);
                            if changed {
                                if status_link_pill(ui, "Changed locally", AMBER_SOFT, Color32::from_rgb(233, 207, 161), AMBER, &tip) {
                                    clicked_open = Some((source_id.clone(), item.suggested_name.clone()));
                                }
                            } else if open > 0 {
                                let r_lbl = if urgent > 0 {
                                    format!("{} urgent · {} open", urgent, open)
                                } else {
                                    format!("{} open", open)
                                };
                                if status_link_pill(
                                    ui,
                                    &r_lbl,
                                    Color32::from_rgb(253, 238, 238),
                                    Color32::from_rgb(239, 185, 182),
                                    CRIMSON,
                                    &tip,
                                ) {
                                    clicked_open = Some((source_id.clone(), item.suggested_name.clone()));
                                }
                            } else {
                                let sched_failed = self
                                    .subscriptions
                                    .get(sub_idx)
                                    .map(|s| s.schedule_failed)
                                    .unwrap_or(false);
                                if sched_failed {
                                    if status_link_pill(
                                        ui,
                                        "Synced · schedule failed",
                                        AMBER_SOFT,
                                        Color32::from_rgb(233, 207, 161),
                                        AMBER,
                                        &tip,
                                    ) {
                                        clicked_open = Some((source_id.clone(), item.suggested_name.clone()));
                                    }
                                } else {
                                    let lbl = if cadence == "one-time" {
                                        "Sent · up to date".to_string()
                                    } else {
                                        format!("Synced · {}", cadence)
                                    };
                                    if status_link_pill(ui, &lbl, FOREST_SOFT, Color32::from_rgb(196, 218, 203), FOREST, &tip) {
                                        clicked_open = Some((source_id.clone(), item.suggested_name.clone()));
                                    }
                                }
                            }
                        } else {
                            if !is_hidden {
                                if draw_add_check_button(ui, selected) {
                                    clicked_add = true;
                                }
                                ui.add_space(4.0);
                            }
                            if draw_hide_eye_button(ui, is_hidden) {
                                clicked_toggle_hide = true;
                            }
                            ui.add_space(6.0);
                            if item.status == "covered" {
                                status_pill(ui, "Ready", FOREST_SOFT, Color32::from_rgb(196, 218, 203), FOREST);
                            } else {
                                status_pill(ui, "Waiting · adding soon", AMBER_SOFT, Color32::from_rgb(233, 207, 161), AMBER);
                            }
                        }
                    });
                    })
                    .response
                    .interact(egui::Sense::click());
                if row_resp.hovered() {
                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                }
                if row_resp.clicked() {
                    clicked_expand = true;
                }
            });

        if let Some((sid, sname)) = clicked_open {
            self.open_source_in_console(ui.ctx(), &sid, &sname);
        } else if let Some(sub_idx) = clicked_repoll {
            self.poll_one_mock(sub_idx);
        } else if clicked_toggle_hide {
            if is_hidden {
                self.hidden_ids.remove(&item.id);
            } else {
                self.hidden_ids.insert(item.id.clone());
                self.expanded.remove(&item.id);
                if self.is_queued(&item.id) {
                    self.toggle_queue(item);
                }
            }
            self.save_persisted_state();
        } else if clicked_add {
            self.toggle_queue(item);
        } else if clicked_expand {
            if self.expanded.contains(&item.id) {
                self.expanded.remove(&item.id);
            } else {
                self.expanded.insert(item.id.clone());
                self.inspect_item(item, true);
            }
        }

        if self.expanded.contains(&item.id) {
            self.render_drawer(ui, item);
        }

        let (sep, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), egui::Sense::hover());
        ui.painter().hline(sep.x_range(), sep.top(), Stroke::new(1.0, Color32::from_rgb(234, 238, 233)));
    }

    fn render_drawer(&mut self, ui: &mut egui::Ui, item: &ShelfItem) {
        let sub_inspecting = item.id.strip_prefix("sub:").and_then(|sid| {
            self.subscriptions
                .iter()
                .find(|s| s.source_id == sid)
                .map(|s| s.items.iter().any(|it| self.inspecting_ids.contains(&it.id)))
        }).unwrap_or(false);
        if self.inspecting_ids.contains(&item.id) || sub_inspecting {
            Frame::new()
                .fill(RECESSED)
                .inner_margin(Margin {
                    left: 48,
                    right: 16,
                    top: 8,
                    bottom: 8,
                })
                .show(ui, |ui| {
                    ui.label(RichText::new("Inspecting via local read-only extractor...").color(FOREST).size(11.5));
                });
            return;
        }
        let Some(scan) = self.inspect_cache.get(&item.id).cloned() else {
            return;
        };
        let included_len = scan.ready.len() + scan.waiting.len();
        let excluded_len = scan.held.len();
        let inc_key = format!("inc:{}", item.id);
        let exc_key = format!("exc:{}", item.id);
        let inc_open = !self.collapsed_branches.contains(&inc_key);
        let exc_open = !self.collapsed_branches.contains(&exc_key);

        let filter = self.drawer_filter.entry(item.id.clone()).or_default().clone();
        let mut new_filter = filter.clone();
        let mut decision_changed: Option<(String, String)> = None;
        let mut toggle_inc = false;
        let mut toggle_exc = false;

        // Level 3 hierarchical tree branches (Included + Excluded) — full row width
        Frame::new()
            .fill(RECESSED)
            .inner_margin(Margin {
                left: 48,
                right: 16,
                top: 6,
                bottom: 10,
            })
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                let rail_top = ui.cursor().top();

                // Quiet local path + inline Copy
                let copy_key = format!("path:{}", item.id);
                let path_copied = self.is_copied(&copy_key);
                let mut did_copy_path = false;
                let display_path = if matches!(item.stack.as_str(), "k8s-workload" | "oci-image") {
                    &item.rel_path
                } else {
                    &item.path
                };
                ui.horizontal(|ui| {
                    ui.label(RichText::new(display_path).color(MUTED).monospace().size(11.0));
                    ui.add_space(6.0);
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new(if path_copied { "Copied" } else { "Copy" })
                                    .color(if path_copied { FOREST } else { MUTED })
                                    .size(10.5),
                            )
                            .frame(false),
                        )
                        .clicked()
                    {
                        ui.ctx().copy_text(display_path.clone());
                        did_copy_path = true;
                    }
                    if included_len + excluded_len > 6 {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut new_filter)
                                    .hint_text("Filter...")
                                    .desired_width(145.0)
                                    .background_color(PAPER),
                            );
                        });
                    }
                });
                if did_copy_path {
                    self.mark_copied(copy_key, ui.ctx());
                }

                // Local-only provenance & caveat strip (digest, platform, image-inferred, excluded mounts)
                if scan.digest.is_some()
                    || scan.platform.is_some()
                    || !scan.caveats.is_empty()
                    || !scan.excluded_mounts.is_empty()
                {
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        if let Some(ref d) = scan.digest {
                            let short_d = if d.chars().count() > 23 {
                                format!("{}...", d.chars().take(23).collect::<String>())
                            } else {
                                d.clone()
                            };
                            ui.label(RichText::new(short_d).color(MUTED).monospace().size(10.5))
                                .on_hover_text(format!("Verified image digest (local review only): {}", d));
                        }
                        if let Some(ref p) = scan.platform {
                            ui.label(RichText::new(format!("· {}", p)).color(MUTED).monospace().size(10.5));
                        }
                        for cav in &scan.caveats {
                            ui.label(
                                RichText::new(format!("[{}]", cav))
                                    .color(AMBER)
                                    .strong()
                                    .size(10.5),
                            )
                            .on_hover_text("Local provenance caveat (never sent in reports)");
                        }
                        if !scan.excluded_mounts.is_empty() {
                            ui.label(
                                RichText::new(format!("· {} mount(s) excluded", scan.excluded_mounts.len()))
                                    .color(MUTED)
                                    .size(10.5),
                            )
                            .on_hover_text(scan.excluded_mounts.join(", "));
                        }
                    });
                }
                if !scan.errors.is_empty() {
                    ui.add_space(4.0);
                    for err in &scan.errors {
                        ui.label(RichText::new(format!("Scan refused: {}", err)).color(CRIMSON).size(11.5));
                    }
                }

                let f_low = new_filter.to_ascii_lowercase();
                ui.add_space(4.0);

                // Branch 3a: Excluded / Held locally (shown first when non-empty for immediate privacy visibility)
                if excluded_len > 0 {
                    let exc_resp = ui
                        .horizontal(|ui| {
                            if draw_chevron_button(ui, exc_open) {
                                toggle_exc = true;
                            }
                            draw_dot(ui, 6.0, AMBER);
                            ui.label(
                                RichText::new(format!("Excluded ({})", excluded_len))
                                    .color(AMBER)
                                    .strong()
                                    .size(11.5),
                            );
                            ui.label(
                                RichText::new("kept local unless Tracked")
                                    .color(MUTED)
                                    .size(10.5),
                            );
                        })
                        .response
                        .interact(egui::Sense::click());
                    if exc_resp.clicked() {
                        toggle_exc = true;
                    }

                    if exc_open {
                        Frame::new()
                            .inner_margin(Margin {
                                left: 22,
                                right: 0,
                                top: 2,
                                bottom: 6,
                            })
                            .show(ui, |ui| {
                                let rows: Vec<_> = scan
                                    .held
                                    .iter()
                                    .filter(|h| {
                                        f_low.is_empty()
                                            || h.name.to_ascii_lowercase().contains(&f_low)
                                            || h.reason.to_ascii_lowercase().contains(&f_low)
                                    })
                                    .collect();
                                for h in rows {
                                    ui.horizontal(|ui| {
                                        ui.vertical(|ui| {
                                            let title = if h.version.is_empty() {
                                                format!("{}/{}", h.ecosystem, h.name)
                                            } else {
                                                format!("{}/{} {}", h.ecosystem, h.name, h.version)
                                            };
                                            ui.label(RichText::new(title).monospace().strong().color(INK).size(11.5));
                                            let rsn = if h.is_subject {
                                                format!("Kept local · {}", h.reason)
                                            } else {
                                                h.reason.clone()
                                            };
                                            ui.label(
                                                RichText::new(rsn)
                                                    .color(if h.is_subject { MUTED } else { AMBER })
                                                    .size(10.5),
                                            );
                                        });
                                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                            let is_track = h.decision == "track";
                                            let trk = egui::Button::new(
                                                RichText::new("Track")
                                                    .color(if is_track { LIME } else { MUTED })
                                                    .size(10.5),
                                            )
                                            .fill(if is_track { FOREST } else { Color32::TRANSPARENT })
                                            .stroke(Stroke::new(1.0, if is_track { FOREST } else { BORDER }))
                                            .corner_radius(CornerRadius::same(4));
                                            if ui.add(trk).clicked() {
                                                decision_changed = Some((h.key.clone(), "track".into()));
                                            }
                                            let loc = egui::Button::new(
                                                RichText::new("Local")
                                                    .color(if !is_track { INK } else { MUTED })
                                                    .size(10.5),
                                            )
                                            .fill(if !is_track { PAPER } else { Color32::TRANSPARENT })
                                            .stroke(Stroke::new(1.0, if !is_track { BORDER } else { Color32::TRANSPARENT }))
                                            .corner_radius(CornerRadius::same(4));
                                            if ui.add(loc).clicked() {
                                                decision_changed = Some((h.key.clone(), "keep_local".into()));
                                            }
                                        });
                                    });
                                    let (rsep, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), egui::Sense::hover());
                                    ui.painter().hline(rsep.x_range(), rsep.top(), Stroke::new(1.0, Color32::from_rgb(223, 228, 220)));
                                }
                            });
                    }
                }

                // Branch 3b: Included packages
                let inc_resp = ui
                    .horizontal(|ui| {
                        if draw_chevron_button(ui, inc_open) {
                            toggle_inc = true;
                        }
                        draw_dot(ui, 6.0, FOREST);
                        ui.label(
                            RichText::new(format!("Included ({})", included_len))
                                .color(INK)
                                .strong()
                                .size(11.5),
                        );
                    })
                    .response
                    .interact(egui::Sense::click());
                if inc_resp.clicked() {
                    toggle_inc = true;
                }

                if inc_open {
                    Frame::new()
                        .inner_margin(Margin {
                            left: 22,
                            right: 0,
                            top: 2,
                            bottom: 2,
                        })
                        .show(ui, |ui| {
                            egui::ScrollArea::vertical()
                                .id_salt(format!("pkg_scroll_{}", item.id))
                                .max_height(190.0)
                                .auto_shrink([false, true])
                                .show(ui, |ui| {
                                    let rows: Vec<_> = scan
                                        .ready
                                        .iter()
                                        .chain(scan.waiting.iter())
                                        .filter(|r| {
                                            f_low.is_empty()
                                                || r.name.to_ascii_lowercase().contains(&f_low)
                                                || r.origin.to_ascii_lowercase().contains(&f_low)
                                        })
                                        .collect();
                                    if rows.is_empty() {
                                        ui.label(RichText::new("No matching included packages.").color(MUTED).size(11.5));
                                    }
                                    for r in rows.iter().take(200) {
                                        ui.horizontal(|ui| {
                                            ui.label(
                                                RichText::new(format!("{}/{}", r.ecosystem, r.name))
                                                    .monospace()
                                                    .color(INK)
                                                    .size(11.5),
                                            );
                                            let ver_str = if let Some(ref d) = r.declared {
                                                format!("declared {}", d)
                                            } else if r.version.is_empty() {
                                                "(unknown)".into()
                                            } else {
                                                r.version.clone()
                                            };
                                            ui.label(RichText::new(ver_str).monospace().color(MUTED).size(11.0));
                                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                                let orig = if !r.origin.is_empty() {
                                                    r.origin.as_str()
                                                } else if r.status == "ready" {
                                                    "covered"
                                                } else {
                                                    "waiting"
                                                };
                                                ui.label(RichText::new(orig).color(MUTED).size(10.5));
                                            });
                                        });
                                        let (rsep, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), egui::Sense::hover());
                                        ui.painter().hline(rsep.x_range(), rsep.top(), Stroke::new(1.0, Color32::from_rgb(223, 228, 220)));
                                    }
                                });
                        });
                }

                let rail_bottom = ui.cursor().top();
                ui.painter().vline(
                    ui.min_rect().left() - 14.0,
                    rail_top..=rail_bottom,
                    Stroke::new(2.0, Color32::from_rgb(176, 200, 186)),
                );
            });

        if toggle_inc {
            if inc_open {
                self.collapsed_branches.insert(inc_key);
            } else {
                self.collapsed_branches.remove(&inc_key);
            }
        }
        if toggle_exc {
            if exc_open {
                self.collapsed_branches.insert(exc_key);
            } else {
                self.collapsed_branches.remove(&exc_key);
            }
        }
        self.drawer_filter.insert(item.id.clone(), new_filter);
        if let Some((k, v)) = decision_changed {
            // Persist privacy decision via checked save; roll back on failure so
            // GUI never displays a Keep Local / Track rule that scheduled runs won't see.
            let prev = self.decisions.insert(k.clone(), v);
            if let Err(err) = self.save_persisted_state_checked() {
                if let Some(old_v) = prev {
                    self.decisions.insert(k, old_v);
                } else {
                    self.decisions.remove(&k);
                }
                self.log_line(format!("[privacy] save failed; reverted decision ({})", err));
                self.sync_status = format!("Could not save privacy decision ({}) — reverted; retry shortly", err);
            } else {
                self.policy_gen = self.policy_gen.wrapping_add(1);
                self.inspect_item(item, true);
                self.refresh_basket_scan();
                self.check_local_drift();
            }
        }
    }

    fn render_inspector(&mut self, ui: &mut egui::Ui) {
        apply_dark_input_visuals(ui);

        Frame::new()
            .fill(PINE)
            .inner_margin(Margin::symmetric(14, 12))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    Frame::new()
                        .fill(PINE_2)
                        .stroke(Stroke::new(1.0, PINE_BORDER))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::same(4))
                        .show(ui, |ui| {
                            fourbox::widget(ui, 36.0, self.basket_cube_spec(), Surface::Pine);
                        });
                    ui.add_space(4.0);
                    ui.vertical(|ui| {
                        ui.label(RichText::new("CHECKOUT QUEUE").color(LIME).strong().size(10.0));
                        ui.label(
                            RichText::new(format!("{} selected", self.basket.len()))
                                .color(Color32::WHITE)
                                .strong()
                                .size(14.5),
                        );
                    });
                    if !self.basket.is_empty() {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .add(egui::Button::new(RichText::new("Clear").color(MUTED_LIGHT).size(11.5)).frame(false))
                                .clicked()
                            {
                                self.basket.clear();
                                self.basket_scan = None;
                            }
                        });
                    }
                });
            });

        let (sep, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), egui::Sense::hover());
        ui.painter().hline(sep.x_range(), sep.top(), Stroke::new(1.0, PINE_BORDER));

        let footer_h = if self.basket.is_empty() { 0.0 } else { 114.0 };
        let body_h = (ui.available_height() - footer_h).max(100.0);
        egui::ScrollArea::vertical()
            .max_height(body_h)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                Frame::new().inner_margin(Margin::same(14)).show(ui, |ui| {
                    if self.basket.is_empty() {
                        Frame::new()
                            .fill(Color32::from_rgb(19, 41, 33))
                            .stroke(Stroke::new(1.0, PINE_BORDER))
                            .corner_radius(CornerRadius::same(7))
                            .inner_margin(Margin::same(12))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new("Click + on any row to queue it for tracking.\n\nClick a row to expand and inspect exact local paths, included packages, and excluded items before adding.")
                                        .color(MUTED_LIGHT)
                                        .size(12.0),
                                );
                            });
                        return;
                    }

                    let mut remove_idx: Option<usize> = None;
                    for (idx, q) in self.basket.iter_mut().enumerate() {
                        Frame::new()
                            .fill(PINE_2)
                            .stroke(Stroke::new(1.0, PINE_BORDER))
                            .corner_radius(CornerRadius::same(6))
                            .inner_margin(Margin::symmetric(8, 6))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.vertical(|ui| {
                                        ui.add(
                                            egui::TextEdit::singleline(&mut q.custom_name)
                                                .desired_width(235.0)
                                                .font(egui::TextStyle::Monospace)
                                                .text_color(Color32::WHITE)
                                                .frame(false),
                                        );
                                        ui.label(
                                            RichText::new(q.item.queue_subtitle())
                                                .color(MUTED_LIGHT)
                                                .size(10.5),
                                        );
                                    });
                                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                        if ui
                                            .add(egui::Button::new(RichText::new("x").color(MUTED_LIGHT).size(13.0)).frame(false))
                                            .clicked()
                                        {
                                            remove_idx = Some(idx);
                                        }
                                    });
                                });
                            });
                        ui.add_space(5.0);
                    }
                    if let Some(i) = remove_idx {
                        self.basket.remove(i);
                        self.refresh_basket_scan();
                        return;
                    }

                    ui.add_space(6.0);

                    // Quiet single-line summary + collapsible disclosure for details & options
                    if let Some(ref scan) = self.basket_scan {
                        let mut parts = Vec::new();
                        if !scan.ready.is_empty() {
                            parts.push(format!("{} monitored", scan.ready.len()));
                        }
                        if !scan.waiting.is_empty() {
                            parts.push(format!("{} waiting", scan.waiting.len()));
                        }
                        if scan.omitted_count > 0 {
                            parts.push(format!("{} kept local", scan.omitted_count));
                        }
                        if parts.is_empty() {
                            parts.push("0 components".into());
                        }
                        ui.label(
                            RichText::new(parts.join(" · "))
                                .color(MUTED_LIGHT)
                                .size(11.5),
                        );
                        ui.add_space(6.0);
                    }

                    let toggle_resp = Frame::new()
                        .fill(PINE_DARK)
                        .stroke(Stroke::new(1.0, PINE_BORDER))
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::symmetric(8, 6))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.horizontal(|ui| {
                                let (crect, _) = ui.allocate_exact_size(Vec2::new(12.0, 14.0), egui::Sense::hover());
                                let cc = crect.center();
                                let cpts = if self.show_queue_details {
                                    vec![
                                        Pos2::new(cc.x - 3.5, cc.y - 2.0),
                                        Pos2::new(cc.x + 3.5, cc.y - 2.0),
                                        Pos2::new(cc.x, cc.y + 2.5),
                                    ]
                                } else {
                                    vec![
                                        Pos2::new(cc.x - 2.0, cc.y - 3.5),
                                        Pos2::new(cc.x + 2.5, cc.y),
                                        Pos2::new(cc.x - 2.0, cc.y + 3.5),
                                    ]
                                };
                                ui.painter().add(Shape::convex_polygon(
                                    cpts,
                                    if self.show_queue_details { LIME } else { MUTED_LIGHT },
                                    Stroke::NONE,
                                ));
                                ui.label(
                                    RichText::new("Pre-send summary & options")
                                        .color(if self.show_queue_details { Color32::WHITE } else { MUTED_LIGHT })
                                        .strong()
                                        .size(11.5),
                                );
                            });
                        })
                        .response
                        .interact(egui::Sense::click());
                    if toggle_resp.clicked() {
                        self.show_queue_details = !self.show_queue_details;
                    }

                    if !self.show_queue_details {
                        return;
                    }

                    ui.add_space(10.0);

                    ui.horizontal(|ui| {
                        ui.label(RichText::new("PRE-SEND SUMMARY").color(MUTED_LIGHT).strong().size(10.0));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .add(egui::Button::new(RichText::new("Exact JSON").color(LIME).strong().size(11.0)).frame(false))
                                .clicked()
                            {
                                self.show_json_modal = true;
                            }
                        });
                    });
                    ui.add_space(4.0);
                    if let Some(ref scan) = self.basket_scan {
                        ui.columns(3, |cols| {
                            mini_stat(&mut cols[0], scan.ready.len(), "Monitored", LIME);
                            mini_stat(&mut cols[1], scan.waiting.len(), "Waiting", AMBER_LIGHT);
                            mini_stat(&mut cols[2], scan.omitted_count, "Kept local", Color32::WHITE);
                        });
                    }

                    ui.add_space(10.0);

                    ui.label(RichText::new("PRIVATE PATTERNS (HELD LOCAL)").color(MUTED_LIGHT).strong().size(10.0));
                    ui.add_space(3.0);
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.patterns_input)
                                .hint_text(RichText::new("@corp/*, internal-*").color(HINT_DARK))
                                .desired_width(218.0)
                                .font(egui::TextStyle::Monospace)
                                .text_color(Color32::WHITE)
                                .background_color(PINE_DARK),
                        );
                        if ui
                            .add(
                                egui::Button::new(RichText::new("Apply").color(Color32::WHITE).size(11.5))
                                    .fill(PINE_2)
                                    .stroke(Stroke::new(1.0, PINE_BORDER)),
                            )
                            .clicked()
                        {
                            // Persist private_patterns via checked save; roll back on failure.
                            let prev_patterns = self.private_patterns.clone();
                            self.private_patterns = self
                                .patterns_input
                                .split(',')
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty())
                                .collect();
                            if let Err(err) = self.save_persisted_state_checked() {
                                self.private_patterns = prev_patterns;
                                self.log_line(format!("[privacy] save failed; reverted private patterns ({})", err));
                                self.sync_status = format!("Could not save private patterns ({}) — reverted; retry shortly", err);
                            } else {
                                self.policy_gen = self.policy_gen.wrapping_add(1);
                                self.inspect_cache.clear();
                                let exp_ids: Vec<String> = self.expanded.iter().cloned().collect();
                                let all = self.all_items();
                                for id in exp_ids {
                                    if let Some(it) = all.iter().find(|x| x.id == id) {
                                        self.inspect_item(it, true);
                                    }
                                }
                                self.refresh_basket_scan();
                                self.check_local_drift();
                            }
                        }
                    });

                    ui.add_space(10.0);

                    ui.label(RichText::new("GROUPING").color(MUTED_LIGHT).strong().size(10.0));
                    ui.add_space(3.0);
                    ui.columns(2, |cols| {
                        let sep_on = self.mode == GroupMode::Separate;
                        if cols[0]
                            .add_sized(
                                Vec2::new(cols[0].available_width(), 24.0),
                                egui::Button::new(
                                    RichText::new("Separate")
                                        .color(if sep_on { LIME } else { MUTED_LIGHT })
                                        .size(11.5),
                                )
                                .fill(if sep_on { FOREST } else { PINE_DARK }),
                            )
                            .clicked()
                        {
                            self.mode = GroupMode::Separate;
                        }
                        let force_sep = self.basket_requires_separate();
                        let comb_on = self.mode == GroupMode::Combined && !force_sep;
                        let comb_resp = cols[1].add_enabled(
                            !force_sep,
                            egui::Button::new(
                                RichText::new("Combined")
                                    .color(if comb_on { LIME } else { MUTED_LIGHT })
                                    .size(11.5),
                            )
                            .min_size(Vec2::new(cols[1].available_width(), 24.0))
                            .fill(if comb_on { FOREST } else { PINE_DARK }),
                        );
                        if force_sep {
                            comb_resp.on_disabled_hover_text(
                                "Cluster & container targets are always tracked as 1 source per target",
                            );
                        } else if comb_resp.clicked() {
                            self.mode = GroupMode::Combined;
                        }
                    });
                    if self.mode == GroupMode::Combined {
                        ui.add_space(4.0);
                        ui.add(
                            egui::TextEdit::singleline(&mut self.combined_name)
                                .desired_width(ui.available_width())
                                .font(egui::TextStyle::Monospace)
                                .text_color(Color32::WHITE)
                                .background_color(PINE_DARK),
                        );
                    }

                    ui.add_space(10.0);

                    ui.label(RichText::new("REFRESH MODE").color(MUTED_LIGHT).strong().size(10.0));
                    ui.add_space(3.0);
                    if self.live_mode {
                        egui::ComboBox::from_id_salt("live_cadence_combo")
                            .width(ui.available_width())
                            .selected_text(match self.cadence.as_str() {
                                "manual" => "Manual only",
                                _ => "Daily at 03:17 (recommended)",
                            })
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut self.cadence, "daily".into(), "Daily at 03:17 (recommended)");
                                ui.selectable_value(&mut self.cadence, "manual".into(), "Manual only");
                            });
                    } else {
                        egui::ComboBox::from_id_salt("cadence_combo")
                            .width(ui.available_width())
                            .selected_text(match self.cadence.as_str() {
                                "daily" => "Daily (recommended)",
                                "6h" => "Every 6 hours",
                                "wake" => "On wake + daily catch-up",
                                _ => "Manual only",
                            })
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut self.cadence, "daily".into(), "Daily (recommended)");
                                ui.selectable_value(&mut self.cadence, "6h".into(), "Every 6 hours");
                                ui.selectable_value(&mut self.cadence, "wake".into(), "On wake + daily catch-up");
                                ui.selectable_value(&mut self.cadence, "manual".into(), "Manual only");
                            });
                    }
                });
            });

        if !self.basket.is_empty() {
            Frame::new()
                .fill(PINE_DARK)
                .stroke(Stroke::new(1.0, PINE_BORDER))
                .inner_margin(Margin::symmetric(14, 10))
                .show(ui, |ui| {
                    let src_count = match self.mode {
                        GroupMode::Combined => 1,
                        GroupMode::Separate => self.basket.len(),
                    };
                    let sched_label = match self.cadence.as_str() {
                        "6h" => "every 6h",
                        "wake" => "on wake",
                        _ => "daily",
                    };
                    ui.label(
                        RichText::new(format!(
                            "Nothing sent yet · {} write-only source{}",
                            src_count,
                            if src_count == 1 { "" } else { "s" }
                        ))
                        .color(MUTED_LIGHT)
                        .size(11.0),
                    );
                    ui.add_space(6.0);
                    if self.live_mode {
                        let send_busy = self.checkout_inflight || self.pairing.is_some();
                        // Only offer daily scheduling when at least one basket item is file/extractor-backed.
                        let has_schedulable = self.basket.iter().any(|q| q.item.stack != "sbom-mem");
                        let has_mem_sbom = self.basket.iter().any(|q| q.item.stack == "sbom-mem");
                        let want_sched = self.cadence != "manual" && has_schedulable;
                        let send_lbl = if self.checkout_inflight && !self.checkout_progress.is_empty() {
                            self.checkout_progress.as_str()
                        } else if self.pairing.is_some() {
                            "Waiting for browser pairing..."
                        } else if want_sched {
                            "Send & schedule (daily)"
                        } else {
                            "Send to PatchKeep"
                        };
                        if ui
                            .add_enabled(
                                !send_busy,
                                egui::Button::new(
                                    RichText::new(send_lbl)
                                        .color(PINE)
                                        .strong()
                                        .size(12.5),
                                )
                                .fill(if send_busy { Color32::from_rgb(168, 198, 174) } else { LIME })
                                .min_size(Vec2::new(ui.available_width(), 32.0))
                                .corner_radius(CornerRadius::same(6)),
                            )
                            .clicked()
                        {
                            self.start_mock_checkout(want_sched);
                        }
                        if want_sched {
                            ui.add_space(6.0);
                            if ui
                                .add_enabled(
                                    !send_busy,
                                    egui::Button::new(
                                        RichText::new("Send once (no schedule)")
                                            .color(Color32::from_rgb(225, 236, 229))
                                            .strong()
                                            .size(12.0),
                                    )
                                    .fill(PINE_2)
                                    .stroke(Stroke::new(1.0, PINE_BORDER))
                                    .min_size(Vec2::new(ui.available_width(), 28.0))
                                    .corner_radius(CornerRadius::same(6)),
                                )
                                .clicked()
                            {
                                self.start_mock_checkout(false);
                            }
                        }
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(if !has_schedulable {
                                "One-time upload · save SBOM to disk for automatic daily refresh"
                            } else if want_sched && has_mem_sbom {
                                "Schedules file-backed sources daily at 03:17 · in-memory SBOM uploads one-time"
                            } else if want_sched {
                                "Installs native daily 03:17 refresh · Rescan anytime"
                            } else {
                                "Manual refresh · click Rescan anytime"
                            })
                            .color(MUTED_LIGHT)
                            .size(10.5),
                        );
                    } else {
                        let send_busy = self.checkout_inflight || self.pairing.is_some();
                        if ui
                            .add_enabled(
                                !send_busy,
                                egui::Button::new(
                                    RichText::new(format!("Send & schedule ({})", sched_label))
                                        .color(PINE)
                                        .strong()
                                        .size(12.5),
                                )
                                .fill(if send_busy { Color32::from_rgb(168, 198, 174) } else { LIME })
                                .min_size(Vec2::new(ui.available_width(), 32.0))
                                .corner_radius(CornerRadius::same(6)),
                            )
                            .clicked()
                        {
                            self.start_mock_checkout(true);
                        }
                        ui.add_space(6.0);
                        if ui
                            .add_enabled(
                                !send_busy,
                                egui::Button::new(
                                    RichText::new("Send once (no schedule)")
                                        .color(Color32::from_rgb(225, 236, 229))
                                        .strong()
                                        .size(12.0),
                                )
                                .fill(PINE_2)
                                .stroke(Stroke::new(1.0, PINE_BORDER))
                                .min_size(Vec2::new(ui.available_width(), 28.0))
                                .corner_radius(CornerRadius::same(6)),
                            )
                            .clicked()
                        {
                            self.start_mock_checkout(false);
                        }
                    }
                });
        }
    }

    fn render_tracked_section(&mut self, ui: &mut egui::Ui) {
        let total_sources = self.subscriptions.len();
        let total_urgent: usize = self.subscriptions.iter().map(|s| s.mock_urgent).sum();
        let total_open: usize = self.subscriptions.iter().map(|s| s.mock_open).sum();
        let total_components: usize = self
            .subscriptions
            .iter()
            .map(|s| s.ready_count + s.waiting_count)
            .sum();

        let tracked_open = !self.collapsed_sections.contains("sec:tracked");
        let mut toggled_tracked = false;
        let mut clicked_poll_all = false;

        let tracked_frame = Frame::new()
            .fill(PAPER)
            .stroke(Stroke::new(1.0, BORDER))
            .inner_margin(Margin::symmetric(12, 5))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    if draw_chevron_button(ui, tracked_open) {
                        toggled_tracked = true;
                    }
                    ui.label(
                        RichText::new(format!("TRACKED ({})", total_sources))
                            .color(INK)
                            .strong()
                            .size(10.5),
                    );
                    if total_sources > 0 {
                        let summary = if total_open > 0 {
                            format!(
                                "{} urgent · {} open · {} components",
                                total_urgent, total_open, total_components
                            )
                        } else {
                            format!("0 known risks · {} components", total_components)
                        };
                        ui.label(RichText::new("·").color(MUTED).size(11.0));
                        ui.label(
                            RichText::new(summary)
                                .color(if total_open > 0 { CRIMSON } else { MUTED })
                                .size(11.5),
                        );
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if draw_refresh_button(ui, !self.subscriptions.is_empty()) {
                            clicked_poll_all = true;
                        }
                    });
                });
            });
        let tracked_click = tracked_frame
            .response
            .interact(egui::Sense::click())
            .on_hover_cursor(egui::CursorIcon::PointingHand);
        if tracked_click.clicked() && !clicked_poll_all {
            toggled_tracked = true;
        }

        if clicked_poll_all {
            self.start_background_rescan();
        }
        if toggled_tracked {
            if tracked_open {
                self.collapsed_sections.insert("sec:tracked".into());
                return;
            } else {
                self.collapsed_sections.remove("sec:tracked");
            }
        }
        if !tracked_open {
            return;
        }

        // Dedicated wrap-safe warning banner whenever OS daily schedule registration failed
        let active_sched_err = self.schedule_error_banner.clone().or_else(|| {
            self.subscriptions
                .iter()
                .find(|s| s.schedule_failed)
                .and_then(|s| s.schedule_error.clone())
        });
        if let Some(sched_err) = active_sched_err {
            let mut retry_sched = false;
            Frame::new()
                .fill(AMBER_SOFT)
                .stroke(Stroke::new(1.0, Color32::from_rgb(233, 207, 161)))
                .inner_margin(Margin::symmetric(14, 8))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new("Daily automatic refresh is not active")
                                    .color(AMBER)
                                    .strong()
                                    .size(11.5),
                            );
                            ui.add(
                                egui::Label::new(
                                    RichText::new(&sched_err)
                                        .color(INK)
                                        .size(11.0),
                                )
                                .wrap(),
                            );
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let rbtn = egui::Button::new(
                                RichText::new("Retry schedule").color(AMBER).strong().size(11.0),
                            )
                            .fill(SURFACE)
                            .stroke(Stroke::new(1.0, Color32::from_rgb(233, 207, 161)))
                            .corner_radius(CornerRadius::same(4));
                            if ui.add(rbtn).clicked() {
                                retry_sched = true;
                            }
                        });
                    });
                });
            if retry_sched {
                let daily_indices: Vec<usize> = self
                    .subscriptions
                    .iter()
                    .enumerate()
                    .filter(|(_, s)| s.cadence != "one-time" && s.cadence != "manual")
                    .map(|(i, _)| i)
                    .collect();
                let res = crate::schedule::install_daily_schedule();
                self.apply_schedule_install_result(&daily_indices, res);
                self.update_sync_status_after_uploads();
                let _ = self.save_persisted_state_checked();
            }
        }

        let mut toggle_reveal: Option<String> = None;
        let mut toggle_full: Option<String> = None;
        let mut copied_tok_key: Option<String> = None;
        let mut poll_idx: Option<usize> = None;
        let mut remove_idx: Option<usize> = None;
        let mut open_source: Option<(String, String)> = None;
        let mut toggle_expand_sub: Option<(String, ShelfItem)> = None;
        let now = now_epoch();

                let subs_snapshot = self.subscriptions.clone();
                let is_scanning_any = self.rescan_rx.is_some();
                for (idx, sub) in subs_snapshot.iter().enumerate() {
                    let sub_key = format!("sub:{}", sub.source_id);
                    let is_expanded = self.expanded.contains(&sub_key);
                    let is_active_scan = self.active_scan_source.as_deref() == Some(sub.source_id.as_str());
                    let is_uploading = sub.upload_inflight;
                    let is_waiting_results = sub.pending_claim.is_some();
                    let is_dimmed = is_scanning_any
                        && !is_active_scan
                        && !is_uploading
                        && !is_waiting_results
                        && !self.scanned_this_pass.contains(&sub.source_id);
                    let first_item = sub.items.first();
                    let synthetic_item = ShelfItem {
                        id: sub_key.clone(),
                        category: "tracked".into(),
                        title: sub.source_name.clone(),
                        suggested_name: sub.source_name.clone(),
                        stack: first_item.map(|i| i.stack.clone()).unwrap_or_default(),
                        covers: first_item.map(|i| i.covers.clone()).unwrap_or_else(|| "requirement".into()),
                        path: first_item.map(|i| i.path.clone()).unwrap_or_default(),
                        rel_path: first_item.map(|i| i.path.clone()).unwrap_or_default(),
                        status: if sub.ready_count > 0 { "covered".into() } else { "waiting".into() },
                        summary: String::new(),
                        approx_count: sub.ready_count + sub.waiting_count,
                    };

                    let fade_t = self
                        .recently_updated
                        .get(&sub.source_id)
                        .map(|t| (1.0 - (t.elapsed().as_secs_f32() / 1.8)).clamp(0.0, 1.0))
                        .unwrap_or(0.0);

                    let row_bg = if is_active_scan {
                        FOREST_SOFT
                    } else if is_uploading || is_waiting_results {
                        Color32::from_rgb(241, 247, 243)
                    } else if fade_t > 0.0 {
                        lerp_color(SURFACE, Color32::from_rgb(232, 245, 214), fade_t * 0.75)
                    } else if is_expanded {
                        Color32::from_rgb(243, 245, 240)
                    } else if is_dimmed {
                        Color32::from_rgb(250, 251, 248)
                    } else {
                        SURFACE
                    };
                    let title_color = if is_dimmed {
                        Color32::from_rgb(138, 152, 145)
                    } else {
                        INK
                    };
                    let meta_color = if is_dimmed {
                        Color32::from_rgb(168, 179, 173)
                    } else {
                        MUTED
                    };

                    let mut clicked_more = false;
                    let row_frame_resp = Frame::new()
                        .fill(row_bg)
                        .inner_margin(Margin {
                            left: 24,
                            right: 14,
                            top: 8,
                            bottom: 8,
                        })
                        .show(ui, |ui| {
                            let row_avail_w = ui.available_width();
                            let left_w = (row_avail_w - 430.0).max(170.0);
                            ui.horizontal(|ui| {
                                if draw_chevron_button(ui, is_expanded) {
                                    toggle_expand_sub = Some((sub_key.clone(), synthetic_item.clone()));
                                }
                                if is_active_scan || is_uploading || is_waiting_results {
                                    fourbox::spinner_widget(ui, 26.0, Surface::Paper);
                                } else {
                                    let spec = if sub.mock_malware > 0 || sub.mock_urgent > 0 || sub.mock_token_expired {
                                        FourBoxSpec::critical()
                                    } else if sub.has_local_changes || sub.mock_spooled || sub.ready_count == 0 {
                                        FourBoxSpec::waiting(true)
                                    } else {
                                        FourBoxSpec::ready(true)
                                    };
                                    fourbox::widget(ui, 26.0, spec, Surface::Paper);
                                }

                                ui.allocate_ui(egui::vec2(left_w, 34.0), |ui| {
                                    ui.set_max_width(left_w);
                                    ui.vertical(|ui| {
                                        let head_resp = ui
                                            .horizontal(|ui| {
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(&sub.source_name)
                                                            .color(title_color)
                                                            .strong()
                                                            .size(13.0),
                                                    )
                                                    .truncate(),
                                                );
                                                if is_active_scan {
                                                    ui.add(
                                                        egui::Label::new(
                                                            RichText::new(&self.active_scan_status)
                                                                .monospace()
                                                                .color(FOREST)
                                                                .strong()
                                                                .size(11.0),
                                                        )
                                                        .truncate(),
                                                    );
                                                } else if is_uploading {
                                                    ui.add(
                                                        egui::Label::new(
                                                            RichText::new("Sending inventory to PatchKeep...")
                                                                .monospace()
                                                                .color(FOREST)
                                                                .strong()
                                                                .size(11.0),
                                                        )
                                                        .truncate(),
                                                    );
                                                } else if is_waiting_results {
                                                    ui.add(
                                                        egui::Label::new(
                                                            RichText::new("Sent · waiting for results...")
                                                                .monospace()
                                                                .color(FOREST)
                                                                .strong()
                                                                .size(11.0),
                                                        )
                                                        .truncate(),
                                                    );
                                                } else if left_w > 290.0 {
                                                    ui.add(
                                                        egui::Label::new(
                                                            RichText::new(format!(
                                                                "{} monitored · {} waiting · {} kept local",
                                                                sub.ready_count, sub.waiting_count, sub.held_count
                                                            ))
                                                            .color(meta_color)
                                                            .size(11.5),
                                                        )
                                                        .truncate(),
                                                    );
                                                }
                                            })
                                            .response
                                            .interact(egui::Sense::click());
                                        if head_resp.clicked() {
                                            toggle_expand_sub = Some((sub_key.clone(), synthetic_item.clone()));
                                        }
                                    ui.horizontal(|ui| {
                                        let rev = self.revealed_tokens.contains(&sub.source_id);
                                        if draw_lock_button(ui, rev) {
                                            toggle_reveal = Some(sub.source_id.clone());
                                        }
                                        if rev {
                                            let full_tok = format!(
                                                "pk_rep_{}",
                                                sub.source_id.replace('-', "").chars().take(16).collect::<String>()
                                            );
                                            let show_full = self.full_tokens.contains(&sub.source_id);
                                            let display_tok = if show_full {
                                                full_tok.clone()
                                            } else {
                                                let tail: String = full_tok.chars().rev().take(6).collect::<String>().chars().rev().collect();
                                                format!("pk_rep_...{}", tail)
                                            };
                                            let key_resp = ui
                                                .add(
                                                    egui::Button::new(
                                                        RichText::new(display_tok)
                                                            .monospace()
                                                            .color(INK)
                                                            .size(11.0),
                                                    )
                                                    .frame(false),
                                                )
                                                .on_hover_text(if show_full {
                                                    "Click to shorten"
                                                } else {
                                                    "Click to reveal full token"
                                                });
                                            if key_resp.clicked() {
                                                toggle_full = Some(sub.source_id.clone());
                                            }
                                            let ckey = format!("tok:{}", sub.source_id);
                                            let is_c = self.is_copied(&ckey);
                                            if ui
                                                .add(
                                                    egui::Button::new(
                                                        RichText::new(if is_c { "Copied" } else { "Copy" })
                                                            .color(if is_c { FOREST } else { INK })
                                                            .size(10.0),
                                                    )
                                                    .fill(if is_c { FOREST_SOFT } else { PAPER })
                                                    .stroke(Stroke::new(1.0, if is_c { FOREST } else { BORDER })),
                                                )
                                                .clicked()
                                            {
                                                ui.ctx().copy_text(full_tok);
                                                copied_tok_key = Some(ckey);
                                            }
                                            ui.label(RichText::new("·").color(MUTED).size(11.0));
                                        }
                                        let short_rid = short_run_id(&sub.last_run_id);
                                        if sub.schedule_failed {
                                            let sched_lbl = ui.label(
                                                RichText::new("schedule failed")
                                                    .monospace()
                                                    .strong()
                                                    .color(AMBER)
                                                    .size(11.0),
                                            );
                                            if let Some(ref serr) = sub.schedule_error {
                                                sched_lbl.on_hover_text(serr);
                                            }
                                            if !short_rid.is_empty() {
                                                let rid_lbl = ui.label(
                                                    RichText::new(format!("· {}", short_rid))
                                                        .monospace()
                                                        .color(meta_color)
                                                        .size(11.0),
                                                );
                                                if sub.last_run_id != short_rid {
                                                    rid_lbl.on_hover_text(&sub.last_run_id);
                                                }
                                            }
                                        } else {
                                            let meta_text = if short_rid.is_empty() {
                                                sub.cadence.clone()
                                            } else {
                                                format!("{} · {}", sub.cadence, short_rid)
                                            };
                                            let meta_lbl = ui.label(
                                                RichText::new(meta_text)
                                                    .monospace()
                                                    .color(meta_color)
                                                    .size(11.0),
                                            );
                                            if !sub.last_run_id.is_empty() && sub.last_run_id != short_rid {
                                                meta_lbl.on_hover_text(&sub.last_run_id);
                                            }
                                        }
                                    });
                                });
                                });

                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    // Unified 26px control cluster: Overflow (•••) | Refresh (↻) | Open (↗) | Status Pill
                                    let menu_id = ui.make_persistent_id(format!("sub_menu_{}", sub.source_id));
                                    let more_resp = draw_more_button(ui);
                                    if more_resp.clicked() {
                                        clicked_more = true;
                                        ui.memory_mut(|m| m.toggle_popup(menu_id));
                                    }
                                    egui::popup_below_widget(
                                        ui,
                                        menu_id,
                                        &more_resp,
                                        egui::PopupCloseBehavior::CloseOnClick,
                                        |ui| {
                                            ui.set_min_width(165.0);
                                            if ui.button("Open in PatchKeep").clicked() {
                                                open_source = Some((sub.source_id.clone(), sub.source_name.clone()));
                                            }
                                            if ui.button("Copy source URL").clicked() {
                                                ui.ctx().copy_text(format!(
                                                    "https://app.patkp.com/source/{}",
                                                    sub.source_id
                                                ));
                                            }
                                            ui.separator();
                                            if ui
                                                .button(RichText::new("Stop tracking (remove)").color(CRIMSON))
                                                .clicked()
                                            {
                                                remove_idx = Some(idx);
                                            }
                                        },
                                    );

                                    ui.add_space(4.0);
                                    if draw_refresh_button(ui, true) {
                                        poll_idx = Some(idx);
                                    }
                                    ui.add_space(6.0);
                                    let tip = format!("Open in PatchKeep Console: https://app.patkp.com/source/{}", sub.source_id);
                                    let clicked_pill = if is_active_scan {
                                        status_link_pill(
                                            ui,
                                            "Scanning...",
                                            FOREST_SOFT,
                                            Color32::from_rgb(154, 198, 170),
                                            FOREST,
                                            &self.active_scan_status,
                                        )
                                    } else if is_uploading {
                                        status_link_pill(
                                            ui,
                                            "Sending...",
                                            FOREST_SOFT,
                                            Color32::from_rgb(154, 198, 170),
                                            FOREST,
                                            "Uploading local inventory snapshot to PatchKeep",
                                        )
                                    } else if let Some(ref err_msg) = sub.last_error {
                                        status_link_pill(
                                            ui,
                                            "Update failed",
                                            Color32::from_rgb(253, 238, 238),
                                            Color32::from_rgb(239, 185, 182),
                                            CRIMSON,
                                            err_msg,
                                        )
                                    } else if let Some(ref claim) = sub.pending_claim {
                                        let elapsed = claim.started_at.elapsed().as_secs();
                                        let label = if claim.state == "queued" {
                                            format!("Queued · {}s", elapsed)
                                        } else {
                                            format!("Matching · {}s", elapsed)
                                        };
                                        let claim_tip = format!(
                                            "Claim {} · GET /v1/alerts/claims/{} (attempt {}, backoff {}s) · non-blocking",
                                            claim.claim_id, claim.claim_id, claim.attempts, claim.retry_after_secs
                                        );
                                        status_link_pill(
                                            ui,
                                            &label,
                                            FOREST_SOFT,
                                            Color32::from_rgb(154, 198, 170),
                                            FOREST,
                                            &claim_tip,
                                        )
                                    } else if sub.mock_token_expired {
                                        status_link_pill(
                                            ui,
                                            "Token expired · Re-pair",
                                            Color32::from_rgb(253, 238, 238),
                                            Color32::from_rgb(239, 185, 182),
                                            CRIMSON,
                                            "401 Unauthorized · Re-pair to mint a fresh write-only token without losing local settings",
                                        )
                                    } else if sub.mock_spooled {
                                        status_link_pill(
                                            ui,
                                            "Spooled (offline)",
                                            AMBER_SOFT,
                                            Color32::from_rgb(233, 207, 161),
                                            AMBER,
                                            "1 run queued locally in spool/ · will replay automatically on reconnect",
                                        )
                                    } else if sub.has_local_changes {
                                        status_link_pill(ui, "Changed locally", AMBER_SOFT, Color32::from_rgb(233, 207, 161), AMBER, &tip)
                                    } else if sub.mock_malware > 0 {
                                        let r_lbl = format!("{} malware · {} open", sub.mock_malware, sub.mock_open);
                                        status_link_pill(
                                            ui,
                                            &r_lbl,
                                            Color32::from_rgb(253, 232, 232),
                                            CRIMSON,
                                            CRIMSON,
                                            &tip,
                                        )
                                    } else if sub.mock_open > 0 {
                                        let r_lbl = if sub.mock_urgent > 0 {
                                            format!("{} urgent · {} open", sub.mock_urgent, sub.mock_open)
                                        } else if let Some(ref gap) = sub.mock_partial_gap {
                                            format!("{} open · {}", sub.mock_open, gap)
                                        } else {
                                            format!("{} open risks", sub.mock_open)
                                        };
                                        status_link_pill(
                                            ui,
                                            &r_lbl,
                                            Color32::from_rgb(253, 238, 238),
                                            Color32::from_rgb(239, 185, 182),
                                            CRIMSON,
                                            &tip,
                                        )
                                    } else if self.live_mode && !sub.has_summary {
                                        let lbl = if sub.summary_token.is_none() {
                                            "Summary disconnected"
                                        } else {
                                            "Awaiting summary"
                                        };
                                        status_link_pill(ui, lbl, AMBER_SOFT, Color32::from_rgb(233, 207, 161), AMBER, &tip)
                                    } else if let Some(ref gap) = sub.mock_partial_gap {
                                        let g_lbl = format!("0 open · {}", gap);
                                        status_link_pill(ui, &g_lbl, AMBER_SOFT, Color32::from_rgb(233, 207, 161), AMBER, &tip)
                                    } else if sub.ready_count > 0 {
                                        status_link_pill(ui, "0 known · up to date", FOREST_SOFT, Color32::from_rgb(196, 218, 203), FOREST, &tip)
                                    } else {
                                        status_link_pill(ui, "Up to date · waiting", AMBER_SOFT, Color32::from_rgb(233, 207, 161), AMBER, &tip)
                                    };
                                    if clicked_pill {
                                        open_source = Some((sub.source_id.clone(), sub.source_name.clone()));
                                    }

                                    // Dedicated 2-line Last-Updated column on the right (fixed non-wrapping width)
                                    ui.add_space(10.0);
                                    let rel = relative_age(now, sub.last_sent_epoch);
                                    let wall = format_wall_time(sub.last_sent_epoch, self.tz_offset_secs);
                                    let (ts_top, ts_bottom, ts_fg) = if is_active_scan {
                                        ("Scanning now".to_string(), format!("prev {}", rel), FOREST)
                                    } else if is_uploading {
                                        ("Sending now".to_string(), format!("prev {}", rel), FOREST)
                                    } else if is_waiting_results {
                                        ("Waiting for results".to_string(), format!("sent {}", rel), FOREST)
                                    } else {
                                        let fg = if fade_t > 0.0 {
                                            lerp_color(INK, FOREST, fade_t)
                                        } else {
                                            meta_color
                                        };
                                        (rel, wall, fg)
                                    };
                                    ui.allocate_ui_with_layout(
                                        egui::vec2(126.0, 28.0),
                                        egui::Layout::top_down(egui::Align::Max),
                                        |ui| {
                                            ui.spacing_mut().item_spacing.y = 1.0;
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(ts_top)
                                                        .color(ts_fg)
                                                        .strong()
                                                        .size(11.0),
                                                )
                                                .wrap_mode(egui::TextWrapMode::Extend),
                                            );
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(ts_bottom)
                                                        .monospace()
                                                        .color(meta_color)
                                                        .size(10.0),
                                                )
                                                .wrap_mode(egui::TextWrapMode::Extend),
                                            );
                                        },
                                    );
                                });
                            });
                        });
                    let row_hit = row_frame_resp
                        .response
                        .interact(egui::Sense::click())
                        .on_hover_cursor(egui::CursorIcon::PointingHand);
                    if row_hit.clicked()
                        && !clicked_more
                        && toggle_expand_sub.is_none()
                        && toggle_reveal.is_none()
                        && toggle_full.is_none()
                        && copied_tok_key.is_none()
                        && poll_idx.is_none()
                        && remove_idx.is_none()
                        && open_source.is_none()
                    {
                        toggle_expand_sub = Some((sub_key.clone(), synthetic_item.clone()));
                    }
                    if is_active_scan || is_uploading || is_waiting_results {
                        let r = row_frame_resp.response.rect;
                        let bar_color = if is_active_scan {
                            FOREST
                        } else {
                            Color32::from_rgb(79, 143, 114)
                        };
                        ui.painter().rect_filled(
                            egui::Rect::from_min_max(r.left_top(), Pos2::new(r.left() + 3.0, r.bottom())),
                            CornerRadius::ZERO,
                            bar_color,
                        );
                    }
                    if is_expanded {
                        self.render_drawer(ui, &synthetic_item);
                    }
                    ui.separator();
                }
                if let Some((key, item)) = toggle_expand_sub {
                    if self.expanded.contains(&key) {
                        self.expanded.remove(&key);
                    } else {
                        self.expanded.insert(key.clone());
                        // Inspect all items of this subscription together
                        if let Some(sub) = self.subscriptions.iter().find(|s| format!("sub:{}", s.source_id) == key).cloned() {
                            let mut has_uncached_extractor = false;
                            for it in &sub.items {
                                if extractor::is_extractor_stack(&it.stack) && !self.extract_cache.contains_key(&it.id) {
                                    has_uncached_extractor = true;
                                    let shelf_it = ShelfItem {
                                        id: it.id.clone(),
                                        category: "container".into(),
                                        title: it.name.clone(),
                                        suggested_name: it.name.clone(),
                                        stack: it.stack.clone(),
                                        covers: it.covers.clone(),
                                        path: it.path.clone(),
                                        rel_path: it.path.clone(),
                                        status: "covered".into(),
                                        summary: String::new(),
                                        approx_count: 0,
                                    };
                                    self.inspect_item(&shelf_it, false);
                                }
                            }
                            if !has_uncached_extractor {
                                let res = privacy::scan_items_with_cache(
                                    &sub.items,
                                    &self.host,
                                    &self.private_patterns,
                                    &self.decisions,
                                    &self.sbom_blobs,
                                    &self.extract_cache,
                                );
                                self.inspect_cache.insert(item.id, res);
                            }
                        }
                    }
                }
                if let Some((sid, sname)) = open_source {
                    self.open_source_in_console(ui.ctx(), &sid, &sname);
                }
                if let Some(id) = toggle_reveal {
                    if !self.revealed_tokens.remove(&id) {
                        self.revealed_tokens.insert(id);
                    } else {
                        self.full_tokens.remove(&id);
                    }
                }
                if let Some(id) = toggle_full {
                    if !self.full_tokens.remove(&id) {
                        self.full_tokens.insert(id);
                    }
                }
                if let Some(ckey) = copied_tok_key {
                    self.mark_copied(ckey, ui.ctx());
                }
                if let Some(idx) = poll_idx {
                    self.poll_one_mock(idx);
                }
        if let Some(idx) = remove_idx {
            // Persist untrack via checked save; roll back if save fails so scheduled runs stay consistent.
            let removed = self.subscriptions.remove(idx);
            let removed_sid = removed.source_id.clone();
            if let Err(err) = self.save_persisted_state_checked() {
                self.subscriptions.insert(idx, removed);
                self.log_line(format!(
                    "[untrack] save failed for {}; reverted ({})",
                    privacy::safe_log_source(&removed_sid),
                    err
                ));
                self.sync_status = format!("Could not untrack source ({}) — reverted; retry shortly", err);
            } else {
                self.log_line(format!("[untrack] removed {}", privacy::safe_log_source(&removed_sid)));
            }
        }
    }

    fn render_folder_modal(&mut self, ctx: &egui::Context) {
        let mut close_clicked = false;
        egui::Window::new("folder_modal")
            .title_bar(false)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .fixed_size(Vec2::new(480.0, 150.0))
            .frame(
                Frame::new()
                    .fill(PINE)
                    .stroke(Stroke::new(1.0, PINE_BORDER))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::same(16)),
            )
            .show(ctx, |ui| {
                apply_dark_input_visuals(ui);
                ui.horizontal(|ui| {
                    fourbox::widget(ui, 22.0, FourBoxSpec::crown(), Surface::Pine);
                    ui.label(RichText::new("Add Folder to Scan Offline").color(Color32::WHITE).strong().size(14.0));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add(egui::Button::new(RichText::new("Close").color(MUTED_LIGHT).size(11.5)).frame(false))
                            .clicked()
                        {
                            close_clicked = true;
                        }
                    });
                });
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.folder_path_input)
                            .hint_text(RichText::new("~/src/my-repo").color(HINT_DARK))
                            .desired_width(375.0)
                            .font(egui::TextStyle::Monospace)
                            .text_color(Color32::WHITE)
                            .background_color(PINE_DARK),
                    );
                    if ui
                        .add(egui::Button::new(RichText::new("Add").color(PINE).strong().size(12.0)).fill(LIME))
                        .clicked()
                    {
                        let p = self.folder_path_input.clone();
                        self.add_folder_path(&p);
                    }
                });
                if let Some(ref err) = self.folder_error {
                    ui.add_space(8.0);
                    ui.label(RichText::new(err).color(Color32::from_rgb(255, 199, 196)).size(11.5));
                }
            });
        if close_clicked {
            self.show_folder_modal = false;
        }
    }

    fn render_sbom_modal(&mut self, ctx: &egui::Context) {
        let mut close_clicked = false;
        egui::Window::new("sbom_modal")
            .title_bar(false)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .fixed_size(Vec2::new(500.0, 215.0))
            .frame(
                Frame::new()
                    .fill(PINE)
                    .stroke(Stroke::new(1.0, PINE_BORDER))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::same(16)),
            )
            .show(ctx, |ui| {
                apply_dark_input_visuals(ui);
                ui.horizontal(|ui| {
                    fourbox::widget(ui, 22.0, FourBoxSpec::crown(), Surface::Pine);
                    ui.label(
                        RichText::new("Add SBOM (CycloneDX, SPDX, or PatchKeep JSON)")
                            .color(Color32::WHITE)
                            .strong()
                            .size(14.0),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add(egui::Button::new(RichText::new("Close").color(MUTED_LIGHT).size(11.5)).frame(false))
                            .clicked()
                        {
                            close_clicked = true;
                        }
                    });
                });
                ui.add_space(4.0);
                ui.label(
                    RichText::new("Parsed 100% locally offline · paths, hostnames & private registries held by default.")
                        .color(MUTED_LIGHT)
                        .size(11.5),
                );
                ui.add_space(12.0);
                ui.label(
                    RichText::new("LOCAL FILE PATH (OR DRAG & DROP FILE ONTO WINDOW)")
                        .color(MUTED_LIGHT)
                        .strong()
                        .size(10.0),
                );
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.sbom_path_input)
                            .hint_text(
                                RichText::new("/path/to/inventory.cdx.json or ~/bom.spdx.json")
                                    .color(HINT_DARK),
                            )
                            .desired_width(395.0)
                            .font(egui::TextStyle::Monospace)
                            .text_color(Color32::WHITE)
                            .background_color(PINE_DARK),
                    );
                    if ui
                        .add(
                            egui::Button::new(RichText::new("Add").color(PINE).strong().size(12.0))
                                .fill(LIME),
                        )
                        .clicked()
                    {
                        let p = self.sbom_path_input.clone();
                        self.add_sbom_from_path(&p);
                    }
                });

                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    if ui
                        .add(
                            egui::Button::new(RichText::new("Choose file...").color(Color32::WHITE).size(12.0))
                                .fill(PINE_2)
                                .stroke(Stroke::new(1.0, PINE_BORDER)),
                        )
                        .clicked()
                    {
                        self.pick_sbom_file_native();
                    }
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new("Load example CycloneDX (Example)")
                                    .color(LIME)
                                    .size(12.0),
                            )
                            .fill(PINE_2)
                            .stroke(Stroke::new(1.0, PINE_BORDER)),
                        )
                        .clicked()
                    {
                        let sample = r#"{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "metadata": {
    "component": { "name": "example-payments-api", "version": "2.4.0", "purl": "pkg:npm/example-payments-api@2.4.0" }
  },
  "components": [
    { "name": "express", "version": "4.19.2", "purl": "pkg:npm/express@4.19.2" },
    { "name": "lodash", "version": "4.17.21", "purl": "pkg:npm/lodash@4.17.21" },
    { "name": "requests", "version": "2.31.0", "purl": "pkg:pypi/Requests@2.31.0" },
    { "name": "tokio", "version": "1.38.0", "purl": "pkg:cargo/tokio@1.38.0" },
    { "name": "@acme/internal-auth", "version": "1.2.0", "purl": "pkg:npm/%40acme/internal-auth@1.2.0?repository_url=https://npm.acme.internal" },
    { "name": "libssl3", "version": "3.0.2-0ubuntu1.29", "purl": "pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1.29" }
  ]
}"#;
                        self.add_sbom_from_memory("example-app.cdx.json (Example)", sample.into());
                    }
                });

                if let Some(ref err) = self.sbom_error {
                    ui.add_space(8.0);
                    ui.label(RichText::new(err).color(Color32::from_rgb(255, 199, 196)).size(11.5));
                }
            });
        if close_clicked {
            self.show_sbom_modal = false;
        }
    }

    fn scan_k8s_inline(&mut self) {
        self.k8s_error = None;
        self.k8s_loading = true;
        if self.k8s_contexts.is_empty() {
            let (tx, rx) = mpsc::channel();
            self.k8s_ctx_rx = Some(rx);
            let repaint_ctx = self.egui_ctx.clone();
            std::thread::spawn(move || {
                let _ = tx.send(extractor::list_k8s_contexts());
                if let Some(c) = repaint_ctx {
                    c.request_repaint();
                }
            });
        } else {
            let c = self.k8s_selected_context.clone();
            let ns = self.k8s_selected_namespace.clone();
            self.load_k8s_targets(c, ns);
        }
    }

    fn scan_docker_inline(&mut self) {
        self.docker_error = None;
        self.docker_loading = true;
        let (tx, rx) = mpsc::channel();
        self.docker_rx = Some(rx);
        let repaint_ctx = self.egui_ctx.clone();
        std::thread::spawn(move || {
            let ctrs = extractor::list_docker_containers();
            let imgs = extractor::list_docker_images();
            let _ = tx.send((ctrs, imgs));
            if let Some(c) = repaint_ctx {
                c.request_repaint();
            }
        });
    }

    fn upsert_discovered_k8s_targets(&mut self, targets: &[K8sTarget]) {
        for t in targets {
            let target_json = extractor::encode_k8s_path(
                &t.context,
                &t.namespace,
                &t.workload,
                &t.container,
                &t.platform,
            );
            let id = format!(
                "k8s:{}:{}:{}:{}:{}",
                t.context, t.namespace, t.workload, t.container, t.platform
            );
            let plat_disp = if t.platform.is_empty() {
                "auto"
            } else {
                t.platform.as_str()
            };
            let item = ShelfItem {
                id: id.clone(),
                category: "k8s".into(),
                title: format!("{}/{} · {} ({})", t.namespace, t.workload, t.container, plat_disp),
                suggested_name: t.default_source_name.clone(),
                stack: "k8s-workload".into(),
                covers: "image".into(),
                path: target_json,
                rel_path: format!(
                    "k8s://{}/{} · container={} · {} ({} pod{})",
                    t.namespace,
                    t.workload,
                    t.container,
                    plat_disp,
                    t.pod_count,
                    if t.pod_count == 1 { "" } else { "s" }
                ),
                status: "covered".into(),
                summary: if t.verifiable {
                    "Verified digest · click to inspect".into()
                } else {
                    "Unverifiable imageID (will refuse)".into()
                },
                approx_count: 0,
            };
            if let Some(existing) = self.custom_sboms.iter_mut().find(|x| x.id == id) {
                existing.summary = item.summary;
                existing.rel_path = item.rel_path;
            } else {
                self.custom_sboms.push(item);
            }
        }
    }

    fn upsert_discovered_docker_containers(&mut self, ctrs: &[DockerContainer]) {
        for ctr in ctrs {
            let target = if !ctr.name.is_empty() { &ctr.name } else { &ctr.id };
            let id = format!("docker-ctr:{}", ctr.id);
            let item = ShelfItem {
                id: id.clone(),
                category: "container".into(),
                title: format!("Container · {}", target),
                suggested_name: format!("{} · container · {}", self.host.machine_label, target),
                stack: "docker-container".into(),
                covers: "image".into(),
                path: target.to_string(),
                rel_path: format!("docker://container/{} ({})", target, ctr.image),
                status: "covered".into(),
                summary: format!("Running · {}", ctr.status),
                approx_count: 0,
            };
            if !self.custom_sboms.iter().any(|x| x.id == id) {
                self.custom_sboms.push(item);
            }
        }
    }

    fn upsert_discovered_docker_images(&mut self, imgs: &[DockerImage]) {
        for img in imgs {
            let id = format!("docker-img:{}", img.ref_name);
            let item = ShelfItem {
                id: id.clone(),
                category: "container".into(),
                title: format!("Image · {}", img.ref_name),
                suggested_name: format!("{} · image · {}", self.host.machine_label, img.ref_name),
                stack: "docker-image".into(),
                covers: "image".into(),
                path: img.ref_name.clone(),
                rel_path: format!("docker://image/{} ({})", img.ref_name, img.size),
                status: "covered".into(),
                summary: format!("Local image · {}", img.size),
                approx_count: 0,
            };
            if !self.custom_sboms.iter().any(|x| x.id == id) {
                self.custom_sboms.push(item);
            }
        }
    }

    fn render_k8s_discovery_row(&mut self, ui: &mut egui::Ui, k8s_filtered: &[ShelfItem]) {
        let mut trigger_scan = false;
        let mut trigger_add_all = false;
        let mut trigger_remove_all = false;
        let mut toggle_settings = false;
        let mut reload_ctx: Option<String> = None;
        let mut reload_ns: Option<String> = None;
        // Skip unverifiable K8s targets (bare runtime imageIDs that cannot be pulled) in Add all.
        let verifiable_ids: BTreeSet<String> = self
            .k8s_targets
            .iter()
            .filter(|t| t.verifiable)
            .map(|t| format!("k8s:{}:{}:{}:{}:{}", t.context, t.namespace, t.workload, t.container, t.platform))
            .collect();
        let addable_k8s: Vec<&ShelfItem> = k8s_filtered
            .iter()
            .filter(|i| self.k8s_targets.is_empty() || verifiable_ids.contains(&i.id))
            .collect();
        let unadded_count = addable_k8s.iter().filter(|i| !self.is_queued(&i.id)).count();

        Frame::new()
            .fill(Color32::from_rgb(245, 247, 243))
            .inner_margin(Margin {
                left: 24,
                right: 14,
                top: 7,
                bottom: 7,
            })
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 1.0;
                            ui.label(
                                RichText::new("Scan Kubernetes Cluster")
                                    .color(INK)
                                    .strong()
                                    .size(12.5),
                            );
                            let sub = if self.k8s_loading {
                                "Enumerating running workloads via local kubectl...".to_string()
                            } else if let Some(ref err) = self.k8s_error {
                                err.clone()
                            } else if !self.k8s_selected_context.is_empty() {
                                let ns_lbl = if self.k8s_selected_namespace == "*" {
                                    "all namespaces"
                                } else {
                                    self.k8s_selected_namespace.as_str()
                                };
                                format!(
                                    "Context: {} · {} · {} workload{} discovered",
                                    self.k8s_selected_context,
                                    ns_lbl,
                                    self.k8s_targets.len(),
                                    if self.k8s_targets.len() == 1 { "" } else { "s" }
                                )
                            } else {
                                "Click Scan to enumerate running workloads from your current kubectl context".to_string()
                            };
                            let sub_c = if self.k8s_error.is_some() { AMBER } else { MUTED };
                            ui.label(RichText::new(sub).color(sub_c).size(11.0));
                        });

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new("Options")
                                            .color(if self.k8s_settings_open { FOREST } else { INK })
                                            .strong()
                                            .size(11.5),
                                    )
                                    .fill(if self.k8s_settings_open { FOREST_SOFT } else { SURFACE })
                                    .stroke(Stroke::new(1.0, if self.k8s_settings_open { FOREST } else { BORDER }))
                                    .min_size(Vec2::new(62.0, 24.0))
                                    .corner_radius(CornerRadius::same(4)),
                                )
                                .on_hover_text("Scanning preferences: context, namespace, filter & tool path")
                                .clicked()
                            {
                                toggle_settings = true;
                            }
                            if !addable_k8s.is_empty() && !self.k8s_loading {
                                ui.add_space(6.0);
                                let all_added = unadded_count == 0;
                                let lbl = if all_added {
                                    "Remove all".to_string()
                                } else {
                                    format!("Add all ({})", unadded_count)
                                };
                                let fill = if all_added { SURFACE } else { FOREST_SOFT };
                                let stroke_c = if all_added { BORDER } else { FOREST };
                                let text_c = if all_added { MUTED } else { FOREST };
                                let tip = if all_added {
                                    "Remove all visible verifiable Kubernetes workloads from queue"
                                } else {
                                    "Add all visible verifiable Kubernetes workloads to queue"
                                };
                                if ui
                                    .add(
                                        egui::Button::new(RichText::new(&lbl).color(text_c).strong().size(11.5))
                                            .fill(fill)
                                            .stroke(Stroke::new(1.0, stroke_c))
                                            .min_size(Vec2::new(76.0, 24.0))
                                            .corner_radius(CornerRadius::same(4)),
                                    )
                                    .on_hover_text(tip)
                                    .clicked()
                                {
                                    if all_added {
                                        trigger_remove_all = true;
                                    } else {
                                        trigger_add_all = true;
                                    }
                                }
                            }
                            ui.add_space(6.0);
                            let scan_lbl = if self.k8s_loading { "Scanning..." } else { "Scan" };
                            if ui
                                .add_enabled(
                                    !self.k8s_loading,
                                    egui::Button::new(RichText::new(scan_lbl).color(FOREST).strong().size(11.5))
                                        .fill(FOREST_SOFT)
                                        .stroke(Stroke::new(1.0, FOREST))
                                        .min_size(Vec2::new(64.0, 24.0))
                                        .corner_radius(CornerRadius::same(4)),
                                )
                                .on_hover_text("Enumerate running Kubernetes workloads read-only")
                                .clicked()
                            {
                                trigger_scan = true;
                            }
                        });
                });
            });

        if toggle_settings {
            self.k8s_settings_open = !self.k8s_settings_open;
            if self.k8s_settings_open && !self.k8s_loading {
                // Always refresh kubeconfig contexts when opening settings (preserving current selection if still present).
                let (tx, rx) = mpsc::channel();
                self.k8s_ctx_rx = Some(rx);
                let repaint_ctx = self.egui_ctx.clone();
                std::thread::spawn(move || {
                    let _ = tx.send(extractor::list_k8s_contexts());
                    if let Some(c) = repaint_ctx {
                        c.request_repaint();
                    }
                });
            }
        }

        if self.k8s_settings_open {
            Frame::new()
                .fill(RECESSED)
                .inner_margin(Margin {
                    left: 36,
                    right: 16,
                    top: 8,
                    bottom: 10,
                })
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("Context:").color(MUTED).strong().size(11.0));
                        egui::ComboBox::from_id_salt("inline_k8s_ctx")
                            .selected_text(if self.k8s_selected_context.is_empty() {
                                "(current context)"
                            } else {
                                &self.k8s_selected_context
                            })
                            .width(200.0)
                            .show_ui(ui, |ui| {
                                for c in self.k8s_contexts.clone() {
                                    if ui.selectable_label(self.k8s_selected_context == c, &c).clicked() {
                                        reload_ctx = Some(c);
                                    }
                                }
                            });
                        ui.add_space(10.0);
                        ui.label(RichText::new("Namespace:").color(MUTED).strong().size(11.0));
                        egui::ComboBox::from_id_salt("inline_k8s_ns")
                            .selected_text(if self.k8s_selected_namespace == "*" {
                                "All namespaces"
                            } else {
                                &self.k8s_selected_namespace
                            })
                            .width(155.0)
                            .show_ui(ui, |ui| {
                                if ui.selectable_label(self.k8s_selected_namespace == "*", "All namespaces").clicked() {
                                    reload_ns = Some("*".into());
                                }
                                for ns in self.k8s_namespaces.clone() {
                                    if ui.selectable_label(self.k8s_selected_namespace == ns, &ns).clicked() {
                                        reload_ns = Some(ns);
                                    }
                                }
                            });
                    });
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Filter:").color(MUTED).strong().size(11.0));
                        ui.add(
                            egui::TextEdit::singleline(&mut self.k8s_filter)
                                .hint_text("Match any part of namespace, workload, container, or platform...")
                                .desired_width(360.0)
                                .background_color(SURFACE),
                        );
                        if !self.k8s_filter.is_empty() && ui.small_button("Clear").clicked() {
                            self.k8s_filter.clear();
                        }
                    });
                    ui.add_space(6.0);
                    let cli_path = extractor::find_cli_binary()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "not found on PATH".into());
                    ui.label(
                        RichText::new(format!("Tool: local kubectl (read-only) · extractor: {}", cli_path))
                            .color(MUTED)
                            .monospace()
                            .size(10.5),
                    );
                });
        }

        let (sep, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), egui::Sense::hover());
        ui.painter().hline(sep.x_range(), sep.top(), Stroke::new(1.0, Color32::from_rgb(234, 238, 233)));

        if let Some(c) = reload_ctx {
            self.k8s_selected_context = c.clone();
            self.k8s_selected_namespace = "*".into();
            self.load_k8s_namespaces(c.clone());
            self.load_k8s_targets(c, "*".into());
        } else if let Some(ns) = reload_ns {
            self.k8s_selected_namespace = ns.clone();
            let c = self.k8s_selected_context.clone();
            self.load_k8s_targets(c, ns);
        } else if trigger_scan {
            self.scan_k8s_inline();
        } else if trigger_add_all {
            let mut changed = false;
            for item in addable_k8s {
                if !self.is_queued(&item.id) {
                    self.basket.push(QueuedItem {
                        item: item.clone(),
                        custom_name: item.suggested_name.clone(),
                    });
                    changed = true;
                }
            }
            if changed {
                self.refresh_basket_scan();
            }
        } else if trigger_remove_all {
            let ids: BTreeSet<String> = addable_k8s.iter().map(|i| i.id.clone()).collect();
            let before = self.basket.len();
            self.basket.retain(|q| !ids.contains(&q.item.id));
            if self.basket.len() != before {
                self.refresh_basket_scan();
            }
        }
    }

    fn render_docker_discovery_row(&mut self, ui: &mut egui::Ui) {
        let mut trigger_scan = false;
        let mut toggle_settings = false;
        let mut add_oci = false;
        let mut add_tar = false;
        let mut add_bin = false;

        Frame::new()
            .fill(Color32::from_rgb(245, 247, 243))
            .inner_margin(Margin {
                left: 24,
                right: 14,
                top: 7,
                bottom: 7,
            })
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 1.0;
                            ui.label(
                                RichText::new("Scan Docker, Remote OCI Images & Go Binaries")
                                    .color(INK)
                                    .strong()
                                    .size(12.5),
                            );
                            let sub = if self.docker_loading {
                                "Enumerating running containers & local images via Docker...".to_string()
                            } else if let Some(ref err) = self.docker_error {
                                format!("{} — click Options for remote OCI, .tar, or Go binary", err)
                            } else if !self.docker_containers.is_empty() || !self.docker_images.is_empty() {
                                format!(
                                    "{} running container{}, {} local image{} · click Options for remote OCI, .tar, or Go binary",
                                    self.docker_containers.len(),
                                    if self.docker_containers.len() == 1 { "" } else { "s" },
                                    self.docker_images.len(),
                                    if self.docker_images.len() == 1 { "" } else { "s" }
                                )
                            } else {
                                "Click Scan to enumerate local Docker · or Options for remote OCI image, .tar, or Go binary".to_string()
                            };
                            let sub_c = if self.docker_error.is_some() { AMBER } else { MUTED };
                            ui.label(RichText::new(sub).color(sub_c).size(11.0));
                        });

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new("Options")
                                            .color(if self.docker_settings_open { FOREST } else { INK })
                                            .strong()
                                            .size(11.5),
                                    )
                                    .fill(if self.docker_settings_open { FOREST_SOFT } else { SURFACE })
                                    .stroke(Stroke::new(1.0, if self.docker_settings_open { FOREST } else { BORDER }))
                                    .min_size(Vec2::new(62.0, 24.0))
                                    .corner_radius(CornerRadius::same(4)),
                                )
                                .on_hover_text("Preferences: filter, remote OCI image, .tar path, Go binary path")
                                .clicked()
                            {
                                toggle_settings = true;
                            }
                            ui.add_space(6.0);
                            let scan_lbl = if self.docker_loading { "Scanning..." } else { "Scan" };
                            if ui
                                .add_enabled(
                                    !self.docker_loading,
                                    egui::Button::new(RichText::new(scan_lbl).color(FOREST).strong().size(11.5))
                                        .fill(FOREST_SOFT)
                                        .stroke(Stroke::new(1.0, FOREST))
                                        .min_size(Vec2::new(64.0, 24.0))
                                        .corner_radius(CornerRadius::same(4)),
                                )
                                .on_hover_text("Enumerate running Docker containers & local images read-only")
                                .clicked()
                            {
                                trigger_scan = true;
                            }
                        });
                });
            });

        if toggle_settings {
            self.docker_settings_open = !self.docker_settings_open;
        }

        if self.docker_settings_open {
            Frame::new()
                .fill(RECESSED)
                .inner_margin(Margin {
                    left: 36,
                    right: 16,
                    top: 8,
                    bottom: 10,
                })
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Filter:").color(MUTED).strong().size(11.0));
                        ui.add(
                            egui::TextEdit::singleline(&mut self.docker_filter)
                                .hint_text("Match any part of container, image, tag, or binary name/ID...")
                                .desired_width(360.0)
                                .background_color(SURFACE),
                        );
                        if !self.docker_filter.is_empty() && ui.small_button("Clear").clicked() {
                            self.docker_filter.clear();
                        }
                    });
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("OCI Image:").color(MUTED).strong().size(11.0));
                        ui.add(
                            egui::TextEdit::singleline(&mut self.oci_image_input)
                                .hint_text("alpine:3.22 or ghcr.io/org/app@sha256:...")
                                .desired_width(240.0)
                                .font(egui::TextStyle::Monospace)
                                .background_color(SURFACE),
                        );
                        ui.add(
                            egui::TextEdit::singleline(&mut self.oci_platform_input)
                                .hint_text("linux/amd64")
                                .desired_width(95.0)
                                .font(egui::TextStyle::Monospace)
                                .background_color(SURFACE),
                        );
                        if ui.button("Scan image").clicked() {
                            add_oci = true;
                        }
                    });
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Tarball:").color(MUTED).strong().size(11.0));
                        ui.add(
                            egui::TextEdit::singleline(&mut self.docker_tar_input)
                                .hint_text("/path/to/image.tar (or drag & drop .tar onto window)")
                                .desired_width(340.0)
                                .font(egui::TextStyle::Monospace)
                                .background_color(SURFACE),
                        );
                        if ui.button("Add tar").clicked() {
                            add_tar = true;
                        }
                    });
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Go Binary:").color(MUTED).strong().size(11.0));
                        ui.add(
                            egui::TextEdit::singleline(&mut self.go_binary_input)
                                .hint_text("/usr/local/bin/my-service")
                                .desired_width(340.0)
                                .font(egui::TextStyle::Monospace)
                                .background_color(SURFACE),
                        );
                        if ui.button("Add binary").clicked() {
                            add_bin = true;
                        }
                    });
                });
        }

        let (sep, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), egui::Sense::hover());
        ui.painter().hline(sep.x_range(), sep.top(), Stroke::new(1.0, Color32::from_rgb(234, 238, 233)));

        if trigger_scan {
            self.scan_docker_inline();
        } else if add_oci {
            self.add_oci_image_item();
        } else if add_tar {
            let p = self.docker_tar_input.clone();
            self.docker_tar_input.clear();
            self.add_docker_tar_item(&p);
        } else if add_bin {
            let p = self.go_binary_input.clone();
            self.go_binary_input.clear();
            self.add_go_binary_item(&p);
        }
    }

    fn render_workspace_discovery_row(&mut self, ui: &mut egui::Ui) {
        let mut pick_folder = false;
        let mut open_sbom = false;
        let mut toggle_settings = false;

        Frame::new()
            .fill(Color32::from_rgb(245, 247, 243))
            .inner_margin(Margin {
                left: 24,
                right: 14,
                top: 7,
                bottom: 7,
            })
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 1.0;
                            ui.label(
                                RichText::new("Scan Folders & SBOM Files")
                                    .color(INK)
                                    .strong()
                                    .size(12.5),
                            );
                            ui.label(
                                RichText::new(format!(
                                    "{} watched folder{} · offline lockfiles, GitHub Actions & CycloneDX/SPDX",
                                    self.watched_roots.len(),
                                    if self.watched_roots.len() == 1 { "" } else { "s" }
                                ))
                                .color(MUTED)
                                .size(11.0),
                            );
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new("Options")
                                            .color(if self.workspace_settings_open { FOREST } else { INK })
                                            .strong()
                                            .size(11.5),
                                    )
                                    .fill(if self.workspace_settings_open { FOREST_SOFT } else { SURFACE })
                                    .stroke(Stroke::new(1.0, if self.workspace_settings_open { FOREST } else { BORDER }))
                                    .min_size(Vec2::new(62.0, 24.0))
                                    .corner_radius(CornerRadius::same(4)),
                                )
                                .on_hover_text("Workspace filter & watched folder paths")
                                .clicked()
                            {
                                toggle_settings = true;
                            }
                            ui.add_space(6.0);
                            if ui
                                .add(
                                    egui::Button::new(RichText::new("+ SBOM").color(INK).strong().size(11.5))
                                        .fill(SURFACE)
                                        .stroke(Stroke::new(1.0, BORDER))
                                        .min_size(Vec2::new(62.0, 24.0))
                                        .corner_radius(CornerRadius::same(4)),
                                )
                                .clicked()
                            {
                                open_sbom = true;
                            }
                            ui.add_space(6.0);
                            if ui
                                .add(
                                    egui::Button::new(RichText::new("+ Folder").color(FOREST).strong().size(11.5))
                                        .fill(FOREST_SOFT)
                                        .stroke(Stroke::new(1.0, FOREST))
                                        .min_size(Vec2::new(68.0, 24.0))
                                        .corner_radius(CornerRadius::same(4)),
                                )
                                .clicked()
                            {
                                pick_folder = true;
                            }
                        });
                });
            });

        if toggle_settings {
            self.workspace_settings_open = !self.workspace_settings_open;
        }
        if self.workspace_settings_open {
            Frame::new()
                .fill(RECESSED)
                .inner_margin(Margin {
                    left: 36,
                    right: 16,
                    top: 8,
                    bottom: 10,
                })
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Filter:").color(MUTED).strong().size(11.0));
                        ui.add(
                            egui::TextEdit::singleline(&mut self.workspace_filter)
                                .hint_text("Match any part of manifest name, stack, or path...")
                                .desired_width(360.0)
                                .background_color(SURFACE),
                        );
                        if !self.workspace_filter.is_empty() && ui.small_button("Clear").clicked() {
                            self.workspace_filter.clear();
                        }
                    });
                    ui.add_space(4.0);
                    let roots: Vec<String> = self
                        .watched_roots
                        .iter()
                        .map(|p| p.display().to_string())
                        .collect();
                    ui.label(
                        RichText::new(format!("Paths: {}", roots.join("  ·  ")))
                            .color(MUTED)
                            .monospace()
                            .size(10.5),
                    );
                });
        }

        let (sep, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), egui::Sense::hover());
        ui.painter().hline(sep.x_range(), sep.top(), Stroke::new(1.0, Color32::from_rgb(234, 238, 233)));

        if pick_folder {
            self.pick_folder_native();
        } else if open_sbom {
            self.sbom_error = None;
            self.show_sbom_modal = true;
        }
    }

    #[allow(dead_code)]
    fn open_cluster_modal(&mut self) {
        self.show_cluster_modal = true;
        self.k8s_error = None;
        self.k8s_loading = true;
        self.k8s_targets.clear();
        self.k8s_selected_targets.clear();
        self.k8s_label_overrides.clear();
        let (tx, rx) = mpsc::channel();
        self.k8s_ctx_rx = Some(rx);
        std::thread::spawn(move || {
            let _ = tx.send(extractor::list_k8s_contexts());
        });
    }

    fn load_k8s_namespaces(&mut self, context: String) {
        self.k8s_loading = true;
        self.k8s_error = None;
        let (tx, rx) = mpsc::channel();
        self.k8s_ns_rx = Some(rx);
        let repaint_ctx = self.egui_ctx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(extractor::list_k8s_namespaces(&context));
            if let Some(c) = repaint_ctx {
                c.request_repaint();
            }
        });
    }

    fn load_k8s_targets(&mut self, context: String, namespace: String) {
        self.k8s_loading = true;
        self.k8s_error = None;
        self.k8s_targets.clear();
        self.k8s_selected_targets.clear();
        self.k8s_label_overrides.clear();
        let (tx, rx) = mpsc::channel();
        self.k8s_tgt_rx = Some(rx);
        let repaint_ctx = self.egui_ctx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(extractor::discover_k8s_targets(&context, &namespace));
            if let Some(c) = repaint_ctx {
                c.request_repaint();
            }
        });
    }

    #[allow(dead_code)]
    fn open_docker_modal(&mut self) {
        self.show_docker_modal = true;
        self.docker_error = None;
        self.docker_loading = true;
        let (tx, rx) = mpsc::channel();
        self.docker_rx = Some(rx);
        std::thread::spawn(move || {
            let ctrs = extractor::list_docker_containers();
            let imgs = extractor::list_docker_images();
            let _ = tx.send((ctrs, imgs));
        });
    }

    fn poll_runtime_discovery(&mut self, ctx: &egui::Context) {
        if let Some(ref rx) = self.k8s_ctx_rx {
            match rx.try_recv() {
                Ok(Ok(res)) => {
                    self.k8s_ctx_rx = None;
                    let prev_empty = self.k8s_contexts.is_empty();
                    self.k8s_contexts = res.contexts;
                    if self.k8s_selected_context.is_empty()
                        || !self.k8s_contexts.contains(&self.k8s_selected_context)
                    {
                        if !res.current.is_empty() {
                            self.k8s_selected_context = res.current;
                        } else if let Some(first) = self.k8s_contexts.first() {
                            self.k8s_selected_context = first.clone();
                        }
                    }
                    let c = self.k8s_selected_context.clone();
                    let ns = self.k8s_selected_namespace.clone();
                    self.load_k8s_namespaces(c.clone());
                    if prev_empty || self.k8s_loading {
                        self.load_k8s_targets(c, ns);
                    }
                }
                Ok(Err(e)) => {
                    self.k8s_ctx_rx = None;
                    self.k8s_loading = false;
                    self.k8s_error = Some(e);
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.k8s_ctx_rx = None;
                    self.k8s_loading = false;
                }
                Err(mpsc::TryRecvError::Empty) => {
                    ctx.request_repaint_after(std::time::Duration::from_millis(80));
                }
            }
        }
        if let Some(ref rx) = self.k8s_ns_rx {
            match rx.try_recv() {
                Ok(Ok(nss)) => {
                    self.k8s_ns_rx = None;
                    self.k8s_namespaces = nss;
                    if self.k8s_tgt_rx.is_none() && self.k8s_ctx_rx.is_none() {
                        self.k8s_loading = false;
                    }
                }
                Ok(Err(_)) | Err(mpsc::TryRecvError::Disconnected) => {
                    self.k8s_ns_rx = None;
                    if self.k8s_tgt_rx.is_none() && self.k8s_ctx_rx.is_none() {
                        self.k8s_loading = false;
                    }
                }
                Err(mpsc::TryRecvError::Empty) => {
                    ctx.request_repaint_after(std::time::Duration::from_millis(80));
                }
            }
        }
        if let Some(ref rx) = self.k8s_tgt_rx {
            match rx.try_recv() {
                Ok(Ok(targets)) => {
                    self.k8s_tgt_rx = None;
                    self.k8s_loading = false;
                    self.k8s_targets = targets.clone();
                    self.k8s_selected_targets.clear();
                    self.k8s_label_overrides.clear();
                    for (idx, t) in self.k8s_targets.iter().enumerate() {
                        self.k8s_label_overrides.insert(idx, t.default_source_name.clone());
                    }
                    // Auto-populate discovered K8s targets inline in UNTRACKED · KUBERNETES
                    self.upsert_discovered_k8s_targets(&targets);
                    ctx.request_repaint();
                }
                Ok(Err(e)) => {
                    self.k8s_tgt_rx = None;
                    self.k8s_loading = false;
                    self.k8s_error = Some(e);
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.k8s_tgt_rx = None;
                    self.k8s_loading = false;
                }
                Err(mpsc::TryRecvError::Empty) => {
                    ctx.request_repaint_after(std::time::Duration::from_millis(80));
                }
            }
        }
        if let Some(ref rx) = self.docker_rx {
            match rx.try_recv() {
                Ok((ctrs, imgs)) => {
                    self.docker_rx = None;
                    self.docker_loading = false;
                    match ctrs {
                        Ok(v) => {
                            self.docker_containers = v.clone();
                            self.upsert_discovered_docker_containers(&v);
                        }
                        Err(e) => self.docker_error = Some(e),
                    }
                    match imgs {
                        Ok(v) => {
                            self.docker_images = v.clone();
                            self.upsert_discovered_docker_images(&v);
                        }
                        Err(e) => {
                            if self.docker_error.is_none() {
                                self.docker_error = Some(e);
                            }
                        }
                    }
                    ctx.request_repaint();
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.docker_rx = None;
                    self.docker_loading = false;
                }
                Err(mpsc::TryRecvError::Empty) => {
                    ctx.request_repaint_after(std::time::Duration::from_millis(80));
                }
            }
        }
        let mut completed_extracts = Vec::new();
        while let Ok(msg) = self.inspect_rx.try_recv() {
            completed_extracts.push(msg);
        }
        if !completed_extracts.is_empty() {
            let all = self.all_items();
            let mut completed_ids = BTreeSet::new();
            for (id, gen, res) in completed_extracts {
                // Ignore obsolete extraction completions and invalidate inspect_cache before rebuild.
                if self.extract_gens.get(&id).copied() != Some(gen) {
                    continue;
                }
                self.inspecting_ids.remove(&id);
                self.extract_cache.insert(id.clone(), res);
                self.inspect_cache.remove(&id);
                completed_ids.insert(id.clone());
                if let Some(it) = all.iter().find(|x| x.id == id) {
                    self.inspect_item(it, false);
                }
            }
            // Rebuild aggregate inspect_cache["sub:<source_id>"] for expanded tracked subscriptions.
            let subs_to_rebuild: Vec<MockSub> = self
                .subscriptions
                .iter()
                .filter(|s| {
                    let key = format!("sub:{}", s.source_id);
                    self.expanded.contains(&key)
                        && s.items.iter().any(|it| completed_ids.contains(&it.id))
                        && !s.items.iter().any(|it| self.inspecting_ids.contains(&it.id))
                })
                .cloned()
                .collect();
            for sub in subs_to_rebuild {
                let key = format!("sub:{}", sub.source_id);
                let res = privacy::scan_items_with_cache(
                    &sub.items,
                    &self.host,
                    &self.private_patterns,
                    &self.decisions,
                    &self.sbom_blobs,
                    &self.extract_cache,
                );
                self.inspect_cache.insert(key, res);
            }
            if !self.basket.is_empty() {
                self.refresh_basket_scan();
            }
            ctx.request_repaint();
        } else if !self.inspecting_ids.is_empty() {
            ctx.request_repaint_after(std::time::Duration::from_millis(80));
        }
    }

    fn add_k8s_selected_targets(&mut self) {
        let mut added = Vec::new();
        for idx in self.k8s_selected_targets.clone() {
            let Some(t) = self.k8s_targets.get(idx).cloned() else {
                continue;
            };
            let label = self
                .k8s_label_overrides
                .get(&idx)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| t.default_source_name.clone());
            let target_json = extractor::encode_k8s_path(
                &t.context,
                &t.namespace,
                &t.workload,
                &t.container,
                &t.platform,
            );
            let id = format!(
                "k8s:{}:{}:{}:{}:{}",
                t.context, t.namespace, t.workload, t.container, t.platform
            );
            let plat_disp = if t.platform.is_empty() {
                "auto"
            } else {
                t.platform.as_str()
            };
            let item = ShelfItem {
                id: id.clone(),
                category: "k8s".into(),
                title: format!("{} · {} ({})", t.workload, t.container, plat_disp),
                suggested_name: label,
                stack: "k8s-workload".into(),
                covers: "image".into(),
                path: target_json,
                rel_path: format!(
                    "k8s://{}/{} · container={} · {} ({} pod{})",
                    t.namespace,
                    t.workload,
                    t.container,
                    plat_disp,
                    t.pod_count,
                    if t.pod_count == 1 { "" } else { "s" }
                ),
                status: "covered".into(),
                summary: if t.verifiable {
                    "Verified digest · click to inspect".into()
                } else {
                    "Unverifiable imageID (will refuse)".into()
                },
                approx_count: 0,
            };
            if let Some(existing) = self.custom_sboms.iter_mut().find(|x| x.id == id) {
                existing.suggested_name = item.suggested_name.clone();
                existing.summary = item.summary.clone();
            } else {
                self.custom_sboms.push(item.clone());
            }
            if let Some(q) = self.basket.iter_mut().find(|q| q.item.id == id) {
                q.custom_name = item.suggested_name.clone();
            }
            added.push(item);
        }
        self.show_cluster_modal = false;
        if let Some(first) = added.first() {
            self.expanded.insert(first.id.clone());
            self.inspect_item(first, true);
        }
        if !added.is_empty() {
            self.log_line(format!("Added {} Kubernetes workload target(s)", added.len()));
        }
    }

    fn add_oci_image_item(&mut self) {
        let image = self.oci_image_input.trim().to_string();
        if image.is_empty() {
            self.oci_error = Some("Enter an OCI image reference (e.g. alpine:3.22 or ghcr.io/org/app:1.0)".into());
            return;
        }
        let platform = self.oci_platform_input.trim().to_string();
        let label = self.oci_label_input.trim().to_string();
        let suggested = if !label.is_empty() {
            label
        } else {
            format!("oci · {}", image)
        };
        let encoded = extractor::encode_oci_path(&image, &platform);
        let id = format!("oci:{}:{}", image, platform);
        let plat_note = if platform.is_empty() {
            String::new()
        } else {
            format!(" ({})", platform)
        };
        let item = ShelfItem {
            id: id.clone(),
            category: "container".into(),
            title: format!("OCI Image · {}{}", image, plat_note),
            suggested_name: suggested,
            stack: "oci-image".into(),
            covers: "image".into(),
            path: encoded,
            rel_path: format!("oci://{}{}", image, plat_note),
            status: "covered".into(),
            summary: "Remote OCI stream (local creds only)".into(),
            approx_count: 0,
        };
        if !self.custom_sboms.iter().any(|x| x.id == id) {
            self.custom_sboms.push(item.clone());
        }
        self.show_image_modal = false;
        self.oci_image_input.clear();
        self.oci_platform_input.clear();
        self.oci_label_input.clear();
        self.expanded.insert(item.id.clone());
        self.inspect_item(&item, true);
        self.log_line("Added remote OCI image target (local credentials only).".into());
    }

    fn add_docker_container_item(&mut self, ctr: &DockerContainer) {
        let target = if !ctr.name.is_empty() { &ctr.name } else { &ctr.id };
        let id = format!("docker-ctr:{}", ctr.id);
        let item = ShelfItem {
            id: id.clone(),
            category: "container".into(),
            title: format!("Docker Container · {}", target),
            suggested_name: format!("{} · container · {}", self.host.machine_label, target),
            stack: "docker-container".into(),
            covers: "image".into(),
            path: target.to_string(),
            rel_path: format!("docker://container/{} ({})", target, ctr.image),
            status: "covered".into(),
            summary: format!("Running · {}", ctr.status),
            approx_count: 0,
        };
        if !self.custom_sboms.iter().any(|x| x.id == id) {
            self.custom_sboms.push(item.clone());
        }
        self.show_docker_modal = false;
        self.expanded.insert(item.id.clone());
        self.inspect_item(&item, true);
        self.log_line("Added local Docker container target.".into());
    }

    fn add_docker_image_item(&mut self, img: &DockerImage) {
        let id = format!("docker-img:{}", img.ref_name);
        let item = ShelfItem {
            id: id.clone(),
            category: "container".into(),
            title: format!("Docker Image · {}", img.ref_name),
            suggested_name: format!("{} · image · {}", self.host.machine_label, img.ref_name),
            stack: "docker-image".into(),
            covers: "image".into(),
            path: img.ref_name.clone(),
            rel_path: format!("docker://image/{} ({})", img.ref_name, img.size),
            status: "covered".into(),
            summary: format!("Local image · {}", img.size),
            approx_count: 0,
        };
        if !self.custom_sboms.iter().any(|x| x.id == id) {
            self.custom_sboms.push(item.clone());
        }
        self.show_docker_modal = false;
        self.expanded.insert(item.id.clone());
        self.inspect_item(&item, true);
        self.log_line("Added local Docker image target.".into());
    }

    fn add_docker_tar_item(&mut self, raw_path: &str) {
        let p = raw_path.trim().to_string();
        if p.is_empty() {
            return;
        }
        let fname = std::path::Path::new(&p)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("image.tar")
            .to_string();
        let id = format!("docker-tar:{}", p);
        let item = ShelfItem {
            id: id.clone(),
            category: "container".into(),
            title: format!("Image Tarball · {}", fname),
            // neutral default console source name so private local filenames never leave the machine.
            suggested_name: format!("{} · tar", self.host.machine_label),
            stack: "docker-tar".into(),
            covers: "image".into(),
            path: p.clone(),
            rel_path: p,
            status: "covered".into(),
            summary: "Local OCI/Docker tar archive".into(),
            approx_count: 0,
        };
        if !self.custom_sboms.iter().any(|x| x.id == id) {
            self.custom_sboms.push(item.clone());
        }
        self.show_docker_modal = false;
        self.expanded.insert(item.id.clone());
        self.inspect_item(&item, true);
        self.log_line(format!("Added image tarball {}", fname));
    }

    fn add_go_binary_item(&mut self, raw_path: &str) {
        let p = raw_path.trim().to_string();
        if p.is_empty() {
            return;
        }
        let fname = std::path::Path::new(&p)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("go-binary")
            .to_string();
        let id = format!("go-binary:{}", p);
        let item = ShelfItem {
            id: id.clone(),
            category: "binary".into(),
            title: format!("Go Binary · {}", fname),
            // neutral default console source name so private local filenames never leave the machine.
            suggested_name: format!("{} · go-binary", self.host.machine_label),
            stack: "go-binary".into(),
            covers: "binary".into(),
            path: p.clone(),
            rel_path: p,
            status: "covered".into(),
            summary: "Embedded Go buildinfo".into(),
            approx_count: 0,
        };
        if !self.custom_sboms.iter().any(|x| x.id == id) {
            self.custom_sboms.push(item.clone());
        }
        self.show_docker_modal = false;
        self.expanded.insert(item.id.clone());
        self.inspect_item(&item, true);
        self.log_line(format!("Added Go binary {}", fname));
    }

    fn render_cluster_modal(&mut self, ctx: &egui::Context) {
        let mut close_clicked = false;
        let mut reload_ctx: Option<String> = None;
        let mut reload_ns: Option<String> = None;
        let mut add_selected = false;

        egui::Window::new("cluster_modal")
            .title_bar(false)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .fixed_size(Vec2::new(640.0, 440.0))
            .frame(
                Frame::new()
                    .fill(PINE)
                    .stroke(Stroke::new(1.0, PINE_BORDER))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::same(16)),
            )
            .show(ctx, |ui| {
                apply_dark_input_visuals(ui);
                ui.horizontal(|ui| {
                    fourbox::widget(ui, 22.0, FourBoxSpec::crown(), Surface::Pine);
                    ui.label(RichText::new("Discover Kubernetes Cluster Workloads").color(Color32::WHITE).strong().size(14.0));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add(egui::Button::new(RichText::new("Close").color(MUTED_LIGHT).size(11.5)).frame(false))
                            .clicked()
                        {
                            close_clicked = true;
                        }
                    });
                });
                ui.add_space(4.0);
                ui.label(
                    RichText::new("Read-only via local kubectl · streams OCI layers with local registry creds · cluster & pod names never leave this machine.")
                        .color(MUTED_LIGHT)
                        .size(11.0),
                );
                ui.add_space(10.0);

                ui.horizontal(|ui| {
                    ui.label(RichText::new("Context:").color(MUTED_LIGHT).size(11.5));
                    egui::ComboBox::from_id_salt("k8s_ctx_combo")
                        .selected_text(if self.k8s_selected_context.is_empty() {
                            "(default)"
                        } else {
                            &self.k8s_selected_context
                        })
                        .width(210.0)
                        .show_ui(ui, |ui| {
                            for c in self.k8s_contexts.clone() {
                                if ui.selectable_label(self.k8s_selected_context == c, &c).clicked() {
                                    reload_ctx = Some(c);
                                }
                            }
                        });
                    ui.add_space(10.0);
                    ui.label(RichText::new("Namespace:").color(MUTED_LIGHT).size(11.5));
                    egui::ComboBox::from_id_salt("k8s_ns_combo")
                        .selected_text(if self.k8s_selected_namespace == "*" {
                            "All namespaces"
                        } else {
                            &self.k8s_selected_namespace
                        })
                        .width(170.0)
                        .show_ui(ui, |ui| {
                            if ui.selectable_label(self.k8s_selected_namespace == "*", "All namespaces").clicked() {
                                reload_ns = Some("*".into());
                            }
                            for ns in self.k8s_namespaces.clone() {
                                if ui.selectable_label(self.k8s_selected_namespace == ns, &ns).clicked() {
                                    reload_ns = Some(ns);
                                }
                            }
                        });
                });

                ui.add_space(10.0);
                if self.k8s_loading {
                    ui.label(RichText::new("Discovering running workloads via local kubectl...").color(LIME).size(12.0));
                } else if let Some(ref err) = self.k8s_error {
                    ui.label(RichText::new(err).color(Color32::from_rgb(255, 199, 196)).size(11.5));
                } else if self.k8s_targets.is_empty() {
                    ui.label(RichText::new("No running workload targets found in this scope.").color(MUTED_LIGHT).size(12.0));
                } else {
                    egui::ScrollArea::vertical().max_height(265.0).show(ui, |ui| {
                        for (idx, t) in self.k8s_targets.iter().enumerate() {
                            let mut checked = self.k8s_selected_targets.contains(&idx);
                            ui.horizontal(|ui| {
                                if ui.checkbox(&mut checked, "").changed() {
                                    if checked {
                                        self.k8s_selected_targets.insert(idx);
                                    } else {
                                        self.k8s_selected_targets.remove(&idx);
                                    }
                                }
                                let plat = if t.platform.is_empty() { "auto" } else { t.platform.as_str() };
                                ui.label(
                                    RichText::new(format!("{}/{} · {} ({})", t.namespace, t.workload, t.container, plat))
                                        .color(Color32::WHITE)
                                        .monospace()
                                        .size(11.0),
                                );
                                if !t.verifiable {
                                    ui.label(RichText::new("unverifiable").color(AMBER).size(10.0));
                                }
                                if let Some(lbl) = self.k8s_label_overrides.get_mut(&idx) {
                                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                        ui.add(
                                            egui::TextEdit::singleline(lbl)
                                                .desired_width(175.0)
                                                .font(egui::TextStyle::Monospace)
                                                .text_color(Color32::WHITE)
                                                .background_color(PINE_DARK),
                                        );
                                    });
                                }
                            });
                            ui.add_space(3.0);
                        }
                    });
                }

                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    let count = self.k8s_selected_targets.len();
                    if ui
                        .add_enabled(
                            count > 0,
                            egui::Button::new(
                                RichText::new(format!("Add {} Selected Target{}", count, if count == 1 { "" } else { "s" }))
                                    .color(PINE)
                                    .strong()
                                    .size(12.0),
                            )
                            .fill(LIME),
                        )
                        .clicked()
                    {
                        add_selected = true;
                    }
                    ui.label(
                        RichText::new("1 source per (workload, container, platform) · editable source label")
                            .color(MUTED_LIGHT)
                            .size(10.5),
                    );
                });
            });

        if let Some(c) = reload_ctx {
            self.k8s_selected_context = c.clone();
            self.k8s_selected_namespace = "*".into();
            self.load_k8s_namespaces(c.clone());
            self.load_k8s_targets(c, "*".into());
        } else if let Some(ns) = reload_ns {
            self.k8s_selected_namespace = ns.clone();
            let c = self.k8s_selected_context.clone();
            self.load_k8s_targets(c, ns);
        }
        if add_selected {
            self.add_k8s_selected_targets();
        }
        if close_clicked {
            self.show_cluster_modal = false;
        }
    }

    fn render_image_modal(&mut self, ctx: &egui::Context) {
        let mut close_clicked = false;
        let mut submit = false;
        egui::Window::new("image_modal")
            .title_bar(false)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .fixed_size(Vec2::new(500.0, 240.0))
            .frame(
                Frame::new()
                    .fill(PINE)
                    .stroke(Stroke::new(1.0, PINE_BORDER))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::same(16)),
            )
            .show(ctx, |ui| {
                apply_dark_input_visuals(ui);
                ui.horizontal(|ui| {
                    fourbox::widget(ui, 22.0, FourBoxSpec::crown(), Surface::Pine);
                    ui.label(RichText::new("Scan Remote OCI Image").color(Color32::WHITE).strong().size(14.0));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add(egui::Button::new(RichText::new("Close").color(MUTED_LIGHT).size(11.5)).frame(false))
                            .clicked()
                        {
                            close_clicked = true;
                        }
                    });
                });
                ui.add_space(4.0);
                ui.label(
                    RichText::new("Dockerless HTTPS stream · uses local ~/.docker/config.json creds only · verifies SHA-256 layer digests.")
                        .color(MUTED_LIGHT)
                        .size(11.0),
                );
                ui.add_space(12.0);
                ui.label(RichText::new("IMAGE REFERENCE").color(MUTED_LIGHT).strong().size(10.0));
                ui.add(
                    egui::TextEdit::singleline(&mut self.oci_image_input)
                        .hint_text(RichText::new("alpine:3.22 or ghcr.io/org/app@sha256:...").color(HINT_DARK))
                        .desired_width(460.0)
                        .font(egui::TextStyle::Monospace)
                        .text_color(Color32::WHITE)
                        .background_color(PINE_DARK),
                );
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new("PLATFORM (OPTIONAL)").color(MUTED_LIGHT).strong().size(10.0));
                        ui.add(
                            egui::TextEdit::singleline(&mut self.oci_platform_input)
                                .hint_text(RichText::new("linux/amd64").color(HINT_DARK))
                                .desired_width(180.0)
                                .font(egui::TextStyle::Monospace)
                                .text_color(Color32::WHITE)
                                .background_color(PINE_DARK),
                        );
                    });
                    ui.add_space(12.0);
                    ui.vertical(|ui| {
                        ui.label(RichText::new("SOURCE LABEL (OPTIONAL)").color(MUTED_LIGHT).strong().size(10.0));
                        ui.add(
                            egui::TextEdit::singleline(&mut self.oci_label_input)
                                .hint_text(RichText::new("prod-api-image").color(HINT_DARK))
                                .desired_width(260.0)
                                .font(egui::TextStyle::Monospace)
                                .text_color(Color32::WHITE)
                                .background_color(PINE_DARK),
                        );
                    });
                });
                ui.add_space(12.0);
                if ui
                    .add(egui::Button::new(RichText::new("Inspect Image").color(PINE).strong().size(12.0)).fill(LIME))
                    .clicked()
                {
                    submit = true;
                }
                if let Some(ref err) = self.oci_error {
                    ui.add_space(6.0);
                    ui.label(RichText::new(err).color(Color32::from_rgb(255, 199, 196)).size(11.5));
                }
            });
        if submit {
            self.add_oci_image_item();
        }
        if close_clicked {
            self.show_image_modal = false;
        }
    }

    fn render_docker_modal(&mut self, ctx: &egui::Context) {
        let mut close_clicked = false;
        let mut pick_ctr: Option<DockerContainer> = None;
        let mut pick_img: Option<DockerImage> = None;
        let mut add_tar = false;
        let mut add_bin = false;

        egui::Window::new("docker_modal")
            .title_bar(false)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .fixed_size(Vec2::new(560.0, 420.0))
            .frame(
                Frame::new()
                    .fill(PINE)
                    .stroke(Stroke::new(1.0, PINE_BORDER))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::same(16)),
            )
            .show(ctx, |ui| {
                apply_dark_input_visuals(ui);
                ui.horizontal(|ui| {
                    fourbox::widget(ui, 22.0, FourBoxSpec::crown(), Surface::Pine);
                    ui.label(RichText::new("Local Docker, Tarballs & Go Binaries").color(Color32::WHITE).strong().size(14.0));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add(egui::Button::new(RichText::new("Close").color(MUTED_LIGHT).size(11.5)).frame(false))
                            .clicked()
                        {
                            close_clicked = true;
                        }
                    });
                });
                ui.add_space(4.0);
                ui.label(
                    RichText::new("Read-only docker export/save (never runs docker exec or pulls) · or drop a .tar onto the window.")
                        .color(MUTED_LIGHT)
                        .size(11.0),
                );
                ui.add_space(10.0);

                if self.docker_loading {
                    ui.label(RichText::new("Querying local Docker daemon...").color(LIME).size(12.0));
                } else {
                    if let Some(ref err) = self.docker_error {
                        ui.label(RichText::new(format!("Docker daemon: {}", err)).color(AMBER).size(11.0));
                        ui.add_space(4.0);
                    }
                    egui::ScrollArea::vertical().max_height(190.0).show(ui, |ui| {
                        if !self.docker_containers.is_empty() {
                            ui.label(RichText::new("RUNNING CONTAINERS").color(MUTED_LIGHT).strong().size(10.0));
                            for c in &self.docker_containers {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(format!("{} ({})", c.name, c.image)).color(Color32::WHITE).monospace().size(11.0));
                                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                        if ui.add(egui::Button::new(RichText::new("Add").color(PINE).strong().size(11.0)).fill(LIME)).clicked() {
                                            pick_ctr = Some(c.clone());
                                        }
                                    });
                                });
                            }
                            ui.add_space(6.0);
                        }
                        if !self.docker_images.is_empty() {
                            ui.label(RichText::new("LOCAL IMAGES").color(MUTED_LIGHT).strong().size(10.0));
                            for im in &self.docker_images {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(format!("{} · {}", im.ref_name, im.size)).color(Color32::WHITE).monospace().size(11.0));
                                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                        if ui.add(egui::Button::new(RichText::new("Add").color(PINE).strong().size(11.0)).fill(LIME)).clicked() {
                                            pick_img = Some(im.clone());
                                        }
                                    });
                                });
                            }
                        }
                        if self.docker_containers.is_empty() && self.docker_images.is_empty() && self.docker_error.is_none() {
                            ui.label(RichText::new("No running containers or local images found.").color(MUTED_LIGHT).size(11.5));
                        }
                    });
                }

                ui.add_space(10.0);
                ui.label(RichText::new("OCI / DOCKER TAR ARCHIVE (.tar)").color(MUTED_LIGHT).strong().size(10.0));
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.docker_tar_input)
                            .hint_text(RichText::new("/path/to/image.tar").color(HINT_DARK))
                            .desired_width(450.0)
                            .font(egui::TextStyle::Monospace)
                            .text_color(Color32::WHITE)
                            .background_color(PINE_DARK),
                    );
                    if ui.add(egui::Button::new(RichText::new("Add").color(PINE).strong().size(12.0)).fill(LIME)).clicked() {
                        add_tar = true;
                    }
                });

                ui.add_space(8.0);
                ui.label(RichText::new("LOCAL GO BINARY (EMBEDDED BUILDINFO)").color(MUTED_LIGHT).strong().size(10.0));
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.go_binary_input)
                            .hint_text(RichText::new("/usr/local/bin/my-service").color(HINT_DARK))
                            .desired_width(450.0)
                            .font(egui::TextStyle::Monospace)
                            .text_color(Color32::WHITE)
                            .background_color(PINE_DARK),
                    );
                    if ui.add(egui::Button::new(RichText::new("Add").color(PINE).strong().size(12.0)).fill(LIME)).clicked() {
                        add_bin = true;
                    }
                });
            });

        if let Some(c) = pick_ctr {
            self.add_docker_container_item(&c);
        } else if let Some(im) = pick_img {
            self.add_docker_image_item(&im);
        } else if add_tar {
            let p = self.docker_tar_input.clone();
            self.docker_tar_input.clear();
            self.add_docker_tar_item(&p);
        } else if add_bin {
            let p = self.go_binary_input.clone();
            self.go_binary_input.clear();
            self.add_go_binary_item(&p);
        }
        if close_clicked {
            self.show_docker_modal = false;
        }
    }

    fn render_json_modal(&mut self, ctx: &egui::Context) {
        let Some(ref scan) = self.basket_scan else {
            self.show_json_modal = false;
            return;
        };
        let mut close_clicked = false;
        let pretty = scan.payload_json.to_string_pretty();
        let digest = scan.content_digest.clone();
        egui::Window::new("json_modal")
            .title_bar(false)
            .collapsible(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .default_size(Vec2::new(660.0, 440.0))
            .frame(
                Frame::new()
                    .fill(PINE)
                    .stroke(Stroke::new(1.0, PINE_BORDER))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::same(14)),
            )
            .show(ctx, |ui| {
                apply_dark_input_visuals(ui);
                ui.horizontal(|ui| {
                    fourbox::widget(ui, 22.0, FourBoxSpec::crown(), Surface::Pine);
                    ui.label(
                        RichText::new("Exact Outbound Payload Preview (Nothing Sent)")
                            .color(Color32::WHITE)
                            .strong()
                            .size(13.5),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add(egui::Button::new(RichText::new("Close").color(MUTED_LIGHT).size(11.5)).frame(false))
                            .clicked()
                        {
                            close_clicked = true;
                        }
                        let json_copied = self.is_copied("json");
                        let mut did_copy_json = false;
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new(if json_copied { "Copied" } else { "Copy JSON" })
                                        .color(if json_copied { PINE } else { LIME })
                                        .strong()
                                        .size(11.5),
                                )
                                .fill(if json_copied { LIME } else { FOREST }),
                            )
                            .clicked()
                        {
                            ui.ctx().copy_text(pretty.clone());
                            did_copy_json = true;
                        }
                        if did_copy_json {
                            self.mark_copied("json".into(), ui.ctx());
                        }
                    });
                });
                ui.label(
                    RichText::new(format!("SHA-256: {}", digest))
                        .monospace()
                        .color(MUTED_LIGHT)
                        .size(11.0),
                );
                ui.add_space(6.0);
                Frame::new()
                    .fill(PINE_DARK)
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(Margin::same(10))
                    .show(ui, |ui| {
                        egui::ScrollArea::both().max_height(360.0).show(ui, |ui| {
                            ui.label(
                                RichText::new(&pretty)
                                    .monospace()
                                    .color(Color32::from_rgb(220, 234, 226))
                                    .size(11.5),
                            );
                        });
                    });
            });
        if close_clicked {
            self.show_json_modal = false;
        }
    }

    fn render_pairing_modal(&mut self, ctx: &egui::Context) {
        let Some(anim) = self.pairing.as_ref().map(|a| {
            (
                a.pair_code.clone(),
                a.verify_url.clone(),
                a.live,
                a.scheduled,
                a.error_msg.clone(),
            )
        }) else {
            return;
        };
        let (pair_code, verify_url, is_live, scheduled, error_msg) = anim;
        let mut cancel_pairing = false;
        let mut retry_pairing = false;
        egui::Window::new(if is_live { "Browser Pairing" } else { "Simulated Browser Pairing" })
            .title_bar(false)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .fixed_size(Vec2::new(400.0, if is_live { 270.0 } else { 220.0 }))
            .frame(
                Frame::new()
                    .fill(PINE)
                    .stroke(Stroke::new(1.5, if error_msg.is_some() { AMBER } else { LIME }))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::same(20)),
            )
            .show(ctx, |ui| {
                ui.vertical_centered(|ui| {
                    if error_msg.is_none() {
                        fourbox::spinner_widget(ui, 54.0, Surface::Pine);
                    } else {
                        fourbox::widget(ui, 36.0, FourBoxSpec::crown(), Surface::Pine);
                    }
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(if error_msg.is_some() {
                            "PAIRING EXPIRED OR INTERRUPTED"
                        } else if is_live {
                            "BROWSER PAIRING"
                        } else {
                            "SIMULATED BROWSER PAIRING"
                        })
                        .color(if error_msg.is_some() { AMBER } else { LIME })
                        .strong()
                        .size(10.5),
                    );
                    ui.label(
                        RichText::new(if error_msg.is_some() {
                            "Generate a fresh pairing code"
                        } else {
                            "Approve in PatchKeep Console"
                        })
                        .color(Color32::WHITE)
                        .strong()
                        .size(15.0),
                    );
                    ui.add_space(8.0);
                    Frame::new()
                        .fill(PINE_DARK)
                        .stroke(Stroke::new(1.0, PINE_BORDER))
                        .corner_radius(CornerRadius::same(7))
                        .inner_margin(Margin::symmetric(16, 6))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(&pair_code)
                                    .monospace()
                                    .color(if error_msg.is_some() { MUTED_LIGHT } else { LIME })
                                    .strong()
                                    .size(20.0),
                            );
                        });
                    ui.add_space(8.0);
                    if let Some(ref err) = error_msg {
                        ui.label(
                            RichText::new(err)
                                .color(Color32::from_rgb(255, 224, 178))
                                .size(11.5),
                        );
                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            if ui
                                .add(
                                    egui::Button::new(RichText::new("Retry pairing").color(PINE_DARK).strong().size(11.5))
                                        .fill(LIME)
                                        .corner_radius(CornerRadius::same(5)),
                                )
                                .clicked()
                            {
                                retry_pairing = true;
                            }
                            if ui
                                .add(
                                    egui::Button::new(RichText::new("Close").color(MUTED_LIGHT).size(11.5))
                                        .fill(PINE_2)
                                        .stroke(Stroke::new(1.0, PINE_BORDER))
                                        .corner_radius(CornerRadius::same(5)),
                                )
                                .clicked()
                            {
                                cancel_pairing = true;
                            }
                        });
                    } else if is_live {
                        ui.label(
                            RichText::new("Confirm this code in your browser to mint a write-only Report token & Summary token.")
                                .color(MUTED_LIGHT)
                                .size(11.0),
                        );
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            if let Some(ref u) = verify_url {
                                if ui
                                    .add(
                                        egui::Button::new(RichText::new("Open in Browser").color(PINE_DARK).strong().size(11.5))
                                            .fill(LIME)
                                            .corner_radius(CornerRadius::same(5)),
                                    )
                                    .clicked()
                                {
                                    open_url_in_browser(u);
                                }
                            }
                            if ui
                                .add(
                                    egui::Button::new(RichText::new("Cancel").color(MUTED_LIGHT).size(11.5))
                                        .fill(PINE_2)
                                        .stroke(Stroke::new(1.0, PINE_BORDER))
                                        .corner_radius(CornerRadius::same(5)),
                                )
                                .clicked()
                            {
                                cancel_pairing = true;
                            }
                        });
                    } else {
                        ui.label(
                            RichText::new("Mocking app.patkp.com/#/pair/... approval. Zero remote traffic.")
                                .color(MUTED_LIGHT)
                                .size(11.5),
                        );
                    }
                });
            });
        if retry_pairing {
            self.start_mock_checkout(scheduled);
        } else if cancel_pairing {
            self.pairing = None;
            self.live_pair_rx = None;
            self.log_line("[pair] Cancelled by user.".into());
        }
    }
}

fn open_url_in_browser(url: &str) {
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(url).spawn();
    }
    #[cfg(target_os = "linux")]
    {
        let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    }
    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("cmd").args(["/c", "start", "", url]).spawn();
    }
}

/// Applies crisp dark-mode visuals inside Deep Pine panels/modals so hints & ComboBox are readable.
fn apply_dark_input_visuals(ui: &mut egui::Ui) {
    let mut v = egui::Visuals::dark();
    v.override_text_color = Some(Color32::from_rgb(236, 244, 239));
    v.extreme_bg_color = PINE_DARK;
    v.widgets.inactive.bg_fill = PINE_DARK;
    v.widgets.inactive.weak_bg_fill = PINE_DARK;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, PINE_BORDER);
    v.widgets.hovered.bg_fill = PINE_2;
    v.widgets.hovered.weak_bg_fill = PINE_2;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, LIME);
    v.widgets.active.bg_fill = FOREST;
    v.widgets.active.weak_bg_fill = FOREST;
    *ui.visuals_mut() = v;
}

fn draw_dot(ui: &mut egui::Ui, diameter: f32, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(diameter + 2.0), egui::Sense::hover());
    ui.painter().circle_filled(rect.center(), diameter * 0.5, color);
}

/// Compact 22px architectural status pill (never stretches to row height).
fn status_pill(ui: &mut egui::Ui, text: &str, bg: Color32, border: Color32, fg: Color32) {
    let galley = ui.painter().layout_no_wrap(
        text.to_string(),
        egui::FontId::proportional(11.0),
        fg,
    );
    let pad_x = 8.0;
    let size = Vec2::new(galley.size().x + pad_x * 2.0, 22.0);
    let (rect, _) = ui.allocate_exact_size(size, egui::Sense::hover());
    let p = ui.painter();
    p.rect(
        rect,
        CornerRadius::same(4),
        bg,
        Stroke::new(1.0, border),
        egui::StrokeKind::Inside,
    );
    let text_pos = Pos2::new(
        rect.left() + pad_x,
        rect.center().y - galley.size().y * 0.5,
    );
    p.galley(text_pos, galley, fg);
}

/// Clickable 26px architectural status/results pill with integrated north-east open arrow (↗).
fn status_link_pill(
    ui: &mut egui::Ui,
    text: &str,
    bg: Color32,
    border: Color32,
    fg: Color32,
    tooltip: &str,
) -> bool {
    let galley = ui.painter().layout_no_wrap(
        text.to_string(),
        egui::FontId::proportional(11.0),
        fg,
    );
    let pad_x = 8.0;
    let arrow_w = 13.0;
    let size = Vec2::new(galley.size().x + pad_x * 2.0 + arrow_w, 26.0);
    let (rect, resp) = ui.allocate_exact_size(size, egui::Sense::click());
    let hovered = resp.hovered();
    let p = ui.painter();
    p.rect(
        rect,
        CornerRadius::same(4),
        bg,
        Stroke::new(1.0, if hovered { fg } else { border }),
        egui::StrokeKind::Inside,
    );
    let text_pos = Pos2::new(
        rect.left() + pad_x,
        rect.center().y - galley.size().y * 0.5,
    );
    p.galley(text_pos, galley, fg);

    // Integrated vector north-east arrow (↗)
    let ax = rect.right() - pad_x - 3.5;
    let ay = rect.center().y;
    let st = Stroke::new(1.3, fg);
    p.line_segment([Pos2::new(ax - 3.2, ay + 3.2), Pos2::new(ax + 2.8, ay - 2.8)], st);
    p.line_segment([Pos2::new(ax - 1.2, ay - 2.8), Pos2::new(ax + 2.8, ay - 2.8)], st);
    p.line_segment([Pos2::new(ax + 2.8, ay - 2.8), Pos2::new(ax + 2.8, ay + 1.2)], st);

    resp.on_hover_text(tooltip).clicked()
}

/// Unified 26x26px architectural overflow (•••) button matching Refresh & Open.
fn draw_more_button(ui: &mut egui::Ui) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(26.0), egui::Sense::click());
    let hovered = resp.hovered();
    let bg = if hovered { FOREST_SOFT } else { PAPER };
    let border_c = if hovered { FOREST } else { BORDER };
    let fg = if hovered { FOREST } else { MUTED };
    let p = ui.painter();
    p.rect(
        rect,
        CornerRadius::same(4),
        bg,
        Stroke::new(1.0, border_c),
        egui::StrokeKind::Inside,
    );
    let c = rect.center();
    p.circle_filled(Pos2::new(c.x - 4.5, c.y), 1.3, fg);
    p.circle_filled(Pos2::new(c.x, c.y), 1.3, fg);
    p.circle_filled(Pos2::new(c.x + 4.5, c.y), 1.3, fg);
    resp.on_hover_text("More actions")
}

fn draw_chevron_button(ui: &mut egui::Ui, expanded: bool) -> bool {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(16.0, 18.0), egui::Sense::click());
    let c = rect.center();
    let color = if expanded { FOREST } else { MUTED };
    let pts = if expanded {
        vec![
            Pos2::new(c.x - 4.0, c.y - 2.0),
            Pos2::new(c.x + 4.0, c.y - 2.0),
            Pos2::new(c.x, c.y + 3.0),
        ]
    } else {
        vec![
            Pos2::new(c.x - 2.0, c.y - 4.0),
            Pos2::new(c.x + 3.0, c.y),
            Pos2::new(c.x - 2.0, c.y + 4.0),
        ]
    };
    ui.painter().add(Shape::convex_polygon(pts, color, Stroke::NONE));
    resp.clicked()
}

fn draw_add_check_button(ui: &mut egui::Ui, added: bool) -> bool {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(26.0), egui::Sense::click());
    let hovered = resp.hovered();
    let bg = if added {
        FOREST
    } else if hovered {
        FOREST_SOFT
    } else {
        PAPER
    };
    let border_c = if added || hovered { FOREST } else { BORDER };
    let p = ui.painter();
    p.rect(
        rect,
        CornerRadius::same(4),
        bg,
        Stroke::new(1.0, border_c),
        egui::StrokeKind::Inside,
    );
    let c = rect.center();
    if added {
        let st = Stroke::new(1.9, LIME);
        p.line_segment([Pos2::new(c.x - 4.5, c.y + 0.5), Pos2::new(c.x - 1.2, c.y + 3.8)], st);
        p.line_segment([Pos2::new(c.x - 1.2, c.y + 3.8), Pos2::new(c.x + 5.0, c.y - 3.5)], st);
    } else {
        let st = Stroke::new(1.6, if hovered { FOREST } else { INK });
        p.line_segment([Pos2::new(c.x - 4.5, c.y), Pos2::new(c.x + 4.5, c.y)], st);
        p.line_segment([Pos2::new(c.x, c.y - 4.5), Pos2::new(c.x, c.y + 4.5)], st);
    }
    resp.clicked()
}

/// Crisp vector eye-with-slash (Hide) or open-eye (Restore) icon button matching draw_add_check_button.
fn draw_hide_eye_button(ui: &mut egui::Ui, is_hidden: bool) -> bool {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(26.0), egui::Sense::click());
    let hovered = resp.hovered();
    let bg = if hovered {
        if is_hidden { FOREST_SOFT } else { Color32::from_rgb(241, 243, 240) }
    } else {
        PAPER
    };
    let border_c = if hovered {
        if is_hidden { FOREST } else { MUTED }
    } else {
        BORDER
    };
    let fg = if hovered {
        if is_hidden { FOREST } else { INK }
    } else {
        MUTED
    };
    let p = ui.painter();
    p.rect(
        rect,
        CornerRadius::same(4),
        bg,
        Stroke::new(1.0, border_c),
        egui::StrokeKind::Inside,
    );
    let c = rect.center();
    let st = Stroke::new(1.35, fg);
    // Smooth almond eye silhouette (upper & lower arcs)
    let upper = vec![
        Pos2::new(c.x - 6.5, c.y),
        Pos2::new(c.x - 3.5, c.y - 3.2),
        Pos2::new(c.x, c.y - 4.2),
        Pos2::new(c.x + 3.5, c.y - 3.2),
        Pos2::new(c.x + 6.5, c.y),
    ];
    let lower = vec![
        Pos2::new(c.x - 6.5, c.y),
        Pos2::new(c.x - 3.5, c.y + 3.2),
        Pos2::new(c.x, c.y + 4.2),
        Pos2::new(c.x + 3.5, c.y + 3.2),
        Pos2::new(c.x + 6.5, c.y),
    ];
    p.add(Shape::line(upper, st));
    p.add(Shape::line(lower, st));
    p.circle_stroke(c, 2.0, st);
    if !is_hidden {
        // Diagonal slash across the eye (Hide)
        p.line_segment(
            [Pos2::new(c.x - 5.2, c.y - 5.2), Pos2::new(c.x + 5.2, c.y + 5.2)],
            Stroke::new(1.5, fg),
        );
    }
    let tip = if is_hidden {
        "Restore item to untracked list"
    } else {
        "Hide item"
    };
    resp.on_hover_text(tip).clicked()
}

/// Prominent PatchKeep-Lime primary toolbar button ('Scan now' / 'Rescan') with vector refresh icon.
fn draw_primary_rescan_button(ui: &mut egui::Ui, label: &str, busy: bool) -> bool {
    let galley = ui.painter().layout_no_wrap(
        label.to_string(),
        egui::FontId::proportional(12.0),
        PINE,
    );
    let pad_x = 9.0;
    let icon_w = 15.0;
    let size = Vec2::new(galley.size().x + pad_x * 2.0 + icon_w, 26.0);
    let (rect, resp) = ui.allocate_exact_size(
        size,
        if busy { egui::Sense::hover() } else { egui::Sense::click() },
    );
    let hovered = !busy && resp.hovered();
    let bg = if busy {
        Color32::from_rgb(184, 214, 110)
    } else if hovered {
        Color32::from_rgb(227, 248, 152)
    } else {
        LIME
    };
    let p = ui.painter();
    p.rect(
        rect,
        CornerRadius::same(5),
        bg,
        Stroke::new(1.0, Color32::from_rgb(184, 214, 96)),
        egui::StrokeKind::Inside,
    );

    // Vector refresh icon on the left (spins smoothly while busy)
    let c = Pos2::new(rect.left() + pad_x + 5.0, rect.center().y);
    let r = 4.6;
    let steps = 14;
    let rot = if busy {
        (ui.input(|i| i.time) * 5.0) as f32
    } else {
        0.0
    };
    let start_ang = -0.35_f32 + rot;
    let end_ang = 4.45_f32 + rot;
    let mut pts = Vec::with_capacity(steps + 1);
    for i in 0..=steps {
        let a = start_ang + (end_ang - start_ang) * (i as f32 / steps as f32);
        pts.push(Pos2::new(c.x + a.cos() * r, c.y + a.sin() * r));
    }
    p.add(Shape::line(pts, Stroke::new(1.5, PINE)));
    let tip = Pos2::new(c.x + start_ang.cos() * r, c.y + start_ang.sin() * r);
    p.add(Shape::convex_polygon(
        vec![
            Pos2::new(tip.x + 0.7, tip.y + 1.0),
            Pos2::new(tip.x - 3.0, tip.y - 0.4),
            Pos2::new(tip.x + 0.3, tip.y - 3.2),
        ],
        PINE,
        Stroke::NONE,
    ));

    let text_pos = Pos2::new(
        rect.left() + pad_x + icon_w,
        rect.center().y - galley.size().y * 0.5,
    );
    p.galley(text_pos, galley, PINE);

    resp.on_hover_text("Re-scan local folders, machine packages, and tracked sources (Cmd+R)")
        .clicked()
}

/// Unified 26x26px vector circular refresh icon button.
fn draw_refresh_button(ui: &mut egui::Ui, enabled: bool) -> bool {
    let (rect, resp) = ui.allocate_exact_size(
        Vec2::splat(26.0),
        if enabled { egui::Sense::click() } else { egui::Sense::hover() },
    );
    let hovered = enabled && resp.hovered();
    let bg = if hovered { FOREST_SOFT } else { PAPER };
    let border_c = if hovered { FOREST } else { BORDER };
    let fg = if !enabled {
        Color32::from_rgb(175, 185, 180)
    } else if hovered {
        FOREST
    } else {
        INK
    };

    let p = ui.painter();
    p.rect(
        rect,
        CornerRadius::same(4),
        bg,
        Stroke::new(1.0, border_c),
        egui::StrokeKind::Inside,
    );

    // Refined circular arc + arrowhead
    let c = rect.center();
    let r = 5.4;
    let steps = 16;
    let start_ang = -0.35_f32;
    let end_ang = 4.45_f32;
    let mut pts = Vec::with_capacity(steps + 1);
    for i in 0..=steps {
        let a = start_ang + (end_ang - start_ang) * (i as f32 / steps as f32);
        pts.push(Pos2::new(c.x + a.cos() * r, c.y + a.sin() * r));
    }
    p.add(Shape::line(pts, Stroke::new(1.4, fg)));

    let tip = Pos2::new(c.x + start_ang.cos() * r, c.y + start_ang.sin() * r);
    p.add(Shape::convex_polygon(
        vec![
            Pos2::new(tip.x + 0.8, tip.y + 1.2),
            Pos2::new(tip.x - 3.4, tip.y - 0.4),
            Pos2::new(tip.x + 0.4, tip.y - 3.6),
        ],
        fg,
        Stroke::NONE,
    ));

    resp.on_hover_text("Poll local files now (Mock)").clicked()
}

/// Small vector padlock icon: click to reveal/hide write-only Report token details.
fn draw_lock_button(ui: &mut egui::Ui, revealed: bool) -> bool {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(18.0), egui::Sense::click());
    let hovered = resp.hovered();
    let fg = if revealed || hovered { FOREST } else { MUTED };
    let p = ui.painter();
    let c = rect.center();

    // Shackle arch (top)
    let shackle_rect = egui::Rect::from_center_size(Pos2::new(c.x, c.y - 2.6), Vec2::new(6.5, 6.5));
    let steps = 10;
    let mut arch = Vec::with_capacity(steps + 1);
    for i in 0..=steps {
        let a = std::f32::consts::PI + std::f32::consts::PI * (i as f32 / steps as f32);
        arch.push(Pos2::new(
            shackle_rect.center().x + a.cos() * 3.1,
            shackle_rect.center().y + a.sin() * 3.1,
        ));
    }
    p.add(Shape::line(arch, Stroke::new(1.4, fg)));

    // Lock body (bottom)
    let body = egui::Rect::from_center_size(Pos2::new(c.x, c.y + 2.5), Vec2::new(9.5, 7.0));
    p.rect(
        body,
        CornerRadius::same(2),
        if revealed { FOREST_SOFT } else { Color32::TRANSPARENT },
        Stroke::new(1.4, fg),
        egui::StrokeKind::Inside,
    );
    p.circle_filled(body.center(), 1.1, fg);

    resp.on_hover_text(if revealed {
        "Hide write-only Report token"
    } else {
        "Write-only Report token (click to inspect)"
    })
    .clicked()
}

fn relative_age(now: u64, then: u64) -> String {
    let diff = now.saturating_sub(then);
    if diff < 3 {
        "just now".into()
    } else if diff < 60 {
        format!("{}s ago", diff)
    } else if diff < 3600 {
        format!("{}m ago", diff / 60)
    } else if diff < 86400 {
        format!("{}h ago", diff / 3600)
    } else {
        format!("{}d ago", diff / 86400)
    }
}

fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let mix = |x: u8, y: u8| -> u8 {
        ((x as f32) + ((y as f32) - (x as f32)) * t).round().clamp(0.0, 255.0) as u8
    };
    Color32::from_rgba_unmultiplied(
        mix(a.r(), b.r()),
        mix(a.g(), b.g()),
        mix(a.b(), b.b()),
        mix(a.a(), b.a()),
    )
}

fn detect_local_tz_offset_secs() -> i64 {
    #[cfg(unix)]
    {
        if let Ok(out) = std::process::Command::new("date").arg("+%z").output() {
            if out.status.success() {
                let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if s.len() == 5 {
                    let sign = if s.starts_with('-') { -1 } else { 1 };
                    let hh: i64 = s[1..3].parse().unwrap_or(0);
                    let mm: i64 = s[3..5].parse().unwrap_or(0);
                    return sign * (hh * 3600 + mm * 60);
                }
            }
        }
    }
    0
}

/// Formats epoch seconds into "Dec 10 · 10:21:42" using Howard Hinnant's civil-from-days algorithm.
fn format_wall_time(epoch_secs: u64, tz_offset_secs: i64) -> String {
    let local = (epoch_secs as i64) + tz_offset_secs;
    let days = local.div_euclid(86_400);
    let secs_of_day = local.rem_euclid(86_400);
    let hh = secs_of_day / 3600;
    let mm = (secs_of_day % 3600) / 60;
    let ss = secs_of_day % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let mon = MONTHS.get((m - 1) as usize).copied().unwrap_or("Jan");
    format!("{} {:02} · {:02}:{:02}:{:02}", mon, d, hh, mm, ss)
}

fn mini_stat(ui: &mut egui::Ui, val: usize, label: &str, color: Color32) {
    Frame::new()
        .fill(PINE_DARK)
        .stroke(Stroke::new(1.0, PINE_BORDER))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(8, 6))
        .show(ui, |ui| {
            ui.set_min_width((ui.available_width() - 4.0).max(60.0));
            ui.vertical(|ui| {
                ui.label(RichText::new(val.to_string()).color(color).strong().size(15.0));
                ui.label(RichText::new(label).color(MUTED_LIGHT).size(10.0));
            });
        });
}

fn expand_tilde(p: &str) -> PathBuf {
    if let Some(rest) = p.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(rest);
        }
    } else if p == "~" {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home);
        }
    }
    PathBuf::from(p)
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn show_mock_remote_controls(live_mode: bool) -> bool {
    !live_mode
}

fn short_run_id(run_id: &str) -> String {
    let trimmed = run_id.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Some(rest) = trimmed.strip_prefix("run_") {
        return format!("run_{}", rest.chars().take(8).collect::<String>());
    }
    if trimmed.chars().count() > 8 {
        return trimmed.chars().take(8).collect();
    }
    trimmed.to_string()
}

fn default_cadence_for_mode(_live_mode: bool) -> &'static str {
    "daily"
}

fn format_partial_gap_label(
    is_partial: bool,
    unverified: usize,
    held_count: usize,
    feeds_healthy: bool,
    waiting_groups: usize,
    waiting_count: usize,
) -> Option<String> {
    if !is_partial {
        return None;
    }
    if unverified > 0 {
        if held_count > 0 && unverified <= held_count {
            Some(format!("{} kept local", unverified))
        } else if held_count > 0 && unverified > held_count {
            Some(format!(
                "{} unverified · {} kept local",
                unverified - held_count,
                held_count
            ))
        } else {
            Some(format!("{} unverified", unverified))
        }
    } else if !feeds_healthy {
        Some("feed stale".into())
    } else if waiting_groups > 0 {
        Some(format!("{} waiting", waiting_count))
    } else {
        Some("partial coverage".into())
    }
}

pub fn run_native(
    default_root: PathBuf,
    console_origin: String,
) -> Result<(), String> {
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("PatchKeep")
        .with_inner_size([1160.0, 740.0])
        .with_min_inner_size([860.0, 540.0]);
    if let Ok(icon) = eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon.png")) {
        viewport = viewport.with_icon(std::sync::Arc::new(icon));
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "PatchKeep",
        options,
        Box::new(move |cc| {
            let mut visuals = egui::Visuals::light();
            visuals.panel_fill = SURFACE;
            visuals.window_fill = SURFACE;
            visuals.override_text_color = Some(INK);
            cc.egui_ctx.set_visuals(visuals);
            Ok(Box::new(CheckoutApp::new(
                default_root,
                false,
                false,
                true,
                console_origin,
            )))
        }),
    )
    .map_err(|e| format!("eframe error: {}", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    // Release live mode must hide Mock remote / + New advisory dev
    // controls and default to daily native scheduling now that schedule.rs is live.
    #[test]
    fn test_live_mode_hides_dev_controls_and_defaults_to_daily_cadence() {
        assert!(!show_mock_remote_controls(true));
        assert!(show_mock_remote_controls(false));
        assert_eq!(default_cadence_for_mode(true), "daily");
        assert_eq!(default_cadence_for_mode(false), "daily");

        let tmp = TempDirGuard(std::env::temp_dir().join(format!(
            "pk-gui-review-{}",
            std::process::id()
        )));
        let _ = std::fs::create_dir_all(&tmp.0);
        let live_app = CheckoutApp::new(
            tmp.0.clone(),
            false,
            false,
            true,
            "https://app.patkp.com".into(),
        );
        assert!(live_app.live_mode);
        assert_eq!(live_app.cadence, "daily");

        let mock_app = CheckoutApp::new(
            tmp.0.clone(),
            false,
            false,
            false,
            "https://app.patkp.com".into(),
        );
        assert!(!mock_app.live_mode);
        assert_eq!(mock_app.cadence, "daily");
    }

    // Held-local packages must display as "kept local" rather than
    // "unverified", while true unverified rows and mixed counts stay distinct.
    #[test]
    fn test_partial_gap_label_distinguishes_kept_local_from_unverified() {
        assert_eq!(
            format_partial_gap_label(true, 1, 1, true, 0, 0),
            Some("1 kept local".into())
        );
        assert_eq!(
            format_partial_gap_label(true, 3, 1, true, 0, 0),
            Some("2 unverified · 1 kept local".into())
        );
        assert_eq!(
            format_partial_gap_label(true, 2, 0, true, 0, 0),
            Some("2 unverified".into())
        );
        assert_eq!(
            format_partial_gap_label(true, 0, 0, false, 0, 0),
            Some("feed stale".into())
        );
        assert_eq!(
            format_partial_gap_label(true, 0, 0, true, 1, 4),
            Some("4 waiting".into())
        );
        assert_eq!(
            format_partial_gap_label(true, 0, 0, true, 0, 0),
            Some("partial coverage".into())
        );
        assert_eq!(format_partial_gap_label(false, 2, 1, true, 0, 0), None);
    }

    // manual SBOM, tarball, and Go binary imports must use
    // neutral default console source names containing no local filename segment.
    #[test]
    fn test_manual_imports_use_neutral_suggested_names() {
        let tmp = TempDirGuard(std::env::temp_dir().join(format!(
            "pk-gui-review-names-{}",
            std::process::id()
        )));
        let _ = std::fs::create_dir_all(&tmp.0);
        let mut app = CheckoutApp::new(
            tmp.0.clone(),
            false,
            false,
            true,
            "https://app.patkp.com".into(),
        );
        let sbom_json = r#"{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"lodash","version":"4.17.21","purl":"pkg:npm/lodash@4.17.21"}]}"#;
        let sbom_path = tmp.0.join("secret-payroll-internal.cdx.json");
        std::fs::write(&sbom_path, sbom_json).unwrap();

        app.add_sbom_from_path(&sbom_path.to_string_lossy());
        app.add_sbom_from_memory("secret-billing-mem.cdx.json", sbom_json.to_string());
        app.add_docker_tar_item(&tmp.0.join("secret-image-export.tar").to_string_lossy());
        app.add_go_binary_item(&tmp.0.join("secret-auth-daemon").to_string_lossy());

        assert_eq!(app.custom_sboms.len(), 4);
        for item in &app.custom_sboms {
            assert!(
                !item.suggested_name.contains("secret-"),
                "suggested_name leaked local filename: {}",
                item.suggested_name
            );
            assert!(
                item.title.contains("secret-"),
                "local-only title should keep filename for operator clarity: {}",
                item.title
            );
        }
    }

    #[test]
    fn test_schedule_failure_marks_sub_failed_sanitizes_newlines_and_recovers_footer() {
        let tmp = TempDirGuard(std::env::temp_dir().join(format!(
            "pk-gui-sched-honesty-{}",
            std::process::id()
        )));
        let _ = std::fs::create_dir_all(&tmp.0);
        let mut app = CheckoutApp::new(
            tmp.0.clone(),
            false,
            false,
            true,
            "https://app.patkp.com".into(),
        );
        app.subscriptions.push(MockSub {
            source_id: "11111111-2222-4333-8444-555555555555".into(),
            source_name: "macbook · pypi".into(),
            cadence: "daily".into(),
            items: vec![],
            last_digest: String::new(),
            last_run_id: "a1b2c3d4-e5f6-4a7b-8c9d-0123456789ab".into(),
            last_sent_epoch: 0,
            poll_count: 0,
            ready_count: 3,
            waiting_count: 0,
            held_count: 1,
            has_local_changes: false,
            report_token: None,
            summary_token: None,
            inbound_url: None,
            alert_url: None,
            sequence: 1,
            accepted_sequence: 1,
            mock_urgent: 0,
            mock_open: 0,
            mock_malware: 0,
            mock_spooled: false,
            mock_token_expired: false,
            mock_partial_gap: None,
            pending_claim: None,
            last_error: None,
            schedule_failed: false,
            schedule_error: None,
            has_summary: false,
            active_run_id: None,
            upload_inflight: true,
            next_spool_retry_at: None,
        });
        app.sync_status = "Paired & uploading to PatchKeep...".into();

        // Simulate failed launchctl bootstrap with embedded newlines.
        app.apply_schedule_install_result(
            &[0],
            Err("launchctl bootstrap exited 5\n(Bootstrap failed: 5:\r\nInput/output error)".into()),
        );
        assert!(app.subscriptions[0].schedule_failed, "failed schedule must set schedule_failed=true");
        let banner = app.schedule_error_banner.as_deref().unwrap_or("");
        assert!(!banner.contains('\n') && !banner.contains('\r'), "banner error must be single-line: {:?}", banner);
        assert!(banner.contains("launchctl bootstrap exited 5"));

        // Once the upload finishes, footer must transition out of "Paired & uploading" cleanly.
        app.subscriptions[0].upload_inflight = false;
        app.update_sync_status_after_uploads();
        assert_eq!(app.sync_status, "Synced · schedule failed");
        assert!(!app.sync_status.contains("Paired & uploading"));

        // Retry succeeds -> clears schedule_failed, banner, and transitions footer to Up to date.
        app.apply_schedule_install_result(&[0], Ok("Daily automatic refresh active".into()));
        app.update_sync_status_after_uploads();
        assert!(!app.subscriptions[0].schedule_failed);
        assert!(app.subscriptions[0].schedule_error.is_none());
        assert!(app.schedule_error_banner.is_none());
        assert_eq!(app.sync_status, "Up to date");
    }

    #[test]
    fn test_short_run_id_truncates_uuids_and_preserves_short_ids() {
        assert_eq!(short_run_id("a1b2c3d4-e5f6-4a7b-8c9d-0123456789ab"), "a1b2c3d4");
        assert_eq!(short_run_id("run_0123456789abcdef"), "run_01234567");
        assert_eq!(short_run_id("abc123"), "abc123");
        assert_eq!(short_run_id("   "), "");
    }
}
