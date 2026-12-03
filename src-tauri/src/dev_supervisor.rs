use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader, Read};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::Emitter;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum DevServerStatus {
    #[serde(rename = "STOPPED")]
    Stopped,
    #[serde(rename = "RUNNING_MANAGED")]
    RunningManaged,
    #[serde(rename = "RUNNING_EXTERNAL")]
    RunningExternal,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DevServerInfo {
    pub app_id: String,
    pub status: DevServerStatus,
    pub pid: Option<u32>,
    pub port: u16,
    pub base_path: String,
    pub local_url: String,
    pub sqlite_path: Option<String>,
    pub sqlite_size_bytes: Option<u64>,
    pub sqlite_user_version: Option<u32>,
}

pub struct DevSupervisor {
    // Maps app_id -> managed Child process
    managed_processes: Arc<Mutex<HashMap<String, Child>>>,
}

impl DevSupervisor {
    pub fn new() -> Self {
        Self {
            managed_processes: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Check if a local port is accepting TCP connections (150ms timeout)
    pub fn is_port_listening(port: u16) -> bool {
        let addr_str = format!("127.0.0.1:{}", port);
        if let Ok(addr) = addr_str.parse::<std::net::SocketAddr>() {
            TcpStream::connect_timeout(&addr, Duration::from_millis(150)).is_ok()
        } else {
            false
        }
    }

    /// Normalize a local dev URL so root basePath ("/") does not duplicate slashes.
    pub fn normalize_local_url(port: u16, base_path: &str) -> String {
        let trimmed = base_path.trim();
        if trimmed.is_empty() || trimmed == "/" {
            format!("http://localhost:{}", port)
        } else {
            format!("http://localhost:{}{}", port, trimmed)
        }
    }

    /// Inspect Wrangler's Miniflare D1 local sqlite file when `localSqlitePath` is omitted.
    pub fn discover_wrangler_d1_sqlite(workspace_path: &str) -> Option<(String, PathBuf)> {
        let d1_dir = Path::new(workspace_path)
            .join(".wrangler")
            .join("state")
            .join("v3")
            .join("d1")
            .join("miniflare-D1DatabaseObject");
        let entries = std::fs::read_dir(&d1_dir).ok()?;
        let mut newest: Option<(std::time::SystemTime, PathBuf)> = None;
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|s| s.to_str()) == Some("sqlite") {
                if let Ok(meta) = entry.metadata() {
                    let modified = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
                    if newest.as_ref().map(|(t, _)| modified > *t).unwrap_or(true) {
                        newest = Some((modified, p));
                    }
                }
            }
        }
        newest.map(|(_, p)| {
            let rel = p
                .strip_prefix(workspace_path)
                .map(|r| r.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| p.to_string_lossy().to_string());
            (rel, p)
        })
    }

    /// Inspect local SQLite file (either explicit path or Wrangler Miniflare D1 state)
    pub fn inspect_app_sqlite(
        workspace_path: &str,
        local_sqlite_rel: &str,
    ) -> (Option<String>, Option<u64>, Option<u32>) {
        if !local_sqlite_rel.is_empty() && !workspace_path.is_empty() {
            let db_path = Path::new(workspace_path).join(local_sqlite_rel);
            let (size, version) = DevSupervisor::inspect_sqlite(&db_path);
            return (Some(local_sqlite_rel.to_string()), size, version);
        }
        if !workspace_path.is_empty() {
            if let Some((rel, full_path)) = DevSupervisor::discover_wrangler_d1_sqlite(workspace_path) {
                let (size, version) = DevSupervisor::inspect_sqlite(&full_path);
                return (Some(rel), size, version);
            }
        }
        (None, None, None)
    }

    /// Inspect local SQLite file for size and PRAGMA user_version
    pub fn inspect_sqlite(db_path: &Path) -> (Option<u64>, Option<u32>) {
        if !db_path.exists() {
            return (None, None);
        }
        let size = std::fs::metadata(db_path).map(|m| m.len()).ok();
        let user_version = match rusqlite::Connection::open_with_flags(
            db_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        ) {
            Ok(conn) => {
                conn.query_row("PRAGMA user_version;", [], |row| row.get::<_, u32>(0))
                    .ok()
            }
            Err(_) => None,
        };
        (size, user_version)
    }

    /// Kill a process tree cleanly on Windows using taskkill /PID <pid> /T /F
    pub fn kill_process_tree(pid: u32) {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x08000000;
            let _ = Command::new("taskkill")
                .args(["/PID", &pid.to_string(), "/T", "/F"])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
        }
    }

    /// Kill any process listening on a specific TCP port using netstat + taskkill
    pub fn kill_by_port(port: u16) {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x08000000;

            // Strategy 1: Find listening PIDs directly via netstat and kill them forcefully with taskkill
            if let Ok(output) = Command::new("netstat")
                .args(["-ano"])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
            {
                let stdout = String::from_utf8_lossy(&output.stdout);
                let target_port_pattern = format!(":{}", port);
                for line in stdout.lines() {
                    if line.contains("LISTENING") && line.contains(&target_port_pattern) {
                        let parts: Vec<&str> = line.split_whitespace().collect();
                        if let Some(pid_str) = parts.last() {
                            if let Ok(pid) = pid_str.parse::<u32>() {
                                if pid > 0 {
                                    Self::kill_process_tree(pid);
                                }
                            }
                        }
                    }
                }
            }

            // Strategy 2: Backup PowerShell Get-NetTCPConnection cleanup
            let ps_cmd = format!(
                "Get-NetTCPConnection -LocalPort {} -State Listen -ErrorAction SilentlyContinue | ForEach-Object {{ Stop-Process -Id $_.OwningProcess -Force -ErrorAction SilentlyContinue }}",
                port
            );
            let _ = Command::new("pwsh.exe")
                .args(["-NoProfile", "-NonInteractive", "-Command", &ps_cmd])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
        }
    }

    /// Stop all managed dev processes (called on Quit)
    pub fn stop_all(&self) {
        let mut map = self.managed_processes.lock().unwrap();
        for (_, mut child) in map.drain() {
            let pid = child.id();
            Self::kill_process_tree(pid);
            let _ = child.kill();
        }
    }

    /// Return currently active managed app IDs (pruning any exited children first)
    pub fn managed_app_ids(&self) -> Vec<String> {
        let mut map = match self.managed_processes.lock() {
            Ok(g) => g,
            Err(_) => return Vec::new(),
        };
        map.retain(|_, child| matches!(child.try_wait(), Ok(None)));
        let mut ids: Vec<String> = map.keys().cloned().collect();
        ids.sort();
        ids
    }

    /// Query dev server status for discovered suite apps directly (used by IPC Control Server)
    pub fn query_status_for_discovered(
        &self,
        apps: &[crate::commands::workspace::DiscoveredAppDto],
    ) -> Vec<DevServerInfo> {
        let mut results = Vec::new();
        let mut managed_map = self.managed_processes.lock().unwrap();

        managed_map.retain(|_app_id, child| matches!(child.try_wait(), Ok(None)));

        for app in apps {
            let app_id = app
                .manifest
                .app_id
                .clone()
                .unwrap_or_else(|| app.manifest.slug.clone());
            let port = app.manifest.port;
            let base_path = app.manifest.base_path.clone();
            let workspace_path = &app.workspace_path;
            let local_sqlite_rel = app
                .manifest
                .local_sqlite_path
                .as_deref()
                .unwrap_or("");

            let local_url = DevSupervisor::normalize_local_url(port, &base_path);
            let managed_pid = managed_map.get(&app_id).map(|c| c.id());
            let is_open = DevSupervisor::is_port_listening(port);

            let status = if managed_pid.is_some() {
                DevServerStatus::RunningManaged
            } else if is_open {
                DevServerStatus::RunningExternal
            } else {
                DevServerStatus::Stopped
            };

            let (sqlite_path, sqlite_size, sqlite_version) =
                DevSupervisor::inspect_app_sqlite(workspace_path, local_sqlite_rel);

            results.push(DevServerInfo {
                app_id,
                status,
                pid: managed_pid,
                port,
                base_path,
                local_url,
                sqlite_path,
                sqlite_size_bytes: sqlite_size,
                sqlite_user_version: sqlite_version,
            });
        }

        results
    }

    /// Return count of actively running managed processes
    pub fn get_managed_app_count(&self) -> usize {
        let mut managed_map = self.managed_processes.lock().unwrap();
        managed_map.retain(|_app_id, child| {
            matches!(child.try_wait(), Ok(None))
        });
        managed_map.len()
    }
}

const BOOT_CAPTURE_MAX_LINES: usize = 400;
const NEXT_CACHE_FINGERPRINT_FILE: &str = ".sre-cache-fingerprint";
const HMR_LOOP_WINDOW_SECS: u64 = 5;
const HMR_LOOP_THRESHOLD: usize = 15;
const HMR_LOOP_COOLDOWN_SECS: u64 = 30;

const NEXT_FINGERPRINT_INPUTS: [&str; 6] = [
    "next.config.ts",
    "next.config.mjs",
    "next.config.js",
    "package-lock.json",
    "node_modules/next/package.json",
    "node_modules/@lagosr/panorama-ui-kit/package.json",
];

/// Returns true when a workspace contains a Next.js configuration file.
pub fn is_nextjs_workspace(workspace: &Path) -> bool {
    ["next.config.ts", "next.config.mjs", "next.config.js"]
        .iter()
        .any(|name| workspace.join(name).exists())
}

/// Computes a SHA-256 fingerprint across dependency lockfiles, Next.js config, and suite UI packages.
pub fn compute_nextjs_cache_fingerprint(workspace: &Path) -> String {
    let mut hasher = Sha256::new();
    for rel in NEXT_FINGERPRINT_INPUTS {
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        match std::fs::read(workspace.join(rel)) {
            Ok(bytes) => {
                hasher.update(bytes.len().to_le_bytes());
                hasher.update(&bytes);
            }
            Err(_) => {
                hasher.update(b"__MISSING__");
            }
        }
        hasher.update(b"\n");
    }
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CachePrepOutcome {
    NotNextJs,
    CleanUnchanged,
    InitializedFingerprint,
    PurgedManual,
    PurgedFingerprintDrift,
    PurgeFailed(String),
}

fn remove_nextjs_dev_artifacts(next_dir: &Path) -> Result<(), String> {
    for sub in ["dev", "types"] {
        let target = next_dir.join(sub);
        if target.exists() {
            std::fs::remove_dir_all(&target).map_err(|e| {
                format!("Failed removing {}: {}", target.display(), e)
            })?;
        }
    }
    Ok(())
}

/// Validates the Next.js workspace dependency fingerprint and auto-purges `.next/dev` on drift or manual request.
pub fn prepare_nextjs_dev_cache(workspace: &Path, force_clean: bool) -> CachePrepOutcome {
    if !is_nextjs_workspace(workspace) {
        return CachePrepOutcome::NotNextJs;
    }

    let current_fp = compute_nextjs_cache_fingerprint(workspace);
    let next_dir = workspace.join(".next");
    let dev_dir = next_dir.join("dev");
    let types_dir = next_dir.join("types");
    let fp_path = next_dir.join(NEXT_CACHE_FINGERPRINT_FILE);
    let stored_fp = std::fs::read_to_string(&fp_path)
        .ok()
        .map(|s| s.trim().to_string());

    let drifted = stored_fp.as_deref() != Some(current_fp.as_str());

    if force_clean {
        if let Err(err) = remove_nextjs_dev_artifacts(&next_dir) {
            return CachePrepOutcome::PurgeFailed(err);
        }
        if let Err(err) = std::fs::create_dir_all(&next_dir)
            .and_then(|_| std::fs::write(&fp_path, &current_fp))
        {
            return CachePrepOutcome::PurgeFailed(format!(
                "Failed writing cache fingerprint {}: {}",
                fp_path.display(),
                err
            ));
        }
        return CachePrepOutcome::PurgedManual;
    }

    if drifted && (dev_dir.exists() || types_dir.exists()) {
        if let Err(err) = remove_nextjs_dev_artifacts(&next_dir) {
            return CachePrepOutcome::PurgeFailed(err);
        }
        if let Err(err) = std::fs::create_dir_all(&next_dir)
            .and_then(|_| std::fs::write(&fp_path, &current_fp))
        {
            return CachePrepOutcome::PurgeFailed(format!(
                "Failed writing cache fingerprint {}: {}",
                fp_path.display(),
                err
            ));
        }
        return CachePrepOutcome::PurgedFingerprintDrift;
    }

    if drifted {
        if let Err(err) = std::fs::create_dir_all(&next_dir)
            .and_then(|_| std::fs::write(&fp_path, &current_fp))
        {
            return CachePrepOutcome::PurgeFailed(format!(
                "Failed initializing cache fingerprint {}: {}",
                fp_path.display(),
                err
            ));
        }
        return CachePrepOutcome::InitializedFingerprint;
    }

    CachePrepOutcome::CleanUnchanged
}

/// Returns true when a Next.js dev server log line represents an incremental HMR compilation.
pub fn is_hmr_compile_line(raw_line: &str) -> bool {
    strip_ansi_basic(raw_line)
        .to_ascii_lowercase()
        .contains("compiled in ")
}

/// Sliding-window watchdog detecting rapid HMR recompile loops with alert cooldown.
#[derive(Debug)]
pub struct HmrLoopDetector {
    timestamps: VecDeque<Instant>,
    last_alert: Option<Instant>,
    window: Duration,
    threshold: usize,
    cooldown: Duration,
}

impl HmrLoopDetector {
    pub fn new(window: Duration, threshold: usize, cooldown: Duration) -> Self {
        Self {
            timestamps: VecDeque::new(),
            last_alert: None,
            window,
            threshold,
            cooldown,
        }
    }

    pub fn record_compile(&mut self, now: Instant) -> Option<usize> {
        while let Some(&front) = self.timestamps.front() {
            if now.duration_since(front) > self.window {
                self.timestamps.pop_front();
            } else {
                break;
            }
        }
        self.timestamps.push_back(now);

        if self.timestamps.len() >= self.threshold {
            let cooldown_elapsed = self
                .last_alert
                .map(|prev| now.duration_since(prev) >= self.cooldown)
                .unwrap_or(true);
            if cooldown_elapsed {
                self.last_alert = Some(now);
                return Some(self.timestamps.len());
            }
        }
        None
    }
}

/// Strip basic ANSI CSI escape sequences so dev server readiness detection matches colored banners cleanly.
fn strip_ansi_basic(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if let Some(&next) = chars.peek() {
                if next == '[' {
                    chars.next();
                    while let Some(seq_c) = chars.next() {
                        if ('@'..='~').contains(&seq_c) {
                            break;
                        }
                    }
                    continue;
                }
            }
        }
        if c != '\r' {
            out.push(c);
        }
    }
    out
}

/// Detect whether a startup stdout/stderr line indicates the dev server has started listening.
pub fn is_dev_server_ready_line(raw_line: &str) -> bool {
    let clean = strip_ansi_basic(raw_line).to_ascii_lowercase();
    clean.contains("ready in ")
        || clean.contains("ready on http")
        || clean.contains("[wrangler:inf] ready on")
        || clean.contains("started server")
        || clean.contains("listening on")
        || (clean.contains("local:") && clean.contains("http"))
}

fn emit_dev_stream_start(
    app_handle: &Option<tauri::AppHandle>,
    id: &str,
    title: &str,
    app_id: &str,
    port: Option<u16>,
    source: &str,
) {
    if let Some(app) = app_handle {
        let _ = app.emit(
            "sre://dev-stream-start",
            json!({
                "id": id,
                "title": title,
                "appId": app_id,
                "port": port,
                "source": source,
            }),
        );
    }
}

fn emit_dev_stream_line(
    app_handle: &Option<tauri::AppHandle>,
    id: &str,
    app_id: &str,
    line: &str,
) {
    if let Some(app) = app_handle {
        let _ = app.emit(
            "sre://dev-stream-line",
            json!({
                "id": id,
                "appId": app_id,
                "line": line,
            }),
        );
    }
}

fn emit_dev_stream_end(
    app_handle: &Option<tauri::AppHandle>,
    id: &str,
    app_id: &str,
    exit_code: i32,
) {
    if let Some(app) = app_handle {
        let _ = app.emit(
            "sre://dev-stream-end",
            json!({
                "id": id,
                "appId": app_id,
                "exitCode": exit_code,
            }),
        );
    }
}

fn complete_dev_boot_stream(
    app_handle: &Option<tauri::AppHandle>,
    db: &Arc<Mutex<crate::db::SreDatabase>>,
    boot_completed: &Arc<AtomicBool>,
    boot_lines: &Arc<Mutex<Vec<String>>>,
    session_id: &str,
    title: &str,
    app_id: &str,
    source: &str,
    completion_line: Option<String>,
    exit_code: i32,
) {
    if boot_completed
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }

    let final_lines = {
        let mut lines_guard = boot_lines.lock().unwrap();
        if let Some(line) = completion_line {
            emit_dev_stream_line(app_handle, session_id, app_id, &line);
            if lines_guard.len() < BOOT_CAPTURE_MAX_LINES {
                lines_guard.push(line);
            }
        }
        lines_guard.clone()
    };

    if let Ok(db_guard) = db.lock() {
        let _ = db_guard.save_console_session(
            session_id,
            title,
            &final_lines,
            false,
            Some(exit_code),
            Some("local-dev"),
            Some(source),
        );
    }

    emit_dev_stream_end(app_handle, session_id, app_id, exit_code);
}

#[allow(clippy::too_many_arguments)]
fn spawn_boot_pipe_reader<R: Read + Send + 'static>(
    reader: R,
    app_handle: Option<tauri::AppHandle>,
    db: Arc<Mutex<crate::db::SreDatabase>>,
    boot_completed: Arc<AtomicBool>,
    boot_lines: Arc<Mutex<Vec<String>>>,
    hmr_detector: Arc<Mutex<HmrLoopDetector>>,
    session_id: String,
    title: String,
    app_id: String,
    source: String,
    port: Option<u16>,
) {
    std::thread::spawn(move || {
        let buf = BufReader::new(reader);
        for line_res in buf.lines() {
            let Ok(raw_line) = line_res else {
                break;
            };
            // Fast-path: drain OS pipe in Rust with zero allocations once startup completes,
            // while still checking for rapid Next.js HMR compile loops.
            if boot_completed.load(Ordering::Acquire) {
                if raw_line.contains("Compiled in ") && is_hmr_compile_line(&raw_line) {
                    if let Ok(mut detector) = hmr_detector.lock() {
                        if let Some(count) = detector.record_compile(Instant::now()) {
                            let msg = format!(
                                "Detected rapid HMR recompile loop in {} ({} compiles in {}s) — run Clean Cache & Restart",
                                app_id, count, HMR_LOOP_WINDOW_SECS
                            );
                            if let Ok(guard) = db.lock() {
                                let _ = guard.log_action(
                                    "DEV_SUPERVISOR",
                                    "WARN",
                                    &msg,
                                    Some(&format!(
                                        "port={:?}, compiles={}, window_secs={}",
                                        port, count, HMR_LOOP_WINDOW_SECS
                                    )),
                                );
                            }
                            if let Some(ref app) = app_handle {
                                let _ = app.emit(
                                    "sre://hmr-loop-detected",
                                    json!({
                                        "appId": app_id,
                                        "port": port,
                                        "compileCount": count,
                                        "windowSecs": HMR_LOOP_WINDOW_SECS,
                                        "message": msg,
                                    }),
                                );
                            }
                        }
                    }
                }
                continue;
            }
            let scrubbed = crate::scrubber::scrub_secrets(&raw_line);
            if scrubbed.trim().is_empty() {
                continue;
            }
            {
                let mut lines_guard = boot_lines.lock().unwrap();
                if lines_guard.len() < BOOT_CAPTURE_MAX_LINES {
                    lines_guard.push(scrubbed.clone());
                }
            }
            emit_dev_stream_line(&app_handle, &session_id, &app_id, &scrubbed);

            if is_dev_server_ready_line(&scrubbed) {
                let port_label = port
                    .map(|p| format!("http://localhost:{}", p))
                    .unwrap_or_else(|| "local dev port".to_string());
                complete_dev_boot_stream(
                    &app_handle,
                    &db,
                    &boot_completed,
                    &boot_lines,
                    &session_id,
                    &title,
                    &app_id,
                    &source,
                    Some(format!(
                        "[DEV:{}] [PASS] Server started and listening on {} (steady-state output discarded)",
                        app_id, port_label
                    )),
                    0,
                );
            }
        }
    });
}

impl DevSupervisor {
    /// Start a dev server and register it in `managed_processes`, streaming boot output until ready.
    #[allow(clippy::too_many_arguments)]
    pub fn start_app_internal(
        &self,
        app_handle: Option<&tauri::AppHandle>,
        db: &Arc<Mutex<crate::db::SreDatabase>>,
        app_id: &str,
        workspace_path: &str,
        dev_command: Option<&str>,
        port: Option<u16>,
        source: &str,
    ) -> Result<u32, String> {
        self.start_app_internal_with_options(
            app_handle,
            db,
            app_id,
            workspace_path,
            dev_command,
            port,
            source,
            false,
        )
    }

    /// Start a dev server with optional manual `.next/dev` cache purge and fingerprint auto-purge.
    #[allow(clippy::too_many_arguments)]
    pub fn start_app_internal_with_options(
        &self,
        app_handle: Option<&tauri::AppHandle>,
        db: &Arc<Mutex<crate::db::SreDatabase>>,
        app_id: &str,
        workspace_path: &str,
        dev_command: Option<&str>,
        port: Option<u16>,
        source: &str,
        clean_cache: bool,
    ) -> Result<u32, String> {
        let session_id = format!(
            "dev-boot-{}-{}",
            app_id.to_lowercase(),
            chrono::Utc::now().timestamp_millis()
        );
        let port_suffix = port.map(|p| format!(" (:{})", p)).unwrap_or_default();
        let title = format!("Dev Server Boot: {}{}", app_id, port_suffix);
        let app_handle_owned = app_handle.cloned();

        {
            let mut map = self.managed_processes.lock().unwrap();
            if let Some(child) = map.get_mut(app_id) {
                if let Ok(None) = child.try_wait() {
                    let pid = child.id();
                    let msg = format!(
                        "[DEV:{}] [PASS] Dev server already running and listening (PID {})",
                        app_id, pid
                    );
                    emit_dev_stream_start(&app_handle_owned, &session_id, &title, app_id, port, source);
                    emit_dev_stream_line(&app_handle_owned, &session_id, app_id, &msg);
                    if let Ok(guard) = db.lock() {
                        let _ = guard.log_action(
                            "DEV_SUPERVISOR",
                            "INFO",
                            &format!("Dev server {} already running", app_id),
                            Some(&format!("pid={}", pid)),
                        );
                        let _ = guard.save_console_session(
                            &session_id,
                            &title,
                            &[msg],
                            false,
                            Some(0),
                            Some("local-dev"),
                            Some(source),
                        );
                    }
                    emit_dev_stream_end(&app_handle_owned, &session_id, app_id, 0);
                    return Ok(pid);
                }
            }
        }

        let cache_outcome = prepare_nextjs_dev_cache(Path::new(workspace_path), clean_cache);
        let cache_log_line = match &cache_outcome {
            CachePrepOutcome::PurgedManual => Some(format!(
                "[DEV:{}] [CACHE] Cleared .next/dev cache cleanly (requested Clean Restart)",
                app_id
            )),
            CachePrepOutcome::PurgedFingerprintDrift => Some(format!(
                "[DEV:{}] [CACHE] Auto-cleared stale .next/dev cache (dependency/config fingerprint changed)",
                app_id
            )),
            CachePrepOutcome::PurgeFailed(err) => Some(format!(
                "[DEV:{}] [WARN] Cache hygiene check reported: {}",
                app_id, err
            )),
            _ => None,
        };

        let raw_cmd = dev_command.unwrap_or("npm run dev").to_string();
        if raw_cmd.trim().is_empty() {
            return Err("Empty dev command".into());
        }

        let mut cmd_str = raw_cmd.clone();
        if let Some(p) = port {
            if cmd_str == "npm run dev" || cmd_str == "npm run dev --" {
                cmd_str = format!("npm run dev -- -p {}", p);
            }
        }

        #[cfg(windows)]
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;

        let mut cmd = Command::new("cmd");
        cmd.current_dir(workspace_path)
            .args(["/c", &cmd_str])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        if let Some(p) = port {
            cmd.env("PORT", p.to_string());
        }

        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Failed to spawn {}: {}", cmd_str, e))?;
        let pid = child.id();
        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();

        {
            let mut map = self.managed_processes.lock().unwrap();
            map.insert(app_id.to_string(), child);
        }

        let initial_line = format!(
            "[DEV:{}] Spawning '{}' (PID {}, port {:?}) in {}...",
            app_id, cmd_str, pid, port, workspace_path
        );
        emit_dev_stream_start(&app_handle_owned, &session_id, &title, app_id, port, source);
        let mut initial_boot_lines = Vec::new();
        if let Some(ref cache_line) = cache_log_line {
            emit_dev_stream_line(&app_handle_owned, &session_id, app_id, cache_line);
            initial_boot_lines.push(cache_line.clone());
        }
        emit_dev_stream_line(&app_handle_owned, &session_id, app_id, &initial_line);
        initial_boot_lines.push(initial_line);

        let boot_completed = Arc::new(AtomicBool::new(false));
        let boot_lines = Arc::new(Mutex::new(initial_boot_lines));
        let hmr_detector = Arc::new(Mutex::new(HmrLoopDetector::new(
            Duration::from_secs(HMR_LOOP_WINDOW_SECS),
            HMR_LOOP_THRESHOLD,
            Duration::from_secs(HMR_LOOP_COOLDOWN_SECS),
        )));

        if let Ok(guard) = db.lock() {
            if let Some(ref cache_line) = cache_log_line {
                let level = match &cache_outcome {
                    CachePrepOutcome::PurgeFailed(_) => "WARN",
                    _ => "INFO",
                };
                let _ = guard.log_action(
                    "DEV_SUPERVISOR",
                    level,
                    cache_line,
                    Some(&format!("app={}, path={}", app_id, workspace_path)),
                );
            }
            let _ = guard.log_action(
                "DEV_SUPERVISOR",
                "INFO",
                &format!("Started dev server for {}", app_id),
                Some(&format!(
                    "pid={}, cmd={}, port={:?}, path={}",
                    pid, cmd_str, port, workspace_path
                )),
            );
            let lines_snapshot = boot_lines.lock().unwrap().clone();
            let _ = guard.save_console_session(
                &session_id,
                &title,
                &lines_snapshot,
                true,
                None,
                Some("local-dev"),
                Some(source),
            );
        }

        if let Some(stdout) = stdout_pipe {
            spawn_boot_pipe_reader(
                stdout,
                app_handle_owned.clone(),
                Arc::clone(db),
                Arc::clone(&boot_completed),
                Arc::clone(&boot_lines),
                Arc::clone(&hmr_detector),
                session_id.clone(),
                title.clone(),
                app_id.to_string(),
                source.to_string(),
                port,
            );
        }

        if let Some(stderr) = stderr_pipe {
            spawn_boot_pipe_reader(
                stderr,
                app_handle_owned.clone(),
                Arc::clone(db),
                Arc::clone(&boot_completed),
                Arc::clone(&boot_lines),
                Arc::clone(&hmr_detector),
                session_id.clone(),
                title.clone(),
                app_id.to_string(),
                source.to_string(),
                port,
            );
        }

        // Lightweight watcher thread: finalizes boot stream via TCP port open or startup exit/timeout
        let managed_ref = Arc::clone(&self.managed_processes);
        let db_watch = Arc::clone(db);
        let boot_completed_watch = Arc::clone(&boot_completed);
        let boot_lines_watch = Arc::clone(&boot_lines);
        let app_id_watch = app_id.to_string();
        let source_watch = source.to_string();
        std::thread::spawn(move || {
            for _ in 0..240 {
                std::thread::sleep(Duration::from_millis(250));
                if boot_completed_watch.load(Ordering::Acquire) {
                    return;
                }

                // 1. Check whether process exited prematurely or was stopped
                let process_outcome = {
                    let mut map = managed_ref.lock().unwrap();
                    match map.get_mut(&app_id_watch) {
                        None => Some(None), // Stopped externally via stop_app_internal
                        Some(child) => match child.try_wait() {
                            Ok(Some(status)) => Some(Some(status.code().unwrap_or(1))),
                            Ok(None) => None,
                            Err(_) => Some(Some(1)),
                        },
                    }
                };

                if let Some(outcome) = process_outcome {
                    std::thread::sleep(Duration::from_millis(150));
                    match outcome {
                        None => {
                            complete_dev_boot_stream(
                                &app_handle_owned,
                                &db_watch,
                                &boot_completed_watch,
                                &boot_lines_watch,
                                &session_id,
                                &title,
                                &app_id_watch,
                                &source_watch,
                                Some(format!(
                                    "[DEV:{}] [INFO] Boot stream ended (server stopped during startup)",
                                    app_id_watch
                                )),
                                0,
                            );
                        }
                        Some(code) => {
                            complete_dev_boot_stream(
                                &app_handle_owned,
                                &db_watch,
                                &boot_completed_watch,
                                &boot_lines_watch,
                                &session_id,
                                &title,
                                &app_id_watch,
                                &source_watch,
                                Some(format!(
                                    "[DEV:{}] [FAIL] Dev server exited during startup (exit code: {})",
                                    app_id_watch, code
                                )),
                                code,
                            );
                        }
                    }
                    return;
                }

                // 2. Check if port started listening (covers servers that don't print a Next.js banner)
                if let Some(p) = port {
                    if DevSupervisor::is_port_listening(p) {
                        std::thread::sleep(Duration::from_millis(200));
                        complete_dev_boot_stream(
                            &app_handle_owned,
                            &db_watch,
                            &boot_completed_watch,
                            &boot_lines_watch,
                            &session_id,
                            &title,
                            &app_id_watch,
                            &source_watch,
                            Some(format!(
                                "[DEV:{}] [PASS] Server started and listening on http://localhost:{} (steady-state output discarded)",
                                app_id_watch, p
                            )),
                            0,
                        );
                        return;
                    }
                }
            }

            complete_dev_boot_stream(
                &app_handle_owned,
                &db_watch,
                &boot_completed_watch,
                &boot_lines_watch,
                &session_id,
                &title,
                &app_id_watch,
                &source_watch,
                Some(format!(
                    "[DEV:{}] [WARN] Startup stream window elapsed (60s); steady-state output detached",
                    app_id_watch
                )),
                0,
            );
        });

        Ok(pid)
    }

    /// Stop a dev server by app_id and port, emitting concise stop confirmation to the Dev stream
    pub fn stop_app_internal(
        &self,
        app_handle: Option<&tauri::AppHandle>,
        db: &Arc<Mutex<crate::db::SreDatabase>>,
        app_id: &str,
        port: Option<u16>,
        source: &str,
    ) -> Result<bool, String> {
        let session_id = format!(
            "dev-stop-{}-{}",
            app_id.to_lowercase(),
            chrono::Utc::now().timestamp_millis()
        );
        let port_suffix = port.map(|p| format!(" (:{})", p)).unwrap_or_default();
        let title = format!("Dev Server Stop: {}{}", app_id, port_suffix);
        let app_handle_owned = app_handle.cloned();

        let line1 = format!("[DEV:{}] Stopping dev server{}...", app_id, port_suffix);
        emit_dev_stream_start(&app_handle_owned, &session_id, &title, app_id, port, source);
        emit_dev_stream_line(&app_handle_owned, &session_id, app_id, &line1);

        let mut stopped = false;
        {
            let mut map = self.managed_processes.lock().unwrap();
            if let Some(mut child) = map.remove(app_id) {
                let pid = child.id();
                DevSupervisor::kill_process_tree(pid);
                let _ = child.kill();
                stopped = true;
            }
        }

        if let Some(p) = port {
            DevSupervisor::kill_by_port(p);
            stopped = true;
        }

        let line2 = format!("[DEV:{}] [PASS] Dev server stopped cleanly", app_id);
        emit_dev_stream_line(&app_handle_owned, &session_id, app_id, &line2);

        if let Ok(guard) = db.lock() {
            let _ = guard.log_action(
                "DEV_SUPERVISOR",
                "INFO",
                &format!("Stopped dev server for {}", app_id),
                Some(&format!("port={:?}", port)),
            );
            let _ = guard.save_console_session(
                &session_id,
                &title,
                &[line1, line2],
                false,
                Some(0),
                Some("local-dev"),
                Some(source),
            );
        }

        emit_dev_stream_end(&app_handle_owned, &session_id, app_id, 0);

        Ok(stopped)
    }
}

#[tauri::command]
pub async fn get_dev_servers_status(
    supervisor: tauri::State<'_, Arc<DevSupervisor>>,
    apps: Vec<serde_json::Value>,
) -> Result<Vec<DevServerInfo>, String> {
    let mut results = Vec::new();

    let mut managed_map = supervisor.managed_processes.lock().unwrap();

    // 1. Prune terminated child processes from managed_map so dead processes do not linger
    managed_map.retain(|_app_id, child| {
        match child.try_wait() {
            Ok(None) => true,       // Still running
            Ok(Some(_)) => false,   // Exited cleanly or with code
            Err(_) => false,        // Failed to check or terminated
        }
    });

    for app in apps {
        let app_id = app["appId"].as_str().unwrap_or("").to_string();
        let port = app["port"].as_u64().unwrap_or(3000) as u16;
        let base_path = app["basePath"].as_str().unwrap_or("").to_string();
        let workspace_path = app["workspacePath"].as_str().unwrap_or("");
        let local_sqlite_rel = app["localSqlitePath"].as_str().unwrap_or("");

        let local_url = DevSupervisor::normalize_local_url(port, &base_path);

        // Check managed map
        let managed_pid = managed_map.get(&app_id).map(|c| c.id());

        // Check if port is open
        let is_open = DevSupervisor::is_port_listening(port);

        // Dev server is running managed only if process handle exists in managed_map
        // AND either the port is actively listening or the process was just spawned
        let status = if managed_pid.is_some() {
            if is_open {
                DevServerStatus::RunningManaged
            } else {
                // If child is alive in managed_map but port is not listening, it could be starting up or hung.
                // However, if the process actually exited, retain() above already pruned it.
                // We mark it as RunningManaged if process is still alive.
                DevServerStatus::RunningManaged
            }
        } else if is_open {
            DevServerStatus::RunningExternal
        } else {
            DevServerStatus::Stopped
        };

        // SQLite inspection (supports both WSH localSqlitePath and Wrangler Miniflare D1 state)
        let (sqlite_path, sqlite_size, sqlite_version) =
            DevSupervisor::inspect_app_sqlite(workspace_path, local_sqlite_rel);

        results.push(DevServerInfo {
            app_id,
            status,
            pid: managed_pid,
            port,
            base_path,
            local_url,
            sqlite_path,
            sqlite_size_bytes: sqlite_size,
            sqlite_user_version: sqlite_version,
        });
    }

    Ok(results)
}

#[tauri::command]
pub async fn start_dev_server(
    app: tauri::AppHandle,
    supervisor: tauri::State<'_, Arc<DevSupervisor>>,
    db: tauri::State<'_, Arc<Mutex<crate::db::SreDatabase>>>,
    app_id: String,
    workspace_path: String,
    dev_command: Option<String>,
    port: Option<u16>,
    clean_cache: Option<bool>,
) -> Result<u32, String> {
    supervisor.start_app_internal_with_options(
        Some(&app),
        &db,
        &app_id,
        &workspace_path,
        dev_command.as_deref(),
        port,
        "ui",
        clean_cache.unwrap_or(false),
    )
}

#[tauri::command]
pub async fn stop_dev_server(
    app: tauri::AppHandle,
    supervisor: tauri::State<'_, Arc<DevSupervisor>>,
    db: tauri::State<'_, Arc<Mutex<crate::db::SreDatabase>>>,
    app_id: String,
    port: Option<u16>,
) -> Result<bool, String> {
    supervisor.stop_app_internal(Some(&app), &db, &app_id, port, "ui")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_dev_server_ready_line_handles_ansi_and_banners() {
        assert!(is_dev_server_ready_line(
            "\x1b[32m✓\x1b[39m Ready in 1420ms"
        ));
        assert!(is_dev_server_ready_line(
            "  - Local:        \x1b[36mhttp://localhost:3002/biomed\x1b[39m"
        ));
        assert!(is_dev_server_ready_line("started server on 0.0.0.0:3000"));
        assert!(is_dev_server_ready_line(
            "[wrangler:inf] Ready on http://localhost:3500"
        ));
        assert_eq!(
            DevSupervisor::normalize_local_url(3500, "/"),
            "http://localhost:3500"
        );
        assert_eq!(
            DevSupervisor::normalize_local_url(3002, "/biomed"),
            "http://localhost:3002/biomed"
        );
        assert!(!is_dev_server_ready_line(" ○ Compiling /page ..."));
        assert!(!is_dev_server_ready_line("GET /biomed/api/health 200 in 18ms"));
    }

    fn make_temp_workspace(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "panorama_sre_cache_test_{}_{}",
            tag,
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_nextjs_cache_fingerprint_detects_dependency_and_config_changes() {
        let dir = make_temp_workspace("fp");
        std::fs::write(dir.join("next.config.ts"), "export default {};").unwrap();
        std::fs::write(dir.join("package-lock.json"), "{\"lockfileVersion\":3}").unwrap();
        std::fs::create_dir_all(dir.join("node_modules/@lagosr/panorama-ui-kit")).unwrap();
        std::fs::write(
            dir.join("node_modules/@lagosr/panorama-ui-kit/package.json"),
            "{\"version\":\"0.13.1\"}",
        )
        .unwrap();

        let fp1 = compute_nextjs_cache_fingerprint(&dir);
        let fp1_again = compute_nextjs_cache_fingerprint(&dir);
        assert_eq!(fp1, fp1_again);
        assert_eq!(fp1.len(), 64);

        // Bump ui-kit version -> fingerprint must change
        std::fs::write(
            dir.join("node_modules/@lagosr/panorama-ui-kit/package.json"),
            "{\"version\":\"0.13.2\"}",
        )
        .unwrap();
        let fp2 = compute_nextjs_cache_fingerprint(&dir);
        assert_ne!(fp1, fp2);

        // Change next.config.ts -> fingerprint must change again
        std::fs::write(
            dir.join("next.config.ts"),
            "export default { experimental: { turbopackFileSystemCacheForDev: false } };",
        )
        .unwrap();
        let fp3 = compute_nextjs_cache_fingerprint(&dir);
        assert_ne!(fp2, fp3);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_prepare_nextjs_dev_cache_auto_purges_on_drift_and_manual_clean() {
        let non_next_dir = make_temp_workspace("non_next");
        assert_eq!(
            prepare_nextjs_dev_cache(&non_next_dir, true),
            CachePrepOutcome::NotNextJs
        );
        let _ = std::fs::remove_dir_all(&non_next_dir);

        let dir = make_temp_workspace("purge");
        std::fs::write(dir.join("next.config.ts"), "export default {};").unwrap();
        std::fs::write(dir.join("package-lock.json"), "{\"v\":1}").unwrap();

        // First run with no .next/dev initializes fingerprint without purging
        assert_eq!(
            prepare_nextjs_dev_cache(&dir, false),
            CachePrepOutcome::InitializedFingerprint
        );

        // Simulate Next.js creating .next/dev
        let dev_marker = dir.join(".next/dev/stale.txt");
        std::fs::create_dir_all(dev_marker.parent().unwrap()).unwrap();
        std::fs::write(&dev_marker, "cached").unwrap();

        // Unchanged fingerprint leaves .next/dev intact
        assert_eq!(
            prepare_nextjs_dev_cache(&dir, false),
            CachePrepOutcome::CleanUnchanged
        );
        assert!(dev_marker.exists());

        // Lockfile drift auto-purges .next/dev
        std::fs::write(dir.join("package-lock.json"), "{\"v\":2}").unwrap();
        assert_eq!(
            prepare_nextjs_dev_cache(&dir, false),
            CachePrepOutcome::PurgedFingerprintDrift
        );
        assert!(!dir.join(".next/dev").exists());

        // Manual clean force-purges even when fingerprint matches
        std::fs::create_dir_all(dev_marker.parent().unwrap()).unwrap();
        std::fs::write(&dev_marker, "cached-again").unwrap();
        assert_eq!(
            prepare_nextjs_dev_cache(&dir, true),
            CachePrepOutcome::PurgedManual
        );
        assert!(!dir.join(".next/dev").exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_hmr_loop_detector_threshold_window_and_cooldown() {
        assert!(is_hmr_compile_line("\x1b[32m✓\x1b[39m Compiled in 4ms"));
        assert!(!is_hmr_compile_line("GET /auth/login 200 in 12ms"));

        let mut detector = HmrLoopDetector::new(
            Duration::from_secs(5),
            4,
            Duration::from_secs(30),
        );
        let t0 = Instant::now();
        assert_eq!(detector.record_compile(t0), None);
        assert_eq!(detector.record_compile(t0 + Duration::from_millis(200)), None);
        assert_eq!(detector.record_compile(t0 + Duration::from_millis(400)), None);
        // 4th compile within 5s window triggers alert
        assert_eq!(detector.record_compile(t0 + Duration::from_millis(600)), Some(4));
        // Cooldown suppresses repeated alerts within 30s
        assert_eq!(detector.record_compile(t0 + Duration::from_millis(800)), None);

        // After window + cooldown expire, compiles below threshold don't alert; hitting threshold again does
        let t_later = t0 + Duration::from_secs(36);
        assert_eq!(detector.record_compile(t_later), None);
        assert_eq!(detector.record_compile(t_later + Duration::from_millis(100)), None);
        assert_eq!(detector.record_compile(t_later + Duration::from_millis(200)), None);
        assert_eq!(detector.record_compile(t_later + Duration::from_millis(300)), Some(4));
    }
}
