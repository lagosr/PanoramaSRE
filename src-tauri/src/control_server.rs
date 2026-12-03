use crate::commands::git_ops::compute_app_composition;
use crate::commands::ledger::read_backup_ledger;
use crate::commands::monitor::{
    check_cloudflare_tunnel_version_internal, detect_network_posture,
    get_cached_tunnel_version_status, probe_app_health,
};
use crate::commands::optin_ops::{
    mask_phone_number, read_cached_snapshot, sync_parakith_opt_ins_internal,
};
use crate::commands::smoke_ops::{
    get_smoke_test_history, run_smoke_tests_streaming, sanitize_smoke_target_url,
    sanitize_smoke_trigger,
};
use crate::commands::ssl_ops::get_ssl_fleet_status;
use crate::commands::workspace::{discover_suite_apps_internal, resolve_suite_workspace_root};
use crate::db::SreDatabase;
use crate::dev_supervisor::DevSupervisor;
use crate::ipc_security::{
    self, CallerAttestation, ReplayGuard, validate_dev_command, validate_slug,
};
use crate::otto_db::OttoHandoffPacketRow;
use crate::otto_runtime::OttoRuntimeController;
use crate::scrubber::scrub_secrets;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tauri::{AppHandle, Emitter};

static ACTIVE_LEASE_PATH: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();
static BRIDGE_TELEMETRY: OnceLock<Arc<Mutex<McpBridgeTelemetry>>> = OnceLock::new();

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentActionSummary {
    pub action: String,
    pub slug: Option<String>,
    pub timestamp: String,
    pub success: bool,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct McpBridgeTelemetry {
    pub total_requests: u64,
    pub active_connections: u32,
    pub security_alerts: u32,
    pub last_action: Option<AgentActionSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpBridgeStatus {
    pub is_online: bool,
    pub instance_id: String,
    pub pid: u32,
    pub channel: String,
    pub pipe_name: String,
    pub total_requests: u64,
    pub active_connections: u32,
    pub security_alerts: u32,
    pub last_action: Option<AgentActionSummary>,
    pub sibling_instances: usize,
    pub is_primary_elected: bool,
    pub pending_handoffs_count: i64,
    pub recent_handoffs: Vec<OttoHandoffPacketRow>,
}

pub fn get_bridge_telemetry() -> Arc<Mutex<McpBridgeTelemetry>> {
    BRIDGE_TELEMETRY
        .get_or_init(|| Arc::new(Mutex::new(McpBridgeTelemetry::default())))
        .clone()
}

pub fn record_telemetry_request() {
    let t = get_bridge_telemetry();
    let mut g = match t.lock() {
        Ok(guard) => guard,
        Err(_) => return,
    };
    g.total_requests = g.total_requests.saturating_add(1);
}

pub fn record_telemetry_alert() {
    let t = get_bridge_telemetry();
    let mut g = match t.lock() {
        Ok(guard) => guard,
        Err(_) => return,
    };
    g.security_alerts = g.security_alerts.saturating_add(1);
}

pub fn record_telemetry_action(action: &str, slug: Option<&str>, success: bool, message: Option<&str>) {
    let t = get_bridge_telemetry();
    let mut g = match t.lock() {
        Ok(guard) => guard,
        Err(_) => return,
    };
    g.last_action = Some(AgentActionSummary {
        action: action.to_string(),
        slug: slug.map(|s| s.to_string()),
        timestamp: chrono::Utc::now().to_rfc3339(),
        success,
        message: message.map(|m| m.to_string()),
    });
}

/// Reads all valid, currently-live lease files in the IPC lease directory.
pub fn list_live_leases(lease_dir: &Path) -> Vec<SreInstanceLease> {
    let mut leases = Vec::new();
    let Ok(entries) = fs::read_dir(lease_dir) else {
        return leases;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !fname.starts_with("lease-") || !fname.ends_with(".json") {
            continue;
        }
        if let Ok(raw) = fs::read_to_string(&path) {
            if let Ok(lease) = serde_json::from_str::<SreInstanceLease>(&raw) {
                if ipc_security::is_pid_alive(lease.pid) {
                    leases.push(lease);
                }
            }
        }
    }
    leases
}

#[tauri::command]
pub async fn get_mcp_bridge_status(
    dev_supervisor: tauri::State<'_, Arc<DevSupervisor>>,
    sre_db: tauri::State<'_, Arc<Mutex<SreDatabase>>>,
) -> Result<McpBridgeStatus, String> {
    let current_pid = std::process::id();
    let lease_dir = resolve_ipc_lease_dir();
    let active_leases = list_live_leases(&lease_dir);
    let sibling_instances = active_leases.len();

    let exe_path = std::env::current_exe()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();
    let channel = classify_exe_channel(&exe_path);

    // Current instance info
    let current_lease = active_leases.iter().find(|l| l.pid == current_pid);
    let instance_id = current_lease
        .map(|l| l.instance_id.clone())
        .unwrap_or_else(|| format!("sre-{}-{}", channel, current_pid));
    let pipe_name = current_lease
        .map(|l| l.pipe_name.clone())
        .unwrap_or_default();

    let telemetry = get_bridge_telemetry();
    let (total_requests, active_connections, security_alerts, last_action) = {
        if let Ok(g) = telemetry.lock() {
            (
                g.total_requests,
                g.active_connections,
                g.security_alerts,
                g.last_action.clone(),
            )
        } else {
            (0, 0, 0, None)
        }
    };

    // Determine if this instance is primary elected
    let managed_count = dev_supervisor.get_managed_app_count();
    let is_primary_elected = if active_leases.is_empty() {
        true
    } else {
        if managed_count > 0 {
            true
        } else {
            channel == "installed"
                || !active_leases.iter().any(|l| l.channel == "installed" && l.pid != current_pid)
        }
    };

    let (pending_handoffs_count, recent_handoffs) = sre_db
        .lock()
        .ok()
        .map(|g| {
            let open_cnt = g.count_open_otto_handoff_packets().unwrap_or(0);
            let pkts = g
                .list_otto_handoff_packets_filtered(None, None, None, 12)
                .unwrap_or_default();
            (open_cnt, pkts)
        })
        .unwrap_or((0, Vec::new()));

    Ok(McpBridgeStatus {
        is_online: true,
        instance_id,
        pid: current_pid,
        channel,
        pipe_name,
        total_requests,
        active_connections,
        security_alerts,
        last_action,
        sibling_instances,
        is_primary_elected,
        pending_handoffs_count,
        recent_handoffs,
    })
}


#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SreInstanceLease {
    pub instance_id: String,
    pub pid: u32,
    pub pipe_name: String,
    pub version: String,
    pub channel: String, // "installed" | "dev" | "portable"
    pub exe_path: String,
    pub workspace_root: String,
    pub started_at: String,
    pub hmac_secret: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcRequest {
    pub id: String,
    pub ts: i64,
    pub nonce: String,
    pub action: String,
    #[serde(default)]
    pub params: Value,
    pub sig: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcErrorPayload {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcResponse {
    pub id: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<IpcErrorPayload>,
}

impl IpcResponse {
    pub fn success(id: impl Into<String>, data: Value) -> Self {
        Self {
            id: id.into(),
            ok: true,
            data: Some(data),
            error: None,
        }
    }

    pub fn err(id: impl Into<String>, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            ok: false,
            data: None,
            error: Some(IpcErrorPayload {
                code: code.into(),
                message: message.into(),
            }),
        }
    }
}

/// Classifies the running executable into `"installed"`, `"dev"`, or `"portable"`.
pub fn classify_exe_channel(exe_path: &str) -> String {
    let norm = exe_path.replace('/', "\\").to_ascii_lowercase();
    if norm.contains("\\target\\debug\\")
        || norm.contains("\\target\\release\\")
        || norm.contains("\\src-tauri\\target\\")
    {
        return "dev".to_string();
    }
    if norm.contains("\\appdata\\local\\panoramasre\\")
        || norm.contains("\\program files\\panoramasre\\")
        || norm.contains("\\program files (x86)\\panoramasre\\")
        || norm.contains("\\appdata\\local\\programs\\panoramasre\\")
    {
        return "installed".to_string();
    }
    if cfg!(debug_assertions) {
        "dev".to_string()
    } else {
        "portable".to_string()
    }
}

/// Resolves `%LOCALAPPDATA%\com.panoramadr.sre\ipc`, creates it if missing, and locks its ACL to the current user.
pub fn resolve_ipc_lease_dir() -> PathBuf {
    #[cfg(windows)]
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        let dir = Path::new(&local_app_data)
            .join("com.panoramadr.sre")
            .join("ipc");
        let _ = fs::create_dir_all(&dir);
        ipc_security::lock_directory_to_current_user(&dir);
        return dir;
    }

    let fallback = PathBuf::from("data/ipc");
    let _ = fs::create_dir_all(&fallback);
    fallback
}

/// Prunes any `lease-*.json` files whose process PID is no longer alive.
pub fn prune_stale_leases(lease_dir: &Path) {
    let Ok(entries) = fs::read_dir(lease_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !fname.starts_with("lease-") || !fname.ends_with(".json") {
            continue;
        }
        let should_remove = match fs::read_to_string(&path) {
            Ok(raw) => match serde_json::from_str::<SreInstanceLease>(&raw) {
                Ok(lease) => !ipc_security::is_pid_alive(lease.pid),
                Err(_) => true,
            },
            Err(_) => true,
        };
        if should_remove {
            let _ = fs::remove_file(&path);
        }
    }
}

/// Removes the current process's IPC lease file on graceful shutdown.
pub fn cleanup_current_lease() {
    if let Some(lock) = ACTIVE_LEASE_PATH.get() {
        if let Ok(mut guard) = lock.lock() {
            if let Some(path) = guard.take() {
                let _ = fs::remove_file(path);
            }
        }
    }
}

/// Emits UI feedback + security alert events to the Tauri webview if available.
fn emit_ui_event(app_handle: &Option<AppHandle>, event_name: &str, payload: Value) {
    if let Some(app) = app_handle {
        let _ = app.emit(event_name, payload);
    }
}

/// Starts the Named Pipe Control Server for the running PanoramaSRE instance.
pub fn start_control_server(
    app_handle: AppHandle,
    dev_supervisor: Arc<DevSupervisor>,
    sre_db: Arc<Mutex<SreDatabase>>,
    otto_runtime: Arc<OttoRuntimeController>,
) {
    let pid = std::process::id();
    let exe_path = std::env::current_exe()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| "panorama-sre.exe".to_string());
    let channel = classify_exe_channel(&exe_path);

    let configured_ws = sre_db
        .lock()
        .ok()
        .and_then(|g| g.get_setting("workspace_root").ok().flatten());
    let workspace_root = resolve_suite_workspace_root(configured_ws.as_deref())
        .to_string_lossy()
        .to_string();

    let pipe_suffix = ipc_security::generate_pipe_suffix_hex();
    let pipe_name = format!(r"\\.\pipe\panoramasre-ctl-{}-{}", pid, pipe_suffix);
    let hmac_secret = ipc_security::generate_256bit_secret_hex();
    let started_at = chrono::Utc::now().to_rfc3339();
    let instance_id = format!("sre-{}-{}", channel, pid);

    let lease = SreInstanceLease {
        instance_id,
        pid,
        pipe_name: pipe_name.clone(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        channel: channel.clone(),
        exe_path,
        workspace_root,
        started_at,
        hmac_secret,
    };

    let lease_dir = resolve_ipc_lease_dir();
    prune_stale_leases(&lease_dir);

    let lease_file_path = lease_dir.join(format!("lease-{}.json", pid));
    if let Ok(serialized) = serde_json::to_string_pretty(&lease) {
        let _ = fs::write(&lease_file_path, serialized);
    }

    let lock = ACTIVE_LEASE_PATH.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = lock.lock() {
        *guard = Some(lease_file_path);
    }

    if let Ok(guard) = sre_db.lock() {
        let _ = guard.log_action(
            "AGENT_IPC",
            "INFO",
            &format!(
                "Zero-trust IPC Control Server listening on {} (channel={})",
                pipe_name, channel
            ),
            None,
        );
    }

    let replay_guard = Arc::new(ReplayGuard::new());

    tauri::async_runtime::spawn(async move {
        run_pipe_accept_loop(
            Some(app_handle),
            lease,
            dev_supervisor,
            sre_db,
            otto_runtime,
            replay_guard,
        )
        .await;
    });
}

#[cfg(windows)]
pub async fn run_pipe_accept_loop(
    app_handle: Option<AppHandle>,
    lease: SreInstanceLease,
    dev_supervisor: Arc<DevSupervisor>,
    sre_db: Arc<Mutex<SreDatabase>>,
    otto_runtime: Arc<OttoRuntimeController>,
    replay_guard: Arc<ReplayGuard>,
) {
    use tokio::net::windows::named_pipe::{PipeMode, ServerOptions};

    let mut is_first = true;
    let mut server = match ServerOptions::new()
        .first_pipe_instance(is_first)
        .reject_remote_clients(true)
        .pipe_mode(PipeMode::Byte)
        .in_buffer_size(16384)
        .out_buffer_size(65536)
        .create(&lease.pipe_name)
    {
        Ok(s) => {
            is_first = false;
            s
        }
        Err(e) => {
            if let Ok(guard) = sre_db.lock() {
                let _ = guard.log_action(
                    "AGENT_IPC",
                    "ERROR",
                    &format!("Failed to create Named Pipe {}: {}", lease.pipe_name, e),
                    None,
                );
            }
            return;
        }
    };

    loop {
        if server.connect().await.is_err() {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        }

        let connected_client = server;

        // Immediately create next server instance before handling current connection so concurrent callers never get ERROR_PIPE_BUSY
        server = match ServerOptions::new()
            .first_pipe_instance(is_first)
            .reject_remote_clients(true)
            .pipe_mode(PipeMode::Byte)
            .in_buffer_size(16384)
            .out_buffer_size(65536)
            .create(&lease.pipe_name)
        {
            Ok(s) => s,
            Err(e) => {
                if let Ok(guard) = sre_db.lock() {
                    let _ = guard.log_action(
                        "AGENT_IPC",
                        "ERROR",
                        &format!("Failed to re-arm Named Pipe {}: {}", lease.pipe_name, e),
                        None,
                    );
                }
                break;
            }
        };

        let app_clone = app_handle.clone();
        let lease_clone = lease.clone();
        let ds_clone = Arc::clone(&dev_supervisor);
        let db_clone = Arc::clone(&sre_db);
        let otto_clone = Arc::clone(&otto_runtime);
        let rg_clone = Arc::clone(&replay_guard);

        tokio::spawn(async move {
            handle_pipe_connection(
                connected_client,
                app_clone,
                lease_clone,
                ds_clone,
                db_clone,
                otto_clone,
                rg_clone,
            )
            .await;
        });
    }
}

#[cfg(windows)]
async fn handle_pipe_connection(
    pipe: tokio::net::windows::named_pipe::NamedPipeServer,
    app_handle: Option<AppHandle>,
    lease: SreInstanceLease,
    dev_supervisor: Arc<DevSupervisor>,
    sre_db: Arc<Mutex<SreDatabase>>,
    otto_runtime: Arc<OttoRuntimeController>,
    replay_guard: Arc<ReplayGuard>,
) {
    use std::os::windows::io::AsRawHandle;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    // Gate 1 & 2: Verify OS-level Client PID and Process Lineage Attestation
    let raw_handle = pipe.as_raw_handle();
    let attestation = match ipc_security::verify_pipe_client_lineage(raw_handle) {
        Ok(att) => att,
        Err(violation) => {
            if let Ok(guard) = sre_db.lock() {
                let _ = guard.log_action(
                    "SECURITY_ALERT",
                    "ERROR",
                    &format!("Blocked unauthorized IPC caller: {}", violation.reason),
                    Some(&format!(
                        "pid={}, exe={}",
                        violation.pid, violation.exe_path
                    )),
                );
            }
            record_telemetry_alert();
            emit_ui_event(
                &app_handle,
                "sre://security-alert",
                json!({
                    "pid": violation.pid,
                    "exePath": violation.exe_path,
                    "reason": violation.reason,
                }),
            );
            return;
        }
    };

    let (reader, mut writer) = tokio::io::split(pipe);
    let mut limited_reader = BufReader::new(reader.take(16384));
    let mut line = String::new();

    let read_res =
        tokio::time::timeout(Duration::from_secs(5), limited_reader.read_line(&mut line)).await;

    let Ok(Ok(bytes_read)) = read_res else {
        return;
    };
    if bytes_read == 0 || line.trim().is_empty() {
        return;
    }

    record_telemetry_request();

    let response = process_ipc_message(
        line.trim(),
        &attestation,
        &app_handle,
        &lease,
        &dev_supervisor,
        &sre_db,
        &otto_runtime,
        &replay_guard,
    )
    .await;

    if let Ok(mut resp_json) = serde_json::to_string(&response) {
        resp_json.push('\n');
        let _ = writer.write_all(resp_json.as_bytes()).await;
        let _ = writer.flush().await;
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn process_ipc_message(
    raw_line: &str,
    attestation: &CallerAttestation,
    app_handle: &Option<AppHandle>,
    lease: &SreInstanceLease,
    dev_supervisor: &Arc<DevSupervisor>,
    sre_db: &Arc<Mutex<SreDatabase>>,
    otto_runtime: &Arc<OttoRuntimeController>,
    replay_guard: &Arc<ReplayGuard>,
) -> IpcResponse {
    let req: IpcRequest = match serde_json::from_str(raw_line) {
        Ok(r) => r,
        Err(e) => {
            return IpcResponse::err(
                "unknown",
                "INVALID_JSON",
                format!("Malformed IPC request envelope: {}", e),
            );
        }
    };

    let now_epoch = chrono::Utc::now().timestamp();

    // Check circuit breaker lockout
    if let Some(remaining_secs) = replay_guard.is_locked_out(now_epoch) {
        return IpcResponse::err(
            &req.id,
            "AUTH_LOCKED_OUT",
            format!(
                "IPC control plane temporarily locked due to repeated authentication failures ({}s remaining)",
                remaining_secs
            ),
        );
    }

    // Gate 3a: Constant-time HMAC-SHA256 verification
    if !ipc_security::verify_request_hmac(
        &lease.hmac_secret,
        req.ts,
        &req.nonce,
        &req.action,
        &req.params,
        &req.sig,
    ) {
        let locked = replay_guard.record_auth_failure(now_epoch);
        if let Ok(guard) = sre_db.lock() {
            let _ = guard.log_action(
                "SECURITY_ALERT",
                "WARN",
                &format!(
                    "IPC HMAC signature verification failed for action '{}' (locked={})",
                    req.action, locked
                ),
                Some(&format!(
                    "caller_pid={}, exe={}",
                    attestation.pid, attestation.exe_name
                )),
            );
        }
        emit_ui_event(
            app_handle,
            "sre://security-alert",
            json!({
                "pid": attestation.pid,
                "exePath": attestation.exe_path,
                "reason": format!("Invalid HMAC signature on action '{}'", req.action),
            }),
        );
        return IpcResponse::err(
            &req.id,
            "AUTH_HMAC_INVALID",
            "Cryptographic HMAC-SHA256 signature verification failed",
        );
    }

    // Gate 3b: Clock skew & nonce replay check
    if let Err(replay_err) =
        replay_guard.validate_and_record_nonce(req.ts, &req.nonce, now_epoch)
    {
        let _ = replay_guard.record_auth_failure(now_epoch);
        if let Ok(guard) = sre_db.lock() {
            let _ = guard.log_action(
                "SECURITY_ALERT",
                "WARN",
                &format!("IPC replay/skew guard rejected request: {}", replay_err),
                Some(&format!("caller_pid={}", attestation.pid)),
            );
        }
        return IpcResponse::err(&req.id, "AUTH_REPLAY_OR_SKEW", replay_err);
    }

    // Gate 4 & 5: Dispatch strictly validated action
    match req.action.as_str() {
        "instances.ping" => {
            let managed_apps = dev_supervisor.managed_app_ids();
            let managed_count = managed_apps.len();
            IpcResponse::success(
                &req.id,
                json!({
                    "instanceId": lease.instance_id,
                    "pid": lease.pid,
                    "version": lease.version,
                    "channel": lease.channel,
                    "exePath": lease.exe_path,
                    "workspaceRoot": lease.workspace_root,
                    "startedAt": lease.started_at,
                    "managedApps": managed_apps,
                    "managedCount": managed_count,
                }),
            )
        }

        "dev.status" => {
            let apps = match discover_suite_apps_internal(sre_db, None) {
                Ok(a) => a,
                Err(e) => return IpcResponse::err(&req.id, "DISCOVERY_ERROR", e),
            };
            let statuses = dev_supervisor.query_status_for_discovered(&apps);
            let enriched: Vec<Value> = apps
                .iter()
                .map(|app| {
                    let app_id = app
                        .manifest
                        .app_id
                        .clone()
                        .unwrap_or_else(|| app.manifest.slug.clone());
                    let dev_info = statuses.iter().find(|s| s.app_id == app_id);
                    json!({
                        "slug": app.manifest.slug,
                        "appId": app_id,
                        "displayName": app.manifest.display_name,
                        "port": app.manifest.port,
                        "basePath": app.manifest.base_path,
                        "workspacePath": app.workspace_path,
                        "requiresAuthInDev": app.manifest.requires_auth_in_dev,
                        "status": dev_info.map(|d| &d.status),
                        "pid": dev_info.and_then(|d| d.pid),
                        "localUrl": dev_info.map(|d| &d.local_url),
                        "sqlitePath": dev_info.and_then(|d| d.sqlite_path.as_ref()),
                        "sqliteSizeBytes": dev_info.and_then(|d| d.sqlite_size_bytes),
                        "sqliteUserVersion": dev_info.and_then(|d| d.sqlite_user_version),
                    })
                })
                .collect();

            IpcResponse::success(
                &req.id,
                json!({
                    "instanceId": lease.instance_id,
                    "channel": lease.channel,
                    "apps": enriched,
                }),
            )
        }

        "dev.start" => {
            let raw_slug = req.params["slug"].as_str().unwrap_or("");
            let slug = match validate_slug(raw_slug, true) {
                Ok(s) => s,
                Err(e) => return IpcResponse::err(&req.id, "INVALID_SLUG", e),
            };
            let with_auth_param = req.params.get("withAuth").and_then(|v| v.as_bool());
            let clean_cache = req
                .params
                .get("cleanCache")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

            let apps = match discover_suite_apps_internal(sre_db, None) {
                Ok(a) => a,
                Err(e) => return IpcResponse::err(&req.id, "DISCOVERY_ERROR", e),
            };

            let mut started_results = Vec::new();

            if slug == "all" {
                // Start PanoramaAuth first if discovered
                if let Some(auth_app) = apps.iter().find(|a| a.manifest.slug == "auth") {
                    let app_id = auth_app
                        .manifest
                        .app_id
                        .clone()
                        .unwrap_or_else(|| auth_app.manifest.slug.clone());
                    let cmd = auth_app
                        .manifest
                        .dev_command
                        .as_deref()
                        .unwrap_or("npm run dev");
                    let clean_cmd = match validate_dev_command(cmd) {
                        Ok(c) => c,
                        Err(e) => return IpcResponse::err(&req.id, "UNSAFE_DEV_COMMAND", e),
                    };
                    if let Ok(pid) = dev_supervisor.start_app_internal_with_options(
                        app_handle.as_ref(),
                        sre_db,
                        &app_id,
                        &auth_app.workspace_path,
                        Some(&clean_cmd),
                        Some(auth_app.manifest.port),
                        "mcp",
                        clean_cache,
                    ) {
                        started_results.push(json!({
                            "slug": auth_app.manifest.slug,
                            "appId": app_id,
                            "pid": pid,
                            "port": auth_app.manifest.port,
                        }));
                    }
                }

                for app in apps.iter().filter(|a| {
                    a.manifest.slug != "auth"
                        && a.manifest.hosting_target == "wsh-docker"
                        && !a.manifest.dev_command.as_deref().unwrap_or("").trim().is_empty()
                }) {
                    let app_id = app
                        .manifest
                        .app_id
                        .clone()
                        .unwrap_or_else(|| app.manifest.slug.clone());
                    let cmd = app
                        .manifest
                        .dev_command
                        .as_deref()
                        .unwrap_or("npm run dev");
                    let clean_cmd = match validate_dev_command(cmd) {
                        Ok(c) => c,
                        Err(e) => return IpcResponse::err(&req.id, "UNSAFE_DEV_COMMAND", e),
                    };
                    if let Ok(pid) = dev_supervisor.start_app_internal_with_options(
                        app_handle.as_ref(),
                        sre_db,
                        &app_id,
                        &app.workspace_path,
                        Some(&clean_cmd),
                        Some(app.manifest.port),
                        "mcp",
                        clean_cache,
                    ) {
                        started_results.push(json!({
                            "slug": app.manifest.slug,
                            "appId": app_id,
                            "pid": pid,
                            "port": app.manifest.port,
                        }));
                    }
                }
            } else {
                let Some(target_app) = apps.iter().find(|a| {
                    a.manifest.slug.eq_ignore_ascii_case(&slug)
                        || a.manifest
                            .app_id
                            .as_deref()
                            .map(|id| id.eq_ignore_ascii_case(&slug))
                            .unwrap_or(false)
                }) else {
                    return IpcResponse::err(
                        &req.id,
                        "APP_NOT_FOUND",
                        format!("No discovered suite application matches slug '{}'", slug),
                    );
                };

                let should_start_auth =
                    with_auth_param.unwrap_or(target_app.manifest.requires_auth_in_dev);

                if should_start_auth && target_app.manifest.slug != "auth" {
                    if let Some(auth_app) = apps.iter().find(|a| a.manifest.slug == "auth") {
                        let auth_id = auth_app
                            .manifest
                            .app_id
                            .clone()
                            .unwrap_or_else(|| auth_app.manifest.slug.clone());
                        let auth_cmd = auth_app
                            .manifest
                            .dev_command
                            .as_deref()
                            .unwrap_or("npm run dev");
                        let clean_auth_cmd = match validate_dev_command(auth_cmd) {
                            Ok(c) => c,
                            Err(e) => return IpcResponse::err(&req.id, "UNSAFE_DEV_COMMAND", e),
                        };
                        if let Ok(auth_pid) = dev_supervisor.start_app_internal(
                            app_handle.as_ref(),
                            sre_db,
                            &auth_id,
                            &auth_app.workspace_path,
                            Some(&clean_auth_cmd),
                            Some(auth_app.manifest.port),
                            "mcp",
                        ) {
                            started_results.push(json!({
                                "slug": auth_app.manifest.slug,
                                "appId": auth_id,
                                "pid": auth_pid,
                                "port": auth_app.manifest.port,
                            }));
                        }
                    }
                }

                let app_id = target_app
                    .manifest
                    .app_id
                    .clone()
                    .unwrap_or_else(|| target_app.manifest.slug.clone());
                let requested_mode = req.params.get("mode").and_then(|v| v.as_str()).unwrap_or("dev");
                let raw_cmd = if requested_mode == "preview" {
                    target_app
                        .manifest
                        .sre
                        .as_ref()
                        .and_then(|s| s.preview_command.as_deref())
                        .unwrap_or("npm run preview")
                } else {
                    target_app
                        .manifest
                        .dev_command
                        .as_deref()
                        .unwrap_or("npm run dev")
                };
                let clean_cmd = match validate_dev_command(raw_cmd) {
                    Ok(c) => c,
                    Err(e) => return IpcResponse::err(&req.id, "UNSAFE_DEV_COMMAND", e),
                };

                match dev_supervisor.start_app_internal_with_options(
                    app_handle.as_ref(),
                    sre_db,
                    &app_id,
                    &target_app.workspace_path,
                    Some(&clean_cmd),
                    Some(target_app.manifest.port),
                    "mcp",
                    clean_cache,
                ) {
                    Ok(pid) => {
                        started_results.push(json!({
                            "slug": target_app.manifest.slug,
                            "appId": app_id,
                            "pid": pid,
                            "port": target_app.manifest.port,
                        }));
                    }
                    Err(e) => return IpcResponse::err(&req.id, "START_FAILED", e),
                }
            }

            if let Ok(guard) = sre_db.lock() {
                let _ = guard.log_action(
                    "AGENT_IPC",
                    "INFO",
                    &format!("Agent started dev server '{}' via IPC", slug),
                    Some(&format!(
                        "caller_pid={}, exe={}",
                        attestation.pid, attestation.exe_name
                    )),
                );
            }

            record_telemetry_action("dev.start", Some(&slug), true, Some(&format!("Started {}", slug)));

            emit_ui_event(
                app_handle,
                "sre://agent-action",
                json!({
                    "action": "start",
                    "slug": slug,
                    "message": format!("AI Agent started dev server ({})", slug),
                }),
            );

            IpcResponse::success(
                &req.id,
                json!({
                    "started": started_results,
                    "managedApps": dev_supervisor.managed_app_ids(),
                }),
            )
        }

        "dev.stop" => {
            let raw_slug = req.params["slug"].as_str().unwrap_or("");
            let slug = match validate_slug(raw_slug, true) {
                Ok(s) => s,
                Err(e) => return IpcResponse::err(&req.id, "INVALID_SLUG", e),
            };

            let apps = match discover_suite_apps_internal(sre_db, None) {
                Ok(a) => a,
                Err(e) => return IpcResponse::err(&req.id, "DISCOVERY_ERROR", e),
            };

            let mut stopped_slugs = Vec::new();
            if slug == "all" {
                for app in &apps {
                    let app_id = app
                        .manifest
                        .app_id
                        .clone()
                        .unwrap_or_else(|| app.manifest.slug.clone());
                    let _ = dev_supervisor.stop_app_internal(
                        app_handle.as_ref(),
                        sre_db,
                        &app_id,
                        Some(app.manifest.port),
                        "mcp",
                    );
                    stopped_slugs.push(app.manifest.slug.clone());
                }
            } else {
                let Some(target_app) = apps.iter().find(|a| {
                    a.manifest.slug.eq_ignore_ascii_case(&slug)
                        || a.manifest
                            .app_id
                            .as_deref()
                            .map(|id| id.eq_ignore_ascii_case(&slug))
                            .unwrap_or(false)
                }) else {
                    return IpcResponse::err(
                        &req.id,
                        "APP_NOT_FOUND",
                        format!("No discovered suite application matches slug '{}'", slug),
                    );
                };

                let app_id = target_app
                    .manifest
                    .app_id
                    .clone()
                    .unwrap_or_else(|| target_app.manifest.slug.clone());
                if let Err(e) = dev_supervisor.stop_app_internal(
                    app_handle.as_ref(),
                    sre_db,
                    &app_id,
                    Some(target_app.manifest.port),
                    "mcp",
                ) {
                    return IpcResponse::err(&req.id, "STOP_FAILED", e);
                }
                stopped_slugs.push(target_app.manifest.slug.clone());
            }

            if let Ok(guard) = sre_db.lock() {
                let _ = guard.log_action(
                    "AGENT_IPC",
                    "INFO",
                    &format!("Agent stopped dev server '{}' via IPC", slug),
                    Some(&format!(
                        "caller_pid={}, exe={}",
                        attestation.pid, attestation.exe_name
                    )),
                );
            }

            record_telemetry_action("dev.stop", Some(&slug), true, Some(&format!("Stopped {}", slug)));

            emit_ui_event(
                app_handle,
                "sre://agent-action",
                json!({
                    "action": "stop",
                    "slug": slug,
                    "message": format!("AI Agent stopped dev server ({})", slug),
                }),
            );

            IpcResponse::success(
                &req.id,
                json!({
                    "stopped": stopped_slugs,
                    "managedApps": dev_supervisor.managed_app_ids(),
                }),
            )
        }

        "dev.restart" => {
            let raw_slug = req.params["slug"].as_str().unwrap_or("");
            let slug = match validate_slug(raw_slug, false) {
                Ok(s) => s,
                Err(e) => return IpcResponse::err(&req.id, "INVALID_SLUG", e),
            };

            let apps = match discover_suite_apps_internal(sre_db, None) {
                Ok(a) => a,
                Err(e) => return IpcResponse::err(&req.id, "DISCOVERY_ERROR", e),
            };

            let Some(target_app) = apps.iter().find(|a| {
                a.manifest.slug.eq_ignore_ascii_case(&slug)
                    || a.manifest
                        .app_id
                        .as_deref()
                        .map(|id| id.eq_ignore_ascii_case(&slug))
                        .unwrap_or(false)
            }) else {
                return IpcResponse::err(
                    &req.id,
                    "APP_NOT_FOUND",
                    format!("No discovered suite application matches slug '{}'", slug),
                );
            };

            let app_id = target_app
                .manifest
                .app_id
                .clone()
                .unwrap_or_else(|| target_app.manifest.slug.clone());
            let requested_mode = req.params.get("mode").and_then(|v| v.as_str()).unwrap_or("dev");
            let clean_cache = req
                .params
                .get("cleanCache")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let raw_cmd = if requested_mode == "preview" {
                target_app
                    .manifest
                    .sre
                    .as_ref()
                    .and_then(|s| s.preview_command.as_deref())
                    .unwrap_or("npm run preview")
            } else {
                target_app
                    .manifest
                    .dev_command
                    .as_deref()
                    .unwrap_or("npm run dev")
            };
            let clean_cmd = match validate_dev_command(raw_cmd) {
                Ok(c) => c,
                Err(e) => return IpcResponse::err(&req.id, "UNSAFE_DEV_COMMAND", e),
            };

            let _ = dev_supervisor.stop_app_internal(
                app_handle.as_ref(),
                sre_db,
                &app_id,
                Some(target_app.manifest.port),
                "mcp",
            );
            tokio::time::sleep(Duration::from_millis(600)).await;

            match dev_supervisor.start_app_internal_with_options(
                app_handle.as_ref(),
                sre_db,
                &app_id,
                &target_app.workspace_path,
                Some(&clean_cmd),
                Some(target_app.manifest.port),
                "mcp",
                clean_cache,
            ) {
                Ok(pid) => {
                    if let Ok(guard) = sre_db.lock() {
                        let _ = guard.log_action(
                            "AGENT_IPC",
                            "INFO",
                            &format!(
                                "Agent {}restarted dev server '{}' (pid={})",
                                if clean_cache { "clean-" } else { "" },
                                slug,
                                pid
                            ),
                            Some(&format!("caller_pid={}, clean_cache={}", attestation.pid, clean_cache)),
                        );
                    }
                    record_telemetry_action("dev.restart", Some(&slug), true, Some(&format!("Restarted {}", slug)));

                    emit_ui_event(
                        app_handle,
                        "sre://agent-action",
                        json!({
                            "action": "restart",
                            "slug": slug,
                            "cleanCache": clean_cache,
                            "message": format!(
                                "AI Agent {}restarted dev server ({})",
                                if clean_cache { "clean-" } else { "" },
                                slug
                            ),
                        }),
                    );
                    IpcResponse::success(
                        &req.id,
                        json!({
                            "slug": target_app.manifest.slug,
                            "appId": app_id,
                            "pid": pid,
                            "port": target_app.manifest.port,
                            "cleanCache": clean_cache,
                            "managedApps": dev_supervisor.managed_app_ids(),
                        }),
                    )
                }
                Err(e) => IpcResponse::err(&req.id, "RESTART_FAILED", e),
            }
        }

        "git.composition" => {
            let filter_slug = match req.params.get("slug").and_then(|v| v.as_str()) {
                Some(s) if !s.trim().is_empty() => match validate_slug(s, true) {
                    Ok(clean) => Some(clean),
                    Err(e) => return IpcResponse::err(&req.id, "INVALID_SLUG", e),
                },
                _ => None,
            };

            let apps = match discover_suite_apps_internal(sre_db, None) {
                Ok(a) => a,
                Err(e) => return IpcResponse::err(&req.id, "DISCOVERY_ERROR", e),
            };

            let mut handles = Vec::new();
            for app in apps {
                if let Some(ref f) = filter_slug {
                    if f != "all" && !app.manifest.slug.eq_ignore_ascii_case(f) {
                        continue;
                    }
                }
                handles.push(tokio::spawn(async move {
                    let app_id = app
                        .manifest
                        .app_id
                        .clone()
                        .unwrap_or_else(|| app.manifest.slug.clone());
                    let (prod_sha, prod_release_id, prod_dirty) =
                        if app.manifest.hosting_target == "wsh-docker-service" {
                            (None, None, false)
                        } else {
                            let is_cf = app.manifest.hosting_target == "cloudflare-pages";
                            let health_url = if is_cf {
                                let base_origin = app
                                    .manifest
                                    .cloudflare
                                    .as_ref()
                                    .map(|c| c.primary_url.trim_end_matches('/').to_string())
                                    .unwrap_or_else(|| "https://www.parakith.com".to_string());
                                let ep = app
                                    .manifest
                                    .sre
                                    .as_ref()
                                    .and_then(|s| s.health_endpoint.clone())
                                    .unwrap_or_else(|| "/api/health".to_string());
                                format!("{}{}", base_origin, ep)
                            } else {
                                format!("https://wsh.panoramadr.com{}/api/health", app.manifest.base_path)
                            };
                            let auth_mode = app
                                .manifest
                                .sre
                                .as_ref()
                                .and_then(|s| s.health_auth_mode.clone());
                            let probed = probe_app_health(
                                app_id.clone(),
                                health_url,
                                Some(3000),
                                auth_mode,
                                Some(app.workspace_path.clone()),
                            )
                            .await;
                            let prod_sha = probed
                                .health
                                .as_ref()
                                .and_then(|h| h.release.as_ref())
                                .and_then(|r| r.get("commit_sha"))
                                .and_then(|v| v.as_str())
                                .map(|s| s.to_string());
                            let prod_release_id = probed.health.as_ref().and_then(|h| {
                                h.release
                                    .as_ref()
                                    .and_then(|r| r.get("release_id"))
                                    .and_then(|v| v.as_str())
                                    .map(|s| s.to_string())
                                    .or_else(|| h.version.as_ref().map(|v| format!("v{}", v)))
                            });
                            let prod_dirty = probed
                                .health
                                .as_ref()
                                .and_then(|h| h.release.as_ref())
                                .and_then(|r| r.get("dirty"))
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false);
                            (prod_sha, prod_release_id, prod_dirty)
                        };

                    compute_app_composition(
                        app_id,
                        app.workspace_path,
                        prod_sha,
                        prod_release_id,
                        prod_dirty,
                    )
                    .await
                    .ok()
                }));
            }

            let mut reports = Vec::new();
            for h in handles {
                if let Ok(Some(rep)) = h.await {
                    reports.push(rep);
                }
            }

            let target_slug = filter_slug.as_deref().unwrap_or("all");
            emit_ui_event(
                app_handle,
                "sre://agent-action",
                json!({
                    "action": "composition",
                    "slug": target_slug,
                    "message": format!("AI Agent queried git composition ({})", target_slug),
                }),
            );

            IpcResponse::success(&req.id, json!({ "reports": reports }))
        }

        "ops.telemetry" => {
            let domain = req.params["domain"].as_str().unwrap_or("logs");
            match domain {
                "logs" => {
                    let limit = req.params["limit"].as_u64().unwrap_or(50).min(500) as usize;
                    let category = req.params["category"].as_str();
                    let res = {
                        let Ok(guard) = sre_db.lock() else {
                            return IpcResponse::err(&req.id, "DB_LOCK_ERROR", "Mutex poisoned");
                        };
                        guard.get_logs(limit, category)
                    };
                    match res {
                        Ok(entries) => {
                            let scrubbed: Vec<Value> = entries
                                .into_iter()
                                .map(|e| {
                                    json!({
                                        "id": e.id,
                                        "category": e.category,
                                        "level": e.level,
                                        "message": scrub_secrets(&e.message),
                                        "metadata": e.metadata.map(|m| scrub_secrets(&m)),
                                        "created_at": e.created_at,
                                    })
                                })
                                .collect();
                            IpcResponse::success(&req.id, json!({ "logs": scrubbed }))
                        }
                        Err(e) => IpcResponse::err(&req.id, "DB_QUERY_ERROR", e.to_string()),
                    }
                }
                "posture" => {
                    let posture = detect_network_posture(None).await;
                    let cf_version = get_cached_tunnel_version_status(sre_db);
                    IpcResponse::success(
                        &req.id,
                        json!({
                            "networkPosture": posture,
                            "cloudflaredVersion": cf_version
                        }),
                    )
                }
                "tunnel" => {
                    let force = req.params["force"].as_bool().unwrap_or(false);
                    let running_raw = req.params["runningRaw"].as_str().map(|s| s.to_string());
                    let status = check_cloudflare_tunnel_version_internal(
                        running_raw,
                        force,
                        sre_db,
                    )
                    .await;
                    IpcResponse::success(&req.id, json!(status))
                }
                "backups" => match read_backup_ledger(None).await {
                    Ok(summary) => IpcResponse::success(&req.id, json!(summary)),
                    Err(e) => IpcResponse::err(&req.id, "BACKUP_LEDGER_ERROR", e),
                },
                "ssl" => match get_ssl_fleet_status(None).await {
                    Ok(summary) => IpcResponse::success(&req.id, json!(summary)),
                    Err(e) => IpcResponse::err(&req.id, "SSL_FLEET_ERROR", e),
                },
                "smoke" => {
                    let limit = req.params["limit"].as_u64().unwrap_or(20).min(100) as usize;
                    let ws_root = resolve_suite_workspace_root(None)
                        .to_string_lossy()
                        .to_string();
                    match get_smoke_test_history(ws_root, Some(limit)).await {
                        Ok(runs) => IpcResponse::success(&req.id, json!({ "runs": runs })),
                        Err(e) => IpcResponse::err(&req.id, "SMOKE_HISTORY_ERROR", e),
                    }
                }
                "smoke_run" => {
                    let ws_root = resolve_suite_workspace_root(None)
                        .to_string_lossy()
                        .to_string();
                    let triggered_by = sanitize_smoke_trigger(req.params["triggeredBy"].as_str());
                    let target_url = sanitize_smoke_target_url(req.params["targetUrl"].as_str());
                    let force_sms = req.params["forceSms"].as_bool().unwrap_or(false);
                    let is_scheduled =
                        triggered_by == "scheduled" || triggered_by.starts_with("scheduled:");
                    match run_smoke_tests_streaming(
                        app_handle,
                        ws_root,
                        target_url,
                        Some(triggered_by.clone()),
                        force_sms,
                    )
                    .await
                    {
                        Ok(run) => {
                            if let Ok(guard) = sre_db.lock() {
                                let actor_label = if is_scheduled {
                                    "Scheduled Task"
                                } else {
                                    "Agent"
                                };
                                let _ = guard.log_action(
                                    "AGENT_IPC",
                                    if run.failed == 0 { "INFO" } else { "WARN" },
                                    &format!(
                                        "{} executed Production Smoke Suite via IPC (trigger={}): {}/{} passed ({} failed)",
                                        actor_label, triggered_by, run.passed, run.total, run.failed
                                    ),
                                    Some(&format!("caller_pid={}", attestation.pid)),
                                );
                            }
                            record_telemetry_action(
                                "ops.smoke_run",
                                None,
                                run.failed == 0,
                                Some(&format!(
                                    "Smoke tests ({}): {}/{} passed",
                                    triggered_by, run.passed, run.total
                                )),
                            );
                            IpcResponse::success(&req.id, json!(run))
                        }
                        Err(e) => {
                            record_telemetry_action(
                                "ops.smoke_run",
                                None,
                                false,
                                Some(&format!("Smoke test error: {}", e)),
                            );
                            IpcResponse::err(&req.id, "SMOKE_RUN_ERROR", e)
                        }
                    }
                }
                "opt_ins" => {
                    let should_sync = req.params["sync"].as_bool().unwrap_or(false);
                    let discovered_cf = discover_suite_apps_internal(sre_db, None)
                        .ok()
                        .and_then(|apps| {
                            apps.into_iter()
                                .find(|a| a.manifest.hosting_target == "cloudflare-pages")
                        });

                    let db_name = discovered_cf
                        .as_ref()
                        .and_then(|a| a.manifest.cloudflare.as_ref())
                        .and_then(|c| c.d1_database_name.clone())
                        .unwrap_or_else(|| "parakith-opt-ins".to_string());

                    let snap_res = if should_sync {
                        if let Some(ref cf_app) = discovered_cf {
                            sync_parakith_opt_ins_internal(
                                app_handle.as_ref(),
                                sre_db,
                                &cf_app.workspace_path,
                                &db_name,
                                false,
                            )
                            .await
                        } else {
                            read_cached_snapshot(sre_db, Some(&db_name), None)
                        }
                    } else {
                        read_cached_snapshot(sre_db, Some(&db_name), None)
                    };

                    match snap_res {
                        Ok(snap) => {
                            let recent_redacted: Vec<Value> = snap
                                .records
                                .iter()
                                .take(10)
                                .map(|r| {
                                    json!({
                                        "id": r.id,
                                        "phoneMasked": mask_phone_number(&r.phone),
                                        "consent": r.consent,
                                        "createdAt": r.created_at,
                                    })
                                })
                                .collect();
                            IpcResponse::success(
                                &req.id,
                                json!({
                                    "databaseName": snap.database_name,
                                    "totalCount": snap.total_count,
                                    "consentedCount": snap.consented_count,
                                    "declinedCount": snap.declined_count,
                                    "last7dCount": snap.last_7d_count,
                                    "maxId": snap.max_id,
                                    "unreadCount": snap.unread_count,
                                    "lastSyncedAt": snap.last_synced_at,
                                    "recentEvents": recent_redacted,
                                }),
                            )
                        }
                        Err(e) => IpcResponse::err(&req.id, "OPT_INS_TELEMETRY_ERROR", e),
                    }
                }
                "security" => {
                    let Ok(guard) = sre_db.lock() else {
                        return IpcResponse::err(&req.id, "DB_LOCK_ERROR", "Mutex poisoned");
                    };
                    let prefs = crate::commands::threat_intel_ops::load_threat_preferences(&guard);
                    let runs = guard.list_threat_audit_runs(5).unwrap_or_default();
                    let latest_findings = runs
                        .first()
                        .and_then(|r| guard.list_threat_findings_for_run(&r.id).ok())
                        .unwrap_or_default();
                    let actors = guard.list_threat_actors(Some("ACTIVE")).unwrap_or_default();
                    let lan_count = guard.count_lan_clients().unwrap_or(0);
                    let since_24h = (chrono::Utc::now() - chrono::Duration::hours(24)).to_rfc3339();
                    let carbon_used = guard.count_carbon_escalations_since(&since_24h).unwrap_or(0);
                    let latest_run_json = runs.first().map(|r| {
                        json!({
                            "id": r.id,
                            "startedAt": r.started_at,
                            "completedAt": r.completed_at,
                            "windowHours": r.window_hours,
                            "triggerSource": r.trigger_source,
                            "status": r.status,
                            "overallSeverity": r.overall_severity,
                            "intrusionVerdict": r.intrusion_verdict,
                            "tier1Model": r.tier1_model,
                            "tier2Model": r.tier2_model,
                            "escalatedToTier2": r.escalated_to_tier2,
                            "collectorStatuses": r.collector_statuses_json.as_deref().and_then(|s| serde_json::from_str::<Value>(s).ok()),
                            "errorMessage": r.error_message.as_deref().map(scrub_secrets),
                        })
                    });
                    IpcResponse::success(
                        &req.id,
                        json!({
                            "latestRun": latest_run_json,
                            "latestFindingsCount": latest_findings.len(),
                            "recentRunsCount": runs.len(),
                            "activeActorsCount": actors.len(),
                            "topActiveActors": actors.into_iter().take(15).collect::<Vec<_>>(),
                            "lanClientsCount": lan_count,
                            "carbonUsedLast24h": carbon_used,
                            "dailyCarbonCap": prefs.daily_carbon_cap,
                        }),
                    )
                }
                other => IpcResponse::err(
                    &req.id,
                    "UNKNOWN_TELEMETRY_DOMAIN",
                    format!("Unsupported telemetry domain '{}'", other),
                ),
            }
        }

        // ====================================================================
        // Phase 4: Strictly Read-Only Otto AI SRE Observability & Handoff IPC
        // (Zero write, L3 approval, or policy-mutation endpoints permitted!)
        // ====================================================================
        "agent.status" => {
            let lifecycle = otto_runtime.snapshot();
            let suricata_budget = otto_runtime.ssh_budget.snapshot();
            let guard = match sre_db.lock() {
                Ok(g) => g,
                Err(_) => return IpcResponse::err(&req.id, "DB_LOCK_ERROR", "SQLite mutex poisoned"),
            };
            let agent_state = guard.get_otto_state().ok();
            let pending_approvals = guard.count_pending_otto_approvals().unwrap_or(0);
            let active_soaks = guard.count_active_otto_soaks().unwrap_or(0);
            let open_handoffs = guard.count_open_otto_handoff_packets().unwrap_or(0);
            let verified_patches = guard.list_verified_patch_counts_by_app().unwrap_or_default();
            let guardrails = guard.get_otto_workstation_guardrails();
            let open_radar = guard
                .list_otto_upgrade_radar_items(200)
                .map(|items| items.into_iter().filter(|i| i.status == "OPEN").count())
                .unwrap_or(0);
            drop(guard);

            record_telemetry_action(
                "agent.status",
                None,
                true,
                Some(&format!(
                    "state={:?}, pendingL3={}, openHandoffs={}",
                    lifecycle.state, pending_approvals, open_handoffs
                )),
            );

            IpcResponse::success(
                &req.id,
                json!({
                    "readOnly": true,
                    "lifecycle": lifecycle,
                    "agentState": agent_state,
                    "pendingApprovalsCount": pending_approvals,
                    "activeSoaksCount": active_soaks,
                    "openHandoffsCount": open_handoffs,
                    "openUpgradeRadarCount": open_radar,
                    "verifiedPatchCountsByApp": verified_patches,
                    "suricataBudget": suricata_budget,
                    "workstationGuardrails": guardrails
                }),
            )
        }

        "agent.handoffs" => {
            let status_filter = req
                .params
                .get("status")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let category_filter = req
                .params
                .get("category")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let slug_filter = req
                .params
                .get("appSlug")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let limit = req
                .params
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(20)
                .clamp(1, 50) as usize;

            let guard = match sre_db.lock() {
                Ok(g) => g,
                Err(_) => return IpcResponse::err(&req.id, "DB_LOCK_ERROR", "SQLite mutex poisoned"),
            };
            let packets = guard
                .list_otto_handoff_packets_filtered(status_filter, category_filter, slug_filter, limit)
                .unwrap_or_default();
            let open_count = guard.count_open_otto_handoff_packets().unwrap_or(0);
            drop(guard);

            // Double-scrub every field at IPC egress boundary
            let scrubbed_packets: Vec<Value> = packets
                .into_iter()
                .map(|p| {
                    json!({
                        "id": p.id,
                        "proposalId": p.proposal_id,
                        "traceRunId": p.trace_run_id,
                        "appSlug": p.app_slug,
                        "category": p.category,
                        "summary": scrub_secrets(&p.summary),
                        "logsScrubbed": scrub_secrets(&p.logs_scrubbed),
                        "diffPatch": p.diff_patch.as_deref().map(scrub_secrets),
                        "status": p.status,
                        "createdAt": p.created_at
                    })
                })
                .collect();

            record_telemetry_action(
                "agent.handoffs",
                slug_filter,
                true,
                Some(&format!("returned {} packet(s)", scrubbed_packets.len())),
            );

            IpcResponse::success(
                &req.id,
                json!({
                    "readOnly": true,
                    "openCount": open_count,
                    "count": scrubbed_packets.len(),
                    "handoffs": scrubbed_packets
                }),
            )
        }

        "agent.traces" => {
            let trace_run_id = req
                .params
                .get("traceRunId")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let domain_filter = req
                .params
                .get("domain")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let only_failures = req
                .params
                .get("onlyFailures")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let limit = req
                .params
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(15)
                .clamp(1, 50) as usize;

            let guard = match sre_db.lock() {
                Ok(g) => g,
                Err(_) => return IpcResponse::err(&req.id, "DB_LOCK_ERROR", "SQLite mutex poisoned"),
            };

            if let Some(tid) = trace_run_id {
                let detail_opt = guard.get_otto_trace_detail(tid).unwrap_or(None);
                drop(guard);
                let Some(detail) = detail_opt else {
                    return IpcResponse::err(
                        &req.id,
                        "TRACE_NOT_FOUND",
                        format!("Trace run '{}' not found", tid),
                    );
                };

                let scrubbed_steps: Vec<Value> = detail
                    .steps
                    .into_iter()
                    .map(|s| {
                        json!({
                            "id": s.id,
                            "stepIndex": s.step_index,
                            "stepType": s.step_type,
                            "title": scrub_secrets(&s.title),
                            "status": s.status,
                            "durationMs": s.duration_ms,
                            "thinkingSummaryMd": s.thinking_summary_md.as_deref().map(scrub_secrets),
                            "structuredPayloadJson": s.structured_payload_json.as_deref().map(scrub_secrets),
                            "createdAt": s.created_at
                        })
                    })
                    .collect();

                record_telemetry_action("agent.traces", detail.run.asset_slug.as_deref(), true, Some(tid));

                return IpcResponse::success(
                    &req.id,
                    json!({
                        "readOnly": true,
                        "mode": "detail",
                        "run": {
                            "id": detail.run.id,
                            "triggerKind": detail.run.trigger_kind,
                            "domain": detail.run.domain,
                            "assetSlug": detail.run.asset_slug,
                            "finalState": detail.run.final_state,
                            "modelUsed": detail.run.model_used,
                            "thinkingLevel": detail.run.thinking_level,
                            "inputTokens": detail.run.input_tokens,
                            "outputTokens": detail.run.output_tokens,
                            "thoughtTokens": detail.run.thought_tokens,
                            "durationMs": detail.run.duration_ms,
                            "outcomeSummary": scrub_secrets(&detail.run.outcome_summary),
                            "errorText": detail.run.error_text.as_deref().map(scrub_secrets),
                            "startedAt": detail.run.started_at,
                            "completedAt": detail.run.completed_at
                        },
                        "steps": scrubbed_steps
                    }),
                );
            }

            let runs = guard.list_otto_trace_runs(limit * 3).unwrap_or_default();
            drop(guard);

            let filtered: Vec<Value> = runs
                .into_iter()
                .filter(|r| {
                    if let Some(df) = domain_filter {
                        if !r.domain.eq_ignore_ascii_case(df) {
                            return false;
                        }
                    }
                    if !only_failures {
                        return true;
                    }
                    matches!(r.final_state.as_str(), "FAILED" | "BLOCKED" | "ERROR")
                        || r.error_text.is_some()
                })
                .take(limit)
                .map(|r| {
                    json!({
                        "id": r.id,
                        "triggerKind": r.trigger_kind,
                        "domain": r.domain,
                        "assetSlug": r.asset_slug,
                        "finalState": r.final_state,
                        "modelUsed": r.model_used,
                        "thinkingLevel": r.thinking_level,
                        "inputTokens": r.input_tokens,
                        "outputTokens": r.output_tokens,
                        "thoughtTokens": r.thought_tokens,
                        "durationMs": r.duration_ms,
                        "outcomeSummary": scrub_secrets(&r.outcome_summary),
                        "errorText": r.error_text.as_deref().map(scrub_secrets),
                        "startedAt": r.started_at,
                        "completedAt": r.completed_at
                    })
                })
                .collect();

            record_telemetry_action(
                "agent.traces",
                None,
                true,
                Some(&format!("returned {} trace run(s)", filtered.len())),
            );

            IpcResponse::success(
                &req.id,
                json!({
                    "readOnly": true,
                    "mode": "list",
                    "count": filtered.len(),
                    "traces": filtered
                }),
            )
        }

        other => IpcResponse::err(
            &req.id,
            "UNKNOWN_ACTION",
            format!("Unsupported IPC action '{}'", other),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_classify_exe_channel() {
        assert_eq!(
            classify_exe_channel(
                r"C:\Users\rodrigo\Documents\AG Projects\PanoramaSRE\src-tauri\target\debug\panorama-sre.exe"
            ),
            "dev"
        );
        assert_eq!(
            classify_exe_channel(
                r"C:\Users\rodrigo\AppData\Local\PanoramaSRE\panorama-sre.exe"
            ),
            "installed"
        );
        assert_eq!(
            classify_exe_channel(r"C:\Program Files\PanoramaSRE\panorama-sre.exe"),
            "installed"
        );
    }

    #[tokio::test]
    async fn test_process_ipc_message_hmac_and_ping_roundtrip() {
        let secret = ipc_security::generate_256bit_secret_hex();
        let lease = SreInstanceLease {
            instance_id: "sre-test-1".to_string(),
            pid: std::process::id(),
            pipe_name: r"\\.\pipe\panoramasre-ctl-test".to_string(),
            version: "1.3.1".to_string(),
            channel: "dev".to_string(),
            exe_path: "panorama-sre.exe".to_string(),
            workspace_root: ".".to_string(),
            started_at: "2026-11-11T00:00:00Z".to_string(),
            hmac_secret: secret.clone(),
        };

        let ds = Arc::new(DevSupervisor::new());
        let db = Arc::new(Mutex::new(SreDatabase::new(":memory:").unwrap()));
        let otto_rt = Arc::new(OttoRuntimeController::new());
        let rg = Arc::new(ReplayGuard::new());
        let attestation = CallerAttestation {
            pid: std::process::id(),
            exe_path: "node.exe".to_string(),
            exe_name: "node.exe".to_string(),
            lineage_chain: vec!["node.exe:1".to_string()],
        };

        let now = chrono::Utc::now().timestamp();
        let nonce = "test-nonce-abcdef12";
        let action = "instances.ping";
        let params = json!({});
        let sig = ipc_security::compute_request_hmac(&secret, now, nonce, action, &params);

        let req_str = serde_json::to_string(&IpcRequest {
            id: "req-1".to_string(),
            ts: now,
            nonce: nonce.to_string(),
            action: action.to_string(),
            params: params.clone(),
            sig: sig.clone(),
        })
        .unwrap();

        let resp = process_ipc_message(
            &req_str,
            &attestation,
            &None,
            &lease,
            &ds,
            &db,
            &otto_rt,
            &rg,
        )
        .await;
        assert!(resp.ok);
        assert_eq!(resp.data.unwrap()["instanceId"], "sre-test-1");

        // Replaying the exact same request must be rejected by ReplayGuard
        let replay_resp = process_ipc_message(
            &req_str,
            &attestation,
            &None,
            &lease,
            &ds,
            &db,
            &otto_rt,
            &rg,
        )
        .await;
        assert!(!replay_resp.ok);
        assert_eq!(replay_resp.error.unwrap().code, "AUTH_REPLAY_OR_SKEW");
    }

    #[tokio::test]
    async fn test_readonly_agent_ipc_actions_scrub_and_reject_mutations() {
        let secret = ipc_security::generate_256bit_secret_hex();
        let lease = SreInstanceLease {
            instance_id: "sre-test-agent".to_string(),
            pid: std::process::id(),
            pipe_name: r"\\.\pipe\panoramasre-ctl-agent-test".to_string(),
            version: "1.10.23".to_string(),
            channel: "dev".to_string(),
            exe_path: "panorama-sre.exe".to_string(),
            workspace_root: ".".to_string(),
            started_at: "2026-11-28T00:00:00Z".to_string(),
            hmac_secret: secret.clone(),
        };

        let ds = Arc::new(DevSupervisor::new());
        let db = Arc::new(Mutex::new(SreDatabase::new(":memory:").unwrap()));
        let otto_rt = Arc::new(OttoRuntimeController::new());
        let rg = Arc::new(ReplayGuard::new());
        let attestation = CallerAttestation {
            pid: std::process::id(),
            exe_path: "node.exe".to_string(),
            exe_name: "node.exe".to_string(),
            lineage_chain: vec!["node.exe:1".to_string()],
        };

        // Seed a trace + handoff packet containing secrets to verify double-scrubbing over IPC
        let trace_id = {
            let g = db.lock().unwrap();
            let tid = g
                .create_otto_trace_run("UPGRADE", "UPGRADE", Some("spendy"), Some("gemini-4-neon"), Some("high"))
                .unwrap();
            g.append_otto_trace_step(
                &tid,
                0,
                "EXECUTE",
                "Failed staging with token GEMINI_API_KEY=AIzaSyFakeSecret12345678901234567890",
                "ERROR",
                120,
                Some("Thought checked X-Panorama-Service-Key: verysecretvalue"),
                Some("{\"ok\":false}"),
            )
            .unwrap();
            g.complete_otto_trace_run(&tid, "FAILED", Some("gemini-4-neon"), Some("high"), 100, 50, 25, 120, "Stage failed", Some("tsc error")).unwrap();
            g.insert_otto_handoff_packet(&OttoHandoffPacketRow {
                id: "handoff-ipc-1".to_string(),
                proposal_id: None,
                trace_run_id: Some(tid.clone()),
                app_slug: "spendy".to_string(),
                category: "FAILED_UPGRADE".to_string(),
                summary: "Worktree tsc failure".to_string(),
                logs_scrubbed: "Bearer eyJhbGciOiJIUzI1NiJ9.secretpayload.sig failed".to_string(),
                diff_patch: Some("+ zod@3.23.8".to_string()),
                status: "OPEN".to_string(),
                created_at: chrono::Utc::now().to_rfc3339(),
            })
            .unwrap();
            tid
        };

        let now = chrono::Utc::now().timestamp();
        let sign_req = |id: &str, nonce: &str, action: &str, params: Value| -> String {
            let sig = ipc_security::compute_request_hmac(&secret, now, nonce, action, &params);
            serde_json::to_string(&IpcRequest {
                id: id.to_string(),
                ts: now,
                nonce: nonce.to_string(),
                action: action.to_string(),
                params,
                sig,
            })
            .unwrap()
        };

        // 1. agent.status
        let st_resp = process_ipc_message(
            &sign_req("r1", "nonce-agent-status-1", "agent.status", json!({})),
            &attestation,
            &None,
            &lease,
            &ds,
            &db,
            &otto_rt,
            &rg,
        )
        .await;
        assert!(st_resp.ok);
        let st_data = st_resp.data.unwrap();
        assert_eq!(st_data["readOnly"], true);
        assert_eq!(st_data["openHandoffsCount"], 1);

        // 2. agent.handoffs
        let hf_resp = process_ipc_message(
            &sign_req(
                "r2",
                "nonce-agent-handoffs-1",
                "agent.handoffs",
                json!({ "status": "OPEN", "appSlug": "spendy" }),
            ),
            &attestation,
            &None,
            &lease,
            &ds,
            &db,
            &otto_rt,
            &rg,
        )
        .await;
        assert!(hf_resp.ok);
        let hf_data = hf_resp.data.unwrap();
        assert_eq!(hf_data["count"], 1);
        let hf_str = hf_data.to_string();
        assert!(!hf_str.contains("eyJhbGci"));

        // 3. agent.traces detail
        let tr_resp = process_ipc_message(
            &sign_req(
                "r3",
                "nonce-agent-traces-1",
                "agent.traces",
                json!({ "traceRunId": trace_id }),
            ),
            &attestation,
            &None,
            &lease,
            &ds,
            &db,
            &otto_rt,
            &rg,
        )
        .await;
        assert!(tr_resp.ok);
        let tr_str = tr_resp.data.unwrap().to_string();
        assert!(!tr_str.contains("AIzaSyFakeSecret"));
        assert!(!tr_str.contains("verysecretvalue"));

        // 4. Write/approval mutation attempts over IPC MUST be rejected!
        let mut_resp = process_ipc_message(
            &sign_req("r4", "nonce-agent-mutate-1", "agent.approve_proposal", json!({ "id": "p1" })),
            &attestation,
            &None,
            &lease,
            &ds,
            &db,
            &otto_rt,
            &rg,
        )
        .await;
        assert!(!mut_resp.ok);
        assert_eq!(mut_resp.error.unwrap().code, "UNKNOWN_ACTION");
    }
}
