use chrono::{TimeZone, Timelike};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const DEFAULT_WORKSPACE_ROOT: &str = "C:\\Users\\rodrigo\\Documents\\AG Projects";
const DEFAULT_BACKUPS_ROOT: &str = "D:\\Google\\My Drive\\HomeApplicationData\\DatabaseBackups";
pub const BACKUP_SCHEDULED_TASK_NAME: &str = "PanoramaAppsBackupManager";
pub const DEFAULT_BACKUP_SCHEDULE_HOUR: u32 = 2;
pub const DEFAULT_BACKUP_SCHEDULE_MINUTE: u32 = 0;
pub const BACKUP_SCHEDULE_GRACE_MINUTES: u32 = 20;
const SCHEDULE_CACHE_TTL_SECS: u64 = 300;

fn default_scheduled_time_local() -> String {
    format!(
        "{:02}:{:02}",
        DEFAULT_BACKUP_SCHEDULE_HOUR, DEFAULT_BACKUP_SCHEDULE_MINUTE
    )
}

fn default_schedule_enabled() -> bool {
    true
}

fn default_schedule_source() -> String {
    "default_fallback".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupScheduleConfig {
    pub hour: u32,
    pub minute: u32,
    pub enabled: bool,
    pub source: String,
}

impl BackupScheduleConfig {
    pub fn default_fallback() -> Self {
        Self {
            hour: DEFAULT_BACKUP_SCHEDULE_HOUR,
            minute: DEFAULT_BACKUP_SCHEDULE_MINUTE,
            enabled: true,
            source: "default_fallback".to_string(),
        }
    }

    pub fn from_hhmm(hhmm: &str, enabled: bool, source: &str) -> Self {
        let mut parts = hhmm.trim().split(':');
        if let (Some(h_str), Some(m_str)) = (parts.next(), parts.next()) {
            if let (Ok(h), Ok(m)) = (h_str.parse::<u32>(), m_str.parse::<u32>()) {
                if h < 24 && m < 60 {
                    return Self {
                        hour: h,
                        minute: m,
                        enabled,
                        source: if source.trim().is_empty() {
                            "default_fallback".to_string()
                        } else {
                            source.to_string()
                        },
                    };
                }
            }
        }
        Self {
            hour: DEFAULT_BACKUP_SCHEDULE_HOUR,
            minute: DEFAULT_BACKUP_SCHEDULE_MINUTE,
            enabled,
            source: if source.trim().is_empty() {
                "default_fallback".to_string()
            } else {
                source.to_string()
            },
        }
    }

    pub fn format_hhmm(&self) -> String {
        format!("{:02}:{:02}", self.hour, self.minute)
    }

    pub fn format_12h(&self) -> String {
        let (hour12, suffix) = match self.hour {
            0 => (12, "AM"),
            1..=11 => (self.hour, "AM"),
            12 => (12, "PM"),
            _ => (self.hour - 12, "PM"),
        };
        format!("{:02}:{:02} {}", hour12, self.minute, suffix)
    }

    /// Returns true once `now_local` has reached `scheduled_time + BACKUP_SCHEDULE_GRACE_MINUTES`
    /// (clamped to 23:59 so late-night schedules never wrap past midnight).
    /// Returns false when the scheduled task is explicitly disabled.
    pub fn is_schedule_passed_with_grace(&self, now_local: chrono::DateTime<chrono::Local>) -> bool {
        if !self.enabled {
            return false;
        }
        let now_mins = now_local.hour() * 60 + now_local.minute();
        let cutoff_mins = (self.hour * 60 + self.minute + BACKUP_SCHEDULE_GRACE_MINUTES)
            .min(23 * 60 + 59);
        now_mins >= cutoff_mins
    }
}

fn decode_xml_bytes(raw: &[u8]) -> String {
    if raw.len() >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
        let u16s: Vec<u16> = raw[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&u16s);
    }
    if raw.len() >= 2 && raw[0] == 0xFE && raw[1] == 0xFF {
        let u16s: Vec<u16> = raw[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&u16s);
    }
    if raw.len() >= 4 && raw.len() % 2 == 0 && raw[1] == 0 && raw[3] == 0 {
        let u16s: Vec<u16> = raw
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&u16s);
    }
    String::from_utf8_lossy(raw)
        .trim_start_matches('\u{feff}')
        .to_string()
}

fn extract_xml_tag_body<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open_pat = format!("<{}", tag);
    let close_pat = format!("</{}>", tag);
    let lower = xml.to_ascii_lowercase();
    let start_idx = lower.find(&open_pat.to_ascii_lowercase())?;
    let after_open = &xml[start_idx + open_pat.len()..];
    let gt_offset = after_open.find('>')?;
    let body_start = start_idx + open_pat.len() + gt_offset + 1;
    let body_tail_lower = &lower[body_start..];
    let end_offset = body_tail_lower.find(&close_pat.to_ascii_lowercase())?;
    Some(&xml[body_start..body_start + end_offset])
}

fn parse_start_boundary_hhmm(boundary: &str) -> Option<(u32, u32)> {
    let trimmed = boundary.trim();
    let t_idx = trimmed.find('T').or_else(|| trimmed.find('t'))?;
    let time_part = &trimmed[t_idx + 1..];
    if time_part.len() < 5 || !time_part.as_bytes()[2].eq(&b':') {
        return None;
    }
    let hour = time_part[0..2].parse::<u32>().ok()?;
    let minute = time_part[3..5].parse::<u32>().ok()?;
    if hour < 24 && minute < 60 {
        Some((hour, minute))
    } else {
        None
    }
}

/// Parses Windows Task Scheduler XML (UTF-16LE or UTF-8) for `\PanoramaAppsBackupManager`
/// and extracts its daily `<CalendarTrigger>` wall-clock `HH:MM` and enabled state.
pub fn parse_scheduled_task_xml(raw: &[u8]) -> Option<BackupScheduleConfig> {
    let xml = decode_xml_bytes(raw);
    if !xml.to_ascii_lowercase().contains("<task") {
        return None;
    }

    let task_enabled = extract_xml_tag_body(&xml, "Settings")
        .and_then(|s| extract_xml_tag_body(s, "Enabled"))
        .map(|v| !v.trim().eq_ignore_ascii_case("false"))
        .unwrap_or(true);

    let lower = xml.to_ascii_lowercase();
    let mut cursor = 0usize;
    let mut earliest_enabled: Option<(u32, u32)> = None;
    let mut earliest_any: Option<(u32, u32)> = None;

    while let Some(rel_start) = lower[cursor..].find("<calendartrigger") {
        let block_start = cursor + rel_start;
        let Some(gt_rel) = xml[block_start..].find('>') else {
            break;
        };
        let body_start = block_start + gt_rel + 1;
        let Some(end_rel) = lower[body_start..].find("</calendartrigger>") else {
            break;
        };
        let block = &xml[body_start..body_start + end_rel];
        cursor = body_start + end_rel + "</calendartrigger>".len();

        let trigger_enabled = extract_xml_tag_body(block, "Enabled")
            .map(|v| !v.trim().eq_ignore_ascii_case("false"))
            .unwrap_or(true);

        if let Some(boundary) = extract_xml_tag_body(block, "StartBoundary") {
            if let Some((h, m)) = parse_start_boundary_hhmm(boundary) {
                earliest_any = Some(match earliest_any {
                    Some(prev) if prev <= (h, m) => prev,
                    _ => (h, m),
                });
                if trigger_enabled {
                    earliest_enabled = Some(match earliest_enabled {
                        Some(prev) if prev <= (h, m) => prev,
                        _ => (h, m),
                    });
                }
            }
        }
    }

    if let Some((hour, minute)) = earliest_enabled {
        return Some(BackupScheduleConfig {
            hour,
            minute,
            enabled: task_enabled,
            source: "windows_task_scheduler".to_string(),
        });
    }
    if let Some((hour, minute)) = earliest_any {
        return Some(BackupScheduleConfig {
            hour,
            minute,
            enabled: false,
            source: "windows_task_scheduler".to_string(),
        });
    }
    if !task_enabled {
        return Some(BackupScheduleConfig {
            hour: DEFAULT_BACKUP_SCHEDULE_HOUR,
            minute: DEFAULT_BACKUP_SCHEDULE_MINUTE,
            enabled: false,
            source: "windows_task_scheduler".to_string(),
        });
    }
    None
}

#[cfg(windows)]
fn query_windows_backup_schedule_live() -> Option<BackupScheduleConfig> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;

    let mut cmd = Command::new("schtasks.exe");
    cmd.args(["/Query", "/TN", BACKUP_SCHEDULED_TASK_NAME, "/XML"])
        .creation_flags(CREATE_NO_WINDOW);

    if let Ok(output) = cmd.output() {
        if output.status.success() {
            if let Some(cfg) = parse_scheduled_task_xml(&output.stdout) {
                return Some(cfg);
            }
        }
    }

    let task_file = Path::new("C:\\Windows\\System32\\Tasks").join(BACKUP_SCHEDULED_TASK_NAME);
    if let Ok(bytes) = fs::read(&task_file) {
        if let Some(cfg) = parse_scheduled_task_xml(&bytes) {
            return Some(cfg);
        }
    }

    None
}

/// Resolves the live nightly GFS backup schedule from Windows Task Scheduler
/// (`\PanoramaAppsBackupManager`), cached for 5 minutes so schedule updates take
/// effect automatically without restarting PanoramaSRE.
pub fn resolve_system_backup_schedule() -> BackupScheduleConfig {
    static SCHEDULE_CACHE: OnceLock<Mutex<Option<(Instant, BackupScheduleConfig)>>> =
        OnceLock::new();
    let cache = SCHEDULE_CACHE.get_or_init(|| Mutex::new(None));

    if let Ok(guard) = cache.lock() {
        if let Some((fetched_at, ref cfg)) = *guard {
            if fetched_at.elapsed() < Duration::from_secs(SCHEDULE_CACHE_TTL_SECS) {
                return cfg.clone();
            }
        }
    }

    #[cfg(windows)]
    let resolved =
        query_windows_backup_schedule_live().unwrap_or_else(BackupScheduleConfig::default_fallback);

    #[cfg(not(windows))]
    let resolved = BackupScheduleConfig::default_fallback();

    if let Ok(mut guard) = cache.lock() {
        *guard = Some((Instant::now(), resolved.clone()));
    }
    resolved
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppBackupDetail {
    pub app_name: String,
    pub status: String,
    pub file: Option<String>,
    pub size_bytes: Option<u64>,
    pub duration_seconds: Option<f64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupRecord {
    pub timestamp: String,
    pub status: String, // "Success" | "Failed"
    pub run_type: Option<String>,
    pub total_apps: u32,
    pub total_size_bytes: Option<u64>,
    pub destination: String,
    pub app_details: Vec<AppBackupDetail>,
    pub pruned_files: HashMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DayBackupStatus {
    pub date: String,       // YYYY-MM-DD
    pub day_label: String,  // "Mon", "Tue", etc.
    pub status: String,     // "Success" | "Failed" | "NoRun"
    pub run_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupLedgerSummary {
    pub history_file_exists: bool,
    pub ledger_source_path: String,
    pub total_runs: usize,
    pub successful_runs: usize,
    pub failed_runs: usize,
    pub runs_7d: usize,
    pub successful_runs_7d: usize,
    pub failed_runs_7d: usize,
    pub daily_pips_7d: Vec<DayBackupStatus>,
    pub total_pruned_count: usize,
    pub pruned_per_app: HashMap<String, usize>,
    pub last_run_timestamp: Option<String>,
    pub last_run_status: Option<String>,
    pub latest_app_details: Vec<AppBackupDetail>,
    pub recent_records: Vec<BackupRecord>,
    #[serde(default = "default_scheduled_time_local")]
    pub scheduled_time_local: String,
    #[serde(default = "default_schedule_enabled")]
    pub schedule_enabled: bool,
    #[serde(default = "default_schedule_source")]
    pub schedule_source: String,
}

fn is_safe_app_segment(app_name: &str) -> bool {
    !app_name.is_empty()
        && !app_name.contains("..")
        && !app_name.contains('/')
        && !app_name.contains('\\')
}

#[cfg(windows)]
fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if pid == std::process::id() {
        return true;
    }

    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const STILL_ACTIVE: u32 = 259;

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(
            dw_desired_access: u32,
            b_inherit_handle: i32,
            dw_process_id: u32,
        ) -> *mut core::ffi::c_void;
        fn GetExitCodeProcess(h_process: *mut core::ffi::c_void, lp_exit_code: *mut u32) -> i32;
        fn CloseHandle(h_object: *mut core::ffi::c_void) -> i32;
    }

    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return false;
        }
        let mut exit_code: u32 = 0;
        let ok = GetExitCodeProcess(handle, &mut exit_code);
        CloseHandle(handle);
        ok != 0 && exit_code == STILL_ACTIVE
    }
}

#[cfg(not(windows))]
fn is_pid_alive(pid: u32) -> bool {
    pid == std::process::id()
}

fn resolve_app_backup_dir(
    app_name: &str,
    workspace_root: &Path,
    backups_root: &Path,
) -> Option<PathBuf> {
    if !is_safe_app_segment(app_name) {
        return None;
    }

    let env_deploy = workspace_root.join(app_name).join(".env.deploy");
    if env_deploy.exists() {
        if let Ok(content) = fs::read_to_string(&env_deploy) {
            for line in content.lines() {
                if let Some(rest) = line.trim().strip_prefix("LOCAL_BACKUP_DIR=") {
                    let candidate_str = rest.trim().trim_matches('"').trim_matches('\'');
                    if !candidate_str.is_empty() {
                        let candidate = PathBuf::from(candidate_str);
                        if candidate.exists() {
                            return Some(candidate);
                        }
                    }
                }
            }
        }
    }

    let fallback = backups_root.join(app_name);
    if fallback.exists() {
        Some(fallback)
    } else {
        None
    }
}

fn parse_archive_utc_timestamp(path: &Path) -> Option<chrono::DateTime<chrono::Utc>> {
    if let Some(file_name) = path.file_name().and_then(|n| n.to_str()) {
        if let Some(stem) = file_name.strip_suffix(".tar.gz") {
            let parts: Vec<&str> = stem.split('_').collect();
            if parts.len() >= 4 && parts[0] == "db-backup" {
                let naive_str = format!("{} {}", parts[2], parts[3].replace('-', ":"));
                if let Ok(naive_dt) =
                    chrono::NaiveDateTime::parse_from_str(&naive_str, "%Y-%m-%d %H:%M:%S")
                {
                    if let Some(local_dt) = chrono::Local.from_local_datetime(&naive_dt).earliest()
                    {
                        return Some(local_dt.with_timezone(&chrono::Utc));
                    }
                }
            }
        }
    }

    fs::metadata(path)
        .ok()?
        .modified()
        .ok()
        .map(chrono::DateTime::<chrono::Utc>::from)
}

fn is_valid_gzip_archive(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() || meta.len() < 2 {
        return false;
    }
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 2];
    file.read_exact(&mut magic).is_ok() && magic == [0x1f, 0x8b]
}

fn find_newer_manual_snapshot(
    app_name: &str,
    since_utc: chrono::DateTime<chrono::Utc>,
    known_file: Option<&str>,
    workspace_root: &Path,
    backups_root: &Path,
) -> Option<(String, u64, chrono::DateTime<chrono::Utc>)> {
    let backup_dir = resolve_app_backup_dir(app_name, workspace_root, backups_root)?;
    let entries = fs::read_dir(&backup_dir).ok()?;
    let mut best: Option<(String, u64, chrono::DateTime<chrono::Utc>)> = None;

    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !file_name.starts_with("db-backup_") || !file_name.ends_with(".tar.gz") {
            continue;
        }
        if let Some(known) = known_file {
            if file_name.eq_ignore_ascii_case(known.trim()) {
                continue;
            }
        }
        if !is_valid_gzip_archive(&path) {
            continue;
        }
        let Some(archive_utc) = parse_archive_utc_timestamp(&path) else {
            continue;
        };
        if archive_utc <= since_utc {
            continue;
        }
        let size_bytes = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        let replace = match &best {
            None => true,
            Some((prev_name, _, prev_utc)) => {
                (archive_utc, file_name) > (*prev_utc, prev_name.as_str())
            }
        };
        if replace {
            best = Some((file_name.to_string(), size_bytes, archive_utc));
        }
    }

    best
}

fn parse_record_utc(ts: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    chrono::DateTime::parse_from_rfc3339(ts)
        .ok()
        .map(|dt| dt.with_timezone(&chrono::Utc))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GfsBackupActionableReason {
    Failed { failed_apps: Vec<String> },
    MissedToday { date: String },
}

/// Evaluates whether the daily GFS backup requires remediation or autonomous execution.
/// Never triggers while `BackupManager.ps1` is already running (`in_flight == true`),
/// never backfills historical missed days when today's snapshot is already `Success`,
/// and never declares `MissedToday` before the system scheduled backup time + 20m grace
/// (or when the scheduled task is disabled). Real `Failed` runs remain immediate.
pub fn evaluate_gfs_backup_actionable_state(
    ledger: &BackupLedgerSummary,
    in_flight: bool,
) -> Option<GfsBackupActionableReason> {
    evaluate_gfs_backup_actionable_state_at(ledger, in_flight, chrono::Local::now())
}

pub fn evaluate_gfs_backup_actionable_state_at(
    ledger: &BackupLedgerSummary,
    in_flight: bool,
    now_local: chrono::DateTime<chrono::Local>,
) -> Option<GfsBackupActionableReason> {
    if in_flight {
        return None;
    }
    if ledger
        .last_run_status
        .as_deref()
        .map(|s| s.trim().eq_ignore_ascii_case("failed"))
        .unwrap_or(false)
    {
        let failed_apps: Vec<String> = ledger
            .latest_app_details
            .iter()
            .filter(|a| a.status.trim().eq_ignore_ascii_case("failed"))
            .map(|a| a.app_name.clone())
            .collect();
        return Some(GfsBackupActionableReason::Failed { failed_apps });
    }
    if !ledger.schedule_enabled {
        return None;
    }
    let schedule = BackupScheduleConfig::from_hhmm(
        &ledger.scheduled_time_local,
        ledger.schedule_enabled,
        &ledger.schedule_source,
    );
    if !schedule.is_schedule_passed_with_grace(now_local) {
        return None;
    }
    if let Some(today_pip) = ledger.daily_pips_7d.last() {
        if !today_pip.status.trim().eq_ignore_ascii_case("success") {
            return Some(GfsBackupActionableReason::MissedToday {
                date: today_pip.date.clone(),
            });
        }
    }
    None
}

pub fn resolve_default_history_path() -> Option<String> {
    let candidate_paths = [
        "C:\\Users\\rodrigo\\Documents\\AG Projects\\PanoramaDrSuite\\tools\\backup-manager\\backup_history.json",
        "D:\\Google\\My Drive\\HomeApplicationData\\DatabaseBackups\\backup_history.json",
    ];
    candidate_paths
        .iter()
        .find(|p| Path::new(p).exists())
        .map(|p| (*p).to_string())
}

pub fn read_backup_ledger_sync_default() -> Option<(BackupLedgerSummary, bool)> {
    let path_str = resolve_default_history_path()?;
    read_backup_ledger_with_in_flight_from_paths(
        Path::new(&path_str),
        Path::new(DEFAULT_WORKSPACE_ROOT),
        Path::new(DEFAULT_BACKUPS_ROOT),
        chrono::Local::now(),
    )
    .ok()
}

#[tauri::command]
pub async fn read_backup_ledger(custom_path: Option<String>) -> Result<BackupLedgerSummary, String> {
    tokio::task::spawn_blocking(move || {
        let resolved_path = if let Some(p) = custom_path {
            if Path::new(&p).exists() {
                Some(p)
            } else {
                None
            }
        } else {
            resolve_default_history_path()
        };

        let path_str = match resolved_path {
            Some(p) => p,
            None => {
                let schedule = resolve_system_backup_schedule();
                return Ok(BackupLedgerSummary {
                    history_file_exists: false,
                    ledger_source_path: "C:\\Users\\rodrigo\\Documents\\AG Projects\\PanoramaDrSuite\\tools\\backup-manager\\backup_history.json".to_string(),
                    total_runs: 0,
                    successful_runs: 0,
                    failed_runs: 0,
                    runs_7d: 0,
                    successful_runs_7d: 0,
                    failed_runs_7d: 0,
                    daily_pips_7d: vec![],
                    total_pruned_count: 0,
                    pruned_per_app: HashMap::new(),
                    last_run_timestamp: None,
                    last_run_status: None,
                    latest_app_details: vec![],
                    recent_records: vec![],
                    scheduled_time_local: schedule.format_hhmm(),
                    schedule_enabled: schedule.enabled,
                    schedule_source: schedule.source,
                });
            }
        };

        read_backup_ledger_from_paths(
            Path::new(&path_str),
            Path::new(DEFAULT_WORKSPACE_ROOT),
            Path::new(DEFAULT_BACKUPS_ROOT),
            chrono::Local::now(),
        )
    })
    .await
    .map_err(|e| format!("Join error: {}", e))?
}

pub fn read_backup_ledger_from_paths(
    history_path: &Path,
    workspace_root: &Path,
    backups_root: &Path,
    now_local: chrono::DateTime<chrono::Local>,
) -> Result<BackupLedgerSummary, String> {
    read_backup_ledger_with_in_flight_from_paths(
        history_path,
        workspace_root,
        backups_root,
        now_local,
    )
    .map(|(summary, _)| summary)
}

pub fn read_backup_ledger_with_in_flight_from_paths(
    history_path: &Path,
    workspace_root: &Path,
    backups_root: &Path,
    now_local: chrono::DateTime<chrono::Local>,
) -> Result<(BackupLedgerSummary, bool), String> {
    let schedule = resolve_system_backup_schedule();
    read_backup_ledger_with_in_flight_and_schedule(
        history_path,
        workspace_root,
        backups_root,
        now_local,
        &schedule,
    )
}

pub fn read_backup_ledger_with_in_flight_and_schedule(
    history_path: &Path,
    workspace_root: &Path,
    backups_root: &Path,
    now_local: chrono::DateTime<chrono::Local>,
    schedule: &BackupScheduleConfig,
) -> Result<(BackupLedgerSummary, bool), String> {
    if !history_path.exists() {
        return Ok((
            BackupLedgerSummary {
                history_file_exists: false,
                ledger_source_path: history_path.to_string_lossy().to_string(),
                total_runs: 0,
                successful_runs: 0,
                failed_runs: 0,
                runs_7d: 0,
                successful_runs_7d: 0,
                failed_runs_7d: 0,
                daily_pips_7d: vec![],
                total_pruned_count: 0,
                pruned_per_app: HashMap::new(),
                last_run_timestamp: None,
                last_run_status: None,
                latest_app_details: vec![],
                recent_records: vec![],
                scheduled_time_local: schedule.format_hhmm(),
                schedule_enabled: schedule.enabled,
                schedule_source: schedule.source.clone(),
            },
            false,
        ));
    }

    let raw = fs::read_to_string(history_path)
        .map_err(|e| format!("Failed to read backup ledger: {}", e))?;
    let clean = raw.trim_start_matches('\u{feff}');

    let records: Vec<serde_json::Value> = serde_json::from_str(clean).unwrap_or_else(|_| vec![]);

    let total_runs = records.len();
    let mut successful_runs = 0;
    let mut failed_runs = 0;
    let mut parsed: Vec<BackupRecord> = Vec::new();

    for r in records.iter().rev() {
        let status_raw = r["status"].as_str().unwrap_or("Unknown");
        let is_success = status_raw.eq_ignore_ascii_case("success");
        if is_success {
            successful_runs += 1;
        } else {
            failed_runs += 1;
        }

        // Parse per-application details
        let mut app_details = Vec::new();
        let mut calculated_total_size: u64 = 0;

        if let Some(apps_map) = r["apps"].as_object() {
            for (app_name, info) in apps_map {
                let size = info["size_bytes"].as_u64();
                if let Some(s) = size {
                    calculated_total_size += s;
                }
                app_details.push(AppBackupDetail {
                    app_name: app_name.clone(),
                    status: info["status"].as_str().unwrap_or("Unknown").to_string(),
                    file: info["file"].as_str().map(|s| s.to_string()),
                    size_bytes: size,
                    duration_seconds: info["duration_seconds"].as_f64(),
                    error: info["error"].as_str().map(|s| s.to_string()),
                });
            }
        }

        // Sort app details alphabetically
        app_details.sort_by(|a, b| a.app_name.cmp(&b.app_name));

        // Parse pruning
        let mut pruned_files: HashMap<String, Vec<String>> = HashMap::new();
        if let Some(pruning_map) = r["pruning"].as_object() {
            for (app_name, pinfo) in pruning_map {
                if let Some(del_arr) = pinfo["deleted"].as_array() {
                    let dels: Vec<String> = del_arr
                        .iter()
                        .filter_map(|d| d.as_str().map(|s| s.to_string()))
                        .collect();
                    if !dels.is_empty() {
                        pruned_files.insert(app_name.clone(), dels);
                    }
                }
            }
        }

        let explicit_size = r["total_size_bytes"].as_u64();
        let final_size = explicit_size.or(if calculated_total_size > 0 {
            Some(calculated_total_size)
        } else {
            None
        });

        let apps_count = if !app_details.is_empty() {
            app_details.len() as u32
        } else {
            r["apps_backed_up"].as_u64().unwrap_or(0) as u32
        };

        if parsed.len() < 50 {
            parsed.push(BackupRecord {
                timestamp: r["timestamp"].as_str().unwrap_or("").to_string(),
                status: if is_success {
                    "Success".into()
                } else {
                    "Failed".into()
                },
                run_type: r["run_type"].as_str().map(|s| s.to_string()),
                total_apps: apps_count,
                total_size_bytes: final_size,
                destination: r["destination"]
                    .as_str()
                    .unwrap_or("Google Drive DatabaseBackups")
                    .to_string(),
                app_details,
                pruned_files,
            });
        }
    }

    let mut latest_app_details = parsed
        .first()
        .map(|r| r.app_details.clone())
        .unwrap_or_default();
    let mut effective_last_run_timestamp = parsed.first().map(|r| r.timestamp.clone());
    let mut effective_last_run_status = parsed.first().map(|r| r.status.clone());
    let mut effective_records = records.clone();

    const STUCK_RUN_THRESHOLD_SECS: i64 = 20 * 60;

    #[derive(Debug, Clone, Deserialize)]
    struct BackupRunStateFile {
        pid: Option<u32>,
        started_at: Option<String>,
        current_app: Option<String>,
    }

    let last_history_run_utc = effective_last_run_timestamp
        .as_deref()
        .and_then(parse_record_utc);
    let last_run_local_date = effective_last_run_timestamp
        .as_deref()
        .map(record_local_date_str)
        .unwrap_or_default();

    let mut in_flight_active = false;
    let mut stuck_or_crashed: Option<(String, String, String)> = None;

    if let Some(run_state_path) = history_path.parent().map(|p| p.join("backup_run_state.json")) {
        if run_state_path.exists() {
            if let Ok(state_raw) = fs::read_to_string(&run_state_path) {
                let state_clean = state_raw.trim_start_matches('\u{feff}');
                if let Ok(state) = serde_json::from_str::<BackupRunStateFile>(state_clean) {
                    if let Some(started_str) = state.started_at.as_deref() {
                        if let Some(started_utc) = parse_record_utc(started_str) {
                            let superseded = last_history_run_utc
                                .map(|l| l >= started_utc)
                                .unwrap_or(false);
                            if !superseded {
                                let now_utc = now_local.with_timezone(&chrono::Utc);
                                let elapsed_secs = (now_utc - started_utc).num_seconds();
                                let pid_val = state.pid.unwrap_or(0);
                                let pid_alive = state.pid.map(is_pid_alive).unwrap_or(false);
                                let current_app = state
                                    .current_app
                                    .clone()
                                    .filter(|s| !s.trim().is_empty())
                                    .unwrap_or_else(|| "Unknown".to_string());

                                if pid_alive
                                    && (-30..=STUCK_RUN_THRESHOLD_SECS).contains(&elapsed_secs)
                                {
                                    in_flight_active = true;
                                } else {
                                    let diag = if pid_alive {
                                        format!(
                                            "Automated backup stuck on {} for {}m (PID {})",
                                            current_app,
                                            (elapsed_secs / 60).max(1),
                                            pid_val
                                        )
                                    } else {
                                        format!(
                                            "Automated backup terminated unexpectedly while processing {}",
                                            current_app
                                        )
                                    };
                                    stuck_or_crashed = Some((
                                        started_utc.to_rfc3339(),
                                        diag,
                                        current_app,
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let mut synthesized_manual_day: Option<String> = None;

    if !in_flight_active {
        if let Some(last_run_utc) = last_history_run_utc {
            let mut matched_snapshots: Vec<(
                usize,
                String,
                u64,
                chrono::DateTime<chrono::Utc>,
                String,
            )> = Vec::new();
            let mut latest_manual_utc: Option<chrono::DateTime<chrono::Utc>> = None;

            for (idx, detail) in latest_app_details.iter().enumerate() {
                if detail.status.eq_ignore_ascii_case("skipped") {
                    continue;
                }
                if let Some((file_name, size_bytes, archive_utc)) = find_newer_manual_snapshot(
                    &detail.app_name,
                    last_run_utc,
                    detail.file.as_deref(),
                    workspace_root,
                    backups_root,
                ) {
                    let archive_local_date = archive_utc
                        .with_timezone(&chrono::Local)
                        .format("%Y-%m-%d")
                        .to_string();
                    matched_snapshots.push((
                        idx,
                        file_name,
                        size_bytes,
                        archive_utc,
                        archive_local_date,
                    ));
                    latest_manual_utc = Some(match latest_manual_utc {
                        Some(prev) if prev >= archive_utc => prev,
                        _ => archive_utc,
                    });
                }
            }

            if let Some(manual_utc) = latest_manual_utc {
                let manual_local_date = manual_utc
                    .with_timezone(&chrono::Local)
                    .format("%Y-%m-%d")
                    .to_string();
                let is_new_day =
                    !last_run_local_date.is_empty() && manual_local_date != last_run_local_date;
                synthesized_manual_day = Some(manual_local_date.clone());

                let mut matched_for_day = vec![false; latest_app_details.len()];
                let mut manual_snapshot_details: Vec<AppBackupDetail> = Vec::new();

                for (idx, file_name, size_bytes, _archive_utc, archive_local_date) in
                    matched_snapshots
                {
                    let detail = &mut latest_app_details[idx];
                    detail.file = Some(file_name);
                    detail.size_bytes = Some(size_bytes);
                    if detail.status.eq_ignore_ascii_case("failed") {
                        detail.status = "Success".to_string();
                        detail.error = None;
                        detail.duration_seconds = None;
                    }
                    if !is_new_day || archive_local_date == manual_local_date {
                        matched_for_day[idx] = true;
                        manual_snapshot_details.push(detail.clone());
                    }
                }

                if is_new_day {
                    let mut missing_count = 0usize;
                    for (idx, detail) in latest_app_details.iter_mut().enumerate() {
                        if detail.status.eq_ignore_ascii_case("skipped") {
                            continue;
                        }
                        if !matched_for_day[idx] {
                            missing_count += 1;
                            detail.status = "Failed".to_string();
                            detail.error = Some(
                                if let Some((_, ref stuck_diag, ref stuck_app)) = stuck_or_crashed {
                                    if detail.app_name.eq_ignore_ascii_case(stuck_app) {
                                        stuck_diag.clone()
                                    } else {
                                        format!(
                                            "Missing {} backup snapshot (run stalled/interrupted on {})",
                                            manual_local_date, stuck_app
                                        )
                                    }
                                } else {
                                    format!(
                                        "Missing {} backup snapshot (run interrupted or hung before backing up {})",
                                        manual_local_date, detail.app_name
                                    )
                                },
                            );
                            manual_snapshot_details.push(detail.clone());
                        }
                    }

                    let resolved_status = if missing_count > 0
                        || latest_app_details
                            .iter()
                            .any(|d| d.status.eq_ignore_ascii_case("failed"))
                    {
                        "Failed".to_string()
                    } else {
                        "Success".to_string()
                    };
                    let synthetic_run_type = if resolved_status == "Failed" {
                        "Incomplete Run".to_string()
                    } else {
                        "Manual Snapshot".to_string()
                    };
                    let manual_total_size: u64 = manual_snapshot_details
                        .iter()
                        .filter(|d| d.status.eq_ignore_ascii_case("success"))
                        .filter_map(|d| d.size_bytes)
                        .sum();
                    let manual_ts = manual_utc.to_rfc3339();
                    let destination = if resolved_status == "Failed" {
                        "Google Drive DatabaseBackups (Incomplete Run)".to_string()
                    } else {
                        "Google Drive DatabaseBackups (Manual Snapshot)".to_string()
                    };

                    parsed.insert(
                        0,
                        BackupRecord {
                            timestamp: manual_ts.clone(),
                            status: resolved_status.clone(),
                            run_type: Some(synthetic_run_type.clone()),
                            total_apps: manual_snapshot_details.len() as u32,
                            total_size_bytes: if manual_total_size > 0 {
                                Some(manual_total_size)
                            } else {
                                None
                            },
                            destination,
                            app_details: manual_snapshot_details,
                            pruned_files: HashMap::new(),
                        },
                    );
                    parsed.truncate(50);

                    effective_last_run_status = Some(resolved_status.clone());
                    effective_last_run_timestamp = Some(manual_ts.clone());
                    effective_records.push(serde_json::json!({
                        "timestamp": manual_ts,
                        "status": resolved_status,
                        "run_type": synthetic_run_type
                    }));
                } else {
                    let any_remaining_failed = latest_app_details
                        .iter()
                        .any(|d| d.status.eq_ignore_ascii_case("failed"));
                    let resolved_status = if any_remaining_failed {
                        "Failed".to_string()
                    } else {
                        "Success".to_string()
                    };
                    let manual_total_size: u64 = manual_snapshot_details
                        .iter()
                        .filter_map(|d| d.size_bytes)
                        .sum();
                    let manual_ts = manual_utc.to_rfc3339();

                    parsed.insert(
                        0,
                        BackupRecord {
                            timestamp: manual_ts.clone(),
                            status: resolved_status.clone(),
                            run_type: Some("Manual Snapshot".to_string()),
                            total_apps: manual_snapshot_details.len() as u32,
                            total_size_bytes: if manual_total_size > 0 {
                                Some(manual_total_size)
                            } else {
                                None
                            },
                            destination: "Google Drive DatabaseBackups (Manual Snapshot)"
                                .to_string(),
                            app_details: manual_snapshot_details,
                            pruned_files: HashMap::new(),
                        },
                    );
                    parsed.truncate(50);

                    effective_last_run_status = Some(resolved_status.clone());
                    effective_last_run_timestamp = Some(manual_ts.clone());
                    effective_records.push(serde_json::json!({
                        "timestamp": manual_ts,
                        "status": resolved_status,
                        "run_type": "Manual Snapshot"
                    }));
                }
            }
        }

        if let Some((stuck_ts, stuck_diag, stuck_app)) = stuck_or_crashed {
            let stuck_local_date = record_local_date_str(&stuck_ts);
            let already_handled_by_incomplete =
                synthesized_manual_day.as_deref() == Some(stuck_local_date.as_str())
                    && effective_last_run_status.as_deref() == Some("Failed");
            if !already_handled_by_incomplete {
                let mut stuck_details: Vec<AppBackupDetail> = Vec::new();
                for detail in &mut latest_app_details {
                    if detail.status.eq_ignore_ascii_case("skipped") {
                        continue;
                    }
                    let has_today_file = detail
                        .file
                        .as_deref()
                        .map(|f| f.contains(&stuck_local_date))
                        .unwrap_or(false);
                    if detail.app_name.eq_ignore_ascii_case(&stuck_app) || !has_today_file {
                        detail.status = "Failed".to_string();
                        detail.error = Some(if !has_today_file
                            && !detail.app_name.eq_ignore_ascii_case(&stuck_app)
                        {
                            format!("Not reached ({})", stuck_diag)
                        } else {
                            stuck_diag.clone()
                        });
                    }
                    stuck_details.push(detail.clone());
                }

                parsed.insert(
                    0,
                    BackupRecord {
                        timestamp: stuck_ts.clone(),
                        status: "Failed".to_string(),
                        run_type: Some("Incomplete Run".to_string()),
                        total_apps: stuck_details.len() as u32,
                        total_size_bytes: None,
                        destination: "Google Drive DatabaseBackups (Stuck / Interrupted)"
                            .to_string(),
                        app_details: stuck_details,
                        pruned_files: HashMap::new(),
                    },
                );
                parsed.truncate(50);

                effective_last_run_status = Some("Failed".to_string());
                effective_last_run_timestamp = Some(stuck_ts.clone());
                effective_records.push(serde_json::json!({
                    "timestamp": stuck_ts,
                    "status": "Failed",
                    "run_type": "Incomplete Run"
                }));
            }
        }
    }

    // Calculate all-time pruned files
    let mut total_pruned_count: usize = 0;
    let mut pruned_per_app: HashMap<String, usize> = HashMap::new();
    for r in &records {
        if let Some(pruning_map) = r["pruning"].as_object() {
            for (app_name, pinfo) in pruning_map {
                if let Some(del_arr) = pinfo["deleted"].as_array() {
                    total_pruned_count += del_arr.len();
                    *pruned_per_app.entry(app_name.clone()).or_insert(0) += del_arr.len();
                }
            }
        }
    }

    // Calculate 7-day rolling window & daily status pips
    let (runs_7d, successful_runs_7d, failed_runs_7d, daily_pips_7d) =
        compute_7d_window_with_schedule(&effective_records, now_local, schedule);

    Ok((
        BackupLedgerSummary {
            history_file_exists: true,
            ledger_source_path: history_path.to_string_lossy().to_string(),
            total_runs,
            successful_runs,
            failed_runs,
            runs_7d,
            successful_runs_7d,
            failed_runs_7d,
            daily_pips_7d,
            total_pruned_count,
            pruned_per_app,
            last_run_timestamp: effective_last_run_timestamp,
            last_run_status: effective_last_run_status,
            latest_app_details,
            recent_records: parsed,
            scheduled_time_local: schedule.format_hhmm(),
            schedule_enabled: schedule.enabled,
            schedule_source: schedule.source.clone(),
        },
        in_flight_active,
    ))
}

/// Normalize an ISO/RFC3339 timestamp string to its local `YYYY-MM-DD` date string.
/// Falls back to taking the first 10 characters if RFC3339 parsing fails.
pub fn record_local_date_str(ts: &str) -> String {
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(ts) {
        return dt.with_timezone(&chrono::Local).format("%Y-%m-%d").to_string();
    }
    ts.chars().take(10).collect()
}

/// Compute the 7-day rolling reliability window and daily status pips.
/// For each local day, uses the chronologically latest non-`Manual Prune` record so
/// same-day retries or reconciled manual snapshots clear earlier failures cleanly.
/// Missed daily runs (`NoRun` on any past day, or today at/after the scheduled time + 20m grace)
/// are counted as failures in `failed_runs_7d` and `runs_7d`.
pub fn compute_7d_window(
    records: &[serde_json::Value],
    now_local: chrono::DateTime<chrono::Local>,
) -> (usize, usize, usize, Vec<DayBackupStatus>) {
    compute_7d_window_with_schedule(records, now_local, &BackupScheduleConfig::default_fallback())
}

pub fn compute_7d_window_with_schedule(
    records: &[serde_json::Value],
    now_local: chrono::DateTime<chrono::Local>,
    schedule: &BackupScheduleConfig,
) -> (usize, usize, usize, Vec<DayBackupStatus>) {
    let today = now_local.date_naive();
    let mut daily_pips_7d: Vec<DayBackupStatus> = Vec::new();
    let mut runs_7d = 0;
    let mut successful_runs_7d = 0;
    let mut failed_runs_7d = 0;

    for day_offset in (0..7).rev() {
        let day_date = today - chrono::Duration::days(day_offset);
        let date_str = day_date.format("%Y-%m-%d").to_string();
        let day_label = day_date.format("%a").to_string();

        let mut day_run_count = 0usize;
        let mut latest_for_day: Option<(Option<chrono::DateTime<chrono::Utc>>, String, usize, bool)> =
            None;

        for (idx, r) in records.iter().enumerate() {
            // Manual Prune entries do not perform database backups
            if r["run_type"].as_str() == Some("Manual Prune") {
                continue;
            }
            let ts = r["timestamp"].as_str().unwrap_or("");
            if record_local_date_str(ts) == date_str {
                day_run_count += 1;
                let status_raw = r["status"].as_str().unwrap_or("Unknown");
                let is_success = status_raw.eq_ignore_ascii_case("success");
                let parsed_utc = parse_record_utc(ts);

                let is_newer = match &latest_for_day {
                    None => true,
                    Some((prev_utc, prev_ts, prev_idx, _)) => match (parsed_utc, *prev_utc) {
                        (Some(curr), Some(prev)) => (curr, idx) > (prev, *prev_idx),
                        (Some(_), None) => true,
                        (None, Some(_)) => false,
                        (None, None) => (ts, idx) > (prev_ts.as_str(), *prev_idx),
                    },
                };

                if is_newer {
                    latest_for_day = Some((parsed_utc, ts.to_string(), idx, is_success));
                }
            }
        }

        // 20-minute grace window after the actual scheduled backup time so laptop wake / backup startup doesn't trigger false missed-run alerts
        let is_expected_schedule_passed = if !schedule.enabled {
            false
        } else {
            day_offset > 0 || schedule.is_schedule_passed_with_grace(now_local)
        };

        let day_status = match latest_for_day {
            Some((_, _, _, true)) => "Success".to_string(),
            Some((_, _, _, false)) => "Failed".to_string(),
            None => "NoRun".to_string(),
        };

        if day_run_count > 0 {
            runs_7d += 1;
            if day_status == "Success" {
                successful_runs_7d += 1;
            } else {
                failed_runs_7d += 1;
            }
        } else if is_expected_schedule_passed {
            // A missed daily run in the 7-day window counts as 1 failed expected run
            runs_7d += 1;
            failed_runs_7d += 1;
        }

        daily_pips_7d.push(DayBackupStatus {
            date: date_str,
            day_label,
            status: day_status,
            run_count: day_run_count,
        });
    }

    (runs_7d, successful_runs_7d, failed_runs_7d, daily_pips_7d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn normalizes_utc_timestamp_to_local_date() {
        // 2026-11-13T09:00:03Z is 02:00:03 AM in America/Denver (UTC-7), still 2026-11-13
        let d = record_local_date_str("2026-11-13T09:00:03Z");
        assert_eq!(d.len(), 10);
    }

    #[test]
    fn counts_missed_days_as_failures_in_7d_window() {
        let now_local = chrono::Local
            .with_ymd_and_hms(2026, 11, 13, 11, 0, 0)
            .unwrap();

        // Simulate 6 days of successful runs and 1 missed day (2026-11-12)
        let records = vec![
            serde_json::json!({ "timestamp": "2026-11-07T09:00:04Z", "status": "Success", "run_type": "Automated" }),
            serde_json::json!({ "timestamp": "2026-11-08T09:00:04Z", "status": "Success", "run_type": "Automated" }),
            serde_json::json!({ "timestamp": "2026-11-09T09:00:04Z", "status": "Success", "run_type": "Automated" }),
            serde_json::json!({ "timestamp": "2026-11-10T09:00:04Z", "status": "Success", "run_type": "Automated" }),
            serde_json::json!({ "timestamp": "2026-11-11T09:00:05Z", "status": "Success", "run_type": "Automated" }),
            // 2026-11-12 is missing!
            serde_json::json!({ "timestamp": "2026-11-13T09:00:03Z", "status": "Success", "run_type": "Automated" }),
        ];

        let (runs_7d, successful_runs_7d, failed_runs_7d, pips) =
            compute_7d_window(&records, now_local);

        assert_eq!(runs_7d, 7);
        assert_eq!(successful_runs_7d, 6);
        assert_eq!(failed_runs_7d, 1);
        assert_eq!(pips.len(), 7);

        let thursday = pips.iter().find(|p| p.date == "2026-11-12").unwrap();
        assert_eq!(thursday.status, "NoRun");
        assert_eq!(thursday.run_count, 0);
    }

    #[test]
    fn test_evaluate_gfs_backup_actionable_state() {
        let healthy = BackupLedgerSummary {
            history_file_exists: true,
            ledger_source_path: String::new(),
            total_runs: 1,
            successful_runs: 1,
            failed_runs: 0,
            runs_7d: 7,
            successful_runs_7d: 6,
            failed_runs_7d: 1,
            daily_pips_7d: vec![
                DayBackupStatus {
                    date: "2026-12-12".into(),
                    day_label: "Sat".into(),
                    status: "NoRun".into(),
                    run_count: 0,
                },
                DayBackupStatus {
                    date: "2026-12-13".into(),
                    day_label: "Sun".into(),
                    status: "Success".into(),
                    run_count: 1,
                },
            ],
            total_pruned_count: 0,
            pruned_per_app: HashMap::new(),
            last_run_timestamp: Some("2026-12-13T17:17:34Z".into()),
            last_run_status: Some("Success".into()),
            latest_app_details: vec![],
            recent_records: vec![],
            scheduled_time_local: "02:00".into(),
            schedule_enabled: true,
            schedule_source: "windows_task_scheduler".into(),
        };

        // Past missed day when today is Success must NOT trigger backup backfill
        assert_eq!(evaluate_gfs_backup_actionable_state(&healthy, false), None);

        // Failed latest run -> Failed immediately when not in flight
        let mut failed = healthy.clone();
        failed.last_run_status = Some("Failed".into());
        failed.latest_app_details = vec![AppBackupDetail {
            app_name: "SpendyLedger".into(),
            status: "Failed".into(),
            file: None,
            size_bytes: None,
            duration_seconds: None,
            error: Some("timeout".into()),
        }];
        assert_eq!(
            evaluate_gfs_backup_actionable_state(&failed, false),
            Some(GfsBackupActionableReason::Failed {
                failed_apps: vec!["SpendyLedger".into()]
            })
        );
        // Never double-trigger while BackupManager.ps1 is in-flight
        assert_eq!(evaluate_gfs_backup_actionable_state(&failed, true), None);

        // Today pip is NoRun -> MissedToday ONLY at/after scheduled time + 20m grace
        let mut missed_today = healthy.clone();
        missed_today.daily_pips_7d.last_mut().unwrap().status = "NoRun".into();
        missed_today.daily_pips_7d.last_mut().unwrap().run_count = 0;

        // Before 02:20 AM (e.g. 00:05 AM and 02:19 AM) must NOT trigger MissedToday
        let at_midnight_05 = chrono::Local
            .with_ymd_and_hms(2026, 12, 13, 0, 5, 0)
            .unwrap();
        let at_02_19 = chrono::Local
            .with_ymd_and_hms(2026, 12, 13, 2, 19, 0)
            .unwrap();
        let at_02_20 = chrono::Local
            .with_ymd_and_hms(2026, 12, 13, 2, 20, 0)
            .unwrap();

        assert_eq!(
            evaluate_gfs_backup_actionable_state_at(&missed_today, false, at_midnight_05),
            None
        );
        assert_eq!(
            evaluate_gfs_backup_actionable_state_at(&missed_today, false, at_02_19),
            None
        );
        assert_eq!(
            evaluate_gfs_backup_actionable_state_at(&missed_today, false, at_02_20),
            Some(GfsBackupActionableReason::MissedToday {
                date: "2026-12-13".into()
            })
        );

        // Real Failed run must STILL trigger immediately even at 00:05 AM
        assert_eq!(
            evaluate_gfs_backup_actionable_state_at(&failed, false, at_midnight_05),
            Some(GfsBackupActionableReason::Failed {
                failed_apps: vec!["SpendyLedger".into()]
            })
        );

        // Custom schedule (03:30) must wait until 03:50 AM
        let mut custom_sched = missed_today.clone();
        custom_sched.scheduled_time_local = "03:30".into();
        let at_02_30 = chrono::Local
            .with_ymd_and_hms(2026, 12, 13, 2, 30, 0)
            .unwrap();
        let at_03_49 = chrono::Local
            .with_ymd_and_hms(2026, 12, 13, 3, 49, 0)
            .unwrap();
        let at_03_50 = chrono::Local
            .with_ymd_and_hms(2026, 12, 13, 3, 50, 0)
            .unwrap();
        assert_eq!(
            evaluate_gfs_backup_actionable_state_at(&custom_sched, false, at_02_30),
            None
        );
        assert_eq!(
            evaluate_gfs_backup_actionable_state_at(&custom_sched, false, at_03_49),
            None
        );
        assert_eq!(
            evaluate_gfs_backup_actionable_state_at(&custom_sched, false, at_03_50),
            Some(GfsBackupActionableReason::MissedToday {
                date: "2026-12-13".into()
            })
        );

        // Disabled scheduled task must NOT trigger MissedToday even at 08:00 AM
        let mut disabled_sched = missed_today.clone();
        disabled_sched.schedule_enabled = false;
        let at_08_00 = chrono::Local
            .with_ymd_and_hms(2026, 12, 13, 8, 0, 0)
            .unwrap();
        assert_eq!(
            evaluate_gfs_backup_actionable_state_at(&disabled_sched, false, at_08_00),
            None
        );
    }

    #[test]
    fn test_parse_scheduled_task_xml_variants() {
        let xml_utf8 = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.3">
  <Settings><WakeToRun>true</WakeToRun></Settings>
  <Triggers>
    <CalendarTrigger>
      <StartBoundary>2026-11-22T03:30:00-07:00</StartBoundary>
      <ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay>
    </CalendarTrigger>
    <LogonTrigger><UserId>USER</UserId></LogonTrigger>
  </Triggers>
</Task>"#;
        let parsed = parse_scheduled_task_xml(xml_utf8.as_bytes()).expect("should parse UTF-8 XML");
        assert_eq!(parsed.hour, 3);
        assert_eq!(parsed.minute, 30);
        assert!(parsed.enabled);
        assert_eq!(parsed.source, "windows_task_scheduler");

        // UTF-16LE with BOM (native schtasks.exe /XML output)
        let mut utf16_bytes = vec![0xFFu8, 0xFEu8];
        for unit in xml_utf8.encode_utf16() {
            utf16_bytes.extend_from_slice(&unit.to_le_bytes());
        }
        let parsed_utf16 = parse_scheduled_task_xml(&utf16_bytes).expect("should parse UTF-16LE XML");
        assert_eq!(parsed_utf16.hour, 3);
        assert_eq!(parsed_utf16.minute, 30);
        assert!(parsed_utf16.enabled);

        // Task-level <Settings><Enabled>false</Enabled>
        let xml_disabled = r#"<Task><Settings><Enabled>false</Enabled></Settings><Triggers><CalendarTrigger><StartBoundary>2026-11-22T04:15:00-06:00</StartBoundary></CalendarTrigger></Triggers></Task>"#;
        let parsed_disabled = parse_scheduled_task_xml(xml_disabled.as_bytes()).expect("should parse disabled task");
        assert_eq!(parsed_disabled.hour, 4);
        assert_eq!(parsed_disabled.minute, 15);
        assert!(!parsed_disabled.enabled);

        // Trigger-level <Enabled>false</Enabled> skipped in favor of enabled trigger
        let xml_multi = r#"<Task><Triggers>
            <CalendarTrigger><Enabled>false</Enabled><StartBoundary>2026-11-22T01:00:00-07:00</StartBoundary></CalendarTrigger>
            <CalendarTrigger><StartBoundary>2026-11-22T04:45:00-06:00</StartBoundary></CalendarTrigger>
            <CalendarTrigger><StartBoundary>2026-11-22T02:15:00-07:00</StartBoundary></CalendarTrigger>
        </Triggers></Task>"#;
        let parsed_multi = parse_scheduled_task_xml(xml_multi.as_bytes()).expect("should pick earliest enabled trigger");
        assert_eq!(parsed_multi.hour, 2);
        assert_eq!(parsed_multi.minute, 15);
        assert!(parsed_multi.enabled);

        // Late-night schedule (23:50) grace does not wrap around midnight
        let late = BackupScheduleConfig {
            hour: 23,
            minute: 50,
            enabled: true,
            source: "windows_task_scheduler".into(),
        };
        assert!(!late.is_schedule_passed_with_grace(
            chrono::Local.with_ymd_and_hms(2026, 12, 13, 0, 15, 0).unwrap()
        ));
        assert!(!late.is_schedule_passed_with_grace(
            chrono::Local.with_ymd_and_hms(2026, 12, 13, 23, 58, 0).unwrap()
        ));
        assert!(late.is_schedule_passed_with_grace(
            chrono::Local.with_ymd_and_hms(2026, 12, 13, 23, 59, 0).unwrap()
        ));
    }

    #[test]
    fn test_manual_snapshot_does_not_duplicate_recorded_automated_run() {
        let tmp = std::env::temp_dir().join(format!(
            "panorama-sre-ledger-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        let backups_root = tmp.join("backups");
        let app_dir = backups_root.join("BiomedMaven");
        let workspace_root = tmp.join("workspace");
        fs::create_dir_all(&app_dir).unwrap();
        fs::create_dir_all(&workspace_root).unwrap();

        let run_local = chrono::Local
            .with_ymd_and_hms(2026, 12, 29, 0, 8, 46)
            .unwrap();
        let run_utc_iso = run_local.with_timezone(&chrono::Utc).to_rfc3339();
        let recorded_archive = "db-backup_v12_2026-12-29_00-08-47.tar.gz";
        // Valid gzip magic bytes
        fs::write(app_dir.join(recorded_archive), [0x1f, 0x8b, 0x08, 0x00]).unwrap();

        let history_path = tmp.join("backup_history.json");
        let history_json = serde_json::json!([
            {
                "timestamp": run_utc_iso,
                "status": "Success",
                "run_type": "Automated",
                "apps": {
                    "BiomedMaven": {
                        "status": "Success",
                        "file": recorded_archive,
                        "size_bytes": 4,
                        "duration_seconds": 2
                    }
                },
                "pruning": {}
            }
        ]);
        fs::write(&history_path, serde_json::to_string(&history_json).unwrap()).unwrap();

        let now_local = chrono::Local
            .with_ymd_and_hms(2026, 12, 29, 5, 0, 0)
            .unwrap();
        let sched = BackupScheduleConfig::default_fallback();
        let (summary, in_flight) = read_backup_ledger_with_in_flight_and_schedule(
            &history_path,
            &workspace_root,
            &backups_root,
            now_local,
            &sched,
        )
        .unwrap();
        assert!(!in_flight);
        assert_eq!(summary.recent_records.len(), 1);
        assert_eq!(summary.recent_records[0].run_type.as_deref(), Some("Automated"));
        assert_eq!(summary.daily_pips_7d.last().unwrap().run_count, 1);

        // Now add a genuinely separate manual snapshot later that day -> SHOULD be detected
        let manual_archive = "db-backup_v12_2026-12-29_04-30-00.tar.gz";
        fs::write(app_dir.join(manual_archive), [0x1f, 0x8b, 0x08, 0x00, 0x01]).unwrap();
        let (summary_with_manual, _) = read_backup_ledger_with_in_flight_and_schedule(
            &history_path,
            &workspace_root,
            &backups_root,
            now_local,
            &sched,
        )
        .unwrap();
        assert_eq!(summary_with_manual.recent_records.len(), 2);
        assert_eq!(
            summary_with_manual.recent_records[0].run_type.as_deref(),
            Some("Manual Snapshot")
        );
        assert_eq!(summary_with_manual.daily_pips_7d.last().unwrap().run_count, 2);

        let _ = fs::remove_dir_all(&tmp);
    }
}
