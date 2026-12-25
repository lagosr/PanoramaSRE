use crate::commands::dietpi_ops::{default_ssh_key_path, fetch_wsh_snapshot};
use crate::commands::monitor::check_cloudflare_tunnel_version_internal;
use crate::commands::ssl_ops::{get_ssl_fleet_status, CertificateDriftStatus, SslHealthStatus};
use crate::commands::workspace::{
    discover_suite_apps_internal, resolve_suite_workspace_root, DiscoveredAppDto,
};
use crate::db::SreDatabase;
use crate::job_manager::{JobManager, JobStatus, ResourceLock};
use crate::otto_db::{
    OttoHandoffPacketRow, OttoProposalRow, OttoUpgradeRadarItemRow, OttoWorkstationGuardrails,
};
use crate::otto_policy::{
    evaluate_policy_decision, is_major_or_minor_bump, AssetTier, AutonomyMode, PolicyEvalRequest,
    PolicyVerdict,
};
use crate::otto_runtime::{OttoRuntimeController, OttoRuntimePhase};
use crate::scrubber::scrub_secrets;
use chrono::Utc;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, OnceLock};
use tauri::{AppHandle, Emitter};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use uuid::Uuid;

// ============================================================================
// Workstation Resource Telemetry & Deterministic Guardrail Evaluator
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkstationResourceSnapshot {
    pub on_battery: bool,
    pub battery_percent: Option<u8>,
    pub cpu_percent: f64,
    pub free_disk_gb: f64,
    pub worktrees_root: String,
    pub active_worktrees_count: usize,
    pub worktrees_disk_mb: f64,
    pub captured_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkstationGuardrailVerdict {
    pub allowed: bool,
    pub defer_reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorktreePruneSummary {
    pub worktrees_root: String,
    pub removed_count: usize,
    pub reclaimed_mb: f64,
    pub remaining_count: usize,
    pub remaining_mb: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OttoUpgradeRadarSummary {
    pub total_open: usize,
    pub stageable_patches: usize,
    pub report_only_minor_major: usize,
    pub infra_and_ssl: usize,
    pub suite_sync_drift: usize,
    pub staged_verified_patches: usize,
    pub snoozed_count: usize,
    pub actionable_high_impact: usize,
    pub prod_cves: usize,
    pub routine_patches: usize,
    pub addressed_count: usize,
    pub last_scanned_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OttoUpgradeRadarSnapshot {
    pub items: Vec<OttoUpgradeRadarItemRow>,
    pub summary: OttoUpgradeRadarSummary,
    pub guardrails: OttoWorkstationGuardrails,
    pub resources: WorkstationResourceSnapshot,
    pub guardrail_verdict: WorkstationGuardrailVerdict,
    pub verified_patch_counts: HashMap<String, i64>,
    pub trace_run_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorktreeStagingResult {
    pub status: String, // VERIFIED_PROPOSAL_QUEUED | DEFERRED_GUARDRAIL | FAILED_HANDOFF_CREATED | NO_CHANGES | BLOCKED_POLICY
    pub summary: String,
    pub app_slug: String,
    pub package_name: Option<String>,
    pub target_version: Option<String>,
    pub trace_run_id: String,
    pub proposal_id: Option<String>,
    pub handoff_packet_id: Option<String>,
    pub diff_preview: Option<String>,
    pub defer_reasons: Vec<String>,
    pub verification_json: String,
}

pub fn resolve_agent_worktrees_root() -> PathBuf {
    #[cfg(windows)]
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        let dir = PathBuf::from(local_app_data)
            .join("com.panoramadr.sre")
            .join("agent-worktrees");
        let _ = fs::create_dir_all(&dir);
        return dir;
    }

    let fallback = std::env::temp_dir()
        .join("com.panoramadr.sre")
        .join("agent-worktrees");
    let _ = fs::create_dir_all(&fallback);
    fallback
}

/// Compile-time path jail: guarantees every worktree directory is strictly a direct child
/// inside `worktrees_root` with zero path traversal or live-repo escape.
pub fn validate_worktree_path_jailed(root: &Path, child_name: &str) -> Result<PathBuf, String> {
    if child_name.is_empty()
        || child_name.contains("..")
        || child_name.contains('/')
        || child_name.contains('\\')
        || child_name.contains(':')
        || !child_name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(format!(
            "L4-02 Worktree Jail rejected invalid worktree directory name '{}'",
            child_name
        ));
    }

    fs::create_dir_all(root)
        .map_err(|e| format!("Failed to initialize agent worktrees root: {}", e))?;
    let canon_raw = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    // Strip Windows verbatim prefix (`\\?\`) because git.exe rejects `//?/C:/...` in worktree add
    let canon_root = {
        let s = canon_raw.to_string_lossy();
        if let Some(stripped) = s.strip_prefix(r"\\?\") {
            PathBuf::from(stripped)
        } else {
            canon_raw
        }
    };
    let candidate = canon_root.join(child_name);

    if candidate.parent() != Some(canon_root.as_path()) {
        return Err("L4-02 Worktree Jail violation: candidate escaped root".to_string());
    }

    Ok(candidate)
}

pub fn evaluate_workstation_guardrails(
    guardrails: &OttoWorkstationGuardrails,
    snapshot: &WorkstationResourceSnapshot,
) -> WorkstationGuardrailVerdict {
    let mut defer_reasons = Vec::new();

    if snapshot.on_battery {
        if guardrails.pause_on_battery {
            let pct_text = snapshot
                .battery_percent
                .map(|p| format!(" ({}%)", p))
                .unwrap_or_default();
            defer_reasons.push(format!(
                "Workstation is on battery power{} and Pause on Battery is enabled.",
                pct_text
            ));
        } else if let Some(pct) = snapshot.battery_percent {
            if pct < guardrails.min_battery_pct {
                defer_reasons.push(format!(
                    "Battery level ({}%) is below minimum floor ({}%).",
                    pct, guardrails.min_battery_pct
                ));
            }
        }
    }

    if snapshot.cpu_percent > guardrails.max_cpu_percent as f64 {
        defer_reasons.push(format!(
            "Workstation CPU load ({:.1}%) exceeds ceiling ({}%).",
            snapshot.cpu_percent, guardrails.max_cpu_percent
        ));
    }

    if snapshot.free_disk_gb < guardrails.min_free_disk_gb as f64 {
        defer_reasons.push(format!(
            "Free disk space ({:.1} GB) is below minimum floor ({} GB).",
            snapshot.free_disk_gb, guardrails.min_free_disk_gb
        ));
    }

    WorkstationGuardrailVerdict {
        allowed: defer_reasons.is_empty(),
        defer_reasons,
    }
}

/// Evaluates whether `local_hour` (0..=23) falls inside the configured WSH autonomous
/// maintenance window (`[start, end)` supporting overnight wrap-around and 24h equal bounds).
pub fn is_within_wsh_maintenance_window(
    guardrails: &OttoWorkstationGuardrails,
    local_hour: u8,
) -> bool {
    if !guardrails.wsh_maintenance_window_enabled {
        return true;
    }
    let start = guardrails.wsh_maintenance_start_hour.min(23);
    let end = guardrails.wsh_maintenance_end_hour.min(23);
    let hour = local_hour.min(23);
    if start == end {
        return true;
    }
    if start < end {
        hour >= start && hour < end
    } else {
        hour >= start || hour < end
    }
}

pub fn format_wsh_maintenance_window(guardrails: &OttoWorkstationGuardrails) -> String {
    format!(
        "{:02}:00–{:02}:00",
        guardrails.wsh_maintenance_start_hour.min(23),
        guardrails.wsh_maintenance_end_hour.min(23)
    )
}

fn dir_size_bytes(path: &Path) -> u64 {
    let mut total = 0u64;
    if let Ok(entries) = fs::read_dir(path) {
        for entry in entries.flatten() {
            let p = entry.path();
            if let Ok(meta) = entry.metadata() {
                if meta.is_file() {
                    total = total.saturating_add(meta.len());
                } else if meta.is_dir() {
                    total = total.saturating_add(dir_size_bytes(&p));
                }
            }
        }
    }
    total
}

#[cfg(windows)]
fn probe_windows_power_and_disk(root: &Path) -> (bool, Option<u8>, f64, f64) {
    use std::os::windows::ffi::OsStrExt;

    #[repr(C)]
    struct SystemPowerStatus {
        ac_line_status: u8,
        battery_flag: u8,
        battery_life_percent: u8,
        system_status_flag: u8,
        battery_life_time: u32,
        battery_full_life_time: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    impl FileTime {
        fn to_u64(self) -> u64 {
            ((self.high as u64) << 32) | (self.low as u64)
        }
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemPowerStatus(lp_system_power_status: *mut SystemPowerStatus) -> i32;
        fn GetDiskFreeSpaceExW(
            lp_directory_name: *const u16,
            lp_free_bytes_available_to_caller: *mut u64,
            lp_total_number_of_bytes: *mut u64,
            lp_total_number_of_free_bytes: *mut u64,
        ) -> i32;
        fn GetSystemTimes(
            lp_idle_time: *mut FileTime,
            lp_kernel_time: *mut FileTime,
            lp_user_time: *mut FileTime,
        ) -> i32;
    }

    // 1. Battery / AC power
    let mut power = SystemPowerStatus {
        ac_line_status: 1,
        battery_flag: 0,
        battery_life_percent: 255,
        system_status_flag: 0,
        battery_life_time: 0,
        battery_full_life_time: 0,
    };
    let (on_battery, battery_pct) = unsafe {
        if GetSystemPowerStatus(&mut power) != 0 {
            let on_bat = power.ac_line_status == 0;
            let pct = if power.battery_life_percent <= 100 {
                Some(power.battery_life_percent)
            } else {
                None
            };
            (on_bat, pct)
        } else {
            (false, None)
        }
    };

    // 2. Free disk space on worktrees volume
    let mut free_bytes: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut total_free: u64 = 0;
    let wide_path: Vec<u16> = root
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let free_disk_gb = unsafe {
        if GetDiskFreeSpaceExW(
            wide_path.as_ptr(),
            &mut free_bytes,
            &mut total_bytes,
            &mut total_free,
        ) != 0
        {
            (free_bytes as f64) / (1024.0 * 1024.0 * 1024.0)
        } else {
            100.0
        }
    };

    // 3. Lightweight 120ms CPU sample
    let mut idle1 = FileTime::default();
    let mut kernel1 = FileTime::default();
    let mut user1 = FileTime::default();
    let mut idle2 = FileTime::default();
    let mut kernel2 = FileTime::default();
    let mut user2 = FileTime::default();
    let cpu_percent = unsafe {
        if GetSystemTimes(&mut idle1, &mut kernel1, &mut user1) != 0 {
            std::thread::sleep(std::time::Duration::from_millis(120));
            if GetSystemTimes(&mut idle2, &mut kernel2, &mut user2) != 0 {
                let d_idle = idle2.to_u64().saturating_sub(idle1.to_u64());
                let d_kernel = kernel2.to_u64().saturating_sub(kernel1.to_u64());
                let d_user = user2.to_u64().saturating_sub(user1.to_u64());
                let total = d_kernel.saturating_add(d_user);
                if total > 0 {
                    let busy = total.saturating_sub(d_idle);
                    ((busy as f64 / total as f64) * 100.0).clamp(0.0, 100.0)
                } else {
                    0.0
                }
            } else {
                0.0
            }
        } else {
            0.0
        }
    };

    (
        on_battery,
        battery_pct,
        (cpu_percent * 10.0).round() / 10.0,
        (free_disk_gb * 10.0).round() / 10.0,
    )
}

#[cfg(not(windows))]
fn probe_windows_power_and_disk(_root: &Path) -> (bool, Option<u8>, f64, f64) {
    (false, None, 10.0, 100.0)
}

pub fn probe_workstation_resources() -> WorkstationResourceSnapshot {
    let root = resolve_agent_worktrees_root();
    let (on_battery, battery_percent, cpu_percent, free_disk_gb) =
        probe_windows_power_and_disk(&root);

    let mut active_count = 0usize;
    let mut total_bytes = 0u64;
    if let Ok(entries) = fs::read_dir(&root) {
        for entry in entries.flatten() {
            if entry.path().is_dir() {
                active_count += 1;
                total_bytes = total_bytes.saturating_add(dir_size_bytes(&entry.path()));
            }
        }
    }

    WorkstationResourceSnapshot {
        on_battery,
        battery_percent,
        cpu_percent,
        free_disk_gb,
        worktrees_root: root.to_string_lossy().to_string(),
        active_worktrees_count: active_count,
        worktrees_disk_mb: ((total_bytes as f64 / (1024.0 * 1024.0)) * 10.0).round() / 10.0,
        captured_at: Utc::now().to_rfc3339(),
    }
}

pub fn prune_stale_worktrees_in_dir(
    root: &Path,
    max_age_days: u64,
    max_disk_gb: u64,
    live_repo_paths: &[PathBuf],
) -> WorktreePruneSummary {
    let _ = fs::create_dir_all(root);
    let max_age = std::time::Duration::from_secs(max_age_days.clamp(1, 60) * 86_400);
    let max_bytes = max_disk_gb.clamp(1, 50) * 1024 * 1024 * 1024;
    let now_sys = std::time::SystemTime::now();

    let mut entries_info: Vec<(PathBuf, std::time::SystemTime, u64)> = Vec::new();
    if let Ok(read_dir) = fs::read_dir(root) {
        for entry in read_dir.flatten() {
            let p = entry.path();
            if !p.is_dir() {
                continue;
            }
            let modified = entry
                .metadata()
                .and_then(|m| m.modified())
                .unwrap_or(now_sys);
            let bytes = dir_size_bytes(&p);
            entries_info.push((p, modified, bytes));
        }
    }

    // Oldest first
    entries_info.sort_by_key(|(_, m, _)| *m);

    let mut removed_count = 0usize;
    let mut reclaimed_bytes = 0u64;
    let mut kept: Vec<(PathBuf, u64)> = Vec::new();
    let mut kept_bytes = 0u64;

    for (path, modified, bytes) in entries_info {
        let too_old = now_sys
            .duration_since(modified)
            .map(|age| age > max_age)
            .unwrap_or(false);
        if too_old && fs::remove_dir_all(&path).is_ok() {
            removed_count += 1;
            reclaimed_bytes = reclaimed_bytes.saturating_add(bytes);
            continue;
        }
        kept_bytes = kept_bytes.saturating_add(bytes);
        kept.push((path, bytes));
    }

    // If still above max_bytes cap, evict oldest remaining directories
    let mut final_kept: Vec<(PathBuf, u64)> = Vec::new();
    for (path, bytes) in kept {
        if kept_bytes > max_bytes && fs::remove_dir_all(&path).is_ok() {
            removed_count += 1;
            reclaimed_bytes = reclaimed_bytes.saturating_add(bytes);
            kept_bytes = kept_bytes.saturating_sub(bytes);
            continue;
        }
        final_kept.push((path, bytes));
    }

    // Prune stale git worktree administrative metadata in live repos (read-only metadata cleanup)
    for repo in live_repo_paths {
        if repo.join(".git").exists() {
            let mut cmd = std::process::Command::new("git");
            cmd.args(["-C", &repo.to_string_lossy(), "worktree", "prune"]);
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                cmd.creation_flags(0x08000000);
            }
            let _ = cmd.output();
        }
    }

    WorktreePruneSummary {
        worktrees_root: root.to_string_lossy().to_string(),
        removed_count,
        reclaimed_mb: ((reclaimed_bytes as f64 / (1024.0 * 1024.0)) * 10.0).round() / 10.0,
        remaining_count: final_kept.len(),
        remaining_mb: ((kept_bytes as f64 / (1024.0 * 1024.0)) * 10.0).round() / 10.0,
    }
}

// ============================================================================
// SemVer Major/Minor Lock & Safe Parameterized npm Builder (Compile-Time Safety)
// ============================================================================

pub fn parse_semver_triple(raw: &str) -> Option<(u64, u64, u64)> {
    let cleaned = raw
        .trim()
        .trim_start_matches(['^', '~', 'v', 'V', '=', '>', '<', ' ']);
    let core = cleaned.split(['-', '+']).next()?.trim();
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    Some((major, minor, patch))
}

/// Classifies a version delta strictly under the PanoramaDrSuite SemVer Major/Minor Lock.
/// Returns `(semver_change, stageable)`:
/// - Only `PATCH` bumps (`major` and `minor` unchanged, `patch` strictly greater) are stageable.
/// - `MINOR` and `MAJOR` bumps ALWAYS return `stageable = false` (strictly Report-Only).
pub fn classify_semver_change(current: &str, target: &str) -> (&'static str, bool) {
    let (Some(cur), Some(tgt)) = (parse_semver_triple(current), parse_semver_triple(target)) else {
        return ("INFRA", false);
    };
    if tgt.0 > cur.0 {
        ("MAJOR", false)
    } else if tgt.0 == cur.0 && tgt.1 > cur.1 {
        ("MINOR", false)
    } else if tgt.0 == cur.0 && tgt.1 == cur.1 && tgt.2 > cur.2 {
        ("PATCH", true)
    } else {
        ("INFRA", false)
    }
}

pub fn validate_npm_package_name(pkg: &str) -> Result<(), String> {
    static PKG_RE: OnceLock<Regex> = OnceLock::new();
    let re = PKG_RE.get_or_init(|| {
        Regex::new(r"^(@[a-z0-9._-]+/)?[a-z0-9._-]+$").expect("valid npm pkg regex")
    });
    if !re.is_match(pkg) || pkg.contains("..") {
        return Err(format!("Rejected unsafe npm package name '{}'", pkg));
    }
    Ok(())
}

pub fn validate_semver_literal(ver: &str) -> Result<(), String> {
    static VER_RE: OnceLock<Regex> = OnceLock::new();
    let re = VER_RE.get_or_init(|| {
        Regex::new(r"^\d+\.\d+\.\d+([+-][0-9A-Za-z.-]+)?$").expect("valid semver regex")
    });
    if !re.is_match(ver.trim()) {
        return Err(format!("Rejected non-SemVer version literal '{}'", ver));
    }
    Ok(())
}

/// Builds a strictly safe, parameterized `npm` argument vector that ALWAYS enforces
/// `--ignore-scripts` and NEVER permits `--force` or shell interpolation.
pub fn build_safe_npm_patch_args(
    package_name: Option<&str>,
    target_version: Option<&str>,
    is_audit_fix: bool,
) -> Result<Vec<String>, String> {
    if let (Some(pkg), Some(ver)) = (package_name, target_version) {
        validate_npm_package_name(pkg)?;
        validate_semver_literal(ver)?;
        return Ok(vec![
            "install".to_string(),
            "--ignore-scripts".to_string(),
            "--no-audit".to_string(),
            "--no-fund".to_string(),
            "--save-exact".to_string(),
            format!("{}@{}", pkg, ver.trim()),
        ]);
    }

    if is_audit_fix {
        // Non-breaking audit fix ONLY (never --force, always --ignore-scripts)
        return Ok(vec![
            "audit".to_string(),
            "fix".to_string(),
            "--ignore-scripts".to_string(),
            "--no-fund".to_string(),
        ]);
    }

    Err("Either (packageName + targetVersion) or isAuditFix must be specified.".to_string())
}

/// Verifies that patching inside the isolated worktree NEVER bumped the application's own
/// `version` field and NEVER performed a Major or Minor bump on any dependency in `package.json`.
pub fn assert_no_major_minor_manifest_bump(
    before_pkg_json: &str,
    after_pkg_json: &str,
) -> Result<(), String> {
    let before: Value = serde_json::from_str(before_pkg_json)
        .map_err(|e| format!("Invalid pre-patch package.json: {}", e))?;
    let after: Value = serde_json::from_str(after_pkg_json)
        .map_err(|e| format!("Invalid post-patch package.json: {}", e))?;

    let before_ver = before.get("version").and_then(|v| v.as_str()).unwrap_or("");
    let after_ver = after.get("version").and_then(|v| v.as_str()).unwrap_or("");
    if before_ver != after_ver {
        return Err(format!(
            "L4-03 SemVer Lock violation: application version mutated ({} -> {}) during patch staging.",
            before_ver, after_ver
        ));
    }

    for section in ["dependencies", "devDependencies"] {
        let Some(b_map) = before.get(section).and_then(|v| v.as_object()) else {
            continue;
        };
        let Some(a_map) = after.get(section).and_then(|v| v.as_object()) else {
            continue;
        };
        for (pkg, after_spec_val) in a_map {
            let Some(after_spec) = after_spec_val.as_str() else {
                continue;
            };
            let Some(before_spec) = b_map.get(pkg).and_then(|v| v.as_str()) else {
                continue;
            };
            if before_spec == after_spec {
                continue;
            }
            if is_major_or_minor_bump(before_spec, after_spec) {
                return Err(format!(
                    "L4-03 SemVer Major/Minor Lock blocked '{}' bump ({} -> {}) in {}.",
                    pkg, before_spec, after_spec, section
                ));
            }
        }
    }

    Ok(())
}

/// Resolves the target Node.js major version declared by `.node-version` or `.nvmrc` in `repo_path`.
/// Returns `None` if neither file exists or contains a valid major version number.
pub fn resolve_target_node_major(repo_path: &Path) -> Option<u32> {
    for file_name in [".node-version", ".nvmrc"] {
        let p = repo_path.join(file_name);
        if let Ok(raw) = fs::read_to_string(&p) {
            let trimmed = raw.trim().trim_start_matches('v').trim_start_matches('V');
            let major_str = trimmed
                .split(|c: char| !c.is_ascii_digit())
                .next()
                .unwrap_or("");
            if let Ok(major) = major_str.parse::<u32>() {
                if major >= 14 {
                    return Some(major);
                }
            }
        }
    }
    None
}

/// Builds a read-only, zero-mutation Docker command that validates `package-lock.json` against
/// `npm ci --dry-run --os=linux --cpu=x64` inside `node:<node_major>-alpine` (matching Cloudflare
/// Pages / Linux CI build environments without writing into the host repository or hitting EROFS).
pub fn build_docker_npm_ci_lockfile_check_args(
    pkg_json: &Path,
    lock_json: &Path,
    node_major: u32,
) -> Vec<String> {
    let pkg_mount = format!("{}:/src/package.json:ro", pkg_json.to_string_lossy());
    let lock_mount = format!("{}:/src/package-lock.json:ro", lock_json.to_string_lossy());
    vec![
        "run".to_string(),
        "--rm".to_string(),
        "-v".to_string(),
        pkg_mount,
        "-v".to_string(),
        lock_mount,
        format!("node:{}-alpine", node_major),
        "sh".to_string(),
        "-c".to_string(),
        "mkdir -p /tmp/lockcheck && cp /src/package.json /src/package-lock.json /tmp/lockcheck && cd /tmp/lockcheck && node -v && npm -v && npm ci --dry-run --os=linux --cpu=x64".to_string(),
    ]
}

/// Checks referential integrity of `package-lock.json` (`lockfileVersion >= 2`): every entry's
/// non-optional `dependencies` must resolve to either a nested `<pkg>/node_modules/<dep>` entry
/// or an ancestor `node_modules/<dep>` entry in `packages`.
/// Catches cross-npm drift (e.g., npm 11 dropping `@emnapi/core` / `@emnapi/runtime` required by
/// npm 10's strict `npm ci` on Node 22 / Cloudflare Pages) in milliseconds with zero network/Docker.
pub fn check_lockfile_referential_integrity(lockfile_json: &str) -> Result<(), String> {
    let parsed: Value = serde_json::from_str(lockfile_json)
        .map_err(|e| format!("Invalid package-lock.json: {}", e))?;
    let Some(packages) = parsed.get("packages").and_then(|v| v.as_object()) else {
        return Ok(());
    };

    let mut missing: Vec<String> = Vec::new();

    for (pkg_key, pkg_val) in packages {
        let Some(deps) = pkg_val.get("dependencies").and_then(|v| v.as_object()) else {
            continue;
        };
        for (dep_name, dep_range) in deps {
            let mut found = false;
            // Walk from `<pkg_key>/node_modules/<dep_name>` up through every ancestor `node_modules/`
            let mut cursor = pkg_key.as_str();
            loop {
                let candidate = if cursor.is_empty() {
                    format!("node_modules/{}", dep_name)
                } else {
                    format!("{}/node_modules/{}", cursor, dep_name)
                };
                if packages.contains_key(&candidate) {
                    found = true;
                    break;
                }
                if cursor.is_empty() {
                    break;
                }
                match cursor.rfind("/node_modules/") {
                    Some(idx) => cursor = &cursor[..idx],
                    None => cursor = "",
                }
            }
            if !found {
                let owner = if pkg_key.is_empty() {
                    "<root>"
                } else {
                    pkg_key.as_str()
                };
                let range_str = dep_range.as_str().unwrap_or("*");
                missing.push(format!("{} -> {}@{}", owner, dep_name, range_str));
            }
        }
    }

    if !missing.is_empty() {
        missing.sort();
        let preview = if missing.len() > 8 {
            format!(
                "{} (+{} more)",
                missing[..8].join(", "),
                missing.len() - 8
            )
        } else {
            missing.join(", ")
        };
        return Err(format!(
            "Lockfile referential integrity failure (npm ci will fail on CI/Node 22): missing {}",
            preview
        ));
    }

    Ok(())
}

// ============================================================================
// Full-Stack L0 Upgrade Radar Scanner (Zero Prod/Repo Mutation)
// ============================================================================

fn run_readonly_cmd_capture(
    program: &str,
    args: &[&str],
    working_dir: Option<&Path>,
) -> Option<(i32, String, String)> {
    let mut cmd = std::process::Command::new(program);
    cmd.args(args);
    if let Some(wd) = working_dir {
        cmd.current_dir(wd);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    let output = cmd.output().ok()?;
    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    Some((code, stdout, stderr))
}

/// Parses a workspace `package.json` into direct production (`dependencies`) and direct
/// development (`devDependencies`) package name sets so Upgrade Radar only marks packages the
/// operator directly owns as stageable and clearly separates third-party upstream transitive libs.
pub fn parse_direct_package_manifest_deps(pkg_json_str: &str) -> (HashSet<String>, HashSet<String>) {
    let mut direct_prod = HashSet::new();
    let mut direct_dev = HashSet::new();
    if let Ok(val) = serde_json::from_str::<Value>(pkg_json_str) {
        if let Some(deps) = val.get("dependencies").and_then(|v| v.as_object()) {
            for k in deps.keys() {
                direct_prod.insert(k.clone());
            }
        }
        if let Some(dev_deps) = val.get("devDependencies").and_then(|v| v.as_object()) {
            for k in dev_deps.keys() {
                direct_dev.insert(k.clone());
            }
        }
    }
    (direct_prod, direct_dev)
}

/// Parses `npm audit --omit=dev --json` into high-signal production CVE radar rows:
/// - Excludes dev-only dependencies (e.g. `eslint-config-next` -> `@typescript-eslint/*` -> `minimatch`)
///   that never ship into production Docker images.
/// - Drops transitive propagation ripple nodes (`isDirect == false` with zero root advisory objects in `via`).
/// - Strictly restricts `stageable = true` to packages directly declared in `package.json` with a
///   non-breaking fix available; root transitive upstream prod advisories stay Report-Only.
pub fn parse_prod_npm_audit_json(
    stdout: &str,
    slug: &str,
    name: &str,
    hosting_target: &str,
    direct_prod: &HashSet<String>,
    direct_dev: &HashSet<String>,
    scanned_at: &str,
) -> Vec<OttoUpgradeRadarItemRow> {
    let mut items = Vec::new();
    let Ok(parsed) = serde_json::from_str::<Value>(stdout) else {
        return items;
    };
    let Some(vulns) = parsed.get("vulnerabilities").and_then(|v| v.as_object()) else {
        return items;
    };

    for (pkg_name, vuln_val) in vulns {
        let sev_raw = vuln_val
            .get("severity")
            .and_then(|v| v.as_str())
            .unwrap_or("low")
            .to_uppercase();
        let severity = match sev_raw.as_str() {
            "CRITICAL" => "CRITICAL",
            "HIGH" => "HIGH",
            "MODERATE" => "MEDIUM",
            _ => "LOW",
        };
        if severity == "LOW" {
            continue;
        }

        let via_arr = vuln_val
            .get("via")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let advisory_objs: Vec<&Value> = via_arr.iter().filter(|v| v.is_object()).collect();
        let is_direct_manifest = direct_prod.contains(pkg_name) || direct_dev.contains(pkg_name);
        let is_direct_audit = vuln_val
            .get("isDirect")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let is_direct = is_direct_manifest || is_direct_audit;

        // Drop transitive ripple-only entries (e.g. parent chain pointers with no advisory of their own)
        if !is_direct_manifest && advisory_objs.is_empty() {
            continue;
        }

        let ownership = if direct_prod.contains(pkg_name) {
            "direct_prod"
        } else if direct_dev.contains(pkg_name) {
            "direct_dev"
        } else {
            "transitive_upstream"
        };

        let fix_available = vuln_val.get("fixAvailable");
        let (has_fix, is_major_breaking, fix_ver) = match fix_available {
            Some(Value::Bool(true)) => (true, false, None),
            Some(Value::Object(obj)) => {
                let is_major = obj
                    .get("isSemVerMajor")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let ver = obj
                    .get("version")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                (true, is_major, ver)
            }
            _ => (false, true, None),
        };

        let range = vuln_val
            .get("range")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let advisory_title = advisory_objs
            .first()
            .and_then(|o| o.get("title"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let advisory_url = advisory_objs
            .first()
            .and_then(|o| o.get("url"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string());
        let pulled_in_by: Vec<String> = vuln_val
            .get("effects")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .take(4)
                    .collect()
            })
            .unwrap_or_default();

        // ONLY direct packages in package.json with a non-breaking fix are stageable!
        // Upstream third-party transitive dependencies are strictly Report-Only.
        let stageable = ownership != "transitive_upstream"
            && has_fix
            && !is_major_breaking
            && hosting_target != "cloudflare-pages";
        let semver_change = if !has_fix {
            "UPSTREAM"
        } else if is_major_breaking {
            "MAJOR"
        } else {
            "PATCH"
        };

        let title_suffix = advisory_title
            .as_deref()
            .map(|t| format!(": {}", t))
            .unwrap_or_default();

        let advisory_summary = if ownership == "transitive_upstream" {
            let parent_note = if pulled_in_by.is_empty() {
                "third-party transitive dependency not directly in package.json".to_string()
            } else {
                format!(
                    "third-party transitive dependency pulled in by {} — not directly in package.json",
                    pulled_in_by.join(", ")
                )
            };
            format!(
                "{} upstream prod CVE in '{}' ({}){}. Report-Only until upstream releases a compatible update.",
                severity, pkg_name, parent_note, title_suffix
            )
        } else if !has_fix {
            format!(
                "{} prod CVE in direct dependency '{}'{} — no upstream fix published yet (Report-Only).",
                severity, pkg_name, title_suffix
            )
        } else if is_major_breaking {
            format!(
                "{} prod CVE in direct dependency '{}'{} — requires Major upgrade{} (Report-Only; requires your approval).",
                severity,
                pkg_name,
                title_suffix,
                fix_ver
                    .as_deref()
                    .map(|v| format!(" to {}", v))
                    .unwrap_or_default()
            )
        } else {
            format!(
                "{} prod CVE in direct dependency '{}'{} — non-breaking fix eligible for isolated worktree verification.",
                severity, pkg_name, title_suffix
            )
        };

        items.push(OttoUpgradeRadarItemRow {
            id: format!("app:{}:cve:{}", slug, pkg_name),
            asset_slug: slug.to_string(),
            asset_name: name.to_string(),
            hosting_target: hosting_target.to_string(),
            category: "NPM_CVE".to_string(),
            package_name: pkg_name.clone(),
            current_version: range.clone(),
            target_version: fix_ver.clone(),
            semver_change: semver_change.to_string(),
            severity: severity.to_string(),
            stageable,
            advisory_summary,
            evidence_json: json!({
                "source": "npm audit --omit=dev --json",
                "ownership": ownership,
                "isDirect": is_direct,
                "hasFix": has_fix,
                "isSemVerMajor": is_major_breaking,
                "range": range,
                "fixVersion": fix_ver,
                "advisoryTitle": advisory_title,
                "advisoryUrl": advisory_url,
                "pulledInBy": pulled_in_by
            })
            .to_string(),
            status: "OPEN".to_string(),
            snoozed_until: None,
            staged_proposal_id: None,
            last_scanned_at: scanned_at.to_string(),
            created_at: scanned_at.to_string(),
        });
    }

    items
}

/// Parses `npm outdated --json` strictly for direct dependencies declared in `package.json`,
/// labeling `direct_prod` (`dependencies`) vs `direct_dev` (`devDependencies`).
pub fn parse_direct_npm_outdated_json(
    stdout: &str,
    slug: &str,
    name: &str,
    hosting_target: &str,
    direct_prod: &HashSet<String>,
    direct_dev: &HashSet<String>,
    scanned_at: &str,
) -> Vec<OttoUpgradeRadarItemRow> {
    let mut items = Vec::new();
    let Ok(parsed) = serde_json::from_str::<Value>(stdout) else {
        return items;
    };
    let Some(obj) = parsed.as_object() else {
        return items;
    };

    for (pkg_name, info) in obj {
        // Skip private GitHub-pinned internal suite packages handled by Sync-SuitePackages
        if pkg_name.starts_with("@panorama/") || pkg_name.starts_with("@lagosr/") {
            continue;
        }
        // Strictly ignore any package not directly declared in package.json
        let ownership = if direct_prod.contains(pkg_name) {
            "direct_prod"
        } else if direct_dev.contains(pkg_name) {
            "direct_dev"
        } else {
            continue;
        };

        let current = info
            .get("current")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let wanted = info
            .get("wanted")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let latest = info
            .get("latest")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if current.is_empty() || latest.is_empty() || current == latest {
            continue;
        }

        // Prefer patch-safe `wanted` if `wanted` is a pure PATCH over `current`, else classify `latest`
        let (target_ver, semver_change, patch_safe) =
            if !wanted.is_empty() && wanted != current {
                let (wc, ws_ok) = classify_semver_change(&current, &wanted);
                if ws_ok {
                    (wanted.clone(), wc, true)
                } else {
                    let (lc, ls_ok) = classify_semver_change(&current, &latest);
                    (latest.clone(), lc, ls_ok)
                }
            } else {
                let (lc, ls_ok) = classify_semver_change(&current, &latest);
                (latest.clone(), lc, ls_ok)
            };

        let stageable = patch_safe && hosting_target != "cloudflare-pages";
        let category = if patch_safe {
            "NPM_PATCH"
        } else {
            "NPM_MINOR_MAJOR"
        };
        let severity = if patch_safe { "LOW" } else { "INFO" };
        let scope_label = if ownership == "direct_prod" {
            "direct prod dependency"
        } else {
            "direct dev dependency"
        };
        let summary = if stageable {
            format!(
                "Safe patch release available for {} {} ({} -> {}). Eligible for isolated worktree staging.",
                scope_label, pkg_name, current, target_ver
            )
        } else if patch_safe {
            format!(
                "Safe patch release available for {} {} ({} -> {}).",
                scope_label, pkg_name, current, target_ver
            )
        } else {
            format!(
                "{} update available for {} {} ({} -> {}). Report-Only under SemVer Major/Minor Lock.",
                semver_change, scope_label, pkg_name, current, target_ver
            )
        };

        items.push(OttoUpgradeRadarItemRow {
            id: format!("app:{}:npm:{}", slug, pkg_name),
            asset_slug: slug.to_string(),
            asset_name: name.to_string(),
            hosting_target: hosting_target.to_string(),
            category: category.to_string(),
            package_name: pkg_name.clone(),
            current_version: Some(current.clone()),
            target_version: Some(target_ver.clone()),
            semver_change: semver_change.to_string(),
            severity: severity.to_string(),
            stageable,
            advisory_summary: summary,
            evidence_json: json!({
                "source": "npm outdated --json",
                "ownership": ownership,
                "isDirect": true,
                "current": current,
                "wanted": wanted,
                "latest": latest
            })
            .to_string(),
            status: "OPEN".to_string(),
            snoozed_until: None,
            staged_proposal_id: None,
            last_scanned_at: scanned_at.to_string(),
            created_at: scanned_at.to_string(),
        });
    }

    items
}

fn scan_app_npm_and_dockerfile(app: &DiscoveredAppDto, scanned_at: &str) -> Vec<OttoUpgradeRadarItemRow> {
    let mut items = Vec::new();
    let ws = PathBuf::from(&app.workspace_path);
    let slug = app.manifest.slug.clone();
    let name = app.manifest.display_name.clone();
    let hosting_target = app.manifest.hosting_target.clone();
    let pkg_json_path = ws.join("package.json");

    // 1. Check Dockerfile node:22-alpine base image freshness
    let dockerfile_path = ws.join("Dockerfile");
    if let Ok(df) = fs::read_to_string(&dockerfile_path) {
        for line in df.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("FROM ")
                && trimmed.contains("node:")
                && !trimmed.contains("node:22-alpine")
                && !trimmed.contains("${NODE_VERSION}")
            {
                items.push(OttoUpgradeRadarItemRow {
                    id: format!("app:{}:node_base", slug),
                    asset_slug: slug.clone(),
                    asset_name: name.clone(),
                    hosting_target: hosting_target.clone(),
                    category: "NODE_BASE".to_string(),
                    package_name: "node-base-image".to_string(),
                    current_version: Some(trimmed.to_string()),
                    target_version: Some("node:22-alpine".to_string()),
                    semver_change: "INFRA".to_string(),
                    severity: "MEDIUM".to_string(),
                    stageable: false,
                    advisory_summary: format!(
                        "Dockerfile base image '{}' diverges from canonical suite node:22-alpine.",
                        trimmed
                    ),
                    evidence_json: json!({
                        "ownership": "direct_prod",
                        "dockerfile": dockerfile_path.to_string_lossy(),
                        "fromLine": trimmed
                    })
                    .to_string(),
                    status: "OPEN".to_string(),
                    snoozed_until: None,
                    staged_proposal_id: None,
                    last_scanned_at: scanned_at.to_string(),
                    created_at: scanned_at.to_string(),
                });
                break;
            }
        }
    }

    let Ok(pkg_raw) = fs::read_to_string(&pkg_json_path) else {
        return items;
    };
    let (direct_prod, direct_dev) = parse_direct_package_manifest_deps(&pkg_raw);
    let npm_bin = if cfg!(windows) { "npm.cmd" } else { "npm" };

    // 2. Read-only production-only `npm audit --omit=dev --json`
    // Eliminates dev-only linter ripple noise (e.g. eslint-config-next -> @typescript-eslint/* -> minimatch)
    if let Some((_code, stdout, _stderr)) =
        run_readonly_cmd_capture(npm_bin, &["audit", "--omit=dev", "--json"], Some(&ws))
    {
        items.extend(parse_prod_npm_audit_json(
            &stdout,
            &slug,
            &name,
            &hosting_target,
            &direct_prod,
            &direct_dev,
            scanned_at,
        ));
    }

    // 3. Read-only `npm outdated --json` filtered strictly to direct package.json dependencies
    if let Some((_code, stdout, _stderr)) =
        run_readonly_cmd_capture(npm_bin, &["outdated", "--json"], Some(&ws))
    {
        items.extend(parse_direct_npm_outdated_json(
            &stdout,
            &slug,
            &name,
            &hosting_target,
            &direct_prod,
            &direct_dev,
            scanned_at,
        ));
    }

    items
}

fn scan_suite_package_sync_drift(suite_root: &Path, scanned_at: &str) -> Vec<OttoUpgradeRadarItemRow> {
    let mut items = Vec::new();
    let sync_script = suite_root
        .join("PanoramaDrSuite")
        .join("tools")
        .join("Sync-SuitePackages.ps1");
    if !sync_script.exists() {
        return items;
    }

    let script_str = sync_script.to_string_lossy().to_string();
    if let Some((code, stdout, stderr)) = run_readonly_cmd_capture(
        "pwsh.exe",
        &[
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            &script_str,
            "-CheckOnly",
        ],
        Some(suite_root),
    ) {
        if code != 0 {
            let combined = format!("{}\n{}", stdout, stderr);
            let drift_lines: Vec<String> = combined
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| {
                    l.contains("DRIFT")
                        || l.contains("OUT OF SYNC")
                        || l.contains("MISMATCH")
                        || l.contains("[FAIL]")
                })
                .take(12)
                .collect();

            items.push(OttoUpgradeRadarItemRow {
                id: "suite:sync-packages:drift".to_string(),
                asset_slug: "suite".to_string(),
                asset_name: "PanoramaDrSuite Packages".to_string(),
                hosting_target: "wsh-docker".to_string(),
                category: "SUITE_SYNC".to_string(),
                package_name: "Sync-SuitePackages.ps1".to_string(),
                current_version: Some("DRIFT_DETECTED".to_string()),
                target_version: Some("IN_SYNC".to_string()),
                semver_change: "SYNC".to_string(),
                severity: "HIGH".to_string(),
                stageable: false,
                advisory_summary: format!(
                    "Suite internal package drift detected by Sync-SuitePackages.ps1 -CheckOnly ({} drift findings).",
                    drift_lines.len().max(1)
                ),
                evidence_json: json!({
                    "exitCode": code,
                    "driftLines": drift_lines
                })
                .to_string(),
                status: "OPEN".to_string(),
                snoozed_until: None,
                staged_proposal_id: None,
                last_scanned_at: scanned_at.to_string(),
                created_at: scanned_at.to_string(),
            });
        }
    }

    items
}

pub fn parse_apt_upgradable_lines(raw: &str, scanned_at: &str) -> Vec<OttoUpgradeRadarItemRow> {
    let mut items = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("Listing")
            || trimmed.starts_with("WARNING:")
            || !trimmed.contains('/')
        {
            continue;
        }
        // Format: `openssl/bookworm-security 3.0.15-1~deb12u1 arm64 [upgradable from: 3.0.14-1~deb12u2]`
        let pkg_name = trimmed.split('/').next().unwrap_or("").trim();
        if pkg_name.is_empty() {
            continue;
        }
        let is_security = trimmed.to_lowercase().contains("security");
        let target_ver = trimmed
            .split_whitespace()
            .nth(1)
            .map(|s| s.to_string());
        let current_ver = trimmed
            .split("upgradable from:")
            .nth(1)
            .map(|s| s.trim_end_matches(']').trim().to_string());

        items.push(OttoUpgradeRadarItemRow {
            id: format!("infra:wsh_apt:{}", pkg_name),
            asset_slug: "wsh".to_string(),
            asset_name: "DietPi RPi 5 WSH".to_string(),
            hosting_target: "wsh-host".to_string(),
            category: if is_security {
                "WSH_APT_SECURITY".to_string()
            } else {
                "WSH_APT_STANDARD".to_string()
            },
            package_name: pkg_name.to_string(),
            current_version: current_ver,
            target_version: target_ver,
            semver_change: "INFRA".to_string(),
            severity: if is_security {
                "HIGH".to_string()
            } else {
                "LOW".to_string()
            },
            stageable: false, // WSH APT upgrades stay strictly L3 Human-Approved
            advisory_summary: if is_security {
                format!(
                    "Debian security package '{}' pending on wsh.panoramadr.com (requires L3 Human-Approved APT upgrade).",
                    pkg_name
                )
            } else {
                format!(
                    "Standard Debian APT package '{}' pending on wsh.panoramadr.com (L3 Human-Approved).",
                    pkg_name
                )
            },
            evidence_json: json!({
                "rawAptLine": trimmed,
                "securityChannel": is_security,
                "highRisk": crate::otto_policy::is_high_risk_apt_package(pkg_name)
            })
            .to_string(),
            status: "OPEN".to_string(),
            snoozed_until: None,
            staged_proposal_id: None,
            last_scanned_at: scanned_at.to_string(),
            created_at: scanned_at.to_string(),
        });
    }
    items
}

pub fn has_dietpi_os_update(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("false")
        || trimmed.eq_ignore_ascii_case("none")
        || trimmed.eq_ignore_ascii_case("0")
        || trimmed.eq_ignore_ascii_case("up to date")
    {
        None
    } else {
        Some(trimmed.to_string())
    }
}

pub fn parse_wsh_os_and_reboot_items(
    dietpi_version: &str,
    dietpi_update_available: &str,
    reboot_required: bool,
    scanned_at: &str,
) -> Vec<OttoUpgradeRadarItemRow> {
    let mut items = Vec::new();
    let current_ver = dietpi_version.trim();

    if let Some(next_ver) = has_dietpi_os_update(dietpi_update_available) {
        items.push(OttoUpgradeRadarItemRow {
            id: "infra:wsh_dietpi_os".to_string(),
            asset_slug: "wsh".to_string(),
            asset_name: "DietPi RPi 5 WSH".to_string(),
            hosting_target: "wsh-host".to_string(),
            category: "WSH_DIETPI_OS".to_string(),
            package_name: "dietpi-os".to_string(),
            current_version: if current_ver.is_empty() {
                None
            } else {
                Some(current_ver.to_string())
            },
            target_version: Some(next_ver.clone()),
            semver_change: "INFRA".to_string(),
            severity: "MEDIUM".to_string(),
            stageable: false,
            advisory_summary: format!(
                "DietPi OS core release available on wsh.panoramadr.com ({} -> {}). Review APT packages and approve via L3 WSH Upgrade.",
                if current_ver.is_empty() { "current" } else { current_ver },
                next_ver
            ),
            evidence_json: json!({
                "dietpiVersion": current_ver,
                "dietpiUpdateAvailable": next_ver
            })
            .to_string(),
            status: "OPEN".to_string(),
            snoozed_until: None,
            staged_proposal_id: None,
            last_scanned_at: scanned_at.to_string(),
            created_at: scanned_at.to_string(),
        });
    }

    if reboot_required {
        items.push(OttoUpgradeRadarItemRow {
            id: "infra:wsh_reboot".to_string(),
            asset_slug: "wsh".to_string(),
            asset_name: "DietPi RPi 5 WSH".to_string(),
            hosting_target: "wsh-host".to_string(),
            category: "WSH_REBOOT_REQUIRED".to_string(),
            package_name: "wsh-kernel-reboot".to_string(),
            current_version: Some("Reboot Pending".to_string()),
            target_version: Some("Graceful Reboot".to_string()),
            semver_change: "INFRA".to_string(),
            severity: "HIGH".to_string(),
            stageable: false,
            advisory_summary:
                "wsh.panoramadr.com flagged /var/run/reboot-required (kernel or core libraries upgraded). Schedule a graceful L3 host reboot after review."
                    .to_string(),
            evidence_json: json!({ "rebootRequired": true }).to_string(),
            status: "OPEN".to_string(),
            snoozed_until: None,
            staged_proposal_id: None,
            last_scanned_at: scanned_at.to_string(),
            created_at: scanned_at.to_string(),
        });
    }

    items
}

pub fn extract_high_risk_apt_packages(items: &[OttoUpgradeRadarItemRow]) -> Vec<String> {
    items
        .iter()
        .filter(|i| matches!(i.category.as_str(), "WSH_APT_SECURITY" | "WSH_APT_STANDARD"))
        .map(|i| i.package_name.clone())
        .filter(|pkg| crate::otto_policy::is_high_risk_apt_package(pkg))
        .collect()
}

/// Builds a consolidated, policy-aware `wsh_apt_dist_upgrade` proposal (either `SHADOW_LOGGED`
/// during Burn-In/Shadow mode or `PENDING_APPROVAL` during L3 Approval mode) from detected
/// DietPi APT packages, DietPi OS release availability, and reboot status.
pub fn build_wsh_upgrade_proposal_row(
    wsh_items: &[OttoUpgradeRadarItemRow],
    configured_mode: AutonomyMode,
    trace_run_id: Option<String>,
    now_iso: &str,
) -> Option<OttoProposalRow> {
    if configured_mode == AutonomyMode::Observe {
        return None;
    }

    let apt_items: Vec<&OttoUpgradeRadarItemRow> = wsh_items
        .iter()
        .filter(|i| matches!(i.category.as_str(), "WSH_APT_SECURITY" | "WSH_APT_STANDARD"))
        .collect();
    let sec_count = apt_items
        .iter()
        .filter(|i| i.category == "WSH_APT_SECURITY")
        .count();
    let dietpi_os = wsh_items.iter().find(|i| i.category == "WSH_DIETPI_OS");
    let reboot_req = wsh_items
        .iter()
        .any(|i| i.category == "WSH_REBOOT_REQUIRED");

    if apt_items.is_empty() && dietpi_os.is_none() {
        return None;
    }

    let high_risk_pkgs = extract_high_risk_apt_packages(wsh_items);
    let status = if configured_mode == AutonomyMode::Shadow {
        "SHADOW_LOGGED"
    } else {
        "PENDING_APPROVAL"
    };

    let mut title_parts = Vec::new();
    if !apt_items.is_empty() {
        if sec_count > 0 {
            title_parts.push(format!(
                "{} APT package{} ({} security)",
                apt_items.len(),
                if apt_items.len() == 1 { "" } else { "s" },
                sec_count
            ));
        } else {
            title_parts.push(format!(
                "{} APT package{}",
                apt_items.len(),
                if apt_items.len() == 1 { "" } else { "s" }
            ));
        }
    }
    if let Some(os) = dietpi_os {
        title_parts.push(format!(
            "DietPi OS {} -> {}",
            os.current_version.as_deref().unwrap_or("current"),
            os.target_version.as_deref().unwrap_or("update")
        ));
    }
    let title = format!(
        "{}WSH DietPi Updates Ready: {}",
        if configured_mode == AutonomyMode::Shadow {
            "[Shadow Burn-In] "
        } else {
            ""
        },
        title_parts.join(" + ")
    );

    let severity = if sec_count > 0 || reboot_req || !high_risk_pkgs.is_empty() {
        "HIGH"
    } else {
        "MEDIUM"
    };

    let mut summary_notes = Vec::new();
    if configured_mode == AutonomyMode::Shadow {
        summary_notes.push(
            "Shadow Burn-In: Otto detected pending DietPi/WSH updates and would queue a Desktop L3 Human-Approved APT upgrade (never auto-executed on Tier-0 WSH)."
                .to_string(),
        );
    } else if configured_mode == AutonomyMode::L2Auto {
        summary_notes.push(
            "Auto-escalated from L2 Auto to Desktop L3 Approval: pending WSH update includes high-risk OS/kernel/service packages, a pending reboot, or a DietPi OS core release. Approve to run non-interactive `apt-get update && apt-get -y dist-upgrade` under WshRemoteMutation lock (Tier A Console Dock)."
                .to_string(),
        );
    } else {
        summary_notes.push(
            "Otto detected pending updates on wsh.panoramadr.com. Approve to run non-interactive `apt-get update && apt-get -y dist-upgrade` under WshRemoteMutation lock (Tier A Console Dock)."
                .to_string(),
        );
    }
    if let Some(os) = dietpi_os {
        summary_notes.push(format!(
            "DietPi OS update ({} -> {}) is also available and will be applied via non-interactive `G_INTERACTIVE=0 /boot/dietpi/dietpi-update 1`.",
            os.current_version.as_deref().unwrap_or("current"),
            os.target_version.as_deref().unwrap_or("latest")
        ));
    }
    if !high_risk_pkgs.is_empty() {
        summary_notes.push(format!(
            "High-impact packages detected ({}) — expect brief service reload or reboot check.",
            high_risk_pkgs.join(", ")
        ));
    }
    if reboot_req {
        summary_notes.push(
            "Host currently has /var/run/reboot-required active; plan a brief maintenance window for graceful reboot."
                .to_string(),
        );
    }

    let mut diff_lines: Vec<String> = Vec::new();
    if let Some(os) = dietpi_os {
        diff_lines.push(format!(
            "+ [DIETPI_OS] {} -> {} (G_INTERACTIVE=0 /boot/dietpi/dietpi-update 1)",
            os.current_version.as_deref().unwrap_or("current"),
            os.target_version.as_deref().unwrap_or("latest")
        ));
    }
    for pkg in apt_items.iter().take(40) {
        let tag = if pkg.category == "WSH_APT_SECURITY" {
            "[SECURITY]"
        } else {
            "[APT]"
        };
        diff_lines.push(format!(
            "+ {} {} ({} -> {})",
            tag,
            pkg.package_name,
            pkg.current_version.as_deref().unwrap_or("installed"),
            pkg.target_version.as_deref().unwrap_or("latest")
        ));
    }
    if apt_items.len() > 40 {
        diff_lines.push(format!("... and {} more package(s)", apt_items.len() - 40));
    }

    let is_escalated_l2 = configured_mode == AutonomyMode::L2Auto
        && (apt_items.is_empty() || !high_risk_pkgs.is_empty() || reboot_req || dietpi_os.is_some());
    let policy_flag = if configured_mode == AutonomyMode::L2Auto {
        if is_escalated_l2 {
            "ESCALATED_TO_L3_HIGH_RISK"
        } else {
            "SCOPED_L2_AUTO_ELIGIBLE"
        }
    } else {
        "L3_HUMAN_APPROVAL_ONLY"
    };
    let mut blast_flags = vec!["TIER0_CRITICAL", "WSH_HOST_OS", policy_flag];
    if sec_count > 0 {
        blast_flags.push("SECURITY_PATCHES");
    }
    if !high_risk_pkgs.is_empty() {
        blast_flags.push("HIGH_RISK_OS_PKG");
    }
    if reboot_req {
        blast_flags.push("REBOOT_REQUIRED");
    }

    Some(OttoProposalRow {
        id: format!("prop-wsh-apt-{}", &Uuid::new_v4().to_string()[..12]),
        trace_run_id,
        domain: "UPGRADE".to_string(),
        classification: "UPGRADE".to_string(),
        asset_slug: "wsh".to_string(),
        asset_tier: AssetTier::Tier0Critical.as_str().to_string(),
        action_id: "wsh_apt_dist_upgrade".to_string(),
        params_json: json!({
            "aptCount": apt_items.len(),
            "securityCount": sec_count,
            "highRiskPackages": high_risk_pkgs,
            "dietpiCurrent": dietpi_os.and_then(|d| d.current_version.clone()),
            "dietpiTarget": dietpi_os.and_then(|d| d.target_version.clone()),
            "rebootRequired": reboot_req,
            "packages": apt_items.iter().take(40).map(|i| i.package_name.clone()).collect::<Vec<_>>()
        })
        .to_string(),
        title,
        severity: severity.to_string(),
        confidence: 0.97,
        rca_summary: summary_notes.join(" "),
        evidence_json: json!({
            "aptCount": apt_items.len(),
            "securityCount": sec_count,
            "highRiskPackages": high_risk_pkgs,
            "dietpiUpdateAvailable": dietpi_os.and_then(|d| d.target_version.clone()),
            "rebootRequired": reboot_req
        })
        .to_string(),
        diff_preview: Some(diff_lines.join("\n")),
        rollback_plan_json: Some(
            json!({
                "strategy": "Pre-upgrade container/DB state is unaffected; verify Lighttpd, Docker, cloudflared, and 6 apps via post-upgrade smoke test.",
                "requiresRebootCheck": reboot_req || !high_risk_pkgs.is_empty()
            })
            .to_string(),
        ),
        blast_radius_flags_json: json!(blast_flags).to_string(),
        status: status.to_string(),
        snoozed_until: None,
        created_at: now_iso.to_string(),
        decided_at: None,
        executed_at: None,
        verification_result_json: None,
    })
}

/// Returns true if an Upgrade Radar item is a high-impact actionable issue that belongs
/// in the primary default view (Direct Prod Security CVEs, WSH DietPi/APT/Reboot, SSL,
/// cloudflared, Suite Sync drift, or Dockerfile Node base drift), excluding routine non-CVE
/// `npm outdated` patches/minor/major bumps and third-party upstream transitive libraries.
pub fn is_high_impact_actionable_radar_item(item: &OttoUpgradeRadarItemRow) -> bool {
    if item.category == "NPM_CVE" {
        let is_upstream_transitive = item.evidence_json.contains("\"transitive_upstream\"");
        return !is_upstream_transitive;
    }
    matches!(
        item.category.as_str(),
        "WSH_APT_SECURITY"
            | "WSH_APT_STANDARD"
            | "WSH_DIETPI_OS"
            | "WSH_REBOOT_REQUIRED"
            | "CLOUDFLARED"
            | "SSL_CERT"
            | "SUITE_SYNC"
            | "NODE_BASE"
    )
}

pub fn build_upgrade_radar_snapshot_from_db(
    db: &Arc<Mutex<SreDatabase>>,
    trace_run_id: Option<String>,
) -> Result<OttoUpgradeRadarSnapshot, String> {
    let (items, guardrails, verified_patch_counts) = {
        let guard = db.lock().map_err(|_| "DB lock error".to_string())?;
        let items = guard
            .list_otto_upgrade_radar_items(500)
            .map_err(|e| e.to_string())?;
        let guardrails = guard.get_otto_workstation_guardrails();
        let patch_counts = guard
            .list_verified_patch_counts_by_app()
            .unwrap_or_default();
        (items, guardrails, patch_counts)
    };

    let resources = probe_workstation_resources();
    let guardrail_verdict = evaluate_workstation_guardrails(&guardrails, &resources);

    let mut total_open = 0usize;
    let mut stageable_patches = 0usize;
    let mut report_only_minor_major = 0usize;
    let mut infra_and_ssl = 0usize;
    let mut suite_sync_drift = 0usize;
    let mut staged_verified_patches = 0usize;
    let mut snoozed_count = 0usize;
    let mut actionable_high_impact = 0usize;
    let mut prod_cves = 0usize;
    let mut routine_patches = 0usize;
    let mut addressed_count = 0usize;
    let mut last_scanned_at: Option<String> = None;

    for item in &items {
        if last_scanned_at
            .as_deref()
            .map(|prev| item.last_scanned_at.as_str() > prev)
            .unwrap_or(true)
        {
            last_scanned_at = Some(item.last_scanned_at.clone());
        }
        match item.status.as_str() {
            "SNOOZED" => {
                snoozed_count += 1;
                addressed_count += 1;
            }
            "STAGED" => {
                staged_verified_patches += 1;
                addressed_count += 1;
            }
            "RESOLVED" => {
                addressed_count += 1;
            }
            "OPEN" => {
                total_open += 1;
                if is_high_impact_actionable_radar_item(item) {
                    actionable_high_impact += 1;
                }
                if item.category == "NPM_CVE" && !item.evidence_json.contains("\"transitive_upstream\"") {
                    prod_cves += 1;
                }
                if item.category == "NPM_PATCH" {
                    routine_patches += 1;
                }
                if item.stageable {
                    stageable_patches += 1;
                } else if item.category == "NPM_MINOR_MAJOR"
                    || (item.category == "NPM_CVE" && !item.stageable)
                {
                    report_only_minor_major += 1;
                } else if item.category == "SUITE_SYNC" {
                    suite_sync_drift += 1;
                } else {
                    infra_and_ssl += 1;
                }
            }
            _ => {}
        }
    }

    Ok(OttoUpgradeRadarSnapshot {
        items,
        summary: OttoUpgradeRadarSummary {
            total_open,
            stageable_patches,
            report_only_minor_major,
            infra_and_ssl,
            suite_sync_drift,
            staged_verified_patches: staged_verified_patches
                .max(verified_patch_counts.values().copied().sum::<i64>() as usize),
            snoozed_count,
            actionable_high_impact,
            prod_cves,
            routine_patches,
            addressed_count,
            last_scanned_at,
        },
        guardrails,
        resources,
        guardrail_verdict,
        verified_patch_counts,
        trace_run_id,
    })
}

pub async fn run_full_upgrade_radar_scan(
    app: &AppHandle,
    db: &Arc<Mutex<SreDatabase>>,
    runtime: &Arc<OttoRuntimeController>,
    include_wsh_apt: bool,
) -> Result<OttoUpgradeRadarSnapshot, String> {
    let started_ms = std::time::Instant::now();
    let scanned_at = Utc::now().to_rfc3339();

    let trace_run_id = {
        let guard = db.lock().map_err(|_| "DB lock error".to_string())?;
        guard
            .create_otto_trace_run("UPGRADE", "UPGRADE", Some("fleet"), None, None)
            .map_err(|e| e.to_string())?
    };

    runtime.set_phase(
        Some(app),
        OttoRuntimePhase::Sensing,
        "Otto: Scanning Upgrade Radar...",
        None,
        None,
        Some("fleet".to_string()),
        "Running read-only L0 full-stack Upgrade Radar across apps, Sync-SuitePackages, WSH APT, cloudflared, and SSL",
        Some(trace_run_id.clone()),
        false,
    );

    let configured_ws = db
        .lock()
        .ok()
        .and_then(|g| g.get_setting("workspace_root").ok().flatten());
    let suite_root = resolve_suite_workspace_root(configured_ws.as_deref());
    let discovered_apps = discover_suite_apps_internal(db, None).unwrap_or_default();

    // 1. Local app npm audit/outdated + Dockerfile + Sync-SuitePackages (blocking pool)
    let apps_for_scan = discovered_apps.clone();
    let root_for_scan = suite_root.clone();
    let scanned_at_local = scanned_at.clone();
    let mut collected_items = tokio::task::spawn_blocking(move || {
        let mut all = Vec::new();
        for a in &apps_for_scan {
            all.extend(scan_app_npm_and_dockerfile(a, &scanned_at_local));
        }
        all.extend(scan_suite_package_sync_drift(&root_for_scan, &scanned_at_local));
        all
    })
    .await
    .map_err(|e| format!("Upgrade radar local scan panicked: {}", e))?;

    // 2. WSH APT + DietPi OS Core Version + Reboot Required (cached via Suricata-safe 30s snapshot gate)
    let mut apt_scanned = false;
    if include_wsh_apt {
        if let Ok(snap) = fetch_wsh_snapshot(None, None, Some(false)).await {
            apt_scanned = true;
            collected_items.extend(parse_apt_upgradable_lines(
                &snap.apt_upgradable_raw,
                &scanned_at,
            ));
            collected_items.extend(parse_wsh_os_and_reboot_items(
                &snap.dietpi_version,
                &snap.dietpi_update_available,
                snap.reboot_required,
                &scanned_at,
            ));
        }
    }

    // 3. cloudflared version check (ETag + 55m cache, zero SSH)
    let cf_status = check_cloudflare_tunnel_version_internal(None, false, db).await;
    if cf_status.update_available {
        collected_items.push(OttoUpgradeRadarItemRow {
            id: "infra:cloudflared:version".to_string(),
            asset_slug: "wsh".to_string(),
            asset_name: "Cloudflare Tunnel (cloudflared)".to_string(),
            hosting_target: "wsh-docker-service".to_string(),
            category: "CLOUDFLARED".to_string(),
            package_name: "cloudflared".to_string(),
            current_version: cf_status.running_version.clone(),
            target_version: cf_status.latest_version.clone(),
            semver_change: "INFRA".to_string(),
            severity: "MEDIUM".to_string(),
            stageable: false,
            advisory_summary: format!(
                "New cloudflared release available ({} -> {}). Review and apply via L3 WSH Tunnel rollout.",
                cf_status.running_version.as_deref().unwrap_or("unknown"),
                cf_status.latest_version.as_deref().unwrap_or("latest")
            ),
            evidence_json: json!({
                "releaseUrl": cf_status.release_url,
                "publishedAt": cf_status.published_at,
                "source": cf_status.source
            })
            .to_string(),
            status: "OPEN".to_string(),
            snoozed_until: None,
            staged_proposal_id: None,
            last_scanned_at: scanned_at.clone(),
            created_at: scanned_at.clone(),
        });
    }

    // 4. SSL Fleet expiry & drift check (7 domains)
    if let Ok(ssl_fleet) = get_ssl_fleet_status(None).await {
        for item in ssl_fleet.items {
            let needs_attention = matches!(
                item.live_cert.status,
                SslHealthStatus::ExpiringSoon | SslHealthStatus::Critical | SslHealthStatus::Expired
            ) || matches!(
                item.local_cert.status,
                SslHealthStatus::ExpiringSoon | SslHealthStatus::Critical | SslHealthStatus::Expired
            ) || item.drift_status == CertificateDriftStatus::DriftDetected;

            if needs_attention {
                let min_days = item.live_cert.days_remaining.min(item.local_cert.days_remaining);
                let sev = if min_days <= 14
                    || matches!(
                        item.live_cert.status,
                        SslHealthStatus::Critical | SslHealthStatus::Expired
                    ) {
                    "HIGH"
                } else {
                    "MEDIUM"
                };
                collected_items.push(OttoUpgradeRadarItemRow {
                    id: format!("infra:ssl:{}", item.domain),
                    asset_slug: item.device_key.clone(),
                    asset_name: item.display_name.clone(),
                    hosting_target: "wsh-host".to_string(),
                    category: "SSL_CERT".to_string(),
                    package_name: item.domain.clone(),
                    current_version: Some(format!("{}d remaining", min_days)),
                    target_version: Some("Renewed (90d)".to_string()),
                    semver_change: "INFRA".to_string(),
                    severity: sev.to_string(),
                    stageable: false,
                    advisory_summary: format!(
                        "SSL certificate for {} has {}d remaining (drift={:?}). Eligible for unattended Get-SSLCerts renewal.",
                        item.domain, min_days, item.drift_status
                    ),
                    evidence_json: json!({
                        "domain": item.domain,
                        "liveDaysRemaining": item.live_cert.days_remaining,
                        "localDaysRemaining": item.local_cert.days_remaining,
                        "driftStatus": item.drift_status
                    })
                    .to_string(),
                    status: "OPEN".to_string(),
                    snoozed_until: None,
                    staged_proposal_id: None,
                    last_scanned_at: scanned_at.clone(),
                    created_at: scanned_at.clone(),
                });
            }
        }
    }

    let elapsed_ms = started_ms.elapsed().as_millis() as i64;
    let total_found = collected_items.len();

    if let Ok(guard) = db.lock() {
        let _ = guard.reconcile_otto_upgrade_radar_items(&collected_items, &scanned_at);
        let _ = guard.supersede_stale_worktree_shadow_proposals();

        // Automatically stage deduplicated WSH APT/DietPi proposal (SHADOW_LOGGED or PENDING_APPROVAL per policy)
        let existing_proposals = guard.list_otto_proposals(100).unwrap_or_default();
        let now_str = Utc::now().to_rfc3339();
        let has_active_wsh = existing_proposals.iter().any(|p| {
            p.action_id == "wsh_apt_dist_upgrade"
                && p.asset_slug.eq_ignore_ascii_case("wsh")
                && (matches!(p.status.as_str(), "PENDING_APPROVAL" | "SHADOW_LOGGED")
                    || (p.status == "SNOOZED"
                        && p.snoozed_until
                            .as_deref()
                            .map(|u| u > now_str.as_str())
                            .unwrap_or(false)))
        });
        if !has_active_wsh {
            let wsh_mode = guard
                .list_otto_policies()
                .ok()
                .and_then(|list| {
                    list.into_iter()
                        .find(|p| p.action_id == "wsh_apt_dist_upgrade")
                        .and_then(|p| AutonomyMode::parse(&p.mode))
                })
                .unwrap_or(AutonomyMode::L3Approval);
            let gr = guard.get_otto_workstation_guardrails();
            let should_stage_proposal = if wsh_mode == AutonomyMode::L2Auto {
                if gr.wsh_escalate_high_risk_apt {
                    let apt_items: Vec<&OttoUpgradeRadarItemRow> = collected_items
                        .iter()
                        .filter(|i| matches!(i.category.as_str(), "WSH_APT_SECURITY" | "WSH_APT_STANDARD"))
                        .collect();
                    let high_risk_pkgs = extract_high_risk_apt_packages(&collected_items);
                    let reboot_req = collected_items
                        .iter()
                        .any(|i| i.category == "WSH_REBOOT_REQUIRED");
                    let params_val = json!({
                        "aptCount": apt_items.len(),
                        "highRiskPackages": high_risk_pkgs,
                        "rebootRequired": reboot_req,
                        "packages": apt_items.iter().take(40).map(|i| i.package_name.clone()).collect::<Vec<_>>()
                    });
                    crate::otto_policy::evaluate_wsh_apt_l2_eligibility(&params_val).is_err()
                } else {
                    false
                }
            } else {
                true
            };
            if should_stage_proposal {
                if let Some(prop) = build_wsh_upgrade_proposal_row(
                    &collected_items,
                    wsh_mode,
                    Some(trace_run_id.clone()),
                    &scanned_at,
                ) {
                    let _ = guard.insert_otto_proposal(&prop);
                }
            }
        }

        let _ = guard.append_otto_trace_step(
            &trace_run_id,
            0,
            "SENSE",
            &format!(
                "Full-Stack Upgrade Radar scanned {} apps (WSH APT={}, cloudflared={}, SSL)",
                discovered_apps.len(),
                apt_scanned,
                cf_status.update_available
            ),
            "OK",
            elapsed_ms,
            None,
            Some(
                &json!({
                    "appsScanned": discovered_apps.len(),
                    "itemsFound": total_found,
                    "wshAptIncluded": apt_scanned,
                    "cloudflaredUpdateAvailable": cf_status.update_available
                })
                .to_string(),
            ),
        );
        let _ = guard.complete_otto_trace_run(
            &trace_run_id,
            "COMPLETED",
            None,
            None,
            0,
            0,
            0,
            elapsed_ms,
            &format!(
                "Upgrade Radar completed across {} apps: {} open findings",
                discovered_apps.len(),
                total_found
            ),
            None,
        );
        let _ = guard.append_otto_audit(
            "UPGRADE_RADAR_SCAN",
            Some("stage_worktree_patch"),
            Some("fleet"),
            "OK",
            &format!(
                "Upgrade Radar scanned {} apps and reconciled {} findings",
                discovered_apps.len(),
                total_found
            ),
            Some(&trace_run_id),
        );
        // Honor configurable trace retention window opportunistically
        let gr = guard.get_otto_workstation_guardrails();
        let _ = guard.prune_old_otto_traces(gr.trace_retention_days, gr.max_trace_runs);
    }

    sync_runtime_idle(app, db, runtime);
    build_upgrade_radar_snapshot_from_db(db, Some(trace_run_id))
}

/// Refreshes local-repo Upgrade Radar items (`NPM_CVE`, `NPM_PATCH`, `NPM_MINOR_MAJOR`,
/// `NODE_BASE`) for a single `app_slug` (for example right when a post-deploy soak starts or
/// completes `HEALTHY_VERIFIED`), superseding stale Shadow proposals and auto-resolving stale
/// Antigravity MCP handoff packets without altering `OttoRuntimeController`'s active soak phase.
pub async fn refresh_upgrade_radar_for_app(
    app: &AppHandle,
    db: &Arc<Mutex<SreDatabase>>,
    app_slug: &str,
    trigger_reason: &str,
) -> Result<usize, String> {
    let slug = app_slug.trim().to_ascii_lowercase();
    if slug.is_empty() {
        return Ok(0);
    }

    let discovered_apps = discover_suite_apps_internal(db, None).unwrap_or_default();
    let Some(target_app) = discovered_apps
        .into_iter()
        .find(|a| a.manifest.slug.eq_ignore_ascii_case(&slug))
    else {
        return Ok(0);
    };

    let scanned_at = Utc::now().to_rfc3339();
    let scanned_at_local = scanned_at.clone();
    let collected_items = tokio::task::spawn_blocking(move || {
        scan_app_npm_and_dockerfile(&target_app, &scanned_at_local)
    })
    .await
    .map_err(|e| format!("App upgrade radar scan panicked: {}", e))?;

    let open_count = collected_items.len();
    let (resolved_items, superseded, resolved_handoffs) = {
        let guard = db.lock().map_err(|_| "DB lock poisoned".to_string())?;
        let resolved_items = guard
            .reconcile_otto_upgrade_radar_items_for_app(&slug, &collected_items, &scanned_at)
            .unwrap_or(0);
        let superseded = guard.supersede_stale_worktree_shadow_proposals().unwrap_or(0);
        let resolved_handoffs = guard.resolve_stale_handoff_packets().unwrap_or(0);
        let _ = guard.append_otto_audit(
            "UPGRADE_RADAR_APP_REFRESH",
            Some("upgrade_radar"),
            Some(&slug),
            "OK",
            &format!(
                "App Upgrade Radar refresh ({}) for '{}': {} open item(s), {} resolved item(s), {} superseded proposal(s), {} resolved handoff(s)",
                trigger_reason, slug, open_count, resolved_items, superseded, resolved_handoffs
            ),
            None,
        );
        (resolved_items, superseded, resolved_handoffs)
    };

    let _ = app.emit(
        "sre://agent-upgrade-radar-updated",
        json!({
            "appSlug": slug,
            "trigger": trigger_reason,
            "openItems": open_count,
            "resolvedItems": resolved_items,
            "proposalsSuperseded": superseded,
            "handoffsResolved": resolved_handoffs
        }),
    );
    if resolved_handoffs > 0 {
        let _ = app.emit(
            "sre://agent-handoffs-updated",
            json!({ "appSlug": slug, "resolvedCount": resolved_handoffs }),
        );
    }

    Ok(resolved_items)
}

fn sync_runtime_idle(
    app: &AppHandle,
    db: &Arc<Mutex<SreDatabase>>,
    runtime: &Arc<OttoRuntimeController>,
) {
    if let Ok(guard) = db.lock() {
        if let Ok(st) = guard.get_otto_state() {
            let pending = guard.count_pending_otto_approvals().unwrap_or(0);
            let active_soaks = guard.count_active_otto_soaks().unwrap_or(0);
            runtime.sync_from_db_state(
                Some(app),
                st.kill_switch_active,
                &st.circuit_breaker_state,
                pending,
                active_soaks,
                st.daily_t1_calls,
                st.daily_t2_calls,
                st.dropped_noise_24h_count,
            );
        }
    }
}

// ============================================================================
// Unified Console Dock Streaming Helper for Worktree Staging & L3 Upgrades
// ============================================================================

fn emit_upgrade_stream_start(
    app: &AppHandle,
    job_id: &str,
    title: &str,
    app_slug: &str,
    is_human_approved_l3: bool,
) {
    let _ = app.emit(
        "sre://agent-stream-start",
        json!({
            "id": job_id,
            "title": scrub_secrets(title),
            "appSlug": app_slug,
            "source": if is_human_approved_l3 { "ui" } else { "agent" },
            "autoOpenTier": if is_human_approved_l3 { "A" } else { "C" },
            "pageScope": "agent"
        }),
    );
}

fn emit_upgrade_stream_line(app: &AppHandle, job_id: &str, line: &str) {
    let _ = app.emit(
        "sre://agent-stream-line",
        json!({
            "id": job_id,
            "line": scrub_secrets(line)
        }),
    );
}

fn emit_upgrade_stream_end(app: &AppHandle, job_id: &str, exit_code: i32) {
    let _ = app.emit(
        "sre://agent-stream-end",
        json!({
            "id": job_id,
            "exitCode": exit_code
        }),
    );
}

async fn run_streamed_step(
    app: &AppHandle,
    job_manager: &Arc<JobManager>,
    job_id: &str,
    program: &str,
    args: &[String],
    working_dir: &Path,
    timeout_secs: u64,
) -> Result<(i32, String), String> {
    emit_upgrade_stream_line(
        app,
        job_id,
        &format!(
            "[OTTO EXEC] ({}) {} {}",
            working_dir.display(),
            program,
            args.join(" ")
        ),
    );

    let mut cmd = Command::new(program);
    cmd.args(args)
        .current_dir(working_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(target_os = "windows")]
    {
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn '{}': {}", program, e))?;

    if let Some(pid) = child.id() {
        job_manager.attach_pid(job_id, pid).await;
    }

    let captured = Arc::new(Mutex::new(Vec::<String>::new()));
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let app_out = app.clone();
    let jid_out = job_id.to_string();
    let cap_out = Arc::clone(&captured);
    let out_task = tokio::spawn(async move {
        if let Some(s) = stdout {
            let mut reader = BufReader::new(s).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                let clean = scrub_secrets(&line);
                emit_upgrade_stream_line(&app_out, &jid_out, &clean);
                if let Ok(mut buf) = cap_out.lock() {
                    if buf.len() < 160 {
                        buf.push(clean);
                    }
                }
            }
        }
    });

    let app_err = app.clone();
    let jid_err = job_id.to_string();
    let cap_err = Arc::clone(&captured);
    let err_task = tokio::spawn(async move {
        if let Some(s) = stderr {
            let mut reader = BufReader::new(s).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                let clean = scrub_secrets(&line);
                emit_upgrade_stream_line(&app_err, &jid_err, &clean);
                if let Ok(mut buf) = cap_err.lock() {
                    if buf.len() < 160 {
                        buf.push(clean);
                    }
                }
            }
        }
    });

    let wait_res = tokio::time::timeout(
        std::time::Duration::from_secs(timeout_secs),
        child.wait(),
    )
    .await;

    let exit_code = match wait_res {
        Ok(Ok(status)) => status.code().unwrap_or(-1),
        Ok(Err(e)) => {
            return Err(format!("Subprocess wait failed: {}", e));
        }
        Err(_) => {
            let _ = child.kill().await;
            let _ = job_manager.abort_job(job_id).await;
            emit_upgrade_stream_line(
                app,
                job_id,
                &format!("[WORKTREE TIMEOUT] Exceeded {}s limit", timeout_secs),
            );
            -124
        }
    };

    let _ = out_task.await;
    let _ = err_task.await;

    let output = captured
        .lock()
        .map(|v| v.join("\n"))
        .unwrap_or_default();

    Ok((exit_code, scrub_secrets(&output)))
}

// ============================================================================
// Core Isolated Worktree Helper (Shared by Production & Rust Integration Tests)
// ============================================================================

/// Creates a detached Git worktree strictly inside `worktrees_root` (never touching the live
/// repo's working tree or index), invokes `mutate_and_verify(&worktree_path)`, captures `git diff`,
/// and guarantees cleanup of the worktree in all exit paths.
pub fn run_ephemeral_worktree_transaction<F, T>(
    live_repo: &Path,
    worktrees_root: &Path,
    worktree_name: &str,
    work_fn: F,
) -> Result<(T, String), String>
where
    F: FnOnce(&Path) -> Result<T, String>,
{
    let wt_path = validate_worktree_path_jailed(worktrees_root, worktree_name)?;
    let live_str = live_repo.to_string_lossy().to_string();
    let wt_str = wt_path.to_string_lossy().to_string();

    let add_res = run_readonly_cmd_capture(
        "git",
        &["-C", &live_str, "worktree", "add", "--detach", &wt_str, "HEAD"],
        None,
    )
    .ok_or_else(|| "Failed to invoke git worktree add".to_string())?;

    if add_res.0 != 0 {
        return Err(format!(
            "git worktree add failed (exit {}): {}",
            add_res.0,
            scrub_secrets(&add_res.2)
        ));
    }

    let work_outcome = work_fn(&wt_path);
    let diff_text = run_readonly_cmd_capture("git", &["-C", &wt_str, "diff"], None)
        .map(|(_, out, _)| scrub_secrets(&out))
        .unwrap_or_default();

    // Guaranteed cleanup in all paths
    let _ = run_readonly_cmd_capture(
        "git",
        &["-C", &live_str, "worktree", "remove", "--force", &wt_str],
        None,
    );
    if wt_path.exists() {
        let _ = fs::remove_dir_all(&wt_path);
    }
    let _ = run_readonly_cmd_capture("git", &["-C", &live_str, "worktree", "prune"], None);

    match work_outcome {
        Ok(val) => Ok((val, diff_text)),
        Err(e) => Err(e),
    }
}

// ============================================================================
// Full Isolated Worktree Staging Orchestrator (L1 — Zero Live Repo Mutation)
// ============================================================================

#[allow(clippy::too_many_arguments)]
pub async fn stage_worktree_patch_in_sandbox(
    app: &AppHandle,
    db: &Arc<Mutex<SreDatabase>>,
    runtime: &Arc<OttoRuntimeController>,
    job_manager: &Arc<JobManager>,
    app_slug: &str,
    radar_item_id: Option<&str>,
    package_name: Option<&str>,
    current_version: Option<&str>,
    target_version: Option<&str>,
    skip_verify_local: bool,
) -> Result<WorktreeStagingResult, String> {
    let started_ms = std::time::Instant::now();
    let now_iso = Utc::now().to_rfc3339();

    let trace_run_id = {
        let guard = db.lock().map_err(|_| "DB lock error".to_string())?;
        guard
            .create_otto_trace_run("UPGRADE", "UPGRADE", Some(app_slug), None, None)
            .map_err(|e| e.to_string())?
    };

    // Resolve radar item if supplied
    let radar_item = if let Some(rid) = radar_item_id {
        db.lock()
            .ok()
            .and_then(|g| g.get_otto_upgrade_radar_item_by_id(rid).ok().flatten())
    } else {
        None
    };

    let eff_pkg = package_name
        .map(|s| s.to_string())
        .or_else(|| radar_item.as_ref().map(|r| r.package_name.clone()));
    let eff_cur = current_version
        .map(|s| s.to_string())
        .or_else(|| radar_item.as_ref().and_then(|r| r.current_version.clone()));
    let eff_tgt = target_version
        .map(|s| s.to_string())
        .or_else(|| radar_item.as_ref().and_then(|r| r.target_version.clone()));
    let is_audit_fix = radar_item
        .as_ref()
        .map(|r| r.category == "NPM_CVE" && eff_tgt.is_none())
        .unwrap_or(false);

    // 1. SemVer Major/Minor Lock pre-check (compile-time safety gate)
    if let Some(ref ri) = radar_item {
        if !ri.stageable {
            let reason = format!(
                "L4-03 SemVer Lock: '{}' ({} -> {}) is marked Report-Only ({}) and cannot be auto-staged.",
                ri.package_name,
                ri.current_version.as_deref().unwrap_or("?"),
                ri.target_version.as_deref().unwrap_or("?"),
                ri.semver_change
            );
            record_staging_block(db, &trace_run_id, app_slug, &reason, started_ms);
            return Ok(WorktreeStagingResult {
                status: "BLOCKED_POLICY".to_string(),
                summary: reason,
                app_slug: app_slug.to_string(),
                package_name: eff_pkg,
                target_version: eff_tgt,
                trace_run_id,
                proposal_id: None,
                handoff_packet_id: None,
                diff_preview: None,
                defer_reasons: vec![],
                verification_json: json!({ "blocked": true, "rule": "L4-03" }).to_string(),
            });
        }
    }

    if let (Some(ref c), Some(ref t)) = (&eff_cur, &eff_tgt) {
        let (sc, ok) = classify_semver_change(c, t);
        if !ok {
            let reason = format!(
                "L4-03 SemVer Major/Minor Lock rejected staging {} ({} -> {}, {}). Only PATCH bumps are stageable.",
                eff_pkg.as_deref().unwrap_or("package"),
                c,
                t,
                sc
            );
            record_staging_block(db, &trace_run_id, app_slug, &reason, started_ms);
            return Ok(WorktreeStagingResult {
                status: "BLOCKED_POLICY".to_string(),
                summary: reason,
                app_slug: app_slug.to_string(),
                package_name: eff_pkg,
                target_version: eff_tgt,
                trace_run_id,
                proposal_id: None,
                handoff_packet_id: None,
                diff_preview: None,
                defer_reasons: vec![],
                verification_json: json!({ "blocked": true, "semverChange": sc }).to_string(),
            });
        }
    }

    // 2. Policy Kernel evaluation
    let (kill_switch, breaker, policy_mode, guardrails) = {
        let guard = db.lock().map_err(|_| "DB lock error".to_string())?;
        let st = guard.get_otto_state().map_err(|e| e.to_string())?;
        let policies = guard.list_otto_policies().map_err(|e| e.to_string())?;
        let mode = policies
            .iter()
            .find(|p| p.action_id == "stage_worktree_patch")
            .and_then(|p| AutonomyMode::parse(&p.mode))
            .unwrap_or(AutonomyMode::Shadow);
        let gr = guard.get_otto_workstation_guardrails();
        (st.kill_switch_active, st.circuit_breaker_state, mode, gr)
    };

    let proposed_bump = match (&eff_cur, &eff_tgt) {
        (Some(c), Some(t)) => Some((c.clone(), t.clone())),
        _ => None,
    };

    let policy_decision = evaluate_policy_decision(&PolicyEvalRequest {
        action_id: "stage_worktree_patch".to_string(),
        asset_slug: app_slug.to_string(),
        asset_tier: AssetTier::Tier1ChildApp,
        configured_mode: policy_mode,
        kill_switch_active: kill_switch,
        circuit_breaker_tripped: breaker == "TRIPPED",
        has_db_migration: false,
        classification: Some("UPGRADE".to_string()),
        raw_payload_text: format!(
            "stage_worktree_patch {} {} {}",
            app_slug,
            eff_pkg.as_deref().unwrap_or("audit-fix"),
            eff_tgt.as_deref().unwrap_or("")
        ),
        target_ips: vec![],
        target_asns: vec![],
        target_paths: vec![],
        protected_ips: vec![],
        protected_asns: vec![],
        proposed_semver_bump: proposed_bump,
        wsh_escalate_high_risk_apt: false,
    });

    if matches!(
        policy_decision.verdict,
        PolicyVerdict::DenyL4HardBlocked
            | PolicyVerdict::DenyKillSwitch
            | PolicyVerdict::DenyCircuitBreaker
    ) {
        record_staging_block(
            db,
            &trace_run_id,
            app_slug,
            &policy_decision.reason,
            started_ms,
        );
        return Ok(WorktreeStagingResult {
            status: "BLOCKED_POLICY".to_string(),
            summary: policy_decision.reason,
            app_slug: app_slug.to_string(),
            package_name: eff_pkg,
            target_version: eff_tgt,
            trace_run_id,
            proposal_id: None,
            handoff_packet_id: None,
            diff_preview: None,
            defer_reasons: vec![],
            verification_json: json!({ "blocked": true, "verdict": policy_decision.verdict })
                .to_string(),
        });
    }

    // 3. Workstation Resource Guardrail Check (Battery, CPU > 80%, Disk < 15GB)
    let resources = probe_workstation_resources();
    let verdict = evaluate_workstation_guardrails(&guardrails, &resources);
    if !verdict.allowed {
        let reason = format!(
            "Deferred isolated worktree staging for '{}': {}",
            app_slug,
            verdict.defer_reasons.join(" ")
        );
        let elapsed_ms = started_ms.elapsed().as_millis() as i64;
        if let Ok(guard) = db.lock() {
            let _ = guard.append_otto_trace_step(
                &trace_run_id,
                0,
                "STAGE0_GATE",
                "Workstation Resource Guardrails deferred worktree staging",
                "DEFERRED",
                elapsed_ms,
                None,
                Some(
                    &json!({
                        "resources": resources,
                        "guardrails": guardrails,
                        "deferReasons": verdict.defer_reasons
                    })
                    .to_string(),
                ),
            );
            let _ = guard.complete_otto_trace_run(
                &trace_run_id,
                "DEFERRED",
                None,
                None,
                0,
                0,
                0,
                elapsed_ms,
                &reason,
                None,
            );
            let _ = guard.append_otto_audit(
                "WORKTREE_DEFERRED",
                Some("stage_worktree_patch"),
                Some(app_slug),
                "DEFERRED",
                &reason,
                Some(&trace_run_id),
            );
        }
        return Ok(WorktreeStagingResult {
            status: "DEFERRED_GUARDRAIL".to_string(),
            summary: reason,
            app_slug: app_slug.to_string(),
            package_name: eff_pkg,
            target_version: eff_tgt,
            trace_run_id,
            proposal_id: None,
            handoff_packet_id: None,
            diff_preview: None,
            defer_reasons: verdict.defer_reasons,
            verification_json: json!({ "deferred": true, "resources": resources }).to_string(),
        });
    }

    // 4. Build safe npm --ignore-scripts command before touching disk
    let npm_args = build_safe_npm_patch_args(
        eff_pkg.as_deref(),
        eff_tgt.as_deref(),
        is_audit_fix,
    )?;

    // 5. Discover live repository path
    let apps = discover_suite_apps_internal(db, None).unwrap_or_default();
    let target_app = apps
        .iter()
        .find(|a| {
            a.manifest.slug.eq_ignore_ascii_case(app_slug)
                || a.manifest
                    .app_id
                    .as_deref()
                    .map(|id| id.eq_ignore_ascii_case(app_slug))
                    .unwrap_or(false)
        })
        .ok_or_else(|| format!("Suite app '{}' not discovered in workspace", app_slug))?
        .clone();

    let live_repo = PathBuf::from(&target_app.workspace_path);
    let wt_root = resolve_agent_worktrees_root();
    let all_repo_paths: Vec<PathBuf> = apps
        .iter()
        .map(|a| PathBuf::from(&a.workspace_path))
        .collect();
    let _ = prune_stale_worktrees_in_dir(
        &wt_root,
        guardrails.max_worktree_age_days,
        guardrails.max_worktree_disk_gb,
        &all_repo_paths,
    );

    let wt_name = format!(
        "{}-{}",
        app_slug
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .collect::<String>(),
        &Uuid::new_v4().to_string()[..8]
    );
    let wt_path = validate_worktree_path_jailed(&wt_root, &wt_name)?;

    // 6. Acquire single-build WorktreeSandbox mutex & start Tier C quiet Console Dock stream
    let job_id = format!("otto-worktree-{}-{}", app_slug, Utc::now().timestamp_millis());
    job_manager
        .register_job(JobStatus {
            id: job_id.clone(),
            label: format!("Otto Worktree Stage: {}", app_slug),
            lock_type: ResourceLock::WorktreeSandbox,
            status: "queued".to_string(),
            pid: None,
            started_at: now_iso.clone(),
            completed_at: None,
            exit_code: None,
        })
        .await;

    let maybe_lock = job_manager.get_lock(ResourceLock::WorktreeSandbox).await;
    let _lock_guard = match &maybe_lock {
        Some(arc) => Some(arc.lock().await),
        None => None,
    };

    emit_upgrade_stream_start(
        app,
        &job_id,
        &format!(
            "Otto Isolated Worktree Stage: {} ({})",
            target_app.manifest.display_name,
            eff_pkg.as_deref().unwrap_or("npm audit fix")
        ),
        app_slug,
        false, // L1 background staging -> Tier C quiet live ticker!
    );

    runtime.set_phase(
        Some(app),
        OttoRuntimePhase::Staging,
        format!("Otto: Staging Worktree ({})...", app_slug),
        None,
        None,
        Some(app_slug.to_string()),
        format!(
            "Staging {} in isolated %LOCALAPPDATA% worktree with --ignore-scripts",
            eff_pkg.as_deref().unwrap_or("patch")
        ),
        Some(trace_run_id.clone()),
        false,
    );

    let live_str = live_repo.to_string_lossy().to_string();
    let wt_str = wt_path.to_string_lossy().to_string();

    // Step A: git worktree add --detach <wt_path> HEAD
    let (add_code, add_out) = run_streamed_step(
        app,
        job_manager,
        &job_id,
        "git",
        &[
            "-C".to_string(),
            live_str.clone(),
            "worktree".to_string(),
            "add".to_string(),
            "--detach".to_string(),
            wt_str.clone(),
            "HEAD".to_string(),
        ],
        &wt_root,
        60,
    )
    .await?;

    if add_code != 0 {
        emit_upgrade_stream_end(app, &job_id, add_code);
        job_manager.update_completion(&job_id, Some(add_code), false).await;
        sync_runtime_idle(app, db, runtime);
        return Err(format!("Failed to create isolated worktree: {}", add_out));
    }

    let mut step_logs: Vec<String> = Vec::new();
    let mut all_passed = true;
    let mut failure_stage: Option<String> = None;
    let mut diff_preview = String::new();
    let mut tsc_exit = -1;
    let mut vitest_exit = -1;
    let mut verify_local_exit = 0;

    let npm_bin = if cfg!(windows) { "npm.cmd" } else { "npm" };
    let npx_bin = if cfg!(windows) { "npx.cmd" } else { "npx" };

    // Snapshot pre-patch package.json
    let before_pkg_json = fs::read_to_string(wt_path.join("package.json")).unwrap_or_default();

    // Step B: Apply patch strictly with --ignore-scripts
    let (npm_code, npm_out) =
        run_streamed_step(app, job_manager, &job_id, npm_bin, &npm_args, &wt_path, 180).await?;
    step_logs.push(format!("=== npm {} (exit {}) ===\n{}", npm_args.join(" "), npm_code, npm_out));
    if npm_code != 0 {
        all_passed = false;
        failure_stage = Some("npm --ignore-scripts patch".to_string());
    }

    // Step C: Assert SemVer Major/Minor Lock on resulting package.json
    if all_passed {
        let after_pkg_json = fs::read_to_string(wt_path.join("package.json")).unwrap_or_default();
        if let Err(lock_err) = assert_no_major_minor_manifest_bump(&before_pkg_json, &after_pkg_json) {
            all_passed = false;
            failure_stage = Some(lock_err.clone());
            emit_upgrade_stream_line(app, &job_id, &format!("[L4-03 BLOCKED] {}", lock_err));
            step_logs.push(format!("=== SemVer Lock Violation ===\n{}", lock_err));
        }
    }

    // Step C2: Fast offline lockfile referential integrity check (catches npm 11 vs npm 10 drift)
    if all_passed {
        let lock_path = wt_path.join("package-lock.json");
        if lock_path.exists() {
            if let Ok(lock_json) = fs::read_to_string(&lock_path) {
                if let Err(ref_err) = check_lockfile_referential_integrity(&lock_json) {
                    all_passed = false;
                    failure_stage = Some("lockfile referential integrity".to_string());
                    emit_upgrade_stream_line(
                        app,
                        &job_id,
                        &format!("[LOCKFILE GATE FAILED] {}", ref_err),
                    );
                    step_logs.push(format!(
                        "=== Lockfile Referential Integrity Failure ===\n{}",
                        ref_err
                    ));
                }
            }
        }
    }

    // Capture git diff inside worktree before cleanup
    if let Some((_, raw_diff, _)) = run_readonly_cmd_capture("git", &["-C", &wt_str, "diff"], None) {
        let clean_diff = scrub_secrets(&raw_diff);
        diff_preview = if clean_diff.len() > 24_000 {
            format!("{}...\n[truncated at 24KB]", &clean_diff[..24_000])
        } else {
            clean_diff
        };
    }

    // Step D: Typecheck (next typegen if Next.js + tsc --noEmit)
    if all_passed {
        if before_pkg_json.contains("\"next\"") {
            let _ = run_streamed_step(
                app,
                job_manager,
                &job_id,
                npx_bin,
                &["next".to_string(), "typegen".to_string()],
                &wt_path,
                90,
            )
            .await;
        }
        let (code, out) = run_streamed_step(
            app,
            job_manager,
            &job_id,
            npx_bin,
            &["tsc".to_string(), "--noEmit".to_string()],
            &wt_path,
            120,
        )
        .await?;
        tsc_exit = code;
        step_logs.push(format!("=== tsc --noEmit (exit {}) ===\n{}", code, out));
        if code != 0 {
            all_passed = false;
            failure_stage = Some("tsc --noEmit".to_string());
        }
    }

    // Step E: Vitest unit suite
    if all_passed && before_pkg_json.contains("\"vitest\"") {
        let (code, out) = run_streamed_step(
            app,
            job_manager,
            &job_id,
            npx_bin,
            &[
                "vitest".to_string(),
                "run".to_string(),
                "--pool=forks".to_string(),
            ],
            &wt_path,
            180,
        )
        .await?;
        vitest_exit = code;
        step_logs.push(format!("=== vitest run (exit {}) ===\n{}", code, out));
        if code != 0 {
            all_passed = false;
            failure_stage = Some("vitest run".to_string());
        }
    } else if all_passed {
        vitest_exit = 0;
    }

    // Step F: Zero-SSH local container readiness proof (`deploy-docker.ps1 -VerifyLocal -Fast`)
    if all_passed
        && !skip_verify_local
        && target_app.manifest.hosting_target == "wsh-docker"
        && wt_path.join("deploy-docker.ps1").exists()
    {
        let (code, out) = run_streamed_step(
            app,
            job_manager,
            &job_id,
            "pwsh.exe",
            &[
                "-NoProfile".to_string(),
                "-ExecutionPolicy".to_string(),
                "Bypass".to_string(),
                "-File".to_string(),
                ".\\deploy-docker.ps1".to_string(),
                "-VerifyLocal".to_string(),
                "-Fast".to_string(),
            ],
            &wt_path,
            420,
        )
        .await?;
        verify_local_exit = code;
        step_logs.push(format!(
            "=== deploy-docker.ps1 -VerifyLocal -Fast (exit {}) ===\n{}",
            code, out
        ));
        if code != 0 {
            all_passed = false;
            failure_stage = Some("deploy-docker.ps1 -VerifyLocal".to_string());
        }
    } else if all_passed && !skip_verify_local && wt_path.join("package-lock.json").exists() {
        let node_major_opt = resolve_target_node_major(&wt_path).or_else(|| {
            if target_app.manifest.hosting_target == "cloudflare-pages" {
                Some(22)
            } else {
                None
            }
        });
        if let Some(node_major) = node_major_opt {
            let docker_args = build_docker_npm_ci_lockfile_check_args(
                &wt_path.join("package.json"),
                &wt_path.join("package-lock.json"),
                node_major,
            );
            let (code, out) = run_streamed_step(
                app,
                job_manager,
                &job_id,
                "docker",
                &docker_args,
                &wt_path,
                120,
            )
            .await?;
            verify_local_exit = code;
            step_logs.push(format!(
                "=== node:{}-alpine npm ci --dry-run (exit {}) ===\n{}",
                node_major, code, out
            ));
            if code != 0 {
                all_passed = false;
                failure_stage = Some(format!("node:{}-alpine npm ci --dry-run", node_major));
            }
        }
    }

    // Step G: Guaranteed isolated worktree removal (live repo stays 100% untouched!)
    emit_upgrade_stream_line(
        app,
        &job_id,
        &format!("[WORKTREE CLEANUP] Removing isolated worktree {}", wt_path.display()),
    );
    let _ = run_readonly_cmd_capture(
        "git",
        &["-C", &live_str, "worktree", "remove", "--force", &wt_str],
        None,
    );
    if wt_path.exists() {
        let _ = fs::remove_dir_all(&wt_path);
    }
    let _ = run_readonly_cmd_capture("git", &["-C", &live_str, "worktree", "prune"], None);

    let final_exit = if all_passed { 0 } else { 1 };
    emit_upgrade_stream_end(app, &job_id, final_exit);
    job_manager
        .update_completion(&job_id, Some(final_exit), false)
        .await;

    let elapsed_ms = started_ms.elapsed().as_millis() as i64;
    let verification_json = json!({
        "verified": all_passed,
        "isolatedWorktreePath": wt_str,
        "liveRepoUntouched": true,
        "ignoreScriptsEnforced": true,
        "tscExit": tsc_exit,
        "vitestExit": vitest_exit,
        "verifyLocalExit": verify_local_exit,
        "failureStage": failure_stage,
        "durationMs": elapsed_ms,
        "completedAt": Utc::now().to_rfc3339()
    })
    .to_string();

    let (status, summary, proposal_id, handoff_packet_id) = if all_passed {
        if diff_preview.trim().is_empty() {
            (
                "NO_CHANGES".to_string(),
                format!(
                    "Isolated worktree staging for '{}' completed cleanly with no manifest/lockfile diff.",
                    app_slug
                ),
                None,
                None,
            )
        } else {
            let pid = format!("prop-patch-{}", &Uuid::new_v4().to_string()[..12]);
            let title = format!(
                "Verified Patch Ready: {} ({} -> {})",
                target_app.manifest.display_name,
                eff_pkg.as_deref().unwrap_or("npm security fix"),
                eff_tgt.as_deref().unwrap_or("patched")
            );
            let proposal = OttoProposalRow {
                id: pid.clone(),
                trace_run_id: Some(trace_run_id.clone()),
                domain: "UPGRADE".to_string(),
                classification: "UPGRADE".to_string(),
                asset_slug: app_slug.to_string(),
                asset_tier: "TIER1_CHILD_APP".to_string(),
                action_id: "deploy_verified_patch".to_string(),
                params_json: json!({
                    "appSlug": app_slug,
                    "radarItemId": radar_item_id,
                    "packageName": eff_pkg,
                    "currentVersion": eff_cur,
                    "targetVersion": eff_tgt,
                    "isAuditFix": is_audit_fix,
                    "ignoreScripts": true
                })
                .to_string(),
                title: title.clone(),
                severity: radar_item
                    .as_ref()
                    .map(|r| r.severity.clone())
                    .unwrap_or_else(|| "MEDIUM".to_string()),
                confidence: 0.96,
                rca_summary: format!(
                    "Staged inside isolated %LOCALAPPDATA% worktree with --ignore-scripts. Passed tsc (exit {}), vitest (exit {}), and -VerifyLocal (exit {}). Live repository untouched; click Approve & Execute to apply, commit, and deploy.",
                    tsc_exit, vitest_exit, verify_local_exit
                ),
                evidence_json: verification_json.clone(),
                diff_preview: Some(diff_preview.clone()),
                rollback_plan_json: Some(
                    json!({
                        "strategy": "N-3 Docker image rollback via deploy-docker.ps1 -RollbackToTag <prev> + git revert",
                        "dbMigration": false
                    })
                    .to_string(),
                ),
                blast_radius_flags_json: json!([
                    "ISOLATED_WORKTREE_VERIFIED",
                    "ZERO_LIVE_REPO_EDITS",
                    "L3_HUMAN_DEPLOY_REQUIRED"
                ])
                .to_string(),
                status: "PENDING_APPROVAL".to_string(),
                snoozed_until: None,
                created_at: Utc::now().to_rfc3339(),
                decided_at: None,
                executed_at: None,
                verification_result_json: Some(verification_json.clone()),
            };

            if let Ok(guard) = db.lock() {
                let _ = guard.insert_otto_proposal(&proposal);
                if let Some(rid) = radar_item_id {
                    let _ = guard.mark_otto_upgrade_radar_item_staged(rid, &pid);
                }
            }

            (
                "VERIFIED_PROPOSAL_QUEUED".to_string(),
                format!(
                    "{} — queued L3 1-click Approval Card ({}).",
                    title, pid
                ),
                Some(pid),
                None,
            )
        }
    } else {
        // Verification failed -> automatically publish scrubbed Antigravity MCP Handoff Packet!
        let hid = format!("handoff-upg-{}", &Uuid::new_v4().to_string()[..12]);
        let fail_label = failure_stage
            .clone()
            .unwrap_or_else(|| "worktree verification".to_string());
        let pkt = OttoHandoffPacketRow {
            id: hid.clone(),
            proposal_id: radar_item_id.map(|s| s.to_string()),
            trace_run_id: Some(trace_run_id.clone()),
            app_slug: app_slug.to_string(),
            category: "FAILED_UPGRADE".to_string(),
            summary: format!(
                "Isolated worktree patch verification failed for {} ({}) during {}.",
                target_app.manifest.display_name,
                eff_pkg.as_deref().unwrap_or("npm patch"),
                fail_label
            ),
            logs_scrubbed: scrub_secrets(&step_logs.join("\n\n")),
            diff_patch: if diff_preview.trim().is_empty() {
                None
            } else {
                Some(diff_preview.clone())
            },
            status: "OPEN".to_string(),
            created_at: Utc::now().to_rfc3339(),
        };
        if let Ok(guard) = db.lock() {
            let _ = guard.insert_otto_handoff_packet(&pkt);
        }
        (
            "FAILED_HANDOFF_CREATED".to_string(),
            format!(
                "Worktree staging failed at '{}'. Live repo untouched; scrubbed Antigravity MCP Handoff Packet ({}) published.",
                fail_label, hid
            ),
            None,
            Some(hid),
        )
    };

    if let Ok(guard) = db.lock() {
        let _ = guard.append_otto_trace_step(
            &trace_run_id,
            0,
            "EXECUTE",
            &summary,
            if all_passed { "OK" } else { "ERROR" },
            elapsed_ms,
            None,
            Some(&verification_json),
        );
        let _ = guard.complete_otto_trace_run(
            &trace_run_id,
            if all_passed { "COMPLETED" } else { "FAILED" },
            None,
            None,
            0,
            0,
            0,
            elapsed_ms,
            &summary,
            failure_stage.as_deref(),
        );
        let _ = guard.append_otto_audit(
            "WORKTREE_STAGE_RESULT",
            Some("stage_worktree_patch"),
            Some(app_slug),
            &status,
            &summary,
            Some(&trace_run_id),
        );
    }

    sync_runtime_idle(app, db, runtime);

    Ok(WorktreeStagingResult {
        status,
        summary,
        app_slug: app_slug.to_string(),
        package_name: eff_pkg,
        target_version: eff_tgt,
        trace_run_id,
        proposal_id,
        handoff_packet_id,
        diff_preview: if diff_preview.trim().is_empty() {
            None
        } else {
            Some(diff_preview)
        },
        defer_reasons: vec![],
        verification_json,
    })
}

fn record_staging_block(
    db: &Arc<Mutex<SreDatabase>>,
    trace_run_id: &str,
    app_slug: &str,
    reason: &str,
    started_ms: std::time::Instant,
) {
    let elapsed_ms = started_ms.elapsed().as_millis() as i64;
    if let Ok(guard) = db.lock() {
        let _ = guard.append_otto_trace_step(
            trace_run_id,
            0,
            "POLICY_KERNEL",
            reason,
            "BLOCKED",
            elapsed_ms,
            None,
            Some(&json!({ "blocked": true, "reason": reason }).to_string()),
        );
        let _ = guard.complete_otto_trace_run(
            trace_run_id,
            "BLOCKED",
            None,
            None,
            0,
            0,
            0,
            elapsed_ms,
            reason,
            Some(reason),
        );
        let _ = guard.append_otto_audit(
            "WORKTREE_STAGE_BLOCKED",
            Some("stage_worktree_patch"),
            Some(app_slug),
            "BLOCKED",
            reason,
            Some(trace_run_id),
        );
    }
}

// ============================================================================
// Strictly Human-Approved L3 Executors (Tier A Console Dock)
// ============================================================================

/// L3 Human-Approved only: Applies a verified patch to a CLEAN live repo, commits cleanly
/// through repository pre-commit hooks (never `--no-verify`), and invokes `deploy-docker.ps1`.
pub async fn execute_l3_deploy_verified_patch(
    app: &AppHandle,
    db: &Arc<Mutex<SreDatabase>>,
    job_manager: &Arc<JobManager>,
    job_id: &str,
    app_slug: &str,
    params: &Value,
) -> Result<(bool, String, Value), String> {
    let apps = discover_suite_apps_internal(db, None).unwrap_or_default();
    let target_app = apps
        .iter()
        .find(|a| {
            a.manifest.slug.eq_ignore_ascii_case(app_slug)
                || a.manifest
                    .app_id
                    .as_deref()
                    .map(|id| id.eq_ignore_ascii_case(app_slug))
                    .unwrap_or(false)
        })
        .ok_or_else(|| format!("Suite app '{}' not found", app_slug))?
        .clone();

    let live_repo = PathBuf::from(&target_app.workspace_path);
    let live_str = live_repo.to_string_lossy().to_string();

    // Safety check: refuse to mutate live repo if developer has uncommitted WIP!
    if let Some((0, st_out, _)) =
        run_readonly_cmd_capture("git", &["-C", &live_str, "status", "--porcelain"], None)
    {
        if !st_out.trim().is_empty() {
            return Ok((
                false,
                format!(
                    "Aborted L3 patch rollout for '{}': live repository has uncommitted WIP files. Commit or stash WIP before applying verified patch.",
                    app_slug
                ),
                json!({ "verified": false, "reason": "LIVE_REPO_DIRTY" }),
            ));
        }
    }

    let pkg_name = params.get("packageName").and_then(|v| v.as_str());
    let target_ver = params.get("targetVersion").and_then(|v| v.as_str());
    let cur_ver = params.get("currentVersion").and_then(|v| v.as_str());
    let is_audit_fix = params
        .get("isAuditFix")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    if let (Some(c), Some(t)) = (cur_ver, target_ver) {
        let (_, ok) = classify_semver_change(c, t);
        if !ok {
            return Err("L4-03 SemVer Lock blocked non-PATCH deployment".to_string());
        }
    }

    let npm_args = build_safe_npm_patch_args(pkg_name, target_ver, is_audit_fix)?;
    let npm_bin = if cfg!(windows) { "npm.cmd" } else { "npm" };

    let before_pkg = fs::read_to_string(live_repo.join("package.json")).unwrap_or_default();
    let (npm_code, npm_out) =
        run_streamed_step(app, job_manager, job_id, npm_bin, &npm_args, &live_repo, 180).await?;
    if npm_code != 0 {
        return Ok((
            false,
            format!("L3 npm patch install failed (exit {})", npm_code),
            json!({ "verified": false, "npmExit": npm_code, "output": npm_out }),
        ));
    }

    let after_pkg = fs::read_to_string(live_repo.join("package.json")).unwrap_or_default();
    if let Err(lock_err) = assert_no_major_minor_manifest_bump(&before_pkg, &after_pkg) {
        let _ = run_readonly_cmd_capture(
            "git",
            &["-C", &live_str, "checkout", "--", "package.json", "package-lock.json"],
            None,
        );
        return Err(lock_err);
    }

    let lock_path = live_repo.join("package-lock.json");
    if lock_path.exists() {
        if let Ok(lock_json) = fs::read_to_string(&lock_path) {
            if let Err(ref_err) = check_lockfile_referential_integrity(&lock_json) {
                let _ = run_readonly_cmd_capture(
                    "git",
                    &["-C", &live_str, "checkout", "--", "package.json", "package-lock.json"],
                    None,
                );
                return Err(ref_err);
            }
        }
        let node_major_opt = resolve_target_node_major(&live_repo).or_else(|| {
            if target_app.manifest.hosting_target == "cloudflare-pages" {
                Some(22)
            } else {
                None
            }
        });
        if let Some(node_major) = node_major_opt {
            let docker_args = build_docker_npm_ci_lockfile_check_args(
                &live_repo.join("package.json"),
                &lock_path,
                node_major,
            );
            let (code, out) = run_streamed_step(
                app,
                job_manager,
                job_id,
                "docker",
                &docker_args,
                &live_repo,
                120,
            )
            .await?;
            if code != 0 {
                let _ = run_readonly_cmd_capture(
                    "git",
                    &["-C", &live_str, "checkout", "--", "package.json", "package-lock.json"],
                    None,
                );
                return Ok((
                    false,
                    format!(
                        "Aborted L3 patch rollout for '{}': node:{}-alpine npm ci --dry-run failed (exit {}). Reverted manifest changes.",
                        app_slug, node_major, code
                    ),
                    json!({ "verified": false, "npmCiExit": code, "output": out }),
                ));
            }
        }
    }

    // Stage explicit manifest files only & commit through repository hooks (NEVER --no-verify)
    let _ = run_streamed_step(
        app,
        job_manager,
        job_id,
        "git",
        &[
            "add".to_string(),
            "package.json".to_string(),
            "package-lock.json".to_string(),
        ],
        &live_repo,
        30,
    )
    .await?;

    let commit_msg = format!(
        "chore(deps): apply Otto-verified patch {} {}",
        pkg_name.unwrap_or("security-audit"),
        target_ver.unwrap_or("fix")
    );
    let (commit_code, commit_out) = run_streamed_step(
        app,
        job_manager,
        job_id,
        "git",
        &["commit".to_string(), "-m".to_string(), commit_msg],
        &live_repo,
        120,
    )
    .await?;
    if commit_code != 0 {
        return Ok((
            false,
            format!("Git pre-commit hook rejected patch commit (exit {})", commit_code),
            json!({ "verified": false, "commitExit": commit_code, "output": commit_out }),
        ));
    }

    // Deploy via hermetic deploy-docker.ps1 under WshRemoteMutation lock
    let maybe_wsh_lock = job_manager.get_lock(ResourceLock::WshRemoteMutation).await;
    let _wsh_guard = match &maybe_wsh_lock {
        Some(arc) => Some(arc.lock().await),
        None => None,
    };

    let (dep_code, dep_out) = run_streamed_step(
        app,
        job_manager,
        job_id,
        "pwsh.exe",
        &[
            "-NoProfile".to_string(),
            "-ExecutionPolicy".to_string(),
            "Bypass".to_string(),
            "-File".to_string(),
            ".\\deploy-docker.ps1".to_string(),
        ],
        &live_repo,
        600,
    )
    .await?;

    let ok = dep_code == 0;
    Ok((
        ok,
        if ok {
            format!(
                "Applied verified patch and deployed '{}' cleanly to WSH.",
                target_app.manifest.display_name
            )
        } else {
            format!(
                "Patch committed locally, but deploy-docker.ps1 exited {}.",
                dep_code
            )
        },
        json!({
            "verified": ok,
            "deployExit": dep_code,
            "outputTail": dep_out.lines().rev().take(20).collect::<Vec<_>>()
        }),
    ))
}

/// Builds the exact OpenSSH argument vector for L3 Human-Approved WSH DietPi APT upgrades.
/// Connects strictly as `root@wsh.panoramadr.com` using the operator's passwordless OpenSSH
/// deployment key (`rsa-key-deployment`) with BatchMode, keepalives, non-interactive dpkg
/// config preservation (`--force-confdef --force-confold`), and a single-SYN reboot-required probe.
pub fn build_wsh_apt_upgrade_ssh_args(ssh_key: &str) -> Vec<String> {
    vec![
        "-4".to_string(),
        "-o".to_string(),
        "BatchMode=yes".to_string(),
        "-o".to_string(),
        "StrictHostKeyChecking=accept-new".to_string(),
        "-o".to_string(),
        "ConnectTimeout=10".to_string(),
        "-o".to_string(),
        "ServerAliveInterval=15".to_string(),
        "-o".to_string(),
        "ServerAliveCountMax=4".to_string(),
        "-i".to_string(),
        ssh_key.to_string(),
        "root@wsh.panoramadr.com".to_string(),
        "DEBIAN_FRONTEND=noninteractive apt-get update && DEBIAN_FRONTEND=noninteractive apt-get -y -o Dpkg::Options::=\"--force-confdef\" -o Dpkg::Options::=\"--force-confold\" dist-upgrade && if [ -f /var/run/reboot-required ]; then echo \"[WSH_REBOOT_REQUIRED=1]\"; else echo \"[WSH_REBOOT_REQUIRED=0]\"; fi".to_string(),
    ]
}

/// Builds the exact OpenSSH argument vector for non-interactive DietPi OS + APT updates.
pub fn build_wsh_dietpi_os_update_ssh_args(ssh_key: &str) -> Vec<String> {
    vec![
        "-4".to_string(),
        "-o".to_string(),
        "BatchMode=yes".to_string(),
        "-o".to_string(),
        "StrictHostKeyChecking=accept-new".to_string(),
        "-o".to_string(),
        "ConnectTimeout=10".to_string(),
        "-o".to_string(),
        "ServerAliveInterval=15".to_string(),
        "-o".to_string(),
        "ServerAliveCountMax=4".to_string(),
        "-i".to_string(),
        ssh_key.to_string(),
        "root@wsh.panoramadr.com".to_string(),
        "G_INTERACTIVE=0 /boot/dietpi/dietpi-update 1 && if [ -f /var/run/reboot-required ]; then echo \"[WSH_REBOOT_REQUIRED=1]\"; else echo \"[WSH_REBOOT_REQUIRED=0]\"; fi".to_string(),
    ]
}

/// Builds the exact OpenSSH argument vector for graceful WSH DietPi host reboot.
pub fn build_wsh_reboot_ssh_args(ssh_key: &str) -> Vec<String> {
    vec![
        "-4".to_string(),
        "-o".to_string(),
        "BatchMode=yes".to_string(),
        "-o".to_string(),
        "StrictHostKeyChecking=accept-new".to_string(),
        "-o".to_string(),
        "ConnectTimeout=10".to_string(),
        "-i".to_string(),
        ssh_key.to_string(),
        "root@wsh.panoramadr.com".to_string(),
        "nohup reboot >/dev/null 2>&1 & exit 0".to_string(),
    ]
}

/// Builds a policy-aware `wsh_reboot_host` proposal row for Shadow Burn-In or Desktop L3 Approval.
pub fn build_wsh_reboot_proposal_row(
    configured_mode: AutonomyMode,
    trace_run_id: Option<String>,
    now_iso: &str,
) -> Option<OttoProposalRow> {
    if configured_mode == AutonomyMode::Observe {
        return None;
    }
    let status = if configured_mode == AutonomyMode::Shadow {
        "SHADOW_LOGGED"
    } else {
        "PENDING_APPROVAL"
    };
    let title = format!(
        "{}WSH DietPi Graceful Reboot Required (/var/run/reboot-required)",
        if configured_mode == AutonomyMode::Shadow {
            "[Shadow Burn-In] "
        } else {
            ""
        }
    );
    let rca_summary = if configured_mode == AutonomyMode::Shadow {
        "Shadow Burn-In: Otto detected /var/run/reboot-required on wsh.panoramadr.com and would run a graceful reboot with automated recovery polling under WshRemoteMutation lock."
            .to_string()
    } else {
        "wsh.panoramadr.com has /var/run/reboot-required active after kernel or core library updates. Approve to run graceful `nohup reboot` under WshRemoteMutation lock and verify all services recover."
            .to_string()
    };

    Some(OttoProposalRow {
        id: format!("prop-wsh-reboot-{}", &Uuid::new_v4().to_string()[..12]),
        trace_run_id,
        domain: "UPGRADE".to_string(),
        classification: "UPGRADE".to_string(),
        asset_slug: "wsh".to_string(),
        asset_tier: AssetTier::Tier0Critical.as_str().to_string(),
        action_id: "wsh_reboot_host".to_string(),
        params_json: json!({
            "radarItemId": "infra:wsh_reboot",
            "rebootRequired": true
        })
        .to_string(),
        title,
        severity: "HIGH".to_string(),
        confidence: 0.97,
        rca_summary,
        evidence_json: json!({ "rebootRequired": true }).to_string(),
        diff_preview: Some("+ nohup reboot >/dev/null 2>&1 & exit 0 (polls fetch_wsh_snapshot until online & reboot_required cleared)".to_string()),
        rollback_plan_json: Some(
            json!({
                "strategy": "Docker containers use restart=unless-stopped and Lighttpd/cloudflared auto-start via systemd; post-reboot polling verifies WSH recovery."
            })
            .to_string(),
        ),
        blast_radius_flags_json: json!([
            "TIER0_CRITICAL",
            "WSH_HOST_REBOOT",
            if configured_mode == AutonomyMode::L2Auto {
                "SCOPED_L2_AUTO_ELIGIBLE"
            } else {
                "L3_HUMAN_APPROVAL_ONLY"
            }
        ])
        .to_string(),
        status: status.to_string(),
        snoozed_until: None,
        created_at: now_iso.to_string(),
        decided_at: None,
        executed_at: None,
        verification_result_json: None,
    })
}

/// Executes non-interactive Debian APT security/dist upgrade (and DietPi OS update when
/// `dietpiTarget` is present in `params`) on WSH under `ResourceLock::WshRemoteMutation`.
pub async fn execute_l3_wsh_apt_upgrade(
    app: &AppHandle,
    db: &Arc<Mutex<SreDatabase>>,
    job_manager: &Arc<JobManager>,
    job_id: &str,
    params: &Value,
) -> Result<(bool, String, Value), String> {
    let maybe_wsh_lock = job_manager.get_lock(ResourceLock::WshRemoteMutation).await;
    let _wsh_guard = match &maybe_wsh_lock {
        Some(arc) => Some(arc.lock().await),
        None => None,
    };

    let dietpi_target = params
        .get("dietpiTarget")
        .and_then(|v| v.as_str())
        .and_then(has_dietpi_os_update);
    let run_dietpi_os = dietpi_target.is_some();

    let ssh_key = default_ssh_key_path();
    let ssh_exe = if cfg!(windows) {
        r"C:\Windows\System32\OpenSSH\ssh.exe"
    } else {
        "ssh"
    };
    let ssh_args = if run_dietpi_os {
        build_wsh_dietpi_os_update_ssh_args(&ssh_key)
    } else {
        build_wsh_apt_upgrade_ssh_args(&ssh_key)
    };

    let wd = std::env::temp_dir();
    let (code, out) = run_streamed_step(
        app,
        job_manager,
        job_id,
        ssh_exe,
        &ssh_args,
        &wd,
        if run_dietpi_os { 600 } else { 420 },
    )
    .await?;

    let ok = code == 0;
    let reboot_required = out.contains("[WSH_REBOOT_REQUIRED=1]");
    if ok {
        let now_iso = Utc::now().to_rfc3339();
        if let Ok(guard) = db.lock() {
            let _ = guard.mark_otto_wsh_apt_radar_items_resolved(&now_iso);
            if run_dietpi_os {
                let _ = guard.mark_otto_wsh_dietpi_os_radar_item_resolved(&now_iso);
            }
        }
        let _ = app.emit(
            "sre://agent-upgrade-radar-updated",
            json!({ "assetSlug": "wsh", "category": "WSH_APT", "status": "RESOLVED" }),
        );
    }
    let op_label = if run_dietpi_os {
        "WSH DietPi OS & APT upgrade"
    } else {
        "WSH DietPi APT dist-upgrade"
    };
    let detail = if ok {
        if reboot_required {
            format!(
                "{} completed cleanly (reboot required — /var/run/reboot-required active).",
                op_label
            )
        } else {
            format!("{} completed cleanly (no reboot required).", op_label)
        }
    } else {
        format!("{} exited {}.", op_label, code)
    };

    Ok((
        ok,
        detail,
        json!({
            "verified": ok,
            "exitCode": code,
            "dietpiOsUpdated": run_dietpi_os && ok,
            "rebootRequired": reboot_required,
            "outputTail": out.lines().rev().take(20).collect::<Vec<_>>()
        }),
    ))
}

/// Gracefully reboots `wsh.panoramadr.com` under `ResourceLock::WshRemoteMutation` and polls
/// `fetch_wsh_snapshot` until the host returns online cleanly.
pub async fn execute_wsh_host_reboot(
    app: &AppHandle,
    db: &Arc<Mutex<SreDatabase>>,
    job_manager: &Arc<JobManager>,
    job_id: &str,
) -> Result<(bool, String, Value), String> {
    let maybe_wsh_lock = job_manager.get_lock(ResourceLock::WshRemoteMutation).await;
    let _wsh_guard = match &maybe_wsh_lock {
        Some(arc) => Some(arc.lock().await),
        None => None,
    };

    let ssh_key = default_ssh_key_path();
    let ssh_exe = if cfg!(windows) {
        r"C:\Windows\System32\OpenSSH\ssh.exe"
    } else {
        "ssh"
    };
    let ssh_args = build_wsh_reboot_ssh_args(&ssh_key);

    emit_upgrade_stream_line(
        app,
        job_id,
        "[OTTO REBOOT] Sending graceful reboot command to root@wsh.panoramadr.com...",
    );

    let wd = std::env::temp_dir();
    let (code, out) =
        run_streamed_step(app, job_manager, job_id, ssh_exe, &ssh_args, &wd, 30).await?;

    if code != 0 {
        return Ok((
            false,
            format!("WSH reboot command failed (exit {}).", code),
            json!({
                "verified": false,
                "exitCode": code,
                "outputTail": out.lines().rev().take(15).collect::<Vec<_>>()
            }),
        ));
    }

    emit_upgrade_stream_line(
        app,
        job_id,
        "[OTTO REBOOT] Reboot accepted by DietPi kernel. Waiting 15s before polling recovery...",
    );
    tokio::time::sleep(std::time::Duration::from_secs(15)).await;

    let mut recovered = false;
    let mut reboot_still_pending = true;
    let mut final_uptime: Option<f64> = None;

    for attempt in 1..=16 {
        emit_upgrade_stream_line(
            app,
            job_id,
            &format!("[OTTO VERIFY] Polling WSH recovery (attempt {}/16)...", attempt),
        );
        if let Ok(snap) = fetch_wsh_snapshot(None, Some("--fast".to_string()), Some(true)).await {
            final_uptime = Some(snap.uptime_secs);
            reboot_still_pending = snap.reboot_required;
            if !snap.reboot_required || snap.uptime_secs < 300.0 {
                recovered = true;
                break;
            }
        }
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
    }

    if recovered && !reboot_still_pending {
        let now_iso = Utc::now().to_rfc3339();
        if let Ok(guard) = db.lock() {
            let _ = guard.mark_otto_wsh_reboot_radar_item_resolved(&now_iso);
        }
        let _ = app.emit(
            "sre://agent-upgrade-radar-updated",
            json!({ "radarItemId": "infra:wsh_reboot", "status": "RESOLVED" }),
        );
    }

    let ok = recovered && !reboot_still_pending;
    let detail = if ok {
        format!(
            "WSH DietPi rebooted and recovered cleanly (uptime {:.0}s, /var/run/reboot-required cleared).",
            final_uptime.unwrap_or(0.0)
        )
    } else if recovered {
        "WSH recovered online, but /var/run/reboot-required is still flagged.".to_string()
    } else {
        "Timed out waiting for WSH to recover after reboot (175s).".to_string()
    };

    Ok((
        ok,
        detail,
        json!({
            "verified": ok,
            "recovered": recovered,
            "rebootRequired": reboot_still_pending,
            "uptimeSecs": final_uptime
        }),
    ))
}

/// Builds the exact compiled argument vector for L3 Human-Approved `cloudflared` tunnel rollout.
pub fn build_cloudflared_upgrade_ps_args() -> Vec<String> {
    vec![
        "-NoProfile".to_string(),
        "-ExecutionPolicy".to_string(),
        "Bypass".to_string(),
        "-File".to_string(),
        r".\deploy-cloudflare-tunnel.ps1".to_string(),
        "-Update".to_string(),
    ]
}

/// Builds a policy-aware `upgrade_cloudflared_tunnel` proposal row for Shadow Burn-In or Desktop L3 Approval.
pub fn build_cloudflared_upgrade_proposal_row(
    running_version: Option<&str>,
    latest_version: Option<&str>,
    configured_mode: AutonomyMode,
    trace_run_id: Option<String>,
    now_iso: &str,
) -> Option<OttoProposalRow> {
    if configured_mode == AutonomyMode::Observe {
        return None;
    }
    let status = if configured_mode == AutonomyMode::Shadow {
        "SHADOW_LOGGED"
    } else {
        "PENDING_APPROVAL"
    };
    let cur = running_version
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("current");
    let lat = latest_version
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("latest");

    let title = format!(
        "{}Cloudflare Tunnel Update Ready: cloudflared ({} -> {})",
        if configured_mode == AutonomyMode::Shadow {
            "[Shadow Burn-In] "
        } else {
            ""
        },
        cur,
        lat
    );

    let rca_summary = if configured_mode == AutonomyMode::Shadow {
        format!(
            "Shadow Burn-In: Otto detected new cloudflared release ({} -> {}) and would cue L3 rollout via deploy-cloudflare-tunnel.ps1 -Update under WshRemoteMutation lock.",
            cur, lat
        )
    } else {
        format!(
            "New cloudflared release available ({} -> {}). Approve to run deploy-cloudflare-tunnel.ps1 -Update (pulls cloudflare/cloudflared:latest and verifies container health) under WshRemoteMutation lock.",
            cur, lat
        )
    };

    Some(OttoProposalRow {
        id: format!("prop-cf-tunnel-{}", &Uuid::new_v4().to_string()[..12]),
        trace_run_id,
        domain: "UPGRADE".to_string(),
        classification: "UPGRADE".to_string(),
        asset_slug: "wsh".to_string(),
        asset_tier: AssetTier::Tier0Critical.as_str().to_string(),
        action_id: "upgrade_cloudflared_tunnel".to_string(),
        params_json: json!({
            "packageName": "cloudflared",
            "currentVersion": running_version,
            "targetVersion": latest_version,
            "radarItemId": "infra:cloudflared:version"
        })
        .to_string(),
        title,
        severity: "MEDIUM".to_string(),
        confidence: 0.97,
        rca_summary,
        evidence_json: json!({
            "packageName": "cloudflared",
            "runningVersion": cur,
            "latestVersion": lat
        })
        .to_string(),
        diff_preview: Some(format!(
            "- cloudflared: {}\n+ cloudflared: {} (deploy-cloudflare-tunnel.ps1 -Update -> docker compose pull cloudflared && docker compose up -d --remove-orphans)",
            cur, lat
        )),
        rollback_plan_json: Some(
            json!({
                "strategy": "cloudflared is a stateless QUIC tunnel container on isolated cf-egress-net (100.64.250.0/24); re-run deploy-cloudflare-tunnel.ps1 or pin previous tag in /opt/cloudflare-tunnel/docker-compose.yml if needed."
            })
            .to_string(),
        ),
        blast_radius_flags_json: json!([
            "TIER0_CRITICAL",
            "CLOUDFLARE_TUNNEL",
            if configured_mode == AutonomyMode::L2Auto {
                "SCOPED_L2_AUTO_ELIGIBLE"
            } else {
                "L3_HUMAN_APPROVAL_ONLY"
            }
        ])
        .to_string(),
        status: status.to_string(),
        snoozed_until: None,
        created_at: now_iso.to_string(),
        decided_at: None,
        executed_at: None,
        verification_result_json: None,
    })
}

/// L3 Human-Approved only: Runs `PanoramaDrSuite/tools/cloudflare-tunnel/deploy-cloudflare-tunnel.ps1 -Update`
/// under `ResourceLock::WshRemoteMutation`, refreshes WSH snapshot & tunnel version status,
/// and marks `infra:cloudflared:version` resolved when the container matches upstream.
pub async fn execute_l3_cloudflared_tunnel_upgrade(
    app: &AppHandle,
    db: &Arc<Mutex<SreDatabase>>,
    job_manager: &Arc<JobManager>,
    job_id: &str,
    suite_root: &Path,
) -> Result<(bool, String, Value), String> {
    let tools_dir = suite_root
        .join("PanoramaDrSuite")
        .join("tools")
        .join("cloudflare-tunnel");
    let script_path = tools_dir.join("deploy-cloudflare-tunnel.ps1");
    if !script_path.is_file() {
        return Err(format!(
            "Cloudflare Tunnel deployer script not found at '{}'",
            script_path.display()
        ));
    }

    let args = build_cloudflared_upgrade_ps_args();
    let (code, out) = {
        let maybe_wsh_lock = job_manager.get_lock(ResourceLock::WshRemoteMutation).await;
        let _wsh_guard = match &maybe_wsh_lock {
            Some(arc) => Some(arc.lock().await),
            None => None,
        };
        run_streamed_step(app, job_manager, job_id, "pwsh.exe", &args, &tools_dir, 300).await?
    };

    if code != 0 {
        let detail = format!("deploy-cloudflare-tunnel.ps1 -Update exited {}.", code);
        let proof = json!({
            "verified": false,
            "exitCode": code,
            "outputTail": out.lines().rev().take(20).collect::<Vec<_>>()
        });
        return Ok((false, detail, proof));
    }

    emit_upgrade_stream_line(
        app,
        job_id,
        "[OTTO VERIFY] Refreshing WSH snapshot and verifying running cloudflared version...",
    );

    let fresh_raw = fetch_wsh_snapshot(None, Some("--fast".to_string()), Some(true))
        .await
        .ok()
        .and_then(|snap| {
            snap.cloudflared
                .get("version_raw")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });
    let cf_status = check_cloudflare_tunnel_version_internal(fresh_raw, false, db).await;
    let out_lower = out.to_ascii_lowercase();
    let script_confirmed = out_lower.contains("deployed successfully")
        || out_lower.contains("already at the latest version");
    let ok = !cf_status.update_available || script_confirmed;

    if ok {
        let now_iso = Utc::now().to_rfc3339();
        if let Ok(guard) = db.lock() {
            let _ = guard.mark_otto_upgrade_radar_item_resolved("infra:cloudflared:version", &now_iso);
        }
        let _ = app.emit(
            "sre://agent-upgrade-radar-updated",
            json!({ "radarItemId": "infra:cloudflared:version", "status": "RESOLVED" }),
        );
    }

    let running_label = cf_status.running_version.as_deref().unwrap_or("updated");
    let latest_label = cf_status.latest_version.as_deref().unwrap_or("latest");
    let detail = if !cf_status.update_available {
        format!(
            "Cloudflare Tunnel upgraded & verified cleanly (cloudflared running {}, latest {}).",
            running_label, latest_label
        )
    } else {
        format!(
            "Cloudflare Tunnel rollout completed (running {}, upstream {}).",
            running_label, latest_label
        )
    };

    Ok((
        ok,
        detail,
        json!({
            "verified": ok,
            "exitCode": code,
            "runningVersion": cf_status.running_version,
            "latestVersion": cf_status.latest_version,
            "updateAvailable": cf_status.update_available,
            "outputTail": out.lines().rev().take(20).collect::<Vec<_>>()
        }),
    ))
}

// ============================================================================
// Phase 4 Automated Security, Isolation & Guardrail Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn sha256_file(path: &Path) -> String {
        let bytes = fs::read(path).expect("read file for sha256");
        let digest = Sha256::digest(&bytes);
        digest.iter().map(|b| format!("{:02x}", b)).collect()
    }

    #[test]
    fn test_semver_major_minor_lock_and_ignore_scripts_builder() {
        assert_eq!(classify_semver_change("1.2.3", "1.2.4"), ("PATCH", true));
        assert_eq!(classify_semver_change("^1.2.3", "1.2.9"), ("PATCH", true));
        assert_eq!(classify_semver_change("1.2.3", "1.3.0"), ("MINOR", false));
        assert_eq!(classify_semver_change("1.2.3", "2.0.0"), ("MAJOR", false));
        assert_eq!(classify_semver_change("1.2.3", "1.2.3"), ("INFRA", false));

        // Safe npm builder MUST enforce --ignore-scripts and reject shell injection
        let args = build_safe_npm_patch_args(Some("lucide-react"), Some("1.75.1"), false)
            .expect("valid patch args");
        assert!(args.contains(&"--ignore-scripts".to_string()));
        assert!(!args.contains(&"--force".to_string()));
        assert!(args.contains(&"lucide-react@1.75.1".to_string()));

        let audit_args = build_safe_npm_patch_args(None, None, true).expect("audit fix args");
        assert!(audit_args.contains(&"--ignore-scripts".to_string()));
        assert!(!audit_args.contains(&"--force".to_string()));

        assert!(build_safe_npm_patch_args(Some("foo; rm -rf /"), Some("1.0.1"), false).is_err());
        assert!(build_safe_npm_patch_args(Some("lodash"), Some("1.0.1 && calc"), false).is_err());

        // Manifest SemVer Lock must block app version bumps and Major/Minor dependency bumps
        let before = r#"{"name":"app","version":"1.3.4","dependencies":{"zod":"3.23.1"}}"#;
        let ok_patch = r#"{"name":"app","version":"1.3.4","dependencies":{"zod":"3.23.8"}}"#;
        let bad_minor = r#"{"name":"app","version":"1.3.4","dependencies":{"zod":"3.24.0"}}"#;
        let bad_app_ver = r#"{"name":"app","version":"1.3.5","dependencies":{"zod":"3.23.8"}}"#;
        assert!(assert_no_major_minor_manifest_bump(before, ok_patch).is_ok());
        assert!(assert_no_major_minor_manifest_bump(before, bad_minor).is_err());
        assert!(assert_no_major_minor_manifest_bump(before, bad_app_ver).is_err());
    }

    #[test]
    fn test_workstation_resource_guardrails_defer_battery_cpu_disk() {
        let guardrails = OttoWorkstationGuardrails::default();
        let healthy = WorkstationResourceSnapshot {
            on_battery: false,
            battery_percent: Some(100),
            cpu_percent: 32.5,
            free_disk_gb: 85.0,
            worktrees_root: "C:\\tmp".to_string(),
            active_worktrees_count: 0,
            worktrees_disk_mb: 0.0,
            captured_at: Utc::now().to_rfc3339(),
        };
        assert!(evaluate_workstation_guardrails(&guardrails, &healthy).allowed);

        // Battery deferral
        let mut on_bat = healthy.clone();
        on_bat.on_battery = true;
        on_bat.battery_percent = Some(70);
        let v_bat = evaluate_workstation_guardrails(&guardrails, &on_bat);
        assert!(!v_bat.allowed);
        assert!(v_bat.defer_reasons.iter().any(|r| r.contains("battery")));

        // CPU > 80% deferral
        let mut high_cpu = healthy.clone();
        high_cpu.cpu_percent = 87.2;
        let v_cpu = evaluate_workstation_guardrails(&guardrails, &high_cpu);
        assert!(!v_cpu.allowed);
        assert!(v_cpu.defer_reasons.iter().any(|r| r.contains("CPU")));

        // Free disk < 15 GB deferral
        let mut low_disk = healthy.clone();
        low_disk.free_disk_gb = 11.4;
        let v_disk = evaluate_workstation_guardrails(&guardrails, &low_disk);
        assert!(!v_disk.allowed);
        assert!(v_disk.defer_reasons.iter().any(|r| r.contains("disk")));
    }

    #[test]
    fn test_isolated_worktree_leaves_live_repo_wip_byte_identical_and_cleans_up() {
        let test_base =
            std::env::temp_dir().join(format!("otto_wt_isolation_test_{}", Uuid::new_v4()));
        let live_repo = test_base.join("live-app");
        let wt_root = test_base.join("localappdata-worktrees");
        fs::create_dir_all(&live_repo).unwrap();
        fs::create_dir_all(&wt_root).unwrap();

        let live_str = live_repo.to_string_lossy().to_string();
        assert_eq!(
            run_readonly_cmd_capture("git", &["-C", &live_str, "init"], None)
                .unwrap()
                .0,
            0
        );
        let _ = run_readonly_cmd_capture(
            "git",
            &["-C", &live_str, "config", "user.email", "otto@test.local"],
            None,
        );
        let _ = run_readonly_cmd_capture(
            "git",
            &["-C", &live_str, "config", "user.name", "Otto Test"],
            None,
        );

        let pkg_path = live_repo.join("package.json");
        fs::write(
            &pkg_path,
            "{\n  \"name\": \"synthetic-app\",\n  \"version\": \"1.0.0\",\n  \"dependencies\": {\n    \"zod\": \"3.23.1\"\n  }\n}\n",
        )
        .unwrap();
        let _ = run_readonly_cmd_capture("git", &["-C", &live_str, "add", "package.json"], None);
        assert_eq!(
            run_readonly_cmd_capture(
                "git",
                &["-C", &live_str, "commit", "-m", "initial"],
                None,
            )
            .unwrap()
            .0,
            0
        );

        // Create uncommitted WIP edits & an untracked WIP file in the live repository
        fs::write(
            &pkg_path,
            "{\n  \"name\": \"synthetic-app\",\n  \"version\": \"1.0.0\",\n  \"dependencies\": {\n    \"zod\": \"3.23.1\"\n  },\n  \"description\": \"developer uncommitted WIP\"\n}\n",
        )
        .unwrap();
        let wip_file = live_repo.join("wip-notes.txt");
        fs::write(&wip_file, "untracked developer WIP payload 12345").unwrap();

        let status_before =
            run_readonly_cmd_capture("git", &["-C", &live_str, "status", "--short"], None)
                .unwrap()
                .1;
        let pkg_sha_before = sha256_file(&pkg_path);
        let wip_sha_before = sha256_file(&wip_file);

        // Run synthetic patch staging inside isolated worktree
        let wt_name = "synthetic-app-patch01";
        let (patched_ver, captured_diff) =
            run_ephemeral_worktree_transaction(&live_repo, &wt_root, wt_name, |wt_dir| {
                // Worktree must NOT contain developer's untracked WIP file
                assert!(!wt_dir.join("wip-notes.txt").exists());
                let wt_pkg = wt_dir.join("package.json");
                let before_wt = fs::read_to_string(&wt_pkg).unwrap();
                let patched = before_wt.replace("3.23.1", "3.23.8");
                assert_no_major_minor_manifest_bump(&before_wt, &patched)?;
                fs::write(&wt_pkg, patched).unwrap();
                Ok("3.23.8".to_string())
            })
            .expect("isolated worktree transaction succeeded");

        assert_eq!(patched_ver, "3.23.8");
        assert!(captured_diff.contains("3.23.8"));

        // Assert live repo git status & SHA-256 checksums are 100% byte-identical!
        let status_after =
            run_readonly_cmd_capture("git", &["-C", &live_str, "status", "--short"], None)
                .unwrap()
                .1;
        assert_eq!(status_before, status_after);
        assert_eq!(pkg_sha_before, sha256_file(&pkg_path));
        assert_eq!(wip_sha_before, sha256_file(&wip_file));

        // Assert ephemeral worktree directory was cleaned up completely
        assert!(!wt_root.join(wt_name).exists());

        // Path jail rejects traversal
        assert!(validate_worktree_path_jailed(&wt_root, "../escape").is_err());

        let _ = fs::remove_dir_all(&test_base);
    }

    #[test]
    fn test_apt_upgradable_parser_classifies_security_vs_standard() {
        let sample = "Listing...\nopenssl/bookworm-security 3.0.15-1~deb12u1 arm64 [upgradable from: 3.0.14-1~deb12u2]\ncurl/stable 7.88.1-10+deb12u8 arm64 [upgradable from: 7.88.1-10+deb12u7]\n";
        let items = parse_apt_upgradable_lines(sample, "2026-11-29T00:00:00Z");
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].category, "WSH_APT_SECURITY");
        assert_eq!(items[0].severity, "HIGH");
        assert!(!items[0].stageable);
        assert_eq!(items[1].category, "WSH_APT_STANDARD");
        assert_eq!(items[1].severity, "LOW");
        assert!(!items[1].stageable);
    }

    #[test]
    fn test_cloudflared_upgrade_ps_args_and_proposal_builder() {
        let args = build_cloudflared_upgrade_ps_args();
        assert_eq!(
            args,
            vec![
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                r".\deploy-cloudflare-tunnel.ps1",
                "-Update"
            ]
        );

        assert!(build_cloudflared_upgrade_proposal_row(
            Some("2026.11.2"),
            Some("2026.12.0"),
            AutonomyMode::Observe,
            None,
            "2026-12-03T00:00:00Z"
        )
        .is_none());

        let shadow = build_cloudflared_upgrade_proposal_row(
            Some("2026.11.2"),
            Some("2026.12.0"),
            AutonomyMode::Shadow,
            Some("trace-1".to_string()),
            "2026-12-03T00:00:00Z",
        )
        .expect("shadow cloudflared proposal");
        assert_eq!(shadow.status, "SHADOW_LOGGED");
        assert_eq!(shadow.action_id, "upgrade_cloudflared_tunnel");
        assert_eq!(shadow.asset_tier, "TIER0_CRITICAL");
        assert!(shadow.title.contains("[Shadow Burn-In]"));

        let l3 = build_cloudflared_upgrade_proposal_row(
            Some("2026.11.2"),
            Some("2026.12.0"),
            AutonomyMode::L3Approval,
            Some("trace-2".to_string()),
            "2026-12-03T00:00:00Z",
        )
        .expect("l3 cloudflared proposal");
        assert_eq!(l3.status, "PENDING_APPROVAL");
        assert_eq!(l3.action_id, "upgrade_cloudflared_tunnel");
        assert!(l3.title.contains("2026.11.2 -> 2026.12.0"));
    }

    #[test]
    fn test_wsh_upgrade_proposal_flags_escalation_under_l2_auto() {
        let mut items = parse_apt_upgradable_lines(
            "Listing...\nopenssl/bookworm-security 3.0.15 arm64 [upgradable from: 3.0.14]\n",
            "2026-12-05T08:00:00Z",
        );
        items.extend(parse_wsh_os_and_reboot_items(
            "9.10.0",
            "9.12.0",
            true,
            "2026-12-05T08:00:00Z",
        ));

        let escalated = build_wsh_upgrade_proposal_row(
            &items,
            AutonomyMode::L2Auto,
            Some("trace-wsh-esc".to_string()),
            "2026-12-05T08:00:00Z",
        )
        .expect("escalated proposal row");
        assert_eq!(escalated.status, "PENDING_APPROVAL");
        assert!(escalated
            .blast_radius_flags_json
            .contains("ESCALATED_TO_L3_HIGH_RISK"));
        assert!(!escalated
            .blast_radius_flags_json
            .contains("L3_HUMAN_APPROVAL_ONLY"));
        assert!(escalated.rca_summary.contains("escalated"));
    }

    #[test]
    fn test_wsh_maintenance_window_hour_boundaries() {
        let mut g = OttoWorkstationGuardrails::default();
        assert!(g.wsh_maintenance_window_enabled);
        assert_eq!(g.wsh_maintenance_start_hour, 2);
        assert_eq!(g.wsh_maintenance_end_hour, 4);

        // Standard window 02:00 - 04:00 (hours 2 and 3 inclusive)
        assert!(!is_within_wsh_maintenance_window(&g, 1));
        assert!(is_within_wsh_maintenance_window(&g, 2));
        assert!(is_within_wsh_maintenance_window(&g, 3));
        assert!(!is_within_wsh_maintenance_window(&g, 4));
        assert!(!is_within_wsh_maintenance_window(&g, 14));

        // Overnight wrap 23:00 - 05:00
        g.wsh_maintenance_start_hour = 23;
        g.wsh_maintenance_end_hour = 5;
        assert!(!is_within_wsh_maintenance_window(&g, 22));
        assert!(is_within_wsh_maintenance_window(&g, 23));
        assert!(is_within_wsh_maintenance_window(&g, 0));
        assert!(is_within_wsh_maintenance_window(&g, 4));
        assert!(!is_within_wsh_maintenance_window(&g, 5));

        // Equal start & end => 24h allowed
        g.wsh_maintenance_start_hour = 2;
        g.wsh_maintenance_end_hour = 2;
        assert!(is_within_wsh_maintenance_window(&g, 14));

        // Disabled => always allowed
        g.wsh_maintenance_window_enabled = false;
        g.wsh_maintenance_start_hour = 2;
        g.wsh_maintenance_end_hour = 4;
        assert!(is_within_wsh_maintenance_window(&g, 14));
    }

    #[test]
    fn test_wsh_dietpi_os_and_reboot_ssh_arg_builders() {
        let os_args = build_wsh_dietpi_os_update_ssh_args("C:\\keys\\id_rsa");
        assert!(os_args.contains(&"-4".to_string()));
        assert!(os_args.contains(&"root@wsh.panoramadr.com".to_string()));
        assert!(os_args
            .last()
            .unwrap()
            .contains("G_INTERACTIVE=0 /boot/dietpi/dietpi-update 1"));

        let rb_args = build_wsh_reboot_ssh_args("C:\\keys\\id_rsa");
        assert!(rb_args.contains(&"-4".to_string()));
        assert!(rb_args.contains(&"root@wsh.panoramadr.com".to_string()));
        assert!(rb_args
            .last()
            .unwrap()
            .contains("nohup reboot >/dev/null 2>&1 & exit 0"));

        let rb_prop = build_wsh_reboot_proposal_row(
            AutonomyMode::L3Approval,
            Some("trace-rb".to_string()),
            "2026-12-11T00:00:00Z",
        )
        .expect("reboot proposal");
        assert_eq!(rb_prop.action_id, "wsh_reboot_host");
        assert_eq!(rb_prop.status, "PENDING_APPROVAL");
        assert!(build_wsh_reboot_proposal_row(AutonomyMode::Observe, None, "2026-12-11T00:00:00Z").is_none());
    }

    #[test]
    fn test_resolve_target_node_major_reads_node_version_and_nvmrc() {
        let base = std::env::temp_dir().join(format!("otto_node_ver_{}", Uuid::new_v4()));
        fs::create_dir_all(&base).unwrap();

        assert_eq!(resolve_target_node_major(&base), None);

        fs::write(base.join(".nvmrc"), "v20.18.1\n").unwrap();
        assert_eq!(resolve_target_node_major(&base), Some(20));

        // .node-version takes precedence over .nvmrc
        fs::write(base.join(".node-version"), "22\n").unwrap();
        assert_eq!(resolve_target_node_major(&base), Some(22));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_build_docker_npm_ci_lockfile_check_args_targets_node_alpine() {
        let pkg = PathBuf::from(r"C:\app\package.json");
        let lock = PathBuf::from(r"C:\app\package-lock.json");
        let args = build_docker_npm_ci_lockfile_check_args(&pkg, &lock, 22);
        assert!(args.contains(&"node:22-alpine".to_string()));
        assert!(args.iter().any(|a| a.contains("npm ci --dry-run --os=linux --cpu=x64")));
        assert!(args.iter().any(|a| a.ends_with(":/src/package.json:ro")));
        assert!(args.iter().any(|a| a.ends_with(":/src/package-lock.json:ro")));
    }

    #[test]
    fn test_check_lockfile_referential_integrity_catches_missing_emnapi() {
        let broken = r#"{
            "lockfileVersion": 3,
            "packages": {
                "": { "dependencies": {} },
                "node_modules/@img/sharp-wasm32": {
                    "version": "0.35.5",
                    "optional": true,
                    "dependencies": { "@emnapi/runtime": "^1.11.3" }
                },
                "node_modules/@rolldown/binding-wasm32-wasi": {
                    "version": "1.2.19",
                    "optional": true,
                    "dependencies": { "@emnapi/core": "2.0.0-beta.2" }
                }
            }
        }"#;
        let err = check_lockfile_referential_integrity(broken).expect_err("must reject missing deps");
        assert!(err.contains("@emnapi/runtime"), "unexpected error: {}", err);
        assert!(err.contains("@emnapi/core"), "unexpected error: {}", err);

        let fixed = r#"{
            "lockfileVersion": 3,
            "packages": {
                "": { "dependencies": {} },
                "node_modules/@emnapi/core": { "version": "2.0.0-beta.2" },
                "node_modules/@emnapi/runtime": { "version": "1.11.3" },
                "node_modules/@img/sharp-wasm32": {
                    "version": "0.35.5",
                    "optional": true,
                    "dependencies": { "@emnapi/runtime": "^1.11.3" }
                },
                "node_modules/@rolldown/binding-wasm32-wasi": {
                    "version": "1.2.19",
                    "optional": true,
                    "dependencies": { "@emnapi/core": "2.0.0-beta.2" }
                }
            }
        }"#;
        assert!(check_lockfile_referential_integrity(fixed).is_ok());

        // Nested dependency under <pkg>/node_modules/<dep> also satisfies resolution
        let nested_ok = r#"{
            "lockfileVersion": 3,
            "packages": {
                "": { "dependencies": {} },
                "node_modules/@img/sharp-wasm32": {
                    "version": "0.35.5",
                    "optional": true,
                    "dependencies": { "@emnapi/runtime": "^1.11.3" }
                },
                "node_modules/@img/sharp-wasm32/node_modules/@emnapi/runtime": {
                    "version": "1.11.3"
                }
            }
        }"#;
        assert!(check_lockfile_referential_integrity(nested_ok).is_ok());
    }
}
