use crate::db::SreDatabase;
use crate::otto_policy::{compiled_action_catalog, AutonomyMode};
use crate::scrubber::scrub_secrets;
use chrono::{Timelike, Utc};
use rusqlite::{params, OptionalExtension, Result};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OttoPolicyRow {
    pub action_id: String,
    pub domain: String,
    pub label: String,
    pub description: String,
    pub asset_tier: String,
    pub mode: String,
    pub max_allowed_mode: String,
    pub cooldown_secs: i64,
    pub shadow_runs_count: i64,
    pub shadow_agreed_count: i64,
    pub promoted_at: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OttoAgentStateRow {
    pub kill_switch_active: bool,
    pub circuit_breaker_state: String,
    pub tripped_reason: Option<String>,
    pub tripped_at: Option<String>,
    pub consecutive_failures: i64,
    pub daily_t1_calls: i64,
    pub daily_t2_calls: i64,
    pub budget_date_utc: String,
    pub dropped_noise_24h_count: i64,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OttoTraceRunRow {
    pub id: String,
    pub trigger_kind: String,
    pub domain: String,
    pub asset_slug: Option<String>,
    pub final_state: String,
    pub model_used: Option<String>,
    pub thinking_level: Option<String>,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub thought_tokens: i64,
    pub duration_ms: i64,
    pub outcome_summary: String,
    pub error_text: Option<String>,
    pub started_at: String,
    pub completed_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OttoTraceStepRow {
    pub id: String,
    pub trace_run_id: String,
    pub step_index: i64,
    pub step_type: String,
    pub title: String,
    pub status: String,
    pub duration_ms: i64,
    pub thinking_summary_md: Option<String>,
    pub structured_payload_json: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OttoTraceDetailDto {
    pub run: OttoTraceRunRow,
    pub steps: Vec<OttoTraceStepRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OttoProposalRow {
    pub id: String,
    pub trace_run_id: Option<String>,
    pub domain: String,
    pub classification: String,
    pub asset_slug: String,
    pub asset_tier: String,
    pub action_id: String,
    pub params_json: String,
    pub title: String,
    pub severity: String,
    pub confidence: f64,
    pub rca_summary: String,
    pub evidence_json: String,
    pub diff_preview: Option<String>,
    pub rollback_plan_json: Option<String>,
    pub blast_radius_flags_json: String,
    pub status: String,
    pub snoozed_until: Option<String>,
    pub created_at: String,
    pub decided_at: Option<String>,
    pub executed_at: Option<String>,
    pub verification_result_json: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OttoChatThreadRow {
    pub id: String,
    pub title: String,
    pub context_seed_json: Option<String>,
    pub origin_view: Option<String>,
    pub origin_entity_id: Option<String>,
    pub message_count: i64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OttoChatMessageRow {
    pub id: String,
    pub thread_id: String,
    pub role: String,
    pub content_md: String,
    pub model_used: Option<String>,
    pub thinking_level: Option<String>,
    pub thinking_summary_md: Option<String>,
    pub tools_used_json: Option<String>,
    pub inline_proposal_id: Option<String>,
    pub trace_run_id: Option<String>,
    pub token_usage_json: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OttoSavedPromptRow {
    pub id: String,
    pub title: String,
    pub prompt_text: String,
    pub category: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OttoSoakSessionRow {
    pub id: String,
    pub app_slug: String,
    pub hosting_target: String,
    pub release_id: String,
    pub previous_image_tag: Option<String>,
    pub has_db_migration: bool,
    pub started_at: String,
    pub ends_at: String,
    pub status: String,
    pub samples_json: String,
    pub trace_run_id: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OttoHandoffPacketRow {
    pub id: String,
    pub proposal_id: Option<String>,
    pub trace_run_id: Option<String>,
    pub app_slug: String,
    pub category: String,
    pub summary: String,
    pub logs_scrubbed: String,
    pub diff_patch: Option<String>,
    pub status: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OttoWafLeaseRow {
    pub id: String,
    pub proposal_id: Option<String>,
    pub cf_zone_id: String,
    pub cf_zone_name: String,
    pub cf_ruleset_id: String,
    pub cf_rule_id: String,
    pub rule_description: String,
    pub rule_expression: String,
    pub action_type: String,
    pub target_summary: String,
    pub prior_ruleset_snapshot_json: String,
    pub ttl_minutes: Option<i64>,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub reverted_at: Option<String>,
    pub status: String, // ACTIVE | EXPIRED_REVERTED | MANUALLY_REVERTED | FAILED
    pub trace_run_id: Option<String>,
    pub error_text: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OttoDroppedNoiseRow {
    pub id: String,
    pub actor_ip: String,
    pub actor_asn: String,
    pub country: String,
    pub host: String,
    pub surface: String, // StrictPrivate | PublicWeb | ApexMonitor
    pub reason: String,  // absent_stack | edge_blocked_zero_origin | static_404_crawler | wan_default_deny
    pub score: i64,
    pub request_count: i64,
    pub sample_paths_json: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DroppedNoiseBreakdown {
    pub total_events: i64,
    pub total_requests: i64,
    pub absent_stack: i64,
    pub edge_blocked_zero_origin: i64,
    pub static_404_crawler: i64,
    pub wan_default_deny: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OttoUpgradeRadarItemRow {
    pub id: String,
    pub asset_slug: String,
    pub asset_name: String,
    pub hosting_target: String,
    pub category: String, // NPM_CVE | NPM_PATCH | NPM_MINOR_MAJOR | SUITE_SYNC | NODE_BASE | WSH_APT_SECURITY | WSH_APT_STANDARD | CLOUDFLARED | SSL_CERT
    pub package_name: String,
    pub current_version: Option<String>,
    pub target_version: Option<String>,
    pub semver_change: String, // PATCH | MINOR | MAJOR | INFRA | SYNC
    pub severity: String,      // CRITICAL | HIGH | MEDIUM | LOW | INFO
    pub stageable: bool,
    pub advisory_summary: String,
    pub evidence_json: String,
    pub status: String, // OPEN | STAGED | SNOOZED | RESOLVED
    pub snoozed_until: Option<String>,
    pub staged_proposal_id: Option<String>,
    pub last_scanned_at: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OttoAutonomousFlowCount {
    pub flow_id: String,
    pub label: String,
    pub total_count: usize,
    pub prevented_count: usize,
    pub escalated_count: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OttoAutonomousSummary {
    pub total_autonomous_count: usize,
    pub suppressed_alerts_count: usize,
    pub suppressed_alerts_24h: usize,
    pub suppressed_alerts_7d: usize,
    pub l2_self_heals_count: usize,
    pub soaks_verified_count: usize,
    pub collector_recoveries_count: usize,
    pub promoted_confirmed_count: usize,
    #[serde(default)]
    pub state_changes_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OttoReasoningEvidenceKv {
    pub label: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tone: Option<String>, // "ok" | "warn" | "danger" | "info" | "muted"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OttoAutonomousReasoningStep {
    pub step_type: String,
    pub title: String,
    pub detail: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<i64>,
    #[serde(default)]
    pub evidence: Vec<OttoReasoningEvidenceKv>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_json: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OttoAutonomousActionItem {
    pub id: String,
    pub event_type: String,
    pub category: String, // "PRE_ELEVATION_TRIAGE" | "L2_SELF_HEAL" | "SOAK_GUARD" | "WAF_AUTO_DEFENSE"
    pub action_id: Option<String>,
    pub asset_slug: Option<String>,
    pub title: String,
    pub decision: String,
    pub reason: String,
    pub prevented_alert: bool,
    pub trace_run_id: Option<String>,
    pub created_at: String,
    #[serde(default)]
    pub evaluation_mode: String,
    #[serde(default)]
    pub thinking_summary_md: Option<String>,
    #[serde(default)]
    pub reasoning_steps: Vec<OttoAutonomousReasoningStep>,
    #[serde(default)]
    pub mutated_state: bool,
    #[serde(default)]
    pub impact_domain: String, // "DATA" | "SYSTEM" | "SITE" | "NONE"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_duration_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OttoAutonomousOverviewDto {
    pub summary: OttoAutonomousSummary,
    pub by_flow_counts: Vec<OttoAutonomousFlowCount>,
    pub items: Vec<OttoAutonomousActionItem>,
}

fn default_wsh_maint_enabled() -> bool {
    true
}

fn default_wsh_maint_start_hour() -> u8 {
    2
}

fn default_wsh_maint_end_hour() -> u8 {
    4
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OttoWorkstationGuardrails {
    pub pause_on_battery: bool,
    pub min_battery_pct: u8,
    pub max_cpu_percent: u8,
    pub min_free_disk_gb: u64,
    pub max_concurrent_worktree_builds: u8,
    pub max_worktree_disk_gb: u64,
    pub max_worktree_age_days: u64,
    pub trace_retention_days: u64,
    pub max_trace_runs: u64,
    #[serde(default = "default_wsh_maint_enabled")]
    pub wsh_maintenance_window_enabled: bool,
    #[serde(default = "default_wsh_maint_start_hour")]
    pub wsh_maintenance_start_hour: u8,
    #[serde(default = "default_wsh_maint_end_hour")]
    pub wsh_maintenance_end_hour: u8,
    #[serde(default)]
    pub wsh_escalate_high_risk_apt: bool,
    #[serde(default)]
    pub auto_stage_npm_patches: bool,
}

impl Default for OttoWorkstationGuardrails {
    fn default() -> Self {
        Self {
            pause_on_battery: true,
            min_battery_pct: 25,
            max_cpu_percent: 80,
            min_free_disk_gb: 15,
            max_concurrent_worktree_builds: 1,
            max_worktree_disk_gb: 2,
            max_worktree_age_days: 7,
            trace_retention_days: 30,
            max_trace_runs: 5000,
            wsh_maintenance_window_enabled: true,
            wsh_maintenance_start_hour: 2,
            wsh_maintenance_end_hour: 4,
            wsh_escalate_high_risk_apt: false,
            auto_stage_npm_patches: false,
        }
    }
}

pub const OTTO_WORKSTATION_GUARDRAILS_KEY: &str = "otto_workstation_guardrails_v1";

/// Workstation/host-wide actions that represent a single shared target rather than
/// a per-app instance. Proposals for these actions are deduplicated and auto-dismissed
/// across all `asset_slug` values (e.g., a chat-staged `spendy` BuildKit prune and a
/// sweep-staged `buildkit` prune refer to the same local Docker BuildKit cache).
pub fn is_global_singleton_proposal_action(action_id: &str) -> bool {
    matches!(
        action_id,
        "prune_buildkit_cache"
            | "wsh_apt_dist_upgrade"
            | "wsh_reboot_host"
            | "upgrade_cloudflared_tunnel"
            | "renew_ssl_cert"
    )
}

impl SreDatabase {
    pub(crate) fn init_otto_tables(&self) -> Result<()> {
        let conn = self.conn();
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS agent_policies (
                action_id TEXT PRIMARY KEY,
                asset_tier TEXT NOT NULL,
                mode TEXT NOT NULL,
                max_allowed_mode TEXT NOT NULL,
                cooldown_secs INTEGER NOT NULL DEFAULT 900,
                shadow_runs_count INTEGER NOT NULL DEFAULT 0,
                shadow_agreed_count INTEGER NOT NULL DEFAULT 0,
                promoted_at TEXT,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS agent_state (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                kill_switch_active INTEGER NOT NULL DEFAULT 0,
                circuit_breaker_state TEXT NOT NULL DEFAULT 'CLOSED',
                tripped_reason TEXT,
                tripped_at TEXT,
                consecutive_failures INTEGER NOT NULL DEFAULT 0,
                daily_t1_calls INTEGER NOT NULL DEFAULT 0,
                daily_t2_calls INTEGER NOT NULL DEFAULT 0,
                budget_date_utc TEXT NOT NULL,
                dropped_noise_24h_count INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS agent_trace_runs (
                id TEXT PRIMARY KEY,
                trigger_kind TEXT NOT NULL,
                domain TEXT NOT NULL,
                asset_slug TEXT,
                final_state TEXT NOT NULL,
                model_used TEXT,
                thinking_level TEXT,
                input_tokens INTEGER NOT NULL DEFAULT 0,
                output_tokens INTEGER NOT NULL DEFAULT 0,
                thought_tokens INTEGER NOT NULL DEFAULT 0,
                duration_ms INTEGER NOT NULL DEFAULT 0,
                outcome_summary TEXT NOT NULL DEFAULT '',
                error_text TEXT,
                started_at TEXT NOT NULL,
                completed_at TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_agent_trace_runs_started
                ON agent_trace_runs (started_at DESC);

            CREATE TABLE IF NOT EXISTS agent_trace_steps (
                id TEXT PRIMARY KEY,
                trace_run_id TEXT NOT NULL,
                step_index INTEGER NOT NULL,
                step_type TEXT NOT NULL,
                title TEXT NOT NULL,
                status TEXT NOT NULL,
                duration_ms INTEGER NOT NULL DEFAULT 0,
                thinking_summary_md TEXT,
                structured_payload_json TEXT,
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_agent_trace_steps_run_idx
                ON agent_trace_steps (trace_run_id, step_index ASC);

            CREATE TABLE IF NOT EXISTS agent_proposals (
                id TEXT PRIMARY KEY,
                trace_run_id TEXT,
                domain TEXT NOT NULL,
                classification TEXT NOT NULL DEFAULT 'RELIABILITY',
                asset_slug TEXT NOT NULL,
                asset_tier TEXT NOT NULL,
                action_id TEXT NOT NULL,
                params_json TEXT NOT NULL DEFAULT '{}',
                title TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT 'INFO',
                confidence REAL NOT NULL DEFAULT 0.0,
                rca_summary TEXT NOT NULL DEFAULT '',
                evidence_json TEXT NOT NULL DEFAULT '[]',
                diff_preview TEXT,
                rollback_plan_json TEXT,
                blast_radius_flags_json TEXT NOT NULL DEFAULT '[]',
                status TEXT NOT NULL DEFAULT 'PENDING_APPROVAL',
                snoozed_until TEXT,
                created_at TEXT NOT NULL,
                decided_at TEXT,
                executed_at TEXT,
                verification_result_json TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_agent_proposals_status_created
                ON agent_proposals (status, created_at DESC);

            CREATE TABLE IF NOT EXISTS agent_chat_threads (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                context_seed_json TEXT,
                origin_view TEXT,
                origin_entity_id TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_agent_chat_threads_updated
                ON agent_chat_threads (updated_at DESC);

            CREATE TABLE IF NOT EXISTS agent_chat_messages (
                id TEXT PRIMARY KEY,
                thread_id TEXT NOT NULL,
                role TEXT NOT NULL,
                content_md TEXT NOT NULL,
                model_used TEXT,
                thinking_level TEXT,
                thinking_summary_md TEXT,
                tools_used_json TEXT,
                inline_proposal_id TEXT,
                trace_run_id TEXT,
                token_usage_json TEXT,
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_agent_chat_messages_thread_created
                ON agent_chat_messages (thread_id, created_at ASC);

            CREATE TABLE IF NOT EXISTS agent_saved_prompts (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                prompt_text TEXT NOT NULL,
                category TEXT NOT NULL DEFAULT 'GENERAL',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS agent_log_cursors (
                source_key TEXT PRIMARY KEY,
                cursor_value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS agent_audit_ledger (
                id TEXT PRIMARY KEY,
                event_type TEXT NOT NULL,
                action_id TEXT,
                asset_slug TEXT,
                decision TEXT NOT NULL,
                reason TEXT NOT NULL,
                trace_run_id TEXT,
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_agent_audit_ledger_created
                ON agent_audit_ledger (created_at DESC);

            CREATE TABLE IF NOT EXISTS agent_soak_sessions (
                id TEXT PRIMARY KEY,
                app_slug TEXT NOT NULL,
                hosting_target TEXT NOT NULL,
                release_id TEXT NOT NULL,
                previous_image_tag TEXT,
                has_db_migration INTEGER NOT NULL DEFAULT 0,
                started_at TEXT NOT NULL,
                ends_at TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'SOAKING',
                samples_json TEXT NOT NULL DEFAULT '[]',
                trace_run_id TEXT,
                updated_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_agent_soak_sessions_status_ends
                ON agent_soak_sessions (status, ends_at DESC);

            CREATE INDEX IF NOT EXISTS idx_agent_soak_sessions_slug_started
                ON agent_soak_sessions (app_slug, started_at DESC);

            CREATE TABLE IF NOT EXISTS agent_handoff_packets (
                id TEXT PRIMARY KEY,
                proposal_id TEXT,
                trace_run_id TEXT,
                app_slug TEXT NOT NULL,
                category TEXT NOT NULL,
                summary TEXT NOT NULL,
                logs_scrubbed TEXT NOT NULL DEFAULT '',
                diff_patch TEXT,
                status TEXT NOT NULL DEFAULT 'OPEN',
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_agent_handoff_packets_created
                ON agent_handoff_packets (created_at DESC);

            CREATE TABLE IF NOT EXISTS agent_waf_leases (
                id TEXT PRIMARY KEY,
                proposal_id TEXT,
                cf_zone_id TEXT NOT NULL,
                cf_zone_name TEXT NOT NULL DEFAULT '',
                cf_ruleset_id TEXT NOT NULL,
                cf_rule_id TEXT NOT NULL,
                rule_description TEXT NOT NULL DEFAULT '',
                rule_expression TEXT NOT NULL,
                action_type TEXT NOT NULL,
                target_summary TEXT NOT NULL DEFAULT '',
                prior_ruleset_snapshot_json TEXT NOT NULL DEFAULT '{}',
                ttl_minutes INTEGER,
                created_at TEXT NOT NULL,
                expires_at TEXT,
                reverted_at TEXT,
                status TEXT NOT NULL DEFAULT 'ACTIVE',
                trace_run_id TEXT,
                error_text TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_agent_waf_leases_status_expires
                ON agent_waf_leases (status, expires_at ASC);

            CREATE INDEX IF NOT EXISTS idx_agent_waf_leases_created
                ON agent_waf_leases (created_at DESC);

            CREATE TABLE IF NOT EXISTS agent_dropped_noise_events (
                id TEXT PRIMARY KEY,
                actor_ip TEXT NOT NULL,
                actor_asn TEXT NOT NULL DEFAULT '',
                country TEXT NOT NULL DEFAULT '',
                host TEXT NOT NULL DEFAULT '',
                surface TEXT NOT NULL DEFAULT 'PublicWeb',
                reason TEXT NOT NULL,
                score INTEGER NOT NULL DEFAULT 0,
                request_count INTEGER NOT NULL DEFAULT 1,
                sample_paths_json TEXT NOT NULL DEFAULT '[]',
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_agent_dropped_noise_created
                ON agent_dropped_noise_events (created_at DESC);

            CREATE TABLE IF NOT EXISTS agent_upgrade_radar_items (
                id TEXT PRIMARY KEY,
                asset_slug TEXT NOT NULL,
                asset_name TEXT NOT NULL,
                hosting_target TEXT NOT NULL DEFAULT 'wsh-docker',
                category TEXT NOT NULL,
                package_name TEXT NOT NULL,
                current_version TEXT,
                target_version TEXT,
                semver_change TEXT NOT NULL DEFAULT 'PATCH',
                severity TEXT NOT NULL DEFAULT 'LOW',
                stageable INTEGER NOT NULL DEFAULT 0,
                advisory_summary TEXT NOT NULL,
                evidence_json TEXT NOT NULL DEFAULT '{}',
                status TEXT NOT NULL DEFAULT 'OPEN',
                snoozed_until TEXT,
                staged_proposal_id TEXT,
                last_scanned_at TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_agent_upgrade_radar_asset_status
                ON agent_upgrade_radar_items (asset_slug, status, severity);",
        )?;

        let now = Utc::now().to_rfc3339();
        let today = Utc::now().format("%Y-%m-%d").to_string();

        // Seed singleton agent_state idempotently
        conn.execute(
            "INSERT OR IGNORE INTO agent_state (id, kill_switch_active, circuit_breaker_state, consecutive_failures, daily_t1_calls, daily_t2_calls, budget_date_utc, dropped_noise_24h_count, updated_at)
             VALUES (1, 0, 'CLOSED', 0, 0, 0, ?1, 0, ?2)",
            params![today, now],
        )?;

        // Seed compiled action policies idempotently (always safe SHADOW/L3 defaults)
        // and sync compile-time max_allowed_mode ceilings onto existing persisted rows.
        for spec in compiled_action_catalog() {
            let ceiling = spec.max_allowed_mode.as_str();
            conn.execute(
                "INSERT OR IGNORE INTO agent_policies (action_id, asset_tier, mode, max_allowed_mode, cooldown_secs, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    spec.action_id,
                    spec.asset_tier.as_str(),
                    spec.default_mode.as_str(),
                    ceiling,
                    spec.cooldown_secs,
                    now
                ],
            )?;
            conn.execute(
                "UPDATE agent_policies SET max_allowed_mode = ?1 WHERE action_id = ?2 AND max_allowed_mode != ?1",
                params![ceiling, spec.action_id],
            )?;
        }

        // Seed default saved SRE prompts ONLY when table is completely empty
        let prompt_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM agent_saved_prompts", [], |r| r.get(0))
            .unwrap_or(0);
        if prompt_count == 0 {
            let defaults = [
                (
                    "seed-defect-check",
                    "Audit Recent False Positives & Detection Bugs",
                    "Review our most recent Threat SOC findings and quarantined emails. Determine whether any inside-perimeter alerts look like detection or roaming-correlation code defects vs genuine anomalies.",
                    "SECURITY",
                ),
                (
                    "seed-noise-vs-threat",
                    "Outside Threats vs. Background Noise",
                    "Evaluate the active external threat actors against our actual tech stack (Next.js 16 / SQLite behind Cloudflare Access on WSH, and static Cloudflare Pages + D1 on ParakithSite). Which ones are material threats and which are safe to ignore?",
                    "SECURITY",
                ),
                (
                    "seed-fleet-health",
                    "Suite Health & Deploy Telemetry Summary",
                    "Summarize recent deploy telemetry, system logs, and any operational risks across the PanoramaDrSuite fleet.",
                    "RELIABILITY",
                ),
                (
                    "seed-policy-audit",
                    "Explain Otto's Active Safety Guardrails",
                    "List my current Otto policy modes, any L4 hard-blocked invariants, and our Suricata SSH SYN budget status.",
                    "GOVERNANCE",
                ),
            ];
            for (id, title, text, cat) in defaults {
                let _ = conn.execute(
                    "INSERT OR IGNORE INTO agent_saved_prompts (id, title, prompt_text, category, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![id, title, text, cat, now],
                );
            }
        }

        // Auto-prune old Otto trace runs > 30 days and retire stale resolved MCP handoffs
        self.purge_old_otto_traces(30).ok();
        self.resolve_stale_handoff_packets().ok();

        Ok(())
    }

    pub fn purge_old_otto_traces(&self, days: i64) -> Result<()> {
        let cutoff = (Utc::now() - chrono::Duration::days(days.max(1))).to_rfc3339();
        let conn = self.conn();
        conn.execute(
            "DELETE FROM agent_trace_steps WHERE trace_run_id IN (SELECT id FROM agent_trace_runs WHERE started_at < ?1)",
            params![cutoff],
        )?;
        conn.execute(
            "DELETE FROM agent_trace_runs WHERE started_at < ?1",
            params![cutoff],
        )?;
        Ok(())
    }

    pub fn get_otto_state(&self) -> Result<OttoAgentStateRow> {
        let conn = self.conn();
        let today = Utc::now().format("%Y-%m-%d").to_string();
        let now = Utc::now().to_rfc3339();

        let mut row: OttoAgentStateRow = conn.query_row(
            "SELECT kill_switch_active, circuit_breaker_state, tripped_reason, tripped_at,
                    consecutive_failures, daily_t1_calls, daily_t2_calls, budget_date_utc,
                    dropped_noise_24h_count, updated_at
             FROM agent_state WHERE id = 1",
            [],
            |r| {
                Ok(OttoAgentStateRow {
                    kill_switch_active: r.get::<_, i64>(0)? != 0,
                    circuit_breaker_state: r.get(1)?,
                    tripped_reason: r.get(2)?,
                    tripped_at: r.get(3)?,
                    consecutive_failures: r.get(4)?,
                    daily_t1_calls: r.get(5)?,
                    daily_t2_calls: r.get(6)?,
                    budget_date_utc: r.get(7)?,
                    dropped_noise_24h_count: r.get(8)?,
                    updated_at: r.get(9)?,
                })
            },
        )?;

        // Roll over daily call budgets automatically on UTC midnight
        if row.budget_date_utc != today {
            conn.execute(
                "UPDATE agent_state SET daily_t1_calls = 0, daily_t2_calls = 0, budget_date_utc = ?1, updated_at = ?2 WHERE id = 1",
                params![today, now],
            )?;
            row.daily_t1_calls = 0;
            row.daily_t2_calls = 0;
            row.budget_date_utc = today;
            row.updated_at = now;
        }
        Ok(row)
    }

    pub fn set_otto_kill_switch(&self, active: bool, reason: &str) -> Result<OttoAgentStateRow> {
        let now = Utc::now().to_rfc3339();
        self.conn().execute(
            "UPDATE agent_state SET kill_switch_active = ?1, updated_at = ?2 WHERE id = 1",
            params![if active { 1 } else { 0 }, now],
        )?;
        let _ = self.append_otto_audit(
            "KILL_SWITCH",
            None,
            None,
            if active { "ENGAGED" } else { "RELEASED" },
            reason,
            None,
        );
        self.get_otto_state()
    }

    pub fn record_otto_circuit_failure(&self, reason: &str) -> Result<OttoAgentStateRow> {
        let current = self.get_otto_state()?;
        let next_failures = current.consecutive_failures + 1;
        let now = Utc::now().to_rfc3339();
        let should_trip = next_failures >= 2;
        if should_trip {
            self.conn().execute(
                "UPDATE agent_state
                 SET consecutive_failures = ?1, circuit_breaker_state = 'TRIPPED',
                     tripped_reason = ?2, tripped_at = ?3, updated_at = ?3
                 WHERE id = 1",
                params![next_failures, scrub_secrets(reason), now],
            )?;
            let _ = self.append_otto_audit(
                "CIRCUIT_BREAKER",
                None,
                None,
                "TRIPPED",
                reason,
                None,
            );
        } else {
            self.conn().execute(
                "UPDATE agent_state SET consecutive_failures = ?1, updated_at = ?2 WHERE id = 1",
                params![next_failures, now],
            )?;
        }
        self.get_otto_state()
    }

    pub fn reset_otto_circuit_breaker(&self) -> Result<OttoAgentStateRow> {
        let now = Utc::now().to_rfc3339();
        self.conn().execute(
            "UPDATE agent_state
             SET consecutive_failures = 0, circuit_breaker_state = 'CLOSED',
                 tripped_reason = NULL, tripped_at = NULL, updated_at = ?1
             WHERE id = 1",
            params![now],
        )?;
        let _ = self.append_otto_audit(
            "CIRCUIT_BREAKER",
            None,
            None,
            "RESET",
            "Operator manually reset Otto circuit breaker",
            None,
        );
        self.get_otto_state()
    }

    pub fn record_otto_verified_success(&self) -> Result<OttoAgentStateRow> {
        let now = Utc::now().to_rfc3339();
        self.conn().execute(
            "UPDATE agent_state SET consecutive_failures = 0, updated_at = ?1 WHERE id = 1",
            params![now],
        )?;
        self.get_otto_state()
    }

    pub fn last_executed_action_at(
        &self,
        action_id: &str,
        asset_slug: &str,
    ) -> Result<Option<String>> {
        self.conn()
            .query_row(
                "SELECT created_at
                 FROM agent_audit_ledger
                 WHERE action_id = ?1
                   AND asset_slug = ?2
                   AND decision IN ('EXECUTED_L2', 'VERIFIED', 'EXECUTED_L3', 'ROLLED_BACK')
                 ORDER BY created_at DESC
                 LIMIT 1",
                params![action_id, asset_slug],
                |r| r.get(0),
            )
            .optional()
    }

    pub fn count_recent_l2_executions(&self, window_secs: i64) -> Result<i64> {
        let cutoff = (Utc::now() - chrono::Duration::seconds(window_secs.max(60))).to_rfc3339();
        self.conn().query_row(
            "SELECT COUNT(*)
             FROM agent_audit_ledger
             WHERE decision IN ('EXECUTED_L2', 'ROLLED_BACK')
               AND created_at >= ?1",
            params![cutoff],
            |r| r.get(0),
        )
    }

    pub fn increment_otto_ai_usage(&self, is_tier2: bool) -> Result<OttoAgentStateRow> {
        let _ = self.get_otto_state()?; // ensures midnight rollover
        let now = Utc::now().to_rfc3339();
        if is_tier2 {
            self.conn().execute(
                "UPDATE agent_state SET daily_t2_calls = daily_t2_calls + 1, updated_at = ?1 WHERE id = 1",
                params![now],
            )?;
        } else {
            self.conn().execute(
                "UPDATE agent_state SET daily_t1_calls = daily_t1_calls + 1, updated_at = ?1 WHERE id = 1",
                params![now],
            )?;
        }
        self.get_otto_state()
    }

    pub fn list_otto_policies(&self) -> Result<Vec<OttoPolicyRow>> {
        let catalog = compiled_action_catalog();
        let mut stmt = self.conn().prepare(
            "SELECT action_id, asset_tier, mode, max_allowed_mode, cooldown_secs,
                    shadow_runs_count, shadow_agreed_count, promoted_at, updated_at
             FROM agent_policies",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, Option<String>>(7)?,
                r.get::<_, String>(8)?,
            ))
        })?;

        let mut stored = std::collections::HashMap::new();
        for r in rows {
            let tuple = r?;
            stored.insert(tuple.0.clone(), tuple);
        }

        let mut out = Vec::with_capacity(catalog.len());
        for spec in catalog {
            if let Some(t) = stored.get(spec.action_id) {
                out.push(OttoPolicyRow {
                    action_id: spec.action_id.to_string(),
                    domain: spec.domain.to_string(),
                    label: spec.label.to_string(),
                    description: spec.description.to_string(),
                    asset_tier: t.1.clone(),
                    mode: t.2.clone(),
                    max_allowed_mode: spec.max_allowed_mode.as_str().to_string(),
                    cooldown_secs: t.4,
                    shadow_runs_count: t.5,
                    shadow_agreed_count: t.6,
                    promoted_at: t.7.clone(),
                    updated_at: t.8.clone(),
                });
            }
        }
        Ok(out)
    }

    pub fn update_otto_policy_mode(&self, action_id: &str, requested_mode: &str) -> std::result::Result<OttoPolicyRow, String> {
        let catalog = compiled_action_catalog();
        let spec = catalog
            .iter()
            .find(|s| s.action_id == action_id)
            .ok_or_else(|| format!("Unknown action_id '{}'", action_id))?;
        let parsed = AutonomyMode::parse(requested_mode)
            .ok_or_else(|| format!("Invalid autonomy mode '{}'", requested_mode))?;
        if parsed == AutonomyMode::L4HardBlocked {
            return Err("L4_HARD_BLOCKED is compile-time enforced and cannot be assigned manually".to_string());
        }
        if parsed.rank_permissive() > spec.max_allowed_mode.rank_permissive() {
            return Err(format!(
                "Policy mode '{}' exceeds compile-time ceiling '{}' for '{}'",
                parsed.as_str(),
                spec.max_allowed_mode.as_str(),
                spec.action_id
            ));
        }

        let now = Utc::now().to_rfc3339();
        let promoted_at = if parsed == AutonomyMode::L2Auto {
            Some(now.clone())
        } else {
            None
        };
        self.conn()
            .execute(
                "UPDATE agent_policies
                 SET mode = ?1, promoted_at = COALESCE(?2, promoted_at), updated_at = ?3
                 WHERE action_id = ?4",
                params![parsed.as_str(), promoted_at, now, action_id],
            )
            .map_err(|e| format!("Failed to update agent_policies: {}", e))?;

        let _ = self.append_otto_audit(
            "POLICY_CHANGE",
            Some(action_id),
            None,
            parsed.as_str(),
            &format!("Operator set policy '{}' to {}", action_id, parsed.as_str()),
            None,
        );

        self.list_otto_policies()
            .map_err(|e| format!("Failed to reload policies: {}", e))?
            .into_iter()
            .find(|p| p.action_id == action_id)
            .ok_or_else(|| "Policy row disappeared after update".to_string())
    }

    pub fn create_otto_trace_run(
        &self,
        trigger_kind: &str,
        domain: &str,
        asset_slug: Option<&str>,
        model_used: Option<&str>,
        thinking_level: Option<&str>,
    ) -> Result<String> {
        let id = format!("trace-{}", Uuid::new_v4());
        let now = Utc::now().to_rfc3339();
        self.conn().execute(
            "INSERT INTO agent_trace_runs
             (id, trigger_kind, domain, asset_slug, final_state, model_used, thinking_level, started_at)
             VALUES (?1, ?2, ?3, ?4, 'RUNNING', ?5, ?6, ?7)",
            params![id, trigger_kind, domain, asset_slug, model_used, thinking_level, now],
        )?;
        Ok(id)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn append_otto_trace_step(
        &self,
        trace_run_id: &str,
        step_index: i64,
        step_type: &str,
        title: &str,
        status: &str,
        duration_ms: i64,
        thinking_summary_md: Option<&str>,
        structured_payload_json: Option<&str>,
    ) -> Result<String> {
        let id = format!("step-{}", Uuid::new_v4());
        let now = Utc::now().to_rfc3339();
        let safe_title = scrub_secrets(title);
        let safe_thinking = thinking_summary_md.map(scrub_secrets);
        let safe_payload = structured_payload_json.map(scrub_secrets);
        self.conn().execute(
            "INSERT INTO agent_trace_steps
             (id, trace_run_id, step_index, step_type, title, status, duration_ms, thinking_summary_md, structured_payload_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                id,
                trace_run_id,
                step_index,
                step_type,
                safe_title,
                status,
                duration_ms,
                safe_thinking,
                safe_payload,
                now
            ],
        )?;
        Ok(id)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn complete_otto_trace_run(
        &self,
        trace_run_id: &str,
        final_state: &str,
        model_used: Option<&str>,
        thinking_level: Option<&str>,
        input_tokens: i64,
        output_tokens: i64,
        thought_tokens: i64,
        duration_ms: i64,
        outcome_summary: &str,
        error_text: Option<&str>,
    ) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        self.conn().execute(
            "UPDATE agent_trace_runs
             SET final_state = ?1,
                 model_used = COALESCE(?2, model_used),
                 thinking_level = COALESCE(?3, thinking_level),
                 input_tokens = ?4,
                 output_tokens = ?5,
                 thought_tokens = ?6,
                 duration_ms = ?7,
                 outcome_summary = ?8,
                 error_text = ?9,
                 completed_at = ?10
             WHERE id = ?11",
            params![
                final_state,
                model_used,
                thinking_level,
                input_tokens,
                output_tokens,
                thought_tokens,
                duration_ms,
                scrub_secrets(outcome_summary),
                error_text.map(scrub_secrets),
                now,
                trace_run_id
            ],
        )?;
        Ok(())
    }

    /// Reaps any trace runs left in `RUNNING` state longer than `stale_after_mins`
    /// (typically orphaned by a PanoramaSRE restart/upgrade).
    pub fn reap_orphaned_running_trace_runs(&self, stale_after_mins: i64) -> Result<usize> {
        let now = Utc::now();
        let cutoff_iso = (now - chrono::Duration::minutes(stale_after_mins.max(1))).to_rfc3339();
        let now_iso = now.to_rfc3339();
        let changed = self.conn().execute(
            "UPDATE agent_trace_runs
             SET final_state = 'INTERRUPTED',
                 completed_at = ?1,
                 error_text = COALESCE(error_text, 'Reaped orphaned RUNNING trace after PanoramaSRE restart'),
                 outcome_summary = CASE
                     WHEN COALESCE(outcome_summary, '') = '' THEN 'Interrupted by PanoramaSRE restart (reaped on boot)'
                     ELSE outcome_summary
                 END
             WHERE final_state = 'RUNNING'
               AND started_at < ?2",
            params![now_iso, cutoff_iso],
        )?;
        Ok(changed)
    }

    pub fn list_otto_trace_runs(&self, limit: usize) -> Result<Vec<OttoTraceRunRow>> {
        let mut stmt = self.conn().prepare(
            "SELECT id, trigger_kind, domain, asset_slug, final_state, model_used, thinking_level,
                    input_tokens, output_tokens, thought_tokens, duration_ms, outcome_summary,
                    error_text, started_at, completed_at
             FROM agent_trace_runs
             ORDER BY started_at DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit.min(200) as i64], |r| {
            Ok(OttoTraceRunRow {
                id: r.get(0)?,
                trigger_kind: r.get(1)?,
                domain: r.get(2)?,
                asset_slug: r.get(3)?,
                final_state: r.get(4)?,
                model_used: r.get(5)?,
                thinking_level: r.get(6)?,
                input_tokens: r.get(7)?,
                output_tokens: r.get(8)?,
                thought_tokens: r.get(9)?,
                duration_ms: r.get(10)?,
                outcome_summary: r.get(11)?,
                error_text: r.get(12)?,
                started_at: r.get(13)?,
                completed_at: r.get(14)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn get_otto_trace_detail(&self, trace_run_id: &str) -> Result<Option<OttoTraceDetailDto>> {
        let run = self
            .conn()
            .query_row(
                "SELECT id, trigger_kind, domain, asset_slug, final_state, model_used, thinking_level,
                        input_tokens, output_tokens, thought_tokens, duration_ms, outcome_summary,
                        error_text, started_at, completed_at
                 FROM agent_trace_runs WHERE id = ?1",
                params![trace_run_id],
                |r| {
                    Ok(OttoTraceRunRow {
                        id: r.get(0)?,
                        trigger_kind: r.get(1)?,
                        domain: r.get(2)?,
                        asset_slug: r.get(3)?,
                        final_state: r.get(4)?,
                        model_used: r.get(5)?,
                        thinking_level: r.get(6)?,
                        input_tokens: r.get(7)?,
                        output_tokens: r.get(8)?,
                        thought_tokens: r.get(9)?,
                        duration_ms: r.get(10)?,
                        outcome_summary: r.get(11)?,
                        error_text: r.get(12)?,
                        started_at: r.get(13)?,
                        completed_at: r.get(14)?,
                    })
                },
            )
            .optional()?;

        let Some(run) = run else {
            return Ok(None);
        };

        let mut stmt = self.conn().prepare(
            "SELECT id, trace_run_id, step_index, step_type, title, status, duration_ms,
                    thinking_summary_md, structured_payload_json, created_at
             FROM agent_trace_steps
             WHERE trace_run_id = ?1
             ORDER BY step_index ASC",
        )?;
        let rows = stmt.query_map(params![trace_run_id], |r| {
            Ok(OttoTraceStepRow {
                id: r.get(0)?,
                trace_run_id: r.get(1)?,
                step_index: r.get(2)?,
                step_type: r.get(3)?,
                title: r.get(4)?,
                status: r.get(5)?,
                duration_ms: r.get(6)?,
                thinking_summary_md: r.get(7)?,
                structured_payload_json: r.get(8)?,
                created_at: r.get(9)?,
            })
        })?;
        let mut steps = Vec::new();
        for s in rows {
            steps.push(s?);
        }
        Ok(Some(OttoTraceDetailDto { run, steps }))
    }

    pub fn insert_otto_proposal(&self, p: &OttoProposalRow) -> Result<()> {
        self.conn().execute(
            "INSERT INTO agent_proposals
             (id, trace_run_id, domain, classification, asset_slug, asset_tier, action_id, params_json,
              title, severity, confidence, rca_summary, evidence_json, diff_preview, rollback_plan_json,
              blast_radius_flags_json, status, snoozed_until, created_at, decided_at, executed_at, verification_result_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22)",
            params![
                p.id,
                p.trace_run_id,
                p.domain,
                p.classification,
                p.asset_slug,
                p.asset_tier,
                p.action_id,
                scrub_secrets(&p.params_json),
                scrub_secrets(&p.title),
                p.severity,
                p.confidence,
                scrub_secrets(&p.rca_summary),
                scrub_secrets(&p.evidence_json),
                p.diff_preview.as_deref().map(scrub_secrets),
                p.rollback_plan_json.as_deref().map(scrub_secrets),
                p.blast_radius_flags_json,
                p.status,
                p.snoozed_until,
                p.created_at,
                p.decided_at,
                p.executed_at,
                p.verification_result_json.as_deref().map(scrub_secrets)
            ],
        )?;
        if p.status == "SHADOW_LOGGED" {
            let now = Utc::now().to_rfc3339();
            let _ = self.conn().execute(
                "UPDATE agent_policies
                 SET shadow_runs_count = shadow_runs_count + 1,
                     updated_at = ?1
                 WHERE action_id = ?2",
                params![now, p.action_id],
            );
        }
        Ok(())
    }

    pub fn list_otto_proposals(&self, limit: usize) -> Result<Vec<OttoProposalRow>> {
        let mut stmt = self.conn().prepare(
            "SELECT id, trace_run_id, domain, classification, asset_slug, asset_tier, action_id, params_json,
                    title, severity, confidence, rca_summary, evidence_json, diff_preview, rollback_plan_json,
                    blast_radius_flags_json, status, snoozed_until, created_at, decided_at, executed_at, verification_result_json
             FROM agent_proposals
             ORDER BY created_at DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit.min(200) as i64], |r| {
            Ok(OttoProposalRow {
                id: r.get(0)?,
                trace_run_id: r.get(1)?,
                domain: r.get(2)?,
                classification: r.get(3)?,
                asset_slug: r.get(4)?,
                asset_tier: r.get(5)?,
                action_id: r.get(6)?,
                params_json: r.get(7)?,
                title: r.get(8)?,
                severity: r.get(9)?,
                confidence: r.get(10)?,
                rca_summary: r.get(11)?,
                evidence_json: r.get(12)?,
                diff_preview: r.get(13)?,
                rollback_plan_json: r.get(14)?,
                blast_radius_flags_json: r.get(15)?,
                status: r.get(16)?,
                snoozed_until: r.get(17)?,
                created_at: r.get(18)?,
                decided_at: r.get(19)?,
                executed_at: r.get(20)?,
                verification_result_json: r.get(21)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn count_pending_otto_approvals(&self) -> Result<i64> {
        self.conn().query_row(
            "SELECT COUNT(*) FROM agent_proposals WHERE status = 'PENDING_APPROVAL'",
            [],
            |r| r.get(0),
        )
    }

    pub fn update_otto_proposal_status(
        &self,
        proposal_id: &str,
        new_status: &str,
        snoozed_until: Option<&str>,
        verification_json: Option<&str>,
    ) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        self.conn().execute(
            "UPDATE agent_proposals
             SET status = ?1,
                 snoozed_until = ?2,
                 decided_at = COALESCE(decided_at, ?3),
                 verification_result_json = COALESCE(?4, verification_result_json)
             WHERE id = ?5",
            params![
                new_status,
                snoozed_until,
                now,
                verification_json.map(scrub_secrets),
                proposal_id
            ],
        )?;
        Ok(())
    }

    pub fn update_otto_proposal_execution(
        &self,
        proposal_id: &str,
        new_status: &str,
        verification_json: Option<&str>,
        execution_trace_run_id: Option<&str>,
    ) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        self.conn().execute(
            "UPDATE agent_proposals
             SET status = ?1,
                 decided_at = COALESCE(decided_at, ?2),
                 executed_at = COALESCE(executed_at, ?2),
                 verification_result_json = COALESCE(?3, verification_result_json),
                 trace_run_id = COALESCE(?4, trace_run_id)
             WHERE id = ?5",
            params![
                new_status,
                now,
                verification_json.map(scrub_secrets),
                execution_trace_run_id,
                proposal_id
            ],
        )?;
        Ok(())
    }

    pub fn get_otto_proposal_by_id(&self, proposal_id: &str) -> Result<Option<OttoProposalRow>> {
        self.conn()
            .query_row(
                "SELECT id, trace_run_id, domain, classification, asset_slug, asset_tier, action_id, params_json,
                        title, severity, confidence, rca_summary, evidence_json, diff_preview, rollback_plan_json,
                        blast_radius_flags_json, status, snoozed_until, created_at, decided_at, executed_at, verification_result_json
                 FROM agent_proposals
                 WHERE id = ?1",
                params![proposal_id],
                |r| {
                    Ok(OttoProposalRow {
                        id: r.get(0)?,
                        trace_run_id: r.get(1)?,
                        domain: r.get(2)?,
                        classification: r.get(3)?,
                        asset_slug: r.get(4)?,
                        asset_tier: r.get(5)?,
                        action_id: r.get(6)?,
                        params_json: r.get(7)?,
                        title: r.get(8)?,
                        severity: r.get(9)?,
                        confidence: r.get(10)?,
                        rca_summary: r.get(11)?,
                        evidence_json: r.get(12)?,
                        diff_preview: r.get(13)?,
                        rollback_plan_json: r.get(14)?,
                        blast_radius_flags_json: r.get(15)?,
                        status: r.get(16)?,
                        snoozed_until: r.get(17)?,
                        created_at: r.get(18)?,
                        decided_at: r.get(19)?,
                        executed_at: r.get(20)?,
                        verification_result_json: r.get(21)?,
                    })
                },
            )
            .optional()
    }

    pub fn insert_otto_soak_session(&self, s: &OttoSoakSessionRow) -> Result<()> {
        // Supersede any older active soak for the same app so only 1 soak runs per app at a time
        let now = Utc::now().to_rfc3339();
        self.conn().execute(
            "UPDATE agent_soak_sessions SET status = 'SUPERSEDED', updated_at = ?1
             WHERE app_slug = ?2 AND status = 'SOAKING'",
            params![now, s.app_slug],
        )?;
        self.conn().execute(
            "INSERT INTO agent_soak_sessions
             (id, app_slug, hosting_target, release_id, previous_image_tag, has_db_migration,
              started_at, ends_at, status, samples_json, trace_run_id, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                s.id,
                s.app_slug,
                s.hosting_target,
                scrub_secrets(&s.release_id),
                s.previous_image_tag.as_deref().map(scrub_secrets),
                if s.has_db_migration { 1 } else { 0 },
                s.started_at,
                s.ends_at,
                s.status,
                scrub_secrets(&s.samples_json),
                s.trace_run_id,
                s.updated_at
            ],
        )?;
        Ok(())
    }

    pub fn update_otto_soak_session(
        &self,
        soak_id: &str,
        status: &str,
        samples_json: &str,
        trace_run_id: Option<&str>,
    ) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        self.conn().execute(
            "UPDATE agent_soak_sessions
             SET status = ?1,
                 samples_json = ?2,
                 trace_run_id = COALESCE(?3, trace_run_id),
                 updated_at = ?4
             WHERE id = ?5",
            params![status, scrub_secrets(samples_json), trace_run_id, now, soak_id],
        )?;
        Ok(())
    }

    pub fn list_otto_soak_sessions(&self, limit: usize) -> Result<Vec<OttoSoakSessionRow>> {
        let mut stmt = self.conn().prepare(
            "SELECT id, app_slug, hosting_target, release_id, previous_image_tag, has_db_migration,
                    started_at, ends_at, status, samples_json, trace_run_id, updated_at
             FROM agent_soak_sessions
             ORDER BY started_at DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit.min(100) as i64], |r| {
            Ok(OttoSoakSessionRow {
                id: r.get(0)?,
                app_slug: r.get(1)?,
                hosting_target: r.get(2)?,
                release_id: r.get(3)?,
                previous_image_tag: r.get(4)?,
                has_db_migration: r.get::<_, i64>(5)? != 0,
                started_at: r.get(6)?,
                ends_at: r.get(7)?,
                status: r.get(8)?,
                samples_json: r.get(9)?,
                trace_run_id: r.get(10)?,
                updated_at: r.get(11)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn count_active_otto_soaks(&self) -> Result<i64> {
        self.conn().query_row(
            "SELECT COUNT(*) FROM agent_soak_sessions WHERE status = 'SOAKING'",
            [],
            |r| r.get(0),
        )
    }

    pub fn insert_otto_handoff_packet(&self, pkt: &OttoHandoffPacketRow) -> Result<()> {
        self.conn().execute(
            "INSERT INTO agent_handoff_packets
             (id, proposal_id, trace_run_id, app_slug, category, summary, logs_scrubbed, diff_patch, status, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                pkt.id,
                pkt.proposal_id,
                pkt.trace_run_id,
                pkt.app_slug,
                pkt.category,
                scrub_secrets(&pkt.summary),
                scrub_secrets(&pkt.logs_scrubbed),
                pkt.diff_patch.as_deref().map(scrub_secrets),
                pkt.status,
                pkt.created_at
            ],
        )?;
        Ok(())
    }

    /// Inserts an OPEN handoff packet only if no matching OPEN packet already exists
    /// (matched either by `proposal_id` when present, or by `(app_slug, category, substr(summary, 1, 140))`).
    /// Returns `Ok(true)` if inserted, or `Ok(false)` if deduplicated.
    pub fn insert_otto_handoff_packet_deduped(&self, pkt: &OttoHandoffPacketRow) -> Result<bool> {
        let scrubbed_summary = scrub_secrets(&pkt.summary);
        if let Some(ref pid) = pkt.proposal_id {
            let exists: i64 = self.conn().query_row(
                "SELECT COUNT(*) FROM agent_handoff_packets
                 WHERE status = 'OPEN' AND proposal_id = ?1",
                params![pid],
                |r| r.get(0),
            )?;
            if exists > 0 {
                return Ok(false);
            }
        }
        let prefix_exists: i64 = self.conn().query_row(
            "SELECT COUNT(*) FROM agent_handoff_packets
             WHERE status = 'OPEN'
               AND app_slug = ?1
               AND category = ?2
               AND substr(summary, 1, 140) = substr(?3, 1, 140)",
            params![pkt.app_slug, pkt.category, scrubbed_summary],
            |r| r.get(0),
        )?;
        if prefix_exists > 0 {
            return Ok(false);
        }
        self.insert_otto_handoff_packet(pkt)?;
        Ok(true)
    }

    pub fn list_otto_handoff_packets(&self, limit: usize) -> Result<Vec<OttoHandoffPacketRow>> {
        let mut stmt = self.conn().prepare(
            "SELECT id, proposal_id, trace_run_id, app_slug, category, summary, logs_scrubbed, diff_patch, status, created_at
             FROM agent_handoff_packets
             ORDER BY created_at DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit.min(50) as i64], |r| {
            Ok(OttoHandoffPacketRow {
                id: r.get(0)?,
                proposal_id: r.get(1)?,
                trace_run_id: r.get(2)?,
                app_slug: r.get(3)?,
                category: r.get(4)?,
                summary: r.get(5)?,
                logs_scrubbed: r.get(6)?,
                diff_patch: r.get(7)?,
                status: r.get(8)?,
                created_at: r.get(9)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn record_shadow_feedback(&self, action_id: &str, agreed: bool) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        self.conn().execute(
            "UPDATE agent_policies
             SET shadow_runs_count = shadow_runs_count + 1,
                 shadow_agreed_count = shadow_agreed_count + ?1,
                 updated_at = ?2
             WHERE action_id = ?3",
            params![if agreed { 1 } else { 0 }, now, action_id],
        )?;
        Ok(())
    }

    /// Records operator agreement/disagreement on an already-logged `SHADOW_LOGGED` proposal
    /// without double-incrementing `shadow_runs_count`. Returns `Ok(true)` when a `SHADOW`
    /// policy hits graduation readiness (`>= 10` shadow runs and `>= 90%` agreement).
    pub fn record_shadow_proposal_decision(&self, action_id: &str, agreed: bool) -> Result<bool> {
        let now = Utc::now().to_rfc3339();
        let add_agreed = if agreed { 1i64 } else { 0i64 };
        self.conn().execute(
            "UPDATE agent_policies
             SET shadow_agreed_count = shadow_agreed_count + ?1,
                 shadow_runs_count = MAX(shadow_runs_count, shadow_agreed_count + ?1, 1),
                 updated_at = ?2
             WHERE action_id = ?3",
            params![add_agreed, now, action_id],
        )?;
        let row: Option<(String, i64, i64)> = self
            .conn()
            .query_row(
                "SELECT mode, shadow_runs_count, shadow_agreed_count
                 FROM agent_policies
                 WHERE action_id = ?1",
                params![action_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .ok();
        if let Some((mode, runs, agr)) = row {
            if mode == "SHADOW" && runs >= 10 && (agr * 100 / runs) >= 90 {
                let already_logged: i64 = self
                    .conn()
                    .query_row(
                        "SELECT COUNT(*) FROM agent_audit_ledger
                         WHERE event_type = 'SHADOW_BURN_IN_READY' AND action_id = ?1",
                        params![action_id],
                        |r| r.get(0),
                    )
                    .unwrap_or(0);
                if already_logged == 0 {
                    let _ = self.append_otto_audit(
                        "SHADOW_BURN_IN_READY",
                        Some(action_id),
                        Some("policy"),
                        "READY_FOR_L2",
                        &format!(
                            "Policy '{}' reached {}/{} ({}%) shadow agreement — ready for L2_AUTO promotion.",
                            action_id,
                            agr,
                            runs,
                            agr * 100 / runs
                        ),
                        None,
                    );
                }
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Backfills `shadow_runs_count` and `shadow_agreed_count` from historical proposals for
    /// any policy currently stuck at `0/0`.
    pub fn sync_shadow_burn_in_counts_from_proposals(&self) -> Result<usize> {
        let now = Utc::now().to_rfc3339();
        let mut stmt = self.conn().prepare(
            "SELECT action_id FROM agent_policies WHERE shadow_runs_count = 0",
        )?;
        let action_ids: Vec<String> = stmt
            .query_map([], |r| r.get(0))?
            .filter_map(|r| r.ok())
            .collect();
        drop(stmt);

        let mut updated = 0usize;
        for aid in action_ids {
            let (total, agreed): (i64, i64) = self.conn().query_row(
                "SELECT COUNT(*),
                        COALESCE(SUM(CASE WHEN status = 'SHADOW_AGREED' THEN 1 ELSE 0 END), 0)
                 FROM agent_proposals
                 WHERE action_id = ?1
                   AND status IN ('SHADOW_LOGGED', 'SHADOW_AGREED', 'SHADOW_DISAGREED')",
                params![aid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            if total > 0 {
                let changed = self.conn().execute(
                    "UPDATE agent_policies
                     SET shadow_runs_count = ?1,
                         shadow_agreed_count = ?2,
                         updated_at = ?3
                     WHERE action_id = ?4 AND shadow_runs_count = 0",
                    params![total, agreed, now, aid],
                )?;
                updated += changed;
            }
        }
        Ok(updated)
    }

    pub fn list_otto_chat_threads(&self, limit: usize) -> Result<Vec<OttoChatThreadRow>> {
        let mut stmt = self.conn().prepare(
            "SELECT t.id, t.title, t.context_seed_json, t.origin_view, t.origin_entity_id,
                    (SELECT COUNT(*) FROM agent_chat_messages m WHERE m.thread_id = t.id) as msg_count,
                    t.created_at, t.updated_at
             FROM agent_chat_threads t
             ORDER BY t.updated_at DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit.min(100) as i64], |r| {
            Ok(OttoChatThreadRow {
                id: r.get(0)?,
                title: r.get(1)?,
                context_seed_json: r.get(2)?,
                origin_view: r.get(3)?,
                origin_entity_id: r.get(4)?,
                message_count: r.get(5)?,
                created_at: r.get(6)?,
                updated_at: r.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn create_otto_chat_thread(
        &self,
        title: &str,
        context_seed_json: Option<&str>,
        origin_view: Option<&str>,
        origin_entity_id: Option<&str>,
    ) -> Result<OttoChatThreadRow> {
        let id = format!("thread-{}", Uuid::new_v4());
        let now = Utc::now().to_rfc3339();
        let safe_title = scrub_secrets(title);
        let safe_seed = context_seed_json.map(scrub_secrets);
        self.conn().execute(
            "INSERT INTO agent_chat_threads (id, title, context_seed_json, origin_view, origin_entity_id, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![id, safe_title, safe_seed, origin_view, origin_entity_id, now, now],
        )?;
        Ok(OttoChatThreadRow {
            id,
            title: safe_title,
            context_seed_json: safe_seed,
            origin_view: origin_view.map(|s| s.to_string()),
            origin_entity_id: origin_entity_id.map(|s| s.to_string()),
            message_count: 0,
            created_at: now.clone(),
            updated_at: now,
        })
    }

    pub fn delete_otto_chat_thread(&self, thread_id: &str) -> Result<()> {
        self.conn().execute(
            "DELETE FROM agent_chat_messages WHERE thread_id = ?1",
            params![thread_id],
        )?;
        self.conn().execute(
            "DELETE FROM agent_chat_threads WHERE id = ?1",
            params![thread_id],
        )?;
        Ok(())
    }

    pub fn list_otto_chat_messages(&self, thread_id: &str) -> Result<Vec<OttoChatMessageRow>> {
        let mut stmt = self.conn().prepare(
            "SELECT id, thread_id, role, content_md, model_used, thinking_level, thinking_summary_md,
                    tools_used_json, inline_proposal_id, trace_run_id, token_usage_json, created_at
             FROM agent_chat_messages
             WHERE thread_id = ?1
             ORDER BY created_at ASC",
        )?;
        let rows = stmt.query_map(params![thread_id], |r| {
            Ok(OttoChatMessageRow {
                id: r.get(0)?,
                thread_id: r.get(1)?,
                role: r.get(2)?,
                content_md: r.get(3)?,
                model_used: r.get(4)?,
                thinking_level: r.get(5)?,
                thinking_summary_md: r.get(6)?,
                tools_used_json: r.get(7)?,
                inline_proposal_id: r.get(8)?,
                trace_run_id: r.get(9)?,
                token_usage_json: r.get(10)?,
                created_at: r.get(11)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn insert_otto_chat_message(
        &self,
        thread_id: &str,
        role: &str,
        content_md: &str,
        model_used: Option<&str>,
        thinking_level: Option<&str>,
        thinking_summary_md: Option<&str>,
        tools_used_json: Option<&str>,
        inline_proposal_id: Option<&str>,
        trace_run_id: Option<&str>,
        token_usage_json: Option<&str>,
    ) -> Result<OttoChatMessageRow> {
        let id = format!("msg-{}", Uuid::new_v4());
        let now = Utc::now().to_rfc3339();
        let safe_content = scrub_secrets(content_md);
        let safe_thinking = thinking_summary_md.map(scrub_secrets);
        let safe_tools = tools_used_json.map(scrub_secrets);
        self.conn().execute(
            "INSERT INTO agent_chat_messages
             (id, thread_id, role, content_md, model_used, thinking_level, thinking_summary_md,
              tools_used_json, inline_proposal_id, trace_run_id, token_usage_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                id,
                thread_id,
                role,
                safe_content,
                model_used,
                thinking_level,
                safe_thinking,
                safe_tools,
                inline_proposal_id,
                trace_run_id,
                token_usage_json,
                now
            ],
        )?;
        self.conn().execute(
            "UPDATE agent_chat_threads SET updated_at = ?1 WHERE id = ?2",
            params![now, thread_id],
        )?;
        Ok(OttoChatMessageRow {
            id,
            thread_id: thread_id.to_string(),
            role: role.to_string(),
            content_md: safe_content,
            model_used: model_used.map(|s| s.to_string()),
            thinking_level: thinking_level.map(|s| s.to_string()),
            thinking_summary_md: safe_thinking,
            tools_used_json: safe_tools,
            inline_proposal_id: inline_proposal_id.map(|s| s.to_string()),
            trace_run_id: trace_run_id.map(|s| s.to_string()),
            token_usage_json: token_usage_json.map(|s| s.to_string()),
            created_at: now,
        })
    }

    pub fn list_otto_saved_prompts(&self) -> Result<Vec<OttoSavedPromptRow>> {
        let mut stmt = self.conn().prepare(
            "SELECT id, title, prompt_text, category, created_at
             FROM agent_saved_prompts
             ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(OttoSavedPromptRow {
                id: r.get(0)?,
                title: r.get(1)?,
                prompt_text: r.get(2)?,
                category: r.get(3)?,
                created_at: r.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn insert_otto_saved_prompt(
        &self,
        title: &str,
        prompt_text: &str,
        category: &str,
    ) -> Result<OttoSavedPromptRow> {
        let id = format!("prompt-{}", Uuid::new_v4());
        let now = Utc::now().to_rfc3339();
        let safe_title = scrub_secrets(title);
        let safe_text = scrub_secrets(prompt_text);
        self.conn().execute(
            "INSERT INTO agent_saved_prompts (id, title, prompt_text, category, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![id, safe_title, safe_text, category, now],
        )?;
        Ok(OttoSavedPromptRow {
            id,
            title: safe_title,
            prompt_text: safe_text,
            category: category.to_string(),
            created_at: now,
        })
    }

    pub fn delete_otto_saved_prompt(&self, id: &str) -> Result<()> {
        self.conn()
            .execute("DELETE FROM agent_saved_prompts WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn get_otto_log_cursor(&self, source_key: &str) -> Result<Option<String>> {
        self.conn()
            .query_row(
                "SELECT cursor_value FROM agent_log_cursors WHERE source_key = ?1",
                params![source_key],
                |r| r.get(0),
            )
            .optional()
    }

    pub fn upsert_otto_log_cursor(&self, source_key: &str, cursor_value: &str) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        self.conn().execute(
            "INSERT INTO agent_log_cursors (source_key, cursor_value, updated_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(source_key) DO UPDATE SET cursor_value = excluded.cursor_value, updated_at = excluded.updated_at",
            params![source_key, cursor_value, now],
        )?;
        Ok(())
    }

    pub fn append_otto_audit(
        &self,
        event_type: &str,
        action_id: Option<&str>,
        asset_slug: Option<&str>,
        decision: &str,
        reason: &str,
        trace_run_id: Option<&str>,
    ) -> Result<()> {
        let id = format!("audit-{}", Uuid::new_v4());
        let now = Utc::now().to_rfc3339();
        let safe_reason = scrub_secrets(reason);
        self.conn().execute(
            "INSERT INTO agent_audit_ledger (id, event_type, action_id, asset_slug, decision, reason, trace_run_id, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![id, event_type, action_id, asset_slug, decision, safe_reason, trace_run_id, now],
        )?;

        let level = if decision.contains("BLOCK") || decision == "TRIPPED" || decision == "ENGAGED" {
            "WARN"
        } else {
            "INFO"
        };
        let msg = format!(
            "[Otto {}] {} -> {}: {}",
            event_type,
            action_id.unwrap_or("system"),
            decision,
            safe_reason
        );
        let _ = self.log_action("AGENT_AUDIT", level, &msg, trace_run_id);
        Ok(())
    }

    pub fn count_recent_otto_audit_events(
        &self,
        action_id: &str,
        asset_slug: &str,
        days: i64,
    ) -> Result<usize> {
        let cutoff = (Utc::now() - chrono::Duration::days(days.max(1))).to_rfc3339();
        let cnt: i64 = self.conn().query_row(
            "SELECT COUNT(*) FROM agent_audit_ledger
             WHERE action_id = ?1
               AND asset_slug = ?2
               AND created_at >= ?3",
            params![action_id, asset_slug, cutoff],
            |r| r.get(0),
        )?;
        Ok(cnt.max(0) as usize)
    }

    pub fn get_otto_autonomous_overview(
        &self,
        limit: i64,
        category_filter: Option<&str>,
    ) -> Result<OttoAutonomousOverviewDto> {
        let mut stmt = self.conn().prepare(
            "SELECT id, event_type, action_id, asset_slug, decision, reason, trace_run_id, created_at
             FROM agent_audit_ledger
             WHERE event_type IN ('PRE_ELEVATION_TRIAGE', 'MAINTENANCE_DEFERRED')
                OR (event_type = 'ACTION_EXECUTION' AND decision IN ('EXECUTED_L2', 'EXECUTED_L3', 'ROLLED_BACK', 'VERIFIED', 'FAILED'))
                OR event_type IN ('SOAK_VERIFIED', 'SOAK_ROLLBACK', 'WAF_TTL_RECONCILE', 'WAF_LEASE_AUTO_REVERTED')
             ORDER BY created_at DESC
             LIMIT 1000",
        )?;

        let now = Utc::now();
        let cutoff_24h = now - chrono::Duration::hours(24);
        let cutoff_7d = now - chrono::Duration::days(7);

        let mut summary = OttoAutonomousSummary::default();
        let mut flow_stats: std::collections::HashMap<&'static str, (usize, usize, usize)> =
            std::collections::HashMap::new();

        let flow_defs: [(&'static str, &'static str); 9] = [
            ("triage_unifi_ghost_mac", "UniFi Ghost-MAC Re-Poll"),
            ("triage_appliance_reprobe", "Appliance Live Re-Probe"),
            ("triage_app_health_reprobe", "App Health Re-Probe"),
            ("triage_backup_grace", "GFS Backup Grace"),
            ("triage_collector_retry", "Collector Auto-Retry"),
            ("triage_smoke_recheck", "Smoke Failure Re-Check"),
            ("triage_otto_owned", "Otto L2 Ownership Gate"),
            ("l2_self_heal", "Autonomous L2 Self-Heals"),
            ("soak_guard", "Soak & WAF Auto-Guards"),
        ];

        let mut all_items: Vec<OttoAutonomousActionItem> = Vec::new();
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, String>(7)?,
            ))
        })?;

        for row_res in rows {
            let (id, event_type, action_id, asset_slug, decision, reason, trace_run_id, created_at) =
                row_res?;

            let category = match event_type.as_str() {
                "PRE_ELEVATION_TRIAGE" => "PRE_ELEVATION_TRIAGE",
                "ACTION_EXECUTION" | "MAINTENANCE_DEFERRED" => "L2_SELF_HEAL",
                "SOAK_VERIFIED" | "SOAK_ROLLBACK" => "SOAK_GUARD",
                "WAF_TTL_RECONCILE" | "WAF_LEASE_AUTO_REVERTED" => "WAF_AUTO_DEFENSE",
                _ => "L2_SELF_HEAL",
            };

            let prevented_alert = decision == "SUPPRESSED_BENIGN"
                || decision == "RECOVERED_ON_RETRY"
                || decision == "SUPPRESSED_OTTO_OWNED";
            let is_promoted = decision == "PROMOTED_CONFIRMED";

            let (mutated_state, impact_domain) =
                classify_autonomous_impact(&event_type, action_id.as_deref(), &decision);

            summary.total_autonomous_count += 1;
            if mutated_state {
                summary.state_changes_count += 1;
            }
            if prevented_alert {
                summary.suppressed_alerts_count += 1;
                if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(created_at.trim()) {
                    let utc_dt = dt.with_timezone(&Utc);
                    if utc_dt >= cutoff_24h {
                        summary.suppressed_alerts_24h += 1;
                    }
                    if utc_dt >= cutoff_7d {
                        summary.suppressed_alerts_7d += 1;
                    }
                }
            }
            if decision == "RECOVERED_ON_RETRY" {
                summary.collector_recoveries_count += 1;
            }
            if is_promoted {
                summary.promoted_confirmed_count += 1;
            }
            if category == "L2_SELF_HEAL"
                && decision != "FAILED"
                && decision != "DEFERRED"
                && decision != "EXECUTED_L3"
            {
                summary.l2_self_heals_count += 1;
            }
            if event_type == "SOAK_VERIFIED" {
                summary.soaks_verified_count += 1;
            }

            let flow_key: &'static str = if decision == "SUPPRESSED_OTTO_OWNED" {
                "triage_otto_owned"
            } else {
                match action_id.as_deref() {
                    Some("triage_unifi_ghost_mac") => "triage_unifi_ghost_mac",
                    Some("triage_appliance_reprobe") => "triage_appliance_reprobe",
                    Some("triage_app_health_reprobe") => "triage_app_health_reprobe",
                    Some("triage_backup_grace") => "triage_backup_grace",
                    Some("triage_collector_retry") => "triage_collector_retry",
                    Some("triage_smoke_recheck") => "triage_smoke_recheck",
                    _ if category == "L2_SELF_HEAL" => "l2_self_heal",
                    _ => "soak_guard",
                }
            };
            let entry = flow_stats.entry(flow_key).or_insert((0, 0, 0));
            entry.0 += 1;
            if prevented_alert {
                entry.1 += 1;
            }
            if is_promoted {
                entry.2 += 1;
            }

            let title = if decision == "SUPPRESSED_OTTO_OWNED" {
                match action_id.as_deref() {
                    Some("upgrade_cloudflared_tunnel") => {
                        "Otto-Owned Alert Suppressed: Cloudflare Tunnel".to_string()
                    }
                    Some("wsh_apt_dist_upgrade") => {
                        "Otto-Owned Alert Suppressed: WSH DietPi / APT".to_string()
                    }
                    Some("wsh_reboot_host") => {
                        "Otto-Owned Alert Suppressed: WSH Graceful Reboot".to_string()
                    }
                    Some("restart_container") | Some("restart_tier0_hard_down") => format!(
                        "Otto-Owned Alert Suppressed: Container ({})",
                        asset_slug.as_deref().unwrap_or("app")
                    ),
                    Some("run_gfs_backup") => {
                        "Otto-Owned Alert Suppressed: GFS Database Backup".to_string()
                    }
                    Some("renew_ssl_cert") => format!(
                        "Otto-Owned Alert Suppressed: TLS Renewal ({})",
                        asset_slug.as_deref().unwrap_or("pki")
                    ),
                    _ => format!(
                        "Otto-Owned Alert Suppressed: {}",
                        action_id.as_deref().unwrap_or(&event_type)
                    ),
                }
            } else if event_type == "MAINTENANCE_DEFERRED" {
                format!(
                    "Maintenance Window Deferral ({})",
                    asset_slug.as_deref().unwrap_or("wsh")
                )
            } else {
                match action_id.as_deref() {
                    Some("triage_unifi_ghost_mac") => format!(
                        "UniFi Ghost-MAC Triage ({})",
                        asset_slug.as_deref().unwrap_or("LAN")
                    ),
                    Some("triage_appliance_reprobe") => format!(
                        "Appliance Live Re-Probe ({})",
                        asset_slug.as_deref().unwrap_or("appliance")
                    ),
                    Some("triage_app_health_reprobe") => format!(
                        "App Health Re-Probe ({})",
                        asset_slug.as_deref().unwrap_or("app")
                    ),
                    Some("triage_backup_grace") => "GFS Backup Wake/Schedule Grace".to_string(),
                    Some("triage_actor_reconcile") => {
                        "Adjudicated Threat Actor Reconciliation".to_string()
                    }
                    Some("triage_collector_retry") => format!(
                        "Threat Collector Auto-Retry ({})",
                        asset_slug.as_deref().unwrap_or("collector")
                    ),
                    Some("triage_smoke_recheck") => "Smoke Failure Re-Check & RCA".to_string(),
                    Some("run_gfs_backup") if category == "L2_SELF_HEAL" && decision == "EXECUTED_L3" => {
                        "L3 Approved Execution: Automated GFS Database Backup".to_string()
                    }
                    Some(act) if category == "L2_SELF_HEAL" && decision == "EXECUTED_L3" => format!(
                        "L3 Approved Execution: {} ({})",
                        act,
                        asset_slug.as_deref().unwrap_or("suite")
                    ),
                    Some("run_gfs_backup") if category == "L2_SELF_HEAL" => {
                        "L2 Self-Heal: Automated GFS Database Backup".to_string()
                    }
                    Some(act) if category == "L2_SELF_HEAL" => format!(
                        "L2 Self-Heal: {} ({})",
                        act,
                        asset_slug.as_deref().unwrap_or("suite")
                    ),
                    _ if event_type == "SOAK_VERIFIED" => format!(
                        "Post-Deploy Soak Verified ({})",
                        asset_slug.as_deref().unwrap_or("app")
                    ),
                    _ if event_type == "SOAK_ROLLBACK" => format!(
                        "Auto-Rollback Triggered ({})",
                        asset_slug.as_deref().unwrap_or("app")
                    ),
                    _ if category == "WAF_AUTO_DEFENSE" => format!(
                        "WAF TTL Lease Auto-Reconciled ({})",
                        asset_slug.as_deref().unwrap_or("zone")
                    ),
                    _ => format!(
                        "{} ({})",
                        action_id.as_deref().unwrap_or(&event_type),
                        asset_slug.as_deref().unwrap_or("system")
                    ),
                }
            };

            all_items.push(OttoAutonomousActionItem {
                id,
                event_type,
                category: category.to_string(),
                action_id,
                asset_slug,
                title,
                decision,
                reason,
                prevented_alert,
                trace_run_id,
                created_at,
                evaluation_mode: String::new(),
                thinking_summary_md: None,
                reasoning_steps: Vec::new(),
                mutated_state,
                impact_domain: impact_domain.to_string(),
                execution_duration_ms: None,
            });
        }
        drop(stmt);

        let cat_filter_norm = category_filter
            .map(|c| c.trim().to_ascii_uppercase())
            .filter(|c| !c.is_empty() && c != "ALL");
        let max_items = limit.clamp(1, 500) as usize;
        let mut items: Vec<OttoAutonomousActionItem> = all_items
            .into_iter()
            .filter(|item| {
                cat_filter_norm
                    .as_deref()
                    .map(|c| item.category == c)
                    .unwrap_or(true)
            })
            .take(max_items)
            .collect();

        // Hydrate each item with either real agent_trace_steps (+ Deep-Thinking) or
        // deterministic gate reasoning steps so the UI can expand every entry inline.
        let mut step_stmt = self.conn().prepare(
            "SELECT step_type, title, status, thinking_summary_md, structured_payload_json, duration_ms, created_at
             FROM agent_trace_steps
             WHERE trace_run_id = ?1
             ORDER BY step_index ASC",
        )?;

        for item in &mut items {
            let mut hydrated_steps: Vec<OttoAutonomousReasoningStep> = Vec::new();
            let mut thought_blocks: Vec<String> = Vec::new();
            let mut has_llm_thinking = false;
            let mut exec_step_duration_ms: Option<i64> = None;
            let mut total_step_duration_ms: i64 = 0;

            if let Some(ref tid) = item.trace_run_id {
                let step_rows = step_stmt.query_map(params![tid], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, String>(6)?,
                    ))
                })?;

                for sr in step_rows {
                    let (step_type, raw_title, status, thinking_opt, payload_opt, duration_ms, created_at) = sr?;
                    if duration_ms > 0 {
                        total_step_duration_ms += duration_ms;
                        if step_type.eq_ignore_ascii_case("EXECUTE") && exec_step_duration_ms.is_none() {
                            exec_step_duration_ms = Some(duration_ms);
                        }
                    }
                    if step_type.eq_ignore_ascii_case("LLM_THINKING")
                        || thinking_opt
                            .as_deref()
                            .map(|s| !s.trim().is_empty())
                            .unwrap_or(false)
                    {
                        has_llm_thinking = true;
                    }
                    if let Some(ref t) = thinking_opt {
                        let trimmed = t.trim();
                        if !trimmed.is_empty() {
                            thought_blocks.push(trimmed.to_string());
                        }
                    }

                    let trimmed_title = raw_title.trim();
                    let title_is_json = trimmed_title.starts_with('{') && trimmed_title.ends_with('}');
                    let title_summary = if title_is_json {
                        Some(summarize_trace_payload(trimmed_title))
                    } else {
                        None
                    };
                    let clean_title = if let Some(ref sum) = title_summary {
                        if step_type.eq_ignore_ascii_case("OUTCOME_VERIFY") {
                            format!("Outcome Verification · {}", sum)
                        } else {
                            sum.clone()
                        }
                    } else {
                        raw_title.clone()
                    };

                    let merged_payload_opt = match (title_is_json, payload_opt.as_deref()) {
                        (true, Some(p)) => {
                            if let (
                                Ok(serde_json::Value::Object(title_map)),
                                Ok(serde_json::Value::Object(mut payload_map)),
                            ) = (
                                serde_json::from_str::<serde_json::Value>(trimmed_title),
                                serde_json::from_str::<serde_json::Value>(p.trim()),
                            ) {
                                for (k, v) in title_map {
                                    payload_map.entry(k).or_insert(v);
                                }
                                serde_json::to_string(&serde_json::Value::Object(payload_map)).ok().or_else(|| payload_opt.clone())
                            } else {
                                payload_opt.clone()
                            }
                        }
                        (true, None) => Some(trimmed_title.to_string()),
                        (false, _) => payload_opt.clone(),
                    };

                    let detail = thinking_opt
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_string())
                        .or_else(|| {
                            merged_payload_opt
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(summarize_trace_payload)
                        })
                        .or_else(|| title_summary.clone())
                        .unwrap_or_else(|| clean_title.clone());

                    let mut evidence: Vec<OttoReasoningEvidenceKv> = Vec::new();
                    let mut seen_labels = std::collections::HashSet::<String>::new();
                    if title_is_json {
                        for kv in extract_evidence_kvs_from_json(trimmed_title) {
                            if evidence.len() < 12 && seen_labels.insert(kv.label.clone()) {
                                evidence.push(kv);
                            }
                        }
                    }
                    if let Some(ref p) = merged_payload_opt {
                        for kv in extract_evidence_kvs_from_json(p) {
                            if evidence.len() < 12 && seen_labels.insert(kv.label.clone()) {
                                evidence.push(kv);
                            }
                        }
                    }

                    hydrated_steps.push(OttoAutonomousReasoningStep {
                        step_type,
                        title: clean_title,
                        detail,
                        status,
                        duration_ms: Some(duration_ms),
                        evidence,
                        payload_json: merged_payload_opt,
                        created_at: Some(created_at),
                    });
                }
            }

            item.execution_duration_ms = exec_step_duration_ms.or_else(|| {
                if total_step_duration_ms > 0 {
                    Some(total_step_duration_ms)
                } else {
                    None
                }
            });

            if !hydrated_steps.is_empty() {
                item.evaluation_mode = if has_llm_thinking {
                    "LLM_AND_POLICY".to_string()
                } else {
                    "POLICY_KERNEL".to_string()
                };
                item.thinking_summary_md = if thought_blocks.is_empty() {
                    None
                } else {
                    Some(thought_blocks.join("\n\n"))
                };
                item.reasoning_steps = hydrated_steps;
            } else {
                item.evaluation_mode = if item.trace_run_id.is_some()
                    || item.event_type == "ACTION_EXECUTION"
                    || item.event_type == "MAINTENANCE_DEFERRED"
                    || item.event_type.starts_with("SOAK_")
                    || item.event_type.starts_with("WAF_")
                {
                    "POLICY_KERNEL".to_string()
                } else {
                    "DETERMINISTIC_GATE".to_string()
                };
                item.reasoning_steps = self.build_deterministic_triage_reasoning_enriched(item);
            }
        }
        drop(step_stmt);

        let by_flow_counts = flow_defs
            .into_iter()
            .map(|(fid, label)| {
                let (tot, prev, esc) = flow_stats.get(fid).copied().unwrap_or((0, 0, 0));
                OttoAutonomousFlowCount {
                    flow_id: fid.to_string(),
                    label: label.to_string(),
                    total_count: tot,
                    prevented_count: prev,
                    escalated_count: esc,
                }
            })
            .collect();

        Ok(OttoAutonomousOverviewDto {
            summary,
            by_flow_counts,
            items,
        })
    }

    // ------------------------------------------------------------------------
    // Phase 3: Cloudflare WAF TTL Leases & 1-Click Revert Snapshots
    // ------------------------------------------------------------------------

    pub fn insert_otto_waf_lease(&self, lease: &OttoWafLeaseRow) -> Result<()> {
        let safe_desc = scrub_secrets(&lease.rule_description);
        let safe_expr = scrub_secrets(&lease.rule_expression);
        let safe_target = scrub_secrets(&lease.target_summary);
        let safe_snap = scrub_secrets(&lease.prior_ruleset_snapshot_json);
        let safe_err = lease.error_text.as_deref().map(scrub_secrets);

        self.conn().execute(
            "INSERT OR REPLACE INTO agent_waf_leases (
                id, proposal_id, cf_zone_id, cf_zone_name, cf_ruleset_id, cf_rule_id,
                rule_description, rule_expression, action_type, target_summary,
                prior_ruleset_snapshot_json, ttl_minutes, created_at, expires_at,
                reverted_at, status, trace_run_id, error_text
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
            params![
                lease.id,
                lease.proposal_id,
                lease.cf_zone_id,
                lease.cf_zone_name,
                lease.cf_ruleset_id,
                lease.cf_rule_id,
                safe_desc,
                safe_expr,
                lease.action_type,
                safe_target,
                safe_snap,
                lease.ttl_minutes,
                lease.created_at,
                lease.expires_at,
                lease.reverted_at,
                lease.status,
                lease.trace_run_id,
                safe_err,
            ],
        )?;
        Ok(())
    }

    fn map_waf_lease_row(r: &rusqlite::Row<'_>) -> Result<OttoWafLeaseRow> {
        Ok(OttoWafLeaseRow {
            id: r.get(0)?,
            proposal_id: r.get(1)?,
            cf_zone_id: r.get(2)?,
            cf_zone_name: r.get(3)?,
            cf_ruleset_id: r.get(4)?,
            cf_rule_id: r.get(5)?,
            rule_description: r.get(6)?,
            rule_expression: r.get(7)?,
            action_type: r.get(8)?,
            target_summary: r.get(9)?,
            prior_ruleset_snapshot_json: r.get(10)?,
            ttl_minutes: r.get(11)?,
            created_at: r.get(12)?,
            expires_at: r.get(13)?,
            reverted_at: r.get(14)?,
            status: r.get(15)?,
            trace_run_id: r.get(16)?,
            error_text: r.get(17)?,
        })
    }

    pub fn list_otto_waf_leases(
        &self,
        status_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<OttoWafLeaseRow>> {
        let cap = limit.clamp(1, 200) as i64;
        if let Some(st) = status_filter {
            let mut stmt = self.conn().prepare(
                "SELECT id, proposal_id, cf_zone_id, cf_zone_name, cf_ruleset_id, cf_rule_id,
                        rule_description, rule_expression, action_type, target_summary,
                        prior_ruleset_snapshot_json, ttl_minutes, created_at, expires_at,
                        reverted_at, status, trace_run_id, error_text
                 FROM agent_waf_leases
                 WHERE status = ?1
                 ORDER BY created_at DESC
                 LIMIT ?2",
            )?;
            let rows = stmt
                .query_map(params![st, cap], Self::map_waf_lease_row)?
                .filter_map(|r| r.ok())
                .collect();
            return Ok(rows);
        }

        let mut stmt = self.conn().prepare(
            "SELECT id, proposal_id, cf_zone_id, cf_zone_name, cf_ruleset_id, cf_rule_id,
                    rule_description, rule_expression, action_type, target_summary,
                    prior_ruleset_snapshot_json, ttl_minutes, created_at, expires_at,
                    reverted_at, status, trace_run_id, error_text
             FROM agent_waf_leases
             ORDER BY created_at DESC
             LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![cap], Self::map_waf_lease_row)?
            .filter_map(|r| r.ok())
            .collect();
        Ok(rows)
    }

    pub fn get_otto_waf_lease_by_id(&self, id: &str) -> Result<Option<OttoWafLeaseRow>> {
        self.conn()
            .query_row(
                "SELECT id, proposal_id, cf_zone_id, cf_zone_name, cf_ruleset_id, cf_rule_id,
                        rule_description, rule_expression, action_type, target_summary,
                        prior_ruleset_snapshot_json, ttl_minutes, created_at, expires_at,
                        reverted_at, status, trace_run_id, error_text
                 FROM agent_waf_leases
                 WHERE id = ?1",
                params![id],
                Self::map_waf_lease_row,
            )
            .optional()
    }

    pub fn list_expired_active_waf_leases(&self, now_iso: &str) -> Result<Vec<OttoWafLeaseRow>> {
        let mut stmt = self.conn().prepare(
            "SELECT id, proposal_id, cf_zone_id, cf_zone_name, cf_ruleset_id, cf_rule_id,
                    rule_description, rule_expression, action_type, target_summary,
                    prior_ruleset_snapshot_json, ttl_minutes, created_at, expires_at,
                    reverted_at, status, trace_run_id, error_text
             FROM agent_waf_leases
             WHERE status = 'ACTIVE' AND expires_at IS NOT NULL AND expires_at <= ?1
             ORDER BY expires_at ASC",
        )?;
        let rows = stmt
            .query_map(params![now_iso], Self::map_waf_lease_row)?
            .filter_map(|r| r.ok())
            .collect();
        Ok(rows)
    }

    pub fn mark_otto_waf_lease_reverted(
        &self,
        id: &str,
        next_status: &str,
        reverted_at: &str,
        error_text: Option<&str>,
    ) -> Result<()> {
        let safe_err = error_text.map(scrub_secrets);
        self.conn().execute(
            "UPDATE agent_waf_leases
             SET status = ?1, reverted_at = ?2, error_text = ?3
             WHERE id = ?4",
            params![next_status, reverted_at, safe_err, id],
        )?;
        Ok(())
    }

    // ------------------------------------------------------------------------
    // Phase 3: Stage-0 Dropped Noise Audit Trail & 24h Breakdown ($0 LLM)
    // ------------------------------------------------------------------------

    pub fn record_dropped_noise_events(&self, events: &[OttoDroppedNoiseRow]) -> Result<i64> {
        if events.is_empty() {
            return self.sync_dropped_noise_24h_count();
        }
        let conn = self.conn();
        for ev in events {
            let safe_paths = scrub_secrets(&ev.sample_paths_json);
            conn.execute(
                "INSERT OR REPLACE INTO agent_dropped_noise_events (
                    id, actor_ip, actor_asn, country, host, surface, reason, score,
                    request_count, sample_paths_json, created_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    ev.id,
                    ev.actor_ip,
                    ev.actor_asn,
                    ev.country,
                    ev.host,
                    ev.surface,
                    ev.reason,
                    ev.score,
                    ev.request_count,
                    safe_paths,
                    ev.created_at,
                ],
            )?;
        }
        // Prune older than 7 days and keep latest 500 rows to bound SQLite growth
        let cutoff_7d = (Utc::now() - chrono::Duration::days(7)).to_rfc3339();
        let _ = conn.execute(
            "DELETE FROM agent_dropped_noise_events WHERE created_at < ?1",
            params![cutoff_7d],
        );
        let _ = conn.execute(
            "DELETE FROM agent_dropped_noise_events
             WHERE id NOT IN (SELECT id FROM agent_dropped_noise_events ORDER BY created_at DESC LIMIT 500)",
            [],
        );
        self.sync_dropped_noise_24h_count()
    }

    pub fn sync_dropped_noise_24h_count(&self) -> Result<i64> {
        let cutoff_24h = (Utc::now() - chrono::Duration::hours(24)).to_rfc3339();
        let total: i64 = self
            .conn()
            .query_row(
                "SELECT COALESCE(SUM(request_count), 0) FROM agent_dropped_noise_events WHERE created_at >= ?1",
                params![cutoff_24h],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let now = Utc::now().to_rfc3339();
        let _ = self.conn().execute(
            "UPDATE agent_state SET dropped_noise_24h_count = ?1, updated_at = ?2 WHERE id = 1",
            params![total, now],
        );
        Ok(total)
    }

    pub fn get_dropped_noise_breakdown_24h(&self) -> Result<DroppedNoiseBreakdown> {
        let cutoff_24h = (Utc::now() - chrono::Duration::hours(24)).to_rfc3339();
        let mut stmt = self.conn().prepare(
            "SELECT reason, COUNT(*), COALESCE(SUM(request_count), 0)
             FROM agent_dropped_noise_events
             WHERE created_at >= ?1
             GROUP BY reason",
        )?;
        let mut out = DroppedNoiseBreakdown::default();
        let rows = stmt.query_map(params![cutoff_24h], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?))
        })?;
        for row in rows.flatten() {
            let (reason, cnt, reqs) = row;
            out.total_events += cnt;
            out.total_requests += reqs;
            match reason.as_str() {
                "absent_stack" => out.absent_stack += reqs,
                "edge_blocked_zero_origin" => out.edge_blocked_zero_origin += reqs,
                "static_404_crawler" => out.static_404_crawler += reqs,
                "wan_default_deny" => out.wan_default_deny += reqs,
                _ => {}
            }
        }
        Ok(out)
    }

    pub fn list_dropped_noise_events(&self, hours: i64, limit: usize) -> Result<Vec<OttoDroppedNoiseRow>> {
        let cutoff = (Utc::now() - chrono::Duration::hours(hours.clamp(1, 168))).to_rfc3339();
        let cap = limit.clamp(1, 200) as i64;
        let mut stmt = self.conn().prepare(
            "SELECT id, actor_ip, actor_asn, country, host, surface, reason, score,
                    request_count, sample_paths_json, created_at
             FROM agent_dropped_noise_events
             WHERE created_at >= ?1
             ORDER BY created_at DESC
             LIMIT ?2",
        )?;
        let rows = stmt
            .query_map(params![cutoff, cap], |r| {
                Ok(OttoDroppedNoiseRow {
                    id: r.get(0)?,
                    actor_ip: r.get(1)?,
                    actor_asn: r.get(2)?,
                    country: r.get(3)?,
                    host: r.get(4)?,
                    surface: r.get(5)?,
                    reason: r.get(6)?,
                    score: r.get(7)?,
                    request_count: r.get(8)?,
                    sample_paths_json: r.get(9)?,
                    created_at: r.get(10)?,
                })
            })?
            .filter_map(|r| r.ok())
            .collect();
        Ok(rows)
    }

    // ------------------------------------------------------------------------
    // Phase 4: Upgrade Radar, Handoff Management & Workstation Guardrails
    // ------------------------------------------------------------------------

    pub fn get_otto_workstation_guardrails(&self) -> OttoWorkstationGuardrails {
        self.get_setting(OTTO_WORKSTATION_GUARDRAILS_KEY)
            .ok()
            .flatten()
            .and_then(|raw| serde_json::from_str::<OttoWorkstationGuardrails>(&raw).ok())
            .map(|mut g| {
                g.min_battery_pct = g.min_battery_pct.clamp(5, 95);
                g.max_cpu_percent = g.max_cpu_percent.clamp(25, 99);
                g.min_free_disk_gb = g.min_free_disk_gb.clamp(5, 500);
                g.max_concurrent_worktree_builds = 1; // Compile-time single-build concurrency guardrail
                g.max_worktree_disk_gb = g.max_worktree_disk_gb.clamp(1, 50);
                g.max_worktree_age_days = g.max_worktree_age_days.clamp(1, 60);
                g.trace_retention_days = g.trace_retention_days.clamp(1, 365);
                g.max_trace_runs = g.max_trace_runs.clamp(100, 50_000);
                g.wsh_maintenance_start_hour = g.wsh_maintenance_start_hour.min(23);
                g.wsh_maintenance_end_hour = g.wsh_maintenance_end_hour.min(23);
                g
            })
            .unwrap_or_default()
    }

    pub fn save_otto_workstation_guardrails(
        &self,
        mut guardrails: OttoWorkstationGuardrails,
    ) -> Result<OttoWorkstationGuardrails> {
        guardrails.min_battery_pct = guardrails.min_battery_pct.clamp(5, 95);
        guardrails.max_cpu_percent = guardrails.max_cpu_percent.clamp(25, 99);
        guardrails.min_free_disk_gb = guardrails.min_free_disk_gb.clamp(5, 500);
        guardrails.max_concurrent_worktree_builds = 1;
        guardrails.max_worktree_disk_gb = guardrails.max_worktree_disk_gb.clamp(1, 50);
        guardrails.max_worktree_age_days = guardrails.max_worktree_age_days.clamp(1, 60);
        guardrails.trace_retention_days = guardrails.trace_retention_days.clamp(1, 365);
        guardrails.max_trace_runs = guardrails.max_trace_runs.clamp(100, 50_000);
        guardrails.wsh_maintenance_start_hour = guardrails.wsh_maintenance_start_hour.min(23);
        guardrails.wsh_maintenance_end_hour = guardrails.wsh_maintenance_end_hour.min(23);

        let serialized = serde_json::to_string(&guardrails).unwrap_or_else(|_| "{}".to_string());
        self.set_setting(OTTO_WORKSTATION_GUARDRAILS_KEY, &serialized)?;
        Ok(guardrails)
    }

    pub fn reconcile_otto_upgrade_radar_items(
        &self,
        items: &[OttoUpgradeRadarItemRow],
        scanned_at: &str,
    ) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        let conn = self.conn();

        // Mark any previously OPEN items not seen in this fresh scan as RESOLVED
        let seen_ids: std::collections::HashSet<&str> = items.iter().map(|i| i.id.as_str()).collect();
        let existing_open: Vec<(String, String, Option<String>)> = {
            let mut stmt = conn.prepare(
                "SELECT id, status, snoozed_until FROM agent_upgrade_radar_items",
            )?;
            let rows: Vec<(String, String, Option<String>)> = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .filter_map(|r| r.ok())
                .collect();
            rows
        };

        for (id, status, snoozed_until) in &existing_open {
            if !seen_ids.contains(id.as_str()) && status != "RESOLVED" {
                let _ = conn.execute(
                    "UPDATE agent_upgrade_radar_items SET status = 'RESOLVED', last_scanned_at = ?1 WHERE id = ?2",
                    params![scanned_at, id],
                );
            } else if status == "SNOOZED" {
                // Auto-reopen expired snoozes
                if let Some(until) = snoozed_until {
                    if until.as_str() <= now.as_str() {
                        let _ = conn.execute(
                            "UPDATE agent_upgrade_radar_items SET status = 'OPEN', snoozed_until = NULL WHERE id = ?1",
                            params![id],
                        );
                    }
                }
            }
        }

        for item in items {
            self.upsert_otto_upgrade_radar_item(item, scanned_at, &now)?;
        }

        let _ = self.resolve_stale_handoff_packets();
        Ok(())
    }

    fn upsert_otto_upgrade_radar_item(
        &self,
        item: &OttoUpgradeRadarItemRow,
        scanned_at: &str,
        now: &str,
    ) -> Result<()> {
        let conn = self.conn();
        let existing: Option<(String, Option<String>, Option<String>, String)> = conn
            .query_row(
                "SELECT status, snoozed_until, staged_proposal_id, created_at FROM agent_upgrade_radar_items WHERE id = ?1",
                params![item.id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;

        let (final_status, final_snoozed_until, final_staged_id, final_created_at) =
            match existing {
                Some((st, sn, sp, cr)) => {
                    if st == "SNOOZED"
                        && sn.as_deref().map(|u| u > now).unwrap_or(false)
                    {
                        ("SNOOZED".to_string(), sn, sp, cr)
                    } else if st == "STAGED" && sp.is_some() {
                        ("STAGED".to_string(), None, sp, cr)
                    } else {
                        (item.status.clone(), None, sp, cr)
                    }
                }
                None => (
                    item.status.clone(),
                    item.snoozed_until.clone(),
                    item.staged_proposal_id.clone(),
                    if item.created_at.is_empty() {
                        now.to_string()
                    } else {
                        item.created_at.clone()
                    },
                ),
            };

        conn.execute(
            "INSERT INTO agent_upgrade_radar_items
             (id, asset_slug, asset_name, hosting_target, category, package_name, current_version, target_version,
              semver_change, severity, stageable, advisory_summary, evidence_json, status, snoozed_until,
              staged_proposal_id, last_scanned_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)
             ON CONFLICT(id) DO UPDATE SET
                asset_slug = excluded.asset_slug,
                asset_name = excluded.asset_name,
                hosting_target = excluded.hosting_target,
                category = excluded.category,
                package_name = excluded.package_name,
                current_version = excluded.current_version,
                target_version = excluded.target_version,
                semver_change = excluded.semver_change,
                severity = excluded.severity,
                stageable = excluded.stageable,
                advisory_summary = excluded.advisory_summary,
                evidence_json = excluded.evidence_json,
                status = excluded.status,
                snoozed_until = excluded.snoozed_until,
                staged_proposal_id = excluded.staged_proposal_id,
                last_scanned_at = excluded.last_scanned_at",
            params![
                item.id,
                item.asset_slug,
                item.asset_name,
                item.hosting_target,
                item.category,
                item.package_name,
                item.current_version,
                item.target_version,
                item.semver_change,
                item.severity,
                if item.stageable { 1i64 } else { 0i64 },
                scrub_secrets(&item.advisory_summary),
                scrub_secrets(&item.evidence_json),
                final_status,
                final_snoozed_until,
                final_staged_id,
                scanned_at,
                final_created_at
            ],
        )?;
        Ok(())
    }

    /// Reconciles ONLY local-repo Upgrade Radar items (`NPM_CVE`, `NPM_PATCH`, `NPM_MINOR_MAJOR`,
    /// `NODE_BASE`) for a single `app_slug`, resolving fixed items without touching other apps or
    /// fleet infrastructure categories (`SUITE_PKG_SYNC`, `WSH_APT`, `WSH_OS`, `CLOUDFLARED`, `SSL_CERT`).
    pub fn reconcile_otto_upgrade_radar_items_for_app(
        &self,
        app_slug: &str,
        items: &[OttoUpgradeRadarItemRow],
        scanned_at: &str,
    ) -> Result<usize> {
        let slug = app_slug.trim().to_ascii_lowercase();
        if slug.is_empty() {
            return Ok(0);
        }
        let now = Utc::now().to_rfc3339();
        let conn = self.conn();

        let seen_ids: std::collections::HashSet<&str> = items
            .iter()
            .filter(|i| i.asset_slug.eq_ignore_ascii_case(&slug))
            .map(|i| i.id.as_str())
            .collect();

        let existing_rows: Vec<(String, String, Option<String>)> = {
            let mut stmt = conn.prepare(
                "SELECT id, status, snoozed_until FROM agent_upgrade_radar_items
                 WHERE LOWER(asset_slug) = ?1
                   AND category IN ('NPM_CVE', 'NPM_PATCH', 'NPM_MINOR_MAJOR', 'NODE_BASE')",
            )?;
            let rows = stmt
                .query_map(params![slug], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .filter_map(|r| r.ok())
                .collect();
            rows
        };

        let mut resolved_count = 0usize;
        for (id, status, snoozed_until) in &existing_rows {
            if !seen_ids.contains(id.as_str()) && status != "RESOLVED" {
                let changed = conn.execute(
                    "UPDATE agent_upgrade_radar_items SET status = 'RESOLVED', last_scanned_at = ?1 WHERE id = ?2",
                    params![scanned_at, id],
                )?;
                resolved_count += changed;
            } else if status == "SNOOZED" {
                if let Some(until) = snoozed_until {
                    if until.as_str() <= now.as_str() {
                        let _ = conn.execute(
                            "UPDATE agent_upgrade_radar_items SET status = 'OPEN', snoozed_until = NULL WHERE id = ?1",
                            params![id],
                        );
                    }
                }
            }
        }

        for item in items.iter().filter(|i| i.asset_slug.eq_ignore_ascii_case(&slug)) {
            self.upsert_otto_upgrade_radar_item(item, scanned_at, &now)?;
        }

        let _ = self.resolve_stale_handoff_packets();
        Ok(resolved_count)
    }

    /// Reconciles ONLY `asset_slug = 'wsh'` Upgrade Radar items (APT, DietPi OS, Reboot, cloudflared)
    /// during automatic 5-minute steady-state sweeps without touching per-app npm/Docker radar rows.
    pub fn reconcile_otto_wsh_radar_items(
        &self,
        items: &[OttoUpgradeRadarItemRow],
        scanned_at: &str,
    ) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        let conn = self.conn();
        let seen_ids: std::collections::HashSet<&str> = items.iter().map(|i| i.id.as_str()).collect();

        let existing_wsh: Vec<(String, String, Option<String>)> = {
            let mut stmt = conn.prepare(
                "SELECT id, status, snoozed_until
                 FROM agent_upgrade_radar_items
                 WHERE asset_slug = 'wsh'
                   AND category IN ('WSH_APT_SECURITY', 'WSH_APT_STANDARD', 'WSH_DIETPI_OS', 'WSH_REBOOT_REQUIRED')",
            )?;
            let rows: Vec<(String, String, Option<String>)> = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .filter_map(|r| r.ok())
                .collect();
            rows
        };

        for (id, status, snoozed_until) in &existing_wsh {
            if !seen_ids.contains(id.as_str()) && status != "RESOLVED" {
                let _ = conn.execute(
                    "UPDATE agent_upgrade_radar_items SET status = 'RESOLVED', last_scanned_at = ?1 WHERE id = ?2",
                    params![scanned_at, id],
                );
            } else if status == "SNOOZED" {
                if let Some(until) = snoozed_until {
                    if until.as_str() <= now.as_str() {
                        let _ = conn.execute(
                            "UPDATE agent_upgrade_radar_items SET status = 'OPEN', snoozed_until = NULL WHERE id = ?1",
                            params![id],
                        );
                    }
                }
            }
        }

        for item in items {
            let existing: Option<(String, Option<String>, Option<String>, String)> = conn
                .query_row(
                    "SELECT status, snoozed_until, staged_proposal_id, created_at FROM agent_upgrade_radar_items WHERE id = ?1",
                    params![item.id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?;

            let (final_status, final_snoozed_until, final_staged_id, final_created_at) =
                match existing {
                    Some((st, sn, sp, cr)) => {
                        if st == "SNOOZED"
                            && sn.as_deref().map(|u| u > now.as_str()).unwrap_or(false)
                        {
                            ("SNOOZED".to_string(), sn, sp, cr)
                        } else {
                            (item.status.clone(), None, sp, cr)
                        }
                    }
                    None => (
                        item.status.clone(),
                        item.snoozed_until.clone(),
                        item.staged_proposal_id.clone(),
                        if item.created_at.is_empty() {
                            now.clone()
                        } else {
                            item.created_at.clone()
                        },
                    ),
                };

            conn.execute(
                "INSERT INTO agent_upgrade_radar_items
                 (id, asset_slug, asset_name, hosting_target, category, package_name, current_version, target_version,
                  semver_change, severity, stageable, advisory_summary, evidence_json, status, snoozed_until,
                  staged_proposal_id, last_scanned_at, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)
                 ON CONFLICT(id) DO UPDATE SET
                    asset_slug = excluded.asset_slug,
                    asset_name = excluded.asset_name,
                    hosting_target = excluded.hosting_target,
                    category = excluded.category,
                    package_name = excluded.package_name,
                    current_version = excluded.current_version,
                    target_version = excluded.target_version,
                    semver_change = excluded.semver_change,
                    severity = excluded.severity,
                    stageable = excluded.stageable,
                    advisory_summary = excluded.advisory_summary,
                    evidence_json = excluded.evidence_json,
                    status = excluded.status,
                    snoozed_until = excluded.snoozed_until,
                    staged_proposal_id = excluded.staged_proposal_id,
                    last_scanned_at = excluded.last_scanned_at",
                params![
                    item.id,
                    item.asset_slug,
                    item.asset_name,
                    item.hosting_target,
                    item.category,
                    item.package_name,
                    item.current_version,
                    item.target_version,
                    item.semver_change,
                    item.severity,
                    if item.stageable { 1i64 } else { 0i64 },
                    scrub_secrets(&item.advisory_summary),
                    scrub_secrets(&item.evidence_json),
                    final_status,
                    final_snoozed_until,
                    final_staged_id,
                    scanned_at,
                    final_created_at
                ],
            )?;
        }

        Ok(())
    }

    pub fn list_otto_upgrade_radar_items(&self, limit: usize) -> Result<Vec<OttoUpgradeRadarItemRow>> {
        let cap = limit.clamp(1, 500) as i64;
        let mut stmt = self.conn().prepare(
            "SELECT id, asset_slug, asset_name, hosting_target, category, package_name,
                    current_version, target_version, semver_change, severity, stageable,
                    advisory_summary, evidence_json, status, snoozed_until, staged_proposal_id,
                    last_scanned_at, created_at
             FROM agent_upgrade_radar_items
             ORDER BY
                CASE status WHEN 'OPEN' THEN 0 WHEN 'STAGED' THEN 1 WHEN 'SNOOZED' THEN 2 ELSE 3 END,
                CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END,
                asset_slug ASC, package_name ASC
             LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![cap], |r| {
                Ok(OttoUpgradeRadarItemRow {
                    id: r.get(0)?,
                    asset_slug: r.get(1)?,
                    asset_name: r.get(2)?,
                    hosting_target: r.get(3)?,
                    category: r.get(4)?,
                    package_name: r.get(5)?,
                    current_version: r.get(6)?,
                    target_version: r.get(7)?,
                    semver_change: r.get(8)?,
                    severity: r.get(9)?,
                    stageable: r.get::<_, i64>(10)? != 0,
                    advisory_summary: r.get(11)?,
                    evidence_json: r.get(12)?,
                    status: r.get(13)?,
                    snoozed_until: r.get(14)?,
                    staged_proposal_id: r.get(15)?,
                    last_scanned_at: r.get(16)?,
                    created_at: r.get(17)?,
                })
            })?
            .filter_map(|r| r.ok())
            .collect();
        Ok(rows)
    }

    pub fn get_otto_upgrade_radar_item_by_id(&self, id: &str) -> Result<Option<OttoUpgradeRadarItemRow>> {
        self.conn()
            .query_row(
                "SELECT id, asset_slug, asset_name, hosting_target, category, package_name,
                        current_version, target_version, semver_change, severity, stageable,
                        advisory_summary, evidence_json, status, snoozed_until, staged_proposal_id,
                        last_scanned_at, created_at
                 FROM agent_upgrade_radar_items WHERE id = ?1",
                params![id],
                |r| {
                    Ok(OttoUpgradeRadarItemRow {
                        id: r.get(0)?,
                        asset_slug: r.get(1)?,
                        asset_name: r.get(2)?,
                        hosting_target: r.get(3)?,
                        category: r.get(4)?,
                        package_name: r.get(5)?,
                        current_version: r.get(6)?,
                        target_version: r.get(7)?,
                        semver_change: r.get(8)?,
                        severity: r.get(9)?,
                        stageable: r.get::<_, i64>(10)? != 0,
                        advisory_summary: r.get(11)?,
                        evidence_json: r.get(12)?,
                        status: r.get(13)?,
                        snoozed_until: r.get(14)?,
                        staged_proposal_id: r.get(15)?,
                        last_scanned_at: r.get(16)?,
                        created_at: r.get(17)?,
                    })
                },
            )
            .optional()
    }

    pub fn snooze_otto_upgrade_radar_item(&self, id: &str, days: i64) -> Result<Option<OttoUpgradeRadarItemRow>> {
        if days <= 0 {
            self.conn().execute(
                "UPDATE agent_upgrade_radar_items SET status = 'OPEN', snoozed_until = NULL WHERE id = ?1",
                params![id],
            )?;
        } else {
            let until = (Utc::now() + chrono::Duration::days(days.clamp(1, 365))).to_rfc3339();
            self.conn().execute(
                "UPDATE agent_upgrade_radar_items SET status = 'SNOOZED', snoozed_until = ?1 WHERE id = ?2",
                params![until, id],
            )?;
        }
        self.get_otto_upgrade_radar_item_by_id(id)
    }

    pub fn mark_otto_upgrade_radar_item_staged(&self, id: &str, proposal_id: &str) -> Result<()> {
        self.conn().execute(
            "UPDATE agent_upgrade_radar_items SET status = 'STAGED', staged_proposal_id = ?1, snoozed_until = NULL WHERE id = ?2",
            params![proposal_id, id],
        )?;
        Ok(())
    }

    pub fn mark_otto_upgrade_radar_item_resolved(&self, id: &str, scanned_at: &str) -> Result<()> {
        self.conn().execute(
            "UPDATE agent_upgrade_radar_items SET status = 'RESOLVED', snoozed_until = NULL, last_scanned_at = ?1 WHERE id = ?2",
            params![scanned_at, id],
        )?;
        Ok(())
    }

    /// Marks WSH Debian APT radar items (`WSH_APT_SECURITY` / `WSH_APT_STANDARD`) as `RESOLVED`
    /// after a verified `wsh_apt_dist_upgrade`, while keeping `WSH_DIETPI_OS` and
    /// `WSH_REBOOT_REQUIRED` items `OPEN` until verified separately.
    pub fn mark_otto_wsh_apt_radar_items_resolved(&self, scanned_at: &str) -> Result<usize> {
        let updated = self.conn().execute(
            "UPDATE agent_upgrade_radar_items
             SET status = 'RESOLVED', snoozed_until = NULL, last_scanned_at = ?1
             WHERE asset_slug = 'wsh'
               AND category IN ('WSH_APT_SECURITY', 'WSH_APT_STANDARD')
               AND status != 'RESOLVED'",
            params![scanned_at],
        )?;
        Ok(updated)
    }

    pub fn mark_otto_wsh_dietpi_os_radar_item_resolved(&self, scanned_at: &str) -> Result<usize> {
        let updated = self.conn().execute(
            "UPDATE agent_upgrade_radar_items
             SET status = 'RESOLVED', snoozed_until = NULL, last_scanned_at = ?1
             WHERE id = 'infra:wsh_dietpi_os' AND status != 'RESOLVED'",
            params![scanned_at],
        )?;
        Ok(updated)
    }

    pub fn mark_otto_wsh_reboot_radar_item_resolved(&self, scanned_at: &str) -> Result<usize> {
        let updated = self.conn().execute(
            "UPDATE agent_upgrade_radar_items
             SET status = 'RESOLVED', snoozed_until = NULL, last_scanned_at = ?1
             WHERE id = 'infra:wsh_reboot' AND status != 'RESOLVED'",
            params![scanned_at],
        )?;
        Ok(updated)
    }

    /// Reconciles the single `infra:cloudflared:version` Upgrade Radar item during
    /// steady-state sweeps or post-upgrade checks without touching APT/npm/SSL rows.
    pub fn reconcile_otto_cloudflared_radar_item(
        &self,
        item: Option<&OttoUpgradeRadarItemRow>,
        scanned_at: &str,
    ) -> Result<()> {
        const CF_RADAR_ID: &str = "infra:cloudflared:version";
        let now = Utc::now().to_rfc3339();
        let conn = self.conn();

        let Some(row) = item else {
            let _ = conn.execute(
                "UPDATE agent_upgrade_radar_items
                 SET status = 'RESOLVED', snoozed_until = NULL, last_scanned_at = ?1
                 WHERE id = ?2 AND status != 'RESOLVED'",
                params![scanned_at, CF_RADAR_ID],
            );
            return Ok(());
        };

        let existing: Option<(String, Option<String>, Option<String>, String)> = conn
            .query_row(
                "SELECT status, snoozed_until, staged_proposal_id, created_at
                 FROM agent_upgrade_radar_items WHERE id = ?1",
                params![row.id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;

        let (final_status, final_snoozed_until, final_staged_id, final_created_at) = match existing {
            Some((st, sn, sp, cr)) => {
                if st == "SNOOZED"
                    && sn.as_deref().map(|u| u > now.as_str()).unwrap_or(false)
                {
                    ("SNOOZED".to_string(), sn, sp, cr)
                } else {
                    ("OPEN".to_string(), None, sp, cr)
                }
            }
            None => (
                row.status.clone(),
                row.snoozed_until.clone(),
                row.staged_proposal_id.clone(),
                if row.created_at.is_empty() {
                    now.clone()
                } else {
                    row.created_at.clone()
                },
            ),
        };

        conn.execute(
            "INSERT INTO agent_upgrade_radar_items
             (id, asset_slug, asset_name, hosting_target, category, package_name, current_version, target_version,
              semver_change, severity, stageable, advisory_summary, evidence_json, status, snoozed_until,
              staged_proposal_id, last_scanned_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)
             ON CONFLICT(id) DO UPDATE SET
                asset_slug = excluded.asset_slug,
                asset_name = excluded.asset_name,
                hosting_target = excluded.hosting_target,
                category = excluded.category,
                package_name = excluded.package_name,
                current_version = excluded.current_version,
                target_version = excluded.target_version,
                semver_change = excluded.semver_change,
                severity = excluded.severity,
                stageable = excluded.stageable,
                advisory_summary = excluded.advisory_summary,
                evidence_json = excluded.evidence_json,
                status = excluded.status,
                snoozed_until = excluded.snoozed_until,
                staged_proposal_id = excluded.staged_proposal_id,
                last_scanned_at = excluded.last_scanned_at",
            params![
                row.id,
                row.asset_slug,
                row.asset_name,
                row.hosting_target,
                row.category,
                row.package_name,
                row.current_version,
                row.target_version,
                row.semver_change,
                row.severity,
                if row.stageable { 1i64 } else { 0i64 },
                scrub_secrets(&row.advisory_summary),
                scrub_secrets(&row.evidence_json),
                final_status,
                final_snoozed_until,
                final_staged_id,
                scanned_at,
                final_created_at
            ],
        )?;
        Ok(())
    }

    pub fn list_verified_patch_counts_by_app(&self) -> Result<std::collections::HashMap<String, i64>> {
        let mut stmt = self.conn().prepare(
            "SELECT asset_slug, COUNT(*)
             FROM agent_proposals
             WHERE status = 'PENDING_APPROVAL'
               AND action_id = 'deploy_verified_patch'
             GROUP BY asset_slug",
        )?;
        let mut map = std::collections::HashMap::new();
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
        for row in rows.flatten() {
            map.insert(row.0, row.1);
        }
        Ok(map)
    }

    pub fn list_otto_handoff_packets_filtered(
        &self,
        status: Option<&str>,
        category: Option<&str>,
        app_slug: Option<&str>,
        limit: usize,
    ) -> Result<Vec<OttoHandoffPacketRow>> {
        let cap = limit.clamp(1, 100) as i64;
        let mut stmt = self.conn().prepare(
            "SELECT id, proposal_id, trace_run_id, app_slug, category, summary, logs_scrubbed, diff_patch, status, created_at
             FROM agent_handoff_packets
             WHERE (?1 IS NULL OR status = ?1)
               AND (?2 IS NULL OR category = ?2)
               AND (?3 IS NULL OR app_slug = ?3)
             ORDER BY created_at DESC
             LIMIT ?4",
        )?;
        let rows = stmt
            .query_map(params![status, category, app_slug, cap], |r| {
                Ok(OttoHandoffPacketRow {
                    id: r.get(0)?,
                    proposal_id: r.get(1)?,
                    trace_run_id: r.get(2)?,
                    app_slug: r.get(3)?,
                    category: r.get(4)?,
                    summary: r.get(5)?,
                    logs_scrubbed: r.get(6)?,
                    diff_patch: r.get(7)?,
                    status: r.get(8)?,
                    created_at: r.get(9)?,
                })
            })?
            .filter_map(|r| r.ok())
            .collect();
        Ok(rows)
    }

    pub fn count_open_otto_handoff_packets(&self) -> Result<i64> {
        self.conn().query_row(
            "SELECT COUNT(*) FROM agent_handoff_packets WHERE status = 'OPEN'",
            [],
            |r| r.get(0),
        )
    }

    pub fn update_otto_handoff_packet_status(&self, id: &str, status: &str) -> Result<bool> {
        let allowed = match status {
            "OPEN" | "ACKNOWLEDGED" | "RESOLVED" => status,
            _ => "RESOLVED",
        };
        let changed = self.conn().execute(
            "UPDATE agent_handoff_packets SET status = ?1 WHERE id = ?2",
            params![allowed, id],
        )?;
        Ok(changed > 0)
    }

    /// Finds an existing OPEN handoff packet for a given `proposal_id` so repeated clicks on
    /// "Send to Antigravity MCP" return the existing queued packet instead of creating duplicates.
    pub fn find_open_otto_handoff_by_proposal(
        &self,
        proposal_id: &str,
    ) -> Result<Option<OttoHandoffPacketRow>> {
        self.conn()
            .query_row(
                "SELECT id, proposal_id, trace_run_id, app_slug, category, summary, logs_scrubbed, diff_patch, status, created_at
                 FROM agent_handoff_packets
                 WHERE proposal_id = ?1 AND status = 'OPEN'
                 ORDER BY created_at DESC
                 LIMIT 1",
                params![proposal_id],
                |r| {
                    Ok(OttoHandoffPacketRow {
                        id: r.get(0)?,
                        proposal_id: r.get(1)?,
                        trace_run_id: r.get(2)?,
                        app_slug: r.get(3)?,
                        category: r.get(4)?,
                        summary: r.get(5)?,
                        logs_scrubbed: r.get(6)?,
                        diff_patch: r.get(7)?,
                        status: r.get(8)?,
                        created_at: r.get(9)?,
                    })
                },
            )
            .optional()
    }

    /// Collapses duplicate OPEN handoff packets sharing the same `proposal_id`
    /// OR (when `proposal_id IS NULL`) sharing `(app_slug, category, substr(summary, 1, 140))`,
    /// keeping only the newest OPEN row per group and marking older duplicates RESOLVED.
    pub fn deduplicate_open_handoff_packets(&self) -> Result<usize> {
        let changed_prop = self.conn().execute(
            "UPDATE agent_handoff_packets
             SET status = 'RESOLVED'
             WHERE status = 'OPEN'
               AND proposal_id IS NOT NULL
               AND id NOT IN (
                   SELECT id FROM (
                       SELECT id, ROW_NUMBER() OVER (PARTITION BY proposal_id ORDER BY created_at DESC, rowid DESC) AS rn
                       FROM agent_handoff_packets
                       WHERE status = 'OPEN' AND proposal_id IS NOT NULL
                   ) WHERE rn = 1
               )",
            [],
        )?;
        let changed_null = self.conn().execute(
            "UPDATE agent_handoff_packets
             SET status = 'RESOLVED'
             WHERE status = 'OPEN'
               AND proposal_id IS NULL
               AND id NOT IN (
                   SELECT id FROM (
                       SELECT id, ROW_NUMBER() OVER (
                           PARTITION BY app_slug, category, substr(summary, 1, 140)
                           ORDER BY created_at DESC, rowid DESC
                       ) AS rn
                       FROM agent_handoff_packets
                       WHERE status = 'OPEN' AND proposal_id IS NULL
                   ) WHERE rn = 1
               )",
            [],
        )?;
        let changed_flaps = self.conn().execute(
            "UPDATE agent_handoff_packets
             SET status = 'RESOLVED'
             WHERE status = 'OPEN'
               AND category = 'INCIDENT_RCA'
               AND summary LIKE 'Recurring Appliance Flap:%'
               AND id NOT IN (
                   SELECT id FROM (
                       SELECT id, ROW_NUMBER() OVER (
                           PARTITION BY app_slug, category
                           ORDER BY created_at DESC, rowid DESC
                       ) AS rn
                       FROM agent_handoff_packets
                       WHERE status = 'OPEN'
                         AND category = 'INCIDENT_RCA'
                         AND summary LIKE 'Recurring Appliance Flap:%'
                   ) WHERE rn = 1
               )",
            [],
        )?;
        Ok(changed_prop + changed_null + changed_flaps)
    }

    /// Marks all currently OPEN Antigravity MCP handoff packets as RESOLVED.
    pub fn resolve_all_open_otto_handoff_packets(&self) -> Result<usize> {
        let changed = self.conn().execute(
            "UPDATE agent_handoff_packets SET status = 'RESOLVED' WHERE status = 'OPEN'",
            [],
        )?;
        Ok(changed)
    }

    /// Auto-resolves OPEN Antigravity MCP handoff packets whose linked proposal has transitioned
    /// to a terminal/superseded state (`SUPERSEDED`, `VERIFIED`, `REJECTED`, `ROLLED_BACK`),
    /// whose linked Upgrade Radar item is `RESOLVED`, or whose `DETECTION_DEFECT_SUSPECTED`
    /// defect (`SECRET_EXPLOIT_PROBE` edge-only 301/308 TLS redirect with `originStatus == 0`)
    /// has already been fixed in compiled Stage 0 rules.
    pub fn resolve_stale_handoff_packets(&self) -> Result<usize> {
        let changed = self.conn().execute(
            "UPDATE agent_handoff_packets
             SET status = 'RESOLVED'
             WHERE status = 'OPEN'
               AND (
                   (proposal_id IS NOT NULL AND (
                       proposal_id IN (
                           SELECT id FROM agent_proposals
                           WHERE status IN ('SUPERSEDED', 'VERIFIED', 'REJECTED', 'ROLLED_BACK')
                       )
                       OR proposal_id IN (
                           SELECT id FROM agent_upgrade_radar_items
                           WHERE status = 'RESOLVED'
                       )
                   ))
                   OR (
                       category = 'DETECTION_DEFECT_SUSPECTED'
                       AND summary LIKE '%[SECRET_EXPLOIT_PROBE]%'
                       AND (summary LIKE '%301%' OR diff_patch LIKE '%301%' OR summary LIKE '%308%' OR diff_patch LIKE '%308%')
                       AND (summary LIKE '%originStatus=0%' OR summary LIKE '%originStatus == 0%' OR diff_patch LIKE '%originStatus == 0%')
                   )
                   OR (
                       category = 'DETECTION_DEFECT_SUSPECTED'
                       AND summary LIKE '%[STRICT_PRIVATE_NON_US_PROBE]%'
                       AND (
                           (
                               summary LIKE '%/cdn-cgi/%'
                               AND (
                                   summary LIKE '%originStatus=0%'
                                   OR summary LIKE '%originStatus 0%'
                                   OR summary LIKE '%originStatus == 0%'
                                   OR summary LIKE '%0 origin hits%'
                                   OR summary LIKE '%zero requests reached the origin%'
                               )
                           )
                           OR (
                               (summary LIKE '%parakith.com:%' OR summary LIKE '%www.parakith.com:%')
                               AND summary LIKE '%isolatedPublicEdgeExcludedFromTrack1%'
                           )
                       )
                   )
                   OR (
                       category = 'INCIDENT_RCA'
                       AND summary LIKE 'Deploy failed%'
                       AND EXISTS (
                           SELECT 1 FROM deploy_telemetry_runs d
                           WHERE d.app_slug = agent_handoff_packets.app_slug
                             AND d.status = 'OPTIMAL'
                             AND replace(substr(d.started_at, 1, 19), 'T', ' ') > replace(substr(agent_handoff_packets.created_at, 1, 19), 'T', ' ')
                       )
                   )
               )",
            [],
        )?;
        Ok(changed)
    }

    /// Marks stale `SHADOW_LOGGED` or `PENDING_APPROVAL` `stage_worktree_patch` proposals as
    /// `SUPERSEDED` when their underlying Upgrade Radar item is no longer OPEN + stageable
    /// (e.g., non-direct/dev transitive CVE ripple noise, or `NPM_PATCH` when `auto_stage_npm_patches`
    /// is disabled). Also retires legacy pre-v1.10.26 dev-inclusive transitive `npm audit --json` rows.
    pub fn supersede_stale_worktree_shadow_proposals(&self) -> Result<usize> {
        let _ = self.conn().execute(
            "UPDATE agent_upgrade_radar_items
             SET status = 'RESOLVED', stageable = 0
             WHERE status = 'OPEN'
               AND category = 'NPM_CVE'
               AND COALESCE(evidence_json, '') LIKE '%\"source\":\"npm audit --json\"%'
               AND COALESCE(evidence_json, '') LIKE '%\"isDirect\":false%'",
            [],
        );

        let include_npm_patches = self.get_otto_workstation_guardrails().auto_stage_npm_patches;
        let active_sql = if include_npm_patches {
            "SELECT id FROM agent_upgrade_radar_items
             WHERE status = 'OPEN'
               AND category IN ('NPM_CVE', 'NPM_PATCH')
               AND stageable = 1
               AND COALESCE(evidence_json, '') NOT LIKE '%\"transitive_upstream\"%'
               AND COALESCE(evidence_json, '') NOT LIKE '%\"isDirect\":false%'"
        } else {
            "SELECT id FROM agent_upgrade_radar_items
             WHERE status = 'OPEN'
               AND category = 'NPM_CVE'
               AND stageable = 1
               AND COALESCE(evidence_json, '') NOT LIKE '%\"transitive_upstream\"%'
               AND COALESCE(evidence_json, '') NOT LIKE '%\"isDirect\":false%'"
        };

        let active_stageable_ids: std::collections::HashSet<String> = {
            let mut stmt = self.conn().prepare(active_sql)?;
            let ids = stmt
                .query_map([], |r| r.get::<_, String>(0))?
                .filter_map(|r| r.ok())
                .collect();
            ids
        };

        let candidates: Vec<(String, String)> = {
            let mut stmt = self.conn().prepare(
                "SELECT id, params_json FROM agent_proposals
                 WHERE status IN ('SHADOW_LOGGED', 'PENDING_APPROVAL')
                   AND action_id = 'stage_worktree_patch'",
            )?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
                .filter_map(|r| r.ok())
                .collect();
            rows
        };

        let now = Utc::now().to_rfc3339();
        let mut superseded = 0usize;
        for (pid, params_json) in candidates {
            let radar_id = serde_json::from_str::<serde_json::Value>(&params_json)
                .ok()
                .and_then(|v| v.get("radarItemId").and_then(|r| r.as_str()).map(|s| s.to_string()));
            let is_still_valid = radar_id
                .as_deref()
                .map(|rid| active_stageable_ids.contains(rid))
                .unwrap_or(false);
            if !is_still_valid {
                let _ = self.conn().execute(
                    "UPDATE agent_proposals SET status = 'SUPERSEDED', decided_at = ?1 WHERE id = ?2",
                    params![now, pid],
                );
                superseded += 1;
            }
        }
        let _ = self.resolve_stale_handoff_packets();
        Ok(superseded)
    }

    /// Auto-dismisses open (`PENDING_APPROVAL` or `SHADOW_LOGGED`) proposals for an action when
    /// live telemetry or external changes show the proposal is no longer relevant.
    /// Keeps the proposal in history as `SUPERSEDED` with an annotated `verification_result_json`
    /// reason and writes a `PROPOSAL_AUTO_DISMISSED` audit ledger entry.
    pub fn auto_dismiss_stale_proposals_for_action(
        &self,
        action_id: &str,
        asset_slug: Option<&str>,
        reason: &str,
        reconciled_by: &str,
    ) -> Result<usize> {
        self.auto_dismiss_proposals_internal(action_id, asset_slug, None, reason, reconciled_by)
    }

    /// After a global singleton action succeeds (e.g. `prune_buildkit_cache`, `wsh_apt_dist_upgrade`),
    /// auto-dismisses any parallel duplicate open proposals with the same `action_id`
    /// (across any `asset_slug`), keeping `executed_proposal_id` untouched.
    pub fn auto_dismiss_duplicate_global_proposals_after_execution(
        &self,
        action_id: &str,
        executed_proposal_id: Option<&str>,
        reason: &str,
    ) -> Result<usize> {
        if !is_global_singleton_proposal_action(action_id) {
            return Ok(0);
        }
        self.auto_dismiss_proposals_internal(
            action_id,
            None,
            executed_proposal_id,
            reason,
            "post_execution_dedup",
        )
    }

    fn auto_dismiss_proposals_internal(
        &self,
        action_id: &str,
        asset_slug: Option<&str>,
        exclude_proposal_id: Option<&str>,
        reason: &str,
        reconciled_by: &str,
    ) -> Result<usize> {
        let now = Utc::now().to_rfc3339();
        let candidates: Vec<(String, String)> = {
            let mut stmt = self.conn().prepare(
                "SELECT id, asset_slug FROM agent_proposals
                 WHERE action_id = ?1
                   AND (
                       status IN ('PENDING_APPROVAL', 'SHADOW_LOGGED')
                       OR (status = 'SNOOZED' AND snoozed_until IS NOT NULL AND snoozed_until <= ?2)
                   )",
            )?;
            let rows = stmt
                .query_map(params![action_id, now], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })?
                .filter_map(|r| r.ok())
                .collect();
            rows
        };

        let annotation = serde_json::json!({
            "autoDismissed": true,
            "dismissReason": reason,
            "reconciledBy": reconciled_by,
            "reconciledAt": now,
        })
        .to_string();

        let mut dismissed = 0usize;
        for (pid, slug) in candidates {
            if let Some(excl) = exclude_proposal_id {
                if pid == excl {
                    continue;
                }
            }
            if let Some(target_slug) = asset_slug {
                if !slug.eq_ignore_ascii_case(target_slug) {
                    continue;
                }
            }
            let updated = self.conn().execute(
                "UPDATE agent_proposals
                 SET status = 'SUPERSEDED',
                     decided_at = ?1,
                     verification_result_json = ?2
                 WHERE id = ?3",
                params![now, annotation, pid],
            )?;
            if updated > 0 {
                let _ = self.append_otto_audit(
                    "PROPOSAL_AUTO_DISMISSED",
                    Some(action_id),
                    Some(&slug),
                    "SUPERSEDED",
                    reason,
                    None,
                );
                dismissed += 1;
            }
        }
        if dismissed > 0 {
            let _ = self.resolve_stale_handoff_packets();
        }
        Ok(dismissed)
    }

    pub fn prune_old_otto_traces(&self, retention_days: u64, max_runs: u64) -> Result<usize> {
        let cutoff = (Utc::now() - chrono::Duration::days(retention_days.clamp(1, 365) as i64)).to_rfc3339();
        let conn = self.conn();
        let deleted_age = conn.execute(
            "DELETE FROM agent_trace_runs WHERE started_at < ?1",
            params![cutoff],
        )?;
        let deleted_cap = conn.execute(
            "DELETE FROM agent_trace_runs
             WHERE id NOT IN (
                 SELECT id FROM agent_trace_runs ORDER BY started_at DESC LIMIT ?1
             )",
            params![max_runs.clamp(100, 50_000) as i64],
        )?;
        let _ = conn.execute(
            "DELETE FROM agent_trace_steps WHERE trace_run_id NOT IN (SELECT id FROM agent_trace_runs)",
            [],
        );
        Ok(deleted_age + deleted_cap)
    }
}

pub fn extract_evidence_kvs_from_json(raw: &str) -> Vec<OttoReasoningEvidenceKv> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('{') {
        return Vec::new();
    }
    let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return Vec::new();
    };

    let mut out: Vec<OttoReasoningEvidenceKv> = Vec::new();
    let mut handled = std::collections::HashSet::<&str>::new();

    let push_kv = |out: &mut Vec<OttoReasoningEvidenceKv>,
                   label: &str,
                   value: String,
                   tone: Option<&str>| {
        if !value.trim().is_empty() && out.len() < 12 {
            out.push(OttoReasoningEvidenceKv {
                label: label.to_string(),
                value,
                tone: tone.map(|t| t.to_string()),
            });
        }
    };

    let str_of = |key: &str| -> Option<String> {
        map.get(key)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
    };
    let bool_of = |key: &str| -> Option<bool> { map.get(key).and_then(|v| v.as_bool()) };

    if let Some(v) = str_of("policyMode") {
        handled.insert("policyMode");
        let tone = if v == "L2_AUTO" { "ok" } else { "info" };
        push_kv(&mut out, "Policy Mode", v, Some(tone));
    }
    if let Some(v) = str_of("actionId") {
        handled.insert("actionId");
        push_kv(&mut out, "Action", v, Some("info"));
    }
    if let Some(v) = str_of("alertKey") {
        handled.insert("alertKey");
        push_kv(&mut out, "Alert Key", v, Some("muted"));
    }
    if let Some(v) = str_of("runningVersion") {
        handled.insert("runningVersion");
        push_kv(&mut out, "Running Version", v, Some("muted"));
    }
    if let Some(v) = str_of("latestVersion") {
        handled.insert("latestVersion");
        push_kv(&mut out, "Latest Version", v, Some("info"));
    }
    if let Some(v) = str_of("maintenanceWindow") {
        handled.insert("maintenanceWindow");
        push_kv(&mut out, "Maintenance Window", v, Some("info"));
    }
    if let Some(b) = bool_of("inMaintenanceWindow") {
        handled.insert("inMaintenanceWindow");
        push_kv(
            &mut out,
            "Window Active",
            if b { "Inside Window".to_string() } else { "Deferred Until Window".to_string() },
            Some(if b { "ok" } else { "warn" }),
        );
    }
    if let Some(b) = bool_of("killSwitchActive") {
        handled.insert("killSwitchActive");
        push_kv(
            &mut out,
            "Kill-Switch",
            if b { "ENGAGED".to_string() } else { "Off".to_string() },
            Some(if b { "danger" } else { "ok" }),
        );
    }
    if let Some(v) = str_of("circuitBreakerState") {
        handled.insert("circuitBreakerState");
        let tone = if v == "TRIPPED" { "danger" } else { "ok" };
        push_kv(&mut out, "Circuit Breaker", v, Some(tone));
    }
    if let Some(n) = map.get("consecutiveFailures").and_then(|v| v.as_i64()) {
        handled.insert("consecutiveFailures");
        push_kv(
            &mut out,
            "Failures",
            n.to_string(),
            Some(if n > 0 { "warn" } else { "ok" }),
        );
    }
    if let Some(b) = bool_of("cooldownActive") {
        handled.insert("cooldownActive");
        push_kv(
            &mut out,
            "Cooldown",
            if b { "Active".to_string() } else { "Clear".to_string() },
            Some(if b { "warn" } else { "ok" }),
        );
    }
    if let Some(n) = map.get("cooldownSecs").and_then(|v| v.as_i64()) {
        handled.insert("cooldownSecs");
        push_kv(&mut out, "Cooldown Window", format!("{}s", n), Some("muted"));
    }
    if let Some(v) = str_of("lastExecutedAt") {
        handled.insert("lastExecutedAt");
        push_kv(&mut out, "Last Executed", v, Some("muted"));
    }
    if let Some(n) = map.get("hourlyL2Count").and_then(|v| v.as_i64()) {
        handled.insert("hourlyL2Count");
        let cap = map.get("hourlyL2Cap").and_then(|v| v.as_i64()).unwrap_or(3);
        handled.insert("hourlyL2Cap");
        push_kv(
            &mut out,
            "Hourly L2 Budget",
            format!("{}/{}", n, cap),
            Some(if n >= cap { "warn" } else { "ok" }),
        );
    }
    if let Some(n) = map.get("aptCount").and_then(|v| v.as_i64()) {
        handled.insert("aptCount");
        push_kv(&mut out, "APT Packages", n.to_string(), Some("info"));
    }
    if let Some(arr) = map.get("highRiskPackages").and_then(|v| v.as_array()) {
        handled.insert("highRiskPackages");
        push_kv(
            &mut out,
            "High-Risk APT",
            if arr.is_empty() {
                "0".to_string()
            } else {
                arr.iter()
                    .filter_map(|x| x.as_str())
                    .take(4)
                    .collect::<Vec<_>>()
                    .join(", ")
            },
            Some(if arr.is_empty() { "ok" } else { "warn" }),
        );
    }
    if let Some(n) = map.get("daysRemaining").and_then(|v| v.as_i64()) {
        handled.insert("daysRemaining");
        push_kv(
            &mut out,
            "TLS Days Left",
            format!("{}d", n),
            Some(if n < 7 { "danger" } else if n < 21 { "warn" } else { "ok" }),
        );
    }
    if let Some(n) = map.get("exitCode").and_then(|v| v.as_i64()) {
        handled.insert("exitCode");
        push_kv(
            &mut out,
            "Exit Code",
            n.to_string(),
            Some(if n == 0 { "ok" } else { "danger" }),
        );
    }
    if let Some(b) = bool_of("verified") {
        handled.insert("verified");
        push_kv(
            &mut out,
            "Verified",
            if b { "Yes".to_string() } else { "No".to_string() },
            Some(if b { "ok" } else { "danger" }),
        );
    }
    if let Some(b) = bool_of("rebootRequired") {
        handled.insert("rebootRequired");
        push_kv(
            &mut out,
            "Reboot Required",
            if b { "Yes".to_string() } else { "No".to_string() },
            Some(if b { "warn" } else { "ok" }),
        );
    }
    if let Some(n) = map.get("appsScanned").and_then(|v| v.as_i64()) {
        handled.insert("appsScanned");
        push_kv(&mut out, "Apps Scanned", n.to_string(), Some("info"));
    }
    if let Some(v) = str_of("escalationFallback") {
        handled.insert("escalationFallback");
        push_kv(&mut out, "Escalates If", v, Some("muted"));
    }
    if let Some(b) = bool_of("pushoverAlertStateUntouched") {
        handled.insert("pushoverAlertStateUntouched");
        push_kv(
            &mut out,
            "Alert Key State",
            if b {
                "Unmarked (instant fallback ready)".to_string()
            } else {
                "Marked".to_string()
            },
            Some("ok"),
        );
    }
    if let Some(v) = str_of("reason") {
        handled.insert("reason");
        push_kv(&mut out, "Reason", v, Some("muted"));
    }

    // Include remaining primitive keys so custom trace payloads remain inspectable
    let mut extra_keys: Vec<&String> = map
        .keys()
        .filter(|k| !handled.contains(k.as_str()) && *k != "outputTail")
        .collect();
    extra_keys.sort();
    for k in extra_keys {
        if out.len() >= 12 {
            break;
        }
        let val = &map[k];
        let rendered = match val {
            serde_json::Value::String(s) if !s.trim().is_empty() => s.trim().chars().take(64).collect(),
            serde_json::Value::Number(n) => n.to_string(),
            serde_json::Value::Bool(b) => (if *b { "Yes" } else { "No" }).to_string(),
            serde_json::Value::Array(arr) => format!("{} item(s)", arr.len()),
            _ => continue,
        };
        push_kv(&mut out, k, rendered, Some("muted"));
    }

    out
}

fn summarize_trace_payload(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
            if let Some(summary) = v
                .get("summary")
                .and_then(|x| x.as_str())
                .filter(|s| !s.trim().is_empty())
            {
                return summary.trim().to_string();
            }
            if let Some(detail) = v
                .get("detail")
                .and_then(|x| x.as_str())
                .filter(|s| !s.trim().is_empty())
            {
                return detail.trim().to_string();
            }
            if let Some(exec_detail) = v
                .get("execDetail")
                .and_then(|x| x.as_str())
                .filter(|s| !s.trim().is_empty())
            {
                return exec_detail.trim().to_string();
            }
            let mut parts = Vec::new();
            if let Some(code) = v.get("exitCode").and_then(|x| x.as_i64()) {
                parts.push(format!("Exit code {}", code));
            }
            if let Some(ver) = v.get("verified").and_then(|x| x.as_bool()) {
                parts.push(
                    if ver {
                        "Verified PASS"
                    } else {
                        "Verification FAILED"
                    }
                    .to_string(),
                );
            }
            if let Some(rb) = v.get("rebootRequired").and_then(|x| x.as_bool()) {
                parts.push(
                    if rb {
                        "Reboot required"
                    } else {
                        "No reboot required"
                    }
                    .to_string(),
                );
            }
            if let Some(rv) = v
                .get("runningVersion")
                .and_then(|x| x.as_str())
                .filter(|s| !s.trim().is_empty())
            {
                parts.push(format!("Running {}", rv.trim()));
            }
            if !parts.is_empty() {
                return parts.join(" · ");
            }
        }
    }
    let clean: String = trimmed.chars().take(280).collect();
    if trimmed.chars().count() > 280 {
        format!("{}...", clean)
    } else {
        clean
    }
}

pub fn classify_autonomous_impact(
    event_type: &str,
    action_id: Option<&str>,
    decision: &str,
) -> (bool, &'static str) {
    if matches!(
        event_type,
        "PRE_ELEVATION_TRIAGE" | "MAINTENANCE_DEFERRED" | "SOAK_VERIFIED"
    ) || matches!(
        decision,
        "DEFERRED"
            | "FAILED"
            | "SUPPRESSED_BENIGN"
            | "SUPPRESSED_OTTO_OWNED"
            | "RECOVERED_ON_RETRY"
            | "PROMOTED_CONFIRMED"
            | "HEALTHY_VERIFIED"
            | "SKIPPED"
    ) {
        return (false, "NONE");
    }

    if matches!(
        event_type,
        "SOAK_ROLLBACK" | "WAF_TTL_RECONCILE" | "WAF_LEASE_AUTO_REVERTED"
    ) {
        return (true, "SITE");
    }

    if event_type == "ACTION_EXECUTION"
        && matches!(
            decision,
            "EXECUTED_L2" | "EXECUTED_L3" | "VERIFIED" | "ROLLED_BACK"
        )
    {
        return match action_id {
            Some("run_gfs_backup") | Some("stage_worktree_patch") => (true, "DATA"),
            Some("wsh_apt_dist_upgrade") | Some("wsh_reboot_host") | Some("prune_buildkit_cache") => {
                (true, "SYSTEM")
            }
            Some("upgrade_cloudflared_tunnel")
            | Some("restart_container")
            | Some("restart_tier0_hard_down")
            | Some("rollback_n3_db_safe")
            | Some("renew_ssl_cert")
            | Some("apply_cf_temp_challenge")
            | Some("apply_cf_permanent_waf")
            | Some("deploy_verified_patch") => (true, "SITE"),
            Some("run_smoke_recheck") | Some("create_bug_handoff") => (false, "NONE"),
            _ => (true, "SYSTEM"),
        };
    }

    (false, "NONE")
}

pub fn build_deterministic_triage_reasoning(
    event_type: &str,
    action_id: Option<&str>,
    asset_slug: Option<&str>,
    decision: &str,
    reason: &str,
) -> Vec<OttoAutonomousReasoningStep> {
    let target = asset_slug.unwrap_or("system");
    let verdict_status = match decision {
        "FAILED" | "ROLLED_BACK" => "FAILED",
        "PROMOTED_CONFIRMED" => "WARN",
        _ => "OK",
    }
    .to_string();

    let (trigger_title, trigger_detail, check_title, check_detail) = match action_id {
        Some("triage_unifi_ghost_mac") => (
            "Ephemeral Client Sighting Detected",
            format!(
                "UniFi controller reported client '{}' without an established steady state.",
                target
            ),
            "10s Re-Poll & Privilege Signal Check",
            format!(
                "Re-polled live UniFi stations for '{}' and correlated DHCP/VLAN IP allocation, CEF IPS alerts, SSH bursts, and PanoramaAuth anomalies.",
                target
            ),
        ),
        Some("triage_appliance_reprobe") => (
            "Initial Appliance Probe Anomaly",
            format!(
                "First telemetry pass flagged '{}' offline or unreachable; Pushover hold gate engaged.",
                target
            ),
            "4-Second Direct Live Re-Probe",
            format!(
                "Re-probed '{}' directly over the workstation/LAN socket with a 4s timeout to rule out transient wake/mDNS blips.",
                target
            ),
        ),
        Some("triage_app_health_reprobe") => (
            "Single-App Health Anomaly",
            format!(
                "Monitor detected an isolated health error on '{}' while sibling suite apps remained healthy.",
                target
            ),
            "Isolated 4-Second Health Re-Probe",
            format!(
                "Re-queried the health endpoint for '{}' after 4s without acquiring WSH SSH locks to confirm whether it was a momentary restart.",
                target
            ),
        ),
        Some("triage_backup_grace") => (
            "Post-Wake Backup Window Check",
            format!(
                "Scheduled 02:00 AM GFS ledger ('{}') showed an in-progress wake/Task Scheduler catch-up window.",
                target
            ),
            "Local GFS Ledger & Running PID Correlation",
            "Inspected backup_history.json and backup_run_state.json for active BackupManager.ps1 execution and verified today's snapshot."
                .to_string(),
        ),
        Some("triage_collector_retry") => (
            "360 Threat Collector Transient Error",
            format!(
                "Initial Stage 0 fetch for collector '{}' failed on the first attempt.",
                target
            ),
            "4-Second Single Automatic Collector Retry",
            format!(
                "Retried the '{}' API collector once after a 4s backoff before firing an outage alert.",
                target
            ),
        ),
        Some("triage_smoke_recheck") => (
            "Scheduled Production Smoke Failure",
            "Scheduled Production Smoke Suite reported failed assertion(s); Pushover hold gate engaged."
                .to_string(),
            "Bounded Re-Run & Root-Cause Classification",
            "Re-ran smoke-tests.ts --json once to separate transient blips from persistent failures, classified upstream credential vs container faults, and published INCIDENT_RCA if persistent."
                .to_string(),
        ),
        Some("triage_actor_reconcile") => (
            "Stale Threat Actor Severity Mismatch Check",
            "Background hygiene scan checked HIGH/CRITICAL active threat_actors rows with zero origin_200s."
                .to_string(),
            "Finding Disposition & Origin-Breach Cross-Check",
            "Verified whether any ACTIVE HIGH/CRITICAL findings remain for those zero-breach IPs before updating actor severity/disposition."
                .to_string(),
        ),
        _ if event_type == "SOAK_VERIFIED" || event_type == "SOAK_ROLLBACK" => (
            "Post-Deploy Soak Telemetry Window",
            format!(
                "Evaluated production health, HTTP 5xx, and latency samples for '{}' over the post-deploy soak window.",
                target
            ),
            "Soak Health Gate Evaluation",
            format!(
                "Evaluated soak acceptance invariants and Policy Kernel constraints for '{}'.",
                target
            ),
        ),
        _ if event_type.starts_with("WAF_") => (
            "Cloudflare WAF Lease Lifecycle Check",
            format!("Inspected expiring/active managed WAF rule lease on '{}'.", target),
            "Cloudflare Ruleset Reconciliation",
            "Compared leased rule expiration timestamp against Cloudflare ruleset state while preserving L4-06 anti-self-lockout bounds."
                .to_string(),
        ),
        _ => (
            "Autonomous Trigger Condition Met",
            format!(
                "Otto steady-state / event evaluator triggered '{}' on '{}'.",
                action_id.unwrap_or(event_type),
                target
            ),
            "Compiled Policy Kernel & Guardrail Validation",
            "Verified Kill-Switch off, Circuit Breaker closed, cooldowns, hourly L2 cap, and compiled action invariants."
                .to_string(),
        ),
    };

    let steps = vec![
        OttoAutonomousReasoningStep {
            step_type: "TRIGGER".to_string(),
            title: trigger_title.to_string(),
            detail: trigger_detail,
            status: "OK".to_string(),
            duration_ms: None,
            evidence: Vec::new(),
            payload_json: None,
            created_at: None,
        },
        OttoAutonomousReasoningStep {
            step_type: "CHECK".to_string(),
            title: check_title.to_string(),
            detail: check_detail,
            status: "OK".to_string(),
            duration_ms: None,
            evidence: Vec::new(),
            payload_json: None,
            created_at: None,
        },
        OttoAutonomousReasoningStep {
            step_type: "VERDICT".to_string(),
            title: format!("Decision: {}", decision),
            detail: reason.trim().to_string(),
            status: verdict_status,
            duration_ms: None,
            evidence: Vec::new(),
            payload_json: None,
            created_at: None,
        },
    ];
    steps
}

impl SreDatabase {
    fn build_deterministic_triage_reasoning_enriched(
        &self,
        item: &OttoAutonomousActionItem,
    ) -> Vec<OttoAutonomousReasoningStep> {
        let target = item.asset_slug.as_deref().unwrap_or("system");
        if item.decision == "SUPPRESSED_OTTO_OWNED" {
            let action_id = item.action_id.as_deref().unwrap_or("unknown");
            let state = self.get_otto_state().ok();
            let policies = self.list_otto_policies().unwrap_or_default();
            let policy = policies.iter().find(|p| p.action_id == action_id);
            let policy_mode = policy
                .map(|p| p.mode.clone())
                .unwrap_or_else(|| "L2_AUTO".to_string());
            let cooldown_secs = policy.map(|p| p.cooldown_secs).unwrap_or(3600);
            let guardrails = self.get_otto_workstation_guardrails();
            let maint_window = crate::otto_upgrade::format_wsh_maintenance_window(&guardrails);
            let in_window = crate::otto_upgrade::is_within_wsh_maintenance_window(
                &guardrails,
                chrono::Local::now().hour() as u8,
            );
            let kill_switch = state.as_ref().map(|s| s.kill_switch_active).unwrap_or(false);
            let breaker = state
                .as_ref()
                .map(|s| s.circuit_breaker_state.clone())
                .unwrap_or_else(|| "CLOSED".to_string());
            let hourly_l2 = self.count_recent_l2_executions(3600).unwrap_or(0);
            let exec_slug = match action_id {
                "upgrade_cloudflared_tunnel" | "wsh_apt_dist_upgrade" | "wsh_reboot_host" => "wsh",
                "renew_ssl_cert" => "pki",
                "run_gfs_backup" => "backup:gfs",
                _ => target,
            };
            let last_exec = self
                .last_executed_action_at(action_id, exec_slug)
                .ok()
                .flatten();

            let p1 = serde_json::json!({
                "actionId": action_id,
                "alertKey": target,
                "signalSummary": item.reason,
            })
            .to_string();
            let p2 = serde_json::json!({
                "actionId": action_id,
                "policyMode": policy_mode,
                "killSwitchActive": kill_switch,
                "circuitBreakerState": breaker,
                "cooldownActive": false,
                "cooldownSecs": cooldown_secs,
                "lastExecutedAt": last_exec,
                "hourlyL2Count": hourly_l2,
                "hourlyL2Cap": 3,
            })
            .to_string();
            let p3 = serde_json::json!({
                "maintenanceWindow": maint_window,
                "inMaintenanceWindow": in_window,
                "wshMaintenanceWindowEnabled": guardrails.wsh_maintenance_window_enabled,
                "wshEscalateHighRiskApt": guardrails.wsh_escalate_high_risk_apt,
            })
            .to_string();
            let p4 = serde_json::json!({
                "decision": "SUPPRESSED_OTTO_OWNED",
                "pushoverAlertStateUntouched": true,
                "escalationFallback": "Alerts immediately if policy != L2_AUTO, Kill-Switch engages, Circuit Breaker trips, or cooldown/failure triggers",
                "reason": item.reason,
            })
            .to_string();

            return vec![
                OttoAutonomousReasoningStep {
                    step_type: "SENSE".to_string(),
                    title: format!("Observed Alert Candidate ({})", target),
                    detail: item.reason.clone(),
                    status: "OK".to_string(),
                    duration_ms: Some(0),
                    evidence: extract_evidence_kvs_from_json(&p1),
                    payload_json: Some(p1),
                    created_at: Some(item.created_at.clone()),
                },
                OttoAutonomousReasoningStep {
                    step_type: "POLICY_CHECK".to_string(),
                    title: format!("Policy Kernel Ownership Check ({})", action_id),
                    detail: format!(
                        "Verified policy mode {}, Kill-Switch={}, Circuit Breaker={}, hourly L2 budget {}/3.",
                        policy_mode,
                        if kill_switch { "ENGAGED" } else { "Off" },
                        breaker,
                        hourly_l2
                    ),
                    status: "OK".to_string(),
                    duration_ms: Some(0),
                    evidence: extract_evidence_kvs_from_json(&p2),
                    payload_json: Some(p2),
                    created_at: Some(item.created_at.clone()),
                },
                OttoAutonomousReasoningStep {
                    step_type: "STAGE0_GATE".to_string(),
                    title: if in_window || !guardrails.wsh_maintenance_window_enabled {
                        "Execution Window Ready (Next Sweep)".to_string()
                    } else {
                        format!("Deferred Until {} Maintenance Window", maint_window)
                    },
                    detail: if in_window || !guardrails.wsh_maintenance_window_enabled {
                        "Maintenance window active; Otto will execute on the next steady-state sweep.".to_string()
                    } else {
                        format!(
                            "Currently outside the {} local WSH maintenance window; Otto queued autonomous execution for {} while suppressing Pushover.",
                            maint_window, maint_window
                        )
                    },
                    status: "OK".to_string(),
                    duration_ms: Some(0),
                    evidence: extract_evidence_kvs_from_json(&p3),
                    payload_json: Some(p3),
                    created_at: Some(item.created_at.clone()),
                },
                OttoAutonomousReasoningStep {
                    step_type: "VERDICT".to_string(),
                    title: "Decision: SUPPRESSED_OTTO_OWNED (Pushover Suppressed)".to_string(),
                    detail: item.reason.clone(),
                    status: "OK".to_string(),
                    duration_ms: Some(0),
                    evidence: extract_evidence_kvs_from_json(&p4),
                    payload_json: Some(p4),
                    created_at: Some(item.created_at.clone()),
                },
            ];
        }

        let mut base = build_deterministic_triage_reasoning(
            &item.event_type,
            item.action_id.as_deref(),
            item.asset_slug.as_deref(),
            &item.decision,
            &item.reason,
        );
        let reason_trimmed = item.reason.trim();
        let parsed_reason_kvs = if reason_trimmed.starts_with('{') {
            extract_evidence_kvs_from_json(reason_trimmed)
        } else {
            Vec::new()
        };
        let step_payload = serde_json::json!({
            "auditId": item.id,
            "eventType": item.event_type,
            "actionId": item.action_id,
            "assetSlug": item.asset_slug,
            "decision": item.decision,
            "preventedAlert": item.prevented_alert,
            "reason": reason_trimmed,
        })
        .to_string();

        for (idx, step) in base.iter_mut().enumerate() {
            step.created_at = Some(item.created_at.clone());
            step.duration_ms = Some(0);
            if idx == 0 {
                let p = serde_json::json!({
                    "eventType": item.event_type,
                    "actionId": item.action_id,
                    "assetSlug": target,
                })
                .to_string();
                step.evidence = extract_evidence_kvs_from_json(&p);
                step.payload_json = Some(p);
            } else if idx == 2 {
                if !parsed_reason_kvs.is_empty() {
                    step.evidence = parsed_reason_kvs.clone();
                    step.payload_json = Some(reason_trimmed.to_string());
                } else {
                    step.evidence = extract_evidence_kvs_from_json(&step_payload);
                    step.payload_json = Some(step_payload.clone());
                }
            } else {
                step.payload_json = Some(step_payload.clone());
            }
        }
        base
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_otto_tables_seed_scrub_and_circuit_breaker() {
        let db = SreDatabase::new(":memory:").expect("init in-memory db");

        let policies = db.list_otto_policies().expect("list policies");
        assert!(policies.len() >= 13);
        let deploy = policies.iter().find(|p| p.action_id == "deploy_verified_patch").unwrap();
        assert_eq!(deploy.mode, "L3_APPROVAL");
        assert_eq!(deploy.max_allowed_mode, "L2_AUTO");

        // Every compiled policy can be promoted to L2_AUTO when explicitly configured by the operator
        for pol in &policies {
            let promoted = db
                .update_otto_policy_mode(&pol.action_id, "L2_AUTO")
                .expect("allow promoting every policy to L2_AUTO");
            assert_eq!(promoted.mode, "L2_AUTO");
            assert_eq!(promoted.max_allowed_mode, "L2_AUTO");
        }

        // L4_HARD_BLOCKED remains non-assignable via policy matrix
        assert!(db
            .update_otto_policy_mode("deploy_verified_patch", "L4_HARD_BLOCKED")
            .is_err());

        // Allow setting restart_container back to SHADOW / L2_AUTO
        let updated = db
            .update_otto_policy_mode("restart_container", "L2_AUTO")
            .expect("allow within ceiling");
        assert_eq!(updated.mode, "L2_AUTO");

        // Secret scrubbing on trace steps
        let run_id = db
            .create_otto_trace_run("CHAT", "SECURITY", Some("auth"), Some("gemini-4-neon"), Some("high"))
            .expect("create trace");
        db.append_otto_trace_step(
            &run_id,
            0,
            "LLM_THINKING",
            "Analyze key GEMINI_API_KEY=AIzaSyDummySecretValue12345678901234567",
            "OK",
            120,
            Some("Checked X-Panorama-Service-Key: supersecret999 safely"),
            Some("{\"token\":\"cfat_1234567890abcdefghijklmno\"}"),
        )
        .expect("append trace step");
        let detail = db.get_otto_trace_detail(&run_id).unwrap().unwrap();
        assert_eq!(detail.steps.len(), 1);
        assert!(!detail.steps[0].title.contains("AIzaSy"));
        assert!(!detail.steps[0].thinking_summary_md.as_deref().unwrap().contains("supersecret999"));
        assert!(!detail.steps[0].structured_payload_json.as_deref().unwrap().contains("cfat_"));

        // Circuit breaker trips on 2nd consecutive failure & resets cleanly
        let s1 = db.record_otto_circuit_failure("failure 1").unwrap();
        assert_eq!(s1.circuit_breaker_state, "CLOSED");
        let s2 = db.record_otto_circuit_failure("failure 2").unwrap();
        assert_eq!(s2.circuit_breaker_state, "TRIPPED");
        let s3 = db.reset_otto_circuit_breaker().unwrap();
        assert_eq!(s3.circuit_breaker_state, "CLOSED");
        assert_eq!(s3.consecutive_failures, 0);
    }

    #[test]
    fn test_scoped_wsh_policy_ceiling_sync_and_promotion() {
        let db = SreDatabase::new(":memory:").expect("init in-memory db");

        // Promote upgrade_cloudflared_tunnel to L2_AUTO
        let promoted = db
            .update_otto_policy_mode("upgrade_cloudflared_tunnel", "L2_AUTO")
            .expect("allow promoting upgrade_cloudflared_tunnel to L2_AUTO");
        assert_eq!(promoted.mode, "L2_AUTO");
        assert_eq!(promoted.max_allowed_mode, "L2_AUTO");

        // Simulate legacy SQLite row still holding L3_APPROVAL ceiling and re-run init_otto_tables
        db.conn()
            .execute(
                "UPDATE agent_policies SET max_allowed_mode = 'L3_APPROVAL' WHERE action_id = 'upgrade_cloudflared_tunnel'",
                [],
            )
            .expect("downgrade stored ceiling");
        db.init_otto_tables().expect("re-sync policy ceilings");
        let stored_ceiling: String = db
            .conn()
            .query_row(
                "SELECT max_allowed_mode FROM agent_policies WHERE action_id = 'upgrade_cloudflared_tunnel'",
                [],
                |r| r.get(0),
            )
            .expect("query synced ceiling");
        assert_eq!(stored_ceiling, "L2_AUTO");

        // deploy_verified_patch & apply_cf_permanent_waf default to L3_APPROVAL and support L2_AUTO when configured
        let dep_promoted = db
            .update_otto_policy_mode("deploy_verified_patch", "L2_AUTO")
            .expect("allow promoting deploy_verified_patch to L2_AUTO");
        assert_eq!(dep_promoted.mode, "L2_AUTO");
        let waf_promoted = db
            .update_otto_policy_mode("apply_cf_permanent_waf", "L2_AUTO")
            .expect("allow promoting apply_cf_permanent_waf to L2_AUTO");
        assert_eq!(waf_promoted.mode, "L2_AUTO");
        let reboot_promoted = db
            .update_otto_policy_mode("wsh_reboot_host", "L2_AUTO")
            .expect("allow promoting wsh_reboot_host to L2_AUTO");
        assert_eq!(reboot_promoted.mode, "L2_AUTO");

        // Promote wsh_apt_dist_upgrade to L2_AUTO
        let apt_promoted = db
            .update_otto_policy_mode("wsh_apt_dist_upgrade", "L2_AUTO")
            .expect("allow promoting wsh_apt_dist_upgrade to L2_AUTO");
        assert_eq!(apt_promoted.mode, "L2_AUTO");
        assert_eq!(apt_promoted.max_allowed_mode, "L2_AUTO");

        // mark_otto_wsh_apt_radar_items_resolved resolves APT rows while keeping DietPi OS & Reboot OPEN
        let now = "2026-12-05T08:00:00Z";
        let wsh_items = vec![
            crate::otto_db::OttoUpgradeRadarItemRow {
                id: "wsh:apt:curl".to_string(),
                asset_slug: "wsh".to_string(),
                asset_name: "DietPi RPi 5 WSH".to_string(),
                hosting_target: "wsh-host".to_string(),
                category: "WSH_APT_STANDARD".to_string(),
                package_name: "curl".to_string(),
                current_version: Some("7.88.1".to_string()),
                target_version: Some("7.88.2".to_string()),
                semver_change: "PATCH".to_string(),
                severity: "LOW".to_string(),
                stageable: false,
                advisory_summary: "curl update".to_string(),
                evidence_json: "{}".to_string(),
                status: "OPEN".to_string(),
                snoozed_until: None,
                staged_proposal_id: None,
                last_scanned_at: now.to_string(),
                created_at: now.to_string(),
            },
            crate::otto_db::OttoUpgradeRadarItemRow {
                id: "infra:wsh_dietpi_os".to_string(),
                asset_slug: "wsh".to_string(),
                asset_name: "DietPi RPi 5 WSH".to_string(),
                hosting_target: "wsh-host".to_string(),
                category: "WSH_DIETPI_OS".to_string(),
                package_name: "dietpi-os".to_string(),
                current_version: Some("9.10.0".to_string()),
                target_version: Some("9.12.0".to_string()),
                semver_change: "INFRA".to_string(),
                severity: "MEDIUM".to_string(),
                stageable: false,
                advisory_summary: "DietPi OS update".to_string(),
                evidence_json: "{}".to_string(),
                status: "OPEN".to_string(),
                snoozed_until: None,
                staged_proposal_id: None,
                last_scanned_at: now.to_string(),
                created_at: now.to_string(),
            },
            crate::otto_db::OttoUpgradeRadarItemRow {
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
                advisory_summary: "Reboot pending".to_string(),
                evidence_json: "{}".to_string(),
                status: "OPEN".to_string(),
                snoozed_until: None,
                staged_proposal_id: None,
                last_scanned_at: now.to_string(),
                created_at: now.to_string(),
            },
        ];
        db.reconcile_otto_wsh_radar_items(&wsh_items, now)
            .expect("insert WSH radar items");
        let resolved_cnt = db
            .mark_otto_wsh_apt_radar_items_resolved("2026-12-05T08:05:00Z")
            .expect("resolve WSH APT radar items");
        assert_eq!(resolved_cnt, 1);
        assert_eq!(
            db.get_otto_upgrade_radar_item_by_id("wsh:apt:curl")
                .unwrap()
                .unwrap()
                .status,
            "RESOLVED"
        );
        assert_eq!(
            db.get_otto_upgrade_radar_item_by_id("infra:wsh_dietpi_os")
                .unwrap()
                .unwrap()
                .status,
            "OPEN"
        );
        assert_eq!(
            db.get_otto_upgrade_radar_item_by_id("infra:wsh_reboot")
                .unwrap()
                .unwrap()
                .status,
            "OPEN"
        );
    }

    #[test]
    fn test_wsh_maintenance_window_guardrails_defaults_and_clamping() {
        let db = SreDatabase::new(":memory:").expect("init in-memory db");

        // Legacy JSON missing wshMaintenance* fields must deserialize with 02:00-04:00 enabled defaults
        let legacy_json = r#"{"pauseOnBattery":true,"minBatteryPct":25,"maxCpuPercent":80,"minFreeDiskGb":15,"maxConcurrentWorktreeBuilds":1,"maxWorktreeDiskGb":2,"maxWorktreeAgeDays":7,"traceRetentionDays":30,"maxTraceRuns":5000}"#;
        db.set_setting(OTTO_WORKSTATION_GUARDRAILS_KEY, legacy_json)
            .expect("seed legacy guardrails json");
        let loaded_legacy = db.get_otto_workstation_guardrails();
        assert!(loaded_legacy.wsh_maintenance_window_enabled);
        assert_eq!(loaded_legacy.wsh_maintenance_start_hour, 2);
        assert_eq!(loaded_legacy.wsh_maintenance_end_hour, 4);
        assert!(!loaded_legacy.wsh_escalate_high_risk_apt);

        // Out-of-range hours clamp cleanly to 0..=23 and wsh_escalate_high_risk_apt round-trips
        let mut custom = loaded_legacy.clone();
        custom.wsh_maintenance_window_enabled = false;
        custom.wsh_maintenance_start_hour = 25;
        custom.wsh_maintenance_end_hour = 99;
        custom.wsh_escalate_high_risk_apt = true;
        let saved = db
            .save_otto_workstation_guardrails(custom)
            .expect("save clamped guardrails");
        assert!(!saved.wsh_maintenance_window_enabled);
        assert_eq!(saved.wsh_maintenance_start_hour, 23);
        assert_eq!(saved.wsh_maintenance_end_hour, 23);
        assert!(saved.wsh_escalate_high_risk_apt);
    }

    #[test]
    fn test_get_otto_autonomous_overview_aggregation() {
        let db = SreDatabase::new(":memory:").expect("init in-memory db");
        // Seed routine noise that MUST be excluded from autonomous self-heals dashboard
        db.append_otto_audit(
            "UPGRADE_RADAR_SCAN",
            Some("stage_worktree_patch"),
            Some("fleet"),
            "OK",
            "Upgrade Radar scanned 9 apps",
            None,
        )
        .unwrap();
        db.append_otto_audit(
            "POLICY_CHANGE",
            Some("wsh_reboot_host"),
            Some("wsh"),
            "L2_AUTO",
            "Mode switched",
            None,
        )
        .unwrap();

        // Seed pre-elevation triage suppressions, collector recovery, confirmed escalation, L2 heal, soak
        db.append_otto_audit(
            "PRE_ELEVATION_TRIAGE",
            Some("triage_unifi_ghost_mac"),
            Some("10:63:B9:FE:00:6B"),
            "SUPPRESSED_BENIGN",
            "IP-less MAC vanished on 10s re-poll",
            None,
        )
        .unwrap();
        db.append_otto_audit(
            "PRE_ELEVATION_TRIAGE",
            Some("triage_appliance_reprobe"),
            Some("appliance:genmon"),
            "SUPPRESSED_BENIGN",
            "Genmon responded ONLINE on 4s re-probe",
            None,
        )
        .unwrap();
        db.append_otto_audit(
            "PRE_ELEVATION_TRIAGE",
            Some("triage_collector_retry"),
            Some("unifi"),
            "RECOVERED_ON_RETRY",
            "UniFi collector succeeded on auto-retry",
            None,
        )
        .unwrap();
        db.append_otto_audit(
            "PRE_ELEVATION_TRIAGE",
            Some("triage_unifi_ghost_mac"),
            Some("DE:AD:BE:EF:00:99"),
            "PROMOTED_CONFIRMED",
            "MAC obtained privileged IP 172.25.25.99",
            None,
        )
        .unwrap();
        db.append_otto_audit(
            "ACTION_EXECUTION",
            Some("wsh_apt_dist_upgrade"),
            Some("wsh"),
            "EXECUTED_L2",
            r#"{"exitCode":0,"rebootRequired":false,"verified":true}"#,
            Some("trace-1"),
        )
        .unwrap();
        db.append_otto_audit(
            "SOAK_VERIFIED",
            Some("rollback_n3_db_safe"),
            Some("spendy"),
            "HEALTHY_VERIFIED",
            "Release passed 15m soak",
            Some("trace-2"),
        )
        .unwrap();

        let overview = db
            .get_otto_autonomous_overview(50, None)
            .expect("query autonomous overview");

        assert_eq!(overview.summary.total_autonomous_count, 6);
        assert_eq!(overview.summary.suppressed_alerts_count, 3);
        assert_eq!(overview.summary.suppressed_alerts_24h, 3);
        assert_eq!(overview.summary.suppressed_alerts_7d, 3);
        assert_eq!(overview.summary.l2_self_heals_count, 1);
        assert_eq!(overview.summary.soaks_verified_count, 1);
        assert_eq!(overview.summary.collector_recoveries_count, 1);
        assert_eq!(overview.summary.promoted_confirmed_count, 1);
        assert_eq!(overview.items.len(), 6);
        assert!(overview.items.iter().any(|i| i.category == "PRE_ELEVATION_TRIAGE" && i.prevented_alert));
        assert!(overview.items.iter().any(|i| i.category == "L2_SELF_HEAL"));
        assert!(overview.items.iter().any(|i| i.category == "SOAK_GUARD"));

        let flow_ghost = overview
            .by_flow_counts
            .iter()
            .find(|f| f.flow_id == "triage_unifi_ghost_mac")
            .expect("ghost mac flow count");
        assert_eq!(flow_ghost.total_count, 2);
        assert_eq!(flow_ghost.prevented_count, 1);

        let triage_only = db
            .get_otto_autonomous_overview(50, Some("PRE_ELEVATION_TRIAGE"))
            .expect("filtered overview");
        assert_eq!(triage_only.items.len(), 4);
        assert!(triage_only.items.iter().all(|i| i.category == "PRE_ELEVATION_TRIAGE"));
    }
}
