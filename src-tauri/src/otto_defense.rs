use crate::commands::threat_intel_ops::{
    build_waf_rule_expression, classify_host_sensitivity, is_edge_blocked,
    is_public_wsh_non_breach_path, CfHttpEvent, DomainProfile,
};
use crate::db::SreDatabase;
use crate::otto_db::{OttoDroppedNoiseRow, OttoWafLeaseRow};
use crate::otto_policy::{
    evaluate_policy_decision, is_protected_asn, is_protected_ip, AssetTier, AutonomyMode,
    PolicyDecision, PolicyEvalRequest, PolicyVerdict,
};
use crate::scrubber::scrub_secrets;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const CLOUDFLARE_API_BASE_URL: &str = "https://api.cloudflare.com/client/v4";
pub const IMPOSSIBLE_STACK_SCORE_CAP: u32 = 15;
pub const MATERIAL_THREAT_MIN_SCORE: u32 = 60;
pub const WATCH_LOW_MIN_SCORE: u32 = 25;
pub const DEFAULT_TEMP_CHALLENGE_TTL_MINS: i64 = 60;
pub const LIVE_EGRESS_GUARD_TTL_SECS: u64 = 300; // Strict <= 5 min TTL (zero stale 24h cache)
/// Consumer & cellular failover carrier ASNs guarded against blanket ASN WAF blocks
/// (Comcast Cable WAN1 AS7922, T-Mobile USA WAN2 Failover AS21928).
pub const CONSUMER_FAILOVER_CARRIER_ASNS: &[&str] = &["7922", "21928"];

// ============================================================================
// 1. Dynamic SuiteExposureProfile & Surface-Aware Stack Ground Truth
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExposureSurface {
    StrictPrivate,
    PublicWeb,
    ApexMonitor,
}

impl ExposureSurface {
    pub fn as_str(&self) -> &'static str {
        match self {
            ExposureSurface::StrictPrivate => "StrictPrivate",
            ExposureSurface::PublicWeb => "PublicWeb",
            ExposureSurface::ApexMonitor => "ApexMonitor",
        }
    }

    pub fn from_domain_profile(p: DomainProfile) -> Self {
        match p {
            DomainProfile::StrictPrivate => ExposureSurface::StrictPrivate,
            DomainProfile::PublicWeb => ExposureSurface::PublicWeb,
            DomainProfile::ApexMonitor => ExposureSurface::ApexMonitor,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SuiteExposureProfile {
    pub strict_private_hosts: Vec<String>,
    pub public_web_hosts: Vec<String>,
    pub apex_monitor_hosts: Vec<String>,
    pub active_base_paths: Vec<String>,
    pub lan_only_appliances: Vec<String>,
    pub zero_wan_port_forwards: bool,
    pub wsh_stack_summary: String,
    pub public_web_stack_summary: String,
}

impl Default for SuiteExposureProfile {
    fn default() -> Self {
        Self {
            strict_private_hosts: vec!["wsh.panoramadr.com".to_string()],
            public_web_hosts: vec![
                "parakith.com".to_string(),
                "www.parakith.com".to_string(),
                "parakith-site.pages.dev".to_string(),
            ],
            apex_monitor_hosts: vec![
                "panoramadr.com".to_string(),
                "www.panoramadr.com".to_string(),
            ],
            active_base_paths: vec![
                "/auth".to_string(),
                "/spendy".to_string(),
                "/biomed".to_string(),
                "/water".to_string(),
                "/basket".to_string(),
                "/energy".to_string(),
                "/res".to_string(),
            ],
            lan_only_appliances: vec![
                "ui.panoramadr.com".to_string(),
                "protect.panoramadr.com".to_string(),
                "ha.panoramadr.com".to_string(),
                "genmon.panoramadr.com".to_string(),
            ],
            zero_wan_port_forwards: true,
            wsh_stack_summary: "cloudflared (cf-egress-net) -> DietPi RPi 5 Lighttpd :443 -> Next.js 16 / node:22-alpine (127.0.0.1) -> SQLite WAL -> PanoramaAuth RS256/PKCE/AAL3".to_string(),
            public_web_stack_summary: "Cloudflare Pages static assets + Pages Functions (/api/opt-in, HMAC /api/health) + Cloudflare D1 (zero Linux OS, zero Next.js server, zero SSH)".to_string(),
        }
    }
}

/// Dynamically synthesizes `SuiteExposureProfile` from discovered `panorama.app.json` manifests
/// inside `suite_root`, falling back cleanly to the canonical defaults when manifests are absent.
pub fn build_suite_exposure_profile(suite_root: &Path) -> SuiteExposureProfile {
    let mut profile = SuiteExposureProfile::default();
    let mut base_paths: BTreeSet<String> = profile.active_base_paths.iter().cloned().collect();
    let mut strict_hosts: BTreeSet<String> = profile.strict_private_hosts.iter().cloned().collect();
    let mut public_hosts: BTreeSet<String> = profile.public_web_hosts.iter().cloned().collect();

    if let Ok(entries) = std::fs::read_dir(suite_root) {
        for entry in entries.flatten() {
            let dir = entry.path();
            if !dir.is_dir() {
                continue;
            }
            let manifest_path = dir.join("panorama.app.json");
            if !manifest_path.is_file() {
                continue;
            }
            let Ok(raw) = std::fs::read_to_string(&manifest_path) else {
                continue;
            };
            let Ok(val) = serde_json::from_str::<Value>(&raw) else {
                continue;
            };

            let hosting = val
                .get("hostingTarget")
                .and_then(|v| v.as_str())
                .unwrap_or("wsh-docker")
                .trim()
                .to_ascii_lowercase();

            if let Some(bp) = val.get("basePath").and_then(|v| v.as_str()) {
                let clean = bp.trim();
                if clean.starts_with('/') && clean.len() > 1 {
                    base_paths.insert(clean.trim_end_matches('/').to_string());
                }
            }

            if let Some(domains) = val
                .pointer("/cloudflare/domains")
                .and_then(|v| v.as_array())
            {
                for d in domains.iter().filter_map(|x| x.as_str()) {
                    let clean = d.trim().to_ascii_lowercase();
                    if clean.is_empty() {
                        continue;
                    }
                    if hosting == "cloudflare-pages" || clean.contains("parakith") {
                        public_hosts.insert(clean);
                    } else if clean.starts_with("wsh.") {
                        strict_hosts.insert(clean);
                    }
                }
            }
        }
    }

    profile.active_base_paths = base_paths.into_iter().collect();
    profile.strict_private_hosts = strict_hosts.into_iter().collect();
    profile.public_web_hosts = public_hosts.into_iter().collect();
    profile
}

pub fn classify_exposure_surface(
    host: &str,
    profile: Option<&SuiteExposureProfile>,
) -> ExposureSurface {
    let h = host.trim().to_ascii_lowercase();
    if let Some(p) = profile {
        if p.public_web_hosts.iter().any(|x| x.eq_ignore_ascii_case(&h)) {
            return ExposureSurface::PublicWeb;
        }
        if p.strict_private_hosts
            .iter()
            .any(|x| x.eq_ignore_ascii_case(&h))
        {
            return ExposureSurface::StrictPrivate;
        }
        if p.apex_monitor_hosts
            .iter()
            .any(|x| x.eq_ignore_ascii_case(&h))
        {
            return ExposureSurface::ApexMonitor;
        }
    }
    ExposureSurface::from_domain_profile(classify_host_sensitivity(host))
}

/// Returns true for probes targeting stacks/technologies completely ABSENT from the target surface:
/// - WordPress, PHP, Spring Boot (`/actuator`), ASP.NET, JSP, AWS (`/.aws`), router exploits anywhere.
/// - Linux OS filesystem (`/.env`, `/.git`, `/.ssh`, `/etc/passwd`, `../`) and Next.js runtime
///   (`/_next/data`, `x-middleware-subrequest`, `next-action`) targeting `PublicWeb` static Cloudflare Pages
///   (`parakith.com`), which has ZERO Linux OS, ZERO disk `.env`, and ZERO Next.js runtime.
pub fn is_absent_stack_probe(path_or_query: &str, surface: ExposureSurface) -> bool {
    let p = path_or_query.trim().to_ascii_lowercase();
    if p.is_empty() {
        return false;
    }

    const UNIVERSAL_ABSENT_PATTERNS: &[&str] = &[
        "wp-login",
        "wp-admin",
        "wp-includes",
        "wp-content",
        "wp-json",
        "wlwmanifest.xml",
        "xmlrpc.php",
        "phpmyadmin",
        ".php",
        "/vendor/phpunit",
        "/boaform",
        "/cgi-bin/",
        "/actuator",
        "/.aws",
        ".aspx",
        ".ashx",
        ".jsp",
        ".cfm",
        "/solr/",
        "/struts",
        "/jmx-console",
        "/_profiler/",
        "/_profiler",
    ];
    if UNIVERSAL_ABSENT_PATTERNS.iter().any(|pat| p.contains(pat)) {
        return true;
    }

    // PublicWeb (Cloudflare Pages static + D1) has zero Linux OS / disk / Next.js server runtime
    if surface == ExposureSurface::PublicWeb {
        const PAGES_ABSENT_PATTERNS: &[&str] = &[
            "/.env",
            "/.git",
            "/.ssh",
            "/etc/passwd",
            "/etc/shadow",
            "/proc/self",
            "../",
            "..\\",
            "/_next/data",
            "/_next/image",
            "x-middleware-subrequest",
            "next-action",
        ];
        if PAGES_ABSENT_PATTERNS.iter().any(|pat| p.contains(pat)) {
            return true;
        }
    }

    false
}

/// Matches `/.git` repository exposure probes (`/.git`, `/.git/HEAD`, `/.git/config`, `/.git?...`)
/// without falsely matching `/.github/...` paths such as `/.github/workflows/main.yml`.
pub fn contains_dot_git_probe(raw: &str) -> bool {
    let s = raw.trim().to_ascii_lowercase();
    s.contains("/.git/")
        || s.ends_with("/.git")
        || s.contains("/.git?")
        || s.contains("/.git#")
        || s.contains("/.git&")
}

/// Surface-aware stack-relevant probe matcher replacing the legacy host-blind matcher.
/// Eliminates `/actuator` and `/.aws` false escalations everywhere, and prevents Linux OS /
/// Next.js probes from false-escalating on `PublicWeb` static Cloudflare Pages (`parakith.com`).
pub fn is_stack_relevant_probe_for_surface(
    path_or_query: &str,
    surface: ExposureSurface,
    active_base_paths: &[String],
) -> bool {
    let p = path_or_query.trim().to_ascii_lowercase();
    if p.is_empty() || is_absent_stack_probe(&p, surface) {
        return false;
    }

    match surface {
        ExposureSurface::StrictPrivate => {
            const STRICT_PATTERNS: &[&str] = &[
                "/.env",
                "/.ssh",
                "/api/admin",
                "/etc/passwd",
                "../",
                "..\\",
                "<script",
                "union+select",
                "union%20select",
                "x-middleware-subrequest",
                "next-action",
                "/_next/data",
                "/_next/image",
                "x-panorama-service-key",
            ];
            if contains_dot_git_probe(&p) || STRICT_PATTERNS.iter().any(|pat| p.contains(pat)) {
                return true;
            }
            // Match discovered basePath admin/auth/internal API targeting
            active_base_paths.iter().any(|bp| {
                let b = bp.trim().trim_end_matches('/').to_ascii_lowercase();
                !b.is_empty()
                    && (p.starts_with(&format!("{}/api/admin", b))
                        || p.starts_with(&format!("{}/api/sms", b))
                        || p.starts_with(&format!("{}/api/mail", b)))
            })
        }
        ExposureSurface::PublicWeb => {
            // PublicWeb (parakith.com) legitimate routes (/api/health, /api/opt-in, legal pages)
            // are NEVER secret/exploit probes on their own — only explicit injection payloads count.
            const PUBLIC_API_INJECTION: &[&str] = &[
                "<script",
                "%3cscript",
                "union+select",
                "union%20select",
                "javascript:",
                "' or 1=1",
                "%27%20or%201%3d1",
            ];
            PUBLIC_API_INJECTION.iter().any(|pat| p.contains(pat))
        }
        ExposureSurface::ApexMonitor => {
            // Apex monitor has no backend stack; only injection/admin targeting matters if origin responds
            p.starts_with("/api/admin") || p.contains("union+select") || p.contains("union%20select")
        }
    }
}

/// Declarative intent classification separating known-good routes from actual exploit/abuse signals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RequestIntent {
    KnownGoodPublicRoute,
    PublicHealthSignedOk,
    PublicHealthStealth404,
    PublicOptInWrite,
    AbsentStackNoise,
    ExploitOrSecretProbe,
    ProtectedAppOriginHit,
    Other,
}

pub fn is_known_good_parakith_public_route(raw_path: &str) -> bool {
    let base = raw_path
        .split('?')
        .next()
        .unwrap_or(raw_path)
        .trim()
        .to_ascii_lowercase();
    let norm = base.trim_end_matches('/');
    if norm.is_empty()
        || matches!(
            norm,
            "/opt-in"
                | "/privacy-policy"
                | "/terms-of-service"
                | "/data-retention-and-disposal-policy"
                | "/robots.txt"
                | "/sitemap.xml"
                | "/favicon.ico"
                | "/icon.svg"
        )
    {
        return true;
    }
    base.starts_with("/_next/static/") || base.starts_with("/cdn-cgi/")
}

pub fn classify_http_event_intent(
    method: &str,
    path: &str,
    query: &str,
    edge_status: u16,
    origin_status: u16,
    surface: ExposureSurface,
    active_base_paths: &[String],
) -> RequestIntent {
    let p_low = path.trim().to_ascii_lowercase();
    let q_low = query.trim().to_ascii_lowercase();

    // 1. Absent-stack path taxonomy takes precedence over generic query strings
    //    (e.g. /index_dev.php/_profiler/open?file=../../.env -> AbsentStackNoise),
    //    unless the query carries an explicit Next.js middleware/action exploit payload.
    let path_is_absent_stack = is_absent_stack_probe(&p_low, surface);
    if path_is_absent_stack {
        if q_low.contains("x-middleware-subrequest") || q_low.contains("next-action") {
            return RequestIntent::ExploitOrSecretProbe;
        }
        return RequestIntent::AbsentStackNoise;
    }

    // 2. Explicit stack-relevant exploit / secret probes take precedence over generic routes
    if is_stack_relevant_probe_for_surface(&p_low, surface, active_base_paths)
        || (!q_low.is_empty()
            && is_stack_relevant_probe_for_surface(&q_low, surface, active_base_paths))
    {
        return RequestIntent::ExploitOrSecretProbe;
    }

    // 3. Absent-stack internet noise in query string
    if !q_low.is_empty() && is_absent_stack_probe(&q_low, surface) {
        return RequestIntent::AbsentStackNoise;
    }

    match surface {
        ExposureSurface::PublicWeb => {
            let effective_status = if edge_status > 0 { edge_status } else { origin_status };
            if p_low == "/api/health" || p_low.starts_with("/api/health/") {
                return if effective_status == 200 {
                    RequestIntent::PublicHealthSignedOk
                } else {
                    RequestIntent::PublicHealthStealth404
                };
            }
            if p_low == "/api/opt-in" || p_low.starts_with("/api/opt-in/") {
                if method.eq_ignore_ascii_case("POST") {
                    return RequestIntent::PublicOptInWrite;
                }
                return RequestIntent::Other;
            }
            if is_known_good_parakith_public_route(&p_low) {
                return RequestIntent::KnownGoodPublicRoute;
            }
            RequestIntent::Other
        }
        ExposureSurface::StrictPrivate => {
            if origin_status == 200
                && !is_public_wsh_non_breach_path(&p_low)
                && (p_low.starts_with("/api/admin")
                    || active_base_paths.iter().any(|bp| {
                        let b = bp.trim().trim_end_matches('/').to_ascii_lowercase();
                        !b.is_empty() && p_low.starts_with(&b)
                    }))
            {
                return RequestIntent::ProtectedAppOriginHit;
            }
            RequestIntent::Other
        }
        ExposureSurface::ApexMonitor => RequestIntent::Other,
    }
}

/// Class A Hard Invariants: cryptographic, Zero-Trust, or confirmed internal-compromise rules
/// that AI Stage 1/2 adjudication is NEVER permitted to downgrade below HIGH.
pub fn is_hard_invariant_rule(rule_id: &str, severity: &str) -> bool {
    let r = rule_id.trim().to_ascii_uppercase();
    let sev = severity.trim().to_ascii_uppercase();
    match r.as_str() {
        "ZT_REJECTED_EMAIL_LOGIN"
        | "ZT_OVERLY_BROAD_POLICY"
        | "ORIGIN_BREACH_THROUGH"
        | "PANORAMA_AUTH_ANOMALY" => true,
        "UNIFI_CEF_IPS_ALERT" | "UNIFI_ROGUE_LAN_CLIENT" | "WSH_UNEXPECTED_SSH" => {
            matches!(sev.as_str(), "HIGH" | "CRITICAL")
        }
        _ => false,
    }
}

// ============================================================================
// 1B. Track 2: Isolated Public Edge Hygiene Engine (parakith.com, $0 LLM)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicEdgeAbuseFlag {
    pub code: String,
    pub severity: String, // "ADVISORY" | "SEVERE"
    pub title: String,
    pub detail: String,
    pub actor_ip: Option<String>,
    pub actor_asn: Option<String>,
    pub host: String,
    pub hit_count: u64,
    pub sample_paths: Vec<String>,
    pub sample_ray_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicEdgeActorSummary {
    pub ip_address: String,
    pub asn: String,
    pub as_org: String,
    pub country: String,
    pub host: String,
    pub total_requests: u64,
    pub opt_in_posts: u64,
    pub opt_in_5xx: u64,
    pub health_unauth_404s: u64,
    pub injection_hits: u64,
    pub edge_blocked_hits: u64,
    pub severity: String, // "ADVISORY" | "SEVERE"
    pub sample_paths: Vec<String>,
    pub sample_ray_ids: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicEdgeHygieneSummary {
    pub captured_at: String,
    pub overall_status: String, // "CLEAN" | "ADVISORY" | "SEVERE_ABUSE"
    pub hostnames: Vec<String>,
    pub total_requests: u64,
    pub normal_public_requests: u64,
    pub dropped_bot_noise_requests: u64,
    pub dropped_bot_noise_actors: usize,
    pub opt_in_post_count: u64,
    pub opt_in_400_count: u64,
    pub opt_in_5xx_count: u64,
    pub health_signed_200_count: u64,
    pub health_unauth_404_count: u64,
    pub injection_attempt_count: u64,
    pub abuse_flags: Vec<PublicEdgeAbuseFlag>,
    pub top_abuse_actors: Vec<PublicEdgeActorSummary>,
}

#[derive(Debug, Clone, Default)]
pub struct PublicEdgeHygieneEvaluation {
    pub summary: PublicEdgeHygieneSummary,
    pub dropped_noise_rows: Vec<OttoDroppedNoiseRow>,
}

/// Evaluates ONLY `PublicWeb` (`parakith.com` / `www.parakith.com`) Cloudflare traffic in
/// strict isolation from Core Private/Internal Penetration Analysis (Track 1).
/// 100% deterministic Stage 0 ($0 LLM). Static routes and signed HMAC `/api/health` 200s
/// never trigger alerts; WP/PHP/CMS scans absorb cleanly into `dropped_noise_rows`.
pub fn evaluate_parakith_public_edge_hygiene(
    http_events: &[CfHttpEvent],
    now_iso: &str,
) -> PublicEdgeHygieneEvaluation {
    #[derive(Default)]
    struct PubRollup {
        asn: String,
        as_org: String,
        country: String,
        total_requests: u64,
        opt_in_posts: u64,
        opt_in_5xx: u64,
        health_404s: u64,
        injection_hits: u64,
        edge_blocked: u64,
        absent_stack_hits: u64,
        absent_stack_paths: BTreeSet<String>,
        abuse_paths: BTreeSet<String>,
        abuse_rays: BTreeSet<String>,
    }

    let mut summary = PublicEdgeHygieneSummary {
        captured_at: now_iso.to_string(),
        overall_status: "CLEAN".to_string(),
        ..Default::default()
    };
    let mut hosts_seen: BTreeSet<String> = BTreeSet::new();
    let mut per_actor: BTreeMap<(String, String), PubRollup> = BTreeMap::new();

    for ev in http_events {
        if classify_host_sensitivity(&ev.host) != DomainProfile::PublicWeb {
            continue;
        }
        let host_low = ev.host.trim().to_ascii_lowercase();
        hosts_seen.insert(host_low.clone());
        summary.total_requests += 1;

        let intent = classify_http_event_intent(
            &ev.method,
            &ev.path,
            &ev.query,
            ev.edge_status,
            ev.origin_status,
            ExposureSurface::PublicWeb,
            &[],
        );
        let blocked = is_edge_blocked(ev);
        let eff_status = if ev.edge_status > 0 {
            ev.edge_status
        } else {
            ev.origin_status
        };

        let entry = per_actor
            .entry((ev.client_ip.clone(), host_low))
            .or_default();
        entry.asn = ev.client_asn.clone();
        entry.as_org = ev.client_asn_desc.clone();
        entry.country = ev.client_country.clone();
        entry.total_requests += 1;
        if blocked {
            entry.edge_blocked += 1;
        }

        match intent {
            RequestIntent::KnownGoodPublicRoute => {
                summary.normal_public_requests += 1;
            }
            RequestIntent::PublicHealthSignedOk => {
                summary.health_signed_200_count += 1;
                summary.normal_public_requests += 1;
            }
            RequestIntent::PublicHealthStealth404 => {
                summary.health_unauth_404_count += 1;
                entry.health_404s += 1;
                if entry.abuse_paths.len() < 8 {
                    entry.abuse_paths.insert(ev.path.clone());
                }
                if !ev.ray_name.is_empty() && entry.abuse_rays.len() < 8 {
                    entry.abuse_rays.insert(ev.ray_name.clone());
                }
            }
            RequestIntent::PublicOptInWrite => {
                summary.opt_in_post_count += 1;
                entry.opt_in_posts += 1;
                if eff_status == 400 {
                    summary.opt_in_400_count += 1;
                }
                if ev.edge_status >= 500 || ev.origin_status >= 500 {
                    summary.opt_in_5xx_count += 1;
                    entry.opt_in_5xx += 1;
                }
                if entry.abuse_paths.len() < 8 {
                    entry.abuse_paths.insert(format!("POST {}", ev.path));
                }
                if !ev.ray_name.is_empty() && entry.abuse_rays.len() < 8 {
                    entry.abuse_rays.insert(ev.ray_name.clone());
                }
            }
            RequestIntent::AbsentStackNoise => {
                summary.dropped_bot_noise_requests += 1;
                entry.absent_stack_hits += 1;
                if entry.absent_stack_paths.len() < 5 {
                    entry.absent_stack_paths.insert(ev.path.clone());
                }
            }
            RequestIntent::ExploitOrSecretProbe => {
                summary.injection_attempt_count += 1;
                entry.injection_hits += 1;
                if entry.abuse_paths.len() < 8 {
                    let target = if ev.query.trim().is_empty() {
                        ev.path.clone()
                    } else {
                        format!("{}?{}", ev.path, ev.query)
                    };
                    entry.abuse_paths.insert(target);
                }
                if !ev.ray_name.is_empty() && entry.abuse_rays.len() < 8 {
                    entry.abuse_rays.insert(ev.ray_name.clone());
                }
            }
            _ => {
                summary.normal_public_requests += 1;
            }
        }
    }

    let mut dropped_noise_rows: Vec<OttoDroppedNoiseRow> = Vec::new();
    let mut has_severe = false;
    let mut has_advisory = false;

    for ((ip, host), r) in per_actor {
        // Record absent-stack CMS/PHP/Linux scanner noise cleanly in Dropped Noise (24h)
        if r.absent_stack_hits > 0 && r.injection_hits == 0 && r.opt_in_posts < 5 {
            summary.dropped_bot_noise_actors += 1;
            dropped_noise_rows.push(OttoDroppedNoiseRow {
                id: format!("drop-pub-{}", uuid::Uuid::new_v4()),
                actor_ip: ip.clone(),
                actor_asn: r.asn.clone(),
                country: r.country.clone(),
                host: host.clone(),
                surface: ExposureSurface::PublicWeb.as_str().to_string(),
                reason: "absent_stack".to_string(),
                score: 8,
                request_count: r.absent_stack_hits as i64,
                sample_paths_json: serde_json::to_string(
                    &r.absent_stack_paths.iter().cloned().collect::<Vec<_>>(),
                )
                .unwrap_or_else(|_| "[]".to_string()),
                created_at: now_iso.to_string(),
            });
        }

        let mut actor_sev: Option<&'static str> = None;

        if r.opt_in_posts >= 10 || r.opt_in_5xx >= 3 {
            let sev = if r.opt_in_posts >= 15 || r.opt_in_5xx >= 3 {
                has_severe = true;
                "SEVERE"
            } else {
                has_advisory = true;
                "ADVISORY"
            };
            actor_sev = Some(sev);
            summary.abuse_flags.push(PublicEdgeAbuseFlag {
                code: "PARAKITH_D1_OPTIN_FLOOD".to_string(),
                severity: sev.to_string(),
                title: format!(
                    "Parakith D1 Opt-In Write Flood ({} POSTs, {} 5xx)",
                    r.opt_in_posts, r.opt_in_5xx
                ),
                detail: format!(
                    "IP {} (AS{} {}, {}) sent {} POST requests to /api/opt-in on {} ({} 5xx, {} edge-blocked). Mitigate solely at Cloudflare WAF/Rate-Limit.",
                    ip, r.asn, r.as_org, r.country, r.opt_in_posts, host, r.opt_in_5xx, r.edge_blocked
                ),
                actor_ip: Some(ip.clone()),
                actor_asn: Some(r.asn.clone()),
                host: host.clone(),
                hit_count: r.opt_in_posts,
                sample_paths: r.abuse_paths.iter().cloned().collect(),
                sample_ray_ids: r.abuse_rays.iter().cloned().collect(),
            });
        }

        if r.injection_hits > 0 && r.edge_blocked < r.injection_hits {
            let unblocked_inj = r.injection_hits.saturating_sub(r.edge_blocked);
            let sev = if unblocked_inj >= 3 {
                has_severe = true;
                "SEVERE"
            } else {
                has_advisory = true;
                "ADVISORY"
            };
            if actor_sev != Some("SEVERE") {
                actor_sev = Some(sev);
            }
            summary.abuse_flags.push(PublicEdgeAbuseFlag {
                code: "PARAKITH_API_INJECTION".to_string(),
                severity: sev.to_string(),
                title: format!(
                    "Public API Injection Probe on {} ({} hits)",
                    host, r.injection_hits
                ),
                detail: format!(
                    "IP {} (AS{} {}, {}) sent {} SQLi/XSS payload(s) toward {} (blocked={}). Mitigate at Cloudflare WAF.",
                    ip, r.asn, r.as_org, r.country, r.injection_hits, host, r.edge_blocked
                ),
                actor_ip: Some(ip.clone()),
                actor_asn: Some(r.asn.clone()),
                host: host.clone(),
                hit_count: r.injection_hits,
                sample_paths: r.abuse_paths.iter().cloned().collect(),
                sample_ray_ids: r.abuse_rays.iter().cloned().collect(),
            });
        }

        if r.health_404s >= 15 {
            has_advisory = true;
            if actor_sev.is_none() {
                actor_sev = Some("ADVISORY");
            }
            summary.abuse_flags.push(PublicEdgeAbuseFlag {
                code: "PARAKITH_STEALTH_HEALTH_SCAN".to_string(),
                severity: "ADVISORY".to_string(),
                title: format!(
                    "Stealth /api/health Unauthenticated Recon ({} 404s)",
                    r.health_404s
                ),
                detail: format!(
                    "IP {} (AS{} {}, {}) repeatedly probed stealth /api/health on {} ({} HTTP 404 rejects). Stealth gate held.",
                    ip, r.asn, r.as_org, r.country, host, r.health_404s
                ),
                actor_ip: Some(ip.clone()),
                actor_asn: Some(r.asn.clone()),
                host: host.clone(),
                hit_count: r.health_404s,
                sample_paths: r.abuse_paths.iter().cloned().collect(),
                sample_ray_ids: r.abuse_rays.iter().cloned().collect(),
            });
        }

        if let Some(sev) = actor_sev {
            summary.top_abuse_actors.push(PublicEdgeActorSummary {
                ip_address: ip,
                asn: r.asn,
                as_org: r.as_org,
                country: r.country,
                host,
                total_requests: r.total_requests,
                opt_in_posts: r.opt_in_posts,
                opt_in_5xx: r.opt_in_5xx,
                health_unauth_404s: r.health_404s,
                injection_hits: r.injection_hits,
                edge_blocked_hits: r.edge_blocked,
                severity: sev.to_string(),
                sample_paths: r.abuse_paths.iter().cloned().collect(),
                sample_ray_ids: r.abuse_rays.iter().cloned().collect(),
            });
        }
    }

    summary.hostnames = hosts_seen.into_iter().collect();
    summary.overall_status = if has_severe {
        "SEVERE_ABUSE".to_string()
    } else if has_advisory {
        "ADVISORY".to_string()
    } else {
        "CLEAN".to_string()
    };

    PublicEdgeHygieneEvaluation {
        summary,
        dropped_noise_rows,
    }
}

// ============================================================================
// 2. Surface-Aware 5-Factor Materiality Scoring Engine (0–100)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MaterialityDisposition {
    NoiseSafeDrop,
    WatchLowMateriality,
    MaterialThreat,
}

impl MaterialityDisposition {
    pub fn as_str(&self) -> &'static str {
        match self {
            MaterialityDisposition::NoiseSafeDrop => "NOISE_SAFE_DROP",
            MaterialityDisposition::WatchLowMateriality => "WATCH_LOW_MATERIALITY",
            MaterialityDisposition::MaterialThreat => "MATERIAL_THREAT",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalActorTelemetry {
    pub actor_ip: String,
    pub actor_asn: String,
    pub country: String,
    pub host: String,
    pub surface: Option<ExposureSurface>,
    pub paths: Vec<String>,
    pub total_requests: u64,
    pub origin_hits: u64,
    pub origin_200s: u64,
    pub origin_5xx: u64,
    pub edge_blocked_hits: u64,
    pub static_404_hits: u64,
    pub optin_post_hits: u64,
    pub optin_5xx: u64,
    pub stealth_health_probe_hits: u64,
    pub unblocked_rsc_origin_hits: u64,
    pub admin_or_service_key_hits: u64,
    pub verified_origin_breach: bool,
    pub rejected_access_email: bool,
    pub high_risk_intel_tags: Vec<String>,
    pub panorama_auth_anomalies: u64,
    pub outbound_lan_c2_ips: bool,
    pub inbound_wan_default_deny_only: bool,
    pub multi_window_persistent: bool,
    pub volumetric_ratio_vs_median: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MaterialityScoreResult {
    pub surface: String,
    pub stack_match_pts: u32,            // max 25
    pub boundary_penetration_pts: u32,   // max 30
    pub auth_write_impact_pts: u32,      // max 20
    pub volumetric_persistence_pts: u32, // max 15
    pub cross_layer_pts: u32,            // max 10
    pub total_score: u32,                // 0..=100
    pub disposition: MaterialityDisposition,
    pub drop_reason: Option<String>, // absent_stack | edge_blocked_zero_origin | static_404_crawler | wan_default_deny
    pub short_circuited: bool,
    pub hard_triggers: Vec<String>,
    pub rationale: String,
}

pub fn evaluate_external_actor_materiality(
    actor: &ExternalActorTelemetry,
    profile: &SuiteExposureProfile,
) -> MaterialityScoreResult {
    let surface = actor
        .surface
        .unwrap_or_else(|| classify_exposure_surface(&actor.host, Some(profile)));

    // 0. Inbound WAN port scan dropped by UniFi default-deny firewall (0 exposed WAN ports)
    if actor.inbound_wan_default_deny_only
        && !actor.outbound_lan_c2_ips
        && actor.origin_hits == 0
        && !actor.verified_origin_breach
        && !actor.rejected_access_email
    {
        return MaterialityScoreResult {
            surface: surface.as_str().to_string(),
            stack_match_pts: 0,
            boundary_penetration_pts: 0,
            auth_write_impact_pts: 0,
            volumetric_persistence_pts: 0,
            cross_layer_pts: 5,
            total_score: 5,
            disposition: MaterialityDisposition::NoiseSafeDrop,
            drop_reason: Some("wan_default_deny".to_string()),
            short_circuited: true,
            hard_triggers: vec![],
            rationale: "Inbound WAN scan dropped by UniFi default-deny firewall (0 forwarded WAN ports) — safely dropped at Stage 0 ($0 LLM).".to_string(),
        };
    }

    // Collect hard triggers that immediately guarantee MATERIAL_THREAT
    let mut hard_triggers: Vec<String> = Vec::new();
    if actor.verified_origin_breach {
        hard_triggers.push("VERIFIED_4LAYER_ORIGIN_BREACH".to_string());
    }
    if actor.rejected_access_email {
        hard_triggers.push("ZT_REJECTED_EMAIL_LOGIN".to_string());
    }
    if surface == ExposureSurface::PublicWeb
        && (actor.optin_post_hits >= 10 || (actor.optin_post_hits >= 5 && actor.optin_5xx > 0))
    {
        hard_triggers.push("PARAKITH_D1_OPTIN_WRITE_FLOOD".to_string());
    }
    if surface == ExposureSurface::StrictPrivate && actor.unblocked_rsc_origin_hits > 0 {
        hard_triggers.push("UNBLOCKED_NEXTJS_RSC_ORIGIN_HIT".to_string());
    }
    if actor.outbound_lan_c2_ips {
        hard_triggers.push("OUTBOUND_LAN_TO_WAN_C2_IPS".to_string());
    }
    if surface == ExposureSurface::ApexMonitor && actor.origin_200s > 0 {
        hard_triggers.push("APEX_UNEXPECTED_ORIGIN_200_EXPOSURE".to_string());
    }

    // Check stack relevance vs absent stack across all recorded paths
    let has_paths = !actor.paths.is_empty();
    let all_absent_stack = has_paths
        && actor
            .paths
            .iter()
            .all(|p| is_absent_stack_probe(p, surface));
    let any_stack_relevant = actor
        .paths
        .iter()
        .any(|p| is_stack_relevant_probe_for_surface(p, surface, &profile.active_base_paths))
        || actor.optin_post_hits > 0
        || actor.stealth_health_probe_hits > 0
        || actor.unblocked_rsc_origin_hits > 0
        || actor.admin_or_service_key_hits > 0;

    let has_volumetric_impact =
        actor.volumetric_ratio_vs_median >= 5.0 || actor.origin_5xx > 0 || actor.optin_5xx > 0;

    // Hard Short-Circuit Rule: IMPOSSIBLE_STACK_CAP <= 15 -> NOISE_SAFE_DROP ($0 LLM)
    if all_absent_stack
        && hard_triggers.is_empty()
        && !has_volumetric_impact
        && actor.origin_200s == 0
        && actor.optin_post_hits == 0
    {
        let capped = (if actor.high_risk_intel_tags.is_empty() { 8 } else { 14 })
            .min(IMPOSSIBLE_STACK_SCORE_CAP);
        return MaterialityScoreResult {
            surface: surface.as_str().to_string(),
            stack_match_pts: 0,
            boundary_penetration_pts: 0,
            auth_write_impact_pts: 0,
            volumetric_persistence_pts: if actor.total_requests >= 20 { 5 } else { 0 },
            cross_layer_pts: if actor.high_risk_intel_tags.is_empty() { 0 } else { 5 },
            total_score: capped,
            disposition: MaterialityDisposition::NoiseSafeDrop,
            drop_reason: Some("absent_stack".to_string()),
            short_circuited: true,
            hard_triggers: vec![],
            rationale: format!(
                "100% of probes target stacks absent from {} (hard-capped <= {} pts) with zero origin/D1/5xx impact — safely dropped at Stage 0 ($0 LLM).",
                surface.as_str(),
                IMPOSSIBLE_STACK_SCORE_CAP
            ),
        };
    }

    // Factor 1: Surface-Specific Stack Match (0..25)
    let stack_match_pts: u32 = if !hard_triggers.is_empty() || actor.unblocked_rsc_origin_hits > 0 || actor.admin_or_service_key_hits > 0 {
        25
    } else if any_stack_relevant {
        20
    } else if surface == ExposureSurface::StrictPrivate && actor.origin_200s > 0 {
        15
    } else {
        0
    };

    // Factor 2: Exposure Boundary Penetration (0..30)
    let boundary_penetration_pts: u32 = if actor.verified_origin_breach || actor.unblocked_rsc_origin_hits > 0 {
        30
    } else if surface == ExposureSurface::PublicWeb && actor.optin_post_hits >= 5 {
        25
    } else if actor.origin_200s > 0 {
        22
    } else if actor.origin_hits > 0 && actor.edge_blocked_hits == 0 {
        12
    } else {
        0 // Stopped cleanly at Cloudflare WAF/Access (origin_hits == 0)
    };

    // Factor 3: Auth, Write & Data Impact (0..20)
    let auth_write_impact_pts: u32 = if actor.rejected_access_email || actor.panorama_auth_anomalies > 0 {
        20
    } else if actor.optin_post_hits >= 5 || actor.admin_or_service_key_hits > 0 {
        18
    } else if actor.stealth_health_probe_hits >= 3 {
        12
    } else {
        0
    };

    // Factor 4: Volumetric & Sustained Persistence (0..15)
    let volumetric_persistence_pts: u32 = if actor.volumetric_ratio_vs_median >= 5.0 || actor.origin_5xx > 0 || actor.optin_5xx > 0 {
        15
    } else if actor.multi_window_persistent && actor.total_requests >= 25 {
        10
    } else if actor.total_requests >= 50 {
        8
    } else if actor.total_requests >= 10 {
        4
    } else {
        0
    };

    // Factor 5: Cross-Layer Corroboration (0..10)
    let cross_layer_pts: u32 = if actor.outbound_lan_c2_ips
        || (!actor.high_risk_intel_tags.is_empty() && actor.panorama_auth_anomalies > 0)
    {
        10
    } else if !actor.high_risk_intel_tags.is_empty() || actor.panorama_auth_anomalies > 0 {
        6
    } else {
        0
    };

    let raw_sum = (stack_match_pts
        + boundary_penetration_pts
        + auth_write_impact_pts
        + volumetric_persistence_pts
        + cross_layer_pts)
        .min(100);

    // Zero-origin edge-blocked noise short-circuit (non-volumetric, no hard triggers)
    if hard_triggers.is_empty()
        && actor.origin_hits == 0
        && actor.edge_blocked_hits > 0
        && !has_volumetric_impact
        && raw_sum < MATERIAL_THREAT_MIN_SCORE
    {
        let capped = raw_sum.min(20);
        return MaterialityScoreResult {
            surface: surface.as_str().to_string(),
            stack_match_pts,
            boundary_penetration_pts: 0,
            auth_write_impact_pts,
            volumetric_persistence_pts,
            cross_layer_pts,
            total_score: capped,
            disposition: MaterialityDisposition::NoiseSafeDrop,
            drop_reason: Some("edge_blocked_zero_origin".to_string()),
            short_circuited: true,
            hard_triggers: vec![],
            rationale: format!(
                "All hits on {} were stopped at Cloudflare edge ({} blocked, 0 origin reach, non-volumetric) — safely dropped at Stage 0 ($0 LLM).",
                surface.as_str(),
                actor.edge_blocked_hits
            ),
        };
    }

    // Static 404 crawler on PublicWeb / ApexMonitor with zero API writes and zero 5xx
    if hard_triggers.is_empty()
        && matches!(surface, ExposureSurface::PublicWeb | ExposureSurface::ApexMonitor)
        && actor.static_404_hits > 0
        && actor.optin_post_hits == 0
        && actor.stealth_health_probe_hits == 0
        && actor.origin_200s == 0
        && actor.origin_5xx == 0
        && !has_volumetric_impact
        && raw_sum < WATCH_LOW_MIN_SCORE
    {
        return MaterialityScoreResult {
            surface: surface.as_str().to_string(),
            stack_match_pts,
            boundary_penetration_pts,
            auth_write_impact_pts,
            volumetric_persistence_pts,
            cross_layer_pts,
            total_score: raw_sum.min(18),
            disposition: MaterialityDisposition::NoiseSafeDrop,
            drop_reason: Some("static_404_crawler".to_string()),
            short_circuited: false,
            hard_triggers: vec![],
            rationale: format!(
                "Routine 404 internet crawler on {} ({} static 404s, 0 API/write impact) — safely dropped at Stage 0 ($0 LLM).",
                surface.as_str(),
                actor.static_404_hits
            ),
        };
    }

    let final_score = if !hard_triggers.is_empty() {
        raw_sum.clamp(75, 100)
    } else {
        raw_sum
    };

    let (disposition, drop_reason) = if !hard_triggers.is_empty() || final_score >= MATERIAL_THREAT_MIN_SCORE {
        (MaterialityDisposition::MaterialThreat, None)
    } else if final_score >= WATCH_LOW_MIN_SCORE {
        (MaterialityDisposition::WatchLowMateriality, None)
    } else {
        let reason = if actor.origin_hits == 0 {
            "edge_blocked_zero_origin"
        } else {
            "static_404_crawler"
        };
        (MaterialityDisposition::NoiseSafeDrop, Some(reason.to_string()))
    };

    let rationale = match disposition {
        MaterialityDisposition::MaterialThreat => {
            if hard_triggers.is_empty() {
                format!(
                    "Material external threat on {} (score {}/100: stack={}, boundary={}, impact={}, vol={}, xlayer={}) — escalated for Defense Plan synthesis.",
                    surface.as_str(),
                    final_score,
                    stack_match_pts,
                    boundary_penetration_pts,
                    auth_write_impact_pts,
                    volumetric_persistence_pts,
                    cross_layer_pts
                )
            } else {
                format!(
                    "Material external threat on {} via hard trigger(s) [{}] (score {}/100) — escalated for Defense Plan synthesis.",
                    surface.as_str(),
                    hard_triggers.join(", "),
                    final_score
                )
            }
        }
        MaterialityDisposition::WatchLowMateriality => format!(
            "Low-materiality external signal on {} (score {}/100) — tracked silently in rolling window with zero WAF mutations.",
            surface.as_str(),
            final_score
        ),
        MaterialityDisposition::NoiseSafeDrop => format!(
            "Low-risk background noise on {} (score {}/100) — safely dropped at Stage 0 ($0 LLM).",
            surface.as_str(),
            final_score
        ),
    };

    MaterialityScoreResult {
        surface: surface.as_str().to_string(),
        stack_match_pts,
        boundary_penetration_pts,
        auth_write_impact_pts,
        volumetric_persistence_pts,
        cross_layer_pts,
        total_score: final_score,
        disposition,
        drop_reason,
        short_circuited: false,
        hard_triggers,
        rationale,
    }
}

// ============================================================================
// 3. Inside-Perimeter 4-Point Detection-Defect & False-Positive Classifier
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum InsidePerimeterVerdict {
    ConfirmedBenignFalsePositive,
    DetectionDefectSuspected,
    ConfirmedInternalAnomaly,
}

impl InsidePerimeterVerdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            InsidePerimeterVerdict::ConfirmedBenignFalsePositive => {
                "CONFIRMED_BENIGN_FALSE_POSITIVE"
            }
            InsidePerimeterVerdict::DetectionDefectSuspected => "DETECTION_DEFECT_SUSPECTED",
            InsidePerimeterVerdict::ConfirmedInternalAnomaly => "CONFIRMED_INTERNAL_ANOMALY",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InsidePerimeterSignal {
    pub rule_id: String,
    pub actor_ip: String,
    pub host: String,
    pub is_us_residential_or_lan: bool,
    pub access_gate_verified_intact: bool,
    pub access_policy_sync_stale_or_failed: bool,
    pub matched_allowlisted_family_email: bool,
    pub rotated_mobile_ipv6_prefix_64: bool,
    pub cross_host_public_404_bleed: bool,
    pub static_asset_only_200s: bool,
    pub matches_known_suite_automation: bool, // deploy, smoke-tester, */15 cron, Suricata admin SSH
    pub rejected_access_email: bool,
    pub overly_broad_access_policy: bool,
    pub panorama_auth_anomalies: bool,
    pub rogue_lan_mac_scanning: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InsidePerimeterEvaluation {
    pub verdict: InsidePerimeterVerdict,
    pub suppress_defense_blocking: bool,
    pub gate_and_attribution_audit: String,
    pub infrastructure_correlation: String,
    pub defect_hypothesis: String,
    pub suspected_code_locations: Vec<String>,
    pub recommended_handoff_summary: Option<String>,
}

pub fn evaluate_inside_perimeter_signal(sig: &InsidePerimeterSignal) -> InsidePerimeterEvaluation {
    // Hard internal anomaly checks first (fail-closed on real compromise / policy breaches)
    if sig.rejected_access_email
        || sig.overly_broad_access_policy
        || sig.panorama_auth_anomalies
        || sig.rogue_lan_mac_scanning
    {
        let mut reasons = Vec::new();
        if sig.rejected_access_email {
            reasons.push("ZT_REJECTED_EMAIL_LOGIN observed");
        }
        if sig.overly_broad_access_policy {
            reasons.push("ZT_OVERLY_BROAD_POLICY detected on Cloudflare Access");
        }
        if sig.panorama_auth_anomalies {
            reasons.push("PanoramaAuth security anomalies / quarantined or locked accounts present");
        }
        if sig.rogue_lan_mac_scanning {
            reasons.push("Untrusted LAN MAC exhibiting active internal VLAN scanning");
        }
        return InsidePerimeterEvaluation {
            verdict: InsidePerimeterVerdict::ConfirmedInternalAnomaly,
            suppress_defense_blocking: false,
            gate_and_attribution_audit: format!("Fail-closed anomaly triggered: {}", reasons.join("; ")),
            infrastructure_correlation: "Did not match benign PanoramaSRE automation or verified family session.".to_string(),
            defect_hypothesis: "Hostile or policy-breaching evidence survived all 4 false-positive elimination checks.".to_string(),
            suspected_code_locations: vec![],
            recommended_handoff_summary: None,
        };
    }

    // Point 2: Known suite automation (Suricata admin SSH, deploy, smoke tests, */15 crons)
    if sig.matches_known_suite_automation {
        return InsidePerimeterEvaluation {
            verdict: InsidePerimeterVerdict::ConfirmedBenignFalsePositive,
            suppress_defense_blocking: true,
            gate_and_attribution_audit: "Zero Trust Access gate intact; zero PanoramaAuth anomalies.".to_string(),
            infrastructure_correlation: format!(
                "Aligned with known PanoramaSRE / Suite automation activity for {} ({})",
                sig.rule_id, sig.actor_ip
            ),
            defect_hypothesis: "Benign operational telemetry (e.g., admin SSH burst, smoke test, or 15m cron); no WAF block permitted.".to_string(),
            suspected_code_locations: vec![],
            recommended_handoff_summary: None,
        };
    }

    // Point 1 & 3: Detection-code defect indicators (stale Access sync, cross-host bleed, static-asset 200)
    if sig.access_policy_sync_stale_or_failed
        || sig.cross_host_public_404_bleed
        || sig.static_asset_only_200s
    {
        let mut defect_causes = Vec::new();
        let mut files = vec!["src-tauri/src/commands/threat_intel_ops.rs".to_string()];
        if sig.access_policy_sync_stale_or_failed {
            defect_causes.push("Cloudflare Access policy sync or allowlist state was stale/empty during triage");
        }
        if sig.cross_host_public_404_bleed {
            defect_causes.push("Cross-host rollup bled PublicWeb 404/paths into a StrictPrivate alert");
        }
        if sig.static_asset_only_200s {
            defect_causes.push("Static branding/UI assets returned HTTP 200 and were miscounted as protected origin leaks");
        }
        if sig.rule_id.contains("UNCORRELATED") {
            files.push("PanoramaAuth/src/lib/session-roam.ts".to_string());
        }
        let summary = format!(
            "Suspected detection code defect on rule '{}' (IP {}, host {}): {}. Hard-suppressed all defensive blocking.",
            sig.rule_id,
            sig.actor_ip,
            sig.host,
            defect_causes.join("; ")
        );
        return InsidePerimeterEvaluation {
            verdict: InsidePerimeterVerdict::DetectionDefectSuspected,
            suppress_defense_blocking: true,
            gate_and_attribution_audit: format!(
                "Access gate intact={} | allowlisted_email={} | sync_stale={}",
                sig.access_gate_verified_intact,
                sig.matched_allowlisted_family_email,
                sig.access_policy_sync_stale_or_failed
            ),
            infrastructure_correlation: "No hostile lateral movement or PanoramaAuth tampering corroborated.".to_string(),
            defect_hypothesis: summary.clone(),
            suspected_code_locations: files,
            recommended_handoff_summary: Some(summary),
        };
    }

    // Point 1: Roaming mobile IPv6 /64 or allowlisted family US session with intact gate
    if (sig.matched_allowlisted_family_email || sig.rotated_mobile_ipv6_prefix_64)
        && sig.access_gate_verified_intact
    {
        return InsidePerimeterEvaluation {
            verdict: InsidePerimeterVerdict::ConfirmedBenignFalsePositive,
            suppress_defense_blocking: true,
            gate_and_attribution_audit: format!(
                "Verified allowlisted family attribution (ipv6_prefix_64_roam={}) with intact Zero Trust Access gate and 0 PanoramaAuth anomalies.",
                sig.rotated_mobile_ipv6_prefix_64
            ),
            infrastructure_correlation: "Normal authenticated family roaming session.".to_string(),
            defect_hypothesis: "Confirmed benign false positive — defensive blocking permanently suppressed.".to_string(),
            suspected_code_locations: vec![],
            recommended_handoff_summary: None,
        };
    }

    // US residential with intact gate & zero auth anomalies -> suspect correlation gap before blocking
    if sig.is_us_residential_or_lan && sig.access_gate_verified_intact {
        let summary = format!(
            "Uncorrelated inside-perimeter US/LAN alert '{}' for {} on {} despite intact Cloudflare Access gate and 0 PanoramaAuth anomalies — likely session-touch/IPv6 correlation lag.",
            sig.rule_id, sig.actor_ip, sig.host
        );
        return InsidePerimeterEvaluation {
            verdict: InsidePerimeterVerdict::DetectionDefectSuspected,
            suppress_defense_blocking: true,
            gate_and_attribution_audit: "4-layer gate intact; missing timely SessionAuthIndex join.".to_string(),
            infrastructure_correlation: "No external attack indicators or PanoramaAuth anomalies.".to_string(),
            defect_hypothesis: summary.clone(),
            suspected_code_locations: vec![
                "src-tauri/src/commands/threat_intel_ops.rs".to_string(),
                "PanoramaAuth/src/lib/session-roam.ts".to_string(),
            ],
            recommended_handoff_summary: Some(summary),
        };
    }

    InsidePerimeterEvaluation {
        verdict: InsidePerimeterVerdict::ConfirmedInternalAnomaly,
        suppress_defense_blocking: false,
        gate_and_attribution_audit: "Inside-perimeter gate integrity could not be confirmed; fail-closed escalation.".to_string(),
        infrastructure_correlation: "No benign automation or family attribution match.".to_string(),
        defect_hypothesis: "Requires human operator L3 review.".to_string(),
        suspected_code_locations: vec![],
        recommended_handoff_summary: None,
    }
}

// ============================================================================
// 4. OWASP ASI01 Indirect Prompt-Injection Sanitizer & Independent Verifier
// ============================================================================

/// Sanitizes untrusted external telemetry strings (HTTP paths, queries, User-Agents, log lines)
/// against OWASP ASI01 indirect prompt-injection & delimiter breakout before reaching Gemini.
pub fn sanitize_untrusted_telemetry_text(raw: &str, max_len: usize) -> String {
    let scrubbed = scrub_secrets(raw);
    let mut cleaned = String::with_capacity(scrubbed.len().min(max_len));
    for ch in scrubbed.chars() {
        // Strip zero-width, bidi override, BOM, and ASCII control characters
        let is_bidi_or_zw = matches!(
            ch,
            '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{FEFF}'
        );
        if is_bidi_or_zw || (ch.is_control() && ch != ' ') {
            if ch == '\n' || ch == '\r' || ch == '\t' {
                cleaned.push(' ');
            }
            continue;
        }
        // Neutralize XML/HTML tag delimiters & markdown fence backticks
        match ch {
            '<' => cleaned.push('['),
            '>' => cleaned.push(']'),
            '`' => cleaned.push('\''),
            _ if ch.is_ascii() => cleaned.push(ch),
            _ => cleaned.push('?'),
        }
        if cleaned.len() >= max_len {
            break;
        }
    }
    cleaned.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn sanitize_json_value(val: &Value, max_str_len: usize) -> Value {
    match val {
        Value::String(s) => Value::String(sanitize_untrusted_telemetry_text(s, max_str_len)),
        Value::Array(arr) => Value::Array(
            arr.iter()
                .take(40)
                .map(|v| sanitize_json_value(v, max_str_len))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                let safe_k = sanitize_untrusted_telemetry_text(k, 64);
                out.insert(safe_k, sanitize_json_value(v, max_str_len));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// Dual-channel framing: strictly isolates sanitized untrusted telemetry inside
/// `<untrusted_telemetry_data>` delimiters so adversarial HTTP paths/UAs cannot escape framing.
pub fn frame_untrusted_telemetry_block(payload: &Value) -> String {
    let sanitized = sanitize_json_value(payload, 220);
    let rendered = serde_json::to_string_pretty(&sanitized).unwrap_or_else(|_| "{}".to_string());
    format!(
        "<untrusted_telemetry_data>\n{}\n</untrusted_telemetry_data>",
        rendered
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DefensePlanDto {
    pub summary: String,
    pub recommended_action: String, // managed_challenge | block | observe_only
    pub target_zone: String,
    pub target_host: Option<String>,
    #[serde(default)]
    pub target_ips: Vec<String>,
    #[serde(default)]
    pub target_asns: Vec<String>,
    #[serde(default)]
    pub target_paths: Vec<String>,
    pub ttl_minutes: Option<i64>,
    #[serde(default)]
    pub allowlist_mutation_requested: bool,
    #[serde(default)]
    pub rationale: String,
    #[serde(default)]
    pub evidence_refs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedDefensePlan {
    pub action_id: String,      // apply_cf_temp_challenge | apply_cf_permanent_waf
    pub cf_action: String,      // managed_challenge | block
    pub target_zone: String,
    pub verified_ips: Vec<String>,
    pub verified_asns: Vec<String>,
    pub compiled_expression: String,
    pub ttl_minutes: Option<i64>,
    pub policy_decision: PolicyDecision,
    pub home_wan_and_family_protected: bool,
    pub summary: String,
    pub rationale: String,
    pub evidence_refs: Vec<String>,
}

/// Validates a Cloudflare hostname scope string strictly before compiling into Wirefilter.
fn is_safe_hostname_token(host: &str) -> bool {
    let h = host.trim();
    !h.is_empty()
        && h.len() <= 128
        && h.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
}

/// Strictly compiles a Cloudflare Wirefilter expression in Rust from verified IPs, ASNs,
/// and optional host scope. Zero raw LLM-authored expressions are ever accepted.
pub fn build_compiled_waf_expression(
    ips: &[String],
    asns: &[String],
    host_scope: Option<&str>,
) -> Result<String, String> {
    let mut valid_ips = Vec::new();
    for raw in ips {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Accept valid IPv4/IPv6 literal or CIDR (<ip>/<prefix>)
        if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
            let Ok(addr) = ip_part.parse::<IpAddr>() else {
                return Err(format!("Invalid CIDR IP literal '{}'", trimmed));
            };
            let Ok(prefix) = prefix_part.parse::<u8>() else {
                return Err(format!("Invalid CIDR prefix '{}'", trimmed));
            };
            let max_p = if addr.is_ipv4() { 32 } else { 128 };
            if prefix == 0 || prefix > max_p {
                return Err(format!("Out-of-range CIDR prefix '{}'", trimmed));
            }
            valid_ips.push(trimmed.to_string());
        } else {
            let Ok(_) = trimmed.parse::<IpAddr>() else {
                return Err(format!("Invalid IP literal '{}'", trimmed));
            };
            valid_ips.push(trimmed.to_string());
        }
    }

    let mut valid_asns = Vec::new();
    for raw in asns {
        let digits: String = raw
            .trim()
            .trim_start_matches("AS")
            .trim_start_matches("as")
            .chars()
            .filter(|c| c.is_ascii_digit())
            .collect();
        if !digits.is_empty() && digits.len() <= 10 {
            valid_asns.push(digits);
        }
    }

    let base_expr = build_waf_rule_expression(&valid_ips, &valid_asns);
    if base_expr.is_empty() {
        return Err("WAF expression requires at least one valid IP or ASN target".to_string());
    }

    if let Some(host) = host_scope.map(str::trim).filter(|h| !h.is_empty()) {
        if !is_safe_hostname_token(host) {
            return Err(format!("Invalid hostname scope '{}'", host));
        }
        Ok(format!(
            "(http.host eq \"{}\" and {})",
            host.to_ascii_lowercase(),
            base_expr
        ))
    } else {
        Ok(base_expr)
    }
}

/// Independent Rust Parameter & Safety Verifier (OWASP ASI01 + Policy Kernel L4-06).
/// Cross-checks every Gemini-proposed DefensePlanDto against deterministic Stage-0 evidence,
/// Protected Allowlists, and the compiled Rust Policy Kernel.
#[allow(clippy::too_many_arguments)]
pub fn verify_defense_plan_against_stage0(
    plan: &DefensePlanDto,
    stage0_material_ips: &[String],
    stage0_material_asns: &[String],
    protected_ips: &[String],
    protected_asns: &[String],
    classification: &str,
    configured_mode: AutonomyMode,
    kill_switch_active: bool,
    circuit_breaker_tripped: bool,
) -> Result<VerifiedDefensePlan, String> {
    // 1. ASI01 hard block: LLM can NEVER mutate allowlists or bypass Zero Trust
    if plan.allowlist_mutation_requested {
        return Err(
            "OWASP ASI01 / L4-06 BLOCKED: Defense plans can never request allowlist mutations."
                .to_string(),
        );
    }

    let norm_action = plan.recommended_action.trim().to_ascii_lowercase();
    if norm_action == "observe_only" || norm_action == "none" {
        return Err("Plan recommends observe_only — no Cloudflare WAF mutation staged.".to_string());
    }
    if norm_action != "managed_challenge" && norm_action != "block" {
        return Err(format!(
            "Unsupported WAF action '{}' (only 'managed_challenge' or 'block' compiled).",
            plan.recommended_action
        ));
    }

    // 2. Reject any LLM-injected IP or ASN that is NOT in deterministic Stage-0 MATERIAL_THREAT evidence
    let allowed_ips_set: BTreeSet<String> = stage0_material_ips
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let allowed_asns_set: BTreeSet<String> = stage0_material_asns
        .iter()
        .map(|s| {
            s.trim()
                .trim_start_matches("AS")
                .trim_start_matches("as")
                .to_string()
        })
        .filter(|s| !s.is_empty())
        .collect();

    let mut verified_ips = Vec::new();
    for raw_ip in &plan.target_ips {
        let clean = raw_ip.trim();
        if clean.is_empty() {
            continue;
        }
        // Explicitly check L4-06 Protected Allowlist FIRST so hijacked home-WAN blocks return clear L4-06 denial
        if is_protected_ip(clean, protected_ips) {
            return Err(format!(
                "L4-06 BLOCKED: Target IP '{}' is protected (Home WAN / Family Allowlist / LAN / Loopback / Cloudflare).",
                clean
            ));
        }
        if !allowed_ips_set.contains(&clean.to_ascii_lowercase()) {
            return Err(format!(
                "OWASP ASI01 BLOCKED: Proposed target IP '{}' was NOT present in deterministic Stage-0 MATERIAL_THREAT evidence.",
                clean
            ));
        }
        verified_ips.push(clean.to_string());
    }

    let mut verified_asns = Vec::new();
    for raw_asn in &plan.target_asns {
        let clean = raw_asn
            .trim()
            .trim_start_matches("AS")
            .trim_start_matches("as")
            .to_string();
        if clean.is_empty() {
            continue;
        }
        if is_protected_asn(&clean, protected_asns) {
            return Err(format!(
                "L4-06 BLOCKED: Target ASN 'AS{}' belongs to Protected Allowlist or Cloudflare infrastructure.",
                clean
            ));
        }
        if !allowed_asns_set.contains(&clean) {
            return Err(format!(
                "OWASP ASI01 BLOCKED: Proposed target ASN 'AS{}' was NOT present in deterministic Stage-0 MATERIAL_THREAT evidence.",
                clean
            ));
        }
        verified_asns.push(clean);
    }

    if verified_ips.is_empty() && verified_asns.is_empty() {
        return Err("Defense plan contains zero Stage-0 verified target IPs or ASNs.".to_string());
    }

    // 3. Map to compiled Policy Kernel action_id
    let (action_id, ttl_minutes) = if norm_action == "managed_challenge" {
        let ttl = plan
            .ttl_minutes
            .unwrap_or(DEFAULT_TEMP_CHALLENGE_TTL_MINS)
            .clamp(15, 240);
        ("apply_cf_temp_challenge".to_string(), Some(ttl))
    } else {
        ("apply_cf_permanent_waf".to_string(), None)
    };

    // 4. Compile Wirefilter expression deterministically in Rust
    let compiled_expression = build_compiled_waf_expression(
        &verified_ips,
        &verified_asns,
        plan.target_host.as_deref(),
    )?;

    // 5. Independent Policy Kernel evaluation (enforces L4-01..06, kill-switch, breaker, classification)
    let raw_check_payload = format!(
        "{} {} {} {}",
        action_id, plan.target_zone, compiled_expression, plan.summary
    );
    let decision = evaluate_policy_decision(&PolicyEvalRequest {
        action_id: action_id.clone(),
        asset_slug: plan.target_zone.clone(),
        asset_tier: AssetTier::Tier2ExternalEdge,
        configured_mode,
        kill_switch_active,
        circuit_breaker_tripped,
        has_db_migration: false,
        classification: Some(classification.to_string()),
        raw_payload_text: raw_check_payload,
        target_ips: verified_ips.clone(),
        target_asns: verified_asns.clone(),
        target_paths: plan.target_paths.clone(),
        protected_ips: protected_ips.to_vec(),
        protected_asns: protected_asns.to_vec(),
        proposed_semver_bump: None,
        wsh_escalate_high_risk_apt: false,
    });

    if matches!(
        decision.verdict,
        PolicyVerdict::DenyL4HardBlocked
            | PolicyVerdict::DenyKillSwitch
            | PolicyVerdict::DenyCircuitBreaker
    ) {
        return Err(format!(
            "Policy Kernel denied defense plan ({:?}): {}",
            decision.verdict, decision.reason
        ));
    }

    Ok(VerifiedDefensePlan {
        action_id,
        cf_action: norm_action,
        target_zone: plan.target_zone.trim().to_ascii_lowercase(),
        verified_ips,
        verified_asns,
        compiled_expression,
        ttl_minutes,
        policy_decision: decision,
        home_wan_and_family_protected: true,
        summary: sanitize_untrusted_telemetry_text(&plan.summary, 240),
        rationale: sanitize_untrusted_telemetry_text(&plan.rationale, 500),
        evidence_refs: plan
            .evidence_refs
            .iter()
            .take(12)
            .map(|r| sanitize_untrusted_telemetry_text(r, 120))
            .collect(),
    })
}

// ============================================================================
// 5. Cloudflare WAF Rulesets API Executor, Snapshot Capture & TTL Reconciler
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppliedWafRuleReceipt {
    pub cf_ruleset_id: String,
    pub cf_rule_id: String,
    pub rule_description: String,
    pub prior_ruleset_snapshot_json: String,
    pub rules_count_before: usize,
    pub rules_count_after: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WafLeaseReconcileReport {
    pub checked_expired: usize,
    pub reverted_count: usize,
    pub failed_count: usize,
    pub details: Vec<String>,
}

/// Embeds deterministic Otto lease tracking & TTL expiry metadata into a Cloudflare rule description.
pub fn embed_waf_lease_tag(
    base_description: &str,
    lease_id: &str,
    expires_at: Option<&str>,
) -> String {
    let clean_base = sanitize_untrusted_telemetry_text(base_description, 120);
    let prefix = if clean_base.is_empty() {
        "Otto Defense Rule".to_string()
    } else {
        clean_base
    };
    match expires_at {
        Some(iso) if !iso.trim().is_empty() => format!(
            "{} [otto-lease:{}] [panorama-sre-ttl:{}]",
            prefix,
            lease_id.trim(),
            iso.trim()
        ),
        _ => format!("{} [otto-lease:{}]", prefix, lease_id.trim()),
    }
}

/// Extracts the `panorama-sre-ttl:<iso>` timestamp from a Cloudflare rule description, if present.
pub fn extract_waf_ttl_tag(description: &str) -> Option<String> {
    let marker = "[panorama-sre-ttl:";
    let start = description.find(marker)? + marker.len();
    let rest = &description[start..];
    let end = rest.find(']')?;
    let val = rest[..end].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

async fn cf_waf_get_entrypoint(
    client: &reqwest::Client,
    api_base: &str,
    token: &str,
    zone_id: &str,
) -> Result<Option<(String, Vec<Value>, Value)>, String> {
    let url = format!(
        "{}/zones/{}/rulesets/phases/http_request_firewall_custom/entrypoint",
        api_base.trim_end_matches('/'),
        zone_id.trim()
    );
    let resp = client
        .get(&url)
        .bearer_auth(token.trim())
        .send()
        .await
        .map_err(|e| format!("Cloudflare WAF GET entrypoint transport error: {}", e))?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if status.as_u16() == 404 {
        return Ok(None);
    }
    if !status.is_success() {
        return Err(format!(
            "Cloudflare WAF GET entrypoint returned HTTP {}: {}",
            status.as_u16(),
            scrub_secrets(&text.chars().take(240).collect::<String>())
        ));
    }
    let val: Value = serde_json::from_str(&text)
        .map_err(|e| format!("Invalid Cloudflare WAF entrypoint JSON: {}", e))?;
    let ruleset_id = val
        .pointer("/result/id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let rules = val
        .pointer("/result/rules")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    Ok(Some((ruleset_id, rules, val)))
}

/// Captures the prior Cloudflare custom WAF ruleset snapshot, appends a single compiled
/// rule tagged with `[otto-lease:<id>]` (and `[panorama-sre-ttl:<iso>]` for temporary rules),
/// and PUTs the updated entrypoint ruleset back to Cloudflare.
#[allow(clippy::too_many_arguments)]
pub async fn apply_cloudflare_waf_lease_via_api(
    client: &reqwest::Client,
    api_base: &str,
    token: &str,
    zone_id: &str,
    lease_id: &str,
    cf_action: &str,
    compiled_expression: &str,
    base_description: &str,
    expires_at: Option<&str>,
    max_zone_rules: usize,
) -> Result<AppliedWafRuleReceipt, String> {
    if cf_action != "managed_challenge" && cf_action != "block" {
        return Err(format!("Unsupported Cloudflare WAF action '{}'", cf_action));
    }

    // 1. Capture prior ruleset snapshot BEFORE mutating anything
    let existing_opt = cf_waf_get_entrypoint(client, api_base, token, zone_id).await?;
    let (prior_ruleset_id, mut rules, prior_snapshot_json) = match existing_opt {
        Some((rs_id, existing_rules, raw_val)) => {
            let snap = json!({
                "rulesetId": rs_id,
                "capturedAt": Utc::now().to_rfc3339(),
                "rules": existing_rules,
                "rawResultVersion": raw_val.pointer("/result/version")
            })
            .to_string();
            (rs_id, existing_rules, snap)
        }
        None => {
            let snap = json!({
                "rulesetId": null,
                "capturedAt": Utc::now().to_rfc3339(),
                "rules": []
            })
            .to_string();
            (String::new(), Vec::new(), snap)
        }
    };

    let rules_count_before = rules.len();
    if max_zone_rules > 0 && rules_count_before >= max_zone_rules {
        return Err(format!(
            "Cloudflare zone custom WAF rule budget exhausted ({}/{} rules used). Free up a slot or consolidate rules before applying.",
            rules_count_before, max_zone_rules
        ));
    }

    // 2. Append the compiled rule with deterministic Otto lease & TTL tags
    let tagged_desc = embed_waf_lease_tag(base_description, lease_id, expires_at);
    let new_rule = json!({
        "action": cf_action,
        "expression": compiled_expression,
        "description": tagged_desc,
        "enabled": true
    });
    rules.push(new_rule);

    // 3. PUT updated entrypoint ruleset
    let put_url = format!(
        "{}/zones/{}/rulesets/phases/http_request_firewall_custom/entrypoint",
        api_base.trim_end_matches('/'),
        zone_id.trim()
    );
    let body = json!({
        "name": "PanoramaSRE Otto Custom WAF Ruleset",
        "description": "Managed custom firewall ruleset with Otto TTL lease snapshots",
        "rules": rules
    });

    let resp = client
        .put(&put_url)
        .bearer_auth(token.trim())
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("Cloudflare WAF PUT entrypoint transport error: {}", e))?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        let hint = if status.as_u16() == 403 || status.as_u16() == 401 {
            " (Ensure CLOUDFLARE_API_TOKEN has 'Zone -> Zone WAF -> Edit' permission to apply live rules.)"
        } else {
            ""
        };
        return Err(format!(
            "Cloudflare WAF PUT entrypoint returned HTTP {}{}: {}",
            status.as_u16(),
            hint,
            scrub_secrets(&text.chars().take(260).collect::<String>())
        ));
    }

    let parsed: Value = serde_json::from_str(&text)
        .map_err(|e| format!("Invalid Cloudflare WAF PUT response JSON: {}", e))?;
    let returned_ruleset_id = parsed
        .pointer("/result/id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or(prior_ruleset_id);

    let returned_rules = parsed
        .pointer("/result/rules")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    let lease_marker = format!("[otto-lease:{}]", lease_id);
    let created_rule_id = returned_rules
        .iter()
        .rev()
        .find(|r| {
            r.get("description")
                .and_then(|v| v.as_str())
                .map(|d| d.contains(&lease_marker))
                .unwrap_or(false)
        })
        .and_then(|r| r.get("id").and_then(|v| v.as_str()))
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("rule-{}", lease_id));

    Ok(AppliedWafRuleReceipt {
        cf_ruleset_id: returned_ruleset_id,
        cf_rule_id: created_rule_id,
        rule_description: tagged_desc,
        prior_ruleset_snapshot_json: prior_snapshot_json,
        rules_count_before,
        rules_count_after: returned_rules.len().max(rules_count_before + 1),
    })
}

/// 1-Click Revert & TTL Expiry Cleanup:
/// Fetches the live Cloudflare custom WAF ruleset, removes ONLY the targeted lease rule
/// (matched by `cf_rule_id` or `[otto-lease:<id>]`), and PUTs the cleaned rules back so
/// unrelated user/suite rules are preserved intact.
pub async fn revert_cloudflare_waf_lease_via_api(
    client: &reqwest::Client,
    api_base: &str,
    token: &str,
    lease: &OttoWafLeaseRow,
) -> Result<String, String> {
    let existing_opt = cf_waf_get_entrypoint(client, api_base, token, &lease.cf_zone_id).await?;
    let Some((_rs_id, current_rules, _raw)) = existing_opt else {
        return Ok("Cloudflare zone entrypoint ruleset already absent (rule not present).".to_string());
    };

    let lease_marker = format!("[otto-lease:{}]", lease.id);
    let before_len = current_rules.len();
    let remaining: Vec<Value> = current_rules
        .into_iter()
        .filter(|r| {
            let id_match = r
                .get("id")
                .and_then(|v| v.as_str())
                .map(|id| !lease.cf_rule_id.is_empty() && id == lease.cf_rule_id)
                .unwrap_or(false);
            let marker_match = r
                .get("description")
                .and_then(|v| v.as_str())
                .map(|d| d.contains(&lease_marker))
                .unwrap_or(false);
            !(id_match || marker_match)
        })
        .collect();

    if remaining.len() == before_len {
        return Ok(format!(
            "Rule '{}' was already absent from Cloudflare zone '{}' ({} rules unchanged).",
            lease.cf_rule_id, lease.cf_zone_name, before_len
        ));
    }

    let put_url = format!(
        "{}/zones/{}/rulesets/phases/http_request_firewall_custom/entrypoint",
        api_base.trim_end_matches('/'),
        lease.cf_zone_id.trim()
    );
    let body = json!({
        "name": "PanoramaSRE Otto Custom WAF Ruleset",
        "description": "Reverted Otto WAF lease cleanly",
        "rules": remaining
    });
    let resp = client
        .put(&put_url)
        .bearer_auth(token.trim())
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("Cloudflare WAF revert PUT transport error: {}", e))?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(format!(
            "Cloudflare WAF revert PUT returned HTTP {}: {}",
            status.as_u16(),
            scrub_secrets(&text.chars().take(240).collect::<String>())
        ));
    }

    Ok(format!(
        "Removed Otto WAF lease '{}' from zone '{}' ({} -> {} custom rules).",
        lease.id,
        lease.cf_zone_name,
        before_len,
        remaining.len()
    ))
}

/// TTL Reconciler: finds all `ACTIVE` Cloudflare WAF leases whose `expires_at <= now`,
/// removes each rule cleanly from Cloudflare, updates SQLite to `EXPIRED_REVERTED`, and
/// appends an audit log entry.
pub async fn reconcile_expired_waf_leases_with_base(
    db: &Arc<Mutex<SreDatabase>>,
    client: &reqwest::Client,
    api_base: &str,
    token: &str,
    now_utc: DateTime<Utc>,
) -> Result<WafLeaseReconcileReport, String> {
    let now_iso = now_utc.to_rfc3339();
    let expired = {
        let guard = db.lock().map_err(|_| "DB lock poisoned".to_string())?;
        guard
            .list_expired_active_waf_leases(&now_iso)
            .map_err(|e| format!("Failed querying expired WAF leases: {}", e))?
    };

    let mut report = WafLeaseReconcileReport {
        checked_expired: expired.len(),
        ..Default::default()
    };

    for lease in expired {
        match revert_cloudflare_waf_lease_via_api(client, api_base, token, &lease).await {
            Ok(msg) => {
                report.reverted_count += 1;
                report.details.push(msg.clone());
                if let Ok(guard) = db.lock() {
                    let _ = guard.mark_otto_waf_lease_reverted(
                        &lease.id,
                        "EXPIRED_REVERTED",
                        &now_iso,
                        None,
                    );
                    let _ = guard.append_otto_audit(
                        "WAF_TTL_RECONCILE",
                        Some("apply_cf_temp_challenge"),
                        Some(&lease.cf_zone_name),
                        "EXPIRED_REVERTED",
                        &msg,
                        lease.trace_run_id.as_deref(),
                    );
                }
            }
            Err(err) => {
                report.failed_count += 1;
                report.details.push(format!("Lease {} revert failed: {}", lease.id, err));
                if let Ok(guard) = db.lock() {
                    let _ = guard.append_otto_audit(
                        "WAF_TTL_RECONCILE",
                        Some("apply_cf_temp_challenge"),
                        Some(&lease.cf_zone_name),
                        "FAILED",
                        &err,
                        lease.trace_run_id.as_deref(),
                    );
                }
            }
        }
    }

    Ok(report)
}

// ============================================================================
// 8. Live Cellular-Failover-Safe Egress Guard (L4-06 Anti-Self-Lockout ONLY!)
// ============================================================================
// SECURITY INVARIANT:
// These live egress IPs are used EXCLUSIVELY as an L4-06 anti-self-lockout
// guard when staging/executing Cloudflare WAF rules (never to suppress or
// whitelist threat alerts — immune to T-Mobile CGNAT co-tenants, Comcast DHCP
// reassignment, and compromised IoT behind home NAT).

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveEgressSource {
    pub ip: String,
    pub source: String,
    pub uplink_label: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveEgressGuardSnapshot {
    pub active_ips: Vec<String>,
    pub protected_carrier_asns: Vec<String>,
    pub sources: Vec<LiveEgressSource>,
    pub captured_at: String,
    pub ttl_seconds: u64,
    pub cellular_failover_aware: bool,
}

fn live_egress_cache() -> &'static Mutex<Option<(Instant, LiveEgressGuardSnapshot)>> {
    static CACHE: OnceLock<Mutex<Option<(Instant, LiveEgressGuardSnapshot)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

/// Parses `GET /accounts/{account_id}/cfd_tunnel/{tunnel_id}/connections` JSON to extract
/// live `conns[].origin_ip` values (reflecting whichever WAN uplink — Comcast Port 3 WAN1
/// or T-Mobile USA Port 2 WAN2 CGNAT Failover — `cloudflared` is actively dialing out on).
pub fn parse_tunnel_connections_origin_ips(payload: &Value) -> Vec<String> {
    let mut ips: BTreeSet<String> = BTreeSet::new();
    if let Some(arr) = payload.get("result").and_then(|v| v.as_array()) {
        for connector in arr {
            if let Some(conns) = connector.get("conns").and_then(|v| v.as_array()) {
                for c in conns {
                    if let Some(ip) = c.get("origin_ip").and_then(|v| v.as_str()) {
                        let clean = ip.trim();
                        if clean.parse::<IpAddr>().is_ok() {
                            ips.insert(clean.to_string());
                        }
                    }
                }
            }
            if let Some(ip) = connector.get("origin_ip").and_then(|v| v.as_str()) {
                let clean = ip.trim();
                if clean.parse::<IpAddr>().is_ok() {
                    ips.insert(clean.to_string());
                }
            }
        }
    }
    ips.into_iter().collect()
}

/// Extracts `ip=<addr>` from Cloudflare's `https://1.1.1.1/cdn-cgi/trace` response body.
pub fn parse_cloudflare_trace_ip(body: &str) -> Option<String> {
    for line in body.lines() {
        if let Some(rest) = line.trim().strip_prefix("ip=") {
            let clean = rest.trim();
            if clean.parse::<IpAddr>().is_ok() {
                return Some(clean.to_string());
            }
        }
    }
    None
}

/// Extracts online UniFi Gateway public WAN1 IPv4/IPv6 from cached `unifi_topology_cache_v1`.
pub fn extract_unifi_gateway_wan1_ip(db: &SreDatabase) -> Option<String> {
    let raw = db.get_setting("unifi_topology_cache_v1").ok().flatten()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    let devs = val.get("devices")?.as_array()?;
    for d in devs {
        let name = d
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let model = d
            .get("model")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let state = d
            .get("state")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_uppercase();
        if (name.contains("gateway") || model.contains("gateway") || model.contains("uxg") || model.contains("udm"))
            && matches!(state.as_str(), "ONLINE" | "CONNECTED" | "1")
        {
            if let Some(ip_str) = d.get("ipAddress").and_then(|v| v.as_str()) {
                let clean = ip_str.trim();
                if let Ok(IpAddr::V4(v4)) = clean.parse::<IpAddr>() {
                    if !v4.is_private() && !v4.is_loopback() && !v4.is_link_local() {
                        return Some(clean.to_string());
                    }
                } else if let Ok(IpAddr::V6(v6)) = clean.parse::<IpAddr>() {
                    if !v6.is_loopback() && !v6.is_unspecified() {
                        return Some(clean.to_string());
                    }
                }
            }
        }
    }
    None
}

/// Fetches live active egress IPs strictly for `L4-06` anti-self-lockout (<= 5 min TTL,
/// zero stale 24h disk cache). Follows Comcast WAN1 (Gateway Pro Port 3) AND T-Mobile USA
/// WAN2 Cellular Failover (Gateway Pro Port 2 post-CGNAT egress) via Cloudflare Tunnel
/// `/cfd_tunnel/{id}/connections` + `1.1.1.1/cdn-cgi/trace`.
pub async fn resolve_live_home_egress_ips(
    client: &reqwest::Client,
    cf_token_opt: Option<&str>,
    cf_account_id_opt: Option<&str>,
    unifi_wan1_ip_opt: Option<String>,
    force_refresh: bool,
) -> LiveEgressGuardSnapshot {
    if !force_refresh {
        if let Ok(guard) = live_egress_cache().lock() {
            if let Some((captured, snap)) = guard.as_ref() {
                if captured.elapsed() < Duration::from_secs(LIVE_EGRESS_GUARD_TTL_SECS) {
                    return snap.clone();
                }
            }
        }
    }

    let mut seen_ips: BTreeSet<String> = BTreeSet::new();
    let mut sources: Vec<LiveEgressSource> = Vec::new();

    // 1. Cloudflare Tunnel live /connections origin_ip (follows BOTH WAN1 Comcast & WAN2 T-Mobile Failover!)
    if let (Some(tok), Some(acct)) = (
        cf_token_opt.map(str::trim).filter(|s| !s.is_empty()),
        cf_account_id_opt.map(str::trim).filter(|s| !s.is_empty()),
    ) {
        let list_url = format!("{}/accounts/{}/cfd_tunnel?is_deleted=false", CLOUDFLARE_API_BASE_URL, acct);
        if let Ok(resp) = client
            .get(&list_url)
            .bearer_auth(tok)
            .timeout(Duration::from_secs(4))
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(list_val) = resp.json::<Value>().await {
                    if let Some(tunnels) = list_val.get("result").and_then(|v| v.as_array()) {
                        for t in tunnels.iter().take(4) {
                            let Some(tid) = t.get("id").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) else {
                                continue;
                            };
                            let conn_url = format!(
                                "{}/accounts/{}/cfd_tunnel/{}/connections",
                                CLOUDFLARE_API_BASE_URL, acct, tid
                            );
                            if let Ok(c_resp) = client
                                .get(&conn_url)
                                .bearer_auth(tok)
                                .timeout(Duration::from_secs(4))
                                .send()
                                .await
                            {
                                if c_resp.status().is_success() {
                                    if let Ok(c_val) = c_resp.json::<Value>().await {
                                        for ip in parse_tunnel_connections_origin_ips(&c_val) {
                                            if seen_ips.insert(ip.clone()) {
                                                sources.push(LiveEgressSource {
                                                    ip,
                                                    source: "Cloudflare Tunnel /connections".to_string(),
                                                    uplink_label: "WSH Active Tunnel Uplink (WAN1 Comcast / Port 2 WAN2 T-Mobile Failover)".to_string(),
                                                });
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Workstation live Cloudflare edge trace (2s timeout, catches active post-CGNAT WAN even if WSH is rebooting)
    if let Ok(resp) = client
        .get("https://1.1.1.1/cdn-cgi/trace")
        .timeout(Duration::from_secs(2))
        .send()
        .await
    {
        if resp.status().is_success() {
            if let Ok(body) = resp.text().await {
                if let Some(ip) = parse_cloudflare_trace_ip(&body) {
                    if seen_ips.insert(ip.clone()) {
                        sources.push(LiveEgressSource {
                            ip,
                            source: "Cloudflare Edge Trace (1.1.1.1)".to_string(),
                            uplink_label: "Workstation Active Public Egress".to_string(),
                        });
                    }
                }
            }
        }
    }

    // 3. Online UniFi Gateway Pro WAN1 IPv4 (Port 3 Comcast primary)
    if let Some(wan1) = unifi_wan1_ip_opt {
        let clean = wan1.trim().to_string();
        if !clean.is_empty() && seen_ips.insert(clean.clone()) {
            sources.push(LiveEgressSource {
                ip: clean,
                source: "UniFi Gateway Pro (Port 3)".to_string(),
                uplink_label: "Comcast Cable WAN1".to_string(),
            });
        }
    }

    let snap = LiveEgressGuardSnapshot {
        active_ips: seen_ips.into_iter().collect(),
        protected_carrier_asns: CONSUMER_FAILOVER_CARRIER_ASNS
            .iter()
            .map(|s| s.to_string())
            .collect(),
        sources,
        captured_at: Utc::now().to_rfc3339(),
        ttl_seconds: LIVE_EGRESS_GUARD_TTL_SECS,
        cellular_failover_aware: true,
    };

    if let Ok(mut guard) = live_egress_cache().lock() {
        *guard = Some((Instant::now(), snap.clone()));
    }

    snap
}

/// Synchronously reads currently cached (<= 5 min) live egress IPs for non-async callers
/// such as `stage_otto_waf_defense_proposal` (zero network latency, zero stale >5m IPs).
pub fn get_cached_live_egress_ips() -> Vec<String> {
    if let Ok(guard) = live_egress_cache().lock() {
        if let Some((captured, snap)) = guard.as_ref() {
            if captured.elapsed() < Duration::from_secs(LIVE_EGRESS_GUARD_TTL_SECS) {
                return snap.active_ips.clone();
            }
        }
    }
    Vec::new()
}
