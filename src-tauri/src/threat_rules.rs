//! Declarative, data-driven threat rule pack loader & validator.
//!
//! Security model:
//! - Pure typed JSON data (zero dynamic code, zero DLLs, zero eval, zero regex).
//! - Compiled defaults are embedded via `include_str!` as an immutable fallback.
//! - Hard invariants (e.g., WSH server IP `172.25.25.5` protection, minimum ephemeral
//!   port >= 1024, severity allowlist) are strictly enforced in Rust and cannot be
//!   removed or weakened by an external `threat-rules.json` file.
//! - Every loaded pack produces a deterministic SHA-256 fingerprint for audit logs.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::OnceLock;

pub const DEFAULT_THREAT_RULES_JSON: &str = include_str!("../threat-rules.default.json");

/// Compiled-in hard invariant: WSH host IP can never be removed from protected targets.
const IMMUTABLE_PROTECTED_SERVER_IPS: &[&str] = &["172.25.25.5"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleHostProfile {
    StrictPrivate,
    PublicWeb,
    ApexMonitor,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreatRulePack {
    pub schema_version: u32,
    pub pack_version: String,
    pub host_profiles: HostProfilesConfig,
    pub non_us_edge_exclusions: NonUsEdgeExclusionsConfig,
    pub known_cloud_asns: Vec<CloudAsnCidrConfig>,
    pub cef_reputation_dampening: CefReputationDampeningConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostProfilesConfig {
    pub public_web_domains: Vec<String>,
    pub apex_monitor_domains: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NonUsEdgeExclusionsConfig {
    pub ignore_path_prefixes_when_origin_zero: Vec<String>,
    pub ignore_edge_statuses_when_origin_zero: Vec<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudAsnCidrConfig {
    pub cidr: String,
    pub asn: String,
    pub as_org: String,
    #[serde(default = "default_true")]
    pub is_known_cloud: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CefReputationDampeningConfig {
    pub signature_ids: Vec<String>,
    pub signature_substrings: Vec<String>,
    pub policy_substrings: Vec<String>,
    pub return_flow_src_ports: Vec<u16>,
    pub ephemeral_dst_port_min: u16,
    pub known_cloud_severity: String,
    pub unknown_asn_severity: String,
    #[serde(default)]
    pub protected_server_ips: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ParsedIpv4Cidr {
    network: u32,
    mask: u32,
    pub asn: String,
    pub as_org: String,
    pub is_known_cloud: bool,
}

impl ParsedIpv4Cidr {
    fn parse(cfg: &CloudAsnCidrConfig) -> Result<Self, String> {
        let (addr_str, prefix_str) = cfg
            .cidr
            .trim()
            .split_once('/')
            .ok_or_else(|| format!("Invalid CIDR '{}': missing '/'", cfg.cidr))?;
        let addr: Ipv4Addr = addr_str
            .trim()
            .parse()
            .map_err(|_| format!("Invalid IPv4 address in CIDR '{}'", cfg.cidr))?;
        let prefix: u32 = prefix_str
            .trim()
            .parse()
            .map_err(|_| format!("Invalid prefix length in CIDR '{}'", cfg.cidr))?;
        if prefix > 32 {
            return Err(format!("CIDR prefix out of range (0..=32): '{}'", cfg.cidr));
        }
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        let network = u32::from(addr) & mask;
        let asn = cfg.asn.trim().to_string();
        if asn.is_empty() {
            return Err(format!("CIDR '{}' has empty ASN", cfg.cidr));
        }
        Ok(Self {
            network,
            mask,
            asn,
            as_org: cfg.as_org.trim().to_string(),
            is_known_cloud: cfg.is_known_cloud,
        })
    }

    fn contains(&self, ip: Ipv4Addr) -> bool {
        (u32::from(ip) & self.mask) == self.network
    }
}

#[derive(Debug, Clone)]
pub struct CompiledThreatRules {
    pub pack_version: String,
    pub sha256_hex: String,
    pub source_label: String,
    public_web_domains: Vec<String>,
    apex_monitor_domains: Vec<String>,
    ignore_path_prefixes_when_origin_zero: Vec<String>,
    ignore_edge_statuses_when_origin_zero: BTreeSet<u16>,
    cloud_cidrs: Vec<ParsedIpv4Cidr>,
    cef_sig_ids: BTreeSet<String>,
    cef_sig_substrings: Vec<String>,
    cef_policy_substrings: Vec<String>,
    return_flow_src_ports: BTreeSet<u16>,
    ephemeral_dst_port_min: u16,
    pub known_cloud_severity: String,
    pub unknown_asn_severity: String,
    protected_server_ips: BTreeSet<String>,
}

fn validate_severity(raw: &str, field_name: &str) -> Result<String, String> {
    let sev = raw.trim().to_ascii_uppercase();
    match sev.as_str() {
        "LOW" | "MEDIUM" | "HIGH" => Ok(sev),
        _ => Err(format!(
            "Invalid {} '{}': must be LOW, MEDIUM, or HIGH",
            field_name, raw
        )),
    }
}

pub fn strip_host_port(raw: &str) -> &str {
    let h = raw.trim().trim_end_matches('.');
    // Preserve bracketed IPv6 literals ([::1]:8080 -> ::1)
    if let Some(rest) = h.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return &rest[..end];
        }
    }
    // Strip trailing :port for IPv4 / DNS hostnames (single colon)
    if let Some(idx) = h.rfind(':') {
        if !h[..idx].contains(':') && h[idx + 1..].chars().all(|c| c.is_ascii_digit()) {
            return &h[..idx];
        }
    }
    h
}

impl CompiledThreatRules {
    pub fn from_json_str(raw: &str, source_label: &str) -> Result<Self, String> {
        let pack: ThreatRulePack = serde_json::from_str(raw)
            .map_err(|e| format!("Failed to parse threat rules JSON ({}): {}", source_label, e))?;

        if pack.schema_version != 1 {
            return Err(format!(
                "Unsupported threat rules schemaVersion {} (expected 1)",
                pack.schema_version
            ));
        }

        if pack.cef_reputation_dampening.ephemeral_dst_port_min < 1024 {
            return Err(format!(
                "ephemeralDstPortMin must be >= 1024 (got {})",
                pack.cef_reputation_dampening.ephemeral_dst_port_min
            ));
        }

        let known_cloud_severity = validate_severity(
            &pack.cef_reputation_dampening.known_cloud_severity,
            "knownCloudSeverity",
        )?;
        let unknown_asn_severity = validate_severity(
            &pack.cef_reputation_dampening.unknown_asn_severity,
            "unknownAsnSeverity",
        )?;

        let mut cloud_cidrs = Vec::with_capacity(pack.known_cloud_asns.len());
        for entry in &pack.known_cloud_asns {
            cloud_cidrs.push(ParsedIpv4Cidr::parse(entry)?);
        }

        let mut protected_server_ips: BTreeSet<String> = pack
            .cef_reputation_dampening
            .protected_server_ips
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        // Hard invariant: never allow external JSON to drop core protected server IPs
        for ip in IMMUTABLE_PROTECTED_SERVER_IPS {
            protected_server_ips.insert((*ip).to_string());
        }

        let mut hasher = Sha256::new();
        hasher.update(raw.as_bytes());
        let sha256_hex = format!("{:x}", hasher.finalize());

        Ok(Self {
            pack_version: pack.pack_version,
            sha256_hex,
            source_label: source_label.to_string(),
            public_web_domains: pack
                .host_profiles
                .public_web_domains
                .into_iter()
                .map(|s| strip_host_port(&s).to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
            apex_monitor_domains: pack
                .host_profiles
                .apex_monitor_domains
                .into_iter()
                .map(|s| strip_host_port(&s).to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
            ignore_path_prefixes_when_origin_zero: pack
                .non_us_edge_exclusions
                .ignore_path_prefixes_when_origin_zero
                .into_iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
            ignore_edge_statuses_when_origin_zero: pack
                .non_us_edge_exclusions
                .ignore_edge_statuses_when_origin_zero
                .into_iter()
                .collect(),
            cloud_cidrs,
            cef_sig_ids: pack
                .cef_reputation_dampening
                .signature_ids
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            cef_sig_substrings: pack
                .cef_reputation_dampening
                .signature_substrings
                .into_iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
            cef_policy_substrings: pack
                .cef_reputation_dampening
                .policy_substrings
                .into_iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
            return_flow_src_ports: pack
                .cef_reputation_dampening
                .return_flow_src_ports
                .into_iter()
                .collect(),
            ephemeral_dst_port_min: pack.cef_reputation_dampening.ephemeral_dst_port_min,
            known_cloud_severity,
            unknown_asn_severity,
            protected_server_ips,
        })
    }

    pub fn default_bundled() -> &'static CompiledThreatRules {
        static BUNDLED: OnceLock<CompiledThreatRules> = OnceLock::new();
        BUNDLED.get_or_init(|| {
            CompiledThreatRules::from_json_str(DEFAULT_THREAT_RULES_JSON, "bundled")
                .expect("Bundled threat-rules.default.json must always be valid")
        })
    }

    pub fn classify_host(&self, host: &str) -> RuleHostProfile {
        let h = strip_host_port(host).to_ascii_lowercase();
        if self
            .public_web_domains
            .iter()
            .any(|d| h == *d || h.ends_with(&format!(".{}", d)))
        {
            RuleHostProfile::PublicWeb
        } else if self.apex_monitor_domains.iter().any(|d| h == *d) {
            RuleHostProfile::ApexMonitor
        } else {
            RuleHostProfile::StrictPrivate
        }
    }

    pub fn should_ignore_non_us_edge_event(
        &self,
        path: &str,
        edge_status: u16,
        origin_status: u16,
    ) -> bool {
        if origin_status != 0 {
            return false;
        }
        let path_lower = path.trim().to_ascii_lowercase();
        if self
            .ignore_path_prefixes_when_origin_zero
            .iter()
            .any(|prefix| path_lower.starts_with(prefix))
        {
            return true;
        }
        self.ignore_edge_statuses_when_origin_zero
            .contains(&edge_status)
    }

    pub fn lookup_cloud_asn(&self, ip_str: &str) -> Option<(&str, &str, bool)> {
        let ip: Ipv4Addr = ip_str.trim().parse().ok()?;
        for entry in &self.cloud_cidrs {
            if entry.contains(ip) {
                return Some((&entry.asn, &entry.as_org, entry.is_known_cloud));
            }
        }
        None
    }

    pub fn is_reputation_signature(
        &self,
        sig_id: Option<&str>,
        sig_label: &str,
        policy_name: Option<&str>,
    ) -> bool {
        if let Some(id) = sig_id {
            if self.cef_sig_ids.contains(id.trim()) {
                return true;
            }
        }
        let sig_lower = sig_label.to_ascii_lowercase();
        if self
            .cef_sig_substrings
            .iter()
            .any(|s| sig_lower.contains(s))
        {
            return true;
        }
        let policy_lower = policy_name.unwrap_or("").to_ascii_lowercase();
        self.cef_policy_substrings
            .iter()
            .any(|s| policy_lower.contains(s))
    }

    pub fn is_protected_server_ip(&self, ip: &str) -> bool {
        self.protected_server_ips.contains(ip.trim())
    }

    pub fn is_ephemeral_return_flow(
        &self,
        is_reputation_sig: bool,
        dst_ip: Option<&str>,
        dst_port: Option<u16>,
        sample_src_ports: &BTreeSet<String>,
    ) -> bool {
        if !is_reputation_sig {
            return false;
        }
        if let Some(ip) = dst_ip {
            if self.is_protected_server_ip(ip) {
                return false;
            }
        }
        let Some(dp) = dst_port else {
            return false;
        };
        if dp < self.ephemeral_dst_port_min {
            return false;
        }
        if sample_src_ports.is_empty() {
            return false;
        }
        sample_src_ports.iter().all(|sp| {
            sp.parse::<u16>()
                .map(|p| self.return_flow_src_ports.contains(&p))
                .unwrap_or(false)
        })
    }
}

pub fn external_threat_rules_path() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("LOCALAPPDATA").map(|base| {
            PathBuf::from(base)
                .join("com.panoramadr.sre")
                .join("config")
                .join("threat-rules.json")
        })
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::env::var_os("HOME").map(|base| {
            PathBuf::from(base)
                .join(".config")
                .join("com.panoramadr.sre")
                .join("threat-rules.json")
        })
    }
}

/// Loads and validates the external `threat-rules.json` if present and valid;
/// otherwise falls back cleanly to the compiled-in default rule pack.
pub fn load_active_threat_rules() -> CompiledThreatRules {
    if let Some(path) = external_threat_rules_path() {
        if path.exists() {
            match std::fs::read_to_string(&path) {
                Ok(raw) => match CompiledThreatRules::from_json_str(&raw, &path.to_string_lossy()) {
                    Ok(compiled) => return compiled,
                    Err(err) => {
                        eprintln!(
                            "[threat-rules] External rule pack rejected ({}); falling back to bundled defaults",
                            err
                        );
                    }
                },
                Err(err) => {
                    eprintln!(
                        "[threat-rules] Failed to read {} ({}); falling back to bundled defaults",
                        path.display(),
                        err
                    );
                }
            }
        }
    }
    CompiledThreatRules::default_bundled().clone()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreatRulesCountsDto {
    pub public_web_domains: usize,
    pub apex_monitor_domains: usize,
    pub ignore_path_prefixes: usize,
    pub ignore_edge_statuses: usize,
    pub cloud_asn_cidrs: usize,
    pub signature_ids: usize,
    pub signature_substrings: usize,
    pub policy_substrings: usize,
    pub return_flow_src_ports: usize,
    pub ephemeral_dst_port_min: u16,
    pub protected_server_ips: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreatRulesStatusDto {
    pub file_path: String,
    pub file_exists: bool,
    pub active_source: String,
    pub pack_version: String,
    pub sha256: String,
    pub validation_status: String,
    pub validation_error: Option<String>,
    pub known_cloud_severity: String,
    pub unknown_asn_severity: String,
    pub immutable_protected_ips: Vec<String>,
    pub counts: ThreatRulesCountsDto,
}

fn build_counts(rules: &CompiledThreatRules) -> ThreatRulesCountsDto {
    ThreatRulesCountsDto {
        public_web_domains: rules.public_web_domains.len(),
        apex_monitor_domains: rules.apex_monitor_domains.len(),
        ignore_path_prefixes: rules.ignore_path_prefixes_when_origin_zero.len(),
        ignore_edge_statuses: rules.ignore_edge_statuses_when_origin_zero.len(),
        cloud_asn_cidrs: rules.cloud_cidrs.len(),
        signature_ids: rules.cef_sig_ids.len(),
        signature_substrings: rules.cef_sig_substrings.len(),
        policy_substrings: rules.cef_policy_substrings.len(),
        return_flow_src_ports: rules.return_flow_src_ports.len(),
        ephemeral_dst_port_min: rules.ephemeral_dst_port_min,
        protected_server_ips: rules.protected_server_ips.len(),
    }
}

/// Strictly read-only inspection of the declarative `threat-rules.json` pack.
#[tauri::command]
pub fn get_threat_rules_status() -> ThreatRulesStatusDto {
    let path_opt = external_threat_rules_path();
    let file_path = path_opt
        .as_ref()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| "bundled".to_string());
    let file_exists = path_opt.as_ref().map(|p| p.exists()).unwrap_or(false);

    let (active_rules, active_source, validation_status, validation_error) =
        if let Some(ref path) = path_opt {
            if path.exists() {
                match std::fs::read_to_string(path) {
                    Ok(raw) => {
                        match CompiledThreatRules::from_json_str(&raw, &path.to_string_lossy()) {
                            Ok(compiled) => (
                                compiled,
                                "external".to_string(),
                                "VALID".to_string(),
                                None,
                            ),
                            Err(err) => (
                                CompiledThreatRules::default_bundled().clone(),
                                "bundled".to_string(),
                                "INVALID_FALLBACK".to_string(),
                                Some(err),
                            ),
                        }
                    }
                    Err(err) => (
                        CompiledThreatRules::default_bundled().clone(),
                        "bundled".to_string(),
                        "INVALID_FALLBACK".to_string(),
                        Some(format!("Failed to read file: {}", err)),
                    ),
                }
            } else {
                (
                    CompiledThreatRules::default_bundled().clone(),
                    "bundled".to_string(),
                    "MISSING_FALLBACK".to_string(),
                    None,
                )
            }
        } else {
            (
                CompiledThreatRules::default_bundled().clone(),
                "bundled".to_string(),
                "MISSING_FALLBACK".to_string(),
                None,
            )
        };

    let counts = build_counts(&active_rules);
    ThreatRulesStatusDto {
        file_path,
        file_exists,
        active_source,
        pack_version: active_rules.pack_version,
        sha256: active_rules.sha256_hex,
        validation_status,
        validation_error,
        known_cloud_severity: active_rules.known_cloud_severity,
        unknown_asn_severity: active_rules.unknown_asn_severity,
        immutable_protected_ips: IMMUTABLE_PROTECTED_SERVER_IPS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        counts,
    }
}
