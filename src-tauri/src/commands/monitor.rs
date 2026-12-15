use crate::commands::dietpi_ops::get_cached_cloudflared_version_raw;
use crate::db::SreDatabase;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::ToSocketAddrs;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const CF_VERSION_COOLDOWN_SECS: u64 = 55 * 60;
const CF_VERSION_SETTING_KEY: &str = "cf_tunnel_version_cache";
const GITHUB_CLOUDFLARED_LATEST_API: &str =
    "https://api.github.com/repos/cloudflare/cloudflared/releases/latest";

fn shared_lan_client() -> Option<&'static reqwest::Client> {
    static CLIENT: OnceLock<Option<reqwest::Client>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(5))
                .pool_idle_timeout(Duration::from_secs(90))
                .danger_accept_invalid_certs(true)
                .build()
                .ok()
        })
        .as_ref()
}

fn shared_appliance_client() -> Option<&'static reqwest::Client> {
    static CLIENT: OnceLock<Option<reqwest::Client>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(3))
                .pool_idle_timeout(Duration::from_secs(90))
                .danger_accept_invalid_certs(true)
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .ok()
        })
        .as_ref()
}

fn shared_github_client() -> Option<&'static reqwest::Client> {
    static CLIENT: OnceLock<Option<reqwest::Client>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(5))
                .timeout(Duration::from_secs(10))
                .pool_idle_timeout(Duration::from_secs(120))
                .user_agent("PanoramaSRE-Monitor/1.0")
                .build()
                .ok()
        })
        .as_ref()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum NetworkPosture {
    #[serde(rename = "LAN_DIRECT")]
    LanDirect,
    #[serde(rename = "WAN_CLOUDFLARE")]
    WanCloudflare,
    #[serde(rename = "OFFLINE")]
    Offline,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TrustedNetworkState {
    TrustedHomeOrVpn,
    RoamingUntrusted,
    RoamingDisconnected,
    Offline,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustedNetworkVerdict {
    pub state: TrustedNetworkState,
    pub is_trusted: bool,
    pub wsh_resolved_ips: Vec<String>,
    pub matched_expected_wsh_ip: bool,
    pub wsh_reachable: bool,
    pub canary_reachable: bool,
    pub reason: String,
}

pub fn is_private_or_loopback_ip(ip: &std::net::IpAddr) -> bool {
    if ip.is_loopback() {
        return true;
    }
    match ip {
        std::net::IpAddr::V4(v4) => {
            let octets = v4.octets();
            octets[0] == 10
                || (octets[0] == 172 && (16..=31).contains(&octets[1]))
                || (octets[0] == 192 && octets[1] == 168)
        }
        std::net::IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

pub fn classify_resolved_posture(addrs: &[std::net::IpAddr]) -> NetworkPosture {
    if addrs.is_empty() {
        NetworkPosture::Offline
    } else if addrs.iter().any(is_private_or_loopback_ip) {
        NetworkPosture::LanDirect
    } else {
        NetworkPosture::WanCloudflare
    }
}

pub fn evaluate_trusted_network_signals(
    wsh_ips: &[std::net::IpAddr],
    expected_wsh_ip: &str,
    wsh_reachable: bool,
    canary_reachable: bool,
) -> TrustedNetworkVerdict {
    let resolved_strs: Vec<String> = wsh_ips.iter().map(|ip| ip.to_string()).collect();
    let expected_trimmed = expected_wsh_ip.trim();
    let matched_expected_wsh_ip = if let Ok(expected_addr) = expected_trimmed.parse::<std::net::IpAddr>() {
        wsh_ips.iter().any(|ip| ip == &expected_addr)
    } else {
        wsh_ips.iter().any(is_private_or_loopback_ip)
    };

    if matched_expected_wsh_ip {
        if wsh_reachable || canary_reachable {
            let detail = if wsh_reachable && canary_reachable {
                format!(
                    "Home LAN / VPN verified (split-DNS {} + WSH & Home Canary reachable)",
                    expected_trimmed
                )
            } else if canary_reachable {
                format!(
                    "Home LAN / VPN verified via Home Canary while WSH ({}) is unreachable",
                    expected_trimmed
                )
            } else {
                format!(
                    "Home LAN / VPN verified (split-DNS {} + WSH reachable)",
                    expected_trimmed
                )
            };
            TrustedNetworkVerdict {
                state: TrustedNetworkState::TrustedHomeOrVpn,
                is_trusted: true,
                wsh_resolved_ips: resolved_strs,
                matched_expected_wsh_ip: true,
                wsh_reachable,
                canary_reachable,
                reason: detail,
            }
        } else {
            TrustedNetworkVerdict {
                state: TrustedNetworkState::RoamingDisconnected,
                is_trusted: false,
                wsh_resolved_ips: resolved_strs,
                matched_expected_wsh_ip: true,
                wsh_reachable: false,
                canary_reachable: false,
                reason: "Split-DNS resolved private IP, but neither WSH nor Home Canary responded (laptop waking or VPN tunnel disconnected)".to_string(),
            }
        }
    } else if wsh_reachable && canary_reachable {
        TrustedNetworkVerdict {
            state: TrustedNetworkState::TrustedHomeOrVpn,
            is_trusted: true,
            wsh_resolved_ips: resolved_strs,
            matched_expected_wsh_ip: false,
            wsh_reachable: true,
            canary_reachable: true,
            reason: "Split-tunnel VPN verified (both private WSH IP and Home Canary reachable)".to_string(),
        }
    } else if wsh_ips.is_empty() {
        TrustedNetworkVerdict {
            state: TrustedNetworkState::Offline,
            is_trusted: false,
            wsh_resolved_ips: resolved_strs,
            matched_expected_wsh_ip: false,
            wsh_reachable,
            canary_reachable,
            reason: "Network offline (DNS resolution failed)".to_string(),
        }
    } else {
        TrustedNetworkVerdict {
            state: TrustedNetworkState::RoamingUntrusted,
            is_trusted: false,
            wsh_resolved_ips: resolved_strs,
            matched_expected_wsh_ip: false,
            wsh_reachable,
            canary_reachable,
            reason: "Away from home network / VPN inactive (public Cloudflare or external DNS detected)".to_string(),
        }
    }
}

pub async fn verify_trusted_home_network(
    expected_wsh_ip: &str,
    canary_host: &str,
) -> TrustedNetworkVerdict {
    let expected_ip = if expected_wsh_ip.trim().is_empty() {
        "172.25.25.5".to_string()
    } else {
        expected_wsh_ip.trim().to_string()
    };
    let canary = if canary_host.trim().is_empty() {
        "ui.panoramadr.com".to_string()
    } else {
        canary_host.trim().to_string()
    };

    tokio::task::spawn_blocking(move || {
        let timeout = Duration::from_millis(1200);
        let wsh_ips: Vec<std::net::IpAddr> = "wsh.panoramadr.com:443"
            .to_socket_addrs()
            .map(|iter| iter.map(|sa| sa.ip()).collect())
            .unwrap_or_default();

        // Probe WSH exclusively via private/loopback IP so Cloudflare edge never counts as local WSH reachability
        let wsh_private_target: Option<std::net::IpAddr> = expected_ip
            .parse::<std::net::IpAddr>()
            .ok()
            .filter(is_private_or_loopback_ip)
            .or_else(|| wsh_ips.iter().copied().find(is_private_or_loopback_ip));

        // Resolve canary exclusively to RFC1918 private IPs (plus 10.10.1.2 fallback for ui.panoramadr.com)
        let mut canary_private_ips: Vec<std::net::IpAddr> = if let Ok(ip) = canary.parse::<std::net::IpAddr>() {
            if is_private_or_loopback_ip(&ip) {
                vec![ip]
            } else {
                Vec::new()
            }
        } else {
            format!("{}:443", canary)
                .to_socket_addrs()
                .map(|iter| iter.map(|sa| sa.ip()).filter(is_private_or_loopback_ip).collect())
                .unwrap_or_default()
        };
        if canary.eq_ignore_ascii_case("ui.panoramadr.com") && canary_private_ips.is_empty() {
            if let Ok(fallback_ip) = "10.10.1.2".parse::<std::net::IpAddr>() {
                canary_private_ips.push(fallback_ip);
            }
        }

        let wsh_handle = std::thread::spawn(move || {
            let Some(ip) = wsh_private_target else {
                return false;
            };
            let s443 = std::net::SocketAddr::new(ip, 443);
            if std::net::TcpStream::connect_timeout(&s443, timeout).is_ok() {
                return true;
            }
            let s22 = std::net::SocketAddr::new(ip, 22);
            std::net::TcpStream::connect_timeout(&s22, timeout).is_ok()
        });

        let canary_handle = std::thread::spawn(move || {
            for ip in canary_private_ips {
                let sa = std::net::SocketAddr::new(ip, 443);
                if std::net::TcpStream::connect_timeout(&sa, timeout).is_ok() {
                    return true;
                }
            }
            false
        });

        let wsh_reachable = wsh_handle.join().unwrap_or(false);
        let canary_reachable = canary_handle.join().unwrap_or(false);

        evaluate_trusted_network_signals(&wsh_ips, &expected_ip, wsh_reachable, canary_reachable)
    })
    .await
    .unwrap_or_else(|_| TrustedNetworkVerdict {
        state: TrustedNetworkState::Offline,
        is_trusted: false,
        wsh_resolved_ips: Vec::new(),
        matched_expected_wsh_ip: false,
        wsh_reachable: false,
        canary_reachable: false,
        reason: "Failed to execute trusted network probe".to_string(),
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseInfo {
    pub release_id: Option<String>,
    pub semver: Option<String>,
    pub image_tag: Option<String>,
    pub commit_sha: Option<String>,
    pub commit_short: Option<String>,
    pub commit_subject: Option<String>,
    pub branch: Option<String>,
    pub dirty: Option<bool>,
    pub deployed_at: Option<String>,
    pub deps_lock_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppHealthResponse {
    pub status: String,
    pub version: Option<String>,
    pub deployed_at: Option<String>,
    pub database: Option<String>,
    pub timestamp: Option<String>,
    pub release: Option<serde_json::Value>,
    pub metrics: Option<HashMap<String, serde_json::Value>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbedAppHealth {
    pub app_id: String,
    pub status: String, // "healthy" | "unhealthy" | "unreachable"
    pub latency_ms: u64,
    pub health: Option<AppHealthResponse>,
    pub raw_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplianceStatus {
    pub key: String,
    pub name: String,
    pub host: String,
    pub status: String, // "ONLINE" | "OFFLINE"
    pub http_code: Option<u16>,
    pub latency_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
}

fn classify_reqwest_probe_error(err: &reqwest::Error) -> String {
    let msg = err.to_string().to_ascii_lowercase();
    if err.is_timeout() || msg.contains("timed out") {
        "TCP/HTTP timeout".to_string()
    } else if msg.contains("dns") || msg.contains("failed to lookup") || msg.contains("no such host") {
        "DNS resolution failed".to_string()
    } else if msg.contains("connection refused") || msg.contains("actively refused") {
        "TCP connection refused".to_string()
    } else if msg.contains("tls") || msg.contains("ssl") || msg.contains("certificate") || msg.contains("handshake") {
        "TLS handshake failed".to_string()
    } else if err.is_connect() {
        "TCP connect error".to_string()
    } else {
        "Host unreachable".to_string()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostVitals {
    pub cpu_temp: Option<f32>,
    pub uptime_secs: Option<u64>,
    pub throttled: Option<String>,
    pub is_throttled: bool,
    pub temp_alert: bool,
}

/// Detects split-DNS network posture:
/// Resolves wsh.panoramadr.com to all candidate IPs (checking all IPv4 + IPv6 records so public
/// Cloudflare AAAA records never shadow a private split-DNS IPv4 A record).
/// RFC1918 (10.*, 172.16-31.*, 192.168.*) => LAN_DIRECT
/// Non-RFC1918 public IP => WAN_CLOUDFLARE
/// Resolve failed => OFFLINE
#[tauri::command]
pub async fn detect_network_posture(target_host: Option<String>) -> NetworkPosture {
    let host = target_host.unwrap_or_else(|| "wsh.panoramadr.com".to_string());
    tokio::task::spawn_blocking(move || {
        let socket_addr = format!("{}:443", host);
        match socket_addr.to_socket_addrs() {
            Ok(addrs) => {
                let ips: Vec<std::net::IpAddr> = addrs.map(|sa| sa.ip()).collect();
                classify_resolved_posture(&ips)
            }
            Err(_) => NetworkPosture::Offline,
        }
    })
    .await
    .unwrap_or(NetworkPosture::Offline)
}

/// Orders resolved socket addresses (private IPv4 -> private IPv6 -> public IPv4 -> public IPv6)
/// and suppresses public SSH (:22) targets whenever a private/loopback split-DNS address exists
/// so an unreachable LAN host never falls through to Cloudflare's public IPv6 proxy and trips Suricata.
pub fn select_probe_socket_addrs(
    mut addrs: Vec<std::net::SocketAddr>,
    target_port: u16,
) -> Vec<std::net::SocketAddr> {
    if target_port == 22 && addrs.iter().any(|sa| is_private_or_loopback_ip(&sa.ip())) {
        addrs.retain(|sa| is_private_or_loopback_ip(&sa.ip()));
    }
    addrs.sort_by_key(|sa| {
        let private = is_private_or_loopback_ip(&sa.ip());
        match (private, sa.is_ipv4()) {
            (true, true) => 0u8,
            (true, false) => 1u8,
            (false, true) => 2u8,
            (false, false) => 3u8,
        }
    });
    addrs
}

/// Probes whether a specific host and port (defaulting to wsh.panoramadr.com:22) is actively accepting TCP connections.
/// Used for reboot lifecycle monitoring and host recovery detection.
#[tauri::command]
pub async fn probe_host_tcp(
    host: Option<String>,
    port: Option<u16>,
    timeout_ms: Option<u64>,
) -> bool {
    let target_host = host.unwrap_or_else(|| "wsh.panoramadr.com".to_string());
    let target_port = port.unwrap_or(22);
    let ms = timeout_ms.unwrap_or(1500);

    tokio::task::spawn_blocking(move || {
        let addr_str = format!("{}:{}", target_host, target_port);
        match addr_str.to_socket_addrs() {
            Ok(addrs) => {
                let candidates = select_probe_socket_addrs(addrs.collect(), target_port);
                for addr in candidates {
                    if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(ms)).is_ok() {
                        return true;
                    }
                }
                false
            }
            Err(_) => false,
        }
    })
    .await
    .unwrap_or(false)
}

/// Parse a secret key from `<workspace_path>/.env.local.keys` (5-tier SSOT).
pub fn load_env_key_from_workspace(workspace_path: &str, key_name: &str) -> Option<String> {
    let trimmed_ws = workspace_path.trim();
    if trimmed_ws.is_empty() {
        return None;
    }
    let keys_path = std::path::Path::new(trimmed_ws).join(".env.local.keys");
    let raw = std::fs::read_to_string(keys_path).ok()?;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim() == key_name {
                let unquoted = v.trim().trim_matches('"').trim_matches('\'').to_string();
                if !unquoted.is_empty() {
                    return Some(unquoted);
                }
            }
        }
    }
    None
}

/// Extract URL pathname (e.g. "/api/health") for canonical request signing.
pub fn extract_url_pathname(url: &str) -> String {
    if let Some(scheme_idx) = url.find("://") {
        let after_scheme = &url[scheme_idx + 3..];
        if let Some(path_idx) = after_scheme.find('/') {
            let raw_path = &after_scheme[path_idx..];
            return raw_path.split('?').next().unwrap_or("/").to_string();
        }
        return "/".to_string();
    }
    url.split('?').next().unwrap_or("/").to_string()
}

/// Build time-bounded HMAC-SHA256 stealth headers expected by ParakithSite `functions/api/health.ts`.
pub fn build_parakith_stealth_headers(
    secret: &str,
    pathname: &str,
    ts_override: Option<i64>,
    nonce_override: Option<&str>,
) -> Vec<(String, String)> {
    let ts = ts_override
        .unwrap_or_else(|| chrono::Utc::now().timestamp())
        .to_string();
    let nonce = nonce_override
        .map(|n| n.to_string())
        .unwrap_or_else(|| crate::ipc_security::hex_encode(uuid::Uuid::new_v4().as_bytes()));
    let canonical = format!("{}.{}.GET.{}", ts, nonce, pathname);
    let mac = crate::ipc_security::hmac_sha256(secret.trim().as_bytes(), canonical.as_bytes());
    let sig = crate::ipc_security::hex_encode(&mac);
    vec![
        ("X-Parakith-Probe-Ts".to_string(), ts),
        ("X-Parakith-Probe-Nonce".to_string(), nonce),
        ("X-Parakith-Probe-Sig".to_string(), sig),
    ]
}

/// Probes an app's /api/health endpoint asynchronously with latency tracking using the shared pooled client.
/// Supports optional stealth HMAC-SHA256 authentication for public Cloudflare Pages edge apps.
#[tauri::command]
pub async fn probe_app_health(
    app_id: String,
    url: String,
    timeout_ms: Option<u64>,
    auth_mode: Option<String>,
    workspace_path: Option<String>,
) -> ProbedAppHealth {
    let use_stealth_hmac = auth_mode.as_deref() == Some("hmac-sha256-stealth");
    let client = if use_stealth_hmac {
        shared_github_client()
    } else {
        shared_lan_client()
    };

    let client = match client {
        Some(c) => c,
        None => {
            return ProbedAppHealth {
                app_id,
                status: "unreachable".into(),
                latency_ms: 0,
                health: None,
                raw_error: Some("Failed to initialize shared HTTP client".into()),
            };
        }
    };

    let req_timeout = Duration::from_millis(timeout_ms.unwrap_or(4000));
    let mut req = client.get(&url).timeout(req_timeout);

    if use_stealth_hmac {
        let secret = workspace_path
            .as_deref()
            .and_then(|ws| load_env_key_from_workspace(ws, "PARAKITH_PROBE_SECRET"))
            .or_else(|| {
                std::env::var("PARAKITH_PROBE_SECRET")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            });

        let Some(secret_val) = secret else {
            return ProbedAppHealth {
                app_id,
                status: "unhealthy".into(),
                latency_ms: 0,
                health: None,
                raw_error: Some(
                    "PARAKITH_PROBE_SECRET not found in .env.local.keys".to_string(),
                ),
            };
        };

        let pathname = extract_url_pathname(&url);
        for (header_name, header_val) in
            build_parakith_stealth_headers(&secret_val, &pathname, None, None)
        {
            req = req.header(&header_name, &header_val);
        }
    }

    let start = Instant::now();
    match req.send().await {
        Ok(resp) => {
            let latency_ms = start.elapsed().as_millis() as u64;
            if resp.status().is_success() {
                match resp.json::<AppHealthResponse>().await {
                    Ok(parsed) => ProbedAppHealth {
                        app_id,
                        status: if parsed.status == "healthy" { "healthy".into() } else { "unhealthy".into() },
                        latency_ms,
                        health: Some(parsed),
                        raw_error: None,
                    },
                    Err(e) => ProbedAppHealth {
                        app_id,
                        status: "unhealthy".into(),
                        latency_ms,
                        health: None,
                        raw_error: Some(format!("Invalid JSON response: {}", e)),
                    },
                }
            } else {
                ProbedAppHealth {
                    app_id,
                    status: "unhealthy".into(),
                    latency_ms,
                    health: None,
                    raw_error: Some(format!("HTTP {}", resp.status())),
                }
            }
        }
        Err(e) => ProbedAppHealth {
            app_id,
            status: "unreachable".into(),
            latency_ms: start.elapsed().as_millis() as u64,
            health: None,
            raw_error: Some(e.to_string()),
        },
    }
}

/// Probes home lab appliances (ui, protect, ha, genmon) using the shared pooled client
#[tauri::command]
pub async fn probe_appliances(
    appliances: Vec<(String, String, String)>, // (key, name, host)
    timeout_ms: Option<u64>,
) -> Vec<ApplianceStatus> {
    let client = match shared_appliance_client() {
        Some(c) => c.clone(),
        None => return Vec::new(),
    };
    let req_timeout = Duration::from_millis(timeout_ms.unwrap_or(2500));

    let mut handles = Vec::new();
    for (key, name, host) in appliances {
        let cl = client.clone();
        let handle = tokio::spawn(async move {
            let target_url = if host.starts_with("http://") || host.starts_with("https://") {
                host.clone()
            } else {
                format!("https://{}", host)
            };

            let start = Instant::now();
            match cl.get(&target_url).timeout(req_timeout).send().await {
                Ok(resp) => {
                    let code = resp.status().as_u16();
                    // 200, 301, 302, 401 are considered reachable/online
                    let is_online = resp.status().is_success()
                        || resp.status().is_redirection()
                        || code == 401;
                    ApplianceStatus {
                        key,
                        name,
                        host,
                        status: if is_online { "ONLINE".into() } else { "OFFLINE".into() },
                        http_code: Some(code),
                        latency_ms: start.elapsed().as_millis() as u64,
                        diagnostic: if is_online {
                            None
                        } else {
                            Some(format!("HTTP {}", code))
                        },
                    }
                }
                Err(e) => ApplianceStatus {
                    key,
                    name,
                    host,
                    status: "OFFLINE".into(),
                    http_code: None,
                    latency_ms: start.elapsed().as_millis() as u64,
                    diagnostic: Some(classify_reqwest_probe_error(&e)),
                },
            }
        });
        handles.push(handle);
    }

    let mut results = Vec::new();
    for h in handles {
        if let Ok(res) = h.await {
            results.push(res);
        }
    }
    results
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudflareTunnelVersionStatus {
    pub running_version: Option<String>,
    pub running_raw: Option<String>,
    pub latest_version: Option<String>,
    pub release_url: Option<String>,
    pub published_at: Option<String>,
    pub is_up_to_date: Option<bool>,
    pub update_available: bool,
    pub etag: Option<String>,
    pub checked_at_iso: String,
    pub checked_at_epoch: i64,
    pub source: String,
    pub error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GithubLatestReleaseResponse {
    tag_name: Option<String>,
    html_url: Option<String>,
    published_at: Option<String>,
}

struct TunnelVersionCacheState {
    status: Option<CloudflareTunnelVersionStatus>,
    last_checked: Option<Instant>,
}

fn cf_version_cache() -> &'static Mutex<TunnelVersionCacheState> {
    static CACHE: OnceLock<Mutex<TunnelVersionCacheState>> = OnceLock::new();
    CACHE.get_or_init(|| {
        Mutex::new(TunnelVersionCacheState {
            status: None,
            last_checked: None,
        })
    })
}

fn cf_fetch_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

/// Extracts a normalized numeric version string (e.g., `"2026.10.7"`) from
/// `"cloudflared version 2026.10.7 (built ...)"`, `"v2026.10.7"`, or `"2026.10.7"`.
pub fn extract_cloudflared_version(raw: &str) -> Option<String> {
    static VER_RE: OnceLock<Regex> = OnceLock::new();
    let re = VER_RE.get_or_init(|| {
        Regex::new(r"(?i)(?:version\s+|v)?(\d{4}\.\d+(?:\.\d+)+|\d+\.\d+\.\d+)")
            .expect("valid cloudflared version regex")
    });
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    re.captures(trimmed)
        .and_then(|caps| caps.get(1))
        .map(|m| m.as_str().to_string())
}

fn parse_version_segments(ver: &str) -> Option<Vec<u64>> {
    let cleaned = ver.trim().trim_start_matches(['v', 'V']);
    if cleaned.is_empty() {
        return None;
    }
    let mut parts = Vec::new();
    for seg in cleaned.split('.') {
        if seg.is_empty() || !seg.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        parts.push(seg.parse::<u64>().ok()?);
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts)
    }
}

/// Compares CalVer/SemVer version strings numerically (e.g. `2026.9.1` < `2026.10.7`).
/// Returns `true` strictly when `latest > running`.
pub fn is_latest_version_newer(running: &str, latest: &str) -> bool {
    let (Some(r_parts), Some(l_parts)) =
        (parse_version_segments(running), parse_version_segments(latest))
    else {
        return false;
    };
    let max_len = r_parts.len().max(l_parts.len());
    for i in 0..max_len {
        let r = *r_parts.get(i).unwrap_or(&0);
        let l = *l_parts.get(i).unwrap_or(&0);
        if l != r {
            return l > r;
        }
    }
    false
}

fn apply_running_version(
    mut status: CloudflareTunnelVersionStatus,
    running_raw_override: Option<String>,
) -> CloudflareTunnelVersionStatus {
    let chosen_raw = running_raw_override
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(get_cached_cloudflared_version_raw)
        .or_else(|| status.running_raw.clone());

    status.running_raw = chosen_raw.clone();
    status.running_version = chosen_raw
        .as_deref()
        .and_then(extract_cloudflared_version);

    if let (Some(ref running), Some(ref latest)) =
        (&status.running_version, &status.latest_version)
    {
        let newer = is_latest_version_newer(running, latest);
        status.update_available = newer;
        status.is_up_to_date = Some(!newer);
    } else {
        status.update_available = false;
        status.is_up_to_date = None;
    }

    status
}

fn load_cached_status_from_memory_or_db(
    sre_db: &Arc<Mutex<SreDatabase>>,
) -> (Option<CloudflareTunnelVersionStatus>, Option<Instant>) {
    {
        let guard = cf_version_cache()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.status.is_some() {
            return (guard.status.clone(), guard.last_checked);
        }
    }

    let db_raw = sre_db
        .lock()
        .ok()
        .and_then(|db| db.get_setting(CF_VERSION_SETTING_KEY).ok())
        .flatten();

    if let Some(raw_json) = db_raw {
        if let Ok(parsed) = serde_json::from_str::<CloudflareTunnelVersionStatus>(&raw_json) {
            let mut guard = cf_version_cache()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if guard.status.is_none() {
                guard.status = Some(parsed.clone());
            }
            return (guard.status.clone(), guard.last_checked);
        }
    }

    (None, None)
}

fn persist_tunnel_version_status(
    sre_db: &Arc<Mutex<SreDatabase>>,
    status: &CloudflareTunnelVersionStatus,
    mark_checked_now: bool,
) {
    {
        let mut guard = cf_version_cache()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.status = Some(status.clone());
        if mark_checked_now {
            guard.last_checked = Some(Instant::now());
        }
    }

    if let Ok(serialized) = serde_json::to_string(status) {
        if let Ok(db) = sre_db.lock() {
            let _ = db.set_setting(CF_VERSION_SETTING_KEY, &serialized);
        }
    }
}

/// Non-blocking read of the persisted/in-memory Cloudflare Tunnel version status with the
/// latest cached WSH `cloudflared` running version applied.
pub fn get_cached_tunnel_version_status(
    sre_db: &Arc<Mutex<SreDatabase>>,
) -> Option<CloudflareTunnelVersionStatus> {
    let (cached_opt, _) = load_cached_status_from_memory_or_db(sre_db);
    cached_opt.map(|s| apply_running_version(s, None))
}

/// Checks the latest upstream `cloudflared` GitHub release using `If-None-Match` ETag
/// validation and SQLite-persisted 55-minute cooldown caching. Never spawns an SSH session.
pub async fn check_cloudflare_tunnel_version_internal(
    running_version_raw: Option<String>,
    force: bool,
    sre_db: &Arc<Mutex<SreDatabase>>,
) -> CloudflareTunnelVersionStatus {
    let _fetch_guard = cf_fetch_lock().lock().await;
    let effective_running_raw = running_version_raw
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(get_cached_cloudflared_version_raw);

    let (cached_opt, last_checked_inst) = load_cached_status_from_memory_or_db(sre_db);
    let now = chrono::Utc::now();
    let now_epoch = now.timestamp();
    let now_iso = now.to_rfc3339();

    if !force {
        if let Some(ref cached) = cached_opt {
            let within_monotonic = last_checked_inst
                .map(|inst| inst.elapsed() < Duration::from_secs(CF_VERSION_COOLDOWN_SECS))
                .unwrap_or(false);
            let within_wall = cached.checked_at_epoch > 0
                && now_epoch >= cached.checked_at_epoch
                && ((now_epoch - cached.checked_at_epoch) as u64) < CF_VERSION_COOLDOWN_SECS;

            if cached.latest_version.is_some() && (within_monotonic || within_wall) {
                let mut refreshed = apply_running_version(cached.clone(), effective_running_raw);
                refreshed.source = "cache".to_string();
                refreshed.error = None;
                // Keep persisted running version synced if a newer SSH snapshot provided one
                if refreshed.running_raw != cached.running_raw {
                    persist_tunnel_version_status(sre_db, &refreshed, false);
                }
                return refreshed;
            }
        }
    }

    let client = match shared_github_client() {
        Some(c) => c,
        None => {
            if let Some(cached) = cached_opt {
                let mut stale = apply_running_version(cached, effective_running_raw);
                stale.source = "stale_cache".to_string();
                stale.error = Some("Failed to initialize GitHub HTTP client".to_string());
                return stale;
            }
            return apply_running_version(
                CloudflareTunnelVersionStatus {
                    running_version: None,
                    running_raw: effective_running_raw.clone(),
                    latest_version: None,
                    release_url: None,
                    published_at: None,
                    is_up_to_date: None,
                    update_available: false,
                    etag: None,
                    checked_at_iso: now_iso,
                    checked_at_epoch: now_epoch,
                    source: "unavailable".to_string(),
                    error: Some("Failed to initialize GitHub HTTP client".to_string()),
                },
                effective_running_raw,
            );
        }
    };

    let mut req = client
        .get(GITHUB_CLOUDFLARED_LATEST_API)
        .header(reqwest::header::ACCEPT, "application/vnd.github+json");

    if let Some(ref cached) = cached_opt {
        if cached.latest_version.is_some() {
            if let Some(ref etag) = cached.etag {
                req = req.header(reqwest::header::IF_NONE_MATCH, etag.as_str());
            }
        }
    }

    match req.send().await {
        Ok(resp) => {
            if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
                if let Some(cached) = cached_opt {
                    let mut validated = apply_running_version(cached, effective_running_raw);
                    validated.checked_at_iso = now_iso;
                    validated.checked_at_epoch = now_epoch;
                    validated.source = "github_304".to_string();
                    validated.error = None;
                    persist_tunnel_version_status(sre_db, &validated, true);
                    return validated;
                }
            }

            if resp.status().is_success() {
                let next_etag = resp
                    .headers()
                    .get(reqwest::header::ETAG)
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string())
                    .or_else(|| cached_opt.as_ref().and_then(|c| c.etag.clone()));

                match resp.json::<GithubLatestReleaseResponse>().await {
                    Ok(payload) => {
                        let latest_extracted = payload
                            .tag_name
                            .as_deref()
                            .and_then(extract_cloudflared_version)
                            .or_else(|| {
                                payload
                                    .tag_name
                                    .as_deref()
                                    .map(|s| s.trim().trim_start_matches(['v', 'V']).to_string())
                                    .filter(|s| !s.is_empty())
                            });

                        let fresh = apply_running_version(
                            CloudflareTunnelVersionStatus {
                                running_version: None,
                                running_raw: effective_running_raw.clone(),
                                latest_version: latest_extracted,
                                release_url: payload.html_url,
                                published_at: payload.published_at,
                                is_up_to_date: None,
                                update_available: false,
                                etag: next_etag,
                                checked_at_iso: now_iso,
                                checked_at_epoch: now_epoch,
                                source: "github".to_string(),
                                error: None,
                            },
                            effective_running_raw,
                        );
                        persist_tunnel_version_status(sre_db, &fresh, true);

                        if fresh.update_available {
                            if let (Some(ref r), Some(ref l)) =
                                (&fresh.running_version, &fresh.latest_version)
                            {
                                if let Ok(db) = sre_db.lock() {
                                    let _ = db.log_action(
                                        "SYSTEM",
                                        "WARN",
                                        &format!(
                                            "Cloudflare Tunnel update available: running v{} < latest v{}",
                                            r, l
                                        ),
                                        fresh.release_url.as_deref(),
                                    );
                                }
                            }
                        }

                        return fresh;
                    }
                    Err(e) => {
                        let err_msg = format!("Invalid GitHub release JSON: {}", e);
                        if let Some(cached) = cached_opt {
                            let mut stale = apply_running_version(cached, effective_running_raw);
                            stale.source = "stale_cache".to_string();
                            stale.error = Some(err_msg);
                            return stale;
                        }
                        return apply_running_version(
                            CloudflareTunnelVersionStatus {
                                running_version: None,
                                running_raw: effective_running_raw.clone(),
                                latest_version: None,
                                release_url: None,
                                published_at: None,
                                is_up_to_date: None,
                                update_available: false,
                                etag: None,
                                checked_at_iso: now_iso,
                                checked_at_epoch: now_epoch,
                                source: "unavailable".to_string(),
                                error: Some(err_msg),
                            },
                            effective_running_raw,
                        );
                    }
                }
            } else {
                let err_msg = format!("GitHub API HTTP {}", resp.status());
                if let Some(cached) = cached_opt {
                    let mut stale = apply_running_version(cached, effective_running_raw);
                    stale.source = "stale_cache".to_string();
                    stale.error = Some(err_msg);
                    return stale;
                }
                return apply_running_version(
                    CloudflareTunnelVersionStatus {
                        running_version: None,
                        running_raw: effective_running_raw.clone(),
                        latest_version: None,
                        release_url: None,
                        published_at: None,
                        is_up_to_date: None,
                        update_available: false,
                        etag: None,
                        checked_at_iso: now_iso,
                        checked_at_epoch: now_epoch,
                        source: "unavailable".to_string(),
                        error: Some(err_msg),
                    },
                    effective_running_raw,
                );
            }
        }
        Err(e) => {
            let err_msg = format!("GitHub API request failed: {}", e);
            if let Some(cached) = cached_opt {
                let mut stale = apply_running_version(cached, effective_running_raw);
                stale.source = "stale_cache".to_string();
                stale.error = Some(err_msg);
                return stale;
            }
            apply_running_version(
                CloudflareTunnelVersionStatus {
                    running_version: None,
                    running_raw: effective_running_raw.clone(),
                    latest_version: None,
                    release_url: None,
                    published_at: None,
                    is_up_to_date: None,
                    update_available: false,
                    etag: None,
                    checked_at_iso: now_iso,
                    checked_at_epoch: now_epoch,
                    source: "unavailable".to_string(),
                    error: Some(err_msg),
                },
                effective_running_raw,
            )
        }
    }
}

#[tauri::command]
pub async fn check_cloudflare_tunnel_version(
    running_version_raw: Option<String>,
    force: Option<bool>,
    state: tauri::State<'_, Arc<Mutex<SreDatabase>>>,
) -> Result<CloudflareTunnelVersionStatus, String> {
    Ok(check_cloudflare_tunnel_version_internal(
        running_version_raw,
        force.unwrap_or(false),
        state.inner(),
    )
    .await)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_cloudflared_calver_and_semver_strings() {
        assert_eq!(
            extract_cloudflared_version("cloudflared version 2026.10.7 (built 2026-10-15-1234 UTC)"),
            Some("2026.10.7".to_string())
        );
        assert_eq!(
            extract_cloudflared_version("v2026.11.0"),
            Some("2026.11.0".to_string())
        );
        assert_eq!(
            extract_cloudflared_version("2026.9.1"),
            Some("2026.9.1".to_string())
        );
        assert_eq!(extract_cloudflared_version("cloudflared daemon"), None);
        assert_eq!(extract_cloudflared_version(""), None);
    }

    #[test]
    fn compares_calver_segments_numerically() {
        assert!(is_latest_version_newer("2026.9.1", "2026.10.7"));
        assert!(!is_latest_version_newer("2026.10.7", "2026.10.7"));
        assert!(!is_latest_version_newer("2026.10.8", "2026.10.7"));
        assert!(is_latest_version_newer("2026.10.7", "2026.11.0"));
        assert!(is_latest_version_newer("2026.10", "2026.10.1"));
        assert!(is_latest_version_newer("v2026.9.12", "v2026.10.0"));
    }

    #[test]
    fn recomputes_update_available_when_running_version_changes() {
        let base = CloudflareTunnelVersionStatus {
            running_version: Some("2026.9.1".to_string()),
            running_raw: Some("cloudflared version 2026.9.1".to_string()),
            latest_version: Some("2026.10.7".to_string()),
            release_url: Some("https://github.com/cloudflare/cloudflared/releases/tag/2026.10.7".to_string()),
            published_at: None,
            is_up_to_date: Some(false),
            update_available: true,
            etag: Some("W/\"abc\"".to_string()),
            checked_at_iso: "2026-11-13T10:00:00Z".to_string(),
            checked_at_epoch: 1794564000,
            source: "cache".to_string(),
            error: None,
        };

        let upgraded = apply_running_version(
            base.clone(),
            Some("cloudflared version 2026.10.7 (built 2026-10-15 UTC)".to_string()),
        );
        assert_eq!(upgraded.running_version.as_deref(), Some("2026.10.7"));
        assert_eq!(upgraded.is_up_to_date, Some(true));
        assert!(!upgraded.update_available);

        let unknown_latest = CloudflareTunnelVersionStatus {
            latest_version: None,
            ..base
        };
        let evaluated = apply_running_version(unknown_latest, None);
        assert_eq!(evaluated.is_up_to_date, None);
        assert!(!evaluated.update_available);
    }

    #[test]
    fn computes_deterministic_stealth_hmac_probe_headers() {
        let secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let headers = build_parakith_stealth_headers(
            secret,
            "/api/health",
            Some(1794690000),
            Some("abcdef1234567890abcdef1234567890"),
        );
        assert_eq!(headers.len(), 3);
        assert_eq!(headers[0].0, "X-Parakith-Probe-Ts");
        assert_eq!(headers[0].1, "1794690000");
        assert_eq!(headers[1].0, "X-Parakith-Probe-Nonce");
        assert_eq!(headers[2].0, "X-Parakith-Probe-Sig");
        assert_eq!(headers[2].1.len(), 64);

        // Must change signature when path or timestamp changes
        let altered = build_parakith_stealth_headers(
            secret,
            "/api/other",
            Some(1794690000),
            Some("abcdef1234567890abcdef1234567890"),
        );
        assert_ne!(headers[2].1, altered[2].1);

        assert_eq!(
            extract_url_pathname("https://www.parakith.com/api/health?x=1"),
            "/api/health"
        );
    }

    #[test]
    fn posture_prefers_private_split_dns_even_when_public_ipv6_precedes() {
        let cf_v6: std::net::IpAddr = "2606:4700:3030::ac43:b912".parse().unwrap();
        let wsh_v4: std::net::IpAddr = "172.25.25.5".parse().unwrap();
        let cf_v4: std::net::IpAddr = "104.21.76.18".parse().unwrap();

        assert_eq!(
            classify_resolved_posture(&[cf_v6, wsh_v4]),
            NetworkPosture::LanDirect
        );
        assert_eq!(
            classify_resolved_posture(&[cf_v6, cf_v4]),
            NetworkPosture::WanCloudflare
        );
        assert_eq!(classify_resolved_posture(&[]), NetworkPosture::Offline);
    }

    #[test]
    fn probe_socket_addrs_filters_public_ssh_when_private_split_dns_exists() {
        let cf_v6_1: std::net::IpAddr = "2606:4700:3030::ac43:b912".parse().unwrap();
        let cf_v6_2: std::net::IpAddr = "2606:4700:3036::6815:4c12".parse().unwrap();
        let cf_v4: std::net::IpAddr = "104.21.76.18".parse().unwrap();
        let wsh_v4: std::net::IpAddr = "172.25.25.5".parse().unwrap();

        let ssh_addrs = vec![
            std::net::SocketAddr::new(cf_v6_1, 22),
            std::net::SocketAddr::new(cf_v6_2, 22),
            std::net::SocketAddr::new(wsh_v4, 22),
        ];
        assert_eq!(
            select_probe_socket_addrs(ssh_addrs, 22),
            vec![std::net::SocketAddr::new(wsh_v4, 22)]
        );

        let https_addrs = vec![
            std::net::SocketAddr::new(cf_v6_1, 443),
            std::net::SocketAddr::new(wsh_v4, 443),
        ];
        assert_eq!(
            select_probe_socket_addrs(https_addrs, 443),
            vec![
                std::net::SocketAddr::new(wsh_v4, 443),
                std::net::SocketAddr::new(cf_v6_1, 443),
            ]
        );

        let public_only_ssh = vec![
            std::net::SocketAddr::new(cf_v6_1, 22),
            std::net::SocketAddr::new(cf_v4, 22),
        ];
        assert_eq!(
            select_probe_socket_addrs(public_only_ssh, 22),
            vec![
                std::net::SocketAddr::new(cf_v4, 22),
                std::net::SocketAddr::new(cf_v6_1, 22),
            ]
        );
    }

    #[test]
    fn trusted_network_gate_distinguishes_roaming_from_real_wsh_outage() {
        let cf_v6: std::net::IpAddr = "2606:4700:3030::ac43:b912".parse().unwrap();
        let cf_v4: std::net::IpAddr = "104.21.76.18".parse().unwrap();
        let wsh_v4: std::net::IpAddr = "172.25.25.5".parse().unwrap();
        let hotel_captive: std::net::IpAddr = "192.168.1.1".parse().unwrap();

        // 1. Normal Home LAN / VPN
        let v_home = evaluate_trusted_network_signals(&[cf_v6, wsh_v4], "172.25.25.5", true, true);
        assert!(v_home.is_trusted);
        assert_eq!(v_home.state, TrustedNetworkState::TrustedHomeOrVpn);

        // 2. Real Raspberry Pi crash at home / VPN (WSH down, UniFi Canary UP -> MUST stay trusted & alert!)
        let v_pi_down =
            evaluate_trusted_network_signals(&[cf_v6, wsh_v4], "172.25.25.5", false, true);
        assert!(v_pi_down.is_trusted);
        assert_eq!(v_pi_down.state, TrustedNetworkState::TrustedHomeOrVpn);

        // 3. Coffee shop / away without VPN (Cloudflare public IP)
        let v_away = evaluate_trusted_network_signals(&[cf_v6, cf_v4], "172.25.25.5", false, false);
        assert!(!v_away.is_trusted);
        assert_eq!(v_away.state, TrustedNetworkState::RoamingUntrusted);

        // 4. Hotel captive portal hijacking DNS to 192.168.1.1 (does NOT match 172.25.25.5)
        let v_hotel = evaluate_trusted_network_signals(&[hotel_captive], "172.25.25.5", false, false);
        assert!(!v_hotel.is_trusted);
        assert_eq!(v_hotel.state, TrustedNetworkState::RoamingUntrusted);

        // 5. Laptop woke from sleep away from home with stale split-DNS cache (neither WSH nor Canary responds)
        let v_stale =
            evaluate_trusted_network_signals(&[wsh_v4], "172.25.25.5", false, false);
        assert!(!v_stale.is_trusted);
        assert_eq!(v_stale.state, TrustedNetworkState::RoamingDisconnected);

        // 6. Airplane mode / offline
        let v_offline = evaluate_trusted_network_signals(&[], "172.25.25.5", false, false);
        assert!(!v_offline.is_trusted);
        assert_eq!(v_offline.state, TrustedNetworkState::Offline);
    }
}
