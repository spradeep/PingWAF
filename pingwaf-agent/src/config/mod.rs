use serde::{Deserialize, Serialize};

/// Configuration for the PingWAF agent.
///
/// Controls how the agent connects to the control plane server, caches rules
/// locally, and ships logs/metrics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    /// gRPC server URL (e.g., "https://localhost:9090" — TLS is the
    /// control plane's default; "http://" only for explicitly degraded
    /// deployments)
    pub server_url: String,
    /// Optional PEM file with the CA (or chain) that signed the control
    /// plane's certificate; defaults to the bundled webpki roots.
    #[serde(default)]
    pub server_ca_cert: Option<String>,
    /// Inline PEM with the CA (or chain) to trust, injected in all-in-one
    /// mode where the self-signed control-plane certificate lives in the
    /// database and no file exists. Takes precedence over `server_ca_cert`.
    #[serde(default)]
    pub server_ca_pem: Option<String>,
    /// Name used for TLS SNI and certificate verification instead of the
    /// host in `server_url`.
    ///
    /// Needed when the control plane's certificate carries no SAN for the
    /// name the agent dials (a self-signed certificate generated for
    /// `localhost`/the container hostname, reached through a public
    /// hostname). One of the certificate's SANs must be supplied; the chain
    /// and the name are still verified — this never disables verification.
    #[serde(default)]
    pub server_tls_name: Option<String>,
    /// API key for authentication with control plane
    pub api_key: String,
    /// Unique identifier for this agent (auto-generated if empty)
    pub agent_id: String,
    /// Heartbeat interval in seconds
    #[serde(default = "default_heartbeat_interval")]
    pub heartbeat_interval_secs: u64,
    /// Local cache directory for rules (persist across restarts)
    #[serde(default = "default_cache_dir")]
    pub cache_dir: String,
    /// Maximum log batch size before flush
    #[serde(default = "default_log_batch_size")]
    pub log_batch_size: usize,
    /// Total outstanding records, including ingress and the retained batch.
    #[serde(default = "default_log_buffer_max_entries")]
    pub log_buffer_max_entries: usize,
    /// Conservative budget for owned and serialized payloads (bytes).
    #[serde(default = "default_log_buffer_max_bytes")]
    pub log_buffer_max_bytes: usize,
    /// Percent of entries, bytes, body and ingress capacity reserved for security.
    #[serde(default = "default_log_security_reserve_percent")]
    pub log_security_reserve_percent: usize,
    /// Maximum time to buffer logs before flush (seconds)
    #[serde(default = "default_log_flush_interval")]
    pub log_flush_interval_secs: u64,
    /// Maximum request body size to log (bytes), 0 = no body logging
    #[serde(default = "default_max_body_log_size")]
    pub max_body_log_size: usize,
    /// Install the control plane's build automatically when the versions
    /// differ. Off by default: the swap restarts the process.
    #[serde(default)]
    pub auto_upgrade: bool,
    /// REST base URL of the control plane (`https://host:9080`), used only by
    /// the self-upgrade endpoints. Auto-upgrade stays disabled without it —
    /// the gRPC URL is not enough to derive it safely.
    #[serde(default)]
    pub upgrade_url: Option<String>,
    /// Initial reconnection delay in milliseconds
    #[serde(default = "default_reconnect_initial_delay")]
    pub reconnect_initial_delay_ms: u64,
    /// Maximum reconnection delay in milliseconds
    #[serde(default = "default_reconnect_max_delay")]
    pub reconnect_max_delay_ms: u64,
    /// Fallback traffic policy while the control plane is unreachable and a
    /// host has no synced rules. The per-site failover policies and the
    /// control-plane-wide default (synced into the rule cache) take
    /// precedence; this local setting only applies in standalone mode or
    /// before the first sync completes. `true` (the default) keeps
    /// proxying through the base engine; `false` answers 503 for such
    /// hosts.
    #[serde(default = "default_fail_open")]
    pub fail_open: bool,
    /// Host probe sampling interval in seconds
    #[serde(default = "default_probe_interval")]
    pub probe_interval_secs: u64,
    /// Filesystem to report disk usage for ("/" by default)
    #[serde(default = "default_probe_disk_path")]
    pub probe_disk_path: String,
    /// Interval for shipping edge metrics to the control plane (seconds);
    /// 0 disables metric shipping
    #[serde(default = "default_metrics_ship_interval")]
    pub metrics_ship_interval_secs: u64,
    /// Address the tunnel listener binds, e.g. `0.0.0.0:9443`. Empty or absent
    /// disables the listener: an edge only accepts tunnel connectors when an
    /// operator explicitly turned it on.
    #[serde(default)]
    pub tunnel_addr: Option<String>,
}

fn default_heartbeat_interval() -> u64 {
    30
}
fn default_cache_dir() -> String {
    "/var/lib/pingwaf/cache".to_string()
}
fn default_log_batch_size() -> usize {
    100
}
fn default_log_buffer_max_entries() -> usize {
    2048
}
fn default_log_buffer_max_bytes() -> usize {
    32 * 1024 * 1024
}
fn default_log_security_reserve_percent() -> usize {
    25
}
fn default_log_flush_interval() -> u64 {
    5
}
fn default_max_body_log_size() -> usize {
    8192
}
fn default_reconnect_initial_delay() -> u64 {
    1000
}
fn default_reconnect_max_delay() -> u64 {
    60000
}
fn default_fail_open() -> bool {
    true
}
fn default_probe_interval() -> u64 {
    crate::probe::DEFAULT_INTERVAL_SECS
}
fn default_probe_disk_path() -> String {
    "/".to_string()
}
fn default_metrics_ship_interval() -> u64 {
    30
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            server_url: "https://localhost:9090".to_string(),
            server_ca_cert: None,
            server_ca_pem: None,
            server_tls_name: None,
            api_key: String::new(),
            agent_id: String::new(),
            heartbeat_interval_secs: default_heartbeat_interval(),
            cache_dir: default_cache_dir(),
            log_batch_size: default_log_batch_size(),
            log_buffer_max_entries: default_log_buffer_max_entries(),
            log_buffer_max_bytes: default_log_buffer_max_bytes(),
            log_security_reserve_percent: default_log_security_reserve_percent(),
            log_flush_interval_secs: default_log_flush_interval(),
            max_body_log_size: default_max_body_log_size(),
            auto_upgrade: false,
            upgrade_url: None,
            reconnect_initial_delay_ms: default_reconnect_initial_delay(),
            reconnect_max_delay_ms: default_reconnect_max_delay(),
            fail_open: default_fail_open(),
            probe_interval_secs: default_probe_interval(),
            probe_disk_path: default_probe_disk_path(),
            metrics_ship_interval_secs: default_metrics_ship_interval(),
            tunnel_addr: None,
        }
    }
}

impl AgentConfig {
    /// Returns the agent_id, generating a UUID if one is not configured.
    pub fn resolved_agent_id(&self) -> String {
        if self.agent_id.is_empty() {
            uuid::Uuid::new_v4().to_string()
        } else {
            self.agent_id.clone()
        }
    }
}
