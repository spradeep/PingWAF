// Copyright 2024-2025 Tree xie.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! PingWAF mode startup logic.
//!
//! Handles the three operating modes: Server (control plane only),
//! Agent (data plane only), and AllInOne (both in a single process).

use std::collections::{BTreeMap, HashMap};
use std::net::ToSocketAddrs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pingap_cache::new_storage_clear_service;

use crate::certificates::{new_certificate_provider, try_update_certificates};
use crate::cli::AgentOpts;
#[cfg(not(feature = "edge"))]
use crate::cli::{
    AllInOneOpts, CommonOpts, PingWafCli, PingWafCommand, ServerOpts,
};
use crate::config_manager::try_init_memory_config_manager;
use crate::locations::{new_location_provider, try_init_locations};
use crate::plugin::{new_plugin_provider, try_init_plugins};
use crate::server_locations::{
    new_server_locations_provider, try_init_server_locations,
};
use crate::upstreams::{new_upstream_provider, try_init_upstreams};
use pingap_acme::new_lets_encrypt_service;
use pingap_config::{
    BasicConf, CertificateConf, LocationConf, PingapConfig, PingapTomlConfig,
    PluginConf, ServerConf as PingapServerConf, ServerHeader, UpstreamConf,
    normalize_dns_provider,
};
use pingap_core::{BackgroundTaskService, ForwardedHeadersMode};
use pingap_proxy::{
    AppContext, Server as ProxyServer, ServerConf, parse_from_conf,
};
use pingap_upstream::new_upstream_health_check_task;
use pingora::server;
use pingora::server::configuration::Opt;
use pingora::services::background::background_service;
use pingwaf_agent::cache::{
    CachedRules, CustomErrorPage, HealthCheckConfig, OidcConfig,
    ResponseReplaceConfig, RuleCache, ServerHeaderPolicy, SslConfig,
};
use pingwaf_agent::config::AgentConfig;
#[cfg(not(feature = "edge"))]
use pingwaf_server::ServerConfig;
use tracing::{debug, error, info, warn};

/// Stable tracing target for the shared startup and data-plane logs.
///
/// Without an explicit target, tracing uses the module path: the full binary
/// reports `pingwaf::pingwaf`, while the agent-only binary (whose crate is
/// `pingwaf_agent`) would report `pingwaf_agent::pingwaf`. That breaks log
/// filters, alerts and dashboards keyed on `pingwaf::`, so both builds use the
/// full binary's target.
const LOG_TARGET: &str = "pingwaf::pingwaf";

/// The operating mode for PingWAF.
pub enum RunMode {
    /// Control plane only: REST API + gRPC server + PostgreSQL
    #[cfg(not(feature = "edge"))]
    Server(Box<ServerConfig>),
    /// Data plane only: connects to a remote control plane
    Agent(Box<AgentConfig>),
    /// Both control plane and data plane in a single process
    #[cfg(not(feature = "edge"))]
    AllInOne(Box<ServerConfig>, Box<AgentConfig>),
}

/// Convert CLI server options into a `ServerConfig`.
#[cfg(not(feature = "edge"))]
fn server_config_from_opts(opts: &ServerOpts) -> ServerConfig {
    let mut config = ServerConfig::from_env();
    // CLI flags override environment
    config.db_url = opts.common.db_url.clone();
    config.http_addr = opts.common.admin_addr.clone();
    config.grpc_addr = opts.common.grpc_addr.clone();
    config.grpc_tls_cert = opts.common.grpc_tls_cert.clone();
    config.grpc_tls_key = opts.common.grpc_tls_key.clone();
    config.grpc_tls_mode = opts.common.grpc_tls_mode;
    config.jwt_secret = opts.jwt_secret.clone();
    config.default_admin_email = opts.admin_email.clone();
    config.default_admin_password = opts.admin_password.clone();
    config.serve_frontend = opts.serve_frontend;
    apply_tls_opts(&mut config, &opts.common);
    config
}

/// Convert CLI all-in-one options into a `ServerConfig`.
#[cfg(not(feature = "edge"))]
fn server_config_from_all_in_one(opts: &AllInOneOpts) -> ServerConfig {
    let mut config = ServerConfig::from_env();
    config.db_url = opts.common.db_url.clone();
    config.http_addr = opts.common.admin_addr.clone();
    config.grpc_addr = opts.common.grpc_addr.clone();
    config.grpc_tls_cert = opts.common.grpc_tls_cert.clone();
    config.grpc_tls_key = opts.common.grpc_tls_key.clone();
    config.grpc_tls_mode = opts.common.grpc_tls_mode;
    config.jwt_secret = opts.jwt_secret.clone();
    config.default_admin_email = opts.admin_email.clone();
    config.default_admin_password = opts.admin_password.clone();
    config.serve_frontend = opts.serve_frontend;
    apply_tls_opts(&mut config, &opts.common);
    // The embedded data plane mirrors its ACME state (issued PEMs and
    // challenge tokens) into this file. The control plane syncs the PEMs into
    // site_certificates so every agent can serve them; without this an edge
    // agent that never received the PEM keeps issuing HTTP-01 orders it
    // cannot answer. `PINGWAF_ACME_STATE` can point elsewhere.
    if config.acme_state_path.is_none() {
        config.acme_state_path = Some(
            std::path::Path::new(&opts.cache_dir)
                .join("acme_state.toml")
                .to_string_lossy()
                .into_owned(),
        );
    }
    config
}

/// Layers the shared TLS options onto a server config.
///
/// The SAN list is only replaced when the operator actually spelled one out,
/// so the built-in defaults survive an invocation without `--tls-sans`.
#[cfg(not(feature = "edge"))]
fn apply_tls_opts(config: &mut ServerConfig, opts: &CommonOpts) {
    config.tls_enabled = opts.tls_enabled;
    if !opts.tls_sans.is_empty() {
        config.tls_sans = opts.tls_sans.clone();
    }
    config.public_host = opts.public_host.clone();
}

/// Convert CLI agent options into an `AgentConfig`.
pub(crate) fn agent_config_from_opts(opts: &AgentOpts) -> AgentConfig {
    AgentConfig {
        server_url: opts.server_url.clone(),
        api_key: opts.api_key.clone(),
        agent_id: String::new(),
        server_ca_cert: opts.server_ca_cert.clone(),
        server_ca_pem: None,
        server_tls_name: opts.server_tls_name.clone(),
        heartbeat_interval_secs: opts.heartbeat_interval_secs,
        cache_dir: opts.cache_dir.clone(),
        log_batch_size: opts.log_batch_size,
        log_buffer_max_entries: opts.log_buffer_max_entries,
        log_buffer_max_bytes: opts.log_buffer_max_bytes,
        log_security_reserve_percent: opts.log_security_reserve_percent,
        log_flush_interval_secs: opts.log_flush_interval_secs,
        max_body_log_size: opts.max_body_log_size,
        reconnect_initial_delay_ms: 1000,
        reconnect_max_delay_ms: 60000,
        fail_open: opts.fail_open,
        probe_interval_secs: pingwaf_agent::probe::DEFAULT_INTERVAL_SECS,
        probe_disk_path: "/".to_string(),
        metrics_ship_interval_secs: opts.metrics_ship_interval_secs,
        auto_upgrade: opts.auto_upgrade,
        upgrade_url: opts.upgrade_url.clone(),
        tunnel_addr: non_empty_opt(&opts.tunnel_addr),
    }
}

/// `Some(trimmed)` for a non-empty value.
fn non_empty_opt(value: &str) -> Option<String> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

/// Convert CLI all-in-one options into an `AgentConfig`.
///
/// In all-in-one mode the agent connects to the local server via loopback.
/// TLS is the default: the URL switches to `https://` and the CA is resolved
/// at boot (an explicitly configured certificate file is trusted directly;
/// otherwise `run` injects the self-signed control-plane certificate as
/// inline PEM once the database is reachable).
#[cfg(not(feature = "edge"))]
fn agent_config_from_all_in_one(opts: &AllInOneOpts) -> AgentConfig {
    // Derive the loopback gRPC URL from the configured gRPC address
    let port = extract_port(&opts.common.grpc_addr);
    let (server_url, server_ca_cert) =
        match (&opts.common.grpc_tls_cert, &opts.common.grpc_tls_key) {
            (Some(cert), Some(_)) => {
                (format!("https://127.0.0.1:{port}"), Some(cert.clone()))
            },
            _ => match opts.common.grpc_tls_mode {
                pingwaf_server::config::GrpcTlsMode::Off => {
                    (format!("http://127.0.0.1:{port}"), None)
                },
                pingwaf_server::config::GrpcTlsMode::Tls => {
                    (format!("https://127.0.0.1:{port}"), None)
                },
            },
        };
    AgentConfig {
        server_url,
        api_key: opts.api_key.clone(),
        agent_id: String::new(),
        server_ca_cert,
        server_ca_pem: None,
        // The embedded agent dials loopback, which the generated certificate
        // always covers.
        server_tls_name: None,
        tunnel_addr: non_empty_opt(&opts.tunnel_addr),
        heartbeat_interval_secs: opts.heartbeat_interval_secs,
        cache_dir: opts.cache_dir.clone(),
        log_batch_size: opts.log_batch_size,
        log_buffer_max_entries: opts.log_buffer_max_entries,
        log_buffer_max_bytes: opts.log_buffer_max_bytes,
        log_security_reserve_percent: opts.log_security_reserve_percent,
        log_flush_interval_secs: opts.log_flush_interval_secs,
        max_body_log_size: opts.max_body_log_size,
        reconnect_initial_delay_ms: 1000,
        reconnect_max_delay_ms: 60000,
        fail_open: opts.fail_open,
        probe_interval_secs: pingwaf_agent::probe::DEFAULT_INTERVAL_SECS,
        probe_disk_path: "/".to_string(),
        metrics_ship_interval_secs: opts.metrics_ship_interval_secs,
        // Never: the embedded agent shares the control plane's process, so an
        // "upgrade" here would replace and restart the control plane itself.
        auto_upgrade: false,
        upgrade_url: None,
    }
}

/// Extract port from an address string like "0.0.0.0:9090" or "[::]:9090".
fn extract_port(addr: &str) -> &str {
    addr.rsplit(':').next().unwrap_or("9090")
}

/// Whether this host can bind the IPv6 wildcard at all.
///
/// Probed once: a host with IPv6 disabled (`ipv6.disable=1`) or built without
/// AF_INET6 refuses `bind("[::]:0")`, and the data plane must not fail to
/// start there just because the default changed.
fn ipv6_wildcard_bindable() -> bool {
    static BINDABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *BINDABLE.get_or_init(|| std::net::TcpListener::bind("[::]:0").is_ok())
}

/// Publishes the listen address for a public data-plane port.
///
/// The default is the IPv6 wildcard `[::]`. The generated server config sets
/// `ipv6_only = false` on it, so a single socket serves IPv4 and IPv6 alike —
/// IPv4 peers simply arrive as `::ffff:a.b.c.d`, which the client-IP resolver
/// canonicalises back to `a.b.c.d`. Hosts that cannot bind IPv6 fall back to
/// the IPv4 wildcard instead of failing to start.
///
/// Overrides, in order: `env_key`, then `legacy_key` (the `PINGWAF_ANALYSIS_*`
/// spelling the dhat analysis harness still sets), then the default.
pub(crate) fn public_listen_addr(
    env_key: &str,
    legacy_key: &str,
    port: u16,
) -> String {
    for key in [env_key, legacy_key] {
        if let Ok(value) = std::env::var(key) {
            let value = value.trim();
            if !value.is_empty() {
                return value.to_string();
            }
        }
    }
    if ipv6_wildcard_bindable() {
        format!("[::]:{port}")
    } else {
        format!("0.0.0.0:{port}")
    }
}

/// True when every address in a comma-separated listen list is IPv6.
///
/// `IPV6_V6ONLY` only applies to an AF_INET6 socket, so a list mixing
/// families must not carry it (`pingap-config` rejects that combination).
pub(crate) fn all_addrs_ipv6(addr: &str) -> bool {
    let mut seen = false;
    for item in addr.split(',').map(str::trim).filter(|a| !a.is_empty()) {
        seen = true;
        let mut resolved = match item.to_socket_addrs() {
            Ok(resolved) => resolved,
            // Unresolvable input is left to the config validator; do not add
            // an option that would only confuse its error message.
            Err(_) => return false,
        };
        // pingora binds the *first* resolved address, so that is the one whose
        // family decides whether `IPV6_V6ONLY` can be applied.
        match resolved.next() {
            Some(sa) if sa.is_ipv6() => {},
            _ => return false,
        }
    }
    seen
}

/// Parses an environment flag with the same truthy spellings used by the
/// ACME staging switch. `false`, `0`, `no`, `off` and absence are false.
pub(crate) fn env_flag_is_true(value: Option<&str>) -> bool {
    value.is_some_and(|value| {
        matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

/// Whether `command` is a maintenance command.
///
/// Maintenance commands run against the database and exit, so [`main`] sends
/// them to [`crate::admin::run`] instead of building a run mode. The match is
/// deliberately exhaustive: a new subcommand has to be classified here, which
/// keeps it from falling through to [`build_run_mode`]'s `unreachable!`
/// arm at runtime.
#[cfg(not(feature = "edge"))]
fn is_maintenance_command(command: &PingWafCommand) -> bool {
    match command {
        PingWafCommand::Server(_)
        | PingWafCommand::Agent(_)
        | PingWafCommand::AllInOne(_) => false,
        PingWafCommand::User { .. }
        | PingWafCommand::Mode { .. }
        | PingWafCommand::Security { .. }
        | PingWafCommand::Config { .. }
        | PingWafCommand::Version { .. }
        | PingWafCommand::Upgrade(_) => true,
    }
}

/// Build the `RunMode` from the parsed CLI.
///
/// The maintenance commands never reach this: [`main`] routes them to
/// [`crate::admin::run`] before a run mode is built, and a panic here means
/// that routing was broken.
#[cfg(not(feature = "edge"))]
pub fn build_run_mode(cli: PingWafCli) -> RunMode {
    match cli.command {
        PingWafCommand::Server(ref opts) => {
            RunMode::Server(Box::new(server_config_from_opts(opts)))
        },
        PingWafCommand::Agent(ref opts) => {
            RunMode::Agent(Box::new(agent_config_from_opts(opts)))
        },
        PingWafCommand::AllInOne(ref opts) => {
            let server_config = server_config_from_all_in_one(opts);
            let agent_config = agent_config_from_all_in_one(opts);
            RunMode::AllInOne(Box::new(server_config), Box::new(agent_config))
        },
        PingWafCommand::User { .. }
        | PingWafCommand::Mode { .. }
        | PingWafCommand::Security { .. }
        | PingWafCommand::Config { .. }
        | PingWafCommand::Version { .. }
        | PingWafCommand::Upgrade(_) => {
            unreachable!("maintenance commands do not build a run mode")
        },
    }
}

/// Sanitize a control-plane LB algorithm into a pingap `algo` value.
///
/// pingap accepts `round_robin` (its default), `random`,
/// `least_connections` and `hash:<type>[:<key>]` with type in {ip, url,
/// path, header, cookie, query}; anything else — including legacy enum
/// Debug names such as `lbconsistenthash` — is a hard error at upstream
/// construction, so it must collapse to the default here.
fn sanitize_algo(algo: &str) -> Option<String> {
    let algo = algo.trim();
    if algo.is_empty() || algo == "round_robin" {
        return None;
    }
    if matches!(algo, "random" | "least_connections") {
        return Some(algo.to_string());
    }
    let spec = algo.strip_prefix("hash:")?;
    let hash_type = spec.split(':').next().unwrap_or_default();
    if matches!(
        hash_type,
        "ip" | "url" | "path" | "header" | "cookie" | "query"
    ) {
        Some(algo.to_string())
    } else {
        None
    }
}

/// Name under which the WAF plugin is registered and referenced from
/// every generated location.
const WAF_PLUGIN_NAME: &str = "pingwaf:waf";

/// Name under which the edge cache plugin is registered. One process-wide
/// instance serves every site: the plugin resolves each host's cache rules
/// from the agent's rule cache, so wiring it into the locations is all the
/// data plane needs to actually cache.
const CACHE_PLUGIN_NAME: &str = "pingwaf:cache";

/// Name under which the CC/challenge plugin is registered. Like the WAF and
/// cache plugins it resolves per-site settings from the agent's rule cache;
/// it also serves the challenge verify endpoint, which every site needs
/// whenever a WAF, IP or geo rule answers with a challenge.
const CHALLENGE_PLUGIN_NAME: &str = "pingwaf:challenge";

/// Name under which the rewrite plugin is registered. It rewrites request
/// and response headers/paths/bodies per the site's rewrite rules, resolved
/// from the agent's rule cache at request time.
const REWRITE_PLUGIN_NAME: &str = "pingwaf:rewrite";

/// Name under which the custom error page plugin is registered. It replaces
/// upstream error responses with the site's configured pages (falling back to
/// the built-in PingWAF pages); plugin-generated responses such as WAF blocks
/// answer early and never reach its response phase.
const ERROR_PAGE_PLUGIN_NAME: &str = "pingwaf:error_page";

/// Name of the generated location that answers hosts no site matches, and
/// of the plugin behind it. It only exists when at least one enabled error
/// page carries the `unmatched_host` scope; without one, unmatched hosts
/// keep hitting pingap's plain 404 (`pingap-core/src/http_response.rs`).
const UNMATCHED_HOST_LOCATION_NAME: &str = "pingwaf_unmatched_host";
const FALLBACK_PLUGIN_NAME: &str = "pingwaf:fallback_page";

/// Build a `PingapConfig` from the agent's cached site rules.
///
/// Each origin pool becomes one upstream keyed by its pool id (or the
/// legacy per-site name for caches written before pools existed). The
/// default pool — or the only pool, when no routes exist — receives the
/// site's `/` fallback location, and every enabled route becomes an
/// additional location carrying the pingap path marker for its match
/// type. All sites share a single server listening on ports 80 and 443
/// with TLS enabled via the global certificate store.
/// Builds the per-site plugins that enforce TLS postures outside the WAF
/// plugin, and returns their names in the order they should run.
///
/// Both postures are per-site settings, so each site gets its own plugin
/// instance; the instance name carries the site id to keep them apart.
fn site_posture_plugins(
    site_id: &str,
    ssl: Option<&SslConfig>,
    plugins: &mut HashMap<String, PluginConf>,
) -> Vec<String> {
    let mut names = Vec::new();
    let Some(ssl) = ssl.filter(|ssl| ssl.enabled) else {
        return names;
    };

    // `max-age=0` would tell browsers to stop honouring HSTS, which is the
    // opposite of what the switch means — treat it as "not configured".
    if ssl.hsts_enabled && ssl.hsts_max_age > 0 {
        let name = format!("{site_id}_hsts");
        let mut conf = PluginConf::new();
        conf.insert(
            "category".to_string(),
            toml::Value::String("response_headers".to_string()),
        );
        conf.insert(
            "add_headers".to_string(),
            toml::Value::Array(vec![toml::Value::String(format!(
                "Strict-Transport-Security: max-age={}",
                ssl.hsts_max_age
            ))]),
        );
        plugins.insert(name.clone(), conf);
        names.push(name);
    }

    // The redirect plugin compares the request's TLS state against the
    // desired one, so sharing a location between :80 and :443 is safe — only
    // the plaintext listener redirects.
    if ssl.always_use_https {
        let name = format!("{site_id}_https");
        let mut conf = PluginConf::new();
        conf.insert(
            "category".to_string(),
            toml::Value::String("redirect".to_string()),
        );
        conf.insert("http_to_https".to_string(), toml::Value::Boolean(true));
        conf.insert("status".to_string(), toml::Value::Integer(301));
        plugins.insert(name.clone(), conf);
        names.push(name);
    }

    names
}

/// Builds the `mock` plugins that serve the site's generated robots.txt and
/// llms.txt, and returns their names.
///
/// The bodies are rendered by the control plane at configuration-build time;
/// this only wires them into an exact-path `mock` instance, which answers the
/// matching request before the origin is contacted. Empty bodies mean "do not
/// serve the file" and register nothing.
fn site_ai_file_plugins(
    site_id: &str,
    ai: Option<&pingwaf_agent::cache::AiCrawlConfig>,
    plugins: &mut HashMap<String, PluginConf>,
) -> Vec<String> {
    let Some(ai) = ai else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for (suffix, path, body) in [
        ("robots", "/robots.txt", ai.robots_body.as_str()),
        ("llms", "/llms.txt", ai.llms_body.as_str()),
    ] {
        if body.trim().is_empty() {
            continue;
        }
        let name = format!("{site_id}_ai_{suffix}");
        let mut conf = PluginConf::new();
        conf.insert(
            "category".to_string(),
            toml::Value::String("mock".to_string()),
        );
        conf.insert("path".to_string(), toml::Value::String(path.to_string()));
        conf.insert("data".to_string(), toml::Value::String(body.to_string()));
        conf.insert("status".to_string(), toml::Value::Integer(200));
        conf.insert(
            "headers".to_string(),
            toml::Value::Array(vec![
                toml::Value::String(
                    "Content-Type: text/plain; charset=utf-8".to_string(),
                ),
                toml::Value::String(format!(
                    "Cache-Control: public, max-age={}",
                    ai.cache_max_age
                )),
            ]),
        );
        plugins.insert(name.clone(), conf);
        names.push(name);
    }
    names
}

/// Builds the site's `sub_filter` plugin — the data-plane half of the control
/// plane's `sites.response_replace` policy — and returns its name.
///
/// Deliberately not folded into [`site_posture_plugins`]: that function returns
/// early for a site without TLS, which would silently drop the replacement for
/// every plain-HTTP site.
///
/// The config keys are the ones `pingap-plugin/src/sub_filter.rs` reads:
/// `path` (regex the request path must match), `status_codes` (a
/// comma-separated list) and `filters` (rule strings, each
/// `sub_filter '<pattern>' '<replacement>' [flags]`). The `g` flag is always
/// stated so a body replacement applies to every occurrence — without it the
/// plugin replaces only the first one.
///
/// Known limitation: the plugin buffers and rewrites the body bytes without
/// decompressing them, so a response the origin sent with
/// `content-encoding: gzip` (or br/zstd) is inspected in its compressed form —
/// the pattern does not match, nothing is replaced, and the body is still
/// re-sent chunked because the plugin already dropped `Content-Length`. The
/// control plane cannot compensate for that from here.
fn site_response_replace_plugin(
    site_id: &str,
    policy: Option<&ResponseReplaceConfig>,
    plugins: &mut HashMap<String, PluginConf>,
) -> Vec<String> {
    let Some(policy) = policy.filter(|policy| !policy.rules.is_empty()) else {
        return Vec::new();
    };

    let filters: Vec<toml::Value> = policy
        .rules
        .iter()
        .map(|rule| {
            // `subs_filter` compiles the pattern as a regex, `sub_filter`
            // matches it literally — the two directives the plugin knows.
            let directive = if rule.is_regex {
                "subs_filter"
            } else {
                "sub_filter"
            };
            toml::Value::String(format!(
                "{directive} '{}' '{}' g",
                rule.pattern, rule.replacement
            ))
        })
        .collect();

    let mut conf = PluginConf::new();
    conf.insert(
        "category".to_string(),
        toml::Value::String("sub_filter".to_string()),
    );
    // An empty `path` in the plugin means "every path"; stating it anyway would
    // be misleading in the generated config, so it is left out.
    if !policy.path.trim().is_empty() {
        conf.insert(
            "path".to_string(),
            toml::Value::String(policy.path.trim().to_string()),
        );
    }
    // Same for the status filter: absent = all status codes.
    //
    // Sorted and deduplicated here as well as on the write path
    // (`api::sites::normalise_response_replace`): a policy stored before that
    // normalisation existed would otherwise render as `200,200,201` in the
    // generated config, and the agent keys its plugin instances on a hash of
    // this string, so the same policy would look like two different plugins.
    if !policy.status_codes.is_empty() {
        let mut codes = policy.status_codes.clone();
        codes.sort_unstable();
        codes.dedup();
        conf.insert(
            "status_codes".to_string(),
            toml::Value::String(
                codes
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
            ),
        );
    }
    conf.insert("filters".to_string(), toml::Value::Array(filters));

    // One instance per site: the rules are the site's, so a shared instance
    // would apply one site's text to another's responses.
    let name = format!("{site_id}_sub_filter");
    plugins.insert(name.clone(), conf);
    vec![name]
}

/// Builds the per-site `oidc` plugin that gates the site behind an OpenID
/// Connect provider.
///
/// Every key is written out, including the empty ones, so the generated
/// configuration can be reconciled with the stored row key by key. The plugin
/// reads them with the same helpers the upstream plugin does, which is why the
/// types matter:
///
/// * `scopes` and `claims_to_headers` must be TOML **arrays of strings**
///   (`get_str_slice_conf` reads nothing else) — a joined string would silently
///   empty the scopes and the login would then be refused by the provider.
/// * `session_ttl` must be a **string** `"{n}s"`: `get_duration_conf` parses it
///   with `humantime`, which rejects a bare number and would fall back to the
///   12-hour default.
/// * `claims_to_headers` entries are `claim:Header-Name`, the format the plugin
///   splits on. A header name cannot contain `:` (the API rejects it), so the
///   split is unambiguous.
///
/// A site that has no OIDC, or has it switched off, gets no instance at all.
fn site_oidc_plugin(
    site_id: &str,
    oidc: Option<&OidcConfig>,
    plugins: &mut HashMap<String, PluginConf>,
) -> Vec<String> {
    let Some(oidc) = oidc.filter(|oidc| oidc.enabled) else {
        return Vec::new();
    };

    // Which ways in this site offers. The control plane parses and validates
    // it; an unreadable value here means a row written directly, and the safe
    // reading is the pre-local-accounts one.
    let auth_mode = oidc.auth_mode.trim();
    let allows_local = matches!(auth_mode, "local" | "both");
    let allows_oidc = !matches!(auth_mode, "local");

    let mut names = Vec::new();
    // A `local` site signs visitors in at its own login page; the provider's
    // plugin would only sit unused in the chain, and building it would demand
    // credentials the site does not have.
    if allows_local {
        let mut visitor = PluginConf::new();
        visitor.insert(
            "category".to_string(),
            toml::Value::String("visitor_auth".to_string()),
        );
        // The same secret the OIDC session uses: one secret per site to
        // rotate, with a domain separator keeping the two keys distinct.
        visitor.insert(
            "cookie_secret".to_string(),
            toml::Value::String(oidc.cookie_secret.clone()),
        );
        // On a `both` site this plugin is first in the chain, so the provider's
        // paths have to be handed over explicitly — a gated callback is a login
        // that can never complete, and an unrecognised OIDC session sends a
        // signed-in visitor back to the local form on every request.
        if allows_oidc {
            let delegated = vec![
                toml::Value::String(oidc.redirect_path.clone()),
                toml::Value::String(oidc.logout_path.clone()),
            ];
            visitor.insert(
                "delegated_paths".to_string(),
                toml::Value::Array(delegated),
            );
            visitor.insert(
                "oidc_cookie_name".to_string(),
                toml::Value::String(oidc.cookie_name.clone()),
            );
            // `both` puts this gate first: outside the OIDC scope it must
            // step aside exactly like the OIDC plugin does.
            if !oidc.path.is_empty() {
                visitor.insert(
                    "scope_path".to_string(),
                    toml::Value::String(oidc.path.clone()),
                );
                visitor.insert(
                    "scope_match_type".to_string(),
                    toml::Value::String(oidc.match_type.clone()),
                );
            }
        }
        let name = format!("{site_id}_visitor_auth");
        plugins.insert(name.clone(), visitor);
        names.push(name);
    }
    if !allows_oidc {
        return names;
    }

    let mut conf = PluginConf::new();
    conf.insert(
        "category".to_string(),
        toml::Value::String("oidc".to_string()),
    );
    conf.insert(
        "issuer".to_string(),
        toml::Value::String(oidc.issuer.clone()),
    );
    conf.insert(
        "client_id".to_string(),
        toml::Value::String(oidc.client_id.clone()),
    );
    conf.insert(
        "client_secret".to_string(),
        toml::Value::String(oidc.client_secret.clone()),
    );
    conf.insert(
        "cookie_secret".to_string(),
        toml::Value::String(oidc.cookie_secret.clone()),
    );
    conf.insert(
        "redirect_path".to_string(),
        toml::Value::String(oidc.redirect_path.clone()),
    );
    conf.insert(
        "logout_path".to_string(),
        toml::Value::String(oidc.logout_path.clone()),
    );
    // Empty = the whole site. The plugin skips login on paths outside it,
    // after handling its own callback/logout paths.
    conf.insert("path".to_string(), toml::Value::String(oidc.path.clone()));
    conf.insert(
        "match_type".to_string(),
        toml::Value::String(oidc.match_type.clone()),
    );
    conf.insert(
        "redirect_url".to_string(),
        toml::Value::String(oidc.redirect_url.clone()),
    );
    conf.insert(
        "scopes".to_string(),
        toml::Value::Array(
            oidc.scopes
                .iter()
                .map(|scope| toml::Value::String(scope.clone()))
                .collect(),
        ),
    );
    conf.insert(
        "cookie_name".to_string(),
        toml::Value::String(oidc.cookie_name.clone()),
    );
    conf.insert(
        "session_ttl".to_string(),
        toml::Value::String(format!("{}s", oidc.session_ttl_seconds)),
    );
    conf.insert(
        "claims_to_headers".to_string(),
        toml::Value::Array(
            oidc.claims_to_headers
                .iter()
                .map(|claim| {
                    toml::Value::String(format!(
                        "{}:{}",
                        claim.claim, claim.header
                    ))
                })
                .collect(),
        ),
    );
    // Access rules are what decide whether a signed-in visitor may enter.
    // They are passed as `claim:operator:value` triples — the plugin splits
    // on ':' and the API already refuses a claim containing one, so the
    // split is unambiguous. `exists` carries no value and is written as a
    // bare `claim:exists`.
    conf.insert(
        "access_mode".to_string(),
        toml::Value::String(oidc.access_mode.clone()),
    );
    // Which ways in the site offers. Passed through verbatim: an empty value
    // (a config written before the field existed) is read by the plugin as
    // `oidc`, which is the behaviour those sites already had.
    conf.insert(
        "auth_mode".to_string(),
        toml::Value::String(oidc.auth_mode.clone()),
    );
    conf.insert(
        "access_rules".to_string(),
        toml::Value::Array(
            oidc.access_rules
                .iter()
                .map(|rule| {
                    toml::Value::String(if rule.value.is_empty() {
                        format!("{}:{}", rule.claim, rule.operator)
                    } else {
                        format!(
                            "{}:{}:{}",
                            rule.claim, rule.operator, rule.value
                        )
                    })
                })
                .collect(),
        ),
    );

    // One instance per site: the session cookie is sealed with the site's
    // secret and the claims go to that site's upstream only.
    let name = format!("{site_id}_oidc");
    plugins.insert(name.clone(), conf);
    names.push(name);
    names
}

/// Synthesizes the data-plane health check URL from the control plane's
/// per-pool [`HealthCheckConfig`]. The URL host is the upstream (pool) name —
/// pingap only uses it as the probe request's Host header, nothing resolves
/// it — and the query carries the tunables `pingap-health` understands
/// (`check_frequency`, `connection_timeout`/`read_timeout`, `failure`,
/// `success`). Values are clamped so a corrupt cache entry can never produce
/// a zero-timeout or zero-frequency probe.
fn health_check_url(upstream_name: &str, hc: &HealthCheckConfig) -> String {
    let path = if hc.path.is_empty() {
        "/".to_string()
    } else if hc.path.starts_with('/') {
        hc.path.clone()
    } else {
        format!("/{}", hc.path)
    };
    format!(
        "http://{upstream_name}{path}?check_frequency={}s&\
         connection_timeout={}ms&read_timeout={}ms&failure={}&success={}",
        hc.interval_seconds.max(1),
        hc.timeout_ms.max(1),
        hc.timeout_ms.max(1),
        hc.unhealthy_threshold.max(1),
        hc.healthy_threshold.max(1),
    )
}

/// Hard ceiling for the withheld-body stage. Mirrors
/// DEFERRED_BODY_MAX_STAGE_SECS in pingap-plugin/src/waf.rs: the plugin
/// clamps to this ceiling itself, so a configuration stating a larger value
/// would only hide the effective one.
const WAF_BODY_STAGE_MAX_SECS: u64 = 30;

/// Default withheld-body stage timeout, matching the plugin default so a
/// generated configuration and an operator-written one agree.
const WAF_BODY_STAGE_DEFAULT_SECS: u64 = 30;

/// Resolves the `body_stage_timeout_secs` value written into the generated
/// WAF plugin conf: `min(site downstream read timeout, 30s)`, with unset
/// meaning 30s. That is the rule the plugin applies when the key is absent
/// (pingap-plugin/src/waf.rs, the reader of `body_stage_timeout_secs`).
///
/// `site_read_timeout` is `None` for every site today: neither the `Site`
/// protocol message nor the agent site cache carries a downstream timeout,
/// and the generated listeners use pingap defaults. Keeping the resolver
/// separate means exposing a site-level setting later only changes the
/// argument, never the clamping rule.
///
/// The value is whole seconds and the lower bound is 1s, not 0: the plugin
/// reads 0 as "do not withhold the body at all", which is not the intended
/// meaning of a sub-second site timeout (audit R-06). A `Duration` below one
/// second therefore states 1s — the shortest stage the plugin can honour —
/// rather than silently switching body buffering off, and a zero timeout falls
/// into the same floor instead of disabling the WAF's body inspection.
fn waf_body_stage_timeout_secs(site_read_timeout: Option<Duration>) -> i64 {
    site_read_timeout
        .unwrap_or(Duration::from_secs(WAF_BODY_STAGE_DEFAULT_SECS))
        .as_secs()
        .clamp(1, WAF_BODY_STAGE_MAX_SECS) as i64
}

/// Whether a site carries any cache policy at all: an enabled explicit rule,
/// or an enabled extension-based category. The category alone must enable the
/// plugin — it compiles into rules of its own, and the old check ignored it, so
/// a site configured only through the classification presets never cached.
fn site_has_cache_policy(site: &pingwaf_agent::cache::SiteRules) -> bool {
    if site.cache_rules.iter().any(|rule| rule.enabled) {
        return true;
    }
    site.cache_settings
        .as_ref()
        .and_then(|settings| settings.type_policy.as_ref())
        .is_some_and(|policy| {
            policy.iter().any(|category| {
                category.enabled && !category.extensions.is_empty()
            })
        })
}

/// The `image_optim` plugin for one site, when the site enabled it.
///
/// The plugin is part of `pingap-imageoptim`, which is compiled in only with
/// the `imageoptim` feature. A binary without it must not pretend to optimize:
/// the site policy is still accepted by the control plane (one binary can be
/// newer than another), and this build says so once per site instead of
/// silently doing nothing.
#[cfg(feature = "imageoptim")]
fn site_image_optim_plugin(
    site_id: &str,
    policy: Option<&pingwaf_agent::cache::ImageOptimization>,
    plugins: &mut HashMap<String, PluginConf>,
) -> Option<String> {
    let policy = policy.filter(|policy| policy.enabled)?;
    if policy.formats.is_empty() {
        warn!(target: LOG_TARGET,
            site = %site_id,
            "image optimization is enabled without an output format; responses are left untouched"
        );
        return None;
    }
    let name = format!("{site_id}_image_optim");
    let mut conf = PluginConf::new();
    conf.insert(
        "category".to_string(),
        toml::Value::String("image_optim".to_string()),
    );
    // The plugin only converts to a format the request's Accept header lists;
    // the order here is the preference order it walks.
    conf.insert(
        "output_types".to_string(),
        toml::Value::String(policy.formats.join(",")),
    );
    conf.insert(
        "png_quality".to_string(),
        toml::Value::Integer(policy.png_quality as i64),
    );
    conf.insert(
        "jpeg_quality".to_string(),
        toml::Value::Integer(policy.jpeg_quality as i64),
    );
    conf.insert(
        "avif_quality".to_string(),
        toml::Value::Integer(policy.avif_quality as i64),
    );
    conf.insert(
        "webp_quality".to_string(),
        toml::Value::Integer(policy.webp_quality as i64),
    );
    conf.insert(
        "avif_speed".to_string(),
        toml::Value::Integer(policy.avif_speed as i64),
    );
    plugins.insert(name.clone(), conf);
    Some(name)
}

#[cfg(not(feature = "imageoptim"))]
fn site_image_optim_plugin(
    site_id: &str,
    policy: Option<&pingwaf_agent::cache::ImageOptimization>,
    _plugins: &mut HashMap<String, PluginConf>,
) -> Option<String> {
    if policy.is_some_and(|policy| policy.enabled) {
        warn!(target: LOG_TARGET,
            site = %site_id,
            "image optimization is enabled for this site, but this binary was built without the `imageoptim` feature; responses are left untouched"
        );
    }
    None
}

/// Startup view of the cache: `None` while there is nothing to serve, so the
/// proxy is not started on an empty or unusable configuration.
/// The loopback address a tunnel target is reached at, when a session is live.
fn tunnel_bridge_addr(
    tunnel_id: &str,
    target: &str,
) -> Option<std::net::SocketAddr> {
    pingwaf_tunnel::installed_registry()
        .and_then(|registry| registry.bridge_addr(tunnel_id, target))
}

/// Reconciles the tunnel registry with the policy in the rule cache.
///
/// Called before every configuration build: the registry is what the address
/// substitution reads, so it has to reflect the cache the build is about to
/// use.
fn apply_tunnel_policies(cached: &CachedRules) {
    let Some(registry) = pingwaf_tunnel::installed_registry() else {
        return;
    };
    let settings = cached
        .tunnel_settings
        .map(|settings| pingwaf_tunnel::TunnelSettings {
            max_streams: settings.max_streams.max(1),
            idle_timeout_secs: settings.idle_timeout_secs.max(10),
            heartbeat_secs: settings.heartbeat_secs.max(5),
        })
        .unwrap_or_default();
    let policies: Vec<pingwaf_tunnel::TunnelPolicy> = cached
        .tunnels
        .iter()
        .map(|tunnel| pingwaf_tunnel::TunnelPolicy {
            tunnel_id: tunnel.tunnel_id.clone(),
            name: tunnel.name.clone(),
            enabled: tunnel.enabled,
            session_public_key: tunnel.session_public_key.clone(),
            targets: tunnel.targets.clone(),
            settings: settings.clone(),
        })
        .collect();
    registry.apply_policies(policies);
}

/// Starts the tunnel listener when the agent was configured for one.
///
/// Returns the registry so the caller can keep it alive; the process-wide
/// handle is what the heartbeat and the configuration generator read.
async fn start_tunnel_listener(
    addr: &str,
    cache_dir: &str,
) -> Option<Arc<pingwaf_tunnel::TunnelRegistry>> {
    let dir = std::path::Path::new(cache_dir).join("tunnel");
    let names = tunnel_certificate_names();
    let cert = match pingwaf_tunnel::TunnelCertificate::load_or_generate(
        &dir, &names,
    ) {
        Ok(cert) => cert,
        Err(error) => {
            error!(target: LOG_TARGET, error = %error, "cannot prepare the tunnel certificate");
            return None;
        },
    };
    let registry = pingwaf_tunnel::TunnelRegistry::new();
    let acceptor = match pingwaf_tunnel::TunnelAcceptor::bind(
        addr,
        &cert,
        Arc::clone(&registry),
    )
    .await
    {
        Ok(acceptor) => acceptor,
        Err(error) => {
            error!(target: LOG_TARGET, addr, error = %error, "cannot start the tunnel listener");
            // Report the failure instead of looking like "never configured":
            // the console can then say why no edge is offering an ingress.
            pingwaf_tunnel::install_runtime(pingwaf_tunnel::TunnelRuntime {
                registry: Arc::clone(&registry),
                listener_addr: None,
                cert_fingerprint: cert.fingerprint_sha256.clone(),
                listener_error: Some(error.to_string()),
            });
            return Some(registry);
        },
    };
    let listener_addr = acceptor.local_addr();
    let fingerprint = cert.fingerprint_sha256.clone();
    drop(acceptor.spawn());
    pingwaf_tunnel::install_runtime(pingwaf_tunnel::TunnelRuntime {
        registry: Arc::clone(&registry),
        listener_addr: Some(listener_addr),
        cert_fingerprint: fingerprint.clone(),
        listener_error: None,
    });
    info!(target: LOG_TARGET,
        addr = %listener_addr,
        fingerprint = %fingerprint,
        "tunnel listener started"
    );
    Some(registry)
}

/// Subject alternative names for the tunnel certificate.
///
/// Cosmetic only: connectors pin the leaf's SHA-256, they do not check a name.
/// The host name makes `openssl s_client` output explain what the listener is.
fn tunnel_certificate_names() -> Vec<String> {
    let mut names = vec!["localhost".to_string(), "127.0.0.1".to_string()];
    // sysinfo 0.40 returns a Result here; a host without a readable name just
    // keeps the two loopback names.
    if let Ok(host) = sysinfo::System::host_name()
        && !host.trim().is_empty()
    {
        names.push(host);
    }
    names
}

fn cached_rules_to_pingap_config(
    cached: &CachedRules,
    cache_dir: &Path,
) -> Option<PingapConfig> {
    if cached.sites.is_empty() {
        return None;
    }
    let config = convert_cached_rules(cached, cache_dir);
    // A site with an ACME certificate but no usable upstream has no location
    // to proxy to, yet the certificate and its HTTP-01 challenge are still
    // valid work. Keep the certificate-only config so the challenge handler
    // and issuance task can run; ordinary requests simply 404/503 until an
    // upstream is available. Truly empty configs still return None.
    if config.locations.is_empty() && config.certificates.is_empty() {
        return None;
    }
    Some(config)
}

/// Converts the cache as it is, including a cache with nothing to serve: the
/// listeners stay, with no location, upstream or certificate behind them.
/// The site's explicit outbound forwarding mode.
///
/// `None` means the bundle predates the field: keep the legacy behaviour,
/// where `PINGWAF_ENABLE_REVERSE_PROXY_HEADERS` decides. The agent cache
/// already resolved the proto enum.
fn site_forwarded_headers(
    site: &pingwaf_agent::cache::SiteRules,
) -> Option<ForwardedHeadersMode> {
    site.forwarded_headers
}

/// The downstream PQ policy for the shared TLS listener.
///
/// One listener serves every site, so the per-site preferences are combined:
/// any `require` wins, all `off` stays off, and a mixed (or absent) set uses
/// `prefer` so PQ-capable clients still get the hybrid group.
fn effective_downstream_pq_mode(cached: &CachedRules) -> String {
    effective_pq_mode(cached.sites.values().filter_map(|site| {
        site.ssl_config
            .as_ref()
            .filter(|ssl| ssl.enabled)
            .map(|ssl| ssl.pq_mode.as_str())
    }))
}

/// Combines the per-site policies of the HTTPS sites into the listener's mode.
///
/// Any `require` wins (a PQ-only client restriction applies to the whole
/// listener), all `off` stays off, and a mixed/empty set uses `prefer`.
fn effective_pq_mode<'a>(modes: impl Iterator<Item = &'a str>) -> String {
    let mut any_require = false;
    let mut any_prefer = false;
    let mut any_https = false;
    for mode in modes {
        any_https = true;
        match mode {
            "require" => any_require = true,
            "off" => {},
            // Empty predates the field; the default is prefer.
            _ => any_prefer = true,
        }
    }
    if any_require {
        "require".to_string()
    } else if any_prefer || !any_https {
        "prefer".to_string()
    } else {
        "off".to_string()
    }
}

/// The TLS 1.3 group order an origin pool should advertise.
///
/// `inherit` (and any older value) keeps the backend default, which is
/// PQ-first on a capable build; the explicit modes pin the order.
fn pq_curves(mode: &str, global: &str) -> Option<String> {
    // `inherit` (and an empty value from an older control plane) follows the
    // deployment-wide upstream policy; an unknown global keeps the backend
    // default.
    let mode = if mode.is_empty() || mode == "inherit" {
        global
    } else {
        mode
    };
    match mode {
        "prefer" => Some("X25519MLKEM768:X25519:P-256".to_string()),
        "require" => Some("X25519MLKEM768".to_string()),
        "off" => Some("X25519:P-256".to_string()),
        _ => None,
    }
}

fn convert_cached_rules(
    cached: &CachedRules,
    cache_dir: &Path,
) -> PingapConfig {
    // Opt-in: forward standard reverse-proxy headers to upstreams.
    // Disabled by default for backward compatibility.
    let enable_reverse_proxy_headers = env_flag_is_true(
        std::env::var("PINGWAF_ENABLE_REVERSE_PROXY_HEADERS")
            .ok()
            .as_deref(),
    );

    // The cache plugin carries no per-site settings of its own — rules,
    // namespaces and quotas all flow from the agent's rule cache at request
    // time. It only earns a slot in the config when some site actually has
    // cache rules; for the rest it would be dead weight.
    let has_cache_rules = cached
        .sites
        .values()
        .any(|site| site_has_cache_policy(site));

    let mut upstreams: HashMap<String, UpstreamConf> = HashMap::new();
    let mut locations: HashMap<String, LocationConf> = HashMap::new();
    let mut certificates: HashMap<String, CertificateConf> = HashMap::new();
    let mut location_names: Vec<String> = Vec::new();
    // PEM bundle of the CAs every mTLS-enabled site trusts. The listener
    // verifies client certificates as a whole, so the anchor is the union
    // across sites; pinning a certificate to its site is left to the WAF
    // plugin, which sees the request's SNI.
    let mut mtls_ca_bundle = String::new();
    // The 443 listener is shared by every site and ALPN is negotiated once per
    // connection, so the per-site switches collapse into one listener-level
    // choice: HTTP/2 is advertised when any HTTPS site wants it, HTTP/1.1
    // when any site still serves it.
    let mut listener_http1 = false;
    let mut listener_http2 = false;
    // The WAF plugin is referenced from every location: this is what makes
    // the data plane enforce rules and emit access/security events.
    let mut plugins: HashMap<String, PluginConf> = HashMap::new();
    let mut waf_conf = PluginConf::new();
    waf_conf.insert(
        "category".to_string(),
        toml::Value::String("waf".to_string()),
    );
    // The withheld-body stage deadline sits on the request path, so the
    // generated configuration states it instead of leaving the value
    // implicit. 30s is the effective value today: the plugin mirrors the
    // site downstream_read_timeout but hard-caps it at 30s, and the control
    // plane exposes no site-level downstream timeout yet (the generated
    // listeners use pingap defaults). Exposing one later only has to feed
    // waf_body_stage_timeout_secs below.
    // The plugin-level base engine answers for a site whose per-site WAF
    // config is absent; the documented fallback for that case is monitor, and
    // leaving the mode unset made `parse_mode("")` fail closed (block). The
    // control plane's aggregate rule-mode derivation can still pick block for
    // a site with block rules, and an explicit block still blocks.
    waf_conf.insert(
        "mode".to_string(),
        toml::Value::String("monitor".to_string()),
    );
    waf_conf.insert(
        "body_stage_timeout_secs".to_string(),
        toml::Value::Integer(waf_body_stage_timeout_secs(None)),
    );
    plugins.insert(WAF_PLUGIN_NAME.to_string(), waf_conf);
    plugins.insert(
        CHALLENGE_PLUGIN_NAME.to_string(),
        toml::from_str::<PluginConf>(r###"category = "challenge""###)
            .unwrap_or_default(),
    );
    plugins.insert(
        REWRITE_PLUGIN_NAME.to_string(),
        toml::from_str::<PluginConf>(r###"category = "rewrite""###)
            .unwrap_or_default(),
    );
    plugins.insert(
        ERROR_PAGE_PLUGIN_NAME.to_string(),
        toml::from_str::<PluginConf>(r###"category = "error_page""###)
            .unwrap_or_default(),
    );
    // The cache master switch gates everything: with it off the data plane
    // never sees a cache plugin, regardless of the rules any site carries.
    let global_cache = cached.global_cache.clone().unwrap_or_default();
    let cache_enabled = has_cache_rules && global_cache.master_enabled();
    if cache_enabled {
        let mut cache_conf = PluginConf::new();
        cache_conf.insert(
            "category".to_string(),
            toml::Value::String("cache".to_string()),
        );
        // The disk budget rides on the directory URL (`FileCacheParams`
        // parses `?max_size=`): pingora's `ensure_disk_space` then evicts by
        // LRU across every namespace sharing the backend. `0` = unlimited.
        let directory = match global_cache.max_space_mb() {
            0 => cache_dir.to_string_lossy().to_string(),
            space_mb => {
                format!("{}?max_size={space_mb}mb", cache_dir.to_string_lossy())
            },
        };
        cache_conf
            .insert("directory".to_string(), toml::Value::String(directory));
        // pingora's default 1MB ceiling silently refuses to cache anything
        // larger (the response header stage rejects it before the body ever
        // fills). Magento-style merged JS/CSS bundles run several MB and are
        // exactly the assets caching exists for, so the ceiling is raised
        // here. `ByteSize` parses decimal units — the 16 MiB default is
        // 16_000_000 bytes, comfortably above a ~10MB bundle. Actual disk
        // usage stays bounded by each site's `disk_quota_mb` and the LRU
        // eviction manager.
        cache_conf.insert(
            "max_file_size".to_string(),
            toml::Value::String(format!(
                "{}mb",
                global_cache.max_file_size_mb()
            )),
        );
        // A rule without an explicit edge TTL falls back to this floor;
        // `0` (the default) keeps the old behaviour of no fallback at all.
        let default_ttl = global_cache.default_edge_ttl_seconds();
        if default_ttl > 0 {
            cache_conf.insert(
                "max_ttl".to_string(),
                toml::Value::String(format!("{default_ttl}s")),
            );
        }
        plugins.insert(CACHE_PLUGIN_NAME.to_string(), cache_conf);
    }
    let location_plugins: Vec<String> = vec![
        WAF_PLUGIN_NAME.to_string(),
        CHALLENGE_PLUGIN_NAME.to_string(),
        REWRITE_PLUGIN_NAME.to_string(),
        ERROR_PAGE_PLUGIN_NAME.to_string(),
    ];
    // The cache is kept out of `location_plugins` so the per-site OIDC plugin
    // can be spliced in ahead of it: an authenticated gate behind the cache
    // could be bypassed by a cache hit. `WAF_PLUGIN_NAME` / `CHALLENGE` /
    // `REWRITE` / `ERROR_PAGE` stay in the vector because their order relative
    // to OIDC is fixed (see the assembly below).
    let cache_plugin = cache_enabled.then(|| CACHE_PLUGIN_NAME.to_string());

    for (site_id, site) in &cached.sites {
        let site_downstream_timeout_secs = if site.downstream_timeout_secs == 0
        {
            60
        } else {
            site.downstream_timeout_secs.min(3600)
        };
        if site.domain.is_empty() {
            continue;
        }

        // Only a site that actually serves HTTPS contributes a protocol to
        // the shared listener.
        if let Some(ssl) = site.ssl_config.as_ref().filter(|ssl| ssl.enabled) {
            listener_http1 |= ssl.http1_enabled.unwrap_or(true);
            listener_http2 |= ssl.http2_enabled.unwrap_or(true);
        }

        // One upstream per origin pool. Pools without peers are skipped:
        // an address-less upstream cannot be constructed.
        let mut pool_keys: Vec<String> = Vec::new();
        let mut default_key: Option<String> = None;
        for (i, up) in site.upstreams.iter().enumerate() {
            if up.peers.is_empty() {
                continue;
            }
            let name = if up.pool_id.is_empty() {
                if site.upstreams.len() == 1 {
                    format!("{site_id}_upstream")
                } else {
                    format!("{site_id}_upstream_{i}")
                }
            } else {
                up.pool_id.clone()
            };

            // A pool bound to a tunnel is reached through the loopback bridge
            // the tunnel registry owns; a pool with no live session on this
            // edge has no upstream at all, which is what makes a probe report
            // the truth instead of "port open, backend dead".
            let addrs: Vec<String> = up
                .peers
                .iter()
                .filter_map(|p| {
                    let addr = p
                        .address
                        .strip_prefix("https://")
                        .or_else(|| p.address.strip_prefix("http://"))
                        .unwrap_or(&p.address);
                    let addr = if up.tunnel_id.is_empty() {
                        addr.to_string()
                    } else {
                        // Same normalization the control plane used to derive
                        // the target list: a bare host gets the default port of
                        // its TLS flag, or the lookup could never match.
                        let target =
                            pingwaf_tunnel::protocol::normalize_pool_target(
                                addr, p.tls,
                            )?;
                        match tunnel_bridge_addr(&up.tunnel_id, &target) {
                            Some(bridge) => bridge.to_string(),
                            None => return None,
                        }
                    };
                    Some(if p.weight > 1 {
                        format!("{} {}", addr, p.weight)
                    } else {
                        addr
                    })
                })
                .collect();
            if addrs.is_empty() {
                debug!(target: LOG_TARGET,
                    tunnel = %up.tunnel_id,
                    pool = %name,
                    "tunnel has no session on this edge, pool has no upstream"
                );
                continue;
            }

            // Multi-node pools get request-level protection by default:
            // without backend stats the circuit breaker can never observe
            // failures, and the control plane exposes no knobs for either.
            // Single-node pools are left untouched — with no alternative
            // backend an open breaker only short-circuits into 503.
            let multi_peer = up.peers.len() > 1;
            let conf = UpstreamConf {
                addrs,
                algo: sanitize_algo(&up.algo),
                sni: if up.sni.is_empty() {
                    None
                } else {
                    Some(up.sni.clone())
                },
                // Passed through untouched on purpose: `null` means "follow
                // the deployment default", which `basic.origin_verify_cert`
                // below always states (the managed control plane's default is
                // "do not verify"). Resolving it here would erase the
                // distinction between "this pool opted out" and "this pool
                // never said", and the global switch could no longer reach a
                // pool that was created before it existed.
                verify_cert: up.verify_cert,
                curves: pq_curves(&up.pq_mode, &cached.upstream_pq_mode),
                // The pool's address family, in the only spelling
                // `UpstreamConf` has: `ipv4` pins IPv4, while `auto` and
                // `ipv6` leave it unset. `auto` then prefers IPv4 in the data
                // plane - which is what fixes the 503 on a host without an
                // IPv6 route. A true IPv6-only pin needs its own
                // `UpstreamConf` field; see the delivery note.
                ipv4_only: (up.address_family == "ipv4").then_some(true),
                // Keep the three-value spelling too: `ipv6` must reach the
                // data plane as a pin, and `auto` stays auto.
                address_family: Some(up.address_family.clone()),
                connection_timeout: if up.connection_timeout_ms > 0 {
                    Some(Duration::from_millis(up.connection_timeout_ms as u64))
                } else {
                    None
                },
                read_timeout: if up.read_timeout_ms > 0 {
                    Some(Duration::from_millis(up.read_timeout_ms as u64))
                } else {
                    None
                },
                write_timeout: if up.write_timeout_ms > 0 {
                    Some(Duration::from_millis(up.write_timeout_ms as u64))
                } else {
                    None
                },
                health_check: up
                    .health_check
                    .as_ref()
                    .filter(|h| h.enabled)
                    .map(|h| health_check_url(&name, h)),
                enable_backend_stats: multi_peer.then_some(true),
                circuit_break_max_consecutive_failures: multi_peer.then_some(5),
                circuit_break_max_failure_percent: multi_peer.then_some(50),
                circuit_break_min_requests_threshold: multi_peer.then_some(10),
                circuit_break_open_duration: multi_peer
                    .then_some(Duration::from_secs(10)),
                // With several origins, a misjudged health check or an
                // all-open breaker should degrade to the least-bad backend
                // instead of failing the site with instant 503s.
                enable_unhealthy_fallback: multi_peer.then_some(true),
                ..Default::default()
            };
            if up.is_default {
                default_key = Some(name.clone());
            }
            pool_keys.push(name.clone());
            upstreams.insert(name, conf);
        }

        // The `/` fallback location points at the default pool. Caches
        // written before pools existed mark nothing default, so the only
        // pool serves when no routes exist.
        let fallback_key = default_key.clone().or_else(|| {
            if site.routes.is_empty() {
                pool_keys.first().cloned()
            } else {
                None
            }
        });

        let host = if site.alternate_domains.is_empty() {
            site.domain.to_string()
        } else {
            let mut hosts = vec![site.domain.to_string()];
            hosts.extend(
                site.alternate_domains
                    .iter()
                    .map(|domain| domain.to_string()),
            );
            hosts.join(",")
        };

        // The site's own names, as the upstream SNI membership check wants
        // them: trimmed, lowercased and de-duplicated. Only the configured
        // domain and alternate domains are listed — never a derived spelling
        // — so the warning fires exactly when the request's Host is not a
        // name this site answers for.
        let site_hosts: Vec<String> = {
            let mut hosts =
                Vec::with_capacity(1 + site.alternate_domains.len());
            for host in
                std::iter::once(&site.domain).chain(&site.alternate_domains)
            {
                let host = host.trim().to_ascii_lowercase();
                if !host.is_empty() && !hosts.contains(&host) {
                    hosts.push(host);
                }
            }
            hosts
        };

        // The generated AI files run first: a `robots.txt` request must be
        // answered before the WAF inspects (and possibly logs or blocks) it.
        let mut site_plugins =
            site_ai_file_plugins(site_id, site.ai_crawl.as_ref(), &mut plugins);
        site_plugins.extend(location_plugins.clone());
        // OIDC sits after the rewrite (so its callback path is matched against
        // the address the browser asked for, which `original_uri` preserves)
        // and ahead of the cache (so a cache hit can never skip the gate).
        site_plugins.extend(site_oidc_plugin(
            site_id,
            site.oidc.as_ref(),
            &mut plugins,
        ));
        if let Some(cache_plugin) = &cache_plugin {
            site_plugins.push(cache_plugin.clone());
        }
        // Image optimization runs after the cache. The plugin works at the
        // upstream stage, so what the cache stores is the variant the client
        // received; the plugin extends the cache key with the accepted image
        // formats in `handle_request`, so each variant has its own entry.
        site_plugins.extend(site_image_optim_plugin(
            site_id,
            site.cache_settings
                .as_ref()
                .and_then(|settings| settings.image_optimization.as_ref()),
            &mut plugins,
        ));
        site_plugins.extend(site_posture_plugins(
            site_id,
            site.ssl_config.as_ref(),
            &mut plugins,
        ));
        // Response body replacement: a separate instance per site, registered
        // only when the site actually configures a policy.
        site_plugins.extend(site_response_replace_plugin(
            site_id,
            site.response_replace.as_ref(),
            &mut plugins,
        ));

        // Downstream compression negotiates the content encoding after
        // cache lookup, including for responses served from the cache.
        if site
            .cache_settings
            .as_ref()
            .is_some_and(|settings| settings.response_compression_enabled)
        {
            site_plugins.push("pingap:compression".to_string());
        }

        if let Some(key) = fallback_key {
            let loc_name = format!("{site_id}_loc");
            locations.insert(
                loc_name.clone(),
                LocationConf {
                    upstream: Some(key),
                    host: Some(host.clone()),
                    path: Some("/".to_string()),
                    plugins: Some(site_plugins.clone()),
                    enable_reverse_proxy_headers: Some(
                        enable_reverse_proxy_headers,
                    ),
                    forwarded_headers: site_forwarded_headers(site),
                    // The fallback must sort behind every route: with the
                    // auto weight (128) any route whose priority was 127 or
                    // less ranked below this catch-all `/` location and
                    // never matched. Pin it to the floor instead.
                    weight: Some(0),
                    site_hosts: Some(site_hosts.clone()),
                    downstream_timeout_secs: Some(site_downstream_timeout_secs),
                    ..Default::default()
                },
            );
            location_names.push(loc_name);
        }

        for route in &site.routes {
            if !route.enabled {
                continue;
            }
            // Route only to pools this site actually built — an empty pool
            // has no upstream to receive traffic. Fall back to the site's
            // default pool instead of silently dropping the route.
            //
            // A *tunneled* pool is the exception: its absence means the
            // connector is offline, not that the pool is empty. Falling back
            // would send the request — Host, cookies, Authorization and all —
            // to a different origin, so the route keeps pointing at the
            // missing pool and answers 503 instead.
            let tunneled = site.upstreams.iter().any(|up| {
                up.pool_id == route.pool_id && !up.tunnel_id.is_empty()
            });
            let target = if pool_keys.contains(&route.pool_id) {
                route.pool_id.clone()
            } else if tunneled {
                warn!(target: LOG_TARGET,
                    site = %site.domain,
                    route = %route.id,
                    pool = %route.pool_id,
                    "route pool is bound to a tunnel with no live session; the route answers 503 instead of falling back"
                );
                route.pool_id.clone()
            } else {
                match default_key.clone().or_else(|| pool_keys.first().cloned())
                {
                    Some(fallback) => {
                        warn!(target: LOG_TARGET,
                            site = %site.domain,
                            route = %route.id,
                            pool = %route.pool_id,
                            "route pool has no peers; falling back to the site default pool"
                        );
                        fallback
                    },
                    None => {
                        warn!(target: LOG_TARGET,
                            site = %site.domain,
                            route = %route.id,
                            "route pool has no peers and the site has no usable upstream; route skipped"
                        );
                        continue;
                    },
                }
            };
            let path = match route.match_type.as_str() {
                "exact" => format!("={}", route.path),
                "regex" => format!("~{}", route.path),
                _ => route.path.clone(),
            };
            let loc_name = format!("{site_id}_route_{}", route.id);
            locations.insert(
                loc_name.clone(),
                LocationConf {
                    upstream: Some(target),
                    host: Some(host.clone()),
                    path: Some(path),
                    enable_reverse_proxy_headers: Some(
                        enable_reverse_proxy_headers,
                    ),
                    forwarded_headers: site_forwarded_headers(site),
                    weight: route
                        .priority
                        .map(|p| p.clamp(1, u16::MAX as i32) as u16),
                    // A route may be gated on an IP group; the location only
                    // matches clients inside those ranges.
                    match_ip_ranges: (!route.ip_ranges.is_empty())
                        .then(|| route.ip_ranges.clone()),
                    // What the origin receives, when the route rewrites the
                    // path: an empty `rewrite_path` on the wire means "unset".
                    strip_prefix: route.strip_prefix.then_some(true),
                    rewrite_path: (!route.rewrite_path.trim().is_empty())
                        .then(|| route.rewrite_path.trim().to_string()),
                    // The `Host` the origin receives. An empty value on the
                    // wire means "unset" — keep the client's Host, which is
                    // what a route proxying the site's own origin wants. A
                    // mirror route points this at the mirrored site's name so
                    // its virtual host answers instead of 404ing.
                    upstream_host: (!route.upstream_host.trim().is_empty())
                        .then(|| route.upstream_host.trim().to_string()),
                    // Only a location that still serves this site's own
                    // origin (no `upstream_host`) carries the site's host
                    // list: a mirror route points at another vhost, so every
                    // request would compare a foreign Host against this
                    // site's names and raise a constant false OutsideSite
                    // warning. An empty list means "no warning" there.
                    site_hosts: if route.upstream_host.trim().is_empty() {
                        Some(site_hosts.clone())
                    } else {
                        Some(Vec::new())
                    },
                    downstream_timeout_secs: Some(site_downstream_timeout_secs),
                    plugins: Some(site_plugins.clone()),
                    ..Default::default()
                },
            );
            location_names.push(loc_name);
        }

        // Convert the TLS material and renewal settings for the site.
        if let Some(ref ssl) = site.ssl_config
            && ssl.enabled
        {
            let domains = if site.alternate_domains.is_empty() {
                site.domain.to_string()
            } else {
                let mut d = vec![site.domain.to_string()];
                d.extend(
                    site.alternate_domains
                        .iter()
                        .map(|domain| domain.to_string()),
                );
                d.join(",")
            };
            let cert = site_certificate_conf(ssl, domains.clone());
            if let Some(cert) = cert {
                certificates.insert(format!("{site_id}_cert"), cert);
            } else {
                // The listener is up for this site but nothing can be
                // presented for its SNI, so every handshake for these names
                // fails (Cloudflare 525 / ERR_SSL_VERSION_OR_CIPHER_MISMATCH).
                // The control plane is supposed to keep a generated leaf as
                // the fallback (issue #132), so reaching this point means the
                // bundle arrived without material: say so instead of letting
                // the operator discover it from the CDN.
                warn!(target: LOG_TARGET,
                    site = %site.domain,
                    domains = %domains,
                    "site has HTTPS enabled but no certificate material; handshakes for it will fail"
                );
            }
        }

        // A site that turns mTLS on contributes its trust anchor to the
        // shared listener.
        if let Some(ssl) = site.ssl_config.as_ref()
            && ssl.mtls_enabled
            && !ssl.mtls_client_ca.trim().is_empty()
        {
            mtls_ca_bundle.push_str(ssl.mtls_client_ca.trim());
            mtls_ca_bundle.push('\n');
        }
    }

    // Host fallback pages: only when at least one enabled error page carries
    // the `unmatched_host` scope does the edge serve a branded page for hosts
    // no site matches. The generated location is host-less, matches `/`,
    // weighs 0 and has no upstream — the plugin short-circuits in the request
    // phase, so no upstream is ever contacted. It is appended last, after
    // every site location, and the weight ordering is stable
    // (`try_init_server_locations` uses `sort_by_key`), so a host that does
    // match a site still resolves to that site's location.
    let mut unmatched_pages: BTreeMap<u16, &CustomErrorPage> = BTreeMap::new();
    for site in cached.sites.values() {
        for page in &site.error_pages {
            if page.scope == "unmatched_host" && page.enabled {
                // Every site bundle carries the same global list and the
                // control plane enforces `(scope, status_code)` uniqueness,
                // so the first page per status is the only one.
                unmatched_pages
                    .entry(page.status_code.min(u16::MAX as u32) as u16)
                    .or_insert(page);
            }
        }
    }
    if !unmatched_pages.is_empty() {
        let pages: Vec<toml::Value> = unmatched_pages
            .values()
            .map(|page| {
                let mut item = toml::Table::new();
                item.insert(
                    "status_code".to_string(),
                    toml::Value::Integer(i64::from(page.status_code)),
                );
                item.insert(
                    "content_type".to_string(),
                    toml::Value::String(page.content_type.clone()),
                );
                item.insert(
                    "template".to_string(),
                    toml::Value::String(page.body_template.clone()),
                );
                item.insert(
                    "name".to_string(),
                    toml::Value::String(page.name.clone()),
                );
                toml::Value::Table(item)
            })
            .collect();
        let mut fallback_conf = PluginConf::new();
        fallback_conf.insert(
            "category".to_string(),
            toml::Value::String("fallback_page".to_string()),
        );
        fallback_conf.insert("pages".to_string(), toml::Value::Array(pages));
        plugins.insert(FALLBACK_PLUGIN_NAME.to_string(), fallback_conf);
        locations.insert(
            UNMATCHED_HOST_LOCATION_NAME.to_string(),
            LocationConf {
                // No upstream: the fallback_page plugin answers in the
                // request phase, before any upstream selection.
                upstream: None,
                // No host restriction — this is the catch-all for hosts that
                // matched no site.
                host: None,
                path: Some("/".to_string()),
                plugins: Some(vec![FALLBACK_PLUGIN_NAME.to_string()]),
                // Below every route and tied with (behind, by stable sort)
                // the site `/` fallbacks.
                weight: Some(0),
                ..Default::default()
            },
        );
        location_names.push(UNMATCHED_HOST_LOCATION_NAME.to_string());
    }

    // TLS is a per-server switch in pingap: `global_certificates` turns it
    // on for every address that server listens on, so 80 and 443 cannot
    // share one server — a merged listener ran plaintext HTTP through TLS
    // handshakes, which also broke ACME HTTP-01 validation on port 80.
    //
    // 443 is bound even before the first certificate exists: the listener
    // comes up with an empty provider and handshakes fail until issuance
    // completes, but the moment a certificate is issued or uploaded the
    // provider serves it — no restart, no listener rebuild. Binding 443
    // only once a certificate existed left fresh deployments with the port
    // closed until the whole process restarted.
    if certificates.is_empty() {
        warn!(target: LOG_TARGET,
            "data plane: no certificates yet — TLS handshakes on 443 will \
             fail until one is issued or uploaded"
        );
    }
    // Dual-stack by default: `[::]` plus `ipv6_only = false` serves IPv4 and
    // IPv6 from one socket, and IPv4 peers stay recognisable because the
    // client-IP resolver canonicalises their `::ffff:` form. A host without
    // IPv6 falls back to the IPv4 wildcard (see `public_listen_addr`); both
    // ports remain overridable for a non-root run or a split-family setup.
    let public_http_addr = public_listen_addr(
        "PINGWAF_LISTEN_HTTP_ADDR",
        "PINGWAF_ANALYSIS_HTTP_ADDR",
        80,
    );
    let public_https_addr = public_listen_addr(
        "PINGWAF_LISTEN_HTTPS_ADDR",
        "PINGWAF_ANALYSIS_HTTPS_ADDR",
        443,
    );
    let server_header = match &cached.server_header {
        Some(ServerHeaderPolicy::Custom(value)) => {
            Some(ServerHeader::Value(value.clone()))
        },
        Some(ServerHeaderPolicy::Hidden) => Some(ServerHeader::Disabled(false)),
        None => None,
    };
    let mut servers: HashMap<String, PingapServerConf> = HashMap::new();
    servers.insert(
        "pingwaf".to_string(),
        PingapServerConf {
            server_header: server_header.clone(),
            ipv6_only: all_addrs_ipv6(&public_http_addr).then_some(false),
            addr: public_http_addr,
            locations: Some(location_names.clone()),
            global_certificates: Some(false),
            ..Default::default()
        },
    );
    servers.insert(
        "pingwaf_tls".to_string(),
        PingapServerConf {
            server_header,
            ipv6_only: all_addrs_ipv6(&public_https_addr).then_some(false),
            addr: public_https_addr,
            locations: Some(location_names),
            global_certificates: Some(true),
            client_ca_pem: (!mtls_ca_bundle.is_empty())
                .then_some(mtls_ca_bundle),
            // Without these the listener stayed on pingap's default
            // (`enabled_h2 = false`), which is why no site ever negotiated
            // HTTP/2. A deployment with no HTTPS site leaves both unset:
            // writing `false/false` would trip pingap-config's
            // "at least one protocol" validation and the listener would not
            // start at all.
            enabled_h2: (listener_http1 || listener_http2)
                .then_some(listener_http2),
            http1_enabled: (listener_http1 || listener_http2)
                .then_some(listener_http1 || !listener_http2),
            pq_mode: Some(effective_downstream_pq_mode(cached)),
            ..Default::default()
        },
    );

    // A generated site must not accept an unbounded request body by default.
    // The deployment-wide setting is authoritative; `None` (an old control
    // plane that never sent the field) keeps the historical 16 MB cap.
    // Explicit per-location caps from the control plane still win.
    let body_limit = cached.client_max_body_size.unwrap_or(16_000_000);
    for location in locations.values_mut() {
        if location.client_max_body_size.is_none() {
            location.client_max_body_size =
                (body_limit > 0).then(|| bytesize::ByteSize::b(body_limit));
        }
    }

    // The listener needs one default certificate for clients that send no
    // SNI (or an unmatched one). Pick it deterministically — the smallest
    // domain — because `cached.sites` is a HashMap and iterating it would
    // otherwise flip the default between restarts.
    if let Some((_, cert)) = certificates
        .iter_mut()
        .min_by(|a, b| a.1.domains.cmp(&b.1.domains))
    {
        cert.is_default = Some(true);
    }

    PingapConfig {
        basic: BasicConf {
            // Always a concrete value, never `None`: pools that do not state
            // their own `verify_cert` resolve against it. The default is
            // strict; a self-signed origin must be explicitly allowed by the
            // control plane rather than silently trusted.
            origin_verify_cert: Some(cached.origin_verify_cert.unwrap_or(true)),
            ..Default::default()
        },
        upstreams,
        locations,
        servers,
        certificates,
        plugins,
        ..Default::default()
    }
}

/// Build a `PingapConfig` from the agent's cached rules.
fn build_pingap_config(rule_cache: &RuleCache) -> Option<PingapConfig> {
    cached_rules_to_pingap_config(
        &rule_cache.all_sites(),
        rule_cache.cache_dir(),
    )
}

/// Reload view of the cache. Unlike [`build_pingap_config`] it never declines:
/// once the proxy is running, "nothing to serve" has to be applied, otherwise
/// the locations and certificates of a deleted site stay loaded.
fn build_reload_config(rule_cache: &RuleCache) -> PingapConfig {
    convert_cached_rules(&rule_cache.all_sites(), rule_cache.cache_dir())
}

/// The Server header policy as the proxy's runtime provider expects it.
///
/// Always authoritative: `default` is spelled out as the identity stamp rather
/// than "no opinion", because the listener's static value is the one captured
/// at startup and would otherwise win after switching back to `default`.
fn server_header_policy_for_provider(
    policy: Option<ServerHeaderPolicy>,
) -> Option<String> {
    match policy {
        Some(ServerHeaderPolicy::Custom(value)) => Some(value),
        Some(ServerHeaderPolicy::Hidden) => None,
        None => Some(pingap_proxy::DEFAULT_SERVER_HEADER.to_string()),
    }
}

fn site_certificate_conf(
    ssl: &SslConfig,
    domains: String,
) -> Option<CertificateConf> {
    let acme_enabled = ssl.acme_enabled && !ssl.acme_email.is_empty();
    if ssl.cert_pem.is_empty() {
        return acme_enabled
            .then(|| acme_certificate_conf(ssl, domains))
            .flatten();
    }

    // An issued PEM comes back through config sync (the control plane imports
    // the issuer's ACME state and pushes the material back). Keep its ACME
    // settings so the issuer can check expiry and renew it after reload; the
    // previous provider-specific gate silently stopped renewal for every other
    // DNS provider (and for HTTP-01) once the synced PEM reached the config.
    if acme_enabled
        && let Some(mut config) = acme_certificate_conf(ssl, domains.clone())
    {
        config.tls_cert = Some(ssl.cert_pem.clone());
        config.tls_key = Some(ssl.key_pem.clone());
        return Some(config);
    }
    Some(CertificateConf {
        domains: Some(domains),
        tls_cert: Some(ssl.cert_pem.clone()),
        tls_key: Some(ssl.key_pem.clone()),
        ..Default::default()
    })
}

/// Build the certificate entry a lets-encrypt issuance is driven by.
///
/// `acme` is only a marker (never parsed); the email keeps the convention
/// legacy pingap used so operators recognize it in a config dump. DNS-01
/// passes provider options through `dns_service_url`. Route 53 uses the AWS
/// credential chain and only passes the optional hosted zone ID.
/// Returns `None` when the order cannot be issued and must be skipped:
/// a wildcard hostname only validates through DNS-01, so an entry that would
/// fall back to HTTP-01 is dropped (with an error log) instead of making the
/// lets-encrypt task retry a doomed order forever. The API refuses the same
/// combination, so this only fires for rows written before that check existed.
fn acme_certificate_conf(
    ssl: &SslConfig,
    domains: String,
) -> Option<CertificateConf> {
    let wildcard = domains
        .split(',')
        .any(|domain| domain.trim().starts_with("*."));
    let mut cert = CertificateConf {
        domains: Some(domains.clone()),
        acme: Some(format!("http://{}", ssl.acme_email)),
        ..Default::default()
    };
    if ssl.acme_challenge_type != "AcmeDns01" {
        if wildcard {
            error!(target: LOG_TARGET,
                domains = %domains,
                "wildcard hostnames need the dns-01 ACME challenge; skipping issuance for the http-01 order"
            );
            return None;
        }
        return Some(cert);
    }
    let provider = match normalize_dns_provider(&ssl.acme_dns_provider) {
        // Unknown provider: stay on HTTP-01 rather than emit an entry the
        // config validation rejects outright.
        Some(provider) => provider,
        None if wildcard => {
            error!(target: LOG_TARGET,
                domains = %domains,
                "wildcard hostnames need a configured DNS provider for dns-01; skipping issuance"
            );
            return None;
        },
        None => return Some(cert),
    };
    if provider == "manual" {
        // Manual mode renders no dns fields, i.e. the order falls back to
        // HTTP-01, which a wildcard can never pass.
        if wildcard {
            error!(target: LOG_TARGET,
                domains = %domains,
                "the manual dns-01 provider cannot validate a wildcard automatically; skipping issuance"
            );
            return None;
        }
        return Some(cert);
    }
    cert.dns_challenge = Some(true);
    cert.dns_provider = Some(provider.to_string());
    if let Some(url) = acme_dns_service_url(provider, &ssl.acme_dns_config) {
        cert.dns_service_url = Some(url);
    }
    Some(cert)
}

/// The DNS provider endpoint with provider-specific options as query pairs.
///
/// Route 53 uses its fixed service endpoint and the optional hosted zone ID.
/// Other providers accept an explicit `endpoint` and pass their remaining
/// options as query pairs. Huawei uses `region` to build the endpoint when
/// one is absent.
fn acme_dns_service_url(
    provider: &str,
    config: &HashMap<String, String>,
) -> Option<String> {
    if provider == "route53" {
        let base = pingap_config::ROUTE53_SERVICE_URL;
        return Some(match config.get("hosted_zone_id") {
            Some(id) => {
                format!("{base}?hosted_zone_id={}", urlencoding::encode(id))
            },
            None => base.to_string(),
        });
    }
    if provider == "he" {
        let mut url = url::Url::parse(pingap_config::HE_SERVICE_URL).ok()?;
        url.query_pairs_mut()
            .append_pair("username", config.get("username")?)
            .append_pair("password", config.get("password")?);
        return Some(url.to_string());
    }
    let base = match config.get("endpoint").filter(|v| !v.is_empty()) {
        Some(v) if v.contains("://") => v.clone(),
        Some(v) => format!("https://{v}"),
        None => {
            if provider == "huawei"
                && let Some(region) =
                    config.get("region").filter(|r| !r.is_empty())
            {
                format!("https://dns.{region}.myhuaweicloud.com")
            } else if provider == "huawei" {
                warn!(target: LOG_TARGET,
                    "acme dns-01: huawei needs a region or endpoint, \
                     issuance will need manual DNS"
                );
                return None;
            } else {
                // Providers accepted by acme_certificate_conf all have a
                // documented host; the tasks error out on an empty URL.
                let host = match provider {
                    "ali" => "alidns.aliyuncs.com",
                    "cf" => "api.cloudflare.com",
                    "tencent" => "dnspod.tencentcloudapi.com",
                    _ => {
                        warn!(target: LOG_TARGET,
                            "acme dns-01: no endpoint configured for \
                             {provider}, issuance will need manual DNS"
                        );
                        return None;
                    },
                };
                format!("https://{host}")
            }
        },
    };
    let mut pairs: Vec<String> = config
        .iter()
        .filter(|(k, _)| !matches!(k.as_str(), "endpoint" | "region"))
        .map(|(k, v)| {
            format!("{}={}", urlencoding::encode(k), urlencoding::encode(v))
        })
        .collect();
    pairs.sort();
    if pairs.is_empty() {
        return Some(base);
    }
    Some(format!("{base}?{}", pairs.join("&")))
}

/// The agent's ACME state file: the memory config manager mirrors every
/// write there, so issued certificates and challenge tokens survive a
/// restart (Let's Encrypt caps duplicate certificates per week, and a
/// stateless restart would burn that quota).
fn acme_state_path(rule_cache: &RuleCache) -> PathBuf {
    rule_cache.cache_dir().join("acme_state.toml")
}

/// Merge a freshly converted config with a previous one, carrying over the
/// state only the lets-encrypt task produces: issued PEMs (filled into
/// certificate entries the new config left empty) and the whole `storages`
/// section — challenge tokens and ACME account credentials. Uploads always
/// win: a new config that carries its own PEM is never overwritten.
fn merge_config_state(new_toml: &str, prev_toml: &str) -> String {
    if prev_toml.trim().is_empty() {
        return new_toml.to_string();
    }
    let Ok(mut doc) = new_toml.parse::<toml::Table>() else {
        return new_toml.to_string();
    };
    let Ok(prev) = prev_toml.parse::<toml::Table>() else {
        return new_toml.to_string();
    };

    if let Some(prev_certs) =
        prev.get("certificates").and_then(|v| v.as_table())
    {
        let certs = doc
            .entry("certificates")
            .or_insert(toml::Value::Table(toml::Table::new()));
        if let Some(certs) = certs.as_table_mut() {
            for (name, prev_cert) in prev_certs {
                let pem = prev_cert
                    .get("tls_cert")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                if pem.is_empty() {
                    continue;
                }
                let Some(cert) = certs.get_mut(name) else {
                    continue;
                };
                let has_pem = cert
                    .get("tls_cert")
                    .and_then(|v| v.as_str())
                    .is_some_and(|v| !v.is_empty());
                if has_pem {
                    continue;
                }
                if let Some(cert) = cert.as_table_mut() {
                    cert.insert(
                        "tls_cert".to_string(),
                        toml::Value::String(pem.to_string()),
                    );
                    if let Some(key) = prev_cert.get("tls_key") {
                        cert.insert("tls_key".to_string(), key.clone());
                    }
                }
            }
        }
    }

    if let Some(storages) = prev.get("storages") {
        doc.insert("storages".to_string(), storages.clone());
    }

    toml::to_string_pretty(&doc).unwrap_or_else(|_| new_toml.to_string())
}

/// Start the Pingora-based data plane proxy from the agent's cached rules.
///
/// Waits for the agent to receive its initial configuration from the
/// control plane, then builds a PingapConfig and starts the reverse proxy
/// on ports 80 and 443.
pub async fn start_data_plane(
    rule_cache: Arc<RuleCache>,
) -> anyhow::Result<()> {
    // The deployment-wide Server header is a listener-level setting, but the
    // control plane can change it at any time. The proxy consults this
    // provider per response, so a bundle update applies on the next request
    // instead of waiting for a data-plane restart.
    let header_cache = Arc::clone(&rule_cache);
    pingap_proxy::set_server_header_provider(std::sync::Arc::new(move || {
        Some(server_header_policy_for_provider(
            header_cache.server_header(),
        ))
    }));

    // Wait for the agent to receive initial config from the control plane
    for i in 0..30 {
        let cached = rule_cache.all_sites();
        if !cached.sites.is_empty() {
            break;
        }
        if i == 0 {
            info!(target: LOG_TARGET, "data plane: waiting for control plane configuration...");
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    // The registry has to reflect the cache the first build reads.
    apply_tunnel_policies(&rule_cache.all_sites());

    let config = match build_pingap_config(&rule_cache) {
        Some(config) => config,
        None => {
            warn!(target: LOG_TARGET, "data plane: no sites configured, proxy not started");
            // Keep waiting — the agent may receive config later
            loop {
                tokio::time::sleep(Duration::from_secs(5)).await;
                if let Some(config) = build_pingap_config(&rule_cache) {
                    break config;
                }
            }
        },
    };

    let site_count = config
        .servers
        .values()
        .flat_map(|s| s.locations.as_deref().unwrap_or_default())
        .count();
    info!(target: LOG_TARGET,
        upstreams = config.upstreams.len(),
        locations = config.locations.len(),
        certificates = config.certificates.len(),
        "data plane: starting reverse proxy with {} site(s)",
        site_count,
    );

    // Serialize to TOML and create a memory-backed config manager. The
    // freshly converted config is merged with the ACME state left by the
    // previous run first, so already-issued certificates are served (and
    // not reordered) from the first request on.
    let toml_str = toml::to_string_pretty(&config).map_err(|e| {
        anyhow::anyhow!("failed to serialize proxy config: {}", e)
    })?;
    let acme_state = acme_state_path(&rule_cache);
    let toml_str = merge_config_state(
        &toml_str,
        &std::fs::read_to_string(&acme_state).unwrap_or_default(),
    );
    let config_manager =
        try_init_memory_config_manager(&toml_str, Some(acme_state)).map_err(
            |_| anyhow::anyhow!("failed to initialize proxy configuration"),
        )?;

    // The lets-encrypt task scans current_config for certificates to issue,
    // so it must reflect the merged state; validation keeps a malformed
    // merge from taking the proxy down (falls back to the fresh config).
    let config = match PingapTomlConfig::from_toml(&toml_str)
        .and_then(|toml_config| toml_config.to_pingap_config(true))
    {
        Ok(merged) => merged,
        Err(_) => {
            warn!(target: LOG_TARGET,
                "data plane: merged config failed validation, using freshly converted config"
            );
            config
        },
    };
    config_manager.set_current_config(config.clone());

    // Initialize providers from the (merged) config
    try_init_upstreams(
        &config.upstreams,
        config.basic.origin_verify_cert,
        None,
    )
    .map_err(|e| anyhow::anyhow!("failed to init upstreams: {}", e))?;
    try_init_locations(&config.locations)
        .map_err(|e| anyhow::anyhow!("failed to init locations: {}", e))?;
    try_init_server_locations(&config.servers, &config.locations).map_err(
        |e| anyhow::anyhow!("failed to init server locations: {}", e),
    )?;

    // Activate the WAF plugin: without it the data plane forwards traffic
    // uninspected and no access/security events are ever emitted.
    let (updated_plugins, plugin_errors) = try_init_plugins(&config.plugins);
    if !updated_plugins.is_empty() {
        info!(target: LOG_TARGET,
            plugins = updated_plugins.join(","),
            "data plane: plugins initialized"
        );
    }
    if !plugin_errors.is_empty() {
        error!(target: LOG_TARGET, error = plugin_errors, "data plane: plugin init errors");
    }

    // Initialize certificates
    let cert_provider = new_certificate_provider();
    if !config.certificates.is_empty() {
        let (updated, errors) = try_update_certificates(&config.certificates);
        if !updated.is_empty() {
            info!(target: LOG_TARGET, certs = updated.join(","), "data plane: certificates loaded");
        }
        if !errors.is_empty() {
            error!(target: LOG_TARGET, error = errors, "data plane: certificate parse errors");
        }
    }

    // Let the agent report certificate state: the ACME task writes issued PEMs
    // into the provider below, and without this the control plane keeps showing
    // the certificate as pending forever. Certificates generated from site
    // config are named `{site_id}_cert`, which is how a status is attributed
    // back to its site.
    {
        let provider = cert_provider.clone();
        pingwaf_agent::cert_status::set_snapshot(Some(Arc::new(move || {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|elapsed| elapsed.as_secs() as i64)
                .unwrap_or_default();
            let mut statuses = HashMap::new();
            for cert in provider.list().values() {
                let Some(site_id) = cert
                    .name
                    .as_deref()
                    .and_then(|name| name.strip_suffix("_cert"))
                else {
                    continue;
                };
                let Some(info) = cert.info.as_ref() else {
                    continue;
                };
                if info.not_after == 0 {
                    continue;
                }
                let remaining = info.not_after - now;
                let status = if remaining <= 0 {
                    "expired"
                } else if remaining <= 2 * 24 * 3600 {
                    "expiring_soon"
                } else {
                    "valid"
                };
                // One certificate is listed under every domain it serves; the
                // entries agree, so the first one wins.
                statuses.entry(site_id.to_string()).or_insert(
                    pingwaf_agent::cert_status::CertStatus {
                        status,
                        expires_at: info.not_after,
                    },
                );
            }
            statuses
        })));
    }

    // Create the Pingora server
    let opt = Opt::default();
    let mut my_server = server::Server::new(Some(opt))?;
    let bootstrap_handle = my_server.bootstrap_as_a_service();

    // ACME (Let's Encrypt): issue and renew certificates for sites whose
    // SSL config carries no uploaded PEM. The task shares the config manager
    // with the proxy — the HTTP-01 challenge handler reads tokens from it,
    // and a renewed PEM lands in both the config and the certificate
    // provider below. PINGAP_DISABLE_ACME opts out entirely.
    //
    // Do not derive this from the certificates present at boot: the first
    // certificate is usually requested after the data plane is already
    // running, and a hot-reloaded certificate would otherwise never start
    // the issuance task or the port-80 challenge handler.
    let acme_enabled =
        !env_flag_is_true(std::env::var("PINGAP_DISABLE_ACME").ok().as_deref());
    info!(target: LOG_TARGET, enabled = acme_enabled, "data plane: ACME task state");
    let mut background_tasks = BackgroundTaskService::new(
        "data_plane_background_tasks",
        Duration::from_secs(60),
        vec![],
    );
    background_tasks.set_immediately(true);
    background_tasks.set_initial_delay(Some(Duration::from_secs(3)));
    // A stalled ACME cycle is mirrored onto the `pingap::acme` target, which
    // the agent's certificate-event capture ships to the control plane — so
    // an issuance that hangs shows up in the panel's certificate log instead
    // of only in the data plane's own log file.
    background_tasks.set_on_stalled(Some(Box::new(|name, tasks, elapsed| {
        warn!(
            target: "pingap::acme",
            name,
            tasks,
            elapsed,
            "background tasks still running past the interval"
        );
    })));
    if acme_enabled {
        background_tasks.add_task(
            "lets_encrypt",
            new_lets_encrypt_service(
                config_manager.clone(),
                cert_provider.clone(),
                None,
            ),
        );
        info!(target: LOG_TARGET, "data plane: ACME certificate management enabled");
    }
    // Expired cache files have no other reclaimer on this entry point: the
    // periodic `storage_clear` service was registered only by the pingap
    // entry point, so all-in-one/agent deployments kept expired cache
    // files on disk forever (2026-10-18 audit).
    if let Some(task) = new_storage_clear_service() {
        background_tasks.add_task("storage_clear", task);
    }
    let background_tasks_name = background_tasks.name().to_string();
    my_server.add_service(background_service(
        &background_tasks_name,
        background_tasks,
    ));

    // Parse server configs and start proxy servers
    let server_conf_list: Vec<ServerConf> = parse_from_conf(config.clone());

    // One-shot startup warning for listeners without downstream timeouts:
    // pingora keeps a connection alive while the peer trickles bytes, so an
    // unset read/write timeout lets slow clients (or stalled uploads) occupy
    // connections indefinitely (2026-10-18 audit).
    let no_timeouts: Vec<&str> = server_conf_list
        .iter()
        .filter(|conf| {
            conf.downstream_read_timeout.is_none()
                || conf.downstream_write_timeout.is_none()
        })
        .map(|conf| conf.addr.as_str())
        .collect();
    if !no_timeouts.is_empty() {
        warn!(target: LOG_TARGET,
            listeners = %no_timeouts.join(" | "),
            "downstream read/write timeouts are not configured; a slow client \
             can hold a connection open indefinitely (set downstream_read_timeout \
             / downstream_write_timeout in conf/config.toml)"
        );
    }

    for server_conf in server_conf_list {
        let ctx = AppContext {
            server_locations_provider: new_server_locations_provider(),
            location_provider: new_location_provider(),
            upstream_provider: new_upstream_provider(),
            plugin_provider: new_plugin_provider(),
            certificate_provider: cert_provider.clone(),
            config_manager: config_manager.clone(),
            logger: None,
        };
        let mut ps = ProxyServer::new(&server_conf, ctx)?;
        // The site's trust policy decides the WAF/rate-limit identity and the
        // `$proxy_client_*` values; it must apply whether or not the origin
        // receives the forwarded headers, so it is no longer gated by the
        // legacy env flag.
        {
            ps.site_proxy_trust = Some(|host| {
                let Some(site) = pingwaf_agent::PingWafAgent::instance()
                    .and_then(|agent| agent.get_rules_for_domain(host))
                else {
                    return pingap_core::ProxyTrust::default();
                };
                let trust = &site.proxy_trust;
                // Most sites do not configure a trust boundary. Return the
                // disabled policy without parsing CIDR strings and allocating
                // a header name on every request.
                if !trust.enabled {
                    return pingap_core::ProxyTrust::default();
                }
                pingap_core::ProxyTrust::new(
                    trust.enabled,
                    trust.effective_header(),
                    trust.last_hop_only,
                    &trust.trusted_ranges,
                )
            });
        }
        // The HTTP-01 challenge must be reachable on port 80, so every
        // data-plane server whose address list includes :80 intercepts
        // /.well-known/acme-challenge before proxying.
        if acme_enabled
            && server_conf
                .addr
                .split(',')
                .any(|addr| addr.trim().ends_with(":80"))
        {
            ps.enable_lets_encrypt();
        }
        let services = ps.run(my_server.configuration.clone())?;
        my_server
            .add_service(services.lb)
            .add_dependency(&bootstrap_handle);
    }

    info!(target: LOG_TARGET,
        addrs = %config
            .servers
            .values()
            .map(|s| s.addr.as_str())
            .collect::<Vec<_>>()
            .join(", "),
        "data plane: proxy server is running"
    );

    // Start the upstream health check background task.
    // This also drives periodic DNS discovery updates — without it,
    // DNS-based backends are never resolved and requests get 503.
    let upstream_health_check_task = new_upstream_health_check_task(
        new_upstream_provider(),
        Duration::from_secs(10),
        None,
    );
    let hc_name = upstream_health_check_task.name().to_string();
    info!(target: LOG_TARGET,
        service_name = %hc_name,
        "data plane: registering upstream health check background service"
    );
    my_server
        .add_service(background_service(&hc_name, upstream_health_check_task));

    // Run Pingora in a dedicated OS thread. Do NOT join it here —
    // joining would block the tokio worker thread permanently and starve
    // the control-plane REST/gRPC servers (especially on small machines).
    // The thread exits when the process shuts down.
    std::thread::spawn(move || {
        my_server.run_forever();
    });

    // Access log entries are held until the response body completes so the
    // log can carry the response payload. A client that disconnects mid-body
    // never fires the end-of-stream callback, so stale entries are swept
    // periodically: they are still emitted (flagged truncated) so the request
    // never vanishes from the log, and the map cannot grow without bound.
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            let swept = pingap_plugin::sweep_stale_access(
                pingap_plugin::PENDING_ACCESS_SWEEP_TTL,
            );
            if swept > 0 {
                info!(target: LOG_TARGET,
                    count = swept,
                    "data plane: swept stale pending access entries"
                );
            }
        }
    });

    // Hot-reload watcher: poll the rule cache config hash and re-init the
    // ArcSwap providers when the control plane pushes new rules. The proxy
    // reads these providers per request, so no restart is needed. The config
    // manager itself is updated in place: on every reload the freshly
    // converted config is merged with the previous document (preserving
    // issued PEMs and ACME state such as challenge tokens and the account
    // key) and set as current, so the ACME renewal task keeps working.
    let watcher_cache = Arc::clone(&rule_cache);
    let watcher_config_manager = Arc::clone(&config_manager);
    let mut tracker = ReloadTracker::new(reload_key(&watcher_cache));
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(RELOAD_POLL_INTERVAL).await;
            let hash = reload_key(&watcher_cache);
            if !tracker.is_due(&hash, Instant::now()) {
                continue;
            }
            info!(target: LOG_TARGET,
                old = %tracker.applied,
                new = %hash,
                retry = tracker.failure.is_some(),
                "data plane: rule change detected, reloading"
            );
            // The tunnel registry decides which pools have an upstream at
            // all, so it is reconciled before the config is rebuilt: a
            // connector that just connected must be reflected in the build
            // this pass produces.
            apply_tunnel_policies(&watcher_cache.all_sites());
            let converted = build_reload_config(&watcher_cache);
            let errors = apply_reload(&watcher_config_manager, converted).await;
            if errors.is_empty() {
                tracker.succeeded(hash);
                watcher_cache.set_config_apply_error(None);
                continue;
            }
            // The hash is not adopted: the proxy now runs a mix of old and
            // new state, and adopting it would leave that in place until the
            // next unrelated push. The heartbeat reports the node degraded
            // with this detail until a retry goes through.
            let retry_in = tracker.failed(hash, Instant::now());
            let detail = errors.join("; ");
            error!(target: LOG_TARGET,
                error = %detail,
                retry_in_secs = retry_in.as_secs(),
                "data plane: reload did not apply in full, will retry"
            );
            watcher_cache.set_config_apply_error(Some(detail));
        }
    });

    // Keep the async task alive until the tokio runtime shuts down.
    // The caller (run()) aborts this task on shutdown signal.
    std::future::pending::<()>().await;
    Ok(())
}

/// How often the hot-reload watcher looks at the rule cache.
const RELOAD_POLL_INTERVAL: Duration = Duration::from_secs(5);
/// Longest wait between two attempts at a reload that keeps failing. A
/// failure that will not go away on its own (a certificate that does not
/// parse) then costs one reload every five minutes, not one every poll.
const RELOAD_RETRY_MAX: Duration = Duration::from_secs(300);

/// The key the hot-reload watcher compares.
///
/// The rule cache's hash alone is not enough once tunnels exist: a connector
/// connecting or dropping changes which pools have an upstream without
/// touching the cache, so the registry's generation is folded in.
fn reload_key(rule_cache: &RuleCache) -> Arc<str> {
    let hash = rule_cache.config_hash();
    match pingwaf_tunnel::installed_registry() {
        Some(registry) => Arc::from(format!(
            "{}#{}#{:016x}",
            hash,
            registry.generation(),
            tunnel_policy_fingerprint(&rule_cache.all_sites())
        )),
        None => hash,
    }
}

/// Fingerprint of the tunnel policy the edge holds.
///
/// The reload pass is the only place that reconciles the registry with the
/// cache, so a policy change that does not move the config hash (a credential
/// rotation, a disable, a new target list) must move the key too — otherwise a
/// revoked tunnel would keep its live session until some unrelated change
/// happened to trigger a reload, and the documented ≤5s convergence would be
/// a lie.
fn tunnel_policy_fingerprint(cached: &CachedRules) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for tunnel in cached.tunnels.iter() {
        tunnel.tunnel_id.hash(&mut hasher);
        tunnel.enabled.hash(&mut hasher);
        tunnel.session_public_key.hash(&mut hasher);
        tunnel.targets.hash(&mut hasher);
    }
    if let Some(settings) = cached.tunnel_settings {
        (
            settings.max_streams,
            settings.idle_timeout_secs,
            settings.heartbeat_secs,
        )
            .hash(&mut hasher);
    }
    hasher.finish()
}

/// Decides when the hot-reload watcher applies the rule cache to the proxy.
///
/// A configuration counts as applied only once every reload step accepted
/// it. One that failed is attempted again with a growing delay, and a newer
/// one from the control plane is attempted at once.
struct ReloadTracker {
    /// Hash of the last configuration every reload step accepted.
    applied: Arc<str>,
    failure: Option<ReloadFailure>,
}

struct ReloadFailure {
    hash: Arc<str>,
    attempts: u32,
    retry_at: Instant,
}

impl ReloadTracker {
    fn new(applied: Arc<str>) -> Self {
        Self {
            applied,
            failure: None,
        }
    }

    /// Whether the cache at `hash` should be applied now. After a failure
    /// the proxy holds a partial reload, so even a cache that went back to
    /// the last applied hash has to be applied again.
    fn is_due(&self, hash: &str, now: Instant) -> bool {
        match &self.failure {
            None => *self.applied != *hash,
            Some(failure) => *failure.hash != *hash || now >= failure.retry_at,
        }
    }

    fn succeeded(&mut self, hash: Arc<str>) {
        self.applied = hash;
        self.failure = None;
    }

    /// Records a failed attempt and returns how long until the next one.
    fn failed(&mut self, hash: Arc<str>, now: Instant) -> Duration {
        let attempts = match &self.failure {
            Some(failure) if failure.hash == hash => {
                failure.attempts.saturating_add(1)
            },
            _ => 1,
        };
        let delay = reload_retry_delay(attempts);
        self.failure = Some(ReloadFailure {
            hash,
            attempts,
            retry_at: now + delay,
        });
        delay
    }
}

/// Delay before attempt `attempts + 1`: one poll interval, doubling up to
/// [`RELOAD_RETRY_MAX`].
fn reload_retry_delay(attempts: u32) -> Duration {
    let doublings = attempts.saturating_sub(1).min(16);
    RELOAD_POLL_INTERVAL
        .saturating_mul(1 << doublings)
        .min(RELOAD_RETRY_MAX)
}

/// Applies a converted configuration to the running proxy and returns what
/// went wrong, one entry per failed step; empty when all of it applied.
///
/// Every step is attempted even after an earlier one failed, as before: the
/// providers are independent, and a certificate that does not parse must not
/// keep a new upstream from loading.
async fn apply_reload(
    config_manager: &pingap_config::ConfigManager,
    converted: PingapConfig,
) -> Vec<String> {
    let mut errors = Vec::new();
    if converted.locations.is_empty() && converted.certificates.is_empty() {
        warn!(target: LOG_TARGET, "data plane: nothing left to serve, unloading every site");
    }
    let new_toml = match toml::to_string_pretty(&converted) {
        Ok(new_toml) => new_toml,
        Err(e) => {
            error!(target: LOG_TARGET,
                error = %e,
                "data plane: reload config serialization failed, keeping current"
            );
            return vec![format!("serialize config: {e}")];
        },
    };
    // Fetch-merge-save must be atomic with respect to ACME's own
    // read-modify-write: an issuance completing while the reload was
    // reading a PEM-less snapshot used to be clobbered by the reload
    // save, dropping the certificate from storage (and then from the
    // SNI table on the next provider rebuild).
    let config = match config_manager
        .update_raw(|prev_toml| merge_config_state(&new_toml, &prev_toml))
        .await
    {
        Ok(config) => config,
        Err(_) => {
            warn!(target: LOG_TARGET,
                "data plane: merged reload config failed, using freshly converted config"
            );
            errors.push("merge config failed".to_string());
            converted
        },
    };
    config_manager.set_current_config(config.clone());
    if let Err(e) = try_init_upstreams(
        &config.upstreams,
        config.basic.origin_verify_cert,
        None,
    ) {
        error!(target: LOG_TARGET, error = %e, "data plane: reload upstreams failed");
        errors.push(format!("upstreams: {e}"));
    }
    if let Err(e) = try_init_locations(&config.locations) {
        error!(target: LOG_TARGET, error = %e, "data plane: reload locations failed");
        errors.push(format!("locations: {e}"));
    }
    if let Err(e) =
        try_init_server_locations(&config.servers, &config.locations)
    {
        error!(target: LOG_TARGET, error = %e, "data plane: reload server locations failed");
        errors.push(format!("server locations: {e}"));
    }
    let (updated, cert_errors) = try_update_certificates(&config.certificates);
    if !updated.is_empty() {
        info!(target: LOG_TARGET,
            certs = updated.join(","),
            "data plane: certificates reloaded"
        );
    }
    if !cert_errors.is_empty() {
        error!(target: LOG_TARGET, error = cert_errors, "data plane: certificate reload errors");
        errors.push(format!("certificates: {cert_errors}"));
    }
    let (updated_plugins, plugin_errors) = try_init_plugins(&config.plugins);
    if !updated_plugins.is_empty() {
        info!(target: LOG_TARGET,
            plugins = updated_plugins.join(","),
            "data plane: plugins reloaded"
        );
    }
    if !plugin_errors.is_empty() {
        error!(target: LOG_TARGET, error = plugin_errors, "data plane: plugin reload errors");
        errors.push(format!("plugins: {plugin_errors}"));
    }
    errors
}

/// Run PingWAF in the specified mode.
///
/// This function blocks until shutdown is signalled (SIGINT / SIGTERM).
pub async fn run(mode: RunMode) -> anyhow::Result<()> {
    match mode {
        #[cfg(not(feature = "edge"))]
        RunMode::Server(config) => {
            info!(target: LOG_TARGET,
                http_addr = %config.http_addr,
                grpc_addr = %config.grpc_addr,
                "starting PingWAF in Server mode (control plane only)"
            );
            pingwaf_server::start_server(*config).await
        },
        RunMode::Agent(config) => run_agent(*config).await,
        #[cfg(not(feature = "edge"))]
        RunMode::AllInOne(server_config, mut agent_config) => {
            info!(target: LOG_TARGET,
                http_addr = %server_config.http_addr,
                grpc_addr = %server_config.grpc_addr,
                "starting PingWAF in All-in-One mode (control plane + data plane)"
            );

            // Auto-provision a bootstrap API key when none is configured so the
            // embedded agent can authenticate with the local gRPC server.
            if agent_config.api_key.is_empty() {
                match bootstrap_agent_key(&server_config).await {
                    Ok(key) => {
                        agent_config.api_key = key;
                    },
                    Err(e) => {
                        error!(target: LOG_TARGET, error = %e, "failed to create bootstrap API key for embedded agent");
                    },
                }
            }

            // Pin the gRPC listener certificate: all-in-one serves TLS by
            // default, so the embedded agent needs the console certificate
            // (or the explicitly configured one) as its trust anchor.
            match pingwaf_server::embedded_agent_ca_pem(&server_config).await {
                Ok(Some(pem)) => {
                    agent_config.server_ca_pem = Some(pem);
                },
                Ok(None) => {},
                Err(e) => {
                    error!(target: LOG_TARGET,
                        error = %e,
                        "failed to resolve the gRPC CA for the embedded agent; \
                         it will fall back to its configured CA settings"
                    );
                },
            }

            // The tunnel listener (when configured) starts before the data
            // plane: the registry it installs is what the configuration build
            // asks for bridge addresses, and the heartbeat reports it from the
            // first tick.
            if let Some(addr) = agent_config.tunnel_addr.clone() {
                let _ =
                    start_tunnel_listener(&addr, &agent_config.cache_dir).await;
            }

            // Start the agent in the background first.
            // It will retry connecting to the server until it comes up.
            let agent = match pingwaf_agent::start_agent(*agent_config).await {
                Ok(agent) => Some(agent),
                Err(e) => {
                    error!(target: LOG_TARGET, error = %e, "failed to start agent, continuing with server only");
                    None
                },
            };

            // Start the data plane proxy if the agent is running
            let proxy_handle = if let Some(ref agent) = agent {
                // The TLS posture probes live here as well as in `run_agent`:
                // all-in-one starts the embedded agent directly, so a probe
                // spawned only in `run_agent` never runs in the demo mode.
                spawn_tls_probe();
                let rule_cache = Arc::clone(&agent.rule_cache);
                Some(tokio::spawn(async move {
                    if let Err(e) = start_data_plane(rule_cache).await {
                        error!(target: LOG_TARGET, error = %e, "data plane proxy exited with error");
                    }
                }))
            } else {
                None
            };

            // Run the server (blocks until shutdown signal)
            let result = pingwaf_server::start_server(*server_config).await;

            // Gracefully shut down the agent
            if let Some(agent) = agent {
                agent.shutdown().await;
            }
            if let Some(handle) = proxy_handle {
                handle.abort();
            }

            result
        },
    }
}

/// Runs the data-plane agent and its reverse proxy until SIGINT/SIGTERM.
///
/// Shared by the `agent` run mode (all-in-one binary) and the agent-only
/// `pingwaf-agent` binary, so the two builds cannot drift in how they start,
/// report or shut the data plane down.
/// Periodically probes every origin pool's TLS handshake and records the
/// negotiated key-exchange group for the agent heartbeat.
fn spawn_tls_probe() {
    tokio::spawn(async {
        // Let the first configuration sync land before probing.
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        loop {
            probe_origins().await;
            probe_downstream().await;
            tokio::time::sleep(std::time::Duration::from_secs(300)).await;
        }
    });
}

async fn probe_origins() {
    let Some(agent) = pingwaf_agent::PingWafAgent::instance() else {
        return;
    };
    let cached = agent.rule_cache.all_sites();
    let global = cached.upstream_pq_mode.clone();
    for site in cached.sites.values() {
        for pool in &site.upstreams {
            let pool = pool.clone();
            let global = global.clone();
            let _ = tokio::task::spawn_blocking(move || {
                probe_origin(&pool, &global)
            })
            .await;
        }
    }
}

/// One probe: connect to the pool's first origin with a PQ-preferring rustls
/// client and record the negotiated group. Verification is off on purpose:
/// the probe asks "what group does the origin negotiate", and a self-signed
/// origin must still answer it. Using the rustls client here keeps the probe
/// independent of how the server binary linked OpenSSL (the release builds a
/// static OpenSSL whose symbols `dlsym(RTLD_DEFAULT)` cannot see).
fn probe_origin(
    pool: &pingwaf_agent::cache::UpstreamConfig,
    global: &str,
) -> Option<()> {
    use std::net::ToSocketAddrs;
    use std::sync::Arc;

    if pool.sni.is_empty()
        || pool.peers.is_empty()
        || !pool.tunnel_id.is_empty()
    {
        return None;
    }
    let address = &pool.peers[0].address;
    let address = if address.contains(':') {
        address.clone()
    } else {
        format!("{address}:443")
    };
    let sock_addr = address.to_socket_addrs().ok()?.next()?;
    let mut tcp = std::net::TcpStream::connect_timeout(
        &sock_addr,
        std::time::Duration::from_secs(3),
    )
    .ok()?;
    tcp.set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .ok()?;

    let provider = Arc::new(rustls_kx_provider(&pool.pq_mode, global)?);
    let config =
        rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .ok()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
            .with_no_client_auth();
    let server_name =
        rustls::pki_types::ServerName::try_from(pool.sni.clone()).ok()?;
    let mut conn =
        rustls::ClientConnection::new(Arc::new(config), server_name).ok()?;
    conn.complete_io(&mut tcp).ok()?;
    let group = conn.negotiated_key_exchange_group()?;
    let name = format!("{:?}", group.name());
    let pq = name.contains("MLKEM");
    pingap_core::record_upstream_posture(pingap_core::UpstreamTlsPosture {
        pool_id: pool.pool_id.clone(),
        kx_group: Some(name),
        pq: Some(pq),
    });
    Some(())
}

/// The rustls provider with the group order the pool asked for.
fn rustls_kx_provider(
    mode: &str,
    global: &str,
) -> Option<rustls::crypto::CryptoProvider> {
    use rustls::crypto::aws_lc_rs::kx_group;
    let mode = if mode.is_empty() || mode == "inherit" {
        global
    } else {
        mode
    };
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = match mode {
        "prefer" | "" => rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS.to_vec(),
        "require" => vec![kx_group::X25519MLKEM768],
        "off" => vec![kx_group::X25519, kx_group::SECP256R1],
        _ => return None,
    };
    Some(provider)
}

/// Accepts any origin certificate: the probe only asks which group the
/// origin negotiates, so a self-signed origin must still answer.
#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
    {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
    {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Self-probe of the local HTTPS listener for the rustls backend.
///
/// pingora 0.9.1's rustls `TlsRef` does not expose the negotiated group, so
/// the OpenSSL handshake callback has no rustls counterpart. Connecting to
/// the listener with each site's SNI measures exactly what a client sees —
/// the listener's configured group order and the negotiated result — without
/// a pingora patch.
async fn probe_downstream() {
    let Some(agent) = pingwaf_agent::PingWafAgent::instance() else {
        return;
    };
    let cached = agent.rule_cache.all_sites();
    let listen = public_listen_addr(
        "PINGWAF_LISTEN_HTTPS_ADDR",
        "PINGWAF_ANALYSIS_HTTPS_ADDR",
        443,
    );
    let Some(addr) = loopback_probe_addr(&listen) else {
        return;
    };
    for site in cached.sites.values() {
        let Some(ssl) = site.ssl_config.as_ref() else {
            continue;
        };
        if !ssl.enabled {
            continue;
        }
        let site_id = site.site_id.to_string();
        let domain = site.domain.to_string();
        let _ = tokio::task::spawn_blocking(move || {
            probe_downstream_one(addr, &site_id, &domain)
        })
        .await;
    }
}

/// A connectable address for a listen spec (`[::]:443`, `0.0.0.0:443`,
/// `127.0.0.1:8443`, a comma-separated list).
fn loopback_probe_addr(listen: &str) -> Option<std::net::SocketAddr> {
    use std::net::ToSocketAddrs;
    let first = listen.split(',').next()?.trim();
    let (host, port) = first.rsplit_once(':')?;
    let port: u16 = port.parse().ok()?;
    let host = host.trim_matches(['[', ']']);
    let host = match host {
        "" | "0.0.0.0" | "::" => "127.0.0.1",
        other => other,
    };
    let address = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    address.to_socket_addrs().ok()?.next()
}

fn probe_downstream_one(
    addr: std::net::SocketAddr,
    site_id: &str,
    domain: &str,
) -> Option<()> {
    use std::sync::Arc;

    let mut tcp = std::net::TcpStream::connect_timeout(
        &addr,
        std::time::Duration::from_secs(3),
    )
    .ok()?;
    tcp.set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .ok()?;
    let provider = Arc::new(rustls_kx_provider("prefer", "")?);
    let config =
        rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .ok()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
            .with_no_client_auth();
    let server_name =
        rustls::pki_types::ServerName::try_from(domain.to_string()).ok()?;
    let mut conn =
        rustls::ClientConnection::new(Arc::new(config), server_name).ok()?;
    conn.complete_io(&mut tcp).ok()?;
    let group = conn.negotiated_key_exchange_group()?;
    let name = format!("{:?}", group.name());
    let version = conn.protocol_version().map(|version| match version {
        rustls::ProtocolVersion::TLSv1_3 => "TLSv1.3".to_string(),
        rustls::ProtocolVersion::TLSv1_2 => "TLSv1.2".to_string(),
        other => format!("{other:?}"),
    });
    pingap_core::record_tls_posture(
        &format!("{site_id}_loc"),
        pingap_core::TlsPostureSample {
            tls_version: version,
            kx_group: Some(name.clone()),
            pq: Some(name.contains("MLKEM")),
        },
    );
    Some(())
}

pub(crate) async fn run_agent(config: AgentConfig) -> anyhow::Result<()> {
    info!(target: LOG_TARGET,
        server_url = %config.server_url,
        cache_dir = %config.cache_dir,
        "starting PingWAF in Agent mode (data plane only)"
    );
    // The tunnel listener starts before the data plane: the registry it
    // installs is what the configuration build asks for bridge addresses, and
    // the heartbeat reports it from the first tick.
    if let Some(addr) = config.tunnel_addr.clone() {
        let _ = start_tunnel_listener(&addr, &config.cache_dir).await;
    }
    let agent = pingwaf_agent::start_agent(config).await?;
    spawn_tls_probe();
    // Opt-in self-upgrade: follows the control plane's build, then re-execs
    // this process (see `pingwaf_agent::upgrade`).
    let upgrade = pingwaf_agent::upgrade::spawn(Arc::clone(&agent));
    info!(target: LOG_TARGET, "PingWAF agent is running, starting data plane proxy");

    // Start the data plane proxy in the background
    let rule_cache = Arc::clone(&agent.rule_cache);
    let proxy_handle = tokio::spawn(async move {
        if let Err(e) = start_data_plane(rule_cache).await {
            error!(target: LOG_TARGET, error = %e, "data plane proxy exited with error");
        }
    });

    // Wait for shutdown signal
    shutdown_signal().await;
    upgrade.abort();
    agent.shutdown().await;
    proxy_handle.abort();
    Ok(())
}

/// Connect to the database, run migrations, and create a bootstrap API key
/// for the embedded agent in all-in-one mode.
#[cfg(not(feature = "edge"))]
async fn bootstrap_agent_key(
    config: &pingwaf_server::ServerConfig,
) -> anyhow::Result<String> {
    pingwaf_server::bootstrap_and_seed_api_key(config).await
}

/// Wait for SIGINT or SIGTERM.
async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(
            tokio::signal::unix::SignalKind::terminate(),
        )
        .expect("failed to install SIGTERM handler")
        .recv()
        .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => info!(target: LOG_TARGET, "received SIGINT"),
        _ = terminate => info!(target: LOG_TARGET, "received SIGTERM"),
    }
}

/// Entry point called from main.rs when PingWAF mode is detected.
#[cfg(not(feature = "edge"))]
pub fn main() {
    // The dependency graph enables BOTH rustls crypto providers (ring via
    // pingwaf-server's rustls/tonic, aws-lc-rs via instant-acme/reqwest), so
    // rustls refuses to pick one implicitly and panics on first TLS use.
    // Install ring explicitly — the same provider the pingora rustls backend
    // uses. `install_default` returns Err when already installed; ignore it.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    // Allocator retention policy (adaptive by memory ceiling, overridable
    // via env). This entry point bypasses main.rs, so apply it here too.
    // dhat owns the allocator in analysis builds; mimalloc FFI is invalid.
    #[cfg(not(feature = "dhat"))]
    crate::allocator_tune::apply();

    // Initialize tracing
    init_tracing();

    let cli = crate::cli::parse_pingwaf_cli();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("failed to create tokio runtime");

    // Maintenance commands run against the database and exit; only the three
    // run modes start the long-running process.
    let is_maintenance = is_maintenance_command(&cli.command);
    let result = if is_maintenance {
        rt.block_on(crate::admin::run(cli))
    } else {
        rt.block_on(run(build_run_mode(cli)))
    };

    if let Err(e) = result {
        error!(target: LOG_TARGET, error = %e, "PingWAF exited with error");
        eprintln!("PingWAF error: {e}");
        std::process::exit(1);
    }
}

/// Entry point of the agent-only `pingwaf-agent` binary.
///
/// It bypasses the subcommand dispatcher (the edge build has no server or
/// maintenance commands), parses the agent's flags directly, and runs the same
/// [`run_agent`] path the all-in-one binary uses in `agent` mode.
#[cfg(feature = "edge")]
pub fn edge_main() {
    init_tracing();

    let opts = crate::cli::parse_agent_cli();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("failed to create tokio runtime");

    if let Err(e) = rt.block_on(run_agent(agent_config_from_opts(&opts))) {
        error!(target: LOG_TARGET, error = %e, "PingWAF agent exited with error");
        eprintln!("PingWAF agent error: {e}");
        std::process::exit(1);
    }
}

/// The pingora-proxy warning emitted for every bodyless HTTP/2 request whose
/// upstream is HTTP/1.1. It is benign (the response is already complete) but
/// pingora 0.9.1 logs it per request, which turns a crawler into a log flood.
/// The fmt layer drops exactly this message; the real fix is upstream.
fn is_noisy_pingora_body_warning(target: &str, message: &str) -> bool {
    target == "pingora_proxy::proxy_h1"
        && message.contains("Upstream body is already finished")
}

struct DropPingoraBodyWarning;

impl<S: tracing::Subscriber> tracing_subscriber::layer::Filter<S>
    for DropPingoraBodyWarning
{
    fn enabled(
        &self,
        _metadata: &tracing::Metadata<'_>,
        _cx: &tracing_subscriber::layer::Context<'_, S>,
    ) -> bool {
        true
    }

    fn event_enabled(
        &self,
        event: &tracing::Event<'_>,
        _cx: &tracing_subscriber::layer::Context<'_, S>,
    ) -> bool {
        if event.metadata().target() != "pingora_proxy::proxy_h1" {
            return true;
        }
        let mut visitor = MessageVisitor { message: None };
        event.record(&mut visitor);
        !visitor.message.as_deref().is_some_and(|message| {
            is_noisy_pingora_body_warning("pingora_proxy::proxy_h1", message)
        })
    }
}

struct MessageVisitor {
    message: Option<String>,
}

impl tracing::field::Visit for MessageVisitor {
    fn record_debug(
        &mut self,
        field: &tracing::field::Field,
        value: &dyn std::fmt::Debug,
    ) {
        if field.name() == "message" {
            self.message = Some(format!("{value:?}"));
        }
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.message = Some(value.to_string());
        }
    }
}

/// Initialize tracing subscriber for PingWAF modes.
pub(crate) fn init_tracing() {
    use tracing_subscriber::{fmt, prelude::*};

    let filter = log_filter();

    // Siphons pingap's raw ACME events into the buffer the agent ships to the
    // control plane, so certificate-issuance logs show up on the admin panel.
    tracing_subscriber::registry()
        .with(filter)
        .with(
            fmt::layer()
                .with_target(true)
                .with_filter(DropPingoraBodyWarning),
        )
        .with(pingwaf_agent::cert_events::AcmeCaptureLayer)
        .init();
}

/// The log filter for PingWAF modes.
///
/// `RUST_LOG` wins whenever it is set. The default asks for `info` while
/// keeping sqlx at `warn`, because sqlx logs the text and parameters of every
/// query at `INFO` and that buries the control plane's own messages. An
/// operator who names `sqlx` in `RUST_LOG` gets exactly what they asked for.
fn log_filter() -> tracing_subscriber::EnvFilter {
    tracing_subscriber::EnvFilter::new(log_directives(
        std::env::var("RUST_LOG").ok().as_deref(),
    ))
}

/// The directives [`log_filter`] builds its filter from.
fn log_directives(rust_log: Option<&str>) -> String {
    let value = rust_log.unwrap_or_default().trim();
    if value.is_empty() {
        "info,sqlx=warn".to_string()
    } else if value.contains("sqlx") {
        value.to_string()
    } else {
        format!("{value},sqlx=warn")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pq_mode_aggregation_prefers_require() {
        assert_eq!(effective_pq_mode(std::iter::empty()), "prefer");
        assert_eq!(effective_pq_mode(["off"].into_iter()), "off");
        assert_eq!(effective_pq_mode(["off", "prefer"].into_iter()), "prefer");
        assert_eq!(
            effective_pq_mode(["off", "require"].into_iter()),
            "require"
        );
        // Empty predates the field; it must not turn the listener off.
        assert_eq!(effective_pq_mode(["", "off"].into_iter()), "prefer");
    }

    #[test]
    fn pq_curves_map_the_pool_policy() {
        assert_eq!(
            pq_curves("prefer", "prefer").as_deref(),
            Some("X25519MLKEM768:X25519:P-256")
        );
        assert_eq!(
            pq_curves("require", "prefer").as_deref(),
            Some("X25519MLKEM768")
        );
        assert_eq!(pq_curves("off", "prefer").as_deref(), Some("X25519:P-256"));
        // `inherit` follows the deployment policy; an empty value from an
        // older control plane does too.
        assert_eq!(
            pq_curves("inherit", "off").as_deref(),
            Some("X25519:P-256")
        );
        assert_eq!(pq_curves("", "require").as_deref(), Some("X25519MLKEM768"));
        assert_eq!(pq_curves("inherit", ""), None);
    }

    #[cfg(not(feature = "edge"))]
    use clap::Parser as _;

    /// Whether some generated listener serves `port`.
    ///
    /// The public listeners default to the IPv6 wildcard and fall back to the
    /// IPv4 one on a host that cannot bind it, so the assertions below check
    /// the port (and the dual-stack flag) rather than a family-specific
    /// literal that would make the suite host-dependent.
    fn listens_on<'a>(
        addrs: impl IntoIterator<Item = &'a str>,
        port: u16,
    ) -> bool {
        addrs
            .into_iter()
            .any(|addr| extract_port(addr).parse::<u16>() == Ok(port))
    }

    /// `ipv6_only` must be explicit (`false`, i.e. dual-stack) for a v6
    /// listener and absent otherwise.
    fn expected_ipv6_only(addr: &str) -> Option<bool> {
        all_addrs_ipv6(addr).then_some(false)
    }
    use pingwaf_agent::cache::{
        CacheRule as AgentCacheRule, CachedRules, GlobalCacheSettings,
        OidcAccessRule, OidcHeaderClaim, ProxyTrustConfig, ResponseReplaceRule,
        RouteConfig, SiteRules, SslConfig, UpstreamConfig, UpstreamPeer,
    };

    /// Parses an invocation the way [`crate::cli::parse_pingwaf_cli`] does,
    /// without reading the process arguments.
    #[cfg(not(feature = "edge"))]
    fn parse_command(args: &[&str]) -> PingWafCommand {
        PingWafCli::try_parse_from(args)
            .expect("the invocation must parse")
            .command
    }

    #[cfg(not(feature = "edge"))]
    #[test]
    fn config_subcommands_are_maintenance_commands() {
        // Every `config` subcommand talks to PostgreSQL and exits; routing one
        // of them to `build_run_mode` would hit its `unreachable!` arm.
        let cases: [&[&str]; 3] = [
            &["pingwaf", "config", "history"],
            &["pingwaf", "config", "show", "42"],
            &["pingwaf", "config", "rollback", "7", "--yes"],
        ];
        for args in cases {
            let command = parse_command(args);
            assert!(
                matches!(&command, PingWafCommand::Config { .. }),
                "{args:?} must parse as the config command"
            );
            assert!(
                is_maintenance_command(&command),
                "{args:?} must be routed to admin::run"
            );
        }
    }

    #[cfg(not(feature = "edge"))]
    #[test]
    fn only_maintenance_commands_skip_building_a_run_mode() {
        for mode in crate::cli::RUN_MODES {
            let command = parse_command(&["pingwaf", mode]);
            assert!(
                !is_maintenance_command(&command),
                "{mode} must start a run mode"
            );
        }

        let cases: [&[&str]; 3] = [
            &["pingwaf", "user", "list"],
            &["pingwaf", "mode", "observe"],
            &["pingwaf", "security", "allowlist", "off"],
        ];
        for args in cases {
            let command = parse_command(args);
            assert!(
                is_maintenance_command(&command),
                "{args:?} must be routed to admin::run"
            );
        }
    }

    #[test]
    fn only_the_pingora_bodyless_warning_is_dropped() {
        assert!(is_noisy_pingora_body_warning(
            "pingora_proxy::proxy_h1",
            "Upstream body is already finished. Nothing to write",
        ));
        assert!(!is_noisy_pingora_body_warning(
            "pingora_proxy::proxy_h1",
            "something else",
        ));
        assert!(!is_noisy_pingora_body_warning(
            "pingora_proxy::proxy_h2",
            "Upstream body is already finished. Nothing to write",
        ));
    }

    #[test]
    fn the_fmt_filter_drops_only_the_pingora_bodyless_warning() {
        use std::sync::{Arc, Mutex};
        use tracing_subscriber::prelude::*;

        #[derive(Clone)]
        struct Buffer(Arc<Mutex<Vec<u8>>>);

        impl std::io::Write for Buffer {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Buffer {
            type Writer = Buffer;

            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }

        let buffer = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(Buffer(Arc::clone(&buffer)))
                .with_filter(DropPingoraBodyWarning),
        );
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(
                target: "pingora_proxy::proxy_h1",
                "Upstream body is already finished. Nothing to write"
            );
            tracing::warn!(target: "pingora_proxy::proxy_h1", "keep me");
        });

        let output = String::from_utf8(buffer.lock().unwrap().clone()).unwrap();
        assert!(!output.contains("Upstream body is already finished"));
        assert!(output.contains("keep me"));
    }

    #[test]
    fn log_directives_keep_sqlx_quiet_unless_named() {
        // Nothing set: the default, with sqlx kept out of the way.
        assert_eq!(log_directives(None), "info,sqlx=warn");
        assert_eq!(log_directives(Some("  ")), "info,sqlx=warn");

        // An operator level applies, but statements stay quiet.
        assert_eq!(log_directives(Some("debug")), "debug,sqlx=warn");
        assert_eq!(
            log_directives(Some("pingwaf=debug")),
            "pingwaf=debug,sqlx=warn"
        );

        // Naming sqlx is an explicit request for its logs.
        assert_eq!(log_directives(Some("sqlx=debug")), "sqlx=debug");
        assert_eq!(log_directives(Some("info,sqlx=trace")), "info,sqlx=trace");
    }

    fn site_rules(site_id: &str, domain: &str) -> SiteRules {
        SiteRules {
            site_id: site_id.into(),
            domain: domain.into(),
            alternate_domains: vec![],
            status: pingwaf_agent::cache::SiteStatus::Active,
            downstream_timeout_secs: 60,
            waf_config: None,
            ip_groups: Vec::new(),
            rate_limit_rules: vec![],
            ip_access_rules: vec![],
            geo_config: None,
            cache_rules: vec![],
            challenge_config: None,
            rewrite_rules: vec![],
            error_pages: vec![],
            ssl_config: None,
            upstreams: vec![],
            routes: vec![],
            bot_protection: None,
            basic_auth: None,
            observation_mode: false,
            forwarded_headers: None,
            proxy_trust: ProxyTrustConfig::default(),
            cache_settings: None,
            response_replace: None,
            ai_crawl: None,
            oidc: None,
            path_exceptions: Vec::new(),
        }
    }

    fn pool(pool_id: &str, peers: Vec<UpstreamPeer>) -> UpstreamConfig {
        UpstreamConfig {
            name: pool_id.to_string(),
            peers,
            algorithm: String::new(),
            health_check: None,
            connection_timeout_ms: 0,
            read_timeout_ms: 0,
            write_timeout_ms: 0,
            pool_id: pool_id.to_string(),
            algo: String::new(),
            sni: String::new(),
            verify_cert: None,
            address_family: "auto".to_string(),
            tunnel_id: String::new(),
            pq_mode: String::new(),
            is_default: false,
        }
    }

    fn peer(address: &str) -> UpstreamPeer {
        UpstreamPeer {
            address: address.to_string(),
            weight: 1,
            tls: false,
        }
    }

    fn route(
        id: &str,
        match_type: &str,
        path: &str,
        pool_id: &str,
    ) -> RouteConfig {
        RouteConfig {
            id: id.to_string(),
            name: id.to_string(),
            match_type: match_type.to_string(),
            path: path.to_string(),
            priority: None,
            enabled: true,
            pool_id: pool_id.to_string(),
            ip_ranges: vec![],
            strip_prefix: false,
            rewrite_path: String::new(),
            upstream_host: String::new(),
        }
    }

    fn one_site_cache(site: SiteRules) -> CachedRules {
        let mut cached = CachedRules::default();
        cached.sites.insert(site.site_id.clone(), Arc::new(site));
        cached
    }

    #[test]
    fn generated_body_cap_uses_the_deployment_setting() {
        let mut site = site_rules("site1", "a.example.com");
        site.upstreams = vec![pool("", vec![peer("10.0.0.1:8080")])];
        let mut cached = one_site_cache(site);
        let dir = tempfile::tempdir().unwrap();

        cached.client_max_body_size = Some(8_000_000);
        let config =
            cached_rules_to_pingap_config(&cached, dir.path()).unwrap();
        assert!(
            config
                .locations
                .values()
                .all(|location| location.client_max_body_size
                    == Some(bytesize::ByteSize::b(8_000_000))),
            "the configured cap must reach every generated location"
        );

        cached.client_max_body_size = Some(0);
        let config =
            cached_rules_to_pingap_config(&cached, dir.path()).unwrap();
        assert!(
            config
                .locations
                .values()
                .all(|location| location.client_max_body_size.is_none()),
            "0 means unlimited and must not write a per-location cap"
        );

        cached.client_max_body_size = None;
        let config =
            cached_rules_to_pingap_config(&cached, dir.path()).unwrap();
        assert!(
            config
                .locations
                .values()
                .all(|location| location.client_max_body_size
                    == Some(bytesize::ByteSize::b(16_000_000))),
            "an old control plane keeps the historical 16MB cap"
        );
    }

    fn error_page(
        id: &str,
        status_code: u32,
        scope: &str,
        enabled: bool,
    ) -> CustomErrorPage {
        CustomErrorPage {
            id: id.to_string(),
            status_code,
            content_type: "text/html".to_string(),
            body_template: format!(
                "<p>{{{{ host }}}} {{{{ request_id }}}} {status_code}</p>"
            ),
            name: format!("page-{id}"),
            enabled,
            scope: scope.to_string(),
        }
    }

    #[test]
    fn no_unmatched_pages_means_no_fallback_location() {
        let mut site = site_rules("site1", "a.example.com");
        site.upstreams = vec![pool("", vec![peer("10.0.0.1:8080")])];
        site.error_pages = vec![error_page("g1", 404, "site", true)];
        let cached = one_site_cache(site);
        let dir = tempfile::tempdir().unwrap();
        let config =
            cached_rules_to_pingap_config(&cached, dir.path()).unwrap();
        assert!(
            !config.locations.contains_key("pingwaf_unmatched_host")
                && !config.plugins.contains_key("pingwaf:fallback_page"),
            "without an unmatched_host page neither the location nor the \
             plugin may exist"
        );
    }

    #[test]
    fn unmatched_pages_generate_weight_zero_fallback_location() {
        let mut site = site_rules("site1", "a.example.com");
        site.upstreams = vec![pool("", vec![peer("10.0.0.1:8080")])];
        site.error_pages = vec![
            error_page("u1", 503, "unmatched_host", true),
            // Disabled pages must not reach the generated config.
            error_page("u2", 421, "unmatched_host", false),
        ];
        let cached = one_site_cache(site);
        let dir = tempfile::tempdir().unwrap();
        let config =
            cached_rules_to_pingap_config(&cached, dir.path()).unwrap();
        let loc = config
            .locations
            .get("pingwaf_unmatched_host")
            .expect("fallback location");
        assert!(loc.upstream.is_none());
        assert!(loc.host.is_none());
        assert_eq!(Some(0), loc.weight);
        assert_eq!(
            Some(vec!["pingwaf:fallback_page".to_string()]),
            loc.plugins
        );
        let conf = config.plugins.get("pingwaf:fallback_page").unwrap();
        // Only the enabled page is carried, with its template intact.
        let pages = conf.get("pages").and_then(|v| v.as_array()).unwrap();
        assert_eq!(1, pages.len());
        assert_eq!(
            503,
            pages[0]
                .get("status_code")
                .and_then(|v| v.as_integer())
                .unwrap()
        );
        assert!(
            pages[0]
                .get("template")
                .and_then(|v| v.as_str())
                .unwrap()
                .contains("{{ host }}"),
            "the control-plane template must pass through untouched"
        );
    }

    #[test]
    fn the_reload_key_moves_when_only_the_tunnel_policy_changes() {
        // The config hash is identical; only the tunnel policy differs. Without
        // the policy in the key, the reload pass (the only place that applies
        // it) would never run and a revoked tunnel would keep its session.
        let site = site_rules("site1", "a.example.com");
        let mut cached = one_site_cache(site);
        let base = tunnel_policy_fingerprint(&cached);

        let tunnel = |key: &str| pingwaf_agent::cache::TunnelConfig {
            tunnel_id: "tunnel-1".to_string(),
            name: "branch".to_string(),
            session_public_key: key.to_string(),
            enabled: true,
            targets: vec!["10.0.0.5:8080".to_string()],
        };
        cached.tunnels = std::sync::Arc::new(vec![tunnel(&"aa".repeat(32))]);
        let rotated = tunnel_policy_fingerprint(&cached);
        assert_ne!(base, rotated, "a new public key must move the key");

        let mut disabled = tunnel(&"bb".repeat(32));
        disabled.enabled = false;
        cached.tunnels = std::sync::Arc::new(vec![disabled]);
        assert_ne!(
            rotated,
            tunnel_policy_fingerprint(&cached),
            "disabling a tunnel must move the key"
        );
    }

    #[test]
    fn a_tunnel_pool_without_a_session_never_falls_back_to_the_default_pool() {
        // A route whose pool is bound to a tunnel has no upstream while the
        // connector is offline. Falling back to the site's default pool would
        // send the request — Host, cookies, Authorization — to a different
        // origin, so the route must keep pointing at the missing pool and
        // answer 503 instead.
        let mut site = site_rules("site1", "a.example.com");
        site.upstreams = vec![pool("", vec![peer("10.0.0.1:8080")])];
        let mut tunneled = pool("pool_t", vec![peer("10.0.0.5:8080")]);
        tunneled.tunnel_id = "tunnel-1".to_string();
        site.upstreams.push(tunneled);
        site.routes = vec![route("r1", "prefix", "/api", "pool_t")];
        let cached = one_site_cache(site);
        let dir = tempfile::tempdir().unwrap();
        let config =
            cached_rules_to_pingap_config(&cached, dir.path()).unwrap();

        // The tunnel pool has no upstream on this edge (no session).
        assert!(
            !config.upstreams.contains_key("pool_t"),
            "a tunnel pool with no session must not have an upstream"
        );
        // …and the route still targets it, not the default pool.
        let location = config
            .locations
            .get("site1_route_r1")
            .expect("route location");
        assert_eq!(
            location.upstream.as_deref(),
            Some("pool_t"),
            "the route must not fall back to another origin"
        );
    }

    #[test]
    fn site_locations_outrank_the_unmatched_fallback() {
        let mut site = site_rules("site1", "a.example.com");
        site.upstreams = vec![pool("", vec![peer("10.0.0.1:8080")])];
        site.error_pages = vec![error_page("u1", 404, "unmatched_host", true)];
        let cached = one_site_cache(site);
        let dir = tempfile::tempdir().unwrap();
        let config =
            cached_rules_to_pingap_config(&cached, dir.path()).unwrap();

        // The fallback is registered on the servers and is ordered after the
        // site's host-specific location. `try_init_server_locations` sorts
        // by weight with a stable sort, so this order is the match order:
        // a host that belongs to a site never reaches the fallback.
        let http = config.servers.get("pingwaf").unwrap();
        let names = http.locations.as_deref().unwrap();
        let site_pos = names
            .iter()
            .position(|n| n == "site1_loc")
            .expect("site location");
        let fallback_pos = names
            .iter()
            .position(|n| n == "pingwaf_unmatched_host")
            .expect("fallback location");
        assert!(
            site_pos < fallback_pos,
            "site location must come before the fallback: {names:?}"
        );
        // The site location keeps its host restriction and its upstream.
        let site_loc = config.locations.get("site1_loc").unwrap();
        assert_eq!(Some("a.example.com".to_string()), site_loc.host);
        assert!(site_loc.upstream.is_some());
    }

    #[test]
    fn grpc_tls_and_other_settings_unaffected_by_fallback() {
        // With and without an unmatched page, the unrelated knobs (TLS mode
        // plumbing, cache absence, certificate handling) stay identical.
        let mut site = site_rules("site1", "a.example.com");
        site.upstreams = vec![pool("", vec![peer("10.0.0.1:8080")])];
        let cached = one_site_cache(site);
        let dir = tempfile::tempdir().unwrap();
        let without =
            cached_rules_to_pingap_config(&cached, dir.path()).unwrap();

        let mut site2 = site_rules("site1", "a.example.com");
        site2.upstreams = vec![pool("", vec![peer("10.0.0.1:8080")])];
        site2.error_pages = vec![error_page("u1", 404, "unmatched_host", true)];
        let mut cached2 = CachedRules::default();
        cached2.sites.insert("site1".into(), Arc::new(site2));
        let with = cached_rules_to_pingap_config(&cached2, dir.path()).unwrap();

        // The only differences are the fallback location and its plugin.
        assert!(
            with.locations.len() == without.locations.len() + 1
                && with.plugins.len() == without.plugins.len() + 1
        );
        for (name, server) in &without.servers {
            let other = &with.servers[name];
            assert_eq!(server.addr, other.addr);
            assert_eq!(server.global_certificates, other.global_certificates);
        }
        assert!(with.locations.contains_key("pingwaf_unmatched_host"));
    }

    fn enabled_cache_rule(disk_quota_mb: u32) -> AgentCacheRule {
        AgentCacheRule {
            id: "rule-1".to_string(),
            name: "static".to_string(),
            match_expression: String::new(),
            edge_ttl_seconds: 300,
            browser_ttl_seconds: 60,
            disk_quota_mb,
            cache_eligible: true,
            cache_key_headers: Vec::new(),
            respect_origin_headers: true,
            stale_while_revalidate_seconds: 0,
            enabled: true,
        }
    }

    #[test]
    fn site_downstream_timeout_reaches_generated_locations() {
        let mut site = site_rules("site1", "a.example.com");
        site.downstream_timeout_secs = 120;
        site.upstreams = vec![pool("", vec![peer("10.0.0.1:8080")])];
        let cached = one_site_cache(site);
        let config = cached_rules_to_pingap_config(
            &cached,
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");
        let location = config
            .locations
            .values()
            .find(|location| location.host.as_deref() == Some("a.example.com"))
            .expect("site location");
        assert_eq!(location.downstream_timeout_secs, Some(120));
    }

    #[test]
    fn cache_plugin_conf_follows_global_settings() {
        // Defaults (no global_cache): the historical shape — 16 MiB cap, no
        // budget, no fallback TTL.
        let mut site = site_rules("site1", "a.example.com");
        site.cache_rules = vec![enabled_cache_rule(0)];
        site.upstreams = vec![pool("", vec![peer("10.0.0.1:8080")])];
        let mut cached = one_site_cache(site);
        let config = cached_rules_to_pingap_config(
            &cached,
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");
        let cache_conf =
            config.plugins.get(CACHE_PLUGIN_NAME).expect("cache plugin");
        assert_eq!(
            cache_conf.get("max_file_size").and_then(|v| v.as_str()),
            Some("16mb")
        );
        assert_eq!(
            cache_conf.get("directory").and_then(|v| v.as_str()),
            Some("/tmp/pingwaf-test-cache")
        );
        assert_eq!(cache_conf.get("max_ttl"), None);

        // Global settings: cap, budget and fallback TTL all land in the
        // generated configuration.
        cached.global_cache = Some(std::sync::Arc::new(GlobalCacheSettings {
            max_file_size_mb: Some(64),
            max_space_mb: Some(2048),
            master_enabled: Some(true),
            default_edge_ttl_seconds: Some(600),
        }));
        let config = cached_rules_to_pingap_config(
            &cached,
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");
        let cache_conf =
            config.plugins.get(CACHE_PLUGIN_NAME).expect("cache plugin");
        assert_eq!(
            cache_conf.get("max_file_size").and_then(|v| v.as_str()),
            Some("64mb")
        );
        assert_eq!(
            cache_conf.get("directory").and_then(|v| v.as_str()),
            Some("/tmp/pingwaf-test-cache?max_size=2048mb")
        );
        assert_eq!(
            cache_conf.get("max_ttl").and_then(|v| v.as_str()),
            Some("600s")
        );

        // Master switch off: no cache plugin at all, not even in locations.
        cached.global_cache = Some(std::sync::Arc::new(GlobalCacheSettings {
            master_enabled: Some(false),
            ..Default::default()
        }));
        let config = cached_rules_to_pingap_config(
            &cached,
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");
        assert!(!config.plugins.contains_key(CACHE_PLUGIN_NAME));
        for loc in config.locations.values() {
            let plugins = loc.plugins.as_deref().unwrap_or(&[]);
            assert!(
                !plugins.iter().any(|name| name == CACHE_PLUGIN_NAME),
                "master-off must drop the cache plugin from locations"
            );
        }
    }

    #[test]
    fn single_pool_without_routes_matches_legacy_layout() {
        let mut site = site_rules("site1", "a.example.com");
        site.upstreams = vec![pool("", vec![peer("10.0.0.1:8080")])];
        let config = cached_rules_to_pingap_config(
            &one_site_cache(site),
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");

        let upstream = config
            .upstreams
            .get("site1_upstream")
            .expect("legacy upstream key");
        assert_eq!(upstream.addrs, vec!["10.0.0.1:8080"]);
        assert_eq!(upstream.algo, None);

        let loc = config
            .locations
            .get("site1_loc")
            .expect("fallback location");
        assert_eq!(loc.path.as_deref(), Some("/"));
        assert_eq!(loc.upstream.as_deref(), Some("site1_upstream"));
        assert_eq!(loc.host.as_deref(), Some("a.example.com"));
        // The catch-all sorts behind every route: pinned to the floor so
        // even priority-1 routes match first (see
        // low_priority_routes_still_beat_the_site_fallback).
        assert_eq!(loc.weight, Some(0));
    }

    #[test]
    fn multi_peer_pool_defaults_to_stats_and_breaker() {
        // P0-2 (NODE-EVALUATION-REPORT-20261009): the control plane exposes
        // no knobs for backend stats or circuit breaking, so multi-node pools
        // must get request-level protection by default — otherwise a bad
        // origin is only caught by the 10s TCP probe and 5xx-style soft
        // failures are never accounted for.
        let mut site = site_rules("site1", "a.example.com");
        site.upstreams =
            vec![pool("", vec![peer("10.0.0.1:8080"), peer("10.0.0.2:8080")])];
        let config = cached_rules_to_pingap_config(
            &one_site_cache(site),
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");

        let upstream = config
            .upstreams
            .get("site1_upstream")
            .expect("legacy upstream key");
        assert_eq!(upstream.enable_backend_stats, Some(true));
        assert_eq!(upstream.circuit_break_max_consecutive_failures, Some(5));
        assert_eq!(upstream.circuit_break_max_failure_percent, Some(50));
        assert_eq!(upstream.circuit_break_min_requests_threshold, Some(10));
        assert_eq!(
            upstream.circuit_break_open_duration,
            Some(Duration::from_secs(10))
        );
        // A misjudged health check or an all-open breaker must degrade to
        // the least-bad origin instead of failing the site with 503s.
        assert_eq!(upstream.enable_unhealthy_fallback, Some(true));

        // Single-node pools stay untouched: with no alternative backend an
        // open breaker would only short-circuit requests into 503.
        let mut site = site_rules("site2", "b.example.com");
        site.upstreams = vec![pool("", vec![peer("10.0.0.3:8080")])];
        let config = cached_rules_to_pingap_config(
            &one_site_cache(site),
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");

        let upstream = config
            .upstreams
            .get("site2_upstream")
            .expect("single upstream key");
        assert_eq!(upstream.enable_backend_stats, None);
        assert_eq!(upstream.circuit_break_max_consecutive_failures, None);
        assert_eq!(upstream.circuit_break_max_failure_percent, None);
        assert_eq!(upstream.enable_unhealthy_fallback, None);
    }

    #[test]
    fn health_check_url_synthesis() {
        let hc = HealthCheckConfig {
            enabled: true,
            path: "/healthz".to_string(),
            interval_seconds: 15,
            timeout_ms: 2000,
            unhealthy_threshold: 3,
            healthy_threshold: 2,
        };
        assert_eq!(
            health_check_url("site1_upstream", &hc),
            "http://site1_upstream/healthz?check_frequency=15s&\
             connection_timeout=2000ms&read_timeout=2000ms&failure=3&\
             success=2"
        );

        // Missing leading slash is normalized, empty path becomes "/".
        let mut hc = hc.clone();
        hc.path = "ping".to_string();
        assert!(health_check_url("u", &hc).contains("u/ping?"));
        hc.path = String::new();
        assert!(health_check_url("u", &hc).contains("u/?"));

        // Zeroes from a corrupt cache entry clamp to safe probe values.
        let corrupt = HealthCheckConfig {
            enabled: true,
            path: "/".to_string(),
            interval_seconds: 0,
            timeout_ms: 0,
            unhealthy_threshold: 0,
            healthy_threshold: 0,
        };
        let url = health_check_url("u", &corrupt);
        assert!(url.contains("check_frequency=1s&"));
        assert!(url.contains("connection_timeout=1ms&"));
        assert!(url.contains("failure=1&success=1"));
    }

    /// End-to-end over the config path: the server-side shape of a pool
    /// carrying a health check (proto message → agent cache struct) must
    /// survive the translation into a data-plane `UpstreamConf`, and the
    /// synthesized URL must be accepted by `pingap-health` when the data
    /// plane actually builds the upstream.
    #[test]
    fn health_check_flows_end_to_end_into_the_data_plane() {
        let mut up =
            pool("", vec![peer("10.0.0.1:8080"), peer("10.0.0.2:8080")]);
        up.health_check = Some(HealthCheckConfig {
            enabled: true,
            path: "/healthz".to_string(),
            interval_seconds: 15,
            timeout_ms: 2000,
            unhealthy_threshold: 3,
            healthy_threshold: 2,
        });
        let mut site = site_rules("site1", "a.example.com");
        site.upstreams = vec![up];
        let config = cached_rules_to_pingap_config(
            &one_site_cache(site),
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");

        let conf = config
            .upstreams
            .get("site1_upstream")
            .expect("multi-node upstream key");
        assert_eq!(
            conf.health_check.as_deref(),
            Some(
                "http://site1_upstream/healthz?check_frequency=15s&\
                 connection_timeout=2000ms&read_timeout=2000ms&failure=3&\
                 success=2"
            )
        );

        // Building the upstream parses the health check URL for real: a
        // malformed synthesis fails right here instead of at traffic time.
        pingap_upstream::Upstream::new("site1_upstream", conf, None)
            .expect("the synthesized health check URL must build");

        // A disabled check keeps the data plane on its TCP-probe default.
        let mut up = pool("", vec![peer("10.0.0.1:8080")]);
        up.health_check = Some(HealthCheckConfig {
            enabled: false,
            path: "/healthz".to_string(),
            interval_seconds: 15,
            timeout_ms: 2000,
            unhealthy_threshold: 3,
            healthy_threshold: 2,
        });
        let mut site = site_rules("site2", "b.example.com");
        site.upstreams = vec![up];
        let config = cached_rules_to_pingap_config(
            &one_site_cache(site),
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");
        let conf = config
            .upstreams
            .get("site2_upstream")
            .expect("single upstream key");
        assert_eq!(conf.health_check, None);
    }

    #[test]
    fn legacy_multi_pool_cache_falls_back_to_first_pool() {
        // Before pools existed each upstream entry overwrote the site's
        // single location; now the first pool deterministically serves.
        let mut site = site_rules("site1", "a.example.com");
        site.upstreams = vec![
            pool("", vec![peer("10.0.0.1:8080")]),
            pool("", vec![peer("10.0.0.2:8080")]),
        ];
        let config = cached_rules_to_pingap_config(
            &one_site_cache(site),
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");

        assert!(config.upstreams.contains_key("site1_upstream_0"));
        assert!(config.upstreams.contains_key("site1_upstream_1"));
        let loc = config.locations.get("site1_loc").expect("location");
        assert_eq!(loc.upstream.as_deref(), Some("site1_upstream_0"));
        assert_eq!(config.locations.len(), 1);
    }

    #[test]
    fn pools_and_routes_build_separate_locations() {
        let mut site = site_rules("site1", "a.example.com");
        let mut default_pool = pool(
            "pool-a",
            vec![
                peer("10.0.0.1:8080"),
                UpstreamPeer {
                    address: "10.0.0.2:8080".to_string(),
                    weight: 3,
                    tls: false,
                },
            ],
        );
        default_pool.is_default = true;
        let second_pool = pool("pool-b", vec![peer("10.0.0.3:9090")]);
        // Empty pools are skipped entirely.
        site.upstreams =
            vec![default_pool, second_pool, pool("pool-empty", vec![])];

        let mut r1 = route("r1", "prefix", "/api", "pool-b");
        r1.priority = Some(100);
        let r2 = route("r2", "exact", "/healthz", "pool-a");
        let r3 = route("r3", "regex", r"^/static/.*", "pool-b");
        let mut disabled = route("r4", "prefix", "/gone", "pool-b");
        disabled.enabled = false;
        // Route referencing the skipped empty pool falls back to the
        // site's default pool instead of disappearing.
        let orphan = route("r5", "prefix", "/orphan", "pool-empty");
        site.routes = vec![r1, r2, r3, disabled, orphan];

        let config = cached_rules_to_pingap_config(
            &one_site_cache(site),
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");

        assert_eq!(config.upstreams.len(), 2);
        let default_upstream =
            config.upstreams.get("pool-a").expect("pool-a upstream");
        assert!(
            default_upstream
                .addrs
                .contains(&"10.0.0.2:8080 3".to_string())
        );

        let fallback = config
            .locations
            .get("site1_loc")
            .expect("default pool fallback location");
        assert_eq!(fallback.upstream.as_deref(), Some("pool-a"));
        assert_eq!(fallback.path.as_deref(), Some("/"));
        assert_eq!(fallback.weight, Some(0));

        let api = config
            .locations
            .get("site1_route_r1")
            .expect("prefix route location");
        assert_eq!(api.path.as_deref(), Some("/api"));
        assert_eq!(api.upstream.as_deref(), Some("pool-b"));
        assert_eq!(api.weight, Some(100));

        let healthz = config
            .locations
            .get("site1_route_r2")
            .expect("exact route location");
        assert_eq!(healthz.path.as_deref(), Some("=/healthz"));
        assert_eq!(healthz.upstream.as_deref(), Some("pool-a"));
        assert_eq!(healthz.weight, None);

        let static_route = config
            .locations
            .get("site1_route_r3")
            .expect("regex route location");
        assert_eq!(static_route.path.as_deref(), Some("~^/static/.*"));

        assert!(!config.locations.contains_key("site1_route_r4"));
        let orphan = config
            .locations
            .get("site1_route_r5")
            .expect("orphan route falls back to the default pool");
        assert_eq!(orphan.upstream.as_deref(), Some("pool-a"));
    }

    /// The route's path-rewrite knobs reach the location the data plane
    /// builds. An empty `rewrite_path` on the wire means "no replacement", so
    /// it must not become `Some("")` in the generated config.
    #[test]
    fn route_path_rewrite_reaches_the_location_config() {
        let mut site = site_rules("site1", "a.example.com");
        site.upstreams = vec![pool("pool-a", vec![peer("10.0.0.1:8080")])];

        let mut strip = route("r1", "prefix", "/api", "pool-a");
        strip.strip_prefix = true;
        let mut replace = route("r2", "exact", "/legacy", "pool-a");
        replace.rewrite_path = "  /v2  ".to_string();
        let plain = route("r3", "prefix", "/static", "pool-a");
        let blank = route("r4", "prefix", "/blank", "pool-a");
        site.routes = vec![strip, replace, plain, blank];

        let config = cached_rules_to_pingap_config(
            &one_site_cache(site),
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");

        let loc = config
            .locations
            .get("site1_route_r1")
            .expect("strip route location");
        assert_eq!(loc.strip_prefix, Some(true));
        assert_eq!(loc.rewrite_path, None);

        let loc = config
            .locations
            .get("site1_route_r2")
            .expect("replace route location");
        // Only `rewrite_path` is set: stripping stays unset, not `Some(false)`,
        // so a config that never opted in keeps the historical behaviour.
        assert_eq!(loc.strip_prefix, None);
        assert_eq!(loc.rewrite_path.as_deref(), Some("/v2"));

        for name in ["site1_route_r3", "site1_route_r4"] {
            let loc = config.locations.get(name).expect("plain route location");
            assert_eq!(loc.strip_prefix, None, "{name} must not strip");
            assert_eq!(loc.rewrite_path, None, "{name} must not replace");
        }
    }

    /// D-5: the route's `Host` override reaches the generated location as
    /// `upstream_host`. An unset value stays `None`, i.e. the client's Host is
    /// forwarded — the behaviour every existing route relies on.
    #[test]
    fn route_upstream_host_reaches_the_location_config() {
        let mut site = site_rules("site1", "mirror.example.com");
        site.upstreams = vec![pool("pool-a", vec![peer("172.17.53.244:5000")])];

        let mut mirror = route("r1", "prefix", "/google", "pool-a");
        mirror.upstream_host = "  www.google.com  ".to_string();
        let plain = route("r2", "prefix", "/api", "pool-a");
        site.routes = vec![mirror, plain];

        let config = cached_rules_to_pingap_config(
            &one_site_cache(site),
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");

        let loc = config
            .locations
            .get("site1_route_r1")
            .expect("mirror route location");
        // Trimmed, so a padded value still builds a valid HeaderValue.
        assert_eq!(loc.upstream_host.as_deref(), Some("www.google.com"));

        let loc = config
            .locations
            .get("site1_route_r2")
            .expect("plain route location");
        assert_eq!(loc.upstream_host, None, "unset keeps the client's Host");
    }

    /// `site_hosts` (the OutsideSite warning's allow-list) is only injected
    /// where the location still serves this site's own origin: normal route
    /// locations and the `/` fallback get the site's names, while a mirror
    /// route (`upstream_host` set) points at a foreign vhost and must carry
    /// an empty set — otherwise every mirrored request would warn.
    #[test]
    fn site_hosts_are_injected_only_for_own_origin_locations() {
        let mut site = site_rules("site1", "mirror.example.com");
        site.alternate_domains = vec!["  www.Mirror.Example.COM  ".into()];
        let mut default_pool = pool("pool-a", vec![peer("172.17.53.244:5000")]);
        default_pool.is_default = true;
        site.upstreams = vec![default_pool];

        let mut mirror = route("r1", "prefix", "/google", "pool-a");
        mirror.upstream_host = "www.google.com".to_string();
        let plain = route("r2", "prefix", "/api", "pool-a");
        site.routes = vec![mirror, plain];

        let config = cached_rules_to_pingap_config(
            &one_site_cache(site),
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");

        let expected: Vec<String> = vec![
            "mirror.example.com".to_string(),
            "www.mirror.example.com".to_string(),
        ];

        // Normal route location: the site's own host list.
        let loc = config
            .locations
            .get("site1_route_r2")
            .expect("plain route location");
        assert_eq!(loc.site_hosts.as_deref(), Some(&expected[..]));

        // Mirror route location: empty set, so no OutsideSite warning.
        let loc = config
            .locations
            .get("site1_route_r1")
            .expect("mirror route location");
        assert_eq!(
            loc.site_hosts.as_deref(),
            Some(&[][..]),
            "a mirror route points at a foreign vhost and must not warn"
        );

        // The `/` fallback location serves the site's own origin: full list.
        let loc = config
            .locations
            .get("site1_loc")
            .expect("fallback location");
        assert_eq!(loc.site_hosts.as_deref(), Some(&expected[..]));
    }

    /// D-6: a site's response replacement policy becomes a `sub_filter` plugin
    /// instance wired into that site's locations, using the key names
    /// `pingap-plugin/src/sub_filter.rs` actually reads.
    #[test]
    fn site_response_replace_generates_a_sub_filter_plugin() {
        let mut site = site_rules("site1", "mirror.example.com");
        let mut default_pool = pool("pool-a", vec![peer("172.17.53.244:5000")]);
        default_pool.is_default = true;
        site.upstreams = vec![default_pool];
        // Deliberately no `ssl_config`: the plugin must appear for a
        // plain-HTTP site too, which is why it is not built inside
        // `site_posture_plugins` (that one returns early without TLS).
        assert!(site.ssl_config.is_none());
        site.response_replace = Some(ResponseReplaceConfig {
            path: "  ^/google/.*  ".to_string(),
            status_codes: vec![200, 404],
            rules: vec![
                ResponseReplaceRule {
                    pattern: "Google".to_string(),
                    replacement: "PingWAF".to_string(),
                    is_regex: false,
                },
                ResponseReplaceRule {
                    pattern: "Go+gle".to_string(),
                    replacement: "PingWAF".to_string(),
                    is_regex: true,
                },
            ],
        });

        let config = cached_rules_to_pingap_config(
            &one_site_cache(site.clone()),
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");

        let conf = config
            .plugins
            .get("site1_sub_filter")
            .expect("per-site sub_filter plugin");
        let value = |key: &str| {
            conf.get(key)
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string()
        };
        assert_eq!(value("category"), "sub_filter");
        assert_eq!(value("path"), "^/google/.*");
        assert_eq!(value("status_codes"), "200,404");
        let filters: Vec<&str> = conf
            .get("filters")
            .and_then(|v| v.as_array())
            .expect("filters array")
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        // `g` is always stated: without it the plugin replaces only the first
        // occurrence. `sub_filter` matches literally, `subs_filter` is the
        // regex directive.
        assert_eq!(
            filters,
            vec![
                "sub_filter 'Google' 'PingWAF' g",
                "subs_filter 'Go+gle' 'PingWAF' g",
            ]
        );

        let fallback = config
            .locations
            .get("site1_loc")
            .expect("fallback location");
        assert!(
            fallback
                .plugins
                .as_ref()
                .expect("plugins")
                .iter()
                .any(|name| name == "site1_sub_filter"),
            "the site's locations must reference the plugin"
        );

        // Without a policy nothing is generated: no dead plugin instance.
        let mut bare = site;
        bare.response_replace = None;
        let config = cached_rules_to_pingap_config(
            &one_site_cache(bare),
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");
        assert!(!config.plugins.contains_key("site1_sub_filter"));
        assert!(
            config
                .locations
                .get("site1_loc")
                .expect("fallback location")
                .plugins
                .as_ref()
                .expect("plugins")
                .iter()
                .all(|name| name != "site1_sub_filter")
        );
    }

    /// The OIDC plugin's configuration is read by the upstream plugin with
    /// `get_str_conf` / `get_str_slice_conf` / `get_duration_conf`, and those
    /// three disagree about types in a way that fails *silently*: a scopes list
    /// written as one joined string comes back empty (and the provider then
    /// refuses every login), a `session_ttl` written as a number is rejected by
    /// `humantime` and falls back to 12 hours, and a `claims_to_headers` array
    /// of tables injects nothing. So this asserts the `toml::Value` *variant*
    /// of every key, not just its value.
    #[test]
    fn site_oidc_generates_a_plugin_with_the_types_the_plugin_reads() {
        let mut site = site_rules("site1", "app.example.com");
        let mut default_pool = pool("pool-a", vec![peer("10.0.0.1:8080")]);
        default_pool.is_default = true;
        site.upstreams = vec![default_pool];
        site.oidc = Some(OidcConfig {
            enabled: true,
            issuer: "https://idp.example.com".to_string(),
            client_id: "pingwaf".to_string(),
            client_secret: "s3cret".to_string(),
            cookie_secret: "0123456789abcdef".to_string(),
            redirect_path: "/oauth2/callback".to_string(),
            logout_path: "/oauth2/logout".to_string(),
            redirect_url: String::new(),
            scopes: vec![
                "openid".to_string(),
                "email".to_string(),
                "profile".to_string(),
            ],
            cookie_name: "pingap_oidc".to_string(),
            session_ttl_seconds: 1800,
            claims_to_headers: vec![
                OidcHeaderClaim {
                    claim: "email".to_string(),
                    header: "X-Auth-Email".to_string(),
                },
                OidcHeaderClaim {
                    claim: "https://example.com/roles".to_string(),
                    header: "X-Auth-Roles".to_string(),
                },
            ],
            access_mode: "require_any".to_string(),
            access_rules: vec![
                OidcAccessRule {
                    claim: "groups".to_string(),
                    operator: "contains".to_string(),
                    value: "waf-admins".to_string(),
                },
                OidcAccessRule {
                    claim: "hd".to_string(),
                    operator: "exists".to_string(),
                    value: String::new(),
                },
            ],
            auth_mode: "both".to_string(),
            path: "/admin".to_string(),
            match_type: "prefix".to_string(),
        });

        let config = cached_rules_to_pingap_config(
            &one_site_cache(site.clone()),
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");

        let conf = config
            .plugins
            .get("site1_oidc")
            .expect("per-site oidc plugin");
        let string = |key: &str| {
            conf.get(key)
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string()
        };
        // The keys `get_str_conf` reads must be strings.
        assert_eq!(string("category"), "oidc");
        assert_eq!(string("issuer"), "https://idp.example.com");
        assert_eq!(string("client_id"), "pingwaf");
        assert_eq!(string("client_secret"), "s3cret");
        assert_eq!(string("cookie_secret"), "0123456789abcdef");
        assert_eq!(string("redirect_path"), "/oauth2/callback");
        assert_eq!(string("logout_path"), "/oauth2/logout");
        // An empty `redirect_url` is stated, not omitted: the generated config
        // has to reconcile with the stored row key by key.
        assert_eq!(string("redirect_url"), "");
        assert_eq!(string("cookie_name"), "pingap_oidc");
        // `session_ttl` goes through `get_duration_conf`, which needs a
        // humantime string. A bare number would silently become 12h.
        assert_eq!(string("session_ttl"), "1800s");
        // The two `get_str_slice_conf` keys must be arrays of strings.
        let array = |key: &str| -> Vec<String> {
            conf.get(key)
                .and_then(|v| v.as_array())
                .expect("array")
                .iter()
                .map(|v| v.as_str().expect("string element").to_string())
                .collect()
        };
        assert_eq!(array("scopes"), vec!["openid", "email", "profile"]);
        assert_eq!(
            array("claims_to_headers"),
            vec![
                "email:X-Auth-Email",
                "https://example.com/roles:X-Auth-Roles"
            ]
        );

        // The gate must sit ahead of the cache in the site's locations, or a
        // cache hit would serve a page without a session.
        let names = config
            .locations
            .get("site1_loc")
            .expect("fallback location")
            .plugins
            .clone()
            .expect("plugins");
        let index = |name: &str| names.iter().position(|entry| entry == name);
        let oidc = index("site1_oidc").expect("oidc must be referenced");
        if let Some(cache) = index(CACHE_PLUGIN_NAME) {
            assert!(oidc < cache, "oidc must run before the cache");
        }
        if let Some(rewrite) = index(REWRITE_PLUGIN_NAME) {
            assert!(rewrite < oidc, "oidc must run after the rewrite");
        }

        // `both` puts two gates on the chain, and the visitor one runs first —
        // so it has to know what belongs to the other. Without these the
        // provider's callback would be gated (the code could never be
        // exchanged) and a visitor holding an OIDC session would be sent back
        // to the local login page on every request.
        let visitor = config
            .plugins
            .get("site1_visitor_auth")
            .expect("both mode registers the visitor gate");
        let visitor_array = |key: &str| -> Vec<String> {
            visitor
                .get(key)
                .and_then(|v| v.as_array())
                .expect("array")
                .iter()
                .map(|v| v.as_str().expect("string element").to_string())
                .collect()
        };
        assert_eq!(
            visitor_array("delegated_paths"),
            vec!["/oauth2/callback", "/oauth2/logout"],
            "the provider's paths must be handed to the OIDC plugin"
        );
        assert_eq!(
            visitor.get("oidc_cookie_name").and_then(|v| v.as_str()),
            Some("pingap_oidc"),
            "the visitor gate must recognise the other kind of session"
        );
        assert_eq!(
            visitor.get("scope_path").and_then(|v| v.as_str()),
            Some("/admin"),
            "outside the OIDC scope the first gate must step aside"
        );
        assert_eq!(
            visitor.get("scope_match_type").and_then(|v| v.as_str()),
            Some("prefix")
        );
        let visitor_index =
            index("site1_visitor_auth").expect("visitor gate referenced");
        assert!(
            visitor_index < oidc,
            "the visitor gate runs first, which is why it needs the delegation"
        );

        // A disabled or absent policy generates nothing at all.
        let mut off = site.clone();
        off.oidc = None;
        let config = cached_rules_to_pingap_config(
            &one_site_cache(off),
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");
        assert!(!config.plugins.contains_key("site1_oidc"));

        let mut disabled = site;
        if let Some(oidc) = disabled.oidc.as_mut() {
            oidc.enabled = false;
        }
        let config = cached_rules_to_pingap_config(
            &one_site_cache(disabled),
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");
        assert!(
            !config.plugins.contains_key("site1_oidc"),
            "a switched-off gate must not be registered"
        );
    }

    #[test]
    fn sni_verify_cert_and_algo_pass_through() {
        let mut site = site_rules("site1", "a.example.com");
        let mut tls_pool = pool("pool-a", vec![peer("https://10.0.0.1:8443")]);
        tls_pool.is_default = true;
        tls_pool.sni = "origin.example.com".to_string();
        tls_pool.verify_cert = Some(false);
        tls_pool.algo = "hash:cookie:session".to_string();
        site.upstreams = vec![tls_pool];

        // A cache restored from the persisted snapshot carries `null`: the
        // default is now strict, so a self-signed origin must opt out
        // explicitly in the control plane.
        let mut snapshot_pool =
            pool("pool-c", vec![peer("https://10.0.0.3:8443")]);
        snapshot_pool.sni = "origin.example.com".to_string();
        snapshot_pool.verify_cert = None;
        site.upstreams.push(snapshot_pool);

        // Strict stays strict: an operator who opted in keeps it.
        let mut strict_pool =
            pool("pool-d", vec![peer("https://10.0.0.4:8443")]);
        strict_pool.sni = "origin.example.com".to_string();
        strict_pool.verify_cert = Some(true);
        site.upstreams.push(strict_pool);

        let mut legacy_pool = pool("pool-b", vec![peer("10.0.0.2:8080")]);
        legacy_pool.algo = "lbconsistenthash".to_string();
        site.upstreams.push(legacy_pool);

        let config = cached_rules_to_pingap_config(
            &one_site_cache(site),
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");

        let tls = config.upstreams.get("pool-a").expect("tls pool");
        assert_eq!(tls.sni.as_deref(), Some("origin.example.com"));
        assert_eq!(tls.verify_cert, Some(false));
        assert_eq!(
            tls.algo.as_deref(),
            Some("hash:cookie:session"),
            "valid hash algo passes through"
        );
        assert_eq!(
            tls.addrs,
            vec!["10.0.0.1:8443"],
            "scheme is stripped from peer addresses"
        );

        assert_eq!(
            config.upstreams.get("pool-b").unwrap().algo,
            None,
            "legacy enum debug names collapse to the round_robin default"
        );

        // A pool with no opinion of its own passes `null` through and is
        // resolved against the deployment default, which the generator
        // states explicitly. The default is strict so a self-signed
        // origin must opt out explicitly.
        assert_eq!(
            config.upstreams.get("pool-c").unwrap().verify_cert,
            None,
            "snapshot null follows the deployment default"
        );
        assert_eq!(
            config.basic.origin_verify_cert,
            Some(true),
            "the deployment default is always stated and defaults to strict"
        );
        assert_eq!(
            config.upstreams.get("pool-d").unwrap().verify_cert,
            Some(true),
            "explicit opt-in keeps strict verification"
        );
    }

    /// The control plane's global switch reaches the generated config, so a
    /// pool that follows the default is verified without touching the pool.
    #[test]
    fn origin_verify_cert_flows_into_the_basic_conf() {
        let mut site = site_rules("site1", "a.example.com");
        let mut pool_a = pool("pool-a", vec![peer("https://10.0.0.1:8443")]);
        pool_a.sni = "origin.example.com".to_string();
        pool_a.verify_cert = None;
        site.upstreams = vec![pool_a];

        let mut cached = one_site_cache(site);
        cached.origin_verify_cert = Some(true);

        let config = cached_rules_to_pingap_config(
            &cached,
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");

        assert_eq!(config.basic.origin_verify_cert, Some(true));
        assert_eq!(
            config.upstreams.get("pool-a").unwrap().verify_cert,
            None,
            "the pool keeps following the default"
        );
    }

    #[test]
    fn sanitize_algo_rejects_unknown_names() {
        assert_eq!(sanitize_algo(""), None);
        assert_eq!(sanitize_algo("round_robin"), None);
        assert_eq!(
            sanitize_algo("least_connections"),
            Some("least_connections".to_string())
        );
        assert_eq!(sanitize_algo("random"), Some("random".to_string()));
        assert_eq!(sanitize_algo("lbconsistenthash"), None);
        assert_eq!(sanitize_algo("hash:"), None);
        assert_eq!(sanitize_algo("hash:bogus"), None);
        assert_eq!(sanitize_algo("hash:ip"), Some("hash:ip".to_string()));
        assert_eq!(sanitize_algo("hash:url"), Some("hash:url".to_string()));
        assert_eq!(sanitize_algo("hash:path"), Some("hash:path".to_string()));
        assert_eq!(
            sanitize_algo("hash:header:x-user"),
            Some("hash:header:x-user".to_string())
        );
        assert_eq!(
            sanitize_algo("hash:cookie:session_id"),
            Some("hash:cookie:session_id".to_string())
        );
        assert_eq!(
            sanitize_algo("hash:query:q"),
            Some("hash:query:q".to_string())
        );
    }

    #[test]
    fn acme_certificate_survives_a_site_without_an_upstream() {
        let mut site = site_rules("site1", "acme.example.com");
        site.upstreams.clear();
        site.ssl_config = Some(acme_ssl());

        let config = cached_rules_to_pingap_config(
            &one_site_cache(site),
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("an ACME certificate is valid work without a proxy location");

        assert!(config.locations.is_empty());
        assert!(config.certificates.contains_key("site1_cert"));
        assert_eq!(
            config
                .servers
                .get("pingwaf")
                .and_then(|server| server.locations.as_ref())
                .map(Vec::len),
            Some(0)
        );
        // The configuration must survive the same parser used by the data
        // plane: a certificate-only site still needs its 80/443 listeners.
        let servers = parse_from_conf(config);
        let addrs: Vec<&str> =
            servers.iter().map(|server| server.addr.as_str()).collect();
        assert!(listens_on(addrs.iter().copied(), 80), "{servers:?}");
        assert!(listens_on(addrs.iter().copied(), 443), "{servers:?}");
    }

    #[test]
    fn empty_cache_and_empty_sites_produce_no_config() {
        assert!(
            cached_rules_to_pingap_config(
                &CachedRules::default(),
                Path::new("/tmp/pingwaf-test-cache")
            )
            .is_none()
        );

        let mut site = site_rules("site1", "");
        site.upstreams = vec![pool("", vec![peer("10.0.0.1:8080")])];
        assert!(
            cached_rules_to_pingap_config(
                &one_site_cache(site),
                Path::new("/tmp/pingwaf-test-cache")
            )
            .is_none()
        );
    }

    /// Startup declines an empty cache, a reload must not: it is how the
    /// last deleted site leaves the running proxy.
    #[test]
    fn reload_of_an_empty_cache_unloads_every_site() {
        let config = convert_cached_rules(
            &CachedRules::default(),
            Path::new("/tmp/pingwaf-test-cache"),
        );
        assert!(config.upstreams.is_empty());
        assert!(config.locations.is_empty());
        assert!(config.certificates.is_empty());
        // Both listeners stay, routing to nothing.
        assert_eq!(config.servers.len(), 2);
        for server in config.servers.values() {
            assert_eq!(server.locations.as_deref(), Some(&[][..]));
        }
        // The document survives the config manager's parse and validation.
        let raw = toml::to_string_pretty(&config).unwrap();
        let parsed = pingap_config::PingapTomlConfig::from_toml(&raw)
            .unwrap()
            .to_pingap_config(true)
            .unwrap();
        assert!(parsed.locations.is_empty());
        assert_eq!(parsed.servers.len(), 2);
    }

    /// A reload that failed must not be taken for applied: the watcher used
    /// to adopt the hash anyway, and the proxy kept its half-reloaded state
    /// until some unrelated push changed the hash again.
    #[test]
    fn failed_reload_is_retried_until_it_applies() {
        let start = Instant::now();
        let mut tracker = ReloadTracker::new(Arc::from("v1"));
        assert!(!tracker.is_due("v1", start));
        assert!(tracker.is_due("v2", start));

        let delay = tracker.failed(Arc::from("v2"), start);
        assert_eq!(delay, RELOAD_POLL_INTERVAL);
        assert_eq!(&*tracker.applied, "v1", "a failed hash is not adopted");
        assert!(
            !tracker.is_due("v2", start),
            "the retry waits out its delay"
        );
        assert!(tracker.is_due("v2", start + delay));

        tracker.succeeded(Arc::from("v2"));
        assert_eq!(&*tracker.applied, "v2");
        assert!(!tracker.is_due("v2", start + delay));
    }

    /// The reload itself reports the step that failed, and the same
    /// configuration without the offending entry applies cleanly.
    #[tokio::test]
    async fn reload_reports_the_failing_step() {
        let manager = pingap_config::new_memory_config_manager("", None);
        let mut config = convert_cached_rules(
            &CachedRules::default(),
            Path::new("/tmp/pingwaf-test-cache"),
        );
        assert!(apply_reload(&manager, config.clone()).await.is_empty());

        config.certificates.insert(
            "broken".to_string(),
            pingap_config::CertificateConf {
                domains: Some("reload-broken.test".to_string()),
                tls_cert: Some("not a certificate".to_string()),
                tls_key: Some("not a key".to_string()),
                ..Default::default()
            },
        );
        let errors = apply_reload(&manager, config.clone()).await;
        assert!(
            errors.iter().any(|error| error.contains("broken")),
            "{errors:?}"
        );

        config.certificates.clear();
        assert!(apply_reload(&manager, config).await.is_empty());
    }

    #[test]
    fn reload_retry_backs_off_and_a_new_config_skips_the_wait() {
        let start = Instant::now();
        let mut tracker = ReloadTracker::new(Arc::from("v1"));
        let delays: Vec<u64> = (0..8)
            .map(|_| tracker.failed(Arc::from("v2"), start).as_secs())
            .collect();
        assert_eq!(delays, [5, 10, 20, 40, 80, 160, 300, 300]);
        assert!(!tracker.is_due("v2", start + Duration::from_secs(299)));

        // A newer push is not held back by the delay earned by the old one,
        // and starts its own backoff from the bottom.
        assert!(tracker.is_due("v3", start));
        assert_eq!(
            tracker.failed(Arc::from("v3"), start),
            RELOAD_POLL_INTERVAL
        );

        // The cache going back to the applied hash still needs a reload: the
        // failed attempt left the proxy between the two.
        assert!(tracker.is_due("v1", start));
        assert_eq!(reload_retry_delay(u32::MAX), RELOAD_RETRY_MAX);
    }

    fn self_signed(domain: &str) -> (String, String) {
        let key = rcgen::KeyPair::generate().expect("key");
        let params = rcgen::CertificateParams::new(vec![domain.to_string()])
            .expect("params");
        let cert = params.self_signed(&key).expect("cert");
        (cert.pem(), key.serialize_pem())
    }

    fn site_ssl(domain: &str) -> SslConfig {
        let (cert_pem, key_pem) = self_signed(domain);
        SslConfig {
            cert_pem,
            key_pem,
            acme_enabled: false,
            acme_email: String::new(),
            acme_challenge_type: String::new(),
            acme_dns_provider: String::new(),
            acme_dns_config: Default::default(),
            min_tls_version: "1.2".to_string(),
            hsts_enabled: false,
            hsts_max_age: 0,
            always_use_https: false,
            enabled: true,
            max_tls_version: String::new(),
            self_signed: false,
            mtls_enabled: false,
            mtls_client_ca: String::new(),
            certificate_id: String::new(),
            mtls_revoked_fingerprints: Vec::new(),
            mtls_organization: String::new(),
            mtls_require_client_cert: None,
            pq_mode: "prefer".to_string(),
            http1_enabled: None,
            http2_enabled: None,
        }
    }

    fn default_certificate_domains(config: &PingapConfig) -> Vec<String> {
        config
            .certificates
            .values()
            .filter(|cert| cert.is_default == Some(true))
            .filter_map(|cert| cert.domains.clone())
            .collect()
    }

    /// A client that sends no SNI (health checks, old scanners) gets the
    /// listener default instead of a refused handshake. The provider registers
    /// exactly one certificate as the default, keyed `*`.
    #[test]
    fn first_certificate_is_the_default_for_no_sni_clients() {
        let mut site = site_rules("site1", "a.example.com");
        site.ssl_config = Some(site_ssl("a.example.com"));
        let config = cached_rules_to_pingap_config(
            &one_site_cache(site),
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");
        let defaults = default_certificate_domains(&config);
        assert_eq!(defaults.len(), 1);
        assert!(defaults[0].contains("a.example.com"));
    }

    /// The default must not depend on HashMap iteration order: the smallest
    /// domain wins, so the certificate a no-SNI client sees is stable across
    /// restarts and config syncs.
    #[test]
    fn the_smallest_domain_is_the_default_certificate() {
        let mut site_a = site_rules("site-a", "a.example.com");
        site_a.ssl_config = Some(site_ssl("a.example.com"));
        let mut site_b = site_rules("site-b", "b.example.com");
        site_b.ssl_config = Some(site_ssl("b.example.com"));
        let mut cached = one_site_cache(site_b);
        cached
            .sites
            .insert(site_a.site_id.clone(), Arc::new(site_a));
        let config = cached_rules_to_pingap_config(
            &cached,
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");
        let defaults = default_certificate_domains(&config);
        assert_eq!(defaults.len(), 1);
        assert!(defaults[0].contains("a.example.com"));
    }

    #[test]
    fn waf_plugin_is_injected_and_referenced_by_every_location() {
        let mut site = site_rules("site1", "a.example.com");
        let mut default_pool = pool("pool1", vec![peer("10.0.0.1:8080")]);
        default_pool.is_default = true;
        site.upstreams = vec![default_pool];
        site.routes = vec![route("r1", "prefix", "/api", "pool1")];
        let config = cached_rules_to_pingap_config(
            &one_site_cache(site),
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");

        let waf = config.plugins.get("pingwaf:waf").expect("waf plugin");
        let category = waf.get("category").and_then(|v| v.as_str());
        assert_eq!(category, Some("waf"));
        // A site without a posture row must land on the documented monitor
        // default, not the plugin's fail-closed parse of an empty mode.
        assert_eq!(waf.get("mode").and_then(|v| v.as_str()), Some("monitor"));

        assert!(config.locations.contains_key("site1_loc"));
        assert!(config.locations.contains_key("site1_route_r1"));
        for (name, loc) in &config.locations {
            assert_eq!(
                loc.plugins.as_deref(),
                Some(
                    [
                        "pingwaf:waf".to_string(),
                        "pingwaf:challenge".to_string(),
                        "pingwaf:rewrite".to_string(),
                        "pingwaf:error_page".to_string(),
                    ]
                    .as_slice()
                ),
                "location {name} must reference the waf and challenge plugins"
            );
        }
    }

    /// The generated WAF plugin states the withheld-body stage timeout, so the
    /// value an operator reads is the one the plugin runs with. No site-level
    /// downstream timeout exists yet, so it is the 30s default.
    #[test]
    fn waf_plugin_states_the_body_stage_timeout() {
        let mut site = site_rules("site1", "a.example.com");
        let mut default_pool = pool("pool1", vec![peer("10.0.0.1:8080")]);
        default_pool.is_default = true;
        site.upstreams = vec![default_pool];

        let config = cached_rules_to_pingap_config(
            &one_site_cache(site),
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");

        let timeout = config
            .plugins
            .get("pingwaf:waf")
            .and_then(|conf| conf.get("body_stage_timeout_secs"))
            .and_then(|value| value.as_integer())
            .expect("the waf plugin must state body_stage_timeout_secs");

        assert_eq!(timeout, 30, "an unset site timeout means 30s");
        assert!(timeout <= 30, "the plugin hard-caps the stage at 30s");

        // Read the value back through the very function the WAF plugin uses
        // (pingap-plugin/src/waf.rs). The distinct fallback makes a typo in
        // the key name fail here instead of silently reverting to the default
        // on the data plane.
        let conf = config
            .plugins
            .get("pingwaf:waf")
            .expect("the waf plugin conf must exist");
        assert_eq!(
            pingap_plugin::get_int_conf_or_default(
                conf,
                "body_stage_timeout_secs",
                7
            ),
            30,
            "the generated key is exactly the one the waf plugin reads"
        );
    }

    /// The resolver mirrors the plugin rule: unset means 30s, a shorter site
    /// timeout wins, anything longer is clamped to the 30s ceiling.
    #[test]
    fn waf_body_stage_timeout_defaults_and_caps_at_30s() {
        assert_eq!(waf_body_stage_timeout_secs(None), 30);
        assert_eq!(
            waf_body_stage_timeout_secs(Some(Duration::from_secs(5))),
            5
        );
        assert_eq!(
            waf_body_stage_timeout_secs(Some(Duration::from_secs(30))),
            30
        );
        assert_eq!(
            waf_body_stage_timeout_secs(Some(Duration::from_secs(120))),
            30
        );
    }

    /// R-06: the resolver never states 0, because the plugin reads 0 as "do
    /// not withhold the body" rather than as the 30s default. A sub-second (or
    /// zero) site timeout therefore floors at the shortest real stage, 1s.
    #[test]
    fn waf_body_stage_timeout_never_states_zero() {
        assert_eq!(
            waf_body_stage_timeout_secs(Some(Duration::from_millis(500))),
            1,
            "a sub-second timeout must not round down to 0 (no withholding)"
        );
        assert_eq!(waf_body_stage_timeout_secs(Some(Duration::ZERO)), 1);
        assert_eq!(
            waf_body_stage_timeout_secs(Some(Duration::from_nanos(1))),
            1
        );
        assert_eq!(
            waf_body_stage_timeout_secs(Some(Duration::from_millis(1999))),
            1
        );
        // The floor does not leak into the other branches.
        assert_eq!(waf_body_stage_timeout_secs(None), 30);
        assert_eq!(
            waf_body_stage_timeout_secs(Some(Duration::from_secs(120))),
            30
        );
    }

    fn cache_rule(enabled: bool) -> pingwaf_agent::cache::CacheRule {
        pingwaf_agent::cache::CacheRule {
            id: "cr1".to_string(),
            name: "static assets".to_string(),
            match_expression: r#"path starts_with "/assets/""#.to_string(),
            edge_ttl_seconds: 300,
            browser_ttl_seconds: 60,
            disk_quota_mb: 0,
            cache_eligible: true,
            cache_key_headers: vec![],
            respect_origin_headers: true,
            stale_while_revalidate_seconds: 0,
            enabled,
        }
    }

    /// The global Server header policy reaches both generated listeners, and
    /// the three modes map onto the config's tri-state.
    /// The runtime provider must spell `default` out as the identity stamp:
    /// returning "no opinion" would let the value captured at startup win
    /// after switching back from custom.
    #[test]
    fn server_header_provider_policy_is_authoritative() {
        assert_eq!(
            Some(pingap_proxy::DEFAULT_SERVER_HEADER.to_string()),
            server_header_policy_for_provider(None)
        );
        assert_eq!(
            Some("edge-1".to_string()),
            server_header_policy_for_provider(Some(
                ServerHeaderPolicy::Custom("edge-1".to_string())
            ))
        );
        assert_eq!(
            None,
            server_header_policy_for_provider(Some(ServerHeaderPolicy::Hidden))
        );
    }

    #[test]
    fn server_header_policy_reaches_both_listeners() {
        let build = |policy: Option<ServerHeaderPolicy>| {
            let mut site = site_rules("site1", "a.example.com");
            let mut default_pool = pool("pool1", vec![peer("10.0.0.1:8080")]);
            default_pool.is_default = true;
            site.upstreams = vec![default_pool];
            let mut cached = one_site_cache(site);
            cached.server_header = policy;
            cached_rules_to_pingap_config(&cached, Path::new("/tmp/cache"))
                .expect("config should build")
        };

        let config =
            build(Some(ServerHeaderPolicy::Custom("edge-1".to_string())));
        for name in ["pingwaf", "pingwaf_tls"] {
            let server = config.servers.get(name).expect("listener");
            assert_eq!(
                Some(ServerHeader::Value("edge-1".to_string())),
                server.server_header,
                "listener {name}"
            );
        }

        let config = build(Some(ServerHeaderPolicy::Hidden));
        for name in ["pingwaf", "pingwaf_tls"] {
            let server = config.servers.get(name).expect("listener");
            assert_eq!(
                Some(ServerHeader::Disabled(false)),
                server.server_header,
                "listener {name}"
            );
        }

        // Unset keeps the historical `server: pingwaf` stamp.
        let config = build(None);
        for name in ["pingwaf", "pingwaf_tls"] {
            let server = config.servers.get(name).expect("listener");
            assert_eq!(None, server.server_header, "listener {name}");
        }
    }

    #[test]
    fn cache_plugin_is_wired_when_a_site_has_cache_rules() {
        let mut site = site_rules("site1", "a.example.com");
        let mut default_pool = pool("pool1", vec![peer("10.0.0.1:8080")]);
        default_pool.is_default = true;
        site.upstreams = vec![default_pool];
        site.cache_rules = vec![cache_rule(true)];
        let config = cached_rules_to_pingap_config(
            &one_site_cache(site),
            Path::new("/var/lib/pingwaf/cache"),
        )
        .expect("config should build");

        let conf = config
            .plugins
            .get("pingwaf:cache")
            .expect("cache plugin must be present");
        assert_eq!(
            conf.get("category").and_then(|v| v.as_str()),
            Some("cache")
        );
        assert_eq!(
            conf.get("directory").and_then(|v| v.as_str()),
            Some("/var/lib/pingwaf/cache")
        );
        for (name, loc) in &config.locations {
            assert_eq!(
                loc.plugins.as_deref(),
                Some(
                    [
                        "pingwaf:waf".to_string(),
                        "pingwaf:challenge".to_string(),
                        "pingwaf:rewrite".to_string(),
                        "pingwaf:error_page".to_string(),
                        "pingwaf:cache".to_string(),
                    ]
                    .as_slice()
                ),
                "location {name} must reference the cache plugin"
            );
        }
    }

    #[test]
    fn response_compression_follows_the_site_setting_on_all_routes() {
        let mut site = site_rules("site1", "a.example.com");
        let mut default_pool = pool("pool1", vec![peer("10.0.0.1:8080")]);
        default_pool.is_default = true;
        site.upstreams = vec![default_pool];
        site.routes = vec![route("assets", "prefix", "/assets", "pool1")];

        for enabled in [false, true, false] {
            if enabled || site.cache_settings.is_some() {
                site.cache_settings =
                    Some(pingwaf_agent::cache::SiteCacheSettings {
                        response_compression_enabled: enabled,
                        ..Default::default()
                    });
            }
            let config = cached_rules_to_pingap_config(
                &one_site_cache(site.clone()),
                Path::new("/var/lib/pingwaf/cache"),
            )
            .expect("config should build");
            assert_eq!(config.locations.len(), 2);
            for (name, location) in &config.locations {
                let plugins = location.plugins.as_ref().expect("site plugins");
                assert_eq!(
                    plugins.iter().any(|plugin| plugin == "pingap:compression"),
                    enabled,
                    "location {name} must follow the site's compression setting"
                );
                assert!(
                    !plugins.iter().any(|plugin| plugin == CACHE_PLUGIN_NAME)
                );
            }
        }
    }

    /// The image optimizer is a per-site plugin: present only when the site
    /// enabled it, registered under a site-scoped name, and wired into the
    /// site's own locations behind the cache.
    #[cfg(feature = "imageoptim")]
    #[test]
    fn image_optimization_plugin_follows_the_site_policy() {
        let mut site = site_rules("site1", "a.example.com");
        let mut default_pool = pool("pool1", vec![peer("10.0.0.1:8080")]);
        default_pool.is_default = true;
        site.upstreams = vec![default_pool];
        site.cache_rules = vec![cache_rule(true)];

        // Unconfigured: no plugin, and no location references one.
        let plain = cached_rules_to_pingap_config(
            &one_site_cache(site.clone()),
            Path::new("/var/lib/pingwaf/cache"),
        )
        .expect("config should build");
        assert!(!plain.plugins.contains_key("site1_image_optim"));

        // Disabled policy: still nothing.
        let mut disabled = site.clone();
        disabled.cache_settings =
            Some(pingwaf_agent::cache::SiteCacheSettings {
                image_optimization: Some(
                    pingwaf_agent::cache::ImageOptimization {
                        enabled: false,
                        formats: vec!["webp".to_string()],
                        png_quality: 90,
                        jpeg_quality: 80,
                        avif_quality: 75,
                        webp_quality: 80,
                        avif_speed: 3,
                    },
                ),
                ..Default::default()
            });
        let off = cached_rules_to_pingap_config(
            &one_site_cache(disabled),
            Path::new("/var/lib/pingwaf/cache"),
        )
        .expect("config should build");
        assert!(!off.plugins.contains_key("site1_image_optim"));

        // Enabled: the plugin carries the site's formats and qualities, and
        // every site location references it after the cache.
        let mut enabled = site;
        enabled.cache_settings =
            Some(pingwaf_agent::cache::SiteCacheSettings {
                image_optimization: Some(
                    pingwaf_agent::cache::ImageOptimization {
                        enabled: true,
                        formats: vec!["avif".to_string(), "webp".to_string()],
                        png_quality: 91,
                        jpeg_quality: 82,
                        avif_quality: 73,
                        webp_quality: 82,
                        avif_speed: 5,
                    },
                ),
                ..Default::default()
            });
        let config = cached_rules_to_pingap_config(
            &one_site_cache(enabled),
            Path::new("/var/lib/pingwaf/cache"),
        )
        .expect("config should build");
        let conf = config
            .plugins
            .get("site1_image_optim")
            .expect("image optimization plugin must be present");
        assert_eq!(
            conf.get("category").and_then(|value| value.as_str()),
            Some("image_optim")
        );
        assert_eq!(
            conf.get("output_types").and_then(|value| value.as_str()),
            Some("avif,webp")
        );
        assert_eq!(
            conf.get("png_quality").and_then(|value| value.as_integer()),
            Some(91)
        );
        assert_eq!(
            conf.get("avif_speed").and_then(|value| value.as_integer()),
            Some(5)
        );
        assert_eq!(
            conf.get("webp_quality")
                .and_then(|value| value.as_integer()),
            Some(82)
        );
        for (name, loc) in &config.locations {
            let plugins = loc.plugins.clone().unwrap_or_default();
            assert!(
                plugins.contains(&"site1_image_optim".to_string()),
                "location {name} must reference the image optimizer"
            );
            let cache =
                plugins.iter().position(|plugin| plugin == "pingwaf:cache");
            let optim = plugins
                .iter()
                .position(|plugin| plugin == "site1_image_optim");
            assert!(
                cache < optim,
                "the optimizer must run after the cache on {name}"
            );
        }
    }

    #[test]
    fn cache_plugin_is_absent_without_enabled_cache_rules() {
        let mut site = site_rules("site1", "a.example.com");
        let mut default_pool = pool("pool1", vec![peer("10.0.0.1:8080")]);
        default_pool.is_default = true;
        site.upstreams = vec![default_pool];
        // Disabled rules must not pull the plugin in.
        site.cache_rules = vec![cache_rule(false)];
        let config = cached_rules_to_pingap_config(
            &one_site_cache(site),
            Path::new("/var/lib/pingwaf/cache"),
        )
        .expect("config should build");

        assert!(!config.plugins.contains_key("pingwaf:cache"));
        for (name, loc) in &config.locations {
            assert_eq!(
                loc.plugins.as_deref(),
                Some(
                    [
                        "pingwaf:waf".to_string(),
                        "pingwaf:challenge".to_string(),
                        "pingwaf:rewrite".to_string(),
                        "pingwaf:error_page".to_string(),
                    ]
                    .as_slice()
                ),
                "location {name} must not reference the cache plugin"
            );
        }
    }

    #[test]
    fn certified_sites_split_plaintext_and_tls_servers() {
        let mut site = site_rules("site1", "a.example.com");
        let mut default_pool = pool("pool1", vec![peer("10.0.0.1:8080")]);
        default_pool.is_default = true;
        site.upstreams = vec![default_pool];
        site.ssl_config = Some(acme_ssl());
        let config = cached_rules_to_pingap_config(
            &one_site_cache(site),
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");

        assert_eq!(config.servers.len(), 2);
        let http = config.servers.get("pingwaf").expect("http server");
        assert_eq!(extract_port(&http.addr), "80");
        assert_eq!(http.ipv6_only, expected_ipv6_only(&http.addr));
        assert_eq!(http.global_certificates, Some(false));
        let tls = config.servers.get("pingwaf_tls").expect("tls server");
        assert_eq!(extract_port(&tls.addr), "443");
        assert_eq!(tls.ipv6_only, expected_ipv6_only(&tls.addr));
        assert_eq!(tls.global_certificates, Some(true));
        let names = tls.locations.as_deref().expect("tls locations");
        assert_eq!(names, http.locations.as_deref().expect("http locations"));
        assert!(names.contains(&"site1_loc".to_string()));
    }

    /// The consumer half of "a shared certificate reaches the edge": the control
    /// plane injects the linked PEM into `SslConfig`, and this translation is
    /// what turns it into the certificate the listener actually serves.
    ///
    /// The site's **own** hostname set is what the certificate is presented for
    /// — a shared PEM is not served under the owner's names — and no ACME task
    /// is attached, because a certificate the site does not own is not the
    /// site's to renew.
    #[test]
    fn an_injected_certificate_pem_is_served_for_the_site_hostnames() {
        let mut site = site_rules("site1", "a.example.com");
        site.alternate_domains = vec!["b.example.com".into()];
        let mut default_pool = pool("pool1", vec![peer("10.0.0.1:8080")]);
        default_pool.is_default = true;
        site.upstreams = vec![default_pool];
        // The shape a linked certificate takes on the wire: a PEM pair and no
        // ACME order of the site's own.
        let mut ssl = acme_ssl();
        ssl.cert_pem = "-----BEGIN CERTIFICATE-----\nLINKED\n".to_string();
        ssl.key_pem = "-----BEGIN PRIVATE KEY-----\nLINKED\n".to_string();
        ssl.acme_enabled = false;
        site.ssl_config = Some(ssl);

        let config = cached_rules_to_pingap_config(
            &one_site_cache(site),
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");

        let cert = config
            .certificates
            .get("site1_cert")
            .expect("the injected PEM is served");
        assert_eq!(
            cert.domains.as_deref(),
            Some("a.example.com,b.example.com")
        );
        assert_eq!(
            cert.tls_cert.as_deref(),
            Some("-----BEGIN CERTIFICATE-----\nLINKED\n")
        );
        assert_eq!(cert.acme, None);
        // ... and the TLS listener exists to serve it.
        assert!(
            config
                .servers
                .get("pingwaf_tls")
                .is_some_and(|server| server.global_certificates == Some(true))
        );
    }

    #[test]
    fn a_generated_self_signed_certificate_is_served_for_the_site() {
        let mut site = site_rules("site1", "a.example.com");
        site.alternate_domains = vec!["www.a.example.com".into()];
        let mut default_pool = pool("pool1", vec![peer("10.0.0.1:8080")]);
        default_pool.is_default = true;
        site.upstreams = vec![default_pool];
        // Exactly the shape the control plane stores for a self-signed site:
        // the issued leaf lands in `cert_pem`, not in an ACME order.
        let alternates: Vec<String> = site
            .alternate_domains
            .iter()
            .map(|domain| domain.to_string())
            .collect();
        let issued = pingwaf_server::site_cert::issue(
            &site.domain,
            &alternates,
            pingwaf_server::site_cert::SITE_CERT_DAYS,
        )
        .expect("a site certificate must be issuable");
        let mut ssl = acme_ssl();
        ssl.cert_pem = issued.cert_pem;
        ssl.key_pem = issued.key_pem;
        ssl.acme_enabled = false;
        ssl.self_signed = true;
        site.ssl_config = Some(ssl);

        let config = cached_rules_to_pingap_config(
            &one_site_cache(site),
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");

        let cert = config
            .certificates
            .get("site1_cert")
            .expect("the generated leaf is served");
        assert_eq!(
            cert.domains.as_deref(),
            Some("a.example.com,www.a.example.com")
        );
        assert_eq!(cert.acme, None, "a self-signed site must not order ACME");
        assert!(
            cert.tls_cert
                .as_deref()
                .is_some_and(|pem| pem.contains("BEGIN CERTIFICATE"))
        );
        assert!(
            config
                .servers
                .get("pingwaf_tls")
                .is_some_and(|server| server.global_certificates == Some(true))
        );
    }

    #[test]
    fn mtls_sites_contribute_their_ca_to_the_tls_listener() {
        let mut site = site_rules("site1", "a.example.com");
        let mut default_pool = pool("pool1", vec![peer("10.0.0.1:8080")]);
        default_pool.is_default = true;
        site.upstreams = vec![default_pool];
        let mut ssl = acme_ssl();
        ssl.mtls_enabled = true;
        ssl.mtls_client_ca = "-----BEGIN CERTIFICATE-----\nCA1\n".to_string();
        site.ssl_config = Some(ssl);
        let mut second = site_rules("site2", "b.example.com");
        second.upstreams = vec![pool("pool2", vec![peer("10.0.0.2:8080")])];
        let mut second_ssl = acme_ssl();
        second_ssl.mtls_enabled = true;
        second_ssl.mtls_client_ca =
            "-----BEGIN CERTIFICATE-----\nCA2".to_string();
        second.ssl_config = Some(second_ssl);
        // A site with the plain TLS posture must not add an anchor.
        let mut plain = site_rules("site3", "c.example.com");
        plain.upstreams = vec![pool("pool3", vec![peer("10.0.0.3:8080")])];
        plain.ssl_config = Some(acme_ssl());

        let mut cache = one_site_cache(site);
        cache.sites.insert("site2".into(), Arc::new(second));
        cache.sites.insert("site3".into(), Arc::new(plain));
        let config = cached_rules_to_pingap_config(
            &cache,
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");

        let tls = config.servers.get("pingwaf_tls").expect("tls server");
        let bundle = tls.client_ca_pem.as_deref().expect("client ca bundle");
        assert!(bundle.contains("CA1"), "{bundle}");
        assert!(bundle.contains("CA2"), "{bundle}");
        // The plaintext listener never verifies client certificates.
        let http = config.servers.get("pingwaf").expect("http server");
        assert_eq!(http.client_ca_pem, None);
    }

    #[test]
    fn sites_without_mtls_leave_client_verification_off() {
        let mut site = site_rules("site1", "a.example.com");
        let mut default_pool = pool("pool1", vec![peer("10.0.0.1:8080")]);
        default_pool.is_default = true;
        site.upstreams = vec![default_pool];
        // mTLS disabled even though an anchor is on file.
        let mut ssl = acme_ssl();
        ssl.mtls_client_ca = "-----BEGIN CERTIFICATE-----\nCA1".to_string();
        site.ssl_config = Some(ssl);

        let config = cached_rules_to_pingap_config(
            &one_site_cache(site),
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");

        let tls = config.servers.get("pingwaf_tls").expect("tls server");
        assert_eq!(tls.client_ca_pem, None);
    }

    #[test]
    fn sites_without_certificates_still_bind_tls() {
        // 443 comes up even with an empty certificate provider: handshakes
        // fail until the first certificate lands, but the port is listening
        // and the certificate takes effect without a restart.
        let mut site = site_rules("site1", "a.example.com");
        let mut default_pool = pool("pool1", vec![peer("10.0.0.1:8080")]);
        default_pool.is_default = true;
        site.upstreams = vec![default_pool];
        let config = cached_rules_to_pingap_config(
            &one_site_cache(site),
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");

        assert_eq!(config.servers.len(), 2);
        let server = config.servers.get("pingwaf").expect("server");
        assert_eq!(extract_port(&server.addr), "80");
        assert_eq!(server.ipv6_only, expected_ipv6_only(&server.addr));
        assert_eq!(server.global_certificates, Some(false));
        let tls = config.servers.get("pingwaf_tls").expect("tls server");
        assert_eq!(extract_port(&tls.addr), "443");
        assert_eq!(tls.ipv6_only, expected_ipv6_only(&tls.addr));
        assert_eq!(tls.global_certificates, Some(true));
    }

    #[test]
    fn low_priority_routes_still_beat_the_site_fallback() {
        // Regression: the fallback location used to carry the auto weight
        // (128), so a route with priority ≤ 127 sorted behind the catch-all
        // `/` location and never matched. The fallback now pins weight 0.
        let mut site = site_rules("site1", "a.example.com");
        let mut default_pool = pool("pool1", vec![peer("10.0.0.1:8080")]);
        default_pool.is_default = true;
        site.upstreams = vec![default_pool];
        let mut routed_pool = pool("pool2", vec![peer("10.0.0.2:8080")]);
        routed_pool.is_default = false;
        site.upstreams.push(routed_pool);
        let mut r = route("r1", "prefix", "/api", "pool2");
        r.priority = Some(1);
        site.routes.push(r);

        let config = cached_rules_to_pingap_config(
            &one_site_cache(site),
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");

        let fallback = config
            .locations
            .get("site1_loc")
            .expect("fallback location");
        assert_eq!(fallback.weight, Some(0));
        let routed = config
            .locations
            .get("site1_route_r1")
            .expect("route location");
        assert_eq!(routed.weight, Some(1));
    }

    #[test]
    fn routes_fall_back_to_the_default_pool_when_theirs_is_empty() {
        let mut site = site_rules("site1", "a.example.com");
        let mut default_pool = pool("pool1", vec![peer("10.0.0.1:8080")]);
        default_pool.is_default = true;
        site.upstreams = vec![default_pool];
        let mut empty_pool = pool("pool2", vec![]);
        empty_pool.is_default = false;
        site.upstreams.push(empty_pool);
        site.routes.push(route("r1", "prefix", "/api", "pool2"));
        let config = cached_rules_to_pingap_config(
            &one_site_cache(site),
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");

        let location = config
            .locations
            .get("site1_route_r1")
            .expect("route location should exist");
        assert_eq!(location.upstream.as_deref(), Some("pool1"));
    }

    #[test]
    fn hsts_and_https_redirect_are_wired_per_site() {
        let mut site = site_rules("site1", "a.example.com");
        site.upstreams = vec![pool("pool1", vec![peer("10.0.0.1:8080")])];
        let mut ssl = acme_ssl();
        ssl.hsts_enabled = true;
        ssl.hsts_max_age = 15_552_000;
        ssl.always_use_https = true;
        site.ssl_config = Some(ssl);

        let config = cached_rules_to_pingap_config(
            &one_site_cache(site),
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");

        let hsts = config.plugins.get("site1_hsts").expect("hsts plugin");
        assert_eq!(
            hsts.get("category").and_then(|v| v.as_str()),
            Some("response_headers")
        );
        let add_headers = hsts
            .get("add_headers")
            .and_then(|v| v.as_array())
            .expect("add_headers list");
        assert_eq!(
            add_headers[0].as_str(),
            Some("Strict-Transport-Security: max-age=15552000")
        );

        let redirect =
            config.plugins.get("site1_https").expect("redirect plugin");
        assert_eq!(
            redirect.get("category").and_then(|v| v.as_str()),
            Some("redirect")
        );
        assert_eq!(
            redirect.get("http_to_https").and_then(|v| v.as_bool()),
            Some(true)
        );
        assert_eq!(
            redirect.get("status").and_then(|v| v.as_integer()),
            Some(301)
        );

        let names = config
            .locations
            .get("site1_loc")
            .and_then(|loc| loc.plugins.clone())
            .unwrap_or_default();
        assert!(names.contains(&"site1_hsts".to_string()), "{names:?}");
        assert!(names.contains(&"site1_https".to_string()), "{names:?}");
    }

    #[test]
    fn hsts_and_redirect_plugins_are_absent_when_not_configured() {
        let mut site = site_rules("site1", "a.example.com");
        site.upstreams = vec![pool("pool1", vec![peer("10.0.0.1:8080")])];
        let mut ssl = acme_ssl();
        ssl.hsts_enabled = true;
        // A zero window means "send no header", not "pin max-age=0".
        ssl.hsts_max_age = 0;
        ssl.always_use_https = false;
        site.ssl_config = Some(ssl);

        let config = cached_rules_to_pingap_config(
            &one_site_cache(site),
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");

        assert!(!config.plugins.contains_key("site1_hsts"));
        assert!(!config.plugins.contains_key("site1_https"));
        let names = config
            .locations
            .get("site1_loc")
            .and_then(|loc| loc.plugins.clone())
            .unwrap_or_default();
        assert!(
            !names
                .iter()
                .any(|name| name.contains("_hsts") || name.contains("_https")),
            "{names:?}"
        );
    }

    fn acme_ssl() -> SslConfig {
        SslConfig {
            cert_pem: String::new(),
            key_pem: String::new(),
            acme_enabled: true,
            acme_email: "admin@example.com".to_string(),
            acme_challenge_type: "AcmeHttp01".to_string(),
            pq_mode: String::new(),
            acme_dns_provider: String::new(),
            acme_dns_config: HashMap::new(),
            min_tls_version: String::new(),
            hsts_enabled: false,
            hsts_max_age: 0,
            always_use_https: false,
            enabled: true,
            max_tls_version: String::new(),
            self_signed: false,
            mtls_enabled: false,
            mtls_client_ca: String::new(),
            certificate_id: String::new(),
            mtls_revoked_fingerprints: vec![],
            mtls_organization: String::new(),
            mtls_require_client_cert: Some(false),
            http1_enabled: Some(true),
            http2_enabled: Some(true),
        }
    }

    #[test]
    fn acme_http01_conf_marks_acme_without_dns_fields() {
        let ssl = acme_ssl();
        let cert = acme_certificate_conf(&ssl, "a.example.com".to_string())
            .expect("plain hostnames issue over http-01");
        assert_eq!(cert.acme.as_deref(), Some("http://admin@example.com"));
        assert_eq!(cert.domains.as_deref(), Some("a.example.com"));
        assert_eq!(cert.dns_challenge, None);
        assert_eq!(cert.dns_provider, None);
    }

    /// Issue #132: while an ACME order is pending the site is served by the
    /// generated leaf (the control plane keeps it as the fallback). The same
    /// entry has to keep the ACME marker, or keeping the site reachable would
    /// silently stop the order from ever completing.
    #[test]
    fn a_fallback_leaf_does_not_disable_the_acme_order() {
        let mut site = site_rules("site1", "sub.example.com");
        site.upstreams = vec![pool("", vec![peer("10.0.0.1:8080")])];
        let mut ssl = acme_ssl();
        ssl.cert_pem = "LEAF".to_string();
        ssl.key_pem = "LEAFKEY".to_string();
        ssl.acme_enabled = true;
        site.ssl_config = Some(ssl);

        let config = cached_rules_to_pingap_config(
            &one_site_cache(site),
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");

        let cert = config
            .certificates
            .get("site1_cert")
            .expect("the fallback leaf is served while the order runs");
        assert_eq!(cert.domains.as_deref(), Some("sub.example.com"));
        assert_eq!(
            cert.tls_cert.as_deref(),
            Some("LEAF"),
            "the leaf must be present, or the handshake has nothing to present"
        );
        assert_eq!(
            cert.acme.as_deref(),
            Some("http://admin@example.com"),
            "keeping the leaf must not drop the pending order"
        );
    }

    #[test]
    fn tls_listener_advertises_http2_when_a_site_enables_it() {
        let mut site = site_rules("site1", "a.example.com");
        site.upstreams = vec![pool("", vec![peer("10.0.0.1:8080")])];
        let mut ssl = acme_ssl();
        ssl.http1_enabled = Some(true);
        ssl.http2_enabled = Some(true);
        site.ssl_config = Some(ssl);

        let config = cached_rules_to_pingap_config(
            &one_site_cache(site),
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");
        let tls = config
            .servers
            .get("pingwaf_tls")
            .expect("the 443 listener is always built");
        // Without these the listener kept pingap's default (h2 off), which is
        // why no site ever negotiated HTTP/2.
        assert_eq!(tls.enabled_h2, Some(true));
        assert_eq!(tls.http1_enabled, Some(true));
    }

    #[test]
    fn tls_listener_leaves_protocols_unset_without_an_https_site() {
        // No site_ssl row at all: the listener must not be pinned to
        // h1=false/h2=false, which pingap-config rejects at startup.
        let mut site = site_rules("site1", "a.example.com");
        site.upstreams = vec![pool("", vec![peer("10.0.0.1:8080")])];
        let config = cached_rules_to_pingap_config(
            &one_site_cache(site),
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");
        let tls = config
            .servers
            .get("pingwaf_tls")
            .expect("the 443 listener is always built");
        assert_eq!(tls.enabled_h2, None);
        assert_eq!(tls.http1_enabled, None);
    }

    #[test]
    fn tls_listener_stays_http11_when_every_site_disables_http2() {
        let mut site = site_rules("site1", "a.example.com");
        site.upstreams = vec![pool("", vec![peer("10.0.0.1:8080")])];
        let mut ssl = acme_ssl();
        ssl.http1_enabled = Some(true);
        ssl.http2_enabled = Some(false);
        site.ssl_config = Some(ssl);

        let config = cached_rules_to_pingap_config(
            &one_site_cache(site),
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");
        let tls = config
            .servers
            .get("pingwaf_tls")
            .expect("the 443 listener is always built");
        assert_eq!(tls.enabled_h2, Some(false));
        assert_eq!(tls.http1_enabled, Some(true));
    }

    #[test]
    fn acme_wildcards_are_skipped_unless_dns01_is_usable() {
        // http-01 cannot validate a wildcard: the order is dropped instead
        // of retried forever.
        let ssl = acme_ssl();
        assert!(
            acme_certificate_conf(&ssl, "*.example.com".to_string()).is_none()
        );
        assert!(
            acme_certificate_conf(
                &ssl,
                "example.com,*.example.com".to_string()
            )
            .is_none()
        );

        // dns-01 with a provider that resolves to no endpoint falls back to
        // http-01, so a wildcard is dropped there too.
        let mut ssl = acme_ssl();
        ssl.acme_challenge_type = "AcmeDns01".to_string();
        ssl.acme_dns_provider = "not-a-provider".to_string();
        assert!(
            acme_certificate_conf(&ssl, "*.example.com".to_string()).is_none()
        );

        // Manual mode renders no DNS challenge either.
        ssl.acme_dns_provider = "manual".to_string();
        assert!(
            acme_certificate_conf(&ssl, "*.example.com".to_string()).is_none()
        );

        // A real provider issues the wildcard through dns-01.
        ssl.acme_dns_provider = "ali".to_string();
        let cert = acme_certificate_conf(&ssl, "*.example.com".to_string())
            .expect("dns-01 issues wildcards");
        assert_eq!(cert.dns_challenge, Some(true));
        assert_eq!(cert.dns_provider.as_deref(), Some("ali"));

        // The unknown-provider fallback still serves plain hostnames.
        ssl.acme_challenge_type = "AcmeDns01".to_string();
        ssl.acme_dns_provider = "not-a-provider".to_string();
        assert!(
            acme_certificate_conf(&ssl, "a.example.com".to_string()).is_some()
        );
    }

    #[test]
    fn acme_dns01_conf_builds_provider_endpoint_with_credentials() {
        let mut ssl = acme_ssl();
        ssl.acme_challenge_type = "AcmeDns01".to_string();
        // "aliyun" is an accepted alias; the canonical name the config
        // carries is "ali".
        ssl.acme_dns_provider = "aliyun".to_string();
        ssl.acme_dns_config
            .insert("access_key_id".to_string(), "AK 1/2".to_string());
        ssl.acme_dns_config
            .insert("access_key_secret".to_string(), "s3cret".to_string());

        let cert = acme_certificate_conf(&ssl, "a.example.com".to_string())
            .expect("ali resolves to an endpoint");
        assert_eq!(cert.dns_challenge, Some(true));
        assert_eq!(cert.dns_provider.as_deref(), Some("ali"));
        let url = cert.dns_service_url.expect("service url");
        assert!(url.starts_with("https://alidns.aliyuncs.com?"), "{url}");
        assert!(url.contains("access_key_id=AK%201%2F2"), "{url}");
        assert!(url.contains("access_key_secret=s3cret"), "{url}");
    }

    #[test]
    fn route53_keeps_apex_and_wildcard_in_one_dns_order() {
        let mut ssl = acme_ssl();
        ssl.acme_challenge_type = "AcmeDns01".to_string();
        ssl.acme_dns_provider = "Route53".to_string();
        ssl.acme_dns_config
            .insert("hosted_zone_id".into(), "/hostedzone/Z123".into());
        let domains = "example.com,*.example.com";
        let cert = acme_certificate_conf(&ssl, domains.into()).unwrap();
        assert_eq!(cert.domains.as_deref(), Some(domains));
        assert_eq!(cert.dns_challenge, Some(true));
        assert_eq!(cert.dns_provider.as_deref(), Some("route53"));
        assert_eq!(
            pingap_config::parse_route53_service_url(
                cert.dns_service_url.as_deref().unwrap()
            )
            .unwrap(),
            Some("Z123".into()),
        );
    }

    #[test]
    fn synced_route53_pem_retains_renewal_configuration() {
        let mut ssl = acme_ssl();
        ssl.acme_enabled = true;
        ssl.acme_challenge_type = "AcmeDns01".into();
        ssl.acme_dns_provider = "route53".into();
        ssl.cert_pem = "issued PEM".into();
        ssl.key_pem = "issued key".into();
        let domains = "example.com,*.example.com";
        let cert = site_certificate_conf(&ssl, domains.into()).unwrap();
        assert_eq!(cert.tls_cert.as_deref(), Some("issued PEM"));
        assert!(cert.acme.is_some());
        assert_eq!(cert.dns_provider.as_deref(), Some("route53"));

        // Every managed provider keeps renewing after the synced PEM comes
        // back, not just Route 53.
        ssl.acme_dns_provider = "cf".into();
        let cert = site_certificate_conf(&ssl, domains.into()).unwrap();
        assert!(cert.acme.is_some());
        assert_eq!(cert.dns_provider.as_deref(), Some("cf"));

        // HTTP-01 certificates are managed the same way. The wildcard domain set
        // cannot be validated over HTTP-01, so use an apex-only set here.
        ssl.acme_challenge_type = "AcmeHttp01".into();
        ssl.acme_dns_provider.clear();
        let cert = site_certificate_conf(&ssl, "example.com".into()).unwrap();
        assert!(cert.acme.is_some());
        assert_eq!(cert.dns_challenge, None);

        ssl.acme_enabled = false;
        let cert = site_certificate_conf(&ssl, domains.into()).unwrap();
        assert_eq!(cert.tls_cert.as_deref(), Some("issued PEM"));
        assert!(cert.acme.is_none());
    }

    #[test]
    fn hurricane_electric_renewal_uses_the_fixed_endpoint() {
        let mut ssl = acme_ssl();
        ssl.acme_challenge_type = "AcmeDns01".into();
        ssl.acme_dns_provider = "Hurricane-Electric".into();
        ssl.acme_dns_config = HashMap::from([
            ("username".into(), "user+issuer@example.com".into()),
            ("password".into(), "pass &+#".into()),
        ]);

        ssl.cert_pem = "issued PEM".into();
        ssl.key_pem = "issued key".into();
        let cert =
            site_certificate_conf(&ssl, "example.com,*.example.com".into())
                .expect("Hurricane Electric ACME config");
        assert!(cert.acme.is_some());
        assert_eq!(cert.tls_cert.as_deref(), Some("issued PEM"));
        assert_eq!(cert.dns_challenge, Some(true));
        assert_eq!(cert.dns_provider.as_deref(), Some("he"));
        assert_eq!(
            pingap_config::parse_he_service_url(
                cert.dns_service_url.as_deref().expect("HE URL")
            )
            .unwrap(),
            ("user+issuer@example.com".into(), "pass &+#".into()),
        );
    }

    #[test]
    fn regional_endpoint_applies_only_to_huawei() {
        let config = HashMap::from([("region".into(), "test-region".into())]);
        for (provider, endpoint) in [
            ("huawei", "https://dns.test-region.myhuaweicloud.com"),
            ("route53", "https://route53.amazonaws.com"),
            ("cf", "https://api.cloudflare.com"),
            ("ali", "https://alidns.aliyuncs.com"),
            ("tencent", "https://dnspod.tencentcloudapi.com"),
        ] {
            assert_eq!(
                acme_dns_service_url(provider, &config).as_deref(),
                Some(endpoint)
            );
        }
    }

    #[test]
    fn acme_dns01_unknown_provider_stays_on_http01() {
        let mut ssl = acme_ssl();
        ssl.acme_challenge_type = "AcmeDns01".to_string();
        ssl.acme_dns_provider = "not-a-provider".to_string();

        let cert = acme_certificate_conf(&ssl, "a.example.com".to_string())
            .expect("unknown providers fall back to http-01");
        assert_eq!(cert.dns_challenge, None);
        assert_eq!(cert.dns_provider, None);
    }

    #[test]
    fn merge_config_state_empty_prev_is_identity() {
        let new_toml = "[certificates.c1]\ntls_key = \"k\"\n";
        assert_eq!(merge_config_state(new_toml, ""), new_toml);
    }

    #[test]
    fn merge_config_state_carries_issued_pems_and_storages() {
        let prev_toml = "\
[certificates.c1]
tls_cert = \"ISSUED\"
tls_key = \"KEY\"

[certificates.c2]
tls_cert = \"UPLOAD\"
tls_key = \"UPKEY\"

[storages.acme]
type = \"file\"
path = \"/tmp/acme\"
";
        let new_toml = "\
[certificates.c1]
acme = \"http://a@example.com\"

[certificates.c2]
tls_cert = \"NEWUPLOAD\"
tls_key = \"NEWKEY\"
";
        let merged = merge_config_state(new_toml, prev_toml)
            .parse::<toml::Table>()
            .expect("merged config must parse");

        let c1 = merged
            .get("certificates")
            .and_then(|v| v.get("c1"))
            .expect("c1 entry");
        assert_eq!(
            c1.get("tls_cert").and_then(|v| v.as_str()),
            Some("ISSUED"),
            "issued pem must be carried over"
        );
        assert_eq!(
            c1.get("tls_key").and_then(|v| v.as_str()),
            Some("KEY"),
            "issued key must be carried over"
        );

        let c2 = merged
            .get("certificates")
            .and_then(|v| v.get("c2"))
            .expect("c2 entry");
        assert_eq!(
            c2.get("tls_cert").and_then(|v| v.as_str()),
            Some("NEWUPLOAD"),
            "fresh upload must win over the previous pem"
        );

        let storages = merged.get("storages").expect("storages section");
        assert_eq!(
            storages
                .get("acme")
                .and_then(|v| v.get("path"))
                .and_then(|v| v.as_str()),
            Some("/tmp/acme")
        );
    }
    #[test]
    fn cache_plugin_is_wired_by_the_type_policy_alone() {
        let mut site = site_rules("site1", "a.example.com");
        site.upstreams = vec![pool("", vec![peer("10.0.0.1:8080")])];
        site.cache_settings = Some(pingwaf_agent::cache::SiteCacheSettings {
            type_policy: Some(pingwaf_agent::cache::CacheTypePolicy {
                web_assets: Some(pingwaf_agent::cache::CacheTypeCategory {
                    enabled: true,
                    edge_ttl_seconds: 3600,
                    browser_ttl_seconds: 60,
                    extensions: vec!["css".to_string()],
                }),
                ..Default::default()
            }),
            ..Default::default()
        });
        let config = cached_rules_to_pingap_config(
            &one_site_cache(site),
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");
        assert!(
            config.plugins.contains_key(CACHE_PLUGIN_NAME),
            "an enabled classification preset must enable the cache plugin"
        );
    }

    #[test]
    fn cache_plugin_is_absent_when_every_policy_category_is_disabled() {
        let mut site = site_rules("site1", "a.example.com");
        site.upstreams = vec![pool("", vec![peer("10.0.0.1:8080")])];
        site.cache_settings = Some(pingwaf_agent::cache::SiteCacheSettings {
            type_policy: Some(pingwaf_agent::cache::CacheTypePolicy {
                web_assets: Some(pingwaf_agent::cache::CacheTypeCategory {
                    enabled: false,
                    edge_ttl_seconds: 3600,
                    browser_ttl_seconds: 60,
                    extensions: vec!["css".to_string()],
                }),
                ..Default::default()
            }),
            ..Default::default()
        });
        let config = cached_rules_to_pingap_config(
            &one_site_cache(site),
            Path::new("/tmp/pingwaf-test-cache"),
        )
        .expect("config should build");
        assert!(!config.plugins.contains_key(CACHE_PLUGIN_NAME));
    }

    #[test]
    fn all_addrs_ipv6_rejects_mixed_families() {
        assert!(all_addrs_ipv6("[::]:80"));
        assert!(all_addrs_ipv6("[::]:80, [2001:db8::1]:80"));
        assert!(!all_addrs_ipv6("0.0.0.0:80"));
        // `IPV6_V6ONLY` is a per-socket option and cannot be applied to a
        // list that also contains an IPv4 listener.
        assert!(!all_addrs_ipv6("[::]:80,0.0.0.0:80"));
        assert!(!all_addrs_ipv6(""));
    }

    #[test]
    fn public_listen_addr_defaults_to_the_dual_stack_wildcard() {
        // `std::env` is process-global; hold the lock while switching keys so
        // no other test observes a half-configured environment.
        static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        const KEYS: [&str; 2] =
            ["PINGWAF_LISTEN_HTTP_ADDR", "PINGWAF_ANALYSIS_HTTP_ADDR"];
        fn clear() {
            for key in KEYS {
                unsafe { std::env::remove_var(key) };
            }
        }
        clear();

        let default = public_listen_addr(KEYS[0], KEYS[1], 80);
        if ipv6_wildcard_bindable() {
            assert_eq!(default, "[::]:80");
        } else {
            // A host with IPv6 disabled must still start.
            assert_eq!(default, "0.0.0.0:80");
        }

        unsafe { std::env::set_var(KEYS[0], "127.0.0.1:8080") };
        assert_eq!(public_listen_addr(KEYS[0], KEYS[1], 80), "127.0.0.1:8080");

        // The older analysis spelling still works, and the newer key wins.
        clear();
        unsafe { std::env::set_var(KEYS[1], "0.0.0.0:8000") };
        assert_eq!(public_listen_addr(KEYS[0], KEYS[1], 80), "0.0.0.0:8000");
        unsafe { std::env::set_var(KEYS[0], "[::1]:8001") };
        assert_eq!(public_listen_addr(KEYS[0], KEYS[1], 80), "[::1]:8001");

        clear();
    }
}
