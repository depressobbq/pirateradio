use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct Config {
    #[serde(default)]
    pub network: NetworkConfig,
    #[serde(default)]
    pub seeds: SeedConfig,
    #[serde(default)]
    pub storage: StorageConfig,
    #[serde(default)]
    pub gateway: GatewayConfig,
    #[serde(default)]
    pub webrtc: WebRtcConfig,
    #[serde(default)]
    pub sneakernet: SneakernetConfig,
    #[serde(default)]
    pub bridge: BridgeConfig,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct NetworkConfig {
    #[serde(alias = "udp_multicast_port", default = "default_udp_port")]
    pub udp_port: u16,
    #[serde(alias = "default_tcp_port", default = "default_tcp_port")]
    pub tcp_port: u16,
    #[serde(alias = "enable_multicast_discovery", default = "default_true")]
    pub enable_multicast: bool,
    #[serde(default)]
    pub is_public: bool,
    #[serde(default)]
    pub public_addr: Option<String>,
    #[serde(default)]
    pub anonymous_mode: bool,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            udp_port: default_udp_port(),
            tcp_port: default_tcp_port(),
            enable_multicast: default_true(),
            is_public: false,
            public_addr: None,
            anonymous_mode: false,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SeedConfig {
    #[serde(default = "default_bootstrap_nodes")]
    pub bootstrap_nodes: Vec<String>,
    #[serde(default = "default_seed_pool_urls")]
    pub seed_pool_urls: Vec<String>,
}

impl Default for SeedConfig {
    fn default() -> Self {
        Self {
            bootstrap_nodes: default_bootstrap_nodes(),
            seed_pool_urls: default_seed_pool_urls(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct StorageConfig {
    #[serde(default = "default_db_path")]
    pub vault_db_path: String,
    #[serde(default = "default_max_cache")]
    pub max_cache_mb: u64,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            vault_db_path: default_db_path(),
            max_cache_mb: default_max_cache(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct GatewayConfig {
    #[serde(default = "default_bind_addr")]
    pub bind_address: String,
    #[serde(default = "default_http_port")]
    pub http_port: u16,
    #[serde(default)]
    pub public_gateway: bool,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            bind_address: default_bind_addr(),
            http_port: default_http_port(),
            public_gateway: false,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct WebRtcConfig {
    #[serde(default = "default_stun_servers")]
    pub stun_servers: Vec<String>,
}

impl Default for WebRtcConfig {
    fn default() -> Self {
        Self {
            stun_servers: default_stun_servers(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SneakernetConfig {
    #[serde(default)]
    pub auto_export_pinned_sites: bool,
    #[serde(default = "default_scan_interval")]
    pub scan_interval_secs: u64,
}

impl Default for SneakernetConfig {
    fn default() -> Self {
        Self {
            auto_export_pinned_sites: false,
            scan_interval_secs: default_scan_interval(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct BridgeConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub services: Vec<BridgeServiceConfig>,
    #[serde(default)]
    pub tunnels: Vec<BridgeTunnelConfig>,
}

impl Default for BridgeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            services: Vec::new(),
            tunnels: Vec::new(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct BridgeServiceConfig {
    #[serde(default)]
    pub name: String,
    pub local_port: u16,
    #[serde(default = "default_bridge_protocol")]
    pub protocol: String,
    #[serde(default = "default_wildcard_handles")]
    pub allowed_handles: Vec<String>,
}

fn default_wildcard_handles() -> Vec<String> {
    vec!["*".to_string()]
}

fn default_bridge_protocol() -> String {
    "both".to_string()
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct BridgeTunnelConfig {
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_tunnel_bind_addr")]
    pub bind_address: String,
    pub local_listen_port: u16,
    #[serde(default = "default_bridge_protocol")]
    pub protocol: String,
    pub target_handle: String,
    #[serde(default)]
    pub target_port: Option<u16>,
}

fn default_tunnel_bind_addr() -> String {
    "127.0.0.1".to_string()
}

// Default field generator functions
fn default_udp_port() -> u16 {
    9999
}
fn default_tcp_port() -> u16 {
    9001
}
fn default_true() -> bool {
    true
}
fn default_db_path() -> String {
    "pirate_node_vault.db".to_string()
}
fn default_max_cache() -> u64 {
    1024
}
fn default_bind_addr() -> String {
    "127.0.0.1".to_string()
}
fn default_http_port() -> u16 {
    8080
}
fn default_bootstrap_nodes() -> Vec<String> {
    vec!["157.245.173.170:9001".to_string()]
}
fn default_seed_pool_urls() -> Vec<String> {
    vec![
        "https://raw.githubusercontent.com/depressobbq/pirateradio/main/public_seeds.json"
            .to_string(),
    ]
}
fn default_stun_servers() -> Vec<String> {
    vec![
        "157.245.173.170:3478".to_string(),
        "stun.l.google.com:19302".to_string(),
    ]
}
fn default_scan_interval() -> u64 {
    5
}

impl Config {
    pub fn load_or_create<P: AsRef<Path>>(path: P) -> Result<Self, Box<dyn std::error::Error>> {
        if path.as_ref().exists() {
            let content = fs::read_to_string(path)?;
            let config: Config = toml::from_str(&content)?;
            Ok(config)
        } else {
            let config = Config::default();
            let content = toml::to_string_pretty(&config)?;
            fs::write(path, content)?;
            println!(
                "[Config] Created default config file at \"config.toml\". Edit this file to customize ports/seeds."
            );
            Ok(config)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config_parses_cleanly() {
        let toml_str = r#"
[network]
udp_port = 9999
tcp_port = 9001
enable_multicast = true

[seeds]
bootstrap_nodes = []
"#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(cfg.network.udp_port, 9999);
        assert!(cfg.bridge.enabled);
        assert!(cfg.bridge.services.is_empty());
        assert!(cfg.bridge.tunnels.is_empty());
        assert!(!cfg.network.is_public);
    }

    #[test]
    fn test_bridge_config_with_services_and_tunnels() {
        let toml_str = r#"
[network]
is_public = true
public_addr = "198.51.100.20:9001"

[bridge]
enabled = true

[[bridge.services]]
name = "Dedicated Minecraft Server"
local_port = 25565
allowed_handles = ["alice", "bob"]

[[bridge.services]]
name = "Open Terraria"
local_port = 7777

[[bridge.tunnels]]
name = "Local Client Tunnel"
local_listen_port = 25565
target_handle = "@alice"
target_port = 25565

[[bridge.tunnels]]
name = "Public Game Relay"
bind_address = "0.0.0.0"
local_listen_port = 27015
target_handle = "charlie"
"#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert!(cfg.network.is_public);
        assert_eq!(
            cfg.network.public_addr.as_deref(),
            Some("198.51.100.20:9001")
        );
        assert!(cfg.bridge.enabled);
        assert_eq!(cfg.bridge.services.len(), 2);
        assert_eq!(cfg.bridge.services[0].name, "Dedicated Minecraft Server");
        assert_eq!(cfg.bridge.services[0].local_port, 25565);
        assert_eq!(cfg.bridge.services[0].allowed_handles, vec!["alice", "bob"]);
        assert_eq!(cfg.bridge.services[1].allowed_handles, vec!["*"]);

        assert_eq!(cfg.bridge.tunnels.len(), 2);
        assert_eq!(cfg.bridge.tunnels[0].bind_address, "127.0.0.1");
        assert_eq!(cfg.bridge.tunnels[0].local_listen_port, 25565);
        assert_eq!(cfg.bridge.tunnels[0].target_handle, "@alice");
        assert_eq!(cfg.bridge.tunnels[0].target_port, Some(25565));

        assert_eq!(cfg.bridge.tunnels[1].bind_address, "0.0.0.0");
        assert_eq!(cfg.bridge.tunnels[1].local_listen_port, 27015);
        assert_eq!(cfg.bridge.tunnels[1].target_port, None);
    }
}
