// ========================================================================= //
// 1. MODULE DECLARATIONS                                                    //
// ========================================================================= //
pub mod apps;
pub mod bridge;
mod config;
pub mod devices;
mod gateway;
mod net;
mod node_state;
mod pns;
mod sneakernet;
mod stun;
mod watchers;

// ========================================================================= //
// 2. IMPORTS & DEPENDENCIES                                                 //
// ========================================================================= //
use config::Config;
use gateway::{build_router, sanitize_fts_query};
use net::{broadcast_event, find_available_port, setup_networking};
use node_state::NodeState;
use pns::ensure_local_handle_claim;
use sneakernet::{run_sneakernet_worker, SneakernetEngine};
use stun::{start_stun_server, DEFAULT_STUN_PORT};
use watchers::run_site_directory_watcher;

use pirate_block::{to_hex, ChannelMessage};
use pirate_transport::TransportEvent;
use std::fs;
use std::sync::{Arc, Mutex};

use pirate_identity::{
    initialize_or_recover_identity_at, try_load_identity_at, IdentityLoadState, SecureIdentity,
};
use pirate_storage::{BlockStore, SqliteVault, VaultConfig};
use std::path::PathBuf;

fn print_cli_help() {
    println!("Usage: pirate-radio [OPTIONS]\n");
    println!("Quick Start:");
    println!("  pirate-radio                          Start a local node (auto-discovers LAN peers)");
    println!("  pirate-radio --join HOST:9001         Start and immediately join a friend's network");
    println!("  pirate-radio --public                 Start as a public relay/seeder (auto-detects IP)\n");
    println!("Options:");
    println!("  --join <ADDR[,ADDR...]>       Join one or more peers (IP:PORT, domain:PORT, or pirate://...)");
    println!("  --bootstrap <ADDR>            Alias for --join");
    println!("  --public                      Run as a public discovery & relay node (auto-detects public IP via STUN)");
    println!("  --public-addr <HOST[:PORT]>   Override advertised public IP/domain (defaults port to --tcp-port)");
    println!("  --anonymous                   Run as an anonymous transport/relay node (ephemeral key, zero personal identity)");
    println!("  --public-gateway              Expose read-only HTTP web portal on 0.0.0.0 (REQUIRES --anonymous)");
    println!("  --port <PORT>                 HTTP gateway bind port [default: config.toml or 8080]");
    println!("  --tcp-port <PORT>             P2P TCP mesh listener port [default: config.toml or 9001]");
    println!("  --udp-port <PORT>             UDP LAN discovery beacon port [default: config.toml or 9999]");
    println!("  --stun-port <PORT>            UDP STUN reflector port [default: 3478]");
    println!("  --db <PATH>                   SQLite vault file path [default: pirate_node_vault.db]");
    println!("  --identity <PATH>             Ed25519 identity key file [default: node_identity.key]");
    println!("  --cli-wizard                  Use interactive terminal wizard instead of Swarm Spaces web onboarding");
    println!("  --bridge-expose <SPEC>        Expose local port (<port> or <name>:<port>)");
    println!("  --bridge-tunnel <SPEC>        Local tunnel (<local_port>:<handle>[:<target_port>])");
    println!("  --bridge-relay <SPEC>         Public 0.0.0.0 relay (<port>:<handle>[:<target_port>])");
    println!("  --kiss <ADDR|DEV>             Attach KISS TNC / LoRa RNode / Reticulum / Bluetooth RFCOMM (host:8001 or /dev/ttyUSB0)");
    println!("  --meshtastic <HOST:4403>      Attach Meshtastic LoRa mesh node (native 0x94 0xC3 stream)");
    println!("  --modem <ADDR>                Attach Hayes AT Dial-Up POTS modem (pair with --modem-dial NUM or --modem-answer)");
    println!("  --modem-dial <NUMBER>         Telephone number to dial via Hayes ATDT");
    println!("  --modem-answer                Wait for incoming POTS RING and auto-answer via ATA");
    println!("  --pipe-transport <CMD>        Attach external KISS/PRLP plugin script via stdin/stdout");
    println!("  -h, --help                    Print this help message");
}

// ========================================================================= //
// 3. NODE RUNTIME ENTRYPOINT (SHARED BY CLI SERVER & SELF-CONTAINED GUI)    //
// ========================================================================= //
pub async fn run_node(
    args: Vec<String>,
    embedded_headless: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    // --------------------------------------------------------------------- //
    // 3a. CLI ARGUMENT PARSING                                              //
    // --------------------------------------------------------------------- //
    let mut cli_join_specs: Vec<String> = Vec::new();
    let mut is_public_node = false;
    let mut custom_public_addr: Option<String> = None;
    let mut cli_anonymous_mode = false;
    let mut cli_public_gateway = false;
    let mut cli_http_port: Option<u16> = None;
    let mut cli_tcp_port: Option<u16> = None;
    let mut cli_udp_port: Option<u16> = None;
    let mut cli_stun_port: u16 = DEFAULT_STUN_PORT;
    let mut cli_db_path: Option<String> = None;
    let mut cli_identity_path = PathBuf::from("node_identity.key");
    let mut use_cli_wizard = false;
    let mut cli_bridge_services: Vec<(String, u16, Vec<String>)> = Vec::new();
    let mut cli_bridge_tunnels: Vec<(String, String, u16, String, u16)> = Vec::new();
    let mut cli_kiss_links: Vec<String> = Vec::new();
    let mut cli_meshtastic_links: Vec<String> = Vec::new();
    let mut cli_modem_addr: Option<String> = None;
    let mut cli_modem_dial: Option<String> = None;
    let mut cli_modem_answer = false;
    let mut cli_pipe_transports: Vec<String> = Vec::new();

    let mut arg_idx = 1;
    while arg_idx < args.len() {
        match args[arg_idx].as_str() {
            "-h" | "--help" => {
                print_cli_help();
                return Ok(());
            }
            "--port" if arg_idx + 1 < args.len() => {
                if let Ok(p) = args[arg_idx + 1].parse::<u16>() {
                    cli_http_port = Some(p);
                }
                arg_idx += 1;
            }
            "--tcp-port" if arg_idx + 1 < args.len() => {
                if let Ok(p) = args[arg_idx + 1].parse::<u16>() {
                    cli_tcp_port = Some(p);
                }
                arg_idx += 1;
            }
            "--udp-port" if arg_idx + 1 < args.len() => {
                if let Ok(p) = args[arg_idx + 1].parse::<u16>() {
                    cli_udp_port = Some(p);
                }
                arg_idx += 1;
            }
            "--stun-port" if arg_idx + 1 < args.len() => {
                if let Ok(p) = args[arg_idx + 1].parse::<u16>() {
                    cli_stun_port = p;
                }
                arg_idx += 1;
            }
            "--db" if arg_idx + 1 < args.len() => {
                cli_db_path = Some(args[arg_idx + 1].clone());
                arg_idx += 1;
            }
            "--identity" if arg_idx + 1 < args.len() => {
                cli_identity_path = PathBuf::from(&args[arg_idx + 1]);
                arg_idx += 1;
            }
            "--cli-wizard" => {
                use_cli_wizard = true;
            }
            "--join" | "--bootstrap" if arg_idx + 1 < args.len() => {
                for part in args[arg_idx + 1].split(',') {
                    let trimmed = part.trim();
                    if !trimmed.is_empty() {
                        cli_join_specs.push(trimmed.to_string());
                    }
                }
                arg_idx += 1;
            }
            "--public" => {
                is_public_node = true;
            }
            "--public-addr" if arg_idx + 1 < args.len() => {
                custom_public_addr = Some(args[arg_idx + 1].clone());
                is_public_node = true;
                arg_idx += 1;
            }
            "--anonymous" => {
                cli_anonymous_mode = true;
            }
            "--public-gateway" => {
                cli_public_gateway = true;
            }
            "--bridge-expose" if arg_idx + 1 < args.len() => {
                let spec = &args[arg_idx + 1];
                if let Some((name_part, port_str)) = spec.split_once(':') {
                    if let Ok(port) = port_str.parse::<u16>() {
                        cli_bridge_services.push((
                            name_part.to_string(),
                            port,
                            vec!["*".to_string()],
                        ));
                    }
                } else if let Ok(port) = spec.parse::<u16>() {
                    cli_bridge_services.push((
                        format!("Service on port {}", port),
                        port,
                        vec!["*".to_string()],
                    ));
                }
                arg_idx += 1;
            }
            "--bridge-tunnel" | "--bridge-relay" if arg_idx + 1 < args.len() => {
                let is_relay = args[arg_idx] == "--bridge-relay";
                let bind_ip = if is_relay { "0.0.0.0" } else { "127.0.0.1" };
                let spec = &args[arg_idx + 1];
                let parts: Vec<&str> = spec.split(':').collect();
                if parts.len() >= 2 {
                    if let Ok(l_port) = parts[0].parse::<u16>() {
                        let target_h = parts[1].trim_start_matches('@').to_string();
                        let t_port = if parts.len() >= 3 {
                            parts[2].parse::<u16>().unwrap_or(l_port)
                        } else {
                            l_port
                        };
                        let name = format!(
                            "CLI {} to @{}:{}",
                            if is_relay { "Relay" } else { "Tunnel" },
                            target_h,
                            t_port
                        );
                        cli_bridge_tunnels.push((
                            name,
                            bind_ip.to_string(),
                            l_port,
                            target_h,
                            t_port,
                        ));
                    }
                }
                arg_idx += 1;
            }
            "--kiss" if arg_idx + 1 < args.len() => {
                cli_kiss_links.push(args[arg_idx + 1].clone());
                arg_idx += 1;
            }
            "--meshtastic" if arg_idx + 1 < args.len() => {
                cli_meshtastic_links.push(args[arg_idx + 1].clone());
                arg_idx += 1;
            }
            "--modem" if arg_idx + 1 < args.len() => {
                cli_modem_addr = Some(args[arg_idx + 1].clone());
                arg_idx += 1;
            }
            "--modem-dial" if arg_idx + 1 < args.len() => {
                cli_modem_dial = Some(args[arg_idx + 1].clone());
                arg_idx += 1;
            }
            "--modem-answer" => {
                cli_modem_answer = true;
            }
            "--pipe-transport" if arg_idx + 1 < args.len() => {
                cli_pipe_transports.push(args[arg_idx + 1].clone());
                arg_idx += 1;
            }
            _ => {}
        }
        arg_idx += 1;
    }

    println!("===========================================================");
    println!("                PIRATE RADIO NODE v0.2.0                   ");
    println!("        Unstoppable Peer-to-Peer Censorship Resistance     ");
    println!("===========================================================");

    // --------------------------------------------------------------------- //
    // 3b. CONFIGURATION & DIRECTORY INITIALIZATION                          //
    // --------------------------------------------------------------------- //
    let cfg = Config::load_or_create("config.toml")?;

    fs::create_dir_all("./radio_out")?;
    fs::create_dir_all("./radio_in")?;
    fs::create_dir_all("./site_in")?;

    // --------------------------------------------------------------------- //
    // 3c. VAULT & IDENTITY SETUP                                            //
    // --------------------------------------------------------------------- //
    let vault_config = VaultConfig {
        max_capacity_bytes: cfg.storage.max_cache_mb * 1024 * 1024,
        db_path: cli_db_path.unwrap_or_else(|| cfg.storage.vault_db_path.clone()),
    };
    let vault = SqliteVault::new(vault_config)?;

    let effective_anonymous = cli_anonymous_mode || cfg.network.anonymous_mode;
    let effective_public_gateway = cli_public_gateway || cfg.gateway.public_gateway;
    if effective_public_gateway && !effective_anonymous {
        return Err(
            "Security Refusal: --public-gateway (publicly accessible HTTP portal) is ONLY permitted when --anonymous is also enabled. Never expose a personal identity node to the public internet."
                .into(),
        );
    }

    let (
        identity,
        handle,
        signed_in,
        needs_onboarding,
        locked_passphrase,
        passphrase_protected,
        saved_handle,
        linked_binding,
    ) = if effective_anonymous {
        println!(
            "[Anonymous] Running in anonymous transport relay mode (ephemeral key, zero personal identity, public_gateway={}).",
            effective_public_gateway
        );
        let anon_id = SecureIdentity::generate()?;
        (
            anon_id,
            "anonymous_relay".to_string(),
            false,
            false,
            false,
            false,
            None,
            None,
        )
    } else if use_cli_wizard {
        let (id, h) = initialize_or_recover_identity_at(&cli_identity_path)?;
        (id, h.clone(), true, false, false, false, Some(h), None)
    } else {
        match try_load_identity_at(&cli_identity_path)? {
            IdentityLoadState::Loaded {
                identity,
                handle,
                passphrase_protected,
                linked_binding,
            } => {
                let now = devices::now_unix_secs();
                let is_expired = linked_binding
                    .as_ref()
                    .and_then(|b| b.expires_at)
                    .map(|exp| now >= exp)
                    .unwrap_or(false);
                if is_expired {
                    println!(
                        "[Identity] Temporary linked device session for '@{}' has expired — sign in or re-link in Swarm Spaces.",
                        handle
                    );
                    let guest = SecureIdentity::generate()?;
                    (
                        guest,
                        "signed_out".to_string(),
                        false,
                        true,
                        false,
                        false,
                        None,
                        None,
                    )
                } else {
                    if let Some(ref lb) = linked_binding {
                        println!(
                            "[Identity] Loaded linked device '{}' for sovereign identity '@{}' (root {}...)",
                            lb.device_name,
                            lb.root_handle,
                            &lb.root_pubkey[..12.min(lb.root_pubkey.len())]
                        );
                    } else {
                        println!(
                            "[Identity] Loaded sovereign identity '@{}' from {}",
                            handle,
                            cli_identity_path.display()
                        );
                    }
                    (
                        *identity,
                        handle.clone(),
                        true,
                        false,
                        false,
                        passphrase_protected,
                        Some(handle),
                        linked_binding,
                    )
                }
            }
            IdentityLoadState::LockedPassphrase { handle, .. } => {
                println!(
                    "[Identity] Found passphrase-protected identity '@{}' — unlock it in Swarm Spaces.",
                    handle
                );
                let guest = SecureIdentity::generate()?;
                (
                    guest,
                    "signed_out".to_string(),
                    false,
                    false,
                    true,
                    false,
                    Some(handle),
                    None,
                )
            }
            IdentityLoadState::NeedsOnboarding => {
                println!(
                    "[Onboarding] No identity file found at {} — starting Swarm Spaces interactive onboarding!",
                    cli_identity_path.display()
                );
                let guest = SecureIdentity::generate()?;
                (
                    guest,
                    "signed_out".to_string(),
                    false,
                    true,
                    false,
                    false,
                    None,
                    None,
                )
            }
        }
    };

    // Derive clean 64-character hex string from Ed25519 public key bytes
    let node_id = to_hex(&identity.signing_key.verifying_key().to_bytes());

    // --------------------------------------------------------------------- //
    // 3d. NODE STATE & PNS INITIALIZATION                                   //
    // --------------------------------------------------------------------- //
    let mut initial_state = NodeState::new(
        vault,
        node_id.clone(),
        identity.clone(),
        handle.clone(),
    );
    initial_state.identity_path = cli_identity_path.clone();
    initial_state.signed_in = signed_in;
    initial_state.needs_onboarding = needs_onboarding;
    initial_state.locked_passphrase = locked_passphrase;
    initial_state.passphrase_protected = passphrase_protected;
    initial_state.saved_handle = saved_handle;
    let is_linked_startup = linked_binding.is_some();
    initial_state.linked_binding = linked_binding;
    initial_state.anonymous_mode = effective_anonymous;
    initial_state.public_gateway = effective_public_gateway;

    let state = Arc::new(Mutex::new(initial_state));

    if signed_in && !is_linked_startup && !effective_anonymous {
        ensure_local_handle_claim(&state, &handle, &identity).await;
    }
    let base_tcp_port = cli_tcp_port.unwrap_or(cfg.network.tcp_port);
    let actual_tcp_port = find_available_port(base_tcp_port).await;
    let lan_ip = stun::discover_lan_ip();

    let effective_is_public = is_public_node || cfg.network.is_public;
    let mut effective_public_addr = custom_public_addr
        .clone()
        .or_else(|| cfg.network.public_addr.clone())
        .and_then(|s| net::normalize_peer_spec(&s, actual_tcp_port));

    if effective_is_public && effective_public_addr.is_none() {
        println!("[Public] Auto-detecting reachable IP address via STUN...");
        if let Some(wan_ip) = stun::discover_public_ip(&cfg.webrtc.stun_servers).await {
            let detected = format!("{}:{}", wan_ip, actual_tcp_port);
            println!("[Public] Detected public WAN address: {}", detected);
            effective_public_addr = Some(detected);
        } else if let Some(lip) = lan_ip {
            let fallback = format!("{}:{}", lip, actual_tcp_port);
            println!(
                "[Public] STUN unreachable; advertising LAN mesh address: {} (use --public-addr HOST:PORT to override)",
                fallback
            );
            effective_public_addr = Some(fallback);
        }
    }

    if effective_is_public {
        let mut guard = state.lock().unwrap();
        guard.is_public = true;
        guard.public_addr = effective_public_addr.clone();
    }

    // Resolve all bootstrap targets: CLI --join / --bootstrap + config.toml DNS/IP seeds
    // + dynamic remote seed pool URLs + cached public_nodes.json
    let mut resolved_seeds: Vec<std::net::SocketAddr> = Vec::new();
    let mut raw_seed_specs: Vec<String> = cli_join_specs.clone();
    raw_seed_specs.extend(cfg.seeds.bootstrap_nodes.iter().cloned());
    for pool_url in &cfg.seeds.seed_pool_urls {
        let fetched = net::fetch_seed_pool_url(pool_url).await;
        if !fetched.is_empty() {
            println!(
                "[Seeds] Loaded {} public relay seed(s) from {}",
                fetched.len(),
                pool_url
            );
            raw_seed_specs.extend(fetched);
        }
    }
    for entry in net::load_public_nodes() {
        if entry.node_id != node_id {
            raw_seed_specs.push(entry.public_addr);
        }
    }
    let self_pub_resolved = match effective_public_addr.as_deref() {
        Some(spec) => net::resolve_peer_spec(spec, actual_tcp_port).await.ok(),
        None => None,
    };
    for spec in raw_seed_specs {
        match net::resolve_peer_spec(&spec, 9001).await {
            Ok(sa) => {
                if self_pub_resolved == Some(sa) {
                    continue;
                }
                if !resolved_seeds.contains(&sa) {
                    resolved_seeds.push(sa);
                }
            }
            Err(e) => {
                eprintln!("[Seeds] Skipping unresolved peer '{}': {}", spec, e);
            }
        }
    }
    let bootstrap_target = resolved_seeds.first().copied();
    let effective_udp_port = cli_udp_port.unwrap_or(cfg.network.udp_port);
    setup_networking(
        &state,
        bootstrap_target,
        resolved_seeds,
        actual_tcp_port,
        effective_udp_port,
        cfg.network.enable_multicast,
    )
    .await?;

    // --------------------------------------------------------------------- //
    // 3d1. ATTACH OPTIONAL SECONDARY TRANSPORTS (KISS/LoRa/Meshtastic/POTS) //
    // --------------------------------------------------------------------- //
    {
        let hub = {
            let guard = state.lock().unwrap();
            Arc::clone(&guard.transport_hub)
        };
        for (idx, spec) in cli_kiss_links.iter().enumerate() {
            let clean = spec.trim();
            let res = if clean.starts_with('/') || clean.to_uppercase().starts_with("COM") {
                pirate_transport::KissTransportAdapter::open_serial_device(clean, 220)
            } else {
                let target = clean
                    .trim_start_matches("tcp://")
                    .trim_start_matches("rns://")
                    .trim_start_matches("kiss://");
                pirate_transport::KissTransportAdapter::connect_tcp(target, 220).await
            };
            match res {
                Ok(adapter) => {
                    let is_bt = clean.contains("rfcomm");
                    let peer = if is_bt {
                        pirate_transport::PeerAddress::Bluetooth(clean.to_string())
                    } else if clean.starts_with('/') || clean.to_uppercase().starts_with("COM") {
                        pirate_transport::PeerAddress::Serial(clean.to_string())
                    } else {
                        pirate_transport::PeerAddress::Reticulum(clean.to_string())
                    };
                    let kind = if is_bt { "Bluetooth RFCOMM (KISS)" } else { "KISS TNC / LoRa RNode" };
                    println!("[Transport] Attached {} link: {}", kind, adapter.label());
                    hub.register(
                        format!("kiss_{}", idx),
                        kind,
                        clean.to_string(),
                        pirate_transport::BandwidthClass::LowBandwidth,
                        adapter.mtu(),
                        peer,
                        Arc::new(adapter),
                    )
                    .await;
                }
                Err(e) => eprintln!("[Transport] Failed to attach KISS link '{}': {}", clean, e),
            }
        }
        for (idx, spec) in cli_meshtastic_links.iter().enumerate() {
            let target = spec.trim().trim_start_matches("mesh://");
            match pirate_transport::MeshtasticTransportAdapter::connect_tcp(target).await {
                Ok(adapter) => {
                    println!("[Transport] Attached Meshtastic LoRa mesh: {}", adapter.label());
                    hub.register(
                        format!("mesh_{}", idx),
                        "Meshtastic LoRa Mesh",
                        target.to_string(),
                        pirate_transport::BandwidthClass::LowBandwidth,
                        pirate_transport::meshtastic::MESHTASTIC_SAFE_MTU,
                        pirate_transport::PeerAddress::Meshtastic(target.to_string()),
                        Arc::new(adapter),
                    )
                    .await;
                }
                Err(e) => eprintln!("[Transport] Failed to attach Meshtastic '{}': {}", target, e),
            }
        }
        if let Some(ref modem_target) = cli_modem_addr {
            let mode = if let Some(ref num) = cli_modem_dial {
                Some(pirate_transport::HayesMode::Dial(num.clone()))
            } else if cli_modem_answer {
                Some(pirate_transport::HayesMode::AutoAnswer)
            } else {
                None
            };
            if let Some(hmode) = mode {
                let target = modem_target.trim().trim_start_matches("modem://");
                match pirate_transport::KissTransportAdapter::connect_hayes_tcp(target, hmode, 256)
                    .await
                {
                    Ok(adapter) => {
                        println!("[Transport] POTS Dial-Up Modem connected: {}", adapter.label());
                        hub.register(
                            "pots_modem_0",
                            "Hayes AT POTS Dial-Up Modem",
                            target.to_string(),
                            pirate_transport::BandwidthClass::LowBandwidth,
                            adapter.mtu(),
                            pirate_transport::PeerAddress::Serial(target.to_string()),
                            Arc::new(adapter),
                        )
                        .await;
                    }
                    Err(e) => eprintln!("[Transport] Hayes AT Modem '{}' failed: {}", target, e),
                }
            }
        }
        for (idx, cmd) in cli_pipe_transports.iter().enumerate() {
            match pirate_transport::PipeTransportAdapter::spawn(cmd, 256) {
                Ok(adapter) => {
                    println!("[Transport] Attached external pipe plugin: {}", adapter.label());
                    hub.register(
                        format!("pipe_{}", idx),
                        "External Pipe Plugin (KISS/PRLP)",
                        cmd.clone(),
                        pirate_transport::BandwidthClass::LowBandwidth,
                        256,
                        pirate_transport::PeerAddress::Physical(cmd.clone()),
                        Arc::new(adapter),
                    )
                    .await;
                }
                Err(e) => eprintln!("[Transport] Failed to start pipe plugin '{}': {}", cmd, e),
            }
        }
    }

    // --------------------------------------------------------------------- //
    // 3d2. BOOTSTRAP LAN BRIDGE SERVICES & TUNNELS FROM CONFIG & CLI        //
    // --------------------------------------------------------------------- //
    {
        let bridge = {
            let guard = state.lock().unwrap();
            Arc::clone(&guard.bridge)
        };
        bridge.bootstrap_from_config(&cfg.bridge, &state).await;

        for (name, port, handles) in cli_bridge_services {
            bridge.expose_service(name, port, handles).await;
        }
        for (name, bind_ip, l_port, tgt_h, tgt_p) in cli_bridge_tunnels {
            let _ = bridge
                .start_tunnel_with_bind(name, &bind_ip, l_port, tgt_h, tgt_p, Arc::clone(&state))
                .await;
        }
    }

    // --------------------------------------------------------------------- //
    // 3d3. SOVEREIGN STUN NAT TRAVERSAL SERVER                              //
    // --------------------------------------------------------------------- //
    tokio::spawn(async move {
        let _ = start_stun_server(cli_stun_port).await;
    });

    // --------------------------------------------------------------------- //
    // 3e. BACKGROUND WORKERS & WATCHERS                                     //
    // --------------------------------------------------------------------- //
    let state_watcher = Arc::clone(&state);
    tokio::spawn(async move {
        run_site_directory_watcher(state_watcher).await;
    });

    let state_sneakernet = Arc::clone(&state);
    let sneakernet_interval = cfg.sneakernet.scan_interval_secs;
    tokio::spawn(async move {
        run_sneakernet_worker(state_sneakernet, sneakernet_interval).await;
    });

    // Prune expired messages on startup according to retention policy
    {
        let guard = state.lock().unwrap();
        match guard.vault.prune_expired_messages(30, 180) {
            Ok(count) if count > 0 => {
                println!("[Retention] Pruned {} expired messages on startup", count);
            }
            Ok(_) => {}
            Err(e) => eprintln!("[Retention] Startup message pruning failed: {}", e),
        }
    }

    // Background hourly message retention cleanup sweeper
    let state_retention = Arc::clone(&state);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(3600));
        loop {
            interval.tick().await;
            let res = {
                let guard = state_retention.lock().unwrap();
                guard.vault.prune_expired_messages(30, 180)
            };
            if let Ok(count) = res {
                if count > 0 {
                    println!("[Retention] Cleaned up {} expired chat messages", count);
                }
            }
        }
    });

    // --------------------------------------------------------------------- //
    // 3f. HTTP GATEWAY ROUTER & SERVER                                      //
    // --------------------------------------------------------------------- //
    let gateway_port = find_available_port(cli_http_port.unwrap_or(cfg.gateway.http_port)).await;
    let app = build_router(Arc::clone(&state));

    let effective_bind_ip = if effective_public_gateway && effective_anonymous {
        if cfg.gateway.bind_address == "127.0.0.1" || cfg.gateway.bind_address == "localhost" {
            "0.0.0.0".to_string()
        } else {
            cfg.gateway.bind_address.clone()
        }
    } else {
        cfg.gateway.bind_address.clone()
    };
    let gateway_addr = format!("{}:{}", effective_bind_ip, gateway_port);
    let listener = tokio::net::TcpListener::bind(&gateway_addr).await?;
    println!(
        "[Gateway] {} active at http://{}",
        if effective_public_gateway {
            "Public Read-Only Anonymous Web Gateway"
        } else if effective_anonymous {
            "Local Anonymous Relay Gateway"
        } else {
            "Sovereign Swarm Spaces & Portal"
        },
        gateway_addr
    );

    if signed_in && !effective_anonymous {
        net::broadcast_local_profile(&state).await;
    }

    if effective_is_public && (signed_in || effective_anonymous) {
        let my_entry = {
            let guard = state.lock().unwrap();
            let spaces = guard.vault.get_all_spaces().unwrap_or_default();
            let pub_spaces = spaces
                .into_iter()
                .filter(|s| s.is_public)
                .map(|s| pirate_block::PublicSpaceSummary {
                    id: s.id,
                    name: s.name,
                    icon: s.icon,
                    banner: s.banner,
                    description: s.description,
                    member_count: 1,
                    theme: s.theme,
                })
                .collect();
            let p_addr = effective_public_addr
                .clone()
                .or_else(|| lan_ip.map(|ip| format!("{}:{}", ip, actual_tcp_port)))
                .unwrap_or_else(|| format!("127.0.0.1:{}", actual_tcp_port));
            let mut entry = pirate_block::PublicNodeEntry {
                node_id: guard.node_id.clone(),
                handle: guard.handle.clone(),
                public_addr: p_addr,
                is_gateway: true,
                spaces: pub_spaces,
                last_seen: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
                signature: String::new(),
            };
            entry.sign(&guard.identity.signing_key);
            entry
        };
        crate::net::record_public_node(&my_entry);
        let ann = pirate_transport::TransportEvent::PublicNodeAnnounce { entry: my_entry };
        crate::net::broadcast_event(&state, &ann).await;
        println!(
            "[Discovery] Public node mode active: registered in {} and announced to swarm.",
            crate::net::PUBLIC_REGISTRY_FILE
        );
    }

    println!("\n-----------------------------------------------------------");
    if effective_anonymous && effective_public_gateway {
        println!("  Mode              : PUBLIC ANONYMOUS WEB GATEWAY (Read-Only HTTP on 0.0.0.0)");
    } else if effective_anonymous {
        println!("  Mode              : ANONYMOUS TRANSPORT RELAY (Zero personal identity)");
    } else if !signed_in {
        println!("  Interactive Setup : http://{}/  (Create or Sign In to your identity)", gateway_addr);
    }
    println!("  Open Swarm Spaces : http://{}/", gateway_addr);
    println!("  Open App Portal   : http://{}/portal", gateway_addr);
    if let Some(ref pub_a) = effective_public_addr {
        println!("  Public Invite     : ./start.sh --join {}", pub_a);
        println!("  Firewall / Router : Forward TCP {} (optional UDP {} for STUN)", actual_tcp_port, cli_stun_port);
    } else if let Some(lip) = lan_ip {
        println!("  LAN Invite        : ./start.sh --join {}:{}", lip, actual_tcp_port);
    }
    println!("-----------------------------------------------------------\n");

    tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, app).await {
            eprintln!("[Gateway] Server error: {e}");
        }
    });

    if embedded_headless {
        std::future::pending::<()>().await;
        return Ok(());
    }

    // --------------------------------------------------------------------- //
    // 3g. INTERACTIVE CLI REPL                                              //
    // --------------------------------------------------------------------- //
    println!("Type 'help' for available commands.\n");

    loop {
        print!("pirate> ");
        std::io::Write::flush(&mut std::io::stdout())?;
        let mut input = String::new();
        let bytes_read = std::io::stdin().read_line(&mut input)?;
        if bytes_read == 0 {
            println!("\n[Node] Running in headless mode (stdin closed). Press Ctrl+C to stop.");
            let _ = tokio::signal::ctrl_c().await;
            println!("\nShutting down Pirate Radio node...");
            break;
        }
        let cmd = input.trim();

        if cmd.eq_ignore_ascii_case("exit") || cmd.eq_ignore_ascii_case("quit") {
            println!("Shutting down Pirate Radio node...");
            break;
        } else if cmd.eq_ignore_ascii_case("help") {
            println!("Available commands:");
            println!("  help             - Display this help message");
            println!("  status           - Display complete node telemetry & status");
            println!("  domains          - List all sovereign domains hosted by this identity");
            println!("  peers            - Display connected swarm peers & DHT health metrics");
            println!("  connect <addr>   - Connect directly to a peer (e.g. connect 192.168.1.50:9001)");
            println!("  channels         - List active P2P discussion channels");
            println!("  board [channel]  - Read messages from P2P community forum");
            println!("  post <ch> <msg>  - Broadcast signed message to P2P channel");
            println!("  search <query>   - Full-text search stored content blocks in vault");
            println!("  resolve <handle> - Inspect cryptographic PNS metadata & verify signatures");
            println!("  pin <handle>     - Pin content block to resist LRU eviction");
            println!("  unpin <handle>   - Unpin content block");
            println!("  export [handle]  - Create compressed BBS pack in ./radio_out/");
            println!("  exit / quit      - Shutdown node");
        } else if cmd.eq_ignore_ascii_case("domains") {
            let guard = state.lock().unwrap();
            let my_pubkey = guard.identity.signing_key.verifying_key().to_bytes();
            let all_claims = guard.vault.get_all_pns_claims().unwrap_or_default();
            let my_domains: Vec<_> = all_claims
                .iter()
                .filter(|c| c.owner_pubkey == my_pubkey)
                .collect();
            println!("===========================================================");
            println!("                 SOVEREIGN HOSTED DOMAINS                  ");
            println!("Identity Handle:     @{}", guard.handle);
            println!("Owner Public Key:    {}", to_hex(&my_pubkey));
            println!("===========================================================");
            if my_domains.is_empty() {
                println!("No domains currently registered. Drop folders into ./site_in/<domain>/");
            } else {
                for d in &my_domains {
                    let is_primary = d.handle == guard.handle;
                    let tag = if is_primary { " [PRIMARY IDENTITY]" } else { " [HOSTED DOMAIN]" };
                    println!(
                        "  /{:<18} (Seq: {}, Root: {}...){}",
                        d.handle,
                        d.sequence,
                        &to_hex(&d.hash)[..8],
                        tag
                    );
                }
            }
            println!("===========================================================");
            println!("Total Domains Owned: {}", my_domains.len());
            println!("Directory root: ./site_in/<domain_name>/");
            println!("===========================================================");
        } else if cmd.eq_ignore_ascii_case("status") {
            let guard = state.lock().unwrap();
            let stats = guard.stats();
            println!("===========================================================");
            println!("                 PIRATE RADIO NODE TELEMETRY               ");
            println!("===========================================================");
            println!("Node Handle:         {}", handle);
            println!("Node ID:             {}", stats.node_id);
            println!("Vector Clock:        {}", stats.clock_state);
            println!(
                "Transport Status:    {}",
                if stats.transport_active {
                    "ACTIVE"
                } else {
                    "DISCONNECTED"
                }
            );
            println!(
                "Vault Storage:       {} blocks ({} KB)",
                stats.block_count,
                stats.vault_size_bytes / 1024
            );
            println!("PNS Claims Cached:   {}", stats.pns_claim_count);
            println!("===========================================================");
        } else if cmd.starts_with("connect ") {
            let addr_spec = cmd.trim_start_matches("connect ").trim();
            if addr_spec.is_empty() {
                println!("Usage: connect <ip:port>");
            } else {
                match crate::net::connect_to_peer(&state, addr_spec).await {
                    Ok(addr) => println!("[Transport] Successfully connected & shook hands with {}", addr),
                    Err(e) => eprintln!("[Transport] {}", e),
                }
            }
        } else if cmd.eq_ignore_ascii_case("peers") {
            let guard = state.lock().unwrap();
            let peer_list = guard.dht.get_all_peer_health();
            println!("===========================================================");
            println!("             CONNECTED SWARM PEERS & DHT HEALTH            ");
            println!("===========================================================");
            if peer_list.is_empty() {
                println!("No peers currently known or connected in local DHT.");
            } else {
                println!(
                    "{:<28} {:<10} {:<8} LAST SEEN",
                    "PEER ADDRESS", "SCORE", "FAILS"
                );
                println!("-----------------------------------------------------------");
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                for peer in &peer_list {
                    let elapsed = now.saturating_sub(peer.last_seen);
                    let score_str = format!("{}/100", peer.score);
                    let seen_str = format!("{}s ago", elapsed);
                    println!(
                        "{:<28} {:<10} {:<8} {}",
                        peer.address, score_str, peer.fail_count, seen_str
                    );
                }
                println!("===========================================================");
                println!("Total active peers: {}", peer_list.len());
            }
            println!("===========================================================");
        } else if cmd.eq_ignore_ascii_case("channels") {
            let guard = state.lock().unwrap();
            match guard.vault.get_all_channels() {
                Ok(mut channels) => {
                    if !channels.contains(&"general".to_string()) {
                        channels.insert(0, "general".to_string());
                    }
                    println!("===========================================================");
                    println!("                 ACTIVE P2P DISCUSSION CHANNELS            ");
                    println!("===========================================================");
                    for ch in channels {
                        let count = guard
                            .vault
                            .get_channel_messages(&ch, 1000)
                            .map(|m| m.len())
                            .unwrap_or(0);
                        println!("  #{} ({} messages cached)", ch, count);
                    }
                    println!("===========================================================");
                }
                Err(e) => eprintln!("[P2P Board] Failed to query channels: {}", e),
            }
        } else if cmd.starts_with("board") {
            let raw = cmd.trim_start_matches("board").trim();
            let target_ch = if raw.is_empty() {
                "general"
            } else {
                raw.trim_start_matches('#')
            };
            let guard = state.lock().unwrap();
            match guard.vault.get_channel_messages(target_ch, 50) {
                Ok(messages) => {
                    println!("===========================================================");
                    println!("                P2P COMMUNITY BOARD: #{}", target_ch);
                    println!("===========================================================");
                    if messages.is_empty() {
                        println!(
                            "No messages in #{} yet. Type 'post {} <message>' to post.",
                            target_ch, target_ch
                        );
                    } else {
                        for msg in messages {
                            let verified = if msg.verify().is_ok() {
                                "VERIFIED"
                            } else {
                                "INVALID"
                            };
                            println!(
                                "<{}> [{}] (seq: {}) - {}",
                                msg.author_handle, verified, msg.sequence, msg.content
                            );
                        }
                    }
                    println!("===========================================================");
                }
                Err(e) => eprintln!("[P2P Board] Failed to query messages: {}", e),
            }
        } else if cmd.starts_with("post ") {
            let raw = cmd.trim_start_matches("post ").trim();
            let mut parts = raw.splitn(2, ' ');
            let target_ch = parts.next().unwrap_or("").trim().trim_start_matches('#');
            let msg_content = parts.next().unwrap_or("").trim();
            if target_ch.is_empty() || msg_content.is_empty() {
                println!("Usage: post <channel> <message>");
            } else {
                let (msg, state_clone) = {
                    let mut guard = state.lock().unwrap();
                    let existing = guard
                        .vault
                        .get_channel_messages(target_ch, 100)
                        .unwrap_or_default();
                    let seq = existing
                        .iter()
                        .filter(|m| {
                            m.author_pubkey == guard.identity.signing_key.verifying_key().to_bytes()
                        })
                        .map(|m| m.sequence)
                        .max()
                        .unwrap_or(0)
                        + 1;
                    let message = ChannelMessage::new(
                        target_ch,
                        &guard.handle,
                        msg_content,
                        seq,
                        None,
                        &guard.identity.signing_key,
                    );
                    let _ = guard.vault.store_channel_message(&message);
                    guard.tick_clock();
                    (message, Arc::clone(&state))
                };
                let announce = TransportEvent::ChannelMessageAnnounce { message: msg };
                broadcast_event(&state_clone, &announce).await;
                println!(
                    "[P2P Board] Message posted to #{} (signed & gossiped to swarm)!",
                    target_ch
                );
            }
        } else if cmd.starts_with("search ") {
            let query = cmd.trim_start_matches("search ").trim();
            if query.is_empty() {
                println!("Usage: search <query>");
            } else {
                let guard = state.lock().unwrap();
                let fts_query = sanitize_fts_query(query);
                match guard.vault.search_text(&fts_query) {
                    Ok(blocks) => {
                        if blocks.is_empty() {
                            println!(
                                "[Vault] No blocks matching '{}' found in local vault.",
                                query
                            );
                        } else {
                            println!("===========================================================");
                            println!("               OFFLINE VAULT SEARCH RESULTS                ");
                            println!("Query: '{}' (Found {} blocks)", query, blocks.len());
                            println!("===========================================================");
                            let claims = guard.vault.get_all_pns_claims().unwrap_or_default();
                            for (idx, block) in blocks.iter().enumerate() {
                                let cid_hex = to_hex(&block.cid);
                                let handles: Vec<&str> = claims
                                    .iter()
                                    .filter(|c| c.hash == block.cid)
                                    .map(|c| c.handle.as_str())
                                    .collect();
                                let handle_str = if handles.is_empty() {
                                    "(none)".to_string()
                                } else {
                                    handles.join(", ")
                                };
                                println!("[{}] CID:     {}", idx + 1, cid_hex);
                                println!("    Handles: {}", handle_str);
                                let text = String::from_utf8_lossy(&block.data);
                                let preview: String = text
                                    .chars()
                                    .take(120)
                                    .collect::<String>()
                                    .replace('\n', " ");
                                println!("    Snippet: {}...", preview);
                                println!(
                                    "-----------------------------------------------------------"
                                );
                            }
                        }
                    }
                    Err(e) => eprintln!("[Vault] Search failed: {}", e),
                }
            }
        } else if cmd.starts_with("resolve ") {
            let target_handle = cmd.trim_start_matches("resolve ").trim();
            let guard = state.lock().unwrap();
            match guard.vault.resolve_pns_claim(target_handle) {
                Ok(Some(claim)) => {
                    let pow_valid = claim.verify_pow(3);
                    let sig_valid = claim.verify_signature().is_ok();
                    let has_content = guard.vault.get_block(&claim.hash).is_ok();
                    println!("===========================================================");
                    println!("                 PNS CRYPTOGRAPHIC RESOLUTION              ");
                    println!("===========================================================");
                    println!("Handle:          {}", claim.handle);
                    println!("Owner Pubkey:    {}", to_hex(&claim.owner_pubkey));
                    println!("Nonce:           {}", claim.nonce);
                    println!("Sequence Fresh:  {}", claim.sequence);
                    println!("Timestamp:       {}", claim.timestamp);
                    println!("Signature:       {}...", &to_hex(&claim.signature)[..32]);
                    println!("Target CID:      {}", to_hex(&claim.hash));
                    println!(
                        "PoW Status:      {}",
                        if pow_valid {
                            "VALID (Difficulty 3)"
                        } else {
                            "INVALID"
                        }
                    );
                    println!(
                        "Signature:       {}",
                        if sig_valid {
                            "VALID (Ed25519 Verified)"
                        } else {
                            "INVALID"
                        }
                    );
                    println!(
                        "Local Cache:     {}",
                        if has_content {
                            "CACHED (Available offline)"
                        } else {
                            "MISSING (Will fetch on demand)"
                        }
                    );
                    println!("===========================================================");
                }
                Ok(None) => {
                    println!(
                        "[PNS] Handle '{}' not found in vault registry.",
                        target_handle
                    );
                }
                Err(e) => eprintln!("[PNS] Resolution error: {}", e),
            }
        } else if cmd.starts_with("pin ") {
            let target_handle = cmd.trim_start_matches("pin ").trim();
            let guard = state.lock().unwrap();
            match guard.vault.resolve_pns_claim(target_handle) {
                Ok(Some(claim)) => match guard.vault.set_block_pin_status(&claim.hash, true) {
                    Ok(_) => {
                        println!("[Vault] Successfully pinned handle '{}'!", target_handle)
                    }
                    Err(e) => eprintln!("[Vault] Failed to pin block: {}", e),
                },
                _ => println!(
                    "[Vault] Handle '{}' not found in vault registry.",
                    target_handle
                ),
            }
        } else if cmd.starts_with("unpin ") {
            let target_handle = cmd.trim_start_matches("unpin ").trim();
            let guard = state.lock().unwrap();
            match guard.vault.resolve_pns_claim(target_handle) {
                Ok(Some(claim)) => {
                    match guard.vault.set_block_pin_status(&claim.hash, false) {
                        Ok(_) => println!(
                            "[Vault] Successfully unpinned handle '{}'. Content is now subject to LRU eviction.",
                            target_handle
                        ),
                        Err(e) => eprintln!("[Vault] Failed to unpin block: {}", e),
                    }
                }
                _ => println!(
                    "[Vault] Handle '{}' not found in vault registry.",
                    target_handle
                ),
            }
        } else if cmd.starts_with("export") {
            let raw_arg = cmd.trim_start_matches("export").trim();
            let handles = if raw_arg.is_empty() || raw_arg.eq_ignore_ascii_case("all") {
                vec![]
            } else {
                vec![raw_arg.to_string()]
            };

            let timestamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let filename = format!("daily_pack_{}.radio", timestamp);

            match SneakernetEngine::create_bundle(&state, &cfg, handles, &filename) {
                Ok(path) => println!("[Sneakernet] Compressed BBS pack created at {}", path),
                Err(e) => eprintln!("[Sneakernet] Export failed: {}", e),
            }
        } else if !cmd.is_empty() {
            println!("Unknown command: '{}'. Type 'help' for options.", cmd);
        }
    }

    Ok(())
}
