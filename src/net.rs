use crate::node_state::NodeState;
use pirate_storage::BlockStore;
use pirate_transport::{PeerAddress, TcpTransportAdapter, TransportAdapter, TransportEvent};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::time::{sleep, Duration};

pub const PUBLIC_REGISTRY_FILE: &str = "public_nodes.json";

/// Maximum payload sizes enforced on incoming gossip to protect public/anonymous relays from abuse.
pub const MAX_INCOMING_APP_RECORD_JSON_BYTES: usize = 512 * 1024; // 512 KiB JSON metadata
pub const MAX_INCOMING_DM_CONTENT_BYTES: usize = 128 * 1024; // 128 KiB ciphertext/text
pub const MAX_INCOMING_POST_CONTENT_BYTES: usize = 64 * 1024; // 64 KiB text post
pub const MAX_INCOMING_CHAT_CONTENT_BYTES: usize = 64 * 1024; // 64 KiB channel message

/// Per-source token-bucket rate limiter to stop spam floods on public relays & mesh nodes.
pub struct GossipRateLimiter {
    capacity: f64,
    refill_per_sec: f64,
    buckets: std::collections::HashMap<String, (f64, std::time::Instant)>,
}

impl GossipRateLimiter {
    pub fn new(capacity: f64, refill_per_sec: f64) -> Self {
        Self {
            capacity,
            refill_per_sec,
            buckets: std::collections::HashMap::new(),
        }
    }

    pub fn allow(&mut self, source_key: &str, cost: f64) -> bool {
        let now = std::time::Instant::now();
        // Bound memory if flooded by many synthetic random keys
        if self.buckets.len() > 8192 {
            self.buckets
                .retain(|_, (_, last)| now.duration_since(*last) < Duration::from_secs(60));
        }
        let entry = self
            .buckets
            .entry(source_key.to_string())
            .or_insert((self.capacity, now));
        let elapsed = now.duration_since(entry.1).as_secs_f64();
        entry.0 = (entry.0 + elapsed * self.refill_per_sec).min(self.capacity);
        entry.1 = now;
        if entry.0 >= cost {
            entry.0 -= cost;
            true
        } else {
            false
        }
    }
}

pub fn load_public_nodes() -> Vec<pirate_block::PublicNodeEntry> {
    if let Ok(bytes) = std::fs::read(PUBLIC_REGISTRY_FILE) {
        if let Ok(nodes) = serde_json::from_slice::<Vec<pirate_block::PublicNodeEntry>>(&bytes) {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            return nodes
                .into_iter()
                .filter(|n| now.saturating_sub(n.last_seen) < 86400)
                .collect();
        }
    }
    Vec::new()
}

pub fn save_public_nodes(nodes: &[pirate_block::PublicNodeEntry]) {
    if let Ok(json) = serde_json::to_string_pretty(nodes) {
        let _ = std::fs::write(PUBLIC_REGISTRY_FILE, json);
    }
}

pub fn record_public_node(entry: &pirate_block::PublicNodeEntry) {
    let mut nodes = load_public_nodes();
    let norm_new = entry.public_addr.trim().trim_start_matches("tcp://");
    nodes.retain(|n| {
        n.node_id != entry.node_id
            && (norm_new.is_empty() || n.public_addr.trim().trim_start_matches("tcp://") != norm_new)
    });
    nodes.push(entry.clone());
    save_public_nodes(&nodes);
}

/// Parses seed peer addresses from either:
/// - a `public_seeds.json` pool document (`{"bootstrap_nodes": ["host:9001", ...]}`), or
/// - a live Pirate Radio gateway `/api/network/public-nodes` document (`{"nodes": [{"public_addr": "..."}]}`).
pub fn parse_seed_pool_json(val: &serde_json::Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(arr) = val.get("bootstrap_nodes").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(s) = item.as_str() {
                let clean = s.trim();
                if !clean.is_empty() && !out.iter().any(|x| x == clean) {
                    out.push(clean.to_string());
                }
            }
        }
    }
    if let Some(arr) = val.get("nodes").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(s) = item.get("public_addr").and_then(|v| v.as_str()) {
                let clean = s.trim();
                if !clean.is_empty() && !out.iter().any(|x| x == clean) {
                    out.push(clean.to_string());
                }
            }
        }
    }
    out
}

/// Best-effort, offline-safe remote seed pool fetcher supporting both `http://` (native TCP)
/// and `https://` (via OS `curl` without pulling OpenSSL/C TLS libraries into the binary).
pub async fn fetch_seed_pool_url(url: &str) -> Vec<String> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.contains(['\r', '\n']) {
        return Vec::new();
    }

    if let Some(rest) = trimmed.strip_prefix("http://") {
        let (host_port, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        let host_with_port = if host_port.contains(':') {
            host_port.to_string()
        } else {
            format!("{}:80", host_port)
        };
        if let Some(val) = fetch_http_json(&host_with_port, path).await {
            return parse_seed_pool_json(&val);
        }
        return Vec::new();
    }

    if trimmed.starts_with("https://") {
        let url_owned = trimmed.to_string();
        let bytes_opt = tokio::task::spawn_blocking(move || {
            let mut cmd = std::process::Command::new("curl");
            cmd.args([
                "--silent",
                "--show-error",
                "--fail",
                "--location",
                "--max-time",
                "4",
                "--max-filesize",
                "262144",
                "--",
                &url_owned,
            ]);
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                cmd.creation_flags(CREATE_NO_WINDOW);
            }
            cmd.output().ok().filter(|o| o.status.success()).map(|o| o.stdout)
        })
        .await
        .ok()
        .flatten();

        if let Some(bytes) = bytes_opt {
            if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                return parse_seed_pool_json(&val);
            }
        }
    }

    Vec::new()
}

pub async fn fetch_http_json(url_or_addr: &str, path: &str) -> Option<serde_json::Value> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // Reject CR/LF to prevent HTTP/1.1 header injection / request smuggling
    if url_or_addr.contains(['\r', '\n']) || path.contains(['\r', '\n']) || !path.starts_with('/') {
        return None;
    }
    let clean = url_or_addr
        .trim_start_matches("http://")
        .trim_start_matches("https://");
    let parts: Vec<&str> = clean.split('/').collect();
    let host_port = parts[0];
    if host_port.is_empty() {
        return None;
    }

    let mut stream = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        tokio::net::TcpStream::connect(host_port),
    )
    .await
    .ok()?
    .ok()?;

    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: PirateRadio/1.0\r\nConnection: close\r\nAccept: application/json\r\n\r\n",
        path, host_port
    );

    stream.write_all(req.as_bytes()).await.ok()?;

    let mut response_buf = Vec::new();
    stream.read_to_end(&mut response_buf).await.ok()?;

    let resp_str = String::from_utf8_lossy(&response_buf);
    let body_start = resp_str.find("\r\n\r\n").map(|i| i + 4)?;
    let body = &resp_str[body_start..];
    serde_json::from_str(body).ok()
}

pub async fn find_available_port(base_port: u16) -> u16 {
    let mut port = base_port;
    loop {
        let addr = format!("0.0.0.0:{}", port);
        if tokio::net::TcpListener::bind(&addr).await.is_ok() {
            return port;
        }
        port += 1;
    }
}

/// Returns the best PeerAddress to advertise to remote peers (configured `public_addr` if
/// valid, otherwise our bound TCP listener address whose `0.0.0.0` IP will be rewritten by the
/// receiver to our observed source IP).
pub fn advertised_peer_addr(state: &Arc<Mutex<NodeState>>, my_addr: SocketAddr) -> PeerAddress {
    let pub_opt = {
        let guard = state.lock().unwrap();
        guard
            .public_addr
            .as_deref()
            .and_then(|s| s.trim_start_matches("tcp://").parse::<SocketAddr>().ok())
    };
    PeerAddress::Tcp(pub_opt.unwrap_or(my_addr))
}

/// Checks whether `candidate` refers to our own local node (loopback/unspecified on our port,
/// or our explicitly configured public address). Does NOT falsely match a remote LAN host that
/// happens to share the same default TCP port (e.g. `192.168.1.20:9001`).
pub(crate) fn is_self_peer(
    candidate: &PeerAddress,
    my_addr: SocketAddr,
    public_addr: Option<SocketAddr>,
) -> bool {
    if let PeerAddress::Tcp(addr) = candidate {
        if let Some(pub_addr) = public_addr {
            if *addr == pub_addr {
                return true;
            }
        }
        if addr.port() == my_addr.port()
            && (addr.ip().is_loopback() || addr.ip().is_unspecified() || addr.ip() == my_addr.ip())
        {
            return true;
        }
    }
    false
}

/// Filters our known peer list before sending a `PeerExchangeResponse` to `target_peer`:
/// - Never includes `target_peer` itself
/// - Never leaks loopback (`127.0.0.1` / `::1`) or unspecified (`0.0.0.0`) addresses to a
///   non-loopback remote peer.
pub(crate) fn filter_peers_for_exchange(
    peers: Vec<PeerAddress>,
    target_peer: &PeerAddress,
    my_addr: SocketAddr,
    public_addr: Option<SocketAddr>,
) -> Vec<PeerAddress> {
    let target_is_loopback = matches!(target_peer, PeerAddress::Tcp(a) if a.ip().is_loopback());
    peers
        .into_iter()
        .filter(|p| {
            if p == target_peer || is_self_peer(p, my_addr, public_addr) {
                return false;
            }
            if let PeerAddress::Tcp(a) = p {
                if a.ip().is_unspecified() {
                    return false;
                }
                if !target_is_loopback && a.ip().is_loopback() {
                    return false;
                }
            }
            true
        })
        .collect()
}

/// Normalizes a user-supplied peer address (`pirate://host:9001`, `tcp://1.2.3.4:9001`,
/// `seed.example.org`, `[::1]:9001`) into a `host:port` string suitable for DNS or socket parsing.
pub fn normalize_peer_spec(raw: &str, default_port: u16) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_start_matches("pirate://")
        .trim_start_matches("tcp://")
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .trim_end_matches('/');
    let host_part = trimmed.split('/').next().unwrap_or("").trim();
    if host_part.is_empty() {
        return None;
    }
    if host_part.starts_with('[') {
        if host_part.contains("]:") {
            return Some(host_part.to_string());
        }
        return Some(format!("{}:{}", host_part, default_port));
    }
    if host_part.parse::<SocketAddr>().is_ok() {
        return Some(host_part.to_string());
    }
    // Check if there is an explicit `:port` suffix (ignoring bare IPv6 literals with multiple colons)
    if let Some((host, port_str)) = host_part.rsplit_once(':') {
        if !host.contains(':') && port_str.parse::<u16>().is_ok() {
            return Some(host_part.to_string());
        }
    }
    if host_part.parse::<std::net::Ipv6Addr>().is_ok() {
        return Some(format!("[{}]:{}", host_part, default_port));
    }
    Some(format!("{}:{}", host_part, default_port))
}

/// Resolves a peer spec (IP:port, hostname:port, `pirate://...`, or bare host defaulting to `default_port`)
/// into a `SocketAddr`.
pub async fn resolve_peer_spec(raw: &str, default_port: u16) -> Result<SocketAddr, String> {
    let normalized = normalize_peer_spec(raw, default_port)
        .ok_or_else(|| format!("Empty or invalid peer address '{}'", raw))?;
    if let Ok(sa) = normalized.parse::<SocketAddr>() {
        return Ok(sa);
    }
    let resolved = tokio::net::lookup_host(normalized.as_str())
        .await
        .map_err(|e| format!("Failed to resolve '{}': {}", normalized, e))?
        .next()
        .ok_or_else(|| format!("No addresses resolved for '{}'", normalized))?;
    Ok(resolved)
}

/// Resolves a `host:port` string and establishes a verified TCP mesh handshake (`Ping`) with
/// the remote peer, registering it in the local DHT on success.
pub async fn connect_to_peer(
    state: &Arc<Mutex<NodeState>>,
    addr_spec: &str,
) -> Result<SocketAddr, String> {
    let resolved = resolve_peer_spec(addr_spec, 9001).await?;

    let (transport, my_addr, public_addr) = {
        let guard = state.lock().unwrap();
        let t = guard
            .transport
            .clone()
            .ok_or_else(|| "TCP transport is not active".to_string())?;
        let pub_a = guard
            .public_addr
            .as_deref()
            .and_then(|s| s.trim_start_matches("tcp://").parse::<SocketAddr>().ok());
        let local_a = t.local_addr();
        (t, local_a, pub_a)
    };

    let target_peer = PeerAddress::Tcp(resolved);
    if is_self_peer(&target_peer, my_addr, public_addr) {
        return Err("Cannot connect to self".to_string());
    }

    let ping = TransportEvent::Ping {
        listening_addr: PeerAddress::Tcp(public_addr.unwrap_or(my_addr)),
    };

    transport
        .send_event(&target_peer, &ping)
        .await
        .map_err(|e| format!("Failed to connect to {}: {}", resolved, e))?;

    {
        let mut guard = state.lock().unwrap();
        guard.dht.record_success(&target_peer);
    }

    Ok(resolved)
}

pub async fn setup_networking(
    state: &Arc<Mutex<NodeState>>,
    bootstrap_target: Option<SocketAddr>,
    default_seeds: Vec<SocketAddr>,
    base_tcp_port: u16,
    udp_port: u16,
    enable_multicast: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let tcp_port = find_available_port(base_tcp_port).await;
    let bind_addr = format!("0.0.0.0:{}", tcp_port);

    let local_node_id = {
        let guard = state.lock().unwrap();
        guard.node_id.clone()
    };

    let adapter = TcpTransportAdapter::bind_with_options(
        &bind_addr,
        udp_port,
        enable_multicast,
        Some(local_node_id),
    )
    .await
    .map_err(|e| e as Box<dyn std::error::Error>)?;
    let transport = Arc::new(adapter);
    let my_addr = transport.local_addr();
    println!(
        "[Transport] TCP Mesh Listener active on {} (UDP discovery: {})",
        my_addr,
        if enable_multicast {
            format!("port {}", udp_port)
        } else {
            "disabled".to_string()
        }
    );

    {
        let mut guard = state.lock().unwrap();
        guard.transport = Some(Arc::clone(&transport));
    }

    let state_clone = Arc::clone(state);
    let transport_clone = Arc::clone(&transport);

    // 1. Periodic Background Gossip Task (Every 30 Seconds)
    let state_gossip = Arc::clone(state);
    let transport_gossip = Arc::clone(&transport);
    tokio::spawn(async move {
        loop {
            sleep(Duration::from_secs(30)).await;
            let peers = {
                let guard = state_gossip.lock().unwrap();
                guard.dht.get_closest_peers()
            };

            let req = TransportEvent::PeerExchangeRequest {
                requester: advertised_peer_addr(&state_gossip, my_addr),
            };

            for peer in peers {
                let t_clone = Arc::clone(&transport_gossip);
                let r_clone = req.clone();
                let s_clone = Arc::clone(&state_gossip);
                tokio::spawn(async move {
                    if t_clone.send_event(&peer, &r_clone).await.is_err() {
                        let mut guard = s_clone.lock().unwrap();
                        guard.dht.record_failure(&peer);
                    } else {
                        let mut guard = s_clone.lock().unwrap();
                        guard.dht.record_success(&peer);
                    }
                });
            }

            // Periodic public node announcement if public node flag active (signed in or anonymous relay)
            let is_pub = {
                let guard = state_gossip.lock().unwrap();
                guard.is_public && (guard.signed_in || guard.anonymous_mode)
            };
            if is_pub {
                let my_entry = {
                    let guard = state_gossip.lock().unwrap();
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
                    let mut entry = pirate_block::PublicNodeEntry {
                        node_id: guard.node_id.clone(),
                        handle: guard.handle.clone(),
                        public_addr: guard
                            .public_addr
                            .clone()
                            .unwrap_or_else(|| format!("tcp://{}", my_addr)),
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
                record_public_node(&my_entry);
                let ann = TransportEvent::PublicNodeAnnounce { entry: my_entry };
                broadcast_event(&state_gossip, &ann).await;
            }
        }
    });

    // 2. Main Event Handling Loop
    let mut event_rx = transport_clone.subscribe().await;
    tokio::spawn(async move {
        let mut targets = default_seeds;
        if let Some(target) = bootstrap_target {
            if !targets.contains(&target) {
                targets.insert(0, target);
            }
        }

        let adv_addr = advertised_peer_addr(&state_clone, my_addr);
        let self_pub_addr = {
            let guard = state_clone.lock().unwrap();
            guard
                .public_addr
                .as_deref()
                .and_then(|s| s.trim_start_matches("tcp://").parse::<SocketAddr>().ok())
        };
        for target in targets {
            let peer = PeerAddress::Tcp(target);
            if is_self_peer(&peer, my_addr, self_pub_addr) {
                continue;
            }
            {
                let mut guard = state_clone.lock().unwrap();
                guard.dht.add_peer(peer.clone());
            }
            let ping = TransportEvent::Ping {
                listening_addr: adv_addr.clone(),
            };
            let t_clone = Arc::clone(&transport_clone);
            let s_clone = Arc::clone(&state_clone);
            tokio::spawn(async move {
                if t_clone.send_event(&peer, &ping).await.is_err() {
                    let mut guard = s_clone.lock().unwrap();
                    guard.dht.record_failure(&peer);
                } else {
                    let mut guard = s_clone.lock().unwrap();
                    guard.dht.record_success(&peer);
                }
            });
        }

        let mut rate_limiter = GossipRateLimiter::new(400.0, 120.0);
        let mut hub_rx = {
            let guard = state_clone.lock().unwrap();
            guard.transport_hub.subscribe()
        };

        loop {
            let recv_res = tokio::select! {
                res = event_rx.recv() => res,
                res = hub_rx.recv() => res,
            };
            match recv_res {
                Ok(event) => match event {
                    TransportEvent::Ping { listening_addr }
                    | TransportEvent::PeerDiscovered {
                        address: listening_addr,
                    } => {
                        let public_addr = {
                            let guard = state_clone.lock().unwrap();
                            guard
                                .public_addr
                                .as_deref()
                                .and_then(|s| s.trim_start_matches("tcp://").parse::<SocketAddr>().ok())
                        };
                        if is_self_peer(&listening_addr, my_addr, public_addr) {
                            continue;
                        }

                        let is_new = {
                            let mut guard = state_clone.lock().unwrap();
                            let current_peers = guard.dht.get_closest_peers();
                            let contains = current_peers.contains(&listening_addr);
                            if !contains {
                                guard.dht.add_peer(listening_addr.clone());
                            } else {
                                guard.dht.record_success(&listening_addr);
                            }
                            !contains
                        };

                        if is_new {
                            println!("[Transport] Connected peer: {}", listening_addr);

                            // Always send a bidirectional Ping back so both peers establish a
                            // verified TCP link even if UDP discovery was one-way or blocked.
                            let ping_back = TransportEvent::Ping {
                                listening_addr: advertised_peer_addr(&state_clone, my_addr),
                            };
                            let s_ping = Arc::clone(&state_clone);
                            let t_ping = Arc::clone(&transport_clone);
                            let l_ping = listening_addr.clone();
                            tokio::spawn(async move {
                                if t_ping.send_event(&l_ping, &ping_back).await.is_err() {
                                    let mut guard = s_ping.lock().unwrap();
                                    guard.dht.record_failure(&l_ping);
                                } else {
                                    let mut guard = s_ping.lock().unwrap();
                                    guard.dht.record_success(&l_ping);
                                }
                            });

                            let (my_peers, my_node_id, my_claims, my_spaces, recent_msgs, recent_posts, recent_app_recs) = {
                                let guard = state_clone.lock().unwrap();
                                let filtered_peers = filter_peers_for_exchange(
                                    guard.dht.get_closest_peers(),
                                    &listening_addr,
                                    my_addr,
                                    public_addr,
                                );
                                let my_pubkey = guard.identity.signing_key.verifying_key().to_bytes();
                                let claims = guard
                                    .vault
                                    .get_all_pns_claims()
                                    .unwrap_or_default()
                                    .into_iter()
                                    .filter(|c| c.owner_pubkey == my_pubkey || c.handle == guard.handle)
                                    .collect::<Vec<_>>();
                                let spaces = guard
                                    .vault
                                    .get_all_spaces()
                                    .unwrap_or_default()
                                    .into_iter()
                                    .filter(|s| s.is_public && s.id != "commons")
                                    .map(|s| {
                                        let chs = guard.vault.get_space_channels(&s.id).unwrap_or_default();
                                        (s, chs)
                                    })
                                    .collect::<Vec<_>>();
                                let msgs = guard.vault.get_recent_messages(30).unwrap_or_default();
                                let posts = guard.vault.get_tortuga_firehose(20, None).unwrap_or_default();
                                let app_recs = guard.vault.get_recent_app_records(100).unwrap_or_default();
                                (filtered_peers, guard.node_id.clone(), claims, spaces, msgs, posts, app_recs)
                            };

                            // Send catch-up sync sequentially in a single per-peer task so we
                            // never flood a peer's TCP listen backlog during multi-node bursts.
                            let s_sync = Arc::clone(&state_clone);
                            let t_sync = Arc::clone(&transport_clone);
                            let l_sync = listening_addr.clone();
                            tokio::spawn(async move {
                                let mut events: Vec<TransportEvent> = Vec::new();
                                events.push(TransportEvent::MailboxCheckIn {
                                    recipient_pubkey: my_node_id,
                                    last_sync_time: 0,
                                });
                                if !my_peers.is_empty() {
                                    events.push(TransportEvent::PeerExchangeResponse {
                                        peers: my_peers,
                                    });
                                }
                                for claim in my_claims {
                                    events.push(TransportEvent::PnsClaimAnnounce { claim });
                                }
                                for (space, channels) in my_spaces {
                                    events.push(TransportEvent::SpaceAnnounce { space, channels });
                                }
                                for msg in recent_msgs {
                                    events.push(TransportEvent::ChannelMessageAnnounce {
                                        message: msg,
                                    });
                                }
                                for post in recent_posts {
                                    events.push(TransportEvent::TortugaPostAnnounce { post });
                                }
                                for record in recent_app_recs {
                                    events.push(TransportEvent::AppRecordAnnounce { record });
                                }

                                let mut consecutive_failures = 0usize;
                                for evt in events {
                                    if t_sync.send_event(&l_sync, &evt).await.is_err() {
                                        consecutive_failures += 1;
                                        let mut guard = s_sync.lock().unwrap();
                                        guard.dht.record_failure(&l_sync);
                                        if consecutive_failures >= 3 {
                                            break;
                                        }
                                    } else {
                                        consecutive_failures = 0;
                                        let mut guard = s_sync.lock().unwrap();
                                        guard.dht.record_success(&l_sync);
                                    }
                                }
                            });
                        }
                    }

                    TransportEvent::PnsClaimAnnounce { claim } => {
                        let mut guard = state_clone.lock().unwrap();
                        let existing_claim =
                            guard.vault.resolve_pns_claim(&claim.handle).ok().flatten();

                        match claim.validate_against_existing(existing_claim.as_ref(), 3) {
                            Ok(()) => {
                                if let Err(e) = guard.vault.store_pns_claim(&claim) {
                                    eprintln!(
                                        "[PNS] Failed to store claim for '{}': {}",
                                        claim.handle, e
                                    );
                                } else {
                                    guard.pns.register_claim(claim.clone());
                                    guard.tick_clock();
                                    println!(
                                        "[PNS] Validated and registered claim for handle '{}' (seq: {})",
                                        claim.handle, claim.sequence
                                    );
                                }
                            }
                            Err(e) => {
                                println!(
                                    "[PNS] Rejected invalid claim for handle '{}': {}",
                                    claim.handle, e
                                );
                            }
                        }
                    }

                    TransportEvent::BlockRequest {
                        request_id,
                        block_hash,
                        requester,
                    } => {
                        let local_block = {
                            let guard = state_clone.lock().unwrap();
                            guard.vault.get_block(&block_hash).ok()
                        };

                        if let Some(block) = local_block {
                            let resp = TransportEvent::BlockResponse { request_id, block };
                            let s_resp = Arc::clone(&state_clone);
                            let t_resp = Arc::clone(&transport_clone);
                            tokio::spawn(async move {
                                if t_resp.send_event(&requester, &resp).await.is_err() {
                                    let mut guard = s_resp.lock().unwrap();
                                    guard.dht.record_failure(&requester);
                                } else {
                                    let mut guard = s_resp.lock().unwrap();
                                    guard.dht.record_success(&requester);
                                }
                            });
                        }
                    }

                    TransportEvent::PeerExchangeRequest { requester } => {
                        let (known_peers, public_addr) = {
                            let guard = state_clone.lock().unwrap();
                            let pub_a = guard
                                .public_addr
                                .as_deref()
                                .and_then(|s| s.trim_start_matches("tcp://").parse::<SocketAddr>().ok());
                            (guard.dht.get_closest_peers(), pub_a)
                        };
                        let filtered = filter_peers_for_exchange(
                            known_peers,
                            &requester,
                            my_addr,
                            public_addr,
                        );

                        let resp = TransportEvent::PeerExchangeResponse { peers: filtered };
                        let public_pool: Vec<pirate_block::PublicNodeEntry> =
                            load_public_nodes().into_iter().take(16).collect();
                        let s_resp = Arc::clone(&state_clone);
                        let t_resp = Arc::clone(&transport_clone);
                        tokio::spawn(async move {
                            if t_resp.send_event(&requester, &resp).await.is_err() {
                                let mut guard = s_resp.lock().unwrap();
                                guard.dht.record_failure(&requester);
                            } else {
                                {
                                    let mut guard = s_resp.lock().unwrap();
                                    guard.dht.record_success(&requester);
                                }
                                for entry in public_pool {
                                    let ann = TransportEvent::PublicNodeAnnounce { entry };
                                    let _ = t_resp.send_event(&requester, &ann).await;
                                }
                            }
                        });
                    }

                    TransportEvent::PeerExchangeResponse { peers } => {
                        let public_addr = {
                            let guard = state_clone.lock().unwrap();
                            guard
                                .public_addr
                                .as_deref()
                                .and_then(|s| s.trim_start_matches("tcp://").parse::<SocketAddr>().ok())
                        };
                        for peer in peers {
                            if is_self_peer(&peer, my_addr, public_addr) {
                                continue;
                            }
                            let is_new = {
                                let mut guard = state_clone.lock().unwrap();
                                let current_peers = guard.dht.get_closest_peers();
                                let contains = current_peers.contains(&peer);
                                if !contains {
                                    guard.dht.add_peer(peer.clone());
                                }
                                !contains
                            };

                            if is_new {
                                let ping = TransportEvent::Ping {
                                    listening_addr: advertised_peer_addr(&state_clone, my_addr),
                                };
                                let s_pex_ping = Arc::clone(&state_clone);
                                let t_pex_ping = Arc::clone(&transport_clone);
                                let target_peer = peer.clone();
                                tokio::spawn(async move {
                                    if t_pex_ping.send_event(&target_peer, &ping).await.is_err() {
                                        let mut guard = s_pex_ping.lock().unwrap();
                                        guard.dht.record_failure(&target_peer);
                                    } else {
                                        let mut guard = s_pex_ping.lock().unwrap();
                                        guard.dht.record_success(&target_peer);
                                    }
                                });
                            }
                        }
                    }
                    TransportEvent::ChannelMessageAnnounce { message }
                        if message.content.len() <= MAX_INCOMING_CHAT_CONTENT_BYTES
                            && message.verify().is_ok() =>
                    {
                        let author_key = pirate_block::to_hex(&message.author_pubkey);
                        if !rate_limiter.allow(&author_key, 1.0) {
                            continue;
                        }
                        let is_new = {
                            let mut guard = state_clone.lock().unwrap();
                            if crate::apps::curation::is_author_blocked_in_vault(
                                &guard.vault,
                                &message.author_pubkey,
                                &message.author_handle,
                            ) {
                                false
                            } else {
                                let existing = guard
                                    .vault
                                    .get_channel_messages(&message.channel, 100)
                                    .unwrap_or_default();
                                if !existing.iter().any(|m| m.id == message.id) {
                                    if guard.vault.store_channel_message(&message).is_ok() {
                                        guard.tick_clock();
                                        println!(
                                            "[Channel #{}] <{}>: {}",
                                            message.channel, message.author_handle, message.content
                                        );
                                        true
                                    } else {
                                        false
                                    }
                                } else {
                                    false
                                }
                            }
                        };

                        if is_new {
                            let evt = TransportEvent::ChannelMessageAnnounce { message };
                            broadcast_event(&state_clone, &evt).await;
                        }
                    }
                    TransportEvent::WebRtcSignal {
                        call_id,
                        from_handle,
                        to_handle,
                        signal_type,
                        payload,
                    } => {
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs();
                        let sig_msg = crate::node_state::WebRtcSignalMessage {
                            call_id: call_id.clone(),
                            from_handle: from_handle.clone(),
                            to_handle: to_handle.clone(),
                            signal_type: signal_type.clone(),
                            payload: payload.clone(),
                            timestamp: now,
                        };
                        let is_new = {
                            let mut guard = state_clone.lock().unwrap();
                            guard.push_signal(sig_msg)
                        };
                        if is_new {
                            let evt = TransportEvent::WebRtcSignal {
                                call_id,
                                from_handle,
                                to_handle,
                                signal_type,
                                payload,
                            };
                            broadcast_event(&state_clone, &evt).await;
                        }
                    }
                    TransportEvent::SpaceAnnounce { space, channels } => {
                        let guard = state_clone.lock().unwrap();
                        if !crate::apps::curation::is_author_blocked_in_vault(
                            &guard.vault,
                            &space.owner_pubkey,
                            "",
                        ) {
                            let _ = guard.vault.store_space(&space);
                            for ch in &channels {
                                let _ = guard.vault.store_space_channel(ch);
                            }
                        }
                    }
                    TransportEvent::PublicNodeAnnounce { entry } => {
                        if entry.verify() {
                            record_public_node(&entry);
                        }
                    }
                    TransportEvent::SpaceReplicationBundle {
                        space,
                        channels,
                        roles,
                        pins,
                        messages,
                    } => {
                        let guard = state_clone.lock().unwrap();
                        let prefs = crate::apps::curation::load_prefs(&guard.vault);
                        let owner_pk_hex = pirate_block::to_hex(&space.owner_pubkey);
                        if !crate::apps::curation::is_user_blocked(&prefs, &owner_pk_hex, "") {
                            let _ = guard.vault.store_space(&space);
                            for ch in &channels {
                                let _ = guard.vault.store_space_channel(ch);
                            }
                            for r in &roles {
                                let _ = guard.vault.store_space_role(r);
                            }
                            for p in &pins {
                                let _ = guard.vault.pin_channel_message(p);
                            }
                            for m in &messages {
                                let m_pk_hex = pirate_block::to_hex(&m.author_pubkey);
                                if m.verify().is_ok()
                                    && !crate::apps::curation::is_user_blocked(
                                        &prefs,
                                        &m_pk_hex,
                                        &m.author_handle,
                                    )
                                {
                                    let _ = guard.vault.store_channel_message(m);
                                }
                            }
                        }
                    }
                    TransportEvent::BridgeConnect { .. }
                    | TransportEvent::BridgeAck { .. }
                    | TransportEvent::BridgeData { .. }
                    | TransportEvent::BridgeClose { .. } => {
                        let bridge = {
                            let guard = state_clone.lock().unwrap();
                            Arc::clone(&guard.bridge)
                        };
                        bridge.handle_event(event, Arc::clone(&state_clone)).await;
                    }
                    TransportEvent::MailboxDeposit { envelope }
                    | TransportEvent::DirectMessageDeliver { envelope } => {
                        if envelope.content.len() > MAX_INCOMING_DM_CONTENT_BYTES
                            || !rate_limiter.allow(&envelope.from_pubkey, 1.0)
                        {
                            continue;
                        }
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs();
                        if envelope.verify().is_ok() && !envelope.is_expired(now) {
                            let (is_for_me, my_node_id) = {
                                let guard = state_clone.lock().unwrap();
                                let prefs = crate::apps::curation::load_prefs(&guard.vault);
                                let is_me = envelope.to_pubkey == guard.node_id
                                    || guard
                                        .linked_binding
                                        .as_ref()
                                        .map(|b| b.root_pubkey == envelope.to_pubkey)
                                        .unwrap_or(false);
                                if is_me {
                                    let canonical_from = crate::devices::canonical_root_pubkey(
                                        &guard.vault,
                                        &envelope.from_pubkey,
                                        now,
                                    );
                                    if !crate::apps::curation::is_user_blocked(
                                        &prefs,
                                        &envelope.from_pubkey,
                                        &envelope.from_handle,
                                    ) && !crate::apps::curation::is_user_blocked(
                                        &prefs,
                                        &canonical_from,
                                        &envelope.from_handle,
                                    ) {
                                        let mut dm = envelope.to_direct_message(false);
                                        let decrypt_ok = match pirate_block::decrypt_dm_content(
                                            &guard.identity.signing_key,
                                            &envelope.from_pubkey,
                                            &envelope.to_pubkey,
                                            &envelope.content,
                                        ) {
                                            Ok(Some(plaintext)) => {
                                                dm.content = plaintext;
                                                true
                                            }
                                            Ok(None) => true, // Legacy plaintext envelope fallback
                                            Err(_) => false,
                                        };
                                        if decrypt_ok {
                                            let _ = guard.vault.store_direct_message(&dm);
                                            let _ = guard.vault.store_friend(&envelope.from_pubkey, &envelope.from_handle, "friend");
                                        }
                                    }
                                } else {
                                    let cap = if guard.is_public { 10_000 } else { 250 };
                                    let _ = guard.vault.store_offline_message(&envelope, cap);
                                }
                                (is_me, guard.node_id.clone())
                            };
                            if is_for_me {
                                let ack = TransportEvent::MailboxAck {
                                    recipient_pubkey: my_node_id,
                                    message_ids: vec![envelope.id.clone()],
                                };
                                broadcast_event(&state_clone, &ack).await;
                            }
                        }
                    }
                    TransportEvent::MailboxCheckIn { recipient_pubkey, .. } => {
                        let pending = {
                            let guard = state_clone.lock().unwrap();
                            guard.vault.get_offline_messages_for(&recipient_pubkey).unwrap_or_default()
                        };
                        for env in pending {
                            let deliver = TransportEvent::DirectMessageDeliver { envelope: env };
                            broadcast_event(&state_clone, &deliver).await;
                        }
                    }
                    TransportEvent::MailboxAck { recipient_pubkey, message_ids } => {
                        let guard = state_clone.lock().unwrap();
                        let _ = guard.vault.remove_offline_messages(&recipient_pubkey, &message_ids);
                    }
                    TransportEvent::TortugaPostAnnounce { post } => {
                        let pk_hex = pirate_block::to_hex(&post.author_pubkey);
                        if post.content.len() <= MAX_INCOMING_POST_CONTENT_BYTES
                            && rate_limiter.allow(&pk_hex, 1.0)
                            && post.verify_signature()
                        {
                            let guard = state_clone.lock().unwrap();
                            if !crate::apps::curation::is_author_blocked_in_vault(
                                &guard.vault,
                                &post.author_pubkey,
                                &post.author_handle,
                            ) {
                                let _ = guard.vault.store_tortuga_post(&post);
                            }
                        }
                    }
                    TransportEvent::TortugaInteractionAnnounce { interaction } => {
                        let guard = state_clone.lock().unwrap();
                        if !crate::apps::curation::is_author_blocked_in_vault(
                            &guard.vault,
                            &interaction.user_pubkey,
                            &interaction.user_handle,
                        ) {
                            let _ = guard.vault.toggle_tortuga_interaction(
                                &interaction.post_id,
                                &interaction.user_pubkey,
                                &interaction.user_handle,
                                &interaction.interaction_type,
                            );
                        }
                    }
                    TransportEvent::AppRecordAnnounce { record }
                        if record.payload_json.len() <= MAX_INCOMING_APP_RECORD_JSON_BYTES
                            && record.verify().is_ok() =>
                    {
                        let author_hex = pirate_block::to_hex(&record.author_pubkey);
                        if !rate_limiter.allow(&author_hex, 1.0) {
                            continue;
                        }
                        let is_new = {
                            let mut guard = state_clone.lock().unwrap();
                            if crate::apps::curation::is_author_blocked_in_vault(
                                &guard.vault,
                                &record.author_pubkey,
                                &record.author_handle,
                            ) {
                                false
                            } else {
                                match guard.vault.store_app_record(&record) {
                                    Ok(true) => {
                                        guard.tick_clock();
                                        // If our own linked device just received a root-signed revocation, immediately lock this session!
                                        if record.app_id == crate::devices::IDENTITY_APP_ID
                                            && record.kind == crate::devices::KIND_DEVICE_REVOKE
                                        {
                                            if let Some(ref binding) = guard.linked_binding {
                                                let revoker_hex = pirate_block::to_hex(&record.author_pubkey);
                                                if revoker_hex == binding.root_pubkey
                                                    && record.record_key.eq_ignore_ascii_case(&guard.node_id)
                                                {
                                                    println!(
                                                        "[Devices] Received root-signed revocation for this linked device '{}' — signing out immediately.",
                                                        binding.device_name
                                                    );
                                                    let path = guard.identity_path.clone();
                                                    if path.exists() {
                                                        let _ = std::fs::remove_file(&path);
                                                    }
                                                    guard.sign_out(None, false, false);
                                                }
                                            }
                                        }
                                        true
                                    }
                                    _ => false,
                                }
                            }
                        };
                        if is_new {
                            let evt = TransportEvent::AppRecordAnnounce { record };
                            broadcast_event(&state_clone, &evt).await;
                        }
                    }
                    _ => {}
                },
                Err(tokio::sync::broadcast::error::RecvError::Lagged(missed)) => {
                    eprintln!(
                        "[Transport] Broadcast receiver lagged behind by {} events",
                        missed
                    );
                    continue;
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    eprintln!("[Transport] Broadcast channel closed; event listener exiting");
                    break;
                }
            }
        }
    });

    Ok(())
}

pub async fn fetch_site_block_on_demand(
    state: &Arc<Mutex<NodeState>>,
    block_hash: [u8; 32],
) -> Option<pirate_block::Block> {
    // 1. Check local vault first
    {
        let guard = state.lock().unwrap();
        if let Ok(block) = guard.vault.get_block(&block_hash) {
            return Some(block);
        }
    }

    // 2. Fetch missing block from remote peers
    let (transport, local_addr) = {
        let guard = state.lock().unwrap();
        let t = guard.transport.clone()?;
        let addr = t.local_addr();
        (t, addr)
    };

    let request_id = format!(
        "{:x}-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
        std::process::id()
    );

    let mut rx = transport.subscribe().await;

    let req = TransportEvent::BlockRequest {
        request_id: request_id.clone(),
        block_hash,
        requester: advertised_peer_addr(state, local_addr),
    };

    broadcast_event(state, &req).await;

    // Listen for peer response up to 3 seconds
    let fetch_result = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(TransportEvent::BlockResponse {
                request_id: resp_id,
                block,
            }) = rx.recv().await
            {
                if resp_id == request_id {
                    return Some(block);
                }
            }
        }
    })
    .await;

    let res = fetch_result
        .ok()
        .flatten()
        .filter(|b| b.cid == block_hash && b.verify_cid().is_ok());
    // Cache verified block in local vault so this node becomes a seeder and avoids duplicate network requests
    if let Some(ref block) = res {
        let mut guard = state.lock().unwrap();
        let _ = guard.vault.store_block(block, false);
    }
    res
}

pub async fn fetch_site_blocks_parallel(
    state: &Arc<Mutex<NodeState>>,
    hashes: &[[u8; 32]],
) -> Vec<Option<pirate_block::Block>> {
    let mut handles = Vec::with_capacity(hashes.len());
    for hash in hashes {
        let s = Arc::clone(state);
        let h = *hash;
        handles.push(tokio::spawn(async move {
            fetch_site_block_on_demand(&s, h).await
        }));
    }
    let mut results = Vec::with_capacity(hashes.len());
    for h in handles {
        if let Ok(res) = h.await {
            results.push(res);
        } else {
            results.push(None);
        }
    }
    results
}

pub async fn broadcast_event(state: &Arc<Mutex<NodeState>>, event: &TransportEvent) {
    let (transport_opt, hub, peers) = {
        let guard = state.lock().unwrap();
        (
            guard.transport.clone(),
            Arc::clone(&guard.transport_hub),
            guard.dht.get_closest_peers(),
        )
    };

    if let Some(transport) = transport_opt {
        for peer_addr in peers {
            let t_clone = Arc::clone(&transport);
            let e_clone = event.clone();
            let state_clone = Arc::clone(state);
            tokio::spawn(async move {
                if t_clone.send_event(&peer_addr, &e_clone).await.is_err() {
                    let mut guard = state_clone.lock().unwrap();
                    guard.dht.record_failure(&peer_addr);
                } else {
                    let mut guard = state_clone.lock().unwrap();
                    guard.dht.record_success(&peer_addr);
                }
            });
        }
    }

    // Mirror compact eligible traffic to all attached slow/exotic transports (LoRa, Meshtastic, POTS, BT, Pipe)
    hub.broadcast_secondary(event).await;
}

/// Dispatches an offline direct message envelope to both the mutual friends (local swarm)
/// and known public nodes (last known public node / public relay cache).
pub async fn deposit_offline_envelope_to_relays(
    state: &Arc<Mutex<NodeState>>,
    envelope: &pirate_block::DirectMessageEnvelope,
) {
    let deposit = TransportEvent::MailboxDeposit {
        envelope: envelope.clone(),
    };
    // 1. Deliver / deposit to all connected peers in mini-swarm (mutual friends)
    broadcast_event(state, &deposit).await;

    // 2. Also ensure deposit reaches registered public nodes
    let public_nodes = load_public_nodes();
    let transport = {
        let guard = state.lock().unwrap();
        guard.transport.clone()
    };
    if let Some(t) = transport {
        for node in public_nodes {
            if let Ok(addr) = node.public_addr.parse::<std::net::SocketAddr>() {
                let peer_addr = PeerAddress::Tcp(addr);
                let _ = t.send_event(&peer_addr, &deposit).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pirate_block::{to_hex, Block, ChannelMessage};
    use pirate_identity::SecureIdentity;
    use pirate_pns::HandleClaim;
    use pirate_storage::{SqliteVault, VaultConfig};

    fn make_test_node(handle: &str) -> Arc<Mutex<NodeState>> {
        let vault = SqliteVault::new(VaultConfig {
            max_capacity_bytes: 4 * 1024 * 1024,
            db_path: ":memory:".to_string(),
        })
        .expect("in-memory vault");
        let identity = SecureIdentity::generate().expect("identity");
        let node_id = to_hex(&identity.signing_key.verifying_key().to_bytes());
        Arc::new(Mutex::new(NodeState::new(
            vault,
            node_id,
            identity,
            handle.to_string(),
        )))
    }

    #[test]
    fn test_self_filter_and_peer_exchange_loopback_hygiene() {
        let my_addr: SocketAddr = "0.0.0.0:9001".parse().unwrap();
        let lan_same_port = PeerAddress::Tcp("192.168.1.50:9001".parse().unwrap());
        let local_same_port = PeerAddress::Tcp("127.0.0.1:9001".parse().unwrap());
        let local_other_port = PeerAddress::Tcp("127.0.0.1:9002".parse().unwrap());
        let wan_peer = PeerAddress::Tcp("198.51.100.10:9001".parse().unwrap());

        assert!(is_self_peer(&local_same_port, my_addr, None));
        assert!(
            !is_self_peer(&lan_same_port, my_addr, None),
            "LAN peer sharing port 9001 must NOT be treated as self"
        );

        // Sending peer exchange to a remote WAN peer must strip loopback peers and requester
        let peers = vec![
            local_same_port.clone(),
            local_other_port.clone(),
            lan_same_port.clone(),
            wan_peer.clone(),
        ];
        let filtered_for_wan = filter_peers_for_exchange(peers.clone(), &wan_peer, my_addr, None);
        assert_eq!(filtered_for_wan, vec![lan_same_port.clone()]);

        // Sending peer exchange to a loopback peer keeps other loopback peers (but strips self & target)
        let filtered_for_local =
            filter_peers_for_exchange(peers, &local_other_port, my_addr, None);
        assert_eq!(filtered_for_local, vec![lan_same_port, wan_peer]);
    }

    #[tokio::test]
    async fn test_local_udp_auto_discovery_and_sync_between_two_nodes() {
        let state_a = make_test_node("alice_local");
        let state_b = make_test_node("bob_local");

        // Pre-seed Node A with a real site block, mined PNS claim, and signed chat message
        let site_block = Block::new(b"<h1>Alice Decentralized Site</h1>".to_vec()).unwrap();
        {
            let mut guard = state_a.lock().unwrap();
            guard.vault.store_block(&site_block, true).unwrap();
            let claim = HandleClaim::mine_genesis(
                "alice_local".to_string(),
                &guard.identity.signing_key,
                site_block.cid,
                3,
            );
            guard.vault.store_pns_claim(&claim).unwrap();
            guard.pns.register_claim(claim);

            let msg = ChannelMessage::new(
                "general",
                "alice_local",
                "Ahoy from Node A via auto-discovery!",
                1,
                None,
                &guard.identity.signing_key,
            );
            guard.vault.store_channel_message(&msg).unwrap();

            let forge_rec = pirate_block::AppRecord::new(
                "forge",
                "repo",
                "alice_local--mesh-demo",
                "alice_local",
                r#"{"name":"mesh-demo","slug":"mesh-demo","description":"Synced over P2P","default_branch":"main","license":"GPL-3.0-or-later"}"#,
                &guard.identity.signing_key,
            );
            guard.vault.store_app_record(&forge_rec).unwrap();
        }

        // Start BOTH nodes with ZERO bootstrap seeds, sharing a test UDP discovery port
        let udp_port = 19995;
        let port_a = find_available_port(29100).await;
        setup_networking(&state_a, None, vec![], port_a, udp_port, true)
            .await
            .expect("setup node A");
        let port_b = find_available_port(port_a + 1).await;
        setup_networking(&state_b, None, vec![], port_b, udp_port, true)
            .await
            .expect("setup node B");

        let actual_port_a = state_a.lock().unwrap().transport.as_ref().unwrap().local_addr().port();
        let actual_port_b = state_b.lock().unwrap().transport.as_ref().unwrap().local_addr().port();

        // Wait up to 6 seconds for automatic UDP discovery + TCP handshake + sync
        let mut synced = false;
        for _ in 0..60 {
            let a_sees_b = state_a
                .lock()
                .unwrap()
                .dht
                .get_closest_peers()
                .iter()
                .any(|p| matches!(p, PeerAddress::Tcp(addr) if addr.port() == actual_port_b));
            let b_sees_a = state_b
                .lock()
                .unwrap()
                .dht
                .get_closest_peers()
                .iter()
                .any(|p| matches!(p, PeerAddress::Tcp(addr) if addr.port() == actual_port_a));
            let b_has_claim = state_b
                .lock()
                .unwrap()
                .vault
                .resolve_pns_claim("alice_local")
                .ok()
                .flatten()
                .is_some();
            let b_has_msg = state_b
                .lock()
                .unwrap()
                .vault
                .get_channel_messages("general", 10)
                .unwrap_or_default()
                .iter()
                .any(|m| m.content == "Ahoy from Node A via auto-discovery!");

            let b_has_app_rec = state_b
                .lock()
                .unwrap()
                .vault
                .get_app_records_by_key("forge", "repo", "alice_local--mesh-demo", 1)
                .map(|r| !r.is_empty())
                .unwrap_or(false);

            if a_sees_b && b_sees_a && b_has_claim && b_has_msg && b_has_app_rec {
                synced = true;
                break;
            }
            sleep(Duration::from_millis(100)).await;
        }

        assert!(
            synced,
            "Node A and Node B must auto-discover each other locally and sync PNS + chat messages"
        );

        // Verify on-demand block fetching over TCP from Node A to Node B
        let fetched = fetch_site_block_on_demand(&state_b, site_block.cid)
            .await
            .expect("Node B should fetch Alice's site block on demand from Node A");
        assert_eq!(fetched.data, b"<h1>Alice Decentralized Site</h1>");
    }

    #[tokio::test]
    async fn test_manual_connect_and_three_node_peer_exchange() {
        let state_a = make_test_node("wan_alice");
        let state_b = make_test_node("wan_bob");
        let state_c = make_test_node("wan_carol");

        // Disable UDP multicast to simulate 3 nodes on separate WAN networks
        let p_a = find_available_port(29200).await;
        setup_networking(&state_a, None, vec![], p_a, 0, false)
            .await
            .unwrap();
        let p_b = find_available_port(p_a + 1).await;
        setup_networking(&state_b, None, vec![], p_b, 0, false)
            .await
            .unwrap();
        let p_c = find_available_port(p_b + 1).await;
        setup_networking(&state_c, None, vec![], p_c, 0, false)
            .await
            .unwrap();

        let port_a = state_a.lock().unwrap().transport.as_ref().unwrap().local_addr().port();
        let port_b = state_b.lock().unwrap().transport.as_ref().unwrap().local_addr().port();
        let port_c = state_c.lock().unwrap().transport.as_ref().unwrap().local_addr().port();

        // 1. A connects to B
        connect_to_peer(&state_a, &format!("127.0.0.1:{}", port_b))
            .await
            .expect("A connects to B");

        // Give B a brief moment to register A before C joins
        sleep(Duration::from_millis(150)).await;

        // 2. C connects to B -> B's PeerExchangeResponse tells C about A, C pings A!
        connect_to_peer(&state_c, &format!("127.0.0.1:{}", port_b))
            .await
            .expect("C connects to B");

        let mut mesh_formed = false;
        for _ in 0..40 {
            let a_sees_c = state_a
                .lock()
                .unwrap()
                .dht
                .get_closest_peers()
                .iter()
                .any(|p| matches!(p, PeerAddress::Tcp(addr) if addr.port() == port_c));
            let c_sees_a = state_c
                .lock()
                .unwrap()
                .dht
                .get_closest_peers()
                .iter()
                .any(|p| matches!(p, PeerAddress::Tcp(addr) if addr.port() == port_a));
            if a_sees_c && c_sees_a {
                mesh_formed = true;
                break;
            }
            sleep(Duration::from_millis(100)).await;
        }

        assert!(
            mesh_formed,
            "3-node WAN mesh must transitively discover peers via PeerExchange"
        );
    }

    #[tokio::test]
    async fn test_stress_four_node_mesh_concurrent_app_sync() {
        let mut states = Vec::new();
        let mut ports = Vec::new();
        let mut next_port = 41500u16;

        for idx in 0..4 {
            let st = make_test_node(&format!("stress_node_{}", idx));
            let p = find_available_port(next_port).await;
            setup_networking(&st, None, vec![], p, 0, false)
                .await
                .unwrap();
            let bound_port = st.lock().unwrap().transport.as_ref().unwrap().local_addr().port();
            next_port = bound_port + 1;
            states.push(st);
            ports.push(bound_port);
        }

        // Form a 4-node chain/ring: 0 <-> 1 <-> 2 <-> 3 <-> 0
        for i in 0..4 {
            let target_port = ports[(i + 1) % 4];
            connect_to_peer(&states[i], &format!("127.0.0.1:{}", target_port))
                .await
                .expect("peer connect");
        }
        sleep(Duration::from_millis(250)).await;

        // Concurrently blast 60 signed AppRecords (15 per node) across multiple peer-hosted apps
        let apps = ["forge", "stash", "cove", "wiki", "sound", "paste", "tomatoes", "tube"];
        let mut tasks = Vec::new();
        for (node_idx, st) in states.iter().enumerate() {
            let st_clone = Arc::clone(st);
            tasks.push(tokio::spawn(async move {
                for seq in 0..15 {
                    let app_id = apps[(node_idx * 15 + seq) % apps.len()];
                    let rec = {
                        let mut guard = st_clone.lock().unwrap();
                        let payload = serde_json::json!({
                            "origin": node_idx,
                            "seq": seq,
                            "msg": format!("stress-payload-{}-{}", node_idx, seq),
                        })
                        .to_string();
                        let r = pirate_block::AppRecord::new(
                            app_id,
                            "stress_item",
                            format!("key-{}-{}", node_idx, seq),
                            guard.handle.clone(),
                            payload,
                            &guard.identity.signing_key,
                        );
                        guard.vault.store_app_record(&r).unwrap();
                        guard.tick_clock();
                        r
                    };
                    broadcast_event(&st_clone, &TransportEvent::AppRecordAnnounce { record: rec }).await;
                }
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }

        // Wait for gossip convergence across all 4 nodes (expect all 60 records on every node)
        let mut converged = false;
        for _ in 0..60 {
            let counts: Vec<usize> = states
                .iter()
                .map(|st| {
                    st.lock()
                        .unwrap()
                        .vault
                        .get_recent_app_records(200)
                        .unwrap_or_default()
                        .len()
                })
                .collect();
            if counts.iter().all(|&c| c >= 60) {
                converged = true;
                break;
            }
            sleep(Duration::from_millis(100)).await;
        }

        let final_counts: Vec<usize> = states
            .iter()
            .map(|st| {
                st.lock()
                    .unwrap()
                    .vault
                    .get_recent_app_records(200)
                    .unwrap_or_default()
                    .len()
            })
            .collect();
        assert!(
            converged,
            "All 4 nodes must converge on all 60 concurrent AppRecords; got counts {:?}",
            final_counts
        );
    }

    #[test]
    fn test_normalize_peer_spec_variants() {
        assert_eq!(
            normalize_peer_spec("pirate://seed.example.org:9005/", 9001).as_deref(),
            Some("seed.example.org:9005")
        );
        assert_eq!(
            normalize_peer_spec("seed.example.org", 9001).as_deref(),
            Some("seed.example.org:9001")
        );
        assert_eq!(
            normalize_peer_spec("tcp://192.168.1.50:9002", 9001).as_deref(),
            Some("192.168.1.50:9002")
        );
        assert_eq!(
            normalize_peer_spec("192.168.1.50", 9001).as_deref(),
            Some("192.168.1.50:9001")
        );
        assert_eq!(
            normalize_peer_spec("[::1]", 9001).as_deref(),
            Some("[::1]:9001")
        );
        assert_eq!(
            normalize_peer_spec("[::1]:9010", 9001).as_deref(),
            Some("[::1]:9010")
        );
        assert!(normalize_peer_spec("   ", 9001).is_none());
    }

    #[tokio::test]
    async fn test_blocked_user_content_rejected_at_network_ingest() {
        let receiver = make_test_node("receiver_node");
        let sender = make_test_node("blocked_troll");

        let p1 = find_available_port(43500).await;
        setup_networking(&receiver, None, vec![], p1, 0, false).await.unwrap();
        let recv_port = receiver.lock().unwrap().transport.as_ref().unwrap().local_addr().port();

        let p2 = find_available_port(recv_port + 1).await;
        setup_networking(&sender, None, vec![], p2, 0, false).await.unwrap();

        // Pre-emptively block @blocked_troll on receiver BEFORE connecting or receiving anything
        {
            let guard = receiver.lock().unwrap();
            let mut prefs = crate::apps::curation::load_prefs(&guard.vault);
            prefs.blocked_handles.push("blocked_troll".to_string());
            crate::apps::curation::save_prefs(&guard.vault, &prefs);
        }

        connect_to_peer(&sender, &format!("127.0.0.1:{}", recv_port))
            .await
            .expect("connect");
        sleep(Duration::from_millis(120)).await;

        // Sender broadcasts an AppRecord over the live TCP mesh
        let rec = {
            let guard = sender.lock().unwrap();
            let r = pirate_block::AppRecord::new(
                "paste",
                "snippet",
                "public",
                guard.handle.clone(),
                "{\"title\":\"Should never be stored on receiver\"}",
                &guard.identity.signing_key,
            );
            guard.vault.store_app_record(&r).unwrap();
            r
        };
        broadcast_event(&sender, &TransportEvent::AppRecordAnnounce { record: rec }).await;

        // Wait briefly and verify receiver's vault still has ZERO records from the blocked user
        sleep(Duration::from_millis(300)).await;
        let received_recs = receiver
            .lock()
            .unwrap()
            .vault
            .get_recent_app_records(50)
            .unwrap_or_default();
        assert!(
            received_recs.is_empty(),
            "Blocked user's incoming AppRecord must be dropped at ingest before SQLite storage"
        );
    }

    #[tokio::test]
    async fn test_multi_device_pairing_remote_verify_and_live_revocation() {
        use axum::extract::State;
        use axum::response::IntoResponse;
        use axum::Json;

        let pc_root = make_test_node("blackbeard");
        let phone = make_test_node("signed_out");
        {
            let mut g = phone.lock().unwrap();
            g.signed_in = false;
            g.needs_onboarding = true;
            g.identity_path = std::env::temp_dir().join(format!(
                "pirate_phone_pair_test_{}_{}.key",
                std::process::id(),
                crate::devices::now_unix_secs()
            ));
        }

        let p1 = find_available_port(43600).await;
        setup_networking(&pc_root, None, vec![], p1, 0, false).await.unwrap();
        let pc_port = pc_root.lock().unwrap().transport.as_ref().unwrap().local_addr().port();

        let p2 = find_available_port(pc_port + 1).await;
        setup_networking(&phone, None, vec![], p2, 0, false).await.unwrap();

        // 1. Phone initiates pairing request targeting @blackbeard + connects to PC peer
        let req_resp = crate::gateway::api_devices_pair_request_handler(
            State(Arc::clone(&phone)),
            Json(crate::gateway::DevicePairRequestBody {
                target_handle: "@blackbeard".to_string(),
                device_name: "Pixel 9".to_string(),
                peer_addr: Some(format!("127.0.0.1:{}", pc_port)),
                remember_on_device: Some(false),
            }),
        )
        .await
        .into_response();
        assert_eq!(req_resp.status(), axum::http::StatusCode::OK);
        let req_val: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(req_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let phone_sas = req_val["sas_code"].as_str().unwrap().to_string();
        let phone_pk = req_val["device_pubkey"].as_str().unwrap().to_string();

        // Wait for mesh gossip to deliver pair_request to PC
        let mut pc_saw_request = None;
        for _ in 0..30 {
            let list_resp = crate::gateway::api_devices_list_handler(State(Arc::clone(&pc_root)))
                .await
                .into_response();
            let list_val: serde_json::Value = serde_json::from_slice(
                &axum::body::to_bytes(list_resp.into_body(), usize::MAX)
                    .await
                    .unwrap(),
            )
            .unwrap();
            if let Some(arr) = list_val["pending_requests"].as_array() {
                if let Some(found) = arr.iter().find(|r| r["device_pubkey"] == phone_pk) {
                    pc_saw_request = Some(found.clone());
                    break;
                }
            }
            sleep(Duration::from_millis(80)).await;
        }
        let incoming = pc_saw_request.expect("PC root should receive phone pairing request over mesh");
        assert_eq!(incoming["sas_code"].as_str().unwrap(), phone_sas);
        assert_eq!(incoming["device_name"].as_str().unwrap(), "Pixel 9");

        // 2. PC root approves Pixel 9 for 24h (zero root secrets sent!)
        let approve_resp = crate::gateway::api_devices_pair_approve_handler(
            State(Arc::clone(&pc_root)),
            Json(crate::gateway::DevicePairApproveBody {
                device_pubkey: Some(phone_pk.clone()),
                device_name: Some("Pixel 9".to_string()),
                pairing_token: None,
                duration: Some("24h".to_string()),
                expires_in_secs: None,
            }),
        )
        .await
        .into_response();
        assert_eq!(approve_resp.status(), axum::http::StatusCode::OK);

        // 3. Phone polls and automatically becomes signed-in linked device for @blackbeard
        let mut approved = false;
        for _ in 0..30 {
            let poll_resp = crate::gateway::api_devices_pair_poll_handler(State(Arc::clone(&phone)))
                .await
                .into_response();
            let poll_val: serde_json::Value = serde_json::from_slice(
                &axum::body::to_bytes(poll_resp.into_body(), usize::MAX)
                    .await
                    .unwrap(),
            )
            .unwrap();
            if poll_val["status"] == "approved" {
                assert_eq!(poll_val["handle"], "blackbeard");
                approved = true;
                break;
            }
            sleep(Duration::from_millis(80)).await;
        }
        assert!(approved, "Phone should auto-activate once root-signed cert arrives");

        // Verify phone never received PC's root private key!
        let root_pk = pc_root.lock().unwrap().node_id.clone();
        assert_ne!(phone.lock().unwrap().node_id, root_pk);
        assert_eq!(phone.lock().unwrap().effective_root_pubkey(), root_pk);
        assert!(phone.lock().unwrap().is_linked_device());

        // 4. Phone signs a challenge; remote node verifies it as @blackbeard with zero secrets
        let sig_resp = crate::gateway::api_devices_sign_challenge_handler(
            State(Arc::clone(&phone)),
            Json(crate::gateway::DeviceSignChallengeBody {
                message: "verify-me-remotely".to_string(),
            }),
        )
        .await
        .into_response();
        let sig_val: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(sig_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let verify_resp = crate::gateway::api_devices_verify_handler(
            State(Arc::clone(&pc_root)),
            Json(crate::gateway::DeviceVerifyBody {
                claimed_root_pubkey: root_pk.clone(),
                signer_pubkey: sig_val["signer_pubkey"].as_str().unwrap().to_string(),
                message: "verify-me-remotely".to_string(),
                signature_hex: sig_val["signature_hex"].as_str().unwrap().to_string(),
            }),
        )
        .await
        .into_response();
        let verify_val: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(verify_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(verify_val["valid"], true);
        assert_eq!(verify_val["mode"], "delegated_device");

        // 5. PC revokes Pixel 9 -> gossips revocation -> Phone auto-signs out immediately!
        let rev_resp = crate::gateway::api_devices_revoke_handler(
            State(Arc::clone(&pc_root)),
            Json(crate::gateway::DeviceRevokeBody {
                device_pubkey: phone_pk.clone(),
                reason: Some("Lost device test".to_string()),
            }),
        )
        .await
        .into_response();
        assert_eq!(rev_resp.status(), axum::http::StatusCode::OK);

        let mut phone_auto_signed_out = false;
        for _ in 0..30 {
            if !phone.lock().unwrap().signed_in {
                phone_auto_signed_out = true;
                break;
            }
            sleep(Duration::from_millis(80)).await;
        }
        assert!(
            phone_auto_signed_out,
            "Revoked linked device must automatically sign out upon receiving root revocation"
        );

        let verify_after_rev = crate::gateway::api_devices_verify_handler(
            State(Arc::clone(&pc_root)),
            Json(crate::gateway::DeviceVerifyBody {
                claimed_root_pubkey: root_pk,
                signer_pubkey: phone_pk,
                message: "verify-me-remotely".to_string(),
                signature_hex: sig_val["signature_hex"].as_str().unwrap().to_string(),
            }),
        )
        .await
        .into_response();
        let verify_after_val: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(verify_after_rev.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(verify_after_val["valid"], false);
    }

    #[test]
    fn test_gossip_rate_limiter_burst_and_throttle() {
        let mut rl = GossipRateLimiter::new(5.0, 1.0);
        for _ in 0..5 {
            assert!(rl.allow("spammer_pubkey", 1.0));
        }
        // 6th immediate event in same instant must be throttled
        assert!(!rl.allow("spammer_pubkey", 1.0));
        // Distinct legitimate peer still has its own independent bucket
        assert!(rl.allow("legit_peer_pubkey", 1.0));
    }

    #[test]
    fn test_parse_seed_pool_json_both_formats() {
        let seeds_doc = serde_json::json!({
            "version": 1,
            "bootstrap_nodes": ["157.245.173.170:9001", " seed2.example.org:9001 ", "157.245.173.170:9001"]
        });
        assert_eq!(
            parse_seed_pool_json(&seeds_doc),
            vec![
                "157.245.173.170:9001".to_string(),
                "seed2.example.org:9001".to_string(),
            ]
        );

        let gateway_doc = serde_json::json!({
            "count": 2,
            "nodes": [
                { "public_addr": "157.245.173.170:9001" },
                { "public_addr": "203.0.113.50:9001" }
            ]
        });
        assert_eq!(
            parse_seed_pool_json(&gateway_doc),
            vec![
                "157.245.173.170:9001".to_string(),
                "203.0.113.50:9001".to_string(),
            ]
        );
    }
}
