use crate::node_state::NodeState;
use pirate_storage::BlockStore;
use pirate_transport::{PeerAddress, TcpTransportAdapter, TransportAdapter, TransportEvent};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::time::{sleep, Duration};

pub const PUBLIC_REGISTRY_FILE: &str = "public_nodes.json";
pub const PROFILE_APP_ID: &str = "pirate_profile";
pub const KIND_USER_PROFILE: &str = "user_profile";
/// Maximum size for explicit on-demand `BlockRequest`/`BlockResponse` transfers (SoundWave songs, PirateTube videos, Stash files).
/// Kept at 60 MiB so bincode + PRX1 AEAD framing stays well inside TCP `MAX_FRAME_SIZE` (64 MiB).
pub const MAX_RELAYED_BLOCK_BYTES: usize = 60 * 1024 * 1024; // 60 MiB
/// Maximum size for unsolicited background asset pushes (posters, avatars, banners, icons, fonts).
/// Larger media files (songs, videos) stay 100% on-demand when requested via `/blob/:cid`.
pub const MAX_PUSH_BLOCK_BYTES: usize = 2 * 1024 * 1024; // 2 MiB

/// Builds a cryptographically signed `AppRecord` carrying the local user's `UserProfile`
/// so profile updates (handle, bio, avatar, custom status, font, badge) gossip over the swarm
/// and survive relay hops using existing `AppRecordAnnounce` wire framing.
pub fn build_signed_profile_record(guard: &NodeState) -> Option<pirate_block::AppRecord> {
    if !guard.signed_in || guard.anonymous_mode {
        return None;
    }
    let pk = guard.identity.signing_key.verifying_key().to_bytes();
    let pk_hex = pirate_block::to_hex(&pk);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let prof = pirate_block::UserProfile {
        pubkey: pk,
        handle: guard.handle.clone(),
        avatar: guard.avatar.clone(),
        bio: guard.bio.clone(),
        custom_status: guard.custom_status.clone(),
        updated_at: now,
        custom_font: guard.custom_font.clone(),
        custom_font_cid: guard.custom_font_cid.clone(),
        name_animation: guard.name_animation.clone(),
        badge_style: guard.badge_style.clone(),
    };
    let payload_json = serde_json::to_string(&prof).ok()?;
    Some(pirate_block::AppRecord::new(
        PROFILE_APP_ID,
        KIND_USER_PROFILE,
        pk_hex,
        guard.handle.clone(),
        payload_json,
        &guard.identity.signing_key,
    ))
}

/// Persists the local user's signed profile `AppRecord` into the vault and broadcasts it to peers.
pub async fn broadcast_local_profile(state: &Arc<Mutex<NodeState>>) {
    let rec_opt = {
        let guard = state.lock().unwrap();
        let rec = build_signed_profile_record(&guard);
        if let Some(ref r) = rec {
            let _ = guard.vault.store_app_record(r);
        }
        rec
    };
    if let Some(record) = rec_opt {
        let evt = TransportEvent::AppRecordAnnounce { record };
        broadcast_event(state, &evt).await;
    }
}

/// Applies an authenticated `pirate_profile`/`user_profile` AppRecord to the local `user_profiles`
/// table, enforcing that `profile.pubkey == record.author_pubkey` so nobody can spoof another user.
fn apply_profile_app_record(vault: &pirate_storage::SqliteVault, record: &pirate_block::AppRecord) {
    if record.app_id != PROFILE_APP_ID || record.kind != KIND_USER_PROFILE {
        return;
    }
    if let Ok(prof) = serde_json::from_str::<pirate_block::UserProfile>(&record.payload_json) {
        if prof.pubkey != record.author_pubkey {
            return;
        }
        let existing_ts = vault
            .get_user_profile(&prof.pubkey)
            .ok()
            .flatten()
            .map(|p| p.updated_at)
            .unwrap_or(0);
        if prof.updated_at >= existing_ts {
            let _ = vault.store_user_profile(&prof);
        }
    }
}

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
        // Hard-bound memory if flooded by many synthetic random keys
        if self.buckets.len() >= 8192 {
            self.buckets
                .retain(|_, (_, last)| now.duration_since(*last) < Duration::from_secs(30));
            if self.buckets.len() >= 8192 {
                // Still saturated under synthetic-key flood: drop new unknown keys without growing OOM
                if !self.buckets.contains_key(source_key) {
                    return false;
                }
            }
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
    // Cap public node registry to 256 freshest entries to prevent unbounded disk growth
    if nodes.len() > 256 {
        nodes.sort_by_key(|n| std::cmp::Reverse(n.last_seen));
        nodes.truncate(256);
    }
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

    tokio::time::timeout(std::time::Duration::from_secs(3), stream.write_all(req.as_bytes()))
        .await
        .ok()?
        .ok()?;

    let mut response_buf = Vec::new();
    // Bounded 1 MiB + 5s read timeout so slow/malicious HTTP seed servers can never stall or OOM startup
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        stream.take(1024 * 1024).read_to_end(&mut response_buf),
    )
    .await
    .ok()?;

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

    // 1. Periodic Background Gossip & Seed-Recovery Task (Every 30 Seconds)
    let state_gossip = Arc::clone(state);
    let transport_gossip = Arc::clone(&transport);
    let recovery_seeds: Vec<SocketAddr> = {
        let mut s = default_seeds.clone();
        if let Some(bt) = bootstrap_target {
            if !s.contains(&bt) {
                s.push(bt);
            }
        }
        s
    };
    tokio::spawn(async move {
        loop {
            sleep(Duration::from_secs(30)).await;
            let (peers, self_pub_addr) = {
                let guard = state_gossip.lock().unwrap();
                let pub_a = guard
                    .public_addr
                    .as_deref()
                    .and_then(|s| s.trim_start_matches("tcp://").parse::<SocketAddr>().ok());
                (guard.dht.get_closest_peers(), pub_a)
            };

            // Auto-recover after temporary Wi-Fi outage or relay restart if DHT became empty!
            if peers.is_empty() && !recovery_seeds.is_empty() {
                let adv = advertised_peer_addr(&state_gossip, my_addr);
                for &sock in &recovery_seeds {
                    let peer = PeerAddress::Tcp(sock);
                    if is_self_peer(&peer, my_addr, self_pub_addr) {
                        continue;
                    }
                    {
                        let mut guard = state_gossip.lock().unwrap();
                        guard.dht.add_peer(peer.clone());
                    }
                    let t_clone = Arc::clone(&transport_gossip);
                    let s_clone = Arc::clone(&state_gossip);
                    let ping = TransportEvent::Ping {
                        listening_addr: adv.clone(),
                    };
                    tokio::spawn(async move {
                        if t_clone.send_event(&peer, &ping).await.is_ok() {
                            let mut guard = s_clone.lock().unwrap();
                            guard.dht.record_success(&peer);
                        }
                    });
                }
            }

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
        let mut pending_block_relays: std::collections::HashMap<
            String,
            (PeerAddress, std::time::Instant),
        > = std::collections::HashMap::new();
        let mut seen_dm_relays: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut seen_tortuga_relays: std::collections::HashSet<[u8; 32]> = std::collections::HashSet::new();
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
                                // Relays sync up to 100 validated PNS claims so CGNAT peers discover handles;
                                // personal nodes prioritize their own + recent claims.
                                let claims = guard
                                    .vault
                                    .get_all_pns_claims()
                                    .unwrap_or_default()
                                    .into_iter()
                                    .filter(|c| {
                                        guard.is_public
                                            || guard.anonymous_mode
                                            || c.owner_pubkey == my_pubkey
                                            || c.handle == guard.handle
                                    })
                                    .take(100)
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
                                let mut app_recs = guard.vault.get_recent_app_records(100).unwrap_or_default();
                                if let Some(my_prof_rec) = build_signed_profile_record(&guard) {
                                    app_recs.push(my_prof_rec);
                                }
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
                        let pk_hex = pirate_block::to_hex(&claim.owner_pubkey);
                        if !rate_limiter.allow(&pk_hex, 2.0) {
                            continue;
                        }
                        let should_relay = {
                            let mut guard = state_clone.lock().unwrap();
                            if crate::apps::curation::is_author_blocked_in_vault(
                                &guard.vault,
                                &claim.owner_pubkey,
                                &claim.handle,
                            ) {
                                false
                            } else {
                                let existing_claim =
                                    guard.vault.resolve_pns_claim(&claim.handle).ok().flatten();
                                let already_same = existing_claim
                                    .as_ref()
                                    .map(|e| {
                                        e.owner_pubkey == claim.owner_pubkey
                                            && e.sequence == claim.sequence
                                            && e.hash == claim.hash
                                    })
                                    .unwrap_or(false);
                                if already_same {
                                    false
                                } else {
                                    match claim.validate_against_existing(existing_claim.as_ref(), 3)
                                    {
                                        Ok(()) => {
                                            if let Err(e) = guard.vault.store_pns_claim(&claim) {
                                                eprintln!(
                                                    "[PNS] Failed to store claim for '{}': {}",
                                                    claim.handle, e
                                                );
                                                false
                                            } else {
                                                guard.pns.register_claim(claim.clone());
                                                guard.tick_clock();
                                                println!(
                                                    "[PNS] Validated and registered claim for handle '{}' (seq: {})",
                                                    claim.handle, claim.sequence
                                                );
                                                true
                                            }
                                        }
                                        Err(e) => {
                                            println!(
                                                "[PNS] Rejected invalid claim for handle '{}': {}",
                                                claim.handle, e
                                            );
                                            false
                                        }
                                    }
                                }
                            }
                        };
                        if should_relay {
                            let evt = TransportEvent::PnsClaimAnnounce { claim };
                            broadcast_event(&state_clone, &evt).await;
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
                            let hub_resp = {
                                let guard = state_clone.lock().unwrap();
                                Arc::clone(&guard.transport_hub)
                            };
                            tokio::spawn(async move {
                                let mut sent_tcp = false;
                                if matches!(requester, PeerAddress::Tcp(_)) {
                                    if t_resp.send_event(&requester, &resp).await.is_err() {
                                        let mut guard = s_resp.lock().unwrap();
                                        guard.dht.record_failure(&requester);
                                    } else {
                                        sent_tcp = true;
                                        let mut guard = s_resp.lock().unwrap();
                                        guard.dht.record_success(&requester);
                                    }
                                }
                                // If requester came from (or is reachable via) a secondary link
                                // (LoRa / Meshtastic / Modem / Pipe / Acoustic), also transmit over hub.
                                if !sent_tcp || hub_resp.has_secondary_links() {
                                    hub_resp.broadcast_secondary(&resp).await;
                                }
                            });
                        } else {
                            // Multi-hop relay forwarding: if we don't have the block locally,
                            // forward the request to our other connected peers (TCP + secondary links)
                            // and relay the verified BlockResponse back to `requester` when it arrives.
                            let now_inst = std::time::Instant::now();
                            pending_block_relays.retain(|_, (_, ts)| {
                                now_inst.duration_since(*ts) < Duration::from_secs(25)
                            });
                            if pending_block_relays.len() < 2048
                                && !pending_block_relays.contains_key(&request_id)
                            {
                                pending_block_relays
                                    .insert(request_id.clone(), (requester.clone(), now_inst));
                                let (forward_peers, public_addr, hub_fwd) = {
                                    let guard = state_clone.lock().unwrap();
                                    let pub_a = guard.public_addr.as_deref().and_then(|s| {
                                        s.trim_start_matches("tcp://").parse::<SocketAddr>().ok()
                                    });
                                    (
                                        guard.dht.get_closest_peers(),
                                        pub_a,
                                        Arc::clone(&guard.transport_hub),
                                    )
                                };
                                let fwd_req = TransportEvent::BlockRequest {
                                    request_id,
                                    block_hash,
                                    requester: advertised_peer_addr(&state_clone, my_addr),
                                };
                                let s_fwd = Arc::clone(&state_clone);
                                let t_fwd = Arc::clone(&transport_clone);
                                tokio::spawn(async move {
                                    for peer in forward_peers {
                                        if peer == requester
                                            || is_self_peer(&peer, my_addr, public_addr)
                                        {
                                            continue;
                                        }
                                        if t_fwd.send_event(&peer, &fwd_req).await.is_err() {
                                            let mut guard = s_fwd.lock().unwrap();
                                            guard.dht.record_failure(&peer);
                                        }
                                    }
                                    if hub_fwd.has_secondary_links() {
                                        hub_fwd.broadcast_secondary(&fwd_req).await;
                                    }
                                });
                            }
                        }
                    }

                    TransportEvent::BlockResponse { request_id, block } => {
                        let is_push = request_id.starts_with("push:") || request_id.is_empty();
                        let max_allowed = if is_push {
                            MAX_PUSH_BLOCK_BYTES
                        } else {
                            MAX_RELAYED_BLOCK_BYTES
                        };
                        if block.data.len() <= max_allowed && block.verify_cid().is_ok() {
                            let allow_cache = if is_push {
                                rate_limiter.allow("asset_push", 5.0)
                            } else {
                                true
                            };
                            if allow_cache {
                                let mut guard = state_clone.lock().unwrap();
                                let _ = guard.vault.store_block(&block, false);
                            }
                            if let Some((orig_requester, _)) =
                                pending_block_relays.remove(&request_id)
                            {
                                let resp = TransportEvent::BlockResponse { request_id, block };
                                let s_resp = Arc::clone(&state_clone);
                                let t_resp = Arc::clone(&transport_clone);
                                let hub_resp = {
                                    let guard = state_clone.lock().unwrap();
                                    Arc::clone(&guard.transport_hub)
                                };
                                tokio::spawn(async move {
                                    let mut sent_tcp = false;
                                    if matches!(orig_requester, PeerAddress::Tcp(_)) {
                                        if t_resp.send_event(&orig_requester, &resp).await.is_err() {
                                            let mut guard = s_resp.lock().unwrap();
                                            guard.dht.record_failure(&orig_requester);
                                        } else {
                                            sent_tcp = true;
                                            let mut guard = s_resp.lock().unwrap();
                                            guard.dht.record_success(&orig_requester);
                                        }
                                    }
                                    if !sent_tcp || hub_resp.has_secondary_links() {
                                        hub_resp.broadcast_secondary(&resp).await;
                                    }
                                });
                            }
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
                            } else if !guard.vault.has_channel_message(&message.id) {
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
                        if payload.len() > 64 * 1024
                            || !rate_limiter.allow(&format!("rtc:{}", from_handle), 1.0)
                        {
                            continue;
                        }
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_millis() as u64;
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
                        let should_relay = {
                            let guard = state_clone.lock().unwrap();
                            if crate::apps::curation::is_author_blocked_in_vault(
                                &guard.vault,
                                &space.owner_pubkey,
                                "",
                            ) {
                                false
                            } else {
                                // Never let a different pubkey overwrite an existing space (anti-hijack)
                                let existing_spaces = guard.vault.get_all_spaces().unwrap_or_default();
                                let existing = existing_spaces.iter().find(|s| s.id == space.id);
                                let owner_ok = match existing {
                                    Some(ex) => {
                                        ex.owner_pubkey == space.owner_pubkey
                                            || ex.owner_pubkey == [0u8; 32]
                                    }
                                    None => space.id != "commons",
                                };
                                if !owner_ok {
                                    false
                                } else {
                                    let existing_chs =
                                        guard.vault.get_space_channels(&space.id).unwrap_or_default();
                                    let changed = existing.is_none()
                                        || existing_chs.len() != channels.len()
                                        || existing.map(|e| e.name != space.name).unwrap_or(false);
                                    let _ = guard.vault.store_space(&space);
                                    for ch in &channels {
                                        if ch.space_id == space.id {
                                            let _ = guard.vault.store_space_channel(ch);
                                        }
                                    }
                                    changed
                                }
                            }
                        };
                        if should_relay {
                            let evt = TransportEvent::SpaceAnnounce { space, channels };
                            broadcast_event(&state_clone, &evt).await;
                        }
                    }
                    TransportEvent::PublicNodeAnnounce { entry } => {
                        if rate_limiter.allow(&format!("pub:{}", entry.node_id), 2.0)
                            && entry.verify()
                        {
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
                        let existing_spaces = guard.vault.get_all_spaces().unwrap_or_default();
                        let owner_ok = match existing_spaces.iter().find(|s| s.id == space.id) {
                            Some(ex) => {
                                ex.owner_pubkey == space.owner_pubkey
                                    || ex.owner_pubkey == [0u8; 32]
                            }
                            None => space.id != "commons",
                        };
                        if owner_ok
                            && !crate::apps::curation::is_user_blocked(&prefs, &owner_pk_hex, "")
                        {
                            let _ = guard.vault.store_space(&space);
                            for ch in &channels {
                                if ch.space_id == space.id {
                                    let _ = guard.vault.store_space_channel(ch);
                                }
                            }
                            for r in &roles {
                                if r.space_id == space.id {
                                    let _ = guard.vault.store_space_role(r);
                                }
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
                        // Spawn bridge handling off the main mesh event loop so slow game sockets
                        // NEVER stall gossip, WebRTC signaling, or block fetching!
                        let bridge = {
                            let guard = state_clone.lock().unwrap();
                            Arc::clone(&guard.bridge)
                        };
                        let st_br = Arc::clone(&state_clone);
                        tokio::spawn(async move {
                            bridge.handle_event(event, st_br).await;
                        });
                    }
                    TransportEvent::MailboxDeposit { envelope }
                    | TransportEvent::DirectMessageDeliver { envelope } => {
                        if envelope.content.len() > MAX_INCOMING_DM_CONTENT_BYTES
                            || !rate_limiter.allow(&envelope.from_pubkey, 1.0)
                        {
                            continue;
                        }
                        // Use Unix SECONDS to match DirectMessageEnvelope.expires_at & delegation certs!
                        let now_secs = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs();
                        if envelope.verify().is_ok() && !envelope.is_expired(now_secs) {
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
                                        now_secs,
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
                                        // Mandatory E2EE: strictly require valid e2ee:v1: ciphertext!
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
                                            Ok(None) | Err(_) => false,
                                        };
                                        if decrypt_ok {
                                            let _ = guard.vault.store_direct_message(&dm);
                                            let _ = guard.vault.store_friend(
                                                &envelope.from_pubkey,
                                                &envelope.from_handle,
                                                "friend",
                                            );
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
                            } else {
                                // Relay live E2EE DMs immediately to online CGNAT peers (deduped)!
                                if seen_dm_relays.len() > 8192 {
                                    seen_dm_relays.clear();
                                }
                                if seen_dm_relays.insert(envelope.id.clone()) {
                                    let fwd = TransportEvent::DirectMessageDeliver { envelope };
                                    broadcast_event(&state_clone, &fwd).await;
                                }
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
                            let should_relay = {
                                let guard = state_clone.lock().unwrap();
                                if !crate::apps::curation::is_author_blocked_in_vault(
                                    &guard.vault,
                                    &post.author_pubkey,
                                    &post.author_handle,
                                ) {
                                    let _ = guard.vault.store_tortuga_post(&post);
                                    if seen_tortuga_relays.len() > 8192 {
                                        seen_tortuga_relays.clear();
                                    }
                                    seen_tortuga_relays.insert(post.id)
                                } else {
                                    false
                                }
                            };
                            if should_relay {
                                let evt = TransportEvent::TortugaPostAnnounce { post };
                                broadcast_event(&state_clone, &evt).await;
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
                            let my_pk = guard.identity.signing_key.verifying_key().to_bytes();
                            if (record.app_id == PROFILE_APP_ID && record.author_pubkey == my_pk)
                                || crate::apps::curation::is_author_blocked_in_vault(
                                    &guard.vault,
                                    &record.author_pubkey,
                                    &record.author_handle,
                                )
                            {
                                false
                            } else {
                                match guard.vault.store_app_record(&record) {
                                    Ok(true) => {
                                        guard.tick_clock();
                                        apply_profile_app_record(&guard.vault, &record);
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
    use std::sync::OnceLock;
    type InflightKey = (String, [u8; 32]);
    type InflightMap = std::collections::HashMap<InflightKey, Arc<tokio::sync::Notify>>;
    static INFLIGHT: OnceLock<Mutex<InflightMap>> = OnceLock::new();

    // 1. Check local vault first
    let node_key = {
        let guard = state.lock().unwrap();
        if let Ok(block) = guard.vault.get_block(&block_hash) {
            return Some(block);
        }
        guard.node_id.clone()
    };

    // 1b. Coalesce simultaneous browser Range requests for the same CID so a 20 MB song/video
    // isn't requested 3x in parallel over the wire.
    let key = (node_key, block_hash);
    let (notify, is_leader) = {
        let map_lock = INFLIGHT.get_or_init(|| Mutex::new(std::collections::HashMap::new()));
        let mut map = map_lock.lock().unwrap();
        if let Some(existing) = map.get(&key) {
            (Arc::clone(existing), false)
        } else {
            let n = Arc::new(tokio::sync::Notify::new());
            map.insert(key.clone(), Arc::clone(&n));
            (n, true)
        }
    };

    if !is_leader {
        let _ = tokio::time::timeout(Duration::from_secs(21), notify.notified()).await;
        let guard = state.lock().unwrap();
        return guard.vault.get_block(&block_hash).ok();
    }

    struct InflightGuard {
        key: InflightKey,
        notify: Arc<tokio::sync::Notify>,
    }
    impl Drop for InflightGuard {
        fn drop(&mut self) {
            if let Some(map_lock) = INFLIGHT.get() {
                if let Ok(mut map) = map_lock.lock() {
                    map.remove(&self.key);
                }
            }
            self.notify.notify_waiters();
        }
    }
    let _inflight_guard = InflightGuard { key, notify };

    // Re-check local vault in case another fetch finished right before we became leader
    {
        let guard = state.lock().unwrap();
        if let Ok(block) = guard.vault.get_block(&block_hash) {
            return Some(block);
        }
    }

    // 2. Fetch missing block simultaneously from ALL transports (TCP + LoRa/KISS/Meshtastic/Modem/Pipe/Acoustic).
    // Whichever transport delivers the BLAKE3-verified block first wins!
    let (transport_opt, hub) = {
        let guard = state.lock().unwrap();
        (guard.transport.clone(), Arc::clone(&guard.transport_hub))
    };
    if transport_opt.is_none() && !hub.has_secondary_links() {
        return None;
    }

    static BLOCK_REQ_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let seq = BLOCK_REQ_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let request_id = format!(
        "{:x}-{}-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
        std::process::id(),
        seq
    );

    let mut tcp_rx = match transport_opt.as_ref() {
        Some(t) => Some(t.subscribe().await),
        None => None,
    };
    let mut hub_rx = hub.subscribe();

    let requester = match transport_opt.as_ref() {
        Some(t) => advertised_peer_addr(state, t.local_addr()),
        None => PeerAddress::Reticulum("local".to_string()),
    };

    let req = TransportEvent::BlockRequest {
        request_id: request_id.clone(),
        block_hash,
        requester,
    };

    broadcast_event(state, &req).await;

    // Listen simultaneously across TCP AND all secondary transports up to 20 seconds
    let fetch_result = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let evt_res = if let Some(ref mut rx) = tcp_rx {
                tokio::select! {
                    r = rx.recv() => r,
                    r = hub_rx.recv() => r,
                }
            } else {
                hub_rx.recv().await
            };
            if let Ok(TransportEvent::BlockResponse {
                request_id: resp_id,
                block,
            }) = evt_res
            {
                if (resp_id == request_id || block.cid == block_hash)
                    && block.cid == block_hash
                    && block.verify_cid().is_ok()
                {
                    return Some(block);
                }
            }
        }
    })
    .await;

    let res = fetch_result.ok().flatten();
    // Cache verified block in local vault so this node becomes a seeder and avoids duplicate network requests
    if let Some(ref block) = res {
        let mut guard = state.lock().unwrap();
        let _ = guard.vault.store_block(block, false);
    }
    res
}

/// Returns the optimal chunk size for storing newly uploaded assets on this node:
/// - `8 KiB` (`LOW_BW_CHUNK_SIZE`) when low-bandwidth links (LoRa/Meshtastic/Modem/Acoustic) are active
///   so assets can be simultaneously aggregated across radio AND IP transports.
/// - `512 KiB` (`CHUNK_SIZE`) on broadband-only nodes.
pub fn preferred_chunk_size(guard: &NodeState) -> usize {
    if guard.transport_hub.has_low_bandwidth_links() {
        pirate_block::LOW_BW_CHUNK_SIZE
    } else {
        pirate_block::CHUNK_SIZE
    }
}

/// Stores raw asset bytes in the SQLite vault with an explicit chunk size.
pub fn store_chunked_asset_with_size(
    vault: &mut pirate_storage::SqliteVault,
    data: Vec<u8>,
    mime_type: &str,
    chunk_size: usize,
    pinned: bool,
) -> Result<(pirate_block::Block, usize), pirate_block::BlockError> {
    let (root_block, chunk_blocks) =
        pirate_block::ChunkManifest::split_asset_with_chunk_size(data, mime_type, chunk_size)?;
    let chunk_count = chunk_blocks.len();
    for chunk in &chunk_blocks {
        let _ = vault.store_block(chunk, pinned);
    }
    let _ = vault.store_block(&root_block, pinned);
    Ok((root_block, chunk_count))
}

/// Stores raw asset bytes in the node's vault, automatically selecting 8 KiB chunks when
/// low-bandwidth radio/modem links are active or 512 KiB chunks on broadband-only nodes.
pub fn store_chunked_asset_for_node(
    guard: &mut NodeState,
    data: Vec<u8>,
    mime_type: &str,
    pinned: bool,
) -> Result<(pirate_block::Block, usize), pirate_block::BlockError> {
    let chunk_size = preferred_chunk_size(guard);
    store_chunked_asset_with_size(&mut guard.vault, data, mime_type, chunk_size, pinned)
}

/// Fetches a single block by first targeting a specific swarm peer (for multi-source chunk
/// striping), then automatically falling back to a full-swarm/relay broadcast if that peer
/// doesn't hold the chunk or times out.
async fn fetch_block_striped(
    state: &Arc<Mutex<NodeState>>,
    block_hash: [u8; 32],
    preferred_peer: Option<PeerAddress>,
) -> Option<pirate_block::Block> {
    {
        let guard = state.lock().unwrap();
        if let Ok(block) = guard.vault.get_block(&block_hash) {
            return Some(block);
        }
    }

    if let Some(peer) = preferred_peer {
        let transport_info = {
            let guard = state.lock().unwrap();
            guard
                .transport
                .clone()
                .map(|t| (t.clone(), t.local_addr()))
        };
        if let Some((transport, local_addr)) = transport_info {
            static STRIPED_REQ_SEQ: std::sync::atomic::AtomicU64 =
                std::sync::atomic::AtomicU64::new(1);
            let seq = STRIPED_REQ_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let request_id = format!(
                "s-{:x}-{}-{}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos(),
                std::process::id(),
                seq
            );
            let mut rx = transport.subscribe().await;
            let req = TransportEvent::BlockRequest {
                request_id: request_id.clone(),
                block_hash,
                requester: advertised_peer_addr(state, local_addr),
            };
            if transport.send_event(&peer, &req).await.is_ok() {
                let direct_res = tokio::time::timeout(Duration::from_millis(2500), async {
                    loop {
                        if let Ok(TransportEvent::BlockResponse {
                            request_id: resp_id,
                            block,
                        }) = rx.recv().await
                        {
                            if resp_id == request_id || block.cid == block_hash {
                                return Some(block);
                            }
                        }
                    }
                })
                .await
                .ok()
                .flatten()
                .filter(|b| b.cid == block_hash && b.verify_cid().is_ok());

                if let Some(block) = direct_res {
                    let mut guard = state.lock().unwrap();
                    let _ = guard.vault.store_block(&block, false);
                    guard.dht.record_success(&peer);
                    return Some(block);
                }
            }
        }
    }

    // Fallback: broadcast across all connected peers & multi-hop relays
    fetch_site_block_on_demand(state, block_hash).await
}

/// BitTorrent-style parallel multi-source chunk downloader:
/// - Stripes chunk requests round-robin across all connected peers so N seeders upload
///   different chunks simultaneously.
/// - Limits concurrency to 6 active chunk transfers per asset fetch.
/// - Verifies every chunk's BLAKE3 CID and caches it locally immediately so this node
///   starts seeding completed chunks right away.
pub async fn fetch_chunks_parallel_swarm(
    state: &Arc<Mutex<NodeState>>,
    chunk_cids: &[[u8; 32]],
) -> Option<Vec<pirate_block::Block>> {
    let (peers, has_secondary) = {
        let guard = state.lock().unwrap();
        (
            guard.dht.get_closest_peers(),
            guard.transport_hub.has_secondary_links(),
        )
    };
    let sem = Arc::new(tokio::sync::Semaphore::new(6));
    let mut handles = Vec::with_capacity(chunk_cids.len());

    for (idx, &cid) in chunk_cids.iter().enumerate() {
        let s = Arc::clone(state);
        let permit_sem = Arc::clone(&sem);
        // When secondary transports (LoRa/Meshtastic/Modem/Pipe) are active, broadcast across ALL
        // transports simultaneously so whichever link delivers each verified chunk first wins;
        // on pure multi-peer TCP swarms, stripe round-robin across TCP peers with full fallback.
        let preferred = if !has_secondary && peers.len() > 1 {
            Some(peers[idx % peers.len()].clone())
        } else {
            None
        };
        handles.push(tokio::spawn(async move {
            let _permit = permit_sem.acquire_owned().await.ok()?;
            fetch_block_striped(&s, cid, preferred).await
        }));
    }

    let mut out = Vec::with_capacity(chunk_cids.len());
    for h in handles {
        let blk = h.await.ok().flatten()?;
        out.push(blk);
    }
    Some(out)
}

/// Transparently fetches an asset's full bytes (either a single direct `Block` or a multi-chunk
/// `PRCM1` `ChunkManifest` reassembled in parallel across multiple swarm peers).
/// Returns `(bytes, optional_manifest_mime_type)`.
pub async fn fetch_asset_bytes_on_demand(
    state: &Arc<Mutex<NodeState>>,
    root_cid: [u8; 32],
) -> Option<(Vec<u8>, Option<String>)> {
    let root_block = fetch_site_block_on_demand(state, root_cid).await?;
    if let Some(manifest) = pirate_block::ChunkManifest::try_decode(&root_block.data) {
        let chunks = fetch_chunks_parallel_swarm(state, &manifest.chunks).await?;
        let mut full = Vec::with_capacity(manifest.total_size as usize);
        for blk in chunks {
            full.extend_from_slice(&blk.data);
        }
        if full.len() as u64 != manifest.total_size {
            return None;
        }
        let mime = if manifest.mime_type.trim().is_empty() {
            None
        } else {
            Some(manifest.mime_type)
        };
        Some((full, mime))
    } else {
        Some((root_block.data, None))
    }
}

/// Result of a range-aware swarm asset fetch (supports instant chunked HTTP `Range` seeking
/// without downloading the entire file).
pub struct SwarmAssetSlice {
    pub data: Vec<u8>,
    pub total_len: usize,
    pub start: usize,
    pub end: usize,
    pub is_partial: bool,
    pub mime_hint: Option<String>,
}

/// Parses a single HTTP `Range: bytes=start-end` header against `total_len`.
pub fn parse_http_byte_range(range_header: &str, total_len: usize) -> Option<(usize, usize)> {
    if total_len == 0 {
        return None;
    }
    let spec = range_header.trim().strip_prefix("bytes=")?;
    let first = spec.split(',').next()?.trim();
    let (start_s, end_s) = first.split_once('-')?;

    if start_s.is_empty() {
        let suffix: usize = end_s.parse().ok()?;
        if suffix == 0 {
            return None;
        }
        let start = total_len.saturating_sub(suffix);
        return Some((start, total_len - 1));
    }

    let start: usize = start_s.parse().ok()?;
    if start >= total_len {
        return None;
    }
    let end = if end_s.is_empty() {
        total_len - 1
    } else {
        end_s.parse::<usize>().ok()?.min(total_len - 1)
    };
    if start > end {
        return None;
    }
    Some((start, end))
}

/// Fetches either the requested byte range (pulling ONLY the needed 512 KiB chunks in parallel
/// from multiple peers!) or the full asset for `/blob/:cid`.
/// Returns `Ok(Some(slice))`, `Ok(None)` if unreachable, or `Err(total_len)` on 416 Range Not Satisfiable.
pub async fn fetch_asset_range_on_demand(
    state: &Arc<Mutex<NodeState>>,
    root_cid: [u8; 32],
    range_header: Option<&str>,
) -> Result<Option<SwarmAssetSlice>, usize> {
    let Some(root_block) = fetch_site_block_on_demand(state, root_cid).await else {
        return Ok(None);
    };

    if let Some(manifest) = pirate_block::ChunkManifest::try_decode(&root_block.data) {
        let total_len = manifest.total_size as usize;
        let chunk_size = manifest.chunk_size as usize;
        let mime_hint = if manifest.mime_type.trim().is_empty() {
            None
        } else {
            Some(manifest.mime_type.clone())
        };

        if let Some(rh) = range_header {
            let Some((start, end)) = parse_http_byte_range(rh, total_len) else {
                return Err(total_len);
            };
            // Cap a single open-ended browser probe (e.g. `bytes=0-` on a 100 MB video) to 4 MiB
            // (8 chunks) so streaming starts immediately instead of waiting for all 200 chunks!
            let is_open_ended = rh
                .trim()
                .strip_prefix("bytes=")
                .and_then(|s| s.split(',').next())
                .and_then(|s| s.trim().split_once('-'))
                .map(|(_, e)| e.trim().is_empty())
                .unwrap_or(false);
            let effective_end = if is_open_ended && (end - start + 1) > 4 * 1024 * 1024 {
                (start + 4 * 1024 * 1024 - 1).min(total_len - 1)
            } else {
                end
            };

            let first_chunk = start / chunk_size;
            let last_chunk = effective_end / chunk_size;
            if last_chunk >= manifest.chunks.len() {
                return Ok(None);
            }
            let needed = &manifest.chunks[first_chunk..=last_chunk];
            let Some(blocks) = fetch_chunks_parallel_swarm(state, needed).await else {
                return Ok(None);
            };

            let mut window = Vec::with_capacity(blocks.iter().map(|b| b.data.len()).sum());
            for blk in blocks {
                window.extend_from_slice(&blk.data);
            }
            let base_offset = first_chunk * chunk_size;
            let local_start = start - base_offset;
            let local_end = effective_end - base_offset;
            if local_end >= window.len() {
                return Ok(None);
            }
            return Ok(Some(SwarmAssetSlice {
                data: window[local_start..=local_end].to_vec(),
                total_len,
                start,
                end: effective_end,
                is_partial: true,
                mime_hint,
            }));
        }

        // Full non-range fetch
        let Some(blocks) = fetch_chunks_parallel_swarm(state, &manifest.chunks).await else {
            return Ok(None);
        };
        let mut full = Vec::with_capacity(total_len);
        for blk in blocks {
            full.extend_from_slice(&blk.data);
        }
        if full.len() != total_len {
            return Ok(None);
        }
        return Ok(Some(SwarmAssetSlice {
            data: full,
            total_len,
            start: 0,
            end: total_len.saturating_sub(1),
            is_partial: false,
            mime_hint,
        }));
    }

    // Legacy single-block asset
    let total_len = root_block.data.len();
    if let Some(rh) = range_header {
        let Some((start, end)) = parse_http_byte_range(rh, total_len) else {
            return Err(total_len);
        };
        return Ok(Some(SwarmAssetSlice {
            data: root_block.data[start..=end].to_vec(),
            total_len,
            start,
            end,
            is_partial: true,
            mime_hint: None,
        }));
    }

    Ok(Some(SwarmAssetSlice {
        data: root_block.data,
        total_len,
        start: 0,
        end: total_len.saturating_sub(1),
        is_partial: false,
        mime_hint: None,
    }))
}

/// Fetches and permanently pins an asset (both its manifest and every chunk block if chunked)
/// so this node acts as a full seeder in the swarm.
pub async fn pin_asset_and_chunks(
    state: &Arc<Mutex<NodeState>>,
    root_cid: [u8; 32],
) -> Option<usize> {
    let root_block = fetch_site_block_on_demand(state, root_cid).await?;
    if let Some(manifest) = pirate_block::ChunkManifest::try_decode(&root_block.data) {
        let chunks = fetch_chunks_parallel_swarm(state, &manifest.chunks).await?;
        let mut guard = state.lock().unwrap();
        let _ = guard.vault.store_block(&root_block, true);
        let _ = guard.vault.set_block_pin_status(&root_cid, true);
        for blk in &chunks {
            let _ = guard.vault.store_block(blk, true);
            let _ = guard.vault.set_block_pin_status(&blk.cid, true);
        }
        Some(chunks.len() + 1)
    } else {
        let mut guard = state.lock().unwrap();
        let _ = guard.vault.store_block(&root_block, true);
        let _ = guard.vault.set_block_pin_status(&root_cid, true);
        Some(1)
    }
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

    // 2. Also ensure deposit reaches registered public nodes in parallel (never stalling on dead relays!)
    let public_nodes = load_public_nodes();
    let transport = {
        let guard = state.lock().unwrap();
        guard.transport.clone()
    };
    if let Some(t) = transport {
        for node in public_nodes {
            let clean = node.public_addr.trim().trim_start_matches("tcp://");
            if let Ok(addr) = clean.parse::<std::net::SocketAddr>() {
                let peer_addr = PeerAddress::Tcp(addr);
                let t_clone = Arc::clone(&t);
                let dep_clone = deposit.clone();
                tokio::spawn(async move {
                    let _ = t_clone.send_event(&peer_addr, &dep_clone).await;
                });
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

    #[tokio::test]
    async fn test_relay_multihop_block_fetch_profile_gossip_and_live_operators() {
        use axum::extract::{Query, State};
        use axum::response::IntoResponse;

        // 3-node topology: Alice <-> Relay <-> Bob (Alice and Bob do NOT know each other directly)
        let relay = make_test_node("anonymous_relay");
        {
            let mut g = relay.lock().unwrap();
            g.anonymous_mode = true;
            g.signed_in = false;
            g.is_public = true;
        }
        let alice = make_test_node("Alice");
        let bob = make_test_node("Bob");

        let relay_port = find_available_port(19510).await;
        let alice_port = find_available_port(relay_port + 1).await;
        let bob_port = find_available_port(alice_port + 1).await;

        setup_networking(&relay, None, vec![], relay_port, 0, false)
            .await
            .unwrap();
        let relay_addr: SocketAddr = format!("127.0.0.1:{}", relay_port).parse().unwrap();

        setup_networking(&alice, Some(relay_addr), vec![relay_addr], alice_port, 0, false)
            .await
            .unwrap();
        setup_networking(&bob, Some(relay_addr), vec![relay_addr], bob_port, 0, false)
            .await
            .unwrap();

        // Wait until Relay sees both Alice and Bob
        for _ in 0..40 {
            let cnt = relay.lock().unwrap().dht.peer_count();
            if cnt >= 2 {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }

        // 1. Bug #2 regression check: querying an unknown handle must NEVER return Bob's own profile!
        {
            let mut g = bob.lock().unwrap();
            g.update_profile(
                "Bob".to_string(),
                "".to_string(),
                "Bob secret bio".to_string(),
                "Chilling".to_string(),
                "".to_string(),
                "".to_string(),
                "".to_string(),
                "".to_string(),
            );
        }
        let unknown_resp = crate::gateway::api_profile_get_handler(
            State(Arc::clone(&bob)),
            Query(crate::gateway::ProfileQuery {
                handle: Some("NotInVaultYet".to_string()),
                pubkey: None,
            }),
        )
        .await
        .into_response();
        let unknown_val: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(unknown_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(unknown_val["found"], false);
        assert_eq!(unknown_val["is_self"], false);
        assert_eq!(unknown_val["handle"], "NotInVaultYet");
        assert!(unknown_val["bio"].is_null());

        // 2. Profile gossip across Relay -> Bob, and live Operators list in Swarm Spaces!
        let alice_pk_hex = {
            let mut g = alice.lock().unwrap();
            g.update_profile(
                "Alice".to_string(),
                "".to_string(),
                "Rotten Barnacles critic".to_string(),
                "Watching classics".to_string(),
                "".to_string(),
                "".to_string(),
                "".to_string(),
                "".to_string(),
            );
            g.node_id.clone()
        };
        broadcast_local_profile(&alice).await;

        let mut synced_alice = false;
        for _ in 0..60 {
            if let Ok(Some(p)) = bob
                .lock()
                .unwrap()
                .vault
                .get_user_profile_by_handle("alice")
            {
                if p.bio == "Rotten Barnacles critic" {
                    synced_alice = true;
                    break;
                }
            }
            sleep(Duration::from_millis(60)).await;
        }
        assert!(synced_alice, "Bob should receive Alice's updated signed profile via Relay");

        let alice_prof_resp = crate::gateway::api_profile_get_handler(
            State(Arc::clone(&bob)),
            Query(crate::gateway::ProfileQuery {
                handle: Some("Alice".to_string()),
                pubkey: None,
            }),
        )
        .await
        .into_response();
        let alice_prof_val: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(alice_prof_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(alice_prof_val["found"], true);
        assert_eq!(alice_prof_val["is_self"], false);
        assert_eq!(alice_prof_val["node_id"], alice_pk_hex);
        assert_eq!(alice_prof_val["bio"], "Rotten Barnacles critic");

        // Bug #1 regression check: Swarm Spaces /api/spaces includes Alice in Commons Operators!
        let spaces_resp = crate::apps::spaces::api_spaces_handler(State(Arc::clone(&bob)))
            .await
            .into_response();
        let spaces_val: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(spaces_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let commons = spaces_val
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["id"] == "commons")
            .expect("commons space must exist");
        let members = commons["members"].as_array().unwrap();
        assert!(
            members
                .iter()
                .any(|m| m["member_handle"] == "Alice" && m["member_pubkey"] == alice_pk_hex),
            "Swarm Commons Operators list must include synced user Alice"
        );
        assert!(
            members.iter().any(|m| m["member_handle"] == "Bob"),
            "Swarm Commons Operators list must include local user Bob"
        );

        // 3. Bug #3 regression check: Multi-hop movie poster fetch from Alice -> Relay -> Bob!
        let poster_bytes = b"\x89PNG\r\n\x1a\nFAKE_MOVIE_POSTER_PAYLOAD_1234567890".to_vec();
        let poster_block = Block::new(poster_bytes.clone()).unwrap();
        let poster_cid = poster_block.cid;
        {
            let mut g = alice.lock().unwrap();
            g.vault.store_block(&poster_block, true).unwrap();
        }
        // Confirm neither Relay nor Bob has the poster locally yet
        assert!(relay.lock().unwrap().vault.get_block(&poster_cid).is_err());
        assert!(bob.lock().unwrap().vault.get_block(&poster_cid).is_err());

        // Force Bob and Alice to talk ONLY through Relay (simulating two CGNAT clients behind a relay)
        {
            let mut g_bob = bob.lock().unwrap();
            g_bob.dht = pirate_sync::dht::DhtBridge::new(g_bob.node_id.clone());
            g_bob.dht.add_peer(PeerAddress::Tcp(relay_addr));
        }
        {
            let mut g_alice = alice.lock().unwrap();
            g_alice.dht = pirate_sync::dht::DhtBridge::new(g_alice.node_id.clone());
            g_alice.dht.add_peer(PeerAddress::Tcp(relay_addr));
        }
        let fetched = fetch_site_block_on_demand(&bob, poster_cid)
            .await
            .expect("Bob must fetch Alice's poster block via multi-hop Relay");
        assert_eq!(fetched.data, poster_bytes);
        // Relay must have cached the verified poster block in its own vault for future peers!
        assert!(
            relay.lock().unwrap().vault.get_block(&poster_cid).is_ok(),
            "Relay should cache verified relayed blocks for future peers"
        );

        // 4. SoundWave WAV track on-demand fetch via concurrent HTTP Range requests through Relay!
        let mut wav_bytes = b"RIFF\x24\x00\x00\x00WAVEfmt ".to_vec();
        wav_bytes.extend_from_slice(&[0x42u8; 8192]);
        let wav_block = Block::new(wav_bytes.clone()).unwrap();
        let wav_cid = wav_block.cid;
        let wav_cid_hex = pirate_block::to_hex(&wav_cid);
        {
            let mut g = alice.lock().unwrap();
            g.vault.store_block(&wav_block, true).unwrap();
        }
        assert!(relay.lock().unwrap().vault.get_block(&wav_cid).is_err());

        // Simulate a browser firing 2 simultaneous HTTP Range probes on `<audio src="/blob/...">`
        let mut h1 = axum::http::HeaderMap::new();
        h1.insert(axum::http::header::RANGE, "bytes=0-1023".parse().unwrap());
        let mut h2 = axum::http::HeaderMap::new();
        h2.insert(axum::http::header::RANGE, "bytes=1024-2047".parse().unwrap());
        let (r1, r2) = tokio::join!(
            crate::gateway::blob_handler(
                State(Arc::clone(&bob)),
                h1,
                axum::extract::Path(wav_cid_hex.clone()),
            ),
            crate::gateway::blob_handler(
                State(Arc::clone(&bob)),
                h2,
                axum::extract::Path(wav_cid_hex.clone()),
            ),
        );
        assert_eq!(r1.status(), axum::http::StatusCode::PARTIAL_CONTENT);
        assert_eq!(r1.headers()[axum::http::header::CONTENT_TYPE], "audio/wav");
        assert_eq!(r2.status(), axum::http::StatusCode::PARTIAL_CONTENT);
        let b1 = axum::body::to_bytes(r1.into_body(), usize::MAX).await.unwrap();
        let b2 = axum::body::to_bytes(r2.into_body(), usize::MAX).await.unwrap();
        assert_eq!(&b1[..], &wav_bytes[0..1024]);
        assert_eq!(&b2[..], &wav_bytes[1024..2048]);

        // 5. Pirate Stash & Forge on-demand file downloads traverse the same multi-hop Relay path!
        let stash_bytes = b"Sovereign tarball payload for Pirate Stash on-demand test".to_vec();
        let stash_block = Block::new(stash_bytes.clone()).unwrap();
        let stash_cid_hex = pirate_block::to_hex(&stash_block.cid);
        {
            let mut g = alice.lock().unwrap();
            g.vault.store_block(&stash_block, true).unwrap();
        }
        let stash_resp = crate::apps::stash::api_stash_download_handler(
            State(Arc::clone(&bob)),
            axum::extract::Path((stash_cid_hex.clone(), "archive.tar.gz".to_string())),
        )
        .await;
        assert_eq!(stash_resp.status(), axum::http::StatusCode::OK);
        let stash_body = axum::body::to_bytes(stash_resp.into_body(), usize::MAX).await.unwrap();
        assert_eq!(&stash_body[..], &stash_bytes[..]);

        let forge_resp = crate::apps::forge::api_forge_file_handler(
            State(Arc::clone(&bob)),
            axum::extract::Path(stash_cid_hex),
        )
        .await;
        assert_eq!(forge_resp.status(), axum::http::StatusCode::OK);
    }

    #[tokio::test]
    async fn test_bittorrent_style_multi_source_chunked_swarm_and_range_seeking() {
        use axum::extract::{Path, State};

        // Create a ~1.65 MiB synthetic MP3 asset -> splits into 4 chunks (512 KiB each) + 1 PRCM1 manifest
        let total_size = 1_700_000usize;
        let mut raw_song = Vec::with_capacity(total_size);
        raw_song.extend_from_slice(b"ID3\x04\x00");
        for i in 5..total_size {
            raw_song.push(((i * 31 + 17) & 0xFF) as u8);
        }
        let (root_block, chunk_blocks) =
            pirate_block::ChunkManifest::split_asset(raw_song.clone(), "audio/mpeg").unwrap();
        assert_eq!(chunk_blocks.len(), 4);
        let root_cid = root_block.cid;
        let root_cid_hex = pirate_block::to_hex(&root_cid);

        // Two partial seeders: Seeder A holds manifest + chunks [0, 2]; Seeder B holds chunks [1, 3].
        // Neither seeder alone has the complete file — Downloader MUST assemble from BOTH peers!
        let seeder_a = make_test_node("seeder_a");
        let seeder_b = make_test_node("seeder_b");
        let downloader = make_test_node("downloader");

        {
            let mut ga = seeder_a.lock().unwrap();
            ga.vault.store_block(&root_block, true).unwrap();
            ga.vault.store_block(&chunk_blocks[0], true).unwrap();
            ga.vault.store_block(&chunk_blocks[2], true).unwrap();
        }
        {
            let mut gb = seeder_b.lock().unwrap();
            gb.vault.store_block(&chunk_blocks[1], true).unwrap();
            gb.vault.store_block(&chunk_blocks[3], true).unwrap();
        }

        let port_a = find_available_port(19610).await;
        let port_b = find_available_port(port_a + 1).await;
        let port_d = find_available_port(port_b + 1).await;

        setup_networking(&seeder_a, None, vec![], port_a, 0, false)
            .await
            .unwrap();
        setup_networking(&seeder_b, None, vec![], port_b, 0, false)
            .await
            .unwrap();

        let addr_a: SocketAddr = format!("127.0.0.1:{}", port_a).parse().unwrap();
        let addr_b: SocketAddr = format!("127.0.0.1:{}", port_b).parse().unwrap();
        setup_networking(&downloader, Some(addr_a), vec![addr_a, addr_b], port_d, 0, false)
            .await
            .unwrap();

        for _ in 0..40 {
            if downloader.lock().unwrap().dht.peer_count() >= 2 {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }

        // 1. Mid-file HTTP Range seek spanning ONLY chunk 1 (from Seeder B) and chunk 2 (from Seeder A)
        let mut hdrs = axum::http::HeaderMap::new();
        hdrs.insert(
            axum::http::header::RANGE,
            "bytes=600000-1100000".parse().unwrap(),
        );
        let range_resp = crate::gateway::blob_handler(
            State(Arc::clone(&downloader)),
            hdrs,
            Path(root_cid_hex.clone()),
        )
        .await;
        assert_eq!(range_resp.status(), axum::http::StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            range_resp.headers()[axum::http::header::CONTENT_TYPE],
            "audio/mpeg"
        );
        let range_bytes = axum::body::to_bytes(range_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&range_bytes[..], &raw_song[600_000..=1_100_000]);

        // Chunk 3 was outside the Range window and must NOT have been downloaded yet!
        assert!(
            downloader
                .lock()
                .unwrap()
                .vault
                .get_block(&chunk_blocks[3].cid)
                .is_err(),
            "On-demand Range seek must only fetch the needed chunks"
        );

        // 2. Full download pulls remaining chunks [0] from Seeder A and [3] from Seeder B in parallel
        let (full_bytes, mime_opt) = fetch_asset_bytes_on_demand(&downloader, root_cid)
            .await
            .expect("Downloader must reassemble full multi-source chunked asset");
        assert_eq!(mime_opt.as_deref(), Some("audio/mpeg"));
        assert_eq!(full_bytes, raw_song);

        // Downloader now holds all 4 chunks + manifest and can seed the complete file!
        {
            let gd = downloader.lock().unwrap();
            assert!(gd.vault.get_block(&root_cid).is_ok());
            for cb in &chunk_blocks {
                assert!(gd.vault.get_block(&cb.cid).is_ok());
            }
        }
    }

    #[tokio::test]
    async fn test_multi_transport_simultaneous_chunk_aggregation_tcp_and_low_bw_link() {
        use pirate_transport::prlp::{prlp_encode_event, BandwidthClass, PrlpReassembler};
        use tokio::sync::broadcast;

        // Simulated 220-byte MTU LoRa/PRLP low-bandwidth adapter backed by a mock radio peer
        // that ONLY holds chunks [1, 3] and encodes every packet through real 220B PRLP fragmentation!
        struct MockLoraRadioAdapter {
            inbound_tx: broadcast::Sender<TransportEvent>,
            radio_blocks: Arc<Mutex<std::collections::HashMap<[u8; 32], pirate_block::Block>>>,
            mtu: usize,
        }

        #[pirate_transport::async_trait]
        impl TransportAdapter for MockLoraRadioAdapter {
            async fn send_event(
                &self,
                _peer: &PeerAddress,
                event: &TransportEvent,
            ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
                // Round-trip the outbound BlockRequest through real 220-byte PRLP fragmentation + CRC32
                let req_pkts = prlp_encode_event(event, self.mtu)?;
                let mut req_reasm = PrlpReassembler::new();
                let mut decoded_req = None;
                for pkt in &req_pkts {
                    assert!(pkt.len() <= self.mtu);
                    if let Some(ev) = req_reasm.feed_packet(pkt) {
                        decoded_req = Some(ev);
                    }
                }
                if let Some(TransportEvent::BlockRequest {
                    request_id,
                    block_hash,
                    ..
                }) = decoded_req
                {
                    let found = self.radio_blocks.lock().unwrap().get(&block_hash).cloned();
                    if let Some(block) = found {
                        let resp = TransportEvent::BlockResponse { request_id, block };
                        // Round-trip the 8 KiB chunk response through real 220-byte PRLP packets!
                        let resp_pkts = prlp_encode_event(&resp, self.mtu)?;
                        assert!(resp_pkts.len() >= 10, "8 KiB chunk should fragment into 220B LoRa packets");
                        let mut resp_reasm = PrlpReassembler::new();
                        for pkt in &resp_pkts {
                            assert!(pkt.len() <= self.mtu);
                            if let Some(ev) = resp_reasm.feed_packet(pkt) {
                                let _ = self.inbound_tx.send(ev);
                            }
                        }
                    }
                }
                Ok(())
            }

            async fn subscribe(&self) -> broadcast::Receiver<TransportEvent> {
                self.inbound_tx.subscribe()
            }
        }

        // Create a 30 KiB incompressible image (like real PNG/JPEG/MP3 data) split with
        // LOW_BW_CHUNK_SIZE (8 KiB) -> 4 chunks + 1 PRCM1 manifest
        let mut img_bytes = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut xof = pirate_block::blake3::Hasher::new();
        xof.update(b"incompressible_lora_test_payload");
        let mut reader = xof.finalize_xof();
        let mut body = vec![0u8; 30_000 - 8];
        reader.fill(&mut body);
        img_bytes.extend_from_slice(&body);
        let (root_block, chunk_blocks) = pirate_block::ChunkManifest::split_asset_with_chunk_size(
            img_bytes.clone(),
            "image/png",
            pirate_block::LOW_BW_CHUNK_SIZE,
        )
        .unwrap();
        assert_eq!(chunk_blocks.len(), 4);

        // Source 1 (TCP broadband peer): ONLY has manifest + chunks [0, 2]
        let tcp_seeder = make_test_node("tcp_seeder");
        {
            let mut g = tcp_seeder.lock().unwrap();
            g.vault.store_block(&root_block, true).unwrap();
            g.vault.store_block(&chunk_blocks[0], true).unwrap();
            g.vault.store_block(&chunk_blocks[2], true).unwrap();
        }

        // Source 2 (220B MTU LoRa/PRLP secondary transport): ONLY has chunks [1, 3]
        let mut radio_map = std::collections::HashMap::new();
        radio_map.insert(chunk_blocks[1].cid, chunk_blocks[1].clone());
        radio_map.insert(chunk_blocks[3].cid, chunk_blocks[3].clone());
        let (radio_tx, _) = broadcast::channel(64);
        let lora_adapter = Arc::new(MockLoraRadioAdapter {
            inbound_tx: radio_tx,
            radio_blocks: Arc::new(Mutex::new(radio_map)),
            mtu: 220,
        });

        let downloader = make_test_node("hybrid_downloader");
        let port_tcp = find_available_port(19640).await;
        let port_dl = find_available_port(port_tcp + 1).await;
        setup_networking(&tcp_seeder, None, vec![], port_tcp, 0, false)
            .await
            .unwrap();
        let tcp_addr: SocketAddr = format!("127.0.0.1:{}", port_tcp).parse().unwrap();
        setup_networking(&downloader, Some(tcp_addr), vec![tcp_addr], port_dl, 0, false)
            .await
            .unwrap();

        // Register the 220B LoRa/PRLP link on the downloader's TransportHub
        {
            let hub = Arc::clone(&downloader.lock().unwrap().transport_hub);
            hub.register(
                "lora-test",
                "kiss_lora",
                "mock://rnode0",
                BandwidthClass::LowBandwidth,
                220,
                PeerAddress::Reticulum("mock://rnode0".to_string()),
                lora_adapter,
            )
            .await;
            assert_eq!(
                preferred_chunk_size(&downloader.lock().unwrap()),
                pirate_block::LOW_BW_CHUNK_SIZE
            );
        }

        for _ in 0..30 {
            if downloader.lock().unwrap().dht.peer_count() >= 1 {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }

        // Download simultaneously aggregates chunks [0, 2] from TCP AND chunks [1, 3] over 220B LoRa PRLP!
        let (reassembled, mime) = fetch_asset_bytes_on_demand(&downloader, root_block.cid)
            .await
            .expect("Must aggregate chunks simultaneously from TCP + 220B LoRa PRLP link");
        assert_eq!(mime.as_deref(), Some("image/png"));
        assert_eq!(reassembled, img_bytes);
    }

    #[tokio::test]
    async fn test_e2ee_direct_message_live_relay_delivery_and_plaintext_rejection() {
        // 3-node CGNAT topology: Alice <-> Relay <-> Bob (Alice & Bob have no direct link)
        let relay = make_test_node("dm_relay");
        relay.lock().unwrap().anonymous_mode = true;
        let alice = make_test_node("dm_alice");
        let bob = make_test_node("dm_bob");

        let port_r = find_available_port(19720).await;
        let port_a = find_available_port(port_r + 1).await;
        let port_b = find_available_port(port_a + 1).await;
        let relay_addr: SocketAddr = format!("127.0.0.1:{}", port_r).parse().unwrap();

        setup_networking(&relay, None, vec![], port_r, 0, false)
            .await
            .unwrap();
        setup_networking(&alice, Some(relay_addr), vec![relay_addr], port_a, 0, false)
            .await
            .unwrap();
        setup_networking(&bob, Some(relay_addr), vec![relay_addr], port_b, 0, false)
            .await
            .unwrap();

        for _ in 0..40 {
            if relay.lock().unwrap().dht.peer_count() >= 2
                && alice.lock().unwrap().dht.peer_count() >= 1
                && bob.lock().unwrap().dht.peer_count() >= 1
            {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }

        let bob_node_id = bob.lock().unwrap().node_id.clone();
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        // 1. Alice sends an E2EE DirectMessageDeliver -> Relay forwards live -> Bob decrypts!
        let valid_env = {
            let g = alice.lock().unwrap();
            let ct = pirate_block::crypto::encrypt_dm_content(
                &g.identity.signing_key,
                &bob_node_id,
                "Secret ahoy through relay!",
            )
            .unwrap();
            pirate_block::DirectMessageEnvelope::new(
                "dm_e2ee_relay_1",
                g.node_id.clone(),
                bob_node_id.clone(),
                "dm_alice",
                "dm_bob",
                ct,
                None,
                now_secs,
                3600,
                &g.identity.signing_key,
            )
        };
        broadcast_event(
            &alice,
            &TransportEvent::DirectMessageDeliver {
                envelope: valid_env.clone(),
            },
        )
        .await;

        let mut received_dm = None;
        for _ in 0..40 {
            let dms = bob
                .lock()
                .unwrap()
                .vault
                .get_direct_messages_between(&bob_node_id, &valid_env.from_pubkey, 10)
                .unwrap_or_default();
            if let Some(m) = dms.into_iter().find(|m| m.id == valid_env.id) {
                received_dm = Some(m);
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
        let dm = received_dm.expect("Bob must receive and decrypt live E2EE DM via relay");
        assert_eq!(dm.content, "Secret ahoy through relay!");
        assert!(
            dm.timestamp > 1_700_000_000_000,
            "Delivered DM timestamp must be normalized Unix ms, got {}",
            dm.timestamp
        );

        // 2. Unencrypted plaintext DM envelope MUST be rejected by Bob!
        let plaintext_env = {
            let g = alice.lock().unwrap();
            pirate_block::DirectMessageEnvelope::new(
                "dm_plaintext_reject_1",
                g.node_id.clone(),
                bob_node_id.clone(),
                "dm_alice",
                "dm_bob",
                "UNENCRYPTED_PLAINTEXT_SHOULD_DROP",
                None,
                now_secs,
                3600,
                &g.identity.signing_key,
            )
        };
        broadcast_event(
            &alice,
            &TransportEvent::DirectMessageDeliver {
                envelope: plaintext_env.clone(),
            },
        )
        .await;
        sleep(Duration::from_millis(250)).await;
        let dms_after = bob
            .lock()
            .unwrap()
            .vault
            .get_direct_messages_between(&bob_node_id, &plaintext_env.from_pubkey, 20)
            .unwrap_or_default();
        assert!(
            !dms_after.iter().any(|m| m.id == plaintext_env.id),
            "Unencrypted plaintext DM envelope must be hard-rejected"
        );
    }
}
