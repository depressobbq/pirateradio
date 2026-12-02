use crate::net::broadcast_event;
use crate::node_state::NodeState;
use pirate_transport::{PeerAddress, TransportEvent};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, Mutex as TokioMutex};

static ID_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Fast probe timeout so firewalled/CGNAT direct candidates fail fast in the background
/// without EVER stalling live gameplay packets.
const DIRECT_PROBE_TIMEOUT: Duration = Duration::from_millis(750);
/// How long an unreachable direct candidate stays cached before re-probing.
const UNREACHABLE_CACHE_TTL: Duration = Duration::from_secs(60);
/// Maximum out-of-order future packets held in a session's reorder buffer before forcing progress.
const MAX_REORDER_BUFFER: usize = 1024;
/// Per-session channel capacity (large enough for game bursts with proper backpressure, zero silent drops).
const SESSION_CHANNEL_CAPACITY: usize = 2048;
/// Idle timeout for UDP datagram flows before automatic cleanup.
const UDP_FLOW_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
/// Maximum buffered initial UDP datagrams queued while `BridgeConnect` -> `BridgeAck` completes.
const MAX_UDP_INITIAL_QUEUE: usize = 64;

/// Normalizes a bridge protocol string into `"tcp"`, `"udp"`, or `"both"`.
pub fn normalize_protocol(proto: &str) -> String {
    match proto.trim().to_lowercase().as_str() {
        "tcp" => "tcp".to_string(),
        "udp" => "udp".to_string(),
        _ => "both".to_string(),
    }
}

pub fn protocol_allows_tcp(proto: &str) -> bool {
    matches!(normalize_protocol(proto).as_str(), "tcp" | "both")
}

pub fn protocol_allows_udp(proto: &str) -> bool {
    matches!(normalize_protocol(proto).as_str(), "udp" | "both")
}

fn is_udp_session(session_id: &str) -> bool {
    session_id.starts_with("udp_")
}

fn default_bridge_protocol() -> String {
    "both".to_string()
}

fn generate_id(prefix: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = ID_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{}_{:x}_{}", prefix, nanos, seq)
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Normalizes a peer handle (`@Alice` -> `alice`) so ACLs and routing never break on case or `@`.
pub fn normalize_handle(handle: &str) -> String {
    handle.trim().trim_start_matches('@').to_lowercase()
}

fn is_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private() || v4.is_loopback() || v4.is_link_local()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Builds a routable `direct_addr` candidate for this node, preferring `public_addr`, then
/// the real LAN interface IP (never `0.0.0.0`!), so LAN friends shortcut at <1 ms automatically.
fn build_direct_addr_candidate(state: &Arc<Mutex<NodeState>>) -> Option<PeerAddress> {
    let guard = state.lock().unwrap();
    let transport = guard.transport.as_ref()?;
    if let Some(pub_str) = guard.public_addr.as_deref() {
        if let Ok(sock) = pub_str.trim().trim_start_matches("tcp://").parse::<SocketAddr>() {
            if !sock.ip().is_unspecified() {
                return Some(PeerAddress::Tcp(sock));
            }
        }
    }
    let local = transport.local_addr();
    if !local.ip().is_unspecified() {
        return Some(PeerAddress::Tcp(local));
    }
    if let Some(lan_ip) = crate::stun::discover_lan_ip() {
        return Some(PeerAddress::Tcp(SocketAddr::new(lan_ip, local.port())));
    }
    None
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExposedService {
    pub id: String,
    pub name: String,
    pub local_port: u16,
    #[serde(default = "default_bridge_protocol")]
    pub protocol: String,
    pub allowed_handles: Vec<String>,
    pub active: bool,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveTunnel {
    pub id: String,
    pub name: String,
    #[serde(default = "default_bridge_bind_ip")]
    pub bind_address: String,
    pub local_listen_port: u16,
    #[serde(default = "default_bridge_protocol")]
    pub protocol: String,
    pub target_handle: String,
    pub target_port: u16,
    pub status: String,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub active_connections: usize,
    #[serde(default = "default_route_mode")]
    pub route_mode: String,
    #[serde(default)]
    pub route_via: String,
    #[serde(default)]
    pub rtt_ms: Option<u32>,
}

fn default_bridge_bind_ip() -> String {
    "127.0.0.1".to_string()
}

fn default_route_mode() -> String {
    "Standby".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerRouteMetric {
    pub addr: String,
    pub rtt_ms: u32,
    pub is_lan: bool,
    pub is_pooled: bool,
    pub last_probed_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeStats {
    pub exposed_services: Vec<ExposedService>,
    pub active_tunnels: Vec<ActiveTunnel>,
    pub total_bytes_routed: u64,
    pub active_session_count: usize,
    #[serde(default)]
    pub peer_routes: Vec<PeerRouteMetric>,
}

#[derive(Debug, Clone)]
pub struct LearnedRoute {
    pub addr: SocketAddr,
    pub is_direct: bool,
    pub mode: String,
    pub rtt_ms: Option<u32>,
    pub updated_at: Instant,
}

pub enum BridgeSessionMsg {
    Ack {
        success: bool,
        error: Option<String>,
        direct_addr: Option<PeerAddress>,
    },
    Data {
        seq: u64,
        data: Vec<u8>,
    },
    Close,
}

/// Lossless in-order TCP byte-stream reassembler.
/// Buffers out-of-order `BridgeData` chunks (e.g., during a live Relay -> Direct P2P hot-upgrade)
/// and emits them strictly in `0, 1, 2, ...` sequence order so game TCP streams never corrupt.
struct StreamReorderer {
    next_seq: u64,
    pending: BTreeMap<u64, Vec<u8>>,
}

impl StreamReorderer {
    fn new() -> Self {
        Self {
            next_seq: 0,
            pending: BTreeMap::new(),
        }
    }

    fn push(&mut self, seq: u64, data: Vec<u8>) -> Vec<Vec<u8>> {
        let mut ready = Vec::new();
        if seq < self.next_seq {
            // Duplicate packet already delivered (e.g. from both relay & direct path)
            return ready;
        }
        if seq == self.next_seq {
            ready.push(data);
            self.next_seq += 1;
            while let Some(next_chunk) = self.pending.remove(&self.next_seq) {
                ready.push(next_chunk);
                self.next_seq += 1;
            }
            return ready;
        }

        if self.pending.len() < MAX_REORDER_BUFFER {
            self.pending.entry(seq).or_insert(data);
        }
        ready
    }
}

pub struct BridgeManager {
    pub exposed_services: Arc<TokioMutex<Vec<ExposedService>>>,
    pub active_tunnels: Arc<TokioMutex<Vec<ActiveTunnel>>>,
    pub active_sessions: Arc<TokioMutex<HashMap<String, mpsc::Sender<BridgeSessionMsg>>>>,
    /// Per-session verified active next-hop route (Direct LAN, Direct P2P, or Shortest Relay).
    pub session_routes: Arc<TokioMutex<HashMap<String, LearnedRoute>>>,
    /// Handle-to-next-hop routing table (used by both endpoints and relay switches for unicast forwarding).
    pub handle_routes: Arc<TokioMutex<HashMap<String, LearnedRoute>>>,
    /// Measured RTTs to known peers/relays for shortest-distance route selection.
    pub peer_rtts: Arc<TokioMutex<HashMap<SocketAddr, PeerRouteMetric>>>,
    /// Short-lived cache of firewalled/CGNAT addresses that refused direct connect (prevents 5s stalls).
    pub unreachable_direct: Arc<TokioMutex<HashMap<SocketAddr, Instant>>>,
    pub tunnel_abort_handles: Arc<TokioMutex<HashMap<String, Vec<tokio::task::AbortHandle>>>>,
    pub seen_bridge_events: Arc<TokioMutex<HashSet<String>>>,
    conn_counter: AtomicUsize,
}

impl Default for BridgeManager {
    fn default() -> Self {
        Self::new()
    }
}

impl BridgeManager {
    pub fn new() -> Self {
        Self {
            exposed_services: Arc::new(TokioMutex::new(Vec::new())),
            active_tunnels: Arc::new(TokioMutex::new(Vec::new())),
            active_sessions: Arc::new(TokioMutex::new(HashMap::new())),
            session_routes: Arc::new(TokioMutex::new(HashMap::new())),
            handle_routes: Arc::new(TokioMutex::new(HashMap::new())),
            peer_rtts: Arc::new(TokioMutex::new(HashMap::new())),
            unreachable_direct: Arc::new(TokioMutex::new(HashMap::new())),
            tunnel_abort_handles: Arc::new(TokioMutex::new(HashMap::new())),
            seen_bridge_events: Arc::new(TokioMutex::new(HashSet::new())),
            conn_counter: AtomicUsize::new(1),
        }
    }

    /// Actively probes all known DHT & pooled peers/relays in parallel to measure live RTTs
    /// so The Plank always selects the shortest-distance path automatically.
    pub async fn probe_peer_routes(&self, state: &Arc<Mutex<NodeState>>) -> Vec<PeerRouteMetric> {
        let (transport_opt, dht_peers, my_local) = {
            let guard = state.lock().unwrap();
            let peers = guard.dht.get_closest_peers();
            let local = guard.transport.as_ref().map(|t| t.local_addr());
            (guard.transport.clone(), peers, local)
        };
        let Some(transport) = transport_opt else {
            return Vec::new();
        };

        let mut candidates: HashSet<SocketAddr> = HashSet::new();
        for p in dht_peers {
            if let PeerAddress::Tcp(addr) = p {
                if !addr.ip().is_unspecified() && Some(addr) != my_local {
                    candidates.insert(addr);
                }
            }
        }
        for pooled in transport.pooled_peer_addrs().await {
            if !pooled.ip().is_unspecified() && Some(pooled) != my_local {
                candidates.insert(pooled);
            }
        }

        let mut join_set = tokio::task::JoinSet::new();
        for addr in candidates {
            let tr = Arc::clone(&transport);
            join_set.spawn(async move {
                let rtt = tr.probe_and_connect_direct(addr, DIRECT_PROBE_TIMEOUT).await;
                let pooled = tr.is_pooled(addr).await;
                (addr, rtt, pooled)
            });
        }

        let now = now_unix_secs();
        let mut results = Vec::new();
        while let Some(Ok((addr, rtt_opt, is_pooled))) = join_set.join_next().await {
            if let Some(rtt_ms) = rtt_opt {
                let metric = PeerRouteMetric {
                    addr: addr.to_string(),
                    rtt_ms,
                    is_lan: is_lan_ip(addr.ip()),
                    is_pooled,
                    last_probed_secs: now,
                };
                self.peer_rtts.lock().await.insert(addr, metric.clone());
                results.push(metric);
            }
        }

        results.sort_by_key(|m| m.rtt_ms);
        results
    }

    /// Selects the lowest-latency currently open pooled peer/relay for reaching `target_handle`.
    async fn pick_shortest_relay_route(&self, state: &Arc<Mutex<NodeState>>) -> Option<LearnedRoute> {
        let transport_opt = {
            let guard = state.lock().unwrap();
            guard.transport.clone()
        };
        let transport = transport_opt?;
        let pooled = transport.pooled_peer_addrs().await;
        if pooled.is_empty() {
            return None;
        }
        let rtts = self.peer_rtts.lock().await;
        let mut best: Option<(SocketAddr, Option<u32>)> = None;
        for addr in pooled {
            let measured = rtts.get(&addr).map(|m| m.rtt_ms);
            match best {
                None => best = Some((addr, measured)),
                Some((_, best_rtt)) => {
                    let cur_score = measured.unwrap_or(u32::MAX / 2);
                    let best_score = best_rtt.unwrap_or(u32::MAX / 2);
                    if cur_score < best_score {
                        best = Some((addr, measured));
                    }
                }
            }
        }
        best.map(|(addr, rtt_ms)| LearnedRoute {
            addr,
            is_direct: false,
            mode: "Shortest Relay".to_string(),
            rtt_ms,
            updated_at: Instant::now(),
        })
    }

    /// Sends a bridge event over the single lowest-latency verified route for `(session_id, target_handle)`.
    /// Falls back cleanly to shortest pooled relay or mesh broadcast only if the preferred socket fails,
    /// NEVER blocking on a 5-second connect timeout for firewalled CGNAT peers.
    async fn send_via_shortest_route(
        &self,
        session_id: &str,
        target_handle: &str,
        event: &TransportEvent,
        state: &Arc<Mutex<NodeState>>,
    ) {
        let transport_opt = {
            let guard = state.lock().unwrap();
            guard.transport.clone()
        };
        let Some(transport) = transport_opt else {
            return;
        };

        let norm_target = normalize_handle(target_handle);

        // 1. Prefer verified per-session route (Direct LAN / Direct P2P / pinned Shortest Relay)
        let session_route = self.session_routes.lock().await.get(session_id).cloned();
        if let Some(ref route) = session_route {
            if transport.send_event_if_pooled(route.addr, event).await.is_ok() {
                return;
            }
            // Socket closed; evict stale session route so we immediately fail over!
            self.session_routes.lock().await.remove(session_id);
        }

        // 2. Next prefer learned handle route (e.g., relay unicast switch or cached peer shortcut)
        let handle_route = self.handle_routes.lock().await.get(&norm_target).cloned();
        if let Some(ref route) = handle_route {
            if transport.send_event_if_pooled(route.addr, event).await.is_ok() {
                self.session_routes
                    .lock()
                    .await
                    .insert(session_id.to_string(), route.clone());
                return;
            }
        }

        // 3. Next prefer lowest-RTT currently pooled relay/peer (zero mesh broadcast storm!)
        if let Some(relay_route) = self.pick_shortest_relay_route(state).await {
            if transport
                .send_event_if_pooled(relay_route.addr, event)
                .await
                .is_ok()
            {
                self.session_routes
                    .lock()
                    .await
                    .insert(session_id.to_string(), relay_route);
                return;
            }
        }

        // 4. Final fallback: standard mesh broadcast (for brand-new peers not yet pooled)
        broadcast_event(state, event).await;
    }

    /// Spawns a non-blocking fast (750 ms) direct-route probe to `candidate_addr`.
    /// If reachable (same LAN or direct WAN), hot-upgrades the live session & tunnel telemetry
    /// to `Direct LAN` / `Direct P2P` seamlessly with zero dropped bytes!
    fn spawn_direct_route_probe(
        self: &Arc<Self>,
        session_id: String,
        tunnel_id: Option<String>,
        remote_handle: String,
        candidate: PeerAddress,
        state: Arc<Mutex<NodeState>>,
    ) {
        let PeerAddress::Tcp(sock_addr) = candidate else {
            return;
        };
        if sock_addr.ip().is_unspecified() {
            return;
        }

        let mgr = Arc::clone(self);
        tokio::spawn(async move {
            let (transport_opt, my_local) = {
                let guard = state.lock().unwrap();
                let local = guard.transport.as_ref().map(|t| t.local_addr());
                (guard.transport.clone(), local)
            };
            let Some(transport) = transport_opt else {
                return;
            };
            if Some(sock_addr) == my_local {
                return;
            }

            // Skip recently-failed firewalled/CGNAT addresses so we never waste probes
            {
                let mut unreach = mgr.unreachable_direct.lock().await;
                unreach.retain(|_, ts| ts.elapsed() < UNREACHABLE_CACHE_TTL);
                if unreach.contains_key(&sock_addr) && !transport.is_pooled(sock_addr).await {
                    return;
                }
            }

            if let Some(rtt_ms) = transport
                .probe_and_connect_direct(sock_addr, DIRECT_PROBE_TIMEOUT)
                .await
            {
                let is_lan = is_lan_ip(sock_addr.ip());
                let mode = if is_lan {
                    "Direct LAN".to_string()
                } else {
                    "Direct P2P".to_string()
                };
                let learned = LearnedRoute {
                    addr: sock_addr,
                    is_direct: true,
                    mode: mode.clone(),
                    rtt_ms: Some(rtt_ms),
                    updated_at: Instant::now(),
                };

                // Record RTT & upgrade both handle route and active session route!
                mgr.peer_rtts.lock().await.insert(
                    sock_addr,
                    PeerRouteMetric {
                        addr: sock_addr.to_string(),
                        rtt_ms,
                        is_lan,
                        is_pooled: true,
                        last_probed_secs: now_unix_secs(),
                    },
                );
                mgr.handle_routes
                    .lock()
                    .await
                    .insert(normalize_handle(&remote_handle), learned.clone());
                mgr.session_routes
                    .lock()
                    .await
                    .insert(session_id.clone(), learned);

                // Register verified direct peer in DHT
                {
                    let mut guard = state.lock().unwrap();
                    guard.dht.add_peer(PeerAddress::Tcp(sock_addr));
                    guard.dht.record_success(&PeerAddress::Tcp(sock_addr));
                }

                // Update tunnel UI route badge & live ping immediately!
                if let Some(tid) = tunnel_id {
                    let mut tunnels = mgr.active_tunnels.lock().await;
                    if let Some(t) = tunnels.iter_mut().find(|t| t.id == tid) {
                        t.route_mode = mode;
                        t.route_via = sock_addr.to_string();
                        t.rtt_ms = Some(rtt_ms);
                    }
                }
            } else {
                // Firewalled / behind CGNAT: cache as unreachable-direct and keep riding shortest relay!
                mgr.unreachable_direct
                    .lock()
                    .await
                    .insert(sock_addr, Instant::now());
            }
        });
    }

    /// Expose a local service port (TCP + UDP by default) to friends over PNS
    pub async fn expose_service(
        &self,
        name: String,
        local_port: u16,
        allowed_handles: Vec<String>,
    ) -> ExposedService {
        self.expose_service_with_protocol(name, local_port, "both", allowed_handles)
            .await
    }

    /// Expose a local service port with an explicit protocol (`"tcp"`, `"udp"`, or `"both"`).
    pub async fn expose_service_with_protocol(
        &self,
        name: String,
        local_port: u16,
        protocol: &str,
        allowed_handles: Vec<String>,
    ) -> ExposedService {
        let norm_proto = normalize_protocol(protocol);
        let cleaned: Vec<String> = allowed_handles
            .into_iter()
            .map(|h| h.trim().trim_start_matches('@').to_string())
            .filter(|h| !h.is_empty())
            .collect();
        let handles = if cleaned.is_empty() {
            vec!["*".to_string()]
        } else {
            cleaned
        };

        let mut services = self.exposed_services.lock().await;
        if let Some(existing) = services.iter_mut().find(|s| s.local_port == local_port) {
            existing.name = name;
            existing.protocol = norm_proto;
            existing.allowed_handles = handles;
            existing.active = true;
            return existing.clone();
        }

        let srv = ExposedService {
            id: generate_id("srv"),
            name,
            local_port,
            protocol: norm_proto,
            allowed_handles: handles,
            active: true,
            bytes_in: 0,
            bytes_out: 0,
        };
        services.push(srv.clone());
        srv
    }

    /// Unexpose / stop offering a local service port
    pub async fn unexpose_service(&self, id: &str) -> bool {
        let mut services = self.exposed_services.lock().await;
        if let Some(pos) = services.iter().position(|s| s.id == id) {
            services.remove(pos);
            true
        } else {
            false
        }
    }

    /// List all exposed services
    pub async fn list_exposed(&self) -> Vec<ExposedService> {
        self.exposed_services.lock().await.clone()
    }

    /// List all active client tunnels
    pub async fn list_tunnels(&self) -> Vec<ActiveTunnel> {
        self.active_tunnels.lock().await.clone()
    }

    /// Get aggregated telemetry snapshot for status display (including measured shortest routes)
    pub async fn get_stats(&self) -> BridgeStats {
        let exposed = self.list_exposed().await;
        let tunnels = self.list_tunnels().await;
        let active_sessions = self.active_sessions.lock().await.len();

        let total_in: u64 = exposed.iter().map(|e| e.bytes_in + e.bytes_out).sum();
        let total_out: u64 = tunnels
            .iter()
            .map(|t| t.bytes_sent + t.bytes_received)
            .sum();

        let mut peer_routes: Vec<PeerRouteMetric> =
            self.peer_rtts.lock().await.values().cloned().collect();
        peer_routes.sort_by_key(|m| m.rtt_ms);

        BridgeStats {
            exposed_services: exposed,
            active_tunnels: tunnels,
            total_bytes_routed: total_in + total_out,
            active_session_count: active_sessions,
            peer_routes,
        }
    }

    /// Start a client bridge listener on 127.0.0.1 (TCP + UDP dual-stack by default)
    pub async fn start_tunnel(
        self: &Arc<Self>,
        name: String,
        local_listen_port: u16,
        target_handle: String,
        target_port: u16,
        state: Arc<Mutex<NodeState>>,
    ) -> Result<ActiveTunnel, String> {
        self.start_tunnel_with_options(
            name,
            "127.0.0.1",
            local_listen_port,
            "both",
            target_handle,
            target_port,
            state,
        )
        .await
    }

    /// Start a client bridge listener on `bind_addr_ip:local_listen_port` (TCP + UDP dual-stack by default)
    pub async fn start_tunnel_with_bind(
        self: &Arc<Self>,
        name: String,
        bind_addr_ip: &str,
        local_listen_port: u16,
        target_handle: String,
        target_port: u16,
        state: Arc<Mutex<NodeState>>,
    ) -> Result<ActiveTunnel, String> {
        self.start_tunnel_with_options(
            name,
            bind_addr_ip,
            local_listen_port,
            "both",
            target_handle,
            target_port,
            state,
        )
        .await
    }

    /// Start a client bridge listener with explicit bind IP and protocol (`"tcp"`, `"udp"`, or `"both"`).
    #[allow(clippy::too_many_arguments)]
    pub async fn start_tunnel_with_options(
        self: &Arc<Self>,
        name: String,
        bind_addr_ip: &str,
        local_listen_port: u16,
        protocol: &str,
        target_handle: String,
        target_port: u16,
        state: Arc<Mutex<NodeState>>,
    ) -> Result<ActiveTunnel, String> {
        let clean_bind = if bind_addr_ip.trim().is_empty() {
            "127.0.0.1"
        } else {
            bind_addr_ip.trim()
        };
        let norm_proto = normalize_protocol(protocol);
        let want_tcp = protocol_allows_tcp(&norm_proto);
        let want_udp = protocol_allows_udp(&norm_proto);
        let clean_target = target_handle.trim().trim_start_matches('@').to_string();
        let bind_addr = format!("{}:{}", clean_bind, local_listen_port);

        let tcp_listener = if want_tcp {
            Some(
                TcpListener::bind(&bind_addr)
                    .await
                    .map_err(|e| format!("Cannot bind TCP {} port {}: {}", clean_bind, local_listen_port, e))?,
            )
        } else {
            None
        };
        let udp_socket = if want_udp {
            Some(Arc::new(
                UdpSocket::bind(&bind_addr)
                    .await
                    .map_err(|e| format!("Cannot bind UDP {} port {}: {}", clean_bind, local_listen_port, e))?,
            ))
        } else {
            None
        };

        let tunnel_id = generate_id("tun");
        let initial_route = self.pick_shortest_relay_route(&state).await;
        let tunnel = ActiveTunnel {
            id: tunnel_id.clone(),
            name,
            bind_address: clean_bind.to_string(),
            local_listen_port,
            protocol: norm_proto.clone(),
            target_handle: clean_target.clone(),
            target_port,
            status: "Listening".to_string(),
            bytes_sent: 0,
            bytes_received: 0,
            active_connections: 0,
            route_mode: initial_route
                .as_ref()
                .map(|r| r.mode.clone())
                .unwrap_or_else(|| "Standby".to_string()),
            route_via: initial_route
                .as_ref()
                .map(|r| r.addr.to_string())
                .unwrap_or_default(),
            rtt_ms: initial_route.and_then(|r| r.rtt_ms),
        };

        {
            let mut tunnels = self.active_tunnels.lock().await;
            tunnels.retain(|t| t.local_listen_port != local_listen_port);
            tunnels.push(tunnel.clone());
        }

        // Kick off a background RTT probe of all relays/peers so route table is warm immediately!
        let probe_mgr = Arc::clone(self);
        let probe_state = Arc::clone(&state);
        tokio::spawn(async move {
            let _ = probe_mgr.probe_peer_routes(&probe_state).await;
        });

        let mut abort_handles = Vec::new();

        // 1. Spawn TCP listener if protocol is "tcp" or "both"
        if let Some(listener) = tcp_listener {
            let manager_clone = Arc::clone(self);
            let tid_clone = tunnel_id.clone();
            let tgt_h_clone = clean_target.clone();
            let bind_clone = clean_bind.to_string();
            let st_tcp = Arc::clone(&state);

            let listen_task = tokio::spawn(async move {
                println!(
                    "[Bridge] TCP tunnel '{}' listening on {}:{} -> @{}:{}",
                    tid_clone, bind_clone, local_listen_port, tgt_h_clone, target_port
                );

                loop {
                    let (socket, _) = match listener.accept().await {
                        Ok(res) => res,
                        Err(e) => {
                            eprintln!("[Bridge] TCP accept error on port {}: {}", local_listen_port, e);
                            break;
                        }
                    };
                    let _ = socket.set_nodelay(true);

                    let conn_id = manager_clone.conn_counter.fetch_add(1, Ordering::SeqCst);
                    let session_id = format!("{}_{}_{}", tid_clone, std::process::id(), conn_id);

                    let mgr = Arc::clone(&manager_clone);
                    let st = Arc::clone(&st_tcp);
                    let tid = tid_clone.clone();
                    let tgt_h = tgt_h_clone.clone();

                    tokio::spawn(async move {
                        mgr.handle_outbound_client_stream(
                            session_id,
                            tid,
                            socket,
                            tgt_h,
                            target_port,
                            st,
                        )
                        .await;
                    });
                }
            });
            abort_handles.push(listen_task.abort_handle());
        }

        // 2. Spawn UDP datagram listener if protocol is "udp" or "both"
        if let Some(udp_sock) = udp_socket {
            let manager_clone = Arc::clone(self);
            let tid_clone = tunnel_id.clone();
            let tgt_h_clone = clean_target;
            let bind_clone = clean_bind.to_string();
            let st_udp = Arc::clone(&state);

            let udp_task = tokio::spawn(async move {
                println!(
                    "[Bridge] UDP tunnel '{}' listening on {}:{} -> @{}:{}",
                    tid_clone, bind_clone, local_listen_port, tgt_h_clone, target_port
                );
                let flows: Arc<TokioMutex<HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>>> =
                    Arc::new(TokioMutex::new(HashMap::new()));
                let mut buf = vec![0u8; 65_535];

                loop {
                    let (n, client_addr) = match udp_sock.recv_from(&mut buf).await {
                        Ok(res) => res,
                        Err(e) => {
                            eprintln!("[Bridge] UDP recv error on port {}: {}", local_listen_port, e);
                            break;
                        }
                    };
                    let datagram = buf[..n].to_vec();

                    // Fast path: existing UDP flow for this game client socket
                    let existing_tx = flows.lock().await.get(&client_addr).cloned();
                    if let Some(tx) = existing_tx {
                        if tx.send(datagram.clone()).await.is_ok() {
                            continue;
                        }
                        flows.lock().await.remove(&client_addr);
                    }

                    // New UDP client flow: open `udp_...` session and queue initial datagram immediately!
                    let (flow_tx, flow_rx) = mpsc::channel::<Vec<u8>>(SESSION_CHANNEL_CAPACITY);
                    let _ = flow_tx.send(datagram).await;
                    flows.lock().await.insert(client_addr, flow_tx);

                    let conn_id = manager_clone.conn_counter.fetch_add(1, Ordering::SeqCst);
                    let session_id = format!("udp_{}_{}_{}", tid_clone, std::process::id(), conn_id);

                    let mgr = Arc::clone(&manager_clone);
                    let st = Arc::clone(&st_udp);
                    let tid = tid_clone.clone();
                    let tgt_h = tgt_h_clone.clone();
                    let sock_clone = Arc::clone(&udp_sock);
                    let flows_clone = Arc::clone(&flows);

                    tokio::spawn(async move {
                        mgr.handle_outbound_udp_flow(
                            session_id,
                            tid,
                            sock_clone,
                            client_addr,
                            tgt_h,
                            target_port,
                            flow_rx,
                            flows_clone,
                            st,
                        )
                        .await;
                    });
                }
            });
            abort_handles.push(udp_task.abort_handle());
        }

        {
            let mut handles = self.tunnel_abort_handles.lock().await;
            handles.insert(tunnel_id, abort_handles);
        }

        Ok(tunnel)
    }

    /// Bootstrap services and tunnels directly from configuration file (no client needed)
    pub async fn bootstrap_from_config(
        self: &Arc<Self>,
        config: &crate::config::BridgeConfig,
        state: &Arc<Mutex<NodeState>>,
    ) {
        if !config.enabled {
            println!("[Bridge] LAN Bridge subsystem is disabled in configuration.");
            return;
        }

        for srv in &config.services {
            let name = if srv.name.trim().is_empty() {
                format!("Service on port {}", srv.local_port)
            } else {
                srv.name.trim().to_string()
            };
            let exposed = self
                .expose_service_with_protocol(
                    name,
                    srv.local_port,
                    &srv.protocol,
                    srv.allowed_handles.clone(),
                )
                .await;
            println!(
                "[Bridge] Bootstrapped exposed service '{}' on 127.0.0.1:{} ({}) (allowed: {:?})",
                exposed.name, exposed.local_port, exposed.protocol, exposed.allowed_handles
            );
        }

        for tun in &config.tunnels {
            let target_port = tun.target_port.unwrap_or(tun.local_listen_port);
            let target_handle = tun.target_handle.trim().trim_start_matches('@').to_string();
            if target_handle.is_empty() {
                eprintln!(
                    "[Bridge] Skipping tunnel with empty target handle (listen port {})",
                    tun.local_listen_port
                );
                continue;
            }
            let name = if tun.name.trim().is_empty() {
                format!("Tunnel to @{}:{}", target_handle, target_port)
            } else {
                tun.name.trim().to_string()
            };
            let bind_ip = tun.bind_address.trim();

            match self
                .start_tunnel_with_options(
                    name,
                    bind_ip,
                    tun.local_listen_port,
                    &tun.protocol,
                    target_handle,
                    target_port,
                    Arc::clone(state),
                )
                .await
            {
                Ok(t) => {
                    println!(
                        "[Bridge] Bootstrapped tunnel '{}' listening on {}:{} -> @{}:{}",
                        t.name, t.bind_address, t.local_listen_port, t.target_handle, t.target_port
                    );
                }
                Err(e) => {
                    eprintln!(
                        "[Bridge] Failed to bootstrap tunnel '{}' on {}:{}: {}",
                        tun.name, bind_ip, tun.local_listen_port, e
                    );
                }
            }
        }
    }

    pub async fn stop_tunnel(&self, id: &str) -> bool {
        let mut handles = self.tunnel_abort_handles.lock().await;
        if let Some(task_handles) = handles.remove(id) {
            for h in task_handles {
                h.abort();
            }
        }

        let mut tunnels = self.active_tunnels.lock().await;
        if let Some(t) = tunnels.iter_mut().find(|t| t.id == id) {
            t.status = "Stopped".to_string();
            t.active_connections = 0;
            true
        } else {
            false
        }
    }

    /// Internal handler for outbound TCP client connecting to our local tunnel listener
    async fn handle_outbound_client_stream(
        self: &Arc<Self>,
        session_id: String,
        tunnel_id: String,
        socket: TcpStream,
        target_handle: String,
        target_port: u16,
        state: Arc<Mutex<NodeState>>,
    ) {
        let my_handle = {
            let guard = state.lock().unwrap();
            guard.handle.clone()
        };
        let local_addr_opt = build_direct_addr_candidate(&state);

        // Create high-capacity lossless session channel
        let (session_tx, mut session_rx) = mpsc::channel::<BridgeSessionMsg>(SESSION_CHANNEL_CAPACITY);
        {
            let mut sessions = self.active_sessions.lock().await;
            sessions.insert(session_id.clone(), session_tx);
        }

        // Increment active_connections and set initial route telemetry
        let initial_relay = self.pick_shortest_relay_route(&state).await;
        {
            let mut tunnels = self.active_tunnels.lock().await;
            if let Some(t) = tunnels.iter_mut().find(|t| t.id == tunnel_id) {
                t.active_connections += 1;
                t.status = "Connecting...".to_string();
                if let Some(ref r) = initial_relay {
                    t.route_mode = r.mode.clone();
                    t.route_via = r.addr.to_string();
                    t.rtt_ms = r.rtt_ms;
                }
            }
        }

        // Mark connect_evt in seen_bridge_events to prevent loopback
        {
            let mut seen = self.seen_bridge_events.lock().await;
            seen.insert(format!("connect_{}", session_id));
        }

        // Send BridgeConnect across mesh (reaches direct peers AND shortest relays to discover peer)
        let connect_started = Instant::now();
        let connect_evt = TransportEvent::BridgeConnect {
            session_id: session_id.clone(),
            from_handle: my_handle.clone(),
            to_handle: target_handle.clone(),
            target_port,
            direct_addr: local_addr_opt,
        };
        broadcast_event(&state, &connect_evt).await;

        // Wait up to 6 seconds for BridgeAck
        let mut acked = false;
        let ack_timeout = tokio::time::sleep(Duration::from_secs(6));
        tokio::pin!(ack_timeout);

        loop {
            tokio::select! {
                _ = &mut ack_timeout => {
                    eprintln!("[Bridge] Session {} timed out waiting for Ack from @{}", session_id, target_handle);
                    break;
                }
                msg = session_rx.recv() => {
                    match msg {
                        Some(BridgeSessionMsg::Ack { success, error, direct_addr }) => {
                            if success {
                                acked = true;
                                let handshake_rtt = connect_started.elapsed().as_millis().max(1) as u32;
                                // Pin the shortest relay immediately so zero packets ever stall,
                                // and kick off a non-blocking 750ms probe to upgrade to Direct LAN/P2P!
                                if let Some(ref r) = initial_relay {
                                    let mut pinned = r.clone();
                                    if pinned.rtt_ms.is_none() {
                                        pinned.rtt_ms = Some(handshake_rtt);
                                    }
                                    self.session_routes.lock().await.insert(session_id.clone(), pinned.clone());
                                    let mut tunnels = self.active_tunnels.lock().await;
                                    if let Some(t) = tunnels.iter_mut().find(|t| t.id == tunnel_id) {
                                        t.status = "Active".to_string();
                                        t.route_mode = pinned.mode;
                                        t.route_via = pinned.addr.to_string();
                                        t.rtt_ms = Some(handshake_rtt);
                                    }
                                } else {
                                    let mut tunnels = self.active_tunnels.lock().await;
                                    if let Some(t) = tunnels.iter_mut().find(|t| t.id == tunnel_id) {
                                        t.status = "Active".to_string();
                                        t.rtt_ms = Some(handshake_rtt);
                                    }
                                }

                                if let Some(addr) = direct_addr {
                                    self.spawn_direct_route_probe(
                                        session_id.clone(),
                                        Some(tunnel_id.clone()),
                                        target_handle.clone(),
                                        addr,
                                        Arc::clone(&state),
                                    );
                                }
                            } else {
                                eprintln!("[Bridge] Session {} rejected by @{}: {:?}", session_id, target_handle, error);
                            }
                            break;
                        }
                        Some(BridgeSessionMsg::Close) | None => {
                            break;
                        }
                        Some(BridgeSessionMsg::Data { .. }) => {}
                    }
                }
            }
        }

        if !acked {
            self.active_sessions.lock().await.remove(&session_id);
            self.session_routes.lock().await.remove(&session_id);
            let mut tunnels = self.active_tunnels.lock().await;
            if let Some(t) = tunnels.iter_mut().find(|t| t.id == tunnel_id) {
                t.active_connections = t.active_connections.saturating_sub(1);
                if t.active_connections == 0 {
                    t.status = "Listening".to_string();
                }
            }
            return;
        }

        // Bidirectional lossless bridge loop
        let (mut tcp_read, mut tcp_write) = socket.into_split();

        let mgr_writer = Arc::clone(self);
        let state_writer = Arc::clone(&state);
        let s_id_write = session_id.clone();
        let from_h_write = my_handle.clone();
        let to_h_write = target_handle.clone();
        let tunnels_ref = Arc::clone(&self.active_tunnels);
        let tid_write = tunnel_id.clone();

        // Task A: Read from local client socket -> send BridgeData via verified shortest route
        let send_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 32768];
            let mut seq = 0u64;
            loop {
                match tcp_read.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        let chunk = buf[..n].to_vec();
                        let evt = TransportEvent::BridgeData {
                            session_id: s_id_write.clone(),
                            from_handle: from_h_write.clone(),
                            to_handle: to_h_write.clone(),
                            seq,
                            data: chunk,
                        };
                        seq += 1;

                        mgr_writer
                            .send_via_shortest_route(&s_id_write, &to_h_write, &evt, &state_writer)
                            .await;

                        let mut tunnels = tunnels_ref.lock().await;
                        if let Some(t) = tunnels.iter_mut().find(|t| t.id == tid_write) {
                            t.bytes_sent += n as u64;
                        }
                    }
                    Err(_) => break,
                }
            }

            let close_evt = TransportEvent::BridgeClose {
                session_id: s_id_write.clone(),
                from_handle: from_h_write,
                to_handle: to_h_write.clone(),
            };
            mgr_writer
                .send_via_shortest_route(&s_id_write, &to_h_write, &close_evt, &state_writer)
                .await;
        });

        // Task B: Receive ordered BridgeData from remote peer -> write into local client socket
        let tunnels_recv = Arc::clone(&self.active_tunnels);
        let tid_recv = tunnel_id.clone();

        let recv_task = tokio::spawn(async move {
            let mut reorder = StreamReorderer::new();
            while let Some(msg) = session_rx.recv().await {
                match msg {
                    BridgeSessionMsg::Data { seq, data } => {
                        for ordered_chunk in reorder.push(seq, data) {
                            let len = ordered_chunk.len();
                            if tcp_write.write_all(&ordered_chunk).await.is_err() {
                                return;
                            }
                            let mut tunnels = tunnels_recv.lock().await;
                            if let Some(t) = tunnels.iter_mut().find(|t| t.id == tid_recv) {
                                t.bytes_received += len as u64;
                            }
                        }
                    }
                    BridgeSessionMsg::Close => break,
                    BridgeSessionMsg::Ack { .. } => {}
                }
            }
        });

        tokio::select! {
            _ = send_task => {},
            _ = recv_task => {},
        }

        // Cleanup session & routes
        self.active_sessions.lock().await.remove(&session_id);
        self.session_routes.lock().await.remove(&session_id);
        {
            let mut tunnels = self.active_tunnels.lock().await;
            if let Some(t) = tunnels.iter_mut().find(|t| t.id == tunnel_id) {
                t.active_connections = t.active_connections.saturating_sub(1);
                if t.active_connections == 0 {
                    t.status = "Listening".to_string();
                }
            }
        }
    }

    /// Outbound UDP datagram flow for one local game client socket (`udp_...` session).
    /// Buffers initial join/ping datagrams during `BridgeConnect -> BridgeAck` so the first packet
    /// is never lost, preserves exact UDP packet boundaries with zero head-of-line blocking, and
    /// upgrades seamlessly from Shortest Relay -> Direct LAN / Direct P2P.
    #[allow(clippy::too_many_arguments)]
    async fn handle_outbound_udp_flow(
        self: &Arc<Self>,
        session_id: String,
        tunnel_id: String,
        udp_sock: Arc<UdpSocket>,
        client_addr: SocketAddr,
        target_handle: String,
        target_port: u16,
        mut flow_rx: mpsc::Receiver<Vec<u8>>,
        flows: Arc<TokioMutex<HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>>>,
        state: Arc<Mutex<NodeState>>,
    ) {
        let my_handle = {
            let guard = state.lock().unwrap();
            guard.handle.clone()
        };
        let local_addr_opt = build_direct_addr_candidate(&state);

        let (session_tx, mut session_rx) =
            mpsc::channel::<BridgeSessionMsg>(SESSION_CHANNEL_CAPACITY);
        {
            self.active_sessions
                .lock()
                .await
                .insert(session_id.clone(), session_tx);
        }

        let initial_relay = self.pick_shortest_relay_route(&state).await;
        {
            let mut tunnels = self.active_tunnels.lock().await;
            if let Some(t) = tunnels.iter_mut().find(|t| t.id == tunnel_id) {
                t.active_connections += 1;
                t.status = "Connecting...".to_string();
                if let Some(ref r) = initial_relay {
                    t.route_mode = r.mode.clone();
                    t.route_via = r.addr.to_string();
                    t.rtt_ms = r.rtt_ms;
                }
            }
        }

        {
            self.seen_bridge_events
                .lock()
                .await
                .insert(format!("connect_{}", session_id));
        }

        let connect_started = Instant::now();
        let connect_evt = TransportEvent::BridgeConnect {
            session_id: session_id.clone(),
            from_handle: my_handle.clone(),
            to_handle: target_handle.clone(),
            target_port,
            direct_addr: local_addr_opt,
        };
        broadcast_event(&state, &connect_evt).await;

        // Buffer any early UDP datagrams sent by the game while waiting for BridgeAck!
        let mut initial_queue: Vec<Vec<u8>> = Vec::new();
        let mut acked = false;
        let ack_timeout = tokio::time::sleep(Duration::from_secs(6));
        tokio::pin!(ack_timeout);

        loop {
            tokio::select! {
                _ = &mut ack_timeout => {
                    eprintln!("[Bridge] UDP session {} timed out waiting for Ack from @{}", session_id, target_handle);
                    break;
                }
                maybe_pkt = flow_rx.recv() => {
                    if let Some(pkt) = maybe_pkt {
                        if initial_queue.len() < MAX_UDP_INITIAL_QUEUE {
                            initial_queue.push(pkt);
                        }
                    } else {
                        break;
                    }
                }
                msg = session_rx.recv() => {
                    match msg {
                        Some(BridgeSessionMsg::Ack { success, error, direct_addr }) => {
                            if success {
                                acked = true;
                                let handshake_rtt = connect_started.elapsed().as_millis().max(1) as u32;
                                if let Some(ref r) = initial_relay {
                                    let mut pinned = r.clone();
                                    if pinned.rtt_ms.is_none() {
                                        pinned.rtt_ms = Some(handshake_rtt);
                                    }
                                    self.session_routes.lock().await.insert(session_id.clone(), pinned.clone());
                                    let mut tunnels = self.active_tunnels.lock().await;
                                    if let Some(t) = tunnels.iter_mut().find(|t| t.id == tunnel_id) {
                                        t.status = "Active".to_string();
                                        t.route_mode = pinned.mode;
                                        t.route_via = pinned.addr.to_string();
                                        t.rtt_ms = Some(handshake_rtt);
                                    }
                                } else {
                                    let mut tunnels = self.active_tunnels.lock().await;
                                    if let Some(t) = tunnels.iter_mut().find(|t| t.id == tunnel_id) {
                                        t.status = "Active".to_string();
                                        t.rtt_ms = Some(handshake_rtt);
                                    }
                                }
                                if let Some(addr) = direct_addr {
                                    self.spawn_direct_route_probe(
                                        session_id.clone(),
                                        Some(tunnel_id.clone()),
                                        target_handle.clone(),
                                        addr,
                                        Arc::clone(&state),
                                    );
                                }
                            } else {
                                eprintln!("[Bridge] UDP session {} rejected by @{}: {:?}", session_id, target_handle, error);
                            }
                            break;
                        }
                        Some(BridgeSessionMsg::Close) | None => break,
                        Some(BridgeSessionMsg::Data { .. }) => {}
                    }
                }
            }
        }

        if !acked {
            flows.lock().await.remove(&client_addr);
            self.active_sessions.lock().await.remove(&session_id);
            self.session_routes.lock().await.remove(&session_id);
            let mut tunnels = self.active_tunnels.lock().await;
            if let Some(t) = tunnels.iter_mut().find(|t| t.id == tunnel_id) {
                t.active_connections = t.active_connections.saturating_sub(1);
                if t.active_connections == 0 {
                    t.status = "Listening".to_string();
                }
            }
            return;
        }

        let mut seq = 0u64;
        // Flush queued initial UDP datagrams immediately
        for dgram in initial_queue {
            let n = dgram.len();
            let evt = TransportEvent::BridgeData {
                session_id: session_id.clone(),
                from_handle: my_handle.clone(),
                to_handle: target_handle.clone(),
                seq,
                data: dgram,
            };
            seq += 1;
            self.send_via_shortest_route(&session_id, &target_handle, &evt, &state)
                .await;
            let mut tunnels = self.active_tunnels.lock().await;
            if let Some(t) = tunnels.iter_mut().find(|t| t.id == tunnel_id) {
                t.bytes_sent += n as u64;
            }
        }

        // Low-latency bidirectional UDP datagram loop (zero head-of-line blocking, 90s idle cleanup)
        let idle = tokio::time::sleep(UDP_FLOW_IDLE_TIMEOUT);
        tokio::pin!(idle);

        loop {
            tokio::select! {
                _ = &mut idle => break,
                maybe_out = flow_rx.recv() => {
                    let Some(dgram) = maybe_out else { break; };
                    idle.as_mut().reset(tokio::time::Instant::now() + UDP_FLOW_IDLE_TIMEOUT);
                    let n = dgram.len();
                    let evt = TransportEvent::BridgeData {
                        session_id: session_id.clone(),
                        from_handle: my_handle.clone(),
                        to_handle: target_handle.clone(),
                        seq,
                        data: dgram,
                    };
                    seq += 1;
                    self.send_via_shortest_route(&session_id, &target_handle, &evt, &state).await;
                    let mut tunnels = self.active_tunnels.lock().await;
                    if let Some(t) = tunnels.iter_mut().find(|t| t.id == tunnel_id) {
                        t.bytes_sent += n as u64;
                    }
                }
                maybe_in = session_rx.recv() => {
                    match maybe_in {
                        Some(BridgeSessionMsg::Data { data, .. }) => {
                            idle.as_mut().reset(tokio::time::Instant::now() + UDP_FLOW_IDLE_TIMEOUT);
                            let len = data.len();
                            if udp_sock.send_to(&data, client_addr).await.is_err() {
                                break;
                            }
                            let mut tunnels = self.active_tunnels.lock().await;
                            if let Some(t) = tunnels.iter_mut().find(|t| t.id == tunnel_id) {
                                t.bytes_received += len as u64;
                            }
                        }
                        Some(BridgeSessionMsg::Close) | None => break,
                        Some(BridgeSessionMsg::Ack { .. }) => {}
                    }
                }
            }
        }

        let close_evt = TransportEvent::BridgeClose {
            session_id: session_id.clone(),
            from_handle: my_handle,
            to_handle: target_handle.clone(),
        };
        self.send_via_shortest_route(&session_id, &target_handle, &close_evt, &state)
            .await;

        flows.lock().await.remove(&client_addr);
        self.active_sessions.lock().await.remove(&session_id);
        self.session_routes.lock().await.remove(&session_id);
        let mut tunnels = self.active_tunnels.lock().await;
        if let Some(t) = tunnels.iter_mut().find(|t| t.id == tunnel_id) {
            t.active_connections = t.active_connections.saturating_sub(1);
            if t.active_connections == 0 {
                t.status = "Listening".to_string();
            }
        }
    }

    /// Process incoming transport events related to bridge forwarding
    pub async fn handle_event(
        self: &Arc<Self>,
        event: TransportEvent,
        state: Arc<Mutex<NodeState>>,
    ) {
        let my_handle_norm = {
            let guard = state.lock().unwrap();
            normalize_handle(&guard.handle)
        };
        let my_handle_raw = {
            let guard = state.lock().unwrap();
            guard.handle.clone()
        };

        // 1. Loop-prevention deduplication check & source-route learning (for relay unicast switching!)
        let (dedup_key, target_handle_opt, session_id_opt) = match &event {
            TransportEvent::BridgeConnect {
                session_id,
                from_handle,
                to_handle,
                direct_addr,
                ..
            } => {
                if let Some(PeerAddress::Tcp(src)) = direct_addr {
                    if !src.ip().is_unspecified() {
                        self.handle_routes.lock().await.insert(
                            normalize_handle(from_handle),
                            LearnedRoute {
                                addr: *src,
                                is_direct: false,
                                mode: "Relay Switch".to_string(),
                                rtt_ms: None,
                                updated_at: Instant::now(),
                            },
                        );
                    }
                }
                (
                    format!("connect_{}", session_id),
                    Some(to_handle.clone()),
                    Some(session_id.clone()),
                )
            }
            TransportEvent::BridgeAck {
                session_id,
                from_handle,
                to_handle,
                direct_addr,
                ..
            } => {
                if let Some(PeerAddress::Tcp(src)) = direct_addr {
                    if !src.ip().is_unspecified() {
                        self.handle_routes.lock().await.insert(
                            normalize_handle(from_handle),
                            LearnedRoute {
                                addr: *src,
                                is_direct: false,
                                mode: "Relay Switch".to_string(),
                                rtt_ms: None,
                                updated_at: Instant::now(),
                            },
                        );
                    }
                }
                (
                    format!("ack_{}", session_id),
                    Some(to_handle.clone()),
                    Some(session_id.clone()),
                )
            }
            TransportEvent::BridgeData {
                session_id,
                from_handle,
                seq,
                to_handle,
                ..
            } => (
                format!("data_{}_{}_{}", session_id, normalize_handle(from_handle), seq),
                Some(to_handle.clone()),
                Some(session_id.clone()),
            ),
            TransportEvent::BridgeClose {
                session_id,
                to_handle,
                ..
            } => (
                format!("close_{}", session_id),
                Some(to_handle.clone()),
                Some(session_id.clone()),
            ),
            _ => return,
        };

        {
            let mut seen = self.seen_bridge_events.lock().await;
            if seen.contains(&dedup_key) {
                return;
            }
            if seen.len() > 20_000 {
                seen.clear();
            }
            seen.insert(dedup_key);
        }

        // 2. If this node is NOT the target and not wildcard, forward via unicast switch if learned,
        //    or broadcast on discovery (BridgeConnect) so CGNAT relays don't flood unrelated players!
        if let Some(ref target) = target_handle_opt {
            let norm_target = normalize_handle(target);
            if norm_target != my_handle_norm && norm_target != "*" {
                let transport_opt = {
                    let guard = state.lock().unwrap();
                    guard.transport.clone()
                };
                if let Some(ref transport) = transport_opt {
                    let learned = self.handle_routes.lock().await.get(&norm_target).cloned();
                    if let Some(route) = learned {
                        if transport.send_event_if_pooled(route.addr, &event).await.is_ok() {
                            return;
                        }
                    }
                }
                let _ = session_id_opt;
                broadcast_event(&state, &event).await;
                return;
            }
        }

        match event {
            TransportEvent::BridgeConnect {
                session_id,
                from_handle,
                to_handle: _,
                target_port,
                direct_addr,
            } => {
                // Pin shortest relay immediately (zero stall!), then probe direct LAN/P2P asynchronously!
                if let Some(relay_route) = self.pick_shortest_relay_route(&state).await {
                    self.session_routes
                        .lock()
                        .await
                        .insert(session_id.clone(), relay_route);
                }
                if let Some(ref addr) = direct_addr {
                    self.spawn_direct_route_probe(
                        session_id.clone(),
                        None,
                        from_handle.clone(),
                        addr.clone(),
                        Arc::clone(&state),
                    );
                }

                // Case-insensitive / @-agnostic ACL + protocol check against exposed services
                let wants_udp = is_udp_session(&session_id);
                let norm_from = normalize_handle(&from_handle);
                let is_allowed = {
                    let services = self.exposed_services.lock().await;
                    services.iter().any(|s| {
                        let proto_ok = if wants_udp {
                            protocol_allows_udp(&s.protocol)
                        } else {
                            protocol_allows_tcp(&s.protocol)
                        };
                        s.active
                            && s.local_port == target_port
                            && proto_ok
                            && s.allowed_handles.iter().any(|h| {
                                let nh = normalize_handle(h);
                                nh == "*" || nh == norm_from
                            })
                    })
                };

                if !is_allowed {
                    let ack = TransportEvent::BridgeAck {
                        session_id: session_id.clone(),
                        from_handle: my_handle_raw,
                        to_handle: from_handle.clone(),
                        success: false,
                        error: Some("Port/protocol not exposed or handle unauthorized".to_string()),
                        direct_addr: None,
                    };
                    self.send_via_shortest_route(&session_id, &from_handle, &ack, &state)
                        .await;
                    return;
                }

                let target_addr = format!("127.0.0.1:{}", target_port);
                if wants_udp {
                    let udp = match UdpSocket::bind("127.0.0.1:0").await {
                        Ok(u) => match u.connect(&target_addr).await {
                            Ok(()) => u,
                            Err(e) => {
                                let ack = TransportEvent::BridgeAck {
                                    session_id: session_id.clone(),
                                    from_handle: my_handle_raw,
                                    to_handle: from_handle.clone(),
                                    success: false,
                                    error: Some(format!(
                                        "Failed to connect local UDP {}: {}",
                                        target_addr, e
                                    )),
                                    direct_addr: None,
                                };
                                self.send_via_shortest_route(&session_id, &from_handle, &ack, &state)
                                    .await;
                                return;
                            }
                        },
                        Err(e) => {
                            let ack = TransportEvent::BridgeAck {
                                session_id: session_id.clone(),
                                from_handle: my_handle_raw,
                                to_handle: from_handle.clone(),
                                success: false,
                                error: Some(format!("Failed to bind local UDP socket: {}", e)),
                                direct_addr: None,
                            };
                            self.send_via_shortest_route(&session_id, &from_handle, &ack, &state)
                                .await;
                            return;
                        }
                    };

                    // Register session & spawn UDP flow BEFORE sending BridgeAck!
                    let (session_tx, session_rx) =
                        mpsc::channel::<BridgeSessionMsg>(SESSION_CHANNEL_CAPACITY);
                    {
                        self.active_sessions
                            .lock()
                            .await
                            .insert(session_id.clone(), session_tx);
                    }
                    let mgr = Arc::clone(self);
                    let st = Arc::clone(&state);
                    let sid_spawn = session_id.clone();
                    let from_spawn = from_handle.clone();
                    tokio::spawn(async move {
                        mgr.handle_inbound_udp_service_flow(
                            sid_spawn,
                            target_port,
                            udp,
                            from_spawn,
                            session_rx,
                            st,
                        )
                        .await;
                    });

                    let local_addr_opt = build_direct_addr_candidate(&state);
                    let ack = TransportEvent::BridgeAck {
                        session_id: session_id.clone(),
                        from_handle: my_handle_raw,
                        to_handle: from_handle.clone(),
                        success: true,
                        error: None,
                        direct_addr: local_addr_opt,
                    };
                    self.send_via_shortest_route(&session_id, &from_handle, &ack, &state)
                        .await;
                    return;
                }

                // Connect to local TCP game server port with TCP_NODELAY enabled!
                let socket = match TcpStream::connect(&target_addr).await {
                    Ok(s) => {
                        let _ = s.set_nodelay(true);
                        s
                    }
                    Err(e) => {
                        let ack = TransportEvent::BridgeAck {
                            session_id: session_id.clone(),
                            from_handle: my_handle_raw,
                            to_handle: from_handle.clone(),
                            success: false,
                            error: Some(format!(
                                "Failed to connect to local service {}: {}",
                                target_addr, e
                            )),
                            direct_addr: None,
                        };
                        self.send_via_shortest_route(&session_id, &from_handle, &ack, &state)
                            .await;
                        return;
                    }
                };

                // Register lossless session & spawn bidirectional pipe BEFORE sending BridgeAck
                // so fast LAN/direct peers can never deliver seq=0 before active_sessions is ready!
                let (session_tx, session_rx) =
                    mpsc::channel::<BridgeSessionMsg>(SESSION_CHANNEL_CAPACITY);
                {
                    let mut sessions = self.active_sessions.lock().await;
                    sessions.insert(session_id.clone(), session_tx);
                }

                let mgr = Arc::clone(self);
                let st = Arc::clone(&state);
                let sid_spawn = session_id.clone();
                let from_spawn = from_handle.clone();
                tokio::spawn(async move {
                    mgr.handle_inbound_service_stream(
                        sid_spawn,
                        target_port,
                        socket,
                        from_spawn,
                        session_rx,
                        st,
                    )
                    .await;
                });

                // Send successful Ack advertising our real LAN/public candidate (never 0.0.0.0!)
                let local_addr_opt = build_direct_addr_candidate(&state);
                let ack = TransportEvent::BridgeAck {
                    session_id: session_id.clone(),
                    from_handle: my_handle_raw,
                    to_handle: from_handle.clone(),
                    success: true,
                    error: None,
                    direct_addr: local_addr_opt,
                };
                self.send_via_shortest_route(&session_id, &from_handle, &ack, &state)
                    .await;
            }

            TransportEvent::BridgeAck {
                session_id,
                from_handle,
                to_handle: _,
                success,
                error,
                direct_addr,
            } => {
                if let Some(ref addr) = direct_addr {
                    self.spawn_direct_route_probe(
                        session_id.clone(),
                        None,
                        from_handle,
                        addr.clone(),
                        Arc::clone(&state),
                    );
                }
                let tx_opt = self.active_sessions.lock().await.get(&session_id).cloned();
                if let Some(tx) = tx_opt {
                    let _ = tx
                        .send(BridgeSessionMsg::Ack {
                            success,
                            error,
                            direct_addr,
                        })
                        .await;
                }
            }

            TransportEvent::BridgeData {
                session_id,
                to_handle,
                seq,
                data,
                ..
            } => {
                let norm_to = normalize_handle(&to_handle);
                if norm_to != my_handle_norm && norm_to != "*" {
                    return;
                }
                let tx_opt = self.active_sessions.lock().await.get(&session_id).cloned();
                if let Some(tx) = tx_opt {
                    // Use backpressured async send (NEVER silently drop TCP chunks via try_send!)
                    let _ = tx.send(BridgeSessionMsg::Data { seq, data }).await;
                }
            }

            TransportEvent::BridgeClose {
                session_id,
                to_handle,
                ..
            } => {
                let norm_to = normalize_handle(&to_handle);
                if norm_to != my_handle_norm && norm_to != "*" {
                    return;
                }
                let tx_opt = self.active_sessions.lock().await.get(&session_id).cloned();
                if let Some(tx) = tx_opt {
                    let _ = tx.send(BridgeSessionMsg::Close).await;
                }
            }

            _ => {}
        }
    }

    /// Internal handler for inbound connection from a friend to our exposed local port
    async fn handle_inbound_service_stream(
        self: &Arc<Self>,
        session_id: String,
        target_port: u16,
        socket: TcpStream,
        from_handle: String,
        mut session_rx: mpsc::Receiver<BridgeSessionMsg>,
        state: Arc<Mutex<NodeState>>,
    ) {
        let my_handle = {
            let guard = state.lock().unwrap();
            guard.handle.clone()
        };

        let (mut tcp_read, mut tcp_write) = socket.into_split();

        let mgr_writer = Arc::clone(self);
        let state_writer = Arc::clone(&state);
        let s_id_write = session_id.clone();
        let from_h_write = my_handle;
        let to_h_write = from_handle;
        let exp_ref = Arc::clone(&self.exposed_services);

        // Task A: Read from local game server socket -> send via verified shortest route
        let send_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 32768];
            let mut seq = 0u64;
            loop {
                match tcp_read.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        let chunk = buf[..n].to_vec();
                        let evt = TransportEvent::BridgeData {
                            session_id: s_id_write.clone(),
                            from_handle: from_h_write.clone(),
                            to_handle: to_h_write.clone(),
                            seq,
                            data: chunk,
                        };
                        seq += 1;

                        mgr_writer
                            .send_via_shortest_route(&s_id_write, &to_h_write, &evt, &state_writer)
                            .await;

                        let mut services = exp_ref.lock().await;
                        if let Some(s) = services.iter_mut().find(|s| s.local_port == target_port) {
                            s.bytes_out += n as u64;
                        }
                    }
                    Err(_) => break,
                }
            }

            let close_evt = TransportEvent::BridgeClose {
                session_id: s_id_write.clone(),
                from_handle: from_h_write,
                to_handle: to_h_write.clone(),
            };
            mgr_writer
                .send_via_shortest_route(&s_id_write, &to_h_write, &close_evt, &state_writer)
                .await;
        });

        // Task B: Receive ordered BridgeData from remote friend -> write into local game server socket
        let exp_recv = Arc::clone(&self.exposed_services);
        let recv_task = tokio::spawn(async move {
            let mut reorder = StreamReorderer::new();
            while let Some(msg) = session_rx.recv().await {
                match msg {
                    BridgeSessionMsg::Data { seq, data } => {
                        for ordered_chunk in reorder.push(seq, data) {
                            let len = ordered_chunk.len();
                            if tcp_write.write_all(&ordered_chunk).await.is_err() {
                                return;
                            }
                            let mut services = exp_recv.lock().await;
                            if let Some(s) = services.iter_mut().find(|s| s.local_port == target_port)
                            {
                                s.bytes_in += len as u64;
                            }
                        }
                    }
                    BridgeSessionMsg::Close => break,
                    BridgeSessionMsg::Ack { .. } => {}
                }
            }
        });

        tokio::select! {
            _ = send_task => {},
            _ = recv_task => {},
        }

        self.active_sessions.lock().await.remove(&session_id);
        self.session_routes.lock().await.remove(&session_id);
    }

    /// Host-side UDP datagram flow piping a friend's UDP packets to/from our local UDP game server.
    async fn handle_inbound_udp_service_flow(
        self: &Arc<Self>,
        session_id: String,
        target_port: u16,
        udp: UdpSocket,
        from_handle: String,
        mut session_rx: mpsc::Receiver<BridgeSessionMsg>,
        state: Arc<Mutex<NodeState>>,
    ) {
        let my_handle = {
            let guard = state.lock().unwrap();
            guard.handle.clone()
        };
        let mut buf = vec![0u8; 65_535];
        let mut seq = 0u64;
        let idle = tokio::time::sleep(UDP_FLOW_IDLE_TIMEOUT);
        tokio::pin!(idle);

        loop {
            tokio::select! {
                _ = &mut idle => break,
                res = udp.recv(&mut buf) => {
                    match res {
                        Ok(n) if n > 0 => {
                            idle.as_mut().reset(tokio::time::Instant::now() + UDP_FLOW_IDLE_TIMEOUT);
                            let evt = TransportEvent::BridgeData {
                                session_id: session_id.clone(),
                                from_handle: my_handle.clone(),
                                to_handle: from_handle.clone(),
                                seq,
                                data: buf[..n].to_vec(),
                            };
                            seq += 1;
                            self.send_via_shortest_route(&session_id, &from_handle, &evt, &state).await;
                            let mut services = self.exposed_services.lock().await;
                            if let Some(s) = services.iter_mut().find(|s| s.local_port == target_port) {
                                s.bytes_out += n as u64;
                            }
                        }
                        _ => break,
                    }
                }
                msg = session_rx.recv() => {
                    match msg {
                        Some(BridgeSessionMsg::Data { data, .. }) => {
                            idle.as_mut().reset(tokio::time::Instant::now() + UDP_FLOW_IDLE_TIMEOUT);
                            let len = data.len();
                            if udp.send(&data).await.is_err() {
                                break;
                            }
                            let mut services = self.exposed_services.lock().await;
                            if let Some(s) = services.iter_mut().find(|s| s.local_port == target_port) {
                                s.bytes_in += len as u64;
                            }
                        }
                        Some(BridgeSessionMsg::Close) | None => break,
                        Some(BridgeSessionMsg::Ack { .. }) => {}
                    }
                }
            }
        }

        let close_evt = TransportEvent::BridgeClose {
            session_id: session_id.clone(),
            from_handle: my_handle,
            to_handle: from_handle.clone(),
        };
        self.send_via_shortest_route(&session_id, &from_handle, &close_evt, &state)
            .await;

        self.active_sessions.lock().await.remove(&session_id);
        self.session_routes.lock().await.remove(&session_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pirate_storage::SqliteVault;

    #[tokio::test]
    async fn test_bridge_manager_service_lifecycle() {
        let mgr = BridgeManager::new();
        let srv = mgr
            .expose_service("LAN Doom".to_string(), 7777, vec!["*".to_string()])
            .await;
        assert_eq!(srv.name, "LAN Doom");
        assert_eq!(srv.local_port, 7777);

        let list = mgr.list_exposed().await;
        assert_eq!(list.len(), 1);

        let ok = mgr.unexpose_service(&srv.id).await;
        assert!(ok);
        assert_eq!(mgr.list_exposed().await.len(), 0);
    }

    #[tokio::test]
    async fn test_bridge_stats_aggregation() {
        let mgr = BridgeManager::new();
        let srv = mgr
            .expose_service(
                "Terraria Server".to_string(),
                7777,
                vec!["alice".to_string()],
            )
            .await;

        {
            let mut services = mgr.exposed_services.lock().await;
            if let Some(s) = services.iter_mut().find(|s| s.id == srv.id) {
                s.bytes_in = 1024;
                s.bytes_out = 2048;
            }
        }

        let stats = mgr.get_stats().await;
        assert_eq!(stats.exposed_services.len(), 1);
        assert_eq!(stats.total_bytes_routed, 3072);
    }

    #[tokio::test]
    async fn test_bridge_inbound_stream_echo() {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = echo_listener.accept().await {
                let mut buf = vec![0u8; 1024];
                while let Ok(n) = socket.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let _ = socket.write_all(&buf[..n]).await;
                }
            }
        });

        let vault = SqliteVault::new(pirate_storage::VaultConfig {
            max_capacity_bytes: 1024 * 1024,
            db_path: ":memory:".to_string(),
        })
        .unwrap();
        let identity = pirate_identity::SecureIdentity::generate().unwrap();
        let node_id = pirate_block::to_hex(&identity.signing_key.verifying_key().to_bytes());
        let state = Arc::new(Mutex::new(NodeState::new(
            vault,
            node_id,
            identity,
            "host_bob".to_string(),
        )));

        let mgr = Arc::new(BridgeManager::new());
        mgr.expose_service(
            "Echo Service".to_string(),
            echo_port,
            vec!["@Client_Alice".to_string()],
        )
        .await;

        let session_id = "test_sess_001".to_string();
        let connect_evt = TransportEvent::BridgeConnect {
            session_id: session_id.clone(),
            from_handle: "client_alice".to_string(),
            to_handle: "HOST_BOB".to_string(),
            target_port: echo_port,
            direct_addr: None,
        };

        mgr.handle_event(connect_evt, Arc::clone(&state)).await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        {
            let sessions = mgr.active_sessions.lock().await;
            assert!(
                sessions.contains_key(&session_id),
                "Active session must be registered for case-insensitive inbound connection"
            );
        }

        // Send seq 1 BEFORE seq 0 to prove lossless out-of-order reassembly!
        let data_evt_1 = TransportEvent::BridgeData {
            session_id: session_id.clone(),
            from_handle: "client_alice".to_string(),
            to_handle: "host_bob".to_string(),
            seq: 1,
            data: b"_PART_TWO".to_vec(),
        };
        let data_evt_0 = TransportEvent::BridgeData {
            session_id: session_id.clone(),
            from_handle: "client_alice".to_string(),
            to_handle: "host_bob".to_string(),
            seq: 0,
            data: b"PING_GAME_PACKET".to_vec(),
        };

        mgr.handle_event(data_evt_1, Arc::clone(&state)).await;
        mgr.handle_event(data_evt_0, Arc::clone(&state)).await;

        tokio::time::sleep(Duration::from_millis(150)).await;

        let services = mgr.exposed_services.lock().await;
        let s = services.iter().find(|s| s.local_port == echo_port).unwrap();
        assert_eq!(s.bytes_in, (b"PING_GAME_PACKET".len() + b"_PART_TWO".len()) as u64);
        assert!(s.bytes_out > 0, "Outbound echoed bytes must be accounted for");
    }

    #[tokio::test]
    async fn test_bridge_mesh_multi_hop_relay() {
        let vault_s = SqliteVault::new(pirate_storage::VaultConfig {
            max_capacity_bytes: 1024 * 1024,
            db_path: ":memory:".to_string(),
        })
        .unwrap();
        let identity_s = pirate_identity::SecureIdentity::generate().unwrap();
        let node_id_s = pirate_block::to_hex(&identity_s.signing_key.verifying_key().to_bytes());
        let state_s = Arc::new(Mutex::new(NodeState::new(
            vault_s,
            node_id_s,
            identity_s,
            "node_s".to_string(),
        )));
        let mgr_s = Arc::new(BridgeManager::new());

        let session_id = "multi_hop_001".to_string();
        let connect_evt = TransportEvent::BridgeConnect {
            session_id: session_id.clone(),
            from_handle: "client_alice".to_string(),
            to_handle: "host_bob".to_string(),
            target_port: 8080,
            direct_addr: None,
        };

        mgr_s.handle_event(connect_evt, Arc::clone(&state_s)).await;

        let seen = mgr_s.seen_bridge_events.lock().await;
        assert!(
            seen.contains(&format!("connect_{}", session_id)),
            "Relay node must record seen event"
        );

        let sessions = mgr_s.active_sessions.lock().await;
        assert!(
            !sessions.contains_key(&session_id),
            "Relay node must NOT register session locally"
        );
    }

    #[tokio::test]
    async fn test_bridge_bootstrap_from_config() {
        let vault = SqliteVault::new(pirate_storage::VaultConfig {
            max_capacity_bytes: 1024 * 1024,
            db_path: ":memory:".to_string(),
        })
        .unwrap();
        let identity = pirate_identity::SecureIdentity::generate().unwrap();
        let node_id = pirate_block::to_hex(&identity.signing_key.verifying_key().to_bytes());
        let state = Arc::new(Mutex::new(NodeState::new(
            vault,
            node_id,
            identity,
            "host_alice".to_string(),
        )));

        let mgr = Arc::new(BridgeManager::new());

        let tun_port = crate::net::find_available_port(28700).await;
        let srv_port = crate::net::find_available_port(28800).await;

        let cfg = crate::config::BridgeConfig {
            enabled: true,
            services: vec![crate::config::BridgeServiceConfig {
                name: "Dedicated Game Server".to_string(),
                local_port: srv_port,
                protocol: "both".to_string(),
                allowed_handles: vec!["@bob".to_string(), "charlie".to_string()],
            }],
            tunnels: vec![crate::config::BridgeTunnelConfig {
                name: "Relay Tunnel".to_string(),
                bind_address: "127.0.0.1".to_string(),
                local_listen_port: tun_port,
                protocol: "both".to_string(),
                target_handle: "@bob".to_string(),
                target_port: Some(srv_port),
            }],
        };

        mgr.bootstrap_from_config(&cfg, &state).await;

        let exposed = mgr.list_exposed().await;
        assert_eq!(exposed.len(), 1);
        assert_eq!(exposed[0].name, "Dedicated Game Server");
        assert_eq!(exposed[0].local_port, srv_port);
        assert_eq!(exposed[0].allowed_handles, vec!["bob", "charlie"]);

        let tunnels = mgr.list_tunnels().await;
        assert_eq!(tunnels.len(), 1);
        assert_eq!(tunnels[0].name, "Relay Tunnel");
        assert_eq!(tunnels[0].bind_address, "127.0.0.1");
        assert_eq!(tunnels[0].local_listen_port, tun_port);
        assert_eq!(tunnels[0].target_handle, "bob");
        assert_eq!(tunnels[0].target_port, srv_port);
        assert_eq!(tunnels[0].status, "Listening");

        assert!(mgr.stop_tunnel(&tunnels[0].id).await);
    }

    #[tokio::test]
    async fn test_plank_end_to_end_cgnat_relay_unicast_and_direct_route_upgrade() {
        use pirate_transport::tcp::TcpTransportAdapter;
        use pirate_transport::TransportAdapter;

        async fn make_node(
            handle: &str,
        ) -> (
            Arc<Mutex<NodeState>>,
            Arc<TcpTransportAdapter>,
            tokio::task::JoinHandle<()>,
        ) {
            let vault = SqliteVault::new(pirate_storage::VaultConfig {
                max_capacity_bytes: 2 * 1024 * 1024,
                db_path: ":memory:".to_string(),
            })
            .unwrap();
            let id = pirate_identity::SecureIdentity::generate().unwrap();
            let nid = pirate_block::to_hex(&id.signing_key.verifying_key().to_bytes());
            let mut ns = NodeState::new(vault, nid, id, handle.to_string());
            let tcp = Arc::new(TcpTransportAdapter::bind("127.0.0.1:0").await.unwrap());
            ns.transport = Some(Arc::clone(&tcp));
            let state = Arc::new(Mutex::new(ns));
            // Spawn bridge event dispatcher on this node's TCP transport
            let st_loop = Arc::clone(&state);
            let mut rx = tcp.subscribe().await;
            let h = tokio::spawn(async move {
                while let Ok(ev) = rx.recv().await {
                    if matches!(
                        ev,
                        TransportEvent::BridgeConnect { .. }
                            | TransportEvent::BridgeAck { .. }
                            | TransportEvent::BridgeData { .. }
                            | TransportEvent::BridgeClose { .. }
                    ) {
                        let br = { st_loop.lock().unwrap().bridge.clone() };
                        br.handle_event(ev, Arc::clone(&st_loop)).await;
                    }
                }
            });
            (state, tcp, h)
        }

        // 3 real nodes: Relay (public), Host Bob (runs game server), Client Alice (connects via tunnel)
        let (relay_st, relay_tcp, relay_h) = make_node("public_relay").await;
        let (bob_st, bob_tcp, bob_h) = make_node("host_bob").await;
        let (alice_st, alice_tcp, alice_h) = make_node("player_alice").await;
        let relay_addr = PeerAddress::Tcp(relay_tcp.local_addr());

        // Both Alice and Bob ONLY know the Relay initially (simulating zero port-forwarding!)
        {
            bob_st.lock().unwrap().dht.add_peer(relay_addr.clone());
            alice_st.lock().unwrap().dht.add_peer(relay_addr.clone());
            relay_st
                .lock()
                .unwrap()
                .dht
                .add_peer(PeerAddress::Tcp(bob_tcp.local_addr()));
            relay_st
                .lock()
                .unwrap()
                .dht
                .add_peer(PeerAddress::Tcp(alice_tcp.local_addr()));
        }
        // Establish outbound pooled streams to the relay (just like CGNAT clients)
        let _ = bob_tcp
            .send_event(
                &relay_addr,
                &TransportEvent::Ping {
                    listening_addr: PeerAddress::Tcp(bob_tcp.local_addr()),
                },
            )
            .await;
        let _ = alice_tcp
            .send_event(
                &relay_addr,
                &TransportEvent::Ping {
                    listening_addr: PeerAddress::Tcp(alice_tcp.local_addr()),
                },
            )
            .await;
        tokio::time::sleep(Duration::from_millis(80)).await;

        // Start a real mock game server on Bob's localhost (echoes ordered payload back)
        let game_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let game_port = game_listener.local_addr().unwrap().port();
        let game_task = tokio::spawn(async move {
            if let Ok((mut sock, _)) = game_listener.accept().await {
                let _ = sock.set_nodelay(true);
                let mut buf = vec![0u8; 65536];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        });

        // Bob exposes the game server on The Plank (only allowing @player_alice)
        let bob_bridge = { bob_st.lock().unwrap().bridge.clone() };
        bob_bridge
            .expose_service(
                "Minecraft World".to_string(),
                game_port,
                vec!["@Player_Alice".to_string()],
            )
            .await;

        // Alice probes routes & starts a local tunnel on 127.0.0.1:<port> -> @host_bob:<game_port>
        let alice_bridge = { alice_st.lock().unwrap().bridge.clone() };
        let probed = alice_bridge.probe_peer_routes(&alice_st).await;
        assert!(!probed.is_empty(), "route prober should measure relay RTT");

        let tun_port = crate::net::find_available_port(29100).await;
        let tun = alice_bridge
            .start_tunnel(
                "Bob MC".to_string(),
                tun_port,
                "host_bob".to_string(),
                game_port,
                Arc::clone(&alice_st),
            )
            .await
            .expect("start Plank tunnel");

        // Player's game client connects to 127.0.0.1:<tun_port> and sends 128 KiB payload!
        let mut client_sock = TcpStream::connect(("127.0.0.1", tun_port)).await.unwrap();
        let _ = client_sock.set_nodelay(true);

        let mut payload = Vec::with_capacity(128 * 1024);
        for i in 0..(128 * 1024usize) {
            payload.push(((i * 31 + 7) % 251) as u8);
        }
        let started = Instant::now();
        client_sock.write_all(&payload).await.unwrap();

        let mut echoed = vec![0u8; payload.len()];
        tokio::time::timeout(Duration::from_secs(5), client_sock.read_exact(&mut echoed))
            .await
            .expect("128 KiB lossless tunnel roundtrip must complete rapidly")
            .expect("read exact echoed payload");
        let elapsed_ms = started.elapsed().as_millis();
        assert_eq!(
            echoed, payload,
            "Byte-for-byte lossless ordered TCP stream must match 100%!"
        );
        assert!(
            elapsed_ms < 2000,
            "Tunnel roundtrip must be low-latency without stalls, took {}ms",
            elapsed_ms
        );

        // Wait briefly for background direct LAN probe to upgrade route & verify telemetry!
        tokio::time::sleep(Duration::from_millis(120)).await;
        let stats = alice_bridge.get_stats().await;
        let active_tun = stats
            .active_tunnels
            .iter()
            .find(|t| t.id == tun.id)
            .unwrap();
        assert!(active_tun.bytes_sent >= payload.len() as u64);
        assert!(active_tun.bytes_received >= payload.len() as u64);
        assert!(
            active_tun.route_mode == "Direct LAN" || active_tun.route_mode == "Shortest Relay",
            "unexpected route mode: {}",
            active_tun.route_mode
        );
        assert!(active_tun.rtt_ms.is_some());

        drop(client_sock);
        let _ = alice_bridge.stop_tunnel(&tun.id).await;
        game_task.abort();
        relay_h.abort();
        bob_h.abort();
        alice_h.abort();
    }

    #[tokio::test]
    async fn test_plank_shortest_rtt_relay_selection_and_stream_reorderer() {
        use pirate_transport::tcp::TcpTransportAdapter;

        // 1. Verify StreamReorderer handles shuffled + duplicate packets with zero corruption
        let mut reorder = StreamReorderer::new();
        assert!(reorder.push(2, b"CCC".to_vec()).is_empty());
        assert!(reorder.push(1, b"BBB".to_vec()).is_empty());
        assert!(reorder.push(1, b"DUP".to_vec()).is_empty()); // duplicate ignored
        assert!(reorder.push(3, b"DDD".to_vec()).is_empty());
        let drained = reorder.push(0, b"AAA".to_vec());
        let joined: Vec<u8> = drained.into_iter().flatten().collect();
        assert_eq!(joined, b"AAABBBCCCDDD");
        assert!(reorder.push(0, b"OLD".to_vec()).is_empty()); // stale duplicate ignored

        // 2. Verify pick_shortest_relay_route selects the lowest-RTT pooled relay automatically
        let slow_relay = TcpTransportAdapter::bind("127.0.0.1:0").await.unwrap();
        let fast_relay = TcpTransportAdapter::bind("127.0.0.1:0").await.unwrap();
        let client_tcp = Arc::new(TcpTransportAdapter::bind("127.0.0.1:0").await.unwrap());

        let slow_addr = slow_relay.local_addr();
        let fast_addr = fast_relay.local_addr();
        let _ = client_tcp
            .probe_and_connect_direct(slow_addr, Duration::from_secs(2))
            .await;
        let _ = client_tcp
            .probe_and_connect_direct(fast_addr, Duration::from_secs(2))
            .await;

        let vault = SqliteVault::new(pirate_storage::VaultConfig {
            max_capacity_bytes: 1024 * 1024,
            db_path: ":memory:".to_string(),
        })
        .unwrap();
        let id = pirate_identity::SecureIdentity::generate().unwrap();
        let nid = pirate_block::to_hex(&id.signing_key.verifying_key().to_bytes());
        let mut ns = NodeState::new(vault, nid, id, "route_tester".to_string());
        ns.transport = Some(client_tcp);
        let state = Arc::new(Mutex::new(ns));

        let mgr = BridgeManager::new();
        {
            let mut rtts = mgr.peer_rtts.lock().await;
            rtts.insert(
                slow_addr,
                PeerRouteMetric {
                    addr: slow_addr.to_string(),
                    rtt_ms: 185,
                    is_lan: false,
                    is_pooled: true,
                    last_probed_secs: now_unix_secs(),
                },
            );
            rtts.insert(
                fast_addr,
                PeerRouteMetric {
                    addr: fast_addr.to_string(),
                    rtt_ms: 12,
                    is_lan: false,
                    is_pooled: true,
                    last_probed_secs: now_unix_secs(),
                },
            );
        }

        let chosen = mgr
            .pick_shortest_relay_route(&state)
            .await
            .expect("must select shortest relay");
        assert_eq!(
            chosen.addr, fast_addr,
            "route-aware engine MUST pick 12ms relay over 185ms relay!"
        );
        assert_eq!(chosen.rtt_ms, Some(12));
    }

    #[tokio::test]
    async fn test_plank_udp_and_dual_stack_game_tunnel_end_to_end() {
        use pirate_transport::tcp::TcpTransportAdapter;
        use pirate_transport::TransportAdapter;

        async fn make_node(
            handle: &str,
        ) -> (
            Arc<Mutex<NodeState>>,
            Arc<TcpTransportAdapter>,
            tokio::task::JoinHandle<()>,
        ) {
            let vault = SqliteVault::new(pirate_storage::VaultConfig {
                max_capacity_bytes: 2 * 1024 * 1024,
                db_path: ":memory:".to_string(),
            })
            .unwrap();
            let id = pirate_identity::SecureIdentity::generate().unwrap();
            let nid = pirate_block::to_hex(&id.signing_key.verifying_key().to_bytes());
            let mut ns = NodeState::new(vault, nid, id, handle.to_string());
            let tcp = Arc::new(TcpTransportAdapter::bind("127.0.0.1:0").await.unwrap());
            ns.transport = Some(Arc::clone(&tcp));
            let state = Arc::new(Mutex::new(ns));
            let st_loop = Arc::clone(&state);
            let mut rx = tcp.subscribe().await;
            let h = tokio::spawn(async move {
                while let Ok(ev) = rx.recv().await {
                    if matches!(
                        ev,
                        TransportEvent::BridgeConnect { .. }
                            | TransportEvent::BridgeAck { .. }
                            | TransportEvent::BridgeData { .. }
                            | TransportEvent::BridgeClose { .. }
                    ) {
                        let br = { st_loop.lock().unwrap().bridge.clone() };
                        br.handle_event(ev, Arc::clone(&st_loop)).await;
                    }
                }
            });
            (state, tcp, h)
        }

        let (relay_st, relay_tcp, relay_h) = make_node("udp_relay").await;
        let (bob_st, bob_tcp, bob_h) = make_node("valheim_host").await;
        let (alice_st, alice_tcp, alice_h) = make_node("valheim_player").await;
        let relay_addr = PeerAddress::Tcp(relay_tcp.local_addr());

        {
            bob_st.lock().unwrap().dht.add_peer(relay_addr.clone());
            alice_st.lock().unwrap().dht.add_peer(relay_addr.clone());
            relay_st
                .lock()
                .unwrap()
                .dht
                .add_peer(PeerAddress::Tcp(bob_tcp.local_addr()));
            relay_st
                .lock()
                .unwrap()
                .dht
                .add_peer(PeerAddress::Tcp(alice_tcp.local_addr()));
        }
        let _ = bob_tcp
            .send_event(
                &relay_addr,
                &TransportEvent::Ping {
                    listening_addr: PeerAddress::Tcp(bob_tcp.local_addr()),
                },
            )
            .await;
        let _ = alice_tcp
            .send_event(
                &relay_addr,
                &TransportEvent::Ping {
                    listening_addr: PeerAddress::Tcp(alice_tcp.local_addr()),
                },
            )
            .await;
        tokio::time::sleep(Duration::from_millis(80)).await;

        // Find a port free on BOTH TCP and UDP for our dual-stack mock game server
        let mut game_port = 29400u16;
        for p in 29400..29500 {
            if std::net::TcpListener::bind(("127.0.0.1", p)).is_ok()
                && std::net::UdpSocket::bind(("127.0.0.1", p)).is_ok()
            {
                game_port = p;
                break;
            }
        }
        let udp_srv = UdpSocket::bind(("127.0.0.1", game_port)).await.unwrap();
        let tcp_srv = TcpListener::bind(("127.0.0.1", game_port)).await.unwrap();

        // UDP game server echoes each datagram prefixed with "PONG:"
        let udp_srv_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while let Ok((n, src)) = udp_srv.recv_from(&mut buf).await {
                let mut reply = b"PONG:".to_vec();
                reply.extend_from_slice(&buf[..n]);
                let _ = udp_srv.send_to(&reply, src).await;
            }
        });
        // TCP game server echoes payload on the exact same port!
        let tcp_srv_task = tokio::spawn(async move {
            if let Ok((mut s, _)) = tcp_srv.accept().await {
                let mut buf = vec![0u8; 1024];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                }
            }
        });

        // Host exposes game_port as TCP+UDP ("both")
        let bob_bridge = { bob_st.lock().unwrap().bridge.clone() };
        bob_bridge
            .expose_service_with_protocol(
                "Dual-Stack Game Server".to_string(),
                game_port,
                "both",
                vec!["*".to_string()],
            )
            .await;

        // Client starts a single dual-stack ("both") tunnel on a fresh local port
        let mut tun_port = 29600u16;
        for p in 29600..29700 {
            if std::net::TcpListener::bind(("127.0.0.1", p)).is_ok()
                && std::net::UdpSocket::bind(("127.0.0.1", p)).is_ok()
            {
                tun_port = p;
                break;
            }
        }
        let alice_bridge = { alice_st.lock().unwrap().bridge.clone() };
        let tun = alice_bridge
            .start_tunnel_with_options(
                "Valheim Dual".to_string(),
                "127.0.0.1",
                tun_port,
                "both",
                "valheim_host".to_string(),
                game_port,
                Arc::clone(&alice_st),
            )
            .await
            .expect("start dual TCP+UDP tunnel");
        assert_eq!(tun.protocol, "both");

        // 1. Send 10 distinct UDP game datagrams (starting with initial join packet)
        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut recv_buf = vec![0u8; 4096];
        for i in 0..10u32 {
            let msg = format!("GAME_TICK_{:03}", i);
            client_udp
                .send_to(msg.as_bytes(), ("127.0.0.1", tun_port))
                .await
                .unwrap();
            let (n, _) = tokio::time::timeout(
                Duration::from_secs(4),
                client_udp.recv_from(&mut recv_buf),
            )
            .await
            .expect("UDP datagram reply must arrive rapidly")
            .unwrap();
            assert_eq!(
                std::str::from_utf8(&recv_buf[..n]).unwrap(),
                format!("PONG:{}", msg),
                "UDP datagram boundary & payload must be preserved!"
            );
        }

        // 2. Simultaneously verify TCP works on the EXACT same dual-stack tunnel port!
        let mut client_tcp = TcpStream::connect(("127.0.0.1", tun_port)).await.unwrap();
        client_tcp.write_all(b"TCP_CONTROL_HELLO").await.unwrap();
        let mut tcp_reply = [0u8; 17];
        tokio::time::timeout(Duration::from_secs(4), client_tcp.read_exact(&mut tcp_reply))
            .await
            .expect("TCP control reply must arrive")
            .unwrap();
        assert_eq!(&tcp_reply, b"TCP_CONTROL_HELLO");

        let stats = alice_bridge.get_stats().await;
        let active_tun = stats.active_tunnels.iter().find(|t| t.id == tun.id).unwrap();
        assert!(active_tun.bytes_sent > 0 && active_tun.bytes_received > 0);

        assert!(alice_bridge.stop_tunnel(&tun.id).await);
        udp_srv_task.abort();
        tcp_srv_task.abort();
        relay_h.abort();
        bob_h.abort();
        alice_h.abort();
    }
}
