use crate::{PeerAddress, TransportAdapter, TransportEvent};
use async_trait::async_trait;
use pirate_block::{
    aead_decrypt, aead_encrypt, derive_transport_session_keys, seq_to_nonce, EphemeralX25519,
};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{broadcast, watch, Mutex};

/// Maximum accepted TCP frame size (64 MiB) to protect against memory exhaustion attacks.
const MAX_FRAME_SIZE: usize = 64 * 1024 * 1024;
/// Outbound TCP connect timeout so unreachable/firewalled peers fail fast.
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Outbound TCP write timeout for a framed event.
const TCP_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Broadcast channel capacity for high-throughput mesh & bridge traffic.
const EVENT_CHANNEL_CAPACITY: usize = 2048;
/// Maximum number of persistent outbound TCP streams cached in the peer pool.
const MAX_CACHED_STREAMS: usize = 256;
const HANDSHAKE_MAGIC: &[u8; 4] = b"PRX1";
const HANDSHAKE_LEN: usize = 36;

struct EncryptedPeerWriter {
    writer: OwnedWriteHalf,
    tx_key: [u8; 32],
    tx_seq: u64,
}

type PeerPool = Arc<Mutex<HashMap<SocketAddr, Arc<Mutex<EncryptedPeerWriter>>>>>;

const MULTICAST_GROUP_V4: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);

static INSTANCE_COUNTER: AtomicU64 = AtomicU64::new(1);

fn default_instance_id(port: u16) -> String {
    let seq = INSTANCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{:x}-{}-{}-{}", nanos, std::process::id(), port, seq)
}

fn sanitize_peer_address(peer: &mut PeerAddress, src_ip: IpAddr) {
    if let PeerAddress::Tcp(addr) = peer {
        if addr.ip().is_unspecified() {
            addr.set_ip(src_ip);
        }
    }
}

fn sanitize_event(event: &mut TransportEvent, src_ip: IpAddr) {
    match event {
        TransportEvent::Ping { listening_addr } => sanitize_peer_address(listening_addr, src_ip),
        TransportEvent::PeerDiscovered { address } => sanitize_peer_address(address, src_ip),
        TransportEvent::PeerExchangeRequest { requester } => {
            sanitize_peer_address(requester, src_ip)
        }
        TransportEvent::PeerExchangeResponse { peers } => {
            for peer in peers {
                sanitize_peer_address(peer, src_ip);
            }
        }
        TransportEvent::BlockRequest { requester, .. } => sanitize_peer_address(requester, src_ip),
        TransportEvent::BridgeConnect {
            direct_addr: Some(addr),
            ..
        } => sanitize_peer_address(addr, src_ip),
        TransportEvent::BridgeAck {
            direct_addr: Some(addr),
            ..
        } => sanitize_peer_address(addr, src_ip),
        _ => {}
    }
}

/// Parses a UDP discovery beacon into `(tcp_port, optional_instance_id)`.
/// Supports:
/// - `PIRATE_NODE_V2:<tcp_port>:<instance_id>` (preferred; allows same-port LAN peers)
/// - `PIRATE_NODE:<tcp_port>` (legacy compatibility)
pub(crate) fn parse_discovery_beacon(payload: &str) -> Option<(u16, Option<&str>)> {
    let trimmed = payload.trim();
    if let Some(rest) = trimmed.strip_prefix("PIRATE_NODE_V2:") {
        let mut parts = rest.splitn(2, ':');
        let port = parts.next()?.parse::<u16>().ok()?;
        let id = parts.next().filter(|s| !s.is_empty());
        return Some((port, id));
    }
    if let Some(port_str) = trimmed.strip_prefix("PIRATE_NODE:") {
        let port = port_str.parse::<u16>().ok()?;
        return Some((port, None));
    }
    None
}

/// Decides whether an incoming discovery beacon came from another peer (not ourselves).
pub(crate) fn is_remote_beacon(
    peer_port: u16,
    peer_id: Option<&str>,
    my_port: u16,
    my_id: &str,
    src_ip: IpAddr,
) -> bool {
    if let Some(id) = peer_id {
        return id != my_id;
    }
    // Legacy beacon without instance ID: only skip if same port on loopback/unspecified
    !(peer_port == my_port && (src_ip.is_loopback() || src_ip.is_unspecified()))
}

/// Creates a UDP discovery listener socket configured with SO_REUSEADDR so multiple
/// Pirate Radio nodes on the same machine can simultaneously receive multicast & broadcast beacons.
fn build_discovery_recv_socket(multicast_port: u16) -> std::io::Result<std::net::UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    // On macOS/BSD, SO_REUSEPORT is required alongside SO_REUSEADDR for multicast fan-out.
    // On Linux, SO_REUSEADDR alone enables multicast/broadcast fan-out to ALL bound sockets,
    // whereas SO_REUSEPORT load-balances multicast to only ONE socket — so avoid it on Linux.
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "ios"
    ))]
    {
        let _ = socket.set_reuse_port(true);
    }

    let bind_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, multicast_port);
    if socket.bind(&bind_addr.into()).is_err() {
        // Fallback to ephemeral port if port is exclusively held by another non-reusable process
        let fallback = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0);
        socket.bind(&fallback.into())?;
    }

    let _ = socket.set_broadcast(true);
    let _ = socket.set_multicast_loop_v4(true);
    let _ = socket.set_multicast_ttl_v4(2);
    let _ = socket.join_multicast_v4(&MULTICAST_GROUP_V4, &Ipv4Addr::UNSPECIFIED);
    let _ = socket.join_multicast_v4(&MULTICAST_GROUP_V4, &Ipv4Addr::LOCALHOST);
    socket.set_nonblocking(true)?;

    Ok(socket.into())
}

/// Creates an optional loopback multicast sender socket so local-machine discovery works
/// even when no LAN/default route is active (offline/air-gapped/container environments).
fn build_loopback_multicast_sender() -> Option<std::net::UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).ok()?;
    let bind_addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
    socket.bind(&bind_addr.into()).ok()?;
    let _ = socket.set_multicast_if_v4(&Ipv4Addr::LOCALHOST);
    let _ = socket.set_multicast_loop_v4(true);
    let _ = socket.set_multicast_ttl_v4(1);
    socket.set_nonblocking(true).ok()?;
    Some(socket.into())
}

pub struct TcpTransportAdapter {
    bind_addr: SocketAddr,
    instance_id: String,
    tx: broadcast::Sender<TransportEvent>,
    /// Persistent full-duplex encrypted TCP pool (stores BOTH outbound & inbound CGNAT connections).
    pool: PeerPool,
    tx_frames: Arc<AtomicU64>,
    rx_frames: Arc<AtomicU64>,
    tx_bytes: Arc<AtomicU64>,
    rx_bytes: Arc<AtomicU64>,
    last_tx_ms: Arc<AtomicU64>,
    last_rx_ms: Arc<AtomicU64>,
    shutdown_tx: watch::Sender<bool>,
    task_handles: Vec<tokio::task::AbortHandle>,
}

impl Drop for TcpTransportAdapter {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        for handle in &self.task_handles {
            handle.abort();
        }
    }
}

impl TcpTransportAdapter {
    pub async fn bind(addr_str: &str) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        Self::bind_with_options(addr_str, 9999, true, None).await
    }

    pub async fn bind_with_options(
        addr_str: &str,
        multicast_port: u16,
        enable_multicast: bool,
        node_id: Option<String>,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let bind_addr: SocketAddr = addr_str.parse()?;
        let listener = TcpListener::bind(bind_addr).await?;
        let actual_addr = listener.local_addr()?;
        let instance_id = node_id
            .filter(|id| !id.trim().is_empty())
            .unwrap_or_else(|| default_instance_id(actual_addr.port()));

        let (tx, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let pool: PeerPool = Arc::new(Mutex::new(HashMap::new()));
        let tx_frames = Arc::new(AtomicU64::new(0));
        let rx_frames = Arc::new(AtomicU64::new(0));
        let tx_bytes = Arc::new(AtomicU64::new(0));
        let rx_bytes = Arc::new(AtomicU64::new(0));
        let last_tx_ms = Arc::new(AtomicU64::new(0));
        let last_rx_ms = Arc::new(AtomicU64::new(0));
        let mut task_handles = Vec::new();

        // 1. Accept incoming full-duplex encrypted TCP connections (supports CGNAT / zero-port-forward peers)
        let tx_clone = tx.clone();
        let pool_accept = Arc::clone(&pool);
        let rx_frames_accept = Arc::clone(&rx_frames);
        let rx_bytes_accept = Arc::clone(&rx_bytes);
        let last_rx_accept = Arc::clone(&last_rx_ms);
        let mut accept_shutdown_rx = shutdown_rx.clone();
        let accept_sem = Arc::new(tokio::sync::Semaphore::new(512));
        let tcp_accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = accept_shutdown_rx.changed() => {
                        break;
                    }
                    accepted = listener.accept() => {
                        if let Ok((mut socket, src_addr)) = accepted {
                            let Ok(permit) = Arc::clone(&accept_sem).try_acquire_owned() else {
                                drop(socket);
                                continue;
                            };
                            let _ = socket.set_nodelay(true);
                            let tx_inner = tx_clone.clone();
                            let pool_inner = Arc::clone(&pool_accept);
                            let rx_f_inner = Arc::clone(&rx_frames_accept);
                            let rx_b_inner = Arc::clone(&rx_bytes_accept);
                            let last_rx_inner = Arc::clone(&last_rx_accept);
                            let mut conn_shutdown_rx = accept_shutdown_rx.clone();
                            tokio::spawn(async move {
                                let _conn_permit = permit;
                                // Forward-secret X25519 + BLAKE3-AEAD transport handshake (PRX1)
                                let mut client_hello = [0u8; HANDSHAKE_LEN];
                                let hello_ok = tokio::select! {
                                    _ = conn_shutdown_rx.changed() => false,
                                    res = tokio::time::timeout(TCP_CONNECT_TIMEOUT, socket.read_exact(&mut client_hello)) => {
                                        matches!(res, Ok(Ok(_)))
                                    }
                                };
                                if !hello_ok || &client_hello[..4] != HANDSHAKE_MAGIC {
                                    return;
                                }
                                let mut client_pub = [0u8; 32];
                                client_pub.copy_from_slice(&client_hello[4..36]);

                                let server_eph = EphemeralX25519::generate();
                                let server_pub = server_eph.public_bytes();
                                let mut server_hello = [0u8; HANDSHAKE_LEN];
                                server_hello[..4].copy_from_slice(HANDSHAKE_MAGIC);
                                server_hello[4..36].copy_from_slice(&server_pub);
                                if tokio::time::timeout(TCP_WRITE_TIMEOUT, async {
                                    socket.write_all(&server_hello).await?;
                                    socket.flush().await
                                })
                                .await
                                .is_err()
                                {
                                    return;
                                }

                                let Ok(shared) = server_eph.diffie_hellman(&client_pub) else {
                                    return;
                                };
                                let (tx_key, rx_key) = derive_transport_session_keys(
                                    &shared,
                                    &client_pub,
                                    &server_pub,
                                    false,
                                );

                                // Split into full-duplex read + write halves so replies flow BACK over this exact socket!
                                let (rd, wr) = socket.into_split();
                                let write_handle = Arc::new(Mutex::new(EncryptedPeerWriter {
                                    writer: wr,
                                    tx_key,
                                    tx_seq: 1,
                                }));

                                {
                                    let mut p = pool_inner.lock().await;
                                    if p.len() >= MAX_CACHED_STREAMS && !p.contains_key(&src_addr) {
                                        if let Some(evict_key) = p.keys().next().copied() {
                                            p.remove(&evict_key);
                                        }
                                    }
                                    p.insert(src_addr, Arc::clone(&write_handle));
                                }

                                Self::run_encrypted_reader(
                                    rd,
                                    rx_key,
                                    src_addr,
                                    src_addr,
                                    write_handle,
                                    pool_inner,
                                    tx_inner,
                                    rx_f_inner,
                                    rx_b_inner,
                                    last_rx_inner,
                                    conn_shutdown_rx,
                                    true,
                                )
                                .await;
                            });
                        }
                    }
                }
            }
        });
        task_handles.push(tcp_accept_task.abort_handle());

        // 2. Multicast + Broadcast + Loopback UDP Auto-Discovery Beacon
        if enable_multicast && multicast_port > 0 {
            let tx_udp = tx.clone();
            let my_port = actual_addr.port();
            let my_id = instance_id.clone();

            let udp_task = tokio::spawn(async move {
                let std_socket = match build_discovery_recv_socket(multicast_port) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("[UDP Discovery Error] Could not bind socket: {}", e);
                        return;
                    }
                };

                let udp_socket = match UdpSocket::from_std(std_socket) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("[UDP Discovery Error] Tokio conversion failed: {}", e);
                        return;
                    }
                };

                let loopback_mcast_tx = build_loopback_multicast_sender()
                    .and_then(|s| UdpSocket::from_std(s).ok());

                let multicast_target =
                    SocketAddr::from(SocketAddrV4::new(MULTICAST_GROUP_V4, multicast_port));
                let broadcast_target =
                    SocketAddr::from(SocketAddrV4::new(Ipv4Addr::BROADCAST, multicast_port));
                let loopback_target =
                    SocketAddr::from(SocketAddrV4::new(Ipv4Addr::LOCALHOST, multicast_port));

                let beacon_msg = format!("PIRATE_NODE_V2:{}:{}", my_port, my_id);
                let beacon_bytes = beacon_msg.as_bytes();

                let mut buf = [0u8; 512];
                let mut interval = tokio::time::interval(Duration::from_secs(2));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

                loop {
                    tokio::select! {
                        _ = interval.tick() => {
                            // 1. LAN multicast & broadcast
                            let _ = udp_socket.send_to(beacon_bytes, multicast_target).await;
                            let _ = udp_socket.send_to(beacon_bytes, broadcast_target).await;
                            // 2. Loopback multicast (fans out to ALL local nodes even without default route)
                            if let Some(ref lo_tx) = loopback_mcast_tx {
                                let _ = lo_tx.send_to(beacon_bytes, multicast_target).await;
                            }
                            // 3. Loopback unicast fallback
                            let _ = udp_socket.send_to(beacon_bytes, loopback_target).await;
                        }
                        Ok((len, src)) = udp_socket.recv_from(&mut buf) => {
                            if let Ok(data) = std::str::from_utf8(&buf[..len]) {
                                if let Some((peer_port, peer_id)) = parse_discovery_beacon(data) {
                                    if is_remote_beacon(peer_port, peer_id, my_port, &my_id, src.ip()) {
                                        let peer_ip = if src.ip().is_unspecified() {
                                            IpAddr::V4(Ipv4Addr::LOCALHOST)
                                        } else {
                                            src.ip()
                                        };
                                        let peer_addr = SocketAddr::new(peer_ip, peer_port);
                                        let _ = tx_udp.send(TransportEvent::PeerDiscovered {
                                            address: PeerAddress::Tcp(peer_addr),
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
            });
            task_handles.push(udp_task.abort_handle());
        }

        Ok(Self {
            bind_addr: actual_addr,
            instance_id,
            tx,
            pool,
            tx_frames,
            rx_frames,
            tx_bytes,
            rx_bytes,
            last_tx_ms,
            last_rx_ms,
            shutdown_tx,
            task_handles,
        })
    }

    /// Returns `(tx_frames, rx_frames, tx_bytes, rx_bytes, last_tx_ms, last_rx_ms)`.
    pub fn traffic_counters(&self) -> (u64, u64, u64, u64, u64, u64) {
        (
            self.tx_frames.load(Ordering::Relaxed),
            self.rx_frames.load(Ordering::Relaxed),
            self.tx_bytes.load(Ordering::Relaxed),
            self.rx_bytes.load(Ordering::Relaxed),
            self.last_tx_ms.load(Ordering::Relaxed),
            self.last_rx_ms.load(Ordering::Relaxed),
        )
    }

    fn now_millis() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_encrypted_reader(
        mut rd: OwnedReadHalf,
        rx_key: [u8; 32],
        remote_src: SocketAddr,
        initial_key: SocketAddr,
        write_handle: Arc<Mutex<EncryptedPeerWriter>>,
        pool: PeerPool,
        tx_inner: broadcast::Sender<TransportEvent>,
        rx_frames: Arc<AtomicU64>,
        rx_bytes: Arc<AtomicU64>,
        last_rx_ms: Arc<AtomicU64>,
        mut conn_shutdown_rx: watch::Receiver<bool>,
        register_advertised_aliases: bool,
    ) {
        let mut owned_keys = vec![initial_key];
        let mut rx_seq: u64 = 1;

        loop {
            let mut len_bytes = [0u8; 4];
            let header_ok = tokio::select! {
                _ = conn_shutdown_rx.changed() => false,
                res = rd.read_exact(&mut len_bytes) => res.is_ok(),
            };
            if !header_ok {
                break;
            }
            let len = u32::from_be_bytes(len_bytes) as usize;
            if len == 0 || len > MAX_FRAME_SIZE + 64 {
                break;
            }
            let mut buf = vec![0u8; len];
            let body_ok = tokio::select! {
                _ = conn_shutdown_rx.changed() => false,
                res = tokio::time::timeout(Duration::from_secs(30), rd.read_exact(&mut buf)) => {
                    matches!(res, Ok(Ok(_)))
                }
            };
            if !body_ok {
                break;
            }

            let nonce = seq_to_nonce(rx_seq);
            let Ok(plaintext) = aead_decrypt(&rx_key, &nonce, HANDSHAKE_MAGIC, &buf) else {
                break;
            };
            rx_seq = rx_seq.wrapping_add(1);
            rx_frames.fetch_add(1, Ordering::Relaxed);
            rx_bytes.fetch_add(buf.len() as u64, Ordering::Relaxed);
            last_rx_ms.store(Self::now_millis(), Ordering::Relaxed);

            if let Ok(mut event) = serde_json::from_slice::<TransportEvent>(&plaintext) {
                sanitize_event(&mut event, remote_src.ip());

                // Alias CGNAT / firewalled peer's advertised address to this exact open inbound socket
                // so replies, gossip, DMs, and blocks return without requiring inbound port forwarding!
                if register_advertised_aliases {
                    // For inbound connections with no direct_addr on BridgeConnect/BridgeAck,
                    // stamp remote_src so relay/peer nodes always know the exact pooled socket!
                    match &mut event {
                        TransportEvent::BridgeConnect { direct_addr, .. }
                        | TransportEvent::BridgeAck { direct_addr, .. }
                            if direct_addr.is_none() =>
                        {
                            *direct_addr = Some(PeerAddress::Tcp(remote_src));
                        }
                        _ => {}
                    }
                    let adv_opt = match &event {
                        TransportEvent::Ping {
                            listening_addr: PeerAddress::Tcp(a),
                        }
                        | TransportEvent::PeerExchangeRequest {
                            requester: PeerAddress::Tcp(a),
                        }
                        | TransportEvent::BlockRequest {
                            requester: PeerAddress::Tcp(a),
                            ..
                        }
                        | TransportEvent::BridgeConnect {
                            direct_addr: Some(PeerAddress::Tcp(a)),
                            ..
                        }
                        | TransportEvent::BridgeAck {
                            direct_addr: Some(PeerAddress::Tcp(a)),
                            ..
                        } => Some(*a),
                        _ => None,
                    };
                    if let Some(adv_addr) = adv_opt {
                        let mut p = pool.lock().await;
                        let collision = p
                            .get(&adv_addr)
                            .map(|existing| !Arc::ptr_eq(existing, &write_handle))
                            .unwrap_or(false);
                        if collision {
                            // Two distinct peers share the same CGNAT IP + port: route via unique remote_src
                            match &mut event {
                                TransportEvent::Ping { listening_addr } => {
                                    *listening_addr = PeerAddress::Tcp(remote_src);
                                }
                                TransportEvent::PeerExchangeRequest { requester } => {
                                    *requester = PeerAddress::Tcp(remote_src);
                                }
                                TransportEvent::BlockRequest { requester, .. } => {
                                    *requester = PeerAddress::Tcp(remote_src);
                                }
                                TransportEvent::BridgeConnect { direct_addr, .. }
                                | TransportEvent::BridgeAck { direct_addr, .. } => {
                                    *direct_addr = Some(PeerAddress::Tcp(remote_src));
                                }
                                _ => {}
                            }
                        } else if let std::collections::hash_map::Entry::Vacant(e) =
                            p.entry(adv_addr)
                        {
                            e.insert(Arc::clone(&write_handle));
                            owned_keys.push(adv_addr);
                        }
                    }
                }

                let _ = tx_inner.send(event);
            }
        }

        // Immediately evict dead connection handles from the pool on EOF/RST/shutdown
        let mut p = pool.lock().await;
        for key in owned_keys {
            if let Some(curr) = p.get(&key) {
                if Arc::ptr_eq(curr, &write_handle) {
                    p.remove(&key);
                }
            }
        }
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.bind_addr
    }

    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    /// Returns the number of currently pooled persistent outbound TCP connections.
    pub async fn pooled_connections(&self) -> usize {
        self.pool.lock().await.len()
    }

    /// Returns `true` if there is already an open full-duplex encrypted TCP stream to `addr`.
    pub async fn is_pooled(&self, addr: SocketAddr) -> bool {
        self.pool.lock().await.contains_key(&addr)
    }

    /// Returns all currently open pooled encrypted TCP peer addresses.
    pub async fn pooled_peer_addrs(&self) -> Vec<SocketAddr> {
        self.pool.lock().await.keys().copied().collect()
    }

    /// Fast non-blocking-friendly probe: verifies direct reachability to `addr` within `timeout`,
    /// establishes & pools the encrypted full-duplex PRX1 stream if not yet pooled, and returns
    /// the measured round-trip latency in milliseconds (or `None` if firewalled / unreachable).
    pub async fn probe_and_connect_direct(&self, addr: SocketAddr, timeout: Duration) -> Option<u32> {
        let already_pooled = self.is_pooled(addr).await;
        if already_pooled {
            let started = std::time::Instant::now();
            if tokio::time::timeout(timeout, TcpStream::connect(addr))
                .await
                .ok()
                .and_then(|r| r.ok())
                .is_some()
            {
                return Some(started.elapsed().as_millis().max(1) as u32);
            }
            // Peer is already connected inbound to us (CGNAT peer -> relay/direct), so the pooled
            // stream is live even though new outbound dials fail. Estimate conservatively (25 ms)
            // rather than falsely claiming 1 ms LAN speed!
            return Some(25);
        }

        let started = std::time::Instant::now();
        if self.connect_full_duplex_with_timeout(addr, timeout).await.is_ok() {
            // TCP SYN-ACK + PRX1 hello is ~2 RTTs; estimate 1-RTT cleanly with >=1ms floor
            let ms = (started.elapsed().as_millis() / 2).max(1) as u32;
            Some(ms)
        } else {
            None
        }
    }

    /// Sends `event` ONLY if an open pooled encrypted TCP stream already exists for `addr`.
    /// Never blocks on a slow 5-second TCP connect timeout for firewalled/CGNAT addresses.
    pub async fn send_event_if_pooled(
        &self,
        addr: SocketAddr,
        event: &TransportEvent,
    ) -> Result<(), String> {
        let payload = serde_json::to_vec(event).map_err(|e| e.to_string())?;
        if payload.len() > MAX_FRAME_SIZE {
            return Err(format!(
                "Event payload exceeds max frame size ({} bytes)",
                payload.len()
            ));
        }
        let writer_opt = {
            let pool = self.pool.lock().await;
            pool.get(&addr).cloned()
        };
        let Some(writer_arc) = writer_opt else {
            return Err(format!("No open pooled stream for {}", addr));
        };
        let mut peer = writer_arc.lock().await;
        match Self::write_encrypted_frame(&mut peer, &payload, addr).await {
            Ok(()) => {
                self.tx_frames.fetch_add(1, Ordering::Relaxed);
                self.tx_bytes
                    .fetch_add((payload.len() + 36) as u64, Ordering::Relaxed);
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis() as u64;
                self.last_tx_ms.store(now_ms, Ordering::Relaxed);
                Ok(())
            }
            Err(e) => {
                drop(peer);
                let mut pool = self.pool.lock().await;
                pool.retain(|_, v| !Arc::ptr_eq(v, &writer_arc));
                Err(e.to_string())
            }
        }
    }

    async fn connect_full_duplex(
        &self,
        addr: SocketAddr,
    ) -> Result<Arc<Mutex<EncryptedPeerWriter>>, Box<dyn std::error::Error + Send + Sync>> {
        self.connect_full_duplex_with_timeout(addr, TCP_CONNECT_TIMEOUT)
            .await
    }

    async fn connect_full_duplex_with_timeout(
        &self,
        addr: SocketAddr,
        timeout: Duration,
    ) -> Result<Arc<Mutex<EncryptedPeerWriter>>, Box<dyn std::error::Error + Send + Sync>> {
        let mut stream = tokio::time::timeout(timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| format!("TCP connect timed out to {}", addr))??;
        let _ = stream.set_nodelay(true);

        // Perform forward-secret X25519 handshake (PRX1)
        let client_eph = EphemeralX25519::generate();
        let client_pub = client_eph.public_bytes();
        let mut client_hello = [0u8; HANDSHAKE_LEN];
        client_hello[..4].copy_from_slice(HANDSHAKE_MAGIC);
        client_hello[4..36].copy_from_slice(&client_pub);

        let mut server_hello = [0u8; HANDSHAKE_LEN];
        tokio::time::timeout(timeout, async {
            stream.write_all(&client_hello).await?;
            stream.flush().await?;
            stream.read_exact(&mut server_hello).await
        })
        .await
        .map_err(|_| format!("Encrypted TCP handshake timed out with {}", addr))??;

        if &server_hello[..4] != HANDSHAKE_MAGIC {
            return Err(format!("Peer {} failed PRX1 encrypted transport handshake", addr).into());
        }
        let mut server_pub = [0u8; 32];
        server_pub.copy_from_slice(&server_hello[4..36]);
        let shared = client_eph
            .diffie_hellman(&server_pub)
            .map_err(|e| format!("X25519 handshake failed with {}: {}", addr, e))?;
        let (tx_key, rx_key) =
            derive_transport_session_keys(&shared, &client_pub, &server_pub, true);

        let (rd, wr) = stream.into_split();
        let write_handle = Arc::new(Mutex::new(EncryptedPeerWriter {
            writer: wr,
            tx_key,
            tx_seq: 1,
        }));

        {
            let mut pool = self.pool.lock().await;
            if pool.len() >= MAX_CACHED_STREAMS && !pool.contains_key(&addr) {
                if let Some(evict_key) = pool.keys().next().copied() {
                    pool.remove(&evict_key);
                }
            }
            pool.insert(addr, Arc::clone(&write_handle));
        }

        // Spawn full-duplex reader on this outbound socket so relays can push events back through CGNAT!
        let pool_clone = Arc::clone(&self.pool);
        let tx_clone = self.tx.clone();
        let rx_f_clone = Arc::clone(&self.rx_frames);
        let rx_b_clone = Arc::clone(&self.rx_bytes);
        let last_rx_clone = Arc::clone(&self.last_rx_ms);
        let shutdown_rx = self.shutdown_tx.subscribe();
        let wh_clone = Arc::clone(&write_handle);
        tokio::spawn(async move {
            Self::run_encrypted_reader(
                rd,
                rx_key,
                addr,
                addr,
                wh_clone,
                pool_clone,
                tx_clone,
                rx_f_clone,
                rx_b_clone,
                last_rx_clone,
                shutdown_rx,
                false,
            )
            .await;
        });

        Ok(write_handle)
    }

    async fn write_encrypted_frame(
        peer: &mut EncryptedPeerWriter,
        plaintext: &[u8],
        addr: SocketAddr,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let nonce = seq_to_nonce(peer.tx_seq);
        let encrypted = aead_encrypt(&peer.tx_key, &nonce, HANDSHAKE_MAGIC, plaintext);
        let len = (encrypted.len() as u32).to_be_bytes();
        tokio::time::timeout(TCP_WRITE_TIMEOUT, async {
            peer.writer.write_all(&len).await?;
            peer.writer.write_all(&encrypted).await?;
            peer.writer.flush().await
        })
        .await
        .map_err(|_| format!("TCP write timed out to {}", addr))??;
        peer.tx_seq = peer.tx_seq.wrapping_add(1);
        Ok(())
    }
}

#[async_trait]
impl TransportAdapter for TcpTransportAdapter {
    async fn send_event(
        &self,
        peer: &PeerAddress,
        event: &TransportEvent,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        if let PeerAddress::Tcp(addr) = peer {
            let payload = serde_json::to_vec(event)?;
            if payload.len() > MAX_FRAME_SIZE {
                return Err(format!(
                    "Event payload exceeds max frame size ({} bytes)",
                    payload.len()
                )
                .into());
            }
            // Fast path: reuse an existing full-duplex encrypted TCP stream (outbound OR accepted inbound!)
            let existing = { self.pool.lock().await.get(addr).cloned() };
            if let Some(writer_arc) = existing {
                let mut writer = writer_arc.lock().await;
                if Self::write_encrypted_frame(&mut writer, &payload, *addr)
                    .await
                    .is_ok()
                {
                    self.tx_frames.fetch_add(1, Ordering::Relaxed);
                    self.tx_bytes.fetch_add(payload.len() as u64, Ordering::Relaxed);
                    self.last_tx_ms.store(Self::now_millis(), Ordering::Relaxed);
                    return Ok(());
                }
                drop(writer);
                let mut pool = self.pool.lock().await;
                pool.retain(|_, v| !Arc::ptr_eq(v, &writer_arc));
            }

            // Slow path: dial a fresh full-duplex encrypted TCP connection, register it, and send.
            let writer_arc = self.connect_full_duplex(*addr).await?;
            let mut writer = writer_arc.lock().await;
            if let Err(e) = Self::write_encrypted_frame(&mut writer, &payload, *addr).await {
                drop(writer);
                let mut pool = self.pool.lock().await;
                pool.retain(|_, v| !Arc::ptr_eq(v, &writer_arc));
                return Err(e);
            }
            self.tx_frames.fetch_add(1, Ordering::Relaxed);
            self.tx_bytes.fetch_add(payload.len() as u64, Ordering::Relaxed);
            self.last_tx_ms.store(Self::now_millis(), Ordering::Relaxed);
        }
        Ok(())
    }

    async fn subscribe(&self) -> broadcast::Receiver<TransportEvent> {
        self.tx.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_discovery_beacon_v2_and_legacy() {
        assert_eq!(
            parse_discovery_beacon("PIRATE_NODE_V2:9001:abc123def"),
            Some((9001, Some("abc123def")))
        );
        assert_eq!(
            parse_discovery_beacon("PIRATE_NODE:9002\n"),
            Some((9002, None))
        );
        assert_eq!(parse_discovery_beacon("INVALID:123"), None);
    }

    #[test]
    fn test_same_port_different_lan_nodes_are_not_filtered() {
        let lan_ip: IpAddr = "192.168.1.42".parse().unwrap();
        // Same TCP port 9001, different node IDs -> MUST be recognized as remote peer!
        assert!(is_remote_beacon(9001, Some("node_b"), 9001, "node_a", lan_ip));
        // Same node ID -> MUST be filtered as self
        assert!(!is_remote_beacon(9001, Some("node_a"), 9001, "node_a", lan_ip));
        // Legacy same-port LAN node -> recognized; legacy same-port loopback -> filtered
        assert!(is_remote_beacon(9001, None, 9001, "node_a", lan_ip));
        assert!(!is_remote_beacon(
            9001,
            None,
            9001,
            "node_a",
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        ));
    }

    #[tokio::test]
    async fn test_two_local_adapters_discover_each_other_automatically() {
        // Use a dedicated ephemeral-ish UDP port so parallel tests never interfere
        let udp_port = 19991;
        let node_a = TcpTransportAdapter::bind_with_options(
            "127.0.0.1:0",
            udp_port,
            true,
            Some("node_alpha_id".to_string()),
        )
        .await
        .expect("bind node A");
        let node_b = TcpTransportAdapter::bind_with_options(
            "127.0.0.1:0",
            udp_port,
            true,
            Some("node_beta_id".to_string()),
        )
        .await
        .expect("bind node B");

        let port_a = node_a.local_addr().port();
        let port_b = node_b.local_addr().port();
        assert_ne!(port_a, port_b);

        let mut rx_a = node_a.subscribe().await;
        let mut rx_b = node_b.subscribe().await;

        let discovered_by_a = tokio::time::timeout(Duration::from_secs(6), async {
            loop {
                if let Ok(TransportEvent::PeerDiscovered {
                    address: PeerAddress::Tcp(addr),
                }) = rx_a.recv().await
                {
                    if addr.port() == port_b {
                        return true;
                    }
                }
            }
        })
        .await
        .unwrap_or(false);

        let discovered_by_b = tokio::time::timeout(Duration::from_secs(6), async {
            loop {
                if let Ok(TransportEvent::PeerDiscovered {
                    address: PeerAddress::Tcp(addr),
                }) = rx_b.recv().await
                {
                    if addr.port() == port_a {
                        return true;
                    }
                }
            }
        })
        .await
        .unwrap_or(false);

        assert!(discovered_by_a, "Node A must automatically discover Node B via local UDP");
        assert!(discovered_by_b, "Node B must automatically discover Node A via local UDP");
    }

    #[tokio::test]
    async fn test_tcp_send_and_receive_framed_event() {
        let server = TcpTransportAdapter::bind_with_options("127.0.0.1:0", 0, false, None)
            .await
            .unwrap();
        let client = TcpTransportAdapter::bind_with_options("127.0.0.1:0", 0, false, None)
            .await
            .unwrap();

        let mut rx = server.subscribe().await;
        let ping = TransportEvent::Ping {
            listening_addr: PeerAddress::Tcp(client.local_addr()),
        };

        client
            .send_event(&PeerAddress::Tcp(server.local_addr()), &ping)
            .await
            .expect("send ping");

        let received = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("timed out waiting for TCP event")
            .expect("recv event");

        match received {
            TransportEvent::Ping {
                listening_addr: PeerAddress::Tcp(addr),
            } => assert_eq!(addr.port(), client.local_addr().port()),
            other => panic!("Unexpected event: {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_tcp_connection_pool_reuses_stream_and_recovers_after_restart() {
        let server = TcpTransportAdapter::bind_with_options("127.0.0.1:0", 0, false, None)
            .await
            .unwrap();
        let server_addr = server.local_addr();
        let client = TcpTransportAdapter::bind_with_options("127.0.0.1:0", 0, false, None)
            .await
            .unwrap();

        let mut rx = server.subscribe().await;
        let ping = TransportEvent::Ping {
            listening_addr: PeerAddress::Tcp(client.local_addr()),
        };

        // Send 8 events back-to-back over the pooled persistent connection
        for _ in 0..8 {
            client
                .send_event(&PeerAddress::Tcp(server_addr), &ping)
                .await
                .expect("pooled send");
        }
        assert_eq!(
            client.pooled_connections().await,
            1,
            "All 8 events to the same peer must reuse a single pooled TCP stream"
        );
        for _ in 0..8 {
            let evt = tokio::time::timeout(Duration::from_secs(3), rx.recv())
                .await
                .expect("timed out")
                .expect("recv");
            assert!(matches!(evt, TransportEvent::Ping { .. }));
        }

        // Simulate peer restart on the exact same port: drop old server, bind fresh server
        drop(rx);
        drop(server);
        tokio::time::sleep(Duration::from_millis(60)).await;

        let server2 = TcpTransportAdapter::bind_with_options(
            &format!("127.0.0.1:{}", server_addr.port()),
            0,
            false,
            None,
        )
        .await
        .unwrap();
        let mut rx2 = server2.subscribe().await;

        client
            .send_event(&PeerAddress::Tcp(server_addr), &ping)
            .await
            .expect("auto-reconnect after peer restart");

        let evt = tokio::time::timeout(Duration::from_secs(3), rx2.recv())
            .await
            .expect("timed out waiting for reconnected event")
            .expect("recv");
        assert!(matches!(evt, TransportEvent::Ping { .. }));
    }

    #[tokio::test]
    async fn test_full_duplex_cgnat_client_with_no_inbound_port() {
        let public_relay = TcpTransportAdapter::bind_with_options("127.0.0.1:0", 0, false, None)
            .await
            .unwrap();
        let relay_addr = public_relay.local_addr();
        let cgnat_client = TcpTransportAdapter::bind_with_options("127.0.0.1:0", 0, false, None)
            .await
            .unwrap();

        let mut relay_rx = public_relay.subscribe().await;
        let mut client_rx = cgnat_client.subscribe().await;

        // CGNAT client advertises an UNREACHABLE closed port (127.0.0.1:1) — proving the relay
        // MUST reply back down the existing full-duplex inbound TCP socket (zero port forwarding!).
        let unreachable_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let ping = TransportEvent::Ping {
            listening_addr: PeerAddress::Tcp(unreachable_addr),
        };
        cgnat_client
            .send_event(&PeerAddress::Tcp(relay_addr), &ping)
            .await
            .expect("client outbound send to public relay");

        let relay_evt = tokio::time::timeout(Duration::from_secs(3), relay_rx.recv())
            .await
            .expect("relay should receive Ping")
            .unwrap();
        let reply_peer = match relay_evt {
            TransportEvent::Ping { listening_addr } => listening_addr,
            other => panic!("expected Ping, got {:?}", other),
        };

        // Public relay sends a block response back to the CGNAT client's unreachable advertised address!
        let blk = pirate_block::Block::new(b"full-duplex CGNAT payload".to_vec()).unwrap();
        public_relay
            .send_event(
                &reply_peer,
                &TransportEvent::BlockResponse {
                    request_id: "cgnat-req-1".to_string(),
                    block: blk.clone(),
                },
            )
            .await
            .expect("relay reply over existing full-duplex socket must succeed without inbound connect");

        let client_evt = tokio::time::timeout(Duration::from_secs(3), client_rx.recv())
            .await
            .expect("CGNAT client should receive relay reply on its outbound socket")
            .unwrap();
        match client_evt {
            TransportEvent::BlockResponse { request_id, block } => {
                assert_eq!(request_id, "cgnat-req-1");
                assert_eq!(block.data, blk.data);
            }
            other => panic!("expected BlockResponse, got {:?}", other),
        }
    }
}
