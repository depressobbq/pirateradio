use crate::net::broadcast_event;
use crate::node_state::NodeState;
use pirate_transport::{TransportAdapter, TransportEvent};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex as TokioMutex};

static ID_COUNTER: AtomicU64 = AtomicU64::new(1);

fn generate_id(prefix: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = ID_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{}_{:x}_{}", prefix, nanos, seq)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExposedService {
    pub id: String,
    pub name: String,
    pub local_port: u16,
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
    pub target_handle: String,
    pub target_port: u16,
    pub status: String,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub active_connections: usize,
}

fn default_bridge_bind_ip() -> String {
    "127.0.0.1".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeStats {
    pub exposed_services: Vec<ExposedService>,
    pub active_tunnels: Vec<ActiveTunnel>,
    pub total_bytes_routed: u64,
    pub active_session_count: usize,
}

pub enum BridgeSessionMsg {
    Ack {
        success: bool,
        error: Option<String>,
        direct_addr: Option<pirate_transport::PeerAddress>,
    },
    Data(Vec<u8>),
    Close,
}

pub struct BridgeManager {
    pub exposed_services: Arc<TokioMutex<Vec<ExposedService>>>,
    pub active_tunnels: Arc<TokioMutex<Vec<ActiveTunnel>>>,
    pub active_sessions: Arc<TokioMutex<HashMap<String, mpsc::Sender<BridgeSessionMsg>>>>,
    pub session_routes: Arc<TokioMutex<HashMap<String, pirate_transport::PeerAddress>>>,
    pub tunnel_abort_handles: Arc<TokioMutex<HashMap<String, tokio::task::AbortHandle>>>,
    pub seen_bridge_events: Arc<TokioMutex<std::collections::HashSet<String>>>,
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
            tunnel_abort_handles: Arc::new(TokioMutex::new(HashMap::new())),
            seen_bridge_events: Arc::new(TokioMutex::new(std::collections::HashSet::new())),
            conn_counter: AtomicUsize::new(1),
        }
    }

    /// Expose a local service port to friends over PNS
    pub async fn expose_service(
        &self,
        name: String,
        local_port: u16,
        allowed_handles: Vec<String>,
    ) -> ExposedService {
        let mut services = self.exposed_services.lock().await;
        // If an existing service is already bound to this port, update it
        if let Some(existing) = services.iter_mut().find(|s| s.local_port == local_port) {
            existing.name = name;
            existing.allowed_handles = allowed_handles;
            existing.active = true;
            return existing.clone();
        }

        let srv = ExposedService {
            id: generate_id("srv"),
            name,
            local_port,
            allowed_handles: if allowed_handles.is_empty() {
                vec!["*".to_string()]
            } else {
                allowed_handles
            },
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

    /// Get aggregated telemetry snapshot for status display
    pub async fn get_stats(&self) -> BridgeStats {
        let exposed = self.list_exposed().await;
        let tunnels = self.list_tunnels().await;
        let active_sessions = self.active_sessions.lock().await.len();

        let total_in: u64 = exposed.iter().map(|e| e.bytes_in + e.bytes_out).sum();
        let total_out: u64 = tunnels
            .iter()
            .map(|t| t.bytes_sent + t.bytes_received)
            .sum();

        BridgeStats {
            exposed_services: exposed,
            active_tunnels: tunnels,
            total_bytes_routed: total_in + total_out,
            active_session_count: active_sessions,
        }
    }

    /// Start a client bridge listener on 127.0.0.1
    pub async fn start_tunnel(
        self: &Arc<Self>,
        name: String,
        local_listen_port: u16,
        target_handle: String,
        target_port: u16,
        state: Arc<Mutex<NodeState>>,
    ) -> Result<ActiveTunnel, String> {
        self.start_tunnel_with_bind(
            name,
            "127.0.0.1",
            local_listen_port,
            target_handle,
            target_port,
            state,
        )
        .await
    }

    /// Start a client bridge listener: binds bind_addr_ip:local_listen_port and tunnels to target_handle:target_port
    pub async fn start_tunnel_with_bind(
        self: &Arc<Self>,
        name: String,
        bind_addr_ip: &str,
        local_listen_port: u16,
        target_handle: String,
        target_port: u16,
        state: Arc<Mutex<NodeState>>,
    ) -> Result<ActiveTunnel, String> {
        let clean_bind = if bind_addr_ip.trim().is_empty() {
            "127.0.0.1"
        } else {
            bind_addr_ip.trim()
        };
        let bind_addr = format!("{}:{}", clean_bind, local_listen_port);
        let listener = TcpListener::bind(&bind_addr)
            .await
            .map_err(|e| format!("Cannot bind {} port {}: {}", clean_bind, local_listen_port, e))?;

        let tunnel_id = generate_id("tun");
        let tunnel = ActiveTunnel {
            id: tunnel_id.clone(),
            name,
            bind_address: clean_bind.to_string(),
            local_listen_port,
            target_handle: target_handle.clone(),
            target_port,
            status: "Listening".to_string(),
            bytes_sent: 0,
            bytes_received: 0,
            active_connections: 0,
        };

        {
            let mut tunnels = self.active_tunnels.lock().await;
            tunnels.retain(|t| t.local_listen_port != local_listen_port);
            tunnels.push(tunnel.clone());
        }

        let manager_clone = Arc::clone(self);
        let tid_clone = tunnel_id.clone();
        let tgt_h_clone = target_handle.clone();
        let bind_clone = clean_bind.to_string();

        let listen_task = tokio::spawn(async move {
            println!(
                "[Bridge] Client tunnel '{}' listening on {}:{} -> @{}:{}",
                tid_clone, bind_clone, local_listen_port, tgt_h_clone, target_port
            );

            loop {
                let (socket, _) = match listener.accept().await {
                    Ok(res) => res,
                    Err(e) => {
                        eprintln!("[Bridge] Accept error on port {}: {}", local_listen_port, e);
                        break;
                    }
                };

                let conn_id = manager_clone.conn_counter.fetch_add(1, Ordering::SeqCst);
                let session_id = format!("{}_{}_{}", tid_clone, std::process::id(), conn_id);

                let mgr = Arc::clone(&manager_clone);
                let st = Arc::clone(&state);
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

        // Store abort handle for clean cancellation
        {
            let mut handles = self.tunnel_abort_handles.lock().await;
            handles.insert(tunnel_id, listen_task.abort_handle());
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

        // 1. Expose configured local services
        for srv in &config.services {
            let name = if srv.name.trim().is_empty() {
                format!("Service on port {}", srv.local_port)
            } else {
                srv.name.trim().to_string()
            };
            let cleaned_handles: Vec<String> = srv
                .allowed_handles
                .iter()
                .map(|h| h.trim().trim_start_matches('@').to_string())
                .filter(|h| !h.is_empty())
                .collect();
            let handles = if cleaned_handles.is_empty() {
                vec!["*".to_string()]
            } else {
                cleaned_handles
            };

            let exposed = self
                .expose_service(name, srv.local_port, handles)
                .await;
            println!(
                "[Bridge] Bootstrapped exposed service '{}' on 127.0.0.1:{} (allowed: {:?})",
                exposed.name, exposed.local_port, exposed.allowed_handles
            );
        }

        // 2. Start configured client or public relay tunnels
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
                .start_tunnel_with_bind(
                    name,
                    bind_ip,
                    tun.local_listen_port,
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
        if let Some(handle) = handles.remove(id) {
            handle.abort();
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
        &self,
        session_id: String,
        tunnel_id: String,
        socket: TcpStream,
        target_handle: String,
        target_port: u16,
        state: Arc<Mutex<NodeState>>,
    ) {
        let (my_handle, _my_node_id, local_addr_opt) = {
            let guard = state.lock().unwrap();
            let addr = guard.transport.as_ref().map(|t| {
                guard
                    .public_addr
                    .as_deref()
                    .and_then(|s| s.trim_start_matches("tcp://").parse::<std::net::SocketAddr>().ok())
                    .map(pirate_transport::PeerAddress::Tcp)
                    .unwrap_or_else(|| pirate_transport::PeerAddress::Tcp(t.local_addr()))
            });
            (guard.handle.clone(), guard.node_id.clone(), addr)
        };

        // Create session channel
        let (session_tx, mut session_rx) = mpsc::channel::<BridgeSessionMsg>(256);
        {
            let mut sessions = self.active_sessions.lock().await;
            sessions.insert(session_id.clone(), session_tx);
        }

        // Increment active_connections
        {
            let mut tunnels = self.active_tunnels.lock().await;
            if let Some(t) = tunnels.iter_mut().find(|t| t.id == tunnel_id) {
                t.active_connections += 1;
                t.status = "Active".to_string();
            }
        }

        // Mark connect_evt in seen_bridge_events to prevent loopback
        {
            let mut seen = self.seen_bridge_events.lock().await;
            seen.insert(format!("connect_{}", session_id));
        }

        // Send BridgeConnect request across P2P mesh with local direct_addr candidate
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
                                if let Some(addr) = direct_addr {
                                    self.session_routes.lock().await.insert(session_id.clone(), addr);
                                }
                            } else {
                                eprintln!("[Bridge] Session {} rejected by @{}: {:?}", session_id, target_handle, error);
                            }
                            break;
                        }
                        Some(BridgeSessionMsg::Close) | None => {
                            break;
                        }
                        Some(BridgeSessionMsg::Data(_)) => {}
                    }
                }
            }
        }

        if !acked {
            // Clean up session and return
            {
                let mut sessions = self.active_sessions.lock().await;
                sessions.remove(&session_id);
            }
            {
                let mut tunnels = self.active_tunnels.lock().await;
                if let Some(t) = tunnels.iter_mut().find(|t| t.id == tunnel_id) {
                    t.active_connections = t.active_connections.saturating_sub(1);
                    if t.active_connections == 0 {
                        t.status = "Listening".to_string();
                    }
                }
            }
            return;
        }

        // Bidirectional bridge loop
        let (mut tcp_read, mut tcp_write) = socket.into_split();

        let state_writer = Arc::clone(&state);
        let s_id_write = session_id.clone();
        let from_h_write = my_handle.clone();
        let to_h_write = target_handle.clone();
        let tunnels_ref = Arc::clone(&self.active_tunnels);
        let tid_write = tunnel_id.clone();

        let routes_ref = Arc::clone(&self.session_routes);
        let s_id_route = session_id.clone();

        // Task A: Read from local client socket -> send BridgeData directly (Unicast) or fallback to relay
        let send_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 16384];
            let mut seq = 0u64;
            loop {
                match tcp_read.read(&mut buf).await {
                    Ok(0) => break, // EOF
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

                        let direct_peer = {
                            let routes = routes_ref.lock().await;
                            routes.get(&s_id_route).cloned()
                        };

                        if let Some(ref peer_addr) = direct_peer {
                            let transport_opt = {
                                let guard = state_writer.lock().unwrap();
                                guard.transport.clone()
                            };
                            if let Some(ref transport) = transport_opt {
                                if transport.send_event(peer_addr, &evt).await.is_err() {
                                    broadcast_event(&state_writer, &evt).await;
                                }
                            } else {
                                broadcast_event(&state_writer, &evt).await;
                            }
                        } else {
                            broadcast_event(&state_writer, &evt).await;
                        }

                        let mut tunnels = tunnels_ref.lock().await;
                        if let Some(t) = tunnels.iter_mut().find(|t| t.id == tid_write) {
                            t.bytes_sent += n as u64;
                        }
                    }
                    Err(_) => break,
                }
            }

            // Send BridgeClose
            let close_evt = TransportEvent::BridgeClose {
                session_id: s_id_write,
                from_handle: from_h_write,
                to_handle: to_h_write,
            };
            broadcast_event(&state_writer, &close_evt).await;
        });

        // Task B: Receive BridgeData from remote peer -> write into local client socket
        let tunnels_recv = Arc::clone(&self.active_tunnels);
        let tid_recv = tunnel_id.clone();

        let recv_task = tokio::spawn(async move {
            while let Some(msg) = session_rx.recv().await {
                match msg {
                    BridgeSessionMsg::Data(data) => {
                        let len = data.len();
                        if tcp_write.write_all(&data).await.is_err() {
                            break;
                        }
                        let mut tunnels = tunnels_recv.lock().await;
                        if let Some(t) = tunnels.iter_mut().find(|t| t.id == tid_recv) {
                            t.bytes_received += len as u64;
                        }
                    }
                    BridgeSessionMsg::Close => break,
                    BridgeSessionMsg::Ack { .. } => {}
                }
            }
        });

        // Wait until either direction closes
        tokio::select! {
            _ = send_task => {},
            _ = recv_task => {},
        }

        // Cleanup session & routes
        {
            let mut sessions = self.active_sessions.lock().await;
            sessions.remove(&session_id);
            self.session_routes.lock().await.remove(&session_id);
        }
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

    /// Process incoming transport events related to bridge forwarding
    pub async fn handle_event(
        self: &Arc<Self>,
        event: TransportEvent,
        state: Arc<Mutex<NodeState>>,
    ) {
        let my_handle = {
            let guard = state.lock().unwrap();
            guard.handle.clone()
        };

        // 1. Loop-prevention deduplication check
        let (dedup_key, target_handle_opt) = match &event {
            TransportEvent::BridgeConnect { session_id, to_handle, .. } => {
                (format!("connect_{}", session_id), Some(to_handle.clone()))
            }
            TransportEvent::BridgeAck { session_id, to_handle, .. } => {
                (format!("ack_{}", session_id), Some(to_handle.clone()))
            }
            TransportEvent::BridgeData {
                session_id,
                from_handle,
                seq,
                to_handle,
                ..
            } => (
                format!("data_{}_{}_{}", session_id, from_handle, seq),
                Some(to_handle.clone()),
            ),
            TransportEvent::BridgeClose { session_id, to_handle, .. } => {
                (format!("close_{}", session_id), Some(to_handle.clone()))
            }
            _ => return,
        };

        {
            let mut seen = self.seen_bridge_events.lock().await;
            if seen.contains(&dedup_key) {
                return;
            }
            if seen.len() > 10_000 {
                seen.clear();
            }
            seen.insert(dedup_key);
        }

        // 2. If this node is NOT the target and not wildcard, relay across mesh to neighbors!
        if let Some(ref target) = target_handle_opt {
            if target != &my_handle && target != "*" {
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
                if let Some(ref addr) = direct_addr {
                    self.session_routes.lock().await.insert(session_id.clone(), addr.clone());
                    // Proactively register peer in DHT and send direct Ping to bootstrap direct socket
                    let (transport_opt, my_addr_opt) = {
                        let mut guard = state.lock().unwrap();
                        guard.dht.add_peer(addr.clone());
                        guard.dht.record_success(addr);
                        let my_addr = guard.transport.as_ref().map(|t| t.local_addr());
                        (guard.transport.clone(), my_addr)
                    };
                    if let (Some(transport), Some(my_addr)) = (transport_opt, my_addr_opt) {
                        let ping = TransportEvent::Ping {
                            listening_addr: pirate_transport::PeerAddress::Tcp(my_addr),
                        };
                        let target_peer = addr.clone();
                        tokio::spawn(async move {
                            let _ = transport.send_event(&target_peer, &ping).await;
                        });
                    }
                }

                // Check exposed services
                let is_allowed = {
                    let services = self.exposed_services.lock().await;
                    services.iter().any(|s| {
                        s.active
                            && s.local_port == target_port
                            && (s.allowed_handles.contains(&"*".to_string())
                                || s.allowed_handles.contains(&from_handle))
                    })
                };

                if !is_allowed {
                    let ack = TransportEvent::BridgeAck {
                        session_id,
                        from_handle: my_handle,
                        to_handle: from_handle,
                        success: false,
                        error: Some("Port not exposed or handle unauthorized".to_string()),
                        direct_addr: None,
                    };
                    broadcast_event(&state, &ack).await;
                    return;
                }

                // Attempt to connect to local target_port
                let target_addr = format!("127.0.0.1:{}", target_port);
                let socket = match TcpStream::connect(&target_addr).await {
                    Ok(s) => s,
                    Err(e) => {
                        let ack = TransportEvent::BridgeAck {
                            session_id,
                            from_handle: my_handle,
                            to_handle: from_handle,
                            success: false,
                            error: Some(format!(
                                "Failed to connect to local service {}: {}",
                                target_addr, e
                            )),
                            direct_addr: None,
                        };
                        broadcast_event(&state, &ack).await;
                        return;
                    }
                };

                // Send successful Ack with our local direct_addr candidate (preferring public_addr if set)
                let local_addr_opt = {
                    let guard = state.lock().unwrap();
                    guard.transport.as_ref().map(|t| {
                        guard
                            .public_addr
                            .as_deref()
                            .and_then(|s| s.trim_start_matches("tcp://").parse::<std::net::SocketAddr>().ok())
                            .map(pirate_transport::PeerAddress::Tcp)
                            .unwrap_or_else(|| pirate_transport::PeerAddress::Tcp(t.local_addr()))
                    })
                };
                let ack = TransportEvent::BridgeAck {
                    session_id: session_id.clone(),
                    from_handle: my_handle.clone(),
                    to_handle: from_handle.clone(),
                    success: true,
                    error: None,
                    direct_addr: local_addr_opt,
                };
                broadcast_event(&state, &ack).await;

                // Register session and spawn bidirectional pipe
                let (session_tx, session_rx) = mpsc::channel::<BridgeSessionMsg>(256);
                {
                    let mut sessions = self.active_sessions.lock().await;
                    sessions.insert(session_id.clone(), session_tx);
                }

                let mgr = Arc::clone(self);
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    mgr.handle_inbound_service_stream(
                        session_id,
                        target_port,
                        socket,
                        from_handle,
                        session_rx,
                        st,
                    )
                    .await;
                });
            }

            TransportEvent::BridgeAck {
                session_id,
                to_handle: _,
                success,
                error,
                direct_addr,
                ..
            } => {
                if let Some(ref addr) = direct_addr {
                    self.session_routes.lock().await.insert(session_id.clone(), addr.clone());
                    let (transport_opt, my_addr_opt) = {
                        let mut guard = state.lock().unwrap();
                        guard.dht.add_peer(addr.clone());
                        guard.dht.record_success(addr);
                        let my_addr = guard.transport.as_ref().map(|t| t.local_addr());
                        (guard.transport.clone(), my_addr)
                    };
                    if let (Some(transport), Some(my_addr)) = (transport_opt, my_addr_opt) {
                        let ping = TransportEvent::Ping {
                            listening_addr: pirate_transport::PeerAddress::Tcp(my_addr),
                        };
                        let target_peer = addr.clone();
                        tokio::spawn(async move {
                            let _ = transport.send_event(&target_peer, &ping).await;
                        });
                    }
                }
                let sessions = self.active_sessions.lock().await;
                if let Some(tx) = sessions.get(&session_id) {
                    let _ = tx.try_send(BridgeSessionMsg::Ack { success, error, direct_addr });
                }
            }

            TransportEvent::BridgeData {
                session_id,
                to_handle,
                data,
                ..
            } => {
                if to_handle != my_handle && to_handle != "*" {
                    return;
                }
                let sessions = self.active_sessions.lock().await;
                if let Some(tx) = sessions.get(&session_id) {
                    let _ = tx.try_send(BridgeSessionMsg::Data(data));
                }
            }

            TransportEvent::BridgeClose {
                session_id,
                to_handle,
                ..
            } => {
                if to_handle != my_handle && to_handle != "*" {
                    return;
                }
                let sessions = self.active_sessions.lock().await;
                if let Some(tx) = sessions.get(&session_id) {
                    let _ = tx.try_send(BridgeSessionMsg::Close);
                }
            }

            _ => {}
        }
    }

    /// Internal handler for inbound connection from a friend to our exposed local port
    async fn handle_inbound_service_stream(
        &self,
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

        let state_writer = Arc::clone(&state);
        let s_id_write = session_id.clone();
        let from_h_write = my_handle.clone();
        let to_h_write = from_handle.clone();
        let exp_ref = Arc::clone(&self.exposed_services);

        let routes_inbound = Arc::clone(&self.session_routes);
        let s_id_in_route = session_id.clone();

        // Task A: Read from local server socket -> send BridgeData directly (Unicast) or fallback to relay
        let send_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 16384];
            let mut seq = 0u64;
            loop {
                match tcp_read.read(&mut buf).await {
                    Ok(0) => break, // EOF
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

                        let direct_peer = {
                            let routes = routes_inbound.lock().await;
                            routes.get(&s_id_in_route).cloned()
                        };

                        if let Some(ref peer_addr) = direct_peer {
                            let transport_opt = {
                                let guard = state_writer.lock().unwrap();
                                guard.transport.clone()
                            };
                            if let Some(ref transport) = transport_opt {
                                if transport.send_event(peer_addr, &evt).await.is_err() {
                                    broadcast_event(&state_writer, &evt).await;
                                }
                            } else {
                                broadcast_event(&state_writer, &evt).await;
                            }
                        } else {
                            broadcast_event(&state_writer, &evt).await;
                        }

                        let mut services = exp_ref.lock().await;
                        if let Some(s) = services.iter_mut().find(|s| s.local_port == target_port) {
                            s.bytes_out += n as u64;
                        }
                    }
                    Err(_) => break,
                }
            }

            let close_evt = TransportEvent::BridgeClose {
                session_id: s_id_write,
                from_handle: from_h_write,
                to_handle: to_h_write,
            };
            broadcast_event(&state_writer, &close_evt).await;
        });

        // Task B: Receive BridgeData from remote peer -> write into local server socket
        let exp_recv = Arc::clone(&self.exposed_services);
        let recv_task = tokio::spawn(async move {
            while let Some(msg) = session_rx.recv().await {
                match msg {
                    BridgeSessionMsg::Data(data) => {
                        let len = data.len();
                        if tcp_write.write_all(&data).await.is_err() {
                            break;
                        }
                        let mut services = exp_recv.lock().await;
                        if let Some(s) = services.iter_mut().find(|s| s.local_port == target_port) {
                            s.bytes_in += len as u64;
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
        let mut sessions = self.active_sessions.lock().await;
        sessions.remove(&session_id);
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
        let srv = mgr.expose_service("LAN Doom".to_string(), 7777, vec!["*".to_string()]).await;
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
        let srv = mgr.expose_service("Terraria Server".to_string(), 7777, vec!["alice".to_string()]).await;
        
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
        // 1. Start local TCP echo server on an ephemeral port
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = echo_listener.accept().await {
                let mut buf = vec![0u8; 1024];
                while let Ok(n) = socket.read(&mut buf).await {
                    if n == 0 { break; }
                    let _ = socket.write_all(&buf[..n]).await;
                }
            }
        });

        // 2. Setup NodeState for Host
        let vault = SqliteVault::new(pirate_storage::VaultConfig {
            max_capacity_bytes: 1024 * 1024,
            db_path: ":memory:".to_string(),
        }).unwrap();
        let identity = pirate_identity::SecureIdentity::generate().unwrap();
        let node_id = pirate_block::to_hex(&identity.signing_key.verifying_key().to_bytes());
        let state = Arc::new(Mutex::new(NodeState::new(
            vault,
            node_id,
            identity,
            "host_bob".to_string(),
        )));

        let mgr = Arc::new(BridgeManager::new());
        mgr.expose_service("Echo Service".to_string(), echo_port, vec!["client_alice".to_string()]).await;

        // 3. Simulate BridgeConnect event from alice
        let session_id = "test_sess_001".to_string();
        let connect_evt = TransportEvent::BridgeConnect {
            session_id: session_id.clone(),
            from_handle: "client_alice".to_string(),
            to_handle: "host_bob".to_string(),
            target_port: echo_port,
            direct_addr: None,
        };

        mgr.handle_event(connect_evt, Arc::clone(&state)).await;

        // Wait briefly for connection and session registration
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

        {
            let sessions = mgr.active_sessions.lock().await;
            assert!(sessions.contains_key(&session_id), "Active session must be registered for inbound connection");
        }

        // 4. Simulate BridgeData event from alice
        let data_evt = TransportEvent::BridgeData {
            session_id: session_id.clone(),
            from_handle: "client_alice".to_string(),
            to_handle: "host_bob".to_string(),
            seq: 0,
            data: b"PING_GAME_PACKET".to_vec(),
        };

        mgr.handle_event(data_evt, Arc::clone(&state)).await;

        // Wait briefly for echo processing
        tokio::time::sleep(tokio::time::Duration::from_millis(150)).await;

        let services = mgr.exposed_services.lock().await;
        let s = services.iter().find(|s| s.local_port == echo_port).unwrap();
        assert!(s.bytes_in > 0, "Inbound bytes must be accounted for");
        assert!(s.bytes_out > 0, "Outbound echoed bytes must be accounted for");
    }

    #[tokio::test]
    async fn test_bridge_mesh_multi_hop_relay() {
        // Setup Intermediate Node S
        let vault_s = SqliteVault::new(pirate_storage::VaultConfig {
            max_capacity_bytes: 1024 * 1024,
            db_path: ":memory:".to_string(),
        }).unwrap();
        let identity_s = pirate_identity::SecureIdentity::generate().unwrap();
        let node_id_s = pirate_block::to_hex(&identity_s.signing_key.verifying_key().to_bytes());
        let state_s = Arc::new(Mutex::new(NodeState::new(
            vault_s,
            node_id_s,
            identity_s,
            "node_s".to_string(),
        )));
        let mgr_s = Arc::new(BridgeManager::new());

        // Connect event destined for bob, received by node_s
        let session_id = "multi_hop_001".to_string();
        let connect_evt = TransportEvent::BridgeConnect {
            session_id: session_id.clone(),
            from_handle: "client_alice".to_string(),
            to_handle: "host_bob".to_string(),
            target_port: 8080,
            direct_addr: None,
        };

        // Node S should record seen and relay without panicking or accepting as target
        mgr_s.handle_event(connect_evt, Arc::clone(&state_s)).await;

        let seen = mgr_s.seen_bridge_events.lock().await;
        assert!(seen.contains(&format!("connect_{}", session_id)), "Relay node must record seen event");

        let sessions = mgr_s.active_sessions.lock().await;
        assert!(!sessions.contains_key(&session_id), "Relay node must NOT register session locally");
    }

    #[tokio::test]
    async fn test_bridge_bootstrap_from_config() {
        let vault = SqliteVault::new(pirate_storage::VaultConfig {
            max_capacity_bytes: 1024 * 1024,
            db_path: ":memory:".to_string(),
        }).unwrap();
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
            services: vec![
                crate::config::BridgeServiceConfig {
                    name: "Dedicated Game Server".to_string(),
                    local_port: srv_port,
                    allowed_handles: vec!["@bob".to_string(), "charlie".to_string()],
                }
            ],
            tunnels: vec![
                crate::config::BridgeTunnelConfig {
                    name: "Relay Tunnel".to_string(),
                    bind_address: "127.0.0.1".to_string(),
                    local_listen_port: tun_port,
                    target_handle: "@bob".to_string(),
                    target_port: Some(srv_port),
                }
            ],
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

        // Clean up tunnel
        assert!(mgr.stop_tunnel(&tunnels[0].id).await);
    }


}
