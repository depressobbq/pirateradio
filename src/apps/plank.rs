use crate::node_state::NodeState;
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Json},
    routing::{get, post},
    Router,
};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};

#[derive(Debug, Deserialize, Serialize)]
pub struct ExposeServiceRequest {
    pub name: String,
    pub local_port: u16,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub allowed_handles: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct UnexposeServiceRequest {
    pub id: String,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct StartTunnelRequest {
    pub name: String,
    #[serde(default)]
    pub bind_address: Option<String>,
    pub local_listen_port: u16,
    #[serde(default)]
    pub protocol: Option<String>,
    pub target_handle: String,
    pub target_port: u16,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct StopTunnelRequest {
    pub id: String,
}

pub fn router() -> Router<Arc<Mutex<NodeState>>> {
    Router::new()
        .route("/api/bridge/status", get(api_bridge_status_handler))
        .route("/api/bridge/probe", post(api_bridge_probe_handler))
        .route("/api/bridge/expose", post(api_bridge_expose_handler))
        .route("/api/bridge/unexpose", post(api_bridge_unexpose_handler))
        .route("/api/bridge/tunnel/start", post(api_bridge_tunnel_start_handler))
        .route("/api/bridge/tunnel/stop", post(api_bridge_tunnel_stop_handler))
        .route("/api/bridge/auto-link", post(api_bridge_auto_link_handler))
}

pub async fn api_bridge_probe_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
) -> impl IntoResponse {
    let bridge = {
        let guard = state.lock().unwrap();
        Arc::clone(&guard.bridge)
    };
    let routes = bridge.probe_peer_routes(&state).await;
    let fastest = routes.first().cloned();
    Json(serde_json::json!({
        "success": true,
        "count": routes.len(),
        "fastest": fastest,
        "routes": routes,
    }))
    .into_response()
}

pub async fn api_bridge_status_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
) -> impl IntoResponse {
    let bridge = {
        let guard = state.lock().unwrap();
        Arc::clone(&guard.bridge)
    };
    let stats = bridge.get_stats().await;
    Json(stats).into_response()
}

pub async fn api_bridge_expose_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(req): Json<ExposeServiceRequest>,
) -> impl IntoResponse {
    let bridge = {
        let guard = state.lock().unwrap();
        Arc::clone(&guard.bridge)
    };
    let proto = req.protocol.as_deref().unwrap_or("both");
    let srv = bridge
        .expose_service_with_protocol(req.name, req.local_port, proto, req.allowed_handles)
        .await;
    (StatusCode::CREATED, Json(srv)).into_response()
}

pub async fn api_bridge_unexpose_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(req): Json<UnexposeServiceRequest>,
) -> impl IntoResponse {
    let bridge = {
        let guard = state.lock().unwrap();
        Arc::clone(&guard.bridge)
    };
    let ok = bridge.unexpose_service(&req.id).await;
    Json(serde_json::json!({ "success": ok })).into_response()
}

pub async fn api_bridge_tunnel_start_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(req): Json<StartTunnelRequest>,
) -> impl IntoResponse {
    let bridge = {
        let guard = state.lock().unwrap();
        Arc::clone(&guard.bridge)
    };
    let bind_ip = req.bind_address.as_deref().unwrap_or("127.0.0.1");
    let proto = req.protocol.as_deref().unwrap_or("both");
    match bridge
        .start_tunnel_with_options(
            req.name,
            bind_ip,
            req.local_listen_port,
            proto,
            req.target_handle,
            req.target_port,
            Arc::clone(&state),
        )
        .await
    {
        Ok(tun) => (StatusCode::CREATED, Json(tun)).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))).into_response(),
    }
}

pub async fn api_bridge_tunnel_stop_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(req): Json<StopTunnelRequest>,
) -> impl IntoResponse {
    let bridge = {
        let guard = state.lock().unwrap();
        Arc::clone(&guard.bridge)
    };
    let ok = bridge.stop_tunnel(&req.id).await;
    Json(serde_json::json!({ "success": ok })).into_response()
}

#[derive(Debug, Clone, Deserialize)]
pub struct AutoLinkRequest {
    pub target_handle: String,
    pub target_port: Option<u16>,
    #[serde(default)]
    pub protocol: Option<String>,
    pub name: Option<String>,
}

pub async fn api_bridge_auto_link_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(req): Json<AutoLinkRequest>,
) -> impl IntoResponse {
    let bridge = {
        let guard = state.lock().unwrap();
        Arc::clone(&guard.bridge)
    };
    let target_port = req.target_port.unwrap_or(25565);
    let proto = crate::bridge::normalize_protocol(req.protocol.as_deref().unwrap_or("both"));
    let target_handle = req.target_handle.trim().trim_start_matches('@').to_string();
    if target_handle.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Target handle cannot be empty" })),
        )
            .into_response();
    }

    // Check if an existing active tunnel forwards to this target_handle, target_port, and compatible protocol
    let tunnels = bridge.list_tunnels().await;
    if let Some(existing) = tunnels.iter().find(|t| {
        let proto_covers = t.protocol == "both" || t.protocol == proto;
        t.target_handle.trim_start_matches('@').eq_ignore_ascii_case(&target_handle)
            && t.target_port == target_port
            && proto_covers
            && t.status != "Stopped"
    }) {
        return (
            StatusCode::OK,
            Json(serde_json::json!({
                "success": true,
                "already_existed": true,
                "tunnel": existing,
                "message": format!(
                    "Reusing active LAN tunnel ({}) on {}:{}",
                    existing.protocol.to_uppercase(),
                    existing.bind_address,
                    existing.local_listen_port
                ),
            })),
        )
            .into_response();
    }

    // Attempt to bind target_port or find the next open local port for the requested protocol(s)
    let want_tcp = crate::bridge::protocol_allows_tcp(&proto);
    let want_udp = crate::bridge::protocol_allows_udp(&proto);
    let port_free = |p: u16| -> bool {
        let tcp_ok = !want_tcp || std::net::TcpListener::bind(("127.0.0.1", p)).is_ok();
        let udp_ok = !want_udp || std::net::UdpSocket::bind(("127.0.0.1", p)).is_ok();
        tcp_ok && udp_ok
    };
    let mut local_port = target_port;
    let mut found = false;
    for p in target_port..(target_port.saturating_add(100)) {
        if port_free(p) {
            local_port = p;
            found = true;
            break;
        }
    }
    if !found {
        if want_tcp {
            if let Ok(l) = std::net::TcpListener::bind(("127.0.0.1", 0)) {
                if let Ok(addr) = l.local_addr() {
                    local_port = addr.port();
                }
            }
        } else if let Ok(u) = std::net::UdpSocket::bind(("127.0.0.1", 0)) {
            if let Ok(addr) = u.local_addr() {
                local_port = addr.port();
            }
        }
    }

    let name = req
        .name
        .unwrap_or_else(|| format!("LAN Link -> @{}", target_handle));
    match bridge
        .start_tunnel_with_options(
            name,
            "127.0.0.1",
            local_port,
            &proto,
            target_handle.clone(),
            target_port,
            Arc::clone(&state),
        )
        .await
    {
        Ok(tun) => (
            StatusCode::CREATED,
            Json(serde_json::json!({
                "success": true,
                "already_existed": false,
                "tunnel": tun,
                "message": format!(
                    "LAN tunnel ({}) established on {}:{} forwarding to @{}:{}",
                    tun.protocol.to_uppercase(),
                    tun.bind_address,
                    tun.local_listen_port,
                    target_handle,
                    target_port
                ),
            })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e })),
        )
            .into_response(),
    }
}

// ========================================================================= //
// TORTUGA SOVEREIGN TOWN SQUARE & PUBLIC BROADCAST HANDLERS                 //

#[cfg(test)]
mod tests {
    use super::*;
    use pirate_block::to_hex;

    #[tokio::test]
    async fn test_bridge_api_expose_unexpose_and_status() {
        let vault = pirate_storage::SqliteVault::new(pirate_storage::VaultConfig {
            max_capacity_bytes: 1024 * 1024,
            db_path: ":memory:".to_string(),
        }).unwrap();
        let identity = pirate_identity::SecureIdentity::generate().unwrap();
        let node_id = to_hex(&identity.signing_key.verifying_key().to_bytes());
        let state = Arc::new(Mutex::new(NodeState::new(
            vault,
            node_id,
            identity,
            "gamer_jack".to_string(),
        )));

        // 1. Expose a local service
        let exp_req = ExposeServiceRequest {
            name: "Minecraft LAN World".to_string(),
            local_port: 25565,
            protocol: Some("both".to_string()),
            allowed_handles: vec!["alice".to_string(), "bob".to_string()],
        };
        let exp_resp = api_bridge_expose_handler(State(Arc::clone(&state)), Json(exp_req)).await.into_response();
        assert_eq!(exp_resp.status(), StatusCode::CREATED);

        // 2. Query status
        let stat_resp = api_bridge_status_handler(State(Arc::clone(&state))).await.into_response();
        assert_eq!(stat_resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(stat_resp.into_body(), usize::MAX).await.unwrap();
        let stats: crate::bridge::BridgeStats = serde_json::from_slice(&body).unwrap();
        assert_eq!(stats.exposed_services.len(), 1);
        assert_eq!(stats.exposed_services[0].name, "Minecraft LAN World");
        assert_eq!(stats.exposed_services[0].local_port, 25565);
        assert_eq!(stats.exposed_services[0].allowed_handles, vec!["alice", "bob"]);

        let srv_id = stats.exposed_services[0].id.clone();

        // 3. Unexpose service
        let unexp_req = UnexposeServiceRequest { id: srv_id };
        let unexp_resp = api_bridge_unexpose_handler(State(Arc::clone(&state)), Json(unexp_req)).await.into_response();
        assert_eq!(unexp_resp.status(), StatusCode::OK);

        // Verify it is removed
        let stat_resp2 = api_bridge_status_handler(State(Arc::clone(&state))).await.into_response();
        let body2 = axum::body::to_bytes(stat_resp2.into_body(), usize::MAX).await.unwrap();
        let stats2: crate::bridge::BridgeStats = serde_json::from_slice(&body2).unwrap();
        assert_eq!(stats2.exposed_services.len(), 0);
    }

    #[tokio::test]
    async fn test_bridge_tunnel_start_and_stop() {
        let vault = pirate_storage::SqliteVault::new(pirate_storage::VaultConfig {
            max_capacity_bytes: 1024 * 1024,
            db_path: ":memory:".to_string(),
        }).unwrap();
        let identity = pirate_identity::SecureIdentity::generate().unwrap();
        let node_id = to_hex(&identity.signing_key.verifying_key().to_bytes());
        let state = Arc::new(Mutex::new(NodeState::new(
            vault,
            node_id,
            identity,
            "client_node".to_string(),
        )));

        let port = crate::net::find_available_port(27500).await;

        let tun_req = StartTunnelRequest {
            name: "Bob Doom LAN".to_string(),
            bind_address: Some("127.0.0.1".to_string()),
            local_listen_port: port,
            protocol: Some("both".to_string()),
            target_handle: "bob".to_string(),
            target_port: 7777,
        };

        let start_resp = api_bridge_tunnel_start_handler(State(Arc::clone(&state)), Json(tun_req)).await.into_response();
        assert_eq!(start_resp.status(), StatusCode::CREATED);
        let body = axum::body::to_bytes(start_resp.into_body(), usize::MAX).await.unwrap();
        let tun: crate::bridge::ActiveTunnel = serde_json::from_slice(&body).unwrap();
        assert_eq!(tun.name, "Bob Doom LAN");
        assert_eq!(tun.status, "Listening");
        assert_eq!(tun.local_listen_port, port);

        // Stop tunnel
        let stop_req = StopTunnelRequest { id: tun.id };
        let stop_resp = api_bridge_tunnel_stop_handler(State(Arc::clone(&state)), Json(stop_req)).await.into_response();
        assert_eq!(stop_resp.status(), StatusCode::OK);

        let stat_resp = api_bridge_status_handler(State(Arc::clone(&state))).await.into_response();
        let stat_body = axum::body::to_bytes(stat_resp.into_body(), usize::MAX).await.unwrap();
        let stats: crate::bridge::BridgeStats = serde_json::from_slice(&stat_body).unwrap();
        assert_eq!(stats.active_tunnels[0].status, "Stopped");
    }


    #[tokio::test]
    async fn test_bridge_auto_link_lifecycle() {
        let vault = pirate_storage::SqliteVault::new(pirate_storage::VaultConfig {
            max_capacity_bytes: 1024 * 1024,
            db_path: ":memory:".to_string(),
        }).unwrap();
        let identity = pirate_identity::SecureIdentity::generate().unwrap();
        let node_id = to_hex(&identity.signing_key.verifying_key().to_bytes());
        let state = Arc::new(Mutex::new(NodeState::new(
            vault,
            node_id,
            identity,
            "gamer_user".to_string(),
        )));

        let port = crate::net::find_available_port(28500).await;
        let req = AutoLinkRequest {
            target_handle: "bob_craft".to_string(),
            target_port: Some(port),
            protocol: Some("both".to_string()),
            name: Some("Auto MC Tunnel".to_string()),
        };

        // First creation
        let resp = api_bridge_auto_link_handler(State(Arc::clone(&state)), Json(req.clone())).await.into_response();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let val: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(val["success"], true);
        assert_eq!(val["already_existed"], false);
        assert_eq!(val["tunnel"]["target_handle"], "bob_craft");

        // Second call should detect existing tunnel and reuse
        let resp2 = api_bridge_auto_link_handler(State(Arc::clone(&state)), Json(req)).await.into_response();
        assert_eq!(resp2.status(), StatusCode::OK);
        let body2 = axum::body::to_bytes(resp2.into_body(), usize::MAX).await.unwrap();
        let val2: serde_json::Value = serde_json::from_slice(&body2).unwrap();
        assert_eq!(val2["success"], true);
        assert_eq!(val2["already_existed"], true);
    }


}
