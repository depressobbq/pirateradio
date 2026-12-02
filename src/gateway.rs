//! Pure P2P HTTP Gateway (`src/gateway.rs`)
//!
//! Responsible solely for core gateway concerns:
//! - Content-addressed BLAKE3 blob delivery (`/blob/:cid`) with HTTP Range streaming
//! - PNS static site & multi-file Merkle directory serving (`/*path`)
//! - PNS domain registry portal (`/portal`) and offline SQLite FTS5 search (`/search`)
//! - Node peering & network discovery APIs (`/api/network/*`)
//! - Sovereign user profile & shared media/font vault uploads (`/api/profile*`, `/api/upload/*`)
//! - Mounting compiled-in peer-hosted apps from `crate::apps::router()`

use crate::net::{broadcast_event, fetch_site_block_on_demand};
use crate::node_state::NodeState;
use axum::{
    extract::{Multipart, Path, Query, Request, State},
    http::{header, HeaderMap, Method, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Json, Redirect, Response},
    routing::{get, post},
    Router,
};
use pirate_block::{parse_hex_32, to_hex, DirectoryManifest};
use pirate_storage::BlockStore;
use pirate_transport::TransportEvent;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

// ========================================================================= //
// GATEWAY REQUEST / QUERY STRUCTURES                                        //
// ========================================================================= //

#[derive(Debug, Deserialize)]
pub struct SearchQuery {
    pub q: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct UpdateProfileRequest {
    pub handle: Option<String>,
    pub avatar: Option<String>,
    pub bio: Option<String>,
    pub custom_status: Option<String>,
    pub custom_font: Option<String>,
    pub custom_font_cid: Option<String>,
    pub name_animation: Option<String>,
    pub badge_style: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub struct ProfileQuery {
    pub pubkey: Option<String>,
    pub handle: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct CreateDomainRequest {
    pub domain_name: String,
    pub title: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ConnectPeerRequest {
    pub address: String,
}

#[derive(Debug, Deserialize)]
pub struct AuthSignInRequest {
    pub handle: String,
    pub mnemonic: String,
    pub passphrase: Option<String>,
    pub bio: Option<String>,
    pub avatar: Option<String>,
    pub join_peer: Option<String>,
    pub remember_on_device: Option<bool>,
}

#[derive(Debug, Deserialize, Default)]
pub struct AuthUnlockRequest {
    pub passphrase: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub struct AuthSignOutRequest {
    pub forget_key: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct DevicePairRequestBody {
    pub target_handle: String,
    pub device_name: String,
    pub peer_addr: Option<String>,
    pub remember_on_device: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct DevicePairApproveBody {
    pub device_pubkey: Option<String>,
    pub device_name: Option<String>,
    pub pairing_token: Option<String>,
    pub duration: Option<String>,
    pub expires_in_secs: Option<u64>,
}

#[derive(Debug, Deserialize)]
pub struct DeviceActivateCertBody {
    pub cert_token: String,
}

#[derive(Debug, Deserialize)]
pub struct DeviceRevokeBody {
    pub device_pubkey: String,
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct DeviceVerifyBody {
    pub claimed_root_pubkey: String,
    pub signer_pubkey: String,
    pub message: String,
    pub signature_hex: String,
}

#[derive(Debug, Deserialize)]
pub struct DeviceSignChallengeBody {
    pub message: String,
}

#[derive(Debug, Deserialize)]
pub struct StoragePinBody {
    pub cid: String,
    pub pinned: bool,
}

#[derive(Debug, Deserialize)]
pub struct StorageQuotaBody {
    pub max_cache_mb: u64,
}

#[derive(Debug, Deserialize)]
pub struct AttachTransportBody {
    pub kind: String,
    pub target: String,
    pub dial_number: Option<String>,
    pub auto_answer: Option<bool>,
    pub mtu: Option<usize>,
    pub bandwidth: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AcousticEncodeBody {
    pub text: String,
    pub channel: Option<String>,
    pub baud: Option<u32>,
}

#[derive(Debug, Deserialize)]
pub struct DetachTransportBody {
    pub id: String,
}

#[derive(Debug, Deserialize)]
pub struct AcousticActivateBody {
    pub baud: Option<u32>,
    pub route: Option<String>,
    pub target: Option<String>,
    pub passphrase: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AcousticTestBurstBody {
    pub text: Option<String>,
    pub baud: Option<u32>,
    pub route: Option<String>,
    pub target: Option<String>,
    pub loopback: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct BluetoothEngageBody {
    pub address: Option<String>,
    pub name: Option<String>,
    pub serial_port: Option<String>,
    pub channel: Option<u8>,
    pub mtu: Option<usize>,
}

// ========================================================================= //
// SHARED GATEWAY UTILITIES                                                  //
// ========================================================================= //

fn encode_base64_standard(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(c),
        }
    }
    out
}

pub fn sanitize_fts_query(query: &str) -> String {
    let clean: String = query
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c.is_whitespace() {
                c
            } else {
                ' '
            }
        })
        .collect();
    let words: Vec<&str> = clean.split_whitespace().collect();
    if words.is_empty() {
        return String::new();
    }
    words
        .iter()
        .map(|w| format!("\"{}\"", w))
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn detect_mime(data: &[u8]) -> &'static str {
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        "image/png"
    } else if data.starts_with(b"\xff\xd8\xff") {
        "image/jpeg"
    } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        "image/gif"
    } else if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        "image/webp"
    } else if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WAVE" {
        "audio/wav"
    } else if data.starts_with(b"fLaC") {
        "audio/flac"
    } else if data.starts_with(b"wOFF") {
        "font/woff"
    } else if data.starts_with(b"wOF2") {
        "font/woff2"
    } else if data.starts_with(b"\x00\x01\x00\x00") {
        "font/ttf"
    } else if data.starts_with(b"OTTO") {
        "font/otf"
    } else if data.starts_with(b"<svg")
        || (data.starts_with(b"<?xml") && data.windows(4).any(|w| w == b"<svg"))
    {
        "image/svg+xml"
    } else if data.len() >= 12 && &data[4..8] == b"ftyp" {
        let brand = &data[8..12];
        if brand == b"avif" || brand == b"avis" {
            "image/avif"
        } else if brand == b"M4A " || brand == b"M4B " {
            "audio/mp4"
        } else {
            "video/mp4"
        }
    } else if data.len() >= 8 && &data[4..8] == b"moov" {
        "video/mp4"
    } else if data.starts_with(b"\x1a\x45\xdf\xa3") {
        "video/webm"
    } else if data.starts_with(b"ID3")
        || data.starts_with(b"\xff\xfb")
        || data.starts_with(b"\xff\xfa")
        || data.starts_with(b"\xff\xf3")
        || data.starts_with(b"\xff\xf2")
    {
        "audio/mpeg"
    } else if data.starts_with(b"\xff\xf1") || data.starts_with(b"\xff\xf9") {
        "audio/aac"
    } else if data.starts_with(b"OggS") {
        "audio/ogg"
    } else if data.starts_with(b"%PDF-") {
        "application/pdf"
    } else if data.starts_with(b"NES\x1a") {
        "application/octet-stream"
    } else if data.starts_with(b"PK\x03\x04") {
        "application/zip"
    } else {
        "application/octet-stream"
    }
}

/// Parses a single HTTP `Range: bytes=start-end` header against `total_len`.
#[cfg(test)]
fn parse_byte_range(range_header: &str, total_len: usize) -> Option<(usize, usize)> {
    crate::net::parse_http_byte_range(range_header, total_len)
}

// ========================================================================= //
// GATEWAY ROUTER ASSEMBLY                                                   //
// ========================================================================= //

pub fn build_router(state: Arc<Mutex<NodeState>>) -> Router {
    Router::new()
        // Core Gateway Portal, Search, Blobs & PNS Hosting
        .route("/ui/theme.css", get(ui_theme_css_handler))
        .route("/ui/shell.js", get(ui_shell_js_handler))
        .route("/api/theme", get(api_theme_get_handler).post(api_theme_set_handler))
        .route("/portal", get(portal_home_handler))
        .route("/storage", get(storage_ui_handler))
        .route("/search", get(search_handler))
        .route("/api/search/global", get(api_global_search_handler))
        .route("/api/notifications", get(api_notifications_handler))
        .route("/api/storage/stats", get(api_storage_stats_handler))
        .route("/api/storage/pin", post(api_storage_pin_handler))
        .route("/api/storage/prune", post(api_storage_prune_handler))
        .route("/api/storage/quota", post(api_storage_quota_handler))
        .route("/api/storage/sneakernet/export", post(api_storage_sneakernet_export_handler))
        .route("/api/storage/sneakernet/import", post(api_storage_sneakernet_import_handler))
        .route("/blob/:cid", get(blob_handler))
        // Domains & Network Peering APIs
        .route("/api/node/telemetry", get(api_node_telemetry_handler))
        .route("/api/node/shutdown", post(api_node_shutdown_handler))
        .route("/api/domains", get(api_domains_handler))
        .route("/api/domains/create", post(api_domain_create_handler))
        .route("/api/network/peers", get(api_network_peers_handler))
        .route("/api/network/connect", post(api_network_connect_handler))
        .route("/api/network/invite", get(api_network_invite_handler))
        .route("/api/network/public-nodes", get(api_network_public_nodes_handler))
        .route("/api/network/announce-public", post(api_network_announce_public_handler))
        // Transport-Agnostic Link Manager, Bluetooth Discovery & Bell 202 Acoustic Voice-Modem APIs
        .route("/api/transports", get(api_transports_list_handler))
        .route("/api/transports/attach", post(api_transports_attach_handler))
        .route("/api/transports/detach", post(api_transports_detach_handler))
        .route("/api/transports/audio/sinks", get(api_transports_audio_sinks_handler))
        .route("/api/transports/acoustic/activate", post(api_transports_acoustic_activate_handler))
        .route("/api/transports/acoustic/deactivate", post(api_transports_acoustic_deactivate_handler))
        .route("/api/transports/acoustic/test-burst", post(api_transports_acoustic_test_burst_handler))
        .route("/api/transports/acoustic/tx-poll", get(api_transports_acoustic_tx_poll_handler))
        .route("/api/transports/acoustic/encode", post(api_transports_acoustic_encode_handler))
        .route("/api/transports/acoustic/decode", post(api_transports_acoustic_decode_handler))
        .route("/api/transports/bluetooth/scan", get(api_transports_bluetooth_scan_handler))
        .route("/api/transports/bluetooth/engage", post(api_transports_bluetooth_engage_handler))
        // Sovereign Identity Onboarding, Sign-In & Sign-Out APIs
        .route("/api/auth/status", get(api_auth_status_handler))
        .route("/api/auth/generate-mnemonic", post(api_auth_generate_mnemonic_handler))
        .route("/api/auth/signin", post(api_auth_signin_handler))
        .route("/api/auth/unlock", post(api_auth_unlock_handler))
        .route("/api/auth/signout", post(api_auth_signout_handler))
        .route("/api/auth/recovery-phrase", get(api_auth_recovery_phrase_handler))
        // Zero-Trust Multi-Device Delegation, Pairing, Revocation & Remote Verification APIs
        .route("/api/devices", get(api_devices_list_handler))
        .route("/api/devices/identity/:pubkey", get(api_devices_identity_handler))
        .route("/api/devices/pair/request", post(api_devices_pair_request_handler))
        .route("/api/devices/pair/poll", get(api_devices_pair_poll_handler))
        .route("/api/devices/pair/approve", post(api_devices_pair_approve_handler))
        .route("/api/devices/pair/activate", post(api_devices_pair_activate_handler))
        .route("/api/devices/revoke", post(api_devices_revoke_handler))
        .route("/api/devices/verify", post(api_devices_verify_handler))
        .route("/api/devices/sign-challenge", post(api_devices_sign_challenge_handler))
        // Sovereign Identity Profile & Shared Vault Upload Primitives
        .route("/api/profile", get(api_profile_get_handler))
        .route("/api/profile/update", post(api_profile_update_handler))
        .route("/api/upload/image", post(api_upload_image_handler))
        .route("/api/upload/font", post(api_upload_font_handler))
        // Compiled-in Peer-Hosted System Applications
        .merge(crate::apps::router())
        // Catch-all PNS static site resolution
        .route("/*path", get(pns_resource_handler))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            gateway_security_middleware,
        ))
        .layer(axum::extract::DefaultBodyLimit::max(500 * 1024 * 1024))
        .with_state(state)
}

fn is_loopback_host(host_header: &str) -> bool {
    let h = host_header.trim().to_lowercase();
    if h.starts_with('[') {
        // IPv6 literal like [::1]:8080 or [::1]
        return h == "[::1]" || h.starts_with("[::1]:");
    }
    let host_only = h.split(':').next().unwrap_or("");
    matches!(host_only, "127.0.0.1" | "localhost" | "::1")
}

fn is_loopback_origin(origin_header: &str) -> bool {
    let o = origin_header.trim().to_lowercase();
    let rest = o
        .strip_prefix("http://")
        .or_else(|| o.strip_prefix("https://"));
    let Some(host_part) = rest else {
        return false;
    };
    let host_only = host_part.split('/').next().unwrap_or("");
    is_loopback_host(host_only)
}

fn is_allowed_while_signed_out(path: &str) -> bool {
    path == "/"
        || path == "/spaces"
        || path.starts_with("/ui/")
        || path == "/api/theme"
        || path.starts_with("/api/auth/")
        || path == "/api/devices/pair/request"
        || path == "/api/devices/pair/poll"
        || path == "/api/devices/pair/activate"
        || path == "/api/devices/verify"
        || path.starts_with("/api/devices/identity/")
        || path == "/api/network/peers"
        || path == "/api/network/connect"
        || path == "/api/network/public-nodes"
        || path == "/api/node/telemetry"
        || path == "/api/node/shutdown"
        || path.starts_with("/api/transports")
}

fn is_private_endpoint(path: &str) -> bool {
    path == "/api/auth/recovery-phrase"
        || path.starts_with("/api/dm")
        || path.starts_with("/api/friends")
        || path == "/api/devices"
        || path.starts_with("/api/devices/pair/")
        || path == "/api/devices/revoke"
        || path == "/api/devices/sign-challenge"
        || path.starts_with("/api/bridge")
        || path == "/api/curation/prefs"
        || path.starts_with("/api/notifications")
        || path.starts_with("/api/inbox")
        || path == "/inbox"
        || path == "/apps/inbox"
        || path == "/api/node/shutdown"
}

pub async fn gateway_security_middleware(
    State(state): State<Arc<Mutex<NodeState>>>,
    req: Request,
    next: Next,
) -> Response {
    let (anonymous_mode, public_gateway, signed_in) = {
        let guard = state.lock().unwrap();
        (guard.anonymous_mode, guard.public_gateway, guard.signed_in)
    };

    // Defense-in-depth: never allow public_gateway unless anonymous_mode is also active
    if public_gateway && !anonymous_mode {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "Public web gateway mode is only permitted on anonymous nodes.",
            })),
        )
            .into_response();
    }

    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let headers = req.headers();

    if anonymous_mode {
        // Local anonymous relays still restrict HTTP to loopback; --public-gateway accepts any Host
        if !public_gateway {
            if let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
                if !is_loopback_host(host) {
                    return (
                        StatusCode::FORBIDDEN,
                        Json(serde_json::json!({
                            "error": "Non-local HTTP access requires --anonymous --public-gateway.",
                        })),
                    )
                        .into_response();
                }
            }
        }

        // Anonymous nodes are strictly read-only on HTTP (no publishing, auth, DMs, or private state)
        if !matches!(method, Method::GET | Method::HEAD | Method::OPTIONS) {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "error": "Anonymous relay / public gateway is strictly read-only. Run your own Pirate Radio node to sign in or publish.",
                })),
            )
                .into_response();
        }
        if is_private_endpoint(&path) || (public_gateway && path.starts_with("/api/storage")) {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "error": "Private identity endpoints are disabled on anonymous gateways.",
                })),
            )
                .into_response();
        }
        if public_gateway && (path == "/" || path == "/spaces") {
            return Redirect::temporary("/portal").into_response();
        }

        let mut resp = next.run(req).await;
        let mode_val = if public_gateway {
            "anonymous-public-readonly"
        } else {
            "anonymous-relay"
        };
        resp.headers_mut().insert(
            header::HeaderName::from_static("x-pirate-gateway-mode"),
            header::HeaderValue::from_static(mode_val),
        );
        return resp;
    }

    // Personal Sovereign Node Security:
    // 1. Defeat DNS rebinding by requiring loopback Host when present
    if let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
        if !is_loopback_host(host) {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "error": "Rejected non-local Host header. Use --anonymous --public-gateway to expose a read-only public web portal.",
                })),
            )
                .into_response();
        }
    }

    // 2. Defeat cross-site CSRF on state-changing requests & sensitive GET endpoints
    let is_mutating = !matches!(method, Method::GET | Method::HEAD | Method::OPTIONS);
    if is_mutating || is_private_endpoint(&path) {
        if let Some(sfs) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
            if sfs.eq_ignore_ascii_case("cross-site") {
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({
                        "error": "Rejected cross-site request to local sovereign node.",
                    })),
                )
                    .into_response();
            }
        }
        if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
            if !origin.eq_ignore_ascii_case("null") && !is_loopback_origin(origin) {
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({
                        "error": "Rejected cross-origin request to local sovereign node.",
                    })),
                )
                    .into_response();
            }
        }
    }

    // 3. Enforce Signed-In Auth Guard across sub-apps & APIs
    if !signed_in && !is_allowed_while_signed_out(&path) {
        if path.starts_with("/api/") || is_mutating {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({
                    "error": "Sign in or complete onboarding in Swarm Spaces first.",
                })),
            )
                .into_response();
        }
        return Redirect::to("/").into_response();
    }

    next.run(req).await
}

// ========================================================================= //
// SHARED VAULT MEDIA & FONT UPLOAD HANDLERS                                 //
// ========================================================================= //

pub async fn api_upload_image_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    mut multipart: Multipart,
) -> Response {
    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or_default().to_string();
        if matches!(
            name.as_str(),
            "file" | "image" | "icon" | "banner" | "avatar" | "background" | "poster" | "thumbnail"
        ) {
            let filename = field.file_name().unwrap_or("image.png").to_string();
            if let Ok(bytes) = field.bytes().await {
                if bytes.is_empty() {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({ "error": "Uploaded image file is empty" })),
                    )
                        .into_response();
                }

                let mime = detect_mime(&bytes);
                if !mime.starts_with("image/") {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({
                            "error": format!("Rejected non-image file '{}'. Only valid PNG, JPEG, GIF, WEBP, or SVG images are accepted.", filename),
                            "detected_mime": mime,
                        })),
                    )
                        .into_response();
                }

                let (block, chunk_count) = {
                    let mut guard = state.lock().unwrap();
                    match crate::net::store_chunked_asset_for_node(
                        &mut guard,
                        bytes.to_vec(),
                        mime,
                        true,
                    ) {
                        Ok(res) => res,
                        Err(e) => {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(serde_json::json!({ "error": format!("Block creation failed: {}", e) })),
                            )
                                .into_response()
                        }
                    }
                };
                let hex_cid = to_hex(&block.cid);
                if block.data.len() <= crate::net::MAX_PUSH_BLOCK_BYTES {
                    let s_push = Arc::clone(&state);
                    let push_evt = TransportEvent::BlockResponse {
                        request_id: format!("push:{}", hex_cid),
                        block,
                    };
                    tokio::spawn(async move {
                        broadcast_event(&s_push, &push_evt).await;
                    });
                }

                return Json(serde_json::json!({
                    "success": true,
                    "cid": hex_cid,
                    "url": format!("/blob/{}", hex_cid),
                    "mime": mime,
                    "filename": filename,
                    "chunks": chunk_count,
                }))
                .into_response();
            }
        }
    }

    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "error": "No image field found in multipart upload" })),
    )
        .into_response()
}

pub async fn api_upload_font_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    mut multipart: Multipart,
) -> Response {
    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or_default().to_string();
        if name == "file" || name == "font" {
            let filename = field.file_name().unwrap_or("custom_font.ttf").to_string();
            let ext = filename.split('.').next_back().unwrap_or("").to_lowercase();
            if !matches!(ext.as_str(), "ttf" | "otf" | "woff" | "woff2") {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": format!("Rejected font file '{}'. Only .ttf, .otf, .woff, and .woff2 fonts are accepted.", filename)
                    })),
                )
                    .into_response();
            }

            if let Ok(bytes) = field.bytes().await {
                if bytes.is_empty() {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({ "error": "Uploaded font file is empty" })),
                    )
                        .into_response();
                }

                let detected = detect_mime(&bytes);
                if !matches!(detected, "font/ttf" | "font/otf" | "font/woff" | "font/woff2") {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({
                            "error": format!("Rejected '{}': invalid font binary signature (detected {}).", filename, detected)
                        })),
                    )
                        .into_response();
                }

                let base_name = filename.rsplit_once('.').map(|(n, _)| n).unwrap_or(&filename);
                let clean_name = base_name
                    .chars()
                    .filter(|c| c.is_alphanumeric() || *c == '_' || *c == ' ')
                    .collect::<String>()
                    .trim()
                    .to_string();
                let font_family = if clean_name.is_empty() {
                    "CustomFont".to_string()
                } else {
                    clean_name
                };

                let (block, _chunk_count) = {
                    let mut guard = state.lock().unwrap();
                    match crate::net::store_chunked_asset_for_node(
                        &mut guard,
                        bytes.to_vec(),
                        detected,
                        true,
                    ) {
                        Ok(res) => res,
                        Err(e) => {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(serde_json::json!({ "error": format!("Font block creation failed: {}", e) })),
                            )
                                .into_response()
                        }
                    }
                };
                let hex_cid = to_hex(&block.cid);
                if block.data.len() <= crate::net::MAX_PUSH_BLOCK_BYTES {
                    let s_push = Arc::clone(&state);
                    let push_evt = TransportEvent::BlockResponse {
                        request_id: format!("push:{}", hex_cid),
                        block,
                    };
                    tokio::spawn(async move {
                        broadcast_event(&s_push, &push_evt).await;
                    });
                }

                return Json(serde_json::json!({
                    "success": true,
                    "cid": hex_cid,
                    "font_name": font_family,
                    "url": format!("/blob/{}", hex_cid),
                    "filename": filename,
                }))
                .into_response();
            }
        }
    }
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "error": "No valid font file field provided" })),
    )
        .into_response()
}

// ========================================================================= //
// SOVEREIGN IDENTITY PROFILE HANDLERS                                       //
// ========================================================================= //

pub async fn api_profile_get_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Query(query): Query<ProfileQuery>,
) -> impl IntoResponse {
    let guard = state.lock().unwrap();

    let my_pubkey = guard.identity.signing_key.verifying_key().to_bytes();
    let my_handle = guard.handle.trim().trim_start_matches('@').to_string();

    let mut target_pubkey: Option<[u8; 32]> = None;
    let mut target_handle: Option<String> = None;
    let mut avatar: Option<String> = None;
    let mut bio: Option<String> = None;
    let mut custom_status: Option<String> = None;
    let mut custom_font: Option<String> = None;
    let mut custom_font_cid: Option<String> = None;
    let mut name_animation: Option<String> = None;
    let mut badge_style: Option<String> = None;
    let mut updated_at: u64 = 0;

    if let Some(ref pk_hex) = query.pubkey {
        if let Some(pk_bytes) = parse_hex_32(pk_hex) {
            target_pubkey = Some(pk_bytes);
            if let Ok(Some(prof)) = guard.vault.get_user_profile(&pk_bytes) {
                target_handle = Some(prof.handle);
                avatar = Some(prof.avatar);
                bio = Some(prof.bio);
                custom_status = Some(prof.custom_status);
                custom_font = Some(prof.custom_font);
                custom_font_cid = Some(prof.custom_font_cid);
                name_animation = Some(prof.name_animation);
                badge_style = Some(prof.badge_style);
                updated_at = prof.updated_at;
            } else if pk_bytes == my_pubkey {
                target_handle = Some(guard.handle.clone());
                avatar = Some(guard.avatar.clone());
                bio = Some(guard.bio.clone());
                custom_status = Some(guard.custom_status.clone());
                custom_font = Some(guard.custom_font.clone());
                custom_font_cid = Some(guard.custom_font_cid.clone());
                name_animation = Some(guard.name_animation.clone());
                badge_style = Some(guard.badge_style.clone());
            } else if let Some(h) = guard.vault.find_handle_by_pubkey(&pk_bytes) {
                target_handle = Some(h);
            }
        }
    } else if let Some(ref h) = query.handle {
        let clean = h.trim().trim_start_matches('@');
        if clean.eq_ignore_ascii_case(&my_handle) {
            target_pubkey = Some(my_pubkey);
            target_handle = Some(guard.handle.clone());
            avatar = Some(guard.avatar.clone());
            bio = Some(guard.bio.clone());
            custom_status = Some(guard.custom_status.clone());
            custom_font = Some(guard.custom_font.clone());
            custom_font_cid = Some(guard.custom_font_cid.clone());
            name_animation = Some(guard.name_animation.clone());
            badge_style = Some(guard.badge_style.clone());
        } else if let Ok(Some(prof)) = guard.vault.get_user_profile_by_handle(clean) {
            target_pubkey = Some(prof.pubkey);
            target_handle = Some(prof.handle);
            avatar = Some(prof.avatar);
            bio = Some(prof.bio);
            custom_status = Some(prof.custom_status);
            custom_font = Some(prof.custom_font);
            custom_font_cid = Some(prof.custom_font_cid);
            name_animation = Some(prof.name_animation);
            badge_style = Some(prof.badge_style);
            updated_at = prof.updated_at;
        } else if let Some(claim) = guard
            .vault
            .get_all_pns_claims()
            .ok()
            .and_then(|cs| {
                cs.into_iter()
                    .find(|c| c.handle.trim_start_matches('@').eq_ignore_ascii_case(clean))
            })
        {
            target_pubkey = Some(claim.owner_pubkey);
            target_handle = Some(claim.handle);
            if let Ok(Some(prof)) = guard.vault.get_user_profile(&claim.owner_pubkey) {
                avatar = Some(prof.avatar);
                bio = Some(prof.bio);
                custom_status = Some(prof.custom_status);
                custom_font = Some(prof.custom_font);
                custom_font_cid = Some(prof.custom_font_cid);
                name_animation = Some(prof.name_animation);
                badge_style = Some(prof.badge_style);
                updated_at = prof.updated_at;
            }
        } else if let Some((pk, found_h)) = guard.vault.find_author_pubkey_by_handle(clean) {
            target_pubkey = Some(pk);
            target_handle = Some(found_h);
            if let Ok(Some(prof)) = guard.vault.get_user_profile(&pk) {
                avatar = Some(prof.avatar);
                bio = Some(prof.bio);
                custom_status = Some(prof.custom_status);
                custom_font = Some(prof.custom_font);
                custom_font_cid = Some(prof.custom_font_cid);
                name_animation = Some(prof.name_animation);
                badge_style = Some(prof.badge_style);
                updated_at = prof.updated_at;
            }
        } else if let Ok(friends) = guard.vault.get_all_friends() {
            if let Some(f) = friends
                .iter()
                .find(|fr| fr.handle.trim_start_matches('@').eq_ignore_ascii_case(clean))
            {
                if let Some(pk) = parse_hex_32(&f.pubkey) {
                    target_pubkey = Some(pk);
                    target_handle = Some(f.handle.clone());
                }
            }
        }
    }

    let explicit_query = query
        .pubkey
        .as_deref()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false)
        || query
            .handle
            .as_deref()
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);

    // Never fall back to the local user's own profile when an explicit remote handle/pubkey
    // was queried and isn't cached yet in our local vault!
    let (final_pk_opt, final_handle, is_self, found) = match (target_pubkey, target_handle) {
        (Some(pk), Some(h)) => {
            let is_self = pk == my_pubkey;
            (Some(pk), h, is_self, true)
        }
        (Some(pk), None) => {
            let is_self = pk == my_pubkey;
            let h = if is_self {
                guard.handle.clone()
            } else {
                to_hex(&pk)[..8].to_string()
            };
            (Some(pk), h, is_self, true)
        }
        _ if explicit_query => {
            let requested = query
                .handle
                .as_deref()
                .map(|s| s.trim().trim_start_matches('@').to_string())
                .filter(|s| !s.is_empty())
                .or_else(|| query.pubkey.as_deref().map(|s| s.trim().to_string()))
                .unwrap_or_else(|| "unknown".to_string());
            (None, requested, false, false)
        }
        _ => (Some(my_pubkey), guard.handle.clone(), true, true),
    };

    if is_self {
        avatar = Some(guard.avatar.clone());
        bio = Some(guard.bio.clone());
        custom_status = Some(guard.custom_status.clone());
        custom_font = Some(guard.custom_font.clone());
        custom_font_cid = Some(guard.custom_font_cid.clone());
        name_animation = Some(guard.name_animation.clone());
        badge_style = Some(guard.badge_style.clone());
    }

    let final_pk_hex = final_pk_opt.map(|pk| to_hex(&pk)).unwrap_or_default();

    let is_friend = if is_self || final_pk_hex.is_empty() {
        false
    } else {
        guard.vault.get_friend(&final_pk_hex).ok().flatten().is_some()
            || guard
                .vault
                .get_all_friends()
                .map(|fs| {
                    fs.iter().any(|f| {
                        f.pubkey == final_pk_hex
                            || f.handle
                                .trim_start_matches('@')
                                .eq_ignore_ascii_case(final_handle.trim_start_matches('@'))
                    })
                })
                .unwrap_or(false)
    };

    let all_claims = guard.vault.get_all_pns_claims().unwrap_or_default();
    let domains: Vec<serde_json::Value> = match final_pk_opt {
        Some(final_pk) => all_claims
            .iter()
            .filter(|c| c.owner_pubkey == final_pk)
            .map(|c| {
                serde_json::json!({
                    "handle": c.handle,
                    "hash": to_hex(&c.hash),
                    "is_primary": c.handle.trim_start_matches('@').eq_ignore_ascii_case(final_handle.trim_start_matches('@')),
                    "timestamp": c.timestamp,
                })
            })
            .collect(),
        None => Vec::new(),
    };

    Json(serde_json::json!({
        "found": found,
        "node_id": final_pk_hex,
        "handle": final_handle,
        "avatar": avatar,
        "bio": bio,
        "custom_status": custom_status,
        "custom_font": custom_font,
        "custom_font_cid": custom_font_cid,
        "name_animation": name_animation,
        "badge_style": badge_style,
        "updated_at": updated_at,
        "is_self": is_self,
        "is_friend": is_friend,
        "domains": domains,
        "is_public": if is_self { guard.is_public } else { false },
        "public_addr": if is_self { guard.public_addr.clone() } else { None },
    }))
    .into_response()
}

pub async fn api_profile_update_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<UpdateProfileRequest>,
) -> impl IntoResponse {
    let resp_json = {
        let mut guard = state.lock().unwrap();
        let new_handle = body
            .handle
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| guard.handle.clone());
        let new_avatar = body.avatar.unwrap_or_else(|| guard.avatar.clone());
        let new_bio = body.bio.unwrap_or_else(|| guard.bio.clone());
        let new_status = body
            .custom_status
            .unwrap_or_else(|| guard.custom_status.clone());
        let new_font = body
            .custom_font
            .unwrap_or_else(|| guard.custom_font.clone());
        let new_font_cid = body
            .custom_font_cid
            .unwrap_or_else(|| guard.custom_font_cid.clone());
        let new_anim = body
            .name_animation
            .unwrap_or_else(|| guard.name_animation.clone());
        let new_badge = body
            .badge_style
            .unwrap_or_else(|| guard.badge_style.clone());

        guard.update_profile(
            new_handle,
            new_avatar,
            new_bio,
            new_status,
            new_font,
            new_font_cid,
            new_anim,
            new_badge,
        );

        serde_json::json!({
            "success": true,
            "handle": guard.handle,
            "avatar": guard.avatar,
            "bio": guard.bio,
            "custom_status": guard.custom_status,
            "custom_font": guard.custom_font,
            "custom_font_cid": guard.custom_font_cid,
            "name_animation": guard.name_animation,
            "badge_style": guard.badge_style,
        })
    };

    // Gossip the updated signed profile across connected peers & relays
    crate::net::broadcast_local_profile(&state).await;

    Json(resp_json)
}

// ========================================================================= //
// SOVEREIGN IDENTITY ONBOARDING, SIGN-IN & SIGN-OUT HANDLERS                //
// ========================================================================= //

fn sanitize_onboarding_handle(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_start_matches('@').trim();
    if trimmed.is_empty() {
        return Err("Please choose a handle (e.g. blackbeard).".to_string());
    }
    if trimmed.len() > 48 {
        return Err("Handle must be 48 characters or fewer.".to_string());
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(
            "Handle may only contain letters, numbers, underscores (_), hyphens (-), and dots (.)."
                .to_string(),
        );
    }
    Ok(trimmed.to_string())
}

pub async fn api_auth_status_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
) -> impl IntoResponse {
    let now = crate::devices::now_unix_secs();
    let mut guard = state.lock().unwrap();

    // Enforce live expiry/revocation for linked devices
    if guard.signed_in {
        if let Some(ref binding) = guard.linked_binding.clone() {
            let expired = binding.expires_at.map(|exp| now >= exp).unwrap_or(false);
            let revoked = crate::devices::list_devices_for_root(&guard.vault, &binding.root_pubkey, now)
                .into_iter()
                .any(|d| d.device_pubkey == guard.node_id && d.revoked);
            if expired || revoked {
                let path = guard.identity_path.clone();
                if path.exists() {
                    let _ = std::fs::remove_file(&path);
                }
                guard.sign_out(None, false, false);
            }
        }
    }

    let saved_meta = pirate_identity::read_saved_identity_file(&guard.identity_path)
        .ok()
        .flatten();
    let has_saved_identity = saved_meta.is_some();
    let saved_handle = saved_meta
        .as_ref()
        .map(|m| m.handle.clone())
        .or_else(|| guard.saved_handle.clone());
    let saved_passphrase_protected = saved_meta
        .as_ref()
        .map(|m| m.passphrase_protected)
        .unwrap_or(guard.locked_passphrase);

    let root_pubkey = guard.effective_root_pubkey();
    let is_linked = guard.is_linked_device();
    let pending_pair_count = if guard.signed_in && !is_linked {
        crate::devices::list_incoming_pair_requests(&guard.vault, &root_pubkey, &guard.handle, now)
            .len()
    } else {
        0
    };

    Json(serde_json::json!({
        "signed_in": guard.signed_in,
        "needs_onboarding": !guard.signed_in && !has_saved_identity,
        "locked_passphrase": !guard.signed_in && saved_passphrase_protected,
        "has_saved_identity": has_saved_identity,
        "saved_handle": saved_handle,
        "saved_passphrase_protected": saved_passphrase_protected,
        "handle": guard.handle,
        "node_id": guard.node_id,
        "root_pubkey": root_pubkey,
        "is_linked_device": is_linked,
        "device_name": guard.linked_binding.as_ref().map(|b| b.device_name.clone()),
        "expires_at": guard.linked_binding.as_ref().and_then(|b| b.expires_at),
        "passphrase_protected": guard.passphrase_protected,
        "peer_count": guard.dht.peer_count(),
        "pending_pair_requests_count": pending_pair_count,
    }))
}

pub async fn api_auth_generate_mnemonic_handler() -> impl IntoResponse {
    match pirate_identity::SecureIdentity::generate() {
        Ok(id) => Json(serde_json::json!({
            "success": true,
            "mnemonic": id.mnemonic_phrase,
        }))
        .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "success": false,
                "error": format!("Failed to generate recovery phrase: {}", e),
            })),
        )
            .into_response(),
    }
}

pub async fn api_auth_signin_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<AuthSignInRequest>,
) -> impl IntoResponse {
    let handle = match sanitize_onboarding_handle(&body.handle) {
        Ok(h) => h,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "success": false, "error": msg })),
            )
                .into_response();
        }
    };

    let clean_mnemonic = body
        .mnemonic
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if clean_mnemonic.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "success": false,
                "error": "A valid 24-word BIP-39 recovery phrase is required.",
            })),
        )
            .into_response();
    }

    let passphrase = body.passphrase.unwrap_or_default();
    let passphrase_trimmed = passphrase.trim().to_string();
    let passphrase_protected = !passphrase_trimmed.is_empty();

    let identity = match pirate_identity::SecureIdentity::recover_with_passphrase(
        &clean_mnemonic,
        &passphrase_trimmed,
    ) {
        Ok(id) => id,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "success": false,
                    "error": format!("Invalid 24-word recovery phrase: {}", e),
                })),
            )
                .into_response();
        }
    };

    let remember = body.remember_on_device.unwrap_or(true);
    let (node_id, identity_path) = {
        let mut guard = state.lock().unwrap();
        let path = guard.identity_path.clone();
        if remember {
            if let Err(e) = pirate_identity::save_identity_at(
                &path,
                &handle,
                &identity,
                passphrase_protected,
            ) {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({
                        "success": false,
                        "error": format!("Failed to save identity key: {}", e),
                    })),
                )
                    .into_response();
            }
            guard.saved_handle = Some(handle.clone());
        }
        guard.switch_identity(
            identity.clone(),
            handle.clone(),
            passphrase_protected,
            body.bio.clone(),
            body.avatar.clone(),
        );
        (guard.node_id.clone(), path)
    };

    crate::pns::ensure_local_handle_claim(&state, &handle, &identity).await;
    crate::net::broadcast_local_profile(&state).await;

    let mut connected_peer: Option<String> = None;
    let mut peer_warning: Option<String> = None;
    if let Some(ref peer_spec) = body.join_peer {
        let trimmed_peer = peer_spec.trim();
        if !trimmed_peer.is_empty() {
            match crate::net::connect_to_peer(&state, trimmed_peer).await {
                Ok(addr) => connected_peer = Some(addr.to_string()),
                Err(e) => peer_warning = Some(e),
            }
        }
    }

    println!(
        "[Auth] Signed in as @{} ({}..., saved={})",
        handle,
        &node_id[..12.min(node_id.len())],
        remember && identity_path.exists()
    );

    Json(serde_json::json!({
        "success": true,
        "signed_in": true,
        "handle": handle,
        "node_id": node_id,
        "passphrase_protected": passphrase_protected,
        "remembered": remember,
        "connected_peer": connected_peer,
        "peer_warning": peer_warning,
    }))
    .into_response()
}

pub async fn api_auth_unlock_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<AuthUnlockRequest>,
) -> impl IntoResponse {
    let identity_path = {
        let guard = state.lock().unwrap();
        guard.identity_path.clone()
    };

    let passphrase = body.passphrase.unwrap_or_default();
    let unlocked = match pirate_identity::unlock_saved_identity_at(&identity_path, passphrase.trim()) {
        Ok(res) => res,
        Err(e) => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({
                    "success": false,
                    "error": e.to_string(),
                })),
            )
                .into_response();
        }
    };
    let identity = unlocked.identity;
    let handle = unlocked.handle;
    let passphrase_protected = unlocked.passphrase_protected;
    let linked_binding = unlocked.linked_binding;

    let now = crate::devices::now_unix_secs();
    if let Some(ref b) = linked_binding {
        if b.expires_at.map(|exp| now >= exp).unwrap_or(false) {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({
                    "success": false,
                    "error": "This temporary linked-device session has expired. Please re-link from your primary device.",
                })),
            )
                .into_response();
        }
    }

    let is_linked = linked_binding.is_some();
    let (node_id, root_pubkey) = {
        let mut guard = state.lock().unwrap();
        guard.saved_handle = Some(handle.clone());
        if let Some(binding) = linked_binding {
            guard.switch_to_linked_device(identity.clone(), binding);
        } else {
            guard.switch_identity(
                identity.clone(),
                handle.clone(),
                passphrase_protected,
                None,
                None,
            );
        }
        (guard.node_id.clone(), guard.effective_root_pubkey())
    };

    if !is_linked {
        crate::pns::ensure_local_handle_claim(&state, &handle, &identity).await;
    crate::net::broadcast_local_profile(&state).await;
    }

    println!(
        "[Auth] Unlocked saved identity @{} ({}..., linked={})",
        handle,
        &node_id[..12.min(node_id.len())],
        is_linked
    );

    Json(serde_json::json!({
        "success": true,
        "signed_in": true,
        "handle": handle,
        "node_id": node_id,
        "root_pubkey": root_pubkey,
        "is_linked_device": is_linked,
        "passphrase_protected": passphrase_protected,
    }))
    .into_response()
}

pub async fn api_auth_signout_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    body: Option<Json<AuthSignOutRequest>>,
) -> impl IntoResponse {
    let forget_key = body.and_then(|b| b.0.forget_key).unwrap_or(false);

    let (has_saved_key, saved_handle, locked_passphrase) = {
        let mut guard = state.lock().unwrap();
        let path = guard.identity_path.clone();
        if forget_key && path.exists() {
            let _ = std::fs::remove_file(&path);
        }
        let saved_meta = pirate_identity::read_saved_identity_file(&path)
            .ok()
            .flatten();
        let has_saved = saved_meta.is_some();
        let s_handle = saved_meta.as_ref().map(|m| m.handle.clone());
        let s_locked = saved_meta
            .as_ref()
            .map(|m| m.passphrase_protected)
            .unwrap_or(false);
        guard.sign_out(s_handle.clone(), has_saved, s_locked);
        (has_saved, s_handle, s_locked)
    };

    println!(
        "[Auth] Signed out (forget_key={}, has_saved_key={})",
        forget_key, has_saved_key
    );

    Json(serde_json::json!({
        "success": true,
        "signed_in": false,
        "needs_onboarding": !has_saved_key,
        "has_saved_identity": has_saved_key,
        "saved_handle": saved_handle,
        "locked_passphrase": locked_passphrase,
    }))
}

pub async fn api_auth_recovery_phrase_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
) -> impl IntoResponse {
    let guard = state.lock().unwrap();
    if !guard.signed_in {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "success": false,
                "error": "Sign in first to view your recovery phrase.",
            })),
        )
            .into_response();
    }

    Json(serde_json::json!({
        "success": true,
        "handle": guard.handle,
        "node_id": guard.node_id,
        "root_pubkey": guard.effective_root_pubkey(),
        "is_linked_device": guard.is_linked_device(),
        "mnemonic_phrase": guard.identity.mnemonic_phrase,
        "passphrase_protected": guard.passphrase_protected,
    }))
    .into_response()
}

// ========================================================================= //
// ZERO-TRUST MULTI-DEVICE DELEGATION, PAIRING & REMOTE VERIFICATION         //
// ========================================================================= //

fn parse_delegation_expiry(duration: Option<&str>, expires_in_secs: Option<u64>, now: u64) -> Option<u64> {
    if let Some(secs) = expires_in_secs {
        if secs > 0 {
            return Some(now.saturating_add(secs));
        }
        return None;
    }
    match duration.unwrap_or("permanent").trim().to_lowercase().as_str() {
        "1h" | "hour" => Some(now.saturating_add(3600)),
        "24h" | "1d" | "day" | "guest" => Some(now.saturating_add(86_400)),
        "7d" | "week" => Some(now.saturating_add(7 * 86_400)),
        "30d" | "month" => Some(now.saturating_add(30 * 86_400)),
        _ => None,
    }
}

pub async fn api_devices_list_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
) -> impl IntoResponse {
    let now = crate::devices::now_unix_secs();
    let guard = state.lock().unwrap();
    if !guard.signed_in {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "Sign in to manage linked devices." })),
        )
            .into_response();
    }
    let root_pk = guard.effective_root_pubkey();
    let is_linked = guard.is_linked_device();
    let devices = crate::devices::list_devices_for_root(&guard.vault, &root_pk, now);
    let pending_requests = if !is_linked {
        crate::devices::list_incoming_pair_requests(&guard.vault, &root_pk, &guard.handle, now)
    } else {
        Vec::new()
    };

    Json(serde_json::json!({
        "signed_in": true,
        "is_linked_device": is_linked,
        "handle": guard.handle,
        "root_pubkey": root_pk,
        "device_pubkey": guard.node_id,
        "device_name": guard.linked_binding.as_ref().map(|b| b.device_name.clone()).unwrap_or_else(|| "Primary Root Identity".to_string()),
        "expires_at": guard.linked_binding.as_ref().and_then(|b| b.expires_at),
        "devices": devices,
        "pending_requests": pending_requests,
    }))
    .into_response()
}

pub async fn api_devices_identity_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Path(pubkey): Path<String>,
) -> impl IntoResponse {
    let now = crate::devices::now_unix_secs();
    let clean_pk = pubkey.trim().to_lowercase();
    if parse_hex_32(&clean_pk).is_none() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Invalid 64-character hex public key" })),
        )
            .into_response();
    }

    let guard = state.lock().unwrap();
    if let Some(info) = crate::devices::resolve_active_delegation(&guard.vault, &clean_pk, now) {
        let active_devices =
            crate::devices::list_active_device_pubkeys_for_root(&guard.vault, &info.root_pubkey, now);
        return Json(serde_json::json!({
            "pubkey": clean_pk,
            "is_delegated_device": true,
            "active": info.active,
            "root_pubkey": info.root_pubkey,
            "root_handle": info.root_handle,
            "device_name": info.device_name,
            "expires_at": info.expires_at,
            "active_devices": active_devices,
        }))
        .into_response();
    }

    let profile_handle = parse_hex_32(&clean_pk)
        .and_then(|pk| guard.vault.get_user_profile(&pk).ok().flatten())
        .map(|p| p.handle);
    let active_devices =
        crate::devices::list_active_device_pubkeys_for_root(&guard.vault, &clean_pk, now);
    Json(serde_json::json!({
        "pubkey": clean_pk,
        "is_delegated_device": false,
        "active": true,
        "root_pubkey": clean_pk,
        "root_handle": profile_handle,
        "device_name": "Primary Root Identity",
        "expires_at": serde_json::Value::Null,
        "active_devices": active_devices,
    }))
    .into_response()
}

pub async fn api_devices_pair_request_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<DevicePairRequestBody>,
) -> impl IntoResponse {
    let target_handle = match sanitize_onboarding_handle(&body.target_handle) {
        Ok(h) => h.to_lowercase(),
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "success": false, "error": msg })),
            )
                .into_response();
        }
    };
    let device_name = body.device_name.trim().to_string();
    let device_name = if device_name.is_empty() {
        "Linked Device".to_string()
    } else {
        device_name.chars().take(48).collect()
    };

    // Optional peer connect right from the Link Device screen
    let mut connected_peer: Option<String> = None;
    let mut peer_warning: Option<String> = None;
    if let Some(ref peer_spec) = body.peer_addr {
        let trimmed = peer_spec.trim();
        if !trimmed.is_empty() {
            match crate::net::connect_to_peer(&state, trimmed).await {
                Ok(addr) => connected_peer = Some(addr.to_string()),
                Err(e) => peer_warning = Some(e),
            }
        }
    }

    let device_identity = match pirate_identity::SecureIdentity::generate() {
        Ok(id) => id,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "success": false,
                    "error": format!("Failed to generate local device keypair: {}", e),
                })),
            )
                .into_response();
        }
    };

    let device_pubkey = to_hex(&device_identity.signing_key.verifying_key().to_bytes());
    let mut nonce_bytes = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut nonce_bytes);
    let nonce = to_hex(&nonce_bytes);
    let now = crate::devices::now_unix_secs();
    let sas_code = crate::devices::compute_sas_code(&target_handle, &device_pubkey, &nonce);

    let token_data = crate::devices::PairingTokenData {
        device_pubkey: device_pubkey.clone(),
        device_name: device_name.clone(),
        target_handle: target_handle.clone(),
        nonce: nonce.clone(),
        created_at: now,
    };
    let pairing_token = match crate::devices::encode_pairing_token(&token_data) {
        Ok(t) => t,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "success": false, "error": e })),
            )
                .into_response();
        }
    };

    let target_root_pk = {
        let guard = state.lock().unwrap();
        guard
            .vault
            .resolve_pns_claim(&target_handle)
            .ok()
            .flatten()
            .map(|c| to_hex(&c.owner_pubkey))
    };

    let record = crate::devices::create_pair_request_record(
        &device_identity,
        &device_name,
        &target_handle,
        target_root_pk,
        &nonce,
    );

    {
        let mut guard = state.lock().unwrap();
        let _ = guard.vault.store_app_record(&record);
        guard.pending_pairing = Some(crate::devices::PendingDevicePairing {
            device_identity,
            device_pubkey: device_pubkey.clone(),
            device_name: device_name.clone(),
            target_handle: target_handle.clone(),
            nonce,
            sas_code: sas_code.clone(),
            pairing_token: pairing_token.clone(),
            remember_on_device: body.remember_on_device.unwrap_or(true),
            created_at: now,
        });
        guard.tick_clock();
    }

    let evt = TransportEvent::AppRecordAnnounce { record };
    broadcast_event(&state, &evt).await;

    Json(serde_json::json!({
        "success": true,
        "status": "pending",
        "device_pubkey": device_pubkey,
        "device_name": device_name,
        "target_handle": target_handle,
        "sas_code": sas_code,
        "pairing_token": pairing_token,
        "connected_peer": connected_peer,
        "peer_warning": peer_warning,
    }))
    .into_response()
}

pub async fn api_devices_pair_poll_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
) -> impl IntoResponse {
    let now = crate::devices::now_unix_secs();
    let mut guard = state.lock().unwrap();
    let Some(pending) = guard.pending_pairing.clone() else {
        return Json(serde_json::json!({
            "status": if guard.signed_in { "approved" } else { "idle" },
            "signed_in": guard.signed_in,
        }))
        .into_response();
    };

    if let Some(info) = crate::devices::resolve_active_delegation_for_handle(
        &guard.vault,
        &pending.device_pubkey,
        Some(&pending.target_handle),
        now,
    ) {
        let binding = pirate_identity::LinkedDeviceBinding {
            root_pubkey: info.root_pubkey.clone(),
            root_handle: info.root_handle.clone(),
            device_name: info.device_name.clone(),
            expires_at: info.expires_at,
        };
        if pending.remember_on_device {
            let path = guard.identity_path.clone();
            let _ = pirate_identity::save_identity_with_binding_at(
                &path,
                &binding.root_handle,
                &pending.device_identity,
                false,
                Some(&binding),
            );
            guard.saved_handle = Some(binding.root_handle.clone());
        }
        guard.switch_to_linked_device(pending.device_identity, binding.clone());
        println!(
            "[Devices] Pairing approved! Active as linked device '{}' for @{} (root {}...)",
            binding.device_name,
            binding.root_handle,
            &binding.root_pubkey[..12.min(binding.root_pubkey.len())]
        );
        return Json(serde_json::json!({
            "status": "approved",
            "signed_in": true,
            "handle": binding.root_handle,
            "root_pubkey": binding.root_pubkey,
            "device_pubkey": pending.device_pubkey,
            "device_name": binding.device_name,
            "expires_at": binding.expires_at,
        }))
        .into_response();
    }

    let expired = now > pending.created_at.saturating_add(crate::devices::PAIR_REQUEST_TTL_SECS);
    Json(serde_json::json!({
        "status": if expired { "expired" } else { "pending" },
        "signed_in": false,
        "device_pubkey": pending.device_pubkey,
        "device_name": pending.device_name,
        "target_handle": pending.target_handle,
        "sas_code": pending.sas_code,
        "pairing_token": pending.pairing_token,
    }))
    .into_response()
}

pub async fn api_devices_pair_approve_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<DevicePairApproveBody>,
) -> impl IntoResponse {
    let now = crate::devices::now_unix_secs();

    let (device_pubkey, default_device_name) = if let Some(ref tok) = body.pairing_token {
        match crate::devices::decode_pairing_token(tok) {
            Ok(parsed) => (parsed.device_pubkey.to_lowercase(), parsed.device_name),
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "success": false, "error": e })),
                )
                    .into_response();
            }
        }
    } else if let Some(ref pk) = body.device_pubkey {
        let clean = pk.trim().to_lowercase();
        if parse_hex_32(&clean).is_none() {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "success": false,
                    "error": "Invalid device_pubkey (expected 64 hex chars)",
                })),
            )
                .into_response();
        }
        (clean, "Linked Device".to_string())
    } else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "success": false,
                "error": "Provide either device_pubkey or pairing_token to approve.",
            })),
        )
            .into_response();
    };

    let device_name = body
        .device_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&default_device_name)
        .chars()
        .take(48)
        .collect::<String>();

    let expires_at = parse_delegation_expiry(body.duration.as_deref(), body.expires_in_secs, now);

    let (record, root_pubkey, root_handle) = {
        let mut guard = state.lock().unwrap();
        if !guard.signed_in {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "success": false, "error": "Sign in first." })),
            )
                .into_response();
        }
        if guard.is_linked_device() {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "success": false,
                    "error": "Only the primary Root Identity can approve new linked devices.",
                })),
            )
                .into_response();
        }
        if device_pubkey == guard.node_id {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "success": false,
                    "error": "Cannot delegate to your own root public key.",
                })),
            )
                .into_response();
        }
        let rec = crate::devices::create_delegation_record(
            &guard.identity,
            &guard.handle,
            &device_pubkey,
            &device_name,
            expires_at,
            vec![
                "post".to_string(),
                "chat".to_string(),
                "dm".to_string(),
                "stream".to_string(),
            ],
        );
        let _ = guard.vault.store_app_record(&rec);
        guard.tick_clock();
        (rec, guard.node_id.clone(), guard.handle.clone())
    };

    let cert_token = crate::devices::encode_cert_token(&record).unwrap_or_default();
    let evt = TransportEvent::AppRecordAnnounce { record };
    broadcast_event(&state, &evt).await;

    println!(
        "[Devices] Root @{} approved linked device '{}' ({}..., expires_at={:?})",
        root_handle,
        device_name,
        &device_pubkey[..12.min(device_pubkey.len())],
        expires_at
    );

    Json(serde_json::json!({
        "success": true,
        "root_pubkey": root_pubkey,
        "root_handle": root_handle,
        "device_pubkey": device_pubkey,
        "device_name": device_name,
        "expires_at": expires_at,
        "cert_token": cert_token,
    }))
    .into_response()
}

pub async fn api_devices_pair_activate_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<DeviceActivateCertBody>,
) -> impl IntoResponse {
    let record = match crate::devices::decode_cert_token(&body.cert_token) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "success": false, "error": e })),
            )
                .into_response();
        }
    };
    let payload: crate::devices::DeviceDelegationPayload =
        match serde_json::from_str(&record.payload_json) {
            Ok(p) => p,
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "success": false,
                        "error": "Malformed delegation certificate payload",
                    })),
                )
                    .into_response();
            }
        };

    let now = crate::devices::now_unix_secs();
    if payload.expires_at.map(|exp| now >= exp).unwrap_or(false) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "success": false,
                "error": "This delegation certificate has already expired.",
            })),
        )
            .into_response();
    }

    let root_pubkey = to_hex(&record.author_pubkey);
    let binding = {
        let mut guard = state.lock().unwrap();
        let Some(pending) = guard.pending_pairing.clone() else {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "success": false,
                    "error": "Start a pairing request first before activating a delegation token.",
                })),
            )
                .into_response();
        };
        if payload.device_pubkey.trim().to_lowercase() != pending.device_pubkey {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "success": false,
                    "error": "This delegation token was issued for a different device public key.",
                })),
            )
                .into_response();
        }
        let _ = guard.vault.store_app_record(&record);
        let binding = pirate_identity::LinkedDeviceBinding {
            root_pubkey: root_pubkey.clone(),
            root_handle: payload.root_handle.clone(),
            device_name: payload.device_name.clone(),
            expires_at: payload.expires_at,
        };
        if pending.remember_on_device {
            let path = guard.identity_path.clone();
            let _ = pirate_identity::save_identity_with_binding_at(
                &path,
                &binding.root_handle,
                &pending.device_identity,
                false,
                Some(&binding),
            );
            guard.saved_handle = Some(binding.root_handle.clone());
        }
        guard.switch_to_linked_device(pending.device_identity, binding.clone());
        binding
    };

    let evt = TransportEvent::AppRecordAnnounce { record };
    broadcast_event(&state, &evt).await;

    Json(serde_json::json!({
        "success": true,
        "signed_in": true,
        "handle": binding.root_handle,
        "root_pubkey": binding.root_pubkey,
        "device_name": binding.device_name,
        "expires_at": binding.expires_at,
    }))
    .into_response()
}

pub async fn api_devices_revoke_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<DeviceRevokeBody>,
) -> impl IntoResponse {
    let target_pk = body.device_pubkey.trim().to_lowercase();
    if parse_hex_32(&target_pk).is_none() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "success": false,
                "error": "Invalid device_pubkey (expected 64 hex chars)",
            })),
        )
            .into_response();
    }

    let reason = body
        .reason
        .unwrap_or_else(|| "Revoked by root identity".to_string());

    let record = {
        let mut guard = state.lock().unwrap();
        if !guard.signed_in {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "success": false, "error": "Sign in first." })),
            )
                .into_response();
        }
        if guard.is_linked_device() {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "success": false,
                    "error": "Only the primary Root Identity can revoke linked devices.",
                })),
            )
                .into_response();
        }
        let rec = crate::devices::create_revocation_record(
            &guard.identity,
            &guard.handle,
            &target_pk,
            &reason,
        );
        let _ = guard.vault.store_app_record(&rec);
        guard.tick_clock();
        rec
    };

    let evt = TransportEvent::AppRecordAnnounce { record };
    broadcast_event(&state, &evt).await;

    Json(serde_json::json!({
        "success": true,
        "revoked_device_pubkey": target_pk,
    }))
    .into_response()
}

pub async fn api_devices_verify_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<DeviceVerifyBody>,
) -> impl IntoResponse {
    let now = crate::devices::now_unix_secs();
    let guard = state.lock().unwrap();
    let result = crate::devices::verify_remote_device_signature(
        &guard.vault,
        &body.claimed_root_pubkey,
        &body.signer_pubkey,
        body.message.as_bytes(),
        &body.signature_hex,
        now,
    );
    Json(result)
}

pub async fn api_devices_sign_challenge_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<DeviceSignChallengeBody>,
) -> impl IntoResponse {
    let guard = state.lock().unwrap();
    if !guard.signed_in {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "Sign in first to sign a verification challenge." })),
        )
            .into_response();
    }
    let sig = pirate_block::sign_ed25519_message(&guard.identity.signing_key, body.message.as_bytes());
    Json(serde_json::json!({
        "success": true,
        "signer_pubkey": guard.node_id,
        "root_pubkey": guard.effective_root_pubkey(),
        "handle": guard.handle,
        "is_linked_device": guard.is_linked_device(),
        "signature_hex": to_hex(&sig),
    }))
    .into_response()
}

// ========================================================================= //
// NETWORK PEERING & PUBLIC NODE DISCOVERY HANDLERS                          //
// ========================================================================= //

pub async fn api_network_peers_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
) -> impl IntoResponse {
    let guard = state.lock().unwrap();
    let peers: Vec<serde_json::Value> = guard
        .dht
        .get_all_peer_health()
        .into_iter()
        .map(|p| {
            serde_json::json!({
                "address": p.address.to_string(),
                "score": p.score,
                "fail_count": p.fail_count,
                "last_seen": p.last_seen,
            })
        })
        .collect();
    let listen_addr = guard
        .transport
        .as_ref()
        .map(|t| t.local_addr().to_string())
        .unwrap_or_default();
    Json(serde_json::json!({
        "node_id": guard.node_id,
        "handle": guard.handle,
        "listen_addr": listen_addr,
        "public_addr": guard.public_addr,
        "peer_count": peers.len(),
        "peers": peers,
    }))
}

pub async fn api_network_connect_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<ConnectPeerRequest>,
) -> impl IntoResponse {
    match crate::net::connect_to_peer(&state, &body.address).await {
        Ok(addr) => Json(serde_json::json!({
            "success": true,
            "connected_peer": addr.to_string(),
        }))
        .into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({
                "success": false,
                "error": e,
            })),
        )
            .into_response(),
    }
}

pub async fn api_network_public_nodes_handler() -> impl IntoResponse {
    let nodes = crate::net::load_public_nodes();
    Json(serde_json::json!({
        "count": nodes.len(),
        "nodes": nodes,
    }))
}

pub async fn api_network_invite_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
) -> impl IntoResponse {
    let (handle, node_id, is_public, public_addr, tcp_port, peer_count) = {
        let guard = state.lock().unwrap();
        let port = guard
            .transport
            .as_ref()
            .map(|t| t.local_addr().port())
            .unwrap_or(9001);
        (
            guard.handle.clone(),
            guard.node_id.clone(),
            guard.is_public,
            guard.public_addr.clone(),
            port,
            guard.dht.peer_count(),
        )
    };

    let lan_addr = crate::stun::discover_lan_ip().map(|ip| format!("{}:{}", ip, tcp_port));
    let primary_join = public_addr
        .clone()
        .or_else(|| lan_addr.clone())
        .unwrap_or_else(|| format!("127.0.0.1:{}", tcp_port));

    Json(serde_json::json!({
        "handle": handle,
        "node_id": node_id,
        "is_public": is_public,
        "tcp_port": tcp_port,
        "lan_addr": lan_addr,
        "public_addr": public_addr,
        "peer_count": peer_count,
        "join_addr": primary_join,
        "join_command": format!("./start.sh --join {}", primary_join),
        "pirate_uri": format!("pirate://{}", primary_join),
    }))
}

pub async fn api_network_announce_public_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(entry): Json<pirate_block::PublicNodeEntry>,
) -> impl IntoResponse {
    if !entry.verify() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Invalid Ed25519 signature on PublicNodeEntry" })),
        )
            .into_response();
    }
    crate::net::record_public_node(&entry);
    let ann = TransportEvent::PublicNodeAnnounce {
        entry: entry.clone(),
    };
    broadcast_event(&state, &ann).await;
    Json(serde_json::json!({ "success": true, "recorded": entry.node_id })).into_response()
}

// ========================================================================= //
// PNS DOMAIN MANAGEMENT HANDLERS                                            //
// ========================================================================= //

pub async fn api_domains_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
) -> impl IntoResponse {
    let guard = state.lock().unwrap();
    let my_pubkey = guard.identity.signing_key.verifying_key().to_bytes();
    let all_claims = guard.vault.get_all_pns_claims().unwrap_or_default();

    let my_domains: Vec<_> = all_claims
        .iter()
        .filter(|c| c.owner_pubkey == my_pubkey)
        .map(|c| {
            serde_json::json!({
                "domain": c.handle,
                "is_primary": c.handle == guard.handle,
                "sequence": c.sequence,
                "timestamp": c.timestamp,
                "root_cid": to_hex(&c.hash),
                "owner_handle": guard.handle,
                "owner_pubkey": to_hex(&c.owner_pubkey),
            })
        })
        .collect();

    let network_domains: Vec<_> = all_claims
        .iter()
        .filter(|c| c.owner_pubkey != my_pubkey)
        .map(|c| {
            serde_json::json!({
                "domain": c.handle,
                "sequence": c.sequence,
                "timestamp": c.timestamp,
                "root_cid": to_hex(&c.hash),
                "owner_pubkey": to_hex(&c.owner_pubkey),
            })
        })
        .collect();

    Json(serde_json::json!({
        "my_identity": guard.handle,
        "my_pubkey": to_hex(&my_pubkey),
        "my_domains": my_domains,
        "network_domains": network_domains,
    }))
}

pub async fn api_domain_create_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(payload): Json<CreateDomainRequest>,
) -> Response {
    let domain: String = payload
        .domain_name
        .to_lowercase()
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == '-' || *c == '_')
        .collect();

    if domain.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "success": false,
                "error": "Domain name must contain alphanumeric characters, hyphens or underscores"
            })),
        )
            .into_response();
    }

    let domain_dir = std::path::Path::new("./site_in").join(&domain);
    if let Err(e) = std::fs::create_dir_all(&domain_dir) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "success": false,
                "error": format!("Failed to create directory: {}", e)
            })),
        )
            .into_response();
    }

    let index_file = domain_dir.join("index.html");
    if !index_file.exists() {
        let title = html_escape(&payload.title.unwrap_or_else(|| domain.clone()));
        let guard = state.lock().unwrap();
        let safe_handle = html_escape(&guard.handle);
        let starter_html = format!(
            "<!DOCTYPE html>\n<html>\n<head>\n    <meta charset=\"UTF-8\">\n    <title>{}</title>\n    <style>body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #121316; color: #eee; padding: 2.5rem; max-width: 800px; margin: auto; }} h1 {{ color: #5865f2; }}</style>\n</head>\n<body>\n    <h1>{}</h1>\n    <p>Hosted sovereignly by <strong>@{}</strong> on Pirate Radio.</p>\n    <p>Multi-file static website live on P2P mesh.</p>\n</body>\n</html>",
            title, title, safe_handle
        );
        let _ = std::fs::write(&index_file, starter_html);
    }

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "success": true,
            "domain": domain,
            "path": format!("./site_in/{}", domain),
            "url": format!("/{}", domain),
        })),
    )
        .into_response()
}

// ========================================================================= //
// CONTENT-ADDRESSED BLOB SERVING (WITH HTTP RANGE STREAMING FOR VIDEO/AUDIO)//
// ========================================================================= //

pub async fn blob_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    headers: HeaderMap,
    Path(cid_hex): Path<String>,
) -> Response {
    let clean_hex = cid_hex.trim();
    let target_cid = match parse_hex_32(clean_hex) {
        Some(cid) => cid,
        None => {
            return (
                StatusCode::BAD_REQUEST,
                format!("Invalid 64-character hex CID: '{}'", clean_hex),
            )
                .into_response()
        }
    };

    let etag_val = format!("\"{}\"", clean_hex);
    if let Some(inm) = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
    {
        let trimmed = inm.trim();
        if trimmed == etag_val || trimmed == clean_hex || trimmed == "*" {
            return (
                StatusCode::NOT_MODIFIED,
                [
                    (header::ETAG, etag_val),
                    (header::CACHE_CONTROL, "public, max-age=31536000, immutable".to_string()),
                ],
            )
                .into_response();
        }
    }

    let range_val = headers.get(header::RANGE).and_then(|v| v.to_str().ok());
    match crate::net::fetch_asset_range_on_demand(&state, target_cid, range_val).await {
        Ok(Some(slice)) => {
            let mime = slice
                .mime_hint
                .as_deref()
                .filter(|m| !m.is_empty())
                .unwrap_or_else(|| detect_mime(&slice.data))
                .to_string();

            if slice.is_partial {
                let content_range = format!("bytes {}-{}/{}", slice.start, slice.end, slice.total_len);
                let content_len = slice.data.len().to_string();
                return (
                    StatusCode::PARTIAL_CONTENT,
                    [
                        (header::CONTENT_TYPE, mime),
                        (header::ACCEPT_RANGES, "bytes".to_string()),
                        (header::CONTENT_RANGE, content_range),
                        (header::CONTENT_LENGTH, content_len),
                        (header::ETAG, etag_val),
                        (header::CACHE_CONTROL, "public, max-age=31536000, immutable".to_string()),
                        (header::CONTENT_SECURITY_POLICY, "sandbox".to_string()),
                        (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
                    ],
                    slice.data,
                )
                    .into_response();
            }

            return (
                [
                    (header::CONTENT_TYPE, mime),
                    (header::ACCEPT_RANGES, "bytes".to_string()),
                    (header::ETAG, etag_val),
                    (header::CACHE_CONTROL, "public, max-age=31536000, immutable".to_string()),
                    (header::CONTENT_SECURITY_POLICY, "sandbox".to_string()),
                    (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
                ],
                slice.data,
            )
                .into_response();
        }
        Err(total_len) => {
            return (
                StatusCode::RANGE_NOT_SATISFIABLE,
                [(header::CONTENT_RANGE, format!("bytes */{}", total_len))],
            )
                .into_response();
        }
        Ok(None) => {}
    }

    (
        StatusCode::GATEWAY_TIMEOUT,
        format!(
            "Content block '{}' is currently unreachable from swarm.",
            clean_hex
        ),
    )
        .into_response()
}

// ========================================================================= //
// CENTRAL THEME ENGINE & UNIFIED PERSISTENT NAVIGATION SHELL                //
// ========================================================================= //

const UI_THEME_CSS: &str = include_str!("apps/ui/theme.css");
const UI_SHELL_JS: &str = include_str!("apps/ui/shell.js");
const THEME_SETTING_KEY: &str = "ui_theme_v1";

pub async fn ui_theme_css_handler() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=300"),
        ],
        UI_THEME_CSS,
    )
}

pub async fn ui_shell_js_handler() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "application/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=300"),
        ],
        UI_SHELL_JS,
    )
}

pub async fn api_theme_get_handler(State(state): State<Arc<Mutex<NodeState>>>) -> impl IntoResponse {
    let saved = {
        let guard = state.lock().unwrap();
        guard
            .vault
            .get_local_setting(THEME_SETTING_KEY)
            .ok()
            .flatten()
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
    };
    if let Some(theme) = saved {
        Json(serde_json::json!({ "customized": true, "theme": theme }))
    } else {
        Json(serde_json::json!({
            "customized": false,
            "theme": {
                "preset": "citadel",
                "accent": "",
                "bg_mode": "none",
                "bg_preset": "aurora",
                "bg_url": "",
                "bg_blur": 0,
                "bg_dim": 55,
                "glass_alpha": 86,
                "font": "sans",
                "glow": true,
                "scanlines": false
            }
        }))
    }
}

pub async fn api_theme_set_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    let allowed_presets = ["citadel", "cyber", "phosphor", "corsair", "nordic", "parchment"];
    let preset = body
        .get("preset")
        .and_then(|v| v.as_str())
        .filter(|p| allowed_presets.contains(p))
        .unwrap_or("citadel");
    let accent = body
        .get("accent")
        .and_then(|v| v.as_str())
        .filter(|a| a.len() == 7 && a.starts_with('#') && a[1..].chars().all(|c| c.is_ascii_hexdigit()))
        .unwrap_or("");
    let bg_mode = match body.get("bg_mode").and_then(|v| v.as_str()).unwrap_or("none") {
        "preset" => "preset",
        "custom" => "custom",
        _ => "none",
    };
    let bg_preset = match body.get("bg_preset").and_then(|v| v.as_str()).unwrap_or("aurora") {
        "sunset" => "sunset",
        "deep-sea" => "deep-sea",
        "void-pulse" => "void-pulse",
        _ => "aurora",
    };
    let bg_url = body
        .get("bg_url")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|u| {
            u.is_empty()
                || (u.starts_with("/blob/") && u.len() == 70 && u[6..].chars().all(|c| c.is_ascii_hexdigit()))
                || ((u.starts_with("https://") || u.starts_with("http://"))
                    && u.len() <= 512
                    && !u.contains('"')
                    && !u.contains('\'')
                    && !u.contains('<')
                    && !u.contains('>'))
        })
        .unwrap_or("");
    let bg_blur = body.get("bg_blur").and_then(|v| v.as_u64()).unwrap_or(0).min(24);
    let bg_dim = body.get("bg_dim").and_then(|v| v.as_u64()).unwrap_or(55).min(90);
    let glass_alpha = body.get("glass_alpha").and_then(|v| v.as_u64()).unwrap_or(86).clamp(45, 98);
    let font = match body.get("font").and_then(|v| v.as_str()).unwrap_or("sans") {
        "mono" => "mono",
        "serif" => "serif",
        _ => "sans",
    };
    let glow = body.get("glow").and_then(|v| v.as_bool()).unwrap_or(true);
    let scanlines = body.get("scanlines").and_then(|v| v.as_bool()).unwrap_or(false);

    let clean = serde_json::json!({
        "preset": preset,
        "accent": accent,
        "bg_mode": bg_mode,
        "bg_preset": bg_preset,
        "bg_url": bg_url,
        "bg_blur": bg_blur,
        "bg_dim": bg_dim,
        "glass_alpha": glass_alpha,
        "font": font,
        "glow": glow,
        "scanlines": scanlines
    });
    let json_str = serde_json::to_string(&clean).unwrap_or_default();
    let guard = state.lock().unwrap();
    let _ = guard.vault.set_local_setting(THEME_SETTING_KEY, &json_str);
    Json(serde_json::json!({ "success": true, "theme": clean }))
}

// ========================================================================= //
// GATEWAY PORTAL HOME & PEER-HOSTED APPS LAUNCHER                           //
// ========================================================================= //

pub async fn portal_home_handler(State(state): State<Arc<Mutex<NodeState>>>) -> impl IntoResponse {
    let (my_handle, my_pubkey, claims, stats, peer_count, listen_addr, anonymous_mode, public_gateway) = {
        let guard = state.lock().unwrap();
        let pk = guard.identity.signing_key.verifying_key().to_bytes();
        let all_claims = guard.vault.get_all_pns_claims().unwrap_or_default();
        let st = guard.stats();
        let pc = guard.dht.peer_count();
        let la = guard
            .transport
            .as_ref()
            .map(|t| t.local_addr().to_string())
            .unwrap_or_else(|| "offline".to_string());
        (
            guard.handle.clone(),
            pk,
            all_claims,
            st,
            pc,
            la,
            guard.anonymous_mode,
            guard.public_gateway,
        )
    };

    let mode_banner_html = if anonymous_mode && public_gateway {
        "<div style='background: rgba(88, 101, 242, 0.16); border: 1px solid #5865f2; color: #dbe1ff; border-radius: 10px; padding: 12px 16px; margin-bottom: 1.4rem; font-size: 0.9rem; line-height: 1.5;'>\
            <strong>🌐 Public Anonymous Read-Only Gateway</strong> — You are browsing the decentralized Pirate Radio swarm over the public web. Posting, chat, DMs, and identity controls are disabled on this relay. <strong>Run your own local Pirate Radio node</strong> to participate with a sovereign identity.\
        </div>"
    } else if anonymous_mode {
        "<div style='background: rgba(240, 178, 50, 0.14); border: 1px solid #f0b232; color: #fbe3a8; border-radius: 10px; padding: 12px 16px; margin-bottom: 1.4rem; font-size: 0.9rem; line-height: 1.5;'>\
            <strong>🕵️ Anonymous Transport Relay Mode</strong> — Forwarding encrypted mesh traffic, gossip, and offline mailboxes with zero personal identity.\
        </div>"
    } else {
        ""
    };

    let mut apps_html = String::from("<div style='display: grid; grid-template-columns: repeat(auto-fill, minmax(240px, 1fr)); gap: 12px;'>");
    for app in crate::apps::catalog() {
        apps_html.push_str(&format!(
            "<a href='{}' style='text-decoration: none; background: #1e1f22; border: 1px solid #3f4147; border-radius: 8px; padding: 14px; display: flex; flex-direction: column; gap: 6px; color: inherit;'>\
                <div style='display: flex; align-items: center; gap: 10px;'>\
                    <span style='font-size: 1.5rem;'>{}</span>\
                    <div>\
                        <div style='color: #f2f3f5; font-weight: 700; font-size: 1rem;'>{}</div>\
                        <div style='color: #5865f2; font-size: 0.72rem; font-weight: 600; text-transform: uppercase;'>{}</div>\
                    </div>\
                </div>\
                <div style='color: #949ba4; font-size: 0.82rem; line-height: 1.4;'>{}</div>\
            </a>",
            html_escape(app.route),
            app.icon,
            html_escape(app.name),
            html_escape(app.category),
            html_escape(app.tagline)
        ));
    }
    apps_html.push_str("</div>");

    let mut my_claims = Vec::new();
    let mut other_claims = Vec::new();
    for claim in claims {
        if claim.owner_pubkey == my_pubkey {
            my_claims.push(claim);
        } else {
            other_claims.push(claim);
        }
    }

    let mut my_sites_html = String::new();
    if my_claims.is_empty() {
        my_sites_html.push_str("<p style='color: #949ba4;'>No domains hosted yet. Create one below or add folders in <code>./site_in/&lt;domain&gt;/</code>.</p>");
    } else {
        my_sites_html.push_str("<div style='display: grid; grid-template-columns: repeat(auto-fill, minmax(280px, 1fr)); gap: 14px;'>");
        for claim in my_claims {
            let cid_prefix = &to_hex(&claim.hash)[..16];
            let is_primary = claim.handle == my_handle;
            let badge = if is_primary {
                "<span style='background: rgba(35, 165, 90, 0.15); color: #23a55a; font-size: 0.75rem; font-weight: 700; padding: 2px 6px; border-radius: 4px;'>PRIMARY</span>"
            } else {
                "<span style='background: rgba(88, 101, 242, 0.15); color: #5865f2; font-size: 0.75rem; font-weight: 700; padding: 2px 6px; border-radius: 4px;'>DOMAIN</span>"
            };
            let safe_handle = html_escape(&claim.handle);
            my_sites_html.push_str(&format!(
                "<div style='background: #2b2d31; border: 1px solid #3f4147; border-radius: 8px; padding: 14px; display: flex; flex-direction: column; gap: 8px;'>\
                    <div style='display: flex; justify-content: space-between; align-items: center;'>\
                        <a href='/{}' style='color: #5865f2; font-size: 1.15rem; font-weight: 700; text-decoration: none;'>/{}</a>\
                        {}\
                    </div>\
                    <div style='color: #949ba4; font-size: 0.8rem;'>Path: <code>./site_in/{}/</code></div>\
                    <div style='color: #949ba4; font-size: 0.8rem; font-family: monospace;'>Root CID: {}... (Seq: {})</div>\
                    <a href='/{}' style='display: inline-block; background: #383a40; color: #f2f3f5; text-align: center; padding: 6px 12px; border-radius: 4px; text-decoration: none; font-size: 0.85rem; font-weight: 600; margin-top: 4px;'>Browse Site</a>\
                </div>",
                safe_handle, safe_handle, badge, safe_handle, cid_prefix, claim.sequence, safe_handle
            ));
        }
        my_sites_html.push_str("</div>");
    }

    let mut swarm_sites_html = String::new();
    if other_claims.is_empty() {
        swarm_sites_html.push_str("<p style='color: #949ba4;'>No external peer domains currently registered in local vault.</p>");
    } else {
        swarm_sites_html.push_str("<div style='display: grid; grid-template-columns: repeat(auto-fill, minmax(280px, 1fr)); gap: 14px;'>");
        for claim in other_claims {
            let cid_prefix = &to_hex(&claim.hash)[..16];
            let owner_prefix = &to_hex(&claim.owner_pubkey)[..12];
            let safe_handle = html_escape(&claim.handle);
            swarm_sites_html.push_str(&format!(
                "<div style='background: #2b2d31; border: 1px solid #3f4147; border-radius: 8px; padding: 14px; display: flex; flex-direction: column; gap: 8px;'>\
                    <div style='display: flex; justify-content: space-between; align-items: center;'>\
                        <a href='/{}' style='color: #5865f2; font-size: 1.15rem; font-weight: 700; text-decoration: none;'>/{}</a>\
                        <span style='background: rgba(148, 155, 164, 0.15); color: #949ba4; font-size: 0.75rem; font-weight: 700; padding: 2px 6px; border-radius: 4px;'>Seq: {}</span>\
                    </div>\
                    <div style='color: #949ba4; font-size: 0.8rem;'>Owner: <code>{}...</code></div>\
                    <div style='color: #949ba4; font-size: 0.8rem; font-family: monospace;'>Root CID: {}...</div>\
                    <a href='/{}' style='display: inline-block; background: #383a40; color: #f2f3f5; text-align: center; padding: 6px 12px; border-radius: 4px; text-decoration: none; font-size: 0.85rem; font-weight: 600; margin-top: 4px;'>Browse Site</a>\
                </div>",
                safe_handle, safe_handle, claim.sequence, owner_prefix, cid_prefix, safe_handle
            ));
        }
        swarm_sites_html.push_str("</div>");
    }

    let safe_my_handle = html_escape(&my_handle);
    let html = format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Pirate Radio Gateway • Peer-Hosted Web &amp; Apps</title>
    <link rel="stylesheet" href="/ui/theme.css">
    <script src="/ui/shell.js" defer></script>
    <style>
        body {{
            font-family: var(--pr-font, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif);
            background: var(--pr-bg, #1e1f22);
            color: var(--pr-text, #dbdee1);
            margin: 0;
        }}
        .container {{ max-width: 1080px; margin: 0 auto; padding: 1.6rem 1.25rem 2.5rem; }}
        .header {{ display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 12px; margin-bottom: 1.5rem; border-bottom: 1px solid var(--pr-border, #313338); padding-bottom: 1rem; }}
        h1 {{ color: var(--pr-text-strong, #f2f3f5); font-size: 1.6rem; font-weight: 700; margin: 0; }}
        .card {{ background: var(--pr-surface, #2b2d31); border: 1px solid var(--pr-border, #3f4147); padding: 1.4rem; border-radius: 10px; margin-bottom: 1.4rem; }}
        .search-box {{ display: flex; gap: 8px; margin: 1.2rem 0; }}
        .search-input, .domain-input {{ flex: 1; min-width: 180px; padding: 10px 14px; background: var(--pr-input-bg, #1e1f22); border: 1px solid var(--pr-border, #3f4147); border-radius: 6px; color: var(--pr-text-strong, #fff); font-size: 14px; outline: none; }}
        .search-input:focus, .domain-input:focus {{ border-color: var(--pr-accent, #5865f2); }}
        .search-btn {{ background: var(--pr-accent, #5865f2); color: #fff; border: none; padding: 10px 20px; border-radius: 6px; font-weight: 600; cursor: pointer; }}
        .domain-btn {{ background: #23a55a; color: #fff; border: none; padding: 10px 20px; border-radius: 6px; font-weight: 600; cursor: pointer; }}
        .btn-link {{ background: var(--pr-surface-2, #383a40); color: var(--pr-text-strong, #f2f3f5); padding: 8px 16px; border-radius: 6px; text-decoration: none; font-size: 0.9rem; font-weight: 600; }}
        code {{ background: var(--pr-input-bg, #1e1f22); padding: 2px 6px; border-radius: 4px; color: var(--pr-text-strong, #f2f3f5); font-family: monospace; font-size: 0.85rem; }}
        .domain-form {{ display: flex; gap: 10px; flex-wrap: wrap; margin-top: 10px; }}
    </style>
</head>
<body data-pr-app="portal">
    <div class="container">
        <div class="header">
            <div>
                <h1>🏴‍☠️ Pirate Radio Gateway</h1>
                <div style="color: #949ba4; font-size: 0.9rem; margin-top: 4px;">
                    Identity: <strong>@{my_handle}</strong> • Mesh: <code>{listen_addr}</code> • Connected Peers: <strong style="color:#23a55a;">{peer_count}</strong>
                </div>
            </div>
            <div style="display: flex; gap: 10px;">
                <a href="/" class="btn-link" style="background: #5865f2;">Open Swarm Spaces 💬</a>
                <a href="/search" class="btn-link">Offline Search 🔍</a>
            </div>
        </div>

        <form action="/search" method="GET" class="search-box">
            <input type="text" name="q" placeholder="Full-text search decentralized vault..." class="search-input">
            <button type="submit" class="search-btn">Search Vault</button>
        </form>

        {mode_banner_html}
        <div class="card">
            <h2 style="font-size: 1.2rem; color: #f2f3f5; margin-top: 0; margin-bottom: 0.8rem;">Peer-Hosted System Apps</h2>
            {apps_html}
        </div>

        <div class="card">
            <h2 style="font-size: 1.1rem; color: #f2f3f5; margin-top: 0; margin-bottom: 0.4rem;">Connect to a Peer or Invite Friends</h2>
            <p style="color: #949ba4; font-size: 0.84rem; margin-top: 0; margin-bottom: 0.7rem;">
                Paste a friend's address (<code>host:9001</code>, <code>pirate://...</code>, or LAN IP) to join their swarm, or copy your invite command below.
            </p>
            <div class="domain-form">
                <input type="text" id="peer-addr-input" placeholder="pirate://seed.example.org:9001 or 192.168.1.50:9001" class="domain-input">
                <button type="button" class="search-btn" id="peer-connect-btn">Join Network</button>
            </div>
            <div id="peer-connect-status" style="margin-top: 8px; font-size: 0.85rem;"></div>
            <div id="invite-box" style="margin-top: 12px; padding-top: 12px; border-top: 1px solid #3f4147; display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px;">
                <div style="font-size: 0.83rem; color: #949ba4;">
                    Invite friends: <code id="invite-cmd-code">loading...</code>
                </div>
                <button type="button" class="btn-link" id="copy-invite-btn" style="border: 1px solid #4e5058; cursor: pointer;">📋 Copy Join Command</button>
            </div>
        </div>

        <div class="card">
            <h2 style="font-size: 1.2rem; color: #f2f3f5; margin-top: 0; margin-bottom: 0.4rem;">Host a New Sovereign Domain</h2>
            <p style="color: #949ba4; font-size: 0.85rem; margin-bottom: 0.8rem;">
                Bind a unique static website domain to your cryptographic identity (<strong>@{my_handle}</strong>) in <code>./site_in/&lt;domain&gt;/</code>.
            </p>
            <div class="domain-form">
                <input type="text" id="dom-name" placeholder="domain-name (e.g. my-arcade, pirate-blog)" class="domain-input">
                <input type="text" id="dom-title" placeholder="Site Title (optional)" class="domain-input">
                <button type="button" class="domain-btn" id="dom-submit">Host Domain</button>
            </div>
            <div id="dom-status" style="margin-top: 8px; font-size: 0.85rem;"></div>
        </div>

        <div class="card">
            <h2 style="font-size: 1.2rem; color: #f2f3f5; margin-top: 0; margin-bottom: 1rem;">Domains Hosted by @{my_handle}</h2>
            {my_sites_html}
        </div>

        <div class="card">
            <h2 style="font-size: 1.2rem; color: #f2f3f5; margin-top: 0; margin-bottom: 1rem;">Swarm Peer Domains</h2>
            {swarm_sites_html}
        </div>

        <div class="card" style="font-size: 0.9rem; color: #949ba4; line-height: 1.6;">
            <strong style="color: #f2f3f5;">Node Telemetry:</strong>
            Identity: <code style="color: #23a55a;">@{my_handle}</code> |
            Cached Blocks: <code style="color: #23a55a;">{blocks}</code> |
            Vault Size: <code style="color: #23a55a;">{vault_kb} KB</code> |
            Peers: <code style="color: #23a55a;">{peer_count}</code>
            &nbsp;·&nbsp; <a href="/storage" style="color: #5865f2; font-weight: 700; text-decoration: none;">💾 Manage Vault Storage &amp; Sneakernet →</a>
        </div>
    </div>

    <script>
        fetch('/api/network/invite').then(r => r.json()).then(inv => {{
            const codeEl = document.getElementById('invite-cmd-code');
            const copyBtn = document.getElementById('copy-invite-btn');
            if (codeEl && inv.join_command) {{
                codeEl.textContent = inv.join_command;
                copyBtn.onclick = () => {{
                    navigator.clipboard.writeText(inv.join_command);
                    copyBtn.textContent = '✅ Copied!';
                    setTimeout(() => copyBtn.textContent = '📋 Copy Join Command', 1800);
                }};
            }}
        }}).catch(() => {{}});

        document.getElementById('peer-connect-btn').onclick = async () => {{
            const addr = document.getElementById('peer-addr-input').value.trim();
            const st = document.getElementById('peer-connect-status');
            if (!addr) return;
            st.textContent = 'Shaking hands over TCP mesh...';
            st.style.color = '#949ba4';
            try {{
                const res = await fetch('/api/network/connect', {{
                    method: 'POST',
                    headers: {{ 'Content-Type': 'application/json' }},
                    body: JSON.stringify({{ address: addr }})
                }});
                const data = await res.json();
                if (data.success) {{
                    st.textContent = `Connected to ${{data.connected_peer}}! Syncing peers, PNS claims & apps...`;
                    st.style.color = '#23a55a';
                    setTimeout(() => window.location.reload(), 1200);
                }} else {{
                    st.textContent = data.error || 'Connection failed';
                    st.style.color = '#f23f43';
                }}
            }} catch (e) {{
                st.textContent = 'Request failed';
                st.style.color = '#f23f43';
            }}
        }};

        document.getElementById('dom-submit').onclick = async () => {{
            const name = document.getElementById('dom-name').value.trim();
            const title = document.getElementById('dom-title').value.trim();
            const statusEl = document.getElementById('dom-status');
            if (!name) return;
            statusEl.textContent = "Creating domain...";
            statusEl.style.color = "#949ba4";
            try {{
                const res = await fetch('/api/domains/create', {{
                    method: 'POST',
                    headers: {{ 'Content-Type': 'application/json' }},
                    body: JSON.stringify({{ domain_name: name, title: title || name }})
                }});
                const data = await res.json();
                if (data.success) {{
                    statusEl.textContent = `Success! Domain created at ${{data.path}}. Multi-domain watcher is mining genesis claim.`;
                    statusEl.style.color = "#23a55a";
                    setTimeout(() => window.location.reload(), 1500);
                }} else {{
                    statusEl.textContent = data.error || "Failed to create domain.";
                    statusEl.style.color = "#f23f43";
                }}
            }} catch (e) {{
                statusEl.textContent = "Error communicating with node.";
                statusEl.style.color = "#f23f43";
            }}
        }};
    </script>
</body>
</html>
"##,
        my_handle = safe_my_handle,
        mode_banner_html = mode_banner_html,
        listen_addr = html_escape(&listen_addr),
        peer_count = peer_count,
        apps_html = apps_html,
        my_sites_html = my_sites_html,
        swarm_sites_html = swarm_sites_html,
        blocks = stats.block_count,
        vault_kb = stats.vault_size_bytes / 1024,
    );

    Html(html)
}

// ========================================================================= //
// GLOBAL CROSS-APP SEARCH, NOTIFICATIONS & VAULT STORAGE / SNEAKERNET UI    //
// ========================================================================= //

#[derive(Debug, Clone, Serialize)]
pub struct GlobalSearchHit {
    pub app: String,
    pub icon: String,
    pub title: String,
    pub snippet: String,
    pub author: String,
    pub url: String,
    pub created_at: u64,
}

fn collect_global_app_hits(guard: &NodeState, raw_query: &str) -> Vec<GlobalSearchHit> {
    let q = raw_query.trim().to_lowercase();
    if q.is_empty() {
        return Vec::new();
    }
    let prefs = crate::apps::curation::load_prefs(&guard.vault);
    let mut hits = Vec::new();

    // 1. Peer-hosted AppRecords across all apps
    let app_specs: &[(&str, &str, &str, &str, &str)] = &[
        ("tube", "video", "PirateTube", "📺", "/apps/tube"),
        ("sound", "track", "SoundWave", "🎵", "/apps/sound"),
        ("cove", "post", "The Cove", "🏴‍☠️", "/apps/cove"),
        ("wiki", "article", "PiratePedia", "📚", "/apps/wiki"),
        ("forge", "repo", "PirateForge", "⚒️", "/apps/forge"),
        ("tomatoes", "title", "Rotten Barnacles", "🦪", "/apps/tomatoes"),
        ("stash", "file", "TreasureStash", "📦", "/apps/stash"),
        ("paste", "snippet", "DeadDrop", "📋", "/apps/paste"),
    ];

    for &(app_id, kind, label, icon, base_url) in app_specs {
        let recs = guard
            .vault
            .get_app_records(app_id, kind, 250)
            .unwrap_or_default();
        for rec in recs {
            let pk_hex = to_hex(&rec.author_pubkey);
            if crate::apps::curation::is_user_blocked(&prefs, &pk_hex, &rec.author_handle) {
                continue;
            }
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&rec.payload_json) else {
                continue;
            };
            // Skip unlisted DeadDrop snippets in global search
            if app_id == "paste" && v.get("unlisted").and_then(|b| b.as_bool()).unwrap_or(false) {
                continue;
            }
            let title = v
                .get("title")
                .or_else(|| v.get("name"))
                .or_else(|| v.get("filename"))
                .and_then(|s| s.as_str())
                .unwrap_or(&rec.record_key)
                .to_string();
            let desc = v
                .get("description")
                .or_else(|| v.get("body"))
                .or_else(|| v.get("content"))
                .or_else(|| v.get("synopsis"))
                .or_else(|| v.get("artist"))
                .and_then(|s| s.as_str())
                .unwrap_or("")
                .to_string();
            let hay = format!("{} {} {}", title, desc, rec.author_handle).to_lowercase();
            if !hay.contains(&q) {
                continue;
            }
            let url = if app_id == "paste" {
                format!("{}?id={}", base_url, to_hex(&rec.id))
            } else {
                base_url.to_string()
            };
            hits.push(GlobalSearchHit {
                app: label.to_string(),
                icon: icon.to_string(),
                title,
                snippet: desc.chars().take(160).collect(),
                author: rec.author_handle,
                url,
                created_at: rec.created_at,
            });
        }
    }

    // 2. Tortuga public dispatches
    if let Ok(posts) = guard.vault.get_tortuga_firehose(200, None) {
        for p in posts {
            let pk_hex = to_hex(&p.author_pubkey);
            if crate::apps::curation::is_user_blocked(&prefs, &pk_hex, &p.author_handle) {
                continue;
            }
            if p.content.to_lowercase().contains(&q) || p.author_handle.to_lowercase().contains(&q)
            {
                hits.push(GlobalSearchHit {
                    app: "Tortuga".to_string(),
                    icon: "🦜".to_string(),
                    title: format!("Dispatch by @{}", p.author_handle),
                    snippet: p.content.chars().take(180).collect(),
                    author: p.author_handle,
                    url: "/#tortuga".to_string(),
                    created_at: p.created_at,
                });
            }
        }
    }

    hits.sort_by_key(|h| std::cmp::Reverse(h.created_at));
    hits.truncate(60);
    hits
}

pub async fn api_global_search_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Query(params): Query<SearchQuery>,
) -> impl IntoResponse {
    let raw_query = params.q.unwrap_or_default().trim().to_string();
    let (app_hits, site_hits) = {
        let guard = state.lock().unwrap();
        let apps = collect_global_app_hits(&guard, &raw_query);
        let fts = sanitize_fts_query(&raw_query);
        let claims = guard.vault.get_all_pns_claims().unwrap_or_default();
        let mut cid_to_handles: HashMap<[u8; 32], Vec<String>> = HashMap::new();
        for c in claims {
            cid_to_handles.entry(c.hash).or_default().push(c.handle);
        }
        let sites: Vec<serde_json::Value> = if fts.is_empty() {
            Vec::new()
        } else {
            guard
                .vault
                .search_text(&fts)
                .unwrap_or_default()
                .into_iter()
                .take(25)
                .map(|b| {
                    let cid_hex = to_hex(&b.cid);
                    let handles = cid_to_handles.get(&b.cid).cloned().unwrap_or_default();
                    let preview: String = String::from_utf8_lossy(&b.data)
                        .chars()
                        .take(180)
                        .collect();
                    serde_json::json!({
                        "cid": cid_hex,
                        "handles": handles,
                        "url": handles.first().map(|h| format!("/{}", h)).unwrap_or_else(|| format!("/blob/{}", cid_hex)),
                        "snippet": preview,
                    })
                })
                .collect()
        };
        (apps, sites)
    };

    Json(serde_json::json!({
        "query": raw_query,
        "app_count": app_hits.len(),
        "site_count": site_hits.len(),
        "app_results": app_hits,
        "site_results": site_hits,
    }))
}

pub async fn api_notifications_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
) -> impl IntoResponse {
    let now = crate::devices::now_unix_secs();
    let guard = state.lock().unwrap();
    if !guard.signed_in {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "Sign in to view notifications." })),
        )
            .into_response();
    }

    let mut items: Vec<serde_json::Value> = Vec::new();
    let root_pk = guard.effective_root_pubkey();
    let my_pk_hex = guard.node_id.clone();

    // 1. Incoming multi-device pairing requests (root only)
    if !guard.is_linked_device() {
        for req in crate::devices::list_incoming_pair_requests(
            &guard.vault,
            &root_pk,
            &guard.handle,
            now,
        ) {
            items.push(serde_json::json!({
                "kind": "pair_request",
                "icon": "📱",
                "title": format!("Device Pairing Request: {}", req.device_name),
                "body": format!("Verify SAS code {} in Linked Devices to approve.", req.sas_code),
                "url": "#devices",
                "timestamp": req.created_at,
            }));
        }
    }

    // 2. Unread direct messages & <handle>@pirate.radio mail (friends AND non-friends!)
    if let Ok(dms) = guard.vault.get_all_direct_messages_for_user(&my_pk_hex, 50) {
        for dm in dms {
            if !dm.is_read && dm.from_pubkey != my_pk_hex {
                let (subj, body) = crate::apps::inbox::decode_mail_payload(&dm.content);
                let title = if let Some(s) = subj {
                    format!("Mail from {}: {}", crate::apps::inbox::format_pirate_address(&dm.from_handle), s)
                } else {
                    format!("Direct Message from @{}", dm.from_handle.trim_start_matches('@'))
                };
                items.push(serde_json::json!({
                    "kind": "dm",
                    "icon": "📧",
                    "title": title,
                    "body": body.chars().take(120).collect::<String>(),
                    "url": "/inbox",
                    "timestamp": dm.timestamp / 1000,
                }));
            }
        }
    }

    // 3. Recent replies on your PirateTube videos & Cove posts
    let my_video_ids: std::collections::HashSet<String> = guard
        .vault
        .get_app_records("tube", "video", 100)
        .unwrap_or_default()
        .into_iter()
        .filter(|r| to_hex(&r.author_pubkey) == my_pk_hex)
        .map(|r| to_hex(&r.id))
        .collect();
    if !my_video_ids.is_empty() {
        for c in guard
            .vault
            .get_app_records("tube", "comment", 100)
            .unwrap_or_default()
        {
            if my_video_ids.contains(&c.record_key) && to_hex(&c.author_pubkey) != my_pk_hex {
                let text = serde_json::from_str::<serde_json::Value>(&c.payload_json)
                    .ok()
                    .and_then(|v| {
                        v.get("body")
                            .or_else(|| v.get("text"))
                            .and_then(|s| s.as_str())
                            .map(String::from)
                    })
                    .unwrap_or_default();
                items.push(serde_json::json!({
                    "kind": "reply",
                    "icon": "💬",
                    "title": format!("@{} commented on your PirateTube video", c.author_handle),
                    "body": text.chars().take(120).collect::<String>(),
                    "url": "/apps/tube",
                    "timestamp": c.created_at,
                }));
            }
        }
    }

    // 4. Recent uploads from creators you subscribed to on PirateTube (newest-first dedup)
    let mut sub_seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut sub_creators: std::collections::HashSet<String> = std::collections::HashSet::new();
    for s in guard
        .vault
        .get_app_records("tube", "subscribe", 200)
        .unwrap_or_default()
    {
        if to_hex(&s.author_pubkey) == my_pk_hex && sub_seen.insert(s.record_key.clone()) {
            let active = serde_json::from_str::<serde_json::Value>(&s.payload_json)
                .ok()
                .and_then(|v| {
                    v.get("subscribed")
                        .or_else(|| v.get("active"))
                        .and_then(|b| b.as_bool())
                })
                .unwrap_or(true);
            if active {
                sub_creators.insert(s.record_key);
            }
        }
    }
    if !sub_creators.is_empty() {
        for v in guard
            .vault
            .get_app_records("tube", "video", 60)
            .unwrap_or_default()
        {
            let author_pk = to_hex(&v.author_pubkey);
            if sub_creators.contains(&author_pk) && author_pk != my_pk_hex {
                let title = serde_json::from_str::<serde_json::Value>(&v.payload_json)
                    .ok()
                    .and_then(|j| j.get("title").and_then(|s| s.as_str()).map(String::from))
                    .unwrap_or_else(|| "New Video".to_string());
                items.push(serde_json::json!({
                    "kind": "subscription",
                    "icon": "📺",
                    "title": format!("@{} uploaded: {}", v.author_handle, title),
                    "body": "New upload from a subscribed creator",
                    "url": "/apps/tube",
                    "timestamp": v.created_at,
                }));
            }
        }
    }

    items.sort_by(|a, b| {
        b.get("timestamp")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
            .cmp(&a.get("timestamp").and_then(|v| v.as_u64()).unwrap_or(0))
    });
    items.truncate(30);

    Json(serde_json::json!({
        "count": items.len(),
        "notifications": items,
    }))
    .into_response()
}

pub async fn api_storage_stats_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
) -> impl IntoResponse {
    let (used_bytes, max_bytes, blocks_meta, (pinned_count, pinned_bytes, unpinned_count, unpinned_bytes)) = {
        let guard = state.lock().unwrap();
        let used = guard.vault.current_size().unwrap_or(0);
        let max_b = guard.vault.max_capacity_bytes();
        let metas = guard.vault.list_blocks_metadata(100).unwrap_or_default();
        let breakdown = guard
            .vault
            .get_storage_pin_breakdown()
            .unwrap_or((0, 0, 0, 0));
        (used, max_b, metas, breakdown)
    };

    let blocks: Vec<serde_json::Value> = blocks_meta
        .into_iter()
        .map(|m| {
            serde_json::json!({
                "cid": to_hex(&m.cid),
                "size_bytes": m.size_bytes,
                "pinned": m.pinned,
                "last_accessed": m.last_accessed,
            })
        })
        .collect();

    let list_dir_files = |dir: &str| -> Vec<String> {
        std::fs::read_dir(dir)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                if p.is_file() {
                    p.file_name().map(|n| n.to_string_lossy().to_string())
                } else {
                    None
                }
            })
            .collect()
    };

    Json(serde_json::json!({
        "used_bytes": used_bytes,
        "max_capacity_bytes": max_bytes,
        "max_cache_mb": max_bytes / (1024 * 1024),
        "pinned_count": pinned_count,
        "pinned_bytes": pinned_bytes,
        "unpinned_count": unpinned_count,
        "unpinned_bytes": unpinned_bytes,
        "blocks": blocks,
        "radio_out_files": list_dir_files("./radio_out"),
        "radio_in_files": list_dir_files("./radio_in"),
    }))
}

pub async fn api_storage_pin_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<StoragePinBody>,
) -> impl IntoResponse {
    let Some(cid) = parse_hex_32(&body.cid) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "success": false, "error": "Invalid 64-char hex CID" })),
        )
            .into_response();
    };
    let res = {
        let guard = state.lock().unwrap();
        guard.vault.set_block_pin_status(&cid, body.pinned)
    };
    match res {
        Ok(()) => Json(serde_json::json!({
            "success": true,
            "cid": body.cid,
            "pinned": body.pinned,
        }))
        .into_response(),
        Err(e) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "success": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

pub async fn api_storage_prune_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
) -> impl IntoResponse {
    let res = {
        let mut guard = state.lock().unwrap();
        guard.vault.prune_unpinned_blocks()
    };
    match res {
        Ok((deleted_count, freed_bytes)) => Json(serde_json::json!({
            "success": true,
            "deleted_count": deleted_count,
            "freed_bytes": freed_bytes,
        }))
        .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "success": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

pub async fn api_storage_quota_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<StorageQuotaBody>,
) -> impl IntoResponse {
    let mb = body.max_cache_mb.clamp(16, 1024 * 1024);
    let bytes = mb * 1024 * 1024;
    {
        let mut guard = state.lock().unwrap();
        guard.vault.set_max_capacity_bytes(bytes);
    }
    Json(serde_json::json!({
        "success": true,
        "max_cache_mb": mb,
        "max_capacity_bytes": bytes,
    }))
}

pub async fn api_storage_sneakernet_export_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
) -> impl IntoResponse {
    let _ = std::fs::create_dir_all("./radio_out");
    let cfg = crate::config::Config::load_or_create("config.toml").unwrap_or_default();
    let ts = crate::devices::now_unix_secs();
    let filename = format!("pirate_bundle_{}.radio", ts);
    match crate::sneakernet::SneakernetEngine::create_bundle(&state, &cfg, Vec::new(), &filename) {
        Ok(path) => Json(serde_json::json!({
            "success": true,
            "file_path": path,
            "filename": filename,
        }))
        .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "success": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

pub async fn api_storage_sneakernet_import_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
) -> impl IntoResponse {
    let processed_dir = std::path::Path::new("./radio_in/processed");
    let _ = std::fs::create_dir_all(processed_dir);
    let mut bundles_imported = 0usize;
    let mut items_imported = 0usize;
    if let Ok(entries) = std::fs::read_dir("./radio_in") {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() && path.extension().and_then(|s| s.to_str()) == Some("radio") {
                if let Ok(count) = crate::sneakernet::SneakernetEngine::ingest_bundle(&state, &path)
                {
                    bundles_imported += 1;
                    items_imported += count;
                    if let Some(fname) = path.file_name() {
                        let dest = processed_dir.join(fname);
                        if std::fs::rename(&path, &dest).is_err() {
                            let _ = std::fs::remove_file(&path);
                        }
                    }
                }
            }
        }
    }
    Json(serde_json::json!({
        "success": true,
        "bundles_imported": bundles_imported,
        "items_imported": items_imported,
    }))
}

pub async fn storage_ui_handler() -> impl IntoResponse {
    Html(r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Vault Storage &amp; Sneakernet • Pirate Radio</title>
<link rel="stylesheet" href="/ui/theme.css">
<script src="/ui/shell.js" defer></script>
<style>
  body { font-family: var(--pr-font, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif); background: var(--pr-bg, #1e1f22); color: var(--pr-text, #dbdee1); margin: 0; }
  .wrap { max-width: 960px; margin: 0 auto; padding: 24px 16px; }
  .top { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; margin-bottom: 20px; }
  .card { background: var(--pr-surface, #2b2d31); border: 1px solid var(--pr-border, #3f4147); border-radius: 12px; padding: 18px; margin-bottom: 16px; }
  .btn { background: var(--pr-accent, #5865f2); color: #fff; border: none; border-radius: 7px; padding: 8px 14px; font-weight: 700; cursor: pointer; font-size: 13px; text-decoration: none; display: inline-block; }
  .btn.sec { background: var(--pr-surface-2, #383a40); color: var(--pr-text-strong, #f2f3f5); }
  .btn.danger { background: rgba(242,63,67,0.2); border: 1px solid #f23f43; color: #ff9c9e; }
  .bar-bg { height: 12px; background: var(--pr-input-bg, #15171c); border-radius: 999px; overflow: hidden; margin: 10px 0; }
  .bar-fill { height: 100%; background: linear-gradient(90deg, #23a55a, var(--pr-accent, #5865f2)); width: 0%; transition: width 0.3s; }
  .row { display: flex; justify-content: space-between; align-items: center; gap: 10px; padding: 9px 10px; border-bottom: 1px solid var(--pr-border, #35373c); font-size: 13px; flex-wrap: wrap; }
  .row:last-child { border-bottom: none; }
  input { background: var(--pr-input-bg, #1e1f22); border: 1px solid var(--pr-border, #3f4147); color: var(--pr-text-strong, #fff); border-radius: 6px; padding: 7px 10px; font-size: 13px; }
  code { font-family: ui-monospace, monospace; font-size: 12px; color: var(--pr-accent, #a5b4fc); }
</style>
</head>
<body data-pr-app="storage">
<div class="wrap">
  <div class="top">
    <div>
      <h1 style="margin:0;color:#fff;font-size:24px;">💾 Vault Storage, Pinning &amp; Sneakernet</h1>
      <div style="color:#949ba4;font-size:13px;margin-top:4px;">Control local BLAKE3 disk quota, pinned media blobs, and air-gapped USB bundle transfers.</div>
    </div>
    <div style="display:flex;gap:8px;">
      <a href="/portal" class="btn sec">← App Portal</a>
      <a href="/" class="btn">⚡ Swarm Spaces</a>
    </div>
  </div>

  <div class="card">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;">
      <div>
        <strong style="color:#fff;" id="usage-title">Loading vault stats...</strong>
        <div style="font-size:12px;color:#949ba4;margin-top:3px;" id="usage-sub"></div>
      </div>
      <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
        <label style="font-size:12px;color:#949ba4;">Max Cache (MB):</label>
        <input type="number" id="quota-input" min="16" max="1048576" style="width:95px;">
        <button class="btn sec" onclick="saveQuota()">Save Quota</button>
        <button class="btn danger" onclick="pruneCache()">🧹 Prune Unpinned Cache</button>
      </div>
    </div>
    <div class="bar-bg"><div class="bar-fill" id="usage-bar"></div></div>
    <div id="storage-msg" style="font-size:12px;color:#23a55a;"></div>
  </div>

  <div class="card">
    <h2 style="margin:0 0 6px;color:#fff;font-size:16px;">📦 Sneakernet Air-Gap USB Transfer</h2>
    <div style="font-size:12px;color:#949ba4;margin-bottom:12px;">Export your node's PNS claims, peer table, messages &amp; site blocks to <code>./radio_out/</code> or import dropped <code>.radio</code> packs from <code>./radio_in/</code>.</div>
    <div style="display:flex;gap:10px;flex-wrap:wrap;margin-bottom:10px;">
      <button class="btn" onclick="exportBundle()">📤 Export .radio Bundle Now</button>
      <button class="btn sec" onclick="importBundles()">📥 Scan &amp; Import ./radio_in</button>
    </div>
    <div id="sneaker-msg" style="font-size:12px;color:#8bf3b3;"></div>
    <div id="sneaker-files" style="font-size:12px;color:#949ba4;margin-top:8px;"></div>
  </div>

  <div class="card">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
      <h2 style="margin:0;color:#fff;font-size:16px;">🧱 Largest Stored BLAKE3 Blocks (Top 100)</h2>
      <button class="btn sec" onclick="loadStats()">🔄 Refresh</button>
    </div>
    <div id="blocks-list">Loading blocks...</div>
  </div>
</div>
<script>
let blocksData = [];
function fmtBytes(b) {
  if (b >= 1073741824) return (b / 1073741824).toFixed(2) + ' GB';
  if (b >= 1048576) return (b / 1048576).toFixed(2) + ' MB';
  if (b >= 1024) return (b / 1024).toFixed(1) + ' KB';
  return b + ' B';
}
async function loadStats() {
  const res = await fetch('/api/storage/stats');
  const d = await res.json();
  const pct = d.max_capacity_bytes > 0 ? Math.min(100, (d.used_bytes / d.max_capacity_bytes) * 100) : 0;
  document.getElementById('usage-title').textContent = `${fmtBytes(d.used_bytes)} used of ${fmtBytes(d.max_capacity_bytes)} (${pct.toFixed(1)}%)`;
  document.getElementById('usage-sub').textContent = `Pinned: ${d.pinned_count} blocks (${fmtBytes(d.pinned_bytes)}) · Cached (evictable): ${d.unpinned_count} blocks (${fmtBytes(d.unpinned_bytes)})`;
  document.getElementById('usage-bar').style.width = pct.toFixed(1) + '%';
  document.getElementById('quota-input').value = d.max_cache_mb;
  document.getElementById('sneaker-files').textContent = `radio_out: ${(d.radio_out_files || []).length} bundle(s) · radio_in pending: ${(d.radio_in_files || []).length} bundle(s)`;
  blocksData = d.blocks || [];
  const el = document.getElementById('blocks-list');
  if (blocksData.length === 0) {
    el.innerHTML = '<div style="color:#949ba4;font-size:13px;">Vault is currently empty.</div>';
    return;
  }
  el.innerHTML = blocksData.map((b, i) => `
    <div class="row">
      <div>
        <a href="/blob/${b.cid}" target="_blank" style="text-decoration:none;"><code>${b.cid.slice(0,28)}...</code></a>
        <span style="margin-left:8px;color:#fff;font-weight:700;">${fmtBytes(b.size_bytes)}</span>
        <span style="margin-left:8px;font-size:11px;padding:2px 6px;border-radius:4px;background:${b.pinned ? 'rgba(35,165,90,0.2)' : 'rgba(148,155,164,0.15)'};color:${b.pinned ? '#8bf3b3' : '#949ba4'};">${b.pinned ? '📌 PINNED' : 'CACHED'}</span>
      </div>
      <button class="btn sec" style="padding:4px 10px;font-size:11px;" onclick="togglePin(${i})">${b.pinned ? 'Unpin' : 'Pin'}</button>
    </div>
  `).join('');
}
async function togglePin(idx) {
  const b = blocksData[idx];
  if (!b) return;
  await fetch('/api/storage/pin', { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify({ cid: b.cid, pinned: !b.pinned }) });
  loadStats();
}
async function pruneCache() {
  if (!confirm('Delete all unpinned cached blocks to free disk space? Pinned content stays untouched.')) return;
  const res = await fetch('/api/storage/prune', { method: 'POST' });
  const d = await res.json();
  document.getElementById('storage-msg').textContent = `✅ Pruned ${d.deleted_count} unpinned block(s), freed ${fmtBytes(d.freed_bytes || 0)}.`;
  loadStats();
}
async function saveQuota() {
  const mb = parseInt(document.getElementById('quota-input').value, 10);
  if (!mb || mb < 16) return;
  const res = await fetch('/api/storage/quota', { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify({ max_cache_mb: mb }) });
  const d = await res.json();
  document.getElementById('storage-msg').textContent = `✅ Updated live cache quota to ${d.max_cache_mb} MB.`;
  loadStats();
}
async function exportBundle() {
  const res = await fetch('/api/storage/sneakernet/export', { method: 'POST' });
  const d = await res.json();
  document.getElementById('sneaker-msg').textContent = d.success ? `✅ Exported Sneakernet bundle: ${d.file_path}` : `❌ ${d.error}`;
  loadStats();
}
async function importBundles() {
  const res = await fetch('/api/storage/sneakernet/import', { method: 'POST' });
  const d = await res.json();
  document.getElementById('sneaker-msg').textContent = `✅ Imported ${d.bundles_imported} bundle(s) (${d.items_imported} verified items).`;
  loadStats();
}
loadStats();
</script>
</body>
</html>"##)
}

// ========================================================================= //
// OFFLINE GLOBAL & FULL-TEXT SEARCH HANDLER                                 //
// ========================================================================= //

pub async fn search_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Query(params): Query<SearchQuery>,
) -> impl IntoResponse {
    let raw_query = params.q.unwrap_or_default().trim().to_string();

    let (results, claims, app_hits) = if raw_query.is_empty() {
        (Vec::new(), Vec::new(), Vec::new())
    } else {
        let fts_query = sanitize_fts_query(&raw_query);
        let guard = state.lock().unwrap();
        let res = if fts_query.is_empty() {
            Vec::new()
        } else {
            guard.vault.search_text(&fts_query).unwrap_or_default()
        };
        let c = guard.vault.get_all_pns_claims().unwrap_or_default();
        let apps = collect_global_app_hits(&guard, &raw_query);
        (res, c, apps)
    };

    let mut cid_to_handles: HashMap<[u8; 32], Vec<String>> = HashMap::new();
    for claim in claims {
        cid_to_handles
            .entry(claim.hash)
            .or_default()
            .push(claim.handle);
    }

    let mut results_html = String::new();
    if raw_query.is_empty() {
        results_html.push_str("<p style='color: #949ba4;'>Enter a search term above to search across all peer-hosted apps (PirateTube, SoundWave, Cove, Wiki, Forge, Barnacles, Tortuga) and PNS static sites.</p>");
    } else if results.is_empty() && app_hits.is_empty() {
        results_html.push_str(&format!(
            "<p style='color: #f23f43;'>No matching swarm apps or content blocks found for '<strong>{}</strong>'.</p>",
            html_escape(&raw_query)
        ));
    } else {
        if !app_hits.is_empty() {
            results_html.push_str(&format!(
                "<h3 style='color:#f2f3f5;margin:0 0 12px;'>Peer-Hosted App Results ({})</h3>",
                app_hits.len()
            ));
            for hit in &app_hits {
                results_html.push_str(&format!(
                    "<div style='background:#2b2d31;border:1px solid #3f4147;border-radius:8px;padding:12px 14px;margin-bottom:10px;'>\
                        <div style='display:flex;justify-content:space-between;align-items:center;gap:8px;'>\
                            <a href='{}' style='color:#5865f2;font-weight:700;text-decoration:none;font-size:1rem;'>{} {}</a>\
                            <span style='font-size:0.75rem;color:#949ba4;'>{} · @{}</span>\
                        </div>\
                        <div style='color:#dbdee1;font-size:0.86rem;margin-top:6px;line-height:1.45;'>{}</div>\
                    </div>",
                    html_escape(&hit.url),
                    hit.icon,
                    html_escape(&hit.title),
                    html_escape(&hit.app),
                    html_escape(&hit.author),
                    html_escape(&hit.snippet)
                ));
            }
        }
        if !results.is_empty() {
            results_html.push_str(&format!(
                "<h3 style='color:#f2f3f5;margin:20px 0 12px;'>PNS Static Site &amp; Vault Blocks ({})</h3>",
                results.len()
            ));
        }

        for block in results {
            let cid_hex = to_hex(&block.cid);
            let handles = cid_to_handles.get(&block.cid);

            let handle_links = match handles {
                Some(h_list) => h_list
                    .iter()
                    .map(|h| {
                        let safe_h = html_escape(h);
                        format!(
                            "<a href='/{}' style='color: #5865f2; font-weight: 700; text-decoration: none;'>/{}</a>",
                            safe_h, safe_h
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(", "),
                None => format!(
                    "<a href='/blob/{}' style='color: #949ba4;'>[Raw Content Block: <code>{}...</code>]</a>",
                    cid_hex,
                    &cid_hex[..12]
                ),
            };

            let text = String::from_utf8_lossy(&block.data);
            let mut preview: String = text.chars().take(250).collect();
            if text.chars().count() > 250 {
                preview.push_str("...");
            }

            results_html.push_str(&format!(
                "<div style='background: #2b2d31; border: 1px solid #3f4147; border-left: 3px solid #5865f2; padding: 1rem; border-radius: 6px; margin-bottom: 1rem;'>\
                    <div style='display: flex; justify-content: space-between; align-items: baseline; margin-bottom: 6px;'>\
                        <span style='font-size: 1.1rem;'>{}</span>\
                        <span style='color: #949ba4; font-size: 0.8rem; font-family: monospace;'>CID: {}... ({} bytes)</span>\
                    </div>\
                    <div style='color: #dbdee1; font-size: 0.85rem; background: #1e1f22; padding: 8px; border-radius: 4px; font-family: monospace; white-space: pre-wrap; word-break: break-all;'>{}</div>\
                </div>",
                handle_links,
                &cid_hex[..16],
                block.data.len(),
                html_escape(&preview)
            ));
        }
    }

    let html = format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Vault Search • Pirate Radio</title>
    <link rel="stylesheet" href="/ui/theme.css">
    <script src="/ui/shell.js" defer></script>
    <style>
        body {{ font-family: var(--pr-font, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif); background: var(--pr-bg, #1e1f22); color: var(--pr-text, #dbdee1); margin: 0; }}
        .container {{ max-width: 900px; margin: 0 auto; padding: 1.8rem 1.25rem 2.5rem; }}
        .header {{ display: flex; align-items: center; justify-content: space-between; margin-bottom: 2rem; border-bottom: 1px solid var(--pr-border, #313338); padding-bottom: 1rem; }}
        h1 {{ color: var(--pr-text-strong, #f2f3f5); font-size: 1.6rem; font-weight: 700; margin: 0; }}
        .card {{ background: var(--pr-surface, #2b2d31); border: 1px solid var(--pr-border, #3f4147); padding: 1.5rem; border-radius: 10px; margin-bottom: 1.5rem; }}
        .search-box {{ display: flex; gap: 8px; margin-bottom: 1.5rem; }}
        .search-input {{ flex: 1; padding: 10px 14px; background: var(--pr-input-bg, #1e1f22); border: 1px solid var(--pr-border, #3f4147); border-radius: 6px; color: var(--pr-text-strong, #fff); font-size: 14px; outline: none; }}
        .search-btn {{ background: var(--pr-accent, #5865f2); color: #fff; border: none; padding: 10px 20px; border-radius: 6px; font-weight: 600; cursor: pointer; }}
        .btn-link {{ background: #383a40; color: #f2f3f5; padding: 8px 16px; border-radius: 6px; text-decoration: none; font-size: 0.9rem; font-weight: 600; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <div>
                <h1>Vault Full-Text Search</h1>
                <div style="color: #949ba4; font-size: 0.9rem; margin-top: 4px;">Offline SQLite FTS5 Index Query</div>
            </div>
            <div style="display: flex; gap: 10px;">
                <a href="/" class="btn-link" style="background: #5865f2;">Open Swarm Spaces 💬</a>
                <a href="/portal" class="btn-link">Gateway Portal 🌐</a>
            </div>
        </div>
        <form action="/search" method="GET" class="search-box">
            <input type="text" name="q" value="{}" placeholder="Search indexed content..." class="search-input">
            <button type="submit" class="search-btn">Search</button>
        </form>
        <div class="card">{}</div>
    </div>
</body>
</html>
"##,
        html_escape(&raw_query),
        results_html
    );

    Html(html)
}

// ========================================================================= //
// PNS RESOLUTION & MULTI-FILE DIRECTORY SERVING HANDLER                     //
// ========================================================================= //

pub async fn pns_resource_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Path(path): Path<String>,
) -> Response {
    let clean_path = path.trim_start_matches('/');
    let mut parts = clean_path.splitn(2, '/');
    let raw_handle = parts.next().unwrap_or("");
    let handle = raw_handle.strip_suffix(".pirate").unwrap_or(raw_handle);
    let sub_path = parts.next().unwrap_or("");

    let claim = {
        let guard = state.lock().unwrap();
        guard.vault.resolve_pns_claim(handle).ok().flatten()
    };

    let claim = match claim {
        Some(c) => c,
        None => {
            return (
                StatusCode::NOT_FOUND,
                format!("PNS handle '{}' not found in local vault registry", handle),
            )
                .into_response()
        }
    };

    let root_block = match fetch_site_block_on_demand(&state, claim.hash).await {
        Some(b) => b,
        None => {
            return (
                StatusCode::GATEWAY_TIMEOUT,
                "Failed to retrieve site root CID from swarm".to_string(),
            )
                .into_response()
        }
    };

    if let Ok(manifest) = DirectoryManifest::decode(&root_block.data) {
        let other_cids: Vec<[u8; 32]> = manifest
            .entries
            .iter()
            .filter(|e| e.path != sub_path)
            .map(|e| e.cid)
            .collect();
        if !other_cids.is_empty() {
            let s_clone = Arc::clone(&state);
            tokio::spawn(async move {
                crate::net::fetch_site_blocks_parallel(&s_clone, &other_cids).await;
            });
        }

        let target_entry = match manifest.find_entry(sub_path) {
            Some(entry) => entry.clone(),
            None => {
                return (
                    StatusCode::NOT_FOUND,
                    format!("File '{}' not found in site '{}'", sub_path, handle),
                )
                    .into_response()
            }
        };

        if let Some(file_block) = fetch_site_block_on_demand(&state, target_entry.cid).await {
            return (
                [
                    (header::CONTENT_TYPE, target_entry.mime_type.as_str()),
                    (
                        header::CONTENT_SECURITY_POLICY,
                        "sandbox allow-scripts allow-forms",
                    ),
                    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                ],
                file_block.data,
            )
                .into_response();
        } else {
            return (
                StatusCode::GATEWAY_TIMEOUT,
                format!("Timed out fetching block for '{}'", target_entry.path),
            )
                .into_response();
        }
    }

    let mime = if root_block.data.starts_with(b"<!DOCTYPE html")
        || root_block.data.starts_with(b"<html")
    {
        "text/html; charset=utf-8"
    } else {
        "text/plain; charset=utf-8"
    };

    (
        [
            (header::CONTENT_TYPE, mime),
            (
                header::CONTENT_SECURITY_POLICY,
                "sandbox allow-scripts allow-forms",
            ),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        root_block.data,
    )
        .into_response()
}

// ========================================================================= //
// LIVE NODE TELEMETRY (BLINKENLIGHTS) & GRACEFUL SHUTDOWN                   //
// ========================================================================= //

pub async fn api_node_telemetry_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
) -> impl IntoResponse {
    let now_secs = crate::devices::now_unix_secs();
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    let (
        signed_in,
        anonymous_mode,
        public_gateway,
        handle,
        is_linked,
        device_name,
        peer_health,
        tcp_addr,
        public_addr,
        tx_frames,
        rx_frames,
        tx_bytes,
        rx_bytes,
        last_tx_ms,
        last_rx_ms,
        used_bytes,
        max_bytes,
        block_count,
        pns_count,
        active_transports,
        preferred_chunk_kb,
        uptime_secs,
        pending_pair_count,
        voice_active_users,
    ) = {
        let mut guard = state.lock().unwrap();
        let (tx_f, rx_f, tx_b, rx_b, l_tx, l_rx) = guard
            .transport
            .as_ref()
            .map(|t| t.traffic_counters())
            .unwrap_or((0, 0, 0, 0, 0, 0));
        let tcp_a = guard
            .transport
            .as_ref()
            .map(|t| t.local_addr().to_string())
            .unwrap_or_else(|| "offline".to_string());
        let st = guard.stats();
        let max_b = guard.vault.max_capacity_bytes();
        let root_pk = guard.effective_root_pubkey();
        let pending_pairs = if guard.signed_in && !guard.is_linked_device() {
            crate::devices::list_incoming_pair_requests(
                &guard.vault,
                &root_pk,
                &guard.handle,
                now_secs,
            )
            .len()
        } else {
            0
        };
        let peer_health = guard.dht.peer_health_snapshot();
        let descs = guard.transport_hub.list_descriptors();
        let chunk_kb = crate::net::preferred_chunk_size(&guard) / 1024;
        let voice_users: usize = guard
            .active_voice_rooms()
            .values()
            .map(|v| v.len())
            .sum();
        (
            guard.signed_in,
            guard.anonymous_mode,
            guard.public_gateway,
            guard.handle.clone(),
            guard.is_linked_device(),
            guard.linked_binding.as_ref().map(|b| b.device_name.clone()),
            peer_health,
            tcp_a,
            guard.public_addr.clone(),
            tx_f,
            rx_f,
            tx_b,
            rx_b,
            l_tx,
            l_rx,
            st.vault_size_bytes,
            max_b,
            st.block_count,
            st.pns_claim_count,
            descs,
            chunk_kb,
            now_secs.saturating_sub(guard.started_at),
            pending_pairs,
            voice_users,
        )
    };

    let lan_ip = crate::stun::discover_lan_ip();
    let tcp_port = tcp_addr
        .rsplit(':')
        .next()
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(9001);
    let invite_addr = public_addr
        .clone()
        .or_else(|| lan_ip.map(|ip| format!("{}:{}", ip, tcp_port)))
        .unwrap_or_else(|| format!("127.0.0.1:{}", tcp_port));

    let raw_public_nodes = crate::net::load_public_nodes();
    let connected_addrs_norm: Vec<String> = peer_health
        .iter()
        .map(|p| p.address.to_string().trim_start_matches("tcp://").to_string())
        .collect();

    let public_pool: Vec<serde_json::Value> = raw_public_nodes
        .iter()
        .map(|n| {
            let norm = n.public_addr.trim().trim_start_matches("tcp://").to_string();
            let is_connected = connected_addrs_norm.iter().any(|a| a == &norm);
            serde_json::json!({
                "handle": n.handle,
                "public_addr": norm,
                "is_gateway": n.is_gateway,
                "spaces_count": n.spaces.len(),
                "last_seen": n.last_seen,
                "connected": is_connected,
            })
        })
        .collect();

    let public_addr_set: std::collections::HashSet<String> = raw_public_nodes
        .iter()
        .map(|n| n.public_addr.trim().trim_start_matches("tcp://").to_string())
        .collect();

    let connected_peers: Vec<serde_json::Value> = peer_health
        .iter()
        .map(|p| {
            let clean = p.address.to_string().trim_start_matches("tcp://").to_string();
            serde_json::json!({
                "addr": clean,
                "score": p.score,
                "fail_count": p.fail_count,
                "last_seen": p.last_seen,
                "is_public_relay": public_addr_set.contains(&clean),
            })
        })
        .collect();

    // Never show raw `0.0.0.0:9001` as the mesh endpoint — display the actual connected pool server
    // or active peer, falling back to our own public address or LAN IP when searching.
    let active_pool_server = raw_public_nodes
        .iter()
        .map(|n| n.public_addr.trim().trim_start_matches("tcp://").to_string())
        .find(|addr| connected_addrs_norm.iter().any(|c| c == addr));
    let mesh_endpoint = if let Some(ref srv) = active_pool_server {
        srv.clone()
    } else if let Some(ref pa) = public_addr {
        pa.trim().trim_start_matches("tcp://").to_string()
    } else if let Some(first_peer) = connected_addrs_norm.first() {
        first_peer.clone()
    } else if let Some(first_pool) = raw_public_nodes.first() {
        format!(
            "{} (connecting...)",
            first_pool.public_addr.trim().trim_start_matches("tcp://")
        )
    } else {
        format!("{} (LAN / Searching)", invite_addr)
    };

    let peer_count = peer_health.len();
    let health_score: u32 = if peer_health.is_empty() {
        if !active_transports.is_empty() {
            60
        } else {
            0
        }
    } else {
        let sum: i32 = peer_health.iter().map(|p| p.score.clamp(0, 100)).sum();
        (sum as u32) / (peer_health.len() as u32)
    };
    let health_status = if peer_count == 0 && active_transports.is_empty() {
        "SEARCHING"
    } else if health_score >= 75 {
        "EXCELLENT"
    } else if health_score >= 45 {
        "GOOD"
    } else {
        "DEGRADED"
    };

    Json(serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "signed_in": signed_in,
        "anonymous_mode": anonymous_mode,
        "public_gateway": public_gateway,
        "handle": handle,
        "is_linked_device": is_linked,
        "device_name": device_name,
        "peer_count": peer_count,
        "tcp_addr": tcp_addr,
        "mesh_endpoint": mesh_endpoint,
        "invite_addr": invite_addr,
        "tx_frames": tx_frames,
        "rx_frames": rx_frames,
        "tx_bytes": tx_bytes,
        "rx_bytes": rx_bytes,
        "tx_active": now_ms.saturating_sub(last_tx_ms) < 1200,
        "rx_active": now_ms.saturating_sub(last_rx_ms) < 1200,
        "health_score": health_score,
        "health_status": health_status,
        "connected_peers": connected_peers,
        "public_pool": public_pool,
        "active_transports": active_transports,
        "preferred_chunk_kb": preferred_chunk_kb,
        "vault_used_bytes": used_bytes,
        "vault_max_bytes": max_bytes,
        "block_count": block_count,
        "pns_claim_count": pns_count,
        "secondary_transports": active_transports.len(),
        "uptime_secs": uptime_secs,
        "pending_pair_requests": pending_pair_count,
        "voice_active_users": voice_active_users,
    }))
}

pub async fn api_node_shutdown_handler() -> impl IntoResponse {
    println!("[Desktop] Graceful shutdown requested via local control endpoint.");
    tokio::spawn(async {
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        std::process::exit(0);
    });
    Json(serde_json::json!({ "success": true, "status": "shutting_down" }))
}

// ========================================================================= //
// TRANSPORT-AGNOSTIC LINK MANAGER & BELL 202 ACOUSTIC VOICE-MODEM HANDLERS  //
// ========================================================================= //

pub async fn api_transports_list_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
) -> impl IntoResponse {
    let (tcp_addr, peer_count, secondary) = {
        let guard = state.lock().unwrap();
        let addr = guard
            .transport
            .as_ref()
            .map(|t| t.local_addr().to_string())
            .unwrap_or_else(|| "offline".to_string());
        (addr, guard.dht.peer_count(), guard.transport_hub.list_descriptors())
    };

    let acoustic_meta = {
        let guard = state.lock().unwrap();
        guard.acoustic_adapter.as_ref().map(|a| {
            serde_json::json!({
                "active": true,
                "baud": a.baud().baud_rate(),
                "route": a.route().describe(),
            })
        })
    };

    let mut transports = vec![
        serde_json::json!({
            "id": "tcp_prx1",
            "kind": "Encrypted TCP Mesh (PRX1 X25519 + BLAKE3-AEAD)",
            "target": tcp_addr,
            "bandwidth": "high",
            "mtu": 67108864,
            "active": true,
            "encrypted": true,
            "detachable": false,
            "detail": format!("{} active mesh peer(s)", peer_count),
        }),
        serde_json::json!({
            "id": "sneakernet_usb",
            "kind": "Sneakernet Air-Gap Physical Bundles (.radio)",
            "target": "./radio_in & ./radio_out",
            "bandwidth": "high",
            "mtu": 67108864,
            "active": true,
            "encrypted": true,
            "detachable": false,
            "detail": "USB / SD card offline store-and-forward replication",
        }),
    ];

    for desc in secondary {
        transports.push(serde_json::json!({
            "id": desc.id,
            "kind": desc.kind,
            "target": desc.target,
            "bandwidth": desc.bandwidth,
            "mtu": desc.mtu,
            "active": desc.active,
            "encrypted": desc.encrypted,
            "detachable": true,
            "detail": "PRLP-v2 AEAD-encrypted transport (zero plaintext on wire)",
        }));
    }

    Json(serde_json::json!({
        "count": transports.len(),
        "transports": transports,
        "acoustic": acoustic_meta.unwrap_or_else(|| serde_json::json!({
            "active": false,
            "baud": 1200,
            "route": "inactive",
        })),
    }))
}

pub async fn api_transports_detach_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<DetachTransportBody>,
) -> impl IntoResponse {
    let id = body.id.trim().to_string();
    let (hub, removed_acoustic) = {
        let mut guard = state.lock().unwrap();
        let rem_ac = if id == "acoustic_bell202" {
            guard.acoustic_adapter.take().is_some()
        } else {
            false
        };
        (Arc::clone(&guard.transport_hub), rem_ac)
    };
    let removed = hub.unregister(&id) || removed_acoustic;
    if removed {
        Json(serde_json::json!({ "success": true, "id": id })).into_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "success": false, "error": format!("Transport '{}' not active", id) })),
        )
            .into_response()
    }
}

pub async fn api_transports_audio_sinks_handler() -> impl IntoResponse {
    let sinks = tokio::task::spawn_blocking(pirate_transport::list_system_audio_sinks)
        .await
        .unwrap_or_default();
    Json(serde_json::json!({
        "sinks": sinks,
    }))
}

pub async fn api_transports_acoustic_activate_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<AcousticActivateBody>,
) -> impl IntoResponse {
    let baud = pirate_transport::AcousticBaud::from_u32(body.baud.unwrap_or(1200));
    let route = pirate_transport::AcousticOutputRoute::from_parts(
        body.route.as_deref().unwrap_or("system_audio"),
        body.target.as_deref(),
    );
    let route_desc = route.describe();
    let adapter = Arc::new(pirate_transport::AcousticTransportAdapter::new(
        baud,
        route,
        body.passphrase.as_deref(),
    ));
    let hub = {
        let mut guard = state.lock().unwrap();
        guard.acoustic_adapter = Some(Arc::clone(&adapter));
        Arc::clone(&guard.transport_hub)
    };
    hub.register(
        "acoustic_bell202",
        format!("Bell 202 Voice-Modem ({} baud AFSK)", baud.baud_rate()),
        route_desc.clone(),
        pirate_transport::BandwidthClass::LowBandwidth,
        180,
        pirate_transport::PeerAddress::Serial(format!("audio://{}", route_desc)),
        adapter,
    )
    .await;

    Json(serde_json::json!({
        "success": true,
        "id": "acoustic_bell202",
        "baud": baud.baud_rate(),
        "route": route_desc,
        "encrypted": true,
        "detail": "Live AEAD-encrypted Bell 202 AFSK voice-modem activated.",
    }))
}

pub async fn api_transports_acoustic_deactivate_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
) -> impl IntoResponse {
    let hub = {
        let mut guard = state.lock().unwrap();
        guard.acoustic_adapter = None;
        Arc::clone(&guard.transport_hub)
    };
    let _ = hub.unregister("acoustic_bell202");
    Json(serde_json::json!({
        "success": true,
        "active": false,
    }))
}

pub async fn api_transports_acoustic_test_burst_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<AcousticTestBurstBody>,
) -> Response {
    let text = body
        .text
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Pirate Radio Bell 202 AEAD Voice-Modem Test Burst")
        .to_string();
    let (msg, existing_adapter) = {
        let guard = state.lock().unwrap();
        let m = pirate_block::ChannelMessage::new(
            "general".to_string(),
            guard.handle.clone(),
            text.clone(),
            crate::devices::now_unix_secs(),
            None,
            &guard.identity.signing_key,
        );
        (m, guard.acoustic_adapter.clone())
    };
    let event = TransportEvent::ChannelMessageAnnounce { message: msg };

    let adapter = if let Some(a) = existing_adapter {
        a
    } else {
        let baud = pirate_transport::AcousticBaud::from_u32(body.baud.unwrap_or(1200));
        let route = pirate_transport::AcousticOutputRoute::from_parts(
            body.route.as_deref().unwrap_or("system_audio"),
            body.target.as_deref(),
        );
        Arc::new(pirate_transport::AcousticTransportAdapter::new(
            baud, route, None,
        ))
    };

    let burst = match adapter.transmit_event(&event) {
        Ok(b) => b,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "success": false, "error": e })),
            )
                .into_response();
        }
    };

    let mut loopback_verified = false;
    let mut loopback_summary = String::new();
    if body.loopback.unwrap_or(false) {
        if let Ok((decoded, det_baud)) =
            pirate_transport::decode_wav_to_events_with_key(&burst.wav_bytes, adapter.link_key())
        {
            if let Some(TransportEvent::ChannelMessageAnnounce { message }) = decoded.first() {
                if message.verify().is_ok() && message.content == text {
                    loopback_verified = true;
                    loopback_summary = format!(
                        "Verified @ {} baud ({} PRLP AEAD chunk(s), {:.2}s audio) — zero plaintext on wire!",
                        det_baud.baud_rate(),
                        burst.chunks,
                        burst.duration_secs
                    );
                }
            }
        }
    }

    let wav_b64 = encode_base64_standard(&burst.wav_bytes);
    Json(serde_json::json!({
        "success": true,
        "seq": burst.seq,
        "baud": burst.baud,
        "chunks": burst.chunks,
        "duration_secs": (burst.duration_secs * 100.0).round() / 100.0,
        "route": burst.route,
        "encrypted": true,
        "loopback_verified": loopback_verified,
        "loopback_summary": loopback_summary,
        "wav_base64": wav_b64,
    }))
    .into_response()
}

pub async fn api_transports_acoustic_tx_poll_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> impl IntoResponse {
    let after = q
        .get("after")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let adapter = {
        let guard = state.lock().unwrap();
        guard.acoustic_adapter.clone()
    };
    let Some(adapter) = adapter else {
        return Json(serde_json::json!({
            "active": false,
            "bursts": [],
        }));
    };
    let bursts: Vec<serde_json::Value> = adapter
        .poll_tx_bursts(after)
        .into_iter()
        .map(|b| {
            serde_json::json!({
                "seq": b.seq,
                "baud": b.baud,
                "chunks": b.chunks,
                "duration_secs": (b.duration_secs * 100.0).round() / 100.0,
                "route": b.route,
                "created_ms": b.created_ms,
                "wav_base64": encode_base64_standard(&b.wav_bytes),
            })
        })
        .collect();
    Json(serde_json::json!({
        "active": true,
        "baud": adapter.baud().baud_rate(),
        "route": adapter.route().describe(),
        "bursts": bursts,
    }))
}

pub async fn api_transports_bluetooth_scan_handler(
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> impl IntoResponse {
    let active = matches!(
        q.get("active").map(String::as_str),
        Some("1") | Some("true") | Some("yes")
    );
    let res = tokio::task::spawn_blocking(move || pirate_transport::scan_bluetooth_devices(active))
        .await
        .unwrap_or_else(|_| pirate_transport::BluetoothScanResult {
            available: false,
            adapter_summary: "Bluetooth scan interrupted".to_string(),
            devices: Vec::new(),
            serial_ports: Vec::new(),
            hint: "Retry scan.".to_string(),
        });
    Json(res)
}

pub async fn api_transports_bluetooth_engage_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<BluetoothEngageBody>,
) -> impl IntoResponse {
    let addr = body.address.clone();
    let port_hint = body.serial_port.clone();
    let ch = body.channel.unwrap_or(1).max(1);
    let resolved = tokio::task::spawn_blocking(move || {
        pirate_transport::resolve_bluetooth_serial_port(
            addr.as_deref(),
            port_hint.as_deref(),
            ch,
        )
    })
    .await
    .unwrap_or_else(|_| Err("Bluetooth engagement task failed".to_string()));

    let serial_path = match resolved {
        Ok(p) => p,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "success": false, "error": msg })),
            )
                .into_response();
        }
    };

    let mtu = body.mtu.unwrap_or(512).clamp(64, 4096);
    match pirate_transport::KissTransportAdapter::open_serial_device(&serial_path, mtu) {
        Ok(adapter) => {
            let actual_mtu = adapter.mtu();
            let friendly = body
                .name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|n| format!("{} ({})", n, serial_path))
                .unwrap_or_else(|| serial_path.clone());
            let id = format!(
                "bluetooth_{}",
                crate::devices::now_unix_secs() % 100_000
            );
            let hub = {
                let guard = state.lock().unwrap();
                Arc::clone(&guard.transport_hub)
            };
            hub.register(
                id.clone(),
                "Bluetooth RFCOMM (AEAD KISS)",
                friendly.clone(),
                pirate_transport::BandwidthClass::LowBandwidth,
                actual_mtu,
                pirate_transport::PeerAddress::Bluetooth(serial_path.clone()),
                Arc::new(adapter),
            )
            .await;
            Json(serde_json::json!({
                "success": true,
                "id": id,
                "kind": "Bluetooth RFCOMM (AEAD KISS)",
                "target": friendly,
                "serial_port": serial_path,
                "mtu": actual_mtu,
                "encrypted": true,
            }))
            .into_response()
        }
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({
                "success": false,
                "error": format!("Resolved {}, but failed to open serial port: {}", serial_path, e),
            })),
        )
            .into_response(),
    }
}

pub async fn api_transports_attach_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<AttachTransportBody>,
) -> impl IntoResponse {
    let hub = {
        let guard = state.lock().unwrap();
        Arc::clone(&guard.transport_hub)
    };
    let kind_norm = body.kind.trim().to_lowercase();
    let target = body.target.trim().to_string();
    if target.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "success": false, "error": "Target address/device is required." })),
        )
            .into_response();
    }

    let id = format!(
        "{}_{}",
        kind_norm,
        crate::devices::now_unix_secs() % 100_000
    );

    let bw_class = match body.bandwidth.as_deref().map(|s| s.trim().to_lowercase()).as_deref() {
        Some("high") => pirate_transport::BandwidthClass::HighBandwidth,
        _ => pirate_transport::BandwidthClass::LowBandwidth,
    };

    match kind_norm.as_str() {
        "kiss" | "lora" | "rnode" | "reticulum" | "serial" | "bluetooth" => {
            let mtu = body.mtu.unwrap_or(220).clamp(64, 4096);
            let res = if target.starts_with('/') || target.to_uppercase().starts_with("COM") {
                pirate_transport::KissTransportAdapter::open_serial_device(&target, mtu)
            } else {
                let clean = target
                    .trim_start_matches("tcp://")
                    .trim_start_matches("rns://")
                    .trim_start_matches("kiss://");
                pirate_transport::KissTransportAdapter::connect_tcp(clean, mtu).await
            };
            match res {
                Ok(adapter) => {
                    let label = if kind_norm == "bluetooth" || target.contains("rfcomm") {
                        "Bluetooth RFCOMM (KISS)"
                    } else {
                        "KISS TNC / LoRa RNode"
                    };
                    let peer = if kind_norm == "bluetooth" || target.contains("rfcomm") {
                        pirate_transport::PeerAddress::Bluetooth(target.clone())
                    } else {
                        pirate_transport::PeerAddress::Reticulum(target.clone())
                    };
                    let actual_mtu = adapter.mtu();
                    hub.register(
                        id.clone(),
                        label,
                        target.clone(),
                        bw_class,
                        actual_mtu,
                        peer,
                        Arc::new(adapter),
                    )
                    .await;
                    Json(serde_json::json!({ "success": true, "id": id, "kind": label, "target": target, "mtu": actual_mtu }))
                        .into_response()
                }
                Err(e) => (
                    StatusCode::BAD_GATEWAY,
                    Json(serde_json::json!({ "success": false, "error": e.to_string() })),
                )
                    .into_response(),
            }
        }
        "meshtastic" => {
            let clean = target.trim_start_matches("mesh://");
            match pirate_transport::MeshtasticTransportAdapter::connect_tcp(clean).await {
                Ok(adapter) => {
                    hub.register(
                        id.clone(),
                        "Meshtastic LoRa Mesh",
                        clean.to_string(),
                        pirate_transport::BandwidthClass::LowBandwidth,
                        pirate_transport::meshtastic::MESHTASTIC_SAFE_MTU,
                        pirate_transport::PeerAddress::Meshtastic(clean.to_string()),
                        Arc::new(adapter),
                    )
                    .await;
                    Json(serde_json::json!({ "success": true, "id": id, "kind": "Meshtastic LoRa Mesh", "target": clean }))
                        .into_response()
                }
                Err(e) => (
                    StatusCode::BAD_GATEWAY,
                    Json(serde_json::json!({ "success": false, "error": e.to_string() })),
                )
                    .into_response(),
            }
        }
        "modem" | "pots" => {
            let mode = if let Some(ref num) = body.dial_number {
                if !num.trim().is_empty() {
                    pirate_transport::HayesMode::Dial(num.trim().to_string())
                } else {
                    pirate_transport::HayesMode::AutoAnswer
                }
            } else if body.auto_answer.unwrap_or(false) {
                pirate_transport::HayesMode::AutoAnswer
            } else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "success": false,
                        "error": "Provide dial_number or set auto_answer=true for Hayes AT modem.",
                    })),
                )
                    .into_response();
            };
            let clean = target.trim_start_matches("modem://");
            let mtu = body.mtu.unwrap_or(256).clamp(64, 1500);
            match pirate_transport::KissTransportAdapter::connect_hayes_tcp(clean, mode, mtu).await
            {
                Ok(adapter) => {
                    let actual_mtu = adapter.mtu();
                    hub.register(
                        id.clone(),
                        "Hayes AT POTS Dial-Up Modem",
                        clean.to_string(),
                        bw_class,
                        actual_mtu,
                        pirate_transport::PeerAddress::Serial(clean.to_string()),
                        Arc::new(adapter),
                    )
                    .await;
                    Json(serde_json::json!({ "success": true, "id": id, "kind": "Hayes AT POTS Dial-Up Modem", "target": clean, "mtu": actual_mtu }))
                        .into_response()
                }
                Err(e) => (
                    StatusCode::BAD_GATEWAY,
                    Json(serde_json::json!({ "success": false, "error": e.to_string() })),
                )
                    .into_response(),
            }
        }
        "pipe" => {
            let mtu = body.mtu.unwrap_or(256).clamp(64, 4096);
            match pirate_transport::PipeTransportAdapter::spawn(&target, mtu) {
                Ok(adapter) => {
                    hub.register(
                        id.clone(),
                        "External Pipe Plugin (KISS/PRLP)",
                        target.clone(),
                        bw_class,
                        mtu,
                        pirate_transport::PeerAddress::Physical(target.clone()),
                        Arc::new(adapter),
                    )
                    .await;
                    Json(serde_json::json!({ "success": true, "id": id, "kind": "External Pipe Plugin", "target": target, "mtu": mtu }))
                        .into_response()
                }
                Err(e) => (
                    StatusCode::BAD_GATEWAY,
                    Json(serde_json::json!({ "success": false, "error": e.to_string() })),
                )
                    .into_response(),
            }
        }
        _ => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "success": false,
                "error": "Unsupported transport kind. Use: kiss, meshtastic, bluetooth, modem, or pipe.",
            })),
        )
            .into_response(),
    }
}

pub async fn api_transports_acoustic_encode_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<AcousticEncodeBody>,
) -> Response {
    let text = body.text.trim().to_string();
    if text.is_empty() || text.len() > 1024 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "Message text must be between 1 and 1024 characters for acoustic voice-modem transmission.",
            })),
        )
            .into_response();
    }
    let channel = body
        .channel
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("general")
        .to_string();
    let baud = pirate_transport::AcousticBaud::from_u32(body.baud.unwrap_or(1200));

    let msg = {
        let guard = state.lock().unwrap();
        let m = pirate_block::ChannelMessage::new(
            channel,
            guard.handle.clone(),
            text,
            crate::devices::now_unix_secs(),
            None,
            &guard.identity.signing_key,
        );
        let _ = guard.vault.store_channel_message(&m);
        m
    };

    let event = TransportEvent::ChannelMessageAnnounce { message: msg };
    let active_acoustic = {
        let guard = state.lock().unwrap();
        guard.acoustic_adapter.clone()
    };
    let encoded_res = if let Some(ref adapter) = active_acoustic {
        // Also dispatch through the live voice-modem's active audio output route (speakers/pipe/loopback)!
        adapter
            .transmit_event(&event)
            .map(|b| (b.wav_bytes, b.chunks, b.duration_secs))
    } else {
        pirate_transport::encode_event_to_wav(&event, baud)
    };
    match encoded_res {
        Ok((wav_bytes, chunks, duration_secs)) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "audio/wav")
            .header("x-pirate-baud", baud.baud_rate().to_string())
            .header("x-pirate-chunks", chunks.to_string())
            .header("x-pirate-duration", format!("{:.2}", duration_secs))
            .body(axum::body::Body::from(wav_bytes))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e })),
        )
            .into_response(),
    }
}

pub async fn ingest_acoustic_wav_bytes(
    state: &Arc<Mutex<NodeState>>,
    wav_bytes: &[u8],
) -> Response {
    let active_key = {
        let guard = state.lock().unwrap();
        guard.acoustic_adapter.as_ref().map(|a| *a.link_key())
    };
    let decode_res = if let Some(key) = active_key {
        pirate_transport::decode_wav_to_events_with_key(wav_bytes, &key)
            .or_else(|_| pirate_transport::decode_wav_to_events(wav_bytes))
    } else {
        pirate_transport::decode_wav_to_events(wav_bytes)
    };
    let (events, detected_baud) = match decode_res {
        Ok(res) => res,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "success": false, "error": e })),
            )
                .into_response();
        }
    };

    let mut summaries = Vec::new();
    let mut to_broadcast = Vec::new();
    {
        let mut guard = state.lock().unwrap();
        for ev in events {
            match &ev {
                TransportEvent::ChannelMessageAnnounce { message } if message.verify().is_ok() => {
                    let _ = guard.vault.store_channel_message(message);
                    guard.tick_clock();
                    summaries.push(format!(
                        "#{} <@{}>: {}",
                        message.channel, message.author_handle, message.content
                    ));
                    to_broadcast.push(ev);
                }
                TransportEvent::TortugaPostAnnounce { post } if post.verify_signature() => {
                    let _ = guard.vault.store_tortuga_post(post);
                    guard.tick_clock();
                    summaries.push(format!("Tortuga <@{}>: {}", post.author_handle, post.content));
                    to_broadcast.push(ev);
                }
                TransportEvent::AppRecordAnnounce { record } if record.verify().is_ok() => {
                    let _ = guard.vault.store_app_record(record);
                    guard.tick_clock();
                    summaries.push(format!(
                        "AppRecord {}/{} by @{}",
                        record.app_id, record.kind, record.author_handle
                    ));
                    to_broadcast.push(ev);
                }
                _ => {
                    summaries.push("Decoded verified control frame".to_string());
                }
            }
        }
    }

    for ev in to_broadcast {
        broadcast_event(state, &ev).await;
    }

    Json(serde_json::json!({
        "success": true,
        "detected_baud": detected_baud.baud_rate(),
        "decoded_count": summaries.len(),
        "summaries": summaries,
    }))
    .into_response()
}

pub async fn api_transports_acoustic_decode_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    mut multipart: Multipart,
) -> Response {
    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or_default().to_string();
        if matches!(name.as_str(), "audio" | "file" | "wav") {
            if let Ok(bytes) = field.bytes().await {
                if !bytes.is_empty() {
                    return ingest_acoustic_wav_bytes(&state, &bytes).await;
                }
            }
        }
    }
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({
            "success": false,
            "error": "Upload a 16-bit PCM .wav recording in the 'audio' form field.",
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use pirate_block::Block;

    #[test]
    fn test_sanitize_fts_query() {
        assert_eq!(sanitize_fts_query("hello world"), "\"hello\" \"world\"");
        assert_eq!(sanitize_fts_query("drop table; --"), "\"drop\" \"table\"");
        assert_eq!(sanitize_fts_query("   "), "");
    }

    #[test]
    fn test_html_escape() {
        assert_eq!(
            html_escape("<script>alert('xss')</script>"),
            "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;"
        );
    }

    #[test]
    fn test_detect_mime() {
        assert_eq!(detect_mime(b"\x89PNG\r\n\x1a\n"), "image/png");
        assert_eq!(detect_mime(b"\xff\xd8\xff"), "image/jpeg");
        assert_eq!(detect_mime(b"GIF89a"), "image/gif");
    }

    #[test]
    fn test_detect_mime_hd_video_and_svg() {
        assert_eq!(detect_mime(b"\x89PNG\r\n\x1a\n"), "image/png");
        assert_eq!(detect_mime(b"\xff\xd8\xff"), "image/jpeg");
        assert_eq!(detect_mime(b"GIF89a"), "image/gif");
        assert_eq!(detect_mime(b"RIFF\x00\x00\x00\x00WEBP"), "image/webp");
        assert_eq!(
            detect_mime(b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>"),
            "image/svg+xml"
        );
        assert_eq!(detect_mime(b"\x00\x00\x00 ftypisom"), "video/mp4");
        assert_eq!(detect_mime(b"\x1a\x45\xdf\xa3"), "video/webm");
        assert_eq!(detect_mime(b"RIFF\x24\x00\x00\x00WAVEfmt "), "audio/wav");
        assert_eq!(detect_mime(b"fLaC\x00\x00\x00\x22"), "audio/flac");
        assert_eq!(detect_mime(b"\x00\x00\x00\x1cftypM4A "), "audio/mp4");
        assert_eq!(detect_mime(b"\x00\x00\x00\x1cftypavif"), "image/avif");
        assert_eq!(detect_mime(b"\xff\xf3\x90\x00"), "audio/mpeg");
        assert_eq!(detect_mime(b"%PDF-1.7"), "application/pdf");
    }

    #[test]
    fn test_parse_byte_range() {
        assert_eq!(parse_byte_range("bytes=0-99", 1000), Some((0, 99)));
        assert_eq!(parse_byte_range("bytes=500-", 1000), Some((500, 999)));
        assert_eq!(parse_byte_range("bytes=-100", 1000), Some((900, 999)));
        assert_eq!(parse_byte_range("bytes=1000-1005", 1000), None);
    }

    #[tokio::test]
    async fn test_blob_handler_http_range_streaming() {
        let vault = pirate_storage::SqliteVault::new(pirate_storage::VaultConfig {
            max_capacity_bytes: 1024 * 1024,
            db_path: ":memory:".to_string(),
        })
        .unwrap();
        let identity = pirate_identity::SecureIdentity::generate().unwrap();
        let node_id = to_hex(&identity.signing_key.verifying_key().to_bytes());
        let state = Arc::new(Mutex::new(NodeState::new(
            vault,
            node_id,
            identity,
            "streamer".to_string(),
        )));

        let block = Block::new(b"0123456789ABCDEF".to_vec()).unwrap();
        let cid_hex = to_hex(&block.cid);
        state.lock().unwrap().vault.store_block(&block, true).unwrap();

        let mut headers = HeaderMap::new();
        headers.insert(header::RANGE, "bytes=4-9".parse().unwrap());
        let resp = blob_handler(State(state), headers, Path(cid_hex)).await;
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            resp.headers().get(header::CONTENT_RANGE).unwrap(),
            "bytes 4-9/16"
        );
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&body[..], b"456789");
    }

    #[tokio::test]
    async fn test_profile_api_update_and_get() {
        let vault = pirate_storage::SqliteVault::new(pirate_storage::VaultConfig {
            max_capacity_bytes: 1024 * 1024,
            db_path: ":memory:".to_string(),
        })
        .unwrap();
        let identity = pirate_identity::SecureIdentity::generate().unwrap();
        let node_id = to_hex(&identity.signing_key.verifying_key().to_bytes());
        let state = Arc::new(Mutex::new(NodeState::new(
            vault,
            node_id,
            identity,
            "tester".to_string(),
        )));

        let update_req = UpdateProfileRequest {
            handle: Some("captain_jack".to_string()),
            avatar: Some("/blob/avatar_hash".to_string()),
            bio: Some("Sovereign cypherpunk captain".to_string()),
            custom_status: Some("🏴‍☠️ Sailing P2P waters".to_string()),
            custom_font: Some("PirateGold".to_string()),
            custom_font_cid: Some("font_cid_123".to_string()),
            name_animation: Some("flame".to_string()),
            badge_style: Some("sovereign".to_string()),
        };

        let resp = api_profile_update_handler(State(Arc::clone(&state)), Json(update_req))
            .await
            .into_response();
        assert_eq!(resp.status(), StatusCode::OK);

        let get_resp =
            api_profile_get_handler(State(Arc::clone(&state)), Query(ProfileQuery::default()))
                .await
                .into_response();
        let body = axum::body::to_bytes(get_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["handle"], "captain_jack");
        assert_eq!(json["avatar"], "/blob/avatar_hash");
        assert_eq!(json["custom_status"], "🏴‍☠️ Sailing P2P waters");
    }

    #[tokio::test]
    async fn test_profile_domains_and_friend_query() {
        let vault = pirate_storage::SqliteVault::new(pirate_storage::VaultConfig {
            max_capacity_bytes: 1024 * 1024,
            db_path: ":memory:".to_string(),
        })
        .unwrap();
        let identity = pirate_identity::SecureIdentity::generate().unwrap();
        let node_id = to_hex(&identity.signing_key.verifying_key().to_bytes());
        let state = Arc::new(Mutex::new(NodeState::new(
            vault,
            node_id,
            identity,
            "host_user".to_string(),
        )));

        let friend_id = pirate_identity::SecureIdentity::generate().unwrap();
        let friend_pk = friend_id.signing_key.verifying_key().to_bytes();
        let friend_pk_hex = to_hex(&friend_pk);
        {
            let guard = state.lock().unwrap();
            let _ = guard.vault.store_friend(&friend_pk_hex, "alice", "friend");
            let claim = pirate_pns::HandleClaim {
                handle: "alicesite".to_string(),
                owner_pubkey: friend_pk,
                hash: [42u8; 32],
                sequence: 1,
                timestamp: 1000,
                nonce: 0,
                signature: [0u8; 64],
            };
            let _ = guard.vault.store_pns_claim(&claim);
        }

        let q = ProfileQuery {
            pubkey: None,
            handle: Some("alice".to_string()),
        };
        let resp = api_profile_get_handler(State(Arc::clone(&state)), Query(q))
            .await
            .into_response();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let val: serde_json::Value = serde_json::from_slice(&body).unwrap();

        assert_eq!(val["handle"], "alice");
        assert_eq!(val["is_self"], false);
        assert_eq!(val["is_friend"], true);
        let domains = val["domains"].as_array().unwrap();
        assert_eq!(domains.len(), 1);
        assert_eq!(domains[0]["handle"], "alicesite");
    }

    #[tokio::test]
    async fn test_blob_etag_304_and_network_invite_api() {
        let vault = pirate_storage::SqliteVault::new(pirate_storage::VaultConfig {
            max_capacity_bytes: 1024 * 1024,
            db_path: ":memory:".to_string(),
        })
        .unwrap();
        let identity = pirate_identity::SecureIdentity::generate().unwrap();
        let node_id = to_hex(&identity.signing_key.verifying_key().to_bytes());
        let state = Arc::new(Mutex::new(NodeState::new(
            vault,
            node_id,
            identity,
            "inviter".to_string(),
        )));

        let block = Block::new(b"immutable blake3 asset".to_vec()).unwrap();
        let cid_hex = to_hex(&block.cid);
        {
            let mut guard = state.lock().unwrap();
            guard.vault.store_block(&block, true).unwrap();
            guard.is_public = true;
            guard.public_addr = Some("203.0.113.77:9001".to_string());
        }

        // First fetch returns 200 OK with ETag
        let res1 = blob_handler(State(Arc::clone(&state)), HeaderMap::new(), Path(cid_hex.clone())).await;
        assert_eq!(res1.status(), StatusCode::OK);
        let etag = res1.headers().get(header::ETAG).unwrap().to_str().unwrap().to_string();
        assert_eq!(etag, format!("\"{}\"", cid_hex));

        // Conditional GET with matching If-None-Match short-circuits with 304 Not Modified
        let mut cond_headers = HeaderMap::new();
        cond_headers.insert(header::IF_NONE_MATCH, etag.parse().unwrap());
        let res2 = blob_handler(State(Arc::clone(&state)), cond_headers, Path(cid_hex)).await;
        assert_eq!(res2.status(), StatusCode::NOT_MODIFIED);

        // /api/network/invite returns public join command & pirate:// URI
        let inv_resp = api_network_invite_handler(State(state)).await.into_response();
        assert_eq!(inv_resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(inv_resp.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["is_public"], true);
        assert_eq!(json["join_addr"], "203.0.113.77:9001");
        assert_eq!(json["join_command"], "./start.sh --join 203.0.113.77:9001");
        assert_eq!(json["pirate_uri"], "pirate://203.0.113.77:9001");
    }

    #[tokio::test]
    async fn test_auth_onboarding_signin_signout_and_unlock() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "pirate_auth_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let key_path = tmp_dir.join("node_identity.key");

        let vault = pirate_storage::SqliteVault::new(pirate_storage::VaultConfig {
            max_capacity_bytes: 1024 * 1024,
            db_path: ":memory:".to_string(),
        })
        .unwrap();
        let guest_id = pirate_identity::SecureIdentity::generate().unwrap();
        let guest_nid = to_hex(&guest_id.signing_key.verifying_key().to_bytes());
        let mut ns = NodeState::new(vault, guest_nid, guest_id, "guest".to_string());
        ns.identity_path = key_path.clone();
        ns.signed_in = false;
        ns.needs_onboarding = true;
        let state = Arc::new(Mutex::new(ns));

        // 1. Status starts in NeedsOnboarding
        let resp = api_auth_status_handler(State(Arc::clone(&state)))
            .await
            .into_response();
        let val: serde_json::Value =
            serde_json::from_slice(&axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(val["signed_in"], false);
        assert_eq!(val["needs_onboarding"], true);

        // 2. Recovery phrase blocked while signed out
        let resp = api_auth_recovery_phrase_handler(State(Arc::clone(&state)))
            .await
            .into_response();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // 3. Generate mnemonic + complete onboarding with passphrase
        let gen_resp = api_auth_generate_mnemonic_handler().await.into_response();
        let gen_val: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(gen_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let mnemonic = gen_val["mnemonic"].as_str().unwrap().to_string();
        assert_eq!(mnemonic.split_whitespace().count(), 24);

        let signin_resp = api_auth_signin_handler(
            State(Arc::clone(&state)),
            Json(AuthSignInRequest {
                handle: "@captain_calico".to_string(),
                mnemonic: mnemonic.clone(),
                passphrase: Some("rum42".to_string()),
                bio: Some("Sailing the P2P seas".to_string()),
                avatar: None,
                join_peer: None,
                remember_on_device: Some(true),
            }),
        )
        .await
        .into_response();
        assert_eq!(signin_resp.status(), StatusCode::OK);
        let signin_val: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(signin_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(signin_val["signed_in"], true);
        assert_eq!(signin_val["handle"], "captain_calico");
        let original_node_id = signin_val["node_id"].as_str().unwrap().to_string();
        assert!(key_path.exists());

        // 4. Recovery phrase accessible while signed in
        let rec_resp = api_auth_recovery_phrase_handler(State(Arc::clone(&state)))
            .await
            .into_response();
        assert_eq!(rec_resp.status(), StatusCode::OK);
        let rec_val: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(rec_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(rec_val["mnemonic_phrase"], mnemonic);

        // 5. Sign out (keep saved key)
        let out_resp = api_auth_signout_handler(
            State(Arc::clone(&state)),
            Some(Json(AuthSignOutRequest {
                forget_key: Some(false),
            })),
        )
        .await
        .into_response();
        let out_val: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(out_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(out_val["signed_in"], false);
        assert_eq!(out_val["has_saved_identity"], true);
        assert_eq!(out_val["locked_passphrase"], true);

        // 6. Wrong passphrase unlock fails; right passphrase restores exact same node_id
        let bad_unlock = api_auth_unlock_handler(
            State(Arc::clone(&state)),
            Json(AuthUnlockRequest {
                passphrase: Some("wrong".to_string()),
            }),
        )
        .await
        .into_response();
        assert_eq!(bad_unlock.status(), StatusCode::UNAUTHORIZED);

        let ok_unlock = api_auth_unlock_handler(
            State(Arc::clone(&state)),
            Json(AuthUnlockRequest {
                passphrase: Some("rum42".to_string()),
            }),
        )
        .await
        .into_response();
        assert_eq!(ok_unlock.status(), StatusCode::OK);
        let ok_val: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(ok_unlock.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(ok_val["node_id"], original_node_id);
        assert_eq!(ok_val["handle"], "captain_calico");

        // 7. Sign out & forget key removes file and resets to needs_onboarding
        let forget_resp = api_auth_signout_handler(
            State(Arc::clone(&state)),
            Some(Json(AuthSignOutRequest {
                forget_key: Some(true),
            })),
        )
        .await
        .into_response();
        let forget_val: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(forget_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(forget_val["signed_in"], false);
        assert_eq!(forget_val["needs_onboarding"], true);
        assert!(!key_path.exists());

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn test_anonymous_public_gateway_and_csrf_auth_guards() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        async fn send_raw_http(router: Router, raw_req: &str) -> String {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let _ = axum::serve(listener, router).await;
            });
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            stream.write_all(raw_req.as_bytes()).await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap();
            server.abort();
            String::from_utf8_lossy(&buf[..n]).to_string()
        }

        let make_state = |signed_in: bool, anon: bool, pub_gw: bool| {
            let vault = pirate_storage::SqliteVault::new(pirate_storage::VaultConfig {
                max_capacity_bytes: 1024 * 1024,
                db_path: ":memory:".to_string(),
            })
            .unwrap();
            let id = pirate_identity::SecureIdentity::generate().unwrap();
            let nid = to_hex(&id.signing_key.verifying_key().to_bytes());
            let mut ns = NodeState::new(vault, nid, id, "tester".to_string());
            ns.signed_in = signed_in;
            ns.anonymous_mode = anon;
            ns.public_gateway = pub_gw;
            Arc::new(Mutex::new(ns))
        };

        // 1. Public anonymous gateway accepts external Host GETs, redirects / -> /portal, blocks POSTs & private GETs
        let r_root = send_raw_http(
            build_router(make_state(false, true, true)),
            "GET / HTTP/1.1\r\nHost: gateway.mycrew.org\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r_root.starts_with("HTTP/1.1 307"), "got: {}", r_root);

        let r_portal = send_raw_http(
            build_router(make_state(false, true, true)),
            "GET /portal HTTP/1.1\r\nHost: gateway.mycrew.org\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r_portal.starts_with("HTTP/1.1 200"), "got: {}", r_portal);
        assert!(r_portal.to_lowercase().contains("x-pirate-gateway-mode: anonymous-public-readonly"));

        let r_post = send_raw_http(
            build_router(make_state(false, true, true)),
            "POST /api/auth/signout HTTP/1.1\r\nHost: gateway.mycrew.org\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r_post.starts_with("HTTP/1.1 403"), "got: {}", r_post);

        let r_priv = send_raw_http(
            build_router(make_state(false, true, true)),
            "GET /api/auth/recovery-phrase HTTP/1.1\r\nHost: gateway.mycrew.org\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r_priv.starts_with("HTTP/1.1 403"), "got: {}", r_priv);

        // 2. Non-anonymous node with public_gateway=true is rejected by defense-in-depth middleware
        let r_bad = send_raw_http(
            build_router(make_state(true, false, true)),
            "GET /portal HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r_bad.starts_with("HTTP/1.1 403"), "got: {}", r_bad);

        // 3. Personal node blocks DNS rebinding (evil Host) & CSRF (evil Origin)
        let r_rebind = send_raw_http(
            build_router(make_state(true, false, false)),
            "GET /portal HTTP/1.1\r\nHost: evil-rebind.attacker.com:8080\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r_rebind.starts_with("HTTP/1.1 403"), "got: {}", r_rebind);

        let r_csrf = send_raw_http(
            build_router(make_state(true, false, false)),
            "POST /api/auth/signout HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nOrigin: https://phishing.example.com\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r_csrf.starts_with("HTTP/1.1 403"), "got: {}", r_csrf);

        // 4. Signed-out personal node redirects /apps/tube -> / and rejects API writes with 401
        let r_sub = send_raw_http(
            build_router(make_state(false, false, false)),
            "GET /apps/tube HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r_sub.starts_with("HTTP/1.1 303"), "got: {}", r_sub);

        let r_api_unauth = send_raw_http(
            build_router(make_state(false, false, false)),
            "POST /api/profile/update HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r_api_unauth.starts_with("HTTP/1.1 401"), "got: {}", r_api_unauth);
    }

    #[tokio::test]
    async fn test_global_search_notifications_and_storage_management_apis() {
        let vault = pirate_storage::SqliteVault::new(pirate_storage::VaultConfig {
            max_capacity_bytes: 32 * 1024 * 1024,
            db_path: ":memory:".to_string(),
        })
        .unwrap();
        let id = pirate_identity::SecureIdentity::generate().unwrap();
        let nid = to_hex(&id.signing_key.verifying_key().to_bytes());
        let state = Arc::new(Mutex::new(NodeState::new(
            vault,
            nid,
            id,
            "blackbeard".to_string(),
        )));

        // Store a pinned block, an unpinned block, and a PirateTube video record
        let pinned_blk = Block::new(b"pinned essential asset".to_vec()).unwrap();
        let unpinned_blk = Block::new(b"evictable cache data".to_vec()).unwrap();
        let pinned_cid = to_hex(&pinned_blk.cid);
        {
            let mut guard = state.lock().unwrap();
            guard.vault.store_block(&pinned_blk, true).unwrap();
            guard.vault.store_block(&unpinned_blk, false).unwrap();
            let rec = pirate_block::AppRecord::new(
                "tube",
                "video",
                "vid_test",
                "blackbeard",
                r#"{"title":"Sovereign Mesh Tutorial","description":"How to sail P2P"}"#,
                &guard.identity.signing_key,
            );
            guard.vault.store_app_record(&rec).unwrap();
        }

        // 1. Global search finds the PirateTube video
        let s_resp = api_global_search_handler(
            State(Arc::clone(&state)),
            Query(SearchQuery {
                q: Some("Sovereign Mesh".to_string()),
            }),
        )
        .await
        .into_response();
        assert_eq!(s_resp.status(), StatusCode::OK);
        let s_val: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(s_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(s_val["app_count"], 1);
        assert_eq!(s_val["app_results"][0]["app"], "PirateTube");

        // 2. Storage stats, pin toggle, and prune unpinned cache
        let st_resp = api_storage_stats_handler(State(Arc::clone(&state)))
            .await
            .into_response();
        let st_val: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(st_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(st_val["pinned_count"], 1);
        assert_eq!(st_val["unpinned_count"], 1);

        let prune_resp = api_storage_prune_handler(State(Arc::clone(&state)))
            .await
            .into_response();
        let prune_val: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(prune_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(prune_val["deleted_count"], 1);

        // Unpin the remaining block via API
        let pin_resp = api_storage_pin_handler(
            State(Arc::clone(&state)),
            Json(StoragePinBody {
                cid: pinned_cid,
                pinned: false,
            }),
        )
        .await
        .into_response();
        assert_eq!(pin_resp.status(), StatusCode::OK);

        // 3. Notifications API returns cleanly
    let n_resp = api_notifications_handler(State(state)).await.into_response();
        assert_eq!(n_resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_acoustic_voice_modem_http_encode_and_decode_ingest() {
        let make = |handle: &str| {
            let vault = pirate_storage::SqliteVault::new(pirate_storage::VaultConfig {
                max_capacity_bytes: 4 * 1024 * 1024,
                db_path: ":memory:".to_string(),
            })
            .unwrap();
            let id = pirate_identity::SecureIdentity::generate().unwrap();
            let nid = to_hex(&id.signing_key.verifying_key().to_bytes());
            Arc::new(Mutex::new(NodeState::new(
                vault,
                nid,
                id,
                handle.to_string(),
            )))
        };

        let tx_node = make("radio_tx");
        let rx_node = make("radio_rx");

        // 1. Node A modulates a signed message into Bell 202 AFSK WAV audio
        let enc_resp = api_transports_acoustic_encode_handler(
            State(tx_node),
            Json(AcousticEncodeBody {
                text: "Hello over POTS voice line!".to_string(),
                channel: Some("general".to_string()),
                baud: Some(1200),
            }),
        )
        .await;
        assert_eq!(enc_resp.status(), StatusCode::OK);
        let wav_bytes = axum::body::to_bytes(enc_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(wav_bytes.starts_with(b"RIFF"));

        // 2. Node B demodulates the WAV audio and ingests the verified message into its SQLite vault!
        let dec_resp = ingest_acoustic_wav_bytes(&rx_node, &wav_bytes).await;
        assert_eq!(dec_resp.status(), StatusCode::OK);
        let dec_val: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(dec_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(dec_val["success"], true);
        assert_eq!(dec_val["decoded_count"], 1);
        assert_eq!(dec_val["detected_baud"], 1200);

        let msgs = rx_node
            .lock()
            .unwrap()
            .vault
            .get_channel_messages("general", 20)
            .unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].author_handle, "radio_tx");
        assert_eq!(msgs[0].content, "Hello over POTS voice line!");
    }

    #[tokio::test]
    async fn test_telemetry_reports_public_pool_health_and_never_zero_mesh_endpoint() {
        let vault = pirate_storage::SqliteVault::new(pirate_storage::VaultConfig {
            max_capacity_bytes: 32 * 1024 * 1024,
            db_path: ":memory:".to_string(),
        })
        .unwrap();
        let id = pirate_identity::SecureIdentity::generate().unwrap();
        let nid = to_hex(&id.signing_key.verifying_key().to_bytes());
        let mut ns = NodeState::new(vault, nid, id, "telemetry_tester".to_string());

        // Bind a real TCP transport on 0.0.0.0:0 so tcp_addr is literally "0.0.0.0:<port>"
        let tcp = pirate_transport::tcp::TcpTransportAdapter::bind("0.0.0.0:0")
            .await
            .unwrap();
        ns.transport = Some(Arc::new(tcp));
        // Add a connected peer representing the active public pool server
        ns.dht.add_peer(pirate_transport::PeerAddress::Tcp(
            "157.245.173.170:9001".parse().unwrap(),
        ));
        let state = Arc::new(Mutex::new(ns));

        let resp = api_node_telemetry_handler(State(state))
            .await
            .into_response();
        assert_eq!(resp.status(), StatusCode::OK);
        let val: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();

        let tcp_addr = val["tcp_addr"].as_str().unwrap_or("");
        assert!(tcp_addr.starts_with("0.0.0.0:"));
        let mesh_ep = val["mesh_endpoint"].as_str().unwrap_or("");
        assert!(
            !mesh_ep.contains("0.0.0.0"),
            "mesh_endpoint must never display 0.0.0.0, got: {}",
            mesh_ep
        );
        assert_eq!(mesh_ep, "157.245.173.170:9001");
        assert!(val["tx_bytes"].is_u64());
        assert!(val["rx_bytes"].is_u64());
        assert!(val["health_score"].as_u64().unwrap_or(0) > 0);
        assert_eq!(val["health_status"].as_str().unwrap_or(""), "GOOD");
        assert_eq!(val["preferred_chunk_kb"], 512);
        assert_eq!(val["peer_count"], 1);
        assert!(val["public_pool"].is_array());
        assert_eq!(val["connected_peers"].as_array().unwrap().len(), 1);
        assert!(val["active_transports"].is_array());
    }

    #[tokio::test]
    async fn test_live_acoustic_voice_modem_routing_file_pipe_and_bluetooth_apis() {
        let vault = pirate_storage::SqliteVault::new(pirate_storage::VaultConfig {
            max_capacity_bytes: 32 * 1024 * 1024,
            db_path: ":memory:".to_string(),
        })
        .unwrap();
        let id = pirate_identity::SecureIdentity::generate().unwrap();
        let nid = to_hex(&id.signing_key.verifying_key().to_bytes());
        let state = Arc::new(Mutex::new(NodeState::new(
            vault,
            nid,
            id,
            "voice_modem_op".to_string(),
        )));

        let tmp_wav = std::env::temp_dir().join(format!(
            "pirate_voice_pipe_test_{}.wav",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&tmp_wav);

        // 1. Activate live Bell 202 voice-modem routed to file_pipe with custom passphrase
        let act_resp = api_transports_acoustic_activate_handler(
            State(Arc::clone(&state)),
            Json(AcousticActivateBody {
                baud: Some(1200),
                route: Some("file_pipe".to_string()),
                target: Some(tmp_wav.display().to_string()),
                passphrase: Some("crew-voice-net".to_string()),
            }),
        )
        .await
        .into_response();
        assert_eq!(act_resp.status(), StatusCode::OK);

        // 2. Send encrypted test burst with loopback verification -> writes real WAV file & verifies zero plaintext
        let burst_resp = api_transports_acoustic_test_burst_handler(
            State(Arc::clone(&state)),
            Json(AcousticTestBurstBody {
                text: Some("ZERO_PLAINTEXT_VOICE_TEST_777".to_string()),
                baud: Some(1200),
                route: None,
                target: None,
                loopback: Some(true),
            }),
        )
        .await;
        assert_eq!(burst_resp.status(), StatusCode::OK);
        let burst_val: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(burst_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(burst_val["success"], true);
        assert_eq!(burst_val["encrypted"], true);
        assert_eq!(burst_val["loopback_verified"], true);

        // Wait briefly for file_pipe background writer thread, then verify WAV on disk decodes cleanly
        for _ in 0..30 {
            if tmp_wav.exists() && std::fs::metadata(&tmp_wav).map(|m| m.len() > 100).unwrap_or(false) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        let disk_wav = std::fs::read(&tmp_wav).expect("file_pipe should write playable WAV");
        assert!(disk_wav.starts_with(b"RIFF"));
        assert!(
            !disk_wav
                .windows(b"ZERO_PLAINTEXT_VOICE_TEST_777".len())
                .any(|w| w == b"ZERO_PLAINTEXT_VOICE_TEST_777"),
            "WAV audio file must never contain plaintext!"
        );
        // Must decode cleanly via node's active voice-modem passphrase
        let dec_resp = ingest_acoustic_wav_bytes(&state, &disk_wav).await;
        assert_eq!(dec_resp.status(), StatusCode::OK);
        let _ = std::fs::remove_file(&tmp_wav);

        // 3. Verify tx-poll returns queued burst for Browser WebAudio playback
        let poll_resp = api_transports_acoustic_tx_poll_handler(
            State(Arc::clone(&state)),
            Query(std::collections::HashMap::new()),
        )
        .await
        .into_response();
        let poll_val: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(poll_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(poll_val["active"], true);
        assert!(!poll_val["bursts"].as_array().unwrap().is_empty());

        // 4. Verify audio sinks & Bluetooth scan APIs respond cleanly
        let sinks_resp = api_transports_audio_sinks_handler().await.into_response();
        assert_eq!(sinks_resp.status(), StatusCode::OK);
        let bt_resp = api_transports_bluetooth_scan_handler(Query(std::collections::HashMap::new()))
            .await
            .into_response();
        assert_eq!(bt_resp.status(), StatusCode::OK);

        // 5. Detach acoustic link cleanly
        let det_resp = api_transports_detach_handler(
            State(Arc::clone(&state)),
            Json(DetachTransportBody {
                id: "acoustic_bell202".to_string(),
            }),
        )
        .await
        .into_response();
        assert_eq!(det_resp.status(), StatusCode::OK);
        assert!(state.lock().unwrap().acoustic_adapter.is_none());
    }
}
