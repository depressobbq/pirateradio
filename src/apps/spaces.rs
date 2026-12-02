use crate::gateway::html_escape;
use crate::net::broadcast_event;
use crate::node_state::{NodeState, WebRtcSignalMessage};
use axum::{
    extract::{Multipart, Path, Query, State},
    http::StatusCode,
    response::{Html, IntoResponse, Json, Redirect, Response},
    routing::{get, post},
    Router,
};
use pirate_block::{
    blake3, infer_mime_type, parse_hex_32, to_hex, ChannelMessage, DirectMessage,
    MessageAttachment, Space, SpaceChannel, SpaceModerationAction, SpacePinnedMessage, SpaceRole,
    SpaceWebhook,
};
use pirate_transport::TransportEvent;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

const SPACES_HTML: &str = include_str!("ui/spaces.html");

pub fn router() -> Router<Arc<Mutex<NodeState>>> {
    Router::new()
        .route("/", get(spaces_app_handler))
        .route("/spaces", get(spaces_app_handler))
        .route("/board", get(board_handler))
        .route("/board/post", post(board_post_handler))
        .route("/board/moderate", post(board_moderate_handler))
        .route("/call", get(call_handler))
        .route("/api/spaces", get(api_spaces_handler))
        .route("/api/spaces/create", post(api_space_create_handler))
        .route("/api/spaces/update", post(api_space_update_handler))
        .route("/api/spaces/channel/create", post(api_channel_create_handler))
        .route("/api/spaces/channel/update", post(api_channel_update_handler))
        .route("/api/friends", get(api_friends_get_handler))
        .route("/api/friends/add", post(api_friends_add_handler))
        .route("/api/friends/remove", post(api_friends_remove_handler))
        .route("/api/dm/peers", get(api_dm_peers_handler))
        .route("/api/dm/history", get(api_dm_history_handler))
        .route("/api/dm/send", post(api_dm_send_handler))
        .route("/api/spaces/roles", get(api_space_roles_handler))
        .route("/api/spaces/roles/create", post(api_space_role_create_handler))
        .route("/api/spaces/roles/delete", post(api_space_role_delete_handler))
        .route("/api/spaces/roles/assign", post(api_space_role_assign_handler))
        .route("/api/spaces/members", get(api_space_members_handler))
        .route("/api/spaces/moderate", post(api_space_moderate_handler))
        .route("/api/spaces/audit", get(api_space_audit_handler))
        .route("/api/spaces/message/delete", post(api_space_message_delete_handler))
        .route("/api/spaces/message/pin", post(api_space_message_pin_handler))
        .route("/api/spaces/pins", get(api_space_pins_handler))
        .route("/api/spaces/webhooks", get(api_space_webhooks_handler))
        .route("/api/spaces/webhooks/create", post(api_space_webhook_create_handler))
        .route("/api/spaces/webhooks/delete", post(api_space_webhook_delete_handler))
        .route("/api/spaces/webhook/:token", post(api_space_webhook_post_handler))
        .route("/api/messages", get(api_messages_handler))
        .route("/api/messages/react", post(api_message_react_handler))
        .route("/api/spaces/emojis", get(api_spaces_emojis_get_handler))
        .route("/api/spaces/emojis/add", post(api_spaces_emojis_add_handler))
        .route("/api/spaces/emojis/delete", post(api_spaces_emojis_delete_handler))
        .route("/api/gifs", get(api_gifs_get_handler))
        .route("/api/gifs/add", post(api_gifs_add_handler))
        .route("/api/gifs/delete", post(api_gifs_delete_handler))
        .route("/api/spaces/bundle/:space_id", get(api_spaces_bundle_handler))
        .route("/api/spaces/join", post(api_spaces_join_handler))
        .route("/api/spaces/discover", get(api_spaces_discover_handler))
        .route("/api/call/signal", post(api_call_signal_handler))
        .route("/api/call/poll", get(api_call_poll_handler))
        .route("/api/voice/rooms", get(api_voice_rooms_handler))
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
pub struct BoardQuery {
    pub channel: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct MessagesQuery {
    pub channel: Option<String>,
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub struct ModerationForm {
    pub channel: String,
    pub action: String,
    pub target: String,
}

#[derive(Debug, Deserialize)]
pub struct CallPollQuery {
    pub call_id: Option<String>,
    pub handle: Option<String>,
    pub since: Option<u64>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct CallSignalPayload {
    pub call_id: String,
    pub from_handle: String,
    pub to_handle: String,
    pub signal_type: String,
    pub payload: String,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct CreateSpaceRequest {
    pub name: String,
    #[serde(default)]
    pub icon: String,
    #[serde(default)]
    pub banner: String,
    pub description: String,
    #[serde(default)]
    pub theme: String,
    #[serde(default)]
    pub chat_background: String,
    #[serde(default = "pirate_block::default_bg_opacity")]
    pub bg_opacity: String,
    #[serde(default)]
    pub bg_blur: u32,
    #[serde(default = "pirate_block::default_true")]
    pub is_public: bool,
    #[serde(default = "pirate_block::default_retention_days")]
    pub retention_days: i64,
}

#[derive(Debug, Deserialize)]
pub struct UpdateSpaceRequest {
    pub space_id: String,
    pub name: Option<String>,
    pub icon: Option<String>,
    pub banner: Option<String>,
    pub description: Option<String>,
    pub theme: Option<String>,
    pub chat_background: Option<String>,
    pub bg_opacity: Option<String>,
    pub bg_blur: Option<u32>,
    pub is_public: Option<bool>,
    pub retention_days: Option<i64>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct JoinSpaceRequest {
    pub space_id: String,
    pub remote_addr: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SpaceQuery {
    pub space_id: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateRoleRequest {
    pub space_id: String,
    pub name: String,
    pub color: String,
    pub position: Option<u32>,
    pub is_admin: Option<bool>,
    pub can_moderate: Option<bool>,
    pub can_post: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct DeleteRoleRequest {
    pub space_id: String,
    pub role_id: String,
}

#[derive(Debug, Deserialize)]
pub struct AssignRoleRequest {
    pub space_id: String,
    pub member_pubkey: String,
    pub member_handle: String,
    pub role_id: String,
}

#[derive(Debug, Deserialize)]
pub struct ModerateRequest {
    pub space_id: String,
    pub action: String,
    pub target: String,
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Deserialize)]
pub struct DeleteMessageRequest {
    pub space_id: String,
    pub channel_id: String,
    pub message_id: String,
}

#[derive(Debug, Deserialize)]
pub struct PinMessageRequest {
    pub space_id: String,
    pub channel_id: String,
    pub message_id: String,
    pub action: String,
}

#[derive(Debug, Deserialize)]
pub struct ChannelPinsQuery {
    pub channel_id: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateWebhookRequest {
    pub space_id: String,
    pub channel_id: String,
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct DeleteWebhookRequest {
    pub id: String,
    pub space_id: String,
}

#[derive(Debug, Deserialize)]
pub struct WebhookPayload {
    pub username: Option<String>,
    pub content: String,
    #[allow(dead_code)]
    pub avatar_url: Option<String>,
}


#[derive(Debug, Deserialize, Serialize)]
pub struct CreateChannelRequest {
    pub space_id: String,
    pub name: String,
    pub channel_type: String, // "text" or "voice"
    pub topic: String,
    #[serde(default)]
    pub audio_quality: Option<String>,
    #[serde(default)]
    pub background: Option<String>,
}


#[derive(Debug, Deserialize, Serialize)]
pub struct UpdateChannelRequest {
    pub space_id: String,
    pub channel_id: String,
    pub name: Option<String>,
    pub topic: Option<String>,
    pub audio_quality: Option<String>,
    pub background: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct AddFriendRequest {
    pub handle: String,
    pub pubkey: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct RemoveFriendRequest {
    pub pubkey: String,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct SendDmRequest {
    pub to_pubkey: String,
    pub to_handle: String,
    pub content: String,
    #[serde(default)]
    pub attachment: Option<MessageAttachment>,
}

#[derive(Debug, Deserialize)]
pub struct DmHistoryQuery {
    pub peer: String,
    pub limit: Option<usize>,
}


pub async fn spaces_app_handler(State(state): State<Arc<Mutex<NodeState>>>) -> impl IntoResponse {
    let (handle, node_id, signed_in) = {
        let guard = state.lock().unwrap();
        (guard.handle.clone(), guard.node_id.clone(), guard.signed_in)
    };
    let safe_handle = html_escape(&handle);
    let initial = handle
        .chars()
        .next()
        .unwrap_or('?')
        .to_uppercase()
        .to_string();
    let short_id = &node_id[..16.min(node_id.len())];

    let html = SPACES_HTML
        .replace("__PIRATE_SIGNED_IN__", if signed_in { "true" } else { "false" })
        .replace("__PIRATE_NODE_ID_SHORT__", short_id)
        .replace("__PIRATE_NODE_ID__", &node_id)
        .replace("__PIRATE_HANDLE_INITIAL__", &initial)
        .replace("__PIRATE_HANDLE__", &safe_handle);

    Html(html)
}

fn build_enriched_space_members(
    guard: &NodeState,
    space: &Space,
    roles: &[SpaceRole],
) -> Vec<serde_json::Value> {
    use std::collections::HashMap;

    // Keyed by 64-char hex pubkey so each cryptographic identity appears once per space
    let mut by_pk: HashMap<[u8; 32], (String, String)> = HashMap::new(); // pk -> (handle, role_id)

    let default_admin_role = roles
        .iter()
        .find(|r| r.is_admin)
        .or_else(|| roles.first())
        .map(|r| r.id.clone())
        .unwrap_or_else(|| "_default".to_string());

    // 1. Explicit role assignments
    for m in guard.vault.get_all_space_members(&space.id).unwrap_or_default() {
        if m.member_pubkey.iter().any(|&b| b != 0)
            && !m.member_handle.eq_ignore_ascii_case("anonymous_relay")
        {
            by_pk.insert(m.member_pubkey, (m.member_handle, m.role_id));
        }
    }

    // 2. Space owner
    if space.owner_pubkey.iter().any(|&b| b != 0)
        && !space.owner_handle.trim().is_empty()
        && !space.owner_handle.eq_ignore_ascii_case("anonymous_relay")
    {
        by_pk
            .entry(space.owner_pubkey)
            .or_insert_with(|| (space.owner_handle.clone(), default_admin_role.clone()));
    }

    // 3. Active authors who have posted in any channel of this space
    for (pk, handle) in guard
        .vault
        .get_space_active_authors(&space.id)
        .unwrap_or_default()
    {
        if !handle.eq_ignore_ascii_case("anonymous_relay") {
            by_pk
                .entry(pk)
                .or_insert_with(|| (handle, "_default".to_string()));
        }
    }

    // 4. For Swarm Commons (and public spaces), include all known synced swarm operators
    if space.id == "commons" || space.is_public {
        for prof in guard.vault.get_all_user_profiles().unwrap_or_default() {
            if prof.pubkey.iter().any(|&b| b != 0)
                && !prof.handle.trim().is_empty()
                && !prof.handle.eq_ignore_ascii_case("anonymous_relay")
            {
                by_pk
                    .entry(prof.pubkey)
                    .or_insert_with(|| (prof.handle, "_default".to_string()));
            }
        }
        for claim in guard.vault.get_all_pns_claims().unwrap_or_default() {
            if claim.owner_pubkey.iter().any(|&b| b != 0)
                && !claim.handle.trim().is_empty()
                && !claim.handle.eq_ignore_ascii_case("anonymous_relay")
            {
                by_pk
                    .entry(claim.owner_pubkey)
                    .or_insert_with(|| (claim.handle, "_default".to_string()));
            }
        }
    }

    // 5. Always include the local signed-in operator
    if guard.signed_in && !guard.anonymous_mode && !guard.handle.trim().is_empty() {
        let my_pk = guard.identity.signing_key.verifying_key().to_bytes();
        let my_role = if my_pk == space.owner_pubkey {
            default_admin_role
        } else {
            "_default".to_string()
        };
        by_pk
            .entry(my_pk)
            .or_insert_with(|| (guard.handle.clone(), my_role));
    }

    let mut entries: Vec<([u8; 32], String, String)> = by_pk
        .into_iter()
        .filter(|(pk, (h, _))| !crate::apps::curation::is_author_blocked_in_vault(&guard.vault, pk, h))
        .map(|(pk, (h, r))| (pk, h, r))
        .collect();
    entries.sort_by_key(|a| a.1.to_lowercase());

    entries
        .into_iter()
        .map(|(pk, fallback_handle, role_id)| {
            let profile = guard.vault.get_user_profile(&pk).ok().flatten();
            let handle = profile
                .as_ref()
                .map(|p| p.handle.clone())
                .filter(|h| !h.trim().is_empty())
                .unwrap_or(fallback_handle);
            let avatar = profile.as_ref().map(|p| p.avatar.clone()).unwrap_or_default();
            let custom_status = profile
                .as_ref()
                .map(|p| p.custom_status.clone())
                .unwrap_or_default();
            let custom_font = profile
                .as_ref()
                .map(|p| p.custom_font.clone())
                .unwrap_or_default();
            let custom_font_cid = profile
                .as_ref()
                .map(|p| p.custom_font_cid.clone())
                .unwrap_or_default();
            let name_animation = profile
                .as_ref()
                .map(|p| p.name_animation.clone())
                .unwrap_or_default();
            let badge_style = profile
                .as_ref()
                .map(|p| p.badge_style.clone())
                .unwrap_or_default();
            let role = roles.iter().find(|r| r.id == role_id);
            serde_json::json!({
                "space_id": space.id,
                "member_pubkey": to_hex(&pk),
                "member_handle": handle,
                "role_id": role_id,
                "role_name": role.map(|r| r.name.as_str()).unwrap_or("📻 Operators"),
                "role_color": role.map(|r| r.color.as_str()).unwrap_or("#2ecc71"),
                "role_position": role.map(|r| r.position).unwrap_or(99),
                "is_admin": role.map(|r| r.is_admin).unwrap_or(false),
                "can_moderate": role.map(|r| r.can_moderate).unwrap_or(false),
                "avatar": avatar,
                "custom_status": custom_status,
                "custom_font": custom_font,
                "custom_font_cid": custom_font_cid,
                "name_animation": name_animation,
                "badge_style": badge_style,
            })
        })
        .collect()
}

pub async fn api_spaces_handler(State(state): State<Arc<Mutex<NodeState>>>) -> impl IntoResponse {
    let guard = state.lock().unwrap();
    let spaces = guard.vault.get_all_spaces().unwrap_or_default();
    let mut payload = Vec::new();
    for s in spaces {
        let channels = guard.vault.get_space_channels(&s.id).unwrap_or_default();
        let roles = guard.vault.get_space_roles(&s.id).unwrap_or_default();
        let webhooks = guard.vault.get_space_webhooks(&s.id).unwrap_or_default();
        let members_enriched = build_enriched_space_members(&guard, &s, &roles);
        payload.push(serde_json::json!({
            "id": s.id,
            "name": s.name,
            "icon": s.icon,
            "banner": s.banner,
            "description": s.description,
            "owner_handle": s.owner_handle,
            "owner_pubkey": to_hex(&s.owner_pubkey),
            "created_at": s.created_at,
            "theme": s.theme,
            "chat_background": s.chat_background,
            "bg_opacity": s.bg_opacity,
            "bg_blur": s.bg_blur,
            "is_public": s.is_public,
            "retention_days": s.retention_days,
            "channels": channels,
            "roles": roles,
            "members": members_enriched,
            "webhooks": webhooks,
        }));
    }
    Json(payload)
}

pub async fn api_space_create_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<CreateSpaceRequest>,
) -> impl IntoResponse {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let (space, channels, state_clone) = {
        let guard = state.lock().unwrap();
        let slug = body
            .name
            .to_lowercase()
            .chars()
        .filter(|c| c.is_alphanumeric() || *c == '-' || *c == '_')
            .collect::<String>();
        let space_id = format!("space_{}_{}", &guard.node_id[..6], slug);
        let owner_pubkey = guard.identity.signing_key.verifying_key().to_bytes();

        let banner = if body.banner.is_empty() {
            "linear-gradient(135deg, #1f2937, #111827)".to_string()
        } else {
            body.banner
        };

        let space = Space {
            id: space_id.clone(),
            name: body.name,
            icon: if body.icon.is_empty() {
                "⚔️".into()
            } else {
                body.icon
            },
            banner,
            description: body.description,
            owner_handle: guard.handle.clone(),
            owner_pubkey,
            created_at: now,
            theme: body.theme,
            chat_background: body.chat_background,
            bg_opacity: if body.bg_opacity.is_empty() { "0.20".to_string() } else { body.bg_opacity },
            bg_blur: body.bg_blur,
            is_public: body.is_public,
            retention_days: body.retention_days,
        };

        let default_channels = vec![
            SpaceChannel {
                id: format!("{}_general", space_id),
                space_id: space_id.clone(),
                name: "general".to_string(),
                channel_type: "text".to_string(),
                topic: "General community chat".to_string(),
                position: 0,
                audio_quality: String::new(),
                background: String::new(),
            },
            SpaceChannel {
                id: format!("{}_voice", space_id),
                space_id: space_id.clone(),
                name: "Voice Lounge".to_string(),
                channel_type: "voice".to_string(),
                topic: "Sovereign P2P WebRTC Voice Room".to_string(),
                position: 1,
                audio_quality: "48000:128000".to_string(),
                background: String::new(),
            },
        ];

        let _ = guard.vault.store_space(&space);
        let _ = guard.vault.seed_default_roles_for_space(&space_id, owner_pubkey, &guard.handle);
        for ch in &default_channels {
            let _ = guard.vault.store_space_channel(ch);
        }

        (space, default_channels, Arc::clone(&state))
    };

    let announce = TransportEvent::SpaceAnnounce {
        space: space.clone(),
        channels: channels.clone(),
    };
    broadcast_event(&state_clone, &announce).await;

    Json(serde_json::json!({
        "success": true,
        "space": space,
        "channels": channels,
    }))
}

pub async fn api_channel_create_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<CreateChannelRequest>,
) -> impl IntoResponse {
    let clean_slug: String = body
        .name
        .trim()
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let channel_id = format!(
        "{}_{}",
        body.space_id,
        if clean_slug.trim_matches('-').is_empty() {
            "channel".to_string()
        } else {
            clean_slug.trim_matches('-').to_string()
        }
    );

    let channel = SpaceChannel {
        id: channel_id,
        space_id: body.space_id.clone(),
        name: body.name,
        channel_type: body.channel_type,
        topic: body.topic,
        position: 10,
        audio_quality: body.audio_quality.unwrap_or_default(),
        background: body.background.unwrap_or_default(),
    };

    let announce_evt = {
        let guard = state.lock().unwrap();
        let caller_pubkey = guard.identity.signing_key.verifying_key().to_bytes();
        if !guard.vault.is_user_space_admin(&body.space_id, &caller_pubkey) {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "error": "Only space owner or admin can create channels" })),
            )
                .into_response();
        }
        let _ = guard.vault.store_space_channel(&channel);
        guard
            .vault
            .get_all_spaces()
            .unwrap_or_default()
            .into_iter()
            .find(|s| s.id == body.space_id)
            .map(|space| {
                let channels = guard
                    .vault
                    .get_space_channels(&space.id)
                    .unwrap_or_default();
                TransportEvent::SpaceAnnounce { space, channels }
            })
    };

    if let Some(evt) = announce_evt {
        broadcast_event(&state, &evt).await;
    }

    Json(serde_json::json!({
        "success": true,
        "channel": channel,
    }))
    .into_response()
}

pub async fn api_channel_update_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<UpdateChannelRequest>,
) -> impl IntoResponse {
    let (channel, announce_evt) = {
        let guard = state.lock().unwrap();
        let caller_pubkey = guard.identity.signing_key.verifying_key().to_bytes();
        if !guard.vault.is_user_space_admin(&body.space_id, &caller_pubkey) {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "error": "Only space owner or admin can update channels" })),
            )
                .into_response();
        }

        let mut channel = match guard.vault.get_space_channel(&body.channel_id) {
            Ok(Some(ch)) if ch.space_id == body.space_id => ch,
            _ => {
                return (
                    StatusCode::NOT_FOUND,
                    Json(serde_json::json!({ "error": "Channel not found in space" })),
                )
                    .into_response()
            }
        };

        if let Some(n) = body.name {
            if !n.trim().is_empty() {
                channel.name = n;
            }
        }
        if let Some(t) = body.topic {
            channel.topic = t;
        }
        if let Some(aq) = body.audio_quality {
            channel.audio_quality = aq;
        }
        if let Some(bg) = body.background {
            channel.background = bg;
        }

        let _ = guard.vault.store_space_channel(&channel);
        let announce_evt = guard
            .vault
            .get_all_spaces()
            .unwrap_or_default()
            .into_iter()
            .find(|s| s.id == body.space_id)
            .map(|space| {
                let channels = guard
                    .vault
                    .get_space_channels(&space.id)
                    .unwrap_or_default();
                TransportEvent::SpaceAnnounce { space, channels }
            });
        (channel, announce_evt)
    };

    if let Some(evt) = announce_evt {
        broadcast_event(&state, &evt).await;
    }

    Json(serde_json::json!({
        "success": true,
        "channel": channel,
    }))
    .into_response()
}

pub async fn api_friends_get_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
) -> impl IntoResponse {
    let guard = state.lock().unwrap();
    let friends = guard.vault.get_all_friends().unwrap_or_default();
    Json(serde_json::json!({
        "success": true,
        "friends": friends,
    }))
}

pub async fn api_friends_add_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<AddFriendRequest>,
) -> impl IntoResponse {
    let guard = state.lock().unwrap();
    let clean_handle = body.handle.trim().trim_start_matches('@').to_string();
    let (pubkey, resolved_handle) = if let Some(pk) = body.pubkey {
        let trimmed_pk = pk.trim().to_lowercase();
        if parse_hex_32(&trimmed_pk).is_none() {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Invalid 64-character hex public key" })),
            )
                .into_response();
        }
        (trimmed_pk, clean_handle)
    } else if let Some(pk_bytes) = parse_hex_32(&clean_handle) {
        let pk_lower = clean_handle.to_lowercase();
        let h = guard
            .vault
            .get_user_profile(&pk_bytes)
            .ok()
            .flatten()
            .map(|p| p.handle)
            .unwrap_or_else(|| pk_lower[..12].to_string());
        (pk_lower, h)
    } else if let Ok(Some(prof)) = guard.vault.get_user_profile_by_handle(&clean_handle) {
        (to_hex(&prof.pubkey), prof.handle)
    } else if let Ok(Some(claim)) = guard.vault.resolve_pns_claim(&clean_handle) {
        (to_hex(&claim.owner_pubkey), claim.handle)
    } else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": format!("Handle '@{}' not found in local PNS/profile cache. Enter their 64-char Ed25519 public key instead.", clean_handle)
            })),
        )
            .into_response();
    };

    let _ = guard.vault.store_friend(&pubkey, &resolved_handle, "friend");
    Json(serde_json::json!({
        "success": true,
        "pubkey": pubkey,
        "handle": resolved_handle,
        "status": "friend",
    }))
    .into_response()
}

pub async fn api_friends_remove_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<RemoveFriendRequest>,
) -> impl IntoResponse {
    let guard = state.lock().unwrap();
    let _ = guard.vault.remove_friend(&body.pubkey);
    Json(serde_json::json!({ "success": true }))
}

pub async fn api_dm_peers_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
) -> impl IntoResponse {
    let guard = state.lock().unwrap();
    let my_pubkey = guard.node_id.clone();
    let prefs = crate::apps::curation::load_prefs(&guard.vault);
    let peers: Vec<_> = guard
        .vault
        .get_recent_dm_peers(&my_pubkey)
        .unwrap_or_default()
        .into_iter()
        .filter(|p| !crate::apps::curation::is_user_blocked(&prefs, &p.peer_pubkey, &p.peer_handle))
        .map(|mut p| {
            let (subj, body) = crate::apps::inbox::decode_mail_payload(&p.last_message);
            if let Some(s) = subj {
                p.last_message = format!("[{}] {}", s, body);
            }
            p
        })
        .collect();
    Json(serde_json::json!({
        "success": true,
        "peers": peers,
    }))
}

pub async fn api_dm_history_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Query(query): Query<DmHistoryQuery>,
) -> impl IntoResponse {
    let guard = state.lock().unwrap();
    let my_pubkey = guard.node_id.clone();
    let prefs = crate::apps::curation::load_prefs(&guard.vault);
    let limit = query.limit.unwrap_or(50);
    let messages: Vec<_> = guard
        .vault
        .get_direct_messages_between(&my_pubkey, &query.peer, limit)
        .unwrap_or_default()
        .into_iter()
        .filter(|m| !crate::apps::curation::is_user_blocked(&prefs, &m.from_pubkey, &m.from_handle))
        .map(|mut m| {
            let (subj, body) = crate::apps::inbox::decode_mail_payload(&m.content);
            if let Some(s) = subj {
                m.content = format!("📧 [{}]\n{}", s, body);
            }
            m
        })
        .collect();
    let _ = guard.vault.mark_direct_messages_as_read(&my_pubkey, &query.peer);

    Json(serde_json::json!({
        "success": true,
        "peer": query.peer,
        "messages": messages,
    }))
}

pub async fn api_dm_send_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<SendDmRequest>,
) -> impl IntoResponse {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    let prepared = {
        let guard = state.lock().unwrap();
        // Resolve recipient pubkey cleanly if the UI passed only a handle (e.g. from + button or menu)
        let mut resolved_pubkey = body.to_pubkey.trim().to_lowercase();
        let (parsed_handle, parsed_pk) = crate::apps::inbox::parse_pirate_address(&body.to_handle);
        if resolved_pubkey.len() != 64 {
            if let Some(pk) = parsed_pk {
                resolved_pubkey = pk;
            }
        }
        let clean_handle = if !parsed_handle.is_empty() {
            parsed_handle
        } else {
            body.to_handle.trim().trim_start_matches('@').to_string()
        };
        if resolved_pubkey.len() != 64 && !clean_handle.is_empty() {
            if let Ok(Some(prof)) = guard.vault.get_user_profile_by_handle(&clean_handle) {
                resolved_pubkey = pirate_block::to_hex(&prof.pubkey);
            } else if let Ok(Some(claim)) = guard.vault.resolve_pns_claim(&clean_handle) {
                resolved_pubkey = pirate_block::to_hex(&claim.owner_pubkey);
            } else if let Some((pk, _)) = guard.vault.find_author_pubkey_by_handle(&clean_handle) {
                resolved_pubkey = pirate_block::to_hex(&pk);
            }
        }

        let now_secs = now / 1000;
        let canonical_target_root =
            crate::devices::canonical_root_pubkey(&guard.vault, &resolved_pubkey, now_secs);
        let mut target_pubkeys = vec![resolved_pubkey.clone()];
        if !target_pubkeys.iter().any(|p| p == &canonical_target_root) {
            target_pubkeys.push(canonical_target_root.clone());
        }
        for dev_pk in crate::devices::list_active_device_pubkeys_for_root(
            &guard.vault,
            &canonical_target_root,
            now_secs,
        ) {
            if !target_pubkeys.iter().any(|p| p == &dev_pk) {
                target_pubkeys.push(dev_pk);
            }
        }

        let id = format!("dm_{}_{}", guard.node_id, now);
        // Mandatory E2EE: NEVER silently downgrade failed encryption to raw plaintext!
        let mut envelopes = Vec::new();
        for (idx, to_pk) in target_pubkeys.into_iter().enumerate() {
            let Ok(encrypted_content) = pirate_block::encrypt_dm_content(
                &guard.identity.signing_key,
                &to_pk,
                &body.content,
            ) else {
                continue;
            };
            let env_id = if idx == 0 {
                id.clone()
            } else {
                format!("{}_dev{}", id, idx)
            };
            envelopes.push(pirate_block::DirectMessageEnvelope::new(
                env_id,
                guard.node_id.clone(),
                to_pk,
                guard.handle.clone(),
                clean_handle.clone(),
                encrypted_content,
                body.attachment.clone(),
                now_secs,
                7 * 86400, // 7 days TTL (seconds)
                &guard.identity.signing_key,
            ));
        }

        if envelopes.is_empty() {
            Err("Cannot send encrypted DM: recipient has no valid Ed25519 public key cached yet.".to_string())
        } else {
            let dm = DirectMessage {
                id,
                from_pubkey: guard.node_id.clone(),
                to_pubkey: resolved_pubkey.clone(),
                from_handle: guard.handle.clone(),
                to_handle: clean_handle.clone(),
                content: body.content.clone(),
                attachment: body.attachment.clone(),
                timestamp: now,
                is_read: true,
            };
            let _ = guard.vault.store_direct_message(&dm);
            let _ = guard.vault.store_friend(&resolved_pubkey, &clean_handle, "friend");
            Ok((dm, envelopes, Arc::clone(&state)))
        }
    };

    let (dm, envelopes, state_clone) = match prepared {
        Ok(res) => res,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "success": false, "error": msg })),
            )
                .into_response();
        }
    };

    for envelope in envelopes {
        crate::net::deposit_offline_envelope_to_relays(&state_clone, &envelope).await;
    }

    Json(serde_json::json!({
        "success": true,
        "message": dm,
    }))
    .into_response()
}

pub async fn api_space_update_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<UpdateSpaceRequest>,
) -> impl IntoResponse {
    let (space, channels, state_clone) = {
        let guard = state.lock().unwrap();
        let caller_pubkey = guard.identity.signing_key.verifying_key().to_bytes();
        if !guard.vault.is_user_space_admin(&body.space_id, &caller_pubkey) {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "error": "Only space owner or admin can update space settings" })),
            )
                .into_response();
        }
        let mut space = match guard.vault.get_space(&body.space_id) {
            Ok(Some(s)) => s,
            _ => return (StatusCode::NOT_FOUND, Json(serde_json::json!({ "error": "Space not found" }))).into_response(),
        };
        if let Some(n) = body.name { if !n.trim().is_empty() { space.name = n; } }
        if let Some(i) = body.icon { if !i.trim().is_empty() { space.icon = i; } }
        if let Some(b) = body.banner { space.banner = b; }
        if let Some(d) = body.description { space.description = d; }
        if let Some(t) = body.theme { space.theme = t; }
        if let Some(cb) = body.chat_background { space.chat_background = cb; }
        if let Some(op) = body.bg_opacity { space.bg_opacity = op; }
        if let Some(bl) = body.bg_blur { space.bg_blur = bl; }
        if let Some(publ) = body.is_public { space.is_public = publ; }
        if let Some(ret) = body.retention_days { space.retention_days = ret; }

        let _ = guard.vault.store_space(&space);
        let channels = guard.vault.get_space_channels(&space.id).unwrap_or_default();
        (space, channels, Arc::clone(&state))
    };

    let announce = TransportEvent::SpaceAnnounce {
        space: space.clone(),
        channels: channels.clone(),
    };
    broadcast_event(&state_clone, &announce).await;

    Json(serde_json::json!({
        "success": true,
        "space": space,
    })).into_response()
}

pub async fn api_space_roles_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Query(query): Query<SpaceQuery>,
) -> impl IntoResponse {
    let guard = state.lock().unwrap();
    let roles = guard.vault.get_space_roles(&query.space_id).unwrap_or_default();
    Json(roles)
}

pub async fn api_space_role_create_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<CreateRoleRequest>,
) -> impl IntoResponse {
    let guard = state.lock().unwrap();
    let caller_pubkey = guard.identity.signing_key.verifying_key().to_bytes();
    if !guard.vault.is_user_space_admin(&body.space_id, &caller_pubkey) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Unauthorized: space admin rights required" })),
        )
            .into_response();
    }
    let role_slug = body.name.to_lowercase().chars().filter(|c| c.is_alphanumeric() || *c == '_').collect::<String>();
    let role_id = format!("{}_role_{}", body.space_id, role_slug);
    let role = SpaceRole {
        id: role_id,
        space_id: body.space_id,
        name: body.name,
        color: if body.color.is_empty() { "#3498db".to_string() } else { body.color },
        position: body.position.unwrap_or(10),
        is_admin: body.is_admin.unwrap_or(false),
        can_moderate: body.can_moderate.unwrap_or(false),
        can_post: body.can_post.unwrap_or(true),
    };
    let _ = guard.vault.store_space_role(&role);
    Json(serde_json::json!({ "success": true, "role": role })).into_response()
}

pub async fn api_space_role_delete_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<DeleteRoleRequest>,
) -> impl IntoResponse {
    let guard = state.lock().unwrap();
    let caller_pubkey = guard.identity.signing_key.verifying_key().to_bytes();
    if !guard.vault.is_user_space_admin(&body.space_id, &caller_pubkey) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Unauthorized: space admin rights required" })),
        )
            .into_response();
    }
    let _ = guard.vault.delete_space_role(&body.space_id, &body.role_id);
    Json(serde_json::json!({ "success": true })).into_response()
}

pub async fn api_space_members_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Query(query): Query<SpaceQuery>,
) -> impl IntoResponse {
    let guard = state.lock().unwrap();
    let roles = guard.vault.get_space_roles(&query.space_id).unwrap_or_default();
    if let Ok(Some(space)) = guard.vault.get_space(&query.space_id) {
        return Json(build_enriched_space_members(&guard, &space, &roles));
    }
    let members = guard
        .vault
        .get_all_space_members(&query.space_id)
        .unwrap_or_default();
    let mut enriched = Vec::new();
    for m in members {
        let role = roles.iter().find(|r| r.id == m.role_id);
        enriched.push(serde_json::json!({
            "space_id": m.space_id,
            "member_pubkey": to_hex(&m.member_pubkey),
            "member_handle": m.member_handle,
            "role_id": m.role_id,
            "role_name": role.map(|r| r.name.as_str()).unwrap_or("📻 Operators"),
            "role_color": role.map(|r| r.color.as_str()).unwrap_or("#2ecc71"),
            "role_position": role.map(|r| r.position).unwrap_or(99),
            "is_admin": role.map(|r| r.is_admin).unwrap_or(false),
            "can_moderate": role.map(|r| r.can_moderate).unwrap_or(false),
        }));
    }
    Json(enriched)
}

pub async fn api_space_role_assign_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<AssignRoleRequest>,
) -> impl IntoResponse {
    let guard = state.lock().unwrap();
    let caller_pubkey = guard.identity.signing_key.verifying_key().to_bytes();
    if !guard.vault.is_user_space_admin(&body.space_id, &caller_pubkey) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Unauthorized: space admin rights required" })),
        )
            .into_response();
    }
    let pubkey_bytes = match pirate_block::parse_hex_32(&body.member_pubkey) {
        Some(pk) => pk,
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Invalid 64-character hex member public key" })),
            )
                .into_response();
        }
    };
    let _ = guard.vault.assign_member_role(&body.space_id, &pubkey_bytes, &body.member_handle, &body.role_id);
    Json(serde_json::json!({ "success": true })).into_response()
}

pub async fn api_space_moderate_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<ModerateRequest>,
) -> impl IntoResponse {
    let guard = state.lock().unwrap();
    let caller_pubkey = guard.identity.signing_key.verifying_key().to_bytes();
    if !guard.vault.is_user_space_admin_or_mod(&body.space_id, &caller_pubkey) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Unauthorized: moderation privileges required" })),
        )
            .into_response();
    }

    let action_lower = body.action.to_lowercase();
    if action_lower == "unban" || action_lower == "unmute" {
        let _ = guard.vault.unban_user_in_space(&body.space_id, &body.target);
    } else {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let act = SpaceModerationAction {
            id: format!("mod_{}_{}", body.space_id, now),
            space_id: body.space_id,
            admin_pubkey: caller_pubkey,
            action_type: action_lower,
            target_value: body.target,
            reason: if body.reason.is_empty() { "Moderation policy enforcement".to_string() } else { body.reason },
            timestamp: now,
        };
        let _ = guard.vault.store_space_moderation(&act);
    }
    Json(serde_json::json!({ "success": true })).into_response()
}

pub async fn api_space_audit_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Query(query): Query<SpaceQuery>,
) -> impl IntoResponse {
    let guard = state.lock().unwrap();
    let actions = guard.vault.get_space_moderation_actions(&query.space_id).unwrap_or_default();
    let mut mapped = Vec::new();
    for a in actions {
        mapped.push(serde_json::json!({
            "id": a.id,
            "space_id": a.space_id,
            "admin_pubkey": to_hex(&a.admin_pubkey),
            "action_type": a.action_type,
            "target_value": a.target_value,
            "reason": a.reason,
            "timestamp": a.timestamp,
        }));
    }
    Json(mapped)
}

pub async fn api_space_message_delete_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<DeleteMessageRequest>,
) -> impl IntoResponse {
    let guard = state.lock().unwrap();
    let caller_pubkey = guard.identity.signing_key.verifying_key().to_bytes();
    let msg_id = match pirate_block::parse_hex_32(&body.message_id) {
        Some(id) => id,
        None => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": "Invalid message ID" }))).into_response(),
    };

    let is_mod = guard.vault.is_user_space_admin_or_mod(&body.space_id, &caller_pubkey);
    let is_author = guard.vault.get_channel_messages(&body.channel_id, 100).unwrap_or_default()
        .iter().any(|m| m.id == msg_id && m.author_pubkey == caller_pubkey);

    if !is_mod && !is_author {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Unauthorized to delete this message" })),
        )
            .into_response();
    }

    let _ = guard.vault.delete_channel_message(&msg_id);
    Json(serde_json::json!({ "success": true })).into_response()
}

pub async fn api_space_message_pin_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<PinMessageRequest>,
) -> impl IntoResponse {
    let guard = state.lock().unwrap();
    let caller_pubkey = guard.identity.signing_key.verifying_key().to_bytes();
    if !guard.vault.is_user_space_admin_or_mod(&body.space_id, &caller_pubkey) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Unauthorized: moderation privileges required" })),
        )
            .into_response();
    }
    let msg_id = match pirate_block::parse_hex_32(&body.message_id) {
        Some(id) => id,
        None => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": "Invalid message ID" }))).into_response(),
    };

    if body.action.to_lowercase() == "unpin" {
        let _ = guard.vault.unpin_channel_message(&body.channel_id, &msg_id);
    } else {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let pin = SpacePinnedMessage {
            space_id: body.space_id,
            channel_id: body.channel_id,
            message_id: msg_id,
            pinned_by: caller_pubkey,
            pinned_at: now,
        };
        let _ = guard.vault.pin_channel_message(&pin);
    }
    Json(serde_json::json!({ "success": true })).into_response()
}

pub async fn api_space_pins_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Query(query): Query<ChannelPinsQuery>,
) -> impl IntoResponse {
    let guard = state.lock().unwrap();
    let pinned_ids = guard.vault.get_channel_pinned_ids(&query.channel_id).unwrap_or_default();
    let all_msgs = guard.vault.get_channel_messages(&query.channel_id, 200).unwrap_or_default();
    let pinned_msgs: Vec<_> = all_msgs.into_iter()
        .filter(|m| pinned_ids.contains(&m.id))
        .map(|m| serde_json::json!({
            "id": to_hex(&m.id),
            "channel": m.channel,
            "author_handle": m.author_handle,
            "timestamp": m.timestamp,
            "content": m.content,
        }))
        .collect();
    Json(pinned_msgs)
}

pub async fn api_space_webhooks_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Query(query): Query<SpaceQuery>,
) -> impl IntoResponse {
    let guard = state.lock().unwrap();
    let webhooks = guard.vault.get_space_webhooks(&query.space_id).unwrap_or_default();
    Json(webhooks)
}

pub async fn api_space_webhook_create_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<CreateWebhookRequest>,
) -> impl IntoResponse {
    let guard = state.lock().unwrap();
    let caller_pubkey = guard.identity.signing_key.verifying_key().to_bytes();
    if !guard.vault.is_user_space_admin(&body.space_id, &caller_pubkey) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Unauthorized: space admin rights required" })),
        )
            .into_response();
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut rand_bytes = [0u8; 24];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut rand_bytes);
    let token = format!("wh_{}", to_hex(&rand_bytes));
    let wh = SpaceWebhook {
        id: format!("wh_{}_{}", body.space_id, to_hex(&rand_bytes[..8])),
        space_id: body.space_id,
        channel_id: body.channel_id,
        name: body.name,
        token: token.clone(),
        created_at: now,
    };
    let _ = guard.vault.store_space_webhook(&wh);
    Json(serde_json::json!({ "success": true, "webhook": wh })).into_response()
}

pub async fn api_space_webhook_delete_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<DeleteWebhookRequest>,
) -> impl IntoResponse {
    let guard = state.lock().unwrap();
    let caller_pubkey = guard.identity.signing_key.verifying_key().to_bytes();
    if !guard.vault.is_user_space_admin(&body.space_id, &caller_pubkey) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Unauthorized: space admin rights required" })),
        )
            .into_response();
    }
    let belongs_to_space = guard
        .vault
        .get_space_webhooks(&body.space_id)
        .unwrap_or_default()
        .iter()
        .any(|w| w.id == body.id);
    if !belongs_to_space {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Webhook not found in space" })),
        )
            .into_response();
    }
    let _ = guard.vault.delete_space_webhook(&body.id);
    Json(serde_json::json!({ "success": true })).into_response()
}

pub async fn api_space_webhook_post_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Path(token): Path<String>,
    Json(body): Json<WebhookPayload>,
) -> impl IntoResponse {
    let (channel, bot_name, state_clone) = {
        let guard = state.lock().unwrap();
        match guard.vault.get_webhook_by_token(&token) {
            Ok(Some(wh)) => {
                let bot_name = body.username.unwrap_or(wh.name);
                (wh.channel_id, format!("{} [BOT]", bot_name), Arc::clone(&state))
            }
            _ => {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(serde_json::json!({ "error": "Invalid webhook token" })),
                )
                    .into_response();
            }
        }
    };

    let msg = {
        let guard = state_clone.lock().unwrap();
        let existing = guard
            .vault
            .get_channel_messages(&channel, 100)
            .unwrap_or_default();
        let seq = existing
            .iter()
            .filter(|m| m.author_handle == bot_name)
            .map(|m| m.sequence)
            .max()
            .unwrap_or(0)
            + 1;

        let message = ChannelMessage::new(
            &channel,
            &bot_name,
            &body.content,
            seq,
            None,
            &guard.identity.signing_key,
        );
        let _ = guard.vault.store_channel_message(&message);
        message
    };

    let announce = TransportEvent::ChannelMessageAnnounce { message: msg.clone() };
    broadcast_event(&state_clone, &announce).await;

    Json(serde_json::json!({
        "success": true,
        "message_id": pirate_block::to_hex(&msg.id),
        "channel": channel,
    }))
    .into_response()
}


// ========================================================================= //
// IMAGE UPLOAD & VALIDATION HANDLER (ICONS, BANNERS, AVATARS, BACKGROUNDS)  //
// ========================================================================= //

#[derive(Debug, Clone, Deserialize)]
pub struct MessageReactRequest {
    pub message_id: String,
    pub emoji: String,
}

pub async fn api_message_react_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<MessageReactRequest>,
) -> impl IntoResponse {
    let guard = state.lock().unwrap();
    let user_handle = guard.handle.clone();
    let user_pubkey = guard.identity.signing_key.verifying_key().to_bytes();
    let emoji = body.emoji.trim().to_string();
    if emoji.is_empty() || body.message_id.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Invalid message_id or emoji" })),
        )
            .into_response();
    }
    match guard.vault.toggle_reaction(&body.message_id, &user_handle, &user_pubkey, &emoji) {
        Ok(added) => {
            let reactions = guard.vault.get_message_reactions(&body.message_id).unwrap_or_default();
            Json(serde_json::json!({
                "success": true,
                "added": added,
                "message_id": body.message_id,
                "reactions": reactions,
            }))
            .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

// ========================================================================= //
// UNLIMITED CUSTOM EMOJIS & SHORTCODES HANDLERS                             //
// ========================================================================= //

#[derive(Debug, Clone, Deserialize)]
pub struct SpaceEmojiQuery {
    pub space_id: Option<String>,
}

pub fn get_builtin_custom_emojis() -> Vec<(&'static str, &'static str)> {
    vec![
        ("pirate_flag", "data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'><rect width='64' height='64' rx='12' fill='%23121214'/><path d='M16 10 v44' stroke='%23888' stroke-width='4' stroke-linecap='round'/><path d='M18 12 h32 l-8 12 8 12 h-32 z' fill='%23222' stroke='%23e0e0e0' stroke-width='2'/><circle cx='32' cy='24' r='4' fill='%23fff'/><circle cx='30' cy='23' r='1' fill='%23000'/><circle cx='34' cy='23' r='1' fill='%23000'/><path d='M28 30 l8 -8 M36 30 l-8 -8' stroke='%23fff' stroke-width='1.5'/></svg>"),
        ("cyber_skull", "data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'><rect width='64' height='64' rx='12' fill='%230f172a'/><path d='M32 12 c-11 0 -18 8 -18 19 c0 8 4 14 10 17 v6 h16 v-6 c6 -3 10 -9 10 -17 c0 -11 -7 -19 -18 -19 z' fill='%2338bdf8' opacity='0.9'/><circle cx='25' cy='28' r='5' fill='%230f172a'/><circle cx='39' cy='28' r='5' fill='%230f172a'/><circle cx='25' cy='28' r='2' fill='%2322d3ee'/><circle cx='39' cy='28' r='2' fill='%2322d3ee'/><path d='M28 44 v4 M32 44 v4 M36 44 v4' stroke='%230f172a' stroke-width='2'/></svg>"),
        ("p2p_mesh", "data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'><rect width='64' height='64' rx='12' fill='%2318181b'/><circle cx='20' cy='20' r='6' fill='%2322c55e'/><circle cx='44' cy='20' r='6' fill='%2322c55e'/><circle cx='32' cy='46' r='6' fill='%2322c55e'/><path d='M20 20 L44 20 L32 46 Z' stroke='%234ade80' stroke-width='3' stroke-dasharray='4 2' fill='none'/><circle cx='32' cy='31' r='3' fill='%23a7f3d0'/></svg>"),
        ("radio_tower", "data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'><rect width='64' height='64' rx='12' fill='%231e1b4b'/><path d='M22 52 L32 18 L42 52 M25 42 H39 M28 32 H36' stroke='%23ec4899' stroke-width='2.5' stroke-linecap='round'/><circle cx='32' cy='16' r='4' fill='%23f43f5e'/><path d='M24 12 a10 10 0 0 1 16 0 M20 8 a16 16 0 0 1 24 0' stroke='%23f472b6' stroke-width='2' fill='none'/></svg>"),
        ("sovereign_coin", "data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'><rect width='64' height='64' rx='12' fill='%232e1065'/><circle cx='32' cy='32' r='20' fill='%23eab308' stroke='%23ca8a04' stroke-width='3'/><circle cx='32' cy='32' r='16' fill='none' stroke='%23fef08a' stroke-width='1.5' stroke-dasharray='3 2'/><text x='32' y='39' font-size='20' font-family='monospace' font-weight='bold' fill='%23713f12' text-anchor='middle'>⚡</text></svg>"),
        ("radio_bot", "data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'><rect width='64' height='64' rx='12' fill='%230f172a'/><rect x='16' y='20' width='32' height='26' rx='6' fill='%236366f1'/><path d='M32 12 v8 M32 12 a3 3 0 1 0 0 -0.1' stroke='%23a5b4fc' stroke-width='3'/><circle cx='25' cy='30' r='3.5' fill='%2322d3ee'/><circle cx='39' cy='30' r='3.5' fill='%2322d3ee'/><rect x='24' y='38' width='16' height='3' rx='1.5' fill='%23e0e7ff'/><rect x='10' y='28' width='4' height='10' rx='2' fill='%23818cf8'/><rect x='50' y='28' width='4' height='10' rx='2' fill='%23818cf8'/></svg>"),
        ("fire_matrix", "data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'><rect width='64' height='64' rx='12' fill='%23052e16'/><path d='M32 12 c-2 8 -8 14 -8 22 a16 16 0 0 0 32 0 c0 -6 -3 -12 -8 -16 c0 6 -4 10 -8 10 c-2 -8 4 -16 -8 -16 z' fill='%2322c55e'/><path d='M32 30 c-1 4 -4 7 -4 11 a8 8 0 0 0 16 0 c0 -3 -2 -6 -4 -8 c0 3 -2 5 -4 5 c-1 -4 2 -8 -4 -8 z' fill='%2386efac'/></svg>"),
        ("pepe_hacker", "data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'><rect width='64' height='64' rx='12' fill='%23022c22'/><ellipse cx='32' cy='34' rx='22' ry='16' fill='%234ade80'/><circle cx='22' cy='22' r='7' fill='%234ade80'/><circle cx='42' cy='22' r='7' fill='%234ade80'/><ellipse cx='22' cy='22' rx='5' ry='4' fill='%23fff'/><ellipse cx='42' cy='22' rx='5' ry='4' fill='%23fff'/><circle cx='22' cy='22' r='2.5' fill='%23000'/><circle cx='42' cy='22' r='2.5' fill='%23000'/><path d='M16 38 Q32 46 48 38' stroke='%2315803d' stroke-width='3' fill='none'/><rect x='10' y='18' width='44' height='6' rx='2' fill='%23111827'/></svg>"),
    ]
}

pub async fn api_spaces_emojis_get_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Query(query): Query<SpaceEmojiQuery>,
) -> impl IntoResponse {
    let guard = state.lock().unwrap();
    let emojis = match query.space_id {
        Some(ref sid) if !sid.trim().is_empty() => {
            guard.vault.get_space_emojis(sid).unwrap_or_default()
        }
        _ => guard.vault.get_all_emojis().unwrap_or_default(),
    };
    let mut payload: Vec<serde_json::Value> = emojis
        .into_iter()
        .map(|e| {
            let url = if e.cid.starts_with("http") || e.cid.starts_with('/') || e.cid.starts_with("data:") {
                e.cid.clone()
            } else {
                format!("/blob/{}", e.cid)
            };
            serde_json::json!({
                "id": e.id,
                "space_id": e.space_id,
                "name": e.name,
                "cid": e.cid,
                "url": url,
                "animated": e.animated,
                "created_at": e.created_at,
            })
        })
        .collect();

    // Prepend built-in default custom emojis if not overridden
    for (name, data_url) in get_builtin_custom_emojis() {
        if !payload.iter().any(|v| v.get("name").and_then(|n| n.as_str()).map(|n| n.eq_ignore_ascii_case(name)).unwrap_or(false)) {
            payload.push(serde_json::json!({
                "id": format!("builtin_{}", name),
                "space_id": serde_json::Value::Null,
                "name": name,
                "cid": data_url,
                "url": data_url,
                "animated": false,
                "created_at": 0,
            }));
        }
    }

    Json(serde_json::json!({
        "emojis": payload
    })).into_response()
}

#[derive(Debug, Clone, Deserialize)]
pub struct AddEmojiRequest {
    pub space_id: Option<String>,
    pub name: String,
    pub cid: Option<String>,
    pub url: Option<String>,
    pub animated: Option<bool>,
}

pub async fn api_spaces_emojis_add_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<AddEmojiRequest>,
) -> impl IntoResponse {
    let guard = state.lock().unwrap();
    let name_clean = body.name.trim().trim_matches(':').to_lowercase();
    let raw_cid = body.cid.or(body.url).unwrap_or_default();
    let clean_cid = raw_cid.trim().trim_start_matches("/blob/").to_string();
    if name_clean.is_empty() || clean_cid.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Emoji name and CID/URL are required" })),
        )
            .into_response();
    }
    let is_anim = body.animated.unwrap_or_else(|| clean_cid.ends_with(".gif"));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let emoji = pirate_storage::SpaceEmoji {
        id: format!("emoji_{}_{}", &guard.node_id[..6], name_clean),
        space_id: body.space_id.unwrap_or_else(|| "global".to_string()),
        name: name_clean,
        cid: clean_cid,
        animated: is_anim,
        created_at: now,
    };
    match guard.vault.store_space_emoji(&emoji) {
        Ok(_) => Json(serde_json::json!({ "success": true, "emoji": emoji })).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct DeleteEmojiRequest {
    pub id: String,
}

pub async fn api_spaces_emojis_delete_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<DeleteEmojiRequest>,
) -> impl IntoResponse {
    let guard = state.lock().unwrap();
    match guard.vault.delete_space_emoji(&body.id) {
        Ok(_) => Json(serde_json::json!({ "success": true })).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

// ========================================================================= //
// SNAP-IN GIF LIBRARY HANDLERS (SEARCH, STORE, RETRIEVE)                    //
// ========================================================================= //

#[derive(Debug, Clone, Deserialize)]
pub struct GifsQuery {
    pub space_id: Option<String>,
    pub query: Option<String>,
}

pub async fn api_gifs_get_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Query(query): Query<GifsQuery>,
) -> impl IntoResponse {
    let guard = state.lock().unwrap();
    let q = query.query.as_deref().filter(|s| !s.trim().is_empty());
    let sid = query.space_id.as_deref().filter(|s| !s.trim().is_empty());
    let gifs = guard.vault.get_space_gifs(sid, q).unwrap_or_default();
    let payload: Vec<serde_json::Value> = gifs
        .into_iter()
        .map(|g| {
            let url = if g.cid.starts_with("http") || g.cid.starts_with('/') {
                g.cid.clone()
            } else {
                format!("/blob/{}", g.cid)
            };
            serde_json::json!({
                "id": g.id,
                "space_id": g.space_id,
                "title": g.title,
                "cid": g.cid,
                "url": url,
                "tags": g.tags,
                "created_at": g.created_at,
            })
        })
        .collect();
    Json(serde_json::json!({
        "gifs": payload
    })).into_response()
}

#[derive(Debug, Clone, Deserialize)]
pub struct AddGifRequest {
    pub space_id: Option<String>,
    pub title: String,
    pub cid: Option<String>,
    pub url: Option<String>,
    pub tags: Option<String>,
    pub category: Option<String>,
}

pub async fn api_gifs_add_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<AddGifRequest>,
) -> impl IntoResponse {
    let guard = state.lock().unwrap();
    let raw_cid = body.cid.or(body.url).unwrap_or_default();
    let clean_cid = raw_cid.trim().trim_start_matches("/blob/").to_string();
    if body.title.trim().is_empty() || clean_cid.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Title and CID/URL are required" })),
        )
            .into_response();
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let tags_val = body.tags.or(body.category).unwrap_or_else(|| "custom".to_string());
    let gif = pirate_storage::SpaceGif {
        id: format!("gif_{}_{}", &guard.node_id[..6], body.title.trim().to_lowercase().replace(' ', "_")),
        space_id: body.space_id.unwrap_or_else(|| "global".to_string()),
        title: body.title,
        cid: clean_cid,
        tags: tags_val,
        created_at: now,
    };
    match guard.vault.store_space_gif(&gif) {
        Ok(_) => Json(serde_json::json!({ "success": true, "gif": gif })).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct DeleteGifRequest {
    pub id: String,
}

pub async fn api_gifs_delete_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<DeleteGifRequest>,
) -> impl IntoResponse {
    let guard = state.lock().unwrap();
    match guard.vault.delete_space_gif(&body.id) {
        Ok(_) => Json(serde_json::json!({ "success": true })).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

// ========================================================================= //
// CUSTOM BADGE FONT UPLOAD HANDLER                                          //
// ========================================================================= //

pub async fn api_spaces_bundle_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Path(space_id): Path<String>,
) -> Response {
    let guard = state.lock().unwrap();
    let space = match guard.vault.get_space(&space_id) {
        Ok(Some(s)) => s,
        _ => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "Space not found" })),
            )
                .into_response()
        }
    };

    let channels = guard.vault.get_space_channels(&space_id).unwrap_or_default();
    let roles = guard.vault.get_space_roles(&space_id).unwrap_or_default();
    let mut pins = Vec::new();
    for ch in &channels {
        if let Ok(p_ids) = guard.vault.get_channel_pinned_ids(&ch.id) {
            for pid in p_ids {
                pins.push(SpacePinnedMessage {
                    space_id: space_id.clone(),
                    channel_id: ch.id.clone(),
                    message_id: pid,
                    pinned_by: space.owner_pubkey,
                    pinned_at: 0,
                });
            }
        }
    }
    let mut all_msgs = Vec::new();
    for ch in &channels {
        if let Ok(msgs) = guard.vault.get_channel_messages(&ch.id, 50) {
            all_msgs.extend(msgs);
        }
    }

    Json(serde_json::json!({
        "space": space,
        "channels": channels,
        "roles": roles,
        "pins": pins,
        "messages": all_msgs,
        "seeder_node": guard.node_id,
        "seeder_handle": guard.handle,
    }))
    .into_response()
}

pub async fn api_spaces_join_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<JoinSpaceRequest>,
) -> Response {
    if let Some(remote) = body.remote_addr {
        let clean = remote.trim();
        if !clean.is_empty() {
            let path = format!("/api/spaces/bundle/{}", body.space_id);
            if let Some(bundle) = crate::net::fetch_http_json(clean, &path).await {
                if let Ok(space) = serde_json::from_value::<Space>(bundle["space"].clone()) {
                    let guard = state.lock().unwrap();
                    let _ = guard.vault.store_space(&space);
                    if let Ok(channels) = serde_json::from_value::<Vec<SpaceChannel>>(bundle["channels"].clone()) {
                        for ch in channels {
                            let _ = guard.vault.store_space_channel(&ch);
                        }
                    }
                    if let Ok(roles) = serde_json::from_value::<Vec<SpaceRole>>(bundle["roles"].clone()) {
                        for r in roles {
                            let _ = guard.vault.store_space_role(&r);
                        }
                    }
                    if let Ok(pins) = serde_json::from_value::<Vec<SpacePinnedMessage>>(bundle["pins"].clone()) {
                        for p in pins {
                            let _ = guard.vault.pin_channel_message(&p);
                        }
                    }
                    if let Ok(msgs) = serde_json::from_value::<Vec<ChannelMessage>>(bundle["messages"].clone()) {
                        for m in msgs {
                            if m.verify().is_ok() {
                                let _ = guard.vault.store_channel_message(&m);
                            }
                        }
                    }
                    return Json(serde_json::json!({
                        "success": true,
                        "space": space,
                        "message": "Successfully joined and replicated space from remote swarm endpoint!"
                    }))
                    .into_response();
                }
            }
        }
    }

    let guard = state.lock().unwrap();
    if let Ok(Some(space)) = guard.vault.get_space(&body.space_id) {
        return Json(serde_json::json!({
            "success": true,
            "space": space,
            "message": "Joined space successfully"
        }))
        .into_response();
    }

    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({
            "error": "Space could not be found locally or reached via specified endpoint."
        })),
    )
        .into_response()
}

// ========================================================================= //
// DYNAMIC PUBLIC SERVER POOL DISCOVERY                                      //
// ========================================================================= //

pub async fn api_spaces_discover_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
) -> Response {
    let mut discovered: HashMap<String, serde_json::Value> = HashMap::new();

    // 1. Add local public spaces
    {
        let guard = state.lock().unwrap();
        if let Ok(local_spaces) = guard.vault.get_all_spaces() {
            for s in local_spaces {
                if s.is_public {
                    discovered.insert(
                        s.id.clone(),
                        serde_json::json!({
                            "id": s.id,
                            "name": s.name,
                            "icon": s.icon,
                            "banner": s.banner,
                            "description": s.description,
                            "theme": s.theme,
                            "owner_handle": s.owner_handle,
                            "member_count": 1,
                            "endpoints": [guard.public_addr.clone().unwrap_or_else(|| "local".to_string())],
                            "is_local": true,
                        }),
                    );
                }
            }
        }
    }

    // 2. Add public spaces from master registry / public_nodes.json
    let public_nodes = crate::net::load_public_nodes();
    for node in &public_nodes {
        for sp in &node.spaces {
            if let Some(entry) = discovered.get_mut(&sp.id) {
                if let Some(arr) = entry["endpoints"].as_array_mut() {
                    let ep_val = serde_json::json!(node.public_addr);
                    if !arr.contains(&ep_val) {
                        arr.push(ep_val);
                    }
                }
                if let Some(c) = entry["member_count"].as_u64() {
                    entry["member_count"] = serde_json::json!(c + 1);
                }
            } else {
                discovered.insert(
                    sp.id.clone(),
                    serde_json::json!({
                        "id": sp.id,
                        "name": sp.name,
                        "icon": sp.icon,
                        "banner": sp.banner,
                        "description": sp.description,
                        "theme": sp.theme,
                        "owner_handle": node.handle,
                        "member_count": sp.member_count.max(1),
                        "endpoints": [node.public_addr],
                        "is_local": false,
                    }),
                );
            }
        }
    }

    let list: Vec<serde_json::Value> = discovered.into_values().collect();
    Json(serde_json::json!({
        "spaces": list,
        "public_nodes_count": public_nodes.len(),
    }))
    .into_response()
}


pub async fn api_messages_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Query(query): Query<MessagesQuery>,
) -> impl IntoResponse {
    let channel = query.channel.unwrap_or_else(|| "general".to_string());
    let limit = query.limit.unwrap_or(100);

    let guard = state.lock().unwrap();
    let prefs = crate::apps::curation::load_prefs(&guard.vault);
    let messages = guard
        .vault
        .get_channel_messages(&channel, limit)
        .unwrap_or_default();

    let json_msgs: Vec<_> = messages
        .into_iter()
        .filter(|m| {
            let m_pk = to_hex(&m.author_pubkey);
            !crate::apps::curation::is_user_blocked(&prefs, &m_pk, &m.author_handle)
        })
        .map(|m| {
            let verified = m.verify().is_ok();
            let attachment_info = m.attachment.as_ref().map(|a| {
                serde_json::json!({
                    "cid": to_hex(&a.cid),
                    "name": a.name,
                    "size": a.size,
                    "mime_type": a.mime_type,
                })
            });
            let is_pinned = guard.vault.is_message_pinned(&channel, &m.id);
            let msg_id_hex = to_hex(&m.id);
            let reactions = guard.vault.get_message_reactions(&msg_id_hex).unwrap_or_default();
            let (author_avatar, author_font, author_font_cid, author_anim, author_badge) =
                if let Ok(Some(prof)) = guard.vault.get_user_profile(&m.author_pubkey) {
                    (prof.avatar, prof.custom_font, prof.custom_font_cid, prof.name_animation, prof.badge_style)
                } else if m.author_pubkey == guard.identity.signing_key.verifying_key().to_bytes() {
                    (guard.avatar.clone(), guard.custom_font.clone(), guard.custom_font_cid.clone(), guard.name_animation.clone(), guard.badge_style.clone())
                } else {
                    (String::new(), String::new(), String::new(), String::new(), String::new())
                };

            serde_json::json!({
                "id": msg_id_hex,
                "channel": m.channel,
                "author_handle": m.author_handle,
                "author_pubkey": to_hex(&m.author_pubkey),
                "author_avatar": author_avatar,
                "author_font": author_font,
                "author_font_cid": author_font_cid,
                "author_anim": author_anim,
                "author_badge": author_badge,
                "sequence": m.sequence,
                "timestamp": m.timestamp,
                "content": m.content,
                "attachment": attachment_info,
                "is_anonymous": m.is_anonymous,
                "is_pinned": is_pinned,
                "verified": verified,
                "reactions": reactions,
            })
        })
        .collect();

    Json(serde_json::json!({
        "channel": channel,
        "messages": json_msgs,
    }))
}

// ========================================================================= //
// BLOB SERVING HANDLER (MEDIA, ROMS, IMAGES, ATTACHMENTS)                   //
// ========================================================================= //

pub async fn board_post_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    mut multipart: Multipart,
) -> Response {
    let mut channel = "general".to_string();
    let mut content = String::new();
    let mut is_anonymous = false;
    let mut uploaded_file: Option<(String, String, Vec<u8>)> = None;

    while let Ok(Some(field)) = multipart.next_field().await {
        let field_name = field.name().unwrap_or_default().to_string();
        if field_name == "channel" {
            if let Ok(text) = field.text().await {
                let clean = text.trim().to_string();
                if !clean.is_empty() {
                    channel = clean;
                }
            }
        } else if field_name == "content" {
            if let Ok(text) = field.text().await {
                content = text.trim().to_string();
            }
        } else if field_name == "is_anonymous" {
            if let Ok(val) = field.text().await {
                if val == "true" || val == "on" || val == "1" {
                    is_anonymous = true;
                }
            }
        } else if field_name == "file" {
            let filename = field.file_name().unwrap_or("attachment.bin").to_string();
            let content_type = field
                .content_type()
                .map(|s| s.to_string())
                .unwrap_or_else(|| infer_mime_type(&filename).to_string());
            if let Ok(bytes) = field.bytes().await {
                if !bytes.is_empty() {
                    uploaded_file = Some((filename, content_type, bytes.to_vec()));
                }
            }
        }
    }

    if content.is_empty() && uploaded_file.is_none() {
        return Redirect::to(&format!("/board?channel={}", channel)).into_response();
    }

    let attachment = if let Some((name, mime, data)) = uploaded_file {
        let size = data.len() as u64;
        let stored = {
            let mut guard = state.lock().unwrap();
            crate::net::store_chunked_asset_for_node(&mut guard, data, &mime, true)
        };
        if let Ok((block, _chunk_count)) = stored {
            let cid = block.cid;
            // Push small chat images/attachments (<= 2 MiB) or tiny manifest to relays;
            // larger files stay chunked and fetch in parallel on demand.
            if block.data.len() <= crate::net::MAX_PUSH_BLOCK_BYTES {
                let cid_hex = to_hex(&cid);
                let s_push = Arc::clone(&state);
                tokio::spawn(async move {
                    broadcast_event(
                        &s_push,
                        &TransportEvent::BlockResponse {
                            request_id: format!("push:{}", cid_hex),
                            block,
                        },
                    )
                    .await;
                });
            }
            Some(MessageAttachment {
                cid,
                name,
                size,
                mime_type: mime,
            })
        } else {
            None
        }
    } else {
        None
    };

    let (msg, state_clone) = {
        let mut guard = state.lock().unwrap();

        let message = if is_anonymous {
            ChannelMessage::new_anonymous(&channel, &content, attachment)
        } else {
            let existing = guard
                .vault
                .get_channel_messages(&channel, 100)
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

            ChannelMessage::new(
                &channel,
                &guard.handle,
                &content,
                seq,
                attachment,
                &guard.identity.signing_key,
            )
        };

        let _ = guard.vault.store_channel_message(&message);
        guard.tick_clock();

        (message, Arc::clone(&state))
    };

    let announce = TransportEvent::ChannelMessageAnnounce { message: msg };
    broadcast_event(&state_clone, &announce).await;

    if content.starts_with('!') {
        handle_bot_command(&state_clone, &channel, &content).await;
    }

    // Return JSON for modern client fetch
    Json(serde_json::json!({
        "success": true,
        "channel": channel,
    }))
    .into_response()
}

// ========================================================================= //
// RADIOBOT AUTOMATON & SMART ENGINE HELPERS                                 //
// ========================================================================= //

pub fn get_radio_station(query: &str) -> Option<(&'static str, &'static str, &'static str)> {
    let q = query.trim().to_lowercase();
    match q.as_str() {
        "lofi" | "chill" | "beats" => Some((
            "Lofi Hiphop 24/7 Radio",
            "https://stream.zeno.fm/f3wvbbqmdg8uv",
            "Lo-Fi Study & Chill Beats"
        )),
        "synthwave" | "cyberpunk" | "defcon" | "hack" => Some((
            "DEF CON Radio (SomaFM)",
            "https://ice2.somafm.com/defcon-128-mp3",
            "Music for Hackers, Cyberpunks & Code Pirates"
        )),
        "vaporwave" | "retro" | "aesthetic" => Some((
            "Vaporwaves (SomaFM)",
            "https://ice6.somafm.com/vaporwaves-128-mp3",
            "Nostalgic 80s/90s Synth Aesthetic"
        )),
        "ambient" | "space" | "drone" => Some((
            "Drone Zone (SomaFM)",
            "https://ice1.somafm.com/dronezone-128-mp3",
            "Atmospheric Deep Ambient Space"
        )),
        "metal" | "rock" | "heavy" => Some((
            "Metal Detector (SomaFM)",
            "https://ice2.somafm.com/metal-128-mp3",
            "From Doom to Black & Thrash Metal"
        )),
        "pirate" | "celtic" | "folk" | "sea" => Some((
            "Thistle Radio (SomaFM)",
            "https://ice4.somafm.com/thistle-128-mp3",
            "Celtic, Seafaring & Pirate Folk Tunes"
        )),
        "jazz" | "groove" | "downtempo" => Some((
            "Groove Salad (SomaFM)",
            "https://ice4.somafm.com/groovesalad-128-mp3",
            "Midnight Downtempo Electronic & Chillout"
        )),
        "spy" | "secret" | "agent" => Some((
            "Secret Agent (SomaFM)",
            "https://ice1.somafm.com/secretagent-128-mp3",
            "Spy Lounge & Cold War Espionage Anthems"
        )),
        _ => None,
    }
}

pub fn resolve_world_clock(query: &str, unix_now: u64) -> String {
    let clean = query.trim().to_lowercase();
    let cities: &[(&[&str], i64, &str, &str)] = &[
        (&["utc", "gmt"], 0, "🌐 UTC / GMT", "Universal Coordinated Time"),
        (&["london"], 0, "🇬🇧 London", "GMT"),
        (&["paris", "berlin", "rome", "madrid", "amsterdam", "cet"], 60, "🇪🇺 Central Europe", "CET"),
        (&["helsinki", "athens", "cairo", "kyiv", "eet"], 120, "🌍 Eastern Europe", "EET"),
        (&["moscow", "msk"], 180, "🇷🇺 Moscow", "MSK"),
        (&["dubai", "gst"], 240, "🇦🇪 Dubai", "GST"),
        (&["mumbai", "delhi", "kolkata", "india", "ist"], 330, "🇮🇳 India", "IST"),
        (&["bangkok", "jakarta", "ict"], 420, "🇹🇭 Bangkok / SE Asia", "ICT"),
        (&["singapore", "beijing", "shanghai", "hong kong", "taipei", "sgt"], 480, "🌏 East Asia / Singapore", "SGT/CST"),
        (&["tokyo", "seoul", "japan", "jst", "kst"], 540, "🇯🇵 Tokyo / Seoul", "JST/KST"),
        (&["sydney", "melbourne", "aest"], 660, "🇦🇺 Sydney / Melbourne", "AEST"),
        (&["auckland", "new zealand", "nzst"], 720, "🇳🇿 Auckland", "NZST"),
        (&["honolulu", "hawaii", "hst"], -600, "🌺 Honolulu / Hawaii", "HST"),
        (&["anchorage", "alaska", "akst"], -540, "🏔️ Anchorage / Alaska", "AKST"),
        (&["los angeles", "la", "san francisco", "sf", "seattle", "vancouver", "pst"], -480, "🇺🇸 Pacific Time (US)", "PST"),
        (&["denver", "salt lake", "phoenix", "mst"], -420, "🇺🇸 Mountain Time (US)", "MST"),
        (&["chicago", "dallas", "austin", "cst"], -360, "🇺🇸 Central Time (US)", "CST"),
        (&["new york", "nyc", "toronto", "miami", "boston", "est"], -300, "🇺🇸 Eastern Time (US)", "EST"),
        (&["sao paulo", "buenos aires", "brazil", "brt"], -180, "🇧🇷 São Paulo / Buenos Aires", "BRT"),
    ];

    let tokens: Vec<&str> = clean.split_whitespace().collect();
    let found = cities.iter().find(|(aliases, _, _, _)| {
        aliases.iter().any(|a| clean == *a || tokens.iter().any(|t| t == a))
    });

    let (offset_mins, title, tzname) = match found {
        Some((_, off, tit, tz)) => (*off, *tit, *tz),
        None if clean.is_empty() || clean == "world" => (0, "🌐 Universal Coordinated Time", "UTC"),
        None => {
            return format!(
                "⚠️ **City / Timezone '{}' not recognized.**\n\
                *Supported examples:* `!time Tokyo`, `!time London`, `!time New York`, `!time Sydney`, `!time Paris`, `!time India`, `!time UTC`",
                query.trim()
            );
        }
    };

    let target_secs = (unix_now as i64) + (offset_mins * 60);
    let day_secs = target_secs.rem_euclid(86400) as u64;
    let h = day_secs / 3600;
    let m = (day_secs % 3600) / 60;
    let s = day_secs % 60;
    let ampm = if h >= 12 { "PM" } else { "AM" };
    let h12 = if h.is_multiple_of(12) { 12 } else { h % 12 };
    // Unix epoch (1970-01-01) was a Thursday, so day 0 == Thursday
    let days = ["Thursday", "Friday", "Saturday", "Sunday", "Monday", "Tuesday", "Wednesday"];
    let day_idx = target_secs.div_euclid(86400).rem_euclid(7) as usize;
    let day_name = days[day_idx];
    let sign = if offset_mins >= 0 { '+' } else { '-' };
    let off_h = offset_mins.abs() / 60;
    let off_m = offset_mins.abs() % 60;

    format!(
        "🕰️ **World Clock — {}**\n\
        • **Local Time:** {} {:02}:{:02}:{:02} {}\n\
        • **24-Hour:** {:02}:{:02}:{:02} (Offset UTC{}{:02}:{:02})\n\
        • **Zone:** {} | **Epoch:** `{}`",
        title, day_name, h12, m, s, ampm, h, m, s, sign, off_h, off_m, tzname, unix_now
    )
}

pub fn evaluate_arithmetic(expr: &str) -> Result<f64, String> {
    #[derive(Debug, PartialEq)]
    enum Token {
        Num(f64),
        Plus,
        Minus,
        Star,
        Slash,
        Percent,
        Caret,
        LParen,
        RParen,
    }

    let mut tokens = Vec::new();
    let chars: Vec<char> = expr.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        match c {
            '+' => { tokens.push(Token::Plus); i += 1; }
            '-' => { tokens.push(Token::Minus); i += 1; }
            '*' => { tokens.push(Token::Star); i += 1; }
            '/' => { tokens.push(Token::Slash); i += 1; }
            '%' => { tokens.push(Token::Percent); i += 1; }
            '^' => { tokens.push(Token::Caret); i += 1; }
            '(' => { tokens.push(Token::LParen); i += 1; }
            ')' => { tokens.push(Token::RParen); i += 1; }
            '0'..='9' | '.' => {
                let start = i;
                let mut dot_seen = c == '.';
                i += 1;
                while i < chars.len() {
                    let next_c = chars[i];
                    if next_c.is_ascii_digit() {
                        i += 1;
                    } else if next_c == '.' && !dot_seen {
                        dot_seen = true;
                        i += 1;
                    } else {
                        break;
                    }
                }
                let num_str: String = chars[start..i].iter().collect();
                let val = num_str.parse::<f64>().map_err(|e| format!("Invalid number: {}", e))?;
                tokens.push(Token::Num(val));
            }
            _ => return Err(format!("Unrecognized symbol: '{}'", c)),
        }
    }

    if tokens.is_empty() {
        return Err("Expression is empty".to_string());
    }

    let mut pos = 0;

    fn parse_factor(tokens: &[Token], pos: &mut usize) -> Result<f64, String> {
        if *pos >= tokens.len() {
            return Err("Unexpected end of expression".to_string());
        }
        match tokens[*pos] {
            Token::Plus => {
                *pos += 1;
                parse_factor(tokens, pos)
            }
            Token::Minus => {
                *pos += 1;
                let v = parse_factor(tokens, pos)?;
                Ok(-v)
            }
            Token::LParen => {
                *pos += 1;
                let v = parse_expr(tokens, pos)?;
                if *pos >= tokens.len() || tokens[*pos] != Token::RParen {
                    return Err("Missing closing parenthesis ')'".to_string());
                }
                *pos += 1;
                Ok(v)
            }
            Token::Num(v) => {
                *pos += 1;
                Ok(v)
            }
            _ => Err(format!("Unexpected token at position {}", *pos)),
        }
    }

    fn parse_power(tokens: &[Token], pos: &mut usize) -> Result<f64, String> {
        let base = parse_factor(tokens, pos)?;
        if *pos < tokens.len() && tokens[*pos] == Token::Caret {
            *pos += 1;
            let exp = parse_power(tokens, pos)?;
            Ok(base.powf(exp))
        } else {
            Ok(base)
        }
    }

    fn parse_term(tokens: &[Token], pos: &mut usize) -> Result<f64, String> {
        let mut left = parse_power(tokens, pos)?;
        while *pos < tokens.len() {
            match tokens[*pos] {
                Token::Star => {
                    *pos += 1;
                    let right = parse_power(tokens, pos)?;
                    left *= right;
                }
                Token::Slash => {
                    *pos += 1;
                    let right = parse_power(tokens, pos)?;
                    if right.abs() < 1e-12 {
                        return Err("Division by zero".to_string());
                    }
                    left /= right;
                }
                Token::Percent => {
                    *pos += 1;
                    let right = parse_power(tokens, pos)?;
                    if right.abs() < 1e-12 {
                        return Err("Modulo by zero".to_string());
                    }
                    left %= right;
                }
                _ => break,
            }
        }
        Ok(left)
    }

    fn parse_expr(tokens: &[Token], pos: &mut usize) -> Result<f64, String> {
        let mut left = parse_term(tokens, pos)?;
        while *pos < tokens.len() {
            match tokens[*pos] {
                Token::Plus => {
                    *pos += 1;
                    let right = parse_term(tokens, pos)?;
                    left += right;
                }
                Token::Minus => {
                    *pos += 1;
                    let right = parse_term(tokens, pos)?;
                    left -= right;
                }
                _ => break,
            }
        }
        Ok(left)
    }

    let result = parse_expr(&tokens, &mut pos)?;
    if pos < tokens.len() {
        return Err("Unexpected trailing characters".to_string());
    }
    if result.is_nan() || result.is_infinite() {
        return Err("Result is not a finite number".to_string());
    }
    Ok(result)
}

pub async fn handle_bot_command(
    state: &Arc<Mutex<NodeState>>,
    channel: &str,
    command_text: &str,
) {
    let trimmed = command_text.trim();
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    let cmd = parts.first().copied().unwrap_or("");
    let response_content = match cmd {
        "!help" => {
            "🤖 **@RadioBot Automaton System Help**\n\n            📻 **Music & Audio Streams:**\n            • `!play [station/genre]` — Stream music directly in chat (`lofi`, `synthwave`, `vaporwave`, `ambient`, `metal`, `pirate`, `jazz`, `spy`)\n            • `!stop` — Halt radio transmission\n            • `!radio` or `!stations` — List all available streaming frequencies\n\n            🧠 **Smarts & Utilities:**\n            • `!time [city/timezone]` — World clock with local time, offset, day & epoch (e.g. `!time Tokyo`, `!time London`, `!time NYC`)\n            • `!calc <expression>` — Safe mathematical evaluation (e.g. `!calc (100 - 32) * 5 / 9`, `!calc 2 ^ 10`)\n            • `!pns [handle]` — Sovereign Peer Name Service lookup\n            • `!remind <secs> <msg>` — Schedule a live automaton reminder timer\n\n            🎲 **Fun & Emotes:**\n            • `!roll [NdM]` — Roll cryptographic dice (e.g. `!roll 2d6`, `!roll 1d20`)\n            • `!coin` — Flip cryptographic coin\n            • `!poll <Question> | <Opt1> | <Opt2> ...` — Create community poll\n            • `!8ball <question>` — Cypherpunk oracle advice\n            • `!joke` — Hacker / programmer joke\n            • `!fact` — Tech / P2P / Radio history trivia\n            • `!quote` — Manifesto quote\n            • `!shrug`, `!tableflip`, `!unflip`, `!lenny` — Kaomojis\n\n            ⚡ **Node & Mesh:**\n            • `!stats` — Live node telemetry, identity & vault statistics".to_string()
        }
        "!play" => {
            let genre = parts.get(1).copied().unwrap_or("lofi");
            if let Some((station_name, url, desc)) = get_radio_station(genre) {
                format!(
                    "📻 **Sovereign Radio: Now Streaming [{}]**\n                    *Vibe:* {}\n                    {}\n                    *Use `!stop` to halt stream or `!stations` to browse all frequencies.*",
                    station_name, desc, url
                )
            } else {
                format!(
                    "⚠️ **Unknown radio frequency '{}'.**\n                    *Available stations:* `lofi`, `synthwave`, `vaporwave`, `ambient`, `metal`, `pirate`, `jazz`, `spy`.\n                    *Type `!stations` for complete guide.*",
                    genre
                )
            }
        }
        "!stop" => {
            format!("⏹️ **Audio Stream Halted.** Radio stream transmission ended for `#{}`.", channel)
        }
        "!radio" | "!stations" => {
            "📻 **Sovereign Pirate Radio Frequencies**\n            • `!play lofi` — **Lofi Hiphop 24/7** (Chill beats to study/code to)\n            • `!play synthwave` — **DEF CON Radio (SomaFM)** (Music for Hackers & Cyberpunks)\n            • `!play vaporwave` — **Vaporwaves (SomaFM)** (Aesthetic 80s/90s Synthwave)\n            • `!play ambient` — **Drone Zone (SomaFM)** (Deep atmospheric space ambience)\n            • `!play metal` — **Metal Detector (SomaFM)** (Doom, black & heavy metal)\n            • `!play pirate` — **Thistle Radio (SomaFM)** (Celtic, seafaring & folk tunes)\n            • `!play jazz` — **Groove Salad (SomaFM)** (Midnight downtempo & chillout)\n            • `!play spy` — **Secret Agent (SomaFM)** (Spy lounge & espionage anthems)\n\n            *Type `!play <genre>` to stream directly in the channel!*".to_string()
        }
        "!time" => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let query = parts.get(1..).map(|p| p.join(" ")).unwrap_or_default();
            resolve_world_clock(&query, now)
        }
        "!calc" => {
            let expr = trimmed.strip_prefix("!calc").unwrap_or("").trim();
            if expr.is_empty() {
                "⚠️ **Usage:** `!calc <expression>` (e.g. `!calc 12 * 8 + 4`, `!calc (100 - 32) * 5 / 9`, `!calc 2 ^ 10`)".to_string()
            } else {
                match evaluate_arithmetic(expr) {
                    Ok(val) => {
                        if (val - val.round()).abs() < 1e-9 {
                            format!("🧮 **Calculation Result:** `{}` = **{}**", expr, val.round() as i64)
                        } else {
                            format!("🧮 **Calculation Result:** `{}` = **{:.4}**", expr, val)
                        }
                    }
                    Err(e) => format!("⚠️ **Calculation Error:** {}", e),
                }
            }
        }
        "!pns" => {
            let target_handle = parts.get(1).copied().unwrap_or("").trim_start_matches('@');
            let guard = state.lock().unwrap();
            if target_handle.is_empty() || target_handle.eq_ignore_ascii_case(&guard.handle) {
                let pk_hex = to_hex(&guard.identity.signing_key.verifying_key().to_bytes());
                format!(
                    "🌐 **Peer Name Service (PNS) Record**\n\
                    • **Handle:** `@{}`\n\
                    • **Node ID:** `{}`\n\
                    • **Public Key:** `{}`\n\
                    • **Resolution Status:** Local Sovereign Node (Self)",
                    guard.handle, guard.node_id, pk_hex
                )
            } else if let Ok(Some(prof)) = guard.vault.get_user_profile_by_handle(target_handle) {
                format!(
                    "🌐 **Peer Name Service (PNS) Record**\n\
                    • **Handle:** `@{}`\n\
                    • **Public Key:** `{}`\n\
                    • **Resolution Status:** Verified Profile in Vault",
                    prof.handle, to_hex(&prof.pubkey)
                )
            } else {
                let claims = guard.vault.get_all_pns_claims().unwrap_or_default();
                if let Some(claim) = claims.iter().find(|c| c.handle.eq_ignore_ascii_case(target_handle)) {
                    format!(
                        "🌐 **Peer Name Service (PNS) Record**\n\
                        • **Handle:** `@{}`\n\
                        • **Owner Pubkey:** `{}`\n\
                        • **Claim Root CID:** `{}`\n\
                        • **Resolution Status:** Confirmed PNS Claim on Swarm",
                        claim.handle, to_hex(&claim.owner_pubkey), to_hex(&claim.hash)
                    )
                } else {
                    format!(
                        "🌐 **Peer Name Service (PNS) Record**\n\
                        • **Query:** `@{}`\n\
                        • **Resolution Status:** Not found in local PNS cache",
                        target_handle
                    )
                }
            }
        }
        "!8ball" => {
            let answers = [
                "🎱 It is certain.",
                "🎱 Without a doubt.",
                "🎱 Cryptographic consensus says yes.",
                "🎱 As I see it, yes.",
                "🎱 Most likely.",
                "🎱 Decentralized oracle confirms.",
                "🎱 Entropy too high, ask again.",
                "🎱 Cannot predict now, node synchronization in progress.",
                "🎱 Better not tell you now.",
                "🎱 Don't count on it.",
                "🎱 My sources say no.",
                "🎱 Outlook not so good.",
                "🎱 Signs point to zero.",
            ];
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let idx = (blake3::hash(&now.to_le_bytes()).as_bytes()[0] as usize) % answers.len();
            answers[idx].to_string()
        }
        "!joke" => {
            let jokes = [
                "Why do cypherpunks love Linux? Because `chmod 777` is too much trust for any government.",
                "There are 10 types of people in the world: those who understand binary, and those who don't.",
                "A SQL query walks into a bar, walks up to two tables and asks: 'Can I join you?'",
                "Why did the node get kicked out of the mesh? It wouldn't stop gossiping.",
                "How do pirates verify their blockchain? With a proof-of-plunder consensus.",
                "UDP jokes are the best. I'd tell you one, but you might not get it.",
                "Hardware is what you can kick; software is what you can only swear at.",
                "Why was the JavaScript developer sad? Because they didn't Node how to Express themselves.",
            ];
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let idx = (blake3::hash(&now.to_le_bytes()).as_bytes()[0] as usize) % jokes.len();
            format!("😄 {}", jokes[idx])
        }
        "!fact" => {
            let facts = [
                "The first radio broadcast of voice and music was conducted on Christmas Eve in 1906 by Reginald Fessenden.",
                "The term 'Pirate Radio' originated in the 1960s from offshore ships like Radio Caroline broadcasting rock-and-roll into the UK outside territorial waters.",
                "The SHA-256 algorithm used in Bitcoin would take all the supercomputers on Earth longer than the age of the universe to brute-force by collision.",
                "The BLAKE3 hash function used by this node is tree-based and processes gigabytes per second on standard hardware, outperforming MD5, SHA-1, SHA-2, and SHA-3.",
                "Sovereign P2P mesh architectures don't have a single server: every peer is simultaneously a client and an edge router.",
                "The word 'cypherpunk' was coined in 1992 by Jude Milhon as a portmanteau of cipher and cyberpunk.",
                "In 1991, Phil Zimmermann released Pretty Good Privacy (PGP) for free, sparking an export control investigation by the US government because cryptography was classified as a munition.",
            ];
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let idx = (blake3::hash(&now.to_le_bytes()).as_bytes()[0] as usize) % facts.len();
            format!("💡 **Tech & Radio Trivia:** {}", facts[idx])
        }
        "!remind" => {
            let secs = parts
                .get(1)
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(60)
                .clamp(1, 86400);
            let msg = parts
                .get(2..)
                .map(|p| p.join(" "))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "Timer expired!".to_string());
            let state_timer = Arc::clone(state);
            let ch_timer = channel.to_string();
            let msg_timer = msg.clone();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
                let reminder_body = format!("🔔 **Automaton Reminder:** {}", msg_timer);
                let bot_msg = {
                    let guard = state_timer.lock().unwrap();
                    let existing = guard
                        .vault
                        .get_channel_messages(&ch_timer, 100)
                        .unwrap_or_default();
                    let seq = existing
                        .iter()
                        .filter(|m| m.author_handle == "@RadioBot")
                        .map(|m| m.sequence)
                        .max()
                        .unwrap_or(0)
                        + 1;
                    let message = ChannelMessage::new(
                        &ch_timer,
                        "@RadioBot",
                        &reminder_body,
                        seq,
                        None,
                        &guard.identity.signing_key,
                    );
                    let _ = guard.vault.store_channel_message(&message);
                    message
                };
                let announce = TransportEvent::ChannelMessageAnnounce { message: bot_msg };
                broadcast_event(&state_timer, &announce).await;
            });
            format!(
                "⏰ **Automaton Timer Scheduled:** In **{} seconds**, reminder will trigger: \"{}\"",
                secs, msg
            )
        }
        "!shrug" => "¯\\_(ツ)_/¯".to_string(),
        "!tableflip" => "(╯°□°)╯︵ ┻━┻".to_string(),
        "!unflip" => "┬─┬ノ( º _ ºノ)".to_string(),
        "!lenny" => "( ͡° ͜ʖ ͡°)".to_string(),
        "!roll" => {
            let spec = parts.get(1).copied().unwrap_or("1d6");
            let (num_dice, sides) = if let Some((n, s)) = spec.split_once('d') {
                let n = n.parse::<u32>().unwrap_or(1).clamp(1, 20);
                let s = s.parse::<u32>().unwrap_or(6).clamp(2, 1000);
                (n, s)
            } else {
                (1, 6)
            };
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let mut rolls = Vec::new();
            let mut sum: u32 = 0;
            for i in 0..num_dice {
                let roll_seed = blake3::hash(format!("{}-{}-{}", now, i, spec).as_bytes());
                let val = (u32::from_le_bytes([roll_seed.as_bytes()[0], roll_seed.as_bytes()[1], roll_seed.as_bytes()[2], roll_seed.as_bytes()[3]]) % sides) + 1;
                rolls.push(val);
                sum += val;
            }
            format!("🎲 **Dice Roll [{}d{}]:** {:?} ➔ Total: **{}**", num_dice, sides, rolls, sum)
        }
        "!coin" => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let flip = blake3::hash(&now.to_le_bytes()).as_bytes()[0].is_multiple_of(2);
            if flip {
                "🪙 **Coin Flip:** Heads!".to_string()
            } else {
                "🪙 **Coin Flip:** Tails!".to_string()
            }
        }
        "!poll" => {
            let raw_query = trimmed.strip_prefix("!poll").unwrap_or("").trim();
            let sections: Vec<&str> = raw_query.split('|').map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
            if sections.len() < 2 {
                "⚠️ **Usage:** `!poll <Question> | <Option 1> | <Option 2> | ...`".to_string()
            } else {
                let question = sections[0];
                let emojis = ["1️⃣", "2️⃣", "3️⃣", "4️⃣", "5️⃣", "6️⃣", "7️⃣", "8️⃣", "9️⃣", "🔟"];
                let mut out = format!("📊 **COMMUNITY POLL: {}**\n", question);
                for (i, opt) in sections[1..].iter().enumerate() {
                    let emoji = emojis.get(i).unwrap_or(&"🔹");
                    out.push_str(&format!("{} {}\n", emoji, opt));
                }
                out.push_str("\n*Vote with reactions or post your choice below!*");
                out
            }
        }
        "!stats" => {
            let (handle, node_id, spaces_count) = {
                let guard = state.lock().unwrap();
                let count = guard.vault.get_all_spaces().map(|s| s.len()).unwrap_or(0);
                (guard.handle.clone(), guard.node_id.clone(), count)
            };
            format!(
                "⚡ **Sovereign Node Telemetry**\n\
                • Node Handle: `@{}`\n\
                • Node Identity: `{}...`\n\
                • Channel: `#{}`\n\
                • Active Spaces: `{}`\n\
                • Network Protocol: Sovereign P2P Mesh (RFC 5389 STUN/WebRTC)\n\
                • Storage Vault: SQLite FTS5 + BLAKE3 Content-Addressed",
                handle,
                &node_id[..12.min(node_id.len())],
                channel,
                spaces_count
            )
        }
        "!quote" => {
            let quotes = [
                "\"Cypherpunks write code. We know that someone has to write software to defend privacy, and we're going to write it.\" — Eric Hughes",
                "\"The Net interprets censorship as damage and routes around it.\" — John Gilmore",
                "\"We are creating a world where anyone, anywhere may express his or her beliefs, no matter how singular, without fear of being coerced into silence or conformity.\" — John Perry Barlow",
                "\"It's very attractive to the libertarian viewpoint if we can explain it properly. I'm better with code than with words though.\" — Satoshi Nakamoto",
                "\"Information wants to be free. Information also wants to be expensive. Because in the information age, you can't run a flat society without it.\" — Stewart Brand",
                "\"Privacy is necessary for an open society in the electronic age. Privacy is not secrecy. A private matter is something one doesn't want the whole world to know.\" — Cypherpunk Manifesto",
            ];
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let idx = (blake3::hash(&now.to_le_bytes()).as_bytes()[0] as usize) % quotes.len();
            format!("📜 {}", quotes[idx])
        }
        _ => return,
    };

    let (bot_msg, state_clone) = {
        let guard = state.lock().unwrap();
        let existing = guard
            .vault
            .get_channel_messages(channel, 100)
            .unwrap_or_default();
        let seq = existing
            .iter()
            .filter(|m| m.author_handle == "@RadioBot")
            .map(|m| m.sequence)
            .max()
            .unwrap_or(0)
            + 1;

        let message = ChannelMessage::new(
            channel,
            "@RadioBot",
            &response_content,
            seq,
            None,
            &guard.identity.signing_key,
        );
        let _ = guard.vault.store_channel_message(&message);
        (message, Arc::clone(state))
    };

    let announce = TransportEvent::ChannelMessageAnnounce { message: bot_msg };
    broadcast_event(&state_clone, &announce).await;
}


// ========================================================================= //
// COMMUNITY MODERATION HANDLER                                              //
// ========================================================================= //

pub async fn board_moderate_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    axum::extract::Form(form): axum::extract::Form<ModerationForm>,
) -> Response {
    let clean_channel = form.channel.trim().to_lowercase();
    let action = form.action.trim().to_lowercase();
    let target = form.target.trim().to_string();

    {
        let guard = state.lock().unwrap();
        let admin_pubkey = guard.identity.signing_key.verifying_key().to_bytes();
        let _ = guard
            .vault
            .add_moderation_action(&clean_channel, &admin_pubkey, &action, &target);
    }

    Redirect::to(&format!("/board?channel={}", clean_channel)).into_response()
}

// ========================================================================= //
// WEBRTC SIGNALING HANDLERS                                                 //
// ========================================================================= //

pub async fn api_call_signal_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(payload): Json<CallSignalPayload>,
) -> impl IntoResponse {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    let sig_msg = WebRtcSignalMessage {
        call_id: payload.call_id.clone(),
        from_handle: payload.from_handle.clone(),
        to_handle: payload.to_handle.clone(),
        signal_type: payload.signal_type.clone(),
        payload: payload.payload.clone(),
        timestamp: now,
    };

    let state_clone = {
        let mut guard = state.lock().unwrap();
        guard.push_signal(sig_msg);
        Arc::clone(&state)
    };

    let announce = TransportEvent::WebRtcSignal {
        call_id: payload.call_id,
        from_handle: payload.from_handle,
        to_handle: payload.to_handle,
        signal_type: payload.signal_type,
        payload: payload.payload,
    };
    broadcast_event(&state_clone, &announce).await;

    StatusCode::OK
}

pub async fn api_voice_rooms_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
) -> impl IntoResponse {
    let rooms = {
        let mut guard = state.lock().unwrap();
        guard.active_voice_rooms()
    };
    Json(serde_json::json!({ "rooms": rooms }))
}

pub async fn api_call_poll_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Query(query): Query<CallPollQuery>,
) -> impl IntoResponse {
    let call_id = query.call_id.as_deref().unwrap_or("");
    let handle = query.handle.as_deref().unwrap_or("");
    let since = query.since.unwrap_or(0);

    let signals = {
        let guard = state.lock().unwrap();
        guard.poll_signals(call_id, handle, since)
    };

    Json(signals)
}

// Backward compatibility redirects for /board and /call
pub async fn board_handler() -> impl IntoResponse {
    Redirect::to("/")
}

pub async fn call_handler() -> impl IntoResponse {
    Redirect::to("/")
}

// ========================================================================= //
// MODERNIZED PORTAL HOME HANDLER (PNS & SITES EXPLORER)                     //
// ========================================================================= //

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_bot_command_and_response() {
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
            "test_user".to_string(),
        )));

        // Test !help
        handle_bot_command(&state, "general", "!help").await;
        {
            let guard = state.lock().unwrap();
            let msgs = guard.vault.get_channel_messages("general", 10).unwrap();
            assert_eq!(msgs.len(), 1);
            assert_eq!(msgs[0].author_handle, "@RadioBot");
            assert!(msgs[0].content.contains("@RadioBot Automaton"));
        }

        // Test !roll
        handle_bot_command(&state, "general", "!roll 2d6").await;
        {
            let guard = state.lock().unwrap();
            let msgs = guard.vault.get_channel_messages("general", 10).unwrap();
            assert_eq!(msgs.len(), 2);
            assert!(msgs[1].content.contains("Dice Roll [2d6]"));
        }

        // Test !coin
        handle_bot_command(&state, "general", "!coin").await;
        {
            let guard = state.lock().unwrap();
            let msgs = guard.vault.get_channel_messages("general", 10).unwrap();
            assert_eq!(msgs.len(), 3);
            assert!(msgs[2].content.contains("Coin Flip"));
        }

        // Test !poll
        handle_bot_command(&state, "general", "!poll Best Game | Mario | Zelda | Metroid").await;
        {
            let guard = state.lock().unwrap();
            let msgs = guard.vault.get_channel_messages("general", 10).unwrap();
            assert_eq!(msgs.len(), 4);
            assert!(msgs[3].content.contains("COMMUNITY POLL: Best Game"));
            assert!(msgs[3].content.contains("1️⃣ Mario"));
        }

        // Test !play
        handle_bot_command(&state, "general", "!play lofi").await;
        {
            let guard = state.lock().unwrap();
            let msgs = guard.vault.get_channel_messages("general", 10).unwrap();
            assert_eq!(msgs.len(), 5);
            assert!(msgs[4].content.contains("Sovereign Radio: Now Streaming [Lofi Hiphop 24/7 Radio]"));
            assert!(msgs[4].content.contains("stream.zeno.fm"));
        }

        // Test !time (Tokyo and Dallas — ensures "la" does not hijack "Dallas")
        handle_bot_command(&state, "general", "!time Tokyo").await;
        {
            let guard = state.lock().unwrap();
            let msgs = guard.vault.get_channel_messages("general", 10).unwrap();
            assert_eq!(msgs.len(), 6);
            assert!(msgs[5].content.contains("World Clock — 🇯🇵 Tokyo / Seoul"));
            assert!(msgs[5].content.contains("UTC+09:00"));
        }
        assert!(resolve_world_clock("Dallas", 0).contains("Central Time (US)"));
        assert!(resolve_world_clock("UTC", 0).contains("Thursday 12:00:00 AM"));

        // Test !calc
        handle_bot_command(&state, "general", "!calc 12 * 8 + 4").await;
        {
            let guard = state.lock().unwrap();
            let msgs = guard.vault.get_channel_messages("general", 10).unwrap();
            assert_eq!(msgs.len(), 7);
            assert!(msgs[6].content.contains("Calculation Result") && msgs[6].content.contains("**100**"));
        }

        // Test !remind (verifies scheduled reply + actual background firing)
        handle_bot_command(&state, "general", "!remind 1 Check mesh sync").await;
        {
            let guard = state.lock().unwrap();
            let msgs = guard.vault.get_channel_messages("general", 10).unwrap();
            assert_eq!(msgs.len(), 8);
            assert!(msgs[7].content.contains("Automaton Timer Scheduled"));
        }

        // Test !shrug
        handle_bot_command(&state, "general", "!shrug").await;
        {
            let guard = state.lock().unwrap();
            let msgs = guard.vault.get_channel_messages("general", 10).unwrap();
            assert_eq!(msgs.len(), 9);
            assert_eq!(msgs[8].content, r"¯\_(ツ)_/¯");
        }

        // Wait for the 1-second reminder timer to actually fire
        tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
        {
            let guard = state.lock().unwrap();
            let msgs = guard.vault.get_channel_messages("general", 20).unwrap();
            assert!(
                msgs.iter().any(|m| m.content.contains("**Automaton Reminder:** Check mesh sync")),
                "Expected !remind background timer to post reminder message"
            );
        }
    }

    #[tokio::test]
    async fn test_spaces_app_handler_render() {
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
            "test_user".to_string(),
        )));

        let response = spaces_app_handler(State(state)).await.into_response();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(html.contains("<!DOCTYPE html>"));
        assert!(html.contains("modal-image-adjust"));
        assert!(html.contains("crop-canvas"));
        assert!(html.contains("voice-stage-container"));
        assert!(html.contains("voice-connected-dock"));
        assert!(html.contains("btn-voice-screen"));
        assert!(html.contains("btn-tortuga-view"));
        assert!(html.contains("switchToTortugaView()"));
        assert!(html.contains("home-landing-view"));
        assert!(html.contains("home-sidebar-content"));
        assert!(html.contains("@test_user"));
        assert!(html.contains("Enter Tortuga →"));
        assert!(html.contains("tortuga-app-layout"));
        assert!(html.contains("tortuga-timeline-col"));
        assert!(html.contains("tortuga-broadcast-pill"));
        assert!(html.contains("btn-plank-view"));
        assert!(html.contains("switchToPlankView()"));
        assert!(html.contains("plank-main-view"));
        assert!(html.contains("The Plank"));
        assert!(!html.contains("profile-flyout-lan-section"));
    }


    #[tokio::test]
    async fn test_spaces_bundle_and_join_flow() {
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
            "host_node".to_string(),
        )));

        // Export commons bundle
        let resp = api_spaces_bundle_handler(State(Arc::clone(&state)), Path("commons".to_string())).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let bundle: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(bundle["space"]["id"], "commons");
        assert!(!bundle["channels"].as_array().unwrap().is_empty());

        // Join space locally
        let join_req = JoinSpaceRequest {
            space_id: "commons".to_string(),
            remote_addr: None,
        };
        let join_resp = api_spaces_join_handler(State(Arc::clone(&state)), Json(join_req)).await;
        assert_eq!(join_resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_spaces_api_returns_enriched_member_profiles() {
        let vault = pirate_storage::SqliteVault::new(pirate_storage::VaultConfig {
            max_capacity_bytes: 1024 * 1024,
            db_path: ":memory:".to_string(),
        })
        .unwrap();
        let identity = pirate_identity::SecureIdentity::generate().unwrap();
        let node_id = to_hex(&identity.signing_key.verifying_key().to_bytes());
        let pubkey = identity.signing_key.verifying_key().to_bytes();
        let state = Arc::new(Mutex::new(NodeState::new(
            vault,
            node_id,
            identity,
            "space_host".to_string(),
        )));

        // Create a space and assign a member with user profile
        {
            let guard = state.lock().unwrap();
            let space = pirate_block::Space {
                id: "test_space".to_string(),
                name: "Cyber Deck".to_string(),
                icon: "⚡".to_string(),
                banner: "gradient".to_string(),
                description: "Test".to_string(),
                owner_handle: "space_host".to_string(),
                owner_pubkey: pubkey,
                created_at: 100,
                theme: "oled".to_string(),
                chat_background: String::new(),
                bg_opacity: "0.2".to_string(),
                bg_blur: 0,
                is_public: true,
                retention_days: 30,
            };
            guard.vault.store_space(&space).unwrap();

            // Store user profile for member
            let profile = pirate_block::UserProfile {
                pubkey,
                handle: "space_host".to_string(),
                avatar: "/blob/avatar_crop_cid".to_string(),
                bio: "Cypherpunk".to_string(),
                custom_status: "⚡ Hacking Mesh".to_string(),
                custom_font: String::new(),
                custom_font_cid: String::new(),
                name_animation: String::new(),
                badge_style: String::new(),
                updated_at: 100,
            };
            guard.vault.store_user_profile(&profile).unwrap();

            guard.vault.assign_member_role("test_space", &pubkey, "space_host", "admin").unwrap();
        }

        let resp = api_spaces_handler(State(Arc::clone(&state))).await.into_response();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let spaces: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let test_space = spaces.as_array().unwrap().iter().find(|s| s["id"] == "test_space").unwrap();
        let members = test_space["members"].as_array().unwrap();
        assert_eq!(members.len(), 1);
        assert_eq!(members[0]["avatar"], "/blob/avatar_crop_cid");
        assert_eq!(members[0]["custom_status"], "⚡ Hacking Mesh");
    }

    #[tokio::test]
    async fn test_voice_signaling_room_isolation() {
        let vault = pirate_storage::SqliteVault::new(pirate_storage::VaultConfig {
            max_capacity_bytes: 1024 * 1024,
            db_path: ":memory:".to_string(),
        })
        .unwrap();
        let identity = pirate_identity::SecureIdentity::generate().unwrap();
        let node_id = to_hex(&identity.signing_key.verifying_key().to_bytes());
        let mut state = NodeState::new(vault, node_id, identity, "tester".to_string());

        state.push_signal(WebRtcSignalMessage {
            call_id: "call_alpha".to_string(),
            from_handle: "alice".to_string(),
            to_handle: "*".to_string(),
            signal_type: "presence".to_string(),
            payload: "{}".to_string(),
            timestamp: 100,
        });

        state.push_signal(WebRtcSignalMessage {
            call_id: "call_beta".to_string(),
            from_handle: "bob".to_string(),
            to_handle: "*".to_string(),
            signal_type: "presence".to_string(),
            payload: "{}".to_string(),
            timestamp: 100,
        });

        // Querying for call_alpha should NOT return signals from call_beta even with wildcard to_handle
        let alpha_sigs = state.poll_signals("call_alpha", "charlie", 0);
        assert_eq!(alpha_sigs.len(), 1);
        assert_eq!(alpha_sigs[0].from_handle, "alice");

        let beta_sigs = state.poll_signals("call_beta", "charlie", 0);
        assert_eq!(beta_sigs.len(), 1);
        assert_eq!(beta_sigs[0].from_handle, "bob");
    }

    #[tokio::test]
    async fn test_channel_audio_quality_and_background_update() {
        let vault = pirate_storage::SqliteVault::new(pirate_storage::VaultConfig {
            max_capacity_bytes: 1024 * 1024,
            db_path: ":memory:".to_string(),
        })
        .unwrap();
        let identity = pirate_identity::SecureIdentity::generate().unwrap();
        let node_id = to_hex(&identity.signing_key.verifying_key().to_bytes());
        let pubkey = identity.signing_key.verifying_key().to_bytes();
        let state = Arc::new(Mutex::new(NodeState::new(
            vault,
            node_id,
            identity,
            "host".to_string(),
        )));

        // Create a space
        {
            let guard = state.lock().unwrap();
            let space = pirate_block::Space {
                id: "audiophile_lounge".to_string(),
                name: "Audiophile Lounge".to_string(),
                icon: "🎧".to_string(),
                banner: "gradient".to_string(),
                description: "Hi-Fi Listening".to_string(),
                owner_handle: "host".to_string(),
                owner_pubkey: pubkey,
                created_at: 100,
                theme: "classic".to_string(),
                chat_background: String::new(),
                bg_opacity: "0.2".to_string(),
                bg_blur: 0,
                is_public: true,
                retention_days: 30,
            };
            guard.vault.store_space(&space).unwrap();
        }

        // Create channel with high quality audio and custom background
        let create_req = CreateChannelRequest {
            space_id: "audiophile_lounge".to_string(),
            name: "studio-master".to_string(),
            channel_type: "voice".to_string(),
            topic: "Lossless Master Stream".to_string(),
            audio_quality: Some("96000:510000".to_string()),
            background: Some("ch_bg_art_1".to_string()),
        };
        let resp = api_channel_create_handler(State(Arc::clone(&state)), Json(create_req)).await.into_response();
        assert_eq!(resp.status(), StatusCode::OK);

        // Update channel
        let update_req = UpdateChannelRequest {
            space_id: "audiophile_lounge".to_string(),
            channel_id: "audiophile_lounge_studio-master".to_string(),
            name: Some("studio-master-v2".to_string()),
            topic: Some("Updated Hi-Fi stream".to_string()),
            audio_quality: Some("48000:256000".to_string()),
            background: Some("ch_bg_art_2".to_string()),
        };
        let up_resp = api_channel_update_handler(State(Arc::clone(&state)), Json(update_req)).await.into_response();
        assert_eq!(up_resp.status(), StatusCode::OK);

        let guard = state.lock().unwrap();
        let ch = guard.vault.get_space_channel("audiophile_lounge_studio-master").unwrap().unwrap();
        assert_eq!(ch.name, "studio-master-v2");
        assert_eq!(ch.audio_quality, "48000:256000");
        assert_eq!(ch.background, "ch_bg_art_2");
    }

    #[tokio::test]
    async fn test_friends_and_direct_messaging_flow() {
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
            "alice".to_string(),
        )));

        let bob_identity = pirate_identity::SecureIdentity::generate().unwrap();
        let bob_pk_string = to_hex(&bob_identity.signing_key.verifying_key().to_bytes());
        let bob_pk = bob_pk_string.as_str();

        // Add Bob as friend
        let add_req = AddFriendRequest {
            handle: "bob".to_string(),
            pubkey: Some(bob_pk.to_string()),
        };
        let add_resp = api_friends_add_handler(State(Arc::clone(&state)), Json(add_req)).await.into_response();
        assert_eq!(add_resp.status(), StatusCode::OK);

        // Get friends
        let get_resp = api_friends_get_handler(State(Arc::clone(&state))).await.into_response();
        assert_eq!(get_resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(get_resp.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let friends = json["friends"].as_array().unwrap();
        assert_eq!(friends.len(), 1);
        assert_eq!(friends[0]["handle"], "bob");

        // Send Direct Message
        let send_req = SendDmRequest {
            to_pubkey: bob_pk.to_string(),
            to_handle: "bob".to_string(),
            content: "Ahoy Bob! P2P encrypted line is open.".to_string(),
            attachment: None,
        };
        let send_resp = api_dm_send_handler(State(Arc::clone(&state)), Json(send_req)).await.into_response();
        assert_eq!(send_resp.status(), StatusCode::OK);

        // Query DM history
        let hist_query = DmHistoryQuery {
            peer: bob_pk.to_string(),
            limit: Some(20),
        };
        let hist_resp = api_dm_history_handler(State(Arc::clone(&state)), Query(hist_query)).await.into_response();
        assert_eq!(hist_resp.status(), StatusCode::OK);
        let hist_body = axum::body::to_bytes(hist_resp.into_body(), usize::MAX).await.unwrap();
        let hist_json: serde_json::Value = serde_json::from_slice(&hist_body).unwrap();
        let msgs = hist_json["messages"].as_array().unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0]["content"], "Ahoy Bob! P2P encrypted line is open.");

        // Query DM peers
        let peers_resp = api_dm_peers_handler(State(Arc::clone(&state))).await.into_response();
        assert_eq!(peers_resp.status(), StatusCode::OK);
        let peers_body = axum::body::to_bytes(peers_resp.into_body(), usize::MAX).await.unwrap();
        let peers_json: serde_json::Value = serde_json::from_slice(&peers_body).unwrap();
        let peers = peers_json["peers"].as_array().unwrap();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0]["peer_handle"], "bob");
    }

    #[tokio::test]
    async fn test_reaction_toggle_and_retrieval() {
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
            "react_user".to_string(),
        )));

        let msg_id = "test_msg_abc_123".to_string();

        // 1. Toggle reaction ON
        let react_req = MessageReactRequest {
            message_id: msg_id.clone(),
            emoji: "🔥".to_string(),
        };
        let resp = api_message_react_handler(State(Arc::clone(&state)), Json(react_req.clone())).await.into_response();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let val: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(val["success"], true);
        assert_eq!(val["added"], true);
        let reactions = val["reactions"].as_array().unwrap();
        assert_eq!(reactions.len(), 1);
        assert_eq!(reactions[0]["emoji"], "🔥");
        assert_eq!(reactions[0]["count"], 1);

        // 2. Toggle reaction OFF
        let resp2 = api_message_react_handler(State(Arc::clone(&state)), Json(react_req)).await.into_response();
        assert_eq!(resp2.status(), StatusCode::OK);
        let body2 = axum::body::to_bytes(resp2.into_body(), usize::MAX).await.unwrap();
        let val2: serde_json::Value = serde_json::from_slice(&body2).unwrap();
        assert_eq!(val2["success"], true);
        assert_eq!(val2["added"], false);
        let reactions2 = val2["reactions"].as_array().unwrap();
        assert_eq!(reactions2.len(), 0);
    }

    #[tokio::test]
    async fn test_spaces_emojis_crud() {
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
            "emoji_user".to_string(),
        )));

        // 1. Add custom emoji
        let add_req = AddEmojiRequest {
            space_id: Some("space_alpha".to_string()),
            name: "party_parrot".to_string(),
            cid: Some("parrot_cid_99".to_string()),
            url: None,
            animated: Some(true),
        };
        let add_resp = api_spaces_emojis_add_handler(State(Arc::clone(&state)), Json(add_req)).await.into_response();
        assert_eq!(add_resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(add_resp.into_body(), usize::MAX).await.unwrap();
        let add_val: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(add_val["success"], true);
        let emoji_id = add_val["emoji"]["id"].as_str().unwrap().to_string();

        // 2. Query emojis
        let get_q = SpaceEmojiQuery { space_id: Some("space_alpha".to_string()) };
        let get_resp = api_spaces_emojis_get_handler(State(Arc::clone(&state)), Query(get_q)).await.into_response();
        assert_eq!(get_resp.status(), StatusCode::OK);
        let get_body = axum::body::to_bytes(get_resp.into_body(), usize::MAX).await.unwrap();
        let get_val: serde_json::Value = serde_json::from_slice(&get_body).unwrap();
        let emojis = get_val["emojis"].as_array().unwrap();
        let found = emojis.iter().find(|e| e["name"] == "party_parrot").unwrap();
        assert_eq!(found["url"], "/blob/parrot_cid_99");
        assert_eq!(found["animated"], true);

        // 3. Delete emoji
        let del_req = DeleteEmojiRequest { id: emoji_id };
        let del_resp = api_spaces_emojis_delete_handler(State(Arc::clone(&state)), Json(del_req)).await.into_response();
        assert_eq!(del_resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_gifs_crud() {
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
            "gif_user".to_string(),
        )));

        // 1. Add gif
        let add_req = AddGifRequest {
            space_id: Some("global".to_string()),
            title: "Cyberpunk Dance".to_string(),
            cid: Some("cyber_dance_cid".to_string()),
            url: None,
            tags: Some("cyberpunk,party,dance".to_string()),
            category: None,
        };
        let add_resp = api_gifs_add_handler(State(Arc::clone(&state)), Json(add_req)).await.into_response();
        assert_eq!(add_resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(add_resp.into_body(), usize::MAX).await.unwrap();
        let add_val: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(add_val["success"], true);
        let gif_id = add_val["gif"]["id"].as_str().unwrap().to_string();

        // 2. Query gifs with search
        let get_q = GifsQuery { space_id: None, query: Some("dance".to_string()) };
        let get_resp = api_gifs_get_handler(State(Arc::clone(&state)), Query(get_q)).await.into_response();
        assert_eq!(get_resp.status(), StatusCode::OK);
        let get_body = axum::body::to_bytes(get_resp.into_body(), usize::MAX).await.unwrap();
        let get_val: serde_json::Value = serde_json::from_slice(&get_body).unwrap();
        let gifs = get_val["gifs"].as_array().unwrap();
        assert!(!gifs.is_empty());
        let found = gifs.iter().find(|g| g["id"] == gif_id).unwrap();
        assert_eq!(found["title"], "Cyberpunk Dance");
        assert_eq!(found["url"], "/blob/cyber_dance_cid");

        // 3. Delete gif
        let del_req = DeleteGifRequest { id: gif_id };
        let del_resp = api_gifs_delete_handler(State(Arc::clone(&state)), Json(del_req)).await.into_response();
        assert_eq!(del_resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_offline_messaging_relay_and_mailbox_sync() {
        // Setup Alice
        let alice_vault = pirate_storage::SqliteVault::new(pirate_storage::VaultConfig {
            max_capacity_bytes: 1024 * 1024,
            db_path: ":memory:".to_string(),
        }).unwrap();
        let alice_id = pirate_identity::SecureIdentity::generate().unwrap();
        let alice_pk = to_hex(&alice_id.signing_key.verifying_key().to_bytes());
        let alice_state = Arc::new(Mutex::new(NodeState::new(
            alice_vault,
            alice_pk.clone(),
            alice_id,
            "alice".to_string(),
        )));

        // Setup Bob (offline initially)
        let bob_vault = pirate_storage::SqliteVault::new(pirate_storage::VaultConfig {
            max_capacity_bytes: 1024 * 1024,
            db_path: ":memory:".to_string(),
        }).unwrap();
        let bob_id = pirate_identity::SecureIdentity::generate().unwrap();
        let bob_pk = to_hex(&bob_id.signing_key.verifying_key().to_bytes());
        let bob_state = Arc::new(Mutex::new(NodeState::new(
            bob_vault,
            bob_pk.clone(),
            bob_id,
            "bob".to_string(),
        )));

        // Setup Relay (mutual friend / public relay)
        let relay_vault = pirate_storage::SqliteVault::new(pirate_storage::VaultConfig {
            max_capacity_bytes: 1024 * 1024,
            db_path: ":memory:".to_string(),
        }).unwrap();
        let relay_id = pirate_identity::SecureIdentity::generate().unwrap();
        let relay_pk = to_hex(&relay_id.signing_key.verifying_key().to_bytes());
        let mut relay_state_raw = NodeState::new(
            relay_vault,
            relay_pk.clone(),
            relay_id,
            "public_relay".to_string(),
        );
        relay_state_raw.is_public = true;
        let relay_state = Arc::new(Mutex::new(relay_state_raw));

        // 1. Alice sends DM to Bob while Bob is offline
        let send_req = SendDmRequest {
            to_pubkey: bob_pk.clone(),
            to_handle: "bob".to_string(),
            content: "Secret message left at public relay while you were offline!".to_string(),
            attachment: None,
        };
        let send_resp = api_dm_send_handler(State(Arc::clone(&alice_state)), Json(send_req)).await.into_response();
        assert_eq!(send_resp.status(), StatusCode::OK);

        // Build the envelope Alice generated
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let envelope = {
            let guard = alice_state.lock().unwrap();
            pirate_block::DirectMessageEnvelope::new(
                "dm_test_offline_1",
                &alice_pk,
                &bob_pk,
                "alice",
                "bob",
                "Secret message left at public relay while you were offline!",
                None,
                now,
                7 * 86400,
                &guard.identity.signing_key,
            )
        };
        assert!(envelope.verify().is_ok());

        // 2. Deposit envelope to Relay
        {
            let guard = relay_state.lock().unwrap();
            let capacity = if guard.is_public { 10_000 } else { 250 };
            assert!(guard.vault.store_offline_message(&envelope, capacity).unwrap());
        }

        // Verify Relay holds the offline message for Bob
        {
            let guard = relay_state.lock().unwrap();
            let pending = guard.vault.get_offline_messages_for(&bob_pk).unwrap();
            assert_eq!(pending.len(), 1);
            assert_eq!(pending[0].content, "Secret message left at public relay while you were offline!");
        }

        // 3. Bob comes online, queries Relay via MailboxCheckIn
        let delivered_envelopes = {
            let guard = relay_state.lock().unwrap();
            guard.vault.get_offline_messages_for(&bob_pk).unwrap()
        };

        // 4. Bob receives envelope, verifies and stores into his vault
        for env in &delivered_envelopes {
            assert!(env.verify().is_ok());
            let dm = env.to_direct_message(false);
            let guard = bob_state.lock().unwrap();
            guard.vault.store_direct_message(&dm).unwrap();
            guard.vault.store_friend(&env.from_pubkey, &env.from_handle, "friend").unwrap();
        }

        // 5. Bob acks message back to Relay
        let ack_ids: Vec<String> = delivered_envelopes.iter().map(|e| e.id.clone()).collect();
        {
            let guard = relay_state.lock().unwrap();
            let cleaned = guard.vault.remove_offline_messages(&bob_pk, &ack_ids).unwrap();
            assert_eq!(cleaned, 1);
            let remaining = guard.vault.get_offline_messages_for(&bob_pk).unwrap();
            assert!(remaining.is_empty());
        }

        // 6. Verify Bob now has Alice's message in his DM history!
        let hist_query = DmHistoryQuery {
            peer: alice_pk.clone(),
            limit: Some(10),
        };
        let hist_resp = api_dm_history_handler(State(Arc::clone(&bob_state)), Query(hist_query)).await.into_response();
        assert_eq!(hist_resp.status(), StatusCode::OK);
        let hist_body = axum::body::to_bytes(hist_resp.into_body(), usize::MAX).await.unwrap();
        let hist_val: serde_json::Value = serde_json::from_slice(&hist_body).unwrap();
        let msgs = hist_val["messages"].as_array().unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0]["content"], "Secret message left at public relay while you were offline!");
        assert_eq!(msgs[0]["from_handle"], "alice");
    }

    #[tokio::test]
    async fn test_voice_reconnect_channel_switch_and_live_room_roster() {
        let vault = pirate_storage::SqliteVault::new(pirate_storage::VaultConfig {
            max_capacity_bytes: 1024 * 1024,
            db_path: ":memory:".to_string(),
        })
        .unwrap();
        let identity = pirate_identity::SecureIdentity::generate().unwrap();
        let node_id = to_hex(&identity.signing_key.verifying_key().to_bytes());
        let mut state = NodeState::new(vault, node_id, identity, "tester".to_string());

        let base_ms: u64 = 1_750_000_000_000;
        let payload = r#"{"handle":"alice","video":true,"audio":true,"speaking":true}"#.to_string();

        // 1. Initial join accepted and appears in room A
        assert!(state.push_signal(WebRtcSignalMessage {
            call_id: "call_commons_voice1".to_string(),
            from_handle: "alice".to_string(),
            to_handle: "*".to_string(),
            signal_type: "presence".to_string(),
            payload: payload.clone(),
            timestamp: base_ms,
        }));
        let rooms = state.active_voice_rooms();
        assert_eq!(rooms["call_commons_voice1"].len(), 1);
        assert_eq!(rooms["call_commons_voice1"][0].handle, "alice");
        assert!(rooms["call_commons_voice1"][0].video);

        // 2. Identical gossip loop within 1500ms is deduplicated
        assert!(!state.push_signal(WebRtcSignalMessage {
            call_id: "call_commons_voice1".to_string(),
            from_handle: "alice".to_string(),
            to_handle: "*".to_string(),
            signal_type: "presence".to_string(),
            payload: payload.clone(),
            timestamp: base_ms + 300,
        }));

        // 3. Subsequent heartbeat (2500ms later) with identical payload MUST be accepted!
        assert!(state.push_signal(WebRtcSignalMessage {
            call_id: "call_commons_voice1".to_string(),
            from_handle: "alice".to_string(),
            to_handle: "*".to_string(),
            signal_type: "presence".to_string(),
            payload: payload.clone(),
            timestamp: base_ms + 2500,
        }));

        // 4. Switching to voice2 immediately removes Alice from voice1 and places her in voice2
        assert!(state.push_signal(WebRtcSignalMessage {
            call_id: "call_commons_voice2".to_string(),
            from_handle: "alice".to_string(),
            to_handle: "*".to_string(),
            signal_type: "presence".to_string(),
            payload: payload.clone(),
            timestamp: base_ms + 5000,
        }));
        let rooms = state.active_voice_rooms();
        assert!(!rooms.contains_key("call_commons_voice1"));
        assert_eq!(rooms["call_commons_voice2"].len(), 1);

        // 5. Leaving with `bye` removes Alice cleanly; rejoining & leaving again MUST also work!
        let bye_payload = r#"{"handle":"alice"}"#.to_string();
        assert!(state.push_signal(WebRtcSignalMessage {
            call_id: "call_commons_voice2".to_string(),
            from_handle: "alice".to_string(),
            to_handle: "*".to_string(),
            signal_type: "bye".to_string(),
            payload: bye_payload.clone(),
            timestamp: base_ms + 6000,
        }));
        assert!(state.active_voice_rooms().is_empty());

        // Reconnect and second bye >2s later must NOT be dropped by dedup!
        assert!(state.push_signal(WebRtcSignalMessage {
            call_id: "call_commons_voice2".to_string(),
            from_handle: "alice".to_string(),
            to_handle: "*".to_string(),
            signal_type: "presence".to_string(),
            payload: payload.clone(),
            timestamp: base_ms + 8500,
        }));
        assert_eq!(state.active_voice_rooms()["call_commons_voice2"].len(), 1);
        assert!(state.push_signal(WebRtcSignalMessage {
            call_id: "call_commons_voice2".to_string(),
            from_handle: "alice".to_string(),
            to_handle: "*".to_string(),
            signal_type: "bye".to_string(),
            payload: bye_payload,
            timestamp: base_ms + 11000,
        }));
        assert!(state.active_voice_rooms().is_empty());

        // 6. Strict `since` polling must NOT re-deliver the signal at `since` itself,
        // and skewed peer timestamps are normalized onto local monotonic receive time.
        let all_v2 = state.poll_signals("call_commons_voice2", "bob", 0);
        assert_eq!(all_v2.len(), 4);
        assert!(all_v2[0].timestamp > base_ms + 11000);
        let since_reconnect = all_v2[2].timestamp;
        let after = state.poll_signals("call_commons_voice2", "bob", since_reconnect);
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].signal_type, "bye");
    }
}
