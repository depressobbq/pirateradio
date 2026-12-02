//! Unified Sovereign Inbox & Pseudo-Email (`<handle>@pirate.radio`)
//!
//! Aggregates encrypted P2P mail, Swarm Spaces DMs & @mentions, Tortuga mentions,
//! PirateTube comments/subscriptions, SoundWave comments, Cove post replies,
//! PirateForge issues, and Device Pairing requests into ONE unified inbox.

use crate::apps::curation::is_author_blocked_in_vault;
use crate::net::{broadcast_event, deposit_offline_envelope_to_relays};
use crate::node_state::NodeState;
use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::{Html, IntoResponse, Json},
    routing::{get, post},
    Router,
};
use pirate_block::{
    to_hex, DirectMessage, DirectMessageEnvelope, MessageAttachment,
};
use pirate_transport::TransportEvent;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

const INBOX_UI_HTML: &str = include_str!("ui/inbox.html");
const INBOX_READ_IDS_KEY: &str = "inbox_read_ids_v1";

pub fn router() -> Router<Arc<Mutex<NodeState>>> {
    Router::new()
        .route("/inbox", get(inbox_ui_handler))
        .route("/apps/inbox", get(inbox_ui_handler))
        .route("/api/inbox", get(api_inbox_list_handler))
        .route("/api/inbox/summary", get(api_inbox_summary_handler))
        .route("/api/inbox/contacts", get(api_inbox_contacts_handler))
        .route("/api/inbox/send", post(api_inbox_send_handler))
        .route("/api/inbox/read", post(api_inbox_read_handler))
}

/// Normalizes a recipient input (`depressobbq@pirate.radio`, `@depressobbq`,
/// `depressobbq`, or a 64-char hex Ed25519 pubkey) into `(clean_handle, optional_pubkey_hex)`.
pub fn parse_pirate_address(raw: &str) -> (String, Option<String>) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (String::new(), None);
    }
    // Check direct 64-char hex Ed25519 public key
    if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        return (String::new(), Some(trimmed.to_lowercase()));
    }
    let without_at = trimmed.trim_start_matches('@');
    let local_part = match without_at.find('@') {
        Some(idx) => &without_at[..idx],
        None => without_at,
    };
    let clean = local_part
        .trim()
        .trim_start_matches('@')
        .to_lowercase();
    (clean, None)
}

pub fn format_pirate_address(handle: &str) -> String {
    let clean = handle
        .trim()
        .trim_start_matches('@')
        .split('@')
        .next()
        .unwrap_or("")
        .to_lowercase();
    if clean.is_empty() {
        "anonymous@pirate.radio".to_string()
    } else {
        format!("{}@pirate.radio", clean)
    }
}

/// Decodes a structured `PR_MAIL_V1` E2EE payload if present; falls back cleanly to plain DM text.
pub fn decode_mail_payload(raw: &str) -> (Option<String>, String) {
    if raw.starts_with('{') {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) {
            if val.get("_pr_mail").and_then(|v| v.as_u64()) == Some(1) {
                let subj = val
                    .get("subject")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let body = val
                    .get("body")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                return (subj, body);
            }
        }
    }
    (None, raw.to_string())
}

pub fn encode_mail_payload(
    subject: Option<&str>,
    body: &str,
    from_addr: &str,
    to_addr: &str,
) -> String {
    let subj_clean = subject.unwrap_or("").trim();
    if subj_clean.is_empty() {
        return body.to_string();
    }
    serde_json::json!({
        "_pr_mail": 1,
        "subject": subj_clean,
        "body": body,
        "from_addr": from_addr,
        "to_addr": to_addr,
    })
    .to_string()
}

fn load_read_ids(vault: &pirate_storage::SqliteVault) -> HashSet<String> {
    vault
        .get_local_setting(INBOX_READ_IDS_KEY)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str::<Vec<String>>(&raw).ok())
        .map(|v| v.into_iter().collect())
        .unwrap_or_default()
}

fn save_read_ids(vault: &pirate_storage::SqliteVault, ids: &HashSet<String>) {
    let mut list: Vec<&String> = ids.iter().collect();
    if list.len() > 2000 {
        list.sort();
        list = list.split_off(list.len() - 2000);
    }
    if let Ok(raw) = serde_json::to_string(&list) {
        let _ = vault.set_local_setting(INBOX_READ_IDS_KEY, &raw);
    }
}

/// Resolves a `<handle>@pirate.radio` or `@handle` to a known Ed25519 pubkey hex string
/// across PNS claims, user profiles, friends, channel messages, and app records.
fn resolve_recipient_pubkey(
    vault: &pirate_storage::SqliteVault,
    clean_handle: &str,
) -> Option<(String, String)> {
    if clean_handle.is_empty() {
        return None;
    }
    if let Ok(Some(claim)) = vault.resolve_pns_claim(clean_handle) {
        return Some((to_hex(&claim.owner_pubkey), claim.handle));
    }
    if let Ok(Some(prof)) = vault.get_user_profile_by_handle(clean_handle) {
        return Some((to_hex(&prof.pubkey), prof.handle));
    }
    if let Ok(friends) = vault.get_all_friends() {
        if let Some(f) = friends.into_iter().find(|f| {
            f.handle
                .trim()
                .trim_start_matches('@')
                .eq_ignore_ascii_case(clean_handle)
        }) {
            if f.pubkey.len() == 64 && f.pubkey.chars().all(|c| c.is_ascii_hexdigit()) {
                return Some((f.pubkey, f.handle));
            }
        }
    }
    if let Some((pk, h)) = vault.find_author_pubkey_by_handle(clean_handle) {
        return Some((to_hex(&pk), h));
    }
    None
}

#[derive(Debug, Clone, Serialize)]
pub struct UnifiedInboxItem {
    pub id: String,
    pub category: String,     // "mail" | "mentions" | "apps" | "system"
    pub source_app: String,   // "Mail / DM" | "Swarm Spaces" | "Tortuga" | "PirateTube" | ...
    pub icon: String,
    pub from_handle: String,
    pub from_address: String,
    pub from_pubkey: String,
    pub to_address: String,
    pub subject: String,
    pub body: String,
    pub attachment: Option<MessageAttachment>,
    pub url: String,
    pub timestamp_ms: u64,
    pub is_read: bool,
    pub is_sent: bool,
    pub can_reply: bool,
}

fn collect_unified_inbox(guard: &NodeState) -> Vec<UnifiedInboxItem> {
    let mut items: Vec<UnifiedInboxItem> = Vec::new();
    let my_pk_hex = guard.node_id.clone();
    let root_pk = guard.effective_root_pubkey();
    let my_handle = guard.handle.trim().trim_start_matches('@').to_string();
    let my_handle_lower = my_handle.to_lowercase();
    let my_addr = format_pirate_address(&my_handle);
    let read_ids = load_read_ids(&guard.vault);
    let now_secs = crate::devices::now_unix_secs();

    // 1. ALL Encrypted Direct Messages & <handle>@pirate.radio Mail (friends AND non-friends!)
    if let Ok(dms) = guard.vault.get_all_direct_messages_for_user(&my_pk_hex, 250) {
        for dm in dms {
            let is_sent = dm.from_pubkey == my_pk_hex;
            if !is_sent {
                if let Some(pk_bytes) = pirate_block::parse_hex_32(&dm.from_pubkey) {
                    if is_author_blocked_in_vault(&guard.vault, &pk_bytes, &dm.from_handle) {
                        continue;
                    }
                }
            }
            let (subj_opt, body) = decode_mail_payload(&dm.content);
            let is_structured_mail = subj_opt.is_some();
            let subject = subj_opt.unwrap_or_else(|| {
                if is_sent {
                    format!("Direct Message to @{}", dm.to_handle.trim_start_matches('@'))
                } else {
                    format!("Direct Message from @{}", dm.from_handle.trim_start_matches('@'))
                }
            });
            let ts_ms = if dm.timestamp < 10_000_000_000 {
                dm.timestamp.saturating_mul(1000)
            } else {
                dm.timestamp
            };
            items.push(UnifiedInboxItem {
                id: format!("dm:{}", dm.id),
                category: "mail".to_string(),
                source_app: if is_structured_mail {
                    "Pirate Mail".to_string()
                } else {
                    "Swarm DM".to_string()
                },
                icon: if is_structured_mail { "📧" } else { "✉️" }.to_string(),
                from_handle: dm.from_handle.trim_start_matches('@').to_string(),
                from_address: format_pirate_address(&dm.from_handle),
                from_pubkey: dm.from_pubkey.clone(),
                to_address: format_pirate_address(&dm.to_handle),
                subject,
                body,
                attachment: dm.attachment,
                url: "/#dm".to_string(),
                timestamp_ms: ts_ms,
                is_read: is_sent || dm.is_read,
                is_sent,
                can_reply: !is_sent,
            });
        }
    }

    // 2. Incoming multi-device pairing requests (root node only)
    if !guard.is_linked_device() {
        for req in crate::devices::list_incoming_pair_requests(
            &guard.vault,
            &root_pk,
            &guard.handle,
            now_secs,
        ) {
            let item_id = format!("pair:{}", req.device_pubkey);
            items.push(UnifiedInboxItem {
                id: item_id.clone(),
                category: "system".to_string(),
                source_app: "Linked Devices".to_string(),
                icon: "📱".to_string(),
                from_handle: req.device_name.clone(),
                from_address: "system@pirate.radio".to_string(),
                from_pubkey: req.device_pubkey,
                to_address: my_addr.clone(),
                subject: format!("Device Pairing Request: {}", req.device_name),
                body: format!(
                    "Verify SAS code {} in Linked Devices to approve this device.",
                    req.sas_code
                ),
                attachment: None,
                url: "/#devices".to_string(),
                timestamp_ms: req.created_at.saturating_mul(1000),
                is_read: read_ids.contains(&item_id),
                is_sent: false,
                can_reply: false,
            });
        }
    }

    // 3. Swarm Spaces @handle / handle@pirate.radio mentions
    if !my_handle_lower.is_empty() {
        let mention_at = format!("@{}", my_handle_lower);
        let mention_addr = format!("{}@pirate.radio", my_handle_lower);
        if let Ok(msgs) = guard.vault.get_recent_messages(200) {
            for m in msgs {
                let author_pk_hex = to_hex(&m.author_pubkey);
                if author_pk_hex == my_pk_hex {
                    continue;
                }
                if is_author_blocked_in_vault(&guard.vault, &m.author_pubkey, &m.author_handle) {
                    continue;
                }
                let lower_body = m.content.to_lowercase();
                if lower_body.contains(&mention_at) || lower_body.contains(&mention_addr) {
                    let item_id = format!("space_msg:{}", to_hex(&m.id));
                    items.push(UnifiedInboxItem {
                        id: item_id.clone(),
                        category: "mentions".to_string(),
                        source_app: "Swarm Spaces".to_string(),
                        icon: "💬".to_string(),
                        from_handle: m.author_handle.trim_start_matches('@').to_string(),
                        from_address: format_pirate_address(&m.author_handle),
                        from_pubkey: author_pk_hex,
                        to_address: my_addr.clone(),
                        subject: format!("Mentioned you in #{}", m.channel),
                        body: m.content.chars().take(400).collect(),
                        attachment: m.attachment,
                        url: "/".to_string(),
                        timestamp_ms: m.timestamp.saturating_mul(1000),
                        is_read: read_ids.contains(&item_id),
                        is_sent: false,
                        can_reply: !m.is_anonymous,
                    });
                }
            }
        }

        // 4. Tortuga microblog @mentions
        if let Ok(posts) = guard.vault.get_tortuga_firehose(120, None) {
            for p in posts {
                let author_pk_hex = to_hex(&p.author_pubkey);
                if author_pk_hex == my_pk_hex {
                    continue;
                }
                if is_author_blocked_in_vault(&guard.vault, &p.author_pubkey, &p.author_handle) {
                    continue;
                }
                let lower_body = p.content.to_lowercase();
                if lower_body.contains(&mention_at) || lower_body.contains(&mention_addr) {
                    let item_id = format!("tortuga:{}", to_hex(&p.id));
                    items.push(UnifiedInboxItem {
                        id: item_id.clone(),
                        category: "mentions".to_string(),
                        source_app: "Tortuga".to_string(),
                        icon: "🦜".to_string(),
                        from_handle: p.author_handle.trim_start_matches('@').to_string(),
                        from_address: format_pirate_address(&p.author_handle),
                        from_pubkey: author_pk_hex,
                        to_address: my_addr.clone(),
                        subject: format!("@{} mentioned you on Tortuga", p.author_handle.trim_start_matches('@')),
                        body: p.content.chars().take(400).collect(),
                        attachment: None,
                        url: "/#tortuga".to_string(),
                        timestamp_ms: p.created_at.saturating_mul(1000),
                        is_read: read_ids.contains(&item_id),
                        is_sent: false,
                        can_reply: true,
                    });
                }
            }
        }
    }

    // 5. PirateTube comments on your videos
    let my_video_titles: HashMap<String, String> = guard
        .vault
        .get_app_records("tube", "video", 120)
        .unwrap_or_default()
        .into_iter()
        .filter(|r| to_hex(&r.author_pubkey) == my_pk_hex)
        .map(|r| {
            let title = serde_json::from_str::<serde_json::Value>(&r.payload_json)
                .ok()
                .and_then(|v| v.get("title").and_then(|s| s.as_str()).map(String::from))
                .unwrap_or_else(|| "your video".to_string());
            (to_hex(&r.id), title)
        })
        .collect();
    if !my_video_titles.is_empty() {
        for c in guard
            .vault
            .get_app_records("tube", "comment", 120)
            .unwrap_or_default()
        {
            let author_pk_hex = to_hex(&c.author_pubkey);
            if author_pk_hex == my_pk_hex {
                continue;
            }
            if is_author_blocked_in_vault(&guard.vault, &c.author_pubkey, &c.author_handle) {
                continue;
            }
            if let Some(vid_title) = my_video_titles.get(&c.record_key) {
                let text = serde_json::from_str::<serde_json::Value>(&c.payload_json)
                    .ok()
                    .and_then(|v| {
                        v.get("body")
                            .or_else(|| v.get("text"))
                            .and_then(|s| s.as_str())
                            .map(String::from)
                    })
                    .unwrap_or_default();
                let item_id = format!("tube_c:{}", to_hex(&c.id));
                items.push(UnifiedInboxItem {
                    id: item_id.clone(),
                    category: "apps".to_string(),
                    source_app: "PirateTube".to_string(),
                    icon: "📺".to_string(),
                    from_handle: c.author_handle.trim_start_matches('@').to_string(),
                    from_address: format_pirate_address(&c.author_handle),
                    from_pubkey: author_pk_hex,
                    to_address: my_addr.clone(),
                    subject: format!("Comment on \"{}\"", vid_title),
                    body: text.chars().take(320).collect(),
                    attachment: None,
                    url: "/apps/tube".to_string(),
                    timestamp_ms: c.created_at.saturating_mul(1000),
                    is_read: read_ids.contains(&item_id),
                    is_sent: false,
                    can_reply: true,
                });
            }
        }
    }

    // 6. SoundWave comments on your tracks
    let my_tracks: HashMap<String, String> = guard
        .vault
        .get_app_records("sound", "track", 120)
        .unwrap_or_default()
        .into_iter()
        .filter(|r| to_hex(&r.author_pubkey) == my_pk_hex)
        .map(|r| {
            let title = serde_json::from_str::<serde_json::Value>(&r.payload_json)
                .ok()
                .and_then(|v| v.get("title").and_then(|s| s.as_str()).map(String::from))
                .unwrap_or_else(|| "your track".to_string());
            (to_hex(&r.id), title)
        })
        .collect();
    if !my_tracks.is_empty() {
        for c in guard
            .vault
            .get_app_records("sound", "comment", 120)
            .unwrap_or_default()
        {
            let author_pk_hex = to_hex(&c.author_pubkey);
            if author_pk_hex == my_pk_hex {
                continue;
            }
            if is_author_blocked_in_vault(&guard.vault, &c.author_pubkey, &c.author_handle) {
                continue;
            }
            if let Some(track_title) = my_tracks.get(&c.record_key) {
                let text = serde_json::from_str::<serde_json::Value>(&c.payload_json)
                    .ok()
                    .and_then(|v| {
                        v.get("body")
                            .or_else(|| v.get("text"))
                            .and_then(|s| s.as_str())
                            .map(String::from)
                    })
                    .unwrap_or_default();
                let item_id = format!("sound_c:{}", to_hex(&c.id));
                items.push(UnifiedInboxItem {
                    id: item_id.clone(),
                    category: "apps".to_string(),
                    source_app: "SoundWave".to_string(),
                    icon: "🎵".to_string(),
                    from_handle: c.author_handle.trim_start_matches('@').to_string(),
                    from_address: format_pirate_address(&c.author_handle),
                    from_pubkey: author_pk_hex,
                    to_address: my_addr.clone(),
                    subject: format!("Comment on track \"{}\"", track_title),
                    body: text.chars().take(320).collect(),
                    attachment: None,
                    url: "/apps/sound".to_string(),
                    timestamp_ms: c.created_at.saturating_mul(1000),
                    is_read: read_ids.contains(&item_id),
                    is_sent: false,
                    can_reply: true,
                });
            }
        }
    }

    // 7. The Cove replies on your forum posts
    let my_cove_posts: HashMap<String, String> = guard
        .vault
        .get_app_records("cove", "post", 120)
        .unwrap_or_default()
        .into_iter()
        .filter(|r| to_hex(&r.author_pubkey) == my_pk_hex)
        .map(|r| {
            let title = serde_json::from_str::<serde_json::Value>(&r.payload_json)
                .ok()
                .and_then(|v| v.get("title").and_then(|s| s.as_str()).map(String::from))
                .unwrap_or_else(|| "your Cove thread".to_string());
            (to_hex(&r.id), title)
        })
        .collect();
    if !my_cove_posts.is_empty() {
        for c in guard
            .vault
            .get_app_records("cove", "comment", 120)
            .unwrap_or_default()
        {
            let author_pk_hex = to_hex(&c.author_pubkey);
            if author_pk_hex == my_pk_hex {
                continue;
            }
            if is_author_blocked_in_vault(&guard.vault, &c.author_pubkey, &c.author_handle) {
                continue;
            }
            if let Some(post_title) = my_cove_posts.get(&c.record_key) {
                let text = serde_json::from_str::<serde_json::Value>(&c.payload_json)
                    .ok()
                    .and_then(|v| {
                        v.get("body")
                            .or_else(|| v.get("text"))
                            .and_then(|s| s.as_str())
                            .map(String::from)
                    })
                    .unwrap_or_default();
                let item_id = format!("cove_c:{}", to_hex(&c.id));
                items.push(UnifiedInboxItem {
                    id: item_id.clone(),
                    category: "apps".to_string(),
                    source_app: "The Cove".to_string(),
                    icon: "🏴‍☠️".to_string(),
                    from_handle: c.author_handle.trim_start_matches('@').to_string(),
                    from_address: format_pirate_address(&c.author_handle),
                    from_pubkey: author_pk_hex,
                    to_address: my_addr.clone(),
                    subject: format!("Reply in \"{}\"", post_title),
                    body: text.chars().take(320).collect(),
                    attachment: None,
                    url: "/apps/cove".to_string(),
                    timestamp_ms: c.created_at.saturating_mul(1000),
                    is_read: read_ids.contains(&item_id),
                    is_sent: false,
                    can_reply: true,
                });
            }
        }
    }

    // 8. PirateForge issues on repositories you own
    let my_repos: HashSet<String> = guard
        .vault
        .get_app_records("forge", "repo", 120)
        .unwrap_or_default()
        .into_iter()
        .filter(|r| to_hex(&r.author_pubkey) == my_pk_hex)
        .map(|r| r.record_key)
        .collect();
    if !my_repos.is_empty() {
        for iss in guard
            .vault
            .get_app_records("forge", "issue", 120)
            .unwrap_or_default()
        {
            let author_pk_hex = to_hex(&iss.author_pubkey);
            if author_pk_hex == my_pk_hex || !my_repos.contains(&iss.record_key) {
                continue;
            }
            if is_author_blocked_in_vault(&guard.vault, &iss.author_pubkey, &iss.author_handle) {
                continue;
            }
            let val = serde_json::from_str::<serde_json::Value>(&iss.payload_json).ok();
            let title = val
                .as_ref()
                .and_then(|v| v.get("title").and_then(|s| s.as_str()))
                .unwrap_or("New issue");
            let body = val
                .as_ref()
                .and_then(|v| v.get("body").and_then(|s| s.as_str()))
                .unwrap_or("");
            let item_id = format!("forge_i:{}", to_hex(&iss.id));
            items.push(UnifiedInboxItem {
                id: item_id.clone(),
                category: "apps".to_string(),
                source_app: "PirateForge".to_string(),
                icon: "🐙".to_string(),
                from_handle: iss.author_handle.trim_start_matches('@').to_string(),
                from_address: format_pirate_address(&iss.author_handle),
                from_pubkey: author_pk_hex,
                to_address: my_addr.clone(),
                subject: format!("[{}] {}", iss.record_key, title),
                body: body.chars().take(320).collect(),
                attachment: None,
                url: "/apps/forge".to_string(),
                timestamp_ms: iss.created_at.saturating_mul(1000),
                is_read: read_ids.contains(&item_id),
                is_sent: false,
                can_reply: true,
            });
        }
    }

    // Sort newest first
    items.sort_by_key(|a| std::cmp::Reverse(a.timestamp_ms));
    items.truncate(300);
    items
}

pub async fn inbox_ui_handler(State(state): State<Arc<Mutex<NodeState>>>) -> impl IntoResponse {
    let (handle, node_id) = {
        let g = state.lock().unwrap();
        (g.handle.clone(), g.node_id.clone())
    };
    let rendered = INBOX_UI_HTML
        .replace("__PIRATE_HANDLE__", &crate::gateway::html_escape(&handle))
        .replace("__PIRATE_ADDRESS__", &crate::gateway::html_escape(&format_pirate_address(&handle)))
        .replace("__PIRATE_NODE_ID__", &crate::gateway::html_escape(&node_id));
    Html(rendered)
}

#[derive(Deserialize, Default)]
pub struct InboxListQuery {
    pub filter: Option<String>, // all | mail | mentions | apps | sent | unread
    pub q: Option<String>,
}

pub async fn api_inbox_list_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Query(query): Query<InboxListQuery>,
) -> impl IntoResponse {
    let (handle, address, all_items) = {
        let guard = state.lock().unwrap();
        if !guard.signed_in {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": "Sign in to access your Unified Inbox." })),
            )
                .into_response();
        }
        let items = collect_unified_inbox(&guard);
        (
            guard.handle.clone(),
            format_pirate_address(&guard.handle),
            items,
        )
    };

    let unread_total = all_items.iter().filter(|i| !i.is_read && !i.is_sent).count();
    let unread_mail = all_items
        .iter()
        .filter(|i| i.category == "mail" && !i.is_read && !i.is_sent)
        .count();
    let unread_mentions = all_items
        .iter()
        .filter(|i| i.category == "mentions" && !i.is_read)
        .count();
    let unread_apps = all_items
        .iter()
        .filter(|i| (i.category == "apps" || i.category == "system") && !i.is_read)
        .count();

    let filter = query.filter.as_deref().unwrap_or("all").to_lowercase();
    let q_lower = query.q.as_deref().unwrap_or("").trim().to_lowercase();

    let filtered: Vec<UnifiedInboxItem> = all_items
        .into_iter()
        .filter(|item| match filter.as_str() {
            "mail" => item.category == "mail" && !item.is_sent,
            "sent" => item.is_sent,
            "mentions" => item.category == "mentions",
            "apps" => item.category == "apps" || item.category == "system",
            "unread" => !item.is_read && !item.is_sent,
            _ => !item.is_sent,
        })
        .filter(|item| {
            if q_lower.is_empty() {
                true
            } else {
                item.subject.to_lowercase().contains(&q_lower)
                    || item.body.to_lowercase().contains(&q_lower)
                    || item.from_handle.to_lowercase().contains(&q_lower)
                    || item.from_address.to_lowercase().contains(&q_lower)
                    || item.to_address.to_lowercase().contains(&q_lower)
                    || item.source_app.to_lowercase().contains(&q_lower)
            }
        })
        .collect();

    Json(serde_json::json!({
        "handle": handle,
        "address": address,
        "unread_total": unread_total,
        "counts": {
            "unread_total": unread_total,
            "unread_mail": unread_mail,
            "unread_mentions": unread_mentions,
            "unread_apps": unread_apps,
        },
        "items": filtered,
    }))
    .into_response()
}

pub async fn api_inbox_summary_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
) -> impl IntoResponse {
    let guard = state.lock().unwrap();
    if !guard.signed_in {
        return Json(serde_json::json!({
            "signed_in": false,
            "handle": guard.handle,
            "address": format_pirate_address(&guard.handle),
            "unread_total": 0,
        }));
    }
    let items = collect_unified_inbox(&guard);
    let unread_total = items.iter().filter(|i| !i.is_read && !i.is_sent).count();
    Json(serde_json::json!({
        "signed_in": true,
        "handle": guard.handle,
        "address": format_pirate_address(&guard.handle),
        "unread_total": unread_total,
    }))
}

pub async fn api_inbox_contacts_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
) -> impl IntoResponse {
    let guard = state.lock().unwrap();
    let mut by_handle: HashMap<String, (String, String)> = HashMap::new();

    if let Ok(friends) = guard.vault.get_all_friends() {
        for f in friends {
            let clean = f.handle.trim().trim_start_matches('@').to_lowercase();
            if !clean.is_empty() && f.pubkey.len() == 64 {
                by_handle.insert(clean, (f.handle, f.pubkey));
            }
        }
    }
    if let Ok(claims) = guard.vault.get_all_pns_claims() {
        for c in claims {
            let clean = c.handle.trim().trim_start_matches('@').to_lowercase();
            if !clean.is_empty() {
                by_handle
                    .entry(clean)
                    .or_insert_with(|| (c.handle, to_hex(&c.owner_pubkey)));
            }
        }
    }
    if let Ok(profiles) = guard.vault.get_all_user_profiles() {
        for p in profiles {
            let clean = p.handle.trim().trim_start_matches('@').to_lowercase();
            if !clean.is_empty() {
                by_handle
                    .entry(clean)
                    .or_insert_with(|| (p.handle, to_hex(&p.pubkey)));
            }
        }
    }

    let mut contacts: Vec<serde_json::Value> = by_handle
        .into_values()
        .map(|(h, pk)| {
            serde_json::json!({
                "handle": h.trim_start_matches('@'),
                "address": format_pirate_address(&h),
                "pubkey": pk,
            })
        })
        .collect();
    contacts.sort_by(|a, b| a["handle"].as_str().cmp(&b["handle"].as_str()));
    Json(serde_json::json!({ "contacts": contacts }))
}

#[derive(Deserialize)]
pub struct InboxSendRequest {
    pub to: String, // e.g. "depressobbq@pirate.radio", "@depressobbq", or 64-hex pubkey
    #[serde(default)]
    pub subject: Option<String>,
    pub body: String,
    #[serde(default)]
    pub attachment: Option<MessageAttachment>,
}

pub async fn api_inbox_send_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(req): Json<InboxSendRequest>,
) -> impl IntoResponse {
    let body_trimmed = req.body.trim();
    if body_trimmed.is_empty() && req.attachment.is_none() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Message body or attachment is required." })),
        )
            .into_response();
    }

    let (clean_handle, direct_pk) = parse_pirate_address(&req.to);
    if clean_handle.is_empty() && direct_pk.is_none() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Enter a valid address like handle@pirate.radio." })),
        )
            .into_response();
    }

    let prep_result: Result<(DirectMessage, Vec<DirectMessageEnvelope>), String> = {
        let guard = state.lock().unwrap();
        if !guard.signed_in {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": "Sign in to send Pirate Mail." })),
            )
                .into_response();
        }

        let (resolved_pk, resolved_handle) = if let Some(pk) = direct_pk {
            let h = pirate_block::parse_hex_32(&pk)
                .and_then(|b| guard.vault.find_handle_by_pubkey(&b))
                .unwrap_or_else(|| pk[..12.min(pk.len())].to_string());
            (pk, h)
        } else {
            match resolve_recipient_pubkey(&guard.vault, &clean_handle) {
                Some((pk, h)) => (pk, h),
                None => {
                    return (
                        StatusCode::NOT_FOUND,
                        Json(serde_json::json!({
                            "error": format!(
                                "Could not resolve '{}@pirate.radio' to a known Ed25519 public key yet. Make sure you've synced with the mesh or enter their 64-char public key.",
                                clean_handle
                            )
                        })),
                    )
                        .into_response();
                }
            }
        };

        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let now_secs = now_ms / 1000;
        let id = format!("mail_{}_{}", now_ms, &guard.node_id[..8.min(guard.node_id.len())]);

        let from_addr = format_pirate_address(&guard.handle);
        let to_addr = format_pirate_address(&resolved_handle);
        let encoded_plain = encode_mail_payload(
            req.subject.as_deref(),
            body_trimmed,
            &from_addr,
            &to_addr,
        );

        // Encrypt for recipient's primary key + canonical root + any active linked devices
        let canonical_target_root =
            crate::devices::canonical_root_pubkey(&guard.vault, &resolved_pk, now_secs);
        let mut target_pubkeys = vec![resolved_pk.clone()];
        if !target_pubkeys.contains(&canonical_target_root) {
            target_pubkeys.push(canonical_target_root.clone());
        }
        let active_devices = crate::devices::list_active_device_pubkeys_for_root(
            &guard.vault,
            &canonical_target_root,
            now_secs,
        );
        for dpk in active_devices {
            if !target_pubkeys.contains(&dpk) {
                target_pubkeys.push(dpk);
            }
        }

        let mut envelopes = Vec::new();
        for (idx, to_pk) in target_pubkeys.into_iter().enumerate() {
            let ct = match pirate_block::crypto::encrypt_dm_content(
                &guard.identity.signing_key,
                &to_pk,
                &encoded_plain,
            ) {
                Ok(c) => c,
                Err(_) => continue,
            };
            let env_id = if idx == 0 {
                id.clone()
            } else {
                format!("{}_dev{}", id, idx)
            };
            envelopes.push(DirectMessageEnvelope::new(
                env_id,
                guard.node_id.clone(),
                to_pk,
                guard.handle.clone(),
                resolved_handle.clone(),
                ct,
                req.attachment.clone(),
                now_secs,
                7 * 86400,
                &guard.identity.signing_key,
            ));
        }

        if envelopes.is_empty() {
            Err("Could not encrypt mail: invalid recipient Ed25519 public key.".to_string())
        } else {
            let dm = DirectMessage {
                id,
                from_pubkey: guard.node_id.clone(),
                to_pubkey: resolved_pk,
                from_handle: guard.handle.clone(),
                to_handle: resolved_handle,
                content: encoded_plain,
                attachment: req.attachment.clone(),
                timestamp: now_ms,
                is_read: true,
            };
            let _ = guard.vault.store_direct_message(&dm);
            Ok((dm, envelopes))
        }
    };

    let (dm, envelopes) = match prep_result {
        Ok(v) => v,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": msg })),
            )
                .into_response();
        }
    };

    for envelope in envelopes {
        let deliver_evt = TransportEvent::DirectMessageDeliver {
            envelope: envelope.clone(),
        };
        broadcast_event(&state, &deliver_evt).await;
        deposit_offline_envelope_to_relays(&state, &envelope).await;
    }

    Json(serde_json::json!({
        "success": true,
        "id": format!("dm:{}", dm.id),
        "to_address": format_pirate_address(&dm.to_handle),
        "from_address": format_pirate_address(&dm.from_handle),
        "encrypted": true,
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct InboxReadRequest {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub all: bool,
}

pub async fn api_inbox_read_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(req): Json<InboxReadRequest>,
) -> impl IntoResponse {
    let guard = state.lock().unwrap();
    if !guard.signed_in {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "Sign in required." })),
        )
            .into_response();
    }

    let my_pk = guard.node_id.clone();
    if req.all {
        let _ = guard.vault.mark_all_direct_messages_read(&my_pk);
        let mut read_ids = load_read_ids(&guard.vault);
        for item in collect_unified_inbox(&guard) {
            if !item.id.starts_with("dm:") {
                read_ids.insert(item.id);
            }
        }
        save_read_ids(&guard.vault, &read_ids);
    } else if let Some(ref raw_id) = req.id {
        if let Some(dm_id) = raw_id.strip_prefix("dm:") {
            let _ = guard.vault.mark_direct_message_read_by_id(&my_pk, dm_id);
        } else if !raw_id.is_empty() {
            let mut read_ids = load_read_ids(&guard.vault);
            read_ids.insert(raw_id.clone());
            save_read_ids(&guard.vault, &read_ids);
        }
    }

    let remaining = collect_unified_inbox(&guard)
        .into_iter()
        .filter(|i| !i.is_read && !i.is_sent)
        .count();

    Json(serde_json::json!({
        "success": true,
        "unread_total": remaining,
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use pirate_block::AppRecord;
    use pirate_identity::SecureIdentity;
    use pirate_storage::{SqliteVault, VaultConfig};

    #[test]
    fn test_parse_and_format_pirate_addresses() {
        assert_eq!(
            parse_pirate_address("depressobbq@pirate.radio"),
            ("depressobbq".to_string(), None)
        );
        assert_eq!(
            parse_pirate_address("  @DepressoBBQ@PIRATE.RADIO  "),
            ("depressobbq".to_string(), None)
        );
        assert_eq!(
            parse_pirate_address("@alice"),
            ("alice".to_string(), None)
        );
        let hex64 = "a".repeat(64);
        assert_eq!(parse_pirate_address(&hex64), (String::new(), Some(hex64)));
        assert_eq!(
            format_pirate_address("@DepressoBBQ"),
            "depressobbq@pirate.radio"
        );
    }

    #[tokio::test]
    async fn test_unified_inbox_pseudo_email_cross_platform_aggregation_and_read() {
        let vault = SqliteVault::new(VaultConfig {
            max_capacity_bytes: 4 * 1024 * 1024,
            db_path: ":memory:".to_string(),
        })
        .unwrap();
        let bob_id = SecureIdentity::generate().unwrap();
        let bob_pk_hex = to_hex(&bob_id.signing_key.verifying_key().to_bytes());
        let alice_id = SecureIdentity::generate().unwrap();
        let alice_pk_bytes = alice_id.signing_key.verifying_key().to_bytes();
        let alice_pk_hex = to_hex(&alice_pk_bytes);

        let state = Arc::new(Mutex::new(NodeState::new(
            vault,
            bob_pk_hex.clone(),
            bob_id,
            "depressobbq".to_string(),
        )));

        // Register Alice's PNS claim so `alice@pirate.radio` resolves cleanly
        {
            let g = state.lock().unwrap();
            let claim = pirate_pns::HandleClaim::mine_genesis(
                "alice".to_string(),
                &alice_id.signing_key,
                [1u8; 32],
                4,
            );
            g.vault.store_pns_claim(&claim).unwrap();

            // 1. Incoming structured E2EE pseudo-email to depressobbq@pirate.radio (from non-friend!)
            let mail_body = encode_mail_payload(
                Some("Launch Plan v0.2.0"),
                "Ahoy captain! Ready to ship?",
                "alice@pirate.radio",
                "depressobbq@pirate.radio",
            );
            g.vault
                .store_direct_message(&DirectMessage {
                    id: "mail_in_1".to_string(),
                    from_pubkey: alice_pk_hex.clone(),
                    to_pubkey: bob_pk_hex.clone(),
                    from_handle: "alice".to_string(),
                    to_handle: "depressobbq".to_string(),
                    content: mail_body,
                    attachment: None,
                    timestamp: 1_790_000_000_000,
                    is_read: false,
                })
                .unwrap();

            // 2. PirateTube comment on Bob's video
            let vid = AppRecord::new(
                "tube",
                "video",
                "vid_k",
                "depressobbq",
                r#"{"title":"My P2P Demo"}"#,
                &g.identity.signing_key,
            );
            g.vault.store_app_record(&vid).unwrap();
            let vid_id_hex = to_hex(&vid.id);
            let comment = AppRecord::new(
                "tube",
                "comment",
                &vid_id_hex,
                "alice",
                r#"{"body":"Awesome stream!"}"#,
                &alice_id.signing_key,
            );
            g.vault.store_app_record(&comment).unwrap();
        }

        // Verify unified inbox aggregates BOTH mail and PirateTube comment
        let resp = api_inbox_list_handler(
            State(Arc::clone(&state)),
            Query(InboxListQuery::default()),
        )
        .await
        .into_response();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let val: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(val["address"], "depressobbq@pirate.radio");
        assert_eq!(val["unread_total"], 2);
        let items = val["items"].as_array().unwrap();
        assert_eq!(items.len(), 2);
        assert!(items.iter().any(|i| i["subject"] == "Launch Plan v0.2.0"
            && i["from_address"] == "alice@pirate.radio"));
        assert!(items.iter().any(|i| i["source_app"] == "PirateTube"
            && i["body"] == "Awesome stream!"));

        // Compose reply to alice@pirate.radio (verifies resolution + E2EE encryption + Sent box)
        let send_resp = api_inbox_send_handler(
            State(Arc::clone(&state)),
            Json(InboxSendRequest {
                to: "alice@pirate.radio".to_string(),
                subject: Some("Re: Launch Plan v0.2.0".to_string()),
                body: "Aye, shipping today!".to_string(),
                attachment: None,
            }),
        )
        .await
        .into_response();
        assert_eq!(send_resp.status(), StatusCode::OK);
        let sb = axum::body::to_bytes(send_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let sv: serde_json::Value = serde_json::from_slice(&sb).unwrap();
        assert_eq!(sv["success"], true);
        assert_eq!(sv["to_address"], "alice@pirate.radio");
        assert_eq!(sv["encrypted"], true);

        // Mark all read -> unread_total drops to 0!
        let read_resp = api_inbox_read_handler(
            State(Arc::clone(&state)),
            Json(InboxReadRequest { id: None, all: true }),
        )
        .await
        .into_response();
        assert_eq!(read_resp.status(), StatusCode::OK);
        let rb = axum::body::to_bytes(read_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let rv: serde_json::Value = serde_json::from_slice(&rb).unwrap();
        assert_eq!(rv["unread_total"], 0);
    }
}
