//! Sovereign Curation — Local Content Filters, Collaborative Peer Tagging &
//! Resettable Feed Algorithm (`src/apps/curation.rs`)
//!
//! Pirate Radio never deletes or centrally censors content on the swarm. Instead,
//! every node owner has total local sovereignty over what reaches their screen:
//!   - Collaborative peer tagging (`nsfw`, `gore`, `spam`, `spoiler`, or any topic)
//!     replicated via signed `AppRecord`s (1 peer = 1 vote per item+tag).
//!   - Local-only content filters & muted creators/keywords stored privately in
//!     SQLite `local_settings` (never gossiped to peers).
//!   - Default front-page safety: `nsfw`-tagged content stays off discovery/front
//!     pages unless you explicitly subscribe to that creator or opt in locally.
//!   - Transparent, local-only feed ranking algorithm with user-tunable sliders
//!     and a one-click **Reset Algorithm Weights** button.

use crate::gateway::html_escape;
use crate::net::broadcast_event;
use crate::node_state::NodeState;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{Html, IntoResponse, Json, Response},
    routing::{get, post},
    Router,
};
use pirate_block::{to_hex, AppRecord};
use pirate_storage::SqliteVault;
use pirate_transport::TransportEvent;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

const CURATION_HTML: &str = include_str!("ui/curation.html");
const APP_ID: &str = "curation";
const PREFS_KEY: &str = "sovereign_curation_prefs_v1";

pub fn router() -> Router<Arc<Mutex<NodeState>>> {
    Router::new()
        .route("/apps/curation", get(curation_ui_handler))
        .route("/api/curation/prefs", get(api_curation_get_prefs_handler))
        .route("/api/curation/prefs", post(api_curation_update_prefs_handler))
        .route("/api/curation/mute", post(api_curation_mute_handler))
        .route("/api/curation/block", post(api_curation_mute_handler))
        .route("/api/curation/tag", post(api_curation_tag_handler))
        .route("/api/curation/tags/:target_id", get(api_curation_item_tags_handler))
        .route("/api/curation/algo/reset", post(api_curation_reset_algo_handler))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlgoSliders {
    #[serde(default = "default_one")]
    pub freshness: f64,
    #[serde(default = "default_one")]
    pub engagement: f64,
    #[serde(default = "default_one")]
    pub interest: f64,
    #[serde(default = "default_sub_boost")]
    pub subscription_boost: f64,
}

fn default_one() -> f64 {
    1.0
}
fn default_sub_boost() -> f64 {
    2.5
}
fn default_true() -> bool {
    true
}
fn default_threshold() -> usize {
    1
}
fn default_hide_tags() -> Vec<String> {
    vec!["nsfw".to_string(), "gore".to_string(), "spam".to_string()]
}

impl Default for AlgoSliders {
    fn default() -> Self {
        Self {
            freshness: 1.0,
            engagement: 1.0,
            interest: 1.0,
            subscription_boost: 2.5,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CurationPrefs {
    #[serde(default = "default_hide_tags")]
    pub hide_tags: Vec<String>,
    #[serde(default = "default_true")]
    pub allow_nsfw_from_subscribed: bool,
    #[serde(default = "default_threshold")]
    pub tag_threshold: usize,
    #[serde(default)]
    pub muted_pubkeys: HashMap<String, String>,
    #[serde(default)]
    pub blocked_handles: Vec<String>,
    #[serde(default)]
    pub muted_keywords: Vec<String>,
    #[serde(default)]
    pub sliders: AlgoSliders,
    #[serde(default)]
    pub category_weights: HashMap<String, f64>,
    #[serde(default)]
    pub tag_weights: HashMap<String, f64>,
    #[serde(default)]
    pub creator_weights: HashMap<String, f64>,
    #[serde(default)]
    pub interaction_count: u64,
}

impl Default for CurationPrefs {
    fn default() -> Self {
        Self {
            hide_tags: default_hide_tags(),
            allow_nsfw_from_subscribed: true,
            tag_threshold: 1,
            muted_pubkeys: HashMap::new(),
            blocked_handles: Vec::new(),
            muted_keywords: Vec::new(),
            sliders: AlgoSliders::default(),
            category_weights: HashMap::new(),
            tag_weights: HashMap::new(),
            creator_weights: HashMap::new(),
            interaction_count: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerTagPayload {
    pub tag: String,
    #[serde(default = "default_true")]
    pub active: bool,
}

#[derive(Debug, Deserialize)]
pub struct UpdatePrefsRequest {
    pub hide_tags: Option<Vec<String>>,
    pub allow_nsfw_from_subscribed: Option<bool>,
    pub tag_threshold: Option<usize>,
    pub muted_keywords: Option<Vec<String>>,
    pub sliders: Option<AlgoSliders>,
}

#[derive(Debug, Deserialize)]
pub struct MutePeerRequest {
    #[serde(default)]
    pub pubkey: String,
    #[serde(default)]
    pub handle: String,
    #[serde(alias = "blocked", default = "default_true")]
    pub muted: bool,
    #[serde(default)]
    pub purge_local: Option<bool>,
}

pub fn normalize_handle(raw: &str) -> String {
    raw.trim().trim_start_matches('@').to_lowercase()
}

/// Returns `true` if the given author (by Ed25519 pubkey hex OR `@handle`) is locally blocked.
pub fn is_user_blocked(prefs: &CurationPrefs, author_pubkey_hex: &str, author_handle: &str) -> bool {
    let pk = author_pubkey_hex.trim();
    if !pk.is_empty() && prefs.muted_pubkeys.contains_key(pk) {
        return true;
    }
    let h = normalize_handle(author_handle);
    if !h.is_empty() && prefs.blocked_handles.iter().any(|bh| bh == &h) {
        return true;
    }
    false
}

/// Fast vault-backed check used at network ingest (`src/net.rs`) so content from blocked
/// peers is rejected before ever being written to SQLite or re-gossiped.
pub fn is_author_blocked_in_vault(
    vault: &SqliteVault,
    author_pubkey: &[u8; 32],
    author_handle: &str,
) -> bool {
    let prefs = load_prefs(vault);
    if prefs.muted_pubkeys.is_empty() && prefs.blocked_handles.is_empty() {
        return false;
    }
    let pk_hex = to_hex(author_pubkey);
    if is_user_blocked(&prefs, &pk_hex, author_handle) {
        return true;
    }
    // If this pubkey is a delegated linked device, also honor blocks on its root identity
    let now = crate::devices::now_unix_secs();
    let canonical_root = crate::devices::canonical_root_pubkey(vault, &pk_hex, now);
    if canonical_root != pk_hex && is_user_blocked(&prefs, &canonical_root, author_handle) {
        return true;
    }
    false
}

#[derive(Debug, Deserialize)]
pub struct TagItemRequest {
    pub target_id: String,
    pub tag: String,
    pub active: Option<bool>,
}

pub fn normalize_tag(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('#')
        .to_lowercase()
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == '-' || *c == '_')
        .take(32)
        .collect()
}

pub fn load_prefs(vault: &SqliteVault) -> CurationPrefs {
    vault
        .get_local_setting(PREFS_KEY)
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str::<CurationPrefs>(&s).ok())
        .unwrap_or_default()
}

pub fn save_prefs(vault: &SqliteVault, prefs: &CurationPrefs) {
    if let Ok(json) = serde_json::to_string(prefs) {
        let _ = vault.set_local_setting(PREFS_KEY, &json);
    }
}

pub fn reset_algo_weights(vault: &SqliteVault) -> CurationPrefs {
    let mut prefs = load_prefs(vault);
    prefs.category_weights.clear();
    prefs.tag_weights.clear();
    prefs.creator_weights.clear();
    prefs.interaction_count = 0;
    prefs.sliders = AlgoSliders::default();
    save_prefs(vault, &prefs);
    prefs
}

/// Records a local-only positive/negative interaction into the node's private algorithm weights.
pub fn record_local_affinity(
    vault: &SqliteVault,
    category: Option<&str>,
    tags: &[String],
    creator_pubkey: Option<&str>,
    delta: f64,
) {
    let mut prefs = load_prefs(vault);
    if let Some(cat) = category.map(|c| c.trim().to_lowercase()).filter(|c| !c.is_empty()) {
        let entry = prefs.category_weights.entry(cat).or_insert(0.0);
        *entry = (*entry + delta).clamp(-10.0, 20.0);
    }
    for raw_tag in tags {
        let t = normalize_tag(raw_tag);
        if !t.is_empty() && !matches!(t.as_str(), "nsfw" | "gore" | "spam" | "spoiler") {
            let entry = prefs.tag_weights.entry(t).or_insert(0.0);
            *entry = (*entry + delta * 0.6).clamp(-10.0, 20.0);
        }
    }
    if let Some(pk) = creator_pubkey.map(str::trim).filter(|s| !s.is_empty()) {
        let entry = prefs.creator_weights.entry(pk.to_string()).or_insert(0.0);
        *entry = (*entry + delta * 0.8).clamp(-10.0, 20.0);
    }
    prefs.interaction_count = prefs.interaction_count.saturating_add(1);
    save_prefs(vault, &prefs);
}

/// Tallies collaborative peer tags across all items: `target_id -> (tag -> unique peer vote count)`.
/// Each peer's latest signed tag record for `(target_id, tag)` wins, supporting toggles.
pub fn tally_all_peer_tags(vault: &SqliteVault) -> HashMap<String, HashMap<String, usize>> {
    let recs = vault
        .get_app_records(APP_ID, "tag", 5000)
        .unwrap_or_default();
    tally_peer_tags_from_records(&recs)
}

pub fn tally_item_peer_tags(vault: &SqliteVault, target_id: &str) -> HashMap<String, usize> {
    let recs = vault
        .get_app_records_by_key(APP_ID, "tag", target_id, 1000)
        .unwrap_or_default();
    tally_peer_tags_from_records(&recs)
        .remove(target_id)
        .unwrap_or_default()
}

fn tally_peer_tags_from_records(recs: &[AppRecord]) -> HashMap<String, HashMap<String, usize>> {
    let mut seen: HashSet<([u8; 32], String, String)> = HashSet::new();
    let mut tallies: HashMap<String, HashMap<String, usize>> = HashMap::new();

    for rec in recs {
        let Ok(payload) = serde_json::from_str::<PeerTagPayload>(&rec.payload_json) else {
            continue;
        };
        let tag = normalize_tag(&payload.tag);
        if tag.is_empty() {
            continue;
        }
        let key = (rec.author_pubkey, rec.record_key.clone(), tag.clone());
        if !seen.insert(key) {
            continue;
        }
        if payload.active {
            *tallies
                .entry(rec.record_key.clone())
                .or_default()
                .entry(tag)
                .or_insert(0) += 1;
        }
    }
    tallies
}

/// Evaluates whether an item should be hidden locally based on the node owner's filters,
/// muted creators/keywords, uploader tags, collaborative peer tags, and subscription status.
///
/// Key rule: `nsfw`-tagged content stays off front pages UNLESS `allow_nsfw_from_subscribed`
/// is enabled AND the user is subscribed to that creator (or the user removed `"nsfw"` from `hide_tags`).
pub fn should_hide_item(
    prefs: &CurationPrefs,
    author_pubkey: &str,
    author_handle: &str,
    text_haystack: &str,
    uploader_tags: &[String],
    peer_tags: Option<&HashMap<String, usize>>,
    is_subscribed: bool,
) -> Option<String> {
    if is_user_blocked(prefs, author_pubkey, author_handle) {
        return Some("blocked_user".to_string());
    }

    if !prefs.muted_keywords.is_empty() {
        let lower = text_haystack.to_lowercase();
        for kw in &prefs.muted_keywords {
            let clean = kw.trim().to_lowercase();
            if !clean.is_empty() && lower.contains(&clean) {
                return Some(format!("muted_keyword:{}", clean));
            }
        }
    }

    let threshold = prefs.tag_threshold.max(1);
    let mut active_tags: HashSet<String> = uploader_tags
        .iter()
        .map(|t| normalize_tag(t))
        .filter(|t| !t.is_empty())
        .collect();
    if let Some(pt) = peer_tags {
        for (tag, &count) in pt {
            if count >= threshold {
                active_tags.insert(tag.clone());
            }
        }
    }

    for hidden in &prefs.hide_tags {
        let h = normalize_tag(hidden);
        if h.is_empty() || !active_tags.contains(&h) {
            continue;
        }
        if h == "nsfw" && prefs.allow_nsfw_from_subscribed && is_subscribed {
            continue;
        }
        return Some(format!("filtered_tag:{}", h));
    }

    None
}

/// Computes a transparent, explainable local ranking score for an item using the user's
/// private sliders and learned interaction weights.
#[allow(clippy::too_many_arguments)]
pub fn compute_algo_score(
    prefs: &CurationPrefs,
    category: &str,
    all_tags: &[String],
    creator_pubkey: &str,
    created_at: u64,
    engagement: f64,
    is_subscribed: bool,
    now: u64,
) -> (f64, String) {
    let age_hours = now.saturating_sub(created_at) as f64 / 3600.0;
    let freshness_pts = (1.0 / (1.0 + age_hours / 24.0)) * 5.0 * prefs.sliders.freshness.max(0.0);
    let engagement_pts =
        (1.0 + engagement.max(0.0)).ln() * 2.0 * prefs.sliders.engagement.max(0.0);

    let cat_w = prefs
        .category_weights
        .get(&category.trim().to_lowercase())
        .copied()
        .unwrap_or(0.0);
    let tag_w: f64 = all_tags
        .iter()
        .map(|t| prefs.tag_weights.get(&normalize_tag(t)).copied().unwrap_or(0.0))
        .sum::<f64>()
        .clamp(-10.0, 15.0);
    let creator_w = prefs
        .creator_weights
        .get(creator_pubkey)
        .copied()
        .unwrap_or(0.0);
    let interest_pts = (cat_w + tag_w + creator_w) * prefs.sliders.interest.max(0.0);
    let sub_pts = if is_subscribed {
        4.0 * prefs.sliders.subscription_boost.max(0.0)
    } else {
        0.0
    };

    let total = ((freshness_pts + engagement_pts + interest_pts + sub_pts) * 100.0).round() / 100.0;

    let reason = if is_subscribed {
        "Subscribed creator".to_string()
    } else if interest_pts >= 1.5 {
        format!("Matches your interest in {}", category)
    } else if engagement_pts >= 3.0 {
        "Popular on swarm".to_string()
    } else {
        "Fresh on swarm".to_string()
    };

    (total, reason)
}

/// Converts a peer tag tally map into a sorted JSON array `[{ tag, count }]`.
pub fn format_peer_tags_json(peer_tags: Option<&HashMap<String, usize>>) -> Vec<serde_json::Value> {
    let Some(map) = peer_tags else {
        return Vec::new();
    };
    let mut pairs: Vec<(&String, &usize)> = map.iter().collect();
    pairs.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
    pairs
        .into_iter()
        .map(|(tag, count)| serde_json::json!({ "tag": tag, "count": count }))
        .collect()
}

// ========================================================================= //
// HTTP HANDLERS                                                             //
// ========================================================================= //

pub async fn curation_ui_handler(State(state): State<Arc<Mutex<NodeState>>>) -> impl IntoResponse {
    let (handle, node_id) = {
        let guard = state.lock().unwrap();
        (guard.handle.clone(), guard.node_id.clone())
    };
    let html = CURATION_HTML
        .replace("__PIRATE_HANDLE__", &html_escape(&handle))
        .replace("__PIRATE_NODE_ID__", &html_escape(&node_id));
    Html(html)
}

pub async fn api_curation_get_prefs_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
) -> impl IntoResponse {
    let prefs = {
        let guard = state.lock().unwrap();
        load_prefs(&guard.vault)
    };
    Json(prefs)
}

pub async fn api_curation_update_prefs_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<UpdatePrefsRequest>,
) -> impl IntoResponse {
    let updated = {
        let guard = state.lock().unwrap();
        let mut prefs = load_prefs(&guard.vault);
        if let Some(tags) = body.hide_tags {
            let mut clean: Vec<String> = tags
                .into_iter()
                .map(|t| normalize_tag(&t))
                .filter(|t| !t.is_empty())
                .collect();
            clean.sort();
            clean.dedup();
            prefs.hide_tags = clean;
        }
        if let Some(allow) = body.allow_nsfw_from_subscribed {
            prefs.allow_nsfw_from_subscribed = allow;
        }
        if let Some(th) = body.tag_threshold {
            prefs.tag_threshold = th.clamp(1, 50);
        }
        if let Some(kws) = body.muted_keywords {
            let mut clean: Vec<String> = kws
                .into_iter()
                .map(|k| k.trim().to_lowercase())
                .filter(|k| !k.is_empty())
                .collect();
            clean.sort();
            clean.dedup();
            prefs.muted_keywords = clean;
        }
        if let Some(sl) = body.sliders {
            prefs.sliders = AlgoSliders {
                freshness: sl.freshness.clamp(0.0, 5.0),
                engagement: sl.engagement.clamp(0.0, 5.0),
                interest: sl.interest.clamp(0.0, 5.0),
                subscription_boost: sl.subscription_boost.clamp(0.0, 10.0),
            };
        }
        save_prefs(&guard.vault, &prefs);
        prefs
    };
    Json(serde_json::json!({ "success": true, "prefs": updated }))
}

pub async fn api_curation_mute_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<MutePeerRequest>,
) -> Response {
    let mut pk = body.pubkey.trim().to_lowercase();
    let clean_handle = normalize_handle(&body.handle);

    // If user typed a 64-char hex pubkey into the handle field, treat it as pubkey
    if pk.is_empty() && pirate_block::parse_hex_32(&clean_handle).is_some() {
        pk = clean_handle.clone();
    }

    if pk.is_empty() && clean_handle.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Provide a @handle or 64-character Ed25519 pubkey to block/unblock" })),
        )
            .into_response();
    }

    let (resolved_pk, purged_records, blocked_pubkeys_count, blocked_handles_count) = {
        let guard = state.lock().unwrap();
        let mut p = load_prefs(&guard.vault);

        // Attempt to resolve handle -> pubkey via PNS claims, synced user profiles, or message authors
        if pk.is_empty() && !clean_handle.is_empty() {
            if let Ok(Some(claim)) = guard.vault.resolve_pns_claim(&clean_handle) {
                pk = to_hex(&claim.owner_pubkey);
            } else if let Ok(Some(prof)) = guard.vault.get_user_profile_by_handle(&clean_handle) {
                pk = to_hex(&prof.pubkey);
            } else if let Some((author_pk, _)) =
                guard.vault.find_author_pubkey_by_handle(&clean_handle)
            {
                pk = to_hex(&author_pk);
            }
        }

        let mut purged = 0usize;
        if body.muted {
            if !pk.is_empty() {
                let label = if !clean_handle.is_empty() && clean_handle != pk {
                    clean_handle.clone()
                } else {
                    pk[..12.min(pk.len())].to_string()
                };
                p.muted_pubkeys.insert(pk.clone(), label);
            }
            if !clean_handle.is_empty() && pirate_block::parse_hex_32(&clean_handle).is_none()
                && !p.blocked_handles.iter().any(|h| h == &clean_handle)
            {
                p.blocked_handles.push(clean_handle.clone());
                p.blocked_handles.sort();
            }
            if body.purge_local.unwrap_or(true) {
                if let Some(pk_bytes) = pirate_block::parse_hex_32(&pk) {
                    purged = guard.vault.purge_author_content(&pk_bytes).unwrap_or(0);
                }
            }
        } else {
            if !pk.is_empty() {
                if let Some(stored_handle) = p.muted_pubkeys.remove(&pk) {
                    let sh = normalize_handle(&stored_handle);
                    p.blocked_handles.retain(|h| h != &sh);
                }
            }
            if !clean_handle.is_empty() {
                p.blocked_handles.retain(|h| h != &clean_handle);
                p.muted_pubkeys
                    .retain(|_, v| normalize_handle(v) != clean_handle);
            }
        }

        save_prefs(&guard.vault, &p);
        (pk, purged, p.muted_pubkeys.len(), p.blocked_handles.len())
    };

    Json(serde_json::json!({
        "success": true,
        "pubkey": resolved_pk,
        "handle": clean_handle,
        "muted": body.muted,
        "blocked": body.muted,
        "purged_records": purged_records,
        "muted_count": blocked_pubkeys_count,
        "blocked_handles_count": blocked_handles_count,
    }))
    .into_response()
}

pub async fn api_curation_tag_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<TagItemRequest>,
) -> Response {
    let target = body.target_id.trim().to_string();
    let tag = normalize_tag(&body.tag);
    if target.is_empty() || tag.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "target_id and non-empty tag are required" })),
        )
            .into_response();
    }

    let (rec, active_state, updated_tags) = {
        let mut guard = state.lock().unwrap();
        let my_pk = guard.identity.signing_key.verifying_key().to_bytes();

        // Toggle if `active` wasn't explicitly specified
        let next_active = match body.active {
            Some(v) => v,
            None => {
                let existing = guard
                    .vault
                    .get_app_records_by_key(APP_ID, "tag", &target, 500)
                    .unwrap_or_default();
                let mut currently_active = false;
                for r in &existing {
                    if r.author_pubkey == my_pk {
                        if let Ok(tp) = serde_json::from_str::<PeerTagPayload>(&r.payload_json) {
                            if normalize_tag(&tp.tag) == tag {
                                currently_active = tp.active;
                                break;
                            }
                        }
                    }
                }
                !currently_active
            }
        };

        let payload = PeerTagPayload {
            tag: tag.clone(),
            active: next_active,
        };
        let handle = guard.handle.clone();
        let r = AppRecord::new(
            APP_ID,
            "tag",
            &target,
            handle,
            serde_json::to_string(&payload).unwrap_or_default(),
            &guard.identity.signing_key,
        );
        let _ = guard.vault.store_app_record(&r);
        guard.tick_clock();

        let counts = tally_item_peer_tags(&guard.vault, &target);
        (r, next_active, counts)
    };

    broadcast_event(&state, &TransportEvent::AppRecordAnnounce { record: rec.clone() }).await;

    Json(serde_json::json!({
        "success": true,
        "id": to_hex(&rec.id),
        "target_id": target,
        "tag": tag,
        "active": active_state,
        "peer_tags": format_peer_tags_json(Some(&updated_tags)),
    }))
    .into_response()
}

pub async fn api_curation_item_tags_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Path(target_id): Path<String>,
) -> impl IntoResponse {
    let counts = {
        let guard = state.lock().unwrap();
        tally_item_peer_tags(&guard.vault, target_id.trim())
    };
    Json(serde_json::json!({
        "target_id": target_id,
        "peer_tags": format_peer_tags_json(Some(&counts)),
    }))
}

pub async fn api_curation_reset_algo_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
) -> impl IntoResponse {
    let prefs = {
        let guard = state.lock().unwrap();
        reset_algo_weights(&guard.vault)
    };
    Json(serde_json::json!({
        "success": true,
        "message": "Algorithm weights and sliders reset to neutral defaults.",
        "prefs": prefs,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pirate_identity::SecureIdentity;
    use pirate_storage::VaultConfig;

    #[tokio::test]
    async fn test_curation_nsfw_frontpage_rule_peer_tags_and_algo_reset() {
        let vault = SqliteVault::new(VaultConfig {
            max_capacity_bytes: 2 * 1024 * 1024,
            db_path: ":memory:".to_string(),
        })
        .unwrap();
        let id = SecureIdentity::generate().unwrap();
        let node_id = to_hex(&id.signing_key.verifying_key().to_bytes());
        let state = Arc::new(Mutex::new(NodeState::new(
            vault,
            node_id,
            id,
            "curator".to_string(),
        )));

        // 1. Peer collaboratively tags video_1 as "nsfw"
        let tag_res = api_curation_tag_handler(
            State(Arc::clone(&state)),
            Json(TagItemRequest {
                target_id: "video_1".to_string(),
                tag: "NSFW".to_string(),
                active: Some(true),
            }),
        )
        .await;
        assert_eq!(tag_res.status(), StatusCode::OK);

        // 2. Default prefs hide NSFW from front page for non-subscribed creators,
        //    but ALLOW it if the user IS subscribed to that creator!
        {
            let guard = state.lock().unwrap();
            let prefs = load_prefs(&guard.vault);
            let ptags = tally_item_peer_tags(&guard.vault, "video_1");
            assert_eq!(ptags.get("nsfw").copied(), Some(1));

            let hidden_unsub = should_hide_item(
                &prefs,
                "creator_pk",
                "creator_handle",
                "Late night clip",
                &[],
                Some(&ptags),
                false,
            );
            assert_eq!(hidden_unsub.as_deref(), Some("filtered_tag:nsfw"));

            let hidden_sub = should_hide_item(
                &prefs,
                "creator_pk",
                "creator_handle",
                "Late night clip",
                &[],
                Some(&ptags),
                true,
            );
            assert!(
                hidden_sub.is_none(),
                "NSFW from a subscribed creator must be allowed when allow_nsfw_from_subscribed=true"
            );

            // 3. Record local affinity and verify one-click algorithm reset wipes weights
            record_local_affinity(
                &guard.vault,
                Some("Tech"),
                &["rust".to_string()],
                Some("creator_pk"),
                3.0,
            );
            let learned = load_prefs(&guard.vault);
            assert!(learned.category_weights.get("tech").copied().unwrap_or(0.0) > 0.0);
            assert_eq!(learned.interaction_count, 1);
        }

        let reset_res = api_curation_reset_algo_handler(State(Arc::clone(&state)))
            .await
            .into_response();
        assert_eq!(reset_res.status(), StatusCode::OK);
        {
            let guard = state.lock().unwrap();
            let after = load_prefs(&guard.vault);
            assert!(after.category_weights.is_empty());
            assert!(after.tag_weights.is_empty());
            assert!(after.creator_weights.is_empty());
            assert_eq!(after.interaction_count, 0);
        }
    }

    #[tokio::test]
    async fn test_preemptive_user_block_and_local_purge() {
        let vault = SqliteVault::new(VaultConfig {
            max_capacity_bytes: 2 * 1024 * 1024,
            db_path: ":memory:".to_string(),
        })
        .unwrap();
        let my_id = SecureIdentity::generate().unwrap();
        let my_nid = to_hex(&my_id.signing_key.verifying_key().to_bytes());
        let state = Arc::new(Mutex::new(NodeState::new(
            vault,
            my_nid,
            my_id,
            "local_user".to_string(),
        )));

        let troll_id = SecureIdentity::generate().unwrap();
        let troll_pk = troll_id.signing_key.verifying_key().to_bytes();
        let troll_pk_hex = to_hex(&troll_pk);

        // 1. Pre-emptively block @unknown_troll by handle before ever seeing their pubkey
        let pre_res = api_curation_mute_handler(
            State(Arc::clone(&state)),
            Json(MutePeerRequest {
                pubkey: String::new(),
                handle: "@Unknown_Troll".to_string(),
                muted: true,
                purge_local: Some(true),
            }),
        )
        .await;
        assert_eq!(pre_res.status(), StatusCode::OK);
        {
            let guard = state.lock().unwrap();
            assert!(is_author_blocked_in_vault(&guard.vault, &[9u8; 32], "unknown_troll"));
        }

        // 2. Store a cached record from troll_id, then block by pubkey with purge_local=true
        {
            let guard = state.lock().unwrap();
            let rec = AppRecord::new(
                "paste",
                "snippet",
                "public",
                "spammer_x",
                "{\"title\":\"spam\"}",
                &troll_id.signing_key,
            );
            guard.vault.store_app_record(&rec).unwrap();
            assert_eq!(guard.vault.get_recent_app_records(10).unwrap().len(), 1);
        }

        let blk_res = api_curation_mute_handler(
            State(Arc::clone(&state)),
            Json(MutePeerRequest {
                pubkey: troll_pk_hex.clone(),
                handle: "spammer_x".to_string(),
                muted: true,
                purge_local: Some(true),
            }),
        )
        .await;
        assert_eq!(blk_res.status(), StatusCode::OK);
        let blk_bytes = axum::body::to_bytes(blk_res.into_body(), usize::MAX).await.unwrap();
        let blk_json: serde_json::Value = serde_json::from_slice(&blk_bytes).unwrap();
        assert_eq!(blk_json["purged_records"], 1);
        {
            let guard = state.lock().unwrap();
            assert_eq!(guard.vault.get_recent_app_records(10).unwrap().len(), 0);
            assert!(is_author_blocked_in_vault(&guard.vault, &troll_pk, "spammer_x"));
        }

        // 3. Unblock restores acceptance
        let unblk = api_curation_mute_handler(
            State(Arc::clone(&state)),
            Json(MutePeerRequest {
                pubkey: troll_pk_hex,
                handle: "spammer_x".to_string(),
                muted: false,
                purge_local: None,
            }),
        )
        .await;
        assert_eq!(unblk.status(), StatusCode::OK);
        {
            let guard = state.lock().unwrap();
            assert!(!is_author_blocked_in_vault(&guard.vault, &troll_pk, "spammer_x"));
        }
    }
}
