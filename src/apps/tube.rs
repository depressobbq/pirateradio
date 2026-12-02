//! PirateTube — Compiled-in Peer-Hosted Video Platform
//!
//! Stores uploaded MP4/WebM/OGG video files and optional thumbnails as BLAKE3
//! content-addressed blocks served with HTTP Range seeking via `/blob/:cid`,
//! while video metadata, likes, views, and comments replicate via signed `AppRecord`s.

use crate::apps::curation;
use crate::gateway::{detect_mime, html_escape};
use crate::net::broadcast_event;
use crate::node_state::NodeState;
use axum::{
    extract::{Multipart, Path, Query, State},
    http::StatusCode,
    response::{Html, IntoResponse, Json, Response},
    routing::{get, post},
    Router,
};
use pirate_block::{to_hex, AppRecord, Block};
use pirate_storage::BlockStore;
use pirate_transport::TransportEvent;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

const TUBE_HTML: &str = include_str!("ui/tube.html");
const APP_ID: &str = "tube";

pub fn router() -> Router<Arc<Mutex<NodeState>>> {
    Router::new()
        .route("/apps/tube", get(tube_ui_handler))
        .route("/api/tube/videos", get(api_tube_videos_handler))
        .route("/api/tube/upload", post(api_tube_upload_handler))
        .route("/api/tube/video/:id", get(api_tube_video_detail_handler))
        .route("/api/tube/video/:id/comment", post(api_tube_comment_handler))
        .route("/api/tube/video/:id/like", post(api_tube_like_handler))
        .route("/api/tube/video/:id/view", post(api_tube_view_handler))
        .route("/api/tube/subscriptions", get(api_tube_subscriptions_handler))
        .route("/api/tube/subscribe", post(api_tube_subscribe_handler))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VideoPayload {
    pub title: String,
    pub description: String,
    pub category: String,
    pub tags: Vec<String>,
    pub video_cid: String,
    pub mime_type: String,
    pub size_bytes: usize,
    pub thumbnail_cid: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VideoCommentPayload {
    pub body: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubscriptionPayload {
    pub subscribed: bool,
    #[serde(default)]
    pub channel_handle: String,
}

#[derive(Debug, Deserialize, Default)]
pub struct VideosQuery {
    pub q: Option<String>,
    pub category: Option<String>,
    pub subscribed: Option<bool>,
    pub channel: Option<String>,
    pub sort: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SubscribeRequest {
    pub channel_pubkey: String,
    #[serde(default)]
    pub channel_handle: String,
}

#[derive(Debug, Deserialize)]
pub struct PostCommentRequest {
    pub body: String,
}

/// Computes active subscriptions from newest-first `subscribe` records.
/// Returns `(subscriber_counts_by_channel, my_subscribed_channels_with_meta)`.
fn compute_subscriptions(
    sub_recs: &[AppRecord],
    my_pk: &[u8; 32],
) -> (HashMap<String, usize>, HashMap<String, (String, u64)>) {
    let mut seen_pair: HashSet<([u8; 32], String)> = HashSet::new();
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut my_subs: HashMap<String, (String, u64)> = HashMap::new();

    for rec in sub_recs {
        let key = (rec.author_pubkey, rec.record_key.clone());
        if !seen_pair.insert(key) {
            continue;
        }
        let Ok(sp) = serde_json::from_str::<SubscriptionPayload>(&rec.payload_json) else {
            continue;
        };
        if sp.subscribed {
            *counts.entry(rec.record_key.clone()).or_insert(0) += 1;
            if &rec.author_pubkey == my_pk {
                my_subs.insert(rec.record_key.clone(), (sp.channel_handle, rec.created_at));
            }
        }
    }

    (counts, my_subs)
}

pub async fn tube_ui_handler(State(state): State<Arc<Mutex<NodeState>>>) -> impl IntoResponse {
    let (handle, node_id) = {
        let guard = state.lock().unwrap();
        (guard.handle.clone(), guard.node_id.clone())
    };
    let html = TUBE_HTML
        .replace("__PIRATE_HANDLE__", &html_escape(&handle))
        .replace("__PIRATE_NODE_ID__", &html_escape(&node_id));
    Html(html)
}

pub async fn api_tube_videos_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Query(query): Query<VideosQuery>,
) -> impl IntoResponse {
    let q_lower = query.q.unwrap_or_default().trim().to_lowercase();
    let cat_lower = query.category.unwrap_or_default().trim().to_lowercase();
    let only_subscribed = query.subscribed.unwrap_or(false);
    let channel_filter = query.channel.unwrap_or_default().trim().to_lowercase();
    let sort_mode = query
        .sort
        .unwrap_or_else(|| "for_you".to_string())
        .trim()
        .to_lowercase();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let guard = state.lock().unwrap();
    let my_pk = guard.identity.signing_key.verifying_key().to_bytes();
    let prefs = curation::load_prefs(&guard.vault);
    let all_peer_tags = curation::tally_all_peer_tags(&guard.vault);

    let video_recs = guard.vault.get_app_records(APP_ID, "video", 200).unwrap_or_default();
    let like_recs = guard.vault.get_app_records(APP_ID, "like", 2000).unwrap_or_default();
    let view_recs = guard.vault.get_app_records(APP_ID, "view", 5000).unwrap_or_default();
    let comment_recs = guard.vault.get_app_records(APP_ID, "comment", 2000).unwrap_or_default();
    let sub_recs = guard.vault.get_app_records(APP_ID, "subscribe", 3000).unwrap_or_default();
    let (sub_counts, my_subs) = compute_subscriptions(&sub_recs, &my_pk);

    let mut likes_map: HashMap<String, HashSet<[u8; 32]>> = HashMap::new();
    for l in &like_recs {
        likes_map
            .entry(l.record_key.clone())
            .or_default()
            .insert(l.author_pubkey);
    }
    let mut views_map: HashMap<String, usize> = HashMap::new();
    for v in &view_recs {
        *views_map.entry(v.record_key.clone()).or_insert(0) += 1;
    }
    let mut comments_map: HashMap<String, usize> = HashMap::new();
    for c in &comment_recs {
        *comments_map.entry(c.record_key.clone()).or_insert(0) += 1;
    }

    let mut filtered_count: usize = 0;
    let mut scored: Vec<(f64, u64, serde_json::Value)> = Vec::new();
    for rec in video_recs {
        let Ok(vp) = serde_json::from_str::<VideoPayload>(&rec.payload_json) else {
            continue;
        };
        let author_pk_hex = to_hex(&rec.author_pubkey);
        let is_sub = my_subs.contains_key(&author_pk_hex);
        if only_subscribed && !is_sub {
            continue;
        }
        if !channel_filter.is_empty() && author_pk_hex.to_lowercase() != channel_filter {
            continue;
        }
        let vid_id = to_hex(&rec.id);
        let ptags = all_peer_tags.get(&vid_id);
        let haystack = format!("{} {} {}", vp.title, vp.description, rec.author_handle);

        // Enforce local content filters (including front-page NSFW rule: hidden unless subscribed!)
        if curation::should_hide_item(
            &prefs,
            &author_pk_hex,
            &rec.author_handle,
            &haystack,
            &vp.tags,
            ptags,
            is_sub,
        )
        .is_some()
        {
            filtered_count += 1;
            continue;
        }

        if !cat_lower.is_empty() && cat_lower != "all" && vp.category.to_lowercase() != cat_lower {
            continue;
        }
        if !q_lower.is_empty()
            && !vp.title.to_lowercase().contains(&q_lower)
            && !vp.description.to_lowercase().contains(&q_lower)
            && !rec.author_handle.to_lowercase().contains(&q_lower)
            && !vp.tags.iter().any(|t| t.to_lowercase().contains(&q_lower))
            && !ptags
                .map(|m| m.keys().any(|k| k.contains(&q_lower)))
                .unwrap_or(false)
        {
            continue;
        }

        let likes_n = likes_map.get(&vid_id).map(|s| s.len()).unwrap_or(0);
        let views_n = views_map.get(&vid_id).copied().unwrap_or(0);
        let comments_n = comments_map.get(&vid_id).copied().unwrap_or(0);
        let engagement = (likes_n as f64) * 3.0 + (comments_n as f64) * 2.0 + (views_n as f64) * 0.5;

        let mut combined_tags = vp.tags.clone();
        if let Some(m) = ptags {
            combined_tags.extend(m.keys().cloned());
        }
        let (algo_score, algo_reason) = curation::compute_algo_score(
            &prefs,
            &vp.category,
            &combined_tags,
            &author_pk_hex,
            rec.created_at,
            engagement,
            is_sub,
            now,
        );

        scored.push((
            algo_score,
            rec.created_at,
            serde_json::json!({
                "id": vid_id,
                "title": vp.title,
                "description": vp.description,
                "category": vp.category,
                "tags": vp.tags,
                "peer_tags": curation::format_peer_tags_json(ptags),
                "video_cid": vp.video_cid,
                "video_url": format!("/blob/{}", vp.video_cid),
                "thumbnail_url": vp.thumbnail_cid.as_ref().map(|c| format!("/blob/{}", c)),
                "mime_type": vp.mime_type,
                "size_bytes": vp.size_bytes,
                "author_handle": rec.author_handle,
                "author_pubkey": author_pk_hex,
                "created_at": rec.created_at,
                "likes": likes_n,
                "views": views_n,
                "comments": comments_n,
                "subscriber_count": sub_counts.get(&author_pk_hex).copied().unwrap_or(0),
                "is_subscribed": is_sub,
                "algo_score": algo_score,
                "algo_reason": algo_reason,
            }),
        ));
    }

    if sort_mode == "latest" {
        scored.sort_by_key(|item| std::cmp::Reverse(item.1));
    } else {
        scored.sort_by(|a, b| {
            b.0.partial_cmp(&a.0)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.1.cmp(&a.1))
        });
    }

    let videos: Vec<serde_json::Value> = scored.into_iter().map(|(_, _, v)| v).collect();
    Json(serde_json::json!({
        "videos": videos,
        "filtered_count": filtered_count,
        "sort": sort_mode,
        "algo_interactions": prefs.interaction_count,
    }))
}

pub async fn api_tube_upload_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    mut multipart: Multipart,
) -> Response {
    let mut title = String::new();
    let mut description = String::new();
    let mut category = "General".to_string();
    let mut tags: Vec<String> = Vec::new();
    let mut video_bytes: Option<Vec<u8>> = None;
    let mut thumb_bytes: Option<Vec<u8>> = None;

    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or_default().to_string();
        match name.as_str() {
            "title" => {
                if let Ok(t) = field.text().await {
                    title = t.trim().to_string();
                }
            }
            "description" => {
                if let Ok(d) = field.text().await {
                    description = d.trim().to_string();
                }
            }
            "category" => {
                if let Ok(c) = field.text().await {
                    if !c.trim().is_empty() {
                        category = c.trim().to_string();
                    }
                }
            }
            "tags" => {
                if let Ok(t) = field.text().await {
                    tags = t
                        .split(',')
                        .map(|s| s.trim().to_lowercase())
                        .filter(|s| !s.is_empty())
                        .collect();
                }
            }
            "video" | "file" => {
                if let Ok(b) = field.bytes().await {
                    if !b.is_empty() {
                        video_bytes = Some(b.to_vec());
                    }
                }
            }
            "thumbnail" => {
                if let Ok(b) = field.bytes().await {
                    if !b.is_empty() {
                        thumb_bytes = Some(b.to_vec());
                    }
                }
            }
            _ => {}
        }
    }

    let Some(v_bytes) = video_bytes else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Video file is required" })),
        )
            .into_response();
    };
    let mime = detect_mime(&v_bytes);
    if !matches!(mime, "video/mp4" | "video/webm" | "audio/ogg") {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": format!("Unsupported video format '{}'. Upload MP4, WebM, or OGG video.", mime)
            })),
        )
            .into_response();
    }
    if title.is_empty() {
        title = "Untitled Broadcast".to_string();
    }

    let (video_rec, video_cid, thumb_block_opt) = {
        let mut guard = state.lock().unwrap();
        let v_size = v_bytes.len();
        let (v_block, _chunks) =
            match crate::net::store_chunked_asset_for_node(&mut guard, v_bytes, mime, true) {
                Ok(res) => res,
                Err(e) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({ "error": e.to_string() })),
                    )
                        .into_response()
                }
            };
        let v_cid = to_hex(&v_block.cid);

        let thumb_block = thumb_bytes.and_then(|tb| {
            if detect_mime(&tb).starts_with("image/") {
                Block::new(tb).ok().inspect(|b| {
                    let _ = guard.vault.store_block(b, true);
                })
            } else {
                None
            }
        });
        let thumb_cid = thumb_block.as_ref().map(|b| to_hex(&b.cid));

        let payload = VideoPayload {
            title,
            description,
            category,
            tags,
            video_cid: v_cid.clone(),
            mime_type: mime.to_string(),
            size_bytes: v_size,
            thumbnail_cid: thumb_cid,
        };
        let handle = guard.handle.clone();
        let rec = AppRecord::new(
            APP_ID,
            "video",
            &v_cid,
            handle,
            serde_json::to_string(&payload).unwrap_or_default(),
            &guard.identity.signing_key,
        );
        let _ = guard.vault.store_app_record(&rec);
        guard.tick_clock();
        (rec, v_cid, thumb_block)
    };

    // Push only small video thumbnails (<= 2 MiB); full videos stay 100% on-demand via `/blob/:cid`.
    if let Some(tb) = thumb_block_opt {
        if tb.data.len() <= crate::net::MAX_PUSH_BLOCK_BYTES {
            let cid_hex = to_hex(&tb.cid);
            let s_push = Arc::clone(&state);
            tokio::spawn(async move {
                broadcast_event(
                    &s_push,
                    &TransportEvent::BlockResponse {
                        request_id: format!("push:{}", cid_hex),
                        block: tb,
                    },
                )
                .await;
            });
        }
    }

    broadcast_event(&state, &TransportEvent::AppRecordAnnounce { record: video_rec.clone() }).await;

    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "success": true,
            "id": to_hex(&video_rec.id),
            "video_cid": video_cid,
            "video_url": format!("/blob/{}", video_cid),
        })),
    )
        .into_response()
}

pub async fn api_tube_video_detail_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Path(id_hex): Path<String>,
) -> Response {
    let Some(id_bytes) = pirate_block::parse_hex_32(id_hex.trim()) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Invalid video ID" })),
        )
            .into_response();
    };
    let guard = state.lock().unwrap();
    let Some(rec) = guard.vault.get_app_record_by_id(&id_bytes).ok().flatten() else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Video not found" })),
        )
            .into_response();
    };
    let Ok(vp) = serde_json::from_str::<VideoPayload>(&rec.payload_json) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "Corrupted video metadata" })),
        )
            .into_response();
    };
    let vid_id = to_hex(&rec.id);
    let my_pk = guard.identity.signing_key.verifying_key().to_bytes();
    let author_pk_hex = to_hex(&rec.author_pubkey);
    let prefs = curation::load_prefs(&guard.vault);
    let peer_tags = curation::tally_item_peer_tags(&guard.vault, &vid_id);
    let sub_recs = guard
        .vault
        .get_app_records_by_key(APP_ID, "subscribe", &author_pk_hex, 2000)
        .unwrap_or_default();
    let (sub_counts, my_subs) = compute_subscriptions(&sub_recs, &my_pk);
    let likes: HashSet<[u8; 32]> = guard
        .vault
        .get_app_records_by_key(APP_ID, "like", &vid_id, 2000)
        .unwrap_or_default()
        .into_iter()
        .map(|l| l.author_pubkey)
        .collect();
    let views = guard
        .vault
        .get_app_records_by_key(APP_ID, "view", &vid_id, 5000)
        .unwrap_or_default()
        .len();
    let comments: Vec<serde_json::Value> = guard
        .vault
        .get_app_records_by_key(APP_ID, "comment", &vid_id, 200)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|c| {
            let c_pk = to_hex(&c.author_pubkey);
            if curation::is_user_blocked(&prefs, &c_pk, &c.author_handle) {
                return None;
            }
            let cp: VideoCommentPayload = serde_json::from_str(&c.payload_json).ok()?;
            Some(serde_json::json!({
                "id": to_hex(&c.id),
                "author_handle": c.author_handle,
                "author_pubkey": c_pk,
                "body": cp.body,
                "created_at": c.created_at,
            }))
        })
        .collect();

    Json(serde_json::json!({
        "video": {
            "id": vid_id,
            "title": vp.title,
            "description": vp.description,
            "category": vp.category,
            "tags": vp.tags,
            "peer_tags": curation::format_peer_tags_json(Some(&peer_tags)),
            "video_cid": vp.video_cid,
            "video_url": format!("/blob/{}", vp.video_cid),
            "thumbnail_url": vp.thumbnail_cid.as_ref().map(|c| format!("/blob/{}", c)),
            "mime_type": vp.mime_type,
            "size_bytes": vp.size_bytes,
            "author_handle": rec.author_handle,
            "author_pubkey": author_pk_hex,
            "created_at": rec.created_at,
            "likes": likes.len(),
            "views": views,
            "subscriber_count": sub_counts.get(&author_pk_hex).copied().unwrap_or(0),
            "is_subscribed": my_subs.contains_key(&author_pk_hex),
            "is_muted": curation::is_user_blocked(&prefs, &author_pk_hex, &rec.author_handle),
        },
        "comments": comments,
    }))
    .into_response()
}

fn record_video_affinity(guard: &NodeState, video_id: &str, delta: f64) {
    if let Some(id_bytes) = pirate_block::parse_hex_32(video_id.trim()) {
        if let Ok(Some(rec)) = guard.vault.get_app_record_by_id(&id_bytes) {
            if let Ok(vp) = serde_json::from_str::<VideoPayload>(&rec.payload_json) {
                let creator_pk = to_hex(&rec.author_pubkey);
                curation::record_local_affinity(
                    &guard.vault,
                    Some(&vp.category),
                    &vp.tags,
                    Some(&creator_pk),
                    delta,
                );
            }
        }
    }
}

pub async fn api_tube_comment_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Path(video_id): Path<String>,
    Json(body): Json<PostCommentRequest>,
) -> Response {
    if body.body.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Comment cannot be empty" })),
        )
            .into_response();
    }
    let rec = {
        let mut guard = state.lock().unwrap();
        let handle = guard.handle.clone();
        let payload = VideoCommentPayload {
            body: body.body.trim().to_string(),
        };
        let r = AppRecord::new(
            APP_ID,
            "comment",
            &video_id,
            handle,
            serde_json::to_string(&payload).unwrap_or_default(),
            &guard.identity.signing_key,
        );
        let _ = guard.vault.store_app_record(&r);
        guard.tick_clock();
        record_video_affinity(&guard, &video_id, 1.5);
        r
    };
    broadcast_event(&state, &TransportEvent::AppRecordAnnounce { record: rec.clone() }).await;
    Json(serde_json::json!({ "success": true, "id": to_hex(&rec.id) })).into_response()
}

pub async fn api_tube_like_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Path(video_id): Path<String>,
) -> impl IntoResponse {
    let rec = {
        let mut guard = state.lock().unwrap();
        let handle = guard.handle.clone();
        let r = AppRecord::new(
            APP_ID,
            "like",
            &video_id,
            handle,
            "{}".to_string(),
            &guard.identity.signing_key,
        );
        let _ = guard.vault.store_app_record(&r);
        guard.tick_clock();
        record_video_affinity(&guard, &video_id, 2.0);
        r
    };
    broadcast_event(&state, &TransportEvent::AppRecordAnnounce { record: rec }).await;
    Json(serde_json::json!({ "success": true }))
}

pub async fn api_tube_view_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Path(video_id): Path<String>,
) -> impl IntoResponse {
    let rec = {
        let guard = state.lock().unwrap();
        let handle = guard.handle.clone();
        let r = AppRecord::new(
            APP_ID,
            "view",
            &video_id,
            handle,
            "{}".to_string(),
            &guard.identity.signing_key,
        );
        let _ = guard.vault.store_app_record(&r);
        record_video_affinity(&guard, &video_id, 0.8);
        r
    };
    broadcast_event(&state, &TransportEvent::AppRecordAnnounce { record: rec }).await;
    Json(serde_json::json!({ "success": true }))
}

pub async fn api_tube_subscriptions_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
) -> impl IntoResponse {
    let guard = state.lock().unwrap();
    let my_pk = guard.identity.signing_key.verifying_key().to_bytes();
    let sub_recs = guard
        .vault
        .get_app_records(APP_ID, "subscribe", 3000)
        .unwrap_or_default();
    let (sub_counts, my_subs) = compute_subscriptions(&sub_recs, &my_pk);

    let mut subs: Vec<serde_json::Value> = my_subs
        .into_iter()
        .map(|(pk, (handle, ts))| {
            serde_json::json!({
                "channel_pubkey": pk,
                "channel_handle": if handle.is_empty() { pk[..12.min(pk.len())].to_string() } else { handle },
                "subscriber_count": sub_counts.get(&pk).copied().unwrap_or(1),
                "subscribed_at": ts,
            })
        })
        .collect();
    subs.sort_by_key(|v| std::cmp::Reverse(v["subscribed_at"].as_u64().unwrap_or(0)));

    Json(serde_json::json!({
        "count": subs.len(),
        "subscriptions": subs,
    }))
}

pub async fn api_tube_subscribe_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<SubscribeRequest>,
) -> Response {
    let channel_pk = body.channel_pubkey.trim().to_string();
    if channel_pk.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "channel_pubkey is required" })),
        )
            .into_response();
    }

    let (rec, next_state, new_count) = {
        let mut guard = state.lock().unwrap();
        let my_pk = guard.identity.signing_key.verifying_key().to_bytes();
        let existing = guard
            .vault
            .get_app_records_by_key(APP_ID, "subscribe", &channel_pk, 2000)
            .unwrap_or_default();
        let (_, my_subs) = compute_subscriptions(&existing, &my_pk);
        let next_subscribed = !my_subs.contains_key(&channel_pk);
        let payload = SubscriptionPayload {
            subscribed: next_subscribed,
            channel_handle: body.channel_handle.trim().to_string(),
        };
        let handle = guard.handle.clone();
        let r = AppRecord::new(
            APP_ID,
            "subscribe",
            &channel_pk,
            handle,
            serde_json::to_string(&payload).unwrap_or_default(),
            &guard.identity.signing_key,
        );
        let _ = guard.vault.store_app_record(&r);
        guard.tick_clock();

        let updated = guard
            .vault
            .get_app_records_by_key(APP_ID, "subscribe", &channel_pk, 2000)
            .unwrap_or_default();
        let (counts, _) = compute_subscriptions(&updated, &my_pk);
        let cnt = counts.get(&channel_pk).copied().unwrap_or(0);
        (r, next_subscribed, cnt)
    };

    broadcast_event(&state, &TransportEvent::AppRecordAnnounce { record: rec }).await;

    Json(serde_json::json!({
        "success": true,
        "channel_pubkey": channel_pk,
        "subscribed": next_state,
        "subscriber_count": new_count,
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use pirate_identity::SecureIdentity;
    use pirate_storage::{SqliteVault, VaultConfig};

    #[tokio::test]
    async fn test_tube_video_detail_like_comment_and_view() {
        let vault = SqliteVault::new(VaultConfig {
            max_capacity_bytes: 4 * 1024 * 1024,
            db_path: ":memory:".to_string(),
        })
        .unwrap();
        let id = SecureIdentity::generate().unwrap();
        let node_id = to_hex(&id.signing_key.verifying_key().to_bytes());
        let state = Arc::new(Mutex::new(NodeState::new(
            vault,
            node_id,
            id,
            "creator".to_string(),
        )));

        let vid_id = {
            let mut guard = state.lock().unwrap();
            let block = Block::new(b"\x00\x00\x00 ftypisom_fake_mp4_payload".to_vec()).unwrap();
            let cid = to_hex(&block.cid);
            guard.vault.store_block(&block, true).unwrap();
            let payload = VideoPayload {
                title: "Sovereign Mesh Demo".to_string(),
                description: "Peer-hosted video".to_string(),
                category: "Tech".to_string(),
                tags: vec!["p2p".to_string()],
                video_cid: cid.clone(),
                mime_type: "video/mp4".to_string(),
                size_bytes: block.data.len(),
                thumbnail_cid: None,
            };
            let rec = AppRecord::new(
                APP_ID,
                "video",
                &cid,
                "creator",
                serde_json::to_string(&payload).unwrap(),
                &guard.identity.signing_key,
            );
            guard.vault.store_app_record(&rec).unwrap();
            to_hex(&rec.id)
        };

        let _ = api_tube_like_handler(State(Arc::clone(&state)), Path(vid_id.clone())).await;
        let _ = api_tube_view_handler(State(Arc::clone(&state)), Path(vid_id.clone())).await;
        let _ = api_tube_comment_handler(
            State(Arc::clone(&state)),
            Path(vid_id.clone()),
            Json(PostCommentRequest {
                body: "Plays smoothly!".to_string(),
            }),
        )
        .await;

        let det = api_tube_video_detail_handler(State(Arc::clone(&state)), Path(vid_id)).await;
        assert_eq!(det.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(det.into_body(), usize::MAX).await.unwrap();
        let val: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(val["video"]["likes"], 1);
        assert_eq!(val["video"]["views"], 1);
        assert_eq!(val["comments"][0]["body"], "Plays smoothly!");

        let creator_pk = val["video"]["author_pubkey"].as_str().unwrap().to_string();
        let sub_res = api_tube_subscribe_handler(
            State(Arc::clone(&state)),
            Json(SubscribeRequest {
                channel_pubkey: creator_pk.clone(),
                channel_handle: "creator".to_string(),
            }),
        )
        .await;
        assert_eq!(sub_res.status(), StatusCode::OK);
        let sb = axum::body::to_bytes(sub_res.into_body(), usize::MAX).await.unwrap();
        let sv: serde_json::Value = serde_json::from_slice(&sb).unwrap();
        assert_eq!(sv["subscribed"], true);
        assert_eq!(sv["subscriber_count"], 1);

        let subs_list = api_tube_subscriptions_handler(State(Arc::clone(&state)))
            .await
            .into_response();
        let slb = axum::body::to_bytes(subs_list.into_body(), usize::MAX).await.unwrap();
        let slv: serde_json::Value = serde_json::from_slice(&slb).unwrap();
        assert_eq!(slv["count"], 1);

        // Filtered videos by subscribed=true returns the video
        let sub_vids = api_tube_videos_handler(
            State(state),
            Query(VideosQuery {
                q: None,
                category: None,
                subscribed: Some(true),
                channel: None,
                sort: None,
            }),
        )
        .await
        .into_response();
        let svb = axum::body::to_bytes(sub_vids.into_body(), usize::MAX).await.unwrap();
        let svv: serde_json::Value = serde_json::from_slice(&svb).unwrap();
        assert_eq!(svv["videos"].as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn test_tube_nsfw_stays_off_frontpage_until_subscribed() {
        let vault = SqliteVault::new(VaultConfig {
            max_capacity_bytes: 4 * 1024 * 1024,
            db_path: ":memory:".to_string(),
        })
        .unwrap();
        let viewer_id = SecureIdentity::generate().unwrap();
        let viewer_nid = to_hex(&viewer_id.signing_key.verifying_key().to_bytes());
        let state = Arc::new(Mutex::new(NodeState::new(
            vault,
            viewer_nid,
            viewer_id,
            "viewer".to_string(),
        )));

        // A different creator uploads an NSFW-tagged video (simulated via gossip into vault)
        let creator_id = SecureIdentity::generate().unwrap();
        let creator_pk = to_hex(&creator_id.signing_key.verifying_key().to_bytes());
        {
            let mut guard = state.lock().unwrap();
            let block = Block::new(b"\x00\x00\x00 ftypisom_adult_clip".to_vec()).unwrap();
            let cid = to_hex(&block.cid);
            guard.vault.store_block(&block, true).unwrap();
            let payload = VideoPayload {
                title: "After Hours".to_string(),
                description: "Adult content".to_string(),
                category: "General".to_string(),
                tags: vec!["nsfw".to_string()],
                video_cid: cid.clone(),
                mime_type: "video/mp4".to_string(),
                size_bytes: block.data.len(),
                thumbnail_cid: None,
            };
            let rec = AppRecord::new(
                APP_ID,
                "video",
                &cid,
                "adult_creator",
                serde_json::to_string(&payload).unwrap(),
                &creator_id.signing_key,
            );
            guard.vault.store_app_record(&rec).unwrap();
        }

        // Before subscribing: NSFW video must NOT appear on front page (filtered_count == 1)
        let fp1 = api_tube_videos_handler(State(Arc::clone(&state)), Query(VideosQuery::default()))
            .await
            .into_response();
        let b1 = axum::body::to_bytes(fp1.into_body(), usize::MAX).await.unwrap();
        let v1: serde_json::Value = serde_json::from_slice(&b1).unwrap();
        assert_eq!(v1["videos"].as_array().unwrap().len(), 0);
        assert_eq!(v1["filtered_count"], 1);

        // Subscribe to that creator -> now their NSFW video IS visible to the subscriber!
        let _ = api_tube_subscribe_handler(
            State(Arc::clone(&state)),
            Json(SubscribeRequest {
                channel_pubkey: creator_pk,
                channel_handle: "adult_creator".to_string(),
            }),
        )
        .await;

        let fp2 = api_tube_videos_handler(State(state), Query(VideosQuery::default()))
            .await
            .into_response();
        let b2 = axum::body::to_bytes(fp2.into_body(), usize::MAX).await.unwrap();
        let v2: serde_json::Value = serde_json::from_slice(&b2).unwrap();
        assert_eq!(v2["videos"].as_array().unwrap().len(), 1);
        assert_eq!(v2["filtered_count"], 0);
    }
}
