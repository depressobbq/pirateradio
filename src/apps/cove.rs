//! The Cove — Compiled-in Peer-Hosted Community Forums & Link Aggregator
//!
//! Sovereign communities (`c/<name>`), text/link/image posts, cryptographically
//! signed upvote/downvote karma (deduplicated per Ed25519 pubkey), Hot/Top/New
//! sorting, and nested threaded comments replicated over P2P `AppRecord` gossip.

use crate::apps::curation;
use crate::gateway::html_escape;
use crate::net::broadcast_event;
use crate::node_state::NodeState;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::{Html, IntoResponse, Json, Response},
    routing::{get, post},
    Router,
};
use pirate_block::{parse_hex_32, to_hex, AppRecord};
use pirate_transport::TransportEvent;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

const COVE_HTML: &str = include_str!("ui/cove.html");
const APP_ID: &str = "cove";

pub fn router() -> Router<Arc<Mutex<NodeState>>> {
    Router::new()
        .route("/apps/cove", get(cove_ui_handler))
        .route("/api/cove/communities", get(api_cove_communities_handler))
        .route("/api/cove/communities/create", post(api_cove_create_community_handler))
        .route("/api/cove/posts", get(api_cove_posts_handler))
        .route("/api/cove/posts/create", post(api_cove_create_post_handler))
        .route("/api/cove/post/:id", get(api_cove_post_detail_handler))
        .route("/api/cove/post/:id/comment", post(api_cove_comment_handler))
        .route("/api/cove/vote", post(api_cove_vote_handler))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommunityPayload {
    pub name: String,
    pub title: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForumPostPayload {
    pub community: String,
    pub title: String,
    pub body: String,
    pub link_url: Option<String>,
    pub image_cid: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForumCommentPayload {
    pub parent_id: Option<String>,
    pub body: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VotePayload {
    pub value: i8, // 1, -1, or 0
}

#[derive(Debug, Deserialize)]
pub struct PostsQuery {
    pub community: Option<String>,
    pub sort: Option<String>, // "hot", "top", "new"
    pub q: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CreateCommunityRequest {
    pub name: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Deserialize)]
pub struct CreatePostRequest {
    pub community: String,
    pub title: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub link_url: Option<String>,
    #[serde(default)]
    pub image_cid: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CreateCommentRequest {
    #[serde(default)]
    pub parent_id: Option<String>,
    pub body: String,
}

#[derive(Debug, Deserialize)]
pub struct VoteRequest {
    pub target_id: String,
    pub value: i8, // 1, -1, or 0
}

fn clean_community(raw: &str) -> String {
    raw.trim()
        .trim_start_matches("c/")
        .trim_start_matches("r/")
        .to_lowercase()
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == '_' || *c == '-')
        .collect()
}

fn tally_votes(vote_recs: &[AppRecord], my_pk: &[u8; 32]) -> (HashMap<String, i64>, HashMap<String, i8>) {
    // vote_recs are newest-first: first vote seen per (target_id, author_pubkey) is active
    let mut seen: HashSet<(String, [u8; 32])> = HashSet::new();
    let mut scores: HashMap<String, i64> = HashMap::new();
    let mut my_votes: HashMap<String, i8> = HashMap::new();

    for rec in vote_recs {
        if !seen.insert((rec.record_key.clone(), rec.author_pubkey)) {
            continue;
        }
        if let Ok(vp) = serde_json::from_str::<VotePayload>(&rec.payload_json) {
            let v = vp.value.clamp(-1, 1);
            *scores.entry(rec.record_key.clone()).or_insert(0) += v as i64;
            if &rec.author_pubkey == my_pk {
                my_votes.insert(rec.record_key.clone(), v);
            }
        }
    }
    (scores, my_votes)
}

pub async fn cove_ui_handler(State(state): State<Arc<Mutex<NodeState>>>) -> impl IntoResponse {
    let (handle, node_id) = {
        let guard = state.lock().unwrap();
        (guard.handle.clone(), guard.node_id.clone())
    };
    let html = COVE_HTML
        .replace("__PIRATE_HANDLE__", &html_escape(&handle))
        .replace("__PIRATE_NODE_ID__", &html_escape(&node_id));
    Html(html)
}

pub async fn api_cove_communities_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
) -> impl IntoResponse {
    let guard = state.lock().unwrap();
    let recs = guard.vault.get_app_records(APP_ID, "community", 200).unwrap_or_default();
    let mut seen = HashSet::new();
    let mut communities = vec![
        serde_json::json!({ "name": "general", "title": "General Cove", "description": "Default sovereign forum for all peers" }),
        serde_json::json!({ "name": "tech", "title": "Tech & Mesh", "description": "P2P networking, Rust, hardware & Linux" }),
        serde_json::json!({ "name": "gaming", "title": "LAN & Gaming", "description": "Multiplayer nights, mods, and Plank tunnels" }),
    ];
    for c in &["general", "tech", "gaming"] {
        seen.insert((*c).to_string());
    }

    for rec in recs {
        if !seen.insert(rec.record_key.clone()) {
            continue;
        }
        if let Ok(cp) = serde_json::from_str::<CommunityPayload>(&rec.payload_json) {
            communities.push(serde_json::json!({
                "name": cp.name,
                "title": cp.title,
                "description": cp.description,
                "creator_handle": rec.author_handle,
            }));
        }
    }

    Json(serde_json::json!({ "communities": communities }))
}

pub async fn api_cove_create_community_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<CreateCommunityRequest>,
) -> Response {
    let slug = clean_community(&body.name);
    if slug.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Community name must be alphanumeric" })),
        )
            .into_response();
    }
    let rec = {
        let mut guard = state.lock().unwrap();
        let payload = CommunityPayload {
            name: slug.clone(),
            title: if body.title.trim().is_empty() {
                format!("c/{}", slug)
            } else {
                body.title.trim().to_string()
            },
            description: body.description.trim().to_string(),
        };
        let handle = guard.handle.clone();
        let r = AppRecord::new(
            APP_ID,
            "community",
            &slug,
            handle,
            serde_json::to_string(&payload).unwrap_or_default(),
            &guard.identity.signing_key,
        );
        let _ = guard.vault.store_app_record(&r);
        guard.tick_clock();
        r
    };
    broadcast_event(&state, &TransportEvent::AppRecordAnnounce { record: rec.clone() }).await;
    (
        StatusCode::CREATED,
        Json(serde_json::json!({ "success": true, "name": slug })),
    )
        .into_response()
}

pub async fn api_cove_posts_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Query(query): Query<PostsQuery>,
) -> impl IntoResponse {
    let filter_comm = query.community.as_deref().map(clean_community).unwrap_or_default();
    let q_lower = query.q.unwrap_or_default().trim().to_lowercase();
    let sort = query.sort.unwrap_or_else(|| "hot".to_string()).to_lowercase();

    let guard = state.lock().unwrap();
    let my_pk = guard.identity.signing_key.verifying_key().to_bytes();
    let prefs = curation::load_prefs(&guard.vault);
    let all_peer_tags = curation::tally_all_peer_tags(&guard.vault);
    let post_recs = guard.vault.get_app_records(APP_ID, "post", 300).unwrap_or_default();
    let comment_recs = guard.vault.get_app_records(APP_ID, "comment", 3000).unwrap_or_default();
    let vote_recs = guard.vault.get_app_records(APP_ID, "vote", 5000).unwrap_or_default();

    let (scores, my_votes) = tally_votes(&vote_recs, &my_pk);
    let mut comment_counts: HashMap<String, usize> = HashMap::new();
    for cm in &comment_recs {
        *comment_counts.entry(cm.record_key.clone()).or_insert(0) += 1;
    }

    let mut filtered_count: usize = 0;
    let mut posts: Vec<(i64, u64, serde_json::Value)> = Vec::new();
    for rec in post_recs {
        let Ok(pp) = serde_json::from_str::<ForumPostPayload>(&rec.payload_json) else {
            continue;
        };
        let pid = to_hex(&rec.id);
        let author_pk_hex = to_hex(&rec.author_pubkey);
        let ptags = all_peer_tags.get(&pid);
        let haystack = format!("{} {} {} {}", pp.title, pp.body, pp.community, rec.author_handle);
        if curation::should_hide_item(
            &prefs,
            &author_pk_hex,
            &rec.author_handle,
            &haystack,
            &[],
            ptags,
            false,
        )
        .is_some()
        {
            filtered_count += 1;
            continue;
        }
        if !filter_comm.is_empty() && filter_comm != "all" && pp.community != filter_comm {
            continue;
        }
        if !q_lower.is_empty()
            && !pp.title.to_lowercase().contains(&q_lower)
            && !pp.body.to_lowercase().contains(&q_lower)
            && !pp.community.contains(&q_lower)
            && !rec.author_handle.to_lowercase().contains(&q_lower)
        {
            continue;
        }
        let score = scores.get(&pid).copied().unwrap_or(0);
        let my_vote = my_votes.get(&pid).copied().unwrap_or(0);
        let c_count = comment_counts.get(&pid).copied().unwrap_or(0);
        posts.push((
            score,
            rec.created_at,
            serde_json::json!({
                "id": pid,
                "community": pp.community,
                "title": pp.title,
                "body": pp.body,
                "link_url": pp.link_url,
                "image_url": pp.image_cid.as_ref().map(|c| format!("/blob/{}", c)),
                "author_handle": rec.author_handle,
                "author_pubkey": author_pk_hex,
                "created_at": rec.created_at,
                "score": score,
                "my_vote": my_vote,
                "comment_count": c_count,
                "peer_tags": curation::format_peer_tags_json(ptags),
            }),
        ));
    }

    match sort.as_str() {
        "top" => posts.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1))),
        "new" => posts.sort_by_key(|a| std::cmp::Reverse(a.1)),
        _ => {
            // Hot: score weighted with recency (hours)
            posts.sort_by(|a, b| {
                let hot_a = (a.0 * 3600) + a.1 as i64;
                let hot_b = (b.0 * 3600) + b.1 as i64;
                hot_b.cmp(&hot_a)
            });
        }
    }

    Json(serde_json::json!({
        "posts": posts.into_iter().map(|(_, _, v)| v).collect::<Vec<_>>(),
        "filtered_count": filtered_count,
    }))
}

pub async fn api_cove_create_post_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<CreatePostRequest>,
) -> Response {
    if body.title.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Post title is required" })),
        )
            .into_response();
    }
    let comm = {
        let c = clean_community(&body.community);
        if c.is_empty() { "general".to_string() } else { c }
    };

    let (post_rec, auto_vote) = {
        let mut guard = state.lock().unwrap();
        let payload = ForumPostPayload {
            community: comm.clone(),
            title: body.title.trim().to_string(),
            body: body.body.trim().to_string(),
            link_url: body.link_url.filter(|s| !s.trim().is_empty()),
            image_cid: body.image_cid.filter(|s| !s.trim().is_empty()),
        };
        let handle = guard.handle.clone();
        let rec = AppRecord::new(
            APP_ID,
            "post",
            &comm,
            &handle,
            serde_json::to_string(&payload).unwrap_or_default(),
            &guard.identity.signing_key,
        );
        let _ = guard.vault.store_app_record(&rec);

        // Auto-upvote own post
        let vote = AppRecord::new(
            APP_ID,
            "vote",
            to_hex(&rec.id),
            handle,
            serde_json::to_string(&VotePayload { value: 1 }).unwrap_or_default(),
            &guard.identity.signing_key,
        );
        let _ = guard.vault.store_app_record(&vote);
        guard.tick_clock();
        (rec, vote)
    };

    broadcast_event(&state, &TransportEvent::AppRecordAnnounce { record: post_rec.clone() }).await;
    broadcast_event(&state, &TransportEvent::AppRecordAnnounce { record: auto_vote }).await;

    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "success": true,
            "id": to_hex(&post_rec.id),
        })),
    )
        .into_response()
}

pub async fn api_cove_post_detail_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Path(id_hex): Path<String>,
) -> Response {
    let Some(id_bytes) = parse_hex_32(id_hex.trim()) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Invalid post ID" })),
        )
            .into_response();
    };
    let guard = state.lock().unwrap();
    let my_pk = guard.identity.signing_key.verifying_key().to_bytes();
    let Some(rec) = guard.vault.get_app_record_by_id(&id_bytes).ok().flatten() else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Post not found" })),
        )
            .into_response();
    };
    let Ok(pp) = serde_json::from_str::<ForumPostPayload>(&rec.payload_json) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "Corrupted post metadata" })),
        )
            .into_response();
    };
    let pid = to_hex(&rec.id);
    let vote_recs = guard.vault.get_app_records(APP_ID, "vote", 5000).unwrap_or_default();
    let (scores, my_votes) = tally_votes(&vote_recs, &my_pk);

    let prefs = curation::load_prefs(&guard.vault);
    let mut comment_recs = guard
        .vault
        .get_app_records_by_key(APP_ID, "comment", &pid, 500)
        .unwrap_or_default();
    comment_recs.reverse(); // chronological

    let comments: Vec<serde_json::Value> = comment_recs
        .into_iter()
        .filter_map(|c| {
            let c_pk = to_hex(&c.author_pubkey);
            if curation::is_user_blocked(&prefs, &c_pk, &c.author_handle) {
                return None;
            }
            let cp: ForumCommentPayload = serde_json::from_str(&c.payload_json).ok()?;
            let cid = to_hex(&c.id);
            Some(serde_json::json!({
                "id": cid,
                "parent_id": cp.parent_id,
                "body": cp.body,
                "author_handle": c.author_handle,
                "author_pubkey": c_pk,
                "created_at": c.created_at,
                "score": scores.get(&cid).copied().unwrap_or(0),
                "my_vote": my_votes.get(&cid).copied().unwrap_or(0),
            }))
        })
        .collect();

    Json(serde_json::json!({
        "post": {
            "id": pid,
            "community": pp.community,
            "title": pp.title,
            "body": pp.body,
            "link_url": pp.link_url,
            "image_url": pp.image_cid.as_ref().map(|c| format!("/blob/{}", c)),
            "author_handle": rec.author_handle,
            "author_pubkey": to_hex(&rec.author_pubkey),
            "created_at": rec.created_at,
            "score": scores.get(&pid).copied().unwrap_or(0),
            "my_vote": my_votes.get(&pid).copied().unwrap_or(0),
        },
        "comments": comments,
    }))
    .into_response()
}

pub async fn api_cove_comment_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Path(post_id): Path<String>,
    Json(body): Json<CreateCommentRequest>,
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
        let payload = ForumCommentPayload {
            parent_id: body.parent_id.filter(|s| !s.trim().is_empty()),
            body: body.body.trim().to_string(),
        };
        let handle = guard.handle.clone();
        let r = AppRecord::new(
            APP_ID,
            "comment",
            &post_id,
            handle,
            serde_json::to_string(&payload).unwrap_or_default(),
            &guard.identity.signing_key,
        );
        let _ = guard.vault.store_app_record(&r);
        guard.tick_clock();
        r
    };
    broadcast_event(&state, &TransportEvent::AppRecordAnnounce { record: rec.clone() }).await;
    (
        StatusCode::CREATED,
        Json(serde_json::json!({ "success": true, "id": to_hex(&rec.id) })),
    )
        .into_response()
}

pub async fn api_cove_vote_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<VoteRequest>,
) -> impl IntoResponse {
    let val = body.value.clamp(-1, 1);
    let rec = {
        let mut guard = state.lock().unwrap();
        let handle = guard.handle.clone();
        let r = AppRecord::new(
            APP_ID,
            "vote",
            &body.target_id,
            handle,
            serde_json::to_string(&VotePayload { value: val }).unwrap_or_default(),
            &guard.identity.signing_key,
        );
        let _ = guard.vault.store_app_record(&r);
        guard.tick_clock();
        r
    };
    broadcast_event(&state, &TransportEvent::AppRecordAnnounce { record: rec }).await;
    Json(serde_json::json!({ "success": true, "value": val }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pirate_identity::SecureIdentity;
    use pirate_storage::{SqliteVault, VaultConfig};

    #[tokio::test]
    async fn test_cove_community_post_nested_comments_and_votes() {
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
            "forum_peer".to_string(),
        )));

        let comm = api_cove_create_community_handler(
            State(Arc::clone(&state)),
            Json(CreateCommunityRequest {
                name: "rustlang".to_string(),
                title: "Rust Pirates".to_string(),
                description: "Systems programming".to_string(),
            }),
        )
        .await;
        assert_eq!(comm.status(), StatusCode::CREATED);

        let p = api_cove_create_post_handler(
            State(Arc::clone(&state)),
            Json(CreatePostRequest {
                community: "rustlang".to_string(),
                title: "Zero-dependency P2P mesh!".to_string(),
                body: "Check out our new UDP discovery fix.".to_string(),
                link_url: None,
                image_cid: None,
            }),
        )
        .await;
        assert_eq!(p.status(), StatusCode::CREATED);
        let pb = axum::body::to_bytes(p.into_body(), usize::MAX).await.unwrap();
        let post_id = serde_json::from_slice::<serde_json::Value>(&pb).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        // Top-level comment + nested reply
        let c1 = api_cove_comment_handler(
            State(Arc::clone(&state)),
            Path(post_id.clone()),
            Json(CreateCommentRequest {
                parent_id: None,
                body: "Works great on LAN!".to_string(),
            }),
        )
        .await;
        let c1b = axum::body::to_bytes(c1.into_body(), usize::MAX).await.unwrap();
        let c1_id = serde_json::from_slice::<serde_json::Value>(&c1b).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        let _ = api_cove_comment_handler(
            State(Arc::clone(&state)),
            Path(post_id.clone()),
            Json(CreateCommentRequest {
                parent_id: Some(c1_id.clone()),
                body: "Confirmed on Linux too!".to_string(),
            }),
        )
        .await;

        let det = api_cove_post_detail_handler(State(state), Path(post_id)).await;
        assert_eq!(det.status(), StatusCode::OK);
        let db = axum::body::to_bytes(det.into_body(), usize::MAX).await.unwrap();
        let val: serde_json::Value = serde_json::from_slice(&db).unwrap();
        assert_eq!(val["post"]["score"], 1);
        assert_eq!(val["comments"].as_array().unwrap().len(), 2);
        assert_eq!(val["comments"][1]["parent_id"], c1_id);
    }
}
