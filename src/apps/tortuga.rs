use crate::net::broadcast_event;
use crate::node_state::NodeState;
use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::{IntoResponse, Json},
    routing::{get, post},
    Router,
};
use pirate_block::{parse_hex_32, to_hex};
use pirate_transport::TransportEvent;
use serde::Deserialize;
use std::sync::{Arc, Mutex};

pub fn router() -> Router<Arc<Mutex<NodeState>>> {
    Router::new()
        .route("/api/tortuga/feed", get(api_tortuga_feed_handler))
        .route("/api/tortuga/post", post(api_tortuga_post_handler))
        .route("/api/tortuga/post/:id", get(api_tortuga_post_detail_handler))
        .route("/api/tortuga/interact", post(api_tortuga_interact_handler))
        .route("/api/tortuga/follow", post(api_tortuga_follow_handler))
        .route("/api/tortuga/profile/:target", get(api_tortuga_profile_handler))
        .route("/api/tortuga/trends", get(api_tortuga_trends_handler))
}

#[derive(Debug, Deserialize)]
pub struct TortugaFeedQuery {
    pub filter: Option<String>, // "firehose", "following", "tag"
    pub tag: Option<String>,
    pub limit: Option<usize>,
    pub before: Option<u64>,
}

pub async fn api_tortuga_feed_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Query(query): Query<TortugaFeedQuery>,
) -> impl IntoResponse {
    let guard = state.lock().unwrap();
    let my_pubkey = guard.identity.signing_key.verifying_key().to_bytes();
    let prefs = crate::apps::curation::load_prefs(&guard.vault);
    let limit = query.limit.unwrap_or(50).clamp(1, 200);

    let raw_posts = match query.filter.as_deref() {
        Some("following") => guard
            .vault
            .get_tortuga_following_feed(&my_pubkey, limit)
            .unwrap_or_default(),
        Some("tag") => {
            let t = query.tag.as_deref().unwrap_or("");
            guard.vault.get_tortuga_tag_feed(t, limit).unwrap_or_default()
        }
        _ => guard
            .vault
            .get_tortuga_firehose(limit, query.before)
            .unwrap_or_default(),
    };

    let enriched: Vec<serde_json::Value> = raw_posts
        .into_iter()
        .filter(|p| {
            let pk_hex = to_hex(&p.author_pubkey);
            !crate::apps::curation::is_user_blocked(&prefs, &pk_hex, &p.author_handle)
        })
        .map(|p| {
            let (likes, echoes, replies, has_liked, has_echoed) = guard
                .vault
                .get_tortuga_post_stats(&p.id, Some(&my_pubkey))
                .unwrap_or((0, 0, 0, false, false));
            let is_following = guard.vault.is_following(&my_pubkey, &p.author_pubkey).unwrap_or(false);
            serde_json::json!({
                "id": to_hex(&p.id),
                "author_pubkey": to_hex(&p.author_pubkey),
                "author_handle": p.author_handle,
                "content": p.content,
                "reply_to_id": p.reply_to_id.as_ref().map(|id| to_hex(id)),
                "repost_of_id": p.repost_of_id.as_ref().map(|id| to_hex(id)),
                "media_urls": p.media_urls,
                "tags": p.tags,
                "created_at": p.created_at,
                "stats": {
                    "likes": likes,
                    "echoes": echoes,
                    "replies": replies,
                    "has_liked": has_liked,
                    "has_echoed": has_echoed,
                },
                "is_following": is_following,
                "is_me": p.author_pubkey == my_pubkey,
            })
        })
        .collect();

    Json(serde_json::json!({
        "posts": enriched
    }))
    .into_response()
}

#[derive(Debug, Clone, Deserialize)]
pub struct TortugaPostRequest {
    pub content: String,
    pub reply_to_id: Option<String>,
    pub repost_of_id: Option<String>,
    pub media_urls: Option<Vec<String>>,
}

pub async fn api_tortuga_post_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<TortugaPostRequest>,
) -> impl IntoResponse {
    let trimmed = body.content.trim();
    if trimmed.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Dispatch content cannot be empty" })),
        )
            .into_response();
    }
    if trimmed.chars().count() > 2048 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Dispatch exceeds 2,048 character limit" })),
        )
            .into_response();
    }

    let reply_to_id = body.reply_to_id.as_deref().and_then(parse_hex_32);
    let repost_of_id = body.repost_of_id.as_deref().and_then(parse_hex_32);
    let media = body.media_urls.unwrap_or_default();

    let (post, state_clone) = {
        let guard = state.lock().unwrap();
        let post = pirate_block::TortugaPost::new(
            &guard.handle,
            trimmed,
            reply_to_id,
            repost_of_id,
            media,
            &guard.identity.signing_key,
        );
        let _ = guard.vault.store_tortuga_post(&post);
        (post, Arc::clone(&state))
    };

    let announce = TransportEvent::TortugaPostAnnounce { post: post.clone() };
    broadcast_event(&state_clone, &announce).await;

    Json(serde_json::json!({
        "success": true,
        "post_id": to_hex(&post.id),
        "post": {
            "id": to_hex(&post.id),
            "author_pubkey": to_hex(&post.author_pubkey),
            "author_handle": post.author_handle,
            "content": post.content,
            "tags": post.tags,
            "created_at": post.created_at,
        }
    }))
    .into_response()
}

pub async fn api_tortuga_post_detail_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    axum::extract::Path(id_hex): axum::extract::Path<String>,
) -> impl IntoResponse {
    let post_id = match parse_hex_32(&id_hex) {
        Some(id) => id,
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Invalid post ID hex" })),
            )
                .into_response()
        }
    };

    let guard = state.lock().unwrap();
    let my_pubkey = guard.identity.signing_key.verifying_key().to_bytes();

    let post = match guard.vault.get_tortuga_post(&post_id) {
        Ok(Some(p)) => p,
        _ => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "Post not found" })),
            )
                .into_response()
        }
    };

    let (likes, echoes, replies_count, has_liked, has_echoed) = guard
        .vault
        .get_tortuga_post_stats(&post.id, Some(&my_pubkey))
        .unwrap_or((0, 0, 0, false, false));

    let replies = guard
        .vault
        .get_tortuga_replies(&post.id)
        .unwrap_or_default()
        .into_iter()
        .map(|r| {
            let (r_likes, r_echoes, r_reps, r_hl, r_he) = guard
                .vault
                .get_tortuga_post_stats(&r.id, Some(&my_pubkey))
                .unwrap_or((0, 0, 0, false, false));
            serde_json::json!({
                "id": to_hex(&r.id),
                "author_pubkey": to_hex(&r.author_pubkey),
                "author_handle": r.author_handle,
                "content": r.content,
                "reply_to_id": r.reply_to_id.as_ref().map(|id| to_hex(id)),
                "media_urls": r.media_urls,
                "tags": r.tags,
                "created_at": r.created_at,
                "stats": {
                    "likes": r_likes,
                    "echoes": r_echoes,
                    "replies": r_reps,
                    "has_liked": r_hl,
                    "has_echoed": r_he,
                },
                "is_me": r.author_pubkey == my_pubkey,
            })
        })
        .collect::<Vec<_>>();

    Json(serde_json::json!({
        "post": {
            "id": to_hex(&post.id),
            "author_pubkey": to_hex(&post.author_pubkey),
            "author_handle": post.author_handle,
            "content": post.content,
            "reply_to_id": post.reply_to_id.as_ref().map(|id| to_hex(id)),
            "media_urls": post.media_urls,
            "tags": post.tags,
            "created_at": post.created_at,
            "stats": {
                "likes": likes,
                "echoes": echoes,
                "replies": replies_count,
                "has_liked": has_liked,
                "has_echoed": has_echoed,
            },
            "is_me": post.author_pubkey == my_pubkey,
        },
        "replies": replies,
    }))
    .into_response()
}

#[derive(Debug, Clone, Deserialize)]
pub struct TortugaInteractRequest {
    pub post_id: String,
    pub interaction_type: String, // "like", "echo"
}

pub async fn api_tortuga_interact_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<TortugaInteractRequest>,
) -> impl IntoResponse {
    let post_id = match parse_hex_32(&body.post_id) {
        Some(id) => id,
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Invalid post ID hex" })),
            )
                .into_response()
        }
    };

    let (active, interaction, state_clone) = {
        let guard = state.lock().unwrap();
        let my_pubkey = guard.identity.signing_key.verifying_key().to_bytes();
        let active = guard
            .vault
            .toggle_tortuga_interaction(&post_id, &my_pubkey, &guard.handle, &body.interaction_type)
            .unwrap_or(false);

        let interaction = pirate_block::TortugaInteraction {
            post_id,
            user_pubkey: my_pubkey,
            user_handle: guard.handle.clone(),
            interaction_type: body.interaction_type.clone(),
            created_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        };
        (active, interaction, Arc::clone(&state))
    };

    if active {
        let announce = TransportEvent::TortugaInteractionAnnounce { interaction };
        broadcast_event(&state_clone, &announce).await;
    }

    let (likes, echoes, replies, has_liked, has_echoed) = {
        let guard = state_clone.lock().unwrap();
        let my_pubkey = guard.identity.signing_key.verifying_key().to_bytes();
        guard
            .vault
            .get_tortuga_post_stats(&post_id, Some(&my_pubkey))
            .unwrap_or((0, 0, 0, false, false))
    };

    Json(serde_json::json!({
        "success": true,
        "active": active,
        "stats": {
            "likes": likes,
            "echoes": echoes,
            "replies": replies,
            "has_liked": has_liked,
            "has_echoed": has_echoed,
        }
    }))
    .into_response()
}

#[derive(Debug, Clone, Deserialize)]
pub struct TortugaFollowRequest {
    pub target_pubkey: String,
    pub target_handle: String,
    pub action: String, // "follow" or "unfollow"
}

pub async fn api_tortuga_follow_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<TortugaFollowRequest>,
) -> impl IntoResponse {
    let target_pubkey = match parse_hex_32(&body.target_pubkey) {
        Some(pk) => pk,
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Invalid target pubkey" })),
            )
                .into_response()
        }
    };

    let guard = state.lock().unwrap();
    let my_pubkey = guard.identity.signing_key.verifying_key().to_bytes();
    let is_following = if body.action == "unfollow" {
        let _ = guard.vault.unfollow_user(&my_pubkey, &target_pubkey);
        false
    } else {
        let _ = guard.vault.follow_user(&my_pubkey, &guard.handle, &target_pubkey, &body.target_handle);
        true
    };

    let (followers, following, _) = guard.vault.get_social_counts(&target_pubkey).unwrap_or((0, 0, 0));

    Json(serde_json::json!({
        "success": true,
        "following": is_following,
        "counts": {
            "followers": followers,
            "following": following,
        }
    }))
    .into_response()
}

pub async fn api_tortuga_profile_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    axum::extract::Path(target): axum::extract::Path<String>,
) -> impl IntoResponse {
    let guard = state.lock().unwrap();
    let my_pubkey = guard.identity.signing_key.verifying_key().to_bytes();

    let target_pk = if let Some(pk) = parse_hex_32(&target) {
        Some(pk)
    } else {
        let clean_handle = target.trim_start_matches('@');
        if let Ok(Some(prof)) = guard.vault.get_user_profile_by_handle(clean_handle) {
            Some(prof.pubkey)
        } else {
            let claims = guard.vault.get_all_pns_claims().unwrap_or_default();
            claims.iter().find(|c| c.handle.eq_ignore_ascii_case(clean_handle)).map(|c| c.owner_pubkey)
        }
    };

    let target_pk = match target_pk {
        Some(pk) => pk,
        None => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "User identity not found" })),
            )
                .into_response()
        }
    };

    let (followers, following, posts_count) = guard.vault.get_social_counts(&target_pk).unwrap_or((0, 0, 0));
    let is_following = guard.vault.is_following(&my_pubkey, &target_pk).unwrap_or(false);
    let profile = guard.vault.get_user_profile(&target_pk).unwrap_or(None);

    let owned_space = guard
        .vault
        .get_all_spaces()
        .unwrap_or_default()
        .into_iter()
        .find(|s| s.owner_pubkey == target_pk)
        .map(|s| serde_json::json!({
            "id": s.id,
            "name": s.name,
            "icon": s.icon,
            "description": s.description,
        }));

    let handle = profile.as_ref().map(|p| p.handle.clone()).unwrap_or_else(|| {
        if target_pk == my_pubkey {
            guard.handle.clone()
        } else {
            to_hex(&target_pk)[..8].to_string()
        }
    });

    Json(serde_json::json!({
        "pubkey": to_hex(&target_pk),
        "handle": handle,
        "bio": profile.as_ref().map(|p| p.bio.clone()).unwrap_or_default(),
        "avatar": profile.as_ref().map(|p| p.avatar.clone()).unwrap_or_default(),
        "counts": {
            "followers": followers,
            "following": following,
            "dispatches": posts_count,
        },
        "is_following": is_following,
        "is_me": target_pk == my_pubkey,
        "community_space": owned_space,
    }))
    .into_response()
}

pub async fn api_tortuga_trends_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
) -> impl IntoResponse {
    let guard = state.lock().unwrap();
    let trends = guard.vault.get_tortuga_trending_tags(15).unwrap_or_default();
    Json(serde_json::json!({
        "trends": trends.into_iter().map(|(tag, count)| {
            serde_json::json!({
                "tag": tag,
                "count": count
            })
        }).collect::<Vec<_>>()
    }))
    .into_response()
}

// ========================================================================= //
// TESTS                                                                     //
// ========================================================================= //

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_tortuga_api_and_cross_platform_follow_sync() {
        let vault = pirate_storage::SqliteVault::new(pirate_storage::VaultConfig {
            max_capacity_bytes: 10 * 1024 * 1024,
            db_path: ":memory:".to_string(),
        }).unwrap();
        let alice_id = pirate_identity::SecureIdentity::generate().unwrap();
        let alice_node_id = to_hex(&alice_id.signing_key.verifying_key().to_bytes());
        let alice_state = Arc::new(Mutex::new(NodeState::new(
            vault,
            alice_node_id.clone(),
            alice_id,
            "alice".to_string(),
        )));

        let bob_id = pirate_identity::SecureIdentity::generate().unwrap();
        let bob_node_id = to_hex(&bob_id.signing_key.verifying_key().to_bytes());

        // 1. Post a dispatch via api_tortuga_post_handler
        let post_req = TortugaPostRequest {
            content: "Ahoy Tortuga! First sovereign dispatch. #freedom #pirateradio".to_string(),
            reply_to_id: None,
            repost_of_id: None,
            media_urls: Some(vec!["https://example.com/banner.png".to_string()]),
        };
        let post_resp = api_tortuga_post_handler(State(Arc::clone(&alice_state)), Json(post_req)).await.into_response();
        assert_eq!(post_resp.status(), StatusCode::OK);
        let post_body = axum::body::to_bytes(post_resp.into_body(), usize::MAX).await.unwrap();
        let post_json: serde_json::Value = serde_json::from_slice(&post_body).unwrap();
        assert!(post_json["success"].as_bool().unwrap());
        let post_id = post_json["post_id"].as_str().unwrap().to_string();

        // 2. Query feed via api_tortuga_feed_handler
        let feed_query = TortugaFeedQuery {
            filter: Some("firehose".to_string()),
            tag: None,
            limit: Some(10),
            before: None,
        };
        let feed_resp = api_tortuga_feed_handler(State(Arc::clone(&alice_state)), Query(feed_query)).await.into_response();
        assert_eq!(feed_resp.status(), StatusCode::OK);
        let feed_body = axum::body::to_bytes(feed_resp.into_body(), usize::MAX).await.unwrap();
        let feed_json: serde_json::Value = serde_json::from_slice(&feed_body).unwrap();
        let posts = feed_json["posts"].as_array().unwrap();
        assert_eq!(posts.len(), 1);
        assert_eq!(posts[0]["id"], post_id);
        assert_eq!(posts[0]["author_handle"], "alice");

        // 3. Like interaction via api_tortuga_interact_handler
        let interact_req = TortugaInteractRequest {
            post_id: post_id.clone(),
            interaction_type: "like".to_string(),
        };
        let interact_resp = api_tortuga_interact_handler(State(Arc::clone(&alice_state)), Json(interact_req)).await.into_response();
        assert_eq!(interact_resp.status(), StatusCode::OK);
        let interact_body = axum::body::to_bytes(interact_resp.into_body(), usize::MAX).await.unwrap();
        let interact_json: serde_json::Value = serde_json::from_slice(&interact_body).unwrap();
        assert!(interact_json["active"].as_bool().unwrap());
        assert_eq!(interact_json["stats"]["likes"], 1);

        // 4. Follow user with cross-platform synchronization via api_tortuga_follow_handler
        let follow_req = TortugaFollowRequest {
            target_pubkey: bob_node_id.clone(),
            target_handle: "bob".to_string(),
            action: "follow".to_string(),
        };
        let follow_resp = api_tortuga_follow_handler(State(Arc::clone(&alice_state)), Json(follow_req)).await.into_response();
        assert_eq!(follow_resp.status(), StatusCode::OK);
        let follow_body = axum::body::to_bytes(follow_resp.into_body(), usize::MAX).await.unwrap();
        let follow_json: serde_json::Value = serde_json::from_slice(&follow_body).unwrap();
        assert!(follow_json["following"].as_bool().unwrap());
        assert_eq!(follow_json["counts"]["followers"], 1);

        // 5. Verify cross-platform sync: Bob was auto-added to Alice's DM Friends table!
        {
            let guard = alice_state.lock().unwrap();
            let friends = guard.vault.get_all_friends().unwrap();
            assert!(friends.iter().any(|f| f.handle == "bob" && f.pubkey == bob_node_id));
        }

        // 6. Post detail & thread hierarchy via api_tortuga_post_detail_handler
        let detail_resp = api_tortuga_post_detail_handler(State(Arc::clone(&alice_state)), axum::extract::Path(post_id.clone())).await.into_response();
        assert_eq!(detail_resp.status(), StatusCode::OK);
        let detail_body = axum::body::to_bytes(detail_resp.into_body(), usize::MAX).await.unwrap();
        let detail_json: serde_json::Value = serde_json::from_slice(&detail_body).unwrap();
        assert_eq!(detail_json["post"]["id"], post_id);

        // 7. Trending topics endpoint tracks real hashtags across dispatches
        let trends_resp = api_tortuga_trends_handler(State(Arc::clone(&alice_state))).await.into_response();
        assert_eq!(trends_resp.status(), StatusCode::OK);
        let trends_body = axum::body::to_bytes(trends_resp.into_body(), usize::MAX).await.unwrap();
        let trends_json: serde_json::Value = serde_json::from_slice(&trends_body).unwrap();
        let trends_arr = trends_json["trends"].as_array().unwrap();
        assert_eq!(trends_arr.len(), 2);
        let tags: Vec<&str> = trends_arr.iter().map(|t| t["tag"].as_str().unwrap()).collect();
        assert!(tags.contains(&"freedom"));
        assert!(tags.contains(&"pirateradio"));
    }
}
