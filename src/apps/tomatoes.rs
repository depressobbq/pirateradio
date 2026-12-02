//! Rotten Barnacles — Compiled-in Peer-Hosted Review Aggregator
//!
//! 100% peer-powered Movies, TV, Games, and Music catalog where every peer on
//! the swarm is an equal critic — zero corporate gatekeepers or paid shill
//! tiers. Every peer gets one Ed25519-signed rating (0–100%), aggregated into
//! original pirate community ratings (Shipshape / Seaworthy / Barnacle-Crusted),
//! with BLAKE3 posters and automatic P2P gossip replication.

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
use pirate_block::{to_hex, AppRecord};
use pirate_transport::TransportEvent;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

const TOMATOES_HTML: &str = include_str!("ui/tomatoes.html");
const APP_ID: &str = "tomatoes";

pub fn router() -> Router<Arc<Mutex<NodeState>>> {
    Router::new()
        .route("/apps/tomatoes", get(tomatoes_ui_handler))
        .route("/api/tomatoes/titles", get(api_tomatoes_titles_handler))
        .route("/api/tomatoes/titles/create", post(api_tomatoes_create_title_handler))
        .route("/api/tomatoes/title/:slug", get(api_tomatoes_title_detail_handler))
        .route("/api/tomatoes/title/:slug/review", post(api_tomatoes_submit_review_handler))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TitlePayload {
    pub title: String,
    pub year: u16,
    pub media_type: String, // "Movie", "TV", "Game", "Music"
    pub genre: String,
    pub synopsis: String,
    pub poster_cid: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReviewPayload {
    pub score: u8, // 0..=100
    pub body: String,
}

#[derive(Debug, Deserialize)]
pub struct TitlesQuery {
    pub q: Option<String>,
    pub media_type: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CreateTitleRequest {
    pub title: String,
    pub year: u16,
    #[serde(default)]
    pub media_type: String,
    #[serde(default)]
    pub genre: String,
    #[serde(default)]
    pub synopsis: String,
    #[serde(default)]
    pub poster_cid: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SubmitReviewRequest {
    pub score: u8,
    #[serde(default)]
    pub body: String,
}

fn slugify_title(title: &str, year: u16) -> String {
    let base: String = title
        .trim()
        .to_lowercase()
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .trim_matches('-')
        .to_string();
    format!("{}-{}", base, year)
}

fn verdict_for(score: Option<u32>, count: usize) -> &'static str {
    match score {
        None => "Unrated",
        Some(s) if s >= 75 && count >= 2 => "Shipshape",
        Some(s) if s >= 60 => "Seaworthy",
        Some(_) => "Barnacle-Crusted",
    }
}

struct ScoreSummary {
    peer_score: Option<u32>,
    review_count: usize,
    verdict: &'static str,
}

fn compute_scores(reviews: &[(&AppRecord, ReviewPayload)]) -> ScoreSummary {
    // One equal vote per peer identity (deduplicated to each author's latest review)
    let mut seen_authors = HashSet::new();
    let mut scores = Vec::new();

    for (rec, rp) in reviews {
        if !seen_authors.insert(rec.author_pubkey) {
            continue;
        }
        scores.push(rp.score.min(100) as u32);
    }

    let review_count = scores.len();
    let peer_score = if scores.is_empty() {
        None
    } else {
        Some((scores.iter().sum::<u32>() as f64 / scores.len() as f64).round() as u32)
    };
    let verdict = verdict_for(peer_score, review_count);

    ScoreSummary {
        peer_score,
        review_count,
        verdict,
    }
}

pub async fn tomatoes_ui_handler(State(state): State<Arc<Mutex<NodeState>>>) -> impl IntoResponse {
    let (handle, node_id) = {
        let guard = state.lock().unwrap();
        (guard.handle.clone(), guard.node_id.clone())
    };
    let html = TOMATOES_HTML
        .replace("__PIRATE_HANDLE__", &html_escape(&handle))
        .replace("__PIRATE_NODE_ID__", &html_escape(&node_id));
    Html(html)
}

pub async fn api_tomatoes_titles_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Query(query): Query<TitlesQuery>,
) -> impl IntoResponse {
    let q_lower = query.q.unwrap_or_default().trim().to_lowercase();
    let mt_lower = query.media_type.unwrap_or_default().trim().to_lowercase();

    let guard = state.lock().unwrap();
    let prefs = crate::apps::curation::load_prefs(&guard.vault);
    let title_recs = guard.vault.get_app_records(APP_ID, "title", 300).unwrap_or_default();
    let review_recs = guard.vault.get_app_records(APP_ID, "review", 3000).unwrap_or_default();

    let mut reviews_by_slug: HashMap<String, Vec<(&AppRecord, ReviewPayload)>> = HashMap::new();
    for r in &review_recs {
        let r_pk = to_hex(&r.author_pubkey);
        if crate::apps::curation::is_user_blocked(&prefs, &r_pk, &r.author_handle) {
            continue;
        }
        if let Ok(rp) = serde_json::from_str::<ReviewPayload>(&r.payload_json) {
            reviews_by_slug
                .entry(r.record_key.clone())
                .or_default()
                .push((r, rp));
        }
    }

    let mut seen_slugs = HashSet::new();
    let mut titles = Vec::new();
    for rec in title_recs {
        if !seen_slugs.insert(rec.record_key.clone()) {
            continue;
        }
        let t_pk = to_hex(&rec.author_pubkey);
        if crate::apps::curation::is_user_blocked(&prefs, &t_pk, &rec.author_handle) {
            continue;
        }
        let Ok(tp) = serde_json::from_str::<TitlePayload>(&rec.payload_json) else {
            continue;
        };
        if !mt_lower.is_empty() && mt_lower != "all" && tp.media_type.to_lowercase() != mt_lower {
            continue;
        }
        if !q_lower.is_empty()
            && !tp.title.to_lowercase().contains(&q_lower)
            && !tp.genre.to_lowercase().contains(&q_lower)
            && !tp.synopsis.to_lowercase().contains(&q_lower)
        {
            continue;
        }
        let summary = reviews_by_slug
            .get(&rec.record_key)
            .map(|v| compute_scores(v))
            .unwrap_or(ScoreSummary {
                peer_score: None,
                review_count: 0,
                verdict: "Unrated",
            });
        titles.push(serde_json::json!({
            "slug": rec.record_key,
            "title": tp.title,
            "year": tp.year,
            "media_type": tp.media_type,
            "genre": tp.genre,
            "synopsis": tp.synopsis,
            "poster_url": tp.poster_cid.as_ref().map(|c| format!("/blob/{}", c)),
            "added_by": rec.author_handle,
            "peer_score": summary.peer_score,
            "overall_score": summary.peer_score,
            "review_count": summary.review_count,
            "verdict": summary.verdict,
        }));
    }

    Json(serde_json::json!({ "titles": titles }))
}

pub async fn api_tomatoes_create_title_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<CreateTitleRequest>,
) -> Response {
    if body.title.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Title is required" })),
        )
            .into_response();
    }
    let year = if body.year == 0 { 2026 } else { body.year };
    let slug = slugify_title(&body.title, year);
    let media_type = if body.media_type.trim().is_empty() {
        "Movie".to_string()
    } else {
        body.media_type.trim().to_string()
    };
    let genre = if body.genre.trim().is_empty() {
        "Drama".to_string()
    } else {
        body.genre.trim().to_string()
    };

    let rec = {
        let mut guard = state.lock().unwrap();
        let payload = TitlePayload {
            title: body.title.trim().to_string(),
            year,
            media_type,
            genre,
            synopsis: body.synopsis.trim().to_string(),
            poster_cid: body.poster_cid.filter(|s| !s.trim().is_empty()),
        };
        let handle = guard.handle.clone();
        let r = AppRecord::new(
            APP_ID,
            "title",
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
        Json(serde_json::json!({
            "success": true,
            "slug": rec.record_key,
            "id": to_hex(&rec.id),
        })),
    )
        .into_response()
}

pub async fn api_tomatoes_title_detail_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Path(slug): Path<String>,
) -> Response {
    let guard = state.lock().unwrap();
    let title_recs = guard
        .vault
        .get_app_records_by_key(APP_ID, "title", &slug, 1)
        .unwrap_or_default();
    let Some(rec) = title_recs.into_iter().next() else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Title not found" })),
        )
            .into_response();
    };
    let Ok(tp) = serde_json::from_str::<TitlePayload>(&rec.payload_json) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "Corrupted title metadata" })),
        )
            .into_response();
    };

    let prefs = crate::apps::curation::load_prefs(&guard.vault);
    let review_recs = guard
        .vault
        .get_app_records_by_key(APP_ID, "review", &slug, 500)
        .unwrap_or_default();
    let parsed_reviews: Vec<(&AppRecord, ReviewPayload)> = review_recs
        .iter()
        .filter_map(|r| {
            let r_pk = to_hex(&r.author_pubkey);
            if crate::apps::curation::is_user_blocked(&prefs, &r_pk, &r.author_handle) {
                return None;
            }
            let rp = serde_json::from_str::<ReviewPayload>(&r.payload_json).ok()?;
            Some((r, rp))
        })
        .collect();
    let summary = compute_scores(&parsed_reviews);

    let mut seen_authors = HashSet::new();
    let mut reviews_json = Vec::new();
    for (r, rp) in parsed_reviews {
        if !seen_authors.insert(r.author_pubkey) {
            continue;
        }
        reviews_json.push(serde_json::json!({
            "id": to_hex(&r.id),
            "author_handle": r.author_handle,
            "author_pubkey": to_hex(&r.author_pubkey),
            "score": rp.score.min(100),
            "fresh": rp.score >= 60,
            "body": rp.body,
            "created_at": r.created_at,
        }));
    }

    Json(serde_json::json!({
        "title": {
            "slug": rec.record_key,
            "title": tp.title,
            "year": tp.year,
            "media_type": tp.media_type,
            "genre": tp.genre,
            "synopsis": tp.synopsis,
            "poster_url": tp.poster_cid.as_ref().map(|c| format!("/blob/{}", c)),
            "added_by": rec.author_handle,
            "peer_score": summary.peer_score,
            "overall_score": summary.peer_score,
            "review_count": summary.review_count,
            "verdict": summary.verdict,
        },
        "reviews": reviews_json,
    }))
    .into_response()
}

pub async fn api_tomatoes_submit_review_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Path(slug): Path<String>,
    Json(body): Json<SubmitReviewRequest>,
) -> Response {
    let score = body.score.min(100);

    let rec = {
        let mut guard = state.lock().unwrap();
        let payload = ReviewPayload {
            score,
            body: body.body.trim().to_string(),
        };
        let handle = guard.handle.clone();
        let r = AppRecord::new(
            APP_ID,
            "review",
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
        Json(serde_json::json!({
            "success": true,
            "review_id": to_hex(&rec.id),
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use pirate_identity::SecureIdentity;
    use pirate_storage::{SqliteVault, VaultConfig};

    #[tokio::test]
    async fn test_tomatoes_title_and_freshness_meter_calculation() {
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
            "peer_alice".to_string(),
        )));

        let create = api_tomatoes_create_title_handler(
            State(Arc::clone(&state)),
            Json(CreateTitleRequest {
                title: "Big Buck Bunny".to_string(),
                year: 2008,
                media_type: "Movie".to_string(),
                genre: "Animation".to_string(),
                synopsis: "Open-source animated short film from the Blender Foundation.".to_string(),
                poster_cid: None,
            }),
        )
        .await;
        assert_eq!(create.status(), StatusCode::CREATED);
        let cb = axum::body::to_bytes(create.into_body(), usize::MAX).await.unwrap();
        let slug = serde_json::from_slice::<serde_json::Value>(&cb).unwrap()["slug"]
            .as_str()
            .unwrap()
            .to_string();

        // Peer 1 review
        let _ = api_tomatoes_submit_review_handler(
            State(Arc::clone(&state)),
            Path(slug.clone()),
            Json(SubmitReviewRequest {
                score: 90,
                body: "Crisp open-source animation!".to_string(),
            }),
        )
        .await;

        // Peer 2 adds a signed review directly into vault (simulating P2P gossip)
        {
            let peer_id = SecureIdentity::generate().unwrap();
            let peer_rec = AppRecord::new(
                APP_ID,
                "review",
                &slug,
                "peer_bob",
                serde_json::to_string(&ReviewPayload {
                    score: 80,
                    body: "Great open creative commons classic!".to_string(),
                })
                .unwrap(),
                &peer_id.signing_key,
            );
            state.lock().unwrap().vault.store_app_record(&peer_rec).unwrap();
        }

        let det = api_tomatoes_title_detail_handler(State(state), Path(slug)).await;
        assert_eq!(det.status(), StatusCode::OK);
        let db = axum::body::to_bytes(det.into_body(), usize::MAX).await.unwrap();
        let val: serde_json::Value = serde_json::from_slice(&db).unwrap();
        assert_eq!(val["title"]["peer_score"], 85);
        assert_eq!(val["title"]["overall_score"], 85);
        assert_eq!(val["title"]["verdict"], "Shipshape");
        assert_eq!(val["reviews"].as_array().unwrap().len(), 2);
    }
}
