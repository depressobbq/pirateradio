//! PiratePedia — Compiled-in Peer-Hosted Collaborative Encyclopedia
//!
//! Collaborative Markdown articles with `[[Wiki Links]]`, categories, full
//! cryptographically signed revision history (every edit is a signed `AppRecord`),
//! instant revision preview & rollback, and automatic P2P gossip replication.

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
use std::collections::HashSet;
use std::sync::{Arc, Mutex};

const WIKI_HTML: &str = include_str!("ui/wiki.html");
const APP_ID: &str = "wiki";

pub fn router() -> Router<Arc<Mutex<NodeState>>> {
    Router::new()
        .route("/apps/wiki", get(wiki_ui_handler))
        .route("/api/wiki/articles", get(api_wiki_articles_handler))
        .route("/api/wiki/article/:slug", get(api_wiki_article_detail_handler))
        .route("/api/wiki/article/:slug/edit", post(api_wiki_edit_article_handler))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WikiRevisionPayload {
    pub title: String,
    pub category: String,
    pub summary: String,
    pub markdown: String,
}

#[derive(Debug, Deserialize)]
pub struct WikiQuery {
    pub q: Option<String>,
    pub category: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct EditArticleRequest {
    pub title: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub summary: String,
    pub markdown: String,
}

fn slugify_wiki(raw: &str) -> String {
    raw.trim()
        .to_lowercase()
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { '_' })
        .collect::<String>()
        .trim_matches('_')
        .to_string()
}

pub async fn wiki_ui_handler(State(state): State<Arc<Mutex<NodeState>>>) -> impl IntoResponse {
    let (handle, node_id) = {
        let guard = state.lock().unwrap();
        (guard.handle.clone(), guard.node_id.clone())
    };
    let html = WIKI_HTML
        .replace("__PIRATE_HANDLE__", &html_escape(&handle))
        .replace("__PIRATE_NODE_ID__", &html_escape(&node_id));
    Html(html)
}

pub async fn api_wiki_articles_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Query(query): Query<WikiQuery>,
) -> impl IntoResponse {
    let q_lower = query.q.unwrap_or_default().trim().to_lowercase();
    let cat_lower = query.category.unwrap_or_default().trim().to_lowercase();

    let guard = state.lock().unwrap();
    let prefs = crate::apps::curation::load_prefs(&guard.vault);
    let recs = guard
        .vault
        .get_app_records(APP_ID, "revision", 1000)
        .unwrap_or_default();

    let mut seen_slugs = HashSet::new();
    let mut articles = Vec::new();
    for rec in recs {
        let a_pk = to_hex(&rec.author_pubkey);
        if crate::apps::curation::is_user_blocked(&prefs, &a_pk, &rec.author_handle) {
            continue;
        }
        if !seen_slugs.insert(rec.record_key.clone()) {
            continue;
        }
        let Ok(wp) = serde_json::from_str::<WikiRevisionPayload>(&rec.payload_json) else {
            continue;
        };
        if !cat_lower.is_empty() && cat_lower != "all" && wp.category.to_lowercase() != cat_lower {
            continue;
        }
        if !q_lower.is_empty()
            && !wp.title.to_lowercase().contains(&q_lower)
            && !wp.markdown.to_lowercase().contains(&q_lower)
            && !wp.category.to_lowercase().contains(&q_lower)
        {
            continue;
        }
        let snippet: String = wp.markdown.chars().take(180).collect();
        articles.push(serde_json::json!({
            "slug": rec.record_key,
            "title": wp.title,
            "category": wp.category,
            "snippet": snippet,
            "last_editor": rec.author_handle,
            "updated_at": rec.created_at,
        }));
    }

    Json(serde_json::json!({ "articles": articles }))
}

pub async fn api_wiki_article_detail_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Path(raw_slug): Path<String>,
) -> Response {
    let slug = slugify_wiki(&raw_slug);
    let guard = state.lock().unwrap();
    let recs = guard
        .vault
        .get_app_records_by_key(APP_ID, "revision", &slug, 200)
        .unwrap_or_default();

    if recs.is_empty() {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Article not found", "slug": slug })),
        )
            .into_response();
    }

    let prefs = crate::apps::curation::load_prefs(&guard.vault);
    let mut revisions = Vec::new();
    for rec in recs {
        let a_pk = to_hex(&rec.author_pubkey);
        if crate::apps::curation::is_user_blocked(&prefs, &a_pk, &rec.author_handle) {
            continue;
        }
        if let Ok(wp) = serde_json::from_str::<WikiRevisionPayload>(&rec.payload_json) {
            revisions.push(serde_json::json!({
                "id": to_hex(&rec.id),
                "title": wp.title,
                "category": wp.category,
                "summary": wp.summary,
                "markdown": wp.markdown,
                "author_handle": rec.author_handle,
                "author_pubkey": to_hex(&rec.author_pubkey),
                "created_at": rec.created_at,
            }));
        }
    }

    let Some(latest) = revisions.first().cloned() else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Article not found or hidden by local block list" })),
        )
            .into_response();
    };
    Json(serde_json::json!({
        "slug": slug,
        "article": latest,
        "revision_count": revisions.len(),
        "revisions": revisions,
    }))
    .into_response()
}

pub async fn api_wiki_edit_article_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Path(raw_slug): Path<String>,
    Json(body): Json<EditArticleRequest>,
) -> Response {
    let title = body.title.trim();
    if title.is_empty() || body.markdown.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Article title and Markdown content are required" })),
        )
            .into_response();
    }
    let slug = {
        let s = slugify_wiki(&raw_slug);
        if s.is_empty() {
            slugify_wiki(title)
        } else {
            s
        }
    };
    let category = if body.category.trim().is_empty() {
        "General".to_string()
    } else {
        body.category.trim().to_string()
    };
    let summary = if body.summary.trim().is_empty() {
        "Updated article".to_string()
    } else {
        body.summary.trim().to_string()
    };

    let rec = {
        let mut guard = state.lock().unwrap();
        let payload = WikiRevisionPayload {
            title: title.to_string(),
            category,
            summary,
            markdown: body.markdown.clone(),
        };
        let handle = guard.handle.clone();
        let r = AppRecord::new(
            APP_ID,
            "revision",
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
            "slug": slug,
            "revision_id": to_hex(&rec.id),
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
    async fn test_wiki_article_creation_and_revision_history() {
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
            "archivist".to_string(),
        )));

        let r1 = api_wiki_edit_article_handler(
            State(Arc::clone(&state)),
            Path("mesh_networking".to_string()),
            Json(EditArticleRequest {
                title: "Mesh Networking".to_string(),
                category: "Technology".to_string(),
                summary: "Initial article".to_string(),
                markdown: "# Mesh Networking\n\nNodes connect directly without central hubs.".to_string(),
            }),
        )
        .await;
        assert_eq!(r1.status(), StatusCode::CREATED);

        tokio::time::sleep(std::time::Duration::from_secs(1)).await;

        let r2 = api_wiki_edit_article_handler(
            State(Arc::clone(&state)),
            Path("mesh_networking".to_string()),
            Json(EditArticleRequest {
                title: "Mesh Networking".to_string(),
                category: "Technology".to_string(),
                summary: "Add BLAKE3 details".to_string(),
                markdown: "# Mesh Networking\n\nUses [[BLAKE3]] content addressing.".to_string(),
            }),
        )
        .await;
        assert_eq!(r2.status(), StatusCode::CREATED);

        let det = api_wiki_article_detail_handler(State(state), Path("mesh_networking".to_string())).await;
        assert_eq!(det.status(), StatusCode::OK);
        let db = axum::body::to_bytes(det.into_body(), usize::MAX).await.unwrap();
        let val: serde_json::Value = serde_json::from_slice(&db).unwrap();
        assert_eq!(val["revision_count"], 2);
        assert!(val["article"]["markdown"].as_str().unwrap().contains("[[BLAKE3]]"));
    }
}
