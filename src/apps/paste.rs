//! DeadDrop — Compiled-in Peer-Hosted Code & Text Snippets Service
//!
//! Cryptographically signed code snippets, logs, configs, and notes replicated
//! across the Pirate Radio swarm. Supports syntax language tags, public vs.
//! unlisted direct-link pastes, optional expiry TTLs, one-click fork-to-editor,
//! and raw `text/plain` endpoints for `curl`/CLI pipelines.

use crate::gateway::html_escape;
use crate::net::broadcast_event;
use crate::node_state::NodeState;
use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Json, Response},
    routing::{get, post},
    Router,
};
use pirate_block::{to_hex, AppRecord};
use pirate_transport::TransportEvent;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

const PASTE_HTML: &str = include_str!("ui/paste.html");
const APP_ID: &str = "paste";
const MAX_PASTE_BYTES: usize = 2 * 1024 * 1024; // 2 MiB

pub fn router() -> Router<Arc<Mutex<NodeState>>> {
    Router::new()
        .route("/apps/paste", get(paste_ui_handler))
        .route("/api/paste/list", get(api_paste_list_handler))
        .route("/api/paste/create", post(api_paste_create_handler))
        .route("/api/paste/raw/:id", get(api_paste_raw_handler))
        .route("/api/paste/:id", get(api_paste_detail_handler))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PastePayload {
    pub title: String,
    pub language: String,
    pub content: String,
    #[serde(default)]
    pub unlisted: bool,
    #[serde(default)]
    pub expires_at: Option<u64>,
}

#[derive(Debug, Deserialize)]
pub struct PasteListQuery {
    pub q: Option<String>,
    pub lang: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CreatePasteRequest {
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub language: String,
    pub content: String,
    #[serde(default)]
    pub unlisted: bool,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn is_expired(expires_at: Option<u64>, now: u64) -> bool {
    matches!(expires_at, Some(exp) if exp > 0 && now >= exp)
}

fn parse_hex_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

pub async fn paste_ui_handler(State(state): State<Arc<Mutex<NodeState>>>) -> impl IntoResponse {
    let (handle, node_id) = {
        let guard = state.lock().unwrap();
        (guard.handle.clone(), guard.node_id.clone())
    };
    let html = PASTE_HTML
        .replace("__PIRATE_HANDLE__", &html_escape(&handle))
        .replace("__PIRATE_NODE_ID__", &html_escape(&node_id));
    Html(html)
}

pub async fn api_paste_list_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Query(query): Query<PasteListQuery>,
) -> impl IntoResponse {
    let q_lower = query.q.unwrap_or_default().trim().to_lowercase();
    let lang_lower = query.lang.unwrap_or_default().trim().to_lowercase();
    let now = now_secs();

    let guard = state.lock().unwrap();
    let prefs = crate::apps::curation::load_prefs(&guard.vault);
    let recs = guard
        .vault
        .get_app_records(APP_ID, "snippet", 500)
        .unwrap_or_default();

    let mut languages: HashSet<String> = HashSet::new();
    let mut pastes = Vec::new();

    for rec in recs {
        let author_pk = to_hex(&rec.author_pubkey);
        if crate::apps::curation::is_user_blocked(&prefs, &author_pk, &rec.author_handle) {
            continue;
        }
        let Ok(payload) = serde_json::from_str::<PastePayload>(&rec.payload_json) else {
            continue;
        };
        if payload.unlisted || is_expired(payload.expires_at, now) {
            continue;
        }
        let lang = if payload.language.trim().is_empty() {
            "text".to_string()
        } else {
            payload.language.trim().to_lowercase()
        };
        languages.insert(lang.clone());

        if !lang_lower.is_empty() && lang_lower != "all" && lang != lang_lower {
            continue;
        }
        if !q_lower.is_empty()
            && !payload.title.to_lowercase().contains(&q_lower)
            && !payload.content.to_lowercase().contains(&q_lower)
            && !rec.author_handle.to_lowercase().contains(&q_lower)
        {
            continue;
        }

        let preview: String = payload.content.lines().take(5).collect::<Vec<_>>().join("\n");
        let line_count = payload.content.lines().count().max(1);
        let id = to_hex(&rec.id);

        pastes.push(serde_json::json!({
            "id": id,
            "title": payload.title,
            "language": lang,
            "preview": preview,
            "size_bytes": payload.content.len(),
            "line_count": line_count,
            "expires_at": payload.expires_at,
            "author_handle": rec.author_handle,
            "author_key": to_hex(&rec.author_pubkey),
            "timestamp": rec.created_at,
            "raw_url": format!("/api/paste/raw/{}", id),
        }));
    }

    let mut lang_list: Vec<String> = languages.into_iter().collect();
    lang_list.sort();

    Json(serde_json::json!({
        "pastes": pastes,
        "languages": lang_list,
        "total": pastes.len(),
    }))
}

pub async fn api_paste_create_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(req): Json<CreatePasteRequest>,
) -> Response {
    if req.content.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Paste content cannot be empty" })),
        )
            .into_response();
    }
    if req.content.len() > MAX_PASTE_BYTES {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(serde_json::json!({ "error": "Paste exceeds 2 MiB limit" })),
        )
            .into_response();
    }

    let title = if req.title.trim().is_empty() {
        "Untitled Drop".to_string()
    } else {
        req.title.trim().to_string()
    };
    let language = if req.language.trim().is_empty() {
        "text".to_string()
    } else {
        req.language.trim().to_lowercase()
    };
    let expires_at = req.ttl_secs.filter(|&s| s > 0).map(|s| now_secs() + s);

    let payload = PastePayload {
        title,
        language,
        content: req.content,
        unlisted: req.unlisted,
        expires_at,
    };
    let payload_json = serde_json::to_string(&payload).unwrap_or_default();
    let visibility_key = if req.unlisted { "unlisted" } else { "public" };

    let record = {
        let mut guard = state.lock().unwrap();
        let handle = guard.handle.clone();
        let rec = AppRecord::new(
            APP_ID,
            "snippet",
            visibility_key,
            handle,
            payload_json,
            &guard.identity.signing_key,
        );
        if let Err(e) = guard.vault.store_app_record(&rec) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": format!("Storage error: {}", e) })),
            )
                .into_response();
        }
        guard.tick_clock();
        rec
    };

    let id = to_hex(&record.id);
    broadcast_event(&state, &TransportEvent::AppRecordAnnounce { record }).await;

    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "id": id,
            "unlisted": req.unlisted,
            "expires_at": expires_at,
            "raw_url": format!("/api/paste/raw/{}", id),
            "share_url": format!("/apps/paste?id={}", id),
        })),
    )
        .into_response()
}

pub async fn api_paste_detail_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Path(id): Path<String>,
) -> Response {
    let Some(id_bytes) = parse_hex_32(id.trim()) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Invalid paste ID" })),
        )
            .into_response();
    };

    let rec = {
        let guard = state.lock().unwrap();
        guard.vault.get_app_record_by_id(&id_bytes).ok().flatten()
    };

    let Some(rec) = rec else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Paste not found" })),
        )
            .into_response();
    };
    if rec.app_id != APP_ID || rec.kind != "snippet" {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Paste not found" })),
        )
            .into_response();
    }

    let Ok(payload) = serde_json::from_str::<PastePayload>(&rec.payload_json) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "Corrupt paste record" })),
        )
            .into_response();
    };

    if is_expired(payload.expires_at, now_secs()) {
        return (
            StatusCode::GONE,
            Json(serde_json::json!({ "error": "This DeadDrop has expired" })),
        )
            .into_response();
    }

    let id_hex = to_hex(&rec.id);
    Json(serde_json::json!({
        "id": id_hex,
        "title": payload.title,
        "language": payload.language,
        "content": payload.content,
        "unlisted": payload.unlisted,
        "expires_at": payload.expires_at,
        "size_bytes": payload.content.len(),
        "line_count": payload.content.lines().count().max(1),
        "author_handle": rec.author_handle,
        "author_key": to_hex(&rec.author_pubkey),
        "timestamp": rec.created_at,
        "raw_url": format!("/api/paste/raw/{}", id_hex),
    }))
    .into_response()
}

pub async fn api_paste_raw_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Path(id): Path<String>,
) -> Response {
    let Some(id_bytes) = parse_hex_32(id.trim()) else {
        return (StatusCode::BAD_REQUEST, "Invalid paste ID\n").into_response();
    };

    let rec = {
        let guard = state.lock().unwrap();
        guard.vault.get_app_record_by_id(&id_bytes).ok().flatten()
    };

    let Some(rec) = rec else {
        return (StatusCode::NOT_FOUND, "Paste not found\n").into_response();
    };
    if rec.app_id != APP_ID || rec.kind != "snippet" {
        return (StatusCode::NOT_FOUND, "Paste not found\n").into_response();
    }

    let Ok(payload) = serde_json::from_str::<PastePayload>(&rec.payload_json) else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Corrupt paste record\n").into_response();
    };

    if is_expired(payload.expires_at, now_secs()) {
        return (StatusCode::GONE, "This DeadDrop has expired\n").into_response();
    }

    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        "text/plain; charset=utf-8".parse().unwrap(),
    );
    (StatusCode::OK, headers, payload.content).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use pirate_identity::SecureIdentity;
    use pirate_storage::{SqliteVault, VaultConfig};

    #[tokio::test]
    async fn test_paste_create_raw_and_unlisted_filtering() {
        let vault = SqliteVault::new(VaultConfig {
            max_capacity_bytes: 2 * 1024 * 1024,
            db_path: ":memory:".to_string(),
        })
        .unwrap();
        let identity = SecureIdentity::generate().unwrap();
        let node_id = to_hex(&identity.signing_key.verifying_key().to_bytes());
        let state = Arc::new(Mutex::new(NodeState::new(
            vault,
            node_id,
            identity,
            "scribe".to_string(),
        )));

        // Store an already-expired paste directly to verify 410 GONE & list exclusion.
        let expired_id = {
            let guard = state.lock().unwrap();
            let expired_payload = PastePayload {
                title: "Burned Secret".to_string(),
                language: "text".to_string(),
                content: "Gone in the wind".to_string(),
                unlisted: false,
                expires_at: Some(1), // Unix epoch + 1s (long expired)
            };
            let rec = AppRecord::new(
                APP_ID,
                "snippet",
                "public",
                guard.handle.clone(),
                serde_json::to_string(&expired_payload).unwrap(),
                &guard.identity.signing_key,
            );
            guard.vault.store_app_record(&rec).unwrap();
            to_hex(&rec.id)
        };

        // 1. Create a public paste
        let pub_res = api_paste_create_handler(
            State(Arc::clone(&state)),
            Json(CreatePasteRequest {
                title: "Rust Hello".to_string(),
                language: "rust".to_string(),
                content: "fn main() {\n    println!(\"ahoy\");\n}\n".to_string(),
                unlisted: false,
                ttl_secs: None,
            }),
        )
        .await;
        assert_eq!(pub_res.status(), StatusCode::CREATED);
        let pub_body = axum::body::to_bytes(pub_res.into_body(), 1024 * 64)
            .await
            .unwrap();
        let pub_json: serde_json::Value = serde_json::from_slice(&pub_body).unwrap();
        let pub_id = pub_json["id"].as_str().unwrap().to_string();

        // 2. Create an unlisted paste
        let unl_res = api_paste_create_handler(
            State(Arc::clone(&state)),
            Json(CreatePasteRequest {
                title: "Hidden Coordinates".to_string(),
                language: "json".to_string(),
                content: "{\"lat\": 18.4, \"lon\": -77.1}".to_string(),
                unlisted: true,
                ttl_secs: None,
            }),
        )
        .await;
        assert_eq!(unl_res.status(), StatusCode::CREATED);
        let unl_body = axum::body::to_bytes(unl_res.into_body(), 1024 * 64)
            .await
            .unwrap();
        let unl_json: serde_json::Value = serde_json::from_slice(&unl_body).unwrap();
        let unl_id = unl_json["id"].as_str().unwrap().to_string();

        // 3. List should only contain the 1 public non-expired paste
        let list_res = api_paste_list_handler(
            State(Arc::clone(&state)),
            Query(PasteListQuery {
                q: None,
                lang: None,
            }),
        )
        .await
        .into_response();
        assert_eq!(list_res.status(), StatusCode::OK);
        let list_body = axum::body::to_bytes(list_res.into_body(), 1024 * 64)
            .await
            .unwrap();
        let list_json: serde_json::Value = serde_json::from_slice(&list_body).unwrap();
        assert_eq!(list_json["total"], 1);
        assert_eq!(list_json["pastes"][0]["id"], pub_id);

        // 4. Unlisted paste is directly readable via detail and raw endpoints
        let det_res = api_paste_detail_handler(State(Arc::clone(&state)), Path(unl_id.clone())).await;
        assert_eq!(det_res.status(), StatusCode::OK);

        let raw_res = api_paste_raw_handler(State(Arc::clone(&state)), Path(unl_id)).await;
        assert_eq!(raw_res.status(), StatusCode::OK);
        assert_eq!(
            raw_res
                .headers()
                .get(header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap(),
            "text/plain; charset=utf-8"
        );
        let raw_bytes = axum::body::to_bytes(raw_res.into_body(), 1024 * 64)
            .await
            .unwrap();
        assert_eq!(raw_bytes.as_ref(), b"{\"lat\": 18.4, \"lon\": -77.1}");

        // 5. Expired paste returns 410 GONE
        let exp_res = api_paste_detail_handler(State(state), Path(expired_id)).await;
        assert_eq!(exp_res.status(), StatusCode::GONE);
    }
}
