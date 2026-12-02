//! TreasureStash — Compiled-in Peer-Hosted File Sharing Service
//!
//! Stores uploaded files as immutable BLAKE3 blocks in the local vault,
//! announces file metadata via signed `AppRecord`s over the P2P mesh, serves
//! on-demand downloads with original filenames, and lets peers explicitly
//! pin & seed files to increase swarm redundancy.

use crate::apps::curation;
use crate::gateway::{detect_mime, html_escape};
use crate::net::broadcast_event;
use crate::node_state::NodeState;
use axum::{
    extract::{Multipart, Path, Query, State},
    http::{header, StatusCode},
    response::{Html, IntoResponse, Json, Response},
    routing::{get, post},
    Router,
};
use pirate_block::{infer_mime_type, parse_hex_32, to_hex, AppRecord};
use pirate_transport::TransportEvent;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

const STASH_HTML: &str = include_str!("ui/stash.html");
const APP_ID: &str = "stash";

pub fn router() -> Router<Arc<Mutex<NodeState>>> {
    Router::new()
        .route("/apps/stash", get(stash_ui_handler))
        .route("/api/stash/files", get(api_stash_files_handler))
        .route("/api/stash/upload", post(api_stash_upload_handler))
        .route("/api/stash/item/:id/seed", post(api_stash_seed_handler))
        .route("/api/stash/download/:cid/:filename", get(api_stash_download_handler))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StashFilePayload {
    pub title: String,
    pub filename: String,
    pub description: String,
    pub category: String,
    pub tags: Vec<String>,
    pub file_cid: String,
    pub size_bytes: usize,
    pub mime_type: String,
}

#[derive(Debug, Deserialize)]
pub struct StashQuery {
    pub q: Option<String>,
    pub category: Option<String>,
}

fn sanitize_filename(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("download.bin");
    let clean: String = base
        .chars()
        .filter(|c| c.is_alphanumeric() || matches!(*c, '.' | '-' | '_' | ' '))
        .collect();
    let trimmed = clean.trim();
    if trimmed.is_empty() {
        "download.bin".to_string()
    } else {
        trimmed.to_string()
    }
}

pub async fn stash_ui_handler(State(state): State<Arc<Mutex<NodeState>>>) -> impl IntoResponse {
    let (handle, node_id) = {
        let guard = state.lock().unwrap();
        (guard.handle.clone(), guard.node_id.clone())
    };
    let html = STASH_HTML
        .replace("__PIRATE_HANDLE__", &html_escape(&handle))
        .replace("__PIRATE_NODE_ID__", &html_escape(&node_id));
    Html(html)
}

pub async fn api_stash_files_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Query(query): Query<StashQuery>,
) -> impl IntoResponse {
    let q_lower = query.q.unwrap_or_default().trim().to_lowercase();
    let cat_lower = query.category.unwrap_or_default().trim().to_lowercase();

    let guard = state.lock().unwrap();
    let prefs = curation::load_prefs(&guard.vault);
    let all_peer_tags = curation::tally_all_peer_tags(&guard.vault);
    let file_recs = guard.vault.get_app_records(APP_ID, "file", 300).unwrap_or_default();
    let seed_recs = guard.vault.get_app_records(APP_ID, "seeder", 3000).unwrap_or_default();

    let mut seeders_by_cid: HashMap<String, HashSet<[u8; 32]>> = HashMap::new();
    for s in &seed_recs {
        seeders_by_cid
            .entry(s.record_key.clone())
            .or_default()
            .insert(s.author_pubkey);
    }

    let mut filtered_count: usize = 0;
    let mut files = Vec::new();
    for rec in file_recs {
        let Ok(fp) = serde_json::from_str::<StashFilePayload>(&rec.payload_json) else {
            continue;
        };
        let fid = to_hex(&rec.id);
        let author_pk_hex = to_hex(&rec.author_pubkey);
        let ptags = all_peer_tags.get(&fid);
        let haystack = format!("{} {} {} {}", fp.title, fp.filename, fp.description, rec.author_handle);
        if curation::should_hide_item(
            &prefs,
            &author_pk_hex,
            &rec.author_handle,
            &haystack,
            &fp.tags,
            ptags,
            false,
        )
        .is_some()
        {
            filtered_count += 1;
            continue;
        }
        if !cat_lower.is_empty() && cat_lower != "all" && fp.category.to_lowercase() != cat_lower {
            continue;
        }
        if !q_lower.is_empty()
            && !fp.title.to_lowercase().contains(&q_lower)
            && !fp.filename.to_lowercase().contains(&q_lower)
            && !fp.description.to_lowercase().contains(&q_lower)
            && !rec.author_handle.to_lowercase().contains(&q_lower)
            && !fp.tags.iter().any(|t| t.to_lowercase().contains(&q_lower))
        {
            continue;
        }
        let mut seed_set = seeders_by_cid.get(&fp.file_cid).cloned().unwrap_or_default();
        seed_set.insert(rec.author_pubkey);
        let is_cached_locally = parse_hex_32(&fp.file_cid)
            .map(|cid| guard.vault.has_block(&cid))
            .unwrap_or(false);
        let safe_fname = sanitize_filename(&fp.filename);

        files.push(serde_json::json!({
            "id": fid,
            "title": fp.title,
            "filename": safe_fname,
            "description": fp.description,
            "category": fp.category,
            "tags": fp.tags,
            "peer_tags": curation::format_peer_tags_json(ptags),
            "file_cid": fp.file_cid,
            "size_bytes": fp.size_bytes,
            "mime_type": fp.mime_type,
            "download_url": format!("/api/stash/download/{}/{}", fp.file_cid, safe_fname),
            "author_handle": rec.author_handle,
            "author_pubkey": author_pk_hex,
            "created_at": rec.created_at,
            "seeders": seed_set.len(),
            "cached_locally": is_cached_locally,
        }));
    }

    Json(serde_json::json!({ "files": files, "filtered_count": filtered_count }))
}

pub async fn api_stash_upload_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    mut multipart: Multipart,
) -> Response {
    let mut title = String::new();
    let mut description = String::new();
    let mut category = "General".to_string();
    let mut tags: Vec<String> = Vec::new();
    let mut filename = "upload.bin".to_string();
    let mut file_bytes: Option<Vec<u8>> = None;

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
            "file" => {
                if let Some(fname) = field.file_name() {
                    filename = sanitize_filename(fname);
                }
                if let Ok(b) = field.bytes().await {
                    if !b.is_empty() {
                        file_bytes = Some(b.to_vec());
                    }
                }
            }
            _ => {}
        }
    }

    let Some(bytes) = file_bytes else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "A non-empty file is required" })),
        )
            .into_response();
    };
    if title.is_empty() {
        title = filename.clone();
    }

    let detected = detect_mime(&bytes);
    let mime_type = if detected == "application/octet-stream" {
        infer_mime_type(&filename).to_string()
    } else {
        detected.to_string()
    };

    let (file_rec, cid_hex) = {
        let mut guard = state.lock().unwrap();
        let size_bytes = bytes.len();
        let (block, _chunks) = match crate::net::store_chunked_asset_for_node(
            &mut guard,
            bytes,
            &mime_type,
            true,
        ) {
            Ok(res) => res,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": e.to_string() })),
                )
                    .into_response()
            }
        };
        let cid = to_hex(&block.cid);

        let payload = StashFilePayload {
            title,
            filename: filename.clone(),
            description,
            category,
            tags,
            file_cid: cid.clone(),
            size_bytes,
            mime_type,
        };
        let handle = guard.handle.clone();
        let rec = AppRecord::new(
            APP_ID,
            "file",
            &cid,
            handle,
            serde_json::to_string(&payload).unwrap_or_default(),
            &guard.identity.signing_key,
        );
        let _ = guard.vault.store_app_record(&rec);
        guard.tick_clock();
        (rec, cid)
    };

    broadcast_event(&state, &TransportEvent::AppRecordAnnounce { record: file_rec.clone() }).await;

    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "success": true,
            "id": to_hex(&file_rec.id),
            "file_cid": cid_hex,
            "download_url": format!("/api/stash/download/{}/{}", cid_hex, filename),
        })),
    )
        .into_response()
}

pub async fn api_stash_seed_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Path(id_hex): Path<String>,
) -> Response {
    let Some(id_bytes) = parse_hex_32(id_hex.trim()) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Invalid item ID" })),
        )
            .into_response();
    };

    let file_cid_hex = {
        let guard = state.lock().unwrap();
        let Some(rec) = guard.vault.get_app_record_by_id(&id_bytes).ok().flatten() else {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "File listing not found" })),
            )
                .into_response();
        };
        let Ok(fp) = serde_json::from_str::<StashFilePayload>(&rec.payload_json) else {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": "Corrupted file metadata" })),
            )
                .into_response();
        };
        fp.file_cid
    };

    let Some(cid_bytes) = parse_hex_32(&file_cid_hex) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Invalid file CID" })),
        )
            .into_response();
    };

    // Pull from peers in parallel across chunks if not already cached locally, then pin every block
    let Some(pinned_blocks) = crate::net::pin_asset_and_chunks(&state, cid_bytes).await else {
        return (
            StatusCode::GATEWAY_TIMEOUT,
            Json(serde_json::json!({ "error": "File block currently unreachable on swarm" })),
        )
            .into_response();
    };

    let seeder_rec = {
        let mut guard = state.lock().unwrap();
        let handle = guard.handle.clone();
        let rec = AppRecord::new(
            APP_ID,
            "seeder",
            &file_cid_hex,
            handle,
            serde_json::json!({ "blocks": pinned_blocks }).to_string(),
            &guard.identity.signing_key,
        );
        let _ = guard.vault.store_app_record(&rec);
        guard.tick_clock();
        rec
    };

    broadcast_event(&state, &TransportEvent::AppRecordAnnounce { record: seeder_rec }).await;

    Json(serde_json::json!({
        "success": true,
        "pinned": true,
        "file_cid": file_cid_hex,
        "blocks_pinned": pinned_blocks,
    }))
    .into_response()
}

pub async fn api_stash_download_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Path((cid_hex, filename)): Path<(String, String)>,
) -> Response {
    let Some(cid) = parse_hex_32(cid_hex.trim()) else {
        return (StatusCode::BAD_REQUEST, "Invalid BLAKE3 CID").into_response();
    };
    let safe_name = sanitize_filename(&filename);
    match crate::net::fetch_asset_bytes_on_demand(&state, cid).await {
        Some((data, mime_opt)) => {
            let mime = mime_opt.unwrap_or_else(|| infer_mime_type(&safe_name).to_string());
            let disp = format!("attachment; filename=\"{}\"", safe_name);
            (
                [
                    (header::CONTENT_TYPE, mime),
                    (header::CONTENT_DISPOSITION, disp),
                    (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
                ],
                data,
            )
                .into_response()
        }
        None => (StatusCode::GATEWAY_TIMEOUT, "File block unreachable from swarm").into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pirate_block::Block;
    use pirate_identity::SecureIdentity;
    use pirate_storage::{BlockStore, SqliteVault, VaultConfig};

    #[tokio::test]
    async fn test_stash_file_listing_seed_and_download() {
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
            "seeder_one".to_string(),
        )));

        let (item_id, cid) = {
            let mut guard = state.lock().unwrap();
            let block = Block::new(b"PK\x03\x04test-archive-bytes".to_vec()).unwrap();
            let cid = to_hex(&block.cid);
            guard.vault.store_block(&block, true).unwrap();
            let payload = StashFilePayload {
                title: "Linux Utility Pack".to_string(),
                filename: "utils.zip".to_string(),
                description: "Open-source offline utilities".to_string(),
                category: "Software".to_string(),
                tags: vec!["linux".to_string(), "tools".to_string()],
                file_cid: cid.clone(),
                size_bytes: block.data.len(),
                mime_type: "application/zip".to_string(),
            };
            let rec = AppRecord::new(
                APP_ID,
                "file",
                &cid,
                "seeder_one",
                serde_json::to_string(&payload).unwrap(),
                &guard.identity.signing_key,
            );
            guard.vault.store_app_record(&rec).unwrap();
            (to_hex(&rec.id), cid)
        };

        let list = api_stash_files_handler(
            State(Arc::clone(&state)),
            Query(StashQuery {
                q: Some("linux".to_string()),
                category: None,
            }),
        )
        .await
        .into_response();
        let lb = axum::body::to_bytes(list.into_body(), usize::MAX).await.unwrap();
        let val: serde_json::Value = serde_json::from_slice(&lb).unwrap();
        assert_eq!(val["files"].as_array().unwrap().len(), 1);
        assert_eq!(val["files"][0]["seeders"], 1);

        let seed = api_stash_seed_handler(State(Arc::clone(&state)), Path(item_id)).await;
        assert_eq!(seed.status(), StatusCode::OK);

        let dl = api_stash_download_handler(State(state), Path((cid, "utils.zip".to_string()))).await;
        assert_eq!(dl.status(), StatusCode::OK);
        assert!(dl
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("utils.zip"));
        let bytes = axum::body::to_bytes(dl.into_body(), usize::MAX).await.unwrap();
        assert_eq!(&bytes[..], b"PK\x03\x04test-archive-bytes");
    }
}
