//! SoundWave — Compiled-in Peer-Hosted Audio & Music Platform
//!
//! Stores uploaded MP3/OGG/WAV/FLAC tracks and optional album artwork as BLAKE3
//! content-addressed blocks streamed with HTTP Range seeking via `/blob/:cid`,
//! while track metadata, likes, plays, and comments replicate via signed `AppRecord`s.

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
use pirate_block::{infer_mime_type, to_hex, AppRecord, Block};
use pirate_storage::BlockStore;
use pirate_transport::TransportEvent;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

const SOUND_HTML: &str = include_str!("ui/sound.html");
const APP_ID: &str = "sound";

pub fn router() -> Router<Arc<Mutex<NodeState>>> {
    Router::new()
        .route("/apps/sound", get(sound_ui_handler))
        .route("/api/sound/tracks", get(api_sound_tracks_handler))
        .route("/api/sound/upload", post(api_sound_upload_handler))
        .route("/api/sound/track/:id/like", post(api_sound_like_handler))
        .route("/api/sound/track/:id/play", post(api_sound_play_handler))
        .route("/api/sound/track/:id/comment", post(api_sound_comment_handler))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrackPayload {
    pub title: String,
    pub artist: String,
    pub album: String,
    pub genre: String,
    pub audio_cid: String,
    pub mime_type: String,
    pub size_bytes: usize,
    pub cover_cid: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrackCommentPayload {
    pub body: String,
}

#[derive(Debug, Deserialize)]
pub struct TracksQuery {
    pub q: Option<String>,
    pub genre: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct TrackCommentRequest {
    pub body: String,
}

pub async fn sound_ui_handler(State(state): State<Arc<Mutex<NodeState>>>) -> impl IntoResponse {
    let (handle, node_id) = {
        let guard = state.lock().unwrap();
        (guard.handle.clone(), guard.node_id.clone())
    };
    let html = SOUND_HTML
        .replace("__PIRATE_HANDLE__", &html_escape(&handle))
        .replace("__PIRATE_NODE_ID__", &html_escape(&node_id));
    Html(html)
}

pub async fn api_sound_tracks_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Query(query): Query<TracksQuery>,
) -> impl IntoResponse {
    let q_lower = query.q.unwrap_or_default().trim().to_lowercase();
    let genre_lower = query.genre.unwrap_or_default().trim().to_lowercase();

    let guard = state.lock().unwrap();
    let prefs = curation::load_prefs(&guard.vault);
    let all_peer_tags = curation::tally_all_peer_tags(&guard.vault);
    let track_recs = guard.vault.get_app_records(APP_ID, "track", 300).unwrap_or_default();
    let like_recs = guard.vault.get_app_records(APP_ID, "like", 3000).unwrap_or_default();
    let play_recs = guard.vault.get_app_records(APP_ID, "play", 5000).unwrap_or_default();
    let comment_recs = guard.vault.get_app_records(APP_ID, "comment", 2000).unwrap_or_default();

    let mut likes_map: HashMap<String, HashSet<[u8; 32]>> = HashMap::new();
    for l in &like_recs {
        likes_map
            .entry(l.record_key.clone())
            .or_default()
            .insert(l.author_pubkey);
    }
    let mut plays_map: HashMap<String, usize> = HashMap::new();
    for p in &play_recs {
        *plays_map.entry(p.record_key.clone()).or_insert(0) += 1;
    }
    let mut comments_map: HashMap<String, Vec<serde_json::Value>> = HashMap::new();
    for c in &comment_recs {
        let c_pk = to_hex(&c.author_pubkey);
        if curation::is_user_blocked(&prefs, &c_pk, &c.author_handle) {
            continue;
        }
        if let Ok(cp) = serde_json::from_str::<TrackCommentPayload>(&c.payload_json) {
            comments_map
                .entry(c.record_key.clone())
                .or_default()
                .push(serde_json::json!({
                    "id": to_hex(&c.id),
                    "author_handle": c.author_handle,
                    "body": cp.body,
                    "created_at": c.created_at,
                }));
        }
    }

    let mut filtered_count: usize = 0;
    let mut tracks = Vec::new();
    for rec in track_recs {
        let Ok(tp) = serde_json::from_str::<TrackPayload>(&rec.payload_json) else {
            continue;
        };
        let tid = to_hex(&rec.id);
        let author_pk_hex = to_hex(&rec.author_pubkey);
        let ptags = all_peer_tags.get(&tid);
        let haystack = format!("{} {} {} {}", tp.title, tp.artist, tp.album, rec.author_handle);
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
        if !genre_lower.is_empty() && genre_lower != "all" && tp.genre.to_lowercase() != genre_lower
        {
            continue;
        }
        if !q_lower.is_empty()
            && !tp.title.to_lowercase().contains(&q_lower)
            && !tp.artist.to_lowercase().contains(&q_lower)
            && !tp.album.to_lowercase().contains(&q_lower)
            && !tp.genre.to_lowercase().contains(&q_lower)
        {
            continue;
        }
        tracks.push(serde_json::json!({
            "id": tid,
            "title": tp.title,
            "artist": tp.artist,
            "album": tp.album,
            "genre": tp.genre,
            "audio_cid": tp.audio_cid,
            "audio_url": format!("/blob/{}", tp.audio_cid),
            "cover_url": tp.cover_cid.as_ref().map(|c| format!("/blob/{}", c)),
            "mime_type": tp.mime_type,
            "size_bytes": tp.size_bytes,
            "author_handle": rec.author_handle,
            "author_pubkey": author_pk_hex,
            "created_at": rec.created_at,
            "likes": likes_map.get(&tid).map(|s| s.len()).unwrap_or(0),
            "plays": plays_map.get(&tid).copied().unwrap_or(0),
            "comments": comments_map.get(&tid).cloned().unwrap_or_default(),
            "peer_tags": curation::format_peer_tags_json(ptags),
        }));
    }

    Json(serde_json::json!({ "tracks": tracks, "filtered_count": filtered_count }))
}

pub async fn api_sound_upload_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    mut multipart: Multipart,
) -> Response {
    let mut title = String::new();
    let mut artist = String::new();
    let mut album = String::new();
    let mut genre = "Electronic".to_string();
    let mut filename = "track.mp3".to_string();
    let mut audio_bytes: Option<Vec<u8>> = None;
    let mut cover_bytes: Option<Vec<u8>> = None;

    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or_default().to_string();
        match name.as_str() {
            "title" => {
                if let Ok(t) = field.text().await {
                    title = t.trim().to_string();
                }
            }
            "artist" => {
                if let Ok(a) = field.text().await {
                    artist = a.trim().to_string();
                }
            }
            "album" => {
                if let Ok(a) = field.text().await {
                    album = a.trim().to_string();
                }
            }
            "genre" => {
                if let Ok(g) = field.text().await {
                    if !g.trim().is_empty() {
                        genre = g.trim().to_string();
                    }
                }
            }
            "audio" | "file" => {
                if let Some(f) = field.file_name() {
                    filename = f.to_string();
                }
                if let Ok(b) = field.bytes().await {
                    if !b.is_empty() {
                        audio_bytes = Some(b.to_vec());
                    }
                }
            }
            "cover" => {
                if let Ok(b) = field.bytes().await {
                    if !b.is_empty() {
                        cover_bytes = Some(b.to_vec());
                    }
                }
            }
            _ => {}
        }
    }

    let Some(bytes) = audio_bytes else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Audio file is required" })),
        )
            .into_response();
    };
    let lower_ext = filename.to_lowercase();
    let detected = detect_mime(&bytes);
    let is_wav_or_flac =
        bytes.starts_with(b"RIFF") || bytes.starts_with(b"fLaC") || lower_ext.ends_with(".wav") || lower_ext.ends_with(".flac");
    if !detected.starts_with("audio/") && !is_wav_or_flac {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "Unsupported audio format. Upload MP3, OGG, WAV, or FLAC."
            })),
        )
            .into_response();
    }

    let mime_type = if detected.starts_with("audio/") {
        detected.to_string()
    } else if bytes.starts_with(b"fLaC") || lower_ext.ends_with(".flac") {
        "audio/flac".to_string()
    } else {
        infer_mime_type(&filename).to_string()
    };

    let (track_rec, audio_cid, cover_block_opt) = {
        let mut guard = state.lock().unwrap();
        let a_size = bytes.len();
        let (a_block, _chunks) =
            match crate::net::store_chunked_asset_for_node(&mut guard, bytes, &mime_type, true)
            {
                Ok(res) => res,
                Err(e) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({ "error": e.to_string() })),
                    )
                        .into_response()
                }
            };
        let a_cid = to_hex(&a_block.cid);

        let cover_block = cover_bytes.and_then(|cb| {
            if detect_mime(&cb).starts_with("image/") {
                Block::new(cb).ok().inspect(|b| {
                    let _ = guard.vault.store_block(b, true);
                })
            } else {
                None
            }
        });
        let cover_cid = cover_block.as_ref().map(|b| to_hex(&b.cid));

        let handle = guard.handle.clone();
        let payload = TrackPayload {
            title: if title.is_empty() { filename } else { title },
            artist: if artist.is_empty() { handle.clone() } else { artist },
            album,
            genre,
            audio_cid: a_cid.clone(),
            mime_type,
            size_bytes: a_size,
            cover_cid,
        };
        let rec = AppRecord::new(
            APP_ID,
            "track",
            &a_cid,
            handle,
            serde_json::to_string(&payload).unwrap_or_default(),
            &guard.identity.signing_key,
        );
        let _ = guard.vault.store_app_record(&rec);
        guard.tick_clock();
        (rec, a_cid, cover_block)
    };

    // Push only small album cover art (<= 2 MiB) so listings look crisp immediately;
    // the full audio track stays 100% on-demand when a peer hits Play via `/blob/:cid`.
    if let Some(cb) = cover_block_opt {
        if cb.data.len() <= crate::net::MAX_PUSH_BLOCK_BYTES {
            let cid_hex = to_hex(&cb.cid);
            let s_push = Arc::clone(&state);
            tokio::spawn(async move {
                broadcast_event(
                    &s_push,
                    &TransportEvent::BlockResponse {
                        request_id: format!("push:{}", cid_hex),
                        block: cb,
                    },
                )
                .await;
            });
        }
    }

    broadcast_event(&state, &TransportEvent::AppRecordAnnounce { record: track_rec.clone() }).await;

    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "success": true,
            "id": to_hex(&track_rec.id),
            "audio_cid": audio_cid,
            "audio_url": format!("/blob/{}", audio_cid),
        })),
    )
        .into_response()
}

pub async fn api_sound_like_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Path(track_id): Path<String>,
) -> impl IntoResponse {
    let rec = {
        let mut guard = state.lock().unwrap();
        let handle = guard.handle.clone();
        let r = AppRecord::new(
            APP_ID,
            "like",
            &track_id,
            handle,
            "{}".to_string(),
            &guard.identity.signing_key,
        );
        let _ = guard.vault.store_app_record(&r);
        guard.tick_clock();
        r
    };
    broadcast_event(&state, &TransportEvent::AppRecordAnnounce { record: rec }).await;
    Json(serde_json::json!({ "success": true }))
}

pub async fn api_sound_play_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Path(track_id): Path<String>,
) -> impl IntoResponse {
    let rec = {
        let guard = state.lock().unwrap();
        let handle = guard.handle.clone();
        let r = AppRecord::new(
            APP_ID,
            "play",
            &track_id,
            handle,
            "{}".to_string(),
            &guard.identity.signing_key,
        );
        let _ = guard.vault.store_app_record(&r);
        r
    };
    broadcast_event(&state, &TransportEvent::AppRecordAnnounce { record: rec }).await;
    Json(serde_json::json!({ "success": true }))
}

pub async fn api_sound_comment_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Path(track_id): Path<String>,
    Json(body): Json<TrackCommentRequest>,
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
        let r = AppRecord::new(
            APP_ID,
            "comment",
            &track_id,
            handle,
            serde_json::to_string(&TrackCommentPayload {
                body: body.body.trim().to_string(),
            })
            .unwrap_or_default(),
            &guard.identity.signing_key,
        );
        let _ = guard.vault.store_app_record(&r);
        guard.tick_clock();
        r
    };
    broadcast_event(&state, &TransportEvent::AppRecordAnnounce { record: rec.clone() }).await;
    Json(serde_json::json!({ "success": true, "id": to_hex(&rec.id) })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use pirate_identity::SecureIdentity;
    use pirate_storage::{SqliteVault, VaultConfig};

    #[tokio::test]
    async fn test_soundwave_track_like_play_and_comment() {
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
            "dj_mesh".to_string(),
        )));

        let tid = {
            let mut guard = state.lock().unwrap();
            let block = Block::new(b"ID3_test_audio_frame".to_vec()).unwrap();
            let cid = to_hex(&block.cid);
            guard.vault.store_block(&block, true).unwrap();
            let rec = AppRecord::new(
                APP_ID,
                "track",
                &cid,
                "dj_mesh",
                serde_json::to_string(&TrackPayload {
                    title: "Midnight Packet Loss".to_string(),
                    artist: "DJ Mesh".to_string(),
                    album: "Zero Hop".to_string(),
                    genre: "Synthwave".to_string(),
                    audio_cid: cid.clone(),
                    mime_type: "audio/mpeg".to_string(),
                    size_bytes: block.data.len(),
                    cover_cid: None,
                })
                .unwrap(),
                &guard.identity.signing_key,
            );
            guard.vault.store_app_record(&rec).unwrap();
            to_hex(&rec.id)
        };

        let _ = api_sound_like_handler(State(Arc::clone(&state)), Path(tid.clone())).await;
        let _ = api_sound_play_handler(State(Arc::clone(&state)), Path(tid.clone())).await;
        let _ = api_sound_comment_handler(
            State(Arc::clone(&state)),
            Path(tid),
            Json(TrackCommentRequest {
                body: "Banger synth bassline!".to_string(),
            }),
        )
        .await;

        let list = api_sound_tracks_handler(
            State(state),
            Query(TracksQuery {
                q: Some("midnight".to_string()),
                genre: None,
            }),
        )
        .await
        .into_response();
        let lb = axum::body::to_bytes(list.into_body(), usize::MAX).await.unwrap();
        let val: serde_json::Value = serde_json::from_slice(&lb).unwrap();
        assert_eq!(val["tracks"].as_array().unwrap().len(), 1);
        assert_eq!(val["tracks"][0]["likes"], 1);
        assert_eq!(val["tracks"][0]["plays"], 1);
        assert_eq!(val["tracks"][0]["comments"][0]["body"], "Banger synth bassline!");
    }
}
