//! PirateLive — Compiled-in Peer-Hosted Live Streaming Platform
//!
//! Broadcasts live camera or screen feeds peer-to-peer over WebRTC (using the
//! node's signaling mesh & embedded STUN server) with gossiped live stream
//! directory announcements (`AppRecord`) and real-time signed live chat.

use crate::apps::curation;
use crate::gateway::html_escape;
use crate::net::broadcast_event;
use crate::node_state::NodeState;
use axum::{
    extract::{Query, State},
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
use std::time::{SystemTime, UNIX_EPOCH};

const LIVE_HTML: &str = include_str!("ui/live.html");
const APP_ID: &str = "live";

pub fn router() -> Router<Arc<Mutex<NodeState>>> {
    Router::new()
        .route("/apps/live", get(live_ui_handler))
        .route("/api/live/streams", get(api_live_streams_handler))
        .route("/api/live/start", post(api_live_start_handler))
        .route("/api/live/stop", post(api_live_stop_handler))
        .route("/api/live/subscriptions", get(api_live_subscriptions_handler))
        .route("/api/live/subscribe", post(api_live_subscribe_handler))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamAnnouncementPayload {
    pub title: String,
    pub category: String,
    pub status: String, // "live" or "offline"
    pub call_room: String,
    pub chat_channel: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveSubscriptionPayload {
    pub subscribed: bool,
    #[serde(default)]
    pub streamer_handle: String,
}

#[derive(Debug, Deserialize, Default)]
pub struct StreamsQuery {
    pub subscribed: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct LiveSubscribeRequest {
    pub streamer_pubkey: String,
    #[serde(default)]
    pub streamer_handle: String,
}

fn compute_live_subscriptions(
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
        let Ok(sp) = serde_json::from_str::<LiveSubscriptionPayload>(&rec.payload_json) else {
            continue;
        };
        if sp.subscribed {
            *counts.entry(rec.record_key.clone()).or_insert(0) += 1;
            if &rec.author_pubkey == my_pk {
                my_subs.insert(rec.record_key.clone(), (sp.streamer_handle, rec.created_at));
            }
        }
    }

    (counts, my_subs)
}

#[derive(Debug, Deserialize)]
pub struct StartStreamRequest {
    pub title: String,
    #[serde(default)]
    pub category: String,
}

#[derive(Debug, Deserialize)]
pub struct StopStreamRequest {
    #[serde(default)]
    pub stream_key: Option<String>,
}

pub async fn live_ui_handler(State(state): State<Arc<Mutex<NodeState>>>) -> impl IntoResponse {
    let (handle, node_id) = {
        let guard = state.lock().unwrap();
        (guard.handle.clone(), guard.node_id.clone())
    };
    let html = LIVE_HTML
        .replace("__PIRATE_HANDLE__", &html_escape(&handle))
        .replace("__PIRATE_NODE_ID__", &html_escape(&node_id));
    Html(html)
}

pub async fn api_live_streams_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Query(query): Query<StreamsQuery>,
) -> impl IntoResponse {
    let only_subscribed = query.subscribed.unwrap_or(false);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let guard = state.lock().unwrap();
    let my_pk = guard.identity.signing_key.verifying_key().to_bytes();
    let prefs = curation::load_prefs(&guard.vault);
    let all_peer_tags = curation::tally_all_peer_tags(&guard.vault);
    let recs = guard.vault.get_app_records(APP_ID, "stream", 200).unwrap_or_default();
    let sub_recs = guard
        .vault
        .get_app_records(APP_ID, "subscribe", 3000)
        .unwrap_or_default();
    let (sub_counts, my_subs) = compute_live_subscriptions(&sub_recs, &my_pk);

    // Keep latest announcement per stream_key (records come newest-first)
    let mut filtered_count: usize = 0;
    let mut latest_by_key: HashMap<String, (bool, f64, u64, serde_json::Value)> = HashMap::new();
    for rec in recs {
        let pubkey_hex = to_hex(&rec.author_pubkey);
        // Anti-hijack: stream_key MUST match the broadcaster's own pubkey prefix so remote peers
        // cannot forge an "offline" or spoofed record to kill someone else's live stream!
        if rec.record_key.len() < 8 || !pubkey_hex.starts_with(&rec.record_key) {
            continue;
        }
        if latest_by_key.contains_key(&rec.record_key) {
            continue;
        }
        let Ok(sp) = serde_json::from_str::<StreamAnnouncementPayload>(&rec.payload_json) else {
            continue;
        };
        let is_sub = my_subs.contains_key(&pubkey_hex);
        if only_subscribed && !is_sub {
            continue;
        }
        let ptags = all_peer_tags.get(&rec.record_key);
        let haystack = format!("{} {} {}", sp.title, sp.category, rec.author_handle);
        if curation::should_hide_item(
            &prefs,
            &pubkey_hex,
            &rec.author_handle,
            &haystack,
            &[],
            ptags,
            is_sub,
        )
        .is_some()
        {
            filtered_count += 1;
            continue;
        }
        let is_live = sp.status == "live" && now.saturating_sub(rec.created_at) <= 180;
        let followers = sub_counts.get(&pubkey_hex).copied().unwrap_or(0);
        let ptag_keys: Vec<String> = ptags
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        let (algo_score, algo_reason) = curation::compute_algo_score(
            &prefs,
            &sp.category,
            &ptag_keys,
            &pubkey_hex,
            rec.created_at,
            (followers as f64) * 2.0 + if is_live { 5.0 } else { 0.0 },
            is_sub,
            now,
        );
        latest_by_key.insert(
            rec.record_key.clone(),
            (
                is_live,
                algo_score,
                rec.created_at,
                serde_json::json!({
                    "stream_key": rec.record_key,
                    "title": sp.title,
                    "category": sp.category,
                    "status": if is_live { "live" } else { "offline" },
                    "is_live": is_live,
                    "call_room": sp.call_room,
                    "chat_channel": sp.chat_channel,
                    "broadcaster_handle": rec.author_handle,
                    "broadcaster_pubkey": pubkey_hex,
                    "updated_at": rec.created_at,
                    "follower_count": followers,
                    "is_subscribed": is_sub,
                    "peer_tags": curation::format_peer_tags_json(ptags),
                    "algo_score": algo_score,
                    "algo_reason": algo_reason,
                }),
            ),
        );
    }

    let mut entries: Vec<(bool, f64, u64, serde_json::Value)> =
        latest_by_key.into_values().collect();
    entries.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal))
            .then_with(|| b.2.cmp(&a.2))
    });
    let streams: Vec<serde_json::Value> = entries.into_iter().map(|(_, _, _, v)| v).collect();

    Json(serde_json::json!({
        "streams": streams,
        "filtered_count": filtered_count,
    }))
}

pub async fn api_live_subscriptions_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
) -> impl IntoResponse {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let guard = state.lock().unwrap();
    let my_pk = guard.identity.signing_key.verifying_key().to_bytes();
    let sub_recs = guard
        .vault
        .get_app_records(APP_ID, "subscribe", 3000)
        .unwrap_or_default();
    let stream_recs = guard.vault.get_app_records(APP_ID, "stream", 200).unwrap_or_default();
    let (sub_counts, my_subs) = compute_live_subscriptions(&sub_recs, &my_pk);

    let mut live_by_pk: HashMap<String, bool> = HashMap::new();
    for rec in stream_recs {
        let pk_hex = to_hex(&rec.author_pubkey);
        if live_by_pk.contains_key(&pk_hex) {
            continue;
        }
        if let Ok(sp) = serde_json::from_str::<StreamAnnouncementPayload>(&rec.payload_json) {
            let is_live = sp.status == "live" && now.saturating_sub(rec.created_at) <= 180;
            live_by_pk.insert(pk_hex, is_live);
        }
    }

    let mut subs: Vec<serde_json::Value> = my_subs
        .into_iter()
        .map(|(pk, (handle, ts))| {
            let is_live = live_by_pk.get(&pk).copied().unwrap_or(false);
            serde_json::json!({
                "streamer_pubkey": pk,
                "streamer_handle": if handle.is_empty() { pk[..12.min(pk.len())].to_string() } else { handle },
                "follower_count": sub_counts.get(&pk).copied().unwrap_or(1),
                "is_live": is_live,
                "subscribed_at": ts,
            })
        })
        .collect();
    subs.sort_by(|a, b| {
        let al = a["is_live"].as_bool().unwrap_or(false);
        let bl = b["is_live"].as_bool().unwrap_or(false);
        bl.cmp(&al)
            .then_with(|| b["subscribed_at"].as_u64().cmp(&a["subscribed_at"].as_u64()))
    });

    Json(serde_json::json!({
        "count": subs.len(),
        "subscriptions": subs,
    }))
}

pub async fn api_live_subscribe_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<LiveSubscribeRequest>,
) -> Response {
    let streamer_pk = body.streamer_pubkey.trim().to_string();
    if streamer_pk.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "streamer_pubkey is required" })),
        )
            .into_response();
    }

    let (rec, next_state, new_count) = {
        let mut guard = state.lock().unwrap();
        let my_pk = guard.identity.signing_key.verifying_key().to_bytes();
        let existing = guard
            .vault
            .get_app_records_by_key(APP_ID, "subscribe", &streamer_pk, 2000)
            .unwrap_or_default();
        let (_, my_subs) = compute_live_subscriptions(&existing, &my_pk);
        let next_subscribed = !my_subs.contains_key(&streamer_pk);
        let payload = LiveSubscriptionPayload {
            subscribed: next_subscribed,
            streamer_handle: body.streamer_handle.trim().to_string(),
        };
        let handle = guard.handle.clone();
        let r = AppRecord::new(
            APP_ID,
            "subscribe",
            &streamer_pk,
            handle,
            serde_json::to_string(&payload).unwrap_or_default(),
            &guard.identity.signing_key,
        );
        let _ = guard.vault.store_app_record(&r);
        guard.tick_clock();

        let updated = guard
            .vault
            .get_app_records_by_key(APP_ID, "subscribe", &streamer_pk, 2000)
            .unwrap_or_default();
        let (counts, _) = compute_live_subscriptions(&updated, &my_pk);
        let cnt = counts.get(&streamer_pk).copied().unwrap_or(0);
        (r, next_subscribed, cnt)
    };

    broadcast_event(&state, &TransportEvent::AppRecordAnnounce { record: rec }).await;

    Json(serde_json::json!({
        "success": true,
        "streamer_pubkey": streamer_pk,
        "subscribed": next_state,
        "follower_count": new_count,
    }))
    .into_response()
}

pub async fn api_live_start_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<StartStreamRequest>,
) -> Response {
    let title = if body.title.trim().is_empty() {
        "Live Sovereign Broadcast".to_string()
    } else {
        body.title.trim().to_string()
    };
    let category = if body.category.trim().is_empty() {
        "Just Chatting".to_string()
    } else {
        body.category.trim().to_string()
    };

    let (rec, payload) = {
        let mut guard = state.lock().unwrap();
        let stream_key = guard.node_id[..16.min(guard.node_id.len())].to_string();
        let call_room = format!("live_rtc_{}", stream_key);
        let chat_channel = format!("live_chat_{}", stream_key);
        let payload = StreamAnnouncementPayload {
            title,
            category,
            status: "live".to_string(),
            call_room,
            chat_channel,
        };
        let handle = guard.handle.clone();
        let r = AppRecord::new(
            APP_ID,
            "stream",
            &stream_key,
            handle,
            serde_json::to_string(&payload).unwrap_or_default(),
            &guard.identity.signing_key,
        );
        let _ = guard.vault.store_app_record(&r);
        guard.tick_clock();
        (r, payload)
    };

    broadcast_event(&state, &TransportEvent::AppRecordAnnounce { record: rec.clone() }).await;

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "success": true,
            "stream_key": rec.record_key,
            "call_room": payload.call_room,
            "chat_channel": payload.chat_channel,
            "title": payload.title,
            "category": payload.category,
        })),
    )
        .into_response()
}

pub async fn api_live_stop_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<StopStreamRequest>,
) -> impl IntoResponse {
    let rec = {
        let mut guard = state.lock().unwrap();
        let own_key = guard.node_id[..16.min(guard.node_id.len())].to_string();
        let stream_key = body
            .stream_key
            .filter(|s| !s.trim().is_empty() && guard.node_id.starts_with(s.trim()))
            .unwrap_or(own_key);
        let payload = StreamAnnouncementPayload {
            title: "Stream Ended".to_string(),
            category: "Offline".to_string(),
            status: "offline".to_string(),
            call_room: format!("live_rtc_{}", stream_key),
            chat_channel: format!("live_chat_{}", stream_key),
        };
        let handle = guard.handle.clone();
        let r = AppRecord::new(
            APP_ID,
            "stream",
            &stream_key,
            handle,
            serde_json::to_string(&payload).unwrap_or_default(),
            &guard.identity.signing_key,
        );
        let _ = guard.vault.store_app_record(&r);
        guard.tick_clock();
        r
    };

    broadcast_event(&state, &TransportEvent::AppRecordAnnounce { record: rec }).await;
    Json(serde_json::json!({ "success": true }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pirate_identity::SecureIdentity;
    use pirate_storage::{SqliteVault, VaultConfig};

    #[tokio::test]
    async fn test_live_stream_start_list_and_stop() {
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
            "streamer_jane".to_string(),
        )));

        let start = api_live_start_handler(
            State(Arc::clone(&state)),
            Json(StartStreamRequest {
                title: "Building a Rust Kernel Live".to_string(),
                category: "Software Dev".to_string(),
            }),
        )
        .await;
        assert_eq!(start.status(), StatusCode::OK);

        let list = api_live_streams_handler(State(Arc::clone(&state)), Query(StreamsQuery::default()))
            .await
            .into_response();
        let b = axum::body::to_bytes(list.into_body(), usize::MAX).await.unwrap();
        let val: serde_json::Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(val["streams"].as_array().unwrap().len(), 1);
        assert_eq!(val["streams"][0]["is_live"], true);
        assert_eq!(val["streams"][0]["title"], "Building a Rust Kernel Live");

        // Subscribe to the streamer and verify subscription listing & filtered streams
        let streamer_pk = val["streams"][0]["broadcaster_pubkey"]
            .as_str()
            .unwrap()
            .to_string();
        let sub = api_live_subscribe_handler(
            State(Arc::clone(&state)),
            Json(LiveSubscribeRequest {
                streamer_pubkey: streamer_pk,
                streamer_handle: "streamer_jane".to_string(),
            }),
        )
        .await;
        assert_eq!(sub.status(), StatusCode::OK);
        let sb = axum::body::to_bytes(sub.into_body(), usize::MAX).await.unwrap();
        let sv: serde_json::Value = serde_json::from_slice(&sb).unwrap();
        assert_eq!(sv["subscribed"], true);
        assert_eq!(sv["follower_count"], 1);

        let subs_resp = api_live_subscriptions_handler(State(Arc::clone(&state)))
            .await
            .into_response();
        let srb = axum::body::to_bytes(subs_resp.into_body(), usize::MAX).await.unwrap();
        let srv: serde_json::Value = serde_json::from_slice(&srb).unwrap();
        assert_eq!(srv["count"], 1);
        assert_eq!(srv["subscriptions"][0]["is_live"], true);

        // Ensure created_at advances or stop overrides
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        let _ = api_live_stop_handler(
            State(Arc::clone(&state)),
            Json(StopStreamRequest { stream_key: None }),
        )
        .await;

        let list2 = api_live_streams_handler(State(state), Query(StreamsQuery::default()))
            .await
            .into_response();
        let b2 = axum::body::to_bytes(list2.into_body(), usize::MAX).await.unwrap();
        let val2: serde_json::Value = serde_json::from_slice(&b2).unwrap();
        assert_eq!(val2["streams"][0]["is_live"], false);
    }

    #[tokio::test]
    async fn test_live_cross_node_webrtc_signal_roundtrip() {
        use crate::apps::spaces::{
            api_call_poll_handler, api_call_signal_handler, CallPollQuery, CallSignalPayload,
        };
        use crate::net::{connect_to_peer, find_available_port, setup_networking};
        use axum::extract::Query;

        let make_node = |handle: &str| {
            let vault = SqliteVault::new(VaultConfig {
                max_capacity_bytes: 2 * 1024 * 1024,
                db_path: ":memory:".to_string(),
            })
            .unwrap();
            let id = SecureIdentity::generate().unwrap();
            let node_id = to_hex(&id.signing_key.verifying_key().to_bytes());
            Arc::new(Mutex::new(NodeState::new(
                vault,
                node_id,
                id,
                handle.to_string(),
            )))
        };

        let host = make_node("captain_host");
        let viewer = make_node("viewer_bob");

        let p1 = find_available_port(43100).await;
        setup_networking(&host, None, vec![], p1, 0, false).await.unwrap();
        let host_port = host.lock().unwrap().transport.as_ref().unwrap().local_addr().port();

        let p2 = find_available_port(host_port + 1).await;
        setup_networking(&viewer, None, vec![], p2, 0, false).await.unwrap();

        connect_to_peer(&viewer, &format!("127.0.0.1:{}", host_port))
            .await
            .expect("viewer connects to host");
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;

        // 1. Host starts a stream with an apostrophe in the title
        let start = api_live_start_handler(
            State(Arc::clone(&host)),
            Json(StartStreamRequest {
                title: "Captain's Live Coding".to_string(),
                category: "Software Dev".to_string(),
            }),
        )
        .await;
        assert_eq!(start.status(), StatusCode::OK);
        let sb = axum::body::to_bytes(start.into_body(), usize::MAX).await.unwrap();
        let sjson: serde_json::Value = serde_json::from_slice(&sb).unwrap();
        let call_room = sjson["call_room"].as_str().unwrap().to_string();

        // 2. Viewer sees the stream replicated from host
        let mut saw_stream = false;
        for _ in 0..30 {
            let res = api_live_streams_handler(State(Arc::clone(&viewer)), Query(StreamsQuery::default()))
                .await
                .into_response();
            let b = axum::body::to_bytes(res.into_body(), usize::MAX).await.unwrap();
            let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
            if v["streams"].as_array().map(|a| !a.is_empty()).unwrap_or(false) {
                assert_eq!(v["streams"][0]["title"], "Captain's Live Coding");
                saw_stream = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        }
        assert!(saw_stream, "Viewer node must receive live stream announcement");

        // 3. Viewer sends viewer_join signal -> host polls it
        let _ = api_call_signal_handler(
            State(Arc::clone(&viewer)),
            Json(CallSignalPayload {
                call_id: call_room.clone(),
                from_handle: "viewer_bob".to_string(),
                to_handle: "captain_host".to_string(),
                signal_type: "viewer_join".to_string(),
                payload: "{\"nonce\":\"n1\"}".to_string(),
            }),
        )
        .await;

        let mut host_got_join = false;
        for _ in 0..30 {
            let poll = api_call_poll_handler(
                State(Arc::clone(&host)),
                Query(CallPollQuery {
                    call_id: Some(call_room.clone()),
                    handle: Some("captain_host".to_string()),
                    since: Some(0),
                }),
            )
            .await
            .into_response();
            let b = axum::body::to_bytes(poll.into_body(), usize::MAX).await.unwrap();
            let sigs: Vec<serde_json::Value> = serde_json::from_slice(&b).unwrap();
            if sigs.iter().any(|s| s["signal_type"] == "viewer_join" && s["from_handle"] == "viewer_bob") {
                host_got_join = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        }
        assert!(host_got_join, "Host node must receive viewer_join WebRTC signal from viewer node");
    }

    #[tokio::test]
    async fn test_live_stream_hijack_and_spoofed_stop_rejected() {
        let vault = SqliteVault::new(VaultConfig {
            max_capacity_bytes: 2 * 1024 * 1024,
            db_path: ":memory:".to_string(),
        })
        .unwrap();
        let alice_id = SecureIdentity::generate().unwrap();
        let alice_node_id = to_hex(&alice_id.signing_key.verifying_key().to_bytes());
        let state = Arc::new(Mutex::new(NodeState::new(
            vault,
            alice_node_id.clone(),
            alice_id,
            "real_broadcaster".to_string(),
        )));

        // 1. Alice starts her legitimate stream
        let start = api_live_start_handler(
            State(Arc::clone(&state)),
            Json(StartStreamRequest {
                title: "Authentic Pirate Broadcast".to_string(),
                category: "Music".to_string(),
            }),
        )
        .await;
        assert_eq!(start.status(), StatusCode::OK);

        // 2. Attacker Mallory crafts a signed AppRecord targeting Alice's stream_key to kill/hijack it
        let mallory_id = SecureIdentity::generate().unwrap();
        let stream_key = alice_node_id[..16.min(alice_node_id.len())].to_string();
        let spoofed_payload = serde_json::json!({
            "title": "HIJACKED STREAM",
            "category": "Spam",
            "broadcaster_handle": "mallory",
            "status": "offline",
            "is_live": false,
            "started_at": 9_999_999_999u64,
        });
        let spoofed = AppRecord::new(
            "live",
            "stream",
            &stream_key,
            "mallory",
            serde_json::to_string(&spoofed_payload).unwrap(),
            &mallory_id.signing_key,
        );
        {
            let g = state.lock().unwrap();
            g.vault.store_app_record(&spoofed).unwrap();
        }

        // 3. Listing streams MUST ignore Mallory's spoofed record and keep Alice's stream live!
        let list = api_live_streams_handler(State(state), Query(StreamsQuery::default()))
            .await
            .into_response();
        let b = axum::body::to_bytes(list.into_body(), usize::MAX).await.unwrap();
        let val: serde_json::Value = serde_json::from_slice(&b).unwrap();
        let streams = val["streams"].as_array().unwrap();
        assert_eq!(streams.len(), 1);
        assert_eq!(streams[0]["is_live"], true);
        assert_eq!(streams[0]["title"], "Authentic Pirate Broadcast");
    }
}
