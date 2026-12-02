//! Compiled-in Peer-Hosted Applications (`src/apps`)
//!
//! All sovereign applications served by a Pirate Radio node live here, cleanly
//! decoupled from the pure P2P HTTP gateway in `src/gateway.rs`.

pub mod cove;
pub mod curation;
pub mod forge;
pub mod inbox;
pub mod live;
pub mod paste;
pub mod plank;
pub mod sound;
pub mod spaces;
pub mod stash;
pub mod tomatoes;
pub mod tortuga;
pub mod tube;
pub mod wiki;

use crate::node_state::NodeState;
use axum::{
    response::{IntoResponse, Json},
    routing::get,
    Router,
};
use serde::Serialize;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Serialize)]
pub struct SystemApp {
    pub id: &'static str,
    pub name: &'static str,
    pub tagline: &'static str,
    pub icon: &'static str,
    pub route: &'static str,
    pub category: &'static str,
}

/// Returns the catalog of all compiled-in peer-hosted system applications.
pub fn catalog() -> Vec<SystemApp> {
    vec![
        SystemApp {
            id: "spaces",
            name: "Swarm Spaces",
            tagline: "Encrypted P2P servers, text channels, WebRTC voice/video & DMs",
            icon: "💬",
            route: "/spaces",
            category: "Communication",
        },
        SystemApp {
            id: "inbox",
            name: "Unified Inbox & Mail",
            tagline: "One sovereign inbox for all platforms + E2EE <handle>@pirate.radio mail",
            icon: "📬",
            route: "/inbox",
            category: "Communication",
        },
        SystemApp {
            id: "tortuga",
            name: "Tortuga",
            tagline: "Sovereign town square microblogging & public dispatches",
            icon: "🦜",
            route: "/#tortuga",
            category: "Social",
        },
        SystemApp {
            id: "plank",
            name: "The Plank (LAN Bridge)",
            tagline: "Zero-port-forward P2P game hosting & TCP service tunnels",
            icon: "🎮",
            route: "/#plank",
            category: "Gaming & Tunnels",
        },
        SystemApp {
            id: "forge",
            name: "PirateForge",
            tagline: "Peer-hosted code forge: BLAKE3 source repos, commits, issues & stars",
            icon: "🐙",
            route: "/apps/forge",
            category: "Code Hosting",
        },
        SystemApp {
            id: "tube",
            name: "PirateTube",
            tagline: "Peer-hosted video platform: BLAKE3 uploads, HTTP Range streaming, subscriptions & comments",
            icon: "📺",
            route: "/apps/tube",
            category: "Video",
        },
        SystemApp {
            id: "live",
            name: "PirateLive",
            tagline: "Peer-hosted live streaming: WebRTC camera/screen broadcasts, subscriptions & live chat",
            icon: "🟣",
            route: "/apps/live",
            category: "Live Streaming",
        },
        SystemApp {
            id: "tomatoes",
            name: "Rotten Barnacles",
            tagline: "Peer-hosted reviews & ratings: everyone's a critic, zero paid shills",
            icon: "🐚",
            route: "/apps/tomatoes",
            category: "Reviews & Ratings",
        },
        SystemApp {
            id: "stash",
            name: "TreasureStash",
            tagline: "Peer-hosted file sharing: BLAKE3 drops, seeder pinning & direct downloads",
            icon: "📦",
            route: "/apps/stash",
            category: "File Sharing",
        },
        SystemApp {
            id: "cove",
            name: "The Cove",
            tagline: "Peer-hosted forums: community boards (c/boards), upvotes, downvotes & threaded comments",
            icon: "🏴‍☠️",
            route: "/apps/cove",
            category: "Forums",
        },
        SystemApp {
            id: "wiki",
            name: "PiratePedia",
            tagline: "Peer-hosted encyclopedia: collaborative articles, [[Wiki Links]] & signed revision history",
            icon: "📚",
            route: "/apps/wiki",
            category: "Knowledge",
        },
        SystemApp {
            id: "sound",
            name: "SoundWave",
            tagline: "Peer-hosted audio & music: streaming tracks, albums, cover art & timestamped comments",
            icon: "🎵",
            route: "/apps/sound",
            category: "Music & Audio",
        },
        SystemApp {
            id: "paste",
            name: "DeadDrop",
            tagline: "Peer-hosted text & code drops: signed snippets, unlisted links, TTL expiry & raw curl",
            icon: "📋",
            route: "/apps/paste",
            category: "Developer Tools",
        },
        SystemApp {
            id: "curation",
            name: "Filters & Algorithm",
            tagline: "Local-only content filters, collaborative peer tags, muted peers & one-click algorithm reset",
            icon: "🎛️",
            route: "/apps/curation",
            category: "Sovereign Curation",
        },
    ]
}

async fn api_apps_catalog_handler() -> impl IntoResponse {
    Json(serde_json::json!({
        "apps": catalog(),
    }))
}

/// Mounts all compiled-in peer-hosted system applications onto an Axum Router.
pub fn router() -> Router<Arc<Mutex<NodeState>>> {
    Router::new()
        .route("/api/apps", get(api_apps_catalog_handler))
        .merge(spaces::router())
        .merge(inbox::router())
        .merge(plank::router())
        .merge(tortuga::router())
        .merge(forge::router())
        .merge(tube::router())
        .merge(live::router())
        .merge(tomatoes::router())
        .merge(stash::router())
        .merge(cove::router())
        .merge(wiki::router())
        .merge(sound::router())
        .merge(paste::router())
        .merge(curation::router())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway::build_router;
    use pirate_block::to_hex;
    use pirate_identity::SecureIdentity;
    use pirate_storage::{SqliteVault, VaultConfig};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn http_req(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        json_body: Option<&str>,
    ) -> (u16, String) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = match json_body {
            Some(body) => format!(
                "{} {} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                method,
                path,
                body.len(),
                body
            ),
            None => format!(
                "{} {} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                method, path
            ),
        };
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf).to_string();
        let status = text
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        (status, text)
    }

    #[tokio::test]
    async fn test_stress_concurrent_http_load_across_all_apps() {
        let vault = SqliteVault::new(VaultConfig {
            max_capacity_bytes: 16 * 1024 * 1024,
            db_path: ":memory:".to_string(),
        })
        .unwrap();
        let id = SecureIdentity::generate().unwrap();
        let node_id = to_hex(&id.signing_key.verifying_key().to_bytes());
        let state = Arc::new(Mutex::new(NodeState::new(
            vault,
            node_id,
            id,
            "stresser".to_string(),
        )));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_router(Arc::clone(&state));
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // 1. Verify every app UI, unified shell/theme, inbox & catalog endpoint renders 200 OK
        let html_routes = [
            "/",
            "/portal",
            "/spaces",
            "/inbox",
            "/storage",
            "/search",
            "/apps/forge",
            "/apps/tube",
            "/apps/live",
            "/apps/tomatoes",
            "/apps/stash",
            "/apps/cove",
            "/apps/wiki",
            "/apps/sound",
            "/apps/paste",
            "/apps/curation",
        ];
        for route in html_routes {
            let (status, body) = http_req(addr, "GET", route, None).await;
            assert_eq!(status, 200, "GET {} failed with status {}", route, status);
            assert!(
                !body.contains("__PIRATE_HANDLE__"),
                "GET {} leaked unreplaced __PIRATE_HANDLE__ placeholder",
                route
            );
            assert!(
                body.contains("/ui/theme.css") && body.contains("/ui/shell.js"),
                "GET {} must include unified theme.css and shell.js",
                route
            );
        }
        let api_routes = [
            "/ui/theme.css",
            "/ui/shell.js",
            "/api/theme",
            "/api/apps",
            "/api/inbox",
            "/api/inbox/summary",
            "/api/curation/prefs",
            "/api/bridge/status",
            "/api/network/peers",
        ];
        for route in api_routes {
            let (status, _) = http_req(addr, "GET", route, None).await;
            assert_eq!(status, 200, "GET {} failed with status {}", route, status);
        }
        // Verify theme persistence POST + GET roundtrip
        let (th_post_status, _) = http_req(
            addr,
            "POST",
            "/api/theme",
            Some(r#"{"preset":"cyber","bg_mode":"preset","bg_preset":"aurora","scanlines":true}"#),
        )
        .await;
        assert_eq!(th_post_status, 200);
        let (th_get_status, th_body) = http_req(addr, "GET", "/api/theme", None).await;
        assert_eq!(th_get_status, 200);
        assert!(th_body.contains("\"cyber\"") && th_body.contains("\"customized\":true"));

        // 2. Spawn 12 concurrent workers performing mixed writes & reads across apps
        let mut workers = Vec::new();
        for w in 0..12 {
            workers.push(tokio::spawn(async move {
                // Create a DeadDrop paste
                let paste_body = serde_json::json!({
                    "title": format!("Stress Drop {}", w),
                    "language": "rust",
                    "content": format!("fn worker_{}() {{}}", w),
                    "unlisted": false
                })
                .to_string();
                let (st, _) = http_req(addr, "POST", "/api/paste/create", Some(&paste_body)).await;
                assert_eq!(st, 201, "paste create worker {}", w);

                // Create a Cove post
                let cove_body = serde_json::json!({
                    "community": "general",
                    "title": format!("Stress Thread {}", w),
                    "body": "Concurrent load check"
                })
                .to_string();
                let (st, _) = http_req(addr, "POST", "/api/cove/posts/create", Some(&cove_body)).await;
                assert_eq!(st, 201, "cove post worker {}", w);

                // Create a PiratePedia article
                let wiki_body = serde_json::json!({
                    "title": format!("Stress Article {}", w),
                    "category": "Benchmarks",
                    "summary": "Load test edit",
                    "markdown": format!("# Worker {}\n\nSee [[Stress_Article_0]].", w)
                })
                .to_string();
                let (st, _) = http_req(
                    addr,
                    "POST",
                    &format!("/api/wiki/article/stress_article_{}/edit", w),
                    Some(&wiki_body),
                )
                .await;
                assert_eq!(st, 201, "wiki edit worker {}", w);

                // Create a PirateForge repo
                let forge_body = serde_json::json!({
                    "name": format!("stress-repo-{}", w),
                    "description": "Stress test repository"
                })
                .to_string();
                let (st, _) = http_req(addr, "POST", "/api/forge/repos/create", Some(&forge_body)).await;
                assert_eq!(st, 201, "forge repo worker {}", w);

                // Create a Rotten Barnacles title
                let tom_body = serde_json::json!({
                    "title": format!("Stress Movie {}", w),
                    "media_type": "Movie",
                    "year": 2026,
                    "synopsis": "High-concurrency action thriller"
                })
                .to_string();
                let (st, _) = http_req(addr, "POST", "/api/tomatoes/titles/create", Some(&tom_body)).await;
                assert_eq!(st, 201, "tomatoes title worker {}", w);

                // Read endpoints concurrently
                for read_ep in [
                    "/api/paste/list",
                    "/api/cove/posts",
                    "/api/wiki/articles",
                    "/api/forge/repos",
                    "/api/tomatoes/titles",
                    "/api/stash/files",
                    "/api/sound/tracks",
                    "/api/tube/videos",
                    "/api/live/streams",
                    "/api/tortuga/feed",
                ] {
                    let (st, _) = http_req(addr, "GET", read_ep, None).await;
                    assert_eq!(st, 200, "GET {} failed during concurrent load", read_ep);
                }
            }));
        }

        for w in workers {
            w.await.unwrap();
        }

        // Verify persisted counts match all 12 workers
        let total_records = state
            .lock()
            .unwrap()
            .vault
            .get_recent_app_records(200)
            .unwrap()
            .len();
        assert!(
            total_records >= 60,
            "Expected at least 60 persisted records from 12 workers x 5 apps, got {}",
            total_records
        );

        server_handle.abort();
    }
}
