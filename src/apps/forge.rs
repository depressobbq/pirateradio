//! PirateForge — Compiled-in Peer-Hosted Code Forge
//!
//! Stores source files as immutable BLAKE3 blocks in the local vault (fetched
//! on demand across peers) and signs repositories, commits, issues, comments,
//! and stars as `AppRecord`s gossiped over the P2P mesh.

use crate::gateway::html_escape;
use crate::net::broadcast_event;
use crate::node_state::NodeState;
use axum::{
    extract::{Path, Query, State},
    http::{header, StatusCode},
    response::{Html, IntoResponse, Json, Response},
    routing::{get, post},
    Router,
};
use pirate_block::{parse_hex_32, to_hex, AppRecord, Block};
use pirate_storage::BlockStore;
use pirate_transport::TransportEvent;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};

const FORGE_HTML: &str = include_str!("ui/forge.html");
const APP_ID: &str = "forge";

pub fn router() -> Router<Arc<Mutex<NodeState>>> {
    Router::new()
        .route("/apps/forge", get(forge_ui_handler))
        .route("/api/forge/repos", get(api_forge_repos_handler))
        .route("/api/forge/repos/create", post(api_forge_create_repo_handler))
        .route("/api/forge/repo/:repo_key", get(api_forge_repo_detail_handler))
        .route("/api/forge/repo/:repo_key/commit", post(api_forge_commit_handler))
        .route("/api/forge/repo/:repo_key/issues", post(api_forge_create_issue_handler))
        .route(
            "/api/forge/repo/:repo_key/issues/:issue_id/comment",
            post(api_forge_issue_comment_handler),
        )
        .route("/api/forge/repo/:repo_key/star", post(api_forge_star_handler))
        .route("/api/forge/file/:cid", get(api_forge_file_handler))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoPayload {
    pub name: String,
    pub slug: String,
    pub description: String,
    pub default_branch: String,
    pub license: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitFileEntry {
    pub path: String,
    pub cid: String,
    pub size: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitPayload {
    pub branch: String,
    pub message: String,
    pub parent_id: Option<String>,
    pub files: Vec<CommitFileEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssuePayload {
    pub title: String,
    pub body: String,
    pub labels: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssueCommentPayload {
    pub body: String,
    pub set_status: Option<String>, // "open" or "closed"
}

#[derive(Debug, Deserialize)]
pub struct RepoSearchQuery {
    pub q: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CreateRepoRequest {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub license: Option<String>,
    #[serde(default)]
    pub readme: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CommitFileInput {
    pub path: String,
    pub content: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateCommitRequest {
    #[serde(default)]
    pub branch: Option<String>,
    pub message: String,
    pub files: Vec<CommitFileInput>,
}

#[derive(Debug, Deserialize)]
pub struct CreateIssueRequest {
    pub title: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub labels: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct CreateIssueCommentRequest {
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub set_status: Option<String>,
}

fn slugify(raw: &str) -> String {
    raw.trim()
        .to_lowercase()
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .to_string()
}

pub async fn forge_ui_handler(State(state): State<Arc<Mutex<NodeState>>>) -> impl IntoResponse {
    let (handle, node_id) = {
        let guard = state.lock().unwrap();
        (guard.handle.clone(), guard.node_id.clone())
    };
    let html = FORGE_HTML
        .replace("__PIRATE_HANDLE__", &html_escape(&handle))
        .replace("__PIRATE_NODE_ID__", &html_escape(&node_id));
    Html(html)
}

pub async fn api_forge_repos_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Query(query): Query<RepoSearchQuery>,
) -> impl IntoResponse {
    let q_lower = query.q.unwrap_or_default().trim().to_lowercase();
    let guard = state.lock().unwrap();
    let prefs = crate::apps::curation::load_prefs(&guard.vault);
    let repo_recs = guard.vault.get_app_records(APP_ID, "repo", 200).unwrap_or_default();
    let commit_recs = guard.vault.get_app_records(APP_ID, "commit", 1000).unwrap_or_default();
    let issue_recs = guard.vault.get_app_records(APP_ID, "issue", 1000).unwrap_or_default();
    let star_recs = guard.vault.get_app_records(APP_ID, "star", 2000).unwrap_or_default();

    let mut commit_counts: HashMap<String, usize> = HashMap::new();
    for c in &commit_recs {
        *commit_counts.entry(c.record_key.clone()).or_insert(0) += 1;
    }
    let mut issue_counts: HashMap<String, usize> = HashMap::new();
    for i in &issue_recs {
        *issue_counts.entry(i.record_key.clone()).or_insert(0) += 1;
    }
    let mut stars_by_repo: HashMap<String, HashSet<[u8; 32]>> = HashMap::new();
    for s in &star_recs {
        stars_by_repo
            .entry(s.record_key.clone())
            .or_default()
            .insert(s.author_pubkey);
    }

    let mut seen_keys = HashSet::new();
    let mut repos = Vec::new();
    for rec in repo_recs {
        let owner_pk_hex = to_hex(&rec.author_pubkey);
        if crate::apps::curation::is_user_blocked(&prefs, &owner_pk_hex, &rec.author_handle) {
            continue;
        }
        if !seen_keys.insert(rec.record_key.clone()) {
            continue;
        }
        let Ok(payload) = serde_json::from_str::<RepoPayload>(&rec.payload_json) else {
            continue;
        };
        if !q_lower.is_empty()
            && !payload.name.to_lowercase().contains(&q_lower)
            && !payload.description.to_lowercase().contains(&q_lower)
            && !rec.author_handle.to_lowercase().contains(&q_lower)
        {
            continue;
        }
        let stars = stars_by_repo
            .get(&rec.record_key)
            .map(|s| s.len())
            .unwrap_or(0);
        repos.push(serde_json::json!({
            "id": to_hex(&rec.id),
            "repo_key": rec.record_key,
            "name": payload.name,
            "slug": payload.slug,
            "description": payload.description,
            "default_branch": payload.default_branch,
            "license": payload.license,
            "owner_handle": rec.author_handle,
            "owner_pubkey": to_hex(&rec.author_pubkey),
            "created_at": rec.created_at,
            "commits": commit_counts.get(&rec.record_key).copied().unwrap_or(0),
            "issues": issue_counts.get(&rec.record_key).copied().unwrap_or(0),
            "stars": stars,
        }));
    }

    Json(serde_json::json!({ "repos": repos }))
}

pub async fn api_forge_create_repo_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Json(body): Json<CreateRepoRequest>,
) -> Response {
    let clean_name = body.name.trim();
    let slug = slugify(clean_name);
    if slug.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Repository name is required" })),
        )
            .into_response();
    }

    let (repo_rec, init_commit_rec) = {
        let mut guard = state.lock().unwrap();
        let owner_handle = guard.handle.clone();
        let repo_key = format!("{}--{}", slugify(&owner_handle), slug);
        let license = body
            .license
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "GPL-3.0-or-later".to_string());

        let repo_payload = RepoPayload {
            name: clean_name.to_string(),
            slug: slug.clone(),
            description: body.description.trim().to_string(),
            default_branch: "main".to_string(),
            license: license.clone(),
        };
        let repo_json = serde_json::to_string(&repo_payload).unwrap_or_default();
        let repo_rec = AppRecord::new(
            APP_ID,
            "repo",
            &repo_key,
            &owner_handle,
            repo_json,
            &guard.identity.signing_key,
        );
        let _ = guard.vault.store_app_record(&repo_rec);

        // Seed initial README.md commit as a real BLAKE3 content-addressed block
        let readme_text = body.readme.filter(|s| !s.trim().is_empty()).unwrap_or_else(|| {
            format!(
                "# {}\n\n{}\n\n*Peer-hosted on PirateForge under {}*\n",
                clean_name,
                body.description.trim(),
                license
            )
        });
        let readme_block = Block::new(readme_text.into_bytes()).unwrap();
        let readme_cid = to_hex(&readme_block.cid);
        let readme_size = readme_block.data.len();
        let _ = guard.vault.store_block(&readme_block, true);

        let commit_payload = CommitPayload {
            branch: "main".to_string(),
            message: "Initial commit: add README.md".to_string(),
            parent_id: None,
            files: vec![CommitFileEntry {
                path: "README.md".to_string(),
                cid: readme_cid,
                size: readme_size,
            }],
        };
        let commit_rec = AppRecord::new(
            APP_ID,
            "commit",
            &repo_key,
            &owner_handle,
            serde_json::to_string(&commit_payload).unwrap_or_default(),
            &guard.identity.signing_key,
        );
        let _ = guard.vault.store_app_record(&commit_rec);
        guard.tick_clock();
        (repo_rec, commit_rec)
    };

    broadcast_event(&state, &TransportEvent::AppRecordAnnounce { record: repo_rec.clone() }).await;
    broadcast_event(&state, &TransportEvent::AppRecordAnnounce { record: init_commit_rec }).await;

    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "success": true,
            "repo_key": repo_rec.record_key,
            "id": to_hex(&repo_rec.id),
        })),
    )
        .into_response()
}

pub async fn api_forge_repo_detail_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Path(repo_key): Path<String>,
) -> Response {
    let guard = state.lock().unwrap();
    let repo_recs = guard
        .vault
        .get_app_records_by_key(APP_ID, "repo", &repo_key, 1)
        .unwrap_or_default();
    let Some(repo_rec) = repo_recs.into_iter().next() else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Repository not found" })),
        )
            .into_response();
    };
    let Ok(repo_payload) = serde_json::from_str::<RepoPayload>(&repo_rec.payload_json) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "Corrupted repository metadata" })),
        )
            .into_response();
    };

    // Reconstruct latest file tree by applying ONLY commits signed by the repo owner (anti-hijack)
    let mut commits_raw = guard
        .vault
        .get_app_records_by_key(APP_ID, "commit", &repo_key, 200)
        .unwrap_or_default();
    commits_raw.reverse();

    let mut file_tree: BTreeMap<String, CommitFileEntry> = BTreeMap::new();
    let mut commits_json = Vec::new();
    for c in &commits_raw {
        if c.author_pubkey != repo_rec.author_pubkey {
            continue;
        }
        if let Ok(cp) = serde_json::from_str::<CommitPayload>(&c.payload_json) {
            for f in &cp.files {
                file_tree.insert(f.path.clone(), f.clone());
            }
            commits_json.push(serde_json::json!({
                "id": to_hex(&c.id),
                "branch": cp.branch,
                "message": cp.message,
                "author_handle": c.author_handle,
                "author_pubkey": to_hex(&c.author_pubkey),
                "created_at": c.created_at,
                "files_changed": cp.files.len(),
                "files": cp.files,
            }));
        }
    }
    commits_json.reverse();

    // Assemble issues with their comments & latest open/closed state
    let issues_raw = guard
        .vault
        .get_app_records_by_key(APP_ID, "issue", &repo_key, 200)
        .unwrap_or_default();
    let mut issues_json = Vec::new();
    for iss in issues_raw {
        let Ok(ip) = serde_json::from_str::<IssuePayload>(&iss.payload_json) else {
            continue;
        };
        let iss_id = to_hex(&iss.id);
        let mut comments_raw = guard
            .vault
            .get_app_records_by_key(APP_ID, "issue_comment", &iss_id, 200)
            .unwrap_or_default();
        comments_raw.reverse();
        let mut status = "open".to_string();
        let mut comments_json = Vec::new();
        for cm in comments_raw {
            if let Ok(cmp) = serde_json::from_str::<IssueCommentPayload>(&cm.payload_json) {
                if let Some(ref st) = cmp.set_status {
                    if st == "open" || st == "closed" {
                        status = st.clone();
                    }
                }
                if !cmp.body.is_empty() || cmp.set_status.is_some() {
                    comments_json.push(serde_json::json!({
                        "id": to_hex(&cm.id),
                        "author_handle": cm.author_handle,
                        "body": cmp.body,
                        "set_status": cmp.set_status,
                        "created_at": cm.created_at,
                    }));
                }
            }
        }
        issues_json.push(serde_json::json!({
            "id": iss_id,
            "title": ip.title,
            "body": ip.body,
            "labels": ip.labels,
            "status": status,
            "author_handle": iss.author_handle,
            "created_at": iss.created_at,
            "comments": comments_json,
        }));
    }

    let stars_raw = guard
        .vault
        .get_app_records_by_key(APP_ID, "star", &repo_key, 1000)
        .unwrap_or_default();
    let star_pubkeys: HashSet<[u8; 32]> = stars_raw.into_iter().map(|s| s.author_pubkey).collect();
    let my_pk = guard.identity.signing_key.verifying_key().to_bytes();

    Json(serde_json::json!({
        "repo": {
            "id": to_hex(&repo_rec.id),
            "repo_key": repo_rec.record_key,
            "name": repo_payload.name,
            "slug": repo_payload.slug,
            "description": repo_payload.description,
            "default_branch": repo_payload.default_branch,
            "license": repo_payload.license,
            "owner_handle": repo_rec.author_handle,
            "owner_pubkey": to_hex(&repo_rec.author_pubkey),
            "created_at": repo_rec.created_at,
            "stars": star_pubkeys.len(),
            "starred_by_me": star_pubkeys.contains(&my_pk),
        },
        "files": file_tree.into_values().collect::<Vec<_>>(),
        "commits": commits_json,
        "issues": issues_json,
    }))
    .into_response()
}

pub async fn api_forge_commit_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Path(repo_key): Path<String>,
    Json(body): Json<CreateCommitRequest>,
) -> Response {
    if body.files.is_empty() || body.message.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Commit message and at least one file are required" })),
        )
            .into_response();
    }

    let commit_rec = {
        let mut guard = state.lock().unwrap();
        let existing_commits = guard
            .vault
            .get_app_records_by_key(APP_ID, "commit", &repo_key, 1)
            .unwrap_or_default();
        let parent_id = existing_commits.first().map(|c| to_hex(&c.id));

        let mut entries = Vec::new();
        for f in &body.files {
            let clean_path = f.path.trim().trim_start_matches('/').to_string();
            if clean_path.is_empty() || clean_path.contains("..") {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": format!("Invalid file path '{}'", f.path) })),
                )
                    .into_response();
            }
            let raw_bytes = f.content.as_bytes().to_vec();
            let size = raw_bytes.len();
            let (block, _chunks) = match crate::net::store_chunked_asset_for_node(
                &mut guard,
                raw_bytes,
                "text/plain; charset=utf-8",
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
            entries.push(CommitFileEntry {
                path: clean_path,
                cid,
                size,
            });
        }

        let payload = CommitPayload {
            branch: body
                .branch
                .filter(|b| !b.trim().is_empty())
                .unwrap_or_else(|| "main".to_string()),
            message: body.message.trim().to_string(),
            parent_id,
            files: entries,
        };
        let handle = guard.handle.clone();
        let rec = AppRecord::new(
            APP_ID,
            "commit",
            &repo_key,
            handle,
            serde_json::to_string(&payload).unwrap_or_default(),
            &guard.identity.signing_key,
        );
        let _ = guard.vault.store_app_record(&rec);
        guard.tick_clock();
        rec
    };

    broadcast_event(&state, &TransportEvent::AppRecordAnnounce { record: commit_rec.clone() }).await;

    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "success": true,
            "commit_id": to_hex(&commit_rec.id),
        })),
    )
        .into_response()
}

pub async fn api_forge_create_issue_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Path(repo_key): Path<String>,
    Json(body): Json<CreateIssueRequest>,
) -> Response {
    if body.title.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Issue title is required" })),
        )
            .into_response();
    }

    let issue_rec = {
        let mut guard = state.lock().unwrap();
        let payload = IssuePayload {
            title: body.title.trim().to_string(),
            body: body.body.trim().to_string(),
            labels: body.labels,
        };
        let handle = guard.handle.clone();
        let rec = AppRecord::new(
            APP_ID,
            "issue",
            &repo_key,
            handle,
            serde_json::to_string(&payload).unwrap_or_default(),
            &guard.identity.signing_key,
        );
        let _ = guard.vault.store_app_record(&rec);
        guard.tick_clock();
        rec
    };

    broadcast_event(&state, &TransportEvent::AppRecordAnnounce { record: issue_rec.clone() }).await;

    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "success": true,
            "issue_id": to_hex(&issue_rec.id),
        })),
    )
        .into_response()
}

pub async fn api_forge_issue_comment_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Path((_repo_key, issue_id)): Path<(String, String)>,
    Json(body): Json<CreateIssueCommentRequest>,
) -> Response {
    if body.body.trim().is_empty() && body.set_status.is_none() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Comment body or status change is required" })),
        )
            .into_response();
    }
    let comment_rec = {
        let mut guard = state.lock().unwrap();
        let payload = IssueCommentPayload {
            body: body.body.trim().to_string(),
            set_status: body.set_status,
        };
        let handle = guard.handle.clone();
        let rec = AppRecord::new(
            APP_ID,
            "issue_comment",
            &issue_id,
            handle,
            serde_json::to_string(&payload).unwrap_or_default(),
            &guard.identity.signing_key,
        );
        let _ = guard.vault.store_app_record(&rec);
        guard.tick_clock();
        rec
    };

    broadcast_event(&state, &TransportEvent::AppRecordAnnounce { record: comment_rec.clone() }).await;

    Json(serde_json::json!({
        "success": true,
        "comment_id": to_hex(&comment_rec.id),
    }))
    .into_response()
}

pub async fn api_forge_star_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Path(repo_key): Path<String>,
) -> impl IntoResponse {
    let star_rec = {
        let mut guard = state.lock().unwrap();
        let handle = guard.handle.clone();
        let rec = AppRecord::new(
            APP_ID,
            "star",
            &repo_key,
            handle,
            "{}".to_string(),
            &guard.identity.signing_key,
        );
        let _ = guard.vault.store_app_record(&rec);
        guard.tick_clock();
        rec
    };
    broadcast_event(&state, &TransportEvent::AppRecordAnnounce { record: star_rec }).await;
    Json(serde_json::json!({ "success": true }))
}

pub async fn api_forge_file_handler(
    State(state): State<Arc<Mutex<NodeState>>>,
    Path(cid_hex): Path<String>,
) -> Response {
    let Some(cid) = parse_hex_32(cid_hex.trim()) else {
        return (StatusCode::BAD_REQUEST, "Invalid BLAKE3 CID").into_response();
    };
    match crate::net::fetch_asset_bytes_on_demand(&state, cid).await {
        Some((data, _mime)) => (
            [
                (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            data,
        )
            .into_response(),
        None => (StatusCode::NOT_FOUND, "File block not found in swarm").into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pirate_identity::SecureIdentity;
    use pirate_storage::{SqliteVault, VaultConfig};

    fn test_state(handle: &str) -> Arc<Mutex<NodeState>> {
        let vault = SqliteVault::new(VaultConfig {
            max_capacity_bytes: 4 * 1024 * 1024,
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
    }

    #[tokio::test]
    async fn test_forge_repo_commit_issue_and_file_lifecycle() {
        let state = test_state("linus");

        // 1. Create repository
        let resp = api_forge_create_repo_handler(
            State(Arc::clone(&state)),
            Json(CreateRepoRequest {
                name: "pirate-kernel".to_string(),
                description: "Sovereign microkernel".to_string(),
                license: Some("GPL-3.0-or-later".to_string()),
                readme: None,
            }),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::CREATED);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let created: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let repo_key = created["repo_key"].as_str().unwrap().to_string();

        // 2. Commit source file
        let c_resp = api_forge_commit_handler(
            State(Arc::clone(&state)),
            Path(repo_key.clone()),
            Json(CreateCommitRequest {
                branch: Some("main".to_string()),
                message: "Add main.rs".to_string(),
                files: vec![CommitFileInput {
                    path: "src/main.rs".to_string(),
                    content: "fn main() { println!(\"Ahoy!\"); }\n".to_string(),
                }],
            }),
        )
        .await;
        assert_eq!(c_resp.status(), StatusCode::CREATED);

        // 3. Open issue & close via comment
        let i_resp = api_forge_create_issue_handler(
            State(Arc::clone(&state)),
            Path(repo_key.clone()),
            Json(CreateIssueRequest {
                title: "Add ARM64 support".to_string(),
                body: "Needs boot stub".to_string(),
                labels: vec!["enhancement".to_string()],
            }),
        )
        .await;
        assert_eq!(i_resp.status(), StatusCode::CREATED);
        let ib = axum::body::to_bytes(i_resp.into_body(), usize::MAX).await.unwrap();
        let issue_id = serde_json::from_slice::<serde_json::Value>(&ib).unwrap()["issue_id"]
            .as_str()
            .unwrap()
            .to_string();

        let cm_resp = api_forge_issue_comment_handler(
            State(Arc::clone(&state)),
            Path((repo_key.clone(), issue_id)),
            Json(CreateIssueCommentRequest {
                body: "Merged!".to_string(),
                set_status: Some("closed".to_string()),
            }),
        )
        .await;
        assert_eq!(cm_resp.status(), StatusCode::OK);

        // 4. Inspect repo detail & read committed file
        let det = api_forge_repo_detail_handler(State(Arc::clone(&state)), Path(repo_key)).await;
        assert_eq!(det.status(), StatusCode::OK);
        let db = axum::body::to_bytes(det.into_body(), usize::MAX).await.unwrap();
        let val: serde_json::Value = serde_json::from_slice(&db).unwrap();
        assert_eq!(val["commits"].as_array().unwrap().len(), 2);
        assert_eq!(val["files"].as_array().unwrap().len(), 2);
        assert_eq!(val["issues"][0]["status"], "closed");

        let main_cid = val["files"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["path"] == "src/main.rs")
            .unwrap()["cid"]
            .as_str()
            .unwrap()
            .to_string();
        let file_resp = api_forge_file_handler(State(state), Path(main_cid)).await;
        assert_eq!(file_resp.status(), StatusCode::OK);
        let fbytes = axum::body::to_bytes(file_resp.into_body(), usize::MAX).await.unwrap();
        assert_eq!(&fbytes[..], b"fn main() { println!(\"Ahoy!\"); }\n");
    }
}
