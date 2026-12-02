use crate::net::broadcast_event;
use crate::node_state::NodeState;
use pirate_block::{
    infer_mime_type, is_essential_file, to_hex, Block, DirectoryManifest, ManifestEntry,
};
use pirate_pns::HandleClaim;
use pirate_storage::BlockStore;
use pirate_transport::TransportEvent;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use tokio::time::{sleep, Duration};

/// Recursively collects all files in a directory relative to `base`
fn collect_files_recursive(dir: &Path, base: &Path) -> Vec<(String, Vec<u8>)> {
    let mut files = Vec::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                files.extend(collect_files_recursive(&path, base));
            } else if path.is_file() {
                if let Ok(rel) = path.strip_prefix(base) {
                    let rel_str = rel.to_string_lossy().replace('\\', "/");
                    if let Ok(data) = fs::read(&path) {
                        files.push((rel_str, data));
                    }
                }
            }
        }
    }
    files
}

/// Recursively collects root files, skipping any subdirectories that are independent domain sites
fn collect_root_site_files(root: &Path, current: &Path) -> Vec<(String, Vec<u8>)> {
    let mut files = Vec::new();
    if let Ok(entries) = fs::read_dir(current) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                // If this is a direct subfolder of root and contains its own index.html, it's an independent domain
                if current == root && path.join("index.html").is_file() {
                    continue;
                }
                files.extend(collect_root_site_files(root, &path));
            } else if path.is_file() {
                if let Ok(rel) = path.strip_prefix(root) {
                    let rel_str = rel.to_string_lossy().replace('\\', "/");
                    if let Ok(data) = fs::read(&path) {
                        files.push((rel_str, data));
                    }
                }
            }
        }
    }
    files
}

/// Bundles a site directory into a Merkle DirectoryManifest and updates/mines the PNS claim
async fn process_site_directory(
    domain: &str,
    raw_files: Vec<(String, Vec<u8>)>,
    state: &Arc<Mutex<NodeState>>,
) {
    if raw_files.is_empty() {
        return;
    }

    let has_index = raw_files.iter().any(|(p, _)| p == "index.html");
    if !has_index {
        return;
    }

    let mut manifest = DirectoryManifest::new("index.html");
    let mut file_blocks = Vec::new();

    for (rel_path, data) in raw_files {
        if let Ok(block) = Block::new(data) {
            let size = block.data.len() as u64;
            let mime = infer_mime_type(&rel_path).to_string();
            let essential = is_essential_file(&rel_path, size);

            manifest.add_entry(ManifestEntry {
                path: rel_path,
                cid: block.cid,
                size,
                mime_type: mime,
                is_essential: essential,
            });
            file_blocks.push((block, essential));
        }
    }

    manifest.entries.sort_by(|a, b| a.path.cmp(&b.path));

    let manifest_bytes = match manifest.encode() {
        Ok(b) => b,
        Err(e) => {
            eprintln!(
                "[SiteHost] Failed to encode directory manifest for '{}': {}",
                domain, e
            );
            return;
        }
    };

    let manifest_block = match Block::new(manifest_bytes) {
        Ok(b) => b,
        Err(e) => {
            eprintln!(
                "[SiteHost] Failed to hash directory manifest for '{}': {}",
                domain, e
            );
            return;
        }
    };

    let mut claim_to_announce = None;

    {
        let mut guard = state.lock().unwrap();

        // Store individual file blocks
        for (block, essential) in file_blocks {
            let _ = guard.vault.store_block(&block, essential);
        }

        // Store manifest block (always pinned)
        let _ = guard.vault.store_block(&manifest_block, true);

        let my_pubkey = guard.identity.signing_key.verifying_key().to_bytes();
        let existing_claim = guard.vault.resolve_pns_claim(domain).ok().flatten();

        match existing_claim {
            Some(existing) => {
                if existing.owner_pubkey == my_pubkey {
                    if existing.hash != manifest_block.cid {
                        match existing
                            .create_update(&guard.identity.signing_key, manifest_block.cid)
                        {
                            Ok(updated) => {
                                let _ = guard.vault.store_pns_claim(&updated);
                                guard.pns.register_claim(updated.clone());
                                guard.tick_clock();
                                let essential_count =
                                    manifest.entries.iter().filter(|e| e.is_essential).count();
                                println!(
                                    "[SiteHost] Domain '{}' (owned by @{}) updated! {} files ({} skeleton). Seq: {}, Root CID: {}...",
                                    domain,
                                    guard.handle,
                                    manifest.entries.len(),
                                    essential_count,
                                    updated.sequence,
                                    &to_hex(&updated.hash)[..8]
                                );
                                claim_to_announce = Some(updated);
                            }
                            Err(e) => eprintln!(
                                "[SiteHost] Failed to update domain '{}': {:?}",
                                domain, e
                            ),
                        }
                    }
                } else {
                    eprintln!(
                        "[SiteHost] Unauthorized: domain '{}' is owned by another identity!",
                        domain
                    );
                }
            }
            None => {
                // Mine Genesis Proof-of-Work claim for this new domain owned by the local identity
                println!(
                    "[SiteHost] New domain '{}' detected for @{}! Mining Proof-of-Work Genesis...",
                    domain, guard.handle
                );
                let new_claim = HandleClaim::mine_genesis(
                    domain.to_string(),
                    &guard.identity.signing_key,
                    manifest_block.cid,
                    3, // PoW difficulty
                );
                let _ = guard.vault.store_pns_claim(&new_claim);
                guard.pns.register_claim(new_claim.clone());
                guard.tick_clock();
                println!(
                    "[SiteHost] Successfully registered & signed new domain '{}' (Owner: @{}, Nonce: {}, Root CID: {}...)",
                    domain,
                    guard.handle,
                    new_claim.nonce,
                    &to_hex(&new_claim.hash)[..8]
                );
                claim_to_announce = Some(new_claim);
            }
        }
    }

    if let Some(claim) = claim_to_announce {
        let announce = TransportEvent::PnsClaimAnnounce { claim };
        broadcast_event(state, &announce).await;
    }
}

/// Background worker that monitors `./site_in` for multi-domain website hosting
pub async fn run_site_directory_watcher(state: Arc<Mutex<NodeState>>) {
    let site_dir = Path::new("./site_in");

    loop {
        sleep(Duration::from_secs(2)).await;

        if !site_dir.exists() {
            continue;
        }

        // Wait until an identity is actively signed in before publishing site claims
        let signed_in = {
            let guard = state.lock().unwrap();
            guard.signed_in
        };
        if !signed_in {
            continue;
        }

        // 1. Scan for domain subdirectories: ./site_in/<domain-name>/
        if let Ok(entries) = fs::read_dir(site_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    let index_file = path.join("index.html");
                    if index_file.is_file() {
                        let raw_name = entry.file_name().to_string_lossy().to_lowercase();
                        let domain: String = raw_name
                            .chars()
                            .filter(|c| c.is_alphanumeric() || *c == '-' || *c == '_')
                            .collect();

                        if !domain.is_empty() {
                            let files = collect_files_recursive(&path, &path);
                            process_site_directory(&domain, files, &state).await;
                        }
                    }
                }
            }
        }

        // 2. Scan for root files in ./site_in (bound to primary identity handle)
        let root_index = site_dir.join("index.html");
        if root_index.is_file() {
            let primary_handle = {
                let guard = state.lock().unwrap();
                guard.handle.clone()
            };
            let root_files = collect_root_site_files(site_dir, site_dir);
            process_site_directory(&primary_handle, root_files, &state).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn test_collect_root_and_domain_separation() {
        let temp_dir = std::env::temp_dir().join(format!("test_site_watcher_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        // 1. Root site files
        fs::write(temp_dir.join("index.html"), b"<h1>Alice Personal Node</h1>").unwrap();
        let css_dir = temp_dir.join("css");
        fs::create_dir_all(&css_dir).unwrap();
        fs::write(css_dir.join("main.css"), b"body { color: red; }").unwrap();

        // 2. Domain 1: retro-arcade
        let arcade_dir = temp_dir.join("retro-arcade");
        fs::create_dir_all(&arcade_dir).unwrap();
        fs::write(arcade_dir.join("index.html"), b"<h1>Retro Arcade</h1>").unwrap();
        fs::write(arcade_dir.join("game.nes"), b"NES_DATA").unwrap();

        // 3. Domain 2: pirate-blog
        let blog_dir = temp_dir.join("pirate-blog");
        fs::create_dir_all(&blog_dir).unwrap();
        fs::write(blog_dir.join("index.html"), b"<h1>Pirate Blog</h1>").unwrap();

        // Collect root files (should only include index.html and css/main.css, NOT the domains)
        let root_files = collect_root_site_files(&temp_dir, &temp_dir);
        let root_paths: Vec<&str> = root_files.iter().map(|(p, _)| p.as_str()).collect();
        assert!(root_paths.contains(&"index.html"));
        assert!(root_paths.contains(&"css/main.css"));
        assert!(!root_paths.contains(&"retro-arcade/index.html"));
        assert!(!root_paths.contains(&"pirate-blog/index.html"));

        // Collect domain 1 files
        let arcade_files = collect_files_recursive(&arcade_dir, &arcade_dir);
        let arcade_paths: Vec<&str> = arcade_files.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(arcade_paths.len(), 2);
        assert!(arcade_paths.contains(&"index.html"));
        assert!(arcade_paths.contains(&"game.nes"));

        let _ = fs::remove_dir_all(&temp_dir);
    }
}
