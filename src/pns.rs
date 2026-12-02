use crate::net::broadcast_event;
use crate::node_state::NodeState;
use pirate_block::to_hex;
use pirate_identity::SecureIdentity;
use pirate_pns::HandleClaim;
use pirate_storage::BlockStore;
use pirate_transport::TransportEvent;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

pub async fn ensure_local_handle_claim(
    state: &Arc<Mutex<NodeState>>,
    handle: &str,
    identity: &SecureIdentity,
) {
    let existing_claim = {
        let guard = state.lock().unwrap();
        guard.vault.resolve_pns_claim(handle).ok().flatten()
    };

    match existing_claim {
        None => {
            println!(
                "[PNS] No existing claim found for handle '{}'. Mining initial Proof-of-Work Genesis...",
                handle
            );

            // Difficulty 3 requires 3 leading hex zeros in Sha256 output
            let target_difficulty = 3;

            // Ensure site directory and default index.html exist
            let site_dir = Path::new("./site_in");
            let index_path = site_dir.join("index.html");
            if !index_path.exists() {
                let default_content = format!(
                    "<!DOCTYPE html><html><head><title>{}</title></head><body><h1>Welcome to {}</h1><p>Sovereign P2P node active.</p></body></html>",
                    handle, handle
                );
                let _ = fs::write(&index_path, default_content);
            }

            // Generate unique block CID from local site content
            let site_content =
                fs::read(&index_path).unwrap_or_else(|_| b"<h1>Pirate Radio Node</h1>".to_vec());
            let initial_block = match pirate_block::Block::new(site_content) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("[PNS] Failed to create initial block: {}", e);
                    return;
                }
            };
            let initial_hash = initial_block.cid;

            let handle_claim = HandleClaim::mine_genesis(
                handle.to_string(),
                &identity.signing_key,
                initial_hash,
                target_difficulty,
            );

            {
                let mut guard = state.lock().unwrap();
                let _ = guard.vault.store_block(&initial_block, true);
                let _ = guard.vault.store_pns_claim(&handle_claim);
                guard.pns.register_claim(handle_claim.clone());
                guard.tick_clock();
                println!(
                    "[PNS] Successfully mined and signed genesis claim for handle '{}' (Nonce: {}, Seq: {}, Hash: {}...)",
                    handle,
                    handle_claim.nonce,
                    handle_claim.sequence,
                    &to_hex(&handle_claim.hash)[..8]
                );
            }

            // Announce signed genesis claim to network
            let announce_event = TransportEvent::PnsClaimAnnounce {
                claim: handle_claim,
            };
            broadcast_event(state, &announce_event).await;
        }
        Some(claim) => {
            let mut guard = state.lock().unwrap();
            guard.pns.register_claim(claim);
        }
    }
}
