use crate::config::Config;
use crate::node_state::NodeState;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use pirate_block::{ChannelMessage, DirectoryManifest};
use pirate_pns::HandleClaim;
use pirate_storage::BlockStore;
use pirate_sync::VectorClock;
use pirate_transport::PeerAddress;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};
use tokio::time::{sleep, Duration};

#[derive(Debug, Serialize, Deserialize)]
pub struct SneakernetBundle {
    pub format_version: u32,
    pub timestamp: u64,
    pub source_node_id: String,
    pub seed_nodes: Vec<String>,
    pub peers: Vec<PeerAddress>,
    pub vector_clock: VectorClock,
    pub pns_claims: Vec<HandleClaim>,
    pub channel_messages: Vec<ChannelMessage>,
    pub blocks: Vec<pirate_block::Block>,
}

pub struct SneakernetEngine;

impl SneakernetEngine {
    /// Generates a compressed `.radio` bundle for specified handles (or all pinned handles if empty)
    pub fn create_bundle(
        state: &Arc<Mutex<NodeState>>,
        cfg: &Config,
        target_handles: Vec<String>,
        output_filename: &str,
    ) -> Result<String, Box<dyn std::error::Error>> {
        let (node_id, peers, all_claims, seeds, clock, channel_messages) = {
            let guard = state.lock().unwrap();
            let n_id = guard.node_id.clone();
            let p = guard.dht.get_closest_peers();
            let c = guard.vault.get_all_pns_claims().unwrap_or_default();
            let s = cfg.seeds.bootstrap_nodes.clone();
            let clk = guard.clock.clone();
            let msgs = guard.vault.get_recent_messages(200).unwrap_or_default();
            (n_id, p, c, s, clk, msgs)
        };

        // Select explicit target handles or all active vault PNS claims
        let claims_to_export: Vec<HandleClaim> = if target_handles.is_empty() {
            all_claims
        } else {
            all_claims
                .into_iter()
                .filter(|c| target_handles.contains(&c.handle))
                .collect()
        };

        // Retrieve site payload blocks corresponding to selected claims (including multi-file manifests)
        let mut blocks = Vec::new();
        {
            let guard = state.lock().unwrap();
            for claim in &claims_to_export {
                if let Ok(root_block) = guard.vault.get_block(&claim.hash) {
                    if root_block.data.starts_with(DirectoryManifest::MAGIC) {
                        if let Ok(manifest) = DirectoryManifest::decode(&root_block.data) {
                            for entry in &manifest.entries {
                                if let Ok(file_block) = guard.vault.get_block(&entry.cid) {
                                    blocks.push(file_block);
                                }
                            }
                        }
                    }
                    blocks.push(root_block);
                }
            }
        }

        let bundle = SneakernetBundle {
            format_version: 2,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            source_node_id: node_id,
            seed_nodes: seeds,
            peers,
            vector_clock: clock,
            pns_claims: claims_to_export,
            channel_messages,
            blocks,
        };

        // Serialize to JSON, compress via Gzip, and seal with mandatory BLAKE3-AEAD encryption
        // so `.radio` sneakernet packs NEVER contain plaintext JSON on USB sticks or SD cards!
        let json_data = serde_json::to_vec(&bundle)?;
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&json_data)?;
        let compressed = encoder.finish()?;

        let link_key = pirate_block::derive_prlp_link_key(None);
        let sealed = pirate_block::seal_prlp_payload(&link_key, &compressed);
        fs::create_dir_all("./radio_out")?;
        let file_path = format!("./radio_out/{}", output_filename);
        let mut out_file = File::create(&file_path)?;
        out_file.write_all(b"PRB2")?;
        out_file.write_all(&sealed)?;
        out_file.flush()?;

        Ok(file_path)
    }

    /// Decrypts, decompresses (with a 64 MiB gzip-bomb cap), verifies, and ingresses a `.radio` BBS pack
    pub fn ingest_bundle<P: AsRef<Path>>(
        state: &Arc<Mutex<NodeState>>,
        path: P,
    ) -> Result<usize, Box<dyn std::error::Error>> {
        let mut raw_bytes = Vec::new();
        File::open(path)?
            .take(64 * 1024 * 1024)
            .read_to_end(&mut raw_bytes)?;

        if raw_bytes.len() < 4 || &raw_bytes[..4] != b"PRB2" {
            return Err("Rejected unencrypted or malformed .radio bundle (expected PRB2 AEAD format)".into());
        }
        let link_key = pirate_block::derive_prlp_link_key(None);
        let compressed = pirate_block::open_prlp_payload(&link_key, &raw_bytes[4..])
            .map_err(|_| "AEAD authentication failed on .radio bundle")?;

        let decoder = GzDecoder::new(compressed.as_slice());
        let mut decompressed_data = Vec::new();
        // Hard 64 MiB cap to defeat gzip-bomb OOM attacks
        decoder
            .take(64 * 1024 * 1024)
            .read_to_end(&mut decompressed_data)?;

        let bundle: SneakernetBundle = serde_json::from_slice(&decompressed_data)?;
        let mut ingressed_items = 0;

        let mut guard = state.lock().unwrap();

        // 1. Ingress bounded peer addresses into local DHT bridge (cap at 64 per bundle)
        for peer in bundle.peers.into_iter().take(64) {
            guard.dht.add_peer(peer);
        }

        // 2. Merge bounded vector clocks (skip oversized poisoned clock maps)
        if bundle.vector_clock.clock.len() <= 256 {
            guard.clock.merge(&bundle.vector_clock);
        }

        // 3. Ingress PNS claims (checking cryptographic validity, block list, and sequence freshness)
        for claim in bundle.pns_claims {
            if crate::apps::curation::is_author_blocked_in_vault(
                &guard.vault,
                &claim.owner_pubkey,
                &claim.handle,
            ) {
                continue;
            }
            let existing = guard.vault.resolve_pns_claim(&claim.handle).ok().flatten();
            if claim
                .validate_against_existing(existing.as_ref(), 3)
                .is_ok()
                && guard.vault.store_pns_claim(&claim).is_ok()
            {
                guard.pns.register_claim(claim);
                guard.tick_clock();
                ingressed_items += 1;
            }
        }

        // 4. Ingress channel messages (checking digital signatures, size limit & block list)
        for msg in bundle.channel_messages {
            if msg.content.len() <= 32 * 1024
                && !crate::apps::curation::is_author_blocked_in_vault(
                    &guard.vault,
                    &msg.author_pubkey,
                    &msg.author_handle,
                )
                && msg.verify().is_ok()
                && guard.vault.store_channel_message(&msg).is_ok()
            {
                guard.tick_clock();
                ingressed_items += 1;
            }
        }

        // 5. Ingress payload blocks into SQLite Vault (verifying BLAKE3 CID integrity)
        for block in bundle.blocks {
            if block.verify_cid().is_ok() && guard.vault.store_block(&block, false).is_ok() {
                ingressed_items += 1;
            }
        }

        Ok(ingressed_items)
    }
}

/// Background task checking for dropped .radio files
pub async fn run_sneakernet_worker(state: Arc<Mutex<NodeState>>, scan_interval_secs: u64) {
    let interval = scan_interval_secs.max(1);
    let processed_dir = Path::new("./radio_in/processed");
    let _ = fs::create_dir_all(processed_dir);

    loop {
        sleep(Duration::from_secs(interval)).await;

        if let Ok(entries) = fs::read_dir("./radio_in") {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file() && path.extension().and_then(|s| s.to_str()) == Some("radio") {
                    if let Some(file_name) = path.file_name() {
                        println!("[Sneakernet] Detected air-gap bundle: {:?}", file_name);
                        match SneakernetEngine::ingest_bundle(&state, &path) {
                            Ok(count) => {
                                println!(
                                    "[Sneakernet] Ingressed {} items from bundle. Archiving...",
                                    count
                                );
                                let dest = processed_dir.join(file_name);
                                if fs::rename(&path, &dest).is_err() {
                                    let _ = fs::remove_file(&path);
                                }
                            }
                            Err(e) => eprintln!("[Sneakernet] Failed to ingress bundle: {}", e),
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pirate_block::Block;
    use pirate_identity::SecureIdentity;
    use pirate_storage::{SqliteVault, VaultConfig};

    #[test]
    fn test_sneakernet_bundle_is_aead_encrypted_and_rejects_plaintext_gzip() {
        let vault_src = SqliteVault::new(VaultConfig {
            max_capacity_bytes: 2 * 1024 * 1024,
            db_path: ":memory:".to_string(),
        })
        .unwrap();
        let id_src = SecureIdentity::generate().unwrap();
        let pk_src = pirate_block::to_hex(&id_src.signing_key.verifying_key().to_bytes());
        let src_state = Arc::new(Mutex::new(NodeState::new(
            vault_src,
            pk_src,
            id_src,
            "airgap_sender".to_string(),
        )));

        let canary = b"CANARY_SECRET_RADIO_PAYLOAD_999";
        let block = Block::new(canary.to_vec()).unwrap();
        {
            let mut g = src_state.lock().unwrap();
            let claim = pirate_pns::HandleClaim::mine_genesis(
                "airgap_site".to_string(),
                &g.identity.signing_key,
                block.cid,
                4,
            );
            g.vault.store_block(&block, true).unwrap();
            g.vault.store_pns_claim(&claim).unwrap();
        }

        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let tmp_dir = std::env::temp_dir().join(format!("pirate_sneakernet_test_{}", ts));
        let _ = fs::create_dir_all(&tmp_dir);
        let out_name = format!("encrypted_pack_{}.radio", ts);

        let written_path = SneakernetEngine::create_bundle(
            &src_state,
            &Config::default(),
            vec!["airgap_site".to_string()],
            &out_name,
        )
        .unwrap();
        let raw_bytes = fs::read(&written_path).unwrap();

        // Must carry PRB2 encrypted magic header and ZERO plaintext leakage
        assert!(raw_bytes.starts_with(b"PRB2"), "Bundle must start with PRB2 AEAD header");
        assert!(
            !raw_bytes.windows(canary.len()).any(|w| w == canary),
            "Raw .radio bundle must NEVER expose plaintext payload bytes"
        );
        assert!(
            !raw_bytes.starts_with(&[0x1f, 0x8b]),
            "Bundle must not be raw unencrypted gzip"
        );

        // Fresh air-gapped node must cleanly decrypt and ingest the bundle
        let vault_dst = SqliteVault::new(VaultConfig {
            max_capacity_bytes: 2 * 1024 * 1024,
            db_path: ":memory:".to_string(),
        })
        .unwrap();
        let id_dst = SecureIdentity::generate().unwrap();
        let pk_dst = pirate_block::to_hex(&id_dst.signing_key.verifying_key().to_bytes());
        let dst_state = Arc::new(Mutex::new(NodeState::new(
            vault_dst,
            pk_dst,
            id_dst,
            "airgap_receiver".to_string(),
        )));

        let ingested = SneakernetEngine::ingest_bundle(&dst_state, &written_path).unwrap();
        assert!(ingested >= 1);
        let recovered = dst_state
            .lock()
            .unwrap()
            .vault
            .get_block(&block.cid)
            .expect("Encrypted bundle block must be recovered");
        assert_eq!(recovered.data, canary);

        // Forged unencrypted gzip JSON bundle MUST be rejected!
        let plaintext_path = tmp_dir.join("unencrypted_legacy.radio");
        {
            let f = File::create(&plaintext_path).unwrap();
            let mut enc = GzEncoder::new(f, Compression::default());
            enc.write_all(br#"{"peers":[],"vector_clock":{},"claims":[],"blocks":[],"channel_messages":[]}"#)
                .unwrap();
            enc.finish().unwrap();
        }
        assert!(
            SneakernetEngine::ingest_bundle(&dst_state, &plaintext_path).is_err(),
            "Unencrypted plaintext gzip .radio bundle MUST be rejected"
        );

        let _ = fs::remove_file(&written_path);
        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
