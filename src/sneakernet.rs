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

        // Serialize to JSON and compress via Gzip
        let json_data = serde_json::to_vec(&bundle)?;
        let file_path = format!("./radio_out/{}", output_filename);
        let out_file = File::create(&file_path)?;
        let mut encoder = GzEncoder::new(out_file, Compression::default());
        encoder.write_all(&json_data)?;
        encoder.finish()?;

        Ok(file_path)
    }

    /// Decompresses and ingresses a `.radio` BBS pack into local storage & routing tables
    pub fn ingest_bundle<P: AsRef<Path>>(
        state: &Arc<Mutex<NodeState>>,
        path: P,
    ) -> Result<usize, Box<dyn std::error::Error>> {
        let file = File::open(path)?;
        let mut decoder = GzDecoder::new(file);
        let mut decompressed_data = Vec::new();
        decoder.read_to_end(&mut decompressed_data)?;

        let bundle: SneakernetBundle = serde_json::from_slice(&decompressed_data)?;
        let mut ingressed_items = 0;

        let mut guard = state.lock().unwrap();

        // 1. Ingress peer addresses into local DHT bridge
        for peer in bundle.peers {
            guard.dht.add_peer(peer);
        }

        // 2. Merge vector clocks
        guard.clock.merge(&bundle.vector_clock);

        // 3. Ingress PNS claims (checking cryptographic validity and sequence freshness)
        for claim in bundle.pns_claims {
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

        // 4. Ingress channel messages (checking digital signatures)
        for msg in bundle.channel_messages {
            if msg.verify().is_ok() && guard.vault.store_channel_message(&msg).is_ok() {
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
