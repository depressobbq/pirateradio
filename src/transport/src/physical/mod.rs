use pirate_block::{Block, RadioContainer};
use std::fs;
use std::path::Path;

pub fn scan_and_ingest_physical_files(in_dir: &Path, processed_dir: &Path) -> Vec<Block> {
    let mut ingested_blocks = Vec::new();
    let _ = fs::create_dir_all(in_dir);
    let _ = fs::create_dir_all(processed_dir);

    if let Ok(entries) = fs::read_dir(in_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() && path.extension().and_then(|s| s.to_str()) == Some("radio") {
                if let Ok(bytes) = fs::read(&path) {
                    if let Ok(container) = RadioContainer::decode(&bytes) {
                        for block in container.blocks {
                            ingested_blocks.push(block);
                        }
                        let file_name = path.file_name().unwrap_or_default();
                        let _ = fs::rename(&path, processed_dir.join(file_name));
                    }
                }
            }
        }
    }
    ingested_blocks
}
