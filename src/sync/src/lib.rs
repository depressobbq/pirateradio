pub mod dht;
pub mod vector_clock;

pub use dht::{DhtBridge, PeerHealth};
pub use vector_clock::VectorClock;

use pirate_block::Block;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SyncError {
    #[error("Spooler capacity reached")]
    SpoolerCapacityReached,
    #[error("Invalid clock state")]
    InvalidClockState,
}

pub struct MemorySpooler<T = Block> {
    capacity: usize,
    queue: Vec<T>,
}

impl<T> MemorySpooler<T> {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            queue: Vec::new(),
        }
    }

    pub fn spool_record(&mut self, record: T) -> Result<(), SyncError> {
        if self.queue.len() >= self.capacity {
            return Err(SyncError::SpoolerCapacityReached);
        }
        self.queue.push(record);
        Ok(())
    }

    pub fn flush(&mut self) -> Vec<T> {
        std::mem::take(&mut self.queue)
    }
}
