use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct VectorClock {
    pub clock: HashMap<String, u64>,
}

impl VectorClock {
    pub fn new() -> Self {
        Self {
            clock: HashMap::new(),
        }
    }

    pub fn increment(&mut self, node_id: &str) {
        *self.clock.entry(node_id.to_string()).or_insert(0) += 1;
    }

    pub fn set(&mut self, node_id: String, seq: u64) {
        self.clock.insert(node_id, seq);
    }

    pub fn get(&self, node_id: &str) -> Option<u64> {
        self.clock.get(node_id).copied()
    }

    pub fn merge(&mut self, other: &VectorClock) {
        for (node_id, &seq) in &other.clock {
            let current = self.clock.entry(node_id.clone()).or_insert(0);
            if seq > *current {
                *current = seq;
            }
        }
    }
}
