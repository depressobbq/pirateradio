use pirate_transport::PeerAddress;
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

fn current_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Debug, Clone)]
pub struct PeerHealth {
    pub address: PeerAddress,
    pub score: i32,
    pub fail_count: u32,
    pub last_seen: u64,
}

impl PeerHealth {
    pub fn new(address: PeerAddress) -> Self {
        Self {
            address,
            score: 50, // Initial baseline score
            fail_count: 0,
            last_seen: current_timestamp(),
        }
    }

    pub fn record_success(&mut self) {
        self.score = (self.score + 10).min(100);
        self.fail_count = 0;
        self.last_seen = current_timestamp();
    }

    pub fn record_failure(&mut self) -> bool {
        self.fail_count += 1;
        self.score = (self.score - 15).max(0);
        // Returns true if peer has hit bottom rank (candidate for hard eviction)
        self.score == 0
    }
}

#[derive(Debug, Clone)]
pub struct DhtBridge {
    pub node_id: String,
    peers: HashMap<PeerAddress, PeerHealth>,
    max_peers: usize,
}

impl DhtBridge {
    pub fn new(node_id: String) -> Self {
        Self {
            node_id,
            peers: HashMap::new(),
            max_peers: 256, // Default capacity threshold
        }
    }

    pub fn add_peer(&mut self, addr: PeerAddress) {
        if !self.peers.contains_key(&addr) {
            // If at capacity, prune the lowest-ranked peer first
            if self.peers.len() >= self.max_peers {
                self.prune_least_reliable();
            }
            self.peers.insert(addr.clone(), PeerHealth::new(addr));
        }
    }

    /// Returns a snapshot of all tracked peers sorted by health score descending.
    pub fn peer_health_snapshot(&self) -> Vec<PeerHealth> {
        let mut list: Vec<PeerHealth> = self.peers.values().cloned().collect();
        list.sort_by_key(|a| std::cmp::Reverse(a.score));
        list
    }

    pub fn record_success(&mut self, addr: &PeerAddress) {
        if let Some(peer) = self.peers.get_mut(addr) {
            peer.record_success();
        } else {
            // Enforce max_peers cap even when recording success for a brand-new peer
            self.add_peer(addr.clone());
            if let Some(peer) = self.peers.get_mut(addr) {
                peer.record_success();
            }
        }
    }

    pub fn record_failure(&mut self, addr: &PeerAddress) {
        let should_evict = if let Some(peer) = self.peers.get_mut(addr) {
            peer.record_failure()
        } else {
            false
        };

        if should_evict {
            println!("[DHT] Evicting peer '{}' (health score reached 0)", addr);
            self.peers.remove(addr);
        }
    }

    pub fn remove_peer(&mut self, addr: &PeerAddress) {
        self.peers.remove(addr);
    }

    pub fn get_closest_peers(&self) -> Vec<PeerAddress> {
        // Returns peers sorted by highest health score first
        let mut peer_list: Vec<&PeerHealth> = self.peers.values().collect();
        peer_list.sort_by_key(|a| std::cmp::Reverse(a.score));
        peer_list.into_iter().map(|p| p.address.clone()).collect()
    }

    pub fn prune_least_reliable(&mut self) {
        if let Some((worst_peer, _)) = self
            .peers
            .iter()
            .min_by_key(|(_, health)| (health.score, health.last_seen))
            .map(|(k, v)| (k.clone(), v.clone()))
        {
            println!(
                "[DHT] Pruning least reliable peer to free capacity: {}",
                worst_peer
            );
            self.peers.remove(&worst_peer);
        }
    }

    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    pub fn get_peer_score(&self, addr: &PeerAddress) -> Option<i32> {
        self.peers.get(addr).map(|p| p.score)
    }

    pub fn get_all_peer_health(&self) -> Vec<PeerHealth> {
        let mut peer_list: Vec<PeerHealth> = self.peers.values().cloned().collect();
        peer_list.sort_by_key(|p| std::cmp::Reverse(p.score));
        peer_list
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    #[test]
    fn test_peer_health_tracking() {
        let addr = PeerAddress::Tcp("127.0.0.1:9001".parse::<SocketAddr>().unwrap());
        let mut dht = DhtBridge::new("test_node".to_string());

        dht.add_peer(addr.clone());
        assert_eq!(dht.get_peer_score(&addr), Some(50));

        dht.record_success(&addr);
        assert_eq!(dht.get_peer_score(&addr), Some(60));

        dht.record_failure(&addr);
        assert_eq!(dht.get_peer_score(&addr), Some(45));
    }

    #[test]
    fn test_peer_sorting_by_score() {
        let addr1 = PeerAddress::Tcp("127.0.0.1:9001".parse::<SocketAddr>().unwrap());
        let addr2 = PeerAddress::Tcp("127.0.0.1:9002".parse::<SocketAddr>().unwrap());
        let mut dht = DhtBridge::new("test_node".to_string());

        dht.add_peer(addr1.clone());
        dht.add_peer(addr2.clone());

        dht.record_success(&addr2); // score 60
        dht.record_failure(&addr1); // score 35

        let peers = dht.get_closest_peers();
        assert_eq!(peers, vec![addr2, addr1]);
    }
}
