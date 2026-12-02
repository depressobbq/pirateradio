//! Bandwidth-Aware Multi-Transport Router (`src/transport/src/router.rs`)
//!
//! Multiplexes any number of heterogeneous secondary transports (KISS TNC / LoRa RNode,
//! Meshtastic, Hayes AT Dial-Up POTS Modem, Bluetooth RFCOMM, External Pipe plugins)
//! alongside the primary Encrypted TCP Mesh transport. Automatically filters traffic
//! on `LowBandwidth` links and merges all inbound events into a unified stream.

use crate::prlp::{is_low_bandwidth_eligible, BandwidthClass};
use crate::{PeerAddress, TransportAdapter, TransportEvent};
use serde::Serialize;
use std::sync::{Arc, Mutex};
use tokio::sync::broadcast;

#[derive(Debug, Clone, Serialize)]
pub struct TransportDescriptor {
    pub id: String,
    pub kind: String,
    pub target: String,
    pub bandwidth: String,
    pub mtu: usize,
    pub active: bool,
    pub encrypted: bool,
}

struct RegisteredLink {
    descriptor: TransportDescriptor,
    bandwidth_class: BandwidthClass,
    default_peer: PeerAddress,
    adapter: Arc<dyn TransportAdapter>,
    forward_task: tokio::task::AbortHandle,
}

pub struct TransportHub {
    links: Mutex<Vec<RegisteredLink>>,
    merged_tx: broadcast::Sender<TransportEvent>,
}

impl Default for TransportHub {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for TransportHub {
    fn drop(&mut self) {
        if let Ok(links) = self.links.lock() {
            for l in links.iter() {
                l.forward_task.abort();
            }
        }
    }
}

impl TransportHub {
    pub fn new() -> Self {
        let (merged_tx, _) = broadcast::channel(512);
        Self {
            links: Mutex::new(Vec::new()),
            merged_tx,
        }
    }

    /// Registers a secondary transport adapter and begins forwarding its inbound events
    /// into the node's unified event stream.
    #[allow(clippy::too_many_arguments)]
    pub async fn register(
        &self,
        id: impl Into<String>,
        kind: impl Into<String>,
        target: impl Into<String>,
        bandwidth_class: BandwidthClass,
        mtu: usize,
        default_peer: PeerAddress,
        adapter: Arc<dyn TransportAdapter>,
    ) {
        let mut rx = adapter.subscribe().await;
        let tx = self.merged_tx.clone();
        let handle = tokio::spawn(async move {
            while let Ok(ev) = rx.recv().await {
                let _ = tx.send(ev);
            }
        })
        .abort_handle();

        let id_str = id.into();
        let descriptor = TransportDescriptor {
            id: id_str.clone(),
            kind: kind.into(),
            target: target.into(),
            bandwidth: match bandwidth_class {
                BandwidthClass::HighBandwidth => "high".to_string(),
                BandwidthClass::LowBandwidth => "low".to_string(),
            },
            mtu,
            active: true,
            encrypted: true,
        };

        let mut links = self.links.lock().unwrap();
        // Replace any existing link with the same ID cleanly (aborting its old forwarder).
        links.retain(|existing| {
            if existing.descriptor.id == id_str {
                existing.forward_task.abort();
                false
            } else {
                true
            }
        });
        links.push(RegisteredLink {
            descriptor,
            bandwidth_class,
            default_peer,
            adapter,
            forward_task: handle,
        });
    }

    /// Unregisters and stops a secondary transport link by its `id`.
    pub fn unregister(&self, id: &str) -> bool {
        let mut links = self.links.lock().unwrap();
        let before = links.len();
        links.retain(|l| {
            if l.descriptor.id == id {
                l.forward_task.abort();
                false
            } else {
                true
            }
        });
        links.len() < before
    }

    pub fn subscribe(&self) -> broadcast::Receiver<TransportEvent> {
        self.merged_tx.subscribe()
    }

    /// Broadcasts `event` to all registered secondary transports, honoring slow-link traffic filters.
    pub async fn broadcast_secondary(&self, event: &TransportEvent) {
        let targets: Vec<(Arc<dyn TransportAdapter>, PeerAddress, BandwidthClass)> = {
            let links = self.links.lock().unwrap();
            links
                .iter()
                .map(|l| (Arc::clone(&l.adapter), l.default_peer.clone(), l.bandwidth_class))
                .collect()
        };

        for (adapter, peer, bw) in targets {
            if bw == BandwidthClass::LowBandwidth && !is_low_bandwidth_eligible(event) {
                continue;
            }
            let ev_clone = event.clone();
            tokio::spawn(async move {
                let _ = adapter.send_event(&peer, &ev_clone).await;
            });
        }
    }

    /// Returns descriptors for all registered secondary transports.
    pub fn list_descriptors(&self) -> Vec<TransportDescriptor> {
        let links = self.links.lock().unwrap();
        links.iter().map(|l| l.descriptor.clone()).collect()
    }

    /// Returns `true` if at least one secondary transport (LoRa, Meshtastic, Modem, Pipe, etc.) is active.
    pub fn has_secondary_links(&self) -> bool {
        let links = self.links.lock().unwrap();
        !links.is_empty()
    }

    /// Returns `true` if any registered secondary transport is classified as `LowBandwidth`.
    pub fn has_low_bandwidth_links(&self) -> bool {
        let links = self.links.lock().unwrap();
        links
            .iter()
            .any(|l| l.bandwidth_class == BandwidthClass::LowBandwidth)
    }
}
