use pirate_block::{to_hex, UserProfile};
use pirate_identity::{LinkedDeviceBinding, SecureIdentity};
use pirate_pns::PnsRegistry;
use pirate_storage::SqliteVault;
use pirate_sync::{DhtBridge, VectorClock};
use pirate_transport::{TcpTransportAdapter, TransportHub};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebRtcSignalMessage {
    pub call_id: String,
    pub from_handle: String,
    pub to_handle: String,
    pub signal_type: String,
    pub payload: String,
    pub timestamp: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VoiceParticipantState {
    pub handle: String,
    pub avatar: String,
    pub video: bool,
    pub audio: bool,
    pub screen: bool,
    pub speaking: bool,
    pub session_id: String,
    pub last_seen_ms: u64,
}

/// Diagnostic telemetry snapshot for status reporting and web endpoints
#[derive(Debug, Clone)]
pub struct NodeStats {
    pub node_id: String,
    pub clock_state: String,
    pub block_count: usize,
    pub pns_claim_count: usize,
    pub transport_active: bool,
    pub vault_size_bytes: u64,
}

/// Central state model encapsulating storage, network identity,
/// DHT routing tables, and logical vector clocks.
pub struct NodeState {
    pub vault: SqliteVault,
    pub pns: PnsRegistry,
    pub node_id: String,
    pub identity: SecureIdentity,
    pub handle: String,
    pub identity_path: PathBuf,
    pub signed_in: bool,
    pub needs_onboarding: bool,
    pub locked_passphrase: bool,
    pub passphrase_protected: bool,
    pub saved_handle: Option<String>,
    pub linked_binding: Option<LinkedDeviceBinding>,
    pub pending_pairing: Option<crate::devices::PendingDevicePairing>,
    pub avatar: String,
    pub bio: String,
    pub custom_status: String,
    pub custom_font: String,
    pub custom_font_cid: String,
    pub name_animation: String,
    pub badge_style: String,
    pub is_public: bool,
    pub public_addr: Option<String>,
    pub anonymous_mode: bool,
    pub public_gateway: bool,
    pub started_at: u64,
    pub clock: VectorClock,
    pub transport: Option<Arc<TcpTransportAdapter>>,
    pub transport_hub: Arc<TransportHub>,
    pub acoustic_adapter: Option<Arc<pirate_transport::AcousticTransportAdapter>>,
    pub dht: DhtBridge,
    pub signals: VecDeque<WebRtcSignalMessage>,
    signal_dedup: VecDeque<(u64, u64)>,
    pub voice_rooms: HashMap<String, HashMap<String, VoiceParticipantState>>,
    pub bridge: Arc<crate::bridge::BridgeManager>,
}

impl NodeState {
    /// Initializes a new NodeState instance with an active SQLite vault and node identity.
    pub fn new(
        vault: SqliteVault,
        node_id: String,
        identity: SecureIdentity,
        handle: String,
    ) -> Self {
        let mut clock = VectorClock::new();
        clock.increment(&node_id);

        let pubkey = identity.signing_key.verifying_key().to_bytes();
        let (avatar, bio, custom_status, custom_font, custom_font_cid, name_animation, badge_style) = if let Ok(Some(prof)) = vault.get_user_profile(&pubkey) {
            (prof.avatar, prof.bio, prof.custom_status, prof.custom_font, prof.custom_font_cid, prof.name_animation, prof.badge_style)
        } else {
            let prof = UserProfile {
                pubkey,
                handle: handle.clone(),
                avatar: String::new(),
                bio: "Broadcasting sovereign P2P signals".to_string(),
                custom_status: String::new(),
                updated_at: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
                custom_font: String::new(),
                custom_font_cid: String::new(),
                name_animation: String::new(),
                badge_style: String::new(),
            };
            let _ = vault.store_user_profile(&prof);
            (prof.avatar, prof.bio, prof.custom_status, prof.custom_font, prof.custom_font_cid, prof.name_animation, prof.badge_style)
        };

        Self {
            vault,
            pns: PnsRegistry::new(),
            node_id: node_id.clone(),
            identity,
            handle,
            identity_path: PathBuf::from("node_identity.key"),
            signed_in: true,
            needs_onboarding: false,
            locked_passphrase: false,
            passphrase_protected: false,
            saved_handle: None,
            linked_binding: None,
            pending_pairing: None,
            avatar,
            bio,
            custom_status,
            custom_font,
            custom_font_cid,
            name_animation,
            badge_style,
            is_public: false,
            public_addr: None,
            anonymous_mode: false,
            public_gateway: false,
            started_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            clock,
            transport: None,
            transport_hub: Arc::new(TransportHub::new()),
            acoustic_adapter: None,
            dht: DhtBridge::new(node_id),
            signals: VecDeque::new(),
            signal_dedup: VecDeque::new(),
            voice_rooms: HashMap::new(),
            bridge: Arc::new(crate::bridge::BridgeManager::new()),
        }
    }

    /// Hot-swaps the active sovereign identity in memory (used by interactive onboarding & Sign In).
    pub fn switch_identity(
        &mut self,
        identity: SecureIdentity,
        handle: String,
        passphrase_protected: bool,
        bio_override: Option<String>,
        avatar_override: Option<String>,
    ) {
        let pubkey = identity.signing_key.verifying_key().to_bytes();
        let new_node_id = to_hex(&pubkey);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let existing = self.vault.get_user_profile(&pubkey).ok().flatten();
        let mut prof = existing.unwrap_or_else(|| UserProfile {
            pubkey,
            handle: handle.clone(),
            avatar: String::new(),
            bio: "Broadcasting sovereign P2P signals".to_string(),
            custom_status: String::new(),
            updated_at: now,
            custom_font: String::new(),
            custom_font_cid: String::new(),
            name_animation: String::new(),
            badge_style: String::new(),
        });

        prof.handle = handle.clone();
        if let Some(b) = bio_override {
            let trimmed = b.trim().to_string();
            if !trimmed.is_empty() {
                prof.bio = trimmed;
            }
        }
        if let Some(a) = avatar_override {
            let trimmed = a.trim().to_string();
            if !trimmed.is_empty() {
                prof.avatar = trimmed;
            }
        }
        prof.updated_at = now;
        let _ = self.vault.store_user_profile(&prof);

        self.identity = identity;
        self.node_id = new_node_id.clone();
        self.handle = handle;
        self.avatar = prof.avatar;
        self.bio = prof.bio;
        self.custom_status = prof.custom_status;
        self.custom_font = prof.custom_font;
        self.custom_font_cid = prof.custom_font_cid;
        self.name_animation = prof.name_animation;
        self.badge_style = prof.badge_style;
        self.signed_in = true;
        self.needs_onboarding = false;
        self.locked_passphrase = false;
        self.passphrase_protected = passphrase_protected;
        self.linked_binding = None;
        self.pending_pairing = None;
        self.clock.increment(&new_node_id);
    }

    /// Activates a delegated linked-device session (stores only the device key + public root binding).
    pub fn switch_to_linked_device(
        &mut self,
        device_identity: SecureIdentity,
        binding: LinkedDeviceBinding,
    ) {
        let handle = binding.root_handle.clone();
        self.switch_identity(device_identity, handle, false, None, None);
        self.linked_binding = Some(binding);
    }

    /// Returns the canonical root public key for this node (the linked root if running as a
    /// delegated device, otherwise this node's own public key).
    pub fn effective_root_pubkey(&self) -> String {
        self.linked_binding
            .as_ref()
            .map(|b| b.root_pubkey.clone())
            .unwrap_or_else(|| self.node_id.clone())
    }

    pub fn is_linked_device(&self) -> bool {
        self.linked_binding.is_some()
    }

    /// Signs out of the active identity, replacing the in-memory signing key with an ephemeral guest key.
    pub fn sign_out(
        &mut self,
        saved_handle: Option<String>,
        has_saved_key: bool,
        locked_passphrase: bool,
    ) {
        if let Ok(ephemeral) = SecureIdentity::generate() {
            let guest_pk = ephemeral.signing_key.verifying_key().to_bytes();
            self.identity = ephemeral;
            self.node_id = to_hex(&guest_pk);
        }
        self.handle = "signed_out".to_string();
        self.avatar.clear();
        self.bio.clear();
        self.custom_status.clear();
        self.custom_font.clear();
        self.custom_font_cid.clear();
        self.name_animation.clear();
        self.badge_style.clear();
        self.signed_in = false;
        self.needs_onboarding = !has_saved_key;
        self.locked_passphrase = locked_passphrase;
        self.passphrase_protected = false;
        self.saved_handle = saved_handle;
        self.linked_binding = None;
        self.pending_pairing = None;
    }

    /// Updates node user profile in memory and persists to SQLite vault
    #[allow(clippy::too_many_arguments)]
    pub fn update_profile(
        &mut self,
        new_handle: String,
        new_avatar: String,
        new_bio: String,
        new_status: String,
        new_font: String,
        new_font_cid: String,
        new_animation: String,
        new_badge_style: String,
    ) {
        let pubkey = self.identity.signing_key.verifying_key().to_bytes();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let prof = UserProfile {
            pubkey,
            handle: new_handle.clone(),
            avatar: new_avatar.clone(),
            bio: new_bio.clone(),
            custom_status: new_status.clone(),
            updated_at: now,
            custom_font: new_font.clone(),
            custom_font_cid: new_font_cid.clone(),
            name_animation: new_animation.clone(),
            badge_style: new_badge_style.clone(),
        };
        let _ = self.vault.store_user_profile(&prof);
        self.handle = new_handle;
        self.avatar = new_avatar;
        self.bio = new_bio;
        self.custom_status = new_status;
        self.custom_font = new_font;
        self.custom_font_cid = new_font_cid;
        self.name_animation = new_animation;
        self.badge_style = new_badge_style;
    }

    /// Increments the local vector clock for cause-and-effect tracking on state changes.
    pub fn tick_clock(&mut self) {
        self.clock.increment(&self.node_id);
    }

    /// Binds an active network transport layer to the node state.
    #[allow(dead_code)]
    pub fn set_transport(&mut self, adapter: Arc<TcpTransportAdapter>) {
        self.transport = Some(adapter);
    }

    /// Returns whether the P2P transport layer is currently connected.
    pub fn is_transport_active(&self) -> bool {
        self.transport.is_some()
    }

    /// Pushes a WebRTC signaling message into the bounded in-memory ring buffer and updates the
    /// live cross-room voice presence table (`voice_rooms`).
    ///
    /// Deduplicates only exact gossip-loop repeats within a short 1.5-second window so repeated
    /// presence heartbeats, reconnects, channel switches, and `bye` signals are never dropped.
    pub fn push_signal(&mut self, mut signal: WebRtcSignalMessage) -> bool {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        // Normalize sender timestamp (sec -> ms) for loop dedup, then stamp signal with local
        // monotonic receive time so clock skew between peers can NEVER hide signals from browser
        // `since` polling or falsely expire presence heartbeats.
        let orig_ts = if signal.timestamp < 10_000_000_000 {
            signal.timestamp.saturating_mul(1000)
        } else {
            signal.timestamp
        };

        let already_exists = self
            .signals
            .iter()
            .rev()
            .zip(self.signal_dedup.iter().rev())
            .take(128)
            .any(|(s, (prev_orig_ts, prev_recv_ms))| {
                s.call_id == signal.call_id
                    && s.from_handle.eq_ignore_ascii_case(&signal.from_handle)
                    && s.to_handle.eq_ignore_ascii_case(&signal.to_handle)
                    && s.signal_type == signal.signal_type
                    && s.payload == signal.payload
                    && orig_ts.abs_diff(*prev_orig_ts) < 1500
                    && now_ms.saturating_sub(*prev_recv_ms) < 1500
            });
        if already_exists {
            return false;
        }

        // Stamp with local receive time and guarantee strictly monotonic timestamps for identical-ms
        // bursts so `poll_signals` with `timestamp > since` never misses rapid ICE candidates.
        signal.timestamp = now_ms;
        if let Some(last) = self.signals.back() {
            if signal.timestamp <= last.timestamp {
                signal.timestamp = last.timestamp + 1;
            }
        }

        // Prune stale voice_rooms on EVERY push_signal so headless relays never leak memory!
        for members in self.voice_rooms.values_mut() {
            members.retain(|_, p| now_ms.saturating_sub(p.last_seen_ms) < 12_000);
        }
        self.voice_rooms.retain(|_, m| !m.is_empty());
        if self.voice_rooms.len() > 256 {
            // Hard cap against room-spam floods
            let keys: Vec<String> = self.voice_rooms.keys().take(32).cloned().collect();
            for k in keys {
                self.voice_rooms.remove(&k);
            }
        }

        // Keep live voice room roster synchronized for sidebar display across all spaces/channels
        let handle_key = signal
            .from_handle
            .trim()
            .trim_start_matches('@')
            .to_lowercase();
        if !handle_key.is_empty() && !signal.call_id.is_empty() {
            if signal.signal_type == "presence" {
                // Remove user from any other voice room immediately upon channel switch
                for (rid, members) in self.voice_rooms.iter_mut() {
                    if rid != &signal.call_id {
                        members.remove(&handle_key);
                    }
                }
                self.voice_rooms.retain(|_, m| !m.is_empty());

                let parsed = serde_json::from_str::<serde_json::Value>(&signal.payload).ok();
                let entry = VoiceParticipantState {
                    handle: signal.from_handle.trim().trim_start_matches('@').to_string(),
                    avatar: parsed
                        .as_ref()
                        .and_then(|v| v.get("avatar"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    video: parsed
                        .as_ref()
                        .and_then(|v| v.get("video"))
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                    audio: parsed
                        .as_ref()
                        .and_then(|v| v.get("audio"))
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true),
                    screen: parsed
                        .as_ref()
                        .and_then(|v| v.get("screen"))
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                    speaking: parsed
                        .as_ref()
                        .and_then(|v| v.get("speaking"))
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                    session_id: parsed
                        .as_ref()
                        .and_then(|v| v.get("session_id"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    last_seen_ms: now_ms,
                };
                self.voice_rooms
                    .entry(signal.call_id.clone())
                    .or_default()
                    .insert(handle_key, entry);
            } else if signal.signal_type == "bye" {
                if let Some(members) = self.voice_rooms.get_mut(&signal.call_id) {
                    members.remove(&handle_key);
                }
                self.voice_rooms.retain(|_, m| !m.is_empty());
            }
        }

        if self.signals.len() >= 500 {
            self.signals.pop_front();
            self.signal_dedup.pop_front();
        }
        self.signals.push_back(signal);
        self.signal_dedup.push_back((orig_ts, now_ms));
        true
    }

    /// Returns currently active voice participants per room, pruning stale entries (>10s old).
    pub fn active_voice_rooms(&mut self) -> HashMap<String, Vec<VoiceParticipantState>> {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        for members in self.voice_rooms.values_mut() {
            members.retain(|_, p| now_ms.saturating_sub(p.last_seen_ms) < 10_000);
        }
        self.voice_rooms.retain(|_, m| !m.is_empty());

        let mut out = HashMap::new();
        for (room_id, members) in &self.voice_rooms {
            let mut list: Vec<VoiceParticipantState> = members.values().cloned().collect();
            list.sort_by_key(|p| p.handle.to_lowercase());
            out.insert(room_id.clone(), list);
        }
        out
    }

    /// Query signals matching call room or handle
    pub fn poll_signals(
        &self,
        call_id: &str,
        handle: &str,
        since_timestamp: u64,
    ) -> Vec<WebRtcSignalMessage> {
        let call_match = |s: &WebRtcSignalMessage| call_id.is_empty() || s.call_id == call_id;
        let handle_match = |s: &WebRtcSignalMessage| {
            handle.is_empty()
                || s.to_handle.eq_ignore_ascii_case(handle)
                || s.to_handle == "*"
                || s.to_handle.is_empty()
        };
        let ts_match = |s: &WebRtcSignalMessage| {
            if since_timestamp == 0 {
                true
            } else {
                s.timestamp > since_timestamp
            }
        };
        self.signals
            .iter()
            .filter(|s| call_match(s) && handle_match(s) && ts_match(s))
            .cloned()
            .collect()
    }

    /// Generates a diagnostic telemetry snapshot of the node's current health in O(1) without loading blobs.
    pub fn stats(&self) -> NodeStats {
        let block_count = self.vault.count_blocks().unwrap_or(0);
        let pns_claim_count = self.vault.count_pns_claims().unwrap_or(0);
        let vault_size_bytes = self.vault.current_size().unwrap_or(0);

        let clock_repr = format!("{:?}", self.clock.clock);

        NodeStats {
            node_id: self.node_id.clone(),
            clock_state: clock_repr,
            block_count,
            pns_claim_count,
            transport_active: self.is_transport_active(),
            vault_size_bytes,
        }
    }
}
