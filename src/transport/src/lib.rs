pub mod acoustic;
pub mod bluetooth;
pub mod kiss;
pub mod meshtastic;
pub mod physical;
pub mod pipe;
pub mod prlp;
pub mod router;
pub mod tcp;

use serde::{Deserialize, Serialize};
pub use async_trait::async_trait;
use std::fmt;
use std::net::SocketAddr;
use tokio::sync::broadcast;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PeerAddress {
    Tcp(SocketAddr),
    Physical(String),
    Serial(String),
    Bluetooth(String),
    Reticulum(String),
    Meshtastic(String),
}

impl fmt::Display for PeerAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeerAddress::Tcp(addr) => write!(f, "tcp://{}", addr),
            PeerAddress::Physical(path) => write!(f, "physical://{}", path),
            PeerAddress::Serial(port) => write!(f, "serial://{}", port),
            PeerAddress::Bluetooth(addr) => write!(f, "bt://{}", addr),
            PeerAddress::Reticulum(dest) => write!(f, "rns://{}", dest),
            PeerAddress::Meshtastic(node) => write!(f, "mesh://{}", node),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TransportEvent {
    Ping {
        listening_addr: PeerAddress,
    },
    PeerDiscovered {
        address: PeerAddress,
    },
    // --- Added for Peer Exchange ---
    PeerExchangeRequest {
        requester: PeerAddress,
    },
    PeerExchangeResponse {
        peers: Vec<PeerAddress>,
    },
    // --------------------------------
    PnsClaimAnnounce {
        claim: pirate_pns::HandleClaim,
    },
    BlockRequest {
        request_id: String,
        block_hash: [u8; 32],
        requester: PeerAddress,
    },
    BlockResponse {
        request_id: String,
        block: pirate_block::Block,
    },
    ChannelMessageAnnounce {
        message: pirate_block::ChannelMessage,
    },
    WebRtcSignal {
        call_id: String,
        from_handle: String,
        to_handle: String,
        signal_type: String,
        payload: String,
    },
    SpaceAnnounce {
        space: pirate_block::Space,
        channels: Vec<pirate_block::SpaceChannel>,
    },
    PublicNodeAnnounce {
        entry: pirate_block::PublicNodeEntry,
    },
    SpaceReplicationBundle {
        space: pirate_block::Space,
        channels: Vec<pirate_block::SpaceChannel>,
        roles: Vec<pirate_block::SpaceRole>,
        pins: Vec<pirate_block::SpacePinnedMessage>,
        messages: Vec<pirate_block::ChannelMessage>,
    },
    // --- Stateless P2P LAN Game / Service Bridge Forwarding ---
    BridgeConnect {
        session_id: String,
        from_handle: String,
        to_handle: String,
        target_port: u16,
        #[serde(default)]
        direct_addr: Option<PeerAddress>,
    },
    BridgeAck {
        session_id: String,
        from_handle: String,
        to_handle: String,
        success: bool,
        error: Option<String>,
        #[serde(default)]
        direct_addr: Option<PeerAddress>,
    },
    BridgeData {
        session_id: String,
        from_handle: String,
        to_handle: String,
        seq: u64,
        data: Vec<u8>,
    },
    BridgeClose {
        session_id: String,
        from_handle: String,
        to_handle: String,
    },
    // --- Store-and-Forward Offline Messaging (Mutual Friends & Public Relays) ---
    MailboxDeposit {
        envelope: pirate_block::DirectMessageEnvelope,
    },
    DirectMessageDeliver {
        envelope: pirate_block::DirectMessageEnvelope,
    },
    MailboxCheckIn {
        recipient_pubkey: String,
        last_sync_time: u64,
    },
    MailboxAck {
        recipient_pubkey: String,
        message_ids: Vec<String>,
    },
    // --- Tortuga Sovereign Town Square & Public Broadcast ---
    TortugaPostAnnounce {
        post: pirate_block::TortugaPost,
    },
    TortugaInteractionAnnounce {
        interaction: pirate_block::TortugaInteraction,
    },
    // --- Generic Signed Peer-Hosted System App Records ---
    AppRecordAnnounce {
        record: pirate_block::AppRecord,
    },
}

#[async_trait::async_trait]
pub trait TransportAdapter: Send + Sync {
    async fn send_event(
        &self,
        peer: &PeerAddress,
        event: &TransportEvent,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>>;

    async fn subscribe(&self) -> broadcast::Receiver<TransportEvent>;
}

pub use acoustic::{
    decode_wav_to_events, decode_wav_to_events_with_key, decode_wav_to_pcm48k,
    encode_event_to_wav, encode_event_to_wav_with_key, encode_pcm16_to_wav,
    list_system_audio_sinks, AcousticBaud, AcousticOutputRoute, AcousticTransportAdapter,
    AcousticTxBurst, AudioSinkInfo, ACOUSTIC_SAMPLE_RATE,
};
pub use bluetooth::{
    resolve_bluetooth_serial_port, scan_bluetooth_devices, BluetoothDeviceInfo, BluetoothScanResult,
};
pub use kiss::{HayesMode, KissTransportAdapter};
pub use meshtastic::MeshtasticTransportAdapter;
pub use pipe::PipeTransportAdapter;
pub use prlp::{is_low_bandwidth_eligible, BandwidthClass};
pub use router::{TransportDescriptor, TransportHub};
pub use tcp::TcpTransportAdapter;
