//! Pirate Radio Low-Bandwidth Packetizer (PRLP) & TAPR KISS Framing
//!
//! Convergence layer that lets any slow, high-latency, or small-MTU medium
//! (LoRa / Meshtastic ~200 B, KISS TNC / AX.25 / RNode, Hayes AT Dial-Up POTS,
//! Bell 202 Acoustic Voice-Modem, Bluetooth RFCOMM, or custom `pipe://` plugins)
//! carry verified Pirate Radio `TransportEvent` traffic without choking.

use crate::TransportEvent;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use flate2::Compression;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

pub const PRLP_MAGIC: [u8; 2] = [0x50, 0x52]; // "PR"
pub const PRLP_HEADER_LEN: usize = 12;
pub const MAX_PRLP_CHUNKS: usize = 64;
pub const PRLP_REASSEMBLY_TTL: Duration = Duration::from_secs(120);

/// KISS TNC framing special bytes (RFC/TAPR KISS protocol).
pub const KISS_FEND: u8 = 0xC0;
pub const KISS_FESC: u8 = 0xDB;
pub const KISS_TFEND: u8 = 0xDC;
pub const KISS_TFESC: u8 = 0xDD;
pub const KISS_CMD_DATA: u8 = 0x00;

static MSG_ID_COUNTER: AtomicU32 = AtomicU32::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BandwidthClass {
    /// Full-speed IP/LAN links (carries media blobs, WebRTC signaling, LAN bridge, everything).
    HighBandwidth,
    /// Slow / constrained links (LoRa, Meshtastic, POTS modem, Acoustic AFSK, BLE).
    /// Automatically filters to compact text, DMs, PNS claims, and identity/delegation events.
    LowBandwidth,
}

/// Returns `true` if `event` is compact and high-value enough to forward over low-bandwidth
/// links (LoRa, Meshtastic, Dial-Up, Acoustic FSK, Bluetooth).
pub fn is_low_bandwidth_eligible(event: &TransportEvent) -> bool {
    match event {
        TransportEvent::ChannelMessageAnnounce { message } => {
            message.content.len() <= 2048 && message.attachment.is_none()
        }
        TransportEvent::DirectMessageDeliver { envelope }
        | TransportEvent::MailboxDeposit { envelope } => {
            envelope.content.len() <= 4096 && envelope.attachment.is_none()
        }
        TransportEvent::MailboxCheckIn { .. } | TransportEvent::MailboxAck { .. } => true,
        TransportEvent::TortugaPostAnnounce { post } => post.content.len() <= 2048,
        TransportEvent::TortugaInteractionAnnounce { .. } => true,
        TransportEvent::PnsClaimAnnounce { .. } => true,
        TransportEvent::AppRecordAnnounce { record } => record.payload_json.len() <= 2048,
        TransportEvent::Ping { .. }
        | TransportEvent::PeerExchangeRequest { .. }
        | TransportEvent::PeerExchangeResponse { .. } => true,
        // Never shove raw media blocks, HD WebRTC signals, or LAN game bridge frames over LoRa/POTS
        TransportEvent::BlockRequest { .. }
        | TransportEvent::BlockResponse { .. }
        | TransportEvent::WebRtcSignal { .. }
        | TransportEvent::SpaceAnnounce { .. }
        | TransportEvent::PublicNodeAnnounce { .. }
        | TransportEvent::SpaceReplicationBundle { .. }
        | TransportEvent::BridgeConnect { .. }
        | TransportEvent::BridgeAck { .. }
        | TransportEvent::BridgeData { .. }
        | TransportEvent::BridgeClose { .. }
        | TransportEvent::PeerDiscovered { .. } => false,
    }
}

/// Standard IEEE 802.3 CRC32 (zero external crate dependency).
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

/// Deflate-compresses a `TransportEvent` and fragments it into MTU-bounded PRLP packets.
/// Each packet has a 12-byte header:
/// `[PR_MAGIC(2) | msg_id(4 BE) | seq(1) | total(1) | crc32(4 BE) | chunk_payload]`
pub fn prlp_encode_event(event: &TransportEvent, mtu_bytes: usize) -> Result<Vec<Vec<u8>>, String> {
    let json = serde_json::to_vec(event).map_err(|e| format!("Serialize error: {}", e))?;
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::best());
    encoder
        .write_all(&json)
        .map_err(|e| format!("Deflate write error: {}", e))?;
    let compressed = encoder
        .finish()
        .map_err(|e| format!("Deflate finish error: {}", e))?;

    let effective_mtu = mtu_bytes.max(PRLP_HEADER_LEN + 16);
    let max_chunk_data = effective_mtu - PRLP_HEADER_LEN;
    let total_chunks = compressed.len().div_ceil(max_chunk_data).max(1);
    if total_chunks > MAX_PRLP_CHUNKS {
        return Err(format!(
            "Compressed event ({} bytes) exceeds max {} PRLP chunks for MTU {}",
            compressed.len(),
            MAX_PRLP_CHUNKS,
            effective_mtu
        ));
    }

    let msg_id = MSG_ID_COUNTER.fetch_add(1, Ordering::Relaxed)
        ^ (std::process::id().wrapping_mul(2654435761));

    let mut packets = Vec::with_capacity(total_chunks);
    for (idx, chunk) in compressed.chunks(max_chunk_data).enumerate() {
        let mut pkt = Vec::with_capacity(PRLP_HEADER_LEN + chunk.len());
        pkt.extend_from_slice(&PRLP_MAGIC);
        pkt.extend_from_slice(&msg_id.to_be_bytes());
        pkt.push(idx as u8);
        pkt.push(total_chunks as u8);
        let crc = crc32_ieee(chunk);
        pkt.extend_from_slice(&crc.to_be_bytes());
        pkt.extend_from_slice(chunk);
        packets.push(pkt);
    }

    Ok(packets)
}

struct PendingMessage {
    total: usize,
    chunks: HashMap<usize, Vec<u8>>,
    created_at: Instant,
}

/// Stateful out-of-order reassembler for PRLP packet streams with CRC32 validation & TTL eviction.
pub struct PrlpReassembler {
    pending: HashMap<u32, PendingMessage>,
}

impl Default for PrlpReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl PrlpReassembler {
    pub fn new() -> Self {
        Self {
            pending: HashMap::new(),
        }
    }

    /// Feeds one raw PRLP chunk. Returns `Some(TransportEvent)` once all chunks of a message
    /// arrive and pass CRC32, Deflate decompression, and JSON deserialization.
    pub fn feed_packet(&mut self, packet: &[u8]) -> Option<TransportEvent> {
        if packet.len() < PRLP_HEADER_LEN || packet[0..2] != PRLP_MAGIC {
            return None;
        }
        let msg_id = u32::from_be_bytes([packet[2], packet[3], packet[4], packet[5]]);
        let seq = packet[6] as usize;
        let total = packet[7] as usize;
        let expected_crc = u32::from_be_bytes([packet[8], packet[9], packet[10], packet[11]]);
        let payload = &packet[PRLP_HEADER_LEN..];

        if total == 0 || total > MAX_PRLP_CHUNKS || seq >= total {
            return None;
        }
        if crc32_ieee(payload) != expected_crc {
            return None;
        }

        // Evict stale incomplete messages
        let now = Instant::now();
        self.pending
            .retain(|_, p| now.duration_since(p.created_at) < PRLP_REASSEMBLY_TTL);

        // Single-packet fast path
        if total == 1 {
            return Self::decompress_and_parse(payload);
        }

        let entry = self.pending.entry(msg_id).or_insert_with(|| PendingMessage {
            total,
            chunks: HashMap::with_capacity(total),
            created_at: now,
        });
        if entry.total != total {
            return None;
        }
        entry.chunks.insert(seq, payload.to_vec());

        if entry.chunks.len() == entry.total {
            let completed = self.pending.remove(&msg_id)?;
            let mut full = Vec::new();
            for i in 0..completed.total {
                full.extend_from_slice(completed.chunks.get(&i)?);
            }
            Self::decompress_and_parse(&full)
        } else {
            None
        }
    }

    fn decompress_and_parse(compressed: &[u8]) -> Option<TransportEvent> {
        let decoder = DeflateDecoder::new(compressed);
        let mut raw = Vec::new();
        // Hard 2 MiB decompression cap to defeat zip-bomb attacks on slow links
        decoder.take(2 * 1024 * 1024).read_to_end(&mut raw).ok()?;
        serde_json::from_slice::<TransportEvent>(&raw).ok()
    }
}

/// Encodes a payload frame into standard TAPR KISS TNC format (`FEND + 0x00 + escaped + FEND`).
pub fn kiss_encode(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 8);
    out.push(KISS_FEND);
    out.push(KISS_CMD_DATA);
    for &b in payload {
        match b {
            KISS_FEND => {
                out.push(KISS_FESC);
                out.push(KISS_TFEND);
            }
            KISS_FESC => {
                out.push(KISS_FESC);
                out.push(KISS_TFESC);
            }
            other => out.push(other),
        }
    }
    out.push(KISS_FEND);
    out
}

/// Streaming TAPR KISS frame decoder tolerant of noise and partial reads.
#[derive(Default)]
pub struct KissDecoder {
    in_frame: bool,
    escaped: bool,
    buf: Vec<u8>,
}

impl KissDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push_bytes(&mut self, bytes: &[u8]) -> Vec<Vec<u8>> {
        let mut frames = Vec::new();
        for &b in bytes {
            if b == KISS_FEND {
                if self.in_frame && self.buf.len() > 1 {
                    // Strip leading KISS command byte (port/type nibble) when command == 0 (DATA)
                    if (self.buf[0] & 0x0F) == KISS_CMD_DATA {
                        frames.push(self.buf[1..].to_vec());
                    }
                }
                self.buf.clear();
                self.in_frame = true;
                self.escaped = false;
                continue;
            }
            if !self.in_frame {
                continue;
            }
            if self.escaped {
                self.escaped = false;
                match b {
                    KISS_TFEND => self.buf.push(KISS_FEND),
                    KISS_TFESC => self.buf.push(KISS_FESC),
                    other => self.buf.push(other),
                }
            } else if b == KISS_FESC {
                self.escaped = true;
            } else if self.buf.len() < 16_384 {
                self.buf.push(b);
            }
        }
        frames
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PeerAddress;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    #[test]
    fn test_prlp_fragmentation_out_of_order_and_crc_protection() {
        let ping = TransportEvent::PeerExchangeResponse {
            peers: (9001..9012)
                .map(|p| PeerAddress::Tcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), p)))
                .collect(),
        };

        // Tiny LoRa MTU (80 bytes) forces multiple chunks
        let chunks = prlp_encode_event(&ping, 80).expect("should encode PRLP chunks");
        assert!(chunks.len() >= 2, "expected multi-chunk fragmentation");
        for c in &chunks {
            assert!(c.len() <= 80);
        }

        // Corrupt a copy of chunk 0 and confirm CRC rejects it
        let mut corrupted = chunks[0].clone();
        let last = corrupted.len() - 1;
        corrupted[last] ^= 0xFF;
        let mut reasm = PrlpReassembler::new();
        assert!(reasm.feed_packet(&corrupted).is_none());

        // Feed valid chunks in reverse order -> reassembles exact event!
        let mut recovered = None;
        for c in chunks.iter().rev() {
            if let Some(ev) = reasm.feed_packet(c) {
                recovered = Some(ev);
            }
        }
        match recovered.expect("should reassemble out-of-order chunks") {
            TransportEvent::PeerExchangeResponse { peers } => assert_eq!(peers.len(), 11),
            other => panic!("unexpected event: {:?}", other),
        }
    }

    #[test]
    fn test_kiss_escape_roundtrip_and_slow_link_filter() {
        let raw = vec![0x01, KISS_FEND, 0x42, KISS_FESC, KISS_TFEND, 0xFF];
        let encoded = kiss_encode(&raw);
        let mut dec = KissDecoder::new();
        // Feed byte-by-byte with leading noise
        let mut out = Vec::new();
        out.extend(dec.push_bytes(&[0x99, 0x88]));
        for &b in &encoded {
            out.extend(dec.push_bytes(&[b]));
        }
        assert_eq!(out, vec![raw]);

        // Slow-link filter accepts pings & rejects giant block responses
        assert!(is_low_bandwidth_eligible(&TransportEvent::Ping {
            listening_addr: PeerAddress::Reticulum("rnode0".to_string()),
        }));
        let blk = pirate_block::Block::new(vec![7u8; 4096]).unwrap();
        assert!(!is_low_bandwidth_eligible(&TransportEvent::BlockResponse {
            request_id: "r1".to_string(),
            block: blk,
        }));
    }
}
