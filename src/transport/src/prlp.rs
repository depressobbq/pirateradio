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
use pirate_block::{derive_prlp_link_key, open_prlp_payload, seal_prlp_payload};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

pub const PRLP_MAGIC: [u8; 2] = [0x50, 0x52]; // "PR"
pub const PRLP_HEADER_LEN: usize = 12;
pub const MAX_PRLP_CHUNKS: usize = 250;
pub const PRLP_REASSEMBLY_TTL: Duration = Duration::from_secs(120);
/// Maximum on-demand block/chunk size eligible for LowBandwidth links (LoRa, Meshtastic, POTS, Acoustic).
/// Allows 8 KiB `LOW_BW_CHUNK_SIZE` swarm chunks and compact `ChunkManifest` root blocks without flooding slow links.
pub const MAX_LOW_BW_BLOCK_BYTES: usize = 16 * 1024;
const PRLP_BINCODE_TAG: u8 = 0x01;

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
        // On-demand chunk requests & compact verified chunks (<= 16 KiB) are eligible over slow
        // links so low-bandwidth transports can contribute chunks to multi-source swarm aggregation.
        // Unsolicited `push:` blocks and large broadband 512 KiB chunks stay blocked on slow links.
        TransportEvent::BlockRequest { .. } => true,
        TransportEvent::BlockResponse { request_id, block } => {
            !request_id.is_empty()
                && !request_id.starts_with("push:")
                && block.data.len() <= MAX_LOW_BW_BLOCK_BYTES
        }
        // Never shove HD WebRTC signals or LAN game bridge frames over LoRa/POTS
        TransportEvent::WebRtcSignal { .. }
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

/// Compresses a `TransportEvent` (compact binary bincode + Deflate), seals it with mandatory
/// BLAKE3-AEAD encryption (`OsRng` 192-bit nonce + 32-byte MAC tag), and fragments it into
/// MTU-bounded PRLP packets so NO plaintext ever touches any radio, serial, Bluetooth, modem,
/// acoustic, or pipe medium.
/// Each packet has a 12-byte header:
/// `[PR_MAGIC(2) | msg_id(4 BE) | seq(1) | total(1) | crc32(4 BE) | encrypted_chunk_payload]`
pub fn prlp_encode_event(event: &TransportEvent, mtu_bytes: usize) -> Result<Vec<Vec<u8>>, String> {
    let default_key = derive_prlp_link_key(None);
    prlp_encode_event_with_key(event, mtu_bytes, &default_key)
}

/// Same as `prlp_encode_event`, using an explicit 256-bit link key (e.g., from a custom channel passphrase).
pub fn prlp_encode_event_with_key(
    event: &TransportEvent,
    mtu_bytes: usize,
    link_key: &[u8; 32],
) -> Result<Vec<Vec<u8>>, String> {
    let encoded = bincode::serialize(event).map_err(|e| format!("Serialize error: {}", e))?;
    let mut framed = Vec::with_capacity(1 + encoded.len());
    framed.push(PRLP_BINCODE_TAG);
    framed.extend_from_slice(&encoded);
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::best());
    encoder
        .write_all(&framed)
        .map_err(|e| format!("Deflate write error: {}", e))?;
    let compressed = encoder
        .finish()
        .map_err(|e| format!("Deflate finish error: {}", e))?;

    // Mandatory AEAD encryption before fragmentation: zero plaintext bytes ever leave the node!
    let sealed = seal_prlp_payload(link_key, &compressed);

    let effective_mtu = mtu_bytes.max(PRLP_HEADER_LEN + 16);
    let max_chunk_data = effective_mtu - PRLP_HEADER_LEN;
    let total_chunks = sealed.len().div_ceil(max_chunk_data).max(1);
    if total_chunks > MAX_PRLP_CHUNKS {
        return Err(format!(
            "Encrypted event ({} bytes) exceeds max {} PRLP chunks for MTU {}",
            sealed.len(),
            MAX_PRLP_CHUNKS,
            effective_mtu
        ));
    }

    let msg_id = MSG_ID_COUNTER.fetch_add(1, Ordering::Relaxed)
        ^ (std::process::id().wrapping_mul(2654435761));

    let mut packets = Vec::with_capacity(total_chunks);
    for (idx, chunk) in sealed.chunks(max_chunk_data).enumerate() {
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

/// Stateful out-of-order reassembler for PRLP packet streams with CRC32 validation,
/// mandatory AEAD decryption/authentication, & TTL eviction.
pub struct PrlpReassembler {
    link_key: [u8; 32],
    pending: HashMap<u32, PendingMessage>,
}

impl Default for PrlpReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl PrlpReassembler {
    pub fn new() -> Self {
        Self::with_key(derive_prlp_link_key(None))
    }

    pub fn with_key(link_key: [u8; 32]) -> Self {
        Self {
            link_key,
            pending: HashMap::new(),
        }
    }

    /// Feeds one raw PRLP chunk. Returns `Some(TransportEvent)` once all chunks of a message
    /// arrive and pass CRC32, AEAD authentication & decryption, Deflate decompression, and bincode decoding.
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
            return self.decrypt_decompress_and_parse(payload);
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
            self.decrypt_decompress_and_parse(&full)
        } else {
            None
        }
    }

    fn decrypt_decompress_and_parse(&self, sealed: &[u8]) -> Option<TransportEvent> {
        // Strictly require valid AEAD encryption; unencrypted plaintext payloads are rejected!
        let compressed = open_prlp_payload(&self.link_key, sealed).ok()?;
        let decoder = DeflateDecoder::new(compressed.as_slice());
        let mut raw = Vec::new();
        // Hard 2 MiB decompression cap to defeat zip-bomb attacks on slow links
        decoder.take(2 * 1024 * 1024).read_to_end(&mut raw).ok()?;
        if raw.first() == Some(&PRLP_BINCODE_TAG) {
            bincode::deserialize::<TransportEvent>(&raw[1..]).ok()
        } else {
            serde_json::from_slice::<TransportEvent>(&raw).ok()
        }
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
            peers: (9001..9051)
                .map(|p| PeerAddress::Tcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), p)))
                .collect(),
        };

        // Tiny LoRa MTU (48 bytes) forces multiple chunks even with compact bincode+Deflate
        let chunks = prlp_encode_event(&ping, 48).expect("should encode PRLP chunks");
        assert!(chunks.len() >= 2, "expected multi-chunk fragmentation");
        for c in &chunks {
            assert!(c.len() <= 48);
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
            TransportEvent::PeerExchangeResponse { peers } => assert_eq!(peers.len(), 50),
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

        // Slow-link filter accepts pings, compact on-demand chunks (<= 16 KiB),
        // and rejects unsolicited pushes & oversized broadband blocks (> 16 KiB)
        assert!(is_low_bandwidth_eligible(&TransportEvent::Ping {
            listening_addr: PeerAddress::Reticulum("rnode0".to_string()),
        }));
        let small_chunk = pirate_block::Block::new(vec![7u8; 4096]).unwrap();
        assert!(is_low_bandwidth_eligible(&TransportEvent::BlockResponse {
            request_id: "r1".to_string(),
            block: small_chunk.clone(),
        }));
        assert!(!is_low_bandwidth_eligible(&TransportEvent::BlockResponse {
            request_id: "push:abc".to_string(),
            block: small_chunk,
        }));
        let giant_blk = pirate_block::Block::new(vec![9u8; 64 * 1024]).unwrap();
        assert!(!is_low_bandwidth_eligible(&TransportEvent::BlockResponse {
            request_id: "r2".to_string(),
            block: giant_blk,
        }));
    }

    fn bytes_contain_subslice(haystack: &[u8], needle: &[u8]) -> bool {
        !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
    }

    #[tokio::test]
    async fn test_zero_plaintext_across_all_protocols_and_tamper_rejection() {
        use crate::acoustic::{
            decode_wav_to_events, decode_wav_to_pcm48k, demodulate_pcm_to_bytes,
            encode_event_to_wav, AcousticBaud,
        };
        use crate::meshtastic::{
            decode_meshtastic_radio_payload, encode_meshtastic_toradio_frame,
            MESHTASTIC_BROADCAST_ADDR,
        };
        use crate::tcp::TcpTransportAdapter;
        use crate::TransportAdapter;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let canary_handle = "CANARY_OP_BLACKBEARD_9981";
        let canary_msg = "TOP_SECRET_COORDINATES_42_71_ZERO_PLAINTEXT_ALLOWED";
        let event = TransportEvent::ChannelMessageAnnounce {
            message: pirate_block::ChannelMessage {
                id: [0x01; 32],
                channel: "secret-ops".to_string(),
                author_handle: canary_handle.to_string(),
                author_pubkey: [0x42; 32],
                content: canary_msg.to_string(),
                timestamp: 1_777_777_777,
                sequence: 1,
                attachment: None,
                signature: [0x11; 64],
                is_anonymous: false,
            },
        };

        // 1. PRLP Wire Encoding (used by KISS / LoRa RNode / Bluetooth RFCOMM / Hayes POTS / Pipe)
        let chunks_a = prlp_encode_event(&event, 180).expect("encode PRLP A");
        let chunks_b = prlp_encode_event(&event, 180).expect("encode PRLP B");
        // Fresh 192-bit random nonce per packet => identical messages produce different ciphertexts!
        assert_ne!(
            &chunks_a[0][PRLP_HEADER_LEN..],
            &chunks_b[0][PRLP_HEADER_LEN..],
            "identical PRLP events must never reuse the same nonce/ciphertext"
        );

        // Reconstruct KISS wire stream (as sent over Bluetooth RFCOMM, Serial RNode, Hayes Modem, Pipe)
        let mut kiss_wire = Vec::new();
        let mut combined_prlp_payload = Vec::new();
        for c in &chunks_a {
            kiss_wire.extend_from_slice(&kiss_encode(c));
            combined_prlp_payload.extend_from_slice(&c[PRLP_HEADER_LEN..]);
        }
        assert!(!bytes_contain_subslice(&kiss_wire, canary_msg.as_bytes()));
        assert!(!bytes_contain_subslice(&kiss_wire, canary_handle.as_bytes()));
        // Even if an attacker strips PRLP headers and runs DeflateDecoder, it MUST fail (not raw deflate!)
        let mut attacker_plain = Vec::new();
        let deflate_ok = DeflateDecoder::new(combined_prlp_payload.as_slice())
            .read_to_end(&mut attacker_plain)
            .is_ok();
        assert!(
            !deflate_ok || !bytes_contain_subslice(&attacker_plain, canary_msg.as_bytes()),
            "attacker must not recover plaintext via deflate on PRLP payload"
        );

        // 2. Meshtastic LoRa 0x94 0xC3 Protobuf Wire Frames
        for c in &chunks_a {
            let mesh_frame = encode_meshtastic_toradio_frame(c, MESHTASTIC_BROADCAST_ADDR);
            assert!(!bytes_contain_subslice(&mesh_frame, canary_msg.as_bytes()));
            assert!(!bytes_contain_subslice(&mesh_frame, canary_handle.as_bytes()));
            let inner = decode_meshtastic_radio_payload(&mesh_frame[4..]).unwrap();
            assert!(!bytes_contain_subslice(&inner, canary_msg.as_bytes()));
        }

        // 3. Bell 202 Acoustic AFSK Voice-Modem WAV & Demodulated Audio Frames
        let (wav, _, _) = encode_event_to_wav(&event, AcousticBaud::Baud1200).unwrap();
        assert!(!bytes_contain_subslice(&wav, canary_msg.as_bytes()));
        let pcm = decode_wav_to_pcm48k(&wav).unwrap();
        let demod_frames = demodulate_pcm_to_bytes(&pcm, AcousticBaud::Baud1200);
        assert!(!demod_frames.is_empty());
        for df in &demod_frames {
            assert!(!bytes_contain_subslice(df, canary_msg.as_bytes()));
            assert!(!bytes_contain_subslice(df, canary_handle.as_bytes()));
        }
        let (decoded_acoustic, _) = decode_wav_to_events(&wav).expect("decode encrypted Bell 202");
        assert_eq!(decoded_acoustic.len(), 1);

        // 4. Hard-Reject Unencrypted / Legacy Plaintext PRLP & Tampered Ciphertext & Wrong Passphrase
        let raw_bincode = bincode::serialize(&event).unwrap();
        let mut fake_unenc_pkt = Vec::new();
        fake_unenc_pkt.extend_from_slice(&PRLP_MAGIC);
        fake_unenc_pkt.extend_from_slice(&9999u32.to_be_bytes());
        fake_unenc_pkt.push(0);
        fake_unenc_pkt.push(1);
        fake_unenc_pkt.extend_from_slice(&crc32_ieee(&raw_bincode).to_be_bytes());
        fake_unenc_pkt.extend_from_slice(&raw_bincode);
        let mut reasm = PrlpReassembler::new();
        assert!(
            reasm.feed_packet(&fake_unenc_pkt).is_none(),
            "unencrypted plaintext PRLP packet MUST be rejected!"
        );

        // Tamper with 1 bit of encrypted ciphertext and re-sign outer CRC32 -> AEAD MAC MUST reject it!
        let mut tampered_chunks = chunks_a.clone();
        let last = tampered_chunks[0].len() - 1;
        tampered_chunks[0][last] ^= 0x01;
        let new_crc = crc32_ieee(&tampered_chunks[0][PRLP_HEADER_LEN..]);
        tampered_chunks[0][8..12].copy_from_slice(&new_crc.to_be_bytes());
        let mut tamper_reasm = PrlpReassembler::new();
        let mut tampered_recovered = None;
        for tc in &tampered_chunks {
            if let Some(ev) = tamper_reasm.feed_packet(tc) {
                tampered_recovered = Some(ev);
            }
        }
        assert!(
            tampered_recovered.is_none(),
            "bit-flipped ciphertext MUST fail AEAD authentication!"
        );

        // Custom private link passphrase isolation
        let key_alpha = derive_prlp_link_key(Some("alpha-radio-net"));
        let key_beta = derive_prlp_link_key(Some("beta-radio-net"));
        let priv_chunks = prlp_encode_event_with_key(&event, 180, &key_alpha).unwrap();
        let mut wrong_reasm = PrlpReassembler::with_key(key_beta);
        let mut right_reasm = PrlpReassembler::with_key(key_alpha);
        for c in &priv_chunks {
            assert!(wrong_reasm.feed_packet(c).is_none());
        }
        let mut ok_priv = None;
        for c in &priv_chunks {
            if let Some(ev) = right_reasm.feed_packet(c) {
                ok_priv = Some(ev);
            }
        }
        assert!(ok_priv.is_some());

        // 5. Encrypted TCP Mesh (PRX1 X25519 + BLAKE3-AEAD) Wire Sniffer Proxy Verification
        let receiver = TcpTransportAdapter::bind("127.0.0.1:0").await.unwrap();
        let sender = TcpTransportAdapter::bind("127.0.0.1:0").await.unwrap();
        let mut rx_sub = receiver.subscribe().await;
        let real_recv_addr = receiver.local_addr();

        // Transparent TCP sniffer proxy capturing 100% of raw bytes on the wire
        let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let captured = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let cap_clone = std::sync::Arc::clone(&captured);
        let proxy_task = tokio::spawn(async move {
            if let Ok((mut client, _)) = proxy_listener.accept().await {
                if let Ok(mut server) = tokio::net::TcpStream::connect(real_recv_addr).await {
                    let (mut cr, mut cw) = client.split();
                    let (mut sr, mut sw) = server.split();
                    let c2s = async {
                        let mut buf = [0u8; 4096];
                        while let Ok(n) = cr.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            cap_clone.lock().unwrap().extend_from_slice(&buf[..n]);
                            if sw.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    };
                    let s2c = async {
                        let mut buf = [0u8; 4096];
                        while let Ok(n) = sr.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            cap_clone.lock().unwrap().extend_from_slice(&buf[..n]);
                            if cw.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    };
                    tokio::join!(c2s, s2c);
                }
            }
        });

        sender
            .send_event(&PeerAddress::Tcp(proxy_addr), &event)
            .await
            .expect("send over proxied encrypted TCP");
        let got_msg = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                match rx_sub.recv().await {
                    Ok(TransportEvent::ChannelMessageAnnounce { message }) => break message,
                    Ok(_) => continue,
                    Err(e) => panic!("channel closed: {}", e),
                }
            }
        })
        .await
        .expect("receive ChannelMessageAnnounce event");
        assert_eq!(got_msg.content, canary_msg);
        proxy_task.abort();
        let wire_bytes = captured.lock().unwrap().clone();
        assert!(wire_bytes.len() > 64, "proxy should have captured TCP wire traffic");
        assert!(
            !bytes_contain_subslice(&wire_bytes, canary_msg.as_bytes()),
            "TCP wire MUST NOT contain plaintext message!"
        );
        assert!(
            !bytes_contain_subslice(&wire_bytes, canary_handle.as_bytes()),
            "TCP wire MUST NOT contain plaintext handle!"
        );
    }
}
