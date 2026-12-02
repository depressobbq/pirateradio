//! Native Meshtastic LoRa Mesh Stream Transport (`mesh://`)
//!
//! Speaks Meshtastic's official `0x94 0xC3` framing protocol over TCP (`:4403`) or USB serial,
//! encapsulating deflate-compressed PRLP chunks (<= 200 bytes) inside `MeshPacket.decoded`
//! with `portnum = 256` (`PRIVATE_APP`) so Pirate Radio traffic rides cleanly across an
//! entire Meshtastic LoRa mesh without any external Python bridge.

use crate::prlp::{is_low_bandwidth_eligible, prlp_encode_event, PrlpReassembler};
use crate::{PeerAddress, TransportAdapter, TransportEvent};
use async_trait::async_trait;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{broadcast, mpsc};

pub const MESHTASTIC_MAGIC: [u8; 2] = [0x94, 0xC3];
pub const MESHTASTIC_PORTNUM_PRIVATE_APP: u64 = 256;
pub const MESHTASTIC_BROADCAST_ADDR: u32 = 0xFFFF_FFFF;
pub const MESHTASTIC_SAFE_MTU: usize = 200;

static PACKET_ID_COUNTER: AtomicU32 = AtomicU32::new(1000);

fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
}

fn decode_varint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    while *pos < data.len() && shift < 64 {
        let b = data[*pos];
        *pos += 1;
        result |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some(result);
        }
        shift += 7;
    }
    None
}

fn encode_len_delim(field_num: u32, payload: &[u8], out: &mut Vec<u8>) {
    encode_varint(((field_num as u64) << 3) | 2, out);
    encode_varint(payload.len() as u64, out);
    out.extend_from_slice(payload);
}

/// Encodes a PRLP chunk into a wire-accurate Meshtastic `ToRadio` protobuf wrapped in `0x94 0xC3` framing.
pub fn encode_meshtastic_toradio_frame(prlp_payload: &[u8], dest_node: u32) -> Vec<u8> {
    // Data { portnum = 256 (field 1), payload = prlp_payload (field 2) }
    let mut data_msg = Vec::with_capacity(prlp_payload.len() + 12);
    encode_varint(1 << 3, &mut data_msg);
    encode_varint(MESHTASTIC_PORTNUM_PRIVATE_APP, &mut data_msg);
    encode_len_delim(2, prlp_payload, &mut data_msg);

    // MeshPacket { to = fixed32 (field 2), decoded = Data (field 4), id = fixed32 (field 6), hop_limit = 3 (field 9) }
    let mut pkt_msg = Vec::with_capacity(data_msg.len() + 24);
    encode_varint((2 << 3) | 5, &mut pkt_msg);
    pkt_msg.extend_from_slice(&dest_node.to_le_bytes());
    encode_len_delim(4, &data_msg, &mut pkt_msg);
    let pkt_id = PACKET_ID_COUNTER.fetch_add(1, Ordering::Relaxed);
    encode_varint((6 << 3) | 5, &mut pkt_msg);
    pkt_msg.extend_from_slice(&pkt_id.to_le_bytes());
    encode_varint(9 << 3, &mut pkt_msg);
    encode_varint(3, &mut pkt_msg);

    // ToRadio { packet = MeshPacket (field 1) }
    let mut to_radio = Vec::with_capacity(pkt_msg.len() + 8);
    encode_len_delim(1, &pkt_msg, &mut to_radio);

    // Meshtastic stream header: 0x94 0xC3 + 16-bit big-endian length
    let mut framed = Vec::with_capacity(4 + to_radio.len());
    framed.extend_from_slice(&MESHTASTIC_MAGIC);
    framed.extend_from_slice(&(to_radio.len() as u16).to_be_bytes());
    framed.extend_from_slice(&to_radio);
    framed
}

/// Extracts `Data.payload` from a Meshtastic `Data` protobuf when `portnum == PRIVATE_APP (256)`.
fn decode_data_message(buf: &[u8]) -> Option<Vec<u8>> {
    let mut pos = 0;
    let mut portnum = 0u64;
    let mut payload = None;
    while pos < buf.len() {
        let tag = decode_varint(buf, &mut pos)?;
        let field = tag >> 3;
        let wire = tag & 0x07;
        match (field, wire) {
            (1, 0) => portnum = decode_varint(buf, &mut pos)?,
            (2, 2) => {
                let len = decode_varint(buf, &mut pos)? as usize;
                if pos + len > buf.len() {
                    return None;
                }
                payload = Some(buf[pos..pos + len].to_vec());
                pos += len;
            }
            (_, 0) => {
                let _ = decode_varint(buf, &mut pos)?;
            }
            (_, 1) => pos = pos.checked_add(8)?,
            (_, 2) => {
                let len = decode_varint(buf, &mut pos)? as usize;
                pos = pos.checked_add(len)?;
            }
            (_, 5) => pos = pos.checked_add(4)?,
            _ => return None,
        }
    }
    if portnum == MESHTASTIC_PORTNUM_PRIVATE_APP {
        payload
    } else {
        None
    }
}

/// Extracts a `PRIVATE_APP` payload from either a `FromRadio` (field 2 = MeshPacket)
/// or `ToRadio` (field 1 = MeshPacket) protobuf body.
pub fn decode_meshtastic_radio_payload(proto_bytes: &[u8]) -> Option<Vec<u8>> {
    let mut pos = 0;
    let mut mesh_packet_bytes = None;
    while pos < proto_bytes.len() {
        let tag = decode_varint(proto_bytes, &mut pos)?;
        let field = tag >> 3;
        let wire = tag & 0x07;
        match (field, wire) {
            (1 | 2, 2) => {
                let len = decode_varint(proto_bytes, &mut pos)? as usize;
                if pos + len > proto_bytes.len() {
                    return None;
                }
                mesh_packet_bytes = Some(&proto_bytes[pos..pos + len]);
                pos += len;
            }
            (_, 0) => {
                let _ = decode_varint(proto_bytes, &mut pos)?;
            }
            (_, 1) => pos = pos.checked_add(8)?,
            (_, 2) => {
                let len = decode_varint(proto_bytes, &mut pos)? as usize;
                pos = pos.checked_add(len)?;
            }
            (_, 5) => pos = pos.checked_add(4)?,
            _ => return None,
        }
    }

    let pkt = mesh_packet_bytes?;
    let mut p = 0;
    while p < pkt.len() {
        let tag = decode_varint(pkt, &mut p)?;
        let field = tag >> 3;
        let wire = tag & 0x07;
        match (field, wire) {
            (4, 2) => {
                let len = decode_varint(pkt, &mut p)? as usize;
                if p + len > pkt.len() {
                    return None;
                }
                return decode_data_message(&pkt[p..p + len]);
            }
            (_, 0) => {
                let _ = decode_varint(pkt, &mut p)?;
            }
            (_, 1) => p = p.checked_add(8)?,
            (_, 2) => {
                let len = decode_varint(pkt, &mut p)? as usize;
                p = p.checked_add(len)?;
            }
            (_, 5) => p = p.checked_add(4)?,
            _ => return None,
        }
    }
    None
}

pub struct MeshtasticTransportAdapter {
    label: String,
    out_tx: mpsc::Sender<Vec<u8>>,
    event_tx: broadcast::Sender<TransportEvent>,
    task_handles: Vec<tokio::task::AbortHandle>,
}

impl Drop for MeshtasticTransportAdapter {
    fn drop(&mut self) {
        for h in &self.task_handles {
            h.abort();
        }
    }
}

impl MeshtasticTransportAdapter {
    /// Connects to a Meshtastic node's TCP stream API (default port 4403, e.g. `192.168.1.40:4403`).
    pub async fn connect_tcp(
        addr: &str,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let stream = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr))
            .await
            .map_err(|_| format!("Meshtastic TCP connect timed out: {}", addr))??;
        let _ = stream.set_nodelay(true);

        let (mut rd, mut wr) = stream.into_split();
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(256);
        let (event_tx, _) = broadcast::channel::<TransportEvent>(256);

        let ev_tx_clone = event_tx.clone();
        let read_task = tokio::spawn(async move {
            let mut reasm = PrlpReassembler::new();
            let mut byte = [0u8; 1];
            loop {
                // Synchronize on 0x94 0xC3 framing magic
                if rd.read_exact(&mut byte).await.is_err() {
                    break;
                }
                if byte[0] != MESHTASTIC_MAGIC[0] {
                    continue;
                }
                if rd.read_exact(&mut byte).await.is_err() {
                    break;
                }
                if byte[0] != MESHTASTIC_MAGIC[1] {
                    continue;
                }
                let mut len_buf = [0u8; 2];
                if rd.read_exact(&mut len_buf).await.is_err() {
                    break;
                }
                let frame_len = u16::from_be_bytes(len_buf) as usize;
                if frame_len == 0 || frame_len > 1024 {
                    continue;
                }
                let mut body = vec![0u8; frame_len];
                if rd.read_exact(&mut body).await.is_err() {
                    break;
                }
                if let Some(prlp_payload) = decode_meshtastic_radio_payload(&body) {
                    if let Some(ev) = reasm.feed_packet(&prlp_payload) {
                        let _ = ev_tx_clone.send(ev);
                    }
                }
            }
        });

        let write_task = tokio::spawn(async move {
            while let Some(frame) = out_rx.recv().await {
                if wr.write_all(&frame).await.is_err() || wr.flush().await.is_err() {
                    break;
                }
            }
        });

        Ok(Self {
            label: format!("mesh://{}", addr),
            out_tx,
            event_tx,
            task_handles: vec![read_task.abort_handle(), write_task.abort_handle()],
        })
    }

    pub fn label(&self) -> &str {
        &self.label
    }
}

#[async_trait]
impl TransportAdapter for MeshtasticTransportAdapter {
    async fn send_event(
        &self,
        _peer: &PeerAddress,
        event: &TransportEvent,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        if !is_low_bandwidth_eligible(event) {
            return Ok(());
        }
        let chunks = prlp_encode_event(event, MESHTASTIC_SAFE_MTU)?;
        for chunk in chunks {
            let framed = encode_meshtastic_toradio_frame(&chunk, MESHTASTIC_BROADCAST_ADDR);
            self.out_tx
                .send(framed)
                .await
                .map_err(|_| format!("Meshtastic transport {} disconnected", self.label))?;
        }
        Ok(())
    }

    async fn subscribe(&self) -> broadcast::Receiver<TransportEvent> {
        self.event_tx.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn test_meshtastic_native_framing_and_prlp_roundtrip() {
        // Mock Meshtastic TCP :4403 radio looping received PRIVATE_APP packets back as FromRadio
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let radio_sim = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            while let Ok(n) = sock.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                if sock.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        });

        let adapter = MeshtasticTransportAdapter::connect_tcp(&addr.to_string())
            .await
            .expect("connect to Meshtastic TCP");
        let mut rx = adapter.subscribe().await;

        let ev = TransportEvent::MailboxCheckIn {
            recipient_pubkey: "ab".repeat(32),
            last_sync_time: 123456789,
        };
        adapter
            .send_event(&PeerAddress::Meshtastic("lora-mesh".to_string()), &ev)
            .await
            .unwrap();

        let got = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("should receive over Meshtastic LoRa framing")
            .unwrap();
        match got {
            TransportEvent::MailboxCheckIn { last_sync_time, .. } => {
                assert_eq!(last_sync_time, 123456789);
            }
            other => panic!("unexpected event: {:?}", other),
        }
        radio_sim.abort();
    }
}
