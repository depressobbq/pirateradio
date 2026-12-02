//! KISS TNC, Serial / LoRa RNode, Bluetooth RFCOMM & Hayes AT Dial-Up POTS Modem Transport
//!
//! Speaks standard TAPR KISS framing (`0xC0`/`0xDB`) carrying deflate-compressed PRLP
//! packets across:
//! - TCP KISS bridges (`RNode`, `Dire Wolf`, `AX.25`, `Reticulum`, e.g. `127.0.0.1:8001`)
//! - OS Serial / USB TNC / Bluetooth RFCOMM character devices (`/dev/ttyUSB0`, `/dev/rfcomm0`, `COM3`)
//! - Hayes AT Dial-Up POTS Modems (`ATZ`, `ATE0`, `ATDT<number>`, `RING` -> `ATA`, `CONNECT`)

use crate::prlp::{
    is_low_bandwidth_eligible, kiss_encode, prlp_encode_event, KissDecoder, PrlpReassembler,
};
use crate::{PeerAddress, TransportAdapter, TransportEvent};
use async_trait::async_trait;
use std::io::{Read, Write};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{broadcast, mpsc};

#[derive(Debug, Clone)]
pub enum HayesMode {
    /// Dial an outbound telephone number (`ATDT<number>`) and wait for `CONNECT`.
    Dial(String),
    /// Wait for an incoming `RING`, send `ATA`, and wait for `CONNECT`.
    AutoAnswer,
}

/// Real Hayes AT command negotiator over any async byte stream (serial modem or TCP virtual modem).
pub async fn negotiate_hayes_at<S>(
    stream: &mut S,
    mode: &HayesMode,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    async fn read_until_any<S: AsyncReadExt + Unpin>(
        stream: &mut S,
        tokens: &[&str],
        timeout: Duration,
    ) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
        let mut acc = String::new();
        let mut byte = [0u8; 1];
        tokio::time::timeout(timeout, async {
            loop {
                let n = stream.read(&mut byte).await?;
                if n == 0 {
                    return Err::<String, Box<dyn std::error::Error + Send + Sync>>(
                        "Modem closed connection during AT negotiation".into(),
                    );
                }
                acc.push(byte[0] as char);
                if byte[0] == b'\n' {
                    let upper = acc.to_uppercase();
                    for tok in tokens {
                        if upper.contains(tok) {
                            return Ok(acc.clone());
                        }
                    }
                    if upper.contains("NO CARRIER")
                        || upper.contains("BUSY")
                        || upper.contains("ERROR")
                    {
                        return Err(format!("Modem rejected call: {}", acc.trim()).into());
                    }
                    acc.clear();
                } else if acc.len() > 4096 {
                    acc.clear();
                }
            }
        })
        .await
        .map_err(|_| "Timed out waiting for Hayes AT modem response".to_string())?
    }

    // 1. Reset & disable echo
    stream.write_all(b"ATZ\r\n").await?;
    stream.flush().await?;
    let _ = read_until_any(stream, &["OK"], Duration::from_secs(5)).await?;

    stream.write_all(b"ATE0\r\n").await?;
    stream.flush().await?;
    let _ = read_until_any(stream, &["OK"], Duration::from_secs(5)).await?;

    // 2. Dial or Auto-Answer
    match mode {
        HayesMode::Dial(number) => {
            let clean: String = number
                .chars()
                .filter(|c| c.is_ascii_digit() || matches!(c, '*' | '#' | ',' | 'P' | 'T' | '-'))
                .collect();
            let cmd = format!("ATDT{}\r\n", clean);
            stream.write_all(cmd.as_bytes()).await?;
            stream.flush().await?;
            let resp = read_until_any(stream, &["CONNECT"], Duration::from_secs(45)).await?;
            Ok(resp.trim().to_string())
        }
        HayesMode::AutoAnswer => {
            let _ = read_until_any(stream, &["RING"], Duration::from_secs(300)).await?;
            stream.write_all(b"ATA\r\n").await?;
            stream.flush().await?;
            let resp = read_until_any(stream, &["CONNECT"], Duration::from_secs(30)).await?;
            Ok(resp.trim().to_string())
        }
    }
}

pub struct KissTransportAdapter {
    label: String,
    mtu: usize,
    out_tx: mpsc::Sender<Vec<u8>>,
    event_tx: broadcast::Sender<TransportEvent>,
    task_handles: Vec<tokio::task::AbortHandle>,
}

impl Drop for KissTransportAdapter {
    fn drop(&mut self) {
        for h in &self.task_handles {
            h.abort();
        }
    }
}

impl KissTransportAdapter {
    /// Connects to a TCP KISS TNC bridge (RNode TCP, Dire Wolf, Reticulum KISS, etc.).
    pub async fn connect_tcp(
        addr: &str,
        mtu: usize,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let stream = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr))
            .await
            .map_err(|_| format!("KISS TCP connect timed out: {}", addr))??;
        let _ = stream.set_nodelay(true);
        Ok(Self::from_async_stream(
            format!("kiss-tcp://{}", addr),
            stream,
            mtu.clamp(64, 1024),
        ))
    }

    /// Connects to a TCP-bridged Hayes AT dial-up modem (or virtual POTS exchange) and negotiates
    /// `ATZ` / `ATE0` / `ATDT` or `RING` -> `ATA` before entering KISS+PRLP packet mode.
    pub async fn connect_hayes_tcp(
        addr: &str,
        mode: HayesMode,
        mtu: usize,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let mut stream = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr))
            .await
            .map_err(|_| format!("Hayes modem TCP connect timed out: {}", addr))??;
        let _ = stream.set_nodelay(true);
        let connect_banner = negotiate_hayes_at(&mut stream, &mode).await?;
        Ok(Self::from_async_stream(
            format!("modem://{} ({})", addr, connect_banner),
            stream,
            mtu.clamp(64, 512),
        ))
    }

    /// Opens an OS serial port, USB LoRa RNode, or Bluetooth RFCOMM device (`/dev/ttyUSB0`,
    /// `/dev/rfcomm0`, `COM3`) and streams KISS-framed PRLP packets.
    pub fn open_serial_device(
        device_path: &str,
        mtu: usize,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let mut reader = std::fs::OpenOptions::new().read(true).open(device_path)?;
        let mut writer = std::fs::OpenOptions::new().write(true).open(device_path)?;

        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(256);
        let (event_tx, _) = broadcast::channel::<TransportEvent>(256);

        let ev_tx_clone = event_tx.clone();
        std::thread::spawn(move || {
            let mut kiss = KissDecoder::new();
            let mut reasm = PrlpReassembler::new();
            let mut buf = [0u8; 512];
            while let Ok(n) = reader.read(&mut buf) {
                if n == 0 {
                    std::thread::sleep(Duration::from_millis(20));
                    continue;
                }
                for frame in kiss.push_bytes(&buf[..n]) {
                    if let Some(ev) = reasm.feed_packet(&frame) {
                        let _ = ev_tx_clone.send(ev);
                    }
                }
            }
        });

        let write_handle = tokio::task::spawn_blocking(move || {
            while let Some(frame) = out_rx.blocking_recv() {
                if writer.write_all(&frame).is_err() || writer.flush().is_err() {
                    break;
                }
            }
        });

        Ok(Self {
            label: format!("serial://{}", device_path),
            mtu: mtu.clamp(64, 512),
            out_tx,
            event_tx,
            task_handles: vec![write_handle.abort_handle()],
        })
    }

    fn from_async_stream(label: String, stream: TcpStream, mtu: usize) -> Self {
        let (mut rd, mut wr) = stream.into_split();
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(256);
        let (event_tx, _) = broadcast::channel::<TransportEvent>(256);

        let ev_tx_clone = event_tx.clone();
        let read_task = tokio::spawn(async move {
            let mut kiss = KissDecoder::new();
            let mut reasm = PrlpReassembler::new();
            let mut buf = [0u8; 1024];
            loop {
                match rd.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        for frame in kiss.push_bytes(&buf[..n]) {
                            if let Some(ev) = reasm.feed_packet(&frame) {
                                let _ = ev_tx_clone.send(ev);
                            }
                        }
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

        Self {
            label,
            mtu,
            out_tx,
            event_tx,
            task_handles: vec![read_task.abort_handle(), write_task.abort_handle()],
        }
    }

    pub fn label(&self) -> &str {
        &self.label
    }

    pub fn mtu(&self) -> usize {
        self.mtu
    }
}

#[async_trait]
impl TransportAdapter for KissTransportAdapter {
    async fn send_event(
        &self,
        _peer: &PeerAddress,
        event: &TransportEvent,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        if !is_low_bandwidth_eligible(event) {
            return Ok(());
        }
        let chunks = prlp_encode_event(event, self.mtu)?;
        for chunk in chunks {
            let framed = kiss_encode(&chunk);
            self.out_tx
                .send(framed)
                .await
                .map_err(|_| format!("KISS transport {} disconnected", self.label))?;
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
    async fn test_hayes_at_pots_dialup_modem_handshake_and_event_delivery() {
        // Simulated POTS telephone modem server accepting ATZ -> ATE0 -> ATDT -> CONNECT -> raw KISS echo
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let modem_sim = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut line = Vec::new();
            let mut b = [0u8; 1];
            let mut connected = false;
            while !connected {
                if sock.read_exact(&mut b).await.is_err() {
                    return;
                }
                line.push(b[0]);
                if b[0] == b'\n' {
                    let s = String::from_utf8_lossy(&line).trim().to_uppercase();
                    line.clear();
                    if s == "ATZ" || s == "ATE0" {
                        let _ = sock.write_all(b"OK\r\n").await;
                    } else if s.starts_with("ATDT") {
                        let _ = sock.write_all(b"CONNECT 33600\r\n").await;
                        connected = true;
                    }
                }
            }
            // Once CONNECT is established, bridge/echo raw KISS bytes back to verify full-duplex PRLP
            let mut buf = [0u8; 512];
            while let Ok(n) = sock.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                if sock.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        });

        let adapter = KissTransportAdapter::connect_hayes_tcp(
            &addr.to_string(),
            HayesMode::Dial("555-0199".to_string()),
            200,
        )
        .await
        .expect("Hayes AT dial should negotiate CONNECT");
        assert!(adapter.label().contains("CONNECT 33600"));

        let mut rx = adapter.subscribe().await;
        let ping = TransportEvent::Ping {
            listening_addr: PeerAddress::Serial("pots-5550199".to_string()),
        };
        adapter
            .send_event(&PeerAddress::Serial("pots-5550199".to_string()), &ping)
            .await
            .unwrap();

        let received = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("should receive over dial-up KISS")
            .unwrap();
        assert!(matches!(received, TransportEvent::Ping { .. }));
        modem_sim.abort();
    }
}
