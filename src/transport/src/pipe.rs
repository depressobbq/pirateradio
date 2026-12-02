//! Universal External Pipe / Plugin Transport (`pipe://`)
//!
//! Spawns any external executable or script (`--pipe-transport "python3 bridge.py"`)
//! and exchanges KISS-framed PRLP packets over `stdin` / `stdout`.
//! Enables instant user-written bridges for Tor, I2P, Yggdrasil, BLE GATT, GNU Radio SDRs,
//! or exotic hardware without modifying or recompiling Pirate Radio.

use crate::prlp::{
    is_low_bandwidth_eligible, kiss_encode, prlp_encode_event, KissDecoder, PrlpReassembler,
};
use crate::{PeerAddress, TransportAdapter, TransportEvent};
use async_trait::async_trait;
use std::process::Stdio;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::{broadcast, mpsc};

pub struct PipeTransportAdapter {
    label: String,
    mtu: usize,
    out_tx: mpsc::Sender<Vec<u8>>,
    event_tx: broadcast::Sender<TransportEvent>,
    task_handles: Vec<tokio::task::AbortHandle>,
}

impl Drop for PipeTransportAdapter {
    fn drop(&mut self) {
        for h in &self.task_handles {
            h.abort();
        }
    }
}

impl PipeTransportAdapter {
    /// Spawns `command_line` (split on whitespace: program + args) with piped `stdin`/`stdout`.
    pub fn spawn(
        command_line: &str,
        mtu: usize,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let parts: Vec<&str> = command_line.split_whitespace().collect();
        let Some((prog, args)) = parts.split_first() else {
            return Err("Empty pipe transport command".into());
        };

        let mut child = Command::new(prog)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()?;

        let mut child_stdin = child.stdin.take().ok_or("Failed to open pipe stdin")?;
        let mut child_stdout = child.stdout.take().ok_or("Failed to open pipe stdout")?;

        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(256);
        let (event_tx, _) = broadcast::channel::<TransportEvent>(256);

        let ev_tx_clone = event_tx.clone();
        let read_task = tokio::spawn(async move {
            let mut kiss = KissDecoder::new();
            let mut reasm = PrlpReassembler::new();
            let mut buf = [0u8; 1024];
            loop {
                match child_stdout.read(&mut buf).await {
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
            let _ = child.wait().await;
        });

        let write_task = tokio::spawn(async move {
            while let Some(frame) = out_rx.recv().await {
                if child_stdin.write_all(&frame).await.is_err() || child_stdin.flush().await.is_err()
                {
                    break;
                }
            }
        });

        Ok(Self {
            label: format!("pipe://{}", prog),
            mtu: mtu.clamp(64, 1024),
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
impl TransportAdapter for PipeTransportAdapter {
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
                .map_err(|_| format!("Pipe transport {} closed", self.label))?;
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
    use std::time::Duration;

    #[tokio::test]
    async fn test_pipe_transport_loopback_with_cat() {
        let adapter = PipeTransportAdapter::spawn("cat", 200).expect("spawn cat loopback");
        let mut rx = adapter.subscribe().await;

        let ev = TransportEvent::Ping {
            listening_addr: PeerAddress::Physical("pipe-plugin".to_string()),
        };
        adapter
            .send_event(&PeerAddress::Physical("pipe-plugin".to_string()), &ev)
            .await
            .unwrap();

        let got = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("should echo via pipe subprocess")
            .unwrap();
        assert!(matches!(got, TransportEvent::Ping { .. }));
    }
}
