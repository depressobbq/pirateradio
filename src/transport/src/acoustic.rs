//! Pure-Rust Bell 202 AFSK Acoustic & POTS Voice-Modem DSP (`audio://`)
//!
//! Modulates Pirate Radio `TransportEvent`s into standard Bell 202 Audio Frequency-Shift
//! Keying (1200 Hz Mark = bit `1`, 2200 Hz Space = bit `0`) PCM/WAV audio tones—and
//! demodulates incoming audio recordings or live microphone/line-in PCM back into verified
//! `TransportEvent`s.
//!
//! Works over:
//! - Analog POTS voice telephone calls & voicemail
//! - Handheld VHF/UHF/FRS walkie-talkies (VOX or audio cable)
//! - HF/SSB ham radio transceivers
//! - Speaker-to-microphone acoustic coupling right from Swarm Spaces!

use crate::prlp::{
    crc32_ieee, is_low_bandwidth_eligible, prlp_encode_event_with_key, PrlpReassembler,
};
use crate::{PeerAddress, TransportAdapter, TransportEvent};
use async_trait::async_trait;
use pirate_block::derive_prlp_link_key;
use serde::Serialize;
use std::collections::VecDeque;
use std::f64::consts::TAU;
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use tokio::sync::broadcast;

pub const ACOUSTIC_SAMPLE_RATE: u32 = 48_000;
pub const MARK_FREQ_HZ: f64 = 1200.0;
pub const SPACE_FREQ_HZ: f64 = 2200.0;
const FRAME_DELIM: [u8; 2] = [0x7E, 0xA5];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcousticBaud {
    /// Classic Bell 202 1200-baud packet radio (40 samples/bit @ 48 kHz).
    Baud1200,
    /// Ultra-robust 300-baud mode for noisy analog POTS phone lines & HF radio (160 samples/bit).
    Baud300,
}

impl AcousticBaud {
    pub fn from_u32(v: u32) -> Self {
        if v <= 600 {
            AcousticBaud::Baud300
        } else {
            AcousticBaud::Baud1200
        }
    }

    pub fn samples_per_bit(self) -> usize {
        match self {
            AcousticBaud::Baud1200 => 40,
            AcousticBaud::Baud300 => 160,
        }
    }

    pub fn baud_rate(self) -> u32 {
        match self {
            AcousticBaud::Baud1200 => 1200,
            AcousticBaud::Baud300 => 300,
        }
    }
}

/// Encapsulates raw PRLP payload bytes with a sync preamble, delimiter, length, and CRC32.
fn wrap_acoustic_frame(payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(payload.len() + 14);
    frame.extend_from_slice(&[0xAA, 0xAA, 0xAA, 0xAA]);
    frame.extend_from_slice(&FRAME_DELIM);
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    frame.extend_from_slice(&crc32_ieee(payload).to_be_bytes());
    frame
}

/// Continuous-phase Bell 202 AFSK modulator producing 48 kHz mono 16-bit PCM samples.
pub fn modulate_bytes_to_pcm(payloads: &[Vec<u8>], baud: AcousticBaud) -> Vec<i16> {
    let spb = baud.samples_per_bit();
    let mut bits: Vec<bool> = Vec::new();

    // Leading Mark carrier (40 bits) so receiver AGC & phone line echo canceller settle
    bits.resize(40, true);

    for payload in payloads {
        let frame = wrap_acoustic_frame(payload);
        for &byte in &frame {
            // UART 8N1: Start bit (0), 8 data bits LSB-first, Stop bit (1)
            bits.push(false);
            for bit_idx in 0..8 {
                bits.push(((byte >> bit_idx) & 1) != 0);
            }
            bits.push(true);
        }
        // Inter-frame Mark guard (16 bits)
        bits.extend(std::iter::repeat_n(true, 16));
    }
    bits.extend(std::iter::repeat_n(true, 24));

    let mut pcm = Vec::with_capacity(bits.len() * spb);
    let mut phase = 0.0_f64;
    let amplitude = 24_000.0_f64;

    for bit in bits {
        let freq = if bit { MARK_FREQ_HZ } else { SPACE_FREQ_HZ };
        let phase_step = TAU * freq / (ACOUSTIC_SAMPLE_RATE as f64);
        for _ in 0..spb {
            pcm.push((phase.sin() * amplitude) as i16);
            phase += phase_step;
            if phase >= TAU {
                phase -= TAU;
            }
        }
    }
    pcm
}

/// Encodes a Pirate Radio `TransportEvent` directly into a playable 48 kHz mono PCM `.wav` file
/// using mandatory AEAD encryption (default swarm key).
pub fn encode_event_to_wav(
    event: &TransportEvent,
    baud: AcousticBaud,
) -> Result<(Vec<u8>, usize, f64), String> {
    let key = derive_prlp_link_key(None);
    encode_event_to_wav_with_key(event, baud, &key)
}

/// Encodes a Pirate Radio `TransportEvent` into a playable 48 kHz mono PCM `.wav` file
/// encrypted with an explicit 256-bit PRLP link key.
pub fn encode_event_to_wav_with_key(
    event: &TransportEvent,
    baud: AcousticBaud,
    link_key: &[u8; 32],
) -> Result<(Vec<u8>, usize, f64), String> {
    let chunks = prlp_encode_event_with_key(event, 180, link_key)?;
    let chunk_count = chunks.len();
    let pcm = modulate_bytes_to_pcm(&chunks, baud);
    let duration_secs = pcm.len() as f64 / ACOUSTIC_SAMPLE_RATE as f64;
    let wav = encode_pcm16_to_wav(&pcm, ACOUSTIC_SAMPLE_RATE);
    Ok((wav, chunk_count, duration_secs))
}

/// Standard RIFF/WAVE 16-bit mono PCM encoder.
pub fn encode_pcm16_to_wav(samples: &[i16], sample_rate: u32) -> Vec<u8> {
    let data_bytes = (samples.len() * 2) as u32;
    let mut wav = Vec::with_capacity(44 + data_bytes as usize);
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&(36 + data_bytes).to_le_bytes());
    wav.extend_from_slice(b"WAVE");
    wav.extend_from_slice(b"fmt ");
    wav.extend_from_slice(&16u32.to_le_bytes()); // PCM chunk size
    wav.extend_from_slice(&1u16.to_le_bytes()); // PCM format
    wav.extend_from_slice(&1u16.to_le_bytes()); // Mono
    wav.extend_from_slice(&sample_rate.to_le_bytes());
    wav.extend_from_slice(&(sample_rate * 2).to_le_bytes()); // Byte rate
    wav.extend_from_slice(&2u16.to_le_bytes()); // Block align
    wav.extend_from_slice(&16u16.to_le_bytes()); // Bits per sample
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_bytes.to_le_bytes());
    for &s in samples {
        wav.extend_from_slice(&s.to_le_bytes());
    }
    wav
}

/// Decodes a 16-bit PCM WAV file (mono or stereo, auto-resampling to 48 kHz if needed).
pub fn decode_wav_to_pcm48k(wav: &[u8]) -> Result<Vec<i16>, String> {
    if wav.len() < 44 || &wav[0..4] != b"RIFF" || &wav[8..12] != b"WAVE" {
        return Err("Not a valid RIFF/WAVE audio file".to_string());
    }
    let mut pos = 12;
    let mut channels = 1u16;
    let mut sample_rate = ACOUSTIC_SAMPLE_RATE;
    let mut bits_per_sample = 16u16;
    let mut data_slice: Option<&[u8]> = None;

    while pos + 8 <= wav.len() {
        let id = &wav[pos..pos + 4];
        let size = u32::from_le_bytes([wav[pos + 4], wav[pos + 5], wav[pos + 6], wav[pos + 7]])
            as usize;
        pos += 8;
        if pos + size > wav.len() {
            break;
        }
        if id == b"fmt " && size >= 16 {
            channels = u16::from_le_bytes([wav[pos + 2], wav[pos + 3]]).max(1);
            sample_rate = u32::from_le_bytes([
                wav[pos + 4],
                wav[pos + 5],
                wav[pos + 6],
                wav[pos + 7],
            ])
            .max(8000);
            bits_per_sample = u16::from_le_bytes([wav[pos + 14], wav[pos + 15]]);
        } else if id == b"data" {
            data_slice = Some(&wav[pos..pos + size]);
        }
        pos += size + (size % 2);
    }

    if bits_per_sample != 16 {
        return Err(format!(
            "Unsupported WAV bit depth {} (expected 16-bit PCM)",
            bits_per_sample
        ));
    }
    let raw = data_slice.ok_or_else(|| "WAV file missing 'data' chunk".to_string())?;
    let stride = (channels as usize) * 2;
    let frame_count = raw.len() / stride;
    let mut mono = Vec::with_capacity(frame_count);
    for i in 0..frame_count {
        let base = i * stride;
        let sample = i16::from_le_bytes([raw[base], raw[base + 1]]);
        mono.push(sample);
    }

    if sample_rate == ACOUSTIC_SAMPLE_RATE {
        return Ok(mono);
    }

    // Simple linear resampler to 48 kHz so browser 44.1 kHz / 16 kHz recordings work seamlessly
    let out_len = ((mono.len() as u64) * (ACOUSTIC_SAMPLE_RATE as u64) / (sample_rate as u64))
        as usize;
    let mut resampled = Vec::with_capacity(out_len);
    for i in 0..out_len {
        let src_pos = (i as f64) * (sample_rate as f64) / (ACOUSTIC_SAMPLE_RATE as f64);
        let idx = src_pos as usize;
        let frac = src_pos - (idx as f64);
        let s0 = *mono.get(idx).unwrap_or(&0) as f64;
        let s1 = *mono.get(idx + 1).unwrap_or(&mono[idx.min(mono.len().saturating_sub(1))]) as f64;
        resampled.push((s0 + (s1 - s0) * frac) as i16);
    }
    Ok(resampled)
}

/// Quadrature I/Q matched-filter energy at `freq_hz` over `window`.
fn tone_energy(window: &[i16], freq_hz: f64) -> f64 {
    let step = TAU * freq_hz / (ACOUSTIC_SAMPLE_RATE as f64);
    let mut i_acc = 0.0_f64;
    let mut q_acc = 0.0_f64;
    for (k, &s) in window.iter().enumerate() {
        let x = s as f64;
        let angle = step * (k as f64);
        i_acc += x * angle.cos();
        q_acc += x * angle.sin();
    }
    i_acc * i_acc + q_acc * q_acc
}

/// Demodulates 48 kHz PCM audio into raw verified PRLP frame payloads at a given baud rate.
pub fn demodulate_pcm_to_bytes(pcm: &[i16], baud: AcousticBaud) -> Vec<Vec<u8>> {
    let spb = baud.samples_per_bit();
    let win = (spb / 2).max(16);
    if pcm.len() < spb * 12 {
        return Vec::new();
    }

    // Compute per-sample Mark vs Space soft decision
    let mut is_mark = vec![true; pcm.len().saturating_sub(win)];
    for idx in 0..is_mark.len() {
        let slice = &pcm[idx..idx + win];
        let e_mark = tone_energy(slice, MARK_FREQ_HZ);
        let e_space = tone_energy(slice, SPACE_FREQ_HZ);
        is_mark[idx] = e_mark >= e_space;
    }

    // UART 8N1 bit slicer synced on Mark (1) -> Space (0) start-bit falling edges
    let mut bytes = Vec::new();
    let mut i = 1usize;
    let limit = is_mark.len();
    while i + spb * 10 < limit {
        // Detect falling edge (Mark -> Space) with confirmation at quarter-bit
        if is_mark[i - 1] && !is_mark[i] && !is_mark[i + spb / 4] {
            let mut val = 0u8;
            for bit_idx in 0..8 {
                let sample_pos = i + spb + (bit_idx * spb) + (spb / 2);
                if sample_pos < limit && is_mark[sample_pos] {
                    val |= 1 << bit_idx;
                }
            }
            bytes.push(val);
            // Advance to middle of Stop bit so next falling edge triggers cleanly
            i += spb * 9 + (spb / 2);
        } else {
            i += 1;
        }
    }

    // Scan decoded byte stream for [0x7E, 0xA5] delimiter + valid CRC32
    let mut payloads = Vec::new();
    let mut p = 0usize;
    while p + 8 <= bytes.len() {
        if bytes[p] == FRAME_DELIM[0] && bytes[p + 1] == FRAME_DELIM[1] {
            let len = u16::from_be_bytes([bytes[p + 2], bytes[p + 3]]) as usize;
            if len > 0 && len <= 1024 && p + 4 + len + 4 <= bytes.len() {
                let payload = &bytes[p + 4..p + 4 + len];
                let expected_crc = u32::from_be_bytes([
                    bytes[p + 4 + len],
                    bytes[p + 4 + len + 1],
                    bytes[p + 4 + len + 2],
                    bytes[p + 4 + len + 3],
                ]);
                if crc32_ieee(payload) == expected_crc {
                    payloads.push(payload.to_vec());
                    p += 4 + len + 4;
                    continue;
                }
            }
        }
        p += 1;
    }

    payloads
}

/// Auto-detects 1200 baud or 300 baud Bell 202 AFSK in a WAV file and recovers any `TransportEvent`s
/// (encrypted with the default swarm PRLP link key).
pub fn decode_wav_to_events(wav: &[u8]) -> Result<(Vec<TransportEvent>, AcousticBaud), String> {
    let key = derive_prlp_link_key(None);
    decode_wav_to_events_with_key(wav, &key)
}

/// Auto-detects 1200 baud or 300 baud Bell 202 AFSK in a WAV file and decrypts/recovers
/// `TransportEvent`s using `link_key`. Rejects unencrypted or wrong-key frames.
pub fn decode_wav_to_events_with_key(
    wav: &[u8],
    link_key: &[u8; 32],
) -> Result<(Vec<TransportEvent>, AcousticBaud), String> {
    let pcm = decode_wav_to_pcm48k(wav)?;
    for baud in [AcousticBaud::Baud1200, AcousticBaud::Baud300] {
        let frames = demodulate_pcm_to_bytes(&pcm, baud);
        if !frames.is_empty() {
            let mut reasm = PrlpReassembler::with_key(*link_key);
            let mut events = Vec::new();
            for f in frames {
                if let Some(ev) = reasm.feed_packet(&f) {
                    events.push(ev);
                }
            }
            if !events.is_empty() {
                return Ok((events, baud));
            }
        }
    }
    Err("No valid AEAD-encrypted Bell 202 AFSK Pirate Radio frames detected in audio".to_string())
}

/// Where live modulated Bell 202 AFSK voice-modem audio should be routed/piped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcousticOutputRoute {
    /// Queue WAV bursts for live WebAudio playback in Swarm Spaces (selectable speaker/virtual cable via `setSinkId`).
    BrowserAudio,
    /// Pipe WAV bursts directly to the local OS audio system (`paplay`/`pw-play`/`aplay` on Linux, SoundPlayer on Windows).
    SystemAudio { sink: Option<String> },
    /// Pipe WAV bursts to an external command (prefix `|` or `cmd:`) or write to a file/FIFO path.
    FileOrCommand { target: String },
    /// Internal DSP audio loopback self-test: modulates to 48 kHz WAV and demodulates back into the node.
    Loopback,
}

impl AcousticOutputRoute {
    pub fn describe(&self) -> String {
        match self {
            AcousticOutputRoute::BrowserAudio => "browser-audio (WebAudio device picker)".to_string(),
            AcousticOutputRoute::SystemAudio { sink: Some(s) } if !s.trim().is_empty() => {
                format!("system-audio ({})", s.trim())
            }
            AcousticOutputRoute::SystemAudio { .. } => "system-audio (OS default speakers)".to_string(),
            AcousticOutputRoute::FileOrCommand { target } => format!("pipe ({})", target.trim()),
            AcousticOutputRoute::Loopback => "loopback (DSP audio self-test)".to_string(),
        }
    }

    pub fn from_parts(mode: &str, target: Option<&str>) -> Self {
        let clean_target = target.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        match mode.trim().to_lowercase().as_str() {
            "system" | "system_audio" | "speakers" => AcousticOutputRoute::SystemAudio {
                sink: clean_target,
            },
            "file" | "fifo" | "pipe" | "file_pipe" | "command" => AcousticOutputRoute::FileOrCommand {
                target: clean_target.unwrap_or_else(|| "/tmp/pirate-radio-bell202.wav".to_string()),
            },
            "loopback" | "self_test" => AcousticOutputRoute::Loopback,
            _ => AcousticOutputRoute::BrowserAudio,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AudioSinkInfo {
    pub id: String,
    pub name: String,
    pub backend: String,
}

#[derive(Debug, Clone)]
pub struct AcousticTxBurst {
    pub seq: u64,
    pub baud: u32,
    pub chunks: usize,
    pub duration_secs: f64,
    pub wav_bytes: Vec<u8>,
    pub created_ms: u64,
    pub route: String,
}

/// Discovers available local OS audio output sinks so users can route voice-modem audio directly
/// to speakers, headphones, USB radio interfaces, or virtual audio cables.
pub fn list_system_audio_sinks() -> Vec<AudioSinkInfo> {
    let mut sinks = vec![AudioSinkInfo {
        id: String::new(),
        name: "System Default Audio Output".to_string(),
        backend: "default".to_string(),
    }];

    #[cfg(target_os = "linux")]
    {
        if let Ok(out) = std::process::Command::new("pactl")
            .args(["list", "short", "sinks"])
            .output()
        {
            if out.status.success() {
                let stdout = String::from_utf8_lossy(&out.stdout);
                for line in stdout.lines() {
                    let cols: Vec<&str> = line.split('\t').collect();
                    if cols.len() >= 2 {
                        let id = cols[1].trim().to_string();
                        if !id.is_empty() {
                            sinks.push(AudioSinkInfo {
                                name: format!("Pulse/PipeWire: {}", id),
                                id,
                                backend: "pulseaudio".to_string(),
                            });
                        }
                    }
                }
            }
        }
        if sinks.len() == 1 {
            if let Ok(out) = std::process::Command::new("aplay").arg("-L").output() {
                if out.status.success() {
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    for line in stdout.lines() {
                        if !line.starts_with(' ') && !line.starts_with('\t') {
                            let id = line.trim();
                            if id.starts_with("default")
                                || id.starts_with("sysdefault")
                                || id.starts_with("plughw:")
                                || id.starts_with("hw:")
                            {
                                sinks.push(AudioSinkInfo {
                                    name: format!("ALSA: {}", id),
                                    id: id.to_string(),
                                    backend: "alsa".to_string(),
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let ps_cmd = "Get-CimInstance Win32_SoundDevice | Select-Object -ExpandProperty Name";
        if let Ok(out) = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", ps_cmd])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            if out.status.success() {
                let stdout = String::from_utf8_lossy(&out.stdout);
                for line in stdout.lines() {
                    let name = line.trim();
                    if !name.is_empty() {
                        sinks.push(AudioSinkInfo {
                            id: name.to_string(),
                            name: name.to_string(),
                            backend: "windows-audio".to_string(),
                        });
                    }
                }
            }
        }
    }

    sinks
}

fn dispatch_wav_to_system_audio(wav: &[u8], sink: Option<&str>) {
    let wav_owned = wav.to_vec();
    let sink_owned = sink.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    std::thread::spawn(move || {
        #[cfg(target_os = "linux")]
        {
            let try_pipe = |prog: &str, args: &[&str]| -> bool {
                let Ok(mut child) = std::process::Command::new(prog)
                    .args(args)
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                else {
                    return false;
                };
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(&wav_owned);
                }
                child.wait().map(|s| s.success()).unwrap_or(false)
            };

            if let Some(ref dev) = sink_owned {
                let dev_arg = format!("--device={}", dev);
                if try_pipe("paplay", &[&dev_arg]) {
                    return;
                }
                let target_arg = format!("--target={}", dev);
                if try_pipe("pw-play", &[&target_arg, "-"]) {
                    return;
                }
                let _ = try_pipe("aplay", &["-q", "-D", dev, "-"]);
            } else {
                if try_pipe("paplay", &[]) {
                    return;
                }
                if try_pipe("pw-play", &["-"]) {
                    return;
                }
                let _ = try_pipe("aplay", &["-q", "-"]);
            }
        }

        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            let _ = &sink_owned;
            let tmp = std::env::temp_dir().join(format!(
                "pirate_bell202_{}.wav",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos()
            ));
            if std::fs::write(&tmp, &wav_owned).is_ok() {
                let script = format!(
                    "(New-Object Media.SoundPlayer '{}').PlaySync()",
                    tmp.display().to_string().replace('\'', "''")
                );
                let _ = std::process::Command::new("powershell")
                    .args(["-NoProfile", "-NonInteractive", "-Command", &script])
                    .creation_flags(CREATE_NO_WINDOW)
                    .output();
                let _ = std::fs::remove_file(&tmp);
            }
        }
    });
}

fn dispatch_wav_to_file_or_command(wav: &[u8], target: &str) {
    let wav_owned = wav.to_vec();
    let target_owned = target.trim().to_string();
    std::thread::spawn(move || {
        let cmd_str = target_owned
            .strip_prefix('|')
            .or_else(|| target_owned.strip_prefix("cmd:"))
            .map(str::trim);
        if let Some(cmd_line) = cmd_str {
            let parts: Vec<&str> = cmd_line.split_whitespace().collect();
            if let Some((prog, args)) = parts.split_first() {
                if let Ok(mut child) = std::process::Command::new(prog)
                    .args(args)
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                {
                    if let Some(mut stdin) = child.stdin.take() {
                        let _ = stdin.write_all(&wav_owned);
                    }
                    let _ = child.wait();
                }
            }
        } else if !target_owned.is_empty() {
            let _ = std::fs::write(&target_owned, &wav_owned);
        }
    });
}

/// Live activatable Bell 202 AFSK Voice-Modem `TransportAdapter`.
/// Can be toggled on/off in `TransportHub`, automatically modulates outgoing low-bandwidth swarm
/// packets with mandatory AEAD encryption, routes audio to Browser WebAudio, OS Speakers/Sinks,
/// external File/FIFO/Command pipes, or DSP Loopback, and ingests demodulated RX audio.
pub struct AcousticTransportAdapter {
    baud: AcousticBaud,
    route: AcousticOutputRoute,
    link_key: [u8; 32],
    tx_seq: AtomicU64,
    tx_queue: Mutex<VecDeque<AcousticTxBurst>>,
    event_tx: broadcast::Sender<TransportEvent>,
}

impl AcousticTransportAdapter {
    pub fn new(baud: AcousticBaud, route: AcousticOutputRoute, passphrase: Option<&str>) -> Self {
        let (event_tx, _) = broadcast::channel(128);
        Self {
            baud,
            route,
            link_key: derive_prlp_link_key(passphrase),
            tx_seq: AtomicU64::new(1),
            tx_queue: Mutex::new(VecDeque::with_capacity(16)),
            event_tx,
        }
    }

    pub fn baud(&self) -> AcousticBaud {
        self.baud
    }

    pub fn route(&self) -> &AcousticOutputRoute {
        &self.route
    }

    pub fn link_key(&self) -> &[u8; 32] {
        &self.link_key
    }

    /// Modulates an event into an AEAD-encrypted Bell 202 WAV burst, dispatches it to the
    /// configured audio output route, and records it in the live TX burst queue.
    pub fn transmit_event(&self, event: &TransportEvent) -> Result<AcousticTxBurst, String> {
        let (wav_bytes, chunks, duration_secs) =
            encode_event_to_wav_with_key(event, self.baud, &self.link_key)?;
        let seq = self.tx_seq.fetch_add(1, Ordering::Relaxed);
        let created_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        match &self.route {
            AcousticOutputRoute::BrowserAudio => {}
            AcousticOutputRoute::SystemAudio { sink } => {
                dispatch_wav_to_system_audio(&wav_bytes, sink.as_deref());
            }
            AcousticOutputRoute::FileOrCommand { target } => {
                dispatch_wav_to_file_or_command(&wav_bytes, target);
            }
            AcousticOutputRoute::Loopback => {
                if let Ok((events, _)) = decode_wav_to_events_with_key(&wav_bytes, &self.link_key) {
                    for ev in events {
                        let _ = self.event_tx.send(ev);
                    }
                }
            }
        }

        let burst = AcousticTxBurst {
            seq,
            baud: self.baud.baud_rate(),
            chunks,
            duration_secs,
            wav_bytes,
            created_ms,
            route: self.route.describe(),
        };
        if let Ok(mut q) = self.tx_queue.lock() {
            q.push_back(burst.clone());
            while q.len() > 16 {
                q.pop_front();
            }
        }
        Ok(burst)
    }

    /// Returns all transmitted WAV bursts with `seq > after_seq` for live WebAudio playback/monitoring.
    pub fn poll_tx_bursts(&self, after_seq: u64) -> Vec<AcousticTxBurst> {
        self.tx_queue
            .lock()
            .map(|q| q.iter().filter(|b| b.seq > after_seq).cloned().collect())
            .unwrap_or_default()
    }

    /// Demodulates incoming Bell 202 audio WAV bytes and forwards verified events to the node.
    pub fn ingest_wav(&self, wav: &[u8]) -> Result<(Vec<TransportEvent>, AcousticBaud), String> {
        let (events, detected) = decode_wav_to_events_with_key(wav, &self.link_key)?;
        for ev in &events {
            let _ = self.event_tx.send(ev.clone());
        }
        Ok((events, detected))
    }
}

#[async_trait]
impl TransportAdapter for AcousticTransportAdapter {
    async fn send_event(
        &self,
        _peer: &PeerAddress,
        event: &TransportEvent,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        if !is_low_bandwidth_eligible(event) {
            return Ok(());
        }
        let _ = self.transmit_event(event)?;
        Ok(())
    }

    async fn subscribe(&self) -> broadcast::Receiver<TransportEvent> {
        self.event_tx.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PeerAddress;

    #[test]
    fn test_bell202_acoustic_modem_1200_and_300_baud_with_line_noise() {
        let event = TransportEvent::Ping {
            listening_addr: PeerAddress::Serial("pots-voice-line".to_string()),
        };

        for baud in [AcousticBaud::Baud1200, AcousticBaud::Baud300] {
            let (wav, chunks, dur) = encode_event_to_wav(&event, baud).expect("modulate WAV");
            assert!(chunks >= 1);
            assert!(dur > 0.1);

            // Inject deterministic analog POTS line hiss into PCM samples before decoding
            let mut pcm = decode_wav_to_pcm48k(&wav).unwrap();
            let mut lcg: u32 = 0x1234_5678;
            for s in &mut pcm {
                lcg = lcg.wrapping_mul(1664525).wrapping_add(1013904223);
                let noise = ((lcg >> 22) as i32 - 512) * 3; // ~ +/- 1500 amplitude hiss
                *s = (*s as i32 + noise).clamp(i16::MIN as i32, i16::MAX as i32) as i16;
            }
            let noisy_wav = encode_pcm16_to_wav(&pcm, ACOUSTIC_SAMPLE_RATE);

            let (decoded, detected_baud) =
                decode_wav_to_events(&noisy_wav).expect("demodulate noisy Bell 202 audio");
            assert_eq!(detected_baud, baud);
            assert_eq!(decoded.len(), 1);
            assert!(matches!(decoded[0], TransportEvent::Ping { .. }));
        }
    }
}
