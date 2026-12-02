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

use crate::prlp::{crc32_ieee, prlp_encode_event, PrlpReassembler};
use crate::TransportEvent;
use std::f64::consts::TAU;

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

/// Encodes a Pirate Radio `TransportEvent` directly into a playable 48 kHz mono PCM `.wav` file.
pub fn encode_event_to_wav(
    event: &TransportEvent,
    baud: AcousticBaud,
) -> Result<(Vec<u8>, usize, f64), String> {
    let chunks = prlp_encode_event(event, 180)?;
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

/// Auto-detects 1200 baud or 300 baud Bell 202 AFSK in a WAV file and recovers any `TransportEvent`s.
pub fn decode_wav_to_events(wav: &[u8]) -> Result<(Vec<TransportEvent>, AcousticBaud), String> {
    let pcm = decode_wav_to_pcm48k(wav)?;
    for baud in [AcousticBaud::Baud1200, AcousticBaud::Baud300] {
        let frames = demodulate_pcm_to_bytes(&pcm, baud);
        if !frames.is_empty() {
            let mut reasm = PrlpReassembler::new();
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
    Err("No valid Bell 202 AFSK Pirate Radio frames detected in audio".to_string())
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
