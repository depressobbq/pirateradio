//! Cryptographic Primitives for Forward-Secret Transport & End-to-End Encrypted DMs
//!
//! Built strictly on audited RustCrypto (`curve25519-dalek`, `ed25519-dalek`, `sha2`) and
//! `blake3` primitives with `#![forbid(unsafe_code)]`:
//! - **X25519 Ephemeral Diffie-Hellman** (RFC 7748) for forward-secret TCP peer handshakes.
//! - **Ed25519 → X25519 Key Agreement** (RFC 8032 / libsodium compatible) for E2EE DMs using
//!   existing sovereign Ed25519 identities and delegated device keys.
//! - **BLAKE3-XOF + Keyed BLAKE3-MAC (Encrypt-then-MAC AEAD)** with 256-bit keys, 192-bit
//!   nonces, AAD binding, and constant-time tag verification.

use crate::{parse_hex_32, to_hex};
use curve25519_dalek::constants::X25519_BASEPOINT;
use curve25519_dalek::edwards::CompressedEdwardsY;
use curve25519_dalek::montgomery::MontgomeryPoint;
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha512};

pub const E2EE_DM_PREFIX: &str = "e2ee:v1:";
pub const AEAD_NONCE_LEN: usize = 24;
pub const AEAD_TAG_LEN: usize = 32;
pub const PRLP_ENC_VERSION_TAG: u8 = 0xE2;
const PRLP_AEAD_AAD: &[u8] = b"pirate-radio-prlp-v2";

/// Generates a cryptographically secure 192-bit random AEAD nonce from the OS CSPRNG.
pub fn random_aead_nonce() -> [u8; AEAD_NONCE_LEN] {
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

/// Derives a 256-bit AEAD key for secondary/radio/modem PRLP links (Meshtastic, KISS/RNode,
/// Bluetooth RFCOMM, Hayes POTS, External Pipe, and Bell 202 Acoustic AFSK).
/// Uses the global Pirate Radio swarm link key when `passphrase` is `None`/empty,
/// or a private isolated channel key when a custom passphrase is supplied.
pub fn derive_prlp_link_key(passphrase: Option<&str>) -> [u8; 32] {
    match passphrase.map(str::trim).filter(|s| !s.is_empty()) {
        Some(secret) => blake3::derive_key("pirate-radio-v2 prlp-private-link-key", secret.as_bytes()),
        None => blake3::derive_key(
            "pirate-radio-v2 prlp-default-swarm-key",
            b"pirate-radio-global-mesh-v2",
        ),
    }
}

/// Seals a compressed PRLP payload with authenticated encryption (BLAKE3-XOF + Keyed BLAKE3-MAC)
/// using a fresh 192-bit `OsRng` nonce. Format: `[0xE2 | 24-byte nonce | ciphertext || 32-byte MAC]`.
pub fn seal_prlp_payload(key: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    let nonce = random_aead_nonce();
    let ct_and_tag = aead_encrypt(key, &nonce, PRLP_AEAD_AAD, plaintext);
    let mut out = Vec::with_capacity(1 + AEAD_NONCE_LEN + ct_and_tag.len());
    out.push(PRLP_ENC_VERSION_TAG);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct_and_tag);
    out
}

/// Verifies and decrypts a sealed PRLP payload. Strictly rejects unencrypted or tampered payloads.
pub fn open_prlp_payload(key: &[u8; 32], wire: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if wire.len() < 1 + AEAD_NONCE_LEN + AEAD_TAG_LEN || wire[0] != PRLP_ENC_VERSION_TAG {
        return Err(CryptoError::InvalidCiphertext);
    }
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    nonce.copy_from_slice(&wire[1..1 + AEAD_NONCE_LEN]);
    aead_decrypt(key, &nonce, PRLP_AEAD_AAD, &wire[1 + AEAD_NONCE_LEN..])
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    InvalidPublicKey,
    LowOrderSharedSecret,
    InvalidCiphertext,
    AuthenticationFailed,
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CryptoError::InvalidPublicKey => write!(f, "Invalid Ed25519/X25519 public key"),
            CryptoError::LowOrderSharedSecret => write!(f, "Rejected low-order X25519 point"),
            CryptoError::InvalidCiphertext => write!(f, "Malformed encrypted payload"),
            CryptoError::AuthenticationFailed => {
                write!(f, "AEAD authentication tag verification failed")
            }
        }
    }
}

impl std::error::Error for CryptoError {}

/// Ephemeral X25519 keypair used for forward-secret peer-to-peer TCP transport handshakes.
pub struct EphemeralX25519 {
    secret: [u8; 32],
    public: [u8; 32],
}

impl EphemeralX25519 {
    pub fn generate() -> Self {
        let mut secret = [0u8; 32];
        OsRng.fill_bytes(&mut secret);
        let public = X25519_BASEPOINT.mul_clamped(secret).to_bytes();
        Self { secret, public }
    }

    pub fn public_bytes(&self) -> [u8; 32] {
        self.public
    }

    pub fn diffie_hellman(&self, peer_public: &[u8; 32]) -> Result<[u8; 32], CryptoError> {
        let shared = MontgomeryPoint(*peer_public)
            .mul_clamped(self.secret)
            .to_bytes();
        if shared.iter().all(|&b| b == 0) {
            return Err(CryptoError::LowOrderSharedSecret);
        }
        Ok(shared)
    }
}

/// Derives the RFC 8032 clamped Curve25519 scalar from an Ed25519 signing key seed.
fn ed25519_sk_to_x25519_scalar(signing_key: &SigningKey) -> [u8; 32] {
    let hash = Sha512::digest(signing_key.to_bytes());
    let mut scalar = [0u8; 32];
    scalar.copy_from_slice(&hash[..32]);
    scalar
}

/// Converts a 32-byte compressed Ed25519 verifying key into its birationally equivalent
/// Curve25519 Montgomery u-coordinate.
pub fn ed25519_pk_to_x25519(ed_pubkey: &[u8; 32]) -> Result<[u8; 32], CryptoError> {
    let ed_point = CompressedEdwardsY(*ed_pubkey)
        .decompress()
        .ok_or(CryptoError::InvalidPublicKey)?;
    Ok(ed_point.to_montgomery().to_bytes())
}

/// Performs authenticated ECDH between a local Ed25519 signing key and a remote Ed25519 public key.
pub fn ed25519_ecdh(
    local_signing_key: &SigningKey,
    remote_ed_pubkey: &[u8; 32],
) -> Result<[u8; 32], CryptoError> {
    let scalar = ed25519_sk_to_x25519_scalar(local_signing_key);
    let peer_mont = ed25519_pk_to_x25519(remote_ed_pubkey)?;
    let shared = MontgomeryPoint(peer_mont).mul_clamped(scalar).to_bytes();
    if shared.iter().all(|&b| b == 0) {
        return Err(CryptoError::LowOrderSharedSecret);
    }
    Ok(shared)
}

/// Constant-time 32-byte equality comparison.
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn derive_aead_subkeys(key: &[u8; 32], nonce: &[u8; AEAD_NONCE_LEN]) -> ([u8; 32], [u8; 32]) {
    let mut material = [0u8; 32 + AEAD_NONCE_LEN];
    material[..32].copy_from_slice(key);
    material[32..].copy_from_slice(nonce);
    let enc_key = blake3::derive_key("pirate-radio-v1 aead-enc-key", &material);
    let mac_key = blake3::derive_key("pirate-radio-v1 aead-mac-key", &material);
    (enc_key, mac_key)
}

fn compute_aead_tag(
    mac_key: &[u8; 32],
    aad: &[u8],
    nonce: &[u8; AEAD_NONCE_LEN],
    ciphertext: &[u8],
) -> [u8; AEAD_TAG_LEN] {
    let mut hasher = blake3::Hasher::new_keyed(mac_key);
    hasher.update(&(aad.len() as u64).to_le_bytes());
    hasher.update(aad);
    hasher.update(nonce);
    hasher.update(&(ciphertext.len() as u64).to_le_bytes());
    hasher.update(ciphertext);
    *hasher.finalize().as_bytes()
}

/// Encrypts `plaintext` with a 256-bit `key`, 192-bit `nonce`, and associated data `aad`.
/// Returns `ciphertext || 32-byte BLAKE3-MAC tag`.
pub fn aead_encrypt(
    key: &[u8; 32],
    nonce: &[u8; AEAD_NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    let (enc_key, mac_key) = derive_aead_subkeys(key, nonce);
    let mut output = vec![0u8; plaintext.len() + AEAD_TAG_LEN];
    let (ct, tag_slot) = output.split_at_mut(plaintext.len());

    let mut xof = blake3::Hasher::new_keyed(&enc_key).finalize_xof();
    xof.fill(ct);
    for (c, p) in ct.iter_mut().zip(plaintext.iter()) {
        *c ^= *p;
    }

    let tag = compute_aead_tag(&mac_key, aad, nonce, ct);
    tag_slot.copy_from_slice(&tag);
    output
}

/// Verifies the 32-byte BLAKE3-MAC tag in constant time and decrypts `ciphertext_and_tag`.
pub fn aead_decrypt(
    key: &[u8; 32],
    nonce: &[u8; AEAD_NONCE_LEN],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if ciphertext_and_tag.len() < AEAD_TAG_LEN {
        return Err(CryptoError::InvalidCiphertext);
    }
    let ct_len = ciphertext_and_tag.len() - AEAD_TAG_LEN;
    let ct = &ciphertext_and_tag[..ct_len];
    let mut provided_tag = [0u8; AEAD_TAG_LEN];
    provided_tag.copy_from_slice(&ciphertext_and_tag[ct_len..]);

    let (enc_key, mac_key) = derive_aead_subkeys(key, nonce);
    let expected_tag = compute_aead_tag(&mac_key, aad, nonce, ct);
    if !ct_eq_32(&expected_tag, &provided_tag) {
        return Err(CryptoError::AuthenticationFailed);
    }

    let mut plaintext = vec![0u8; ct_len];
    let mut xof = blake3::Hasher::new_keyed(&enc_key).finalize_xof();
    xof.fill(&mut plaintext);
    for (p, c) in plaintext.iter_mut().zip(ct.iter()) {
        *p ^= *c;
    }
    Ok(plaintext)
}

/// Derives distinct directional 256-bit keys (`tx_key`, `rx_key`) for an encrypted TCP peer session
/// from the X25519 shared secret and both sides' ephemeral public keys (preventing reflection).
pub fn derive_transport_session_keys(
    shared_secret: &[u8; 32],
    initiator_pub: &[u8; 32],
    responder_pub: &[u8; 32],
    is_initiator: bool,
) -> ([u8; 32], [u8; 32]) {
    let mut transcript = [0u8; 96];
    transcript[..32].copy_from_slice(shared_secret);
    transcript[32..64].copy_from_slice(initiator_pub);
    transcript[64..96].copy_from_slice(responder_pub);
    let init_to_resp = blake3::derive_key("pirate-radio-v1 tcp-init-to-resp", &transcript);
    let resp_to_init = blake3::derive_key("pirate-radio-v1 tcp-resp-to-init", &transcript);
    if is_initiator {
        (init_to_resp, resp_to_init)
    } else {
        (resp_to_init, init_to_resp)
    }
}

/// Builds a deterministic 24-byte counter nonce from a directional frame sequence number.
pub fn seq_to_nonce(seq: u64) -> [u8; AEAD_NONCE_LEN] {
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    nonce[..8].copy_from_slice(&seq.to_le_bytes());
    nonce
}

fn decode_hex_bytes(hex_str: &str) -> Option<Vec<u8>> {
    let s = hex_str.trim();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        out.push(u8::from_str_radix(&s[i..i + 2], 16).ok()?);
    }
    Some(out)
}

/// Encrypts a Direct Message plaintext end-to-end for `recipient_pubkey_hex` so relays and
/// intermediate peers only ever see opaque ciphertext (`e2ee:v1:<hex>`).
pub fn encrypt_dm_content(
    sender_signing_key: &SigningKey,
    recipient_pubkey_hex: &str,
    plaintext: &str,
) -> Result<String, CryptoError> {
    let recipient_pk = parse_hex_32(recipient_pubkey_hex).ok_or(CryptoError::InvalidPublicKey)?;
    let sender_pk_hex = to_hex(&sender_signing_key.verifying_key().to_bytes());
    let shared = ed25519_ecdh(sender_signing_key, &recipient_pk)?;
    let dm_key = blake3::derive_key("pirate-radio-v1 e2ee-dm-key", &shared);

    let mut nonce = [0u8; AEAD_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let aad = format!("dm:{}->{}", sender_pk_hex, recipient_pubkey_hex.trim().to_lowercase());
    let ct_and_tag = aead_encrypt(&dm_key, &nonce, aad.as_bytes(), plaintext.as_bytes());

    let mut wire = Vec::with_capacity(AEAD_NONCE_LEN + ct_and_tag.len());
    wire.extend_from_slice(&nonce);
    wire.extend_from_slice(&ct_and_tag);
    Ok(format!("{}{}", E2EE_DM_PREFIX, to_hex(&wire)))
}

/// Decrypts an `e2ee:v1:<hex>` Direct Message payload using the recipient's Ed25519 signing key.
/// Returns `Ok(None)` if `content` is not prefixed with `e2ee:v1:` (legacy plaintext fallback).
pub fn decrypt_dm_content(
    recipient_signing_key: &SigningKey,
    sender_pubkey_hex: &str,
    to_pubkey_hex: &str,
    content: &str,
) -> Result<Option<String>, CryptoError> {
    let Some(hex_payload) = content.strip_prefix(E2EE_DM_PREFIX) else {
        return Ok(None);
    };
    let raw = decode_hex_bytes(hex_payload).ok_or(CryptoError::InvalidCiphertext)?;
    if raw.len() < AEAD_NONCE_LEN + AEAD_TAG_LEN {
        return Err(CryptoError::InvalidCiphertext);
    }
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    nonce.copy_from_slice(&raw[..AEAD_NONCE_LEN]);
    let ct_and_tag = &raw[AEAD_NONCE_LEN..];

    let sender_pk = parse_hex_32(sender_pubkey_hex).ok_or(CryptoError::InvalidPublicKey)?;
    let shared = ed25519_ecdh(recipient_signing_key, &sender_pk)?;
    let dm_key = blake3::derive_key("pirate-radio-v1 e2ee-dm-key", &shared);

    let aad = format!(
        "dm:{}->{}",
        sender_pubkey_hex.trim().to_lowercase(),
        to_pubkey_hex.trim().to_lowercase()
    );
    let plain_bytes = aead_decrypt(&dm_key, &nonce, aad.as_bytes(), ct_and_tag)?;
    let text = String::from_utf8(plain_bytes).map_err(|_| CryptoError::InvalidCiphertext)?;
    Ok(Some(text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ed25519_ecdh_symmetry_and_e2ee_dm_roundtrip() {
        let mut s1 = [0u8; 32];
        let mut s2 = [0u8; 32];
        let mut s3 = [0u8; 32];
        OsRng.fill_bytes(&mut s1);
        OsRng.fill_bytes(&mut s2);
        OsRng.fill_bytes(&mut s3);

        let alice = SigningKey::from_bytes(&s1);
        let bob = SigningKey::from_bytes(&s2);
        let mallory = SigningKey::from_bytes(&s3);

        let alice_pk = alice.verifying_key().to_bytes();
        let bob_pk = bob.verifying_key().to_bytes();

        // Symmetrical ECDH via Edwards -> Montgomery conversion
        let ab = ed25519_ecdh(&alice, &bob_pk).unwrap();
        let ba = ed25519_ecdh(&bob, &alice_pk).unwrap();
        assert_eq!(ab, ba);

        // E2EE DM round-trip
        let secret_msg = "Meet at Tortuga dock 7 at midnight!";
        let alice_hex = to_hex(&alice_pk);
        let bob_hex = to_hex(&bob_pk);
        let encrypted = encrypt_dm_content(&alice, &bob_hex, secret_msg).unwrap();
        assert!(encrypted.starts_with(E2EE_DM_PREFIX));
        assert!(!encrypted.contains("Tortuga"));

        // Bob decrypts cleanly
        let decrypted = decrypt_dm_content(&bob, &alice_hex, &bob_hex, &encrypted)
            .unwrap()
            .unwrap();
        assert_eq!(decrypted, secret_msg);

        // Mallory (relay or eavesdropper) cannot decrypt
        assert!(decrypt_dm_content(&mallory, &alice_hex, &bob_hex, &encrypted).is_err());

        // Tampered ciphertext fails constant-time MAC check
        let mut tampered = encrypted.clone();
        let last = if tampered.ends_with('a') { 'b' } else { 'a' };
        tampered.pop();
        tampered.push(last);
        assert!(decrypt_dm_content(&bob, &alice_hex, &bob_hex, &tampered).is_err());
    }

    #[test]
    fn test_ephemeral_transport_handshake_and_directional_aead() {
        let client = EphemeralX25519::generate();
        let server = EphemeralX25519::generate();

        let c_shared = client.diffie_hellman(&server.public_bytes()).unwrap();
        let s_shared = server.diffie_hellman(&client.public_bytes()).unwrap();
        assert_eq!(c_shared, s_shared);

        let (c_tx, c_rx) = derive_transport_session_keys(
            &c_shared,
            &client.public_bytes(),
            &server.public_bytes(),
            true,
        );
        let (s_tx, s_rx) = derive_transport_session_keys(
            &s_shared,
            &client.public_bytes(),
            &server.public_bytes(),
            false,
        );
        assert_eq!(c_tx, s_rx);
        assert_eq!(s_tx, c_rx);
        assert_ne!(c_tx, s_tx);

        let nonce = seq_to_nonce(1);
        let frame = aead_encrypt(&c_tx, &nonce, b"PRX1", b"encrypted mesh frame");
        let plain = aead_decrypt(&s_rx, &nonce, b"PRX1", &frame).unwrap();
        assert_eq!(plain, b"encrypted mesh frame");
        assert!(aead_decrypt(&c_rx, &nonce, b"PRX1", &frame).is_err());
    }
}
