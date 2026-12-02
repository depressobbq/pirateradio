#![forbid(unsafe_code)]

//! # Pirate Radio — Core Block Primitives (`src/block`)
//!
//! Provides BLAKE3 content-addressable blocks, Ed25519 digital signature
//! verification for records, hex utilities, Merkle directory manifests,
//! and P2P channel messaging containers with media attachments & anonymity.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;
pub mod crypto;
pub use blake3;
pub use crypto::{
    aead_decrypt, aead_encrypt, decrypt_dm_content, derive_prlp_link_key,
    derive_transport_session_keys, ed25519_ecdh, encrypt_dm_content, open_prlp_payload,
    random_aead_nonce, seal_prlp_payload, seq_to_nonce, CryptoError, EphemeralX25519,
    E2EE_DM_PREFIX, PRLP_ENC_VERSION_TAG,
};

/// Verifies an Ed25519 signature over arbitrary bytes using a 32-byte public key.
pub fn verify_ed25519_signature(pubkey: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(pubkey) else {
        return false;
    };
    let sig = Signature::from_bytes(signature);
    vk.verify(message, &sig).is_ok()
}

/// Signs arbitrary bytes using an Ed25519 signing key and returns the 64-byte signature.
pub fn sign_ed25519_message(signing_key: &SigningKey, message: &[u8]) -> [u8; 64] {
    signing_key.sign(message).to_bytes()
}

#[derive(Error, Debug)]
pub enum BlockError {
    #[error("CID mismatch")]
    CidMismatch,
    #[error("Invalid signature")]
    InvalidSignature,
    #[error("Serialization error: {0}")]
    SerializationError(String),
    #[error("Invalid key length")]
    InvalidKeyLength,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Block {
    pub cid: [u8; 32],
    pub data: Vec<u8>,
}

impl Block {
    pub fn new(data: Vec<u8>) -> Result<Self, BlockError> {
        let hash = blake3::hash(&data);
        let cid: [u8; 32] = *hash.as_bytes();
        Ok(Block { cid, data })
    }

    pub fn verify_cid(&self) -> Result<(), BlockError> {
        let hash = blake3::hash(&self.data);
        if hash.as_bytes() == &self.cid {
            Ok(())
        } else {
            Err(BlockError::CidMismatch)
        }
    }
}

/// Parses a 64-character hexadecimal string into a 32-byte array.
pub fn parse_hex_32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut bytes = [0u8; 32];
    for i in 0..32 {
        bytes[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(bytes)
}

/// Encodes a byte slice or 32-byte array into a lowercase hexadecimal string.
pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

pub mod sig_bytes {
    use serde::{de::Error as DeError, Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 64], D::Error>
    where
        D: Deserializer<'de>,
    {
        let s: Vec<u8> = Vec::deserialize(deserializer)?;
        s.try_into()
            .map_err(|_| D::Error::custom("expected 64 bytes for signature"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedRecord {
    pub block: Block,
    #[serde(with = "sig_bytes")]
    pub signature: [u8; 64],
    pub signer_pubkey: [u8; 32],
}

impl SignedRecord {
    pub fn new(block: Block, signing_key: &SigningKey) -> Result<Self, BlockError> {
        block.verify_cid()?;
        let sig = signing_key.sign(&block.cid);
        let signature = sig.to_bytes();
        let signer_pubkey = signing_key.verifying_key().to_bytes();
        Ok(SignedRecord {
            block,
            signature,
            signer_pubkey,
        })
    }

    pub fn verify(&self) -> Result<(), BlockError> {
        self.block.verify_cid()?;
        let verifying_key = VerifyingKey::from_bytes(&self.signer_pubkey)
            .map_err(|_| BlockError::InvalidKeyLength)?;
        let signature = Signature::from_bytes(&self.signature);
        verifying_key
            .verify(&self.block.cid, &signature)
            .map_err(|_| BlockError::InvalidSignature)
    }
}

// ========================================================================= //
// MULTI-FILE DIRECTORY MANIFEST (MERKLE DAG)                                //
// ========================================================================= //

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManifestEntry {
    pub path: String,       // Relative file path, e.g. "index.html", "css/style.css"
    pub cid: [u8; 32],      // BLAKE3 content hash
    pub size: u64,          // File size in bytes
    pub mime_type: String,  // Inferred content type
    pub is_essential: bool, // True if site skeleton (auto-synced), false if on-demand
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirectoryManifest {
    pub version: u32,
    pub root_entry: String, // Default "index.html"
    pub entries: Vec<ManifestEntry>,
}

impl DirectoryManifest {
    pub const MAGIC: &'static [u8; 4] = b"PDIR";

    pub fn new(root_entry: impl Into<String>) -> Self {
        Self {
            version: 1,
            root_entry: root_entry.into(),
            entries: Vec::new(),
        }
    }

    pub fn add_entry(&mut self, entry: ManifestEntry) {
        self.entries.push(entry);
    }

    pub fn find_entry(&self, relative_path: &str) -> Option<&ManifestEntry> {
        let clean = relative_path.trim_start_matches('/');
        let target = if clean.is_empty() {
            &self.root_entry
        } else {
            clean
        };
        self.entries.iter().find(|e| e.path == target)
    }

    pub fn encode(&self) -> Result<Vec<u8>, BlockError> {
        let mut out = Vec::from(*Self::MAGIC);
        let payload = bincode::serialize(self)
            .map_err(|e| BlockError::SerializationError(e.to_string()))?;
        out.extend(payload);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, BlockError> {
        if bytes.len() < 4 || &bytes[..4] != Self::MAGIC {
            return Err(BlockError::SerializationError(
                "Invalid directory manifest magic header".into(),
            ));
        }
        bincode::deserialize(&bytes[4..])
            .map_err(|e| BlockError::SerializationError(e.to_string()))
    }
}

/// Standard broadband swarm chunk size (512 KiB).
/// Assets larger than `CHUNK_SIZE` are split into independent BLAKE3-verified chunk blocks
/// referenced by a `ChunkManifest` root block so multiple peers can serve chunks in parallel
/// and browsers can perform instant HTTP Range seeking without downloading the full file.
pub const CHUNK_SIZE: usize = 512 * 1024;

/// Compact chunk size (8 KiB) for nodes operating over low-bandwidth links
/// (LoRa / Meshtastic / KISS TNC / Hayes Dial-Up POTS / Bell 202 Acoustic / `pipe://`),
/// allowing small/medium assets to be aggregated simultaneously across radio AND IP links.
pub const LOW_BW_CHUNK_SIZE: usize = 8 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChunkManifest {
    pub total_size: u64,
    pub chunk_size: u32,
    pub mime_type: String,
    pub chunks: Vec<[u8; 32]>,
}

impl ChunkManifest {
    pub const MAGIC: &'static [u8; 6] = b"PRCM1\n";

    pub fn is_manifest(bytes: &[u8]) -> bool {
        bytes.len() >= Self::MAGIC.len() && &bytes[..Self::MAGIC.len()] == Self::MAGIC
    }

    pub fn encode(&self) -> Result<Vec<u8>, BlockError> {
        let mut out = Vec::from(Self::MAGIC.as_slice());
        let payload = bincode::serialize(self)
            .map_err(|e| BlockError::SerializationError(e.to_string()))?;
        out.extend_from_slice(&payload);
        Ok(out)
    }

    pub fn try_decode(bytes: &[u8]) -> Option<Self> {
        if !Self::is_manifest(bytes) {
            return None;
        }
        let manifest: Self = bincode::deserialize(&bytes[Self::MAGIC.len()..]).ok()?;
        if manifest.chunk_size == 0 || manifest.chunks.is_empty() {
            return None;
        }
        Some(manifest)
    }

    /// Splits raw asset bytes into `(root_block, chunk_blocks)` using the standard 512 KiB chunk size.
    pub fn split_asset(
        data: Vec<u8>,
        mime_type: impl Into<String>,
    ) -> Result<(Block, Vec<Block>), BlockError> {
        Self::split_asset_with_chunk_size(data, mime_type, CHUNK_SIZE)
    }

    /// Splits raw asset bytes into `(root_block, chunk_blocks)` with a caller-selected chunk size
    /// (e.g., `CHUNK_SIZE` = 512 KiB for broadband IP, or `LOW_BW_CHUNK_SIZE` = 8 KiB when
    /// low-bandwidth radio/modem transports are active).
    /// - If `data.len() <= chunk_size`, returns a single direct `Block` and an empty chunk vec.
    /// - If `data.len() > chunk_size`, splits into `chunk_size` BLAKE3 blocks and returns
    ///   `(manifest_root_block, chunk_blocks)`.
    pub fn split_asset_with_chunk_size(
        data: Vec<u8>,
        mime_type: impl Into<String>,
        chunk_size: usize,
    ) -> Result<(Block, Vec<Block>), BlockError> {
        let effective_chunk_size = chunk_size.max(1024);
        if data.len() <= effective_chunk_size {
            return Ok((Block::new(data)?, Vec::new()));
        }
        let total_size = data.len() as u64;
        let mut chunk_blocks = Vec::with_capacity(data.len().div_ceil(effective_chunk_size));
        let mut chunk_cids = Vec::with_capacity(chunk_blocks.capacity());
        for slice in data.chunks(effective_chunk_size) {
            let blk = Block::new(slice.to_vec())?;
            chunk_cids.push(blk.cid);
            chunk_blocks.push(blk);
        }
        let manifest = Self {
            total_size,
            chunk_size: effective_chunk_size as u32,
            mime_type: mime_type.into(),
            chunks: chunk_cids,
        };
        let root_block = Block::new(manifest.encode()?)?;
        Ok((root_block, chunk_blocks))
    }
}

pub fn infer_mime_type(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".html") || lower.ends_with(".htm") {
        "text/html; charset=utf-8"
    } else if lower.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if lower.ends_with(".js") || lower.ends_with(".mjs") {
        "application/javascript; charset=utf-8"
    } else if lower.ends_with(".json") {
        "application/json"
    } else if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".gif") {
        "image/gif"
    } else if lower.ends_with(".svg") {
        "image/svg+xml"
    } else if lower.ends_with(".webp") {
        "image/webp"
    } else if lower.ends_with(".avif") {
        "image/avif"
    } else if lower.ends_with(".ico") {
        "image/x-icon"
    } else if lower.ends_with(".mp4") {
        "video/mp4"
    } else if lower.ends_with(".webm") {
        "video/webm"
    } else if lower.ends_with(".mp3") {
        "audio/mpeg"
    } else if lower.ends_with(".ogg") {
        "audio/ogg"
    } else if lower.ends_with(".wav") {
        "audio/wav"
    } else if lower.ends_with(".flac") {
        "audio/flac"
    } else if lower.ends_with(".m4a") {
        "audio/mp4"
    } else if lower.ends_with(".pdf") {
        "application/pdf"
    } else if lower.ends_with(".zip") {
        "application/zip"
    } else if lower.ends_with(".nes")
        || lower.ends_with(".sfc")
        || lower.ends_with(".gba")
        || lower.ends_with(".rom")
        || lower.ends_with(".bin")
    {
        "application/octet-stream"
    } else if lower.ends_with(".txt") || lower.ends_with(".md") {
        "text/plain; charset=utf-8"
    } else {
        "application/octet-stream"
    }
}

pub fn is_essential_file(path: &str, size: u64) -> bool {
    let lower = path.to_ascii_lowercase();
    // HTML, CSS, JS, SVG, and icons are essential site skeleton components up to 5MB
    if lower.ends_with(".html")
        || lower.ends_with(".htm")
        || lower.ends_with(".css")
        || lower.ends_with(".js")
        || lower.ends_with(".mjs")
        || lower.ends_with(".svg")
        || lower.ends_with(".ico")
        || lower.ends_with(".json")
    {
        return size <= 5 * 1024 * 1024;
    }
    // Small images (logos, headers) under 1MB are essential
    if (lower.ends_with(".png")
        || lower.ends_with(".jpg")
        || lower.ends_with(".jpeg")
        || lower.ends_with(".webp")
        || lower.ends_with(".gif"))
        && size <= 1024 * 1024
    {
        return true;
    }
    // ROMs, videos, large archives, binaries default to on-demand
    false
}

// ========================================================================= //
// CRYPTOGRAPHIC P2P CHANNEL MESSAGING (FORUM / COMMUNITY POST)             //
// ========================================================================= //

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MessageAttachment {
    pub cid: [u8; 32],      // BLAKE3 hash of uploaded attachment block
    pub name: String,       // Original filename (e.g. "screenshot.png", "mario.nes")
    pub size: u64,          // File size in bytes
    pub mime_type: String,  // Content-type (e.g. "image/png", "video/mp4")
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChannelMessage {
    pub id: [u8; 32],
    pub channel: String,
    pub author_handle: String,
    pub author_pubkey: [u8; 32],
    pub sequence: u64,
    pub timestamp: u64,
    pub content: String,
    pub attachment: Option<MessageAttachment>,
    pub is_anonymous: bool,
    #[serde(with = "sig_bytes")]
    pub signature: [u8; 64],
}

impl ChannelMessage {
    pub fn compute_id(
        channel: &str,
        author_pubkey: &[u8; 32],
        sequence: u64,
        timestamp: u64,
        content: &str,
        attachment: Option<&MessageAttachment>,
        is_anonymous: bool,
    ) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"PMSG_V2");
        hasher.update(channel.as_bytes());
        hasher.update(author_pubkey);
        hasher.update(&sequence.to_le_bytes());
        hasher.update(&timestamp.to_le_bytes());
        hasher.update(content.as_bytes());
        if let Some(att) = attachment {
            hasher.update(&att.cid);
            hasher.update(att.name.as_bytes());
            hasher.update(&att.size.to_le_bytes());
            hasher.update(att.mime_type.as_bytes());
        } else {
            hasher.update(&[0u8; 32]);
        }
        hasher.update(&[if is_anonymous { 1u8 } else { 0u8 }]);
        *hasher.finalize().as_bytes()
    }

    pub fn new(
        channel: impl Into<String>,
        author_handle: impl Into<String>,
        content: impl Into<String>,
        sequence: u64,
        attachment: Option<MessageAttachment>,
        signing_key: &SigningKey,
    ) -> Self {
        let channel = channel.into();
        let author_handle = author_handle.into();
        let content = content.into();
        let author_pubkey = signing_key.verifying_key().to_bytes();
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let id = Self::compute_id(
            &channel,
            &author_pubkey,
            sequence,
            timestamp,
            &content,
            attachment.as_ref(),
            false,
        );
        let sig = signing_key.sign(&id);
        let signature = sig.to_bytes();

        Self {
            id,
            channel,
            author_handle,
            author_pubkey,
            sequence,
            timestamp,
            content,
            attachment,
            is_anonymous: false,
            signature,
        }
    }

    /// Generates a truly anonymous post signed by a one-time ephemeral keypair.
    /// No long-term identity, handle, or node_id is disclosed or leaked.
    pub fn new_anonymous(
        channel: impl Into<String>,
        content: impl Into<String>,
        attachment: Option<MessageAttachment>,
    ) -> Self {
        let mut rng = rand::rngs::OsRng;
        let mut secret = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rng, &mut secret);
        let ephemeral_key = SigningKey::from_bytes(&secret);
        let author_pubkey = ephemeral_key.verifying_key().to_bytes();
        let author_handle = format!("Anon_{}", &to_hex(&author_pubkey)[..8]);
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let sequence = 0;

        let channel = channel.into();
        let content = content.into();

        let id = Self::compute_id(
            &channel,
            &author_pubkey,
            sequence,
            timestamp,
            &content,
            attachment.as_ref(),
            true,
        );
        let sig = ephemeral_key.sign(&id);
        let signature = sig.to_bytes();

        Self {
            id,
            channel,
            author_handle,
            author_pubkey,
            sequence,
            timestamp,
            content,
            attachment,
            is_anonymous: true,
            signature,
        }
    }

    pub fn verify(&self) -> Result<(), BlockError> {
        let expected_id = Self::compute_id(
            &self.channel,
            &self.author_pubkey,
            self.sequence,
            self.timestamp,
            &self.content,
            self.attachment.as_ref(),
            self.is_anonymous,
        );
        if expected_id != self.id {
            return Err(BlockError::CidMismatch);
        }

        let verifying_key = VerifyingKey::from_bytes(&self.author_pubkey)
            .map_err(|_| BlockError::InvalidKeyLength)?;
        let signature = Signature::from_bytes(&self.signature);
        verifying_key
            .verify(&self.id, &signature)
            .map_err(|_| BlockError::InvalidSignature)
    }
}

// ========================================================================= //
// SOVEREIGN SPACES & CHANNELS (P2P GUILDS / SELF-HOSTED CHAT ROOMS)        //
// Enables self-hosted collaborative servers with group voice, video & text  //
// ========================================================================= //

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Space {
    pub id: String,
    pub name: String,
    pub icon: String,
    #[serde(default)]
    pub banner: String,
    pub description: String,
    pub owner_handle: String,
    pub owner_pubkey: [u8; 32],
    pub created_at: u64,
    #[serde(default)]
    pub theme: String,
    #[serde(default)]
    pub chat_background: String,
    #[serde(default = "default_bg_opacity")]
    pub bg_opacity: String,
    #[serde(default)]
    pub bg_blur: u32,
    #[serde(default = "default_true")]
    pub is_public: bool,
    #[serde(default = "default_retention_days")]
    pub retention_days: i64,
}

pub fn default_retention_days() -> i64 {
    30
}

pub fn default_bg_opacity() -> String {
    "0.20".to_string()
}

pub fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserProfile {
    pub pubkey: [u8; 32],
    pub handle: String,
    #[serde(default)]
    pub avatar: String,
    #[serde(default)]
    pub bio: String,
    #[serde(default)]
    pub custom_status: String,
    pub updated_at: u64,
    #[serde(default)]
    pub custom_font: String,
    #[serde(default)]
    pub custom_font_cid: String,
    #[serde(default)]
    pub name_animation: String,
    #[serde(default)]
    pub badge_style: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublicSpaceSummary {
    pub id: String,
    pub name: String,
    pub icon: String,
    pub banner: String,
    pub description: String,
    pub member_count: usize,
    pub theme: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublicNodeEntry {
    pub node_id: String,
    pub handle: String,
    pub public_addr: String,
    pub is_gateway: bool,
    pub spaces: Vec<PublicSpaceSummary>,
    pub last_seen: u64,
    pub signature: String,
}

impl PublicNodeEntry {
    fn signing_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"PIRATE_PUBLIC_NODE_V1:");
        hasher.update(self.node_id.as_bytes());
        hasher.update(self.handle.as_bytes());
        hasher.update(self.public_addr.as_bytes());
        hasher.update(&[u8::from(self.is_gateway)]);
        hasher.update(&self.last_seen.to_le_bytes());
        for s in &self.spaces {
            hasher.update(s.id.as_bytes());
            hasher.update(s.name.as_bytes());
        }
        *hasher.finalize().as_bytes()
    }

    pub fn sign(&mut self, signing_key: &SigningKey) {
        let digest = self.signing_digest();
        let sig = signing_key.sign(&digest);
        self.signature = to_hex(&sig.to_bytes());
    }

    pub fn verify(&self) -> bool {
        let Some(pk_bytes) = parse_hex_32(&self.node_id) else {
            return false;
        };
        let Ok(verifying_key) = VerifyingKey::from_bytes(&pk_bytes) else {
            return false;
        };
        if self.signature.len() != 128 {
            return false;
        }
        let mut sig_bytes = [0u8; 64];
        for (i, slot) in sig_bytes.iter_mut().enumerate() {
            let Ok(byte) = u8::from_str_radix(&self.signature[i * 2..i * 2 + 2], 16) else {
                return false;
            };
            *slot = byte;
        }
        let sig = Signature::from_bytes(&sig_bytes);
        let digest = self.signing_digest();
        verifying_key.verify(&digest, &sig).is_ok()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SpaceChannel {
    pub id: String,
    pub space_id: String,
    pub name: String,
    pub channel_type: String, // "text" or "voice"
    pub topic: String,
    pub position: u32,
    #[serde(default)]
    pub audio_quality: String,
    #[serde(default)]
    pub background: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SpaceRole {
    pub id: String,
    pub space_id: String,
    pub name: String,
    pub color: String,
    pub position: u32,
    pub is_admin: bool,
    pub can_moderate: bool,
    pub can_post: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SpaceMemberRole {
    pub space_id: String,
    pub member_pubkey: [u8; 32],
    pub member_handle: String,
    pub role_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SpaceModerationAction {
    pub id: String,
    pub space_id: String,
    pub admin_pubkey: [u8; 32],
    pub action_type: String, // "ban", "mute", "delete_message", "pin_message", "unpin_message"
    pub target_value: String,
    pub reason: String,
    pub timestamp: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SpacePinnedMessage {
    pub space_id: String,
    pub channel_id: String,
    pub message_id: [u8; 32],
    pub pinned_by: [u8; 32],
    pub pinned_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SpaceWebhook {
    pub id: String,
    pub space_id: String,
    pub channel_id: String,
    pub name: String,
    pub token: String,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FriendEntry {
    pub pubkey: String,
    pub handle: String,
    pub status: String, // "friend", "pending_sent", "pending_received", "blocked"
    pub added_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirectMessage {
    pub id: String,
    pub from_pubkey: String,
    pub to_pubkey: String,
    pub from_handle: String,
    pub to_handle: String,
    pub content: String,
    #[serde(default)]
    pub attachment: Option<MessageAttachment>,
    pub timestamp: u64,
    #[serde(default)]
    pub is_read: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DmPeerSummary {
    pub peer_pubkey: String,
    pub peer_handle: String,
    pub last_message: String,
    pub last_timestamp: u64,
    pub unread_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirectMessageEnvelope {
    pub id: String,
    pub from_pubkey: String,
    pub to_pubkey: String,
    pub from_handle: String,
    pub to_handle: String,
    pub content: String,
    #[serde(default)]
    pub attachment: Option<MessageAttachment>,
    pub timestamp: u64,
    pub expires_at: u64,
    pub signature: Vec<u8>,
}

impl DirectMessageEnvelope {
    pub fn compute_hash(
        id: &str,
        from_pubkey: &str,
        to_pubkey: &str,
        timestamp: u64,
        expires_at: u64,
        content: &str,
        attachment: Option<&MessageAttachment>,
    ) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"PDM_ENVELOPE_V1");
        hasher.update(id.as_bytes());
        hasher.update(from_pubkey.as_bytes());
        hasher.update(to_pubkey.as_bytes());
        hasher.update(&timestamp.to_le_bytes());
        hasher.update(&expires_at.to_le_bytes());
        hasher.update(content.as_bytes());
        if let Some(att) = attachment {
            hasher.update(&att.cid);
            hasher.update(att.name.as_bytes());
            hasher.update(&att.size.to_le_bytes());
            hasher.update(att.mime_type.as_bytes());
        }
        *hasher.finalize().as_bytes()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: impl Into<String>,
        from_pubkey: impl Into<String>,
        to_pubkey: impl Into<String>,
        from_handle: impl Into<String>,
        to_handle: impl Into<String>,
        content: impl Into<String>,
        attachment: Option<MessageAttachment>,
        timestamp: u64,
        ttl_seconds: u64,
        signing_key: &SigningKey,
    ) -> Self {
        let id = id.into();
        let from_pubkey = from_pubkey.into();
        let to_pubkey = to_pubkey.into();
        let from_handle = from_handle.into();
        let to_handle = to_handle.into();
        let content = content.into();
        let expires_at = timestamp.saturating_add(ttl_seconds);

        let hash = Self::compute_hash(
            &id,
            &from_pubkey,
            &to_pubkey,
            timestamp,
            expires_at,
            &content,
            attachment.as_ref(),
        );
        let sig = signing_key.sign(&hash);
        let signature = sig.to_bytes().to_vec();

        Self {
            id,
            from_pubkey,
            to_pubkey,
            from_handle,
            to_handle,
            content,
            attachment,
            timestamp,
            expires_at,
            signature,
        }
    }

    pub fn verify(&self) -> Result<(), BlockError> {
        let hash = Self::compute_hash(
            &self.id,
            &self.from_pubkey,
            &self.to_pubkey,
            self.timestamp,
            self.expires_at,
            &self.content,
            self.attachment.as_ref(),
        );

        let pk_bytes = parse_hex_32(&self.from_pubkey).ok_or(BlockError::InvalidKeyLength)?;
        let verifying_key = VerifyingKey::from_bytes(&pk_bytes)
            .map_err(|_| BlockError::InvalidKeyLength)?;

        if self.signature.len() != 64 {
            return Err(BlockError::InvalidSignature);
        }
        let mut sig_array = [0u8; 64];
        sig_array.copy_from_slice(&self.signature);
        let signature = Signature::from_bytes(&sig_array);

        verifying_key
            .verify(&hash, &signature)
            .map_err(|_| BlockError::InvalidSignature)
    }

    pub fn is_expired(&self, now: u64) -> bool {
        now >= self.expires_at
    }

    pub fn to_direct_message(&self, is_read: bool) -> DirectMessage {
        // Normalize Unix seconds -> Unix milliseconds so incoming DMs sort identically with local DMs
        let ts_ms = if self.timestamp < 10_000_000_000 {
            self.timestamp.saturating_mul(1000)
        } else {
            self.timestamp
        };
        DirectMessage {
            id: self.id.clone(),
            from_pubkey: self.from_pubkey.clone(),
            to_pubkey: self.to_pubkey.clone(),
            from_handle: self.from_handle.clone(),
            to_handle: self.to_handle.clone(),
            content: self.content.clone(),
            attachment: self.attachment.clone(),
            timestamp: ts_ms,
            is_read,
        }
    }
}

// ========================================================================= //
// RADIO CONTAINER                                                           //
// ========================================================================= //

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RadioContainer {
        pub blocks: Vec<Block>,
}

impl RadioContainer {
    pub const MAGIC_HEADER: &'static [u8; 4] = b"RAD1";

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::from(*Self::MAGIC_HEADER);
        if let Ok(mut payload) = bincode::serialize(self) {
            out.append(&mut payload);
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, BlockError> {
        if bytes.len() < 4 || &bytes[..4] != Self::MAGIC_HEADER {
            return Err(BlockError::SerializationError(
                "Invalid magic header".into(),
            ));
        }
        bincode::deserialize(&bytes[4..]).map_err(|e| BlockError::SerializationError(e.to_string()))
    }
}

// ========================================================================= //
// TORTUGA SOVEREIGN TOWN SQUARE & PUBLIC BROADCAST PRIMITIVES               //
// ========================================================================= //

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TortugaPost {
    pub id: [u8; 32],
    pub author_pubkey: [u8; 32],
    pub author_handle: String,
    pub content: String,
    #[serde(default)]
    pub reply_to_id: Option<[u8; 32]>,
    #[serde(default)]
    pub repost_of_id: Option<[u8; 32]>,
    #[serde(default)]
    pub media_urls: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub created_at: u64,
    #[serde(with = "sig_bytes")]
    pub signature: [u8; 64],
}

impl TortugaPost {
    pub fn new(
        author_handle: &str,
        content: &str,
        reply_to_id: Option<[u8; 32]>,
        repost_of_id: Option<[u8; 32]>,
        media_urls: Vec<String>,
        signing_key: &SigningKey,
    ) -> Self {
        let created_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let author_pubkey = signing_key.verifying_key().to_bytes();

        let tags: Vec<String> = content
            .split_whitespace()
            .filter(|w| w.starts_with('#') && w.len() > 1)
            .map(|w| {
                w.trim_start_matches('#')
                    .trim_matches(|c: char| !c.is_alphanumeric() && c != '_')
                    .to_lowercase()
            })
            .filter(|t| !t.is_empty())
            .collect();

        let mut hasher = blake3::Hasher::new();
        hasher.update(&author_pubkey);
        hasher.update(author_handle.as_bytes());
        hasher.update(content.as_bytes());
        if let Some(parent) = reply_to_id {
            hasher.update(&parent);
        }
        if let Some(repost) = repost_of_id {
            hasher.update(&repost);
        }
        for u in &media_urls {
            hasher.update(u.as_bytes());
        }
        hasher.update(&created_at.to_le_bytes());
        let id = *hasher.finalize().as_bytes();

        let sig = signing_key.sign(&id);
        Self {
            id,
            author_pubkey,
            author_handle: author_handle.to_string(),
            content: content.to_string(),
            reply_to_id,
            repost_of_id,
            media_urls,
            tags,
            created_at,
            signature: sig.to_bytes(),
        }
    }

    pub fn compute_id(
        author_pubkey: &[u8; 32],
        author_handle: &str,
        content: &str,
        reply_to_id: Option<[u8; 32]>,
        repost_of_id: Option<[u8; 32]>,
        media_urls: &[String],
        created_at: u64,
    ) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(author_pubkey);
        hasher.update(author_handle.as_bytes());
        hasher.update(content.as_bytes());
        if let Some(parent) = reply_to_id {
            hasher.update(&parent);
        }
        if let Some(repost) = repost_of_id {
            hasher.update(&repost);
        }
        for u in media_urls {
            hasher.update(u.as_bytes());
        }
        hasher.update(&created_at.to_le_bytes());
        *hasher.finalize().as_bytes()
    }

    pub fn verify_signature(&self) -> bool {
        let expected_id = Self::compute_id(
            &self.author_pubkey,
            &self.author_handle,
            &self.content,
            self.reply_to_id,
            self.repost_of_id,
            &self.media_urls,
            self.created_at,
        );
        if expected_id != self.id {
            return false;
        }
        if let Ok(verifying_key) = VerifyingKey::from_bytes(&self.author_pubkey) {
            let sig = Signature::from_bytes(&self.signature);
            verifying_key.verify(&self.id, &sig).is_ok()
        } else {
            false
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TortugaInteraction {
    pub post_id: [u8; 32],
    pub user_pubkey: [u8; 32],
    pub user_handle: String,
    pub interaction_type: String, // "like", "echo", "bookmark"
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TortugaFollow {
    pub follower_pubkey: [u8; 32],
    pub target_pubkey: [u8; 32],
    pub target_handle: String,
    pub created_at: u64,
}

// ========================================================================= //
// GENERIC SIGNED PEER-HOSTED APP RECORDS                                    //
// Used by compiled-in sovereign apps (PirateForge, PirateTube, PirateLive,  //
// Rotten Barnacles) for verified storage and P2P gossip replication.        //
// ========================================================================= //

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppRecord {
    pub id: [u8; 32],
    pub app_id: String,
    pub kind: String,
    pub record_key: String,
    pub author_pubkey: [u8; 32],
    pub author_handle: String,
    pub payload_json: String,
    pub created_at: u64,
    #[serde(with = "sig_bytes")]
    pub signature: [u8; 64],
}

impl AppRecord {
    pub fn compute_id(
        app_id: &str,
        kind: &str,
        record_key: &str,
        author_pubkey: &[u8; 32],
        author_handle: &str,
        payload_json: &str,
        created_at: u64,
    ) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"PIRATE_APP_RECORD_V1:");
        hasher.update(app_id.as_bytes());
        hasher.update(b"|");
        hasher.update(kind.as_bytes());
        hasher.update(b"|");
        hasher.update(record_key.as_bytes());
        hasher.update(b"|");
        hasher.update(author_pubkey);
        hasher.update(author_handle.as_bytes());
        hasher.update(b"|");
        hasher.update(payload_json.as_bytes());
        hasher.update(&created_at.to_le_bytes());
        *hasher.finalize().as_bytes()
    }

    pub fn new(
        app_id: impl Into<String>,
        kind: impl Into<String>,
        record_key: impl Into<String>,
        author_handle: impl Into<String>,
        payload_json: impl Into<String>,
        signing_key: &SigningKey,
    ) -> Self {
        let app_id = app_id.into();
        let kind = kind.into();
        let record_key = record_key.into();
        let author_handle = author_handle.into();
        let payload_json = payload_json.into();
        let author_pubkey = signing_key.verifying_key().to_bytes();
        let created_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let id = Self::compute_id(
            &app_id,
            &kind,
            &record_key,
            &author_pubkey,
            &author_handle,
            &payload_json,
            created_at,
        );
        let sig = signing_key.sign(&id);
        Self {
            id,
            app_id,
            kind,
            record_key,
            author_pubkey,
            author_handle,
            payload_json,
            created_at,
            signature: sig.to_bytes(),
        }
    }

    pub fn verify(&self) -> Result<(), BlockError> {
        let expected_id = Self::compute_id(
            &self.app_id,
            &self.kind,
            &self.record_key,
            &self.author_pubkey,
            &self.author_handle,
            &self.payload_json,
            self.created_at,
        );
        if expected_id != self.id {
            return Err(BlockError::CidMismatch);
        }
        let verifying_key = VerifyingKey::from_bytes(&self.author_pubkey)
            .map_err(|_| BlockError::InvalidKeyLength)?;
        let signature = Signature::from_bytes(&self.signature);
        verifying_key
            .verify(&self.id, &signature)
            .map_err(|_| BlockError::InvalidSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{thread_rng, RngCore};

    fn generate_signing_key(rng: &mut impl RngCore) -> SigningKey {
        let mut secret = [0u8; 32];
        rng.fill_bytes(&mut secret);
        SigningKey::from_bytes(&secret)
    }

    #[test]
    fn test_signature_signing_and_verification() {
        let mut rng = thread_rng();
        let keypair = generate_signing_key(&mut rng);
        let block = Block::new(b"Signed payload".to_vec()).unwrap();
        let signed = SignedRecord::new(block.clone(), &keypair).unwrap();

        assert!(signed.verify().is_ok());
        assert_eq!(signed.block.data, b"Signed payload");
    }

    #[test]
    fn test_spoofed_signature_rejected() {
        let mut rng = thread_rng();
        let keypair1 = generate_signing_key(&mut rng);
        let keypair2 = generate_signing_key(&mut rng);

        let block = Block::new(b"Signed payload".to_vec()).unwrap();
        let mut signed = SignedRecord::new(block, &keypair1).unwrap();

        // Tamper with public key
        signed.signer_pubkey = keypair2.verifying_key().to_bytes();
        assert!(signed.verify().is_err());
    }

    #[test]
    fn test_hex_conversion() {
        let original = [0xabu8; 32];
        let hex_str = to_hex(&original);
        assert_eq!(hex_str.len(), 64);
        let parsed = parse_hex_32(&hex_str).expect("should parse back to 32 bytes");
        assert_eq!(parsed, original);
    }

    #[test]
    fn test_directory_manifest_encode_decode() {
        let mut manifest = DirectoryManifest::new("index.html");
        manifest.add_entry(ManifestEntry {
            path: "index.html".to_string(),
            cid: [1u8; 32],
            size: 1024,
            mime_type: "text/html; charset=utf-8".to_string(),
            is_essential: true,
        });
        manifest.add_entry(ManifestEntry {
            path: "roms/game.zip".to_string(),
            cid: [2u8; 32],
            size: 50_000_000,
            mime_type: "application/zip".to_string(),
            is_essential: false,
        });

        let encoded = manifest.encode().unwrap();
        let decoded = DirectoryManifest::decode(&encoded).unwrap();
        assert_eq!(decoded.version, 1);
        assert_eq!(decoded.entries.len(), 2);
        assert_eq!(decoded.find_entry("index.html").unwrap().size, 1024);
        assert_eq!(decoded.find_entry("").unwrap().path, "index.html");
        assert_eq!(
            decoded.find_entry("/roms/game.zip").unwrap().size,
            50_000_000
        );
        assert!(!decoded.find_entry("/roms/game.zip").unwrap().is_essential);
    }

    #[test]
    fn test_infer_mime_and_essential() {
        assert_eq!(infer_mime_type("site/style.css"), "text/css; charset=utf-8");
        assert_eq!(infer_mime_type("media/stream.mp4"), "video/mp4");
        assert_eq!(
            infer_mime_type("retro/super.nes"),
            "application/octet-stream"
        );

        assert!(is_essential_file("index.html", 5000));
        assert!(is_essential_file("css/app.css", 20000));
        assert!(!is_essential_file("roms/zelda.zip", 10_000_000));
        assert!(!is_essential_file("video/clip.mp4", 15_000_000));
    }

    #[test]
    fn test_channel_message_signing_and_verification() {
        let mut rng = thread_rng();
        let key = generate_signing_key(&mut rng);
        let attachment = MessageAttachment {
            cid: [42u8; 32],
            name: "screenshot.png".to_string(),
            size: 1024,
            mime_type: "image/png".to_string(),
        };
        let msg = ChannelMessage::new(
            "general",
            "alice",
            "Ahoy with screenshot!",
            1,
            Some(attachment.clone()),
            &key,
        );
        assert!(msg.verify().is_ok());
        assert_eq!(msg.attachment, Some(attachment));
        assert!(!msg.is_anonymous);

        // Tamper with content
        let mut bad_msg = msg.clone();
        bad_msg.content = "Tampered message".to_string();
        assert!(bad_msg.verify().is_err());
    }

    #[test]
    fn test_anonymous_channel_message() {
        let msg = ChannelMessage::new_anonymous(
            "secret",
            "Posting anonymously with zero identity linkage",
            None,
        );
        assert!(msg.verify().is_ok());
        assert!(msg.is_anonymous);
        assert!(msg.author_handle.starts_with("Anon_"));
    }

    #[test]
    fn test_space_and_space_channel() {
        let space = Space {
            id: "space_citadel".to_string(),
            name: "The Citadel".to_string(),
            icon: "⚔️".to_string(),
            banner: "linear-gradient(to right, #111, #222)".to_string(),
            description: "P2P Hacker Space".to_string(),
            owner_handle: "alice".to_string(),
            owner_pubkey: [7u8; 32],
            created_at: 1700000000,
            theme: "pirate-abyss".to_string(),
            chat_background: "blob_123".to_string(),
            bg_opacity: "0.20".to_string(),
            bg_blur: 2,
            is_public: true,
            retention_days: 30,
        };
        let channel = SpaceChannel {
            id: "voice-lounge".to_string(),
            space_id: "space_citadel".to_string(),
            name: "Voice Lounge".to_string(),
            channel_type: "voice".to_string(),
            topic: "Group Voice Chat".to_string(),
            position: 1,
            audio_quality: "96000:510000".to_string(),
            background: "ch_bg_123".to_string(),
        };

        let encoded = bincode::serialize(&space).unwrap();
        let decoded: Space = bincode::deserialize(&encoded).unwrap();
        assert_eq!(space, decoded);

        let ch_encoded = bincode::serialize(&channel).unwrap();
        let ch_decoded: SpaceChannel = bincode::deserialize(&ch_encoded).unwrap();
        assert_eq!(channel, ch_decoded);
    }


    #[test]
    fn test_space_roles_and_moderation() {
        let role = SpaceRole {
            id: "role_owner".to_string(),
            space_id: "space_citadel".to_string(),
            name: "👑 Sovereign Owner".to_string(),
            color: "#f1c40f".to_string(),
            position: 0,
            is_admin: true,
            can_moderate: true,
            can_post: true,
        };
        let encoded = bincode::serialize(&role).unwrap();
        let decoded: SpaceRole = bincode::deserialize(&encoded).unwrap();
        assert_eq!(role, decoded);
        assert!(decoded.is_admin);

        let mod_action = SpaceModerationAction {
            id: "mod_act_1".to_string(),
            space_id: "space_citadel".to_string(),
            admin_pubkey: [7u8; 32],
            action_type: "ban".to_string(),
            target_value: "spammer_node".to_string(),
            reason: "Malicious flooding".to_string(),
            timestamp: 1700000050,
        };
        let enc_action = bincode::serialize(&mod_action).unwrap();
        let dec_action: SpaceModerationAction = bincode::deserialize(&enc_action).unwrap();
        assert_eq!(mod_action, dec_action);

        let webhook = SpaceWebhook {
            id: "wh_123".to_string(),
            space_id: "space_citadel".to_string(),
            channel_id: "voice-lounge".to_string(),
            name: "CI Build Notifier".to_string(),
            token: "sec_token_abcdef123456".to_string(),
            created_at: 1700000100,
        };
        let enc_wh = bincode::serialize(&webhook).unwrap();
        let dec_wh: SpaceWebhook = bincode::deserialize(&enc_wh).unwrap();
        assert_eq!(webhook, dec_wh);
    }

    #[test]
    fn test_direct_message_envelope_lifecycle() {
        let mut rng = rand::rngs::OsRng;
        let mut secret = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rng, &mut secret);
        let alice_key = SigningKey::from_bytes(&secret);
        let alice_pubkey = to_hex(&alice_key.verifying_key().to_bytes());
        let bob_pubkey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string();

        let env = DirectMessageEnvelope::new(
            "dm_1001",
            &alice_pubkey,
            &bob_pubkey,
            "alice",
            "bob",
            "Ahoy Bob! Check out this secret cache.",
            None,
            1000,
            7 * 86400,
            &alice_key,
        );

        assert!(env.verify().is_ok());
        assert!(!env.is_expired(1000 + 86400));
        assert!(env.is_expired(1000 + 8 * 86400));

        let dm = env.to_direct_message(false);
        assert_eq!(dm.id, "dm_1001");
        assert_eq!(dm.content, "Ahoy Bob! Check out this secret cache.");
        assert_eq!(dm.from_handle, "alice");
        assert_eq!(dm.to_handle, "bob");
        assert!(!dm.is_read);

        // Tamper test
        let mut tampered = env.clone();
        tampered.content = "Malicious altered payload".to_string();
        assert!(tampered.verify().is_err());
    }
    #[test]
    fn test_tortuga_post_creation_and_verification() {
        let mut rng = thread_rng();
        let author_key = generate_signing_key(&mut rng);
        let content = "Welcome to Tortuga! The decentralized sovereign town square with no character paywalls. #freedom #pirateradio";
        let post = TortugaPost::new(
            "captain_jack",
            content,
            None,
            None,
            vec!["https://example.com/flag.png".to_string()],
            &author_key,
        );

        assert!(post.verify_signature());
        assert_eq!(post.author_handle, "captain_jack");
        assert!(post.tags.contains(&"freedom".to_string()));
        assert!(post.tags.contains(&"pirateradio".to_string()));
        assert_eq!(post.media_urls.len(), 1);

        // Tamper verification test (without modifying id)
        let mut tampered_content = post.clone();
        tampered_content.content = "Tampered message payload".to_string();
        assert!(!tampered_content.verify_signature());

        // Tamper verification test (with recomputed id)
        let mut tampered = post.clone();
        tampered.content = "Tampered message payload".to_string();
        tampered.id = TortugaPost::compute_id(
            &tampered.author_pubkey,
            &tampered.author_handle,
            &tampered.content,
            tampered.reply_to_id,
            tampered.repost_of_id,
            &tampered.media_urls,
            tampered.created_at,
        );
        assert!(!tampered.verify_signature());
    }

    #[test]
    fn test_app_record_signing_and_tamper_rejection() {
        let mut rng = thread_rng();
        let key = generate_signing_key(&mut rng);
        let rec = AppRecord::new(
            "forge",
            "repo",
            "alice--demo",
            "alice",
            r#"{"name":"demo"}"#,
            &key,
        );
        assert!(rec.verify().is_ok());

        let mut tampered = rec.clone();
        tampered.payload_json = r#"{"name":"hijacked"}"#.to_string();
        assert!(tampered.verify().is_err());
    }
}
