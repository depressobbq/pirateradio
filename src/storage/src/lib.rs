#![forbid(unsafe_code)]

//! # Pirate Radio — Storage Vault (`src/storage`)
//!
//! Provides SQLite database persistence, native offline full-text search (FTS5),
//! and automated LRU block eviction for 256KB content-addressed blocks.

use pirate_block::{
    AppRecord, Block, ChannelMessage, DirectMessage, DirectMessageEnvelope, DmPeerSummary,
    FriendEntry, MessageAttachment, Space, SpaceChannel, SpaceMemberRole, SpaceModerationAction,
    SpacePinnedMessage, SpaceRole, SpaceWebhook, TortugaPost, UserProfile,
};
use pirate_pns::HandleClaim;
use rusqlite::{params, Connection, Result as SqlResult};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReactionSummary {
    pub emoji: String,
    pub count: usize,
    pub users: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SpaceEmoji {
    pub id: String,
    pub space_id: String,
    pub name: String,
    pub cid: String,
    pub animated: bool,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SpaceGif {
    pub id: String,
    pub space_id: String,
    pub title: String,
    pub cid: String,
    pub tags: String,
    pub created_at: u64,
}

// =====================================================================
// [START: Error Types]
// Standardized storage and database persistence failures.
// =====================================================================

#[derive(Error, Debug)]
pub enum StorageError {
    #[error("Database error: {0}")]
    DatabaseError(#[from] rusqlite::Error),

    #[error("Block not found in local vault")]
    BlockNotFound,

    #[error("Storage capacity reached and LRU eviction failed to free enough space")]
    CapacityExceeded,

    #[error("Failed to calculate current timestamp")]
    TimeError,

    #[error("Invalid block payload or CID")]
    InvalidBlock,
}

// =====================================================================
// [END: Error Types]
// =====================================================================

// =====================================================================
// [START: Type Aliases]
// =====================================================================

/// Stored PNS claim alias
pub type PnsClaimRecord = HandleClaim;

// =====================================================================
// [END: Type Aliases]
// =====================================================================

// =====================================================================
// [START: Vault Configuration]
// Configuration parameters for local SQLite database storage.
// =====================================================================

#[derive(Debug, Clone)]
pub struct BlockMetadata {
    pub cid: Vec<u8>,
    pub size_bytes: u64,
    pub pinned: bool,
    pub last_accessed: u64,
}

#[derive(Debug, Clone)]
pub struct VaultConfig {
    /// Maximum allowed size of the local vault in bytes before LRU eviction triggers
    pub max_capacity_bytes: u64,
    /// Path to the SQLite database file
    pub db_path: String,
}

impl Default for VaultConfig {
    fn default() -> Self {
        Self {
            max_capacity_bytes: 5 * 1024 * 1024 * 1024, // 5 GB
            db_path: "pirate_vault.db".to_string(),
        }
    }
}

// =====================================================================
// [END: Vault Configuration]
// =====================================================================

// =====================================================================
// [START: BlockStore Trait]
// Abstract storage interface for storing and retrieving blocks.
// =====================================================================

pub trait BlockStore {
    fn store_block(&mut self, block: &Block, pinned: bool) -> Result<(), StorageError>;
    fn get_block(&self, cid: &[u8; 32]) -> Result<Block, StorageError>;
    fn delete_block(&mut self, cid: &[u8; 32]) -> Result<(), StorageError>;
    fn search_text(&self, query: &str) -> Result<Vec<Block>, StorageError>;
    fn get_all_blocks(&self) -> Result<Vec<Block>, StorageError>;
}

// =====================================================================
// [END: BlockStore Trait]
// =====================================================================

// =====================================================================
// [START: SqliteVault Implementation]
// Production SQLite storage engine supporting FTS5 and LRU eviction.
// =====================================================================

pub struct SqliteVault {
    conn: Connection,
    config: VaultConfig,
}

impl SqliteVault {
    /// Opens or creates a new SQLite database vault at the configured path.
    pub fn new(config: VaultConfig) -> Result<Self, StorageError> {
        let conn = Connection::open(Path::new(&config.db_path))?;

        // Enable WAL mode, busy timeout, and high-throughput SQLite tuning
        let _: String = conn.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
        let _ = conn.execute_batch(
            "PRAGMA busy_timeout = 5000;
             PRAGMA synchronous = NORMAL;
             PRAGMA temp_store = MEMORY;
             PRAGMA cache_size = -16000;
             PRAGMA mmap_size = 67108864;",
        );

        // Initialize core metadata vault table
        conn.execute(
            "CREATE TABLE IF NOT EXISTS blocks (
                cid BLOB PRIMARY KEY,
                data BLOB NOT NULL,
                pinned BOOLEAN NOT NULL DEFAULT 0,
                size_bytes INTEGER NOT NULL,
                last_accessed INTEGER NOT NULL
            )",
            [],
        )?;
        let _ = conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_blocks_lru ON blocks(pinned, last_accessed ASC)",
            [],
        );

        // Initialize FTS5 virtual table for offline full-text search
        conn.execute(
            "CREATE VIRTUAL TABLE IF NOT EXISTS blocks_fts USING fts5(
                cid_hex UNINDEXED,
                content
            )",
            [],
        )?;

        let vault = SqliteVault { conn, config };
        vault.init_pns_table()?;
        vault.init_messages_table()?;
        vault.init_spaces_tables()?;
        vault.init_reactions_table()?;
        vault.init_emoji_and_gif_tables()?;
        vault.init_app_records_table()?;

        // Performance indexes covering hot P2P sync, DM, moderation, and profile lookup queries
        let _ = vault.conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_blocks_size ON blocks(size_bytes DESC);
             CREATE INDEX IF NOT EXISTS idx_pns_pubkey ON pns_claims(pubkey);
             CREATE INDEX IF NOT EXISTS idx_msg_author_pk ON channel_messages(author_pubkey);
             CREATE INDEX IF NOT EXISTS idx_space_channels_pos ON space_channels(space_id, position ASC);
             CREATE INDEX IF NOT EXISTS idx_mod_channel_type ON moderation_actions(channel, action_type);
             CREATE INDEX IF NOT EXISTS idx_dm_to_from_ts ON direct_messages(to_pubkey, from_pubkey, timestamp);
             CREATE INDEX IF NOT EXISTS idx_dm_timestamp ON direct_messages(timestamp);
             CREATE INDEX IF NOT EXISTS idx_app_records_author ON app_records(author_pubkey);
             CREATE INDEX IF NOT EXISTS idx_offline_mailbox_exp ON offline_mailbox(expires_at);",
        );

        Ok(vault)
    }

    /// Initialize PNS claims table in SQLite vault
    pub fn init_pns_table(&self) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS pns_claims (
                handle TEXT PRIMARY KEY,
                pubkey BLOB NOT NULL,
                nonce INTEGER NOT NULL,
                hash BLOB NOT NULL,
                sequence INTEGER NOT NULL DEFAULT 0,
                timestamp INTEGER NOT NULL,
                signature BLOB NOT NULL
            )",
            [],
        )?;
        Ok(())
    }

    /// Store a verified HandleClaim in the SQLite vault
    pub fn store_pns_claim(&self, claim: &HandleClaim) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "INSERT OR REPLACE INTO pns_claims (handle, pubkey, nonce, hash, sequence, timestamp, signature)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            rusqlite::params![
                claim.handle,
                claim.owner_pubkey.as_slice(),
                claim.nonce,
                claim.hash.as_slice(),
                claim.sequence,
                claim.timestamp,
                claim.signature.as_slice(),
            ],
        )?;
        Ok(())
    }

    /// Resolve a handle to its stored HandleClaim
    pub fn resolve_pns_claim(&self, handle: &str) -> Result<Option<HandleClaim>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT handle, pubkey, nonce, hash, sequence, timestamp, signature FROM pns_claims WHERE handle = ?1",
        )?;
        let mut rows = stmt.query(rusqlite::params![handle])?;

        if let Some(row) = rows.next()? {
            let handle: String = row.get(0)?;
            let pubkey_bytes: Vec<u8> = row.get(1)?;
            let nonce: u64 = row.get(2)?;
            let hash_bytes: Vec<u8> = row.get(3)?;
            let sequence: u64 = row.get(4)?;
            let timestamp: u64 = row.get(5)?;
            let sig_bytes: Vec<u8> = row.get(6)?;

            if pubkey_bytes.len() == 32 && hash_bytes.len() == 32 && sig_bytes.len() == 64 {
                let mut owner_pubkey = [0u8; 32];
                owner_pubkey.copy_from_slice(&pubkey_bytes);
                let mut hash = [0u8; 32];
                hash.copy_from_slice(&hash_bytes);
                let mut signature = [0u8; 64];
                signature.copy_from_slice(&sig_bytes);

                Ok(Some(HandleClaim {
                    handle,
                    owner_pubkey,
                    nonce,
                    hash,
                    sequence,
                    timestamp,
                    signature,
                }))
            } else {
                Ok(None)
            }
        } else {
            Ok(None)
        }
    }

    /// Retrieve all stored PNS claims from the SQLite vault
    pub fn get_all_pns_claims(&self) -> Result<Vec<HandleClaim>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT handle, pubkey, nonce, hash, sequence, timestamp, signature FROM pns_claims",
        )?;
        let rows = stmt.query_map([], |row| {
            let handle: String = row.get(0)?;
            let pubkey_bytes: Vec<u8> = row.get(1)?;
            let nonce: u64 = row.get(2)?;
            let hash_bytes: Vec<u8> = row.get(3)?;
            let sequence: u64 = row.get(4)?;
            let timestamp: u64 = row.get(5)?;
            let sig_bytes: Vec<u8> = row.get(6)?;
            Ok((
                handle,
                pubkey_bytes,
                nonce,
                hash_bytes,
                sequence,
                timestamp,
                sig_bytes,
            ))
        })?;

        let mut results = Vec::new();
        for r in rows.flatten() {
            if r.1.len() == 32 && r.3.len() == 32 && r.6.len() == 64 {
                let mut owner_pubkey = [0u8; 32];
                owner_pubkey.copy_from_slice(&r.1);
                let mut hash = [0u8; 32];
                hash.copy_from_slice(&r.3);
                let mut signature = [0u8; 64];
                signature.copy_from_slice(&r.6);

                results.push(HandleClaim {
                    handle: r.0,
                    owner_pubkey,
                    nonce: r.2,
                    hash,
                    sequence: r.4,
                    timestamp: r.5,
                    signature,
                });
            }
        }
        Ok(results)
    }

    /// Fast O(1) count of stored blocks without reading raw blob bytes into RAM.
    pub fn count_blocks(&self) -> Result<usize, StorageError> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM blocks", [], |row| row.get(0))?;
        Ok(count.max(0) as usize)
    }

    /// Fast O(1) count of stored PNS claims.
    pub fn count_pns_claims(&self) -> Result<usize, StorageError> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM pns_claims", [], |row| row.get(0))?;
        Ok(count.max(0) as usize)
    }

    /// Fast existence check for a block CID without loading raw bytes or writing `last_accessed`.
    pub fn has_block(&self, cid: &[u8; 32]) -> bool {
        self.conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM blocks WHERE cid = ?1)",
                params![cid.as_slice()],
                |row| row.get::<_, i64>(0),
            )
            .map(|v| v != 0)
            .unwrap_or(false)
    }

    /// Fast O(1) existence check for a channel message ID (prevents re-gossip loops on old messages).
    pub fn has_channel_message(&self, id: &[u8; 32]) -> bool {
        self.conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM channel_messages WHERE id = ?1)",
                params![id.as_slice()],
                |row| row.get::<_, i64>(0),
            )
            .map(|v| v != 0)
            .unwrap_or(false)
    }

    /// Exact SQL aggregation of `(pinned_count, pinned_bytes, unpinned_count, unpinned_bytes)`.
    pub fn get_storage_pin_breakdown(&self) -> Result<(usize, u64, usize, u64), StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT pinned, COUNT(*), COALESCE(SUM(size_bytes), 0) FROM blocks GROUP BY pinned",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, bool>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?;
        let mut p_cnt = 0usize;
        let mut p_bytes = 0u64;
        let mut u_cnt = 0usize;
        let mut u_bytes = 0u64;
        for r in rows.flatten() {
            if r.0 {
                p_cnt = r.1.max(0) as usize;
                p_bytes = r.2.max(0) as u64;
            } else {
                u_cnt = r.1.max(0) as usize;
                u_bytes = r.2.max(0) as u64;
            }
        }
        Ok((p_cnt, p_bytes, u_cnt, u_bytes))
    }

    /// Retrieve all PNS claims owned by a specific Ed25519 public key (indexed lookup)
    pub fn get_claims_by_owner(&self, owner_pubkey: &[u8; 32]) -> Result<Vec<HandleClaim>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT handle, pubkey, nonce, hash, sequence, timestamp, signature FROM pns_claims WHERE pubkey = ?1",
        )?;
        let rows = stmt.query_map(params![owner_pubkey.as_slice()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, u64>(2)?,
                row.get::<_, Vec<u8>>(3)?,
                row.get::<_, u64>(4)?,
                row.get::<_, u64>(5)?,
                row.get::<_, Vec<u8>>(6)?,
            ))
        })?;
        let mut results = Vec::new();
        for r in rows.flatten() {
            if r.1.len() == 32 && r.3.len() == 32 && r.6.len() == 64 {
                let mut pk = [0u8; 32];
                pk.copy_from_slice(&r.1);
                let mut hash = [0u8; 32];
                hash.copy_from_slice(&r.3);
                let mut sig = [0u8; 64];
                sig.copy_from_slice(&r.6);
                results.push(HandleClaim {
                    handle: r.0,
                    owner_pubkey: pk,
                    nonce: r.2,
                    hash,
                    sequence: r.4,
                    timestamp: r.5,
                    signature: sig,
                });
            }
        }
        Ok(results)
    }

    /// Initialize P2P channel messages table in SQLite vault
    pub fn init_messages_table(&self) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS channel_messages (
                id BLOB PRIMARY KEY,
                channel TEXT NOT NULL,
                author_handle TEXT NOT NULL,
                author_pubkey BLOB NOT NULL,
                sequence INTEGER NOT NULL,
                timestamp INTEGER NOT NULL,
                content TEXT NOT NULL,
                attachment_cid BLOB,
                attachment_name TEXT,
                attachment_size INTEGER,
                attachment_mime TEXT,
                is_anonymous BOOLEAN NOT NULL DEFAULT 0,
                signature BLOB NOT NULL
            )",
            [],
        )?;
        let _ = self.conn.execute("ALTER TABLE channel_messages ADD COLUMN attachment_cid BLOB", []);
        let _ = self.conn.execute("ALTER TABLE channel_messages ADD COLUMN attachment_name TEXT", []);
        let _ = self.conn.execute("ALTER TABLE channel_messages ADD COLUMN attachment_size INTEGER", []);
        let _ = self.conn.execute("ALTER TABLE channel_messages ADD COLUMN attachment_mime TEXT", []);
        let _ = self.conn.execute("ALTER TABLE channel_messages ADD COLUMN is_anonymous BOOLEAN NOT NULL DEFAULT 0", []);

        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_channel_messages ON channel_messages(channel, timestamp ASC)",
            [],
        )?;
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_channel_messages_ts ON channel_messages(timestamp DESC)",
            [],
        )?;

        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS moderation_actions (
                id BLOB PRIMARY KEY,
                channel TEXT NOT NULL,
                admin_pubkey BLOB NOT NULL,
                action_type TEXT NOT NULL,
                target_value TEXT NOT NULL,
                timestamp INTEGER NOT NULL
            )",
            [],
        )?;

        Ok(())
    }

    /// Initialize spaces (P2P guilds / collaborative servers) tables in SQLite vault
    pub fn init_spaces_tables(&self) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS spaces (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                icon TEXT NOT NULL,
                banner TEXT NOT NULL DEFAULT '',
                description TEXT NOT NULL,
                owner_handle TEXT NOT NULL,
                owner_pubkey BLOB NOT NULL,
                created_at INTEGER NOT NULL,
                theme TEXT NOT NULL DEFAULT '',
                chat_background TEXT NOT NULL DEFAULT '',
                bg_opacity TEXT NOT NULL DEFAULT '0.20',
                bg_blur INTEGER NOT NULL DEFAULT 0,
                is_public INTEGER NOT NULL DEFAULT 1,
                retention_days INTEGER NOT NULL DEFAULT 30
            )",
            [],
        )?;
        let _ = self.conn.execute("ALTER TABLE spaces ADD COLUMN banner TEXT NOT NULL DEFAULT ''", []);
        let _ = self.conn.execute("ALTER TABLE spaces ADD COLUMN theme TEXT NOT NULL DEFAULT ''", []);
        let _ = self.conn.execute("ALTER TABLE spaces ADD COLUMN chat_background TEXT NOT NULL DEFAULT ''", []);
        let _ = self.conn.execute("ALTER TABLE spaces ADD COLUMN bg_opacity TEXT NOT NULL DEFAULT '0.20'", []);
        let _ = self.conn.execute("ALTER TABLE spaces ADD COLUMN bg_blur INTEGER NOT NULL DEFAULT 0", []);
        let _ = self.conn.execute("ALTER TABLE spaces ADD COLUMN is_public INTEGER NOT NULL DEFAULT 1", []);
        let _ = self.conn.execute("ALTER TABLE spaces ADD COLUMN retention_days INTEGER NOT NULL DEFAULT 30", []);

        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS user_profiles (
                pubkey BLOB PRIMARY KEY,
                handle TEXT NOT NULL,
                avatar TEXT NOT NULL DEFAULT '',
                bio TEXT NOT NULL DEFAULT '',
                custom_status TEXT NOT NULL DEFAULT '',
                updated_at INTEGER NOT NULL,
                custom_font TEXT NOT NULL DEFAULT '',
                custom_font_cid TEXT NOT NULL DEFAULT '',
                name_animation TEXT NOT NULL DEFAULT '',
                badge_style TEXT NOT NULL DEFAULT ''
            )",
            [],
        )?;
        let _ = self.conn.execute("ALTER TABLE user_profiles ADD COLUMN custom_font TEXT NOT NULL DEFAULT ''", []);
        let _ = self.conn.execute("ALTER TABLE user_profiles ADD COLUMN custom_font_cid TEXT NOT NULL DEFAULT ''", []);
        let _ = self.conn.execute("ALTER TABLE user_profiles ADD COLUMN name_animation TEXT NOT NULL DEFAULT ''", []);
        let _ = self.conn.execute("ALTER TABLE user_profiles ADD COLUMN badge_style TEXT NOT NULL DEFAULT ''", []);

        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS space_channels (
                id TEXT PRIMARY KEY,
                space_id TEXT NOT NULL,
                name TEXT NOT NULL,
                channel_type TEXT NOT NULL,
                topic TEXT NOT NULL,
                position INTEGER NOT NULL,
                audio_quality TEXT DEFAULT '',
                background TEXT DEFAULT ''
            )",
            [],
        )?;
        let _ = self.conn.execute("ALTER TABLE space_channels ADD COLUMN audio_quality TEXT DEFAULT ''", []);
        let _ = self.conn.execute("ALTER TABLE space_channels ADD COLUMN background TEXT DEFAULT ''", []);

        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS friends (
                pubkey TEXT PRIMARY KEY,
                handle TEXT NOT NULL,
                status TEXT NOT NULL,
                added_at INTEGER NOT NULL
            )",
            [],
        )?;
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS direct_messages (
                id TEXT PRIMARY KEY,
                from_pubkey TEXT NOT NULL,
                to_pubkey TEXT NOT NULL,
                from_handle TEXT NOT NULL,
                to_handle TEXT NOT NULL,
                content TEXT NOT NULL,
                attachment TEXT,
                timestamp INTEGER NOT NULL,
                is_read BOOLEAN NOT NULL DEFAULT 0
            )",
            [],
        )?;
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_dm_peers ON direct_messages (from_pubkey, to_pubkey, timestamp)",
            [],
        )?;

        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS space_roles (
                id TEXT PRIMARY KEY,
                space_id TEXT NOT NULL,
                name TEXT NOT NULL,
                color TEXT NOT NULL,
                position INTEGER NOT NULL,
                is_admin BOOLEAN NOT NULL DEFAULT 0,
                can_moderate BOOLEAN NOT NULL DEFAULT 0,
                can_post BOOLEAN NOT NULL DEFAULT 1
            )",
            [],
        )?;
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_space_roles_space ON space_roles(space_id, position ASC)",
            [],
        )?;

        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS space_member_roles (
                space_id TEXT NOT NULL,
                member_pubkey BLOB NOT NULL,
                member_handle TEXT NOT NULL,
                role_id TEXT NOT NULL,
                PRIMARY KEY (space_id, member_pubkey, role_id)
            )",
            [],
        )?;
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_member_roles_space ON space_member_roles(space_id)",
            [],
        )?;

        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS space_moderation (
                id TEXT PRIMARY KEY,
                space_id TEXT NOT NULL,
                admin_pubkey BLOB NOT NULL,
                action_type TEXT NOT NULL,
                target_value TEXT NOT NULL,
                reason TEXT NOT NULL,
                timestamp INTEGER NOT NULL
            )",
            [],
        )?;
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_space_moderation ON space_moderation(space_id, action_type)",
            [],
        )?;

        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS space_pinned_messages (
                space_id TEXT NOT NULL,
                channel_id TEXT NOT NULL,
                message_id BLOB NOT NULL,
                pinned_by BLOB NOT NULL,
                pinned_at INTEGER NOT NULL,
                PRIMARY KEY (channel_id, message_id)
            )",
            [],
        )?;

        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS space_webhooks (
                id TEXT PRIMARY KEY,
                space_id TEXT NOT NULL,
                channel_id TEXT NOT NULL,
                name TEXT NOT NULL,
                token TEXT NOT NULL UNIQUE,
                created_at INTEGER NOT NULL
            )",
            [],
        )?;

        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS offline_mailbox (
                id TEXT PRIMARY KEY,
                from_pubkey TEXT NOT NULL,
                to_pubkey TEXT NOT NULL,
                from_handle TEXT NOT NULL,
                to_handle TEXT NOT NULL,
                content TEXT NOT NULL,
                attachment_json TEXT,
                timestamp INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                signature BLOB NOT NULL
            )",
            [],
        )?;
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_mailbox_recipient ON offline_mailbox (to_pubkey, expires_at)",
            [],
        )?;

        // Tortuga Sovereign Town Square & Public Broadcast Tables
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS tortuga_posts (
                id BLOB PRIMARY KEY,
                author_pubkey BLOB NOT NULL,
                author_handle TEXT NOT NULL,
                content TEXT NOT NULL,
                reply_to_id BLOB,
                repost_of_id BLOB,
                media_urls TEXT NOT NULL,
                tags TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                signature BLOB NOT NULL
            )",
            [],
        )?;
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_tortuga_posts_created_at ON tortuga_posts(created_at DESC)",
            [],
        )?;
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_tortuga_posts_author ON tortuga_posts(author_pubkey)",
            [],
        )?;
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_tortuga_posts_reply ON tortuga_posts(reply_to_id)",
            [],
        )?;

        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS tortuga_interactions (
                post_id BLOB NOT NULL,
                user_pubkey BLOB NOT NULL,
                user_handle TEXT NOT NULL,
                interaction_type TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                PRIMARY KEY (post_id, user_pubkey, interaction_type)
            )",
            [],
        )?;
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_tortuga_interactions_post ON tortuga_interactions(post_id)",
            [],
        )?;

        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS tortuga_follows (
                follower_pubkey BLOB NOT NULL,
                target_pubkey BLOB NOT NULL,
                target_handle TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                PRIMARY KEY (follower_pubkey, target_pubkey)
            )",
            [],
        )?;
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_tortuga_follows_target ON tortuga_follows(target_pubkey)",
            [],
        )?;
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_tortuga_follows_follower ON tortuga_follows(follower_pubkey)",
            [],
        )?;

        // Automatically seed default commons space if no spaces exist yet
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM spaces", [], |row| row.get(0))
            .unwrap_or(0);

        if count == 0 {
            let default_space = Space {
                id: "commons".to_string(),
                name: "Swarm Commons".to_string(),
                icon: "🌐".to_string(),
                banner: "linear-gradient(135deg, #1f2937, #111827)".to_string(),
                description: "Global Sovereign P2P Collaboration Space".to_string(),
                owner_handle: "swarm".to_string(),
                owner_pubkey: [0u8; 32],
                created_at: 0,
                theme: String::new(),
                chat_background: String::new(),
                bg_opacity: "0.20".to_string(),
                bg_blur: 0,
                is_public: true,
                retention_days: 30,
            };
            let _ = self.store_space(&default_space);
            let _ = self.seed_default_roles_for_space("commons", [0u8; 32], "swarm");

            let default_channels = vec![
                SpaceChannel {
                    id: "general".to_string(),
                    space_id: "commons".to_string(),
                    name: "general".to_string(),
                    channel_type: "text".to_string(),
                    topic: "General discussions & mesh chatter".to_string(),
                    position: 0,
                    audio_quality: String::new(),
                    background: String::new(),
                },
                SpaceChannel {
                    id: "announcements".to_string(),
                    space_id: "commons".to_string(),
                    name: "announcements".to_string(),
                    channel_type: "text".to_string(),
                    topic: "Swarm broadcasts & system telemetry".to_string(),
                    position: 1,
                    audio_quality: String::new(),
                    background: String::new(),
                },
                SpaceChannel {
                    id: "media-share".to_string(),
                    space_id: "commons".to_string(),
                    name: "media-share".to_string(),
                    channel_type: "text".to_string(),
                    topic: "Images, videos, audio & rich embeds".to_string(),
                    position: 2,
                    audio_quality: String::new(),
                    background: String::new(),
                },
                SpaceChannel {
                    id: "rom-vault".to_string(),
                    space_id: "commons".to_string(),
                    name: "rom-vault".to_string(),
                    channel_type: "text".to_string(),
                    topic: "Decentralized ROMs, software & binaries".to_string(),
                    position: 3,
                    audio_quality: String::new(),
                    background: String::new(),
                },
                SpaceChannel {
                    id: "voice-lounge".to_string(),
                    space_id: "commons".to_string(),
                    name: "Voice Lounge".to_string(),
                    channel_type: "voice".to_string(),
                    topic: "Sovereign P2P WebRTC Mesh Voice Room".to_string(),
                    position: 4,
                    audio_quality: "48000:128000".to_string(),
                    background: String::new(),
                },
                SpaceChannel {
                    id: "video-stage".to_string(),
                    space_id: "commons".to_string(),
                    name: "Video Stage".to_string(),
                    channel_type: "voice".to_string(),
                    topic: "Sovereign WebRTC Video & Screen Share".to_string(),
                    position: 5,
                    audio_quality: "48000:128000".to_string(),
                    background: String::new(),
                },
            ];

            for ch in default_channels {
                let _ = self.store_space_channel(&ch);
            }
        }

        Ok(())
    }

    /// Stores or updates a Space in SQLite vault
    pub fn store_space(&self, space: &Space) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "INSERT OR REPLACE INTO spaces (id, name, icon, banner, description, owner_handle, owner_pubkey, created_at, theme, chat_background, bg_opacity, bg_blur, is_public, retention_days)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                space.id,
                space.name,
                space.icon,
                space.banner,
                space.description,
                space.owner_handle,
                space.owner_pubkey.as_slice(),
                space.created_at,
                space.theme,
                space.chat_background,
                space.bg_opacity,
                space.bg_blur,
                if space.is_public { 1 } else { 0 },
                space.retention_days,
            ],
        )?;
        Ok(())
    }

    /// Retrieves all stored Spaces ordered by creation time
    pub fn get_all_spaces(&self) -> Result<Vec<Space>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, icon, banner, description, owner_handle, owner_pubkey, created_at, theme, chat_background, bg_opacity, bg_blur, is_public, retention_days FROM spaces ORDER BY created_at ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let id: String = row.get(0)?;
            let name: String = row.get(1)?;
            let icon: String = row.get(2)?;
            let banner: String = row.get(3).unwrap_or_default();
            let description: String = row.get(4)?;
            let owner_handle: String = row.get(5)?;
            let pubkey_bytes: Vec<u8> = row.get(6)?;
            let created_at: u64 = row.get(7)?;
            let theme: String = row.get(8).unwrap_or_default();
            let chat_background: String = row.get(9).unwrap_or_default();
            let bg_opacity: String = row.get(10).unwrap_or_else(|_| "0.20".to_string());
            let bg_blur: u32 = row.get(11).unwrap_or(0);
            let is_pub_num: i32 = row.get(12).unwrap_or(1);
            let is_public = is_pub_num != 0;
            let retention_days: i64 = row.get(13).unwrap_or(30);

            let mut owner_pubkey = [0u8; 32];
            if pubkey_bytes.len() == 32 {
                owner_pubkey.copy_from_slice(&pubkey_bytes);
            }
            Ok(Space {
                id,
                name,
                icon,
                banner,
                description,
                owner_handle,
                owner_pubkey,
                created_at,
                theme,
                chat_background,
                bg_opacity,
                bg_blur,
                is_public,
                retention_days,
            })
        })?;
        Ok(rows.flatten().collect())
    }

    /// Resolves a single Space by ID
    pub fn get_space(&self, id: &str) -> Result<Option<Space>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, icon, banner, description, owner_handle, owner_pubkey, created_at, theme, chat_background, bg_opacity, bg_blur, is_public, retention_days FROM spaces WHERE id = ?1",
        )?;
        let mut rows = stmt.query(params![id])?;
        if let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            let name: String = row.get(1)?;
            let icon: String = row.get(2)?;
            let banner: String = row.get(3).unwrap_or_default();
            let description: String = row.get(4)?;
            let owner_handle: String = row.get(5)?;
            let pubkey_bytes: Vec<u8> = row.get(6)?;
            let created_at: u64 = row.get(7)?;
            let theme: String = row.get(8).unwrap_or_default();
            let chat_background: String = row.get(9).unwrap_or_default();
            let bg_opacity: String = row.get(10).unwrap_or_else(|_| "0.20".to_string());
            let bg_blur: u32 = row.get(11).unwrap_or(0);
            let is_pub_num: i32 = row.get(12).unwrap_or(1);
            let is_public = is_pub_num != 0;
            let retention_days: i64 = row.get(13).unwrap_or(30);

            let mut owner_pubkey = [0u8; 32];
            if pubkey_bytes.len() == 32 {
                owner_pubkey.copy_from_slice(&pubkey_bytes);
            }
            Ok(Some(Space {
                id,
                name,
                icon,
                banner,
                description,
                owner_handle,
                owner_pubkey,
                created_at,
                theme,
                chat_background,
                bg_opacity,
                bg_blur,
                is_public,
                retention_days,
            }))
        } else {
            Ok(None)
        }
    }

    /// Stores or updates a UserProfile in SQLite vault
    pub fn store_user_profile(&self, profile: &UserProfile) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "INSERT OR REPLACE INTO user_profiles (pubkey, handle, avatar, bio, custom_status, updated_at, custom_font, custom_font_cid, name_animation, badge_style)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                profile.pubkey.as_slice(),
                profile.handle,
                profile.avatar,
                profile.bio,
                profile.custom_status,
                profile.updated_at,
                profile.custom_font,
                profile.custom_font_cid,
                profile.name_animation,
                profile.badge_style,
            ],
        )?;
        Ok(())
    }

    /// Retrieves a UserProfile by public key
    pub fn get_user_profile(&self, pubkey: &[u8; 32]) -> Result<Option<UserProfile>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT pubkey, handle, avatar, bio, custom_status, updated_at, custom_font, custom_font_cid, name_animation, badge_style FROM user_profiles WHERE pubkey = ?1",
        )?;
        let mut rows = stmt.query(params![pubkey.as_slice()])?;
        if let Some(row) = rows.next()? {
            let pk_bytes: Vec<u8> = row.get(0)?;
            let handle: String = row.get(1)?;
            let avatar: String = row.get(2).unwrap_or_default();
            let bio: String = row.get(3).unwrap_or_default();
            let custom_status: String = row.get(4).unwrap_or_default();
            let updated_at: u64 = row.get(5)?;
            let custom_font: String = row.get(6).unwrap_or_default();
            let custom_font_cid: String = row.get(7).unwrap_or_default();
            let name_animation: String = row.get(8).unwrap_or_default();
            let badge_style: String = row.get(9).unwrap_or_default();
            let mut pk = [0u8; 32];
            if pk_bytes.len() == 32 {
                pk.copy_from_slice(&pk_bytes);
            }
            Ok(Some(UserProfile {
                pubkey: pk,
                handle,
                avatar,
                bio,
                custom_status,
                updated_at,
                custom_font,
                custom_font_cid,
                name_animation,
                badge_style,
            }))
        } else {
            Ok(None)
        }
    }

    /// Retrieves a UserProfile by handle (case-insensitive, strips leading '@')
    pub fn get_user_profile_by_handle(&self, handle: &str) -> Result<Option<UserProfile>, rusqlite::Error> {
        let clean = handle.trim().trim_start_matches('@');
        let mut stmt = self.conn.prepare(
            "SELECT pubkey, handle, avatar, bio, custom_status, updated_at, custom_font, custom_font_cid, name_animation, badge_style
             FROM user_profiles
             WHERE LOWER(LTRIM(handle, '@')) = LOWER(?1)
             ORDER BY updated_at DESC
             LIMIT 1",
        )?;
        let mut rows = stmt.query(params![clean])?;
        if let Some(row) = rows.next()? {
            let pk_bytes: Vec<u8> = row.get(0)?;
            let handle: String = row.get(1)?;
            let avatar: String = row.get(2).unwrap_or_default();
            let bio: String = row.get(3).unwrap_or_default();
            let custom_status: String = row.get(4).unwrap_or_default();
            let updated_at: u64 = row.get(5)?;
            let custom_font: String = row.get(6).unwrap_or_default();
            let custom_font_cid: String = row.get(7).unwrap_or_default();
            let name_animation: String = row.get(8).unwrap_or_default();
            let badge_style: String = row.get(9).unwrap_or_default();
            let mut pk = [0u8; 32];
            if pk_bytes.len() == 32 {
                pk.copy_from_slice(&pk_bytes);
            }
            Ok(Some(UserProfile {
                pubkey: pk,
                handle,
                avatar,
                bio,
                custom_status,
                updated_at,
                custom_font,
                custom_font_cid,
                name_animation,
                badge_style,
            }))
        } else {
            Ok(None)
        }
    }

    /// Retrieves all known UserProfiles ordered by most recently updated
    pub fn get_all_user_profiles(&self) -> Result<Vec<UserProfile>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT pubkey, handle, avatar, bio, custom_status, updated_at, custom_font, custom_font_cid, name_animation, badge_style
             FROM user_profiles
             ORDER BY updated_at DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            let pk_bytes: Vec<u8> = row.get(0)?;
            let handle: String = row.get(1)?;
            let avatar: String = row.get(2).unwrap_or_default();
            let bio: String = row.get(3).unwrap_or_default();
            let custom_status: String = row.get(4).unwrap_or_default();
            let updated_at: u64 = row.get(5)?;
            let custom_font: String = row.get(6).unwrap_or_default();
            let custom_font_cid: String = row.get(7).unwrap_or_default();
            let name_animation: String = row.get(8).unwrap_or_default();
            let badge_style: String = row.get(9).unwrap_or_default();
            let mut pk = [0u8; 32];
            if pk_bytes.len() == 32 {
                pk.copy_from_slice(&pk_bytes);
            }
            Ok(UserProfile {
                pubkey: pk,
                handle,
                avatar,
                bio,
                custom_status,
                updated_at,
                custom_font,
                custom_font_cid,
                name_animation,
                badge_style,
            })
        })?;
        Ok(rows.flatten().collect())
    }

    /// Resolves a handle to an observed `(pubkey, handle)` across synced messages, space members,
    /// Tortuga posts, and app records when no `user_profiles` or `pns_claims` row exists yet.
    pub fn find_author_pubkey_by_handle(&self, handle: &str) -> Option<([u8; 32], String)> {
        let clean = handle.trim().trim_start_matches('@');
        if clean.is_empty() {
            return None;
        }
        let queries = [
            "SELECT author_pubkey, author_handle FROM channel_messages WHERE is_anonymous = 0 AND LOWER(LTRIM(author_handle, '@')) = LOWER(?1) ORDER BY timestamp DESC LIMIT 1",
            "SELECT member_pubkey, member_handle FROM space_member_roles WHERE LOWER(LTRIM(member_handle, '@')) = LOWER(?1) LIMIT 1",
            "SELECT author_pubkey, author_handle FROM tortuga_posts WHERE LOWER(LTRIM(author_handle, '@')) = LOWER(?1) ORDER BY created_at DESC LIMIT 1",
            "SELECT author_pubkey, author_handle FROM app_records WHERE LOWER(LTRIM(author_handle, '@')) = LOWER(?1) ORDER BY created_at DESC LIMIT 1",
        ];
        for sql in queries {
            if let Ok(mut stmt) = self.conn.prepare(sql) {
                if let Ok(mut rows) = stmt.query(params![clean]) {
                    if let Ok(Some(row)) = rows.next() {
                        if let (Ok(pk_bytes), Ok(h)) = (row.get::<_, Vec<u8>>(0), row.get::<_, String>(1)) {
                            if pk_bytes.len() == 32 && pk_bytes.iter().any(|&b| b != 0) {
                                let mut pk = [0u8; 32];
                                pk.copy_from_slice(&pk_bytes);
                                return Some((pk, h));
                            }
                        }
                    }
                }
            }
        }
        None
    }

    /// Resolves a known handle for a given 32-byte public key across synced records.
    pub fn find_handle_by_pubkey(&self, pubkey: &[u8; 32]) -> Option<String> {
        let queries = [
            "SELECT handle FROM user_profiles WHERE pubkey = ?1 LIMIT 1",
            "SELECT handle FROM pns_claims WHERE pubkey = ?1 ORDER BY timestamp DESC LIMIT 1",
            "SELECT author_handle FROM channel_messages WHERE is_anonymous = 0 AND author_pubkey = ?1 ORDER BY timestamp DESC LIMIT 1",
            "SELECT member_handle FROM space_member_roles WHERE member_pubkey = ?1 LIMIT 1",
            "SELECT author_handle FROM tortuga_posts WHERE author_pubkey = ?1 ORDER BY created_at DESC LIMIT 1",
            "SELECT author_handle FROM app_records WHERE author_pubkey = ?1 ORDER BY created_at DESC LIMIT 1",
        ];
        for sql in queries {
            if let Ok(mut stmt) = self.conn.prepare(sql) {
                if let Ok(mut rows) = stmt.query(params![pubkey.as_slice()]) {
                    if let Ok(Some(row)) = rows.next() {
                        if let Ok(h) = row.get::<_, String>(0) {
                            let trimmed = h.trim();
                            if !trimmed.is_empty() {
                                return Some(trimmed.to_string());
                            }
                        }
                    }
                }
            }
        }
        None
    }

    /// Returns distinct non-anonymous `(author_pubkey, author_handle)` pairs who have posted
    /// in any channel belonging to `space_id`.
    pub fn get_space_active_authors(&self, space_id: &str) -> Result<Vec<([u8; 32], String)>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT cm.author_pubkey, cm.author_handle, MAX(cm.timestamp) AS last_ts
             FROM channel_messages cm
             INNER JOIN space_channels sc ON cm.channel = sc.id
             WHERE sc.space_id = ?1 AND cm.is_anonymous = 0
             GROUP BY cm.author_pubkey
             ORDER BY last_ts DESC",
        )?;
        let rows = stmt.query_map(params![space_id], |row| {
            let pk_bytes: Vec<u8> = row.get(0)?;
            let handle: String = row.get(1)?;
            let mut pk = [0u8; 32];
            if pk_bytes.len() == 32 {
                pk.copy_from_slice(&pk_bytes);
            }
            Ok((pk, handle))
        })?;
        Ok(rows
            .flatten()
            .filter(|(pk, h)| pk.iter().any(|&b| b != 0) && !h.trim().is_empty())
            .collect())
    }

    /// Stores or updates a SpaceChannel in SQLite vault
    pub fn store_space_channel(&self, ch: &SpaceChannel) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "INSERT OR REPLACE INTO space_channels (id, space_id, name, channel_type, topic, position, audio_quality, background)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                ch.id,
                ch.space_id,
                ch.name,
                ch.channel_type,
                ch.topic,
                ch.position,
                ch.audio_quality,
                ch.background,
            ],
        )?;
        Ok(())
    }

    /// Retrieves a single channel by ID
    pub fn get_space_channel(&self, channel_id: &str) -> Result<Option<SpaceChannel>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, space_id, name, channel_type, topic, position, COALESCE(audio_quality, ''), COALESCE(background, '') FROM space_channels WHERE id = ?1",
        )?;
        let mut rows = stmt.query(params![channel_id])?;
        if let Some(row) = rows.next()? {
            Ok(Some(SpaceChannel {
                id: row.get(0)?,
                space_id: row.get(1)?,
                name: row.get(2)?,
                channel_type: row.get(3)?,
                topic: row.get(4)?,
                position: row.get(5)?,
                audio_quality: row.get(6)?,
                background: row.get(7)?,
            }))
        } else {
            Ok(None)
        }
    }

    /// Retrieves all channels for a specific Space ordered by position
    pub fn get_space_channels(&self, space_id: &str) -> Result<Vec<SpaceChannel>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, space_id, name, channel_type, topic, position, COALESCE(audio_quality, ''), COALESCE(background, '') FROM space_channels WHERE space_id = ?1 ORDER BY position ASC, name ASC",
        )?;
        let rows = stmt.query_map(params![space_id], |row| {
            Ok(SpaceChannel {
                id: row.get(0)?,
                space_id: row.get(1)?,
                name: row.get(2)?,
                channel_type: row.get(3)?,
                topic: row.get(4)?,
                position: row.get(5)?,
                audio_quality: row.get(6)?,
                background: row.get(7)?,
            })
        })?;
        Ok(rows.flatten().collect())
    }

    /// Seeds default rank/role categories for a sovereign space
    pub fn seed_default_roles_for_space(
        &self,
        space_id: &str,
        owner_pubkey: [u8; 32],
        owner_handle: &str,
    ) -> Result<(), rusqlite::Error> {
        let roles = vec![
            SpaceRole {
                id: format!("{}_role_owner", space_id),
                space_id: space_id.to_string(),
                name: "👑 Sovereign Owner".to_string(),
                color: "#f1c40f".to_string(),
                position: 0,
                is_admin: true,
                can_moderate: true,
                can_post: true,
            },
            SpaceRole {
                id: format!("{}_role_admin", space_id),
                space_id: space_id.to_string(),
                name: "🛡️ Guardian Admin".to_string(),
                color: "#e74c3c".to_string(),
                position: 1,
                is_admin: true,
                can_moderate: true,
                can_post: true,
            },
            SpaceRole {
                id: format!("{}_role_mod", space_id),
                space_id: space_id.to_string(),
                name: "⚔️ Sentinel Mod".to_string(),
                color: "#3498db".to_string(),
                position: 2,
                is_admin: false,
                can_moderate: true,
                can_post: true,
            },
            SpaceRole {
                id: format!("{}_role_member", space_id),
                space_id: space_id.to_string(),
                name: "📻 Operator".to_string(),
                color: "#2ecc71".to_string(),
                position: 3,
                is_admin: false,
                can_moderate: false,
                can_post: true,
            },
            SpaceRole {
                id: format!("{}_role_bot", space_id),
                space_id: space_id.to_string(),
                name: "🤖 Automaton".to_string(),
                color: "#9b59b6".to_string(),
                position: 4,
                is_admin: false,
                can_moderate: false,
                can_post: true,
            },
        ];

        for r in &roles {
            let _ = self.store_space_role(r);
        }

        let _ = self.assign_member_role(
            space_id,
            &owner_pubkey,
            owner_handle,
            &format!("{}_role_owner", space_id),
        );

        let _ = self.assign_member_role(
            space_id,
            &[0u8; 32],
            "@RadioBot",
            &format!("{}_role_bot", space_id),
        );

        Ok(())
    }

    /// Stores or updates a SpaceRole in SQLite vault
    pub fn store_space_role(&self, role: &SpaceRole) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "INSERT OR REPLACE INTO space_roles (id, space_id, name, color, position, is_admin, can_moderate, can_post)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                role.id,
                role.space_id,
                role.name,
                role.color,
                role.position,
                role.is_admin,
                role.can_moderate,
                role.can_post,
            ],
        )?;
        Ok(())
    }

    /// Retrieves all roles for a Space ordered by hierarchy position
    pub fn get_space_roles(&self, space_id: &str) -> Result<Vec<SpaceRole>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, space_id, name, color, position, is_admin, can_moderate, can_post
             FROM space_roles WHERE space_id = ?1 ORDER BY position ASC, name ASC",
        )?;
        let rows = stmt.query_map(params![space_id], |row| {
            Ok(SpaceRole {
                id: row.get(0)?,
                space_id: row.get(1)?,
                name: row.get(2)?,
                color: row.get(3)?,
                position: row.get(4)?,
                is_admin: row.get(5)?,
                can_moderate: row.get(6)?,
                can_post: row.get(7)?,
            })
        })?;
        Ok(rows.flatten().collect())
    }

    /// Deletes a custom role from a Space
    pub fn delete_space_role(&self, space_id: &str, role_id: &str) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "DELETE FROM space_roles WHERE space_id = ?1 AND id = ?2",
            params![space_id, role_id],
        )?;
        self.conn.execute(
            "DELETE FROM space_member_roles WHERE space_id = ?1 AND role_id = ?2",
            params![space_id, role_id],
        )?;
        Ok(())
    }

    /// Resolves a single role by ID
    pub fn get_space_role(&self, role_id: &str) -> Result<Option<SpaceRole>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, space_id, name, color, position, is_admin, can_moderate, can_post
             FROM space_roles WHERE id = ?1",
        )?;
        let mut rows = stmt.query(params![role_id])?;
        if let Some(row) = rows.next()? {
            Ok(Some(SpaceRole {
                id: row.get(0)?,
                space_id: row.get(1)?,
                name: row.get(2)?,
                color: row.get(3)?,
                position: row.get(4)?,
                is_admin: row.get(5)?,
                can_moderate: row.get(6)?,
                can_post: row.get(7)?,
            }))
        } else {
            Ok(None)
        }
    }

    /// Assigns a role to a member within a Space
    pub fn assign_member_role(
        &self,
        space_id: &str,
        pubkey: &[u8; 32],
        handle: &str,
        role_id: &str,
    ) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "INSERT OR REPLACE INTO space_member_roles (space_id, member_pubkey, member_handle, role_id)
             VALUES (?1, ?2, ?3, ?4)",
            params![space_id, pubkey.as_slice(), handle, role_id],
        )?;
        Ok(())
    }

    /// Removes a role assignment from a member
    pub fn remove_member_role(
        &self,
        space_id: &str,
        pubkey: &[u8; 32],
        role_id: &str,
    ) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "DELETE FROM space_member_roles WHERE space_id = ?1 AND member_pubkey = ?2 AND role_id = ?3",
            params![space_id, pubkey.as_slice(), role_id],
        )?;
        Ok(())
    }

    /// Retrieves all roles assigned to a member within a Space
    pub fn get_member_roles(
        &self,
        space_id: &str,
        pubkey: &[u8; 32],
    ) -> Result<Vec<SpaceRole>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT r.id, r.space_id, r.name, r.color, r.position, r.is_admin, r.can_moderate, r.can_post
             FROM space_roles r
             INNER JOIN space_member_roles mr ON mr.role_id = r.id AND mr.space_id = r.space_id
             WHERE mr.space_id = ?1 AND mr.member_pubkey = ?2
             ORDER BY r.position ASC",
        )?;
        let rows = stmt.query_map(params![space_id, pubkey.as_slice()], |row| {
            Ok(SpaceRole {
                id: row.get(0)?,
                space_id: row.get(1)?,
                name: row.get(2)?,
                color: row.get(3)?,
                position: row.get(4)?,
                is_admin: row.get(5)?,
                can_moderate: row.get(6)?,
                can_post: row.get(7)?,
            })
        })?;
        Ok(rows.flatten().collect())
    }

    /// Retrieves all member role assignments for a Space
    pub fn get_all_space_members(&self, space_id: &str) -> Result<Vec<SpaceMemberRole>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT space_id, member_pubkey, member_handle, role_id FROM space_member_roles WHERE space_id = ?1",
        )?;
        let rows = stmt.query_map(params![space_id], |row| {
            let space_id: String = row.get(0)?;
            let pubkey_bytes: Vec<u8> = row.get(1)?;
            let member_handle: String = row.get(2)?;
            let role_id: String = row.get(3)?;
            let mut member_pubkey = [0u8; 32];
            if pubkey_bytes.len() == 32 {
                member_pubkey.copy_from_slice(&pubkey_bytes);
            }
            Ok(SpaceMemberRole {
                space_id,
                member_pubkey,
                member_handle,
                role_id,
            })
        })?;
        Ok(rows.flatten().collect())
    }

    /// Verifies if a user is an owner, admin or moderator in a space
    pub fn is_user_space_admin_or_mod(&self, space_id: &str, pubkey: &[u8; 32]) -> bool {
        if let Ok(Some(space)) = self.get_space(space_id) {
            if &space.owner_pubkey == pubkey {
                return true;
            }
        }
        let roles = self.get_member_roles(space_id, pubkey).unwrap_or_default();
        roles.iter().any(|r| r.is_admin || r.can_moderate)
    }

    /// Verifies if a user has root admin rights in a space
    pub fn is_user_space_admin(&self, space_id: &str, pubkey: &[u8; 32]) -> bool {
        if let Ok(Some(space)) = self.get_space(space_id) {
            if &space.owner_pubkey == pubkey {
                return true;
            }
        }
        let roles = self.get_member_roles(space_id, pubkey).unwrap_or_default();
        roles.iter().any(|r| r.is_admin)
    }

    /// Records an authoritative space moderation action
    pub fn store_space_moderation(&self, act: &SpaceModerationAction) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "INSERT OR REPLACE INTO space_moderation (id, space_id, admin_pubkey, action_type, target_value, reason, timestamp)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                act.id,
                act.space_id,
                act.admin_pubkey.as_slice(),
                act.action_type,
                act.target_value,
                act.reason,
                act.timestamp,
            ],
        )?;
        Ok(())
    }

    /// Retrieves audit log of moderation actions for a space
    pub fn get_space_moderation_actions(&self, space_id: &str) -> Result<Vec<SpaceModerationAction>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, space_id, admin_pubkey, action_type, target_value, reason, timestamp
             FROM space_moderation WHERE space_id = ?1 ORDER BY timestamp DESC",
        )?;
        let rows = stmt.query_map(params![space_id], |row| {
            let id: String = row.get(0)?;
            let space_id: String = row.get(1)?;
            let pubkey_bytes: Vec<u8> = row.get(2)?;
            let action_type: String = row.get(3)?;
            let target_value: String = row.get(4)?;
            let reason: String = row.get(5)?;
            let timestamp: u64 = row.get(6)?;
            let mut admin_pubkey = [0u8; 32];
            if pubkey_bytes.len() == 32 {
                admin_pubkey.copy_from_slice(&pubkey_bytes);
            }
            Ok(SpaceModerationAction {
                id,
                space_id,
                admin_pubkey,
                action_type,
                target_value,
                reason,
                timestamp,
            })
        })?;
        Ok(rows.flatten().collect())
    }

    /// Checks if a user is banned from a Space
    pub fn is_user_banned_in_space(&self, space_id: &str, pubkey: &[u8; 32], handle: &str) -> Result<bool, rusqlite::Error> {
        let pubkey_hex = pirate_block::to_hex(pubkey);
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM space_moderation WHERE space_id = ?1 AND action_type = 'ban' AND (target_value = ?2 OR target_value = ?3)",
            params![space_id, pubkey_hex, handle],
            |row| row.get(0),
        ).unwrap_or(0);
        Ok(count > 0)
    }

    /// Checks if a user is muted in a Space
    pub fn is_user_muted_in_space(&self, space_id: &str, pubkey: &[u8; 32], handle: &str) -> Result<bool, rusqlite::Error> {
        let pubkey_hex = pirate_block::to_hex(pubkey);
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM space_moderation WHERE space_id = ?1 AND action_type = 'mute' AND (target_value = ?2 OR target_value = ?3)",
            params![space_id, pubkey_hex, handle],
            |row| row.get(0),
        ).unwrap_or(0);
        Ok(count > 0)
    }

    /// Unbans or unmutes a user in a Space (preserving other moderation audit entries)
    pub fn unban_user_in_space(&self, space_id: &str, target_value: &str) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "DELETE FROM space_moderation WHERE space_id = ?1 AND target_value = ?2 AND action_type IN ('ban', 'mute')",
            params![space_id, target_value],
        )?;
        Ok(())
    }

    /// Authoritatively deletes a message from a channel vault, pins, reactions, and FTS index
    pub fn delete_channel_message(&self, message_id: &[u8; 32]) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "DELETE FROM channel_messages WHERE id = ?1",
            params![message_id.as_slice()],
        )?;
        self.conn.execute(
            "DELETE FROM space_pinned_messages WHERE message_id = ?1",
            params![message_id.as_slice()],
        )?;
        let id_hex = pirate_block::to_hex(message_id);
        let _ = self.conn.execute("DELETE FROM message_reactions WHERE message_id = ?1", params![id_hex]);
        let _ = self.conn.execute("DELETE FROM blocks_fts WHERE cid_hex = ?1", params![id_hex]);
        Ok(())
    }

    /// Pins a message to a channel
    pub fn pin_channel_message(&self, pin: &SpacePinnedMessage) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "INSERT OR REPLACE INTO space_pinned_messages (space_id, channel_id, message_id, pinned_by, pinned_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![pin.space_id, pin.channel_id, pin.message_id.as_slice(), pin.pinned_by.as_slice(), pin.pinned_at],
        )?;
        Ok(())
    }

    /// Unpins a message from a channel
    pub fn unpin_channel_message(&self, channel_id: &str, message_id: &[u8; 32]) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "DELETE FROM space_pinned_messages WHERE channel_id = ?1 AND message_id = ?2",
            params![channel_id, message_id.as_slice()],
        )?;
        Ok(())
    }

    /// Checks if a message is pinned in a channel
    pub fn is_message_pinned(&self, channel_id: &str, message_id: &[u8; 32]) -> bool {
        self.conn
            .query_row(
                "SELECT COUNT(*) FROM space_pinned_messages WHERE channel_id = ?1 AND message_id = ?2",
                params![channel_id, message_id.as_slice()],
                |row| row.get::<_, i64>(0),
            )
            .map(|c| c > 0)
            .unwrap_or(false)
    }

    /// Retrieves all pinned message IDs for a channel
    pub fn get_channel_pinned_ids(&self, channel_id: &str) -> Result<Vec<[u8; 32]>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT message_id FROM space_pinned_messages WHERE channel_id = ?1 ORDER BY pinned_at DESC",
        )?;
        let rows = stmt.query_map(params![channel_id], |row| {
            let b: Vec<u8> = row.get(0)?;
            let mut id = [0u8; 32];
            if b.len() == 32 {
                id.copy_from_slice(&b);
            }
            Ok(id)
        })?;
        Ok(rows.flatten().collect())
    }

    /// Stores or updates an external bot webhook
    pub fn store_space_webhook(&self, wh: &SpaceWebhook) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "INSERT OR REPLACE INTO space_webhooks (id, space_id, channel_id, name, token, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                wh.id,
                wh.space_id,
                wh.channel_id,
                wh.name,
                wh.token,
                wh.created_at,
            ],
        )?;
        Ok(())
    }

    /// Retrieves all configured webhooks for a space
    pub fn get_space_webhooks(&self, space_id: &str) -> Result<Vec<SpaceWebhook>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, space_id, channel_id, name, token, created_at FROM space_webhooks WHERE space_id = ?1 ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map(params![space_id], |row| {
            Ok(SpaceWebhook {
                id: row.get(0)?,
                space_id: row.get(1)?,
                channel_id: row.get(2)?,
                name: row.get(3)?,
                token: row.get(4)?,
                created_at: row.get(5)?,
            })
        })?;
        Ok(rows.flatten().collect())
    }

    /// Resolves a webhook by security token
    pub fn get_webhook_by_token(&self, token: &str) -> Result<Option<SpaceWebhook>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, space_id, channel_id, name, token, created_at FROM space_webhooks WHERE token = ?1",
        )?;
        let mut rows = stmt.query(params![token])?;
        if let Some(row) = rows.next()? {
            Ok(Some(SpaceWebhook {
                id: row.get(0)?,
                space_id: row.get(1)?,
                channel_id: row.get(2)?,
                name: row.get(3)?,
                token: row.get(4)?,
                created_at: row.get(5)?,
            }))
        } else {
            Ok(None)
        }
    }

    /// Deletes a webhook
    pub fn delete_space_webhook(&self, id: &str) -> Result<(), rusqlite::Error> {
        self.conn.execute("DELETE FROM space_webhooks WHERE id = ?1", params![id])?;
        Ok(())
    }

    /// Ban or mute an author pubkey or handle from a specific channel
    pub fn add_moderation_action(
        &self,
        channel: &str,
        admin_pubkey: &[u8; 32],
        action_type: &str,
        target_value: &str,
    ) -> Result<(), rusqlite::Error> {
        let mut data = Vec::new();
        data.extend_from_slice(channel.as_bytes());
        data.extend_from_slice(admin_pubkey);
        data.extend_from_slice(action_type.as_bytes());
        data.extend_from_slice(target_value.as_bytes());
        let id = Block::new(data).map(|b| b.cid).unwrap_or([0u8; 32]);
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        self.conn.execute(
            "INSERT OR REPLACE INTO moderation_actions (id, channel, admin_pubkey, action_type, target_value, timestamp)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![id.as_slice(), channel, admin_pubkey.as_slice(), action_type, target_value, timestamp],
        )?;
        Ok(())
    }

    /// Retrieve banned pubkeys for a channel
    pub fn get_banned_pubkeys(&self, channel: &str) -> Result<Vec<[u8; 32]>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT target_value FROM moderation_actions WHERE channel = ?1 AND action_type = 'ban_pubkey'",
        )?;
        let rows = stmt.query_map(params![channel], |row| row.get::<_, String>(0))?;
        let mut list = Vec::new();
        for hex_str in rows.flatten() {
            if let Some(bytes) = pirate_block::parse_hex_32(&hex_str) {
                list.push(bytes);
            }
        }
        Ok(list)
    }

    /// Store a verified ChannelMessage in the SQLite vault
    pub fn store_channel_message(&self, msg: &ChannelMessage) -> Result<(), rusqlite::Error> {
        let (att_cid, att_name, att_size, att_mime) = match &msg.attachment {
            Some(a) => (
                Some(a.cid.as_slice()),
                Some(a.name.clone()),
                Some(a.size as i64),
                Some(a.mime_type.clone()),
            ),
            None => (None, None, None, None),
        };

        self.conn.execute(
            "INSERT OR REPLACE INTO channel_messages (
                id, channel, author_handle, author_pubkey, sequence, timestamp, content,
                attachment_cid, attachment_name, attachment_size, attachment_mime, is_anonymous, signature
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                msg.id.as_slice(),
                msg.channel,
                msg.author_handle,
                msg.author_pubkey.as_slice(),
                msg.sequence,
                msg.timestamp,
                msg.content,
                att_cid,
                att_name,
                att_size,
                att_mime,
                msg.is_anonymous,
                msg.signature.as_slice(),
            ],
        )?;

        let id_hex = pirate_block::to_hex(&msg.id);
        let att_info = match &msg.attachment {
            Some(a) => format!(" [Attached: {}]", a.name),
            None => String::new(),
        };
        let _ = self.conn.execute("DELETE FROM blocks_fts WHERE cid_hex = ?1", params![id_hex]);
        let _ = self.conn.execute(
            "INSERT INTO blocks_fts (cid_hex, content) VALUES (?1, ?2)",
            params![id_hex, format!("Channel #{}: {}{}", msg.channel, msg.content, att_info)],
        );

        Ok(())
    }

    /// Retrieve the most recent messages for a specific channel ordered chronologically
    pub fn get_channel_messages(
        &self,
        channel: &str,
        limit: usize,
    ) -> Result<Vec<ChannelMessage>, rusqlite::Error> {
        let banned = self.get_banned_pubkeys(channel).unwrap_or_default();

        let mut stmt = self.conn.prepare(
            "SELECT id, channel, author_handle, author_pubkey, sequence, timestamp, content,
                    attachment_cid, attachment_name, attachment_size, attachment_mime, is_anonymous, signature
             FROM (
                 SELECT id, channel, author_handle, author_pubkey, sequence, timestamp, content,
                        attachment_cid, attachment_name, attachment_size, attachment_mime, is_anonymous, signature
                 FROM channel_messages
                 WHERE channel = ?1
                 ORDER BY timestamp DESC, sequence DESC
                 LIMIT ?2
             )
             ORDER BY timestamp ASC, sequence ASC",
        )?;

        let rows = stmt.query_map(params![channel, limit as i64], |row| {
            let id_bytes: Vec<u8> = row.get(0)?;
            let ch: String = row.get(1)?;
            let author_handle: String = row.get(2)?;
            let pubkey_bytes: Vec<u8> = row.get(3)?;
            let sequence: u64 = row.get(4)?;
            let timestamp: u64 = row.get(5)?;
            let content: String = row.get(6)?;
            let att_cid: Option<Vec<u8>> = row.get(7)?;
            let att_name: Option<String> = row.get(8)?;
            let att_size: Option<i64> = row.get(9)?;
            let att_mime: Option<String> = row.get(10)?;
            let is_anon: bool = row.get(11)?;
            let sig_bytes: Vec<u8> = row.get(12)?;
            Ok((
                id_bytes,
                ch,
                author_handle,
                pubkey_bytes,
                sequence,
                timestamp,
                content,
                att_cid,
                att_name,
                att_size,
                att_mime,
                is_anon,
                sig_bytes,
            ))
        })?;

        let mut results = Vec::new();
        for r in rows.flatten() {
            if r.0.len() == 32 && r.3.len() == 32 && r.12.len() == 64 {
                let mut id = [0u8; 32];
                id.copy_from_slice(&r.0);
                let mut author_pubkey = [0u8; 32];
                author_pubkey.copy_from_slice(&r.3);

                if banned.contains(&author_pubkey) {
                    continue;
                }

                let mut signature = [0u8; 64];
                signature.copy_from_slice(&r.12);

                let attachment = match (r.7, r.8, r.9, r.10) {
                    (Some(cid_bytes), Some(name), Some(size), Some(mime)) if cid_bytes.len() == 32 => {
                        let mut cid = [0u8; 32];
                        cid.copy_from_slice(&cid_bytes);
                        Some(MessageAttachment {
                            cid,
                            name,
                            size: size.max(0) as u64,
                            mime_type: mime,
                        })
                    }
                    _ => None,
                };

                results.push(ChannelMessage {
                    id,
                    channel: r.1,
                    author_handle: r.2,
                    author_pubkey,
                    sequence: r.4,
                    timestamp: r.5,
                    content: r.6,
                    attachment,
                    is_anonymous: r.11,
                    signature,
                });
            }
        }
        Ok(results)
    }

    /// Retrieve all distinct channels
    pub fn get_all_channels(&self) -> Result<Vec<String>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT DISTINCT channel FROM channel_messages ORDER BY channel ASC",
        )?;
        let rows = stmt.query_map([], |row| row.get(0))?;
        Ok(rows.flatten().collect())
    }

    /// Prunes expired chat messages and direct messages according to retention policies.
    /// Pinned messages are sacred and permanently protected from retention deletion.
    /// If a space has retention_days == 0, its messages are kept forever (infinite retention).
    pub fn prune_expired_messages(
        &self,
        default_channel_days: i64,
        default_dm_days: i64,
    ) -> Result<usize, rusqlite::Error> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut total_deleted = 0usize;

        // 1. Prune channel messages by space policy
        let spaces = self.get_all_spaces().unwrap_or_default();
        let mut space_channel_ids = std::collections::HashSet::new();

        for space in &spaces {
            let channels = self.get_space_channels(&space.id).unwrap_or_default();
            for ch in channels {
                space_channel_ids.insert(ch.id.clone());
                if space.retention_days > 0 {
                    let cutoff = now.saturating_sub((space.retention_days as u64).saturating_mul(86400));
                    let deleted = self.conn.execute(
                        "DELETE FROM channel_messages
                         WHERE channel = ?1 AND timestamp < ?2
                           AND id NOT IN (SELECT message_id FROM space_pinned_messages)",
                        params![ch.id, cutoff],
                    )?;
                    total_deleted += deleted;
                }
            }
        }

        // 2. Prune any standalone / unassigned channels using default_channel_days
        if default_channel_days > 0 {
            let cutoff = now.saturating_sub((default_channel_days as u64).saturating_mul(86400));
            let all_channels = self.get_all_channels().unwrap_or_default();
            for ch in all_channels {
                if !space_channel_ids.contains(&ch) {
                    let deleted = self.conn.execute(
                        "DELETE FROM channel_messages
                         WHERE channel = ?1 AND timestamp < ?2
                           AND id NOT IN (SELECT message_id FROM space_pinned_messages)",
                        params![ch, cutoff],
                    )?;
                    total_deleted += deleted;
                }
            }
        }

        // 3. Prune direct messages older than default_dm_days
        if default_dm_days > 0 {
            let dm_cutoff = now.saturating_sub((default_dm_days as u64).saturating_mul(86400));
            let deleted = self.conn.execute(
                "DELETE FROM direct_messages WHERE timestamp < ?1",
                params![dm_cutoff],
            )?;
            total_deleted += deleted;
        }

        // 4. Clean up orphaned reactions referencing pruned messages
        let _ = self.conn.execute(
            "DELETE FROM message_reactions
             WHERE message_id NOT IN (
                 SELECT lower(hex(id)) FROM channel_messages
                 UNION
                 SELECT upper(hex(id)) FROM channel_messages
                 UNION
                 SELECT id FROM direct_messages
             )",
            [],
        );

        // 5. Clean up FTS index for any deleted channel messages
        let _ = self.conn.execute(
            "DELETE FROM blocks_fts
             WHERE cid_hex NOT IN (
                 SELECT lower(hex(id)) FROM channel_messages
                 UNION
                 SELECT upper(hex(id)) FROM channel_messages
                 UNION
                 SELECT lower(hex(cid)) FROM blocks
                 UNION
                 SELECT upper(hex(cid)) FROM blocks
             )",
            [],
        );

        // 6. Clean up expired offline messages in mailbox
        let pruned_mailbox = self.prune_offline_mailbox().unwrap_or(0);
        total_deleted += pruned_mailbox;

        Ok(total_deleted)
    }

    /// Retrieve the most recent messages across all channels
    pub fn get_recent_messages(
        &self,
        limit: usize,
    ) -> Result<Vec<ChannelMessage>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, channel, author_handle, author_pubkey, sequence, timestamp, content,
                    attachment_cid, attachment_name, attachment_size, attachment_mime, is_anonymous, signature
             FROM channel_messages
             ORDER BY timestamp DESC, sequence DESC
             LIMIT ?1",
        )?;

        let rows = stmt.query_map(params![limit as i64], |row| {
            let id_bytes: Vec<u8> = row.get(0)?;
            let ch: String = row.get(1)?;
            let author_handle: String = row.get(2)?;
            let pubkey_bytes: Vec<u8> = row.get(3)?;
            let sequence: u64 = row.get(4)?;
            let timestamp: u64 = row.get(5)?;
            let content: String = row.get(6)?;
            let att_cid: Option<Vec<u8>> = row.get(7)?;
            let att_name: Option<String> = row.get(8)?;
            let att_size: Option<i64> = row.get(9)?;
            let att_mime: Option<String> = row.get(10)?;
            let is_anon: bool = row.get(11)?;
            let sig_bytes: Vec<u8> = row.get(12)?;
            Ok((
                id_bytes,
                ch,
                author_handle,
                pubkey_bytes,
                sequence,
                timestamp,
                content,
                att_cid,
                att_name,
                att_size,
                att_mime,
                is_anon,
                sig_bytes,
            ))
        })?;

        let mut results = Vec::new();
        for r in rows.flatten() {
            if r.0.len() == 32 && r.3.len() == 32 && r.12.len() == 64 {
                let mut id = [0u8; 32];
                id.copy_from_slice(&r.0);
                let mut author_pubkey = [0u8; 32];
                author_pubkey.copy_from_slice(&r.3);
                let mut signature = [0u8; 64];
                signature.copy_from_slice(&r.12);

                let attachment = match (r.7, r.8, r.9, r.10) {
                    (Some(cid_bytes), Some(name), Some(size), Some(mime)) if cid_bytes.len() == 32 => {
                        let mut cid = [0u8; 32];
                        cid.copy_from_slice(&cid_bytes);
                        Some(MessageAttachment {
                            cid,
                            name,
                            size: size.max(0) as u64,
                            mime_type: mime,
                        })
                    }
                    _ => None,
                };

                results.push(ChannelMessage {
                    id,
                    channel: r.1,
                    author_handle: r.2,
                    author_pubkey,
                    sequence: r.4,
                    timestamp: r.5,
                    content: r.6,
                    attachment,
                    is_anonymous: r.11,
                    signature,
                });
            }
        }
        Ok(results)
    }

    /// Dynamically sets the pinned status of a stored content block by CID.
    pub fn set_block_pin_status(&self, cid: &[u8; 32], pinned: bool) -> Result<(), StorageError> {
        let updated = self.conn.execute(
            "UPDATE blocks SET pinned = ?1 WHERE cid = ?2",
            params![pinned, cid.as_slice()],
        )?;
        if updated == 0 {
            Err(StorageError::BlockNotFound)
        } else {
            Ok(())
        }
    }

    /// Gets the total current byte size of stored blocks in the database.
    pub fn current_size(&self) -> Result<u64, StorageError> {
        let mut stmt = self
            .conn
            .prepare("SELECT COALESCE(SUM(size_bytes), 0) FROM blocks")?;
        let size: u64 = stmt.query_row([], |row| row.get(0))?;
        Ok(size)
    }

    pub fn max_capacity_bytes(&self) -> u64 {
        self.config.max_capacity_bytes
    }

    pub fn set_max_capacity_bytes(&mut self, bytes: u64) {
        self.config.max_capacity_bytes = bytes.max(1024 * 1024);
    }

    /// Lists stored block metadata ordered by largest size first for the Vault Storage UI.
    pub fn list_blocks_metadata(&self, limit: usize) -> Result<Vec<BlockMetadata>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT cid, size_bytes, pinned, last_accessed FROM blocks ORDER BY size_bytes DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok(BlockMetadata {
                cid: row.get(0)?,
                size_bytes: row.get(1)?,
                pinned: row.get(2)?,
                last_accessed: row.get(3)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows.flatten() {
            out.push(r);
        }
        Ok(out)
    }

    /// Deletes all unpinned cached blocks (and their FTS entries) to reclaim local disk space
    /// while preserving user-pinned content.
    pub fn prune_unpinned_blocks(&mut self) -> Result<(usize, u64), StorageError> {
        let tx = self.conn.transaction()?;
        let freed: u64 = tx.query_row(
            "SELECT COALESCE(SUM(size_bytes), 0) FROM blocks WHERE pinned = 0",
            [],
            |row| row.get(0),
        )?;
        let _ = tx.execute(
            "DELETE FROM blocks_fts WHERE cid_hex IN (SELECT lower(hex(cid)) FROM blocks WHERE pinned = 0)",
            [],
        );
        let deleted = tx.execute("DELETE FROM blocks WHERE pinned = 0", [])?;
        tx.commit()?;
        Ok((deleted, freed))
    }

    /// Evicts unpinned blocks in LRU (Least Recently Used) order until
    /// the required space is freed.
    fn enforce_lru_eviction(&mut self, required_bytes: u64) -> Result<(), StorageError> {
        if required_bytes > self.config.max_capacity_bytes {
            return Err(StorageError::CapacityExceeded);
        }

        let current = self.current_size()?;
        if current.saturating_add(required_bytes) <= self.config.max_capacity_bytes {
            return Ok(());
        }

        let target_size = self
            .config
            .max_capacity_bytes
            .saturating_sub(required_bytes);

        while self.current_size()? > target_size {
            // Find oldest unpinned block in an isolated scope so stmt drops before delete_block call
            let cid_res: SqlResult<Vec<u8>> = {
                let mut stmt = self.conn.prepare(
                    "SELECT cid FROM blocks WHERE pinned = 0 ORDER BY last_accessed ASC LIMIT 1",
                )?;
                stmt.query_row([], |row| row.get(0))
            };

            match cid_res {
                Ok(cid_bytes) => {
                    let mut cid = [0u8; 32];
                    if cid_bytes.len() == 32 {
                        cid.copy_from_slice(&cid_bytes);
                        self.delete_block(&cid)?;
                    } else {
                        return Err(StorageError::CapacityExceeded);
                    }
                }
                Err(rusqlite::Error::QueryReturnedNoRows) => {
                    return Err(StorageError::CapacityExceeded);
                }
                Err(e) => return Err(StorageError::DatabaseError(e)),
            }
        }

        Ok(())
    }

// =====================================================================
    // [FRIENDS & RELATIONSHIPS]
    // =====================================================================

    pub fn store_friend(&self, pubkey: &str, handle: &str, status: &str) -> Result<(), rusqlite::Error> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.conn.execute(
            "INSERT OR REPLACE INTO friends (pubkey, handle, status, added_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![pubkey, handle, status, now],
        )?;
        Ok(())
    }

    pub fn remove_friend(&self, pubkey: &str) -> Result<(), rusqlite::Error> {
        self.conn.execute("DELETE FROM friends WHERE pubkey = ?1", params![pubkey])?;
        Ok(())
    }

    pub fn get_all_friends(&self) -> Result<Vec<FriendEntry>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT pubkey, handle, status, added_at FROM friends ORDER BY added_at DESC, handle ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(FriendEntry {
                pubkey: row.get(0)?,
                handle: row.get(1)?,
                status: row.get(2)?,
                added_at: row.get(3)?,
            })
        })?;
        Ok(rows.flatten().collect())
    }

    pub fn get_friend(&self, pubkey: &str) -> Result<Option<FriendEntry>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT pubkey, handle, status, added_at FROM friends WHERE pubkey = ?1",
        )?;
        let mut rows = stmt.query(params![pubkey])?;
        if let Some(row) = rows.next()? {
            Ok(Some(FriendEntry {
                pubkey: row.get(0)?,
                handle: row.get(1)?,
                status: row.get(2)?,
                added_at: row.get(3)?,
            }))
        } else {
            Ok(None)
        }
    }

    // =====================================================================
    // [DIRECT MESSAGES]
    // =====================================================================

    pub fn store_direct_message(&self, dm: &DirectMessage) -> Result<(), rusqlite::Error> {
        let att_json = dm
            .attachment
            .as_ref()
            .and_then(|a| serde_json::to_string(a).ok())
            .unwrap_or_default();

        self.conn.execute(
            "INSERT OR REPLACE INTO direct_messages (id, from_pubkey, to_pubkey, from_handle, to_handle, content, attachment, timestamp, is_read)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                dm.id,
                dm.from_pubkey,
                dm.to_pubkey,
                dm.from_handle,
                dm.to_handle,
                dm.content,
                att_json,
                dm.timestamp,
                if dm.is_read { 1 } else { 0 },
            ],
        )?;
        Ok(())
    }

    pub fn get_direct_messages_between(
        &self,
        pubkey_a: &str,
        pubkey_b: &str,
        limit: usize,
    ) -> Result<Vec<DirectMessage>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, from_pubkey, to_pubkey, from_handle, to_handle, content, attachment, timestamp, is_read
             FROM (
                 SELECT id, from_pubkey, to_pubkey, from_handle, to_handle, content, attachment, timestamp, is_read
                 FROM direct_messages
                 WHERE (from_pubkey = ?1 AND to_pubkey = ?2) OR (from_pubkey = ?2 AND to_pubkey = ?1)
                 ORDER BY timestamp DESC
                 LIMIT ?3
             )
             ORDER BY timestamp ASC",
        )?;
        let rows = stmt.query_map(params![pubkey_a, pubkey_b, limit as i64], |row| {
            let att_str: String = row.get(6).unwrap_or_default();
            let attachment: Option<MessageAttachment> = if !att_str.is_empty() {
                serde_json::from_str(&att_str).ok()
            } else {
                None
            };
            let is_read_int: i64 = row.get(8)?;
            Ok(DirectMessage {
                id: row.get(0)?,
                from_pubkey: row.get(1)?,
                to_pubkey: row.get(2)?,
                from_handle: row.get(3)?,
                to_handle: row.get(4)?,
                content: row.get(5)?,
                attachment,
                timestamp: row.get(7)?,
                is_read: is_read_int != 0,
            })
        })?;
        Ok(rows.flatten().collect())
    }

    pub fn mark_direct_messages_as_read(&self, my_pubkey: &str, peer_pubkey: &str) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "UPDATE direct_messages SET is_read = 1 WHERE to_pubkey = ?1 AND from_pubkey = ?2 AND is_read = 0",
            params![my_pubkey, peer_pubkey],
        )?;
        Ok(())
    }

    pub fn mark_direct_message_read_by_id(&self, my_pubkey: &str, dm_id: &str) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "UPDATE direct_messages SET is_read = 1 WHERE to_pubkey = ?1 AND id = ?2",
            params![my_pubkey, dm_id],
        )?;
        Ok(())
    }

    pub fn mark_all_direct_messages_read(&self, my_pubkey: &str) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "UPDATE direct_messages SET is_read = 1 WHERE to_pubkey = ?1 AND is_read = 0",
            params![my_pubkey],
        )?;
        Ok(())
    }

    pub fn get_all_direct_messages_for_user(
        &self,
        my_pubkey: &str,
        limit: usize,
    ) -> Result<Vec<DirectMessage>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, from_pubkey, to_pubkey, from_handle, to_handle, content, attachment, timestamp, is_read
             FROM direct_messages
             WHERE to_pubkey = ?1 OR from_pubkey = ?1
             ORDER BY timestamp DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![my_pubkey, limit as i64], |row| {
            let att_str: Option<String> = row.get(6)?;
            let attachment = att_str.and_then(|s| serde_json::from_str(&s).ok());
            let is_read_int: i64 = row.get(8)?;
            Ok(DirectMessage {
                id: row.get(0)?,
                from_pubkey: row.get(1)?,
                to_pubkey: row.get(2)?,
                from_handle: row.get(3)?,
                to_handle: row.get(4)?,
                content: row.get(5)?,
                attachment,
                timestamp: row.get(7)?,
                is_read: is_read_int != 0,
            })
        })?;
        Ok(rows.flatten().collect())
    }

    pub fn get_recent_dm_peers(&self, my_pubkey: &str) -> Result<Vec<DmPeerSummary>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, from_pubkey, to_pubkey, from_handle, to_handle, content, timestamp, is_read
             FROM direct_messages
             WHERE from_pubkey = ?1 OR to_pubkey = ?1
             ORDER BY timestamp DESC",
        )?;

        let mut map: std::collections::HashMap<String, DmPeerSummary> = std::collections::HashMap::new();

        let rows = stmt.query_map(params![my_pubkey], |row| {
            let from_p: String = row.get(1)?;
            let to_p: String = row.get(2)?;
            let from_h: String = row.get(3)?;
            let to_h: String = row.get(4)?;
            let content: String = row.get(5)?;
            let ts: u64 = row.get(6)?;
            let is_read_int: i64 = row.get(7)?;
            Ok((from_p, to_p, from_h, to_h, content, ts, is_read_int != 0))
        })?;

        for r in rows.flatten() {
            let (from_p, to_p, from_h, to_h, content, ts, is_read) = r;
            let (peer_pk, peer_h, is_incoming) = if from_p == my_pubkey {
                (to_p, to_h, false)
            } else {
                (from_p, from_h, true)
            };

            let entry = map.entry(peer_pk.clone()).or_insert_with(|| DmPeerSummary {
                peer_pubkey: peer_pk,
                peer_handle: peer_h,
                last_message: content,
                last_timestamp: ts,
                unread_count: 0,
            });

            if is_incoming && !is_read {
                entry.unread_count += 1;
            }
        }

        let mut list: Vec<DmPeerSummary> = map.into_values().collect();
        list.sort_by_key(|a| std::cmp::Reverse(a.last_timestamp));
        Ok(list)
    }

    /// Stores an offline message envelope in this node's store-and-forward mailbox cache.
    /// If mailbox capacity is reached, evicts oldest messages (FIFO).
    pub fn store_offline_message(
        &self,
        env: &DirectMessageEnvelope,
        max_capacity: usize,
    ) -> Result<bool, rusqlite::Error> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if env.is_expired(now) {
            return Ok(false);
        }

        // Quota check: evict oldest if limit reached
        let count: usize = self.conn.query_row(
            "SELECT COUNT(*) FROM offline_mailbox",
            [],
            |r| r.get(0),
        ).unwrap_or(0);

        if count >= max_capacity && max_capacity > 0 {
            let evict_count = count.saturating_sub(max_capacity) + 1;
            let _ = self.conn.execute(
                "DELETE FROM offline_mailbox WHERE id IN (
                    SELECT id FROM offline_mailbox ORDER BY timestamp ASC LIMIT ?1
                )",
                params![evict_count as i64],
            );
        }

        let att_json = env
            .attachment
            .as_ref()
            .and_then(|a| serde_json::to_string(a).ok());

        self.conn.execute(
            "INSERT OR REPLACE INTO offline_mailbox (id, from_pubkey, to_pubkey, from_handle, to_handle, content, attachment_json, timestamp, expires_at, signature)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                env.id,
                env.from_pubkey,
                env.to_pubkey,
                env.from_handle,
                env.to_handle,
                env.content,
                att_json,
                env.timestamp,
                env.expires_at,
                env.signature.as_slice(),
            ],
        )?;

        Ok(true)
    }

    /// Retrieves all unexpired offline envelopes waiting for a recipient pubkey.
    pub fn get_offline_messages_for(
        &self,
        recipient_pubkey: &str,
    ) -> Result<Vec<DirectMessageEnvelope>, rusqlite::Error> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut stmt = self.conn.prepare(
            "SELECT id, from_pubkey, to_pubkey, from_handle, to_handle, content, attachment_json, timestamp, expires_at, signature
             FROM offline_mailbox
             WHERE to_pubkey = ?1 AND expires_at > ?2
             ORDER BY timestamp ASC",
        )?;
        let rows = stmt.query_map(params![recipient_pubkey, now], |row| {
            let att_str: Option<String> = row.get(6)?;
            let attachment: Option<MessageAttachment> = att_str.and_then(|s| serde_json::from_str(&s).ok());
            let sig_blob: Vec<u8> = row.get(9)?;
            Ok(DirectMessageEnvelope {
                id: row.get(0)?,
                from_pubkey: row.get(1)?,
                to_pubkey: row.get(2)?,
                from_handle: row.get(3)?,
                to_handle: row.get(4)?,
                content: row.get(5)?,
                attachment,
                timestamp: row.get(7)?,
                expires_at: row.get(8)?,
                signature: sig_blob,
            })
        })?;
        Ok(rows.flatten().collect())
    }

    /// Removes acknowledged offline messages from the mailbox cache.
    pub fn remove_offline_messages(
        &self,
        recipient_pubkey: &str,
        ids: &[String],
    ) -> Result<usize, rusqlite::Error> {
        let mut count = 0;
        for id in ids {
            let res = self.conn.execute(
                "DELETE FROM offline_mailbox WHERE to_pubkey = ?1 AND id = ?2",
                params![recipient_pubkey, id],
            )?;
            count += res;
        }
        Ok(count)
    }

    /// Prunes expired offline messages across all mailboxes.
    pub fn prune_offline_mailbox(&self) -> Result<usize, rusqlite::Error> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.conn.execute(
            "DELETE FROM offline_mailbox WHERE expires_at <= ?1",
            params![now],
        )
    }

    // =====================================================================
    // [MESSAGE REACTIONS]
    // =====================================================================

    pub fn init_reactions_table(&self) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS message_reactions (
                id TEXT PRIMARY KEY,
                message_id TEXT NOT NULL,
                user_handle TEXT NOT NULL,
                user_pubkey BLOB NOT NULL,
                emoji TEXT NOT NULL,
                timestamp INTEGER NOT NULL
            )",
            [],
        )?;
        let _ = self.conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_msg_reaction_unique ON message_reactions(message_id, user_handle, emoji)",
            [],
        );
        let _ = self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_msg_reactions_msg ON message_reactions(message_id)",
            [],
        );
        Ok(())
    }

    pub fn toggle_reaction(
        &self,
        message_id: &str,
        user_handle: &str,
        user_pubkey: &[u8; 32],
        emoji: &str,
    ) -> Result<bool, rusqlite::Error> {
        let mut check = self.conn.prepare(
            "SELECT id FROM message_reactions WHERE message_id = ?1 AND user_handle = ?2 AND emoji = ?3",
        )?;
        let exists = check.exists(params![message_id, user_handle, emoji])?;
        if exists {
            self.conn.execute(
                "DELETE FROM message_reactions WHERE message_id = ?1 AND user_handle = ?2 AND emoji = ?3",
                params![message_id, user_handle, emoji],
            )?;
            Ok(false)
        } else {
            let id = format!("rx_{}_{:x}", emoji, std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos());
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
            self.conn.execute(
                "INSERT INTO message_reactions (id, message_id, user_handle, user_pubkey, emoji, timestamp)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![id, message_id, user_handle, user_pubkey.as_slice(), emoji, now],
            )?;
            Ok(true)
        }
    }

    pub fn get_message_reactions(&self, message_id: &str) -> Result<Vec<ReactionSummary>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT emoji, user_handle FROM message_reactions WHERE message_id = ?1 ORDER BY timestamp ASC",
        )?;
        let rows = stmt.query_map(params![message_id], |row| {
            let emoji: String = row.get(0)?;
            let user: String = row.get(1)?;
            Ok((emoji, user))
        })?;

        let mut summaries: Vec<ReactionSummary> = Vec::new();
        for r in rows.flatten() {
            let (emoji, user) = r;
            if let Some(pos) = summaries.iter().position(|s| s.emoji == emoji) {
                summaries[pos].count += 1;
                summaries[pos].users.push(user);
            } else {
                summaries.push(ReactionSummary {
                    emoji,
                    count: 1,
                    users: vec![user],
                });
            }
        }
        Ok(summaries)
    }

    // =====================================================================
    // [SERVER EMOJIS & GIF LIBRARY]
    // =====================================================================

    pub fn init_emoji_and_gif_tables(&self) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS space_emojis (
                id TEXT PRIMARY KEY,
                space_id TEXT NOT NULL,
                name TEXT NOT NULL,
                cid TEXT NOT NULL,
                animated BOOLEAN NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL
            )",
            [],
        )?;
        let _ = self.conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_space_emoji_name ON space_emojis(space_id, name)",
            [],
        );
        let _ = self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_space_emojis_space ON space_emojis(space_id)",
            [],
        );

        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS space_gifs (
                id TEXT PRIMARY KEY,
                space_id TEXT NOT NULL,
                title TEXT NOT NULL,
                cid TEXT NOT NULL,
                tags TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL
            )",
            [],
        )?;
        let _ = self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_space_gifs_space ON space_gifs(space_id)",
            [],
        );

        let emoji_count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM space_emojis", [], |r| r.get(0))
            .unwrap_or(0);
        if emoji_count == 0 {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
            let seed_emojis = [
                ("emoji_pirate", "commons", "pirate_flag", "🏴‍☠️", false),
                ("emoji_skull", "commons", "skull_cross", "☠️", false),
                ("emoji_radio", "commons", "neon_radio", "📻", false),
                ("emoji_parrot", "commons", "parrot_party", "🦜", true),
                ("emoji_fire", "commons", "swag_fire", "🔥", false),
                ("emoji_gem", "commons", "mesh_crystal", "💎", false),
                ("emoji_sword", "commons", "cutlass", "⚔️", false),
                ("emoji_sovereign", "commons", "crown_sovereign", "👑", false),
            ];
            for (id, sid, name, cid, anim) in seed_emojis {
                let _ = self.conn.execute(
                    "INSERT OR IGNORE INTO space_emojis (id, space_id, name, cid, animated, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![id, sid, name, cid, anim, now],
                );
            }
        }

        Ok(())
    }

    pub fn store_space_emoji(&self, emoji: &SpaceEmoji) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "INSERT OR REPLACE INTO space_emojis (id, space_id, name, cid, animated, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                emoji.id,
                emoji.space_id,
                emoji.name,
                emoji.cid,
                emoji.animated,
                emoji.created_at,
            ],
        )?;
        Ok(())
    }

    pub fn get_space_emojis(&self, space_id: &str) -> Result<Vec<SpaceEmoji>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, space_id, name, cid, animated, created_at FROM space_emojis WHERE space_id = ?1 ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map(params![space_id], |row| {
            Ok(SpaceEmoji {
                id: row.get(0)?,
                space_id: row.get(1)?,
                name: row.get(2)?,
                cid: row.get(3)?,
                animated: row.get(4)?,
                created_at: row.get(5)?,
            })
        })?;
        let mut list = Vec::new();
        for r in rows.flatten() {
            list.push(r);
        }
        Ok(list)
    }

    pub fn get_all_emojis(&self) -> Result<Vec<SpaceEmoji>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, space_id, name, cid, animated, created_at FROM space_emojis ORDER BY space_id ASC, created_at DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(SpaceEmoji {
                id: row.get(0)?,
                space_id: row.get(1)?,
                name: row.get(2)?,
                cid: row.get(3)?,
                animated: row.get(4)?,
                created_at: row.get(5)?,
            })
        })?;
        let mut list = Vec::new();
        for r in rows.flatten() {
            list.push(r);
        }
        Ok(list)
    }

    pub fn delete_space_emoji(&self, id: &str) -> Result<bool, rusqlite::Error> {
        let count = self.conn.execute("DELETE FROM space_emojis WHERE id = ?1", params![id])?;
        Ok(count > 0)
    }

    pub fn store_space_gif(&self, gif: &SpaceGif) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "INSERT OR REPLACE INTO space_gifs (id, space_id, title, cid, tags, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                gif.id,
                gif.space_id,
                gif.title,
                gif.cid,
                gif.tags,
                gif.created_at,
            ],
        )?;
        Ok(())
    }

    pub fn get_space_gifs(&self, space_id: Option<&str>, query: Option<&str>) -> Result<Vec<SpaceGif>, rusqlite::Error> {
        let sql = match (space_id, query) {
            (Some(_), Some(_)) => "SELECT id, space_id, title, cid, tags, created_at FROM space_gifs WHERE space_id = ?1 AND (title LIKE ?2 OR tags LIKE ?2) ORDER BY created_at DESC",
            (Some(_), None) => "SELECT id, space_id, title, cid, tags, created_at FROM space_gifs WHERE space_id = ?1 ORDER BY created_at DESC",
            (None, Some(_)) => "SELECT id, space_id, title, cid, tags, created_at FROM space_gifs WHERE (title LIKE ?1 OR tags LIKE ?1) ORDER BY created_at DESC",
            (None, None) => "SELECT id, space_id, title, cid, tags, created_at FROM space_gifs ORDER BY created_at DESC",
        };
        let mut stmt = self.conn.prepare(sql)?;
        let q_wild = query.map(|q| format!("%{}%", q));
        let mapper = |r: &rusqlite::Row| Ok(SpaceGif {
            id: r.get(0)?,
            space_id: r.get(1)?,
            title: r.get(2)?,
            cid: r.get(3)?,
            tags: r.get(4)?,
            created_at: r.get(5)?,
        });

        let mut list = Vec::new();
        match (space_id, query) {
            (Some(sid), Some(_)) => {
                for r in stmt.query_map(params![sid, q_wild.as_deref().unwrap_or("")], mapper)?.flatten() {
                    list.push(r);
                }
            }
            (Some(sid), None) => {
                for r in stmt.query_map(params![sid], mapper)?.flatten() {
                    list.push(r);
                }
            }
            (None, Some(_)) => {
                for r in stmt.query_map(params![q_wild.as_deref().unwrap_or("")], mapper)?.flatten() {
                    list.push(r);
                }
            }
            (None, None) => {
                for r in stmt.query_map([], mapper)?.flatten() {
                    list.push(r);
                }
            }
        }
        Ok(list)
    }

    pub fn delete_space_gif(&self, id: &str) -> Result<bool, rusqlite::Error> {
        let count = self.conn.execute("DELETE FROM space_gifs WHERE id = ?1", params![id])?;
        Ok(count > 0)
    }

    // ========================================================================= //
    // TORTUGA SOVEREIGN TOWN SQUARE & PUBLIC BROADCAST METHODS                  //
    // ========================================================================= //

    pub fn store_tortuga_post(&self, post: &TortugaPost) -> Result<(), rusqlite::Error> {
        let media_json = serde_json::to_string(&post.media_urls).unwrap_or_else(|_| "[]".to_string());
        let tags_json = serde_json::to_string(&post.tags).unwrap_or_else(|_| "[]".to_string());
        self.conn.execute(
            "INSERT OR REPLACE INTO tortuga_posts (
                id, author_pubkey, author_handle, content, reply_to_id, repost_of_id,
                media_urls, tags, created_at, signature
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                &post.id[..],
                &post.author_pubkey[..],
                &post.author_handle,
                &post.content,
                post.reply_to_id.as_ref().map(|id| &id[..]),
                post.repost_of_id.as_ref().map(|id| &id[..]),
                media_json,
                tags_json,
                post.created_at,
                &post.signature[..],
            ],
        )?;
        Ok(())
    }

    fn row_to_tortuga_post(r: &rusqlite::Row) -> Result<TortugaPost, rusqlite::Error> {
        let id_blob: Vec<u8> = r.get(0)?;
        let author_pk_blob: Vec<u8> = r.get(1)?;
        let author_handle: String = r.get(2)?;
        let content: String = r.get(3)?;
        let reply_to_blob: Option<Vec<u8>> = r.get(4)?;
        let repost_of_blob: Option<Vec<u8>> = r.get(5)?;
        let media_json: String = r.get(6)?;
        let tags_json: String = r.get(7)?;
        let created_at: u64 = r.get(8)?;
        let sig_blob: Vec<u8> = r.get(9)?;

        let mut id = [0u8; 32];
        if id_blob.len() == 32 { id.copy_from_slice(&id_blob); }
        let mut author_pubkey = [0u8; 32];
        if author_pk_blob.len() == 32 { author_pubkey.copy_from_slice(&author_pk_blob); }
        let reply_to_id = reply_to_blob.and_then(|b| if b.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&b);
            Some(arr)
        } else { None });
        let repost_of_id = repost_of_blob.and_then(|b| if b.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&b);
            Some(arr)
        } else { None });
        let media_urls: Vec<String> = serde_json::from_str(&media_json).unwrap_or_default();
        let tags: Vec<String> = serde_json::from_str(&tags_json).unwrap_or_default();
        let mut signature = [0u8; 64];
        if sig_blob.len() == 64 { signature.copy_from_slice(&sig_blob); }

        Ok(TortugaPost {
            id,
            author_pubkey,
            author_handle,
            content,
            reply_to_id,
            repost_of_id,
            media_urls,
            tags,
            created_at,
            signature,
        })
    }

    pub fn get_tortuga_firehose(&self, limit: usize, before_time: Option<u64>) -> Result<Vec<TortugaPost>, rusqlite::Error> {
        let mut posts = Vec::new();
        match before_time {
            Some(ts) => {
                let mut stmt = self.conn.prepare(
                    "SELECT id, author_pubkey, author_handle, content, reply_to_id, repost_of_id, media_urls, tags, created_at, signature
                     FROM tortuga_posts WHERE created_at < ?1 ORDER BY created_at DESC LIMIT ?2"
                )?;
                for p in stmt.query_map(params![ts, limit], Self::row_to_tortuga_post)?.flatten() {
                    posts.push(p);
                }
            }
            None => {
                let mut stmt = self.conn.prepare(
                    "SELECT id, author_pubkey, author_handle, content, reply_to_id, repost_of_id, media_urls, tags, created_at, signature
                     FROM tortuga_posts ORDER BY created_at DESC LIMIT ?1"
                )?;
                for p in stmt.query_map(params![limit], Self::row_to_tortuga_post)?.flatten() {
                    posts.push(p);
                }
            }
        }
        Ok(posts)
    }

    pub fn get_tortuga_following_feed(&self, follower_pubkey: &[u8; 32], limit: usize) -> Result<Vec<TortugaPost>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT p.id, p.author_pubkey, p.author_handle, p.content, p.reply_to_id, p.repost_of_id,
                    p.media_urls, p.tags, p.created_at, p.signature
             FROM tortuga_posts p
             LEFT JOIN tortuga_follows f ON p.author_pubkey = f.target_pubkey AND f.follower_pubkey = ?1
             WHERE f.follower_pubkey IS NOT NULL OR p.author_pubkey = ?1
             ORDER BY p.created_at DESC
             LIMIT ?2"
        )?;
        let posts: Vec<TortugaPost> = stmt
            .query_map(params![&follower_pubkey[..], limit], Self::row_to_tortuga_post)?
            .flatten()
            .collect();
        Ok(posts)
    }

    pub fn get_tortuga_post(&self, id: &[u8; 32]) -> Result<Option<TortugaPost>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, author_pubkey, author_handle, content, reply_to_id, repost_of_id, media_urls, tags, created_at, signature
             FROM tortuga_posts WHERE id = ?1"
        )?;
        let mut rows = stmt.query_map(params![&id[..]], Self::row_to_tortuga_post)?;
        if let Some(r) = rows.next() {
            Ok(Some(r?))
        } else {
            Ok(None)
        }
    }

    pub fn get_tortuga_replies(&self, parent_id: &[u8; 32]) -> Result<Vec<TortugaPost>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, author_pubkey, author_handle, content, reply_to_id, repost_of_id, media_urls, tags, created_at, signature
             FROM tortuga_posts WHERE reply_to_id = ?1 ORDER BY created_at ASC"
        )?;
        let posts: Vec<TortugaPost> = stmt.query_map(params![&parent_id[..]], Self::row_to_tortuga_post)?.flatten().collect();
        Ok(posts)
    }

    pub fn get_tortuga_tag_feed(&self, tag: &str, limit: usize) -> Result<Vec<TortugaPost>, rusqlite::Error> {
        let tag_query = format!("%\"{}\"%", tag.trim_start_matches('#').to_lowercase());
        let mut stmt = self.conn.prepare(
            "SELECT id, author_pubkey, author_handle, content, reply_to_id, repost_of_id, media_urls, tags, created_at, signature
             FROM tortuga_posts WHERE tags LIKE ?1 ORDER BY created_at DESC LIMIT ?2"
        )?;
        let posts: Vec<TortugaPost> = stmt.query_map(params![tag_query, limit], Self::row_to_tortuga_post)?.flatten().collect();
        Ok(posts)
    }

    pub fn get_tortuga_trending_tags(&self, limit: usize) -> Result<Vec<(String, usize)>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT j.value AS tag, COUNT(*) as count
             FROM tortuga_posts p, json_each(p.tags) j
             WHERE j.value != ''
             GROUP BY j.value
             ORDER BY count DESC, tag ASC
             LIMIT ?1"
        )?;
        let mut trends = Vec::new();
        let rows = stmt.query_map(params![limit], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, usize>(1)?))
        })?;
        for r in rows.flatten() {
            trends.push(r);
        }
        Ok(trends)
    }

    pub fn toggle_tortuga_interaction(&self, post_id: &[u8; 32], user_pubkey: &[u8; 32], user_handle: &str, interaction_type: &str) -> Result<bool, rusqlite::Error> {
        let existing: usize = self.conn.query_row(
            "SELECT COUNT(*) FROM tortuga_interactions WHERE post_id = ?1 AND user_pubkey = ?2 AND interaction_type = ?3",
            params![&post_id[..], &user_pubkey[..], interaction_type],
            |r| r.get(0),
        ).unwrap_or(0);

        if existing > 0 {
            self.conn.execute(
                "DELETE FROM tortuga_interactions WHERE post_id = ?1 AND user_pubkey = ?2 AND interaction_type = ?3",
                params![&post_id[..], &user_pubkey[..], interaction_type],
            )?;
            Ok(false)
        } else {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            self.conn.execute(
                "INSERT INTO tortuga_interactions (post_id, user_pubkey, user_handle, interaction_type, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![&post_id[..], &user_pubkey[..], user_handle, interaction_type, now],
            )?;
            Ok(true)
        }
    }

    pub fn get_tortuga_post_stats(&self, post_id: &[u8; 32], viewer_pubkey: Option<&[u8; 32]>) -> Result<(usize, usize, usize, bool, bool), rusqlite::Error> {
        let likes: usize = self.conn.query_row(
            "SELECT COUNT(*) FROM tortuga_interactions WHERE post_id = ?1 AND interaction_type = 'like'",
            params![&post_id[..]],
            |r| r.get(0),
        ).unwrap_or(0);

        let echoes: usize = self.conn.query_row(
            "SELECT COUNT(*) FROM tortuga_interactions WHERE post_id = ?1 AND interaction_type = 'echo'",
            params![&post_id[..]],
            |r| r.get(0),
        ).unwrap_or(0);

        let replies: usize = self.conn.query_row(
            "SELECT COUNT(*) FROM tortuga_posts WHERE reply_to_id = ?1",
            params![&post_id[..]],
            |r| r.get(0),
        ).unwrap_or(0);

        let (has_liked, has_echoed) = if let Some(v_pk) = viewer_pubkey {
            let l: usize = self.conn.query_row(
                "SELECT COUNT(*) FROM tortuga_interactions WHERE post_id = ?1 AND user_pubkey = ?2 AND interaction_type = 'like'",
                params![&post_id[..], &v_pk[..]],
                |r| r.get(0),
            ).unwrap_or(0);
            let e: usize = self.conn.query_row(
                "SELECT COUNT(*) FROM tortuga_interactions WHERE post_id = ?1 AND user_pubkey = ?2 AND interaction_type = 'echo'",
                params![&post_id[..], &v_pk[..]],
                |r| r.get(0),
            ).unwrap_or(0);
            (l > 0, e > 0)
        } else {
            (false, false)
        };

        Ok((likes, echoes, replies, has_liked, has_echoed))
    }

    pub fn follow_user(
        &self,
        follower_pubkey: &[u8; 32],
        follower_handle: &str,
        target_pubkey: &[u8; 32],
        target_handle: &str,
    ) -> Result<bool, rusqlite::Error> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        // 1. Record follow relationship
        self.conn.execute(
            "INSERT OR REPLACE INTO tortuga_follows (follower_pubkey, target_pubkey, target_handle, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![&follower_pubkey[..], &target_pubkey[..], target_handle, now],
        )?;

        // 2. Cross-platform sync: auto-register in unified direct message contacts table
        // without overwriting an existing 'blocked' status
        let target_pk_hex = pirate_block::to_hex(target_pubkey);
        let _ = self.conn.execute(
            "INSERT INTO friends (pubkey, handle, status, added_at)
             VALUES (?1, ?2, 'friend', ?3)
             ON CONFLICT(pubkey) DO UPDATE SET handle = excluded.handle
             WHERE friends.status != 'blocked'",
            params![target_pk_hex, target_handle, now],
        );

        // 3. Auto-join follower into target's community Space if target owns a Space
        if let Ok(spaces) = self.get_all_spaces() {
            for sp in spaces {
                if sp.owner_pubkey == *target_pubkey {
                    let member_role_id = format!("{}_role_member", sp.id);
                    let _ = self.assign_member_role(&sp.id, follower_pubkey, follower_handle, &member_role_id);
                }
            }
        }

        Ok(true)
    }

    pub fn unfollow_user(&self, follower_pubkey: &[u8; 32], target_pubkey: &[u8; 32]) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "DELETE FROM tortuga_follows WHERE follower_pubkey = ?1 AND target_pubkey = ?2",
            params![&follower_pubkey[..], &target_pubkey[..]],
        )?;
        Ok(())
    }

    pub fn is_following(&self, follower_pubkey: &[u8; 32], target_pubkey: &[u8; 32]) -> Result<bool, rusqlite::Error> {
        let count: usize = self.conn.query_row(
            "SELECT COUNT(*) FROM tortuga_follows WHERE follower_pubkey = ?1 AND target_pubkey = ?2",
            params![&follower_pubkey[..], &target_pubkey[..]],
            |r| r.get(0),
        ).unwrap_or(0);
        Ok(count > 0)
    }

    pub fn get_social_counts(&self, pubkey: &[u8; 32]) -> Result<(usize, usize, usize), rusqlite::Error> {
        let followers: usize = self.conn.query_row(
            "SELECT COUNT(*) FROM tortuga_follows WHERE target_pubkey = ?1",
            params![&pubkey[..]],
            |r| r.get(0),
        ).unwrap_or(0);

        let following: usize = self.conn.query_row(
            "SELECT COUNT(*) FROM tortuga_follows WHERE follower_pubkey = ?1",
            params![&pubkey[..]],
            |r| r.get(0),
        ).unwrap_or(0);

        let posts_count: usize = self.conn.query_row(
            "SELECT COUNT(*) FROM tortuga_posts WHERE author_pubkey = ?1",
            params![&pubkey[..]],
            |r| r.get(0),
        ).unwrap_or(0);

        Ok((followers, following, posts_count))
    }

    // =====================================================================
    // [PEER-HOSTED SYSTEM APP RECORDS]
    // =====================================================================

    pub fn init_app_records_table(&self) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS app_records (
                id BLOB PRIMARY KEY,
                app_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                record_key TEXT NOT NULL,
                author_pubkey BLOB NOT NULL,
                author_handle TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                signature BLOB NOT NULL
            )",
            [],
        )?;
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_app_records_app_kind ON app_records(app_id, kind, created_at DESC)",
            [],
        )?;
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_app_records_key ON app_records(app_id, kind, record_key, created_at DESC)",
            [],
        )?;
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_app_records_created ON app_records(created_at DESC)",
            [],
        )?;
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS local_settings (
                key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            )",
            [],
        )?;
        Ok(())
    }

    pub fn set_local_setting(&self, key: &str, value_json: &str) -> Result<(), rusqlite::Error> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        self.conn.execute(
            "INSERT INTO local_settings (key, value_json, updated_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
            params![key, value_json, now],
        )?;
        Ok(())
    }

    pub fn get_local_setting(&self, key: &str) -> Result<Option<String>, rusqlite::Error> {
        let mut stmt = self
            .conn
            .prepare("SELECT value_json FROM local_settings WHERE key = ?1")?;
        match stmt.query_row(params![key], |row| row.get(0)) {
            Ok(val) => Ok(Some(val)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub fn store_app_record(&self, rec: &AppRecord) -> Result<bool, rusqlite::Error> {
        let inserted = self.conn.execute(
            "INSERT OR IGNORE INTO app_records
                (id, app_id, kind, record_key, author_pubkey, author_handle, payload_json, created_at, signature)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                rec.id.as_slice(),
                rec.app_id,
                rec.kind,
                rec.record_key,
                rec.author_pubkey.as_slice(),
                rec.author_handle,
                rec.payload_json,
                rec.created_at,
                rec.signature.as_slice(),
            ],
        )?;
        Ok(inserted > 0)
    }

    fn map_app_record_row(row: &rusqlite::Row) -> Result<AppRecord, rusqlite::Error> {
        let id_bytes: Vec<u8> = row.get(0)?;
        let pk_bytes: Vec<u8> = row.get(4)?;
        let sig_bytes: Vec<u8> = row.get(8)?;
        let mut id = [0u8; 32];
        let mut author_pubkey = [0u8; 32];
        let mut signature = [0u8; 64];
        if id_bytes.len() == 32 {
            id.copy_from_slice(&id_bytes);
        }
        if pk_bytes.len() == 32 {
            author_pubkey.copy_from_slice(&pk_bytes);
        }
        if sig_bytes.len() == 64 {
            signature.copy_from_slice(&sig_bytes);
        }
        Ok(AppRecord {
            id,
            app_id: row.get(1)?,
            kind: row.get(2)?,
            record_key: row.get(3)?,
            author_pubkey,
            author_handle: row.get(5)?,
            payload_json: row.get(6)?,
            created_at: row.get(7)?,
            signature,
        })
    }

    pub fn get_app_records(
        &self,
        app_id: &str,
        kind: &str,
        limit: usize,
    ) -> Result<Vec<AppRecord>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, app_id, kind, record_key, author_pubkey, author_handle, payload_json, created_at, signature
             FROM app_records
             WHERE app_id = ?1 AND kind = ?2
             ORDER BY created_at DESC, rowid DESC
             LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![app_id, kind, limit as i64], Self::map_app_record_row)?;
        Ok(rows.flatten().collect())
    }

    pub fn get_app_records_by_key(
        &self,
        app_id: &str,
        kind: &str,
        record_key: &str,
        limit: usize,
    ) -> Result<Vec<AppRecord>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, app_id, kind, record_key, author_pubkey, author_handle, payload_json, created_at, signature
             FROM app_records
             WHERE app_id = ?1 AND kind = ?2 AND record_key = ?3
             ORDER BY created_at DESC, rowid DESC
             LIMIT ?4",
        )?;
        let rows = stmt.query_map(
            params![app_id, kind, record_key, limit as i64],
            Self::map_app_record_row,
        )?;
        Ok(rows.flatten().collect())
    }

    pub fn get_app_record_by_id(&self, id: &[u8; 32]) -> Result<Option<AppRecord>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, app_id, kind, record_key, author_pubkey, author_handle, payload_json, created_at, signature
             FROM app_records
             WHERE id = ?1",
        )?;
        match stmt.query_row(params![id.as_slice()], Self::map_app_record_row) {
            Ok(rec) => Ok(Some(rec)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub fn get_recent_app_records(&self, limit: usize) -> Result<Vec<AppRecord>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, app_id, kind, record_key, author_pubkey, author_handle, payload_json, created_at, signature
             FROM app_records
             ORDER BY created_at DESC, rowid DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], Self::map_app_record_row)?;
        Ok(rows.flatten().collect())
    }

    pub fn delete_app_record(&self, id: &[u8; 32]) -> Result<(), rusqlite::Error> {
        self.conn
            .execute("DELETE FROM app_records WHERE id = ?1", params![id.as_slice()])?;
        Ok(())
    }

    /// Purges all locally cached content authored by `author_pubkey` (app records,
    /// Tortuga posts, channel messages, and direct messages) from this node's vault.
    /// Does not affect any other peer on the swarm.
    pub fn purge_author_content(&self, author_pubkey: &[u8; 32]) -> Result<usize, rusqlite::Error> {
        let mut total = 0usize;
        let pk_slice = author_pubkey.as_slice();
        let pk_hex = pirate_block::to_hex(author_pubkey);

        total += self.conn.execute(
            "DELETE FROM app_records WHERE author_pubkey = ?1",
            params![pk_slice],
        )?;
        total += self.conn.execute(
            "DELETE FROM tortuga_posts WHERE author_pubkey = ?1",
            params![pk_slice],
        )?;
        total += self.conn.execute(
            "DELETE FROM channel_messages WHERE author_pubkey = ?1",
            params![pk_slice],
        )?;
        total += self.conn.execute(
            "DELETE FROM direct_messages WHERE from_pubkey = ?1 OR from_pubkey = ?2",
            params![pk_slice, pk_hex],
        )?;
        Ok(total)
    }
}


impl BlockStore for SqliteVault {
    fn store_block(&mut self, block: &Block, pinned: bool) -> Result<(), StorageError> {
        block.verify_cid().map_err(|_| StorageError::InvalidBlock)?;

        let block_size = block.data.len() as u64;
        let already_exists: bool = self
            .conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM blocks WHERE cid = ?1)",
                params![block.cid.as_slice()],
                |row| row.get(0),
            )
            .unwrap_or(false);
        if !already_exists {
            self.enforce_lru_eviction(block_size)?;
        }

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| StorageError::TimeError)?
            .as_millis() as i64;

        let cid_hex = pirate_block::to_hex(&block.cid);

        let tx = self.conn.transaction()?;

        // Preserve existing user pin status (`MAX(blocks.pinned, excluded.pinned)`) so P2P
        // re-caching never silently un-pins content the user explicitly pinned!
        tx.execute(
            "INSERT INTO blocks (cid, data, pinned, size_bytes, last_accessed)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(cid) DO UPDATE SET
                last_accessed = excluded.last_accessed,
                pinned = MAX(blocks.pinned, excluded.pinned)",
            params![block.cid.as_slice(), block.data, pinned, block_size, now],
        )?;

        // Index in FTS5 if valid UTF-8 string content (delete prior entry to avoid FTS duplicates)
        if let Ok(text_content) = std::str::from_utf8(&block.data) {
            tx.execute(
                "DELETE FROM blocks_fts WHERE cid_hex = ?1",
                params![cid_hex],
            )?;
            tx.execute(
                "INSERT INTO blocks_fts (cid_hex, content) VALUES (?1, ?2)",
                params![cid_hex, text_content],
            )?;
        }

        tx.commit()?;
        Ok(())
    }

    fn get_block(&self, cid: &[u8; 32]) -> Result<Block, StorageError> {
        let (data, pinned, last_accessed): (Vec<u8>, bool, i64) = {
            let mut stmt = self
                .conn
                .prepare("SELECT data, pinned, last_accessed FROM blocks WHERE cid = ?1")?;
            stmt.query_row(params![cid.as_slice()], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => StorageError::BlockNotFound,
                other => StorageError::DatabaseError(other),
            })?
        };

        // Skip LRU write for pinned blocks (never LRU-evicted), and coalesce rapid burst reads
        if !pinned {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| StorageError::TimeError)?
                .as_millis() as i64;
            if now.saturating_sub(last_accessed) >= 10 {
                let _ = self.conn.execute(
                    "UPDATE blocks SET last_accessed = ?1 WHERE cid = ?2",
                    params![now, cid.as_slice()],
                );
            }
        }

        let block = Block { cid: *cid, data };
        Ok(block)
    }

    fn delete_block(&mut self, cid: &[u8; 32]) -> Result<(), StorageError> {
        let cid_hex = pirate_block::to_hex(cid);

        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM blocks WHERE cid = ?1", params![cid.as_slice()])?;
        tx.execute(
            "DELETE FROM blocks_fts WHERE cid_hex = ?1",
            params![cid_hex],
        )?;
        tx.commit()?;

        Ok(())
    }

    fn search_text(&self, query: &str) -> Result<Vec<Block>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT b.cid, b.data
             FROM blocks_fts f
             JOIN blocks b ON f.cid_hex = lower(hex(b.cid))
             WHERE f.content MATCH ?1",
        )?;

        let rows = stmt.query_map(params![query], |row| {
            let cid_bytes: Vec<u8> = row.get(0)?;
            let data: Vec<u8> = row.get(1)?;
            Ok((cid_bytes, data))
        });

        let mut results = Vec::new();

        if let Ok(row_iter) = rows {
            for row in row_iter.flatten() {
                if row.0.len() == 32 {
                    let mut cid = [0u8; 32];
                    cid.copy_from_slice(&row.0);
                    results.push(Block { cid, data: row.1 });
                }
            }
        }

        Ok(results)
    }

    fn get_all_blocks(&self) -> Result<Vec<Block>, StorageError> {
        let mut stmt = self.conn.prepare("SELECT cid, data FROM blocks")?;
        let rows = stmt.query_map([], |row| {
            let cid_bytes: Vec<u8> = row.get(0)?;
            let data: Vec<u8> = row.get(1)?;
            Ok((cid_bytes, data))
        })?;

        let mut results = Vec::new();
        for row in rows.flatten() {
            if row.0.len() == 32 {
                let mut cid = [0u8; 32];
                cid.copy_from_slice(&row.0);
                results.push(Block { cid, data: row.1 });
            }
        }
        Ok(results)
    }


}

// =====================================================================
// [END: SqliteVault Implementation]
// =====================================================================

// =====================================================================
// [START: Unit Tests]
// Validates store/retrieve, LRU eviction, and FTS5 search queries.
// =====================================================================


    
#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_vault(capacity: u64) -> SqliteVault {
        let config = VaultConfig {
            max_capacity_bytes: capacity,
            db_path: ":memory:".to_string(),
        };
        SqliteVault::new(config).unwrap()
    }

    #[test]
    fn test_store_and_retrieve_block() {
        let mut vault = create_test_vault(1024 * 1024);
        let block = Block::new(b"Hello Sovereign Web!".to_vec()).unwrap();

        vault.store_block(&block, false).unwrap();
        let retrieved = vault.get_block(&block.cid).unwrap();

        assert_eq!(block.cid, retrieved.cid);
        assert_eq!(block.data, retrieved.data);
    }

    #[test]
    fn test_pin_unpin_toggling() {
        let mut vault = create_test_vault(1024 * 1024);
        let block = Block::new(b"Pinned Payload".to_vec()).unwrap();

        vault.store_block(&block, false).unwrap();
        vault.set_block_pin_status(&block.cid, true).unwrap();

        let pinned: bool = vault
            .conn
            .query_row(
                "SELECT pinned FROM blocks WHERE cid = ?1",
                params![block.cid.as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        assert!(pinned);

        vault.set_block_pin_status(&block.cid, false).unwrap();
        let unpinned: bool = vault
            .conn
            .query_row(
                "SELECT pinned FROM blocks WHERE cid = ?1",
                params![block.cid.as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        assert!(!unpinned);
    }

    #[test]
    fn test_offline_full_text_search() {
        let mut vault = create_test_vault(1024 * 1024);
        let block1 = Block::new(b"The quick brown fox jumps over the lazy dog".to_vec()).unwrap();
        let block2 =
            Block::new(b"Sovereign peer-to-peer radio node infrastructure".to_vec()).unwrap();

        vault.store_block(&block1, false).unwrap();
        vault.store_block(&block2, false).unwrap();

        let search_results = vault.search_text("infrastructure").unwrap();
        assert_eq!(search_results.len(), 1);
        assert_eq!(search_results[0].cid, block2.cid);

        let search_results_fox = vault.search_text("quick").unwrap();
        assert_eq!(search_results_fox.len(), 1);
        assert_eq!(search_results_fox[0].cid, block1.cid);
    }

    #[test]
    fn test_lru_eviction() {
        // Vault capacity for exactly 2 blocks of 100 bytes each
        let mut vault = create_test_vault(200);

        let b1 = Block::new(vec![1u8; 100]).unwrap();
        let b2 = Block::new(vec![2u8; 100]).unwrap();
        let b3 = Block::new(vec![3u8; 100]).unwrap();

        vault.store_block(&b1, false).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(15));
        vault.store_block(&b2, false).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(15));

        // Access b1 to refresh last_accessed timestamp
        let _ = vault.get_block(&b1.cid).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(15));

        // Storing b3 should evict b2 because b1 was recently accessed
        vault.store_block(&b3, false).unwrap();

        assert!(vault.get_block(&b1.cid).is_ok());
        assert!(vault.get_block(&b2.cid).is_err());
        assert!(vault.get_block(&b3.cid).is_ok());
    }

    #[test]
    fn test_pinned_blocks_resist_eviction() {
        let mut vault = create_test_vault(200);

        let b1 = Block::new(vec![1u8; 100]).unwrap();
        let b2 = Block::new(vec![2u8; 100]).unwrap();

        // b1 is older, but pinned!
        vault.store_block(&b1, true).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(10));
        vault.store_block(&b2, false).unwrap();

        let b3 = Block::new(vec![3u8; 100]).unwrap();
        vault.store_block(&b3, false).unwrap();

        // b1 (pinned) should remain, b2 (unpinned) should be evicted
        assert!(vault.get_block(&b1.cid).is_ok());
        assert!(vault.get_block(&b2.cid).is_err());
        assert!(vault.get_block(&b3.cid).is_ok());
    }

    #[test]
    fn test_store_and_query_channel_messages() {
        let vault = create_test_vault(1024 * 1024);
        let attachment = MessageAttachment {
            cid: [42u8; 32],
            name: "game.nes".to_string(),
            size: 1024,
            mime_type: "application/octet-stream".to_string(),
        };

        let msg1 = ChannelMessage {
            id: [1u8; 32],
            channel: "general".to_string(),
            author_handle: "alice".to_string(),
            author_pubkey: [2u8; 32],
            sequence: 1,
            timestamp: 100,
            content: "Hello world!".to_string(),
            attachment: None,
            is_anonymous: false,
            signature: [3u8; 64],
        };
        let msg2 = ChannelMessage {
            id: [4u8; 32],
            channel: "general".to_string(),
            author_handle: "Anon_999".to_string(),
            author_pubkey: [5u8; 32],
            sequence: 0,
            timestamp: 200,
            content: "Anonymous post with attachment".to_string(),
            attachment: Some(attachment.clone()),
            is_anonymous: true,
            signature: [6u8; 64],
        };
        let msg3 = ChannelMessage {
            id: [7u8; 32],
            channel: "roms".to_string(),
            author_handle: "carol".to_string(),
            author_pubkey: [8u8; 32],
            sequence: 1,
            timestamp: 150,
            content: "Check out new NES homebrew".to_string(),
            attachment: None,
            is_anonymous: false,
            signature: [9u8; 64],
        };

        vault.store_channel_message(&msg1).unwrap();
        vault.store_channel_message(&msg2).unwrap();
        vault.store_channel_message(&msg3).unwrap();

        let general_msgs = vault.get_channel_messages("general", 50).unwrap();
        assert_eq!(general_msgs.len(), 2);
        assert_eq!(general_msgs[0], msg1);
        assert_eq!(general_msgs[1], msg2);
        assert_eq!(general_msgs[1].attachment, Some(attachment));
        assert!(general_msgs[1].is_anonymous);

        // Test community moderation
        let admin_pub = [99u8; 32];
        let banned_pub = [2u8; 32]; // Alice's pubkey
        vault.add_moderation_action("general", &admin_pub, "ban_pubkey", &pirate_block::to_hex(&banned_pub)).unwrap();

        let after_ban = vault.get_channel_messages("general", 50).unwrap();
        assert_eq!(after_ban.len(), 1);
        assert_eq!(after_ban[0], msg2);
    }

    #[test]
    fn test_store_and_resolve_pns_claim() {
        let vault = create_test_vault(1024 * 1024);
        let claim = HandleClaim {
            handle: "test_node".to_string(),
            owner_pubkey: [7u8; 32],
            nonce: 42,
            hash: [9u8; 32],
            sequence: 1,
            timestamp: 123456789,
            signature: [1u8; 64],
        };

        vault.store_pns_claim(&claim).unwrap();
        let resolved = vault.resolve_pns_claim("test_node").unwrap();
        assert_eq!(resolved, Some(claim.clone()));

        let all = vault.get_all_pns_claims().unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0], claim);
    }

    #[test]
    fn test_store_and_query_spaces() {
        let vault = create_test_vault(1024 * 1024);
        // Default space should exist
        let spaces = vault.get_all_spaces().unwrap();
        assert_eq!(spaces.len(), 1);
        assert_eq!(spaces[0].id, "commons");

        let channels = vault.get_space_channels("commons").unwrap();
        assert_eq!(channels.len(), 6);
        assert_eq!(channels[0].name, "general");

        // Create custom space
        let custom_space = Space {
            id: "space_hacker".to_string(),
            name: "Hacker Deck".to_string(),
            icon: "⚡".to_string(),
            banner: "linear-gradient(45deg, #000, #333)".to_string(),
            description: "Private Cypherpunk Channel".to_string(),
            owner_handle: "neo".to_string(),
            owner_pubkey: [42u8; 32],
            created_at: 1000,
            theme: "cyberpunk".to_string(),
            chat_background: "cid_matrix".to_string(),
            bg_opacity: "0.30".to_string(),
            bg_blur: 4,
            is_public: true,
            retention_days: 30,
        };
        vault.store_space(&custom_space).unwrap();

        let custom_ch = SpaceChannel {
            id: "secret-ops".to_string(),
            space_id: "space_hacker".to_string(),
            name: "secret-ops".to_string(),
            channel_type: "text".to_string(),
            topic: "Classified".to_string(),
            position: 0,
            audio_quality: "48000:128000".to_string(),
            background: String::new(),
        };
        vault.store_space_channel(&custom_ch).unwrap();

        let retrieved_space = vault.get_space("space_hacker").unwrap();
        assert_eq!(retrieved_space, Some(custom_space));

        let chs = vault.get_space_channels("space_hacker").unwrap();
        assert_eq!(chs.len(), 1);
        assert_eq!(chs[0].name, "secret-ops");
    }

    #[test]
    fn test_space_roles_and_moderation_vault() {
        let vault = create_test_vault(1024 * 1024);
        let space_id = "space_sovereign";
        let owner_pubkey = [77u8; 32];
        let owner_handle = "matrix_lord";

        // Seed default roles
        vault.seed_default_roles_for_space(space_id, owner_pubkey, owner_handle).unwrap();

        let roles = vault.get_space_roles(space_id).unwrap();
        assert_eq!(roles.len(), 5);
        assert_eq!(roles[0].name, "👑 Sovereign Owner");
        assert!(roles[0].is_admin);

        // Verify owner permissions
        assert!(vault.is_user_space_admin(space_id, &owner_pubkey));
        assert!(vault.is_user_space_admin_or_mod(space_id, &owner_pubkey));

        // Test non-admin
        let member_pubkey = [88u8; 32];
        assert!(!vault.is_user_space_admin(space_id, &member_pubkey));

        // Assign moderator role to member
        let mod_role_id = format!("{}_role_mod", space_id);
        vault.assign_member_role(space_id, &member_pubkey, "sentinel_1", &mod_role_id).unwrap();
        assert!(vault.is_user_space_admin_or_mod(space_id, &member_pubkey));
        assert!(!vault.is_user_space_admin(space_id, &member_pubkey));

        // Test moderation: ban a spammer
        let bad_actor = [99u8; 32];
        let act = SpaceModerationAction {
            id: "act_ban_1".to_string(),
            space_id: space_id.to_string(),
            admin_pubkey: owner_pubkey,
            action_type: "ban".to_string(),
            target_value: pirate_block::to_hex(&bad_actor),
            reason: "Flooding the channel".to_string(),
            timestamp: 500,
        };
        vault.store_space_moderation(&act).unwrap();
        assert!(vault.is_user_banned_in_space(space_id, &bad_actor, "spammer").unwrap());
        assert!(!vault.is_user_banned_in_space(space_id, &member_pubkey, "sentinel_1").unwrap());

        // Test webhooks
        let wh = SpaceWebhook {
            id: "wh_ci".to_string(),
            space_id: space_id.to_string(),
            channel_id: "general".to_string(),
            name: "CI/CD Bot".to_string(),
            token: "tok_secret_12345".to_string(),
            created_at: 1000,
        };
        vault.store_space_webhook(&wh).unwrap();
        let retrieved_wh = vault.get_webhook_by_token("tok_secret_12345").unwrap();
        assert_eq!(retrieved_wh, Some(wh));

        // Test message pinning
        let pin = SpacePinnedMessage {
            space_id: space_id.to_string(),
            channel_id: "general".to_string(),
            message_id: [123u8; 32],
            pinned_by: owner_pubkey,
            pinned_at: 2000,
        };
        vault.pin_channel_message(&pin).unwrap();
        assert!(vault.is_message_pinned("general", &[123u8; 32]));
        let pinned_ids = vault.get_channel_pinned_ids("general").unwrap();
        assert_eq!(pinned_ids, vec![[123u8; 32]]);

        vault.unpin_channel_message("general", &[123u8; 32]).unwrap();
        assert!(!vault.is_message_pinned("general", &[123u8; 32]));
    }

    #[test]
    fn test_multiple_domains_single_owner() {
        let vault = create_test_vault(1024 * 1024);
        let fatman_pubkey = [42u8; 32];

        // Primary user identity handle
        let primary_claim = HandleClaim {
            handle: "fatman".to_string(),
            owner_pubkey: fatman_pubkey,
            nonce: 10,
            hash: [1u8; 32],
            sequence: 0,
            timestamp: 1000,
            signature: [0u8; 64],
        };
        // Hosted domain 1
        let domain1 = HandleClaim {
            handle: "fatmans-arcade".to_string(),
            owner_pubkey: fatman_pubkey,
            nonce: 20,
            hash: [2u8; 32],
            sequence: 1,
            timestamp: 1005,
            signature: [0u8; 64],
        };
        // Hosted domain 2
        let domain2 = HandleClaim {
            handle: "fattysworld".to_string(),
            owner_pubkey: fatman_pubkey,
            nonce: 30,
            hash: [3u8; 32],
            sequence: 2,
            timestamp: 1010,
            signature: [0u8; 64],
        };
        // Hosted domain 3
        let domain3 = HandleClaim {
            handle: "depressobbq".to_string(),
            owner_pubkey: fatman_pubkey,
            nonce: 40,
            hash: [4u8; 32],
            sequence: 1,
            timestamp: 1015,
            signature: [0u8; 64],
        };

        vault.store_pns_claim(&primary_claim).unwrap();
        vault.store_pns_claim(&domain1).unwrap();
        vault.store_pns_claim(&domain2).unwrap();
        vault.store_pns_claim(&domain3).unwrap();

        let owned = vault.get_claims_by_owner(&fatman_pubkey).unwrap();
        assert_eq!(owned.len(), 4);

        let domain_names: Vec<&str> = owned.iter().map(|c| c.handle.as_str()).collect();
        assert!(domain_names.contains(&"fatman"));
        assert!(domain_names.contains(&"fatmans-arcade"));
        assert!(domain_names.contains(&"fattysworld"));
        assert!(domain_names.contains(&"depressobbq"));

        // Direct resolution of individual domains
        assert_eq!(vault.resolve_pns_claim("fatmans-arcade").unwrap().unwrap().hash, [2u8; 32]);
        assert_eq!(vault.resolve_pns_claim("depressobbq").unwrap().unwrap().hash, [4u8; 32]);
    }

    #[test]
    fn test_user_profile_storage_and_query() {
        let vault = create_test_vault(1024 * 1024);
        let pubkey = [55u8; 32];
        let profile = UserProfile {
            pubkey,
            handle: "cyber_pirate".to_string(),
            avatar: "cid_avatar_123".to_string(),
            bio: "Broadcasting sovereign signals across the mesh".to_string(),
            custom_status: "⚡ Building P2P Citadel".to_string(),
            updated_at: 1234567,
            custom_font: "CyberFont".to_string(),
            custom_font_cid: "font_cid_456".to_string(),
            name_animation: "rainbow".to_string(),
            badge_style: "neon_gold".to_string(),
        };

        vault.store_user_profile(&profile).unwrap();

        let retrieved = vault.get_user_profile(&pubkey).unwrap();
        assert_eq!(retrieved, Some(profile.clone()));

        let retrieved_by_handle = vault.get_user_profile_by_handle("cyber_pirate").unwrap();
        assert_eq!(retrieved_by_handle, Some(profile));
    }

    #[test]
    fn test_message_reactions_and_emojis() {
        let vault = create_test_vault(1024 * 1024);
        let msg_id = "msg_123";
        let user_a = "alice";
        let pk_a = [1u8; 32];
        let user_b = "bob";
        let pk_b = [2u8; 32];

        // Toggle reactions
        assert!(vault.toggle_reaction(msg_id, user_a, &pk_a, "🔥").unwrap());
        assert!(vault.toggle_reaction(msg_id, user_b, &pk_b, "🔥").unwrap());
        assert!(vault.toggle_reaction(msg_id, user_a, &pk_a, "👍").unwrap());

        let rx = vault.get_message_reactions(msg_id).unwrap();
        assert_eq!(rx.len(), 2);
        let fire_rx = rx.iter().find(|r| r.emoji == "🔥").unwrap();
        assert_eq!(fire_rx.count, 2);
        assert_eq!(fire_rx.users.len(), 2);

        // Toggle off
        assert!(!vault.toggle_reaction(msg_id, user_a, &pk_a, "🔥").unwrap());
        let rx2 = vault.get_message_reactions(msg_id).unwrap();
        let fire_rx2 = rx2.iter().find(|r| r.emoji == "🔥").unwrap();
        assert_eq!(fire_rx2.count, 1);

        // Test custom emojis
        let emoji = SpaceEmoji {
            id: "em_1".to_string(),
            space_id: "test_space".to_string(),
            name: "kek_pirate".to_string(),
            cid: "cid_kek".to_string(),
            animated: true,
            created_at: 100,
        };
        vault.store_space_emoji(&emoji).unwrap();
        let emojis = vault.get_space_emojis("test_space").unwrap();
        assert_eq!(emojis.len(), 1);
        assert_eq!(emojis[0].name, "kek_pirate");

        // Test space gifs
        let gif = SpaceGif {
            id: "gif_1".to_string(),
            space_id: "test_space".to_string(),
            title: "Pirate Dance".to_string(),
            cid: "cid_dance".to_string(),
            tags: "dance, pirate, victory".to_string(),
            created_at: 200,
        };
        vault.store_space_gif(&gif).unwrap();
        let gifs = vault.get_space_gifs(Some("test_space"), Some("dance")).unwrap();
        assert_eq!(gifs.len(), 1);
        assert_eq!(gifs[0].title, "Pirate Dance");
    }

    #[test]
    fn test_message_retention_and_pinned_preservation() {
        let vault = create_test_vault(1024 * 1024);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        // Create a space with 7 days retention
        let space = Space {
            id: "ephemeral_space".to_string(),
            name: "Ephemeral Lounge".to_string(),
            icon: "⏳".to_string(),
            banner: String::new(),
            description: "Short retention test space".to_string(),
            owner_handle: "alice".to_string(),
            owner_pubkey: [1u8; 32],
            created_at: now,
            theme: String::new(),
            chat_background: String::new(),
            bg_opacity: "0.20".to_string(),
            bg_blur: 0,
            is_public: true,
            retention_days: 7,
        };
        vault.store_space(&space).unwrap();

        let channel = SpaceChannel {
            id: "ephemeral_ch".to_string(),
            space_id: "ephemeral_space".to_string(),
            name: "ephemeral".to_string(),
            channel_type: "text".to_string(),
            topic: "7-day retention".to_string(),
            position: 0,
            audio_quality: String::new(),
            background: String::new(),
        };
        vault.store_space_channel(&channel).unwrap();

        // 1. Message 1: 10 days old, NOT pinned -> should be pruned
        let msg_old_unpinned = ChannelMessage {
            id: [101u8; 32],
            channel: "ephemeral_ch".to_string(),
            author_handle: "alice".to_string(),
            author_pubkey: [1u8; 32],
            sequence: 1,
            timestamp: now.saturating_sub(10 * 86400),
            content: "I will be deleted by retention sweeper".to_string(),
            attachment: None,
            is_anonymous: false,
            signature: [0u8; 64],
        };
        vault.store_channel_message(&msg_old_unpinned).unwrap();

        // 2. Message 2: 10 days old, PINNED -> must be preserved!
        let msg_old_pinned = ChannelMessage {
            id: [102u8; 32],
            channel: "ephemeral_ch".to_string(),
            author_handle: "alice".to_string(),
            author_pubkey: [1u8; 32],
            sequence: 2,
            timestamp: now.saturating_sub(10 * 86400),
            content: "I am pinned and sacred forever!".to_string(),
            attachment: None,
            is_anonymous: false,
            signature: [0u8; 64],
        };
        vault.store_channel_message(&msg_old_pinned).unwrap();

        let pin = SpacePinnedMessage {
            space_id: "ephemeral_space".to_string(),
            channel_id: "ephemeral_ch".to_string(),
            message_id: msg_old_pinned.id,
            pinned_by: [1u8; 32],
            pinned_at: now,
        };
        vault.pin_channel_message(&pin).unwrap();

        // 3. Message 3: 1 hour old -> should be preserved
        let msg_recent = ChannelMessage {
            id: [103u8; 32],
            channel: "ephemeral_ch".to_string(),
            author_handle: "alice".to_string(),
            author_pubkey: [1u8; 32],
            sequence: 3,
            timestamp: now.saturating_sub(3600),
            content: "I am fresh and young!".to_string(),
            attachment: None,
            is_anonymous: false,
            signature: [0u8; 64],
        };
        vault.store_channel_message(&msg_recent).unwrap();

        // Direct messages: old (200 days old) vs recent (1 day old)
        let old_dm = DirectMessage {
            id: "dm_old_1".to_string(),
            from_pubkey: "alice_pk".to_string(),
            to_pubkey: "bob_pk".to_string(),
            from_handle: "alice".to_string(),
            to_handle: "bob".to_string(),
            content: "Old secret from long ago".to_string(),
            attachment: None,
            timestamp: now.saturating_sub(200 * 86400),
            is_read: true,
        };
        vault.store_direct_message(&old_dm).unwrap();

        let recent_dm = DirectMessage {
            id: "dm_recent_1".to_string(),
            from_pubkey: "alice_pk".to_string(),
            to_pubkey: "bob_pk".to_string(),
            from_handle: "alice".to_string(),
            to_handle: "bob".to_string(),
            content: "Recent conversation".to_string(),
            attachment: None,
            timestamp: now.saturating_sub(86400),
            is_read: true,
        };
        vault.store_direct_message(&recent_dm).unwrap();

        // Reactions
        let old_msg_id_hex = pirate_block::to_hex(&msg_old_unpinned.id);
        let pinned_msg_id_hex = pirate_block::to_hex(&msg_old_pinned.id);
        vault.toggle_reaction(&old_msg_id_hex, "alice", &[1u8; 32], "👍").unwrap();
        vault.toggle_reaction(&pinned_msg_id_hex, "alice", &[1u8; 32], "🔥").unwrap();

        // Run pruning (default channel: 30 days, default dm: 180 days)
        let pruned = vault.prune_expired_messages(30, 180).unwrap();
        assert_eq!(pruned, 2); // 1 old unpinned channel message + 1 old DM

        let ch_msgs = vault.get_channel_messages("ephemeral_ch", 10).unwrap();
        assert_eq!(ch_msgs.len(), 2);
        let ids: Vec<[u8; 32]> = ch_msgs.iter().map(|m| m.id).collect();
        assert!(ids.contains(&msg_old_pinned.id));
        assert!(ids.contains(&msg_recent.id));
        assert!(!ids.contains(&msg_old_unpinned.id));

        // Verify DM
        let dms = vault.get_direct_messages_between("alice_pk", "bob_pk", 10).unwrap();
        assert_eq!(dms.len(), 1);
        assert_eq!(dms[0].id, "dm_recent_1");

        // Verify reaction cleanup
        let rx_old = vault.get_message_reactions(&old_msg_id_hex).unwrap();
        assert!(rx_old.is_empty());
        let rx_pinned = vault.get_message_reactions(&pinned_msg_id_hex).unwrap();
        assert_eq!(rx_pinned.len(), 1);
        assert_eq!(rx_pinned[0].emoji, "🔥");
    }

    #[test]
    fn test_offline_mailbox_store_deliver_and_capacity_eviction() {
        let vault = create_test_vault(1024 * 1024);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let env1 = DirectMessageEnvelope {
            id: "msg_1".to_string(),
            from_pubkey: "alice_pk".to_string(),
            to_pubkey: "bob_pk".to_string(),
            from_handle: "alice".to_string(),
            to_handle: "bob".to_string(),
            content: "Hello Bob when offline 1".to_string(),
            attachment: None,
            timestamp: now - 100,
            expires_at: now + 3600,
            signature: vec![1u8; 64],
        };
        let env2 = DirectMessageEnvelope {
            id: "msg_2".to_string(),
            from_pubkey: "alice_pk".to_string(),
            to_pubkey: "bob_pk".to_string(),
            from_handle: "alice".to_string(),
            to_handle: "bob".to_string(),
            content: "Hello Bob when offline 2".to_string(),
            attachment: None,
            timestamp: now - 50,
            expires_at: now + 3600,
            signature: vec![2u8; 64],
        };

        // Store with capacity of 2
        assert!(vault.store_offline_message(&env1, 2).unwrap());
        assert!(vault.store_offline_message(&env2, 2).unwrap());

        let pending = vault.get_offline_messages_for("bob_pk").unwrap();
        assert_eq!(pending.len(), 2);
        assert_eq!(pending[0].id, "msg_1");
        assert_eq!(pending[1].id, "msg_2");

        // Third message triggers capacity eviction (limit 2)
        let env3 = DirectMessageEnvelope {
            id: "msg_3".to_string(),
            from_pubkey: "carol_pk".to_string(),
            to_pubkey: "bob_pk".to_string(),
            from_handle: "carol".to_string(),
            to_handle: "bob".to_string(),
            content: "Hello Bob when offline 3".to_string(),
            attachment: None,
            timestamp: now,
            expires_at: now + 3600,
            signature: vec![3u8; 64],
        };
        assert!(vault.store_offline_message(&env3, 2).unwrap());

        let pending_after_evict = vault.get_offline_messages_for("bob_pk").unwrap();
        assert_eq!(pending_after_evict.len(), 2);
        // msg_1 was oldest, should have been evicted!
        assert_eq!(pending_after_evict[0].id, "msg_2");
        assert_eq!(pending_after_evict[1].id, "msg_3");

        // Ack message 2
        let removed = vault.remove_offline_messages("bob_pk", &["msg_2".to_string()]).unwrap();
        assert_eq!(removed, 1);
        let remaining = vault.get_offline_messages_for("bob_pk").unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].id, "msg_3");

        // Expired message check
        let expired_env = DirectMessageEnvelope {
            id: "msg_expired".to_string(),
            from_pubkey: "alice_pk".to_string(),
            to_pubkey: "bob_pk".to_string(),
            from_handle: "alice".to_string(),
            to_handle: "bob".to_string(),
            content: "I am already dead".to_string(),
            attachment: None,
            timestamp: now - 7200,
            expires_at: now - 3600,
            signature: vec![4u8; 64],
        };
        assert!(!vault.store_offline_message(&expired_env, 10).unwrap());
    }
    #[test]
    fn test_tortuga_posts_and_social_graph() {
        let vault = SqliteVault::new(VaultConfig {
            max_capacity_bytes: 10 * 1024 * 1024,
            db_path: ":memory:".to_string(),
        }).unwrap();

        let alice_pk = [1u8; 32];
        let bob_pk = [2u8; 32];

        // 1. Follow flow with cross-platform sync
        vault.follow_user(&alice_pk, "@alice", &bob_pk, "@bob").unwrap();
        assert!(vault.is_following(&alice_pk, &bob_pk).unwrap());
        assert!(!vault.is_following(&bob_pk, &alice_pk).unwrap());

        // Check social counts
        let (followers, following, posts) = vault.get_social_counts(&bob_pk).unwrap();
        assert_eq!(followers, 1);
        assert_eq!(following, 0);
        assert_eq!(posts, 0);

        // Verify Bob was added to Alice's direct message friends table
        let friends = vault.get_all_friends().unwrap();
        assert!(friends.iter().any(|f| f.handle == "@bob"));

        // 2. Store and query posts
        let post1 = TortugaPost {
            id: [10u8; 32],
            author_pubkey: bob_pk,
            author_handle: "@bob".to_string(),
            content: "First dispatch from Tortuga! #freedom #p2p".to_string(),
            reply_to_id: None,
            repost_of_id: None,
            media_urls: vec![],
            tags: vec!["freedom".to_string(), "p2p".to_string()],
            created_at: 1000,
            signature: [0u8; 64],
        };
        vault.store_tortuga_post(&post1).unwrap();

        let post2 = TortugaPost {
            id: [11u8; 32],
            author_pubkey: alice_pk,
            author_handle: "@alice".to_string(),
            content: "Replying to bob: Ahoy! #p2p".to_string(),
            reply_to_id: Some(post1.id),
            repost_of_id: None,
            media_urls: vec![],
            tags: vec!["p2p".to_string()],
            created_at: 1010,
            signature: [0u8; 64],
        };
        vault.store_tortuga_post(&post2).unwrap();

        // 3. Firehose feed
        let firehose = vault.get_tortuga_firehose(10, None).unwrap();
        assert_eq!(firehose.len(), 2);
        assert_eq!(firehose[0].id, post2.id); // Newer first

        // 4. Following feed for Alice
        let alice_feed = vault.get_tortuga_following_feed(&alice_pk, 10).unwrap();
        assert_eq!(alice_feed.len(), 2); // Includes Bob (followed) and Alice (self)

        // 5. Replies query
        let replies = vault.get_tortuga_replies(&post1.id).unwrap();
        assert_eq!(replies.len(), 1);
        assert_eq!(replies[0].id, post2.id);

        // 6. Tag query
        let p2p_posts = vault.get_tortuga_tag_feed("p2p", 10).unwrap();
        assert_eq!(p2p_posts.len(), 2);

        // 6b. Trending tags query
        let trends = vault.get_tortuga_trending_tags(10).unwrap();
        assert_eq!(trends.len(), 2);
        assert_eq!(trends[0], ("p2p".to_string(), 2));
        assert_eq!(trends[1], ("freedom".to_string(), 1));

        // 7. Toggle interactions (like / echo)
        let liked = vault.toggle_tortuga_interaction(&post1.id, &alice_pk, "@alice", "like").unwrap();
        assert!(liked);
        let (likes, echoes, rep_count, has_liked, _) = vault.get_tortuga_post_stats(&post1.id, Some(&alice_pk)).unwrap();
        assert_eq!(likes, 1);
        assert_eq!(echoes, 0);
        assert_eq!(rep_count, 1);
        assert!(has_liked);

        // Un-like
        let unliked = vault.toggle_tortuga_interaction(&post1.id, &alice_pk, "@alice", "like").unwrap();
        assert!(!unliked);
        let (likes2, _, _, has_liked2, _) = vault.get_tortuga_post_stats(&post1.id, Some(&alice_pk)).unwrap();
        assert_eq!(likes2, 0);
        assert!(!has_liked2);
    }

    #[test]
    fn test_pin_preservation_o1_counters_and_pns_handle_lookup() {
        let mut vault = create_test_vault(1024 * 1024);
        let pinned_block = Block::new(b"user-pinned-sovereign-asset".to_vec()).unwrap();
        let cached_block = Block::new(b"ephemeral-p2p-cache-item".to_vec()).unwrap();

        vault.store_block(&pinned_block, true).unwrap();
        vault.store_block(&cached_block, false).unwrap();

        // Re-caching an already-pinned block with pinned=false MUST preserve pinned=true!
        vault.store_block(&pinned_block, false).unwrap();

        assert_eq!(vault.count_blocks().unwrap(), 2);
        assert!(vault.has_block(&pinned_block.cid));
        assert!(vault.has_block(&cached_block.cid));
        assert!(!vault.has_block(&[9u8; 32]));

        let (pinned_count, pinned_bytes, unpinned_count, unpinned_bytes) =
            vault.get_storage_pin_breakdown().unwrap();
        assert_eq!(pinned_count, 1);
        assert_eq!(pinned_bytes, pinned_block.data.len() as u64);
        assert_eq!(unpinned_count, 1);
        assert_eq!(unpinned_bytes, cached_block.data.len() as u64);

        // Verify find_handle_by_pubkey resolves from pns_claims.pubkey column cleanly
        let pk = [42u8; 32];
        let claim = HandleClaim {
            handle: "captain_blackbeard".to_string(),
            owner_pubkey: pk,
            nonce: 7,
            hash: [3u8; 32],
            sequence: 1,
            timestamp: 1000,
            signature: [0u8; 64],
        };
        vault.store_pns_claim(&claim).unwrap();
        assert_eq!(vault.count_pns_claims().unwrap(), 1);
        assert_eq!(
            vault.find_handle_by_pubkey(&pk),
            Some("captain_blackbeard".to_string())
        );

        // Verify O(1) has_channel_message
        let msg_id = [77u8; 32];
        let msg = ChannelMessage {
            id: msg_id,
            channel: "general".to_string(),
            author_handle: "captain_blackbeard".to_string(),
            author_pubkey: pk,
            is_anonymous: false,
            content: "Ahoy".to_string(),
            attachment: None,
            timestamp: 1000,
            signature: [0u8; 64],
            sequence: 1,
        };
        assert!(!vault.has_channel_message(&msg_id));
        vault.store_channel_message(&msg).unwrap();
        assert!(vault.has_channel_message(&msg_id));
    }
}
