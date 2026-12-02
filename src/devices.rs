//! Zero-Trust Multi-Device Identity Delegation, Pairing & Remote Verification (`src/devices.rs`)
//!
//! Enables a user to stay signed into multiple devices (PC, phone, laptop, or temporary guest
//! sessions) using a single sovereign Root Identity without ever sharing passwords, password
//! hashes, or master private keys across the network:
//!
//! - Every secondary device generates its own local Ed25519 keypair.
//! - The Root Identity approves the device by signing a public `device_cert` `AppRecord`
//!   (containing only public keys, device label, optional expiry, and root signature).
//! - Any remote node on the swarm verifies delegated signatures against the root's public
//!   delegation chain—even when the primary PC is offline.
//! - The Root Identity can instantly revoke any single device via a signed `device_revoke`
//!   `AppRecord` without disturbing the root identity or other linked devices.

use pirate_block::{
    blake3, parse_hex_32, to_hex, verify_ed25519_signature, AppRecord,
};
use pirate_identity::SecureIdentity;
use pirate_storage::SqliteVault;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

pub const IDENTITY_APP_ID: &str = "identity";
pub const KIND_DEVICE_CERT: &str = "device_cert";
pub const KIND_DEVICE_REVOKE: &str = "device_revoke";
pub const KIND_PAIR_REQUEST: &str = "pair_request";
pub const PAIR_REQUEST_TTL_SECS: u64 = 600; // 10 minutes
pub const PAIR_TOKEN_PREFIX: &str = "pirate-pair:";
pub const CERT_TOKEN_PREFIX: &str = "pirate-cert:";

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceDelegationPayload {
    pub device_pubkey: String,
    pub device_name: String,
    pub root_handle: String,
    pub issued_at: u64,
    #[serde(default)]
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub permissions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceRevocationPayload {
    pub device_pubkey: String,
    pub revoked_at: u64,
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairRequestPayload {
    pub device_pubkey: String,
    pub device_name: String,
    pub target_handle: String,
    #[serde(default)]
    pub target_root_pubkey: Option<String>,
    pub nonce: String,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairingTokenData {
    pub device_pubkey: String,
    pub device_name: String,
    pub target_handle: String,
    pub nonce: String,
    pub created_at: u64,
}

#[derive(Clone)]
pub struct PendingDevicePairing {
    pub device_identity: SecureIdentity,
    pub device_pubkey: String,
    pub device_name: String,
    pub target_handle: String,
    pub nonce: String,
    pub sas_code: String,
    pub pairing_token: String,
    pub remember_on_device: bool,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkedDeviceInfo {
    pub root_pubkey: String,
    pub root_handle: String,
    pub device_pubkey: String,
    pub device_name: String,
    pub issued_at: u64,
    pub expires_at: Option<u64>,
    pub revoked: bool,
    pub revoked_at: Option<u64>,
    pub expired: bool,
    pub active: bool,
    pub permissions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncomingPairRequest {
    pub device_pubkey: String,
    pub device_name: String,
    pub target_handle: String,
    pub nonce: String,
    pub sas_code: String,
    pub created_at: u64,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteVerifyResult {
    pub valid: bool,
    pub mode: String,
    pub root_pubkey: String,
    pub root_handle: Option<String>,
    pub device_pubkey: String,
    pub device_name: Option<String>,
    pub expires_at: Option<u64>,
    pub reason: String,
}

/// Computes a deterministic 6-digit Short Authentication String (SAS) formatted as `XXX-XXX`.
/// Both the new device and the primary root device display this code so the user can visually
/// confirm there is no man-in-the-middle before clicking Approve.
pub fn compute_sas_code(target_handle: &str, device_pubkey_hex: &str, nonce: &str) -> String {
    let clean_handle = target_handle.trim().trim_start_matches('@').to_lowercase();
    let clean_pk = device_pubkey_hex.trim().to_lowercase();
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"PIRATE_DEVICE_SAS_V1:");
    hasher.update(clean_handle.as_bytes());
    hasher.update(b"|");
    hasher.update(clean_pk.as_bytes());
    hasher.update(b"|");
    hasher.update(nonce.trim().as_bytes());
    let digest = hasher.finalize();
    let b = digest.as_bytes();
    let num = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) % 1_000_000;
    format!("{:03}-{:03}", num / 1000, num % 1000)
}

/// Parses a 128-char hex string into a 64-byte Ed25519 signature.
pub fn parse_hex_64(hex_str: &str) -> Option<[u8; 64]> {
    let clean = hex_str.trim();
    if clean.len() != 128 {
        return None;
    }
    let mut out = [0u8; 64];
    for i in 0..64 {
        out[i] = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

// ========================================================================= //
// COMPACT URL-SAFE BASE64 CODEC (ZERO EXTRA CRATES)                         //
// ========================================================================= //

const B64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i] as u32;
        let b1 = if i + 1 < input.len() { input[i + 1] as u32 } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ALPHABET[((triple >> 18) & 0x3F) as usize] as char);
        out.push(B64_ALPHABET[((triple >> 12) & 0x3F) as usize] as char);
        if i + 1 < input.len() {
            out.push(B64_ALPHABET[((triple >> 6) & 0x3F) as usize] as char);
        }
        if i + 2 < input.len() {
            out.push(B64_ALPHABET[(triple & 0x3F) as usize] as char);
        }
        i += 3;
    }
    out
}

fn b64url_decode(input: &str) -> Result<Vec<u8>, String> {
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b'=')
        .collect();
    if clean.len() % 4 == 1 {
        return Err("Invalid base64 token length".to_string());
    }
    let val = |c: u8| -> Result<u32, String> {
        match c {
            b'A'..=b'Z' => Ok((c - b'A') as u32),
            b'a'..=b'z' => Ok((c - b'a' + 26) as u32),
            b'0'..=b'9' => Ok((c - b'0' + 52) as u32),
            b'-' | b'+' => Ok(62),
            b'_' | b'/' => Ok(63),
            _ => Err("Invalid character in token".to_string()),
        }
    };
    let mut out = Vec::with_capacity((clean.len() * 3) / 4);
    let mut i = 0;
    while i < clean.len() {
        let rem = clean.len() - i;
        let v0 = val(clean[i])?;
        let v1 = val(clean[i + 1])?;
        let v2 = if rem > 2 { val(clean[i + 2])? } else { 0 };
        let v3 = if rem > 3 { val(clean[i + 3])? } else { 0 };
        let triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push(((triple >> 16) & 0xFF) as u8);
        if rem > 2 {
            out.push(((triple >> 8) & 0xFF) as u8);
        }
        if rem > 3 {
            out.push((triple & 0xFF) as u8);
        }
        i += 4;
    }
    Ok(out)
}

pub fn encode_pairing_token(data: &PairingTokenData) -> Result<String, String> {
    let json = serde_json::to_vec(data).map_err(|e| e.to_string())?;
    Ok(format!("{}{}", PAIR_TOKEN_PREFIX, b64url_encode(&json)))
}

pub fn decode_pairing_token(token: &str) -> Result<PairingTokenData, String> {
    let trimmed = token.trim();
    let payload = trimmed
        .strip_prefix(PAIR_TOKEN_PREFIX)
        .ok_or_else(|| "Pairing token must start with 'pirate-pair:'".to_string())?;
    let bytes = b64url_decode(payload)?;
    let parsed: PairingTokenData =
        serde_json::from_slice(&bytes).map_err(|e| format!("Malformed pairing token: {}", e))?;
    if parse_hex_32(&parsed.device_pubkey).is_none() {
        return Err("Pairing token contains invalid device public key".to_string());
    }
    Ok(parsed)
}

pub fn encode_cert_token(record: &AppRecord) -> Result<String, String> {
    let json = serde_json::to_vec(record).map_err(|e| e.to_string())?;
    Ok(format!("{}{}", CERT_TOKEN_PREFIX, b64url_encode(&json)))
}

pub fn decode_cert_token(token: &str) -> Result<AppRecord, String> {
    let trimmed = token.trim();
    let payload = trimmed
        .strip_prefix(CERT_TOKEN_PREFIX)
        .ok_or_else(|| "Delegation token must start with 'pirate-cert:'".to_string())?;
    let bytes = b64url_decode(payload)?;
    let rec: AppRecord =
        serde_json::from_slice(&bytes).map_err(|e| format!("Malformed delegation token: {}", e))?;
    rec.verify()
        .map_err(|e| format!("Delegation certificate failed signature check: {:?}", e))?;
    if rec.app_id != IDENTITY_APP_ID || rec.kind != KIND_DEVICE_CERT {
        return Err("Token is not a valid device delegation certificate".to_string());
    }
    Ok(rec)
}

// ========================================================================= //
// SIGNED RECORD CONSTRUCTORS                                                //
// ========================================================================= //

pub fn create_delegation_record(
    root_identity: &SecureIdentity,
    root_handle: &str,
    device_pubkey: &str,
    device_name: &str,
    expires_at: Option<u64>,
    permissions: Vec<String>,
) -> AppRecord {
    let issued_at = now_unix_secs();
    let clean_device_pk = device_pubkey.trim().to_lowercase();
    let payload = DeviceDelegationPayload {
        device_pubkey: clean_device_pk.clone(),
        device_name: device_name.trim().to_string(),
        root_handle: root_handle.trim().trim_start_matches('@').to_string(),
        issued_at,
        expires_at,
        permissions: if permissions.is_empty() {
            vec![
                "post".to_string(),
                "chat".to_string(),
                "dm".to_string(),
                "stream".to_string(),
            ]
        } else {
            permissions
        },
    };
    let json = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string());
    AppRecord::new(
        IDENTITY_APP_ID,
        KIND_DEVICE_CERT,
        clean_device_pk,
        root_handle.trim().trim_start_matches('@'),
        json,
        &root_identity.signing_key,
    )
}

pub fn create_revocation_record(
    root_identity: &SecureIdentity,
    root_handle: &str,
    device_pubkey: &str,
    reason: &str,
) -> AppRecord {
    let revoked_at = now_unix_secs();
    let clean_device_pk = device_pubkey.trim().to_lowercase();
    let payload = DeviceRevocationPayload {
        device_pubkey: clean_device_pk.clone(),
        revoked_at,
        reason: reason.trim().to_string(),
    };
    let json = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string());
    AppRecord::new(
        IDENTITY_APP_ID,
        KIND_DEVICE_REVOKE,
        clean_device_pk,
        root_handle.trim().trim_start_matches('@'),
        json,
        &root_identity.signing_key,
    )
}

pub fn create_pair_request_record(
    device_identity: &SecureIdentity,
    device_name: &str,
    target_handle: &str,
    target_root_pubkey: Option<String>,
    nonce: &str,
) -> AppRecord {
    let created_at = now_unix_secs();
    let device_pubkey = to_hex(&device_identity.signing_key.verifying_key().to_bytes());
    let clean_target = target_handle.trim().trim_start_matches('@').to_lowercase();
    let payload = PairRequestPayload {
        device_pubkey: device_pubkey.clone(),
        device_name: device_name.trim().to_string(),
        target_handle: clean_target.clone(),
        target_root_pubkey: target_root_pubkey.map(|s| s.trim().to_lowercase()),
        nonce: nonce.to_string(),
        created_at,
    };
    let json = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string());
    AppRecord::new(
        IDENTITY_APP_ID,
        KIND_PAIR_REQUEST,
        clean_target,
        device_name.trim(),
        json,
        &device_identity.signing_key,
    )
}

// ========================================================================= //
// VAULT RESOLUTION & CRYPTOGRAPHIC REMOTE VERIFICATION                      //
// ========================================================================= //

/// Lists all linked devices (active, expired, and revoked) cryptographically delegated by `root_pubkey_hex`.
pub fn list_devices_for_root(
    vault: &SqliteVault,
    root_pubkey_hex: &str,
    now: u64,
) -> Vec<LinkedDeviceInfo> {
    let target_root = root_pubkey_hex.trim().to_lowercase();
    let certs = vault
        .get_app_records(IDENTITY_APP_ID, KIND_DEVICE_CERT, 500)
        .unwrap_or_default();
    let revokes = vault
        .get_app_records(IDENTITY_APP_ID, KIND_DEVICE_REVOKE, 500)
        .unwrap_or_default();

    // Latest valid cert per device_pubkey signed by target_root
    let mut latest_cert: HashMap<String, (u64, DeviceDelegationPayload)> = HashMap::new();
    for rec in certs {
        if rec.verify().is_err() {
            continue;
        }
        let author_hex = to_hex(&rec.author_pubkey);
        if author_hex != target_root {
            continue;
        }
        let Ok(payload) = serde_json::from_str::<DeviceDelegationPayload>(&rec.payload_json) else {
            continue;
        };
        let dev_pk = payload.device_pubkey.trim().to_lowercase();
        if parse_hex_32(&dev_pk).is_none() || dev_pk == target_root {
            continue;
        }
        let ts = payload.issued_at.max(rec.created_at);
        let replace = latest_cert
            .get(&dev_pk)
            .map(|(prev_ts, _)| ts >= *prev_ts)
            .unwrap_or(true);
        if replace {
            latest_cert.insert(dev_pk, (ts, payload));
        }
    }

    // Latest valid revocation per device_pubkey signed by target_root
    let mut latest_revoke: HashMap<String, u64> = HashMap::new();
    for rec in revokes {
        if rec.verify().is_err() {
            continue;
        }
        let author_hex = to_hex(&rec.author_pubkey);
        if author_hex != target_root {
            continue;
        }
        let Ok(payload) = serde_json::from_str::<DeviceRevocationPayload>(&rec.payload_json) else {
            continue;
        };
        let dev_pk = payload.device_pubkey.trim().to_lowercase();
        let ts = payload.revoked_at.max(rec.created_at);
        let replace = latest_revoke
            .get(&dev_pk)
            .map(|prev| ts >= *prev)
            .unwrap_or(true);
        if replace {
            latest_revoke.insert(dev_pk, ts);
        }
    }

    let mut devices: Vec<LinkedDeviceInfo> = latest_cert
        .into_iter()
        .map(|(dev_pk, (issued_ts, cert))| {
            let revoked_at = latest_revoke.get(&dev_pk).copied();
            let revoked = revoked_at.map(|r| r >= issued_ts).unwrap_or(false);
            let expired = cert.expires_at.map(|exp| now >= exp).unwrap_or(false);
            LinkedDeviceInfo {
                root_pubkey: target_root.clone(),
                root_handle: cert.root_handle,
                device_pubkey: dev_pk,
                device_name: cert.device_name,
                issued_at: issued_ts,
                expires_at: cert.expires_at,
                revoked,
                revoked_at: if revoked { revoked_at } else { None },
                expired,
                active: !revoked && !expired,
                permissions: cert.permissions,
            }
        })
        .collect();

    devices.sort_by_key(|a| std::cmp::Reverse(a.issued_at));
    devices
}

/// Returns all currently active (non-revoked, non-expired) delegated device pubkeys for a root.
pub fn list_active_device_pubkeys_for_root(
    vault: &SqliteVault,
    root_pubkey_hex: &str,
    now: u64,
) -> Vec<String> {
    list_devices_for_root(vault, root_pubkey_hex, now)
        .into_iter()
        .filter(|d| d.active)
        .map(|d| d.device_pubkey)
        .collect()
}

/// Resolves any `device_pubkey_hex` to its active, unrevoked, unexpired delegation certificate.
/// If a PNS handle claim exists in the vault for `root_handle`, verifies that the cert's signer
/// actually owns that PNS handle (preventing handle-spoofed delegation records).
pub fn resolve_active_delegation(
    vault: &SqliteVault,
    device_pubkey_hex: &str,
    now: u64,
) -> Option<LinkedDeviceInfo> {
    resolve_active_delegation_for_handle(vault, device_pubkey_hex, None, now)
}

pub fn resolve_active_delegation_for_handle(
    vault: &SqliteVault,
    device_pubkey_hex: &str,
    expected_handle: Option<&str>,
    now: u64,
) -> Option<LinkedDeviceInfo> {
    let target_dev = device_pubkey_hex.trim().to_lowercase();
    parse_hex_32(&target_dev)?;
    let expected_norm = expected_handle.map(|h| h.trim().trim_start_matches('@').to_lowercase());
    let matching_certs = vault
        .get_app_records_by_key(IDENTITY_APP_ID, KIND_DEVICE_CERT, &target_dev, 50)
        .unwrap_or_default();

    let mut best: Option<LinkedDeviceInfo> = None;
    for rec in matching_certs {
        if rec.verify().is_err() {
            continue;
        }
        let root_hex = to_hex(&rec.author_pubkey);
        if let Some(info) = list_devices_for_root(vault, &root_hex, now)
            .into_iter()
            .find(|d| d.device_pubkey == target_dev && d.active)
        {
            if let Some(ref exp_h) = expected_norm {
                if info.root_handle.trim().trim_start_matches('@').to_lowercase() != *exp_h {
                    continue;
                }
            }
            // If PNS knows the owner of root_handle, require root_pubkey to match that owner
            if let Ok(Some(claim)) = vault.resolve_pns_claim(&info.root_handle) {
                if to_hex(&claim.owner_pubkey) != info.root_pubkey {
                    continue;
                }
            }
            let take = best
                .as_ref()
                .map(|b| info.issued_at > b.issued_at)
                .unwrap_or(true);
            if take {
                best = Some(info);
            }
        }
    }
    best
}

/// Maps any delegated device pubkey back to its canonical root pubkey, or returns the original key.
pub fn canonical_root_pubkey(vault: &SqliteVault, pubkey_hex: &str, now: u64) -> String {
    let clean = pubkey_hex.trim().to_lowercase();
    if let Some(info) = resolve_active_delegation(vault, &clean, now) {
        info.root_pubkey
    } else {
        clean
    }
}

/// Checks whether a specific `(root_pubkey, device_pubkey)` delegation is currently active.
pub fn check_device_authorization(
    vault: &SqliteVault,
    root_pubkey_hex: &str,
    device_pubkey_hex: &str,
    now: u64,
) -> Result<LinkedDeviceInfo, String> {
    let dev = device_pubkey_hex.trim().to_lowercase();
    let Some(info) = list_devices_for_root(vault, root_pubkey_hex, now)
        .into_iter()
        .find(|d| d.device_pubkey == dev)
    else {
        return Err("No valid delegation certificate found for this device.".to_string());
    };
    if info.revoked {
        return Err("This device was revoked by the root identity.".to_string());
    }
    if info.expired {
        return Err("This temporary device session has expired.".to_string());
    }
    Ok(info)
}

/// Lists fresh incoming pairing requests targeting `my_handle` or `my_root_pubkey_hex`
/// that have not already been approved as an active device.
pub fn list_incoming_pair_requests(
    vault: &SqliteVault,
    my_root_pubkey_hex: &str,
    my_handle: &str,
    now: u64,
) -> Vec<IncomingPairRequest> {
    let clean_handle = my_handle.trim().trim_start_matches('@').to_lowercase();
    let clean_root = my_root_pubkey_hex.trim().to_lowercase();
    let active_devices = list_devices_for_root(vault, &clean_root, now);

    let reqs = vault
        .get_app_records(IDENTITY_APP_ID, KIND_PAIR_REQUEST, 100)
        .unwrap_or_default();

    let mut latest_by_device: HashMap<String, IncomingPairRequest> = HashMap::new();
    for rec in reqs {
        if rec.verify().is_err() {
            continue;
        }
        let Ok(payload) = serde_json::from_str::<PairRequestPayload>(&rec.payload_json) else {
            continue;
        };
        // Signer of pair_request MUST match payload.device_pubkey (prevents spoofing requests)
        let signer_hex = to_hex(&rec.author_pubkey);
        if signer_hex != payload.device_pubkey.trim().to_lowercase() {
            continue;
        }
        let created_at = payload.created_at.max(rec.created_at);
        let expires_at = created_at.saturating_add(PAIR_REQUEST_TTL_SECS);
        if now > expires_at {
            continue;
        }

        let matches_handle = payload.target_handle.trim().trim_start_matches('@').to_lowercase()
            == clean_handle;
        let matches_root = payload
            .target_root_pubkey
            .as_deref()
            .map(|r| r.trim().to_lowercase() == clean_root)
            .unwrap_or(false);
        if !matches_handle && !matches_root {
            continue;
        }

        // Skip if already approved after this request was created
        let already_approved = active_devices
            .iter()
            .any(|d| d.device_pubkey == signer_hex && d.active && d.issued_at >= created_at);
        if already_approved {
            continue;
        }

        let sas_code = compute_sas_code(&payload.target_handle, &signer_hex, &payload.nonce);
        let replace = latest_by_device
            .get(&signer_hex)
            .map(|prev| created_at > prev.created_at)
            .unwrap_or(true);
        if replace {
            latest_by_device.insert(
                signer_hex.clone(),
                IncomingPairRequest {
                    device_pubkey: signer_hex,
                    device_name: payload.device_name,
                    target_handle: payload.target_handle,
                    nonce: payload.nonce,
                    sas_code,
                    created_at,
                    expires_at,
                },
            );
        }
    }

    let mut out: Vec<IncomingPairRequest> = latest_by_device.into_values().collect();
    out.sort_by_key(|a| std::cmp::Reverse(a.created_at));
    out
}

/// Cryptographically verifies a signed message from either a Root Identity directly OR any
/// active, unrevoked, unexpired Delegated Device authorized by `claimed_root_pubkey`.
/// Requires ZERO sensitive data (only public keys, signatures, and gossiped delegation certs).
pub fn verify_remote_device_signature(
    vault: &SqliteVault,
    claimed_root_pubkey: &str,
    signer_pubkey: &str,
    message: &[u8],
    signature_hex: &str,
    now: u64,
) -> RemoteVerifyResult {
    let root_hex = claimed_root_pubkey.trim().to_lowercase();
    let signer_hex = signer_pubkey.trim().to_lowercase();

    let Some(signer_bytes) = parse_hex_32(&signer_hex) else {
        return RemoteVerifyResult {
            valid: false,
            mode: "invalid".to_string(),
            root_pubkey: root_hex,
            root_handle: None,
            device_pubkey: signer_hex,
            device_name: None,
            expires_at: None,
            reason: "Invalid signer_pubkey hex (expected 64 hex chars)".to_string(),
        };
    };
    let Some(sig_bytes) = parse_hex_64(signature_hex) else {
        return RemoteVerifyResult {
            valid: false,
            mode: "invalid".to_string(),
            root_pubkey: root_hex,
            root_handle: None,
            device_pubkey: signer_hex,
            device_name: None,
            expires_at: None,
            reason: "Invalid signature hex (expected 128 hex chars)".to_string(),
        };
    };

    if !verify_ed25519_signature(&signer_bytes, message, &sig_bytes) {
        return RemoteVerifyResult {
            valid: false,
            mode: "invalid".to_string(),
            root_pubkey: root_hex,
            root_handle: None,
            device_pubkey: signer_hex,
            device_name: None,
            expires_at: None,
            reason: "Ed25519 signature verification failed".to_string(),
        };
    }

    if signer_hex == root_hex {
        let handle = parse_hex_32(&root_hex)
            .and_then(|pk| vault.get_user_profile(&pk).ok().flatten())
            .map(|p| p.handle);
        return RemoteVerifyResult {
            valid: true,
            mode: "root".to_string(),
            root_pubkey: root_hex,
            root_handle: handle,
            device_pubkey: signer_hex,
            device_name: Some("Primary Root Identity".to_string()),
            expires_at: None,
            reason: "Verified directly by root identity Ed25519 key".to_string(),
        };
    }

    match check_device_authorization(vault, &root_hex, &signer_hex, now) {
        Ok(info) => RemoteVerifyResult {
            valid: true,
            mode: "delegated_device".to_string(),
            root_pubkey: info.root_pubkey,
            root_handle: Some(info.root_handle),
            device_pubkey: info.device_pubkey,
            device_name: Some(info.device_name),
            expires_at: info.expires_at,
            reason: "Verified via active root-signed device delegation certificate".to_string(),
        },
        Err(reason) => RemoteVerifyResult {
            valid: false,
            mode: "unauthorized_device".to_string(),
            root_pubkey: root_hex,
            root_handle: None,
            device_pubkey: signer_hex,
            device_name: None,
            expires_at: None,
            reason,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pirate_block::sign_ed25519_message;
    use pirate_storage::VaultConfig;

    fn test_vault() -> SqliteVault {
        SqliteVault::new(VaultConfig {
            max_capacity_bytes: 1024 * 1024,
            db_path: ":memory:".to_string(),
        })
        .unwrap()
    }

    #[test]
    fn test_delegation_cert_remote_verify_expiry_and_revocation() {
        let vault = test_vault();
        let root_id = SecureIdentity::generate().unwrap();
        let phone_id = SecureIdentity::generate().unwrap();
        let attacker_id = SecureIdentity::generate().unwrap();

        let root_pk = to_hex(&root_id.signing_key.verifying_key().to_bytes());
        let phone_pk = to_hex(&phone_id.signing_key.verifying_key().to_bytes());
        let now = now_unix_secs();

        // 0. Register PNS ownership of @blackbeard for root_id
        let genesis = pirate_pns::HandleClaim::mine_genesis(
            "blackbeard".to_string(),
            &root_id.signing_key,
            [1u8; 32],
            1,
        );
        vault.store_pns_claim(&genesis).unwrap();

        // 1. Before approval, phone signature is NOT authorized for root
        let challenge = b"pirate-remote-challenge-123";
        let phone_sig = to_hex(&sign_ed25519_message(&phone_id.signing_key, challenge));
        let pre = verify_remote_device_signature(&vault, &root_pk, &phone_pk, challenge, &phone_sig, now);
        assert!(!pre.valid);
        assert_eq!(pre.mode, "unauthorized_device");

        // 2. Forged delegation signed by attacker MUST NOT authorize phone for root
        let forged = create_delegation_record(
            &attacker_id,
            "blackbeard",
            &phone_pk,
            "Spoofed Phone",
            None,
            vec![],
        );
        vault.store_app_record(&forged).unwrap();
        let after_forged =
            verify_remote_device_signature(&vault, &root_pk, &phone_pk, challenge, &phone_sig, now);
        assert!(!after_forged.valid);

        // 3. Root approves phone with 1-hour expiry -> remote verification succeeds!
        let cert = create_delegation_record(
            &root_id,
            "blackbeard",
            &phone_pk,
            "Pixel 9",
            Some(now + 3600),
            vec!["post".to_string(), "chat".to_string()],
        );
        vault.store_app_record(&cert).unwrap();

        let ok = verify_remote_device_signature(&vault, &root_pk, &phone_pk, challenge, &phone_sig, now);
        assert!(ok.valid);
        assert_eq!(ok.mode, "delegated_device");
        assert_eq!(ok.root_handle.as_deref(), Some("blackbeard"));
        assert_eq!(ok.device_name.as_deref(), Some("Pixel 9"));
        assert_eq!(canonical_root_pubkey(&vault, &phone_pk, now), root_pk);

        // 4. After expiry, verification fails automatically
        let expired = verify_remote_device_signature(
            &vault,
            &root_pk,
            &phone_pk,
            challenge,
            &phone_sig,
            now + 7200,
        );
        assert!(!expired.valid);
        assert!(expired.reason.contains("expired"));

        // 5. Root revokes phone -> immediately rejected even before expiry
        let revoke = create_revocation_record(&root_id, "blackbeard", &phone_pk, "Lost phone");
        vault.store_app_record(&revoke).unwrap();
        let revoked =
            verify_remote_device_signature(&vault, &root_pk, &phone_pk, challenge, &phone_sig, now);
        assert!(!revoked.valid);
        assert!(revoked.reason.contains("revoked"));

        // 6. Token encode/decode and deterministic SAS code
        let tok_data = PairingTokenData {
            device_pubkey: phone_pk.clone(),
            device_name: "Pixel 9".to_string(),
            target_handle: "blackbeard".to_string(),
            nonce: "deadbeef1234".to_string(),
            created_at: now,
        };
        let encoded = encode_pairing_token(&tok_data).unwrap();
        let decoded = decode_pairing_token(&encoded).unwrap();
        assert_eq!(decoded.device_pubkey, phone_pk);
        assert_eq!(
            compute_sas_code("@Blackbeard", &phone_pk, "deadbeef1234"),
            compute_sas_code("blackbeard", &phone_pk, "deadbeef1234")
        );

        let cert_tok = encode_cert_token(&cert).unwrap();
        let cert_back = decode_cert_token(&cert_tok).unwrap();
        assert_eq!(cert_back.id, cert.id);
    }
}
